// Package mdoc issues and verifies ISO mdoc credentials (ISO/IEC 18013-5)
// in the form OpenID4VCI 1.0 Appendix A.2 issues them, format mso_mdoc:
// an IssuerSigned structure with the data elements per namespace and the
// Mobile Security Object (MSO) that the issuer signs as a COSE_Sign1.
//
// The structures follow ISO/IEC 18013-5 as wallets implement it: the
// standard's text is not at hand, so the EU reference wallet is the test of
// this package. The status reference in the MSO follows
// draft-ietf-oauth-status-list section 6.3.
//
// The x5chain sits in the unprotected header, where wallets look for it;
// a protected x5t (RFC 9360 section 2) binds its leaf to the signature.
package mdoc

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/fxamacker/cbor/v2"
	"github.com/veraison/go-cose"

	"gbo-demo/oid4vc-kit/statuslist"
	"gbo-demo/oid4vc-kit/x5c"
)

// Format is the OpenID4VCI credential format identifier.
const Format = "mso_mdoc"

// CBOR tags.
const (
	// tagEncodedCBOR wraps CBOR in a byte string (RFC 8949 section 3.4.5.1).
	tagEncodedCBOR = 24
	// tagDateTime is a date-time string (tdate, RFC 8949 section 3.4.1).
	tagDateTime = 0
	// tagFullDate is a full-date string (RFC 8943).
	tagFullDate = 1004
)

// The MSO's fixed values.
const (
	msoVersion      = "1.0"
	digestAlgorithm = "SHA-256"
	// randomSize is the size of the random of an item: at least 16 bytes.
	randomSize = 16
	// maxDigestID bounds a digestID: below 2^31.
	maxDigestID = 1 << 31
)

// COSE_Key labels (RFC 9052 section 7, RFC 9053 section 7.1).
const (
	coseKeyKty    = 1
	coseKeyCrv    = -1
	coseKeyX      = -2
	coseKeyY      = -3
	coseKeyD      = -4
	coseKeyAlg    = 3
	coseKeyOps    = 4
	coseKeyKid    = 2
	coseKeyBaseIV = 5
	// coseKeyOpVerify is key_ops "verify" (RFC 9052 table 5).
	coseKeyOpVerify = 2
	coseKtyEC2      = 2
	coseCrvP256     = 1
	p256CoordLen    = 32
	// coseSHA256 is SHA-256 in a COSE_CertHash (RFC 9054 section 2).
	coseSHA256 = -16
)

// FullDate is a calendar date, encoded as full-date (tag 1004), as the PID
// rulebook encodes birth_date, expiry_date and issuance_date.
type FullDate struct {
	Year  int
	Month time.Month
	Day   int
}

// String is the date as YYYY-MM-DD.
func (d FullDate) String() string {
	return fmt.Sprintf("%04d-%02d-%02d", d.Year, d.Month, d.Day)
}

// valid reports whether d is a calendar date in years 1 to 9999.
func (d FullDate) valid() bool {
	t := time.Date(d.Year, d.Month, d.Day, 0, 0, 0, 0, time.UTC)
	return d.Year >= 1 && d.Year <= 9999 && t.Year() == d.Year && t.Month() == d.Month && t.Day() == d.Day
}

// MarshalCBOR implements cbor.Marshaler.
func (d FullDate) MarshalCBOR() ([]byte, error) {
	if !d.valid() {
		return nil, fmt.Errorf("mdoc: %s is not a calendar date", d)
	}
	return encMode.Marshal(cbor.Tag{Number: tagFullDate, Content: d.String()})
}

// Item is one data element: its namespace, identifier and value. A value
// is a string, bool, integer, FullDate, or an array or map of those.
type Item struct {
	NameSpace string
	ID        string
	Value     any
}

// checkValue checks that v is one of the value types of Item, also inside
// arrays and maps, so a copy holds no value Verify would refuse or read
// otherwise.
func checkValue(v any, depth int) error {
	if depth > 16 {
		return errors.New("a value is nested too deep")
	}
	switch x := v.(type) {
	case string, bool, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		return nil
	case FullDate:
		if !x.valid() {
			return fmt.Errorf("%s is not a calendar date", x)
		}
		return nil
	case []string:
		if x == nil {
			return errors.New("a nil array would be signed as null")
		}
		return nil
	case []any:
		if x == nil {
			return errors.New("a nil array would be signed as null")
		}
		for _, e := range x {
			if err := checkValue(e, depth+1); err != nil {
				return err
			}
		}
		return nil
	case map[string]any:
		if x == nil {
			return errors.New("a nil map would be signed as null")
		}
		for _, e := range x {
			if err := checkValue(e, depth+1); err != nil {
				return err
			}
		}
		return nil
	default:
		return fmt.Errorf("a value of type %T is not supported", v)
	}
}

// Document is what an issuer puts in one mdoc copy.
type Document struct {
	DocType string
	Items   []Item
	// Signed, ValidFrom and ValidUntil are the MSO's validityInfo; Signed
	// is not after ValidFrom.
	Signed, ValidFrom, ValidUntil time.Time
	// DeviceKey is the holder key the copy is bound to.
	DeviceKey *ecdsa.PublicKey
	// Status is the copy's entry in a status list, or nil.
	Status *statuslist.Reference
	// X5U, when set, is an https URI of the signer's certificate chain,
	// put in the protected header next to x5t (RFC 9360 section 2), as
	// the PID annex of CIR 2024/2977 (as amended by CIR 2026/1731) asks.
	// The x5chain stays in the unprotected header for readers that do not
	// fetch x5u.
	X5U string
}

// issuerSignedItem is an IssuerSignedItem.
type issuerSignedItem struct {
	DigestID          uint64 `cbor:"digestID"`
	Random            []byte `cbor:"random"`
	ElementIdentifier string `cbor:"elementIdentifier"`
	ElementValue      any    `cbor:"elementValue"`
}

// mso is the Mobile Security Object.
type mso struct {
	Version         string                       `cbor:"version"`
	DigestAlgorithm string                       `cbor:"digestAlgorithm"`
	ValueDigests    map[string]map[uint64][]byte `cbor:"valueDigests"`
	DeviceKeyInfo   deviceKeyInfo                `cbor:"deviceKeyInfo"`
	DocType         string                       `cbor:"docType"`
	ValidityInfo    validityInfo                 `cbor:"validityInfo"`
	Status          *msoStatus                   `cbor:"status,omitempty"`
}

type deviceKeyInfo struct {
	DeviceKey cbor.RawMessage `cbor:"deviceKey"`
}

type validityInfo struct {
	Signed     cbor.Tag `cbor:"signed"`
	ValidFrom  cbor.Tag `cbor:"validFrom"`
	ValidUntil cbor.Tag `cbor:"validUntil"`
	// ExpectedUpdate is optional; Issue leaves it out.
	ExpectedUpdate *cbor.Tag `cbor:"expectedUpdate,omitempty"`
}

// msoStatus is the Status CBOR structure of draft-ietf-oauth-status-list
// section 6.3. Only the status_list mechanism is read; another mechanism,
// such as the identifier_list of CIR 2024/2979 (as amended by CIR
// 2026/1731, EAA-6.2.10.1-17), is reported by name only.
type msoStatus struct {
	StatusList *statusListRef `cbor:"status_list,omitempty"`
	// Mechanisms are the names of the status members, read by Verify.
	Mechanisms []string `cbor:"-"`
}

type statusListRef struct {
	// Index is a pointer so an absent idx is told apart from 0.
	Index *uint64 `cbor:"idx"`
	URI   string  `cbor:"uri"`
	// Certificate is the trust anchor of the status list's signer when
	// the issuer names one (EAA-6.2.10.1-06); Issue leaves it out.
	Certificate []byte `cbor:"certificate,omitempty"`
}

// issuerSigned is the IssuerSigned structure; the items stay encoded, as
// the digests are over their exact bytes.
type issuerSigned struct {
	NameSpaces map[string][]cbor.Tag `cbor:"nameSpaces"`
	IssuerAuth cbor.RawMessage       `cbor:"issuerAuth"`
}

// encMode encodes with the core deterministic rules (RFC 8949 section
// 4.2.1), so one input gives one encoding.
var encMode = func() cbor.EncMode {
	m, err := cbor.CoreDetEncOptions().EncMode()
	if err != nil {
		panic(err)
	}
	return m
}()

// decMode refuses duplicate map keys and keeps tags it does not know as
// cbor.Tag.
var decMode = func() cbor.DecMode {
	m, err := cbor.DecOptions{
		DupMapKey: cbor.DupMapKeyEnforcedAPF,
		// Field names are CBOR map keys: docType is not DOCTYPE.
		FieldNameMatching: cbor.FieldNameMatchingCaseSensitive,
	}.DecMode()
	if err != nil {
		panic(err)
	}
	return m
}()

// Issue builds and signs the IssuerSigned structure of d with key, whose
// certificate chain (leaf first) goes in the x5chain header (RFC 9360).
// The signature is ES256.
func Issue(d Document, key *ecdsa.PrivateKey, chain []*x509.Certificate) ([]byte, error) {
	if d.DocType == "" || !utf8.ValidString(d.DocType) || len(d.Items) == 0 {
		return nil, errors.New("mdoc: a document needs a docType and items")
	}
	if d.DeviceKey == nil || d.DeviceKey.Curve != elliptic.P256() || d.DeviceKey.X == nil || d.DeviceKey.Y == nil {
		return nil, errors.New("mdoc: the device key must be a P-256 key")
	}
	signed, from, until := seconds(d.Signed), seconds(d.ValidFrom), seconds(d.ValidUntil)
	if signed.After(from) || !from.Before(until) {
		return nil, errors.New("mdoc: in whole seconds, signed must not be after validFrom, and validFrom must be before validUntil")
	}
	// The checks read the DER that goes into x5chain, not fields that
	// need not match it.
	chain, err := reparse(chain)
	if err != nil {
		return nil, err
	}
	if err := checkSigner(key, chain, signed, until); err != nil {
		return nil, err
	}
	// What Verify checks against the signer is not signed otherwise.
	disclosed := map[string]map[string]any{}
	for _, it := range d.Items {
		if disclosed[it.NameSpace] == nil {
			disclosed[it.NameSpace] = map[string]any{}
		}
		disclosed[it.NameSpace][it.ID] = it.Value
	}
	if err := CheckIssuingAuthority(disclosed, chain[0]); err != nil {
		return nil, err
	}
	nameSpaces, digests, err := encodeItems(d.Items)
	if err != nil {
		return nil, err
	}
	deviceKey, err := encodeDeviceKey(d.DeviceKey)
	if err != nil {
		return nil, err
	}
	m := mso{
		Version: msoVersion, DigestAlgorithm: digestAlgorithm, ValueDigests: digests,
		DeviceKeyInfo: deviceKeyInfo{DeviceKey: deviceKey}, DocType: d.DocType,
		ValidityInfo: validityInfo{Signed: tdate(signed), ValidFrom: tdate(from), ValidUntil: tdate(until)},
	}
	if d.Status != nil {
		if d.Status.Index < 0 || d.Status.Index > maxIndex || !httpsURI(d.Status.URI) {
			return nil, errors.New("mdoc: a status reference needs an absolute uri and an index below 2^31")
		}
		idx := uint64(d.Status.Index)
		m.Status = &msoStatus{StatusList: &statusListRef{Index: &idx, URI: d.Status.URI}}
	}
	if d.X5U != "" && !httpsURI(d.X5U) {
		return nil, errors.New("mdoc: x5u must be an https URI")
	}
	issuerAuth, err := signMSO(m, key, chain, d.X5U)
	if err != nil {
		return nil, err
	}
	return encMode.Marshal(issuerSigned{NameSpaces: nameSpaces, IssuerAuth: issuerAuth})
}

// reparse parses each certificate of chain again from its DER.
func reparse(chain []*x509.Certificate) ([]*x509.Certificate, error) {
	out := make([]*x509.Certificate, len(chain))
	for i, c := range chain {
		if c == nil {
			return nil, errors.New("mdoc: a nil certificate in the chain")
		}
		parsed, err := x509.ParseCertificate(c.Raw)
		if err != nil {
			return nil, fmt.Errorf("mdoc: certificate %d of the chain: %w", i, err)
		}
		out[i] = parsed
	}
	return out, nil
}

// checkSuppliedPath runs the certificate library's path validation over
// chain at signed, with its last certificate standing in for the trust
// anchor; a chain of one has only its own critical extensions to check.
func checkSuppliedPath(chain []*x509.Certificate, signed time.Time) error {
	if len(chain[0].UnhandledCriticalExtensions) > 0 {
		return errors.New("mdoc: the signing certificate has a critical extension that is not handled")
	}
	if len(chain) == 1 {
		return nil
	}
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(chain[len(chain)-1])
	for _, c := range chain[1 : len(chain)-1] {
		intermediates.AddCert(c)
	}
	if _, err := chain[0].Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: intermediates, CurrentTime: signed,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return fmt.Errorf("mdoc: the certificate chain does not validate: %w", err)
	}
	return nil
}

// checkSigner checks that key and chain can sign a copy from signed to
// until that Verify accepts.
func checkSigner(key *ecdsa.PrivateKey, chain []*x509.Certificate, signed, until time.Time) error {
	if len(chain) == 0 {
		return errors.New("mdoc: no certificate chain")
	}
	if key == nil || key.Curve != elliptic.P256() || key.X == nil || key.Y == nil || key.D == nil {
		return errors.New("mdoc: the signing key must be a P-256 key (ES256)")
	}
	if !privateMatchesPublic(key) {
		return errors.New("mdoc: the signing key's private part does not belong to its public part")
	}
	if leafKey, ok := chain[0].PublicKey.(*ecdsa.PublicKey); !ok || !leafKey.Equal(&key.PublicKey) {
		return errors.New("mdoc: the signing key is not the key of the chain's leaf")
	}
	if chain[0].IsCA || chain[0].KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return errors.New("mdoc: the signing certificate must be an end entity with the digitalSignature key usage")
	}
	// x5chain is ordered: each certificate is signed by the next.
	for i := 0; i+1 < len(chain); i++ {
		if err := chain[i].CheckSignatureFrom(chain[i+1]); err != nil {
			return fmt.Errorf("mdoc: certificate %d of the chain is not signed by the next: %w", i, err)
		}
		if !bytes.Equal(chain[i].RawIssuer, chain[i+1].RawSubject) {
			return fmt.Errorf("mdoc: certificate %d of the chain names another issuer than the next", i)
		}
		if !x5c.AllowsEKU(chain[i+1], DocumentSignerEKU) {
			return fmt.Errorf("mdoc: certificate %d of the chain restricts its extended key usage to other purposes", i+1)
		}
		if signed.Before(chain[i+1].NotBefore) || until.After(chain[i+1].NotAfter) {
			return fmt.Errorf("mdoc: certificate %d of the chain is not valid from signed to validUntil", i+1)
		}
	}
	// The constraints of the supplied path, such as unhandled critical
	// extensions and path lengths, as Verify will meet them.
	if err := checkSuppliedPath(chain, signed); err != nil {
		return err
	}
	// With the IACA itself at the end, its country and province bind the
	// signer as Verify will check.
	if top := chain[len(chain)-1]; len(chain) > 1 && x5c.SelfSigned(top) {
		if err := signerNamesItsIACA(chain); err != nil {
			return err
		}
	}
	// Verify refuses these whatever the trust anchors are.
	if x5c.SelfSigned(chain[0]) {
		return errors.New("mdoc: the signing certificate must not be self-signed")
	}
	if len(chain[0].Subject.Country) == 0 {
		return errors.New("mdoc: the signing certificate must name a countryName")
	}
	if !x5c.AllowsEKU(chain[0], DocumentSignerEKU) {
		return errors.New("mdoc: the signing certificate's extended key usage leaves out the mdoc document signer")
	}
	if signed.Before(chain[0].NotBefore) || until.After(chain[0].NotAfter) {
		return errors.New("mdoc: signed and validUntil must lie within the validity of the signing certificate")
	}
	return nil
}

// encodeItems encodes the items as IssuerSignedItemBytes, each with a fresh
// random and a digestID unique in its namespace, and returns their digests.
func encodeItems(items []Item) (map[string][]cbor.Tag, map[string]map[uint64][]byte, error) {
	nameSpaces := map[string][]cbor.Tag{}
	digests := map[string]map[uint64][]byte{}
	seen := map[[2]string]bool{}
	for _, it := range items {
		if it.NameSpace == "" || it.ID == "" {
			return nil, nil, errors.New("mdoc: an item needs a namespace and an identifier")
		}
		if seen[[2]string{it.NameSpace, it.ID}] {
			return nil, nil, fmt.Errorf("mdoc: item %s/%s appears twice", it.NameSpace, it.ID)
		}
		seen[[2]string{it.NameSpace, it.ID}] = true
		random := make([]byte, randomSize)
		if _, err := rand.Read(random); err != nil {
			return nil, nil, err
		}
		if digests[it.NameSpace] == nil {
			digests[it.NameSpace] = map[uint64][]byte{}
		}
		id, err := randomDigestID(digests[it.NameSpace])
		if err != nil {
			return nil, nil, err
		}
		if err := checkValue(it.Value, 0); err != nil {
			return nil, nil, fmt.Errorf("mdoc: item %s/%s: %w", it.NameSpace, it.ID, err)
		}
		raw, err := encMode.Marshal(issuerSignedItem{DigestID: id, Random: random, ElementIdentifier: it.ID, ElementValue: it.Value})
		if err != nil {
			return nil, nil, fmt.Errorf("mdoc: item %s/%s: %w", it.NameSpace, it.ID, err)
		}
		// Decoding checks what encoding does not, such as valid UTF-8.
		var check any
		if err := decMode.Unmarshal(raw, &check); err != nil || !utf8.ValidString(it.NameSpace) {
			return nil, nil, fmt.Errorf("mdoc: item %s/%s is not valid CBOR text", it.NameSpace, it.ID)
		}
		tagged := cbor.Tag{Number: tagEncodedCBOR, Content: raw}
		digest, err := digestOf(tagged)
		if err != nil {
			return nil, nil, err
		}
		digests[it.NameSpace][id] = digest
		nameSpaces[it.NameSpace] = append(nameSpaces[it.NameSpace], tagged)
	}
	return nameSpaces, digests, nil
}

// randomDigestID draws a digestID below 2^31 that the namespace does not
// use yet: random, so the same element does not have the same digestID in
// every copy.
func randomDigestID(used map[uint64][]byte) (uint64, error) {
	for {
		n, err := rand.Int(rand.Reader, big.NewInt(maxDigestID))
		if err != nil {
			return 0, fmt.Errorf("mdoc: digestID: %w", err)
		}
		if _, taken := used[n.Uint64()]; !taken {
			return n.Uint64(), nil
		}
	}
}

// digestOf is the SHA-256 digest of an IssuerSignedItemBytes: of the
// encoding of the tag 24 with its byte string.
func digestOf(item cbor.Tag) ([]byte, error) {
	raw, err := encMode.Marshal(item)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	return sum[:], nil
}

// signMSO signs the MSO, wrapped as MobileSecurityObjectBytes, in an
// untagged COSE_Sign1.
func signMSO(m mso, key *ecdsa.PrivateKey, chain []*x509.Certificate, x5u string) (cbor.RawMessage, error) {
	raw, err := encMode.Marshal(m)
	if err != nil {
		return nil, err
	}
	payload, err := encMode.Marshal(cbor.Tag{Number: tagEncodedCBOR, Content: raw})
	if err != nil {
		return nil, err
	}
	signer, err := cose.NewSigner(cose.AlgorithmES256, key)
	if err != nil {
		return nil, fmt.Errorf("mdoc: %w", err)
	}
	var x5chain any
	if len(chain) == 1 {
		x5chain = chain[0].Raw
	} else {
		certs := make([]any, len(chain))
		for i, c := range chain {
			certs[i] = c.Raw
		}
		x5chain = certs
	}
	protected := cose.ProtectedHeader{cose.HeaderLabelAlgorithm: cose.AlgorithmES256, cose.HeaderLabelX5T: x5t(chain[0])}
	if x5u != "" {
		protected[cose.HeaderLabelX5U] = x5u
	}
	msg := cose.UntaggedSign1Message{
		Headers: cose.Headers{
			Protected:   protected,
			Unprotected: cose.UnprotectedHeader{cose.HeaderLabelX5Chain: x5chain},
		},
		Payload: payload,
	}
	if err := msg.Sign(rand.Reader, nil, signer); err != nil {
		return nil, fmt.Errorf("mdoc: %w", err)
	}
	return msg.MarshalCBOR()
}

// DocumentSignerEKU is the extended key usage of an mdoc document signer
// (ISO/IEC 18013-5 Annex B, id-mdl-kp-mdlDS).
var DocumentSignerEKU = asn1.ObjectIdentifier{1, 0, 18013, 5, 1, 2}

// privateMatchesPublic reports whether key's public point is the one its
// private scalar gives.
func privateMatchesPublic(key *ecdsa.PrivateKey) bool {
	priv, err := key.ECDH()
	if err != nil {
		return false
	}
	pub, err := key.PublicKey.ECDH()
	return err == nil && priv.PublicKey().Equal(pub)
}

// httpsURI reports whether s is an https URI with a host, as a status
// list reference and an x5u need to be resolvable
// (draft-ietf-oauth-status-list section 6.3, RFC 9360, RFC 3986).
func httpsURI(s string) bool {
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '%':
			if i+2 >= len(s) || !isHex(s[i+1]) || !isHex(s[i+2]) {
				return false
			}
		case !strings.ContainsRune(uriChars, rune(c)):
			return false
		}
	}
	// Brackets only enclose an IP literal in the authority, and there is
	// one fragment at most.
	_, afterScheme, ok := strings.Cut(s, "://")
	if !ok || strings.Count(s, "#") > 1 {
		return false
	}
	authority, rest := afterScheme, ""
	if end := strings.IndexAny(afterScheme, "/?#"); end >= 0 {
		authority, rest = afterScheme[:end], afterScheme[end:]
	}
	if strings.ContainsAny(rest, "[]") || !validAuthority(authority) {
		return false
	}
	u, err := url.Parse(s)
	// https: the status list fetchers of the demo refuse other schemes.
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.Opaque == ""
}

// validAuthority checks [userinfo "@"] host [":" port] of RFC 3986
// section 3.2: one "@" at most, no brackets in the userinfo, and brackets in
// the host only around an IP literal.
func validAuthority(a string) bool {
	if strings.Count(a, "@") > 1 {
		return false
	}
	userinfo, host, found := strings.Cut(a, "@")
	if !found {
		userinfo, host = "", a
	}
	if strings.ContainsAny(userinfo, "[]") {
		return false
	}
	port := ""
	if strings.HasPrefix(host, "[") {
		end := strings.IndexByte(host, ']')
		if end < 2 || strings.ContainsAny(host[1:end], "[") {
			return false
		}
		host, port = host[:end+1], host[end+1:]
		if port != "" && port[0] != ':' {
			return false
		}
	} else if i := strings.IndexByte(host, ':'); i >= 0 {
		host, port = host[:i], host[i:]
	}
	// A reg-name host has no colon or bracket; a port is digits.
	if !strings.HasPrefix(host, "[") && strings.ContainsAny(host, ":[]") {
		return false
	}
	port = strings.TrimPrefix(port, ":")
	if port == "" {
		return true
	}
	n, err := strconv.Atoi(port)
	return err == nil && strings.Trim(port, "0123456789") == "" && n >= 1 && n <= 65535
}

// uriChars are the characters RFC 3986 allows in a URI besides a percent
// escape: unreserved, gen-delims and sub-delims.
const uriChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~:/?#[]@!$&'()*+,;="

func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

// seconds is t in UTC, truncated to whole seconds as a tdate holds it.
func seconds(t time.Time) time.Time { return t.UTC().Truncate(time.Second) }

// x5t is the COSE_CertHash of cert with SHA-256 (RFC 9360 section 2):
// [-16, hash].
func x5t(cert *x509.Certificate) []any {
	sum := sha256.Sum256(cert.Raw)
	return []any{int64(coseSHA256), sum[:]}
}

// tdate is a date-time in UTC without fractional seconds, as tag 0.
func tdate(t time.Time) cbor.Tag {
	return cbor.Tag{Number: tagDateTime, Content: seconds(t).Format(time.RFC3339)}
}

// encodeDeviceKey encodes a P-256 public key as a COSE_Key of type EC2.
func encodeDeviceKey(k *ecdsa.PublicKey) (cbor.RawMessage, error) {
	pub, err := k.ECDH()
	if err != nil {
		return nil, fmt.Errorf("mdoc: device key: %w", err)
	}
	b := pub.Bytes() // 0x04 || x || y
	return encMode.Marshal(map[int]any{
		coseKeyKty: coseKtyEC2,
		coseKeyCrv: coseCrvP256,
		coseKeyX:   b[1 : 1+p256CoordLen],
		coseKeyY:   b[1+p256CoordLen:],
	})
}
