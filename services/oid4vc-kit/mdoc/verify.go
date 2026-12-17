package mdoc

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"maps"
	"math"
	"regexp"
	"slices"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/veraison/go-cose"

	"gbo-demo/oid4vc-kit/statuslist"
	"gbo-demo/oid4vc-kit/x5c"
)

// Verified is a verified IssuerSigned structure.
type Verified struct {
	DocType string
	// Items are the values of the items present, per namespace and
	// identifier. A full-date comes back as FullDate.
	Items map[string]map[string]any
	// DeviceKey is the holder key the copy is bound to.
	DeviceKey *ecdsa.PublicKey
	// Signed, ValidFrom and ValidUntil are the MSO's validityInfo.
	Signed, ValidFrom, ValidUntil time.Time
	// Expired is a copy past its ValidUntil, which only
	// VerifyDeviceResponse returns: a verifier that records presentations
	// reports it, any other refuses it.
	Expired bool
	// Status is the copy's status list entry, nil when the MSO has none.
	Status *statuslist.Reference
	// StatusCertificate, when the issuer names one in status_list, is the
	// certificate a caller must use as the trust anchor of the status list
	// token (EAA-6.2.10.1-06.1.1); without it the anchor is the one that
	// signed the signer's certificate (EAA-6.2.10.1-06.2.1).
	StatusCertificate *x509.Certificate
	// StatusMechanisms names the members of the MSO's status, sorted,
	// such as status_list and identifier_list. Only status_list is read:
	// a caller that requires a status it can check refuses a copy whose
	// Status is nil while this is not empty.
	StatusMechanisms []string
	// Signer is the certificate that signed the MSO, and SignerIssuer the
	// CA that issued it in the verified path: the trust anchor of the
	// status list when the MSO names no certificate for it
	// (EAA-6.2.10.1-06.2.1).
	Signer       *x509.Certificate
	SignerIssuer *x509.Certificate
	// Anchor names the anchor set that accepted the signer's chain.
	Anchor string
	// SignerBound reports whether the signature covers the signer's
	// certificate (x5chain in the protected header, or a protected x5t),
	// not only its key. mdoc issuers commonly send neither, so Verify
	// accepts that; then another trusted certificate for the same key
	// would verify too, and Signer and Anchor are that certificate's.
	SignerBound bool
}

// rawIssuerSigned keeps every item as received, for its digest.
type rawIssuerSigned struct {
	NameSpaces map[string][]cbor.RawMessage `cbor:"nameSpaces"`
	IssuerAuth cbor.RawMessage              `cbor:"issuerAuth"`
}

// Verify checks an IssuerSigned structure of docType at time now: the
// COSE_Sign1 over the MSO with ES256 by the leaf of its x5chain, the chain
// against anchors (with eku on the leaf when eku is non-empty), the MSO's
// version, digest algorithm, docType and validity, and the digest of every
// item present. An item whose digest the MSO does not hold is refused; a
// digest without an item is an element the holder did not disclose.
func Verify(raw []byte, docType string, anchors []x5c.Anchors, now time.Time, eku asn1.ObjectIdentifier) (Verified, error) {
	return verify(raw, docType, anchors, now, eku, false)
}

// verify is Verify; with allowExpired a copy past its validUntil is
// returned with Expired set instead of refused.
func verify(raw []byte, docType string, anchors []x5c.Anchors, now time.Time, eku asn1.ObjectIdentifier, allowExpired bool) (Verified, error) {
	is, err := parseIssuerSigned(raw)
	if err != nil {
		return Verified{}, err
	}
	var issuerCA *x509.Certificate
	m, signer, anchor, bound, err := verifyIssuerAuth(is.IssuerAuth, anchors, now, eku, &issuerCA)
	if err != nil {
		return Verified{}, err
	}
	v := Verified{DocType: m.DocType, Signer: signer, SignerIssuer: issuerCA, Anchor: anchor, SignerBound: bound, Items: map[string]map[string]any{}}
	if m.Version != msoVersion || m.DigestAlgorithm != digestAlgorithm {
		return Verified{}, fmt.Errorf("mdoc: MSO version %q or digest algorithm %q not supported", m.Version, m.DigestAlgorithm)
	}
	if m.DocType == "" || m.DocType != docType {
		return Verified{}, fmt.Errorf("mdoc: docType is %q, not %q", m.DocType, docType)
	}
	if err := v.validity(m.ValidityInfo, now, allowExpired); err != nil {
		return Verified{}, err
	}
	if v.Signed.Before(signer.NotBefore) || v.Signed.After(signer.NotAfter) || v.ValidUntil.After(signer.NotAfter) {
		return Verified{}, errors.New("mdoc: signed and validUntil must lie within the validity of the signing certificate")
	}
	if v.DeviceKey, err = decodeDeviceKey(m.DeviceKeyInfo.DeviceKey); err != nil {
		return Verified{}, err
	}
	if m.Status != nil && m.Status.StatusList != nil {
		sl := m.Status.StatusList
		if !httpsURI(sl.URI) || sl.Index == nil || *sl.Index > uint64(maxIndex) {
			return Verified{}, errors.New("mdoc: the status list reference needs a uri and an index")
		}
		v.Status = &statuslist.Reference{URI: sl.URI, Index: int(*sl.Index)}
		if sl.Certificate != nil {
			if v.StatusCertificate, err = x509.ParseCertificate(sl.Certificate); err != nil {
				return Verified{}, fmt.Errorf("mdoc: the status_list certificate: %w", err)
			}
		}
	}
	if m.Status != nil {
		v.StatusMechanisms = m.Status.Mechanisms
	}
	for _, ns := range slices.Sorted(maps.Keys(is.NameSpaces)) {
		if len(m.ValueDigests[ns]) == 0 || len(is.NameSpaces[ns]) == 0 {
			return Verified{}, fmt.Errorf("mdoc: namespace %s has no signed items", ns)
		}
		values, err := checkItems(ns, is.NameSpaces[ns], m.ValueDigests[ns])
		if err != nil {
			return Verified{}, err
		}
		v.Items[ns] = values
	}
	if err := CheckIssuingAuthority(v.Items, signer); err != nil {
		return Verified{}, err
	}
	return v, nil
}

// issuingAuthorityNameSpaces are the namespaces whose issuing_country and
// issuing_jurisdiction name the issuing authority: mDL, ISO 23220 and the
// PID.
var issuingAuthorityNameSpaces = []string{"org.iso.18013.5.1", "org.iso.23220.1", "eu.europa.ec.eudi.pid.1"}

// CheckIssuingAuthority checks an issuing_country against the document
// signer's countryName and, when the signer names one, an
// issuing_jurisdiction against its stateOrProvinceName, in the namespaces
// of mDL, ISO 23220 and the PID. Issue and Verify apply it; an issuer can
// apply it to its data before it offers them.
func CheckIssuingAuthority(items map[string]map[string]any, signer *x509.Certificate) error {
	for _, ns := range issuingAuthorityNameSpaces {
		if c, ok := items[ns]["issuing_country"]; ok {
			if s, isText := c.(string); !isText || !slices.Contains(signer.Subject.Country, s) {
				return fmt.Errorf("mdoc: %s issuing_country is not the document signer's countryName", ns)
			}
		}
		if j, ok := items[ns]["issuing_jurisdiction"]; ok && len(signer.Subject.Province) > 0 {
			if s, isText := j.(string); !isText || !slices.Contains(signer.Subject.Province, s) {
				return fmt.Errorf("mdoc: %s issuing_jurisdiction is not the document signer's stateOrProvinceName", ns)
			}
		}
	}
	return nil
}

// maxIndex bounds a status index to what an int holds on every platform.
const maxIndex = 1<<31 - 1

// parseIssuerSigned decodes IssuerSigned and checks its structure: a map,
// without the self-described tag, with nameSpaces left out or a non-empty
// map of arrays under text keys.
func parseIssuerSigned(raw []byte) (rawIssuerSigned, error) {
	// The decoder drops tag 55799 silently; outside the signed and hashed
	// bytes it would change what is hashed without changing the digest.
	if err := noSelfDescribedTag(raw); err != nil {
		return rawIssuerSigned{}, err
	}
	if majorType(raw) != cborMap {
		return rawIssuerSigned{}, errors.New("mdoc: issuerSigned must be a map")
	}
	var top map[string]cbor.RawMessage
	if err := decMode.Unmarshal(raw, &top); err != nil {
		return rawIssuerSigned{}, fmt.Errorf("mdoc: issuerSigned: %w", err)
	}
	is := rawIssuerSigned{IssuerAuth: top["issuerAuth"]}
	// nameSpaces may be left out when nothing is disclosed; present, it is
	// a non-empty map of arrays under text keys.
	if ns, present := top["nameSpaces"]; present {
		if majorType(ns) != cborMap {
			return rawIssuerSigned{}, errors.New("mdoc: nameSpaces is present but not a non-empty map")
		}
		if err := decMode.Unmarshal(ns, &is.NameSpaces); err != nil {
			return rawIssuerSigned{}, fmt.Errorf("mdoc: nameSpaces: %w", err)
		}
		if len(is.NameSpaces) == 0 {
			return rawIssuerSigned{}, errors.New("mdoc: nameSpaces is present but not a non-empty map")
		}
		// The typed decode drops tags around keys and arrays.
		var generic map[any]any
		if err := decMode.Unmarshal(ns, &generic); err != nil || !textKeys(generic) {
			return rawIssuerSigned{}, errors.New("mdoc: a namespace must be a text string")
		}
		for _, items := range generic {
			if _, ok := items.([]any); !ok {
				return rawIssuerSigned{}, errors.New("mdoc: the items of a namespace must be an array")
			}
		}
	}
	return is, nil
}

// verifyIssuerAuth verifies the COSE_Sign1, tagged or not, and returns the
// MSO it carries and the certificate that signed it.
func verifyIssuerAuth(raw []byte, anchors []x5c.Anchors, now time.Time, eku asn1.ObjectIdentifier, issuerCA **x509.Certificate) (mso, *x509.Certificate, string, bool, error) {
	var msg cose.Sign1Message
	if err := msg.UnmarshalCBOR(raw); err != nil {
		var untagged cose.UntaggedSign1Message
		if err := untagged.UnmarshalCBOR(raw); err != nil {
			return mso{}, nil, "", false, fmt.Errorf("mdoc: issuerAuth: %w", err)
		}
		msg = cose.Sign1Message(untagged)
	}
	if alg, err := msg.Headers.Protected.Algorithm(); err != nil || alg != cose.AlgorithmES256 {
		return mso{}, nil, "", false, errors.New("mdoc: issuerAuth must be signed with ES256")
	}
	if err := checkCritical(msg.Headers.Protected); err != nil {
		return mso{}, nil, "", false, err
	}
	chain, err := x5chain(msg.Headers)
	if err != nil {
		return mso{}, nil, "", false, err
	}
	if err := checkX5T(msg.Headers.Protected, chain[0]); err != nil {
		return mso{}, nil, "", false, err
	}
	leaf, anchor, err := x5c.VerifyChainWith(chain, anchors, now, eku, func(path []*x509.Certificate) error {
		if err := documentSignerPath(path); err != nil {
			return err
		}
		*issuerCA = path[1]
		return nil
	})
	if err != nil {
		return mso{}, nil, "", false, err
	}
	if !x5c.AllowsEKU(leaf, DocumentSignerEKU) {
		return mso{}, nil, "", false, errors.New("mdoc: the signing certificate's extended key usage leaves out the mdoc document signer")
	}
	// ES256 with P-256, as Issue signs: COSE would also allow another curve
	// under -7.
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return mso{}, nil, "", false, errors.New("mdoc: the signing certificate must have a P-256 key")
	}
	verifier, err := cose.NewVerifier(cose.AlgorithmES256, pub)
	if err != nil {
		return mso{}, nil, "", false, fmt.Errorf("mdoc: %w", err)
	}
	if err := msg.Verify(nil, verifier); err != nil {
		return mso{}, nil, "", false, errors.New("mdoc: issuerAuth signature does not verify")
	}
	if err := noSelfDescribedTag(msg.Payload); err != nil {
		return mso{}, nil, "", false, err
	}
	var wrapped cbor.Tag
	if err := decMode.Unmarshal(msg.Payload, &wrapped); err != nil || wrapped.Number != tagEncodedCBOR {
		return mso{}, nil, "", false, errors.New("mdoc: the payload must be MobileSecurityObjectBytes")
	}
	inner, ok := wrapped.Content.([]byte)
	if !ok || majorType(inner) != cborMap {
		return mso{}, nil, "", false, errors.New("mdoc: the payload must be MobileSecurityObjectBytes")
	}
	if err := noSelfDescribedTag(inner); err != nil {
		return mso{}, nil, "", false, err
	}
	var m mso
	if err := decMode.Unmarshal(inner, &m); err != nil {
		return mso{}, nil, "", false, fmt.Errorf("mdoc: MSO: %w", err)
	}
	mechanisms, err := checkMSOTypes(inner)
	if err != nil {
		return mso{}, nil, "", false, err
	}
	if m.Status != nil {
		m.Status.Mechanisms = mechanisms
	}
	if err := checkDigestTable(m.ValueDigests); err != nil {
		return mso{}, nil, "", false, err
	}
	// The certificate itself is signed when x5chain is protected or a
	// protected x5t names it; otherwise only its key is.
	_, protectedChain := msg.Headers.Protected[cose.HeaderLabelX5Chain]
	_, thumbprint := msg.Headers.Protected[cose.HeaderLabelX5T]
	return m, leaf, anchor, protectedChain || thumbprint, nil
}

// understood are the protected header labels this verifier processes; a
// crit header may name only these (RFC 9052 section 3.1).
var understood = map[int64]bool{cose.HeaderLabelAlgorithm: true, cose.HeaderLabelX5Chain: true, cose.HeaderLabelX5T: true}

// checkCritical refuses a crit header that names a label not processed.
func checkCritical(h cose.ProtectedHeader) error {
	crit, err := h.Critical()
	if err != nil {
		return fmt.Errorf("mdoc: issuerAuth: %w", err)
	}
	for _, label := range crit {
		n, ok := label.(int64)
		if !ok || !understood[n] {
			return fmt.Errorf("mdoc: issuerAuth: critical header %v is not supported", label)
		}
	}
	return nil
}

// checkX5T checks a protected x5t against the leaf of the chain: it binds
// the unprotected x5chain to the signature (RFC 9360 section 2). Only
// SHA-256 is accepted. Without x5t the chain is taken as it comes: mdoc
// issuers put x5chain in the unprotected header without x5t, so requiring
// one would refuse their credentials. The signature still binds the key;
// what is left open is another trusted certificate for the same key.
func checkX5T(h cose.ProtectedHeader, leaf *x509.Certificate) error {
	value, ok := h[cose.HeaderLabelX5T]
	if !ok {
		return nil
	}
	hash, ok := value.([]any)
	if !ok || len(hash) != 2 {
		return errors.New("mdoc: x5t must be [alg, hash]")
	}
	alg, okAlg := hash[0].(int64)
	sum, okSum := hash[1].([]byte)
	want := x5t(leaf)
	if !okAlg || !okSum || alg != want[0] || !bytes.Equal(sum, want[1].([]byte)) {
		return errors.New("mdoc: x5t does not match the signing certificate")
	}
	return nil
}

// checkMSOTypes checks the CBOR types of the MSO fields that the typed
// decoding would convert: the digest table holds byte strings under
// unsigned digestIDs, and a status is a map whose status_list is a map with
// an unsigned idx (draft-ietf-oauth-status-list section 6.3).
func checkMSOTypes(inner []byte) ([]string, error) {
	var generic map[string]any
	if err := decMode.Unmarshal(inner, &generic); err != nil {
		return nil, fmt.Errorf("mdoc: MSO: %w", err)
	}
	for _, f := range []string{"version", "digestAlgorithm", "docType"} {
		if _, ok := generic[f].(string); !ok {
			return nil, fmt.Errorf("mdoc: the MSO's %s must be a text string", f)
		}
	}
	for _, f := range []string{"deviceKeyInfo", "validityInfo"} {
		if _, ok := generic[f].(map[any]any); !ok {
			return nil, fmt.Errorf("mdoc: the MSO's %s must be a map", f)
		}
	}
	// null and undefined decode like an absent expectedUpdate.
	if u, present := generic["validityInfo"].(map[any]any)["expectedUpdate"]; present && u == nil {
		return nil, errors.New("mdoc: expectedUpdate is present but not a tdate")
	}
	if err := checkDeviceKeyInfo(generic["deviceKeyInfo"].(map[any]any)); err != nil {
		return nil, err
	}
	table, ok := generic["valueDigests"].(map[any]any)
	if !ok {
		return nil, errors.New("mdoc: the MSO's valueDigests must be a map")
	}
	if !textKeys(table) {
		return nil, errors.New("mdoc: a namespace in valueDigests must be a text string")
	}
	for _, ids := range table {
		digests, ok := ids.(map[any]any)
		if !ok {
			return nil, errors.New("mdoc: the MSO's digests of a namespace must be a map")
		}
		for id, d := range digests {
			_, uintID := id.(uint64)
			_, bytes := d.([]byte)
			if !uintID || !bytes {
				return nil, errors.New("mdoc: an MSO digest must be a byte string under an unsigned digestID")
			}
		}
	}
	status, present := generic["status"]
	if !present {
		return nil, nil
	}
	sm, ok := status.(map[any]any)
	if !ok {
		return nil, errors.New("mdoc: the MSO's status must be a map")
	}
	// Other mechanisms and future members are allowed (EAA-6.2.10.1-17);
	// so are members of status_list other than idx and uri, such as the
	// certificate of EAA-6.2.10.1-06.
	if !textKeys(sm) {
		return nil, errors.New("mdoc: a status mechanism must be a text string")
	}
	// A present status names at least one mechanism
	// (draft-ietf-oauth-status-list section 6.3).
	if len(sm) == 0 {
		return nil, errors.New("mdoc: the MSO's status names no mechanism")
	}
	mechanisms := make([]string, 0, len(sm))
	for k := range sm {
		mechanisms = append(mechanisms, k.(string))
	}
	slices.Sort(mechanisms)
	if list, present := sm["status_list"]; present {
		lm, ok := list.(map[any]any)
		if !ok {
			return nil, errors.New("mdoc: status_list must be a map")
		}
		if idx, present := lm["idx"]; present {
			if _, ok := idx.(uint64); !ok {
				return nil, errors.New("mdoc: the status idx must be an unsigned integer")
			}
		}
		if uri, present := lm["uri"]; present {
			if _, ok := uri.(string); !ok {
				return nil, errors.New("mdoc: the status uri must be a text string")
			}
		}
		if c, present := lm["certificate"]; present {
			if _, ok := c.([]byte); !ok {
				return nil, errors.New("mdoc: the status_list certificate must be a byte string")
			}
		}
	}
	return mechanisms, nil
}

// checkDeviceKeyInfo checks the optional members of deviceKeyInfo:
// keyAuthorizations, and keyInfo, a map with integer keys whose values are
// left to the application.
func checkDeviceKeyInfo(info map[any]any) error {
	if err := checkKeyAuthorizations(info); err != nil {
		return err
	}
	ki, present := info["keyInfo"]
	if !present {
		return nil
	}
	m, ok := ki.(map[any]any)
	if !ok {
		return errors.New("mdoc: keyInfo must be a map")
	}
	for k := range m {
		switch k.(type) {
		case int64, uint64:
		default:
			return errors.New("mdoc: keyInfo keys must be integers")
		}
	}
	return nil
}

// checkKeyAuthorizations checks the optional keyAuthorizations of
// deviceKeyInfo: a non-empty map with nameSpaces, a non-empty array of
// namespaces, and dataElements, a non-empty map of namespace to a
// non-empty array of identifiers, with no namespace in both.
func checkKeyAuthorizations(info map[any]any) error {
	raw, present := info["keyAuthorizations"]
	if !present {
		return nil
	}
	malformed := errors.New("mdoc: keyAuthorizations is malformed")
	ka, ok := raw.(map[any]any)
	if !ok || len(ka) == 0 {
		return malformed
	}
	whole := map[string]bool{}
	for k, v := range ka {
		switch k {
		case "nameSpaces":
			list, ok := v.([]any)
			if !ok || len(list) == 0 {
				return malformed
			}
			for _, ns := range list {
				s, ok := ns.(string)
				if !ok {
					return malformed
				}
				whole[s] = true
			}
		case "dataElements":
		default:
			return malformed
		}
	}
	if de, present := ka["dataElements"]; present {
		m, ok := de.(map[any]any)
		if !ok || len(m) == 0 || !textKeys(m) {
			return malformed
		}
		for ns, ids := range m {
			list, ok := ids.([]any)
			if !ok || len(list) == 0 || whole[ns.(string)] {
				return malformed
			}
			for _, id := range list {
				if _, ok := id.(string); !ok {
					return malformed
				}
			}
		}
	}
	return nil
}

// documentSignerPath checks a verified path: no CA in it restricts its
// extended key usage to other purposes than signing mdocs, whether or not
// the caller requires the EKU of the leaf, and the signer names its IACA.
func documentSignerPath(path []*x509.Certificate) error {
	// A signer that is itself in the anchor set would be its own IACA.
	if len(path) < 2 {
		return errors.New("mdoc: the document signer must chain to an IACA other than itself")
	}
	for _, ca := range path[1:] {
		if !x5c.AllowsEKU(ca, DocumentSignerEKU) {
			return errors.New("mdoc: a CA in the path restricts its extended key usage to other purposes")
		}
	}
	return signerNamesItsIACA(path)
}

// signerNamesItsIACA checks that the document signer names the country of
// the IACA at the root of its path and, when both name one, its state or
// province (ISO/IEC 18013-5 section 9.3.3, as mdoc verifiers apply it).
func signerNamesItsIACA(path []*x509.Certificate) error {
	leaf, iaca := path[0], path[len(path)-1]
	if len(iaca.Subject.Country) == 0 || !slices.Equal(iaca.Subject.Country, leaf.Subject.Country) {
		return fmt.Errorf("mdoc: the document signer's countryName %v differs from its IACA's %v", leaf.Subject.Country, iaca.Subject.Country)
	}
	// An IACA scoped to a state or province scopes its signers too: a
	// signer without one would leave issuing_jurisdiction unchecked.
	if len(iaca.Subject.Province) > 0 && !slices.Equal(iaca.Subject.Province, leaf.Subject.Province) {
		return fmt.Errorf("mdoc: the document signer's stateOrProvinceName %v differs from its IACA's %v", leaf.Subject.Province, iaca.Subject.Province)
	}
	return nil
}

// textKeys reports whether every key of m is a CBOR text string.
func textKeys(m map[any]any) bool {
	for k := range m {
		if _, ok := k.(string); !ok {
			return false
		}
	}
	return true
}

// noSelfDescribedTag refuses tag 55799 anywhere in the structure of raw;
// byte strings, such as the hashed items and the signed MSO, are not
// entered.
func noSelfDescribedTag(raw []byte) error {
	rest, err := walkCBOR(raw, 0)
	if err != nil {
		return err
	}
	if len(rest) != 0 {
		return errors.New("mdoc: trailing bytes after a CBOR data item")
	}
	return nil
}

// walkCBOR skips one CBOR data item (RFC 8949) and returns what follows.
func walkCBOR(b []byte, depth int) ([]byte, error) {
	malformed := errors.New("mdoc: malformed CBOR")
	if depth > 32 || len(b) == 0 {
		return nil, malformed
	}
	major, ai := b[0]>>5, b[0]&0x1f
	b = b[1:]
	var arg uint64
	switch {
	case ai < 24:
		arg = uint64(ai)
	case ai <= 27:
		n := 1 << (ai - 24)
		if len(b) < n {
			return nil, malformed
		}
		for _, c := range b[:n] {
			arg = arg<<8 | uint64(c)
		}
		b = b[n:]
	case ai == 31 && major >= 2 && major <= 5:
		for {
			if len(b) == 0 {
				return nil, malformed
			}
			if b[0] == 0xff {
				return b[1:], nil
			}
			var err error
			if b, err = walkCBOR(b, depth+1); err != nil {
				return nil, err
			}
		}
	default:
		return nil, malformed
	}
	switch major {
	case 2, 3:
		if arg > uint64(len(b)) {
			return nil, malformed
		}
		return b[arg:], nil
	case 4, 5:
		n := arg
		if major == 5 {
			n *= 2
		}
		if n > uint64(len(b)) {
			return nil, malformed
		}
		for range n {
			var err error
			if b, err = walkCBOR(b, depth+1); err != nil {
				return nil, err
			}
		}
		return b, nil
	case 6:
		if arg == 55799 {
			return nil, errors.New("mdoc: the self-described CBOR tag is not accepted")
		}
		return walkCBOR(b, depth+1)
	default:
		return b, nil
	}
}

// checkDigestTable checks the MSO's valueDigests whatever is disclosed: at
// least one namespace, each with digests, digestIDs below 2^31 and SHA-256
// digests.
func checkDigestTable(digests map[string]map[uint64][]byte) error {
	if len(digests) == 0 {
		return errors.New("mdoc: the MSO has no valueDigests")
	}
	for ns, ids := range digests {
		if ns == "" || len(ids) == 0 {
			return fmt.Errorf("mdoc: the MSO's valueDigests for %q are empty", ns)
		}
		for id, d := range ids {
			if id >= maxDigestID || len(d) != sha256.Size {
				return fmt.Errorf("mdoc: the MSO's digest %d in %s is malformed", id, ns)
			}
		}
	}
	return nil
}

// CBOR major types (RFC 8949 section 3.1).
const (
	cborUint  = 0
	cborBytes = 2
	cborText  = 3
	cborMap   = 5
)

// majorType is the major type of an encoded data item.
func majorType(raw cbor.RawMessage) int {
	if len(raw) == 0 {
		return -1
	}
	return int(raw[0] >> 5)
}

// x5chain reads the certificate chain from the protected or the
// unprotected header, not both: one certificate as a byte string, more as
// an array.
func x5chain(h cose.Headers) ([]*x509.Certificate, error) {
	protected, inProtected := h.Protected[cose.HeaderLabelX5Chain]
	value, ok := h.Unprotected[cose.HeaderLabelX5Chain]
	switch {
	case inProtected && ok:
		return nil, errors.New("mdoc: x5chain appears in both headers")
	case inProtected:
		value = protected
	case !ok:
		return nil, errors.New("mdoc: issuerAuth has no x5chain")
	}
	var ders [][]byte
	switch v := value.(type) {
	case []byte:
		ders = [][]byte{v}
	case []any:
		// One certificate is a byte string, an array holds two or more
		// (RFC 9360 section 2).
		if len(v) < 2 {
			return nil, errors.New("mdoc: an x5chain array holds at least two certificates")
		}
		for _, c := range v {
			der, ok := c.([]byte)
			if !ok {
				return nil, errors.New("mdoc: x5chain holds a value that is not a certificate")
			}
			ders = append(ders, der)
		}
	default:
		return nil, errors.New("mdoc: x5chain must be a certificate or an array of them")
	}
	if len(ders) == 0 {
		return nil, errors.New("mdoc: x5chain is empty")
	}
	chain := make([]*x509.Certificate, 0, len(ders))
	for _, der := range ders {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("mdoc: x5chain: %w", err)
		}
		chain = append(chain, c)
	}
	return chain, nil
}

// validity reads validityInfo and checks it at now.
func (v *Verified) validity(vi validityInfo, now time.Time, allowExpired bool) error {
	var err error
	if v.Signed, err = parseTdate(vi.Signed); err != nil {
		return fmt.Errorf("mdoc: signed: %w", err)
	}
	if v.ValidFrom, err = parseTdate(vi.ValidFrom); err != nil {
		return fmt.Errorf("mdoc: validFrom: %w", err)
	}
	if v.ValidUntil, err = parseTdate(vi.ValidUntil); err != nil {
		return fmt.Errorf("mdoc: validUntil: %w", err)
	}
	if vi.ExpectedUpdate != nil {
		if _, err := parseTdate(*vi.ExpectedUpdate); err != nil {
			return fmt.Errorf("mdoc: expectedUpdate: %w", err)
		}
	}
	switch {
	case v.Signed.After(v.ValidFrom):
		return errors.New("mdoc: signed is after validFrom")
	case !v.ValidFrom.Before(v.ValidUntil):
		return errors.New("mdoc: validFrom is not before validUntil")
	case now.Before(v.ValidFrom):
		return errors.New("mdoc: not valid yet")
	case now.After(v.ValidUntil) && allowExpired:
		v.Expired = true
	case now.After(v.ValidUntil):
		// Both ends of the validity are inclusive.
		return errors.New("mdoc: has expired")
	}
	return nil
}

func parseTdate(t cbor.Tag) (time.Time, error) {
	s, ok := t.Content.(string)
	if t.Number != tagDateTime || !ok {
		return time.Time{}, errors.New("not a tdate")
	}
	// UTC, whole seconds: YYYY-MM-DDThh:mm:ssZ.
	if !tdatePattern.MatchString(s) {
		return time.Time{}, errors.New("a tdate is UTC without fractions of seconds")
	}
	return time.Parse(time.RFC3339, s)
}

var tdatePattern = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`)

// checkItems checks each item of a namespace against the MSO's digests and
// returns the values by identifier.
func checkItems(ns string, items []cbor.RawMessage, digests map[uint64][]byte) (map[string]any, error) {
	values := map[string]any{}
	seen := map[uint64]bool{}
	for _, raw := range items {
		sum := sha256.Sum256(raw)
		var wrapped cbor.Tag
		if err := decMode.Unmarshal(raw, &wrapped); err != nil || wrapped.Number != tagEncodedCBOR {
			return nil, fmt.Errorf("mdoc: %s: an item must be IssuerSignedItemBytes", ns)
		}
		inner, ok := wrapped.Content.([]byte)
		if !ok || majorType(inner) != cborMap {
			return nil, fmt.Errorf("mdoc: %s: an item must be IssuerSignedItemBytes", ns)
		}
		if err := noSelfDescribedTag(inner); err != nil {
			return nil, err
		}
		var fields map[string]cbor.RawMessage
		if err := decMode.Unmarshal(inner, &fields); err != nil {
			return nil, fmt.Errorf("mdoc: %s: item: %w", ns, err)
		}
		for f, want := range map[string]int{"digestID": cborUint, "random": cborBytes, "elementIdentifier": cborText, "elementValue": -1} {
			raw, ok := fields[f]
			if !ok {
				return nil, fmt.Errorf("mdoc: %s: an item lacks %s", ns, f)
			}
			if want >= 0 && majorType(raw) != want {
				return nil, fmt.Errorf("mdoc: %s: an item's %s has the wrong type", ns, f)
			}
		}
		var it issuerSignedItem
		if err := decMode.Unmarshal(inner, &it); err != nil {
			return nil, fmt.Errorf("mdoc: %s: item: %w", ns, err)
		}
		if it.ElementIdentifier == "" {
			return nil, fmt.Errorf("mdoc: %s: an item has an empty elementIdentifier", ns)
		}
		want, ok := digests[it.DigestID]
		if !ok || !bytes.Equal(want, sum[:]) {
			return nil, fmt.Errorf("mdoc: %s/%s: the digest does not match the MSO", ns, it.ElementIdentifier)
		}
		if seen[it.DigestID] {
			return nil, fmt.Errorf("mdoc: %s: digestID %d appears twice", ns, it.DigestID)
		}
		seen[it.DigestID] = true
		if len(it.Random) < randomSize {
			return nil, fmt.Errorf("mdoc: %s/%s: the random is shorter than %d bytes", ns, it.ElementIdentifier, randomSize)
		}
		if _, dup := values[it.ElementIdentifier]; dup {
			return nil, fmt.Errorf("mdoc: %s/%s appears twice", ns, it.ElementIdentifier)
		}
		value, err := decodeValue(it.ElementValue)
		if err != nil {
			return nil, fmt.Errorf("mdoc: %s/%s: %w", ns, it.ElementIdentifier, err)
		}
		values[it.ElementIdentifier] = value
	}
	return values, nil
}

// decodeValue turns a full-date tag into FullDate and refuses a malformed
// one; other values stay as decoded.
func decodeValue(v any) (any, error) {
	switch x := v.(type) {
	case cbor.Tag:
		if x.Number != tagFullDate {
			return x, nil
		}
		s, ok := x.Content.(string)
		if !ok {
			return nil, errors.New("a full-date must be a text string")
		}
		t, err := time.Parse(time.DateOnly, s)
		if err != nil {
			// No value in an error: a verifier may record it.
			return nil, errors.New("the value is not a full-date (YYYY-MM-DD)")
		}
		d := FullDate{Year: t.Year(), Month: t.Month(), Day: t.Day()}
		if !d.valid() {
			return nil, errors.New("a full-date is outside the years 1 to 9999")
		}
		return d, nil
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			d, err := decodeValue(e)
			if err != nil {
				return nil, err
			}
			out[i] = d
		}
		return out, nil
	case map[any]any:
		out := make(map[any]any, len(x))
		for k, e := range x {
			d, err := decodeValue(e)
			if err != nil {
				return nil, err
			}
			out[k] = d
		}
		return out, nil
	default:
		return v, nil
	}
}

// deviceKeyForSignatures refuses a device key whose signed alg or key_ops
// (RFC 9052 section 7.1) rule out verifying an ES256 device signature.
func deviceKeyForSignatures(k map[int]any) error {
	if alg, ok := k[coseKeyAlg]; ok {
		// ESP256 (-9) is the fully specified name of ES256 on P-256.
		if n, isInt := alg.(int64); !isInt || !slices.Contains(DeviceSignatureAlgorithms, n) {
			return errors.New("mdoc: deviceKey is restricted to another algorithm than ES256 or ESP256")
		}
	}
	if ops, ok := k[coseKeyOps]; ok {
		list, isList := ops.([]any)
		if !isList {
			return errors.New("mdoc: deviceKey key_ops must be an array")
		}
		verify := false
		for _, op := range list {
			switch n := op.(type) {
			case uint64:
				verify = verify || n == coseKeyOpVerify
			case int64, string:
			default:
				return errors.New("mdoc: deviceKey key_ops holds a value that is not an integer or text string")
			}
		}
		if !verify {
			return errors.New("mdoc: deviceKey key_ops do not allow verifying signatures")
		}
	}
	return nil
}

// decodeDeviceKey reads a COSE_Key of type EC2 on P-256.
func decodeDeviceKey(raw cbor.RawMessage) (*ecdsa.PublicKey, error) {
	// COSE_Key labels are integers or text strings (RFC 9052 section 7);
	// the typed decoding below would coerce other types.
	var generic any
	if err := decMode.Unmarshal(raw, &generic); err != nil {
		return nil, fmt.Errorf("mdoc: deviceKey: %w", err)
	}
	labels, ok := generic.(map[any]any)
	if !ok {
		return nil, errors.New("mdoc: deviceKey must be a map")
	}
	for l := range labels {
		switch l.(type) {
		case int64, uint64, string:
		default:
			return nil, errors.New("mdoc: deviceKey has a label that is not an integer or text string")
		}
	}
	// The integer labels are the parameters read here; a text label is
	// allowed and left alone.
	k := map[int]any{}
	for l, v := range labels {
		switch n := l.(type) {
		case uint64:
			if n <= math.MaxInt32 {
				k[int(n)] = v
			}
		case int64:
			if n >= math.MinInt32 {
				k[int(n)] = v
			}
		}
	}
	for _, l := range []int{coseKeyKid, coseKeyBaseIV} {
		if v, present := k[l]; present {
			if _, ok := v.([]byte); !ok {
				return nil, fmt.Errorf("mdoc: deviceKey parameter %d must be a byte string", l)
			}
		}
	}
	if _, private := k[coseKeyD]; private {
		return nil, errors.New("mdoc: deviceKey holds a private key")
	}
	if err := deviceKeyForSignatures(k); err != nil {
		return nil, err
	}
	kty, _ := k[coseKeyKty].(uint64)
	crv, _ := k[coseKeyCrv].(uint64)
	x, _ := k[coseKeyX].([]byte)
	if kty != coseKtyEC2 || crv != coseCrvP256 || len(x) != p256CoordLen {
		return nil, errors.New("mdoc: deviceKey must be an EC2 key on P-256")
	}
	var point []byte
	switch y := k[coseKeyY].(type) {
	case []byte:
		if len(y) != p256CoordLen {
			return nil, errors.New("mdoc: deviceKey must be an EC2 key on P-256")
		}
		point = append(append([]byte{4}, x...), y...)
	case bool:
		// y as its sign bit (RFC 9053 section 7.1.1): a compressed point.
		prefix := byte(2)
		if y {
			prefix = 3
		}
		px, py := elliptic.UnmarshalCompressed(elliptic.P256(), append([]byte{prefix}, x...))
		if px == nil {
			return nil, errors.New("mdoc: deviceKey is not a point on P-256")
		}
		point = append(append([]byte{4}, px.FillBytes(make([]byte, p256CoordLen))...), py.FillBytes(make([]byte, p256CoordLen))...)
	default:
		return nil, errors.New("mdoc: deviceKey must be an EC2 key on P-256")
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	if err != nil {
		return nil, fmt.Errorf("mdoc: deviceKey: %w", err)
	}
	return pub, nil
}
