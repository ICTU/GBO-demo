package statuslist

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"math"
	"mime"
	"net/http"
	"slices"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/veraison/go-cose"

	"gbo-demo/oid4vc-kit/x5c"
)

// CWTMediaType is the media type, and the typ header, of a Status List
// Token in CWT format (draft-ietf-oauth-status-list section 5.2). An mdoc
// refers to one (CIR 2024/2979 Annex II as amended by CIR 2026/1731,
// EAA-6.2.10.1-07).
const CWTMediaType = "application/statuslist+cwt"

// Claim keys of a Status List Token in CWT format (RFC 8392,
// draft-ietf-oauth-status-list section 5.2).
const (
	cwtSub        = 2
	cwtExp        = 4
	cwtIat        = 6
	cwtStatusList = 65533
	cwtTTL        = 65534
)

// cwtCommon are the claims that a status list and an identifier list in CWT
// format share.
type cwtCommon struct {
	Sub string       `cbor:"2,keyasint"`
	Aud any          `cbor:"3,keyasint,omitempty"`
	Exp *numericDate `cbor:"4,keyasint,omitempty"`
	Nbf *numericDate `cbor:"5,keyasint,omitempty"`
	Iat *numericDate `cbor:"6,keyasint,omitempty"`
	TTL uint64       `cbor:"65534,keyasint,omitempty"`
}

// ttl is the ttl claim as a duration, zero without one.
func (c cwtCommon) ttl() time.Duration {
	return time.Duration(min(c.TTL, uint64(maxTTL/time.Second))) * time.Second
}

// cwtClaims is the claims set of a Status List Token in CWT format.
type cwtClaims struct {
	cwtCommon
	StatusList *cwtList `cbor:"65533,keyasint,omitempty"`
}

// cwtList is the StatusList structure in CBOR: lst is the compressed
// bits as a byte string (section 4.3).
type cwtList struct {
	Bits int    `cbor:"bits"`
	Lst  []byte `cbor:"lst"`
}

// numericDate is a CWT NumericDate: seconds since the epoch, as an
// integer or a floating-point number (RFC 8392 section 2).
type numericDate struct{ time.Time }

func (d *numericDate) UnmarshalCBOR(b []byte) error {
	var v any
	if err := cwtDecMode.Unmarshal(b, &v); err != nil {
		return err
	}
	switch n := v.(type) {
	case uint64:
		if n > math.MaxInt64 {
			return errors.New("statuslist: a NumericDate is out of range")
		}
		d.Time = time.Unix(int64(n), 0)
	case int64:
		d.Time = time.Unix(n, 0)
	case float64:
		if math.IsNaN(n) || math.Abs(n) > math.MaxInt64/2 {
			return errors.New("statuslist: a NumericDate is out of range")
		}
		sec, frac := math.Modf(n)
		d.Time = time.Unix(int64(sec), int64(frac*1e9))
	default:
		return errors.New("statuslist: a NumericDate must be a number")
	}
	return nil
}

// cwtDecMode refuses duplicate map keys and matches field names exactly,
// so every reader derives the same statuses from the signed bytes.
var cwtDecMode = func() cbor.DecMode {
	m, err := cbor.DecOptions{
		DupMapKey:         cbor.DupMapKeyEnforcedAPF,
		FieldNameMatching: cbor.FieldNameMatchingCaseSensitive,
	}.DecMode()
	if err != nil {
		panic(err)
	}
	return m
}()

var cwtEncMode = func() cbor.EncMode {
	m, err := cbor.CoreDetEncOptions().EncMode()
	if err != nil {
		panic(err)
	}
	return m
}()

// SignCWT returns the token as a CWT: a tagged COSE_Sign1 signed by key
// with ES256, with typ and the x5chain of chain (leaf first) in the
// protected header. exp is required, as EAA-6.2.10.1-08 asks.
func SignCWT(t Token, key crypto.Signer, chain []*x509.Certificate) ([]byte, error) {
	if t.Expires.IsZero() {
		return nil, errors.New("statuslist: a CWT needs an expiry")
	}
	if len(chain) == 0 || slices.Contains(chain, nil) {
		return nil, errors.New("statuslist: no certificate chain")
	}
	// ES256 with the leaf's own key: anything else signs a token VerifyCWT
	// refuses.
	pub, ok := key.Public().(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() || !pub.Equal(chain[0].PublicKey) {
		return nil, errors.New("statuslist: the key must be the P-256 key of the chain's leaf")
	}
	if t.TTL < 0 {
		return nil, errors.New("statuslist: a negative ttl")
	}
	bits, err := compress(t.Size, t.Revoked)
	if err != nil {
		return nil, err
	}
	claims := map[int]any{
		cwtSub:        t.URI,
		cwtIat:        t.IssuedAt.Unix(),
		cwtExp:        t.Expires.Unix(),
		cwtStatusList: cwtList{Bits: 1, Lst: bits},
	}
	// ttl is optional and, when present, positive (section 5.2).
	if ttl := uint64(t.TTL / time.Second); ttl > 0 {
		claims[cwtTTL] = ttl
	}
	payload, err := cwtEncMode.Marshal(claims)
	if err != nil {
		return nil, err
	}
	signer, err := cose.NewSigner(cose.AlgorithmES256, key)
	if err != nil {
		return nil, fmt.Errorf("statuslist: %w", err)
	}
	var x5chain any = chain[0].Raw
	if len(chain) > 1 {
		ders := make([]any, len(chain))
		for i, c := range chain {
			ders[i] = c.Raw
		}
		x5chain = ders
	}
	msg := cose.Sign1Message{
		Headers: cose.Headers{Protected: cose.ProtectedHeader{
			cose.HeaderLabelAlgorithm: cose.AlgorithmES256,
			cose.HeaderLabelType:      CWTMediaType,
			cose.HeaderLabelX5Chain:   x5chain,
		}},
		Payload: payload,
	}
	if err := msg.Sign(rand.Reader, nil, signer); err != nil {
		return nil, fmt.Errorf("statuslist: %w", err)
	}
	return msg.MarshalCBOR()
}

// FetchCWT retrieves the token in CWT format at uri (section 8.1), served as
// mediaType: CWTMediaType for a status list, IdentifierListMediaType for an
// identifier list.
func FetchCWT(ctx context.Context, client *http.Client, uri, mediaType string) ([]byte, error) {
	body, contentType, err := fetch(ctx, client, uri, mediaType)
	if err != nil {
		return nil, err
	}
	if mt, _, err := mime.ParseMediaType(contentType); err != nil || mt != mediaType {
		return nil, fmt.Errorf("statuslist: %s answered %q, not %s", uri, contentType, mediaType)
	}
	return body, nil
}

// VerifyCWT checks a Status List Token in CWT format that was fetched from
// uri: a tagged COSE_Sign1 with typ CWTMediaType and the x5chain in the
// protected header (EAA-6.2.10.1-08), the chain against anchors with
// SignerEKU or RegisteredSignerEKU on the leaf, the signature, sub equal to uri, iat present and
// exp present and not passed by more than ExpiryLeeway. The list may use
// 1, 2, 4 or 8 bits per entry.
func VerifyCWT(token []byte, uri string, anchors []x5c.Anchors, now time.Time) (List, error) {
	return VerifyCWTSigner(token, uri, anchors, now, signerEKUs)
}

// VerifyCWTSigner is VerifyCWT with ekus as the extended key usages of
// which the leaf must carry one; nil requires none (see VerifySigner).
func VerifyCWTSigner(token []byte, uri string, anchors []x5c.Anchors, now time.Time, ekus []asn1.ObjectIdentifier) (List, error) {
	payload, leaf, err := openCWT(token, CWTMediaType, coapStatusListCWT, anchors, now, ekus)
	if err != nil {
		return List{}, err
	}
	var c cwtClaims
	if err := cwtDecMode.Unmarshal(payload, &c); err != nil {
		return List{}, fmt.Errorf("statuslist: claims: %w", err)
	}
	if err := c.check(uri, now); err != nil {
		return List{}, err
	}
	if c.StatusList == nil {
		return List{}, errors.New("statuslist: the status list claim is missing")
	}
	switch c.StatusList.Bits {
	case 1, 2, 4, 8:
	default:
		return List{}, errors.New("statuslist: bits must be 1, 2, 4 or 8")
	}
	lst, err := decompress(c.StatusList.Lst)
	if err != nil {
		return List{}, errors.New("statuslist: lst does not decode")
	}
	return List{Signer: leaf, TTL: c.ttl(), Expires: c.Exp.Time, bits: c.StatusList.Bits, lst: lst}, nil
}

// openCWT checks what a status list and an identifier list in CWT format
// share (EAA-6.2.10.1-08) and returns the claims and the signer: a tagged
// COSE_Sign1 whose typ is mediaType, or its CoAP Content-Format ID coap when
// it has one, with the x5chain in the protected header, the chain against
// anchors and the signature.
func openCWT(token []byte, mediaType string, coap int64, anchors []x5c.Anchors, now time.Time, ekus []asn1.ObjectIdentifier) ([]byte, *x509.Certificate, error) {
	var msg cose.Sign1Message
	if err := msg.UnmarshalCBOR(token); err != nil {
		return nil, nil, fmt.Errorf("statuslist: not a tagged COSE_Sign1: %w", err)
	}
	if err := checkCWTCritical(msg.Headers.Protected); err != nil {
		return nil, nil, err
	}
	if !cwtType(msg.Headers.Protected[cose.HeaderLabelType], mediaType, coap) {
		return nil, nil, fmt.Errorf("statuslist: typ must be %q", mediaType)
	}
	alg, err := msg.Headers.Protected.Algorithm()
	if err != nil {
		return nil, nil, fmt.Errorf("statuslist: %w", err)
	}
	if _, ok := msg.Headers.Unprotected[cose.HeaderLabelX5Chain]; ok {
		return nil, nil, errors.New("statuslist: the x5chain must be in the protected header")
	}
	chain, err := cwtChain(msg.Headers.Protected)
	if err != nil {
		return nil, nil, err
	}
	leaf, err := verifySigner(ekus, func(eku asn1.ObjectIdentifier) (*x509.Certificate, string, error) {
		return x5c.VerifyChain(chain, anchors, now, eku)
	})
	if err != nil {
		return nil, nil, err
	}
	if err := verifyCWTSignature(&msg, alg, leaf); err != nil {
		return nil, nil, err
	}
	return msg.Payload, leaf, nil
}

// check checks the claims of a token fetched from uri at now: sub equal to
// uri, iat and exp present, no audience, and nbf and exp within
// ExpiryLeeway.
func (c cwtCommon) check(uri string, now time.Time) error {
	if c.Sub != uri {
		return errors.New("statuslist: sub is not the uri it was fetched from")
	}
	if c.Iat == nil {
		return errors.New("statuslist: iat is missing")
	}
	// A list for a named audience is not for this verifier, which has
	// none to compare (RFC 8392 section 3.1.3).
	if c.Aud != nil {
		return errors.New("statuslist: the token is for a named audience")
	}
	if c.Nbf != nil && now.Add(ExpiryLeeway).Before(c.Nbf.Time) {
		return errors.New("statuslist: the token is not valid yet")
	}
	if c.Exp == nil {
		return errors.New("statuslist: exp is missing")
	}
	if now.After(c.Exp.Add(ExpiryLeeway)) {
		return errors.New("statuslist: token has expired")
	}
	return nil
}

// coapStatusListCWT is the CoAP Content-Format ID of CWTMediaType, which
// the typ header may carry instead (section 5.2).
const coapStatusListCWT = 279

// cwtType reports whether typ is mediaType, or coap when that is not zero.
func cwtType(typ any, mediaType string, coap int64) bool {
	switch v := typ.(type) {
	case string:
		return v == mediaType
	case int64: // go-cose decodes header integers as int64
		return coap != 0 && v == coap
	}
	return false
}

// cwtUnderstood are the protected header labels VerifyCWT processes; a
// crit header may name only these (RFC 9052 section 3.1).
var cwtUnderstood = map[int64]bool{cose.HeaderLabelAlgorithm: true, cose.HeaderLabelType: true, cose.HeaderLabelX5Chain: true}

// checkCWTCritical refuses a crit header that names a parameter VerifyCWT
// does not process.
func checkCWTCritical(h cose.ProtectedHeader) error {
	crit, present := h[cose.HeaderLabelCritical]
	if !present {
		return nil
	}
	labels, ok := crit.([]any)
	if !ok {
		return errors.New("statuslist: crit must be an array")
	}
	for _, l := range labels {
		if n, ok := l.(int64); !ok || !cwtUnderstood[n] {
			return fmt.Errorf("statuslist: critical header %v is not supported", l)
		}
	}
	return nil
}

// maxTTL bounds the ttl a CWT can state, so it fits a time.Duration.
const maxTTL = 100 * 365 * 24 * time.Hour

// cwtChain reads the x5chain of a protected header: one certificate as a
// byte string, or an array of them, leaf first (RFC 9360).
func cwtChain(h cose.ProtectedHeader) ([]*x509.Certificate, error) {
	var ders [][]byte
	switch v := h[cose.HeaderLabelX5Chain].(type) {
	case []byte:
		ders = [][]byte{v}
	case []any:
		for _, e := range v {
			der, ok := e.([]byte)
			if !ok {
				return nil, errors.New("statuslist: an x5chain entry is not a byte string")
			}
			ders = append(ders, der)
		}
	default:
		return nil, errors.New("statuslist: the protected header has no x5chain")
	}
	chain := make([]*x509.Certificate, 0, len(ders))
	for _, der := range ders {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("statuslist: x5chain: %w", err)
		}
		chain = append(chain, c)
	}
	return chain, nil
}

// cwtCurves are the ECDSA algorithms a CWT may be signed with, as
// EAA-6.2.10.1-08 lists them, and their curves; the brainpool curves are
// not in crypto/elliptic. go-cose verifies with a key on any curve.
var cwtCurves = map[cose.Algorithm]elliptic.Curve{
	cose.AlgorithmES256: elliptic.P256(),
	cose.AlgorithmES384: elliptic.P384(),
	cose.AlgorithmES512: elliptic.P521(),
}

// verifyCWTSignature checks msg with the leaf's key under alg.
func verifyCWTSignature(msg *cose.Sign1Message, alg cose.Algorithm, leaf *x509.Certificate) error {
	curve, ok := cwtCurves[alg]
	if !ok {
		return fmt.Errorf("statuslist: algorithm %v is not supported", alg)
	}
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != curve {
		return errors.New("statuslist: the signing certificate's key does not fit the algorithm")
	}
	verifier, err := cose.NewVerifier(alg, pub)
	if err != nil {
		return fmt.Errorf("statuslist: %w", err)
	}
	if err := msg.Verify(nil, verifier); err != nil {
		return errors.New("statuslist: signature does not verify")
	}
	return nil
}
