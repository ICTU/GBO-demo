package testwallet

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"slices"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/veraison/go-cose"

	"gbo-demo/oid4vc-kit/mdoc"
	"gbo-demo/oid4vc-kit/statuslist"
	"gbo-demo/oid4vc-kit/testpki"
)

// MDocPresentation is what a wallet puts in a DeviceResponse for one mdoc
// (ISO/IEC 18013-5 second edition, clause 8.3.2.1.2.3). The zero values of
// the fields after Keep give a well-formed response; tests set them to
// build one that a verifier must refuse.
type MDocPresentation struct {
	// IssuerSigned is the copy as the issuer returned it.
	IssuerSigned []byte
	DocType      string
	// Keep names the data elements to disclose, per namespace.
	Keep map[string][]string
	// Key signs the device authentication.
	Key *ecdsa.PrivateKey
	// SessionTranscript is what the device signature covers.
	SessionTranscript []byte

	// Alg is the device signature's COSE algorithm; zero is ES256 (-7).
	Alg int64
	// MAC sends a deviceMac instead of a deviceSignature.
	MAC bool
	// DeviceItems are device-signed data elements, per namespace.
	DeviceItems map[string]map[string]any
	// Status is the response status; DocumentErrors and ElementErrors add
	// the error members; Documents repeats the document (zero is once).
	Status         uint64
	DocumentErrors bool
	ElementErrors  bool
	Documents      int
	// ResponseDocType, when set, is the docType the document claims.
	ResponseDocType string
	// Version, when set, replaces the DeviceResponse version.
	Version string
}

// DeviceResponse returns the CBOR DeviceResponse.
func (p MDocPresentation) DeviceResponse(t testing.TB) []byte {
	t.Helper()
	var issuerSigned map[string]cbor.RawMessage
	if err := cbor.Unmarshal(p.IssuerSigned, &issuerSigned); err != nil {
		t.Fatal(err)
	}
	var nameSpaces map[string][]cbor.RawMessage
	if err := cbor.Unmarshal(issuerSigned["nameSpaces"], &nameSpaces); err != nil {
		t.Fatal(err)
	}
	kept := map[string][]cbor.RawMessage{}
	for ns, items := range nameSpaces {
		for _, raw := range items {
			if slices.Contains(p.Keep[ns], elementIdentifier(t, raw)) {
				kept[ns] = append(kept[ns], raw)
			}
		}
	}
	selected := map[string]any{"issuerAuth": issuerSigned["issuerAuth"]}
	if len(kept) > 0 {
		selected["nameSpaces"] = kept
	}
	deviceItems := p.DeviceItems
	if deviceItems == nil {
		deviceItems = map[string]map[string]any{}
	}
	deviceNameSpaces := encodeCBOR(t, cbor.Tag{Number: 24, Content: encodeCBOR(t, deviceItems)})
	docType := p.DocType
	if p.ResponseDocType != "" {
		docType = p.ResponseDocType
	}
	detached, err := mdoc.DeviceAuthenticationBytes(p.SessionTranscript, docType, deviceNameSpaces)
	if err != nil {
		t.Fatal(err)
	}
	auth := map[string]any{"deviceSignature": p.deviceSignature(t, detached)}
	if p.MAC {
		auth = map[string]any{"deviceMac": []any{encodeCBOR(t, map[int64]any{1: int64(5)}), map[any]any{}, nil, make([]byte, 32)}}
	}
	doc := map[string]any{
		"docType":      docType,
		"issuerSigned": selected,
		"deviceSigned": map[string]any{"nameSpaces": cbor.RawMessage(deviceNameSpaces), "deviceAuth": auth},
	}
	if p.ElementErrors {
		doc["errors"] = map[string]map[string]int64{p.DocType: {"sex": 1}}
	}
	n := p.Documents
	if n == 0 {
		n = 1
	}
	docs := make([]any, n)
	for i := range docs {
		docs[i] = doc
	}
	version := mdoc.ResponseVersion
	if p.Version != "" {
		version = p.Version
	}
	response := map[string]any{"version": version, "documents": docs, "status": p.Status}
	if p.DocumentErrors {
		response["documentErrors"] = []map[string]int64{{"org.iso.18013.5.1.mDL": 0}}
	}
	return encodeCBOR(t, response)
}

// VPToken is the DeviceResponse base64url-encoded, as vp_token carries it
// (OpenID4VP 1.0 appendix B.2.5).
func (p MDocPresentation) VPToken(t testing.TB) string {
	t.Helper()
	return base64.RawURLEncoding.EncodeToString(p.DeviceResponse(t))
}

// deviceSignature is an untagged COSE_Sign1 with a null payload over
// detached.
func (p MDocPresentation) deviceSignature(t testing.TB, detached []byte) []any {
	t.Helper()
	alg := p.Alg
	if alg == 0 {
		alg = -7
	}
	protected := encodeCBOR(t, map[int64]any{1: alg})
	toBeSigned := encodeCBOR(t, []any{"Signature1", protected, []byte{}, detached})
	digest := sha256.Sum256(toBeSigned)
	r, s, err := ecdsa.Sign(rand.Reader, p.Key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return []any{protected, map[any]any{}, nil, sig}
}

// ResignMSO re-signs a copy's MSO with key and chain after change: for an
// MSO the issuing code does not produce, such as one with an identifier
// list as its only status.
// change sees each member of the MSO as its cbor.RawMessage and may set
// any value.
func ResignMSO(t testing.TB, issuerSigned []byte, key *ecdsa.PrivateKey, chain []*x509.Certificate, change func(mso map[string]any)) []byte {
	t.Helper()
	var top map[string]cbor.RawMessage
	if err := cbor.Unmarshal(issuerSigned, &top); err != nil {
		t.Fatal(err)
	}
	var msg cose.UntaggedSign1Message
	if err := msg.UnmarshalCBOR(top["issuerAuth"]); err != nil {
		var tagged cose.Sign1Message
		if err := tagged.UnmarshalCBOR(top["issuerAuth"]); err != nil {
			t.Fatal(err)
		}
		msg = cose.UntaggedSign1Message(tagged)
	}
	var wrapped cbor.Tag
	if err := cbor.Unmarshal(msg.Payload, &wrapped); err != nil {
		t.Fatal(err)
	}
	// The members stay as encoded, so tags such as tdate survive.
	var members map[string]cbor.RawMessage
	if err := cbor.Unmarshal(wrapped.Content.([]byte), &members); err != nil {
		t.Fatal(err)
	}
	m := map[string]any{}
	for k, v := range members {
		m[k] = v
	}
	change(m)
	signer, err := cose.NewSigner(cose.AlgorithmES256, key)
	if err != nil {
		t.Fatal(err)
	}
	// x5chain is one certificate as a byte string, more as an array
	// (RFC 9360 section 2).
	var chainDER any = chain[0].Raw
	if len(chain) > 1 {
		ders := make([]any, len(chain))
		for i, c := range chain {
			ders[i] = c.Raw
		}
		chainDER = ders
	}
	out := cose.UntaggedSign1Message{
		Headers: cose.Headers{
			Protected:   cose.ProtectedHeader{cose.HeaderLabelAlgorithm: cose.AlgorithmES256},
			Unprotected: cose.UnprotectedHeader{cose.HeaderLabelX5Chain: chainDER},
		},
		Payload: encodeCBOR(t, cbor.Tag{Number: 24, Content: encodeCBOR(t, m)}),
	}
	if err := out.Sign(rand.Reader, nil, signer); err != nil {
		t.Fatal(err)
	}
	auth, err := out.MarshalCBOR()
	if err != nil {
		t.Fatal(err)
	}
	top["issuerAuth"] = auth
	return encodeCBOR(t, top)
}

func elementIdentifier(t testing.TB, raw cbor.RawMessage) string {
	t.Helper()
	var wrapped cbor.Tag
	if err := cbor.Unmarshal(raw, &wrapped); err != nil {
		t.Fatal(err)
	}
	var item struct {
		ElementIdentifier string `cbor:"elementIdentifier"`
	}
	if err := cbor.Unmarshal(wrapped.Content.([]byte), &item); err != nil {
		t.Fatal(err)
	}
	return item.ElementIdentifier
}

func encodeCBOR(t testing.TB, v any) []byte {
	t.Helper()
	m, err := cbor.CoreDetEncOptions().EncMode()
	if err != nil {
		t.Fatal(err)
	}
	b, err := m.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// IdentifierList is an identifier list at uri with the identifiers revoked
// (CIR 2024/2979 Annex II as amended by CIR 2026/1731, EAA-6.2.10.1-09 and
// -10), valid for an hour from issued. No issuer of the demo writes one, so
// only tests sign it.
func IdentifierList(t testing.TB, uri string, issued time.Time, signer testpki.Cert, revoked ...[]byte) []byte {
	t.Helper()
	identifiers := map[cbor.ByteString]any{}
	for _, id := range revoked {
		identifiers[cbor.ByteString(id)] = map[string]any{}
	}
	payload, err := cbor.Marshal(map[int]any{2: uri, 6: issued.Unix(), 4: issued.Add(time.Hour).Unix(),
		65530: map[string]any{"identifiers": identifiers}})
	if err != nil {
		t.Fatal(err)
	}
	s, err := cose.NewSigner(cose.AlgorithmES256, signer.Key)
	if err != nil {
		t.Fatal(err)
	}
	msg := cose.Sign1Message{Headers: cose.Headers{Protected: cose.ProtectedHeader{
		cose.HeaderLabelAlgorithm: cose.AlgorithmES256, cose.HeaderLabelType: statuslist.IdentifierListMediaType,
		cose.HeaderLabelX5Chain: signer.Chain[0].Raw}}, Payload: payload}
	if err := msg.Sign(rand.Reader, nil, s); err != nil {
		t.Fatal(err)
	}
	out, err := msg.MarshalCBOR()
	if err != nil {
		t.Fatal(err)
	}
	return out
}
