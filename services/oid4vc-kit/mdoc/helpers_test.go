package mdoc

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/veraison/go-cose"

	"gbo-demo/oid4vc-kit/statuslist"
	"gbo-demo/oid4vc-kit/testpki"
	"gbo-demo/oid4vc-kit/x5c"
)

const (
	pidType = "eu.europa.ec.eudi.pid.1"
	pidNS   = "eu.europa.ec.eudi.pid.1"
)

// nl is a signer subject that names the fixture's IACA country.
var nl = pkix.Name{CommonName: "signer", Country: []string{"NL"}}

// signerEKU is the EKU of a document signer, as testpki options take it.
var signerEKU = []asn1.ObjectIdentifier{DocumentSignerEKU}

type fixture struct {
	root    testpki.Cert
	signer  testpki.Cert
	holder  *ecdsa.PrivateKey
	anchors []x5c.Anchors
	now     time.Time
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	// ISO/IEC 18013-5 has the document signer name its IACA's country.
	root := testpki.NewRootSubject(t, pkix.Name{CommonName: "pid root", Country: []string{"NL"}})
	return fixture{
		root: root, signer: root.Issue(t, testpki.Options{Subject: pkix.Name{CommonName: "pid signer", Country: []string{"NL"}}, EKU: signerEKU}),
		holder: testpki.NewKey(t), anchors: []x5c.Anchors{x5c.NewAnchors("pid", root.Cert)},
		now: time.Now().Truncate(time.Second),
	}
}

func (f fixture) document() Document {
	return Document{
		DocType: pidType,
		Items: []Item{
			{pidNS, "family_name", "Jansen"},
			{pidNS, "given_name", "Frouke"},
			{pidNS, "birth_date", FullDate{1990, time.March, 4}},
			{pidNS, "age_over_18", true},
			{pidNS, "nationality", []any{"NL"}},
			{pidNS, "sex", uint64(2)},
		},
		// Within the signing certificate's validity (testpki: 24 hours).
		Signed: f.now, ValidFrom: f.now, ValidUntil: f.now.Add(12 * time.Hour),
		DeviceKey: &f.holder.PublicKey,
		Status:    &statuslist.Reference{URI: "https://issuer.test/status/pid", Index: 42},
	}
}

// issue issues d with the fixture's signer.
func (f fixture) issue(t *testing.T, d Document) []byte {
	t.Helper()
	raw, err := Issue(d, f.signer.Key, f.signer.Chain)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// verify verifies raw as a PID against the fixture's anchors at its now,
// without an EKU required.
func (f fixture) verify(raw []byte) (Verified, error) {
	return Verify(raw, pidType, f.anchors, f.now, nil)
}

func decodeIssuerSigned(t *testing.T, raw []byte) rawIssuerSigned {
	t.Helper()
	var is rawIssuerSigned
	if err := decMode.Unmarshal(raw, &is); err != nil {
		t.Fatal(err)
	}
	return is
}

func encode(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := encMode.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// item decodes an IssuerSignedItemBytes.
func item(t *testing.T, raw cbor.RawMessage) issuerSignedItem {
	t.Helper()
	var wrapped cbor.Tag
	if err := decMode.Unmarshal(raw, &wrapped); err != nil {
		t.Fatal(err)
	}
	var it issuerSignedItem
	if err := decMode.Unmarshal(wrapped.Content.([]byte), &it); err != nil {
		t.Fatal(err)
	}
	return it
}

// refused fails unless err holds want.
func refused(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("got %v, want a refusal with %q", err, want)
	}
}

// check is refused for a non-empty want, and a check for no error for an
// empty one.
func check(t *testing.T, err error, want string) {
	t.Helper()
	if want == "" {
		if err != nil {
			t.Fatalf("refused: %v", err)
		}
		return
	}
	refused(t, err, want)
}

// coseSign1 returns the four members of the issuerAuth of an IssuerSigned.
func coseSign1(t *testing.T, raw []byte) []cbor.RawMessage {
	t.Helper()
	var arr []cbor.RawMessage
	if err := decMode.Unmarshal(decodeIssuerSigned(t, raw).IssuerAuth, &arr); err != nil || len(arr) != 4 {
		t.Fatalf("issuerAuth is not a COSE_Sign1 array: %v", err)
	}
	return arr
}

// protectedHeader decodes the protected header of the issuerAuth of raw.
func protectedHeader(t *testing.T, raw []byte) map[int]any {
	t.Helper()
	var protected []byte
	if err := decMode.Unmarshal(coseSign1(t, raw)[0], &protected); err != nil {
		t.Fatal(err)
	}
	var ph map[int]any
	if err := decMode.Unmarshal(protected, &ph); err != nil {
		t.Fatal(err)
	}
	return ph
}

// msoInner returns the encoded MSO that the issuerAuth of raw carries,
// without verifying it.
func msoInner(t *testing.T, raw []byte) []byte {
	t.Helper()
	var payload []byte
	if err := decMode.Unmarshal(coseSign1(t, raw)[2], &payload); err != nil {
		t.Fatal(err)
	}
	var wrapped cbor.Tag
	if err := decMode.Unmarshal(payload, &wrapped); err != nil || wrapped.Number != tagEncodedCBOR {
		t.Fatalf("payload is not tag 24: %v", err)
	}
	return wrapped.Content.([]byte)
}

// msoOf decodes the MSO of raw, without verifying it.
func msoOf(t *testing.T, raw []byte) mso {
	t.Helper()
	var m mso
	if err := decMode.Unmarshal(msoInner(t, raw), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// msoBytes wraps an encoded MSO as MobileSecurityObjectBytes.
func msoBytes(t *testing.T, inner []byte) []byte {
	t.Helper()
	return encode(t, cbor.Tag{Number: tagEncodedCBOR, Content: inner})
}

// sign1 signs payload with key under headers as an untagged COSE_Sign1
// with ES256.
func sign1(t *testing.T, key *ecdsa.PrivateKey, headers cose.Headers, payload []byte) cbor.RawMessage {
	t.Helper()
	signer, err := cose.NewSigner(cose.AlgorithmES256, key)
	if err != nil {
		t.Fatal(err)
	}
	msg := cose.UntaggedSign1Message{Headers: headers, Payload: payload}
	if err := msg.Sign(rand.Reader, nil, signer); err != nil {
		t.Fatal(err)
	}
	auth, err := msg.MarshalCBOR()
	if err != nil {
		t.Fatal(err)
	}
	return auth
}

// withIssuerAuth puts auth in raw as its issuerAuth.
func withIssuerAuth(t *testing.T, raw []byte, auth cbor.RawMessage) []byte {
	t.Helper()
	is := decodeIssuerSigned(t, raw)
	is.IssuerAuth = auth
	return encode(t, is)
}

// signedBy re-signs the MSO of raw, changed by change unless it is nil,
// with key and chain the way Issue signs: alg and x5t protected, x5chain
// unprotected. It reaches signers and chains that Issue refuses.
func signedBy(t *testing.T, raw []byte, key *ecdsa.PrivateKey, chain []*x509.Certificate, change func(*mso)) []byte {
	t.Helper()
	m := msoOf(t, raw)
	if change != nil {
		change(&m)
	}
	auth, err := signMSO(m, key, chain, "")
	if err != nil {
		t.Fatal(err)
	}
	return withIssuerAuth(t, raw, auth)
}

// resign is signedBy with the fixture's signer.
func (f fixture) resign(t *testing.T, raw []byte, change func(*mso)) []byte {
	t.Helper()
	return signedBy(t, raw, f.signer.Key, f.signer.Chain, change)
}

// unbound are COSE headers without x5t: ES256 protected, the signer's
// certificate unprotected.
func (f fixture) unbound() cose.Headers {
	return cose.Headers{
		Protected:   cose.ProtectedHeader{cose.HeaderLabelAlgorithm: cose.AlgorithmES256},
		Unprotected: cose.UnprotectedHeader{cose.HeaderLabelX5Chain: f.signer.Cert.Raw},
	}
}

// withHeaders re-signs the MSO of raw unchanged under headers.
func (f fixture) withHeaders(t *testing.T, raw []byte, headers cose.Headers) []byte {
	t.Helper()
	return withIssuerAuth(t, raw, sign1(t, f.signer.Key, headers, msoBytes(t, msoInner(t, raw))))
}

// signInner signs inner as the MSO of raw under the unbound headers, for
// encodings the mso struct cannot hold.
func (f fixture) signInner(t *testing.T, raw, inner []byte) []byte {
	t.Helper()
	return withIssuerAuth(t, raw, sign1(t, f.signer.Key, f.unbound(), msoBytes(t, inner)))
}

// withFields changes the MSO of raw as a map of its encoded fields and
// signs it like signInner.
func (f fixture) withFields(t *testing.T, raw []byte, change func(map[string]cbor.RawMessage)) []byte {
	t.Helper()
	var fields map[string]cbor.RawMessage
	if err := decMode.Unmarshal(msoInner(t, raw), &fields); err != nil {
		t.Fatal(err)
	}
	change(fields)
	return f.signInner(t, raw, encode(t, fields))
}

// setField is a withFields change that sets the MSO field name to v.
func setField(t *testing.T, name string, v any) func(map[string]cbor.RawMessage) {
	return func(fields map[string]cbor.RawMessage) { fields[name] = encode(t, v) }
}

// setIn is a withFields change that sets key in the map field name to v.
func setIn(t *testing.T, name, key string, v any) func(map[string]cbor.RawMessage) {
	return func(fields map[string]cbor.RawMessage) {
		var inner map[string]cbor.RawMessage
		if err := decMode.Unmarshal(fields[name], &inner); err != nil {
			t.Fatal(err)
		}
		inner[key] = encode(t, v)
		fields[name] = encode(t, inner)
	}
}

// statusList is a withFields change that sets the MSO's status to a
// status_list of the given members.
func statusList(t *testing.T, members map[string]any) func(map[string]cbor.RawMessage) {
	return setField(t, "status", map[string]any{"status_list": members})
}

// coseKey is a resign change that changes the device key as a map.
func coseKey(t *testing.T, change func(map[any]any)) func(*mso) {
	return func(m *mso) {
		var k map[any]any
		if err := decMode.Unmarshal(m.DeviceKeyInfo.DeviceKey, &k); err != nil {
			t.Fatal(err)
		}
		change(k)
		m.DeviceKeyInfo.DeviceKey = encode(t, k)
	}
}

// replaceItem replaces the item id of raw with IssuerSignedItemBytes around
// the encoding of what content makes of it, and re-signs the MSO with that
// digest under the item's digestID and under extra.
func (f fixture) replaceItem(t *testing.T, raw []byte, id string, content func(issuerSignedItem) any, extra ...uint64) []byte {
	t.Helper()
	is := decodeIssuerSigned(t, raw)
	for i, r := range is.NameSpaces[pidNS] {
		it := item(t, r)
		if it.ElementIdentifier != id {
			continue
		}
		tagged := encode(t, cbor.Tag{Number: tagEncodedCBOR, Content: encode(t, content(it))})
		sum := sha256.Sum256(tagged)
		out := decodeIssuerSigned(t, f.resign(t, raw, func(m *mso) {
			for _, d := range append(extra, it.DigestID) {
				m.ValueDigests[pidNS][d] = sum[:]
			}
		}))
		out.NameSpaces[pidNS][i] = tagged
		return encode(t, out)
	}
	t.Fatalf("no item %s", id)
	return nil
}

// value is a replaceItem content: the item with another value.
func value(v any) func(issuerSignedItem) any {
	return func(it issuerSignedItem) any {
		it.ElementValue = v
		return it
	}
}

// msoCase is a change to the MSO of a copy and what Verify makes of it.
type msoCase struct {
	name string
	// typed changes the MSO, re-signed as Issue signs; fields changes it as
	// a map, re-signed without x5t. With neither, the copy stays as issued.
	typed  func(*mso)
	fields func(map[string]cbor.RawMessage)
	// noDocType verifies against an empty docType instead of the PID's.
	noDocType bool
	// now is the time of verification; the fixture's when zero.
	now time.Time
	// want is the refusal; empty for a copy Verify accepts.
	want string
}

// runMSOCases verifies each case's change to raw.
func (f fixture) runMSOCases(t *testing.T, raw []byte, cases []msoCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			changed := raw
			switch {
			case c.fields != nil:
				changed = f.withFields(t, raw, c.fields)
			case c.typed != nil:
				changed = f.resign(t, raw, c.typed)
			}
			docType, now := pidType, f.now
			if c.noDocType {
				docType = ""
			}
			if !c.now.IsZero() {
				now = c.now
			}
			_, err := Verify(changed, docType, f.anchors, now, nil)
			check(t, err, c.want)
		})
	}
}
