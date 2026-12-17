package mdoc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509/pkix"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/veraison/go-cose"

	"gbo-demo/oid4vc-kit/testpki"
)

// The COSE headers of issuerAuth: x5chain placement, x5t and crit, and
// whether the signature covers the signer's certificate.
func TestIssuerAuthHeaders(t *testing.T) {
	f := newFixture(t)
	raw := f.issue(t, f.document())
	leaf := f.signer.Cert.Raw
	sum := sha256.Sum256(leaf)
	// Another certificate for the signer's key, under the same root.
	twin := f.root.Issue(t, testpki.Options{Subject: pkix.Name{CommonName: "twin"}, EKU: signerEKU, Key: f.signer.Key})
	es256 := func(extra ...any) cose.ProtectedHeader {
		h := cose.ProtectedHeader{cose.HeaderLabelAlgorithm: cose.AlgorithmES256}
		for i := 0; i+1 < len(extra); i += 2 {
			h[extra[i]] = extra[i+1]
		}
		return h
	}
	chain := func(v any) cose.UnprotectedHeader { return cose.UnprotectedHeader{cose.HeaderLabelX5Chain: v} }

	t.Run("as Issue signs, the signer is bound", func(t *testing.T) {
		if v, err := f.verify(raw); err != nil || !v.SignerBound {
			t.Errorf("Issue's x5t: bound %v, %v", v.SignerBound, err)
		}
	})
	for _, c := range []struct {
		name        string
		protected   cose.ProtectedHeader
		unprotected cose.UnprotectedHeader
		want        string
		bound       bool
	}{
		{"an x5t that binds another certificate for the same key", es256(cose.HeaderLabelX5T, []any{int64(-16), sum[:]}), chain(twin.Cert.Raw), "x5t does not match", false},
		{"an x5t with the leaf's SHA-256 hash under another algorithm", es256(cose.HeaderLabelX5T, []any{int64(-43), sum[:]}), chain(leaf), "x5t does not match", false},
		{"a critical header the verifier does not process", es256(cose.HeaderLabelCritical, []any{int64(99)}, int64(99), "x"), chain(leaf), "critical header", false},
		{"x5chain in both headers", es256(cose.HeaderLabelX5Chain, leaf), chain(leaf), "both headers", false},
		{"x5chain in the protected header only is bound", es256(cose.HeaderLabelX5Chain, leaf), cose.UnprotectedHeader{}, "", true},
		{"x5chain unprotected without x5t is not bound", es256(), chain(leaf), "", false},
		{"an empty x5chain is an error, not a panic", es256(), chain([]any{}), "x5chain", false},
		{"an x5chain array with one certificate", es256(), chain([]any{leaf}), "at least two", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			v, err := f.verify(f.withHeaders(t, raw, cose.Headers{Protected: c.protected, Unprotected: c.unprotected}))
			check(t, err, c.want)
			if c.want == "" && v.SignerBound != c.bound {
				t.Errorf("bound %v, want %v", v.SignerBound, c.bound)
			}
		})
	}
}

// What issuerAuth signs: the MSO as MobileSecurityObjectBytes, of the
// docType asked for, with ES256 on P-256.
func TestIssuerAuthPayload(t *testing.T) {
	f := newFixture(t)
	raw := f.issue(t, f.document())
	inner := msoInner(t, raw)

	t.Run("another docType", func(t *testing.T) {
		_, err := Verify(raw, "org.iso.18013.5.1.mDL", f.anchors, f.now, nil)
		refused(t, err, "docType")
	})
	t.Run("the payload of another copy", func(t *testing.T) {
		a := coseSign1(t, raw)
		a[2] = coseSign1(t, f.issue(t, f.document()))[2]
		_, err := f.verify(withIssuerAuth(t, raw, encode(t, a)))
		refused(t, err, "signature does not verify")
	})
	t.Run("a self-described tag around the payload", func(t *testing.T) {
		payload := append([]byte{0xd9, 0xd9, 0xf7}, msoBytes(t, inner)...)
		_, err := f.verify(withIssuerAuth(t, raw, sign1(t, f.signer.Key, f.unbound(), payload)))
		refused(t, err, "self-described")
	})
	t.Run("a tagged MSO", func(t *testing.T) {
		tagged := f.signInner(t, raw, encode(t, cbor.Tag{Number: tagFullDate, Content: cbor.RawMessage(inner)}))
		_, err := f.verify(tagged)
		refused(t, err, "MobileSecurityObjectBytes")
	})
	t.Run("a signer on P-384 under ES256", func(t *testing.T) {
		key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cose.NewSigner(cose.AlgorithmES256, key); err != nil {
			t.Skipf("go-cose refuses P-384 under ES256: %v", err)
		}
		p384 := f.root.Issue(t, testpki.Options{Subject: pkix.Name{CommonName: "p-384", Country: []string{"NL"}}, Key: key})
		headers := cose.Headers{
			Protected:   cose.ProtectedHeader{cose.HeaderLabelAlgorithm: cose.AlgorithmES256},
			Unprotected: cose.UnprotectedHeader{cose.HeaderLabelX5Chain: p384.Cert.Raw},
		}
		_, err = f.verify(withIssuerAuth(t, raw, sign1(t, key, headers, msoBytes(t, inner))))
		refused(t, err, "P-256")
	})
}

// x5u next to x5t in the protected header, as the PID annex of CIR
// 2024/2977 (as amended by CIR 2026/1731) asks, with the x5chain kept for
// readers that do not fetch x5u.
func TestX5U(t *testing.T) {
	f := newFixture(t)
	const chainURI = "https://issuer.test/pid/chain.pem"
	t.Run("x5u and x5t protected, x5chain unprotected", func(t *testing.T) {
		d := f.document()
		d.X5U = chainURI
		raw := f.issue(t, d)
		ph := protectedHeader(t, raw)
		if ph[int(cose.HeaderLabelX5U)] != chainURI {
			t.Errorf("x5u %v", ph[int(cose.HeaderLabelX5U)])
		}
		if _, ok := ph[int(cose.HeaderLabelX5T)]; !ok {
			t.Error("no x5t next to x5u")
		}
		if _, ok := ph[int(cose.HeaderLabelX5Chain)]; ok {
			t.Error("x5chain is protected")
		}
		var unprotected map[int]cbor.RawMessage
		if err := decMode.Unmarshal(coseSign1(t, raw)[1], &unprotected); err != nil {
			t.Fatal(err)
		}
		if _, ok := unprotected[int(cose.HeaderLabelX5Chain)]; !ok {
			t.Error("no x5chain in the unprotected header")
		}
		v, err := f.verify(raw)
		if err != nil || !v.SignerBound {
			t.Errorf("bound %v, %v", v.SignerBound, err)
		}
	})
	t.Run("an x5u that is not https is not issued", func(t *testing.T) {
		d := f.document()
		d.X5U = "http://issuer.test/pid/chain.pem"
		_, err := Issue(d, f.signer.Key, f.signer.Chain)
		refused(t, err, "x5u must be an https URI")
	})
	t.Run("without x5u the header has none", func(t *testing.T) {
		if _, ok := protectedHeader(t, f.issue(t, f.document()))[int(cose.HeaderLabelX5U)]; ok {
			t.Error("x5u without asking for it")
		}
	})
}
