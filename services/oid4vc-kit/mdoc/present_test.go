package mdoc

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// The SessionTranscript of OpenID4VP 1.0 appendix B.2.6.1: null device
// engagement and reader key, and the OpenID4VPHandover with the SHA-256 of
// the CBOR [client_id, nonce, jwk thumbprint, response_uri]; without a
// thumbprint (an unencrypted response) the third member is null.
func TestOpenID4VPSessionTranscript(t *testing.T) {
	thumbprint := bytes.Repeat([]byte{7}, 32)
	for name, tp := range map[string][]byte{"encrypted": thumbprint, "unencrypted": nil} {
		st, err := OpenID4VPSessionTranscript("x509_hash:abc", "nonce-1", tp, "https://verifier.test/response/1")
		if err != nil {
			t.Fatal(err)
		}
		var got []any
		if err := decMode.Unmarshal(st, &got); err != nil || len(got) != 3 || got[0] != nil || got[1] != nil {
			t.Fatalf("%s: %v %v", name, got, err)
		}
		var third any
		if tp != nil {
			third = tp
		}
		hash := sha256.Sum256(encode(t, []any{"x509_hash:abc", "nonce-1", third, "https://verifier.test/response/1"}))
		handover, ok := got[2].([]any)
		if !ok || len(handover) != 2 || handover[0] != "OpenID4VPHandover" || !bytes.Equal(handover[1].([]byte), hash[:]) {
			t.Errorf("%s: handover %v", name, got[2])
		}
	}
	if _, err := OpenID4VPSessionTranscript("", "nonce-1", nil, "https://verifier.test/response/1"); err == nil {
		t.Error("a transcript without a client_id must be refused")
	}
}

// DeviceAuthenticationBytes is tag 24 around ["DeviceAuthentication",
// SessionTranscript, DocType, DeviceNameSpacesBytes].
func TestDeviceAuthenticationBytes(t *testing.T) {
	st := encode(t, []any{nil, nil, []any{"OpenID4VPHandover", []byte{1}}})
	ns := encode(t, cbor.Tag{Number: tagEncodedCBOR, Content: encode(t, map[string]any{})})
	raw, err := DeviceAuthenticationBytes(st, pidType, ns)
	if err != nil {
		t.Fatal(err)
	}
	want := encode(t, cbor.Tag{Number: tagEncodedCBOR, Content: encode(t, []any{"DeviceAuthentication", cbor.RawMessage(st), pidType, cbor.RawMessage(ns)})})
	if !bytes.Equal(raw, want) {
		t.Errorf("DeviceAuthenticationBytes %x, want %x", raw, want)
	}
}

// A device signature names its algorithm only: a crit header is refused,
// as is a payload in place of the detached content.
func TestDeviceSignatureStructure(t *testing.T) {
	key := newFixture(t).holder
	detached := []byte("detached")
	sign := func(header map[int64]any, payload any) cbor.RawMessage {
		protected := encode(t, header)
		digest := sha256.Sum256(encode(t, []any{"Signature1", protected, []byte{}, detached}))
		r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
		return encode(t, []any{protected, map[any]any{}, payload, sig})
	}
	if err := verifyDeviceSignature(sign(map[int64]any{1: int64(-7)}, nil), detached, &key.PublicKey); err != nil {
		t.Fatalf("a valid signature: %v", err)
	}
	refused(t, verifyDeviceSignature(sign(map[int64]any{1: int64(-7), 2: []any{int64(99)}}, nil), detached, &key.PublicKey), "crit header")
	refused(t, verifyDeviceSignature(sign(map[int64]any{1: int64(-7)}, detached), detached, &key.PublicKey), "null payload")
	refused(t, verifyDeviceSignature(sign(map[int64]any{}, nil), detached, &key.PublicKey), "ES256 or ESP256")
}
