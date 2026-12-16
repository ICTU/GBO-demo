package keyattest_test

import (
	"crypto/ecdsa"
	"testing"
	"time"

	"gbo-demo/oid4vc-kit/keyattest"
	"gbo-demo/oid4vc-kit/testpki"
	"gbo-demo/oid4vc-kit/testwallet"
	"gbo-demo/oid4vc-kit/x5c"
)

func TestVerify(t *testing.T) {
	provider := testwallet.NewProvider(t, "provider")
	anchors := []x5c.Anchors{provider.Anchors("p")}
	keys := []*ecdsa.PrivateKey{testpki.NewKey(t), testpki.NewKey(t)}
	now := time.Now()

	v, err := keyattest.Verify(provider.KeyAttestation(t, keys, "n", now.Add(time.Hour)), anchors, now, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Keys) != 2 || v.Nonce != "n" || v.Anchor != "p" ||
		len(v.KeyStorage) != 1 || v.KeyStorage[0] != "iso_18045_high" || v.UserAuthentication[0] != "iso_18045_high" {
		t.Fatalf("unexpected %+v", v)
	}
	for name, ka := range map[string]string{
		"expired":          provider.KeyAttestation(t, keys, "n", now.Add(-time.Second)),
		"no attested keys": provider.KeyAttestationClaims(t, nil, map[string]any{"exp": now.Add(time.Hour).Unix(), "attested_keys": []any{}}),
		"wrong typ":        testwallet.Sign(t, provider.Signer.Key, "jwt", nil, false, map[string]any{"iat": now.Unix()}),
	} {
		if _, err := keyattest.Verify(ka, anchors, now, true); err == nil {
			t.Errorf("%s: expected refusal", name)
		}
	}
}

// The key_storage_status of a key attestation (TS3 section 2.4.1): read
// when there, nil when not, refused when malformed.
func TestKeyStorageStatus(t *testing.T) {
	provider := testwallet.NewProvider(t, "provider")
	anchors := []x5c.Anchors{provider.Anchors("p")}
	keys := []*ecdsa.PrivateKey{testpki.NewKey(t)}
	now := time.Now()
	until := now.Add(48 * time.Hour).Truncate(time.Second)
	verify := func(status any) (keyattest.Verified, error) {
		claims := map[string]any{"exp": now.Add(time.Hour).Unix(), "nonce": "n",
			"key_storage": []string{"iso_18045_high"}, "user_authentication": []string{"iso_18045_high"}}
		if status != nil {
			claims["key_storage_status"] = status
		}
		return keyattest.Verify(provider.KeyAttestationClaims(t, keys, claims), anchors, now, true)
	}
	v, err := verify(testwallet.StatusClaim("https://wp.test/ka", 6, until))
	if err != nil || v.Status == nil || v.Status.Reference.Index != 6 || !v.Status.Until.Equal(until) {
		t.Fatalf("with: %+v %v", v.Status, err)
	}
	if v, err := verify(nil); err != nil || v.Status != nil {
		t.Fatalf("without: %+v %v", v.Status, err)
	}
	if _, err := verify(map[string]any{"status": map[string]any{}}); err == nil {
		t.Fatal("malformed: accepted")
	}
}
