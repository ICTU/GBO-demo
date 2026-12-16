package httpapi_test

// A wallet provider's status list that cannot be read gives 503: the
// wallet may try again (#740, V5 and V13 over HTTP).

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"net/http"
	"testing"
	"time"

	"gbo-demo/eudi-credential-issuer/internal/issuance"
	"gbo-demo/oid4vc-kit/oid4vci"
	"gbo-demo/oid4vc-kit/statuslist"
	"gbo-demo/oid4vc-kit/testpki"
	"gbo-demo/oid4vc-kit/testwallet"
	"gbo-demo/oid4vc-kit/x5c"
)

type unreachableLists struct{}

func (unreachableLists) Revoked(context.Context, statuslist.Reference, []x5c.Anchors) (bool, error) {
	return false, errors.New("unreachable")
}

func TestWalletStatusUnavailable(t *testing.T) {
	f := newFixtureWith(t, func(_ *fixture, cfg *issuance.Config) { cfg.WalletStatus = unreachableLists{} })
	w := f.wallet("eudi")
	tok := w.token(f.preAuthCode("eudi"))
	ka := f.eudiWallet.KeyAttestationClaims(t, []*ecdsa.PrivateKey{testpki.NewKey(t)}, map[string]any{
		"exp": time.Now().Add(time.Hour).Unix(), "nonce": w.nonce(),
		"key_storage": []string{"iso_18045_high"}, "user_authentication": []string{"iso_18045_high"},
		"key_storage_status": testwallet.StatusClaim("https://wallet-provider.test/ka", 1, time.Now().Add(48*time.Hour)),
	})
	status, body := w.credentialRequest(tok.AccessToken, w.dpopKey, oid4vci.CredentialRequest{
		CredentialIdentifier: tok.AuthorizationDetails[0].CredentialIdentifiers[0], Proofs: &oid4vci.Proofs{Attestation: []string{ka}},
	})
	if status != http.StatusServiceUnavailable || body["error"] != issuance.ErrTemporarilyUnavailable {
		t.Fatalf("credential = %d %v, want 503 temporarily_unavailable", status, body)
	}
}
