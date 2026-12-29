package httpapi_test

import (
	"crypto/ecdsa"
	"net/http"
	"strings"
	"testing"
	"time"

	"gbo-demo/oid4vc-kit/oid4vci"
	"gbo-demo/oid4vc-kit/testpki"
	"gbo-demo/oid4vc-kit/testwallet"
)

// Which wallets a profile serves follows from the wallet providers it
// trusts: eudi serves the EUDI wallets and the NL Wallet, nl the NL Wallet
// only.

func TestOneOfferServesTheNLWalletAndTheEUDIWallets(t *testing.T) {
	f := newFixture(t)
	for _, as := range []string{"nl", "eudi"} {
		t.Run(as, func(t *testing.T) { newCredentialCase(t, f, "eudi", as).issue(t) })
	}
}

func TestAWalletOfAnUntrustedProviderGetsNoToken(t *testing.T) {
	f := newFixture(t)
	refused := func(t *testing.T, w *wallet) {
		t.Helper()
		if status, body := w.tokenRequest(f.preAuthCode(w.profile), nil); status != http.StatusUnauthorized || body["error"] != oid4vci.ErrInvalidClientAttestation {
			t.Fatalf("token = %d %v, want %s", status, body, oid4vci.ErrInvalidClientAttestation)
		}
	}
	t.Run("an unknown wallet provider on eudi", func(t *testing.T) {
		w := f.walletOn("eudi", "eudi")
		w.provider = testwallet.NewProvider(t, "unknown wallet provider")
		w.wia = w.provider.WIA(t, w.clientID, w.wiaKey, time.Now().Add(time.Hour))
		refused(t, w)
	})
	t.Run("an EUDI wallet on nl", func(t *testing.T) { refused(t, f.walletOn("nl", "eudi")) })
}

// The profile trusts both providers, but a wallet cannot use the key
// attestation of the other one.
func TestAKeyAttestationComesFromTheWalletsOwnProvider(t *testing.T) {
	f := newFixture(t)
	for as, other := range map[string]testwallet.Provider{"nl": f.eudiWallet, "eudi": f.nlWallet} {
		for _, proof := range []string{"attestation", "jwt"} {
			t.Run(as+" wallet with a "+proof+" proof", func(t *testing.T) {
				c := newCredentialCase(t, f, "eudi", as)
				key, nonce := testpki.NewKey(t), c.w.nonce()
				ka := other.KeyAttestation(t, []*ecdsa.PrivateKey{key}, nonce, time.Now().Add(time.Hour))
				proofs := &oid4vci.Proofs{Attestation: []string{ka}}
				if proof == "jwt" {
					proofs = &oid4vci.Proofs{JWT: []string{testwallet.JWTProof(t, key, c.aud(), nonce, ka)}}
				}
				status, body := c.request(oid4vci.CredentialRequest{CredentialIdentifier: c.credID, Proofs: proofs})
				description, _ := body["error_description"].(string)
				if status != http.StatusBadRequest || body["error"] != oid4vci.ErrInvalidProof || !strings.Contains(description, "another wallet provider") {
					t.Fatalf("credential = %d %v, want invalid_proof for another wallet provider", status, body)
				}
				// The refusal costs the wallet nothing: its own attestation works.
				c.issue(t)
			})
		}
	}
}
