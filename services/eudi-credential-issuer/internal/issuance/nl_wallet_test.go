package issuance_test

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"gbo-demo/eudi-credential-issuer/internal/issuance"
	"gbo-demo/eudi-credential-issuer/internal/memstore"
	"gbo-demo/oid4vc-kit/oid4vci"
	"gbo-demo/oid4vc-kit/testwallet"
)

// The eudi profile serves the NL Wallet next to the EUDI wallets. The NL
// Wallet refuses a credential without a status reference and does not read a
// reuse policy, so the issuer goes by the wallet's provider.

// twoWallets returns an issuer whose eudi profile trusts an EUDI wallet and
// the NL Wallet, as seen by each.
func twoWallets(t *testing.T) (eudi, nl env, settings *fakeSettings) {
	t.Helper()
	provider := testwallet.NewProvider(t, "nl wallet provider")
	eudi, settings, _, _, _ = lifecycleEnvAt(t, func(c *issuance.Config) {
		p, anchors := &c.Profiles[1], provider.Anchors("nl")
		p.WalletProviders = append(slices.Clone(p.WalletProviders), anchors)
		p.KeyAttestationProviders = append(slices.Clone(p.KeyAttestationProviders), anchors)
		p.NLWalletProviders = []string{"nl"}
	})
	nl = eudi
	nl.provider = provider
	return eudi, nl, settings
}

func issueCopies(t *testing.T, e env, n int) (oid4vci.CredentialResponse, error) {
	t.Helper()
	return issueKeys(t, e, "eudi", "income", func(target issuance.Target) *oid4vci.Proofs { return attestedKeys(t, e, target, n) })
}

func TestShortLivedCredentialOnEUDI(t *testing.T) {
	for name, v := range map[string]issuance.Validity{
		"short":   {Kind: issuance.ValidityShort},
		"minutes": {Kind: issuance.ValidityMinutes, Minutes: 15},
	} {
		eudi, nl, settings := twoWallets(t)
		settings.setValidity("income", v)
		for wallet, tc := range map[string]struct {
			env    env
			status bool
		}{
			"the NL Wallet gets a status reference": {nl, true},
			"an EUDI wallet gets none":              {eudi, false},
		} {
			t.Run(name+": "+wallet, func(t *testing.T) {
				resp, err := issueCopies(t, tc.env, 1)
				if err != nil {
					t.Fatal(err)
				}
				if got := hasStatus(t, resp.Credentials[0].Credential); got != tc.status {
					t.Errorf("status reference = %t, want %t", got, tc.status)
				}
			})
		}
	}
}

func TestReusePolicyAndTheNLWallet(t *testing.T) {
	eudi, nl, settings := twoWallets(t)
	settings.setBatch("tax", 4)
	settings.setPolicy("income", limitedTime(2*time.Hour))
	t.Run("the NL Wallet gets the batch the metadata gives", func(t *testing.T) {
		resp, err := issueCopies(t, nl, 4)
		if err != nil {
			t.Fatal(err)
		}
		if len(resp.Credentials) != 4 {
			t.Errorf("%d credentials, want 4", len(resp.Credentials))
		}
	})
	t.Run("the NL Wallet gets no more than that", func(t *testing.T) {
		_, err := issueCopies(t, nl, 5)
		refusedWith(t, err, oid4vci.ErrInvalidProof)
	})
	t.Run("an EUDI wallet is held to the policy", func(t *testing.T) {
		_, err := issueCopies(t, eudi, 4)
		refusedWith(t, err, oid4vci.ErrInvalidProof)
		if resp, err := issueCopies(t, eudi, 1); err != nil || len(resp.Credentials) != 1 {
			t.Errorf("one copy: %d credentials, %v", len(resp.Credentials), err)
		}
	})
}

// earlierGrants keeps refresh tokens as an issuer did that did not yet keep
// the wallet provider.
type earlierGrants struct{ *memstore.Store }

func (s earlierGrants) PutPending(ctx context.Context, p issuance.PendingAuthorization) error {
	if p.Kind == issuance.PendingRefresh {
		var grant map[string]any
		if err := json.Unmarshal(p.Payload, &grant); err != nil {
			return err
		}
		delete(grant, "wallet_provider")
		var err error
		if p.Payload, err = json.Marshal(grant); err != nil {
			return err
		}
		if bytes.Contains(p.Payload, []byte("wallet_provider")) {
			panic("the grant still names its provider")
		}
	}
	return s.Store.PutPending(ctx, p)
}

func TestRefreshTokenOfNoWalletProvider(t *testing.T) {
	cfg, provider := validConfig(t)
	store := earlierGrants{memstore.New()}
	svc, err := issuance.New(cfg, &fakeSource{}, store, store, store, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	e := env{svc: svc, provider: provider}
	_, c := code(t, e, "eudi", "case")
	tok, dpopKey, err := token(t, e, "eudi", c)
	if err != nil {
		t.Fatal(err)
	}
	_, err = refreshed(t, e, tax("eudi"), tok.RefreshToken, dpopKey)
	refusedWith(t, err, oid4vci.ErrInvalidGrant)
}
