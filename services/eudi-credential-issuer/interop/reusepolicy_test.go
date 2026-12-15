package interop_test

// The reuse policies of ETSI TS 119 472-3 clause 4.2.4 with OID4VCgo's
// wallet application (#734), cases I1 to I6.
//
// walletflow does not read credential_reuse_policy (OID4VCgo v0.56.0, and
// v0.98.0 alike): it asks for min(Config.BatchSize, the batch_size of
// batch_credential_issuance) copies. Cases I1 to I4 set its BatchSize to
// what a wallet that follows the policy asks for, so each policy goes the
// whole way: signed metadata carrying it, a key attestation, and the
// issuer holding the request to it. Cases I5 and I6 leave walletflow as it
// is, a wallet that ignores the policy.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/idfoundry/oid4vcgo/wallet"
	"github.com/idfoundry/oid4vcgo/walletflow"

	"gbo-demo/eudi-credential-issuer/internal/issuance"
)

// policySettings are the configured settings with a reuse policy for the
// income configuration.
type policySettings struct {
	issuance.Settings
	policy issuance.ReusePolicy
}

func (s policySettings) ReusePolicy(configurationID string) (issuance.ReusePolicy, bool) {
	if configurationID == incomeConfig {
		return s.policy, true
	}
	return issuance.ReusePolicy{}, false
}

// withPolicy gives the income configuration a reuse policy, checked as the
// issuer checks one the developer portal sets; the provider keeps its
// batch size of issuance.DefaultBatchSize (4).
func withPolicy(t *testing.T, p issuance.ReusePolicy) func(*issuance.Config) {
	return func(c *issuance.Config) {
		base := issuance.ConfiguredSettings(*c)
		v := issuance.Validity{Kind: issuance.ValidityDays, Days: c.Configurations[0].ValidDays}
		if err := errors.Join(p.Validate(), issuance.ValidatePolicyWithin(base.BatchSize("tax"), p), issuance.ValidateLifetimeLeft(v, p)); err != nil {
			t.Fatalf("reuse policy %v: %v", p.Methods, err)
		}
		c.Settings = policySettings{Settings: base, policy: p}
	}
}

func unused(n int) *int { return &n }

// publishedPolicy returns the credential_reuse_policy of the income
// configuration in the signed metadata of the eudi profile.
func publishedPolicy(t *testing.T, is *issuer) map[string]any {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, is.public.URL+"/.well-known/openid-credential-issuer/tax/eudi", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept", "application/jwt")
	resp, err := is.httpClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("signed metadata: %d %v", resp.StatusCode, err)
	}
	configs, _ := jwtPart(strings.TrimSpace(string(body)), 1)["credential_configurations_supported"].(map[string]any)
	c, _ := configs[incomeConfig].(map[string]any)
	cm, _ := c["credential_metadata"].(map[string]any)
	policy, _ := cm["credential_reuse_policy"].(map[string]any)
	return policy
}

// option is the published form of a reuse policy with one option.
func option(fields map[string]any) map[string]any {
	return map[string]any{"id": "arf_annex_ii", "options": []any{fields}}
}

// I1 to I4: per policy, the signed metadata carries the whole policy (id,
// details and the fields its methods take), and a wallet that asks for
// what the policy allows gets as many copies.
func TestReusePolicyWithWalletflow(t *testing.T) {
	for name, tc := range map[string]struct {
		policy    issuance.ReusePolicy
		published map[string]any
		asks      int // walletflow's BatchSize; 0 is its default
		copies    int
	}{
		"I1 once_only, batch 4": {
			issuance.ReusePolicy{Methods: []string{issuance.ReuseOnceOnly}, BatchSize: 4, ReissueTriggerUnused: unused(1)},
			option(map[string]any{"details": []any{"once_only"}, "batch_size": float64(4), "reissue_trigger_unused": float64(1)}),
			0, 4,
		},
		"I2 limited_time": {
			issuance.ReusePolicy{Methods: []string{issuance.ReuseLimitedTime}, ReissueTriggerLifetimeLeft: time.Hour},
			option(map[string]any{"details": []any{"limited_time"}, "reissue_trigger_lifetime_left": float64(3600)}),
			1, 1,
		},
		"I3 rotating-batch before once_only, batch 3": {
			issuance.ReusePolicy{Methods: []string{issuance.ReuseRotatingBatch, issuance.ReuseOnceOnly},
				BatchSize: 3, ReissueTriggerUnused: unused(1), ReissueTriggerLifetimeLeft: time.Hour},
			option(map[string]any{"details": []any{"rotating-batch", "once_only"}, "batch_size": float64(3),
				"reissue_trigger_unused": float64(1), "reissue_trigger_lifetime_left": float64(3600)}),
			3, 3,
		},
		"I4 per-relying-party before limited_time, batch 4": {
			issuance.ReusePolicy{Methods: []string{issuance.ReusePerRelyingParty, issuance.ReuseLimitedTime},
				BatchSize: 4, ReissueTriggerUnused: unused(1), ReissueTriggerLifetimeLeft: time.Hour},
			option(map[string]any{"details": []any{"per-relying-party", "limited_time"}, "batch_size": float64(4),
				"reissue_trigger_unused": float64(1), "reissue_trigger_lifetime_left": float64(3600)}),
			4, 4,
		},
	} {
		t.Run(name, func(t *testing.T) {
			is := newIssuer(t, withPolicy(t, tc.policy))
			if got := publishedPolicy(t, is); !reflect.DeepEqual(got, tc.published) {
				t.Fatalf("published credential_reuse_policy %v, want %v", got, tc.published)
			}
			w := newWalletflowAsking(t, is, walletflow.ProfileHAIP, tc.asks)
			res := receive(t, w, is.offer("eudi")["haip-vci"])
			checkReceived(t, is, "eudi", res.Credentials[0], tc.copies)
			checkSent(t, is, []string{"jwt"}, 1, true)
			checkUnlinkable(t, res.Credentials[0])
		})
	}
}

// I5, I6: walletflow ignores the policy and asks for the provider's batch
// size of 4. The issuer refuses more keys than the policy's batch size
// with invalid_proof, so a wallet that does not implement ETSI TS 119
// 472-3 gets nothing for a type whose policy allows fewer copies than the
// provider. Refusing rather than issuing up to the batch size is an open
// question in the technical design, with refusing as the working
// assumption; were it to become "issue up to the batch size", these cases
// would get 1 and 3 copies.
func TestReusePolicyIgnoredByTheWallet(t *testing.T) {
	for name, tc := range map[string]struct {
		policy issuance.ReusePolicy
		limit  int
	}{
		"I5 limited_time":       {issuance.ReusePolicy{Methods: []string{issuance.ReuseLimitedTime}, ReissueTriggerLifetimeLeft: time.Hour}, 1},
		"I6 once_only, batch 3": {issuance.ReusePolicy{Methods: []string{issuance.ReuseOnceOnly}, BatchSize: 3, ReissueTriggerUnused: unused(1)}, 3},
	} {
		t.Run(name, func(t *testing.T) {
			is := newIssuer(t, withPolicy(t, tc.policy))
			w := newWalletflow(t, is, walletflow.ProfileHAIP)
			ctx := context.Background()
			s, err := w.StartIssuance(ctx, is.offer("eudi")["haip-vci"])
			if err != nil {
				t.Fatalf("start issuance: %v", err)
			}
			defer func() { _ = s.Close(ctx) }()
			if err := s.RedeemPreAuthorizedCode(ctx, ""); err != nil {
				t.Fatalf("redeem pre-authorized code: %v", err)
			}
			res, err := s.RequestCredentials(ctx)
			if err == nil && len(res.Failed) == 1 {
				err = res.Failed[0].Err
			}
			if len(res.Credentials) != 0 {
				t.Fatalf("got %d credentials, want none", len(res.Credentials))
			}
			// The issuer's own reason: the wallet attested 4 keys, more than
			// the policy's limit; not another proof error.
			var refused *wallet.Error
			want := fmt.Sprintf("at most %d keys per request", tc.limit)
			if !errors.As(err, &refused) || refused.Endpoint != wallet.EndpointCredential || refused.HTTPStatus != http.StatusBadRequest ||
				refused.Code != "invalid_proof" || refused.Description != want {
				t.Fatalf("want the credential endpoint's 400 invalid_proof %q, got %v", want, err)
			}
			creds := is.exchanges("/credential")
			if len(creds) != 1 || creds[0].Status != http.StatusBadRequest || !creds[0].JWTKeyAttestation {
				t.Errorf("credential requests: %+v", creds)
			}
		})
	}
}
