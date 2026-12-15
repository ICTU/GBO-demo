package issuance_test

// The batch settings in force: a batch size per provider, published as
// batch_credential_issuance, and a reuse policy per credential
// configuration, published as credential_reuse_policy (ETSI TS 119 472-3
// clause 4.2.4). Cases A (setting) and B (enforcing) of the batch-size slice
// of the credential lifecycle (#745).

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"reflect"
	"sync"
	"testing"
	"time"

	"gbo-demo/eudi-credential-issuer/internal/issuance"
	"gbo-demo/eudi-credential-issuer/internal/memstore"
	"gbo-demo/oid4vc-kit/oid4vci"
	"gbo-demo/oid4vc-kit/testpki"
	"gbo-demo/oid4vc-kit/testwallet"
)

// fakeSettings are settings a test changes between requests.
type fakeSettings struct {
	mu       sync.Mutex
	batch    map[string]int
	policies map[string]issuance.ReusePolicy
	validity map[string]issuance.Validity
	refresh  map[string]issuance.Refresh
}

func newFakeSettings() *fakeSettings {
	return &fakeSettings{batch: map[string]int{}, policies: map[string]issuance.ReusePolicy{},
		validity: map[string]issuance.Validity{}, refresh: map[string]issuance.Refresh{}}
}

func (s *fakeSettings) Validity(configurationID string) (issuance.Validity, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.validity[configurationID]
	return v, ok
}

func (s *fakeSettings) Refresh(configurationID string) (issuance.Refresh, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.refresh[configurationID]
	return r, ok
}

func (s *fakeSettings) setValidity(configurationID string, v issuance.Validity) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.validity[configurationID] = v
}

func (s *fakeSettings) setRefresh(configurationID string, r issuance.Refresh) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh[configurationID] = r
}

func (s *fakeSettings) BatchSize(provider string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n, ok := s.batch[provider]; ok {
		return n
	}
	return issuance.DefaultBatchSize
}

func (s *fakeSettings) ReusePolicy(configurationID string) (issuance.ReusePolicy, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.policies[configurationID]
	return p, ok
}

func (s *fakeSettings) setBatch(provider string, n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.batch[provider] = n
}

// setPolicy sets the policy of a configuration; nil removes it.
func (s *fakeSettings) setPolicy(configurationID string, p *issuance.ReusePolicy) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p == nil {
		delete(s.policies, configurationID)
		return
	}
	s.policies[configurationID] = *p
}

func onceOnly(batch, trigger int) *issuance.ReusePolicy {
	return &issuance.ReusePolicy{Methods: []string{issuance.ReuseOnceOnly}, BatchSize: batch, ReissueTriggerUnused: &trigger}
}

func intPtr(n int) *int { return &n }

// settingsEnv is newEnv with fake settings and a second configuration of
// the tax provider, "income-2025", so two types share one provider.
func settingsEnv(t *testing.T) (env, *fakeSettings) {
	t.Helper()
	cfg, provider := validConfig(t)
	second := cfg.Configurations[0]
	second.ID, second.Scope = "income-2025", "income-2025"
	cfg.Configurations = append(cfg.Configurations, second)
	settings := newFakeSettings()
	cfg.Settings = settings
	store := &countingStore{Store: memstore.New()}
	src := &fakeSource{}
	svc, err := issuance.New(cfg, src, store, store, store, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	return env{svc: svc, store: store, source: src, provider: provider}, settings
}

// metadataOf returns the issuer metadata of target as generic JSON.
func metadataOf(t *testing.T, e env, target issuance.Target) map[string]any {
	t.Helper()
	md, err := e.svc.IssuerMetadataJSON(target)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(md)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// batchSizeOf returns the published batch_credential_issuance.batch_size,
// or 0 when it is left out.
func batchSizeOf(md map[string]any) int {
	b, ok := md["batch_credential_issuance"].(map[string]any)
	if !ok {
		return 0
	}
	n, _ := b["batch_size"].(float64)
	return int(n)
}

// reusePolicyOf returns the credential_reuse_policy of a configuration, or
// nil when it is left out.
func reusePolicyOf(t *testing.T, md map[string]any, configurationID string) any {
	t.Helper()
	configs, _ := md["credential_configurations_supported"].(map[string]any)
	c, ok := configs[configurationID].(map[string]any)
	if !ok {
		t.Fatalf("configuration %s missing from %v", configurationID, configs)
	}
	cm, _ := c["credential_metadata"].(map[string]any)
	return cm["credential_reuse_policy"]
}

func civil(profile string) issuance.Target {
	return issuance.Target{Provider: "civil", Profile: profile}
}

// A1, A2: the batch size is per provider, and read on every request.
func TestBatchSizePerProvider(t *testing.T) {
	e, settings := settingsEnv(t)
	for _, profile := range []string{"nl", "eudi"} {
		if got := batchSizeOf(metadataOf(t, e, tax(profile))); got != issuance.DefaultBatchSize {
			t.Errorf("A1 %s: batch_size = %d, want the default %d", profile, got, issuance.DefaultBatchSize)
		}
	}
	settings.setBatch("tax", 6)
	for _, profile := range []string{"nl", "eudi"} {
		if got := batchSizeOf(metadataOf(t, e, tax(profile))); got != 6 {
			t.Errorf("A2 %s: tax batch_size = %d, want 6", profile, got)
		}
		if got := batchSizeOf(metadataOf(t, e, civil(profile))); got != issuance.DefaultBatchSize {
			t.Errorf("A2 %s: civil batch_size = %d, want %d", profile, got, issuance.DefaultBatchSize)
		}
	}
	settings.setBatch("tax", 1)
	if md := metadataOf(t, e, tax("eudi")); md["batch_credential_issuance"] != nil {
		t.Errorf("batch size 1: batch_credential_issuance = %v, want none", md["batch_credential_issuance"])
	}
}

// A3, A5: the reuse policy is per credential configuration, published only
// on the profiles that serve the EUDI wallets, and gone once removed.
func TestReusePolicyPerConfiguration(t *testing.T) {
	e, settings := settingsEnv(t)
	settings.setPolicy("income", onceOnly(3, 1))
	want := map[string]any{
		"id": "arf_annex_ii",
		"options": []any{map[string]any{
			"details":                []any{"once_only"},
			"batch_size":             float64(3),
			"reissue_trigger_unused": float64(1),
		}},
	}
	md := metadataOf(t, e, tax("eudi"))
	if got := reusePolicyOf(t, md, "income"); !reflect.DeepEqual(got, want) {
		t.Errorf("A3: income credential_reuse_policy = %v, want %v", got, want)
	}
	if got := reusePolicyOf(t, md, "income-2025"); got != nil {
		t.Errorf("A3: income-2025 of the same provider has credential_reuse_policy %v, want none", got)
	}
	if got := batchSizeOf(md); got != issuance.DefaultBatchSize {
		t.Errorf("A3: the provider's batch_size = %d, want %d next to the policy", got, issuance.DefaultBatchSize)
	}
	if got := reusePolicyOf(t, metadataOf(t, e, tax("nl")), "income"); got != nil {
		t.Errorf("the nl profile publishes credential_reuse_policy %v, want none", got)
	}
	settings.setPolicy("income", nil)
	if got := reusePolicyOf(t, metadataOf(t, e, tax("eudi")), "income"); got != nil {
		t.Errorf("A5: removed policy still published: %v", got)
	}
}

// A4: the issuer decides what a valid reuse policy is (ETSI TS 119 472-3
// clauses 4.2.4.2-07 to 4.2.4.2-11).
func TestReusePolicyValidation(t *testing.T) {
	for name, tc := range map[string]struct {
		policy issuance.ReusePolicy
		valid  bool
	}{
		"once_only, batch 3, trigger 1": {*onceOnly(3, 1), true},
		"once_only, batch 2, trigger 1": {*onceOnly(2, 1), true},
		// ETSI sets no lower bound, but the EUDI reference library for
		// iOS drops the whole policy at 0.
		"once_only, trigger 0":            {*onceOnly(2, 0), false},
		"batch size below 2":              {*onceOnly(1, 0), false},
		"negative trigger":                {*onceOnly(3, -1), false},
		"trigger equal to the batch size": {*onceOnly(3, 3), false},
		"trigger above the batch size":    {*onceOnly(3, 4), false},
		"no method":                       {issuance.ReusePolicy{BatchSize: 3, ReissueTriggerUnused: intPtr(1)}, false},
		"once_only without a trigger":     {issuance.ReusePolicy{Methods: []string{issuance.ReuseOnceOnly}, BatchSize: 3}, false},
		"an unknown method":               {issuance.ReusePolicy{Methods: []string{"twice_only"}, BatchSize: 3, ReissueTriggerUnused: intPtr(1)}, false},
		"limited-time spelled with a hyphen": {
			issuance.ReusePolicy{Methods: []string{"limited-time"}, ReissueTriggerLifetimeLeft: time.Hour}, false},
	} {
		t.Run(name, func(t *testing.T) {
			if err := tc.policy.Validate(); (err == nil) != tc.valid {
				t.Errorf("Validate() = %v, want valid %v", err, tc.valid)
			}
		})
	}
	for size, valid := range map[int]bool{-1: false, 0: false, 1: true, 2: true, 10: true} {
		if err := issuance.ValidateBatchSize(size); (err == nil) != valid {
			t.Errorf("ValidateBatchSize(%d) = %v, want valid %v", size, err, valid)
		}
	}
}

// attestedKeys returns a key attestation proof for n new keys, with a
// c_nonce of target.
func attestedKeys(t *testing.T, e env, target issuance.Target, n int) *oid4vci.Proofs {
	t.Helper()
	nonce, err := e.svc.Nonce(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	keys := make([]*ecdsa.PrivateKey, n)
	for i := range keys {
		keys[i] = testpki.NewKey(t)
	}
	return &oid4vci.Proofs{Attestation: []string{e.provider.KeyAttestation(t, keys, nonce, time.Now().Add(time.Hour))}}
}

// jwtProofs returns n jwt proofs, each with a new key, for target.
func jwtProofs(t *testing.T, e env, target issuance.Target, n int) *oid4vci.Proofs {
	t.Helper()
	nonce, err := e.svc.Nonce(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	proofs := &oid4vci.Proofs{}
	for range n {
		proofs.JWT = append(proofs.JWT, testwallet.JWTProof(t, testpki.NewKey(t), e.svc.Identifier(target), nonce, ""))
	}
	return proofs
}

// issueKeys redeems a new offer for configuration on profile and asks for
// one credential per key of proofs(target).
func issueKeys(t *testing.T, e env, profile, configuration string, proofs func(issuance.Target) *oid4vci.Proofs) (oid4vci.CredentialResponse, error) {
	t.Helper()
	_, c := code(t, e, profile, "", configuration)
	tok, dpopKey, err := token(t, e, profile, c)
	if err != nil {
		t.Fatal(err)
	}
	return credentialAt(t, e, tax(profile), tok, dpopKey, proofs(tax(profile)))
}

// B1, B2, B3: the batch size in force is the policy's for a configuration
// with one, the provider's otherwise. Fewer keys give fewer credentials;
// more keys are refused.
func TestBatchSizeInForce(t *testing.T) {
	e, settings := settingsEnv(t)
	settings.setBatch("tax", 6)
	settings.setPolicy("income", onceOnly(3, 1))
	attested := func(n int) func(issuance.Target) *oid4vci.Proofs {
		return func(target issuance.Target) *oid4vci.Proofs { return attestedKeys(t, e, target, n) }
	}
	for name, tc := range map[string]struct {
		configuration string
		keys          int
		want          int // 0: refused with invalid_proof
	}{
		"B1 policy: as many keys as the batch size": {"income", 3, 3},
		"B2 policy: fewer keys":                     {"income", 2, 2},
		"B2 policy: one key":                        {"income", 1, 1},
		"B3 policy: more keys":                      {"income", 4, 0},
		"B1 provider: as many keys as its batch":    {"income-2025", 6, 6},
		"B3 provider: more keys":                    {"income-2025", 7, 0},
	} {
		t.Run(name, func(t *testing.T) {
			resp, err := issueKeys(t, e, "eudi", tc.configuration, attested(tc.keys))
			if tc.want == 0 {
				refusedWith(t, err, oid4vci.ErrInvalidProof)
				return
			}
			if err != nil || len(resp.Credentials) != tc.want {
				t.Fatalf("credentials = %d, %v; want %d", len(resp.Credentials), err, tc.want)
			}
		})
	}
}

// The nl profile does not publish the policy, so the NL Wallet is held to
// the provider's batch size.
func TestBatchSizeOnTheNLProfileIgnoresThePolicy(t *testing.T) {
	e, settings := settingsEnv(t)
	settings.setPolicy("income", onceOnly(2, 1))
	resp, err := issueKeys(t, e, "nl", "income", func(target issuance.Target) *oid4vci.Proofs {
		return jwtProofs(t, e, target, issuance.DefaultBatchSize)
	})
	if err != nil || len(resp.Credentials) != issuance.DefaultBatchSize {
		t.Fatalf("credentials = %d, %v; want %d", len(resp.Credentials), err, issuance.DefaultBatchSize)
	}
}

// B4: the setting in force at the credential request counts, not the one at
// the offer or the token.
func TestBatchSizeChangedAfterTheToken(t *testing.T) {
	e, settings := settingsEnv(t)
	settings.setPolicy("income", onceOnly(4, 1))
	_, c := code(t, e, "eudi", "", "income")
	tok, dpopKey, err := token(t, e, "eudi", c)
	if err != nil {
		t.Fatal(err)
	}
	settings.setPolicy("income", onceOnly(2, 1))
	_, err = credentialAt(t, e, tax("eudi"), tok, dpopKey, attestedKeys(t, e, tax("eudi"), 3))
	refusedWith(t, err, oid4vci.ErrInvalidProof)
}

// B5: a re-issuance with a refresh token follows the setting in force at
// the refresh.
func TestBatchSizeAtRefresh(t *testing.T) {
	e, settings := settingsEnv(t)
	settings.setPolicy("income", onceOnly(2, 1))
	_, c := code(t, e, "eudi", "", "income")
	tok, dpopKey, err := token(t, e, "eudi", c)
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := credentialAt(t, e, tax("eudi"), tok, dpopKey, attestedKeys(t, e, tax("eudi"), 2)); err != nil || len(resp.Credentials) != 2 {
		t.Fatalf("first issuance = %d, %v", len(resp.Credentials), err)
	}
	settings.setPolicy("income", onceOnly(3, 1))
	again := refresh(t, e, tax("eudi"), tok.RefreshToken, dpopKey)
	resp, err := credentialAt(t, e, tax("eudi"), again, dpopKey, attestedKeys(t, e, tax("eudi"), 3))
	if err != nil || len(resp.Credentials) != 3 {
		t.Fatalf("re-issuance = %d, %v; want 3", len(resp.Credentials), err)
	}
}

// refresh redeems a refresh token at target with the DPoP key it is bound
// to.
func refresh(t *testing.T, e env, target issuance.Target, refreshToken string, dpopKey *ecdsa.PrivateKey) oid4vci.TokenResponse {
	t.Helper()
	ctx := context.Background()
	wiaKey := testpki.NewKey(t)
	challenge, err := e.svc.Challenge(ctx, target)
	if err != nil {
		t.Fatal(err)
	}
	id := e.svc.Identifier(target)
	resp, err := e.svc.Token(ctx, issuance.TokenRequest{
		Target: target, GrantType: oid4vci.GrantRefreshToken, RefreshToken: refreshToken,
		ClientAttestation:    e.provider.WIA(t, client, wiaKey, time.Now().Add(time.Hour)),
		ClientAttestationPoP: testwallet.PoP(t, wiaKey, client, id, challenge),
		DPoP:                 []string{testwallet.DPoP(t, dpopKey, "POST", id+"/token", "")},
	})
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	return resp
}

// A reuse policy with a batch never stands next to metadata that says the
// issuer issues no batches: on a profile that publishes the policy,
// batch_credential_issuance carries at least its batch size.
func TestBatchMetadataCoversThePolicies(t *testing.T) {
	e, settings := settingsEnv(t)
	settings.setBatch("tax", 1)
	settings.setPolicy("income", onceOnly(3, 1))
	if got := batchSizeOf(metadataOf(t, e, tax("eudi"))); got != 3 {
		t.Errorf("eudi: batch_size = %d, want 3 from the policy", got)
	}
	if md := metadataOf(t, e, tax("nl")); md["batch_credential_issuance"] != nil {
		t.Errorf("nl publishes no policy, so no batch: %v", md["batch_credential_issuance"])
	}
	settings.setBatch("tax", 6)
	if got := batchSizeOf(metadataOf(t, e, tax("eudi"))); got != 6 {
		t.Errorf("eudi: batch_size = %d, want the provider's 6", got)
	}
}

// The other reuse methods of ARF Annex II (#733): limited_time,
// rotating-batch and per-relying-party, cases H1 to H11.

func limitedTime(left time.Duration) *issuance.ReusePolicy {
	return &issuance.ReusePolicy{Methods: []string{issuance.ReuseLimitedTime}, ReissueTriggerLifetimeLeft: left}
}

// H1 to H4: the policy is published with the fields its methods need, and
// no other; the base method comes last.
func TestReuseMethodsMetadata(t *testing.T) {
	e, settings := settingsEnv(t)
	option := func(fields map[string]any) any {
		return map[string]any{"id": "arf_annex_ii", "options": []any{fields}}
	}
	for name, tc := range map[string]struct {
		policy *issuance.ReusePolicy
		want   any
	}{
		"H1 once_only": {onceOnly(4, 1), option(map[string]any{
			"details": []any{"once_only"}, "batch_size": float64(4), "reissue_trigger_unused": float64(1)})},
		"H2 limited_time": {limitedTime(2 * time.Hour), option(map[string]any{
			"details": []any{"limited_time"}, "reissue_trigger_lifetime_left": float64(7200)})},
		"H3 rotating-batch before once_only": {&issuance.ReusePolicy{
			Methods:   []string{issuance.ReuseRotatingBatch, issuance.ReuseOnceOnly},
			BatchSize: 4, ReissueTriggerUnused: intPtr(1), ReissueTriggerLifetimeLeft: time.Hour,
		}, option(map[string]any{
			"details": []any{"rotating-batch", "once_only"}, "batch_size": float64(4),
			"reissue_trigger_unused": float64(1), "reissue_trigger_lifetime_left": float64(3600)})},
		"H4 per-relying-party before limited_time": {&issuance.ReusePolicy{
			Methods:   []string{issuance.ReusePerRelyingParty, issuance.ReuseLimitedTime},
			BatchSize: 4, ReissueTriggerUnused: intPtr(1), ReissueTriggerLifetimeLeft: time.Hour,
		}, option(map[string]any{
			"details": []any{"per-relying-party", "limited_time"}, "batch_size": float64(4),
			"reissue_trigger_unused": float64(1), "reissue_trigger_lifetime_left": float64(3600)})},
		"rotating-batch before limited_time": {&issuance.ReusePolicy{
			Methods:   []string{issuance.ReuseRotatingBatch, issuance.ReuseLimitedTime},
			BatchSize: 4, ReissueTriggerLifetimeLeft: time.Hour,
		}, option(map[string]any{
			"details": []any{"rotating-batch", "limited_time"}, "batch_size": float64(4),
			"reissue_trigger_lifetime_left": float64(3600)})},
	} {
		t.Run(name, func(t *testing.T) {
			if err := tc.policy.Validate(); err != nil {
				t.Fatalf("Validate() = %v", err)
			}
			settings.setPolicy("income", tc.policy)
			if got := reusePolicyOf(t, metadataOf(t, e, tax("eudi")), "income"); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("credential_reuse_policy = %v, want %v", got, tc.want)
			}
		})
	}
}

// H2 to H4: a wallet gets at most the batch size per credential request,
// and one for limited_time alone; more keys are refused.
func TestReuseMethodsPerRequest(t *testing.T) {
	e, settings := settingsEnv(t)
	settings.setBatch("tax", 6)
	attested := func(n int) func(issuance.Target) *oid4vci.Proofs {
		return func(target issuance.Target) *oid4vci.Proofs { return attestedKeys(t, e, target, n) }
	}
	rotating := &issuance.ReusePolicy{Methods: []string{issuance.ReuseRotatingBatch, issuance.ReuseOnceOnly},
		BatchSize: 4, ReissueTriggerUnused: intPtr(1), ReissueTriggerLifetimeLeft: time.Hour}
	perRP := &issuance.ReusePolicy{Methods: []string{issuance.ReusePerRelyingParty, issuance.ReuseLimitedTime},
		BatchSize: 4, ReissueTriggerUnused: intPtr(1), ReissueTriggerLifetimeLeft: time.Hour}
	for name, tc := range map[string]struct {
		policy *issuance.ReusePolicy
		keys   int
		want   int // 0: refused with invalid_proof
	}{
		"H2 limited_time: one key":                   {limitedTime(2 * time.Hour), 1, 1},
		"H2 limited_time: two keys":                  {limitedTime(2 * time.Hour), 2, 0},
		"H3 rotating-batch: as many as the batch":    {rotating, 4, 4},
		"H3 rotating-batch: more than the batch":     {rotating, 5, 0},
		"H4 per-relying-party: as many as the batch": {perRP, 4, 4},
		"H4 per-relying-party: more than the batch":  {perRP, 5, 0},
	} {
		t.Run(name, func(t *testing.T) {
			settings.setPolicy("income", tc.policy)
			resp, err := issueKeys(t, e, "eudi", "income", attested(tc.keys))
			if tc.want == 0 {
				refusedWith(t, err, oid4vci.ErrInvalidProof)
				return
			}
			if err != nil || len(resp.Credentials) != tc.want {
				t.Fatalf("credentials = %d, %v; want %d", len(resp.Credentials), err, tc.want)
			}
		})
	}
}

// H5, H6, H7, H9: the issuer refuses a policy without exactly one base
// method last, or without the fields its methods need (ETSI TS 119 472-3
// clauses 4.2.4.2-03 to 4.2.4.2-13, clause 4.2.4.2-09 as amended by
// Regulation (EU) 2026/1731).
func TestReuseMethodsValidation(t *testing.T) {
	for name, tc := range map[string]struct {
		policy issuance.ReusePolicy
		valid  bool
	}{
		"H5 rotating-batch alone": {issuance.ReusePolicy{Methods: []string{issuance.ReuseRotatingBatch},
			BatchSize: 4, ReissueTriggerLifetimeLeft: time.Hour}, false},
		"H5 per-relying-party alone": {issuance.ReusePolicy{Methods: []string{issuance.ReusePerRelyingParty},
			BatchSize: 4, ReissueTriggerUnused: intPtr(1), ReissueTriggerLifetimeLeft: time.Hour}, false},
		"H6 once_only and limited_time": {issuance.ReusePolicy{Methods: []string{issuance.ReuseOnceOnly, issuance.ReuseLimitedTime},
			BatchSize: 4, ReissueTriggerUnused: intPtr(1), ReissueTriggerLifetimeLeft: time.Hour}, false},
		"H7 per-relying-party without a trigger on unused": {issuance.ReusePolicy{Methods: []string{issuance.ReusePerRelyingParty, issuance.ReuseLimitedTime},
			BatchSize: 4, ReissueTriggerLifetimeLeft: time.Hour}, false},
		"H9 limited_time without a trigger on lifetime left": {*limitedTime(0), false},
		"H9 rotating-batch without a trigger on lifetime left": {issuance.ReusePolicy{Methods: []string{issuance.ReuseRotatingBatch, issuance.ReuseOnceOnly},
			BatchSize: 4, ReissueTriggerUnused: intPtr(1)}, false},
		"the base method first": {issuance.ReusePolicy{Methods: []string{issuance.ReuseOnceOnly, issuance.ReuseRotatingBatch},
			BatchSize: 4, ReissueTriggerUnused: intPtr(1), ReissueTriggerLifetimeLeft: time.Hour}, false},
		"a method twice": {issuance.ReusePolicy{Methods: []string{issuance.ReuseRotatingBatch, issuance.ReuseRotatingBatch, issuance.ReuseOnceOnly},
			BatchSize: 4, ReissueTriggerUnused: intPtr(1), ReissueTriggerLifetimeLeft: time.Hour}, false},
		"limited_time with a batch size":        {issuance.ReusePolicy{Methods: []string{issuance.ReuseLimitedTime}, BatchSize: 4, ReissueTriggerLifetimeLeft: time.Hour}, false},
		"limited_time with a trigger on unused": {issuance.ReusePolicy{Methods: []string{issuance.ReuseLimitedTime}, ReissueTriggerUnused: intPtr(0), ReissueTriggerLifetimeLeft: time.Hour}, false},
		"once_only with a trigger on lifetime left": {issuance.ReusePolicy{Methods: []string{issuance.ReuseOnceOnly},
			BatchSize: 4, ReissueTriggerUnused: intPtr(1), ReissueTriggerLifetimeLeft: time.Hour}, false},
		"limited_time, lifetime left not whole seconds": {*limitedTime(1500 * time.Millisecond), false},
		"per-relying-party before limited_time, trigger on unused 0": {issuance.ReusePolicy{Methods: []string{issuance.ReusePerRelyingParty, issuance.ReuseLimitedTime},
			BatchSize: 4, ReissueTriggerUnused: intPtr(0), ReissueTriggerLifetimeLeft: time.Hour}, false},
		"per-relying-party, trigger on unused at the batch size": {issuance.ReusePolicy{Methods: []string{issuance.ReusePerRelyingParty, issuance.ReuseOnceOnly},
			BatchSize: 4, ReissueTriggerUnused: intPtr(4), ReissueTriggerLifetimeLeft: time.Hour}, false},
		"both optional methods before once_only": {issuance.ReusePolicy{Methods: []string{issuance.ReusePerRelyingParty, issuance.ReuseRotatingBatch, issuance.ReuseOnceOnly},
			BatchSize: 4, ReissueTriggerUnused: intPtr(1), ReissueTriggerLifetimeLeft: time.Hour}, true},
		"limited_time, lifetime left 1 second": {*limitedTime(time.Second), true},
	} {
		t.Run(name, func(t *testing.T) {
			if err := tc.policy.Validate(); (err == nil) != tc.valid {
				t.Errorf("Validate() = %v, want valid %v", err, tc.valid)
			}
		})
	}
}

// H8, H11: the trigger on lifetime left is shorter than the shortest
// validity a credential of the type can get, or the wallet would ask for a
// new credential as soon as it has one.
func TestLifetimeLeftWithinValidity(t *testing.T) {
	for name, tc := range map[string]struct {
		validity issuance.Validity
		left     time.Duration
		valid    bool
	}{
		"H11 short (24h), 1h left":       {issuance.Validity{Kind: issuance.ValidityShort}, time.Hour, true},
		"H8 short (24h), 24h left":       {issuance.Validity{Kind: issuance.ValidityShort}, 24 * time.Hour, false},
		"H8 30 minutes, 30 minutes left": {issuance.Validity{Kind: issuance.ValidityMinutes, Minutes: 30}, 30 * time.Minute, false},
		"30 minutes, 29 minutes left":    {issuance.Validity{Kind: issuance.ValidityMinutes, Minutes: 30}, 29 * time.Minute, true},
		"H8 1 day, 2 days left":          {issuance.Validity{Kind: issuance.ValidityDays, Days: 1}, 48 * time.Hour, false},
		// An offer without a revocation reference gives 24 hours, however
		// many days.
		"H8 7 days, 48h left":   {issuance.Validity{Kind: issuance.ValidityDays, Days: 7}, 48 * time.Hour, false},
		"H8 365 days, 24h left": {issuance.Validity{Kind: issuance.ValidityDays, Days: 365}, 24 * time.Hour, false},
		"365 days, 23h left":    {issuance.Validity{Kind: issuance.ValidityDays, Days: 365}, 23 * time.Hour, true},
	} {
		t.Run(name, func(t *testing.T) {
			if err := issuance.ValidateLifetimeLeft(tc.validity, *limitedTime(tc.left)); (err == nil) != tc.valid {
				t.Errorf("ValidateLifetimeLeft() = %v, want valid %v", err, tc.valid)
			}
		})
	}
	if err := issuance.ValidateLifetimeLeft(issuance.Validity{Kind: issuance.ValidityMinutes, Minutes: 1}, *onceOnly(4, 1)); err != nil {
		t.Errorf("once_only has no trigger on lifetime left, so any validity fits: %v", err)
	}
}
