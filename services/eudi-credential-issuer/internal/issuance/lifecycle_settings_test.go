package issuance_test

// Validity and refresh per credential configuration, and the test clock of
// the issuer's own timers. Cases G (validity), H (re-issuance), R (refresh)
// and T (test clock).

import (
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"gbo-demo/eudi-credential-issuer/internal/issuance"
	"gbo-demo/eudi-credential-issuer/internal/memstore"
	"gbo-demo/oid4vc-kit/oid4vci"
	"gbo-demo/oid4vc-kit/testwallet"
)

// testClock is a TimerClock a test moves.
type testClock struct {
	mu     sync.Mutex
	offset time.Duration
}

func (c *testClock) Offset() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.offset
}

func (c *testClock) set(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.offset = d
}

// serviceTime is the issuer's real time in a test: time.Now unless set. The
// test wallet signs with time.Now, and the issuer accepts its proofs within
// 60 seconds, so a set time stays that close to the real one.
type serviceTime struct {
	mu sync.Mutex
	at time.Time
}

func (s *serviceTime) now() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.at.IsZero() {
		return time.Now()
	}
	return s.at
}

func (s *serviceTime) set(at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.at = at
}

// lifecycleEnv is settingsEnv with recorded events and a test clock.
func lifecycleEnv(t *testing.T) (env, *fakeSettings, *recordedEvents, *testClock) {
	t.Helper()
	e, settings, events, clock, _ := lifecycleEnvAt(t)
	return e, settings, events, clock
}

// lifecycleEnvAt is lifecycleEnv with the issuer's real time in the test's
// hands, and options for its configuration.
func lifecycleEnvAt(t *testing.T, options ...func(*issuance.Config)) (env, *fakeSettings, *recordedEvents, *testClock, *serviceTime) {
	t.Helper()
	cfg, provider := validConfig(t)
	for _, o := range options {
		o(&cfg)
	}
	second := cfg.Configurations[0]
	second.ID, second.Scope = "income-2025", "income-2025"
	cfg.Configurations = append(cfg.Configurations, second)
	settings, events, clock := newFakeSettings(), &recordedEvents{}, &testClock{}
	cfg.Settings, cfg.Events, cfg.TimerClock = settings, events, clock
	store := &countingStore{Store: memstore.New()}
	src := &fakeSource{}
	at := &serviceTime{}
	svc, err := issuance.New(cfg, src, store, store, store, at.now)
	if err != nil {
		t.Fatal(err)
	}
	return env{svc: svc, store: store, source: src, provider: provider}, settings, events, clock, at
}

// payload returns the claims of the issuer-signed JWT of an SD-JWT VC,
// unverified: the tests here only read nbf, exp and status.
func payload(t *testing.T, credential string) map[string]any {
	t.Helper()
	parts := strings.Split(strings.SplitN(credential, "~", 2)[0], ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWS: %q", credential)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		t.Fatal(err)
	}
	return claims
}

// window returns nbf and exp of a credential.
func window(t *testing.T, credential string) (time.Time, time.Time) {
	t.Helper()
	c := payload(t, credential)
	nbf, okNbf := c["nbf"].(float64)
	exp, okExp := c["exp"].(float64)
	if !okNbf || !okExp {
		t.Fatalf("nbf %v, exp %v", c["nbf"], c["exp"])
	}
	return time.Unix(int64(nbf), 0).UTC(), time.Unix(int64(exp), 0).UTC()
}

func hasStatus(t *testing.T, credential string) bool {
	t.Helper()
	return payload(t, credential)["status"] != nil
}

// issueOne runs an offer for configuration with reference through token
// and credential on the eudi profile, and returns the first credential and
// the token response.
func issueOne(t *testing.T, e env, reference, configuration string) (string, oid4vci.TokenResponse) {
	t.Helper()
	_, c := code(t, e, "eudi", reference, configuration)
	tok, dpopKey, err := token(t, e, "eudi", c)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := credentialAt(t, e, tax("eudi"), tok, dpopKey, attestedKeys(t, e, tax("eudi"), 1))
	if err != nil {
		t.Fatal(err)
	}
	return resp.Credentials[0].Credential, tok
}

// wantWindow requires a credential valid for d from a start rounded to
// unit, with the current time inside.
func wantWindow(t *testing.T, name, credential string, unit, d time.Duration) {
	t.Helper()
	nbf, exp := window(t, credential)
	now := time.Now()
	if !nbf.Equal(nbf.Truncate(unit)) || exp.Sub(nbf) != d || now.Before(nbf) || !now.Before(exp) {
		t.Errorf("%s: nbf %v, exp %v; want %v from the start of the %v, now included", name, nbf, exp, d, unit)
	}
}

func TestValidityPerConfiguration(t *testing.T) {
	t.Run("G1 days, with a reference: from the start of the day, with a status reference", func(t *testing.T) {
		e, settings, _, _ := lifecycleEnv(t)
		settings.setValidity("income", issuance.Validity{Kind: issuance.ValidityDays, Days: 30})
		cred, _ := issueOne(t, e, "case-g1", "income")
		wantWindow(t, "income", cred, 24*time.Hour, 30*24*time.Hour)
		if !hasStatus(t, cred) {
			t.Error("a credential valid for days must carry a status reference")
		}
	})
	t.Run("G1 without a setting the configured valid_days hold", func(t *testing.T) {
		e, _, _, _ := lifecycleEnv(t)
		cred, _ := issueOne(t, e, "case-g1b", "income")
		wantWindow(t, "income", cred, 24*time.Hour, 365*24*time.Hour)
	})
	t.Run("G2 short: 24 hours from the start of the hour, without a status reference, also with a reference", func(t *testing.T) {
		e, settings, _, _ := lifecycleEnv(t)
		settings.setValidity("income", issuance.Validity{Kind: issuance.ValidityShort})
		cred, _ := issueOne(t, e, "case-g2", "income")
		wantWindow(t, "income", cred, time.Hour, 24*time.Hour)
		if hasStatus(t, cred) {
			t.Error("a short-lived credential carries no status reference")
		}
	})
	t.Run("G3 minutes: from the start of the minute, without a status reference", func(t *testing.T) {
		e, settings, _, _ := lifecycleEnv(t)
		settings.setValidity("income", issuance.Validity{Kind: issuance.ValidityMinutes, Minutes: 15})
		cred, _ := issueOne(t, e, "case-g3", "income")
		wantWindow(t, "income", cred, time.Minute, 15*time.Minute)
		if hasStatus(t, cred) {
			t.Error("a credential valid for minutes carries no status reference")
		}
	})
	t.Run("G3 the setting is per type: the other type keeps its validity", func(t *testing.T) {
		e, settings, _, _ := lifecycleEnv(t)
		settings.setValidity("income", issuance.Validity{Kind: issuance.ValidityMinutes, Minutes: 15})
		cred, _ := issueOne(t, e, "case-g3b", "income-2025")
		wantWindow(t, "income-2025", cred, 24*time.Hour, 365*24*time.Hour)
	})
	t.Run("G6 a change does not touch a session that exists", func(t *testing.T) {
		e, settings, _, _ := lifecycleEnv(t)
		_, c := code(t, e, "eudi", "case-g6", "income")
		settings.setValidity("income", issuance.Validity{Kind: issuance.ValidityMinutes, Minutes: 15})
		tok, dpopKey, err := token(t, e, "eudi", c)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := credentialAt(t, e, tax("eudi"), tok, dpopKey, attestedKeys(t, e, tax("eudi"), 1))
		if err != nil {
			t.Fatal(err)
		}
		wantWindow(t, "offered before the change", resp.Credentials[0].Credential, 24*time.Hour, 365*24*time.Hour)
	})
}

// The NL Wallet refuses a credential without a status reference, so on nl a
// short-lived one carries it too, with the same validity.
func TestShortLivedCredentialForTheNLWallet(t *testing.T) {
	for name, tc := range map[string]struct {
		validity issuance.Validity
		unit, d  time.Duration
	}{
		"short":   {issuance.Validity{Kind: issuance.ValidityShort}, time.Hour, 24 * time.Hour},
		"minutes": {issuance.Validity{Kind: issuance.ValidityMinutes, Minutes: 15}, time.Minute, 15 * time.Minute},
	} {
		t.Run(name, func(t *testing.T) {
			e, settings, _, _ := lifecycleEnv(t)
			settings.setValidity("income", tc.validity)
			resp, err := issueKeys(t, e, "nl", "income", func(target issuance.Target) *oid4vci.Proofs { return attestedKeys(t, e, target, 2) })
			if err != nil {
				t.Fatal(err)
			}
			if len(resp.Credentials) != 2 {
				t.Fatalf("%d credentials, want 2", len(resp.Credentials))
			}
			for _, c := range resp.Credentials {
				wantWindow(t, "income", c.Credential, tc.unit, tc.d)
				if !hasStatus(t, c.Credential) {
					t.Error("the NL Wallet needs a status reference")
				}
			}
		})
	}
}

// G4: what a validity may be.
func TestValidityValidation(t *testing.T) {
	valid := []issuance.Validity{
		{Kind: issuance.ValidityDays, Days: 1},
		{Kind: issuance.ValidityDays, Days: 3650},
		{Kind: issuance.ValidityShort},
		{Kind: issuance.ValidityMinutes, Minutes: 1},
		{Kind: issuance.ValidityMinutes, Minutes: 1439},
	}
	for _, v := range valid {
		if err := v.Validate(); err != nil {
			t.Errorf("%+v: %v", v, err)
		}
	}
	invalid := map[string]issuance.Validity{
		"0 days":                {Kind: issuance.ValidityDays},
		"more than 10 years":    {Kind: issuance.ValidityDays, Days: 3651},
		"0 minutes":             {Kind: issuance.ValidityMinutes},
		"24 hours in minutes":   {Kind: issuance.ValidityMinutes, Minutes: 1440},
		"short with days":       {Kind: issuance.ValidityShort, Days: 2},
		"days with minutes":     {Kind: issuance.ValidityDays, Days: 2, Minutes: 5},
		"an unknown kind":       {Kind: "weeks", Days: 2},
		"no kind":               {Days: 2},
		"negative minutes":      {Kind: issuance.ValidityMinutes, Minutes: -5},
		"minutes with days set": {Kind: issuance.ValidityMinutes, Minutes: 5, Days: 1},
	}
	for name, v := range invalid {
		if err := v.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestReissuanceValidity(t *testing.T) {
	t.Run("H1 H2 a re-issuance gets the validity in force now, not that of the first issuance", func(t *testing.T) {
		e, settings, _, _ := lifecycleEnv(t)
		_, c := code(t, e, "eudi", "case-h1", "income")
		tok, dpopKey, err := token(t, e, "eudi", c)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := credentialAt(t, e, tax("eudi"), tok, dpopKey, attestedKeys(t, e, tax("eudi"), 1)); err != nil {
			t.Fatal(err)
		}
		settings.setValidity("income", issuance.Validity{Kind: issuance.ValidityDays, Days: 30})
		again := refresh(t, e, tax("eudi"), tok.RefreshToken, dpopKey)
		resp, err := credentialAt(t, e, tax("eudi"), again, dpopKey, attestedKeys(t, e, tax("eudi"), 1))
		if err != nil {
			t.Fatal(err)
		}
		wantWindow(t, "re-issued", resp.Credentials[0].Credential, 24*time.Hour, 30*24*time.Hour)
		if !hasStatus(t, resp.Credentials[0].Credential) {
			t.Error("a re-issued credential valid for days carries a status reference")
		}
	})
	t.Run("H3 a re-issuance of a short type has no status reference", func(t *testing.T) {
		e, settings, _, _ := lifecycleEnv(t)
		settings.setValidity("income", issuance.Validity{Kind: issuance.ValidityMinutes, Minutes: 10})
		_, c := code(t, e, "eudi", "case-h3", "income")
		tok, dpopKey, err := token(t, e, "eudi", c)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := credentialAt(t, e, tax("eudi"), tok, dpopKey, attestedKeys(t, e, tax("eudi"), 1)); err != nil {
			t.Fatal(err)
		}
		again := refresh(t, e, tax("eudi"), tok.RefreshToken, dpopKey)
		resp, err := credentialAt(t, e, tax("eudi"), again, dpopKey, attestedKeys(t, e, tax("eudi"), 1))
		if err != nil {
			t.Fatal(err)
		}
		cred := resp.Credentials[0].Credential
		wantWindow(t, "re-issued", cred, time.Minute, 10*time.Minute)
		if hasStatus(t, cred) {
			t.Error("a re-issued credential valid for minutes carries no status reference")
		}
	})
}

func TestRefreshPerConfiguration(t *testing.T) {
	t.Run("R1 refresh off: no refresh token", func(t *testing.T) {
		e, settings, _, _ := lifecycleEnv(t)
		settings.setRefresh("income", issuance.Refresh{})
		_, tok := issueOne(t, e, "case-r1", "income")
		if tok.RefreshToken != "" {
			t.Error("a type without refresh gets no refresh token")
		}
	})
	t.Run("R2 T1 refresh on with lifetime L: refused after L by the test clock, in the session's timeline", func(t *testing.T) {
		e, settings, events, clock := lifecycleEnv(t)
		settings.setRefresh("income", issuance.Refresh{Enabled: true, Lifetime: time.Hour})
		_, c := code(t, e, "eudi", "case-r2", "income")
		tok, dpopKey, err := token(t, e, "eudi", c)
		if err != nil {
			t.Fatal(err)
		}
		if tok.RefreshToken == "" {
			t.Fatal("no refresh token")
		}
		clock.set(59 * time.Minute)
		again := refresh(t, e, tax("eudi"), tok.RefreshToken, dpopKey)
		clock.set(61 * time.Minute)
		refusedWith(t, refreshing(t, e, tax("eudi"), again.RefreshToken, dpopKey), oid4vci.ErrInvalidGrant)
		refused := events.ofKind(issuance.EventTokenRefused)
		if len(refused) != 1 {
			t.Fatalf("token_refused events = %d, want 1", len(refused))
		}
		if refused[0].Session != events.ofKind(issuance.EventTokenIssued)[0].Session {
			t.Error("the refusal is not in the timeline of the session the token belongs to")
		}
		if refused[0].ClockOffsetSeconds != 61*60 {
			t.Errorf("clock offset in the event = %d, want %d", refused[0].ClockOffsetSeconds, 61*60)
		}
		if at := refused[0].At; time.Since(at) > time.Minute || time.Since(at) < 0 {
			t.Errorf("the event time %v is not the real time", at)
		}
	})
	t.Run("R3 two types: the shortest lifetime holds", func(t *testing.T) {
		e, settings, _, clock := lifecycleEnv(t)
		settings.setRefresh("income", issuance.Refresh{Enabled: true, Lifetime: time.Hour})
		settings.setRefresh("income-2025", issuance.Refresh{Enabled: true, Lifetime: 48 * time.Hour})
		_, c := code(t, e, "eudi", "case-r3", "income", "income-2025")
		tok, dpopKey, err := token(t, e, "eudi", c)
		if err != nil {
			t.Fatal(err)
		}
		clock.set(2 * time.Hour)
		refusedWith(t, refreshing(t, e, tax("eudi"), tok.RefreshToken, dpopKey), oid4vci.ErrInvalidGrant)
	})
	t.Run("R3 two types: refresh off for one, no refresh token", func(t *testing.T) {
		e, settings, _, _ := lifecycleEnv(t)
		settings.setRefresh("income-2025", issuance.Refresh{})
		_, c := code(t, e, "eudi", "case-r3b", "income", "income-2025")
		tok, _, err := token(t, e, "eudi", c)
		if err != nil {
			t.Fatal(err)
		}
		if tok.RefreshToken != "" {
			t.Error("a session with a type without refresh gets no refresh token")
		}
	})
	t.Run("R4 a refresh token keeps the lifetime it was issued with", func(t *testing.T) {
		e, settings, _, clock := lifecycleEnv(t)
		settings.setRefresh("income", issuance.Refresh{Enabled: true, Lifetime: time.Hour})
		_, c := code(t, e, "eudi", "case-r4", "income")
		tok, dpopKey, err := token(t, e, "eudi", c)
		if err != nil {
			t.Fatal(err)
		}
		settings.setRefresh("income", issuance.Refresh{Enabled: true, Lifetime: 10 * 24 * time.Hour})
		clock.set(2 * time.Hour)
		refusedWith(t, refreshing(t, e, tax("eudi"), tok.RefreshToken, dpopKey), oid4vci.ErrInvalidGrant)
	})
	t.Run("without a setting the configured lifetime holds", func(t *testing.T) {
		e, _, _, clock := lifecycleEnv(t)
		_, c := code(t, e, "eudi", "case-r-default", "income")
		tok, dpopKey, err := token(t, e, "eudi", c)
		if err != nil {
			t.Fatal(err)
		}
		clock.set(issuance.DefaultRefreshTTL - time.Hour)
		refresh(t, e, tax("eudi"), tok.RefreshToken, dpopKey)
	})
}

// R5: what a refresh setting may be.
func TestRefreshValidation(t *testing.T) {
	for _, r := range []issuance.Refresh{
		{},
		{Enabled: true, Lifetime: time.Minute},
		{Enabled: true, Lifetime: 30 * 24 * time.Hour},
	} {
		if err := r.Validate(); err != nil {
			t.Errorf("%+v: %v", r, err)
		}
	}
	for name, r := range map[string]issuance.Refresh{
		"on without a lifetime":    {Enabled: true},
		"shorter than a minute":    {Enabled: true, Lifetime: 59 * time.Second},
		"longer than 30 days":      {Enabled: true, Lifetime: 30*24*time.Hour + time.Minute},
		"off with a lifetime":      {Lifetime: time.Hour},
		"not in whole seconds":     {Enabled: true, Lifetime: time.Hour + time.Millisecond},
		"on with a negative value": {Enabled: true, Lifetime: -time.Hour},
	} {
		if err := r.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestTestClock(t *testing.T) {
	t.Run("T2 the access token expires by the test clock", func(t *testing.T) {
		e, _, _, clock := lifecycleEnv(t)
		_, c := code(t, e, "eudi", "case-t2", "income")
		tok, dpopKey, err := token(t, e, "eudi", c)
		if err != nil {
			t.Fatal(err)
		}
		clock.set(issuance.DefaultTokenTTL + time.Minute)
		_, err = credentialAt(t, e, tax("eudi"), tok, dpopKey, attestedKeys(t, e, tax("eudi"), 1))
		refusedWith(t, err, oid4vci.ErrInvalidToken)
	})
	t.Run("T3 validity follows the real time, not the test clock", func(t *testing.T) {
		e, settings, _, clock := lifecycleEnv(t)
		clock.set(10 * 24 * time.Hour)
		cred, _ := issueOne(t, e, "case-t3", "income")
		wantWindow(t, "days", cred, 24*time.Hour, 365*24*time.Hour)
		settings.setValidity("income", issuance.Validity{Kind: issuance.ValidityMinutes, Minutes: 5})
		cred, _ = issueOne(t, e, "case-t3b", "income")
		wantWindow(t, "minutes", cred, time.Minute, 5*time.Minute)
	})
	t.Run("T3 the wallet's proofs are checked against the real time", func(t *testing.T) {
		e, _, _, clock := lifecycleEnv(t)
		clock.set(issuance.DefaultTokenTTL / 2)
		issueOne(t, e, "case-t3c", "income")
	})
	t.Run("without a clock nothing moves", func(t *testing.T) {
		e, _, events, _ := lifecycleEnv(t)
		issueOne(t, e, "case-t0", "income")
		for _, ev := range events.all() {
			if ev.ClockOffsetSeconds != 0 {
				t.Errorf("%s: clock offset %d without a moved clock", ev.Kind, ev.ClockOffsetSeconds)
			}
		}
	})
}

// V1-V4: a credential whose validity has passed is not issued, whether the
// time passed before the offer was redeemed or between token and credential
// request. A re-issuance has no validity before its credential request.
func TestNoIssuanceAfterValidity(t *testing.T) {
	// b is the minute boundary nearest to now, so each step lies within the
	// wallet proofs' 60 seconds of the real time. A validity of one minute
	// set at b-30s ends at b.
	b := time.Now().Round(time.Minute)
	minute := issuance.Validity{Kind: issuance.ValidityMinutes, Minutes: 1}

	t.Run("V1 an offer redeemed after its credentials expired is refused", func(t *testing.T) {
		e, settings, _, _, at := lifecycleEnvAt(t)
		settings.setValidity("income", minute)
		at.set(b.Add(-30 * time.Second))
		_, c := code(t, e, "eudi", "case-v1", "income")
		at.set(b.Add(20 * time.Second))
		_, _, err := token(t, e, "eudi", c)
		refusedWith(t, err, oid4vci.ErrInvalidGrant)
	})
	t.Run("V2 a credential asked for after its exp is refused, in the timeline", func(t *testing.T) {
		e, settings, events, _, at := lifecycleEnvAt(t)
		settings.setValidity("income", minute)
		at.set(b.Add(-30 * time.Second))
		_, c := code(t, e, "eudi", "case-v2", "income")
		at.set(b.Add(-20 * time.Second))
		tok, dpopKey, err := token(t, e, "eudi", c)
		if err != nil {
			t.Fatal(err)
		}
		at.set(b.Add(20 * time.Second))
		_, err = credentialAt(t, e, tax("eudi"), tok, dpopKey, attestedKeys(t, e, tax("eudi"), 1))
		refusedWith(t, err, oid4vci.ErrCredentialRequestDenied)
		refused := events.ofKind(issuance.EventCredentialRefused)
		if len(refused) != 1 || refused[0].Error != oid4vci.ErrCredentialRequestDenied || refused[0].ErrorDescription == "" {
			t.Errorf("timeline = %+v, want one refusal with its reason", refused)
		}
	})
	t.Run("V3 a re-issuance is valid from the credential request, not from the refresh", func(t *testing.T) {
		e, settings, events, _, at := lifecycleEnvAt(t)
		at.set(b.Add(-25 * time.Second))
		_, c := code(t, e, "eudi", "case-v3", "income")
		tok, dpopKey, err := token(t, e, "eudi", c)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := credentialAt(t, e, tax("eudi"), tok, dpopKey, attestedKeys(t, e, tax("eudi"), 1)); err != nil {
			t.Fatal(err)
		}
		settings.setValidity("income", minute)
		at.set(b.Add(-20 * time.Second))
		again := refresh(t, e, tax("eudi"), tok.RefreshToken, dpopKey)
		at.set(b.Add(20 * time.Second))
		if _, err = credentialAt(t, e, tax("eudi"), again, dpopKey, attestedKeys(t, e, tax("eudi"), 1)); err != nil {
			t.Fatal(err)
		}
		if ev := lastOf(t, events, issuance.EventCredentialIssued); !ev.NotBefore.Equal(b) || !ev.ExpiresAt.Equal(b.Add(time.Minute)) {
			t.Errorf("valid from %v to %v, want one minute from %v", ev.NotBefore, ev.ExpiresAt, b)
		}
	})
	t.Run("V4 a credential asked for before its exp is issued", func(t *testing.T) {
		e, settings, _, _, at := lifecycleEnvAt(t)
		settings.setValidity("income", minute)
		at.set(b.Add(-30 * time.Second))
		_, c := code(t, e, "eudi", "case-v4", "income")
		at.set(b.Add(-20 * time.Second))
		tok, dpopKey, err := token(t, e, "eudi", c)
		if err != nil {
			t.Fatal(err)
		}
		at.set(b.Add(-10 * time.Second))
		resp, err := credentialAt(t, e, tax("eudi"), tok, dpopKey, attestedKeys(t, e, tax("eudi"), 1))
		if err != nil {
			t.Fatal(err)
		}
		if _, exp := window(t, resp.Credentials[0].Credential); !exp.Equal(b) {
			t.Errorf("exp = %v, want %v", exp, b)
		}
	})
}

// credentialFor asks for the credential with the i-th identifier of tok.
func credentialFor(t *testing.T, e env, tok oid4vci.TokenResponse, i int, dpopKey *ecdsa.PrivateKey) error {
	t.Helper()
	target := tax("eudi")
	id := e.svc.Identifier(target)
	_, err := e.svc.Credential(context.Background(), issuance.CredentialCall{
		Target:        target,
		Authorization: "DPoP " + tok.AccessToken,
		DPoP:          []string{testwallet.DPoP(t, dpopKey, "POST", id+"/credential", tok.AccessToken)},
		Request:       oid4vci.CredentialRequest{CredentialIdentifier: tok.AuthorizationDetails[i].CredentialIdentifiers[0], Proofs: attestedKeys(t, e, target, 1)},
	})
	return err
}

// K1-K7: what the test clock stamps also has an expiry in real time, so
// nothing lives longer than it was issued for, whatever the clock does: a
// reset (K1, K2'), an issuance that saves under the old offset after a
// reset (K5) or a restart that loses the clock (K6) leave each record
// stamped with an offset the clock no longer has, as below. Lifetimes of a
// minute keep every step, from 50 seconds before now to 25 after, within
// the wallet proofs' 60 seconds of the real time.
func TestTestClockKeepsRealExpiry(t *testing.T) {
	r := time.Now()
	short := func(cfg *issuance.Config) { cfg.TokenTTL, cfg.OfferTTL = time.Minute, time.Minute }
	both := []string{"income", "income-2025"}

	t.Run("K1 K5 K6 an access token issued under +2h expires at its real expiry after a reset", func(t *testing.T) {
		e, _, _, clock, at := lifecycleEnvAt(t, short)
		clock.set(2 * time.Hour)
		at.set(r.Add(-50 * time.Second))
		_, c := code(t, e, "eudi", "case-k1", both...)
		tok, dpopKey, err := token(t, e, "eudi", c)
		if err != nil {
			t.Fatal(err)
		}
		clock.set(0)
		at.set(r.Add(5 * time.Second))
		if err := credentialFor(t, e, tok, 0, dpopKey); err != nil {
			t.Fatalf("before its real expiry: %v", err)
		}
		at.set(r.Add(20 * time.Second))
		refusedWith(t, credentialFor(t, e, tok, 1, dpopKey), oid4vci.ErrInvalidToken)
	})
	t.Run("K1 an offer made under +2h cannot be redeemed after its real expiry", func(t *testing.T) {
		e, _, _, clock, at := lifecycleEnvAt(t, short)
		clock.set(2 * time.Hour)
		at.set(r.Add(-50 * time.Second))
		_, c := code(t, e, "eudi", "case-k1-offer")
		clock.set(0)
		at.set(r.Add(20 * time.Second))
		_, _, err := token(t, e, "eudi", c)
		refusedWith(t, err, oid4vci.ErrInvalidGrant)
	})
	t.Run("K2' K7 an access token from before the clock moved: refused while ahead, valid after a reset until its real expiry", func(t *testing.T) {
		e, _, _, clock, at := lifecycleEnvAt(t, short)
		at.set(r.Add(-50 * time.Second))
		_, c := code(t, e, "eudi", "case-k2", both...)
		tok, dpopKey, err := token(t, e, "eudi", c)
		if err != nil {
			t.Fatal(err)
		}
		clock.set(5 * time.Minute)
		at.set(r.Add(-45 * time.Second))
		refusedWith(t, credentialFor(t, e, tok, 0, dpopKey), oid4vci.ErrInvalidToken)
		clock.set(0)
		at.set(r.Add(5 * time.Second))
		if err := credentialFor(t, e, tok, 0, dpopKey); err != nil {
			t.Fatalf("after the reset, before its real expiry: %v", err)
		}
		at.set(r.Add(20 * time.Second))
		refusedWith(t, credentialFor(t, e, tok, 1, dpopKey), oid4vci.ErrInvalidToken)
	})
	t.Run("K3 a refresh token that expired under +3h stays expired after a reset", func(t *testing.T) {
		e, settings, events, clock, at := lifecycleEnvAt(t, short)
		settings.setRefresh("income", issuance.Refresh{Enabled: true, Lifetime: time.Minute})
		clock.set(3 * time.Hour)
		at.set(r.Add(-50 * time.Second))
		_, c := code(t, e, "eudi", "case-k3", "income")
		tok, dpopKey, err := token(t, e, "eudi", c)
		if err != nil {
			t.Fatal(err)
		}
		at.set(r.Add(20 * time.Second))
		refusedWith(t, refreshing(t, e, tax("eudi"), tok.RefreshToken, dpopKey), oid4vci.ErrInvalidGrant)
		clock.set(0)
		at.set(r.Add(25 * time.Second))
		refusedWith(t, refreshing(t, e, tax("eudi"), tok.RefreshToken, dpopKey), oid4vci.ErrInvalidGrant)
		for _, ev := range events.ofKind(issuance.EventTokenRefused) {
			if ev.ErrorDescription != "the refresh token has expired" {
				t.Errorf("refused as %q, want expired", ev.ErrorDescription)
			}
		}
		if n := len(events.ofKind(issuance.EventTokenRefused)); n != 2 {
			t.Errorf("%d refusals in the timeline, want 2", n)
		}
	})
}

// E1-E5: a credential request with an access token that has expired, by the
// test clock or in real time, is refused as before (401 invalid_token, the
// same answer as for an unknown token) and goes in the timeline of the
// token's session. A token the issuer does not know, or of another
// profile, stays out of the timeline: it is nobody's session.
func TestRefusalOfAnExpiredToken(t *testing.T) {
	refusals := func(events *recordedEvents) []issuance.Event { return events.ofKind(issuance.EventCredentialRefused) }
	inSession := func(t *testing.T, events *recordedEvents) {
		t.Helper()
		got := refusals(events)
		if len(got) != 1 {
			t.Fatalf("%d refusals in the timeline, want 1", len(got))
		}
		issued := events.ofKind(issuance.EventTokenIssued)
		if got[0].Session == "" || got[0].Session != issued[0].Session {
			t.Errorf("refusal in session %q, want the token's session %q", got[0].Session, issued[0].Session)
		}
		if got[0].Error != oid4vci.ErrInvalidToken || got[0].Provider != "tax" || got[0].Profile != "eudi" {
			t.Errorf("refusal %+v, want invalid_token of tax/eudi", got[0])
		}
	}

	t.Run("E1 expired by the test clock: refused, in the token's session", func(t *testing.T) {
		e, _, events, clock := lifecycleEnv(t)
		_, c := code(t, e, "eudi", "case-e1", "income")
		tok, dpopKey, err := token(t, e, "eudi", c)
		if err != nil {
			t.Fatal(err)
		}
		clock.set(issuance.DefaultTokenTTL + time.Minute)
		_, err = credentialAt(t, e, tax("eudi"), tok, dpopKey, attestedKeys(t, e, tax("eudi"), 1))
		refusedWith(t, err, oid4vci.ErrInvalidToken)
		inSession(t, events)
		if got := refusals(events)[0].ClockOffsetSeconds; got != int64((issuance.DefaultTokenTTL+time.Minute)/time.Second) {
			t.Errorf("clock offset in the event = %d", got)
		}
	})
	t.Run("E2 expired in real time, still in the store: refused, in the token's session", func(t *testing.T) {
		r := time.Now()
		short := func(cfg *issuance.Config) { cfg.TokenTTL, cfg.OfferTTL = time.Minute, time.Minute }
		e, _, events, _, at := lifecycleEnvAt(t, short)
		at.set(r.Add(-50 * time.Second))
		_, c := code(t, e, "eudi", "case-e2", "income")
		tok, dpopKey, err := token(t, e, "eudi", c)
		if err != nil {
			t.Fatal(err)
		}
		at.set(r.Add(20 * time.Second))
		refusedWith(t, credentialFor(t, e, tok, 0, dpopKey), oid4vci.ErrInvalidToken)
		inSession(t, events)
	})
	t.Run("E3 an unknown token: refused, not in the timeline", func(t *testing.T) {
		e, _, events, _ := lifecycleEnv(t)
		_, c := code(t, e, "eudi", "case-e3", "income")
		tok, dpopKey, err := token(t, e, "eudi", c)
		if err != nil {
			t.Fatal(err)
		}
		tok.AccessToken = "not-a-token-of-this-issuer"
		_, err = credentialAt(t, e, tax("eudi"), tok, dpopKey, attestedKeys(t, e, tax("eudi"), 1))
		refusedWith(t, err, oid4vci.ErrInvalidToken)
		if n := len(refusals(events)); n != 0 {
			t.Errorf("%d refusals in the timeline, want none", n)
		}
	})
	t.Run("E4 a token of another profile: refused, not in the timeline", func(t *testing.T) {
		e, _, events, clock := lifecycleEnv(t)
		_, c := code(t, e, "eudi", "case-e4", "income")
		tok, dpopKey, err := token(t, e, "eudi", c)
		if err != nil {
			t.Fatal(err)
		}
		for _, offset := range []time.Duration{0, issuance.DefaultTokenTTL + time.Minute} {
			clock.set(offset)
			_, err = credentialAt(t, e, tax("nl"), tok, dpopKey, attestedKeys(t, e, tax("nl"), 1))
			refusedWith(t, err, oid4vci.ErrInvalidToken)
		}
		if n := len(refusals(events)); n != 0 {
			t.Errorf("%d refusals in the timeline, want none", n)
		}
	})
	t.Run("E5 a valid token: issued, no refusal", func(t *testing.T) {
		e, _, events, clock := lifecycleEnv(t)
		clock.set(issuance.DefaultTokenTTL / 2)
		issueOne(t, e, "case-e5", "income")
		if n := len(refusals(events)); n != 0 {
			t.Errorf("%d refusals in the timeline, want none", n)
		}
	})
}
