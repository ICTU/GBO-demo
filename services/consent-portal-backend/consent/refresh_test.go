package consent

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// exchanged takes a pushed request through a granted decision and the code
// exchange by Hypotheek-BV, with tokens that expire five minutes after the
// grant, and returns what the exchange gave.
func exchanged(t *testing.T) (*Portal, *testClock, *memStore, Token) {
	t.Helper()
	p, clock, store, _ := flowPortal(t)
	store.tokenExpiresAt = clock.now.Add(5 * time.Minute)
	code := codeFor(t, p)
	clock.pass(10 * time.Second)
	token, err := p.ExchangeCode(context.Background(), hypotheekPeer, validExchange(code))
	if err != nil {
		t.Fatalf("ExchangeCode: %v", err)
	}
	return p, clock, store, token
}

func TestADecisionBindsTheRefreshTokenToTheClient(t *testing.T) {
	p, _, store, _ := flowPortal(t)
	codeFor(t, p)
	if got := store.created[0].ClientPeer; got != hypotheekPeer {
		t.Errorf("client peer = %q, want the peer that pushed the request (%s)", got, hypotheekPeer)
	}
}

func TestExchangeCodeGivesExpiresInAndTheRefreshToken(t *testing.T) {
	_, _, _, token := exchanged(t)
	if token.RefreshToken != "refresh-token-of-c-1" {
		t.Errorf("refresh token = %q, want the one the register gave", token.RefreshToken)
	}
	// The token expires five minutes after the grant; the exchange came ten
	// seconds later.
	if want := 5*time.Minute - 10*time.Second; token.ExpiresIn != want {
		t.Errorf("expires in %v, want %v", token.ExpiresIn, want)
	}
}

func TestExchangeCodeGivesTheRefreshTokenOnlyToItsClient(t *testing.T) {
	p, _, _, _ := flowPortal(t)
	code := codeFor(t, p)
	token, err := p.ExchangeCode(context.Background(), incassoPeer, validExchange(code))
	if !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("exchange by another peer = %v, want ErrInvalidGrant", err)
	}
	if token.RefreshToken != "" || token.ConsentToken != "" {
		t.Errorf("a refused exchange gave %+v", token)
	}
}

func TestExpiresInIsNeverNegative(t *testing.T) {
	p, clock, store, _ := flowPortal(t)
	store.tokenExpiresAt = clock.now.Add(30 * time.Second)
	code := codeFor(t, p)
	clock.pass(45 * time.Second)
	token, err := p.ExchangeCode(context.Background(), hypotheekPeer, validExchange(code))
	if err != nil {
		t.Fatalf("ExchangeCode: %v", err)
	}
	if token.ExpiresIn != 0 {
		t.Errorf("expires in %v, want 0 for a token past its exp", token.ExpiresIn)
	}
}

// exchangedWithBSNk is exchanged, with the portal's BSNk fake.
func exchangedWithBSNk(t *testing.T) (*Portal, *testClock, *memStore, *fakeBSNk, Token) {
	t.Helper()
	p, clock, store, bsnk := flowPortal(t)
	store.tokenExpiresAt = clock.now.Add(5 * time.Minute)
	code := codeFor(t, p)
	clock.pass(10 * time.Second)
	token, err := p.ExchangeCode(context.Background(), hypotheekPeer, validExchange(code))
	if err != nil {
		t.Fatalf("ExchangeCode: %v", err)
	}
	return p, clock, store, bsnk, token
}

// A refresh asks the register to check the token, has BSNk transform the
// kept polymorphic values for the sources, and has the register sign over
// what BSNk made. It gives a new token without a new refresh token; the
// same refresh token works again.
func TestRefreshProofChecksTransformsAndSigns(t *testing.T) {
	p, clock, store, bsnk, first := exchangedWithBSNk(t)
	clock.pass(4 * time.Minute)
	store.tokenExpiresAt = clock.now.Add(5 * time.Minute)
	kept := store.polymorphic[subjectRefOf(t, citizenA)]
	activated, transformedAtConsent := bsnk.calls()

	for attempt := 1; attempt <= 2; attempt++ { // the token is not rotated: it works again
		token, err := p.RefreshProof(context.Background(), hypotheekPeer, RefreshRequest{RefreshToken: first.RefreshToken})
		if err != nil {
			t.Fatalf("RefreshProof: %v", err)
		}
		if token.ConsentToken != "refreshed-consent-token" || token.ConsentID != first.ConsentID ||
			strings.Join(token.Scopes, " ") != "bd:ib:2025" {
			t.Errorf("token = %+v", token)
		}
		if token.ExpiresIn != 5*time.Minute {
			t.Errorf("expires in %v, want 5m from the register's expires_at", token.ExpiresIn)
		}
		if token.RefreshToken != "" {
			t.Errorf("a refresh gave a new refresh token %q", token.RefreshToken)
		}
		if len(store.checks) != attempt || len(store.signs) != attempt || store.checks[attempt-1].client != hypotheekPeer {
			t.Fatalf("register calls: checks %+v, signs %+v", store.checks, store.signs)
		}
	}

	nowActivated, transformed := bsnk.calls()
	if nowActivated != activated {
		t.Errorf("a refresh activated the citizen again")
	}
	// Two forms (pseudonym, and identity for the listed source) per refresh.
	if transformed != transformedAtConsent+4 {
		t.Errorf("BSNk transformed %d times for two refreshes, want 4", transformed-transformedAtConsent)
	}
	for _, values := range bsnk.transformed[transformedAtConsent:] {
		if values != kept {
			t.Errorf("transformed %+v, want the kept polymorphic values %+v", values, kept)
		}
	}
	signed := store.signs[0].subjects
	want := []EncryptedSubject{{
		Party:     testSource,
		Pseudonym: fakeValue(kept, FormPseudonym, testSource),
		Identity:  fakeValue(kept, FormIdentity, testSource),
	}}
	if fmt.Sprint(signed) != fmt.Sprint(want) {
		t.Errorf("signed over %+v, want what BSNk made %+v", signed, want)
	}
}

// A refresh uses the BSN authorisation list and the key versions of now,
// not of the consent: a source taken off the list gets only a pseudonym, and
// a source with a new key version gets values for it.
func TestRefreshProofUsesTheCurrentListAndKeyVersions(t *testing.T) {
	p, _, store, bsnk, first := exchangedWithBSNk(t)
	if subjects := store.created[0].Subjects; len(subjects) != 1 || subjects[0].Identity == "" {
		t.Fatalf("at consent the listed source got %+v, want an identity", subjects)
	}
	bsnk.mu.Lock()
	bsnk.listed = nil
	bsnk.mu.Unlock()
	renewed := Party{OIN: testSource.OIN, KeySetVersion: 20270101}
	p.Sources = []Party{renewed}

	if _, err := p.RefreshProof(context.Background(), hypotheekPeer, RefreshRequest{RefreshToken: first.RefreshToken}); err != nil {
		t.Fatalf("RefreshProof: %v", err)
	}
	signed := store.signs[0].subjects
	if len(signed) != 1 || signed[0].Identity != "" || signed[0].Pseudonym == "" || signed[0].Party != renewed {
		t.Errorf("signed over %+v, want only a pseudonym, for key version 20270101", signed)
	}
}

func TestRefreshProofPassesTheScopeOn(t *testing.T) {
	p, _, store, token := exchanged(t)
	if _, err := p.RefreshProof(context.Background(), hypotheekPeer, RefreshRequest{
		RefreshToken: token.RefreshToken,
		Scopes:       []string{"bd:ib:2025"},
	}); err != nil {
		t.Fatalf("RefreshProof: %v", err)
	}
	for name, calls := range map[string][]refreshCall{"check": store.checks, "sign": store.signs} {
		if got := strings.Join(calls[0].scopes, " "); got != "bd:ib:2025" {
			t.Errorf("scopes passed on to %s = %q", name, got)
		}
	}
}

// A refused token is refused at the check: BSNk is not called, and the
// register is not asked to sign.
func TestRefreshProofRefusals(t *testing.T) {
	cases := map[string]struct {
		client  PeerID
		token   func(Token) string
		prepare func(*testing.T, *Portal, *memStore, Token)
		want    error
	}{
		"another client": {incassoPeer, func(t Token) string { return t.RefreshToken }, nil, ErrInvalidGrant},
		"unknown token":  {hypotheekPeer, func(Token) string { return "unknown" }, nil, ErrInvalidGrant},
		"after a revocation": {hypotheekPeer, func(t Token) string { return t.RefreshToken },
			func(t *testing.T, p *Portal, _ *memStore, token Token) {
				if err := p.RevokeConsent(context.Background(), citizenA, token.ConsentID); err != nil {
					t.Fatalf("RevokeConsent: %v", err)
				}
			}, ErrInvalidGrant},
		"a scope the register refuses": {hypotheekPeer, func(t Token) string { return t.RefreshToken },
			func(_ *testing.T, _ *Portal, s *memStore, _ Token) {
				s.checkErr = fmt.Errorf("%w: narrower", ErrInvalidScope)
			}, ErrInvalidScope},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			p, _, store, bsnk, first := exchangedWithBSNk(t)
			if tc.prepare != nil {
				tc.prepare(t, p, store, first)
			}
			_, transformedBefore := bsnk.calls()
			token, err := p.RefreshProof(context.Background(), tc.client, RefreshRequest{RefreshToken: tc.token(first)})
			if !errors.Is(err, tc.want) {
				t.Fatalf("RefreshProof = %v, want %v", err, tc.want)
			}
			if token.ConsentToken != "" {
				t.Errorf("a refusal gave a token: %+v", token)
			}
			if _, transformed := bsnk.calls(); transformed != transformedBefore {
				t.Errorf("BSNk was called for a refused token")
			}
			if len(store.signs) != 0 {
				t.Errorf("the register was asked to sign: %+v", store.signs)
			}
		})
	}
}

func TestRefreshProofWithoutATokenAsksNobody(t *testing.T) {
	p, _, store, _ := exchanged(t)
	if _, err := p.RefreshProof(context.Background(), hypotheekPeer, RefreshRequest{}); !errors.Is(err, ErrInvalidGrant) {
		t.Errorf("RefreshProof = %v, want ErrInvalidGrant", err)
	}
	if len(store.checks) != 0 || len(store.signs) != 0 {
		t.Errorf("the register was asked: %+v %+v", store.checks, store.signs)
	}
}

// BSNk not answering is the portal's own failure, not a refusal: the token
// endpoint answers server_error, and the client keeps its current token.
func TestRefreshProofWhenBSNkFailsIsNoRefusal(t *testing.T) {
	p, _, store, bsnk, first := exchangedWithBSNk(t)
	bsnk.mu.Lock()
	bsnk.err = errors.New("connection refused")
	bsnk.mu.Unlock()
	_, err := p.RefreshProof(context.Background(), hypotheekPeer, RefreshRequest{RefreshToken: first.RefreshToken})
	if err == nil || errors.Is(err, ErrInvalidGrant) || errors.Is(err, ErrInvalidScope) {
		t.Errorf("RefreshProof = %v, want the portal's own failure", err)
	}
	if len(store.signs) != 0 {
		t.Errorf("the register was asked to sign without values: %+v", store.signs)
	}
}

func TestRefreshProofWhenTheRegisterFailsIsNoRefusal(t *testing.T) {
	for _, step := range []string{"check", "sign"} {
		t.Run(step, func(t *testing.T) {
			p, _, store, first := exchanged(t)
			if step == "check" {
				store.checkErr = errors.New("connection refused")
			} else {
				store.signErr = errors.New("connection refused")
			}
			_, err := p.RefreshProof(context.Background(), hypotheekPeer, RefreshRequest{RefreshToken: first.RefreshToken})
			if err == nil || errors.Is(err, ErrInvalidGrant) || errors.Is(err, ErrInvalidScope) {
				t.Errorf("RefreshProof = %v, want the register's own failure", err)
			}
		})
	}
}

// The transformation at a refresh is logged like the one at consent, under
// the portal's reference; a record the logbook does not confirm gives no new
// token.
func TestRefreshProofLogsTheTransformation(t *testing.T) {
	p, _, store, first := exchanged(t)
	logbook := &fakeLogbook{}
	p.Logbook = logbook
	p.PseudonymsLogbook = "https://example.test/bsnk"

	if _, err := p.RefreshProof(context.Background(), hypotheekPeer, RefreshRequest{RefreshToken: first.RefreshToken}); err != nil {
		t.Fatalf("RefreshProof: %v", err)
	}
	written := logbook.written()
	if len(written) != 1 {
		t.Fatalf("records = %+v, want one", written)
	}
	record := written[0]
	if record.Activity != pseudonymisationActivity || record.Name != "dataverwerking.bsn-pseudonimisering" ||
		record.Subject != subjectRefOf(t, citizenA) || record.NextLogbook != "https://example.test/bsnk" ||
		record.Attributes["dpl.gbo.pseudonimiseringAanleiding"] != "toestemmingsbewijs-vernieuwen" ||
		record.Attributes["dpl.gbo.consentId"] != first.ConsentID {
		t.Errorf("record = %+v", record)
	}

	logbook.err = errors.New("logbook down")
	_, err := p.RefreshProof(context.Background(), hypotheekPeer, RefreshRequest{RefreshToken: first.RefreshToken})
	if err == nil || errors.Is(err, ErrInvalidGrant) {
		t.Errorf("RefreshProof without a record = %v, want the portal's own failure", err)
	}
	if len(store.signs) != 1 {
		t.Errorf("the register signed %d times, want once: not after the failed record", len(store.signs))
	}
}

func TestTheDeveloperAPIGetsNoRefreshToken(t *testing.T) {
	p, _, store := testPortal(t, nil)
	granted, err := p.GiveConsent(context.Background(), BSN("111111111"), GiveInput{DienstverlenerOIN: "DV", Scopes: []string{"bd:ib:2025"}, UseCase: "Hypotheek aanvragen", InformationConfirmed: true})
	if err != nil {
		t.Fatalf("GiveConsent: %v", err)
	}
	if store.created[0].ClientPeer != "" || granted.RefreshToken != "" {
		t.Errorf("a consent without a client peer: draft %+v, granted %+v", store.created[0], granted)
	}
}
