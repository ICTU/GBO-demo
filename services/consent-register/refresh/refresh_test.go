package refresh

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

const (
	clientPeer = "99999999900000000300"
	otherPeer  = "99999999900000001000"
)

var testNow = time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)

// testValues are encrypted values the portal had made for a refresh.
var testValues = json.RawMessage(`{"99999999900000000200":{"pseudonym":{"key_set_version":20260101,"value":"cHNldWRv"}}}`)

// fakeStore is the register's store with one map, keyed by token hash.
type fakeStore struct {
	mu       sync.Mutex
	consents map[string]Consent
	failGet  error
}

func newFakeStore(token string, consent Consent) *fakeStore {
	return &fakeStore{consents: map[string]Consent{string(HashToken(token)): consent}}
}

func (s *fakeStore) ByRefreshToken(_ context.Context, hash []byte) (Consent, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failGet != nil {
		return Consent{}, false, s.failGet
	}
	consent, ok := s.consents[string(hash)]
	return consent, ok, nil
}

// set replaces the consent a token stands for, as a revocation between the
// two steps would.
func (s *fakeStore) set(token string, consent Consent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.consents[string(HashToken(token))] = consent
}

type signed struct {
	consent Consent
	values  json.RawMessage
}

// fakeSigner numbers its proofs, so two refreshes give two proofs.
type fakeSigner struct {
	mu     sync.Mutex
	signed []signed
}

func (s *fakeSigner) Sign(_ context.Context, consent Consent, values json.RawMessage) (Proof, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.signed = append(s.signed, signed{consent: consent, values: values})
	return Proof{Token: fmt.Sprintf("proof-%d", len(s.signed)), ExpiresAt: testNow.Add(5 * time.Minute)}, nil
}

type fakeLogbook struct {
	mu       sync.Mutex
	recorded []Consent
	fail     error
}

func (l *fakeLogbook) RecordRefresh(_ context.Context, consent Consent) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.fail != nil {
		return l.fail
	}
	l.recorded = append(l.recorded, consent)
	return nil
}

func activeConsent() Consent {
	return Consent{
		ID:                "c-1",
		Status:            StatusActive,
		SubjectRef:        "EP-3f9a1c77b2",
		DienstverlenerOIN: clientPeer,
		ClientPeer:        clientPeer,
		Scopes:            []string{"inkomen:read", "woz:read"},
		ScopeEntries:      []ScopeEntry{{Bronhouder: "MinBZK", ScopeID: "inkomen:read", ConsentedFields: []string{"verzamelinkomen"}}},
		ValidUntil:        testNow.Add(90 * 24 * time.Hour),
	}
}

type harness struct {
	store   *fakeStore
	signer  *fakeSigner
	logbook *fakeLogbook
	service Service
}

func newHarness(token string, consent Consent) *harness {
	h := &harness{store: newFakeStore(token, consent), signer: &fakeSigner{}, logbook: &fakeLogbook{}}
	h.service = Service{Store: h.store, Signer: h.signer, Logbook: h.logbook, Now: func() time.Time { return testNow }}
	return h
}

func (h *harness) assertNothingSignedOrRecorded(t *testing.T) {
	t.Helper()
	if len(h.signer.signed) != 0 || len(h.logbook.recorded) != 0 {
		t.Fatalf("signed %d proofs and wrote %d records, want none", len(h.signer.signed), len(h.logbook.recorded))
	}
}

// The check answers the consent the token stands for, and signs and records
// nothing: the refresh is recorded once, when it is signed.
func TestACheckAnswersTheConsent(t *testing.T) {
	consent := activeConsent()
	h := newHarness("token", consent)

	got, err := h.service.Check(context.Background(), Request{RefreshToken: "token", ClientPeer: clientPeer})
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if got.ID != consent.ID || got.SubjectRef != consent.SubjectRef || got.DienstverlenerOIN != consent.DienstverlenerOIN ||
		len(got.Scopes) != 2 || len(got.ScopeEntries) != 1 {
		t.Fatalf("check = %+v, want the consent", got)
	}
	h.assertNothingSignedOrRecorded(t)
}

// Signing puts the values the portal sent into a proof of the same consent,
// and records the refresh for the client peer.
func TestSigningUsesTheValuesItIsGiven(t *testing.T) {
	consent := activeConsent()
	h := newHarness("token", consent)

	result, err := h.service.Sign(context.Background(), Request{RefreshToken: "token", ClientPeer: clientPeer}, testValues)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if result.ConsentID != consent.ID || result.Proof.Token != "proof-1" || len(result.Scopes) != 2 {
		t.Fatalf("result = %+v", result)
	}
	if !result.Proof.ExpiresAt.Equal(testNow.Add(5 * time.Minute)) {
		t.Fatalf("expires_at = %s, want the signer's", result.Proof.ExpiresAt)
	}
	if len(h.signer.signed) != 1 {
		t.Fatalf("signed %d proofs, want 1", len(h.signer.signed))
	}
	got := h.signer.signed[0]
	if got.consent.ID != consent.ID || len(got.consent.ScopeEntries) != 1 ||
		got.consent.DienstverlenerOIN != consent.DienstverlenerOIN || !bytes.Equal(got.values, testValues) {
		t.Fatalf("signed %+v, want the consent and the values given", got)
	}
	if len(h.logbook.recorded) != 1 || h.logbook.recorded[0].ClientPeer != clientPeer {
		t.Fatalf("recorded %+v, want one record for the client peer", h.logbook.recorded)
	}
}

// The token is not rotated: using it again is normal use.
func TestTheSameTokenWorksAgain(t *testing.T) {
	h := newHarness("token", activeConsent())
	for attempt := 1; attempt <= 3; attempt++ {
		result, err := h.service.Sign(context.Background(), Request{RefreshToken: "token", ClientPeer: clientPeer}, testValues)
		if err != nil {
			t.Fatalf("refresh %d: %v", attempt, err)
		}
		if want := fmt.Sprintf("proof-%d", attempt); result.Proof.Token != want {
			t.Fatalf("refresh %d gave %q, want a new proof %q", attempt, result.Proof.Token, want)
		}
	}
}

// Two refreshes at once each get a proof; neither invalidates the other.
func TestConcurrentRefreshesEachGetAProof(t *testing.T) {
	h := newHarness("token", activeConsent())
	const parallel = 8
	var wait sync.WaitGroup
	errs := make(chan error, parallel)
	for range parallel {
		wait.Add(1)
		go func() {
			defer wait.Done()
			_, err := h.service.Sign(context.Background(), Request{RefreshToken: "token", ClientPeer: clientPeer}, testValues)
			errs <- err
		}()
	}
	wait.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent refresh: %v", err)
		}
	}
	if len(h.signer.signed) != parallel || len(h.logbook.recorded) != parallel {
		t.Fatalf("signed %d, recorded %d; want %d each", len(h.signer.signed), len(h.logbook.recorded), parallel)
	}
}

// Both steps refuse the same requests, and neither signs or records on a
// refusal.
func TestRefusals(t *testing.T) {
	revoked := activeConsent()
	revoked.Status = "REVOKED"
	ended := activeConsent()
	ended.ValidUntil = testNow

	tests := []struct {
		name    string
		consent Consent
		request Request
		want    error
	}{
		{"unknown token", activeConsent(), Request{RefreshToken: "other", ClientPeer: clientPeer}, ErrInvalidGrant},
		{"another client peer", activeConsent(), Request{RefreshToken: "token", ClientPeer: otherPeer}, ErrInvalidGrant},
		{"revoked consent", revoked, Request{RefreshToken: "token", ClientPeer: clientPeer}, ErrInvalidGrant},
		{"ended consent", ended, Request{RefreshToken: "token", ClientPeer: clientPeer}, ErrInvalidGrant},
		{"no token", activeConsent(), Request{ClientPeer: clientPeer}, ErrInvalidRequest},
		{"no client peer", activeConsent(), Request{RefreshToken: "token"}, ErrInvalidRequest},
		{"narrower scope", activeConsent(), Request{RefreshToken: "token", ClientPeer: clientPeer, Scopes: []string{"woz:read"}}, ErrInvalidScope},
		{"wider scope", activeConsent(), Request{RefreshToken: "token", ClientPeer: clientPeer, Scopes: []string{"woz:read", "inkomen:read", "brp:read"}}, ErrInvalidScope},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness("token", tt.consent)
			if _, err := h.service.Check(context.Background(), tt.request); !errors.Is(err, tt.want) {
				t.Fatalf("check: err = %v, want %v", err, tt.want)
			}
			if _, err := h.service.Sign(context.Background(), tt.request, testValues); !errors.Is(err, tt.want) {
				t.Fatalf("sign: err = %v, want %v", err, tt.want)
			}
			h.assertNothingSignedOrRecorded(t)
		})
	}
}

func TestSigningWithoutValuesIsAnInvalidRequest(t *testing.T) {
	h := newHarness("token", activeConsent())
	if _, err := h.service.Sign(context.Background(), Request{RefreshToken: "token", ClientPeer: clientPeer}, nil); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("err = %v, want invalid_request", err)
	}
	h.assertNothingSignedOrRecorded(t)
}

// Signing checks the consent again: one revoked after the check gets no
// proof.
func TestSigningChecksTheConsentAgain(t *testing.T) {
	h := newHarness("token", activeConsent())
	request := Request{RefreshToken: "token", ClientPeer: clientPeer}
	if _, err := h.service.Check(context.Background(), request); err != nil {
		t.Fatalf("check: %v", err)
	}
	revoked := activeConsent()
	revoked.Status = "REVOKED"
	h.store.set("token", revoked)
	if _, err := h.service.Sign(context.Background(), request, testValues); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("sign after a revocation: err = %v, want invalid_grant", err)
	}
	h.assertNothingSignedOrRecorded(t)
}

// The whole consent, in any order, is not a narrower scope.
func TestTheWholeScopeInAnyOrderIsAccepted(t *testing.T) {
	h := newHarness("token", activeConsent())
	if _, err := h.service.Check(context.Background(), Request{
		RefreshToken: "token", ClientPeer: clientPeer, Scopes: []string{"woz:read", "inkomen:read"},
	}); err != nil {
		t.Fatalf("check: %v", err)
	}
}

// Fail closed: a proof the logbook did not record is not handed out.
func TestNoProofWithoutARecord(t *testing.T) {
	h := newHarness("token", activeConsent())
	h.logbook.fail = errors.New("outbox unavailable")
	result, err := h.service.Sign(context.Background(), Request{RefreshToken: "token", ClientPeer: clientPeer}, testValues)
	if err == nil || result.Proof.Token != "" {
		t.Fatalf("refresh without a record gave %+v, %v", result, err)
	}
	for _, refusal := range []error{ErrInvalidGrant, ErrInvalidRequest, ErrInvalidScope} {
		if errors.Is(err, refusal) {
			t.Fatalf("a logbook failure is the register's own failure, not %v", refusal)
		}
	}
}

func TestAStoreFailureIsNoRefusal(t *testing.T) {
	h := newHarness("token", activeConsent())
	h.store.failGet = errors.New("database down")
	_, err := h.service.Check(context.Background(), Request{RefreshToken: "token", ClientPeer: clientPeer})
	if err == nil || errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("err = %v, want a failure that is not invalid_grant", err)
	}
}

func TestNewTokenIsOpaqueAndHashed(t *testing.T) {
	first, hash, err := NewToken()
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := NewToken()
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 43 || first == second {
		t.Fatalf("tokens %q and %q: want two different 32-byte base64url values", first, second)
	}
	if !bytes.Equal(hash, HashToken(first)) || len(hash) != 32 {
		t.Fatalf("hash is not the SHA-256 of the token")
	}
}
