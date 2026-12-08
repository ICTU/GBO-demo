package consentrequest

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

// clock is a settable time for the tests.
type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// refreshingPortal grants a consent with a refresh token and answers each
// refresh with a new token that holds for lifetime, or with err.
type refreshingPortal struct {
	fakePortal
	lifetime time.Duration

	mu        sync.Mutex
	refreshes []RefreshRequest
	err       error
	// onRefresh runs before the answer, if set.
	onRefresh func()
}

func (p *refreshingPortal) Refresh(_ context.Context, req RefreshRequest) (Grant, error) {
	if p.onRefresh != nil {
		p.onRefresh()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.refreshes = append(p.refreshes, req)
	if p.err != nil {
		return Grant{}, p.err
	}
	return Grant{
		Token:     fmt.Sprintf("proof-%d", len(p.refreshes)+1),
		ConsentID: "c-1",
		Scopes:    []string{"bd:ib:2025"},
		ExpiresIn: p.lifetime,
	}, nil
}

func (p *refreshingPortal) refreshCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.refreshes)
}

func (p *refreshingPortal) setErr(err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.err = err
}

const lifetime = 5 * time.Minute

// granted is a requester with a session that holds a consent whose first
// token, proof-1, expires lifetime after the grant.
func granted(t *testing.T) (*Requester, *refreshingPortal, *fakeSessions, *clock, string) {
	t.Helper()
	portal := &refreshingPortal{lifetime: lifetime}
	portal.grant = Grant{Token: "proof-1", ConsentID: "c-1", Scopes: []string{"bd:ib:2025"}, RefreshToken: "refresh-1", ExpiresIn: lifetime}
	now := &clock{now: time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)}
	sessions := &fakeSessions{}
	r := &Requester{
		ClientID:    "99999999900000000300",
		RedirectURI: redirectURI,
		PortalURL:   "https://portal.example/",
		Portal:      portal,
		Sessions:    sessions,
		Now:         now.Now,
	}
	started, err := r.Start(context.Background(), "", Request{Service: "aangiftegegevens", Scopes: []string{"bd:ib:2025"}})
	if err != nil {
		t.Fatal(err)
	}
	done, err := r.Complete(context.Background(), started.SessionID, Return{Code: "code-1", State: portal.pushed[0].State})
	if err != nil || done.Outcome != Granted {
		t.Fatalf("complete: %+v, %v", done, err)
	}
	return r, portal, sessions, now, done.SessionID
}

func consentOf(t *testing.T, sessions *fakeSessions, id string) *Consent {
	t.Helper()
	s, err := sessions.Get(context.Background(), id)
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	return s.Consent
}

func TestTheExchangeKeepsTheRefreshTokenAndTheExpiry(t *testing.T) {
	_, _, sessions, now, id := granted(t)
	c := consentOf(t, sessions, id)
	if c.RefreshToken != "refresh-1" || !c.ExpiresAt.Equal(now.Now().Add(lifetime)) {
		t.Errorf("consent %+v", c)
	}
}

// Well before its expiry the token is used as it is; within the margin it is
// first refreshed, and the session keeps the new token and the same refresh
// token.
func TestATokenIsRefreshedOnlyWithinTheMargin(t *testing.T) {
	r, portal, sessions, now, id := granted(t)
	ctx := context.Background()

	now.advance(lifetime - DefaultRefreshMargin - time.Second)
	token, err := r.ConsentToken(ctx, id)
	if err != nil || token.Token != "proof-1" || token.Refreshed {
		t.Fatalf("before the margin: %+v, %v", token, err)
	}
	if portal.refreshCount() != 0 {
		t.Fatal("refreshed well before the expiry")
	}

	now.advance(2 * time.Second)
	token, err = r.ConsentToken(ctx, id)
	if err != nil || token.Token != "proof-2" || !token.Refreshed || token.ConsentID != "c-1" {
		t.Fatalf("within the margin: %+v, %v", token, err)
	}
	if !token.ExpiresAt.Equal(now.Now().Add(lifetime)) {
		t.Errorf("expires at %v", token.ExpiresAt)
	}
	want := RefreshRequest{ClientID: r.ClientID, RefreshToken: "refresh-1"}
	if portal.refreshes[0] != want {
		t.Errorf("refresh %+v, want %+v", portal.refreshes[0], want)
	}
	c := consentOf(t, sessions, id)
	if c.Token != "proof-2" || c.RefreshToken != "refresh-1" || !c.ExpiresAt.Equal(token.ExpiresAt) {
		t.Errorf("session consent %+v", c)
	}

	// The new token is used as it is until it nears its own expiry.
	token, err = r.ConsentToken(ctx, id)
	if err != nil || token.Token != "proof-2" || token.Refreshed || portal.refreshCount() != 1 {
		t.Fatalf("after the refresh: %+v, %v, %d refreshes", token, err, portal.refreshCount())
	}
}

func TestTheMarginCanBeSet(t *testing.T) {
	r, portal, _, now, id := granted(t)
	r.RefreshMargin = 10 * time.Second
	now.advance(lifetime - 20*time.Second)
	if token, err := r.ConsentToken(context.Background(), id); err != nil || token.Refreshed || portal.refreshCount() != 0 {
		t.Fatalf("%+v, %v", token, err)
	}
	now.advance(15 * time.Second)
	if token, err := r.ConsentToken(context.Background(), id); err != nil || !token.Refreshed {
		t.Fatalf("%+v, %v", token, err)
	}
}

// Questions at the same time may each refresh. Each gets a valid token, and
// the session keeps the same refresh token: it is not rotated.
func TestConcurrentQuestionsEachGetAValidToken(t *testing.T) {
	r, portal, sessions, now, id := granted(t)
	now.advance(lifetime - 30*time.Second)

	const n = 8
	var wg sync.WaitGroup
	tokens := make([]SessionToken, n)
	errs := make([]error, n)
	for i := range n {
		wg.Go(func() {
			tokens[i], errs[i] = r.ConsentToken(context.Background(), id)
		})
	}
	wg.Wait()
	for i := range n {
		if errs[i] != nil || tokens[i].Token == "" || tokens[i].Token == "proof-1" {
			t.Errorf("question %d: %+v, %v", i, tokens[i], errs[i])
		}
	}
	for _, req := range portal.refreshes {
		if req.RefreshToken != "refresh-1" {
			t.Errorf("refreshed with %q", req.RefreshToken)
		}
	}
	c := consentOf(t, sessions, id)
	if c.RefreshToken != "refresh-1" || c.Token == "proof-1" {
		t.Errorf("session consent %+v", c)
	}
}

// Of two refreshes at the same time, the one that answers last does not put
// a token back that expires sooner than the one the session already holds.
func TestTheSessionKeepsTheTokenThatHoldsLongest(t *testing.T) {
	r, portal, sessions, now, id := granted(t)
	now.advance(lifetime - 30*time.Second)
	// The other refresh already put a token that holds 20 seconds more.
	held := now.Now().Add(50 * time.Second)
	portal.onRefresh = func() {
		_ = sessions.Update(context.Background(), id, func(s *Session) error {
			other := *s.Consent
			other.Token, other.ExpiresAt = "proof-other", held
			s.Consent = &other
			return nil
		})
	}
	portal.lifetime = 30 * time.Second

	token, err := r.ConsentToken(context.Background(), id)
	if err != nil || !token.Refreshed || token.Token == "proof-other" {
		t.Fatalf("%+v, %v", token, err)
	}
	if c := consentOf(t, sessions, id); c.Token != "proof-other" || !c.ExpiresAt.Equal(held) {
		t.Errorf("the session took the shorter token: %+v", c)
	}
}

// invalid_grant: the consent was revoked or has ended. It leaves the
// session, and every later question hears that it ended, without asking the
// portal again.
func TestInvalidGrantEndsTheConsent(t *testing.T) {
	r, portal, sessions, now, id := granted(t)
	portal.setErr(&Refusal{Code: "invalid_grant", Description: "the consent is not active"})
	now.advance(lifetime - 30*time.Second)

	for range 2 {
		token, err := r.ConsentToken(context.Background(), id)
		if !errors.Is(err, ErrConsentEnded) || token.Token != "" || token.ConsentID != "c-1" {
			t.Fatalf("%+v, %v; want ErrConsentEnded", token, err)
		}
	}
	if portal.refreshCount() != 1 {
		t.Errorf("%d refreshes, want 1", portal.refreshCount())
	}
	s, _ := sessions.Get(context.Background(), id)
	if s.Consent != nil || s.EndedConsent != "c-1" {
		t.Errorf("session %+v", s)
	}
}

// A new consent in a session where one ended works as before.
func TestANewConsentAfterTheEnd(t *testing.T) {
	r, portal, _, now, id := granted(t)
	portal.setErr(&Refusal{Code: "invalid_grant"})
	now.advance(lifetime)
	if _, err := r.ConsentToken(context.Background(), id); !errors.Is(err, ErrConsentEnded) {
		t.Fatal(err)
	}
	started := start(t, r, id)
	done, err := r.Complete(context.Background(), started.SessionID, Return{Code: "code-2", State: portal.pushed[1].State})
	if err != nil {
		t.Fatal(err)
	}
	if token, err := r.ConsentToken(context.Background(), done.SessionID); err != nil || token.Token != "proof-1" {
		t.Fatalf("%+v, %v", token, err)
	}
}

// An unreachable portal, or one that refuses for another reason than the
// consent, leaves the current token in use until it expires; then the
// question fails, and the consent stays for the next try.
func TestWithoutARefreshTheCurrentTokenHoldsUntilItExpires(t *testing.T) {
	for name, cause := range map[string]error{
		"unreachable":    errors.New("consent portal: dial tcp: connection refused"),
		"other refusal":  &Refusal{Code: "invalid_client"},
		"server error":   &Refusal{Code: "server_error"},
		"empty response": nil,
	} {
		t.Run(name, func(t *testing.T) {
			r, portal, sessions, now, id := granted(t)
			if cause != nil {
				portal.setErr(cause)
			} else {
				r.Portal = emptyRefresh{portal}
			}
			now.advance(lifetime - 30*time.Second)
			token, err := r.ConsentToken(context.Background(), id)
			if err != nil || token.Token != "proof-1" || token.Refreshed || token.RefreshErr == nil {
				t.Fatalf("before the expiry: %+v, %v", token, err)
			}

			now.advance(30 * time.Second)
			token, err = r.ConsentToken(context.Background(), id)
			if !errors.Is(err, ErrRefreshFailed) || token.Token != "" {
				t.Fatalf("at the expiry: %+v, %v; want ErrRefreshFailed", token, err)
			}
			if c := consentOf(t, sessions, id); c == nil || c.Token != "proof-1" {
				t.Fatalf("session consent %+v", c)
			}

			if cause != nil {
				portal.setErr(nil)
			} else {
				r.Portal = portal
			}
			token, err = r.ConsentToken(context.Background(), id)
			if err != nil || !token.Refreshed {
				t.Fatalf("portal back: %+v, %v", token, err)
			}
		})
	}
}

type emptyRefresh struct{ *refreshingPortal }

func (emptyRefresh) Refresh(context.Context, RefreshRequest) (Grant, error) {
	return Grant{}, nil
}

// A consent without a refresh token, or without a known expiry, is used as
// it is.
func TestATokenWithoutRefreshIsUsedAsItIs(t *testing.T) {
	for name, grant := range map[string]Grant{
		"no refresh token": {Token: "proof-1", ConsentID: "c-1", ExpiresIn: lifetime},
		"no expiry":        {Token: "proof-1", ConsentID: "c-1", RefreshToken: "refresh-1"},
	} {
		t.Run(name, func(t *testing.T) {
			r, portal, _, now, _ := granted(t)
			portal.grant = grant
			started := start(t, r, "")
			done, err := r.Complete(context.Background(), started.SessionID, Return{Code: "code-2", State: portal.pushed[1].State})
			if err != nil {
				t.Fatal(err)
			}
			now.advance(lifetime + time.Hour)
			if token, err := r.ConsentToken(context.Background(), done.SessionID); err != nil || token.Token != "proof-1" || portal.refreshCount() != 0 {
				t.Fatalf("%+v, %v", token, err)
			}
		})
	}
}
