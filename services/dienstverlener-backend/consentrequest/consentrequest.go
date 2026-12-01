// Package consentrequest is the use case "ask the citizen for consent". The
// provider pushes its request to the consent portal over FSC (RFC 9126),
// sends the browser to the portal with only its client_id and the
// request_uri, and exchanges the code the browser brings back, with its PKCE
// verifier (RFC 7636), for the consent token and its refresh token. The tokens
// stay in the provider's session; they are never part of an answer to the
// browser. Shortly before the consent token expires, the next use of it first
// gets a new one with the refresh token (RFC 6749 §6).
//
// Like package consumer, this package imports no transport library.
package consentrequest

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// DefaultRefreshMargin is how long before its expiry a consent token is
// refreshed when RefreshMargin is not set: well above the 30 seconds of
// clock skew the source's PDP allows, so that a token on its way to the
// source is not refused as expired, and well below a proof lifetime of
// minutes, so that a session refreshes about once per lifetime.
const DefaultRefreshMargin = time.Minute

// Requester asks consent on behalf of one provider. ClientID is the
// provider's own FSC Peer ID and RedirectURI its registered return location;
// PortalURL is the public address of the consent portal.
type Requester struct {
	ClientID    string
	RedirectURI string
	PortalURL   string
	Portal      Portal
	Sessions    Sessions
	// RefreshMargin is how long before its expiry a consent token is
	// refreshed; DefaultRefreshMargin when zero.
	RefreshMargin time.Duration
	// Now is time.Now when nil; injected by tests.
	Now func() time.Time
}

// Request is what the provider asks consent for. ValidUntil is optional.
type Request struct {
	Service    string
	Scopes     []string
	ValidUntil string
}

// Started is a pushed request: the session it belongs to, and where the
// browser goes next.
type Started struct {
	SessionID  string
	RedirectTo string
}

// Return is what the browser brings back from the portal: a code, or an
// error, each with the state of the request.
type Return struct {
	Code  string
	State string
	Error string
}

// Outcome is how the citizen's decision ended.
type Outcome string

const (
	Granted Outcome = "granted"
	Denied  Outcome = "denied"
	// Failed: the portal could not record the consent (server_error).
	Failed Outcome = "failed"
)

// Completed is the end of a request. It names the consent but never holds
// its token. SessionID is set when the consent went into a new session: the
// browser's session id from then on.
type Completed struct {
	Outcome   Outcome
	ConsentID string
	Scopes    []string
	SessionID string
	// Error is the error the portal returned, for logs.
	Error string
}

var (
	// ErrInvalidRequest: the request cannot be pushed as it is.
	ErrInvalidRequest = errors.New("invalid consent request")
	// ErrInvalidReturn: a return with neither a code nor an error, or both.
	ErrInvalidReturn = errors.New("a return carries either a code or an error, with its state")
	// ErrNoPendingRequest: the session has no request waiting for a return.
	ErrNoPendingRequest = errors.New("no consent request is pending in this session")
	// ErrStateMismatch: the return belongs to another request.
	ErrStateMismatch = errors.New("the state does not match the pending request")
	// ErrConsentEnded: the portal refused to refresh the session's consent
	// token (invalid_grant: the consent was revoked or has ended). The
	// consent is gone from the session; the citizen has to consent again.
	ErrConsentEnded = errors.New("the consent has ended")
	// ErrRefreshFailed: the consent token has expired and the portal gave no
	// new one. The consent stays in the session for the next try.
	ErrRefreshFailed = errors.New("the consent token expired and could not be refreshed")
)

// Start pushes the request and records it in the session, a new one when
// sessionID is empty or unknown. A request already pending in the session is
// replaced; a consent the session holds is kept.
func (r *Requester) Start(ctx context.Context, sessionID string, req Request) (Started, error) {
	if err := validScopes(req.Scopes); err != nil {
		return Started{}, err
	}
	state, err := randomString()
	if err != nil {
		return Started{}, err
	}
	verifier, err := randomString()
	if err != nil {
		return Started{}, err
	}
	requestURI, err := r.Portal.Push(ctx, PushedRequest{
		ClientID:      r.ClientID,
		Service:       req.Service,
		Scopes:        req.Scopes,
		RedirectURI:   r.RedirectURI,
		State:         state,
		CodeChallenge: CodeChallenge(verifier),
		ValidUntil:    req.ValidUntil,
	})
	if err != nil {
		return Started{}, err
	}

	pending := &Pending{State: state, Verifier: verifier}
	err = ErrUnknownSession
	if sessionID != "" {
		err = r.Sessions.Update(ctx, sessionID, func(s *Session) error {
			s.Pending = pending
			return nil
		})
	}
	if errors.Is(err, ErrUnknownSession) {
		sessionID, err = r.Sessions.New(ctx, Session{Pending: pending})
	}
	if err != nil {
		return Started{}, err
	}
	return Started{SessionID: sessionID, RedirectTo: r.startURL(requestURI)}, nil
}

// Complete ends the pending request of the session with what the browser
// brought back. A code is exchanged for the consent token. The token goes into
// a new session, whose id Completed carries, and the old session is deleted:
// an id someone else knew before the grant (a session fixation, for example a
// cookie planted by another page on the same host) never gets the token. A
// return whose state does not match leaves the pending request as it is.
func (r *Requester) Complete(ctx context.Context, sessionID string, ret Return) (Completed, error) {
	if ret.State == "" || (ret.Code == "") == (ret.Error == "") {
		return Completed{}, ErrInvalidReturn
	}
	var pending Pending
	err := r.Sessions.Update(ctx, sessionID, func(s *Session) error {
		if s.Pending == nil {
			return ErrNoPendingRequest
		}
		if subtle.ConstantTimeCompare([]byte(s.Pending.State), []byte(ret.State)) != 1 {
			return ErrStateMismatch
		}
		pending = *s.Pending
		s.Pending = nil
		return nil
	})
	if errors.Is(err, ErrUnknownSession) {
		return Completed{}, ErrNoPendingRequest
	}
	if err != nil {
		return Completed{}, err
	}

	switch ret.Error {
	case "":
	case "access_denied":
		return Completed{Outcome: Denied, Error: ret.Error}, nil
	default:
		return Completed{Outcome: Failed, Error: ret.Error}, nil
	}

	grant, err := r.Portal.Exchange(ctx, CodeExchange{
		ClientID:     r.ClientID,
		Code:         ret.Code,
		RedirectURI:  r.RedirectURI,
		CodeVerifier: pending.Verifier,
	})
	if err != nil {
		return Completed{}, err
	}
	consent := Consent{
		Token:        grant.Token,
		ConsentID:    grant.ConsentID,
		Scopes:       grant.Scopes,
		RefreshToken: grant.RefreshToken,
		ExpiresAt:    r.expiresAt(grant.ExpiresIn),
	}
	// The old session holds nothing more than the new one: its pending
	// request is gone and its consent, if any, is replaced. A new session
	// also keeps the token when the old one expired during the exchange.
	newID, err := r.Sessions.New(ctx, Session{Consent: &consent})
	if err != nil {
		return Completed{}, err
	}
	if err := r.Sessions.Delete(ctx, sessionID); err != nil {
		return Completed{}, err
	}
	return Completed{Outcome: Granted, ConsentID: consent.ConsentID, Scopes: consent.Scopes, SessionID: newID}, nil
}

// SessionToken is the consent token of a session, ready to use.
type SessionToken struct {
	// Token is empty when the session holds no consent.
	Token     string
	ConsentID string
	// Refreshed: the token is new, from a refresh just now.
	Refreshed bool
	// ExpiresAt is when Token expires; zero when unknown.
	ExpiresAt time.Time
	// RefreshErr is why a due refresh did not give a new token; Token is
	// then the current one, which has not expired yet.
	RefreshErr error
}

// ConsentToken is the consent token the session holds, if any. A token that
// expires within the refresh margin is first refreshed with the session's
// refresh token, and the new token replaces it in the session. The refresh
// token stays the same: the portal does not rotate it.
//
// When the portal refuses the refresh with invalid_grant, the consent is
// taken out of the session and the error is ErrConsentEnded, also for every
// later call on that session. When the portal cannot be reached (or refuses
// for another reason), the current token is used until it expires, with the
// reason in RefreshErr; after that the error is ErrRefreshFailed.
//
// Two calls on one session may refresh at the same time. Each gets a valid
// token and the session keeps the one that holds longest, so the calls need
// no lock between them.
func (r *Requester) ConsentToken(ctx context.Context, sessionID string) (SessionToken, error) {
	if sessionID == "" {
		return SessionToken{}, nil
	}
	s, err := r.Sessions.Get(ctx, sessionID)
	if errors.Is(err, ErrUnknownSession) {
		return SessionToken{}, nil
	}
	if err != nil {
		return SessionToken{}, err
	}
	if s.Consent == nil {
		if s.EndedConsent != "" {
			return SessionToken{ConsentID: s.EndedConsent}, ErrConsentEnded
		}
		return SessionToken{}, nil
	}
	current := *s.Consent
	token := SessionToken{Token: current.Token, ConsentID: current.ConsentID, ExpiresAt: current.ExpiresAt}
	now := r.now()
	if current.RefreshToken == "" || current.ExpiresAt.IsZero() || now.Add(r.refreshMargin()).Before(current.ExpiresAt) {
		return token, nil
	}

	grant, err := r.Portal.Refresh(ctx, RefreshRequest{ClientID: r.ClientID, RefreshToken: current.RefreshToken})
	var refusal *Refusal
	switch {
	case errors.As(err, &refusal) && refusal.Code == "invalid_grant":
		if err := r.endConsent(ctx, sessionID, current); err != nil {
			return SessionToken{}, err
		}
		return SessionToken{ConsentID: current.ConsentID}, fmt.Errorf("%w: %w", ErrConsentEnded, err)
	case err == nil && grant.Token == "":
		err = errors.New("the portal answered the refresh without a consent token")
	}
	if err != nil {
		if now.Before(current.ExpiresAt) {
			token.RefreshErr = err
			return token, nil
		}
		return SessionToken{ConsentID: current.ConsentID}, fmt.Errorf("%w: %w", ErrRefreshFailed, err)
	}

	refreshed := current
	refreshed.Token = grant.Token
	refreshed.ExpiresAt = r.expiresAt(grant.ExpiresIn)
	err = r.Sessions.Update(ctx, sessionID, func(s *Session) error {
		// Keep a token from a refresh that ended later, and never put this
		// one into a session whose consent changed meanwhile.
		if s.Consent == nil || s.Consent.RefreshToken != current.RefreshToken {
			return nil
		}
		if !s.Consent.ExpiresAt.IsZero() && !refreshed.ExpiresAt.IsZero() && !refreshed.ExpiresAt.After(s.Consent.ExpiresAt) {
			return nil
		}
		next := refreshed
		s.Consent = &next
		return nil
	})
	if err != nil && !errors.Is(err, ErrUnknownSession) {
		return SessionToken{}, err
	}
	return SessionToken{Token: refreshed.Token, ConsentID: refreshed.ConsentID, Refreshed: true, ExpiresAt: refreshed.ExpiresAt}, nil
}

// endConsent takes the consent out of the session, if it is still the one
// that was refused.
func (r *Requester) endConsent(ctx context.Context, sessionID string, ended Consent) error {
	err := r.Sessions.Update(ctx, sessionID, func(s *Session) error {
		if s.Consent == nil || s.Consent.RefreshToken != ended.RefreshToken {
			return nil
		}
		s.Consent = nil
		s.EndedConsent = ended.ConsentID
		return nil
	})
	if errors.Is(err, ErrUnknownSession) {
		return nil
	}
	return err
}

// expiresAt is when a token that holds for expiresIn from now expires; zero
// when expiresIn is unknown.
func (r *Requester) expiresAt(expiresIn time.Duration) time.Time {
	if expiresIn <= 0 {
		return time.Time{}
	}
	return r.now().Add(expiresIn)
}

func (r *Requester) refreshMargin() time.Duration {
	if r.RefreshMargin > 0 {
		return r.RefreshMargin
	}
	return DefaultRefreshMargin
}

func (r *Requester) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// startURL is the portal's start route with only the client_id and the
// request_uri (RFC 9126 §4).
func (r *Requester) startURL(requestURI string) string {
	query := url.Values{"client_id": {r.ClientID}, "request_uri": {requestURI}}
	return strings.TrimRight(r.PortalURL, "/") + "/toestemming/start?" + query.Encode()
}

// CodeChallenge is the S256 challenge of a PKCE verifier (RFC 7636 §4.2).
func CodeChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// randomString is 32 random bytes, base64url-encoded: 43 characters, as RFC
// 7636 §4.1 recommends for a verifier.
func randomString() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// validScopes refuses a list the scope parameter cannot carry: data sets
// travel space-separated (RFC 6749 §3.3).
func validScopes(scopes []string) error {
	for _, s := range scopes {
		if s == "" || strings.ContainsAny(s, " \t\r\n") {
			return fmt.Errorf("%w: a data set is empty or contains white space", ErrInvalidRequest)
		}
	}
	return nil
}
