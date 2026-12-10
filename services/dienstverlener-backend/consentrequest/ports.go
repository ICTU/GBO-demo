package consentrequest

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// PushedRequest is the pushed authorization request. It carries no
// client_name or purpose: the portal shows those from the provider's
// registration.
type PushedRequest struct {
	ClientID      string
	Service       string
	Scopes        []string
	RedirectURI   string
	State         string
	CodeChallenge string
	ValidUntil    string
}

// CodeExchange is the token request for a code.
type CodeExchange struct {
	ClientID     string
	Code         string
	RedirectURI  string
	CodeVerifier string
}

// RefreshRequest is the token request for a new consent token with the
// refresh token (RFC 6749 §6).
type RefreshRequest struct {
	ClientID     string
	RefreshToken string
}

// Grant is a token response of the portal: the consent token, how long it
// holds, the consent it belongs to and what it covers. A code exchange also
// carries the refresh token, when the portal issued one; a refresh does not,
// because the refresh token is not rotated. ExpiresIn is zero when the portal
// did not say.
type Grant struct {
	Token        string
	ConsentID    string
	Scopes       []string
	RefreshToken string
	ExpiresIn    time.Duration
}

// Consent is what a session holds of a granted consent: the consent token,
// what it covers, the refresh token and when the consent token expires.
// RefreshToken is empty and ExpiresAt zero when the portal gave neither;
// then the token is used as it is.
type Consent struct {
	Token        string
	ConsentID    string
	Scopes       []string
	RefreshToken string
	ExpiresAt    time.Time
}

// Refusal is an OAuth error the portal answered with: Code is the error,
// Reason its reason code when it gave one.
type Refusal struct {
	Code        string
	Reason      string
	Description string
}

func (r *Refusal) Error() string {
	return fmt.Sprintf("refused by the consent portal: %s %s %s", r.Code, r.Reason, r.Description)
}

// Portal is the consent portal, reached over FSC. Push returns the
// request_uri. A refusal is a *Refusal; any other error means the portal did
// not answer.
type Portal interface {
	Push(ctx context.Context, req PushedRequest) (string, error)
	Exchange(ctx context.Context, req CodeExchange) (Grant, error)
	Refresh(ctx context.Context, req RefreshRequest) (Grant, error)
}

// Session is the server-side state of one browser. EndedConsent is the ID of
// a consent the portal no longer refreshes (revoked or past its end), so
// that the session can say so until a new consent replaces it. A Consent in
// a session is never changed in place: a change puts a new one there.
type Session struct {
	Pending      *Pending
	Consent      *Consent
	EndedConsent string
}

// Pending is a pushed request waiting for the citizen.
type Pending struct {
	State    string
	Verifier string
}

// ErrUnknownSession: no such session, or it expired.
var ErrUnknownSession = errors.New("unknown session")

// Sessions keeps sessions by an id that is hard to guess. Update applies
// change atomically and keeps nothing of it when change returns an error.
// Delete of an unknown session is no error.
type Sessions interface {
	New(ctx context.Context, s Session) (string, error)
	Get(ctx context.Context, id string) (Session, error)
	Update(ctx context.Context, id string, change func(*Session) error) error
	Delete(ctx context.Context, id string) error
}
