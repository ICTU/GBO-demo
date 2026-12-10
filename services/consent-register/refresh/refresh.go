// Package refresh is the register's part of the refresh grant: a service
// provider that holds a refresh token gets a new consent proof without the
// citizen.
//
// The register keeps, with each consent that was given through the pushed
// authorization flow, the SHA-256 of one refresh token and the FSC peer of
// the client it was issued to. It keeps no encrypted value for a source: a
// refresh therefore takes two steps.
//
//  1. Check: the consent portal asks whether a token is good for the client
//     that presents it. The register checks the token, the peer, the status
//     and the end of the consent, and answers the consent without any value.
//     The portal then has BSNk make the encrypted values for the sources
//     again, from the polymorphic values kept under the consent's subject.
//  2. Sign: the portal hands those values over. The register checks the
//     token and the consent again, signs a new proof over the values, which
//     it cannot read and does not keep, and records the processing.
//
// The token is not rotated: one token per consent, reusable until the
// consent ends.
//
// The package imports no transport and no storage. The store, the signer and
// the logbook are ports; the register's main package adapts them.
package refresh

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"
)

// ScopeEntry is one source's part of a consent: the fields of one scope the
// citizen consented to.
type ScopeEntry struct {
	Bronhouder      string   `json:"bronhouder"`
	ScopeID         string   `json:"scope_id"`
	ConsentedFields []string `json:"consented_fields"`
}

// Consent is a consent as far as a refresh needs it. It carries no
// encrypted value: the register keeps none.
type Consent struct {
	ID                string
	Status            string
	SubjectRef        string
	DienstverlenerOIN string
	// ClientPeer is the FSC peer the refresh token was issued to.
	ClientPeer   string
	Scopes       []string
	ScopeEntries []ScopeEntry
	ValidUntil   time.Time
}

// StatusActive is the status of a consent that may still be used.
const StatusActive = "ACTIVE"

// Store is the register's storage, seen from a refresh.
type Store interface {
	// ByRefreshToken returns the consent whose refresh token has this
	// SHA-256, and whether there is one.
	ByRefreshToken(ctx context.Context, tokenHash []byte) (Consent, bool, error)
}

// Signer signs a new proof for a consent over the encrypted values per
// source it is given. The values are opaque here: the register cannot read
// them, and hands them on as they are.
type Signer interface {
	Sign(ctx context.Context, consent Consent, values json.RawMessage) (Proof, error)
}

// Logbook records a refresh as a processing of the register, for the client
// peer. An error means the record was not stored.
type Logbook interface {
	RecordRefresh(ctx context.Context, consent Consent) error
}

// Proof is a newly signed consent proof.
type Proof struct {
	Token     string
	ExpiresAt time.Time
}

// Request is one refresh, as the client asked it.
type Request struct {
	RefreshToken string
	// ClientPeer is the FSC peer the request came from.
	ClientPeer string
	// Scopes is what the client asked for; empty means the whole consent.
	Scopes []string
}

// Result is a refreshed proof.
type Result struct {
	ConsentID string
	Scopes    []string
	Proof     Proof
}

// The refusals, in the terms of RFC 6749 §5.2.
var (
	ErrInvalidRequest = errors.New("invalid_request")
	ErrInvalidGrant   = errors.New("invalid_grant")
	ErrInvalidScope   = errors.New("invalid_scope")
)

// Service is the refresh use case.
type Service struct {
	Store   Store
	Signer  Signer
	Logbook Logbook
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// Check returns the consent a refresh token stands for, when the token may
// be used by this client now: the first step of a refresh. It returns an
// error wrapping ErrInvalidRequest, ErrInvalidGrant or ErrInvalidScope for a
// refusal (the wrapped text is the reason, for the service log, not for the
// client); any other error is the register's own failure. A check signs
// nothing and writes no record: the refresh is recorded once, when it is
// signed.
func (s Service) Check(ctx context.Context, req Request) (Consent, error) {
	if req.RefreshToken == "" {
		return Consent{}, fmt.Errorf("%w: no refresh token", ErrInvalidRequest)
	}
	if req.ClientPeer == "" {
		return Consent{}, fmt.Errorf("%w: no client peer", ErrInvalidRequest)
	}
	consent, found, err := s.Store.ByRefreshToken(ctx, HashToken(req.RefreshToken))
	if err != nil {
		return Consent{}, fmt.Errorf("look up refresh token: %w", err)
	}
	if !found {
		return Consent{}, fmt.Errorf("%w: unknown refresh token", ErrInvalidGrant)
	}
	if consent.ClientPeer != req.ClientPeer {
		return Consent{}, fmt.Errorf("%w: refresh token of consent %s was issued to another client", ErrInvalidGrant, consent.ID)
	}
	if consent.Status != StatusActive {
		return Consent{}, fmt.Errorf("%w: consent %s is %s", ErrInvalidGrant, consent.ID, consent.Status)
	}
	if !s.now().Before(consent.ValidUntil) {
		return Consent{}, fmt.Errorf("%w: consent %s ended at %s", ErrInvalidGrant, consent.ID, consent.ValidUntil.UTC().Format(time.RFC3339))
	}
	if len(req.Scopes) > 0 && !sameSet(req.Scopes, consent.Scopes) {
		// RFC 6749 §6 allows a narrower scope, but a proof always carries
		// the whole consent, so anything but the whole consent is refused.
		return Consent{}, fmt.Errorf("%w: asked %v, consent %s has %v", ErrInvalidScope, req.Scopes, consent.ID, consent.Scopes)
	}
	return consent, nil
}

// Sign signs a new proof for the consent the refresh token belongs to, over
// values, the encrypted values per source the portal had made for this
// refresh: the second step. It checks the token and the consent again, as
// the consent may have been revoked or ended since the check, then signs and
// records the processing. It fails closed: a proof the logbook did not
// record is not handed out. The errors are those of Check; a refusal signs
// nothing and writes no record.
func (s Service) Sign(ctx context.Context, req Request, values json.RawMessage) (Result, error) {
	if len(values) == 0 {
		return Result{}, fmt.Errorf("%w: no encrypted values to sign", ErrInvalidRequest)
	}
	consent, err := s.Check(ctx, req)
	if err != nil {
		return Result{}, err
	}
	proof, err := s.Signer.Sign(ctx, consent, values)
	if err != nil {
		return Result{}, fmt.Errorf("sign refreshed proof for consent %s: %w", consent.ID, err)
	}
	if err := s.Logbook.RecordRefresh(ctx, consent); err != nil {
		return Result{}, fmt.Errorf("record refresh of consent %s: %w", consent.ID, err)
	}
	return Result{ConsentID: consent.ID, Scopes: consent.Scopes, Proof: proof}, nil
}

func (s Service) now() time.Time {
	if s.Now == nil {
		return time.Now()
	}
	return s.Now()
}

func sameSet(a, b []string) bool {
	for _, value := range a {
		if !slices.Contains(b, value) {
			return false
		}
	}
	for _, value := range b {
		if !slices.Contains(a, value) {
			return false
		}
	}
	return true
}

// NewToken returns a new opaque refresh token, 32 random bytes in base64url,
// and the SHA-256 the register keeps instead of the token.
func NewToken() (token string, hash []byte, err error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", nil, fmt.Errorf("generate refresh token: %w", err)
	}
	token = base64.RawURLEncoding.EncodeToString(raw)
	return token, HashToken(token), nil
}

// HashToken is what the register keeps of a refresh token.
func HashToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}
