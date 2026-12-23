// Package issuance keeps an accepted ASI result of the citizen who was logged
// in at the reference QTSP and exchanges it, by its reference, for a test
// attestation when the credential issuer fetches it.
package issuance

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"gbo-demo/qtsp-reference/internal/login"
)

// Lifetime is how long a result can be put in a wallet.
const Lifetime = 10 * time.Minute

// Request is a verification result waiting for the citizen's wallet.
type Request struct {
	Identity   login.Identity
	Operation  string
	VCT        string
	Source     string
	VerifiedAt time.Time
	Evidence   []Evidence
}

type pending struct {
	document Document
	id       uint64
	// ref names the result in an offer the QTSP makes at the credential
	// issuer; the issuer hands it back when it fetches the attestation.
	ref     string
	expires time.Time
	timer   *time.Timer
}

// Document is the statement in the shape the credential issuer takes.
type Document struct {
	AttestationType string         `json:"attestation_type"`
	Attributes      map[string]any `json:"attributes"`
	ID              string         `json:"id"`
}

// Store keeps only short-lived, not-yet-issued results in memory.
type Store struct {
	mu      sync.Mutex
	pending []pending
	nextID  uint64
	now     func() time.Time
}

func NewStore(now func() time.Time) *Store {
	if now == nil {
		now = time.Now
	}
	return &Store{now: now}
}

// Add records only a complete successful result and returns its reference,
// or "" when it is not issuable, so the result page shows a wallet action
// only when issuance exists. The reference is unguessable: whoever holds it
// can have the attestation issued.
func (s *Store) Add(request Request) string {
	if request.Operation != "verify" || !completeIdentity(request.Identity) || strings.TrimSpace(request.Source) == "" {
		return ""
	}
	claims := verificationClaims(request.VCT, request.Evidence)
	if claims == nil {
		return ""
	}
	now := s.now().UTC()
	if request.VerifiedAt.IsZero() {
		request.VerifiedAt = now
	}
	claims["source_legal_name"] = request.Source
	claims["verification_date"] = request.VerifiedAt.UTC().Format(time.RFC3339)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.prune(now)
	s.nextID++
	candidate := pending{
		document: Document{AttestationType: request.VCT, Attributes: claims, ID: randomID()},
		id:       s.nextID, ref: randomRef(), expires: now.Add(Lifetime),
	}
	id := candidate.id
	candidate.timer = time.AfterFunc(Lifetime, func() { s.remove(id) })
	s.pending = append(s.pending, candidate)
	return candidate.ref
}

func completeIdentity(identity login.Identity) bool {
	return identity.FamilyName != "" && identity.GivenName != "" && identity.Birthdate != "" && len(identity.Nationalities) > 0
}

// VCTForRef selects the credential configuration without taking the result.
func (s *Store) VCTForRef(ref string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.prune(s.now().UTC())
	if index := s.indexForRef(ref); index != -1 {
		return s.pending[index].document.AttestationType
	}
	return ""
}

func (s *Store) indexForRef(ref string) int {
	return slices.IndexFunc(s.pending, func(candidate pending) bool {
		return ref != "" && subtle.ConstantTimeCompare([]byte(candidate.ref), []byte(ref)) == 1
	})
}

// TakeRef atomically exchanges the unexpired result with the reference for
// an issuable document, so it is issued once; nil when there is none.
func (s *Store) TakeRef(ref string) *Document {
	now := s.now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.prune(now)
	index := s.indexForRef(ref)
	if index < 0 {
		return nil
	}
	candidate := s.pending[index]
	candidate.timer.Stop()
	s.pending = slices.Delete(s.pending, index, index+1)
	return &candidate.document
}

func (s *Store) prune(now time.Time) {
	s.pending = slices.DeleteFunc(s.pending, func(candidate pending) bool {
		expired := !now.Before(candidate.expires)
		if expired {
			candidate.timer.Stop()
		}
		return expired
	})
}

func (s *Store) remove(id uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pending = slices.DeleteFunc(s.pending, func(candidate pending) bool { return candidate.id == id })
}

func randomRef() string {
	value := make([]byte, 24)
	_, _ = rand.Read(value)
	return base64.RawURLEncoding.EncodeToString(value)
}

func randomID() string {
	value := make([]byte, 16)
	_, _ = rand.Read(value)
	value[6] = (value[6] & 0x0f) | 0x40
	value[8] = (value[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", value[0:4], value[4:6], value[6:8], value[8:10], value[10:16])
}
