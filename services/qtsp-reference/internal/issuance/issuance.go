// Package issuance binds an accepted ASI result to the citizen who was
// logged in at the reference QTSP and exchanges it for a test attestation
// when that citizen discloses the same PID attributes to the issuance server.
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

const (
	Usecase  = "qtsp-attestation"
	Lifetime = 10 * time.Minute
)

// Request is a verification result waiting for the same citizen's wallet.
type Request struct {
	Identity   login.Identity
	Operation  string
	VCT        string
	Source     string
	VerifiedAt time.Time
	Evidence   []Evidence
}

type pending struct {
	identity login.Identity
	document Document
	id       uint64
	// ref names the result in an offer the QTSP makes at the credential
	// issuer; the issuer hands it back when it fetches the attestation.
	ref     string
	expires time.Time
	timer   *time.Timer
}

// Document is the response shape understood by nl-wallet's issuance server.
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
	// A static issuance link cannot distinguish two pending results for the
	// same identity. Keep the most recent successful request so a quick second
	// demo scenario does not make both requests unusable.
	s.pending = slices.DeleteFunc(s.pending, func(candidate pending) bool {
		replaced := sameIdentity(candidate.identity, request.Identity)
		if replaced {
			candidate.timer.Stop()
		}
		return replaced
	})
	s.nextID++
	candidate := pending{
		identity: request.Identity,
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

// Take atomically exchanges the only unambiguous, unexpired result belonging
// to identity for an issuable document. A result can therefore be issued once.
func (s *Store) Take(identity login.Identity) *Document {
	now := s.now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.prune(now)
	var matches []int
	for index, candidate := range s.pending {
		if sameIdentity(candidate.identity, identity) {
			matches = append(matches, index)
		}
	}
	// Defensive refusal if state was populated outside Add's replacement rule.
	if len(matches) != 1 {
		return nil
	}
	index := matches[0]
	candidate := s.pending[index]
	candidate.timer.Stop()
	s.pending = slices.Delete(s.pending, index, index+1)
	return &candidate.document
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

func sameIdentity(left, right login.Identity) bool {
	if left.FamilyName != right.FamilyName || left.GivenName != right.GivenName || left.Birthdate != right.Birthdate {
		return false
	}
	return slices.Equal(sortedUnique(nationalityCodes(left.Nationalities)), sortedUnique(nationalityCodes(right.Nationalities)))
}

// nationalityCodesByDescription maps the descriptions that a PID carries
// (the NL PID takes the BRP description, "Nederlandse") to the ISO 3166-1
// alpha-2 codes of the mock login, so the two forms compare equal. The demo's
// test persons need no more.
var nationalityCodesByDescription = map[string]string{"nederlandse": "NL", "belgische": "BE", "duitse": "DE"}

// nationalityCodes turns each description it knows into its code and keeps
// any other value as is, upper-cased, so it only matches the same value.
func nationalityCodes(values []string) []string {
	out := make([]string, len(values))
	for i, v := range values {
		v = strings.TrimSpace(v)
		if code, ok := nationalityCodesByDescription[strings.ToLower(v)]; ok {
			v = code
		}
		out[i] = strings.ToUpper(v)
	}
	return out
}

func sortedUnique(values []string) []string {
	result := append([]string(nil), values...)
	slices.Sort(result)
	return slices.Compact(result)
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
