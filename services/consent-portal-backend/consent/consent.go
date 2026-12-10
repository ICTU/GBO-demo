// Package consent is the domain core of the citizen consent portal. It owns
// the BSN boundary and every consent rule; it knows nothing about HTTP.
//
// The package imports no transport library, and that is enforced by the
// compiler rather than by convention: nothing here may import net/http. If a
// change wants to reach for a URL or a JSON tag, it belongs in an adapter
// package (bsnk, register, devportal, portalhttp) instead.
package consent

import (
	"errors"
	"strings"
	"time"
)

// BSN is a plain citizen identifier. It may cross one port, Identities.Activate,
// and no other; the portal also derives its own reference from it
// (SubjectRefs). No Store method accepts a BSN, so handing one to the consent
// register is a compile error rather than something a reviewer has to catch.
// That is the whole privacy promise of this service, in the type system.
type BSN string

// SubjectRef is the portal's own reference to a citizen (see SubjectRefs).
// The consent register may persist it for citizen listing and ownership
// checks; it means nothing to a service provider or source holder.
type SubjectRef string

// Polymorphic is what BSNk returns when the portal activates a citizen: the
// polymorphic identity (PI) and the polymorphic pseudonym (PP). Only the
// portal can use them, and only by having BSNk transform them for a party.
// The core does not look inside them.
//
// They are kept under the portal's reference to the citizen, so that the
// portal activates a citizen once, at their first consent, and only
// transforms after that.
type Polymorphic struct {
	PI string
	PP string
}

// Party is one recipient of the citizen under a consent: a source that
// answers the service provider's question. BSNk makes a value for one party,
// identified by its OIN, and for one version of that party's keys.
type Party struct {
	OIN           string
	KeySetVersion int
}

// Form is what a value BSNk makes for a party decrypts to, in BSNk's own
// words.
type Form string

const (
	// FormIdentity decrypts to the BSN. BSNk makes one only for a party on
	// its BSN authorisation list.
	FormIdentity Form = "Identity"
	// FormPseudonym decrypts to the party's own pseudonym of the citizen.
	// BSNk makes one for any party.
	FormPseudonym Form = "Pseudonym"
)

// EncryptedSubject is the citizen as one party may read them. Only that party
// can decrypt the values, and the portal cannot: they are what goes into the
// consent token in place of any identifier.
type EncryptedSubject struct {
	Party Party
	// Pseudonym decrypts to the party's own pseudonym of the citizen. Every
	// party has one.
	Pseudonym string
	// Identity decrypts to the BSN. Empty for a party that is not on BSNk's
	// BSN authorisation list.
	Identity string
}

// Status is the consent status as the citizen experiences it, derived from
// the register's own status plus the clock.
type Status string

const (
	StatusActive  Status = "active"
	StatusExpired Status = "expired"
	StatusRevoked Status = "revoked"
)

var (
	// ErrNotFound is returned when the register has no such record.
	ErrNotFound = errors.New("consent not found")
	// ErrNotOwned is returned when the caller's portal-scoped subject reference
	// does not match the record. Without this check any authenticated citizen
	// could revoke any consent_id they guess.
	ErrNotOwned = errors.New("consent does not belong to authenticated citizen")
	// ErrNotRevocable is returned when a consent is no longer active: it was
	// revoked already, or its validity has passed. Revoking it would turn an
	// expired consent into a revoked one and log a withdrawal that never
	// happened (#600).
	ErrNotRevocable = errors.New("consent is revoked or expired and cannot be revoked")
)

// ScopeEntry is the per-bronhouder field selection the citizen consented to.
type ScopeEntry struct {
	Bronhouder      string   `json:"bronhouder"`
	ScopeID         string   `json:"scope_id"`
	ConsentedFields []string `json:"consented_fields"`
}

// Draft is a consent about to be registered. Subjects is transient token
// material; SubjectRef is the only persisted subject. There is deliberately no
// field that would accept a BSN.
type Draft struct {
	Subjects          []EncryptedSubject
	SubjectRef        SubjectRef
	DienstverlenerOIN string
	Scopes            []string
	ScopeEntries      []ScopeEntry
	UseCase           string
	ValiditySeconds   int
	// ClientPeer is the FSC peer of the client that pushed the request and
	// will exchange the code. When set, the register binds a refresh token
	// to it. Empty for the direct developer API, which gets none.
	ClientPeer PeerID
}

// Record is a register record as the core understands it: the few fields the
// core reasons about, plus the register's own payload passed through
// untouched so the UI keeps working when the register grows a field.
//
// Adapters fill ID/SubjectRef/Token/Status/ValidUntil/Raw. Only the core sets
// Effective — computing it is a judgement, and judgements are core work.
// Use is one moment a consent was used: a source delivered data under it to
// the service provider it was given to (#687).
type Use struct {
	UsedAt             time.Time
	ServiceProviderOIN string
	ServiceProvider    string
	Source             string
	// Activities say why the source delivered: the verwerkingsactiviteit its
	// delivery record names, as the register gives it.
	Activities []Activity
	// Notices are the register's per-use notices (activity_unavailable).
	// The use is shown whatever they say.
	Notices []string
}

// Activity is one verwerkingsactiviteit of a use. The portal passes it on
// unchanged; the fields after Version are empty when the register could
// not describe it.
type Activity struct {
	Role              string
	Organisation      string
	URI               string
	ID                string
	Version           string
	Name              string
	Verantwoordelijke string
	Doel              string
	Grondslag         string
	// GrondslagSoort is the AVG article 6(1) ground, e.g. toestemming.
	GrondslagSoort              string
	CategorieenBetrokkenen      []string
	CategorieenPersoonsgegevens []string
	Ontvangers                  []string
}

// Notice is what the citizen is told when the uses cannot all be shown: the
// index could not be reached (Kind "index_unavailable"), so "none" and "not
// available" stay apart (decision D2).
type Notice struct {
	Kind   string
	Source string
}

// Usage is the answer to "when was this consent used".
type Usage struct {
	Uses    []Use
	Notices []Notice
}

type Record struct {
	ID         string
	SubjectRef SubjectRef
	Token      string
	// TokenExpiresAt is the exp of Token, and RefreshToken the token a
	// client refreshes it with. Only Create fills them, and RefreshToken
	// only for a draft with a ClientPeer.
	TokenExpiresAt time.Time
	RefreshToken   string
	Status         string    // as reported by the register, e.g. "ACTIVE"/"REVOKED"
	ValidUntil     time.Time // zero value means no expiry
	Raw            map[string]any
	Effective      Status
}

// EffectiveStatus is the rule the citizen-facing UI depends on: a consent is
// revoked if the register says so, expired if its validity has passed, and
// active otherwise. Pure, so it is table-testable without any I/O.
func (r Record) EffectiveStatus(now time.Time) Status {
	if strings.EqualFold(r.Status, "REVOKED") {
		return StatusRevoked
	}
	if !r.ValidUntil.IsZero() && r.ValidUntil.Before(now) {
		return StatusExpired
	}
	return StatusActive
}
