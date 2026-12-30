package issuance

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"time"

	"gbo-demo/oid4vc-kit/clientattest"
	"gbo-demo/oid4vc-kit/oid4vci"
	"gbo-demo/oid4vc-kit/statuslist"
	"gbo-demo/oid4vc-kit/x5c"
)

// The revocation status of the wallet: the wallet provider keeps an entry
// for the Wallet Instance (client_status in the WIA) and for the key
// storage (key_storage_status in the key attestation), and until when it
// keeps them (EUDI TS3 sections 2.3 to 2.5).
//
// A PID provider checks both at issuance and, for a PID valid longer than
// 24 hours, at least every 24 hours, and revokes the PID once either is
// revoked; the PID ends before both entries stop being kept (CIR
// 2024/2977 as amended by 2026/1731, Annex, LC_GEN-3 and LC_GEN-4). Any
// provider of a device-bound attestation checks the key attestation at
// issuance (TS3 section 2.4.3). For other attestations the issuer does not
// check the WIA, and does not check again after issuance.

// WalletStatus reads the status the wallet provider published for an
// entry. An error means the status could not be established: the list
// could not be fetched, or did not verify against anchors.
type WalletStatus interface {
	Revoked(ctx context.Context, ref statuslist.Reference, anchors []x5c.Anchors) (bool, error)
}

// WalletCheck is one issued PID copy the issuer checks again: its status
// entry, and the wallet provider's entries it depends on.
type WalletCheck struct {
	// List and Index are the copy's own status list entry (statusKey).
	List          string
	Index         int
	Provider      string
	Profile       string
	Session       string
	Configuration string
	// Expires is the copy's exp: after it the copy is no longer checked.
	Expires time.Time
	// WIA and KA are the entries of the Wallet Instance and the key
	// storage, either nil when the attestation had none.
	WIA *statuslist.Maintained
	KA  *statuslist.Maintained
	// CheckedAt is when the copy was last found not revoked.
	CheckedAt time.Time
}

// WalletChecks keeps the copies the issuer checks again.
type WalletChecks interface {
	AddWalletChecks(ctx context.Context, checks []WalletCheck) error
	// DueWalletChecks returns the copies last checked at or before
	// checkedBefore that have not expired at now and whose status entry is
	// not revoked.
	DueWalletChecks(ctx context.Context, checkedBefore, now time.Time) ([]WalletCheck, error)
	// WalletChecksWith returns the copies whose WIA or key storage entry is
	// ref, that have not expired at now and whose status entry is not
	// revoked: those a revoked entry revokes.
	WalletChecksWith(ctx context.Context, ref statuslist.Reference, now time.Time) ([]WalletCheck, error)
	MarkWalletChecked(ctx context.Context, list string, index int, at time.Time) error
	// RemoveWalletCheck forgets a copy: it has been revoked.
	RemoveWalletCheck(ctx context.Context, list string, index int) error
}

// DefaultWalletStatusInterval is how often a PID copy is checked again.
const DefaultWalletStatusInterval = 24 * time.Hour

// Values of the status fields of events.
const (
	WalletStatusValid   = "valid"
	WalletStatusMissing = "missing"
	WalletStatusRevoked = "revoked"
)

// Why the round revoked a copy.
const (
	RevokedWalletInstance = "wallet_instance_revoked"
	RevokedKeyStorage     = "key_storage_revoked"
)

// ErrTemporarilyUnavailable is the error code when the wallet provider's
// status list cannot be read: the wallet may try again later (503).
const ErrTemporarilyUnavailable = "temporarily_unavailable"

// checksWallets reports whether the issuer checks wallet status at all.
func (s *Service) checksWallets() bool { return s.cfg.WalletStatus != nil }

// issuesPID reports whether provider issues a PID: then the WIA is checked
// at the token endpoint.
func (s *Service) issuesPID(provider string) bool {
	for _, c := range s.configs {
		if c.Provider == provider && c.PIDMetadata != nil {
			return true
		}
	}
	return false
}

// statusAnchors are the anchors for the status lists of the WIA, or of
// the key attestations: their providers' roots and the profile's extra
// wallet status roots.
func (p Profile) statusAnchors(ka bool) []x5c.Anchors {
	own := p.WalletProviders
	if ka {
		own = p.KeyAttestationProviders
	}
	return append(slices.Clone(own), p.WalletStatusProviders...)
}

// checkWIA checks the WIA's status for a provider that issues a PID. It
// returns the status field for the event, and a refusal for a revoked
// Wallet Instance or a status that cannot be read.
func (s *Service) checkWIA(ctx context.Context, provider string, p Profile, att clientattest.Verified) (string, error) {
	if !s.checksWallets() || !s.issuesPID(provider) {
		return "", nil
	}
	if att.Status == nil {
		return WalletStatusMissing, nil
	}
	revoked, err := s.cfg.WalletStatus.Revoked(ctx, att.Status.Reference, p.statusAnchors(false))
	if err != nil {
		return "", refuse(ErrTemporarilyUnavailable, "the status of the wallet instance cannot be read: "+err.Error())
	}
	if revoked {
		return "", refuse(oid4vci.ErrInvalidClientAttestation, "the wallet instance has been revoked")
	}
	return WalletStatusValid, nil
}

// checkKA checks the status of a key attestation; nil status is the
// caller's to note.
func (s *Service) checkKA(ctx context.Context, p Profile, status *statuslist.Maintained) error {
	if !s.checksWallets() || status == nil {
		return nil
	}
	revoked, err := s.cfg.WalletStatus.Revoked(ctx, status.Reference, p.statusAnchors(true))
	if err != nil {
		return refuse(ErrTemporarilyUnavailable, "the status of the key storage cannot be read: "+err.Error())
	}
	if revoked {
		return errKeyStorageRevoked
	}
	return nil
}

// errKeyStorageRevoked is the refusal of a revoked key storage, apart so
// the timeline can tell it from other invalid proofs.
var errKeyStorageRevoked error = &Error{Code: oid4vci.ErrInvalidProof, Description: "the key storage of the key attestation has been revoked"}

// checkKAs checks each key storage entry once.
func (s *Service) checkKAs(ctx context.Context, p Profile, kas []*statuslist.Maintained) error {
	checked := map[statuslist.Reference]bool{}
	for _, st := range kas {
		if st == nil || checked[st.Reference] {
			continue
		}
		checked[st.Reference] = true
		if err := s.checkKA(ctx, p, st); err != nil {
			return err
		}
	}
	return nil
}

// pidExpiry is the expiry of a copy of c: for a PID, capped by capPID when
// the issuer checks wallets; otherwise expires as it is.
func (s *Service) pidExpiry(c CredentialConfiguration, notBefore, expires time.Time, wia, ka *statuslist.Maintained, now time.Time) (time.Time, string, error) {
	if c.PIDMetadata == nil || !s.checksWallets() {
		return expires, "", nil
	}
	return capPID(notBefore, expires, wia, ka, now)
}

// copyValidity is the validity of a copy of c: its expiry from pidExpiry,
// and for an mdoc fitted into its Document Signer certificate by
// signerValidity. It returns what capped the expiry.
func (s *Service) copyValidity(prov *provider, c CredentialConfiguration, notBefore, expires time.Time, wia, ka *statuslist.Maintained, now time.Time) (time.Time, time.Time, string, error) {
	expires, by, err := s.pidExpiry(c, notBefore, expires, wia, ka, now)
	if err != nil || !c.isMDoc() {
		return notBefore, expires, by, err
	}
	return signerValidity(prov, notBefore, expires, by, now)
}

// capPID ends a PID copy before the wallet provider stops keeping the
// status of its Wallet Instance and key storage (LC_GEN-3). It returns the
// new expiry and which entry capped it, "" when none did. A copy that
// would end before it starts is refused.
func capPID(notBefore, expires time.Time, wia, ka *statuslist.Maintained, now time.Time) (time.Time, string, error) {
	by := ""
	for _, m := range []struct {
		name string
		st   *statuslist.Maintained
	}{{"wia", wia}, {"ka", ka}} {
		if m.st == nil {
			continue
		}
		// exp must lie before the entry's exp: a whole second before.
		end := m.st.Until.Add(-time.Second)
		if expires.IsZero() || end.Before(expires) {
			expires, by = end, m.name
		}
	}
	start := notBefore
	if start.Before(now) {
		start = now
	}
	if by != "" && !expires.After(start) {
		return time.Time{}, "", refuse(oid4vci.ErrCredentialRequestDenied, "the wallet provider keeps the status of the wallet too short for a PID")
	}
	return expires, by, nil
}

// pidChecked reports whether copies of c issued with this validity are
// checked again: a PID with a status entry, valid longer than 24 hours.
func pidChecked(c CredentialConfiguration, doc Document) bool {
	return c.PIDMetadata != nil && !doc.WithoutStatus && !doc.Expires.IsZero() && doc.Expires.Sub(doc.NotBefore) > 24*time.Hour
}

// WalletRound is the outcome of a round of checks.
type WalletRound struct {
	Checked int `json:"checked"`
	Revoked int `json:"revoked"`
	Failed  int `json:"failed"`
}

// CheckWallets checks the PID copies that are due: those not checked
// within the interval, or all of them when now is set. A copy whose Wallet
// Instance or key storage has been revoked is revoked; a copy whose status
// cannot be read stays as it is and is checked in the next round.
func (s *Service) CheckWallets(ctx context.Context, all bool) (WalletRound, error) {
	var round WalletRound
	if !s.checksWallets() || s.cfg.WalletChecks == nil {
		return round, nil
	}
	now := s.now()
	before := now.Add(-s.cfg.WalletStatusInterval)
	if all {
		before = now
	}
	due, err := s.cfg.WalletChecks.DueWalletChecks(ctx, before, now)
	if err != nil {
		return round, err
	}
	// Read each entry of the due copies once.
	r := roundReads{s: s, ctx: ctx, answers: map[roundRead]roundAnswer{}}
	revokedRefs := map[statuslist.Reference]bool{}
	var checked []WalletCheck
	failures := map[copyKey]error{}
	for _, c := range due {
		p, ok := s.profiles[c.Profile]
		if !ok {
			continue
		}
		round.Checked++
		ref, failure := r.check(c, p)
		switch {
		case ref != nil:
			revokedRefs[*ref] = true
		case failure != nil:
			failures[copyKey{c.List, c.Index}] = failure
		default:
			checked = append(checked, c)
		}
	}
	// A revoked entry revokes every copy issued with it, also those not
	// due in this round.
	revoke, err := s.copiesWith(ctx, revokedRefs, now)
	if err != nil {
		return round, err
	}
	// The events of what the round did are recorded even when it stops
	// half-way: a copy revoked without its event would be unexplained.
	events := roundEvents{counts: map[roundGroup]int{}}
	defer events.record(ctx, s)
	for _, c := range revoke {
		// Only a copy this round revoked counts: another round at the same
		// time, or the demo, may have revoked it first.
		changed, err := s.status.Revoke(ctx, c.check.List, c.check.Index)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return round, err
		}
		// Noted before the clean-up: the copy is revoked, whatever happens
		// to its check.
		if changed {
			round.Revoked++
			events.note(c.check, c.reason, "")
		}
		if err := s.cfg.WalletChecks.RemoveWalletCheck(ctx, c.check.List, c.check.Index); err != nil {
			return round, err
		}
	}
	revoked := map[copyKey]bool{}
	for _, c := range revoke {
		revoked[copyKey{c.check.List, c.check.Index}] = true
	}
	for _, c := range due {
		if err, failed := failures[copyKey{c.List, c.Index}]; failed && !revoked[copyKey{c.List, c.Index}] {
			round.Failed++
			events.note(c, "failed", err.Error())
		}
	}
	for _, c := range checked {
		if revoked[copyKey{c.List, c.Index}] {
			continue
		}
		// Gone: another round at the same time revoked it.
		if err := s.cfg.WalletChecks.MarkWalletChecked(ctx, c.List, c.Index, now); err != nil && !errors.Is(err, ErrNotFound) {
			return round, err
		}
	}
	return round, nil
}

type copyKey struct {
	list  string
	index int
}

// roundReads reads each entry once per round, per profile and attestation:
// the anchors differ.
type roundReads struct {
	s       *Service
	ctx     context.Context
	answers map[roundRead]roundAnswer
}

type roundRead struct {
	ref     statuslist.Reference
	anchors string
}

type roundAnswer struct {
	revoked bool
	err     error
}

func (r *roundReads) read(m *statuslist.Maintained, profile Profile, ka bool) roundAnswer {
	anchors, name := profile.statusAnchors(ka), "wia"
	if ka {
		name = "ka"
	}
	k := roundRead{m.Reference, profile.Name + "/" + name}
	if a, ok := r.answers[k]; ok {
		return a
	}
	revoked, err := r.s.cfg.WalletStatus.Revoked(r.ctx, m.Reference, anchors)
	r.answers[k] = roundAnswer{revoked, err}
	return r.answers[k]
}

// check returns the revoked entry of a copy, or the failure to read one;
// both nil when its entries are valid.
func (r *roundReads) check(c WalletCheck, p Profile) (*statuslist.Reference, error) {
	var failure error
	for _, m := range []struct {
		st *statuslist.Maintained
		ka bool
	}{{c.WIA, false}, {c.KA, true}} {
		if m.st == nil {
			continue
		}
		a := r.read(m.st, p, m.ka)
		switch {
		case a.err != nil:
			failure = a.err
		case a.revoked:
			return &m.st.Reference, nil
		}
	}
	return nil, failure
}

type revocation struct {
	check  WalletCheck
	reason string
}

// copiesWith returns the copies to revoke for the revoked entries, each
// once, with the reason: the Wallet Instance before the key storage.
func (s *Service) copiesWith(ctx context.Context, refs map[statuslist.Reference]bool, now time.Time) ([]revocation, error) {
	sorted := make([]statuslist.Reference, 0, len(refs))
	for ref := range refs {
		sorted = append(sorted, ref)
	}
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].URI != sorted[j].URI {
			return sorted[i].URI < sorted[j].URI
		}
		return sorted[i].Index < sorted[j].Index
	})
	seen := map[copyKey]bool{}
	var out []revocation
	for _, ref := range sorted {
		checks, err := s.cfg.WalletChecks.WalletChecksWith(ctx, ref, now)
		if err != nil {
			return nil, err
		}
		for _, c := range checks {
			reason := RevokedKeyStorage
			if c.WIA != nil && refs[c.WIA.Reference] {
				reason = RevokedWalletInstance
			}
			k := copyKey{c.List, c.Index}
			if seen[k] {
				continue
			}
			seen[k] = true
			out = append(out, revocation{c, reason})
		}
	}
	return out, nil
}

// roundEvents groups a round's outcomes per session, so a batch is one
// line in the timeline.
type roundEvents struct {
	counts map[roundGroup]int
	order  []roundGroup
}

type roundGroup struct{ session, provider, profile, configuration, outcome, description string }

func (e *roundEvents) note(c WalletCheck, outcome, description string) {
	g := roundGroup{session: c.Session, provider: c.Provider, profile: c.Profile, configuration: c.Configuration, outcome: outcome, description: description}
	if e.counts[g] == 0 {
		e.order = append(e.order, g)
	}
	e.counts[g]++
}

func (e *roundEvents) record(ctx context.Context, s *Service) {
	for _, g := range e.order {
		ev := Event{Provider: g.provider, Profile: g.profile, Session: sessionLabel(g.session), Configuration: g.configuration, Credentials: e.counts[g]}
		if g.outcome == "failed" {
			ev.Kind, ev.Error, ev.ErrorDescription = EventWalletStatusUnavailable, ErrTemporarilyUnavailable, g.description
		} else {
			ev.Kind, ev.Reason = EventCredentialRevoked, g.outcome
		}
		s.record(ctx, ev)
	}
}

// walletChecks are the checks to keep for copies issued at indices, with
// the WIA of the token and the key attestation of each key.
func walletChecks(prov string, p Profile, session Session, c CredentialConfiguration, expires time.Time, list string,
	indices []int, wia *statuslist.Maintained, kas []*statuslist.Maintained, now time.Time) []WalletCheck {
	var out []WalletCheck
	for i, idx := range indices {
		var ka *statuslist.Maintained
		if i < len(kas) {
			ka = kas[i]
		}
		if wia == nil && ka == nil {
			continue
		}
		out = append(out, WalletCheck{List: list, Index: idx, Provider: prov, Profile: p.Name, Session: session.ID,
			Configuration: c.ID, Expires: expires, WIA: wia, KA: ka, CheckedAt: now})
	}
	return out
}

// statusRef is how an event names a wallet provider's entry.
func statusRef(m *statuslist.Maintained) *StatusRef {
	if m == nil {
		return nil
	}
	return &StatusRef{URI: m.Reference.URI, Index: m.Reference.Index}
}

// StatusRef names an entry of a wallet provider's status list in events,
// so the demo can find the entries of a session.
type StatusRef struct {
	URI   string `json:"uri"`
	Index int    `json:"idx"`
}

func (r StatusRef) String() string { return fmt.Sprintf("%s#%d", r.URI, r.Index) }
