package issuance

import (
	"context"
	"errors"
	"fmt"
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
	revoked, err := s.cfg.WalletStatus.Revoked(ctx, att.Status.Reference, p.WalletProviders)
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
	revoked, err := s.cfg.WalletStatus.Revoked(ctx, status.Reference, p.KeyAttestationProviders)
	if err != nil {
		return refuse(ErrTemporarilyUnavailable, "the status of the key storage cannot be read: "+err.Error())
	}
	if revoked {
		return refuse(oid4vci.ErrInvalidProof, "the key storage of the key attestation has been revoked")
	}
	return nil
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
	type key struct {
		ref     statuslist.Reference
		anchors string
	}
	type answer struct {
		revoked bool
		err     error
	}
	// Each entry is read once per round.
	answers := map[key]answer{}
	read := func(m *statuslist.Maintained, profile Profile, ka bool) answer {
		anchors, name := profile.WalletProviders, "wia"
		if ka {
			anchors, name = profile.KeyAttestationProviders, "ka"
		}
		k := key{m.Reference, profile.Name + "/" + name}
		if a, ok := answers[k]; ok {
			return a
		}
		revoked, err := s.cfg.WalletStatus.Revoked(ctx, m.Reference, anchors)
		answers[k] = answer{revoked, err}
		return answers[k]
	}
	// Events per session and outcome, so a batch is one line.
	type group struct{ session, provider, profile, configuration, outcome, description string }
	counts := map[group]int{}
	var order []group
	note := func(g group) {
		if counts[g] == 0 {
			order = append(order, g)
		}
		counts[g]++
	}
	for _, c := range due {
		p, ok := s.profiles[c.Profile]
		if !ok {
			continue
		}
		round.Checked++
		var reason string
		var failure error
		for _, m := range []struct {
			st     *statuslist.Maintained
			ka     bool
			reason string
		}{{c.WIA, false, RevokedWalletInstance}, {c.KA, true, RevokedKeyStorage}} {
			if m.st == nil || reason != "" {
				continue
			}
			a := read(m.st, p, m.ka)
			switch {
			case a.err != nil:
				failure = a.err
			case a.revoked:
				reason = m.reason
			}
		}
		g := group{session: c.Session, provider: c.Provider, profile: c.Profile, configuration: c.Configuration}
		switch {
		case reason != "":
			if err := s.status.Revoke(ctx, c.List, c.Index); err != nil && !errors.Is(err, ErrNotFound) {
				return round, err
			}
			if err := s.cfg.WalletChecks.RemoveWalletCheck(ctx, c.List, c.Index); err != nil {
				return round, err
			}
			round.Revoked++
			g.outcome = reason
			note(g)
		case failure != nil:
			round.Failed++
			g.outcome, g.description = "failed", failure.Error()
			note(g)
		default:
			if err := s.cfg.WalletChecks.MarkWalletChecked(ctx, c.List, c.Index, now); err != nil {
				return round, err
			}
		}
	}
	for _, g := range order {
		e := Event{Provider: g.provider, Profile: g.profile, Session: sessionLabel(g.session), Configuration: g.configuration, Credentials: counts[g]}
		if g.outcome == "failed" {
			e.Kind, e.Error, e.ErrorDescription = EventWalletStatusUnavailable, ErrTemporarilyUnavailable, g.description
		} else {
			e.Kind, e.Reason = EventCredentialRevoked, g.outcome
		}
		s.record(ctx, e)
	}
	return round, nil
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
