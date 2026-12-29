package democontrol

import (
	"context"
	"net/http"
	"slices"
	"sort"
	"sync"

	"gbo-demo/eudi-credential-issuer/internal/issuance"
	"gbo-demo/oid4vc-kit/statuslist"
	"gbo-demo/oid4vc-kit/x5c"
)

// WalletStatusOverrides is the issuer's WalletStatus with a demo shortcut:
// the developer portal can mark the wallet provider's entry of a Wallet
// Instance or a key storage as revoked, as the issuer cannot revoke it at
// a wallet provider it does not run. A marked entry is revoked for the
// check at issuance and for the round alike; every other entry is read
// from its list. The marks live in memory, per replica, and are gone after
// a restart. A real deployment reads the lists only.
type WalletStatusOverrides struct {
	base issuance.WalletStatus

	mu      sync.Mutex
	revoked map[statuslist.Reference]*mark
}

// mark is an entry marked as revoked: of which attestation, and through
// which sessions. It is lifted through any of them, also once the session
// has left the timeline.
type mark struct {
	attestation string
	sessions    []string
}

// NewWalletStatusOverrides wraps base.
func NewWalletStatusOverrides(base issuance.WalletStatus) *WalletStatusOverrides {
	return &WalletStatusOverrides{base: base, revoked: map[statuslist.Reference]*mark{}}
}

// Revoked implements issuance.WalletStatus.
func (w *WalletStatusOverrides) Revoked(ctx context.Context, ref statuslist.Reference, anchors []x5c.Anchors) (bool, error) {
	w.mu.Lock()
	_, marked := w.revoked[ref]
	w.mu.Unlock()
	if marked {
		return true, nil
	}
	return w.base.Revoked(ctx, ref, anchors)
}

// Override is an entry marked as revoked, of which attestation, and the
// sessions it was marked through.
type Override struct {
	URI         string   `json:"uri"`
	Index       int      `json:"idx"`
	Attestation string   `json:"attestation"`
	Sessions    []string `json:"sessions"`
}

// Overrides lists the marked entries.
func (w *WalletStatusOverrides) Overrides() []Override {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := []Override{}
	for ref, m := range w.revoked {
		out = append(out, Override{URI: ref.URI, Index: ref.Index, Attestation: m.attestation, Sessions: append([]string{}, m.sessions...)})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].URI != out[j].URI {
			return out[i].URI < out[j].URI
		}
		return out[i].Index < out[j].Index
	})
	return out
}

// mark marks refs as revoked through session.
func (w *WalletStatusOverrides) mark(refs []statuslist.Reference, attestation, session string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, ref := range refs {
		m := w.revoked[ref]
		if m == nil {
			m = &mark{attestation: attestation}
			w.revoked[ref] = m
		}
		if !slices.Contains(m.sessions, session) {
			m.sessions = append(m.sessions, session)
		}
	}
}

// lift lifts the marks on refs, whichever attestation they were marked
// for: a mark is on the entry, and the issuer applies it to both. It also
// lifts the marks of attestation made through session.
func (w *WalletStatusOverrides) lift(refs []statuslist.Reference, attestation, session string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for ref, m := range w.revoked {
		if slices.Contains(refs, ref) || (m.attestation == attestation && slices.Contains(m.sessions, session)) {
			delete(w.revoked, ref)
		}
	}
}

// liftEntry lifts the mark on ref, if there is one.
func (w *WalletStatusOverrides) liftEntry(ref statuslist.Reference) {
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.revoked, ref)
}

// Attestations whose entries can be marked.
const (
	AttestationWIA = "wia"
	AttestationKA  = "ka"
)

// sessionRefs returns the entries of attestation that the timeline shows
// for a session: the WIA of its tokens, or the key attestations of its
// credential requests.
func sessionRefs(events []issuance.Event, session, attestation string) []statuslist.Reference {
	seen := map[statuslist.Reference]bool{}
	var out []statuslist.Reference
	add := func(r issuance.StatusRef) {
		ref := statuslist.Reference{URI: r.URI, Index: r.Index}
		if !seen[ref] {
			seen[ref] = true
			out = append(out, ref)
		}
	}
	for _, e := range events {
		if e.Session != session {
			continue
		}
		switch attestation {
		case AttestationWIA:
			if e.WIAStatusRef != nil {
				add(*e.WIAStatusRef)
			}
		case AttestationKA:
			for _, r := range e.KAStatusRefs {
				add(r)
			}
		}
	}
	return out
}

// WalletStatusHandler returns the demo API of the wallet status, under
// /demo/wallet-status: the marked entries, marking the entries of a
// session, and a round of checks now.
func WalletStatusHandler(w *WalletStatusOverrides, events *EventLog, check func(context.Context) (issuance.WalletRound, error)) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /demo/wallet-status", func(rw http.ResponseWriter, _ *http.Request) {
		writeJSON(rw, http.StatusOK, map[string]any{"overrides": w.Overrides()})
	})
	mux.HandleFunc("PUT /demo/wallet-status/overrides", func(rw http.ResponseWriter, r *http.Request) {
		var body struct {
			Session     string `json:"session"`
			Attestation string `json:"attestation"`
			Revoked     *bool  `json:"revoked"`
			URI         string `json:"uri"`
			Index       *int   `json:"idx"`
		}
		if !decode(rw, r, &body) {
			return
		}
		if body.URI != "" || body.Index != nil {
			// One entry: only lifting, so a mark whose sessions have left
			// the timeline is lifted without the others of those sessions.
			if body.URI == "" || body.Index == nil || *body.Index < 0 || body.Session != "" || body.Revoked == nil || *body.Revoked {
				fail(rw, http.StatusBadRequest, "invalid_setting", "an entry (uri, idx) is only lifted: revoked false, without a session")
				return
			}
			w.liftEntry(statuslist.Reference{URI: body.URI, Index: *body.Index})
			writeJSON(rw, http.StatusOK, map[string]any{"overrides": w.Overrides()})
			return
		}
		if body.Session == "" || (body.Attestation != AttestationWIA && body.Attestation != AttestationKA) || body.Revoked == nil {
			fail(rw, http.StatusBadRequest, "invalid_setting", "session, attestation (wia or ka) and revoked are required")
			return
		}
		list, err := events.Events(r.Context())
		if err != nil {
			fail(rw, http.StatusServiceUnavailable, "events_unavailable", "the timeline could not be read")
			return
		}
		refs := sessionRefs(list, body.Session, body.Attestation)
		switch {
		case !*body.Revoked:
			// Lifting is idempotent: with nothing (left) to lift the entries
			// are not revoked either. Sessions that share a mark are lifted
			// one after the other.
			w.lift(refs, body.Attestation, body.Session)
		case len(refs) > 0:
			w.mark(refs, body.Attestation, body.Session)
		default:
			fail(rw, http.StatusBadRequest, "no_status_reference", "the timeline shows no status entry of that attestation for the session")
			return
		}
		writeJSON(rw, http.StatusOK, map[string]any{"overrides": w.Overrides()})
	})
	mux.HandleFunc("POST /demo/wallet-status/check", func(rw http.ResponseWriter, r *http.Request) {
		round, err := check(r.Context())
		if err != nil {
			fail(rw, http.StatusInternalServerError, "check_failed", "the round of checks failed")
			return
		}
		writeJSON(rw, http.StatusOK, round)
	})
	return mux
}
