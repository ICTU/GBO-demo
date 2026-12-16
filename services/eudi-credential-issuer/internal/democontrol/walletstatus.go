package democontrol

import (
	"context"
	"net/http"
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
	revoked map[statuslist.Reference]string
}

// NewWalletStatusOverrides wraps base.
func NewWalletStatusOverrides(base issuance.WalletStatus) *WalletStatusOverrides {
	return &WalletStatusOverrides{base: base, revoked: map[statuslist.Reference]string{}}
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

// Override is an entry marked as revoked, and of which attestation.
type Override struct {
	URI         string `json:"uri"`
	Index       int    `json:"idx"`
	Attestation string `json:"attestation"`
}

// Overrides lists the marked entries.
func (w *WalletStatusOverrides) Overrides() []Override {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := []Override{}
	for ref, att := range w.revoked {
		out = append(out, Override{URI: ref.URI, Index: ref.Index, Attestation: att})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].URI != out[j].URI {
			return out[i].URI < out[j].URI
		}
		return out[i].Index < out[j].Index
	})
	return out
}

func (w *WalletStatusOverrides) set(refs []statuslist.Reference, attestation string, revoked bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, ref := range refs {
		if revoked {
			w.revoked[ref] = attestation
		} else {
			delete(w.revoked, ref)
		}
	}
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
		}
		if !decode(rw, r, &body) {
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
		if len(refs) == 0 {
			fail(rw, http.StatusBadRequest, "no_status_reference", "the timeline shows no status entry of that attestation for the session")
			return
		}
		w.set(refs, body.Attestation, *body.Revoked)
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
