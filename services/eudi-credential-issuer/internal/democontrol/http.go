package democontrol

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"gbo-demo/eudi-credential-issuer/internal/issuance"
)

// reusePolicy is issuance.ReusePolicy in JSON, with the field names of
// credential_reuse_policy; the lifetime-left trigger in seconds. A field is
// present only when the methods take it, also when it is 0.
type reusePolicy struct {
	Methods                    []string `json:"methods"`
	BatchSize                  *int     `json:"batch_size,omitempty"`
	ReissueTriggerUnused       *int     `json:"reissue_trigger_unused,omitempty"`
	ReissueTriggerLifetimeLeft *int64   `json:"reissue_trigger_lifetime_left,omitempty"`
}

// policy is rp as an issuance.ReusePolicy; a field the methods do not take
// is refused when it is present, whatever its value.
func (rp reusePolicy) policy() (issuance.ReusePolicy, error) {
	batch, _, lifetimeLeft := issuance.ReuseFields(rp.Methods)
	p := issuance.ReusePolicy{Methods: rp.Methods, ReissueTriggerUnused: rp.ReissueTriggerUnused}
	if rp.BatchSize != nil {
		if !batch {
			return p, issuance.ErrBatchSizeNotTaken
		}
		p.BatchSize = *rp.BatchSize
	}
	if rp.ReissueTriggerLifetimeLeft != nil {
		if !lifetimeLeft {
			return p, issuance.ErrLifetimeLeftNotTaken
		}
		// Bounded before the conversion, so a large number cannot overflow
		// into a valid duration.
		if s := *rp.ReissueTriggerLifetimeLeft; s < 1 || s > int64(issuance.MaxReissueTriggerLifetimeLeft/time.Second) {
			return p, fmt.Errorf("the reissue trigger on lifetime left must be whole seconds from 1 to %d", int64(issuance.MaxReissueTriggerLifetimeLeft/time.Second))
		}
		p.ReissueTriggerLifetimeLeft = time.Duration(*rp.ReissueTriggerLifetimeLeft) * time.Second
	}
	// The trigger on unused credentials is a pointer in the policy too, so
	// Validate refuses it when present and not taken.
	return p, nil
}

// validity is issuance.Validity in JSON.
type validity struct {
	Kind    string `json:"kind"`
	Days    int    `json:"days,omitempty"`
	Minutes int    `json:"minutes,omitempty"`
}

func fromValidity(v issuance.Validity) validity {
	return validity{Kind: v.Kind, Days: v.Days, Minutes: v.Minutes}
}

// refresh is issuance.Refresh in JSON, the lifetime in seconds.
type refresh struct {
	Enabled         bool  `json:"enabled"`
	LifetimeSeconds int64 `json:"lifetime_seconds,omitempty"`
}

func fromRefresh(r issuance.Refresh) refresh {
	return refresh{Enabled: r.Enabled, LifetimeSeconds: int64(r.Lifetime / time.Second)}
}

func fromPolicy(p issuance.ReusePolicy) *reusePolicy {
	out := &reusePolicy{Methods: p.Methods, ReissueTriggerUnused: p.ReissueTriggerUnused}
	batch, _, lifetimeLeft := issuance.ReuseFields(p.Methods)
	if batch {
		out.BatchSize = &p.BatchSize
	}
	if lifetimeLeft {
		s := int64(p.ReissueTriggerLifetimeLeft / time.Second)
		out.ReissueTriggerLifetimeLeft = &s
	}
	return out
}

// maxBody limits request bodies.
const maxBody = 1 << 16

// maxOffsetSeconds bounds the test clock: 10 years ahead.
const maxOffsetSeconds = 10 * 366 * 24 * 3600

// Handler returns the settings and timeline API for the internal port,
// under /demo/. Like the rest of the internal port it has no
// authentication of its own; only the developer portal reaches it.
func Handler(o *Overrides, events *EventLog) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /demo/events", func(w http.ResponseWriter, r *http.Request) {
		list, err := events.Events(r.Context())
		if err != nil {
			fail(w, http.StatusServiceUnavailable, "events_unavailable", "the timeline could not be read")
			return
		}
		if list == nil {
			list = []issuance.Event{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"events": list})
	})
	mux.HandleFunc("GET /demo/settings", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, o.View())
	})
	mux.HandleFunc("PUT /demo/settings/providers/{provider}", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			BatchSize *int `json:"batch_size"`
		}
		if !decode(w, r, &body) {
			return
		}
		if body.BatchSize == nil {
			fail(w, http.StatusBadRequest, "invalid_setting", "batch_size is required")
			return
		}
		answer(w, o, o.SetBatchSize(r.PathValue("provider"), *body.BatchSize))
	})
	mux.HandleFunc("DELETE /demo/settings/providers/{provider}", func(w http.ResponseWriter, r *http.Request) {
		answer(w, o, o.ResetBatchSize(r.PathValue("provider")))
	})
	mux.HandleFunc("PUT /demo/settings/configurations/{configuration}", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			ReusePolicy *reusePolicy `json:"reuse_policy"`
		}
		if !decode(w, r, &body) {
			return
		}
		if body.ReusePolicy == nil {
			fail(w, http.StatusBadRequest, "invalid_setting", "reuse_policy is required")
			return
		}
		p, err := body.ReusePolicy.policy()
		if err != nil {
			fail(w, http.StatusBadRequest, "invalid_setting", err.Error())
			return
		}
		answer(w, o, o.SetReusePolicy(r.PathValue("configuration"), p))
	})
	mux.HandleFunc("DELETE /demo/settings/configurations/{configuration}", func(w http.ResponseWriter, r *http.Request) {
		answer(w, o, o.ResetReusePolicy(r.PathValue("configuration")))
	})
	mux.HandleFunc("PUT /demo/settings/configurations/{configuration}/validity", func(w http.ResponseWriter, r *http.Request) {
		var body validity
		if !decode(w, r, &body) {
			return
		}
		answer(w, o, o.SetValidity(r.PathValue("configuration"), issuance.Validity{Kind: body.Kind, Days: body.Days, Minutes: body.Minutes}))
	})
	mux.HandleFunc("DELETE /demo/settings/configurations/{configuration}/validity", func(w http.ResponseWriter, r *http.Request) {
		answer(w, o, o.ResetValidity(r.PathValue("configuration")))
	})
	mux.HandleFunc("PUT /demo/settings/configurations/{configuration}/refresh", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Enabled         *bool `json:"enabled"`
			LifetimeSeconds int64 `json:"lifetime_seconds"`
		}
		if !decode(w, r, &body) {
			return
		}
		if body.Enabled == nil {
			fail(w, http.StatusBadRequest, "invalid_setting", "enabled is required")
			return
		}
		// Bounded before the conversion, so a large number cannot overflow
		// into a valid duration.
		if body.LifetimeSeconds < 0 || body.LifetimeSeconds > int64(issuance.MaxRefreshLifetime/time.Second) {
			fail(w, http.StatusBadRequest, "invalid_setting", fmt.Sprintf("the refresh lifetime must be whole seconds from %v to %v", issuance.MinRefreshLifetime, issuance.MaxRefreshLifetime))
			return
		}
		answer(w, o, o.SetRefresh(r.PathValue("configuration"), issuance.Refresh{Enabled: *body.Enabled, Lifetime: time.Duration(body.LifetimeSeconds) * time.Second}))
	})
	mux.HandleFunc("DELETE /demo/settings/configurations/{configuration}/refresh", func(w http.ResponseWriter, r *http.Request) {
		answer(w, o, o.ResetRefresh(r.PathValue("configuration")))
	})
	mux.HandleFunc("PUT /demo/clock", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			OffsetSeconds *int64 `json:"offset_seconds"`
		}
		if !decode(w, r, &body) {
			return
		}
		if body.OffsetSeconds == nil {
			fail(w, http.StatusBadRequest, "invalid_setting", "offset_seconds is required")
			return
		}
		if *body.OffsetSeconds < 0 || *body.OffsetSeconds > maxOffsetSeconds {
			fail(w, http.StatusBadRequest, "invalid_setting", "offset_seconds must be 0 to 10 years ahead")
			return
		}
		answer(w, o, o.SetOffset(time.Duration(*body.OffsetSeconds)*time.Second))
	})
	mux.HandleFunc("DELETE /demo/clock", func(w http.ResponseWriter, _ *http.Request) {
		o.ResetOffset()
		answer(w, o, nil)
	})
	return mux
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		fail(w, http.StatusBadRequest, "invalid_request", "the body must be a JSON object with the setting")
		return false
	}
	return true
}

// answer returns the settings in force after a change, or why the change
// was refused.
func answer(w http.ResponseWriter, o *Overrides, err error) {
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, o.View())
	case errors.Is(err, ErrUnknownProvider):
		fail(w, http.StatusNotFound, "unknown_provider", err.Error())
	case errors.Is(err, ErrUnknownConfiguration):
		fail(w, http.StatusNotFound, "unknown_configuration", err.Error())
	default:
		fail(w, http.StatusBadRequest, "invalid_setting", err.Error())
	}
}

func fail(w http.ResponseWriter, status int, code, description string) {
	writeJSON(w, status, map[string]string{"error": code, "error_description": description})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
