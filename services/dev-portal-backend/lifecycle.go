package main

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"gbo-demo/dev-portal-backend/internal/lifecycle"
)

// ── Credential lifecycle: batch settings and the timeline of the own
// credential issuer ─────────────────────────────────────────────────────────
//
//	GET    /credential-lifecycle/settings                       → the settings in force
//	PUT    /credential-lifecycle/settings/providers/{p}          {batch_size}
//	DELETE /credential-lifecycle/settings/providers/{p}
//	PUT    /credential-lifecycle/settings/configurations/{id}    {reuse_policy}
//	DELETE /credential-lifecycle/settings/configurations/{id}
//	PUT    /credential-lifecycle/settings/configurations/{id}/validity  {kind, days | minutes}
//	DELETE /credential-lifecycle/settings/configurations/{id}/validity
//	PUT    /credential-lifecycle/settings/configurations/{id}/refresh   {enabled, lifetime_seconds}
//	DELETE /credential-lifecycle/settings/configurations/{id}/refresh
//	PUT    /credential-lifecycle/clock                          {offset_seconds}: the test clock
//	DELETE /credential-lifecycle/clock                          → back to the real time
//	GET    /credential-lifecycle/events                         → the events of the last 50 minutes
//	GET    /credential-lifecycle/wallet-status                  → the WIA and key attestation entries marked as revoked
//	PUT    /credential-lifecycle/wallet-status/overrides        {session, attestation, revoked}
//	POST   /credential-lifecycle/wallet-status/check            → checks every PID copy now
//
// internal/lifecycle passes these on to the issuer's demo API (/demo/ on
// its internal port) and changes nothing: the issuer decides what is valid
// and answers with its own codes. Without CREDENTIAL_ISSUER_INTERNAL_URL
// none of these exist, so the portal hides its block. When the issuer
// cannot be reached the answer is 502 {error: issuer_unavailable}; a
// setting other than validity or refresh is 404 {error: unknown_change}.

// lifecycleBody bounds what the portal passes on.
const lifecycleBody = 1 << 20

// registerLifecycle adds the block's routes; without lc (no
// CREDENTIAL_ISSUER_INTERNAL_URL) there are none.
func registerLifecycle(mux *http.ServeMux, lc *lifecycle.Service) {
	if lc == nil {
		return
	}
	type call func(r *http.Request, body []byte) (lifecycle.Answer, error)
	handle := func(route string, c call) {
		mux.HandleFunc(route, func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, lifecycleBody))
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
				return
			}
			answer, err := c(r, body)
			switch {
			case errors.Is(err, lifecycle.ErrUnknownChange):
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown_change"})
				return
			case errors.Is(err, lifecycle.ErrIssuerUnavailable):
				slog.Warn("credential lifecycle: issuer unreachable", "err", err.Error())
				writeJSON(w, http.StatusBadGateway, map[string]string{"error": "issuer_unavailable"})
				return
			case err != nil:
				slog.Warn("credential lifecycle: issuer call failed", "err", err.Error())
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "issuer_error"})
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(answer.Status)
			_, _ = w.Write(answer.Body)
		})
	}
	handle("GET /credential-lifecycle/settings", func(r *http.Request, _ []byte) (lifecycle.Answer, error) {
		return lc.Settings(r.Context())
	})
	handle("GET /credential-lifecycle/events", func(r *http.Request, _ []byte) (lifecycle.Answer, error) {
		return lc.Events(r.Context())
	})
	provider := func(r *http.Request, body []byte) (lifecycle.Answer, error) {
		return lc.Provider(r.Context(), r.Method, r.PathValue("provider"), body)
	}
	configuration := func(r *http.Request, body []byte) (lifecycle.Answer, error) {
		return lc.Configuration(r.Context(), r.Method, r.PathValue("configuration"), r.PathValue("setting"), body)
	}
	clock := func(r *http.Request, body []byte) (lifecycle.Answer, error) {
		return lc.Clock(r.Context(), r.Method, body)
	}
	handle("GET /credential-lifecycle/wallet-status", func(r *http.Request, _ []byte) (lifecycle.Answer, error) {
		return lc.WalletStatus(r.Context())
	})
	handle("PUT /credential-lifecycle/wallet-status/overrides", func(r *http.Request, body []byte) (lifecycle.Answer, error) {
		return lc.WalletStatusOverride(r.Context(), body)
	})
	handle("POST /credential-lifecycle/wallet-status/check", func(r *http.Request, _ []byte) (lifecycle.Answer, error) {
		return lc.CheckWallets(r.Context())
	})
	for _, method := range []string{http.MethodPut, http.MethodDelete} {
		handle(method+" /credential-lifecycle/settings/providers/{provider}", provider)
		handle(method+" /credential-lifecycle/settings/configurations/{configuration}", configuration)
		handle(method+" /credential-lifecycle/settings/configurations/{configuration}/{setting}", configuration)
		handle(method+" /credential-lifecycle/clock", clock)
	}
}

// passOn sends r's method and JSON body to target and copies the answer
// back, for the test relying party.
func passOn(w http.ResponseWriter, r *http.Request, client *http.Client, target string) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, lifecycleBody))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, target, bytes.NewReader(body))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "issuer_error"})
		return
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		slog.Warn("credential lifecycle: issuer unreachable", "err", err.Error())
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "issuer_unavailable"})
		return
	}
	defer resp.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(resp.Body, lifecycleBody))
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "issuer_unavailable"})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(answer)
}

// ── Test relying party ─────────────────────────────────────────────────────
//
//	GET  /test-rp/catalog        → the relying parties, attestation types and claims
//	POST /test-rp/presentations  {relying_party, credential, claims} → 201 {link, request_uri, session, expires_at}
//	GET  /test-rp/events         → what wallets presented, declined or failed to present, of the last 50 minutes
//
// Passed on to the internal API of test-relying-party as they are. Without
// TEST_RP_INTERNAL_URL none of these exist, so the block hides its form.

func registerTestRP(mux *http.ServeMux, internalURL string) {
	if internalURL == "" {
		return
	}
	base := strings.TrimRight(internalURL, "/")
	client := &http.Client{Timeout: 10 * time.Second}
	for route, target := range map[string]string{
		"GET /test-rp/catalog":        "/catalog",
		"POST /test-rp/presentations": "/presentations",
		"GET /test-rp/events":         "/events",
	} {
		mux.HandleFunc(route, func(w http.ResponseWriter, r *http.Request) {
			passOn(w, r, client, base+target)
		})
	}
}
