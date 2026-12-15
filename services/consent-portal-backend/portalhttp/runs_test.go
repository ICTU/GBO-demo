package portalhttp

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"

	"gbo-demo/consent-portal-backend/consent"
)

// tracedRun serves one request through otelhttp and WithDemoSession, as
// main wires the portal, and returns the response and every span it ended.
// The global tracer provider records too, so the portal.<op> child span
// citizen starts is recorded and can be told apart from the server span.
// Each edit changes the request before it is served.
func tracedRun(t *testing.T, h *harness, method, path, citizen string, body any, edit ...func(*http.Request)) (*httptest.ResponseRecorder, []sdktrace.ReadOnlySpan) {
	t.Helper()
	rec := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec))
	previous := otel.GetTracerProvider()
	otel.SetTracerProvider(tp)
	t.Cleanup(func() { otel.SetTracerProvider(previous) })

	handler := otelhttp.NewHandler(WithDemoSession(NewMux(h.portal, NewHub())), "consent-portal-backend",
		otelhttp.WithTracerProvider(tp))

	var reader io.Reader
	if body != nil {
		encoded, _ := json.Marshal(body)
		reader = bytes.NewReader(encoded)
	}
	req := httptest.NewRequest(method, path, reader)
	req.Header.Set("X-Demo-Session", "demo-session-1")
	if citizen != "" {
		token, err := signPortalToken(citizen)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for _, e := range edit {
		e(req)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	return w, rec.Ended()
}

// runSpans returns the server span and the portal.<op> child span.
func runSpans(t *testing.T, spans []sdktrace.ReadOnlySpan, op string) (server, child sdktrace.ReadOnlySpan) {
	t.Helper()
	for _, s := range spans {
		switch {
		case s.SpanKind() == trace.SpanKindServer:
			server = s
		case s.Name() == "portal."+op:
			child = s
		}
	}
	if server == nil || child == nil {
		t.Fatalf("spans = %v, want a server span and portal.%s", spanNames(spans), op)
	}
	return server, child
}

func spanNames(spans []sdktrace.ReadOnlySpan) []string {
	names := make([]string, len(spans))
	for i, s := range spans {
		names[i] = s.Name()
	}
	return names
}

// gboAttrs returns the gbo.* attributes of a span, slices as their
// elements joined by commas.
func gboAttrs(s sdktrace.ReadOnlySpan) map[string]string {
	out := map[string]string{}
	for _, kv := range s.Attributes() {
		if !strings.HasPrefix(string(kv.Key), "gbo.") {
			continue
		}
		if kv.Value.Type() == attribute.STRINGSLICE {
			out[string(kv.Key)] = strings.Join(kv.Value.AsStringSlice(), ",")
			continue
		}
		out[string(kv.Key)] = kv.Value.String()
	}
	return out
}

// TestRunAttributesOnTheServerSpan drives each run through the real mux
// under otelhttp and reads it from the server span, the span that also
// carries gbo.demo.session: its flow, the reason of a failure, the HTTP
// status that tells the outcome, and the explicit outcome of a decision
// that answers 200 without a grant. The child span citizen starts carries
// none of it.
func TestRunAttributesOnTheServerSpan(t *testing.T) {
	const both = "bd:ib:2025,bd:ib:2024"
	client := "Demo Hypotheekverlener BV"
	cases := []struct {
		name string
		op   string
		// run sends the request; secrets are values no gbo.* attribute may hold.
		run    func(t *testing.T, h *harness) (w *httptest.ResponseRecorder, spans []sdktrace.ReadOnlySpan, secrets []string)
		status int
		want   map[string]string
	}{
		{
			name: "decision grant", op: decideRequestOp, status: http.StatusOK,
			run: func(t *testing.T, h *harness) (*httptest.ResponseRecorder, []sdktrace.ReadOnlySpan, []string) {
				uri := resolved(t, h)
				w, spans := tracedRun(t, h, http.MethodPost, decisionPath(uri), citizenA, grantBoth)
				return w, spans, append(codeOf(t, w), uri, "c-1", "signed-consent-token")
			},
			want: map[string]string{
				"gbo.run.flow":       "dvtp.consent_decision",
				"gbo.consent.scopes": both, "gbo.consent.client_name": client,
			},
		},
		{
			name: "decision deny names the requested data sets", op: decideRequestOp, status: http.StatusOK,
			run: func(t *testing.T, h *harness) (*httptest.ResponseRecorder, []sdktrace.ReadOnlySpan, []string) {
				uri := resolved(t, h)
				w, spans := tracedRun(t, h, http.MethodPost, decisionPath(uri), citizenA, map[string]any{"decision": "deny"})
				return w, spans, []string{uri}
			},
			want: map[string]string{
				"gbo.run.flow": "dvtp.consent_decision", "gbo.run.outcome": "deny",
				"gbo.run.reason_code": "access_denied",
				"gbo.consent.scopes":  both, "gbo.consent.client_name": client,
			},
		},
		{
			name: "decision failed", op: decideRequestOp, status: http.StatusOK,
			run: func(t *testing.T, h *harness) (*httptest.ResponseRecorder, []sdktrace.ReadOnlySpan, []string) {
				h.register.err = errors.New("register down")
				uri := resolved(t, h)
				w, spans := tracedRun(t, h, http.MethodPost, decisionPath(uri), citizenA, grantBoth)
				return w, spans, []string{uri}
			},
			want: map[string]string{
				"gbo.run.flow": "dvtp.consent_decision", "gbo.run.outcome": "error",
				"gbo.run.reason_code": "server_error",
				"gbo.consent.scopes":  both, "gbo.consent.client_name": client,
			},
		},
		{
			name: "decision on an expired reference", op: decideRequestOp, status: http.StatusGone,
			run: func(t *testing.T, h *harness) (*httptest.ResponseRecorder, []sdktrace.ReadOnlySpan, []string) {
				uri := resolved(t, h)
				h.now = h.now.Add(10 * time.Minute)
				w, spans := tracedRun(t, h, http.MethodPost, decisionPath(uri), citizenA, grantBoth)
				return w, spans, []string{uri}
			},
			want: map[string]string{
				"gbo.run.flow":        "dvtp.consent_decision",
				"gbo.run.reason_code": string(consent.ReasonRequestURIExpired),
			},
		},
		{
			name: "malformed decision", op: decideRequestOp, status: http.StatusBadRequest,
			run: func(t *testing.T, h *harness) (*httptest.ResponseRecorder, []sdktrace.ReadOnlySpan, []string) {
				uri := resolved(t, h)
				w, spans := tracedRun(t, h, http.MethodPost, decisionPath(uri), citizenA, map[string]any{"decision": "maybe"})
				return w, spans, []string{uri}
			},
			want: map[string]string{
				"gbo.run.flow":        "dvtp.consent_decision",
				"gbo.run.reason_code": "invalid_request",
			},
		},
		{
			name: "decision beyond the request", op: decideRequestOp, status: http.StatusBadRequest,
			run: func(t *testing.T, h *harness) (*httptest.ResponseRecorder, []sdktrace.ReadOnlySpan, []string) {
				uri := resolved(t, h)
				w, spans := tracedRun(t, h, http.MethodPost, decisionPath(uri), citizenA,
					map[string]any{"decision": "grant", "scopes": []string{"lvg:vbo:eigendom"}, "information_confirmed": true})
				return w, spans, []string{uri}
			},
			want: map[string]string{
				"gbo.run.flow":        "dvtp.consent_decision",
				"gbo.run.reason_code": "invalid_decision",
			},
		},
		{
			name: "issuance", op: giveConsentOp, status: http.StatusOK,
			run: func(t *testing.T, h *harness) (*httptest.ResponseRecorder, []sdktrace.ReadOnlySpan, []string) {
				w, spans := tracedRun(t, h, http.MethodPost, "/portal/consents", citizenA, map[string]any{
					"dienstverlener_oin": hypotheekPeer, "scopes": []string{"bd:ib:2025"}, "use_case": "Hypotheek-aanvraag",
					"information_confirmed": true,
				})
				return w, spans, []string{"c-1", "signed-consent-token"}
			},
			want: map[string]string{
				"gbo.run.flow":       "dvtp.consent_issuance",
				"gbo.consent.scopes": "bd:ib:2025", "gbo.consent.consumer_oin": hypotheekPeer,
			},
		},
		{
			name: "issuance without confirmation", op: giveConsentOp, status: http.StatusBadRequest,
			run: func(t *testing.T, h *harness) (*httptest.ResponseRecorder, []sdktrace.ReadOnlySpan, []string) {
				w, spans := tracedRun(t, h, http.MethodPost, "/portal/consents", citizenA, map[string]any{
					"dienstverlener_oin": hypotheekPeer, "scopes": []string{"bd:ib:2025"},
				})
				return w, spans, nil
			},
			want: map[string]string{
				"gbo.run.flow":        "dvtp.consent_issuance",
				"gbo.run.reason_code": string(consent.ReasonConfirmationMissing),
				"gbo.consent.scopes":  "bd:ib:2025", "gbo.consent.consumer_oin": hypotheekPeer,
			},
		},
		{
			name: "revocation", op: revokeConsentOp, status: http.StatusOK,
			run: func(t *testing.T, h *harness) (*httptest.ResponseRecorder, []sdktrace.ReadOnlySpan, []string) {
				w, spans := tracedRun(t, revokable(t, h), http.MethodDelete, "/portal/consents/c-active", citizenA, nil)
				return w, spans, []string{"c-active"}
			},
			want: map[string]string{"gbo.run.flow": "dvtp.consent_revocation"},
		},
		{
			name: "revocation of an unknown consent", op: revokeConsentOp, status: http.StatusNotFound,
			run: func(t *testing.T, h *harness) (*httptest.ResponseRecorder, []sdktrace.ReadOnlySpan, []string) {
				w, spans := tracedRun(t, revokable(t, h), http.MethodDelete, "/portal/consents/c-unknown", citizenA, nil)
				return w, spans, []string{"c-unknown"}
			},
			want: map[string]string{
				"gbo.run.flow":        "dvtp.consent_revocation",
				"gbo.run.reason_code": "CONSENT_NOT_FOUND",
			},
		},
		{
			name: "issuance the register cannot record", op: giveConsentOp, status: http.StatusBadGateway,
			run: func(t *testing.T, h *harness) (*httptest.ResponseRecorder, []sdktrace.ReadOnlySpan, []string) {
				h.register.err = errors.New("register down")
				w, spans := tracedRun(t, h, http.MethodPost, "/portal/consents", citizenA, map[string]any{
					"dienstverlener_oin": hypotheekPeer, "scopes": []string{"bd:ib:2025"}, "use_case": "Hypotheek-aanvraag",
					"information_confirmed": true,
				})
				return w, spans, nil
			},
			want: map[string]string{
				"gbo.run.flow": "dvtp.consent_issuance", "gbo.run.reason_code": "server_error",
				"gbo.consent.scopes": "bd:ib:2025", "gbo.consent.consumer_oin": hypotheekPeer,
			},
		},
		{
			name: "revocation of a revoked consent", op: revokeConsentOp, status: http.StatusConflict,
			run: func(t *testing.T, h *harness) (*httptest.ResponseRecorder, []sdktrace.ReadOnlySpan, []string) {
				w, spans := tracedRun(t, revokable(t, h), http.MethodDelete, "/portal/consents/c-revoked", citizenA, nil)
				return w, spans, []string{"c-revoked"}
			},
			want: map[string]string{
				"gbo.run.flow": "dvtp.consent_revocation", "gbo.run.reason_code": "CONSENT_NOT_REVOCABLE",
			},
		},
		{
			name: "resolving is no run", op: "resolve_request", status: http.StatusOK,
			run: func(t *testing.T, h *harness) (*httptest.ResponseRecorder, []sdktrace.ReadOnlySpan, []string) {
				uri := h.push(t, returnURL)
				w, spans := tracedRun(t, h, http.MethodGet,
					"/portal/requests/"+url.PathEscape(uri)+"?client_id="+url.QueryEscape(hypotheekPeer), citizenA, nil)
				return w, spans, []string{uri}
			},
			want: map[string]string{},
		},
		{
			name: "a failed resolve names its reason but is no run", op: "resolve_request", status: http.StatusNotFound,
			run: func(t *testing.T, h *harness) (*httptest.ResponseRecorder, []sdktrace.ReadOnlySpan, []string) {
				w, spans := tracedRun(t, h, http.MethodGet,
					"/portal/requests/"+url.PathEscape("urn:ietf:params:oauth:request_uri:unknown")+"?client_id="+url.QueryEscape(hypotheekPeer), citizenA, nil)
				return w, spans, nil
			},
			want: map[string]string{"gbo.run.reason_code": string(consent.ReasonRequestURIUnknown)},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, returnURL)
			w, spans, secrets := tc.run(t, h)
			if w.Code != tc.status {
				t.Fatalf("status = %d, want %d; body %s", w.Code, tc.status, w.Body)
			}
			server, child := runSpans(t, spans, tc.op)
			// The status on the server span is how dev-portal-backend reads
			// the outcome of a run without gbo.run.outcome: pin the key.
			if got := statusOnSpan(server); got != int64(tc.status) {
				t.Errorf("server span %s = %d, want %d", semconvStatusKey, got, tc.status)
			}

			got := gboAttrs(server)
			if got["gbo.demo.session"] != "demo-session-1" {
				t.Errorf("server span has no demo session: %v", got)
			}
			delete(got, "gbo.demo.session")
			if !equalAttrs(got, tc.want) {
				t.Errorf("server span gbo.* = %v, want %v", got, tc.want)
			}
			if onChild := gboAttrs(child); len(onChild) != 0 {
				t.Errorf("portal.%s carries %v, want the run on the server span only", tc.op, onChild)
			}

			// No personal data, consent ID, request URI, token or
			// authorization code in any gbo.* attribute of any span.
			secrets = append(secrets, citizenA)
			for _, s := range spans {
				for key, value := range gboAttrs(s) {
					for _, secret := range secrets {
						if strings.Contains(value, secret) {
							t.Errorf("%s: %s = %q holds %q", s.Name(), key, value, secret)
						}
					}
				}
			}
		})
	}
}

// semconvStatusKey is the attribute otelhttp records the response status
// under, and that dev-portal-backend reads a run's outcome from.
const semconvStatusKey = "http.response.status_code"

func statusOnSpan(s sdktrace.ReadOnlySpan) int64 {
	for _, kv := range s.Attributes() {
		if string(kv.Key) == semconvStatusKey {
			return kv.Value.AsInt64()
		}
	}
	return 0
}

// TestNoRunWithoutAValidPortalToken: a run request without a portal token,
// or with one the portal did not sign, is refused with 401 before the
// handler runs. Its server span carries no gbo.run.* at all, so the
// developer portal shows no run for it.
func TestNoRunWithoutAValidPortalToken(t *testing.T) {
	cases := []struct {
		name, method, path, authorization string
	}{
		{"decision without a token", http.MethodPost, decisionPath("urn:ietf:params:oauth:request_uri:x"), ""},
		{"issuance with a forged token", http.MethodPost, "/portal/consents", "Bearer not-a-portal-token"},
		{"revocation with a forged token", http.MethodDelete, "/portal/consents/c-active", "Bearer not-a-portal-token"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, returnURL)
			w, spans := tracedRun(t, h, tc.method, tc.path, "", map[string]any{"decision": "grant"},
				func(r *http.Request) {
					if tc.authorization != "" {
						r.Header.Set("Authorization", tc.authorization)
					}
				})
			if w.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401; body %s", w.Code, w.Body)
			}
			var server sdktrace.ReadOnlySpan
			for _, s := range spans {
				if s.SpanKind() == trace.SpanKindServer {
					server = s
				}
			}
			if server == nil {
				t.Fatalf("spans = %v, want a server span", spanNames(spans))
			}
			got := gboAttrs(server)
			if got["gbo.demo.session"] != "demo-session-1" {
				t.Fatalf("server span has no demo session: %v", got)
			}
			for key := range got {
				if strings.HasPrefix(key, "gbo.run.") {
					t.Errorf("server span carries %s = %q, want no run attribute on a 401", key, got[key])
				}
			}
		})
	}
}

func equalAttrs(got, want map[string]string) bool {
	if len(got) != len(want) {
		return false
	}
	for k, v := range want {
		if got[k] != v {
			return false
		}
	}
	return true
}

// resolved pushes Hypotheek-BV's request and resolves it as citizenA,
// untraced, so a decision on it is the only traced request.
func resolved(t *testing.T, h *harness) string {
	t.Helper()
	uri := h.push(t, returnURL)
	if status, body := h.resolve(t, uri, hypotheekPeer, citizenA); status != http.StatusOK {
		t.Fatalf("resolve: %d %v", status, body)
	}
	return uri
}

func decisionPath(uri string) string {
	return "/portal/requests/" + url.PathEscape(uri) + "/decision"
}

// codeOf returns the authorization code in a decision's return URL.
func codeOf(t *testing.T, w *httptest.ResponseRecorder) []string {
	t.Helper()
	var body DecisionResponse
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(body.RedirectTo)
	if err != nil {
		t.Fatal(err)
	}
	code := u.Query().Get("code")
	if code == "" {
		t.Fatalf("no code in %s", body.RedirectTo)
	}
	return []string{code}
}

// revokable is the harness of revokeHarness, whose register holds
// citizenA's consents c-active, c-expired and c-revoked.
func revokable(t *testing.T, _ *harness) *harness {
	t.Helper()
	h, _ := revokeHarness(t)
	return h
}
