package httpapi

// The run attributes on the server span: what a trace consumer reads to show
// the outcome of a verify or retrieve. Every request goes through the real
// tracing middleware (otelhttp included), and the tests read the server span
// it records.

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"

	asimapping "gbo-demo/asi-mapping"
	"gbo-demo/asi-provider/internal/accesstoken"
	"gbo-demo/asi-provider/internal/asmetadata"
	"gbo-demo/asi-provider/internal/tracing"
	"gbo-demo/asi-provider/internal/verification"
)

// recordSpans installs a tracer provider that records every ended span, and
// the W3C trace context propagator, as tracing.Init does.
func recordSpans(t *testing.T) *tracetest.SpanRecorder {
	t.Helper()
	rec := tracetest.NewSpanRecorder()
	prev, prevProp := otel.GetTracerProvider(), otel.GetTextMapPropagator()
	otel.SetTracerProvider(sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec)))
	otel.SetTextMapPropagator(propagation.TraceContext{})
	t.Cleanup(func() { otel.SetTracerProvider(prev); otel.SetTextMapPropagator(prevProp) })
	return rec
}

// tracedRequest sends a request to the ASIP as main serves it, inside the
// tracing middleware, and returns the server span it recorded.
func tracedRequest(t *testing.T, rec *tracetest.SpanRecorder, env testEnv, method, path string, auth authFunc, body, traceparent string) sdktrace.ReadOnlySpan {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if traceparent != "" {
		req.Header.Set("Traceparent", traceparent)
	}
	if auth != nil {
		auth(t, req)
	}
	before := len(rec.Ended())
	tracing.Middleware(env.handler, "asi-provider").ServeHTTP(httptest.NewRecorder(), req)
	var server []sdktrace.ReadOnlySpan
	for _, span := range rec.Ended()[before:] {
		if span.SpanKind() == trace.SpanKindServer {
			server = append(server, span)
		}
	}
	if len(server) != 1 {
		t.Fatalf("%s %s: %d server spans, want one", method, path, len(server))
	}
	return server[0]
}

func spanAttributes(span sdktrace.ReadOnlySpan) map[string]string {
	attrs := map[string]string{}
	for _, kv := range span.Attributes() {
		attrs[string(kv.Key)] = kv.Value.String()
	}
	return attrs
}

func retrieveOne(id string) string {
	return `{"attributeIdentifiers":[{"attributeIdentifier":"` + id + `"}]}`
}

// Every exit of verify and retrieve marks the run on the server span: the
// flow, the outcome, and the reason code unless the request was served.
// Token failures carry the prefix auth., so that a request without a DPoP
// proof (auth.invalid_request) is not a schema violation (invalid_request).
func TestTheServerSpanCarriesTheRunOutcome(t *testing.T) {
	rec := recordSpans(t)
	env := newTestServer(t)
	onlyVerify := env.presenting(env.authz.claims(bsnFrouke, "verify", env.qtsp.jkt), nil)
	withoutProof := func(t *testing.T, req *http.Request) {
		env.person(bsnFrouke)(t, req)
		req.Header.Del("DPoP")
	}
	for _, tc := range []struct {
		name, path string
		auth       authFunc
		body       string
		flow       string
		outcome    string
		code       string
	}{
		{"served verify", "/verify", env.person(bsnFrouke), verifyBody(idFamilyName, `{"family_name":"Jansen"}`), "asi.verify", "allow", ""},
		{"served retrieve", "/retrieve", env.person(bsnFrouke), retrieveOne(idFamilyName), "asi.retrieve", "allow", ""},
		{"no token", "/retrieve", nil, retrieveOne(idFamilyName), "asi.retrieve", "deny", "auth.missing_token"},
		{"scope without the operation", "/retrieve", onlyVerify, retrieveOne(idFamilyName), "asi.retrieve", "deny", "auth.insufficient_scope"},
		{"no DPoP proof", "/verify", withoutProof, verifyBody(idFamilyName, `{"family_name":"Jansen"}`), "asi.verify", "deny", "auth.invalid_request"},
		{"schema violation", "/verify", env.person(bsnFrouke), `{"attributes":"not a list"}`, "asi.verify", "error", "invalid_request"},
		{"no value held", "/retrieve", env.person(bsnTom), retrieveOne(idAddress), "asi.retrieve", "deny", "not_held"},
		{"attribute not described", "/verify", env.person(bsnFrouke), verifyBody(idNotInCat, `{"shoe_size":42}`), "asi.verify", "deny", "unknown_attribute"},
		{"mandate", "/retrieve", env.person(bsnFrouke), `{"attributeIdentifiers":[{"attributeIdentifier":"` + idFamilyName + `"}],"mandate":{"x":1}}`, "asi.retrieve", "error", "mandate_not_supported"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attrs := spanAttributes(tracedRequest(t, rec, env, http.MethodPost, testBase+tc.path, tc.auth, tc.body, ""))
			if attrs["gbo.run.flow"] != tc.flow || attrs["gbo.run.outcome"] != tc.outcome {
				t.Errorf("flow, outcome = %q, %q; want %q, %q", attrs["gbo.run.flow"], attrs["gbo.run.outcome"], tc.flow, tc.outcome)
			}
			code, set := attrs["gbo.run.reason_code"]
			if code != tc.code || set != (tc.code != "") {
				t.Errorf("reason code = %q (set %v), want %q", code, set, tc.code)
			}
		})
	}
}

// A source that cannot be reached is an error, not a refusal.
func TestASourceFailureIsAnErrorRun(t *testing.T) {
	rec := recordSpans(t)
	for _, tc := range []struct {
		err  error
		code string
	}{
		{verification.ErrSourceUnavailable, "source_unavailable"},
		{errors.New("refused by policy"), "internal"},
	} {
		authz, qtsp := newTestAuthorizationServer(t), newTestQTSP(t)
		env := newTestServerWithSource(t, authz, qtsp, accesstoken.StaticKeys(authz.jwks), fakeSource{asi: brpASI, err: tc.err})
		attrs := spanAttributes(tracedRequest(t, rec, env, http.MethodPost, testBase+"/retrieve", env.person(bsnFrouke), retrieveOne(idFamilyName), ""))
		if attrs["gbo.run.outcome"] != "error" || attrs["gbo.run.reason_code"] != tc.code {
			t.Errorf("%v: outcome, code = %q, %q; want error, %q", tc.err, attrs["gbo.run.outcome"], attrs["gbo.run.reason_code"], tc.code)
		}
	}
}

// When the keys of the authorization server cannot be obtained, no token
// can be validated: that is an error of the ASIP's surroundings, not a
// refusal of the caller, so the portal must not show it as a deny.
func TestAnUnreachableAuthorizationServerIsAnErrorRun(t *testing.T) {
	rec := recordSpans(t)
	authz, qtsp := newTestAuthorizationServer(t), newTestQTSP(t)
	env := newTestServerWithKeys(t, authz, qtsp, asmetadata.New("http://127.0.0.1:1", ""))
	for _, tc := range []struct{ path, body, flow string }{
		{"/verify", verifyBody(idFamilyName, `{"family_name":"Jansen"}`), "asi.verify"},
		{"/retrieve", retrieveOne(idFamilyName), "asi.retrieve"},
	} {
		attrs := spanAttributes(tracedRequest(t, rec, env, http.MethodPost, testBase+tc.path, env.person(bsnFrouke), tc.body, ""))
		if attrs["gbo.run.flow"] != tc.flow || attrs["gbo.run.outcome"] != "error" || attrs["gbo.run.reason_code"] != "auth_unavailable" {
			t.Errorf("%s: flow, outcome, code = %q, %q, %q; want %q, error, auth_unavailable",
				tc.path, attrs["gbo.run.flow"], attrs["gbo.run.outcome"], attrs["gbo.run.reason_code"], tc.flow)
		}
	}
}

// The discovery records are no run, also when they fail with an error of
// the verification core, as verify and retrieve do.
func TestTheDiscoveryRecordsAreNoRun(t *testing.T) {
	rec := recordSpans(t)
	authz, qtsp := newTestAuthorizationServer(t), newTestQTSP(t)
	env := newTestServerWithSource(t, authz, qtsp, accesstoken.StaticKeys(authz.jwks), fakeSource{})
	span := tracedRequest(t, rec, env, http.MethodGet, "/brp/dataservices", nil, "", "")
	for key := range spanAttributes(span) {
		if strings.HasPrefix(key, "gbo.run.") {
			t.Errorf("the discovery records carry %s", key)
		}
	}
}

// transactionSource records the Fsc-Transaction-Id the ASIP would send with
// its query to the source.
type transactionSource struct {
	fakeSource
	got string
}

func (s *transactionSource) Ask(ctx context.Context, bsn string, asi *asimapping.Capability, document string, ids []string) (any, error) {
	id, err := tracing.TransactionID(ctx)
	if err != nil {
		return nil, err
	}
	s.got = id
	return s.fakeSource.Ask(ctx, bsn, asi, document, ids)
}

// A QTSP sends its own traceparent with every call, so the trace id is not
// the FSC transaction id. The server span then names the transaction of
// the request's query, so that a trace consumer finds it without the child
// span of the query.
func TestTheServerSpanNamesTheTransactionInTheCallersTrace(t *testing.T) {
	rec := recordSpans(t)
	authz, qtsp := newTestAuthorizationServer(t), newTestQTSP(t)
	source := &transactionSource{fakeSource: testPersons}
	env := newTestServerWithSource(t, authz, qtsp, accesstoken.StaticKeys(authz.jwks), source)
	const callerTrace = "4bf92f3577b34da6a3ce929d0e0e4736"

	span := tracedRequest(t, rec, env, http.MethodPost, testBase+"/retrieve", env.person(bsnFrouke), retrieveOne(idFamilyName), "00-"+callerTrace+"-00f067aa0ba902b7-01")

	if got := span.SpanContext().TraceID().String(); got != callerTrace {
		t.Fatalf("server span in trace %s, want the caller's %s", got, callerTrace)
	}
	if source.got == "" {
		t.Fatal("the source was not asked")
	}
	if got := spanAttributes(span)[tracing.TransactionIDAttribute]; got != source.got {
		t.Errorf("server span %s = %q, want the transaction of the query %q", tracing.TransactionIDAttribute, got, source.got)
	}
}

// No gbo.* attribute of any span of a request holds the BSN, an attribute
// value from the request or the response, or the credentials.
func TestNoPersonalDataInGBOAttributes(t *testing.T) {
	rec := recordSpans(t)
	env := newTestServer(t)
	var token string
	auth := func(t *testing.T, req *http.Request) {
		env.person(bsnFrouke)(t, req)
		token = strings.TrimPrefix(req.Header.Get("Authorization"), "DPoP ")
	}
	tracedRequest(t, rec, env, http.MethodPost, testBase+"/verify", auth, verifyBody(idAddress, `{"street":"Coolsingel"}`), "")
	verifyToken := token
	tracedRequest(t, rec, env, http.MethodPost, testBase+"/retrieve", auth, retrieveOne(idFamilyName), "")
	tracedRequest(t, rec, env, http.MethodPost, testBase+"/retrieve", env.person(bsnTom), retrieveOne(idAddress), "")

	secrets := []string{bsnFrouke, bsnTom, "Coolsingel", "Jansen", verifyToken, token}
	var checked int
	for _, span := range rec.Ended() {
		for _, kv := range span.Attributes() {
			if !strings.HasPrefix(string(kv.Key), "gbo.") {
				continue
			}
			checked++
			for _, secret := range secrets {
				if strings.Contains(kv.Value.String(), secret) {
					t.Errorf("span %q: %s = %q holds %q", span.Name(), kv.Key, kv.Value.String(), secret)
				}
			}
		}
	}
	if checked == 0 {
		t.Fatal("no gbo.* attribute recorded")
	}
}
