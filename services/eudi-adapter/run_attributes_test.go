package main

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"gbo-demo/ldv-client/ldvtest"
	"gbo-demo/source-registry/onboarding"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel/attribute"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

// Personal data the run attributes must never carry: the subject's BSN and a
// claim value the source returns for it.
const (
	runTestBSN        = "999990019"
	runTestClaimValue = "claim-value-7f3a2c"
)

// runCase is one issuance request through the adapter's real mux and
// tracing, and the status and run attributes its server span must carry.
type runCase struct {
	name        string
	registryErr error
	method      string // POST when empty
	path        string
	body        string
	source      func() (*http.Response, error)
	refuseLDV   bool
	// refuseAssemblyLDV makes the logbook accept the first record and
	// refuse the assembly record, which is written after the source answered.
	refuseAssemblyLDV bool
	wantStatus        int
	// wantReason is the gbo.run.reason_code; empty for an attestation.
	wantReason string
}

func sourceAnswers(status int, body string) func() (*http.Response, error) {
	return func() (*http.Response, error) {
		return &http.Response{
			StatusCode: status,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(body)),
		}, nil
	}
}

// Every exit of an issuance request leaves a run on the server span: the flow,
// the reason when no attestation was made, and the HTTP status the developer
// portal reads the outcome from (below 400 allow, 4xx deny, 5xx error). That
// includes the 503s of the route, before the request reaches the attestation
// handler. A run without a flow would leave the developer portal waiting for a
// wallet that never gets an attestation.
func TestEveryIssuanceExitMarksTheServerSpan(t *testing.T) {
	subject := `{"subject":{"bsn":"` + runTestBSN + `"}}`
	cases := []runCase{
		{
			name: "activations unavailable", registryErr: errors.New("database unavailable"),
			body: subject, wantStatus: http.StatusServiceUnavailable, wantReason: "metadata_unavailable",
		},
		{
			name: "unknown source", path: "/attestations/rvig/example",
			body: subject, wantStatus: http.StatusServiceUnavailable, wantReason: "unknown_source_type",
		},
		{
			name: "unknown type", path: "/attestations/belastingdienst/unknown",
			body: subject, wantStatus: http.StatusServiceUnavailable, wantReason: "unknown_source_type",
		},
		{
			name: "request without subject", body: `{"subject":{}}`,
			wantStatus: http.StatusBadRequest, wantReason: "invalid_request",
		},
		{
			name: "parameter outside the offers", path: "/attestations/belastingdienst/example?jaar=2025",
			body: subject, wantStatus: http.StatusBadRequest, wantReason: "invalid_parameters",
		},
		{
			name: "logbook refuses", body: subject, refuseLDV: true,
			wantStatus: http.StatusInternalServerError, wantReason: "ldv_unavailable",
		},
		{
			name: "logbook refuses the assembly record", body: subject, refuseAssemblyLDV: true,
			source:     sourceAnswers(http.StatusOK, `{"data":{"example":[{"value":"`+runTestClaimValue+`"}]}}`),
			wantStatus: http.StatusInternalServerError, wantReason: "ldv_unavailable",
		},
		{
			name: "source fails", body: subject, source: sourceAnswers(http.StatusInternalServerError, `boom`),
			wantStatus: http.StatusBadGateway, wantReason: "source_request_failed",
		},
		{
			name: "source answer does not project", body: subject, source: sourceAnswers(http.StatusOK, `{"data":{}}`),
			wantStatus: http.StatusBadGateway, wantReason: "projection_failed",
		},
		{
			name: "no data", body: subject, source: sourceAnswers(http.StatusOK, `{"data":{"example":[]}}`),
			wantStatus: http.StatusNotFound, wantReason: "no_data",
		},
		{
			name: "attestation made", body: subject,
			source:     sourceAnswers(http.StatusOK, `{"data":{"example":[{"value":"`+runTestClaimValue+`"}]}}`),
			wantStatus: http.StatusOK,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spans, status, body, sourceCalls := issueThroughServer(t, tc)
			if tc.source != nil && sourceCalls == 0 {
				t.Fatal("the source was never asked; the case stops before the exit it is meant to reach")
			}
			if status != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body %q)", status, tc.wantStatus, body)
			}
			if tc.refuseAssemblyLDV && strings.Contains(body, runTestClaimValue) {
				t.Fatalf("the answer was sent although its assembly could not be logged: %q", body)
			}
			if tc.wantReason == "" && !strings.Contains(body, runTestClaimValue) {
				t.Fatalf("the attestation lacks the source's claim; the case does not reach the success exit: %q", body)
			}
			server := serverSpan(t, spans)
			got := server.Attributes()
			assertAttribute(t, got, "gbo.run.flow", "eudi.issuance")
			// The status on the span, under the key dev-portal-backend reads,
			// is the outcome of the run.
			assertAttribute(t, got, "http.response.status_code", strconv.Itoa(tc.wantStatus))
			if tc.wantReason == "" {
				if value, ok := attributeValue(got, "gbo.run.reason_code"); ok {
					t.Errorf("gbo.run.reason_code = %q on an allowed run, want none", value)
				}
			} else {
				assertAttribute(t, got, "gbo.run.reason_code", tc.wantReason)
			}
			for _, span := range spans {
				if span.SpanContext().SpanID() == server.SpanContext().SpanID() {
					continue
				}
				for _, key := range []string{"gbo.run.flow", "gbo.run.reason_code"} {
					if _, ok := attributeValue(span.Attributes(), key); ok {
						t.Errorf("span %q also carries %s; only the server span may", span.Name(), key)
					}
				}
			}
			// The status tells the outcome; an explicit one could contradict it.
			if value, ok := attributeValue(got, "gbo.run.outcome"); ok {
				t.Errorf("gbo.run.outcome = %q on the server span, want none", value)
			}
			assertNoPersonalData(t, spans)
		})
	}
}

// Only an issuance request is a run. The adapter's publications (the offers
// and the type metadata) are fetched by the issuer and wallet around a run;
// as runs they would fill the developer portal's overview with entries that
// did not issue anything.
func TestPublicationsAreNotRuns(t *testing.T) {
	cases := []runCase{
		{name: "offers", method: http.MethodGet, path: "/eudi-offers.json", wantStatus: http.StatusOK},
		{name: "unknown type metadata", method: http.MethodGet, path: "/types/unknown", wantStatus: http.StatusNotFound},
		{
			name: "offers without a release", method: http.MethodGet, path: "/eudi-offers.json",
			registryErr: errors.New("database unavailable"), wantStatus: http.StatusServiceUnavailable,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spans, status, body, _ := issueThroughServer(t, tc)
			if status != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body %q)", status, tc.wantStatus, body)
			}
			got := serverSpan(t, spans).Attributes()
			if value, ok := attributeValue(got, "gbo.run.flow"); ok {
				t.Errorf("gbo.run.flow = %q on %s, want none", value, tc.path)
			}
		})
	}
}

// issueThroughServer sends one issuance request through serverHandler around
// newSourceReleaseRuntimeMux, as main wires them, and returns the spans
// recorded for it.
func issueThroughServer(t *testing.T, tc runCase) (spans []sdktrace.ReadOnlySpan, status int, body string, sourceCalls int) {
	t.Helper()
	release := runtimeTestRelease(t, "release-one", "belastingdienst", "offer-one", time.Now())
	registry := &runtimeRegistryFake{
		active: release.ID, releases: map[string]onboarding.SourceRelease{release.ID: release}, err: tc.registryErr,
	}
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if tc.source == nil {
			t.Errorf("the source was asked: %s", r.URL)
			return nil, errors.New("unexpected source call")
		}
		sourceCalls++
		return tc.source()
	})}
	var logbook *issuanceLogbook
	if tc.refuseLDV {
		ldvLogbook := ldvtest.New(t, allGBOActivities()...)
		ldvLogbook.RefuseEverything()
		logbook = newIssuanceLogbook(ldvLogbook.Client(t, "eudi-adapter"), nil)
	}
	if tc.refuseAssemblyLDV {
		// The fake refuses a record whose activity its register lacks.
		ldvLogbook := ldvtest.New(t, pidExtractionActivity, subjectReceiptActivity, loginSubjectActivity)
		logbook = newIssuanceLogbook(ldvLogbook.Client(t, "eudi-adapter"), nil)
	}

	recorder := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	t.Cleanup(func() { _ = provider.Shutdown(t.Context()) })
	handler := serverHandler(newSourceReleaseRuntimeMux(t.Context(), config{}, client, registry, logbook),
		otelhttp.WithTracerProvider(provider))

	method, path := tc.method, tc.path
	if method == "" {
		method = http.MethodPost
	}
	if path == "" {
		path = "/attestations/belastingdienst/example"
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(method, path, strings.NewReader(tc.body)))
	return recorder.Ended(), response.Code, response.Body.String(), sourceCalls
}

func serverSpan(t *testing.T, spans []sdktrace.ReadOnlySpan) sdktrace.ReadOnlySpan {
	t.Helper()
	var found []sdktrace.ReadOnlySpan
	for _, span := range spans {
		if span.SpanKind() == trace.SpanKindServer {
			found = append(found, span)
		}
	}
	if len(found) != 1 {
		t.Fatalf("recorded %d server spans, want 1", len(found))
	}
	return found[0]
}

func attributeValue(attributes []attribute.KeyValue, key string) (string, bool) {
	for _, kv := range attributes {
		if string(kv.Key) == key {
			return kv.Value.String(), true
		}
	}
	return "", false
}

func assertAttribute(t *testing.T, attributes []attribute.KeyValue, key, want string) {
	t.Helper()
	got, ok := attributeValue(attributes, key)
	if !ok {
		t.Errorf("%s missing from the server span; attributes: %v", key, attributes)
		return
	}
	if got != want {
		t.Errorf("%s = %q, want %q", key, got, want)
	}
}

// assertNoPersonalData checks every attribute of every recorded span, not only
// the gbo.* ones: the subject's BSN and the claim values the source returned
// may not end up in a trace.
func assertNoPersonalData(t *testing.T, spans []sdktrace.ReadOnlySpan) {
	t.Helper()
	for _, span := range spans {
		for _, kv := range span.Attributes() {
			value := kv.Value.String()
			for _, secret := range []string{runTestBSN, runTestClaimValue} {
				if strings.Contains(value, secret) {
					t.Errorf("span %q attribute %s = %q contains personal data %q", span.Name(), kv.Key, value, secret)
				}
			}
		}
	}
}
