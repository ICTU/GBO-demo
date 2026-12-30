package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"gbo-demo/dev-portal-backend/internal/testpid"
)

type stubIssuer struct {
	links map[string]string
	err   error
}

func (s stubIssuer) Offer(context.Context, testpid.OfferRequest) (map[string]string, error) {
	return s.links, s.err
}

// recordingIssuer keeps the reference and configurations of the last offer.
type recordingIssuer struct {
	links          map[string]string
	reference      string
	configurations []string
}

func (s *recordingIssuer) Offer(_ context.Context, req testpid.OfferRequest) (map[string]string, error) {
	s.reference, s.configurations = req.Reference, req.ConfigurationIDs
	return s.links, nil
}

var testPersons = []testpid.Person{{BSN: "999991772", Name: "Frouke Jansen"}}

func testPIDMux(issuer testpid.Issuer) *http.ServeMux {
	mux := newMux(config{}, newTraceHub(0), nil, nil)
	if issuer != nil {
		registerTestPID(mux, testpid.New(testPersons, issuer), nil)
	}
	return mux
}

func testPIDRequest(mux *http.ServeMux, method, path, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
	return rec
}

// H1: without the setting there is no test PID endpoint.
func TestTestPIDIsAbsentWithoutTheSetting(t *testing.T) {
	mux := testPIDMux(nil)
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/test-pid/persons"},
		{http.MethodPost, "/test-pid/offers"},
	} {
		if rec := testPIDRequest(mux, tc.method, tc.path, `{"bsn":"999991772"}`); rec.Code != http.StatusNotFound {
			t.Errorf("%s %s = %d, want 404", tc.method, tc.path, rec.Code)
		}
	}
}

// H2: the test persons, by BSN and name.
func TestTestPIDPersons(t *testing.T) {
	rec := testPIDRequest(testPIDMux(stubIssuer{}), http.MethodGet, "/test-pid/persons", "")
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `[{"bsn":"999991772","name":"Frouke Jansen"}]` {
		t.Errorf("persons = %d %s", rec.Code, rec.Body.String())
	}
}

// H3: an offer for a test person gives its link, never from a cache.
// B12: it carries a reference even without revocation, so the issuer
// treats the test PID as revocable and keeps its validity.
func TestTestPIDOffer(t *testing.T) {
	issuer := &recordingIssuer{links: map[string]string{"openid-credential-offer": "openid-credential-offer://?x"}}
	mux := testPIDMux(issuer)
	rec := testPIDRequest(mux, http.MethodPost, "/test-pid/offers", `{"bsn":"999991772"}`)
	var body map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if rec.Code != http.StatusCreated || body["link"] != "openid-credential-offer://?x" ||
		!strings.HasPrefix(body["reference"], "devportal-") || issuer.reference != body["reference"] {
		t.Errorf("offer = %d %s, issuer got reference %q", rec.Code, rec.Body.String(), issuer.reference)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", rec.Header().Get("Cache-Control"))
	}
}

// H4: each reason has its status and goes to the portal as its code.
func TestTestPIDOfferReasons(t *testing.T) {
	for _, tc := range []struct {
		bsn    string
		err    error
		status int
		code   string
	}{
		{"123456782", nil, http.StatusBadRequest, "unknown_person"},
		{"999991772", &testpid.Refusal{Status: 404, Code: "no_data"}, http.StatusNotFound, "no_data"},
		{"999991772", &testpid.Refusal{Status: 400, Code: "unknown_configuration"}, http.StatusServiceUnavailable, "test_pid_not_configured"},
		{"999991772", &testpid.Refusal{Status: 503, Code: "source_unavailable"}, http.StatusServiceUnavailable, "source_unavailable"},
		{"999991772", testpid.ErrUnreachable, http.StatusBadGateway, "issuer_unavailable"},
		{"999991772", &testpid.Refusal{Status: 502, Code: "bad_source_data"}, http.StatusBadGateway, "bad_source_data"},
		{"999991772", &testpid.Refusal{Status: 500, Code: "server_error"}, http.StatusBadGateway, "issuer_error"},
	} {
		rec := testPIDRequest(testPIDMux(stubIssuer{err: tc.err}), http.MethodPost, "/test-pid/offers", `{"bsn":"`+tc.bsn+`"}`)
		var body map[string]string
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		if rec.Code != tc.status || body["error"] != tc.code {
			t.Errorf("%s with %v = %d %v, want %d %s", tc.bsn, tc.err, rec.Code, body, tc.status, tc.code)
		}
	}
}

// H5 and H6: a request that is not an offer request.
func TestTestPIDRefusesOtherRequests(t *testing.T) {
	mux := testPIDMux(stubIssuer{})
	for _, tc := range []struct {
		method, path, body string
		status             int
	}{
		{http.MethodPost, "/test-pid/offers", `{`, http.StatusBadRequest},
		{http.MethodPost, "/test-pid/offers", `{"bsn":""}`, http.StatusBadRequest},
		{http.MethodPost, "/test-pid/offers", ``, http.StatusBadRequest},
		{http.MethodGet, "/test-pid/offers", ``, http.StatusMethodNotAllowed},
		{http.MethodPost, "/test-pid/persons", ``, http.StatusMethodNotAllowed},
	} {
		if rec := testPIDRequest(mux, tc.method, tc.path, tc.body); rec.Code != tc.status {
			t.Errorf("%s %s %q = %d, want %d", tc.method, tc.path, tc.body, rec.Code, tc.status)
		}
	}
}

// A test card asks for its own configuration; another than the test PID's
// is refused.
func TestTestPIDOfferForOneConfiguration(t *testing.T) {
	issuer := &recordingIssuer{links: map[string]string{"openid-credential-offer": "openid-credential-offer://?x"}}
	mux := testPIDMux(issuer)
	rec := testPIDRequest(mux, http.MethodPost, "/test-pid/offers", `{"bsn":"999991772","configuration":"test-pid-pid-mdoc"}`)
	if rec.Code != http.StatusCreated || !reflect.DeepEqual(issuer.configurations, []string{"test-pid-pid-mdoc"}) {
		t.Errorf("offer = %d %s, issuer got %v", rec.Code, rec.Body.String(), issuer.configurations)
	}
	rec = testPIDRequest(mux, http.MethodPost, "/test-pid/offers", `{"bsn":"999991772","configuration":"belastingdienst-income"}`)
	if rec.Code != http.StatusBadRequest || strings.TrimSpace(rec.Body.String()) != `{"error":"unknown_configuration"}` {
		t.Errorf("another configuration = %d %s", rec.Code, rec.Body.String())
	}
}
