package source_test

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"gbo-demo/eudi-credential-issuer/internal/issuance"
	"gbo-demo/eudi-credential-issuer/internal/source"
	"gbo-demo/oid4vc-kit/testpki"
)

func TestFetch(t *testing.T) {
	var gotBody map[string]any
	var gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &gotBody)
		gotQuery = r.URL.Query().Get("jaar")
		_, _ = io.WriteString(w, `[{"id":"1","format":"dc+sd-jwt","attestation_type":"t","attributes":{"big":9007199254740993}}]`)
	}))
	defer srv.Close()
	c := &source.Client{HTTP: srv.Client(), Endpoints: map[string]string{"income": srv.URL + "/a?x=1"}}

	docs, err := c.Fetch(context.Background(), "income", issuance.SourceRequest{Subject: map[string]any{"bsn": "1"}, Parameters: map[string]string{"jaar": "2025"}})
	if err != nil {
		t.Fatal(err)
	}
	// The request is {"subject": ...}, not a disclosure array: a backend
	// can tell the offer caller named the subject.
	subject, ok := gotBody["subject"].(map[string]any)
	if !ok || subject["bsn"] != "1" || gotQuery != "2025" {
		t.Fatalf("body %v, query %q", gotBody, gotQuery)
	}
	if got := docs[0].Attributes["big"].(json.Number).String(); got != "9007199254740993" {
		t.Fatalf("whole numbers must keep their value, got %s", got)
	}
	if _, err := c.Fetch(context.Background(), "unknown", issuance.SourceRequest{}); !errors.Is(err, issuance.ErrSourceUnavailable) {
		t.Fatalf("a configuration without endpoint: %v", err)
	}
}

func TestFetchStatuses(t *testing.T) {
	for status, want := range map[int]error{
		http.StatusNotFound:   issuance.ErrNoData,
		http.StatusBadRequest: issuance.ErrSourceUnavailable,
		http.StatusBadGateway: issuance.ErrSourceUnavailable,
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
		c := &source.Client{HTTP: srv.Client(), Endpoints: map[string]string{"income": srv.URL}}
		if _, err := c.Fetch(context.Background(), "income", issuance.SourceRequest{Subject: map[string]any{"bsn": "1"}}); !errors.Is(err, want) {
			t.Errorf("status %d: got %v, want %v", status, err, want)
		}
		srv.Close()
	}
}

// The backend tells an offer, a login and a disclosure apart by the shape of
// the request; a re-issuance asks the same again, marked as such.
func TestRequestShapes(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		got = string(raw)
		_, _ = io.WriteString(w, `[{"attestation_type":"t","attributes":{"a":"b"}}]`)
	}))
	defer srv.Close()
	c := &source.Client{HTTP: srv.Client(), Endpoints: map[string]string{"income": srv.URL}}
	for name, tc := range map[string]struct {
		req  issuance.SourceRequest
		want string
	}{
		"offer": {issuance.SourceRequest{Subject: map[string]any{"bsn": "1", "bsnOverledene": "2"}}, `{"subject":{"bsn":"1","bsnOverledene":"2"}}`},
		"login": {issuance.SourceRequest{BSN: "1"}, `{"subject":{"bsn":"1"},"origin":"login"}`},
		"disclosure": {issuance.SourceRequest{PID: &issuance.DisclosedPID{QueryID: "pid", AttestationType: "urn:eudi:pid:nl:1", Attributes: map[string]any{"bsn": "1"}, CA: "ca"}},
			`[{"id":"pid","attestations":[{"attestation_type":"urn:eudi:pid:nl:1","format":"dc+sd-jwt","attributes":{"bsn":"1"},"ca":"ca","issuance_validity":{},"revocation_status":"Valid"}]}]`},
	} {
		for _, reissue := range []bool{false, true} {
			tc.req.Reissue = reissue
			want := tc.want
			if reissue {
				want = `{"reissue":` + want + `}`
			}
			if _, err := c.Fetch(context.Background(), "income", tc.req); err != nil || got != want {
				t.Errorf("%s, reissue %v: %v, body\n%s\nwant\n%s", name, reissue, err, got, want)
			}
		}
	}
}

// For a re-issuance only an answer that says why there is no data counts:
// a bare 404 or 403, of a proxy for example, is an unavailable source.
func TestReissueAnswers(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
		want   error
	}{
		{http.StatusNotFound, `{"error":"no_data"}`, issuance.ErrNoData},
		{http.StatusOK, `[]`, issuance.ErrNoData},
		{http.StatusOK, `null`, issuance.ErrBadSourceData},
		{http.StatusOK, `[{"format"`, issuance.ErrBadSourceData},
		{http.StatusOK, `[] ]`, issuance.ErrBadSourceData},
		{http.StatusOK, `[]<html>`, issuance.ErrBadSourceData},
		{http.StatusOK, `[] []`, issuance.ErrBadSourceData},
		{http.StatusNotFound, `{"error":"no_data"}<html>`, issuance.ErrSourceUnavailable},
		{http.StatusForbidden, `{"error":"refused"}{}`, issuance.ErrSourceUnavailable},
		{http.StatusForbidden, `{"error":"refused"}`, issuance.ErrRefused},
		{http.StatusNotFound, `404 page not found`, issuance.ErrSourceUnavailable},
		{http.StatusNotFound, `{"error":"refused"}`, issuance.ErrSourceUnavailable},
		{http.StatusForbidden, `<html>Forbidden</html>`, issuance.ErrSourceUnavailable},
		{http.StatusBadGateway, `{"error":"source_unavailable"}`, issuance.ErrSourceUnavailable},
		{http.StatusInternalServerError, `{"error":"no_data"}`, issuance.ErrSourceUnavailable},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(tc.status)
			_, _ = io.WriteString(w, tc.body)
		}))
		c := &source.Client{HTTP: srv.Client(), Endpoints: map[string]string{"income": srv.URL}}
		if _, err := c.Fetch(context.Background(), "income", issuance.SourceRequest{BSN: "1", Reissue: true}); !errors.Is(err, tc.want) {
			t.Errorf("%d %s: got %v, want %v", tc.status, tc.body, err, tc.want)
		}
		srv.Close()
	}
}

// An answer longer than the client reads has no consequences: what follows
// the part it reads may make it another answer. One of just that length is
// read.
func TestReissueAnswerTooLong(t *testing.T) {
	for _, tc := range []struct {
		status    int
		body      string
		limit     int
		read, not error
	}{
		{http.StatusNotFound, `{"error":"no_data"}`, 1 << 16, issuance.ErrNoData, issuance.ErrSourceUnavailable},
		{http.StatusForbidden, `{"error":"refused"}`, 1 << 16, issuance.ErrRefused, issuance.ErrSourceUnavailable},
		{http.StatusOK, `[]`, 1 << 20, issuance.ErrNoData, issuance.ErrBadSourceData},
	} {
		padded := tc.body + strings.Repeat(" ", tc.limit-len(tc.body))
		for body, want := range map[string]error{padded: tc.read, padded + "x": tc.not, padded + " ": tc.not} {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, body)
			}))
			c := &source.Client{HTTP: srv.Client(), Endpoints: map[string]string{"income": srv.URL}}
			if _, err := c.Fetch(context.Background(), "income", issuance.SourceRequest{BSN: "1", Reissue: true}); !errors.Is(err, want) {
				t.Errorf("%d %s of %d bytes: got %v, want %v", tc.status, tc.body, len(body), err, want)
			}
			srv.Close()
		}
	}
}

// An answer of which the end did not arrive has no consequences, also when
// what did arrive reads as no data or a refusal.
func TestReissueAnswerCutOff(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
		want   error
	}{
		{http.StatusNotFound, `{"error":"no_data"}`, issuance.ErrSourceUnavailable},
		{http.StatusForbidden, `{"error":"refused"}`, issuance.ErrSourceUnavailable},
		{http.StatusOK, `[]`, issuance.ErrBadSourceData},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "100")
			w.WriteHeader(tc.status)
			_, _ = io.WriteString(w, tc.body)
		}))
		c := &source.Client{HTTP: srv.Client(), Endpoints: map[string]string{"income": srv.URL}}
		if _, err := c.Fetch(context.Background(), "income", issuance.SourceRequest{BSN: "1", Reissue: true}); !errors.Is(err, tc.want) {
			t.Errorf("%d %s: got %v, want %v", tc.status, tc.body, err, tc.want)
		}
		srv.Close()
	}
}

// P3: a bronpoort with a TLS certificate of its own is reached with its
// roots, and refused with others.
func TestFetchWithOwnRoots(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `[{"id":"1","format":"dc+sd-jwt","attestation_type":"t","attributes":{"a":"b"}}]`)
	}))
	defer srv.Close()
	own := x509.NewCertPool()
	own.AddCert(srv.Certificate())
	foreign := x509.NewCertPool()
	foreign.AddCert(testpki.NewRoot(t, "another CA").Cert)

	base := &http.Client{}
	c := &source.Client{HTTP: base, Endpoints: map[string]string{"qtsp": srv.URL, "plain": srv.URL},
		Clients: map[string]*http.Client{"qtsp": source.WithRoots(base, own)}}
	if docs, err := c.Fetch(context.Background(), "qtsp", issuance.SourceRequest{Subject: map[string]any{"x": "1"}}); err != nil || len(docs) != 1 {
		t.Fatalf("own roots: %v %v", docs, err)
	}
	if _, err := c.Fetch(context.Background(), "plain", issuance.SourceRequest{Subject: map[string]any{"x": "1"}}); !errors.Is(err, issuance.ErrSourceUnavailable) {
		t.Fatalf("without the roots: %v", err)
	}
	c.Clients["qtsp"] = source.WithRoots(base, foreign)
	if _, err := c.Fetch(context.Background(), "qtsp", issuance.SourceRequest{Subject: map[string]any{"x": "1"}}); !errors.Is(err, issuance.ErrSourceUnavailable) {
		t.Fatalf("other roots: %v", err)
	}
}

// A secret in the bronpoort URL (the QTSP callback path) stays out of the
// error, which may be logged or answered.
func TestFetchErrorHidesURL(t *testing.T) {
	c := &source.Client{HTTP: &http.Client{}, Endpoints: map[string]string{"qtsp": "https://127.0.0.1:1/attestations/s3cret-token"}}
	_, err := c.Fetch(context.Background(), "qtsp", issuance.SourceRequest{Subject: map[string]any{"x": "1"}})
	if !errors.Is(err, issuance.ErrSourceUnavailable) || strings.Contains(err.Error(), "s3cret-token") {
		t.Fatalf("%v", err)
	}
}
