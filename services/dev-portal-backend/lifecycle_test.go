package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeIssuer records what reaches the issuer's demo API and answers with a
// fixed status and body.
type fakeIssuer struct {
	mu                 sync.Mutex
	method, path, body string
	status             int
	answer             string
}

func (f *fakeIssuer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.method, f.path, f.body = r.Method, r.URL.EscapedPath(), string(body)
	f.mu.Unlock()
	w.WriteHeader(f.status)
	_, _ = io.WriteString(w, f.answer)
}

// lifecycleMux has the block's routes over the real adapter, or none
// without an issuer address, as main wires them.
func lifecycleMux(issuerURL string) *http.ServeMux {
	mux := http.NewServeMux()
	registerLifecycle(mux, newLifecycleService(config{CredentialIssuerInternalURL: issuerURL}))
	return mux
}

// The portal passes every call on to the issuer's demo API as it is, and
// passes the issuer's answer, refusals included, back.
func TestLifecyclePassesOn(t *testing.T) {
	for name, tc := range map[string]struct {
		method, path, body string
		wantPath           string
		status             int
	}{
		"settings":             {http.MethodGet, "/credential-lifecycle/settings", "", "/demo/settings", http.StatusOK},
		"events":               {http.MethodGet, "/credential-lifecycle/events", "", "/demo/events", http.StatusOK},
		"provider batch size":  {http.MethodPut, "/credential-lifecycle/settings/providers/belastingdienst", `{"batch_size":6}`, "/demo/settings/providers/belastingdienst", http.StatusOK},
		"reset provider":       {http.MethodDelete, "/credential-lifecycle/settings/providers/test-pid", "", "/demo/settings/providers/test-pid", http.StatusOK},
		"reuse policy refused": {http.MethodPut, "/credential-lifecycle/settings/configurations/belastingdienst-inkomensverklaring_2024", `{"reuse_policy":{"methods":["once_only"],"batch_size":1}}`, "/demo/settings/configurations/belastingdienst-inkomensverklaring_2024", http.StatusBadRequest},
		"reset configuration":  {http.MethodDelete, "/credential-lifecycle/settings/configurations/test-pid-pid", "", "/demo/settings/configurations/test-pid-pid", http.StatusOK},
		"validity":             {http.MethodPut, "/credential-lifecycle/settings/configurations/test-pid-pid/validity", `{"kind":"minutes","minutes":15}`, "/demo/settings/configurations/test-pid-pid/validity", http.StatusOK},
		"validity refused":     {http.MethodPut, "/credential-lifecycle/settings/configurations/test-pid-pid/validity", `{"kind":"minutes","minutes":0}`, "/demo/settings/configurations/test-pid-pid/validity", http.StatusBadRequest},
		"reset validity":       {http.MethodDelete, "/credential-lifecycle/settings/configurations/test-pid-pid/validity", "", "/demo/settings/configurations/test-pid-pid/validity", http.StatusOK},
		"refresh":              {http.MethodPut, "/credential-lifecycle/settings/configurations/test-pid-pid/refresh", `{"enabled":true,"lifetime_seconds":3600}`, "/demo/settings/configurations/test-pid-pid/refresh", http.StatusOK},
		"reset refresh":        {http.MethodDelete, "/credential-lifecycle/settings/configurations/test-pid-pid/refresh", "", "/demo/settings/configurations/test-pid-pid/refresh", http.StatusOK},
		"test clock":           {http.MethodPut, "/credential-lifecycle/clock", `{"offset_seconds":7200}`, "/demo/clock", http.StatusOK},
		"reset test clock":     {http.MethodDelete, "/credential-lifecycle/clock", "", "/demo/clock", http.StatusOK},
		// B1 to B3: the wallet provider status of the WIA and key attestations.
		"wallet status":          {http.MethodGet, "/credential-lifecycle/wallet-status", "", "/demo/wallet-status", http.StatusOK},
		"wallet status override": {http.MethodPut, "/credential-lifecycle/wallet-status/overrides", `{"session":"s1","attestation":"wia","revoked":true}`, "/demo/wallet-status/overrides", http.StatusOK},
		"override refused":       {http.MethodPut, "/credential-lifecycle/wallet-status/overrides", `{"session":"s2","attestation":"ka","revoked":true}`, "/demo/wallet-status/overrides", http.StatusBadRequest},
		"check the wallets now":  {http.MethodPost, "/credential-lifecycle/wallet-status/check", "", "/demo/wallet-status/check", http.StatusOK},
	} {
		t.Run(name, func(t *testing.T) {
			issuer := &fakeIssuer{status: tc.status, answer: `{"from":"issuer"}`}
			srv := httptest.NewServer(issuer)
			defer srv.Close()
			rec := httptest.NewRecorder()
			lifecycleMux(srv.URL).ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body)))
			if issuer.method != tc.method || issuer.path != tc.wantPath || issuer.body != tc.body {
				t.Errorf("issuer got %s %s %q, want %s %s %q", issuer.method, issuer.path, issuer.body, tc.method, tc.wantPath, tc.body)
			}
			if rec.Code != tc.status || rec.Body.String() != `{"from":"issuer"}` {
				t.Errorf("portal answered %d %s, want the issuer's %d answer", rec.Code, rec.Body.String(), tc.status)
			}
		})
	}
}

// A setting the issuer's demo API does not have is refused without a call.
func TestLifecycleUnknownSetting(t *testing.T) {
	issuer := &fakeIssuer{status: http.StatusOK}
	srv := httptest.NewServer(issuer)
	defer srv.Close()
	rec := httptest.NewRecorder()
	lifecycleMux(srv.URL).ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/credential-lifecycle/settings/configurations/test-pid-pid/batch", strings.NewReader(`{}`)))
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "unknown_change") || issuer.method != "" {
		t.Errorf("%d %s, issuer got %q; want 404 unknown_change and no call", rec.Code, rec.Body.String(), issuer.method)
	}
}

// B4: an issuer that cannot be reached, also for the wallet status.
func TestLifecycleIssuerUnreachable(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close()
	for _, c := range []struct{ method, path string }{
		{http.MethodGet, "/credential-lifecycle/settings"},
		{http.MethodGet, "/credential-lifecycle/wallet-status"},
		{http.MethodPost, "/credential-lifecycle/wallet-status/check"},
	} {
		rec := httptest.NewRecorder()
		lifecycleMux(srv.URL).ServeHTTP(rec, httptest.NewRequest(c.method, c.path, nil))
		if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "issuer_unavailable") {
			t.Errorf("%s %s: %d %s, want 502 issuer_unavailable", c.method, c.path, rec.Code, rec.Body.String())
		}
	}
}

// Without the issuer's internal address the routes do not exist, so the
// portal hides its block.
func TestLifecycleOff(t *testing.T) {
	rec := httptest.NewRecorder()
	lifecycleMux("").ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/credential-lifecycle/settings", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("%d, want 404", rec.Code)
	}
}

// The test relying party's calls are passed on as they are.
func TestTestRPPassesOn(t *testing.T) {
	for name, tc := range map[string]struct{ method, path, body, wantPath string }{
		"catalog":       {http.MethodGet, "/test-rp/catalog", "", "/catalog"},
		"presentations": {http.MethodPost, "/test-rp/presentations", `{"relying_party":"a","credential":"test-pid-pid","claims":[["birthdate"]]}`, "/presentations"},
		"events":        {http.MethodGet, "/test-rp/events", "", "/events"},
	} {
		t.Run(name, func(t *testing.T) {
			rp := &fakeIssuer{status: http.StatusCreated, answer: `{"from":"rp"}`}
			srv := httptest.NewServer(rp)
			defer srv.Close()
			mux := http.NewServeMux()
			registerTestRP(mux, srv.URL)
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body)))
			if rp.method != tc.method || rp.path != tc.wantPath || rp.body != tc.body || rec.Code != http.StatusCreated || rec.Body.String() != `{"from":"rp"}` {
				t.Errorf("rp got %s %s %q; portal answered %d %s", rp.method, rp.path, rp.body, rec.Code, rec.Body.String())
			}
		})
	}
	mux := http.NewServeMux()
	registerTestRP(mux, "")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/test-rp/catalog", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("off: %d, want 404", rec.Code)
	}
}
