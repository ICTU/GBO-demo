package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"gbo-demo/ldv-client/ldvtest"
)

func TestAStatusLookupTellsARevocation(t *testing.T) {
	url, store, client := registerUnderTest(t, ldvtest.New(t, allGBOActivities()...))
	consentID := grant(t, url)
	statusURL := statusUnderTest(t, store, client)

	request, err := http.NewRequest(http.MethodDelete, url+"/consents/"+consentID, nil)
	if err != nil {
		t.Fatalf("build delete: %v", err)
	}
	revoked, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("revoke: %v", err)
	}
	_ = revoked.Body.Close()

	var body struct {
		Status string `json:"status"`
	}
	response := getStatus(t, statusURL, consentID, testPDPPeer)
	if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body.Status != "REVOKED" {
		t.Fatalf("status = %q, want REVOKED", body.Status)
	}
}

// An Inway forwards every path under the service's endpoint. The status
// listener must therefore serve nothing but the status: not a consent's
// detail, not a citizen's list, not a revocation.
func TestTheStatusListenerServesOnlyTheStatus(t *testing.T) {
	url, store, client := registerUnderTest(t, ldvtest.New(t, allGBOActivities()...))
	consentID := grant(t, url)
	statusURL := statusUnderTest(t, store, client)

	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/consents/" + consentID},
		{http.MethodGet, "/consents?subject_ref=" + testSubjectRef},
		{http.MethodPost, "/consents"},
		{http.MethodDelete, "/consents/" + consentID},
		{http.MethodDelete, "/consents/" + consentID + "/status"},
		{http.MethodGet, "/.well-known/jwks.json"},
	} {
		request, err := http.NewRequest(tc.method, statusURL+tc.path, nil)
		if err != nil {
			t.Fatalf("build request: %v", err)
		}
		request.Header.Set("Fsc-Authorization", fscAuthorization(t, testPDPPeer))
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatalf("%s %s: %v", tc.method, tc.path, err)
		}
		_ = response.Body.Close()
		if response.StatusCode < 400 {
			t.Errorf("%s %s = %d, want refused", tc.method, tc.path, response.StatusCode)
		}
	}
}

// The portal's listener no longer answers the status lookup, so it cannot be
// asked around FSC.
func TestThePortalListenerDoesNotServeTheStatus(t *testing.T) {
	url, _, _ := registerUnderTest(t, ldvtest.New(t, allGBOActivities()...))
	consentID := grant(t, url)

	response, err := http.Get(url + "/consents/" + consentID + "/status")
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", response.StatusCode)
	}
}

func TestStatusPeersRequiredAtStartup(t *testing.T) {
	for _, value := range []string{"", " ,  ,", "short", testPDPPeer + ",9999999990000000080!"} {
		t.Setenv("STATUS_PEERS", value)
		_, err := loadConfig()
		if err == nil || !strings.Contains(err.Error(), "STATUS_PEERS") {
			t.Errorf("STATUS_PEERS=%q: expected a configuration error naming STATUS_PEERS, got %v", value, err)
		}
	}
}

func TestEachConfiguredPDPCanReadStatus(t *testing.T) {
	const other = "0000009964GBOPDP0000"
	t.Setenv("STATUS_PEERS", testPDPPeer+","+other+"\n"+testPDPPeer)
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	url, store, client := registerUnderTest(t, ldvtest.New(t, allGBOActivities()...))
	id := grant(t, url)
	server := httptest.NewServer(newStatusMux(store, client, cfg.StatusPeers))
	defer server.Close()
	for _, peer := range []string{testPDPPeer, other} {
		resp := getStatus(t, server.URL, id, peer)
		var status struct {
			ID     string `json:"consent_id"`
			Status string `json:"status"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&status); err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK || status.ID != id || status.Status != "ACTIVE" {
			t.Errorf("peer %s: got %d %+v", peer, resp.StatusCode, status)
		}
	}
}

type countingStatusStore struct {
	ConsentStore
	reads int
}

func (s *countingStatusStore) Get(ctx context.Context, id string) (*Consent, bool, error) {
	s.reads++
	return s.ConsentStore.Get(ctx, id)
}

func TestStatusRefusalPrecedesConsentLookup(t *testing.T) {
	const provider = "99999999900000000300"
	logbook := ldvtest.New(t, allGBOActivities()...)
	url, store, client := registerUnderTest(t, logbook)
	existing := grant(t, url)
	counted := &countingStatusStore{ConsentStore: store}
	handler := newStatusMux(counted, client, map[string]bool{testPDPPeer: true})
	for _, tc := range []struct {
		name  string
		token string
		want  int
	}{
		{"provider", fscAuthorization(t, provider), http.StatusForbidden},
		{"provider for PDP", fscToken(t, map[string]any{"sub": testPDPPeer, "act": map[string]string{"sub": provider}}), http.StatusForbidden},
		{"PDP for provider", fscToken(t, map[string]any{"sub": provider, "act": map[string]string{"sub": testPDPPeer}}), http.StatusForbidden},
		{"malformed actor", fscToken(t, map[string]any{"sub": testPDPPeer, "act": nil}), http.StatusForbidden},
		{"invalid peer", fscAuthorization(t, "invalid"), http.StatusUnauthorized},
		{"issuer only", fscToken(t, map[string]any{"iss": testPDPPeer}), http.StatusUnauthorized},
		{"missing token", "", http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var first string
			for _, id := range []string{existing, "c-unknown"} {
				req := httptest.NewRequest(http.MethodGet, "/consents/"+id+"/status", nil)
				req.Header.Set("Fsc-Authorization", tc.token)
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				if rec.Code != tc.want {
					t.Errorf("got %d for %s, want %d", rec.Code, id, tc.want)
				}
				if id == existing {
					first = rec.Body.String()
				} else if rec.Body.String() != first {
					t.Error("response disclosed whether the consent exists")
				}
			}
		})
	}
	if counted.reads != 0 {
		t.Errorf("refused requests read the consent store %d times", counted.reads)
	}
	drain(t, client, store)
	if records := ldvtest.ByName(logbook.Written(), "dataverwerking.toestemming-status"); len(records) != 0 {
		t.Errorf("refused requests logged %d status operations", len(records))
	}
}
