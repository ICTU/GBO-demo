package register

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"gbo-demo/consent-portal-backend/consent"
	"gbo-demo/consent-portal-backend/upstream"
)

const hypotheekPeer consent.PeerID = "99999999900000000300"

// stubRegister answers every call with status and answer, and keeps the
// body it was sent.
func stubRegister(t *testing.T, path string, status int, answer string) (Client, *map[string]any) {
	t.Helper()
	sent := map[string]any{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != path {
			t.Errorf("unexpected call %s %s", r.Method, r.URL.Path)
		}
		if err := json.NewDecoder(r.Body).Decode(&sent); err != nil {
			t.Errorf("decode the request: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(answer))
	}))
	t.Cleanup(server.Close)
	return Client{Base: server.URL, Caller: upstream.Caller{Client: server.Client()}}, &sent
}

func TestCreateWithAClientPeerGetsARefreshToken(t *testing.T) {
	client, sent := stubRegister(t, "/consents", http.StatusCreated,
		`{"consent_id":"c-1","consent_token":"signed","expires_at":"2026-11-10T12:05:00Z","refresh_token":"rt"}`)
	rec, err := client.Create(context.Background(), consent.Draft{SubjectRef: "ref", ClientPeer: hypotheekPeer})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if (*sent)["client_peer"] != string(hypotheekPeer) {
		t.Errorf("client_peer sent = %v", (*sent)["client_peer"])
	}
	want := time.Date(2026, 11, 10, 12, 5, 0, 0, time.UTC)
	if rec.ID != "c-1" || rec.Token != "signed" || !rec.TokenExpiresAt.Equal(want) || rec.RefreshToken != "rt" {
		t.Errorf("record = %+v", rec)
	}
}

func TestCreateWithoutAClientPeerSendsNone(t *testing.T) {
	client, sent := stubRegister(t, "/consents", http.StatusCreated,
		`{"consent_id":"c-1","consent_token":"signed","expires_at":"2027-11-10T12:00:00Z"}`)
	rec, err := client.Create(context.Background(), consent.Draft{SubjectRef: "ref"})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, found := (*sent)["client_peer"]; found {
		t.Errorf("client_peer sent without a client: %v", *sent)
	}
	if rec.RefreshToken != "" {
		t.Errorf("refresh token = %q, want none", rec.RefreshToken)
	}
}

func TestCreateNeedsExpiresAt(t *testing.T) {
	client, _ := stubRegister(t, "/consents", http.StatusCreated, `{"consent_id":"c-1","consent_token":"signed"}`)
	if _, err := client.Create(context.Background(), consent.Draft{SubjectRef: "ref"}); err == nil {
		t.Error("Create without expires_at gave no error")
	}
}

// The check sends token, peer and scope, and reads the consent without
// values.
func TestCheckRefreshSendsTokenPeerAndScope(t *testing.T) {
	client, sent := stubRegister(t, "/proofs/refresh/check", http.StatusOK,
		`{"consent_id":"c-1","subject_ref":"EP-ref","dienstverlener_oin":"99999999900000000300","scopes":["bd:ib:2025"],`+
			`"scope_entries":[{"bronhouder":"MinBZK","scope_id":"bd:ib:2025","consented_fields":["verzamelinkomen"]}]}`)
	grant, err := client.CheckRefresh(context.Background(), "rt", hypotheekPeer, []string{"bd:ib:2025", "bd:ib:2024"})
	if err != nil {
		t.Fatalf("CheckRefresh: %v", err)
	}
	if (*sent)["refresh_token"] != "rt" || (*sent)["client_peer"] != string(hypotheekPeer) || (*sent)["scope"] != "bd:ib:2025 bd:ib:2024" {
		t.Errorf("sent = %v", *sent)
	}
	if _, found := (*sent)["encrypted_subject"]; found {
		t.Errorf("the check sent values: %v", *sent)
	}
	if grant.ConsentID != "c-1" || grant.SubjectRef != "EP-ref" || grant.DienstverlenerOIN != string(hypotheekPeer) ||
		len(grant.Scopes) != 1 || len(grant.ScopeEntries) != 1 || grant.ScopeEntries[0].Bronhouder != "MinBZK" {
		t.Errorf("grant = %+v", grant)
	}
}

// Signing sends the values BSNk made, in the form of POST /consents.
func TestSignRefreshSendsTheValues(t *testing.T) {
	client, sent := stubRegister(t, "/proofs/refresh", http.StatusOK,
		`{"consent_id":"c-1","consent_token":"refreshed","expires_at":"2026-11-10T12:05:00Z","scopes":["bd:ib:2025"]}`)
	subjects := []consent.EncryptedSubject{{
		Party:     consent.Party{OIN: "99999999900000000200", KeySetVersion: 20270101},
		Pseudonym: "vp", Identity: "vi",
	}}
	proof, err := client.SignRefresh(context.Background(), "rt", hypotheekPeer, nil, subjects)
	if err != nil {
		t.Fatalf("SignRefresh: %v", err)
	}
	if (*sent)["refresh_token"] != "rt" || (*sent)["client_peer"] != string(hypotheekPeer) {
		t.Errorf("sent = %v", *sent)
	}
	if _, found := (*sent)["scope"]; found {
		t.Errorf("scope sent without one: %v", *sent)
	}
	values, _ := json.Marshal((*sent)["encrypted_subject"])
	if want := `{"99999999900000000200":{"identity":{"key_set_version":20270101,"value":"vi"},"pseudonym":{"key_set_version":20270101,"value":"vp"}}}`; string(values) != want {
		t.Errorf("encrypted_subject = %s, want %s", values, want)
	}
	want := time.Date(2026, 11, 10, 12, 5, 0, 0, time.UTC)
	if proof.ConsentID != "c-1" || proof.ConsentToken != "refreshed" || !proof.ExpiresAt.Equal(want) || len(proof.Scopes) != 1 {
		t.Errorf("proof = %+v", proof)
	}
}

func TestRefreshTranslatesTheRegistersAnswer(t *testing.T) {
	cases := []struct {
		name    string
		path    string
		status  int
		answer  string
		refusal error // nil: the register's own failure
	}{
		{"check invalid_grant", "/proofs/refresh/check", 400, `{"error":"invalid_grant"}`, consent.ErrInvalidGrant},
		{"check invalid_scope", "/proofs/refresh/check", 400, `{"error":"invalid_scope"}`, consent.ErrInvalidScope},
		{"check invalid_request", "/proofs/refresh/check", 400, `{"error":"invalid_request"}`, nil},
		{"check server_error", "/proofs/refresh/check", 500, `{"error":"server_error"}`, nil},
		{"check no subject_ref", "/proofs/refresh/check", 200, `{"consent_id":"c-1"}`, nil},
		{"sign invalid_grant", "/proofs/refresh", 400, `{"error":"invalid_grant"}`, consent.ErrInvalidGrant},
		{"sign invalid_scope", "/proofs/refresh", 400, `{"error":"invalid_scope"}`, consent.ErrInvalidScope},
		{"sign invalid_request", "/proofs/refresh", 400, `{"error":"invalid_request"}`, nil},
		{"sign server_error", "/proofs/refresh", 500, `{"error":"server_error"}`, nil},
		{"sign no expires_at", "/proofs/refresh", 200, `{"consent_id":"c-1","consent_token":"refreshed"}`, nil},
		{"sign no token", "/proofs/refresh", 200, `{"consent_id":"c-1","expires_at":"2026-11-10T12:05:00Z"}`, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client, _ := stubRegister(t, tc.path, tc.status, tc.answer)
			var err error
			if tc.path == "/proofs/refresh/check" {
				_, err = client.CheckRefresh(context.Background(), "rt", hypotheekPeer, nil)
			} else {
				_, err = client.SignRefresh(context.Background(), "rt", hypotheekPeer, nil, nil)
			}
			if err == nil {
				t.Fatal("no error")
			}
			if tc.refusal != nil && !errors.Is(err, tc.refusal) {
				t.Errorf("err = %v, want %v", err, tc.refusal)
			}
			if tc.refusal == nil && (errors.Is(err, consent.ErrInvalidGrant) || errors.Is(err, consent.ErrInvalidScope)) {
				t.Errorf("err = %v, want the register's own failure", err)
			}
		})
	}
}

func TestRefreshWithTheRegisterDownIsNoRefusal(t *testing.T) {
	client := Client{Base: "http://127.0.0.1:1", Caller: upstream.Caller{Client: http.DefaultClient}}
	if _, err := client.CheckRefresh(context.Background(), "rt", hypotheekPeer, nil); err == nil || errors.Is(err, consent.ErrInvalidGrant) {
		t.Errorf("CheckRefresh = %v, want a transport failure", err)
	}
	if _, err := client.SignRefresh(context.Background(), "rt", hypotheekPeer, nil, nil); err == nil || errors.Is(err, consent.ErrInvalidGrant) {
		t.Errorf("SignRefresh = %v, want a transport failure", err)
	}
}
