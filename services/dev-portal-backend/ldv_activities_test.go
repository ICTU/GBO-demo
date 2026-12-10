package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"gbo-demo/dev-portal-backend/internal/activities"
)

// The chain view describes every activity its records name, by the full
// URI, and leaves out what the register does not describe.
func TestLdvChainDescribesTheActivitiesOfItsRecords(t *testing.T) {
	const (
		known   = "https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten/hbv-inkomensgegevens-opvragen/v1"
		unknown = "https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten/weg/v1"
	)
	dir := t.TempDir()
	register := `{"base_uri":"https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten",
		"verwerkingsactiviteiten":[{"verantwoordelijke":"Hypotheek-BV","activiteitcode":"hbv-inkomensgegevens-opvragen","versie":"v1","naam":"Opvragen","doel":"doel","grondslag":{"soort":"toestemming"}}]}`
	path := filepath.Join(dir, "verwerkingsactiviteiten.json")
	if err := os.WriteFile(path, []byte(register), 0o600); err != nil {
		t.Fatal(err)
	}
	index, err := activities.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	activity := func(uri string) map[string]any {
		return map[string]any{"dpl": map[string]any{"core": map[string]any{"processingActivityId": uri}}}
	}
	start := newLdvReadAPI(t, "afnemer", "Hypotheek-BV", []map[string]any{
		{"traceId": "0af7651916cd43dd8448eb211c80319c", "spanId": "a", "name": "n", "status": "Ok", "attributes": activity(known)},
		{"traceId": "0af7651916cd43dd8448eb211c80319c", "spanId": "b", "name": "n", "status": "Ok", "attributes": activity(unknown)},
	})
	srv := httptest.NewServer(handleLdvChainWith(config{
		LdvLogbooks: []ldvLogbook{{ID: "afnemer", Name: "HBV", URL: start.server.URL, Start: true}},
	}, index))
	defer srv.Close()

	response, err := http.Get(srv.URL + "/ldv/0af7651916cd43dd8448eb211c80319c")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	var payload struct {
		Activities map[string]map[string]any `json:"activities"`
	}
	if err := json.NewDecoder(response.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Activities) != 1 {
		t.Fatalf("activities = %v", payload.Activities)
	}
	got := payload.Activities[known]
	if got["name"] != "Opvragen" || got["doel"] != "doel" || got["uri"] != known || got["version"] != "v1" || got["grondslag_soort"] != "toestemming" {
		t.Errorf("described = %v", got)
	}
}

// Without the register the view describes nothing: it shows URIs alone.
func TestWithoutRegistersNoActivityIsDescribed(t *testing.T) {
	if described := describeAll(nil, []string{"https://x.test/verwerkingsactiviteiten/y/v1"}); len(described) != 0 {
		t.Fatalf("described = %v", described)
	}
}
