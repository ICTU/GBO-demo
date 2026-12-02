package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"gbo-demo/dev-portal-backend/internal/activities"
)

type fakeDescriber map[string]activities.Activity

func (f fakeDescriber) Lookup(_ context.Context, uri string) (activities.Activity, error) {
	if activity, ok := f[uri]; ok {
		return activity, nil
	}
	return activities.Activity{}, activities.ErrUnknownActivity
}

// The chain view describes every activity its records name, by the full
// URI, and leaves out what no register describes.
func TestLdvChainDescribesTheActivitiesOfItsRecords(t *testing.T) {
	const (
		known   = "https://logboek.hypotheek-bv.test/verwerkingsactiviteiten/hbv-inkomensgegevens-opvragen/v1"
		unknown = "https://logboek.hypotheek-bv.test/verwerkingsactiviteiten/weg/v1"
	)
	activity := func(uri string) map[string]any {
		return map[string]any{"dpl": map[string]any{"core": map[string]any{"processingActivityId": uri}}}
	}
	start := newLdvReadAPI(t, "afnemer", "Hypotheek-BV", []map[string]any{
		{"traceId": "0af7651916cd43dd8448eb211c80319c", "spanId": "a", "name": "n", "status": "Ok", "attributes": activity(known)},
		{"traceId": "0af7651916cd43dd8448eb211c80319c", "spanId": "b", "name": "n", "status": "Ok", "attributes": activity(unknown)},
	})
	srv := httptest.NewServer(handleLdvChainWith(config{
		LdvLogbooks: []ldvLogbook{{ID: "afnemer", Name: "HBV", URL: start.server.URL, Start: true}},
	}, fakeDescriber{known: {URI: known, ID: "hbv-inkomensgegevens-opvragen", Version: "v1", Name: "Opvragen", Doel: "doel"}}))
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
	if got["name"] != "Opvragen" || got["doel"] != "doel" || got["uri"] != known || got["version"] != "v1" {
		t.Errorf("described = %v", got)
	}
}

// The index is built from the logbooks the view queries, each address once:
// the delivery logbooks serve their source's whole register too.
func TestTheActivityIndexReadsEachLogbookOnce(t *testing.T) {
	lists := 0
	logbook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/verwerkingsactiviteiten" {
			lists++
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"verwerkingsactiviteiten": []string{}})
	}))
	defer logbook.Close()
	index := ldvActivityIndex([]ldvLogbook{{ID: "a", URL: logbook.URL}, {ID: "b", URL: logbook.URL}})
	_, _ = index.Lookup(context.Background(), "https://x.test/verwerkingsactiviteiten/y/v1")
	// The first load and one miss reload, of one address.
	if lists != 2 {
		t.Fatalf("lists read = %d, want 2", lists)
	}
}
