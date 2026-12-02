package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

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

// Without a register the view describes nothing: it shows URIs alone.
func TestWithoutARegisterNoActivityIsDescribed(t *testing.T) {
	_, err := noActivities{}.Lookup(context.Background(), "https://x.test/verwerkingsactiviteiten/y/v1")
	if !errors.Is(err, activities.ErrUnknownActivity) {
		t.Fatalf("err = %v", err)
	}
}

// slowDescriber describes every URI after delay, unless the caller gives up.
type slowDescriber time.Duration

func (s slowDescriber) Lookup(ctx context.Context, uri string) (activities.Activity, error) {
	select {
	case <-time.After(time.Duration(s)):
		return activities.Activity{URI: uri, Name: "beschreven"}, nil
	case <-ctx.Done():
		return activities.Activity{}, ctx.Err()
	}
}

// Descriptions are asked at once, and a slow register cannot hold the view
// past the deadline.
func TestDescriptionsAreAskedInParallelWithinADeadline(t *testing.T) {
	uris := []string{"https://x.test/a/v1", "https://x.test/b/v1", "https://x.test/c/v1", "https://x.test/d/v1"}
	start := time.Now()
	described := describeAll(context.Background(), slowDescriber(300*time.Millisecond), uris)
	if elapsed := time.Since(start); elapsed > 900*time.Millisecond || len(described) != 4 {
		t.Fatalf("%d described in %v", len(described), elapsed)
	}
	start = time.Now()
	described = describeAll(context.Background(), slowDescriber(10*time.Second), uris)
	if elapsed := time.Since(start); elapsed > ldvDescribeTimeout+time.Second || len(described) != 0 {
		t.Fatalf("%d described in %v", len(described), elapsed)
	}
}
