package activities

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"consent-register/uses"
)

const (
	gboBase      = "https://logboek.gbo.overheid.nl/verwerkingsactiviteiten"
	consentURI   = gboBase + "/gbo-toestemming-verlenen/v1"
	attestateURI = gboBase + "/gbo-attestatie-samenstellen/v1"
)

// fakeLogbook serves a register's list the way ldv-logboek does.
type fakeLogbook struct {
	verantwoordelijke string
	mu                sync.Mutex
	entries           map[string]map[string]any // URI -> entry
	lists             atomic.Int32
}

func (f *fakeLogbook) set(uri string, entry map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.entries[uri] = entry
}

func (f *fakeLogbook) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.URL.Path == "/verwerkingsactiviteiten" {
		f.lists.Add(1)
		uris := []string{}
		for uri := range f.entries {
			uris = append(uris, uri)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"verantwoordelijke": f.verantwoordelijke, "verwerkingsactiviteiten": uris})
		return
	}
	for uri, entry := range f.entries {
		if strings.HasSuffix(uri, strings.TrimPrefix(r.URL.Path, "/verwerkingsactiviteiten")) {
			_ = json.NewEncoder(w).Encode(map[string]any{"verantwoordelijke": f.verantwoordelijke, "uri": uri, "verwerkingsactiviteit": entry})
			return
		}
	}
	http.NotFound(w, r)
}

func newFake(verantwoordelijke string, entries map[string]map[string]any) (*fakeLogbook, *httptest.Server) {
	f := &fakeLogbook{verantwoordelijke: verantwoordelijke, entries: entries}
	return f, httptest.NewServer(f)
}

// Two GBO logbooks share a base URI; each activity is still found by its
// full URI, with every field.
func TestAnActivityIsFoundByItsFullURI(t *testing.T) {
	_, toestemming := newFake("GBO", map[string]map[string]any{consentURI: {
		"id": "gbo-toestemming-verlenen", "version": "v1", "name": "Vastleggen van toestemming",
		"doel": "doel", "grondslag": "grondslag",
		"categorieen_betrokkenen": []string{"Burgers"}, "categorieen_persoonsgegevens": []string{"Verwijzing"},
		"ontvangers": []string{"Hypotheek-BV"},
	}})
	defer toestemming.Close()
	_, eudi := newFake("GBO", map[string]map[string]any{attestateURI: {
		"id": "gbo-attestatie-samenstellen", "version": "v1", "name": "Attestatie samenstellen",
	}})
	defer eudi.Close()

	registers := New([]string{toestemming.URL, eudi.URL + "/"}, nil)
	activity, err := registers.Lookup(context.Background(), consentURI)
	if err != nil {
		t.Fatal(err)
	}
	if activity.URI != consentURI || activity.ID != "gbo-toestemming-verlenen" || activity.Version != "v1" ||
		activity.Name != "Vastleggen van toestemming" || activity.Verantwoordelijke != "GBO" ||
		activity.Doel != "doel" || activity.Grondslag != "grondslag" ||
		len(activity.CategorieenBetrokkenen) != 1 || len(activity.CategorieenPersoonsgegevens) != 1 || activity.Ontvangers[0] != "Hypotheek-BV" {
		t.Errorf("activity = %+v", activity)
	}
	if activity, err := registers.Lookup(context.Background(), attestateURI); err != nil || activity.Name != "Attestatie samenstellen" {
		t.Errorf("second = %+v, %v", activity, err)
	}
}

func TestAnUnknownURIIsRefetchedAtMostOncePerMinute(t *testing.T) {
	fake, server := newFake("GBO", map[string]map[string]any{consentURI: {"id": "gbo-toestemming-verlenen", "version": "v1", "name": "n"}})
	defer server.Close()
	now := time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC)
	registers := New([]string{server.URL}, nil, WithClock(func() time.Time { return now }))

	if _, err := registers.Lookup(context.Background(), attestateURI); !errors.Is(err, uses.ErrUnknownActivity) {
		t.Fatalf("err = %v", err)
	}
	// The first load, then one miss reload.
	if got := fake.lists.Load(); got != 2 {
		t.Fatalf("lists read = %d, want 2", got)
	}
	_, _ = registers.Lookup(context.Background(), attestateURI)
	if got := fake.lists.Load(); got != 2 {
		t.Fatalf("a second miss within the minute reloaded: lists read = %d", got)
	}

	fake.set(attestateURI, map[string]any{"id": "gbo-attestatie-samenstellen", "version": "v1", "name": "nieuw"})
	now = now.Add(DefaultMissRefetchEvery)
	if activity, err := registers.Lookup(context.Background(), attestateURI); err != nil || activity.Name != "nieuw" {
		t.Fatalf("after a minute = %+v, %v", activity, err)
	}
}

func TestTheListsAreRefreshedEveryFiveMinutes(t *testing.T) {
	fake, server := newFake("GBO", map[string]map[string]any{consentURI: {"id": "gbo-toestemming-verlenen", "version": "v1", "name": "oud"}})
	defer server.Close()
	now := time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC)
	registers := New([]string{server.URL}, nil, WithClock(func() time.Time { return now }))

	_, _ = registers.Lookup(context.Background(), consentURI)
	fake.set(consentURI, map[string]any{"id": "gbo-toestemming-verlenen", "version": "v1", "name": "nieuw"})
	now = now.Add(DefaultRefreshEvery - time.Second)
	if activity, _ := registers.Lookup(context.Background(), consentURI); activity.Name != "oud" {
		t.Fatalf("reloaded early: %q", activity.Name)
	}
	now = now.Add(time.Second)
	if activity, _ := registers.Lookup(context.Background(), consentURI); activity.Name != "nieuw" {
		t.Fatalf("not reloaded: %q", activity.Name)
	}
}

// An unreachable logbook leaves the others usable, and keeps what it
// served before.
func TestAnUnreachableLogbookIsAnErrorForItsURIsOnly(t *testing.T) {
	_, up := newFake("GBO", map[string]map[string]any{consentURI: {"id": "gbo-toestemming-verlenen", "version": "v1", "name": "n"}})
	defer up.Close()
	down := httptest.NewServer(http.NotFoundHandler())
	down.Close()

	registers := New([]string{up.URL, down.URL}, nil)
	if _, err := registers.Lookup(context.Background(), consentURI); err != nil {
		t.Fatalf("the reachable logbook: %v", err)
	}
	_, err := registers.Lookup(context.Background(), attestateURI)
	if !errors.Is(err, uses.ErrUnknownActivity) || !strings.Contains(err.Error(), down.URL) {
		t.Fatalf("err = %v", err)
	}
}

func TestAnUnreachableLogbookKeepsWhatItServedLastTime(t *testing.T) {
	_, server := newFake("GBO", map[string]map[string]any{consentURI: {"id": "gbo-toestemming-verlenen", "version": "v1", "name": "n"}})
	now := time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC)
	registers := New([]string{server.URL}, nil, WithClock(func() time.Time { return now }))
	if _, err := registers.Lookup(context.Background(), consentURI); err != nil {
		t.Fatal(err)
	}
	server.Close()
	now = now.Add(DefaultRefreshEvery)
	if activity, err := registers.Lookup(context.Background(), consentURI); err != nil || activity.Name != "n" {
		t.Fatalf("after the logbook went down = %+v, %v", activity, err)
	}
}

func TestIDAndVersionAreTheLastTwoSegments(t *testing.T) {
	id, version, err := idAndVersion(consentURI)
	if err != nil || id != "gbo-toestemming-verlenen" || version != "v1" {
		t.Errorf("%q %q %v", id, version, err)
	}
	if _, _, err := idAndVersion("https://x.test/"); err == nil {
		t.Error("a URI without id and version was accepted")
	}
}
