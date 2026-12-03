package activities

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"consent-register/uses"
)

const hbvURI = "https://logboek.hypotheek-bv.test/verwerkingsactiviteiten/hbv-inkomensgegevens-opvragen/v1"

// fakeRegister resolves URIs the way the verwerkingsactiviteitenregister
// does; down makes it answer 503.
type fakeRegister struct {
	mu      sync.Mutex
	entries map[string]map[string]any
	down    bool
	asked   atomic.Int32
}

func (f *fakeRegister) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.asked.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if r.URL.Path != "/verwerkingsactiviteiten" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	entry, ok := f.entries[r.URL.Query().Get("uri")]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	_ = json.NewEncoder(w).Encode(entry)
}

func hbvEntry() map[string]any {
	return map[string]any{
		"uri": hbvURI, "organisatie": "hypotheek-bv", "verantwoordelijke": "Hypotheek-BV",
		"activiteitcode": "hbv-inkomensgegevens-opvragen", "versie": "v1",
		"naam": "Opvragen van inkomensgegevens", "doel": "beoordelen",
		"grondslag":               map[string]any{"soort": "toestemming", "toelichting": "Toestemming van de betrokkene."},
		"categorieen_betrokkenen": []string{"Aanvragers"}, "categorieen_persoonsgegevens": []string{"Inkomen"},
		"ontvangers": []string{"Hypotheek-BV"},
	}
}

func setup(t *testing.T) (*fakeRegister, *Resolver, *time.Time) {
	t.Helper()
	register := &fakeRegister{entries: map[string]map[string]any{hbvURI: hbvEntry()}}
	server := httptest.NewServer(register)
	t.Cleanup(server.Close)
	now := time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC)
	return register, New(server.URL, server.Client(), WithClock(func() time.Time { return now })), &now
}

func TestAURIIsResolvedAtTheRegister(t *testing.T) {
	_, resolver, _ := setup(t)
	activity, err := resolver.Lookup(context.Background(), hbvURI)
	if err != nil {
		t.Fatal(err)
	}
	if activity.URI != hbvURI || activity.ID != "hbv-inkomensgegevens-opvragen" || activity.Version != "v1" ||
		activity.Name != "Opvragen van inkomensgegevens" || activity.Verantwoordelijke != "Hypotheek-BV" ||
		activity.GrondslagSoort != "toestemming" || activity.Grondslag != "Toestemming van de betrokkene." ||
		len(activity.Ontvangers) != 1 {
		t.Fatalf("activity = %+v", activity)
	}
}

func TestAnUnknownURIIsUnknownAndCachedForAMinute(t *testing.T) {
	register, resolver, now := setup(t)
	unknown := hbvURI + "x"
	for range 3 {
		if _, err := resolver.Lookup(context.Background(), unknown); !errors.Is(err, uses.ErrUnknownActivity) {
			t.Fatalf("err = %v", err)
		}
	}
	if register.asked.Load() != 1 {
		t.Errorf("the register was asked %d times", register.asked.Load())
	}
	*now = now.Add(DefaultMissTTL)
	_, _ = resolver.Lookup(context.Background(), unknown)
	if register.asked.Load() != 2 {
		t.Errorf("an unknown URI was not asked again after a minute")
	}
}

func TestADescriptionIsCachedAndRefreshed(t *testing.T) {
	register, resolver, now := setup(t)
	_, _ = resolver.Lookup(context.Background(), hbvURI)
	_, _ = resolver.Lookup(context.Background(), hbvURI)
	if register.asked.Load() != 1 {
		t.Fatalf("asked %d times", register.asked.Load())
	}
	register.mu.Lock()
	changed := hbvEntry()
	changed["naam"] = "Nieuwe naam"
	register.entries[hbvURI] = changed
	register.mu.Unlock()
	*now = now.Add(DefaultTTL)
	activity, _ := resolver.Lookup(context.Background(), hbvURI)
	if activity.Name != "Nieuwe naam" {
		t.Errorf("name = %q after the TTL", activity.Name)
	}
}

// The register down: a URI described before keeps its description, one
// never described fails (and is not called unknown).
func TestAnUnreachableRegisterKeepsWhatWasDescribed(t *testing.T) {
	register, resolver, now := setup(t)
	_, _ = resolver.Lookup(context.Background(), hbvURI)
	register.mu.Lock()
	register.down = true
	register.mu.Unlock()
	*now = now.Add(DefaultTTL)
	if activity, err := resolver.Lookup(context.Background(), hbvURI); err != nil || activity.Name == "" {
		t.Fatalf("activity %+v, err %v", activity, err)
	}
	_, err := resolver.Lookup(context.Background(), hbvURI+"y")
	if err == nil || errors.Is(err, uses.ErrUnknownActivity) {
		t.Fatalf("err = %v", err)
	}
}

func TestAnAnswerForAnotherURIIsRefused(t *testing.T) {
	register, resolver, _ := setup(t)
	other := hbvEntry()
	other["uri"] = "https://elders/v1"
	register.entries[hbvURI] = other
	if _, err := resolver.Lookup(context.Background(), hbvURI); err == nil {
		t.Fatal("accepted a description of another URI")
	}
}

// The register down: ten lookups of an expired description ask the register
// once, and the description stands. It is asked again after the backoff.
func TestAFailedRefreshIsNotRetriedAtOnce(t *testing.T) {
	register, resolver, now := setup(t)
	_, _ = resolver.Lookup(context.Background(), hbvURI)
	register.mu.Lock()
	register.down = true
	register.mu.Unlock()
	*now = now.Add(DefaultTTL)
	before := register.asked.Load()
	for range 10 {
		if activity, err := resolver.Lookup(context.Background(), hbvURI); err != nil || activity.Name == "" {
			t.Fatalf("activity %+v, err %v", activity, err)
		}
	}
	if asked := register.asked.Load() - before; asked != 1 {
		t.Fatalf("ten lookups asked the register %d times", asked)
	}
	*now = now.Add(DefaultRetryAfter)
	_, _ = resolver.Lookup(context.Background(), hbvURI)
	if asked := register.asked.Load() - before; asked != 2 {
		t.Fatalf("after the backoff the register was asked %d times in all", asked)
	}
}

// A URI never described fails without asking the register again within
// the backoff.
func TestAFailedFirstLookupIsNotRetriedAtOnce(t *testing.T) {
	register, resolver, _ := setup(t)
	register.mu.Lock()
	register.down = true
	register.mu.Unlock()
	for range 10 {
		if _, err := resolver.Lookup(context.Background(), hbvURI); err == nil || errors.Is(err, uses.ErrUnknownActivity) {
			t.Fatalf("err = %v", err)
		}
	}
	if asked := register.asked.Load(); asked != 1 {
		t.Fatalf("ten lookups asked the register %d times", asked)
	}
}

// Concurrent lookups of one URI share one request.
func TestConcurrentLookupsShareOneRequest(t *testing.T) {
	register, resolver, _ := setup(t)
	var wait sync.WaitGroup
	for range 10 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			_, _ = resolver.Lookup(context.Background(), hbvURI)
		}()
	}
	wait.Wait()
	if asked := register.asked.Load(); asked != 1 {
		t.Fatalf("ten concurrent lookups asked the register %d times", asked)
	}
}
