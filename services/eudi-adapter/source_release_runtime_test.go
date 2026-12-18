package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"gbo-demo/source-registry/onboarding"
)

type runtimeRegistryFake struct {
	mu         sync.Mutex
	active     string
	releases   map[string]onboarding.SourceRelease
	err        error
	stateCalls int
}

func (f *runtimeRegistryFake) ActiveReleaseState(context.Context) (onboarding.ActiveReleaseState, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stateCalls++
	if f.err != nil {
		return onboarding.ActiveReleaseState{}, false, f.err
	}
	if f.active == "" {
		return onboarding.ActiveReleaseState{}, false, nil
	}
	return runtimeReleaseState(f.releases[f.active]), true, nil
}

func TestSourceReleaseRuntimeHonorsColdStartRetryBackoff(t *testing.T) {
	now := time.Now().UTC()
	registry := &runtimeRegistryFake{err: errors.New("database unavailable")}
	runtime := &sourceReleaseRuntime{registry: registry, baseConfig: config{}, refreshInterval: time.Second}

	if _, err := runtime.current(context.Background(), now); err == nil {
		t.Fatal("initial refresh unexpectedly succeeded")
	}
	if _, err := runtime.current(context.Background(), now.Add(time.Second)); err == nil {
		t.Fatal("backed-off refresh unexpectedly succeeded")
	}
	registry.mu.Lock()
	calls := registry.stateCalls
	registry.mu.Unlock()
	if calls != 1 {
		t.Fatalf("active release checks during retry backoff = %d, want 1", calls)
	}
}

func TestSourceReleaseRuntimeSchedulesRetryFromRefreshCompletion(t *testing.T) {
	now := time.Now().UTC()
	base := &runtimeRegistryFake{err: errors.New("database unavailable")}
	blocking := &blockingRuntimeRegistry{runtimeRegistryFake: base, started: make(chan struct{}), release: make(chan struct{})}
	runtime := &sourceReleaseRuntime{registry: blocking, baseConfig: config{}, refreshInterval: time.Second}
	result := make(chan error, 1)
	go func() {
		_, err := runtime.current(context.Background(), now)
		result <- err
	}()
	<-blocking.started
	close(blocking.release)
	if err := <-result; err == nil {
		t.Fatal("initial refresh unexpectedly succeeded")
	}
	runtime.mu.Lock()
	checkAfter := runtime.checkAfter
	runtime.mu.Unlock()
	if !checkAfter.After(now.Add(activationReloadRetryInterval)) {
		t.Fatalf("retry scheduled at %s, want after refresh-start baseline %s", checkAfter, now.Add(activationReloadRetryInterval))
	}
}

func (f *runtimeRegistryFake) ActiveRelease(context.Context) (onboarding.SourceRelease, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return onboarding.SourceRelease{}, f.err
	}
	return f.releases[f.active], nil
}

func TestSourceReleaseRuntimeRefreshesCompleteSnapshot(t *testing.T) {
	now := time.Date(2026, 8, 31, 10, 0, 0, 0, time.UTC)
	first := runtimeTestRelease(t, "release-one", "belastingdienst", "offer-one", now)
	second := runtimeTestRelease(t, "release-two", "rvig", "offer-two", now.Add(time.Minute))
	registry := &runtimeRegistryFake{active: first.ID, releases: map[string]onboarding.SourceRelease{first.ID: first, second.ID: second}}
	runtime := &sourceReleaseRuntime{registry: registry, baseConfig: config{}, refreshInterval: time.Second}

	loaded, err := runtime.current(context.Background(), now)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.releaseID != first.ID || !strings.Contains(string(loaded.offers), "offer-one") || len(loaded.bindings) != 1 {
		t.Fatalf("unexpected first snapshot: %+v", loaded)
	}
	registry.mu.Lock()
	registry.active = second.ID
	registry.mu.Unlock()
	loaded, err = runtime.current(context.Background(), now.Add(2*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if loaded.releaseID != first.ID {
		t.Fatalf("due refresh blocked request or replaced snapshot before completion: %+v", loaded)
	}
	loaded = waitForRuntimeRelease(t, runtime, second.ID)
	if loaded.releaseID != second.ID || !strings.Contains(string(loaded.offers), "offer-two") || strings.Contains(string(loaded.offers), "offer-one") {
		t.Fatalf("runtime mixed releases: %+v", loaded)
	}
	if _, oldBinding := loaded.bindings["belastingdienst\x00example"]; oldBinding {
		t.Fatal("old release binding survived atomic refresh")
	}
	if _, newBinding := loaded.bindings["rvig\x00example"]; !newBinding {
		t.Fatal("new release binding is missing")
	}
}

func TestSourceReleaseRuntimeRetainsPreviousCompleteSnapshotOnRefreshFailure(t *testing.T) {
	now := time.Now().UTC()
	release := runtimeTestRelease(t, "release-one", "belastingdienst", "offer-one", now)
	registry := &runtimeRegistryFake{active: release.ID, releases: map[string]onboarding.SourceRelease{release.ID: release}}
	runtime := &sourceReleaseRuntime{registry: registry, baseConfig: config{}, refreshInterval: time.Second}
	first, err := runtime.current(context.Background(), now)
	if err != nil {
		t.Fatal(err)
	}
	registry.mu.Lock()
	registry.err = errors.New("temporary database failure")
	registry.mu.Unlock()
	retained, err := runtime.current(context.Background(), now.Add(2*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if retained != first {
		t.Fatal("refresh failure replaced the previous complete snapshot")
	}
	waitForRuntimeRefresh(t, runtime)
	if runtime.lastErr == nil {
		t.Fatal("registry failure was not recorded for retry")
	}
}

func TestSourceReleaseRuntimeRefreshesLifecycleWithoutRebuildingRelease(t *testing.T) {
	now := time.Now().UTC()
	release := runtimeTestRelease(t, "release-one", "belastingdienst", "offer-one", now)
	registry := &runtimeRegistryFake{active: release.ID, releases: map[string]onboarding.SourceRelease{release.ID: release}}
	runtime := &sourceReleaseRuntime{registry: registry, baseConfig: config{}, refreshInterval: time.Second}
	first, err := runtime.current(context.Background(), now)
	if err != nil {
		t.Fatal(err)
	}

	refreshed := release
	refreshed.Sources = append([]onboarding.ReleaseSource(nil), release.Sources...)
	refreshed.Sources[0].CheckedAt = refreshed.Sources[0].CheckedAt.Add(30 * time.Second)
	refreshed.Sources[0].FreshUntil = refreshed.Sources[0].FreshUntil.Add(30 * time.Second)
	refreshed.Sources[0].StaleUntil = refreshed.Sources[0].StaleUntil.Add(30 * time.Second)
	registry.mu.Lock()
	registry.releases[release.ID] = refreshed
	registry.mu.Unlock()
	served, err := runtime.current(context.Background(), now.Add(2*time.Second))
	if err != nil || served != first {
		t.Fatalf("lifecycle refresh blocked the request: snapshot=%p err=%v", served, err)
	}
	waitForRuntimeRefresh(t, runtime)
	runtime.mu.Lock()
	updated := runtime.snapshot
	runtime.mu.Unlock()
	if updated == first || !updated.sourceStaleUntil["belastingdienst"].Equal(refreshed.Sources[0].StaleUntil) {
		t.Fatalf("runtime lifecycle was not atomically refreshed: %+v", updated)
	}
	binding := updated.bindings["belastingdienst\x00example"]
	sourceRuntime := binding.runtime.(*releaseSourceRuntime)
	if !sourceRuntime.freshUntil.Equal(refreshed.Sources[0].FreshUntil) {
		t.Fatalf("source freshness = %s, want %s", sourceRuntime.freshUntil, refreshed.Sources[0].FreshUntil)
	}
}

type blockingRuntimeRegistry struct {
	*runtimeRegistryFake
	started chan struct{}
	release chan struct{}
}

func (f *blockingRuntimeRegistry) ActiveReleaseState(ctx context.Context) (onboarding.ActiveReleaseState, bool, error) {
	select {
	case <-f.started:
	default:
		close(f.started)
	}
	select {
	case <-f.release:
		return f.runtimeRegistryFake.ActiveReleaseState(ctx)
	case <-ctx.Done():
		return onboarding.ActiveReleaseState{}, false, ctx.Err()
	}
}

func TestSourceReleaseRuntimeDoesNotSerializeRequestsBehindRefresh(t *testing.T) {
	now := time.Now().UTC()
	release := runtimeTestRelease(t, "release-one", "belastingdienst", "offer-one", now)
	base := &runtimeRegistryFake{active: release.ID, releases: map[string]onboarding.SourceRelease{release.ID: release}}
	runtime := &sourceReleaseRuntime{registry: base, baseConfig: config{}, refreshInterval: time.Second}
	first, err := runtime.current(context.Background(), now)
	if err != nil {
		t.Fatal(err)
	}

	blocking := &blockingRuntimeRegistry{runtimeRegistryFake: base, started: make(chan struct{}), release: make(chan struct{})}
	runtime.registry = blocking
	requestCtx, cancel := context.WithCancel(context.Background())
	cancel()
	returned := make(chan *releaseRuntimeSnapshot, 1)
	go func() {
		snapshot, _ := runtime.current(requestCtx, now.Add(2*time.Second))
		returned <- snapshot
	}()
	select {
	case snapshot := <-returned:
		if snapshot != first {
			t.Fatal("request did not retain the previous snapshot during refresh")
		}
	case <-time.After(250 * time.Millisecond):
		t.Fatal("request blocked behind Source Registry refresh")
	}
	select {
	case <-blocking.started:
	case <-time.After(time.Second):
		t.Fatal("background refresh did not start")
	}
	close(blocking.release)
	waitForRuntimeRefresh(t, runtime)
}

type racingRuntimeRegistry struct {
	pointer onboarding.SourceRelease
	loaded  onboarding.SourceRelease
}

func (f racingRuntimeRegistry) ActiveReleaseState(context.Context) (onboarding.ActiveReleaseState, bool, error) {
	return runtimeReleaseState(f.pointer), true, nil
}

func runtimeReleaseState(release onboarding.SourceRelease) onboarding.ActiveReleaseState {
	state := onboarding.ActiveReleaseState{ReleaseID: release.ID, Sources: make([]onboarding.ReleaseSourceLifecycle, len(release.Sources))}
	for index, source := range release.Sources {
		state.Sources[index] = onboarding.ReleaseSourceLifecycle{
			SourceID: source.SourceID, CheckedAt: source.CheckedAt, ExpiresAt: source.ExpiresAt,
			FreshUntil: source.FreshUntil, StaleUntil: source.StaleUntil,
		}
	}
	return state
}

func (f racingRuntimeRegistry) ActiveRelease(context.Context) (onboarding.SourceRelease, error) {
	return f.loaded, nil
}

func TestSourceReleaseRuntimeRetainsSnapshotWhenActivePointerChangesDuringRead(t *testing.T) {
	now := time.Now().UTC()
	first := runtimeTestRelease(t, "release-one", "belastingdienst", "offer-one", now)
	second := runtimeTestRelease(t, "release-two", "rvig", "offer-two", now.Add(time.Minute))
	runtime := &sourceReleaseRuntime{
		registry:   &runtimeRegistryFake{active: first.ID, releases: map[string]onboarding.SourceRelease{first.ID: first}},
		baseConfig: config{}, refreshInterval: time.Second,
	}
	loaded, err := runtime.current(context.Background(), now)
	if err != nil {
		t.Fatal(err)
	}
	runtime.registry = racingRuntimeRegistry{pointer: second, loaded: first}
	retained, err := runtime.current(context.Background(), now.Add(2*time.Second))
	if err != nil || retained != loaded {
		t.Fatalf("pointer race did not retain snapshot: retained=%p err=%v", retained, err)
	}
	waitForRuntimeRefresh(t, runtime)
	if runtime.lastErr == nil || !strings.Contains(runtime.lastErr.Error(), "changed while loading") {
		t.Fatalf("pointer race was not recorded for retry: %v", runtime.lastErr)
	}
}

func waitForRuntimeRelease(t *testing.T, runtime *sourceReleaseRuntime, releaseID string) *releaseRuntimeSnapshot {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		runtime.mu.Lock()
		snapshot, refreshing := runtime.snapshot, runtime.refreshing
		runtime.mu.Unlock()
		if !refreshing && snapshot != nil && snapshot.releaseID == releaseID {
			return snapshot
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("runtime did not activate release %q", releaseID)
	return nil
}

func waitForRuntimeRefresh(t *testing.T, runtime *sourceReleaseRuntime) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		runtime.mu.Lock()
		refreshing := runtime.refreshing
		runtime.mu.Unlock()
		if !refreshing {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("runtime refresh did not complete")
}

func runtimeTestRelease(t *testing.T, releaseID, sourceID, offerID string, now time.Time) onboarding.SourceRelease {
	t.Helper()
	metadataBody := []byte(`{"display":[]}`)
	digest := sha256.Sum256(metadataBody)
	integrity := "sha256-" + base64.StdEncoding.EncodeToString(digest[:])
	offer := sourceOffer{ID: offerID, Label: offerID, Parameters: map[string]any{}}
	definition := sourceAttestationDefinition{
		TypeID: "example", TypeVersion: "1.0", Offers: []sourceOffer{offer},
		GraphQL:        sourceGraphQL{Endpoint: "https://source.example/graphql", Document: "query Example($bsn: String!) { example(bsn: $bsn) { value } }", SubjectVariable: "bsn", ResultPointer: "/data/example"},
		MappingProfile: "gbo-simple-v1", Display: testDisplay("Example"),
		Claims: testClaims(map[string]mappingRule{"value": {Pointer: "/value", Datatype: "string"}}),
	}
	activation := &sourceActivation{
		SchemaVersion: registrySnapshotSchemaVersion, Source: sourceRegistration{
			SourceID: sourceID, SourceOIN: "99999999900000000200", Name: sourceID,
			MetadataEndpoint: sourceMetadataEndpoint{Transport: sourceTransportUnsecured, Endpoint: "https://metadata.example"},
			DataAccess:       sourceDataAccess{Transport: sourceTransportUnsecured},
		},
		MetadataURL: "https://metadata.example", MetadataVersion: "1.0",
		MetadataPayloadDigest: strings.Repeat("a", 64), CheckedAt: now,
		ExpiresAt: now.Add(2 * time.Hour), FreshUntil: now.Add(15 * time.Minute), StaleUntil: now.Add(time.Hour),
		Types: []activatedType{{
			TypeID: "example", TypeVersion: "1.0", VCT: "https://adapter.example/types/" + sourceID + "/example/v1.0",
			VCTIntegrity: integrity, Offers: []sourceOffer{offer}, Definition: definition,
		}},
	}
	snapshot, err := registrySnapshotFromActivation(activation)
	if err != nil {
		t.Fatal(err)
	}
	snapshotBody, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	offers, err := json.Marshal([]publicIssuanceOffer{{
		Key: offerID, Label: offerID, AttestationType: activation.Types[0].VCT,
		SourceID: sourceID, SourceOIN: activation.Source.SourceOIN, TypeID: "example", Parameters: map[string]any{},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return onboarding.SourceRelease{
		ID: releaseID, Digest: strings.Repeat("d", 64), MaterializationDigest: strings.Repeat("e", 64), CreatedAt: now,
		Offers: offers,
		Sources: []onboarding.ReleaseSource{{
			SourceID: sourceID, MetadataVersion: "1.0", MetadataPayloadDigest: strings.Repeat("a", 64),
			DeploymentDigest: strings.Repeat("b", 64), CheckedAt: now, ExpiresAt: activation.ExpiresAt,
			FreshUntil: activation.FreshUntil, StaleUntil: activation.StaleUntil, Snapshot: snapshotBody,
			CertificateSet: onboarding.PublicCertificateSet{ID: sourceID, Certificates: []onboarding.PublicCertificate{{
				Role: "issuer", Subject: "CN=test", SHA256: strings.Repeat("c", 64), NotAfter: now.AddDate(1, 0, 0),
			}}},
			TypeMetadata: []onboarding.TypeMetadata{{
				VCT: activation.Types[0].VCT, Version: "1.0", Integrity: integrity,
				MediaType: "application/json", Bytes: metadataBody,
			}},
		}},
	}
}

// A1: a source or type the active release does not know is a configuration
// out of step with the issuer, not a person without data: 503, and the
// source is not asked.
func TestSourceReleaseRuntimeAnswersUnknownSourceOrTypeAsUnavailable(t *testing.T) {
	release := runtimeTestRelease(t, "release-one", "belastingdienst", "offer-one", time.Now())
	registry := &runtimeRegistryFake{active: release.ID, releases: map[string]onboarding.SourceRelease{release.ID: release}}
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		t.Errorf("the source was asked: %s", r.URL)
		return nil, errors.New("unexpected source call")
	})}
	mux := newSourceReleaseRuntimeMux(context.Background(), config{}, client, registry, nil)
	for _, path := range []string{"/attestations/rvig/example", "/attestations/belastingdienst/unknown"} {
		recorder := httptest.NewRecorder()
		mux.ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"subject":{"bsn":"123456789"}}`)))
		if recorder.Code != http.StatusServiceUnavailable {
			t.Errorf("%s: status = %d, want 503", path, recorder.Code)
		}
	}
}

// The offer list leaves out only the offers of a source past its grace
// (REQ-66 in the GBO Technisch Ontwerp); the other sources stay listed.
func TestOfferListLeavesOutOnlySourcesPastGrace(t *testing.T) {
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	// A was checked earlier than B, so A's grace ends first.
	release := twoSourceRelease(t, now.Add(-30*time.Minute), now)
	graceA := release.Sources[0].StaleUntil
	graceB := release.Sources[1].StaleUntil
	snapshot, err := buildReleaseRuntimeSnapshot(config{}, release)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("every source in grace lists every offer", func(t *testing.T) {
		assertOffers(t, snapshot, now, "offer-a", "offer-b")
	})
	t.Run("a stale source within grace stays listed", func(t *testing.T) {
		// Past A's freshness, before its grace ends.
		assertOffers(t, snapshot, release.Sources[0].FreshUntil.Add(time.Minute), "offer-a", "offer-b")
	})
	t.Run("a source past grace leaves the list", func(t *testing.T) {
		assertOffers(t, snapshot, graceA.Add(time.Minute), "offer-b")
	})
	t.Run("every source past grace answers unavailable", func(t *testing.T) {
		if body, ok := snapshot.offersAt(graceB.Add(time.Minute)); ok {
			t.Fatalf("offersAt() = %s, want unavailable", body)
		}
	})
}

func TestOfferListTakesBackASourceWhoseLifecycleIsExtendedInPlace(t *testing.T) {
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	release := twoSourceRelease(t, now.Add(-30*time.Minute), now)
	registry := &runtimeRegistryFake{active: release.ID, releases: map[string]onboarding.SourceRelease{release.ID: release}}
	runtime := &sourceReleaseRuntime{registry: registry, baseConfig: config{}, refreshInterval: time.Second}
	first, err := runtime.current(context.Background(), now)
	if err != nil {
		t.Fatal(err)
	}
	later := release.Sources[0].StaleUntil.Add(time.Minute)
	assertOffers(t, first, later, "offer-b")

	// The registry extends A's lifecycle in place: same release, no rebuild.
	// This covers the runtime's lifecycle path only; whether a 304 at the
	// source reaches it, or creates a new release, is up to the registry.
	extended := release
	extended.Sources = append([]onboarding.ReleaseSource(nil), release.Sources...)
	extended.Sources[0].CheckedAt = later
	extended.Sources[0].ExpiresAt = later.Add(2 * time.Hour)
	extended.Sources[0].FreshUntil = later.Add(15 * time.Minute)
	extended.Sources[0].StaleUntil = later.Add(time.Hour)
	registry.mu.Lock()
	registry.releases[release.ID] = extended
	registry.mu.Unlock()
	if _, err := runtime.current(context.Background(), now.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	waitForRuntimeRefresh(t, runtime)
	runtime.mu.Lock()
	refreshed := runtime.snapshot
	runtime.mu.Unlock()
	if refreshed.releaseID != release.ID {
		t.Fatalf("release = %s, want %s", refreshed.releaseID, release.ID)
	}
	assertOffers(t, refreshed, later, "offer-a", "offer-b")
}

func TestOfferListChecksGraceAfterAColdStartLoad(t *testing.T) {
	// A's grace ends a moment from now, while the first release is loading.
	start := time.Now().UTC()
	release := twoSourceRelease(t, start.Add(-time.Hour+50*time.Millisecond), start)
	graceA := release.Sources[0].StaleUntil
	registry := &blockingRuntimeRegistry{
		runtimeRegistryFake: &runtimeRegistryFake{active: release.ID, releases: map[string]onboarding.SourceRelease{release.ID: release}},
		started:             make(chan struct{}), release: make(chan struct{}),
	}
	mux := newSourceReleaseRuntimeMux(context.Background(), config{}, http.DefaultClient, registry, nil)
	recorder := httptest.NewRecorder()
	served := make(chan struct{})
	go func() {
		mux.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/eudi-offers.json", nil))
		close(served)
	}()
	select {
	case <-registry.started:
	case <-time.After(time.Second):
		t.Fatal("cold start did not load the release")
	}
	time.Sleep(time.Until(graceA) + 10*time.Millisecond)
	close(registry.release)
	select {
	case <-served:
	case <-time.After(time.Second):
		t.Fatal("offer list did not answer")
	}
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", recorder.Code)
	}
	var offers []publicIssuanceOffer
	if err := json.Unmarshal(recorder.Body.Bytes(), &offers); err != nil {
		t.Fatal(err)
	}
	if len(offers) != 1 || offers[0].Key != "offer-b" {
		t.Fatalf("offers = %s, want only offer-b", recorder.Body.String())
	}
}

// twoSourceRelease builds one release with source a, checked at checkedA,
// and source b, checked at checkedB.
func twoSourceRelease(t *testing.T, checkedA, checkedB time.Time) onboarding.SourceRelease {
	t.Helper()
	a := runtimeTestRelease(t, "release-ab", "a", "offer-a", checkedA)
	b := runtimeTestRelease(t, "release-ab", "b", "offer-b", checkedB)
	var offersA, offersB []json.RawMessage
	if err := json.Unmarshal(a.Offers, &offersA); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b.Offers, &offersB); err != nil {
		t.Fatal(err)
	}
	offers, err := json.Marshal(append(offersA, offersB...))
	if err != nil {
		t.Fatal(err)
	}
	a.Offers = offers
	a.Sources = append(a.Sources, b.Sources...)
	return a
}

func assertOffers(t *testing.T, snapshot *releaseRuntimeSnapshot, at time.Time, want ...string) {
	t.Helper()
	body, ok := snapshot.offersAt(at)
	if !ok {
		t.Fatalf("offersAt(%s) unavailable, want %v", at, want)
	}
	var offers []publicIssuanceOffer
	if err := json.Unmarshal(body, &offers); err != nil {
		t.Fatal(err)
	}
	got := make([]string, 0, len(offers))
	for _, offer := range offers {
		got = append(got, offer.Key)
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("offersAt(%s) = %v, want %v", at, got, want)
	}
}
