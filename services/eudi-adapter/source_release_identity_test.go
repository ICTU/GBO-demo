package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"gbo-demo/source-registry/onboarding"
	"gbo-demo/source-registry/postgresregistry"
)

// identityFixture reconciles one source with two attestation types against a
// PostgreSQL registry, as the reconciler does with auto-promote.
type identityFixture struct {
	store        *postgresregistry.Store
	backend      *registryActivationBackend
	registration sourceRegistration
	certificates certificateArtifacts
	start        time.Time
}

func newIdentityFixture(t *testing.T) identityFixture {
	t.Helper()
	store := openAdapterTestStore(t)
	start := time.Now().UTC().Truncate(time.Second)
	registration := sourceRegistration{
		SourceID: "demo", SourceOIN: "99999999900000000200", Name: "Demo",
		MetadataEndpoint: sourceMetadataEndpoint{Transport: sourceTransportUnsecured, Endpoint: "https://source.example/metadata"},
		DataAccess:       sourceDataAccess{Transport: sourceTransportUnsecured},
	}
	secrets := t.TempDir()
	writeTestDevelopmentCAs(t, secrets, start)
	provider := newDevelopmentCAProvider(secrets, "https://issuer.example")
	provider.now = func() time.Time { return start }
	certificates, err := provider.Provision(registration)
	if err != nil {
		t.Fatal(err)
	}
	return identityFixture{
		store: store, backend: newRegistryActivationBackend(context.Background(), store),
		registration: registration, certificates: certificates, start: start,
	}
}

// fetched is a round in which the source answered 200 with its document.
func (f identityFixture) fetched(t *testing.T, version, label string, after time.Duration) *sourceActivation {
	t.Helper()
	document := withASI(t, unsecuredDocument(t))
	document["version"] = version
	attestations := eudiOf(document)["attestations"].([]any)
	first := attestations[0].(map[string]any)
	first["offers"].([]any)[0].(map[string]any)["label"] = label
	// A second type whose vct sorts before the first: the registry returns
	// Type Metadata by vct, the document has it in the order of the source.
	raw, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	var second map[string]any
	if err := json.Unmarshal([]byte(strings.ReplaceAll(string(raw), `"id":"`, `"id":"second_`)), &second); err != nil {
		t.Fatal(err)
	}
	second["type_id"] = "aaa"
	eudiOf(document)["attestations"] = append(attestations, second)
	raw, err = json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(strings.ReplaceAll(string(raw), sourceURLPlaceholder, "https://source.example"))
	// The registry stores this constant without the escape.
	const constant, escaped = `"const":"NL"`, `"const":"\u004eL"`
	if !strings.Contains(string(payload), constant) {
		t.Fatal("the document has no constant to escape")
	}
	payload = []byte(strings.Replace(string(payload), constant, escaped, 1))
	validated, err := validateSourcePayload(f.registration, payload, f.registration.MetadataEndpoint.Endpoint, testSchemaPath, "https://issuer.example", f.start.Add(after))
	if err != nil {
		t.Fatal(err)
	}
	validated.MetadataETag = testETag(after)
	activation, err := f.backend.Activate(validated, f.certificates)
	if err != nil {
		t.Fatal(err)
	}
	return activation
}

// testETag is another one in every round: a source may change it without
// changing its document, for example after a restart.
func testETag(after time.Duration) string { return `"` + after.String() + `"` }

// notModified is a round in which the source answered 304.
func (f identityFixture) notModified(t *testing.T, after time.Duration) *sourceActivation {
	t.Helper()
	activation, err := f.backend.RefreshCandidate("demo", f.registration, f.registration.MetadataEndpoint.Endpoint, f.certificates, transportAuthentication{}, f.start.Add(after))
	if err != nil {
		t.Fatal(err)
	}
	return activation
}

func (f identityFixture) promote(t *testing.T, after time.Duration) string {
	t.Helper()
	result, err := onboarding.PromoteUsableSources(context.Background(), f.store, []onboarding.UsableSource{{SourceID: "demo"}}, f.start.Add(after))
	if err != nil {
		t.Fatal(err)
	}
	return result.Release.ID
}

func TestAnUnchangedSourceKeepsItsRelease(t *testing.T) {
	f := newIdentityFixture(t)
	if rollout, err := f.backend.RolloutRequired(f.fetched(t, "2.4.0", "Income", 0)); err != nil || !rollout {
		t.Fatalf("a new source: rollout required %t, %v", rollout, err)
	}
	first := f.promote(t, 0)

	for name, round := range map[string]func(*testing.T, time.Duration) *sourceActivation{
		"304": f.notModified,
		"200": func(t *testing.T, after time.Duration) *sourceActivation {
			return f.fetched(t, "2.4.0", "Income", after)
		},
	} {
		t.Run(name, func(t *testing.T) {
			for _, after := range []time.Duration{time.Minute, 2 * time.Minute} {
				activation := round(t, after)
				if rollout, err := f.backend.RolloutRequired(activation); err != nil || rollout {
					t.Fatalf("rollout required %t, %v", rollout, err)
				}
				if got := f.promote(t, after); got != first {
					t.Fatalf("release %s, want %s to stay", got, first)
				}
				state, _, err := f.store.ActiveReleaseState(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				if got := state.Sources[0].FreshUntil.Sub(f.start); state.ReleaseID != first || got != after+15*time.Minute {
					t.Fatalf("active release %s, fresh until %s after the start", state.ReleaseID, got)
				}
				stored, err := f.backend.CurrentCandidate("demo")
				if err != nil {
					t.Fatal(err)
				}
				if name == "200" && stored.MetadataETag != testETag(after) {
					t.Fatalf("the next request would send ETag %s", stored.MetadataETag)
				}
			}
		})
	}

	t.Run("changed content makes one new release", func(t *testing.T) {
		f.fetched(t, "2.5.0", "Income (changed)", 3*time.Minute)
		second := f.promote(t, 3*time.Minute)
		if second == first {
			t.Fatal("the release did not change")
		}
		f.notModified(t, 4*time.Minute)
		if again := f.promote(t, 4*time.Minute); again != second {
			t.Fatalf("release %s after %s", again, second)
		}
	})
}

// The adapter starts, or a rollback happens, long after the release was made.
// What counts then is the last check, not the one the release was made on.
func TestAReleaseLoadsWithItsCurrentFreshness(t *testing.T) {
	made := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Second)
	now := made.Add(48 * time.Hour)
	release := testReleaseWithTypes(t, t.TempDir(), made, []string{testIncome})
	source := &release.Sources[0]
	source.CheckedAt, source.FreshUntil = now, now.Add(15*time.Minute)
	source.StaleUntil, source.ExpiresAt = now.Add(75*time.Minute), now.Add(24*time.Hour)

	check := func(t *testing.T) {
		snapshot, err := buildReleaseRuntimeSnapshot(config{}, release)
		if err != nil {
			t.Fatal(err)
		}
		if len(snapshot.bindings) != 1 {
			t.Fatalf("%d bindings", len(snapshot.bindings))
		}
		for _, binding := range snapshot.bindings {
			metadata, err := binding.runtime.current(now)
			if err != nil || metadata.CacheState != "fresh" {
				t.Fatalf("metadata %+v, %v", metadata, err)
			}
			if _, err := binding.runtime.current(now.Add(2 * time.Hour)); err == nil {
				t.Fatal("served past the grace of the last check")
			}
		}
	}
	t.Run("a new release", check)

	// Earlier versions stored the check times in the snapshot as well.
	var snapshot map[string]any
	if err := json.Unmarshal(source.Snapshot, &snapshot); err != nil {
		t.Fatal(err)
	}
	snapshot["checked_at"], snapshot["fresh_until"], snapshot["stale_until"] = made, made.Add(15*time.Minute), made.Add(75*time.Minute)
	body, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	source.Snapshot = body
	t.Run("a release of an earlier version", check)
}
