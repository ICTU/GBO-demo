package onboarding

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"
)

// These cases cover the isolation of promotion in REQ-66 of the GBO
// Technisch Ontwerp: a source that fails stays out of the new release, or
// goes in on its previous version while that version is in grace, and the
// other sources are promoted.
func TestPromotionIsolatesFailingSources(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)

	t.Run("a stale source goes in on its previous version and stays stale", func(t *testing.T) {
		registry := newMemoryRegistry()
		previousA := registryTestCandidate("a", "a-offer", now.Add(-30*time.Minute))
		putCandidates(t, registry, previousA, registryTestCandidate("b", "b-offer-v1", now.Add(-30*time.Minute)))
		promoteRun(t, registry, now.Add(-30*time.Minute), activeResult("a"), activeResult("b"))
		putCandidates(t, registry, registryTestCandidate("b", "b-offer-v2", now))
		// The reconcile run records the stale status before promotion.
		if err := registry.PutStatus(ctx, Status{SourceID: "a", State: StateStale}); err != nil {
			t.Fatal(err)
		}

		result, err := PromoteUsableSources(ctx, registry, runReport(now, staleResult("a"), rolloutResult("b")).Usable(), now)
		if err != nil || !result.Activated {
			t.Fatalf("promotion = %+v, err = %v", result, err)
		}
		if got := releaseOffers(t, registry); !slices.Equal(got, []string{"a-offer", "b-offer-v2"}) {
			t.Fatalf("release offers = %v, want the previous a and the new b", got)
		}
		if registry.statuses["a"].State != StateStale {
			t.Fatalf("status of a = %s, want it to stay stale", registry.statuses["a"].State)
		}
		if registry.statuses["b"].State != StateActive {
			t.Fatalf("status of b = %s, want active", registry.statuses["b"].State)
		}
	})

	t.Run("a source that never succeeded stays out", func(t *testing.T) {
		registry := newMemoryRegistry()
		putCandidates(t, registry, registryTestCandidate("b", "b-offer", now))

		result, err := PromoteUsableSources(ctx, registry, runReport(now, blockedResult("a"), rolloutResult("b")).Usable(), now)
		if err != nil || !result.Activated {
			t.Fatalf("promotion = %+v, err = %v", result, err)
		}
		if got := releaseSources(t, registry); !slices.Equal(got, []string{"b"}) {
			t.Fatalf("release sources = %v, want only b", got)
		}
	})

	t.Run("a source past its grace leaves the release", func(t *testing.T) {
		registry := newMemoryRegistry()
		putCandidates(t, registry, registryTestCandidate("a", "a-offer", now.Add(-2*time.Hour)), registryTestCandidate("b", "b-offer", now.Add(-2*time.Hour)))
		promoteRun(t, registry, now.Add(-2*time.Hour), activeResult("a"), activeResult("b"))
		putCandidates(t, registry, registryTestCandidate("b", "b-offer", now))

		result, err := PromoteUsableSources(ctx, registry, runReport(now, blockedResult("a"), activeResult("b")).Usable(), now)
		if err != nil || !result.Activated {
			t.Fatalf("promotion = %+v, err = %v", result, err)
		}
		if got := releaseSources(t, registry); !slices.Equal(got, []string{"b"}) {
			t.Fatalf("release sources = %v, want a left out", got)
		}
	})

	t.Run("when every source fails the active release stays", func(t *testing.T) {
		registry := newMemoryRegistry()
		putCandidates(t, registry, registryTestCandidate("a", "a-offer", now.Add(-2*time.Hour)), registryTestCandidate("b", "b-offer", now.Add(-2*time.Hour)))
		before := promoteRun(t, registry, now.Add(-2*time.Hour), activeResult("a"), activeResult("b"))

		_, err := PromoteUsableSources(ctx, registry, runReport(now, blockedResult("a"), blockedResult("b")).Usable(), now)
		if !errors.Is(err, ErrNoUsableSource) {
			t.Fatalf("promotion error = %v, want ErrNoUsableSource", err)
		}
		if registry.active != before.Release.ID {
			t.Fatalf("active release = %s, want %s to stay", registry.active, before.Release.ID)
		}
	})

	t.Run("an operator rollback stays when a source fails without new content", func(t *testing.T) {
		registry := newMemoryRegistry()
		putCandidates(t, registry, registryTestCandidate("a", "a-offer", now.Add(-20*time.Minute)), registryTestCandidate("b", "b-offer-v1", now.Add(-20*time.Minute)))
		first := promoteRun(t, registry, now.Add(-20*time.Minute), activeResult("a"), activeResult("b"))
		putCandidates(t, registry, registryTestCandidate("b", "b-offer-v2", now.Add(-10*time.Minute)))
		second := promoteRun(t, registry, now.Add(-10*time.Minute), activeResult("a"), rolloutResult("b"))
		if err := registry.ActivateRelease(ctx, first.Release.ID); err != nil {
			t.Fatal(err)
		}

		result, err := PromoteUsableSources(ctx, registry, runReport(now, staleResult("a"), activeResult("b")).Usable(), now)
		if err != nil || result.Activated || result.Release.ID != second.Release.ID {
			t.Fatalf("promotion after rollback = %+v, err = %v", result, err)
		}
		if registry.active != first.Release.ID {
			t.Fatalf("active release = %s, want the rollback %s to stay", registry.active, first.Release.ID)
		}
	})

	t.Run("a blocked source leaves the release while its version is still in grace", func(t *testing.T) {
		registry := newMemoryRegistry()
		putCandidates(t, registry, registryTestCandidate("a", "a-offer", now.Add(-10*time.Minute)), registryTestCandidate("b", "b-offer", now.Add(-10*time.Minute)))
		promoteRun(t, registry, now.Add(-10*time.Minute), activeResult("a"), activeResult("b"))

		blocked := blockedResult("a")
		blocked.Status.Reason = ReasonMetadataContractMissing
		result, err := PromoteUsableSources(ctx, registry, runReport(now, blocked, activeResult("b")).Usable(), now)
		if err != nil || !result.Activated {
			t.Fatalf("promotion = %+v, err = %v", result, err)
		}
		if got := releaseSources(t, registry); !slices.Equal(got, []string{"b"}) {
			t.Fatalf("release sources = %v, want a left out", got)
		}
	})
}

func TestReportUsableTakesTheLastResultOfASource(t *testing.T) {
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	pendingWriteFailed := Result{SourceID: "a", Status: Status{SourceID: "a", State: StatePending}, Err: errors.New("record pending status")}
	got := runReport(now, pendingWriteFailed, staleResult("a"), blockedResult("b"), rolloutResult("c")).Usable()
	want := []UsableSource{{SourceID: "a", Stale: true}, {SourceID: "c"}}
	if !slices.Equal(got, want) {
		t.Fatalf("Usable() = %+v, want %+v", got, want)
	}
}

func runReport(at time.Time, results ...Result) Report {
	return Report{CheckedAt: at, Results: results}
}

func activeResult(sourceID string) Result  { return stateResult(sourceID, StateActive, nil) }
func rolloutResult(sourceID string) Result { return stateResult(sourceID, StateRolloutRequired, nil) }
func staleResult(sourceID string) Result {
	return stateResult(sourceID, StateStale, errors.New("source "+sourceID+" stale"))
}
func blockedResult(sourceID string) Result {
	return stateResult(sourceID, StateBlocked, errors.New("source "+sourceID+" blocked"))
}

func stateResult(sourceID string, state State, err error) Result {
	return Result{SourceID: sourceID, Status: Status{SourceID: sourceID, State: state}, Err: err}
}

func putCandidates(t *testing.T, registry *memoryRegistry, candidates ...SourceCandidate) {
	t.Helper()
	for _, candidate := range candidates {
		if err := registry.PutCandidate(context.Background(), candidate); err != nil {
			t.Fatal(err)
		}
	}
}

func promoteRun(t *testing.T, registry *memoryRegistry, at time.Time, results ...Result) PromotionResult {
	t.Helper()
	result, err := PromoteUsableSources(context.Background(), registry, runReport(at, results...).Usable(), at)
	if err != nil || !result.Activated {
		t.Fatalf("setup promotion = %+v, err = %v", result, err)
	}
	return result
}

func releaseSources(t *testing.T, registry *memoryRegistry) []string {
	t.Helper()
	release, err := registry.ActiveRelease(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 0, len(release.Sources))
	for _, source := range release.Sources {
		ids = append(ids, source.SourceID)
	}
	return ids
}

func releaseOffers(t *testing.T, registry *memoryRegistry) []string {
	t.Helper()
	release, err := registry.ActiveRelease(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var offers []struct {
		Key string `json:"key"`
	}
	if err := json.Unmarshal(release.Offers, &offers); err != nil {
		t.Fatal(err)
	}
	keys := make([]string, 0, len(offers))
	for _, offer := range offers {
		keys = append(keys, offer.Key)
	}
	slices.Sort(keys)
	return keys
}
