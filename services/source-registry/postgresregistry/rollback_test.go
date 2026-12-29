package postgresregistry

import (
	"context"
	"testing"
	"time"

	"gbo-demo/source-registry/onboarding"
)

// rollbackFixture is a registry of two sources, a and b. Each round promotes
// what a reconcile run would: the candidates given.
type rollbackFixture struct {
	store *Store
	start time.Time
}

func newRollbackFixture(t *testing.T) rollbackFixture {
	return rollbackFixture{store: openTestStore(t), start: time.Now().UTC().Truncate(time.Second)}
}

// source is a candidate of a source checked at a time after the start.
// Everything but its offer and that time stays the same between rounds.
func (f rollbackFixture) source(id, offer string, checked time.Duration) onboarding.SourceCandidate {
	candidate := postgresTestCandidate(id, offer, f.start)
	at := f.start.Add(checked)
	candidate.CheckedAt, candidate.FreshUntil, candidate.StaleUntil = at, at.Add(15*time.Minute), at.Add(75*time.Minute)
	candidate.ExpiresAt = f.start.Add(30 * 24 * time.Hour)
	return candidate
}

func (f rollbackFixture) promote(t *testing.T, candidates ...onboarding.SourceCandidate) (string, bool) {
	t.Helper()
	release, err := onboarding.NewSourceRelease(f.start, candidates)
	if err != nil {
		t.Fatal(err)
	}
	activated, err := f.store.Promote(context.Background(), release)
	if err != nil {
		t.Fatal(err)
	}
	return release.ID, activated
}

func (f rollbackFixture) activate(t *testing.T, releaseID string) {
	t.Helper()
	if err := f.store.ActivateRelease(context.Background(), releaseID); err != nil {
		t.Fatal(err)
	}
}

func (f rollbackFixture) active(t *testing.T) onboarding.ActiveReleaseState {
	t.Helper()
	state, found, err := f.store.ActiveReleaseState(context.Background())
	if err != nil || !found {
		t.Fatalf("active release state: found=%t, err=%v", found, err)
	}
	return state
}

func (f rollbackFixture) assertActive(t *testing.T, want, when string) {
	t.Helper()
	if got := f.active(t).ReleaseID; got != want {
		t.Fatalf("%s: active release %s, want %s", when, got, want)
	}
}

func TestAReturningSourceComesBackIntoTheActiveRelease(t *testing.T) {
	f := newRollbackFixture(t)
	both, _ := f.promote(t, f.source("a", "a1", 0), f.source("b", "b1", 0))
	without, _ := f.promote(t, f.source("b", "b1", 2*time.Hour))
	f.assertActive(t, without, "a dropped out")

	again, activated := f.promote(t, f.source("a", "a1", 3*time.Hour), f.source("b", "b1", 3*time.Hour))
	if again != both || !activated {
		t.Fatalf("the unchanged sources made release %s, activated %t; want %s", again, activated, both)
	}
	f.assertActive(t, both, "a returned")
}

func TestARollbackLastsUntilTheReconcilerWantsAnotherRelease(t *testing.T) {
	// Each case rolls back from the second release to the first.
	setup := func(t *testing.T) (f rollbackFixture, first, second string) {
		f = newRollbackFixture(t)
		first, _ = f.promote(t, f.source("a", "a1", 0), f.source("b", "b1", 0))
		second, _ = f.promote(t, f.source("a", "a2", time.Minute), f.source("b", "b1", time.Minute))
		f.activate(t, first)
		return f, first, second
	}

	t.Run("unchanged sources", func(t *testing.T) {
		f, first, second := setup(t)
		for round := 2 * time.Minute; round < 5*time.Minute; round += time.Minute {
			if wanted, activated := f.promote(t, f.source("a", "a2", round), f.source("b", "b1", round)); wanted != second || activated {
				t.Fatalf("round wanted %s, activated %t", wanted, activated)
			}
			f.assertActive(t, first, "after a round")
		}
	})

	t.Run("new content", func(t *testing.T) {
		f, _, _ := setup(t)
		third, _ := f.promote(t, f.source("a", "a3", 2*time.Minute), f.source("b", "b1", 2*time.Minute))
		f.assertActive(t, third, "new content")
	})

	t.Run("a source drops out and returns", func(t *testing.T) {
		f, _, second := setup(t)
		without, _ := f.promote(t, f.source("a", "a2", 2*time.Hour))
		f.assertActive(t, without, "b dropped out")
		f.promote(t, f.source("a", "a2", 3*time.Hour), f.source("b", "b1", 3*time.Hour))
		f.assertActive(t, second, "b returned")
	})

	t.Run("rolled back twice", func(t *testing.T) {
		f, first, second := setup(t)
		f.activate(t, second)
		third, _ := f.promote(t, f.source("a", "a3", 2*time.Minute), f.source("b", "b1", 2*time.Minute))
		f.activate(t, second)
		f.activate(t, first)
		if wanted, activated := f.promote(t, f.source("a", "a3", 3*time.Minute), f.source("b", "b1", 3*time.Minute)); wanted != third || activated {
			t.Fatalf("round wanted %s, activated %t", wanted, activated)
		}
		f.assertActive(t, first, "after a round")
	})

	t.Run("the operator goes forward again", func(t *testing.T) {
		f, _, second := setup(t)
		f.activate(t, second)
		without, _ := f.promote(t, f.source("a", "a2", 2*time.Hour))
		f.assertActive(t, without, "b dropped out")
		f.promote(t, f.source("a", "a2", 3*time.Hour), f.source("b", "b1", 3*time.Hour))
		f.assertActive(t, second, "b returned")
	})
}

// An earlier version moves the pointer and knows nothing of the rollback. Back
// on this version, the release the reconciler wants must become active again.
func TestARollbackEndsWhenAnEarlierVersionMovesThePointer(t *testing.T) {
	f := newRollbackFixture(t)
	first, _ := f.promote(t, f.source("a", "a1", 0))
	second, _ := f.promote(t, f.source("a", "a2", time.Minute))
	other, _ := f.promote(t, f.source("a", "a3", 2*time.Minute))
	f.promote(t, f.source("a", "a2", 3*time.Minute))
	f.activate(t, first)
	if _, err := f.store.pool.Exec(context.Background(), `UPDATE active_source_release SET release_id = $1`, other); err != nil {
		t.Fatal(err)
	}

	f.promote(t, f.source("a", "a2", 4*time.Minute))
	f.assertActive(t, second, "after a round")
}

func TestARolledBackReleaseStaysFresh(t *testing.T) {
	f := newRollbackFixture(t)
	expiring := f.source("b", "b1", 0)
	expiring.ExpiresAt = f.start.Add(4 * time.Hour)
	first, _ := f.promote(t, f.source("a", "a1", 0), expiring, f.source("c", "c1", 0))
	f.promote(t, f.source("a", "a2", time.Minute), f.source("b", "b2", time.Minute), f.source("c", "c1", time.Minute))
	f.activate(t, first)

	// Two rounds in which c cannot be reached, so its candidate stays as it
	// was. The first version of b expires between them.
	for _, round := range []time.Duration{3 * time.Hour, 5 * time.Hour} {
		f.promote(t, f.source("a", "a2", round), f.source("b", "b2", round), f.source("c", "c1", time.Minute))
	}

	f.assertActive(t, first, "after the rounds")
	for index, want := range []time.Duration{
		5*time.Hour + 75*time.Minute,
		4 * time.Hour,
		76 * time.Minute,
	} {
		source := f.active(t).Sources[index]
		if got := source.StaleUntil.Sub(f.start); got != want {
			t.Errorf("source %s is usable until %s after the start, want %s", source.SourceID, got, want)
		}
		if source.FreshUntil.After(source.StaleUntil) {
			t.Errorf("source %s is fresh until %s, after its grace", source.SourceID, source.FreshUntil)
		}
	}
	release, err := f.store.ActiveRelease(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := release.Validate(); err != nil {
		t.Fatalf("the rolled back release no longer matches its ID: %v", err)
	}
}
