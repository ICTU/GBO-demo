package uses

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

const deliveryURI = "https://logboek.belastingdienst.nl/verwerkingsactiviteiten/bd-levering-onder-toestemming/v1"

type fakeActivities map[string]Activity

func (f fakeActivities) Lookup(_ context.Context, uri string) (Activity, error) {
	if activity, ok := f[uri]; ok {
		return activity, nil
	}
	return Activity{}, ErrUnknownActivity
}

type downActivities struct{}

func (downActivities) Lookup(context.Context, string) (Activity, error) {
	return Activity{}, errors.New("connection refused")
}

func deliveryService(activities Activities) Service {
	at := time.Date(2026, 11, 19, 9, 0, 0, 0, time.UTC)
	return Service{
		Sources: readSources,
		Index: fakeIndex{registrations: map[string][]Registration{
			"c-1": {{LogbookID: bdComponent, TraceID: "a", RegisteredAt: at}},
		}},
		Logbooks: fakeLogbooks{records: map[string][]Record{
			"a": {{StartTime: at, ActivityURI: deliveryURI, Organisation: "Belastingdienst"}},
		}},
		Activities: activities,
	}
}

func TestTheDeliveryActivityOfAUseIsDescribed(t *testing.T) {
	service := deliveryService(fakeActivities{deliveryURI: {ID: "bd-levering-onder-toestemming", Version: "v1", Name: "Levering", Verantwoordelijke: "Belastingdienst"}})
	use := service.For(context.Background(), "c-1", "x").Uses[0]
	if slices.Contains(use.Notices, NoticeActivityUnavailable) {
		t.Fatalf("notices = %v", use.Notices)
	}
	if len(use.Activities) != 1 {
		t.Fatalf("activities = %+v", use.Activities)
	}
	got := use.Activities[0]
	if got.Role != RoleSource || got.Organisation != "Belastingdienst" || got.URI != deliveryURI || got.Name != "Levering" {
		t.Errorf("activity = %+v", got)
	}
}

// D2: a use whose activities cannot be described is still a use, with a
// notice, and keeps the URI it could not describe.
func TestAnUndescribedActivityKeepsTheUseWithANotice(t *testing.T) {
	for name, activities := range map[string]Activities{
		"unknown URI":       fakeActivities{},
		"registers down":    downActivities{},
		"no registers read": nil,
	} {
		t.Run(name, func(t *testing.T) {
			report := deliveryService(activities).For(context.Background(), "c-1", "x")
			if len(report.Uses) != 1 {
				t.Fatalf("uses = %+v", report.Uses)
			}
			use := report.Uses[0]
			if !slices.Contains(use.Notices, NoticeActivityUnavailable) {
				t.Errorf("notices = %v", use.Notices)
			}
			if len(use.Activities) != 1 || use.Activities[0].URI != deliveryURI || use.Activities[0].Name != "" {
				t.Errorf("activities = %+v", use.Activities)
			}
			if !slices.Equal(report.UndescribedActivities, []string{deliveryURI}) {
				t.Errorf("undescribed = %v", report.UndescribedActivities)
			}
		})
	}
}

func TestARecordWithoutAnActivityGetsTheNotice(t *testing.T) {
	service := deliveryService(fakeActivities{})
	service.Logbooks = fakeLogbooks{records: map[string][]Record{"a": {{StartTime: time.Now()}}}}
	use := service.For(context.Background(), "c-1", "x").Uses[0]
	if len(use.Activities) != 0 || !slices.Contains(use.Notices, NoticeActivityUnavailable) {
		t.Fatalf("use = %+v", use)
	}
}

// slowActivities describes every URI, each after delay, unless the caller
// gives up first.
type slowActivities struct {
	delay time.Duration
	asked *atomic.Int32
}

func (s slowActivities) Lookup(ctx context.Context, uri string) (Activity, error) {
	s.asked.Add(1)
	select {
	case <-time.After(s.delay):
		return Activity{Name: "beschreven"}, nil
	case <-ctx.Done():
		return Activity{}, ctx.Err()
	}
}

// A slow register cannot hold the uses back: descriptions get one deadline
// for the whole answer, and what is not described by then gets the notice.
func TestASlowRegisterDoesNotHoldTheUsesBack(t *testing.T) {
	service := deliveryService(slowActivities{delay: 2 * time.Second, asked: &atomic.Int32{}})
	service.Chain = fakeChain{records: map[string][]ChainRecord{"a": hbvChain}}
	service.DescribeTimeout = 200 * time.Millisecond

	start := time.Now()
	report := service.For(context.Background(), "c-1", "99999999900000000300")
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("the uses took %v", elapsed)
	}
	if len(report.Uses) != 1 || !slices.Contains(report.Uses[0].Notices, NoticeActivityUnavailable) {
		t.Fatalf("uses = %+v", report.Uses)
	}
	if len(report.Uses[0].Activities) != 4 {
		t.Fatalf("activities = %+v", report.Uses[0].Activities)
	}
}

// Descriptions are asked at once, not one after another.
func TestActivitiesAreDescribedInParallel(t *testing.T) {
	asked := &atomic.Int32{}
	service := deliveryService(slowActivities{delay: 300 * time.Millisecond, asked: asked})
	service.Chain = fakeChain{records: map[string][]ChainRecord{"a": hbvChain}}
	service.DescribeTimeout = 2 * time.Second

	start := time.Now()
	use := service.For(context.Background(), "c-1", "99999999900000000300").Uses[0]
	if elapsed := time.Since(start); elapsed > 900*time.Millisecond {
		t.Fatalf("four descriptions took %v", elapsed)
	}
	if len(use.Notices) != 0 || use.Activities[0].Name != "beschreven" {
		t.Fatalf("use = %+v", use)
	}
	if asked.Load() != 4 {
		t.Errorf("asked %d times for four URIs", asked.Load())
	}
}
