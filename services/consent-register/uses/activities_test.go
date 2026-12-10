package uses

import (
	"context"
	"slices"
	"testing"
	"time"
)

const deliveryURI = "https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten/bd-levering-onder-toestemming/v1"

type fakeActivities map[string]Activity

func (f fakeActivities) Lookup(uri string) (Activity, bool) {
	activity, ok := f[uri]
	return activity, ok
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
		"unknown URI":      fakeActivities{},
		"no register read": nil,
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

// One deadline holds for the whole answer: a source that does not answer
// cannot hold the uses past it, even within its own ReadTimeout. The slow
// source gets source_unavailable; the other source's use is shown and
// described.
func TestTheAnswerDeadlineCutsOffASlowSource(t *testing.T) {
	at := time.Date(2026, 11, 19, 9, 0, 0, 0, time.UTC)
	service := deliveryService(fakeActivities{deliveryURI: {Name: "Levering"}})
	service.Index = fakeIndex{registrations: map[string][]Registration{"c-1": {
		{LogbookID: bdComponent, TraceID: "a", RegisteredAt: at},
		{LogbookID: lvgComponent, TraceID: "b", RegisteredAt: at},
	}}}
	service.Logbooks = fakeLogbooks{
		records: map[string][]Record{"a": {{StartTime: at, ActivityURI: deliveryURI, Organisation: "Belastingdienst"}}},
		slow:    map[string]bool{lvgComponent: true},
	}
	service.ReadTimeout = 10 * time.Second
	service.AnswerTimeout = 300 * time.Millisecond

	start := time.Now()
	report := service.For(context.Background(), "c-1", "99999999900000000300")
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("the answer took %v", elapsed)
	}
	if len(report.Uses) != 1 || report.Uses[0].Activities[0].Name != "Levering" || len(report.Uses[0].Notices) != 0 {
		t.Fatalf("uses = %+v", report.Uses)
	}
	if len(report.Notices) != 1 || report.Notices[0].Kind != NoticeSourceUnavailable || report.Notices[0].Source != "Landelijke Voorziening Gebouwen" {
		t.Fatalf("notices = %+v", report.Notices)
	}
}
