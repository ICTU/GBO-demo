package uses

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

const (
	hbvURI  = "https://logboek.hypotheek-bv.test/verwerkingsactiviteiten/hbv-inkomensgegevens-opvragen/v1"
	bdIBURI = "https://logboek.belastingdienst.nl/verwerkingsactiviteiten/bd-ib-2025/v1"
	bdPIURI = "https://logboek.belastingdienst.nl/verwerkingsactiviteiten/bd-identiteit-ontsleuteling/v1"
)

type fakeChain struct {
	records map[string][]ChainRecord // by trace ID
	err     error
	reads   *atomic.Int32
}

func (f fakeChain) Read(_ context.Context, _, traceID string) ([]ChainRecord, error) {
	if f.reads != nil {
		f.reads.Add(1)
	}
	return f.records[traceID], f.err
}

var allDescribed = fakeActivities{
	hbvURI:      {Name: "Inkomensgegevens opvragen"},
	bdIBURI:     {Name: "IB 2025"},
	bdPIURI:     {Name: "Ontsleuteling"},
	deliveryURI: {Name: "Levering"},
}

var hbvChain = []ChainRecord{
	{Role: RoleServiceProvider, Organisation: "Hypotheek-BV", ActivityURI: hbvURI},
	{Role: RoleSource, Organisation: "Belastingdienst", ActivityURI: bdPIURI},
	{Role: RoleSource, Organisation: "Belastingdienst", ActivityURI: bdIBURI},
	{Role: RoleSource, Organisation: "Belastingdienst", ActivityURI: bdIBURI},
}

func uris(activities []UseActivity) []string {
	var out []string
	for _, activity := range activities {
		out = append(out, activity.Organisation+" "+activity.Role+" "+activity.URI)
	}
	return out
}

// The service provider first, then the source's main logbook, then the
// delivery, each URI once.
func TestTheActivitiesOfAUseAreGroupedPerOrganisation(t *testing.T) {
	service := deliveryService(allDescribed)
	service.Chain = fakeChain{records: map[string][]ChainRecord{"a": hbvChain}}

	use := service.For(context.Background(), "c-1", "99999999900000000300").Uses[0]
	if len(use.Notices) != 0 {
		t.Fatalf("notices = %v", use.Notices)
	}
	want := []string{
		"Hypotheek-BV dienstverlener " + hbvURI,
		"Belastingdienst bron " + bdPIURI,
		"Belastingdienst bron " + bdIBURI,
		"Belastingdienst bron " + deliveryURI,
	}
	if got := uris(use.Activities); !slices.Equal(got, want) {
		t.Fatalf("activities =\n%v\nwant\n%v", got, want)
	}
	if use.Activities[0].Name != "Inkomensgegevens opvragen" || use.Activities[3].Name != "Levering" {
		t.Errorf("not described: %+v", use.Activities)
	}
}

// D2: an incomplete chain keeps the use and what could be read.
func TestAnIncompleteChainKeepsTheUseWithANotice(t *testing.T) {
	service := deliveryService(allDescribed)
	service.Chain = fakeChain{records: map[string][]ChainRecord{"a": hbvChain[:1]}, err: errors.New("the source logbook is down")}

	report := service.For(context.Background(), "c-1", "x")
	if len(report.Uses) != 1 {
		t.Fatalf("uses = %+v", report.Uses)
	}
	use := report.Uses[0]
	if !slices.Equal(use.Notices, []string{NoticeChainIncomplete}) {
		t.Errorf("notices = %v", use.Notices)
	}
	want := []string{"Hypotheek-BV dienstverlener " + hbvURI, "Belastingdienst bron " + deliveryURI}
	if got := uris(use.Activities); !slices.Equal(got, want) {
		t.Errorf("activities = %v", got)
	}
	if len(report.ChainErrs) != 1 {
		t.Errorf("chain errors = %v", report.ChainErrs)
	}
}

// Without a chain reader a use carries only its delivery, and that is not
// a gap to report: the chain is simply not read.
func TestWithoutAChainReaderAUseCarriesOnlyItsDelivery(t *testing.T) {
	use := deliveryService(allDescribed).For(context.Background(), "c-1", "x").Uses[0]
	if len(use.Notices) != 0 || len(use.Activities) != 1 || use.Activities[0].URI != deliveryURI {
		t.Fatalf("use = %+v", use)
	}
}

// Two records under one trace are two uses but one chain read.
func TestAChainIsReadOncePerTrace(t *testing.T) {
	at := time.Date(2026, 11, 19, 9, 0, 0, 0, time.UTC)
	reads := &atomic.Int32{}
	service := deliveryService(allDescribed)
	service.Logbooks = fakeLogbooks{records: map[string][]Record{"a": {
		{StartTime: at, ActivityURI: deliveryURI},
		{StartTime: at.Add(time.Second), ActivityURI: deliveryURI},
	}}}
	service.Chain = fakeChain{records: map[string][]ChainRecord{"a": hbvChain}, reads: reads}

	report := service.For(context.Background(), "c-1", "x")
	if len(report.Uses) != 2 || reads.Load() != 1 {
		t.Fatalf("uses %d, reads %d", len(report.Uses), reads.Load())
	}
	for _, use := range report.Uses {
		if len(use.Activities) != 4 {
			t.Errorf("activities = %v", uris(use.Activities))
		}
	}
}

// hangingChain answers only when the caller gives up.
type hangingChain struct{}

func (hangingChain) Read(ctx context.Context, _, _ string) ([]ChainRecord, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// One deadline holds for the whole answer: a chain that does not answer
// cannot hold the uses past it. The use comes back with chain_incomplete.
func TestTheAnswerDeadlineCutsOffASlowChain(t *testing.T) {
	service := deliveryService(allDescribed)
	service.Chain = hangingChain{}
	service.AnswerTimeout = 300 * time.Millisecond
	service.DescribeTimeout = 100 * time.Millisecond

	start := time.Now()
	report := service.For(context.Background(), "c-1", "99999999900000000300")
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("the answer took %v", elapsed)
	}
	if len(report.Uses) != 1 || !slices.Contains(report.Uses[0].Notices, NoticeChainIncomplete) {
		t.Fatalf("uses = %+v", report.Uses)
	}
	if got := uris(report.Uses[0].Activities); len(got) != 1 || report.Uses[0].Activities[0].Name != "Levering" {
		t.Fatalf("activities = %v", got)
	}
}
