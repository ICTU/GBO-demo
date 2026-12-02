package chain

import (
	"context"
	"errors"
	"testing"

	"consent-register/uses"
)

const (
	hbvOIN    = "99999999900000000300"
	bdLogbook = "https://logboek.belastingdienst.nl/data-processing-operations"
	hbvURI    = "https://logboek.hypotheek-bv.test/verwerkingsactiviteiten/hbv-inkomensgegevens-opvragen/v1"
	bdIBURI   = "https://logboek.belastingdienst.nl/verwerkingsactiviteiten/bd-ib-2025/v1"
	bdPIURI   = "https://logboek.belastingdienst.nl/verwerkingsactiviteiten/bd-identiteit-ontsleuteling/v1"
	trace     = "4bf92f3577b34da6a3ce929d0e0e4736"
)

// fakeLogbooks holds one answer per service provider OIN and per logbook
// ID; a logbook in down cannot be read, one in neither map is unknown.
type fakeLogbooks struct {
	providers map[string]Answer
	logbooks  map[string]Answer
	down      map[string]bool
}

func (f fakeLogbooks) ServiceProvider(_ context.Context, oin, _ string) (Answer, error) {
	if f.down[oin] {
		return Answer{}, errors.New("connection refused")
	}
	answer, ok := f.providers[oin]
	if !ok {
		return Answer{}, ErrUnknownLogbook
	}
	return answer, nil
}

func (f fakeLogbooks) Read(_ context.Context, logbookID, _ string) (Answer, error) {
	if f.down[logbookID] {
		return Answer{}, errors.New("connection refused")
	}
	answer, ok := f.logbooks[logbookID]
	if !ok {
		return Answer{}, ErrUnknownLogbook
	}
	return answer, nil
}

var (
	hbvAnswer = Answer{Organisation: "Hypotheek-BV", Records: []Record{{ActivityURI: hbvURI, NextLogbookID: bdLogbook}}}
	bdAnswer  = Answer{Organisation: "Belastingdienst", Records: []Record{{ActivityURI: bdPIURI}, {ActivityURI: bdIBURI}}}
)

func TestTheChainFollowsTheServiceProvidersPointer(t *testing.T) {
	records, err := Follower{Logbooks: fakeLogbooks{
		providers: map[string]Answer{hbvOIN: hbvAnswer},
		logbooks:  map[string]Answer{bdLogbook: bdAnswer},
	}}.Read(context.Background(), hbvOIN, trace)
	if err != nil {
		t.Fatal(err)
	}
	want := []uses.ChainRecord{
		{Role: uses.RoleServiceProvider, Organisation: "Hypotheek-BV", ActivityURI: hbvURI},
		{Role: uses.RoleSource, Organisation: "Belastingdienst", ActivityURI: bdPIURI},
		{Role: uses.RoleSource, Organisation: "Belastingdienst", ActivityURI: bdIBURI},
	}
	if len(records) != len(want) {
		t.Fatalf("records = %+v", records)
	}
	for i := range want {
		if records[i] != want[i] {
			t.Errorf("record %d = %+v, want %+v", i, records[i], want[i])
		}
	}
}

func TestAServiceProviderWithoutALogbookIsIncomplete(t *testing.T) {
	records, err := Follower{Logbooks: fakeLogbooks{}}.Read(context.Background(), hbvOIN, trace)
	if !errors.Is(err, ErrUnknownLogbook) || len(records) != 0 {
		t.Fatalf("records %v, err %v", records, err)
	}
}

func TestAnUnreachableServiceProviderLogbookIsIncomplete(t *testing.T) {
	records, err := Follower{Logbooks: fakeLogbooks{down: map[string]bool{hbvOIN: true}}}.Read(context.Background(), hbvOIN, trace)
	if err == nil || len(records) != 0 {
		t.Fatalf("records %v, err %v", records, err)
	}
}

func TestAServiceProviderWithoutARecordIsIncomplete(t *testing.T) {
	_, err := Follower{Logbooks: fakeLogbooks{providers: map[string]Answer{hbvOIN: {Organisation: "Hypotheek-BV"}}}}.Read(context.Background(), hbvOIN, trace)
	if !errors.Is(err, ErrNoServiceProviderRecord) {
		t.Fatalf("err = %v", err)
	}
}

func TestAChainWithoutAPointerIsIncompleteButKeepsTheServiceProvider(t *testing.T) {
	answer := Answer{Organisation: "Hypotheek-BV", Records: []Record{{ActivityURI: hbvURI}}}
	records, err := Follower{Logbooks: fakeLogbooks{providers: map[string]Answer{hbvOIN: answer}}}.Read(context.Background(), hbvOIN, trace)
	if !errors.Is(err, ErrNoPointer) {
		t.Fatalf("err = %v", err)
	}
	if len(records) != 1 || records[0].ActivityURI != hbvURI {
		t.Fatalf("records = %+v", records)
	}
}

func TestAnUnreachableSourceLogbookIsIncompleteButKeepsTheServiceProvider(t *testing.T) {
	records, err := Follower{Logbooks: fakeLogbooks{
		providers: map[string]Answer{hbvOIN: hbvAnswer},
		down:      map[string]bool{bdLogbook: true},
	}}.Read(context.Background(), hbvOIN, trace)
	if err == nil {
		t.Fatal("an unreachable logbook gave a complete chain")
	}
	if len(records) != 1 || records[0].Role != uses.RoleServiceProvider {
		t.Fatalf("records = %+v", records)
	}
}

func TestAPointerToAnUnknownLogbookIsIncomplete(t *testing.T) {
	_, err := Follower{Logbooks: fakeLogbooks{providers: map[string]Answer{hbvOIN: hbvAnswer}}}.Read(context.Background(), hbvOIN, trace)
	if !errors.Is(err, ErrUnknownLogbook) {
		t.Fatalf("err = %v", err)
	}
}

func TestAPointerLoopEnds(t *testing.T) {
	loop := Answer{Organisation: "Belastingdienst", Records: []Record{{ActivityURI: bdIBURI, NextLogbookID: bdLogbook}}}
	records, err := Follower{Logbooks: fakeLogbooks{
		providers: map[string]Answer{hbvOIN: hbvAnswer},
		logbooks:  map[string]Answer{bdLogbook: loop},
	}}.Read(context.Background(), hbvOIN, trace)
	if err != nil || len(records) != 2 {
		t.Fatalf("records %+v, err %v", records, err)
	}
}

// A truncated service provider answer keeps its activities and its
// pointers: the source is still read, and the chain is incomplete.
func TestATruncatedServiceProviderAnswerIsStillFollowed(t *testing.T) {
	truncated := hbvAnswer
	truncated.Truncated = true
	records, err := Follower{Logbooks: fakeLogbooks{
		providers: map[string]Answer{hbvOIN: truncated},
		logbooks:  map[string]Answer{bdLogbook: bdAnswer},
	}}.Read(context.Background(), hbvOIN, trace)
	if !errors.Is(err, ErrTruncated) {
		t.Fatalf("err = %v", err)
	}
	if len(records) != 3 || records[0].ActivityURI != hbvURI || records[1].ActivityURI != bdPIURI || records[2].ActivityURI != bdIBURI {
		t.Fatalf("records = %+v", records)
	}
}

// A truncated source answer keeps the records it holds.
func TestATruncatedSourceAnswerKeepsItsRecords(t *testing.T) {
	truncated := bdAnswer
	truncated.Truncated = true
	records, err := Follower{Logbooks: fakeLogbooks{
		providers: map[string]Answer{hbvOIN: hbvAnswer},
		logbooks:  map[string]Answer{bdLogbook: truncated},
	}}.Read(context.Background(), hbvOIN, trace)
	if !errors.Is(err, ErrTruncated) {
		t.Fatalf("err = %v", err)
	}
	if len(records) != 3 {
		t.Fatalf("records = %+v", records)
	}
}
