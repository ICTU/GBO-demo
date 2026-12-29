package issuance

import (
	"encoding/json"
	"regexp"
	"testing"
	"time"

	"gbo-demo/qtsp-reference/internal/login"
)

var frouke = login.Identity{
	FamilyName: "Jansen", GivenName: "Frouke", Birthdate: "2000-03-24",
	Nationalities: []string{"NL", "BE"}, Means: login.MeansWallet,
}

func addressRequest() Request {
	return Request{
		Identity: frouke, Operation: "verify", VCT: AddressVCT, Source: "RvIG",
		Evidence: []Evidence{{Identifier: AddressAttribute, Outcome: "Match", Value: json.RawMessage(testAddress)}},
	}
}

const testAddress = `{"street":"Coolsingel","house_number":"12 B","postal_code":"3011 AD","city":"Rotterdam","country":"NL"}`

func TestOnlySuccessfulResultsBecomePending(t *testing.T) {
	for name, change := range map[string]func(*Request){
		"NoMatch":            func(r *Request) { r.Evidence[0].Outcome = "NoMatch" },
		"Unknown":            func(r *Request) { r.Evidence[0].Outcome = "Unknown" },
		"missing value":      func(r *Request) { r.Evidence[0].Value = nil },
		"incomplete address": func(r *Request) { r.Evidence[0].Value = json.RawMessage(`{"city":"Rotterdam"}`) },
		"missing source":     func(r *Request) { r.Source = "" },
		"retrieve":           func(r *Request) { r.Operation = "retrieve" },
		"missing type":       func(r *Request) { r.VCT = "" },
		"wrong type":         func(r *Request) { r.VCT = PermitVCT },
		"missing evidence":   func(r *Request) { r.Evidence = nil },
	} {
		t.Run(name, func(t *testing.T) {
			request := addressRequest()
			change(&request)
			store := NewStore(time.Now)
			if store.Add(request) != "" || len(store.pending) != 0 {
				t.Fatal("failed verification became pending")
			}
		})
	}
}

// An offer at the credential issuer names the result by its reference: it
// is issued once and not after it expired. A newer result of the same citizen
// has its own reference and leaves the earlier one alone.
func TestPendingAttestationIsIssuedOnceByReference(t *testing.T) {
	now := time.Date(2026, 10, 20, 12, 0, 0, 0, time.UTC)
	store := NewStore(func() time.Time { return now })
	request := addressRequest()
	ref := store.Add(request)
	if len(ref) < 32 {
		t.Fatalf("reference %q is too short to be unguessable", ref)
	}
	if store.TakeRef("") != nil || store.TakeRef(ref+"x") != nil {
		t.Fatal("an empty or other reference received a document")
	}
	document := store.TakeRef(ref)
	if document == nil || document.AttestationType != AddressVCT {
		t.Fatalf("document = %+v", document)
	}
	if !regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$").MatchString(document.ID) {
		t.Errorf("document id = %q, want UUIDv4", document.ID)
	}
	if store.TakeRef(ref) != nil {
		t.Fatal("the result was issued twice")
	}

	earlier, later := store.Add(request), store.Add(request)
	if earlier == later || store.TakeRef(later) == nil || store.TakeRef(earlier) == nil {
		t.Fatal("two results of one citizen are not issued apart")
	}

	ref = store.Add(request)
	now = now.Add(Lifetime + time.Second)
	if store.TakeRef(ref) != nil {
		t.Fatal("an expired result was issued")
	}
}
