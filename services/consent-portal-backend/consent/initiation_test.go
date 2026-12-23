package consent

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

const (
	hypotheekPeer   PeerID = "99999999900000000300"
	incassoPeer     PeerID = "99999999900000000500"
	unregisteredURL        = "http://localhost:9001/elders"
)

// fakeRegistrations is the admission register: participants by peer ID, or
// a failure to read it.
type fakeRegistrations struct {
	participants map[PeerID]Registration
	err          error
	reads        int
}

func (f *fakeRegistrations) Registration(_ context.Context, peer PeerID) (Registration, error) {
	f.reads++
	if f.err != nil {
		return Registration{}, f.err
	}
	registration, ok := f.participants[peer]
	if !ok {
		return Registration{}, fmt.Errorf("%s: %w", peer, ErrUnknownParty)
	}
	return registration, nil
}

// demoRegistrations mirrors the demo configuration of the register: the
// active Hypotheekverlener with its registration and the inactive
// Incassobureau without one.
func demoRegistrations() *fakeRegistrations {
	return &fakeRegistrations{participants: map[PeerID]Registration{
		hypotheekPeer: {
			Name:            "Demo Hypotheekverlener BV",
			Active:          true,
			Services:        []RegisteredService{{Service: "aangiftegegevens", Purpose: "Hypotheek-aanvraag", Scopes: []string{"bd:ib:2025", "bd:ib:2024"}}},
			ReturnLocations: []string{"http://localhost:9001/return"},
		},
		incassoPeer: {Name: "Demo Incassobureau BV", Active: false},
	}}
}

const installatiePeer PeerID = "99999999900000001000"

// scopedRegistrations is a register in which every known data set is
// registered somewhere: the Hypotheekverlener asks for the tax returns on
// one service and for ownership on another, and the Installatie Register
// asks for ownership on a service of its own.
func scopedRegistrations() *fakeRegistrations {
	return &fakeRegistrations{participants: map[PeerID]Registration{
		hypotheekPeer: {
			Name:   "Demo Hypotheekverlener BV",
			Active: true,
			Services: []RegisteredService{
				{Service: "aangiftegegevens", Purpose: "Hypotheek-aanvraag", Scopes: []string{"bd:ib:2025", "bd:ib:2024"}},
				{Service: "woningcheck", Purpose: "Taxatie", Scopes: []string{"lvg:vbo:eigendom"}},
			},
			ReturnLocations: []string{"http://localhost:9001/return"},
		},
		installatiePeer: {
			Name:            "Demo Installatie Register",
			Active:          true,
			Services:        []RegisteredService{{Service: "installatieregister", Purpose: "Goedkeuring installatiegegevens", Scopes: []string{"lvg:vbo:eigendom"}}},
			ReturnLocations: []string{"http://localhost:9004/verzoek/terug"},
		},
	}}
}

func checksPortal(registrations Registrations) *Portal {
	return &Portal{Registrations: registrations, KnownScopes: []string{"bd:ib:2025", "bd:ib:2024", "lvg:vbo:eigendom"}}
}

func validClaim() ClaimedRequest {
	return ClaimedRequest{
		ClientID:  string(hypotheekPeer),
		Service:   "aangiftegegevens",
		Scopes:    []string{"bd:ib:2025", "bd:ib:2024"},
		ReturnURL: "http://localhost:9001/return",
	}
}

// refusalCode returns the reason code of a refusal, and fails the test for
// any error that is not one.
func refusalCode(t *testing.T, err error) ReasonCode {
	t.Helper()
	if err == nil {
		t.Fatal("the request was accepted, want a refusal")
	}
	var refusal *Refusal
	if !errors.As(err, &refusal) {
		t.Fatalf("error %v is not a *Refusal", err)
	}
	return refusal.Code
}

func TestVerifyRequestAcceptsARegisteredRequest(t *testing.T) {
	claim := validClaim()
	claim.Name = "Demo Hypotheekverlener BV"
	claim.Purpose = "Hypotheek-aanvraag"
	verified, err := checksPortal(demoRegistrations()).VerifyRequest(context.Background(), hypotheekPeer, claim)
	if err != nil {
		t.Fatalf("VerifyRequest: %v", err)
	}
	want := VerifiedRequest{
		Provider:  hypotheekPeer,
		Name:      "Demo Hypotheekverlener BV",
		Service:   "aangiftegegevens",
		Purpose:   "Hypotheek-aanvraag",
		Scopes:    []string{"bd:ib:2025", "bd:ib:2024"},
		ReturnURL: "http://localhost:9001/return",
	}
	if fmt.Sprint(verified) != fmt.Sprint(want) {
		t.Fatalf("verified = %+v, want %+v", verified, want)
	}
}

func TestVerifyRequestTakesNameAndPurposeFromTheRegistration(t *testing.T) {
	// Without a name or purpose in the request, the citizen still sees the
	// registered ones.
	verified, err := checksPortal(demoRegistrations()).VerifyRequest(context.Background(), hypotheekPeer, validClaim())
	if err != nil {
		t.Fatalf("VerifyRequest: %v", err)
	}
	if verified.Name != "Demo Hypotheekverlener BV" || verified.Purpose != "Hypotheek-aanvraag" {
		t.Fatalf("name %q, purpose %q: want the registered ones", verified.Name, verified.Purpose)
	}
}

func TestVerifyRequestRefusals(t *testing.T) {
	cases := []struct {
		name     string
		provider PeerID
		edit     func(*ClaimedRequest)
		want     ReasonCode
	}{
		{"no client_id", hypotheekPeer, func(c *ClaimedRequest) { c.ClientID = "" }, ReasonInitiationIncomplete},
		{"no service", hypotheekPeer, func(c *ClaimedRequest) { c.Service = "" }, ReasonInitiationIncomplete},
		{"no data sets", hypotheekPeer, func(c *ClaimedRequest) { c.Scopes = nil }, ReasonInitiationIncomplete},
		{"an empty data set", hypotheekPeer, func(c *ClaimedRequest) { c.Scopes = []string{"bd:ib:2025", ""} }, ReasonInitiationIncomplete},
		{"no return URL", hypotheekPeer, func(c *ClaimedRequest) { c.ReturnURL = "" }, ReasonInitiationIncomplete},
		{"unknown peer", "99999999900000009999", func(c *ClaimedRequest) { c.ClientID = "99999999900000009999" }, ReasonPartyNotActive},
		{"inactive peer", incassoPeer, func(c *ClaimedRequest) { c.ClientID = string(incassoPeer) }, ReasonPartyNotActive},
		{"client_id of another peer", hypotheekPeer, func(c *ClaimedRequest) { c.ClientID = "99999999900000001000" }, ReasonInitiationMismatch},
		{"service not registered", hypotheekPeer, func(c *ClaimedRequest) { c.Service = "installatieregister" }, ReasonInitiationMismatch},
		{"other name", hypotheekPeer, func(c *ClaimedRequest) { c.Name = "Betrouwbare Bank NV" }, ReasonInitiationMismatch},
		{"other purpose", hypotheekPeer, func(c *ClaimedRequest) { c.Purpose = "Marketing" }, ReasonInitiationMismatch},
		{"unknown data set", hypotheekPeer, func(c *ClaimedRequest) { c.Scopes = []string{"bd:ib:2025", "brp:alles"} }, ReasonUnknownScope},
		{"unregistered return URL", hypotheekPeer, func(c *ClaimedRequest) { c.ReturnURL = unregisteredURL }, ReasonReturnURLNotRegistered},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claim := validClaim()
			tc.edit(&claim)
			_, err := checksPortal(demoRegistrations()).VerifyRequest(context.Background(), tc.provider, claim)
			if got := refusalCode(t, err); got != tc.want {
				t.Fatalf("code = %s, want %s (%v)", got, tc.want, err)
			}
		})
	}
}

// A data set is registered per service of a provider. Being known, or
// registered somewhere else, is not enough.
func TestVerifyRequestChecksTheDataSetsOfTheRequestedService(t *testing.T) {
	cases := []struct {
		name     string
		provider PeerID
		edit     func(*ClaimedRequest)
		want     ReasonCode // "" means the request passes
	}{
		{"every data set registered for the service", hypotheekPeer, func(*ClaimedRequest) {}, ""},
		{"one of the registered data sets", hypotheekPeer, func(c *ClaimedRequest) { c.Scopes = []string{"bd:ib:2024"} }, ""},
		{"the other service with its own data set", hypotheekPeer, func(c *ClaimedRequest) {
			c.Service, c.Scopes = "woningcheck", []string{"lvg:vbo:eigendom"}
		}, ""},
		{"registered for another service of the same provider", hypotheekPeer, func(c *ClaimedRequest) {
			c.Scopes = []string{"lvg:vbo:eigendom"}
		}, ReasonScopeNotRegistered},
		{"registered for another provider only", installatiePeer, func(c *ClaimedRequest) {
			c.ClientID, c.Service, c.ReturnURL = string(installatiePeer), "installatieregister", "http://localhost:9004/verzoek/terug"
			c.Scopes = []string{"bd:ib:2025"}
		}, ReasonScopeNotRegistered},
		{"one of several not registered", hypotheekPeer, func(c *ClaimedRequest) {
			c.Scopes = []string{"bd:ib:2025", "bd:ib:2024", "lvg:vbo:eigendom"}
		}, ReasonScopeNotRegistered},
		{"one unknown after one not registered", hypotheekPeer, func(c *ClaimedRequest) {
			c.Scopes = []string{"lvg:vbo:eigendom", "brp:alles"}
		}, ReasonUnknownScope},
		{"one unknown before one not registered", hypotheekPeer, func(c *ClaimedRequest) {
			c.Scopes = []string{"brp:alles", "lvg:vbo:eigendom"}
		}, ReasonUnknownScope},
		{"not registered and an unregistered return URL", hypotheekPeer, func(c *ClaimedRequest) {
			c.Scopes, c.ReturnURL = []string{"lvg:vbo:eigendom"}, unregisteredURL
		}, ReasonScopeNotRegistered},
		{"a service of another provider with that provider's data set", hypotheekPeer, func(c *ClaimedRequest) {
			c.Service, c.Scopes = "installatieregister", []string{"lvg:vbo:eigendom"}
		}, ReasonInitiationMismatch},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claim := validClaim()
			tc.edit(&claim)
			verified, err := checksPortal(scopedRegistrations()).VerifyRequest(context.Background(), tc.provider, claim)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("VerifyRequest: %v", err)
				}
				if !slices.Equal(verified.Scopes, claim.Scopes) {
					t.Fatalf("verified scopes = %v, want %v", verified.Scopes, claim.Scopes)
				}
				return
			}
			if got := refusalCode(t, err); got != tc.want {
				t.Fatalf("code = %s, want %s (%v)", got, tc.want, err)
			}
			// A refused request is refused as a whole: it is not narrowed
			// to the data sets that are registered.
			if len(verified.Scopes) != 0 {
				t.Fatalf("a refused request kept the data sets %v", verified.Scopes)
			}
		})
	}
}

// Two services of one provider, each with its own data sets: a service may
// ask for its own and for nothing of the other, in either direction, and a
// request that mixes both is refused as a whole. The refusal names the data
// set and the service.
func TestVerifyRequestKeepsTheDataSetsOfTwoServicesOfOneProviderApart(t *testing.T) {
	cases := []struct {
		name    string
		service string
		scopes  []string
		refused string // the data set the refusal names; "" means the request passes
	}{
		{"aangiftegegevens with its own data sets", "aangiftegegevens", []string{"bd:ib:2025", "bd:ib:2024"}, ""},
		{"woningcheck with its own data set", "woningcheck", []string{"lvg:vbo:eigendom"}, ""},
		{"aangiftegegevens with the data set of woningcheck", "aangiftegegevens", []string{"lvg:vbo:eigendom"}, "lvg:vbo:eigendom"},
		{"woningcheck with a data set of aangiftegegevens", "woningcheck", []string{"bd:ib:2025"}, "bd:ib:2025"},
		{"aangiftegegevens with the data sets of both services", "aangiftegegevens", []string{"bd:ib:2025", "bd:ib:2024", "lvg:vbo:eigendom"}, "lvg:vbo:eigendom"},
		{"woningcheck with the data sets of both services", "woningcheck", []string{"lvg:vbo:eigendom", "bd:ib:2025", "bd:ib:2024"}, "bd:ib:2025"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claim := validClaim()
			claim.Service, claim.Scopes = tc.service, tc.scopes
			verified, err := checksPortal(scopedRegistrations()).VerifyRequest(context.Background(), hypotheekPeer, claim)
			if tc.refused == "" {
				if err != nil {
					t.Fatalf("VerifyRequest: %v", err)
				}
				if !slices.Equal(verified.Scopes, tc.scopes) {
					t.Fatalf("verified scopes = %v, want %v", verified.Scopes, tc.scopes)
				}
				return
			}
			wantRefusal(t, verified, err, ReasonScopeNotRegistered,
				fmt.Sprintf("data set %q is not registered for service %q of %s", tc.refused, tc.service, hypotheekPeer))
		})
	}
}

// The same data set may be registered for several services of a provider:
// each of them may then ask for it.
func TestVerifyRequestAcceptsADataSetRegisteredForSeveralServices(t *testing.T) {
	registrations := scopedRegistrations()
	registration := registrations.participants[hypotheekPeer]
	registration.Services[1].Scopes = []string{"lvg:vbo:eigendom", "bd:ib:2025"}
	for service, scopes := range map[string][]string{
		"aangiftegegevens": {"bd:ib:2025"},
		"woningcheck":      {"bd:ib:2025", "lvg:vbo:eigendom"},
	} {
		claim := validClaim()
		claim.Service, claim.Scopes = service, scopes
		if _, err := checksPortal(registrations).VerifyRequest(context.Background(), hypotheekPeer, claim); err != nil {
			t.Fatalf("%s: VerifyRequest: %v", service, err)
		}
	}
	claim := validClaim()
	claim.Scopes = []string{"bd:ib:2025", "lvg:vbo:eigendom"}
	verified, err := checksPortal(registrations).VerifyRequest(context.Background(), hypotheekPeer, claim)
	wantRefusal(t, verified, err, ReasonScopeNotRegistered,
		fmt.Sprintf("data set %q is not registered for service %q of %s", "lvg:vbo:eigendom", "aangiftegegevens", hypotheekPeer))
}

// A request with registered data sets and one that is not registered for the
// service is refused as a whole, wherever the unregistered one stands. The
// refusal names it, and nothing of the request is kept.
func TestVerifyRequestRefusesAMixOfRegisteredAndUnregisteredDataSets(t *testing.T) {
	const unregistered = "lvg:vbo:eigendom"
	for _, scopes := range permutations([]string{"bd:ib:2025", "bd:ib:2024", unregistered}) {
		t.Run(strings.Join(scopes, " "), func(t *testing.T) {
			claim := validClaim()
			claim.Scopes = scopes
			verified, err := checksPortal(scopedRegistrations()).VerifyRequest(context.Background(), hypotheekPeer, claim)
			wantRefusal(t, verified, err, ReasonScopeNotRegistered,
				fmt.Sprintf("data set %q is not registered for service %q of %s", unregistered, "aangiftegegevens", hypotheekPeer))
		})
	}
}

// An unknown data set is refused as unknown whatever else the request asks
// for and wherever it stands: next to a registered data set, next to one that
// is not registered for the service, and next to both. The refusal names the
// unknown data set, never the unregistered one.
func TestVerifyRequestRefusesAnUnknownDataSetFirstInAnyOrder(t *testing.T) {
	const (
		registered   = "bd:ib:2025"
		unregistered = "lvg:vbo:eigendom"
		unknown      = "brp:alles"
	)
	combinations := [][]string{
		{unknown, unregistered},
		{unknown, registered},
		{unknown, registered, unregistered},
	}
	for _, combination := range combinations {
		for _, scopes := range permutations(combination) {
			t.Run(strings.Join(scopes, " "), func(t *testing.T) {
				claim := validClaim()
				claim.Scopes = scopes
				verified, err := checksPortal(scopedRegistrations()).VerifyRequest(context.Background(), hypotheekPeer, claim)
				wantRefusal(t, verified, err, ReasonUnknownScope, fmt.Sprintf("data set %q is unknown", unknown))
			})
		}
	}
}

// Without the admission register nothing is checked against it: a request
// with an unregistered or an unknown data set is refused because the register
// is unavailable, not for its data sets.
func TestVerifyRequestFailsClosedWithoutTheRegisterWhateverTheDataSets(t *testing.T) {
	for _, scopes := range [][]string{
		{"bd:ib:2025", "bd:ib:2024"},
		{"lvg:vbo:eigendom"},
		{"brp:alles"},
		{"bd:ib:2025", "lvg:vbo:eigendom", "brp:alles"},
	} {
		t.Run(strings.Join(scopes, " "), func(t *testing.T) {
			claim := validClaim()
			claim.Scopes = scopes
			unreachable := &fakeRegistrations{err: errors.New("dial tcp: connection refused")}
			verified, err := checksPortal(unreachable).VerifyRequest(context.Background(), hypotheekPeer, claim)
			if got := refusalCode(t, err); got != ReasonAdmissionRegisterUnavailable {
				t.Fatalf("code = %s, want %s (%v)", got, ReasonAdmissionRegisterUnavailable, err)
			}
			if len(verified.Scopes) != 0 {
				t.Fatalf("a refused request kept the data sets %v", verified.Scopes)
			}
		})
	}
}

// wantRefusal fails the test unless the request was refused with this reason
// and this detail, and nothing of it was kept.
func wantRefusal(t *testing.T, verified VerifiedRequest, err error, code ReasonCode, detail string) {
	t.Helper()
	if got := refusalCode(t, err); got != code {
		t.Fatalf("code = %s, want %s (%v)", got, code, err)
	}
	var refusal *Refusal
	errors.As(err, &refusal)
	if refusal.Detail != detail {
		t.Fatalf("detail = %q, want %q", refusal.Detail, detail)
	}
	if len(verified.Scopes) != 0 {
		t.Fatalf("a refused request kept the data sets %v", verified.Scopes)
	}
}

// permutations returns every order of the values.
func permutations(values []string) [][]string {
	if len(values) <= 1 {
		return [][]string{slices.Clone(values)}
	}
	var all [][]string
	for i, first := range values {
		rest := slices.Delete(slices.Clone(values), i, i+1)
		for _, tail := range permutations(rest) {
			all = append(all, append([]string{first}, tail...))
		}
	}
	return all
}

// A data set the register names but the portal does not know stays unknown:
// the register does not check that a registered data set exists.
func TestVerifyRequestRefusesARegisteredDataSetThePortalDoesNotKnow(t *testing.T) {
	registrations := scopedRegistrations()
	registration := registrations.participants[hypotheekPeer]
	registration.Services[0].Scopes = append(registration.Services[0].Scopes, "bd:ib:1999")
	claim := validClaim()
	claim.Scopes = []string{"bd:ib:1999"}
	_, err := checksPortal(registrations).VerifyRequest(context.Background(), hypotheekPeer, claim)
	if got := refusalCode(t, err); got != ReasonUnknownScope {
		t.Fatalf("code = %s, want %s (%v)", got, ReasonUnknownScope, err)
	}
}

// A service without registered data sets may ask consent for nothing, as
// when the register answers without them.
func TestVerifyRequestRefusesAServiceWithoutRegisteredDataSets(t *testing.T) {
	registrations := scopedRegistrations()
	registration := registrations.participants[hypotheekPeer]
	registration.Services[0].Scopes = nil
	_, err := checksPortal(registrations).VerifyRequest(context.Background(), hypotheekPeer, validClaim())
	if got := refusalCode(t, err); got != ReasonScopeNotRegistered {
		t.Fatalf("code = %s, want %s (%v)", got, ReasonScopeNotRegistered, err)
	}
}

func TestVerifyRequestMatchesTheReturnURLExactly(t *testing.T) {
	// No normalisation and no prefix match: context belongs in state.
	for _, returnURL := range []string{
		"http://localhost:9001/return/",
		"http://localhost:9001/return?next=/elders",
		"http://localhost:9001/return#x",
		"HTTP://localhost:9001/return",
		"http://localhost:9001/Return",
		"http://localhost:9001/return/../return",
		"http://localhost:9001",
	} {
		t.Run(returnURL, func(t *testing.T) {
			claim := validClaim()
			claim.ReturnURL = returnURL
			_, err := checksPortal(demoRegistrations()).VerifyRequest(context.Background(), hypotheekPeer, claim)
			if got := refusalCode(t, err); got != ReasonReturnURLNotRegistered {
				t.Fatalf("code = %s, want %s", got, ReasonReturnURLNotRegistered)
			}
		})
	}
}

func TestVerifyRequestChecksInOrder(t *testing.T) {
	// Every check fails at once; each fix reveals the next check. The
	// provider is inactive but registered, so that activating it is the
	// only fix the second step needs.
	registrations := demoRegistrations()
	registrations.participants[incassoPeer] = Registration{
		Name:            "Demo Incassobureau BV",
		Services:        []RegisteredService{{Service: "aangiftegegevens", Purpose: "Incasso", Scopes: []string{"bd:ib:2025"}}},
		ReturnLocations: []string{"http://localhost:9001/return"},
	}
	portal := checksPortal(registrations)
	claim := ClaimedRequest{Scopes: []string{"brp:alles"}, ReturnURL: unregisteredURL, Name: "Betrouwbare Bank NV"}
	steps := []struct {
		want ReasonCode
		fix  func()
	}{
		{ReasonInitiationIncomplete, func() { claim.ClientID, claim.Service = string(hypotheekPeer), "aangiftegegevens" }},
		{ReasonPartyNotActive, func() {
			registration := registrations.participants[incassoPeer]
			registration.Active = true
			registrations.participants[incassoPeer] = registration
		}},
		{ReasonInitiationMismatch, func() { claim.ClientID = string(incassoPeer) }},
		{ReasonInitiationMismatch, func() { claim.Name = "" }},
		{ReasonUnknownScope, func() { claim.Scopes = []string{"bd:ib:2025", "lvg:vbo:eigendom"} }},
		{ReasonScopeNotRegistered, func() { claim.Scopes = []string{"bd:ib:2025"} }},
		{ReasonReturnURLNotRegistered, func() { claim.ReturnURL = "http://localhost:9001/return" }},
	}
	for i, step := range steps {
		_, err := portal.VerifyRequest(context.Background(), incassoPeer, claim)
		if got := refusalCode(t, err); got != step.want {
			t.Fatalf("step %d: code = %s, want %s (%v)", i, got, step.want, err)
		}
		step.fix()
	}
	if _, err := portal.VerifyRequest(context.Background(), incassoPeer, claim); err != nil {
		t.Fatalf("after every fix: %v", err)
	}
}

func TestVerifyRequestIncompleteNeedsNoRegister(t *testing.T) {
	registrations := demoRegistrations()
	claim := validClaim()
	claim.Service = ""
	_, err := checksPortal(registrations).VerifyRequest(context.Background(), hypotheekPeer, claim)
	if got := refusalCode(t, err); got != ReasonInitiationIncomplete {
		t.Fatalf("code = %s, want %s", got, ReasonInitiationIncomplete)
	}
	if registrations.reads != 0 {
		t.Fatalf("the register was read %d times for an incomplete request", registrations.reads)
	}
}

func TestVerifyRequestRefusesAPeerIDThatNamesNoParticipant(t *testing.T) {
	// In the register's URL these would not reach the participant endpoint,
	// and the failure would read as a register outage.
	for _, provider := range []PeerID{"", ".", ".."} {
		t.Run(fmt.Sprintf("%q", provider), func(t *testing.T) {
			registrations := &fakeRegistrations{err: errors.New("the answer does not decode")}
			claim := validClaim()
			claim.ClientID = string(provider)
			if provider == "" {
				claim.ClientID = string(hypotheekPeer)
			}
			_, err := checksPortal(registrations).VerifyRequest(context.Background(), provider, claim)
			if got := refusalCode(t, err); got != ReasonPartyNotActive {
				t.Fatalf("code = %s, want %s (%v)", got, ReasonPartyNotActive, err)
			}
			if registrations.reads != 0 {
				t.Fatalf("the register was read %d times", registrations.reads)
			}
		})
	}
}

func TestVerifyRequestFailsClosedWithoutTheRegister(t *testing.T) {
	cause := errors.New("dial tcp: connection refused")
	for name, portal := range map[string]*Portal{
		"unreachable":    checksPortal(&fakeRegistrations{err: cause}),
		"not configured": checksPortal(nil),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := portal.VerifyRequest(context.Background(), hypotheekPeer, validClaim())
			if got := refusalCode(t, err); got != ReasonAdmissionRegisterUnavailable {
				t.Fatalf("code = %s, want %s", got, ReasonAdmissionRegisterUnavailable)
			}
		})
	}
	_, err := checksPortal(&fakeRegistrations{err: cause}).VerifyRequest(context.Background(), hypotheekPeer, validClaim())
	if !errors.Is(err, cause) {
		t.Fatalf("the refusal %v does not carry its cause", err)
	}
}

func TestVerifyRequestDoesNotShareTheScopes(t *testing.T) {
	claim := validClaim()
	verified, err := checksPortal(demoRegistrations()).VerifyRequest(context.Background(), hypotheekPeer, claim)
	if err != nil {
		t.Fatalf("VerifyRequest: %v", err)
	}
	claim.Scopes[0] = "brp:alles"
	if slices.Contains(verified.Scopes, "brp:alles") {
		t.Fatal("changing the claimed scopes changed the verified ones")
	}
}
