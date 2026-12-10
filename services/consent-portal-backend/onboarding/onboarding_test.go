package onboarding

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"syscall"
	"testing"
	"time"

	"gbo-demo/consent-portal-backend/consent"
	"gbo-demo/consent-portal-backend/upstream"
)

func client(t *testing.T, handler http.HandlerFunc) Client {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return Client{Base: server.URL, Caller: upstream.Caller{Client: &http.Client{Timeout: 5 * time.Second}}}
}

func TestRegistrationReadsTheParticipant(t *testing.T) {
	var path string
	c := client(t, func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{
			"peer_id": "99999999900000000300",
			"name": "Demo Hypotheekverlener BV",
			"active": true,
			"services": [{"service": "aangiftegegevens", "purpose": "Hypotheek-aanvraag", "scopes": ["bd:ib:2025", "bd:ib:2024"]}],
			"return_locations": ["http://localhost:9001/return"]
		}`)
	})
	registration, err := c.Registration(context.Background(), "99999999900000000300")
	if err != nil {
		t.Fatalf("Registration: %v", err)
	}
	if path != "/internal/consent-portal/participants/99999999900000000300" {
		t.Fatalf("path = %s", path)
	}
	want := consent.Registration{
		Name:            "Demo Hypotheekverlener BV",
		Active:          true,
		Services:        []consent.RegisteredService{{Service: "aangiftegegevens", Purpose: "Hypotheek-aanvraag", Scopes: []string{"bd:ib:2025", "bd:ib:2024"}}},
		ReturnLocations: []string{"http://localhost:9001/return"},
	}
	if fmt.Sprint(registration) != fmt.Sprint(want) {
		t.Fatalf("registration = %+v, want %+v", registration, want)
	}
}

func TestRegistrationWithoutRegisteredServices(t *testing.T) {
	c := client(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, `{"peer_id": "99999999900000000500", "name": "Demo Incassobureau BV", "active": false, "services": [], "return_locations": []}`)
	})
	registration, err := c.Registration(context.Background(), "99999999900000000500")
	if err != nil {
		t.Fatalf("Registration: %v", err)
	}
	if registration.Active || len(registration.Services) != 0 || len(registration.ReturnLocations) != 0 {
		t.Fatalf("registration = %+v", registration)
	}
}

// Each service keeps its own data sets. A service the register lists
// without data sets has none: the checks then refuse every request for it.
func TestRegistrationKeepsTheDataSetsPerService(t *testing.T) {
	c := client(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, `{
			"peer_id": "99999999900000000300",
			"name": "Demo Hypotheekverlener BV",
			"active": true,
			"services": [
				{"service": "aangiftegegevens", "purpose": "Hypotheek-aanvraag", "scopes": ["bd:ib:2025"]},
				{"service": "woningcheck", "purpose": "Taxatie", "scopes": ["lvg:vbo:eigendom"]},
				{"service": "zonder", "purpose": "Geen gegevenssets"}
			],
			"return_locations": []
		}`)
	})
	registration, err := c.Registration(context.Background(), "99999999900000000300")
	if err != nil {
		t.Fatalf("Registration: %v", err)
	}
	want := []consent.RegisteredService{
		{Service: "aangiftegegevens", Purpose: "Hypotheek-aanvraag", Scopes: []string{"bd:ib:2025"}},
		{Service: "woningcheck", Purpose: "Taxatie", Scopes: []string{"lvg:vbo:eigendom"}},
		{Service: "zonder", Purpose: "Geen gegevenssets"},
	}
	if fmt.Sprint(registration.Services) != fmt.Sprint(want) {
		t.Fatalf("services = %+v, want %+v", registration.Services, want)
	}
}

func TestRegistrationOfAnUnknownPeer(t *testing.T) {
	c := client(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = fmt.Fprint(w, `{"error": "participant not found"}`)
	})
	_, err := c.Registration(context.Background(), "99999999900000009999")
	if !errors.Is(err, consent.ErrUnknownParty) {
		t.Fatalf("err = %v, want ErrUnknownParty", err)
	}
}

func TestRegistrationWhenTheRegisterFails(t *testing.T) {
	for name, handler := range map[string]http.HandlerFunc{
		"500": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = fmt.Fprint(w, `{"error": "register unavailable"}`)
		},
		"503": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) },
		"not JSON": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprint(w, `<html>`)
		},
		"null": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprint(w, `null`)
		},
		"empty object": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprint(w, `{}`)
		},
		"another participant": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprint(w, `{"peer_id": "99999999900000000500", "name": "Demo Incassobureau BV", "active": false}`)
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := client(t, handler).Registration(context.Background(), "99999999900000000300")
			if err == nil || errors.Is(err, consent.ErrUnknownParty) {
				t.Fatalf("err = %v, want a failure that is not ErrUnknownParty", err)
			}
		})
	}
}

func TestRegistrationWhenTheRegisterIsUnreachable(t *testing.T) {
	// Fail the dial itself instead of calling a closed test server: another
	// process may bind the freed port and answer 404, which reads as an
	// unknown peer.
	unreachable := &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		return nil, syscall.ECONNREFUSED
	}}
	c := Client{Base: "http://register.test", Caller: upstream.Caller{Client: &http.Client{Transport: unreachable}}}
	_, err := c.Registration(context.Background(), "99999999900000000300")
	if err == nil || errors.Is(err, consent.ErrUnknownParty) {
		t.Fatalf("err = %v, want a failure that is not ErrUnknownParty", err)
	}
}

func TestRegistrationEscapesThePeerID(t *testing.T) {
	var rawPath string
	c := client(t, func(w http.ResponseWriter, r *http.Request) {
		rawPath = r.URL.EscapedPath()
		w.WriteHeader(http.StatusNotFound)
	})
	_, _ = c.Registration(context.Background(), "../openftv/participants")
	if rawPath != "/internal/consent-portal/participants/..%2Fopenftv%2Fparticipants" {
		t.Fatalf("path = %s", rawPath)
	}
}
