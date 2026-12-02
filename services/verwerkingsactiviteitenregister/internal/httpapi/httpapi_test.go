package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"verwerkingsactiviteitenregister/internal/register"
)

const hbvURI = "https://logboek.hypotheek-bv.test/verwerkingsactiviteiten/hbv-inkomensgegevens-opvragen/v1"

func server(t *testing.T) *httptest.Server {
	t.Helper()
	registry, err := register.LoadDir("../../data")
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewServer(NewHandler(registry))
	t.Cleanup(s.Close)
	return s
}

func get(t *testing.T, url string, into any) *http.Response {
	t.Helper()
	response, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	if into != nil && response.StatusCode == http.StatusOK {
		if err := json.NewDecoder(response.Body).Decode(into); err != nil {
			t.Fatal(err)
		}
	}
	return response
}

func TestTheEditionOfAnOrganisation(t *testing.T) {
	s := server(t)
	var edition register.Edition
	response := get(t, s.URL+"/hypotheek-bv/verwerkingsactiviteiten", &edition)
	if response.StatusCode != http.StatusOK || edition.Verantwoordelijke != "Hypotheek-BV" || len(edition.Verwerkingsactiviteiten) != 1 {
		t.Fatalf("%d %+v", response.StatusCode, edition)
	}
	if response.Header.Get("ETag") != `"`+edition.Editie+`"` {
		t.Errorf("ETag %s, editie %s", response.Header.Get("ETag"), edition.Editie)
	}
	if get(t, s.URL+"/onbekend/verwerkingsactiviteiten", nil).StatusCode != http.StatusNotFound {
		t.Error("an unknown organisation was answered")
	}
}

func TestOneActivityByCodeAndVersie(t *testing.T) {
	s := server(t)
	var resolved register.Resolved
	if get(t, s.URL+"/hypotheek-bv/verwerkingsactiviteiten/hbv-inkomensgegevens-opvragen/v1", &resolved).StatusCode != http.StatusOK || resolved.URI != hbvURI {
		t.Fatalf("%+v", resolved)
	}
	// An activity of one organisation is not found under another.
	if get(t, s.URL+"/belastingdienst/verwerkingsactiviteiten/hbv-inkomensgegevens-opvragen/v1", nil).StatusCode != http.StatusNotFound {
		t.Error("found under another organisation")
	}
}

func TestTheResolverTakesAFullURI(t *testing.T) {
	s := server(t)
	var resolved register.Resolved
	if get(t, s.URL+"/verwerkingsactiviteiten?uri="+url.QueryEscape(hbvURI), &resolved).StatusCode != http.StatusOK ||
		resolved.Organisatie != "hypotheek-bv" || resolved.Naam == "" || resolved.Grondslag.Soort != register.SoortToestemming {
		t.Fatalf("%+v", resolved)
	}
	if get(t, s.URL+"/verwerkingsactiviteiten?uri="+url.QueryEscape(hbvURI+"x"), nil).StatusCode != http.StatusNotFound {
		t.Error("an unknown URI was resolved")
	}
	if get(t, s.URL+"/verwerkingsactiviteiten", nil).StatusCode != http.StatusBadRequest {
		t.Error("a resolve without uri was answered")
	}
}

func TestTheOrganisationsAreListed(t *testing.T) {
	s := server(t)
	var list []map[string]any
	if get(t, s.URL+"/organisaties", &list).StatusCode != http.StatusOK || len(list) != 6 {
		t.Fatalf("%v", list)
	}
}
