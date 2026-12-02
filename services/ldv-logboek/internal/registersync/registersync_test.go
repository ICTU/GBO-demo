package registersync

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"ldv-logboek/internal/ldv"
)

func edition(organisatie, editie, code string) string {
	return `{"editie":"` + editie + `","organisatie":"` + organisatie + `","verantwoordelijke":"Belastingdienst",
		"base_uri":"https://logboek.belastingdienst.nl/verwerkingsactiviteiten",
		"verwerkingsactiviteiten":[{"activiteitcode":"` + code + `","versie":"v1","naam":"n","doel":"d","grondslag":{"soort":"toestemming"}}]}`
}

// register answers with whatever body holds, or 503 when it is empty.
func register(t *testing.T, body *atomic.Value) (*httptest.Server, *string) {
	t.Helper()
	var path string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		current, _ := body.Load().(string)
		if current == "" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(current))
	}))
	t.Cleanup(server.Close)
	return server, &path
}

func logbook(t *testing.T) *ldv.Logbook {
	t.Helper()
	logbook, err := ldv.NewLogbook(fakeRepository{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return logbook
}

const ib2025 = "https://logboek.belastingdienst.nl/verwerkingsactiviteiten/bd-ib-2025/v1"

func TestSyncFetchesTheOrganisationsEdition(t *testing.T) {
	var body atomic.Value
	body.Store(edition("belastingdienst", "sha256:1", "bd-ib-2025"))
	server, path := register(t, &body)
	target := logbook(t)

	if err := Sync(context.Background(), Source{BaseURL: server.URL, Organisatie: "belastingdienst"}, target); err != nil {
		t.Fatal(err)
	}
	if *path != "/belastingdienst/verwerkingsactiviteiten" {
		t.Errorf("path = %s", *path)
	}
	if _, ok := target.Register().Resolve(ib2025); !ok || target.Register().Editie != "sha256:1" {
		t.Fatalf("register = %+v", target.Register())
	}
}

// The register unreachable or sending something invalid: the logbook keeps
// the copy it has and goes on accepting what that copy holds.
func TestAFailedSyncKeepsTheLastCopy(t *testing.T) {
	var body atomic.Value
	body.Store(edition("belastingdienst", "sha256:1", "bd-ib-2025"))
	server, _ := register(t, &body)
	source := Source{BaseURL: server.URL, Organisatie: "belastingdienst"}
	target := logbook(t)
	if err := Sync(context.Background(), source, target); err != nil {
		t.Fatal(err)
	}
	for name, next := range map[string]string{
		"unreachable":            "",
		"invalid":                strings.Replace(edition("belastingdienst", "sha256:2", "bd-ib-2025"), `"toestemming"`, `"wettelijke taak"`, 1),
		"another organisation's": edition("rvig", "sha256:3", "brp-x"),
	} {
		t.Run(name, func(t *testing.T) {
			body.Store(next)
			if err := Sync(context.Background(), source, target); err == nil {
				t.Fatal("the sync reported success")
			}
			if target.Register().Editie != "sha256:1" {
				t.Fatalf("the copy changed to %s", target.Register().Editie)
			}
		})
	}
}

func TestANewEditionReplacesTheCopy(t *testing.T) {
	var body atomic.Value
	body.Store(edition("belastingdienst", "sha256:1", "bd-ib-2025"))
	server, _ := register(t, &body)
	source := Source{BaseURL: server.URL, Organisatie: "belastingdienst"}
	target := logbook(t)
	_ = Sync(context.Background(), source, target)
	body.Store(edition("belastingdienst", "sha256:2", "bd-ib-2026"))
	if err := Sync(context.Background(), source, target); err != nil {
		t.Fatal(err)
	}
	if _, ok := target.Register().Resolve(ib2025); ok {
		t.Error("an activity of the old edition still resolves")
	}
	if target.Register().Editie != "sha256:2" {
		t.Errorf("editie = %s", target.Register().Editie)
	}
}

type fakeRepository struct{}

func (fakeRepository) Append(context.Context, ldv.Stored) error { return nil }
func (fakeRepository) Get(context.Context, string, string) (ldv.Stored, bool, error) {
	return ldv.Stored{}, false, nil
}
func (fakeRepository) Query(context.Context, ldv.Query) ([]ldv.Stored, error) { return nil, nil }
