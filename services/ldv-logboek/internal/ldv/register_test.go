package ldv

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeRegister(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "verwerkingsactiviteiten.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write register: %v", err)
	}
	return path
}

const minimalRegister = `{
  "organisatie": "belastingdienst",
  "verantwoordelijke": "Belastingdienst",
  "base_uri": "https://logboek.belastingdienst.nl/verwerkingsactiviteiten",
  "disclaimer": "demo",
  "verwerkingsactiviteiten": [
    {"activiteitcode": "bd-ib-2025", "versie": "v1", "naam": "Verstrekken IB 2025", "doel": "demo", "grondslag": {"soort": "toestemming"}, "scope_id": "bd:ib:2025"},
    {"activiteitcode": "bd-ib-2024", "versie": "v1", "naam": "Verstrekken IB 2024", "doel": "demo", "grondslag": {"soort": "toestemming", "toelichting": "t"}, "scope_id": "bd:ib:2024"}
  ]
}`

func TestLoadRegisterIndexesByVersionedReference(t *testing.T) {
	register, err := LoadRegister(writeRegister(t, minimalRegister))
	if err != nil {
		t.Fatalf("load register: %v", err)
	}
	activity, found := register.Resolve("https://logboek.belastingdienst.nl/verwerkingsactiviteiten/bd-ib-2025/v1")
	if !found {
		t.Fatal("the 2025 activity should resolve by its URI")
	}
	if activity.ScopeID != "bd:ib:2025" {
		t.Fatalf("scope_id = %q, want bd:ib:2025", activity.ScopeID)
	}
	if _, found := register.Resolve("https://logboek.belastingdienst.nl/verwerkingsactiviteiten/bd-ib-2025/v2"); found {
		t.Fatal("a different version must not resolve to the v1 entry")
	}
	if got := register.URIs(); len(got) != 2 || got[0] != "https://logboek.belastingdienst.nl/verwerkingsactiviteiten/bd-ib-2024/v1" {
		t.Fatalf("URIs() = %v, want a sorted list of two", got)
	}
}

func TestLoadRegisterRejectsUnusableDocuments(t *testing.T) {
	cases := map[string]string{
		"no verantwoordelijke":        `{"base_uri": "https://l.test/v", "verwerkingsactiviteiten": [{"activiteitcode": "a", "versie": "v1", "naam": "n", "doel": "d", "grondslag": {"soort": "toestemming"}}]}`,
		"no base_uri":                 `{"verantwoordelijke": "BD", "verwerkingsactiviteiten": [{"activiteitcode": "a", "versie": "v1", "naam": "n", "doel": "d", "grondslag": {"soort": "toestemming"}}]}`,
		"relative base_uri":           `{"verantwoordelijke": "BD", "base_uri": "/verwerkingsactiviteiten", "verwerkingsactiviteiten": [{"activiteitcode": "a", "versie": "v1", "naam": "n", "doel": "d", "grondslag": {"soort": "toestemming"}}]}`,
		"no activities":               `{"verantwoordelijke": "BD", "base_uri": "https://l.test/v", "verwerkingsactiviteiten": []}`,
		"unversioned entry":           `{"verantwoordelijke": "BD", "base_uri": "https://l.test/v", "verwerkingsactiviteiten": [{"activiteitcode": "a", "versie": "1", "naam": "n", "doel": "d", "grondslag": {"soort": "toestemming"}}]}`,
		"uppercase code":              `{"verantwoordelijke": "BD", "base_uri": "https://l.test/v", "verwerkingsactiviteiten": [{"activiteitcode": "BD", "versie": "v1", "naam": "n", "doel": "d", "grondslag": {"soort": "toestemming"}}]}`,
		"missing doel":                `{"verantwoordelijke": "BD", "base_uri": "https://l.test/v", "verwerkingsactiviteiten": [{"activiteitcode": "a", "versie": "v1", "naam": "n", "grondslag": {"soort": "toestemming"}}]}`,
		"missing grondslag":           `{"verantwoordelijke": "BD", "base_uri": "https://l.test/v", "verwerkingsactiviteiten": [{"activiteitcode": "a", "versie": "v1", "naam": "n", "doel": "d"}]}`,
		"grondslag not an AVG ground": `{"verantwoordelijke": "BD", "base_uri": "https://l.test/v", "verwerkingsactiviteiten": [{"activiteitcode": "a", "versie": "v1", "naam": "n", "doel": "d", "grondslag": {"soort": "wettelijke taak"}}]}`,
		"unknown field":               `{"verantwoordelijke": "BD", "base_uri": "https://l.test/v", "activities": [], "verwerkingsactiviteiten": [{"activiteitcode": "a", "versie": "v1", "naam": "n", "doel": "d", "grondslag": {"soort": "toestemming"}}]}`,
		"duplicate reference":         `{"verantwoordelijke": "BD", "base_uri": "https://l.test/v", "verwerkingsactiviteiten": [{"activiteitcode": "a", "versie": "v1", "naam": "n", "doel": "d", "grondslag": {"soort": "toestemming"}}, {"activiteitcode": "a", "versie": "v1", "naam": "n", "doel": "d", "grondslag": {"soort": "toestemming"}}]}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := LoadRegister(writeRegister(t, body)); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

// The registers the demo actually ships must load, and every activity a
// producer can name has to be in one of them. A typo here would only surface
// as a rejected write at runtime, in whichever flow happens to hit it.
func TestShippedRegistersLoad(t *testing.T) {
	cases := map[string]struct {
		path              string
		verantwoordelijke string
		references        []string
	}{
		"Belastingdienst": {
			path:              "../../config/belastingdienst.json",
			verantwoordelijke: "Belastingdienst",
			references: []string{
				"https://logboek.belastingdienst.nl/verwerkingsactiviteiten/bd-identiteit-ontsleuteling/v1",
				"https://logboek.belastingdienst.nl/verwerkingsactiviteiten/bd-bronquery-doorgifte/v1",
				// The delivery record the sidecar writes to its delivery logbook (#689).
				"https://logboek.belastingdienst.nl/verwerkingsactiviteiten/bd-levering-onder-toestemming/v1",
				"https://logboek.belastingdienst.nl/verwerkingsactiviteiten/bd-ib-2025/v1",
				"https://logboek.belastingdienst.nl/verwerkingsactiviteiten/bd-ib-2024/v1",
			},
		},
		"RvIG": {
			path:              "../../config/rvig.json",
			verantwoordelijke: "RvIG",
			references: []string{
				"https://logboek.rvig.nl/verwerkingsactiviteiten/brp-identiteit-ontsleuteling/v1",
				"https://logboek.rvig.nl/verwerkingsactiviteiten/brp-bronquery-doorgifte/v1",
				// The delivery record the sidecar writes to its delivery logbook (#689).
				"https://logboek.rvig.nl/verwerkingsactiviteiten/brp-levering-onder-toestemming/v1",
				"https://logboek.rvig.nl/verwerkingsactiviteiten/brp-akte-overlijden/v1",
				"https://logboek.rvig.nl/verwerkingsactiviteiten/brp-persoonsgegevens-verstrekking/v1",
			},
		},
		"Hypotheek-BV": {
			path:              "../../config/hypotheek-bv.json",
			verantwoordelijke: "Hypotheek-BV",
			references: []string{
				"https://logboek.hypotheek-bv.test/verwerkingsactiviteiten/hbv-inkomensgegevens-opvragen/v1",
			},
		},
		// GBO is one organisation with one register; its logbooks
		// (toestemming, EUDI adapter) each take the whole edition.
		"GBO": {
			path:              "../../config/gbo.json",
			verantwoordelijke: "GBO",
			references: []string{
				"https://logboek.gbo.overheid.nl/verwerkingsactiviteiten/gbo-toestemming-verlenen/v1",
				"https://logboek.gbo.overheid.nl/verwerkingsactiviteiten/gbo-toestemming-intrekken/v1",
				"https://logboek.gbo.overheid.nl/verwerkingsactiviteiten/gbo-toestemming-status/v1",
				"https://logboek.gbo.overheid.nl/verwerkingsactiviteiten/gbo-toestemming-inzage/v1",
				// The register reading the sources' logbooks back (#687).
				"https://logboek.gbo.overheid.nl/verwerkingsactiviteiten/gbo-toestemming-gebruik-lezen/v1",
				"https://logboek.gbo.overheid.nl/verwerkingsactiviteiten/gbo-bsn-pseudonimisering/v1",
				"https://logboek.gbo.overheid.nl/verwerkingsactiviteiten/gbo-pid-bsn-extractie/v1",
				"https://logboek.gbo.overheid.nl/verwerkingsactiviteiten/gbo-bsn-ontvangst-aanvrager/v1",
				"https://logboek.gbo.overheid.nl/verwerkingsactiviteiten/gbo-bsn-uit-inloggen/v1",
				"https://logboek.gbo.overheid.nl/verwerkingsactiviteiten/gbo-attestatie-samenstellen/v1",
			},
		},
	}
	for name, testCase := range cases {
		t.Run(name, func(t *testing.T) {
			register, err := LoadRegister(testCase.path)
			if err != nil {
				t.Fatalf("load shipped register: %v", err)
			}
			if register.Verantwoordelijke != testCase.verantwoordelijke {
				t.Fatalf("verantwoordelijke = %q, want %q", register.Verantwoordelijke, testCase.verantwoordelijke)
			}
			if !strings.Contains(strings.ToLower(register.Disclaimer), "geen rvva") {
				t.Error("the register must say in so many words that it is not an RvVA")
			}
			for _, reference := range testCase.references {
				if _, found := register.Resolve(reference); !found {
					t.Errorf("%s is referenced by an instrumented component but missing from the register", reference)
				}
			}
			// Nothing beyond what the components name: an entry nobody writes
			// is a register that has drifted away from the chain.
			if got, want := len(register.URIs()), len(testCase.references); got != want {
				t.Errorf("register holds %d entries, the components name %d: %v", got, want, register.URIs())
			}
		})
	}
}

// Every organisation's file in config/ is a valid register, named after its
// organisation key: the logbooks, the consent register and the developer
// portal all mount these files read-only.
func TestEveryRegisterFileLoads(t *testing.T) {
	paths, err := filepath.Glob("../../config/*.json")
	if err != nil || len(paths) == 0 {
		t.Fatalf("no register files: %v", err)
	}
	for _, path := range paths {
		register, err := LoadRegister(path)
		if err != nil {
			t.Errorf("%s: %v", path, err)
			continue
		}
		if want := strings.TrimSuffix(filepath.Base(path), ".json"); register.Organisatie != want {
			t.Errorf("%s: organisatie %q, want %q", path, register.Organisatie, want)
		}
	}
}
