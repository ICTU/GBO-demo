package ldv

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// shippedRegister is the one register file the demo ships, for the whole
// chain.
const shippedRegister = "../../../../registers/verwerkingsactiviteiten.json"

func writeRegister(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "verwerkingsactiviteiten.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write register: %v", err)
	}
	return path
}

const minimalRegister = `{
  "base_uri": "https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten",
  "disclaimer": "demo",
  "verwerkingsactiviteiten": [
    {"verantwoordelijke": "Belastingdienst", "activiteitcode": "bd-ib-2025", "versie": "v1", "naam": "Verstrekken IB 2025", "doel": "demo", "grondslag": {"soort": "toestemming"}, "scope_id": "bd:ib:2025"},
    {"verantwoordelijke": "Belastingdienst", "activiteitcode": "bd-ib-2024", "versie": "v1", "naam": "Verstrekken IB 2024", "doel": "demo", "grondslag": {"soort": "toestemming", "toelichting": "t"}, "scope_id": "bd:ib:2024"},
    {"verantwoordelijke": "RvIG", "activiteitcode": "brp-akte-overlijden", "versie": "v1", "naam": "Akte", "doel": "demo", "grondslag": {"soort": "algemeen_belang_of_openbaar_gezag"}}
  ]
}`

func TestLoadRegisterIndexesByVersionedReference(t *testing.T) {
	register, err := LoadRegister(writeRegister(t, minimalRegister), "Belastingdienst")
	if err != nil {
		t.Fatalf("load register: %v", err)
	}
	if register.Verantwoordelijke != "Belastingdienst" {
		t.Fatalf("verantwoordelijke = %q, want Belastingdienst", register.Verantwoordelijke)
	}
	activity, found := register.Resolve("https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten/bd-ib-2025/v1")
	if !found {
		t.Fatal("the 2025 activity should resolve by its URI")
	}
	if activity.ScopeID != "bd:ib:2025" {
		t.Fatalf("scope_id = %q, want bd:ib:2025", activity.ScopeID)
	}
	if _, found := register.Resolve("https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten/bd-ib-2025/v2"); found {
		t.Fatal("a different version must not resolve to the v1 entry")
	}
	if got := register.URIs(); len(got) != 2 || got[0] != "https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten/bd-ib-2024/v1" {
		t.Fatalf("URIs() = %v, want a sorted list of two", got)
	}
}

// A logbook accepts only its own organisation's activities, as it did when
// each organisation had a file of its own.
func TestLoadRegisterKeepsOnlyItsOwnVerantwoordelijke(t *testing.T) {
	register, err := LoadRegister(writeRegister(t, minimalRegister), "Belastingdienst")
	if err != nil {
		t.Fatalf("load register: %v", err)
	}
	if _, found := register.Resolve("https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten/brp-akte-overlijden/v1"); found {
		t.Fatal("a Belastingdienst logbook must not accept an RvIG activity")
	}
	if _, err := LoadRegister(writeRegister(t, minimalRegister), "Onbekend"); err == nil {
		t.Fatal("a verantwoordelijke without activities must not start a logbook")
	}
	if _, err := LoadRegister(writeRegister(t, minimalRegister), ""); err == nil {
		t.Fatal("a logbook without a verantwoordelijke must not start")
	}
}

// Whitespace after the document is not trailing data.
func TestLoadRegisterAcceptsTrailingWhitespace(t *testing.T) {
	if _, err := LoadRegister(writeRegister(t, minimalRegister+"\n\n  \t\n"), "Belastingdienst"); err != nil {
		t.Fatalf("load register: %v", err)
	}
}

func TestLoadRegisterRejectsUnusableDocuments(t *testing.T) {
	cases := map[string]string{
		"no verantwoordelijke":        `{"base_uri": "https://l.test/v", "verwerkingsactiviteiten": [{"activiteitcode": "a", "versie": "v1", "naam": "n", "doel": "d", "grondslag": {"soort": "toestemming"}}]}`,
		"no base_uri":                 `{"verwerkingsactiviteiten": [{"verantwoordelijke": "BD", "activiteitcode": "a", "versie": "v1", "naam": "n", "doel": "d", "grondslag": {"soort": "toestemming"}}]}`,
		"relative base_uri":           `{"base_uri": "/verwerkingsactiviteiten", "verwerkingsactiviteiten": [{"verantwoordelijke": "BD", "activiteitcode": "a", "versie": "v1", "naam": "n", "doel": "d", "grondslag": {"soort": "toestemming"}}]}`,
		"no activities":               `{"base_uri": "https://l.test/v", "verwerkingsactiviteiten": []}`,
		"unversioned entry":           `{"base_uri": "https://l.test/v", "verwerkingsactiviteiten": [{"verantwoordelijke": "BD", "activiteitcode": "a", "versie": "1", "naam": "n", "doel": "d", "grondslag": {"soort": "toestemming"}}]}`,
		"uppercase code":              `{"base_uri": "https://l.test/v", "verwerkingsactiviteiten": [{"verantwoordelijke": "BD", "activiteitcode": "BD", "versie": "v1", "naam": "n", "doel": "d", "grondslag": {"soort": "toestemming"}}]}`,
		"missing doel":                `{"base_uri": "https://l.test/v", "verwerkingsactiviteiten": [{"verantwoordelijke": "BD", "activiteitcode": "a", "versie": "v1", "naam": "n", "grondslag": {"soort": "toestemming"}}]}`,
		"missing grondslag":           `{"base_uri": "https://l.test/v", "verwerkingsactiviteiten": [{"verantwoordelijke": "BD", "activiteitcode": "a", "versie": "v1", "naam": "n", "doel": "d"}]}`,
		"grondslag not an AVG ground": `{"base_uri": "https://l.test/v", "verwerkingsactiviteiten": [{"verantwoordelijke": "BD", "activiteitcode": "a", "versie": "v1", "naam": "n", "doel": "d", "grondslag": {"soort": "wettelijke taak"}}]}`,
		"unknown field":               `{"base_uri": "https://l.test/v", "activities": [], "verwerkingsactiviteiten": [{"verantwoordelijke": "BD", "activiteitcode": "a", "versie": "v1", "naam": "n", "doel": "d", "grondslag": {"soort": "toestemming"}}]}`,
		"duplicate reference":         `{"base_uri": "https://l.test/v", "verwerkingsactiviteiten": [{"verantwoordelijke": "BD", "activiteitcode": "a", "versie": "v1", "naam": "n", "doel": "d", "grondslag": {"soort": "toestemming"}}, {"verantwoordelijke": "BD", "activiteitcode": "a", "versie": "v1", "naam": "n", "doel": "d", "grondslag": {"soort": "toestemming"}}]}`,
		// A second document or trailing garbage: the other readers reject the
		// whole file, so the logbook must too.
		"trailing data":   `{"base_uri": "https://l.test/v", "verwerkingsactiviteiten": [{"verantwoordelijke": "BD", "activiteitcode": "a", "versie": "v1", "naam": "n", "doel": "d", "grondslag": {"soort": "toestemming"}}]} x`,
		"second document": `{"base_uri": "https://l.test/v", "verwerkingsactiviteiten": [{"verantwoordelijke": "BD", "activiteitcode": "a", "versie": "v1", "naam": "n", "doel": "d", "grondslag": {"soort": "toestemming"}}]} {}`,
		// One bad entry of another organisation still stops every logbook.
		"bad entry elsewhere": `{"base_uri": "https://l.test/v", "verwerkingsactiviteiten": [{"verantwoordelijke": "BD", "activiteitcode": "a", "versie": "v1", "naam": "n", "doel": "d", "grondslag": {"soort": "toestemming"}}, {"verantwoordelijke": "X", "activiteitcode": "b", "versie": "v1", "naam": "n", "doel": "d", "grondslag": {"soort": "wettelijke taak"}}]}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := LoadRegister(writeRegister(t, body), "BD"); err == nil {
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
		verantwoordelijke string
		references        []string
	}{
		"Belastingdienst": {
			verantwoordelijke: "Belastingdienst",
			references: []string{
				"https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten/bd-identiteit-ontsleuteling/v1",
				"https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten/bd-bronquery-doorgifte/v1",
				"https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten/bd-bronquery-doorgifte-bedrijf/v1",
				// The delivery record the sidecar writes to its delivery logbook.
				"https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten/bd-levering-onder-toestemming/v1",
				"https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten/bd-ib-2025/v1",
				"https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten/bd-btw-registratie/v1",
				"https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten/bd-ib-2024/v1",
			},
		},
		"RvIG": {
			verantwoordelijke: "RvIG",
			references: []string{
				"https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten/brp-identiteit-ontsleuteling/v1",
				"https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten/brp-bronquery-doorgifte/v1",
				// The delivery record the sidecar writes to its delivery logbook.
				"https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten/brp-levering-onder-toestemming/v1",
				"https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten/brp-akte-overlijden/v1",
				"https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten/brp-persoonsgegevens-verstrekking/v1",
			},
		},
		"Hypotheek-BV": {
			verantwoordelijke: "Hypotheek-BV",
			references: []string{
				"https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten/hbv-inkomensgegevens-opvragen/v1",
			},
		},
		"LVG": {
			verantwoordelijke: "Landelijke Voorziening Gebouwen (LVG)",
			references: []string{
				"https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten/lvg-identiteit-ontsleuteling/v1",
				"https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten/lvg-bronquery-doorgifte/v1",
				"https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten/lvg-vbo-eigendom/v1",
				"https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten/lvg-levering-onder-toestemming/v1",
			},
		},
		"Installatie Register": {
			verantwoordelijke: "Installatie Register",
			references: []string{
				"https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten/ir-eigendom-controleren/v1",
			},
		},
		// GBO is one organisation; its logbooks (toestemming, EUDI adapter)
		// each take all of GBO's activities.
		"GBO": {
			verantwoordelijke: "GBO",
			references: []string{
				"https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten/gbo-toestemming-verlenen/v1",
				"https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten/gbo-toestemming-intrekken/v1",
				"https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten/gbo-toestemming-status/v1",
				"https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten/gbo-toestemming-inzage/v1",
				// The register reading the sources' logbooks back.
				"https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten/gbo-toestemming-gebruik-lezen/v1",
				// Signing a new proof on a refresh.
				"https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten/gbo-toestemmingsbewijs-vernieuwen/v1",
				"https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten/gbo-bsn-pseudonimisering/v1",
				"https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten/gbo-pid-bsn-extractie/v1",
				"https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten/gbo-bsn-ontvangst-aanvrager/v1",
				"https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten/gbo-bsn-uit-inloggen/v1",
				"https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten/gbo-ebwoid-kvk-extractie/v1",
				"https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten/gbo-attestatie-samenstellen/v1",
			},
		},
	}
	for name, testCase := range cases {
		t.Run(name, func(t *testing.T) {
			register, err := LoadRegister(shippedRegister, testCase.verantwoordelijke)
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

// Every activity in the shipped register belongs to an organisation one of
// the tests above names: an activity of an organisation without a logbook is
// one no record can ever reference.
func TestShippedRegisterHasNoOrphans(t *testing.T) {
	payload, err := os.ReadFile(shippedRegister)
	if err != nil {
		t.Fatalf("read shipped register: %v", err)
	}
	var document Register
	if err := json.Unmarshal(payload, &document); err != nil {
		t.Fatalf("parse shipped register: %v", err)
	}
	known := map[string]bool{
		"Belastingdienst": true, "RvIG": true, "Hypotheek-BV": true, "GBO": true,
		"Landelijke Voorziening Gebouwen (LVG)": true, "Installatie Register": true,
	}
	for _, activity := range document.Activities {
		if !known[activity.Verantwoordelijke] {
			t.Errorf("%s: verantwoordelijke %q has no logbook", activity.ID, activity.Verantwoordelijke)
		}
	}
}
