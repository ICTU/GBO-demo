package register

import (
	"encoding/json"
	"strings"
	"testing"
)

// The register's own data must load: every file valid, organisations kept
// apart, every URI under one organisation.
func TestTheDemoDataLoads(t *testing.T) {
	registry, err := LoadDir("../../data")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"belastingdienst", "gbo", "hypotheek-bv", "installatieregister", "lvg", "rvig"}
	var got []string
	for _, document := range registry.Organisations() {
		got = append(got, document.Organisatie)
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("organisations = %v", got)
	}
	resolved, ok := registry.Resolve("https://logboek.hypotheek-bv.test/verwerkingsactiviteiten/hbv-inkomensgegevens-opvragen/v1")
	if !ok || resolved.Organisatie != "hypotheek-bv" || resolved.Verantwoordelijke != "Hypotheek-BV" || resolved.Grondslag.Soort != SoortToestemming {
		t.Fatalf("resolved = %+v, %v", resolved, ok)
	}
	// The GBO activities of the consent register and of the EUDI adapter
	// are one organisation.
	gbo, _ := registry.Edition("gbo")
	if len(gbo.Verwerkingsactiviteiten) != 10 {
		t.Errorf("gbo has %d activities", len(gbo.Verwerkingsactiviteiten))
	}
}

func document() Document {
	return Document{
		Organisatie: "bd", Verantwoordelijke: "Belastingdienst", BaseURI: "https://logboek.example/verwerkingsactiviteiten",
		Verwerkingsactiviteiten: []Activity{{Activiteitcode: "bd-ib-2025", Versie: "v1", Naam: "IB", Doel: "d", Grondslag: Grondslag{Soort: SoortToestemming}}},
	}
}

func TestADocumentIsValidated(t *testing.T) {
	for name, change := range map[string]func(*Document){
		"organisatie not kebab-case": func(d *Document) { d.Organisatie = "Belasting Dienst" },
		"no verantwoordelijke":       func(d *Document) { d.Verantwoordelijke = " " },
		"relative base URI":          func(d *Document) { d.BaseURI = "/verwerkingsactiviteiten" },
		"no activities":              func(d *Document) { d.Verwerkingsactiviteiten = nil },
		"code not kebab-case":        func(d *Document) { d.Verwerkingsactiviteiten[0].Activiteitcode = "BD_IB" },
		"versie not like v1":         func(d *Document) { d.Verwerkingsactiviteiten[0].Versie = "1.0" },
		"no naam":                    func(d *Document) { d.Verwerkingsactiviteiten[0].Naam = "" },
		"no doel":                    func(d *Document) { d.Verwerkingsactiviteiten[0].Doel = "" },
		"grondslag not in the list":  func(d *Document) { d.Verwerkingsactiviteiten[0].Grondslag.Soort = "wettelijke taak" },
		"no grondslag":               func(d *Document) { d.Verwerkingsactiviteiten[0].Grondslag = Grondslag{} },
		"duplicate URI": func(d *Document) {
			d.Verwerkingsactiviteiten = append(d.Verwerkingsactiviteiten, d.Verwerkingsactiviteiten[0])
		},
	} {
		t.Run(name, func(t *testing.T) {
			d := document()
			change(&d)
			if err := d.Validate(); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	if err := document().Validate(); err != nil {
		t.Fatalf("a valid document was refused: %v", err)
	}
}

func TestAnUnknownFieldIsRefused(t *testing.T) {
	payload, _ := json.Marshal(document())
	payload = []byte(strings.Replace(string(payload), `"organisatie"`, `"type":"x","organisatie"`, 1))
	if _, err := Parse(payload); err == nil {
		t.Fatal("accepted an unknown field")
	}
}

// Organisations stay apart: no shared base URI, no URI under two.
func TestOrganisationsStayApart(t *testing.T) {
	other := document()
	other.Organisatie = "other"
	if _, err := New(document(), other); err == nil {
		t.Fatal("two organisations shared a base URI")
	}
	if _, err := New(document(), document()); err == nil {
		t.Fatal("one organisation was declared twice")
	}
}

func TestTheEditionChangesWithItsContent(t *testing.T) {
	a, _ := New(document())
	changed := document()
	changed.Verwerkingsactiviteiten[0].Doel = "anders"
	b, _ := New(changed)
	ea, _ := a.Edition("bd")
	eb, _ := b.Edition("bd")
	again, _ := New(document())
	ec, _ := again.Edition("bd")
	if ea.Editie == eb.Editie || ea.Editie != ec.Editie || !strings.HasPrefix(ea.Editie, "sha256:") {
		t.Fatalf("editions %s %s %s", ea.Editie, eb.Editie, ec.Editie)
	}
}

func TestGetIsPerOrganisation(t *testing.T) {
	registry, _ := New(document())
	if _, ok := registry.Get("bd", "bd-ib-2025", "v1"); !ok {
		t.Fatal("not found")
	}
	for _, args := range [][3]string{{"other", "bd-ib-2025", "v1"}, {"bd", "bd-ib-2025", "v2"}, {"bd", "../x", "v1"}} {
		if _, ok := registry.Get(args[0], args[1], args[2]); ok {
			t.Errorf("found %v", args)
		}
	}
}
