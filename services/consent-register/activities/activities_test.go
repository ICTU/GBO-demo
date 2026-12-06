package activities

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"consent-register/uses"
)

// The files the logbooks validate against, as compose mounts them.
const registers = "../../ldv-logboek/config"

const deliveryURI = "https://logboek.belastingdienst.nl/verwerkingsactiviteiten/bd-levering-onder-toestemming/v1"

func TestTheRegisterFilesDescribeTheDelivery(t *testing.T) {
	index, errs := Load(registers)
	if len(errs) != 0 {
		t.Fatalf("errors: %v", errs)
	}
	activity, err := index.Lookup(context.Background(), deliveryURI)
	if err != nil {
		t.Fatal(err)
	}
	if activity.URI != deliveryURI || activity.ID != "bd-levering-onder-toestemming" || activity.Version != "v1" ||
		activity.Verantwoordelijke != "Belastingdienst" || activity.Name == "" || activity.Doel == "" ||
		activity.GrondslagSoort != "toestemming" || activity.Grondslag == "" {
		t.Errorf("activity = %+v", activity)
	}
}

// Two organisations may name the same activiteitcode: only the full URI,
// with the organisation's own base address, identifies an activity.
func TestAnActivityIsKeyedOnItsFullURI(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a.json", `{"verantwoordelijke":"A","base_uri":"https://a.test/verwerkingsactiviteiten/","verwerkingsactiviteiten":[{"activiteitcode":"x","versie":"v1","naam":"A doet x","doel":"d","grondslag":{"soort":"toestemming"}}]}`)
	write(t, dir, "b.json", `{"verantwoordelijke":"B","base_uri":"https://b.test/verwerkingsactiviteiten","verwerkingsactiviteiten":[{"activiteitcode":"x","versie":"v1","naam":"B doet x","doel":"d","grondslag":{"soort":"overeenkomst"}}]}`)
	index, errs := Load(dir)
	if len(errs) != 0 || index.Len() != 2 {
		t.Fatalf("errs %v, len %d", errs, index.Len())
	}
	a, _ := index.Lookup(context.Background(), "https://a.test/verwerkingsactiviteiten/x/v1")
	b, _ := index.Lookup(context.Background(), "https://b.test/verwerkingsactiviteiten/x/v1")
	if a.Name != "A doet x" || b.Name != "B doet x" || b.GrondslagSoort != "overeenkomst" {
		t.Errorf("a = %+v, b = %+v", a, b)
	}
}

// A file that cannot be read is named and left out; the others still
// describe their activities.
func TestABrokenFileLeavesTheOthers(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a.json", `{"verantwoordelijke":"A","base_uri":"https://a.test/v","verwerkingsactiviteiten":[{"activiteitcode":"x","versie":"v1","naam":"n","doel":"d"}]}`)
	write(t, dir, "kapot.json", `{`)
	index, errs := Load(dir)
	if len(errs) != 1 || index.Len() != 1 {
		t.Fatalf("errs %v, len %d", errs, index.Len())
	}
}

func TestAnUnknownURIIsUnknown(t *testing.T) {
	index, _ := Load(t.TempDir())
	if _, err := index.Lookup(context.Background(), deliveryURI); !errors.Is(err, uses.ErrUnknownActivity) {
		t.Fatalf("err = %v", err)
	}
}

func write(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}
