package activities

import (
	"os"
	"path/filepath"
	"testing"
)

// The files the logbooks validate against, as compose mounts them.
const registers = "../../../ldv-logboek/config"

func TestTheRegisterFilesDescribeTheirActivities(t *testing.T) {
	index, errs := Load(registers)
	if len(errs) != 0 {
		t.Fatalf("errors: %v", errs)
	}
	const uri = "https://logboek.belastingdienst.nl/verwerkingsactiviteiten/bd-levering-onder-toestemming/v1"
	activity, ok := index.Lookup(uri)
	if !ok || activity.URI != uri || activity.Verantwoordelijke != "Belastingdienst" || activity.Name == "" ||
		activity.GrondslagSoort != "toestemming" {
		t.Errorf("activity = %+v", activity)
	}
}

// Two organisations may name the same activiteitcode: only the full URI
// identifies an activity. A file that cannot be read is left out.
func TestAnActivityIsKeyedOnItsFullURI(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a.json", `{"verantwoordelijke":"A","base_uri":"https://a.test/v/","verwerkingsactiviteiten":[{"activiteitcode":"x","versie":"v1","naam":"A doet x"}]}`)
	write(t, dir, "b.json", `{"verantwoordelijke":"B","base_uri":"https://b.test/v","verwerkingsactiviteiten":[{"activiteitcode":"x","versie":"v1","naam":"B doet x"}]}`)
	write(t, dir, "kapot.json", `{`)
	index, errs := Load(dir)
	if len(errs) != 1 || index.Len() != 2 {
		t.Fatalf("errs %v, len %d", errs, index.Len())
	}
	a, _ := index.Lookup("https://a.test/v/x/v1")
	b, _ := index.Lookup("https://b.test/v/x/v1")
	if a.Name != "A doet x" || b.Name != "B doet x" {
		t.Errorf("a = %+v, b = %+v", a, b)
	}
	if _, ok := (*Index)(nil).Lookup("https://a.test/v/x/v1"); ok {
		t.Error("a nil index described an activity")
	}
}

func write(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}
