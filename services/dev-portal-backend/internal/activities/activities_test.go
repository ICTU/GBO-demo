package activities

import (
	"os"
	"path/filepath"
	"testing"
)

// The file the logbooks validate against, as compose mounts it.
const register = "../../../../registers/verwerkingsactiviteiten.json"

func TestTheRegisterDescribesItsActivities(t *testing.T) {
	index, err := Load(register)
	if err != nil {
		t.Fatal(err)
	}
	const uri = "https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten/bd-levering-onder-toestemming/v1"
	activity, ok := index.Lookup(uri)
	if !ok || activity.URI != uri || activity.Verantwoordelijke != "Belastingdienst" || activity.Name == "" ||
		activity.GrondslagSoort != "toestemming" {
		t.Errorf("activity = %+v", activity)
	}
}

// Each activity carries its own Verantwoordelijke. A file that cannot be read
// describes nothing.
func TestEachActivityNamesItsVerantwoordelijke(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "verwerkingsactiviteiten.json")
	body := `{"base_uri":"https://r.test/v/","verwerkingsactiviteiten":[
		{"verantwoordelijke":"A","activiteitcode":"a-x","versie":"v1","naam":"A doet x"},
		{"verantwoordelijke":"B","activiteitcode":"b-x","versie":"v1","naam":"B doet x"}]}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	index, err := Load(path)
	if err != nil || index.Len() != 2 {
		t.Fatalf("err %v, len %d", err, index.Len())
	}
	a, _ := index.Lookup("https://r.test/v/a-x/v1")
	b, _ := index.Lookup("https://r.test/v/b-x/v1")
	if a.Verantwoordelijke != "A" || b.Name != "B doet x" {
		t.Errorf("a = %+v, b = %+v", a, b)
	}
	if index, err := Load(filepath.Join(dir, "weg.json")); err == nil || index.Len() != 0 {
		t.Errorf("a missing file: err %v, len %d", err, index.Len())
	}
	if _, ok := (*Index)(nil).Lookup("https://r.test/v/a-x/v1"); ok {
		t.Error("a nil index described an activity")
	}
}
