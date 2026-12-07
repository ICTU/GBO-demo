package activities

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"consent-register/uses"
)

// The file the logbooks validate against, as compose mounts it.
const register = "../../../registers/verwerkingsactiviteiten.json"

const deliveryURI = "https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten/bd-levering-onder-toestemming/v1"

func TestTheRegisterDescribesTheDelivery(t *testing.T) {
	index, err := Load(register)
	if err != nil {
		t.Fatal(err)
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

// Each activity carries its own Verantwoordelijke, so one file describes the
// activities of several organisations.
func TestEachActivityNamesItsVerantwoordelijke(t *testing.T) {
	path := write(t, `{"base_uri":"https://r.test/verwerkingsactiviteiten/","verwerkingsactiviteiten":[
		{"verantwoordelijke":"A","activiteitcode":"a-x","versie":"v1","naam":"A doet x","doel":"d","grondslag":{"soort":"toestemming"}},
		{"verantwoordelijke":"B","activiteitcode":"b-x","versie":"v1","naam":"B doet x","doel":"d","grondslag":{"soort":"overeenkomst"}}]}`)
	index, err := Load(path)
	if err != nil || index.Len() != 2 {
		t.Fatalf("err %v, len %d", err, index.Len())
	}
	a, _ := index.Lookup(context.Background(), "https://r.test/verwerkingsactiviteiten/a-x/v1")
	b, _ := index.Lookup(context.Background(), "https://r.test/verwerkingsactiviteiten/b-x/v1")
	if a.Verantwoordelijke != "A" || b.Verantwoordelijke != "B" || b.GrondslagSoort != "overeenkomst" {
		t.Errorf("a = %+v, b = %+v", a, b)
	}
}

// A file that cannot be read describes nothing; the caller logs the error.
func TestAnUnreadableFileDescribesNothing(t *testing.T) {
	for name, path := range map[string]string{
		"broken":  write(t, `{`),
		"missing": filepath.Join(t.TempDir(), "weg.json"),
		"no base": write(t, `{"verwerkingsactiviteiten":[]}`),
	} {
		index, err := Load(path)
		if err == nil || index.Len() != 0 {
			t.Errorf("%s: err %v, len %d", name, err, index.Len())
		}
		if _, err := index.Lookup(context.Background(), deliveryURI); !errors.Is(err, uses.ErrUnknownActivity) {
			t.Errorf("%s: lookup err = %v", name, err)
		}
	}
}

func write(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "verwerkingsactiviteiten.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
