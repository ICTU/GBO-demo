// Package activities describes verwerkingsactiviteiten for the developer
// portal's LDV chain view from the Register van Verwerkingsactiviteiten: one
// read-only JSON file for the whole chain, the same file the logbooks
// validate their writes against (registers/verwerkingsactiviteiten.json,
// mounted at LDV_ACTIVITY_REGISTER_PATH).
//
// The file is read once, at start. A change takes a restart. Each activity
// is keyed on its full URI, the register's base_uri plus activiteitcode plus
// versie: the URI a logbook record carries. Each activity names its own
// Verantwoordelijke.
package activities

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
)

// Activity is one verwerkingsactiviteit as its register describes it.
// Grondslag is the toelichting of the lawful basis, GrondslagSoort the AVG
// article 6(1) ground.
type Activity struct {
	URI                         string   `json:"uri"`
	ID                          string   `json:"id"`
	Version                     string   `json:"version"`
	Name                        string   `json:"name"`
	Verantwoordelijke           string   `json:"verantwoordelijke"`
	Doel                        string   `json:"doel"`
	Grondslag                   string   `json:"grondslag"`
	GrondslagSoort              string   `json:"grondslag_soort"`
	CategorieenBetrokkenen      []string `json:"categorieen_betrokkenen"`
	CategorieenPersoonsgegevens []string `json:"categorieen_persoonsgegevens"`
	Ontvangers                  []string `json:"ontvangers"`
}

// Index describes activities by their full URI. Use Load; the zero value
// describes nothing.
type Index struct {
	byURI map[string]Activity
}

// registerFile is what the portal reads of the file. The logbook validates
// the format strictly; here unknown fields are ignored.
type registerFile struct {
	BaseURI    string `json:"base_uri"`
	Activities []struct {
		Verantwoordelijke string `json:"verantwoordelijke"`
		ID                string `json:"activiteitcode"`
		Version           string `json:"versie"`
		Name              string `json:"naam"`
		Doel              string `json:"doel"`
		Grondslag         struct {
			Soort       string `json:"soort"`
			Toelichting string `json:"toelichting"`
		} `json:"grondslag"`
		CategorieenBetrokkenen      []string `json:"categorieen_betrokkenen"`
		CategorieenPersoonsgegevens []string `json:"categorieen_persoonsgegevens"`
		Ontvangers                  []string `json:"ontvangers"`
	} `json:"verwerkingsactiviteiten"`
}

// Load reads the register file at path. When it cannot be read, the index is
// empty and the error is for the caller's log; the view then shows URIs
// alone.
func Load(path string) (*Index, error) {
	index := &Index{byURI: map[string]Activity{}}
	payload, err := os.ReadFile(path)
	if err != nil {
		return index, err
	}
	var file registerFile
	if err := json.Unmarshal(payload, &file); err != nil {
		return index, err
	}
	base := strings.TrimRight(strings.TrimSpace(file.BaseURI), "/")
	if base == "" {
		return index, errors.New("no base_uri")
	}
	for _, a := range file.Activities {
		uri := base + "/" + a.ID + "/" + a.Version
		index.byURI[uri] = Activity{
			URI:                         uri,
			ID:                          a.ID,
			Version:                     a.Version,
			Name:                        a.Name,
			Verantwoordelijke:           a.Verantwoordelijke,
			Doel:                        a.Doel,
			Grondslag:                   a.Grondslag.Toelichting,
			GrondslagSoort:              a.Grondslag.Soort,
			CategorieenBetrokkenen:      a.CategorieenBetrokkenen,
			CategorieenPersoonsgegevens: a.CategorieenPersoonsgegevens,
			Ontvangers:                  a.Ontvangers,
		}
	}
	return index, nil
}

// Len is how many activities the index describes, for the start-up log.
func (i *Index) Len() int { return len(i.byURI) }

// Lookup describes one activity by its full URI.
func (i *Index) Lookup(uri string) (Activity, bool) {
	if i == nil {
		return Activity{}, false
	}
	activity, ok := i.byURI[uri]
	return activity, ok
}
