// Package activities describes verwerkingsactiviteiten for the register from
// the Register van Verwerkingsactiviteiten: one read-only JSON file for the
// whole chain, the same file the logbooks validate their writes against
// (registers/verwerkingsactiviteiten.json, mounted at
// CONSENT_ACTIVITY_REGISTER_PATH).
//
// The file is read once, at start. A change takes a restart. Each activity
// is keyed on its full URI, the register's base_uri plus activiteitcode plus
// versie: the URI a logbook record carries. Each activity names its own
// Verantwoordelijke.
//
// Demo shortcut: one fictitious central register stands in for the register
// each Verantwoordelijke publishes itself. A real deployment reads those,
// where they are published.
package activities

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"

	"consent-register/uses"
)

// Index implements uses.Activities over the register file. Use Load.
type Index struct {
	byURI map[string]uses.Activity
}

// registerFile is what the register reads of the file. The logbook validates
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
// empty and the error is for the caller's log; every activity then gets
// activity_unavailable.
func Load(path string) (*Index, error) {
	index := &Index{byURI: map[string]uses.Activity{}}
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
		index.byURI[uri] = uses.Activity{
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

// Lookup implements uses.Activities. It never waits: the index is in memory.
func (i *Index) Lookup(_ context.Context, uri string) (uses.Activity, error) {
	if activity, ok := i.byURI[uri]; ok {
		return activity, nil
	}
	return uses.Activity{}, uses.ErrUnknownActivity
}
