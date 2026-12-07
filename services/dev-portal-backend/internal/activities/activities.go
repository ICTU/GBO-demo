// Package activities describes verwerkingsactiviteiten for the developer
// portal's LDV chain view from the Registers van Verwerkingsactiviteiten:
// one read-only JSON file per organisation, the same files the logbooks
// validate their writes against (services/ldv-logboek/config, mounted at
// LDV_ACTIVITY_REGISTERS_DIR).
//
// The files are read once, at start. A change takes a restart. Each activity
// is keyed on its full URI, the organisation's base_uri plus activiteitcode
// plus versie: the URI a logbook record carries.
package activities

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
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

// registerFile is what the portal reads of one organisation's file. The
// logbook validates the format strictly; here unknown fields are ignored.
type registerFile struct {
	Verantwoordelijke string `json:"verantwoordelijke"`
	BaseURI           string `json:"base_uri"`
	Activities        []struct {
		ID        string `json:"activiteitcode"`
		Version   string `json:"versie"`
		Name      string `json:"naam"`
		Doel      string `json:"doel"`
		Grondslag struct {
			Soort       string `json:"soort"`
			Toelichting string `json:"toelichting"`
		} `json:"grondslag"`
		CategorieenBetrokkenen      []string `json:"categorieen_betrokkenen"`
		CategorieenPersoonsgegevens []string `json:"categorieen_persoonsgegevens"`
		Ontvangers                  []string `json:"ontvangers"`
	} `json:"verwerkingsactiviteiten"`
}

// Load reads every *.json file in dir. A file that cannot be read is left
// out and named in the returned errors, for the caller's log; the view then
// shows its URIs alone.
func Load(dir string) (*Index, []error) {
	index := &Index{byURI: map[string]Activity{}}
	paths, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return index, []error{err}
	}
	if len(paths) == 0 {
		return index, []error{fmt.Errorf("no register files in %s", dir)}
	}
	sort.Strings(paths)
	var errs []error
	for _, path := range paths {
		if err := index.add(path); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", filepath.Base(path), err))
		}
	}
	return index, errs
}

func (i *Index) add(path string) error {
	payload, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var file registerFile
	if err := json.Unmarshal(payload, &file); err != nil {
		return err
	}
	base := strings.TrimRight(strings.TrimSpace(file.BaseURI), "/")
	if base == "" {
		return errors.New("no base_uri")
	}
	for _, a := range file.Activities {
		uri := base + "/" + a.ID + "/" + a.Version
		i.byURI[uri] = Activity{
			URI:                         uri,
			ID:                          a.ID,
			Version:                     a.Version,
			Name:                        a.Name,
			Verantwoordelijke:           file.Verantwoordelijke,
			Doel:                        a.Doel,
			Grondslag:                   a.Grondslag.Toelichting,
			GrondslagSoort:              a.Grondslag.Soort,
			CategorieenBetrokkenen:      a.CategorieenBetrokkenen,
			CategorieenPersoonsgegevens: a.CategorieenPersoonsgegevens,
			Ontvangers:                  a.Ontvangers,
		}
	}
	return nil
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
