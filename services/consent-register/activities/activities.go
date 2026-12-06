// Package activities describes verwerkingsactiviteiten for the register from
// the Registers van Verwerkingsactiviteiten: one read-only JSON file per
// organisation, the same files the logbooks validate their writes against
// (services/ldv-logboek/config, mounted at CONSENT_ACTIVITY_REGISTERS_DIR).
//
// The files are read once, at start. A change takes a restart. Each activity
// is keyed on its full URI, the organisation's base_uri plus activiteitcode
// plus versie: the URI a logbook record carries.
//
// Demo shortcut: the files stand in for each Verantwoordelijke's published
// register. A real deployment reads those, where they are published.
package activities

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"consent-register/uses"
)

// Index implements uses.Activities over the register files. Use Load.
type Index struct {
	byURI map[string]uses.Activity
}

// registerFile is what the register reads of one organisation's file. The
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
// out and named in the returned errors, for the caller's log; its activities
// then get activity_unavailable. An error for the directory itself leaves
// the index empty.
func Load(dir string) (*Index, []error) {
	index := &Index{byURI: map[string]uses.Activity{}}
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
		i.byURI[uri] = uses.Activity{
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

// Lookup implements uses.Activities. It never waits: the index is in memory.
func (i *Index) Lookup(_ context.Context, uri string) (uses.Activity, error) {
	if activity, ok := i.byURI[uri]; ok {
		return activity, nil
	}
	return uses.Activity{}, uses.ErrUnknownActivity
}
