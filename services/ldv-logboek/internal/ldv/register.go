package ldv

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// A Register is this logbook's view of the Register van
// Verwerkingsactiviteiten: the activities of its own Verantwoordelijke. LDV
// requires every record to name the verwerkingsactiviteit it belongs to, by a
// reference a reader can resolve; the logbook validates every write against
// this view, so a record can never reference an entry that is not there, nor
// one of another organisation.
//
// The register is one read-only file for the whole chain (REGISTER_PATH,
// registers/verwerkingsactiviteiten.json in the repository). Each activity
// names its Verantwoordelijke; a logbook takes the ones of its own
// (REGISTER_VERANTWOORDELIJKE). The consent register and the developer portal
// read the same file to describe an activity to a reader.
//
// Demo shortcut: one fictitious central register stands in for the register
// each Verantwoordelijke publishes itself.
type Register struct {
	// Verantwoordelijke is the organisation this logbook belongs to. The
	// document has none at the top; Load sets it.
	Verantwoordelijke string `json:"-"`
	// BaseURI is where the register's entries live. Every activity's URI is
	// this plus /<activiteitcode>/<versie>, and that URI is what a record
	// carries: dpl.core.processing_activity_id is a URI (§3.2.2.9).
	BaseURI string `json:"base_uri"`
	// Disclaimer is carried into every served entry so nobody mistakes the
	// stand-in for a register of record.
	Disclaimer string     `json:"disclaimer,omitempty"`
	Activities []Activity `json:"verwerkingsactiviteiten"`

	byURI map[string]Activity
}

// Grondslag is the lawful basis of an activity: one of the six grounds of
// AVG article 6(1), and a toelichting in prose.
type Grondslag struct {
	Soort       string `json:"soort"`
	Toelichting string `json:"toelichting,omitempty"`
}

// GrondslagSoorten is the closed list of grounds, in the order of article
// 6(1), a to f.
var GrondslagSoorten = []string{
	"toestemming", "overeenkomst", "wettelijke_verplichting",
	"vitaal_belang", "algemeen_belang_of_openbaar_gezag", "gerechtvaardigd_belang",
}

// Activity is one verwerkingsactiviteit. The logbook enforces only that a
// record's reference resolves; the other fields describe it to a reader.
type Activity struct {
	// Verantwoordelijke is the organisation responsible for the activity.
	Verantwoordelijke string    `json:"verantwoordelijke"`
	ID                string    `json:"activiteitcode"`
	Version           string    `json:"versie"`
	Name              string    `json:"naam"`
	Doel              string    `json:"doel"`
	Grondslag         Grondslag `json:"grondslag"`
	// ScopeID links the activity back to the dienstencatalogus scope it was
	// derived from, where there is one (`bd:ib:2025`).
	ScopeID                    string   `json:"scope_id,omitempty"`
	CategorieenBetrokkenen     []string `json:"categorieen_betrokkenen,omitempty"`
	CategorieenPersoonsgegeven []string `json:"categorieen_persoonsgegevens,omitempty"`
	// Ontvangers names who the data goes to. Empty for processings that do
	// not leave the Verantwoordelijke.
	Ontvangers []string `json:"ontvangers,omitempty"`
}

// URI is what a record carries and what the register serves.
func (a Activity) URI(baseURI string) string {
	return strings.TrimRight(baseURI, "/") + "/" + a.ID + "/" + a.Version
}

// identifierPattern constrains an activiteitcode, and versionPattern its
// versie. They double as path validators for the register endpoint, so a
// lookup can never be talked into traversing out of the map.
var (
	identifierPattern = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)
	versionPattern    = regexp.MustCompile(`^v[0-9]+$`)
)

// ParseRegister reads a register document, checks all of it and keeps the
// activities of one Verantwoordelijke. It fails on an empty or inconsistent
// document, and when the Verantwoordelijke has no activities in it: a logbook
// does not start with a register that would reject writes it should accept.
func ParseRegister(payload []byte, verantwoordelijke string) (*Register, error) {
	var register Register
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&register); err != nil {
		return nil, fmt.Errorf("parse verwerkingsactiviteiten register: %w", err)
	}
	// One document and nothing after it: the other readers parse the whole
	// file, so a logbook must not start on a file they would reject.
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parse verwerkingsactiviteiten register: unexpected data after the document")
	}
	if err := register.check(); err != nil {
		return nil, err
	}
	if err := register.selectOwn(verantwoordelijke); err != nil {
		return nil, err
	}
	return &register, nil
}

// LoadRegister reads a register document from a file and keeps the
// activities of one Verantwoordelijke.
func LoadRegister(path, verantwoordelijke string) (*Register, error) {
	payload, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read verwerkingsactiviteiten register: %w", err)
	}
	return ParseRegister(payload, verantwoordelijke)
}

// check validates the whole document, every organisation's activities
// included: one bad entry anywhere is a register no logbook starts on.
func (r *Register) check() error {
	base, err := url.Parse(strings.TrimSpace(r.BaseURI))
	if err != nil || !base.IsAbs() || base.Host == "" {
		return fmt.Errorf("register needs an absolute base_uri, got %q", r.BaseURI)
	}
	if len(r.Activities) == 0 {
		return fmt.Errorf("register has no verwerkingsactiviteiten")
	}
	seen := make(map[string]bool, len(r.Activities))
	for _, activity := range r.Activities {
		if strings.TrimSpace(activity.Verantwoordelijke) == "" {
			return fmt.Errorf("verwerkingsactiviteit %q has no verantwoordelijke", activity.ID)
		}
		if !identifierPattern.MatchString(activity.ID) || !versionPattern.MatchString(activity.Version) {
			return fmt.Errorf("verwerkingsactiviteit %q/%q: activiteitcode must be kebab-case and versie must look like 'v1'", activity.ID, activity.Version)
		}
		if strings.TrimSpace(activity.Name) == "" || strings.TrimSpace(activity.Doel) == "" {
			return fmt.Errorf("verwerkingsactiviteit %q: naam and doel are mandatory", activity.ID)
		}
		if !slices.Contains(GrondslagSoorten, activity.Grondslag.Soort) {
			return fmt.Errorf("verwerkingsactiviteit %q: grondslag.soort %q is not an AVG article 6(1) ground", activity.ID, activity.Grondslag.Soort)
		}
		uri := activity.URI(r.BaseURI)
		if seen[uri] {
			return fmt.Errorf("verwerkingsactiviteit %q is declared twice", uri)
		}
		seen[uri] = true
	}
	return nil
}

// selectOwn keeps the activities of one Verantwoordelijke and indexes them.
func (r *Register) selectOwn(verantwoordelijke string) error {
	verantwoordelijke = strings.TrimSpace(verantwoordelijke)
	if verantwoordelijke == "" {
		return fmt.Errorf("no verantwoordelijke given: a logbook belongs to one organisation")
	}
	r.Verantwoordelijke = verantwoordelijke
	own := make([]Activity, 0, len(r.Activities))
	r.byURI = make(map[string]Activity)
	for _, activity := range r.Activities {
		if activity.Verantwoordelijke != verantwoordelijke {
			continue
		}
		own = append(own, activity)
		r.byURI[activity.URI(r.BaseURI)] = activity
	}
	if len(own) == 0 {
		return fmt.Errorf("register has no verwerkingsactiviteiten for verantwoordelijke %q", verantwoordelijke)
	}
	r.Activities = own
	return nil
}

// Resolve looks up an activity by its URI, which is what a record carries.
func (r *Register) Resolve(uri string) (Activity, bool) {
	activity, ok := r.byURI[uri]
	return activity, ok
}

// ResolveLocal looks up an activity by the activiteitcode and versie in a
// request path.
func (r *Register) ResolveLocal(id, version string) (Activity, bool) {
	if !identifierPattern.MatchString(id) || !versionPattern.MatchString(version) {
		return Activity{}, false
	}
	return r.Resolve(Activity{ID: id, Version: version}.URI(r.BaseURI))
}

// URIs lists every entry, sorted, for the register's index endpoint and for
// error messages that would otherwise leave a caller guessing.
func (r *Register) URIs() []string {
	uris := make([]string, 0, len(r.byURI))
	for uri := range r.byURI {
		uris = append(uris, uri)
	}
	sort.Strings(uris)
	return uris
}
