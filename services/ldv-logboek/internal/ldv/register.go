package ldv

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// A Register is this logbook's copy of its Verantwoordelijke's Register van
// Verwerkingsactiviteiten. LDV requires every record to name the
// verwerkingsactiviteit it belongs to, by a reference a reader can resolve;
// the logbook validates every write against this copy, so a record can
// never reference an entry that is not there.
//
// The copy comes from the verwerkingsactiviteitenregister: the logbook
// fetches its organisation's complete edition at start and every few
// minutes, and replaces its copy with each valid one (see main and
// package registersync). The document format is the register's own.
type Register struct {
	// Organisatie is the organisation's key in the register.
	Organisatie string `json:"organisatie"`
	// Verantwoordelijke is the organisation this register (and the logbook
	// serving it) belongs to.
	Verantwoordelijke string `json:"verantwoordelijke"`
	// BaseURI is where this register's entries live. Every activity's URI is
	// this plus /<activiteitcode>/<versie>, and that URI is what a record
	// carries: dpl.core.processing_activity_id is a URI (§3.2.2.9).
	BaseURI string `json:"base_uri"`
	// Disclaimer is carried into every served entry so nobody mistakes the
	// stand-in for a register of record.
	Disclaimer string `json:"disclaimer,omitempty"`
	// Editie identifies the edition this copy is, when it came from the
	// register.
	Editie     string     `json:"editie,omitempty"`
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
	ID        string    `json:"activiteitcode"`
	Version   string    `json:"versie"`
	Name      string    `json:"naam"`
	Doel      string    `json:"doel"`
	Grondslag Grondslag `json:"grondslag"`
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

// ParseRegister reads a register document (an edition, or a file in the
// same format) and indexes it. It fails on an empty or inconsistent
// document: a logbook keeps the copy it has rather than take one that
// would reject writes it should accept.
func ParseRegister(payload []byte) (*Register, error) {
	var register Register
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&register); err != nil {
		return nil, fmt.Errorf("parse verwerkingsactiviteiten register: %w", err)
	}
	if err := register.index(); err != nil {
		return nil, err
	}
	return &register, nil
}

// LoadRegister reads a register document from a file.
func LoadRegister(path string) (*Register, error) {
	payload, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read verwerkingsactiviteiten register: %w", err)
	}
	return ParseRegister(payload)
}

func (r *Register) index() error {
	if strings.TrimSpace(r.Verantwoordelijke) == "" {
		return fmt.Errorf("register has no verantwoordelijke")
	}
	base, err := url.Parse(strings.TrimSpace(r.BaseURI))
	if err != nil || !base.IsAbs() || base.Host == "" {
		return fmt.Errorf("register %q needs an absolute base_uri, got %q", r.Verantwoordelijke, r.BaseURI)
	}
	if len(r.Activities) == 0 {
		return fmt.Errorf("register %q has no verwerkingsactiviteiten", r.Verantwoordelijke)
	}
	r.byURI = make(map[string]Activity, len(r.Activities))
	for _, activity := range r.Activities {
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
		if _, duplicate := r.byURI[uri]; duplicate {
			return fmt.Errorf("verwerkingsactiviteit %q is declared twice", uri)
		}
		r.byURI[uri] = activity
	}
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
