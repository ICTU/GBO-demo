// Package register is the core of the verwerkingsactiviteitenregister: the
// published Registers van Verwerkingsactiviteiten of several organisations,
// each kept apart. It loads one document per organisation, validates it,
// and answers three questions: what is the complete edition of one
// organisation, what is one activity of one organisation, and what does a
// full activity URI (as a logbook record carries it) describe.
//
// The package imports no transport.
package register

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// The six grounds of AVG article 6(1), a to f. Grondslag.Soort is one of
// them; the toelichting says the rest in prose.
const (
	SoortToestemming                   = "toestemming"
	SoortOvereenkomst                  = "overeenkomst"
	SoortWettelijkeVerplichting        = "wettelijke_verplichting"
	SoortVitaalBelang                  = "vitaal_belang"
	SoortAlgemeenBelangOfOpenbaarGezag = "algemeen_belang_of_openbaar_gezag"
	SoortGerechtvaardigdBelang         = "gerechtvaardigd_belang"
)

// Soorten lists the grounds in the order of article 6(1).
var Soorten = []string{
	SoortToestemming, SoortOvereenkomst, SoortWettelijkeVerplichting,
	SoortVitaalBelang, SoortAlgemeenBelangOfOpenbaarGezag, SoortGerechtvaardigdBelang,
}

// Grondslag is the lawful basis of an activity.
type Grondslag struct {
	Soort       string `json:"soort"`
	Toelichting string `json:"toelichting,omitempty"`
}

// Activity is one verwerkingsactiviteit, identified within its
// organisation by its activiteitcode and versie.
type Activity struct {
	Activiteitcode              string    `json:"activiteitcode"`
	Versie                      string    `json:"versie"`
	Naam                        string    `json:"naam"`
	Doel                        string    `json:"doel"`
	Grondslag                   Grondslag `json:"grondslag"`
	ScopeID                     string    `json:"scope_id,omitempty"`
	CategorieenBetrokkenen      []string  `json:"categorieen_betrokkenen"`
	CategorieenPersoonsgegevens []string  `json:"categorieen_persoonsgegevens"`
	Ontvangers                  []string  `json:"ontvangers"`
}

// URI is the activity's identifier as a logbook record carries it in
// dpl.core.processing_activity_id: the organisation's base URI plus
// activiteitcode and versie.
func (a Activity) URI(baseURI string) string {
	return strings.TrimRight(baseURI, "/") + "/" + a.Activiteitcode + "/" + a.Versie
}

// Document is the register of one organisation, as it is kept (one file)
// and as it is published (an edition).
type Document struct {
	// Organisatie is the organisation's key in this register and in its
	// paths, for example "belastingdienst".
	Organisatie string `json:"organisatie"`
	// Verantwoordelijke is the organisation's name.
	Verantwoordelijke       string     `json:"verantwoordelijke"`
	BaseURI                 string     `json:"base_uri"`
	Disclaimer              string     `json:"disclaimer,omitempty"`
	Verwerkingsactiviteiten []Activity `json:"verwerkingsactiviteiten"`
}

// Edition is a complete, identified edition of one organisation's
// register: what a logbook fetches and replaces its copy with.
type Edition struct {
	// Editie identifies this content: equal editions are equal content.
	Editie string `json:"editie"`
	Document
}

// Resolved is one activity with the organisation it belongs to.
type Resolved struct {
	URI               string `json:"uri"`
	Organisatie       string `json:"organisatie"`
	Verantwoordelijke string `json:"verantwoordelijke"`
	Activity
}

var (
	// keyPattern constrains an organisation key and an activiteitcode;
	// versiePattern a versie. They double as path validators.
	keyPattern    = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)
	versiePattern = regexp.MustCompile(`^v[0-9]+$`)
)

// ValidKey reports whether s may be an organisation key or activiteitcode.
func ValidKey(s string) bool { return keyPattern.MatchString(s) }

// ValidVersie reports whether s may be a versie.
func ValidVersie(s string) bool { return versiePattern.MatchString(s) }

// Parse reads and validates one organisation's document.
func Parse(payload []byte) (Document, error) {
	var document Document
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&document); err != nil {
		return Document{}, fmt.Errorf("parse: %w", err)
	}
	if err := document.Validate(); err != nil {
		return Document{}, err
	}
	return document, nil
}

// Validate checks one document on its own.
func (d Document) Validate() error {
	if !ValidKey(d.Organisatie) {
		return fmt.Errorf("organisatie %q must be kebab-case", d.Organisatie)
	}
	if strings.TrimSpace(d.Verantwoordelijke) == "" {
		return fmt.Errorf("%s: verantwoordelijke is mandatory", d.Organisatie)
	}
	base, err := url.Parse(strings.TrimSpace(d.BaseURI))
	if err != nil || !base.IsAbs() || base.Host == "" {
		return fmt.Errorf("%s: base_uri must be an absolute URI, got %q", d.Organisatie, d.BaseURI)
	}
	if len(d.Verwerkingsactiviteiten) == 0 {
		return fmt.Errorf("%s: no verwerkingsactiviteiten", d.Organisatie)
	}
	seen := map[string]bool{}
	for _, activity := range d.Verwerkingsactiviteiten {
		if !ValidKey(activity.Activiteitcode) {
			return fmt.Errorf("%s: activiteitcode %q must be kebab-case", d.Organisatie, activity.Activiteitcode)
		}
		if !ValidVersie(activity.Versie) {
			return fmt.Errorf("%s/%s: versie %q must look like v1", d.Organisatie, activity.Activiteitcode, activity.Versie)
		}
		if strings.TrimSpace(activity.Naam) == "" || strings.TrimSpace(activity.Doel) == "" {
			return fmt.Errorf("%s/%s: naam and doel are mandatory", d.Organisatie, activity.Activiteitcode)
		}
		if !slices.Contains(Soorten, activity.Grondslag.Soort) {
			return fmt.Errorf("%s/%s: grondslag.soort %q is not one of %v", d.Organisatie, activity.Activiteitcode, activity.Grondslag.Soort, Soorten)
		}
		uri := activity.URI(d.BaseURI)
		if seen[uri] {
			return fmt.Errorf("%s: %s is declared twice", d.Organisatie, uri)
		}
		seen[uri] = true
	}
	return nil
}

// Registry holds the documents of every organisation, kept apart.
type Registry struct {
	documents map[string]Document
	editions  map[string]Edition
	byURI     map[string]Resolved
	order     []string
}

// New builds a registry from validated documents. It refuses two
// documents for one organisation, two organisations with one base URI,
// and one URI under two organisations: an activity belongs to exactly one
// Verantwoordelijke.
func New(documents ...Document) (*Registry, error) {
	r := &Registry{documents: map[string]Document{}, editions: map[string]Edition{}, byURI: map[string]Resolved{}}
	bases := map[string]string{}
	for _, document := range documents {
		if err := document.Validate(); err != nil {
			return nil, err
		}
		if _, ok := r.documents[document.Organisatie]; ok {
			return nil, fmt.Errorf("organisatie %q is declared twice", document.Organisatie)
		}
		base := strings.TrimRight(document.BaseURI, "/")
		if other, ok := bases[base]; ok {
			return nil, fmt.Errorf("%s and %s share base_uri %s", other, document.Organisatie, base)
		}
		bases[base] = document.Organisatie
		for _, activity := range document.Verwerkingsactiviteiten {
			uri := activity.URI(document.BaseURI)
			if other, ok := r.byURI[uri]; ok {
				return nil, fmt.Errorf("%s belongs to both %s and %s", uri, other.Organisatie, document.Organisatie)
			}
			r.byURI[uri] = Resolved{URI: uri, Organisatie: document.Organisatie, Verantwoordelijke: document.Verantwoordelijke, Activity: activity}
		}
		edition, err := editionOf(document)
		if err != nil {
			return nil, err
		}
		r.documents[document.Organisatie] = document
		r.editions[document.Organisatie] = edition
		r.order = append(r.order, document.Organisatie)
	}
	slices.Sort(r.order)
	return r, nil
}

// editionOf identifies a document by the hash of its canonical form, so
// a logbook can tell whether what it fetched changed.
func editionOf(document Document) (Edition, error) {
	canonical, err := json.Marshal(document)
	if err != nil {
		return Edition{}, err
	}
	sum := sha256.Sum256(canonical)
	return Edition{Editie: "sha256:" + hex.EncodeToString(sum[:]), Document: document}, nil
}

// Organisations lists every organisation, sorted by key.
func (r *Registry) Organisations() []Document {
	out := make([]Document, 0, len(r.order))
	for _, key := range r.order {
		out = append(out, r.documents[key])
	}
	return out
}

// Edition gives the complete edition of one organisation.
func (r *Registry) Edition(organisatie string) (Edition, bool) {
	edition, ok := r.editions[organisatie]
	return edition, ok
}

// Get gives one activity of one organisation.
func (r *Registry) Get(organisatie, activiteitcode, versie string) (Resolved, bool) {
	document, ok := r.documents[organisatie]
	if !ok || !ValidKey(activiteitcode) || !ValidVersie(versie) {
		return Resolved{}, false
	}
	return r.Resolve(Activity{Activiteitcode: activiteitcode, Versie: versie}.URI(document.BaseURI))
}

// Resolve gives the activity a full URI names, whichever organisation it
// belongs to.
func (r *Registry) Resolve(uri string) (Resolved, bool) {
	resolved, ok := r.byURI[uri]
	return resolved, ok
}
