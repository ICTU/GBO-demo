// Package activities describes verwerkingsactiviteiten for the developer
// portal's LDV chain view by asking the verwerkingsactiviteitenregister to resolve a full activity URI
// (GET {base}/verwerkingsactiviteiten?uri=…), the URI a logbook record
// carries. The register is public information over plain HTTP, no token.
//
// Answers are cached per URI: a description for DefaultTTL, an unknown URI
// for DefaultMissTTL. When the register cannot be reached, a URI described
// before keeps its last description; only one never described fails.
package activities

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Activity is one verwerkingsactiviteit as the register describes it.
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

// ErrUnknownActivity is returned for a URI the register does not describe.
var ErrUnknownActivity = errors.New("the register does not describe this activity")

// DefaultTTL is how long a description is used before it is asked again.
const DefaultTTL = 5 * time.Minute

// DefaultMissTTL is how long an unknown URI stays unknown before the
// register is asked again: an activity added to the register shows up
// within this time, and a stream of unknown URIs cannot hammer it.
const DefaultMissTTL = time.Minute

// DefaultTimeout bounds one request to the register.
const DefaultTimeout = 3 * time.Second

// Resolver describes activities through the register's resolver. Use New.
type Resolver struct {
	base    string
	http    *http.Client
	ttl     time.Duration
	missTTL time.Duration
	now     func() time.Time

	mu    sync.Mutex
	cache map[string]entry
}

type entry struct {
	activity  Activity
	unknown   bool
	fetchedAt time.Time
}

// Option changes a default of New.
type Option func(*Resolver)

// WithClock replaces time.Now, for tests.
func WithClock(now func() time.Time) Option { return func(r *Resolver) { r.now = now } }

// New asks the register at base, for example
// http://verwerkingsactiviteitenregister:4030.
func New(base string, client *http.Client, options ...Option) *Resolver {
	if client == nil {
		client = &http.Client{Timeout: DefaultTimeout}
	}
	r := &Resolver{base: strings.TrimRight(base, "/"), http: client, ttl: DefaultTTL, missTTL: DefaultMissTTL,
		now: time.Now, cache: map[string]entry{}}
	for _, option := range options {
		option(r)
	}
	return r
}

// Lookup describes the activity a full URI names.
func (r *Resolver) Lookup(ctx context.Context, uri string) (Activity, error) {
	now := r.now()
	r.mu.Lock()
	cached, ok := r.cache[uri]
	r.mu.Unlock()
	if ok {
		age := now.Sub(cached.fetchedAt)
		if cached.unknown && age < r.missTTL {
			return Activity{}, ErrUnknownActivity
		}
		if !cached.unknown && age < r.ttl {
			return cached.activity, nil
		}
	}
	activity, err := r.fetch(ctx, uri)
	switch {
	case err == nil:
		r.store(uri, entry{activity: activity, fetchedAt: now})
		return activity, nil
	case errors.Is(err, ErrUnknownActivity):
		r.store(uri, entry{unknown: true, fetchedAt: now})
		return Activity{}, err
	case ok && !cached.unknown:
		// The register is unreachable: the last description stands.
		return cached.activity, nil
	default:
		return Activity{}, err
	}
}

func (r *Resolver) store(uri string, e entry) {
	r.mu.Lock()
	r.cache[uri] = e
	r.mu.Unlock()
}

// resolved is the register's answer, as far as the view uses it.
type resolved struct {
	URI               string `json:"uri"`
	Verantwoordelijke string `json:"verantwoordelijke"`
	Activiteitcode    string `json:"activiteitcode"`
	Versie            string `json:"versie"`
	Naam              string `json:"naam"`
	Doel              string `json:"doel"`
	Grondslag         struct {
		Soort       string `json:"soort"`
		Toelichting string `json:"toelichting"`
	} `json:"grondslag"`
	CategorieenBetrokkenen      []string `json:"categorieen_betrokkenen"`
	CategorieenPersoonsgegevens []string `json:"categorieen_persoonsgegevens"`
	Ontvangers                  []string `json:"ontvangers"`
}

func (r *Resolver) fetch(ctx context.Context, uri string) (Activity, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, r.base+"/verwerkingsactiviteiten?uri="+url.QueryEscape(uri), nil)
	if err != nil {
		return Activity{}, err
	}
	response, err := r.http.Do(request)
	if err != nil {
		return Activity{}, fmt.Errorf("ask the register: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	switch response.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return Activity{}, ErrUnknownActivity
	default:
		return Activity{}, fmt.Errorf("the register answered %d", response.StatusCode)
	}
	var answer resolved
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&answer); err != nil {
		return Activity{}, fmt.Errorf("decode the register's answer: %w", err)
	}
	if answer.URI != uri {
		return Activity{}, fmt.Errorf("the register resolved %q to %q", uri, answer.URI)
	}
	return Activity{
		URI:                         uri,
		ID:                          answer.Activiteitcode,
		Version:                     answer.Versie,
		Name:                        answer.Naam,
		Verantwoordelijke:           answer.Verantwoordelijke,
		Doel:                        answer.Doel,
		Grondslag:                   answer.Grondslag.Toelichting,
		GrondslagSoort:              answer.Grondslag.Soort,
		CategorieenBetrokkenen:      answer.CategorieenBetrokkenen,
		CategorieenPersoonsgegevens: answer.CategorieenPersoonsgegevens,
		Ontvangers:                  answer.Ontvangers,
	}, nil
}
