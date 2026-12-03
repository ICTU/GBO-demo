// Package activities describes verwerkingsactiviteiten for the developer
// portal's LDV chain view by asking the verwerkingsactiviteitenregister to resolve a full activity URI
// (GET {base}/verwerkingsactiviteiten?uri=…), the URI a logbook record
// carries. The register is public information over plain HTTP, no token.
//
// Answers are cached per URI: a description for DefaultTTL, an unknown URI
// for DefaultMissTTL. When the register cannot be reached, a URI described
// before keeps its last description; only one never described fails. A
// failed request is not repeated for that URI within DefaultRetryAfter, and
// concurrent lookups of one URI share one request. That request does not
// end with the caller that started it: when a caller gives up at its
// deadline, the answer still lands in the cache for the next one.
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

// DefaultRetryAfter is how long a URI whose request failed is not asked
// again: a register that is down gets one request per URI per window, not
// one per lookup.
const DefaultRetryAfter = 30 * time.Second

// Resolver describes activities through the register's resolver. Use New.
type Resolver struct {
	base       string
	http       *http.Client
	ttl        time.Duration
	missTTL    time.Duration
	retryAfter time.Duration
	now        func() time.Time

	mu       sync.Mutex
	cache    map[string]entry
	inflight map[string]*call
}

// entry is what the resolver knows of one URI. described: activity holds the
// register's description, from fetchedAt. unknown: the register said it does
// not know the URI, at fetchedAt. failedAt and err: the last request failed.
type entry struct {
	activity  Activity
	described bool
	unknown   bool
	fetchedAt time.Time
	failedAt  time.Time
	err       error
}

// call is one request to the register that lookups of its URI wait for.
type call struct {
	done     chan struct{}
	activity Activity
	err      error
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
		retryAfter: DefaultRetryAfter, now: time.Now, cache: map[string]entry{}, inflight: map[string]*call{}}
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
	if ok {
		switch {
		case cached.unknown && now.Sub(cached.fetchedAt) < r.missTTL:
			r.mu.Unlock()
			return Activity{}, ErrUnknownActivity
		case cached.described && now.Sub(cached.fetchedAt) < r.ttl:
			r.mu.Unlock()
			return cached.activity, nil
		case !cached.failedAt.IsZero() && now.Sub(cached.failedAt) < r.retryAfter:
			r.mu.Unlock()
			return failed(cached)
		}
	}
	c, running := r.inflight[uri]
	if !running {
		c = &call{done: make(chan struct{})}
		r.inflight[uri] = c
		go r.run(context.WithoutCancel(ctx), uri, c)
	}
	r.mu.Unlock()
	select {
	case <-c.done:
		return c.activity, c.err
	case <-ctx.Done():
		// The caller's deadline: the last description, if any, stands.
		if ok && cached.described {
			return cached.activity, nil
		}
		return Activity{}, ctx.Err()
	}
}

// failed answers a lookup within the backoff after a failed request: the
// last description if there is one, else the failure.
func failed(cached entry) (Activity, error) {
	if cached.described {
		return cached.activity, nil
	}
	return Activity{}, fmt.Errorf("the register could not be asked: %w", cached.err)
}

// run asks the register for one URI, stores the answer and releases every
// lookup that waits for it.
func (r *Resolver) run(ctx context.Context, uri string, c *call) {
	ctx, cancel := context.WithTimeout(ctx, DefaultTimeout)
	defer cancel()
	activity, err := r.fetch(ctx, uri)
	now := r.now()
	r.mu.Lock()
	cached := r.cache[uri]
	switch {
	case err == nil:
		r.cache[uri] = entry{activity: activity, described: true, fetchedAt: now}
		c.activity = activity
	case errors.Is(err, ErrUnknownActivity):
		r.cache[uri] = entry{unknown: true, fetchedAt: now}
		c.err = err
	default:
		cached.failedAt, cached.err = now, err
		r.cache[uri] = cached
		c.activity, c.err = failed(cached)
	}
	delete(r.inflight, uri)
	r.mu.Unlock()
	close(c.done)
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
