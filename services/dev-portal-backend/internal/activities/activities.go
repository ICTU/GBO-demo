// Package activities describes the verwerkingsactiviteiten a logbook's
// records name, for the LDV chain view: from the activity lists the logbooks
// already serve (GET /verwerkingsactiviteiten lists the URIs, GET
// /verwerkingsactiviteiten/{id}/{version} gives one). There is no register
// component of its own. The consent register keeps the same index for the
// citizen's view of a consent's uses (services/consent-register/activities).
//
// Demo shortcut: the lists are read over plain HTTP from the logbook
// containers. They are public descriptions, so no token is needed.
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

// Activity is one verwerkingsactiviteit as its register describes it, keyed
// on its full URI: two registers may share a base URI.
type Activity struct {
	URI                         string   `json:"uri"`
	ID                          string   `json:"id"`
	Version                     string   `json:"version"`
	Name                        string   `json:"name"`
	Verantwoordelijke           string   `json:"verantwoordelijke"`
	Doel                        string   `json:"doel"`
	Grondslag                   string   `json:"grondslag"`
	CategorieenBetrokkenen      []string `json:"categorieen_betrokkenen"`
	CategorieenPersoonsgegevens []string `json:"categorieen_persoonsgegevens"`
	Ontvangers                  []string `json:"ontvangers"`
}

// ErrUnknownActivity is returned for a URI no list holds.
var ErrUnknownActivity = errors.New("no register describes this activity")

// DefaultRefreshEvery is how old the index may be before a lookup reloads it.
const DefaultRefreshEvery = 5 * time.Minute

// DefaultMissRefetchEvery is how often a URI the index does not hold may
// trigger a reload: a register that gained an activity shows up within this
// time, and a stream of unknown URIs cannot hammer the logbooks.
const DefaultMissRefetchEvery = time.Minute

// DefaultLoadTimeout bounds one reload of all lists together.
const DefaultLoadTimeout = 5 * time.Second

// Registers describes activities from the lists of a set of logbooks.
// The zero value is not usable; use New.
type Registers struct {
	bases            []string
	http             *http.Client
	refreshEvery     time.Duration
	missRefetchEvery time.Duration
	loadTimeout      time.Duration
	now              func() time.Time

	// loading serialises reloads; mu guards the fields below it.
	loading sync.Mutex
	mu      sync.RWMutex
	// byBase holds each logbook's activities by full URI. A logbook that
	// cannot be read keeps what it served last time.
	byBase   map[string]map[string]Activity
	loadedAt time.Time
	// lastMiss is when an unknown URI last caused a reload.
	lastMiss time.Time
	// loadErr is why the last reload missed a logbook, if it did.
	loadErr error
}

// Option changes a default of New.
type Option func(*Registers)

// WithClock replaces time.Now, for tests.
func WithClock(now func() time.Time) Option { return func(r *Registers) { r.now = now } }

// New reads the lists of the logbooks at bases (their read addresses, for
// example http://logboek-bd:4016).
func New(bases []string, client *http.Client, options ...Option) *Registers {
	if client == nil {
		client = &http.Client{Timeout: DefaultLoadTimeout}
	}
	r := &Registers{
		http:             client,
		refreshEvery:     DefaultRefreshEvery,
		missRefetchEvery: DefaultMissRefetchEvery,
		loadTimeout:      DefaultLoadTimeout,
		now:              time.Now,
		byBase:           map[string]map[string]Activity{},
	}
	for _, base := range bases {
		if base = strings.TrimRight(strings.TrimSpace(base), "/"); base != "" {
			r.bases = append(r.bases, base)
		}
	}
	for _, option := range options {
		option(r)
	}
	return r
}

// Lookup describes one activity by its full URI. It reloads the lists when they are
// older than the refresh interval, and once per miss interval when the URI
// is unknown. A URI no logbook holds is ErrUnknownActivity; when a
// logbook could not be read the error says so, since the URI may be there.
func (r *Registers) Lookup(ctx context.Context, uri string) (Activity, error) {
	if r.stale() {
		r.reload(ctx, false)
	}
	if activity, ok := r.find(uri); ok {
		return activity, nil
	}
	if r.reload(ctx, true) {
		if activity, ok := r.find(uri); ok {
			return activity, nil
		}
	}
	r.mu.RLock()
	loadErr := r.loadErr
	r.mu.RUnlock()
	if loadErr != nil {
		return Activity{}, fmt.Errorf("%w (and %w)", ErrUnknownActivity, loadErr)
	}
	return Activity{}, ErrUnknownActivity
}

func (r *Registers) stale() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.loadedAt.IsZero() || r.now().Sub(r.loadedAt) >= r.refreshEvery
}

func (r *Registers) find(uri string) (Activity, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, base := range r.bases {
		if activity, ok := r.byBase[base][uri]; ok {
			return activity, true
		}
	}
	return Activity{}, false
}

// reload reads every list again. A miss reload runs at most once per miss
// interval and says whether it ran; a stale reload re-checks staleness once
// it holds the lock, so concurrent lookups load once.
func (r *Registers) reload(ctx context.Context, miss bool) bool {
	r.loading.Lock()
	defer r.loading.Unlock()
	r.mu.RLock()
	now := r.now()
	skip := false
	if miss {
		skip = !r.lastMiss.IsZero() && now.Sub(r.lastMiss) < r.missRefetchEvery
	} else {
		skip = !r.loadedAt.IsZero() && now.Sub(r.loadedAt) < r.refreshEvery
	}
	r.mu.RUnlock()
	if skip {
		return false
	}

	// The lookup's caller may give up; the reload still serves the next one.
	loadCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), r.loadTimeout)
	defer cancel()
	type loaded struct {
		activities map[string]Activity
		err        error
	}
	results := make([]loaded, len(r.bases))
	var wait sync.WaitGroup
	for i, base := range r.bases {
		wait.Add(1)
		go func() {
			defer wait.Done()
			activities, err := r.load(loadCtx, base)
			results[i] = loaded{activities, err}
		}()
	}
	wait.Wait()

	r.mu.Lock()
	defer r.mu.Unlock()
	var errs []error
	for i, base := range r.bases {
		if results[i].err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", base, results[i].err))
			continue
		}
		r.byBase[base] = results[i].activities
	}
	r.loadErr = errors.Join(errs...)
	r.loadedAt = now
	if miss {
		r.lastMiss = now
	}
	return true
}

// load reads one logbook's list and each entry in it.
func (r *Registers) load(ctx context.Context, base string) (map[string]Activity, error) {
	var list struct {
		URIs []string `json:"verwerkingsactiviteiten"`
	}
	if err := r.get(ctx, base+"/verwerkingsactiviteiten", &list); err != nil {
		return nil, err
	}
	activities := make(map[string]Activity, len(list.URIs))
	for _, uri := range list.URIs {
		id, version, err := idAndVersion(uri)
		if err != nil {
			return nil, err
		}
		var entry struct {
			Verantwoordelijke string `json:"verantwoordelijke"`
			URI               string `json:"uri"`
			Activity          struct {
				ID                          string   `json:"id"`
				Version                     string   `json:"version"`
				Name                        string   `json:"name"`
				Doel                        string   `json:"doel"`
				Grondslag                   string   `json:"grondslag"`
				CategorieenBetrokkenen      []string `json:"categorieen_betrokkenen"`
				CategorieenPersoonsgegevens []string `json:"categorieen_persoonsgegevens"`
				Ontvangers                  []string `json:"ontvangers"`
			} `json:"verwerkingsactiviteit"`
		}
		if err := r.get(ctx, base+"/verwerkingsactiviteiten/"+url.PathEscape(id)+"/"+url.PathEscape(version), &entry); err != nil {
			return nil, err
		}
		key := entry.URI
		if key == "" {
			key = uri
		}
		activities[key] = Activity{
			URI:                         key,
			ID:                          entry.Activity.ID,
			Version:                     entry.Activity.Version,
			Name:                        entry.Activity.Name,
			Verantwoordelijke:           entry.Verantwoordelijke,
			Doel:                        entry.Activity.Doel,
			Grondslag:                   entry.Activity.Grondslag,
			CategorieenBetrokkenen:      nonNil(entry.Activity.CategorieenBetrokkenen),
			CategorieenPersoonsgegevens: nonNil(entry.Activity.CategorieenPersoonsgegevens),
			Ontvangers:                  nonNil(entry.Activity.Ontvangers),
		}
	}
	return activities, nil
}

func (r *Registers) get(ctx context.Context, address string, into any) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	response, err := r.http.Do(request)
	if err != nil {
		return err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s answered %d", address, response.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(into); err != nil {
		return fmt.Errorf("decode %s: %w", address, err)
	}
	return nil
}

// idAndVersion takes the last two path segments of an activity URI, which
// the logbook serves the entry under: <base>/<id>/<version>.
func idAndVersion(uri string) (string, string, error) {
	parsed, err := url.Parse(uri)
	if err != nil {
		return "", "", fmt.Errorf("activity URI %q: %w", uri, err)
	}
	segments := strings.Split(strings.Trim(parsed.Path, "/"), "/")
	if len(segments) < 2 || segments[len(segments)-2] == "" || segments[len(segments)-1] == "" {
		return "", "", fmt.Errorf("activity URI %q does not end in /<id>/<version>", uri)
	}
	return segments[len(segments)-2], segments[len(segments)-1], nil
}

// nonNil keeps an absent list an empty array on the wire.
func nonNil(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}
