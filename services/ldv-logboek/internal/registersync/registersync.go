// Package registersync keeps a logbook's copy of its register current. It
// fetches the organisation's complete edition from the
// verwerkingsactiviteitenregister (GET {base}/{organisatie}/verwerkingsactiviteiten),
// validates it, and hands it to the logbook. A failed fetch or an invalid
// edition changes nothing: the logbook keeps logging against the last copy
// it has.
package registersync

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"ldv-logboek/internal/ldv"
)

// DefaultEvery is how often the edition is fetched again.
const DefaultEvery = 5 * time.Minute

// Source fetches one organisation's edition.
type Source struct {
	// BaseURL is the register's address, for example
	// http://verwerkingsactiviteitenregister:4030.
	BaseURL string
	// Organisatie is this logbook's organisation key, for example
	// belastingdienst.
	Organisatie string
	HTTP        *http.Client
}

// Fetch gets and validates the complete edition.
func (s Source) Fetch(ctx context.Context) (*ldv.Register, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet,
		strings.TrimRight(s.BaseURL, "/")+"/"+url.PathEscape(s.Organisatie)+"/verwerkingsactiviteiten", nil)
	if err != nil {
		return nil, err
	}
	client := s.HTTP
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("fetch the register: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the register answered %d", response.StatusCode)
	}
	payload, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read the edition: %w", err)
	}
	register, err := ldv.ParseRegister(payload)
	if err != nil {
		return nil, err
	}
	// Another organisation's edition is never this logbook's copy.
	if register.Organisatie != s.Organisatie {
		return nil, fmt.Errorf("the edition is of %q, not %q", register.Organisatie, s.Organisatie)
	}
	return register, nil
}

// Target is the logbook the copy is for.
type Target interface {
	Register() *ldv.Register
	SetRegister(*ldv.Register)
}

// Sync fetches once and, when the edition is valid and different, replaces
// the target's copy. It reports whether the target now holds this edition.
func Sync(ctx context.Context, source Source, target Target) error {
	register, err := source.Fetch(ctx)
	if err != nil {
		return err
	}
	current := target.Register()
	if current.Editie != "" && current.Editie == register.Editie {
		return nil
	}
	target.SetRegister(register)
	slog.Info("verwerkingsactiviteiten register updated", "organisatie", register.Organisatie,
		"editie", register.Editie, "verwerkingsactiviteiten", len(register.Activities))
	return nil
}

// Run syncs every interval until ctx ends. A failure is logged and the
// last copy stays.
func Run(ctx context.Context, source Source, target Target, every time.Duration) {
	if every <= 0 {
		every = DefaultEvery
	}
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := Sync(ctx, source, target); err != nil {
				slog.Warn("could not refresh the verwerkingsactiviteiten register; keeping the last copy",
					"organisatie", source.Organisatie, "editie", target.Register().Editie, "err", err)
			}
		}
	}
}
