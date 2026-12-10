// Package democontrol holds the demo's controls over the issuer: batch,
// validity and refresh settings and a test clock that the developer portal
// changes at runtime. It is not part of the issuer itself. The core only
// knows the issuance.Settings and issuance.TimerClock ports; a real
// deployment uses issuance.ConfiguredSettings, no test clock, and leaves
// this package out.
package democontrol

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"gbo-demo/eudi-credential-issuer/internal/issuance"
)

// ErrUnknownProvider and ErrUnknownConfiguration name a provider or
// credential configuration the issuer does not have.
var (
	ErrUnknownProvider      = errors.New("unknown provider")
	ErrUnknownConfiguration = errors.New("unknown credential configuration")
)

// Overrides are settings laid over those of the configuration, in memory:
// a restart brings back the configuration's.
type Overrides struct {
	// Timers is shifted back when the test clock is reset; without it a
	// reset only sets the clock.
	Timers TimerStore

	base      issuance.Settings
	providers []string
	configs   []issuance.CredentialConfiguration
	// refreshTTL is the configured refresh lifetime, for the view.
	refreshTTL time.Duration

	mu       sync.RWMutex
	batch    map[string]int
	policies map[string]issuance.ReusePolicy
	validity map[string]issuance.Validity
	refresh  map[string]issuance.Refresh
	offset   time.Duration
}

// NewOverrides returns overrides over base for the providers and
// credential configurations of cfg, with none set.
func NewOverrides(cfg issuance.Config, base issuance.Settings) *Overrides {
	o := &Overrides{base: base, batch: map[string]int{}, policies: map[string]issuance.ReusePolicy{},
		validity: map[string]issuance.Validity{}, refresh: map[string]issuance.Refresh{}, refreshTTL: cfg.RefreshTTL}
	if o.refreshTTL == 0 {
		o.refreshTTL = issuance.DefaultRefreshTTL
	}
	for _, p := range cfg.Providers {
		o.providers = append(o.providers, p.Name)
	}
	sort.Strings(o.providers)
	o.configs = append(o.configs, cfg.Configurations...)
	sort.Slice(o.configs, func(i, j int) bool { return o.configs[i].ID < o.configs[j].ID })
	return o
}

// BatchSize implements issuance.Settings.
func (o *Overrides) BatchSize(provider string) int {
	o.mu.RLock()
	n, ok := o.batch[provider]
	o.mu.RUnlock()
	if ok {
		return n
	}
	return o.base.BatchSize(provider)
}

// ReusePolicy implements issuance.Settings.
func (o *Overrides) ReusePolicy(configurationID string) (issuance.ReusePolicy, bool) {
	o.mu.RLock()
	p, ok := o.policies[configurationID]
	o.mu.RUnlock()
	if ok {
		return p, true
	}
	return o.base.ReusePolicy(configurationID)
}

// Validity implements issuance.Settings.
func (o *Overrides) Validity(configurationID string) (issuance.Validity, bool) {
	o.mu.RLock()
	v, ok := o.validity[configurationID]
	o.mu.RUnlock()
	if ok {
		return v, true
	}
	return o.base.Validity(configurationID)
}

// Refresh implements issuance.Settings.
func (o *Overrides) Refresh(configurationID string) (issuance.Refresh, bool) {
	o.mu.RLock()
	r, ok := o.refresh[configurationID]
	o.mu.RUnlock()
	if ok {
		return r, true
	}
	return o.base.Refresh(configurationID)
}

// Offset implements issuance.TimerClock: the test clock.
func (o *Overrides) Offset() time.Duration {
	o.mu.RLock()
	defer o.mu.RUnlock()
	return o.offset
}

// SetValidity sets the validity of a credential configuration; the issuer
// decides what is valid.
func (o *Overrides) SetValidity(configurationID string, v issuance.Validity) error {
	if _, ok := o.config(configurationID); !ok {
		return fmt.Errorf("%w: %s", ErrUnknownConfiguration, configurationID)
	}
	if err := v.Validate(); err != nil {
		return err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.validity[configurationID] = v
	return nil
}

// ResetValidity gives a credential configuration its configured validity
// back.
func (o *Overrides) ResetValidity(configurationID string) error {
	if _, ok := o.config(configurationID); !ok {
		return fmt.Errorf("%w: %s", ErrUnknownConfiguration, configurationID)
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	delete(o.validity, configurationID)
	return nil
}

// SetRefresh sets the refresh of a credential configuration; the issuer
// decides what is valid.
func (o *Overrides) SetRefresh(configurationID string, r issuance.Refresh) error {
	if _, ok := o.config(configurationID); !ok {
		return fmt.Errorf("%w: %s", ErrUnknownConfiguration, configurationID)
	}
	if err := r.Validate(); err != nil {
		return err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.refresh[configurationID] = r
	return nil
}

// ResetRefresh gives a credential configuration its configured refresh
// back.
func (o *Overrides) ResetRefresh(configurationID string) error {
	if _, ok := o.config(configurationID); !ok {
		return fmt.Errorf("%w: %s", ErrUnknownConfiguration, configurationID)
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	delete(o.refresh, configurationID)
	return nil
}

// ErrClockBack refuses a test clock that would go back: tokens and sessions
// that expired would come back to life. Only a reset goes back, to 0.
var ErrClockBack = errors.New("the test clock only moves ahead; reset it to go back to the real time")

// SetOffset moves the test clock to d ahead of the real time.
func (o *Overrides) SetOffset(d time.Duration) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if d < o.offset {
		return ErrClockBack
	}
	o.offset = d
	return nil
}

// TimerStore is the store of the timers the issuer stamps by the test
// clock: sessions, access tokens and refresh tokens.
type TimerStore interface {
	// ShiftTimers moves those expiries by by.
	ShiftTimers(ctx context.Context, by time.Duration) error
}

// ResetOffset sets the test clock back to the real time. The timers the
// issuer stamped while it was ahead are shifted back first, so each keeps
// what was left of it: nothing lives longer than it was issued for. If the
// shift fails the clock stays where it was. Requests wait for the reset.
func (o *Overrides) ResetOffset(ctx context.Context) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.offset == 0 {
		return nil
	}
	if o.Timers != nil {
		if err := o.Timers.ShiftTimers(ctx, -o.offset); err != nil {
			return fmt.Errorf("the test clock was not reset: %w", err)
		}
	}
	o.offset = 0
	return nil
}

// SetBatchSize sets the batch size of a provider; the issuer decides what
// is valid.
func (o *Overrides) SetBatchSize(provider string, n int) error {
	if !o.hasProvider(provider) {
		return fmt.Errorf("%w: %s", ErrUnknownProvider, provider)
	}
	if err := issuance.ValidateBatchSize(n); err != nil {
		return err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.policiesWithinLocked(provider, n); err != nil {
		return err
	}
	o.batch[provider] = n
	return nil
}

// ResetBatchSize gives a provider the batch size of the configuration back.
func (o *Overrides) ResetBatchSize(provider string) error {
	if !o.hasProvider(provider) {
		return fmt.Errorf("%w: %s", ErrUnknownProvider, provider)
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.policiesWithinLocked(provider, o.base.BatchSize(provider)); err != nil {
		return err
	}
	delete(o.batch, provider)
	return nil
}

// SetReusePolicy sets the reuse policy of a credential configuration; the
// issuer decides what is valid.
func (o *Overrides) SetReusePolicy(configurationID string, p issuance.ReusePolicy) error {
	c, ok := o.config(configurationID)
	if !ok {
		return fmt.Errorf("%w: %s", ErrUnknownConfiguration, configurationID)
	}
	if err := p.Validate(); err != nil {
		return err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := issuance.ValidatePolicyWithin(o.providerBatchLocked(c.Provider), p); err != nil {
		return err
	}
	o.policies[configurationID] = p
	return nil
}

// providerBatchLocked is the provider's batch size in force; o.mu is held.
func (o *Overrides) providerBatchLocked(provider string) int {
	if n, ok := o.batch[provider]; ok {
		return n
	}
	return o.base.BatchSize(provider)
}

// policiesWithinLocked checks that every reuse policy of the provider's
// configurations fits a provider batch size of n; o.mu is held.
func (o *Overrides) policiesWithinLocked(provider string, n int) error {
	for _, c := range o.configs {
		if c.Provider != provider {
			continue
		}
		p, ok := o.policies[c.ID]
		if !ok {
			p, ok = o.base.ReusePolicy(c.ID)
		}
		if ok {
			if err := issuance.ValidatePolicyWithin(n, p); err != nil {
				return fmt.Errorf("%s: %w", c.ID, err)
			}
		}
	}
	return nil
}

// ResetReusePolicy gives a credential configuration the reuse policy of the
// configuration back.
func (o *Overrides) ResetReusePolicy(configurationID string) error {
	if _, ok := o.config(configurationID); !ok {
		return fmt.Errorf("%w: %s", ErrUnknownConfiguration, configurationID)
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	delete(o.policies, configurationID)
	return nil
}

// ProviderSettings is the batch size in force for a provider.
type ProviderSettings struct {
	Name      string `json:"name"`
	BatchSize int    `json:"batch_size"`
	// Overridden tells that the batch size is set here, not configured.
	Overridden bool `json:"overridden"`
}

// ConfigurationSettings is the reuse policy in force for a credential
// configuration.
type ConfigurationSettings struct {
	ID       string `json:"id"`
	Provider string `json:"provider"`
	// Name is the first display name of the configuration.
	Name        string       `json:"name"`
	ReusePolicy *reusePolicy `json:"reuse_policy"`
	// BatchSize is the batch size in force for the EUDI wallets: the
	// policy's, or the provider's.
	BatchSize  int  `json:"batch_size"`
	Overridden bool `json:"overridden"`
	// Validity and Refresh are in force for the configuration; each
	// ...Overridden tells that it is set here, not configured.
	Validity           validity `json:"validity"`
	ValidityOverridden bool     `json:"validity_overridden"`
	Refresh            refresh  `json:"refresh"`
	RefreshOverridden  bool     `json:"refresh_overridden"`
}

// ClockSettings is the test clock.
type ClockSettings struct {
	OffsetSeconds int64 `json:"offset_seconds"`
}

// View is every setting in force.
type View struct {
	Providers      []ProviderSettings      `json:"providers"`
	Configurations []ConfigurationSettings `json:"configurations"`
	Clock          ClockSettings           `json:"clock"`
}

// View returns the settings in force.
func (o *Overrides) View() View {
	o.mu.RLock()
	defer o.mu.RUnlock()
	v := View{Providers: []ProviderSettings{}, Configurations: []ConfigurationSettings{},
		Clock: ClockSettings{OffsetSeconds: int64(o.offset / time.Second)}}
	for _, name := range o.providers {
		n, overridden := o.batch[name]
		if !overridden {
			n = o.base.BatchSize(name)
		}
		v.Providers = append(v.Providers, ProviderSettings{Name: name, BatchSize: n, Overridden: overridden})
	}
	for _, c := range o.configs {
		cs := ConfigurationSettings{ID: c.ID, Provider: c.Provider}
		if len(c.Display) > 0 {
			cs.Name = c.Display[0].Name
		}
		p, overridden := o.policies[c.ID]
		ok := overridden
		if !ok {
			p, ok = o.base.ReusePolicy(c.ID)
		}
		cs.Overridden = overridden
		if ok {
			cs.ReusePolicy = fromPolicy(p)
			cs.BatchSize = p.BatchSize
		} else if n, set := o.batch[c.Provider]; set {
			cs.BatchSize = n
		} else {
			cs.BatchSize = o.base.BatchSize(c.Provider)
		}
		val, set := o.validity[c.ID]
		cs.ValidityOverridden = set
		if !set {
			if val, set = o.base.Validity(c.ID); !set {
				val = issuance.Validity{Kind: issuance.ValidityDays, Days: c.ValidDays}
			}
		}
		cs.Validity = fromValidity(val)
		r, set := o.refresh[c.ID]
		cs.RefreshOverridden = set
		if !set {
			if r, set = o.base.Refresh(c.ID); !set {
				r = issuance.Refresh{Enabled: true, Lifetime: o.refreshTTL}
			}
		}
		cs.Refresh = fromRefresh(r)
		v.Configurations = append(v.Configurations, cs)
	}
	return v
}

func (o *Overrides) hasProvider(name string) bool {
	i := sort.SearchStrings(o.providers, name)
	return i < len(o.providers) && o.providers[i] == name
}

func (o *Overrides) config(id string) (issuance.CredentialConfiguration, bool) {
	for _, c := range o.configs {
		if c.ID == id {
			return c, true
		}
	}
	return issuance.CredentialConfiguration{}, false
}
