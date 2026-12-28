// Package democontrol holds the demo's controls over the issuer: batch,
// validity and refresh settings and a test clock that the developer portal
// changes at runtime. It is not part of the issuer itself. The core only
// knows the issuance.Settings and issuance.TimerClock ports; a real
// deployment uses issuance.ConfiguredSettings, no test clock, and leaves
// this package out.
package democontrol

import (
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
	base      issuance.Settings
	providers []string
	configs   []issuance.CredentialConfiguration
	// organisations are the ids of the configurations offered to an
	// organisation: the issuer gives no refresh token for those.
	organisations map[string]bool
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
	o := &Overrides{base: base, organisations: map[string]bool{}, batch: map[string]int{}, policies: map[string]issuance.ReusePolicy{},
		validity: map[string]issuance.Validity{}, refresh: map[string]issuance.Refresh{}, refreshTTL: cfg.RefreshTTL}
	if o.refreshTTL == 0 {
		o.refreshTTL = issuance.DefaultRefreshTTL
	}
	for _, p := range cfg.Providers {
		o.providers = append(o.providers, p.Name)
	}
	sort.Strings(o.providers)
	o.configs = append(o.configs, cfg.Configurations...)
	for _, d := range cfg.DisclosureOffers {
		for _, id := range d.ConfigurationIDs {
			o.organisations[id] = d.Subject == issuance.SubjectOrganisation
		}
	}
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
	c, ok := o.config(configurationID)
	if !ok {
		return fmt.Errorf("%w: %s", ErrUnknownConfiguration, configurationID)
	}
	if err := v.Validate(); err != nil {
		return err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.policyFitsLocked(c, v); err != nil {
		return err
	}
	o.validity[configurationID] = v
	return nil
}

// ResetValidity gives a credential configuration its configured validity
// back.
func (o *Overrides) ResetValidity(configurationID string) error {
	c, ok := o.config(configurationID)
	if !ok {
		return fmt.Errorf("%w: %s", ErrUnknownConfiguration, configurationID)
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.policyFitsLocked(c, o.configuredValidity(c)); err != nil {
		return err
	}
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
	if o.organisations[configurationID] && r.Enabled {
		return errors.New("an organisation shows its EBWOID again instead of refreshing")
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

// ResetOffset sets the test clock back to the real time. What the issuer
// stamped while it was ahead also has its expiry in real time, so it lives
// no longer than it was issued for.
func (o *Overrides) ResetOffset() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.offset = 0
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
	if c.Unbound {
		return errors.New("a credential without a holder key is issued once and has no reuse policy")
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := issuance.ValidatePolicyWithin(o.providerBatchLocked(c.Provider), p); err != nil {
		return err
	}
	if err := issuance.ValidateLifetimeLeft(o.validityLocked(c), p); err != nil {
		return err
	}
	o.policies[configurationID] = p
	return nil
}

// configuredValidity is the validity of c without an override.
func (o *Overrides) configuredValidity(c issuance.CredentialConfiguration) issuance.Validity {
	if v, ok := o.base.Validity(c.ID); ok {
		return v
	}
	return issuance.Validity{Kind: issuance.ValidityDays, Days: c.ValidDays}
}

// validityLocked is the validity in force for c; o.mu is held.
func (o *Overrides) validityLocked(c issuance.CredentialConfiguration) issuance.Validity {
	if v, ok := o.validity[c.ID]; ok {
		return v
	}
	return o.configuredValidity(c)
}

// policyLocked is the reuse policy in force for c, if any; o.mu is held.
func (o *Overrides) policyLocked(c issuance.CredentialConfiguration) (issuance.ReusePolicy, bool) {
	if p, ok := o.policies[c.ID]; ok {
		return p, true
	}
	return o.base.ReusePolicy(c.ID)
}

// policyFitsLocked checks that the reuse policy of c, if any, fits a
// validity of v; o.mu is held.
func (o *Overrides) policyFitsLocked(c issuance.CredentialConfiguration, v issuance.Validity) error {
	if p, ok := o.policyLocked(c); ok {
		return issuance.ValidateLifetimeLeft(v, p)
	}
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
		if p, ok := o.policyLocked(c); ok {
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
	// BatchSize is the most credentials per request for the EUDI wallets:
	// the policy's, or the provider's.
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
		_, cs.Overridden = o.policies[c.ID]
		if c.Unbound {
			cs.BatchSize = 1
		} else if p, ok := o.policyLocked(c); ok {
			cs.ReusePolicy = fromPolicy(p)
			cs.BatchSize = p.MaxPerRequest()
		} else if n, set := o.batch[c.Provider]; set {
			cs.BatchSize = n
		} else {
			cs.BatchSize = o.base.BatchSize(c.Provider)
		}
		_, cs.ValidityOverridden = o.validity[c.ID]
		cs.Validity = fromValidity(o.validityLocked(c))
		r, set := o.refresh[c.ID]
		cs.RefreshOverridden = set
		if !set {
			if r, set = o.base.Refresh(c.ID); !set {
				r = issuance.Refresh{Enabled: true, Lifetime: o.refreshTTL}
			}
		}
		if o.organisations[c.ID] {
			r = issuance.Refresh{}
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
