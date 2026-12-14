package issuance

import (
	"errors"
	"fmt"
	"time"
)

// ReuseOnceOnly is the once_only method of the ARF Annex II reuse policy
// (ETSI TS 119 472-3 clause 4.2.4.2, ARF ISSU_43 to ISSU_47): the wallet
// presents each credential once, and asks for a new batch when fewer than
// ReissueTriggerUnused are left unused.
const ReuseOnceOnly = "once_only"

// reusePolicyARFAnnexII is the id of the reuse policy of ARF Annex II.
const reusePolicyARFAnnexII = "arf_annex_ii"

// ReusePolicy is the reuse policy of a credential configuration, published
// as credential_metadata.credential_reuse_policy (ETSI TS 119 472-3 clause
// 4.2.4). Only the once_only method is supported.
type ReusePolicy struct {
	Method string
	// BatchSize is the maximum number of keys, and so of credentials, per
	// credential request.
	BatchSize int
	// ReissueTriggerUnused is the number of unused credentials at which the
	// wallet asks for a new batch (once_only).
	ReissueTriggerUnused int
}

// Validate checks p against ETSI TS 119 472-3 clauses 4.2.4.2-07 to
// 4.2.4.2-11.
func (p ReusePolicy) Validate() error {
	if p.Method != ReuseOnceOnly {
		return fmt.Errorf("reuse method %q is not supported; only %s is", p.Method, ReuseOnceOnly)
	}
	if p.BatchSize < 2 {
		return errors.New("the batch size of a reuse policy must be 2 or more")
	}
	if p.ReissueTriggerUnused < 0 || p.ReissueTriggerUnused >= p.BatchSize {
		return errors.New("the reissue trigger must be 0 or more and lower than the batch size")
	}
	return nil
}

// metadata is p as credential_reuse_policy.
func (p ReusePolicy) metadata() map[string]any {
	return map[string]any{
		"id": reusePolicyARFAnnexII,
		"options": []map[string]any{{
			"details":                []string{p.Method},
			"batch_size":             p.BatchSize,
			"reissue_trigger_unused": p.ReissueTriggerUnused,
		}},
	}
}

// ValidateBatchSize checks the batch size of a provider: 1 or more, where 1
// means no batch issuance.
func ValidateBatchSize(n int) error {
	if n < 1 {
		return errors.New("the batch size must be 1 or more")
	}
	return nil
}

// ValidatePolicyWithin checks that a reuse policy's batch size stays within
// its provider's: the provider's batch size is what batch_credential_issuance
// tells the wallets that read no policy, so a larger policy would have the
// metadata advertise less than the issuer accepts for that type.
func ValidatePolicyWithin(providerBatchSize int, p ReusePolicy) error {
	if p.BatchSize > providerBatchSize {
		return fmt.Errorf("the batch size of the reuse policy (%d) exceeds the provider's (%d); raise the provider's first", p.BatchSize, providerBatchSize)
	}
	return nil
}

// Kinds of validity.
const (
	// ValidityDays: valid from the start of the day for Days, with a
	// status list entry; without a revocation reference it is ValidityShort.
	ValidityDays = "days"
	// ValidityShort: valid for 24 hours from the start of the hour, without
	// a status list entry (ARF VCR_01b).
	ValidityShort = "short"
	// ValidityMinutes: valid for Minutes from the start of the minute,
	// without a status list entry. Demo shortcut, for scenario runs: the
	// start rounded to the minute sets the copies of a batch apart from
	// those issued in other minutes, so a real deployment keeps to days or
	// short.
	ValidityMinutes = "minutes"
)

// Limits of the settings.
const (
	MaxValidityDays    = 3650
	MaxValidityMinutes = 24*60 - 1
	MinRefreshLifetime = time.Minute
	MaxRefreshLifetime = 90 * 24 * time.Hour
)

// Validity is how long the credentials of a credential configuration are
// valid. One valid for 24 hours or less carries no status reference, since
// nobody needs to revoke it (ARF VCR_01b).
type Validity struct {
	Kind    string
	Days    int
	Minutes int
}

// Validate checks v: days from 1 to 10 years, minutes under 24 hours, and
// no number that its kind does not use.
func (v Validity) Validate() error {
	switch v.Kind {
	case ValidityDays:
		if v.Days < 1 || v.Days > MaxValidityDays || v.Minutes != 0 {
			return fmt.Errorf("a validity in days must be 1 to %d days", MaxValidityDays)
		}
	case ValidityShort:
		if v.Days != 0 || v.Minutes != 0 {
			return errors.New("a short validity takes no days or minutes")
		}
	case ValidityMinutes:
		if v.Minutes < 1 || v.Minutes > MaxValidityMinutes || v.Days != 0 {
			return fmt.Errorf("a validity in minutes must be 1 to %d minutes; 24 hours is the short validity", MaxValidityMinutes)
		}
	default:
		return fmt.Errorf("validity %q is not one of %s, %s or %s", v.Kind, ValidityDays, ValidityShort, ValidityMinutes)
	}
	return nil
}

// Refresh is whether the wallets get a refresh token for a credential
// configuration, and how long it lasts.
type Refresh struct {
	Enabled  bool
	Lifetime time.Duration
}

// Validate checks r: a lifetime in whole seconds from a minute to 90 days
// when enabled, none when not.
func (r Refresh) Validate() error {
	if !r.Enabled {
		if r.Lifetime != 0 {
			return errors.New("a refresh that is off takes no lifetime")
		}
		return nil
	}
	if r.Lifetime < MinRefreshLifetime || r.Lifetime > MaxRefreshLifetime || r.Lifetime%time.Second != 0 {
		return fmt.Errorf("the refresh lifetime must be whole seconds from %v to %v", MinRefreshLifetime, MaxRefreshLifetime)
	}
	return nil
}

// Settings supplies the issuance settings in force. The issuer asks on
// every metadata, offer, token and credential request, so a change applies
// from the next request on; credentials already issued, sessions already
// made and refresh tokens already issued are not affected.
type Settings interface {
	// BatchSize is the batch size of a provider, published as
	// batch_credential_issuance when it is 2 or more.
	BatchSize(provider string) int
	// ReusePolicy returns the reuse policy of a credential configuration,
	// if it has one.
	ReusePolicy(configurationID string) (ReusePolicy, bool)
	// Validity returns the validity of a credential configuration, if it
	// is set; otherwise its configured valid_days hold.
	Validity(configurationID string) (Validity, bool)
	// Refresh returns the refresh setting of a credential configuration, if
	// it is set; otherwise refresh is on with the configured lifetime.
	Refresh(configurationID string) (Refresh, bool)
}

// ConfiguredSettings are the settings of cfg: its batch size, or the
// default, for every provider, and no reuse policies; validity and refresh
// as configured.
func ConfiguredSettings(cfg Config) Settings {
	if cfg.BatchSize == 0 {
		cfg.BatchSize = DefaultBatchSize
	}
	return configuredSettings{batchSize: cfg.BatchSize}
}

type configuredSettings struct{ batchSize int }

func (s configuredSettings) BatchSize(string) int { return s.batchSize }

func (configuredSettings) ReusePolicy(string) (ReusePolicy, bool) { return ReusePolicy{}, false }

func (configuredSettings) Validity(string) (Validity, bool) { return Validity{}, false }

func (configuredSettings) Refresh(string) (Refresh, bool) { return Refresh{}, false }

// validityOf is the validity in force for c.
func (s *Service) validityOf(c CredentialConfiguration) Validity {
	if v, ok := s.cfg.Settings.Validity(c.ID); ok {
		return v
	}
	return Validity{Kind: ValidityDays, Days: c.ValidDays}
}

// refreshOf is the refresh in force for a session with these
// configurations: the strictest of theirs. It is on only when it is on for
// each, with the shortest lifetime.
func (s *Service) refreshOf(configurationIDs []string) Refresh {
	out := Refresh{Enabled: true, Lifetime: s.cfg.RefreshTTL}
	for i, id := range configurationIDs {
		r, ok := s.cfg.Settings.Refresh(id)
		if !ok {
			r = Refresh{Enabled: true, Lifetime: s.cfg.RefreshTTL}
		}
		if !r.Enabled {
			return Refresh{}
		}
		if i == 0 || r.Lifetime < out.Lifetime {
			out.Lifetime = r.Lifetime
		}
	}
	return out
}

// reusePolicy returns the reuse policy of c a wallet on p is told about:
// only the profiles that serve the EUDI wallets publish it, and on a
// combined profile the NL Wallet does not read it.
func (s *Service) reusePolicy(p Profile, c CredentialConfiguration, toNLWallet bool) (ReusePolicy, bool) {
	if !p.servesEUDI() || toNLWallet {
		return ReusePolicy{}, false
	}
	return s.cfg.Settings.ReusePolicy(c.ID)
}

// advertisedBatchSize is what batch_credential_issuance says for prov on
// p: the provider's batch size, or a larger one of a reuse policy p
// publishes, so the metadata never says the issuer issues no batch while a
// policy prescribes one (OpenID4VCI 1.0 section 12.2.4).
func (s *Service) advertisedBatchSize(prov *provider, p Profile) int {
	n := s.cfg.Settings.BatchSize(prov.Name)
	for _, c := range s.cfg.Configurations {
		if c.Provider != prov.Name {
			continue
		}
		if policy, ok := s.reusePolicy(p, c, false); ok && policy.BatchSize > n {
			n = policy.BatchSize
		}
	}
	return n
}

// batchSize is the batch size in force for c on p, and where it comes
// from: its reuse policy, if the wallet is told about one (ETSI TS 119
// 472-3 clause 4.2.4.2-14), the provider otherwise.
func (s *Service) batchSize(p Profile, c CredentialConfiguration, toNLWallet bool) (int, string) {
	if policy, ok := s.reusePolicy(p, c, toNLWallet); ok {
		return policy.BatchSize, BatchSizeFromReusePolicy
	}
	return s.cfg.Settings.BatchSize(c.Provider), BatchSizeFromProvider
}
