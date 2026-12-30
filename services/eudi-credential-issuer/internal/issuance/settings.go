package issuance

import (
	"errors"
	"fmt"
	"time"
)

// The methods of the ARF Annex II reuse policy (ETSI TS 119 472-3 clause
// 4.2.4.2, ARF ISSU_37 to ISSU_57), spelled as clauses 4.2.4.2-03 and
// 4.2.4.2-04 spell them. Every wallet supports the two base methods; the
// other two are optional (ISSU_37).
const (
	// ReuseOnceOnly is method A: each credential is presented once; the
	// wallet asks for a new batch when ReissueTriggerUnused or fewer are
	// left unused (ISSU_43 to ISSU_47).
	ReuseOnceOnly = "once_only"
	// ReuseLimitedTime is method B: one credential per request, presented
	// until ReissueTriggerLifetimeLeft before its expiry (ISSU_48 to
	// ISSU_50).
	ReuseLimitedTime = "limited_time"
	// ReuseRotatingBatch is method C: a batch, presented in rotation
	// (ISSU_51 to ISSU_54).
	ReuseRotatingBatch = "rotating-batch"
	// ReusePerRelyingParty is method D: a batch, one credential per
	// relying party (ISSU_55 to ISSU_57).
	ReusePerRelyingParty = "per-relying-party"
)

// reusePolicyARFAnnexII is the id of the reuse policy of ARF Annex II.
const reusePolicyARFAnnexII = "arf_annex_ii"

// MaxReissueTriggerLifetimeLeft bounds the lifetime-left trigger: no
// validity is longer.
const MaxReissueTriggerLifetimeLeft = MaxValidityDays * 24 * time.Hour

// ReusePolicy is the reuse policy of a credential configuration, published
// as credential_metadata.credential_reuse_policy (ETSI TS 119 472-3 clause
// 4.2.4). The wallet follows the first of Methods it supports (clause
// 4.2.4.2-06), so the policy ends in exactly one base method, once_only or
// limited_time, which every wallet supports (clause 4.2.4.2-03, ARF
// ISSU_40); rotating-batch and per-relying-party may come before it, in
// order of preference (clause 4.2.4.2-04). It carries the fields its
// methods need, and no other.
type ReusePolicy struct {
	Methods []string
	// BatchSize is the maximum number of keys, and so of credentials, per
	// credential request (once_only, rotating-batch, per-relying-party;
	// clause 4.2.4.2-07).
	BatchSize int
	// ReissueTriggerUnused is the number of unused credentials at which the
	// wallet asks for a new batch (once_only, per-relying-party; clause
	// 4.2.4.2-09 as amended by Regulation (EU) 2026/1731), from 1 to below
	// the batch size.
	ReissueTriggerUnused *int
	// ReissueTriggerLifetimeLeft is how long before its expiry the wallet
	// asks for a new credential (limited_time, rotating-batch,
	// per-relying-party; clauses 4.2.4.2-12 and 4.2.4.2-13), in whole
	// seconds.
	ReissueTriggerLifetimeLeft time.Duration
}

// ReuseFields is which fields of a reuse policy the methods need.
func ReuseFields(methods []string) (batch, unused, lifetimeLeft bool) {
	for _, m := range methods {
		switch m {
		case ReuseOnceOnly:
			batch, unused = true, true
		case ReuseLimitedTime:
			lifetimeLeft = true
		case ReuseRotatingBatch:
			batch, lifetimeLeft = true, true
		case ReusePerRelyingParty:
			batch, unused, lifetimeLeft = true, true, true
		}
	}
	return batch, unused, lifetimeLeft
}

// fields is which fields the methods of p need.
func (p ReusePolicy) fields() (batch, unused, lifetimeLeft bool) { return ReuseFields(p.Methods) }

// The reasons to refuse a field the methods do not take.
var (
	ErrBatchSizeNotTaken    = fmt.Errorf("only %s, %s and %s take a batch size", ReuseOnceOnly, ReuseRotatingBatch, ReusePerRelyingParty)
	ErrUnusedNotTaken       = fmt.Errorf("only %s and %s take a reissue trigger on unused credentials", ReuseOnceOnly, ReusePerRelyingParty)
	ErrLifetimeLeftNotTaken = fmt.Errorf("only %s, %s and %s take a reissue trigger on lifetime left", ReuseLimitedTime, ReuseRotatingBatch, ReusePerRelyingParty)
)

// Validate checks p against ETSI TS 119 472-3 clauses 4.2.4.2-03 to
// 4.2.4.2-13, clause 4.2.4.2-09 as amended by Regulation (EU) 2026/1731.
func (p ReusePolicy) Validate() error {
	if err := p.validateMethods(); err != nil {
		return err
	}
	batch, unused, lifetimeLeft := p.fields()
	switch {
	case batch && p.BatchSize < 2:
		return errors.New("the batch size of a reuse policy must be 2 or more")
	case !batch && p.BatchSize != 0:
		return ErrBatchSizeNotTaken
	case unused && p.ReissueTriggerUnused == nil:
		return fmt.Errorf("%s and %s need a reissue trigger on unused credentials", ReuseOnceOnly, ReusePerRelyingParty)
	case unused && *p.ReissueTriggerUnused < 1:
		// ETSI TS 119 472-3 sets no lower bound, but the EUDI reference
		// library for iOS takes a trigger below 1 as invalid and drops the
		// whole option, the base method included, so the wallet would
		// follow no policy.
		return errors.New("the reissue trigger on unused credentials must be 1 or more: wallets built on the EUDI reference library for iOS ignore the whole policy at 0")
	case unused && *p.ReissueTriggerUnused >= p.BatchSize:
		return errors.New("the reissue trigger on unused credentials must be lower than the batch size")
	case !unused && p.ReissueTriggerUnused != nil:
		return ErrUnusedNotTaken
	case lifetimeLeft && (p.ReissueTriggerLifetimeLeft < time.Second || p.ReissueTriggerLifetimeLeft > MaxReissueTriggerLifetimeLeft || p.ReissueTriggerLifetimeLeft%time.Second != 0):
		return fmt.Errorf("%s, %s and %s need a reissue trigger on lifetime left of whole seconds from 1s to %v", ReuseLimitedTime, ReuseRotatingBatch, ReusePerRelyingParty, MaxReissueTriggerLifetimeLeft)
	case !lifetimeLeft && p.ReissueTriggerLifetimeLeft != 0:
		return ErrLifetimeLeftNotTaken
	}
	return nil
}

// validateMethods checks that the methods are known, each once, and end in
// exactly one base method.
func (p ReusePolicy) validateMethods() error {
	if len(p.Methods) == 0 {
		return fmt.Errorf("a reuse policy needs %s or %s", ReuseOnceOnly, ReuseLimitedTime)
	}
	seen := map[string]bool{}
	bases := 0
	for _, m := range p.Methods {
		switch m {
		case ReuseOnceOnly, ReuseLimitedTime:
			bases++
		case ReuseRotatingBatch, ReusePerRelyingParty:
		default:
			return fmt.Errorf("reuse method %q is not one of %s, %s, %s or %s", m, ReuseOnceOnly, ReuseLimitedTime, ReuseRotatingBatch, ReusePerRelyingParty)
		}
		if seen[m] {
			return fmt.Errorf("reuse method %s appears twice", m)
		}
		seen[m] = true
	}
	switch last := p.Methods[len(p.Methods)-1]; {
	case bases == 0:
		return fmt.Errorf("a reuse policy needs %s or %s, which every wallet supports", ReuseOnceOnly, ReuseLimitedTime)
	case bases > 1:
		return fmt.Errorf("%s and %s exclude each other", ReuseOnceOnly, ReuseLimitedTime)
	case last != ReuseOnceOnly && last != ReuseLimitedTime:
		return errors.New("the base method comes last: every wallet supports it, so a method after it is never used")
	}
	return nil
}

// MaxPerRequest is the number of credentials a wallet gets per credential
// request: the batch size, or one for limited_time alone (ARF ISSU_48).
func (p ReusePolicy) MaxPerRequest() int {
	if p.BatchSize == 0 {
		return 1
	}
	return p.BatchSize
}

// metadata is p as credential_reuse_policy.
func (p ReusePolicy) metadata() map[string]any {
	option := map[string]any{"details": p.Methods}
	batch, unused, lifetimeLeft := p.fields()
	if batch {
		option["batch_size"] = p.BatchSize
	}
	if unused && p.ReissueTriggerUnused != nil {
		option["reissue_trigger_unused"] = *p.ReissueTriggerUnused
	}
	if lifetimeLeft {
		option["reissue_trigger_lifetime_left"] = int64(p.ReissueTriggerLifetimeLeft / time.Second)
	}
	return map[string]any{"id": reusePolicyARFAnnexII, "options": []map[string]any{option}}
}

// ValidateLifetimeLeft checks that a reuse policy's lifetime-left trigger
// is shorter than the shortest validity a credential of its configuration
// can get: otherwise the wallet would ask for a new credential as soon as
// it has one.
func ValidateLifetimeLeft(v Validity, p ReusePolicy) error {
	if shortest := v.Shortest(); p.ReissueTriggerLifetimeLeft > 0 && p.ReissueTriggerLifetimeLeft >= shortest {
		return fmt.Errorf("the reissue trigger on lifetime left (%v) must be shorter than the shortest validity a credential of this type can get (%v)", p.ReissueTriggerLifetimeLeft, shortest)
	}
	return nil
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

// Shortest is the shortest validity a credential with v can get, as set:
// in days, an offer without a revocation reference gives 24 hours (see
// validity), and whether an offer has one is known only per offer. A
// credential is valid from the start of its day, hour or minute, so one
// issued later in it is valid for less still.
func (v Validity) Shortest() time.Duration {
	switch v.Kind {
	case ValidityDays:
		return min(time.Duration(v.Days)*24*time.Hour, shortLived)
	case ValidityShort:
		return shortLived
	case ValidityMinutes:
		return time.Duration(v.Minutes) * time.Minute
	}
	return 0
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

// refreshOf is the refresh in force for a session with these documents: the
// strictest of their configurations. It is on only when it is on for each,
// with the shortest lifetime. An attestation about an organisation has none: a
// refresh does not see the EBWOID, which may be revoked by then. Nor has a
// document this provider no longer issues: it may be about an organisation, and
// its configuration may come back.
func (s *Service) refreshOf(prov *provider, p Profile, docs []Document) Refresh {
	out := Refresh{Enabled: true, Lifetime: s.cfg.RefreshTTL}
	for i, doc := range docs {
		c, err := s.documentConfiguration(prov, p, doc)
		if err != nil || c.Subject == SubjectOrganisation {
			return Refresh{}
		}
		r, ok := s.cfg.Settings.Refresh(c.ID)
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
// the nl profile does not publish it, and a credential without a key has no
// copies to reuse.
func (s *Service) reusePolicy(p Profile, c CredentialConfiguration) (ReusePolicy, bool) {
	if p.Kind == KindNL || c.Unbound {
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
		if policy, ok := s.reusePolicy(p, c); ok && policy.BatchSize > n {
			n = policy.BatchSize
		}
	}
	return n
}

// batchSize is the batch size in force for c on p, and where it comes
// from: its reuse policy, if the wallet is told about one and reads it (ETSI
// TS 119 472-3 clause 4.2.4.2-14), what the metadata gives for the provider
// otherwise.
func (s *Service) batchSize(prov *provider, p Profile, c CredentialConfiguration, walletProvider string) (int, string) {
	if p.nlWallet(walletProvider) {
		return s.advertisedBatchSize(prov, p), BatchSizeFromProvider
	}
	if policy, ok := s.reusePolicy(p, c); ok {
		return policy.MaxPerRequest(), BatchSizeFromReusePolicy
	}
	return s.cfg.Settings.BatchSize(c.Provider), BatchSizeFromProvider
}
