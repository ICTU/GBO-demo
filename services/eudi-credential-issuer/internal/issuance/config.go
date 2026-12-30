package issuance

import (
	"cmp"
	"crypto"
	"crypto/ecdsa"
	"crypto/x509"
	"slices"
	"time"

	"gbo-demo/oid4vc-kit/oid4vp"
	"gbo-demo/oid4vc-kit/x5c"
)

// Kind selects the rules of a wallet profile. Each provider is published
// under one credential issuer identifier per profile, so the metadata of
// each is conformant on its own (see the design choice on proof types).
type Kind string

const (
	// KindNL serves the NL Wallet (v0.7.2) under the rules of KindEUDI, key
	// attestation included, plus what that wallet needs: the credential
	// preview endpoint, its universal link, whole numbers only and
	// no_issuable_attestations when the source has no data. What it refuses
	// (tx_code) or does not use (refresh tokens, notifications, the login,
	// the reuse policy) is left out.
	KindNL Kind = "nl"
	// KindEUDI serves wallets that follow HAIP and the ARF, the NL Wallet
	// (v0.7.2) among them for pre-authorized offers: key attestation
	// is required, no preview endpoint, encrypted requests and responses
	// are supported.
	KindEUDI Kind = "eudi"
)

// Provider is an Attestation Provider: the party a wallet sees as the
// issuer, with its own access and registration certificates, its own
// signing keys and its own credential configurations. The issuer service
// hosts several.
type Provider struct {
	// Name is the first path segment of its issuer identifiers.
	Name string
	// Login overrides the default login for this provider only (demo test PID).
	Login Login
	// ReferencePerLogin gives each issuance through the login its own random
	// revocation reference, logged by the HTTP layer, so its credentials keep
	// their configured validity (demo test PID). A fixed reference per person
	// would not do: a revoked reference stays revoked for good (VCR_04).
	ReferencePerLogin bool
	// AccessKey and AccessChain are the access certificate (WRPAC) that
	// signs the issuer metadata.
	AccessKey   crypto.Signer
	AccessChain []*x509.Certificate
	// RegistrationCertificate is the WRPRC published in issuer_info;
	// required when a KindNL profile exists, as the NL Wallet refuses
	// metadata without it.
	RegistrationCertificate []byte
	// IssuerKey and IssuerChain sign the credentials.
	IssuerKey   crypto.Signer
	IssuerChain []*x509.Certificate
	// StatusKey and StatusChain sign the status lists; the certificate has
	// the same subject as the issuer certificate.
	StatusKey   crypto.Signer
	StatusChain []*x509.Certificate
	// VerifierRegistrationCertificate is the WRPRC of the provider as a
	// relying party that asks for the PID (ETSI TS 119 475, entitlement
	// Service_Provider), carried in the verifier_info of its OpenID4VP
	// requests; required when it has disclosure offers.
	VerifierRegistrationCertificate []byte
	// RequestEncryptionKey is the P-256 key wallets encrypt their credential
	// requests to (OpenID4VCI 1.0 section 10).
	RequestEncryptionKey *ecdsa.PrivateKey
	// DocumentSignerKey and DocumentSignerChain sign the provider's mdoc
	// credentials: a P-256 key and a Document Signer certificate (ISO/IEC
	// 18013-5 extended key usage) without its root. Required when the
	// provider has an mso_mdoc configuration.
	DocumentSignerKey   *ecdsa.PrivateKey
	DocumentSignerChain []*x509.Certificate
}

// Profile is a set of wallet rules; every provider is published once per
// profile.
type Profile struct {
	// Name is the second path segment of the issuer identifiers.
	Name string
	Kind Kind
	// WalletProviders are the trust anchors for Wallet Instance
	// Attestations. A WIA from another provider is refused on this profile.
	WalletProviders []x5c.Anchors
	// KeyAttestationProviders are the trust anchors for key attestations,
	// one set per wallet provider under the same name: a wallet's key
	// attestation comes from the provider that attested the wallet.
	KeyAttestationProviders []x5c.Anchors
	// NLWalletProviders names the WalletProviders whose wallet is the NL
	// Wallet. It gets a status reference in every credential, as it refuses
	// one without, and the batch size the metadata gives, as it does not
	// read a reuse policy. On a KindNL profile every wallet is one.
	NLWalletProviders []string
	// WalletStatusProviders are extra trust anchors for the status lists
	// of WIAs and key attestations, next to the providers' own: a wallet
	// provider may have its lists signed under another CA.
	WalletStatusProviders []x5c.Anchors
	// KeyStorage and UserAuthentication are the attack potential
	// resistance values (OpenID4VCI Appendix D.2) a key attestation must
	// assert; published in key_attestations_required (ARF ISSU_27d).
	KeyStorage         []string
	UserAuthentication []string
	// UniversalLinkBase is the wallet's universal link base (KindNL).
	UniversalLinkBase string
	// PIDTrustedAuthorities are base64url KeyIdentifiers the PID query of
	// disclosure-based issuance names as an aki trusted_authorities query
	// (HAIP 1.0 section 5): a wallet then offers only a PID whose chain has
	// one of them as AuthorityKeyIdentifier. Empty, the query names none.
	PIDTrustedAuthorities []string
	// WalletRedirectURIs are the redirect URIs of the wallets this profile
	// trusts, for the authorization code flow. The flow is offered on a
	// KindEUDI profile with these and a Login (K1, K5).
	WalletRedirectURIs []string
}

// nlWallet reports whether walletProvider's wallet on p is the NL Wallet.
func (p Profile) nlWallet(walletProvider string) bool {
	return p.Kind == KindNL || slices.Contains(p.NLWalletProviders, walletProvider)
}

// Who an attestation is about.
const (
	// SubjectPerson: a citizen, established by the BSN of the PID.
	SubjectPerson = "person"
	// SubjectOrganisation: a company, established by the EUID of the EBWOID
	// in its business wallet.
	SubjectOrganisation = "organisation"
)

// subject is who c is about, SubjectPerson when it does not say.
func (c CredentialConfiguration) subject() string { return cmp.Or(c.Subject, SubjectPerson) }

// CredentialConfiguration is one credential a provider offers.
type CredentialConfiguration struct {
	ID string
	// Provider is the name of the provider that issues it.
	Provider string
	// Format is FormatMDoc for an ISO mdoc; empty for an SD-JWT VC.
	Format string
	// VCT is the type of an SD-JWT VC; DocType the doctype of an mdoc.
	VCT     string
	DocType string
	Scope   string
	// Display and Claims become credential_metadata. Every attribute a
	// source returns must have a claim here. The path of an mdoc claim is
	// its namespace and data element identifier.
	Display []Display
	Claims  []Claim
	// ValidDays is the validity of an issued credential.
	ValidDays int
	// StatusList names the status list its credentials are listed in.
	StatusList string
	// Subject is SubjectPerson, also when empty, or SubjectOrganisation. One
	// about an organisation is only given for its EBWOID: not for a login or
	// a subject that a caller names, and without a refresh token.
	Subject string
	// Unbound issues it without a key of the wallet: one credential without
	// cnf, for which the wallet sends no key proof. The wallet itself still
	// authenticates with its WIA, and its access token stays DPoP-bound. Only
	// for an attestation about an organisation.
	Unbound bool
	// PIDMetadata, when set, makes the issuer add PID metadata to every
	// credential (CIR 2024/2977 annex as amended): the mandatory
	// issuing_authority and issuing_country, and the expiry date, as
	// date_of_expiry in an SD-JWT VC and as expiry_date in the doctype's
	// namespace of an mdoc. The source does not return it.
	PIDMetadata *PIDMetadata
}

// PIDMetadata is the PID metadata the issuer adds: issuing_authority and
// issuing_country as configured, date_of_expiry from the credential's exp.
type PIDMetadata struct {
	IssuingAuthority string `json:"issuing_authority"`
	// IssuingCountry is an ISO 3166-1 alpha-2 code.
	IssuingCountry string `json:"issuing_country"`
}

// pidMetadataClaims are the claims PIDMetadata adds.
var pidMetadataClaims = []string{"issuing_authority", "issuing_country", "date_of_expiry"}

// claims returns the PID metadata of a credential that expires at exp.
func (m *PIDMetadata) claims(exp time.Time) map[string]any {
	return map[string]any{"issuing_authority": m.IssuingAuthority, "issuing_country": m.IssuingCountry,
		"date_of_expiry": exp.UTC().Format(time.DateOnly)}
}

// Display is a localised name.
type Display struct {
	Name   string `json:"name"`
	Locale string `json:"locale,omitempty"`
}

// Claim describes one attribute (credential_metadata.claims).
type Claim struct {
	Path      []string  `json:"path"`
	Mandatory bool      `json:"mandatory,omitempty"`
	Display   []Display `json:"display,omitempty"`
}

// DisclosureOffer is an offer a wallet starts by disclosing who it belongs
// to (disclosure-based issuance), reached by a fixed link per offer. Its
// configurations are all about a person or all about an organisation.
type DisclosureOffer struct {
	// Key is the last path segment of its request_uri, unique per
	// provider: the offer id of the source.
	Key              string
	Provider         string
	ConfigurationIDs []string
	Parameters       map[string]string
}

// Config is everything the issuer needs besides its ports.
type Config struct {
	// PublicURL is the external base URL; issuer identifiers are
	// PublicURL + "/" + provider + "/" + profile.
	PublicURL      string
	Providers      []Provider
	Profiles       []Profile
	Configurations []CredentialConfiguration
	StatusListSize int
	// BatchSize is the batch size of every provider, unless Settings say
	// otherwise.
	BatchSize int
	// Settings supply the batch settings in force; without them,
	// ConfiguredSettings.
	Settings Settings
	// Events takes the events of the wallet sessions; without it nothing
	// is recorded.
	Events   Events
	OfferTTL time.Duration
	TokenTTL time.Duration
	NonceTTL time.Duration
	// DisclosureOffers, PIDAnchors and FetchPIDStatus serve
	// disclosure-based issuance: the PID issuers whose PIDs are accepted
	// and how their status lists are fetched.
	LoginOffers      []DisclosureOffer
	DisclosureOffers []DisclosureOffer
	PIDAnchors       []x5c.Anchors
	// EBWOIDAnchors are the issuers whose EBWOIDs are accepted, apart from
	// the PID issuers: neither can establish the other's subject. Their
	// status lists are fetched with FetchPIDStatus too.
	EBWOIDAnchors  []x5c.Anchors
	PIDTrust       PIDTrust
	FetchPIDStatus oid4vp.StatusFetcher
	// DisclosureTTL bounds a disclosure session and the offer that follows
	// it.
	DisclosureTTL time.Duration
	// Login is GBO's authorization server for the authorization code flow;
	// without it the flow is not offered.
	Login Login
	// RefreshTTL is the lifetime of a refresh token on the eudi profile; the
	// session's claims are kept that long (R3, R5).
	RefreshTTL time.Duration
	// DeferralTTL bounds a deferred issuance, and how long the BSN from the
	// login is kept for it (V3).
	DeferralTTL time.Duration
	// TimerClock moves the issuer's own timers ahead for scenario runs;
	// without it they keep the real time.
	TimerClock TimerClock
	// WalletStatus reads the wallet provider's status lists; without it the
	// issuer checks no Wallet Instance or key storage status. WalletChecks
	// keeps the PID copies to check again every WalletStatusInterval;
	// without it they are checked at issuance only.
	WalletStatus         WalletStatus
	WalletChecks         WalletChecks
	WalletStatusInterval time.Duration
}

// TimerClock is a test clock for the issuer's own timers: the expiry of
// sessions, access tokens and refresh tokens. Demo shortcut: a real
// deployment has none. The wallet's proofs, the attestations and the
// validity of credentials keep the real time, as wallets and verifiers do.
type TimerClock interface {
	// Offset is how far the timers are ahead of the real time; never
	// negative.
	Offset() time.Duration
}

// Defaults for the durations and sizes a deployment does not set.
const (
	DefaultBatchSize      = 4
	DefaultOfferTTL       = 5 * time.Minute
	DefaultTokenTTL       = 10 * time.Minute
	DefaultNonceTTL       = 5 * time.Minute
	DefaultStatusListSize = 1 << 16
	DefaultDisclosureTTL  = 5 * time.Minute
	DefaultRefreshTTL     = 30 * 24 * time.Hour
	DefaultDeferralTTL    = 24 * time.Hour
)
