package issuance

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"gbo-demo/oid4vc-kit/mdoc"
	"gbo-demo/oid4vc-kit/oid4vp"
	"gbo-demo/oid4vc-kit/sdjwtvc"
	"gbo-demo/oid4vc-kit/statuslist"
	"gbo-demo/oid4vc-kit/x5c"
)

func validate(cfg Config) error {
	if err := validateProcess(cfg); err != nil {
		return err
	}
	if len(cfg.Providers) == 0 || len(cfg.Profiles) == 0 || len(cfg.Configurations) == 0 {
		return errors.New("at least one provider, one profile and one credential configuration are required")
	}
	kinds := map[Kind]bool{}
	names := map[string]bool{}
	for _, p := range cfg.Profiles {
		if !validName(p.Name) || names[p.Name] {
			return fmt.Errorf("profile name %q must be unique and only lower-case letters, digits and hyphens", p.Name)
		}
		names[p.Name] = true
		kinds[p.Kind] = true
		if err := validateProfile(p); err != nil {
			return fmt.Errorf("profile %q: %w", p.Name, err)
		}
	}
	vcts := map[string][]string{}
	counts := map[string]int{}
	mdocs := map[string]bool{}
	for _, c := range cfg.Configurations {
		counts[c.Provider]++
		// The registration certificate is checked for the vcts only.
		if c.isMDoc() {
			mdocs[c.Provider] = true
		} else {
			vcts[c.Provider] = append(vcts[c.Provider], c.VCT)
		}
	}
	providers := map[string]bool{}
	for _, p := range cfg.Providers {
		// x5u is the path of the Document Signer certificates.
		if !validName(p.Name) || p.Name == "x5u" || providers[p.Name] {
			return fmt.Errorf("provider name %q must be unique, not x5u, and only lower-case letters, digits and hyphens", p.Name)
		}
		providers[p.Name] = true
		if counts[p.Name] == 0 {
			return fmt.Errorf("provider %q has no credential configurations", p.Name)
		}
		if err := validateProvider(p, kinds, vcts[p.Name], mdocs[p.Name], providerQueries(cfg, p.Name)); err != nil {
			return fmt.Errorf("provider %q: %w", p.Name, err)
		}
	}
	if err := validateMDocs(cfg); err != nil {
		return err
	}
	ids := map[string]bool{}
	scopes := map[string]bool{}
	for _, c := range cfg.Configurations {
		if c.ID == "" || ids[c.ID] {
			return fmt.Errorf("credential configuration id %q is empty or used twice", c.ID)
		}
		ids[c.ID] = true
		if !providers[c.Provider] {
			return fmt.Errorf("credential configuration %q: unknown provider %q", c.ID, c.Provider)
		}
		// HAIP 1.0 section 4.3: a scope maps to one credential type.
		if scopes[c.Scope] {
			return fmt.Errorf("credential configuration %q: scope %q is used twice", c.ID, c.Scope)
		}
		scopes[c.Scope] = true
		if err := validateConfiguration(c); err != nil {
			return fmt.Errorf("credential configuration %q: %w", c.ID, err)
		}
	}
	return validateDisclosure(cfg)
}

// offerKey is a disclosure offer key: one path segment, as the offer ids
// of the sources are (dots inside only, so never "." or "..").
var offerKey = regexp.MustCompile(`^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*$`)

// validName allows lower-case letters, digits and hyphens, so that a name is
// one path segment, cannot collide with the fixed routes and keeps the
// status list key "provider/list" unambiguous.
func validName(name string) bool {
	if name == "" || name == "status" {
		return false
	}
	for _, r := range name {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
			return false
		}
	}
	return true
}

// validateProcess checks the public URL and the sizes and durations.
func validateProcess(cfg Config) error {
	u, err := url.Parse(cfg.PublicURL)
	if err != nil || u.Scheme == "" || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		// The well-known URLs are served at the root, so the public URL
		// cannot have a path.
		return errors.New("public URL must be an origin without path, query or trailing slash")
	}
	if u.Path == "/" {
		return errors.New("public URL must not end with a slash")
	}
	// OpenID4VCI 1.0 requires TLS for every endpoint; http only on the local
	// machine, for development. TLS itself ends at the proxy in front.
	if u.Scheme != "https" && (u.Scheme != "http" || !localHost(u.Hostname())) {
		return errors.New("public URL must use https (http only for localhost)")
	}
	if cfg.BatchSize < 0 || cfg.StatusListSize < 0 || cfg.OfferTTL < 0 || cfg.TokenTTL < 0 || cfg.NonceTTL < 0 || cfg.DisclosureTTL < 0 {
		return errors.New("sizes and durations must not be negative")
	}
	return nil
}

// validateProvider checks a provider's signing material, its request
// encryption key and its registration certificate, which a KindNL profile
// requires. A provider of mdocs needs a Document Signer.
func validateProvider(p Provider, kinds map[Kind]bool, vcts []string, mdocs bool, queries []oid4vp.Query) error {
	if mdocs {
		if err := validateDocumentSigner(p); err != nil {
			return err
		}
	}
	for name, key := range map[string]crypto.Signer{"access": p.AccessKey, "issuer": p.IssuerKey, "status": p.StatusKey} {
		if err := checkKey(name, key); err != nil {
			return err
		}
	}
	for name, chain := range map[string][]*x509.Certificate{"access": p.AccessChain, "issuer": p.IssuerChain, "status": p.StatusChain} {
		if err := checkChain(name, chain); err != nil {
			return err
		}
	}
	if issuerName(p.AccessChain[0]) == "" {
		return errors.New("the access certificate has no organization name (O), which wallets show as the issuer")
	}
	if p.IssuerChain[0].Subject.String() != p.StatusChain[0].Subject.String() {
		return errors.New("the status list certificate must have the subject of the issuer certificate")
	}
	if p.RequestEncryptionKey == nil {
		return errors.New("a request encryption key is required")
	}
	if p.RequestEncryptionKey.Curve != elliptic.P256() {
		return errors.New("the request encryption key must be a P-256 key (ECDH-ES)")
	}
	if kinds[KindNL] && len(p.RegistrationCertificate) == 0 {
		return errors.New("the NL Wallet refuses metadata without a registration certificate")
	}
	if len(p.VerifierRegistrationCertificate) > 0 {
		if err := checkVerifierRegistrationCertificate(p.VerifierRegistrationCertificate, p.AccessChain[0], queries); err != nil {
			return err
		}
	}
	if len(p.RegistrationCertificate) == 0 {
		return nil
	}
	return checkRegistrationCertificate(p.RegistrationCertificate, p.AccessChain[0], vcts)
}

// providerQueries is what the provider asks wallets to disclose. One without
// disclosure offers has a verifier registration for the PID.
func providerQueries(cfg Config, provider string) []oid4vp.Query {
	var out []oid4vp.Query
	for _, c := range cfg.Configurations {
		offered := func(o DisclosureOffer) bool { return slices.Contains(o.ConfigurationIDs, c.ID) }
		if c.Provider == provider && slices.ContainsFunc(cfg.DisclosureOffers, offered) {
			out = append(out, subjectQuery(Profile{}, c.Subject))
		}
	}
	if len(out) == 0 {
		out = append(out, pidQuery(Profile{}))
	}
	return out
}

var errPIDTrust = errors.New("disclosure offers need PID trust anchors and a status list fetcher")

// validateDisclosure checks the disclosure offers: unique keys, a provider
// that can ask for the subject, configurations of that provider about one
// kind of subject, and trust anchors for what the wallet discloses.
func validateDisclosure(cfg Config) error {
	providers := map[string]Provider{}
	for _, p := range cfg.Providers {
		providers[p.Name] = p
	}
	configs := map[string]CredentialConfiguration{}
	for _, c := range cfg.Configurations {
		configs[c.ID] = c
	}
	keys := map[string]bool{}
	allOffers := append(append([]DisclosureOffer(nil), cfg.DisclosureOffers...), cfg.LoginOffers...)
	for i, o := range allOffers {
		login := i >= len(cfg.DisclosureOffers)
		if !offerKey.MatchString(o.Key) || keys[o.Provider+"/"+o.Key] {
			return fmt.Errorf("disclosure offer key %q must be unique per provider and only letters, digits, hyphens, underscores and inner dots", o.Key)
		}
		keys[o.Provider+"/"+o.Key] = true
		p, ok := providers[o.Provider]
		if !ok || (!login && len(p.VerifierRegistrationCertificate) == 0) {
			return fmt.Errorf("disclosure offer %q: provider %q is unknown or has no verifier registration certificate", o.Key, o.Provider)
		}
		if len(o.ConfigurationIDs) == 0 || len(uniq(o.ConfigurationIDs)) != len(o.ConfigurationIDs) {
			return fmt.Errorf("disclosure offer %q needs credential configurations, each once", o.Key)
		}
		organisation := configs[o.ConfigurationIDs[0]].Subject == SubjectOrganisation
		for _, id := range o.ConfigurationIDs {
			if configs[id].Provider != o.Provider {
				return fmt.Errorf("disclosure offer %q: credential configuration %q is not one of provider %q", o.Key, id, o.Provider)
			}
			if (configs[id].Subject == SubjectOrganisation) != organisation {
				return fmt.Errorf("disclosure offer %q is about a person and about an organisation", o.Key)
			}
		}
		switch {
		case organisation && login:
			return fmt.Errorf("login offer %q: an organisation cannot log in", o.Key)
		case organisation && len(cfg.EBWOIDAnchors) == 0:
			return fmt.Errorf("disclosure offer %q: an offer for an organisation needs EBWOID trust anchors", o.Key)
		case !organisation && !login && len(cfg.PIDAnchors) == 0 && cfg.PIDTrust == nil:
			return errPIDTrust
		}
	}
	if len(cfg.DisclosureOffers) == 0 {
		return nil
	}
	return validateDisclosureTrust(cfg)
}

// validateDisclosureTrust checks the status fetcher and the trust anchors for
// PIDs and EBWOIDs.
func validateDisclosureTrust(cfg Config) error {
	if cfg.PIDTrust != nil && len(cfg.PIDAnchors) > 0 {
		return errors.New("configure either dynamic PID trust or static anchors, never both")
	}
	if cfg.FetchPIDStatus == nil {
		return errPIDTrust
	}
	if err := validateAnchors("PID", cfg.PIDAnchors); err != nil {
		return err
	}
	if err := validateAnchors("EBWOID", cfg.EBWOIDAnchors); err != nil {
		return err
	}
	return apart(cfg.PIDAnchors, cfg.EBWOIDAnchors)
}

// apart refuses a root that is trusted for PIDs and for EBWOIDs: a PID issuer
// could then say which company someone acts for.
func apart(pid, ebwoid []x5c.Anchors) error {
	if c := x5c.SharedRoot(ebwoid, pid); c != nil {
		return fmt.Errorf("%q is trusted both for PIDs and for EBWOIDs", c.Subject)
	}
	return nil
}

func validateAnchors(kind string, sets []x5c.Anchors) error {
	names := map[string]bool{}
	for _, a := range sets {
		if a.Name == "" || names[a.Name] || a.Roots == nil {
			return fmt.Errorf("%s trust anchor set %q must have a unique name and roots", kind, a.Name)
		}
		names[a.Name] = true
	}
	return nil
}

func validateProfile(p Profile) error {
	switch p.Kind {
	case KindNL, KindEUDI:
	default:
		return fmt.Errorf("unknown kind %q", p.Kind)
	}
	for _, aki := range p.PIDTrustedAuthorities {
		if raw, err := base64.RawURLEncoding.DecodeString(aki); err != nil || len(raw) == 0 {
			return fmt.Errorf("PID trusted authority %q is not a base64url KeyIdentifier", aki)
		}
	}
	if len(p.KeyAttestationProviders) == 0 {
		return errors.New("key attestation providers are required")
	}
	if len(p.KeyStorage) == 0 || len(p.UserAuthentication) == 0 {
		return errors.New("the required key storage and user authentication levels must be set (ARF ISSU_27d)")
	}
	if len(p.WalletProviders) == 0 {
		return errors.New("wallet providers are required")
	}
	names := map[string]bool{}
	for _, a := range p.WalletProviders {
		if a.Name == "" {
			return errors.New("every wallet provider anchor set needs a name")
		}
		if names[a.Name] {
			// The name tells which key attestations a wallet may use.
			return fmt.Errorf("wallet provider anchor set %q occurs twice", a.Name)
		}
		names[a.Name] = true
	}
	for _, name := range p.NLWalletProviders {
		if !names[name] {
			return fmt.Errorf("NL wallet provider %q is not one of the wallet providers", name)
		}
	}
	attesting := map[string]bool{}
	for _, a := range p.KeyAttestationProviders {
		if !names[a.Name] || attesting[a.Name] {
			return fmt.Errorf("key attestation anchor set %q must be there once, under the name of a wallet provider", a.Name)
		}
		attesting[a.Name] = true
	}
	for name := range names {
		if !attesting[name] {
			return fmt.Errorf("wallet provider %q has no key attestation anchors", name)
		}
	}
	return nil
}

// validateDocumentSigner requires a P-256 key and an end-entity Document
// Signer certificate of that key, without its root.
func validateDocumentSigner(p Provider) error {
	if p.DocumentSignerKey == nil {
		return errors.New("a document signer key is required for an mso_mdoc configuration")
	}
	if err := checkKey("document signer", p.DocumentSignerKey); err != nil {
		return err
	}
	if err := checkChain("document signer", p.DocumentSignerChain); err != nil {
		return err
	}
	// The chain must be one the signer can sign with: each certificate
	// issued by the next, which is a CA.
	for i := 0; i+1 < len(p.DocumentSignerChain); i++ {
		next := p.DocumentSignerChain[i+1]
		if !next.IsCA || p.DocumentSignerChain[i].CheckSignatureFrom(next) != nil || !x5c.AllowsEKU(next, mdoc.DocumentSignerEKU) {
			return fmt.Errorf("document signer certificate %d is not issued by the next certificate of the chain, a CA that allows document signing", i)
		}
	}
	leaf := p.DocumentSignerChain[0]
	if len(leaf.Subject.Country) == 0 {
		return errors.New("the document signer certificate must name a countryName")
	}
	if pub, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok || !pub.Equal(&p.DocumentSignerKey.PublicKey) {
		return errors.New("the document signer key is not the key of its certificate")
	}
	if leaf.IsCA || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 || !hasEKU(leaf, mdoc.DocumentSignerEKU) {
		return errors.New("the document signer certificate must be an end entity with digitalSignature and the mdoc document signer extended key usage")
	}
	return nil
}

// validateMDocs holds the mdoc configurations to what their copies need to
// be issued and checked: an https public URL, as the status list URI and
// x5u must be https; for a PID, a Document Signer whose countryName is the
// issuing_country; and a status certificate chain with a certificate
// issued by the CA that issued the Document Signer certificate: the MSO
// names no certificate for the status list, so a relying party uses that
// CA as its trust anchor (ETSI TS 119 472-1 EAA-6.2.10.1-06.2, as CIR
// 2026/1731 applies it).
func validateMDocs(cfg Config) error {
	providers := map[string]Provider{}
	for _, p := range cfg.Providers {
		providers[p.Name] = p
	}
	for _, c := range cfg.Configurations {
		p, ok := providers[c.Provider]
		if !c.isMDoc() || !ok || len(p.DocumentSignerChain) == 0 || len(p.StatusChain) == 0 {
			continue
		}
		if u, err := url.Parse(cfg.PublicURL); err != nil || u.Scheme != "https" {
			return fmt.Errorf("credential configuration %q: an mso_mdoc needs an https public URL", c.ID)
		}
		ds := p.DocumentSignerChain[0]
		if c.PIDMetadata != nil && !slices.Contains(ds.Subject.Country, c.PIDMetadata.IssuingCountry) {
			return fmt.Errorf("credential configuration %q: the document signer's countryName %v is not the issuing country %s", c.ID, ds.Subject.Country, c.PIDMetadata.IssuingCountry)
		}
		if err := checkStatusChain(p.StatusChain); err != nil {
			return fmt.Errorf("provider %q: %w", c.Provider, err)
		}
		if _, ok := cwtStatusChain(p.StatusChain, ds); !ok {
			return fmt.Errorf("provider %q: the status certificate chain must hold a certificate issued by the CA that issued the document signer certificate, which relying parties trust for the mdocs' status list", c.Provider)
		}
		// That CA is the anchor of the status list, so it must allow its
		// signing; an IACA without an EKU extension does.
		if len(p.DocumentSignerChain) > 1 && !x5c.AllowsEKU(p.DocumentSignerChain[1], statuslist.SignerEKU) {
			return fmt.Errorf("provider %q: the CA that issued the document signer certificate restricts its extended key usage, without status list signing", c.Provider)
		}
		if c.PIDMetadata != nil && !pidTextValue(c.PIDMetadata.IssuingAuthority) {
			return fmt.Errorf("credential configuration %q: the issuing authority must be text of at most 150 characters", c.ID)
		}
	}
	return nil
}

// checkStatusChain holds the status certificate chain to what a relying
// party verifies of the mdocs' status list: an end-entity leaf with
// digitalSignature and the status list signer extended key usage, each
// certificate issued by the next, a CA that allows it.
func checkStatusChain(chain []*x509.Certificate) error {
	if leaf := chain[0]; leaf.IsCA || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 || !hasEKU(leaf, statuslist.SignerEKU) {
		return errors.New("the status certificate must be an end entity with digitalSignature and the status list signer extended key usage")
	}
	for i := 0; i+1 < len(chain); i++ {
		next := chain[i+1]
		if !next.IsCA || chain[i].CheckSignatureFrom(next) != nil || !x5c.AllowsEKU(next, statuslist.SignerEKU) {
			return fmt.Errorf("status certificate %d is not issued by the next certificate of the chain, a CA that allows status list signing", i)
		}
	}
	return nil
}

// cwtStatusChain is the status certificate chain of the mdocs' status
// list: chain up to the certificate issued by the CA that issued the
// Document Signer certificate ds, which a relying party uses as the
// anchor (EAA-6.2.10.1-06.2). The JWT keeps the whole chain. It reports
// false when no certificate of chain is issued by that CA.
func cwtStatusChain(chain []*x509.Certificate, ds *x509.Certificate) ([]*x509.Certificate, bool) {
	for i, cert := range chain {
		if sameIssuer(cert, ds) {
			return chain[:i+1], true
		}
	}
	return nil, false
}

// sameIssuer reports whether a and b are issued by the same CA: the same
// name and the same authority key identifier, which both must name, so
// that two CAs of one name, as after a key rollover, are told apart.
func sameIssuer(a, b *x509.Certificate) bool {
	return bytes.Equal(a.RawIssuer, b.RawIssuer) && len(a.AuthorityKeyId) > 0 && bytes.Equal(a.AuthorityKeyId, b.AuthorityKeyId)
}

// hasEKU reports whether c names eku as an extended key usage.
func hasEKU(c *x509.Certificate, eku asn1.ObjectIdentifier) bool {
	return slices.ContainsFunc(c.UnknownExtKeyUsage, eku.Equal)
}

// validateFormat checks the format of c and what names its type: a
// doctype for an mso_mdoc, with pid_metadata for the PID's, a vct for an
// SD-JWT VC.
func validateFormat(c CredentialConfiguration) error {
	switch {
	case c.isMDoc() && (c.DocType == "" || c.VCT != ""):
		return errors.New("an mso_mdoc configuration has a doctype and no vct")
	case c.isMDoc() && (c.ID == "." || c.ID == ".."):
		// The x5u path segment would be a dot segment.
		return errors.New("an mso_mdoc configuration cannot be named with a dot segment")
	case c.isMDoc() && (c.DocType == PIDDocType) != (c.PIDMetadata != nil):
		return errors.New("an mso_mdoc configuration has pid_metadata exactly when its doctype is the PID's")
	case !c.isMDoc() && c.Format != "" && c.Format != sdjwtvc.Type:
		return fmt.Errorf("format %q is not supported", c.Format)
	case !c.isMDoc() && (c.VCT == "" || c.DocType != ""):
		return errors.New("an SD-JWT VC configuration has a vct and no doctype")
	}
	return nil
}

func validateConfiguration(c CredentialConfiguration) error {
	if err := validateFormat(c); err != nil {
		return err
	}
	if c.ValidDays <= 0 {
		return errors.New("valid days are required")
	}
	if !slices.Contains([]string{"", SubjectPerson, SubjectOrganisation}, c.Subject) {
		return fmt.Errorf("unknown subject %q", c.Subject)
	}
	// Whoever holds an unbound credential can show it, so no citizen gets one.
	if c.Unbound && c.Subject != SubjectOrganisation {
		return errors.New("only an attestation about an organisation can be without a key")
	}
	if c.Unbound && c.isMDoc() {
		return errors.New("an mso_mdoc is always bound to a key of the wallet")
	}
	if !validName(c.StatusList) {
		return fmt.Errorf("status list name %q is empty or not lower-case letters, digits and hyphens", c.StatusList)
	}
	// HAIP 1.0 section 4.1: a scope for every credential configuration.
	if c.Scope == "" {
		return errors.New("a scope is required")
	}
	if len(c.Display) == 0 || len(c.Claims) == 0 {
		return errors.New("display and claims are required")
	}
	if err := validateDisplays(c.Display); err != nil {
		return err
	}
	// Appendix B.3: a repeated claim description aborts processing.
	paths := map[string]bool{}
	for _, cl := range c.Claims {
		if len(cl.Path) == 0 {
			return errors.New("a claim path must not be empty")
		}
		key := strings.Join(cl.Path, "\x00")
		if paths[key] {
			return fmt.Errorf("claim %v is described twice", cl.Path)
		}
		paths[key] = true
		if err := validateDisplays(cl.Display); err != nil {
			return fmt.Errorf("claim %v: %w", cl.Path, err)
		}
		for _, seg := range cl.Path {
			if seg == "" {
				return errors.New("a claim path must not have empty segments")
			}
		}
		// Appendix A.2.2: a namespace and a data element identifier.
		if c.isMDoc() && len(cl.Path) != 2 {
			return fmt.Errorf("claim %v of an mso_mdoc must be a namespace and a data element", cl.Path)
		}
		// A wallet checks mandatory claims against leaf attributes (the NL
		// Wallet does), so a mandatory claim must not be an object that
		// other claims describe the inside of.
		if cl.Mandatory {
			for _, other := range c.Claims {
				if len(other.Path) > len(cl.Path) && slices.Equal(other.Path[:len(cl.Path)], cl.Path) {
					return fmt.Errorf("mandatory claim %v is an object; make its leaves mandatory instead", cl.Path)
				}
			}
		}
	}
	if c.isMDoc() && c.DocType == PIDDocType {
		if err := validatePIDClaims(c); err != nil {
			return err
		}
	}
	return validatePIDMetadata(c, paths)
}

var alpha2 = regexp.MustCompile(`^[A-Z]{2}$`)

// validatePIDMetadata holds PID metadata to the encoding of CIR 2024/2977:
// an issuing authority, an alpha-2 issuing country, and a claim describing
// each added attribute (the NL Wallet refuses undescribed attributes).
func validatePIDMetadata(c CredentialConfiguration, paths map[string]bool) error {
	m := c.PIDMetadata
	if m == nil {
		return nil
	}
	// Every verifier here checks a PID's key binding.
	if c.Unbound {
		return errors.New("a PID must be bound to a key of the wallet")
	}
	if m.IssuingAuthority == "" || !alpha2.MatchString(m.IssuingCountry) {
		return errors.New("PID metadata needs an issuing authority and an ISO 3166-1 alpha-2 issuing country")
	}
	for _, path := range c.pidMetadataPaths() {
		if !paths[strings.Join(path, "\x00")] {
			return fmt.Errorf("PID metadata needs a claim for %v", path)
		}
	}
	return nil
}

// validateDisplays holds displays to OpenID4VCI 1.0 section 12.2.4 and
// Appendix B.2: each has a name, and one object per language.
func validateDisplays(ds []Display) error {
	locales := map[string]bool{}
	for _, d := range ds {
		if d.Name == "" {
			return errors.New("a display needs a name")
		}
		if locales[d.Locale] {
			return fmt.Errorf("two displays for locale %q", d.Locale)
		}
		locales[d.Locale] = true
	}
	return nil
}

// checkKey requires a P-256 ECDSA key: everything is signed with ES256.
func checkKey(name string, key crypto.Signer) error {
	if key == nil {
		return fmt.Errorf("%s signing key is required", name)
	}
	pub, ok := key.Public().(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return fmt.Errorf("%s signing key must be a P-256 ECDSA key (ES256)", name)
	}
	return nil
}

// checkChain refuses an empty chain and a chain with a self-signed
// certificate: HAIP 1.0 forbids the trust anchor in x5c and self-signed
// signing certificates.
func checkChain(name string, chain []*x509.Certificate) error {
	if len(chain) == 0 {
		return fmt.Errorf("%s certificate chain is required", name)
	}
	for _, c := range chain {
		if x5c.SelfSigned(c) {
			return fmt.Errorf("%s certificate chain must not contain a self-signed certificate", name)
		}
	}
	return nil
}

// localHost tells whether host is the local machine.
func localHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
