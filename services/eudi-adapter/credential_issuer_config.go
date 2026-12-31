package main

import (
	"bytes"
	"context"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"gbo-demo/oid4vc-kit/lote"
	"gbo-demo/oid4vc-kit/mdoc"
	"gbo-demo/source-registry/onboarding"
	"gbo-demo/source-registry/postgresregistry"
)

// Configuration of the credential issuer (services/eudi-credential-issuer)
// from the active Source Release: per source an Attestation Provider with its
// certificates and wallet registration, per activated type a credential
// configuration, and the wallet profiles whose trusted wallet providers are
// mounted. The JSON mirrors the issuer's configuration file.

const (
	credentialIssuerConfigFile = "issuer.json"
	// credentialValidDays is how long a credential is valid.
	credentialValidDays     = 365
	nlWalletProvidersFile   = "nl-wallet-providers.pem"
	eudiWalletProvidersFile = "eudi-wallet-providers.pem"
	eudiKeyAttestationFile  = "eudi-key-attestation-roots.pem"
	// eudiWalletStatusFile holds extra roots for the status lists of the
	// eudi wallets' WIA and key attestations: the EU reference wallet
	// provider has them signed under another CA than its attestations.
	eudiWalletStatusFile = "eudi-wallet-status-roots.pem"
)

// issuerNamePattern is what the issuer accepts as a provider, profile or
// status list name: one path segment.
var issuerNamePattern = regexp.MustCompile(`^[a-z0-9-]+$`)

type credentialIssuerOptions struct {
	secretsDir, outputDir, adapterBaseURL string
	// rootsDir holds the trusted wallet providers per profile; a profile is
	// configured only when its file is there.
	rootsDir, universalLinkBase string
	// keyStorage and userAuthentication are the key attestation
	// levels every wallet profile requires (ARF ISSU_27d).
	keyStorage, userAuthentication []string
	// eudiPIDTrustedAuthorities are base64url KeyIdentifiers for an aki
	// trusted_authorities query on the PID of the eudi profile (HAIP 1.0
	// section 5); empty, the query names none.
	eudiPIDTrustedAuthorities []string
	// testPIDSourceURL is the bronpoort of the test PID (test-pid-source).
	testPIDSourceURL string
	// issuerPublicURL is the issuer's public URL; see issuesMDocs.
	issuerPublicURL    string
	testPIDPersonsFile string
	// qtspAttestationURL is the reference QTSP's internal callback base and
	qtspAttestationURL string
	qtspMetadata       qtspMetadataOptions
	// pidTrustAnchorsFile holds the NL PID issuer CAs whose PIDs the issuer
	// accepts (base64 DER per line, # comments), next to the test PID.
	pidTrustAnchorsFile                 string
	pidTrustListURL, loteSignerRootFile string
	now                                 func() time.Time
	// owner, when set, becomes the owner of everything written: the issuer
	// runs as another user than this command.
	owner *fileOwner
}

// issuesMDocs reports whether the issuer can issue an mdoc: only behind
// https, which it requires for x5u and the status list URI.
func (o credentialIssuerOptions) issuesMDocs() bool {
	return strings.HasPrefix(o.issuerPublicURL, "https://")
}

// mdocDocType is the doctype that the issuer issues the attestation as,
// empty when it is an SD-JWT VC only.
func (o credentialIssuerOptions) mdocDocType(definition sourceAttestationDefinition) string {
	if !o.issuesMDocs() {
		return ""
	}
	return definition.mdocDocType()
}

type fileOwner struct{ uid, gid int }

// parseFileOwner reads "uid" or "uid:gid".
func parseFileOwner(value string) (*fileOwner, error) {
	if value == "" {
		return nil, nil
	}
	uidText, gidText, hasGID := strings.Cut(value, ":")
	uid, err := strconv.Atoi(uidText)
	if err != nil || uid < 0 {
		return nil, fmt.Errorf("--owner %q: want uid or uid:gid", value)
	}
	gid := uid
	if hasGID {
		if gid, err = strconv.Atoi(gidText); err != nil || gid < 0 {
			return nil, fmt.Errorf("--owner %q: want uid or uid:gid", value)
		}
	}
	return &fileOwner{uid: uid, gid: gid}, nil
}

type issuerFile struct {
	Providers        []issuerProviderFile    `json:"providers"`
	Profiles         []issuerProfileFile     `json:"profiles"`
	LoginOffers      []issuerDisclosureOffer `json:"login_offers,omitempty"`
	DisclosureOffers []issuerDisclosureOffer `json:"disclosure_offers,omitempty"`
	PIDTrustAnchors  []issuerAnchors         `json:"pid_trust_anchors,omitempty"`
	PIDTrustList     *lote.File              `json:"pid_trust_list,omitempty"`
}

// issuerDisclosureOffer is a source offer the wallet starts by disclosing
// the BSN from its PID.
type issuerDisclosureOffer struct {
	Key                        string            `json:"key"`
	Provider                   string            `json:"provider"`
	CredentialConfigurationIDs []string          `json:"credential_configuration_ids"`
	Parameters                 map[string]string `json:"parameters,omitempty"`
}

type issuerAnchors struct {
	Name      string `json:"name"`
	RootsFile string `json:"roots_file"`
}

type issuerKeyFiles struct {
	KeyFile   string `json:"key_file"`
	ChainFile string `json:"chain_file"`
}

type issuerProviderFile struct {
	Name            string         `json:"name"`
	TestPersonsFile string         `json:"test_persons_file,omitempty"`
	Access          issuerKeyFiles `json:"access"`
	Issuer          issuerKeyFiles `json:"issuer"`
	Status          issuerKeyFiles `json:"status"`
	// DocumentSigner signs the provider's mdocs: a certificate of its own
	// for the test PID, the issuer certificate for a source.
	DocumentSigner              *issuerKeyFiles `json:"document_signer,omitempty"`
	RegistrationCertificateFile string          `json:"registration_certificate_file"`
	// VerifierRegistrationCertificateFile is the WRPRC of the provider as a
	// relying party that asks for the PID; the test PID has none.
	VerifierRegistrationCertificateFile string                    `json:"verifier_registration_certificate_file,omitempty"`
	RequestEncryptionKeyFile            string                    `json:"request_encryption_key_file"`
	CredentialConfigurations            []issuerConfigurationFile `json:"credential_configurations"`
}

type issuerDisplay struct {
	Name   string `json:"name"`
	Locale string `json:"locale"`
}

type issuerClaim struct {
	Path      []string        `json:"path"`
	Mandatory bool            `json:"mandatory,omitempty"`
	Display   []issuerDisplay `json:"display,omitempty"`
}

type issuerConfigurationFile struct {
	ID string `json:"id"`
	// Format is mso_mdoc for an mdoc, with a doctype; empty for an SD-JWT
	// VC, with a vct.
	Format     string          `json:"format,omitempty"`
	VCT        string          `json:"vct,omitempty"`
	DocType    string          `json:"doctype,omitempty"`
	Scope      string          `json:"scope"`
	Display    []issuerDisplay `json:"display"`
	Claims     []issuerClaim   `json:"claims"`
	ValidDays  int             `json:"valid_days"`
	StatusList string          `json:"status_list"`
	SourceURL  string          `json:"source_url"`
	// SourceCAFile is the TLS trust anchor of a bronpoort with a
	// certificate of its own (the reference QTSP's callback).
	SourceCAFile string `json:"source_ca_file,omitempty"`
	// SourceAnswersOnce: the source gives its answer once, so the issuer
	// gives no refresh token (the reference QTSP's callback).
	SourceAnswersOnce bool `json:"source_answers_once,omitempty"`
	// FullDates are the data elements of an mdoc that are a full-date.
	FullDates []string `json:"full_dates,omitempty"`
	// PIDMetadata makes the issuer add the PID metadata (the test PID).
	PIDMetadata *issuerPIDMetadata `json:"pid_metadata,omitempty"`
}

type issuerPIDMetadata struct {
	IssuingAuthority string `json:"issuing_authority"`
	IssuingCountry   string `json:"issuing_country"`
}

type issuerProfileFile struct {
	Name                    string   `json:"name"`
	Kind                    string   `json:"kind"`
	WalletProviderRootsFile string   `json:"wallet_provider_roots_file"`
	KeyAttestationRootsFile string   `json:"key_attestation_roots_file,omitempty"`
	WalletStatusRootsFile   string   `json:"wallet_status_roots_file,omitempty"`
	UniversalLinkBase       string   `json:"universal_link_base,omitempty"`
	KeyStorage              []string `json:"key_storage,omitempty"`
	UserAuthentication      []string `json:"user_authentication,omitempty"`
	// OtherWalletProviderRootsFiles, on the eudi profile, holds the NL
	// Wallet's provider next to those of the EUDI wallets.
	OtherWalletProviderRootsFiles []string `json:"other_wallet_provider_roots_files,omitempty"`
	// NLWalletProviderRootsFiles, on the eudi profile, are those of its roots
	// files that are of the NL Wallet's provider.
	NLWalletProviderRootsFiles []string `json:"nl_wallet_provider_roots_files,omitempty"`
	PIDTrustedAuthorities      []string `json:"pid_trusted_authorities,omitempty"`
}

func runCredentialIssuerConfigCommand(ctx context.Context, arguments []string, stdout, stderr io.Writer) (bool, error) {
	if len(arguments) == 0 || arguments[0] != "materialize-credential-issuer" {
		return false, nil
	}
	set := flag.NewFlagSet(arguments[0], flag.ContinueOnError)
	set.SetOutput(stderr)
	var options credentialIssuerOptions
	databaseURL := set.String("database-url", os.Getenv("SOURCE_REGISTRY_DATABASE_URL"), "read-only PostgreSQL Source Registry connection URL")
	databaseSchema := set.String("database-schema", getEnv("SOURCE_REGISTRY_SCHEMA", "source_registry"), "PostgreSQL Source Registry schema")
	set.StringVar(&options.secretsDir, "secrets-dir", getEnv("ONBOARDING_SECRETS_DIR", "/source-certificates"), "mounted source certificate Secret directory")
	set.StringVar(&options.outputDir, "output-dir", "/runtime-issuer", "pod-local directory for the issuer configuration, owned by this command")
	set.StringVar(&options.adapterBaseURL, "adapter-base-url", os.Getenv("EUDI_BRI_URL"), "public GBO adapter base URL")
	set.StringVar(&options.rootsDir, "wallet-roots-dir", "/wallet-roots", "directory with the trusted wallet providers per profile")
	set.StringVar(&options.qtspAttestationURL, "qtsp-attestation-url", getEnv("QTSP_ATTESTATION_URL", "https://qtsp-reference:4443/attestations"), "internal HTTPS callback of the reference QTSP")
	options.qtspMetadata.addFlags(set, "/app/qtsp-types")
	set.StringVar(&options.pidTrustListURL, "pid-trust-list-url", defaultPIDTrustListURL(), "central PID LoTE HTTPS URL (exclusive trust source when set)")
	set.StringVar(&options.loteSignerRootFile, "lote-signer-root", os.Getenv("GBO_LOTE_SIGNER_ROOT_FILE"), "independently provisioned public LoTE signer root PEM")
	set.StringVar(&options.pidTrustAnchorsFile, "pid-trust-anchors-file", getEnv("PID_TRUST_ANCHORS_FILE", "/pid-trust-anchors.txt"), "NL PID issuer CAs the issuer trusts for disclosure-based issuance, base64 DER per line")
	set.StringVar(&options.testPIDPersonsFile, "test-pid-persons-file", getEnv("TEST_PID_PERSONS_FILE", "/test-pid-persons/personen.json"), "shared demo persons file read by the test-PID login")
	set.StringVar(&options.issuerPublicURL, "issuer-public-url", os.Getenv("ISSUER_PUBLIC_URL"), "public URL of the issuer; attestations are also issued as an mdoc only when it is https")
	set.StringVar(&options.testPIDSourceURL, "test-pid-source-url", getEnv("TEST_PID_SOURCE_URL", "http://test-pid-source:8080/attestations"), "bronpoort of the test PID, used when the test PID is provisioned")
	set.StringVar(&options.universalLinkBase, "universal-link-base", getEnv("ISSUER_NL_UNIVERSAL_LINK_BASE", "walletdebuginteraction://wallet.edi.rijksoverheid.nl/"), "base of the NL Wallet universal link")
	owner := set.String("owner", os.Getenv("ISSUER_RUNTIME_OWNER"), "uid or uid:gid that becomes the owner of the output, for an issuer running as another user")
	keyStorage := set.String("eudi-key-storage", os.Getenv("ISSUER_EUDI_KEY_STORAGE"), "comma-separated key storage levels every wallet profile requires")
	userAuthentication := set.String("eudi-user-authentication", os.Getenv("ISSUER_EUDI_USER_AUTHENTICATION"), "comma-separated user authentication levels every wallet profile requires")
	pidTrustedAuthorities := set.String("eudi-pid-trusted-authorities", os.Getenv("ISSUER_EUDI_PID_TRUSTED_AUTHORITIES"), "comma-separated base64url KeyIdentifiers the eudi profile's PID query names as aki trusted authorities")
	if err := set.Parse(arguments[1:]); err != nil {
		return true, err
	}
	if set.NArg() != 0 {
		return true, fmt.Errorf("unexpected positional arguments: %s", strings.Join(set.Args(), " "))
	}
	options.keyStorage, options.userAuthentication = splitList(*keyStorage), splitList(*userAuthentication)
	options.eudiPIDTrustedAuthorities = splitList(*pidTrustedAuthorities)
	options.now = time.Now
	var err error
	if options.owner, err = parseFileOwner(*owner); err != nil {
		return true, err
	}
	store, err := postgresregistry.Open(ctx, postgresregistry.Options{DatabaseURL: *databaseURL, Schema: *databaseSchema})
	if err != nil {
		return true, err
	}
	defer store.Close()
	release, err := store.ActiveRelease(ctx)
	if err != nil {
		return true, err
	}
	if err := materializeCredentialIssuer(options, release); err != nil {
		return true, fmt.Errorf("materialize credential issuer: %w", err)
	}
	_, _ = fmt.Fprintf(stdout, "credential issuer configuration materialized from Source Release %s\n", release.ID)
	return true, nil
}

func splitList(value string) []string {
	var out []string
	for _, v := range strings.Split(value, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func materializeCredentialIssuer(options credentialIssuerOptions, release onboarding.SourceRelease) error {
	adapterBaseURL, err := parseAdapterBaseURL(options.adapterBaseURL)
	if err != nil {
		return err
	}
	if err := validateIssuanceRelease(release); err != nil {
		return err
	}
	if options.now == nil {
		options.now = time.Now
	}
	if err := os.MkdirAll(options.outputDir, 0o700); err != nil {
		return fmt.Errorf("create credential issuer runtime directory: %w", err)
	}
	// Everything is written to a staging directory first and replaces the
	// output only when complete: a failed run leaves the previous, consistent
	// configuration, and keys of sources that left the release go.
	outputDir := options.outputDir
	staging, err := os.MkdirTemp(outputDir, ".staging-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(staging) }()
	options.outputDir = staging
	if err := writeCredentialIssuer(options, release, adapterBaseURL); err != nil {
		return err
	}
	if options.owner != nil {
		if err := chownTree(staging, *options.owner); err != nil {
			return fmt.Errorf("hand the output to %d:%d: %w", options.owner.uid, options.owner.gid, err)
		}
	}
	return replaceDirectoryContents(outputDir, staging)
}

func writeCredentialIssuer(options credentialIssuerOptions, release onboarding.SourceRelease, adapterBaseURL *url.URL) error {
	profiles, err := credentialIssuerProfiles(options)
	if err != nil {
		return err
	}
	out := issuerFile{Profiles: profiles}
	seen := derivedNames{ids: map[string]string{}, vcts: map[string]string{}, docTypes: map[string]string{}}
	for _, source := range release.Sources {
		provider, offers, err := credentialIssuerProvider(options, source, adapterBaseURL, seen)
		if err != nil {
			return fmt.Errorf("source %s: %w", source.SourceID, err)
		}
		if len(provider.CredentialConfigurations) > 0 {
			out.Providers = append(out.Providers, provider)
			out.DisclosureOffers = append(out.DisclosureOffers, offers...)
		}
	}
	if len(out.Providers) == 0 {
		return errors.New("active Source Release has no source with activated types")
	}
	if testPID, ok, err := testPIDProvider(options, seen); err != nil {
		return fmt.Errorf("test PID: %w", err)
	} else if ok {
		out.Providers = append(out.Providers, testPID)
		out.LoginOffers = append(out.LoginOffers, issuerDisclosureOffer{Key: testPIDID, Provider: testPIDID, CredentialConfigurationIDs: []string{testPIDID + "-pid"}})
	}
	if qtsp, ok, err := qtspProvider(options, seen); err != nil {
		return fmt.Errorf("reference QTSP: %w", err)
	} else if ok {
		out.Providers = append(out.Providers, qtsp)
	}
	if options.pidTrustListURL != "" {
		out.PIDTrustList, err = copyPIDTrustList(options.pidTrustListURL, options.loteSignerRootFile, options.outputDir)
	} else {
		out.PIDTrustAnchors, err = pidTrustAnchors(options)
	}
	if err != nil {
		return fmt.Errorf("PID trust: %w", err)
	}
	body, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFileAtomically(options.outputDir, credentialIssuerConfigFile, append(body, '\n'), 0o600); err != nil {
		return fmt.Errorf("write credential issuer configuration: %w", err)
	}
	return nil
}

// replaceDirectoryContents makes dir hold exactly what staging holds.
func replaceDirectoryContents(dir, staging string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if p := filepath.Join(dir, e.Name()); p != staging {
			if err := os.RemoveAll(p); err != nil {
				return err
			}
		}
	}
	staged, err := os.ReadDir(staging)
	if err != nil {
		return err
	}
	for _, e := range staged {
		if err := os.Rename(filepath.Join(staging, e.Name()), filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

// chownTree gives everything under root, root excluded, to owner.
func chownTree(root string, owner fileOwner) error {
	return filepath.WalkDir(root, func(path string, _ fs.DirEntry, err error) error {
		if err != nil || path == root {
			return err
		}
		return os.Lchown(path, owner.uid, owner.gid)
	})
}

// derivedNames remembers which source, type and version gave each
// configuration id, vct and doctype.
type derivedNames struct{ ids, vcts, docTypes map[string]string }

// takeName records in names that name, a kind of name, comes from origin, and
// refuses a name that another origin has.
func takeName(names map[string]string, kind, name, origin string) error {
	if earlier, ok := names[name]; ok {
		return fmt.Errorf("%s %s is used by both %s and %s", kind, name, earlier, origin)
	}
	names[name] = origin
	return nil
}

// configurationKind names a credential configuration id in takeName.
const configurationKind = "credential configuration"

// issuerName is a name the issuer takes for a provider or status list: one
// path segment, not the reserved route "status".
func issuerName(name string) bool {
	return issuerNamePattern.MatchString(name) && name != "status"
}

// rootsMounted reports whether a roots file is there; an unreadable one is
// an error, not a missing profile.
func rootsMounted(path string) (bool, error) {
	_, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// credentialIssuerProfiles configures eudi for every wallet provider that is
// mounted, nl when the NL Wallet's is, and refuses when none is.
func credentialIssuerProfiles(options credentialIssuerOptions) ([]issuerProfileFile, error) {
	var profiles []issuerProfileFile
	mounted := map[string]bool{}
	for _, name := range []string{nlWalletProvidersFile, eudiWalletProvidersFile, eudiKeyAttestationFile, eudiWalletStatusFile} {
		ok, err := rootsMounted(filepath.Join(options.rootsDir, name))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		mounted[name] = ok
	}
	if (mounted[nlWalletProvidersFile] || mounted[eudiWalletProvidersFile]) && (len(options.keyStorage) == 0 || len(options.userAuthentication) == 0) {
		return nil, errors.New("the wallet profiles need the key storage and user authentication levels a key attestation must assert (ARF ISSU_27d): set ISSUER_EUDI_KEY_STORAGE and ISSUER_EUDI_USER_AUTHENTICATION")
	}
	if mounted[nlWalletProvidersFile] {
		roots, err := copyRoots(options, nlWalletProvidersFile)
		if err != nil {
			return nil, err
		}
		// The NL Wallet's provider signs its wallet and key attestations
		// under one CA.
		profiles = append(profiles, issuerProfileFile{Name: "nl", Kind: "nl", WalletProviderRootsFile: roots, KeyAttestationRootsFile: roots,
			KeyStorage: options.keyStorage, UserAuthentication: options.userAuthentication, UniversalLinkBase: options.universalLinkBase})
	}
	eudi := issuerProfileFile{Name: "eudi", Kind: "eudi", KeyStorage: options.keyStorage,
		UserAuthentication: options.userAuthentication, PIDTrustedAuthorities: options.eudiPIDTrustedAuthorities}
	switch {
	case mounted[eudiWalletProvidersFile]:
		roots, err := copyRoots(options, eudiWalletProvidersFile)
		if err != nil {
			return nil, err
		}
		// The key attestations come from the wallet provider unless their
		// roots are mounted separately.
		attestationRoots := roots
		if mounted[eudiKeyAttestationFile] {
			if attestationRoots, err = copyRoots(options, eudiKeyAttestationFile); err != nil {
				return nil, err
			}
		}
		var statusRoots string
		if mounted[eudiWalletStatusFile] {
			if statusRoots, err = copyRoots(options, eudiWalletStatusFile); err != nil {
				return nil, err
			}
		}
		eudi.WalletProviderRootsFile, eudi.KeyAttestationRootsFile, eudi.WalletStatusRootsFile = roots, attestationRoots, statusRoots
		if mounted[nlWalletProvidersFile] {
			if err := disjointRoots(options, nlWalletProvidersFile, eudiWalletProvidersFile); err != nil {
				return nil, err
			}
			eudi.OtherWalletProviderRootsFiles = []string{nlWalletProvidersFile}
			eudi.NLWalletProviderRootsFiles = []string{nlWalletProvidersFile}
		}
		profiles = append(profiles, eudi)
	case mounted[nlWalletProvidersFile]:
		eudi.WalletProviderRootsFile, eudi.KeyAttestationRootsFile = nlWalletProvidersFile, nlWalletProvidersFile
		eudi.NLWalletProviderRootsFiles = []string{nlWalletProvidersFile}
		profiles = append(profiles, eudi)
	}
	if len(profiles) == 0 {
		return nil, fmt.Errorf("no wallet profile: mount %s or %s in %s", nlWalletProvidersFile, eudiWalletProvidersFile, options.rootsDir)
	}
	return profiles, nil
}

// disjointRoots refuses a root in both files: the issuer could not tell
// which provider attested a wallet, and so whose key attestations it may use.
func disjointRoots(options credentialIssuerOptions, a, b string) error {
	read := func(name string) ([]*x509.Certificate, error) {
		body, err := os.ReadFile(filepath.Join(options.rootsDir, name))
		if err != nil {
			return nil, err
		}
		var out []*x509.Certificate
		for rest := body; ; {
			var block *pem.Block
			if block, rest = pem.Decode(rest); block == nil {
				return out, nil
			}
			c, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
			out = append(out, c)
		}
	}
	left, err := read(a)
	if err != nil {
		return err
	}
	right, err := read(b)
	if err != nil {
		return err
	}
	for _, c := range left {
		if slices.ContainsFunc(right, c.Equal) {
			return fmt.Errorf("root %q is in both %s and %s; the issuer cannot tell which provider attested a wallet", c.Subject, a, b)
		}
	}
	return nil
}

func copyRoots(options credentialIssuerOptions, name string) (string, error) {
	body, err := os.ReadFile(filepath.Join(options.rootsDir, name))
	if err != nil {
		return "", err
	}
	// The issuer reads every block, so every block must be a certificate.
	count := 0
	for rest := body; len(bytes.TrimSpace(rest)) > 0; count++ {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" {
			return "", fmt.Errorf("%s must hold only PEM certificates", name)
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return "", fmt.Errorf("%s: %w", name, err)
		}
	}
	if count == 0 {
		return "", fmt.Errorf("%s holds no certificate", name)
	}
	return name, writeFileAtomically(options.outputDir, name, body, 0o644)
}

// credentialIssuerProvider is one source as an Attestation Provider: its
// mounted certificates, checked against the release, its wallet
// registration and a credential configuration per activated type.
func credentialIssuerProvider(options credentialIssuerOptions, source onboarding.ReleaseSource, adapterBaseURL *url.URL, seen derivedNames) (issuerProviderFile, []issuerDisclosureOffer, error) {
	if !issuerName(source.SourceID) {
		return issuerProviderFile{}, nil, errors.New("the issuer takes only lower-case letters, digits and hyphens, and not \"status\", as a provider name")
	}
	if source.SourceID == testPIDID || source.SourceID == qtspCertificateSetID ||
		source.CertificateSet.ID == testPIDID || source.CertificateSet.ID == qtspCertificateSetID {
		return issuerProviderFile{}, nil, fmt.Errorf("%q is reserved for the test PID provider and the reference QTSP", source.SourceID)
	}
	activation, err := activationFromRegistryCandidate(onboarding.SourceCandidate{
		SourceID: source.SourceID, Snapshot: source.Snapshot,
		CertificateSet: source.CertificateSet, TypeMetadata: source.TypeMetadata,
	})
	if err != nil {
		return issuerProviderFile{}, nil, fmt.Errorf("activation: %w", err)
	}
	provider := issuerProviderFile{Name: source.SourceID}
	var offers []issuerDisclosureOffer
	if len(activation.Types) == 0 {
		return provider, nil, nil
	}
	artifacts := certificateArtifactsForMountedSecret(options.secretsDir, source.CertificateSet.ID)
	mountedPublic, err := publicCertificateSet(source.CertificateSet.ID, artifacts)
	if err != nil {
		return provider, nil, fmt.Errorf("public certificates: %w", err)
	}
	if !reflect.DeepEqual(mountedPublic, certificatesInUse(source.CertificateSet)) {
		return provider, nil, errors.New("mounted certificate material does not match the active release")
	}
	vcts := make([]string, 0, len(activation.Types))
	var docTypes []string
	for _, t := range activation.Types {
		vcts = append(vcts, t.VCT)
		if docType := options.mdocDocType(t.Definition); docType != "" {
			docTypes = append(docTypes, docType)
		}
	}
	provision := "aspire/scripts/provision.sh wallet-registration SOURCE_ID=" + source.SourceID
	if err := copyWalletRegistration(options, source.SourceID, source.CertificateSet.ID, vcts, docTypes, &provider, provision); err != nil {
		return provider, nil, err
	}
	if err := copyVerifierRegistration(options, source.SourceID, source.CertificateSet.ID, &provider, provision); err != nil {
		return provider, nil, err
	}
	if provider.Issuer, err = writeLeafAsPEM(options, source.SourceID, "issuer", artifacts.IssuerKeyReference, artifacts.IssuerCertReference); err != nil {
		return provider, nil, err
	}
	if len(docTypes) > 0 {
		// The issuer certificate has the Document Signer extended key usage
		// and comes from the CA that issued the status certificate.
		if err := checkDocumentSignerCountry(options, provider.Issuer, artifacts.IssuerCACertReference); err != nil {
			return provider, nil, err
		}
		provider.DocumentSigner = &provider.Issuer
	}
	if provider.Status, err = writeLeafAsPEM(options, source.SourceID, "status", artifacts.StatusKeyReference, artifacts.StatusCertReference); err != nil {
		return provider, nil, err
	}
	for _, t := range activation.Types {
		if !issuerName(t.TypeID) {
			return provider, nil, fmt.Errorf("type %s: the issuer takes only lower-case letters, digits and hyphens, and not \"status\", as a status list name", t.TypeID)
		}
		origin := source.SourceID + "/" + t.TypeID + " version " + t.TypeVersion
		id := source.SourceID + "-" + t.TypeID
		if err := takeName(seen.ids, configurationKind, id, origin); err != nil {
			return provider, nil, err
		}
		if err := takeName(seen.vcts, "vct", t.VCT, origin); err != nil {
			return provider, nil, err
		}
		docType := options.mdocDocType(t.Definition)
		if docType != "" {
			if err := takeName(seen.docTypes, "doctype", docType, origin); err != nil {
				return provider, nil, err
			}
		}
		endpoint := *adapterBaseURL
		endpoint.Path = strings.TrimRight(endpoint.Path, "/") + "/attestations/" + source.SourceID + "/" + t.TypeID
		// One configuration per offer (B26): a wallet that starts at the
		// issuer names what it wants by scope alone (HAIP 1.0 sections 4.1
		// and 4.3), so each offer is a credential type of its own, named
		// by the offer's label. The type's status list is shared.
		for _, o := range t.Offers {
			offerID := source.SourceID + "-" + o.ID
			if err := takeName(seen.ids, configurationKind, offerID, origin); err != nil {
				return provider, nil, err
			}
			provider.CredentialConfigurations = append(provider.CredentialConfigurations, issuerConfigurationFile{
				ID: offerID, VCT: t.VCT, Scope: offerID, Display: []issuerDisplay{{Name: o.Label, Locale: "nl"}},
				Claims: issuerClaims(t.Definition.Claims), ValidDays: credentialValidDays, StatusList: t.TypeID, SourceURL: endpoint.String(),
			})
			offer, err := disclosureOffer(source.SourceID, offerID, o)
			if err != nil {
				return provider, nil, fmt.Errorf("type %s: %w", t.TypeID, err)
			}
			offers = append(offers, offer)
			if docType == "" {
				continue
			}
			mdocID := offerID + mdocSuffix
			if err := takeName(seen.ids, configurationKind, mdocID, origin); err != nil {
				return provider, nil, err
			}
			claims, fullDates := mdocClaims(docType, t.Definition.Claims)
			provider.CredentialConfigurations = append(provider.CredentialConfigurations, issuerConfigurationFile{
				ID: mdocID, Format: mdoc.Format, DocType: docType, Scope: mdocID, Display: []issuerDisplay{{Name: o.Label + " (mdoc)", Locale: "nl"}},
				Claims: claims, FullDates: fullDates, ValidDays: credentialValidDays, StatusList: t.TypeID, SourceURL: endpoint.String(),
			})
			offer.Key, offer.CredentialConfigurationIDs = o.ID+mdocSuffix, []string{mdocID}
			offers = append(offers, offer)
		}
	}
	return provider, offers, nil
}

// copyWalletRegistration copies the WRPAC, the WRPRC and the request
// encryption key that provisioning made for a provider, and names them in
// provider; provision is the command that makes them.
func copyWalletRegistration(options credentialIssuerOptions, name, certificateSet string, vcts, docTypes []string, provider *issuerProviderFile, provision string) error {
	from := filepath.Join(options.secretsDir, certificateSet)
	// Provisioned name to runtime name; keys stay private.
	files := []struct {
		from, to string
		mode     os.FileMode
	}{
		{"wrpac-key.pem", "access-key.pem", 0o600},
		{"wrpac-chain.pem", "access-chain.pem", 0o644},
		{"wrprc.jwt", "registration-certificate.jwt", 0o644},
		{requestEncryptionKeyFile, "request-encryption-key.pem", 0o600},
	}
	for _, f := range files {
		if !fileExists(filepath.Join(from, f.from)) {
			return fmt.Errorf("no wallet registration (%s); run %s", f.from, provision)
		}
	}
	if err := checkWalletRegistration(from, vcts, docTypes, options.now()); err != nil {
		return fmt.Errorf("%w; run %s again", err, provision)
	}
	dir := filepath.Join(options.outputDir, name)
	if err := ensurePrivateDirectory(dir); err != nil {
		return err
	}
	for _, f := range files {
		body, err := os.ReadFile(filepath.Join(from, f.from))
		if err != nil {
			return err
		}
		if err := writeFileAtomically(dir, f.to, body, f.mode); err != nil {
			return err
		}
	}
	provider.Access = issuerKeyFiles{KeyFile: name + "/access-key.pem", ChainFile: name + "/access-chain.pem"}
	provider.RegistrationCertificateFile = name + "/registration-certificate.jwt"
	provider.RequestEncryptionKeyFile = name + "/request-encryption-key.pem"
	return nil
}

// checkWalletRegistration refuses a WRPAC or WRPRC the issuer or a wallet
// would refuse: expired, not bound to each other, or not naming every
// activated type (the registration predates a newly activated type).
func checkWalletRegistration(dir string, vcts, docTypes []string, now time.Time) error {
	wrpac, err := readKeyAndChain(filepath.Join(dir, "wrpac-key.pem"), filepath.Join(dir, "wrpac-chain.pem"))
	if err != nil {
		return fmt.Errorf("access certificate: %w", err)
	}
	if !now.Before(wrpac.chain[0].NotAfter) {
		return errors.New("the access certificate has expired")
	}
	if key, err := readECKey(filepath.Join(dir, requestEncryptionKeyFile)); err != nil || key.Curve != elliptic.P256() {
		return errors.New("the request encryption key is not a P-256 key")
	}
	raw, err := os.ReadFile(filepath.Join(dir, "wrprc.jwt"))
	if err != nil {
		return err
	}
	parts := strings.Split(strings.TrimSpace(string(raw)), ".")
	if len(parts) != 3 {
		return errors.New("the registration certificate is not a compact JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return fmt.Errorf("registration certificate: %w", err)
	}
	var rc struct {
		Sub                  string `json:"sub"`
		Exp                  int64  `json:"exp"`
		ProvidesAttestations []struct {
			Format string `json:"format"`
			Meta   struct {
				VCTValues    []string `json:"vct_values"`
				DocTypeValue string   `json:"doctype_value"`
			} `json:"meta"`
		} `json:"provides_attestations"`
	}
	if err := json.Unmarshal(payload, &rc); err != nil {
		return fmt.Errorf("registration certificate: %w", err)
	}
	if rc.Sub == "" || rc.Sub != certificateOrganizationIdentifier(wrpac.chain[0]) {
		return errors.New("the registration certificate does not belong to the access certificate")
	}
	if !now.Before(time.Unix(rc.Exp, 0)) {
		return errors.New("the registration certificate has expired")
	}
	// Per format, as the issuer checks it at startup.
	var providedVCTs, providedDocTypes []string
	for _, a := range rc.ProvidesAttestations {
		if a.Format == mdoc.Format {
			providedDocTypes = append(providedDocTypes, a.Meta.DocTypeValue)
		} else {
			providedVCTs = append(providedVCTs, a.Meta.VCTValues...)
		}
	}
	for _, vct := range vcts {
		if !slices.Contains(providedVCTs, vct) {
			return fmt.Errorf("the registration certificate does not name the activated type %s", vct)
		}
	}
	for _, docType := range docTypes {
		if !slices.Contains(providedDocTypes, docType) {
			return fmt.Errorf("the registration certificate does not name the activated type %s as an mdoc", docType)
		}
	}
	return nil
}

func certificateOrganizationIdentifier(c *x509.Certificate) string {
	for _, n := range c.Subject.Names {
		if n.Type.Equal(organizationIdentifierOID) {
			if s, ok := n.Value.(string); ok {
				return s
			}
		}
	}
	return ""
}

// writeLeafAsPEM writes a provisioned leaf key and certificate (base64 DER)
// as the PEM files the issuer reads. The chain is the leaf alone: the
// development CAs are roots, which HAIP keeps out of x5c.
func writeLeafAsPEM(options credentialIssuerOptions, sourceID, role, keyPath, certPath string) (issuerKeyFiles, error) {
	key, cert, err := loadDevelopmentLeaf(keyPath, certPath)
	if err != nil {
		return issuerKeyFiles{}, fmt.Errorf("%s certificate: %w", role, err)
	}
	dir := filepath.Join(options.outputDir, sourceID)
	if err := ensurePrivateDirectory(dir); err != nil {
		return issuerKeyFiles{}, err
	}
	keyFile, chainFile := role+"-key.pem", role+"-chain.pem"
	if err := writeKeyAndCertificate(dir, filepath.Join(dir, keyFile), filepath.Join(dir, chainFile), key, [][]byte{cert.Raw}); err != nil {
		return issuerKeyFiles{}, err
	}
	return issuerKeyFiles{KeyFile: sourceID + "/" + keyFile, ChainFile: sourceID + "/" + chainFile}, nil
}

// issuerClaims describes each claim as the Type Metadata does: required
// unless the source marks it optional, with its label per language.
func issuerClaims(claims sourceClaims) []issuerClaim {
	out := make([]issuerClaim, 0, len(claims))
	for _, c := range claims {
		claim := issuerClaim{Path: []string{c.Name}, Mandatory: !c.Source.Optional}
		for _, label := range c.Label {
			claim.Display = append(claim.Display, issuerDisplay{Name: label.Text, Locale: label.Lang})
		}
		out = append(out, claim)
	}
	return out
}

// checkDocumentSignerCountry refuses an issuer certificate that was
// provisioned before it had the countryName that signing an mdoc requires, or
// whose issuer CA has another country or a province: a verifier refuses the
// mdocs it signs.
func checkDocumentSignerCountry(options credentialIssuerOptions, files issuerKeyFiles, caFile string) error {
	signer, err := readKeyAndChain(filepath.Join(options.outputDir, files.KeyFile), filepath.Join(options.outputDir, files.ChainFile))
	if err != nil {
		return err
	}
	if len(signer.chain[0].Subject.Country) == 0 {
		return fmt.Errorf("the issuer certificate has no countryName, which an mdoc requires; start the AppHost again, whose provision-<source>-certificates step renews it before source-reconciler")
	}
	ca, err := loadDevelopmentCACertificate(caFile)
	if err != nil {
		return fmt.Errorf("issuer CA certificate: %w", err)
	}
	if err := mdoc.CheckSignerSubject(signer.chain[0], ca); err != nil {
		return fmt.Errorf("the issuer certificate does not fit the issuer CA: %w", err)
	}
	return nil
}

// mdocClaims describes the claims as data elements in the doctype's
// namespace, and names those that are a full-date: the source's dates.
func mdocClaims(docType string, claims sourceClaims) (described []issuerClaim, fullDates []string) {
	described = issuerClaims(claims)
	for i, c := range claims {
		described[i].Path = []string{docType, c.Name}
		if c.Source.Datatype == "date" {
			fullDates = append(fullDates, c.Name)
		}
	}
	return described, fullDates
}

func parseAdapterBaseURL(raw string) (*url.URL, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, fmt.Errorf("adapter base URL must be an absolute HTTP(S) URL without credentials, query or fragment")
	}
	return parsed, nil
}

func validateIssuanceRelease(release onboarding.SourceRelease) error {
	if release.ID == "" || len(release.Sources) == 0 {
		return fmt.Errorf("active Source Release is incomplete")
	}
	return nil
}

// certificatesInUse leaves out the reader certificate that earlier versions
// stored with each source; nothing uses it, and it need not be mounted.
func certificatesInUse(set onboarding.PublicCertificateSet) onboarding.PublicCertificateSet {
	set.Certificates = slices.DeleteFunc(slices.Clone(set.Certificates), func(certificate onboarding.PublicCertificate) bool {
		return certificate.Role == "reader"
	})
	return set
}

func certificateArtifactsForMountedSecret(root, certificateSet string) certificateArtifacts {
	source := filepath.Join(root, certificateSet)
	ca := filepath.Join(root, "development-ca")
	return certificateArtifacts{
		IssuerKeyReference:    filepath.Join(source, "issuer-key.der.b64"),
		IssuerCertReference:   filepath.Join(source, "issuer-cert.der.b64"),
		StatusKeyReference:    filepath.Join(source, "status-key.der.b64"),
		StatusCertReference:   filepath.Join(source, "status-cert.der.b64"),
		IssuerCACertReference: filepath.Join(ca, "issuer-ca-cert.pem"),
		ReaderCACertReference: filepath.Join(ca, "reader-ca-cert.pem"),
	}
}
