package main

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gbo-demo/oid4vc-kit/mdoc"
)

// The test PID: a PID of the NL type that the credential issuer gives to
// wallets without a real one (the EUDI reference wallet), so the
// disclosure-based route can be shown with them. A test fixture, not a PID
// Provider: its credentials chain to a development root of its own, which
// only the demo's wallet builds and verifier trust. Its data come from the
// test-pid-source stub, outside the Source Release.
const (
	testPIDID           = "test-pid"
	testPIDRootRole     = "test-pid"
	testPIDName         = "GBO test-PID"
	testPIDType         = nlPIDType
	testPIDKvKNumber    = "99990100"
	wrprcPIDEntitlement = "https://uri.etsi.org/19475/Entitlement/PID_Provider"
	// testPIDRootFile is the public test PID root next to its registration.
	testPIDRootFile = "root-cert.pem"
	// testPIDDocumentSignerRole names the Document Signer's key and
	// certificate files.
	testPIDDocumentSignerRole = "document-signer"
	// testPIDDocType is the doctype and namespace of the mdoc PID.
	testPIDDocType = "eu.europa.ec.eudi.pid.1"
)

var testPIDSubject = pkix.Name{CommonName: testPIDName, Organization: []string{"GBO Demo"}, Country: []string{"NL"}}

// testPIDDirs are where the test PID's public root certificate goes and
// where its root key lives: outside the secrets directory, which containers
// mount, so no container holds a key that signs PIDs the verifier trusts.
type testPIDDirs struct{ publicDir, rootDir string }

func parseTestPIDOptions(command string, arguments []string, stderr io.Writer) (walletRegistrationOptions, testPIDDirs, error) {
	set := flag.NewFlagSet(command, flag.ContinueOnError)
	set.SetOutput(stderr)
	options := walletRegistrationOptions{now: time.Now, random: rand.Reader, kvkNumber: testPIDKvKNumber}
	var dirs testPIDDirs
	set.StringVar(&options.secretsDir, "secrets-dir", getEnv("ONBOARDING_SECRETS_DIR", ".local/secrets"), "filesystem secret directory")
	set.StringVar(&options.publishDir, "publish-dir", getEnv("EUDI_TRUST_PUBLISH_DIR", ".local/public-trust"), "directory the trust host serves")
	set.StringVar(&options.trustPublicURL, "trust-public-url", os.Getenv("EUDI_TRUST_PUBLIC_URL"), "public root URL of the trust host")
	set.StringVar(&options.issuerPublicURL, "issuer-public-url", os.Getenv("ISSUER_PUBLIC_URL"), "public root URL of the credential issuer")
	set.StringVar(&dirs.publicDir, "public-certificates-dir", getEnv("ONBOARDING_PUBLIC_CERTIFICATES_DIR", ".local/public-certificates"), "public-only certificate projection directory")
	set.StringVar(&dirs.rootDir, "root-dir", getEnv("TEST_PID_ROOT_DIR", ".local/test-pid-root"), "directory of the test PID root key, outside every container mount")
	if err := set.Parse(arguments); err != nil {
		return options, dirs, err
	}
	if set.NArg() != 0 {
		return options, dirs, fmt.Errorf("unexpected positional arguments: %s", strings.Join(set.Args(), " "))
	}
	return options, dirs, nil
}

// provisionTestPID creates the test PID root once, issues the issuer and
// status certificates under it, and registers the test PID provider like a
// source: a WRPAC under the reader root and a WRPRC with the PID_Provider
// entitlement. A second run keeps the root and every key. Everything the
// registration needs is checked before anything is created, so a refused
// run leaves no half-provisioned test PID behind.
func provisionTestPID(options walletRegistrationOptions, dirs testPIDDirs) error {
	caDir := filepath.Join(options.secretsDir, "development-ca")
	for role, description := range map[string]string{"reader": "pre-provisioned development reader CA",
		registrarRootRole: "development registrar root (aspire/scripts/provision.sh development-registrar-root)"} {
		if _, err := loadRole(caDir, role, description); err != nil {
			return err
		}
	}
	if _, err := parseDevelopmentRootURL(options.trustPublicURL); err != nil {
		return fmt.Errorf("trust public URL: %w", err)
	}
	identifiers, err := testPIDIdentifiers(options.issuerPublicURL)
	if err != nil {
		return err
	}
	state, err := readWalletRegistrationState(caDir)
	if err != nil {
		return err
	}
	if _, err := state.kvkNumber(testPIDID, options.kvkNumber); err != nil {
		return err
	}
	keyPath, certPath := caFiles(dirs.rootDir, testPIDRootRole)
	if !fileExists(keyPath) && !fileExists(certPath) {
		if err := createDevelopmentRoot(dirs.rootDir, testPIDRootRole,
			pkix.Name{CommonName: "GBO test-PID root", Organization: []string{"GBO Demo"}, Country: []string{"NL"}},
			options.now(), options.random); err != nil {
			return err
		}
	}
	root, err := loadRole(dirs.rootDir, testPIDRootRole, "test PID root")
	if err != nil {
		return err
	}
	if err := projectRoot(dirs.rootDir, testPIDRootRole, filepath.Join(dirs.publicDir, "development-ca")); err != nil {
		return err
	}
	dir := filepath.Join(options.secretsDir, testPIDID)
	// The materializer reads the public root here: the issuer trusts PIDs
	// under it.
	if err := projectRootAs(dirs.rootDir, testPIDRootRole, dir, testPIDRootFile); err != nil {
		return err
	}
	now := options.now()
	if _, err := ensureCertificate(options, dir, "issuer", root, testPIDLeafTemplate(issuerEKUOID, now, identifiers)); err != nil {
		return err
	}
	if _, err := ensureCertificate(options, dir, "status", root, testPIDLeafTemplate(statusEKUOID, now, nil)); err != nil {
		return err
	}
	// The Document Signer of the mdoc PID, under the same root: the root
	// is the IACA, and the status certificate it issued signs the CWT
	// status list (CIR 2024/2979 Annex II as amended, EAA-6.2.10.1-06.2).
	if _, err := ensureCertificate(options, dir, testPIDDocumentSignerRole, root, testPIDLeafTemplate(issuerEKUOID, now, nil)); err != nil {
		return err
	}
	return registerWallet(options, walletRegistrationSource{
		SourceID: testPIDID, Name: testPIDName, CertificateSet: testPIDID, VCTs: []string{testPIDType}, DocTypes: []string{testPIDDocType},
	}, wrprcPIDEntitlement, false)
}

// testPIDLeafTemplate is the issuer, the status or the Document Signer
// certificate; all carry the same subject, as the status list signer must,
// with countryName NL, the issuing country of the PID. The issuer
// certificate names the credential issuer identifiers as SAN URIs: the
// issuer puts the identifier in iss only then. issuerEKUOID is the
// Document Signer EKU of ISO/IEC 18013-5.
func testPIDLeafTemplate(eku asn1.ObjectIdentifier, now time.Time, uris []*url.URL) *x509.Certificate {
	return &x509.Certificate{
		Subject:   testPIDSubject,
		NotBefore: now.Add(-5 * time.Minute), NotAfter: now.AddDate(1, 0, 0),
		KeyUsage:           x509.KeyUsageDigitalSignature,
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{eku},
		URIs:               uris,
	}
}

// testPIDIdentifiers are the credential issuer identifiers of the test PID
// provider, one per profile, under the issuer's public root URL.
func testPIDIdentifiers(issuerPublicURL string) ([]*url.URL, error) {
	root, err := parseDevelopmentRootURL(issuerPublicURL)
	if err != nil {
		return nil, fmt.Errorf("issuer public URL (ISSUER_PUBLIC_URL): %w", err)
	}
	var out []*url.URL
	for _, profile := range []string{"nl", "eudi"} {
		out = append(out, root.JoinPath(testPIDID, profile))
	}
	return out, nil
}

// testPIDClaims describes the claims of the NL PID type as the stub fills
// them, with the labels of the NL Wallet's type metadata. The address is
// optional: a person living abroad has none.
var testPIDClaims = []issuerClaim{
	testPIDClaim([]string{"bsn"}, true, "BSN", "BSN"),
	testPIDClaim([]string{"given_name"}, true, "Voornaam", "Given name"),
	testPIDClaim([]string{"family_name"}, true, "Achternaam", "Family name"),
	testPIDClaim([]string{"birthdate"}, true, "Geboortedatum", "Date of birth"),
	testPIDClaim([]string{"age_over_18"}, true, "18+", "Over 18"),
	testPIDClaim([]string{"nationalities"}, true, "Nationaliteiten", "Nationalities"),
	testPIDClaim([]string{"address"}, false, "Adres", "Address"),
	testPIDClaim([]string{"address", "street_address"}, false, "Straatnaam", "Street"),
	testPIDClaim([]string{"address", "house_number"}, false, "Huisnummer", "House number"),
	testPIDClaim([]string{"address", "postal_code"}, false, "Postcode", "Postal code"),
	testPIDClaim([]string{"address", "locality"}, false, "Stad", "City"),
	testPIDClaim([]string{"address", "country"}, false, "Land", "Country"),
	// PID metadata (CIR 2024/2977 annex as amended; date_of_expiry is
	// optional there): the issuer adds it, not the stub.
	testPIDClaim([]string{"issuing_authority"}, true, "Uitgevende instantie", "Issuing authority"),
	testPIDClaim([]string{"issuing_country"}, true, "Land van uitgifte", "Issuing country"),
	testPIDClaim([]string{"date_of_expiry"}, true, "Vervaldatum", "Expiry date"),
}

// testPIDMDocClaims are the data elements of the mdoc PID as the stub
// fills them, under the PID namespace: the five of Table 1 of the PID
// annex and the BSN as personal_administrative_number, always there; the
// resident elements only for a person living in the Netherlands; the PID
// metadata, which the issuer adds.
var testPIDMDocClaims = []issuerClaim{
	testPIDMDocClaim("family_name", true, "Achternaam", "Family name"),
	testPIDMDocClaim("given_name", true, "Voornaam", "Given name"),
	testPIDMDocClaim("birth_date", true, "Geboortedatum", "Date of birth"),
	testPIDMDocClaim("place_of_birth", true, "Geboorteplaats", "Place of birth"),
	testPIDMDocClaim("nationality", true, "Nationaliteiten", "Nationalities"),
	testPIDMDocClaim("personal_administrative_number", true, "BSN", "BSN"),
	testPIDMDocClaim("resident_street", false, "Straat en huisnummer", "Street and house number"),
	testPIDMDocClaim("resident_postal_code", false, "Postcode", "Postal code"),
	testPIDMDocClaim("resident_city", false, "Woonplaats", "City"),
	testPIDMDocClaim("resident_country", false, "Land", "Country"),
	testPIDMDocClaim("issuing_authority", true, "Uitgevende instantie", "Issuing authority"),
	testPIDMDocClaim("issuing_country", true, "Land van uitgifte", "Issuing country"),
	testPIDMDocClaim("expiry_date", true, "Vervaldatum", "Expiry date"),
}

func testPIDMDocClaim(id string, mandatory bool, nl, en string) issuerClaim {
	return testPIDClaim([]string{testPIDDocType, id}, mandatory, nl, en)
}

// testPIDMetadata is the PID metadata of the test PID: issued by the GBO
// demo, in the Netherlands.
var testPIDMetadata = issuerPIDMetadata{IssuingAuthority: "GBO Demo", IssuingCountry: "NL"}

func testPIDClaim(path []string, mandatory bool, nl, en string) issuerClaim {
	return issuerClaim{Path: path, Mandatory: mandatory,
		Display: []issuerDisplay{{Name: nl, Locale: "nl"}, {Name: en, Locale: "en"}}}
}

// testPIDProvider is the test PID provider when aspire/scripts/provision.sh test-pid has
// run: its own issuer and status certificates and its wallet registration,
// a credential configuration fed by the test-pid-source stub, and, with a
// Document Signer and an https issuer URL, the same PID as an mdoc. Without
// the material there is no test PID provider.
func testPIDProvider(options credentialIssuerOptions, seen derivedNames) (issuerProviderFile, bool, error) {
	// The test PID's configuration IDs are reserved, provisioned or not:
	// the developer portal offers them as the test PID's.
	for _, id := range []string{testPIDID + "-pid", testPIDID + "-pid-mdoc"} {
		if earlier, ok := seen.ids[id]; ok {
			return issuerProviderFile{}, false, fmt.Errorf("credential configuration %s is activated for %s as well as for the test PID", id, earlier)
		}
	}
	dir := filepath.Join(options.secretsDir, testPIDID)
	if !fileExists(dir) {
		return issuerProviderFile{}, false, nil
	}
	if earlier, ok := seen.vcts[testPIDType]; ok {
		return issuerProviderFile{}, false, fmt.Errorf("vct %s is activated for %s as well as for the test PID", testPIDType, earlier)
	}
	if options.testPIDSourceURL == "" {
		return issuerProviderFile{}, false, errors.New("the test PID is provisioned, but its bronpoort URL is not set (TEST_PID_SOURCE_URL)")
	}
	provider := issuerProviderFile{Name: testPIDID, TestPersonsFile: options.testPIDPersonsFile}
	if provider.TestPersonsFile == "" {
		provider.TestPersonsFile = "/test-pid-persons/personen.json"
	}
	eudi, err := rootsMounted(filepath.Join(options.rootsDir, eudiWalletProvidersFile))
	if err != nil {
		return provider, false, fmt.Errorf("%s: %w", eudiWalletProvidersFile, err)
	}
	// An SD-JWT VC only when provisioned before the mdoc PID, for an issuer
	// without https, and for one that trusts no EUDI wallet, whose eudi
	// profile, if any, serves the NL Wallet only.
	var docTypes []string
	if fileExists(filepath.Join(dir, testPIDDocumentSignerRole+"-chain.pem")) && options.issuesMDocs() && eudi {
		docTypes = []string{testPIDDocType}
	}
	if err := copyWalletRegistration(options, testPIDID, testPIDID, []string{testPIDType}, docTypes, &provider, "aspire/scripts/provision.sh test-pid"); err != nil {
		return provider, false, err
	}
	if provider.Issuer, err = copyTestPIDLeaf(options, dir, "issuer"); err != nil {
		return provider, false, err
	}
	if provider.Status, err = copyTestPIDLeaf(options, dir, "status"); err != nil {
		return provider, false, err
	}
	provider.CredentialConfigurations = []issuerConfigurationFile{{
		ID: testPIDID + "-pid", VCT: testPIDType, Scope: testPIDID + "-pid",
		Display:   []issuerDisplay{{Name: "GBO test-PID", Locale: "nl"}, {Name: "GBO test PID", Locale: "en"}},
		Claims:    testPIDClaims,
		ValidDays: credentialValidDays, StatusList: "pid", SourceURL: options.testPIDSourceURL,
		PIDMetadata: &testPIDMetadata,
	}}
	if len(docTypes) == 0 {
		return provider, true, nil
	}
	signer, err := copyTestPIDLeaf(options, dir, testPIDDocumentSignerRole)
	if err != nil {
		return provider, false, err
	}
	provider.DocumentSigner = &signer
	provider.CredentialConfigurations = append(provider.CredentialConfigurations, issuerConfigurationFile{
		ID: testPIDID + "-pid-mdoc", Format: mdoc.Format, DocType: testPIDDocType, Scope: testPIDID + "-pid-mdoc",
		Display:   []issuerDisplay{{Name: "GBO test-PID (mdoc)", Locale: "nl"}, {Name: "GBO test PID (mdoc)", Locale: "en"}},
		Claims:    testPIDMDocClaims,
		ValidDays: credentialValidDays, StatusList: "pid-mdoc", SourceURL: options.testPIDSourceURL,
		PIDMetadata: &testPIDMetadata,
	})
	return provider, true, nil
}

// copyTestPIDLeaf copies a provisioned leaf key and certificate. An expired
// certificate is refused: the issuer would sign with it.
func copyTestPIDLeaf(options credentialIssuerOptions, dir, role string) (issuerKeyFiles, error) {
	leaf, err := readKeyAndChain(filepath.Join(dir, role+"-key.pem"), filepath.Join(dir, role+"-chain.pem"))
	if err != nil {
		return issuerKeyFiles{}, fmt.Errorf("%s certificate: %w; run aspire/scripts/provision.sh test-pid", role, err)
	}
	if !options.now().Before(leaf.chain[0].NotAfter) {
		return issuerKeyFiles{}, fmt.Errorf("the %s certificate has expired; run aspire/scripts/provision.sh test-pid again", role)
	}
	out := filepath.Join(options.outputDir, testPIDID)
	if err := ensurePrivateDirectory(out); err != nil {
		return issuerKeyFiles{}, err
	}
	keyFile, chainFile := role+"-key.pem", role+"-chain.pem"
	if err := writeKeyAndCertificate(out, filepath.Join(out, keyFile), filepath.Join(out, chainFile), leaf.key, [][]byte{leaf.chain[0].Raw}); err != nil {
		return issuerKeyFiles{}, err
	}
	return issuerKeyFiles{KeyFile: testPIDID + "/" + keyFile, ChainFile: testPIDID + "/" + chainFile}, nil
}
