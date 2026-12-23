package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// provisionQTSPMaterial makes the reference QTSP's certificate set and
// callback path, as the AppHost's provision-qtsp-issuance-certificates step does.
func provisionQTSPMaterial(t *testing.T, f credentialIssuerFixture) {
	t.Helper()
	provider := newDevelopmentCAProvider(f.options.secretsDir, "https://issuer.example")
	provider.now = f.registration.now
	registration := qtspRegistration("99999999900000001300", qtspName)
	if _, err := provider.Provision(registration); err != nil {
		t.Fatal(err)
	}
	if err := provider.ProvisionTLSServerCertificate(registration, "qtsp-reference"); err != nil {
		t.Fatal(err)
	}
	if _, err := ensureQTSPCallbackToken(f.options.secretsDir); err != nil {
		t.Fatal(err)
	}
}

func registerQTSP(t *testing.T, f credentialIssuerFixture) {
	t.Helper()
	registration := f.registration
	registration.kvkNumber = qtspKvKNumber
	registration.qtspMetadata = qtspMetadataOptions{dir: testQTSPMetadataDir}
	if f.options.qtspMetadata.dir != "" {
		registration.qtspMetadata = f.options.qtspMetadata
	}
	if err := provisionQTSPWalletRegistration(registration); err != nil {
		t.Fatal(err)
	}
}

// P1: the QTSP is registered as a QEAA provider for its statement, as a
// private party, and asks for no PID.
func TestQTSPWalletRegistration(t *testing.T) {
	f := newCredentialIssuerFixture(t)
	registration := f.registration
	registration.kvkNumber = qtspKvKNumber
	registration.qtspMetadata = qtspMetadataOptions{dir: testQTSPMetadataDir}
	if err := provisionQTSPWalletRegistration(registration); err == nil || !strings.Contains(err.Error(), "provision-qtsp-issuance-certificates") {
		t.Fatalf("without its certificates: %v", err)
	}
	provisionQTSPMaterial(t, f)
	registerQTSP(t, f)
	dir := filepath.Join(f.options.secretsDir, qtspCertificateSetID)
	rc := jwtPayload(t, readFile(t, filepath.Join(dir, "wrprc.jwt")))
	if rc["sub"] != "NTRNL-"+qtspKvKNumber || rc["entitlements"].([]any)[0] != wrprcQEAAEntitlement || rc["public_body"] != false {
		t.Fatalf("WRPRC %v", rc)
	}
	if got, want := registeredQTSPVCTs(rc), []string{testAddressVCT, testPermitVCT, testPersonalDataVCT}; !slices.Equal(got, want) {
		t.Fatalf("registered VCTs %q, want %q", got, want)
	}
	if fileExists(filepath.Join(dir, verifierRegistrationFile)) {
		t.Fatal("the QTSP asks for no PID")
	}
	if !fileExists(filepath.Join(dir, requestEncryptionKeyFile)) {
		t.Fatal("the QTSP needs a request encryption key on the combined profile")
	}
}

// P2: with its registration, the QTSP is a provider of the issuer whose
// bronpoort is its callback over its own TLS certificate; without it, the
// issuer runs without the QTSP.
func TestMaterializeQTSP(t *testing.T) {
	f := newCredentialIssuerFixture(t)
	f.options.qtspAttestationURL = "https://qtsp-reference:4443/attestations"
	f.options.qtspMetadata = qtspMetadataOptions{dir: testQTSPMetadataDir}
	provisionQTSPMaterial(t, f)
	for _, p := range f.materialized(t).Providers {
		if p.Name == qtspCertificateSetID {
			t.Fatal("an unregistered QTSP must be skipped")
		}
	}
	registerQTSP(t, f)
	var qtsp *issuerProviderFile
	out := f.materialized(t)
	for i := range out.Providers {
		if out.Providers[i].Name == qtspCertificateSetID {
			qtsp = &out.Providers[i]
		}
	}
	if qtsp == nil || len(qtsp.CredentialConfigurations) != 3 || qtsp.VerifierRegistrationCertificateFile != "" {
		t.Fatalf("QTSP provider %+v", qtsp)
	}
	c := qtsp.CredentialConfigurations[0]
	token := strings.TrimSpace(string(readFile(t, filepath.Join(f.options.secretsDir, qtspCertificateSetID, qtspCallbackPathFile))))
	if c.ID != "qtsp-reference-address-verification" || c.VCT != testAddressVCT || c.ValidDays != qtspValidDays ||
		c.SourceURL != "https://qtsp-reference:4443/attestations/"+token || c.SourceCAFile != qtspCertificateSetID+"/callback-ca.pem" {
		t.Fatalf("configuration %+v", c)
	}
	if string(readFile(t, filepath.Join(f.options.outputDir, c.SourceCAFile))) !=
		string(readFile(t, filepath.Join(f.options.secretsDir, "development-ca", "issuer-ca-cert.pem"))) {
		t.Fatal("the callback CA is not the development issuer CA")
	}
	if len(c.Claims) != 9 || c.Display[0].Name != "Adresverificatie" {
		t.Fatalf("claims %+v display %+v", c.Claims, c.Display)
	}
	for _, configuration := range qtsp.CredentialConfigurations {
		if configuration.StatusList != "attestation" {
			t.Errorf("%s must use the existing QTSP status list, got %q", configuration.ID, configuration.StatusList)
		}
		for _, claim := range configuration.Claims {
			container := len(claim.Path) == 1 && (claim.Path[0] == "address" || claim.Path[0] == "market_stall_permit" ||
				claim.Path[0] == "personal_data" || claim.Path[0] == "verification_outcomes")
			if claim.Mandatory == container {
				t.Errorf("%s: claim %v mandatory = %t, want %t", configuration.ID, claim.Path, claim.Mandatory, !container)
			}
		}
	}
	// Registered, but its certificate set is partial.
	if err := os.Remove(filepath.Join(f.options.secretsDir, qtspCertificateSetID, "tls-cert.der.b64")); err != nil {
		t.Fatal(err)
	}
	if err := materializeCredentialIssuer(f.options, f.release); err == nil || !strings.Contains(err.Error(), "partial") {
		t.Fatalf("a partial certificate set: %v", err)
	}
}

// The combined profile comes with the eudi profile; the NL Wallet's
// providers join it when they are mounted.
func TestMaterializeCombinedProfile(t *testing.T) {
	f := newCredentialIssuerFixture(t)
	copyTestFile(t, filepath.Join(f.options.secretsDir, "development-ca", "reader-ca-cert.pem"), filepath.Join(f.options.rootsDir, eudiWalletProvidersFile))
	f.options.eudiKeyStorage, f.options.eudiUserAuthentication = []string{"iso_18045_high"}, []string{"iso_18045_high"}
	profiles := map[string]issuerProfileFile{}
	for _, p := range f.materialized(t).Profiles {
		profiles[p.Name] = p
	}
	combined, ok := profiles[combinedProfileName]
	if !ok || combined.Kind != "combined" || combined.WalletProviderRootsFile != eudiWalletProvidersFile ||
		combined.PlainJWTWalletProvidersFile != nlWalletProvidersFile || combined.KeyStorage[0] != "iso_18045_high" ||
		combined.UniversalLinkBase == "" {
		t.Fatalf("profiles %+v", profiles)
	}
	// A root in both files cannot tell whether its wallets must attest.
	copyTestFile(t, filepath.Join(f.options.rootsDir, nlWalletProvidersFile), filepath.Join(f.options.rootsDir, eudiWalletProvidersFile))
	if err := materializeCredentialIssuer(f.options, f.release); err == nil || !strings.Contains(err.Error(), "is in both") {
		t.Fatalf("a root in both files: %v", err)
	}
	copyTestFile(t, filepath.Join(f.options.secretsDir, "development-ca", "reader-ca-cert.pem"), filepath.Join(f.options.rootsDir, eudiWalletProvidersFile))
	if err := os.Remove(filepath.Join(f.options.rootsDir, nlWalletProvidersFile)); err != nil {
		t.Fatal(err)
	}
	for _, p := range f.materialized(t).Profiles {
		if p.Name == combinedProfileName && (p.PlainJWTWalletProvidersFile != "" || p.UniversalLinkBase != "") {
			t.Fatal("without the NL Wallet's providers the combined profile serves the EUDI wallets only")
		}
	}
}

// A source may not take the QTSP's name.
func TestQTSPIsReserved(t *testing.T) {
	f := newCredentialIssuerFixture(t)
	source, err := walletRegistrationSourceFromRelease(f.release, "belastingdienst")
	if err != nil {
		t.Fatal(err)
	}
	source.SourceID = qtspCertificateSetID
	if err := provisionWalletRegistration(f.registration, source); err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Fatalf("a source named %s: %v", qtspCertificateSetID, err)
	}
}

func TestMaterializeMultipleQTSPConfigurations(t *testing.T) {
	f := newCredentialIssuerFixture(t)
	f.options.qtspAttestationURL = "https://qtsp-reference:4443/attestations"
	f.options.qtspMetadata = qtspMetadataOptions{dir: testMultipleQTSPTypes(t)}
	provisionQTSPMaterial(t, f)
	registerQTSP(t, f)
	reg := jwtPayload(t, readFile(t, filepath.Join(f.options.secretsDir, qtspCertificateSetID, "wrprc.jwt")))
	if vcts := registeredQTSPVCTs(reg); !slices.Equal(vcts, []string{testAddressVCT, testOtherQTSPVCT}) {
		t.Fatalf("registered VCTs %q", vcts)
	}

	configs := map[string]issuerConfigurationFile{}
	for _, p := range f.materialized(t).Providers {
		if p.Name == qtspCertificateSetID {
			for _, c := range p.CredentialConfigurations {
				configs[c.ID] = c
			}
		}
	}
	if len(configs) != 2 || configs["qtsp-reference-address-verification"].VCT != testAddressVCT {
		t.Fatalf("QTSP configurations: %+v", configs)
	}
	c := configs["qtsp-reference-fixture"]
	if c.VCT != testOtherQTSPVCT || c.Scope != c.ID || len(c.Display) != 1 ||
		c.Display[0] != (issuerDisplay{Name: "Fixture", Locale: "en-US"}) ||
		len(c.Claims) != 1 || !c.Claims[0].Mandatory || !slices.Equal(c.Claims[0].Path, []string{"attribute", "field"}) ||
		len(c.Claims[0].Display) != 1 || c.Claims[0].Display[0] != (issuerDisplay{Name: "Field", Locale: "en-US"}) {
		t.Fatalf("fixture credential configuration: %+v", c)
	}
	_, _, err := qtspProvider(f.options, derivedNames{vcts: map[string]string{testOtherQTSPVCT: "released-source"}})
	if err == nil || !strings.Contains(err.Error(), "activated for released-source") {
		t.Fatalf("QTSP VCT collision with Source Release = %v", err)
	}
}

func registeredQTSPVCTs(reg map[string]any) []string {
	var vcts []string
	for _, p := range reg["provides_attestations"].([]any) {
		for _, vct := range p.(map[string]any)["meta"].(map[string]any)["vct_values"].([]any) {
			vcts = append(vcts, vct.(string))
		}
	}
	return vcts
}
