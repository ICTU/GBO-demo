package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestDevelopmentCAProviderRequiresPreProvisionedCAs(t *testing.T) {
	root := t.TempDir()
	provider := newDevelopmentCAProvider(root)
	_, err := provider.Provision(sourceRegistration{
		SourceID:  "belastingdienst",
		SourceOIN: "99999999900000000200",
		Name:      "Belastingdienst-mock",
	})
	if err == nil || !strings.Contains(err.Error(), "pre-provisioned development issuer CA") {
		t.Fatalf("Provision() error = %v, want missing pre-provisioned issuer CA", err)
	}
	if _, statErr := os.Stat(filepath.Join(root, "development-ca")); !os.IsNotExist(statErr) {
		t.Fatalf("Provision() created a CA directory, stat error = %v", statErr)
	}
}

func TestDevelopmentCAProviderProvisionsIssuerAndStatusCertificates(t *testing.T) {
	registration := sourceRegistration{
		SourceID:  "belastingdienst",
		SourceOIN: "99999999900000000200",
		Name:      "Belastingdienst-mock",
		Logo:      &organizationLogo{MimeType: "image/svg+xml", ImageData: "<svg/>"},
	}
	fixedNow := time.Date(2026, time.August, 5, 12, 0, 0, 0, time.UTC)
	root := t.TempDir()
	writeTestDevelopmentCAs(t, root, fixedNow)
	provider := newDevelopmentCAProvider(root)
	provider.now = func() time.Time { return fixedNow }

	first, err := provider.Provision(registration)
	if err != nil {
		t.Fatalf("provision first certificate set: %v", err)
	}
	if got := filepath.Base(filepath.Dir(first.IssuerKeyReference)); got != registration.SourceID {
		t.Fatalf("certificate directory = %q, want source_id %q", got, registration.SourceID)
	}
	entries, err := os.ReadDir(filepath.Dir(first.IssuerKeyReference))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	if want := []string{"issuer-cert.der.b64", "issuer-key.der.b64", "status-cert.der.b64", "status-key.der.b64"}; !slices.Equal(names, want) {
		t.Fatalf("provisioned files = %v, want %v", names, want)
	}
	firstIssuer := loadCertificateArtifact(t, first.IssuerKeyReference, first.IssuerCertReference)
	assertOrganizationLogo(t, firstIssuer, issuerAuthExtensionOID, registration.Logo)
	registrationWithoutProvisioningInput := registration
	registrationWithoutProvisioningInput.Logo = nil
	if _, err := provider.Load(registrationWithoutProvisioningInput); err != nil {
		t.Fatalf("load certificates while keeping their certificate-owned logo: %v", err)
	}
	assertCriticalEKU(t, firstIssuer, issuerEKUOID)
	assertCriticalEKU(t, loadCertificateArtifact(t, first.StatusKeyReference, first.StatusCertReference), statusEKUOID)

	provider.now = func() time.Time { return fixedNow.AddDate(2, 0, 0) }
	second, err := provider.Provision(registration)
	if err != nil {
		t.Fatalf("reprovision expired leaf certificates using injected clock: %v", err)
	}
	renewed := loadCertificateArtifact(t, second.IssuerKeyReference, second.IssuerCertReference)
	if renewed.Equal(firstIssuer) || !publicKeysEqual(firstIssuer.PublicKey.(*ecdsa.PublicKey), renewed.PublicKey) {
		t.Fatal("an expired certificate must be renewed on the same key")
	}
}

// Earlier versions wrote a reader key and certificate next to the others.
// They stay on disk and are not read.
func TestReaderFilesOfEarlierVersionsAreIgnored(t *testing.T) {
	registration := sourceRegistration{
		SourceID: "belastingdienst", SourceOIN: "99999999900000000200", Name: "Belastingdienst-mock",
	}
	now := time.Now().UTC()
	root := t.TempDir()
	writeTestDevelopmentCAs(t, root, now)
	provider := newDevelopmentCAProvider(root)
	provider.now = func() time.Time { return now }
	if _, err := provider.Provision(registration); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		filepath.Join(root, "belastingdienst", "reader-key.der.b64"):  "a key",
		filepath.Join(root, "belastingdienst", "reader-cert.der.b64"): "an expired certificate",
	}
	for path, body := range files {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	artifacts, err := provider.Provision(registration)
	if err != nil {
		t.Fatalf("provision again: %v", err)
	}
	if _, err := provider.Load(registration); err != nil {
		t.Fatalf("load: %v", err)
	}
	store := newPublicDevelopmentCertificateStore(root)
	store.provider.now = provider.now
	if _, err := store.Load(registration); err != nil {
		t.Fatalf("load public certificates: %v", err)
	}
	public := t.TempDir()
	if err := projectPublicCertificateArtifacts(public, "belastingdienst", artifacts); err != nil {
		t.Fatal(err)
	}
	if fileExists(filepath.Join(public, "belastingdienst", "reader-cert.der.b64")) {
		t.Error("the reader certificate was published")
	}
	for path, want := range files {
		if got, err := os.ReadFile(path); err != nil || string(got) != want {
			t.Errorf("%s changed: %q, %v", filepath.Base(path), got, err)
		}
	}
}

// The reader CA signs nothing here, so provisioning needs its certificate only.
func TestDevelopmentCAProviderProvisionsWithoutTheReaderCAKey(t *testing.T) {
	registration := sourceRegistration{
		SourceID:  "belastingdienst",
		SourceOIN: "99999999900000000200",
		Name:      "Belastingdienst-mock",
	}
	now := time.Date(2026, time.August, 5, 12, 0, 0, 0, time.UTC)
	root := t.TempDir()
	writeTestDevelopmentCAs(t, root, now)
	provider := newDevelopmentCAProvider(root)
	provider.now = func() time.Time { return now }
	readerCA := filepath.Join(root, "development-ca", "reader-ca-")
	if err := os.Remove(readerCA + "key.pem"); err != nil {
		t.Fatal(err)
	}
	artifacts, err := provider.Provision(registration)
	if err != nil {
		t.Fatal(err)
	}
	if artifacts.ReaderCACertReference != readerCA+"cert.pem" {
		t.Fatalf("reader CA certificate %q", artifacts.ReaderCACertReference)
	}

	if err := os.Remove(readerCA + "cert.pem"); err != nil {
		t.Fatal(err)
	}
	if _, err := provider.Provision(registration); err == nil || !strings.Contains(err.Error(), "reader CA certificate") {
		t.Fatalf("Provision() error = %v, want missing reader CA certificate", err)
	}
}

func TestDevelopmentCAProviderLoadDoesNotRequireCAPrivateKeys(t *testing.T) {
	registration := sourceRegistration{
		SourceID:  "belastingdienst",
		SourceOIN: "99999999900000000200",
		Name:      "Belastingdienst-mock",
	}
	fixedNow := time.Date(2026, time.August, 5, 12, 0, 0, 0, time.UTC)
	root := t.TempDir()
	writeTestDevelopmentCAs(t, root, fixedNow)
	provider := newDevelopmentCAProvider(root)
	provider.now = func() time.Time { return fixedNow }
	if _, err := provider.Provision(registration); err != nil {
		t.Fatalf("provision certificate set: %v", err)
	}
	for _, role := range []string{"issuer", "reader"} {
		if err := os.Remove(filepath.Join(root, "development-ca", role+"-ca-key.pem")); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := provider.Load(registration); err != nil {
		t.Fatalf("load runtime certificate set without CA private keys: %v", err)
	}
}

func TestDevelopmentCAProviderDerivesSourceIdentityAndSetFromSourceID(t *testing.T) {
	provisioning := sourceRegistration{
		SourceID: "belastingdienst", SourceOIN: "99999999900000000200", Name: "Belastingdienst-mock",
	}
	fixedNow := time.Date(2026, time.August, 5, 12, 0, 0, 0, time.UTC)
	root := t.TempDir()
	writeTestDevelopmentCAs(t, root, fixedNow)
	provider := newDevelopmentCAProvider(root)
	provider.now = func() time.Time { return fixedNow }
	if _, err := provider.Provision(provisioning); err != nil {
		t.Fatalf("provision certificate set: %v", err)
	}

	loaded, err := provider.Load(sourceRegistration{SourceID: "belastingdienst"})
	if err != nil {
		t.Fatalf("load certificate-owned source identity: %v", err)
	}
	if loaded.sourceOIN != provisioning.SourceOIN || loaded.sourceName != provisioning.Name {
		t.Fatalf("certificate identity = %q/%q, want %q/%q", loaded.sourceOIN, loaded.sourceName, provisioning.SourceOIN, provisioning.Name)
	}
	if got := filepath.Base(filepath.Dir(loaded.IssuerCertReference)); got != provisioning.SourceID {
		t.Fatalf("certificate set directory = %q, want source_id %q", got, provisioning.SourceID)
	}
}

func TestPublicCertificateStoreNeverRequiresLeafPrivateKeys(t *testing.T) {
	registration := sourceRegistration{
		SourceID: "belastingdienst", SourceOIN: "99999999900000000200", Name: "Belastingdienst-mock",
	}
	now := time.Now().UTC()
	root := t.TempDir()
	writeTestDevelopmentCAs(t, root, now)
	provider := newDevelopmentCAProvider(root)
	provider.now = func() time.Time { return now }
	artifacts, err := provider.Provision(registration)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{artifacts.IssuerKeyReference, artifacts.StatusKeyReference} {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	store := newPublicDevelopmentCertificateStore(root)
	store.provider.now = func() time.Time { return now }
	loaded, err := store.Load(sourceRegistration{SourceID: registration.SourceID})
	if err != nil {
		t.Fatalf("public certificate validation opened a leaf private key: %v", err)
	}
	if loaded.IssuerKeyReference != "" || loaded.StatusKeyReference != "" {
		t.Fatalf("public certificate store returned private-key references: %+v", loaded)
	}
	if loaded.sourceOIN != registration.SourceOIN || loaded.sourceName != registration.Name {
		t.Fatalf("public certificate identity = %q/%q, want %q/%q", loaded.sourceOIN, loaded.sourceName, registration.SourceOIN, registration.Name)
	}
}

func TestPublicCertificateProjectionContainsNoPrivateKeys(t *testing.T) {
	secretRoot := t.TempDir()
	publicRoot := t.TempDir()
	caDir := filepath.Join(secretRoot, "development-ca")
	sourceDir := filepath.Join(secretRoot, "belastingdienst")
	for _, directory := range []string{caDir, sourceDir} {
		if err := os.MkdirAll(directory, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	artifacts := certificateArtifacts{
		IssuerCACertReference: filepath.Join(caDir, "issuer-ca-cert.pem"),
		ReaderCACertReference: filepath.Join(caDir, "reader-ca-cert.pem"),
		IssuerCertReference:   filepath.Join(sourceDir, "issuer-cert.der.b64"),
		StatusCertReference:   filepath.Join(sourceDir, "status-cert.der.b64"),
	}
	for _, path := range []string{
		artifacts.IssuerCACertReference, artifacts.ReaderCACertReference,
		artifacts.IssuerCertReference, artifacts.StatusCertReference,
	} {
		if err := os.WriteFile(path, []byte(filepath.Base(path)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(sourceDir, "issuer-key.der.b64"), []byte("private"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := projectPublicCertificateArtifacts(publicRoot, "belastingdienst", artifacts); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(publicRoot, "belastingdienst", "issuer-key.der.b64")); !os.IsNotExist(err) {
		t.Fatalf("private key was projected: %v", err)
	}
	for _, path := range []string{
		filepath.Join(publicRoot, "development-ca", "issuer-ca-cert.pem"),
		filepath.Join(publicRoot, "development-ca", "reader-ca-cert.pem"),
		filepath.Join(publicRoot, "belastingdienst", "issuer-cert.der.b64"),
		filepath.Join(publicRoot, "belastingdienst", "status-cert.der.b64"),
	} {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("projected certificate %s: %v", path, err)
		}
	}
}

func writeTestDevelopmentCAs(t *testing.T, root string, now time.Time) {
	t.Helper()
	writeTestDevelopmentCAsIn(t, root, now, pkix.Name{Country: []string{"NL"}})
}

// writeTestDevelopmentCAsIn is writeTestDevelopmentCAs with the country and
// province of place.
func writeTestDevelopmentCAsIn(t *testing.T, root string, now time.Time, place pkix.Name) {
	t.Helper()
	directory := filepath.Join(root, "development-ca")
	if err := os.MkdirAll(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	for index, role := range []string{"issuer", "reader"} {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{
			SerialNumber:          big.NewInt(int64(index + 1)),
			Subject:               pkix.Name{CommonName: "test " + role + " CA", Country: place.Country, Province: place.Province},
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.AddDate(10, 0, 0),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
			BasicConstraintsValid: true,
			IsCA:                  true,
			MaxPathLenZero:        true,
		}
		certificateDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(directory, role+"-ca-key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(directory, role+"-ca-cert.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificateDER}), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func loadCertificateArtifact(t *testing.T, keyPath, certPath string) *x509.Certificate {
	t.Helper()
	_, cert, err := loadDevelopmentLeaf(keyPath, certPath)
	if err != nil {
		t.Fatalf("load certificate artifact: %v", err)
	}
	return cert
}

func assertCriticalEKU(t *testing.T, cert *x509.Certificate, eku asn1.ObjectIdentifier) {
	t.Helper()
	extension, ok := findCertificateExtension(cert, extendedKeyUsageOID)
	if !ok || !extension.Critical {
		t.Fatalf("certificate EKU extension = %+v, present=%t; want critical", extension, ok)
	}
	if !containsOID(cert.UnknownExtKeyUsage, eku) {
		t.Fatalf("certificate EKUs = %v, want %s", cert.UnknownExtKeyUsage, eku.String())
	}
}

func authorizationPayload(t *testing.T, cert *x509.Certificate, oid asn1.ObjectIdentifier) map[string]any {
	t.Helper()
	extension, ok := findCertificateExtension(cert, oid)
	if !ok {
		t.Fatalf("certificate has no %s authorization extension", oid.String())
	}
	var encodedPayload string
	remaining, err := asn1.Unmarshal(extension.Value, &encodedPayload)
	if err != nil || len(remaining) != 0 {
		t.Fatalf("decode reader authorization extension: remaining=%x err=%v", remaining, err)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(encodedPayload), &payload); err != nil {
		t.Fatalf("parse reader authorization payload: %v", err)
	}
	return payload
}

func assertOrganizationLogo(t *testing.T, cert *x509.Certificate, oid asn1.ObjectIdentifier, expected *organizationLogo) {
	t.Helper()
	payload := authorizationPayload(t, cert, oid)
	organization, ok := payload["organization"].(map[string]any)
	if !ok {
		t.Fatalf("organization = %#v, want object", payload["organization"])
	}
	logo, ok := organization["logo"].(map[string]any)
	if !ok || logo["mimeType"] != expected.MimeType || logo["imageData"] != expected.ImageData {
		t.Fatalf("organization logo = %#v, want %#v", organization["logo"], expected)
	}
}

func TestAuthorizationPayloadMatchesOnlyPermitsCertificateOwnedLogo(t *testing.T) {
	expected := []byte(`{"organization":{"displayName":{"nl":"Belastingdienst"}},"requestOriginBaseUrl":"https://issuer.example/"}`)
	tests := map[string]struct {
		actual  string
		matches bool
	}{
		"same": {
			actual:  string(expected),
			matches: true,
		},
		"additional logo": {
			actual:  `{"organization":{"displayName":{"nl":"Belastingdienst"},"logo":{"mimeType":"image/svg+xml","imageData":"<svg/>"}},"requestOriginBaseUrl":"https://issuer.example/"}`,
			matches: true,
		},
		"additional authorization field": {
			actual: `{"organization":{"displayName":{"nl":"Belastingdienst"}},"requestOriginBaseUrl":"https://issuer.example/","authorizedAttributes":{"extra":[]}}`,
		},
		"different organization": {
			actual: `{"organization":{"displayName":{"nl":"GBO"}},"requestOriginBaseUrl":"https://issuer.example/"}`,
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			if got := authorizationPayloadMatches([]byte(test.actual), expected); got != test.matches {
				t.Fatalf("authorizationPayloadMatches() = %t, want %t", got, test.matches)
			}
		})
	}
}

// A provisioned description is certificate-owned: the reconciler cannot
// re-derive it, so it must read it back rather than insist on the default.
// Without that, a deliberately provisioned description looks like tampering
// and the source is blocked on CERTIFICATE_SET_INVALID.
func TestProvisionedDescriptionSurvivesCertificateReload(t *testing.T) {
	registration := sourceRegistration{
		SourceID: "centric", SourceOIN: "99999999900000000600", Name: "Centric",
		Description: "Gemeentelijke testomgeving Centric",
	}
	fixedNow := time.Date(2026, time.August, 5, 12, 0, 0, 0, time.UTC)
	root := t.TempDir()
	writeTestDevelopmentCAs(t, root, fixedNow)
	provider := newDevelopmentCAProvider(root)
	provider.now = func() time.Time { return fixedNow }
	if _, err := provider.Provision(registration); err != nil {
		t.Fatalf("provision certificate set: %v", err)
	}

	// The reconciler knows the source_id and nothing else about the description.
	if _, err := provider.Load(sourceRegistration{SourceID: "centric"}); err != nil {
		t.Fatalf("load certificate set with a provisioned description: %v", err)
	}
	store := newPublicDevelopmentCertificateStore(root)
	store.provider.now = func() time.Time { return fixedNow }
	if _, err := store.Load(sourceRegistration{SourceID: "centric"}); err != nil {
		t.Fatalf("load public certificate set with a provisioned description: %v", err)
	}

	certificate, err := loadDevelopmentLeafCertificate(filepath.Join(root, "centric", "issuer-cert.der.b64"))
	if err != nil {
		t.Fatal(err)
	}
	if got := certificateOrganizationDescription(certificate); got != registration.Description {
		t.Fatalf("certificate description = %q, want %q", got, registration.Description)
	}
}

// The derived default is not an override. Reporting it as one would replace the
// English default with the Dutch text, and the payload would stop matching
// itself on the next reconciliation.
func TestDefaultDescriptionIsNotTreatedAsAnOverride(t *testing.T) {
	registration := sourceRegistration{
		SourceID: "belastingdienst", SourceOIN: "99999999900000000200", Name: "Belastingdienst-mock",
	}
	fixedNow := time.Date(2026, time.August, 5, 12, 0, 0, 0, time.UTC)
	root := t.TempDir()
	writeTestDevelopmentCAs(t, root, fixedNow)
	provider := newDevelopmentCAProvider(root)
	provider.now = func() time.Time { return fixedNow }
	if _, err := provider.Provision(registration); err != nil {
		t.Fatalf("provision certificate set: %v", err)
	}

	certificate, err := loadDevelopmentLeafCertificate(filepath.Join(root, "belastingdienst", "issuer-cert.der.b64"))
	if err != nil {
		t.Fatal(err)
	}
	if got := certificateOrganizationDescription(certificate); got != "" {
		t.Fatalf("default description reported as override: %q", got)
	}
}
