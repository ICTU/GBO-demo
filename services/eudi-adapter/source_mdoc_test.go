package main

import (
	"crypto/x509/pkix"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"gbo-demo/source-registry/asisnapshot"
	"gbo-demo/source-registry/onboarding"
)

func newMDocSourceFixture(t *testing.T) credentialIssuerFixture {
	t.Helper()
	f := newCredentialIssuerFixtureOf(t, func(secrets string, now time.Time) onboarding.SourceRelease {
		return testReleaseWithMDoc(t, secrets, now)
	})
	f.options.issuerPublicURL = testIssuerURL
	return f
}

// The document that asks for an mdoc says so in its schema version, so
// that an adapter that does not know the member refuses it.
func TestSourceMetadataWithMDoc(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	registration := sourceRegistration{
		SourceID: "demo", SourceOIN: "99999999900000000200", Name: "Demo",
		MetadataEndpoint: sourceMetadataEndpoint{Transport: sourceTransportUnsecured, Endpoint: "https://source.example/metadata"},
		DataAccess:       sourceDataAccess{Transport: sourceTransportUnsecured},
	}
	attestationsOf := func(document map[string]any) []any { return eudiOf(document)["attestations"].([]any) }
	withDocType := func(docType any) func(map[string]any) {
		return func(document map[string]any) {
			attestationsOf(document)[0].(map[string]any)["mdoc"] = map[string]any{"doctype": docType}
		}
	}
	for _, c := range []struct {
		name     string
		edit     func(document map[string]any)
		accepted bool
	}{
		{"the shipped document", func(map[string]any) {}, true},
		{"schema version 1.0 without an mdoc", func(d map[string]any) {
			d["schema_version"] = "1.0"
			delete(attestationsOf(d)[0].(map[string]any), "mdoc")
		}, true},
		{"schema version 1.0 with an mdoc", func(d map[string]any) { d["schema_version"] = "1.0" }, false},
		{"schema version 1.1 with an mdoc", func(d map[string]any) { d["schema_version"] = "1.1" }, false},
		{"a doctype of the PID", withDocType("eu.europa.ec.eudi.pid.1"), false},
		{"a doctype that is no reverse domain name", withDocType("inkomensverklaring"), false},
		{"an empty doctype", withDocType(""), false},
		{"an mdoc without a doctype", func(d map[string]any) {
			attestationsOf(d)[0].(map[string]any)["mdoc"] = map[string]any{}
		}, false},
		{"one doctype for two types", func(d map[string]any) {
			second := attestationsOf(unsecuredDocument(t))[0].(map[string]any)
			second["type_id"] = "second"
			for i, offer := range second["offers"].([]any) {
				offer.(map[string]any)["id"] = "second_" + string(rune('a'+i))
			}
			eudiOf(d)["attestations"] = append(attestationsOf(d), second)
		}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			document := unsecuredDocument(t)
			c.edit(document)
			raw, err := json.Marshal(document)
			if err != nil {
				t.Fatal(err)
			}
			payload := []byte(strings.ReplaceAll(string(raw), sourceURLPlaceholder, "https://source.example"))
			_, err = validateSourcePayload(registration, payload, registration.MetadataEndpoint.Endpoint, testSchemaPath, "https://issuer.example", now)
			if c.accepted != (err == nil) {
				t.Fatalf("err = %v, want accepted %v", err, c.accepted)
			}
		})
	}
}

func TestMaterializeSourceMDoc(t *testing.T) {
	f := newMDocSourceFixture(t)
	t.Run("a type with a doctype gets a configuration and an offer of its own per format", func(t *testing.T) {
		out := f.materialized(t)
		p := out.Providers[0]
		if len(p.CredentialConfigurations) != 2 {
			t.Fatalf("configurations %+v", p.CredentialConfigurations)
		}
		sdjwt, mdoc := p.CredentialConfigurations[0], p.CredentialConfigurations[1]
		if sdjwt.VCT != testIncome || sdjwt.Format != "" || len(sdjwt.FullDates) != 0 {
			t.Errorf("SD-JWT VC %+v", sdjwt)
		}
		if mdoc.ID != "belastingdienst-offera-mdoc" || mdoc.Scope != mdoc.ID || mdoc.Format != "mso_mdoc" || mdoc.DocType != testIncomeDocType || mdoc.VCT != "" ||
			mdoc.SourceURL != sdjwt.SourceURL || mdoc.StatusList != sdjwt.StatusList || mdoc.ValidDays != sdjwt.ValidDays ||
			!slices.Equal(mdoc.Display, []issuerDisplay{{Name: "Offer (mdoc)", Locale: "nl"}}) {
			t.Errorf("mdoc %+v", mdoc)
		}
		if !slices.Equal(mdoc.FullDates, []string{"filed"}) {
			t.Errorf("full dates %v: the source's dates", mdoc.FullDates)
		}
		for i, claim := range mdoc.Claims {
			same := sdjwt.Claims[i]
			if !slices.Equal(claim.Path, []string{testIncomeDocType, same.Path[0]}) || claim.Mandatory != same.Mandatory || !reflect.DeepEqual(claim.Display, same.Display) {
				t.Errorf("claim %+v, of the SD-JWT VC %+v", claim, same)
			}
		}
		var keys []string
		for _, o := range out.DisclosureOffers {
			keys = append(keys, o.Key+" "+strings.Join(o.CredentialConfigurationIDs, ","))
		}
		if !slices.Equal(keys, []string{"offera belastingdienst-offera", "offera-mdoc belastingdienst-offera-mdoc"}) {
			t.Errorf("disclosure offers %v", keys)
		}
	})
	t.Run("the issuer certificate of the source signs the mdoc", func(t *testing.T) {
		p := f.materialized(t).Providers[0]
		if p.DocumentSigner == nil || *p.DocumentSigner != p.Issuer {
			t.Fatalf("Document Signer %+v, issuer %+v", p.DocumentSigner, p.Issuer)
		}
	})
	t.Run("with an http issuer URL the type is an SD-JWT VC only", func(t *testing.T) {
		g := f
		g.options.issuerPublicURL = "http://localhost:9429"
		out := g.materialized(t)
		if p := out.Providers[0]; len(p.CredentialConfigurations) != 1 || p.DocumentSigner != nil || len(out.DisclosureOffers) != 1 {
			t.Fatalf("provider %+v", p)
		}
	})
}

// A doctype is of one source. The issuer refuses a configuration with two,
// so the release with both is not promoted.
func TestPromotionWithOneDocTypeForTwoSources(t *testing.T) {
	document := unsecuredDocument(t)
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeSourceMetadataDocument(raw)
	if err != nil {
		t.Fatal(err)
	}
	candidate := func(sourceID, docType string) onboarding.SourceCandidate {
		definition := decoded.eudiAttestations()[0]
		definition.MDoc = nil
		if docType != "" {
			definition.MDoc = &sourceMDoc{DocType: docType}
		}
		snapshot, err := registrySnapshotFromActivation(&sourceActivation{
			Source: sourceRegistration{SourceID: sourceID},
			Types: []activatedType{{TypeID: definition.TypeID, TypeVersion: definition.TypeVersion, VCT: "https://issuer.example/" + sourceID,
				VCTIntegrity: "sha256-" + strings.Repeat("A", 43) + "=", Offers: definition.Offers, Definition: definition}},
		})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(snapshot)
		if err != nil {
			t.Fatal(err)
		}
		return onboarding.SourceCandidate{SourceID: sourceID, Snapshot: raw}
	}
	for name, c := range map[string]struct {
		first, second string
		refused       bool
	}{
		"the same doctype":  {testIncomeDocType, testIncomeDocType, true},
		"another doctype":   {testIncomeDocType, "nl.example.death.1", false},
		"one has no mdoc":   {testIncomeDocType, "", false},
		"both have no mdoc": {"", "", false},
	} {
		t.Run(name, func(t *testing.T) {
			backend := newRegistryActivationBackend(t.Context(), candidateOnlyRegistry{candidates: map[string]onboarding.SourceCandidate{
				"one": candidate("one", c.first), "two": candidate("two", c.second),
			}})
			err := backend.RequirePromotable([]string{"one", "two"})
			if !c.refused {
				if err != nil {
					t.Fatalf("err = %v, want accepted", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), testIncomeDocType) || !strings.Contains(err.Error(), "one/") || !strings.Contains(err.Error(), "two/") {
				t.Fatalf("err = %v, want a refusal that names the doctype and both sources", err)
			}
		})
	}
}

func TestMaterializeSourceMDocRefuses(t *testing.T) {
	for name, c := range map[string]struct {
		vcts, docTypes []string
		missing        string
	}{
		"a wallet registration from before the doctype":    {[]string{testIncome}, nil, testIncomeDocType},
		"a wallet registration with the doctype as a vct":  {[]string{testIncome, testIncomeDocType}, nil, testIncomeDocType},
		"a wallet registration with the formats exchanged": {[]string{testIncomeDocType}, []string{testIncome}, testIncome},
	} {
		t.Run(name, func(t *testing.T) {
			f := newMDocSourceFixture(t)
			source, err := walletRegistrationSourceFromRelease(f.release, "belastingdienst")
			if err != nil {
				t.Fatal(err)
			}
			source.VCTs, source.DocTypes = c.vcts, c.docTypes
			if err := provisionWalletRegistration(f.registration, source); err != nil {
				t.Fatal(err)
			}
			err = materializeCredentialIssuer(f.options, f.release)
			if err == nil || !strings.Contains(err.Error(), "activated type "+c.missing) || !strings.Contains(err.Error(), "provision.sh wallet-registration") {
				t.Fatalf("got %v, want a refusal that names %s and the command", err, c.missing)
			}
		})
	}
	t.Run("an issuer certificate from before the countryName", func(t *testing.T) {
		f := newCredentialIssuerFixtureOf(t, func(secrets string, now time.Time) onboarding.SourceRelease {
			writeTestDevelopmentCAs(t, secrets, now)
			provisionWithoutCountry(t, secrets)
			return testReleaseWithMDoc(t, secrets, now)
		})
		f.options.issuerPublicURL = testIssuerURL
		err := materializeCredentialIssuer(f.options, f.release)
		if err == nil || !strings.Contains(err.Error(), "countryName") || !strings.Contains(err.Error(), "provision-<source>-certificates") {
			t.Fatalf("got %v, want a refusal that names the countryName and the command", err)
		}
	})
	for name, place := range map[string]pkix.Name{
		"an issuer CA without a country":  {},
		"an issuer CA of another country": {Country: []string{"BE"}},
		"an issuer CA of a province":      {Country: []string{"NL"}, Province: []string{"Utrecht"}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newCredentialIssuerFixtureOf(t, func(secrets string, now time.Time) onboarding.SourceRelease {
				writeTestDevelopmentCAsIn(t, secrets, now, place)
				provider := newDevelopmentCAProvider(secrets)
				if _, err := provider.Provision(sourceRegistration{SourceID: "belastingdienst", SourceOIN: "99999999900000000200", Name: "Belastingdienst"}); err != nil {
					t.Fatal(err)
				}
				return testReleaseWithMDoc(t, secrets, now)
			})
			f.options.issuerPublicURL = testIssuerURL
			err := materializeCredentialIssuer(f.options, f.release)
			if err == nil || !strings.Contains(err.Error(), "does not fit the issuer CA") {
				t.Fatalf("got %v, want a refusal that names the issuer CA", err)
			}
		})
	}
	t.Run("a doctype that another source has", func(t *testing.T) {
		f := newMDocSourceFixture(t)
		f.options.now = time.Now
		seen := derivedNames{ids: map[string]string{}, vcts: map[string]string{}, docTypes: map[string]string{testIncomeDocType: "source other"}}
		base, err := parseAdapterBaseURL(f.options.adapterBaseURL)
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = credentialIssuerProvider(f.options, f.release.Sources[0], base, seen)
		if err == nil || !strings.Contains(err.Error(), "source other") {
			t.Fatalf("got %v, want a refusal for the doctype", err)
		}
	})
}

// A snapshot with an mdoc has a version of its own, with or without asi: an
// adapter from before the mdoc would otherwise rewrite it without the mdoc.
func TestMDocReleaseSnapshot(t *testing.T) {
	withMDoc := func(document map[string]any) map[string]any {
		document["schema_version"] = "1.2"
		eudiOf(document)["attestations"].([]any)[0].(map[string]any)["mdoc"] = map[string]any{"doctype": testIncomeDocType}
		return document
	}
	for name, document := range map[string]map[string]any{
		"without asi": withMDoc(unsecuredDocument(t)),
		"with asi":    withMDoc(withASI(t, unsecuredDocument(t))),
	} {
		t.Run(name, func(t *testing.T) {
			validated := reconcileDocuments(t, testSchemaPath, map[string]map[string]any{"demo": document}).activated(t, "demo")
			candidate := storedSnapshot(t, validated)
			if version := snapshotVersion(t, candidate); version != "5.0" {
				t.Errorf("snapshot schema_version = %q, want 5.0", version)
			}
			restored, err := activationFromRegistryCandidate(candidate)
			if err != nil {
				t.Fatal(err)
			}
			if got := restored.Types[0].Definition.mdocDocType(); got != testIncomeDocType {
				t.Errorf("restored doctype %q", got)
			}
			asi, err := asisnapshot.Read(onboarding.ReleaseSource{SourceID: "demo", Snapshot: candidate.Snapshot})
			if err != nil || !reflect.DeepEqual(asi, validated.Document.Capabilities.ASI) {
				t.Errorf("asi read by the ASIP = %+v, %v", asi, err)
			}
		})
	}
}

// A certificate from before the countryName keeps its source active;
// provisioning renews it on the same key.
func TestSourceCertificatesWithoutCountry(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	secrets := t.TempDir()
	testReleaseWithTypes(t, secrets, now, []string{testIncome})
	registration := sourceRegistration{SourceID: "belastingdienst", SourceOIN: "99999999900000000200", Name: "Belastingdienst"}
	provisionWithoutCountry(t, secrets)
	key := filepath.Join(secrets, "belastingdienst", "issuer-key.der.b64")
	before, err := os.ReadFile(key)
	if err != nil {
		t.Fatal(err)
	}
	provider := newDevelopmentCAProvider(secrets)
	provider.now = func() time.Time { return now }
	if loaded, err := provider.Load(registration); err != nil || strings.Contains(loaded.IssuerSubject, "C=NL") {
		t.Fatalf("load: %q, %v", loaded.IssuerSubject, err)
	}
	// Stopped after the issuer certificate, the pair does not load.
	binding, err := certificateBinding(registration)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := provider.loadPreProvisionedCA(filepath.Join(secrets, "development-ca"), "issuer")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.ensureLeaf(filepath.Join(secrets, "belastingdienst"), "issuer", binding.issuerSubject, binding.issuerHost, ca,
		issuerEKUOID, issuerAuthExtensionOID, binding.issuerPayload); err != nil {
		t.Fatal(err)
	}
	if _, err := provider.Load(registration); err == nil || !strings.Contains(err.Error(), "subjects differ") {
		t.Fatalf("load of a half renewed pair: %v", err)
	}
	renewed, err := provider.Provision(registration)
	if err != nil || !strings.Contains(renewed.IssuerSubject, "C=NL") {
		t.Fatalf("provision: %q, %v", renewed.IssuerSubject, err)
	}
	if after, err := os.ReadFile(key); err != nil || string(after) != string(before) {
		t.Fatalf("the key changed: %v", err)
	}
}

// provisionWithoutCountry replaces belastingdienst's certificates by ones
// without a countryName, as earlier versions made them.
func provisionWithoutCountry(t *testing.T, secrets string) {
	t.Helper()
	provider := newDevelopmentCAProvider(secrets)
	ca, err := provider.loadPreProvisionedCA(filepath.Join(secrets, "development-ca"), "issuer")
	if err != nil {
		t.Fatal(err)
	}
	binding, err := certificateBinding(sourceRegistration{SourceID: "belastingdienst", SourceOIN: "99999999900000000200", Name: "Belastingdienst"})
	if err != nil {
		t.Fatal(err)
	}
	binding.issuerSubject.Country = nil
	dir := filepath.Join(secrets, "belastingdienst")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := provider.ensureLeaf(dir, "issuer", binding.issuerSubject, binding.issuerHost, ca, issuerEKUOID, issuerAuthExtensionOID, binding.issuerPayload); err != nil {
		t.Fatal(err)
	}
	if _, err := provider.ensureLeaf(dir, "status", binding.issuerSubject, binding.issuerHost, ca, statusEKUOID, nil, nil); err != nil {
		t.Fatal(err)
	}
}
