package config_test

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"gbo-demo/eudi-credential-issuer/internal/config"
	"gbo-demo/eudi-credential-issuer/internal/issuance"
	"gbo-demo/oid4vc-kit/testpki"
)

// writeLoadFixture writes the keys, certificates, registration certificates
// and a complete issuer configuration to a temporary directory, and returns
// the configuration's path and text.
func writeLoadFixture(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	root := testpki.NewRoot(t, "root")
	issuer := root.Issue(t, testpki.Options{})
	write := func(name string, blocks ...*pem.Block) {
		var b strings.Builder
		for _, blk := range blocks {
			b.Write(pem.EncodeToMemory(blk))
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(b.String()), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	der, err := x509.MarshalPKCS8PrivateKey(issuer.Key)
	if err != nil {
		t.Fatal(err)
	}
	write("key.pem", &pem.Block{Type: "PRIVATE KEY", Bytes: der})
	write("chain.pem", &pem.Block{Type: "CERTIFICATE", Bytes: issuer.Cert.Raw})
	write("roots.pem", &pem.Block{Type: "CERTIFICATE", Bytes: root.Cert.Raw})
	write("other-chain.pem", &pem.Block{Type: "CERTIFICATE", Bytes: root.Cert.Raw})
	for name, body := range map[string]string{"wrprc.jwt": "wrprc\n", "verifier-wrprc.jwt": "verifier-wrprc\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	file := `{
	  "batch_size": 4, "offer_ttl": "15m",
	  "providers": [{"name": "tax",
	    "access": {"key_file": "key.pem", "chain_file": "chain.pem"},
	    "issuer": {"key_file": "key.pem", "chain_file": "chain.pem"},
	    "status": {"key_file": "key.pem", "chain_file": "chain.pem"},
	    "registration_certificate_file": "wrprc.jwt",
	    "verifier_registration_certificate_file": "verifier-wrprc.jwt",
	    "request_encryption_key_file": "key.pem",
	    "credential_configurations": [{"id": "income", "scope": "income", "vct": "https://x.test/income", "valid_days": 365,
	      "source_url": "https://src.test/a", "status_list": "income",
	      "claims": [{"path": ["year"], "mandatory": true}], "display": [{"name": "Income", "locale": "en"}]}]}],
	  "profiles": [{"name": "eudi", "kind": "eudi", "wallet_provider_roots_file": "roots.pem",
	    "key_attestation_roots_file": "roots.pem", "wallet_status_roots_file": "roots.pem",
	    "key_storage": ["iso_18045_high"], "user_authentication": ["iso_18045_high"]}],
	  "disclosure_offers": [{"key": "income-2025", "provider": "tax", "credential_configuration_ids": ["income"], "parameters": {"jaar": "2025"}}],
	  "pid_trust_anchors": [{"name": "test-pid", "roots_file": "roots.pem"}],
	  "disclosure_ttl": "3m"
	}`
	path := filepath.Join(dir, "issuer.json")
	if err := os.WriteFile(path, []byte(file), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, file
}

// checkLoaded checks what Load made of the fixture of writeLoadFixture.
func checkLoaded(t *testing.T, loaded config.Loaded) {
	t.Helper()
	cfg := loaded.Issuer
	if loaded.SourceEndpoints["income"] != "https://src.test/a" {
		t.Fatalf("source endpoints %v", loaded.SourceEndpoints)
	}
	if len(cfg.Profiles) != 1 || cfg.Profiles[0].Kind != issuance.KindEUDI || len(cfg.Profiles[0].KeyAttestationProviders) != 1 ||
		len(cfg.Profiles[0].WalletStatusProviders) != 1 || cfg.Profiles[0].KeyStorage[0] != "iso_18045_high" {
		t.Fatalf("profiles %+v", cfg.Profiles)
	}
	if len(cfg.Providers) != 1 || cfg.Providers[0].Name != "tax" || string(cfg.Providers[0].RegistrationCertificate) != "wrprc" ||
		cfg.Providers[0].IssuerKey == nil || cfg.Providers[0].StatusKey == nil || cfg.Providers[0].AccessKey == nil ||
		cfg.Providers[0].RequestEncryptionKey == nil {
		t.Fatalf("providers %+v", cfg.Providers)
	}
	if len(cfg.Configurations) != 1 || cfg.Configurations[0].Provider != "tax" || cfg.Configurations[0].Scope != "income" || !cfg.Configurations[0].Claims[0].Mandatory {
		t.Fatalf("configurations %+v", cfg.Configurations)
	}
	if cfg.OfferTTL.String() != "15m0s" || cfg.BatchSize != 4 || cfg.DisclosureTTL.String() != "3m0s" {
		t.Fatalf("durations %v %v %d", cfg.OfferTTL, cfg.DisclosureTTL, cfg.BatchSize)
	}
	checkDisclosureLoaded(t, cfg)
}

func TestLoad(t *testing.T) {
	path, file := writeLoadFixture(t)
	loaded, err := config.Load(path, "https://issuer.test")
	if err != nil {
		t.Fatal(err)
	}
	checkLoaded(t, loaded)
	if loaded.Issuer.Configurations[0].PIDMetadata != nil {
		t.Fatal("PID metadata without pid_metadata")
	}

	t.Run("pid_metadata is loaded", func(t *testing.T) {
		with := strings.Replace(file, `"status_list": "income",`,
			`"status_list": "income", "pid_metadata": {"issuing_authority": "GBO Demo", "issuing_country": "NL"},`, 1)
		dir := t.TempDir()
		for _, name := range []string{"key.pem", "chain.pem", "roots.pem", "wrprc.jwt", "verifier-wrprc.jwt"} {
			raw, err := os.ReadFile(filepath.Join(filepath.Dir(path), name))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, name), raw, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(dir, "issuer.json"), []byte(with), 0o600); err != nil {
			t.Fatal(err)
		}
		loaded, err := config.Load(filepath.Join(dir, "issuer.json"), "https://issuer.test")
		if err != nil {
			t.Fatal(err)
		}
		if m := loaded.Issuer.Configurations[0].PIDMetadata; m == nil || *m != (issuance.PIDMetadata{IssuingAuthority: "GBO Demo", IssuingCountry: "NL"}) {
			t.Fatalf("PID metadata %+v", m)
		}
	})

	t.Run("an offer for an organisation is loaded", func(t *testing.T) {
		with := strings.NewReplacer(
			`"status_list": "income",`, `"status_list": "income", "subject": "organisation", "unbound": true,`,
			`"disclosure_ttl"`, `"ebwoid_trust_anchors": [{"name": "test-kvk", "roots_file": "roots.pem"}], "disclosure_ttl"`,
		).Replace(file)
		company := filepath.Join(filepath.Dir(path), "company.json")
		if err := os.WriteFile(company, []byte(with), 0o600); err != nil {
			t.Fatal(err)
		}
		loaded, err := config.Load(company, "https://issuer.test")
		if err != nil {
			t.Fatal(err)
		}
		cfg := loaded.Issuer
		if c := cfg.Configurations[0]; !c.Unbound || c.Subject != issuance.SubjectOrganisation {
			t.Errorf("configuration %+v", c)
		}
		if len(cfg.EBWOIDAnchors) != 1 || cfg.EBWOIDAnchors[0].Name != "test-kvk" || len(cfg.PIDAnchors) != 1 || cfg.PIDAnchors[0].Name != "test-pid" {
			t.Errorf("EBWOID anchors %+v, PID anchors %+v", cfg.EBWOIDAnchors, cfg.PIDAnchors)
		}
	})

	t.Run("central PID LoTE is exclusive and loaded without a fetch", func(t *testing.T) {
		central := strings.Replace(file, `"pid_trust_anchors": [{"name": "test-pid", "roots_file": "roots.pem"}]`, `"pid_trust_list": {"url":"https://trust.test/lote/PIDProviders.jwt","signer_root_file":"roots.pem"}`, 1)
		if central == file {
			t.Fatal("test did not replace static trust")
		}
		if err := os.WriteFile(path, []byte(central), 0o600); err != nil {
			t.Fatal(err)
		}
		loaded, err := config.Load(path, "https://issuer.test")
		if err != nil {
			t.Fatal(err)
		}
		if loaded.Issuer.PIDTrust == nil || len(loaded.Issuer.PIDAnchors) != 0 {
			t.Fatal("central trust not wired exclusively")
		}
		both := strings.Replace(central, `"pid_trust_list":`, `"pid_trust_anchors":[{"name":"old","roots_file":"roots.pem"}],"pid_trust_list":`, 1)
		if err := os.WriteFile(path, []byte(both), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := config.Load(path, "https://issuer.test"); err == nil {
			t.Fatal("static and central trust accepted together")
		}
	})

	// A key that does not belong to its certificate is refused.
	bad := strings.Replace(file, `"issuer": {"key_file": "key.pem", "chain_file": "chain.pem"}`,
		`"issuer": {"key_file": "key.pem", "chain_file": "other-chain.pem"}`, 1)
	if bad == file {
		t.Fatal("the test did not change the issuer chain")
	}
	if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Load(path, "https://issuer.test"); err == nil {
		t.Fatal("a mismatched key and certificate must be refused")
	}
}

// checkDisclosureLoaded checks the disclosure settings of TestLoad's file.
func checkDisclosureLoaded(t *testing.T, cfg issuance.Config) {
	t.Helper()
	if string(cfg.Providers[0].VerifierRegistrationCertificate) != "verifier-wrprc" {
		t.Fatalf("verifier registration certificate %q", cfg.Providers[0].VerifierRegistrationCertificate)
	}
	if len(cfg.DisclosureOffers) != 1 || cfg.DisclosureOffers[0].Key != "income-2025" || cfg.DisclosureOffers[0].Provider != "tax" ||
		cfg.DisclosureOffers[0].ConfigurationIDs[0] != "income" || cfg.DisclosureOffers[0].Parameters["jaar"] != "2025" {
		t.Fatalf("disclosure offers %+v", cfg.DisclosureOffers)
	}
	if len(cfg.PIDAnchors) != 1 || cfg.PIDAnchors[0].Name != "test-pid" {
		t.Fatalf("PID anchors %+v", cfg.PIDAnchors)
	}
}

// A profile may trust other wallet providers, each with its own key
// attestations; a root of two providers is refused.
func TestLoadOtherWalletProviders(t *testing.T) {
	dir := t.TempDir()
	root := testpki.NewRoot(t, "root")
	nlRoot := testpki.NewRoot(t, "nl wallet provider")
	key := root.Issue(t, testpki.Options{})
	der, err := x509.MarshalPKCS8PrivateKey(key.Key)
	if err != nil {
		t.Fatal(err)
	}
	for name, blk := range map[string]*pem.Block{
		"key.pem": {Type: "PRIVATE KEY", Bytes: der}, "chain.pem": {Type: "CERTIFICATE", Bytes: key.Cert.Raw},
		"roots.pem": {Type: "CERTIFICATE", Bytes: root.Cert.Raw}, "nl-roots.pem": {Type: "CERTIFICATE", Bytes: nlRoot.Cert.Raw},
	} {
		if err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(blk), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	file := func(primary, other, keyAttestation string) string {
		return `{"providers": [{"name": "tax",
		    "access": {"key_file": "key.pem", "chain_file": "chain.pem"}, "issuer": {"key_file": "key.pem", "chain_file": "chain.pem"},
		    "status": {"key_file": "key.pem", "chain_file": "chain.pem"},
		    "credential_configurations": [{"id": "income", "scope": "income", "vct": "https://x.test/income", "valid_days": 1,
		      "source_url": "https://src.test/a", "status_list": "income", "source_ca_file": "roots.pem"}]}],
		  "profiles": [{"name": "eudi", "kind": "eudi", "wallet_provider_roots_file": "` + primary + `",
		    "other_wallet_provider_roots_files": [` + other + `], "nl_wallet_provider_roots_files": [` + other + `], "key_attestation_roots_file": "` + keyAttestation + `"}]}`
	}
	path := filepath.Join(dir, "issuer.json")
	load := func(primary, other, keyAttestation string) (config.Loaded, error) {
		t.Helper()
		if err := os.WriteFile(path, []byte(file(primary, other, keyAttestation)), 0o600); err != nil {
			t.Fatal(err)
		}
		return config.Load(path, "https://issuer.test")
	}
	loaded, err := load("roots.pem", `"nl-roots.pem"`, "roots.pem")
	if err != nil {
		t.Fatal(err)
	}
	p := loaded.Issuer.Profiles[0]
	if len(p.WalletProviders) != 2 || len(p.KeyAttestationProviders) != 2 || p.WalletProviders[0].Name == p.WalletProviders[1].Name ||
		p.WalletProviders[0].Name != p.KeyAttestationProviders[0].Name || p.WalletProviders[1].Name != p.KeyAttestationProviders[1].Name {
		t.Fatalf("profile %+v", p)
	}
	if !slices.Equal(p.NLWalletProviders, []string{p.WalletProviders[1].Name}) {
		t.Fatalf("NL Wallet providers %v", p.NLWalletProviders)
	}
	if loaded.SourceRoots["income"] == nil {
		t.Fatal("the source CA of the configuration is not loaded")
	}
	// Tokens in the store name the provider: it keeps its name when another
	// provider is added in front of it.
	alone, err := load("nl-roots.pem", "", "nl-roots.pem")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := alone.Issuer.Profiles[0].WalletProviders[0].Name, p.WalletProviders[1].Name; got != want {
		t.Fatalf("the provider is %q alone and %q next to another", got, want)
	}
	for name, files := range map[string][2]string{
		"a wallet root":          {`"roots.pem"`, "roots.pem"},
		"a key attestation root": {`"nl-roots.pem"`, "nl-roots.pem"},
	} {
		if _, err := load("roots.pem", files[0], files[1]); err == nil || !strings.Contains(err.Error(), "already the root of another wallet provider") {
			t.Errorf("%s of two providers: %v", name, err)
		}
	}
}

// An mso_mdoc configuration is loaded with its format and doctype, and
// the provider with its Document Signer.
func TestLoadMDoc(t *testing.T) {
	path, file := writeLoadFixture(t)
	with := strings.Replace(file, `"request_encryption_key_file": "key.pem",`,
		`"request_encryption_key_file": "key.pem", "document_signer": {"key_file": "key.pem", "chain_file": "chain.pem"},`, 1)
	with = strings.Replace(with, `"credential_configurations": [`,
		`"credential_configurations": [{"id": "pid-mdoc", "format": "mso_mdoc", "doctype": "eu.europa.ec.eudi.pid.1", "scope": "pid-mdoc",
	      "valid_days": 365, "source_url": "https://src.test/a", "status_list": "pid-mdoc",
	      "claims": [{"path": ["eu.europa.ec.eudi.pid.1", "family_name"], "mandatory": true}], "display": [{"name": "PID", "locale": "en"}]},`, 1)
	mdocPath := filepath.Join(filepath.Dir(path), "mdoc.json")
	if err := os.WriteFile(mdocPath, []byte(with), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.Load(mdocPath, "https://issuer.test")
	if err != nil {
		t.Fatal(err)
	}
	p := loaded.Issuer.Providers[0]
	if p.DocumentSignerKey == nil || len(p.DocumentSignerChain) != 1 {
		t.Errorf("document signer %v, %d certificates", p.DocumentSignerKey, len(p.DocumentSignerChain))
	}
	c := loaded.Issuer.Configurations[0]
	if c.ID != "pid-mdoc" || c.Format != issuance.FormatMDoc || c.DocType != "eu.europa.ec.eudi.pid.1" || c.VCT != "" {
		t.Errorf("configuration %+v", c)
	}
	if loaded.Issuer.Configurations[1].Format != "" {
		t.Errorf("the SD-JWT configuration has format %q", loaded.Issuer.Configurations[1].Format)
	}
}
