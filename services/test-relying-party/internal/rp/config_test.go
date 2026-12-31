package rp

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gbo-demo/oid4vc-kit/testpki"
)

// A credential is an SD-JWT VC with a vct or an mdoc with a doctype, whose
// claims are [namespace, element] paths.
func TestCredentialType(t *testing.T) {
	ns := "eu.europa.ec.eudi.pid.1"
	for name, tc := range map[string]struct {
		c  Credential
		ok bool
	}{
		"an SD-JWT VC":                      {Credential{VCT: "urn:x", Claims: [][]string{{"a", "b"}}}, true},
		"an SD-JWT VC with its format":      {Credential{Format: "dc+sd-jwt", VCT: "urn:x", Claims: [][]string{{"a"}}}, true},
		"an mdoc":                           {Credential{Format: "mso_mdoc", DocType: ns, Claims: [][]string{{ns, "a"}}}, true},
		"an SD-JWT VC without a vct":        {Credential{Claims: [][]string{{"a"}}}, false},
		"an SD-JWT VC with a doctype":       {Credential{VCT: "urn:x", DocType: ns, Claims: [][]string{{"a"}}}, false},
		"an mdoc without a doctype":         {Credential{Format: "mso_mdoc", Claims: [][]string{{ns, "a"}}}, false},
		"an mdoc with a vct":                {Credential{Format: "mso_mdoc", DocType: ns, VCT: "urn:x", Claims: [][]string{{ns, "a"}}}, false},
		"an mdoc element without namespace": {Credential{Format: "mso_mdoc", DocType: ns, Claims: [][]string{{"a"}}}, false},
		"an empty path":                     {Credential{VCT: "urn:x", Claims: [][]string{{}}}, false},
		"another format":                    {Credential{Format: "jwt_vc_json", VCT: "urn:x", Claims: [][]string{{"a"}}}, false},
	} {
		if err := tc.c.validate(); (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Load reads the credentials of both formats and refuses a configuration
// with a credential of neither.
func TestLoadCredentials(t *testing.T) {
	dir := t.TempDir()
	wrpac := testpki.NewRoot(t, "reader root").Issue(t, testpki.Options{Subject: testpki.OrganizationSubject("rp-a", "Test party a", "NTRNL-99991500")})
	keyDER, err := x509.MarshalECPrivateKey(wrpac.Key)
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, blocks ...*pem.Block) {
		var out []byte
		for _, b := range blocks {
			out = append(out, pem.EncodeToMemory(b)...)
		}
		if err := os.WriteFile(filepath.Join(dir, name), out, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("key.pem", &pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	write("chain.pem", &pem.Block{Type: "CERTIFICATE", Bytes: wrpac.Cert.Raw})
	write("roots.pem", &pem.Block{Type: "CERTIFICATE", Bytes: testpki.NewRoot(t, "issuer root").Cert.Raw})
	if err := os.WriteFile(filepath.Join(dir, "wrprc.jwt"), []byte("x.y.z"), 0o600); err != nil {
		t.Fatal(err)
	}
	ns := "eu.europa.ec.eudi.pid.1"
	load := func(c Credential) (Config, error) {
		raw, err := json.Marshal(File{PublicURL: "https://rp.test", Credentials: []Credential{c},
			RelyingParties: []PartyFile{{ID: "a", Name: "A", KeyFile: "key.pem", ChainFile: "chain.pem", RegistrationCertificateFile: "wrprc.jwt"}},
			IssuerAnchors:  []AnchorsFile{{Name: "issuers", CertificatesFile: "roots.pem"}}})
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "config.json")
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return Load(path)
	}
	cfg, err := load(Credential{ID: "pid-mdoc", Name: "PID", Format: "mso_mdoc", DocType: ns, Claims: [][]string{{ns, "family_name"}},
		ClaimNames: map[string]string{ns + ".family_name": "Achternaam"}})
	if err != nil || len(cfg.Credentials) != 1 || !cfg.Credentials[0].IsMDoc() || cfg.Credentials[0].DocType != ns {
		t.Fatalf("an mdoc: %+v %v", cfg.Credentials, err)
	}
	if got := cfg.Credentials[0].ClaimNames[ns+".family_name"]; got != "Achternaam" {
		t.Errorf("claim name %q", got)
	}
	if raw, err := json.Marshal(cfg.Credentials[0]); err != nil || !strings.Contains(string(raw), `"claim_names":{`) {
		t.Errorf("the catalog has no claim_names, which the portal reads: %s %v", raw, err)
	}
	// A configuration from before the claim names.
	if cfg, err := load(Credential{ID: "income", Name: "Income", VCT: "urn:income", Claims: [][]string{{"year"}}}); err != nil || cfg.Credentials[0].ClaimNames != nil {
		t.Errorf("without claim names: %+v %v", cfg.Credentials, err)
	}
	if _, err := load(Credential{ID: "pid-mdoc", Name: "PID", Format: "mso_mdoc", Claims: [][]string{{ns, "family_name"}}}); err == nil {
		t.Error("an mdoc without a doctype must be refused")
	}
}
