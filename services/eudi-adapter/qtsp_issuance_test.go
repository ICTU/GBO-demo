package main

import (
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestProvisionQTSPCertificatesIncludesInternalTLS(t *testing.T) {
	root := t.TempDir()
	writeTestDevelopmentCAs(t, root, time.Now().UTC())
	handled, err := runQTSPIssuanceProvisionCommand([]string{
		"provision-qtsp-issuance-certificates",
		"--qtsp-oin=99999999900000001300",
		"--qtsp-name=GBO demo test QTSP",
		"--secrets-dir=" + root,
		"--tls-host=qtsp-reference",
	}, os.Stdout, os.Stderr)
	if !handled || err != nil {
		t.Fatalf("provision command: handled=%t err=%v", handled, err)
	}
	directory := filepath.Join(root, qtspCertificateSetID)
	if available, err := qtspMaterialAvailable(root); err != nil || !available {
		t.Fatalf("provisioned material: available=%t err=%v", available, err)
	}
	for _, name := range []string{"reader-key.der.b64", "reader-cert.der.b64"} {
		if fileExists(filepath.Join(directory, name)) {
			t.Errorf("%s was provisioned", name)
		}
	}
	tlsCert := loadCertificateArtifact(t, filepath.Join(directory, "tls-key.der.b64"), filepath.Join(directory, "tls-cert.der.b64"))
	if len(tlsCert.DNSNames) != 1 || tlsCert.DNSNames[0] != "qtsp-reference" {
		t.Fatalf("TLS DNS names = %v", tlsCert.DNSNames)
	}
	if !certificateHasEKU(tlsCert, serverAuthEKUOID) || !containsUsage(tlsCert.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
		t.Fatalf("TLS EKUs = %v/%v, want serverAuth", tlsCert.ExtKeyUsage, tlsCert.UnknownExtKeyUsage)
	}
	callbackPath := filepath.Join(directory, qtspCallbackPathFile)
	callbackBody, err := os.ReadFile(callbackPath)
	if err != nil {
		t.Fatal(err)
	}
	callbackToken, err := parseQTSPCallbackToken(string(callbackBody))
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(callbackPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("callback path mode = %v, want 0600", info.Mode().Perm())
	}
	if second, err := ensureQTSPCallbackToken(root); err != nil || second != callbackToken {
		t.Fatalf("callback token changed: second=%q err=%v", second, err)
	}
}

func containsUsage(usages []x509.ExtKeyUsage, want x509.ExtKeyUsage) bool {
	for _, usage := range usages {
		if usage == want {
			return true
		}
	}
	return false
}

func TestQTSPCallbackRequiresHTTPS(t *testing.T) {
	for _, value := range []string{"http://qtsp-reference:4443/attestations", "https://user@example.test/attestations", "not a URL"} {
		if err := validateQTSPCallbackURL(value); err == nil {
			t.Errorf("callback %q accepted", value)
		}
	}
	if err := validateQTSPCallbackURL("https://qtsp-reference:4443/attestations"); err != nil {
		t.Fatal(err)
	}
	if got, err := qtspCallbackURL("https://qtsp-reference:4443/attestations", "secret"); err != nil || got != "https://qtsp-reference:4443/attestations/secret" {
		t.Fatalf("secret callback URL = %q, err %v", got, err)
	}
}

func TestQTSPMaterialDetectsAbsentAndPartialSets(t *testing.T) {
	root := t.TempDir()
	available, err := qtspMaterialAvailable(root)
	if err != nil || available {
		t.Fatalf("absent material: available=%t err=%v", available, err)
	}
	directory := filepath.Join(root, qtspCertificateSetID)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "issuer-key.der.b64"), []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := qtspMaterialAvailable(root); err == nil {
		t.Fatal("partial material was accepted")
	}

	t.Run("reader files of an earlier version do not count", func(t *testing.T) {
		root := t.TempDir()
		directory := filepath.Join(root, qtspCertificateSetID)
		if err := os.MkdirAll(directory, 0o700); err != nil {
			t.Fatal(err)
		}
		write := func(names ...string) {
			for _, name := range names {
				if err := os.WriteFile(filepath.Join(directory, name), []byte("content"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
		}
		write("reader-key.der.b64", "reader-cert.der.b64", "issuer-key.der.b64", "issuer-cert.der.b64",
			"status-key.der.b64", "tls-key.der.b64", "tls-cert.der.b64", qtspCallbackPathFile)
		if _, err := qtspMaterialAvailable(root); err == nil {
			t.Fatal("a set without the status certificate was accepted")
		}
		write("status-cert.der.b64")
		if available, err := qtspMaterialAvailable(root); err != nil || !available {
			t.Fatalf("complete set: available=%t err=%v", available, err)
		}
	})
}
