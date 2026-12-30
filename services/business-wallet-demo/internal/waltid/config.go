package waltid

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// Config is what the wallet needs to know at start.
type Config struct {
	// PublicURL is the wallet's own address; Port is where it listens.
	PublicURL string
	Port      int
	// AttesterURL signs the Wallet Instance Attestation of the wallet, for a
	// public key it is sent.
	AttesterURL string
	// ReaderRoots are the PEM roots of the access certificates of the
	// parties that may ask the wallet for an attestation.
	ReaderRoots string
}

// WriteConfig writes the configuration files of the wallet to dir. HOCON,
// which the wallet reads, includes JSON.
func WriteConfig(dir string, c Config) error {
	files := map[string]any{
		"_features.conf": map[string]any{"enabledFeatures": []string{}, "disabledFeatures": []string{}},
		// Without login: only what shares the wallet's network reaches it.
		"web.conf": map[string]any{"webHost": "127.0.0.1", "webPort": c.Port},
		// The issuer is on a private network or on localhost in a local demo.
		"network-fetch-guard.conf": map[string]any{"allowLoopback": true, "allowPrivateNetworks": true, "trustedHostSuffixes": []string{}},
		"wallet-service.conf": map[string]any{
			"publicBaseUrl": c.PublicURL,
			"attestationConfig": map[string]any{
				"attesterUrl": c.AttesterURL,
				"requestBody": map[string]any{"jwk": "{{public_jwk}}"},
			},
			"clientIdTrust": map[string]any{"x509TrustAnchors": []string{c.ReaderRoots}},
		},
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for name, content := range files {
		body, err := json.MarshalIndent(content, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, name), append(body, '\n'), 0o644); err != nil {
			return err
		}
	}
	return nil
}
