package main

import (
	"strings"
	"testing"
)

func TestTheConsentClientIDMustBeAPeerID(t *testing.T) {
	t.Setenv("CONSENT_REDIRECT_URI", "http://localhost:9001/return")
	t.Setenv("CONSENT_PORTAL_URL", "http://localhost:9002")
	t.Setenv("CONSENT_AUTHORIZATION_URL", "http://hv-outway:8080/consent-authorization")

	for _, tc := range []struct {
		name string
		id   string
		ok   bool
	}{
		{name: "digits", id: "99999999900000000300", ok: true},
		{name: "HypotheekBV", id: "0000009950HYPBV00000", ok: true},
		{name: "Installatie Register", id: "0000009968GBOIR00000", ok: true},
		{name: "mixed case", id: "0000009950HypBv00000", ok: true},
		{name: "too short", id: strings.Repeat("0", 19)},
		{name: "too long", id: strings.Repeat("0", 21)},
		{name: "space", id: "0000009950HYPBV0000 "},
		{name: "punctuation", id: "0000009950HYPBV0000;"},
		{name: "newline", id: "0000009950HYPBV0000\n"},
		{name: "non-ASCII", id: "0000009950HYPBV000é"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("CONSENT_CLIENT_ID", tc.id)
			cfg, err := loadConfig()
			if (err == nil) != tc.ok {
				t.Fatalf("CONSENT_CLIENT_ID %q: err = %v, want accepted = %v", tc.id, err, tc.ok)
			}
			if tc.ok && cfg.ConsentClientID != tc.id {
				t.Errorf("CONSENT_CLIENT_ID = %q, want exact peer ID %q", cfg.ConsentClientID, tc.id)
			}
		})
	}
}

func TestEmptyConsentClientIDDisablesConsentFlow(t *testing.T) {
	t.Setenv("CONSENT_CLIENT_ID", "")

	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if consentFlow(cfg) != nil {
		t.Fatal("consent flow is enabled without a client ID")
	}
}
