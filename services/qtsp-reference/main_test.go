package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"gbo-demo/qtsp-reference/internal/issuance"
	"gbo-demo/qtsp-reference/internal/web"
)

func TestQTSPProductStateConfiguration(t *testing.T) {
	t.Setenv("QTSP_BRP_ENDPOINT", "")
	t.Setenv("QTSP_ENABLE_U_ENDPOINT", "")
	for _, tt := range []struct {
		setting string
		listed  bool
		wantErr bool
	}{
		{setting: "", listed: true},
		{setting: "standplaatsvergunning=enabled", listed: true},
		{setting: "standplaatsvergunning=disabled, address=enabled"},
		{setting: "standplaatsvergunning=off", wantErr: true},
		{setting: "standplaatsvergunning", wantErr: true},
		{setting: "unknown=disabled", wantErr: true},
		{setting: "address=enabled,address=disabled", wantErr: true},
	} {
		t.Run(tt.setting, func(t *testing.T) {
			t.Setenv("QTSP_PRODUCT_STATES", tt.setting)
			opts, err := verificationOptions()
			if tt.wantErr {
				if err == nil {
					t.Fatal("invalid setting accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			h := web.NewHandlerWithIssuance(nil, web.DemoAttributes, "https://qtsp.test", nil, nil, nil, opts...)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/attributes", nil))
			if got := strings.Contains(rec.Body.String(), "market_stall_permit"); rec.Code != http.StatusOK || got != tt.listed {
				t.Errorf("HTTP %d, market stall permit listed = %v, want HTTP 200, listed = %v", rec.Code, got, tt.listed)
			}
		})
	}
}

func TestMissingIssuanceCertificatesDisableOnlyWalletIssuance(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	t.Setenv("QTSP_ISSUANCE_TLS_KEY_FILE", filepath.Join(missing, "tls-key.der.b64"))
	t.Setenv("QTSP_ISSUANCE_TLS_CERT_FILE", filepath.Join(missing, "tls-cert.der.b64"))
	t.Setenv("QTSP_ISSUANCE_CALLBACK_PATH_FILE", filepath.Join(missing, "callback-path"))
	server, issuer, err := optionalIssuanceServer(issuance.NewStore(nil), &web.Issuer{OffersURL: "http://issuer.example/offers"})
	if err != nil || server != nil || issuer != nil {
		t.Fatalf("optional issuance = server %v issuer %v err %v, want disabled without error", server, issuer, err)
	}
}
