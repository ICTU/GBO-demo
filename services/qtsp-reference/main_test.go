package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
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
			h := web.NewHandlerWithIssuance(nil, web.DemoAttributes, "https://qtsp.test", nil, nil, "", nil, opts...)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/attributes", nil))
			if got := strings.Contains(rec.Body.String(), "market_stall_permit"); rec.Code != http.StatusOK || got != tt.listed {
				t.Errorf("HTTP %d, market stall permit listed = %v, want HTTP 200, listed = %v", rec.Code, got, tt.listed)
			}
		})
	}
}

func TestWalletIssuanceLink(t *testing.T) {
	link, err := walletIssuanceLink("https://issuance.example", "https://wallet.example/disclosure_based_issuance")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	query := parsed.Query()
	if got, want := query.Get("request_uri"), "https://issuance.example/disclosure/qtsp-attestation/request_uri?session_type=cross_device"; got != want {
		t.Errorf("request_uri = %q, want %q", got, want)
	}
	if got := query.Get("request_uri_method"); got != "post" {
		t.Errorf("request_uri_method = %q", got)
	}
	if got := query.Get("client_id"); got != "x509_san_dns:issuance.example" {
		t.Errorf("client_id = %q", got)
	}
}

func TestMissingIssuanceCertificatesDisableOnlyWalletIssuance(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	t.Setenv("QTSP_ISSUANCE_TLS_KEY_FILE", filepath.Join(missing, "tls-key.der.b64"))
	t.Setenv("QTSP_ISSUANCE_TLS_CERT_FILE", filepath.Join(missing, "tls-cert.der.b64"))
	t.Setenv("QTSP_ISSUANCE_CALLBACK_PATH_FILE", filepath.Join(missing, "callback-path"))
	server, link, issuer, err := optionalIssuanceServer(issuance.NewStore(nil), "https://wallet.example/issue", &web.Issuer{OffersURL: "http://issuer.example/offers"})
	if err != nil || server != nil || link != "" || issuer != nil {
		t.Fatalf("optional issuance = server %v link %q issuer %v err %v, want disabled without error", server, link, issuer, err)
	}
}

func TestWalletIssuanceLinkRequiresPublicHTTPS(t *testing.T) {
	for _, value := range []string{"http://issuance.example", "https://issuance.example/path", "not a URL"} {
		if _, err := walletIssuanceLink(value, "https://wallet.example/issue"); err == nil {
			t.Errorf("EUDI_PUBLIC_URL %q accepted", value)
		}
	}
	for _, value := range []string{"http://wallet.example/issue", "https://user@wallet.example/issue", "https://wallet.example/issue?mode=test"} {
		if _, err := walletIssuanceLink("https://issuance.example", value); err == nil {
			t.Errorf("EUDI_UL_BASE %q accepted", value)
		}
	}
}
