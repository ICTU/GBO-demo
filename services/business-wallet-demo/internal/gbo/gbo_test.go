package gbo_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"gbo-demo/business-wallet-demo/internal/demo"
	"gbo-demo/business-wallet-demo/internal/gbo"
)

func serve(t *testing.T, pages map[string]string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := pages[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestOnlyOffersToACompanyWithALinkAreShown(t *testing.T) {
	adapter := serve(t, map[string]string{"/eudi-offers.json": `[
		{"key":"income","source_id":"tax","label":"Income"},
		{"key":"vat","source_id":"tax","subject":"organisation","label":"VAT number","attestation_type":"https://a.example/vat"},
		{"key":"vat","source_id":"other","subject":"organisation","label":"Not at the issuer"}]`})
	issuer := serve(t, map[string]string{"/disclosure-offers": `[
		{"provider":"tax","key":"income","profiles":{"eudi":{"link":"openid4vp://income"}}},
		{"provider":"tax","key":"vat","profiles":{"eudi":{"link":"openid4vp://vat"}}}]`})
	offers, err := gbo.Client{Adapter: adapter, Issuer: issuer, HTTP: http.DefaultClient}.Offers(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	want := demo.Offer{Key: "vat", Type: "https://a.example/vat", Label: "VAT number", Source: "tax", Link: "openid4vp://vat"}
	if len(offers) != 1 || offers[0] != want {
		t.Errorf("%+v, want %+v", offers, want)
	}
}

// What goes wrong is logged; the address of the page is for the wallet only.
func TestAnErrorDoesNotNameThePageOfAnAttestation(t *testing.T) {
	const code = "secret-code"
	stopped := httptest.NewServer(http.NotFoundHandler())
	issuer := stopped.URL
	stopped.Close()
	c := gbo.Client{Issuer: issuer, HTTP: http.DefaultClient}
	for _, page := range []string{issuer + "/vp/vat/card/" + code, issuer + "/vp/vat/card/" + code + "%zz", "http://[" + code} {
		if _, err := c.CardOffer(t.Context(), page); err == nil || strings.Contains(err.Error(), code) {
			t.Errorf("%v", err)
		}
	}
}

func TestTheOfferIsReadFromTheIssuersPage(t *testing.T) {
	issuer := serve(t, map[string]string{
		"/card":    `<a class="b" href="openid-credential-offer://?credential_offer=%7B%7D&amp;x=1">Kaart ophalen</a>`,
		"/no-data": "geen gegevens", "/other": "<p>nothing</p>",
	})
	c := gbo.Client{Issuer: issuer, HTTP: http.DefaultClient}
	if link, err := c.CardOffer(t.Context(), issuer+"/card"); err != nil || link != "openid-credential-offer://?credential_offer=%7B%7D&x=1" {
		t.Errorf("%q %v", link, err)
	}
	if _, err := c.CardOffer(t.Context(), issuer+"/tax/eudi/vp/vat/no-data"); !errors.Is(err, demo.ErrNoData) {
		t.Errorf("no data: %v", err)
	}
	elsewhere := serve(t, map[string]string{"/card": `<a href="openid-credential-offer://x">x</a>`})
	for _, page := range []string{issuer + "/other", issuer + "/missing", elsewhere + "/card", ""} {
		if link, err := c.CardOffer(t.Context(), page); err == nil || errors.Is(err, demo.ErrNoData) {
			t.Errorf("%s: %q %v", page, link, err)
		}
	}
}
