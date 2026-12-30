package waltid_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"gbo-demo/business-wallet-demo/internal/demo"
	"gbo-demo/business-wallet-demo/internal/waltid"
)

// wallet answers as wallet-api2 1.3.3 does.
func wallet(t *testing.T, answers map[string]string, seen map[string]map[string]any) waltid.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer, ok := answers[r.Method+" "+r.URL.Path]
		if !ok {
			http.Error(w, "unknown", http.StatusInternalServerError)
			return
		}
		if r.Method == http.MethodPost {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			seen[r.URL.Path] = body
		}
		_, _ = w.Write([]byte(answer))
	}))
	t.Cleanup(srv.Close)
	return waltid.Client{Base: srv.URL, HTTP: srv.Client()}
}

func TestTheWalletHoldsTheKeyTheEBWOIDIsBoundTo(t *testing.T) {
	seen := map[string]map[string]any{}
	c := wallet(t, map[string]string{"POST /wallet": `{"walletId":"w1"}`, "POST /wallet/w1/keys/import": `{}`}, seen)
	id, public, err := c.Create(t.Context())
	if err != nil || id != "w1" || !public.IsPublic() {
		t.Fatalf("%q %+v %v", id, public, err)
	}
	raw, _ := json.Marshal(public)
	var want map[string]any
	_ = json.Unmarshal(raw, &want)
	imported := seen["/wallet/w1/keys/import"]["key"].(map[string]any)["jwk"].(map[string]any)
	if imported["d"] == nil || imported["x"] != want["x"] || imported["y"] != want["y"] {
		t.Error("the imported key is not the private half of the returned one")
	}
}

func TestARefusalIsNotAnOutage(t *testing.T) {
	const present = "POST /wallet/w1/credentials/present"
	for name, tc := range map[string]struct {
		answers  map[string]string
		redirect string
		refused  bool
	}{
		"accepted":                     {map[string]string{present: `{"transmission_success":true,"verifier_response":{"redirect_uri":"https://issuer.example/card"},"redirect_to":"https://issuer.example/card"}`}, "https://issuer.example/card", false},
		"refused by the issuer":        {map[string]string{present: `{"transmission_success":false,"verifier_response":{"error":"invalid_request","error_description":"revoked"}}`}, "", true},
		"the source is not reachable":  {map[string]string{present: `{"transmission_success":false,"verifier_response":{"error":"server_error"}}`}, "", false},
		"a page to go to is not given": {map[string]string{present: `{"transmission_success":true}`}, "", false},
		"the wallet fails":             {nil, "", false},
	} {
		page, err := wallet(t, tc.answers, map[string]map[string]any{}).Present(t.Context(), "w1", "openid4vp://x")
		if page != tc.redirect || (err == nil) != (tc.redirect != "") || errors.Is(err, demo.ErrRefused) != tc.refused {
			t.Errorf("%s: %q %v", name, page, err)
		}
	}
}

func TestReceivingNothingIsAnError(t *testing.T) {
	for answer, ok := range map[string]bool{`{"credentialIds":["c1"]}`: true, `{"credentialIds":[]}`: false} {
		c := wallet(t, map[string]string{"POST /wallet/w1/credentials/receive": answer}, map[string]map[string]any{})
		if err := c.Receive(t.Context(), "w1", "openid-credential-offer://x"); (err == nil) != ok {
			t.Errorf("%s: %v", answer, err)
		}
	}
}

func TestCardsShowWhetherAnAttestationIsBoundToTheWallet(t *testing.T) {
	c := wallet(t, map[string]string{
		"GET /wallet/w1/credentials":        `[{"id":"vat","addedAt":"2026-12-28T10:01:00Z"},{"id":"ebwoid","addedAt":"2026-12-28T10:00:00Z"}]`,
		"GET /wallet/w1/credentials/vat":    `{"credential":{"credentialData":{"vct":"https://a.example/vat"},"disclosures":[{"name":"vat_id","value":"NL1"},{"name":"cross_border","value":true}]}}`,
		"GET /wallet/w1/credentials/ebwoid": `{"credential":{"credentialData":{"vct":"uri:eu.ebw.oid.1","cnf":{}},"disclosures":[{"name":"id","value":"NLNHR.00000001"}]}}`,
	}, nil)
	cards, err := c.Cards(t.Context(), "w1")
	if err != nil || len(cards) != 2 {
		t.Fatalf("%+v %v", cards, err)
	}
	if e, v := cards[0], cards[1]; e.Type != "uri:eu.ebw.oid.1" || !e.Bound || v.Type != "https://a.example/vat" || v.Bound ||
		len(v.Claims) != 2 || v.Claims[0] != (demo.Claim{Name: "cross_border", Value: "true"}) {
		t.Errorf("%+v", cards)
	}
}

// What goes wrong is logged; the wallet's answer may quote the offer.
func TestAnErrorDoesNotHoldTheOffer(t *testing.T) {
	const code = "secret-code"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "cannot redeem "+code, http.StatusBadRequest)
	}))
	defer srv.Close()
	err := waltid.Client{Base: srv.URL, HTTP: srv.Client()}.Receive(t.Context(), "w1", "openid-credential-offer://"+code)
	if err == nil || strings.Contains(err.Error(), code) || !strings.Contains(err.Error(), "400") {
		t.Errorf("%v", err)
	}
}
