package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"gbo-demo/qtsp-reference/internal/login"
)

// address is the address product's form, filled with Frouke Jansen's address.
func address() url.Values {
	return url.Values{
		"product":                {"address"},
		"f-address-street":       {"Coolsingel"},
		"f-address-house_number": {"12 B"},
		"f-address-postal_code":  {"3011 AD"},
		"f-address-city":         {"Rotterdam"},
		"f-address-country":      {"NL"},
	}
}

func loggedInEnv(t *testing.T, opts ...Option) (loginEnv, *http.Client) {
	t.Helper()
	e := newLoginEnv(t, nil, opts...)
	c := browser()
	e.do(t, c, http.MethodPost, "/login/mock", url.Values{"family_name": {"Jansen"}, "given_name": {"Frouke"}, "birthdate": {"2000-03-24"}, "nationalities": {"NL, BE"}})
	return e, c
}

// P1: the request page offers products, no choice between verify and
// retrieve, and no JSON fields.
func TestRequestPageOffersProducts(t *testing.T) {
	e, c := loggedInEnv(t)
	resp, page := e.do(t, c, http.MethodGet, "/", nil)
	for _, want := range []string{
		"Wat wilt u laten verifiëren?",
		`<input type="radio" name="product" value="address" checked>`,
		`<input type="radio" name="product" value="standplaatsvergunning">`,
		`<input type="file" id="file-standplaatsvergunning" name="document" form="upload-standplaatsvergunning"`,
		`<form method="post" action="/start" novalidate>`,
		`<form id="upload-standplaatsvergunning" method="post" action="/upload/standplaatsvergunning" enctype="multipart/form-data"`,
		`name="f-address-street" value=""`,
		`data-example-for="f-address-street" value="Coolsingel"`,
		"fictieve voorbeelden, niet opgehaald bij de bron",
	} {
		if resp.StatusCode != http.StatusOK || !strings.Contains(page, want) {
			t.Errorf("request page lacks %q", want)
		}
	}
	// The permit's fields appear only after its document is uploaded.
	for _, unwanted := range []string{`name="operation"`, "Ophalen", "<textarea", "Familienaam", `name="f-standplaatsvergunning-permit_number"`, "Binnenkort"} {
		if strings.Contains(page, unwanted) {
			t.Errorf("request page still has %q", unwanted)
		}
	}
}

// P2: the address product becomes a verification of the address attribute,
// its value composed from the fields.
func TestAddressProductComposesTheValue(t *testing.T) {
	request, _, ok := readProduct(DemoProducts, address(), nil)
	if !ok || len(request.Attributes) != 1 || request.Attributes[0].Identifier != "https://gbo.example/attributes/address/1" {
		t.Fatalf("readProduct = %+v, %v", request, ok)
	}
	attr := request.Attributes[0]
	var got map[string]string
	if err := json.Unmarshal(attr.Value, &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"street": "Coolsingel", "house_number": "12 B", "postal_code": "3011 AD", "city": "Rotterdam", "country": "NL"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	if len(got) != len(want) {
		t.Errorf("value %s has other keys", attr.Value)
	}
}

// P3: an empty required field keeps the page open with a message at the field
// and the typed values.
func TestAddressWithAnEmptyRequiredField(t *testing.T) {
	for _, field := range []string{"street", "house_number", "postal_code", "city", "country"} {
		t.Run(field, func(t *testing.T) {
			e, c := loggedInEnv(t)
			form := address()
			form.Set("f-address-"+field, " ")
			id := "f-address-" + field
			keptID := "f-address-city"
			if field == "city" {
				keptID = "f-address-street"
			}
			form.Set(keptID, "Handmatig ingevuld")
			kept := `name="` + keptID + `" value="Handmatig ingevuld"`
			resp, page := e.do(t, c, http.MethodPost, "/start", form)
			for _, want := range []string{"Controleer het formulier", `href="#` + id + `"`, `id="m-` + id + `"`, `aria-invalid="true"`, kept} {
				if resp.StatusCode != http.StatusBadRequest || !strings.Contains(page, want) {
					t.Errorf("status %d, page lacks %q", resp.StatusCode, want)
				}
			}
		})
	}
}

// P4 and P5: no product, or one that is not available, keeps the page open
// with a message; nothing is started.
func TestProductRefusals(t *testing.T) {
	for name, tc := range map[string]struct {
		product, want string
	}{
		"P4 no product":      {"", msgNoProduct},
		"P5 unknown product": {"shoe_size", msgUnknownProduct},
	} {
		t.Run(name, func(t *testing.T) {
			e, c := loggedInEnv(t)
			form := address()
			form.Set("product", tc.product)
			resp, page := e.do(t, c, http.MethodPost, "/start", form)
			if resp.StatusCode != http.StatusBadRequest || !strings.Contains(page, tc.want) || !strings.Contains(page, `action="/start"`) {
				t.Errorf("status %d, page lacks %q", resp.StatusCode, tc.want)
			}
			if resp.Header.Get("Location") != "" {
				t.Errorf("redirected to %s", resp.Header.Get("Location"))
			}
		})
	}
}

// P5: a product without an attribute is shown but cannot be requested.
func TestUnavailableProduct(t *testing.T) {
	products := append(DemoProducts, Product{ID: "visvergunning", Label: "Visvergunning"})
	_, f, ok := readProduct(products, url.Values{"product": {"visvergunning"}}, nil)
	if ok || len(f.Summary) != 1 || f.Summary[0].Message != msgProductUnavailable {
		t.Fatalf("readProduct = %v, %+v; want %q", ok, f.Summary, msgProductUnavailable)
	}
}

// P7: the result page shows the address as submitted, the outcome in words,
// and the seal check.
func TestResultPageShowsTheAddress(t *testing.T) {
	for _, result := range []string{"Match", "MatchWithVariation", "NoMatch", "Unknown"} {
		rec := httptest.NewRecorder()
		render(rec, http.StatusOK, resultPage, resultView{outcome: outcome{
			Status: statusDone, Operation: "verify", Source: "Basisregistratie Personen (mock)", Seal: &sealView{Valid: true, Signer: "CN=ASIP seal"},
			Results: []row{{Identifier: "https://gbo.example/attributes/address/1", Label: "Adres", Result: result,
				Submitted: json.RawMessage(`{"street":"Coolsingel","house_number":"12 B","postal_code":"3011 AD","city":"Rotterdam","country":"NL"}`)}},
		}})
		page := rec.Body.String()
		for _, want := range []string{"Coolsingel 12 B, 3011 AD Rotterdam, NL", ">" + result + "</span>", "Zegel geldig"} {
			if !strings.Contains(page, want) {
				t.Errorf("%s: result page lacks %q", result, want)
			}
		}
	}
}

// A valid seal is a technical detail, folded away under "Technische details";
// an invalid seal stays in view, because the result is then not accepted.
func TestSealCheckIsATechnicalDetail(t *testing.T) {
	page := func(s *sealView) string {
		rec := httptest.NewRecorder()
		render(rec, http.StatusOK, resultPage, resultView{outcome: outcome{Status: statusDone, Operation: "verify", Seal: s}})
		return rec.Body.String()
	}
	valid := page(&sealView{Valid: true, Signer: "CN=ASIP seal,O=GBO demo", Organization: "GBO demo"})
	details := strings.Index(valid, `<details class="qp-card qp-details">`)
	if details < 0 || !strings.Contains(valid, "<summary>Technische details</summary>") || strings.Index(valid, "Zegel geldig.") < details ||
		!strings.Contains(valid, "verzegeld door GBO demo") {
		t.Errorf("valid seal not folded under Technische details:\n%s", valid)
	}
	invalid := page(&sealView{Error: "the seal does not verify over the response body"})
	if strings.Contains(invalid, "<details") || !strings.Contains(invalid, "Zegel ongeldig") {
		t.Errorf("invalid seal not in view:\n%s", invalid)
	}
}

func TestEnableUVerificationProducts(t *testing.T) {
	h := newHandler(nil, DemoAttributes, "https://qtsp.test", nil)
	const brp = "https://asip.test/brp/authsrc-api"
	const enableU = "https://asip.test/enable-u/authsrc-api"
	WithVerificationEndpoints(brp, enableU)(h)
	original, _, ok := readProduct(h.products, address(), nil)
	if !ok || original.Endpoint != brp {
		t.Fatalf("default verification = %+v, %v; want BRP", original, ok)
	}
	// The permit is no BRP product: it keeps discovery by attribute
	// (ICTU/GBO-demo#797).
	permit, _, ok := readProduct(h.products, permitForm(nil), map[string]bool{"standplaatsvergunning": true})
	if !ok || permit.Endpoint != "" {
		t.Fatalf("permit verification = %+v, %v; want no pinned endpoint", permit, ok)
	}
	form := url.Values{"product": {"address-enable-u"}}
	for k, v := range address() {
		if strings.HasPrefix(k, "f-address-") {
			form["f-address-enable-u-"+strings.TrimPrefix(k, "f-address-")] = v
		}
	}
	request, _, ok := readProduct(h.products, form, nil)
	if !ok || request.Endpoint != enableU || len(request.Attributes) != 1 || request.Attributes[0].Identifier != DemoAttributes[4].Identifier {
		t.Fatalf("Enable-U address = %+v, %v", request, ok)
	}

	who := login.Identity{FamilyName: "Jansen", GivenName: "Frouke", Birthdate: "2000-03-24", Nationalities: []string{"NL"}}
	rec := httptest.NewRecorder()
	h.renderForm(rec, http.StatusOK, defaultForm(h.products, nil), &who)
	page := rec.Body.String()
	for _, want := range []string{
		"Adres verifiëren (Enable-U)", "Persoonsgegevens verifiëren (Enable-U)",
		"f-person-enable-u-family_name", "f-person-enable-u-given_name",
		"f-person-enable-u-birth_date", "f-person-enable-u-nationalities",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	form = url.Values{
		"product":                         {"person-enable-u"},
		"f-person-enable-u-family_name":   {"Andere naam"},
		"f-person-enable-u-given_name":    {"Eva"},
		"f-person-enable-u-birth_date":    {"2002-04-04"},
		"f-person-enable-u-nationalities": {"be, nl"},
	}
	request, _, ok = readProduct(h.products, form, nil)
	if !ok || request.Endpoint != enableU || len(request.Attributes) != 4 {
		t.Fatalf("Enable-U personal data = %+v, %v", request, ok)
	}
	want := map[string]string{
		familyNameAttribute:  "{\"family_name\":\"Andere naam\"}",
		givenNameAttribute:   "{\"given_name\":\"Eva\"}",
		birthDateAttribute:   "{\"birth_date\":\"2002-04-04\"}",
		nationalityAttribute: "{\"nationalities\":[\"BE\",\"NL\"]}",
	}
	for _, attr := range request.Attributes {
		if string(attr.Value) != want[attr.Identifier] {
			t.Errorf("%s = %s, want %s", attr.Identifier, attr.Value, want[attr.Identifier])
		}
	}
	for _, bad := range []string{"", "3100-02-31"} {
		form.Set("f-person-enable-u-birth_date", bad)
		if _, f, ok := readProduct(h.products, form, nil); ok || len(f.Summary) == 0 {
			t.Errorf("invalid posted date %q accepted", bad)
		}
	}
}

func TestVerificationExamplesAreNotPrefilled(t *testing.T) {
	h := newHandler(nil, DemoAttributes, "https://qtsp.test", nil)
	WithVerificationEndpoints("https://asip.test/brp/authsrc-api", "https://asip.test/enable-u/authsrc-api")(h)

	examples := map[string]map[string]string{
		"address": {
			"street": "Coolsingel", "house_number": "12 B", "postal_code": "3011 AD", "city": "Rotterdam", "country": "NL",
		},
		enableUAddressProduct: {
			"street": "Groenewoudsedijk", "house_number": "51", "postal_code": "3528BG", "city": "Utrecht", "country": "NL",
		},
		enableUPersonalProduct: {
			"family_name": "Jansen", "given_name": "Frouke", "birth_date": "2000-03-24", "nationalities": "NL",
		},
		"standplaatsvergunning": permitExamples,
	}
	for _, means := range []string{login.MeansMock, login.MeansWallet, login.MeansEUDIWallet} {
		t.Run(means, func(t *testing.T) {
			who := login.Identity{
				FamilyName: "Andere naam", GivenName: "Eva", Birthdate: "2002-04-04",
				Nationalities: []string{"BE"}, Means: means,
			}
			f := defaultForm(h.products, map[string]bool{"standplaatsvergunning": true})
			rec := httptest.NewRecorder()
			h.renderForm(rec, http.StatusOK, f, &who)
			page := rec.Body.String()
			for product, fields := range examples {
				for name, example := range fields {
					id := fieldID(product, name)
					for _, want := range []string{
						`<label for="` + id + `"`,
						`<button type="button" class="qp-example" data-example-for="` + id + `" value="` + example + `"`,
						`<input type="text" id="` + id + `" name="` + id + `" value=""`,
					} {
						if !strings.Contains(page, want) {
							t.Errorf("page lacks %q", want)
						}
					}
				}
			}
		})
	}
}

func TestProductStates(t *testing.T) {
	setup := func(t *testing.T, states map[string]bool) (loginEnv, *http.Client) {
		t.Helper()
		opt, err := WithProductStates(states)
		if err != nil {
			t.Fatal(err)
		}
		return loggedInEnv(t, WithVerificationEndpoints("https://asip.test/brp/authsrc-api",
			"https://asip.test/enable-u/authsrc-api"), opt)
	}
	t.Run("disabling a source-specific product does not disable shared attributes", func(t *testing.T) {
		e, c := setup(t, map[string]bool{"address": false, "address-enable-u": true, "person-enable-u": false})
		resp, page := e.do(t, c, http.MethodGet, "/", nil)
		lacks(t, resp, page, http.StatusOK, `value="address" disabled>`,
			`value="address-enable-u">`, `value="person-enable-u" disabled>`)
		resp, page = e.do(t, c, http.MethodPost, "/start", address())
		lacks(t, resp, page, http.StatusBadRequest, msgProductUnavailable)

		resp, page = e.do(t, c, http.MethodGet, "/api/attributes", nil)
		lacks(t, resp, page, http.StatusOK, addressAttribute, familyNameAttribute)
	})
	t.Run("all web products can be disabled together", func(t *testing.T) {
		e, c := setup(t, map[string]bool{
			"address": false, "address-enable-u": false, "person-enable-u": false, "standplaatsvergunning": false,
		})
		resp, page := e.do(t, c, http.MethodGet, "/", nil)
		lacks(t, resp, page, http.StatusOK, `value="address" disabled>`,
			`value="address-enable-u" disabled>`, `value="person-enable-u" disabled>`, `value="standplaatsvergunning" disabled>`)
		if strings.Contains(page, ">Aanvragen</button>") {
			t.Error("page still offers to start a request without an enabled product")
		}

		resp, page = e.do(t, c, http.MethodGet, "/api/attributes", nil)
		lacks(t, resp, page, http.StatusOK, familyNameAttribute)
		if strings.Contains(page, addressAttribute) || strings.Contains(page, permitID) {
			t.Error("attributes exclusively offered by disabled products are still listed")
		}
	})
}
