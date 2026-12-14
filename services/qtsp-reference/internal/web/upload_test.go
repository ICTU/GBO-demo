package web

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

// The market stall permit requires an upload (ICTU/GBO-demo#797). The demo
// does not read the file or fill in the fields.

const permitID = "https://gbo.example/attributes/market_stall_permit/1"

// permitExamples are the fictional permit's field values, with the date as
// the source writes it.
var permitExamples = map[string]string{"permit_number": "CLZ-00002340", "holder_name": "Frouke Jansen", "valid_until": "02-08-2027"}

// upload posts file to the upload form of product, as the browser does; a
// nil file posts the form without one.
func upload(t *testing.T, e loginEnv, c *http.Client, product string, file []byte) (*http.Response, string) {
	t.Helper()
	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	if file != nil {
		part, _ := w.CreateFormFile("document", "vergunning.pdf")
		_, _ = part.Write(file)
	}
	_ = w.Close()
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/upload/"+product, &body)
	req.Header.Set("Content-Type", w.FormDataContentType())
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp, string(raw)
}

// permitForm is the request form for the permit, with the example values
// changed by edit.
func permitForm(edit map[string]string) url.Values {
	form := url.Values{"product": {"standplaatsvergunning"}}
	for name, v := range permitExamples {
		form.Set("f-standplaatsvergunning-"+name, v)
	}
	for name, v := range edit {
		form.Set("f-standplaatsvergunning-"+name, v)
	}
	return form
}

func permitValue(t *testing.T, form url.Values) map[string]string {
	t.Helper()
	request, f, ok := readProduct(DemoProducts, form, map[string]bool{"standplaatsvergunning": true})
	if !ok || len(request.Attributes) != 1 || request.Attributes[0].Identifier != permitID {
		t.Fatalf("readProduct = %+v, %v, %+v", request, ok, f.Summary)
	}
	var got map[string]string
	if err := json.Unmarshal(request.Attributes[0].Value, &got); err != nil {
		t.Fatal(err)
	}
	return got
}

func lacks(t *testing.T, resp *http.Response, page string, status int, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if resp.StatusCode != status || !strings.Contains(page, want) {
			t.Errorf("status %d, want %d; page lacks %q", resp.StatusCode, status, want)
		}
	}
	if resp.Header.Get("Location") != "" {
		t.Errorf("redirected to %s", resp.Header.Get("Location"))
	}
}

const (
	permitChosen  = `<input type="radio" name="product" value="standplaatsvergunning" checked>`
	addressChosen = `<input type="radio" name="product" value="address" checked>`
	errAtFile     = `aria-describedby="m-file-standplaatsvergunning"`
)

func TestPermitDisabled(t *testing.T) {
	state, err := WithProductStates(map[string]bool{"standplaatsvergunning": false})
	if err != nil {
		t.Fatal(err)
	}
	e, c := loggedInEnv(t,
		WithVerificationEndpoints("https://asip.test/brp/authsrc-api", "https://asip.test/enable-u/authsrc-api"), state)
	resp, page := e.do(t, c, http.MethodGet, "/", nil)
	lacks(t, resp, page, http.StatusOK, addressChosen,
		"value=\"address-enable-u\">", "value=\"person-enable-u\">",
		"value=\"standplaatsvergunning\" disabled>", "Binnenkort")
	if strings.Contains(page, "/upload/standplaatsvergunning") {
		t.Error("disabled product still offers the upload form")
	}

	resp, page = upload(t, e, c, "standplaatsvergunning", []byte("not read"))
	lacks(t, resp, page, http.StatusNotFound, "Voor dit product kunt u geen document uploaden.")
	resp, page = e.do(t, c, http.MethodPost, "/start", permitForm(nil))
	lacks(t, resp, page, http.StatusBadRequest, msgProductUnavailable)

	resp, page = e.do(t, c, http.MethodGet, "/api/attributes", nil)
	lacks(t, resp, page, http.StatusOK, addressAttribute)
	if strings.Contains(page, permitID) {
		t.Error("disabled attribute still listed")
	}
	req := httptest.NewRequest(http.MethodPost, "/api/requests", strings.NewReader(
		`{"operation":"verify","attributes":[{"identifier":"`+permitID+`","value":{}}]}`))
	rec := httptest.NewRecorder()
	e.h.routes().ServeHTTP(rec, req)
	lacks(t, rec.Result(), rec.Body.String(), http.StatusBadRequest, "Onbekend attribuut")
}

func TestPermitUpload(t *testing.T) {
	t.Run("an upload shows empty permit fields with examples and starts nothing", func(t *testing.T) {
		e, c := loggedInEnv(t)
		resp, page := upload(t, e, c, "standplaatsvergunning", []byte("%PDF-1.7 not read"))
		lacks(t, resp, page, http.StatusOK, noticeUploaded, permitChosen,
			`name="f-standplaatsvergunning-permit_number" value=""`,
			`name="f-standplaatsvergunning-holder_name" value=""`,
			`name="f-standplaatsvergunning-valid_until" value=""`,
			`data-example-for="f-standplaatsvergunning-permit_number" value="CLZ-00002340"`,
			`data-example-for="f-standplaatsvergunning-holder_name" value="Frouke Jansen"`,
			`data-example-for="f-standplaatsvergunning-valid_until" value="02-08-2027"`)
	})

	t.Run("the upload is kept in the login: the page shows the empty fields again", func(t *testing.T) {
		e, c := loggedInEnv(t)
		upload(t, e, c, "standplaatsvergunning", []byte("%PDF-1.7 not read"))
		resp, page := e.do(t, c, http.MethodGet, "/", nil)
		lacks(t, resp, page, http.StatusOK, `name="f-standplaatsvergunning-permit_number" value=""`)
		if strings.Contains(page, `id="file-standplaatsvergunning"`) {
			t.Error("page asks for the document again")
		}
	})

	t.Run("an upload without a file comes back with Upload uw vergunning", func(t *testing.T) {
		e, c := loggedInEnv(t)
		resp, page := upload(t, e, c, "standplaatsvergunning", nil)
		lacks(t, resp, page, http.StatusBadRequest, msgNoUpload, permitChosen, `href="#file-standplaatsvergunning"`, errAtFile)
	})

	t.Run("a file larger than the limit: the permit stays chosen, the message at the file", func(t *testing.T) {
		e, c := loggedInEnv(t)
		resp, page := upload(t, e, c, "standplaatsvergunning", make([]byte, maxUpload+1))
		lacks(t, resp, page, http.StatusRequestEntityTooLarge, msgUploadTooLarge, permitChosen, errAtFile)
		if strings.Contains(page, addressChosen) {
			t.Error("the address is chosen after a refused upload")
		}
	})

	t.Run("a product without a document has no upload", func(t *testing.T) {
		e, c := loggedInEnv(t)
		for _, product := range []string{"address", "visvergunning"} {
			if resp, _ := upload(t, e, c, product, []byte("x")); resp.StatusCode != http.StatusNotFound {
				t.Errorf("upload for %s: status %d, want 404", product, resp.StatusCode)
			}
		}
	})

	t.Run("an upload without a login goes to the login page", func(t *testing.T) {
		e := newLoginEnv(t, nil)
		resp, _ := upload(t, e, browser(), "standplaatsvergunning", []byte("x"))
		if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
			t.Errorf("status %d, location %q", resp.StatusCode, resp.Header.Get("Location"))
		}
	})

	// The server, not the page, knows whether the document was uploaded: a
	// request with the fields filled in but no upload in this login stops.
	t.Run("a request without an upload in the login comes back with Upload uw vergunning", func(t *testing.T) {
		e, c := loggedInEnv(t)
		form := permitForm(nil)
		form.Set("uploaded-standplaatsvergunning", "1")
		resp, page := e.do(t, c, http.MethodPost, "/start", form)
		lacks(t, resp, page, http.StatusBadRequest, msgNoUpload, permitChosen, errAtFile)
	})

	t.Run("an upload in one login does not count in another", func(t *testing.T) {
		e, c := loggedInEnv(t)
		upload(t, e, c, "standplaatsvergunning", []byte("%PDF-1.7 not read"))
		other := browser()
		e.do(t, other, http.MethodPost, "/login/mock", url.Values{"family_name": {"Jansen"}, "given_name": {"Frouke"}, "birthdate": {"2000-03-24"}, "nationalities": {"NL"}})
		resp, page := e.do(t, other, http.MethodPost, "/start", permitForm(nil))
		lacks(t, resp, page, http.StatusBadRequest, msgNoUpload)
	})

	// start clears the upload once the verification starts; without a data
	// service in these tests, this checks the clearing itself.
	t.Run("a cleared upload asks for the document again", func(t *testing.T) {
		e, c := loggedInEnv(t)
		upload(t, e, c, "standplaatsvergunning", []byte("%PDF-1.7 not read"))
		for id := range e.h.logins {
			e.h.setUploaded(id, "standplaatsvergunning", false)
		}
		resp, page := e.do(t, c, http.MethodPost, "/start", permitForm(nil))
		lacks(t, resp, page, http.StatusBadRequest, msgNoUpload)
	})

	// The ASIP compares these values with the source: unchanged they match,
	// another permit number or valid-until does not.
	t.Run("the submitted example values go to the ASIP unchanged", func(t *testing.T) {
		if got := permitValue(t, permitForm(nil)); !reflect.DeepEqual(got, permitExamples) {
			t.Fatalf("value = %v, want %v", got, permitExamples)
		}
	})
	for name, edit := range map[string]map[string]string{
		"another permit number": {"permit_number": "CLZ-00009999"},
		"another valid-until":   {"valid_until": "02-08-2028"},
	} {
		t.Run(name+" goes to the ASIP as edited", func(t *testing.T) {
			got := permitValue(t, permitForm(edit))
			for field, v := range edit {
				if got[field] != v {
					t.Errorf("%s = %q, want %q", field, got[field], v)
				}
			}
		})
	}
}
