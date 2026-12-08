package web

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

// The market stall permit is read from an uploaded document
// (ICTU/GBO-demo#797). The demo does not read the file: it fills in the
// fields of Frouke Jansen's permit at the source.

const permitID = "https://gbo.example/attributes/market_stall_permit/1"

// readPermit is the permit as the upload fills it in, the date as the source
// writes it.
var readPermit = map[string]string{"permit_number": "CLZ-00002340", "holder_name": "Frouke Jansen", "valid_until": "02-08-2027"}

// postMultipart posts form to /start as the browser does, with file as the
// permit's document when it is not nil.
func postMultipart(t *testing.T, e loginEnv, c *http.Client, form url.Values, file []byte) (*http.Response, string) {
	t.Helper()
	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	for key, values := range form {
		for _, v := range values {
			_ = w.WriteField(key, v)
		}
	}
	if file != nil {
		part, _ := w.CreateFormFile("file-standplaatsvergunning", "vergunning.pdf")
		_, _ = part.Write(file)
	}
	_ = w.Close()
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/start", &body)
	req.Header.Set("Content-Type", w.FormDataContentType())
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp, string(raw)
}

// permitForm is the request page after the upload, with the read values
// changed by edit.
func permitForm(edit map[string]string) url.Values {
	form := url.Values{"product": {"standplaatsvergunning"}, "uploaded-standplaatsvergunning": {"1"}}
	for name, v := range readPermit {
		form.Set("f-standplaatsvergunning-"+name, v)
	}
	for name, v := range edit {
		form.Set("f-standplaatsvergunning-"+name, v)
	}
	return form
}

func permitValue(t *testing.T, form url.Values) map[string]string {
	t.Helper()
	attr, f, ok := readProduct(DemoProducts, form)
	if !ok || attr.Identifier != permitID {
		t.Fatalf("readProduct = %+v, %v, %+v", attr, ok, f.Summary)
	}
	var got map[string]string
	if err := json.Unmarshal(attr.Value, &got); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestPermitUpload(t *testing.T) {
	t.Run("an upload fills in the permit's fields, editable, and starts nothing", func(t *testing.T) {
		e, c := loggedInEnv(t)
		resp, page := postMultipart(t, e, c, url.Values{"product": {"standplaatsvergunning"}}, []byte("%PDF-1.7 not read"))
		for _, want := range []string{
			noticeRead, `<input type="hidden" name="uploaded-standplaatsvergunning" value="1">`,
			`<input type="radio" name="product" value="standplaatsvergunning" checked>`,
			`name="f-standplaatsvergunning-permit_number" value="CLZ-00002340"`,
			`name="f-standplaatsvergunning-holder_name" value="Frouke Jansen"`,
			`name="f-standplaatsvergunning-valid_until" value="02-08-2027"`,
		} {
			if resp.StatusCode != http.StatusOK || !strings.Contains(page, want) {
				t.Errorf("status %d, page lacks %q", resp.StatusCode, want)
			}
		}
		if resp.Header.Get("Location") != "" {
			t.Errorf("redirected to %s", resp.Header.Get("Location"))
		}
	})

	t.Run("a request without an upload comes back with Upload uw vergunning", func(t *testing.T) {
		e, c := loggedInEnv(t)
		resp, page := postMultipart(t, e, c, url.Values{"product": {"standplaatsvergunning"}}, nil)
		for _, want := range []string{msgNoUpload, `href="#file-standplaatsvergunning"`, `aria-describedby="m-file-standplaatsvergunning"`} {
			if resp.StatusCode != http.StatusBadRequest || !strings.Contains(page, want) {
				t.Errorf("status %d, page lacks %q", resp.StatusCode, want)
			}
		}
		if resp.Header.Get("Location") != "" {
			t.Errorf("redirected to %s", resp.Header.Get("Location"))
		}
	})

	t.Run("a file larger than the limit is refused", func(t *testing.T) {
		e, c := loggedInEnv(t)
		resp, page := postMultipart(t, e, c, url.Values{"product": {"standplaatsvergunning"}}, make([]byte, maxUpload+1))
		if resp.StatusCode != http.StatusRequestEntityTooLarge || !strings.Contains(page, msgUploadTooLarge) {
			t.Errorf("status %d, page lacks %q", resp.StatusCode, msgUploadTooLarge)
		}
	})

	// The ASIP compares these values with the source: unchanged they match,
	// another permit number or valid-until does not.
	t.Run("the read values go to the ASIP unchanged", func(t *testing.T) {
		if got := permitValue(t, permitForm(nil)); !reflect.DeepEqual(got, readPermit) {
			t.Fatalf("value = %v, want %v", got, readPermit)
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
