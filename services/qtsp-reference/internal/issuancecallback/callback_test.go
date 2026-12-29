package issuancecallback

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"gbo-demo/qtsp-reference/internal/issuance"
	"gbo-demo/qtsp-reference/internal/login"
)

const testCallbackToken = "test-callback-token"
const testAddress = `{"street":"Coolsingel","house_number":"12 B","postal_code":"3011 AD","city":"Rotterdam","country":"NL"}`

func TestCallbackRejectsMalformedInputAndOtherRoutes(t *testing.T) {
	store := issuance.NewStore(time.Now)
	for _, body := range []string{`{}`, `[]`, `{"subject":{"qtsp_request":"a"}}{}`} {
		if bad := post(t, store, body); bad.Code != http.StatusBadRequest {
			t.Fatalf("%s: status = %d, want 400", body, bad.Code)
		}
	}
	for _, path := range []string{"/other", "/attestations"} {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader("[]"))
		rec := httptest.NewRecorder()
		Handler(store, testCallbackToken).ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("unknown route %s status = %d, want 404", path, rec.Code)
		}
	}
}

// The credential issuer fetches the result the QTSP named in its offer:
// once, and an unknown or used reference is 404 (no data).
func TestCallbackExchangesOfferReferenceForOneDocument(t *testing.T) {
	store := issuance.NewStore(time.Now)
	ref := store.Add(issuance.Request{
		Identity:  login.Identity{FamilyName: "Jansen", GivenName: "Frouke", Birthdate: "2000-03-24", Nationalities: []string{"NL"}},
		Operation: "verify", Source: "RvIG", VCT: issuance.AddressVCT,
		Evidence: []issuance.Evidence{{Identifier: issuance.AddressAttribute, Outcome: "Match", Value: json.RawMessage(testAddress)}},
	})
	body := `{"subject":{"qtsp_request":"` + ref + `"}}`
	response := post(t, store, body)
	var documents []issuance.Document
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &documents) != nil ||
		len(documents) != 1 || documents[0].AttestationType != issuance.AddressVCT {
		t.Fatalf("response = %d %s, want one document", response.Code, response.Body.String())
	}
	for _, again := range []string{body, `{"subject":{"qtsp_request":"unknown"}}`} {
		if response := post(t, store, again); response.Code != http.StatusNotFound {
			t.Fatalf("%s: status = %d, want 404", again, response.Code)
		}
	}
	for _, bad := range []string{`{"subject":{"bsn":"999990019"}}`, `{"subject":{"qtsp_request":1}}`} {
		if response := post(t, store, bad); response.Code != http.StatusBadRequest {
			t.Fatalf("%s: status = %d, want 400", bad, response.Code)
		}
	}
}

func post(t *testing.T, store *issuance.Store, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, Path(testCallbackToken), strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	Handler(store, testCallbackToken).ServeHTTP(rec, req)
	return rec
}
