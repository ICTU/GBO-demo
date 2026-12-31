package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"gbo-demo/ldv-client/ldvtest"
)

// The Inway's answers when the PDP of the source denies a request, and when
// that PDP answers with an error: the same status and code (OpenFSC v2.10.1).
const (
	inwayDenial   = `{"message":"authorization server denied request: reasonUser-en: FIELD_NOT_PERMITTED; ","source":"inway","code":"UNAUTHORIZED","metadata":null}`
	inwayPDPFault = `{"message":"authorization server denied request: status: 500; title: internal error; ","source":"inway","code":"UNAUTHORIZED","metadata":null}`
)

// A caller must be able to tell "no data", "refused" and "no usable answer"
// apart: a re-issuance acts differently on each. Whatever is not certainly one
// of the first two is the third.
func TestSourceAnswersAreToldApart(t *testing.T) {
	type answer struct {
		status int
		code   string
	}
	noData := answer{http.StatusNotFound, "no_data"}
	refused := answer{http.StatusForbidden, "refused"}
	unavailable := answer{http.StatusBadGateway, "source_unavailable"}

	for name, tc := range map[string]struct {
		status int
		body   string
		want   answer
	}{
		"the source has nothing": {200, `{"data": {"ingeschrevenPersoon": {"heeftBelastingjaarAangifte": []}}}`, noData},

		"the PDP denies": {401, inwayDenial, refused},

		"the PDP answers with an error": {401, inwayPDPFault, unavailable},
		"the PDP cannot be reached":     {401, `{"message":"error authorizing request: unexpected error while calling the authorization service","source":"inway","code":"ERROR_WHILE_AUTHORIZING_REQUEST"}`, unavailable},
		"a denial without a reason":     {401, `{"message":"authorization server denied request: ","source":"inway","code":"UNAUTHORIZED"}`, unavailable},
		"an expired access token":       {401, `{"message":"expired","source":"inway","code":"ERROR_CODE_ACCESS_TOKEN_EXPIRED"}`, unavailable},
		"a bare 401":                    {401, ``, unavailable},
		"a 403 of the Inway":            {403, `{"message":"permission denied","source":"inway","code":"ERROR_CODE_ACCESS_DENIED"}`, unavailable},
		"a denial with another status":  {403, inwayDenial, unavailable},
		"a bare 404":                    {404, `404 page not found`, unavailable},
		"the source is down":            {502, `upstream unreachable`, unavailable},
		"an unreadable answer":          {200, `<html>`, unavailable},
		"a GraphQL error":               {200, `{"data": null, "errors": [{"message": "failed"}]}`, unavailable},
		"an answer without the list":    {200, `{"data": {"ingeschrevenPersoon": null}}`, unavailable},
		"an empty answer":               {200, `{}`, unavailable},
	} {
		t.Run(name, func(t *testing.T) {
			url := issuanceUnderTestWithOutway(t, ldvtest.New(t, allGBOActivities()...), func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			})
			response := issue(t, url)
			var body struct {
				Error string `json:"error"`
			}
			if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
				t.Fatalf("status %d with a body that is not JSON: %v", response.StatusCode, err)
			}
			if got := (answer{response.StatusCode, body.Error}); got != tc.want {
				t.Errorf("answer = %+v, want %+v", got, tc.want)
			}
		})
	}
}

// A connection that breaks halfway is no answer, also when what did arrive
// reads as one.
func TestABrokenAnswerIsUnavailable(t *testing.T) {
	const nothing = `{"data": {"ingeschrevenPersoon": {"heeftBelastingjaarAangifte": []}}}`
	broken := func(status int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", strconv.Itoa(len(body)+1))
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		}
	}
	for name, handler := range map[string]http.HandlerFunc{
		"no data":   broken(http.StatusOK, nothing),
		"a refusal": broken(http.StatusUnauthorized, inwayDenial),
	} {
		t.Run(name, func(t *testing.T) {
			url := issuanceUnderTestWithOutway(t, ldvtest.New(t, allGBOActivities()...), handler)
			if response := issue(t, url); response.StatusCode != http.StatusBadGateway {
				t.Errorf("status = %d, want 502", response.StatusCode)
			}
		})
	}
	t.Run("without FSC", func(t *testing.T) {
		source := httptest.NewTLSServer(broken(http.StatusOK, nothing))
		defer source.Close()
		if _, err := callSource(context.Background(), source.Client(), config{SourceDataTransport: sourceTransportUnsecured},
			sourceQueryPlan{Endpoint: source.URL + "/graphql", Query: "query { x }"}); err == nil {
			t.Error("a broken answer was accepted")
		}
	})
}
