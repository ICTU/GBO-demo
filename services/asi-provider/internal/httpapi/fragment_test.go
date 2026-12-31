package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// verifyAt verifies value at location in an attribute of Frouke, whose
// nationalities are NL and BE, and returns the response.
func verifyAt(t *testing.T, env testEnv, identifier, location, value string) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(map[string]any{"attributeFragments": []map[string]any{
		{"attributeIdentifier": identifier, "location": location, "value": json.RawMessage(value)},
	}})
	if err != nil {
		t.Fatal(err)
	}
	claims := env.authz.claims(bsnFrouke, "verify", env.qtsp.jkt)
	delete(claims, "authorization_details") // the scope alone authorizes every attribute
	return post(t, env, "/verify", env.presenting(claims, nil), string(body))
}

func TestAFragmentLocationInTheSubset(t *testing.T) {
	env := newTestServer(t)
	for _, tc := range []struct{ name, identifier, location, value, want string }{
		{"member", idAddress, "$.city", `{"city":"Rotterdam"}`, resultMatch},
		{"member, another value", idAddress, "$.city", `{"city":"Utrecht"}`, resultNoMatch},
		{"quoted member", idAddress, "$['city']", `{"city":"Rotterdam"}`, resultMatch},
		{"element of a list", idNationality, "$.nationalities[0]", `{"nationalities":"NL"}`, resultMatch},
		{"member the attribute does not have", idAddress, "$.county", `{"county":"Zuid-Holland"}`, resultUnknown},
		{"past the end of a list", idNationality, "$.nationalities[9]", `{"nationalities":"NL"}`, resultUnknown},
		{"index of 9 digits", idNationality, "$.nationalities[999999999]", `{"nationalities":"NL"}`, resultUnknown},
		{"element of a string", idAddress, "$.city[0]", `{"city":"Rotterdam"}`, resultUnknown},
		{"member of a string", idAddress, "$.city.name", `{"name":"Rotterdam"}`, resultUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := verifyAt(t, env, tc.identifier, tc.location, tc.value)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200; body %s", rec.Code, rec.Body)
			}
			var resp struct {
				Results []struct {
					Result string `json:"fragmentVerificationResult"`
				} `json:"fragmentVerificationResults"`
			}
			decode(t, rec, &resp)
			if len(resp.Results) != 1 || resp.Results[0].Result != tc.want {
				t.Errorf("results = %+v, want one %s", resp.Results, tc.want)
			}
		})
	}
}

func TestAFragmentLocationOutsideTheSubsetIs400(t *testing.T) {
	env := newTestServer(t)
	// Values that fit, so that only the location can be wrong.
	values := map[string]string{idAddress: `{"city":"Rotterdam"}`, idNationality: `{"nationalities":"NL"}`}
	for _, tc := range []struct{ name, identifier, location string }{
		{"descendants", idAddress, "$..city"},
		{"every member", idAddress, "$.*"},
		{"every element", idNationality, "$.nationalities[*]"},
		{"slice", idNationality, "$.nationalities[0:1]"},
		{"filter", idAddress, "$[?@.city]"},
		{"double quotes", idAddress, `$["city"]`},
		{"index from the end", idNationality, "$.nationalities[-1]"},
		{"whole attribute", idAddress, "$"},
		{"starts with an index", idAddress, "$[0]"},
		{"no root", idAddress, "city"},
		{"space in a name", idAddress, "$.ci ty"},
		{"index with a leading zero", idNationality, "$.nationalities[00]"},
		{"index of 10 digits", idNationality, "$.nationalities[1000000000]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertProblem(t, verifyAt(t, env, tc.identifier, tc.location, values[tc.identifier]), http.StatusBadRequest)
		})
	}
}

// A QTSP learns the subset, and the form of the value, from the contract of
// the data service.
func TestTheContractDescribesAFragment(t *testing.T) {
	env := newTestServer(t)
	for _, dataService := range []string{"/brp", "/duo"} {
		rec := httptest.NewRecorder()
		env.handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, dataService+"/openapi.json", nil))
		var contract struct {
			Components struct {
				Schemas map[string]struct {
					Properties map[string]struct{ Description, Pattern string }
				}
			}
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &contract); err != nil {
			t.Fatal(err)
		}
		fragment := contract.Components.Schemas["attributeFragment"].Properties
		for _, form := range []string{"RFC 9535", "`.name`", "`['name']`", "`[n]`", "400"} {
			if !strings.Contains(fragment["location"].Description, form) {
				t.Errorf("%s: the description of location does not name %s: %q", dataService, form, fragment["location"].Description)
			}
		}
		if fragment["location"].Pattern == "" {
			t.Errorf("%s: location has no pattern", dataService)
		}
		if fragment["value"].Description == "" {
			t.Errorf("%s: value has no description", dataService)
		}
	}
}
