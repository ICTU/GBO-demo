package ftvgraphql

import (
	"os"
	"testing"
)

// A question about no company does not reach the rules: the mapper refuses the
// query against the PDP's own copy of the source's schema, before EUD0003.
func TestAVATQueryWithoutACompanyIsNotVerifiable(t *testing.T) {
	sdl, err := os.ReadFile("../../schemas/pdp-mirror/bd.graphql")
	if err != nil {
		t.Fatal(err)
	}
	schema, err := LoadSchema(string(sdl))
	if err != nil {
		t.Fatal(err)
	}
	const query = `query($kvkNummer: KvkNummer!) { btwRegistratie(kvkNummer: $kvkNummer) { euid } }`
	for _, tc := range []struct{ name, body, subcode string }{
		{"the argument is missing", `{"query":"{ btwRegistratie { euid } }"}`, SubInvalidQuery},
		{"the variable is missing", `{"query":"` + query + `"}`, SubVariableError},
		{"a company is named", `{"query":"` + query + `","variables":{"kvkNummer":"00000001"}}`, ""},
	} {
		out := Map(postRequest(tc.body), schema, Settings{GraphQLPath: "/graphql"})
		subcode := ""
		if out.Unverifiable != nil {
			subcode = out.Unverifiable.Subcode
		}
		if subcode != tc.subcode {
			t.Errorf("%s: subcode %q, want %q", tc.name, subcode, tc.subcode)
		}
	}
}
