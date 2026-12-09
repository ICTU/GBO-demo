package asimapping

import (
	"encoding/json"
	"reflect"
	"testing"
)

const permit = "https://gbo.example/attributes/market_stall_permit/1"

// permitCapability is the asi capability of a municipal case system: it
// answers a list of cases per person, and the ASIP compares the first
// (ICTU/GBO-demo#797).
const permitCapability = `{
	"version": "1.0",
	"authentic_source": {"legal_name": "Gemeente", "country": "NL"},
	"graphql": {
		"service_reference": "zaken-graphql-api",
		"endpoint": "/graphql",
		"document": "query Asi($bsn: String!) { zaken(zaakType: \"APV Standplaatsvergunning\", initiatorBsn: $bsn) { ...Selected } }",
		"subject_variable": "bsn",
		"result_pointer": "/data/zaken/0"
	},
	"attributes": [{
		"identifier": "https://gbo.example/attributes/market_stall_permit/1",
		"fields": {
			"permit_number": {"pointer": "/zaakidentificatie"},
			"holder_name": {"pointer": "/initiatorNaam"},
			"valid_until": {"pointer": "/besluiten/0/vervaldatum"}
		}
	}]
}`

func loadPermitCapability(t *testing.T) Capability {
	t.Helper()
	var capability Capability
	if err := json.Unmarshal([]byte(permitCapability), &capability); err != nil {
		t.Fatal(err)
	}
	if err := capability.Validate(loadTestCatalogue(t)); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
	return capability
}

// buildPermit maps the source's GraphQL response to the permit attribute,
// as the ASIP does: the result at result_pointer, then the attribute.
func buildPermit(t *testing.T, response string) (map[string]any, bool) {
	t.Helper()
	capability := loadPermitCapability(t)
	var decoded any
	if err := json.Unmarshal([]byte(response), &decoded); err != nil {
		t.Fatal(err)
	}
	result, err := capability.Result(decoded)
	if err != nil {
		t.Fatalf("Result() error = %v", err)
	}
	value, held, err := capability.Attributes[0].Build(result, loadTestCatalogue(t)[permit], nil)
	if err != nil {
		t.Fatalf("Build() error = %v", err)
	}
	return value, held
}

func TestPermitFirstCase(t *testing.T) {
	t.Run("two cases: the first is compared", func(t *testing.T) {
		value, held := buildPermit(t, `{"data": {"zaken": [
			{"zaakidentificatie": "Z-1", "initiatorNaam": "F. Jansen", "besluiten": [{"vervaldatum": "2027-12-31"}, {"vervaldatum": "2026-12-31"}]},
			{"zaakidentificatie": "Z-2", "initiatorNaam": "F. Jansen", "besluiten": [{"vervaldatum": "2028-06-30"}]}
		]}}`)
		want := map[string]any{"permit_number": "Z-1", "holder_name": "F. Jansen", "valid_until": "2027-12-31"}
		if !held || !reflect.DeepEqual(value, want) {
			t.Fatalf("Build() = %v, %v; want %v, true", value, held, want)
		}
	})

	// The ASIP answers Unknown for a value the source does not hold.
	t.Run("an empty list of cases: Unknown", func(t *testing.T) {
		if value, held := buildPermit(t, `{"data": {"zaken": []}}`); held {
			t.Fatalf("Build() = %v, held; want not held", value)
		}
	})

	t.Run("a case without a decision: a required member is missing, so Unknown", func(t *testing.T) {
		if value, held := buildPermit(t, `{"data": {"zaken": [
			{"zaakidentificatie": "Z-1", "initiatorNaam": "F. Jansen", "besluiten": []}
		]}}`); held {
			t.Fatalf("Build() = %v, held; want not held", value)
		}
	})

	t.Run("an index beyond the range of an int is left out of the query", func(t *testing.T) {
		capability := loadPermitCapability(t)
		attribute := capability.Attributes[0]
		attribute.Fields["valid_until"] = Field{Pointer: "/besluiten/99999999999999999999/vervaldatum"}
		capability.Attributes = []Attribute{attribute}
		document, err := capability.Plan([]Request{{Identifier: permit, Members: []string{"valid_until"}}})
		if err != nil {
			t.Fatal(err)
		}
		want := `query Asi($bsn: String!) { zaken(zaakType: "APV Standplaatsvergunning", initiatorBsn: $bsn) { besluiten { vervaldatum } } }`
		if got, want := canonical(t, document), canonical(t, want); got != want {
			t.Fatalf("Plan() =\n%s\nwant\n%s", got, want)
		}
	})

	t.Run("a field pointer with an index builds the query without the index", func(t *testing.T) {
		document, err := loadPermitCapability(t).Plan([]Request{{Identifier: permit}})
		if err != nil {
			t.Fatal(err)
		}
		want := `query Asi($bsn: String!) { zaken(zaakType: "APV Standplaatsvergunning", initiatorBsn: $bsn) { besluiten { vervaldatum } initiatorNaam zaakidentificatie } }`
		if got, want := canonical(t, document), canonical(t, want); got != want {
			t.Fatalf("Plan() =\n%s\nwant\n%s", got, want)
		}
	})
}

func TestLookupListIndex(t *testing.T) {
	document := map[string]any{"list": []any{"a", "b"}, "object": map[string]any{"0": "key"}}
	cases := []struct {
		pointer string
		want    any
		found   bool
		fails   bool
	}{
		{"/list/1", "b", true, false},
		{"/list/2", nil, false, false},
		{"/list/99999999999999999999", nil, false, false},
		{"/object/0", "key", true, false},
		{"/list/01", nil, false, true},
		{"/list/-1", nil, false, true},
		{"/list/x", nil, false, true},
	}
	for _, test := range cases {
		t.Run(test.pointer, func(t *testing.T) {
			got, found, err := lookup(document, test.pointer)
			if (err != nil) != test.fails {
				t.Fatalf("lookup() error = %v, want error %v", err, test.fails)
			}
			if got != test.want || found != test.found {
				t.Fatalf("lookup() = %v, %v; want %v, %v", got, found, test.want, test.found)
			}
		})
	}
}
