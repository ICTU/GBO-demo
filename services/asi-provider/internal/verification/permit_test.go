package verification

import (
	"encoding/json"
	"slices"
	"testing"

	asimapping "gbo-demo/asi-mapping"
)

// The market stall permit of a municipal case source (ICTU/GBO-demo#797):
// the first case of the person, as the source answers it for Frouke Jansen.

const idPermit = attributes + "market_stall_permit/1"

const permitASI = `{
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

// froukesCase is the first case the source answers for Frouke Jansen.
const froukesCase = `{"zaakidentificatie": "CLZ-00002340", "zaakTypeomschrijving": "APV Standplaatsvergunning",
	"initiatorNaam": "Frouke Jansen",
	"besluiten": [{"besluitidentificatie": "CLZ-00002340", "besluitdatum": "02-08-2026", "vervaldatum": "02-08-2027"}]}`

// municipality is the case source with Frouke's permit; anyone else has no
// case.
func municipality(t *testing.T) *fakeSource {
	t.Helper()
	var capability asimapping.Capability
	if err := json.Unmarshal([]byte(permitASI), &capability); err != nil {
		t.Fatal(err)
	}
	if err := capability.Validate(testCatalogue(t)); err != nil {
		t.Fatal(err)
	}
	return &fakeSource{asi: &capability, persons: map[string]string{bsn: froukesCase}}
}

func TestVerifyMarketStallPermit(t *testing.T) {
	for _, tc := range []struct {
		name, person, value, want string
	}{
		{"the values of the upload match", bsn,
			`{"permit_number":"CLZ-00002340","holder_name":"Frouke Jansen","valid_until":"02-08-2027"}`, ResultMatch},
		{"another permit number does not match", bsn,
			`{"permit_number":"CLZ-00009999","holder_name":"Frouke Jansen","valid_until":"02-08-2027"}`, ResultNoMatch},
		{"another valid-until does not match", bsn,
			`{"permit_number":"CLZ-00002340","holder_name":"Frouke Jansen","valid_until":"02-08-2028"}`, ResultNoMatch},
		{"no case at the source is Unknown", bsnUnknown,
			`{"permit_number":"CLZ-00002340","holder_name":"Frouke Jansen","valid_until":"02-08-2027"}`, ResultUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := verify(t, municipality(t), tc.person, VerifyRequest{Attributes: []Attribute{attribute(idPermit, tc.value)}})
			if got := results(res); !slices.Equal(got, []string{tc.want}) {
				t.Fatalf("results = %v, want %s", got, tc.want)
			}
		})
	}
}
