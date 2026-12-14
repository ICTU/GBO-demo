package issuance

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

func TestVerifiedClaimsFitShippedTypeMetadata(t *testing.T) {
	now := time.Date(2026, 10, 20, 12, 0, 0, 0, time.UTC)
	const match, variation = "Komt overeen", "Komt overeen met afwijking"
	wantAddress := map[string]any{"street": "Coolsingel", "house_number": "12 B", "postal_code": "3011 AD", "city": "Rotterdam", "country": "NL"}
	for _, tc := range []struct {
		name, vct, configuration, file string
		evidence                       []Evidence
		want                           map[string]any
	}{
		{
			"address match", AddressVCT, "qtsp-reference-address-verification", "qtsp-address-verification-v1.json",
			[]Evidence{{AddressAttribute, "Match", json.RawMessage(testAddress)}},
			map[string]any{"address": wantAddress, "verification_outcome": match},
		},
		{
			"address variation", AddressVCT, "qtsp-reference-address-verification", "qtsp-address-verification-v1.json",
			[]Evidence{{AddressAttribute, "MatchWithVariation", json.RawMessage(testAddress)}},
			map[string]any{"address": wantAddress, "verification_outcome": variation},
		},
		{
			"market stall permit", PermitVCT, "qtsp-reference-market-stall-permit-verification", "qtsp-market-stall-permit-verification-v1.json",
			[]Evidence{{MarketStallPermitAttribute, "Match", json.RawMessage("{\"permit_number\":\"CLZ-00002340\",\"holder_name\":\"Verified Holder\",\"valid_until\":\"02-08-2027\"}")}},
			map[string]any{
				"market_stall_permit":  map[string]any{"permit_number": "CLZ-00002340", "holder_name": "Verified Holder", "valid_until": "02-08-2027"},
				"verification_outcome": match,
			},
		},
		{
			"personal data with mixed outcomes", PersonalDataVCT, "qtsp-reference-personal-data-verification", "qtsp-personal-data-verification-v1.json",
			personalEvidence(),
			map[string]any{
				"personal_data": map[string]any{
					"family_name": "jansen", "given_name": "Submitted", "birth_date": "2001-04-25", "nationalities": []any{"NL", "DE"},
				},
				"verification_outcomes": map[string]any{
					"family_name": variation, "given_name": match, "birth_date": match, "nationalities": match,
				},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := NewStore(func() time.Time { return now })
			ref := store.Add(Request{Identity: frouke, Operation: "verify", VCT: tc.vct, Source: "Verification source", Evidence: tc.evidence})
			if got := ConfigurationID(store.VCTForRef(ref)); got != tc.configuration {
				t.Fatalf("configuration = %q, want %q", got, tc.configuration)
			}
			document := store.TakeRef(ref)
			if document == nil || document.AttestationType != tc.vct {
				t.Fatalf("unexpected document: %+v", document)
			}
			if store.VCTForRef(ref) != "" {
				t.Fatal("consumed result is still available for an offer")
			}
			want := maps.Clone(tc.want)
			want["source_legal_name"] = "Verification source"
			want["verification_date"] = now.Format(time.RFC3339)
			if !reflect.DeepEqual(document.Attributes, want) {
				t.Fatalf("claims = %#v, want %#v", document.Attributes, want)
			}
			validateTypeMetadata(t, tc.file, document)
		})
	}
}

func personalEvidence() []Evidence {
	return []Evidence{
		{FamilyNameAttribute, "MatchWithVariation", json.RawMessage("{\"family_name\":\"jansen\"}")},
		{GivenNameAttribute, "Match", json.RawMessage("{\"given_name\":\"Submitted\"}")},
		{BirthDateAttribute, "Match", json.RawMessage("{\"birth_date\":\"2001-04-25\"}")},
		{NationalityAttribute, "Match", json.RawMessage("{\"nationalities\":[\"NL\",\"DE\"]}")},
	}
}

func validateTypeMetadata(t *testing.T, name string, document *Document) {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("..", "..", "..", "eudi-adapter", "config", "qtsp-types", name))
	if err != nil {
		t.Fatal(err)
	}
	var metadata struct {
		VCT    string         `json:"vct"`
		Schema map[string]any `json:"schema"`
	}
	if err := json.Unmarshal(body, &metadata); err != nil {
		t.Fatal(err)
	}
	if metadata.VCT != document.AttestationType {
		t.Fatalf("Type Metadata VCT = %q, want %q", metadata.VCT, document.AttestationType)
	}
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat()
	if err := compiler.AddResource("qtsp.schema.json", metadata.Schema); err != nil {
		t.Fatal(err)
	}
	schema, err := compiler.Compile("qtsp.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	credential := maps.Clone(document.Attributes)
	credential["vct"] = document.AttestationType
	if err := schema.Validate(credential); err != nil {
		t.Fatalf("issued document does not fit the shipped Type Metadata: %v", err)
	}
}

func TestPersonalVerificationDoesNotIssueForAPartialMatch(t *testing.T) {
	evidence := personalEvidence()
	evidence[1].Outcome = "NoMatch"
	store := NewStore(time.Now)
	if ref := store.Add(Request{Identity: frouke, Operation: "verify", VCT: PersonalDataVCT, Source: "Verification source", Evidence: evidence}); ref != "" || store.Take(frouke) != nil {
		t.Fatal("a partially successful verification was accepted")
	}
}

func TestVCTForAPIProductAttributes(t *testing.T) {
	for _, tc := range []struct {
		name string
		ids  []string
		vct  string
	}{
		{"address", []string{AddressAttribute}, AddressVCT},
		{"permit", []string{MarketStallPermitAttribute}, PermitVCT},
		{"person", []string{GivenNameAttribute, BirthDateAttribute, NationalityAttribute, FamilyNameAttribute}, PersonalDataVCT},
		{"loose attribute", []string{GivenNameAttribute}, ""},
		{"mixed products", []string{AddressAttribute, MarketStallPermitAttribute}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := VCTForAttributes(tc.ids); got != tc.vct {
				t.Fatalf("VCT = %q, want %q", got, tc.vct)
			}
		})
	}
}
