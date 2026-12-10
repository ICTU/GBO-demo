package issuance

import (
	"encoding/json"
	"strings"
	"time"
)

const (
	vctPrefix       = "https://gbo.ictu.nl/credentials/qtsp-"
	AddressVCT      = vctPrefix + "address-verification/v1"
	PermitVCT       = vctPrefix + "market-stall-permit-verification/v1"
	PersonalDataVCT = vctPrefix + "personal-data-verification/v1"

	FamilyNameAttribute        = "https://gbo.example/attributes/family_name/1"
	GivenNameAttribute         = "https://gbo.example/attributes/given_name/1"
	BirthDateAttribute         = "https://gbo.example/attributes/birth_date/1"
	NationalityAttribute       = "https://gbo.example/attributes/nationality/1"
	AddressAttribute           = "https://gbo.example/attributes/address/1"
	MarketStallPermitAttribute = "https://gbo.example/attributes/market_stall_permit/1"
)

// Evidence is the submitted value and the outcome for the same attribute,
// taken from a completed verification.
type Evidence struct {
	Identifier string
	Outcome    string
	Value      json.RawMessage
}

type attestationType struct {
	claim      string
	attributes map[string][]string
}

var attestationTypes = map[string]attestationType{
	AddressVCT: {
		claim: "address",
		attributes: map[string][]string{
			AddressAttribute: {"street", "house_number", "postal_code", "city", "country"},
		},
	},
	PermitVCT: {
		claim: "market_stall_permit",
		attributes: map[string][]string{
			MarketStallPermitAttribute: {"permit_number", "holder_name", "valid_until"},
		},
	},
	PersonalDataVCT: {
		claim: "personal_data",
		attributes: map[string][]string{
			FamilyNameAttribute:  {"family_name"},
			GivenNameAttribute:   {"given_name"},
			BirthDateAttribute:   {"birth_date"},
			NationalityAttribute: {"nationalities"},
		},
	},
}

// VCTForAttributes matches an API request to a product only if it verifies
// exactly the attributes of that product. Request preparation rejects duplicates.
func VCTForAttributes(identifiers []string) string {
	for vct, t := range attestationTypes {
		if len(identifiers) != len(t.attributes) {
			continue
		}
		matches := true
		for _, id := range identifiers {
			if _, ok := t.attributes[id]; !ok {
				matches = false
				break
			}
		}
		if matches {
			return vct
		}
	}
	return ""
}

// ConfigurationID follows the adapter's derivation from the product VCT.
func ConfigurationID(vct string) string {
	if _, ok := attestationTypes[vct]; !ok {
		return ""
	}
	product, version, _ := strings.Cut(strings.TrimPrefix(vct, vctPrefix), "/")
	if version != "v1" {
		product += "-" + version
	}
	return "qtsp-reference-" + product
}

func verificationClaims(vct string, evidence []Evidence) map[string]any {
	t, ok := attestationTypes[vct]
	if !ok || len(evidence) != len(t.attributes) {
		return nil
	}
	values, outcomes := map[string]any{}, map[string]any{}
	for _, e := range evidence {
		fields, ok := t.attributes[e.Identifier]
		if !ok {
			return nil
		}
		outcome := verificationOutcome(e.Outcome)
		var submitted map[string]any
		if outcome == "" || json.Unmarshal(e.Value, &submitted) != nil || len(submitted) != len(fields) {
			return nil
		}
		for _, name := range fields {
			value := submitted[name]
			if _, duplicate := values[name]; duplicate || !validField(name, value) {
				return nil
			}
			values[name] = value
			outcomes[name] = outcome
		}
		if len(t.attributes) == 1 {
			return map[string]any{t.claim: values, "verification_outcome": outcome}
		}
	}
	return map[string]any{t.claim: values, "verification_outcomes": outcomes}
}

func verificationOutcome(result string) string {
	switch result {
	case "Match":
		return "Komt overeen"
	case "MatchWithVariation":
		return "Komt overeen met afwijking"
	default:
		return ""
	}
}

func validField(name string, value any) bool {
	if name == "nationalities" {
		items, ok := value.([]any)
		if !ok || len(items) == 0 {
			return false
		}
		for _, item := range items {
			if s, ok := item.(string); !ok || strings.TrimSpace(s) == "" {
				return false
			}
		}
		return true
	}
	s, ok := value.(string)
	if !ok || strings.TrimSpace(s) == "" {
		return false
	}
	if name == "birth_date" {
		_, err := time.Parse(time.DateOnly, s)
		return err == nil
	}
	return true
}
