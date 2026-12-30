package gbo.vat_engine_test

import data.gbo
import data.gbo.fixtures_test as fx

# ═══════════════════════════════════════════════════════════════════════════
# The VAT registration of a company (EUD0003) through the engine: which rule
# decides, and what is refused although the rule itself has no reason for it.
# ═══════════════════════════════════════════════════════════════════════════

_vat(service, fields) := fx.request(fx.eudi_issuer, service, fields, fx.headers)

_company := "00000001"

test_vat_registration_is_granted_by_its_own_rule if {
	result := gbo.response with input as _vat("bri", fx.vat_fields(_company))
	result.decision == true
	{g.rule | some g in result.context.granted} == {"EUD0003"}
}

test_a_value_that_names_no_company_is_reported_as_such if {
	result := gbo.response with input as _vat("bri", fx.vat_fields(""))
	fx.refused_for(result, "ORG_ID_NOT_PRESENT")
}

# Without the argument the query is invalid, so no rule sees it: the caller
# reads what it reads for every invalid query. The mapper's side is
# TestAVATQueryWithoutACompanyIsNotVerifiable.
test_missing_company_argument_is_an_invalid_query if {
	output := object.union(fx.graphql("bri", []), {"unverifiable": {"code": "COVERAGE_UNVERIFIABLE", "subcode": "INVALID_QUERY", "message": "Required Arguments at 1:3"}})
	result := gbo.response with input as fx.request_with(fx.eudi_issuer, "bri", output, fx.headers)
	result.decision == false
	fx.admin(result).subcode == "INVALID_QUERY"
	fx.client(result) == {"code": "FIELD_NOT_PERMITTED"}
}

test_field_outside_the_vat_registration_is_refused if {
	extra := {"path": ["btwRegistratie", "omzet"], "parentType": "BtwRegistratie", "field": "omzet", "leaf": true}
	result := gbo.response with input as _vat("bri", array.concat(fx.vat_fields(_company), [extra]))
	result.decision == false
	fx.request_code(result) == {"code": "FIELD_NOT_PERMITTED"}
	{d.key | some d in fx.denied(result)} == {"BtwRegistratie.omzet"}
}

# Only the consent rules judge a request with a consent token, and none covers
# these fields. EUD0003 would refuse it too (ORG_ID_NOT_PRESENT), but is not asked.
test_vat_registration_is_refused_under_a_consent_token if {
	result := gbo.response with input as _vat("bri", fx.vat_fields(_company)) with data.gbo.consent.resolved as {"valid": false}
	result.decision == false
	{d.code | some d in fx.denied(result)} == {"NO_APPLICABLE_RULE"}
}

test_vat_registration_is_refused_on_another_service if {
	result := gbo.response with input as _vat("brp", fx.vat_fields(_company))
	result.decision == false
}
