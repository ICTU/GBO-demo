package gbo.rules.eudi.eud0003_test

import data.gbo.fixtures_test as fx
import data.gbo.rules.eudi.eud0001
import data.gbo.rules.eudi.eud0002
import data.gbo.rules.eudi.eud0003

# ═══════════════════════════════════════════════════════════════════════════
# EUD0003 on its own (actor, company), apart from the engine. The company is
# on the root field, position 0. The closed set of fields is the engine's
# check: vat_engine_test.rego.
# ═══════════════════════════════════════════════════════════════════════════

_issuer := "99999999900000001700"

_company := "00000001"

_reasons(actor, fields) := r if {
	req := fx.request(actor, "bri", fields, fx.headers)
	r := eud0003.deny | {x | some reasons in eud0003.deny_field; some x in reasons} with input as req
}

_reasons_about(argument) := _reasons(_issuer, fx.vat_fields_about(argument))

# ── Actor ───────────────────────────────────────────────────────────────

test_allow_designated_issuer_asking_about_a_company if {
	_reasons(_issuer, fx.vat_fields(_company)) == set()
}

test_deny_requester_that_is_no_designated_issuer if {
	_reasons(fx.hv, fx.vat_fields(_company)) == {"ACTOR_NOT_ALLOWED"}
}

# ── Company ─────────────────────────────────────────────────────────────

test_deny_without_a_valid_company_number if {
	every value in ["", "0000001", "000000011", "0000000a", "NLNHR.00000001", "00000001\n", "consent:identity", 1, null] {
		_reasons_about(fx.variable("kvkNummer", value)) == {"ORG_ID_NOT_PRESENT"}
	}
}

test_deny_a_bsn_in_place_of_a_company_number if {
	_reasons_about(fx.variable("kvkNummer", "999991772")) == {"ORG_ID_NOT_PRESENT"}
}

# The sidecar would not log these.
test_deny_a_company_number_outside_its_own_variable if {
	every argument in [fx.literal(_company), fx.variable("company", _company), fx.variable("bsn", _company)] {
		_reasons_about(argument) == {"ORG_ID_NOT_PRESENT"}
	}
}

test_deny_a_company_number_from_a_schema_default if {
	_reasons_about(fx.schema_default(_company)) == {"ORG_ID_NOT_PRESENT"}
}

test_deny_without_the_argument if {
	fields := fx.vat_fields(_company)
	_reasons(_issuer, [object.remove(fields[0], ["args"]), fields[1]]) == {"ORG_ID_NOT_PRESENT"}
}

# ── Consent token ───────────────────────────────────────────────────────

test_deny_with_a_consent_token if {
	req := fx.request(_issuer, "bri", fx.vat_fields(_company), fx.headers)
	reasons := eud0003.deny with input as req with data.gbo.consent.resolved as {"valid": false}
	reasons == {"ORG_ID_NOT_PRESENT"}
}

# ── Rule separation ─────────────────────────────────────────────────────

test_covers_no_field_of_another_eudi_rule if {
	count(eud0003.covers_fields & (eud0001.covers_fields | eud0002.covers_fields)) == 0
}
