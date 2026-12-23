package gbo_test

import data.gbo
import data.gbo.fixtures_test as fx

# LVG0001 through the engine. A BD consent does not open LVG fields, nor an
# LVG consent BD fields.

_lvg_ir := "99999999900000001000"

_lvg_hv := "99999999900000000300"

_lvg_consent := {
	"context_valid": true,
	"status_available": true,
	"exists": true,
	"withdrawn": false,
	"valid_until": "2030-01-01T00:00:00Z",
	"granted_scopes": ["lvg:vbo:eigendom"],
	"dienstverlener_oin": _lvg_ir,
}

_lvg_input(actor) := fx.request(actor, "lvg", fx.ownership_fields("consent:identity"), fx.headers)

test_engine_allows_the_ownership_check_via_lvg0001 if {
	result := gbo.response with input as _lvg_input(_lvg_ir)
		with data.gbo.consent.resolved as _lvg_consent
	result.decision == true
	every g in result.context.granted {
		g.rule == "LVG0001"
	}
}

test_engine_denies_a_question_about_another_citizen if {
	req := fx.request(_lvg_ir, "lvg", fx.ownership_fields("999991772"), fx.headers)
	result := gbo.response with input as req with data.gbo.consent.resolved as _lvg_consent
	result.decision == false
	fx.refused_for(result, "CONSTRAINT_MISMATCH")
}

test_engine_denies_a_bd_consent_on_lvg_fields if {
	result := gbo.response with input as _lvg_input(_lvg_hv)
		with data.gbo.consent.resolved as object.union(_lvg_consent, {"granted_scopes": ["bd:ib:2025"], "dienstverlener_oin": _lvg_hv})
	result.decision == false
	fx.refused_for(result, "SCOPE_NOT_ALLOWED")
}

# LVG0001 is a consent rule, so the PID regime has no rule for LVG fields.
test_engine_has_no_rule_for_lvg_without_a_consent_token if {
	result := gbo.response with input as fx.request(fx.eudi_issuer, "lvg", fx.ownership_fields("999991772"), {})
	result.decision == false
	fx.refused_for(result, "NO_APPLICABLE_RULE")
}

test_engine_denies_an_lvg_consent_on_bd_fields if {
	# The other direction: the ownership consent does not open income data.
	result := gbo.response with input as fx.income(_lvg_ir, "consent:identity", [2025], fx.headers)
		with data.gbo.consent.resolved as _lvg_consent
	result.decision == false
	fx.refused_for(result, "SCOPE_NOT_ALLOWED")
}

# The mandate holds for LVG0001 too, although the rule does not name it: an
# integrator registered for the provider may ask what the provider's consent
# covers, and one registered for another provider may not.
_lvg_integrator := "99999999900000001100"

_lvg_delegated := object.union(_lvg_input(_lvg_integrator), {"subject": {"attributes": {"outway_delegator_peer_id": _lvg_ir}}})

test_engine_allows_a_delegated_ownership_check_for_the_registered_provider if {
	result := gbo.response with input as _lvg_delegated
		with data.gbo.consent.resolved as _lvg_consent
		with data.gbo.register.participants as {_lvg_integrator: {"active": true, "acts_for": [{"peer_id": _lvg_ir}]}}
	result.decision == true
	every g in result.context.granted {
		g.rule == "LVG0001"
	}
}

test_engine_denies_a_delegated_ownership_check_without_mandate if {
	result := gbo.response with input as _lvg_delegated
		with data.gbo.consent.resolved as _lvg_consent
		with data.gbo.register.participants as {_lvg_integrator: {"active": true, "acts_for": [{"peer_id": _lvg_hv}]}}
	result.decision == false
	fx.field_codes(result) == {"INTEGRATOR_NOT_REGISTERED"}
}

# The refusals the mandate had before it lost its rule ID hold for LVG0001 as
# for every rule. A suspended integrator is refused although its mandate names
# the provider.
test_engine_denies_a_delegated_ownership_check_from_a_suspended_integrator if {
	result := gbo.response with input as _lvg_delegated
		with data.gbo.consent.resolved as _lvg_consent
		with data.gbo.register.participants as {_lvg_integrator: {"active": false, "acts_for": [{"peer_id": _lvg_ir}]}}
	fx.refused_for(result, "INTEGRATOR_NOT_REGISTERED")
	fx.field_codes(result) == {"INTEGRATOR_NOT_REGISTERED"}
}

# An empty register is a register: nobody is admitted.
test_engine_denies_a_delegated_ownership_check_with_an_empty_admission_register if {
	result := gbo.response with input as _lvg_delegated
		with data.gbo.consent.resolved as _lvg_consent
		with data.gbo.register.participants as {}
	fx.refused_for(result, "INTEGRATOR_NOT_REGISTERED")
	fx.field_codes(result) == {"INTEGRATOR_NOT_REGISTERED"}
}

# An unreachable register is a PIP failure, not a missing mandate.
test_engine_denies_a_delegated_ownership_check_without_the_admission_register if {
	result := gbo.response with input as _lvg_delegated
		with data.gbo.consent.resolved as _lvg_consent
		with data.gbo.register.participants as null
	result.decision == false
	fx.client(result) == {"code": "ACCESS_DENIED"}
	fx.request_code(result) == {"code": "PIP_UNAVAILABLE"}
	fx.field_codes(result) == {"PIP_UNAVAILABLE"}
	every d in fx.denied(result) {
		every t in d.trace {
			"INTEGRATOR_REGISTER_UNAVAILABLE" in t.reasons
		}
	}
}

# The provider's own call has no integrator, so it does not need the register.
test_engine_allows_a_direct_ownership_check_without_the_admission_register if {
	result := gbo.response with input as _lvg_input(_lvg_ir)
		with data.gbo.consent.resolved as _lvg_consent
		with data.gbo.register.participants as null
	result.decision == true
}
