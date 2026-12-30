package gbo_test

import data.gbo
import data.gbo.fixtures_test as fx

# The policy resolves the consent itself (tested in consent_test.rego). These
# tests stand in a resolved consent with `with`, so they test the engine alone.

# ── What the administrator sees (profile Section 10.1) ───────────────────

test_admin_view_of_a_refused_field if {
	result := gbo.response with input as _dvtp_input("consent:identity", [2024])
		with data.gbo.consent.resolved as _consent
	admin := fx.admin(result)
	admin.code == "FIELD_NOT_PERMITTED"
	admin.schema_digest == data.gbo.graphql_schemas.digests.bri
	count(admin.denied_fields) == 1
	some denied in admin.denied_fields
	denied.key == "IngeschrevenPersoon.heeftBelastingjaarAangifte"
	denied.index == 1
	denied.path == ["ingeschrevenPersoon", "heeftBelastingjaarAangifte"]
	denied.code == "YEAR_NOT_COVERED"
	denied.evaluated == ["DVT0001"]
	denied.trace == [{"rule": "DVT0001", "code": "YEAR_NOT_COVERED", "reasons": ["YEAR_NOT_COVERED"]}]
}

# The consumer's view and the texts hide which field was refused; only the
# administrator's view names it.
test_consumer_view_names_no_field if {
	result := gbo.response with input as _dvtp_input("consent:identity", [2024])
		with data.gbo.consent.resolved as _consent
	fx.client(result) == {"code": "FIELD_NOT_PERMITTED"}
	result.context.reason_user == {"en": "Field not permitted"}
	result.context.reason_admin == result.context.reason_user
}

# A request the mapper could not verify has no fields to list; the
# administrator gets the mapper's message, the consumer only the subcode.
test_admin_view_of_an_unverifiable_request if {
	output := {
		"profile": "ftv-graphql/0.1",
		"operation": null,
		"schema": {"digest": data.gbo.graphql_schemas.digests.bri},
		"fields": [],
		"unverifiable": {"code": "COVERAGE_UNVERIFIABLE", "subcode": "INVALID_QUERY", "message": "Field Selections at 1:31"},
	}
	result := gbo.response with input as fx.request_with(fx.hv, "bri", output, {})
	fx.admin(result) == {"code": "COVERAGE_UNVERIFIABLE", "subcode": "INVALID_QUERY", "message": "Field Selections at 1:31", "schema_digest": data.gbo.graphql_schemas.digests.bri}
	fx.client(result) == {"code": "FIELD_NOT_PERMITTED"}
}

# A consent in input is not one the policy verified, so it is dropped. With
# no token the request is in the PID regime, where a placeholder names nobody.
test_input_pip_consent_is_not_trusted if {
	req := object.union(_dvtp_input("consent:identity", [2025]), {"context": {"pip": {"consent": _consent}}})
	result := gbo.response with input as req
	result.decision == false
	fx.refused_for(result, "PID_NOT_PRESENT")
}

# A PID-regime request: no consent token and a BSN supplied in $bsn.
test_pid_evidence_selects_income_rule_by_fields if {
	result := gbo.response with input as fx.income(fx.eudi_issuer, "999991772", [2024], {})
	result.decision == true
	result.context.granted[0].rule == "EUD0001"
}

test_pid_evidence_selects_brp_rule_by_fields if {
	result := gbo.response with input as fx.request(fx.eudi_issuer, "brp", fx.death_certificate_fields("999991772"), {})
	result.decision == true
	every g in result.context.granted {
		g.rule == "EUD0002"
	}
}

test_response_without_consent_carries_none if {
	result := gbo.response with input as fx.income(fx.eudi_issuer, "999991772", [2024], {})
	not result.context.pip
}

# ── The mapper's output, checked before any rule (Section 9.5) ───────────
# Each failure denies the whole request, whatever the rules would say.

test_mapper_output_missing_denies if {
	req := object.remove(_dvtp_input("consent:identity", [2025]), ["resource"])
	result := gbo.response with input as req with data.gbo.consent.resolved as _consent
	result.decision == false
	fx.request_code(result) == {"code": "CONFIG_ERROR", "subcode": "MAPPER_OUTPUT_MISSING"}
}

test_mapper_output_of_another_profile_denies if {
	output := object.union(fx.graphql("bri", fx.income_fields("consent:identity", fx.literal([2025]))), {"profile": "ftv-graphql/0.2"})
	result := gbo.response with input as fx.request_with(fx.hv, "bri", output, fx.headers)
		with data.gbo.consent.resolved as _consent
	fx.request_code(result).subcode == "MAPPER_OUTPUT_MISSING"
}

test_schema_other_than_the_pin_denies if {
	result := gbo.response with input as _dvtp_input("consent:identity", [2025])
		with data.gbo.consent.resolved as _consent
		with data.gbo.graphql_schemas.digests as {"bri": "sha256:other"}
	result.decision == false
	fx.request_code(result) == {"code": "CONFIG_ERROR", "subcode": "SCHEMA_MISMATCH"}
}

# A schema the bundle does not pin is not one the rules were written for.
test_schema_of_an_unpinned_service_denies if {
	output := fx.graphql("bri", fx.income_fields("consent:identity", fx.literal([2025])))
	result := gbo.response with input as fx.request_with(fx.hv, "onbekend", output, fx.headers)
		with data.gbo.consent.resolved as _consent
	fx.request_code(result).subcode == "SCHEMA_MISMATCH"
}

# The mapper's code passes unchanged. The Inway hands the PDP the body only
# for Content-Type exactly application/json; otherwise the mapper sees none.
test_unverifiable_request_denies_with_the_mappers_code if {
	output := {
		"profile": "ftv-graphql/0.1",
		"operation": null,
		"schema": {"digest": data.gbo.graphql_schemas.digests.bri},
		"fields": [],
		"unverifiable": {"code": "COVERAGE_UNVERIFIABLE", "subcode": "UNSUPPORTED_TRANSPORT", "message": "body absent or not a string"},
	}
	result := gbo.response with input as fx.request_with(fx.hv, "bri", output, fx.headers)
		with data.gbo.consent.resolved as _consent
	result.decision == false
	fx.request_code(result) == {"code": "COVERAGE_UNVERIFIABLE", "subcode": "UNSUPPORTED_TRANSPORT"}
}

# Without a schema there is no pin to compare: the mapper's code stands.
test_unavailable_schema_denies_with_the_mappers_code if {
	output := {
		"profile": "ftv-graphql/0.1",
		"operation": null,
		"schema": null,
		"fields": [],
		"unverifiable": {"code": "CONFIG_ERROR", "subcode": "SCHEMA_UNAVAILABLE", "message": "no GraphQL schema loaded"},
	}
	result := gbo.response with input as fx.request_with(fx.hv, "bri", output, {})
	fx.request_code(result) == {"code": "CONFIG_ERROR", "subcode": "SCHEMA_UNAVAILABLE"}
}

test_typename_alone_has_no_data_fields if {
	typename := {"path": ["__typename"], "parentType": "Query", "field": "__typename", "leaf": true}
	result := gbo.response with input as fx.request(fx.hv, "bri", [typename], fx.headers)
		with data.gbo.consent.resolved as _consent
	result.decision == false
	fx.request_code(result) == {"code": "NO_DATA_FIELDS"}
}

# ── Root fields are data fields ──────────────────────────────────────────
# Bound by their own key; each selection is judged on its own arguments.

# Two persons under two aliases: the second names a BSN the caller chose.
test_each_selection_of_the_root_is_judged_on_its_own_argument if {
	fields := array.concat(
		fx.income_fields("consent:identity", fx.literal([2025])),
		[
			fx.person_as(["b"], fx.literal("999991772")),
			{"path": ["b", "__typename"], "parentType": "IngeschrevenPersoon", "field": "__typename", "leaf": true},
		],
	)
	result := gbo.response with input as fx.request(fx.hv, "bri", fields, fx.headers)
		with data.gbo.consent.resolved as _consent
	result.decision == false
	fx.refused_for(result, "CONSTRAINT_MISMATCH")
	[concat(".", d.path) | some d in fx.denied(result)] == ["b"]
}

# The sidecar reads one supplied variable for the logbook. Each selection
# must use it, even when another variable would give the same BSN.
_pid_queries := [
	[fx.eudi_issuer, "bri", fx.income_fields("999991772", fx.literal([2025]))],
	[fx.eudi_issuer, "brp", fx.death_certificate_fields("999991772")],
	[fx.asip, "brp", fx.personal_fields("999991772")],
]

# b: <same root>(bsn: <arg>) { __typename }
_pid_alias(fields, arg) := [
	{"path": ["b"], "alias": "b", "parentType": "Query", "field": fields[0].field, "leaf": false, "args": {"bsn": arg}},
	{"path": ["b", "__typename"], "parentType": fields[1].parentType, "field": "__typename", "leaf": true},
]

test_pid_allows_an_alias_reusing_the_supplied_bsn if {
	every query in _pid_queries {
		[actor, service, fields] := query
		both := array.concat(fields, _pid_alias(fields, fields[0].args.bsn))
		result := gbo.response with input as fx.request(actor, service, both, {})
		result.decision == true
		some grant in result.context.granted
		grant.field == "b"
	}
}

test_pid_refuses_the_whole_query_for_one_alias_without_the_supplied_bsn if {
	every query in _pid_queries {
		[actor, service, fields] := query
		every arg in [
			fx.variable("other", "999990011"),
			fx.variable("other", "999991772"),
			fx.literal("999990011"),
			{"origin": "default:other", "value": "999990011", "variables": ["other"]},
		] {
			both := array.concat(fields, _pid_alias(fields, arg))
			result := gbo.response with input as fx.request(actor, service, both, {})
			fx.refused_for(result, "PID_NOT_PRESENT")
			[d.path | some d in fx.denied(result)] == [["b"]]
		}
	}
}

# A default for $bsn applies to every use. The mapper also passes custom
# scalar values through, so even a supplied $bsn must be checked.
test_pid_requires_a_supplied_string_bsn if {
	every query in _pid_queries {
		[actor, service, fields] := query
		every arg in [
			fx.variable("other", "999991772"),
			fx.literal("999991772"),
			{"origin": "default:bsn", "value": "999991772", "variables": ["bsn"]},
			fx.variable("bsn", ["999991772"]),
		] {
			single := json.patch(fields, [{"op": "replace", "path": "/0/args/bsn", "value": arg}])
			result := gbo.response with input as fx.request(actor, service, single, {})
			fx.refused_for(result, "PID_NOT_PRESENT")
		}
	}
}

# Introspection is a root field like any other, and no rule covers it.
test_introspection_next_to_a_permitted_query_denies if {
	fields := array.concat(
		fx.income_fields("consent:identity", fx.literal([2025])),
		[
			{"path": ["__schema"], "parentType": "Query", "field": "__schema", "leaf": false},
			{"path": ["__schema", "types"], "parentType": "__Schema", "field": "types", "leaf": false},
			{"path": ["__schema", "types", "name"], "parentType": "__Type", "field": "name", "leaf": true},
		],
	)
	result := gbo.response with input as fx.request(fx.hv, "bri", fields, fx.headers)
		with data.gbo.consent.resolved as _consent
	result.decision == false
	[d.key | some d in fx.denied(result)] == ["Query.__schema"]
	fx.denied(result)[0].code == "NO_APPLICABLE_RULE"
}

# ── Arguments are read from the field that carries them ─────────────────

test_years_from_a_schema_default_deny if {
	fields := [
		fx.person("consent:identity"),
		fx.declarations(fx.schema_default([2025])),
		fx.year,
	]
	result := gbo.response with input as fx.request(fx.hv, "bri", fields, fx.headers)
		with data.gbo.consent.resolved as _consent
	result.decision == false
	fx.refused_for(result, "YEAR_NOT_COVERED")
}

test_years_written_as_a_variable_are_read if {
	fields := [fx.person("consent:identity"), fx.declarations(fx.variable("jaren", [2025])), fx.year]
	result := gbo.response with input as fx.request(fx.hv, "bri", fields, fx.headers)
		with data.gbo.consent.resolved as _consent
	result.decision == true
}

# Denied even though the edge's leaves would inherit coverage from their type.
test_edge_outside_the_rule_denies if {
	fields := array.concat(
		fx.income_fields("consent:identity", fx.literal([2025])),
		[fx.box("box2Inkomen"), fx.amount("box2Inkomen")],
	)
	result := gbo.response with input as fx.request(fx.hv, "bri", fields, fx.headers)
		with data.gbo.consent.resolved as _consent
	result.decision == false
	[d.key | some d in fx.denied(result)] == ["AangifteIH.box2Inkomen"]
	fx.refused_for(result, "NO_APPLICABLE_RULE")
}

# ── The regime decides which rules are evaluated ─────────────────────────
# The trace of a denied field shows only the rules of the request's regime.

_evaluated_rules(result) := {rule | some d in fx.denied(result); some rule in d.evaluated}

test_a_consent_request_is_judged_by_consent_rules_only if {
	result := gbo.response with input as _dvtp_input("consent:identity", [2024])
		with data.gbo.consent.resolved as _consent
	result.decision == false
	_evaluated_rules(result) == {"DVT0001"}
}

test_a_pid_request_is_judged_by_pid_rules_only if {
	result := gbo.response with input as _eudi_input("99999999900000000100", 2023)
	result.decision == false
	_evaluated_rules(result) == {"EUD0001"}
}

# ── Deny reasons under a consent token ───────────────────────────────────
# DVT0001 and EUD0001 cover the same fields; only DVT0001 judges them here,
# so the reason is its own, never EUD0001's PID_NOT_PRESENT.

_consent := {
	"context_valid": true,
	"status_available": true,
	"exists": true,
	"withdrawn": false,
	"valid_until": "2030-01-01T00:00:00Z",
	"granted_scopes": ["bd:ib:2025"],
	"dienstverlener_oin": "99999999900000000300",
}

# The consent is valid throughout and supplied per test; each case fails on
# exactly one check, so the asserted code is the genuine reason.
_dvtp_input(bsn, years) := fx.income(fx.hv, bsn, years, fx.headers)

test_dvtp_deny_surfaces_year_not_covered if {
	result := gbo.response with input as _dvtp_input("consent:identity", [2024])
		with data.gbo.consent.resolved as _consent
	result.decision == false
	fx.refused_for(result, "YEAR_NOT_COVERED")
}

test_dvtp_deny_surfaces_year_not_in_consent_scopes if {
	result := gbo.response with input as _dvtp_input("consent:identity", [2025])
		with data.gbo.consent.resolved as object.union(_consent, {"granted_scopes": ["bd:ib:2023"]})
	result.decision == false
	fx.refused_for(result, "YEAR_NOT_COVERED")
}

test_dvtp_deny_surfaces_constraint_mismatch if {
	result := gbo.response with input as _dvtp_input("999991772", [2025])
		with data.gbo.consent.resolved as _consent
	result.decision == false
	fx.refused_for(result, "CONSTRAINT_MISMATCH")
}

# Denied here rather than passed on for the source to refuse.
test_dvtp_deny_placeholder_the_rule_does_not_accept if {
	result := gbo.response with input as _dvtp_input("consent:pseudonym", [2025])
		with data.gbo.consent.resolved as _consent
	result.decision == false
	fx.refused_for(result, "CONSTRAINT_MISMATCH")
}

# The ownership consent on the person alone is refused by the BD rule.
test_dvtp_deny_an_lvg_consent_asking_only_for_the_person if {
	req := fx.request(fx.hv, "bri", [fx.person("consent:identity")], fx.headers)
	result := gbo.response with input as req
		with data.gbo.consent.resolved as object.union(_consent, {"granted_scopes": ["lvg:vbo:eigendom"]})
	result.decision == false
	fx.field_codes(result) == {"SCOPE_NOT_ALLOWED"}
}

# A valid BD consent needs no declared scope in request headers.
test_dvtp_without_a_scope_header_is_allowed if {
	result := gbo.response with input as fx.income(fx.hv, "consent:identity", [2025], {})
		with data.gbo.consent.resolved as _consent
	result.decision == true
}

# ── Deny reasons without a consent token ─────────────────────────────────
# Only the EUDI rules judge, so DVT0001's CONSENT_CONTEXT_INVALID never hides
# the EUDI reason.

_eudi_input(actor, year) := fx.income(actor, "999991772", [year], {})

test_eudi_deny_surfaces_year_not_allowed if {
	result := gbo.response with input as _eudi_input("99999999900000000100", 2023)
	result.decision == false
	fx.refused_for(result, "YEAR_NOT_ALLOWED")
}

test_eudi_deny_surfaces_actor_not_allowed if {
	result := gbo.response with input as _eudi_input("99999999900000000999", 2024)
	result.decision == false
	fx.refused_for(result, "ACTOR_NOT_ALLOWED")
}

# ── Evidence decides the regime ──────────────────────────────────────────
# A token selects the consent regime, its absence the PID regime: no third.

test_dvtp_allow_grants_via_consent_rule if {
	result := gbo.response with input as _dvtp_input("consent:identity", [2025])
		with data.gbo.consent.resolved as _consent
	result.decision == true
	every g in result.context.granted {
		g.rule == "DVT0001"
	}
}

# The consent is not in input, so the response carries it for the log.
test_dvtp_response_carries_the_consent if {
	result := gbo.response with input as _dvtp_input("consent:identity", [2025])
		with data.gbo.consent.resolved as _consent
	result.context.pip.consent == _consent
}

# Without a consent token a placeholder stands for nobody.
test_no_consent_token_and_a_placeholder_names_no_subject if {
	every placeholder in ["consent:identity", "consent:pseudonym"] {
		result := gbo.response with input as _dvtp_input(placeholder, [2025])
		result.decision == false
		fx.refused_for(result, "PID_NOT_PRESENT")
	}
}

# A consent-based consumer that omits its token and names a real BSN meets
# only the EUDI rules' designated issuers: hence the invariant below.
test_no_consent_token_and_a_real_bsn_meets_the_actor_check if {
	result := gbo.response with input as _dvtp_input("999991772", [2025])
	result.decision == false
	fx.refused_for(result, "ACTOR_NOT_ALLOWED")
}

# ── Invariant: EUDI actors are never consent-based consumers ─────────────
# Without a consent token a request falls under the EUDI rules, gated only by
# the designated issuers. An OIN that is both a designated issuer and a
# consent-based consumer could skip the citizen's consent, with its scope and
# year checks, by omitting the token. This is a deployment fact, so the test
# pins the seeded consumers.
#
# If it fails, do NOT widen this test. Either that OIN must not hold a DvTP
# contract, or the PID regime needs evidence of its own (a verified PID).
_dvtp_consumer_oins := {
	"99999999900000000300", # HV, seed-bri-connection-hv.sh
	"99999999900000001100", # integrator for HV, seed-bri-delegation-int.sh
}

test_pid_rule_actors_are_disjoint_from_consent_consumers if {
	issuers := data.gbo.rules.eudi.helper.designated_issuers
	count(issuers) > 0
	count(issuers & _dvtp_consumer_oins) == 0
	count(data.gbo.rules.asi.asi0001.asips & _dvtp_consumer_oins) == 0
}

# ── The service decides which rules apply ────────────────────────────────
# Query.ingeschrevenPersoon is a key of both bri and brp. A rule naming
# services binds only on those; a rule naming none on every service.

_scoped(services) := {"test": {"s": {
	"rule_id": "S",
	"covers_fields": {"Query.ingeschrevenPersoon"},
	"services": services,
	"deny": set(),
}}}

_unscoped := {"test": {"u": {
	"rule_id": "U",
	"covers_fields": {"Query.ingeschrevenPersoon"},
	"deny": set(),
}}}

_person_on(service) := fx.request(fx.hv, service, [fx.person("999991772")], {})

test_a_rule_for_brp_does_not_bind_on_bri if {
	result := gbo.response with input as _person_on("bri") with data.gbo.rules as _scoped({"brp"})
	fx.field_codes(result) == {"NO_APPLICABLE_RULE"}
}

test_a_rule_for_brp_binds_on_brp if {
	result := gbo.response with input as _person_on("brp") with data.gbo.rules as _scoped({"brp"})
	result.decision == true
	result.context.granted[0].rule == "S"
}

test_a_rule_naming_no_service_binds_on_every_service if {
	every service in ["bri", "brp"] {
		result := gbo.response with input as _person_on(service) with data.gbo.rules as _unscoped
		result.context.granted[0].rule == "U"
	}
}

# Without a signed service a scoped rule has nothing to match; the schema
# is left out, or the missing pin would deny first.
test_a_rule_for_a_service_does_not_bind_without_one if {
	req := json.remove(
		fx.request_with(fx.hv, "", object.union(fx.graphql("bri", [fx.person("999991772")]), {"schema": null}), {}),
		["subject/attributes/service_name"],
	)
	result := gbo.response with input as req with data.gbo.rules as _scoped({"brp"})
	fx.field_codes(result) == {"NO_APPLICABLE_RULE"}
	unscoped := gbo.response with input as req with data.gbo.rules as _unscoped
	unscoped.context.granted[0].rule == "U"
}

test_an_empty_service_set_binds_nowhere if {
	every service in ["bri", "brp"] {
		result := gbo.response with input as _person_on(service) with data.gbo.rules as _scoped(set())
		fx.field_codes(result) == {"NO_APPLICABLE_RULE"}
	}
}

# ── The ASIP reads the BRP through ASI0001 ───────────────────────────────

test_asip_personal_data_is_granted_by_asi0001 if {
	result := gbo.response with input as fx.request(fx.asip, "brp", fx.personal_fields("999991772"), {})
	result.decision == true
	every g in result.context.granted {
		g.rule == "ASI0001"
	}
}

test_simulation_asip_personal_data_is_granted_by_asi0001 if {
	result := gbo.response with input as fx.request("0000009969GBOASIP000", "brp", fx.personal_fields("999991772"), {})
	result.decision == true

	every g in result.context.granted {
		g.rule == "ASI0001"
	}
}

test_simulation_asip_cannot_read_income if {
	result := gbo.response with input as fx.income("0000009969GBOASIP000", "999991772", [2025], {})
	result.decision == false
	fx.field_codes(result) == {"ACTOR_NOT_ALLOWED"}
}

test_simulation_asip_cannot_read_other_brp_fields if {
	marriage := fx.brp_field("IngeschrevenPersoon", "heeftHuwelijk", ["ingeschrevenPersoon", "heeftHuwelijk"])
	result := gbo.response with input as fx.request("0000009969GBOASIP000", "brp", [fx.person("999991772"), marriage], {})
	result.decision == false
	[[d.index, d.code] | some d in fx.denied(result)] == [[1, "NO_APPLICABLE_RULE"]]
}

# On brp ASI0001 alone covers these fields, and it grants the ASIP only.
test_another_actor_is_refused_the_personal_data if {
	result := gbo.response with input as fx.request(fx.eudi_issuer, "brp", fx.personal_fields("999991772"), {})
	result.decision == false
	fx.field_codes(result) == {"ACTOR_NOT_ALLOWED"}
}

test_asip_other_brp_fields_have_no_rule if {
	marriage := fx.brp_field("IngeschrevenPersoon", "heeftHuwelijk", ["ingeschrevenPersoon", "heeftHuwelijk"])
	result := gbo.response with input as fx.request(fx.asip, "brp", [fx.person("999991772"), marriage], {})
	result.decision == false
	[[d.index, d.code] | some d in fx.denied(result)] == [[1, "NO_APPLICABLE_RULE"]]
}

# On bri ASI0001 does not bind: the ASIP meets EUD0001 alone, and is no
# designated issuer.
test_asip_income_is_judged_by_eud0001_alone if {
	result := gbo.response with input as fx.income(fx.asip, "999991772", [2025], {})
	result.decision == false
	fx.field_codes(result) == {"ACTOR_NOT_ALLOWED"}
	_evaluated_rules(result) == {"EUD0001"}
}

# A rule of one service grants nothing on another, not even a root field
# alone: ingeschrevenPersoon(bsn) { __typename } would tell whether the
# person exists and of which type.
test_a_root_field_alone_is_judged_by_the_services_rules if {
	brp := gbo.response with input as fx.request(fx.eudi_issuer, "brp", [fx.person("999991772")], {})
	brp.decision == false
	[[d.index, d.code] | some d in fx.denied(brp)] == [[0, "ACTOR_NOT_ALLOWED"]]
	_evaluated_rules(brp) == {"ASI0001"}

	bri := gbo.response with input as fx.request(fx.asip, "bri", [fx.person("999991772")], {})
	bri.decision == false
	_evaluated_rules(bri) == {"EUD0001"}
}

# ── Every GBO rule names its services ────────────────────────────────────
# A rule naming none binds on every service, and would judge a key another
# service shares.

_service_violations contains sprintf("%s: names no services", [rid]) if {
	some rid, m in gbo._rule_meta
	m.services == null
}

_service_violations contains sprintf("%s: names services that are not a set", [rid]) if {
	some rid, m in gbo._rule_meta
	m.services != null
	not is_set(m.services)
}

test_every_rule_names_its_services if {
	violations := _service_violations
	print("rules without services:", violations)
	count(violations) == 0
}

test_service_check_catches_a_rule_without_them if {
	broken := {"test": {
		"none": {"rule_id": "N", "regime": "pid", "covers_fields": set()},
		"list": {"rule_id": "L", "regime": "pid", "services": ["brp"], "covers_fields": set()},
	}}
	violations := _service_violations with data.gbo.rules as broken
	violations == {"N: names no services", "L: names services that are not a set"}
}

# ── Every GBO rule names one regime ──────────────────────────────────────
# A rule naming none is evaluated in both regimes.

_regime_violations contains sprintf("%s: names no regime", [rid]) if {
	some rid, m in gbo._rule_meta
	not m.regime in {"consent", "pid"}
}

test_every_rule_names_one_regime if {
	violations := _regime_violations
	print("rules without exactly one regime:", violations)
	count(violations) == 0
}

test_regime_check_catches_a_rule_without_one if {
	broken := {"test": {
		"none": {"rule_id": "N", "covers_fields": set()},
		"other": {"rule_id": "O", "regime": "both", "covers_fields": set()},
	}}
	violations := _regime_violations with data.gbo.rules as broken
	violations == {"N: names no regime", "O: names no regime"}
}

# ── Every GBO rule checks the caller itself ──────────────────────────────
# The FSC grant admits a peer to the service, not to a rule's fields, and
# the engine checks only an integrator's mandate. Each rule names whom it
# grants: a PID rule its own peers (ACTOR_NOT_ALLOWED), a consent rule the
# provider the citizen consented to (CONSENT_ACTOR_MISMATCH). Asked in its
# own regime by a peer it does not know, under a consent given to another
# provider, every rule refuses for that reason.

_stranger := "99999999900000009999"

_stranger_call := fx.request(_stranger, "bri", [fx.person("999991772")], {})

_refuses_a_stranger(rid, "pid") if {
	rules := gbo._rule_meta with input as _stranger_call
	"ACTOR_NOT_ALLOWED" in rules[rid].deny
}

_refuses_a_stranger(rid, "consent") if {
	rules := gbo._rule_meta with input as _stranger_call with data.gbo.consent.resolved as _consent
	"CONSENT_ACTOR_MISMATCH" in rules[rid].deny
}

_actor_violations contains sprintf("%s: does not refuse a caller it does not know", [rid]) if {
	some rid, m in gbo._rule_meta
	not _refuses_a_stranger(rid, m.regime)
}

test_every_rule_checks_the_actor if {
	violations := _actor_violations
	print("rules without an actor check:", violations)
	count(violations) == 0
}

# Another reason to refuse is no actor check, nor is the other regime's.
test_actor_check_catches_a_rule_without_one if {
	broken := {"test": {
		"pid": {"rule_id": "P", "regime": "pid", "services": {"brp"}, "covers_fields": set(), "deny": {"ACTOR_NOT_ALLOWED"}},
		"open": {"rule_id": "O", "regime": "pid", "services": {"brp"}, "covers_fields": set(), "deny": {"PID_NOT_PRESENT"}},
		"consent": {"rule_id": "C", "regime": "consent", "services": {"bri"}, "covers_fields": set(), "deny": {"CONSENT_ACTOR_MISMATCH"}},
		"peers": {"rule_id": "Q", "regime": "consent", "services": {"bri"}, "covers_fields": set(), "deny": {"ACTOR_NOT_ALLOWED"}},
	}}
	violations := _actor_violations with data.gbo.rules as broken
	violations == {"O: does not refuse a caller it does not know", "Q: does not refuse a caller it does not know"}
}

# ── No consent rule covers a field that returns the BSN ──────────────────
# Under consent the consumer holds no identifier of the citizen: its query
# names the subject with a placeholder, and the source puts in the BSN. A
# consent rule covering a BSN field would hand it the BSN after all. The
# BSN fields are generated from the bundled schemas (graphql_schemas.rego).
# Keys are not scoped per service, so the BSN fields of every schema count.
# A rule covering a type with a BSN field covers that field too, and a rule
# naming no regime binds under consent as well.

_bsn_fields := {key | some keys in data.gbo.graphql_schemas.bsn_fields; some key in keys}

_bsn_types := {split(key, ".")[0] | some key in _bsn_fields}

_bsn_violations contains sprintf("%s: covers %s", [rid, key]) if {
	some rid, m in gbo._rule_meta
	m.regime != "pid"
	some key in m.covers_fields
	key in _bsn_fields
}

_bsn_violations contains sprintf("%s: covers type %s, which has a BSN field", [rid, t]) if {
	some rid, m in gbo._rule_meta
	m.regime != "pid"
	some t in m.covers_types
	t in _bsn_types
}

test_no_consent_rule_covers_a_bsn_field if {
	violations := _bsn_violations
	print("consent rules covering a BSN field:", violations)
	count(violations) == 0
}

# Without BSN fields the check above would pass on anything.
test_the_schemas_have_bsn_fields if {
	{"IngeschrevenPersoon.bsn", "Ingezetene.bsn", "NietIngezetene.bsn"} == _bsn_fields
}

# The PID regime may cover the BSN: there the caller named the citizen.
test_bsn_check_catches_a_consent_rule_covering_one if {
	broken := {"test": {
		"field": {"rule_id": "F", "regime": "consent", "services": {"bri"}, "covers_fields": {"Query.ingeschrevenPersoon", "IngeschrevenPersoon.bsn"}},
		"type": {"rule_id": "T", "regime": "consent", "services": {"brp"}, "covers_types": {"Ingezetene"}, "covers_fields": set()},
		"none": {"rule_id": "N", "services": {"brp"}, "covers_fields": {"NietIngezetene.bsn"}},
		"pid": {"rule_id": "P", "regime": "pid", "services": {"brp"}, "covers_types": {"Ingezetene"}, "covers_fields": {"IngeschrevenPersoon.bsn"}},
	}}
	violations := _bsn_violations with data.gbo.rules as broken
	violations == {
		"F: covers IngeschrevenPersoon.bsn",
		"T: covers type Ingezetene, which has a BSN field",
		"N: covers NietIngezetene.bsn",
	}
}

# ── Failed evidence gives the regime's own reason ────────────────────────

test_pid_regime_without_a_subject_surfaces_pid_not_present if {
	result := gbo.response with input as fx.income(fx.eudi_issuer, "", [2024], {})
	result.decision == false
	fx.refused_for(result, "PID_NOT_PRESENT")
}

# Each field keeps its own reason: the person field the missing subject,
# the fields below it the actor (the mortgage provider is no designated
# issuer). The consumer is told only that fields were refused.
test_pid_regime_without_a_subject_keeps_each_fields_reason if {
	result := gbo.response with input as fx.income(fx.hv, "", [2025], {})
	[d.code | some d in fx.denied(result); d.key == "Query.ingeschrevenPersoon"] == ["PID_NOT_PRESENT"]
	"ACTOR_NOT_ALLOWED" in fx.field_codes(result)
	fx.client(result) == {"code": "FIELD_NOT_PERMITTED"}
}

# Under a consent token too, each field keeps its own reason.
test_consent_regime_fields_keep_their_own_reasons if {
	fields := array.concat(
		fx.income_fields("consent:identity", fx.literal([2025])),
		[fx.box("box2Inkomen")],
	)
	result := gbo.response with input as object.union(
		fx.request(_integrator, "bri", fields, fx.headers),
		{"subject": {"attributes": {"outway_delegator_peer_id": "99999999900000000300"}}},
	)
		with data.gbo.consent.resolved as _consent
		with data.gbo.register.participants as {}
	result.decision == false
	"NO_APPLICABLE_RULE" in {d.code | some d in fx.denied(result)}
	fx.refused_for(result, "INTEGRATOR_NOT_REGISTERED")
}

_unverifiable_input := fx.income(fx.hv, "", [2025], {})

test_unverifiable_consent_surfaces_consent_context_invalid if {
	result := gbo.response with input as _unverifiable_input
		with data.gbo.consent.resolved as {"context_valid": false, "status_available": false, "exists": false}
	result.decision == false
	fx.refused_for(result, "CONSENT_CONTEXT_INVALID")
}

# The engine reports the specific code the consent PIP gives.
test_unverifiable_consent_surfaces_its_invalid_code if {
	result := gbo.response with input as _unverifiable_input
		with data.gbo.consent.resolved as {
			"context_valid": false,
			"status_available": false,
			"exists": false,
			"invalid_code": "CONSENT_SIGNATURE_INVALID",
		}
	result.decision == false
	fx.refused_for(result, "CONSENT_SIGNATURE_INVALID")
}

# ── Delegated calls through the engine ───────────────────────────────────
# The mandate comes from the admission register (register.rego), never from
# input. The rule tests use a ready-made pip.integrator; these test the wiring.

_integrator := "99999999900000001100"

_registered := {_integrator: {
	"name": "Demo Integrator BV",
	"active": true,
	"allowed_source_peer_ids": ["99999999900000000200"],
	"acts_for": [{"peer_id": "99999999900000000300"}],
}}

_delegated_input(integrator) := object.union(
	_dvtp_input("consent:identity", [2025]),
	{"subject": {
		"id": integrator,
		"attributes": {"outway_delegator_peer_id": "99999999900000000300"},
	}},
)

test_delegated_call_by_registered_integrator_allowed if {
	result := gbo.response with input as _delegated_input(_integrator)
		with data.gbo.consent.resolved as _consent
		with data.gbo.register.participants as _registered
	result.decision == true
	result.context.granted[0].rule == "DVT0001"
}

test_delegated_call_by_unregistered_integrator_denied if {
	result := gbo.response with input as _delegated_input("99999999900000001199")
		with data.gbo.consent.resolved as _consent
		with data.gbo.register.participants as _registered
	result.decision == false
	fx.refused_for(result, "INTEGRATOR_NOT_REGISTERED")
}

# No admission register at all is a PIP failure, not a missing mandate: the
# consumer learns only that access was denied.
test_delegated_call_without_admission_register_is_pip_unavailable if {
	result := gbo.response with input as _delegated_input(_integrator)
		with data.gbo.consent.resolved as _consent
		with data.gbo.register.participants as null
	result.decision == false
	fx.client(result) == {"code": "ACCESS_DENIED"}
	fx.request_code(result) == {"code": "PIP_UNAVAILABLE"}
	fx.field_codes(result) == {"PIP_UNAVAILABLE"}
	some d in fx.denied(result)
	some t in d.trace
	"INTEGRATOR_REGISTER_UNAVAILABLE" in t.reasons
}

# An empty register is a register: nobody is admitted.
test_delegated_call_with_empty_admission_register_denied if {
	result := gbo.response with input as _delegated_input(_integrator)
		with data.gbo.consent.resolved as _consent
		with data.gbo.register.participants as {}
	fx.refused_for(result, "INTEGRATOR_NOT_REGISTERED")
}

# A direct call has no integrator, so the register is not needed.
test_direct_call_without_admission_register_allowed if {
	result := gbo.response with input as _dvtp_input("consent:identity", [2025])
		with data.gbo.consent.resolved as _consent
	result.decision == true
}

# A mandate in input is not one the policy read from the register: dropped,
# like pip.consent.
test_input_pip_integrator_is_not_trusted if {
	forged := {"integrator": _registered[_integrator]}
	req := object.union(_delegated_input(_integrator), {"context": {"pip": forged}})
	result := gbo.response with input as req
		with data.gbo.consent.resolved as _consent
		with data.gbo.register.participants as {}
	result.decision == false
	fx.refused_for(result, "INTEGRATOR_NOT_REGISTERED")
}

# Nor is the register's availability: only the engine decides it is missing.
test_input_pip_register_state_is_not_trusted if {
	forged := {"integrator_register": "unavailable"}
	req := object.union(_delegated_input(_integrator), {"context": {"pip": forged}})
	result := gbo.response with input as req
		with data.gbo.consent.resolved as _consent
		with data.gbo.register.participants as _registered
	result.decision == true
}

# Leaving the consent token out does not get a registered integrator into
# the PID regime: the EUDI rules check the peer that connects.
test_delegated_call_without_consent_token_denied if {
	req := object.union(fx.income(_integrator, "999991772", [2024], {}), {"subject": {"attributes": {"outway_delegator_peer_id": "99999999900000000300"}}})
	result := gbo.response with input as req
		with data.gbo.register.participants as _registered
	result.decision == false
}

# ── The mandate is the engine's, for every rule ─────────────────────────

_with_mandate(acts_for, active) := {_integrator: object.union(_registered[_integrator], {"acts_for": acts_for, "active": active})}

test_delegated_call_for_an_unregistered_provider_denied if {
	result := gbo.response with input as _delegated_input(_integrator)
		with data.gbo.consent.resolved as _consent
		with data.gbo.register.participants as _with_mandate([{"peer_id": "99999999900000000999"}], true)
	fx.refused_for(result, "INTEGRATOR_NOT_REGISTERED")
}

# During an upgrade the old register may still send rule IDs. Its LVG0001
# entry must not prevent DVT0001 from granting this request.
test_delegated_call_is_not_limited_to_a_rule_on_the_mandate if {
	result := gbo.response with input as _delegated_input(_integrator)
		with data.gbo.consent.resolved as _consent
		with data.gbo.register.participants as _with_mandate([{"peer_id": "99999999900000000300", "rules": ["LVG0001"]}], true)
	result.decision == true
	result.context.granted[0].rule == "DVT0001"
}

# One of several mandates is enough.
test_delegated_call_for_one_of_several_registered_providers_allowed if {
	result := gbo.response with input as _delegated_input(_integrator)
		with data.gbo.consent.resolved as _consent
		with data.gbo.register.participants as _with_mandate([{"peer_id": "99999999900000000999"}, {"peer_id": "99999999900000000300"}], true)
	result.decision == true
}

test_delegated_call_from_a_suspended_integrator_denied if {
	result := gbo.response with input as _delegated_input(_integrator)
		with data.gbo.consent.resolved as _consent
		with data.gbo.register.participants as _with_mandate(_registered[_integrator].acts_for, false)
	fx.refused_for(result, "INTEGRATOR_NOT_REGISTERED")
}

# The mandate without a rule ID keeps the refusals it had. A suspended
# integrator is refused whatever it is registered to act for: the mandate does
# not stand in for its own admission.
test_delegated_call_from_a_suspended_integrator_denied_whatever_its_mandates if {
	every acts_for in [
		[],
		[{"peer_id": "99999999900000000300"}],
		[{"peer_id": "99999999900000000999"}, {"peer_id": "99999999900000000300"}],
	] {
		result := gbo.response with input as _delegated_input(_integrator)
			with data.gbo.consent.resolved as _consent
			with data.gbo.register.participants as _with_mandate(acts_for, false)
		fx.refused_for(result, "INTEGRATOR_NOT_REGISTERED")
		fx.field_codes(result) == {"INTEGRATOR_NOT_REGISTERED"}
	}
}

# An active integrator without a mandate is refused: with an empty list, and
# with an entry that has no acts_for at all.
test_delegated_call_from_an_integrator_without_a_mandate_denied if {
	without_acts_for := {_integrator: object.remove(_registered[_integrator], ["acts_for"])}
	every participants in [_with_mandate([], true), without_acts_for] {
		result := gbo.response with input as _delegated_input(_integrator)
			with data.gbo.consent.resolved as _consent
			with data.gbo.register.participants as participants
		fx.refused_for(result, "INTEGRATOR_NOT_REGISTERED")
		fx.field_codes(result) == {"INTEGRATOR_NOT_REGISTERED"}
	}
}

# An unreachable register is not a missing mandate, also now the mandate
# names no rule: every field is refused as a PIP failure, and the consumer
# learns only that access was denied.
test_delegated_call_without_admission_register_refuses_every_field_as_pip_unavailable if {
	result := gbo.response with input as _delegated_input(_integrator)
		with data.gbo.consent.resolved as _consent
		with data.gbo.register.participants as null
	result.decision == false
	fx.client(result) == {"code": "ACCESS_DENIED"}
	fx.request_code(result) == {"code": "PIP_UNAVAILABLE"}
	fx.field_codes(result) == {"PIP_UNAVAILABLE"}
	every d in fx.denied(result) {
		every t in d.trace {
			"INTEGRATOR_REGISTER_UNAVAILABLE" in t.reasons
			not "INTEGRATOR_NOT_REGISTERED" in t.reasons
		}
	}
}

# The service provider cannot claim the delegator attribute for itself: a
# delegator equal to the connecting peer is a direct call, which needs no
# register.
test_delegator_equal_to_caller_is_a_direct_call if {
	req := object.union(_dvtp_input("consent:identity", [2025]), {"subject": {"attributes": {"outway_delegator_peer_id": fx.hv}}})
	result := gbo.response with input as req
		with data.gbo.consent.resolved as _consent
	result.decision == true
}

# The mandate comes after the rule's own reasons: an integrator that is no
# designated issuer and has no mandate is refused as no designated issuer.
# Both reasons are in the trace.
test_mandate_comes_after_the_rules_own_reasons if {
	req := object.union(fx.income(_integrator, "999991772", [2024], {}), {"subject": {"attributes": {"outway_delegator_peer_id": fx.hv}}})
	result := gbo.response with input as req
		with data.gbo.register.participants as _with_mandate([], true)
	fx.field_codes(result) == {"ACTOR_NOT_ALLOWED"}
	some d in fx.denied(result)
	d.trace == [{"rule": "EUD0001", "code": "ACTOR_NOT_ALLOWED", "reasons": ["ACTOR_NOT_ALLOWED", "INTEGRATOR_NOT_REGISTERED"]}]
}

# With a mandate for the provider only the rule's own reason is left: the
# mandate is the same for every rule, and admits the integrator to none.
test_mandate_for_the_provider_leaves_the_rules_own_reasons if {
	req := object.union(fx.income(_integrator, "999991772", [2024], {}), {"subject": {"attributes": {"outway_delegator_peer_id": fx.hv}}})
	result := gbo.response with input as req
		with data.gbo.register.participants as _registered
	fx.field_codes(result) == {"ACTOR_NOT_ALLOWED"}
	some d in fx.denied(result)
	d.trace == [{"rule": "EUD0001", "code": "ACTOR_NOT_ALLOWED", "reasons": ["ACTOR_NOT_ALLOWED"]}]
}

# ── A rule's code is its most fundamental reason ────────────────────────

# A token that does not verify fails most of the consent's conditions; the
# code names the token, the trace keeps the rest.
test_an_unverified_token_is_the_code_and_the_trace_keeps_the_rest if {
	result := gbo.response with input as _dvtp_input("consent:identity", [2025])
		with data.gbo.consent.resolved as {"context_valid": false, "status_available": false, "exists": false}
	fx.field_codes(result) == {"CONSENT_CONTEXT_INVALID"}
	some d in fx.denied(result)
	some t in d.trace
	t.code == "CONSENT_CONTEXT_INVALID"
	t.reasons[0] == "CONSENT_CONTEXT_INVALID"
	"CONSENT_WITHDRAWN" in t.reasons
	"CONSENT_ACTOR_MISMATCH" in t.reasons
}

# A reason the engine does not know still refuses, after the known ones; a
# new code can never let a field through.
_rule_with(deny) := {"test": {"r": {
	"rule_id": "R",
	"covers_fields": {"Query.ingeschrevenPersoon"},
	"deny": deny,
}}}

_person_only := fx.request(fx.hv, "bri", [fx.person("999991772")], {})

test_an_unknown_reason_refuses_after_the_known_ones if {
	result := gbo.response with input as _person_only
		with data.gbo.rules as _rule_with({"SOMETHING_NEW", "CONSENT_EXPIRED"})
	result.decision == false
	fx.denied(result)[0].trace == [{"rule": "R", "code": "CONSENT_EXPIRED", "reasons": ["CONSENT_EXPIRED", "SOMETHING_NEW"]}]
}

test_an_unknown_reason_alone_is_the_code if {
	result := gbo.response with input as _person_only
		with data.gbo.rules as _rule_with({"SOMETHING_NEW"})
	result.decision == false
	fx.field_codes(result) == {"SOMETHING_NEW"}
}

# ── A field is never dropped ─────────────────────────────────────────────
# A rule that does not evaluate (here: deny is not a set) leaves its field
# without a decision. That field is refused as a fault in the policy, not
# dropped while the other fields decide alone.
_broken_and_sound_rules := {"test": {
	"broken": {"rule_id": "BROKEN", "covers_fields": {"Query.ingeschrevenPersoon"}, "deny": "not a set"},
	"sound": {"rule_id": "SOUND", "covers_fields": {"BelastingjaarAangifte.belastingjaar"}, "deny": set()},
}}

test_a_field_without_a_decision_is_refused_not_dropped if {
	req := fx.request(fx.hv, "bri", [fx.person("999991772"), fx.year], {})
	result := gbo.response with input as req with data.gbo.rules as _broken_and_sound_rules
	result.decision == false
	fx.client(result) == {"code": "ACCESS_DENIED"}
	fx.request_code(result) == {"code": "CONFIG_ERROR", "subcode": "RULE_NOT_EVALUABLE"}
	[[d.index, d.code] | some d in fx.denied(result)] == [[0, "RULE_NOT_EVALUABLE"]]
}
