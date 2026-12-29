package gbo.consent_test

import data.gbo
import data.gbo.consent
import data.gbo.fixtures_test as fx

# The consent PIP end to end: real ES256 tokens, the register mocked at
# http.send. Tests through gbo.response assert the deny reason; tests on
# consent.resolved assert the attribute itself.

# Test-only P-256 key standing in for the consent register's signing key.
_register_key := {
	"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig",
	"kid": "gbo-consent-demo-1",
	"x": "4O4Kt3X3NCcX_gQM8J3X0aGLkyP9HzBfZCE_OM9AsME",
	"y": "zUlXMsrXeNjr66eKLtn1XI4HUEzO8st-RHWCLJaDjwY",
	"d": "GEiyqKchkG7x9jVF8gyCx4eYPUF7DyajUHW9HwNxqjw",
}

# Any other key, naming the register's kid: a forgery claiming the real key.
_forger_key := object.union(_register_key, {
	"x": "1ju7YaeBZhAiBBy60y9rvBlk1tJzMa4C-3KgTmNqPRw",
	"y": "3vSssBZ_msJpVXUnI9eA6bj8NgHIUCSBOri6BmwjjEA",
	"d": "9JUBrfnzt3Uc7txJ2qxyeJ-H-KpP18qXZfPjDPeUz98",
})

_jwks := {"keys": [object.remove(_register_key, ["d"])]}

_register := "http://consent-register:4002"

_outway := "http://pdp-outway:8080/consent-status"

# Pinned so the tests use the defaults, whatever the shell exports.
_env := {"env": {}}

# 2026-07-06T12:00:00Z, the evaluation time every input carries.
_now := 1783339200

_header := {"alg": "ES256", "typ": "gbo-consent+jwt", "kid": "gbo-consent-demo-1"}

_claims_expiring(exp) := {
	"iss": "https://consent-register.gbo.test",
	"aud": ["gbo:dvtp:pdp"],
	"iat": _now - 60,
	"nbf": _now - 60,
	"exp": exp,
	"valid_until": time.format(exp * 1000000000),
	"jti": "jti-1",
	"consent_id": "c-signed",
	"encrypted_subject": {"99999999900000000200": {
		"identity": {"key_set_version": 20260101, "value": "dmFsdWU="},
		"pseudonym": {"key_set_version": 20260101, "value": "cHNldWRv"},
	}},
	"scopes": ["bd:ib:2025"],
	"dienstverlener_oin": "99999999900000000300",
}

_claims := _claims_expiring(_now + 3600)

_sign(header, claims) := io.jwt.encode_sign(header, claims, _register_key)

_token := _sign(_header, _claims)

# Two fields suffice: these tests are about the token and the register, and
# every extra field runs the whole cascade in these already slow tests.
_request(headers) := fx.request(
	fx.hv,
	"bri",
	[fx.person("consent:identity"), fx.declarations(fx.literal([2025]))],
	object.union(object.union(fx.headers, {"Fsc-Transaction-Id": "tx-330"}), headers),
)

_bearer(token) := concat(" ", ["Bearer", token])

_input(token) := _request({"Authorization": _bearer(token)})

# ── The register, mocked at http.send ──────────────────────────────────────
# The mocks answer only a request with a timeout and raise_error false, and
# the status only an uncached one. A policy that dropped either would fail the
# ALLOW test: that pins "no cache in the revocation path".

_well_formed(req) if {
	req.timeout != ""
	req.raise_error == false
}

_uncached(req) if {
	not req.cache
	not req.force_cache
}

_keys(req) := {"status_code": 200, "body": _jwks} if {
	_well_formed(req)
	req.url == sprintf("%s/.well-known/jwks.json", [_register])
}

_status(req, status) := {"status_code": 200, "body": {"consent_id": "c-signed", "status": status}} if {
	_well_formed(req)
	_uncached(req)
	req.url == sprintf("%s/consents/c-signed/status", [_outway])
}

_network_error := {"status_code": 0, "error": {"code": "eval_http_send_network_error", "message": "dial tcp: connection refused"}}

_register_active(req) := _keys(req)

_register_active(req) := _status(req, "ACTIVE")

_register_revoked(req) := _keys(req)

_register_revoked(req) := _status(req, "REVOKED")

_register_unknown_status(req) := _keys(req)

_register_unknown_status(req) := _status(req, "SUSPENDED")

_register_consent_unknown(req) := _keys(req)

_register_consent_unknown(req) := {"status_code": 404, "body": {"error": "consent not found"}} if {
	req.url == sprintf("%s/consents/c-signed/status", [_outway])
}

_register_down(_) := _network_error

# The keys answer, as they would from cache; the status call fails.
_register_status_down(req) := _keys(req)

_register_status_down(req) := _network_error if endswith(req.url, "/status")

_on_active(token) := r if {
	r := {"consent": consent.resolved, "response": gbo.response} with input as _input(token) with http.send as _register_active with opa.runtime as _env
}

_on_revoked(token) := r if {
	r := {"consent": consent.resolved, "response": gbo.response} with input as _input(token) with http.send as _register_revoked with opa.runtime as _env
}

_on_unknown_status(token) := r if {
	r := {"consent": consent.resolved, "response": gbo.response} with input as _input(token) with http.send as _register_unknown_status with opa.runtime as _env
}

_on_consent_unknown(token) := r if {
	r := {"consent": consent.resolved, "response": gbo.response} with input as _input(token) with http.send as _register_consent_unknown with opa.runtime as _env
}

_on_down(token) := r if {
	r := {"consent": consent.resolved, "response": gbo.response} with input as _input(token) with http.send as _register_down with opa.runtime as _env
}

_on_status_down(token) := r if {
	r := {"consent": consent.resolved, "response": gbo.response} with input as _input(token) with http.send as _register_status_down with opa.runtime as _env
}

# The code every denied field carries: a consent problem fails them all alike.
_reason(r) := code if {
	codes := fx.field_codes(r.response)
	count(codes) == 1
	some code in codes
}

# The consumer learns only that access was denied; the trace says which
# check of the consent PIP failed.
_server_problem(r, check) if {
	r.response.decision == false
	fx.client(r.response) == {"code": "ACCESS_DENIED"}
	fx.request_code(r.response) == {"code": "PIP_UNAVAILABLE"}
	some d in fx.denied(r.response)
	some t in d.trace
	check in t.reasons
}

# ── Active consent ──────────────────────────────────────────────────────────

test_active_consent_allows if {
	r := _on_active(_token)
	r.response.decision == true
	r.response.context.granted[0].rule == "DVT0001"
}

test_active_consent_resolves_the_signed_claims if {
	c := _on_active(_token).consent
	c.context_valid == true
	c.status_available == true
	c.exists == true
	c.withdrawn == false
	c.dienstverlener_oin == "99999999900000000300"
	c.granted_scopes == ["bd:ib:2025"]
	c.consent_id == "c-signed"
}

# The register's answer is not in input, so the response must carry it.
test_response_carries_the_resolved_consent if {
	r := _on_active(_token)
	r.response.context.pip.consent == r.consent
}

# ── Revocation ──────────────────────────────────────────────────────────────

test_revoked_consent_denies_withdrawn if {
	_reason(_on_revoked(_token)) == "CONSENT_WITHDRAWN"
}

# Same token, one evaluation apart: the register's answer is read afresh.
test_revocation_takes_effect_on_the_next_request if {
	_on_active(_token).response.decision == true
	_on_revoked(_token).response.decision == false
}

# Nothing lets http.send serve the status from cache, and a failure yields a
# response rather than an error.
test_status_request_is_uncached_and_bounded if {
	req := consent._status_request with input as _input(_token) with opa.runtime as _env
	count({"cache", "force_cache"} & object.keys(req)) == 0
	req.raise_error == false
	req.timeout == "2s"
}

test_status_request_goes_through_the_outway if {
	req := consent._status_request with input as _input(_token) with opa.runtime as _env
	req.url == sprintf("%s/consents/c-signed/status", [_outway])
}

test_keys_come_from_the_register_directly if {
	req := consent._jwks_request with opa.runtime as _env
	req.url == sprintf("%s/.well-known/jwks.json", [_register])
}

test_status_request_carries_the_transaction_id if {
	req := consent._status_request with input as _input(_token) with opa.runtime as _env
	req.headers["Fsc-Transaction-Id"] == "tx-330"
}

test_status_request_falls_back_to_the_request_id if {
	req := consent._status_request with input as object.union(
		_input(_token),
		{"context": {"headers": {"Fsc-Transaction-Id": "", "X-Request-ID": "req-465"}}},
	)
		with opa.runtime as _env
	req.headers["Fsc-Transaction-Id"] == "req-465"
}

# ── Trace context on the status request ────────────────────────────────────
# The register's record joins the request's trace, under a span of the
# lookup's own rather than the caller's.

_callers_trace := "4bf92f3577b34da6a3ce929d0e0e4736"

_callers_span := "00f067aa0ba902b7"

_traced(headers, context) := object.union(_request(headers), {"context": context})

_status_traceparent(req) := tp if {
	status_request := consent._status_request with input as req with opa.runtime as _env
	tp := status_request.headers.traceparent
}

_is_traceparent(tp) if regex.match(`^00-[0-9a-f]{32}-[0-9a-f]{16}-01$`, tp)

test_status_request_takes_the_callers_trace if {
	tp := _status_traceparent(_request({
		"Authorization": _bearer(_token),
		"Traceparent": sprintf("00-%s-%s-01", [_callers_trace, _callers_span]),
	}))
	_is_traceparent(tp)
	substring(tp, 3, 32) == _callers_trace
	substring(tp, 36, 16) != _callers_span
}

test_status_request_takes_the_traceparent_openftv_lifted if {
	tp := _status_traceparent(_traced(
		{"Authorization": _bearer(_token)},
		{"traceparent": sprintf("00-%s-%s-01", [_callers_trace, _callers_span])},
	))
	substring(tp, 3, 32) == _callers_trace
}

test_status_request_falls_back_to_the_transaction_id if {
	tp := _status_traceparent(_request({
		"Authorization": _bearer(_token),
		"Fsc-Transaction-Id": "0af76519-16cd-43dd-8448-eb211c80319c",
	}))
	_is_traceparent(tp)
	substring(tp, 3, 32) == "0af7651916cd43dd8448eb211c80319c"
}

test_status_request_without_a_usable_trace_carries_none if {
	req := consent._status_request with input as _request({"Authorization": _bearer(_token), "traceparent": "garbage"})
		with opa.runtime as _env
	not req.headers.traceparent
	req.headers["Fsc-Transaction-Id"] == "tx-330"
}

test_unknown_consent_denies_not_found if {
	_reason(_on_consent_unknown(_token)) == "CONSENT_NOT_FOUND"
}

# ── An unreachable or unhelpful register is a server problem ──────────────

test_unreachable_register_denies_with_pip_unavailable if {
	r := _on_down(_token)
	_reason(r) == "PIP_UNAVAILABLE"
	_server_problem(r, "CONSENT_KEYS_UNAVAILABLE")
}

test_status_unreachable_denies_with_pip_unavailable if {
	r := _on_status_down(_token)
	r.consent.context_valid == true
	_reason(r) == "PIP_UNAVAILABLE"
	_server_problem(r, "CONSENT_STATUS_UNAVAILABLE")
}

test_unexpected_status_denies_with_pip_unavailable if {
	r := _on_unknown_status(_token)
	_reason(r) == "PIP_UNAVAILABLE"
	_server_problem(r, "CONSENT_STATUS_UNAVAILABLE")
}

# ── A token the register did not sign ──────────────────────────────────────

test_forged_signature_denies if {
	forged := io.jwt.encode_sign(_header, _claims, _forger_key)
	_reason(_on_active(forged)) == "CONSENT_SIGNATURE_INVALID"
}

# A real signature over altered claims: another citizen's encrypted identity.
test_tampered_claims_deny if {
	[header, _, signature] := split(_token, ".")
	payload := base64url.encode_no_pad(json.marshal(object.union(_claims, {"encrypted_subject": {"99999999900000000200": {"identity": {"key_set_version": 20260101, "value": "b3RoZXI="}}}})))
	_reason(_on_active(concat(".", [header, payload, signature]))) == "CONSENT_SIGNATURE_INVALID"
}

test_unknown_key_denies if {
	token := _sign(object.union(_header, {"kid": "retired-key"}), _claims)
	_reason(_on_active(token)) == "CONSENT_SIGNATURE_INVALID"
}

# Algorithm confusion: an HMAC token keyed with the register's public key.
test_symmetric_algorithm_denies if {
	token := io.jwt.encode_sign(object.union(_header, {"alg": "HS256"}), _claims, {"kty": "oct", "k": _register_key.x})
	_reason(_on_active(token)) == "CONSENT_SIGNATURE_INVALID"
}

test_not_a_jwt_denies if {
	_reason(_on_active("not-a-jwt")) == "CONSENT_SIGNATURE_INVALID"
}

# ── Time claims ─────────────────────────────────────────────────────────────

test_expired_token_denies_token_expired if {
	token := _sign(_header, _claims_expiring(_now - 3600))
	_reason(_on_active(token)) == "CONSENT_TOKEN_EXPIRED"
}

# Within the 30s leeway the token verifies; the consent's own validity
# window denies it instead.
test_expiry_within_clock_skew_verifies if {
	r := _on_active(_sign(_header, _claims_expiring(_now - 20)))
	r.consent.context_valid == true
	_reason(r) == "CONSENT_EXPIRED"
}

test_not_before_within_clock_skew_verifies if {
	token := _sign(_header, object.union(_claims, {"nbf": _now + 20, "iat": _now + 20}))
	_on_active(token).consent.context_valid == true
}

test_not_before_beyond_clock_skew_denies if {
	token := _sign(_header, object.union(_claims, {"nbf": _now + 60}))
	c := _on_active(token).consent
	c.invalid_code == "CONSENT_CONTEXT_INVALID"
	contains(c.invalid_reason, "not yet valid")
}

# ── Other claims ────────────────────────────────────────────────────────────

# One test per violation, so a slow runner never has to fit a series of
# signatures into one test's time limit.
_denies_context_invalid(header, claims) if {
	_reason(_on_active(_sign(header, claims))) == "CONSENT_CONTEXT_INVALID"
}

test_wrong_issuer_denies_context_invalid if {
	_denies_context_invalid(_header, object.union(_claims, {"iss": "https://elsewhere.test"}))
}

test_wrong_audience_denies_context_invalid if {
	_denies_context_invalid(_header, object.union(_claims, {"aud": ["gbo:other"]}))
}

test_wrong_type_denies_context_invalid if {
	_denies_context_invalid(object.union(_header, {"typ": "JWT"}), _claims)
}

test_missing_jti_denies_context_invalid if {
	_denies_context_invalid(_header, object.remove(_claims, ["jti"]))
}

test_missing_scopes_denies_context_invalid if {
	_denies_context_invalid(_header, object.remove(_claims, ["scopes"]))
}

# exp may lie before valid_until (a short-lived proof of a longer consent),
# never after it. The default claims have exp equal to valid_until.
test_exp_before_valid_until_allows if {
	token := _sign(_header, object.union(_claims, {"valid_until": "2030-01-01T00:00:00Z"}))
	_on_active(token).response.decision == true
}

test_exp_equal_to_valid_until_allows if {
	_claims.valid_until == time.format(_claims.exp * 1000000000)
	_on_active(_token).response.decision == true
}

test_exp_one_second_before_valid_until_allows if {
	token := _sign(_header, object.union(_claims, {"valid_until": time.format((_claims.exp + 1) * 1000000000)}))
	_on_active(token).response.decision == true
}

test_exp_after_valid_until_denies_context_invalid if {
	token := _sign(_header, object.union(_claims, {"valid_until": time.format((_claims.exp - 1) * 1000000000)}))
	c := _on_active(token).consent
	c.invalid_code == "CONSENT_CONTEXT_INVALID"
	contains(c.invalid_reason, "exp is after valid_until")
}

test_valid_until_not_rfc3339_denies_context_invalid if {
	_denies_context_invalid(_header, object.union(_claims, {"valid_until": "2030-01-01"}))
}

_with_encrypted_subject(value) := object.union(object.remove(_claims, ["encrypted_subject"]), {"encrypted_subject": value})

test_missing_encrypted_subject_denies_context_invalid if {
	_denies_context_invalid(_header, object.remove(_claims, ["encrypted_subject"]))
}

test_empty_encrypted_subject_denies_context_invalid if {
	_denies_context_invalid(_header, _with_encrypted_subject({}))
}

test_encrypted_subject_not_an_object_denies_context_invalid if {
	_denies_context_invalid(_header, _with_encrypted_subject("PI-abc123"))
}

test_party_without_a_pseudonym_denies_context_invalid if {
	_denies_context_invalid(_header, _with_encrypted_subject({"99999999900000000200": {"identity": {"key_set_version": 20260101, "value": "dmFsdWU="}}}))
}

test_encrypted_subject_shape_before_pseudonyms_denies_context_invalid if {
	_denies_context_invalid(_header, _with_encrypted_subject({"99999999900000000200": {"identifier_type": "Identity", "key_set_version": 20260101, "value": "dmFsdWU="}}))
}

test_single_audience_string_verifies if {
	token := _sign(_header, object.union(_claims, {"aud": "gbo:dvtp:pdp"}))
	_on_active(token).consent.context_valid == true
}

# ── Finding the token ───────────────────────────────────────────────────────

test_header_name_and_scheme_are_case_insensitive if {
	every headers in [
		{"authorization": _bearer(_token)},
		{"AUTHORIZATION": concat(" ", ["bEaReR", _token])},
	] {
		c := consent.resolved with input as _request(headers) with http.send as _register_active with opa.runtime as _env
		c.context_valid
	}
}

# Not reachable through an Inway, which sends Go's canonical header names.
test_two_tokens_are_not_resolved_by_picking_one if {
	other := _sign(_header, object.union(_claims, {"jti": "jti-2"}))
	c := consent.resolved with input as _request({"Authorization": _bearer(_token), "authorization": _bearer(other)}) with http.send as _register_active with opa.runtime as _env
	c.invalid_code == "CONSENT_CONTEXT_INVALID"
	c.invalid_reason == "more than one consent token"
}

# The Inway joins two Authorization values with ",", which is no JWT.
test_two_authorization_values_are_not_resolved_by_picking_one if {
	other := _sign(_header, object.union(_claims, {"jti": "jti-2"}))
	c := consent.resolved with input as _request({"Authorization": concat(",", [_bearer(_token), _bearer(other)])}) with http.send as _register_active with opa.runtime as _env
	not c.context_valid
	c.invalid_code == "CONSENT_SIGNATURE_INVALID"
}

test_no_token_resolves_no_consent if {
	not consent.resolved with input as _request({}) with http.send as _register_active with opa.runtime as _env
}

test_empty_token_is_not_consent_evidence if {
	every value in ["Bearer", "Bearer ", ""] {
		not consent.resolved with input as _request({"Authorization": value}) with http.send as _register_active with opa.runtime as _env
	}
}

test_other_auth_scheme_is_not_a_consent if {
	every value in [concat(" ", ["DPoP", _token]), "Basic dXNlcjpwYXNz"] {
		not consent.resolved with input as _request({"Authorization": value}) with http.send as _register_active with opa.runtime as _env
	}
}

# The former consent header no longer counts: the request is judged without
# consent.
test_the_former_consent_header_is_no_consent if {
	not consent.resolved with input as _request({"X-GBO-Consent-Token": _token}) with http.send as _register_active with opa.runtime as _env
}

# Any Bearer token is taken as the consent token, so one that is none is
# denied, not passed on as a request without consent.
test_a_bearer_token_that_is_no_consent_token_is_denied if {
	foreign := io.jwt.encode_sign(_header, object.union(_claims, {"iss": "https://gateway.example"}), _forger_key)
	every token in ["ey.foreign.token", foreign, concat(" ", [_token, "d"])] {
		c := consent.resolved with input as _request({"Authorization": _bearer(token)}) with http.send as _register_active with opa.runtime as _env
		not c.context_valid
		c.invalid_code == "CONSENT_SIGNATURE_INVALID"
	}
}

# ── Configuration ───────────────────────────────────────────────────────────

test_register_location_is_operator_configuration if {
	cfg := consent.config with opa.runtime as {"env": {
		"GBO_CONSENT_URL": "http://register.example:8080",
		"GBO_CONSENT_AUDIENCE": "aud-x",
	}}
	cfg.url == "http://register.example:8080"
	cfg.audience == "aud-x"
	cfg.issuer == "https://consent-register.gbo.test"
}

# ── Which token, PDP and sidecar alike ─────────────────────────────────────
# Headers as the source's Inway receives them, and the token the PDP verifies
# and the sidecar uses ("" for none). The Inway hands the PDP each header's
# values joined with ",". services/bron-sidecar reads this table (main_test.go):
# keep it plain JSON between the markers.

# BEGIN consent token cases
_token_cases := [
	{"name": "a Bearer token", "headers": {"Authorization": ["Bearer a.b.c"]}, "want": "a.b.c"},
	{"name": "the scheme in another case", "headers": {"Authorization": ["bEARER a.b.c"]}, "want": "a.b.c"},
	{"name": "spaces around the value", "headers": {"Authorization": [" Bearer a.b.c "]}, "want": "a.b.c"},
	{"name": "no token", "headers": {}, "want": ""},
	{"name": "an empty Authorization", "headers": {"Authorization": [""]}, "want": ""},
	{"name": "another scheme", "headers": {"Authorization": ["DPoP a.b.c"]}, "want": ""},
	{"name": "Bearer without a token", "headers": {"Authorization": ["Bearer"]}, "want": ""},
	{"name": "a tab after the scheme", "headers": {"Authorization": ["Bearer\ta.b.c"]}, "want": ""},
	{"name": "two spaces after the scheme", "headers": {"Authorization": ["Bearer  a.b.c"]}, "want": " a.b.c"},
	{"name": "Bearer with a third part", "headers": {"Authorization": ["Bearer a.b.c d"]}, "want": "a.b.c d"},
	{"name": "two Authorization values", "headers": {"Authorization": ["Bearer a.b.c", "Bearer d.e.f"]}, "want": "a.b.c,Bearer d.e.f"},
	{"name": "only the former X-GBO-Consent-Token header", "headers": {"X-Gbo-Consent-Token": ["a.b.c"]}, "want": ""},
	{"name": "the former header beside a Bearer token", "headers": {"X-Gbo-Consent-Token": ["d.e.f"], "Authorization": ["Bearer a.b.c"]}, "want": "a.b.c"},
]

# END consent token cases

_inway_headers(headers) := {name: concat(",", values) | some name, values in headers}

test_the_token_cases if {
	every c in _token_cases {
		_picks(_inway_headers(c.headers), c.want)
	}
}

_picks(headers, "") if not consent.present with input as _request(headers) with opa.runtime as _env

_picks(headers, want) if {
	want != ""
	consent.token == want with input as _request(headers) with opa.runtime as _env
}
