package gbo.rules.eudi.eud0003

# EUD0003 — VAT registration for a business wallet attestation.
#
# Grants a designated issuer the current VAT registration of one company. No
# consent token: the company asks for its own attestation, and is named by the
# KvK number the issuance derived from the owner identification data (EBWOID)
# the business wallet disclosed. Its fields are disjoint from the other EUDI
# rules'.
#
# Not checked here: the EBWOID's signature and status (the issuance verifies
# them before it asks), who acts for the company, the wallet certificate and
# the attestation type. The source answers only a current registration, a
# source invariant tested there.

import data.gbo.lib
import data.gbo.rules.eudi.helper

rule_id := "EUD0003"

# "pid" is the engine's name for a request without a consent token; no PID is
# involved here. With a token the consent rules judge the request, and
# ORG_ID_NOT_PRESENT below denies anyway.
regime := "pid"

services := {"bri"}

# Every field is listed, so a field added to the type later is refused until
# it is added here.
covers_types := set()

covers_fields := {
	"Query.btwRegistratie",
	"BtwRegistratie.btwIdentificatienummer",
	"BtwRegistratie.naam",
	"BtwRegistratie.begindatum",
	"BtwRegistratie.intracommunautaireTransacties",
	"BtwRegistratie.statutaireNaam",
	"BtwRegistratie.euid",
}

# ── The caller ───────────────────────────────────────────────────────────────

deny contains "ORG_ID_NOT_PRESENT" if helper.consent_token_presented

deny contains "ACTOR_NOT_ALLOWED" if not helper.issuer_designated

# ── The question ─────────────────────────────────────────────────────────────

# The company, in the root field's argument.
deny_field[i] contains "ORG_ID_NOT_PRESENT" if {
	some i, f in lib.fields
	lib.key(f) == "Query.btwRegistratie"
	not helper.names_a_company(f, "kvkNummer")
}
