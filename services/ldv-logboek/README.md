# ldv-logboek — Logboek Dataverwerkingen

One image, one instance per logbook: `logboek-bd` (Belastingdienst),
`logboek-brp` (RvIG), `logboek-afnemer` (Hypotheek-BV, the demo consumer), for
the voorziening itself `logboek-toestemming` (consent register and portal) and
`logboek-eudi-adapter`, and for the LVG/Installatie Register pilot `logboek-lvg`
and `logboek-ir` ([`docs/lvg-ir.md`](../../docs/lvg-ir.md)). Each source has a
second one for its deliveries under a consent: `logboek-levering-bd`,
`logboek-levering-brp` and `logboek-levering-lvg`. A Verantwoordelijke may keep
more than one logbook; the read extension then treats each as a separate
application with its own read API. Nothing in the code knows about a particular
organisation — an instance is "the Belastingdienst's" because of the
organisation whose register it takes and the components configured to write to
it.

LDV has each Verantwoordelijke log its own processing, with only trace metadata
crossing a boundary, so a shared logbook would be the wrong shape however
convenient it looks in a demo. What ties the three together is one trace id, not
one store.

Implements the write side of
[Logius LDV v1.0.0](https://logius-standaarden.github.io/logboek-dataverwerkingen/):
the third of the three logging standards this chain follows, alongside the
Authorization Decision Log (PDP decisions) and FSC-Logging (transport
transactions).

## What this would be in production

You would not build this service. It exists here because the demo simulates
three organisations at once, and each of them needs a logbook to write to.

**Ownership.** LDV puts the logbook with the Verantwoordelijke. In production
the Belastingdienst and RvIG each run their own; GBO neither builds nor operates
those. GBO runs its own, for its own processing, and ships the _client_ — the
contract about record shape, mandatory attributes, confirmation and no sampling
— to everyone else in the chain. Ten near-identical instances are a simulation
artefact, not an architecture proposal.

**What you would run instead.** The record is OTel-shaped and the standard
recommends OTLP, so the obvious route is an OTLP pipeline with a deliberately
non-sampling collector configuration and an audit store behind it — not Loki.
The catch is the requirement that makes LDV different: confirmation per record.
A default collector batches and queues, so the producer gets an acknowledgement
that guarantees nothing. That is configurable, but it has to be designed rather
than assumed, which is why this demo speaks plain HTTP: the confirmation is then
unmistakable. An organisation that already has a verwerkingenlogging facility
should adapt to it; the LDV interface is small enough.

**One way this design would not survive production.**

_Nothing here is tamper-evident._ — see below. The logbook is no longer on the
critical path: every producer spools locally and delivers afterwards, so an
outage delays records rather than failing requests.

The store accepts `UPDATE` and `DELETE` like any other SQLite database, and a
logbook an operator can edit is not evidence. Production wants WORM storage,
hash chaining or an external notary. That sits under the same governance
question as retention (Q-08), but it is also a storage decision made early
rather than late.

## Why this is not the observability pipeline

LDV reuses the OpenTelemetry log-record shape, which invites the conclusion that
the existing OTel spans could be relabelled. They cannot (REQ-32):

|              | OTel spans → Jaeger/Loki | LDV records → logboek                               |
| ------------ | ------------------------ | --------------------------------------------------- |
| about        | technical operations     | Dataverwerkingen                                    |
| completeness | best-effort              | every processing, or the processing does not happen |
| sampling     | allowed                  | never                                               |
| write        | fire-and-forget, batched | confirmed synchronously                             |
| retention    | short                    | audit lifecycle                                     |

Same pipes, different content and different guarantees. Loki, Jaeger and Grafana
are untouched by this service; the logbooks are additional, separate stores.

## The record

An OTel-shaped log record with the mandatory fields — `trace_id`, `span_id`,
`status`, `name`, `start_time`, `end_time`, `attributes`, optionally
`parent_span_id` and `resource` — and three mandatory `dpl.core.` attributes:

```json
{
  "trace_id": "0af7651916cd43dd8448eb211c80319c",
  "span_id": "b7ad6b7169203331",
  "parent_span_id": "00f067aa0ba902b7",
  "name": "dataverwerking.bronbevraging",
  "status": "OK",
  "start_time": 1788343200000,
  "end_time": 1788343201500,
  "resource": { "attributes": { "service.name": "graphql-server" } },
  "attributes": {
    "dpl.core.processing_activity_id": "https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten/bd-ib-2025/v1",
    "dpl.core.data_subject_id": "LP-5b1f0e8a2c47d9e3a6b0f1c2",
    "dpl.core.data_subject_id_type": "logboek-pseudoniem",
    "dpl.core.foreign_operation.processor": "https://fsc.gbo.overheid.nl/peers/AAAABBBBCCCCDDDDEEEE"
  }
}
```

Times are `uint64` milliseconds since the epoch and `resource` nests under
`attributes` because §3.2.2 says so; `processing_activity_id` and
`foreign_operation.processor` are a URI and a URL for the same reason. The read
extension answers in a different shape — camelCase, RFC 3339, nested attributes
— and that translation happens at the read boundary.

### Trace Context

§3.1 is unambiguous: when HTTP carries a dataverwerking between applications,
W3C Trace Context **MUST** be used, and an action started by another action
takes the caller's `trace_id` over unchanged and records its `span_id` as
`parent_span_id` (§3.3.1). So the chain correlates on `traceparent`, and every
component reads it before anything else. FSC forwards `traceparent` between
peers untouched.

**The `Fsc-Transaction-Id` is not the trace id.** FSC gives every transaction
its own id and validates it as a UUID v7, so one processing that crosses FSC
more than once — a consumer that calls two sources, a source that calls onwards
— carries several transaction ids while its trace id stays one. The two are
linked where the standards link them: the ADL records `adl.fsc.transaction_id`
next to `trace_id`, and the FSC transaction log keys on the transaction id.

The transaction id is still the fallback for a hop that arrives without
`traceparent`. At the entry of a chain the first component ties its trace to the
transaction id it mints, so for a request that crosses FSC once the trace id,
the ADL's transaction id and the txlog carry the same value.

One hop does not carry `traceparent` on the wire: the FSC Inway calls the PDP on
a fresh context, with only `X-Request-Id` (the transaction id) as a header. It
does copy the original request's headers into the AuthZEN context, `traceparent`
included, and that is where the PDP reads the request's trace from when it asks
the consent register for a status.

How a reader follows a chain across logbooks is described in
[`docs/ldv`](../../docs/ldv/README.md).

### Never the BSN

`dpl.core.data_subject_id` carries a pseudonym, never a BSN (REQ-60/REQ-72), and
`dpl.core.data_subject_id_type` says which pseudonym space it lives in:

| type                 | meaning                                                                                                                                                                                                                                     |
| -------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `consent-id`         | the consent a service provider acted under. It holds no identifier of the citizen: the consent token carries the citizen only in values encrypted for the sources. A consent is about exactly one citizen, which the consent register knows |
| `logboek-pseudoniem` | a key-derived, logbook-local reference, derived with the Verantwoordelijke's own key: what a source names the Betrokkene by, and what the EUDI adapter uses                                                                                 |
| `portal-subject`     | the portal-scoped reference the consent portal derives, and the only identifier the consent register ever holds                                                                                                                             |
| `brp-persoon-id`     | RvIG's own record identifier, for someone named in a certificate about another person                                                                                                                                                       |

`brp-persoon-id` is deliberately not a pseudonym. It names a Betrokkene the
source has no pseudonym for — a relative of the deceased, who never asked for
anything — and it is acceptable precisely because the record never leaves RvIG's
own logbook. A record crossing an organisation boundary would need a pseudonym.

The pseudonym key is per Verantwoordelijke, not shared: one key would make the
same citizen recognisable across organisations' logbooks, which is exactly what
a logbook-local pseudonym must not do.

`logboek-pseudoniem` is a demo stand-in: HMAC-SHA-256 over the BSN with a
per-Verantwoordelijke key, truncated. Stable within one Verantwoordelijke,
meaningless outside it. A real chain would name the Betrokkene by a pseudonym it
was _given_; the fact that the EUDI flow has none to give is a gap this makes
visible rather than papers over.

The logbook does not take the producers' word for it. Every write is scanned for
a nine-digit run that passes the elfproef — in attribute values (including
numbers and nested structures), the record name and the resource — and refused
if one is found. A pseudonymisation bug in one component therefore fails loudly
at the boundary instead of writing a BSN into a store meant to be retained.

## The verwerkingsactiviteiten register (a stand-in)

Every record must name a **resolvable, versioned** verwerkingsactiviteit. The
register is one read-only file for the whole chain,
[`registers/verwerkingsactiviteiten.json`](../../registers/verwerkingsactiviteiten.json),
derived from the dienstencatalogus scope definitions (`bd:ib:2025`,
`bd:ib:2024`) plus the infrastructural processings around them. Every activity
lives under one fictitious base address,
`https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten`: an
activity's URI is that base plus `activiteitcode` plus `versie`. Each activity
names its `verantwoordelijke`; the code prefix (`bd-`, `brp-`, `lvg-`, `ir-`,
`hbv-`, `gbo-`) keeps the codes unique.

Each logbook loads the file at start (`REGISTER_PATH`), checks all of it, and
accepts the activities of its own organisation (`REGISTER_VERANTWOORDELIJKE`).
It does not start on an invalid file, nor when its organisation has no
activities in it. Compose mounts `registers/` read-only, so a change applies
after a restart; the image also carries the file, so an instance runs without a
mount. No register service is involved: a logbook never refuses a record because
a register is unavailable. As the base address no longer tells logbooks apart,
`LDV_LOGBOOK_ID` is required.

**Demo shortcut.** One fictitious central register stands in for the Register
van Verwerkingsactiviteiten each Verantwoordelijke publishes itself. In a real
chain an activity's URI would start with the base address of the organisation
responsible for it, and a reader would resolve it there.

The logbook serves its register, for whoever reads it:

```
GET /verwerkingsactiviteiten              → the index
GET /verwerkingsactiviteiten/bd-ib-2025/v1 → one entry
```

The consent register and the developer portal do not read these endpoints: they
mount the same file and describe a URI from it.

**This is not an RvVA.** It has no legal status. Whether the real thing extends
the dienstencatalogus or becomes a separate facility is an open question; the
stand-in exists to make that gap tangible without blocking, and every served
entry carries a disclaimer saying so.

A logbook accepts the activities of its Verantwoordelijke. GBO has two logbooks,
so each accepts all of GBO's activities, not only those of its own system. The
references below and in the trees under
[Which flow lands where](#which-flow-lands-where) are short for the full URI a
record carries, `<base_uri>/<activiteitcode>/<versie>`. The Belastingdienst's:

| reference                           | Dataverwerking                                        | logged by        |
| ----------------------------------- | ----------------------------------------------------- | ---------------- |
| `bd-identiteit-ontsleuteling/v1`    | reading the encrypted identity from the consent token | `bron-sidecar`   |
| `bd-bronquery-doorgifte/v1`         | receiving and forwarding a bronbevraging              | `bron-sidecar`   |
| `bd-bronquery-doorgifte-bedrijf/v1` | the same for a bronbevraging about a company          | `bron-sidecar`   |
| `bd-ib-2025/v1`                     | verstrekking inkomensgegevens IB 2025                 | `graphql-server` |
| `bd-ib-2024/v1`                     | verstrekking inkomensgegevens IB 2024                 | `graphql-server` |
| `bd-btw-registratie/v1`             | verstrekking of the VAT registration of a company     | `graphql-server` |
| `bd-levering-onder-toestemming/v1`  | a delivery under a consent, in `logboek-levering-bd`  | `bron-sidecar`   |

RvIG's:

| reference                              | Dataverwerking                                        | logged by            |
| -------------------------------------- | ----------------------------------------------------- | -------------------- |
| `brp-identiteit-ontsleuteling/v1`      | reading the encrypted identity from the consent token | `brp-sidecar`        |
| `brp-bronquery-doorgifte/v1`           | receiving and forwarding a bronbevraging              | `brp-sidecar`        |
| `brp-akte-overlijden/v1`               | verstrekking akte van overlijden                      | `brp-graphql-server` |
| `brp-persoonsgegevens-verstrekking/v1` | verstrekking BRP-persoonsgegevens                     | `brp-graphql-server` |
| `brp-levering-onder-toestemming/v1`    | a delivery under a consent, in `logboek-levering-brp` | `brp-sidecar`        |

Hypotheek-BV's, for `logboek-afnemer` — a fictitious consumer's, applied
provisionally (see [Scope](#scope)):

| reference                          | Dataverwerking                                            | logged by                |
| ---------------------------------- | --------------------------------------------------------- | ------------------------ |
| `hbv-inkomensgegevens-opvragen/v1` | asking a source for income data for a mortgage assessment | `dienstverlener-backend` |

GBO's own, for `logboek-toestemming`:

| reference                              | Dataverwerking                                                                                                                                                                                                    | logged by                |
| -------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------ |
| `gbo-bsn-pseudonimisering/v1`          | BSN → the portal's own reference (an HMAC), and at consent intake and at each refresh of a consent proof an encrypted pseudonym per source, plus an encrypted identity for a source on the BSN authorisation list | `consent-portal-backend` |
| `gbo-toestemming-verlenen/v1`          | recording a consent                                                                                                                                                                                               | `consent-register`       |
| `gbo-toestemming-intrekken/v1`         | revoking a consent                                                                                                                                                                                                | `consent-register`       |
| `gbo-toestemming-status/v1`            | confirming a consent's status to the PDP                                                                                                                                                                          | `consent-register`       |
| `gbo-toestemming-inzage/v1`            | showing a citizen their own consents                                                                                                                                                                              | `consent-register`       |
| `gbo-toestemming-gebruik-lezen/v1`     | reading the uses of a consent from the delivery logbooks, for the citizen                                                                                                                                         | `consent-register`       |
| `gbo-toestemmingsbewijs-vernieuwen/v1` | signing a new proof of a running consent on a refresh, over values the portal had made again, for the client that refreshed                                                                                       | `consent-register`       |

And for `logboek-eudi-adapter`:

| reference                        | Dataverwerking                                                                 | logged by      |
| -------------------------------- | ------------------------------------------------------------------------------ | -------------- |
| `gbo-pid-bsn-extractie/v1`       | reading the BSN out of a disclosed PID                                         | `eudi-adapter` |
| `gbo-bsn-ontvangst-aanvrager/v1` | receiving the BSN from the caller of a pre-authorized offer (no PID presented) | `eudi-adapter` |
| `gbo-bsn-uit-inloggen/v1`        | receiving the BSN from the citizen's login at the authorization server         | `eudi-adapter` |
| `gbo-ebwoid-kvk-extractie/v1`    | reading the KvK number out of a disclosed EBWOID (business wallet)             | `eudi-adapter` |
| `gbo-attestatie-samenstellen/v1` | assembling an attestation from source data                                     | `eudi-adapter` |

The LVG/Installatie Register pilot's activities are in the same file; who logs
which activity there is in [`docs/lvg-ir.md`](../../docs/lvg-ir.md).

A component names the activity it performs; the logbook refuses a reference its
register does not resolve. The record then stays in the producer's outbox,
retried and logged, until the register is fixed. So a verstrekking whose
verwerkingsactiviteit nobody wrote down does not happen — which is the register
requirement actually biting rather than being described.

## API

|                                               |                                                                                                                                                                                                                                                       |
| --------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `POST /logboek/records`                       | write one record. `201` with a confirmation, `200` when the (trace_id, span_id) was already stored, `400` on malformed JSON, `422` on an unlawful record, `401` without the bearer token.                                                             |
| `POST /data-processing-operations`            | the read extension, as its OpenAPI defines it. Body carries `traceId` and/or the `dpl.core.*` selectors, optionally narrowed by `startTime`/`endTime`; `400` without a selector, `401` without the read token. Errors are `application/problem+json`. |
| `GET /verwerkingsactiviteiten`                | register index (unauthenticated)                                                                                                                                                                                                                      |
| `GET /verwerkingsactiviteiten/{id}/{version}` | one entry (unauthenticated)                                                                                                                                                                                                                           |
| `GET /health`                                 | liveness                                                                                                                                                                                                                                              |

Transport is plain HTTPS+JSON. The standard leaves the protocol free — OTLP is
only RECOMMENDED — and JSON keeps the demo inspectable with `curl`. A deliberate
simplification, not a reading of the standard.

`POST` returns only after the record is committed with `synchronous = FULL`, so
a confirmation means the record survives an unclean shutdown.
`(trace_id, span_id)` is the primary key, so a producer's retry after a timeout
is idempotent and is reported as a duplicate rather than creating a second
Dataverwerking.

Reading and writing take **separate tokens**, which is the one distinction worth
making even in a demo: every instrumented component must write, and almost
nothing should read. A logbook holds a record of every processing about a
person, so unrestricted read access recreates the very concentration the
pseudonymisation avoids.

Beyond that, access control is minimal on purpose: network-internal plus a
shared bearer token. Who may read a Verantwoordelijke's logboek — the citizen,
the DPO, a toezichthouder, incident response — is exactly the open governance
question (Q-08), and answering it with an invented demo scheme would be worse
than saying so.

The read extension is not a query language, and the standard says so: at least
one of `traceId`, `dpl.core.processingActivityId` or `dpl.core.dataSubjectId`
must be present, and a request without them is a 400. A result cap is
RECOMMENDED and applied. A logbook you can page through freely has become a
second copy of the data it describes.

Note the two vocabularies. The write side is snake_case with epoch milliseconds;
the read extension is camelCase with RFC 3339 and a `Ok`/`Error`/`Unset` status
enum. That split is the standard's own, and each side follows its own
specification rather than being unified into something neither defines.

### The read API for the consent register, over FSC (#686)

A logbook started with `LDV_FSC_READ_PORT` serves the read extension a second
time, on a listener of its own that sits behind the source's Inway as an FSC
service (`ldv-lezen-bd`, `ldv-lezen-brp`, `ldv-lezen-lvg`, each with a grant for
the consent register's peer `…0700`). It replaces the shared bearer token for
that reader. In the demo the three delivery logbooks (`logboek-levering-bd`,
`-brp`, `-lvg`), where each source's sidecar records its deliveries under a
consent, run this listener:

- **No token.** The Inway is the PEP: it checks the contract and asks the
  source's PDP about each request, body included. The rule `LDV_READ_FSC` in
  `policies/authz.rego` allows only the register's peer, only
  `POST /data-processing-operations`, and only a body with exactly one 32-hex
  `traceId` and nothing else. A read by data subject, activity or time window is
  refused, although the read extension allows those: narrowing by authorisation
  is within the specification. The listener checks the same body shape again.
- **A reduced answer.** `traceId`, `spanId`, `name`, `status`, `startTime`,
  `endTime` and `dpl.core.processingActivityId`. No data subject, no resource,
  no other attributes. `name` is not in #686's list but is required by the
  response schema, so it stays. `fscread_contract_test.go` checks the answer
  against the response schema of OpenAPI 1.1.0 (`internal/httpapi/testdata`).
- **Up to 500 records per trace.** A longer trace is cut off at 500 and the
  answer carries `Gbo-Ldv-Truncated: true`. The read extension's OpenAPI has no
  paging, so this is a local extension in a header, which keeps the body
  schema-valid; the register shows a notice for such a source instead of
  presenting the list as complete. The token-protected read API sets the same
  header.

`traceId` is 32 lowercase hex in request and response on both listeners, the
same value as in `traceparent`: OpenAPI 1.1.0 types it `^[0-9a-f]{32}$`. A
uuid-shaped `traceId` is refused with `400`. Every answer of the read API
carries `API-Version: 1.1.0`.

**Deviation.** A request the source's PDP refuses is answered by the Inway, not
by this service: `401` with `Fsc-Error-Code: UNAUTHORIZED` and the Inway's own
FSC error body, not `application/problem+json` as the read extension's OpenAPI
describes. The status is the one the OpenAPI uses for this case; the body format
is FSC's.

## Configuration

| variable                                | default                                |                                                                                                                |
| --------------------------------------- | -------------------------------------- | -------------------------------------------------------------------------------------------------------------- |
| `PORT`                                  | `4016`                                 |                                                                                                                |
| `DATABASE_PATH`                         | `/data/logboek.db`                     | SQLite, like `dvtp-onboarding-register`                                                                        |
| `REGISTER_PATH`                         | `/config/verwerkingsactiviteiten.json` | the chain's register file                                                                                      |
| `REGISTER_VERANTWOORDELIJKE`            | —                                      | required; which Verantwoordelijke this instance is: it accepts that organisation's activities                  |
| `LDV_WRITE_TOKEN`                       | —                                      | required; the service refuses to start without it                                                              |
| `LDV_READ_TOKEN`                        | —                                      | the read extension refuses every request without it                                                            |
| `LDV_LOGBOOK_ID`                        | —                                      | required; the URI of this logbook's read API                                                                   |
| `LDV_TLS_CERT_PATH`, `LDV_TLS_KEY_PATH` | —                                      | terminate TLS here. Both or neither: one without the other fails startup rather than quietly serving plaintext |
| `LDV_FSC_READ_PORT`                     | —                                      | serve the reduced read API for the consent register behind the Inway (#686)                                    |

## Producers: durable first, delivered after

A component joins an LDV chain by having `LDV_LOGBOOK_URL` set. Once it is,
every record is made **durable locally** before the processing's response
leaves, and delivered to the logbook afterwards with retries.

That is a deliberate change from failing the request when the logbook is
unreachable. Withholding a response never un-processed anything: by the time a
record can fail to be delivered, the source has been queried and the BSN
resolved. The Dataverwerking happened, and refusing to answer left it _unlogged_
— the one thing LDV forbids.

The guarantee is therefore about delivery: **once `Append` returns, the record
reaches the logbook**. It is not a claim that the record and the processing it
describes are atomic. For the components that only read, nothing is
transactional and nothing can be: the source query and the spool write are two
separate acts, and a crash between them loses the record for a processing that
happened. The window is small and the failure mode is a broken disk rather than
an unreachable service, which is the improvement — but it is a narrower window,
not a closed one.

Replay is safe by construction: the logbook keys on `(trace_id, span_id)` and
reports an identical replay as a duplicate, so a crash between delivery and
cursor advance costs nothing. A _different_ record under a taken identity is
refused with `409` rather than confirmed.

**The consent register is the exception, and the interesting one.** Its outbox
is a table in the same Postgres as the consents, so a consent and the record of
the processing that created it commit in one transaction. A file spool could not
do that: it is durable, but it is a second store, and two stores cannot be
committed together — there would always be a window in which a consent exists
that nothing logged, or a record describes a mutation that never happened.

There is no third mode where records are dropped quietly. That is precisely the
guarantee LDV adds over an observability pipeline.

With `LDV_LOGBOOK_URL` unset a component is not in an LDV chain and writes no
records at all. That is how `unsecured-graphql-server`, which runs the same
image as `graphql-server`, stays out of it.

Producer configuration:

| variable                                          |                                                                                                                                                                                                                                                                                                                                                                  |
| ------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `LDV_LOGBOOK_URL`                                 | the logbook of this component's Verantwoordelijke; unset means no LDV                                                                                                                                                                                                                                                                                            |
| `LDV_OUTBOX_PATH`                                 | where the local spool lives; must be on a volume that survives a restart                                                                                                                                                                                                                                                                                         |
| `LDV_WRITE_TOKEN`                                 | must match the logbook's                                                                                                                                                                                                                                                                                                                                         |
| `LDV_SUBJECT_PSEUDONYM_KEY`                       | key for `logboek-pseudoniem` derivation                                                                                                                                                                                                                                                                                                                          |
| `LDV_DECRYPTION_ACTIVITY`, `LDV_FORWARD_ACTIVITY` | the sidecars only (`bron-`, `brp-` and `lvg-sidecar`) — the same image runs in front of every bron, and each bron's register names its activities in its own terms                                                                                                                                                                                               |
| `LDV_COMPANY_VAR`, `LDV_COMPANY_FORWARD_ACTIVITY` | `bron-sidecar` only, both or neither: the GraphQL variable that names a company, and the full URI of the activity its forward is logged under                                                                                                                                                                                                                    |
| `LDV_YEAR_ACTIVITY_TEMPLATE`                      | `graphql-server` only, the full activity URI with the year as `%d`, e.g. `https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten/bd-ib-%d/v1`                                                                                                                                                                                                      |
| `LDV_VAT_ACTIVITY`                                | `graphql-server` only, the full URI of the activity for the VAT registration of a company. Without it a query about a company is withheld                                                                                                                                                                                                                        |
| `LDV_ACTIVITY_BASE`                               | `lvg-graphql-server` only; the source appends its fixed `lvg-vbo-eigendom/v1` activity. `LDV_SCOPE_ACTIVITY_BASE` remains a fallback for existing deployments                                                                                                                                                                                                    |
| `LDV_BSNK_NEXT_LOGBOOK_ID`                        | `consent-portal-backend` only — where BSNk's side of a consent intake can be looked up, set as `dpl.read.nextLogbookId` on that record. Deriving the portal's own reference and a source reading its value call nobody, so their records point nowhere. BSNk has no read API in the demo, so it is a page about the mock, the fallback the read extension allows |

`consent-register` and `consent-portal-backend` need no
`LDV_SUBJECT_PSEUDONYM_KEY`: neither ever holds a BSN in a record, so there is
nothing to derive a pseudonym from.

## The `dpl.gbo` extension, and what it is not

Records carry a handful of attributes the core standard does not define:

| attribute                                                          | on               | why it is not derivable                                                        |
| ------------------------------------------------------------------ | ---------------- | ------------------------------------------------------------------------------ |
| `dpl.gbo.betrokkeneRol`                                            | BRP              | aanvrager, or a relative named in the certificate                              |
| `dpl.gbo.overledeneVerwerkt`                                       | BRP              | records that the deceased's data was disclosed while they are not a Betrokkene |
| `dpl.gbo.consentId` / `dpl.gbo.consentCount`                       | consent register | which consent, and how many were shown                                         |
| `dpl.gbo.dienstverlenerOin`                                        | consent register | which provider refreshed a proof                                               |
| `dpl.gbo.sourcesRead` / `dpl.gbo.useCount`                         | consent register | how many logbooks were read for a citizen, and how many uses were shown        |
| `dpl.gbo.pseudonimiseringAanleiding`                               | portal           | which flow triggered the pseudonymisation                                      |
| `dpl.gbo.sourceId` / `dpl.gbo.typeId` / `dpl.gbo.attestatieClaims` | adapter          | which source and attestation, and how much was disclosed                       |

The prefix is not decoration. The extension guideline requires every added
attribute to carry `dpl.<extensienaam>.`, so `gbo.scope` — which is what these
used to be — was outside the namespace the standard reserves and could not be
made conformant by documenting it.

Eleven attributes remain. Everything that followed from the
verwerkingsactiviteit, the record's own status, or its `data_subject_id_type`
was removed rather than renamed: `gbo.scope` and `gbo.belastingjaar` (a record
naming `…/bd-ib-2025/v1` has already said which year),
`gbo.sidecar.subject_id_type` (the record says it), `gbo.upstream.status` and
`gbo.consent.status` (the record's status says it), plus `gbo.bsnk.recipient`,
`gbo.graphql.variable`, `gbo.source_oin` and the consent's scopes and use case.

**This extension is not vastgesteld.** It is a local demo extension, written
down here and nowhere else. So the honest claim for this implementation is **LDV
core with a documented local extension**, not full LDV conformance.

## The client

[`services/ldv-client`](../ldv-client) is a sibling Go module, pulled in with a
path `replace` rather than published and versioned: a change to the client has
to be usable by the services in the same commit, without a tag in between.

Its consequence is that the services depending on it build from the repository
root — the same arrangement `dev-portal-backend` and `openftv-pdp` already use,
since they bake in `./policies`. A `.dockerignore` keeps that context small.

The module owns everything that is the same everywhere: configuration and the
"not in an LDV chain" case, the confirmed write, trace and span ids, the
attribute map, the FSC claim decoding, and the subject derivation for components
that hold a BSN. `ldvtest` in the same module is the fake logbook the services'
tests drive. What stays per service is what only that service knows: which of
its verwerkingsactiviteiten a given request performed and who it was about — a
small wrapper type embedding the client.

`consent-portal-backend` uses it too, behind its own port: it is laid out as
ports and adapters, so its core owns a `Logbook` port and `ldv/` implements it
over the shared client, without a pseudonym key (it never holds a BSN in a
record).

## What the flows produce

### Who writes what, and where

Every Verantwoordelijke keeps its own logbook and writes only its own
processing. Nothing federates these; what joins a request across them is the
trace id, and nothing else.

```mermaid
flowchart LR
    subgraph HV["Hypotheekverlener (dienstverlener)"]
        DV[dienstverlener-backend]
        DV -.-> LAFN[(logboek-afnemer)]
    end

    subgraph BD["Verantwoordelijke: Belastingdienst"]
        BS[bron-sidecar] --> GQL[graphql-server]
        BS -.-> LBD[(logboek-bd)]
        GQL -.-> LBD
    end

    subgraph RVIG["Verantwoordelijke: RvIG"]
        BRPS[brp-sidecar] --> BRPQ[brp-graphql-server]
        BRPS -.-> LBRP[(logboek-brp)]
        BRPQ -.-> LBRP
    end

    subgraph GBO["Verantwoordelijke: GBO"]
        CR[consent-register]
        CPB[consent-portal-backend]
        EA[eudi-adapter]
        CR -.-> LTOE[(logboek-toestemming)]
        CPB -.-> LTOE
        EA -.-> LEA[(logboek-eudi-adapter)]
    end

    DV -->|FSC| BS
    EA -->|FSC| BS
    EA -->|FSC| BRPS

    classDef book fill:#1f2933,stroke:#7b8794,color:#e4e7eb
    class LAFN,LBD,LBRP,LTOE,LEA book
```

Solid arrows are requests; dotted arrows are records being written. A component
only ever writes to the logbook of the Verantwoordelijke it belongs to — the
`eudi-adapter` calls the Belastingdienst but records nothing in `logboek-bd`,
because what it did was GBO's processing, not BD's.

### What each component logs

| Component                | Logboek      | Verwerkingsactiviteit                                                                                                                     | Betrokkene heet daar                   |
| ------------------------ | ------------ | ----------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------- |
| `dienstverlener-backend` | afnemer      | `hbv-inkomensgegevens-opvragen`                                                                                                           | `consent-id`                           |
| `bron-sidecar`           | bd           | `bd-identiteit-ontsleuteling`, `bd-bronquery-doorgifte`, `bd-bronquery-doorgifte-bedrijf`                                                 | `logboek-pseudoniem`                   |
| `bron-sidecar`           | levering-bd  | `bd-levering-onder-toestemming`                                                                                                           | `logboek-pseudoniem`                   |
| `graphql-server`         | bd           | `bd-ib-2024`, `bd-ib-2025`, `bd-btw-registratie`                                                                                          | `logboek-pseudoniem`                   |
| `brp-sidecar`            | brp          | `brp-identiteit-ontsleuteling`, `brp-bronquery-doorgifte`                                                                                 | `logboek-pseudoniem`                   |
| `brp-sidecar`            | levering-brp | `brp-levering-onder-toestemming`                                                                                                          | `logboek-pseudoniem`                   |
| `brp-graphql-server`     | brp          | `brp-akte-overlijden`, `brp-persoonsgegevens-verstrekking`                                                                                | `logboek-pseudoniem`, `brp-persoon-id` |
| `consent-register`       | toestemming  | `gbo-toestemming-verlenen`, `-intrekken`, `-status`, `-inzage`, `-gebruik-lezen`, `gbo-toestemmingsbewijs-vernieuwen`                     | `portal-subject`                       |
| `consent-portal-backend` | toestemming  | `gbo-bsn-pseudonimisering`                                                                                                                | `portal-subject`                       |
| `eudi-adapter`           | eudi-adapter | `gbo-pid-bsn-extractie`, `gbo-bsn-ontvangst-aanvrager`, `gbo-bsn-uit-inloggen`, `gbo-ebwoid-kvk-extractie`, `gbo-attestatie-samenstellen` | `logboek-pseudoniem`                   |

The last column is the part that surprises people. **The same citizen has a
different name in every logbook**, by design — the consent `c-5d0e2b71…` at
Hypotheek-BV, `LP-5b1f0e8a…` at the Belastingdienst, `SR1-c44cade3…` at GBO —
and no party holds the mapping. Hypotheek-BV holds no identifier of the citizen
at all, and the source logs under a pseudonym of its own, so no identifier is
shared between two logbooks. That is what stops the logbooks from being
reassembled into the central register LDV exists to avoid. It is also what makes
citizen inzage a real design problem rather than a query: see [Scope](#scope).

### Which flow lands where

A single DvTP query for two belastingjaren produces exactly this, and it is
worth knowing by heart because it is the shape you check a change against:

| Logboek                | Records | Which                                                                         |
| ---------------------- | ------- | ----------------------------------------------------------------------------- |
| `logboek-afnemer`      | 1       | `inkomensgegevens-opvragen`, pointing at `logboek-bd`                         |
| `logboek-bd`           | 4       | `identiteit-ontsleuteling`, `bronquery-doorgifte`, `bd-ib-2024`, `bd-ib-2025` |
| `logboek-levering-bd`  | 1       | `levering-onder-toestemming`                                                  |
| `logboek-brp`          | 0       | the flow never touches the BRP                                                |
| `logboek-toestemming`  | 1       | `toestemming-status`                                                          |
| `logboek-eudi-adapter` | 0       | the flow never touches the adapter                                            |

An empty `logboek-brp` there is correct, not a failure. The EUDI flow is the
mirror image: `logboek-brp` and `logboek-eudi-adapter` fill, and which BD
records appear depends on the attestation requested.

A DvTP query, in `logboek-bd`, under the record in `logboek-afnemer` that made
the call:

```
trace 0af7651916cd43dd8448eb211c80319c
└── bd-bronquery-doorgifte/v1           bron-sidecar   subject LP-5b1f0e8a… (logboek-pseudoniem)
    ├── bd-identiteit-ontsleuteling/v1  bron-sidecar   subject LP-5b1f0e8a… (logboek-pseudoniem)
    └── bd-ib-2025/v1                   graphql-server subject LP-5b1f0e8a… (logboek-pseudoniem)
```

For a request that crosses FSC once, the same value is the transaction id on the
ADL decision record written by the OpenFTV PDP and in the FSC transaction log of
both peers.

The death-certificate attestation, in `logboek-brp`. One request, three
Betrokkenen: the surviving partner who asked, and the two living relatives the
certificate names. The relatives' records hang under the requester's because
they exist only as part of that one processing.

```
└── brp-bronquery-doorgifte/v1  brp-sidecar        LP-4727… (logboek-pseudoniem)
    └── brp-akte-overlijden/v1  brp-graphql-server LP-4727… (logboek-pseudoniem)   rol=aanvrager
        ├── brp-akte-overlijden/v1  brp-graphql-server 018f2c4a-…-000a (brp-persoon-id)  rol=ouder-van-overledene
        └── brp-akte-overlijden/v1  brp-graphql-server 018f2c4a-…-000b (brp-persoon-id)  rol=ouder-van-overledene
```

The deceased is **not** among them. The AVG protects living persons, so the
person the certificate is about is not a Betrokkene of this processing even
though their data is what gets disclosed. The requester's record carries
`dpl.gbo.overledeneVerwerkt` so a reader sees that this was decided rather than
forgotten.

A consent lifecycle, in `logboek-toestemming` — each step under the
portal-scoped reference, which is the only identifier this side ever holds:

```
gbo-bsn-pseudonimisering/v1  consent-portal-backend  SR1-3f9a… (portal-subject)
gbo-toestemming-verlenen/v1  consent-register        SR1-3f9a… (portal-subject)
gbo-toestemming-status/v1    consent-register        SR1-3f9a… (portal-subject)
gbo-toestemming-intrekken/v1 consent-register        SR1-3f9a… (portal-subject)
```

The status check is logged like any other processing rather than treated as a
read-only lookup: it is what makes a revocation take effect.

```bash
docker exec "$(docker ps -q --filter label=com.docker.compose.service=logboek-bd)" \
  wget -qO- http://localhost:4016/verwerkingsactiviteiten
```

## The chain view

`dpl.read.nextLogbookId` is what makes a chain view assemblable without one
place that holds everything — which is precisely what LDV's
per-Verantwoordelijke model rules out. It is the **URI of the next logbook's
read API**, so a reader follows it directly rather than having to know what a
local name stands for. The consumer sets it on each call to a source, and the
`eudi-adapter` on the attestation-assembly record, pointing at the bronhouder it
called; a read there with the same trace id returns that half of the request.

The developer portal reads a chain that way: its **Logboek Dataverwerkingen**
panel starts at the logbooks of applications that start a processing, follows
`dpl.read.nextLogbookId` from logbook to logbook, and renders the records as the
tree their `parent_span_id` describes. Every logbook says how it was reached.
`logboek-toestemming` is reached without a pointer — the status check that lands
there is made by the PDP, which writes a decision log and not an LDV record —
and the panel shows it as such rather than hiding the gap. How a reader follows
a chain is written up in [`docs/ldv`](../../docs/ldv/README.md).

```bash
curl -s -X POST http://localhost:9416/data-processing-operations \
  -H "Authorization: Bearer $LDV_READ_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"traceId":"<trace-id>"}' | jq

# or the whole chain at once, followed through the portal backend
curl -s "http://localhost:9407/ldv/<trace-id>" | jq
```

One DvTP query, as the running demo produces it:

```
Hypotheek-BV — 1 record · startpunt
  inkomensgegevens-opvragen [hbv-inkomensgegevens-opvragen/v1]  c-5d0e2b71… (consent-id)  → Belastingdienst
Belastingdienst — 3 records · via nextLogbookId uit Hypotheek-BV
  bronquery-doorgifte          [bd-bronquery-doorgifte/v1]       LP-5b1f0e8a… (logboek-pseudoniem)
    identiteit-ontsleuteling   [bd-identiteit-ontsleuteling/v1]  LP-5b1f0e8a… (logboek-pseudoniem)
    bronbevraging              [bd-ib-2025/v1]                   LP-5b1f0e8a… (logboek-pseudoniem)
BD leveringen — 1 record · startpunt
  levering-onder-toestemming   [bd-levering-onder-toestemming/v1]  LP-5b1f0e8a… (logboek-pseudoniem)
GBO, logboek-toestemming — 1 record · geen pointer naartoe
  toestemming-status    [gbo-toestemming-status/v1]  SR1-c44cade3… (portal-subject)
Zonder records voor deze trace: GBO (logboek-eudi-adapter), RvIG
```

Three Verantwoordelijken, one trace id, and the same Betrokkene named
differently in each — which is what `data_subject_id_type` is for. RvIG is empty
because the BRP source was not involved, and an empty logbook means nothing was
processed rather than that a record was dropped.

## Scope

[#302](https://github.com/ICTU/GBO-demo/issues/302) is complete: the write side
for every in-scope component, and the read side with the chain view. Citizen
inzage via MijnToestemmingen is a separate follow-up.

Out of scope entirely: retention terms, bewaarplicht, append-only and signing
guarantees — governance questions where the LDV _profielen_ mechanism is meant
to land; a real RvVA; and wallet-side processing.

The consumer's own processing is in, provisionally. `dienstverlener-backend`
logs each call to a source in `logboek-afnemer`, which is Hypotheek-BV's own
logbook and not the voorziening's: GBO does not log on a consumer's behalf. A
private party is not bound by LDV, so whether consumers must do this is an open
question. The demo does it because the read extension starts a chain at the
application that started the processing, and without the consumer's records a
reader cannot know which sources one processing touched.
