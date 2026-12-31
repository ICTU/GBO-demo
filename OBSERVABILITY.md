# Observability

Local runs under the Aspire AppHost and the simulation deployment use the same
data paths, with a different store at the end:

1. Application traces are sent over OTLP to a gateway collector.
2. The collector stores them and also forwards them to
   `dev-portal-backend/v1/traces` for the live architecture strip.
3. The policy engine's console decision log reaches a log store. The developer
   portal reads it from there as detail next to the Authorization Decision Log.

|                                               | Local (`aspire run`)          | Simulation deployment        |
| --------------------------------------------- | ----------------------------- | ---------------------------- |
| Collector configuration                       | `aspire/otel-collector.yaml`  | `otel/collector-config.yaml` |
| Trace store                                   | Aspire dashboard              | Jaeger                       |
| Log store                                     | Aspire dashboard (OTLP logs)  | Loki (container logs)        |
| Portal reads traces and the decision log from | the dashboard's telemetry API | Jaeger's query API and Loki  |

Locally the Aspire dashboard is the one store for traces, logs and metrics, and
it keeps each run separately (Run persistence, Aspire's default): the dashboard
and its telemetry API show the current run, and the Recordings drawer opens the
last 10 runs read-only (pin a run to keep it). It is a development tool, not a
durable store: it caps at 100,000 traces and 100,000 log records, and has no
backups or encryption at rest. That is why the simulation deployment keeps
Jaeger and Loki.

The PDP (OpenFTV) has no OpenTelemetry instrumentation of its own, and its
decision log is console output. The PDP image therefore runs it under `logtee`
(`services/openftv-pdp/logtee`), which passes the console through unchanged and,
when `OTEL_EXPORTER_OTLP_ENDPOINT` is set, also exports each line as an OTLP log
record. In the simulation deployment the console still reaches Loki the way
every container's output does.

The simulation platform currently has no stable, tenant-consumable core OTLP or
Loki endpoint in its tenant contract. The fallback is therefore deployed once
alongside the developer portal in MinEZK and shared with MinBZK, rather than
duplicated per tenant.

OpenFSC forwards the `traceparent` header between peers unchanged, so the spans
of a source (`bron-sidecar`, `decryption-component`, `graphql-server`) join the
consumer's trace. The one hop without it is the Inway's call to the PDP: the
Inway calls the PDP on a fresh context, with the FSC transaction id as
`X-Request-Id`. The applications therefore also record `gbo.fsc.transaction_id`.
The developer portal uses this value to correlate the consumer trace, the PDP
decision and the FSC transaction logs.

The logbooks, the PDP and the FSC components export no spans. Jaeger therefore
shows some spans under a parent it does not have: where a hop carries an LDV
record, its `traceparent` names the span id of that record, which exists only in
the logbook (`InjectTraceparent` and `CarryTraceparent` in
[`services/ldv-client/tracecontext.go`](services/ldv-client/tracecontext.go)).
The consent register's status span likewise hangs under the PDP's lookup span,
which exists nowhere: the PDP exports no spans and
[`policies/gbo/consent.rego`](policies/gbo/consent.rego) sends a fixed, made-up
span id in its `traceparent`.

The eudi-adapter records the activated `gbo.source_oin` and `dpl.gbo.typeId` on
its request span. These values come from the onboarded source record, not from
an adapter catalog. The bron services themselves are recognised by their
`OTEL_SERVICE_NAME` (`bron-sidecar`/`graphql-server` versus
`brp-sidecar`/`brp-graphql-server`).

## Run attributes

A reference component marks a request that is a run with attributes on its HTTP
server span, the span `otelhttp` starts for the request. The developer portal
turns a span with `gbo.run.flow` into one entry of its run overview; the
components themselves have no link to the portal. Without an exporter the
attributes are a no-op, so a party that takes a component over gets plain
OpenTelemetry and has nothing to switch off.

| Attribute                   | Who sets it                                                                                                     | Meaning                                                    |
| --------------------------- | --------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------- |
| `gbo.run.flow`              | the route of a run, when the request comes in                                                                   | the request is a run of this flow, e.g. `eudi.issuance`    |
| `gbo.run.reason_code`       | the writer of the error response                                                                                | why the run did not succeed; a fixed, low-cardinality code |
| `gbo.run.outcome`           | only where the HTTP status does not tell the outcome (the PAR decision answers 200 for grant, deny and failure) | `deny` or `error`                                          |
| `http.response.status_code` | `otelhttp` (standard)                                                                                           | the outcome otherwise                                      |

The developer portal reads the outcome of a run without `gbo.run.outcome` from
its HTTP status: below 400 is `allow`, 4xx is `deny` (refused, or no data) and
5xx is `error`. That is the line OpenTelemetry itself draws for a server span,
whose status becomes `Error` on a 5xx only. A malformed request (400) therefore
counts as `deny`; its reason code still says what went wrong. Because every
response has a status, a run always has an outcome, even from an exit that names
no reason.

The attributes carry no personal data: no BSN, no claim value, no request or
response body, no token, code or consent id.

### consent-portal-backend

Deciding on a request, issuing a consent and revoking one are runs, with
`gbo.run.flow` = `dvtp.consent_decision`, `dvtp.consent_issuance` or
`dvtp.consent_revocation`. The flow is set once the portal token is valid, so a
request without one is no run. The error path of every portal endpoint sets
`gbo.run.reason_code`
([`services/consent-portal-backend/portalhttp/runs.go`](services/consent-portal-backend/portalhttp/runs.go)).
The decision answers 200 whatever the citizen chose, because the outcome goes to
the provider in `redirect_to`. So a denied or failed decision also sets
`gbo.run.outcome`, with the OAuth error of `redirect_to` as its reason code.
Three more attributes tell runs apart:

| Attribute                  | Value                                                                   |
| -------------------------- | ----------------------------------------------------------------------- |
| `gbo.consent.scopes`       | data sets: given on a grant or issuance, requested on a denied decision |
| `gbo.consent.client_name`  | the provider's registered name (decision)                               |
| `gbo.consent.consumer_oin` | the provider's OIN (issuance)                                           |

| Exit                                                                        | Status                           | Reason code                                      |
| --------------------------------------------------------------------------- | -------------------------------- | ------------------------------------------------ |
| Consent granted, issued or revoked                                          | 200                              | —                                                |
| The citizen denies the request                                              | 200, `gbo.run.outcome` = `deny`  | `access_denied`                                  |
| The consent could not be given after a grant                                | 200, `gbo.run.outcome` = `error` | `server_error`                                   |
| A refused reference or consent (unknown, expired, spent, unconfirmed, ...)  | 400, 403, 404 or 410             | the refusal's reason, e.g. `REQUEST_URI_EXPIRED` |
| Revoking a consent the citizen does not have                                | 404                              | `CONSENT_NOT_FOUND`                              |
| Revoking a consent that is no longer active                                 | 409                              | `CONSENT_NOT_REVOCABLE`                          |
| A decision that cannot be carried out, such as data sets beyond the request | 400                              | `invalid_decision`                               |
| A body that cannot be read                                                  | 400                              | `invalid_request`                                |
| Any other failure                                                           | 502                              | `server_error`                                   |

Only deciding, issuing and revoking are runs. Resolving a request, listing
consents and reading their uses carry no `gbo.run.flow`; a failure there still
names its reason code on the span, which helps in a trace viewer. No attribute
holds a BSN, a consent id, a request URI, a token or an authorization code. The
consent id does reach the span in `url.path` when a consent is revoked
(`DELETE /portal/consents/<id>`): that is otelhttp's own attribute, not a run
attribute.

**Demo shortcut: `gbo.demo.session`.** `WithDemoSession` in
[`services/consent-portal-backend/portalhttp/portalhttp.go`](services/consent-portal-backend/portalhttp/portalhttp.go)
copies the `X-Demo-Session` header onto the server span, so the developer portal
can tell one developer's run from another's. The browser sets the header, so
anyone can forge it; nothing grants access on it and no consent rule reads it. A
real deployment of the consent portal leaves `WithDemoSession` out of its
handler chain, and `X-Demo-Session` out of its CORS headers.

### asi-provider

`asi-provider` documents its flows, exits and reason codes with the rest of its
tracing, in
[`services/asi-provider/README.md`](services/asi-provider/README.md#run-attributes-on-the-server-span).

## Runtime configuration

The production developer-portal image accepts these runtime variables:

| Variable                | Purpose                                                                                                       |
| ----------------------- | ------------------------------------------------------------------------------------------------------------- |
| `JAEGER_PUBLIC_URL`     | Public trace UI used by trace links: a Jaeger base URL, or a template with `{traceId}` (the Aspire dashboard) |
| `GRAFANA_PUBLIC_URL`    | Public Grafana UI used by log links; empty hides them                                                         |
| `OWN_ISSUER_PUBLIC_URL` | Public URL of the credential issuer, whose disclosure offers give the wallet links                            |

`dev-portal-backend` accepts:

| Variable                      | Purpose                                                                            |
| ----------------------------- | ---------------------------------------------------------------------------------- |
| `ADL_DATABASE_URL`            | Authorization Decision Log, read with a SELECT-only role                           |
| `TELEMETRY_API_URL`           | The Aspire dashboard. Set, traces and the decision log come from its telemetry API |
| `TELEMETRY_API_KEY`           | The dashboard's telemetry API key (`AppHost:DashboardApiKey`)                      |
| `JAEGER_QUERY_URL`            | Jaeger query API, without `TELEMETRY_API_URL` (default `http://jaeger:16686`)      |
| `LOKI_URL`                    | Loki base URL, without `TELEMETRY_API_URL`                                         |
| `LOKI_DECISION_QUERY`         | LogQL selector for the engine's console decision log                               |
| `FSC_TXLOG_*_URL/CERT/KEY/CA` | Local txlog-api or remote Manager logging source                                   |

`BD_HV`, `BD_EDI` and `BD_ASIP` are optional provider-log sources. They allow
the same provider Manager to be queried from the authorized perspective of the
DvTP, EUDI and ASIP consumer peers respectively.

## Data handling

The OpenFTV PDP has no OpenTelemetry instrumentation of its own. It writes what
it evaluates to two places: the request to the Authorization Decision Log, and
the mapped input to the embedded OPA's console decision log. Neither masks
anything. OpenFTV's ADL has no masking option, and the console log ignores
`data.system.log.mask`. A BSN in the request therefore reaches both; how to keep
it out is still open.

Jaeger, Loki and the Aspire dashboard are debugging stores, not audit stores.
The simulation deployment uses seven-day retention. OpenFSC transaction logs
remain the authoritative per-hop message metadata, and the Authorization
Decision Log the authoritative record of each authorization decision.

## Not observability: the Authorization Decision Log

The OpenFTV PDP writes one record per evaluation to the Authorization Decision
Log (Logius ADL), in the `ftv_adl` database on `postgres-ftv`. That record is
the authoritative audit record of an authorization decision. It holds the
AuthZEN request and response: the decision, and on a denial the policy's reason
code, which OpenFTV carries in `reason_user.en`.

The embedded OPA also writes a "Decision Log" line to stdout for every
evaluation, which reaches the log store (above). That line carries the whole
policy result, including which rule granted or denied each field. It is
observability, and nothing may cite it as the record of a decision. The
developer portal shows both side by side, the ADL record as the decision and the
console line as detail, and colours the PDP by the ADL record alone. It reads
the ADL with a SELECT-only role that `postgres-ftv-init` creates.

## Not observability: the Logboek Dataverwerkingen

Every Dataverwerking in the chain is also recorded in the logbook of the
Verantwoordelijke that performed it — `logboek-bd` for the Belastingdienst,
`logboek-brp` for RvIG, and for the voorziening itself `logboek-toestemming`
(consent register and portal) and `logboek-eudi-adapter`; the demo consumer
keeps its own, `logboek-afnemer`. The LVG/Installatie Register pilot adds
`logboek-lvg` and `logboek-ir` ([`docs/lvg-ir.md`](docs/lvg-ir.md)). Separate
stores, served by [`ldv-logboek`](services/ldv-logboek/README.md), implementing
Logius LDV v1.0.0. It uses the OpenTelemetry log-record shape, which makes it
look like a second trace exporter. It is not, and the difference is the point: a
span here is best-effort exhaust of a technical operation, sampled and
short-lived, while an LDV record is an administrative record that must exist for
every processing, is confirmed on write, and is never sampled.

Nothing in this document changes because of it. The collector and the trace and
log stores are untouched; the logbooks are additional stores with their own
guarantees. A component makes its record durable in a local outbox before its
response leaves and delivers it to the logbook afterwards, with retries. It
fails its request when that local write fails rather than dropping the record —
which is exactly what an observability pipeline must never do, and exactly what
this one must. An unreachable logbook only delays delivery; it does not stop the
chain
([`services/ldv-logboek`](services/ldv-logboek/README.md#producers-durable-first-delivered-after)).

The two are joined by the trace id. An LDV record takes it over from
`traceparent`, as the standard requires. The `Fsc-Transaction-Id` is FSC's own
id per transaction. The ADL decision record is meant to carry both. Behind the
FSC Inway it does not yet: the Inway sends no `traceparent` to the PDP and
passes the transaction id as `X-Request-Id`, so the record gets a trace of its
own and no `adl.fsc.transaction_id`. Both values do sit in the headers of the
recorded request, which is where the portal finds the record. The portal's
**Logboek Dataverwerkingen** panel shows, per trace, the LDV records of every
Verantwoordelijke next to the FSC transaction records and the PDP decision. How
a reader follows a chain across logbooks is in [`docs/ldv`](docs/ldv/README.md).
