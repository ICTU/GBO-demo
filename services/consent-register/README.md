# consent-register

The consent register records consents, issues the consent token the PDP checks,
answers the status lookup (`consent-status`, behind `cr-inway`) and shows a
citizen when a consent was used, and why. The consent portal backend is its only
caller for the citizen-facing reads; it checks that a consent is the caller's
before it asks.

This README covers the uses of a consent. The consent flow itself is in
[../../docs/consent-flow.md](../../docs/consent-flow.md).

## When a consent was used

`GET /consents/{id}/uses` (#687) looks up the consent's registrations in the
[data usage index](../data-usage-index/README.md) and reads each one back from
the delivery logbook of its source (`ldv-lezen-*`, #686), both over FSC through
`cr-outway`. A use is a record read back there, at its start time. A
registration without a record gives no use; one whose logbook ID has no read
service here gives none either, and the register logs a warning.

When the index cannot be reached the answer carries the notice
`index_unavailable` instead of an empty list; a source that cannot be read gets
`source_unavailable`, and one whose answer was cut off `source_incomplete`
(decision D2: "none" and "not available" stay apart).

## Why a consent was used

Each use carries the verwerkingsactiviteiten it took part in, grouped per
organisation: the delivery the source's delivery record names (`role: bron`, for
example `bd-levering-onder-toestemming`), read from the record's
`dpl.core.processingActivityId`, and the rest of the chain (below).

Package `activities` describes each URI at the
[verwerkingsactiviteitenregister](../verwerkingsactiviteitenregister/README.md):
`GET /verwerkingsactiviteiten?uri=<full URI>` (public, no token). Each activity
carries its grondslag as a toelichting (`grondslag`) and an AVG article 6(1)
ground (`grondslag_soort`). A description is cached for five minutes, an unknown
URI for one. When the register cannot be reached, a URI described before keeps
its last description; one never described gets `activity_unavailable`. A failed
request is not repeated for that URI within 30 seconds, and concurrent lookups
of one URI share one request.

The descriptions of one answer get their own two seconds of its deadline (see
the time budget below). What is not described by then gets
`activity_unavailable`; the request goes on and fills the cache for the next
answer.

### The rest of the chain

The rest of the reason sits under the same trace ID in other logbooks: the
service provider's own (`role: dienstverlener`, for example Hypotheek-BV's
`hbv-inkomensgegevens-opvragen`) and the source's main logbook (for example the
Belastingdienst's `bd-identiteit-ontsleuteling`, `bd-bronquery-doorgifte` and
`bd-ib-2025`). Package `chain` follows that chain the way the LDV read extension
says a reader does, and the way the developer portal's `/ldv/` does: read the
service provider's logbook by trace ID, then follow each record's
`dpl.read.nextLogbookId`. The service groups the result per organisation,
service provider first, then the source's main logbook, then the delivery, each
URI once. This is the TransparantieApp model: the reader puts the chain together
from the logbooks themselves; there is no central register of processings.

`logbookreader.Chain` reads each logbook over FSC through `cr-outway`, like the
delivery logbooks, with the same reduced answer (`ldv-lezen-hbv` and
`ldv-lezen-ir` behind the service providers' own Inways,
`ldv-lezen-*-verwerkingen` behind the sources'). The service provider's logbook
is found by the consent's OIN, every further one by the logbook ID a pointer
names. No token: the Inway and the PDP (`LDV_READ_FSC`) decide. Of each record
the register decodes only the activity URI and the pointer, plus the
organisation the logbook names itself after, never a subject identifier.

A logbook that cuts its answer off (`Gbo-Ldv-Truncated`) makes the chain
incomplete, but the records it did send are kept and their pointers followed.

Without `CONSENT_CHAIN_SERVICE_PROVIDERS` no chain is read, and a use shows only
its delivery, without a notice.

### Notices per use

A use is never dropped for its reason. It carries per-use notices instead:

| notice                 | meaning                                                                                                                                                           |
| ---------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `activity_unavailable` | an activity could not be described (no register read, or none holds the URI); it is listed with its URI only                                                      |
| `chain_incomplete`     | only with a chain: a logbook in it could not be read, cut its answer off, holds no record of the trace, or the service provider's records point to no further one |

### Time budget

One answer has one deadline, `CONSENT_USES_TIMEOUT` (default 8 s), inside the
consent portal's 10 s upstream timeout. The index lookup, the read-back of the
delivery logbooks and the chains share it less two seconds, which are kept for
the descriptions; those are asked at once, eight at a time. A phase cut off by
the deadline gives its usual notice (`source_unavailable`, `chain_incomplete`,
`activity_unavailable`), and every use already read is returned.

### Demo shortcut

The register is read over plain HTTP, not over FSC. Its content is public, so no
token is needed. It is one central service for every organisation; a real
deployment reads each Verantwoordelijke's own published Register van
Verwerkingsactiviteiten.

## Configuration of the uses

| Variable                          | Meaning                                                                                                                              |
| --------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| `DATA_USAGE_INDEX_URL`            | the index lookup (`data-usage-lookup`) through `cr-outway`; unset, every answer is `index_unavailable`                               |
| `CONSENT_USAGE_READ_SERVICES`     | `logbookID=URL;…`: the Outway grant link of each source's delivery logbook read service                                              |
| `CONSENT_USAGE_SOURCES`           | `logbookID=name;…`: the source behind each logbook ID                                                                                |
| `CONSENT_USAGE_SERVICE_PROVIDERS` | `OIN=name;…`: the service provider behind each OIN                                                                                   |
| `CONSENT_CHAIN_SERVICE_PROVIDERS` | `OIN=URL;…`: the Outway grant link of each service provider's logbook read service; unset, no chain is read                          |
| `CONSENT_CHAIN_READ_SERVICES`     | `logbookID=URL;…`: the grant link of each logbook a `dpl.read.nextLogbookId` may name; a pointer to another gives `chain_incomplete` |
| `CONSENT_ACTIVITY_REGISTER_URL`   | the verwerkingsactiviteitenregister; unset, every use is `activity_unavailable`                                                      |
| `CONSENT_USES_TIMEOUT`            | one deadline for a whole uses answer, as a Go duration; default `8s`                                                                 |

## Verify

`go test ./...` here. End to end: `make demo-dvtp`, give a consent, fetch the
income data, then `curl -s http://localhost:9402/consents/<id>/uses | jq`.
