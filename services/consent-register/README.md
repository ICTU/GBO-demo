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

The citizen sees two answers to "why", from two places:

- **Why the service provider asked**: the purpose of the consent itself, the one
  the citizen agreed to. The register already holds it (`use_case`), and the
  portal shows it next to the uses, labelled as what the citizen consented to.
  The register reads nothing of the service provider for it.
- **Why the source delivered**: the verwerkingsactiviteit the source's delivery
  record names (`role: bron`, for example `bd-levering-onder-toestemming`), read
  from the record's `dpl.core.processingActivityId`. The data usage index points
  to that record, so no other logbook is read.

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

What the source did internally around the delivery (decryption, forwarding, the
income year) and what the service provider did with the data afterwards are not
shown. Both sit in other logbooks under the same trace, and reading them is an
open question for the technical design; a private service provider is not bound
by LDV at all.

### Notices per use

A use is never dropped for its reason. It carries a per-use notice instead:

| notice                 | meaning                                                                                                                   |
| ---------------------- | ------------------------------------------------------------------------------------------------------------------------- |
| `activity_unavailable` | the activity could not be described (no register read, or none holds the URI), or the record names none; URI only, if any |

### Time budget

One answer has one deadline, `CONSENT_USES_TIMEOUT` (default 8 s), inside the
consent portal's 10 s upstream timeout. The index lookup and the read-back of
the delivery logbooks share it less two seconds, which are kept for the
descriptions; those are asked at once, eight at a time. A phase cut off by the
deadline gives its usual notice (`index_unavailable`, `source_unavailable`,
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
| `CONSENT_ACTIVITY_REGISTER_URL`   | the verwerkingsactiviteitenregister; unset, every use is `activity_unavailable`                                                      |
| `CONSENT_USES_TIMEOUT`            | one deadline for a whole uses answer, as a Go duration; default `8s`                                                                 |

## Verify

`go test ./...` here. End to end: `make demo-dvtp`, give a consent, fetch the
income data, then `curl -s http://localhost:9402/consents/<id>/uses | jq`.
