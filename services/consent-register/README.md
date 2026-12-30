# consent-register

The consent register records consents, issues the consent token the PDP checks,
answers the status lookup (`consent-status`, behind `cr-inway`) and shows a
citizen when a consent was used, and why. The consent portal backend is its only
caller for the citizen-facing reads; it checks that a consent is the caller's
before it asks.

The consent flow is in [../../docs/consent-flow.md](../../docs/consent-flow.md).

## Consent status

Set `STATUS_PEERS` to the FSC peer IDs of the source PDPs, separated by commas
or whitespace. The register refuses to start if the list is empty or any ID is
not exactly 20 alphanumeric ASCII characters. Restart after changing it.

For `GET /consents/{id}/status`, the register trusts the token forwarded by
[`cr-inway`](../../docs/fsc-service-isolation.md). A missing or invalid peer
gets `401`. Only a listed peer calling directly may ask. Every other peer and
every delegated call gets `403` before the register reads the consent.

**Demo shortcut.** The AppHost sets `STATUS_PEERS` to the shared PDP
(`99999999900000000800`). A real deployment would derive the list from the
admission register, with a PDP per source. The demo does not check whether the
source offers the service the consent covers.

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

Package `activities` describes each URI from the register the logbooks validate
their writes against: one read-only JSON file for the whole chain,
[`registers/verwerkingsactiviteiten.json`](../../registers/verwerkingsactiviteiten.json),
mounted at `CONSENT_ACTIVITY_REGISTER_PATH`. An activity is keyed on its full
URI and names its own Verantwoordelijke. It carries its grondslag as a
toelichting (`grondslag`) and an AVG article 6(1) ground (`grondslag_soort`).
The file is read once, at start; a change takes a restart. When it cannot be
read, that is logged and every activity gets `activity_unavailable`. There is no
register service to wait for.

What the source did internally to get the data (decryption, forwarding, the
income year) is not shown: it is not relevant to the citizen, and the delivery
answers why the source shared the data. What the service provider did with the
data afterwards is not shown either; a private service provider is not bound by
LDV at all.

### Notices per use

A use is never dropped for its reason. It carries a per-use notice instead:

| notice                 | meaning                                                                                                                   |
| ---------------------- | ------------------------------------------------------------------------------------------------------------------------- |
| `activity_unavailable` | the activity could not be described (no register read, or none holds the URI), or the record names none; URI only, if any |

### Time budget

One answer has one deadline, `CONSENT_USES_TIMEOUT` (default 8 s), inside the
consent portal's 10 s upstream timeout. The index lookup and the read-back of
the delivery logbooks share it. The descriptions are map reads from the register
in memory and take none of it. A phase cut off by the deadline gives its usual
notice (`index_unavailable`, `source_unavailable`), and every use already read
is returned.

### Demo shortcut

One fictitious central register, a file in this repository under one fictitious
base address, stands in for the Register van Verwerkingsactiviteiten each
Verantwoordelijke publishes itself. A real deployment reads those, where they
are published.

## Configuration of the uses

| Variable                          | Meaning                                                                                                |
| --------------------------------- | ------------------------------------------------------------------------------------------------------ |
| `DATA_USAGE_INDEX_URL`            | the index lookup (`data-usage-lookup`) through `cr-outway`; unset, every answer is `index_unavailable` |
| `CONSENT_USAGE_READ_SERVICES`     | `logbookID=URL;…`: the Outway grant link of each source's delivery logbook read service                |
| `CONSENT_USAGE_SOURCES`           | `logbookID=name;…`: the source behind each logbook ID                                                  |
| `CONSENT_USAGE_SERVICE_PROVIDERS` | `OIN=name;…`: the service provider behind each OIN                                                     |
| `CONSENT_ACTIVITY_REGISTER_PATH`  | the register file; unset, every use is `activity_unavailable`                                          |
| `CONSENT_USES_TIMEOUT`            | one deadline for a whole uses answer, as a Go duration; default `8s`                                   |

## Verify

`go test ./...` here. End to end: `aspire run` (in `aspire/`), give a consent,
fetch the income data, then `curl -s <register>/consents/<id>/uses | jq`, with
the register's URL for this run from the dashboard.
