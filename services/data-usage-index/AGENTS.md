# data-usage-index

## Purpose

GBO's list of pointers "under legal basis X, logbook Y recorded a delivery under
trace Z". It holds no personal data and does not check the consent; the source's
PDP decided that before the delivery.

## Contracts

- Both listeners trust `Fsc-Authorization` without checking its signature
  (`CallingPeer`), so only `cr-inway` may reach them: they bind to
  `FSC_LISTEN_HOST`, this container's address on `cr-inway-services`
  (`docs/fsc-service-isolation.md`).
- Registration and lookup stay on separate listeners: an Inway forwards every
  path under a service, so one listener would let any registering source read
  every consent's uses.
- `LOOKUP_PEERS` empty means the FSC contract alone decides who looks up.
- The name part of `logbook_id` is, in practice, the source's FSC read service
  (`ldv-lezen-bd`). The sidecar's `DATA_USAGE_LOGBOOK_ID` must match a key in
  the consent register's `CONSENT_USAGE_READ_SERVICES` and
  `CONSENT_USAGE_SOURCES`; an unmatched registration shows no use, silently.
- Every delivery under a consent waits on this service: `bron-sidecar` withholds
  the data when registering or recording the delivery fails.

## Dependencies

Called by the `bron-sidecar` image (`bron-`, `brp-`, `lvg-sidecar`) through its
peer's Outway, and by `consent-register` through `cr-outway`. Its FSC services
are published by the AppHost's `fsc-seed-data-usage-index` step.

## Verify

`go test ./...` here; end to end: `aspire run` (in `aspire/`), run a DvTP query,
then check the consent's uses in the consent register:
`curl -s http://localhost:9402/consents/<consent-id>/uses | jq`.

## Decisions

- Two FSC services, logbook ID `<peer ID>/<read service name>`, no data subject
  fields: [#704](https://github.com/ICTU/GBO-demo/pull/704).

## Links

- [README.md](README.md): API, registration shape, what is left out; open before
  changing either listener.
