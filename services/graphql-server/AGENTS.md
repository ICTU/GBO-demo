# graphql-server

## Purpose

The mock Belastingdienst source (FSC service `bri`): a subset of the BD
bronprofiel of gbo-semantiek v0.3, the IH aangiften of an `IngeschrevenPersoon`,
from `mockdata/citizens.json`, plus `btwRegistratie(kvkNummer)` for the VAT
number attestation of a business wallet, from `mockdata/companies.json`. It also
publishes its source document, `config/gbo-source-metadata.json`, at
`/.well-known/gbo`. The same image runs as `unsecured-graphql-server`, the
deliberately unauthenticated demo source:
`config/gbo-source-metadata-unsecured.json`, no logbook, not on FSC. No GraphiQL
or playground here; the developer portal's playground reads the introspection.

## Contracts

- `heeftBelastingjaarAangifte(belastingjaren:)` is a demo extension of the
  upstream schema: the PDP enforces per-year consent on that argument
  (`YEAR_NOT_COVERED`, `policies/gbo/rules/dvtp/dvt0001.rego`), so the year must
  travel inside the query.
- `btwRegistratie` is a demo extension too (gbo-semantiek v0.3 has no VAT data).
  It answers only a registration that is valid today and an empty list
  otherwise, so no caller judges dates. Policy `EUD0003` grants its fields. The
  companies and their numbers are made up.
- The documents in `config/` are what onboarding fetches, read once at startup
  (a change needs a restart). A changed document needs a higher `version`: the
  reconciler refuses other bytes under the same version, and a lower one. Change
  `claims` or `display` and raise `type_version` too. The tests of
  `asi-mapping`, `eudi-adapter` and `asi-provider` read these files.
- `/.well-known/gbo` is reached through its own FSC service (`gbo-metadata-bd`)
  pointing straight at this server, not through `bron-sidecar`, which forwards
  `POST /graphql` only. That endpoint is a listener of its own
  (`FSC_METADATA_PORT`, `newMetadataMux`) that serves only the document, bound
  to `FSC_LISTEN_HOST` on `bd-inway-services`. The API port is not an FSC
  endpoint: it binds to `API_LISTEN_HOST`, the server's alias on `bd-source`, so
  the other organisations on `bd-inway-services` do not reach it, nor does any
  container on Aspire's own network, such as the service providers. Its host
  port is on loopback only (REQ-81; `docs/fsc-service-isolation.md`). The same
  holds for `brp-graphql-server` on `brp-source` and `lvg-graphql-server` on
  `lvg-source`.
- `LDV_LOGBOOK_URL` set: the answer is held until its records are spooled, and
  withheld (500) when spooling fails. Unset: no records, and `sourceLogbook` is
  nil, so its methods stay nil-safe. One record per requested year (no filter:
  every year served), under `LDV_YEAR_ACTIVITY_TEMPLATE`, and one per company
  looked up, under `LDV_VAT_ACTIVITY`: LDV counts a legal person as a
  Betrokkene. Without that variable a query about a company is withheld. An
  activity missing from
  [`registers/verwerkingsactiviteiten.json`](../../registers/verwerkingsactiviteiten.json)
  does not fail the request: the logbook refuses it at delivery, which blocks
  the outbox (see [../ldv-client](../ldv-client/AGENTS.md)).
- `mockdata/` is also mounted into `dev-portal-backend` (`/citizens`).

## Verify

`go test ./...`; after a schema change `scripts/check-schema-drift.sh`; after a
`config/` change `go test ./...` in `../asi-mapping`, `../eudi-adapter` and
`../asi-provider`. End to end: `Gbo__Profiles=eudi aspire run` issues from the
onboarded document, `aspire run` (in `aspire/`) queries through the sidecar.

## Decisions

- Per-year consent in policy, on the `belastingjaren` argument:
  [#58](https://github.com/ICTU/GBO-demo/pull/58).
- Playgrounds removed in favour of one in the developer portal:
  [#142](https://github.com/ICTU/GBO-demo/pull/142).
- The unsecured source stays local-only (`sources/local-demo/`):
  [#237](https://github.com/ICTU/GBO-demo/pull/237).
- The metadata listener only behind the Inway, the own API only on the
  organisation's source network:
  [#792](https://github.com/ICTU/GBO-demo/pull/792).

## Links

- [../../schemas/AGENTS.md](../../schemas/AGENTS.md): the PDP's copy of this
  schema; open before changing `buildSchema`.
- [../../docs/source-onboarding.md](../../docs/source-onboarding.md) (Dutch),
  "Claims en Type Metadata": the format of the documents in `config/`; open
  before editing them.
