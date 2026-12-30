# ldv-logboek

## Purpose

The LDV (Logboek Dataverwerkingen) of one Verantwoordelijke. One image, many
instances (`logboek-*` in `aspire/apphost.go`), told apart by `REGISTER_PATH`
(which Verantwoordelijke's register) and `LDV_LOGBOOK_ID`. It stores and serves
records; producers decide what to log, through
[`../ldv-client`](../ldv-client/AGENTS.md).

## Contracts

- `LDV_LOGBOOK_ID` must equal what producers send as `dpl.read.nextLogbookId`
  (`LDV_NEXT_LOGBOOK_IDS`) and the key in `dev-portal-backend`'s `LDV_LOGBOOKS`.
  Nothing checks this.
- The FSC read listener (`NewFSCReadHandler`) has no auth of its own: only the
  Inway may reach it (it binds to `FSC_LISTEN_HOST`, see
  `docs/fsc-service-isolation.md`), and its body check mirrors the PDP rule
  `LDV_READ_FSC` in `policies/authz.rego`. Change both together. Both must
  reject repeated `traceId` names before JSON decoding collapses them, even when
  the values agree.
- `API_LISTEN_HOST` binds the own API (write and read, `PORT`). A delivery
  logbook names its alias on its organisation's source network, because it
  shares its Inway's network with other organisations.
- The register is one file for the whole chain,
  [`registers/verwerkingsactiviteiten.json`](../../registers/verwerkingsactiviteiten.json),
  also read by `consent-register` and `dev-portal-backend` (mounted read-only at
  `/registers`). A format change touches all three readers.
- A logbook accepts the activities of its Verantwoordelijke
  (`REGISTER_VERANTWOORDELIJKE`), not of its own system: the delivery logbooks
  (`logboek-levering-*`) accept any of their source's activities, not only the
  delivery activity.

## Patterns

New instance: the organisation's activities in the register, a resource in
`aspire/apphost.go` with `REGISTER_PATH`, `REGISTER_VERANTWOORDELIJKE`, the
read-only `registers/` mount, its own volume and `LDV_LOGBOOK_ID` (required), an
`LDV_LOGBOOKS` entry. New activity: register entry with its `verantwoordelijke`,
then its URI in the producer's environment.

## Pitfalls

- No migrations (`CREATE TABLE IF NOT EXISTS`): a schema or storage-format
  change needs a volume reset, as in
  [#652](https://github.com/ICTU/GBO-demo/pull/652).
- Write side snake_case and epoch ms, read side camelCase and RFC 3339: each
  follows its own specification. Do not unify. The dev portal once read the
  written form and showed a chain with every column empty:
  [#317](https://github.com/ICTU/GBO-demo/pull/317).

## Verify

`go test ./...` here and in `../ldv-client`; `scripts/policy-check.sh --test`
when the FSC read changes. End to end: `aspire run` (in `aspire/`), then read
the chain through the dev portal:
`curl -s http://localhost:9407/ldv/<trace-id> | jq`.

## Decisions

- Plain HTTPS+JSON, not OTLP, so the confirmation is explicit:
  [#303](https://github.com/ICTU/GBO-demo/pull/303).
- One logbook per Verantwoordelijke:
  [#304](https://github.com/ICTU/GBO-demo/pull/304).
- Read extension per its OpenAPI, separate read and write tokens:
  [#305](https://github.com/ICTU/GBO-demo/pull/305),
  [#317](https://github.com/ICTU/GBO-demo/pull/317).
- Token-free reduced read over FSC, capped at 500:
  [#705](https://github.com/ICTU/GBO-demo/pull/705).

## Links

- [README.md](README.md): record, API, configuration, producers and the client;
  open before any behaviour change.
- [../../docs/ldv/README.md](../../docs/ldv/README.md) (Dutch): following a
  chain across logbooks; open when changing trace or pointer fields.
