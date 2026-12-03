# verwerkingsactiviteitenregister

## Purpose

The Registers van Verwerkingsactiviteiten of the demo's organisations, one
read-only document per organisation in `data/`. It says what an activity URI in
a logbook record means.

## Contracts

- Organisations stay apart: own file, own `verantwoordelijke`, own `base_uri`;
  no URI under two organisations. `register.New` enforces it.
- An activity is addressed by `activiteitcode` and `versie`. Say
  "activiteitcode", never "type" or "activiteitstype".
- `grondslag.soort` is one of the six AVG article 6(1) grounds; the list is
  closed (`register.Soorten`).
- An invalid file stops the service from starting. Logbooks keep their last
  edition meanwhile, so a broken commit cannot change what they accept.
- No write API and no token: the content is public, changes go through git.

## Dependencies

Read by every `ldv-logboek` instance (`/{organisatie}/verwerkingsactiviteiten`),
by `consent-register` and by `dev-portal-backend` (the resolver
`/verwerkingsactiviteiten?uri=`). Calls nothing.

## Verify

`go test ./...` here; it loads the real `data/`.

## Decisions

- One central service with a path per organisation is a demo simplification of a
  register per organisation; see the README.
