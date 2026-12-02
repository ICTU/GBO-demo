# verwerkingsactiviteitenregister

The Registers van Verwerkingsactiviteiten of the demo's organisations: what each
Verantwoordelijke does with personal data, why, and on which ground. A logbook
record names its activity by URI (`dpl.core.processing_activity_id`); this
register says what that URI means. It is modelled on the TransparantieApp's
processing activities registry, kept simple.

## Data

One JSON file per organisation in [`data/`](data/), read-only. A change is a
commit and a restart; there is no write API.

| file                       | verantwoordelijke                     | base URI                                                           |
| -------------------------- | ------------------------------------- | ------------------------------------------------------------------ |
| `belastingdienst.json`     | Belastingdienst                       | `https://logboek.belastingdienst.nl/verwerkingsactiviteiten`       |
| `rvig.json`                | RvIG                                  | `https://logboek.rvig.nl/verwerkingsactiviteiten`                  |
| `lvg.json`                 | Landelijke Voorziening Gebouwen (LVG) | `https://logboek.lvg.test/verwerkingsactiviteiten`                 |
| `hypotheek-bv.json`        | Hypotheek-BV                          | `https://logboek.hypotheek-bv.test/verwerkingsactiviteiten`        |
| `installatieregister.json` | Installatie Register                  | `https://logboek.installatieregister.test/verwerkingsactiviteiten` |
| `gbo.json`                 | GBO                                   | `https://logboek.gbo.overheid.nl/verwerkingsactiviteiten`          |

The organisations are strictly apart: each file has its own `verantwoordelijke`
and `base_uri`, no two organisations share a base URI, and no activity URI
belongs to two. GBO is one organisation: the activities of the consent register
and portal and of the EUDI adapter used to be two files with one base URI, and
are one file here.

Each activity:

| field                          | meaning                                                             |
| ------------------------------ | ------------------------------------------------------------------- |
| `activiteitcode`               | kebab-case, unique within the organisation (with `versie`)          |
| `versie`                       | `v1`, `v2`, …                                                       |
| `naam`, `doel`                 | mandatory                                                           |
| `grondslag.soort`              | one of the six grounds of AVG article 6(1), see below               |
| `grondslag.toelichting`        | free text                                                           |
| `categorieen_betrokkenen`      | list                                                                |
| `categorieen_persoonsgegevens` | list                                                                |
| `ontvangers`                   | list; empty when the data does not leave the Verantwoordelijke      |
| `scope_id`                     | optional: the dienstencatalogus scope the activity was derived from |

`grondslag.soort` is one of `toestemming` (a), `overeenkomst` (b),
`wettelijke_verplichting` (c), `vitaal_belang` (d),
`algemeen_belang_of_openbaar_gezag` (e) and `gerechtvaardigd_belang` (f). The
soort of the existing activities was derived from their former free-text
grondslag, which is now the toelichting; a "wettelijke taak" maps to (e). A
shared definition of an activity across organisations is out of scope for now
and has no field.

The register validates every file on start-up (unknown fields, kebab-case codes,
`versie` like `v1`, mandatory `naam`, `doel` and `grondslag.soort`, no duplicate
URIs) and does not start on an invalid one.

## API

Plain HTTP, no token: the content is public.

| request                                                      | answer                                                        |
| ------------------------------------------------------------ | ------------------------------------------------------------- |
| `GET /organisaties`                                          | every organisation, with its current `editie`                 |
| `GET /{organisatie}/verwerkingsactiviteiten`                 | the complete edition: the document plus `editie` (and `ETag`) |
| `GET /{organisatie}/verwerkingsactiviteiten/{code}/{versie}` | one activity                                                  |
| `GET /verwerkingsactiviteiten?uri=<full URI>`                | the activity a record's URI names, with its organisation      |

Why this shape: the reference architecture addresses an activity as the
organisation's base address plus activiteitcode plus versie, one register per
organisation. One service here hosts several, so each organisation gets its own
path prefix, `/{organisatie}/verwerkingsactiviteiten/…`, and the activity's
address within it is exactly the reference's. The URI a record carries points at
a demo host that does not exist (for example `logboek.belastingdienst.nl`), so a
reader cannot dereference it; the resolver takes that full URI and answers from
whichever organisation's document declares it. A reader such as the consent
register then needs to know only one address.

`editie` is `sha256:` plus the hash of the document's canonical JSON: equal
editions are equal content. Each logbook fetches the complete edition of its own
organisation and replaces its copy with it.

## Who reads it

- **The logbooks** (`ldv-logboek`) fetch their organisation's edition at start
  and every few minutes, and validate each record's activity against it. When
  the register cannot be reached they keep logging with the last edition they
  have.
- **The consent register** and **the developer portal's backend** resolve each
  activity URI of a use or a trace through the resolver, to show what it means.

## Demo simplification

One central service holds every organisation's register. The reference
architecture prefers a register per organisation, published by that
Verantwoordelijke under its own base address; the path per organisation keeps
the data apart as if they were separate, but the service, its availability and
its operator are shared. The content is a stand-in derived from the
dienstencatalogus and the demo's own processings, not an RvVA with any legal
status (see each file's `disclaimer`).

## Configuration

| variable            | default | meaning                        |
| ------------------- | ------- | ------------------------------ |
| `PORT`              | `4030`  | listen port                    |
| `REGISTER_DATA_DIR` | `/data` | the directory of the documents |

## Verify

`go test ./...` here; it also loads the real `data/`. Running:
`curl -s localhost:9434/organisaties | jq`.
