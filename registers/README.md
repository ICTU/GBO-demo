# Register van Verwerkingsactiviteiten (demo stand-in)

[`verwerkingsactiviteiten.json`](verwerkingsactiviteiten.json) holds every
verwerkingsactiviteit in the chain, of every organisation. LDV requires each
logbook record to name a resolvable, versioned activity; this file is what that
reference resolves against.

- Every activity lives under one fictitious base address,
  `https://verwerkingsactiviteitenregister.test/verwerkingsactiviteiten`. Its
  URI is that base plus `/<activiteitcode>/<versie>`, and that URI is what a
  record carries in `dpl.core.processing_activity_id`.
- Each activity names its `verantwoordelijke`. The code prefix (`bd-`, `brp-`,
  `lvg-`, `ir-`, `hbv-`, `gbo-`) keeps the codes unique.
- `grondslag.soort` is one of the six grounds of AVG article 6(1);
  `grondslag.toelichting` explains it.

Who reads it, read-only and once at start (a change takes a restart):

| reader               | setting                                       | uses it for                                        |
| -------------------- | --------------------------------------------- | -------------------------------------------------- |
| every `ldv-logboek`  | `REGISTER_PATH`, `REGISTER_VERANTWOORDELIJKE` | refusing a write that names an unknown activity    |
| `consent-register`   | `CONSENT_ACTIVITY_REGISTER_PATH`              | describing why a source delivered, in MijnOverheid |
| `dev-portal-backend` | `LDV_ACTIVITY_REGISTER_PATH`                  | describing the activities in the LDV chain view    |

The logbook checks the whole file strictly and does not start on an invalid one.
The other readers ignore fields they do not use. A new activity goes here first,
then its URI into the producer's environment; see
[`services/ldv-logboek`](../services/ldv-logboek/README.md).

**Demo shortcut.** This is not an RvVA and has no legal status. One fictitious
central register stands in for the register each Verantwoordelijke publishes
itself. In a real chain an activity's URI starts with the base address of the
organisation responsible for it, and a reader resolves it there. The grondslag
soort per activity is a demo fill-in, not legally assessed: each
Verantwoordelijke determines its own grounds.
