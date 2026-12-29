# Security policy

## Current status

This repository is a **reference-architecture demo**. It has not been hardened
for production use. We advise against running the demo internet-facing or in an
otherwise untrusted environment.

All cryptographic material, credentials, and identifiers in this codebase are
self-signed, well-known, or synthetic. There is no user data to protect and no
production system behind it.

## Supported versions

Only the latest version on `main` is supported with security updates.

## Reporting a vulnerability

If you find something that looks like a real security problem — for example a
leaked credential that turns out not to be a well-known default, or a
vulnerability in the demo services that could be exploited if someone deployed
this code as-is — please report it privately.

- Open a private security advisory via GitHub (**Security → Advisories → New
  draft security advisory**), or
- email the repository maintainer at <jeroen.dekok@ictu.nl>.

Please do **not** open a public issue for suspected security problems. We aim to
respond within 24 hours with a confirmation and a brief action plan or a request
for more information.

## What is intentionally exposed

- **Self-signed certificates** under `fsc-infra/**/pki/` — used only by the demo
  containers on localhost. Private-key files (`*-key.pem`) are git-ignored and
  regenerated per-user via the `make fsc-*-certs` targets.
- **Synthetic OIN's** (mostly `9999...` and `0000...` prefixes) — reserved for
  demo, do not correspond to real Dutch organizations.
- **Mock BSN's** in `services/graphql-server/mockdata/citizens.json` —
  checksum-valid demo numbers, not linked to real citizens.
- **JWT signing secrets** for mock DigiD — hardcoded in the portal,
  single-purpose demo.

These are safe to expose publicly for their intended use. If you're deploying
any component beyond a local demo, replace all of the above.

## What is deliberately NOT in the repo

Signing keys, CA material and the certificates and registrations made from them
live under `.local/` (`ONBOARDING_SECRETS_DIR`), which is git-ignored. The
credential issuer's runtime configuration, with the keys of every provider, is
written to a Docker volume from the active Source Release.

`make onboard-demo-sources` validates every configured source and promotes the
usable candidates to active; a source that fails stays out, or goes in on its
previous version within grace. `make credential-issuer-up` then writes the
issuer's configuration and restarts it. Local development certificates are
created only by the explicit `provision-*` steps, which the EUDI demo targets
run. Production must supply pre-managed certificate references.

The safety audit (`scripts/check-safety.sh`, `make check-safety`) fails on
inline `private_key = "…"` / `certificate = "…"` values, other secrets, real
OINs (organisatie-identificatienummers) and internal hostnames in any tracked
file. CI runs it on every change.
