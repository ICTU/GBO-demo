# Purpose and scope

This repository is a reference demo. It exists to validate the GBO architecture
in running code and to surface the requirements that the architecture implies.
It is not a production implementation.

When you plan or propose work here:

- Start from what the demo has to show. Implement a standard flow, such as an
  OpenID4VCI or OpenID4VP flow, as far as the demo needs it, and follow the
  normative requirements of the standard for the parts you build.
- Do not turn a change into a production-readiness or conformance programme.
  Certification, trust registration, conformance test suites and full hardening
  are out of scope unless the task asks for them. Conformance matrices in
  `conformance/` track the standards the demo implements; keep them current, but
  do not extend them to standards the demo does not implement.
- Shortcuts are allowed when they are explicit. Mark each one as a demo shortcut
  and say what a real deployment would need instead.
- When a standard leaves a security or design choice open, name the choice and
  its risk. Do not settle it silently with a larger design.
- Behavioural choices belong to the person you work with: which cases must hold,
  which refusal reason applies, and what happens when something is unavailable.
  Ask instead of assuming.

This section decides what is worth building; the architecture rules for services
decide how to build it.

# Repository architecture

Services use ports and adapters; see [services/AGENTS.md](services/AGENTS.md)
before creating or restructuring a service.

# Debugging the EUDI wallet flow

Before debugging the EUDI wallet flow (a QR scan that does not produce a
credential), read
[docs/debugging-eudi-wallet.md](docs/debugging-eudi-wallet.md).

# AGENTS.md files and docs

Before you create or change an `AGENTS.md` file or a doc in `docs/`, read
[docs/intent-layer.md](docs/intent-layer.md).

Before you change files in a directory, read every `AGENTS.md` from that
directory up to the root. When your change alters behaviour or a contract a node
describes, update that node in the same change.

# Changelog

`CHANGELOG.md` follows Keep a Changelog 1.0.0. A change that alters what the
demo does, or how someone runs, configures or deploys it, adds an entry under
`## [Unreleased]` in the subsection that fits (Added, Changed, Deprecated,
Removed, Fixed, Security). Write for someone who runs the demo: what changed and
what they notice, with the issue number. Changes the demo does not notice get no
entry: tests only, documentation, Intent Layer, CI, templates, and dependency
bumps without a visible effect. Never add a version section by hand: the
`prepare-release` workflow does that (see
`.github/workflows/prepare-release.yml` for the release steps).

# Pull requests and issues

Write PR descriptions with the sections of `.github/pull_request_template.md`,
also when you pass the body on the command line (`gh pr create --body`): replace
each hidden comment with the content it asks for. Show before and after in
Solution: screenshots for UI changes; otherwise the diagram that shows the
change most clearly (e.g. sequence, state, flowchart, class, ER,
C4/architecture, or a table; Mermaid renders on GitHub and GitLab), or "No
visual comparison: <reason>". Issues follow `.github/ISSUE_TEMPLATE/`.
