# Contributing

Thanks for taking the time to look at this reference-architecture demo. Bug
reports, questions, and pull requests are welcome.

## Reporting issues

Please use GitHub Issues for bug reports and feature discussions, with the bug
report or feature request template. Describe:

- Current and wanted behaviour, in terms of behaviour and contracts (API
  responses, flow steps, UI results), not file paths
- Acceptance criteria that can each be checked on their own, and what is out of
  scope (for bugs: if you know them)
- Related GBO-TO requirement IDs (REQ-, SL-, F-), if you know them
- For bugs: how to reproduce it (`aspire run`, a specific `curl`, a UI
  interaction) and your environment (OS, Docker version)

For security issues, see [SECURITY.md](SECURITY.md) — please do **not** open a
public issue.

## Pull requests

Small, focused PRs are easier to review and land. If you're planning a larger
change (new service, new flow, structural refactor), open an issue first so we
can align on scope.

Before opening a PR:

1. Run the local checks:

   ```bash
   # Go lint + tests per service
   cd services/<name> && go test ./...

   # Rego compile check, format diff + tests (same image as CI)
   scripts/policy-check.sh --test

   # Frontend type-check
   cd <frontend> && npx tsc --noEmit

   # No real OINs, internal hostnames or secrets (demo OINs: 99999999...)
   scripts/check-safety.sh

   # Markdown wrapped at 80 columns, one style (scripts/md-format.sh fmt fixes it)
   scripts/md-format.sh check
   ```

   Commits that only reformat are listed in `.git-blame-ignore-revs`; run
   `git config blame.ignoreRevsFile .git-blame-ignore-revs` once so `git blame`
   skips them.

2. Keep the demo runnable end-to-end (`aspire run` in `aspire/` must still
   work).

3. Match the code style of the file you're editing. New Go services get the same
   `.golangci.yml` treatment as existing ones.

4. Fill in the PR template (`.github/pull_request_template.md`). Solution always
   shows before and after: screenshots for a UI change; for a behaviour, flow,
   state or structure change, the diagram that shows it most clearly (e.g.
   sequence, state, flowchart, class, ER, C4/architecture, or a table; a
   ` ```mermaid ` block renders on GitHub and GitLab); or "No visual comparison:
   <reason>". Evidence is real output (test or command output, a demo step)
   proving the after state works; the After screenshot in Solution can count.
   With gh 2.105 or newer you can attach a screenshot from the command line:
   `gh pr create --attach './after.png#After'` (also works with `gh pr edit`).

## Releases

A release is a pull request that dates the changelog, followed by a tag:

1. In `CHANGELOG.md`, add `## [X.Y.Z] - YYYY-MM-DD` directly under
   `## [Unreleased]`, so the entries move under the new version. A release
   without entries gets the line "No changelog entries were recorded for this
   release."
2. At the bottom, point the `[Unreleased]` link at `vX.Y.Z...HEAD` and add
   `[X.Y.Z]: https://github.com/ICTU/GBO-demo/compare/vPREVIOUS...vX.Y.Z`.
3. Merge that pull request, tag the merge commit `vX.Y.Z` and push the tag. The
   `release` workflow then publishes the images and the Helm chart.

## Scope

This repository is a **reference-architecture demonstration**. It shows how the
components fit together; it is not a production-ready implementation.
Contributions that clarify or extend the demonstration are welcome.
Contributions that turn mock components into production ones (e.g. real BSNk,
real DigiD) are out of scope for this repo but may fit better in downstream
projects.

## Code of conduct

Be kind. Assume good intent. Focus on the code and the ideas, not the person.

## License

By contributing, you agree that your contributions will be licensed under
[EUPL 1.2](LICENSE).
