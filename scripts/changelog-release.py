#!/usr/bin/env python3
"""Turn the [Unreleased] section of CHANGELOG.md into a release section.

    scripts/changelog-release.py VERSION [DATE] [--changelog PATH]

VERSION is X.Y.Z without the "v". DATE defaults to today (YYYY-MM-DD).

The entries under [Unreleased] move under "## [VERSION] - DATE", a new empty
[Unreleased] section takes their place, and the comparison links at the
bottom gain the new version. A release without entries says so. The format
follows Keep a Changelog 1.0.0. The workflow .github/workflows/prepare-release.yml
runs this script; it also runs locally.
"""
import argparse
import datetime
import pathlib
import re
import sys

NO_ENTRIES = "No changelog entries were recorded for this release."
VERSION_RE = re.compile(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)")
HEADING_RE = re.compile(r"^## \[([^\]]+)\]", re.M)
UNRELEASED_LINK_RE = re.compile(
    r"^\[Unreleased\]: (?P<base>\S+)/compare/v(?P<prev>\S+)\.\.\.HEAD$", re.M
)


class ReleaseError(Exception):
    pass


def as_tuple(version):
    return tuple(int(p) for p in version.split("."))


def release(text, version, date):
    if not VERSION_RE.fullmatch(version):
        raise ReleaseError(f"version must be X.Y.Z, got {version!r}")
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", date):
        raise ReleaseError(f"date must be YYYY-MM-DD, got {date!r}")

    headings = HEADING_RE.findall(text)
    if not headings or headings[0] != "Unreleased":
        raise ReleaseError("the first version heading must be ## [Unreleased]")
    if version in headings:
        raise ReleaseError(f"version {version} is already in the changelog")
    previous = headings[1] if len(headings) > 1 else None
    if previous and as_tuple(version) <= as_tuple(previous):
        raise ReleaseError(f"version {version} is not after {previous}")

    link = UNRELEASED_LINK_RE.search(text)
    if not link:
        raise ReleaseError("no [Unreleased]: <repo>/compare/vX.Y.Z...HEAD link")
    if previous and link["prev"] != previous:
        raise ReleaseError(
            f"the [Unreleased] link compares from v{link['prev']}, "
            f"but the latest version is {previous}"
        )

    start = text.index("## [Unreleased]")
    body_start = text.index("\n", start) + 1
    nxt = HEADING_RE.search(text, body_start)
    body_end = nxt.start() if nxt else link.start()
    entries = text[body_start:body_end].strip()

    section = f"## [Unreleased]\n\n## [{version}] - {date}\n\n"
    section += (entries or NO_ENTRIES) + "\n\n"
    text = text[:start] + section + text[body_end:]

    base = link["base"]
    old_link = link.group(0)
    new_links = (
        f"[Unreleased]: {base}/compare/v{version}...HEAD\n"
        f"[{version}]: {base}/compare/v{link['prev']}...v{version}"
    )
    text = text.replace(old_link, new_links, 1)
    return text, bool(entries)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    parser.add_argument("version")
    parser.add_argument("date", nargs="?", default=datetime.date.today().isoformat())
    parser.add_argument("--changelog", default="CHANGELOG.md")
    args = parser.parse_args(argv)

    path = pathlib.Path(args.changelog)
    try:
        text, had_entries = release(path.read_text(), args.version, args.date)
    except ReleaseError as err:
        print(f"changelog-release: {err}", file=sys.stderr)
        return 1
    path.write_text(text)
    if not had_entries:
        print(f"changelog-release: no entries under [Unreleased]; "
              f"{args.version} says so", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
