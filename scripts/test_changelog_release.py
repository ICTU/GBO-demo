import importlib.util
import pathlib
import unittest

SCRIPT = pathlib.Path(__file__).with_name("changelog-release.py")
SPEC = importlib.util.spec_from_file_location("changelog_release", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader
SPEC.loader.exec_module(MODULE)

REPO = "https://github.com/ICTU/GBO-demo"

CHANGELOG = f"""# Changelog

## [Unreleased]

### Added

- A new thing.

### Fixed

- A fixed thing.

## [0.2.0] - 2026-01-02

### Added

- An older thing.

## [0.1.0] - 2026-01-01

### Added

- The first thing.

[Unreleased]: {REPO}/compare/v0.2.0...HEAD
[0.2.0]: {REPO}/compare/v0.1.0...v0.2.0
[0.1.0]: {REPO}/releases/tag/v0.1.0
"""


class ReleaseTest(unittest.TestCase):
    def test_moves_entries_under_the_new_version(self):
        text, had_entries = MODULE.release(CHANGELOG, "0.3.0", "2026-02-03")
        self.assertTrue(had_entries)
        self.assertIn(
            "## [Unreleased]\n\n## [0.3.0] - 2026-02-03\n\n### Added\n\n"
            "- A new thing.\n\n### Fixed\n\n- A fixed thing.\n\n"
            "## [0.2.0] - 2026-01-02\n",
            text,
        )

    def test_updates_the_comparison_links(self):
        text, _ = MODULE.release(CHANGELOG, "0.3.0", "2026-02-03")
        self.assertIn(
            f"[Unreleased]: {REPO}/compare/v0.3.0...HEAD\n"
            f"[0.3.0]: {REPO}/compare/v0.2.0...v0.3.0\n"
            f"[0.2.0]: {REPO}/compare/v0.1.0...v0.2.0\n",
            text,
        )

    def test_a_release_without_entries_says_so(self):
        empty = MODULE.release(CHANGELOG, "0.3.0", "2026-02-03")[0]
        text, had_entries = MODULE.release(empty, "0.3.1", "2026-02-04")
        self.assertFalse(had_entries)
        self.assertIn(
            "## [Unreleased]\n\n## [0.3.1] - 2026-02-04\n\n"
            f"{MODULE.NO_ENTRIES}\n\n## [0.3.0] - 2026-02-03\n",
            text,
        )

    def test_refuses_a_version_already_in_the_changelog(self):
        with self.assertRaisesRegex(MODULE.ReleaseError, "already"):
            MODULE.release(CHANGELOG, "0.2.0", "2026-02-03")

    def test_refuses_a_version_that_is_not_after_the_latest(self):
        with self.assertRaisesRegex(MODULE.ReleaseError, "not after"):
            MODULE.release(CHANGELOG, "0.1.5", "2026-02-03")

    def test_refuses_a_version_that_is_not_semver(self):
        for bad in ("v0.3.0", "0.3", "0.3.0-rc.1", "0.3.0; rm -rf /"):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(MODULE.ReleaseError, "X.Y.Z"):
                    MODULE.release(CHANGELOG, bad, "2026-02-03")

    def test_refuses_without_an_unreleased_link(self):
        broken = CHANGELOG.replace(f"[Unreleased]: {REPO}/compare/v0.2.0...HEAD\n", "")
        with self.assertRaisesRegex(MODULE.ReleaseError, "link"):
            MODULE.release(broken, "0.3.0", "2026-02-03")


class RepositoryChangelogTest(unittest.TestCase):
    def test_the_repository_changelog_can_be_released(self):
        path = pathlib.Path(__file__).resolve().parents[1] / "CHANGELOG.md"
        text = path.read_text()
        latest = MODULE.HEADING_RE.findall(text)[1]
        major, minor, _ = MODULE.as_tuple(latest)
        MODULE.release(text, f"{major}.{minor + 1}.0", "2099-01-01")


if __name__ == "__main__":
    unittest.main()
