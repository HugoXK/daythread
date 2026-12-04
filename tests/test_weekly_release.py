"""Tests for the weekly release version planner.

Run with ``python3 tests/test_weekly_release.py`` (janus, daythread, lares) or
``python3 scripts/test_weekly_release.py`` (latent). Standard library only.
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import weekly_release as wr  # noqa: E402

FRIDAY = "2026-12-04T12:00:00Z"
SAME_WEEK = "2026-12-04T13:00:00Z"
NEXT_WEEK = "2026-12-11T12:00:00Z"
PREV_WEEK = "2026-11-27T12:00:00Z"


class PlanTests(unittest.TestCase):
    def test_first_release_uses_the_tree_version(self) -> None:
        result = wr.plan("0.1.0", "", "", FRIDAY, published_tags=[])
        self.assertTrue(result["shouldRelease"])
        self.assertEqual(result["version"], "0.1.0")
        self.assertEqual(result["bump"], "none")

    def test_a_tag_from_an_earlier_week_bumps_the_minor(self) -> None:
        result = wr.plan(
            "0.1.0", "v0.1.0", PREV_WEEK, FRIDAY, published_tags=["v0.1.0"]
        )
        self.assertTrue(result["shouldRelease"])
        self.assertEqual(result["version"], "0.2.0")
        self.assertEqual(result["bump"], "minor")

    def test_a_second_release_in_the_same_utc_week_bumps_the_patch(self) -> None:
        # A tag earlier in the same UTC week (Wednesday) still follows the
        # version rule: the Friday slot is the second release of that week.
        result = wr.plan(
            "0.2.0", "v0.2.0", "2026-12-02T12:00:00Z", FRIDAY, published_tags=["v0.2.0"]
        )
        self.assertTrue(result["shouldRelease"])
        self.assertEqual(result["version"], "0.2.1")
        self.assertEqual(result["bump"], "patch")

    def test_a_pre_release_tag_does_not_fill_the_slot(self) -> None:
        # v0.2.0-alpha.1 was published on a Saturday after the Friday slot. A
        # pre-release consumes nothing, so Friday still ships its 0.2.0.
        result = wr.plan(
            "0.2.0-alpha.1",
            "v0.2.0-alpha.1",
            "2026-11-28T08:51:06Z",
            "2026-12-04T09:30:00Z",
            published_tags=["v0.2.0-alpha.1"],
        )
        self.assertTrue(result["shouldRelease"])
        self.assertEqual(result["version"], "0.2.0")
        self.assertEqual(result["bump"], "release")

    def test_the_catch_up_after_the_slot_shipped_refuses_a_second_release(self) -> None:
        result = wr.plan(
            "0.2.0", "v0.2.0", "2026-12-04T12:05:00Z", SAME_WEEK, published_tags=["v0.2.0"]
        )
        self.assertFalse(result["shouldRelease"])
        self.assertIn("slot-shipped", result["reason"])

    def test_a_tag_exactly_at_the_boundary_fills_the_slot(self) -> None:
        result = wr.plan(
            "0.2.0", "v0.2.0", FRIDAY, SAME_WEEK, published_tags=["v0.2.0"]
        )
        self.assertFalse(result["shouldRelease"])
        self.assertIn("slot-shipped", result["reason"])

    def test_a_prerelease_tag_publishes_its_core_version(self) -> None:
        result = wr.plan(
            "0.2.0-alpha.1",
            "v0.2.0-alpha.1",
            PREV_WEEK,
            FRIDAY,
            published_tags=["v0.2.0-alpha.1"],
        )
        self.assertTrue(result["shouldRelease"])
        self.assertEqual(result["version"], "0.2.0")
        self.assertEqual(result["bump"], "release")

    def test_an_unreadable_tag_date_refuses_instead_of_guessing(self) -> None:
        # #reviews: an empty date used to fall through the slot guard and turn
        # a due minor into a patch. A tag whose week cannot be read must refuse.
        result = wr.plan(
            "0.2.0", "v0.2.0", "", FRIDAY, published_tags=["v0.2.0"]
        )
        self.assertFalse(result["shouldRelease"])
        self.assertIn("unknown-tag-date", result["reason"])
        self.assertEqual(result["version"], "")

    def test_a_tag_with_no_release_refuses_to_advance(self) -> None:
        result = wr.plan(
            "0.2.0", "v0.2.0", PREV_WEEK, FRIDAY, published_tags=["v0.1.0"]
        )
        self.assertFalse(result["shouldRelease"])
        self.assertIn("unreleased-tag", result["reason"])
        self.assertEqual(result["version"], "")

    def test_an_abandoned_tag_is_carried_past_and_named(self) -> None:
        result = wr.plan(
            "0.2.0",
            "v0.2.0",
            PREV_WEEK,
            FRIDAY,
            published_tags=["v0.1.0"],
            abandoned_tags=["v0.1.1", "v0.2.0"],
        )
        self.assertTrue(result["shouldRelease"])
        self.assertEqual(result["version"], "0.3.0")
        self.assertEqual(result["supersedes"], ["v0.1.1", "v0.2.0"])
        self.assertIn("carries past", result["reason"])

    def test_a_published_tag_is_not_superseded(self) -> None:
        result = wr.plan(
            "0.2.0",
            "v0.2.0",
            PREV_WEEK,
            FRIDAY,
            published_tags=["v0.1.1", "v0.2.0"],
            abandoned_tags=["v0.1.1"],
        )
        self.assertTrue(result["shouldRelease"])
        self.assertEqual(result["supersedes"], [])

    def test_a_stale_tree_refuses_instead_of_guessing(self) -> None:
        result = wr.plan(
            "0.3.0", "v0.2.0", PREV_WEEK, FRIDAY, published_tags=["v0.2.0"]
        )
        self.assertFalse(result["shouldRelease"])
        self.assertIn("version-files-mismatch", result["reason"])

    def test_an_invalid_current_version_refuses(self) -> None:
        result = wr.plan("next", "v0.2.0", PREV_WEEK, FRIDAY, published_tags=[])
        self.assertFalse(result["shouldRelease"])
        self.assertIn("invalid-current", result["reason"])

    def test_an_invalid_tag_refuses(self) -> None:
        result = wr.plan("0.2.0", "release-2", PREV_WEEK, FRIDAY, published_tags=[])
        self.assertFalse(result["shouldRelease"])
        self.assertIn("invalid-tag", result["reason"])

    def test_asking_for_no_release_feed_keeps_the_planner_usable(self) -> None:
        result = wr.plan("0.2.0", "v0.2.0", PREV_WEEK, FRIDAY)
        self.assertTrue(result["shouldRelease"])
        self.assertEqual(result["version"], "0.3.0")


class BoundaryTests(unittest.TestCase):
    def test_the_boundary_before_the_slot_is_the_previous_friday(self) -> None:
        self.assertEqual(
            wr.latest_boundary("2026-12-04T11:59:00Z").strftime("%Y-%m-%dT%H:%M:%SZ"),
            "2026-11-27T12:00:00Z",
        )

    def test_the_boundary_after_the_slot_is_this_friday(self) -> None:
        self.assertEqual(
            wr.latest_boundary("2026-12-04T12:00:00Z").strftime("%Y-%m-%dT%H:%M:%SZ"),
            "2026-12-04T12:00:00Z",
        )
        self.assertEqual(
            wr.latest_boundary("2026-12-06T09:00:00Z").strftime("%Y-%m-%dT%H:%M:%SZ"),
            "2026-12-04T12:00:00Z",
        )

    def test_an_unreadable_slot_time_has_no_boundary(self) -> None:
        self.assertIsNone(wr.latest_boundary("soon"))


class WriteTests(unittest.TestCase):
    def _tree(self, files: dict[str, str]) -> tempfile.TemporaryDirectory:
        temp = tempfile.TemporaryDirectory()
        for name, content in files.items():
            path = Path(temp.name) / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        return temp

    def test_writes_a_toml_version(self) -> None:
        with self._tree({"pyproject.toml": '[project]\nname = "x"\nversion = "0.1.0"\n'}) as root:
            path = Path(root) / "pyproject.toml"
            wr.write_version(path, "0.2.0")
            self.assertIn('version = "0.2.0"', path.read_text(encoding="utf-8"))

    def test_writes_a_python_version(self) -> None:
        with self._tree({"pkg/__init__.py": '__version__ = "0.1.0"\n'}) as root:
            path = Path(root) / "pkg/__init__.py"
            wr.write_version(path, "0.2.0")
            self.assertIn('__version__ = "0.2.0"', path.read_text(encoding="utf-8"))

    def test_writes_a_json_version_and_the_workspace_root_entry(self) -> None:
        payload = json.dumps({"version": "0.1.0", "packages": {"": {"version": "0.1.0"}}})
        with self._tree({"package.json": payload}) as root:
            path = Path(root) / "package.json"
            wr.write_version(path, "0.2.0")
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(data["version"], "0.2.0")
            self.assertEqual(data["packages"][""]["version"], "0.2.0")

    def test_an_unknown_file_type_refuses(self) -> None:
        with self._tree({"VERSION": "0.1.0\n"}) as root:
            with self.assertRaises(ValueError):
                wr.write_version(Path(root) / "VERSION", "0.2.0")

    def test_a_file_without_a_version_line_refuses(self) -> None:
        with self._tree({"pyproject.toml": '[project]\nname = "x"\n'}) as root:
            with self.assertRaises(ValueError):
                wr.write_version(Path(root) / "pyproject.toml", "0.2.0")


class CheckTests(unittest.TestCase):
    def test_check_accepts_the_released_version(self) -> None:
        with tempfile.TemporaryDirectory():
            self.assertEqual(wr.main(["--current", "0.2.0", "--check", "0.2.0"]), 0)

    def test_check_rejects_a_stale_tree(self) -> None:
        with tempfile.TemporaryDirectory():
            self.assertEqual(wr.main(["--current", "0.3.0", "--check", "0.2.0"]), 1)


if __name__ == "__main__":
    unittest.main()
