"""#122: catalogs, locale resolution, formatting and the check command."""

import io
import json
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from daythread import i18n, ui
from daythread.cli import main
from daythread.db import connect, init_db, set_setting


class LocaleTest(unittest.TestCase):
    def test_normalisation_and_precedence(self):
        self.assertEqual(i18n.normalize_locale("zh-Hans-CN"), "zh-CN")
        self.assertEqual(i18n.normalize_locale("en_US.UTF-8"), "en")
        self.assertIsNone(i18n.normalize_locale("fr-FR"))
        self.assertIsNone(i18n.normalize_locale("C"))
        env = {"DAYTHREAD_LANG": "en"}
        self.assertEqual(i18n.resolve_locale("zh-CN", env, "zh_CN"), "en")
        self.assertEqual(i18n.resolve_locale("zh-CN", {}, "en_US"), "zh-CN")
        self.assertEqual(i18n.resolve_locale(None, {}, "zh_CN.UTF-8"), "zh-CN")
        # An unknown level does not mask a known lower one.
        self.assertEqual(i18n.resolve_locale("fr", {"DAYTHREAD_LANG": "fr"}, "zh_CN"), "zh-CN")


class TranslateTest(unittest.TestCase):
    def test_lookup_interpolation_and_plural(self):
        self.assertEqual(i18n.translate("common.today", "en"), "Today")
        self.assertEqual(
            i18n.translate("today.eyebrow", "zh-CN", day="12月8日", clock="09:30"),
            "12月8日 · 09:30 本地",
        )

    def test_missing_key_and_placeholder_return_the_key(self):
        self.assertEqual(i18n.translate("no.such.key", "en"), "no.such.key")
        self.assertEqual(i18n.translate("today.eyebrow", "en", day="x"), "today.eyebrow")

    def test_plural_branch_and_a_non_numeric_count(self):
        self.addCleanup(i18n._catalog_cache.clear)
        i18n._catalog_cache["en"] = {
            "plural.test": {"one": "{count} item", "other": "{count} items"}
        }
        self.assertEqual(i18n.translate("plural.test", "en", count=1), "1 item")
        self.assertEqual(i18n.translate("plural.test", "en", count=2), "2 items")
        self.assertEqual(i18n.translate("plural.test", "en", count="x"), "0 items")

    def test_a_failure_line_fills_the_language_field(self):
        self.assertEqual(
            i18n.translate("i18n.check.missing", "en", lang="zh-CN", keys="a"),
            "zh-CN: missing keys: a",
        )


class FormattingTest(unittest.TestCase):
    moment = datetime(2026, 12, 8, 9, 5, tzinfo=timezone.utc)

    def test_dates_and_times(self):
        self.assertEqual(i18n.format_date(self.moment, "en"), "December 8, 2026")
        self.assertEqual(i18n.format_date(self.moment, "zh-CN"), "2026年12月8日")
        self.assertEqual(i18n.format_time(self.moment, "en"), "09:05")

    def test_weekday_date_puts_the_weekday_first_in_english(self):
        # The Today eyebrow renders this string; the earlier order was
        # "December 8, Tuesday", and the previous test only checked "December".
        self.assertEqual(
            i18n.format_weekday_date(self.moment.date(), "en"), "Tuesday, December 8"
        )
        self.assertEqual(
            i18n.format_weekday_date(self.moment.date(), "zh-CN"), "12月8日 星期二"
        )


class CatalogCheckTest(unittest.TestCase):
    def _check(self, en, zh):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        root = Path(tmp)
        locales = root / "daythread" / "locales"
        locales.mkdir(parents=True)
        (root / "daythread" / "mod.py").write_text('x = "common.today"', encoding="utf-8")
        if en is not None:
            (locales / "en.json").write_text(json.dumps(en), encoding="utf-8")
        if zh is not None:
            (locales / "zh-CN.json").write_text(json.dumps(zh), encoding="utf-8")
        with mock.patch.object(i18n, "CATALOG_DIR", locales):
            i18n._catalog_cache.clear()
            self.addCleanup(i18n._catalog_cache.clear)
            return i18n.check_catalogs(root)

    def test_an_unreadable_catalog_fails_the_check(self):
        report = self._check({"common.today": "Today"}, None)
        self.assertFalse(report["ok"])
        self.assertEqual(report["unreadable"], ["zh-CN"])

    def test_an_unreadable_english_catalog_fails_the_check(self):
        report = self._check(None, {"common.today": "今天"})
        self.assertFalse(report["ok"])
        self.assertEqual(report["unreadable"], ["en"])

    def test_a_key_only_in_the_translation_is_reported(self):
        report = self._check(
            {"common.today": "Today"},
            {"common.today": "今天", "stray.key": "x"},
        )
        self.assertFalse(report["ok"])
        self.assertEqual(report["extra"], {"zh-CN": ["stray.key"]})

    def test_catalogs_are_in_parity_and_the_cli_exits_zero(self):
        report = i18n.check_catalogs()
        self.assertEqual((report["missing"], report["placeholders"], report["unused"]), ({}, {}, []))
        self.assertTrue(report["ok"])
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["--json", "i18n", "check"])
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(out.getvalue())["ok"])


class CliCheckFailureTest(unittest.TestCase):
    """`dt i18n check` must print the locale and the key, not just exit 1."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.locales = Path(self.tmp) / "locales"
        shutil.copytree(i18n.CATALOG_DIR, self.locales)
        patcher = mock.patch.object(i18n, "CATALOG_DIR", self.locales)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(i18n._catalog_cache.clear)
        i18n._catalog_cache.clear()

    def _run(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(["i18n", "check"])
        return code, out.getvalue(), err.getvalue()

    def test_a_missing_catalog_names_the_locale(self):
        (self.locales / "zh-CN.json").unlink()
        i18n._catalog_cache.clear()
        code, _, err = self._run()
        self.assertEqual(code, 1)
        self.assertIn("i18n: catalog check failed", err)
        self.assertIn("zh-CN: catalog could not be loaded", err)

    def test_a_missing_key_names_the_locale_and_the_key(self):
        catalog = json.loads((self.locales / "zh-CN.json").read_text(encoding="utf-8"))
        catalog.pop("common.today")
        (self.locales / "zh-CN.json").write_text(json.dumps(catalog), encoding="utf-8")
        i18n._catalog_cache.clear()
        code, _, err = self._run()
        self.assertEqual(code, 1)
        self.assertIn("zh-CN: missing keys:", err)
        self.assertIn("common.today", err)


#: The instant the Today page is pinned to in ``TodayPageLocaleTest`` (#847).
#: Mid-morning on a mid-month day: with real UTC offsets (UTC-12 … UTC+14) the
#: local date stays Dec 7 … Dec 8, so the rendered month is December on any
#: runner.
FROZEN_MOMENT = datetime(2026, 12, 8, 9, 0, tzinfo=timezone.utc)


class FrozenDatetime(datetime):
    """A ``datetime`` whose ``now()`` always returns :data:`FROZEN_MOMENT`.

    ``daythread.ui`` reads the clock through its module-level ``datetime``
    name -- ``datetime.now()`` and ``datetime.now(timezone.utc)`` -- and also
    calls ``fromisoformat``/``combine``/``min`` on it, so the
    stand-in has to stay a real ``datetime`` class.  Patching that name with a
    ``datetime`` *instance* reads like a freeze but is not one: ``now`` is a
    classmethod reached through the instance, so the page keeps reading the
    wall clock.
    """

    @classmethod
    def now(cls, tz=None):
        return cls.fromtimestamp(FROZEN_MOMENT.timestamp(), tz)


def frozen_ui_clock():
    """Patch ``daythread.ui.datetime`` with :class:`FrozenDatetime`."""
    return mock.patch.object(ui, "datetime", FrozenDatetime)


class TodayPageLocaleTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.conn = connect(Path(self.tmp.name) / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _page(self):
        return ui.today_page(self.conn, "csrf", "nonce")

    def _pinned_day_label(self):
        """The English label ``i18n.format_weekday_date`` renders for the pinned day."""
        local_day = FROZEN_MOMENT.astimezone().date()
        # Why the pinned instant is mid-month: the literal month assertion in
        # ``test_english_header`` is only honest while the local zone agrees.
        self.assertEqual(local_day.month, 12)
        return i18n.format_weekday_date(local_day, "en")

    def test_english_header(self):
        set_setting(self.conn, "ui.language", "en")
        with frozen_ui_clock():
            page = self._page()
        # The eyebrow date is the i18n.format_weekday_date label of the pinned
        # day; the month is still asserted, against a clock that no longer
        # follows the calendar (#847).
        self.assertIn(self._pinned_day_label(), page)
        for piece in ("December", "Morning brief", "Nothing scheduled."):
            self.assertIn(piece, page)

    def test_the_freeze_pins_the_clock_the_today_page_reads(self):
        """#847: a freeze that never reaches ``daythread.ui`` must not pass.

        The regression this guards: ``mock.patch("daythread.ui.datetime",
        <datetime instance>)`` leaves the wall clock in place, so the rendered
        month silently follows the calendar again.
        """
        set_setting(self.conn, "ui.language", "en")
        with frozen_ui_clock():
            self.assertEqual(ui.datetime.now(timezone.utc), FROZEN_MOMENT)
            page = self._page()
        self.assertIn(self._pinned_day_label(), page)

    def test_chinese_header(self):
        set_setting(self.conn, "ui.language", "zh-CN")
        page = self._page()
        for piece in ("本地", "晨间简报", "暂无日程。", "今天"):
            self.assertIn(piece, page)
        self.assertTrue(any(item in page for item in ("早上好。", "下午好。", "晚上好。")))
        self.assertNotIn("Morning brief", page)
