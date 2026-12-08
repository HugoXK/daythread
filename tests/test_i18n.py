"""#122: catalogs, locale resolution, formatting and the check command."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timezone
from pathlib import Path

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


class FormattingTest(unittest.TestCase):
    moment = datetime(2026, 12, 8, 9, 5, tzinfo=timezone.utc)

    def test_dates_and_times(self):
        self.assertEqual(i18n.format_date(self.moment, "en"), "December 8, 2026")
        self.assertEqual(i18n.format_date(self.moment, "zh-CN"), "2026年12月8日")
        self.assertEqual(i18n.format_time(self.moment, "en"), "09:05")


class CatalogCheckTest(unittest.TestCase):
    def test_catalogs_are_in_parity_and_the_cli_exits_zero(self):
        report = i18n.check_catalogs()
        self.assertEqual((report["missing"], report["placeholders"], report["unused"]), ({}, {}, []))
        self.assertTrue(report["ok"])
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["--json", "i18n", "check"])
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(out.getvalue())["ok"])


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

    def test_english_header(self):
        set_setting(self.conn, "ui.language", "en")
        page = self._page()
        for piece in ("December", "Morning brief", "Nothing scheduled."):
            self.assertIn(piece, page)

    def test_chinese_header(self):
        set_setting(self.conn, "ui.language", "zh-CN")
        page = self._page()
        for piece in ("本地", "晨间简报", "暂无日程。", "今天"):
            self.assertIn(piece, page)
        self.assertTrue(any(item in page for item in ("早上好。", "下午好。", "晚上好。")))
        self.assertNotIn("Morning brief", page)
