"""Regression tests for the local dashboard's text and chart equivalents."""

import unittest
from datetime import datetime

from daythread import ui, ui_charts


class DashboardCharts(unittest.TestCase):
    def test_overlapping_starts_have_distinct_links_and_escaped_titles(self):
        event = {"when": "09:30", "title": '<b>"sync"</b>'}
        line = ui_charts.dayline([event, event], datetime(2026, 1, 1, 9, 40))
        self.assertIn('href="#event-0"', line)
        self.assertIn('href="#event-1"', line)
        self.assertIn('x="558" y="42"', line)
        self.assertNotIn("<b>", line)
        self.assertIn("09:40 local", line)

    def test_unknown_start_has_no_invented_marker(self):
        line = ui_charts.dayline([{"when": "—"}], datetime(2026, 1, 1))
        self.assertNotIn("href=", line)
        self.assertNotIn("Event start", line)

    def test_all_day_and_non_clock_rows_have_no_marker(self):
        line = ui_charts.dayline(
            [
                {"when": "All day", "title": "Holiday", "all_day": True},
                {"when": "9:30", "title": "Malformed"},
                {"when": "09:30", "title": "Standup", "all_day": False},
            ],
            datetime(2026, 1, 1, 9, 40),
        )
        self.assertNotIn('href="#event-0"', line)
        self.assertNotIn('href="#event-1"', line)
        self.assertIn('href="#event-2"', line)

    def test_empty_and_mixed_run_windows(self):
        self.assertEqual(ui._outcomes([]), "")
        chart = ui._outcomes([{"state": state} for state in (
            "completed", "pending_approval", "failed", "unknown", "completed"
        )])
        self.assertIn('pathLength="5"', chart)
        self.assertIn("Completed / undone <b>2</b>", chart)
        self.assertIn("Other <b>1</b>", chart)
        self.assertEqual(chart.count("<circle"), 4)

    def test_strip_counts_zero_without_drawing_it(self):
        chart = ui_charts.breakdown("Tasks", [("Done", 0, "sea"), ("Open", 3, "stone")])
        self.assertIn("Done <b>0</b>", chart)
        self.assertEqual(chart.count("<rect"), 1)
        self.assertIn('viewBox="0 0 3 1"', chart)
