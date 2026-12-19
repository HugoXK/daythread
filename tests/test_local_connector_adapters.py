"""Slices 1 and 2 of #87: zero-OAuth local connectors on the adapter seam.

The six local adapters must keep their pre-adapter fixtures byte-identical
while host dispatch moves behind ``ConnectorAdapter``.  These tests pin
registration, manifest and action parity, swap provenance, offline behaviour,
legacy parity and the path boundary.
"""

import io
import json
import os
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from daythread import (
    cli,
    connector_adapter,
    connector_conformance,
    connector_schema,
    connectors,
    errors,
)
from daythread.db import init_db, set_setting

NOW = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
SLICE1_LOCAL_IDS = ("local.ics", "local.maildir", "local.files")
SLICE2_LOCAL_IDS = ("local.rss", "local.weather", "local.git")
LOCAL_IDS = SLICE1_LOCAL_IDS + SLICE2_LOCAL_IDS

ICS_FIXTURE = """BEGIN:VCALENDAR
VERSION:2.0
BEGIN:VEVENT
UID:local-adapter-1@example.com
DTSTART:20261209T100000Z
DTEND:20261209T110000Z
SUMMARY:Local adapter standup
END:VEVENT
END:VCALENDAR
"""

MAILDIR_MESSAGE = """From: Ada <ada@example.com>
To: Bob <bob@example.com>
Subject: Local adapter note
Date: Tue, 08 Dec 2026 10:00:00 +0000
Message-ID: <local-adapter-1@example.com>
Content-Type: text/plain; charset=utf-8

Local adapter body.
"""

RSS_FIXTURE = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>Local adapter feed</title>
<item><title>Local adapter entry</title><link>https://example.com/local/1</link>
<guid>local-adapter-entry-1</guid><description>Offline entry.</description>
<pubDate>Mon, 07 Dec 2026 09:30:00 GMT</pubDate></item></channel></rss>
"""

WEATHER_FIXTURE = {
    "location": "Hangzhou",
    "forecast": [{"date": "2026-12-09", "high_c": 12.0, "low_c": 4.0,
                  "condition": "Cloudy", "precip_mm": 0.0}],
}


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(list(argv))
    return code, out.getvalue(), err.getvalue()


def _action_names(connector_id):
    return [
        str(item.get("name"))
        for item in connectors.manifest(connector_id).get("actions", [])
        if isinstance(item, dict) and item.get("name")
    ]


class LocalAdapterTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.conn = self._open_conn()
        self.addCleanup(self.conn.close)

    def _open_conn(self):
        conn = sqlite3.connect(":memory:")
        conn.row_factory = sqlite3.Row
        init_db(conn)
        return conn

    def _write_ics(self, name="calendar.ics"):
        folder = Path(self.tmp.name) / "ics"
        folder.mkdir(exist_ok=True)
        path = folder / name
        path.write_text(ICS_FIXTURE, encoding="utf-8")
        return path

    def _write_maildir(self, name="Maildir", unread=True):
        root = Path(self.tmp.name) / name
        (root / "cur").mkdir(parents=True, exist_ok=True)
        (root / "new").mkdir(exist_ok=True)
        target = (root / "new" if unread else root / "cur") / (
            "1700000000.M1P1.host:2,S" if not unread else "1700000000.M1P1.host"
        )
        target.write_text(MAILDIR_MESSAGE, encoding="utf-8")
        return root

    def _write_notes(self, name="notes"):
        root = Path(self.tmp.name) / name
        root.mkdir(exist_ok=True)
        (root / "adapter.md").write_text(
            "# Local adapter note\n\nBody text.\n", encoding="utf-8"
        )
        return root

    def _write_rss(self, name="feed.xml"):
        folder = Path(self.tmp.name) / "rss"
        folder.mkdir(exist_ok=True)
        path = folder / name
        path.write_text(RSS_FIXTURE, encoding="utf-8")
        return path

    def _write_weather(self, name="forecast.json"):
        folder = Path(self.tmp.name) / "weather"
        folder.mkdir(exist_ok=True)
        path = folder / name
        path.write_text(json.dumps(WEATHER_FIXTURE), encoding="utf-8")
        return path

    def _write_git_repo(self, name="repo"):
        root = Path(self.tmp.name) / name
        root.mkdir(exist_ok=True)
        git = shutil.which("git")
        if not git:
            raise AssertionError("git is required for local.git adapter tests")
        if not (root / ".git").exists():
            env = dict(
                os.environ,
                GIT_CONFIG_NOSYSTEM="1",
                GIT_CONFIG_GLOBAL=os.devnull,
                GIT_AUTHOR_DATE="2026-12-09T09:00:00+00:00",
                GIT_COMMITTER_DATE="2026-12-09T09:00:00+00:00",
            )

            def run(*args):
                subprocess.run(
                    [git, "-C", str(root), *args],
                    check=True,
                    capture_output=True,
                    text=True,
                    env=env,
                )

            run("init", "-q")
            (root / "adapter.txt").write_text(
                "local adapter commit\n", encoding="utf-8"
            )
            run("add", ".")
            run(
                "-c",
                "user.name=Local Adapter",
                "-c",
                "user.email=adapter@example.com",
                "commit",
                "-q",
                "-m",
                "Local adapter commit",
            )
        return root

    def _prepare(self, connector_id):
        if connector_id == "local.ics":
            path = self._write_ics()
        elif connector_id == "local.maildir":
            path = self._write_maildir()
        elif connector_id == "local.files":
            path = self._write_notes()
        elif connector_id == "local.rss":
            path = self._write_rss()
        elif connector_id == "local.weather":
            path = self._write_weather()
        else:
            path = self._write_git_repo()
        set_setting(self.conn, "connector.{}.path".format(connector_id), str(path))
        connectors.connect(self.conn, connector_id)
        return path

    def _context(self, connector_id, conn=None):
        def no_http(*args, **kwargs):
            raise AssertionError("local adapter opened the HTTP seam")

        return connector_adapter.ConnectorContext(
            connector_id=connector_id,
            http=no_http,
            clock=lambda: NOW,
            conn=self.conn if conn is None else conn,
        )

    def test_six_local_adapters_are_registered_with_registry_manifests(self):
        for connector_id in LOCAL_IDS:
            with self.subTest(connector=connector_id):
                adapter = connector_adapter.get_adapter(connector_id)
                self.assertIsNotNone(adapter)
                self.assertIsInstance(adapter, connector_adapter.ConnectorAdapter)
                self.assertEqual(
                    adapter.manifest(), connectors.manifest(connector_id)
                )
                self.assertEqual(adapter.action_names(), _action_names(connector_id))
                self.assertNotIn("webhook", adapter.manifest())
                _validated, digest = connector_schema.validate(adapter.manifest())
                _registry, registry_digest = connector_schema.validate(
                    connectors.manifest(connector_id)
                )
                self.assertEqual(digest, registry_digest)

    def test_rss_git_weather_adapters_are_registered_with_registry_manifests(self):
        expected = {
            "local.rss": "LocalRssAdapter",
            "local.weather": "LocalWeatherAdapter",
            "local.git": "LocalGitAdapter",
        }
        for connector_id in SLICE2_LOCAL_IDS:
            with self.subTest(connector=connector_id):
                adapter = connector_adapter.get_adapter(connector_id)
                self.assertIsNotNone(adapter)
                self.assertIsInstance(adapter, connector_adapter.ConnectorAdapter)
                self.assertEqual(type(adapter).__name__, expected[connector_id])
                self.assertEqual(adapter.manifest(), connectors.manifest(connector_id))
                self.assertEqual(adapter.action_names(), _action_names(connector_id))
                self.assertNotIn("webhook", adapter.manifest())
                _validated, digest = connector_schema.validate(adapter.manifest())
                _registry, registry_digest = connector_schema.validate(
                    connectors.manifest(connector_id)
                )
                self.assertEqual(digest, registry_digest)

    def test_manifest_and_action_mutations_fail_closed_for_each_adapter(self):
        for connector_id in LOCAL_IDS:
            adapter = connector_adapter.get_adapter(connector_id)
            self.assertIsNotNone(adapter)

            class ManifestMutated(type(adapter)):
                def manifest(self):
                    document = super().manifest()
                    document["actions"] = list(document["actions"]) + [
                        {"name": "phantom_action", "risk": "read"}
                    ]
                    return document

            report = connector_conformance.run(
                connector_id, adapter=ManifestMutated()
            )
            self.assertFalse(report["ok"])
            failed = {
                case["name"]: case
                for case in connector_conformance.failed_cases(report)
            }
            self.assertIn("actions", failed)
            self.assertIn("phantom_action", failed["actions"]["reason"])

            class ActionMutated(type(adapter)):
                def action_names(self):
                    return list(super().action_names()) + ["ghost_action"]

            report = connector_conformance.run(
                connector_id, adapter=ActionMutated()
            )
            self.assertFalse(report["ok"])
            failed = {
                case["name"]: case
                for case in connector_conformance.failed_cases(report)
            }
            self.assertIn("actions", failed)
            self.assertIn("ghost_action", failed["actions"]["reason"])

    def test_cli_mutation_exits_nonzero_naming_the_offending_action(self):
        adapter = connector_adapter.get_adapter("local.ics")
        self.assertIsNotNone(adapter)

        class Mutated(type(adapter)):
            def manifest(self):
                document = super().manifest()
                document["actions"] = list(document["actions"]) + [
                    {"name": "phantom_action", "risk": "read"}
                ]
                return document

        home = tempfile.TemporaryDirectory()
        self.addCleanup(home.cleanup)
        with mock.patch.dict(connector_adapter._ADAPTERS, {"local.ics": Mutated()}), \
                mock.patch.dict(os.environ, {"HOME": home.name}):
            code, out, _err = run_cli(
                ["connector", "test", "local.ics", "--json"]
            )
        self.assertEqual(code, 1)
        self.assertIn("phantom_action", out)

    def test_host_sync_and_action_dispatch_through_swapped_local_stub(self):
        for connector_id in LOCAL_IDS:
            with self.subTest(connector=connector_id):
                self._prepare(connector_id)

                class StubAdapter(connector_adapter.ConnectorAdapter):
                    pass

                stub = StubAdapter()
                stub.connector_id = connector_id
                stub.synced = []
                stub.actions = []

                def manifest(this):
                    return connectors.manifest(connector_id)

                def action_names(this):
                    return _action_names(connector_id)

                def sync(ctx, cursor):
                    stub.synced.append(ctx.connector_id)
                    return connector_adapter.SyncResult(
                        [], complete=True, cursor={"stub_cursor": "kept"}
                    )

                def action(ctx, name, args):
                    stub.actions.append(name)
                    return {"stub": True}

                stub.manifest = manifest
                stub.action_names = action_names
                stub.sync = sync
                stub.action = action
                with mock.patch.dict(
                    connector_adapter._ADAPTERS, {connector_id: stub}
                ):
                    result = connectors.sync(
                        self.conn, connector_id, now=NOW
                    )
                    action_name = _action_names(connector_id)[0]
                    called = connectors.call_action(
                        self.conn, None, connector_id, action_name, {}
                    )
                self.assertEqual(stub.synced, [connector_id])
                self.assertEqual(stub.actions, [action_name])
                self.assertEqual(result["items"], 0)
                self.assertEqual(
                    connectors.get_state(self.conn, connector_id),
                    {"stub_cursor": "kept"},
                )
                self.assertEqual(called["result"], {"stub": True})

    def test_host_sync_and_action_dispatch_through_swapped_stub_for_rss_git_weather(
        self,
    ):
        for connector_id in SLICE2_LOCAL_IDS:
            with self.subTest(connector=connector_id):
                self._prepare(connector_id)

                class Stub(connector_adapter.ConnectorAdapter):
                    pass

                stub = Stub()
                stub.connector_id = connector_id
                stub.synced = []
                stub.actions = []
                stub.manifest = lambda: connectors.manifest(connector_id)
                stub.action_names = lambda: _action_names(connector_id)

                def sync(ctx, cursor):
                    stub.synced.append(ctx.connector_id)
                    return connector_adapter.SyncResult(
                        [], complete=True, cursor={"stub_cursor": "kept"}
                    )

                def action(ctx, name, args):
                    stub.actions.append(name)
                    return {"stub": True}

                stub.sync = sync
                stub.action = action
                with mock.patch.dict(
                    connector_adapter._ADAPTERS, {connector_id: stub}
                ):
                    result = connectors.sync(self.conn, connector_id, now=NOW)
                    action_name = _action_names(connector_id)[0]
                    called = connectors.call_action(
                        self.conn, None, connector_id, action_name, {}
                    )
                self.assertEqual(stub.synced, [connector_id])
                self.assertEqual(stub.actions, [action_name])
                self.assertEqual(result["items"], 0)
                self.assertEqual(
                    connectors.get_state(self.conn, connector_id),
                    {"stub_cursor": "kept"},
                )
                self.assertEqual(called["result"], {"stub": True})

    def test_offline_sync_cursor_action_and_taint_match_the_host_mirror(self):
        for connector_id in LOCAL_IDS:
            with self.subTest(connector=connector_id):
                path = self._prepare(connector_id)
                adapter = connector_adapter.get_adapter(connector_id)
                self.assertIsNotNone(adapter)
                listing = adapter.sync(self._context(connector_id), {})
                self.assertIsInstance(listing, connector_adapter.SyncResult)
                self.assertTrue(listing)
                self.assertEqual(listing.cursor, {"path": str(path)})
                self.assertTrue(listing.complete)
                self.assertFalse(listing.capped)
                self.assertIsNone(listing.cap_reason)
                self.assertIsNone(listing.cap_limit)
                self.assertEqual(listing.pages, 1)
                self.assertIsNone(listing.next_cursor)

                connectors.sync(self.conn, connector_id, now=NOW)
                stored = {
                    item["external_id"]: item["payload"]
                    for item in connectors.list_items(self.conn, connector_id)
                }
                self.assertEqual(
                    stored,
                    {
                        item["external_id"]: item["payload"]
                        for item in listing
                    },
                )
                action_name = _action_names(connector_id)[0]
                adapter_result = adapter.action(
                    self._context(connector_id), action_name, {}
                )
                host_result = connectors.call_action(
                    self.conn, None, connector_id, action_name, {}
                )["result"]
                self.assertEqual(adapter_result, host_result)
                if connector_id in ("local.maildir", "local.rss"):
                    taints = {
                        row["taint"]
                        for row in self.conn.execute(
                            "SELECT taint FROM messages"
                        ).fetchall()
                    }
                    self.assertEqual(taints, {"untrusted"})

    def _stored_items(self, conn, connector_id):
        rows = conn.execute(
            "SELECT kind, external_id, payload FROM connector_items "
            "WHERE connector = ? ORDER BY external_id", (connector_id,)
        ).fetchall()
        return [(row["kind"], row["external_id"], row["payload"]) for row in rows]

    def _taint_rows(self, conn):
        rows = conn.execute(
            "SELECT entity_type, taint FROM taint_sources"
        ).fetchall()
        return {(row["entity_type"], row["taint"]) for row in rows}

    def test_offline_sync_cursor_action_and_taint_match_legacy_for_rss_git_weather(
        self,
    ):
        legacy_sync = {
            "local.rss": "_sync_local_rss",
            "local.weather": "_sync_local_weather",
            "local.git": "_sync_local_git",
        }
        legacy_action = {
            "local.rss": "_action_local_rss_list_entries",
            "local.weather": "_action_local_weather_list_forecast",
            "local.git": "_action_local_git_list_commits",
        }
        for connector_id in SLICE2_LOCAL_IDS:
            with self.subTest(connector=connector_id):
                self.conn.close()
                self.conn = self._open_conn()
                self.addCleanup(self.conn.close)
                path = self._prepare(connector_id)
                adapter = connector_adapter.get_adapter(connector_id)
                action_name = _action_names(connector_id)[0]
                legacy_items = getattr(connectors, legacy_sync[connector_id])(
                    NOW, state={"path": str(path)}
                )
                listing = adapter.sync(self._context(connector_id), {})
                self.assertEqual(
                    [(i["kind"], i["external_id"], i["payload"]) for i in listing],
                    [
                        (i["kind"], i["external_id"], i["payload"])
                        for i in legacy_items
                    ],
                )
                self.assertEqual(listing.cursor, {"path": str(path)})
                self.assertTrue(listing.complete)
                self.assertFalse(listing.capped)

                legacy_conn = self._open_conn()
                try:
                    set_setting(
                        legacy_conn,
                        "connector.{}.path".format(connector_id),
                        str(path),
                    )
                    connectors.connect(legacy_conn, connector_id)
                    adapter_sync = connectors.sync(
                        self.conn, connector_id, now=NOW
                    )
                    with mock.patch.dict(
                        connector_adapter._ADAPTERS, {connector_id: None}
                    ):
                        legacy_sync_result = connectors.sync(
                            legacy_conn, connector_id, now=NOW
                        )
                        legacy_host_action = connectors.call_action(
                            legacy_conn, None, connector_id, action_name, {}
                        )["result"]
                    self.assertEqual(
                        adapter_sync["inserted"],
                        legacy_sync_result["inserted"],
                    )
                    self.assertEqual(
                        self._stored_items(self.conn, connector_id),
                        self._stored_items(legacy_conn, connector_id),
                    )
                    adapter_action = adapter.action(
                        self._context(connector_id), action_name, {}
                    )
                    legacy_action_result = getattr(
                        connectors, legacy_action[connector_id]
                    )(legacy_conn, None, None, {}, None)
                    self.assertEqual(adapter_action, legacy_action_result)
                    self.assertEqual(legacy_host_action, adapter_action)
                    expected_taint = {("connector_item", "untrusted")}
                    if connector_id == "local.rss":
                        expected_taint.add(("message", "untrusted"))
                    for conn in (self.conn, legacy_conn):
                        self.assertEqual(self._taint_rows(conn), expected_taint)
                        if connector_id == "local.rss":
                            self.assertEqual(
                                {
                                    row["taint"]
                                    for row in conn.execute(
                                        "SELECT taint FROM messages"
                                    ).fetchall()
                                },
                                {"untrusted"},
                            )
                        else:
                            self.assertEqual(
                                conn.execute(
                                    "SELECT COUNT(*) FROM messages"
                                ).fetchone()[0],
                                0,
                            )
                finally:
                    legacy_conn.close()

    def test_host_sync_keeps_the_cursor_path_when_the_setting_changes(self):
        for connector_id in LOCAL_IDS:
            with self.subTest(connector=connector_id):
                path = self._prepare(connector_id)
                set_setting(
                    self.conn,
                    "connector.{}.path".format(connector_id),
                    str(Path(self.tmp.name) / "missing"),
                )
                result = connectors.sync(self.conn, connector_id, now=NOW)
                self.assertEqual(result["inserted"], 1)
                self.assertEqual(
                    connectors.get_state(self.conn, connector_id),
                    {"path": str(path)},
                )

    def test_files_caps_travel_on_the_sync_result(self):
        path = self._write_notes()
        for index in range(3):
            (path / "extra-{}.md".format(index)).write_text(
                "# Extra\n", encoding="utf-8"
            )
        set_setting(self.conn, "connector.local.files.path", str(path))
        connectors.connect(self.conn, "local.files")
        adapter = connector_adapter.get_adapter("local.files")
        self.assertIsNotNone(adapter)
        with mock.patch.object(connectors, "FILES_MAX_DOCUMENTS", 2):
            listing = adapter.sync(self._context("local.files"), {})
            result = connectors.sync(self.conn, "local.files", now=NOW)
        self.assertTrue(listing.capped)
        self.assertFalse(listing.complete)
        self.assertEqual(listing.cap_reason, "document_cap")
        self.assertIsNone(listing.cap_limit)
        self.assertTrue(result["cap_hit"])
        self.assertEqual(result["cap_reason"], "document_cap")
        self.assertEqual(result["cap_limit"], 2)

    def test_symlink_and_dotdot_paths_are_refused_without_reading(self):
        for connector_id in LOCAL_IDS:
            with self.subTest(connector=connector_id):
                path = self._prepare(connector_id)
                outside = Path(self.tmp.name) / "outside-{}".format(
                    connector_id.replace(".", "-")
                )
                original = Path(self.tmp.name) / "original-{}".format(
                    connector_id.replace(".", "-")
                )
                if connector_id in ("local.ics", "local.rss", "local.weather"):
                    outside.mkdir()
                    outside_file = outside / path.name
                    outside_file.write_text(
                        {
                            "local.ics": ICS_FIXTURE,
                            "local.rss": RSS_FIXTURE,
                            "local.weather": json.dumps(WEATHER_FIXTURE),
                        }[connector_id],
                        encoding="utf-8",
                    )
                    path.rename(original)
                    path.symlink_to(outside_file)
                elif connector_id == "local.maildir":
                    (outside / "cur").mkdir(parents=True)
                    (outside / "new").mkdir()
                    (outside / "new" / "1700000000.M1P1.host").write_text(
                        MAILDIR_MESSAGE, encoding="utf-8"
                    )
                    path.rename(original)
                    path.symlink_to(outside, target_is_directory=True)
                elif connector_id == "local.files":
                    outside.mkdir()
                    (outside / "secret.md").write_text(
                        "# Secret\n", encoding="utf-8"
                    )
                    path.rename(original)
                    path.symlink_to(outside, target_is_directory=True)
                else:
                    outside.mkdir()
                    path.rename(original)
                    path.symlink_to(outside, target_is_directory=True)
                with mock.patch.object(
                    os, "read", side_effect=AssertionError("path read")
                ), mock.patch.object(
                    connectors.subprocess,
                    "run",
                    side_effect=AssertionError("git ran"),
                ):
                    with self.assertRaises(errors.DaythreadError):
                        connectors.sync(self.conn, connector_id, now=NOW)
                path.unlink()
                original.rename(path)

        # A configured path that still resolves to a fixture but carries ``..``
        # is a traversal spelling and must not reach the reader either.
        self.conn.close()
        self.conn = self._open_conn()
        self.addCleanup(self.conn.close)
        for connector_id in LOCAL_IDS:
            with self.subTest(dotdot=connector_id):
                path = self._prepare(connector_id)
                dotted = path.parent / ".." / path.parent.name / path.name
                self.assertEqual(dotted.resolve(), path.resolve())
                set_setting(
                    self.conn,
                    "connector.{}.path".format(connector_id),
                    str(dotted),
                )
                connectors.connect(self.conn, connector_id)
                with mock.patch.object(
                    connectors, "_read_local_feed",
                    side_effect=AssertionError("path read"),
                ), mock.patch.object(
                    connectors.subprocess,
                    "run",
                    side_effect=AssertionError("git ran"),
                ):
                    with self.assertRaises(errors.ValidationError):
                        connectors.sync(self.conn, connector_id, now=NOW)

    def test_rss_git_weather_path_boundaries_refused_before_read(self):
        for connector_id in ("local.rss", "local.weather"):
            with self.subTest(connector=connector_id):
                path = self._prepare(connector_id)
                outside = Path(self.tmp.name) / "boundary-{}".format(
                    connector_id.replace(".", "-")
                )
                outside.mkdir()
                target = outside / path.name
                target.write_text(path.read_text(encoding="utf-8"), encoding="utf-8")
                saved = Path(self.tmp.name) / "saved-{}".format(
                    connector_id.replace(".", "-")
                )
                path.rename(saved)
                path.symlink_to(target)
                with mock.patch.object(
                    os, "read", side_effect=AssertionError("path read")
                ):
                    with self.assertRaises(errors.DaythreadError):
                        connectors.sync(self.conn, connector_id, now=NOW)
                path.unlink()
                saved.rename(path)
                dotted = path.parent / ".." / path.parent.name / path.name
                self.assertEqual(dotted.resolve(), path.resolve())
                set_setting(
                    self.conn,
                    "connector.{}.path".format(connector_id),
                    str(dotted),
                )
                connectors.connect(self.conn, connector_id)
                with mock.patch.object(
                    connectors, "_read_local_feed",
                    side_effect=AssertionError("path read"),
                ):
                    with self.assertRaises(errors.ValidationError):
                        connectors.sync(self.conn, connector_id, now=NOW)

        path = self._prepare("local.git")
        original = Path(self.tmp.name) / "repo-original"
        path.rename(original)
        path.symlink_to(
            Path(self.tmp.name) / "empty-git-target", target_is_directory=True
        )
        with mock.patch.object(
            connectors.subprocess, "run", side_effect=AssertionError("git ran")
        ):
            with self.assertRaises(errors.DaythreadError):
                connectors.sync(self.conn, "local.git", now=NOW)
        path.unlink()
        original.rename(path)

        gitdir = path / ".git"
        saved_gitdir = Path(self.tmp.name) / "git-dir-original"
        gitdir.rename(saved_gitdir)
        gitdir.symlink_to(saved_gitdir, target_is_directory=True)
        try:
            with mock.patch.object(
                connectors.subprocess,
                "run",
                side_effect=AssertionError("git ran"),
            ):
                with self.assertRaises(errors.DaythreadError):
                    connectors.sync(self.conn, "local.git", now=NOW)
        finally:
            gitdir.unlink()
            saved_gitdir.rename(gitdir)

        dotted = path.parent / ".." / path.parent.name / path.name
        self.assertEqual(dotted.resolve(), path.resolve())
        set_setting(self.conn, "connector.local.git.path", str(dotted))
        connectors.connect(self.conn, "local.git")
        with mock.patch.object(
            connectors.subprocess, "run", side_effect=AssertionError("git ran")
        ):
            with self.assertRaises(errors.ValidationError):
                connectors.sync(self.conn, "local.git", now=NOW)

    def test_one_missing_file_does_not_stop_another_connector(self):
        ics_path = self._write_ics()
        notes_path = self._write_notes()
        set_setting(self.conn, "connector.local.ics.path", str(ics_path))
        set_setting(self.conn, "connector.local.files.path", str(notes_path))
        connectors.connect(self.conn, "local.ics")
        connectors.connect(self.conn, "local.files")
        ics_path.unlink()
        with self.assertRaises(errors.ProviderError):
            connectors.sync(self.conn, "local.ics", now=NOW)
        result = connectors.sync(self.conn, "local.files", now=NOW)
        self.assertEqual(result["inserted"], 1)

    def test_undeclared_action_is_refused_before_any_read(self):
        for connector_id in LOCAL_IDS:
            with self.subTest(connector=connector_id):
                self._prepare(connector_id)
                adapter = connector_adapter.get_adapter(connector_id)
                self.assertIsNotNone(adapter)
                with mock.patch.object(
                    type(adapter),
                    "_run_action",
                    side_effect=AssertionError("action ran"),
                ):
                    with self.assertRaises(errors.ValidationError) as caught:
                        adapter.action(
                            self._context(connector_id),
                            "phantom_action",
                            {},
                        )
                    self.assertEqual(caught.exception.code, "validation_error")
                    with self.assertRaises(errors.ValidationError) as caught_host:
                        connectors.call_action(
                            self.conn,
                            None,
                            connector_id,
                            "phantom_action",
                            {},
                        )
                    self.assertEqual(
                        caught_host.exception.code, "validation_error"
                    )

    def test_missing_adapter_is_refused_before_any_read(self):
        sync_pass = {
            "local.ics": "_local_ics_pass",
            "local.maildir": "_local_maildir_pass",
            "local.files": "_local_files_pass",
            "local.rss": "_sync_local_rss",
            "local.weather": "_sync_local_weather",
            "local.git": "_sync_local_git",
        }
        action_pass = {
            "local.ics": "_action_local_ics_list_events_pass",
            "local.maildir": "_action_local_maildir_list_messages_pass",
            "local.files": "_action_local_files_list_documents_pass",
            "local.rss": "_action_local_rss_list_entries",
            "local.weather": "_action_local_weather_list_forecast",
            "local.git": "_action_local_git_list_commits",
        }
        for connector_id in SLICE1_LOCAL_IDS:
            with self.subTest(connector=connector_id):
                self._prepare(connector_id)
                with mock.patch.dict(
                    connector_adapter._ADAPTERS, {connector_id: None}
                ), mock.patch.object(
                    connectors,
                    sync_pass[connector_id],
                    side_effect=AssertionError("provider read"),
                ), mock.patch.object(
                    connectors,
                    action_pass[connector_id],
                    side_effect=AssertionError("provider read"),
                ):
                    with self.assertRaises(
                        errors.ValidationError
                    ) as caught_sync:
                        connectors.sync(self.conn, connector_id, now=NOW)
                    self.assertEqual(
                        caught_sync.exception.code, "validation_error"
                    )
                    with self.assertRaises(
                        errors.ValidationError
                    ) as caught_action:
                        connectors.call_action(
                            self.conn,
                            None,
                            connector_id,
                            _action_names(connector_id)[0],
                            {},
                        )
                    self.assertEqual(
                        caught_action.exception.code, "validation_error"
                    )
                with mock.patch.dict(
                    connector_adapter._ADAPTERS, {connector_id: None}
                ), mock.patch.object(
                    connector_conformance,
                    "_scratch_conn",
                    side_effect=AssertionError("scratch db opened"),
                ):
                    report = connector_conformance.run(connector_id)
                self.assertFalse(report["ok"])
                failed = {
                    case["name"]: case
                    for case in connector_conformance.failed_cases(report)
                }
                self.assertIn("adapter_load", failed)
                self.assertIn(connector_id, failed["adapter_load"]["reason"])
        # Slice-2 specs keep the plain legacy sync/handler, so without a
        # registered adapter host dispatch falls back to them.
        for connector_id in SLICE2_LOCAL_IDS:
            with self.subTest(slice2=connector_id):
                self._prepare(connector_id)
                with mock.patch.dict(
                    connector_adapter._ADAPTERS, {connector_id: None}
                ), mock.patch.object(
                    connectors,
                    sync_pass[connector_id],
                    side_effect=AssertionError("adapter path read"),
                ), mock.patch.object(
                    connectors,
                    action_pass[connector_id],
                    side_effect=AssertionError("adapter path read"),
                ):
                    result = connectors.sync(
                        self.conn, connector_id, now=NOW
                    )
                    self.assertEqual(result["inserted"], 1)
                    called = connectors.call_action(
                        self.conn,
                        None,
                        connector_id,
                        _action_names(connector_id)[0],
                        {},
                    )
                    self.assertEqual(called["result"]["count"], 1)
                with mock.patch.dict(
                    connector_adapter._ADAPTERS, {connector_id: None}
                ), mock.patch.object(
                    connector_conformance,
                    "_scratch_conn",
                    side_effect=AssertionError("scratch db opened"),
                ):
                    report = connector_conformance.run(connector_id)
                self.assertFalse(report["ok"])
                failed = {
                    case["name"]: case
                    for case in connector_conformance.failed_cases(report)
                }
                self.assertIn("adapter_load", failed)
                self.assertIn(connector_id, failed["adapter_load"]["reason"])

    def test_connector_test_reports_named_sync_local_failure_when_git_is_missing(
        self,
    ):
        with mock.patch.object(
            connector_conformance.shutil, "which", return_value=None
        ):
            report = connector_conformance.run("local.git")
        self.assertFalse(report["ok"])
        failed = {
            case["name"]: case
            for case in connector_conformance.failed_cases(report)
        }
        self.assertIn("sync_local", failed)
        self.assertIn("git", failed["sync_local"]["reason"])

    def test_dt_connector_test_works_offline_for_all_six(self):
        home = tempfile.TemporaryDirectory()
        self.addCleanup(home.cleanup)
        with mock.patch.dict(os.environ, {"HOME": home.name}), \
                mock.patch.object(
                    socket, "socket",
                    side_effect=AssertionError("socket opened"),
                ), \
                mock.patch.object(
                    socket, "create_connection",
                    side_effect=AssertionError("socket opened"),
                ):
            for connector_id in LOCAL_IDS:
                with self.subTest(connector=connector_id):
                    code, out, err = run_cli(
                        ["connector", "test", connector_id, "--json"]
                    )
                    self.assertEqual(code, 0, err)
                    report = json.loads(out)
                    self.assertTrue(report["ok"])
                    names = [case["name"] for case in report["cases"]]
                    self.assertIn("manifest", names)
                    self.assertIn("actions", names)
                    self.assertIn("sync_local", names)
                    self.assertIn("health", names)
                    self.assertTrue(all(case["ok"] for case in report["cases"]))
        self.assertEqual(list(Path(home.name).iterdir()), [])


if __name__ == "__main__":
    unittest.main()
