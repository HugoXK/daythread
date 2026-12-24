import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
import urllib.error
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from pathlib import Path
from unittest import mock

from daythread import connector_adapter, connectors, maintenance, obs, tools
from daythread import connector_governor as governor
from daythread.cli import main as cli_main
from daythread.db import connect, init_db, set_setting
from daythread.errors import EgressDenied, ProviderError, ValidationError


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli_main(argv)
    return code, out.getvalue(), err.getvalue()


class FakeGitHubEndpoint:
    """Answer the GitHub notifications endpoint the sync reads."""

    def __init__(self):
        self.requests = []

    def __call__(self, request):
        self.requests.append(request)
        return json.dumps(
            [
                {
                    "id": "77",
                    "unread": True,
                    "reason": "review_requested",
                    "updated_at": "2026-12-07T09:30:00Z",
                    "subject": {
                        "title": "Add the GitHub connector",
                        "type": "PullRequest",
                        "url": "https://api.github.com/repos/HugoXK/daythread/pulls/415",
                    },
                    "repository": {
                        "full_name": "HugoXK/daythread",
                        "html_url": "https://github.com/HugoXK/daythread",
                    },
                }
            ]
        ).encode("utf-8")


class ScriptedGitHubEndpoint:
    """Answer successive syncs with the payloads it is given, in order."""

    def __init__(self, payloads):
        self.payloads = list(payloads)
        self.requests = []

    def __call__(self, request):
        self.requests.append(request)
        payload = self.payloads.pop(0) if self.payloads else []
        return json.dumps(payload).encode("utf-8")


class FakeHttpResponse:
    """A response object, so a test can supply ``Link`` headers."""

    def __init__(self, payload, headers=None):
        self._body = json.dumps(payload).encode("utf-8")
        self.headers = headers or {}

    def read(self):
        return self._body


class PagedGitHubEndpoint:
    """Answer each request with one scripted page and its headers."""

    def __init__(self, pages):
        self.pages = list(pages)
        self.requests = []

    def __call__(self, request):
        self.requests.append(request.full_url)
        payload, headers = self.pages.pop(0)
        return FakeHttpResponse(payload, headers)


def github_thread(thread_id, title="Add the GitHub connector", unread=True,
                  updated="2026-12-07T09:30:00Z"):
    return {
        "id": str(thread_id),
        "unread": unread,
        "reason": "review_requested",
        "updated_at": updated,
        "subject": {
            "title": title,
            "type": "PullRequest",
            "url": "https://api.github.com/repos/HugoXK/daythread/pulls/415",
        },
        "repository": {
            "full_name": "HugoXK/daythread",
            "html_url": "https://github.com/HugoXK/daythread",
        },
    }


class ConnectorTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.conn = connect(Path(self.tmp.name) / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_list_and_connect(self):
        items = connectors.list_connectors(self.conn)
        ids = {item["id"] for item in items}
        self.assertTrue(
            {
                "mock.gcal",
                "mock.gmail",
                "google.calendar",
                "google.gmail",
                "github.notifications",
                "local.ics",
                "local.rss",
                "microsoft.calendar",
                "microsoft.mail",
            }
            <= ids
        )
        self.assertTrue(all(item["status"] == "available" for item in items))
        connected = connectors.connect(self.conn, "mock.gmail")
        self.assertEqual(connected["status"], "connected")

    def test_sync_is_idempotent(self):
        connectors.connect(self.conn, "mock.gmail")
        first = connectors.sync(self.conn, "mock.gmail")
        second = connectors.sync(self.conn, "mock.gmail")
        self.assertEqual(first["inserted"], 2)
        self.assertEqual(second["inserted"], 0)
        self.assertEqual(len(connectors.list_items(self.conn, "mock.gmail")), 2)
        self.assertEqual(len(connectors.list_messages(self.conn)), 2)

    def test_calendar_sync(self):
        connectors.connect(self.conn, "mock.gcal")
        result = connectors.sync(self.conn, "mock.gcal")
        self.assertEqual(result["inserted"], 2)
        rows = self.conn.execute("SELECT * FROM calendar_events").fetchall()
        self.assertEqual(len(rows), 2)

    def test_sync_failure_is_recorded_and_cleared(self):
        # ``mock.gcal`` dispatches through its registered adapter, so the seam a
        # provider failure is injected through is the adapter's pass and not the
        # registry's legacy ``spec.sync`` callable, which dispatch no longer
        # calls for an adapter-routed connector. The pinned behaviour is
        # unchanged: the failure is recorded on the connector row, listed by
        # ``list_connectors`` and cleared by the next successful sync.
        connectors.connect(self.conn, "mock.gcal")
        adapter = connector_adapter.get_adapter("mock.gcal")
        with mock.patch.object(
            adapter, "_run_sync", side_effect=ProviderError("provider is down")
        ):
            with self.assertRaises(ProviderError):
                connectors.sync(self.conn, "mock.gcal")
        row = self.conn.execute(
            "SELECT error FROM connectors WHERE id = 'mock.gcal'"
        ).fetchone()
        self.assertIn("provider is down", row["error"])
        failed = next(
            item
            for item in connectors.list_connectors(self.conn)
            if item["id"] == "mock.gcal"
        )
        self.assertIn("provider is down", failed["error"])

        connectors.sync(self.conn, "mock.gcal")
        row = self.conn.execute(
            "SELECT error FROM connectors WHERE id = 'mock.gcal'"
        ).fetchone()
        self.assertIsNone(row["error"])

    def test_legacy_spec_sync_seam_still_records_a_failure(self):
        """A connector with no registered adapter still dispatches via spec.sync."""
        connectors.connect(self.conn, "mock.gcal")
        spec = connectors.REGISTRY["mock.gcal"]
        original = spec.sync

        def fail(*_args, **_kwargs):
            raise ProviderError("legacy seam is down")

        with mock.patch.dict(connector_adapter._ADAPTERS, {"mock.gcal": None}):
            spec.sync = fail
            try:
                with self.assertRaises(ProviderError):
                    connectors.sync(self.conn, "mock.gcal")
            finally:
                spec.sync = original
        row = self.conn.execute(
            "SELECT error FROM connectors WHERE id = 'mock.gcal'"
        ).fetchone()
        self.assertIn("legacy seam is down", row["error"])

    def test_sync_requires_connection(self):
        with self.assertRaises(ValueError):
            connectors.sync(self.conn, "mock.gmail")

    def test_disconnect(self):
        connectors.connect(self.conn, "mock.gmail")
        connectors.disconnect(self.conn, "mock.gmail")
        with self.assertRaises(ValueError):
            connectors.sync(self.conn, "mock.gmail")

    def test_unknown(self):
        with self.assertRaises(KeyError):
            connectors.connect(self.conn, "nope")

    def _write_feed(self, name, text):
        path = Path(self.tmp.name) / name
        path.write_text(text, encoding="utf-8")
        return path

    def _write_feed_bytes(self, name, data):
        path = Path(self.tmp.name) / name
        path.write_bytes(data)
        return path

    def _write_maildir(self, name, messages):
        root = Path(self.tmp.name) / name
        (root / "cur").mkdir(parents=True)
        (root / "new").mkdir()
        for box, filename, text in messages:
            (root / box / filename).write_text(text, encoding="utf-8")
        return root

    def test_local_rss_manifest_is_read_only(self):
        spec = connectors.get_connector("local.rss")
        self.assertEqual(spec.auth, "local")
        self.assertEqual([item["risk"] for item in spec.actions], ["read"])
        self.assertEqual(set(spec.action_handlers), {"list_entries"})

    def test_local_rss_maps_rss_and_atom_entries(self):
        now = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
        rss = self._write_feed("feed.xml", RSS_FIXTURE)
        atom = self._write_feed("feed.atom", ATOM_FIXTURE)

        rss_items = connectors._sync_local_rss(now, state={"path": str(rss)})
        self.assertEqual(len(rss_items), 1)
        self.assertEqual(rss_items[0]["external_id"], "entry:post-1")
        self.assertEqual(rss_items[0]["payload"]["sender"], "Example engineering")
        self.assertEqual(rss_items[0]["payload"]["subject"], "Ship the connector")
        self.assertEqual(
            rss_items[0]["payload"]["snippet"],
            "A short note about the release.",
        )
        self.assertEqual(
            rss_items[0]["payload"]["body"], "https://example.com/posts/1"
        )
        self.assertEqual(rss_items[0]["payload"]["ts"], "2026-12-07T09:30:00+00:00")

        atom_items = connectors._sync_local_rss(now, state={"path": str(atom)})
        self.assertEqual(len(atom_items), 1)
        self.assertEqual(atom_items[0]["external_id"], "entry:urn:entry:2")
        self.assertEqual(atom_items[0]["payload"]["sender"], "Example atom")
        self.assertEqual(atom_items[0]["payload"]["subject"], "Atom entry")
        self.assertEqual(atom_items[0]["payload"]["snippet"], "Summary text")
        self.assertEqual(
            atom_items[0]["payload"]["body"], "https://example.com/atom/2"
        )
        self.assertEqual(atom_items[0]["payload"]["ts"], "2026-12-07T10:00:00+00:00")

    def test_local_rss_connect_seeds_the_path_and_sync_is_idempotent(self):
        path = self._write_feed("feed.xml", RSS_FIXTURE)
        set_setting(self.conn, "connector.local.rss.path", str(path))
        connected = connectors.connect(self.conn, "local.rss")
        self.assertEqual(connected["status"], "connected")
        self.assertEqual(connectors.get_state(self.conn, "local.rss")["path"], str(path))
        first = connectors.sync(self.conn, "local.rss")
        second = connectors.sync(self.conn, "local.rss")
        self.assertEqual(first["inserted"], 1)
        self.assertEqual(second["inserted"], 0)
        message = self.conn.execute("SELECT * FROM messages").fetchone()
        self.assertEqual(message["subject"], "Ship the connector")
        self.assertEqual(message["taint"], "untrusted")

    def test_local_rss_connect_requires_an_absolute_path(self):
        with self.assertRaises(ValidationError) as caught:
            connectors.connect(self.conn, "local.rss")
        self.assertIn("connector.local.rss.path", str(caught.exception))
        set_setting(self.conn, "connector.local.rss.path", "relative/feed.xml")
        with self.assertRaises(ValidationError) as caught:
            connectors.connect(self.conn, "local.rss")
        self.assertIn("absolute path", str(caught.exception))

    def test_local_rss_connect_refuses_a_symlink(self):
        real = self._write_feed("connect-real.xml", RSS_FIXTURE)
        link = Path(self.tmp.name) / "connect-link.xml"
        os.symlink(real, link)
        set_setting(self.conn, "connector.local.rss.path", str(link))
        with self.assertRaises(ValidationError) as caught:
            connectors.connect(self.conn, "local.rss")
        self.assertIn("symlink", str(caught.exception))
        self.assertEqual(connectors.get_state(self.conn, "local.rss"), {})

    def test_local_rss_connect_refuses_a_non_regular_file(self):
        directory = Path(self.tmp.name) / "connect-dir"
        directory.mkdir()
        set_setting(self.conn, "connector.local.rss.path", str(directory))
        with self.assertRaises(ValidationError) as caught:
            connectors.connect(self.conn, "local.rss")
        self.assertIn("not a regular file", str(caught.exception))

    def test_local_rss_refuses_a_dtd_before_parsing(self):
        path = self._write_feed(
            "entity.xml",
            '<?xml version="1.0"?><!DOCTYPE rss [<!ENTITY x "boom">]>'
            "<rss version=\"2.0\"><channel><title>t</title>"
            "<item><title>&x;</title></item></channel></rss>",
        )
        now = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
        with self.assertRaises(ProviderError) as caught:
            connectors._sync_local_rss(now, state={"path": str(path)})
        self.assertIn("DTD or entity", str(caught.exception))

    def test_local_rss_refuses_a_utf16_or_utf32_dtd_before_expansion(self):
        # A raw-byte DOCTYPE check misses UTF-16/32, and the stdlib parser then
        # expands the internal entity chain.  Both encodings must be refused
        # from the decoded text, before the parser can substitute anything.
        declarations = ['<!ENTITY e0 "boom">']
        for level in range(1, 6):
            declarations.append(
                '<!ENTITY e{0} "&e{1};&e{1};">'.format(level, level - 1)
            )
        template = (
            '<?xml version="1.0" encoding="{xml}"?>'
            "<!DOCTYPE rss [{declarations}]>"
            '<rss version="2.0"><channel><title>t</title>'
            "<item><title>&e5;</title></item></channel></rss>"
        )
        now = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
        for name, codec, xml_encoding in (
            ("utf16.xml", "utf-16", "UTF-16"),
            ("utf16le.xml", "utf-16-le", "UTF-16LE"),
            ("utf32.xml", "utf-32", "UTF-32"),
        ):
            with self.subTest(encoding=codec):
                document = template.format(
                    xml=xml_encoding, declarations="".join(declarations)
                )
                path = self._write_feed_bytes(name, document.encode(codec))
                with self.assertRaises(ProviderError) as caught:
                    connectors._sync_local_rss(now, state={"path": str(path)})
                self.assertIn("DTD or entity", str(caught.exception))

    def test_local_rss_expat_guard_refuses_a_dtd_on_its_own(self):
        document = (
            '<?xml version="1.0" encoding="UTF-16"?>'
            '<!DOCTYPE rss [<!ENTITY x "boom">]>'
            '<rss version="2.0"><channel><title>t</title>'
            "<item><title>&x;</title></item></channel></rss>"
        )
        path = self._write_feed_bytes("expat-only.xml", document.encode("utf-16"))
        now = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
        with mock.patch.object(connectors, "_feed_declares_dtd", return_value=False):
            with self.assertRaises(ProviderError) as caught:
                connectors._sync_local_rss(now, state={"path": str(path)})
        self.assertIn("DTD or entity", str(caught.exception))

    def test_local_rss_still_reads_a_utf16_feed_without_a_dtd(self):
        document = (
            '<?xml version="1.0" encoding="UTF-16"?>'
            '<rss version="2.0"><channel><title>utf16</title>'
            "<item><title>legitimate</title><guid>g1</guid>"
            "</item></channel></rss>"
        )
        path = self._write_feed_bytes("plain.xml", document.encode("utf-16"))
        now = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
        items = connectors._sync_local_rss(now, state={"path": str(path)})
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["payload"]["sender"], "utf16")
        self.assertEqual(items[0]["payload"]["subject"], "legitimate")

    def test_local_rss_reports_malformed_and_missing_files(self):
        now = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
        malformed = self._write_feed("broken.xml", "<rss")
        with self.assertRaises(ProviderError) as caught:
            connectors._sync_local_rss(now, state={"path": str(malformed)})
        self.assertIn("not well-formed XML", str(caught.exception))
        with self.assertRaises(ProviderError) as caught:
            connectors._sync_local_rss(
                now, state={"path": str(Path(self.tmp.name) / "missing.xml")}
            )
        self.assertIn("cannot be read", str(caught.exception))

    def test_local_rss_refuses_a_symlink(self):
        real = self._write_feed("real.xml", RSS_FIXTURE)
        link = Path(self.tmp.name) / "link.xml"
        os.symlink(real, link)
        now = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
        with self.assertRaises(ProviderError) as caught:
            connectors._sync_local_rss(now, state={"path": str(link)})
        self.assertIn("symlink", str(caught.exception))

    def test_local_rss_refuses_a_non_regular_file(self):
        now = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
        directory = Path(self.tmp.name) / "feed-dir"
        directory.mkdir()
        targets = [directory, Path(self.tmp.name) / "feed.fifo"]
        os.mkfifo(targets[1])
        for target in targets:
            with self.assertRaises(ProviderError) as caught:
                connectors._sync_local_rss(now, state={"path": str(target)})
            self.assertIn("not a regular file", str(caught.exception))

    def test_local_rss_refuses_a_file_over_the_byte_cap_before_reading_it(self):
        path = self._write_feed("big.xml", "<rss")
        now = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
        with mock.patch.object(connectors, "LOCAL_FEED_MAX_BYTES", 3):
            with self.assertRaises(ProviderError) as caught:
                connectors._sync_local_rss(now, state={"path": str(path)})
        self.assertIn("byte limit", str(caught.exception))

    def test_local_rss_list_entries_reads_the_mirror(self):
        path = self._write_feed("feed.xml", RSS_FIXTURE)
        set_setting(self.conn, "connector.local.rss.path", str(path))
        connectors.connect(self.conn, "local.rss")
        connectors.sync(self.conn, "local.rss")
        result = connectors.call_action(self.conn, None, "local.rss", "list_entries", {})
        self.assertEqual(result["result"]["count"], 1)

    def test_local_maildir_manifest_is_read_only(self):
        spec = connectors.get_connector("local.maildir")
        self.assertEqual(spec.auth, "local")
        self.assertEqual(spec.local_path, "directory")
        self.assertEqual([item["risk"] for item in spec.actions], ["read"])
        self.assertEqual(set(spec.action_handlers), {"list_messages"})

    def test_local_maildir_maps_headers_body_and_attachment_metadata(self):
        root = self._write_maildir(
            "Maildir",
            [
                ("cur", "1700000000.M1P1.host:2,S", MAILDIR_MESSAGE),
                ("new", "1700000001.M2P2.host", MAILDIR_PLAIN_MESSAGE),
            ],
        )
        now = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
        items = connectors._sync_local_maildir(now, state={"path": str(root)})
        events = {item["external_id"]: item["payload"] for item in items}
        plan = events["plan-1@example.com"]
        self.assertEqual(plan["sender"], "Ada <ada@example.com>")
        self.assertEqual(plan["subject"], "Quarterly plan")
        self.assertEqual(plan["body"], "Let us review the plan.")
        self.assertEqual(plan["ts"], "2026-12-07T09:30:00+00:00")
        self.assertEqual(
            plan["attachments"],
            [{"filename": "plan.pdf", "content_type": "application/pdf", "bytes": 5}],
        )
        plain = events["note-2@example.com"]
        self.assertEqual(plain["subject"], "A note")
        self.assertNotIn("attachments", plain)

    def test_local_maildir_connect_seeds_the_path_and_sync_is_idempotent(self):
        root = self._write_maildir(
            "Maildir", [("cur", "1700000000.M1P1.host:2,S", MAILDIR_MESSAGE)]
        )
        set_setting(self.conn, "connector.local.maildir.path", str(root))
        connectors.connect(self.conn, "local.maildir")
        self.assertEqual(
            connectors.get_state(self.conn, "local.maildir")["path"], str(root)
        )
        first = connectors.sync(self.conn, "local.maildir")
        second = connectors.sync(self.conn, "local.maildir")
        self.assertEqual(first["inserted"], 1)
        self.assertEqual(second["inserted"], 0)
        listed = connectors.call_action(
            self.conn, None, "local.maildir", "list_messages", {}
        )
        self.assertEqual(listed["result"]["count"], 1)

    def test_local_maildir_connect_refuses_a_non_maildir_path(self):
        regular = self._write_feed("not-a-maildir", "hello")
        set_setting(self.conn, "connector.local.maildir.path", str(regular))
        with self.assertRaises(ValidationError) as caught:
            connectors.connect(self.conn, "local.maildir")
        self.assertIn("not a directory", str(caught.exception))
        empty = Path(self.tmp.name) / "empty"
        empty.mkdir()
        set_setting(self.conn, "connector.local.maildir.path", str(empty))
        with self.assertRaises(ValidationError) as caught:
            connectors.connect(self.conn, "local.maildir")
        self.assertIn("not a Maildir", str(caught.exception))

    def test_local_maildir_refuses_a_symlinked_root_and_skips_a_linked_message(self):
        root = self._write_maildir(
            "Maildir", [("cur", "1700000000.M1P1.host:2,S", MAILDIR_MESSAGE)]
        )
        link = Path(self.tmp.name) / "linked"
        link.symlink_to(root, target_is_directory=True)
        set_setting(self.conn, "connector.local.maildir.path", str(link))
        with self.assertRaises(ValidationError) as caught:
            connectors.connect(self.conn, "local.maildir")
        self.assertIn("symlink", str(caught.exception))

        inside = root / "cur" / "linked-message"
        inside.symlink_to(root / "cur" / "1700000000.M1P1.host:2,S")
        now = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
        items = connectors._sync_local_maildir(now, state={"path": str(root)})
        self.assertEqual(len(items), 1)

    def test_local_maildir_skips_one_bad_message_and_falls_back_to_the_filename(self):
        root = self._write_maildir(
            "Maildir",
            [
                ("cur", "1700000000.M1P1.host:2,S", MAILDIR_MESSAGE),
                ("cur", "1700000002.M3P3.host", MAILDIR_NO_ID_MESSAGE),
            ],
        )
        (root / "cur" / "huge").write_bytes(
            b"From: x\n\n" + b"x" * (connectors.MAILDIR_MAX_MESSAGE_BYTES + 1)
        )
        now = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
        items = connectors._sync_local_maildir(now, state={"path": str(root)})
        self.assertEqual(len(items), 2)
        self.assertFalse(any(item["external_id"] == "huge" for item in items))
        self.assertIn(
            "cur/1700000002.M3P3.host", [item["external_id"] for item in items]
        )

    def test_local_maildir_survives_a_bogus_charset_and_a_huge_date(self):
        root = self._write_maildir(
            "Maildir",
            [
                ("cur", "1700000000.M1P1.host:2,S", MAILDIR_BAD_CHARSET_MESSAGE),
                ("cur", "1700000001.M2P2.host:2,S", MAILDIR_HUGE_DATE_MESSAGE),
                ("cur", "1700000002.M3P3.host:2,S", MAILDIR_MESSAGE),
            ],
        )
        set_setting(self.conn, "connector.local.maildir.path", str(root))
        connectors.connect(self.conn, "local.maildir")
        result = connectors.sync(self.conn, "local.maildir")
        # One odd charset and one unrepresentable Date must not abort the folder.
        self.assertEqual(result["inserted"], 3)
        listed = connectors.call_action(
            self.conn, None, "local.maildir", "list_messages", {}
        )
        bodies = {item["external_id"]: item["payload"] for item in listed["result"]["items"]}
        self.assertIn("still readable", bodies["bad-charset@example.com"]["body"])

    def test_local_maildir_reads_new_before_cur_so_unread_mail_is_not_starved(self):
        root = Path(self.tmp.name) / "Maildir"
        (root / "cur").mkdir(parents=True)
        (root / "new").mkdir()
        for index in range(connectors.MAILDIR_MAX_SCANNED + 5):
            (root / "cur" / "{:010d}.M{}P1.host:2,S".format(index, index)).write_text(
                MAILDIR_PLAIN_MESSAGE, encoding="utf-8"
            )
        (root / "new" / "9999999999.MZP1.host").write_text(
            MAILDIR_MESSAGE, encoding="utf-8"
        )
        now = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
        items = connectors._sync_local_maildir(now, state={"path": str(root)})
        ids = {item["external_id"] for item in items}
        self.assertIn("plan-1@example.com", ids)
        # The scanned-file bound is the only ceiling on one pass; ``sync``
        # applies ``max_items`` after dropping the rows it already stores.
        self.assertEqual(len(items), connectors.MAILDIR_MAX_SCANNED)

    def test_unread_mail_older_than_the_newest_window_is_still_stored(self):
        # 120 newer read messages in ``cur`` plus one older unread one in
        # ``new``: slicing the window by timestamp alone drops the unread
        # message, and no later pass would ever bring it back.
        root = Path(self.tmp.name) / "Maildir"
        (root / "cur").mkdir(parents=True)
        (root / "new").mkdir()
        for index in range(120):
            stamp = format_datetime(
                datetime(2026, 12, 7, 10, 0, tzinfo=timezone.utc)
                + timedelta(minutes=index)
            )
            text = MAILDIR_PLAIN_MESSAGE.replace(
                "Mon, 07 Dec 2026 10:00:00 +0000", stamp
            ).replace("<note-2@example.com>", "<read-{:03d}@example.com>".format(index))
            (root / "cur" / "1700000000.R{:03d}.host:2,S".format(index)).write_text(
                text, encoding="utf-8"
            )
        unread = MAILDIR_PLAIN_MESSAGE.replace(
            "Mon, 07 Dec 2026 10:00:00 +0000", "Mon, 07 Dec 2026 08:00:00 +0000"
        ).replace("<note-2@example.com>", "<unread-old@example.com>")
        (root / "new" / "1600000000.U001.host").write_text(unread, encoding="utf-8")
        set_setting(self.conn, "connector.local.maildir.path", str(root))
        connectors.connect(self.conn, "local.maildir")
        connectors.sync(self.conn, "local.maildir")
        listed = connectors.call_action(
            self.conn, None, "local.maildir", "list_messages", {}
        )
        ids = {item["external_id"] for item in listed["result"]["items"]}
        self.assertIn("unread-old@example.com", ids)

    def test_a_maildir_larger_than_the_window_drains_across_syncs(self):
        # A fixed newest-first window re-reads the same page forever: the tail of
        # the folder is never stored. Stored rows must leave the window so the
        # next pass reaches them.
        root = Path(self.tmp.name) / "Maildir"
        (root / "cur").mkdir(parents=True)
        (root / "new").mkdir()
        total = 130
        for index in range(total):
            stamp = format_datetime(
                datetime(2026, 12, 7, 10, 0, tzinfo=timezone.utc)
                + timedelta(minutes=index)
            )
            text = MAILDIR_PLAIN_MESSAGE.replace(
                "Mon, 07 Dec 2026 10:00:00 +0000", stamp
            ).replace("<note-2@example.com>", "<bulk-{:03d}@example.com>".format(index))
            (root / "new" / "{:010d}.B{:03d}.host".format(index, index)).write_text(
                text, encoding="utf-8"
            )
        set_setting(self.conn, "connector.local.maildir.path", str(root))
        connectors.connect(self.conn, "local.maildir")
        first = connectors.sync(self.conn, "local.maildir")
        second = connectors.sync(self.conn, "local.maildir")
        self.assertEqual(first["inserted"], 100)
        self.assertEqual(second["inserted"], total - 100)
        listed = connectors.call_action(
            self.conn, None, "local.maildir", "list_messages", {}
        )
        self.assertEqual(listed["result"]["count"], total)

    def test_a_maildir_past_the_staging_window_still_drains_to_the_last_message(self):
        # A single pass used to stage only the newest 200 messages, and the
        # drop of already-stored rows ran after that cap instead of before it:
        # with 250 messages at ``max_items=100`` the third slice never existed,
        # so the oldest 50 sat outside every window for good. 250 is the old
        # staging cap + 50 — one more slice than the folder should need.
        root = Path(self.tmp.name) / "Maildir"
        (root / "cur").mkdir(parents=True)
        (root / "new").mkdir()
        total = 250
        for index in range(total):
            stamp = format_datetime(
                datetime(2026, 12, 7, 10, 0, tzinfo=timezone.utc)
                + timedelta(minutes=index)
            )
            text = MAILDIR_PLAIN_MESSAGE.replace(
                "Mon, 07 Dec 2026 10:00:00 +0000", stamp
            ).replace("<note-2@example.com>", "<deep-{:03d}@example.com>".format(index))
            (root / "new" / "{:010d}.D{:03d}.host".format(index, index)).write_text(
                text, encoding="utf-8"
            )
        set_setting(self.conn, "connector.local.maildir.path", str(root))
        connectors.connect(self.conn, "local.maildir")
        inserted = [
            connectors.sync(self.conn, "local.maildir")["inserted"] for _ in range(4)
        ]
        # 100 + 100 + 50 + 0: the third pass is the one the staging cap used to
        # swallow, and the fourth shows the folder is drained, not retried.
        self.assertEqual(inserted, [100, 100, 50, 0])
        listed = connectors.call_action(
            self.conn, None, "local.maildir", "list_messages", {}
        )
        self.assertEqual(listed["result"]["count"], total)

    def test_local_maildir_refuses_a_root_swapped_for_a_symlink_after_connect(self):
        root = self._write_maildir(
            "Maildir", [("cur", "1700000000.M1P1.host:2,S", MAILDIR_MESSAGE)]
        )
        set_setting(self.conn, "connector.local.maildir.path", str(root))
        connectors.connect(self.conn, "local.maildir")
        outside = Path(self.tmp.name) / "outside"
        (outside / "cur").mkdir(parents=True)
        (outside / "new").mkdir()
        (outside / "cur" / "leak").write_text(MAILDIR_PLAIN_MESSAGE, encoding="utf-8")
        moved = Path(self.tmp.name) / "moved"
        root.rename(moved)
        root.symlink_to(outside, target_is_directory=True)
        with self.assertRaises(ValidationError):
            connectors.sync(self.conn, "local.maildir")
        listed = connectors.call_action(
            self.conn, None, "local.maildir", "list_messages", {}
        )
        self.assertEqual(listed["result"]["count"], 0)

    def test_local_files_manifest_is_read_only(self):
        spec = connectors.get_connector("local.files")
        self.assertEqual(spec.auth, "local")
        self.assertEqual(spec.local_path, "directory")
        self.assertTrue(spec.reconcile)
        self.assertEqual([item["risk"] for item in spec.actions], ["read"])
        self.assertEqual(set(spec.action_handlers), {"list_documents"})

    def test_local_files_maps_notes_and_pdf_metadata(self):
        root = Path(self.tmp.name) / "notes"
        (root / "sub").mkdir(parents=True)
        (root / "readme.md").write_text("# Roadmap\n\nShip it.\n", encoding="utf-8")
        (root / "sub" / "plain.txt").write_text("just text\n", encoding="utf-8")
        (root / "paper.pdf").write_bytes(b"%PDF-1.4 fake")
        (root / "ignore.png").write_bytes(b"not a note")
        (root / ".hidden.md").write_text("# no", encoding="utf-8")
        (root / "link.md").symlink_to(root / "readme.md")
        now = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
        items = connectors._sync_local_files(now, state={"path": str(root)})
        by_id = {item["external_id"]: item["payload"] for item in items}
        self.assertEqual(
            set(by_id), {"file:readme.md", "file:sub/plain.txt", "file:paper.pdf"}
        )
        self.assertEqual(by_id["file:readme.md"]["title"], "Roadmap")
        self.assertIn("Ship it.", by_id["file:readme.md"]["body"])
        self.assertEqual(by_id["file:sub/plain.txt"]["snippet"], "just text")
        self.assertEqual(by_id["file:paper.pdf"]["media"], "application/pdf")
        self.assertEqual(by_id["file:paper.pdf"]["body"], "")
        self.assertIn("not extracted", by_id["file:paper.pdf"]["snippet"])

    def test_local_files_connect_syncs_and_mirrors_a_changed_directory(self):
        root = Path(self.tmp.name) / "notes"
        root.mkdir()
        (root / "a.md").write_text("# A\n\nfirst", encoding="utf-8")
        (root / "b.txt").write_text("second", encoding="utf-8")
        set_setting(self.conn, "connector.local.files.path", str(root))
        connectors.connect(self.conn, "local.files")
        first = connectors.sync(self.conn, "local.files")
        self.assertEqual(first["inserted"], 2)

        (root / "a.md").write_text("# A\n\nchanged", encoding="utf-8")
        second = connectors.sync(self.conn, "local.files")
        self.assertEqual(second["updated"], 2)
        row = self.conn.execute(
            "SELECT payload FROM connector_items WHERE connector = ? AND external_id = ?",
            ("local.files", "file:a.md"),
        ).fetchone()
        self.assertIn("changed", row["payload"])

        (root / "b.txt").unlink()
        third = connectors.sync(self.conn, "local.files")
        self.assertEqual(third["removed"], 1)
        listed = connectors.call_action(
            self.conn, None, "local.files", "list_documents", {}
        )
        self.assertEqual(listed["result"]["count"], 1)

    def test_local_files_connect_refuses_a_file_and_a_symlink(self):
        regular = self._write_feed("not-a-directory", "hello")
        set_setting(self.conn, "connector.local.files.path", str(regular))
        with self.assertRaises(ValidationError) as caught:
            connectors.connect(self.conn, "local.files")
        self.assertIn("not a directory", str(caught.exception))
        root = Path(self.tmp.name) / "notes"
        root.mkdir()
        link = Path(self.tmp.name) / "linked"
        link.symlink_to(root, target_is_directory=True)
        set_setting(self.conn, "connector.local.files.path", str(link))
        with self.assertRaises(ValidationError) as caught:
            connectors.connect(self.conn, "local.files")
        self.assertIn("symlink", str(caught.exception))

    def test_local_files_mirror_still_deletes_above_the_default_window(self):
        root = Path(self.tmp.name) / "notes"
        root.mkdir()
        for index in range(150):
            (root / "n{:03d}.md".format(index)).write_text(
                "# note {}\n\nbody {}".format(index, index), encoding="utf-8"
            )
        set_setting(self.conn, "connector.local.files.path", str(root))
        connectors.connect(self.conn, "local.files")
        connectors.sync(self.conn, "local.files")

        (root / "n000.md").unlink()
        result = connectors.sync(self.conn, "local.files")
        # The default connector window is 100 of 150 notes; deletion must not be
        # suppressed by the window cut, and the removed note must not linger.
        self.assertEqual(result["removed"], 1)
        # The engine slice is the truncation, not the walk: a pass that stored
        # 100 of 149 notes must say it was capped.
        self.assertTrue(result["cap_hit"])
        listed = connectors.call_action(
            self.conn, None, "local.files", "list_documents", {}
        )
        ids = {item["external_id"] for item in listed["result"]["items"]}
        self.assertNotIn("file:n000.md", ids)
        self.assertNotIn("file:n149.md", ids)
        self.assertEqual(len(ids), 100)

    def _notes(self, count, root=None):
        root = root or (Path(self.tmp.name) / "notes")
        root.mkdir(exist_ok=True)
        for index in range(count):
            (root / "n{:03d}.md".format(index)).write_text(
                "# note {}\n\nbody {}".format(index, index), encoding="utf-8"
            )
        return root

    def _stored_ids(self):
        rows = self.conn.execute(
            "SELECT external_id FROM connector_items WHERE connector = 'local.files'"
        ).fetchall()
        return {row[0] for row in rows}

    def test_a_window_cut_names_the_bound_and_the_remedy(self):
        root = self._notes(150)
        set_setting(self.conn, "connector.local.files.path", str(root))
        connectors.connect(self.conn, "local.files")
        for _ in range(3):
            result = connectors.sync(self.conn, "local.files")
            self.assertTrue(result["cap_hit"])
            self.assertEqual(result["cap_reason"], "window")
            self.assertFalse(result["cap_resumes"])
            self.assertNotIn("file:n149.md", self._stored_ids())
        self.assertEqual(len(self._stored_ids()), 100)
        notice = connectors.cap_notice(result)
        self.assertIn("connector.max_items", notice)
        self.assertNotIn("next sync", notice)
        self.assertNotIn("drain", notice)
        summary = tools.connector_sync(
            tools.ToolContext(
                conn=self.conn, home=Path(self.tmp.name), run_id="run-window"
            ),
            {"connector": "local.files"},
        ).summary
        self.assertIn("connector.max_items", summary)
        self.assertNotIn("next sync", summary)
        self.assertNotIn("drain", summary)
        code, out, err = run_cli(
            [
                "--home", self.tmp.name,
                "--db", str(Path(self.tmp.name) / "db.sqlite"),
                "connector", "sync", "local.files",
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertIn("connector.max_items", out)
        self.assertNotIn("next sync", out)
        self.assertNotIn("drain", out)
        set_setting(self.conn, "connector.max_items", "150")
        wide = connectors.sync(self.conn, "local.files")
        self.assertFalse(wide["cap_hit"])
        self.assertIsNone(wide["cap_reason"])
        self.assertEqual(len(self._stored_ids()), 150)

    def test_a_resumable_cut_keeps_the_drain_wording(self):
        # A feishu task page persists a token and a floor, and a task window cut
        # resumes from the floor: both drain on their own, so "the next sync
        # continues" is true there and stays.
        self.assertEqual(
            connectors.cap_notice({"cap_reason": "page", "cap_resumes": True}),
            "page cap reached, more on the next sync",
        )
        self.assertIn(
            "the next sync continues the drain",
            connectors.cap_notice(
                {"cap_reason": "window", "cap_resumes": True, "cap_limit": 100}
            ),
        )

    def test_a_scan_budget_cut_names_the_bound_and_not_a_next_sync(self):
        root = self._notes(6)
        set_setting(self.conn, "connector.local.files.path", str(root))
        connectors.connect(self.conn, "local.files")
        with mock.patch.object(connectors, "FILES_MAX_SCANNED", 5):
            result = connectors.sync(self.conn, "local.files")
        self.assertTrue(result["cap_hit"])
        self.assertEqual(result["cap_reason"], "scan_budget")
        self.assertFalse(result["cap_resumes"])
        notice = connectors.cap_notice(result)
        self.assertIn("5-entry scan budget", notice)
        self.assertNotIn("next sync", notice)
        self.assertNotIn("drain", notice)

    def test_local_files_exact_scan_budget_is_complete(self):
        # #518: the scan bound is spent when the walk *stops*, not when the
        # count reaches it. A tree whose last entry lands exactly on
        # FILES_MAX_SCANNED was read whole, so the mirror may delete rows.
        root = Path(self.tmp.name) / "notes"
        root.mkdir()
        now = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
        for index in range(5):
            (root / "n{:04d}.md".format(index)).write_text("# note", encoding="utf-8")
        with mock.patch.object(connectors, "FILES_MAX_SCANNED", 5):
            exact = connectors._sync_local_files(now, state={"path": str(root)})
            self.assertEqual(len(exact), 5)
            self.assertTrue(exact.complete)
            self.assertFalse(exact.capped)
            self.assertIsNone(exact.cap_reason)

            (root / "n9999.md").write_text("# one more", encoding="utf-8")
            over = connectors._sync_local_files(now, state={"path": str(root)})
            self.assertEqual(len(over), 5)
            self.assertFalse(over.complete)
            self.assertTrue(over.capped)

    def test_local_files_exact_scan_budget_in_a_subdirectory_is_complete(self):
        # The bound is spent by the last *scanned* entry; a subdirectory that is
        # never descended is still a truncation, exactly one entry over.
        root = Path(self.tmp.name) / "notes"
        (root / "sub").mkdir(parents=True)
        now = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
        for index in range(4):
            (root / "n{:04d}.md".format(index)).write_text("# note", encoding="utf-8")
        (root / "sub" / "deep.md").write_text("# deep", encoding="utf-8")
        with mock.patch.object(connectors, "FILES_MAX_SCANNED", 5):
            exact = connectors._sync_local_files(now, state={"path": str(root)})
            self.assertEqual(len(exact), 5)
            self.assertTrue(exact.complete)
            self.assertFalse(exact.capped)

    def test_a_document_cap_cut_names_the_bound(self):
        root = self._notes(connectors.FILES_MAX_DOCUMENTS + 1)
        set_setting(self.conn, "connector.local.files.path", str(root))
        connectors.connect(self.conn, "local.files")
        result = connectors.sync(self.conn, "local.files")
        self.assertTrue(result["cap_hit"])
        self.assertEqual(result["cap_reason"], "document_cap")
        self.assertFalse(result["cap_resumes"])
        notice = connectors.cap_notice(result)
        self.assertIn("500-document cap", notice)
        self.assertNotIn("next sync", notice)

    def test_local_files_exact_document_cap_is_complete(self):
        root = Path(self.tmp.name) / "notes"
        root.mkdir()
        for index in range(connectors.FILES_MAX_DOCUMENTS):
            (root / "n{:04d}.md".format(index)).write_text(
                "# note {}".format(index), encoding="utf-8"
            )
        now = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
        exact = connectors._sync_local_files(now, state={"path": str(root)})
        self.assertEqual(len(exact), connectors.FILES_MAX_DOCUMENTS)
        self.assertTrue(exact.complete)
        self.assertFalse(exact.capped)

        (root / "n9999.md").write_text("# one more", encoding="utf-8")
        over = connectors._sync_local_files(now, state={"path": str(root)})
        self.assertEqual(len(over), connectors.FILES_MAX_DOCUMENTS)
        self.assertFalse(over.complete)
        self.assertTrue(over.capped)

    def test_local_files_hash_only_heading_falls_back_to_the_stem(self):
        root = Path(self.tmp.name) / "notes"
        root.mkdir()
        (root / "bare.md").write_text("#\n", encoding="utf-8")
        now = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
        items = connectors._sync_local_files(now, state={"path": str(root)})
        self.assertEqual(items[0]["payload"]["title"], "bare")

    def test_local_files_rename_at_exact_cap_removes_stale_rows(self):
        root = Path(self.tmp.name) / "notes"
        root.mkdir()
        for index in range(connectors.FILES_MAX_DOCUMENTS):
            (root / "n{:04d}.md".format(index)).write_text(
                "# note {}".format(index), encoding="utf-8"
            )
        set_setting(self.conn, "connector.local.files.path", str(root))
        connectors.connect(self.conn, "local.files")
        first = connectors.sync(self.conn, "local.files")
        self.assertEqual(first["inserted"], 100)
        # The engine window still cut 500 to 100, so the pass is capped; the
        # point of the next assertion is that the *walk* is complete.
        self.assertTrue(first["cap_hit"])

        for index in range(connectors.FILES_MAX_DOCUMENTS):
            (root / "n{:04d}.md".format(index)).rename(
                root / "z{:04d}.md".format(index)
            )
        second = connectors.sync(self.conn, "local.files")
        # Exactly at the document cap is a complete pass, so the old names are
        # removed instead of being kept as a capped mirror.
        self.assertEqual(second["removed"], 100)
        listed = connectors.call_action(
            self.conn, None, "local.files", "list_documents", {}
        )
        ids = {item["external_id"] for item in listed["result"]["items"]}
        self.assertNotIn("file:n0000.md", ids)
        self.assertIn("file:z0000.md", ids)

    def test_an_unreadable_directory_does_not_empty_the_mirror(self):
        # os.walk without onerror cannot tell "empty" from "could not list", so
        # the reconcile pass deleted the rows it merely failed to see.
        if os.geteuid() == 0:
            self.skipTest("root can list a 000 directory")
        root = Path(self.tmp.name) / "notes"
        (root / "sub").mkdir(parents=True)
        (root / "top.md").write_text("# Top\n\nbody", encoding="utf-8")
        (root / "sub" / "inside.md").write_text("# In\n\nbody", encoding="utf-8")
        set_setting(self.conn, "connector.local.files.path", str(root))
        connectors.connect(self.conn, "local.files")
        self.assertEqual(connectors.sync(self.conn, "local.files")["inserted"], 2)

        os.chmod(root / "sub", 0)
        try:
            result = connectors.sync(self.conn, "local.files")
        finally:
            os.chmod(root / "sub", 0o755)
        self.assertEqual(result["removed"], 0)
        listed = connectors.call_action(
            self.conn, None, "local.files", "list_documents", {}
        )
        self.assertEqual(listed["result"]["count"], 2)

        restored = connectors.sync(self.conn, "local.files")
        self.assertEqual(restored["removed"], 0)
        listed = connectors.call_action(
            self.conn, None, "local.files", "list_documents", {}
        )
        self.assertEqual(listed["result"]["count"], 2)

    def test_local_files_refuses_a_root_swapped_for_a_symlink_after_connect(self):
        root = Path(self.tmp.name) / "notes"
        root.mkdir()
        (root / "inside.md").write_text("# inside\n", encoding="utf-8")
        set_setting(self.conn, "connector.local.files.path", str(root))
        connectors.connect(self.conn, "local.files")
        connectors.sync(self.conn, "local.files")

        outside = Path(self.tmp.name) / "outside"
        outside.mkdir()
        (outside / "secret.md").write_text("# secret\n", encoding="utf-8")
        moved = Path(self.tmp.name) / "moved"
        root.rename(moved)
        root.symlink_to(outside, target_is_directory=True)
        with self.assertRaises(ValidationError):
            connectors.sync(self.conn, "local.files")
        listed = connectors.call_action(
            self.conn, None, "local.files", "list_documents", {}
        )
        ids = {item["external_id"] for item in listed["result"]["items"]}
        self.assertEqual(ids, {"file:inside.md"})
    def test_local_weather_manifest_is_read_only(self):
        spec = connectors.get_connector("local.weather")
        self.assertEqual(spec.auth, "local")
        self.assertEqual([item["risk"] for item in spec.actions], ["read"])
        self.assertEqual(set(spec.action_handlers), {"list_forecast"})

    def test_local_weather_maps_a_cache_and_skips_a_bad_day(self):
        document = {
            "location": "Hangzhou",
            "forecast": [
                {"date": "2026-12-09", "high_c": 10, "low_c": 3, "condition": "Rain"},
                {"date": "not-a-date", "high_c": 1, "low_c": 0},
                {"date": "2026-12-08", "high_c": 12.5, "low_c": 4, "precip_mm": 0.2},
                {"date": "2026-12-10", "low_c": 1},
            ],
        }
        path = self._write_feed("forecast.json", json.dumps(document))
        now = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
        items = connectors._sync_local_weather(now, state={"path": str(path)})
        self.assertEqual(
            [item["payload"]["date"] for item in items],
            ["2026-12-08", "2026-12-09"],
        )
        first = items[0]["payload"]
        self.assertEqual(first["location"], "Hangzhou")
        self.assertEqual(first["high_c"], 12.5)
        self.assertEqual(first["precip_mm"], 0.2)
        self.assertEqual(first["ts"], "2026-12-08T00:00:00+00:00")
        self.assertNotIn("condition", first)

    def test_local_weather_refuses_a_bad_document(self):
        now = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
        for name, text in (
            ("broken.json", "{not json"),
            ("list.json", "[]"),
            ("no-location.json", '{"forecast": []}'),
            ("no-forecast.json", '{"location": "X"}'),
        ):
            path = self._write_feed(name, text)
            with self.assertRaises(ProviderError):
                connectors._sync_local_weather(now, state={"path": str(path)})

    def test_local_weather_connect_seeds_the_path_and_sync_is_idempotent(self):
        document = {
            "location": "Hangzhou",
            "forecast": [
                {"date": "2099-12-08", "high_c": 12, "low_c": 4}
            ],
        }
        path = self._write_feed("forecast.json", json.dumps(document))
        set_setting(self.conn, "connector.local.weather.path", str(path))
        connectors.connect(self.conn, "local.weather")
        self.assertEqual(
            connectors.get_state(self.conn, "local.weather")["path"], str(path)
        )
        first = connectors.sync(self.conn, "local.weather")
        second = connectors.sync(self.conn, "local.weather")
        self.assertEqual(first["inserted"], 1)
        self.assertEqual(second["inserted"], 0)
        listed = connectors.call_action(
            self.conn, None, "local.weather", "list_forecast", {}
        )
        self.assertEqual(listed["result"]["count"], 1)

    def test_local_weather_refreshes_a_changed_day_and_drops_a_removed_one(self):
        path = Path(self.tmp.name) / "forecast.json"
        path.write_text(
            json.dumps(
                {
                    "location": "Hangzhou",
                    "forecast": [
                        {"date": "2099-12-08", "high_c": 12, "low_c": 4},
                        {"date": "2099-12-09", "high_c": 18, "low_c": 6},
                    ],
                }
            ),
            encoding="utf-8",
        )
        set_setting(self.conn, "connector.local.weather.path", str(path))
        connectors.connect(self.conn, "local.weather")
        connectors.sync(self.conn, "local.weather")

        path.write_text(
            json.dumps(
                {
                    "location": "Hangzhou",
                    "forecast": [
                        {"date": "2099-12-08", "high_c": 30, "low_c": 4},
                    ],
                }
            ),
            encoding="utf-8",
        )
        second = connectors.sync(self.conn, "local.weather")
        self.assertEqual(second["updated"], 1)
        self.assertEqual(second["removed"], 1)
        listed = connectors.call_action(
            self.conn, None, "local.weather", "list_forecast", {}
        )
        items = listed["result"]["items"]
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["payload"]["high_c"], 30)

    def test_local_weather_skips_a_non_finite_number(self):
        path = Path(self.tmp.name) / "nonfinite.json"
        path.write_text(
            '{"location": "X", "forecast": ['
            '{"date": "2099-12-08", "high_c": NaN, "low_c": 1},'
            '{"date": "2099-12-09", "high_c": 5, "low_c": Infinity},'
            '{"date": "2099-12-10", "high_c": 6, "low_c": 2}]}',
            encoding="utf-8",
        )
        now = datetime(2099, 12, 7, 12, 0, tzinfo=timezone.utc)
        items = connectors._sync_local_weather(now, state={"path": str(path)})
        self.assertEqual(
            [item["payload"]["date"] for item in items], ["2099-12-10"]
        )
        self.assertNotIn("NaN", json.dumps(items))

    def test_local_weather_sorts_before_the_fourteen_day_cap(self):
        document = {
            "location": "X",
            "forecast": [
                {"date": "2099-12-{:02d}".format(day), "high_c": 10, "low_c": 1}
                for day in range(20, 0, -1)
            ],
        }
        path = self._write_feed("many.json", json.dumps(document))
        now = datetime(2099, 11, 30, 12, 0, tzinfo=timezone.utc)
        items = connectors._sync_local_weather(now, state={"path": str(path)})
        dates = [item["payload"]["date"] for item in items]
        self.assertEqual(len(dates), 14)
        self.assertEqual(dates[0], "2099-12-01")
        self.assertEqual(dates[-1], "2099-12-14")
    def _git_repo(self, name, commits):
        git = shutil.which("git")
        if not git:
            self.skipTest("git is not installed")
        root = Path(self.tmp.name) / name
        root.mkdir()

        base_env = dict(
            os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1"
        )

        def run(*args, env=None):
            return subprocess.run(
                [git, "-C", str(root), *args],
                check=True, capture_output=True, text=True,
                env=env if env is not None else base_env,
            )

        run("init", "-q")
        run("config", "user.name", "Test")
        run("config", "user.email", "test@example.com")
        for index, (subject, stamp) in enumerate(commits):
            (root / "file{}.txt".format(index)).write_text(str(index), encoding="utf-8")
            run("add", ".")
            env = dict(base_env, GIT_AUTHOR_DATE=stamp, GIT_COMMITTER_DATE=stamp)
            run("commit", "-q", "-m", subject, env=env)
        return root


    def test_local_git_manifest_is_read_only(self):
        spec = connectors.get_connector("local.git")
        self.assertEqual(spec.auth, "local")
        self.assertEqual([item["risk"] for item in spec.actions], ["read"])
        self.assertEqual(set(spec.action_handlers), {"list_commits"})

    def test_local_git_maps_commits_newest_first(self):
        root = self._git_repo(
            "repo",
            [
                ("First commit", "2026-12-06T09:00:00+00:00"),
                ("Second commit", "2026-12-07T09:00:00+00:00"),
            ],
        )
        now = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
        items = connectors._sync_local_git(now, state={"path": str(root)})
        self.assertEqual([item["payload"]["title"] for item in items],
                         ["Second commit", "First commit"])
        first = items[0]["payload"]
        self.assertEqual(len(first["sha"]), 40)
        self.assertEqual(first["short"], first["sha"][:7])
        self.assertEqual(first["author"], "Test")
        self.assertEqual(first["ts"], "2026-12-07T09:00:00+00:00")
        self.assertEqual(items[0]["external_id"], first["sha"])

    def test_local_git_connect_seeds_the_path_and_lists_commits(self):
        root = self._git_repo(
            "repo", [("Only commit", "2026-12-07T09:00:00+00:00")]
        )
        set_setting(self.conn, "connector.local.git.path", str(root))
        connectors.connect(self.conn, "local.git")
        self.assertEqual(
            connectors.get_state(self.conn, "local.git")["path"], str(root)
        )
        first = connectors.sync(self.conn, "local.git")
        second = connectors.sync(self.conn, "local.git")
        self.assertEqual(first["inserted"], 1)
        self.assertEqual(second["inserted"], 0)
        listed = connectors.call_action(
            self.conn, None, "local.git", "list_commits", {}
        )
        self.assertEqual(listed["result"]["count"], 1)

    def test_local_git_connect_refuses_a_non_repo_and_a_symlink(self):
        regular = self._write_feed("not-a-repo", "hello")
        set_setting(self.conn, "connector.local.git.path", str(regular))
        with self.assertRaises(ValidationError) as caught:
            connectors.connect(self.conn, "local.git")
        self.assertIn("not a directory", str(caught.exception))
        empty = Path(self.tmp.name) / "empty"
        empty.mkdir()
        set_setting(self.conn, "connector.local.git.path", str(empty))
        with self.assertRaises(ValidationError) as caught:
            connectors.connect(self.conn, "local.git")
        self.assertIn("no .git", str(caught.exception))
        root = self._git_repo("repo", [("c", "2026-12-07T09:00:00+00:00")])
        link = Path(self.tmp.name) / "linked"
        link.symlink_to(root, target_is_directory=True)
        set_setting(self.conn, "connector.local.git.path", str(link))
        with self.assertRaises(ValidationError) as caught:
            connectors.connect(self.conn, "local.git")
        self.assertIn("symlink", str(caught.exception))

    def test_local_git_refuses_a_broken_gitfile_as_a_typed_error(self):
        root = Path(self.tmp.name) / "broken"
        root.mkdir()
        (root / ".git").write_text("gitdir: /nonexistent\n", encoding="utf-8")
        now = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
        with self.assertRaises(ProviderError):
            connectors._sync_local_git(now, state={"path": str(root)})

    def test_local_git_reports_a_missing_binary(self):
        root = self._git_repo("repo", [("c", "2026-12-07T09:00:00+00:00")])
        now = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
        with mock.patch.object(connectors.shutil, "which", return_value=None):
            with self.assertRaises(ProviderError) as caught:
                connectors._sync_local_git(now, state={"path": str(root)})
        self.assertIn("not installed", str(caught.exception))

    def test_local_git_refuses_a_root_swapped_for_a_symlink_after_connect(self):
        root = self._git_repo(
            "inside", [("Inside commit", "2099-12-07T09:00:00+00:00")]
        )
        set_setting(self.conn, "connector.local.git.path", str(root))
        connectors.connect(self.conn, "local.git")
        connectors.sync(self.conn, "local.git")

        outside = self._git_repo(
            "outside", [("SECRET-OUTSIDE", "2099-12-07T10:00:00+00:00")]
        )
        moved = Path(self.tmp.name) / "moved"
        root.rename(moved)
        root.symlink_to(outside, target_is_directory=True)
        with self.assertRaises(ValidationError):
            connectors.sync(self.conn, "local.git")
        listed = connectors.call_action(
            self.conn, None, "local.git", "list_commits", {}
        )
        titles = {item["payload"]["title"] for item in listed["result"]["items"]}
        self.assertEqual(titles, {"Inside commit"})

    def test_local_git_pins_the_output_encoding(self):
        root = self._git_repo(
            "repo", [("café latin", "2099-12-07T09:00:00+00:00")]
        )
        git = shutil.which("git")
        subprocess.run(
            [git, "-C", str(root), "config", "i18n.logOutputEncoding", "ISO-8859-1"],
            check=True,
            capture_output=True,
            text=True,
            env=dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1"),
        )
        now = datetime(2099, 12, 7, 12, 0, tzinfo=timezone.utc)
        items = connectors._sync_local_git(now, state={"path": str(root)})
        # The argv pins UTF-8, so the repository's ISO-8859-1 output setting
        # cannot turn the subject into a decode error or a replacement char.
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["payload"]["title"], "café latin")

    def test_local_git_keeps_a_carriage_return_in_a_subject(self):
        root = self._git_repo(
            "repo", [("line one\rsecond", "2099-12-07T09:00:00+00:00")]
        )
        now = datetime(2099, 12, 7, 12, 0, tzinfo=timezone.utc)
        items = connectors._sync_local_git(now, state={"path": str(root)})
        self.assertEqual(len(items), 1)
        self.assertIn("second", items[0]["payload"]["title"])


    def test_local_ics_manifest_is_read_only(self):
        spec = connectors.get_connector("local.ics")
        self.assertEqual(spec.auth, "local")
        self.assertEqual([item["risk"] for item in spec.actions], ["read"])
        self.assertEqual(set(spec.action_handlers), {"list_events"})

    def test_local_ics_maps_events_recurrences_and_timezones(self):
        path = self._write_feed("calendar.ics", ICS_FIXTURE)
        now = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
        items = connectors._sync_local_ics(now, state={"path": str(path)})
        events = {item["external_id"]: item["payload"] for item in items}

        paris = events["event:paris-standup@2026-12-07T10:00:00+01:00"]
        self.assertEqual(paris["title"], "Standup, Paris")
        self.assertEqual(paris["location"], "Room 4")
        self.assertEqual(paris["description"], "Line one\nLine two")
        self.assertEqual(paris["end"], "2026-12-07T11:00:00+01:00")
        all_day = events["event:holiday@2026-12-08T00:00:00+00:00"]
        self.assertTrue(all_day["all_day"])
        self.assertEqual(all_day["end"], "2026-12-09T00:00:00+00:00")

        weekly = [item["start"] for key, item in events.items()
                  if key.startswith("event:weekly-")]
        self.assertEqual(weekly, [
            "2026-12-07T09:00:00+00:00",
            "2026-12-09T09:00:00+00:00",
            "2026-12-14T09:00:00+00:00",
        ])

    def test_local_ics_jumps_an_old_daily_series_to_the_window(self):
        path = self._write_feed("daily.ics", DAILY_ICS_FIXTURE)
        now = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
        items = connectors._sync_local_ics(now, state={"path": str(path)})
        starts = [item["payload"]["start"] for item in items]
        self.assertTrue(0 < len(starts) <= connectors.ICS_MAX_OCCURRENCES)
        self.assertIn("2026-12-07T09:00:00+00:00", starts)

    def test_local_ics_connect_seeds_the_path_and_sync_is_idempotent(self):
        path = self._write_feed("calendar.ics", ICS_FIXTURE)
        set_setting(self.conn, "connector.local.ics.path", str(path))
        connectors.connect(self.conn, "local.ics")
        self.assertEqual(connectors.get_state(self.conn, "local.ics")["path"], str(path))
        first = connectors.sync(self.conn, "local.ics")
        second = connectors.sync(self.conn, "local.ics")
        self.assertGreater(first["inserted"], 0)
        self.assertEqual(second["inserted"], 0)
        row = self.conn.execute(
            "SELECT * FROM calendar_events WHERE external_id = ?",
            ("event:paris-standup@2026-12-07T10:00:00+01:00",),
        ).fetchone()
        self.assertEqual(row["title"], "Standup, Paris")
        self.assertEqual(row["connector"], "local.ics")
        listed = connectors.call_action(self.conn, None, "local.ics", "list_events", {})
        self.assertGreater(listed["result"]["count"], 0)

    def test_local_ics_reports_missing_and_malformed_files(self):
        now = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
        with self.assertRaises(ProviderError) as caught:
            connectors._sync_local_ics(
                now, state={"path": str(Path(self.tmp.name) / "missing.ics")}
            )
        self.assertIn("cannot be read", str(caught.exception))
        broken = self._write_feed("broken.ics", "<html></html>")
        with self.assertRaises(ProviderError) as caught:
            connectors._sync_local_ics(now, state={"path": str(broken)})
        self.assertIn("not an iCalendar file", str(caught.exception))
        with self.assertRaises(ValidationError) as caught:
            connectors._sync_local_ics(now, state={})
        self.assertIn("connector.local.ics.path", str(caught.exception))

    def test_local_ics_skips_a_malformed_event(self):
        document = ICS_FIXTURE.replace(
            "DTSTART;TZID=Europe/Paris:20261207T100000",
            "DTSTART;TZID=Europe/Paris:not-a-date",
        )
        path = self._write_feed("partial.ics", document)
        now = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
        items = connectors._sync_local_ics(now, state={"path": str(path)})
        self.assertFalse(
            any("paris-standup" in item["external_id"] for item in items)
        )
        self.assertTrue(any("weekly-" in item["external_id"] for item in items))

    def test_local_ics_skips_recurrences_it_cannot_expand(self):
        document = """BEGIN:VCALENDAR
VERSION:2.0
BEGIN:VEVENT
UID:monthly-byday
SUMMARY:Last Friday
DTSTART:20261207T090000Z
RRULE:FREQ=MONTHLY;BYDAY=-1FR;COUNT=3
END:VEVENT
BEGIN:VEVENT
UID:monthly-bymonthday
SUMMARY:Fifteenth
DTSTART:20261207T090000Z
RRULE:FREQ=MONTHLY;BYMONTHDAY=15;COUNT=3
END:VEVENT
BEGIN:VEVENT
UID:daily-byday
SUMMARY:Mondays
DTSTART:20261207T090000Z
RRULE:FREQ=DAILY;BYDAY=MO;COUNT=3
END:VEVENT
BEGIN:VEVENT
UID:weekly-supported
SUMMARY:Weekly
DTSTART:20261207T090000Z
RRULE:FREQ=WEEKLY;BYDAY=MO;COUNT=2
END:VEVENT
END:VCALENDAR
"""
        path = self._write_feed("rules.ics", document)
        now = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
        items = connectors._sync_local_ics(now, state={"path": str(path)})
        keys = [item["external_id"] for item in items]
        self.assertFalse(any("monthly-byday" in key for key in keys))
        self.assertFalse(any("monthly-bymonthday" in key for key in keys))
        self.assertFalse(any("daily-byday" in key for key in keys))
        self.assertEqual(
            [item["payload"]["start"] for item in items
             if "weekly-supported" in item["external_id"]],
            ["2026-12-07T09:00:00+00:00", "2026-12-14T09:00:00+00:00"],
        )

    def test_local_ics_clamps_a_hostile_interval(self):
        document = ICS_FIXTURE.replace(
            "FREQ=WEEKLY;BYDAY=MO,WE;COUNT=3",
            "FREQ=DAILY;INTERVAL=999999999999",
        )
        path = self._write_feed("hostile.ics", document)
        now = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
        items = connectors._sync_local_ics(now, state={"path": str(path)})
        starts = [item["payload"]["start"] for item in items
                  if "weekly-review" in item["external_id"]]
        self.assertLessEqual(len(starts), 1)

    def test_local_ics_all_day_inverted_end_stays_one_day(self):
        document = """BEGIN:VCALENDAR
VERSION:2.0
BEGIN:VEVENT
UID:inverted
SUMMARY:Inverted
DTSTART;VALUE=DATE:20261208
DTEND;VALUE=DATE:20261201
END:VEVENT
END:VCALENDAR
"""
        path = self._write_feed("inverted.ics", document)
        now = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
        items = connectors._sync_local_ics(now, state={"path": str(path)})
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["payload"]["end"], "2026-12-09T00:00:00+00:00")

    def test_local_ics_monthly_anchor_skips_short_months(self):
        start = datetime(2026, 10, 31, 9, 0, tzinfo=timezone.utc)
        now = datetime(2026, 10, 1, 0, 0, tzinfo=timezone.utc)
        with mock.patch.object(connectors, "ICS_HORIZON_DAYS", 400):
            starts = connectors._ics_expand(
                start, {"FREQ": "MONTHLY", "COUNT": "6"}, now
            )
        # November, February, April and June have no 31st: the rule skips them
        # instead of moving every later instance to the 30th or 28th.
        self.assertEqual(
            [moment.date().isoformat() for moment in starts],
            ["2026-10-31", "2026-12-31", "2027-01-31", "2027-03-31",
             "2027-05-31", "2027-07-31"],
        )

    def test_local_ics_yearly_anchor_keeps_february_29(self):
        anchor = datetime(2024, 2, 29, 9, 0, tzinfo=timezone.utc)
        # Non-leap years have no 29 February, so they are skipped rather than
        # clamped to the 28th, and the leap year keeps its real day.
        self.assertIsNone(connectors._ics_anchor_months(anchor, 12))
        self.assertIsNone(connectors._ics_anchor_months(anchor, 24))
        self.assertIsNone(connectors._ics_anchor_months(anchor, 36))
        self.assertEqual(
            connectors._ics_anchor_months(anchor, 48),
            datetime(2028, 2, 29, 9, 0, tzinfo=timezone.utc),
        )
        self.assertEqual(
            connectors._ics_anchor_months(anchor, 0), anchor
        )

    def test_local_ics_refuses_a_malformed_until_interval_or_count(self):
        start = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
        now = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
        for rule in (
            {"FREQ": "DAILY", "UNTIL": "nonsense"},
            {"FREQ": "DAILY", "INTERVAL": "1e9"},
            {"FREQ": "DAILY", "COUNT": "abc"},
        ):
            self.assertIsNone(connectors._ics_expand(start, rule, now))

    def test_github_manifest_is_read_only(self):
        spec = connectors.get_connector("github.notifications")
        self.assertEqual(spec.auth, "oauth2")
        self.assertEqual(spec.oauth_provider, "github")
        self.assertEqual(spec.scopes, ["notifications"])
        self.assertEqual([item["risk"] for item in spec.actions], ["read"])
        self.assertEqual(set(spec.action_handlers), {"list_notifications"})
        self.assertTrue(spec.reconcile)

    def test_github_sync_maps_notifications(self):
        opener = FakeGitHubEndpoint()
        now = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
        items = connectors._sync_github_notifications(
            now, {"access_token": "secret"}, opener
        )
        self.assertEqual(len(items), 1)
        item = items[0]
        self.assertEqual(item["kind"], "message")
        self.assertEqual(item["external_id"], "notification:77")
        self.assertEqual(item["payload"]["sender"], "HugoXK/daythread")
        self.assertEqual(item["payload"]["subject"], "Add the GitHub connector")
        self.assertEqual(item["payload"]["snippet"], "review_requested · PullRequest")
        self.assertEqual(
            item["payload"]["body"],
            "https://github.com/HugoXK/daythread/pull/415",
        )
        self.assertTrue(item["payload"]["unread"])
        request = opener.requests[0]
        self.assertEqual(request.get_header("X-github-api-version"), "2022-11-28")
        self.assertIn("/notifications?all=false&per_page=50", request.full_url)
        self.assertNotIn("secret", request.full_url)

    def test_github_sync_persists_messages(self):
        self._connect_github()
        with mock.patch.object(
            connectors, "_get_token", return_value={"access_token": "secret"}
        ):
            result = connectors.sync(
                self.conn, "github.notifications", opener=FakeGitHubEndpoint()
            )
        self.assertEqual(result["items"], 1)
        self.assertEqual(result["inserted"], 1)
        message = self.conn.execute("SELECT * FROM messages").fetchone()
        self.assertEqual(message["subject"], "Add the GitHub connector")
        self.assertEqual(message["taint"], "untrusted")
        self.assertEqual(
            message["body"], "https://github.com/HugoXK/daythread/pull/415"
        )

    def _connect_github(self):
        self.conn.execute(
            """
            INSERT INTO connectors(
                id, version, status, scopes, connected_at, last_sync, token_ref, error
            ) VALUES('github.notifications', '1.0.0', 'connected', '[]',
                     '2026-12-07T00:00:00+00:00', NULL, NULL, NULL)
            """
        )
        self.conn.commit()

    def _github_sync(self, payloads):
        with mock.patch.object(
            connectors, "_get_token", return_value={"access_token": "secret"}
        ):
            return connectors.sync(
                self.conn,
                "github.notifications",
                opener=ScriptedGitHubEndpoint(payloads),
            )

    def test_github_sync_refreshes_a_changed_thread(self):
        self._connect_github()
        first = self._github_sync([[github_thread("77", title="Old title")]])
        second = self._github_sync(
            [[github_thread("77", title="New title", updated="2026-12-07T10:00:00Z")]]
        )
        self.assertEqual(first["inserted"], 1)
        self.assertEqual(second["inserted"], 0)
        self.assertEqual(second["updated"], 1)
        items = connectors.list_items(self.conn, "github.notifications")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["payload"]["subject"], "New title")
        self.assertEqual(items[0]["payload"]["ts"], "2026-12-07T10:00:00Z")
        message = self.conn.execute("SELECT * FROM messages").fetchone()
        self.assertEqual(message["subject"], "New title")
        self.assertEqual(message["ts"], "2026-12-07T10:00:00Z")

    def test_github_sync_removes_a_thread_that_became_read(self):
        self._connect_github()
        self._github_sync([[github_thread("77")]])
        result = self._github_sync([[]])
        self.assertEqual(result["removed"], 1)
        self.assertEqual(connectors.list_items(self.conn, "github.notifications"), [])
        self.assertEqual(len(connectors.list_messages(self.conn)), 0)

    def test_github_full_page_keeps_rows_it_did_not_list(self):
        self._connect_github()
        self._github_sync([[github_thread("77")]])
        full_page = [github_thread(str(100 + index)) for index in range(50)]
        result = self._github_sync([full_page])
        self.assertTrue(result["cap_hit"])
        self.assertEqual(result["removed"], 0)
        external_ids = {
            item["external_id"]
            for item in connectors.list_items(self.conn, "github.notifications")
        }
        self.assertIn("notification:77", external_ids)
        self.assertEqual(len(external_ids), 51)

    def test_github_follows_link_pages(self):
        first = [github_thread(str(index)) for index in range(50)]
        second = [github_thread("200")]
        opener = PagedGitHubEndpoint(
            [
                (first, {"link": '<https://api.github.com/notifications?page=2>; rel="next"'}),
                (second, {}),
            ]
        )
        items = connectors._sync_github_notifications(
            datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc),
            {"access_token": "secret"},
            opener,
        )
        self.assertEqual(len(items), 51)
        self.assertTrue(items.complete)
        self.assertEqual(items.pages, 2)
        self.assertEqual(len(opener.requests), 2)
        self.assertIn("page=2", opener.requests[1])

    def test_github_does_not_follow_a_foreign_next_link(self):
        first = [github_thread(str(index)) for index in range(50)]
        opener = PagedGitHubEndpoint(
            [(first, {"link": '<https://evil.example/notifications?page=2>; rel="next"'})]
        )
        items = connectors._sync_github_notifications(
            datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc),
            {"access_token": "secret"},
            opener,
        )
        self.assertEqual(len(items), 50)
        self.assertFalse(items.complete)
        self.assertEqual(len(opener.requests), 1)
        # A refused next link is no ceiling of ours, so it declares no number.
        self.assertEqual(items.cap_reason, "provider")
        self.assertIsNone(items.cap_limit)

    def test_github_page_cap_leaves_the_pass_incomplete(self):
        pages = [
            (
                [github_thread(str(index)) for index in range(50)],
                {"link": '<https://api.github.com/notifications?page={}>; rel="next"'.format(
                    number + 2
                )},
            )
            for number in range(connectors.GITHUB_MAX_PAGES)
        ]
        opener = PagedGitHubEndpoint(pages)
        items = connectors._sync_github_notifications(
            datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc),
            {"access_token": "secret"},
            opener,
        )
        self.assertEqual(len(items), 150)
        self.assertFalse(items.complete)
        self.assertTrue(items.capped)
        self.assertEqual(items.pages, connectors.GITHUB_MAX_PAGES)
        self.assertEqual(len(opener.requests), connectors.GITHUB_MAX_PAGES)
        # The walk knows which of its own bounds stopped it; the item window is
        # not it, so the listing carries the page constant and its number.
        self.assertEqual(items.cap_reason, "pages")
        self.assertEqual(items.cap_limit, connectors.GITHUB_MAX_PAGES)

    def test_a_github_page_cap_names_github_max_pages_not_the_item_window(self):
        # With the window above the listing length only the page constant can
        # explain the short pass, so the notice must not offer to raise
        # connector.max_items: the next sync starts at page one again.
        self._connect_github()
        set_setting(self.conn, "connector.max_items", "200")
        pages = []
        for number in range(connectors.GITHUB_MAX_PAGES):
            threads = [
                github_thread(str(1000 + number * 50 + index))
                for index in range(50)
            ]
            link = '<https://api.github.com/notifications?page={}>; rel="next"'.format(
                number + 2
            )
            pages.append((threads, {"link": link}))
        with mock.patch.object(
            connectors, "_get_token", return_value={"access_token": "secret"}
        ):
            result = connectors.sync(
                self.conn, "github.notifications", opener=PagedGitHubEndpoint(pages)
            )
        self.assertEqual(result["inserted"], 150)
        self.assertTrue(result["cap_hit"])
        self.assertEqual(result["cap_reason"], "pages")
        self.assertEqual(result["cap_limit"], connectors.GITHUB_MAX_PAGES)
        self.assertFalse(result["cap_resumes"])
        notice = connectors.cap_notice(result)
        self.assertIn("GITHUB_MAX_PAGES", notice)
        self.assertIn("raising connector.max_items cannot reach", notice)
        self.assertNotIn("raise it to index", notice)
        self.assertNotIn("next sync continues", notice)

    def test_github_last_full_page_with_prev_only_is_complete(self):
        first = [github_thread(str(index)) for index in range(50)]
        second = [github_thread(str(100 + index)) for index in range(50)]
        opener = PagedGitHubEndpoint(
            [
                (
                    first,
                    {
                        "link": '<https://api.github.com/notifications?page=2>; rel="next", '
                        '<https://api.github.com/notifications?page=2>; rel="last"'
                    },
                ),
                (
                    second,
                    {
                        "link": '<https://api.github.com/notifications?page=1>; rel="prev", '
                        '<https://api.github.com/notifications?page=1>; rel="first"'
                    },
                ),
            ]
        )
        items = connectors._sync_github_notifications(
            datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc),
            {"access_token": "secret"},
            opener,
        )
        self.assertEqual(len(items), 100)
        self.assertTrue(items.complete)
        self.assertFalse(items.capped)
        self.assertEqual(items.pages, 2)

    def test_github_full_page_without_a_next_link_is_complete(self):
        opener = PagedGitHubEndpoint(
            [([github_thread(str(index)) for index in range(50)], {"x-ratelimit-remaining": "0"})]
        )
        items = connectors._sync_github_notifications(
            datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc),
            {"access_token": "secret"},
            opener,
        )
        self.assertEqual(len(items), 50)
        self.assertTrue(items.complete)

    def test_github_sync_skips_read_threads(self):
        items = connectors._sync_github_notifications(
            datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc),
            {"access_token": "secret"},
            ScriptedGitHubEndpoint([[github_thread("77", unread=False)]]),
        )
        self.assertEqual(items, [])
        self.assertTrue(items.complete)

    def test_github_list_notifications_action_reads_the_mirror(self):
        self._connect_github()
        self._github_sync([[github_thread("77")]])
        with mock.patch.object(
            connectors, "_get_token", return_value={"access_token": "secret"}
        ):
            result = connectors.call_action(
                self.conn,
                None,
                "github.notifications",
                "list_notifications",
                {},
            )
        self.assertEqual(result["result"]["count"], 1)
        self.assertEqual(
            result["result"]["items"][0]["external_id"], "notification:77"
        )

    def test_granted_scopes_accepts_github_comma_form(self):
        granted = connectors._granted_scopes("notifications, read:user")
        self.assertEqual(granted, ["notifications", "read:user"])
        self.assertTrue(connectors.oauth_scopes_ok(["notifications"], granted))
        self.assertFalse(connectors.oauth_scopes_ok(["repo"], granted))


RSS_FIXTURE = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0">
  <channel>
    <title>Example engineering</title>
    <item>
      <title>Ship the connector</title>
      <link>https://example.com/posts/1</link>
      <guid>post-1</guid>
      <description>&lt;p&gt;A &lt;b&gt;short&lt;/b&gt; note about the release.&lt;/p&gt;</description>
      <pubDate>Mon, 07 Dec 2026 09:30:00 GMT</pubDate>
    </item>
  </channel>
</rss>
"""

ATOM_FIXTURE = """<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>Example atom</title>
  <entry>
    <title>Atom entry</title>
    <id>urn:entry:2</id>
    <link rel="alternate" href="https://example.com/atom/2"/>
    <summary>Summary text</summary>
    <updated>2026-12-07T10:00:00Z</updated>
  </entry>
</feed>
"""


ICS_FIXTURE = r"""BEGIN:VCALENDAR
VERSION:2.0
PRODID:-//Daythread//Local//EN
BEGIN:VEVENT
UID:paris-standup
SUMMARY:Standup\, Paris
DTSTART;TZID=Europe/Paris:20261207T100000
DTEND;TZID=Europe/Paris:20261207T110000
LOCATION:Room 4
DESCRIPTION:Line one\nLine two
END:VEVENT
BEGIN:VEVENT
UID:holiday
SUMMARY:Company holiday
DTSTART;VALUE=DATE:20261208
DTEND;VALUE=DATE:20261209
END:VEVENT
BEGIN:VEVENT
UID:weekly-review
SUMMARY:Weekly review
DTSTART:20261207T090000Z
DTEND:20261207T093000Z
RRULE:FREQ=WEEKLY;BYDAY=MO,WE;COUNT=3
END:VEVENT
BEGIN:VEVENT
UID:no-start
SUMMARY:Missing start is skipped
END:VEVENT
END:VCALENDAR
"""
DAILY_ICS_FIXTURE = """BEGIN:VCALENDAR
VERSION:2.0
BEGIN:VEVENT
UID:daily-standup
SUMMARY:Daily standup
DTSTART:20200101T090000Z
DTEND:20200101T091500Z
RRULE:FREQ=DAILY
END:VEVENT
END:VCALENDAR
"""


class _Clock:
    """Controllable UTC clock: the governor must never read wall time itself."""

    def __init__(self):
        # Anchor at the real clock, not a literal date. ``maintenance.prune``
        # builds its own wall-clock governor, so a frozen fixture slowly drifts
        # out of that governor's two-day usage retention and the prune test
        # starts deleting the row it just acquired.
        self.now = datetime.now(timezone.utc).replace(microsecond=0)

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now = self.now + timedelta(seconds=seconds)


class GovernorTest(unittest.TestCase):
    """DoR tests for #88 (shared connector rate-limit governor)."""

    MANIFEST = {
        "id": "example.echo",
        "version": "0.1.0",
        "actions": [{"name": "echo"}, {"name": "write_note"}],
        "rate_limits": {"requests_per_minute": 10, "burst": 2, "per": "connector"},
    }

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.conn = connect(Path(self.tmp.name) / "db.sqlite")
        init_db(self.conn)
        self.clock = _Clock()
        self.governor = governor.ConnectorGovernor(self.conn, clock=self.clock)
        self.governor.seed_from_manifest(self.MANIFEST)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _burst(self, action="echo", lane=governor.BACKGROUND, calls=100):
        allowed = 0
        last = None
        for _ in range(calls):
            last = self.governor.acquire("example.echo", action, lane=lane)
            if last.allowed:
                allowed += 1
        return allowed, last

    def test_token_bucket_and_window_reset(self):
        allowed, last = self._burst(calls=100)
        self.assertEqual(allowed, 10)
        self.assertFalse(last.allowed)
        self.assertEqual(last.reason, "minute_quota")
        self.clock.advance(60)
        again = self.governor.acquire("example.echo", "echo")
        self.assertTrue(again.allowed)
        self.assertEqual(again.minute_count, 1)

    def test_retry_after_and_header_parse(self):
        self.assertEqual(governor.parse_retry_after("120"), 120)
        self.assertEqual(governor.parse_retry_after("9" * 40), governor.MAX_RETRY_AFTER)
        self.assertIsNone(governor.parse_retry_after("soon"))
        self.assertIsNone(governor.parse_retry_after("-5"))
        self.assertIsNone(governor.parse_retry_after("1.5"))
        info = self.governor.observe_headers(
            "example.echo",
            "echo",
            {"Retry-After": "30", "X-RateLimit-Remaining": "0", "X-RateLimit-Limit": "10"},
        )
        self.assertEqual(info["retry_after"], 30)
        denied = self.governor.acquire("example.echo", "echo")
        self.assertFalse(denied.allowed)
        self.assertEqual(denied.reason, "retry_after")
        self.assertGreater(denied.retry_after_ms, 0)
        self.clock.advance(31)
        self.assertTrue(self.governor.acquire("example.echo", "echo").allowed)

    def test_restart_preserves_quota(self):
        for _ in range(3):
            self.assertTrue(self.governor.acquire("example.echo", "echo").allowed)
        restarted = governor.ConnectorGovernor(self.conn, clock=self.clock)
        allowed, last = 0, None
        for _ in range(20):
            last = restarted.acquire("example.echo", "echo")
            if last.allowed:
                allowed += 1
        self.assertEqual(allowed, 7)
        self.assertEqual(last.reason, "minute_quota")

    def test_interactive_burst_lane(self):
        allowed, _ = self._burst(lane=governor.BACKGROUND, calls=10)
        self.assertEqual(allowed, 10)
        self.assertFalse(
            self.governor.acquire("example.echo", "echo", lane=governor.BACKGROUND).allowed
        )
        self.assertTrue(
            self.governor.acquire("example.echo", "echo", lane=governor.INTERACTIVE).allowed
        )
        self.assertTrue(
            self.governor.acquire("example.echo", "echo", lane=governor.INTERACTIVE).allowed
        )
        third = self.governor.acquire("example.echo", "echo", lane=governor.INTERACTIVE)
        self.assertFalse(third.allowed)
        self.assertEqual(third.reason, "minute_quota")
        self.assertGreater(obs.snapshot(self.conn).get("connector.burst_rejections", 0), 0)

    def test_clock_jump_keeps_window_keys(self):
        minute_key, day_key = self.governor.window_keys()
        self.assertTrue(minute_key.startswith("m:"))
        self.assertTrue(day_key.startswith("d:"))
        self.clock.advance(-900)  # clock jumps backwards
        decision = self.governor.acquire("example.echo", "echo")
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.minute_count, 1)
        self.assertGreaterEqual(decision.retry_after_ms, 0)
        self.assertTrue(decision.window.startswith("m:"))
        self.clock.advance(86400)
        self.assertTrue(self.governor.acquire("example.echo", "echo").allowed)

    def test_corrupt_state_resets_to_conservative_defaults(self):
        minute_key, _ = self.governor.window_keys()
        self.conn.execute(
            "INSERT INTO connector_usage(connector, action, window_start, count) VALUES(?, ?, ?, ?)",
            ("example.echo", "echo", minute_key, "not-a-number"),
        )
        self.conn.commit()
        with self.assertLogs("daythread.connector_governor", level="WARNING"):
            decision = self.governor.acquire("example.echo", "echo")
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.minute_count, 1)
        row = self.conn.execute(
            "SELECT count FROM connector_usage WHERE connector=? AND action=? AND window_start=?",
            ("example.echo", "echo", minute_key),
        ).fetchone()
        self.assertEqual(int(row["count"]), 1)

    def test_governor_unavailable_fails_closed(self):
        self.conn.execute("DROP TABLE connector_usage")
        self.conn.commit()
        with self.assertRaises(EgressDenied) as caught:
            self.governor.require("example.echo", "echo")
        self.assertEqual(caught.exception.reason, "governor_unavailable")

    def test_governor_unavailable_when_connector_limits_is_unreadable(self):
        self.conn.execute("DROP TABLE connector_limits")
        self.conn.commit()
        with self.assertRaises(EgressDenied) as caught:
            self.governor.require("example.echo", "echo")
        self.assertEqual(caught.exception.reason, "governor_unavailable")

    def test_governor_unavailable_when_a_stored_limit_is_corrupt(self):
        self.conn.execute(
            "UPDATE connector_limits SET rpm = ? WHERE connector = ? AND action = ?",
            ("not-a-number", "example.echo", "echo"),
        )
        self.conn.commit()
        with self.assertRaises(EgressDenied) as caught:
            self.governor.require("example.echo", "echo")
        self.assertEqual(caught.exception.reason, "governor_unavailable")

    def test_quota_exceeded_typed_error_and_audit(self):
        for _ in range(10):
            self.governor.require("example.echo", "echo")
        with self.assertRaises(EgressDenied) as caught:
            self.governor.require("example.echo", "echo")
        self.assertEqual(caught.exception.reason, "minute_quota")
        self.assertEqual(caught.exception.code, "egress_denied")
        count_sql = "SELECT count(*) FROM audit WHERE action = 'connector.quota_exceeded'"
        self.assertEqual(self.conn.execute(count_sql).fetchone()[0], 1)
        with self.assertRaises(EgressDenied):
            self.governor.require("example.echo", "echo")
        self.assertEqual(self.conn.execute(count_sql).fetchone()[0], 1)  # no retry storm
        self.assertGreaterEqual(obs.snapshot(self.conn).get("connector.rate_limited", 0), 2)

    def test_input_validation_and_connector_cannot_raise_quota(self):
        with self.assertRaises(ValidationError):
            self.governor.seed_from_manifest(
                {
                    "id": "bad",
                    "actions": [{"name": "a"}],
                    "rate_limits": {"requests_per_minute": 0},
                }
            )
        with self.assertRaises(ValidationError):
            self.governor.seed_from_manifest(
                {
                    "id": "bad",
                    "actions": [{"name": "a"}],
                    "rate_limits": {"requests_per_minute": 2, "burst": 5},
                }
            )
        with self.assertRaises(ValidationError):
            self.governor.acquire("example.echo", "delete_everything")
        raised = self.governor.seed_from_manifest(
            {
                "id": "example.echo",
                "actions": [{"name": "echo"}, {"name": "write_note"}],
                "rate_limits": {"requests_per_minute": 600, "burst": 20},
            }
        )
        self.assertTrue(all(item["kept"] for item in raised))
        self.assertEqual(self.governor.limits("example.echo", "echo")["rpm"], 10)

    def test_explain_does_not_spend_a_slot(self):
        first = self.governor.explain("example.echo", "echo")
        self.assertTrue(first["allowed"])
        self.assertEqual(first["minute_count"], 0)
        self.assertEqual(self.governor.explain("example.echo", "echo")["minute_count"], 0)
        self.assertTrue(self.governor.acquire("example.echo", "echo").allowed)
        self.assertEqual(
            self.governor.explain("example.echo", "echo")["minute_count"], 1
        )

    def test_explain_at_quota_writes_nothing(self):
        for _ in range(10):
            self.assertTrue(self.governor.acquire("example.echo", "echo").allowed)
        audit_sql = "SELECT COUNT(*) FROM audit WHERE action = ?"
        marker_sql = (
            "SELECT COUNT(*) FROM connector_usage WHERE window_start LIKE 'a:%'"
        )
        before_audit = self.conn.execute(
            audit_sql, (governor.AUDIT_ACTION,)
        ).fetchone()[0]
        before_markers = self.conn.execute(marker_sql).fetchone()[0]
        before_metrics = obs.snapshot(self.conn)
        document = self.governor.explain("example.echo", "echo")
        self.assertFalse(document["allowed"])
        self.assertEqual(document["reason"], "minute_quota")
        # A read-only explain must not claim a denial that never happened.
        self.assertEqual(before_audit, 0)
        self.assertEqual(
            self.conn.execute(audit_sql, (governor.AUDIT_ACTION,)).fetchone()[0],
            before_audit,
        )
        self.assertEqual(before_markers, 0)
        self.assertEqual(self.conn.execute(marker_sql).fetchone()[0], before_markers)
        self.assertEqual(obs.snapshot(self.conn), before_metrics)

    def test_stale_read_cannot_over_admit(self):
        # Two processes can read the same window before either charges; the
        # conditional upsert must still refuse the second spend.  Patching the
        # read simulates the stale one deterministically.
        self.governor.set_limits("example.echo", "echo", rpm=1, daily=100, burst=1)
        self.governor._read_count = lambda *args, **kwargs: 0
        first = self.governor.acquire("example.echo", "echo")
        self.assertTrue(first.allowed)
        second = self.governor.acquire("example.echo", "echo")
        self.assertFalse(second.allowed)
        self.assertEqual(second.reason, "minute_quota")
        row = self.conn.execute(
            "SELECT count FROM connector_usage"
            " WHERE connector=? AND action=? AND window_start=?",
            ("example.echo", "echo", first.window),
        ).fetchone()
        self.assertEqual(int(row["count"]), 1)

    def test_denial_does_not_spend_half_a_slot(self):
        self.governor.set_limits("example.echo", "echo", rpm=1, daily=100, burst=1)
        self.governor._read_count = lambda *args, **kwargs: 0
        first = self.governor.acquire("example.echo", "echo")
        self.assertTrue(first.allowed)
        denied = self.governor.acquire("example.echo", "echo")
        self.assertEqual(denied.reason, "minute_quota")
        # The minute guard refused the charge, and the day charge made before
        # it in the same transaction was rolled back: no half-spent slot.
        day = self.conn.execute(
            "SELECT count FROM connector_usage"
            " WHERE connector=? AND action=? AND window_start=?",
            ("example.echo", "echo", first.day_window),
        ).fetchone()
        minute = self.conn.execute(
            "SELECT count FROM connector_usage"
            " WHERE connector=? AND action=? AND window_start=?",
            ("example.echo", "echo", first.window),
        ).fetchone()
        self.assertEqual(int(day["count"]), 1)
        self.assertEqual(int(minute["count"]), 1)
        self.assertGreaterEqual(obs.snapshot(self.conn).get("connector.rate_limited", 0), 1)

    def test_daily_denial_leaves_counts_untouched(self):
        self.governor.set_limits("example.echo", "echo", rpm=5, daily=1, burst=1)
        first = self.governor.acquire("example.echo", "echo")
        self.assertTrue(first.allowed)
        denied = self.governor.acquire("example.echo", "echo")
        self.assertEqual(denied.reason, "daily_quota")
        rows = {
            row["window_start"]: int(row["count"])
            for row in self.conn.execute(
                "SELECT window_start, count FROM connector_usage"
                " WHERE connector=? AND action=?",
                ("example.echo", "echo"),
            )
        }
        self.assertEqual(rows[first.day_window], 1)
        self.assertEqual(rows[first.window], 1)

    def test_usage_trim_keeps_recent_windows(self):
        decision = self.governor.acquire("example.echo", "echo")
        self.assertTrue(decision.allowed)
        self.conn.executemany(
            "INSERT INTO connector_usage(connector, action, window_start, count)"
            " VALUES(?, ?, ?, ?)",
            [
                ("example.echo", "echo", "m:2000-01-01T00:00", 4),
                ("example.echo", "echo", "d:2000-01-01", 4),
                (
                    "example.echo",
                    "echo",
                    "a:m:2000-01-01T00:00:minute_quota:echo",
                    1,
                ),
            ],
        )
        self.conn.commit()
        self.assertEqual(self.governor.trim(), 3)
        left = {
            row["window_start"]
            for row in self.conn.execute(
                "SELECT window_start FROM connector_usage WHERE connector=? AND action=?",
                ("example.echo", "echo"),
            )
        }
        self.assertEqual(left, {decision.window, decision.day_window})
        self.assertEqual(
            self.governor.explain("example.echo", "echo")["minute_count"], 1
        )
        with self.assertRaises(ValidationError):
            self.governor.trim(older_than_days=0)

    def test_maintenance_prune_trims_usage(self):
        self.governor.acquire("example.echo", "echo")
        self.conn.execute(
            "INSERT INTO connector_usage(connector, action, window_start, count)"
            " VALUES(?, ?, ?, ?)",
            ("example.echo", "echo", "m:2000-01-01T00:00", 2),
        )
        self.conn.commit()
        # Prune on the governor's clock: `trim` judges usage rows against
        # USAGE_RETENTION_DAYS, so once the frozen clock ages past that window
        # wall-clock pruning would delete the "current" rows too.
        removed = maintenance.prune(self.conn, now=self.clock())
        self.assertEqual(removed.get("connector_usage"), 1)

    def test_corrupt_reset_is_audited(self):
        minute_key, _ = self.governor.window_keys()
        self.conn.execute(
            "INSERT INTO connector_usage(connector, action, window_start, count)"
            " VALUES(?, ?, ?, ?)",
            ("example.echo", "echo", minute_key, "not-a-number"),
        )
        self.conn.commit()
        with self.assertLogs("daythread.connector_governor", level="WARNING"):
            self.governor.acquire("example.echo", "echo")
        rows = self.conn.execute(
            "SELECT target, detail FROM audit WHERE action = ?",
            (governor.RESET_AUDIT_ACTION,),
        ).fetchall()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["target"], "example.echo:echo")
        self.assertIn(minute_key, rows[0]["detail"])

    def test_parse_http_date_retry_after(self):
        self.assertEqual(
            governor.parse_retry_after("Wed, 21 Oct 2015 07:28:00 GMT"), 0
        )
        future = format_datetime(
            datetime.now(timezone.utc) + timedelta(seconds=90), usegmt=True
        )
        seconds = governor.parse_retry_after(future)
        self.assertIsNotNone(seconds)
        self.assertTrue(1 <= seconds <= 90)
        self.assertIsNone(governor.parse_retry_after("not a date and not seconds"))
        self.assertEqual(
            governor.parse_retry_after("Wed, 21 Oct 2037 07:28:00 GMT"),
            governor.MAX_RETRY_AFTER,
        )

    def test_cli_limits_and_explain(self):
        home = self.tmp.name
        code, _, _ = run_cli(["--home", home, "init"])
        self.assertEqual(code, 0)
        code, out, err = run_cli(
            ["--home", home, "connector", "limits", "mock.gmail", "--json"]
        )
        self.assertEqual(code, 0, err)
        document = json.loads(out)
        self.assertEqual(document[0]["connector"], "mock.gmail")
        self.assertGreater(document[0]["rpm"], 0)
        code, out, err = run_cli(
            [
                "--home",
                home,
                "connector",
                "governor",
                "mock.gmail",
                "list_messages",
                "--explain",
                "--json",
            ]
        )
        self.assertEqual(code, 0, err)
        decision = json.loads(out)
        self.assertTrue(decision["allowed"])
        self.assertEqual(decision["action"], "list_messages")
        code, out, err = run_cli(
            ["--home", home, "connector", "governor", "mock.gmail", "nope", "--json"]
        )
        self.assertEqual(code, 2)
        self.assertIn("error", err + out)


class _JsonOpener:
    """A provider that answers every request with the same JSON document."""

    def __init__(self, payload):
        self.payload = payload
        self.requests = []

    def __call__(self, request):
        self.requests.append(request)
        return json.dumps(self.payload).encode("utf-8")


class _RateLimitedOpener:
    """A provider that answers 429 with a Retry-After header, always."""

    def __init__(self, retry_after="30"):
        self.retry_after = retry_after
        self.requests = []

    def __call__(self, request):
        self.requests.append(request)
        raise urllib.error.HTTPError(
            request.full_url,
            429,
            "rate limited",
            {"Retry-After": self.retry_after},
            None,
        )


class GovernorWiringTest(unittest.TestCase):
    """#88 wiring: the governor gates the real egress path, not only its own API."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.conn = connect(Path(self.tmp.name) / "db.sqlite")
        init_db(self.conn)
        self.governor = governor.ConnectorGovernor(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _connect(self, connector_id):
        self.conn.execute(
            """
            INSERT INTO connectors(
                id, version, status, scopes, connected_at, last_sync, token_ref, error
            ) VALUES(?, '1.0.0', 'connected', '[]',
                     '2026-12-07T00:00:00+00:00', NULL, NULL, NULL)
            """,
            (connector_id,),
        )
        self.conn.commit()

    def _github_sync(self, opener=None):
        opener = opener or FakeGitHubEndpoint()
        with mock.patch.object(
            connectors, "_get_token", return_value={"access_token": "secret"}
        ):
            return connectors.sync(
                self.conn, "github.notifications", opener=opener
            )

    def _draft(self, opener):
        args = {"to": "someone@example.com", "subject": "s", "body": "b"}
        return connectors.call_action(
            self.conn, None, "google.gmail", "create_draft", args, opener=opener
        )

    def test_a_sync_pass_spends_the_background_bucket_per_provider_request(self):
        self._connect("github.notifications")
        self.governor.set_limits(
            "github.notifications", governor.SYNC_ACTION, rpm=1, daily=100, burst=1
        )
        self.assertEqual(self._github_sync()["items"], 1)
        with self.assertRaises(EgressDenied) as caught:
            self._github_sync()
        self.assertEqual(caught.exception.reason, "minute_quota")

    def test_a_denied_sync_never_reaches_the_provider(self):
        self._connect("github.notifications")
        self.governor.set_limits(
            "github.notifications", governor.SYNC_ACTION, rpm=1, daily=100, burst=1
        )
        self._github_sync()
        opener = FakeGitHubEndpoint()
        with self.assertRaises(EgressDenied):
            self._github_sync(opener=opener)
        self.assertEqual(opener.requests, [])

    def test_an_action_spends_the_interactive_lane(self):
        self._connect("google.gmail")
        self.governor.set_limits(
            "google.gmail", "create_draft", rpm=1, daily=100, burst=1
        )
        with mock.patch.object(
            connectors, "_get_token", return_value={"access_token": "secret"}
        ):
            self.assertEqual(self._draft(_JsonOpener({"id": "d1"}))["result"], {"id": "d1"})
            self.assertEqual(self._draft(_JsonOpener({"id": "d2"}))["result"], {"id": "d2"})
            with self.assertRaises(EgressDenied) as caught:
                self._draft(_JsonOpener({"id": "d3"}))
        self.assertEqual(caught.exception.reason, "minute_quota")
        self.assertFalse(
            self.governor.explain(
                "google.gmail", "create_draft", lane=governor.INTERACTIVE
            )["allowed"]
        )

    def test_a_provider_429_stops_the_retry_storm_and_persists_the_deadline(self):
        """A 429 with Retry-After is a quota fact: one request, then stop."""
        self._connect("github.notifications")
        self.governor.set_limits(
            "github.notifications", governor.SYNC_ACTION, rpm=60, daily=1000, burst=10
        )
        opener = _RateLimitedOpener(retry_after="30")
        with mock.patch.object(connectors.time, "sleep", return_value=None):
            with self.assertRaises(EgressDenied) as caught:
                self._github_sync(opener=opener)
        self.assertEqual(caught.exception.reason, "retry_after")
        self.assertEqual(
            len(opener.requests), 1, "the governor must not retry into a known backoff"
        )
        row = self.conn.execute(
            "SELECT retry_after FROM connector_limits"
            " WHERE connector = 'github.notifications' AND action = ?",
            (governor.SYNC_ACTION,),
        ).fetchone()
        self.assertTrue(row["retry_after"], "the provider deadline must survive the call")
        second = FakeGitHubEndpoint()
        with self.assertRaises(EgressDenied):
            self._github_sync(opener=second)
        self.assertEqual(second.requests, [])

    def test_unreadable_governor_state_refuses_the_call(self):
        self._connect("github.notifications")
        self.conn.execute(
            "ALTER TABLE connector_limits RENAME TO connector_limits_gone"
        )
        self.conn.commit()
        opener = FakeGitHubEndpoint()
        with self.assertRaises(EgressDenied) as caught:
            self._github_sync(opener=opener)
        self.assertEqual(caught.exception.reason, "governor_unavailable")
        self.assertEqual(opener.requests, [])


if __name__ == "__main__":
    unittest.main()


MAILDIR_MESSAGE = """From: Ada <ada@example.com>
To: me@example.com
Subject: Quarterly plan
Date: Mon, 07 Dec 2026 09:30:00 +0000
Message-ID: <plan-1@example.com>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="b1"

--b1
Content-Type: text/plain; charset=utf-8

Let us review the plan.
--b1
Content-Type: application/pdf
Content-Disposition: attachment; filename="plan.pdf"
Content-Transfer-Encoding: base64

JVBERi0=
--b1--
"""

MAILDIR_PLAIN_MESSAGE = """From: Bo <bo@example.com>
Subject: A note
Date: Mon, 07 Dec 2026 10:00:00 +0000
Message-ID: <note-2@example.com>

Just one line.
"""

MAILDIR_BAD_CHARSET_MESSAGE = """From: Odd <odd@example.com>
Subject: Bogus charset
Date: Mon, 07 Dec 2026 09:00:00 +0000
Message-ID: <bad-charset@example.com>
Content-Type: text/plain; charset=x-no-such-charset

still readable
"""

MAILDIR_HUGE_DATE_MESSAGE = """From: Time <time@example.com>
Subject: Huge date
Date: Mon, 07 Dec 999999999999 09:30:00 +0000
Message-ID: <huge-date@example.com>

body
"""

MAILDIR_NO_ID_MESSAGE = """From: Cy <cy@example.com>
Subject: No id
Date: Mon, 07 Dec 2026 11:00:00 +0000

Fallback identifier.
"""
