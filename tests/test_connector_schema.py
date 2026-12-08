"""Connector SDK v1: the manifest schema, a fail-closed validator and `dt connector validate`.

The card is #321. What is pinned here is the refusal contract: a manifest the
validator does not fully understand must never validate, and the command must
execute nothing, write nothing and open no socket.
"""

import errno
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from daythread import cli, connector_schema, connectors, errors

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures" / "connectors" / "manifests"
EXAMPLE = ROOT / "examples" / "connectors" / "echo" / "connector.json"


def fixture(name):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(list(argv))
    return code, out.getvalue(), err.getvalue()


class _Rejects(unittest.TestCase):
    """Write one manifest to a temp file and return the refusal message."""

    def reject(self, payload, *, name="manifest.json"):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / name
        if isinstance(payload, bytes):
            path.write_bytes(payload)
        else:
            path.write_text(json.dumps(payload), encoding="utf-8")
        with self.assertRaises(connector_schema.ManifestInvalid) as caught:
            connector_schema.load_manifest(path)
        return str(caught.exception), path


class ValidManifestTest(unittest.TestCase):
    def test_valid_example_passes_and_digest_is_stable(self):
        manifest, digest = connector_schema.load_manifest(EXAMPLE)
        again, digest_again = connector_schema.load_manifest(EXAMPLE)
        self.assertEqual(manifest["id"], "example.echo")
        self.assertEqual(manifest, again)
        self.assertEqual(digest, digest_again)
        self.assertRegex(digest, r"^[0-9a-f]{64}$")
        self.assertEqual(connector_schema.digest(manifest), digest)

    def test_digest_covers_the_object_not_the_file_bytes(self):
        manifest = fixture("valid.json")
        reordered = dict(reversed(list(manifest.items())))
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "reordered.json"
        path.write_text(json.dumps(reordered, indent=4), encoding="utf-8")
        self.assertEqual(connector_schema.load_manifest(path)[1], connector_schema.digest(manifest))

    def test_a_rejected_manifest_never_reaches_the_digest(self):
        bad = fixture("valid.json")
        bad["unexpected"] = True
        with mock.patch.object(
            connector_schema, "digest", side_effect=AssertionError("digest computed")
        ):
            with self.assertRaises(connector_schema.ManifestInvalid):
                connector_schema.load_manifest(self._write(bad))

    def _write(self, manifest):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "m.json"
        path.write_text(json.dumps(manifest), encoding="utf-8")
        return path


class UnknownKeyTest(_Rejects):
    def test_unknown_keys_refused_at_every_level(self):
        cases = {
            "extra_top_key.json": "unexpected property 'unexpected'",
            "extra_action_key.json": "unexpected property 'unexpected'",
            "extra_rate_limits_key.json": "unexpected property 'unexpected'",
        }
        for name, expected in cases.items():
            with self.subTest(name=name):
                message, _ = self.reject(fixture(name))
                self.assertIn(expected, message)

    def test_the_same_fixture_with_the_key_removed_passes(self):
        for name in ("extra_top_key.json", "extra_action_key.json", "extra_rate_limits_key.json"):
            with self.subTest(name=name):
                payload = fixture(name)
                if name == "extra_top_key.json":
                    payload.pop("unexpected")
                elif name == "extra_action_key.json":
                    payload["actions"][1].pop("unexpected")
                else:
                    payload["rate_limits"].pop("unexpected")
                tmp = tempfile.TemporaryDirectory()
                self.addCleanup(tmp.cleanup)
                path = Path(tmp.name) / "m.json"
                path.write_text(json.dumps(payload), encoding="utf-8")
                artifact = connector_schema.load_manifest(path)
                self.assertEqual(artifact[0], payload)


class TypeAndShapeTest(_Rejects):
    def test_type_and_pattern_errors_name_the_path(self):
        cases = (
            ("actions", {"nope": 1}, "actions: expected array"),
            ("risk", "critical", "actions[1].risk: expected one of"),
            ("version", "1.0", "version: expected string matching ^\\d+\\.\\d+\\.\\d+$"),
            ("id", "Echo.Example", "id: expected string matching ^[a-z0-9]+(\\.[a-z0-9-]+)*$"),
        )
        for key, value, expected in cases:
            with self.subTest(key=key):
                payload = fixture("valid.json")
                if key == "actions":
                    payload["actions"] = value
                elif key == "risk":
                    payload["actions"][1]["risk"] = value
                else:
                    payload[key] = value
                message, _ = self.reject(payload)
                self.assertIn(expected, message)

    def test_missing_required_fields_all_reported(self):
        message, _ = self.reject(fixture("missing_fields.json"))
        self.assertIn("expected required field(s)", message)
        self.assertIn("name", message)
        self.assertIn("version", message)

    def test_a_trailing_newline_does_not_pass_an_anchored_pattern(self):
        cases = (
            ("id", "example.echo\n"),
            ("version", "1.0.0\n"),
        )
        for key, value in cases:
            with self.subTest(field=key):
                payload = fixture("valid.json")
                payload[key] = value
                message, _ = self.reject(payload)
                self.assertIn("{}: expected string matching".format(key), message)

    def test_a_trailing_newline_in_an_action_name_is_refused(self):
        payload = fixture("valid.json")
        payload["actions"][0]["name"] = "echo\n"
        message, _ = self.reject(payload)
        self.assertIn("actions[0].name: expected string matching", message)

    def test_a_trailing_newline_in_a_scope_is_refused(self):
        payload = fixture("valid.json")
        payload["scopes"][0] = "echo:read\n"
        message, _ = self.reject(payload)
        self.assertIn("scopes[0]: expected string matching", message)

    def test_root_must_be_an_object(self):
        message, _ = self.reject([])
        self.assertIn("expected object at the root", message)

    def test_empty_object_is_refused_naming_every_required_field(self):
        message, _ = self.reject({})
        for field in ("id", "name", "version", "auth", "scopes", "actions"):
            self.assertIn(field, message)


class SemanticTest(_Rejects):
    def test_duplicate_action_names_are_refused_naming_the_action(self):
        payload = fixture("valid.json")
        payload["actions"].append({"name": "echo", "risk": "read"})
        message, _ = self.reject(payload)
        self.assertIn("actions[2].name", message)
        self.assertIn("duplicate action name 'echo'", message)

    def test_undo_must_name_a_declared_action(self):
        message, _ = self.reject(fixture("undo_missing_action.json"))
        self.assertIn("actions[1].undo.action", message)
        self.assertIn("delete_missing", message)

    def test_action_count_is_capped_at_64(self):
        payload = fixture("valid.json")
        payload["actions"] = [{"name": "a{}".format(index), "risk": "read"} for index in range(65)]
        message, _ = self.reject(payload)
        self.assertIn("actions: expected at most 64 items", message)

    def test_high_risk_needs_idempotence_or_a_compensation(self):
        payload = fixture("valid.json")
        payload["actions"][1] = {"name": "write_note", "risk": "high"}
        message, _ = self.reject(payload)
        self.assertIn("actions[1].risk", message)
        self.assertIn("idempotent=true or a compensate action", message)

    def test_high_risk_is_accepted_with_a_compensation(self):
        payload = fixture("valid.json")
        payload["actions"][1] = {
            "name": "write_note",
            "risk": "high",
            "compensate": "echo",
        }
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "m.json"
        path.write_text(json.dumps(payload), encoding="utf-8")
        self.assertEqual(connector_schema.load_manifest(path)[0], payload)

    def test_a_number_keyword_accepts_an_integer(self):
        node = {"type": "number", "minimum": 1}
        self.assertIsNone(connector_schema._first_error(7, node, "rate"))
        self.assertIn("expected number", connector_schema._first_error("7", node, "rate"))

    def test_a_capability_outside_the_closed_set_is_refused(self):
        payload = fixture("valid.json")
        payload["capabilities"] = ["teleport"]
        message, _ = self.reject(payload)
        self.assertIn("capabilities[0]", message)


class FileShapeTest(_Rejects):
    def test_size_limit_is_refused_before_parsing_and_names_the_limit(self):
        payload = b'{"id": "' + b"a" * connector_schema.MAX_MANIFEST_BYTES + b'"}'
        message, _ = self.reject(payload)
        self.assertIn("262144", message)
        self.assertIn("limit", message)

    def test_json_syntax_error_reports_line_and_column(self):
        message, _ = self.reject(b'{"id": "x",\n  "name": }\n')
        self.assertIn("line 2 column", message)
        self.assertIn("expected valid JSON", message)

    def test_byte_order_mark_is_refused(self):
        message, _ = self.reject(b"\xef\xbb\xbf" + json.dumps(fixture("valid.json")).encode("utf-8"))
        self.assertIn("byte-order mark", message)

    def test_non_utf8_bytes_are_refused(self):
        message, _ = self.reject(b'{"id": "\xff\xfe"}')
        self.assertIn("expected UTF-8", message)

    def test_non_utf8_bytes_report_the_line_where_decoding_failed(self):
        """The offset that failed decoding is on line 3, not line 1 (#386 review B2).

        A byte offset is not a line number: before this fix every non-UTF-8 file
        reported ``line 1`` at the offset, so a manifest broken on its last line
        pointed the author at its first.
        """
        payload = b'{"id": "x",\n  "name": "y",\n  "description": "\xff"}\n'
        message, _ = self.reject(payload)
        self.assertIn("line 3 column", message)
        self.assertNotIn("line 1 ", message)

    def test_the_reading_descriptor_is_refused_a_symlink_swap(self):
        with mock.patch("os.open", side_effect=OSError(errno.ELOOP, "Too many levels of symbolic links")):
            with self.assertRaises(errors.ValidationError) as caught:
                connector_schema.load_manifest(FIXTURES / "valid.json")
        self.assertIn("symlink", str(caught.exception))

    def test_a_file_replaced_after_the_lstat_is_refused(self):
        real_fstat = os.fstat

        def swapped(handle):
            info = real_fstat(handle)
            return os.stat_result(tuple(info)[:2] + (info.st_ino + 1,) + tuple(info)[3:])

        with mock.patch("os.fstat", side_effect=swapped):
            with self.assertRaises(errors.ValidationError) as caught:
                connector_schema.load_manifest(FIXTURES / "valid.json")
        self.assertIn("changed while it was opened", str(caught.exception))

    def test_symlink_is_refused(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        target = Path(tmp.name) / "real.json"
        target.write_text(json.dumps(fixture("valid.json")), encoding="utf-8")
        link = Path(tmp.name) / "link.json"
        os.symlink(target, link)
        with self.assertRaises(errors.ValidationError) as caught:
            connector_schema.load_manifest(link)
        self.assertIn("symlink", str(caught.exception))

    def test_a_directory_is_refused_naming_the_path(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        with self.assertRaises(errors.ValidationError) as caught:
            connector_schema.load_manifest(Path(tmp.name))
        self.assertIn("not a regular file", str(caught.exception))

    def test_an_unreadable_file_is_unreadable_not_a_traceback(self):
        denied = PermissionError(13, "Permission denied")
        with mock.patch("os.open", side_effect=denied):
            with self.assertRaises(errors.ManifestUnreadable) as caught:
                connector_schema.load_manifest(FIXTURES / "valid.json")
        self.assertIn("cannot be read", str(caught.exception))
        self.assertIn("valid.json", str(caught.exception))
        self.assertEqual(caught.exception.code, "connector_manifest_unreadable")
        self.assertEqual(caught.exception.category, "internal")
        self.assertTrue(caught.exception.retryable)

    def test_a_fstat_failure_is_unreadable_not_a_traceback(self):
        """#387: a failing mount must not escape as ``OSError`` from ``load_manifest``.

        ``os.lstat`` and ``os.open`` already map ``OSError``; the descriptor is
        then stat-ed and drained with no handler at all, so an EIO from either
        call left ``main()`` as a bare traceback.

        #403: the failure is environmental, so it is retryable, not a 400.
        """
        failure = OSError(errno.EIO, "Input/output error")
        with mock.patch("os.fstat", side_effect=failure):
            with self.assertRaises(errors.ManifestUnreadable) as caught:
                connector_schema.load_manifest(FIXTURES / "valid.json")
        self.assertIn("connector manifest cannot be read", str(caught.exception))
        self.assertIn("valid.json", str(caught.exception))
        self.assertIn("Input/output error", str(caught.exception))
        self.assertEqual(caught.exception.code, "connector_manifest_unreadable")
        self.assertTrue(caught.exception.retryable)

    def test_a_read_failure_is_unreadable_not_a_traceback(self):
        """#387: the ``os.read`` drain loop has the same gap as ``os.fstat``."""
        failure = OSError(errno.EIO, "Input/output error")
        with mock.patch("os.read", side_effect=failure):
            with self.assertRaises(errors.ManifestUnreadable) as caught:
                connector_schema.load_manifest(FIXTURES / "valid.json")
        self.assertIn("connector manifest cannot be read", str(caught.exception))
        self.assertIn("valid.json", str(caught.exception))
        self.assertIn("Input/output error", str(caught.exception))
        self.assertEqual(caught.exception.code, "connector_manifest_unreadable")
        self.assertTrue(caught.exception.retryable)

    def test_an_lstat_failure_is_unreadable_not_a_traceback(self):
        """#403: the inspection step joins the same retryable family."""
        failure = OSError(errno.EIO, "Input/output error")
        with mock.patch("os.lstat", side_effect=failure):
            with self.assertRaises(errors.ManifestUnreadable) as caught:
                connector_schema.load_manifest(FIXTURES / "valid.json")
        self.assertIn("cannot be inspected", str(caught.exception))
        self.assertEqual(caught.exception.code, "connector_manifest_unreadable")

    def test_a_failing_close_does_not_replace_a_successful_read(self):
        """#403: closing a valid descriptor cannot turn a result into a traceback."""
        real_close = os.close

        def failing_close(descriptor):
            real_close(descriptor)
            raise OSError(errno.EIO, "Input/output error")

        with mock.patch("os.close", side_effect=failing_close):
            manifest, manifest_digest = connector_schema.load_manifest(
                FIXTURES / "valid.json"
            )
        self.assertEqual(manifest["id"], "echo.example")
        self.assertEqual(len(manifest_digest), 64)

    def test_a_failing_close_does_not_replace_a_framed_error(self):
        """#403: the close guard preserves the error the read path already framed."""
        read_failure = OSError(errno.EIO, "Input/output error")
        real_close = os.close

        def failing_close(descriptor):
            real_close(descriptor)
            raise OSError(errno.EIO, "close failed")

        with mock.patch("os.fstat", side_effect=read_failure):
            with mock.patch("os.close", side_effect=failing_close):
                with self.assertRaises(errors.ManifestUnreadable) as caught:
                    connector_schema.load_manifest(FIXTURES / "valid.json")
        self.assertIn("Input/output error", str(caught.exception))
        self.assertNotIn("close failed", str(caught.exception))

    def test_a_missing_path_is_a_not_found_error(self):
        with self.assertRaises(errors.NotFoundError) as caught:
            connector_schema.load_manifest(Path("/nonexistent/connector.json"))
        self.assertIn("connector.json", str(caught.exception))


class RegistryManifestTest(unittest.TestCase):
    def test_every_registry_manifest_validates(self):
        for connector_id in sorted(connectors.REGISTRY):
            with self.subTest(connector_id=connector_id):
                artifact = connector_schema.validate(connectors.manifest(connector_id))
                self.assertEqual(artifact[0]["id"], connector_id)

    def test_the_built_in_risk_vocabulary_is_in_the_schema(self):
        # The registry emits read/external; the SDK adds low/medium/high. A
        # mapping would change gate decisions, so the schema accepts both.
        self.assertIn("external", connector_schema.load_schema()["properties"]["actions"]["items"]["properties"]["risk"]["enum"])

    def test_a_local_connector_declares_the_shape_of_its_root(self):
        # ``manifest()`` emits ``local_path`` for every connector, so the
        # fail-closed schema has to declare it or no manifest validates (#450,
        # #451). The value is closed: an unknown root shape is refused.
        declared = connector_schema.load_schema()["properties"]["local_path"]
        self.assertEqual(declared["type"], "string")
        self.assertEqual(declared["enum"], ["file", "directory"])
        local = [cid for cid in sorted(connectors.REGISTRY) if connectors.get_connector(cid).auth == "local"]
        self.assertTrue(local)
        for connector_id in local:
            manifest = connectors.manifest(connector_id)
            self.assertIn(manifest["local_path"], ("file", "directory"))
            connector_schema.validate(manifest)
        base = connectors.manifest(local[0])
        with self.assertRaises(connector_schema.ManifestInvalid) as caught:
            connector_schema.validate(dict(base, local_path="socket"))
        self.assertIn("local_path", str(caught.exception))


class SchemaDocumentTest(unittest.TestCase):
    def test_an_unimplemented_keyword_is_refused_at_load(self):
        schema = json.loads(json.dumps(connector_schema.load_schema()))
        schema["properties"]["id"]["format"] = "hostname"
        with self.assertRaises(connector_schema.SchemaUnsupported) as caught:
            connector_schema._check_schema(schema)
        self.assertIn("format", str(caught.exception))

    def test_the_schema_document_ships_as_data_next_to_the_module(self):
        path = connector_schema.schema_path()
        self.assertEqual(path.name, "connector.v1.json")
        self.assertEqual(path.parent.name, "schema")
        self.assertEqual(json.loads(path.read_text(encoding="utf-8"))["title"], "connector manifest v1")

    def test_package_data_declares_the_schema_glob(self):
        declared = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn("[tool.setuptools.package-data]", declared)
        self.assertIn('"schema/*.json"', declared.replace("'", '"'))

    def test_the_schema_is_reached_one_path_segment_at_a_time(self):
        """3.9's traversable ``joinpath`` accepts one segment; the multisegment
        form raises ``TypeError: joinpath() takes 2 positional arguments but 3
        were given`` on that interpreter (CI's `test (3.9)` job, run 47651526190).
        """

        class SingleSegment:
            def __init__(self):
                self.segments = []

            def joinpath(self, *parts):
                if len(parts) != 1:
                    raise TypeError(
                        "joinpath() takes 2 positional arguments but {} were given".format(
                            len(parts) + 1
                        )
                    )
                self.segments.extend(parts)
                return self

            def read_text(self, encoding="utf-8"):
                return (ROOT / "daythread" / "schema" / "connector.v1.json").read_text(
                    encoding=encoding
                )

        fake = SingleSegment()
        with mock.patch.object(connector_schema.resources, "files", return_value=fake):
            connector_schema._schema_text.cache_clear()
            self.addCleanup(connector_schema._schema_text.cache_clear)
            self.assertEqual(connector_schema.load_schema()["title"], "connector manifest v1")
        self.assertEqual(fake.segments, ["schema", "connector.v1.json"])

    def test_the_schema_loads_from_an_installed_layout(self):
        """A wheel is the package plus its data at the same relative path.

        Instead of building a wheel (which needs the build backend and the
        network on 3.12), the package tree is copied into a temp directory and
        zipped the way a wheel is laid out; the subprocess imports the copy with
        the source checkout absent from ``sys.path``.
        """
        with tempfile.TemporaryDirectory() as tmp:
            stage = Path(tmp) / "stage"
            site = stage / "site-packages"
            package = site / "daythread"
            package.mkdir(parents=True)
            for source in (ROOT / "daythread").glob("*.py"):
                (package / source.name).write_bytes(source.read_bytes())
            (package / "schema").mkdir()
            for source in (ROOT / "daythread" / "schema").iterdir():
                (package / "schema" / source.name).write_bytes(source.read_bytes())
            wheel_like = Path(tmp) / "daythread-0.0.0-py3-none-any.whl"
            with zipfile.ZipFile(wheel_like, "w") as archive:
                for source in site.rglob("*"):
                    archive.write(source, source.relative_to(site).as_posix())
            example = Path(tmp) / "connector.json"
            example.write_bytes(EXAMPLE.read_bytes())
            script = (
                "import sys, json\n"
                "from daythread import connector_schema\n"
                "manifest, digest = connector_schema.load_manifest(sys.argv[1])\n"
                "print(json.dumps({'id': manifest['id'], 'digest': digest,"
                " 'module': connector_schema.__file__}))\n"
            )
            env = dict(os.environ)
            env["PYTHONPATH"] = str(wheel_like)
            env.pop("DAYTHREAD_HOME", None)
            result = subprocess.run(
                [sys.executable, "-c", script, str(example)],
                cwd=tmp,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            payload = json.loads(result.stdout)
            self.assertEqual(payload["id"], "example.echo")
            self.assertIn(".whl", payload["module"])


class CommandTest(unittest.TestCase):
    def test_cli_prints_the_schema_version_and_digest(self):
        code, out, err = run_cli(["connector", "validate", str(EXAMPLE)])
        self.assertEqual(code, 0, err)
        self.assertIn("connector.v1", out)
        self.assertIn(connector_schema.load_manifest(EXAMPLE)[1], out)

    def test_cli_json_form(self):
        code, out, err = run_cli(["--json", "connector", "validate", str(EXAMPLE)])
        self.assertEqual(code, 0, err)
        payload = json.loads(out)
        self.assertEqual(payload["ok"], True)
        self.assertEqual(payload["schema"], "connector.v1")
        self.assertEqual(payload["id"], "example.echo")
        self.assertEqual(payload["version"], "1.0.0")
        self.assertRegex(payload["digest"], r"^[0-9a-f]{64}$")

    def test_the_json_flag_is_accepted_after_the_subcommand(self):
        """The documented interface is `validate <path> [--json]` (#386 review B1).

        The global flag only works before the command, so a scripted consumer
        following the docs got `unrecognized arguments: --json` and exit 2.
        """
        code, out, err = run_cli(["connector", "validate", str(EXAMPLE), "--json"])
        self.assertEqual(code, 0, err)
        payload = json.loads(out)
        self.assertEqual(payload["ok"], True)
        self.assertEqual(payload["id"], "example.echo")
        self.assertRegex(payload["digest"], r"^[0-9a-f]{64}$")

    def test_a_refusal_after_the_subcommand_is_a_problem_document(self):
        code, out, err = run_cli(
            ["connector", "validate", str(FIXTURES / "missing_fields.json"), "--json"]
        )
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        document = json.loads(err.splitlines()[0])
        self.assertEqual(document["code"], "connector_manifest_invalid")

    def test_cli_refusal_names_the_file_the_json_path_and_the_expectation(self):
        code, out, err = run_cli(["connector", "validate", str(FIXTURES / "bad_risk.json")])
        self.assertEqual(code, 1)
        self.assertIn("bad_risk.json", err)
        self.assertIn("actions[1].risk: expected one of", err)
        self.assertEqual(out, "")

    def test_cli_json_refusal_writes_the_problem_document_to_stderr(self):
        code, out, err = run_cli(
            ["--json", "connector", "validate", str(FIXTURES / "missing_fields.json")]
        )
        self.assertEqual(code, 1)
        document = json.loads(err.splitlines()[0])
        self.assertEqual(document["code"], "connector_manifest_invalid")

    def test_a_read_failure_is_framed_and_exits_one(self):
        """#387: the promise of ``cli.py`` framing, not a traceback, on a bad mount."""
        failure = OSError(errno.EIO, "Input/output error")
        with mock.patch("os.read", side_effect=failure):
            code, out, err = run_cli(["connector", "validate", str(EXAMPLE)])
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertIn("error: connector manifest cannot be read", err)
        self.assertIn("code: connector_manifest_unreadable", err)
        self.assertIn("retryable=true", err)
        self.assertIn("next: ", err)
        self.assertNotIn("Traceback", err)

    def test_a_read_failure_in_json_form_is_a_problem_document(self):
        failure = OSError(errno.EIO, "Input/output error")
        with mock.patch("os.read", side_effect=failure):
            code, out, err = run_cli(["connector", "validate", str(EXAMPLE), "--json"])
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        document = json.loads(err.splitlines()[0])
        self.assertEqual(document["code"], "connector_manifest_unreadable")
        self.assertEqual(document["status"], 500)
        self.assertTrue(document["retryable"])
        self.assertIn("Input/output error", document["detail"])

    def test_validate_opens_no_database_and_no_socket(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            database = home / "daythread.db"

            def explode(*args, **kwargs):
                raise AssertionError("validate opened a socket")

            with mock.patch.object(socket, "socket", explode):
                code, out, err = run_cli(
                    ["--home", str(home), "--db", str(database), "connector", "validate", str(EXAMPLE)]
                )
            self.assertEqual(code, 0, err)
            self.assertFalse(home.exists(), "validate created the home directory")
            self.assertFalse(database.exists(), "validate created a database")


class CatalogueTest(unittest.TestCase):
    def test_manifest_invalid_is_in_the_error_catalogue(self):
        entry = errors.CATALOG["connector_manifest_invalid"]
        self.assertEqual(entry.category, "usage")
        self.assertFalse(entry.retryable)
        self.assertTrue(entry.remediation)
        self.assertIsInstance(connector_schema.ManifestInvalid("x"), errors.ValidationError)
        self.assertEqual(connector_schema.ManifestInvalid("x").code, "connector_manifest_invalid")

    def test_errors_document_is_regenerated(self):
        self.assertIn("connector_manifest_invalid", errors.render_catalog())
