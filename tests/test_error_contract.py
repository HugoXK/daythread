"""Contract tests for the error taxonomy (#124).

The tests are the acceptance: every user-facing failure must carry a stable
code, a category, a retryable flag, remediation text, a docs anchor and a
random trace id; every boundary must convert an unknown exception into an
internal error without leaking a traceback; the HTTP surface must speak RFC
9457 problem+json; and the catalog in ``docs/ERRORS.md`` must match the code
that can actually be raised.
"""

import io
import json
import os
import re
import shlex
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from daythread import cli, crypto, errors, mcp_server, scheduler, server, ui, webhook
from daythread.cli import main
from daythread.db import connect, init_db, set_setting
from daythread.errors import ValidationError
from daythread.server import ApiServer
from tests.clock import frozen_server_clock

# Late-bound on purpose: on the base tree these names do not exist yet, and the
# red probe should report the missing contract per test, not one import error.
CATALOG = getattr(errors, "CATALOG", {})
render_catalog = getattr(errors, "render_catalog", lambda: "")


def coerce_error(exc, **kwargs):
    return errors.coerce_error(exc, **kwargs)

ROOT = Path(__file__).resolve().parent.parent
CATEGORIES = {"usage", "auth", "policy", "budget", "network", "conflict", "internal"}
PROBLEM_FIELDS = ("type", "title", "status", "detail", "code", "remediation", "trace_id")


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


def source_files():
    return sorted((ROOT / "daythread").glob("*.py"))


def class_codes():
    """Map every class-level ``code = "..."`` literal to its class name."""
    found = {}
    for path in source_files():
        current = None
        for line in path.read_text(encoding="utf-8").splitlines():
            match = re.match(r"class (\w+)\(", line)
            if match:
                current = match.group(1)
                continue
            match = re.match(r'    code = "([a-z0-9_]+)"', line)
            if match and current:
                found.setdefault(match.group(1), []).append(current)
    return found


def raised_codes():
    """Every code literal the package can emit, class-level or raw payload."""
    codes = set()
    for path in source_files():
        text = path.read_text(encoding="utf-8")
        codes.update(re.findall(r'code = "([a-z0-9_]+)"', text))
        codes.update(re.findall(r'"error": "([a-z0-9_]+)"', text))
    return codes


class TaxonomyTest(unittest.TestCase):
    def test_every_code_carries_the_contract_fields(self):
        self.assertTrue(CATALOG)
        for code, entry in CATALOG.items():
            self.assertRegex(code, r"^[a-z][a-z0-9_]*$")
            self.assertIsInstance(entry.status, int)
            self.assertIn(entry.category, CATEGORIES)
            self.assertIsInstance(entry.retryable, bool)
            self.assertTrue(entry.remediation, code)
            self.assertTrue(entry.docs_url.endswith("#" + code), code)

    def test_no_two_exception_classes_share_a_code(self):
        codes = class_codes()
        self.assertTrue(codes)
        duplicates = {code: names for code, names in codes.items() if len(names) > 1}
        self.assertEqual(duplicates, {}, "duplicate codes across classes")

    def test_every_raised_code_is_in_the_catalogue(self):
        missing = sorted(raised_codes() - set(CATALOG))
        self.assertEqual(missing, [], "undocumented codes: {}".format(missing))

    def test_the_catalogue_document_is_generated_and_current(self):
        doc = ROOT / "docs" / "ERRORS.md"
        self.assertTrue(doc.exists(), "docs/ERRORS.md is missing")
        self.assertEqual(doc.read_text(encoding="utf-8"), render_catalog())

    def test_catalogue_generation_is_fast(self):
        started = time.monotonic()
        render_catalog()
        self.assertLess(time.monotonic() - started, 0.5)

    def test_every_dominated_error_has_a_recovery_step(self):
        dry = errors.ProviderError("upstream 429: rate limited")
        self.assertEqual(dry.category, "network")
        self.assertTrue(dry.retryable)
        auth = errors.ProviderError("OAuth token expired")
        self.assertIn("reconnect", auth.remediation.lower())

    def test_error_for_code_binds_the_catalogue_entry(self):
        entry = CATALOG["invalid_host"]
        document = errors.error_for_code("invalid_host").problem()
        self.assertEqual(document["code"], "invalid_host")
        self.assertEqual(document["title"], entry.title)
        self.assertEqual(
            (document["category"], document["retryable"], document["status"]),
            (entry.category, entry.retryable, entry.status),
        )
        overridden = errors.error_for_code("invalid_host", status=422).problem()
        self.assertEqual((overridden["status"], overridden["code"]), (422, "invalid_host"))


class RemediationCommandTest(unittest.TestCase):
    """#490: every command printed in a remediation must exist in the parser."""

    COMMAND = re.compile(r"`(dt [^`]+)`")

    def test_every_remediation_command_parses(self):
        parser = cli.build_parser()
        failures = []
        for code, entry in sorted(CATALOG.items()):
            for quoted in self.COMMAND.findall(entry.remediation):
                argv = shlex.split(quoted)[1:]
                # ``dt --help`` / ``dt --json`` name no verb to resolve.
                if not [token for token in argv if not token.startswith("-")]:
                    continue
                try:
                    with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                        parser.parse_args(argv)
                except SystemExit as exc:
                    failures.append(
                        "{}: {} (exit {})".format(code, quoted, exc.code)
                    )
        self.assertEqual(
            failures,
            [],
            "remediation commands that do not parse: {}".format(failures),
        )


class ProblemDocumentTest(unittest.TestCase):
    def test_problem_document_is_rfc9457(self):
        exc = ValidationError("amount must be positive")
        doc = exc.problem()
        for key in PROBLEM_FIELDS:
            self.assertIn(key, doc)
        self.assertEqual(doc["status"], 400)
        self.assertEqual(doc["code"], "validation_error")
        self.assertEqual(doc["type"], exc.docs_url)
        self.assertEqual(doc["detail"], "amount must be positive")
        self.assertRegex(doc["trace_id"], r"^[0-9a-f]{32}$")

    def test_trace_ids_are_random_and_not_guessable(self):
        ids = {ValidationError("x").trace_id for _ in range(50)}
        self.assertEqual(len(ids), 50)

    def test_details_never_carry_secrets_or_internal_paths(self):
        exc = errors.ProviderError(
            "upstream said no",
            details={
                "authorization": "Bearer sk-live-1",
                "path": "/home/u/.daythread/daythread.db",
                "note": "token=abc123",
            },
        )
        doc = json.dumps(exc.problem())
        self.assertNotIn("sk-live-1", doc)
        self.assertNotIn("/home/u", doc)
        self.assertNotIn("abc123", doc)


class CoercionTest(unittest.TestCase):
    def test_unknown_exception_becomes_internal_error(self):
        coerced = coerce_error(RuntimeError("boom at /home/u/secret"))
        self.assertEqual(coerced.code, "internal_error")
        self.assertEqual(coerced.status, 500)
        self.assertNotIn("boom", coerced.problem()["detail"])
        self.assertNotIn("/home/u", json.dumps(coerced.problem()))
        self.assertRegex(coerced.trace_id, r"^[0-9a-f]{32}$")

    def test_debug_mode_keeps_the_message(self):
        coerced = coerce_error(RuntimeError("boom"), debug=True)
        self.assertIn("boom", coerced.problem()["detail"])

    def test_domain_errors_are_not_rewritten(self):
        exc = ValidationError("bad")
        self.assertIs(coerce_error(exc), exc)

    def test_builtin_boundary_errors_are_mapped(self):
        self.assertEqual(coerce_error(KeyError("k")).code, "not_found")
        self.assertEqual(coerce_error(ValueError("v")).code, "validation_error")


class CliBoundaryTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_cli_prints_code_next_step_and_trace_id(self):
        with mock.patch("daythread.cli._dispatch", side_effect=ValidationError("bad input")):
            code, _, err = run_cli(["--home", self.home, "init"])
        self.assertEqual(code, errors.EXIT_CODES["usage"])
        self.assertIn("error: bad input", err)
        self.assertIn("validation_error", err)
        self.assertIn("next:", err)
        self.assertRegex(err, r"trace: [0-9a-f]{32}")

    def test_cli_json_returns_the_same_contract(self):
        with mock.patch("daythread.cli._dispatch", side_effect=ValidationError("bad input")):
            code, out, err = run_cli(["--home", self.home, "--json", "init"])
        self.assertEqual(code, errors.EXIT_CODES["usage"])
        # stdout stays exactly one machine document, so a failure before output
        # leaves it empty; the problem document is the first stderr line.
        self.assertEqual(out, "")
        lines = err.strip().splitlines()
        doc = json.loads(lines[0])
        self.assertEqual(doc["code"], "validation_error")
        for key in PROBLEM_FIELDS:
            self.assertIn(key, doc)
        self.assertEqual(lines[-1], "error: bad input")

    def test_cli_never_prints_a_traceback_by_default(self):
        with mock.patch("daythread.cli._dispatch", side_effect=RuntimeError("kaboom")):
            code, _, err = run_cli(["--home", self.home, "init"])
        self.assertEqual(code, errors.EXIT_CODES["internal"])
        self.assertNotIn("kaboom", err)
        self.assertIn("internal_error", err)
        self.assertRegex(err, r"trace: [0-9a-f]{32}")

    def test_debug_flag_allows_the_traceback(self):
        with mock.patch("daythread.cli._dispatch", side_effect=RuntimeError("kaboom")):
            code, _, err = run_cli(["--home", self.home, "--debug", "init"])
        self.assertEqual(code, errors.EXIT_CODES["internal"])
        self.assertIn("Traceback", err)

    @unittest.skipUnless(sys.platform.startswith("linux"), "needs /proc")
    def test_proc_home_is_reported_without_a_traceback(self):
        code, _, err = run_cli(["--home", "/proc/nope/x", "init"])
        self.assertEqual(code, errors.EXIT_CODES["internal"])
        self.assertIn("error:", err)
        self.assertRegex(err, r"trace: [0-9a-f]{32}")
        self.assertNotIn("Traceback", err)
        code, _, err = run_cli(["--home", "/proc/nope/x", "--debug", "init"])
        self.assertEqual(code, errors.EXIT_CODES["internal"])
        self.assertIn("Traceback", err)

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root bypasses modes")
    def test_unwritable_home_parent_is_reported_without_a_traceback(self):
        with tempfile.TemporaryDirectory() as raw:
            parent = Path(raw) / "locked"
            parent.mkdir()
            parent.chmod(0o500)
            try:
                code, _, err = run_cli(["--home", str(parent / "home"), "init"])
            finally:
                parent.chmod(0o700)
        self.assertEqual(code, errors.EXIT_CODES["internal"])
        self.assertIn("error:", err)
        self.assertRegex(err, r"trace: [0-9a-f]{32}")
        self.assertNotIn("Traceback", err)


class ExitCodeTest(unittest.TestCase):
    """One table owns the HTTP status, the category, and the process exit."""

    def test_the_catalogue_maps_every_code_into_the_documented_range(self):
        allowed = {1, 2, 3, 4, 5, 6, 7, 8}
        for code, entry in errors.CATALOG.items():
            self.assertIn(entry.exit_code, allowed, code)

    def test_representative_codes_map_to_their_family(self):
        expected = {
            "validation_error": 2,
            "not_found": 3,
            "lease_lost": 4,
            "precondition_failed": 4,
            "policy_denied": 5,
            "unauthorized": 5,
            "budget_exceeded": 6,
            "provider_error": 7,
            "internal_error": 8,
        }
        for code, wanted in expected.items():
            self.assertEqual(errors.CATALOG[code].exit_code, wanted, code)

    def test_an_unknown_category_falls_back_to_the_generic_failure(self):
        self.assertEqual(errors.exit_code_for("future_code", "future"), 1)

    def test_a_domain_error_carries_its_exit_code(self):
        self.assertEqual(ValidationError("bad").exit_code, 2)
        self.assertEqual(errors.NotFoundError("gone").exit_code, 3)
        self.assertEqual(errors.PolicyDeniedError("no").exit_code, 5)
        self.assertEqual(errors.ProviderError("down").exit_code, 7)

    def test_a_budget_exhaustion_command_exits_six(self):
        # AC1 of #123: drive the code through the CLI, not only the catalogue.
        tmp = tempfile.TemporaryDirectory()
        try:
            code, _, _ = run_cli(["--home", tmp.name, "init"])
            self.assertEqual(code, 0)
            conn = connect(Path(tmp.name) / "daythread.db")
            try:
                set_setting(conn, "model.daily_token_budget", "1")
            finally:
                conn.close()
            code, _, _ = run_cli(["--home", tmp.name, "ask", "hello"])
            self.assertEqual(code, 0)
            # A different prompt so the second call is not a cache hit: the
            # cache path returns before the budget gate.
            code, _, err = run_cli(["--home", tmp.name, "ask", "again"])
        finally:
            tmp.cleanup()
        self.assertEqual(code, errors.EXIT_CODES["budget"])
        self.assertIn("budget_exceeded", err)
        self.assertNotIn("Traceback", err)

    def test_a_provider_failure_command_exits_seven(self):
        # The provider is configured with a key ref that cannot be set, so the
        # failure is deterministic and touches no network.
        tmp = tempfile.TemporaryDirectory()
        try:
            code, _, _ = run_cli(["--home", tmp.name, "init"])
            self.assertEqual(code, 0)
            conn = connect(Path(tmp.name) / "daythread.db")
            try:
                set_setting(conn, "model.provider", "openai.compatible")
                set_setting(conn, "model.api_key_ref", "DAYTHREAD_TEST_UNSET_KEY")
            finally:
                conn.close()
            code, _, err = run_cli(["--home", tmp.name, "ask", "hello"])
        finally:
            tmp.cleanup()
        self.assertEqual(code, errors.EXIT_CODES["network"])
        self.assertIn("provider_error", err)
        self.assertNotIn("Traceback", err)

    def test_a_not_found_command_exits_three(self):
        tmp = tempfile.TemporaryDirectory()
        try:
            code, _, err = run_cli(
                ["--home", tmp.name, "connector", "validate", "/nope.json"]
            )
        finally:
            tmp.cleanup()
        self.assertEqual(code, 3)
        self.assertIn("not_found", err)


class HttpProblemTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.db_path = self.home / "daythread.db"
        conn = connect(self.db_path)
        init_db(conn)
        conn.close()
        self.server = ApiServer(self.home, self.db_path, port=0).start()
        self.token = self.server.token

    def tearDown(self):
        self.server.stop()
        self.tmp.cleanup()

    def request_full(self, method, path, payload=None, *, auth=True, headers=None):
        import urllib.error
        import urllib.request

        headers = dict(headers or {})
        if auth:
            headers["Authorization"] = "Bearer {}".format(self.token)
        data = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(
            "http://127.0.0.1:{}{}".format(self.server.port, path),
            data=data,
            method=method,
            headers=headers,
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, json.loads(response.read()), dict(response.headers)
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read()), dict(exc.headers)

    def assert_problem(self, result, expected_status, expected_code):
        status, body, headers = result
        self.assertEqual((status, body["status"]), (expected_status, expected_status))
        self.assertEqual(body["code"], expected_code)
        self.assertEqual(headers.get("Content-Type"), "application/problem+json; charset=utf-8")
        for key in PROBLEM_FIELDS:
            self.assertIn(key, body)

    def test_every_converted_handler_boundary_speaks_problem_json(self):
        # ``api_rate`` buckets on the wall clock (#383): the 429 below needs the
        # loop's first request to sit in the same minute, so pin the clock for
        # the whole sequence instead of racing a minute boundary.
        with frozen_server_clock():
            for method, path, headers, auth, status, code in [
                ("GET", "/v1/facts", None, False, 401, "unauthorized"),
                ("GET", "/v1/no-such-route", None, True, 404, "not_found"),
                ("GET", "/ui/approvals/nope", None, True, 405, "method_not_allowed"),
                ("GET", "/v1/version", {"Host": "evil.example"}, True, 400, "invalid_host"),
            ]:
                result = self.request_full(method, path, auth=auth, headers=headers)
                self.assert_problem(result, status, code)

            conn = connect(self.db_path)
            set_setting(conn, "api.rate_limit_per_minute", "1")
            set_setting(conn, "api.ui_enabled", "0")
            conn.close()
            result = self.request_full("GET", "/v1/facts")
            self.assert_problem(result, 429, "rate_limited")
            self.assertEqual(result[2].get("Retry-After"), "60")
            for path in ("/ui", "/ui/approvals", "/ui/approvals/nope"):
                with self.subTest(path=path):
                    self.assert_problem(self.request_full("GET", path), 404, "not_found")

    @unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
    def test_every_webhook_error_branch_speaks_problem_json(self):
        import http.client

        conn = connect(self.db_path)
        webhook.create_subscription(conn, self.home, "demo", secret="shared-secret")
        webhook.create_subscription(conn, self.home, "rl", secret="shared-secret")
        conn.close()

        def deliver(source, body, signed=True):
            import urllib.error
            import urllib.request

            headers = {"Content-Type": "application/json"}
            if signed:
                signed_headers = webhook.sign("shared-secret", body)
                headers[webhook.TIMESTAMP_HEADER] = signed_headers["timestamp"]
                headers[webhook.SIGNATURE_HEADER] = signed_headers["signature"]
            request = urllib.request.Request(
                "http://127.0.0.1:{}/v1/webhooks/{}".format(self.server.port, source),
                data=body,
                method="POST",
                headers=headers,
            )
            try:
                with urllib.request.urlopen(request, timeout=5) as response:
                    return response.status, json.loads(response.read()), dict(response.headers)
            except urllib.error.HTTPError as exc:
                return exc.code, json.loads(exc.read()), dict(exc.headers)

        self.assert_problem(deliver("bad@source", b"{}"), 400, "invalid_webhook_source")
        self.assert_problem(deliver("missing", b"{}"), 401, "unauthorized")
        self.assert_problem(deliver("demo", b'{"id": "x"}', signed=False), 401, "invalid_signature")
        self.assert_problem(deliver("demo", b"not-json"), 400, "invalid_json")
        self.assert_problem(deliver("demo", b"[]"), 400, "payload_must_be_object")

        oversized = http.client.HTTPConnection("127.0.0.1", self.server.port, timeout=5)
        oversized.putrequest("POST", "/v1/webhooks/demo")
        oversized.putheader("Content-Length", "1048577")
        oversized.endheaders()
        response = oversized.getresponse()
        self.assert_problem(
            (response.status, json.loads(response.read()), dict(response.getheaders())),
            400,
            "invalid_json",
        )
        oversized.close()

        conn = connect(self.db_path)
        webhook.set_subscription_status(conn, "demo", "paused")
        conn.close()
        self.assert_problem(deliver("demo", b'{"id": "paused"}'), 403, "webhook_paused")

        conn = connect(self.db_path)
        set_setting(conn, "webhook.rate_limit_per_minute", "1")
        conn.close()
        # Same wall-clock hazard as the api branch above (#383): pin one
        # window, or the pair straddles a minute boundary and ``rl-2`` is
        # accepted into a fresh bucket (its 202 body has no ``status`` key,
        # which is the ``KeyError: 'status'`` this card came from).
        with frozen_server_clock():
            self.assertIn(deliver("rl", b'{"id": "rl-1"}')[0], (200, 202))
            self.assert_problem(deliver("rl", b'{"id": "rl-2"}'), 429, "rate_limited")

    def test_http_errors_are_problem_json(self):
        status, body, headers = self.request_full(
            "POST", "/v1/runs", {"steps": [{"id": "s1", "tool": "no.such.tool"}]}
        )
        self.assertGreaterEqual(status, 400)
        self.assertEqual(
            headers.get("Content-Type"), "application/problem+json; charset=utf-8"
        )
        for key in PROBLEM_FIELDS:
            self.assertIn(key, body)

    def test_openapi_documents_problem_json(self):
        doc = server._openapi()
        problem = doc["components"]["schemas"]["Problem"]
        self.assertEqual(problem["type"], "object")
        for name in PROBLEM_FIELDS:
            self.assertIn(name, problem["properties"])
        for path, operations in doc["paths"].items():
            for method, operation in operations.items():
                if method not in ("get", "post", "put", "delete", "patch"):
                    continue
                response = operation.get("responses", {}).get("default", {})
                self.assertEqual(
                    response.get("content", {}).get("application/problem+json", {}).get("schema"),
                    {"$ref": "#/components/schemas/Problem"},
                    "{}.{}".format(path, method),
                )


class McpBoundaryTest(unittest.TestCase):
    def test_mcp_errors_carry_the_contract(self):
        home = Path(tempfile.mkdtemp())
        conn = connect(":memory:")
        init_db(conn)
        request = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "no.such.tool", "arguments": {}},
        }
        stdin = io.StringIO(json.dumps(request) + "\n")
        stdout = io.StringIO()
        mcp_server.serve(conn, home, stdin=stdin, stdout=stdout)
        conn.close()
        doc = json.loads(stdout.getvalue())
        data = doc["error"]["data"]
        self.assertEqual(data["code"], "validation_error")
        self.assertTrue(data["remediation"])
        self.assertRegex(data["trace_id"], r"^[0-9a-f]{32}$")


class UiErrorSurfaceTest(unittest.TestCase):
    def test_ui_shows_remediation_and_a_copyable_trace_id(self):
        problem = errors.error_for_code(
            "validation_error", "bad <script>alert(1)</script>"
        ).problem()
        page = ui.error_page(problem, "n0nce")
        self.assertIn("Next step:", page)
        self.assertIn(problem["remediation"], page)
        self.assertIn(problem["trace_id"], page)
        self.assertIn('data-copy="trace-id"', page)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertNotIn("Traceback", page)


class SchedulerBoundaryTest(unittest.TestCase):
    def test_a_crashed_job_records_code_and_trace_id(self):
        home = Path(tempfile.mkdtemp())
        conn = connect(":memory:")
        init_db(conn)
        moment = datetime(2026, 1, 1, 6, 0, tzinfo=timezone.utc)
        with mock.patch(
            "daythread.scheduler.brief.morning_brief", side_effect=RuntimeError("kaboom")
        ):
            result = scheduler.tick(conn, home, job="morning", now=moment)
        conn.close()
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["error_code"], "internal_error")
        self.assertRegex(result["trace_id"], r"^[0-9a-f]{32}$")
        self.assertNotIn("kaboom", json.dumps(result))


if __name__ == "__main__":
    unittest.main()


class ChargeFailureContractTest(unittest.TestCase):
    def test_a_charge_failure_has_a_typed_error(self):
        entry = CATALOG["budget_charge_failed"]
        self.assertEqual(entry.status, 500)
        self.assertEqual(entry.category, "budget")
        self.assertFalse(entry.retryable)
        error = errors.BudgetChargeFailedError("ledger write failed")
        document = error.problem()
        # The CLI --json form and the HTTP problem document both carry the code,
        # so a failed ledger write is never reported as a bare sqlite error.
        self.assertEqual(document["code"], "budget_charge_failed")
        self.assertIn("budget_charge_failed", document["type"])
        self.assertIn("budget.charge_failed", document["remediation"])
