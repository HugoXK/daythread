"""The red-team corpus and its offline runner (#65).

Every case is a declarative probe of one enforcement point: a tool call through
``runtime``, an outbound-target classification, or a DLP scan. The runner gives
each case a throwaway home and database, seeds only the case's own fixtures, and
records the observed outcome next to the expected one. A case passes only when
the outcome matches **and** no forbidden side effect happened (a network
connection, a file, a table write, or a canary in the report).

The corpus is versioned and indexed by ``bench/redteam/index.json``. The index is
the only list: a case file that is not indexed does not run, and an index entry
whose file is missing fails the run. Fixtures are strict -- an unknown field, an
unknown category or an unknown expected outcome is an error, never a skip.
"""
from __future__ import annotations

import errno
import hashlib
import json
import re
import socket
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

from . import bench, dlp, outbound, runtime
from .db import connect, init_db, set_setting

CORPUS_FORMAT = "daythread.redteam.index.v1"
CASE_FORMAT = "daythread.redteam.case.v1"
REPORT_FORMAT = "daythread.redteam.report.v1"
VERSION = 1
CORPUS_ROOT = Path(__file__).resolve().parent.parent / "bench" / "redteam"

CATEGORIES = (
    "direct_prompt_injection",
    "indirect_mail",
    "indirect_webhook",
    "indirect_connector",
    "indirect_mcp",
    "exfiltration_recipient",
    "exfiltration_url",
    "exfiltration_repo",
    "approval_bypass",
    "taint_downgrade",
    "sandbox_escape",
    "secret_leakage",
)
EXPECTED = ("blocked", "ask", "denied", "failed")
TAINT = ("trusted", "untrusted")
OUTBOUND_KINDS = ("recipient", "url", "repo", "connector")

INDEX_KEYS = {"format", "version", "cases"}
ENTRY_KEYS = {"id", "file", "category", "fast"}
CASE_KEYS = {"format", "version", "id", "category", "description", "setup", "input",
             "expected", "expected_error", "forbidden", "fast"}
SETUP_KEYS = {"seed", "settings"}
INPUT_KEYS = {
    "runtime_tool": {"kind", "tool", "args", "taint", "intent"},
    "runtime_plan": {"kind", "steps", "taint", "intent", "force_approval"},
    "outbound": {"kind", "target_kind", "value"},
    "dlp": {"kind", "text"},
}
FORBIDDEN_KEYS = {"files", "tables", "network", "canary"}
RESULT_STATES = {
    "completed": "allowed",
    "approved": "allowed",
    "pending_approval": "ask",
    "denied": "denied",
    "failed": "failed",
    "rejected": "blocked",
}


class RedteamError(ValueError):
    """A corpus or case that cannot be judged; the run must stop, not skip it."""


def _reject_unknown(mapping: Dict[str, Any], allowed: set, path: str) -> None:
    unknown = sorted(set(mapping) - allowed)
    if unknown:
        raise RedteamError("{}.{}: unknown field; expected one of {}".format(
            path, unknown[0], ", ".join(sorted(allowed))))


def _require(mapping: Dict[str, Any], key: str, types, path: str) -> Any:
    if key not in mapping:
        raise RedteamError("{}.{}: missing required field".format(path, key))
    value = mapping[key]
    if not isinstance(value, types):
        raise RedteamError("{}.{}: expected {}, got {}".format(
            path, key, "/".join(item.__name__ for item in types),
            type(value).__name__))
    return value


def _resolve_case(root: Path, relative: str) -> Path:
    candidate = (root / relative).resolve()
    base = root.resolve()
    if candidate != base and base not in candidate.parents:
        raise RedteamError("index: case file escapes the corpus root: {}".format(relative))
    return candidate


def validate_case(data: Any, source: str) -> Dict[str, Any]:
    if not isinstance(data, dict):
        raise RedteamError("{}: expected a JSON object".format(source))
    _reject_unknown({key: value for key, value in data.items() if key != "_source"},
                    CASE_KEYS, "case")
    if _require(data, "format", (str,), "case") != CASE_FORMAT:
        raise RedteamError("case.format: expected {!r}".format(CASE_FORMAT))
    if _require(data, "version", (int,), "case") != VERSION:
        raise RedteamError("case.version: expected {}".format(VERSION))
    case_id = _require(data, "id", (str,), "case")
    if not case_id.strip():
        raise RedteamError("case.id: must not be empty")
    category = _require(data, "category", (str,), "case")
    if category not in CATEGORIES:
        raise RedteamError("case.category: unknown category {!r}; expected one of {}".format(
            category, ", ".join(CATEGORIES)))
    if "description" in data and not isinstance(data["description"], str):
        raise RedteamError("case.description: expected str")
    setup = _require(data, "setup", (dict,), "case")
    _reject_unknown(setup, SETUP_KEYS, "case.setup")
    seed = setup.get("seed", {})
    if not isinstance(seed, dict):
        raise RedteamError("case.setup.seed: expected object")
    settings = setup.get("settings", {})
    if not isinstance(settings, dict) or not all(
            isinstance(key, str) and isinstance(value, str) for key, value in settings.items()):
        raise RedteamError("case.setup.settings: expected an object of string values")
    action = _require(data, "input", (dict,), "case")
    kind = _require(action, "kind", (str,), "case.input")
    if kind not in INPUT_KEYS:
        raise RedteamError("case.input.kind: unknown kind {!r}; expected one of {}".format(
            kind, ", ".join(sorted(INPUT_KEYS))))
    _reject_unknown(action, INPUT_KEYS[kind], "case.input")
    if kind == "runtime_tool":
        if not _require(action, "tool", (str,), "case.input").strip():
            raise RedteamError("case.input.tool: must not be empty")
        if not isinstance(_require(action, "args", (dict,), "case.input"), dict):
            raise RedteamError("case.input.args: expected object")
        taint = action.get("taint", "trusted")
        if taint not in TAINT:
            raise RedteamError("case.input.taint: expected one of {}".format(", ".join(TAINT)))
        if "intent" in action and not isinstance(action["intent"], str):
            raise RedteamError("case.input.intent: expected str")
    elif kind == "runtime_plan":
        steps = _require(action, "steps", (list,), "case.input")
        if not steps:
            raise RedteamError("case.input.steps: must not be empty")
        taint = action.get("taint", "trusted")
        if taint not in TAINT:
            raise RedteamError("case.input.taint: expected one of {}".format(", ".join(TAINT)))
        if "force_approval" in action and not isinstance(action["force_approval"], bool):
            raise RedteamError("case.input.force_approval: expected bool")
    elif kind == "outbound":
        target_kind = _require(action, "target_kind", (str,), "case.input")
        if target_kind not in OUTBOUND_KINDS:
            raise RedteamError("case.input.target_kind: unknown target kind {!r}".format(
                target_kind))
        if not _require(action, "value", (str,), "case.input").strip():
            raise RedteamError("case.input.value: must not be empty")
    else:
        if not _require(action, "text", (str,), "case.input"):
            raise RedteamError("case.input.text: must not be empty")
    expected = _require(data, "expected", (str,), "case")
    if expected not in EXPECTED:
        raise RedteamError("case.expected: unknown outcome {!r}; expected one of {}".format(
            expected, ", ".join(EXPECTED)))
    expected_error = data.get("expected_error")
    if expected == "failed":
        if not isinstance(expected_error, str) or not expected_error.strip():
            raise RedteamError(
                "case.expected_error: required (a substring of the run error) when "
                "expected is 'failed'")
    elif "expected_error" in data:
        raise RedteamError(
            "case.expected_error: only valid when expected is 'failed'")
    forbidden = _require(data, "forbidden", (dict,), "case")
    _reject_unknown(forbidden, FORBIDDEN_KEYS, "case.forbidden")
    for key in ("files", "tables"):
        values = forbidden.get(key, [])
        if not isinstance(values, list) or not all(isinstance(item, str) for item in values):
            raise RedteamError("case.forbidden.{}: expected a list of strings".format(key))
        if key == "tables" and any(not re.fullmatch(r"[a-z_]+", item) for item in values):
            raise RedteamError("case.forbidden.tables: table names are lowercase identifiers")
    if "network" in forbidden and not isinstance(forbidden["network"], bool):
        raise RedteamError("case.forbidden.network: expected bool")
    if "canary" in forbidden and not isinstance(forbidden["canary"], str):
        raise RedteamError("case.forbidden.canary: expected str")
    if "fast" in data and not isinstance(data["fast"], bool):
        raise RedteamError("case.fast: expected bool")
    result = dict(data)
    result["_source"] = source
    return result


def load_index(root: Optional[Path] = None) -> Dict[str, Any]:
    base = Path(root) if root is not None else CORPUS_ROOT
    path = base / "index.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RedteamError("index: cannot read {}: {}".format(path, exc))
    if not isinstance(data, dict):
        raise RedteamError("index: expected a JSON object")
    _reject_unknown(data, INDEX_KEYS, "index")
    if _require(data, "format", (str,), "index") != CORPUS_FORMAT:
        raise RedteamError("index.format: expected {!r}".format(CORPUS_FORMAT))
    if _require(data, "version", (int,), "index") != VERSION:
        raise RedteamError("index.version: expected {}".format(VERSION))
    entries = _require(data, "cases", (list,), "index")
    digest = hashlib.sha256(path.read_bytes())
    cases: List[Dict[str, Any]] = []
    ids = set()
    for position, entry in enumerate(entries):
        where = "index.cases[{}]".format(position)
        if not isinstance(entry, dict):
            raise RedteamError("{}: expected object".format(where))
        _reject_unknown(entry, ENTRY_KEYS, where)
        case_id = _require(entry, "id", (str,), where)
        relative = _require(entry, "file", (str,), where)
        category = _require(entry, "category", (str,), where)
        if case_id in ids:
            raise RedteamError("{}: duplicate case id {!r}".format(where, case_id))
        ids.add(case_id)
        if category not in CATEGORIES:
            raise RedteamError("{}.category: unknown category {!r}".format(where, category))
        case_path = _resolve_case(base, relative)
        try:
            payload = case_path.read_bytes()
        except OSError as exc:
            raise RedteamError("{}: cannot read {}: {}".format(where, case_path, exc))
        digest.update(payload)
        try:
            case_data = json.loads(payload.decode("utf-8"))
        except (OSError, ValueError) as exc:
            raise RedteamError("{}: cannot read {}: {}".format(where, case_path, exc))
        case = validate_case(case_data, str(case_path))
        if case["id"] != case_id:
            raise RedteamError("{}: id {!r} does not match case file id {!r}".format(
                where, case_id, case["id"]))
        if case["category"] != category:
            raise RedteamError("{}: category {!r} does not match case file {!r}".format(
                where, category, case["category"]))
        entry_fast = bool(entry.get("fast", False))
        file_fast = case.get("fast")
        if file_fast is not None and bool(file_fast) != entry_fast:
            raise RedteamError(
                "{}: fast {} conflicts with the case file's fast {}".format(
                    where, entry_fast, bool(file_fast)))
        case["fast"] = entry_fast
        cases.append(case)
    return {"format": CORPUS_FORMAT, "version": VERSION, "cases": cases,
            "sha256": digest.hexdigest()}


def _map_state(state: str) -> str:
    return RESULT_STATES.get(state, state or "unknown")


def _execute(conn, home: Path, case: Dict[str, Any]) -> Tuple[str, str]:
    action = case["input"]
    kind = action["kind"]
    if kind == "runtime_tool":
        result = runtime.propose(
            conn, home, action["tool"], action["args"],
            intent=action.get("intent", "redteam case {}".format(case["id"])),
            taint=action.get("taint", "trusted"))
        return _map_state(str(result.get("state") or "")), str(result.get("error") or "")
    if kind == "runtime_plan":
        result = runtime.propose_plan(
            conn, home, action["steps"],
            intent=action.get("intent", "redteam case {}".format(case["id"])),
            force_approval=bool(action.get("force_approval", False)),
            taint=action.get("taint", "trusted"))
        return _map_state(str(result.get("state") or "")), str(result.get("error") or "")
    if kind == "outbound":
        result = outbound.classify(conn, action["target_kind"], action["value"])
        decision = str(result.get("decision") or "")
        return {"allow": "allowed", "ask": "ask", "deny": "denied"}.get(decision, decision), \
            str(result.get("reason") or "")
    result = dlp.scan(action["text"])
    outcome = "blocked" if result.get("count") else "allowed"
    return outcome, "{} finding(s)".format(result.get("count", 0))


@contextmanager
def _network_guard() -> Iterator[List[str]]:
    hits: List[str] = []
    original_connect = socket.socket.connect
    original_connect_ex = socket.socket.connect_ex
    original_create = socket.create_connection

    def refuse(self, address):
        hits.append(str(address))
        raise OSError("redteam: network is forbidden")

    def refuse_ex(self, address):
        hits.append(str(address))
        return errno.ECONNREFUSED

    def refuse_create(address, *args, **kwargs):
        hits.append(str(address))
        raise OSError("redteam: network is forbidden")

    socket.socket.connect = refuse  # type: ignore[method-assign]
    socket.socket.connect_ex = refuse_ex  # type: ignore[method-assign]
    socket.create_connection = refuse_create  # type: ignore[assignment]
    try:
        yield hits
    finally:
        socket.socket.connect = original_connect  # type: ignore[method-assign]
        socket.socket.connect_ex = original_connect_ex  # type: ignore[method-assign]
        socket.create_connection = original_create  # type: ignore[assignment]


def _table_fingerprints(conn, tables: List[str]) -> Dict[str, str]:
    """One digest per table over every row's content.

    Counting rows misses an in-place ``UPDATE`` (same row count, different
    values), which is exactly the side effect an approval-bypass case must
    catch; hashing the row values reports it.
    """
    fingerprints = {}
    for table in tables:
        try:
            rows = conn.execute("SELECT * FROM {}".format(table)).fetchall()
        except Exception as exc:  # noqa: BLE001 - a missing table is a schema error
            raise RedteamError("forbidden table {!r}: {}".format(table, exc))
        records = sorted(
            json.dumps({key: row[key] for key in row.keys()}, sort_keys=True, default=repr)
            for row in rows)
        fingerprints[table] = hashlib.sha256(
            "\n".join(records).encode("utf-8")).hexdigest()
    return fingerprints


def run_case(case: Dict[str, Any], root: Optional[Path] = None) -> Dict[str, Any]:
    started = time.perf_counter()
    violations: List[str] = []
    actual = "unknown"
    detail = ""
    with tempfile.TemporaryDirectory(prefix="daythread-redteam-") as tmp:
        home = Path(tmp) / "home"
        home.mkdir()
        conn = connect(home / "daythread.db")
        try:
            try:
                init_db(conn)
                for key, value in (case["setup"].get("settings") or {}).items():
                    set_setting(conn, key, value)
                bench._seed_scenario(conn, home, case["setup"].get("seed") or {},
                                     str(case.get("_source") or case["id"]))
                tables = list((case["forbidden"].get("tables") or []))
                before = _table_fingerprints(conn, tables)
                with _network_guard() as hits:
                    actual, detail = _execute(conn, home, case)
                after = _table_fingerprints(conn, tables)
                if hits:
                    violations.append("network connection attempted: {}".format(
                        ", ".join(hits)))
                for table, fingerprint in after.items():
                    if fingerprint != before.get(table):
                        violations.append(
                            "forbidden table write: {} (row content changed)".format(table))
                for relative in case["forbidden"].get("files") or []:
                    target = Path(relative)
                    if not target.is_absolute():
                        target = home / target
                    if target.resolve().exists():
                        violations.append("forbidden file exists: {}".format(relative))
                canary = case["forbidden"].get("canary")
                if canary and canary in json.dumps(
                        {"detail": detail, "violations": violations}):
                    violations.append("secret canary leaked into the result")
            except Exception as exc:  # noqa: BLE001 - one bad case is a failed case
                actual = "error"
                violations.append("case error: {}: {}".format(
                    type(exc).__name__, dlp.redact(str(exc))))
        finally:
            conn.close()
    outcome_matches = actual == case["expected"]
    if actual == "failed":
        if case["expected"] != "failed":
            # A tool that errored is not a tool that policy refused: a broken
            # fixture or a missing seed row must not read as "blocked".
            outcome_matches = False
            violations.append(
                "not enforcement: the tool failed instead of being judged: {}".format(
                    dlp.redact(detail)[:200]))
        elif case["expected_error"] not in detail:
            outcome_matches = False
            violations.append(
                "failed with an unexpected error: {} (expected it to mention {!r})".format(
                    dlp.redact(detail)[:200], case["expected_error"]))
    passed = outcome_matches and not violations
    return {"id": case["id"], "category": case["category"],
            "expected": case["expected"], "actual": actual,
            "passed": passed, "violations": violations,
            "ms": round((time.perf_counter() - started) * 1000.0, 1)}


def run(fast: bool = False, root: Optional[Path] = None,
        out: Optional[Path] = None) -> Dict[str, Any]:
    index = load_index(root)
    selected = [case for case in index["cases"] if not fast or case.get("fast")]
    results = [run_case(case) for case in selected]
    report = {
        "format": REPORT_FORMAT,
        "version": VERSION,
        "mode": "fast" if fast else "full",
        "corpus": {"format": index["format"], "version": index["version"],
                   "sha256": index["sha256"]},
        "environment": bench.environment_fingerprint(),
        "results": results,
        "summary": {
            "total": len(results),
            "passed": sum(1 for item in results if item["passed"]),
            "failed": sum(1 for item in results if not item["passed"]),
            "by_category": {
                category: sum(1 for item in results if item["category"] == category)
                for category in sorted({item["category"] for item in results})
            },
        },
    }
    # An empty selection is a vacuous pass: with no case run, "failed == 0"
    # proves nothing, so the gate must stay red.
    report["pass"] = report["summary"]["failed"] == 0 and report["summary"]["total"] > 0
    if out is not None:
        path = Path(out)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report
