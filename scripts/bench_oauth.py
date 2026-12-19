#!/usr/bin/env python3
"""OAuth refresh offline bench: 100 rotation cycles and a reuse probe (#89 S7).

Drives ``connectors._get_token`` against a rotating fake token endpoint in a
temporary SQLite DB and temp home (never ``$HOME``, zero network). Gates:
latency p95, zero token leaks, 100/100 rotations and the reuse probe. Outside
bench-gate (no baseline or workflow change); same seed settles all fields
except ``p95_ms``.

Run: python3 scripts/bench_oauth.py [--seed 0] [--json]
     python3 scripts/bench_oauth.py --self-test-fail {latency,leaks,rotation,reuse}
Exit codes: 0 all gates pass, 1 gate/self-test failure, 2 argparse error.
"""

from __future__ import annotations

import argparse
import json
import logging
import random
import sys
import tempfile
import time
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qs

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from daythread import connectors, oauth  # noqa: E402
from daythread.db import connect, init_db, set_setting  # noqa: E402

FORMAT = "daythread.oauth.bench.v1"
CONNECTOR_ID = "google.calendar"
CYCLES = 100
DEFAULT_SEED = 0
LATENCY_LIMIT_MS = 100.0
SELF_TEST_GATES = ("latency", "leaks", "rotation", "reuse")
SCOPE = "https://www.googleapis.com/auth/calendar"
FAKE_CLIENT_ID = "bench-google-client-id"


def percentile(values, pct):
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = max(1, int((pct / 100.0) * len(ordered) + 0.999999))
    return ordered[min(rank, len(ordered)) - 1]


def _nonce(seed):
    return random.Random(seed).getrandbits(48)


def _issued(kind, nonce, cycle):
    return "{}-token-{:03d}-{:012x}".format(kind, cycle, nonce)


class RotatingFakeEndpoint:
    def __init__(self, seed, nonce=None):
        self.nonce = _nonce(seed) if nonce is None else nonce
        self.expected_refresh = _issued("refresh", self.nonce, 0)
        self.calls = self.verified = self.mismatches = 0
        self.last_verified = False
        self.issued = []

    def __call__(self, request):
        raw = request.data or b""
        raw = raw.decode("utf-8") if isinstance(raw, bytes) else raw
        presented = (parse_qs(raw).get("refresh_token") or [""])[0]
        self.calls += 1
        self.last_verified = presented == self.expected_refresh
        self.verified += int(self.last_verified)
        self.mismatches += int(not self.last_verified)
        access = _issued("access", self.nonce, self.calls)
        refresh = _issued("refresh", self.nonce, self.calls)
        self.expected_refresh = refresh
        self.issued.extend([access, refresh])
        return json.dumps({"access_token": access, "refresh_token": refresh, "expires_in": 3600, "token_type": "Bearer"}).encode("utf-8")


class _LogCapture(logging.Handler):
    def __init__(self):
        super().__init__()
        self.messages = []
        self._seen = set()

    def emit(self, record):
        if record not in self._seen:
            self._seen.add(record)
            self.messages.append(record.getMessage())


def _seed(conn, home, nonce):
    set_setting(conn, "oauth.google.client_id", FAKE_CLIENT_ID)
    conn.execute(
        "INSERT OR REPLACE INTO connectors (id, version, status, scopes, connected_at, token_version) "
        "VALUES(?, '1.0.0', 'connected', '[]', '2026-12-19T00:00:00+00:00', 1)", (CONNECTOR_ID,))
    conn.commit()
    past = (datetime.now(timezone.utc) - timedelta(hours=1)).replace(microsecond=0).isoformat()
    store = oauth.TokenStore(conn, home)
    store.save(CONNECTOR_ID, {"access_token": _issued("access", nonce, 0),
                              "refresh_token": _issued("refresh", nonce, 0),
                              "scope": SCOPE, "expires_at": past})
    return store, past


def _run_cycles(conn, spec, home, store, endpoint, past):
    samples = []
    rotation_ok = 0
    for cycle in range(1, CYCLES + 1):
        before = store.load(CONNECTOR_ID)
        version = oauth.token_version(before)
        old_refresh = before["refresh_token"]
        before["expires_at"] = past  # keep token_version; force refresh
        store.vault.set("oauth.{}".format(CONNECTOR_ID), json.dumps(before, sort_keys=True))
        started = time.perf_counter()
        token = connectors._get_token(conn, spec, home, opener=endpoint)
        samples.append((time.perf_counter() - started) * 1000.0)
        stored = store.load(CONNECTOR_ID)
        row = conn.execute("SELECT token_version FROM connectors WHERE id = ?", (CONNECTOR_ID,)).fetchone()
        new_version = oauth.token_version(stored) if stored else 0
        if (endpoint.calls == cycle and endpoint.last_verified and stored
                and stored["refresh_token"] != old_refresh
                and stored["refresh_token"] == _issued("refresh", endpoint.nonce, cycle)
                and new_version == version + 1
                and int(row["token_version"]) == new_version
                and int(token.get("token_version", 0)) == new_version):
            rotation_ok += 1
    return samples, rotation_ok


def _reuse_probe(conn, spec, home, store, cycle1_token):
    stored = int(conn.execute("SELECT token_version FROM connectors WHERE id = ?", (CONNECTOR_ID,)).fetchone()["token_version"])
    store.vault.set("oauth.{}".format(CONNECTOR_ID), json.dumps(cycle1_token, sort_keys=True))

    def opener(request):
        raise AssertionError("reuse probe must not call the token endpoint")

    try:
        connectors._get_token(conn, spec, home, opener=opener)
    except oauth.TokenReused as exc:
        row = conn.execute("SELECT status, error, token_ref FROM connectors WHERE id = ?", (CONNECTOR_ID,)).fetchone()
        details = []
        for audit in conn.execute(
            "SELECT detail FROM audit WHERE action = 'connector.token_reused'"
        ).fetchall():
            try:
                details.append(json.loads(audit["detail"] or "{}"))
            except (TypeError, ValueError):
                pass
        error = row["error"] or ""
        ok = (
            exc.presented_version == 1 and exc.stored_version == stored
            and store.load(CONNECTOR_ID) is None
            and row["status"] == "disconnected" and row["token_ref"] is None
            and "version 1" in error and "version {}".format(stored) in error
            and any(d.get("presented_version") == 1 and d.get("stored_version") == stored
                    for d in details)
        )
        return 1 if ok else 0
    except Exception:  # noqa: BLE001 - any unexpected failure is a failed probe
        return 0
    return 0


def run_bench(seed=DEFAULT_SEED, self_test_fail=None):
    """Run the 100-cycle OAuth bench and return the report dict."""
    nonce = _nonce(seed)
    endpoint = RotatingFakeEndpoint(seed, nonce=nonce)
    tokens = [_issued("access", nonce, 0), _issued("refresh", nonce, 0)]
    capture = _LogCapture()
    loggers = [logging.getLogger(), logging.getLogger("daythread")]
    for logger in loggers:
        logger.addHandler(capture)
    try:
        with tempfile.TemporaryDirectory() as tmp, closing(
                connect(Path(tmp) / "oauth-bench.db")) as conn:
            home = Path(tmp)
            init_db(conn)
            spec = connectors.get_connector(CONNECTOR_ID)
            store, past = _seed(conn, home, nonce)
            cycle1_token = store.load(CONNECTOR_ID)
            samples, rotation_ok = _run_cycles(conn, spec, home, store, endpoint, past)
            reuse_detected = _reuse_probe(conn, spec, home, store, cycle1_token)
            tokens.extend(endpoint.issued)
            haystacks = list(capture.messages)
            for row in conn.execute("SELECT detail, target FROM audit").fetchall():
                haystacks.extend([row["detail"] or "", row["target"] or ""])
            token_leaks = sum(text.count(token) for token in tokens for text in haystacks)
    finally:
        for logger in loggers:
            logger.removeHandler(capture)
    p95 = round(percentile(samples, 95), 3)
    gates = {
        "latency": {"pass": p95 < LATENCY_LIMIT_MS, "p95_ms": p95, "limit_ms": LATENCY_LIMIT_MS},
        "leaks": {"pass": token_leaks == 0, "token_leaks": token_leaks},
        "rotation": {"pass": rotation_ok == CYCLES, "rotation_ok": rotation_ok},
        "reuse": {"pass": reuse_detected == 1, "reuse_detected": reuse_detected},
    }
    report = {
        "format": FORMAT, "seed": seed, "cycles": CYCLES, "gates": gates,
        "passed": all(gate["pass"] for gate in gates.values()), "self_test_fail": None,
    }
    if self_test_fail is not None:
        report["gates"][self_test_fail]["pass"] = False
        report["passed"] = False
        report["self_test_fail"] = self_test_fail
    return report


def _print_plain(report):
    g = report["gates"]
    print("latency: pass={} p95_ms={} limit_ms={}".format(str(g["latency"]["pass"]).lower(), g["latency"]["p95_ms"], g["latency"]["limit_ms"]))
    print("leaks: pass={} token_leaks={}".format(str(g["leaks"]["pass"]).lower(), g["leaks"]["token_leaks"]))
    print("rotation: pass={} rotation_ok={}/{}".format(str(g["rotation"]["pass"]).lower(), g["rotation"]["rotation_ok"], CYCLES))
    print("reuse: pass={} reuse_detected={}/1".format(str(g["reuse"]["pass"]).lower(), g["reuse"]["reuse_detected"]))
    print("verdict: passed={} self_test_fail={}".format(str(report["passed"]).lower(), report["self_test_fail"]))


def main(argv=None):
    parser = argparse.ArgumentParser(description="Daythread offline OAuth refresh bench")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED, help="deterministic seed")
    parser.add_argument("--json", action="store_true", help="print one JSON object")
    parser.add_argument("--self-test-fail", choices=SELF_TEST_GATES, help="flip one gate verdict after measurement")
    args = parser.parse_args(argv)
    report = run_bench(seed=args.seed, self_test_fail=args.self_test_fail)
    if args.json:
        print(json.dumps(report, sort_keys=True))
    else:
        _print_plain(report)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
