#!/usr/bin/env python3
"""Benchmark relay v2 (#81 slice 2, follow-up to #608).

Drives a loopback relay with signed ``daythread.sync.v2`` bundles:

- 1,000 signed pushes and 1,000 pulls, each p95 < 100 ms;
- replaying the last signed push answers ``409 replay_detected``;
- exact byte, bundle-slot and request-rate quota boundaries;
- GC over 10,000 expired bundle files in under 5 seconds.

The bundle body is built once. Each push changes only ``created_at`` so the
relay's monotonic freshness rule accepts the update; the workload measures the
relay path, not local bundle construction.

Run: TMPDIR=/tmp python3 scripts/bench_relay.py
"""

from __future__ import annotations

import argparse
import json
import os
import statistics
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from daythread import crypto, identity, memory, relay, sync  # noqa: E402
from daythread.db import connect, init_db  # noqa: E402

P95_BUDGET_MS = 100.0
GC_BUDGET_SECONDS = 5.0
TOKEN = "bench-token"
PASSPHRASE = "pw"


def percentile(values: List[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = max(1, int((pct / 100.0) * len(ordered) + 0.999999))
    return ordered[min(rank, len(ordered)) - 1]


def _json(body: bytes) -> Dict[str, Any]:
    try:
        data = json.loads(body.decode("utf-8")) if body else {}
    except (UnicodeDecodeError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _request(
    url: str,
    method: str,
    data: Optional[bytes] = None,
    headers: Optional[Dict[str, str]] = None,
) -> Tuple[int, bytes, Dict[str, str]]:
    request = urllib.request.Request(url, data=data, method=method, headers=dict(headers or {}))
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            body = response.read()
            return response.status, body, dict(response.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(), dict(exc.headers)


def _signed_put(
    server_url: str,
    device_id: str,
    path: str,
    raw: bytes,
    seed: bytes,
) -> Tuple[int, Dict[str, Any], Dict[str, str], Dict[str, str], float]:
    """Sign and send one v2 bundle PUT, returning headers for a replay."""
    begin = time.perf_counter()
    headers = relay.sign_relay_request(seed, device_id, "PUT", path, raw)
    headers["Authorization"] = "Bearer {}".format(TOKEN)
    headers["Content-Type"] = "application/json"
    status, body, response_headers = _request(server_url + path, "PUT", data=raw, headers=headers)
    elapsed_ms = (time.perf_counter() - begin) * 1000.0
    return status, _json(body), response_headers, headers, elapsed_ms


def _bundle(conn: Any, created_at: str) -> Dict[str, Any]:
    bundle = sync.build_delta_bundle(conn, PASSPHRASE, full=True)
    bundle["created_at"] = created_at
    return bundle


def _raw(bundle: Dict[str, Any]) -> bytes:
    return json.dumps(bundle, ensure_ascii=False).encode("utf-8")


def _quota_rejections(server: relay.RelayServer) -> Optional[int]:
    try:
        status = relay.relay_status(server.directory)
        return int(status["metrics"]["quota_rejections"])
    except (KeyError, TypeError, ValueError):
        return None


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pushes", type=int, default=1000)
    parser.add_argument("--pulls", type=int, default=1000)
    parser.add_argument("--gc-bundles", type=int, default=10000)
    args = parser.parse_args()
    if args.pushes < 1 or args.pulls < 1:
        parser.error("--pushes and --pulls must be at least 1")
    if args.gc_bundles < 0:
        parser.error("--gc-bundles must be at least 0")

    crypto.ensure_crypto()
    with tempfile.TemporaryDirectory() as tmp:
        servers: List[relay.RelayServer] = []
        conn = None
        try:
            root = Path(tmp)
            home = root / "home"
            home.mkdir()
            conn = connect(home / "db.sqlite")
            init_db(conn)
            memory.add_fact(conn, "person", "relay-bench", "role", "benchmark")
            dev = identity.init_identity(conn, home, name="relay-bench")
            device_id = dev["device_id"]
            seed = identity.local_signing_key(conn, home)[1]
            trusted = {device_id: dev["public_key"]}
            path = "/v1/bundles/{}".format(quote(device_id, safe=""))
            ack_path = path + "/ack"

            def start_server(name: str, **kwargs: Any) -> relay.RelayServer:
                server = relay.RelayServer(root / name, token=TOKEN, port=0, **kwargs).start()
                servers.append(server)
                return server

            base_bundle = _bundle(conn, "2026-01-01T00:00:00+00:00")
            bundle_bytes = len(_raw(base_bundle))

            # -- push/pull load ------------------------------------------
            load_server = start_server("relay-load", trusted_devices=trusted, retention_days=0)
            base_time = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(hours=1)
            push_times: List[float] = []
            push_statuses: List[int] = []
            push_errors: List[str] = []
            last_request: Optional[Tuple[bytes, Dict[str, str]]] = None
            for index in range(args.pushes):
                bundle = dict(base_bundle)
                bundle["created_at"] = (base_time + timedelta(seconds=index)).isoformat()
                raw = _raw(bundle)
                status, body, _response, headers, elapsed = _signed_put(
                    load_server.url, device_id, path, raw, seed
                )
                push_times.append(elapsed)
                push_statuses.append(status)
                if status != 200:
                    push_errors.append("push {}: {} {}".format(index, status, body))
                    break
                last_request = (raw, headers)
            push_ok = len(push_statuses) == args.pushes and all(
                status == 200 for status in push_statuses
            )

            pull_times: List[float] = []
            pull_statuses: List[int] = []
            pull_errors: List[str] = []
            pull_headers = {"Authorization": "Bearer {}".format(TOKEN)}
            for index in range(args.pulls):
                begin = time.perf_counter()
                status, body, _response = _request(
                    load_server.url + path, "GET", headers=pull_headers
                )
                pull_times.append((time.perf_counter() - begin) * 1000.0)
                pull_statuses.append(status)
                if status != 200:
                    pull_errors.append("pull {}: {} {}".format(index, status, _json(body)))
                    break
            pull_ok = len(pull_statuses) == args.pulls and all(
                status == 200 for status in pull_statuses
            )

            replay_status: Optional[int] = None
            replay_error: Optional[str] = None
            if last_request is not None:
                raw, headers = last_request
                replay_status, replay_body, _response = _request(
                    load_server.url + path, "PUT", data=raw, headers=headers
                )
                replay_payload = _json(replay_body)
                replay_error = replay_payload.get("error") if replay_payload else None
            replay_ok = replay_status == 409 and replay_error == "replay_detected"

            # -- exact quota boundaries -----------------------------------
            quota_base = _bundle(conn, "2026-01-01T00:00:00+00:00")
            quota_raw = _raw(quota_base)
            bytes_server = start_server(
                "relay-quota-bytes",
                trusted_devices=trusted,
                device_quotas={device_id: {"bytes": len(quota_raw)}},
                retention_days=0,
            )
            exact_status, _exact_body, _, _, _ = _signed_put(
                bytes_server.url, device_id, path, quota_raw, seed
            )
            bigger = dict(quota_base)
            bigger["created_at"] = "2026-01-01T00:00:01+00:00"
            bigger["bench_padding"] = "x"
            over_status, over_body, over_headers, _, _ = _signed_put(
                bytes_server.url, device_id, path, _raw(bigger), seed
            )
            bytes_ok = (
                exact_status == 200
                and over_status == 429
                and over_body.get("error") == "quota_exceeded"
                and int(over_headers.get("Retry-After", "0")) >= 1
                and _quota_rejections(bytes_server) == 1
            )

            bundles_server = start_server(
                "relay-quota-bundles",
                trusted_devices=trusted,
                device_quotas={device_id: {"bundles": 1}},
                retention_days=0,
            )
            bundle_status, bundle_body, _, _, _ = _signed_put(
                bundles_server.url, device_id, path, quota_raw, seed
            )
            ack_headers = {
                "Authorization": "Bearer {}".format(TOKEN),
                "Content-Type": "application/json",
            }
            ack_status = 0
            ack_body: Dict[str, Any] = {}
            if bundle_status == 200:
                ack_raw = json.dumps({"sha256": bundle_body.get("sha256")}).encode("utf-8")
                ack_status, ack_response, ack_response_headers = _request(
                    bundles_server.url + ack_path,
                    "POST",
                    data=ack_raw,
                    headers=ack_headers,
                )
                ack_body = _json(ack_response)
                ack_retry = int(ack_response_headers.get("Retry-After", "0"))
            else:
                ack_retry = 0
            acked_file = bundles_server.directory / "acked" / "{}.json".format(device_id)
            bundles_ok = (
                bundle_status == 200
                and ack_status == 429
                and ack_body.get("error") == "quota_exceeded"
                and ack_retry >= 1
                and not acked_file.exists()
                and _quota_rejections(bundles_server) == 1
            )

            rate_server = start_server(
                "relay-quota-rate",
                trusted_devices=trusted,
                device_quotas={device_id: {"rate": 2}},
                rate_window_seconds=60,
                retention_days=0,
            )
            rate_statuses: List[int] = []
            rate_errors: List[Optional[str]] = []
            rate_retry = 0
            for index in range(3):
                bundle = dict(quota_base)
                bundle["created_at"] = (
                    datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=index)
                ).isoformat()
                status, body, response_headers, _, _ = _signed_put(
                    rate_server.url, device_id, path, _raw(bundle), seed
                )
                rate_statuses.append(status)
                rate_errors.append(body.get("error"))
                if status == 429:
                    rate_retry = int(response_headers.get("Retry-After", "0"))
            rate_ok = (
                rate_statuses == [200, 200, 429]
                and rate_errors[2] == "quota_exceeded"
                and rate_retry >= 1
                and _quota_rejections(rate_server) == 1
            )
            quota_ok = bool(bytes_ok and bundles_ok and rate_ok)

            # -- GC of expired bundles ------------------------------------
            gc_server = start_server("relay-gc", retention_days=1)
            template = b'{"format":"daythread.sync.v1"}'
            old = time.time() - 2 * 86400
            for index in range(args.gc_bundles):
                file_path = gc_server.directory / "gc-{:06d}.json".format(index)
                file_path.write_bytes(template)
                os.utime(file_path, (old, old))
            gc_begin = time.perf_counter()
            gc_result = gc_server.gc()
            gc_seconds = time.perf_counter() - gc_begin
            gc_ok = (
                gc_result["bundles_deleted"] == args.gc_bundles
                and not gc_result["errors"]
                and gc_seconds < GC_BUDGET_SECONDS
            )

            report = {
                "pushes": args.pushes,
                "push_timed": len(push_times),
                "push_ok": push_ok,
                "push_p95_ms": round(percentile(push_times, 95), 3),
                "push_mean_ms": round(statistics.mean(push_times), 3) if push_times else 0.0,
                "push_p95_budget_ms": P95_BUDGET_MS,
                "push_errors": push_errors,
                "pulls": args.pulls,
                "pull_timed": len(pull_times),
                "pull_ok": pull_ok,
                "pull_p95_ms": round(percentile(pull_times, 95), 3),
                "pull_mean_ms": round(statistics.mean(pull_times), 3) if pull_times else 0.0,
                "pull_p95_budget_ms": P95_BUDGET_MS,
                "pull_errors": pull_errors,
                "bundle_bytes": bundle_bytes,
                "replay": {
                    "status": replay_status,
                    "error": replay_error,
                    "ok": replay_ok,
                },
                "quota": {
                    "bytes": {
                        "limit": len(quota_raw),
                        "exact_status": exact_status,
                        "over_status": over_status,
                        "over_error": over_body.get("error"),
                        "retry_after": over_headers.get("Retry-After"),
                        "rejections": _quota_rejections(bytes_server),
                        "ok": bytes_ok,
                    },
                    "bundles": {
                        "limit": 1,
                        "push_status": bundle_status,
                        "ack_status": ack_status,
                        "ack_error": ack_body.get("error"),
                        "ack_retry_after": ack_retry,
                        "ack_file_written": acked_file.exists(),
                        "rejections": _quota_rejections(bundles_server),
                        "ok": bundles_ok,
                    },
                    "rate": {
                        "limit": 2,
                        "statuses": rate_statuses,
                        "errors": rate_errors,
                        "retry_after": rate_retry,
                        "rejections": _quota_rejections(rate_server),
                        "ok": rate_ok,
                    },
                    "ok": quota_ok,
                },
                "gc": {
                    "bundles": args.gc_bundles,
                    "deleted": gc_result["bundles_deleted"],
                    "bytes_freed": gc_result["bytes_freed"],
                    "seconds": round(gc_seconds, 3),
                    "budget_seconds": GC_BUDGET_SECONDS,
                    "errors": gc_result["errors"],
                    "ok": gc_ok,
                },
                "pass": bool(
                    push_ok
                    and pull_ok
                    and percentile(push_times, 95) < P95_BUDGET_MS
                    and percentile(pull_times, 95) < P95_BUDGET_MS
                    and replay_ok
                    and quota_ok
                    and gc_ok
                ),
            }
            print(json.dumps(report, indent=2, sort_keys=True))
            return 0 if report["pass"] else 1
        finally:
            for server in reversed(servers):
                try:
                    server.stop()
                except Exception:  # noqa: BLE001 - already stopped/not started
                    pass
            if conn is not None:
                conn.close()


if __name__ == "__main__":
    raise SystemExit(main())
