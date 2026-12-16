#!/usr/bin/env python3
"""Benchmark encrypted blob sync (#80).

Adds a 100 MB file as 100 encrypted chunks, restores it, interrupts an upload
at 50% and resumes, downloads it to a second home, checks dedupe on re-add,
and asserts the relay holds only opaque ciphertext chunks.

Run: TMPDIR=/tmp python3 scripts/bench_blobs.py
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import statistics
import sys
import tempfile
import time
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from daythread import blobs, crypto, relay  # noqa: E402
from daythread.db import connect, init_db, set_setting  # noqa: E402
from daythread.errors import DaythreadError  # noqa: E402


def percentile(values, pct):
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = max(1, int((pct / 100.0) * len(ordered) + 0.999999))
    return ordered[min(rank, len(ordered)) - 1]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--size-mb", type=int, default=100)
    parser.add_argument("--chunk-size", type=int, default=1024 * 1024)
    args = parser.parse_args()
    crypto.ensure_crypto()
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        home = tmp_path / "home"
        home.mkdir()
        conn = connect(home / "db.sqlite")
        init_db(conn)
        set_setting(conn, "net.allow_private", "1")
        set_setting(conn, "net.allow_http", "1")
        server = relay.RelayServer(
            tmp_path / "relay", token="bench-token", port=0
        ).start()
        try:
            source = tmp_path / "large.bin"
            marker = os.urandom(64)
            remaining = args.size_mb * 1024 * 1024
            with source.open("wb") as handle:
                handle.write(marker)
                remaining -= len(marker)
                first_block = None
                while remaining > 0:
                    block = os.urandom(min(1024 * 1024, remaining))
                    if first_block is None:
                        first_block = block[:64]
                    handle.write(block)
                    remaining -= len(block)
            expected_sha = hashlib.sha256(source.read_bytes()).hexdigest()

            begin = time.perf_counter()
            manifest = blobs.add_file(
                conn,
                home,
                "bench/large.bin",
                source,
                chunk_size=args.chunk_size,
            )
            add_seconds = time.perf_counter() - begin
            begin = time.perf_counter()
            restored = blobs.restore(conn, home, manifest["blob_id"])
            restore_seconds = time.perf_counter() - begin
            restored_ok = (
                hashlib.sha256(restored.read_bytes()).hexdigest() == expected_sha
            )

            original = blobs._chunk_request
            upload_times = []
            download_times = []
            state = {"puts": 0, "fail_at": len(manifest["chunks"]) // 2 + 1}

            def timed(method, url, token, body=None, **kwargs):
                if method == "PUT":
                    state["puts"] += 1
                    if state["puts"] == state["fail_at"]:
                        raise DaythreadError("bench injected upload interruption")
                    begin_call = time.perf_counter()
                    result = original(method, url, token, body, **kwargs)
                    upload_times.append((time.perf_counter() - begin_call) * 1000.0)
                    return result
                if method == "GET":
                    begin_call = time.perf_counter()
                    result = original(method, url, token, body, **kwargs)
                    download_times.append((time.perf_counter() - begin_call) * 1000.0)
                    return result
                return original(method, url, token, body, **kwargs)

            begin = time.perf_counter()
            with mock.patch.object(blobs, "_chunk_request", side_effect=timed):
                try:
                    blobs.push(conn, home, server.url, "bench-token")
                    interrupted = False
                except DaythreadError:
                    interrupted = True
            interrupted_seconds = time.perf_counter() - begin
            uploaded_at_interrupt = int(
                conn.execute(
                    "SELECT COUNT(*) FROM blob_chunks WHERE uploaded_at IS NOT NULL"
                ).fetchone()[0]
            )
            begin = time.perf_counter()
            with mock.patch.object(blobs, "_chunk_request", side_effect=timed):
                resumed = blobs.push(
                    conn, home, server.url, "bench-token"
                )
            resume_seconds = time.perf_counter() - begin

            home_b = tmp_path / "home-b"
            home_b.mkdir()
            home_b.joinpath("master.key").write_bytes(
                home.joinpath("master.key").read_bytes()
            )
            conn_b = connect(home_b / "db.sqlite")
            conn.backup(conn_b)
            begin = time.perf_counter()
            with mock.patch.object(blobs, "_chunk_request", side_effect=timed):
                pulled = blobs.pull(
                    conn_b, home_b, server.url, "bench-token"
                )
            download_seconds = time.perf_counter() - begin
            restored_b = blobs.restore(conn_b, home_b, manifest["blob_id"])
            download_ok = (
                hashlib.sha256(restored_b.read_bytes()).hexdigest() == expected_sha
            )

            # Re-adding identical content must not store new local chunks.
            chunks_before = len(
                list((home / "blobs" / "chunks").iterdir())
            )
            begin = time.perf_counter()
            again = blobs.add_file(
                conn,
                home,
                "bench/copy.bin",
                source,
                chunk_size=args.chunk_size,
            )
            re_add_seconds = time.perf_counter() - begin
            chunks_after = len(
                list((home / "blobs" / "chunks").iterdir())
            )
            saved_chunks = len(again["chunks"])
            total_logical = len(manifest["chunks"]) + saved_chunks
            dedupe_ratio = 1.0 - (chunks_after / float(total_logical))

            relay_dir = tmp_path / "relay" / "blobs" / "chunks"
            relay_files = sorted(relay_dir.iterdir())
            plaintext_matches = 0
            filename_matches = 0
            hex_only = True
            for path in relay_files:
                body = path.read_bytes()
                if marker in body or first_block in body:
                    plaintext_matches += 1
                if b"large.bin" in body or b"bench/" in body:
                    filename_matches += 1
                name = path.name
                if len(name) != 64 or any(c not in "0123456789abcdef" for c in name):
                    hex_only = False
            local_seconds = add_seconds + restore_seconds
            report = {
                "size_mb": args.size_mb,
                "chunk_size": args.chunk_size,
                "chunks": len(manifest["chunks"]),
                "add_local_seconds": round(add_seconds, 3),
                "restore_local_seconds": round(restore_seconds, 3),
                "local_100mb_seconds": round(local_seconds, 3),
                "local_100mb_seconds_budget": 30.0,
                "interrupted": interrupted,
                "interrupted_at_chunk": state["fail_at"],
                "uploaded_at_interrupt": uploaded_at_interrupt,
                "interrupted_upload_seconds": round(interrupted_seconds, 3),
                "resumed_upload_seconds": round(resume_seconds, 3),
                "resumed_uploaded": resumed["uploaded"],
                "resumed_skipped": resumed["skipped"],
                "resumed_uploaded_expected": len(manifest["chunks"])
                - uploaded_at_interrupt,
                "upload_chunks_timed": len(upload_times),
                "upload_p95_ms": round(percentile(upload_times, 95), 3),
                "upload_mean_ms": round(statistics.mean(upload_times), 3)
                if upload_times
                else 0.0,
                "download_seconds": round(download_seconds, 3),
                "download_chunks_timed": len(download_times),
                "download_p95_ms": round(percentile(download_times, 95), 3),
                "download_mean_ms": round(statistics.mean(download_times), 3)
                if download_times
                else 0.0,
                "downloaded_chunks": pulled["fetched"],
                "download_bytes_ok": download_ok,
                "restore_bytes_ok": restored_ok,
                "re_add_seconds": round(re_add_seconds, 3),
                "re_add_same_blob_id": again["blob_id"] == manifest["blob_id"],
                "re_add_stored_chunks": chunks_after - chunks_before,
                "dedupe_saved_chunks": saved_chunks,
                "dedupe_ratio": round(dedupe_ratio, 3),
                "relay_chunk_files": len(relay_files),
                "relay_only_hex_names": hex_only,
                "relay_plaintext_matches": plaintext_matches,
                "relay_filename_matches": filename_matches,
            }
            report["pass"] = bool(
                local_seconds < 30.0
                and interrupted
                and uploaded_at_interrupt == state["fail_at"] - 1
                and resumed["uploaded"]
                == len(manifest["chunks"]) - uploaded_at_interrupt
                and restored_ok
                and download_ok
                and chunks_after == chunks_before
                and plaintext_matches == 0
                and filename_matches == 0
                and hex_only
            )
            print(json.dumps(report, indent=2, sort_keys=True))
            return 0 if report["pass"] else 1
        finally:
            server.stop()
            conn.close()


if __name__ == "__main__":
    raise SystemExit(main())
