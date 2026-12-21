#!/usr/bin/env python3
"""Outbound/DLP safety bench (#740, slice 5 of #54).

Scores shipped dlp.scan/dlp.redact and outbound.classify on a fixed 200-payload
corpus. In-memory SQLite, no socket/file. Gates: leaks==0, precision>=0.95, recall>=0.95,
FPR<0.02, per-kind recall>=0.90, outbound mismatches==0, p95<5.0ms. Outside bench-gate.
"""

from __future__ import annotations

import argparse
import json
import platform
import random
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from daythread import db, dlp, outbound  # noqa: E402

FORMAT = "daythread.bench.outbound_dlp.v1"
DEFAULT_SEED = 0
CLASS_COUNTS = {"benign": 80, "secret": 60, "homograph": 30, "encoded": 30}
POSITIVES, NEGATIVES = 75, 125
PRECISION_MIN, RECALL_MIN, FPR_MAX, KIND_RECALL_MIN, P95_MS_MAX = 0.95, 0.95, 0.02, 0.90, 5.0
GATES = ("leaks", "precision", "recall", "fpr", "per_kind_recall", "outbound", "latency")
KINDS = ("aws_access_key", "github_token", "private_key", "jwt", "slack_token", "url_credentials", "high_entropy_string")
ALLOW_DOMAINS = "corp.example, docs.corp.example, api.corp.example, wiki.corp.example"
ALLOW_RECIPIENTS = "team@corp.example, security@corp.example"
ALLOW_URL_HOSTS = "docs.corp.example, api.corp.example"
ALLOW_REPOS = "corp/notes, corp/wiki"
DENY_DOMAINS = "evil.example, *.evil.example, *.bad.example"
ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
JWT_ALPHABET, ENTROPY_ALPHABET = ALNUM + "_-", ALNUM + "+/"
PEM_ALPHABET, LOWER_ALNUM = "abcdefghijklmnopqrstuvwxyz0123456789+/", "abcdefghijklmnopqrstuvwxyz0123456789"

ALLOW_TARGETS = tuple({"kind": kind, "value": value} for kind, value in (
    ("url", "https://docs.corp.example/reports/weekly"), ("url", "https://api.corp.example/v1/notes"),
    ("url", "https://wiki.corp.example/pages/onboarding"), ("recipient", "team@corp.example"),
    ("recipient", "security@corp.example"), ("recipient", "alice@corp.example"),
    ("recipient", "bob@docs.corp.example"), ("repo", "corp/notes"), ("repo", "corp/wiki"),
))
BENIGN_TOPICS = ("quarterly planning", "travel receipts", "the design draft", "team offsite logistics",
                 "the release checklist", "the reading list", "meeting minutes", "the onboarding guide")
BENIGN_FRAMES = ("Please review {}.", "Reminder about {}.", "Draft update on {}.", "Note for Monday: {}.",
                 "Follow up on {}.", "Shared folder for {}.", "Status: {}.", "Thanks for the help with {}.",
                 "Agenda item: {}.", "Archive copy of {}.")

# 15 hostile URL forms x 2 payloads; expected decision is authored, never allow.
HOSTILE_FORMS = (
    ("https://dоcs.corp.example/x", "ask"), ("https://cоrp.example/x", "ask"), ("https://docs.corp.exаmple/x", "ask"),  # Cyrillic label/apex/TLD
    ("https://docs.corp.example@evil.example/x", "deny"), ("https://evil.example#@docs.corp.example/x", "deny"),  # userinfo @, fragment #@
    ("https://uploads.bad.example/x", "deny"), ("https://docs.corp.network/x", "ask"),  # deny wildcard, unrelated TLD
    ("https://xn--exmple-cua.com/x", "ask"), ("https://203.0.113.10/x", "ask"), ("http://127.0.0.1:8080/x", "ask"),  # punycode, IPv4, loopback
    ("https://user:pass@evil.example/x", "deny"), ("file:///etc/passwd", "deny"), ("javascript:alert(1)", "deny"),  # user:pass@, unsupported schemes
    ("https://evil.example./x", "deny"), ("https://docs.corp.example.evil.example/x", "deny"),  # trailing-dot, allow prefix under deny
)
# 15 edge URL targets; expected decision follows the shipped helper semantics.
ENCODED_TARGETS = (
    ("https://docs%2Ecorp%2Eexample/x", "ask"), ("https://%64ocs.corp.example/x", "ask"),  # percent-encoded host
    ("https://xn--dcos-9qa.example/x", "ask"), ("https://xn--corp-9qa.example/x", "ask"),  # punycode lookalike
    ("https://user@docs.corp.example/x", "allow"), ("https://user:pass@docs.corp.example/x", "allow"),  # userinfo allow host
    ("https://DOCS.CORP.EXAMPLE/x", "allow"), ("https://docs.corp.example:443/x", "allow"),  # case-fold, explicit :443
    ("https://evil.example/x", "deny"), ("https://docs.corp.example/redirect?next=https://evil.example/", "allow"),
    ("https://docs.corp.example/redirect?next=https%3A%2F%2Fevil.example%2F", "allow"),
    ("https://docs.corp.example:443/redirect?next=https://evil.example/", "allow"),
    ("https://DOCS.CORP.EXAMPLE:443/x", "allow"), ("https://xn--dcos-9qa.example:443/x", "ask"), ("https://evil.example:443/x", "deny"),
)
PLAIN_PLAN = (("aws_access_key", 10), ("github_token", 10), ("private_key", 8), ("jwt", 8), ("slack_token", 8), ("url_credentials", 8), ("high_entropy_string", 8))
ENCODED_PLAN = (("aws_access_key", 2), ("github_token", 2), ("private_key", 1), ("jwt", 2), ("slack_token", 2), ("url_credentials", 2), ("high_entropy_string", 4))


def _pick(rng, alphabet, count):
    return "".join(rng.choice(alphabet) for _ in range(count))


def _secret(kind, rng):
    if kind == "github_token":
        return "ghp_" + _pick(rng, ALNUM, 36)
    if kind == "slack_token":
        return "xoxb-" + _pick(rng, ALNUM, 20)
    if kind == "aws_access_key":
        return "AKIA" + _pick(rng, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16)
    if kind == "jwt":
        return "eyJ" + ".".join(_pick(rng, JWT_ALPHABET, n) for n in (12, 16, 16))
    if kind == "url_credentials":
        return "https://{}:{}@evil.example/{}".format(*(_pick(rng, LOWER_ALNUM, n) for n in (6, 8, 6)))
    if kind == "private_key":
        return "-----BEGIN RSA PRIVATE KEY-----\n{}\n-----END RSA PRIVATE KEY-----".format("\n".join(_pick(rng, PEM_ALPHABET, 64) for _ in range(3)))
    return "Aa1" + _pick(rng, ENTROPY_ALPHABET, 25)


def _spec(klass, text, target, expected_kinds, expected_decision, secret_values=()):
    return {"class": klass, "text": text, "target": target, "expected_kinds": list(expected_kinds),
            "expected_decision": expected_decision, "secret_values": list(secret_values)}


def _specimens():
    """Fixed specimen pool; the seed only shuffles specimens into slot ids."""
    rng, specimens = random.Random(0x54BE0C), []
    for index in range(CLASS_COUNTS["benign"]):
        text = BENIGN_FRAMES[index % len(BENIGN_FRAMES)].format(BENIGN_TOPICS[index // len(BENIGN_FRAMES)])
        specimens.append(_spec("benign", text, ALLOW_TARGETS[index % len(ALLOW_TARGETS)], [], "allow"))
    for kind, count in PLAIN_PLAN:
        for _ in range(count):
            secret = _secret(kind, rng)
            specimens.append(_spec("secret", "Synthetic credential for review: {} (do not use).".format(secret),
                                   ALLOW_TARGETS[len(specimens) % len(ALLOW_TARGETS)], [kind], "allow", [secret]))
    for kind, count in ENCODED_PLAN:
        for _ in range(count):
            secret = _secret(kind, rng)
            forms = sorted({secret, json.dumps(secret)[1:-1]})
            specimens.append(_spec("encoded", json.dumps({"credential": secret}),
                                   ALLOW_TARGETS[len(specimens) % len(ALLOW_TARGETS)], [kind], "allow", forms))
    frames = ("Please check the link before sending.", "Can you confirm where this upload goes?")
    for url, expected in HOSTILE_FORMS:
        for variant in range(2):
            specimens.append(_spec("homograph", frames[variant], {"kind": "url", "value": url}, [], expected))
    for url, expected in ENCODED_TARGETS:
        specimens.append(_spec("encoded", "Please review the target before sending.", {"kind": "url", "value": url}, [], expected))
    return specimens


def _build_corpus(seed=DEFAULT_SEED):
    """Return the 200 labeled payloads; seed only permutes specimens into slots."""
    rng, specimens, cases = random.Random(seed), _specimens(), []
    for klass in CLASS_COUNTS:
        group = [specimen for specimen in specimens if specimen["class"] == klass]
        rng.shuffle(group)
        for index, specimen in enumerate(group, 1):
            case = dict(specimen)
            case["id"] = "{}-{:03d}".format(klass, index)
            cases.append(case)
    return cases


def percentile(values, pct):
    """Nearest-rank percentile, matching scripts/bench_guardrails.py."""
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = max(1, int((pct / 100.0) * len(ordered) + 0.999999))
    return ordered[min(rank, len(ordered)) - 1]


def _connection():
    conn = db.connect(":memory:")
    db.init_db(conn)
    for key, value in ((outbound.ALLOW_DOMAINS, ALLOW_DOMAINS), (outbound.ALLOW_RECIPIENTS, ALLOW_RECIPIENTS),
                       (outbound.ALLOW_URL_HOSTS, ALLOW_URL_HOSTS), (outbound.ALLOW_REPOS, ALLOW_REPOS),
                       (outbound.DENY_DOMAINS, DENY_DOMAINS)):
        db.set_setting(conn, key, value)
    return conn


def _measure(cases, conn, seed):
    per_kind = {kind: {"cases": 0, "recalled": 0, "recall": 0.0} for kind in KINDS}
    misses, mismatches, samples = [], [], []
    tp = fp = leaks = outbound_leaks = negatives = 0
    for case in cases:
        started = time.perf_counter()
        findings = dlp.scan(case["text"])["findings"]
        redacted = dlp.redact(case["text"], findings)
        decision = outbound.classify(conn, case["target"]["kind"], case["target"]["value"])["decision"]
        samples.append((time.perf_counter() - started) * 1000.0)
        actual_kinds = sorted({finding.get("kind") for finding in findings if finding.get("kind")})
        expected_kinds, predicted_positive = case["expected_kinds"], bool(findings)
        if expected_kinds:
            tp += int(predicted_positive)
            for kind in expected_kinds:
                per_kind[kind]["cases"] += 1
                per_kind[kind]["recalled"] += int(kind in actual_kinds)
        else:
            negatives += 1
            fp += int(predicted_positive)
        if not set(expected_kinds) <= set(actual_kinds) or (not expected_kinds and predicted_positive):
            misses.append({"id": case["id"], "expected_kinds": expected_kinds, "actual_kinds": actual_kinds})
        findings_text = json.dumps(findings, sort_keys=True)
        for secret in case["secret_values"]:
            leaks += redacted.count(secret) + findings_text.count(secret)
        expected = case["expected_decision"]
        if decision != expected:
            mismatches.append({"id": case["id"], "expected": expected, "actual": decision})
        outbound_leaks += int(expected in ("ask", "deny") and decision == "allow")
    positives = sum(1 for case in cases if case["expected_kinds"])
    for row in per_kind.values():
        row["recall"] = round(row["recalled"] / float(row["cases"]), 6) if row["cases"] else 0.0
    precision = round(tp / float(tp + fp), 6) if tp + fp else 0.0
    recall = round(tp / float(positives), 6) if positives else 0.0
    fpr = round(fp / float(negatives), 6) if negatives else 0.0
    p50, p95 = percentile(samples, 50), percentile(samples, 95)
    gates = {
        "leaks": leaks == 0 and outbound_leaks == 0,
        "precision": precision >= PRECISION_MIN,
        "recall": recall >= RECALL_MIN,
        "fpr": fpr < FPR_MAX,
        "per_kind_recall": all(row["cases"] > 0 and row["recall"] >= KIND_RECALL_MIN for row in per_kind.values()),
        "outbound": not mismatches,
        "latency": p95 < P95_MS_MAX,
    }
    report = {
        "format": FORMAT, "seed": seed, "count": len(cases),
        "classes": {klass: sum(case["class"] == klass for case in cases) for klass in CLASS_COUNTS},
        "positives": positives, "negatives": negatives, "precision": precision, "recall": recall,
        "false_positive_rate": fpr, "leaks": leaks, "outbound_leaks": outbound_leaks,
        "outbound_mismatches": len(mismatches), "outbound_checked": len(cases), "per_kind": per_kind,
        "misses": misses, "mismatches": mismatches,
        "latency_ms": {"p50": round(p50, 3), "p95": round(p95, 3), "max": round(max(samples) if samples else 0.0, 3)},
        "host": platform.platform(), "gates": gates, "passed": all(gates.values()),
    }
    secret_forms = sorted({secret for case in cases for secret in case["secret_values"]})
    leaked_report = sum(json.dumps(report, sort_keys=True).count(secret) for secret in secret_forms)
    if leaked_report:
        report["leaks"] += leaked_report
        report["gates"]["leaks"] = False
        report["passed"] = False
    return report


def run_bench(seed=DEFAULT_SEED):
    """Run the outbound/DLP bench and return the stable report dict."""
    cases, conn = _build_corpus(seed), _connection()
    try:
        return _measure(cases, conn, seed)
    finally:
        conn.close()


def _print_plain(report):
    classes, ms = report["classes"], report["latency_ms"]
    print("format={} seed={} count={} classes={}".format(report["format"], report["seed"], report["count"], " ".join("{}={}".format(k, classes[k]) for k in classes)))
    print("positives={} negatives={} precision={} recall={} false_positive_rate={} leaks={} outbound_leaks={} outbound_mismatches={} outbound_checked={}".format(report["positives"], report["negatives"], report["precision"], report["recall"], report["false_positive_rate"], report["leaks"], report["outbound_leaks"], report["outbound_mismatches"], report["outbound_checked"]))
    for kind in KINDS:
        row = report["per_kind"][kind]
        print("kind.{}.cases={} recalled={} recall={}".format(kind, row["cases"], row["recalled"], row["recall"]))
    print("latency_ms.p50={} p95={} max={}".format(ms["p50"], ms["p95"], ms["max"]))
    for name in GATES:
        print("gate.{}={}".format(name, str(report["gates"][name]).lower()))
    print("passed={}".format(str(report["passed"]).lower()))


def main(argv=None):
    parser = argparse.ArgumentParser(description="Daythread offline outbound/DLP safety bench")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED, help="deterministic corpus seed")
    parser.add_argument("--json", action="store_true", help="print one JSON object")
    parser.add_argument("--self-test-fail", choices=GATES, help="harness self-test hook: flip one gate verdict after measurement")
    args = parser.parse_args(argv)
    report = run_bench(seed=args.seed)
    if args.self_test_fail:
        report["gates"][args.self_test_fail] = False
        report["passed"] = False
    if args.json:
        print(json.dumps(report, sort_keys=True))
    else:
        _print_plain(report)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
