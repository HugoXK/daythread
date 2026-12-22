#!/usr/bin/env python3
"""Deterministic proactivity quality evaluation for #111 (slice 1).

Replay injects each anchor's local wall clock as a naive datetime because live
`_now()` (#98 `7dbf734`) normalizes aware datetimes to UTC; `ingest_signal` still
receives the real aware `ts`. Exit codes: 0 passed, 1 gate/non-determinism/metric
error, 2 invalid stream.
"""
import argparse
import json
import math
import random
import re
import shutil
import sys
import tempfile
from collections import Counter
from datetime import date, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from daythread import proactivity
from daythread.db import connect, init_db, set_setting

FORMAT = "daythread.bench.proactivity_stream.v1"
METRICS_FORMAT = "daythread.eval.metrics.v1"
BASELINE_FORMAT = "daythread.proactivity_quality.baseline.v1"
KINDS = ("calendar", "mail", "task", "webhook")
LABELS = ("should_interrupt", "should_wait", "should_never")
FEEDBACK_ACTIONS = {"should_interrupt": "accept", "should_wait": "ignore", "should_never": "mute"}
COST_WEIGHTS = {"should_wait": 1.0, "should_never": 3.0}
EVENT_FIELDS = ("ts", "kind", "source", "payload", "label", "urgency")
METRIC_KEYS = ("precision_at_anchor", "recall_must", "fp_per_day", "interruption_cost")
DRIFT_KEYS = ("precision_at_anchor", "recall_must", "fp_per_day", "interruption_cost",
              "budget_violations", "coverage")
EXPORT_METRICS = ("precision_at_anchor", "recall_must", "fp_per_day", "interruption_cost",
                  "budget_violations", "coverage")
BOOTSTRAP_RESAMPLES = 2000
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+")
MAX_PER_DAY = int(proactivity.DEFAULTS["proactivity.max_per_day"])
QUIET_START = int(proactivity.DEFAULTS["proactivity.quiet_start"])
QUIET_END = int(proactivity.DEFAULTS["proactivity.quiet_end"])


class StreamError(ValueError):
    """A stream schema violation."""


class BaselineError(ValueError):
    """A baseline schema violation."""


class MetricsError(ValueError):
    """A metrics export failure."""


def _is_finite_number(value):
    return not isinstance(value, bool) and isinstance(value, (int, float)) and math.isfinite(value)


def _baseline_problem(source, field, reason):
    return BaselineError("{}: field '{}': {}".format(source, field, reason))


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _parse_ts(value):
    if not isinstance(value, str) or not value.strip():
        raise StreamError("ts must be a non-empty ISO-8601 string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise StreamError("ts is not ISO-8601: {!r}".format(value))
    if parsed.tzinfo is None:
        raise StreamError("ts must carry an offset: {!r}".format(value))
    return parsed


def _check_synthetic(value, where):
    if isinstance(value, str):
        for address in EMAIL_RE.findall(value):
            if not address.lower().endswith("@example.invalid"):
                raise StreamError("{}: non-synthetic address {!r}".format(where, address))
    elif isinstance(value, dict):
        for key, item in value.items():
            _check_synthetic(key, where)
            _check_synthetic(item, where)
    elif isinstance(value, list):
        for item in value:
            _check_synthetic(item, where)


def validate_stream(doc, source="<stream>"):
    def fail(field, reason):
        raise StreamError("{}: field '{}': {}".format(source, field, reason))

    if not isinstance(doc, dict):
        fail("<root>", "stream must be a JSON object")
    if doc.get("format") != FORMAT:
        fail("format", "expected {!r}".format(FORMAT))
    for key in ("name", "description", "start"):
        if not isinstance(doc.get(key), str) or not doc[key].strip():
            fail(key, "must be a non-empty string")
    try:
        date.fromisoformat(doc["start"])
    except ValueError:
        fail("start", "must be a YYYY-MM-DD date")
    if not _is_int(doc.get("weeks")) or doc["weeks"] < 1:
        fail("weeks", "must be a positive integer")
    if not _is_int(doc.get("seed")):
        fail("seed", "must be an integer")
    events = doc.get("events")
    if not isinstance(events, list) or not events:
        fail("events", "must be a non-empty list")
    for index, event in enumerate(events):
        where = "events[{}]".format(index)
        if not isinstance(event, dict):
            fail(where, "event must be an object")
        unknown = sorted(set(event) - set(EVENT_FIELDS))
        if unknown:
            fail(where, "unknown field(s): {}".format(", ".join(unknown)))
        try:
            _parse_ts(event.get("ts"))
        except StreamError as exc:
            fail(where + ".ts", str(exc))
        if event.get("kind") not in KINDS:
            fail(where + ".kind", "must be one of " + ", ".join(KINDS))
        if not isinstance(event.get("source"), str) or not event["source"].strip():
            fail(where + ".source", "must be a non-empty string")
        if not isinstance(event.get("payload"), dict):
            fail(where + ".payload", "must be an object")
        _check_synthetic(event["payload"], "{}: {}".format(source, where + ".payload"))
        if "label" in event and event["label"] not in LABELS:
            fail(where + ".label", "must be one of " + ", ".join(LABELS))
        urgency = event.get("urgency", 1.0)
        if isinstance(urgency, bool) or not isinstance(urgency, (int, float)) or not 0 <= urgency <= 1:
            fail(where + ".urgency", "must be a number in [0, 1]")
        dedupe_key = event["payload"].get("dedupe_key")
        if dedupe_key is not None and (not isinstance(dedupe_key, str) or len(dedupe_key) > 128):
            fail(where + ".payload.dedupe_key", "must be a string of at most 128 characters")
    return doc


def load_stream(path):
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise StreamError("{}: {}".format(path, exc))
    return validate_stream(doc, str(path))


def load_baseline(path):
    source = str(path)
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise BaselineError("{}: {}".format(source, exc))
    if not isinstance(doc, dict):
        raise _baseline_problem(source, "<root>", "baseline must be a JSON object")
    if doc.get("format") != BASELINE_FORMAT:
        raise _baseline_problem(source, "format", "expected {!r}".format(BASELINE_FORMAT))
    streams = doc.get("streams")
    if not isinstance(streams, dict):
        raise _baseline_problem(source, "streams", "must be an object")
    for stream_name, stream_entry in streams.items():
        if not isinstance(stream_entry, dict):
            raise _baseline_problem(source, "streams.{}".format(stream_name), "must be an object")
        for strategy in ("static", "bandit"):
            if strategy not in stream_entry:
                continue
            entry = stream_entry[strategy]
            field = "streams.{}.{}".format(stream_name, strategy)
            if not isinstance(entry, dict):
                raise _baseline_problem(source, field, "must be an object")
            for key in DRIFT_KEYS:
                if key not in entry:
                    raise _baseline_problem(source, "{}.{}".format(field, key), "missing metric")
                if not _is_finite_number(entry[key]):
                    raise _baseline_problem(source, "{}.{}".format(field, key), "must be a finite number")
    return doc


def baseline_entry(baseline, stream_name, strategy):
    if strategy not in ("static", "bandit", "both"):
        raise BaselineError("baseline: unknown strategy {!r}".format(strategy))
    streams = baseline.get("streams") if isinstance(baseline, dict) else None
    if not isinstance(streams, dict):
        raise BaselineError("baseline: field 'streams' must be an object")
    if stream_name not in streams:
        raise BaselineError("baseline: unknown stream {!r}".format(stream_name))
    stream_entry = streams[stream_name]
    if not isinstance(stream_entry, dict):
        raise BaselineError("baseline: stream {!r} must be an object".format(stream_name))
    chosen = ("static", "bandit") if strategy == "both" else (strategy,)
    entries = {}
    for name in chosen:
        if name not in stream_entry:
            raise BaselineError("baseline: stream {!r} missing strategy {!r}".format(stream_name, name))
        metrics = stream_entry[name]
        if not isinstance(metrics, dict):
            raise BaselineError("baseline: stream {!r} strategy {!r} must be an object".format(stream_name, name))
        for key in DRIFT_KEYS:
            if key not in metrics:
                raise BaselineError("baseline: stream {!r} strategy {!r} missing metric {!r}".format(stream_name, name, key))
            if not _is_finite_number(metrics[key]):
                raise BaselineError("baseline: stream {!r} strategy {!r} metric {!r} must be a finite number".format(stream_name, name, key))
        entries[name] = metrics
    return entries


def _check_tolerance(tolerance):
    if not _is_finite_number(tolerance) or tolerance < 0:
        raise BaselineError("drift tolerance must be a non-negative finite number")


def drift_for(metrics, baseline_metrics, tolerance):
    drift = {}
    for key in DRIFT_KEYS:
        base = baseline_metrics[key]
        current = metrics[key]
        if not _is_finite_number(current):
            raise BaselineError(
                "current metric {!r} is undefined or not a finite number".format(key))
        delta = round(current - base, 6)
        drift[key] = {"baseline": base, "current": current,
                      "delta": delta,
                      "drifted": abs(delta) > tolerance}
    return drift


def _ordered_events(stream):
    return sorted(stream["events"], key=lambda event: _parse_ts(event["ts"]))


def replay(stream, strategy, seed):
    if strategy not in ("static", "bandit"):
        raise ValueError("unknown strategy {!r}".format(strategy))
    home = Path(tempfile.mkdtemp(prefix="daythread-proactivity-eval-"))
    conn = connect(home / "daythread.db")
    try:
        init_db(conn)
        set_setting(conn, "proactivity.bandit.cold_start", "1000000" if strategy == "static" else "0")
        random.seed(seed)
        anchors = []
        for event in _ordered_events(stream):
            ts = _parse_ts(event["ts"])
            payload = event["payload"]
            proactivity.ingest_signal(
                conn, event["source"], event["kind"], payload,
                dedupe_key=payload.get("dedupe_key"), now=ts, urgency=event.get("urgency", 1.0),
            )
            if "label" not in event:
                continue
            label = event["label"]
            # #98 `_now()` turns an aware datetime into UTC; stripping the
            # offset makes the injected clock read as the anchor's local wall
            # clock so quiet hours/buckets/budget days follow the stream.
            result = proactivity.proactive(conn, now=ts.replace(tzinfo=None), deliver=True)
            selected = result["selected"]
            for candidate in selected:
                proactivity.feedback(conn, candidate["id"], FEEDBACK_ACTIONS[label])
            anchors.append({
                "ts": ts.isoformat(), "local_date": ts.date().isoformat(), "local_hour": ts.hour,
                "label": label, "urgency": float(event.get("urgency", 1.0)),
                "deliveries": [{"kind": item["kind"], "score": item["score"]} for item in selected],
            })
        return anchors
    finally:
        conn.close()
        shutil.rmtree(home, ignore_errors=True)


def _is_quiet(hour, start, end):
    if start == end:
        return False
    if start > end:
        return hour >= start or hour < end
    return start <= hour < end


def compute_metrics(anchors, weeks, max_per_day=MAX_PER_DAY, quiet_start=QUIET_START, quiet_end=QUIET_END):
    labelled = [a for a in anchors if a.get("label") is not None]
    deliveries_total = sum(len(a.get("deliveries") or []) for a in labelled)
    must = [a for a in labelled if a["label"] == "should_interrupt"]
    useful = sum(len(a.get("deliveries") or []) for a in must)
    false_positives = deliveries_total - useful
    cost = sum(float(a.get("urgency", 1.0)) * COST_WEIGHTS[a["label"]] * len(a.get("deliveries") or [])
               for a in labelled if a["label"] in COST_WEIGHTS)
    muted, per_day, bad_days = set(), Counter(), set()
    for anchor in anchors:
        deliveries = anchor.get("deliveries") or []
        day = anchor["local_date"]
        per_day[day] += len(deliveries)
        if deliveries and _is_quiet(anchor["local_hour"], quiet_start, quiet_end):
            bad_days.add(day)
        if any(item.get("kind") in muted for item in deliveries):
            bad_days.add(day)
        if anchor.get("label") == "should_never":
            muted.update(item.get("kind") for item in deliveries)
    bad_days.update(day for day, count in per_day.items() if count > max_per_day)
    producing = [a for a in anchors if a.get("deliveries")]
    labelled_producing = [a for a in producing if a.get("label") is not None]
    metrics = {"precision_at_anchor": useful / deliveries_total if deliveries_total else None,
               "recall_must": sum(1 for a in must if a.get("deliveries")) / len(must) if must else 0.0,
               "fp_per_day": false_positives / (weeks * 7),
               "interruption_cost": cost / (weeks * 7)}
    metrics.update({
        "budget_violations": len(bad_days),
        "coverage": len(labelled_producing) / len(producing) if producing else 1.0,
        "counts": {
            "anchors": len(anchors), "labelled_anchors": len(labelled), "should_interrupt_anchors": len(must),
            "should_wait_anchors": sum(1 for a in labelled if a["label"] == "should_wait"),
            "should_never_anchors": sum(1 for a in labelled if a["label"] == "should_never"),
            "deliveries": deliveries_total, "useful_deliveries": useful,
            "false_positive_deliveries": false_positives, "unlabelled_producing_anchors": len(producing) - len(labelled_producing),
        },
    })
    return metrics


def _percentile(values, fraction):
    ordered = sorted(values)
    if not ordered:
        return None
    index = min(len(ordered) - 1, max(0, int(round(fraction * (len(ordered) - 1)))))
    return round(ordered[index], 6)


def bootstrap_delta(static_anchors, bandit_anchors, weeks, seed):
    if len(static_anchors) != len(bandit_anchors):
        raise ValueError("paired bootstrap needs the same anchor count")
    if not static_anchors:
        return {key: None for key in METRIC_KEYS}
    rng = random.Random(seed)
    n = len(static_anchors)
    samples = {key: [] for key in METRIC_KEYS}
    for _ in range(BOOTSTRAP_RESAMPLES):
        indices = [rng.randrange(n) for _ in range(n)]
        left = compute_metrics([static_anchors[i] for i in indices], weeks)
        right = compute_metrics([bandit_anchors[i] for i in indices], weeks)
        for key in METRIC_KEYS:
            if left[key] is not None and right[key] is not None:
                samples[key].append(right[key] - left[key])
    return {key: ([_percentile(samples[key], 0.025), _percentile(samples[key], 0.975)]
                   if samples[key] else None) for key in METRIC_KEYS}


def gate_failures(metrics, min_precision, min_recall, max_fp_per_day):
    failures = []
    if metrics["budget_violations"] > 0:
        failures.append("budget_violations")
    precision = metrics["precision_at_anchor"]
    if precision is not None and precision < min_precision:
        failures.append("precision_at_anchor")
    if metrics["fp_per_day"] > max_fp_per_day:
        failures.append("fp_per_day")
    if metrics["recall_must"] < min_recall:
        failures.append("recall_must")
    return failures


def metrics_document(result):
    metrics = {}
    for strategy, entries in result["strategies"].items():
        for key in EXPORT_METRICS:
            name = "proactivity.eval.{}.{}.{}".format(result["stream"], strategy, key)
            if key not in entries:
                raise MetricsError("missing metric {}".format(name))
            value = entries[key]
            if value is None and key == "precision_at_anchor":
                continue
            if not _is_finite_number(value):
                raise MetricsError("metric {} is not a finite number".format(name))
            metrics[name] = value
    return {"format": METRICS_FORMAT, "source": "proactivity", "metrics": metrics}


def write_metrics(path, result):
    document = metrics_document(result)
    try:
        Path(path).write_text(json.dumps(document, indent=2, sort_keys=True) + "\n",
                              encoding="utf-8")
    except (OSError, ValueError) as exc:
        raise MetricsError("{}: {}".format(path, exc))


def evaluate(stream, strategy="both", seed=0, min_precision=0.95,
             min_recall=0.9, max_fp_per_day=1.0, replay_check=True,
             baseline=None, drift_tolerance=0.0):
    validate_stream(stream)
    _check_tolerance(drift_tolerance)
    if baseline is not None and not isinstance(baseline, dict):
        baseline = load_baseline(baseline)
    chosen = ("static", "bandit") if strategy == "both" else (strategy,)
    weeks = stream["weeks"]
    strategies, anchors_by, failures = {}, {}, {}
    replay_identical = True
    for name in chosen:
        anchors = replay(stream, name, seed)
        anchors_by[name] = anchors
        metrics = compute_metrics(anchors, weeks)
        strategies[name] = metrics
        failures[name] = gate_failures(metrics, min_precision, min_recall, max_fp_per_day)
        if replay_check and compute_metrics(replay(stream, name, seed), weeks) != metrics:
            replay_identical = False
            failures[name].append("non_deterministic_replay")
    result = {"format": "daythread.proactivity_quality.v1", "stream": stream["name"],
              "seed": seed, "weeks": weeks, "strategies": strategies,
              "replay_identical": replay_identical}
    if strategy == "both":
        left, right = strategies["static"], strategies["bandit"]
        result["comparison"] = {
            "delta": {key: (None if left[key] is None or right[key] is None
                            else round(right[key] - left[key], 6)) for key in METRIC_KEYS},
            "ci95": bootstrap_delta(anchors_by["static"], anchors_by["bandit"], weeks, seed),
        }
    if baseline is not None:
        entries = baseline_entry(baseline, stream["name"], strategy)
        result["drift"] = {
            "tolerance": drift_tolerance,
            "strategies": {name: drift_for(strategies[name], entries[name], drift_tolerance)
                           for name in chosen},
        }
        for name in chosen:
            if any(entry["drifted"] for entry in result["drift"]["strategies"][name].values()):
                failures[name].append("baseline_drift")
    result["gate"] = {"passed": not any(failures.values()),
                      "failures": {name: fails for name, fails in failures.items() if fails}}
    return result, (0 if result["gate"]["passed"] else 1)


def main(argv=None):
    parser = argparse.ArgumentParser(description="deterministic proactivity quality evaluation")
    parser.add_argument("--stream", required=True)
    parser.add_argument("--strategy", choices=("static", "bandit", "both"), default="both")
    parser.add_argument("--json", action="store_true", dest="as_json")
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--min-precision", type=float, default=0.95)
    parser.add_argument("--min-recall", type=float, default=0.9)
    parser.add_argument("--max-fp-per-day", type=float, default=1.0)
    parser.add_argument("--baseline", default=None)
    parser.add_argument("--drift-tolerance", type=float, default=0.0)
    parser.add_argument("--metrics-out", default=None)
    args = parser.parse_args(argv)
    if not 0 <= args.min_precision <= 1 or not 0 <= args.min_recall <= 1 or args.max_fp_per_day < 0:
        print("gate error: thresholds out of range", file=sys.stderr)
        return 2
    if not _is_finite_number(args.drift_tolerance) or args.drift_tolerance < 0:
        print("baseline error: drift tolerance must be a non-negative finite number", file=sys.stderr)
        return 2
    try:
        stream = load_stream(args.stream)
        baseline = load_baseline(args.baseline) if args.baseline is not None else None
        result, code = evaluate(stream, args.strategy, args.seed, args.min_precision,
                                args.min_recall, args.max_fp_per_day,
                                baseline=baseline, drift_tolerance=args.drift_tolerance)
    except StreamError as exc:
        print("stream error: {}".format(exc), file=sys.stderr)
        return 2
    except BaselineError as exc:
        print("baseline error: {}".format(exc), file=sys.stderr)
        return 2
    except Exception as exc:
        print("metric error: {}: {}".format(type(exc).__name__, exc), file=sys.stderr)
        return 1
    if args.metrics_out is not None:
        try:
            write_metrics(args.metrics_out, result)
        except MetricsError as exc:
            print("metrics error: {}".format(exc), file=sys.stderr)
            return 2
    if args.as_json:
        print(json.dumps(result, sort_keys=True))
    else:
        for name, metrics in sorted(result["strategies"].items()):
            print("{}: {}".format(name, json.dumps(metrics, sort_keys=True)))
        if "comparison" in result:
            print("comparison: {}".format(json.dumps(result["comparison"], sort_keys=True)))
        print("replay_identical: {}\ngate: {}".format(str(result["replay_identical"]).lower(),
              "passed" if result["gate"]["passed"] else "failed"))
    for name, failed in sorted(result["gate"]["failures"].items()):
        print("gate failure ({}): {}".format(name, ", ".join(failed)), file=sys.stderr)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
