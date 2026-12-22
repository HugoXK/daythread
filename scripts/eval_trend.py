#!/usr/bin/env python3
"""Report-only trend report for `daythread.eval.metrics.v1` documents (#793).

Reads two local documents without modifying them. Invalid input prints
`trend error: <message>` on stderr and exits 2 with empty stdout.
"""

import argparse
import json
import math
import sys
from pathlib import Path

METRICS_FORMAT = "daythread.eval.metrics.v1"
TREND_FORMAT = "daythread.eval.trend.v1"


class TrendError(ValueError):
    pass


def _is_finite_number(value):
    try:
        return not isinstance(value, bool) and isinstance(value, (int, float)) and math.isfinite(value)
    except OverflowError:
        return False


def _load_document(path):
    label = str(path)
    try:
        document = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise TrendError("{}: {}".format(label, exc))
    if not isinstance(document, dict):
        raise TrendError("{}: document must be a JSON object".format(label))
    if document.get("format") != METRICS_FORMAT:
        raise TrendError("{}: format must be {!r}".format(label, METRICS_FORMAT))
    source = document.get("source")
    if not isinstance(source, str) or not source:
        raise TrendError("{}: source must be a non-empty string".format(label))
    metrics = document.get("metrics")
    if not isinstance(metrics, dict) or not metrics:
        raise TrendError("{}: metrics must be a non-empty object".format(label))
    for name, value in metrics.items():
        parts = name.split(".") if isinstance(name, str) else []
        if not isinstance(name, str) or not name or len(parts) < 2 or any(not part for part in parts):
            raise TrendError("{}: metric name {!r} must be a non-empty dotted string".format(label, name))
        if not _is_finite_number(value):
            raise TrendError("{}: metric {!r} must be a finite number".format(label, name))
    return source, metrics


def build_trend(baseline_path, current_path):
    baseline_source, baseline_metrics = _load_document(baseline_path)
    current_source, current_metrics = _load_document(current_path)
    if baseline_source != current_source:
        raise TrendError("source mismatch: {!r} != {!r}".format(baseline_source, current_source))
    if set(baseline_metrics) != set(current_metrics):
        missing = sorted(set(baseline_metrics) - set(current_metrics))
        extra = sorted(set(current_metrics) - set(baseline_metrics))
        raise TrendError("metric name sets differ (missing: {}; extra: {})".format(
            ", ".join(missing), ", ".join(extra)))
    metrics = {}
    for name in sorted(baseline_metrics):
        baseline, current = baseline_metrics[name], current_metrics[name]
        difference = current - baseline
        if not _is_finite_number(difference):
            raise TrendError("delta for {!r} is not finite".format(name))
        delta = round(difference, 6) or 0.0
        direction = "up" if delta > 0 else "down" if delta < 0 else "flat"
        metrics[name] = {"baseline": baseline, "current": current,
                         "delta": delta, "direction": direction}
    return {"format": TREND_FORMAT, "source": baseline_source, "metrics": metrics}


def render_human(document):
    lines = []
    for name in sorted(document["metrics"]):
        entry = document["metrics"][name]
        lines.append("{}: {} -> {} (delta {}, {})".format(
            name, json.dumps(entry["baseline"], allow_nan=False),
            json.dumps(entry["current"], allow_nan=False),
            json.dumps(entry["delta"], allow_nan=False), entry["direction"]))
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description="Compare two daythread.eval.metrics.v1 documents.")
    parser.add_argument("--baseline", required=True, help="baseline metrics document")
    parser.add_argument("--current", required=True, help="current metrics document")
    parser.add_argument("--json", action="store_true", dest="as_json",
                        help="print the trend report as JSON")
    args = parser.parse_args(argv)
    try:
        document = build_trend(args.baseline, args.current)
    except TrendError as exc:
        print("trend error: {}".format(exc), file=sys.stderr)
        return 2
    if args.as_json:
        sys.stdout.write(json.dumps(document, indent=2, sort_keys=True) + "\n")
    else:
        sys.stdout.write(render_human(document))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
