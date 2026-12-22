#!/usr/bin/env python3
"""Render GitHub workflow annotations for proactivity-eval reports (#795)."""

import argparse
import json
import math
import sys
from pathlib import Path

REPORT_FORMAT = "daythread.proactivity_quality.v1"
KIND = "proactivity-quality"
TITLE_PREFIX = "proactivity-eval"
METRIC_KEYS = ("precision_at_anchor", "recall_must", "fp_per_day",
               "interruption_cost", "budget_violations", "coverage")


class AnnotationError(ValueError):
    pass


def _is_finite_number(value):
    try:
        return not isinstance(value, bool) and isinstance(value, (int, float)) and math.isfinite(value)
    except OverflowError:
        return False


def _reject_constant(value):
    raise ValueError("invalid JSON constant {!r}".format(value))


def _escape(value, title=False):
    text = str(value).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    if title:
        text = text.replace(":", "%3A").replace(",", "%2C")
    return text


def _load_report(path):
    label = str(path)
    try:
        document = json.loads(Path(path).read_text(encoding="utf-8"),
                              parse_constant=_reject_constant)
    except (OSError, ValueError) as exc:
        raise AnnotationError("{}: {}".format(label, exc))
    if not isinstance(document, dict):
        raise AnnotationError("{}: document must be a JSON object".format(label))
    if document.get("format") != REPORT_FORMAT:
        raise AnnotationError("{}: format must be {!r}".format(label, REPORT_FORMAT))
    stream = document.get("stream")
    if not isinstance(stream, str) or not stream.strip():
        raise AnnotationError("{}: stream must be a non-empty string".format(label))
    strategies = document.get("strategies")
    if not isinstance(strategies, dict) or not strategies:
        raise AnnotationError("{}: strategies must be a non-empty object".format(label))
    for name, values in strategies.items():
        if not isinstance(name, str) or not name.strip():
            raise AnnotationError("{}: strategy name {!r} must be a non-empty string".format(label, name))
        if not isinstance(values, dict):
            raise AnnotationError("{}: strategy {!r} must be an object".format(label, name))
        for key in METRIC_KEYS:
            if key not in values:
                raise AnnotationError("{}: strategy {!r} is missing {!r}".format(label, name, key))
            value = values[key]
            if key == "precision_at_anchor" and value is None:
                continue
            if not _is_finite_number(value):
                raise AnnotationError("{}: strategy {!r} metric {!r} must be a finite number".format(label, name, key))
    gate = document.get("gate")
    if not isinstance(gate, dict):
        raise AnnotationError("{}: gate must be an object".format(label))
    passed = gate.get("passed")
    if not isinstance(passed, bool):
        raise AnnotationError("{}: gate.passed must be a boolean".format(label))
    failures = gate.get("failures")
    if not isinstance(failures, dict):
        raise AnnotationError("{}: gate.failures must be an object".format(label))
    for name, names in failures.items():
        if name not in strategies:
            raise AnnotationError("{}: failure strategy {!r} is absent from strategies".format(label, name))
        if not isinstance(names, list):
            raise AnnotationError("{}: gate.failures[{!r}] must be a list".format(label, name))
        for failure in names:
            if not isinstance(failure, str) or not failure.strip():
                raise AnnotationError("{}: failure names must be non-empty strings".format(label))
    return stream, strategies, passed, failures


def render_annotations(stream, strategies, passed, failures):
    lines = []
    for name in sorted(failures):
        title = _escape("{} ({})".format(TITLE_PREFIX, name), title=True)
        for failure in failures[name]:
            lines.append("::error title={}::{}".format(title, _escape(failure)))
    gate_text = "passed" if passed else "failed"
    for name in sorted(strategies):
        values = strategies[name]
        data = " ".join("{}={}".format(key, json.dumps(values[key], allow_nan=False))
                        for key in METRIC_KEYS)
        data += " gate={}".format(gate_text)
        title = _escape("{} ({} / {})".format(TITLE_PREFIX, stream, name), title=True)
        lines.append("::notice title={}::{}".format(title, _escape(data)))
    return lines


def main(argv=None):
    parser = argparse.ArgumentParser(description="Render proactivity-eval workflow annotations.")
    parser.add_argument("--kind", required=True, help="report kind (proactivity-quality)")
    parser.add_argument("--report", required=True, help="path to the JSON report")
    args = parser.parse_args(argv)
    try:
        if args.kind != KIND:
            raise AnnotationError("unsupported kind {!r}".format(args.kind))
        lines = render_annotations(*_load_report(args.report))
    except AnnotationError as exc:
        print("annotation error: {}".format(exc), file=sys.stderr)
        return 2
    for line in lines:
        print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
