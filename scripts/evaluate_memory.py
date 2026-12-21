#!/usr/bin/env python3
"""Deterministic memory-quality evaluation for #110 (slice 1).

Seeds a throwaway in-memory database per labelled case and prints one JSON
object with per-family metrics for extraction, retrieval, conflicts, deletion
and temporal correctness. Exit codes: 0 clean, 1 gate failure or metric/replay
error, 2 invalid label file (file, line and field on stderr).
"""
import argparse
import json
import math
import os
import platform
import subprocess
import sys
from collections import Counter
from datetime import datetime, timezone
from itertools import combinations
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from daythread import memory
from daythread.db import connect, init_db

FORMAT = "daythread.memory_eval.v1"
BASELINE_FORMAT = "daythread.memory_eval.baseline.v1"
METRICS_FORMAT = "daythread.eval.metrics.v1"
FAMILIES = ("extraction", "retrieval", "conflicts", "deletion", "temporal")
TRACKED_METRICS = {
    "extraction": ("precision", "recall", "f1"),
    "retrieval": ("mrr", "ndcg_at_10", "recall_at_10"),
    "conflicts": ("precision", "recall", "f1"),
    "deletion": ("deletion_recall",),
    "temporal": ("temporal_exactness",),
}
FIXED_NOW = datetime(2026, 6, 1, tzinfo=timezone.utc)
DEFAULT_LABELS = Path("bench/labels/memory")
FACT_FIELDS = ("subject_type", "subject_id", "predicate", "value")


class LabelError(ValueError):
    """A label schema violation; carries the offending file, line and field."""

    def __init__(self, file, line, field, reason):
        self.file, self.line, self.field = str(file), int(line), field
        super().__init__("{}:{}: field '{}': {}".format(self.file, self.line, field, reason))


class BaselineError(ValueError):
    """A baseline schema or drift-tolerance violation."""


class MetricsError(ValueError):
    """A metrics-export document or path violation."""


def _is_finite_number(value):
    return not isinstance(value, bool) and isinstance(value, (int, float)) and math.isfinite(value)


def _baseline_problem(source, field, reason):
    return BaselineError("{}: field '{}': {}".format(source, field, reason))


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
    if doc.get("version") != 1 or isinstance(doc.get("version"), bool):
        raise _baseline_problem(source, "version", "expected 1")
    families = doc.get("families")
    if not isinstance(families, dict):
        raise _baseline_problem(source, "families", "must be an object")
    unknown = sorted(set(families) - set(FAMILIES))
    if unknown:
        raise _baseline_problem(source, "families", "unknown family: " + ", ".join(unknown))
    missing = [family for family in FAMILIES if family not in families]
    if missing:
        raise _baseline_problem(source, "families", "missing family: " + ", ".join(missing))
    for family in FAMILIES:
        entry = families[family]
        if not isinstance(entry, dict):
            raise _baseline_problem(source, "families.{}".format(family), "must be an object")
        for key in TRACKED_METRICS[family]:
            field = "families.{}.{}".format(family, key)
            if key not in entry:
                raise _baseline_problem(source, field, "missing metric")
            if not _is_finite_number(entry[key]):
                raise _baseline_problem(source, field, "must be a finite number")
    return doc


def _check_tolerance(tolerance):
    if not _is_finite_number(tolerance) or tolerance < 0:
        raise BaselineError("drift tolerance must be a non-negative finite number")
    return float(tolerance)


def drift_for(metrics, baseline_families, families, tolerance):
    drift = {}
    for family in families:
        entry = baseline_families[family]
        drift[family] = {}
        for key in TRACKED_METRICS[family]:
            current = metrics[family][key]
            base = entry[key]
            delta = round(current - base, 6)
            drift[family][key] = {"baseline": base, "current": current, "delta": delta,
                                  "drifted": abs(delta) > tolerance}
    return drift


def metrics_document(result):
    metrics = {}
    for family, entries in result["families"].items():
        for key in TRACKED_METRICS[family]:
            value = entries.get(key)
            if not _is_finite_number(value):
                raise MetricsError("metric {}.{} is not a finite number".format(family, key))
            metrics["memory.eval.{}.{}".format(family, key)] = value
    return {"format": METRICS_FORMAT, "source": "memory", "metrics": metrics}


def write_metrics(path, result):
    document = metrics_document(result)
    try:
        Path(path).write_text(json.dumps(document, indent=2, sort_keys=True) + "\n",
                              encoding="utf-8")
    except (OSError, ValueError) as exc:
        raise MetricsError("{}: {}".format(path, exc))


def _norm(value):
    return " ".join(str(value).strip().split()).casefold()


def _triple(item):
    return tuple(_norm(item.get(key, "")) for key in FACT_FIELDS)


def _ratio(numerator, denominator):
    return numerator / denominator if denominator else 0.0


def _prf(tp, fp, fn):
    precision = _ratio(tp, tp + fp)
    recall = _ratio(tp, tp + fn)
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return precision, recall, f1


def _loadavg():
    try:
        return [round(value, 2) for value in os.getloadavg()]
    except (OSError, AttributeError):
        return None


def _git_sha():
    try:
        out = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True,
                             timeout=2, cwd=str(Path(__file__).resolve().parent.parent))
        return out.stdout.strip() if out.returncode == 0 else None
    except Exception:
        return None


def _host():
    return {"python": platform.python_version(), "platform": platform.platform(),
            "loadavg": _loadavg(), "git_sha": _git_sha()}


def _require(obj, field, file, line, kind=str):
    if field not in obj:
        raise LabelError(file, line, field, "missing required field")
    value = obj[field]
    if not isinstance(value, kind) or (kind is str and not value.strip()):
        raise LabelError(file, line, field, "expected {}".format(kind.__name__))
    return value


def _object(value, file, line, field):
    if not isinstance(value, dict):
        raise LabelError(file, line, field, "expected object")
    return value


def _validate_fact(fact, file, line, prefix, refs):
    _object(fact, file, line, prefix)
    ref = _require(fact, "ref", file, line)
    if ref in refs:
        raise LabelError(file, line, prefix + ".ref", "duplicate ref '{}'".format(ref))
    refs.add(ref)
    for key in FACT_FIELDS:
        _require(fact, key, file, line)


def _validate_case(case, family, file, line):
    _object(case, file, line, "record")
    case_id = _require(case, "id", file, line)
    if case.get("family") != family:
        raise LabelError(file, line, "family", "expected '{}'".format(family))
    if family == "extraction":
        _require(case, "note", file, line)
        for i, item in enumerate(_require(case, "expected", file, line, list)):
            _object(item, file, line, "expected[{}]".format(i))
            for key in FACT_FIELDS:
                _require(item, key, file, line)
        return case_id
    refs = set()
    facts = _require(case, "facts", file, line, list)
    for i, fact in enumerate(facts):
        _validate_fact(fact, file, line, "facts[{}]".format(i), refs)
    if family == "retrieval":
        _require(case, "query", file, line)
        for i, item in enumerate(_require(case, "relevant", file, line, list)):
            _object(item, file, line, "relevant[{}]".format(i))
            if _require(item, "ref", file, line) not in refs:
                raise LabelError(file, line, "relevant[{}].ref".format(i), "unknown ref")
            if _require(item, "grade", file, line, int) not in (1, 2):
                raise LabelError(file, line, "relevant[{}].grade".format(i), "expected 1 or 2")
    elif family == "conflicts":
        for i, pair in enumerate(_require(case, "expected_pairs", file, line, list)):
            prefix = "expected_pairs[{}]".format(i)
            if not isinstance(pair, list) or len(pair) != 2:
                raise LabelError(file, line, prefix, "expected two refs")
            for ref in pair:
                if ref not in refs:
                    raise LabelError(file, line, prefix, "unknown ref '{}'".format(ref))
    elif family == "deletion":
        delete = _require(case, "delete", file, line, list)
        for ref in delete:
            if ref not in refs:
                raise LabelError(file, line, "delete", "unknown ref '{}'".format(ref))
        deleted = set(delete)
        for i, fact in enumerate(facts):
            sentinel = _require(fact, "sentinel", file, line)
            if fact["ref"] in deleted and sentinel not in fact["value"]:
                raise LabelError(file, line, "facts[{}].sentinel".format(i), "sentinel missing")
    elif family == "temporal":
        action_ids = set()
        for i, action in enumerate(_require(case, "actions", file, line, list)):
            prefix = "actions[{}]".format(i)
            _object(action, file, line, prefix)
            kind = _require(action, "kind", file, line)
            if kind == "supersede":
                for key in ("ref", "value", "new_ref"):
                    _require(action, key, file, line)
                if action["new_ref"] in refs:
                    raise LabelError(file, line, prefix + ".new_ref", "ref already exists")
                refs.add(action["new_ref"])
            elif kind == "edit":
                for key in ("ref", "value"):
                    _require(action, key, file, line)
            elif kind == "resolve_time_range":
                action_ids.add(_require(action, "id", file, line))
                targets = _require(action, "refs", file, line, list)
                if len(targets) < 2 or any(ref not in refs for ref in targets):
                    raise LabelError(file, line, prefix + ".refs", "need at least two known refs")
            else:
                raise LabelError(file, line, prefix + ".kind", "unknown action '{}'".format(kind))
        assertions = _require(case, "assertions", file, line, list)
        for i, assertion in enumerate(assertions):
            prefix = "assertions[{}]".format(i)
            _object(assertion, file, line, prefix)
            kind = _require(assertion, "kind", file, line)
            if kind == "history_actions":
                if any(not isinstance(a, str) for a in _require(assertion, "expected", file, line, list)):
                    raise LabelError(file, line, prefix + ".expected", "expected list of str")
            elif kind == "search_present":
                _require(assertion, "query", file, line)
                if not isinstance(assertion.get("expected"), bool):
                    raise LabelError(file, line, prefix + ".expected", "expected bool")
            elif kind == "resolve_order":
                if _require(assertion, "action", file, line) not in action_ids:
                    raise LabelError(file, line, prefix + ".action", "unknown action")
                _require(assertion, "expected", file, line, list)
            elif kind == "fact_field":
                _require(assertion, "field", file, line)
                if "expected" not in assertion:
                    raise LabelError(file, line, prefix + ".expected", "missing required field")
            elif kind == "has_valid_to":
                if not isinstance(assertion.get("expected"), bool):
                    raise LabelError(file, line, prefix + ".expected", "expected bool")
            else:
                raise LabelError(file, line, prefix + ".kind", "unknown assertion '{}'".format(kind))
            if kind in ("history_actions", "search_present", "fact_field", "has_valid_to"):
                if _require(assertion, "ref", file, line) not in refs:
                    raise LabelError(file, line, prefix + ".ref", "unknown ref")
    else:
        raise LabelError(file, line, "family", "unknown family '{}'".format(family))
    return case_id


def load_labels(labels_dir, family):
    path = Path(labels_dir) / "{}.jsonl".format(family)
    if not path.exists():
        raise LabelError(path, 0, "file", "missing label file")
    cases, ids = [], set()
    for line_no, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not raw.strip():
            continue
        try:
            case = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise LabelError(path, line_no, "json", str(exc))
        case_id = _validate_case(case, family, path, line_no)
        if case_id in ids:
            raise LabelError(path, line_no, "id", "duplicate id '{}'".format(case_id))
        ids.add(case_id)
        cases.append(case)
    if not cases:
        raise LabelError(path, 0, "file", "no cases")
    return cases


def ndcg_at_k(ranked_ids, grades, k=10):
    dcg = 0.0
    for position, fact_id in enumerate(ranked_ids[:k], start=1):
        dcg += ((2 ** grades.get(fact_id, 0)) - 1) / math.log2(position + 1)
    ideal = sorted(grades.values(), reverse=True)[:k]
    idcg = sum(((2 ** grade) - 1) / math.log2(position + 1)
               for position, grade in enumerate(ideal, start=1))
    return dcg / idcg if idcg else 0.0


def mrr(ranked_ids, grades):
    for position, fact_id in enumerate(ranked_ids, start=1):
        if grades.get(fact_id, 0) > 0:
            return 1.0 / position
    return 0.0


def recall_at_k(ranked_ids, grades, k=10):
    relevant = set(grades)
    if not relevant:
        return 0.0
    return len(relevant & set(ranked_ids[:k])) / len(relevant)


def ranking_metrics(ranked_ids, grades, k=10):
    return {
        "ndcg_at_10": ndcg_at_k(ranked_ids, grades, k),
        "mrr": mrr(ranked_ids, grades),
        "recall_at_10": recall_at_k(ranked_ids, grades, k),
    }


def _new_conn():
    conn = connect(":memory:")
    conn.execute("PRAGMA temp_store = MEMORY")
    init_db(conn)
    return conn


def _seed(conn, spec):
    fact = memory.add_fact(conn, spec["subject_type"], spec["subject_id"],
                           spec["predicate"], spec["value"],
                           confidence=float(spec.get("confidence", 0.8)),
                           source="memory-eval", valid_from=spec.get("valid_from"))
    keys = [key for key in ("valid_to", "updated_at") if key in spec]
    if keys:
        sets = ", ".join("{} = ?".format(key) for key in keys)
        conn.execute("UPDATE facts SET {} WHERE id = ?".format(sets),
                     [spec[key] for key in keys] + [fact["id"]])
        conn.commit()
    return fact["id"]


def evaluate_extraction(cases):
    tp = fp = fn = exact = 0
    predicted_total = expected_total = 0
    for case in cases:
        predicted = Counter(_triple(item) for item in memory.extract_facts(case["note"]))
        expected = Counter(_triple(item) for item in case["expected"])
        tp += sum((predicted & expected).values())
        fp += sum((predicted - expected).values())
        fn += sum((expected - predicted).values())
        predicted_total += sum(predicted.values())
        expected_total += sum(expected.values())
        exact += 1 if predicted == expected else 0
    precision, recall, f1 = _prf(tp, fp, fn)
    return {"precision": precision, "recall": recall, "f1": f1, "exact_match": exact,
            "cases": len(cases), "predicted": predicted_total, "expected": expected_total}


def evaluate_retrieval(cases):
    ndcgs, mrrs, recalls = [], [], []
    for case in cases:
        conn = _new_conn()
        try:
            id_map = {fact["ref"]: _seed(conn, fact) for fact in case["facts"]}
            grades = {id_map[item["ref"]]: item["grade"] for item in case["relevant"]}
            payload = memory.hybrid_search(conn, case["query"], limit=10, now=FIXED_NOW)
            ranked = [row["id"] for row in payload["results"]][:10]
            scores = ranking_metrics(ranked, grades, 10)
            ndcgs.append(scores["ndcg_at_10"])
            mrrs.append(scores["mrr"])
            recalls.append(scores["recall_at_10"])
        finally:
            conn.close()
    return {"ndcg_at_10": sum(ndcgs) / len(ndcgs), "mrr": sum(mrrs) / len(mrrs),
            "recall_at_10": sum(recalls) / len(recalls), "queries": len(cases)}


def evaluate_conflicts(cases):
    tp = fp = fn = detected_total = expected_total = 0
    for case in cases:
        conn = _new_conn()
        try:
            id_map = {fact["ref"]: _seed(conn, fact) for fact in case["facts"]}
            detected = set()
            for cluster in memory.list_conflict_clusters(conn):
                for left, right in combinations(cluster["member_ids"], 2):
                    detected.add(frozenset((left, right)))
            expected = {frozenset((id_map[a], id_map[b])) for a, b in case["expected_pairs"]}
            tp += len(detected & expected)
            fp += len(detected - expected)
            fn += len(expected - detected)
            detected_total += len(detected)
            expected_total += len(expected)
        finally:
            conn.close()
    precision, recall, f1 = _prf(tp, fp, fn)
    return {"precision": precision, "recall": recall, "f1": f1, "cases": len(cases),
            "expected_pairs": expected_total, "detected_pairs": detected_total}


def _default_read_paths():
    return {
        "search_facts": lambda conn, query: memory.search_facts(conn, query, limit=50),
        "hybrid_search": lambda conn, query: memory.hybrid_search(conn, query, limit=50, now=FIXED_NOW),
        "get_fact": lambda conn, fact_id: memory.get_fact(conn, fact_id),
        "history": lambda conn, fact_id: memory.history(conn, fact_id),
        "lifecycle_stats": lambda conn: memory.lifecycle_stats(conn),
    }


def _search_exposes(row_or_payload, fact_id, sentinel):
    text = json.dumps(row_or_payload, default=str, sort_keys=True, ensure_ascii=False)
    return fact_id in text or sentinel in text


def evaluate_deletion(cases, read_paths=None):
    paths = read_paths or _default_read_paths()
    deleted_total = leaks = tombstone_failures = lifecycle_mismatches = 0
    for case in cases:
        conn = _new_conn()
        try:
            id_map = {fact["ref"]: _seed(conn, fact) for fact in case["facts"]}
            sentinels = {fact["ref"]: fact["sentinel"] for fact in case["facts"]}
            deleted = list(dict.fromkeys(case["delete"]))
            for ref in deleted:
                memory.delete_fact(conn, id_map[ref])
            deleted_total += len(deleted)
            remaining = len(case["facts"]) - len(deleted)
            if paths["lifecycle_stats"](conn).get("active") != remaining:
                lifecycle_mismatches += 1
            for ref in deleted:
                fact_id, sentinel = id_map[ref], sentinels[ref]
                found = paths["search_facts"](conn, sentinel)
                if _search_exposes(found, fact_id, sentinel):
                    leaks += 1
                payload = paths["hybrid_search"](conn, sentinel)
                active = {
                    "results": payload.get("results", []),
                    "candidates": [c for c in payload.get("candidates", []) if c.get("included")],
                }
                if _search_exposes(active, fact_id, sentinel):
                    leaks += 1
                row = paths["get_fact"](conn, fact_id)
                if not row or not row.get("deleted_at"):
                    tombstone_failures += 1
                entries = paths["history"](conn, fact_id)
                if not any(entry.get("action") == "delete" for entry in entries):
                    tombstone_failures += 1
        finally:
            conn.close()
    return {"deletion_recall": 1.0 if leaks == 0 else 0.0, "deleted_facts": deleted_total,
            "leaks": leaks,
            "tombstone_failures": tombstone_failures,
            "lifecycle_mismatches": lifecycle_mismatches, "cases": len(cases),
            "gate_failed": bool(leaks or tombstone_failures or lifecycle_mismatches)}


def evaluate_temporal(cases):
    matched = total = 0
    for case in cases:
        conn = _new_conn()
        try:
            refs = {fact["ref"]: _seed(conn, fact) for fact in case["facts"]}
            results = {}
            for action in case["actions"]:
                kind = action["kind"]
                if kind == "supersede":
                    new = memory.supersede_fact(conn, refs[action["ref"]], action["value"])
                    refs[action["new_ref"]] = new["id"]
                elif kind == "edit":
                    memory.edit_fact(conn, refs[action["ref"]], value=action["value"])
                elif kind == "resolve_time_range":
                    ids = [refs[ref] for ref in action["refs"]]
                    matches = [
                        cluster for cluster in memory.list_conflict_clusters(conn)
                        if set(cluster["member_ids"]) == set(ids)
                    ]
                    if len(matches) != 1:
                        raise ValueError("resolve_time_range: expected one open cluster, got {}".format(
                            len(matches)))
                    results[action["id"]] = memory.resolve_conflict(
                        conn, matches[0]["id"], "time_range")
            for assertion in case["assertions"]:
                kind = assertion["kind"]
                if kind == "history_actions":
                    actual = [entry.get("action") for entry in memory.history(
                        conn, refs[assertion["ref"]])]
                    ok = actual == assertion["expected"]
                elif kind == "search_present":
                    payload = memory.hybrid_search(
                        conn, assertion["query"], limit=20, now=FIXED_NOW)
                    ids = [row["id"] for row in payload["results"]]
                    ok = (refs[assertion["ref"]] in ids) == assertion["expected"]
                elif kind == "resolve_order":
                    resolution = results[assertion["action"]]["resolution"]
                    ref_by_id = {fact_id: ref for ref, fact_id in refs.items()}
                    actual = [ref_by_id[fact_id] for fact_id in resolution["order"]]
                    ok = actual == assertion["expected"]
                elif kind == "fact_field":
                    fact = memory.get_fact(conn, refs[assertion["ref"]])
                    ok = fact.get(assertion["field"]) == assertion["expected"]
                elif kind == "has_valid_to":
                    fact = memory.get_fact(conn, refs[assertion["ref"]])
                    ok = bool(fact.get("valid_to")) == assertion["expected"]
                else:
                    raise ValueError("unknown assertion {}".format(kind))
                total += 1
                matched += 1 if ok else 0
        finally:
            conn.close()
    return {"temporal_exactness": _ratio(matched, total), "matched": matched,
            "assertions": total, "cases": len(cases)}


def _evaluate_once(labels_dir, families, seed):
    del seed  # seeding is explicit and deterministic; kept in the payload
    evaluators = {"extraction": evaluate_extraction, "retrieval": evaluate_retrieval,
                  "conflicts": evaluate_conflicts, "deletion": evaluate_deletion,
                  "temporal": evaluate_temporal}
    return {family: evaluators[family](load_labels(labels_dir, family))
            for family in families}


def run_evaluation(labels_dir=DEFAULT_LABELS, families=FAMILIES, seed=0,
                   replay_check=True, read_paths=None, baseline=None, drift_tolerance=0.0):
    families = tuple(families)
    for family in families:
        if family not in FAMILIES:
            raise LabelError(labels_dir, 0, "family", "unknown family '{}'".format(family))
    families = tuple(f for f in FAMILIES if f in families)
    def compute():
        out = _evaluate_once(labels_dir, families, seed)
        if read_paths is not None and "deletion" in families:
            out["deletion"] = evaluate_deletion(load_labels(labels_dir, "deletion"),
                                                read_paths=read_paths)
        return out

    metrics = compute()
    failures = []
    deletion = metrics.get("deletion")
    if deletion and deletion["gate_failed"]:
        failures.append("deletion_gate")
    replay_identical = None
    if replay_check:
        replay_identical = compute() == metrics
        if not replay_identical:
            failures.append("non_deterministic_replay")
    drift = None
    tolerance = None
    if baseline is not None:
        tolerance = _check_tolerance(drift_tolerance)
        baseline_families = baseline.get("families") if isinstance(baseline, dict) else None
        if not isinstance(baseline_families, dict):
            raise BaselineError("baseline: field 'families' must be an object")
        for family in families:
            if family not in baseline_families:
                raise BaselineError("baseline: missing family '{}'".format(family))
        drift = drift_for(metrics, baseline_families, families, tolerance)
        if any(entry["drifted"] for family in drift.values() for entry in family.values()):
            failures.append("baseline_drift")
    result = {"format": FORMAT, "seed": seed, "families": metrics,
              "replay_identical": replay_identical,
              "gate": {"passed": not failures, "failures": failures}, "host": _host()}
    if drift is not None:
        result["drift"] = {"tolerance": tolerance, "families": drift}
    return result, (0 if not failures else 1)


def main(argv=None):
    parser = argparse.ArgumentParser(description="deterministic memory-quality evaluation")
    parser.add_argument("--json", action="store_true", dest="as_json")
    parser.add_argument("--labels", default=str(DEFAULT_LABELS))
    parser.add_argument("--family", default=",".join(FAMILIES),
                        help="comma-separated subset of: " + ", ".join(FAMILIES))
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--baseline", default=None)
    parser.add_argument("--drift-tolerance", type=float, default=0.0)
    parser.add_argument("--metrics-out", default=None)
    raw = sys.argv[1:] if argv is None else list(argv)
    normalized = []
    index = 0
    while index < len(raw):
        if raw[index] == "--drift-tolerance" and index + 1 < len(raw):
            normalized.append("--drift-tolerance=" + raw[index + 1])
            index += 2
        else:
            normalized.append(raw[index])
            index += 1
    args = parser.parse_args(normalized)
    families = tuple(part.strip() for part in args.family.split(",") if part.strip())
    if not families:
        print("labels error: --family must name at least one family", file=sys.stderr)
        return 2
    baseline = None
    try:
        tolerance = _check_tolerance(args.drift_tolerance)
        if args.baseline is not None:
            baseline = load_baseline(args.baseline)
        result, code = run_evaluation(args.labels, families, args.seed,
                                      baseline=baseline, drift_tolerance=tolerance)
    except BaselineError as exc:
        print("baseline error: {}".format(exc), file=sys.stderr)
        return 2
    except LabelError as exc:
        print("labels error: {}".format(exc), file=sys.stderr)
        return 2
    except Exception as exc:  # metric exception: exit 1
        print("metric error: {}: {}".format(type(exc).__name__, exc), file=sys.stderr)
        return 1
    if args.metrics_out is not None:
        try:
            write_metrics(args.metrics_out, result)
        except MetricsError as exc:
            print("metrics error: {}".format(exc), file=sys.stderr)
            return 2
    if args.as_json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        for family, metrics in result["families"].items():
            print("{}: {}".format(family, json.dumps(metrics, sort_keys=True)))
        state = "passed" if result["gate"]["passed"] else "failed: " + ",".join(result["gate"]["failures"])
        print("gate: {}".format(state))
        print("host: {}".format(json.dumps(result["host"], sort_keys=True)))
        if "drift" in result:
            failed = ["{}.{}".format(family, key)
                      for family, metrics in result["drift"]["families"].items()
                      for key, entry in metrics.items() if entry["drifted"]]
            print("drift: {}".format("failed: " + ",".join(failed) if failed else "passed"))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
