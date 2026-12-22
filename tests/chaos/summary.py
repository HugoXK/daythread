"""Step-summary table and GitHub annotations for chaos recovery reports (#779).

Reads and validates the existing ``daythread.chaos.recovery.v1`` report with
:func:`tests.chaos.report.load_report`; it never changes the harness or the
report format. The CLI prints one workflow command per non-pass row to stdout
and appends the Markdown table to ``$GITHUB_STEP_SUMMARY``; the suite exit code
stays the gate.
"""

import argparse
import json
import re
import sys

SEVERITY_BY_RESULT = {
    "pass": None,
    "fail": "error",
    "error": "error",
    "unsupported": "warning",
    "quarantined": "warning",
}
TABLE_HEADER = "| scenario | fault | invariant | result | recovery_ms |"
TABLE_SEPARATOR = "| --- | --- | --- | --- | --- |"
METRICS_FORMAT = "daythread.eval.metrics.v1"
METRICS_SOURCE = "chaos"
METRICS_RESULTS = ("pass", "fail", "error", "unsupported", "quarantined")


class SummaryError(Exception):
    """The step-summary file could not be written."""


class MetricsError(Exception):
    """The chaos metrics document could not be written."""


def _ms(value):
    return "{:.3f}".format(float(value))


def escape_cell(value):
    """One single-line Markdown table cell: ``|`` escaped, CR/LF -> space."""
    text = str(value).replace("|", "\\|")
    return re.sub(r"\r\n|[\r\n]", " ", text)


def _escape_data(value):
    """Workflow-command data escaping: ``%``, CR and LF only."""
    return (
        str(value).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    )


def render_markdown(report):
    """Return one Markdown section: heading, counts line, blank, table."""
    rows = report.get("rows") or []
    counts = " ".join(
        "{}={}".format(result, sum(1 for row in rows if row["result"] == result))
        for result in ("pass", "fail", "unsupported", "quarantined", "error")
    )
    lines = [
        "## Chaos recovery report: {}".format(report.get("mode")),
        counts,
        "",
        TABLE_HEADER,
        TABLE_SEPARATOR,
    ]
    for row in rows:
        cells = [
            escape_cell(row["scenario"]),
            escape_cell(row["fault"]),
            escape_cell(row["invariant"]),
            escape_cell(row["result"]),
            _ms(row["recovery_ms"]),
        ]
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


def annotations(report):
    """Return workflow command lines for non-pass rows, in report order."""
    lines = []
    for row in report.get("rows") or []:
        severity = SEVERITY_BY_RESULT.get(row["result"])
        if severity is None:
            continue
        message = "scenario={} fault={} result={} recovery_ms={}".format(
            row["scenario"], row["fault"], row["result"], _ms(row["recovery_ms"])
        )
        lines.append(
            "::{} title={}::{}".format(
                severity, _escape_data("chaos-recovery"), _escape_data(message)
            )
        )
    return lines


def metrics_document(report):
    """Return the aggregate ``chaos.*`` metrics in the shared v1 format."""
    rows = report["rows"]
    counts = {result: 0 for result in METRICS_RESULTS}
    for row in rows:
        counts[row["result"]] += 1
    total = len(rows)
    metrics = {
        "chaos.scenarios.total": total,
        "chaos.scenarios.pass": counts["pass"],
        "chaos.scenarios.fail": counts["fail"],
        "chaos.scenarios.error": counts["error"],
        "chaos.scenarios.unsupported": counts["unsupported"],
        "chaos.scenarios.quarantined": counts["quarantined"],
        "chaos.non_pass.total": total - counts["pass"],
        "chaos.recovery_ms.max": max(row["recovery_ms"] for row in rows),
        "chaos.recovery_ms.mean": round(
            sum(row["recovery_ms"] for row in rows) / total, 3
        ),
    }
    return {"format": METRICS_FORMAT, "source": METRICS_SOURCE, "metrics": metrics}


def write_metrics(path, report):
    """Write the metrics document before the summary is touched."""
    document = metrics_document(report)
    try:
        with open(path, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(json.dumps(document, indent=2, sort_keys=True) + "\n")
    except (OSError, ValueError) as exc:
        raise MetricsError("{}: {}".format(path, exc))


def append_summary(path, text):
    """Append ``text`` (UTF-8) to ``path``, preserving any existing content."""
    try:
        with open(path, "a", encoding="utf-8") as stream:
            stream.write(text)
    except OSError as exc:
        raise SummaryError(
            "could not append step summary {}: {}".format(path, exc)
        )


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="python3 -m tests.chaos.summary",
        description="Append a chaos recovery summary and print annotations.",
    )
    parser.add_argument("--report", required=True, help="path to the recovery report")
    parser.add_argument("--summary", required=True, help="path to $GITHUB_STEP_SUMMARY")
    parser.add_argument(
        "--metrics", default=None, help="optional path for the chaos metrics document"
    )
    args = parser.parse_args(argv)
    from tests.chaos.harness import FAULTS
    from tests.chaos.report import ReportError, load_report

    try:
        report = load_report(args.report, FAULTS)
    except ReportError as exc:
        sys.stderr.write("report error: {}\n".format(exc))
        return 2
    if args.metrics is not None:
        try:
            write_metrics(args.metrics, report)
        except MetricsError as exc:
            sys.stderr.write("metrics error: {}\n".format(exc))
            return 2
    try:
        append_summary(args.summary, render_markdown(report))
    except SummaryError as exc:
        sys.stderr.write("summary error: {}\n".format(exc))
        return 2
    for line in annotations(report):
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
