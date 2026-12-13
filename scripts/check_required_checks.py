"""Fail when the required-context doc drifts from the checked-in snapshot (#540).

Stdlib only, no network: a `pull_request` GITHUB_TOKEN cannot read branch
protection (that needs `administration` scope), so `ci.yml` runs this against
`required-checks.snapshot.json`, refreshed by hand from the two `gh api` commands
recorded in it. The doc comes from the pull-request tree and the snapshot from
the base branch, so one pull request cannot weaken both at once.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
AGENT = ROOT / ".github" / "agent"
DOC = AGENT / "required-checks.md"
SNAPSHOT = AGENT / "required-checks.snapshot.json"
REVIEW = ROOT / "docs" / "REVIEW.md"
WORKFLOWS = ROOT / ".github" / "workflows"

# A job block is `  <id>:` and its display name `    name:`; step names sit at
# six spaces. `on:` children match the id pattern too, which is harmless: no
# required context is named like a trigger.
JOB_ID = re.compile(r"^  ([A-Za-z0-9_-]+):\s*$")
JOB_NAME = re.compile(r"^    name:\s*(\S+)\s*$")
SETTING = re.compile(r"^([a-z_]+):\s*([A-Za-z0-9_]+)$")
REQUIRED = re.compile(r"required contexts", re.IGNORECASE)
SPAN = re.compile(r"`([^`]+)`")


def text(value):
    """A snapshot value as the doc must spell it; `?` means the snapshot is incomplete."""
    return "?" if value is None else str(value).lower()


def expected_settings(snapshot):
    p = snapshot.get("protection") or {}
    v = snapshot.get("pull_request_reviews") or {}
    r = snapshot.get("ruleset") or {}
    return {
        "enforce_admins": text(p.get("enforce_admins")),
        "strict": text(p.get("strict")),
        "required_approving_review_count": text(v.get("required_approving_review_count")),
        "dismiss_stale_reviews": text(v.get("dismiss_stale_reviews")),
        "require_code_owner_reviews": text(v.get("require_code_owner_reviews")),
        "required_conversation_resolution": text(p.get("required_conversation_resolution")),
        "ruleset_enforcement": text(r.get("enforcement")),
        "ruleset_strict_required_status_checks_policy": text(r.get("strict_required_status_checks_policy")),
    }


def table_rows(text):
    """(context, kind, 1-based line) for each row under the required table."""
    rows, in_table = [], False
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped.startswith("|"):
            if in_table:
                break
            continue
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if cells[0] == "Context":
            in_table = cells[1:2] == ["Kind"]
        elif in_table and not set(stripped) <= set("|-: "):
            rows.append((cells[0].strip("` "), cells[1].strip("` ").lower(), number))
    return rows


def settings_block(text):
    """Key/values from the first fenced block after a `## Settings` heading."""
    lines = text.splitlines()
    start = next((i for i, line in enumerate(lines) if line.strip().lower() == "## settings"), None)
    if start is None:
        return {}
    blocks = "\n".join(lines[start + 1 :]).split("```")
    if len(blocks) < 2:
        return {}
    pairs = (SETTING.match(line.strip()) for line in blocks[1].splitlines())
    return {match.group(1): match.group(2) for match in pairs if match}


def review_contexts(text):
    for line in text.splitlines():
        if REQUIRED.search(line) and "`" in line:
            return SPAN.findall(line)
    return None


def produced_contexts(workflows):
    produced = set()
    for text in workflows.values():
        for line in text.splitlines():
            produced.update(m.group(1) for p in (JOB_ID, JOB_NAME) if (m := p.match(line)))
    return produced


def diagnose(doc, review, snapshot, workflows):
    problems = []
    for key in ("captured_at", "captured_main", "captured_in", "commands"):
        if not snapshot.get(key):
            problems.append(f"snapshot must record `{key}`: a capture a reader cannot check is not evidence")
    protection, ruleset = snapshot.get("protection") or {}, snapshot.get("ruleset") or {}
    contexts, checks = protection.get("contexts"), ruleset.get("required_status_checks")
    required = []
    if not isinstance(contexts, list) or not isinstance(checks, list):
        problems.append("snapshot has no protection.contexts / ruleset.required_status_checks list")
    elif ruleset.get("enforcement") != "active":
        required = list(contexts)
        problems.append(
            f"ruleset {ruleset.get('id')} is {ruleset.get('enforcement')!r}, not 'active': its "
            "required check cannot be enforced, so the table cannot list it as required"
        )
    else:
        required = list(dict.fromkeys(list(contexts) + list(checks)))

    rows = table_rows(doc)
    if not rows:
        problems.append("no table with header `| Context | Kind | Producer | What it proves |`")
    listed = {context: kind for context, kind, _ in rows}
    for context in sorted(set(required) - set(listed)):
        problems.append(f"required context `{context}` is missing from the table")
    for context in sorted(set(listed) - set(required)):
        problems.append(f"table row `{context}` is not required on main (required: {', '.join(sorted(required))})")
    produced = produced_contexts(workflows)
    # Protection's own `checks` list says which contexts the Actions app produces
    # (app_id 15368); a ruleset-only context has no app and is minted by hand.
    anchored = {
        check.get("context"): check.get("app_id")
        for check in protection.get("checks") or []
        if isinstance(check, dict)
    }
    for context, kind, number in rows:
        app_id = anchored.get(context)
        actual = "job" if app_id == 15368 or (app_id is None and context in produced) else "manual"
        if kind not in ("job", "manual"):
            problems.append(f"table row `{context}` (line {number}) has kind {kind!r}; expected `job` or `manual`")
        elif kind != actual:
            if actual == "job":
                reason = "a workflow job in .github/workflows produces it"
            elif app_id is None:
                reason = "no workflow job in .github/workflows produces it; the ruleset fence is minted by hand"
            else:
                reason = f"protection attributes it to app_id {app_id}, not the Actions app 15368"
            problems.append(f"table row `{context}` (line {number}) says kind {kind!r}, but {reason}")
        if actual == "job" and context in anchored and context not in produced:
            problems.append(f"protection lists `{context}` as an Actions context but no workflow job produces it")
    settings, expected = settings_block(doc), expected_settings(snapshot)
    for key in sorted(expected):
        if key not in settings:
            problems.append(f"settings block is missing `{key}: {expected[key]}`")
        elif settings[key] != expected[key]:
            problems.append(f"settings block says `{key}: {settings[key]}`, the snapshot says {expected[key]!r}")
    for key in sorted(set(settings) - set(expected)):
        problems.append(f"`{key}` is not a setting the snapshot records")
    contexts_line = review_contexts(review)
    if contexts_line is None:
        problems.append("docs/REVIEW.md has no `Required contexts:` line")
    elif sorted(contexts_line) != sorted(required):
        problems.append(
            f"docs/REVIEW.md lists {', '.join(sorted(contexts_line))}, the snapshot requires "
            f"{', '.join(sorted(required))}"
        )
    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name, default in (("doc", DOC), ("review", REVIEW), ("snapshot", SNAPSHOT)):
        parser.add_argument("--" + name, default=str(default))
    args = parser.parse_args(argv)
    try:
        snapshot = json.loads(Path(args.snapshot).read_text(encoding="utf-8"))
        workflows = {p.name: p.read_text(encoding="utf-8") for p in sorted(WORKFLOWS.glob("*.yml"))}
        doc = Path(args.doc).read_text(encoding="utf-8")
        review = Path(args.review).read_text(encoding="utf-8")
    except (OSError, ValueError) as error:
        print(f"required-checks: cannot read input: {error}", file=sys.stderr)
        return 2
    problems = diagnose(doc, review, snapshot, workflows)
    for problem in problems:
        print(f"required-checks: {problem}")
    if problems:
        return 1
    contexts = (snapshot.get("protection") or {}).get("contexts") or []
    checks = (snapshot.get("ruleset") or {}).get("required_status_checks") or []
    count = len(set(contexts) | set(checks))
    print(
        "required-checks: .github/agent/required-checks.md and docs/REVIEW.md agree "
        f"with the {snapshot.get('captured_at')} snapshot ({count} contexts)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
