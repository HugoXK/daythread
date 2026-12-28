"""`dt` command line interface."""

from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
import secrets
import shlex
import shutil
import sqlite3
import sys
import tempfile
import traceback
import webbrowser
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import (
    __version__,
    audit_sink,
    backup,
    bench,
    blobs,
    breakers,
    brief,
    budgets,
    completion,
    compliance,
    connector_conformance,
    connector_governor,
    connector_schema,
    connector_trust,
    connectors,
    consent,
    context,
    controls,
    crypto,
    dlp,
    entities,
    evidence,
    export,
    extraction,
    guardrails,
    human,
    i18n,
    identity,
    maintenance,
    mcp,
    memory,
    memory_import,
    migrations,
    models,
    net,
    notify,
    oauth,
    obs,
    otel,
    outbound,
    perf,
    planner,
    policy,
    policy_store,
    privacy,
    proactivity,
    receipt,
    redteam,
    reindex,
    relay,
    runtime,
    sandbox,
    scheduler,
    sensitivity,
    skills,
    sqlcipher,
    sync,
    syncops,
    taint,
    timers,
    tools,
    updater,
    vectors,
    webhook,
)
from .crypto import SecretVault
from .db import (
    canonical,
    connect,
    get_setting,
    init_db,
    is_initialized,
    row_to_dict,
    set_setting,
)
from .errors import (
    EXIT_CODES,
    BenchError,
    DaythreadError,
    MigrationDriftError,
    ValidationError,
    coerce_error,
)
from .ledger import (
    DEFAULT_CHECKPOINT_EVERY,
    LedgerProofError,
    anchor_path,
    append_event,
    build_proof,
    checkpoint_run,
    get_steps,
    list_checkpoints,
    load_anchor,
    resolve_ledger_key,
    verify_proof,
    verify_run_detailed,
    write_anchor,
)
from .server import ApiServer, ensure_token

SUBJECT_TYPES = memory.SUBJECT_TYPES

POLICY_DOCUMENT_VERSION = policy.POLICY_DOCUMENT_VERSION
POLICY_DOCUMENT_FIELDS = policy.POLICY_DOCUMENT_FIELDS
# Characters `fnmatch` gives no meaning to. A pattern carrying one is almost always a
# regular expression copied from somewhere else, and the engine runs globs only, so
# lint refuses it by name instead of letting it match literally and surprise its author.
REGEX_ONLY_CHARACTERS = policy.REGEX_ONLY_CHARACTERS


def _deprecate(
    parser: argparse.ArgumentParser,
    command: str,
    replacement: str,
    removal: str,
) -> None:
    """Mark a subparser deprecated; main() warns once on stderr after parsing."""
    parser.set_defaults(
        deprecated_warning=(command, replacement, removal)
    )


def _warn_deprecations(args: argparse.Namespace) -> None:
    warning = getattr(args, "deprecated_warning", None)
    if not warning:
        return
    command, replacement, removal = warning
    print(
        "warning: '{}' is deprecated and will be removed in {}; "
        "use '{}' instead".format(command, removal, replacement),
        file=sys.stderr,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dt",
        description="Daythread: local-first, auditable personal agent.",
    )
    parser.add_argument(
        "--home",
        default=os.environ.get("DAYTHREAD_HOME", str(Path.home() / ".daythread")),
        help="data directory (default: $DAYTHREAD_HOME or ~/.daythread)",
    )
    parser.add_argument("--db", default=None, help="override the SQLite database path")
    parser.add_argument("--json", action="store_true", dest="as_json", help="machine-readable output")
    parser.add_argument(
        "--debug",
        action="store_true",
        help="print the traceback behind an internal error (never shown by default)",
    )
    parser.add_argument("--version", action="version", version="daythread {}".format(__version__))

    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init", help="initialize the local database")
    legacy_migrate = sub.add_parser(
        "migrate", help="apply pending schema migrations (deprecated)"
    )
    _deprecate(legacy_migrate, "dt migrate", "dt db migrate", "0.30")
    i18n_p = sub.add_parser("i18n", help="inspect the message catalogs")
    i18n_sub = i18n_p.add_subparsers(dest="i18n_cmd", required=True)
    i18n_check = i18n_sub.add_parser(
        "check", help="fail on missing, unused or mismatched catalog keys"
    )
    db_p = sub.add_parser("db", help="inspect and apply schema migrations")
    db_sub = db_p.add_subparsers(dest="db_cmd", required=True)
    db_migrate = db_sub.add_parser("migrate", help="apply pending migrations")
    db_migrate.add_argument("--dry-run", action="store_true", dest="db_dry_run")
    db_migrate.add_argument("--target", type=int, default=None)
    db_migrate.add_argument(
        "--no-snapshot", action="store_true", dest="db_no_snapshot"
    )
    db_migrate.add_argument(
        "--accept-drift",
        action="store_true",
        dest="db_accept_drift",
        help="re-baseline checksums after reviewing an intentional edit",
    )
    db_status = db_sub.add_parser("status", help="show schema version, rows, and drift")
    db_verify = db_sub.add_parser(
        "verify", help="verify migration checksums and database integrity"
    )
    db_encrypt = db_sub.add_parser(
        "encrypt", help="inspect or convert whole-database SQLCipher encryption"
    )
    db_encrypt.add_argument("--check", action="store_true", dest="encrypt_check")
    db_encrypt.add_argument("--to", default=None, dest="encrypt_to")
    db_encrypt.add_argument("--backup", default=None, dest="encrypt_backup")
    for db_command in (db_migrate, db_status, db_verify, db_encrypt):
        db_command.add_argument("--json", action="store_true", dest="as_json",
                                default=argparse.SUPPRESS)
    breaker_p = sub.add_parser("breaker", help="inspect and reset per-tool circuit breakers")
    breaker_sub = breaker_p.add_subparsers(dest="breaker_cmd", required=True)
    breaker_list = breaker_sub.add_parser("list", help="list breaker state")
    breaker_list.add_argument("--json", action="store_true", dest="as_json",
                              default=argparse.SUPPRESS)
    breaker_reset = breaker_sub.add_parser(
        "reset", help="close one breaker after reviewing the failure"
    )
    breaker_reset.add_argument("key")
    breaker_reset.add_argument("--json", action="store_true", dest="as_json",
                               default=argparse.SUPPRESS)
    budget_p = sub.add_parser("budget", help="show or set the run and day budget envelope")
    budget_sub = budget_p.add_subparsers(dest="budget_cmd", required=True)
    budget_show = budget_sub.add_parser(
        "show", help="show limits, usage, and remaining for a run or the day"
    )
    budget_show.add_argument("--run", dest="run_id", metavar="RUN")
    budget_show.add_argument("--day", action="store_true")
    budget_show.add_argument("--json", action="store_true", dest="as_json",
                             default=argparse.SUPPRESS)
    budget_set = budget_sub.add_parser(
        "set", help="set a limit, for example --run max_tokens=1000"
    )
    budget_set.add_argument("--run", action="append", default=[], metavar="DIM=VALUE")
    budget_set.add_argument("--day", action="append", default=[], metavar="DIM=VALUE")
    budget_set.add_argument("--json", action="store_true", dest="as_json",
                            default=argparse.SUPPRESS)
    consent_p = sub.add_parser(
        "consent", help="list, grant, and revoke standing consent"
    )
    consent_sub = consent_p.add_subparsers(dest="consent_cmd", required=True)
    consent_list = consent_sub.add_parser("list", help="list grants and their status")
    consent_list.add_argument("--active", action="store_true",
                              help="hide revoked, expired, and invalidated grants")
    consent_list.add_argument("--json", action="store_true", dest="as_json",
                              default=argparse.SUPPRESS)
    consent_grant = consent_sub.add_parser(
        "grant", help="grant one capability one resource until it expires"
    )
    consent_grant.add_argument("--action", required=True, help="tool name, e.g. message.send")
    consent_grant.add_argument("--resource", required=True, help="glob-only target")
    consent_grant.add_argument("--connector", default="local")
    consent_grant.add_argument("--principal", default="user")
    consent_grant.add_argument("--device", dest="device_id")
    consent_grant.add_argument("--scopes", default="", help="comma-separated scopes")
    consent_grant.add_argument("--note")
    consent_grant.add_argument("--expires-in", dest="expires_in")
    consent_grant.add_argument("--expires-at", dest="expires_at")
    consent_grant.add_argument("--allow-wildcard", action="store_true")
    consent_grant.add_argument("--allow-destructive", action="store_true")
    consent_grant.add_argument("--json", action="store_true", dest="as_json",
                               default=argparse.SUPPRESS)
    consent_revoke = consent_sub.add_parser("revoke", help="revoke a grant immediately")
    consent_revoke.add_argument("id")
    consent_revoke.add_argument("--json", action="store_true", dest="as_json",
                                default=argparse.SUPPRESS)
    taint_p = sub.add_parser(
        "taint", help="explicit user-consented taint downgrade"
    )
    taint_sub = taint_p.add_subparsers(dest="taint_cmd", required=True)
    taint_downgrade = taint_sub.add_parser(
        "downgrade", help="downgrade one untrusted entity to trusted with a consent"
    )
    taint_downgrade.add_argument("entity_type", help="entity type, e.g. message")
    taint_downgrade.add_argument("entity_id", help="exact entity id")
    taint_downgrade.add_argument("--consent", required=True, dest="consent_id",
                                 help="id of an active taint.downgrade consent")
    taint_downgrade.add_argument("--reason", required=True, help="why the user downgraded it")
    _json_option(taint_downgrade)
    flags_p = sub.add_parser("flags", help="list, set and reset durable feature flags")
    flags_sub = flags_p.add_subparsers(dest="flags_cmd", required=True)
    flags_list = flags_sub.add_parser("list", help="list every flag with its effective value")
    flags_list.add_argument("--json", action="store_true", dest="as_json",
                            default=argparse.SUPPRESS)
    flags_set = flags_sub.add_parser("set", help="turn one flag on or off")
    flags_set.add_argument("name", help="flag name, e.g. policy_v2")
    flags_set.add_argument("value", choices=("on", "off"), help="on or off")
    flags_set.add_argument("--actor", default="user")
    flags_set.add_argument("--scope", default=None, help="free-form scope recorded with the row")
    flags_set.add_argument("--json", action="store_true", dest="as_json",
                           default=argparse.SUPPRESS)
    flags_reset = flags_sub.add_parser("reset", help="drop the row and return to the default")
    flags_reset.add_argument("name")
    flags_reset.add_argument("--actor", default="user")
    flags_reset.add_argument("--json", action="store_true", dest="as_json",
                             default=argparse.SUPPRESS)
    freeze_p = sub.add_parser("freeze", help="stop external actions by scope (kill switch)")
    freeze_p.add_argument("--scope", choices=("external", "proactivity", "sync", "all"),
                          default="external")
    freeze_p.add_argument("--reason", required=True, help="why; stored and shown to callers")
    freeze_p.add_argument("--actor", default="user")
    freeze_p.add_argument("--json", action="store_true", dest="as_json",
                          default=argparse.SUPPRESS)
    unfreeze_p = sub.add_parser("unfreeze", help="clear one frozen scope, or all of them")
    unfreeze_p.add_argument("--scope", choices=("external", "proactivity", "sync", "all"),
                            default="all")
    unfreeze_p.add_argument("--actor", default="user")
    unfreeze_p.add_argument("--yes", action="store_true",
                            help="confirm clearing the freeze")
    unfreeze_p.add_argument("--json", action="store_true", dest="as_json",
                            default=argparse.SUPPRESS)
    safe_mode_p = sub.add_parser(
        "safe-mode", help="local-only mode: no connectors, webhooks, MCP or remote egress"
    )
    safe_mode_sub = safe_mode_p.add_subparsers(dest="safe_mode_cmd", required=True)
    safe_mode_on = safe_mode_sub.add_parser("on", help="enter safe mode")
    safe_mode_on.add_argument("--actor", default="user")
    safe_mode_on.add_argument("--json", action="store_true", dest="as_json",
                              default=argparse.SUPPRESS)
    safe_mode_off = safe_mode_sub.add_parser("off", help="leave safe mode; needs --yes")
    safe_mode_off.add_argument("--yes", action="store_true", help="confirm leaving safe mode")
    safe_mode_off.add_argument("--actor", default="user")
    safe_mode_off.add_argument("--json", action="store_true", dest="as_json",
                               default=argparse.SUPPRESS)
    controls_p = sub.add_parser("controls", help="show flags, freezes and safe mode at once")
    controls_p.add_argument("--json", action="store_true", dest="as_json",
                            default=argparse.SUPPRESS)
    net_p = sub.add_parser("net", help="check and manage outbound egress policy")
    net_sub = net_p.add_subparsers(dest="net_cmd", required=True)
    net_check = net_sub.add_parser("check", help="resolve and classify a URL")
    net_check.add_argument("url")
    net_check.add_argument(
        "--json", action="store_true", dest="as_json", default=argparse.SUPPRESS
    )
    net_allow = net_sub.add_parser("allowlist", help="show or edit net.allow_hosts")
    net_allow.add_argument(
        "--json", action="store_true", dest="as_json", default=argparse.SUPPRESS
    )
    net_allow_sub = net_allow.add_subparsers(dest="net_allow_cmd")
    net_allow_ls = net_allow_sub.add_parser("ls", help="list allowlisted hosts")
    net_allow_ls.add_argument(
        "--json", action="store_true", dest="as_json", default=argparse.SUPPRESS
    )
    net_allow_add = net_allow_sub.add_parser("add", help="allow a host or *.suffix")
    net_allow_add.add_argument("host")
    net_allow_add.add_argument(
        "--json", action="store_true", dest="as_json", default=argparse.SUPPRESS
    )
    net_allow_rm = net_allow_sub.add_parser("rm", help="remove an allowlisted host")
    net_allow_rm.add_argument("host")
    net_allow_rm.add_argument(
        "--json", action="store_true", dest="as_json", default=argparse.SUPPRESS
    )
    outbound_p = sub.add_parser(
        "outbound", help="classify an outbound target against the outbound allowlists"
    )
    outbound_sub = outbound_p.add_subparsers(dest="outbound_cmd", required=True)
    outbound_check = outbound_sub.add_parser(
        "check", help="classify a recipient, URL, repo or connector (offline)"
    )
    outbound_check.add_argument("--to", help="recipient address")
    outbound_check.add_argument("--url", help="URL")
    outbound_check.add_argument("--repo", help="OWNER/NAME")
    outbound_check.add_argument("--connector", help="connector id")
    outbound_check.add_argument(
        "--json", action="store_true", dest="as_json", default=argparse.SUPPRESS
    )
    dlp_p = sub.add_parser("dlp", help="scan text for secrets and PII (offline)")
    dlp_sub = dlp_p.add_subparsers(dest="dlp_cmd", required=True)
    dlp_scan = dlp_sub.add_parser(
        "scan", help="scan --text, --file PATH or - (stdin); findings carry hashes only"
    )
    dlp_source = dlp_scan.add_mutually_exclusive_group(required=True)
    dlp_source.add_argument("--text", help="text to scan")
    dlp_source.add_argument("--file", help="file to scan, or - for stdin")
    dlp_scan.add_argument(
        "--json", action="store_true", dest="as_json", default=argparse.SUPPRESS
    )
    dlp_scan.add_argument(
        "--redact", action="store_true", help="print the input with matches replaced"
    )
    dlp_scan.add_argument(
        "--fail-on", choices=dlp.FAIL_ON_CHOICES, default="any",
        help="which findings exit 3 (default: any)",
    )
    guardrail_p = sub.add_parser(
        "guardrail", help="scan text for injection rules plus secrets and PII (offline)"
    )
    guardrail_sub = guardrail_p.add_subparsers(dest="guardrail_cmd", required=True)
    guardrail_scan = guardrail_sub.add_parser(
        "scan",
        help="scan --text, --file PATH or - (stdin); findings carry hashes only",
    )
    guardrail_source = guardrail_scan.add_mutually_exclusive_group(required=True)
    guardrail_source.add_argument("--text", help="text to scan")
    guardrail_source.add_argument("--file", help="file to scan, or - for stdin")
    guardrail_scan.add_argument(
        "--stage", choices=guardrails.STAGES, default="input",
        help="which guardrail stage the text belongs to (default: input)",
    )
    guardrail_scan.add_argument(
        "--json", action="store_true", dest="as_json", default=argparse.SUPPRESS
    )
    guardrail_scan.add_argument(
        "--record", action="store_true",
        help="persist redacted findings and audit rows in the home database",
    )
    guardrail_status = guardrail_sub.add_parser(
        "status", help="counts and the newest recorded guardrail findings"
    )
    guardrail_status.add_argument(
        "--limit", type=int, default=20,
        help="how many recent findings to list (default: 20)",
    )
    guardrail_status.add_argument(
        "--json", action="store_true", dest="as_json", default=argparse.SUPPRESS
    )
    doctor = sub.add_parser("doctor", help="check local state and integrity")
    doctor.add_argument(
        "--json", action="store_true", dest="as_json", default=argparse.SUPPRESS,
        help="machine-readable report with no paths or secrets",
    )
    sub.add_parser("demo", help="seed a small demo dataset and print a brief")
    completion_p = sub.add_parser(
        "completion", help="print a shell completion script (bash, zsh, fish)"
    )
    completion_p.add_argument("shell", choices=sorted(completion.RENDERERS))

    config = sub.add_parser("config", help="show or set local settings")
    config_sub = config.add_subparsers(dest="config_cmd", required=True)
    config_show = config_sub.add_parser(
        "show", help="show settings, masking secret values"
    )
    config_show.add_argument(
        "--reveal", action="store_true", help="print secret values in clear"
    )
    config_set = config_sub.add_parser("set", help="set a setting")
    config_set.add_argument("key")
    config_set.add_argument("value")

    fact = sub.add_parser("fact", help="manage structured memory facts")
    fact_sub = fact.add_subparsers(dest="fact_cmd", required=True)

    fact_add = fact_sub.add_parser("add", help="add a fact")
    fact_add.add_argument("--type", required=True, choices=SUBJECT_TYPES)
    fact_add.add_argument("--subject", required=True)
    fact_add.add_argument("--predicate", required=True)
    fact_add.add_argument("--value", required=True)
    fact_add.add_argument("--confidence", type=float, default=0.8)
    fact_add.add_argument("--source", default="user")
    fact_add.add_argument("--tags", default="")
    fact_add.add_argument("--importance", type=float, default=0.5)
    fact_add.add_argument("--pin", action="store_true")
    fact_add.add_argument("--decay-exempt", action="store_true")

    fact_list = fact_sub.add_parser("list", help="list facts")
    fact_list.add_argument("--type", choices=SUBJECT_TYPES)
    fact_list.add_argument("--subject")
    fact_list.add_argument("--include-sensitive", action="store_true")
    fact_list.add_argument("--include-archived", action="store_true")

    fact_show = fact_sub.add_parser("show", help="show one fact")
    fact_show.add_argument("id")

    fact_why = fact_sub.add_parser(
        "why", help="show the evidence behind a fact and its extraction path"
    )
    fact_why.add_argument("id")

    fact_rm = fact_sub.add_parser("rm", help="tombstone a fact")
    fact_rm.add_argument("id")

    fact_search = fact_sub.add_parser("search", help="search facts")
    fact_search.add_argument("query")
    fact_search.add_argument("--include-sensitive", action="store_true")
    fact_search.add_argument("--include-archived", action="store_true")
    fact_search.add_argument("--limit", type=int, default=memory.SEARCH_LIMIT_DEFAULT)
    fact_search.add_argument(
        "--explain",
        action="store_true",
        help="rank candidates with sources, component scores, and include/exclude reasons",
    )
    fact_search.add_argument(
        "--json", action="store_true", dest="as_json", default=argparse.SUPPRESS
    )

    fact_edit = fact_sub.add_parser("edit", help="edit a fact")
    fact_edit.add_argument("id")
    fact_edit.add_argument("--value")
    fact_edit.add_argument("--confidence", type=float)
    fact_edit.add_argument("--tags")
    fact_edit.add_argument("--sensitivity", choices=memory.SENSITIVITIES)

    fact_extract = fact_sub.add_parser("extract", help="extract candidate facts from text")
    fact_extract.add_argument("text")
    fact_extract.add_argument("--apply", action="store_true")

    fact_candidates = fact_sub.add_parser(
        "candidates", help="list extracted fact candidates awaiting review"
    )
    fact_candidates.add_argument("--status", choices=extraction.STATUSES)
    fact_candidates.add_argument("--limit", type=int, default=extraction.DEFAULT_LIST_LIMIT)
    _json_option(fact_candidates)

    fact_accept = fact_sub.add_parser(
        "accept", help="accept an extraction candidate and write its fact"
    )
    fact_accept.add_argument("id")
    _json_option(fact_accept)

    fact_reject = fact_sub.add_parser(
        "reject", help="reject an extraction candidate without writing a fact"
    )
    fact_reject.add_argument("id")
    fact_reject.add_argument("--reason", default="")
    _json_option(fact_reject)

    fact_history = fact_sub.add_parser("history", help="show fact history")
    fact_history.add_argument("id")

    fact_asof = fact_sub.add_parser(
        "as-of", help="show the belief state at a timestamp (valid or recorded time)"
    )
    fact_asof.add_argument("timestamp")
    timeline_group = fact_asof.add_mutually_exclusive_group()
    timeline_group.add_argument(
        "--valid", dest="timeline", action="store_const", const="valid",
        help="facts whose valid_from <= timestamp < valid_to (default)",
    )
    timeline_group.add_argument(
        "--recorded", dest="timeline", action="store_const", const="recorded",
        help="facts as recorded at timestamp, replayed from fact history",
    )
    fact_asof.set_defaults(timeline="valid")
    fact_asof.add_argument("--include-sensitive", action="store_true")
    fact_asof.add_argument("--include-deleted", action="store_true")
    fact_asof.add_argument("--include-superseded", action="store_true")
    fact_asof.add_argument("--include-archived", action="store_true")

    fact_pin = fact_sub.add_parser("pin", help="pin a fact against decay and archiving")
    fact_pin.add_argument("id")

    fact_unpin = fact_sub.add_parser("unpin", help="let a pinned fact decay again")
    fact_unpin.add_argument("id")

    memory_p = sub.add_parser("memory", help="local memory maintenance")
    memory_sub = memory_p.add_subparsers(dest="memory_cmd", required=True)
    reindex_p = memory_sub.add_parser(
        "reindex",
        help="rebuild the local embedding index (resumable, offline)",
    )
    reindex_p.add_argument(
        "--model",
        default=vectors.DEFAULT_MODEL,
        help="embedding model to build (default: %(default)s)",
    )
    reindex_p.add_argument(
        "--batch",
        type=int,
        default=reindex.DEFAULT_BATCH_SIZE,
        help="facts per committed batch (default: %(default)s)",
    )
    reindex_p.add_argument(
        "--limit",
        type=int,
        default=None,
        help="stop after this many facts, at a batch boundary",
    )
    reindex_p.add_argument(
        "--restart",
        action="store_true",
        help="discard an unfinished run and start from the first fact",
    )
    reindex_p.add_argument(
        "--json", action="store_true", dest="as_json", default=argparse.SUPPRESS
    )
    key_p = memory_sub.add_parser(
        "key", help="inspect and rotate per-sensitivity partition keys"
    )
    key_sub = key_p.add_subparsers(dest="key_cmd", required=True)
    key_status = key_sub.add_parser("status", help="show key versions (no key material)")
    key_status.add_argument(
        "--json", action="store_true", dest="as_json", default=argparse.SUPPRESS
    )
    key_rotate = key_sub.add_parser(
        "rotate", help="rotate one sensitivity to a new key version (old kept)"
    )
    key_rotate.add_argument("--sensitivity", required=True)
    key_rotate.add_argument(
        "--json", action="store_true", dest="as_json", default=argparse.SUPPRESS
    )

    keys_p = sub.add_parser(
        "keys", help="inspect and switch root-key storage (keychain or fallback file)"
    )
    keys_sub = keys_p.add_subparsers(dest="keys_cmd", required=True)
    keys_status = keys_sub.add_parser(
        "status", help="show root-key storage and per-sensitivity key versions"
    )
    _json_option(keys_status)
    keys_storage = keys_sub.add_parser(
        "storage",
        help="copy the existing root key to keychain or master.key (verified readback)",
        description=(
            "Copy the existing 32-byte root key to the chosen storage and verify the "
            "readback. --remove-source deletes the other copy only after verification; "
            "deleting the last root-key copy is irreversible and makes wrapped secrets "
            "and sensitivity keys unrecoverable."
        ),
    )
    keys_storage.add_argument("--to", required=True, choices=("keychain", "fallback"))
    keys_storage.add_argument(
        "--remove-source",
        action="store_true",
        help="delete the other copy after verified readback (irreversible if it was the last copy)",
    )
    _json_option(keys_storage)

    entity_p = sub.add_parser(
        "entity", help="inspect, merge, and split the entity graph"
    )
    entity_sub = entity_p.add_subparsers(dest="entity_cmd", required=True)

    entity_list = entity_sub.add_parser("list", help="list entities")
    entity_list.add_argument("--type", choices=list(entities.ENTITY_TYPES))

    entity_show = entity_sub.add_parser(
        "show", help="show one entity with its aliases, merges, and splits"
    )
    entity_show.add_argument("entity")

    entity_merge = entity_sub.add_parser("merge", help="merge one entity into another")
    entity_merge.add_argument("from_entity")
    entity_merge.add_argument("to_entity")
    entity_merge.add_argument("--reason", default="")
    entity_merge.add_argument(
        "--consent", action="store_true",
        help="allow merging facts with sensitivity secret/health (needs --reason)",
    )
    entity_merge.add_argument(
        "--dry-run", action="store_true", dest="entity_dry_run",
        help="print the planned counts and write nothing",
    )

    entity_split = entity_sub.add_parser("split", help="reverse one recorded merge")
    entity_split.add_argument("merge_id")
    entity_split.add_argument(
        "--dry-run", action="store_true", dest="entity_dry_run",
        help="print what a split would restore and write nothing",
    )

    entity_alias = entity_sub.add_parser("alias", help="add or remove an alias spelling")
    entity_alias_sub = entity_alias.add_subparsers(dest="entity_alias_cmd", required=True)
    alias_add = entity_alias_sub.add_parser("add", help="bind a spelling to an entity")
    alias_add.add_argument("alias")
    alias_add.add_argument("entity")
    alias_add.add_argument("--source", default="user")
    alias_add.add_argument(
        "--confidence", type=float, default=entities.DEFAULT_ALIAS_CONFIDENCE
    )
    alias_rm = entity_alias_sub.add_parser("rm", help="remove a spelling")
    alias_rm.add_argument("alias")

    fact_archive = fact_sub.add_parser("archive", help="move a fact to the archive tier")
    fact_archive.add_argument("id")
    fact_archive.add_argument("--reason", default="")

    fact_restore = fact_sub.add_parser("restore", help="restore an archived fact")
    fact_restore.add_argument("id")

    fact_importance = fact_sub.add_parser("importance", help="set a fact's importance (0..1)")
    fact_importance.add_argument("id")
    fact_importance.add_argument("value", type=float)

    fact_explain = fact_sub.add_parser("explain-score", help="explain a fact's decay score")
    fact_explain.add_argument("id")
    fact_explain.add_argument("--half-life", type=float)
    fact_explain.add_argument("--json", action="store_true", dest="as_json",
                              default=argparse.SUPPRESS)

    fact_decay = fact_sub.add_parser("decay", help="recompute decay scores now")
    fact_decay.add_argument("--half-life", type=float)

    fact_stale = fact_sub.add_parser(
        "archive-stale", help="archive old, low-score, unpinned facts"
    )
    fact_stale.add_argument("--threshold", type=float)
    fact_stale.add_argument("--min-age-days", type=float)

    fact_conflicts = fact_sub.add_parser("conflicts", help="list conflict clusters")
    fact_conflicts.add_argument("--include-sensitive", action="store_true")
    fact_conflicts.add_argument("--include-resolved", action="store_true")
    fact_conflicts.add_argument("--subject")
    fact_conflicts.add_argument("--json", action="store_true", dest="as_json",
                                default=argparse.SUPPRESS)

    fact_resolve = fact_sub.add_parser("resolve", help="resolve a conflict cluster")
    fact_resolve.add_argument("cluster")
    mode = fact_resolve.add_mutually_exclusive_group(required=True)
    mode.add_argument("--keep", metavar="FACT_ID", help="keep one variant, supersede the rest")
    mode.add_argument("--merge", metavar="VALUE", help="merge the variants into one value")
    mode.add_argument("--time-range", action="store_true", help="keep each variant in its own range")
    fact_resolve.add_argument("--reason", default="")
    fact_resolve.add_argument("--include-sensitive", action="store_true")
    fact_resolve.add_argument("--json", action="store_true", dest="as_json",
                              default=argparse.SUPPRESS)

    fact_import = fact_sub.add_parser(
        "import", help="import facts from JSON or a Markdown/Obsidian vault"
    )
    fact_import.add_argument("path", nargs="?")
    fact_import.add_argument("--format", choices=("json", "markdown", "md"))
    fact_import.add_argument("--path", dest="import_path")
    fact_import.add_argument("--dry-run", action="store_true")
    fact_import.add_argument("--vault-name")
    fact_import.add_argument("--strict", action="store_true")
    fact_import.add_argument("--json", action="store_true", dest="as_json",
                             default=argparse.SUPPRESS)
    fact_import.add_argument(
        "--trusted",
        action="store_true",
        help="mark imported content trusted (default: untrusted)",
    )

    task = sub.add_parser("task", help="manage local tasks")
    task_sub = task.add_subparsers(dest="task_cmd", required=True)
    task_list = task_sub.add_parser("list", help="list tasks")
    task_done = task_sub.add_parser("done", help="mark a task done")
    task_done.add_argument("id")
    task_create = task_sub.add_parser("create", help="create a task")
    task_create.add_argument("--title", required=True)
    task_create.add_argument("--due", default=None)
    task_update = task_sub.add_parser("update", help="update a task")
    task_update.add_argument("id")
    task_update.add_argument("--title")
    task_update.add_argument("--status")
    task_update.add_argument("--due")

    human_p = sub.add_parser(
        "human", help="durable questions a run is waiting on"
    )
    human_sub = human_p.add_subparsers(dest="human_cmd", required=True)
    human_list = human_sub.add_parser("list", help="list human tasks")
    human_list.add_argument(
        "--status", choices=human.STATUSES, default=None, help="only this status"
    )
    human_list.add_argument("--limit", type=int, default=50)
    human_show = human_sub.add_parser("show", help="show one human task")
    human_show.add_argument("task_id")
    human_answer = human_sub.add_parser(
        "answer", help="answer a pending task and resume its run"
    )
    human_answer.add_argument("task_id")
    human_answer.add_argument(
        "--response", default=None, metavar="JSON", help="the answer as a JSON object"
    )
    human_answer.add_argument(
        "--response-file", default=None, metavar="PATH",
        help="read the JSON answer from a file (`-` for stdin)",
    )
    human_answer.add_argument(
        "--as", dest="actor", default="user", metavar="ACTOR",
        help="who answers; must be the task's assignee (default: user)",
    )
    human_answer.add_argument(
        "--no-run", action="store_true",
        help="record the answer but leave the run for the next tick",
    )

    device_p = sub.add_parser(
        "device", help="device identity: key material and the trust store"
    )
    device_sub = device_p.add_subparsers(dest="device_cmd", required=True)
    device_init = device_sub.add_parser(
        "init", help="create this device's identity (a second run is a no-op)"
    )
    device_init.add_argument("--name", required=True, help="a printable name, 1-64 characters")
    device_init.add_argument(
        "--platform", choices=identity.PLATFORMS, default=None,
        help="default: this machine's platform",
    )
    device_list = device_sub.add_parser("list", help="list known devices, sorted by id")
    device_list.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        default=argparse.SUPPRESS,
        help="machine-readable output",
    )
    device_show = device_sub.add_parser("show", help="show one device")
    device_show.add_argument("device_id")
    device_show.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        default=argparse.SUPPRESS,
        help="machine-readable output",
    )
    device_trust = device_sub.add_parser("trust", help="mark a pending device trusted")
    device_trust.add_argument("device_id")
    device_revoke = device_sub.add_parser("revoke", help="mark a trusted device revoked (one-way)")
    device_revoke.add_argument("device_id")
    device_forget = device_sub.add_parser(
        "forget", help="destroy the private key, then the row"
    )
    device_forget.add_argument("device_id")
    device_pair = device_sub.add_parser(
        "pair", help="pair two device homes with a copied code and token"
    )
    device_pair_sub = device_pair.add_subparsers(dest="pair_cmd", required=True)
    device_pair_request = device_pair_sub.add_parser(
        "request", help="create a short-lived pairing code on the new device"
    )
    device_pair_request.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        default=argparse.SUPPRESS,
        help="machine-readable output",
    )
    device_pair_approve = device_pair_sub.add_parser(
        "approve", help="approve a code on a trusted device and print its token"
    )
    device_pair_approve.add_argument("code")
    device_pair_approve.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        default=argparse.SUPPRESS,
        help="machine-readable output",
    )
    device_pair_accept = device_pair_sub.add_parser(
        "accept", help="accept the approving device's token on the new device"
    )
    device_pair_accept.add_argument("token")
    device_pair_accept.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        default=argparse.SUPPRESS,
        help="machine-readable output",
    )

    brief_p = sub.add_parser("brief", help="print the morning or evening brief")
    brief_p.add_argument("--evening", action="store_true")
    brief_p.add_argument(
        "--kind", choices=("morning", "evening"), default=None,
        help="brief kind (default: morning, or evening with --evening)",
    )
    brief_p.add_argument(
        "--length", choices=("short", "standard", "long"), default="standard"
    )
    brief_p.add_argument(
        "--deliver", action="store_true", help="also write the notification outbox"
    )

    plan = sub.add_parser("plan", help="preview or execute a plan")
    plan.add_argument("intent", nargs="?", help="intent template, e.g. 'send me@x | Deck | hi'")
    plan.add_argument("--file", default=None, help="JSON plan file with steps")
    plan.add_argument("--execute", action="store_true")
    plan.add_argument("--idempotency-key", default=None)
    plan.add_argument("--taint", choices=("trusted", "untrusted"), default="trusted")
    plan.add_argument(
        "--on-failure",
        choices=("compensate", "stop"),
        default=None,
        help="what a failed plan does with its completed steps (default: compensate, "
        "or stop when the plan has an irreversible step)",
    )
    plan.add_argument(
        "--allow-irreversible",
        action="store_true",
        help="run an irreversible plan with --on-failure compensate; the opt-in is "
        "recorded on the run",
    )

    act = sub.add_parser("act", help="propose a tool action (runs the policy gate)")
    act.add_argument("tool", help="tool name, e.g. note.write or message.send")
    act.add_argument("--intent", default=None)
    act.add_argument("--idempotency-key", default=None)
    act.add_argument("--taint", choices=("trusted", "untrusted"), default="trusted")
    act.add_argument(
        "--arg",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="tool argument (repeatable)",
    )

    runs = sub.add_parser("runs", help="list recent runs")
    runs.add_argument("--limit", type=int, default=20)
    runs.add_argument(
        "--stale",
        action="store_true",
        help="only runs whose lease expired (crashed or unreachable executors)",
    )
    runs.add_argument(
        "--waiting",
        action="store_true",
        help="only runs a durable wait (timer or human task) suspended",
    )

    run = sub.add_parser("run", help="inspect or recover a run's lease")
    run_sub = run.add_subparsers(dest="run_cmd", required=True)
    run_show = run_sub.add_parser("show", help="show a run and its ledger steps")
    run_show.add_argument("run_id")
    run_recover = run_sub.add_parser(
        "recover", help="take over runs whose lease expired"
    )
    run_recover.add_argument("run_id", nargs="?")
    run_recover.add_argument(
        "--dry-run", action="store_true", help="report what would be recovered"
    )
    run_wake = run_sub.add_parser(
        "wake", help="wake a run a durable wait suspended, now"
    )
    run_wake.add_argument("run_id")

    show = sub.add_parser("show", help="show a run and its ledger steps")
    show.add_argument("run_id")

    approve_p = sub.add_parser("approve", help="approve a pending run")
    approve_p.add_argument("run_id")
    approve_p.add_argument(
        "--scope",
        choices=("once", "session", "standing"),
        default=None,
        help=(
            "how often the decision may be used: once (default) authorises one "
            "completed run, session binds it to --session, standing also writes "
            "a consent grant"
        ),
    )
    approve_p.add_argument(
        "--expires-in",
        default=None,
        metavar="DURATION",
        help="lifetime of the decision, e.g. 30m/12h/7d (default: 24h, 1h for destructive)",
    )
    approve_p.add_argument(
        "--session",
        default=None,
        metavar="ID",
        help="session id a --scope session decision is bound to",
    )
    approve_p.add_argument(
        "--note",
        default=None,
        metavar="TEXT",
        help="why this decision was made; recorded on the approval row",
    )
    approve_p.add_argument(
        "--standing",
        metavar="JSON",
        help='also grant standing consent, e.g. \'{"action":"message.send",'
        '"resource":"maya@example.com","expires_in":"7d"}\'',
    )
    approve_p.add_argument(
        "--progress",
        action="store_true",
        help="print MCP progress notifications to stderr while the step runs",
    )
    for name, help_text in (
        ("approve", "approve a pending run"),
        ("reject", "reject a pending run"),
        ("undo", "undo a completed reversible run"),
        ("resume", "resume a failed or paused run"),
        ("cancel", "cancel a pending or running run"),
    ):
        if name == "approve":
            continue
        command = sub.add_parser(name, help=help_text)
        command.add_argument("run_id")
        if name == "resume":
            command.add_argument(
                "--session",
                default=None,
                metavar="ID",
                help="session id, required to resume a session-scoped approval",
            )

    compensate_p = sub.add_parser(
        "compensate", help="compensate the succeeded steps of a failed run"
    )
    compensate_p.add_argument("run_id")
    compensate_p.add_argument(
        "--allow-external",
        action="store_true",
        help="approve an external (connector/mcp) compensation; the ledger records it",
    )
    compensate_p.add_argument(
        "--allow-recipe",
        action="store_true",
        help=(
            "approve a compensation recipe the gate refused (policy ask, untrusted "
            "run, or a target this step did not produce); the ledger records it"
        ),
    )

    ledger = sub.add_parser("ledger", help="show, checkpoint, or verify a run ledger")
    ledger.add_argument("run_id")
    ledger.add_argument("--verify", action="store_true")
    ledger.add_argument(
        "--checkpoint",
        action="store_true",
        help="create the missing Merkle checkpoints for this run",
    )
    ledger.add_argument(
        "--proof",
        default=None,
        metavar="SEQ|PATH",
        help="with --verify: verify a proof JSON file; otherwise export the proof "
        "for step SEQ",
    )
    ledger.add_argument(
        "--out", default=None, metavar="PATH", help="write an exported proof to PATH"
    )
    ledger.add_argument(
        "--anchor",
        action="store_true",
        help="write or refresh the signed ledger-anchor.json in the daythread home",
    )
    ledger.add_argument(
        "--anchor-file",
        default=None,
        metavar="PATH",
        help="anchor file to write with --anchor or read with --verify",
    )
    ledger.add_argument(
        "--checkpoint-every",
        type=int,
        default=DEFAULT_CHECKPOINT_EVERY,
        metavar="N",
        help="steps per checkpoint window with --checkpoint (default 256)",
    )

    receipt_p = sub.add_parser("receipt", help="export or verify a run receipt")
    receipt_p.add_argument("run_id", nargs="?")
    receipt_p.add_argument("--json", action="store_true", dest="as_json", default=argparse.SUPPRESS,
                           help="machine-readable JSON instead of Markdown")
    receipt_p.add_argument("--out", default=None, metavar="PATH", help="write the receipt to PATH")
    receipt_p.add_argument("--verify", action="store_true",
                           help="recompute the receipt chain and exit non-zero on tampering")
    receipt_p.add_argument("--approval-receipt", action="store_true",
                           help="export the run's decision as an HMAC-signed approval receipt")
    receipt_p.add_argument("--input", default=None, metavar="PATH",
                           help="verify a JSON receipt exported with `dt --json receipt "
                                "<run_id> --out <path>` instead of a local run")

    pol = sub.add_parser("policy", help="show or change risk policy")
    pol_sub = pol.add_subparsers(dest="policy_cmd", required=True)
    pol_sub.add_parser("show", help="show the current policy")
    pol_set = pol_sub.add_parser("set", help="set a policy decision")
    pol_set.add_argument("risk", choices=policy.RISKS)
    pol_set.add_argument("decision", choices=policy.DECISIONS)
    pol_lint = pol_sub.add_parser("lint", help="validate a policy document")
    pol_lint.add_argument("path", metavar="PATH", help="JSON policy document, or - for stdin")
    pol_explain = pol_sub.add_parser("explain", help="explain which rule decides one tool call")
    pol_explain.add_argument("--tool", required=True, metavar="NAME")
    pol_explain.add_argument("--args", default=None, metavar="JSON", help="arguments, printed redacted")
    pol_explain.add_argument("--principal", default=None, metavar="NAME")
    pol_explain.add_argument("--risk", choices=policy.RISKS, default=None)
    pol_export = pol_sub.add_parser("export", help="write the active policy document to a file")
    pol_export.add_argument("--out", required=True, metavar="PATH")
    pol_import = pol_sub.add_parser("import", help="validate a policy document, then activate it")
    pol_import.add_argument("path", metavar="PATH", help="JSON document, or - for stdin")
    pol_versions = pol_sub.add_parser("versions", help="list stored policy versions")
    _json_option(pol_versions)
    pol_rollback = pol_sub.add_parser("rollback", help="re-activate a stored policy version")
    pol_rollback.add_argument("--version", type=int, default=None, metavar="N",
                              help="version to re-activate (default: the one before the active version)")
    _json_option(pol_rollback)

    signal = sub.add_parser("signal", help="ingest and list proactivity signals")
    signal_sub = signal.add_subparsers(dest="signal_cmd", required=True)
    signal_add = signal_sub.add_parser("add", help="add a signal")
    signal_add.add_argument("--source", required=True)
    signal_add.add_argument("--kind", required=True)
    signal_add.add_argument("--payload", default="{}")
    signal_add.add_argument("--dedupe-key", default=None)
    signal_add.add_argument(
        "--json", action="store_true", dest="as_json", default=argparse.SUPPRESS
    )
    signal_list = signal_sub.add_parser("list", help="list signals")
    signal_list.add_argument("--unprocessed", action="store_true")
    signal_list.add_argument(
        "--status", choices=("pending", "processing", "processed", "dlq"), default=None
    )
    signal_list.add_argument("--limit", type=int, default=50)
    signal_list.add_argument(
        "--json", action="store_true", dest="as_json", default=argparse.SUPPRESS
    )
    signal_show = signal_sub.add_parser("show", help="show one signal with its payload redacted")
    signal_show.add_argument("id")
    signal_show.add_argument(
        "--json", action="store_true", dest="as_json", default=argparse.SUPPRESS
    )
    signal_retry = signal_sub.add_parser("retry", help="re-process one dead-lettered signal")
    signal_retry.add_argument("id")
    signal_retry.add_argument(
        "--json", action="store_true", dest="as_json", default=argparse.SUPPRESS
    )

    proactive = sub.add_parser("proactive", help="score candidates and enforce the interrupt budget")
    proactive.add_argument("--deliver", action="store_true")
    proactive.add_argument(
        "--channel", choices=proactivity.CHANNELS, default="desktop",
        help="interrupt budget channel: desktop, email, or im (default desktop)",
    )
    proactive.add_argument(
        "--lane", choices=proactivity.LANES, default="normal",
        help="urgency lane: normal, high, or emergency (default normal)",
    )
    proactive.add_argument(
        "action", nargs="?", choices=("report", "weights", "explain", "quiet", "travel"),
        default=None,
        help=(
            "report: weekly digest; weights: show/rollback weights; explain: candidate "
            "scoring; quiet/travel: manage quiet windows or travel periods"
        ),
    )
    proactive.add_argument(
        "target", nargs="?", default=None,
        help="candidate id for `explain`, or list|add|remove for `quiet`/`travel`",
    )
    proactive.add_argument(
        "--rollback", type=int, default=None, metavar="VERSION",
        help="with `weights`: make VERSION the active weights version",
    )
    proactive.add_argument("--local-start", default=None, help="`quiet add` local ISO start")
    proactive.add_argument("--local-end", default=None, help="`quiet add` local ISO end")
    proactive.add_argument("--start-date", default=None, help="`travel add` start YYYY-MM-DD")
    proactive.add_argument("--end-date", default=None, help="`travel add` end YYYY-MM-DD")
    proactive.add_argument("--reason", default=None, help="`quiet add` non-empty reason")
    proactive.add_argument(
        "--id", dest="item_id", default=None, help="`quiet`/`travel remove` entry id"
    )
    proactive.add_argument(
        "--json", action="store_true", dest="as_json", default=argparse.SUPPRESS
    )
    proactive.add_argument(
        "--week", default="current", help="current, last, or an ISO week such as 2026-W49"
    )
    proactive.add_argument("--timezone", default="UTC", dest="timezone_name")
    proactive.add_argument(
        "--format", choices=("text", "json", "markdown"), default="text"
    )
    proactive.add_argument(
        "--no-deliver", action="store_true", help="build the report without a digest"
    )

    candidate = sub.add_parser("candidate", help="inspect proactive candidates")
    candidate_sub = candidate.add_subparsers(dest="candidate_cmd", required=True)
    candidate_list = candidate_sub.add_parser("list", help="list candidates")
    candidate_list.add_argument("--status", default="new")
    candidate_list.add_argument("--limit", type=int, default=20)

    feedback = sub.add_parser("feedback", help="record proactive feedback")
    feedback.add_argument("target")
    feedback.add_argument("action", choices=("accept", "ignore", "mute"))

    commitment = sub.add_parser("commitment", help="track confirmed commitments")
    commitment_sub = commitment.add_subparsers(dest="commitment_cmd", required=True)
    commitment_create = commitment_sub.add_parser(
        "create", aliases=["add"], help="propose a commitment"
    )
    commitment_create.add_argument("description")
    commitment_create.add_argument("--counterparty", default=None)
    commitment_create.add_argument("--due", default=None)
    commitment_create.add_argument("--direction", choices=("outbound", "inbound"), default="outbound")
    commitment_create.add_argument(
        "--sensitivity",
        choices=("normal", "sensitive", "secret", "health"),
        default="normal",
    )
    commitment_list = commitment_sub.add_parser("list", help="list commitments")
    commitment_list.add_argument("--status", default=None)
    commitment_confirm = commitment_sub.add_parser("confirm", help="confirm a proposal")
    commitment_confirm.add_argument("id")
    commitment_confirm.add_argument("--due", default=None)
    commitment_snooze = commitment_sub.add_parser("snooze", help="snooze a commitment")
    commitment_snooze.add_argument("id")
    commitment_snooze.add_argument("--until", required=True)
    commitment_drop = commitment_sub.add_parser("drop", help="drop a commitment")
    commitment_drop.add_argument("id")
    commitment_done = commitment_sub.add_parser(
        "complete", aliases=["done"], help="complete with evidence"
    )
    commitment_done.add_argument("id")
    commitment_done.add_argument("--evidence", required=True)
    commitment_done.add_argument("--source", choices=("user", "connector"), default="user")
    commitment_followup = commitment_sub.add_parser("followup", help="propose a follow-up send")
    commitment_followup.add_argument("id")

    connector = sub.add_parser("connector", help="manage connectors")
    connector_sub = connector.add_subparsers(dest="connector_cmd", required=True)
    connector_list = connector_sub.add_parser("list", help="list connectors")
    connector_auth = connector_sub.add_parser("auth", help="authorize an OAuth connector")
    connector_auth.add_argument("id")
    connector_auth.add_argument("--no-browser", action="store_true")
    connector_auth.add_argument("--timeout", type=float, default=300.0)
    connector_auth.add_argument(
        "--scopes",
        action="store_true",
        help="print the exact scope set that would be requested, then exit",
    )
    connector_connect = connector_sub.add_parser("connect", help="connect a connector")
    connector_connect.add_argument("id")
    connector_connect.add_argument("--token-ref", default=None)
    connector_disconnect = connector_sub.add_parser("disconnect", help="disconnect a connector")
    connector_disconnect.add_argument("id")
    connector_revoke = connector_sub.add_parser("revoke", help="revoke and delete OAuth tokens")
    connector_revoke.add_argument("id")
    connector_sync = connector_sub.add_parser("sync", help="sync a connected connector")
    connector_sync.add_argument("id")
    connector_sync.add_argument(
        "--reset",
        action="store_true",
        help="clear the whole stored sync state before syncing",
    )
    connector_state = connector_sub.add_parser(
        "state", help="show a connector's stored sync state"
    )
    connector_state.add_argument("id")
    connector_reset = connector_sub.add_parser(
        "reset", help="clear the whole stored sync state for a connector"
    )
    connector_reset.add_argument("id")
    connector_call = connector_sub.add_parser("call", help="propose a connector action")
    connector_call.add_argument("id")
    connector_call.add_argument("action")
    connector_call.add_argument("--intent", default=None)
    connector_call.add_argument("--arg", action="append", default=[], metavar="KEY=VALUE")
    connector_items = connector_sub.add_parser("items", help="list synced items")
    connector_items.add_argument("id")
    connector_items.add_argument("--kind", default=None)
    connector_validate = connector_sub.add_parser(
        "validate", help="validate a connector manifest against schema v1"
    )
    connector_validate.add_argument("path", help="path to a connector manifest JSON document")
    # `validate <path> [--json]` is the documented interface, so the flag has to
    # work after the subcommand as well (#386 review B1). SUPPRESS keeps the
    # global `dt --json connector validate ...` form working: an absent
    # subcommand flag must not overwrite the value the global one set.
    connector_validate.add_argument(
        "--json", action="store_true", dest="as_json", default=argparse.SUPPRESS,
        help="machine-readable output",
    )
    connector_test = connector_sub.add_parser(
        "test", help="run the offline adapter conformance harness for a connector"
    )
    connector_test.add_argument("id", help="registered connector id")
    connector_test.add_argument(
        "--json", action="store_true", dest="as_json", default=argparse.SUPPRESS,
        help="machine-readable output",
    )
    connector_limits = connector_sub.add_parser(
        "limits", help="show the quota seeded for a connector's actions"
    )
    connector_limits.add_argument("id", nargs="?", default=None)
    connector_limits.add_argument(
        "--json", action="store_true", dest="as_json", default=argparse.SUPPRESS,
        help="machine-readable output",
    )
    connector_token = connector_sub.add_parser(
        "token", help="inspect OAuth token state without printing the token"
    )
    connector_token_sub = connector_token.add_subparsers(dest="token_cmd", required=True)
    connector_token_status = connector_token_sub.add_parser(
        "status", help="configured, token version, expiry, scopes, last refresh"
    )
    connector_token_status.add_argument("id", nargs="?", default=None)
    connector_token_status.add_argument(
        "--json", action="store_true", dest="as_json", default=argparse.SUPPRESS,
        help="machine-readable output",
    )
    connector_secret = connector_sub.add_parser(
        "secret", help="store, inspect, or clear an OAuth client secret in the vault"
    )
    connector_secret_sub = connector_secret.add_subparsers(
        dest="secret_cmd", required=True
    )
    connector_secret_set = connector_secret_sub.add_parser(
        "set", help="read one client-secret line from stdin and store it in the vault"
    )
    connector_secret_set.add_argument("provider")
    connector_secret_status = connector_secret_sub.add_parser(
        "status", help="report configured, has_secret and ref_kind without printing secrets"
    )
    connector_secret_status.add_argument("provider")
    connector_secret_status.add_argument(
        "--json", action="store_true", dest="as_json", default=argparse.SUPPRESS,
        help="machine-readable output",
    )
    connector_secret_clear = connector_secret_sub.add_parser(
        "clear", help="remove the canonical vault entry and clear the secret ref"
    )
    connector_secret_clear.add_argument("provider")
    connector_governor_parser = connector_sub.add_parser(
        "governor", help="explain the rate governor's decision for one connector action"
    )
    connector_governor_parser.add_argument("id")
    connector_governor_parser.add_argument("action")
    connector_governor_parser.add_argument(
        "--lane",
        choices=connector_governor.LANES,
        default=connector_governor.BACKGROUND,
        help="interactive calls may use the burst lane; background calls may not",
    )
    connector_governor_parser.add_argument(
        "--explain", action="store_true", help="print the decision without spending a slot"
    )
    connector_governor_parser.add_argument(
        "--json", action="store_true", dest="as_json", default=argparse.SUPPRESS,
        help="machine-readable output",
    )
    connector_sign = connector_sub.add_parser(
        "sign", help="sign a connector bundle with an Ed25519 seed file"
    )
    connector_sign.add_argument("bundle_dir")
    connector_sign.add_argument(
        "--key", required=True,
        help="seed file holding a 32-byte Ed25519 seed as hex (mode 0600 or stricter)",
    )
    connector_sign.add_argument(
        "--out", default=None,
        help="signature file (default: <bundle-dir>/connector.sig)",
    )
    connector_verify = connector_sub.add_parser(
        "verify", help="verify a connector bundle signature and publisher trust"
    )
    connector_verify.add_argument("bundle_dir")
    connector_verify.add_argument("--sig", default=None)
    connector_verify.add_argument("--trust-on-first-use", action="store_true")
    connector_verify.add_argument("--allow-unsigned", action="store_true")
    connector_verify.add_argument("--reason", default=None)
    connector_verify.add_argument(
        "--json", action="store_true", dest="as_json", default=argparse.SUPPRESS,
        help="machine-readable output",
    )
    connector_inspect = connector_sub.add_parser(
        "inspect", help="show a bundle's manifest, risks, data classes and signature state"
    )
    connector_inspect.add_argument("bundle_dir")
    connector_inspect.add_argument("--sig", default=None)
    connector_inspect.add_argument(
        "--json", action="store_true", dest="as_json", default=argparse.SUPPRESS,
        help="machine-readable output",
    )
    connector_trust_parser = connector_sub.add_parser(
        "trust", help="manage trusted connector publishers"
    )
    connector_trust_sub = connector_trust_parser.add_subparsers(
        dest="trust_cmd", required=True
    )
    connector_trust_add = connector_trust_sub.add_parser(
        "add", help="trust a publisher public key"
    )
    connector_trust_add.add_argument("name")
    connector_trust_add.add_argument(
        "--key", required=True,
        help="32-byte Ed25519 public key as 64 hex characters",
    )
    connector_trust_list = connector_trust_sub.add_parser(
        "list", help="list trusted, pending and revoked publishers"
    )
    connector_trust_list.add_argument(
        "--json", action="store_true", dest="as_json", default=argparse.SUPPRESS,
        help="machine-readable output",
    )
    connector_trust_revoke = connector_trust_sub.add_parser(
        "revoke", help="revoke a publisher fingerprint (one-way)"
    )
    connector_trust_revoke.add_argument("fingerprint")

    skill = sub.add_parser("skill", help="manage declarative skills")
    skill_sub = skill.add_subparsers(dest="skill_cmd", required=True)
    skill_sub.add_parser("list", help="list skills")
    skill_show = skill_sub.add_parser("show", help="show a skill manifest")
    skill_show.add_argument("id")
    skill_install = skill_sub.add_parser("install", help="install a skill from JSON")
    skill_install.add_argument("path")
    skill_run = skill_sub.add_parser("run", help="run a skill as a plan")
    skill_run.add_argument("id")
    skill_run.add_argument("--idempotency-key", default=None)
    skill_uninstall = skill_sub.add_parser("uninstall", help="uninstall a skill")
    skill_uninstall.add_argument("id")

    sub.add_parser("metrics", help="show local metrics")
    audit = sub.add_parser("audit", help="show, verify, or export the audit log")
    audit.add_argument("--limit", type=int, default=50)
    audit.add_argument(
        "--verify",
        action="store_true",
        help="recompute the hash chain and stop at the first bad row",
    )
    audit.add_argument("--since", default=None, help="only rows at or after this UTC timestamp")
    audit.add_argument("--until", default=None, help="only rows at or before this UTC timestamp")
    audit.add_argument("--actor", default=None, help="only rows written by this actor")
    audit.add_argument("--action", default=None, help="only rows with this action")
    audit_sub = audit.add_subparsers(dest="audit_cmd")
    audit_export = audit_sub.add_parser("export", help="write a verified JSONL export")
    audit_export.add_argument("--format", choices=("jsonl",), default="jsonl")
    audit_export.add_argument("--out", default=None, help="write to PATH instead of stdout")
    # SUPPRESS, not None: a filter written before the `export` subcommand must
    # survive the subparser's defaults instead of being silently replaced.
    audit_export.add_argument("--since", default=argparse.SUPPRESS)
    audit_export.add_argument("--until", default=argparse.SUPPRESS)
    audit_export.add_argument("--actor", default=argparse.SUPPRESS)
    audit_export.add_argument("--action", default=argparse.SUPPRESS)
    audit_sink = audit_sub.add_parser(
        "sink", help="inspect or flush the optional OTLP audit sink"
    )
    audit_sink.add_argument(
        "--flush", action="store_true", help="send queued rows now; never blocks local audit"
    )
    audit_sink.add_argument(
        "--check", action="store_true", help="exit 1 when the sink is enabled but misconfigured"
    )

    otel_p = sub.add_parser("otel", help="inspect and toggle local tracing")
    otel_sub = otel_p.add_subparsers(dest="otel_cmd", required=True)
    otel_status = otel_sub.add_parser(
        "status", help="show tracing settings, allowlist and counters"
    )
    _json_option(otel_status)
    otel_enable = otel_sub.add_parser("enable", help="enable local tracing")
    _json_option(otel_enable)
    otel_disable = otel_sub.add_parser("disable", help="disable local tracing")
    _json_option(otel_disable)
    otel_test = otel_sub.add_parser(
        "test", help="send a synthetic span to a loopback fake collector"
    )
    _json_option(otel_test)
    otel_trace = otel_sub.add_parser(
        "trace", help="print the span tree recorded for a run"
    )
    otel_trace.add_argument("run_id")
    _json_option(otel_trace)

    exp = sub.add_parser("export", help="export memory and local state")
    exp.add_argument("--format", choices=("md", "json"), default="md")
    exp.add_argument("--out", default=None, help="write to a file instead of stdout")
    exp.add_argument("--include-sensitive", action="store_true")
    exp.add_argument(
        "--as-of", default=None,
        help="consistent snapshot at this ISO-8601 timestamp (secrets redacted)",
    )
    exp.add_argument(
        "--timeline", choices=("valid", "recorded"), default="valid",
        help="timeline for --as-of (default: valid)",
    )

    ui_p = sub.add_parser("ui", help="open the local dashboard")
    ui_p.add_argument("--port", type=int, default=8765)
    ui_p.add_argument("--no-browser", action="store_true")
    ui_p.add_argument(
        "--embed-token",
        action="store_true",
        help=(
            "opt in to embedding the API bearer token in /ui for this process; "
            "the token is then visible in the page and browser history"
        ),
    )
    ui_p.add_argument("--certfile", default=None)
    ui_p.add_argument("--keyfile", default=None)

    serve = sub.add_parser("serve", help="start the local HTTP API")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8765)

    ask = sub.add_parser("ask", help="ask the configured model provider")
    ask.add_argument("text")
    ask.add_argument("--task", default="chat")
    ask.add_argument("--no-cache", action="store_true")
    ask.add_argument("--stream", action="store_true")
    ask.add_argument(
        "--sensitivity",
        default="normal",
        help="sensitivity partition the prompt belongs to (default: normal)",
    )
    ask.add_argument(
        "--context",
        action="store_true",
        help="assemble compiled local context for the ask",
    )
    ask.add_argument(
        "--explain-context",
        action="store_true",
        help="print the context plan without calling a provider",
    )
    ask.add_argument(
        "--schema",
        default=None,
        metavar="PATH",
        help="validate the reply against a strict JSON Schema file",
    )
    ask.add_argument(
        "--tools",
        default=None,
        metavar="NAMES",
        help="comma-separated registered tools for a bounded tool loop",
    )
    ask.add_argument(
        "--max-turns",
        default=None,
        metavar="N",
        help="maximum model turns for --tools (default: 4, max: 8)",
    )

    model = sub.add_parser("model", help="model gateway configuration and usage")
    model_sub = model.add_subparsers(dest="model_cmd", required=True)
    model_sub.add_parser("list", help="show model config")
    model_usage = model_sub.add_parser("usage", help="show recent model usage")
    model_usage.add_argument("--limit", type=int, default=20)
    model_cache = model_sub.add_parser("cache", help="inspect or clear the response cache")
    cache_sub = model_cache.add_subparsers(dest="cache_cmd", required=True)
    model_cache_stats = cache_sub.add_parser(
        "stats", help="live and expired entries per partition"
    )
    cache_clear = cache_sub.add_parser("clear", help="delete cached responses")
    cache_clear.add_argument("--partition", default=None, help="only this partition")
    cache_clear.add_argument("--expired-only", action="store_true")
    model_route = model_sub.add_parser(
        "route", help="resolve the configured route for a task"
    )
    model_route.add_argument("--task", required=True, help="task to resolve")
    model_route.add_argument(
        "--sensitivity",
        default="normal",
        help="sensitivity partition the task belongs to (default: normal)",
    )
    model_route.add_argument(
        "--explain",
        action="store_true",
        help="print every matching candidate and its accepted/rejected reason",
    )
    model_route.add_argument(
        "--json", action="store_true", dest="as_json", default=argparse.SUPPRESS
    )
    model_local = model_sub.add_parser(
        "local", help="local Ollama/llama.cpp runtime (discovery, health, capabilities and pull)"
    )
    model_local_sub = model_local.add_subparsers(dest="model_local_cmd", required=True)
    model_local_list = model_local_sub.add_parser(
        "list", help="list models served by the local runtime"
    )
    model_local_list.add_argument(
        "--json", action="store_true", dest="as_json", default=argparse.SUPPRESS
    )
    model_local_status = model_local_sub.add_parser(
        "status", help="check the local runtime, its version and its model"
    )
    model_local_status.add_argument(
        "--json", action="store_true", dest="as_json", default=argparse.SUPPRESS
    )
    model_local_caps = model_local_sub.add_parser(
        "caps", help="probe and show the local model's capabilities"
    )
    model_local_caps.add_argument(
        "--model", default="", help="probe this model (default: configured or first)"
    )
    model_local_caps.add_argument(
        "--json", action="store_true", dest="as_json", default=argparse.SUPPRESS
    )
    model_local_caps.add_argument(
        "--require",
        action="append",
        default=[],
        metavar="CAP[,CAP...]",
        help="fail unless the model reports these capabilities",
    )
    model_local_pull = model_local_sub.add_parser(
        "pull",
        help="explicitly pull a model into the Ollama runtime (checksum-verified "
        "when --sha256 is given)",
    )
    model_local_pull.add_argument("model")
    model_local_pull.add_argument(
        "--sha256",
        dest="sha256",
        default=None,
        metavar="HEX",
        help="expected digest (bare hex or sha256:<hex>); fail closed on mismatch",
    )
    model_local_pull.add_argument(
        "--json", action="store_true", dest="as_json", default=argparse.SUPPRESS
    )

    mcp_p = sub.add_parser("mcp", help="manage MCP stdio servers")
    mcp_sub = mcp_p.add_subparsers(dest="mcp_cmd", required=True)
    mcp_add = mcp_sub.add_parser("add", help="register and pin an MCP server")
    mcp_add.add_argument("id")
    mcp_add.add_argument("--command", required=True, help="command line, e.g. 'python3 server.py'")
    mcp_add.add_argument("--env", action="append", default=[], metavar="KEY=VALUE")
    mcp_add.add_argument("--timeout-seconds", type=float, default=None)
    mcp_add.add_argument("--max-concurrency", type=int, default=None)
    mcp_add.add_argument(
        "--json", action="store_true", dest="as_json", default=argparse.SUPPRESS
    )
    mcp_sub.add_parser("list", help="list MCP servers")
    mcp_remove = mcp_sub.add_parser("remove", help="remove an MCP server")
    mcp_remove.add_argument("id")
    mcp_tools = mcp_sub.add_parser("tools", help="list tools exposed by a server")
    mcp_tools.add_argument("id")
    mcp_call = mcp_sub.add_parser("call", help="propose an MCP tool call")
    mcp_call.add_argument("id")
    mcp_call.add_argument("tool")
    mcp_call.add_argument("--intent", default=None)
    mcp_call.add_argument("--arg", action="append", default=[], metavar="KEY=VALUE")
    mcp_call.add_argument(
        "--progress",
        action="store_true",
        help="print MCP progress notifications to stderr while the step runs",
    )
    mcp_pin = mcp_sub.add_parser("pin", help="pin an MCP server and bind its hashes")
    mcp_pin.add_argument("id")
    mcp_pin.add_argument("--version", default=None, help="operator-supplied server version")
    mcp_pin.add_argument("--timeout-seconds", type=float, default=None)
    mcp_pin.add_argument("--max-concurrency", type=int, default=None)
    mcp_pin.add_argument(
        "--json", action="store_true", dest="as_json", default=argparse.SUPPRESS
    )
    mcp_verify = mcp_sub.add_parser("verify", help="verify an MCP server pin")
    mcp_verify.add_argument("id")
    mcp_verify.add_argument("--update-pin", action="store_true")
    mcp_verify.add_argument(
        "--json", action="store_true", dest="as_json", default=argparse.SUPPRESS
    )
    mcp_diff = mcp_sub.add_parser("diff", help="show or accept MCP tool schema drift")
    mcp_diff.add_argument("id")
    mcp_diff.add_argument("--accept", action="store_true")
    mcp_diff.add_argument(
        "--json", action="store_true", dest="as_json", default=argparse.SUPPRESS
    )
    mcp_allow = mcp_sub.add_parser("allow", help="allow or disallow an MCP tool")
    mcp_allow.add_argument("id")
    mcp_allow.add_argument("--tool", required=True)
    mcp_allow.add_argument("--remove", action="store_true")
    mcp_allow.add_argument(
        "--json", action="store_true", dest="as_json", default=argparse.SUPPRESS
    )
    mcp_trust = mcp_sub.add_parser("trust", help="show MCP server pin and drift state")
    mcp_trust.add_argument(
        "--json", action="store_true", dest="as_json", default=argparse.SUPPRESS
    )
    mcp_serve = mcp_sub.add_parser("serve", help="run Daythread as an MCP stdio server")
    mcp_serve.add_argument("--allow-write", action="store_true")

    tick = sub.add_parser("tick", help="run one scheduler job")
    tick.add_argument("--job", choices=scheduler.JOBS, default=None)

    daemon = sub.add_parser("daemon", help="run the scheduler loop")
    daemon.add_argument("--interval", type=int, default=60)
    daemon.add_argument("--max-ticks", type=int, default=None)

    notifications = sub.add_parser("notifications", help="list or deliver scheduler notifications")
    notifications.add_argument("--limit", type=int, default=50)
    notifications_sub = notifications.add_subparsers(dest="notifications_cmd")
    for name, help_text in (
        ("send", "deliver one notification through a native adapter"),
        ("flush", "deliver every queued or failed notification"),
    ):
        command = notifications_sub.add_parser(name, help=help_text)
        if name == "send":
            command.add_argument("id")
        command.add_argument(
            "--adapter", choices=("auto", "macos", "linux", "command"),
            default="auto",
        )
        command.add_argument("--command", default=None,
                             help="executable for --adapter command")
        command.add_argument("--preview", action="store_true",
                             help="send the stored brief body instead of a generic line")
        command.add_argument("--json", action="store_true", dest="as_json",
                             default=argparse.SUPPRESS)

    privacy_p = sub.add_parser("privacy", help="DSAR-style subject export and forget")
    privacy_sub = privacy_p.add_subparsers(dest="privacy_cmd", required=True)
    privacy_export = privacy_sub.add_parser("export", help="export all data for a subject")
    privacy_export.add_argument("--subject", required=True)
    privacy_export.add_argument("--out", default=None)
    privacy_forget = privacy_sub.add_parser("forget", help="forget a subject")
    privacy_forget.add_argument("--subject", required=True)
    privacy_forget.add_argument("--hard", action="store_true")
    privacy_purge = privacy_sub.add_parser("purge", help="hard-delete old tombstones")
    privacy_purge.add_argument("--older-than", type=int, default=30)

    compliance_p = sub.add_parser(
        "compliance", help="compliance evidence export and data inventory"
    )
    compliance_sub = compliance_p.add_subparsers(dest="compliance_cmd", required=True)
    compliance_export = compliance_sub.add_parser("evidence")
    compliance_export.add_argument("--out", default=None)
    compliance_inventory = compliance_sub.add_parser("inventory")
    compliance_inventory.add_argument("--out", default=None)
    compliance_bundle = compliance_sub.add_parser(
        "bundle", help="write a signed evidence bundle"
    )
    compliance_bundle.add_argument("--out", required=True)
    compliance_bundle.add_argument("--key", required=True)
    _json_option(compliance_bundle)
    compliance_verify = compliance_sub.add_parser(
        "verify", help="verify a signed evidence bundle offline"
    )
    compliance_verify.add_argument("bundle_dir", metavar="BUNDLE")
    compliance_verify.add_argument("--public-key", required=True)
    _json_option(compliance_verify)
    compliance_dsar = compliance_sub.add_parser(
        "dsar", help="report DSAR SLA state from local audit rows"
    )
    compliance_dsar.add_argument("--subject", required=True)
    compliance_dsar.add_argument("--kind", choices=compliance.DSAR_KINDS, required=True)
    compliance_dsar.add_argument("--requested-at", required=True)
    compliance_dsar.add_argument(
        "--sla-days", type=int, default=compliance.DEFAULT_DSAR_SLA_DAYS
    )
    compliance_retention = compliance_sub.add_parser(
        "retention", help="prune with a retention proof and verify one"
    )
    compliance_retention.add_argument("--older-than", type=int, default=None)
    compliance_retention.add_argument("--keep-runs", type=int, default=None)
    compliance_retention.add_argument("--out", default=None)
    compliance_retention.add_argument("--verify", default=None)
    _json_option(compliance_retention)

    maint = sub.add_parser("maintenance", help="retention and database housekeeping")
    maint_sub = maint.add_subparsers(dest="maintenance_cmd", required=True)
    maint_sub.add_parser("stats", help="show database sizes and row counts")
    maint_prune = maint_sub.add_parser("prune", help="delete old operational rows")
    maint_prune.add_argument("--older-than", type=int, default=90)
    maint_prune.add_argument("--keep-runs", type=int, default=200)
    maint_prune.add_argument("--vacuum", action="store_true")

    sched = sub.add_parser("scheduler", help="inspect scheduler runs")
    sched_sub = sched.add_subparsers(dest="scheduler_cmd", required=True)
    sched_list = sched_sub.add_parser("list", help="list scheduler runs")
    sched_list.add_argument("--limit", type=int, default=20)

    backup_p = sub.add_parser("backup", help="create a checksummed local backup")
    backup_p.add_argument("--out", default=None)
    backup_p.add_argument("--passphrase", default=None)
    backup_p.add_argument("--passphrase-env", default="DAYTHREAD_BACKUP_PASSPHRASE")

    update_p = sub.add_parser("update", help="verify a signed update manifest (offline)")
    update_sub = update_p.add_subparsers(dest="update_cmd", required=True)
    update_verify = update_sub.add_parser("verify", help="verify an update manifest")
    update_verify.add_argument("--manifest", required=True)
    update_verify.add_argument("--public-key", required=True)
    update_verify.add_argument("--current", default=None)
    update_verify.add_argument("--platform", default=None)
    _json_option(update_verify)

    bench_p = sub.add_parser("bench", help="run Daythread Bench in a temp home")
    bench_p.add_argument("--facts", type=int, default=300)
    bench_p.add_argument("--runs", type=int, default=20)
    bench_p.add_argument("--suite", default=None, choices=bench.SUITES + (bench.ALL_SUITE,),
                         help="run a scenario suite, or all of them, instead of v0")
    bench_p.add_argument("--seed", type=int, default=0)
    bench_p.add_argument("--repeat", type=int, default=1)
    bench_p.add_argument("--warmup", type=int, default=0)
    bench_p.add_argument("--baseline", action="store_true",
                         help="gate the run against bench/baselines/<suite>.json")
    bench_p.add_argument("--update-baseline", action="store_true",
                         help="rewrite the metrics block of the suite baseline")

    profile_p = sub.add_parser("profile", help="profile a bench scenario")
    profile_sub = profile_p.add_subparsers(dest="profile_cmd", required=True)
    profile_run = profile_sub.add_parser(
        "run", help="measure wall time, CPU, RSS, allocations, and query plans"
    )
    profile_run.add_argument("scenario")
    profile_run.add_argument(
        "--repeat", type=int, default=3,
        help="profile the scenario N times and report the median (default 3)",
    )
    profile_run.add_argument(
        "--update-baseline", action="store_true",
        help="record this scenario's metrics in bench/baselines/perf.json",
    )
    profile_run.add_argument(
        "--json", action="store_true", dest="as_json", default=argparse.SUPPRESS,
        help="machine-readable output",
    )

    redteam_p = sub.add_parser("redteam", help="run the offline red-team corpus")
    redteam_p.add_argument("--fast", action="store_true",
                           help="run only the cases marked for the pull-request subset")
    redteam_p.add_argument("--out", default=None,
                           help="write the JSON report to this path")

    restore = sub.add_parser("restore", help="restore or verify a backup")
    restore.add_argument("path")
    restore.add_argument("--replace", action="store_true")
    restore_mode = restore.add_mutually_exclusive_group()
    restore_mode.add_argument("--verify", action="store_true")
    restore_mode.add_argument(
        "--drill",
        action="store_true",
        help="restore into an isolated temporary home and verify it",
    )
    restore.add_argument("--trust", action="store_true", help="skip backup signature verification")
    restore.add_argument("--passphrase", default=None)
    restore.add_argument("--passphrase-env", default="DAYTHREAD_BACKUP_PASSPHRASE")


    secret = sub.add_parser("secret", help="encrypted local secret vault")
    secret_sub = secret.add_subparsers(dest="secret_cmd", required=True)
    secret_sub.add_parser("list", help="list secret names")
    secret_set = secret_sub.add_parser("set", help="set a secret")
    secret_set.add_argument("name")
    secret_set.add_argument("--value", default=None, help="insecure: prefer stdin or a TTY prompt")
    secret_rm = secret_sub.add_parser("rm", help="delete a secret")
    secret_rm.add_argument("name")

    sync_p = sub.add_parser("sync", help="passphrase-encrypted file sync")
    sync_sub = sync_p.add_subparsers(dest="sync_cmd", required=True)
    sync_export = sync_sub.add_parser("export", help="export an encrypted sync bundle")
    sync_export.add_argument("--out", default=None)
    sync_import = sync_sub.add_parser("import", help="import an encrypted sync bundle")
    sync_import.add_argument("path")
    sync_import.add_argument("--replace", action="store_true")
    sync_verify = sync_sub.add_parser("verify", help="verify an encrypted sync bundle")
    sync_verify.add_argument("path")
    for command in (sync_export, sync_import, sync_verify):
        command.add_argument("--passphrase", default=None)
        command.add_argument("--passphrase-env", default="DAYTHREAD_PASSPHRASE")

    sync_push = sync_sub.add_parser("push", help="push an encrypted bundle to a relay")
    sync_pull = sync_sub.add_parser("pull", help="pull an encrypted bundle from a relay")
    sync_devices = sync_sub.add_parser("devices", help="list bundles on a relay")
    for command in (sync_push, sync_pull, sync_devices):
        command.add_argument("--relay", required=True)
        command.add_argument("--token", default=None)
        command.add_argument("--token-env", default="DAYTHREAD_RELAY_TOKEN")
    for command in (sync_push, sync_pull):
        command.add_argument("--device", default=None)
        command.add_argument("--passphrase", default=None)
        command.add_argument("--passphrase-env", default="DAYTHREAD_PASSPHRASE")
    sync_pull.add_argument("--replace", action="store_true")
    sync_push.add_argument("--if-match", default=None)
    sync_push.add_argument("--on-conflict", choices=("fail", "pull"), default="fail")
    for command in (sync_push, sync_pull):
        command.add_argument(
            "--since",
            default="auto",
            help="version vector as JSON, or 'auto' for the push cursor",
        )
        command.add_argument(
            "--full",
            action="store_true",
            help="push the full v1 payload / re-apply the relay bundle from scratch",
        )
    sync_blobs = sync_sub.add_parser(
        "blobs", help="encrypted, chunked, resumable blob sync"
    )
    blobs_sub = sync_blobs.add_subparsers(dest="blobs_cmd", required=True)
    blobs_push = blobs_sub.add_parser(
        "push", help="upload missing ciphertext chunks to a relay"
    )
    blobs_pull = blobs_sub.add_parser(
        "pull", help="fetch missing ciphertext chunks from a relay"
    )
    for command in (blobs_push, blobs_pull):
        command.add_argument("--relay", required=True)
        command.add_argument("--token", default=None)
        command.add_argument("--token-env", default="DAYTHREAD_RELAY_TOKEN")
        command.add_argument("--blob", default=None, help="limit to one blob id")
        _json_option(command)
    blobs_status = blobs_sub.add_parser(
        "status", help="show blob count, bytes, chunks, tombstones and conflicts"
    )
    _json_option(blobs_status)
    blobs_add = blobs_sub.add_parser(
        "add", help="chunk, encrypt, and store a file under home/blobs"
    )
    blobs_add.add_argument("path", help="source file to add")
    blobs_add.add_argument("--as", dest="rel_path", default=None, help="relative blob path")
    blobs_add.add_argument(
        "--chunk-size", type=int, default=blobs.DEFAULT_CHUNK_SIZE
    )
    _json_option(blobs_add)
    blobs_restore = blobs_sub.add_parser(
        "restore", help="decrypt a blob into home/blobs/files"
    )
    blobs_restore.add_argument("blob_id")
    blobs_restore.add_argument("--to", dest="target", default=None, help="relative restore path")
    blobs_restore.add_argument("--root", default=None, help="restore root directory")
    _json_option(blobs_restore)
    blobs_delete = blobs_sub.add_parser("delete", help="tombstone a blob")
    blobs_delete.add_argument("blob_id")
    _json_option(blobs_delete)
    blobs_gc = blobs_sub.add_parser(
        "gc", help="remove tombstones past retention and unreferenced chunks"
    )
    blobs_gc.add_argument("--retention-days", type=int, default=30)
    _json_option(blobs_gc)
    sync_status = sync_sub.add_parser(
        "status", help="show the change log, cursors, and conflict count"
    )
    _json_option(sync_status)
    sync_conflicts = sync_sub.add_parser(
        "conflicts", help="list or resolve conflicts recorded instead of overwritten"
    )
    sync_conflicts.add_argument("--all", action="store_true", help="include resolved")
    _json_option(sync_conflicts)
    sync_conflicts.add_argument(
        "--include-sensitive",
        action="store_true",
        dest="include_sensitive",
        help="render pii/health/secret payloads; without it they list as locked",
    )
    sync_conflicts.add_argument(
        "--show-payload",
        action="store_true",
        help=(
            "print the recorded peer payload as stored; gated by the same "
            "sensitivity rule and never available for an erased entity"
        ),
    )
    sync_conflicts_sub = sync_conflicts.add_subparsers(dest="conflicts_cmd")
    sync_conflicts_resolve = sync_conflicts_sub.add_parser(
        "resolve", help="pick a side (keep_local or keep_remote) and record it"
    )
    sync_conflicts_resolve.add_argument("conflict_id")
    sync_conflicts_resolve.add_argument(
        "--mode", choices=list(syncops.RESOLVE_MODES), required=True
    )
    sync_conflicts_resolve.add_argument(
        "--expected-local-version",
        type=int,
        required=True,
        help="the local_version the conflict row showed when you fetched it",
    )
    sync_conflicts_resolve.add_argument("--note", default="")
    sync_conflicts_resolve.add_argument(
        "--include-sensitive",
        action="store_true",
        dest="include_sensitive",
        help="required to resolve a pii/health/secret row",
    )
    sync_conflicts_resolve.add_argument(
        "--json", action="store_true", dest="as_json", default=argparse.SUPPRESS
    )

    webhook_p = sub.add_parser("webhook", help="signed webhook ingestion")
    webhook_sub = webhook_p.add_subparsers(dest="webhook_cmd", required=True)
    webhook_secret = webhook_sub.add_parser("secret", help="manage webhook secrets")
    webhook_secret_sub = webhook_secret.add_subparsers(dest="webhook_secret_cmd", required=True)
    webhook_secret_set = webhook_secret_sub.add_parser("set")
    webhook_secret_set.add_argument("source")
    webhook_secret_set.add_argument("--value", default=None)
    webhook_secret_rm = webhook_secret_sub.add_parser("rm")
    webhook_secret_rm.add_argument("source")
    webhook_sign = webhook_sub.add_parser("sign", help="sign a test webhook payload")
    webhook_sign.add_argument("source")
    webhook_sign.add_argument("--payload", required=True)
    webhook_events = webhook_sub.add_parser("events", help="list webhook events")
    webhook_events.add_argument("--limit", type=int, default=50)
    webhook_dlq = webhook_sub.add_parser("dlq", help="list dead-letter deliveries")
    webhook_dlq.add_argument("--limit", type=int, default=50)
    webhook_dlq.add_argument("--status", choices=list(webhook.DLQ_STATUSES), default=None)
    webhook_replay = webhook_sub.add_parser("replay", help="replay dead-letter deliveries")
    webhook_replay.add_argument("dlq_id", nargs="?", default=None)
    webhook_replay.add_argument("--all-failed", action="store_true", dest="all_failed")
    webhook_replay.add_argument(
        "--body-file",
        default=None,
        help="file with the original delivery body (required for replay)",
    )
    webhook_replay.add_argument(
        "--signature",
        default=None,
        help="the original signature header value (required for replay)",
    )
    webhook_renew = webhook_sub.add_parser("renew", help="extend a subscription expiry")
    webhook_renew.add_argument("source")
    webhook_renew.add_argument("--days", type=int, default=30)
    webhook_sub_cmd = webhook_sub.add_parser("sub", help="manage webhook subscriptions")
    webhook_sub_sub = webhook_sub_cmd.add_subparsers(dest="webhook_sub_cmd", required=True)
    webhook_sub_add = webhook_sub_sub.add_parser("add", help="create a subscription")
    webhook_sub_add.add_argument("source")
    webhook_sub_add.add_argument("--provider", default="generic",
                                 choices=list(webhook.SUBSCRIPTION_PROVIDERS))
    webhook_sub_add.add_argument("--secret", default=None)
    webhook_sub_add.add_argument("--events", default=None, help="comma separated event list stored for the provider (not enforced locally)")
    webhook_sub_add.add_argument("--expires", default=None, help="ISO date kept as a renewal reminder (not enforced locally)")
    webhook_sub_add.add_argument("--renew-mode", choices=list(webhook.RENEW_MODES), default="manual")
    webhook_sub_ls = webhook_sub_sub.add_parser("ls", help="list subscriptions")
    webhook_sub_ls.add_argument("--active", action="store_true", dest="sub_active")
    webhook_sub_ls.add_argument("--expiring-days", type=int, default=None)
    webhook_sub_show = webhook_sub_sub.add_parser("show", help="show one subscription")
    webhook_sub_show.add_argument("source")
    webhook_sub_rotate = webhook_sub_sub.add_parser("rotate", help="rotate the source secret")
    webhook_sub_rotate.add_argument("source")
    webhook_sub_pause = webhook_sub_sub.add_parser("pause", help="pause ingestion")
    webhook_sub_pause.add_argument("source")
    webhook_sub_resume = webhook_sub_sub.add_parser("resume", help="resume ingestion")
    webhook_sub_resume.add_argument("source")
    webhook_sub_rm = webhook_sub_sub.add_parser("rm", help="delete a subscription")
    webhook_sub_rm.add_argument("source")

    relay_p = sub.add_parser("relay", help="self-hosted E2EE sync relay")
    relay_sub = relay_p.add_subparsers(dest="relay_cmd", required=True)
    relay_serve = relay_sub.add_parser("serve", help="run the relay server")
    relay_serve.add_argument("--dir", default=None)
    relay_serve.add_argument("--host", default="127.0.0.1")
    relay_serve.add_argument("--port", type=int, default=8788)
    relay_serve.add_argument("--token", default=None)
    relay_serve.add_argument("--token-env", default="DAYTHREAD_RELAY_TOKEN")
    relay_serve.add_argument("--certfile", default=None)
    relay_serve.add_argument("--keyfile", default=None)
    relay_serve.add_argument("--retention-days", type=int, default=0)
    relay_serve.add_argument(
        "--devices",
        default=None,
        help="JSON file mapping device_id to token, public_key and quotas",
    )
    relay_status = relay_sub.add_parser(
        "status", help="show relay storage, acknowledged snapshots and metrics"
    )
    relay_status.add_argument("--dir", default=None)
    relay_status.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        default=argparse.SUPPRESS,
        help="machine-readable output",
    )
    relay_gc = relay_sub.add_parser(
        "gc", help="delete expired unacknowledged relay bundles and chunks"
    )
    relay_gc.add_argument("--dir", default=None)
    relay_gc.add_argument("--retention-days", type=int, required=True)
    relay_gc.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        default=argparse.SUPPRESS,
        help="machine-readable output",
    )
    relay_devices = relay_sub.add_parser("devices", help="manage relay device tokens")
    relay_devices_sub = relay_devices.add_subparsers(dest="relay_devices_cmd", required=True)
    for action in ("add", "remove", "list"):
        command = relay_devices_sub.add_parser(action)
        command.add_argument("--file", default=None)
        if action in ("add", "remove"):
            command.add_argument("device_id")
        if action == "add":
            command.add_argument("--token", default=None)
            command.add_argument("--expires-days", type=int, default=None)
            command.add_argument(
                "--public-key",
                default=None,
                help="base64 Ed25519 public key that may sign bundles/chunks",
            )
            command.add_argument("--quota-bytes", type=int, default=None)
            command.add_argument("--quota-bundles", type=int, default=None)
            command.add_argument(
                "--rate-limit", type=int, default=None, help="requests per minute"
            )
        if action in ("add", "list"):
            _json_option(command)

    serve.add_argument("--print-token", action="store_true")
    serve.add_argument("--rotate-token", action="store_true")
    serve.add_argument("--certfile", default=None)
    serve.add_argument("--keyfile", default=None)

    # #123 S1: these leaves are documented as `dt <cmd> --json` in docs/CLI.md
    # but only accepted the global flag, so the documented form was an argparse
    # error. Each one now carries its own copy of the flag.
    for json_leaf in (
        i18n_check,
        fact_list,
        entity_list,
        task_list,
        human_list,
        human_show,
        connector_list,
        notifications,
        audit_sink,
        config_show,
        pol_lint,
        pol_explain,
        model_cache_stats,
        show,
        ledger,
    ):
        _json_option(json_leaf)

    return parser


def _refuse_symlinked_home(raw_home: str) -> None:
    """Refuse a symlinked --home before resolve() can follow it.

    ``server.ensure_token()`` refuses a symlinked home as well, but ``main()``
    resolves the path first, so dt serve / dt ui would otherwise hand the
    server a real directory and silently bypass that guard.
    """
    candidate = Path(raw_home).expanduser()
    if candidate.is_symlink():
        raise ValueError(
            "refusing --home symlink: {}; remove it with: rm {}".format(
                candidate, shlex.quote(str(candidate))
            )
        )


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    _warn_deprecations(args)
    if args.cmd == "update" and args.update_cmd == "verify":
        # #108: reading two files and verifying one signature touches no home,
        # database or socket; stay before the home/database/network boundary.
        try:
            return _update_verify(args)
        except Exception as exc:  # noqa: BLE001 - the CLI boundary never leaks a traceback
            if getattr(args, "debug", False):
                traceback.print_exc(file=sys.stderr)
            return _fail(coerce_error(exc, debug=bool(getattr(args, "debug", False))), args)
    if args.cmd == "compliance" and args.compliance_cmd == "verify":
        # #752: verifying a signed evidence bundle reads files and checks a
        # signature; it touches no home, database or socket.
        try:
            result = compliance.verify_bundle(args.bundle_dir, args.public_key)
            if args.as_json:
                _print_json(result)
            else:
                print(
                    "bundle verified: {} (evidence.json sha256 {})".format(
                        result["bundle"], result["files"][0]["sha256"]
                    )
                )
            return 0
        except DaythreadError as exc:
            return _fail(exc, args)
        except (KeyError, ValueError) as exc:
            return _fail(coerce_error(exc), args)
        except Exception as exc:  # noqa: BLE001 - the CLI boundary never leaks a traceback
            if getattr(args, "debug", False):
                traceback.print_exc(file=sys.stderr)
            return _fail(
                coerce_error(exc, debug=bool(getattr(args, "debug", False))), args
            )
    if args.cmd == "restore" and getattr(args, "drill", False):
        # #115: a drill restores into a throwaway home and never opens the live
        # database; keep it before the home/database/network boundary.
        try:
            return _restore_drill(args)
        except DaythreadError as exc:
            return _fail(exc, args)
        except (KeyError, ValueError) as exc:
            return _fail(coerce_error(exc), args)
        except Exception as exc:  # noqa: BLE001 - the CLI boundary never leaks a traceback
            if getattr(args, "debug", False):
                traceback.print_exc(file=sys.stderr)
            return _fail(
                coerce_error(exc, debug=bool(getattr(args, "debug", False))), args
            )
    if args.cmd == "connector" and args.connector_cmd == "validate":
        # #321: validating a manifest reads one file and nothing else. Going
        # through the normal boundary would create the home directory, open (and
        # migrate) the database and bind the network context first, none of
        # which a schema check may touch.
        return _connector_validate(args)
    if args.cmd == "connector" and args.connector_cmd == "test":
        # #83 slice B: the conformance harness is offline and read-only, so like
        # validate it stays before the home/database/network boundary.
        return _connector_test(args)
    if args.cmd == "connector" and args.connector_cmd == "sign":
        # #84: signing reads a bundle and a seed file and writes one signature
        # file; it touches no home, database or socket.
        try:
            return _connector_sign(args)
        except DaythreadError as exc:
            return _fail(exc, args)
        except (KeyError, ValueError) as exc:
            return _fail(coerce_error(exc), args)
    if args.cmd == "connector" and args.connector_cmd == "inspect":
        # #84: inspect is read-only; it reads an existing trust store without
        # creating or migrating a home and opens no socket.
        try:
            return _connector_inspect(args)
        except DaythreadError as exc:
            return _fail(exc, args)
        except (KeyError, ValueError) as exc:
            return _fail(coerce_error(exc), args)
    if (
        args.cmd == "connector"
        and args.connector_cmd == "trust"
        and args.trust_cmd == "list"
    ):
        # #84: listing publishers is read-only and creates no home.
        try:
            return _connector_trust_list(args)
        except DaythreadError as exc:
            return _fail(exc, args)
        except (KeyError, ValueError) as exc:
            return _fail(coerce_error(exc), args)
    if (
        args.cmd == "connector"
        and args.connector_cmd == "verify"
        and _verify_runs_without_trust_store(args)
    ):
        # #84: with no existing trust store and no flag that writes one, a
        # verification cannot succeed and must not create a home; run it
        # against an in-memory schema so the refusal has no side effects.
        try:
            return _connector_verify_offline(args)
        except DaythreadError as exc:
            return _fail(exc, args)
        except (KeyError, ValueError) as exc:
            return _fail(coerce_error(exc), args)
    if args.cmd == "completion":
        # #123: a completion only prints words derived from the parser. Like
        # `connector validate`, it must not create a home or open the database.
        sys.stdout.write(completion.render(args.shell, parser))
        return 0
    if args.cmd == "i18n":
        # Catalog validation reads files only: no home, database or socket.
        return _i18n(args)
    if args.cmd == "guardrail" and args.guardrail_cmd == "scan" and not args.record:
        # #94: a scan without --record reads one string and writes nothing, so
        # it stays before the home/database/network boundary like `dlp scan`.
        return _guardrail(args, None)

    conn = None
    try:
        if args.cmd == "db" and args.db_cmd == "encrypt":
            return _db_encrypt(args)
        # Preparing --home/--db is part of the boundary as well: an unwritable
        # home used to escape as a traceback from before this handler (#244).
        if args.cmd in ("serve", "ui"):
            try:
                _refuse_symlinked_home(args.home)
            except ValueError as exc:
                print("error: {}".format(exc), file=sys.stderr)
                return EXIT_CODES["usage"]
        home = Path(args.home).expanduser().resolve()
        home.mkdir(parents=True, exist_ok=True)
        db_path = (
            Path(args.db).expanduser().resolve() if args.db else home / "daythread.db"
        )
        ephemeral = (
            args.cmd == "db"
            and not db_path.exists()
            and (
                args.db_cmd in ("status", "verify")
                or (args.db_cmd == "migrate" and args.db_dry_run)
            )
        )
        # Inside the handler on purpose: `connect()` maps its own failures to
        # `DaythreadError`, and this is the only place that turns one into an
        # `error:` line instead of a traceback (#205).
        conn = connect(Path(":memory:")) if ephemeral else connect(db_path, home=home)
        # `dt db ...` reports on the database and must not create or migrate it.
        if args.cmd != "db":
            init_db(conn)
            if args.cmd in ("serve", "ui", "daemon"):
                # A crashed executor leaves runs "running" with an expired
                # lease; take them over before accepting new work so the state
                # is honest and the runs are resumable (#63).
                recovered = runtime.recover_stale_runs(conn)
                if recovered:
                    print(
                        "recovered {} stale run(s)".format(len(recovered)),
                        file=sys.stderr,
                    )
        with net.bind(conn):
            _dispatch(args, conn, home, db_path)
        exit_code = getattr(args, "exit_code", 0)
    except DaythreadError as exc:
        return _fail(exc, args)
    except (KeyError, ValueError) as exc:
        return _fail(coerce_error(exc), args)
    except Exception as exc:  # noqa: BLE001 - the CLI boundary never leaks a traceback
        if getattr(args, "debug", False):
            traceback.print_exc(file=sys.stderr)
        return _fail(coerce_error(exc, debug=bool(getattr(args, "debug", False))), args)
    finally:
        if conn is not None:
            # Search metrics are buffered so a search never pays a commit; the
            # command boundary is where the CLI persists them, once (B2-AC).
            memory.flush_search_metrics()
            conn.close()
    return exit_code if "exit_code" in dir() else 0


def _fail(exc: DaythreadError, args: argparse.Namespace) -> int:
    """Report a user-facing failure: code, next step and a copyable trace id."""
    document = exc.problem()
    message = document["detail"]
    reason = getattr(exc, "reason", None)
    if reason and "({})".format(reason) not in message:
        message = "{} ({})".format(message, reason)
        document["detail"] = message
    if getattr(args, "as_json", False):
        # stdout stays exactly one machine document (or empty on a failure before
        # output); the problem document goes to stderr, with the human line last.
        print(json.dumps(document, ensure_ascii=False, sort_keys=True), file=sys.stderr)
        print("error: {}".format(message), file=sys.stderr)
        return exc.exit_code
    print("error: {}".format(message), file=sys.stderr)
    print("code: {} ({}, retryable={})".format(exc.code, exc.category, str(exc.retryable).lower()), file=sys.stderr)
    print("next: {}".format(exc.remediation), file=sys.stderr)
    print("trace: {}".format(exc.trace_id), file=sys.stderr)
    return exc.exit_code


def _ask(args: argparse.Namespace, conn, home: Path) -> None:
    tools_requested = getattr(args, "tools", None) is not None
    max_turns_raw = getattr(args, "max_turns", None)
    if max_turns_raw is not None and not tools_requested:
        raise ValidationError("--max-turns requires --tools")
    if tools_requested:
        if args.stream:
            raise ValidationError("--tools and --stream cannot be combined")
        if args.context:
            raise ValidationError("--tools and --context cannot be combined")
        if args.explain_context:
            raise ValidationError("--tools and --explain-context cannot be combined")
        if getattr(args, "schema", None) is not None:
            raise ValidationError("--tools and --schema cannot be combined")
    if getattr(args, "schema", None) is not None:
        if args.stream:
            raise ValidationError("--schema and --stream cannot be combined")
        if args.context:
            raise ValidationError("--schema and --context cannot be combined")
        if args.explain_context:
            raise ValidationError("--schema and --explain-context cannot be combined")
    if args.context and args.explain_context:
        raise ValidationError("--context and --explain-context cannot be combined")
    if args.context and args.stream:
        raise ValidationError("--context and --stream cannot be combined")
    if args.explain_context and args.stream:
        raise ValidationError("--explain-context and --stream cannot be combined")
    if args.context and getattr(args, "schema", None):
        raise ValidationError("--context and --schema cannot be combined")
    if tools_requested:
        tool_names = [part.strip() for part in args.tools.split(",")]
        if max_turns_raw is None:
            max_turns = models.TOOL_LOOP_DEFAULT_MAX_TURNS
        else:
            try:
                max_turns = int(max_turns_raw)
            except (TypeError, ValueError):
                raise ValidationError(
                    "--max-turns must be an integer between 1 and {} (got {!r})".format(
                        models.TOOL_LOOP_MAX_TURNS, max_turns_raw
                    )
                )
        result = models.ask_tool_loop(
            conn,
            home,
            args.text,
            tool_names=tool_names,
            max_turns=max_turns,
            task=args.task,
            sensitivity=args.sensitivity,
        )
        state = result["state"]
        if state in ("completed", "pending_approval"):
            if args.as_json:
                _print_json(result)
            elif state == "completed":
                print(result["text"])
            else:
                print("pending approval: run {}".format(result["run_id"]))
            return
        if args.as_json:
            _print_json(result)
        else:
            detail = "tool loop ended with state {}".format(state)
            if result.get("run_id"):
                detail += " (run {})".format(result["run_id"])
            print("error: {}".format(detail), file=sys.stderr)
        args.exit_code = 1
        return
    if args.explain_context:
        result = context.compile_context(conn, args.text, task=args.task)
        if args.as_json:
            _print_json({k: v for k, v in result.items() if k != "messages"})
        else:
            _print_context_explain(result)
        return
    if args.context:
        result = context.answer_with_context(
            conn,
            home,
            args.text,
            task=args.task,
            sensitivity=args.sensitivity,
        )
        if args.as_json:
            _print_json({k: v for k, v in result.items() if k != "messages"})
        else:
            print(result["text"])
        return
    if args.schema is not None:
        schema = models.load_schema_file(args.schema)
        result = models.ask_structured(
            conn,
            args.text,
            schema,
            task=args.task,
            home=home,
            sensitivity=args.sensitivity,
        )
        if "response_format" in (result.get("degraded") or []):
            print(
                "warning: provider {} does not support response_format; using instruct fallback".format(
                    result.get("mode_provider") or result.get("provider")
                ),
                file=sys.stderr,
            )
        if args.as_json:
            _print_json(result)
        else:
            print(json.dumps(result["value"], ensure_ascii=False, sort_keys=True))
        return
    if args.stream:
        for chunk in models.ask_stream(conn, args.text, task=args.task, home=home):
            sys.stdout.write(chunk)
            sys.stdout.flush()
        print()
        return
    response = models.ask(
        conn,
        args.text,
        task=args.task,
        use_cache=not args.no_cache,
        home=home,
        sensitivity=args.sensitivity,
    )
    if args.as_json:
        _print_json(response.to_dict())
    else:
        print(response.text)


def _print_context_explain(result: Dict[str, Any]) -> None:
    print(
        "budget={} tokens={} degraded={} context_hash={}".format(
            result["budget"],
            result["tokens"],
            str(bool(result["degraded"])).lower(),
            result["context_hash"],
        )
    )
    for section in result["sections"]:
        print(
            "section={} priority={} tokens={} items={} dropped={}".format(
                section["name"],
                section["priority"],
                section["tokens"],
                section["items"],
                len(section["dropped_ids"]),
            )
        )
    for item in result["dropped"]:
        identifier = "null" if item["id"] is None else item["id"]
        print("dropped: {}:{}".format(item["section"], identifier))
    print(
        "taint={} sections_untrusted={} nonce={}".format(
            result["taint"], len(result["untrusted_sections"]), result["nonce"]
        )
    )
    print(
        "estimator={} estimator_degraded={}".format(
            result["estimator"], str(bool(result["estimator_degraded"])).lower()
        )
    )


def _dispatch(args: argparse.Namespace, conn, home: Path, db_path: Path) -> None:
    cmd = args.cmd
    if cmd == "init":
        print("initialized {} (schema v{})".format(db_path, migrations.current_version(conn)))
    elif cmd == "migrate":
        version = migrations.migrate(conn)
        print("schema v{}".format(version))
    elif cmd == "db":
        _db(args, conn)
    elif cmd == "breaker":
        _breaker(args, conn)
    elif cmd == "budget":
        _budget(args, conn)
    elif cmd == "consent":
        _consent(args, conn)
    elif cmd == "taint":
        _taint(args, conn)
    elif cmd == "flags":
        _flags(args, conn)
    elif cmd == "freeze":
        _freeze(args, conn)
    elif cmd == "unfreeze":
        _unfreeze(args, conn)
    elif cmd == "safe-mode":
        _safe_mode(args, conn)
    elif cmd == "controls":
        _controls(args, conn)
    elif cmd == "net":
        _net(args, conn)
    elif cmd == "outbound":
        args.exit_code = _outbound(args, conn)
    elif cmd == "dlp":
        args.exit_code = _dlp(args)
    elif cmd == "guardrail":
        args.exit_code = _guardrail(args, conn)
    elif cmd == "doctor":
        _doctor(conn, home, db_path, as_json=getattr(args, "as_json", False))
    elif cmd == "config":
        _config(args, conn, db_path)
    elif cmd == "demo":
        _demo(conn, home, args)
    elif cmd == "fact":
        _fact(args, conn)
    elif cmd == "memory":
        _memory(args, conn, home)
    elif cmd == "keys":
        _keys(args, conn, home)
    elif cmd == "entity":
        _entity(args, conn)
    elif cmd == "task":
        _task(args, conn, home)
    elif cmd == "human":
        _human(args, conn, home)
    elif cmd == "device":
        _device(args, conn, home)
    elif cmd == "brief":
        kind = args.kind or ("evening" if args.evening else "morning")
        record = brief.compose(
            conn, kind, length=args.length, home=home, notify=args.deliver
        )
        if args.as_json:
            _print_json(record)
        else:
            print(record["text"])
    elif cmd == "plan":
        _plan(args, conn, home)
    elif cmd == "act":
        payload = _parse_kv(args.arg)
        run = runtime.propose(
            conn,
            home,
            args.tool,
            payload,
            intent=args.intent,
            idempotency_key=args.idempotency_key,
            taint=args.taint,
        )
        _print_run(run, args.as_json)
    elif cmd == "runs":
        if args.waiting:
            runs = [runtime.display_run(item) for item in timers.waiting_runs(conn)]
        else:
            runs = runtime.stale_runs(conn) if args.stale else runtime.list_runs(conn, limit=args.limit)
            runs = [runtime.display_run(item) for item in runs]
        if args.as_json:
            _print_json(runs)
        else:
            if not runs:
                if args.waiting:
                    print("no waiting runs")
                else:
                    print("no stale runs" if args.stale else "no runs yet")
            for run in runs:
                line = "{}  {:<18} {:<10} risk={:<11} {}".format(
                    run["id"][:8], run["state"], run["tool"], run["risk"], run["intent"]
                )
                if args.stale:
                    line += "  owner={} lease_until={}".format(
                        run.get("lease_owner") or "-", run.get("lease_until") or "-"
                    )
                print(line)
    elif cmd == "run":
        _run_lease_command(args, conn, home)
    elif cmd == "show":
        _show_run(conn, args.run_id, args.as_json)
    elif cmd == "approve":
        standing = None
        if args.standing:
            try:
                standing = json.loads(args.standing)
            except ValueError as exc:
                raise ValidationError("--standing must be a JSON object: {}".format(exc))
            if not isinstance(standing, dict):
                raise ValidationError("--standing must be a JSON object")
        _print_run(
            runtime.approve(
                conn,
                home,
                args.run_id,
                standing=standing,
                scope=args.scope,
                expires_in=getattr(args, "expires_in", None),
                session_id=getattr(args, "session", None),
                note=getattr(args, "note", None),
                on_progress=_progress_printer if getattr(args, "progress", False) else None,
            ),
            args.as_json,
            steps=True,
        )
    elif cmd == "reject":
        _print_run(runtime.reject(conn, args.run_id), args.as_json, steps=True)
    elif cmd == "undo":
        _print_run(runtime.undo_run(conn, home, args.run_id), args.as_json, steps=True)
    elif cmd == "compensate":
        _print_run(
            runtime.compensate_run(
                conn,
                home,
                args.run_id,
                allow_external=args.allow_external,
                allow_recipe=args.allow_recipe,
            ),
            args.as_json,
            steps=True,
        )
    elif cmd == "resume":
        _print_run(
            runtime.resume_run(
                conn, home, args.run_id, session_id=getattr(args, "session", None)
            ),
            args.as_json,
            steps=True,
        )
    elif cmd == "cancel":
        _print_run(runtime.cancel_run(conn, args.run_id), args.as_json, steps=True)
    elif cmd == "ledger":
        _ledger(args, conn, home)
    elif cmd == "receipt":
        _receipt(args, conn)
    elif cmd == "policy":
        _policy(args, conn)
    elif cmd == "signal":
        _signal(args, conn)
    elif cmd == "proactive":
        _proactive(args, conn, home)
    elif cmd == "candidate":
        _candidate(args, conn)
    elif cmd == "commitment":
        _commitment(args, conn, home)
    elif cmd == "feedback":
        result = proactivity.feedback(conn, args.target, args.action)
        _print_json(result) if args.as_json else print(
            "feedback {}: {}".format(result["action"], result["target"][:8])
        )
    elif cmd == "connector":
        _connector(args, conn, home)
    elif cmd == "skill":
        _skill(args, conn, home)
    elif cmd == "metrics":
        _print_json(obs.snapshot(conn))
    elif cmd == "otel":
        _otel(args, conn, home)
    elif cmd == "audit":
        if getattr(args, "verify", False):
            _audit_verify(args, conn)
        elif getattr(args, "audit_cmd", None) == "export":
            _audit_export(args, conn)
        elif getattr(args, "audit_cmd", None) == "sink":
            _audit_sink(args, conn)
        else:
            entries = obs.audit_history(
                conn,
                limit=args.limit,
                since=args.since,
                until=args.until,
                actor=args.actor,
                action=args.action,
            )
            if args.as_json:
                _print_json(entries)
            else:
                for entry in entries:
                    print(
                        "{}  {:<10} {:<22} {}".format(
                            entry["ts"],
                            entry["actor"],
                            entry["action"],
                            policy.field_name(entry["target"])
                            if entry["target"]
                            else "",
                        )
                    )
    elif cmd == "export":
        _export(args, conn)
    elif cmd == "ask":
        _ask(args, conn, home)
    elif cmd == "model":
        _model(args, conn, home)
    elif cmd == "mcp":
        _mcp(args, conn, home)
    elif cmd == "tick":
        result = scheduler.tick(conn, home, job=args.job)
        _tick_result(result, args.as_json)
    elif cmd == "daemon":
        try:
            scheduler.daemon(home, db_path, interval=args.interval, max_ticks=args.max_ticks)
        except KeyboardInterrupt:
            pass
        print("daemon stopped")
    elif cmd == "notifications":
        action = getattr(args, "notifications_cmd", None)
        if action == "send":
            result = notify.deliver(
                conn, args.id, adapter=args.adapter, command=args.command,
                preview=args.preview,
            )
            if args.as_json:
                _print_json(result)
            else:
                print("{}  {}  attempts={}".format(
                    result["id"], result["status"], result["attempts"]))
            args.exit_code = 0 if result["delivered"] or result["status"] == "skipped" else 1
        elif action == "flush":
            result = notify.flush(
                conn, adapter=args.adapter, command=args.command,
                preview=args.preview, limit=args.limit,
            )
            if args.as_json:
                _print_json(result)
            else:
                print("attempted={} delivered={} failed={}".format(
                    result["attempted"], result["delivered"], result["failed"]))
            args.exit_code = 0 if result["failed"] == 0 else 1
        else:
            items = scheduler.list_notifications(conn, limit=args.limit)
            if args.as_json:
                _print_json(items)
            else:
                for item in items:
                    print(
                        "{}  {:<10} {:<10} {}".format(
                            item["ts"], item["status"], item["kind"], item["title"]
                        )
                    )
    elif cmd == "webhook":
        _webhook(args, conn, home)
    elif cmd == "privacy":
        _privacy(args, conn)
    elif cmd == "compliance":
        if args.compliance_cmd == "bundle":
            result = compliance.build_bundle(conn, home, args.out, args.key)
            if args.as_json:
                _print_json(result)
            else:
                print("compliance bundle written to {}".format(result["bundle"]))
        elif args.compliance_cmd == "dsar":
            report = compliance.dsar(
                conn,
                subject_id=args.subject,
                kind=args.kind,
                requested_at=args.requested_at,
                sla_days=args.sla_days,
            )
            if args.as_json:
                _print_json(report)
            else:
                print(
                    "dsar {} {}: status={} overdue={} requested_at={} due_at={} "
                    "completed_at={}".format(
                        report["kind"],
                        report["subject_id"],
                        report["status"],
                        "true" if report["overdue"] else "false",
                        report["requested_at"],
                        report["due_at"],
                        report["completed_at"] or "-",
                    )
                )
            if report["overdue"]:
                args.exit_code = 1
        elif args.compliance_cmd == "retention":
            if args.verify is not None:
                if (
                    args.older_than is not None
                    or args.keep_runs is not None
                    or args.out is not None
                ):
                    raise ValidationError(
                        "--verify cannot be combined with prune options"
                    )
                result = compliance.verify_retention_proof(
                    conn, Path(args.verify).expanduser()
                )
                if args.as_json:
                    _print_json(result)
                else:
                    print(
                        "retention proof OK: removed {} rows, audit {}".format(
                            result["removed_total"], result["audit_id"]
                        )
                    )
            else:
                proof = compliance.run_retention(
                    conn,
                    home,
                    older_than_days=90 if args.older_than is None else args.older_than,
                    keep_recent_runs=200 if args.keep_runs is None else args.keep_runs,
                    out=args.out,
                )
                if args.as_json:
                    _print_json(proof)
                else:
                    path = compliance.retention_proof_path(home, args.out)
                    print(
                        "retention proof written to {} (removed {} rows, audit {})".format(
                            path, proof["removed_total"], proof["audit_id"]
                        )
                    )
        elif args.compliance_cmd == "inventory":
            out = (
                Path(args.out).expanduser()
                if args.out
                else home / "compliance-inventory.json"
            )
            path = compliance.write_inventory(conn, out)
            print("compliance inventory written to {}".format(path))
        else:
            out = (
                Path(args.out).expanduser()
                if args.out
                else home / "compliance-evidence.json"
            )
            path = compliance.write_evidence(conn, home, out)
            print("compliance evidence written to {}".format(path))
    elif cmd == "maintenance":
        if args.maintenance_cmd == "stats":
            data = maintenance.stats(conn)
            _print_json(data) if args.as_json else print(
                json.dumps(data, ensure_ascii=False, sort_keys=True, indent=2)
            )
        else:
            removed = maintenance.prune(
                conn,
                older_than_days=args.older_than,
                keep_recent_runs=args.keep_runs,
                vacuum=args.vacuum,
            )
            _print_json(removed) if args.as_json else print(
                "pruned: {}".format(json.dumps(removed, sort_keys=True))
            )
    elif cmd == "scheduler":
        items = scheduler.list_scheduler_runs(conn, limit=args.limit)
        if args.as_json:
            _print_json(items)
        else:
            for item in items:
                print(
                    "{}  {:<12} {:<10} {}".format(
                        item["started_at"], item["job"], item["status"], item["scheduled_for"]
                    )
                )
    elif cmd == "bench":
        _bench(args)
    elif cmd == "profile":
        _profile(args)
    elif cmd == "redteam":
        _redteam(args)
    elif cmd == "backup":
        path = backup.create_backup(
            conn,
            home,
            Path(args.out).expanduser() if args.out else None,
            passphrase=_backup_passphrase(args),
        )
        if args.as_json:
            _print_json({"path": str(path)})
        else:
            print("backup written to {}".format(path))
    elif cmd == "restore":
        path = Path(args.path).expanduser()
        if args.verify:
            info = backup.verify_backup(
                path, home=home, passphrase=_backup_passphrase(args), conn=conn
            )
            _print_json(info) if args.as_json else print(
                "backup OK: {} ({} fact(s), schema v{})".format(
                    info["created_at"], info["counts"].get("facts", 0), info["schema_version"]
                )
            )
        else:
            counts = backup.restore_backup(
                conn,
                path,
                replace=args.replace,
                home=home,
                verify_signature=not args.trust,
                passphrase=_backup_passphrase(args),
            )
            _print_json(counts) if args.as_json else print(
                "restored: {}".format(json.dumps(counts, sort_keys=True))
            )
    elif cmd == "secret":
        _secret(args, conn, home)
    elif cmd == "sync":
        _sync(args, conn, home)
    elif cmd == "relay":
        if args.relay_cmd == "devices":
            _relay_devices(args, home)
        elif args.relay_cmd == "status":
            _relay_status(args, home)
        elif args.relay_cmd == "gc":
            _relay_gc(args, home)
        else:
            _relay(args, home)
    elif cmd == "ui":
        _ui(args, home, db_path)
    elif cmd == "serve":
        _serve(args, home, db_path)
    else:
        raise ValueError("unknown command: {}".format(cmd))


def _actor() -> str:
    """Who a graph mutation is recorded as; the OS user unless overridden."""
    return os.environ.get("DAYTHREAD_ACTOR") or getpass.getuser() or "user"


def _entity(args: argparse.Namespace, conn) -> None:
    if args.entity_cmd == "list":
        sql, params = "SELECT * FROM entities", ()
        if args.type:
            sql += " WHERE type = ?"
            params = (args.type,)
        rows = [
            dict(row)
            for row in conn.execute(sql + " ORDER BY type, canonical_name, id", params)
        ]
        if args.as_json:
            _print_json(rows)
        else:
            for row in rows:
                husk = " -> {}".format(row["merged_into"]) if row["merged_into"] else ""
                print("{id}  {type:<8} {name}{husk}".format(
                    id=row["id"][:12], type=row["type"],
                    name=row["canonical_name"], husk=husk))
    elif args.entity_cmd == "show":
        entity = entities._entity_ref(conn, args.entity, allow_merged=True)
        payload = {
            "entity": entity,
            "aliases": entities.list_aliases(conn, entity["id"]),
            "history": entities.history(conn, entity["id"]),
        }
        if args.as_json:
            _print_json(payload)
        else:
            print("{}  {:<8} {}{}".format(
                entity["id"][:12], entity["type"], entity["canonical_name"],
                "  -> {}".format(entity["merged_into"]) if entity["merged_into"] else ""))
            for alias in payload["aliases"]:
                print("  alias {!r} (source={}, confidence={})".format(
                    alias["alias"], alias["source"], alias["confidence"]))
            for record in payload["history"]:
                line = "  merge {} {} -> {} by {} on {}: facts={} aliases={}".format(
                    record["id"][:12], record["from_entity"][:12],
                    record["to_entity"][:12], record["actor"], record["merged_at"],
                    record["facts_moved"], record["aliases_moved"])
                if record["split"]:
                    line += "  split on {}".format(record["split"]["split_at"])
                print(line)
    elif args.entity_cmd == "merge":
        result = entities.merge(
            conn, args.from_entity, args.to_entity,
            actor=_actor(), reason=args.reason, consent=args.consent,
            dry_run=args.entity_dry_run,
        )
        if args.as_json:
            _print_json(result)
        elif result.get("dry_run"):
            print("would merge {} into {}: facts={} aliases={} install={}".format(
                result["from_entity"][:12], result["to_entity"][:12],
                result["facts"], result["aliases"], result["alias_installed"]))
        else:
            print("merged {} into {}: {} fact(s), {} alias(es), spelling {}  [{}]".format(
                result["from_entity"][:12], result["to_entity"][:12],
                len(result["facts_moved"]), len(result["aliases_moved"]),
                result["alias_installed"] or "kept", result["id"][:12]))
    elif args.entity_cmd == "split":
        result = entities.split(
            conn, args.merge_id, actor=_actor(), dry_run=args.entity_dry_run
        )
        if args.as_json:
            _print_json(result)
        elif result.get("dry_run"):
            print("would split {}: restore {} fact(s) {} alias(es), keep {} / {}".format(
                result["merge_id"][:12], len(result["restored_facts"]),
                len(result["restored_aliases"]), len(result["kept_facts"]),
                len(result["kept_aliases"])))
        else:
            print("split {}: restored {} fact(s) {} alias(es); kept {} fact(s) {} alias(es)".format(
                result["merge_id"][:12], len(result["restored_facts"]),
                len(result["restored_aliases"]), len(result["kept_facts"]),
                len(result["kept_aliases"])))
    elif args.entity_cmd == "alias":
        if args.entity_alias_cmd == "add":
            row = entities.add_alias(
                conn, entities._entity_ref(conn, args.entity)["id"], args.alias,
                source=args.source, confidence=args.confidence, commit=False,
            )
            obs.audit(
                conn, "entity.alias_added", actor=_actor(), target=row["entity_id"],
                detail={"alias": row["alias"], "source": row["source"]}, commit=False,
            )
            append_event(
                conn, source="entity", kind="entity.alias_added",
                payload={"alias": row["alias"], "entity_id": row["entity_id"],
                         "source": row["source"]},
                commit=False,
            )
            conn.commit()
            if args.as_json:
                _print_json(row)
            else:
                print("alias {!r} -> {}".format(row["alias"], row["entity_id"][:12]))
        else:
            normalized = entities.normalize_alias(args.alias)
            row = conn.execute(
                "SELECT * FROM entity_aliases WHERE alias = ?", (normalized,)
            ).fetchone()
            if row is None:
                raise ValueError("unknown alias {!r}".format(normalized))
            entity_id = row["entity_id"]
            conn.execute(
                "DELETE FROM entity_aliases WHERE alias = ? AND entity_id = ?",
                (normalized, entity_id),
            )
            obs.audit(
                conn, "entity.alias_removed", actor=_actor(), target=entity_id,
                detail={"alias": normalized}, commit=False,
            )
            append_event(
                conn, source="entity", kind="entity.alias_removed",
                payload={"alias": normalized, "entity_id": entity_id}, commit=False,
            )
            conn.commit()
            if args.as_json:
                _print_json({"alias": normalized, "removed": True})
            else:
                print("removed alias {!r}".format(normalized))


def _memory_key(args: argparse.Namespace, conn, home) -> None:
    ring = sensitivity.SensitiveKeyRing(conn, home)
    if args.key_cmd == "rotate":
        sensitivity_name = args.sensitivity
        from_version = ring.active_version(sensitivity_name)
        to_version = ring.rotate(sensitivity_name)
        payload = {
            "sensitivity": sensitivity_name,
            "from_version": from_version,
            "to_version": to_version,
        }
        if args.as_json:
            _print_json(payload)
        elif from_version is None:
            print("created {} key v{}".format(sensitivity_name, to_version))
        else:
            print("rotated {} key v{} -> v{}".format(sensitivity_name, from_version, to_version))
        return
    if args.key_cmd != "status":  # pragma: no cover - the parser pins it
        raise ValidationError("unknown memory key command: {}".format(args.key_cmd))
    payload = {"sensitivities": {}}
    for item in sensitivity.SENSITIVITIES:
        versions = ring.versions(item)
        if versions:
            payload["sensitivities"][item] = {
                "active_version": ring.active_version(item),
                "versions": versions,
            }
    if args.as_json:
        _print_json(payload)
        return
    if not payload["sensitivities"]:
        print("no sensitivity keys")
        return
    for item, data in payload["sensitivities"].items():
        for row in data["versions"]:
            state = "active" if row["active"] else "retired"
            print("{} v{} {}".format(item, row["version"], state))


def _keys(args: argparse.Namespace, conn, home) -> None:
    if args.keys_cmd == "status":
        versions = {}
        for item in sensitivity.SENSITIVITIES:
            rows = conn.execute(
                "SELECT version, created_at, retired_at FROM sensitive_keys "
                "WHERE sensitivity = ? ORDER BY version",
                (item,),
            ).fetchall()
            entries = [
                {
                    "version": int(row["version"]),
                    "created_at": row["created_at"],
                    "retired_at": row["retired_at"],
                    "active": row["retired_at"] is None,
                }
                for row in rows
            ]
            active = next(
                (entry["version"] for entry in reversed(entries) if entry["active"]),
                None,
            )
            versions[item] = {"active_version": active, "versions": entries}
        payload = {"root_key": crypto.inspect_root_key(home), "versions": versions}
        if args.as_json:
            _print_json(payload)
            return
        root = payload["root_key"]
        print("root key:    {} ({})".format(root["storage"], root["mechanism"]))
        print(
            "home key id: {}  fallback file: {}".format(
                root["home_key_id"], "yes" if root["fallback_file_present"] else "no"
            )
        )
        for item, data in versions.items():
            print(
                "{}: active v{} ({} version(s))".format(
                    item, data["active_version"], len(data["versions"])
                )
            )
        return
    if args.keys_cmd != "storage":  # pragma: no cover - the parser pins it
        raise ValidationError("unknown keys command: {}".format(args.keys_cmd))
    report = crypto.switch_root_key_storage(
        home, args.to, conn, remove_source=args.remove_source
    )
    if args.as_json:
        _print_json(report)
        return
    print(
        "root key moved from {} to {} ({}), readback verified{}".format(
            report["from"],
            report["to"],
            report["mechanism"],
            "; source removed" if report["remove_source"] else "",
        )
    )


def _memory(args: argparse.Namespace, conn, home) -> None:
    if args.memory_cmd == "key":
        _memory_key(args, conn, home)
        return
    if args.memory_cmd != "reindex":  # pragma: no cover - the parser pins it
        raise ValidationError("unknown memory command: {}".format(args.memory_cmd))
    progress = None
    if not args.as_json:

        def progress(state):
            print(
                "batch {batches}: processed {processed} · stored {stored}"
                " · unchanged {unchanged} · skipped {skipped}"
                " · bad {bad_vectors}".format(**state),
                file=sys.stderr,
            )

    report = reindex.reindex(
        conn,
        model=args.model,
        batch_size=args.batch,
        limit=args.limit,
        restart=args.restart,
        progress=progress,
    )
    if args.as_json:
        _print_json(report)
        return
    print(
        "reindex {model} · dim {dim} · processed {processed} · stored {stored}"
        " · unchanged {unchanged} · skipped {skipped}"
        " · bad_vectors {bad_vectors}".format(**report)
    )
    if report["done"]:
        print(
            "done: {embeddings} vector(s) for {model}".format(
                embeddings=report["embeddings"], model=report["model"]
            )
        )
    else:
        print(
            "partial: {embeddings} vector(s) for {model}; rerun to resume from {cursor}".format(
                embeddings=report["embeddings"],
                model=report["model"],
                cursor=(report["cursor"] or "the start")[:8],
            )
        )


def _fact(args: argparse.Namespace, conn) -> None:
    if args.fact_cmd == "add":
        tags = [tag.strip() for tag in args.tags.split(",") if tag.strip()]
        fact = memory.add_fact(
            conn,
            subject_type=args.type,
            subject_id=args.subject,
            predicate=args.predicate,
            value=args.value,
            confidence=args.confidence,
            source=args.source,
            tags=tags,
            importance=args.importance,
            pinned=args.pin,
            decay_exempt=args.decay_exempt,
        )
        if args.as_json:
            _print_json(fact)
        else:
            print(
                "remembered {} · {} · {}  ({})".format(
                    fact["subject_id"], fact["predicate"], fact["object"], fact["id"][:8]
                )
            )
    elif args.fact_cmd == "list":
        facts = memory.list_facts(
            conn,
            subject_type=args.type,
            subject_id=args.subject,
            include_sensitive=args.include_sensitive,
            include_archived=args.include_archived,
        )
        if args.as_json:
            _print_json(facts)
        else:
            _print_facts(facts)
    elif args.fact_cmd == "show":
        fact = memory.get_fact(conn, args.id)
        if args.as_json:
            _print_json(fact)
        else:
            _print_facts([fact])
    elif args.fact_cmd == "why":
        record = evidence.explain(conn, args.id)
        if args.as_json:
            _print_json(record)
        else:
            _print_fact_why(record)
    elif args.fact_cmd == "rm":
        fact = memory.delete_fact(conn, args.id)
        if args.as_json:
            _print_json(fact)
        else:
            print("deleted {} (tombstoned)".format(fact["id"][:8]))
    elif args.fact_cmd == "search":
        payload = memory.hybrid_search(
            conn,
            args.query,
            limit=args.limit,
            include_sensitive=args.include_sensitive,
            include_archived=args.include_archived,
            explain=args.explain,
        )
        if args.explain:
            _print_json(payload) if args.as_json else _print_search_explain(payload)
        elif args.as_json:
            _print_json(payload["results"])
        else:
            _print_facts(payload["results"])
    elif args.fact_cmd == "edit":
        tags = None
        if args.tags is not None:
            tags = [tag.strip() for tag in args.tags.split(",") if tag.strip()]
        fact = memory.edit_fact(
            conn,
            args.id,
            value=args.value,
            confidence=args.confidence,
            tags=tags,
            sensitivity=args.sensitivity,
        )
        _print_json(fact) if args.as_json else _print_facts([fact])
    elif args.fact_cmd == "extract":
        candidates = memory.extract_facts(args.text)
        if args.apply:
            facts = memory.apply_extracted(conn, candidates)
            if args.as_json:
                _print_json(facts)
            else:
                _print_facts(facts)
        else:
            if args.as_json:
                _print_json(candidates)
            else:
                if not candidates:
                    print("no facts found")
                for candidate in candidates:
                    print(
                        "{:<9} {} · {} · {}  ({:.2f})".format(
                            candidate["subject_type"],
                            candidate["subject_id"],
                            candidate["predicate"],
                            candidate["value"],
                            candidate["confidence"],
                        )
                    )
    elif args.fact_cmd == "candidates":
        rows = extraction.list_candidates(
            conn, status=args.status, limit=args.limit
        )
        _print_json(rows) if args.as_json else _print_candidates(rows)
    elif args.fact_cmd == "accept":
        fact = extraction.accept(conn, args.id, reviewed_by=_actor())
        _print_json(fact) if args.as_json else _print_facts([fact])
    elif args.fact_cmd == "reject":
        row = extraction.reject(
            conn, args.id, reviewed_by=_actor(), reason=args.reason
        )
        _print_json(row) if args.as_json else print(
            "rejected {} · {} · {}".format(
                row["id"][:8],
                row["payload"].get("subject_id", "?"),
                row["payload"].get("predicate", "?"),
            )
        )
    elif args.fact_cmd == "history":
        entries = memory.history(conn, args.id)
        if args.as_json:
            _print_json(entries)
        else:
            for entry in entries:
                print(
                    "{}  {}  {}".format(
                        entry.get("recorded_at") or entry["ts"], entry["ts"], entry["action"]
                    )
                )
    elif args.fact_cmd == "as-of":
        facts = memory.as_of(
            conn,
            args.timestamp,
            timeline=args.timeline,
            include_sensitive=args.include_sensitive,
            include_deleted=args.include_deleted,
            include_superseded=args.include_superseded,
            include_archived=args.include_archived,
        )
        if args.as_json:
            _print_json(facts)
        else:
            _print_facts(facts)
            incomplete = [fact["id"] for fact in facts if fact.get("history_incomplete")]
            if incomplete:
                print(
                    "warning: history incomplete for {} fact(s); current row used: {}".format(
                        len(incomplete), ", ".join(item[:8] for item in incomplete)
                    ),
                    file=sys.stderr,
                )
    elif args.fact_cmd == "pin":
        fact = memory.pin_fact(conn, args.id, pinned=True)
        _print_json(fact) if args.as_json else print(
            "pinned {} · {}.{}".format(fact["id"][:8], fact["subject_id"], fact["predicate"])
        )
    elif args.fact_cmd == "unpin":
        fact = memory.pin_fact(conn, args.id, pinned=False)
        _print_json(fact) if args.as_json else print(
            "unpinned {} · {}.{}".format(fact["id"][:8], fact["subject_id"], fact["predicate"])
        )
    elif args.fact_cmd == "archive":
        fact = memory.archive_fact(conn, args.id, reason=args.reason or "manual")
        _print_json(fact) if args.as_json else print(
            "archived {} (restore with `dt fact restore {}`)".format(
                fact["id"][:8], fact["id"]
            )
        )
    elif args.fact_cmd == "restore":
        fact = memory.restore_fact(conn, args.id)
        _print_json(fact) if args.as_json else print(
            "restored {} · {}.{}".format(fact["id"][:8], fact["subject_id"], fact["predicate"])
        )
    elif args.fact_cmd == "importance":
        fact = memory.set_importance(conn, args.id, args.value)
        _print_json(fact) if args.as_json else print(
            "importance {:.2f} · {} · score {:.3f}".format(
                fact["importance"], fact["id"][:8], fact["score"]
            )
        )
    elif args.fact_cmd == "explain-score":
        explanation = memory.explain_score(
            conn, args.id, half_life_days=args.half_life
        )
        if args.as_json:
            _print_json(explanation)
        else:
            factor = explanation["decay_factor"]
            print(
                "score {:.3f} = base {:.3f} × decay {} × importance {:.3f}".format(
                    explanation["score"],
                    explanation["base"],
                    "unknown" if factor is None else "{:.3f}".format(factor),
                    explanation["importance"],
                )
            )
            age = explanation["age_days"]
            print(
                "age {} · half-life {:.1f}d{}".format(
                    "unknown" if age is None else "{:.2f}d".format(age),
                    explanation["half_life_days"],
                    " · {}".format(explanation["exclusion_reason"])
                    if explanation["excluded_from_decay"]
                    else "",
                )
            )
    elif args.fact_cmd == "decay":
        count = memory.decay(conn, half_life_days=args.half_life)
        if args.as_json:
            _print_json({"decayed": count})
        else:
            print("decayed {} fact(s)".format(count))
    elif args.fact_cmd == "archive-stale":
        count = memory.archive_stale(
            conn,
            score_threshold=args.threshold,
            min_age_days=args.min_age_days,
        )
        if args.as_json:
            _print_json({"archived": count})
        else:
            print("archived {} stale fact(s)".format(count))
    elif args.fact_cmd == "conflicts":
        clusters = memory.list_conflict_clusters(
            conn,
            include_sensitive=args.include_sensitive,
            include_resolved=args.include_resolved,
        )
        if args.subject:
            clusters = [
                cluster
                for cluster in clusters
                if cluster["subject_id"] == args.subject
            ]
        if args.as_json:
            _print_json(clusters)
        else:
            if not clusters:
                print("no conflict clusters")
            for cluster in clusters:
                flags = []
                if cluster["restricted"]:
                    flags.append("sensitive")
                if cluster["status"] != "open":
                    flags.append(cluster["status"])
                suffix = " [{}]".format(", ".join(flags)) if flags else ""
                print(
                    "{} · {} · {}  ({} variants){}".format(
                        cluster["subject_type"],
                        cluster["subject_id"],
                        cluster["predicate"],
                        len(cluster["variants"]),
                        suffix,
                    )
                )
                for line in cluster.get("diff") or []:
                    print("  {}".format(line))
                for suggestion in cluster.get("suggestions") or []:
                    print(
                        "  suggested {}: {}".format(
                            suggestion["mode"], suggestion.get("label", "")
                        )
                    )
    elif args.fact_cmd == "resolve":
        if args.keep is not None:
            mode = "keep"
        elif args.merge is not None:
            mode = "merge"
        else:
            mode = "time_range"
        result = memory.resolve_conflict(
            conn,
            args.cluster,
            mode,
            fact_id=args.keep,
            value=args.merge,
            reason=args.reason,
            include_sensitive=args.include_sensitive,
        )
        if args.as_json:
            _print_json(result)
        else:
            print(
                "resolved {} · {} · {} variant(s)".format(
                    result["id"][:8], result["resolution"]["mode"], len(result["member_ids"])
                )
            )
    elif args.fact_cmd == "import":
        if args.import_path and args.path:
            raise ValidationError("pass either a positional path or --path, not both")
        target = args.import_path or args.path
        if not target:
            raise ValidationError("fact import needs a path")
        path = Path(target).expanduser()
        if not path.exists():
            raise ValidationError("import path does not exist: {}".format(target))
        fmt = args.format
        if fmt is None:
            fmt = "json" if path.suffix.lower() == ".json" else "markdown"
        if fmt == "md":
            fmt = "markdown"
        if fmt in ("markdown", "md"):
            result = memory_import.import_markdown(
                conn,
                str(path),
                vault_name=args.vault_name,
                dry_run=args.dry_run,
                strict=args.strict,
                trusted=args.trusted,
            )
            if args.as_json:
                _print_json(result)
            else:
                counts = result["counts"]
                print(
                    "{} {} new, {} updated, {} skipped, {} conflict(s) from {} file(s)".format(
                        "would import" if result["dry_run"] else "imported",
                        counts["new"],
                        counts["updated"],
                        counts["skipped"],
                        counts["conflicts"],
                        counts["files"],
                    )
                )
                for warning in result["warnings"]:
                    if warning.get("target"):
                        print(
                            "warning: {}:{} missing link {}".format(
                                warning["path"],
                                warning["line"] or "?",
                                warning["target"],
                            )
                        )
                    else:
                        print(
                            "warning: {}:{} {}".format(
                                warning["path"],
                                warning["line"] or "?",
                                warning.get("warning", "skipped"),
                            )
                        )
                for error in result["errors"]:
                    print(
                        "error: {}: {}".format(error["path"], error["error"]),
                        file=sys.stderr,
                    )
        else:
            if not path.is_file():
                raise ValidationError("JSON import needs a file: {}".format(target))
            data = json.loads(path.read_text(encoding="utf-8"))
            count = memory.import_json(conn, data, dry_run=args.dry_run)
            if args.as_json:
                _print_json({"imported": count, "dry_run": bool(args.dry_run)})
            else:
                print(
                    "{} {} fact(s)".format(
                        "would import" if args.dry_run else "imported", count
                    )
                )


def _device(args: argparse.Namespace, conn, home: Path) -> None:
    """`dt device` reads and writes one identity; `dt sync devices` is separate."""
    if args.device_cmd == "init":
        device = identity.init_identity(
            conn, home, name=args.name, platform=args.platform
        )
        if args.as_json:
            _print_json(device)
            return
        print("device {} {}".format(device["device_id"], device["status"]))
        print(
            "fingerprint: {}  platform: {}  key: {}".format(
                device["fingerprint"], device["platform"], device["key_storage"]
            )
        )
        return
    if args.device_cmd == "list":
        devices = identity.list_devices(conn)
        if args.as_json:
            _print_json(devices)
            return
        if not devices:
            print("no devices")
            return
        for device in devices:
            print(
                "{}  {:<8} {:<16} {:<8} fp={}".format(
                    device["device_id"],
                    device["status"],
                    device["name"][:16],
                    device["platform"],
                    device["fingerprint"],
                )
            )
        return
    if args.device_cmd == "show":
        device = identity.get_device(conn, args.device_id)
        if args.as_json:
            _print_json(device)
            return
        print("{}  {}  {}".format(device["device_id"], device["status"], device["name"]))
        print("platform: {}  key_version: {}  key_storage: {}".format(
            device["platform"], device["key_version"], device["key_storage"]
        ))
        print("fingerprint: {}".format(device["fingerprint"]))
        print("paired_at: {}  last_seen: {}  revoked_at: {}".format(
            device.get("paired_at") or "-",
            device.get("last_seen") or "-",
            device.get("revoked_at") or "-",
        ))
        return
    if args.device_cmd == "pair":
        if args.pair_cmd == "request":
            result = identity.request_pairing(conn, home)
            if args.as_json:
                _print_json(result)
                return
            print("pairing code: {}".format(result["code"]))
            print("expires_at: {}  request_id: {}".format(
                result["expires_at"], result["request_id"]
            ))
            return
        if args.pair_cmd == "approve":
            result = identity.approve_pairing(conn, home, args.code)
            if args.as_json:
                _print_json(result)
                return
            print("pairing token: {}".format(result["token"]))
            print("device {} trusted  expires_at: {}".format(
                result["device"]["device_id"], result["expires_at"]
            ))
            return
        result = identity.accept_pairing(conn, home, args.token)
        if args.as_json:
            _print_json(result)
            return
        print("device {} trusted  request_id: {}".format(
            result["device"]["device_id"], result["request_id"]
        ))
        return
    if args.device_cmd == "trust":
        identity.trust_device(conn, args.device_id)
        print("device {} trusted".format(args.device_id))
        return
    if args.device_cmd == "revoke":
        identity.revoke_device(conn, args.device_id)
        print("device {} revoked".format(args.device_id))
        return
    identity.forget_device(conn, home, args.device_id)
    print("device {} forgotten".format(args.device_id))


def _human(args: argparse.Namespace, conn, home: Path) -> None:
    if args.human_cmd == "list":
        tasks = [
            human.describe(task)
            for task in human.list_tasks(
                conn, status=args.status, limit=args.limit
            )
        ]
        if args.as_json:
            _print_json(tasks)
            return
        if not tasks:
            print("no human tasks")
            return
        for task in tasks:
            print(
                "{}  {:<10} expires={}  {:<8} {}".format(
                    task["id"][:8],
                    task["status"],
                    task.get("expires_at") or "-",
                    task.get("assignee") or "-",
                    (task.get("prompt") or "")[:60],
                )
            )
        return
    if args.human_cmd == "show":
        task = human.get(conn, args.task_id)
        if args.as_json:
            _print_json(task)
            return
        print("{}  {}  run={}  step={}".format(
            task["id"], task["status"], task["run_id"], task["step_id"]
        ))
        print("prompt: {}".format(task["prompt"]))
        print("assignee: {}  expires: {}".format(
            task.get("assignee") or "-", task.get("expires_at") or "-"
        ))
        print("schema: {}".format(json.dumps(task.get("schema") or {}, sort_keys=True)))
        if task["status"] == human.ANSWERED:
            print("response: {}".format(
                json.dumps(task.get("response") or {}, sort_keys=True)
            ))
        return
    raw = args.response
    if args.response_file:
        text = sys.stdin.read() if args.response_file == "-" else Path(args.response_file).read_text(encoding="utf-8")
        raw = text
    if raw is None:
        raise ValidationError(
            "answer needs --response JSON or --response-file PATH"
        )
    try:
        response = json.loads(raw)
    except ValueError:
        raise ValidationError("--response must be a JSON object")
    task = human.answer(conn, args.task_id, response, actor=args.actor)
    woken = [] if args.no_run else timers.wake_due(conn, home)
    state = runtime.get_run(conn, task["run_id"])["state"]
    payload = {"task": task, "run_state": state, "woken": woken}
    if args.as_json:
        _print_json(payload)
        return
    print("{}  answered  run={}  state={}".format(
        task["id"][:8], task["run_id"][:8], state
    ))
    if args.no_run:
        print("next: dt tick  (or `dt run wake {}`)".format(task["run_id"]))


def _task(args: argparse.Namespace, conn, home: Path) -> None:
    if args.task_cmd == "list":
        rows = conn.execute(
            "SELECT * FROM tasks ORDER BY status, due"
        ).fetchall()
        tasks = [dict(row) for row in rows]
        if args.as_json:
            _print_json(tasks)
        else:
            if not tasks:
                print("no tasks")
            for task in tasks:
                due = " (due {})".format(task["due"]) if task["due"] else ""
                print("[{}] {}  {}{}".format(task["status"], task["id"][:8], task["title"], due))
    elif args.task_cmd == "done":
        run = runtime.propose(
            conn, home, "task.done", {"id": args.id}, intent="complete task {}".format(args.id[:8])
        )
        _print_run(run, args.as_json)
    elif args.task_cmd == "create":
        run = runtime.propose(
            conn,
            home,
            "task.create",
            {"title": args.title, "due": args.due},
            intent="create task",
        )
        _print_run(run, args.as_json)
    elif args.task_cmd == "update":
        payload = {"id": args.id}
        if args.title is not None:
            payload["title"] = args.title
        if args.status is not None:
            payload["status"] = args.status
        if args.due is not None:
            payload["due"] = args.due
        run = runtime.propose(conn, home, "task.update", payload, intent="update task")
        _print_run(run, args.as_json)


def _plan(args: argparse.Namespace, conn, home: Path) -> None:
    on_failure = getattr(args, "on_failure", None)
    allow_irreversible = bool(getattr(args, "allow_irreversible", False))
    if args.file:
        data = json.loads(Path(args.file).expanduser().read_text(encoding="utf-8"))
        document = planner.from_document(data, allow_irreversible=allow_irreversible)
        steps = document["steps"]
        on_failure = on_failure or document["on_failure"]
        intent = None
    elif args.intent:
        steps = planner.from_intent(args.intent)
        intent = args.intent
    else:
        raise ValueError("plan needs an intent or --file")

    if args.execute:
        run = runtime.propose_plan(
            conn,
            home,
            steps,
            intent=intent,
            idempotency_key=args.idempotency_key,
            taint=args.taint,
            on_failure=on_failure,
            allow_irreversible=allow_irreversible,
        )
        _print_run(run, args.as_json, steps=True)
        return
    preview = planner.preview(
        conn, steps, on_failure=on_failure, allow_irreversible=allow_irreversible
    )
    if args.as_json:
        _print_json(preview)
        return
    print(
        "plan: {} step(s)  risk={}  approval={}  denied={}".format(
            len(preview["steps"]),
            preview["risk"],
            preview["requires_approval"],
            preview["denied"],
        )
    )
    print(
        "  on_failure={}  irreversible={}".format(
            preview["on_failure"],
            ",".join(preview["irreversible_steps"]) or "-",
        )
    )
    for item in preview["steps"]:
        deps = ",".join(item["depends_on"]) or "-"
        extras = _step_extras(item)
        print(
            "  {:<4} {:<18} {:<12} {:<6} deps={}{}".format(
                item["id"], item["tool"], item["risk"], item["decision"], deps, extras
            )
        )


def _ledger(args: argparse.Namespace, conn, home: Path) -> None:
    # Refuse unknown run ids before printing anything: an empty step list
    # otherwise "verifies" cleanly and reports a misleading ledger OK.
    runtime.get_run(conn, args.run_id)
    anchor_file = (
        Path(args.anchor_file).expanduser()
        if args.anchor_file
        else anchor_path(home)
    )
    if args.anchor:
        try:
            anchor = write_anchor(anchor_file, conn, run_ids=[args.run_id])
        except LedgerProofError as exc:
            raise ValueError(str(exc))
        if args.as_json:
            _print_json(
                {
                    "anchor_file": str(anchor_file),
                    "format": anchor["format"],
                    "checkpoints": len(anchor["checkpoints"]),
                }
            )
            return
        print(
            "anchor {}: {} checkpoint(s), {}".format(
                anchor_file, len(anchor["checkpoints"]), anchor["format"]
            )
        )
        return
    if args.verify and args.proof:
        _verify_ledger_proof(args, conn, anchor_file)
        return
    if args.proof and not args.verify:
        _export_ledger_proof(args, conn)
        return
    steps = get_steps(conn, args.run_id)
    if args.checkpoint:
        try:
            created = checkpoint_run(
                conn, args.run_id, every=args.checkpoint_every, final=True
            )
        except LedgerProofError as exc:
            raise ValueError(str(exc))
        if args.as_json:
            _print_json({"run_id": args.run_id, "created": created})
        elif not created:
            print("ledger {}: no new steps to checkpoint".format(args.run_id))
        else:
            for checkpoint in created:
                print(
                    "checkpoint {} seq {}-{} root {} {}".format(
                        checkpoint["id"],
                        checkpoint["start_seq"],
                        checkpoint["end_seq"],
                        checkpoint["root_hash"][:16],
                        "signed" if checkpoint["signature"] else "unsigned",
                    )
                )
        if not args.verify:
            return
    if args.verify and not steps:
        # An empty chain is vacuously consistent: exit 0 without claiming OK.
        if args.as_json:
            _print_json(
                {
                    "run_id": args.run_id,
                    "ok": True,
                    "errors": [],
                    "first_bad": None,
                    "checkpoints": [],
                    "steps": steps,
                }
            )
            return
        print("no steps for run {}".format(args.run_id))
        return
    verify_errors = []
    verify_failed = False
    if args.verify:
        detailed = verify_run_detailed(conn, args.run_id)
        ok = detailed["ok"]
        errors = detailed["errors"]
        checkpoints = list_checkpoints(conn, args.run_id)
        if args.as_json:
            _print_json(
                {
                    "run_id": args.run_id,
                    "ok": ok,
                    "errors": errors,
                    "first_bad": detailed["first_bad"],
                    "checkpoints": checkpoints,
                    "steps": steps,
                }
            )
            if not ok:
                raise ValueError(
                    "ledger verification failed: {}".format(
                        "; ".join(errors[:3]) or "unknown error"
                    )
                )
            return
        print("ledger {}: {}".format("OK" if ok else "TAMPERED", args.run_id))
        for error in errors:
            print("  - {}".format(error))
        first_bad = detailed["first_bad"]
        if first_bad:
            print(
                "first bad step: seq {} ({}: expected {}, actual {})".format(
                    first_bad["seq"],
                    first_bad["kind"],
                    first_bad["expected"],
                    first_bad["actual"],
                )
            )
        if checkpoints:
            latest = checkpoints[-1]
            print(
                "checkpoints: {} (latest seq {}-{} root {} {})".format(
                    len(checkpoints),
                    latest["start_seq"],
                    latest["end_seq"],
                    latest["root_hash"][:16],
                    "signed" if latest["signature"] else "unsigned",
                )
            )
        else:
            print("checkpoints: none (linear chain only)")
        print("")
        verify_errors = errors
        verify_failed = not ok
    if args.as_json:
        _print_json(steps)
        return
    if not steps:
        print("no steps for run {}".format(args.run_id))
    for step in steps:
        print(
            "{:>3}  {:<18} {:<12} {}".format(
                step["seq"],
                step["kind"],
                step["hash"][:12],
                json.dumps(step["payload"], ensure_ascii=False, sort_keys=True),
            )
        )
    if verify_failed:
        raise ValueError(
            "ledger verification failed: {}".format(
                "; ".join(verify_errors[:3]) or "unknown error"
            )
        )


def _export_ledger_proof(args: argparse.Namespace, conn) -> None:
    try:
        seq = int(args.proof)
    except (TypeError, ValueError):
        raise ValueError(
            "ledger --proof needs a step number; --verify PATH verifies a proof file"
        )
    try:
        proof = build_proof(conn, args.run_id, seq, key=resolve_ledger_key())
    except LedgerProofError as exc:
        raise ValueError(str(exc))
    text = json.dumps(proof, sort_keys=True, indent=2) + "\n"
    if args.out:
        target = Path(args.out).expanduser()
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")
        except OSError as exc:
            raise ValueError("cannot write proof: {}".format(exc))
        if args.as_json:
            _print_json({"proof": proof, "out": str(target)})
        else:
            print(
                "proof for run {} step {} -> {}".format(args.run_id, seq, target)
            )
        return
    if args.as_json:
        _print_json(proof)
        return
    print(text, end="")


def _verify_ledger_proof(args: argparse.Namespace, conn, anchor_file: Path) -> None:
    path = Path(args.proof).expanduser()
    try:
        proof = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ValueError("proof file not found: {}".format(path))
    except OSError as exc:
        raise ValueError("cannot read proof file {}: {}".format(path, exc))
    except ValueError as exc:
        raise ValueError(
            "proof file {} is not valid JSON: {}".format(path, exc)
        )
    anchor = None
    if anchor_file.exists():
        try:
            anchor = load_anchor(anchor_file)
        except LedgerProofError as exc:
            raise ValueError(str(exc))
    result = verify_proof(proof, conn=conn, anchor=anchor, key=resolve_ledger_key())
    if isinstance(proof, dict) and proof.get("run_id") != args.run_id:
        result["ok"] = False
        result["errors"].append(
            "proof is for run {}, not {}".format(proof.get("run_id"), args.run_id)
        )
    if args.as_json:
        _print_json(result)
        if not result["ok"]:
            raise ValueError(
                "proof verification failed: {}".format(
                    "; ".join(result["errors"][:3]) or "unknown error"
                )
            )
        return
    print(
        "proof {} step {}: {} ({})".format(
            args.run_id,
            result["seq"],
            "OK" if result["ok"] else "FAILED",
            result["anchored"],
        )
    )
    for error in result["errors"]:
        print("  - {}".format(error))
    if not result["ok"]:
        raise ValueError(
            "proof verification failed: {}".format(
                "; ".join(result["errors"][:3]) or "unknown error"
            )
        )


def _otel(args: argparse.Namespace, conn, home: Path) -> None:
    command = args.otel_cmd
    if command in ("enable", "disable"):
        if command == "enable":
            otel.enable(conn)
        else:
            otel.disable(conn)
        if getattr(args, "as_json", False):
            _print_json(otel.status(conn))
        else:
            print("tracing {}".format("enabled" if command == "enable" else "disabled"))
        return
    if command == "status":
        document = otel.status(conn)
        if getattr(args, "as_json", False):
            _print_json(document)
            return
        print("tracing: {}".format("enabled" if document["enabled"] else "disabled"))
        print("service: {}".format(document["service_name"]))
        print("allowlist: {}".format(", ".join(document["allowlist"])))
        print("max_attributes: {}".format(document["max_attributes"]))
        print("max_attribute_value: {}".format(document["max_attribute_value"]))
        for name, value in sorted(document["counters"].items()):
            print("{}: {}".format(name, value))
        return
    if command == "test":
        result = otel.self_test(conn, home=home)
        if getattr(args, "as_json", False):
            _print_json(result)
        elif result["ok"]:
            print(
                "otel test OK: {} ({} span, {} bytes)".format(
                    result["endpoint"], result["spans"], result["bytes"]
                )
            )
        else:
            reason = result["refused"] or result["error"] or result["status"]
            print("otel test failed: {}".format(reason), file=sys.stderr)
        if not result["ok"]:
            args.exit_code = 1
        return

    document = otel.trace(conn, args.run_id)
    if getattr(args, "as_json", False):
        _print_json(document)
        return
    if not document["count"]:
        print("no spans recorded for run {}".format(args.run_id))
        return
    print("run {} trace {} ({} spans)".format(args.run_id, document["trace_id"], document["count"]))

    def walk(node: Dict[str, Any], depth: int) -> None:
        start = node.get("start_ns") or 0
        end = node.get("end_ns") or start
        duration_ms = node.get("duration_ms")
        if duration_ms is None:
            duration_ms = max(0.0, (end - start) / 1_000_000.0)
        print(
            "{}{} span_id={} parent_span_id={} status={} duration_ms={:.3f}{}".format(
                "  " * depth,
                node.get("name"),
                node.get("span_id"),
                node.get("parent_span_id") or "-",
                node.get("status"),
                duration_ms,
                " error_class={}".format(node["error_class"])
                if node.get("error_class")
                else "",
            )
        )
        attributes = node.get("attributes") or {}
        if attributes:
            print(
                "{}attrs: {}".format(
                    "  " * (depth + 1),
                    ", ".join(
                        "{}={}".format(key, attributes[key])
                        for key in sorted(attributes)
                    ),
                )
            )
        for child in node.get("children") or []:
            walk(child, depth + 1)

    for root in document["spans"]:
        walk(root, 0)


def _audit_verify(args: argparse.Namespace, conn) -> None:
    result = obs.verify_and_record(conn)
    if args.as_json:
        _print_json(result)
        if not result["ok"]:
            args.exit_code = 1
        return
    if result["ok"]:
        print(
            "audit chain OK: {} row(s), {} checkpoint(s) ({} ms)".format(
                result["rows"], result["checkpoints"], result["verify_ms"]
            )
        )
        return
    bad = result["first_bad"]
    if bad is None and result["checkpoint_errors"]:
        bad = result["checkpoint_errors"][0]
        print(
            "audit checkpoints BROKEN: {} ({})".format(
                bad.get("id"), bad.get("message")
            ),
            file=sys.stderr,
        )
    else:
        detail = (bad or {}).get("message", "verification failed")
        if bad is not None and "expected" in bad:
            detail = "{} (expected {}, got {})".format(
                detail, bad.get("expected"), bad.get("actual")
            )
        print(
            "audit chain BROKEN at seq {} ({}): {}".format(
                (bad or {}).get("seq"), (bad or {}).get("kind"), detail
            ),
            file=sys.stderr,
        )
    print(
        "checked {} row(s); the chain was read, not rewritten".format(result["rows"]),
        file=sys.stderr,
    )
    args.exit_code = 1


def _audit_export(args: argparse.Namespace, conn) -> None:
    result = obs.export_audit(
        conn,
        out=args.out,
        since=args.since,
        until=args.until,
        actor=args.actor,
        action=args.action,
    )
    if args.out is None:
        sys.stdout.write(result["text"])
        return
    if args.as_json:
        _print_json(
            {
                "format": result["format"],
                "rows": result["rows"],
                "path": result["path"],
                "sha256": result["sha256"],
            }
        )
        return
    print(
        "exported {} row(s) to {} (sha256 {})".format(
            result["rows"], result["path"], result["sha256"]
        )
    )


def _audit_sink(args: argparse.Namespace, conn) -> None:
    result = audit_sink.flush_all(conn) if args.flush else audit_sink.status(conn)
    if args.as_json:
        _print_json(result)
    elif args.flush:
        if result.get("refused"):
            note = " REFUSED ({})".format(result["refused"])
        elif result["error"]:
            note = " FAILED ({})".format(result["error"])
        else:
            note = ""
        print(
            "audit sink flush{}: {} row(s), {} batch(es), last_seq {}".format(
                note, result["sent"], result["batches"], result["last_seq"],
            ),
            file=sys.stderr if result["error"] else sys.stdout,
        )
    else:
        print("enabled: {}  endpoint: {}  token: {}".format(
            "yes" if result["enabled"] else "no",
            result.get("endpoint") or "-",
            "configured" if result.get("has_token") else "none",
        ))
        print("allow_hosts: {}  last_seq: {}  pending: {}".format(
            ", ".join(result.get("allow_hosts") or []) or "-",
            result["last_seq"], result["pending"],
        ))
        if result.get("refused"):
            print("gate: refused ({})".format(result["refused"]))
        if result.get("error"):
            print("error: {}".format(result["error"]))
    if (args.flush and result["error"]) or (args.check and result.get("error")):
        args.exit_code = 1


def _receipt(args: argparse.Namespace, conn) -> None:
    if args.verify:
        if getattr(args, "approval_receipt", False):
            raise ValueError(
                "receipt --verify reads an exported file; pass --input PATH, not --approval-receipt"
            )
        _verify_receipt(args, conn)
        return
    if not args.run_id:
        raise ValueError("receipt needs a run id (or --input PATH --verify)")
    if getattr(args, "approval_receipt", False):
        # A signed document is always JSON: Markdown would have to re-serialise
        # it, and the verifier only reads the JSON form.
        data = receipt.build_approval_receipt(
            conn, args.run_id, _approval_receipt_key(args, conn)
        )
        text = receipt.to_json(data)
    else:
        data = receipt.build_receipt(conn, args.run_id)
        text = receipt.to_json(data) if args.as_json else receipt.to_markdown(data)
    print(text)
    if args.out:
        try:
            Path(args.out).expanduser().write_text(text + "\n", encoding="utf-8")
        except OSError as exc:
            raise ValueError("cannot write receipt: {}".format(exc))


def _approval_receipt_key(args: argparse.Namespace, conn=None) -> bytes:
    """The HMAC key for approval receipts, derived from the device master key."""
    home = Path(args.home).expanduser().resolve()
    return receipt.approval_receipt_key(crypto.load_or_create_master_key(home, conn))


def _verify_receipt(args: argparse.Namespace, conn) -> None:
    if args.out or getattr(args, "as_json", False):
        raise ValueError("receipt --verify cannot be combined with --out or --json")
    if args.input:
        path = Path(args.input).expanduser()
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise ValueError("cannot read receipt: {}".format(exc))
        try:
            data = json.loads(text)
        except ValueError as exc:
            if text.lstrip().startswith("# Receipt"):
                raise ValueError(
                    "input is a Markdown receipt; verify the JSON export instead: "
                    "dt --json receipt <run_id> --out <path>"
                )
            raise ValueError("receipt is not valid JSON: {}".format(exc))
        if isinstance(data, dict) and data.get("kind") == "approval-receipt":
            result = receipt.verify_approval_receipt(
                data, _approval_receipt_key(args, conn)
            )
        else:
            result = receipt.verify_receipt(data)
    else:
        if not args.run_id:
            raise ValueError("receipt --verify needs a run id or --input PATH")
        data = receipt.build_receipt(conn, args.run_id)
        result = receipt.verify_receipt(data)
        if result["ok"]:
            ledger_result = receipt.verify_against_ledger(conn, args.run_id)
            if not ledger_result["ok"]:
                result = ledger_result
    if not result["ok"]:
        print("verified: false")
        if result.get("first_broken_seq") is not None:
            print("first broken step: {}".format(result["first_broken_seq"]))
        raise ValueError(
            "receipt verification failed: {}".format("; ".join(result["errors"][:3]))
        )
    print("verified: true")


def _lint_pattern(pattern: str, path: str) -> None:
    policy.reject_regex(pattern, path)


def _lint_policy_document(document: object) -> Dict[str, Any]:
    """Validate one policy document, naming the offending field on every refusal.

    Read-only: nothing here writes a file, a setting or a table, so a document that
    lints clean still needs activation to have any effect. The rules are compiled by
    ``policy.validate_document`` — the same call activation makes — so lint cannot
    accept a document that activation would refuse.
    """
    version, rules = policy.validate_document(document)
    return {"version": version, "rule_count": len(rules)}


def _read_policy_document(path: str) -> str:
    if path == "-":
        return sys.stdin.read()
    try:
        return Path(path).expanduser().read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError("cannot read policy document {}: {}".format(path, exc))


def _policy(args: argparse.Namespace, conn) -> None:
    if args.policy_cmd == "show":
        current = policy.load_policy(conn)
        if args.as_json:
            _print_json(current)
        else:
            for risk in policy.RISKS:
                print("{:<12} {}".format(risk, current[risk]))
    elif args.policy_cmd == "set":
        policy.set_policy(conn, args.risk, args.decision)
        print("policy {} = {}".format(args.risk, args.decision))
    elif args.policy_cmd == "explain":
        _policy_explain(args, conn)
    elif args.policy_cmd == "export":
        _policy_export(args, conn)
    elif args.policy_cmd == "import":
        _policy_import(args, conn)
    elif args.policy_cmd == "versions":
        _policy_versions(args, conn)
    elif args.policy_cmd == "rollback":
        _policy_rollback(args, conn)
    elif args.policy_cmd == "lint":
        text = _read_policy_document(args.path)
        try:
            document = json.loads(text)
        except ValueError as exc:
            raise ValueError("policy document is not valid JSON: {}".format(exc))
        summary = _lint_policy_document(document)
        if args.as_json:
            _print_json({"ok": True, "rule_count": summary["rule_count"], "version": summary["version"]})
        else:
            print(
                "policy document ok: version {}, {} rule(s)".format(
                    summary["version"], summary["rule_count"]
                )
            )


POLICY_EXPORT_FORMAT = "daythread.policy-export.v1"


def _policy_usage(args: argparse.Namespace, message: str) -> None:
    """A malformed invocation or unreadable path: exit 2, nothing activated."""
    print("error: {}".format(message), file=sys.stderr)
    args.exit_code = 2


def _policy_explain(args: argparse.Namespace, conn) -> None:
    try:
        spec = tools.get_tool(args.tool)
    except KeyError:
        _policy_usage(args, "unknown tool: {} (see `dt doctor --json`)".format(args.tool))
        return
    context: Dict[str, str] = {}
    rendered: Dict[str, Any] = {}
    if args.args is not None:
        try:
            arguments = json.loads(args.args)
        except ValueError as exc:
            _policy_usage(args, "arguments must be valid JSON: {}".format(exc))
            return
        if not isinstance(arguments, dict):
            _policy_usage(args, "--args must be a JSON object")
            return
        rendered = obs.redact(arguments)
        for dimension in policy.CONTEXT_DIMENSIONS:
            if arguments.get(dimension) is None:
                continue
            if not isinstance(arguments[dimension], str):
                _policy_usage(args, "argument {!r} must be a string".format(dimension))
                return
            context[dimension] = arguments[dimension]
    request = policy.Request(
        principal=args.principal or runtime.POLICY_PRINCIPAL,
        capability=spec.capability, tool=args.tool, risk=args.risk or spec.risk,
        resource=None, context=context,
    )
    try:
        version, rules = policy_store.load_active(conn)
    except policy_store.PolicyVersionError as exc:
        # An explanation from rules the gate would not use is a false answer.
        raise ValueError("policy is unavailable: {}".format(exc))
    legacy = policy.load_policy(conn) if version is None else None
    result = policy.explain(rules, request, legacy=legacy)
    result.update(
        {
            "request": {
                "principal": request.principal, "capability": request.capability,
                "tool": request.tool, "risk": request.risk, "resource": request.resource,
                "context": dict(request.context),
            },
            "args": rendered,
            "policy_version": version,
            "source": "legacy settings" if version is None else "policy version {}".format(version),
        }
    )
    if args.as_json:
        _print_json(result)
        return
    print("request: {}".format(json.dumps(result["request"], sort_keys=True)))
    print("args: {}".format(json.dumps(rendered, sort_keys=True)))
    print("policy: {}".format(result["source"]))
    if not result["chain"]:
        print("chain: (no rule matched)")
    for index, item in enumerate(result["chain"], start=1):
        print("chain {}: {} {} specificity={} priority={} {} {}".format(
            index, item["rule_id"], item["decision"], item["specificity"],
            item["priority"], item["reason"], "<- selected" if item["selected"] else ""))
    print("decision: {} via {} ({})".format(
        result["decision"], result["rule_id"] or "no rule", result["reason"]))


def _policy_export(args: argparse.Namespace, conn) -> None:
    try:
        record = policy_store.load_document(conn)
    except policy_store.PolicyVersionError as exc:
        raise ValueError(str(exc))
    _, rules = policy.validate_document(record["document"])
    summary = {"version": record["version"], "digest": record["digest"],
               "rule_count": len(rules)}
    payload = dict(summary, format=POLICY_EXPORT_FORMAT, document=record["document"])
    target = Path(args.out).expanduser()
    temporary = target.with_name(target.name + ".tmp")
    try:
        temporary.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        os.replace(temporary, target)
    except OSError as exc:
        try:
            temporary.unlink()
        except OSError:
            pass
        _policy_usage(args, "cannot write policy document {}: {}".format(args.out, exc))
        return
    if args.as_json:
        _print_json(dict(summary, ok=True, path=str(target)))
        return
    print("exported policy version {} ({} rule(s), digest {}) to {}".format(
        record["version"], len(rules), record["digest"][:12], target))


def _unwrap_export(payload: Dict[str, Any]) -> Any:
    """A bare document, or an export wrapper whose digest is checked on its bytes."""
    if not isinstance(payload, dict) or "document" not in payload:
        return payload
    unknown = sorted(set(payload) - {"format", "version", "digest", "rule_count", "document"})
    if unknown:
        raise policy.PolicyRuleError("import: unknown field(s): {}".format(", ".join(unknown)))
    if payload.get("format") not in (None, POLICY_EXPORT_FORMAT):
        raise policy.PolicyRuleError("import: bad export format {!r}".format(payload.get("format")))
    version, recorded = payload.get("version"), payload.get("digest")
    if not isinstance(version, int) or isinstance(version, bool):
        raise policy.PolicyRuleError("import: the export has no version")
    if not isinstance(recorded, str) or not recorded:
        raise policy.PolicyRuleError("import: the export has no digest")
    actual = policy_store.document_digest(payload["document"])
    if actual != recorded:
        raise policy.PolicyRuleError(
            "import: document digest {} does not match the digest recorded for "
            "version {}".format(actual, version))
    return payload["document"]


def _policy_import(args: argparse.Namespace, conn) -> None:
    try:
        text = _read_policy_document(args.path)
    except ValueError as exc:
        _policy_usage(args, str(exc))
        return
    try:
        payload = json.loads(text)
    except ValueError as exc:
        _policy_usage(args, "policy document is not valid JSON: {}".format(exc))
        return
    document = _unwrap_export(payload)
    _, rules = policy.validate_document(document)
    digest = policy_store.document_digest(document)
    current = policy_store.active_version(conn)
    if current is not None and policy_store.load_version(conn, current)[0] == digest:
        if args.as_json:
            _print_json({"ok": True, "changed": False, "version": current, "digest": digest})
        else:
            print("policy document already active: version {} (no change)".format(current))
        return
    result = policy_store.activate(conn, document, created_by="cli", source="policy.import")
    if args.as_json:
        _print_json({"ok": True, "changed": True, **result})
        return
    print("imported policy version {} ({} rule(s), digest {})".format(
        result["version"], result["rule_count"], result["digest"][:12]))


def _policy_versions(args: argparse.Namespace, conn) -> None:
    """List stored versions read-only: no setting, ledger, audit or metric write."""
    active = policy_store.active_version(conn)
    rows = policy_store.versions(conn)
    if args.as_json:
        _print_json({"active": active, "versions": [
            dict(row, active=row["version"] == active) for row in rows]})
        return
    print("active: {}".format("legacy settings" if active is None else "version {}".format(active)))
    if not rows:
        print("no stored policy versions")
        return
    for row in rows:
        print("{} version {}  created_at={}  created_by={}  digest={}".format(
            "*" if row["version"] == active else " ", row["version"], row["created_at"],
            row["created_by"], row["digest"][:12]))


def _policy_rollback(args: argparse.Namespace, conn) -> None:
    """Re-activate stored bytes through the store's single audited transaction."""
    result = policy_store.rollback(conn, version=args.version, created_by="cli")
    if args.as_json:
        _print_json({"ok": True, **result})
        return
    previous = result["previous_version"]
    print("rolled back policy {} -> {} ({} rule(s), digest {})".format(
        "legacy settings" if previous is None else previous, result["version"],
        result["rule_count"], result["digest"][:12]))


def _signal(args: argparse.Namespace, conn) -> None:
    if args.signal_cmd == "add":
        try:
            payload = json.loads(args.payload)
        except ValueError:
            raise ValueError("payload must be valid JSON")
        if not isinstance(payload, dict):
            raise ValueError("payload must be a JSON object")
        signal = proactivity.ingest_signal(
            conn,
            source=args.source,
            kind=args.kind,
            payload=payload,
            dedupe_key=args.dedupe_key,
        )
        _print_json(signal) if args.as_json else print(
            "signal {} ({}:{})".format(signal["id"][:8], signal["source"], signal["kind"])
        )
    elif args.signal_cmd == "list":
        signals = proactivity.list_signals(
            conn,
            unprocessed=args.unprocessed,
            limit=args.limit,
            status=getattr(args, "status", None),
        )
        if args.as_json:
            _print_json(signals)
        else:
            if not signals:
                print("no signals")
            for signal in signals:
                print(
                    "{}  {:<8} {:<10} {}".format(
                        signal["ts"], signal["source"], signal["kind"], signal["payload"]
                    )
                )
    elif args.signal_cmd == "show":
        envelope = proactivity.get_signal(conn, args.id)
        redacted = json.loads(dlp.redact(canonical(envelope)))
        if args.as_json:
            _print_json(redacted)
        else:
            print(json.dumps(redacted, indent=2, sort_keys=True, ensure_ascii=False))
    elif args.signal_cmd == "retry":
        envelope = proactivity.retry_signal(conn, args.id)
        if args.as_json:
            _print_json(envelope)
        else:
            print(
                "retried signal {} status={}".format(
                    envelope["id"][:8], envelope["status"]
                )
            )


def _print_quiet_window(item: Dict[str, Any]) -> None:
    print(
        "{}  start={}  end={}  timezone={}  reason={}".format(
            item["id"], item["start_utc"], item["end_utc"],
            item["timezone"], item["reason"],
        )
    )


def _print_travel_period(item: Dict[str, Any]) -> None:
    print(
        "{}  start_date={}  end_date={}  timezone={}".format(
            item["id"], item["start_date"], item["end_date"], item["timezone"]
        )
    )


def _proactive_quiet_travel(args: argparse.Namespace, conn) -> None:
    command = args.target
    if command not in ("list", "add", "remove"):
        if command is None:
            raise ValidationError(
                "`proactive {}` requires a subcommand: list, add, or remove".format(
                    args.action
                )
            )
        raise ValidationError(
            "unknown subcommand for `proactive {}`: {!r} "
            "(expected list, add, or remove)".format(args.action, command)
        )
    if args.action == "quiet":
        if command == "list":
            items = proactivity.list_quiet_windows(conn)
        elif command == "add":
            for flag in ("local_start", "local_end", "reason"):
                if getattr(args, flag) is None:
                    raise ValidationError(
                        "`proactive quiet add` requires --{}".format(
                            flag.replace("_", "-")
                        )
                    )
            if not args.reason.strip():
                raise ValidationError("--reason must be non-empty")
            items = proactivity.add_quiet_window(
                conn, args.local_start, args.local_end, args.timezone_name,
                args.reason,
            )
        else:
            if args.item_id is None:
                raise ValidationError("`proactive quiet remove` requires --id")
            items = proactivity.remove_quiet_window(conn, args.item_id)
        if args.as_json:
            _print_json(items)
        elif command == "list":
            for item in items:
                _print_quiet_window(item)
        else:
            _print_quiet_window(items)
        return
    if command == "list":
        items = proactivity.list_travel_periods(conn)
        if args.as_json:
            _print_json(items)
        else:
            for item in items:
                _print_travel_period(item)
        return
    if command == "add":
        if args.start_date is None:
            raise ValidationError("`proactive travel add` requires --start-date")
        if args.end_date is None:
            raise ValidationError("`proactive travel add` requires --end-date")
        item = proactivity.add_travel_period(
            conn, args.start_date, args.end_date, args.timezone_name
        )
    else:
        if args.item_id is None:
            raise ValidationError("`proactive travel remove` requires --id")
        item = proactivity.remove_travel_period(conn, args.item_id)
    if args.as_json:
        _print_json(item)
    else:
        _print_travel_period(item)


def _proactive(args: argparse.Namespace, conn, home: Path) -> None:
    if args.action in ("quiet", "travel"):
        _proactive_quiet_travel(args, conn)
        return
    if args.action == "weights":
        if args.rollback is not None:
            result = proactivity.rollback_weights(conn, args.rollback)
            if args.as_json:
                _print_json(result)
            else:
                print(
                    "weights version {} active (rolled back)".format(result["version"])
                )
            return
        result = proactivity.active_weights(conn)
        if args.as_json:
            _print_json(result)
        else:
            print(
                "weights version {}  created_at={}  {}".format(
                    result["version"],
                    result["created_at"],
                    json.dumps(result["weights"], sort_keys=True),
                )
            )
        return
    if args.action == "explain":
        if not args.target:
            raise ValidationError("explain requires a candidate id")
        result = proactivity.explain(conn, args.target)
        if args.as_json:
            _print_json(result)
        else:
            print(
                "candidate {}  score={:.3f}  weights_version={}  formula={}".format(
                    result["candidate_id"],
                    result["score"],
                    result["weights_version"],
                    result["formula"],
                )
            )
            for key in sorted(result["contributions"]):
                print("  {:<14} {:.6f}".format(key, result["contributions"][key]))
            if result.get("reset_reason"):
                print("  reset_reason={}".format(result["reset_reason"]))
        return
    if args.action == "report":
        report = proactivity.weekly_report(
            conn,
            week=args.week,
            timezone_name=args.timezone_name,
            home=home,
            deliver=not args.no_deliver,
        )
        if args.as_json or args.format == "json":
            _print_json(report)
        else:
            print(proactivity.render_report(report))
        return
    result = proactivity.proactive(
        conn, deliver=args.deliver, channel=args.channel, lane=args.lane
    )
    if args.as_json:
        _print_json(result)
        return
    budget = result["budget"]
    line = "budget: {} {}/{}  can_interrupt={}  deferred={}".format(
        budget.get("channel", "desktop"),
        budget["sent"],
        budget["max_sent"],
        result["can_interrupt"],
        result.get("deferred", False),
    )
    if result["lane"] != "normal":
        line += " lane={}".format(result["lane"])
    print(line)
    if not result["candidates"]:
        print("no candidates")
    for item in result["candidates"]:
        marker = "*" if item in result["selected"] else " "
        print("{} {:.2f}  {:<12} {}".format(marker, item["score"], item["kind"], item["title"]))


def _commitment(args: argparse.Namespace, conn, home: Path) -> None:
    from . import commitments

    command = args.commitment_cmd
    if command in ("create", "add"):
        item = commitments.propose(
            conn,
            args.description,
            counterparty=args.counterparty,
            direction=args.direction,
            due_at=args.due,
            sensitivity=args.sensitivity,
        )
    elif command == "list":
        items = commitments.list_commitments(conn, status=args.status)
        if args.as_json:
            _print_json(items)
        else:
            for item in items:
                print(
                    "{:<12} {:<12} {:<10} {}".format(
                        item["id"][:12],
                        item["status"],
                        item.get("due_at") or "no due date",
                        item["description"],
                    )
                )
        return
    elif command == "confirm":
        item = commitments.confirm(conn, args.id, due_at=args.due)
    elif command == "snooze":
        item = commitments.snooze(conn, args.id, args.until)
    elif command == "drop":
        item = commitments.drop(conn, args.id)
    elif command in ("complete", "done"):
        item = commitments.complete(
            conn, args.id, args.evidence, source=args.source
        )
    elif command == "followup":
        item = commitments.propose_followup(conn, home, args.id)
    else:  # pragma: no cover - argparse owns the choices
        raise ValueError("unknown commitment command: {}".format(command))
    if args.as_json:
        _print_json(item)
    else:
        print("{} {}".format(item["id"], item["status"]))


def _candidate(args: argparse.Namespace, conn) -> None:
    items = proactivity.list_candidates(conn, status=args.status, limit=args.limit)
    if args.as_json:
        _print_json(items)
    else:
        for item in items:
            print("{:.2f}  {:<12} {:<10} {}".format(item["score"], item["kind"], item["status"], item["title"]))


def _i18n(args: argparse.Namespace) -> int:
    """`dt i18n check`: parity, placeholders and unused keys across catalogs."""
    report = i18n.check_catalogs()
    if getattr(args, "as_json", False):
        _print_json(report)
    elif report["ok"]:
        print(
            i18n.translate(
                "i18n.check.ok",
                keys=report["keys"],
                locales=len(report["locales"]),
            )
        )
    else:
        print(i18n.translate("i18n.check.failed"), file=sys.stderr)
        for locale in report["unreadable"]:
            print(
                i18n.translate("i18n.check.unreadable", lang=locale),
                file=sys.stderr,
            )
        for locale, keys in sorted(report["missing"].items()):
            print(
                i18n.translate(
                    "i18n.check.missing", lang=locale, keys=", ".join(keys)
                ),
                file=sys.stderr,
            )
        for locale, keys in sorted(report["extra"].items()):
            print(
                i18n.translate("i18n.check.extra", lang=locale, keys=", ".join(keys)),
                file=sys.stderr,
            )
        for locale, mismatches in sorted(report["placeholders"].items()):
            for key in sorted(mismatches):
                print(
                    i18n.translate(
                        "i18n.check.placeholder", lang=locale, key=key
                    ),
                    file=sys.stderr,
                )
        if report["unused"]:
            print(
                i18n.translate("i18n.check.unused", keys=", ".join(report["unused"])),
                file=sys.stderr,
            )
    return 0 if report["ok"] else 1


def _connector_validate(args: argparse.Namespace) -> int:
    """`dt connector validate <path>`: schema v1, canonical digest, nothing executed."""
    try:
        manifest, manifest_digest = connector_schema.load_manifest(Path(args.path))
    except DaythreadError as exc:
        return _fail(exc, args)
    document = {
        "ok": True,
        "schema": connector_schema.SCHEMA_VERSION,
        "id": manifest["id"],
        "version": manifest["version"],
        "digest": manifest_digest,
    }
    if args.as_json:
        _print_json(document)
    else:
        print(
            "{}: ok {} {} ({} {})".format(
                args.path,
                document["schema"],
                document["digest"],
                document["id"],
                document["version"],
            )
        )
    return 0


def _update_verify(args: argparse.Namespace) -> int:
    """`dt update verify`: offline manifest verification and artifact selection (#108)."""
    if (args.current is None) != (args.platform is None):
        raise ValidationError("--current and --platform must be given together")
    try:
        manifest = json.loads(Path(args.manifest).expanduser().read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValidationError("update manifest cannot be read: {}".format(exc)) from None
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValidationError("update manifest is not valid JSON: {}".format(exc)) from None
    try:
        public_key = Path(args.public_key).expanduser().read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise ValidationError("invalid public key: cannot read: {}".format(exc)) from None
    except UnicodeDecodeError:
        raise ValidationError("invalid public key: file is not UTF-8 text") from None
    if args.current is not None:
        decision = updater.check_update(args.current, manifest, args.platform, public_key)
        if args.as_json:
            _print_json({"ok": True, **decision})
        elif decision["update_available"]:
            print("update available: {} -> {} for {}".format(
                args.current, decision["version"], args.platform))
        else:
            print("up to date: {} (manifest {})".format(args.current, decision["version"]))
        return 0
    verified = updater.verify_manifest(manifest, public_key)
    if args.as_json:
        _print_json({"ok": True, "format": verified["format"], "version": verified["version"],
                     "artifacts": sorted(verified["artifacts"])})
    else:
        print("update manifest OK: version {} ({} artifacts)".format(
            verified["version"], len(verified["artifacts"])))
    return 0


def _connector_test(args: argparse.Namespace) -> int:
    """`dt connector test <id>`: offline adapter conformance, exit 0 only if all pass."""
    report = connector_conformance.run(args.id)
    failed = connector_conformance.failed_cases(report)
    if args.as_json:
        _print_json(report)
        if failed:
            print(
                "error: {} conformance case(s) failed for {}".format(
                    len(failed), args.id
                ),
                file=sys.stderr,
            )
        return 0 if report["ok"] else 1
    for case in report["cases"]:
        if case["ok"]:
            print("ok    {}".format(case["name"]))
        else:
            print("FAIL  {}: {}".format(case["name"], case.get("reason", "failed")))
    if report["ok"]:
        print(
            "{}: ok {} ({} cases, digest {})".format(
                args.id,
                connector_conformance.connector_schema.SCHEMA_VERSION,
                len(report["cases"]),
                report.get("digest"),
            )
        )
        return 0
    print(
        "{}: failed {} of {} case(s)".format(
            args.id, len(failed), len(report["cases"])
        ),
        file=sys.stderr,
    )
    return 1


def _connector_sign(args: argparse.Namespace) -> int:
    """`dt connector sign <bundle-dir> --key <seed> [--out <sig>]`: offline signing."""
    result = connector_trust.sign_bundle(
        Path(args.bundle_dir),
        Path(args.key),
        Path(args.out) if args.out else None,
    )
    print(
        "signed {}: publisher {} connector {} version {} manifest {} -> {}".format(
            result["bundle"],
            result["publisher"],
            result["connector_id"],
            result["version"],
            result["manifest_hash"],
            result["signature"],
        )
    )
    return 0


def _connector_db_path(args: argparse.Namespace) -> Path:
    home = Path(args.home).expanduser().resolve()
    if args.db:
        return Path(args.db).expanduser().resolve()
    return home / "daythread.db"


def _read_only_conn(db_path: Path):
    """Open an existing database read-only, or return None when it is not there.

    A database that exists but cannot be opened is an error, never a silent
    "no trust store": otherwise a permission or corruption problem would read as
    an empty or unknown registry.
    """
    if not db_path.exists():
        return None
    try:
        conn = sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
    except (OSError, sqlite3.Error) as exc:
        raise ValidationError(
            "trust store cannot be opened read-only: {} ({})".format(db_path, exc)
        ) from None
    return conn


def _missing_trust_schema(exc: sqlite3.Error) -> bool:
    """True only for an older database that predates migration v51."""
    return isinstance(exc, sqlite3.OperationalError) and "no such table" in str(exc).lower()


def _print_verify(args: argparse.Namespace, result: Dict[str, Any]) -> None:
    if args.as_json:
        _print_json(result)
        return
    if result["status"] == "allowed_unsigned":
        print(
            "allowed unsigned {}: {} version {} (reason: {})".format(
                result["bundle"], result["connector_id"], result["version"], result["reason"]
            )
        )
        return
    publisher = result["publisher"]
    print(
        "{} {}: publisher {} ({}) trust={} manifest {}".format(
            "trusted on first use" if result["status"] == "trust_on_first_use" else "verified",
            result["bundle"],
            publisher["name"],
            publisher["fingerprint"],
            publisher["trust"],
            result["manifest_hash"],
        )
    )


def _print_inspect(args: argparse.Namespace, result: Dict[str, Any]) -> None:
    if args.as_json:
        _print_json(result)
        return
    manifest = result["manifest"]
    signature = result["signature"]
    print("bundle: {}".format(result["bundle"]))
    print(
        "manifest: {} {} digest={}".format(
            manifest["id"], manifest["version"], manifest["digest"]
        )
    )
    if signature["state"] == "valid":
        publisher = signature["publisher"]
        print(
            "signature: valid publisher={} name={} trust={}".format(
                publisher["fingerprint"],
                publisher["name"] or "-",
                publisher["trust"],
            )
        )
    elif signature["state"] == "invalid":
        publisher = signature.get("publisher")
        line = "signature: invalid"
        if publisher:
            line += " publisher={} name={} trust={}".format(
                publisher["fingerprint"],
                publisher["name"] or "-",
                publisher["trust"],
            )
        print(line)
    else:
        print("signature: unsigned")
    print(
        "actions: {}".format(
            ", ".join(
                "{}({})".format(item["name"], item["risk"])
                for item in manifest["actions"]
            )
            or "none"
        )
    )
    print("scopes: {}".format(", ".join(manifest["scopes"]) or "none"))
    print("risk classes: {}".format(", ".join(manifest["risk_classes"]) or "none"))
    print("data classes: {}".format(", ".join(manifest["data_classes"]) or "none"))


def _inspect_with_conn(conn, args: argparse.Namespace) -> Dict[str, Any]:
    return connector_trust.inspect_bundle(
        conn,
        Path(args.bundle_dir),
        Path(args.sig) if args.sig else None,
    )


def _connector_inspect(args: argparse.Namespace) -> int:
    """Read-only inspect: never creates a home or runs migrations."""
    db_path = _connector_db_path(args)
    result = None
    conn = _read_only_conn(db_path)
    if conn is not None:
        try:
            result = _inspect_with_conn(conn, args)
        except sqlite3.Error as exc:
            if not _missing_trust_schema(exc):
                raise ValidationError(
                    "trust store cannot be read: {} ({})".format(db_path, exc)
                ) from None
            result = None
        finally:
            conn.close()
    if result is None:
        # No trust store (or an older one): report an unknown publisher from an
        # in-memory schema rather than creating or migrating the user's home.
        conn = connect(Path(":memory:"))
        try:
            init_db(conn)
            result = _inspect_with_conn(conn, args)
        finally:
            conn.close()
    _print_inspect(args, result)
    return 0


def _connector_trust_list(args: argparse.Namespace) -> int:
    """Read-only publisher listing; creates no home when none exists."""
    db_path = _connector_db_path(args)
    items: List[Dict[str, Any]] = []
    conn = _read_only_conn(db_path)
    if conn is not None:
        try:
            items = connector_trust.list_publishers(conn)
        except sqlite3.Error as exc:
            if not _missing_trust_schema(exc):
                raise ValidationError(
                    "trust store cannot be read: {} ({})".format(db_path, exc)
                ) from None
            items = []
        finally:
            conn.close()
    if args.as_json:
        _print_json(items)
        return 0
    for item in items:
        suffix = (
            "  revoked_at={}".format(item["revoked_at"])
            if item["revoked_at"]
            else ""
        )
        print(
            "{}  {:<8} {}  first_seen={}{}".format(
                item["fingerprint"],
                item["trust"],
                item["name"],
                item["first_seen"],
                suffix,
            )
        )
    return 0


def _verify_runs_without_trust_store(args: argparse.Namespace) -> bool:
    if args.trust_on_first_use or args.allow_unsigned:
        return False
    return not _connector_db_path(args).exists()


def _connector_verify_offline(args: argparse.Namespace) -> int:
    conn = connect(Path(":memory:"))
    try:
        init_db(conn)
        result = connector_trust.verify_bundle(
            conn,
            Path(args.bundle_dir),
            Path(args.sig) if args.sig else None,
        )
    finally:
        conn.close()
    _print_verify(args, result)
    return 0


def _connector_token(args: argparse.Namespace, conn, home: Path) -> None:
    result = oauth.token_status(conn, home, args.id)
    if args.id is not None and not result["has_token"]:
        raise ValidationError(
            "connector {} has no token; authorize it: dt connector auth {}".format(
                args.id, args.id
            )
        )
    if args.as_json:
        _print_json(result)
        return
    for item in result if isinstance(result, list) else [result]:
        print("{}  configured={}  has_token={}  expired={}  token_version={}".format(
            item["id"], item["configured"], item["has_token"],
            item["expired"], item["token_version"],
        ))
        print("  last_refresh_at: {}".format(item["last_refresh_at"] or "never"))
        print("  binding: {}  storage: {}".format(item["binding"], item["storage"]))
        if item["binding_mismatch"]:
            print("  binding_mismatch: true")
        print("  scopes:          {}".format(", ".join(item["scopes"]) or "none"))
        if item["disconnected_reason"]:
            print("  disconnected:    {}".format(item["disconnected_reason"]))


def _oauth_provider_arg(provider: str) -> str:
    if provider not in oauth.PROVIDERS:
        raise ValidationError("unknown OAuth provider: {}".format(provider))
    return provider


def _connector_secret(args: argparse.Namespace, conn, home: Path) -> None:
    provider = _oauth_provider_arg(args.provider)
    canonical = "oauth.{}.client_secret".format(provider)
    ref_key = "oauth.{}.client_secret_ref".format(provider)
    if args.secret_cmd == "set":
        # One stdin line only, trimmed of its line ending but not whitespace;
        # the value is never accepted from argv/environment and never echoed.
        value = sys.stdin.readline().rstrip("\r\n")
        if not value.strip():
            raise ValidationError(
                "client secret for {} is empty; pipe one non-empty line on stdin".format(
                    provider
                )
            )
        if len(value.encode("utf-8")) > 4096:
            raise ValidationError(
                "client secret for {} is longer than 4096 bytes".format(provider)
            )
        vault = SecretVault(conn, home)
        vault.set(canonical, value)
        set_setting(conn, ref_key, "secret:" + canonical)
        obs.audit(
            conn,
            "oauth.client_secret.stored",
            actor="user",
            target=provider,
            detail={"provider": provider},
        )
        print("stored client secret for {}".format(provider))
    elif args.secret_cmd == "status":
        vault = SecretVault(conn, home)
        ref = get_setting(conn, ref_key, "") or ""
        if not ref.strip():
            ref_kind = "missing"
        elif ref == "secret:" + canonical:
            ref_kind = "vault"
        elif ref.startswith("secret:"):
            ref_kind = "vault_other"
        elif ref.startswith("env:"):
            ref_kind = "legacy_env"
        else:
            ref_kind = "legacy_plaintext"
        result = {
            "provider": provider,
            "configured": bool(
                get_setting(conn, "oauth.{}.client_id".format(provider), "") or ""
            ),
            "has_secret": canonical in vault.names(),
            "ref_kind": ref_kind,
        }
        if args.as_json:
            _print_json(result)
        else:
            print(
                "{}  configured={}  has_secret={}  ref_kind={}".format(
                    provider,
                    result["configured"],
                    result["has_secret"],
                    ref_kind,
                )
            )
    elif args.secret_cmd == "clear":
        vault = SecretVault(conn, home)
        present = canonical in vault.names()
        if present:
            vault.delete(canonical)
        set_setting(conn, ref_key, "")
        obs.audit(
            conn,
            "oauth.client_secret.cleared",
            actor="user",
            target=provider,
            detail={"provider": provider, "deleted": present},
        )
        print("cleared client secret for {}".format(provider))


def _connector(args: argparse.Namespace, conn, home: Path) -> None:
    if args.connector_cmd == "list":
        items = connectors.list_connectors(conn)
        if args.as_json:
            _print_json(items)
        else:
            for item in items:
                print(
                    "{:<12} {:<12} {:<10} {}".format(
                        item["id"], item["status"], item["version"], item["name"]
                    )
                )
    elif args.connector_cmd == "connect":
        result = connectors.connect(conn, args.id, token_ref=args.token_ref)
        _print_json(result) if args.as_json else print("connected {}".format(result["id"]))
    elif args.connector_cmd == "auth":
        spec = connectors.get_connector(args.id)
        if spec.auth != "oauth2" or not spec.oauth_provider:
            raise ValidationError(
                "connector {} does not use OAuth".format(args.id)
            )
        requested = oauth.requested_scopes(spec, oauth.enabled_actions(conn, spec))
        if args.scopes:
            for scope in requested:
                print(scope)
            print("{} scope(s)".format(len(requested)))
            return

        def on_url(url: str) -> None:
            print(
                "Requesting {} scope(s) for {}:\n{}".format(
                    len(requested), args.id, ", ".join(requested)
                )
            )
            print("Open this URL to authorize {}:\n{}".format(args.id, url))

        oauth.authorize(
            conn,
            home,
            args.id,
            open_browser=not args.no_browser,
            timeout=args.timeout,
            on_url=on_url,
            scopes=requested,
        )
        print("authorized {} ({} scope(s))".format(args.id, len(requested)))
    elif args.connector_cmd == "token":
        _connector_token(args, conn, home)
    elif args.connector_cmd == "secret":
        _connector_secret(args, conn, home)
    elif args.connector_cmd == "revoke":
        result = connectors.revoke(conn, home, args.id)
        if args.as_json:
            _print_json(result)
        elif result["already_disconnected"]:
            print("already disconnected {}".format(args.id), file=sys.stderr)
        else:
            if result["provider_revocation"] == "failed":
                print(
                    "warning: provider revocation failed; local token deleted",
                    file=sys.stderr,
                )
            print("revoked {}".format(result["id"]))
    elif args.connector_cmd == "disconnect":
        result = connectors.disconnect(conn, args.id, home=home)
        _print_json(result) if args.as_json else print("disconnected {}".format(result["id"]))
    elif args.connector_cmd == "sync":
        if args.reset:
            connectors.clear_state(conn, args.id)
        result = connectors.sync(conn, args.id, home=home)
        _print_json(result) if args.as_json else print(
            "synced {}: {} item(s), {} new{}{}".format(
                result["id"],
                result["items"],
                result["inserted"],
                ", {} updated, {} removed".format(result.get("updated", 0), result.get("removed", 0))
                if result.get("updated") or result.get("removed")
                else "",
                " ({})".format(connectors.cap_notice(result))
                if result.get("cap_hit")
                else "",
            )
        )
    elif args.connector_cmd == "state":
        state = connectors.get_state(conn, args.id)
        _print_json(state) if args.as_json else print(
            json.dumps(state, ensure_ascii=False, sort_keys=True, indent=2)
        )
    elif args.connector_cmd == "reset":
        connectors.clear_state(conn, args.id)
        print("cleared state for {}".format(args.id))
    elif args.connector_cmd == "call":
        status = next(
            (item for item in connectors.list_connectors(conn) if item["id"] == args.id),
            None,
        )
        if status is None:
            raise KeyError("unknown connector: {}".format(args.id))
        if status["status"] != "connected":
            raise ValueError(
                "connector {} is not connected (dt connector auth {})".format(
                    args.id, args.id
                )
            )
        arguments = _parse_kv(args.arg)
        run = runtime.propose(
            conn,
            home,
            "connector.call",
            {"connector": args.id, "action": args.action, "arguments": arguments},
            intent=args.intent or "{} {}".format(args.id, args.action),
        )
        _print_run(run, args.as_json)
    elif args.connector_cmd == "items":
        items = connectors.list_items(conn, args.id, kind=args.kind)
        if args.as_json:
            _print_json(items)
        else:
            for item in items:
                print("{}  {:<10} {}".format(item["external_id"], item["kind"], item["payload"]))
    elif args.connector_cmd == "verify":
        result = connector_trust.verify_bundle(
            conn,
            Path(args.bundle_dir),
            Path(args.sig) if args.sig else None,
            trust_on_first_use=args.trust_on_first_use,
            allow_unsigned=args.allow_unsigned,
            reason=args.reason,
        )
        _print_verify(args, result)
    elif args.connector_cmd == "trust":
        if args.trust_cmd == "add":
            result = connector_trust.add_publisher(conn, args.name, args.key)
            print(
                "trusted publisher {} ({})".format(result["name"], result["fingerprint"])
            )
        elif args.trust_cmd == "revoke":
            result = connector_trust.revoke_publisher(conn, args.fingerprint)
            print(
                "revoked publisher {} ({})".format(result["name"], result["fingerprint"])
            )
    elif args.connector_cmd == "limits":
        items = connector_governor.list_limits(conn, args.id)
        if args.as_json:
            _print_json(items)
        else:
            for item in items:
                suffix = (
                    "  retry_after={}".format(item["retry_after"])
                    if item["retry_after"]
                    else ""
                )
                print(
                    "{:<18} {:<18} rpm={:<6} daily={:<7} burst={:<4}{}".format(
                        item["connector"],
                        item["action"],
                        item["rpm"],
                        item["daily"],
                        item["burst"],
                        suffix,
                    )
                )
    elif args.connector_cmd == "governor":
        if args.explain:
            document = connector_governor.explain(
                conn, args.id, args.action, lane=args.lane
            )
            document["spent"] = False
        else:
            decision = connector_governor.ConnectorGovernor(conn).require(
                args.id, args.action, lane=args.lane
            )
            document = decision.as_dict()
            document["spent"] = True
        if args.as_json:
            _print_json(document)
        else:
            print(
                "{} {}/{} lane={} {}/{} this minute, {}/{} today ({})".format(
                    "allowed" if document["allowed"] else "denied",
                    document["connector"],
                    document["action"],
                    document["lane"],
                    document["minute_count"],
                    document["rpm"],
                    document["daily_count"],
                    document["daily"],
                    document["hint"] if "hint" in document else document["reason"],
                )
            )


def _skill(args: argparse.Namespace, conn, home: Path) -> None:
    if args.skill_cmd == "list":
        items = skills.list_skills(conn)
        if args.as_json:
            _print_json(items)
        else:
            for item in items:
                print(
                    "{:<14} {:<8} {:<6} {}".format(
                        item["id"],
                        item["version"],
                        "builtin" if item.get("builtin") else "local",
                        ", ".join(item.get("permissions", [])),
                    )
                )
    elif args.skill_cmd == "show":
        _print_json(skills.get_skill(conn, args.id))
    elif args.skill_cmd == "install":
        manifest = json.loads(Path(args.path).expanduser().read_text(encoding="utf-8"))
        installed = skills.install(conn, manifest)
        _print_json(installed) if args.as_json else print(
            "installed {} v{}".format(installed["id"], installed["version"])
        )
    elif args.skill_cmd == "run":
        steps = skills.run(conn, args.id)
        run = runtime.propose_plan(
            conn,
            home,
            steps,
            intent="skill:{}".format(args.id),
            idempotency_key=args.idempotency_key,
        )
        _print_run(run, args.as_json, steps=True)
    elif args.skill_cmd == "uninstall":
        skills.uninstall(conn, args.id)
        print("uninstalled {}".format(args.id))


def _model(args: argparse.Namespace, conn, home: Optional[Path] = None) -> None:
    if args.model_cmd == "cache":
        gateway = models.ModelGateway(conn, home=home)
        if args.cache_cmd == "stats":
            stats = gateway.cache_stats()
            if args.as_json:
                _print_json(stats)
                return
            if not stats["enabled"]:
                print("cache:        disabled (encryption unavailable or no home)")
            else:
                print("live:         {}".format(stats["live"]))
                print("expired:      {}".format(stats["expired"]))
                for name, count in stats["partitions"].items():
                    print("  {:<8}   {}".format(name, count))
            return
        removed = gateway.clear_cache(
            partition=args.partition, expired_only=args.expired_only
        )
        if args.as_json:
            _print_json(
                {
                    "removed": removed,
                    "partition": args.partition or "all",
                    "expired_only": bool(args.expired_only),
                }
            )
            return
        print(
            "cleared {} entr{} ({}{})".format(
                removed,
                "y" if removed == 1 else "ies",
                args.partition or "all partitions",
                ", expired only" if args.expired_only else "",
            )
        )
    elif args.model_cmd == "route":
        gateway = models.ModelGateway(conn, home=home)
        decision = gateway.route(args.task, sensitivity=args.sensitivity)
        if args.as_json:
            _print_json(decision)
            return
        selected = next(
            (item for item in decision["candidates"] if item["selected"]), None
        )
        if selected is None:
            config = gateway.config()
            print(
                "selected: {}/{} (static chain)".format(
                    config["provider"], config["model"]
                )
            )
        else:
            print(
                "selected: {}/{}".format(
                    selected["provider"], selected["model"]
                )
            )
        if decision["fallback"]:
            print("fallback: {}".format(decision["fallback"]))
        if args.explain:
            print(
                "degraded={} reason={} spent_today_tokens={} budget_tokens={}".format(
                    "true" if decision["degraded"] else "false",
                    decision["degraded_reason"] or "-",
                    decision["spent_today_tokens"],
                    decision["budget_tokens"],
                )
            )
            for index, item in enumerate(decision["candidates"], 1):
                health = item["health"]
                cost_known = bool(item["cost"]["known"])
                cost_display = (
                    item["cost"]["ewma_cost_per_call_usd"] if cost_known else "unknown"
                )
                print(
                    "candidate {}: {}/{} priority={} selected={} reason={} "
                    "breaker={} state={} success_rate={:.3f} latency_ms={:.1f} "
                    "samples={} consecutive_failures={} retry_after={} "
                    "score={} cost_usd={} known={}".format(
                        index,
                        item["provider"],
                        item["model"],
                        item["priority"],
                        "yes" if item["selected"] else "no",
                        item["reason"],
                        health["breaker"],
                        health["breaker"],
                        health["success_rate"],
                        health["ewma_latency_ms"],
                        health["samples"],
                        health["consecutive_failures"],
                        health["retry_after"] or "-",
                        item["score"],
                        cost_display,
                        "true" if cost_known else "false",
                    )
                )
    elif args.model_cmd == "local":
        _model_local(args, conn)
    elif args.model_cmd == "list":
        data = models.list_models(conn)
        if args.as_json:
            _print_json(data)
            return
        config = data["config"]
        print("provider:      {}".format(config["provider"]))
        print("model:         {}".format(config["model"]))
        print("fallback:      {}".format(config["fallback"] or "-"))
        print("base_url:      {}".format(config["base_url"]))
        print("api_key_ref:   {}".format(config["api_key_ref"]))
        print("daily_budget:  {}".format(config["daily_token_budget"] or "unlimited"))
        print("usage_today:   {} token(s)".format(data["usage_today"]))
        print("providers:     {}".format(", ".join(data["providers"])))
        for name, caps in data["capabilities"].items():
            print(
                "capabilities={} response_format={} tools={} streaming={}".format(
                    name,
                    str(caps["response_format"]).lower(),
                    str(caps["tools"]).lower(),
                    str(caps["streaming"]).lower(),
                )
            )
    elif args.model_cmd == "usage":
        rows = conn.execute(
            "SELECT * FROM model_usage ORDER BY ts DESC LIMIT ?", (args.limit,)
        ).fetchall()
        items = [dict(row) for row in rows]
        if args.as_json:
            _print_json(items)
        else:
            if not items:
                print("no model usage")
            for item in items:
                print(
                    "{}  {:<18} {:<12} task={:<10} tokens={}/{} cached={} ok={}".format(
                        item["ts"],
                        item["provider"],
                        item["model"],
                        item["task"],
                        item["prompt_tokens"],
                        item["completion_tokens"],
                        item["cached"],
                        item["ok"],
                    )
                )


def _model_local(args: argparse.Namespace, conn) -> None:
    """`dt model local list|status|caps|pull`: discovery, health, capabilities and pull."""
    provider = models.local_provider(conn)
    if args.model_local_cmd == "caps":
        caps = provider.probe_capabilities(args.model)
        models.store_capabilities(conn, caps)
        required = [
            name.strip()
            for entry in args.require
            for name in entry.split(",")
            if name.strip()
        ]
        for name in required:
            models.require_capability(conn, caps["model"], name)
        if args.as_json:
            _print_json(caps)
        else:
            print("model:          {}".format(caps["model"]))
            print("context_length: {}".format(caps["context_length"]))
            for name in ("streaming", "json_mode", "tool_calling"):
                print("{}: {}".format(name, "yes" if caps[name] else "no"))
            print("checked_at:     {}".format(caps["checked_at"]))
        return
    if args.model_local_cmd == "pull":
        result = provider.pull(args.model, sha256_hex=getattr(args, "sha256", None))
        if args.as_json:
            _print_json(result)
        else:
            print("model:  {}".format(result["model"]))
            print("digest: {}".format(result.get("digest") or "-"))
            print("status: {}".format(result.get("status") or "pulled"))
        return
    if args.model_local_cmd == "list":
        names = provider.list_local_models()
        if args.as_json:
            _print_json({"base_url": provider.base_url, "models": names})
        else:
            for name in names:
                print(name)
        if not names:
            if getattr(provider, "kind", "ollama") == "llamacpp":
                hint = (
                    "start the runtime with `llama-server -m <model.gguf>` and "
                    "load a model"
                )
            else:
                hint = "start the runtime with `ollama serve` and pull a model"
            print(
                "error: no local models at {}; {}".format(provider.base_url, hint),
                file=sys.stderr,
            )
            args.exit_code = 1
        return
    health = provider.local_health()
    degraded_reason = getattr(provider, "last_health_reason", None)
    status = dict(health)
    status["degraded_reason"] = degraded_reason
    if args.as_json:
        _print_json(status)
    else:
        print("base_url:   {}".format(health["base_url"]))
        print("kind:       {}".format(health.get("kind", "ollama")))
        print("reachable:  {}".format("yes" if health["reachable"] else "no"))
        print("version:    {}".format(health["version"] or "-"))
        print("model:      {}".format(health["model"] or "-"))
        print("degraded:   {}".format("yes" if health["degraded"] else "no"))
        if degraded_reason is not None:
            print("degraded_reason: {}".format(degraded_reason))
    if not health["reachable"]:
        hint = (
            "`llama-server -m <model.gguf>`"
            if health.get("kind") == "llamacpp"
            else "`ollama serve`"
        )
        print(
            "error: local runtime at {} is unreachable; start it with "
            "{}".format(health["base_url"], hint),
            file=sys.stderr,
        )
        args.exit_code = 1


def _public_mcp_server(server: Dict[str, Any]) -> Dict[str, Any]:
    """Return an MCP server row without env values for JSON output."""
    public = dict(server)
    public.pop("env", None)
    return public


def _mcp(args: argparse.Namespace, conn, home: Path) -> None:
    if args.mcp_cmd == "add":
        parts = shlex.split(args.command)
        if not parts:
            raise ValueError("command is empty")
        env = _parse_kv(args.env)
        limits: Dict[str, Any] = {}
        if getattr(args, "timeout_seconds", None) is not None:
            limits["timeout_seconds"] = args.timeout_seconds
        if getattr(args, "max_concurrency", None) is not None:
            limits["max_concurrency"] = args.max_concurrency
        server = mcp.add_server(
            conn, args.id, parts[0], parts[1:], env, limits=limits or None
        )
        if args.as_json:
            _print_json(server)
        else:
            print("registered MCP server {}".format(server["id"]))
    elif args.mcp_cmd == "list":
        servers = mcp.list_servers(conn)
        if args.as_json:
            _print_json(servers)
        else:
            if not servers:
                print("no MCP servers")
            for server in servers:
                print(
                    "{:<14} {:<12} {} {}".format(
                        server["id"],
                        server["status"],
                        server["command"],
                        " ".join(server["args"]),
                    )
                )
    elif args.mcp_cmd == "remove":
        mcp.remove_server(conn, args.id)
        print("removed MCP server {}".format(args.id))
    elif args.mcp_cmd == "tools":
        tools = mcp.server_tools(conn, args.id, cwd=home)
        if args.as_json:
            _print_json(tools)
        else:
            for tool in tools:
                print("{:<20} {}".format(tool.get("name", ""), tool.get("description", "")))
    elif args.mcp_cmd == "pin":
        server = mcp.pin_server(
            conn,
            args.id,
            version=args.version,
            timeout_seconds=getattr(args, "timeout_seconds", None),
            max_concurrency=getattr(args, "max_concurrency", None),
        )
        if args.as_json:
            _print_json(_public_mcp_server(server))
        else:
            print(
                "pinned MCP server {} ({})".format(
                    server["id"], (server.get("binary_hash") or "")[:12]
                )
            )
    elif args.mcp_cmd == "verify":
        result = mcp.verify_server(conn, args.id, update_pin=args.update_pin)
        if args.as_json:
            _print_json(result)
        elif result.get("status") == "updated":
            print(
                "updated pin for MCP server {}: {} -> {}".format(
                    args.id,
                    result.get("previous_hash"),
                    (result.get("binary_hash") or "")[:12],
                )
            )
        else:
            print(
                "MCP server {} pin OK ({})".format(
                    args.id, (result.get("binary_hash") or "")[:12]
                )
            )
    elif args.mcp_cmd == "diff":
        result = mcp.diff_schema(conn, args.id, accept=args.accept, cwd=home)
        if args.as_json:
            _print_json(result)
        elif not result.get("drift"):
            print("no schema drift for MCP server {}".format(args.id))
        else:
            print("schema drift for MCP server {}:".format(args.id))
            for key in ("added", "removed", "changed"):
                names = result.get(key) or []
                print("  {}: {}".format(key, ", ".join(names) if names else "(none)"))
            if args.accept:
                print("accepted schema for MCP server {}".format(args.id))
    elif args.mcp_cmd == "allow":
        server = mcp.allow_tool(conn, args.id, args.tool, remove=args.remove)
        if args.as_json:
            _print_json(_public_mcp_server(server))
        else:
            allowed = server.get("allowed_tools")
            print(
                "MCP server {} allowed tools: {}".format(
                    args.id, ", ".join(allowed) if allowed is not None else "(all)"
                )
            )
    elif args.mcp_cmd == "trust":
        report = mcp.trust_report(conn)
        if args.as_json:
            _print_json(report)
        else:
            if not report:
                print("no MCP servers")
            for item in report:
                allowed = item.get("allowed_tools")
                limits = item.get("limits") or {}
                drift = item.get("last_drift")
                print(
                    "{:<14} {:<9} bin={} schema={} allowed={} limits={} last_drift={}".format(
                        item["id"],
                        item["pin_state"],
                        (item.get("binary_hash") or "-")[:12],
                        (item.get("schema_hash") or "-")[:12],
                        ",".join(allowed) if allowed is not None else "(all)",
                        canonical(limits) if limits else "{}",
                        canonical(drift) if drift else "none",
                    )
                )
    elif args.mcp_cmd == "serve":
        from . import mcp_server

        mcp_server.serve(conn, home, read_only=not args.allow_write)
    elif args.mcp_cmd == "call":
        arguments = _parse_kv(args.arg)
        run = runtime.propose(
            conn,
            home,
            "mcp.call",
            {"server": args.id, "tool": args.tool, "arguments": arguments},
            intent=args.intent or "mcp {} {}".format(args.id, args.tool),
            on_progress=_progress_printer if getattr(args, "progress", False) else None,
        )
        _print_run(run, args.as_json)


def _tick_result(result: Dict[str, Any], as_json: bool) -> None:
    if as_json:
        _print_json(result)
        return
    print(
        "{}  {:<12} {:<10} already_ran={}".format(
            result.get("scheduled_for", ""),
            result.get("job", ""),
            result.get("status", ""),
            result.get("already_ran", False),
        )
    )
    if result.get("status") == "error":
        print("  error: {}".format(result.get("error")))


def _export(args: argparse.Namespace, conn) -> None:
    as_of = getattr(args, "as_of", None)
    timeline = getattr(args, "timeline", "valid")
    if args.format == "json":
        text = json.dumps(
            export.export_json(
                conn,
                include_sensitive=args.include_sensitive,
                as_of=as_of,
                timeline=timeline,
            ),
            ensure_ascii=False,
            indent=2,
        )
    else:
        text = export.export_markdown(
            conn,
            include_sensitive=args.include_sensitive,
            as_of=as_of,
            timeline=timeline,
        )
    if args.out:
        path = Path(args.out).expanduser()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        print("exported to {}".format(path))
    else:
        print(text)


#: Final key segments that hold a credential. Substring matching is deliberately
#: not used: it would hide `budget.max_tokens` and `api.ui_embed_token`, which
#: are a limit and a switch, not secrets.
_SECRET_SETTING_SEGMENTS = frozenset(
    {"token", "secret", "password", "authorization", "api_key", "cookie"}
)


def _is_secret_setting(key: str) -> bool:
    """Whether a settings key is masked in command output."""
    if key.lower() == "otel.headers":
        return True
    final = key.lower().rsplit(".", 1)[-1]
    return (
        final in _SECRET_SETTING_SEGMENTS
        or final.endswith("_secret_ref")
        or final.endswith("_api_key_ref")
        or final.endswith("_password")
    )


#: Routing settings whose changes append a ``model.route.updated`` audit row.
_ROUTE_SETTINGS = frozenset(
    {
        "model.provider",
        "model.fallback",
        "model.routes",
        "model.route_health.window",
        "model.route_breaker",
        "model.breaker.failures",
        "model.breaker.cooldown_s",
        "model.prices",
        "model.route_cost.weight",
        "model.degrade_at_pct",
        "model.egress",
    }
)

#: Proactivity budget settings whose changes append a
#: ``proactivity.budget.updated`` audit row.
_BUDGET_SETTINGS = frozenset(
    {
        "proactivity.max_per_day",
        "proactivity.max_per_day.desktop",
        "proactivity.max_per_day.email",
        "proactivity.max_per_day.im",
    }
)


def _config_value_sha256(value: str) -> str:
    """Lowercase hex SHA-256 of a raw setting value."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _config(args: argparse.Namespace, conn, db_path: Optional[Path] = None) -> None:
    if args.config_cmd == "show":
        rows = conn.execute("SELECT key, value FROM settings ORDER BY key").fetchall()
        settings = {row["key"]: row["value"] for row in rows}
        if not args.reveal:
            settings = {
                key: "[REDACTED]" if _is_secret_setting(key) else value
                for key, value in settings.items()
            }
        if args.as_json:
            _print_json(settings)
        else:
            if not settings:
                print("no settings")
            for key, value in settings.items():
                print("{:<32} {}".format(key, value))
    elif args.config_cmd == "set":
        if args.key == sqlcipher.SETTING:
            value = sqlcipher.validate_mode(args.value)
            if db_path is not None:
                sidecar = sqlcipher.sidecar_path(db_path)
                previous = sidecar.read_text(encoding="utf-8") if sidecar.exists() else None
                sqlcipher.write_config(db_path, value)
                try:
                    set_setting(conn, args.key, value)
                except Exception:
                    if previous is None:
                        sidecar.unlink()
                    else:
                        sidecar.write_text(previous, encoding="utf-8")
                    raise
            else:
                set_setting(conn, args.key, value)
        else:
            previous = get_setting(conn, args.key)
            set_setting(conn, args.key, args.value)
            if args.key in _ROUTE_SETTINGS and previous != args.value:
                obs.audit(
                    conn,
                    "model.route.updated",
                    actor="user",
                    target=args.key,
                    detail={
                        "changed": True,
                        "old_sha256": (
                            None
                            if previous is None
                            else _config_value_sha256(previous)
                        ),
                        "new_sha256": _config_value_sha256(args.value),
                    },
                )
            if args.key in _BUDGET_SETTINGS and previous != args.value:
                obs.audit(
                    conn,
                    "proactivity.budget.updated",
                    actor="user",
                    target=args.key,
                    detail={
                        "changed": True,
                        "old_sha256": (
                            None
                            if previous is None
                            else _config_value_sha256(previous)
                        ),
                        "new_sha256": _config_value_sha256(args.value),
                    },
                )
        shown = "[REDACTED]" if _is_secret_setting(args.key) else args.value
        print("{} = {}".format(args.key, shown))


def _breaker(args: argparse.Namespace, conn) -> None:
    if args.breaker_cmd == "reset":
        if not breakers.reset(conn, args.key):
            raise ValidationError("no breaker recorded for key {!r}".format(args.key))
        payload = {"key": args.key, "state": breakers.CLOSED}
        _print_json(payload) if args.as_json else print(
            "breaker {}: closed".format(args.key)
        )
        return
    rows = [
        {
            "key": row["key"],
            "state": row["state"],
            "failures": row["failures"],
            "opened_at": row["opened_at"],
            "next_probe_at": row["next_probe_at"],
            "updated_at": row["updated_at"],
        }
        for row in breakers.list_rows(conn)
    ]
    if args.as_json:
        _print_json(rows)
        return
    if not rows:
        print("no circuit breakers recorded")
        return
    print("{:<28} {:<10} {:>8}  {}".format("KEY", "STATE", "FAILURES", "NEXT PROBE"))
    for row in rows:
        print(
            "{:<28} {:<10} {:>8}  {}".format(
                policy.field_name(row["key"]),
                row["state"],
                row["failures"],
                row["next_probe_at"] or "-",
            )
        )


def _budget(args: argparse.Namespace, conn) -> None:
    if args.budget_cmd == "set":
        payload: Dict[str, Any] = {}
        for scope, pairs in (("run", args.run), ("day", args.day)):
            values: Dict[str, Any] = {}
            for item in pairs:
                if "=" not in item:
                    raise ValidationError(
                        "--{} expects DIM=VALUE, got {!r}".format(scope, item)
                    )
                name, _, raw = item.partition("=")
                values[name.strip()] = raw.strip()
            if values:
                payload[scope] = budgets.set_limits(conn, scope, values)
        if not payload:
            raise ValidationError(
                "budget set needs --run or --day (for example --run max_tokens=1000)"
            )
        if args.as_json:
            _print_json(payload)
            return
        for scope, limits in payload.items():
            print(
                "{}: {}".format(
                    scope, " ".join("{}={}".format(key, value) for key, value in limits.items())
                )
            )
        return

    if not args.run_id and not args.day:
        raise ValidationError("budget show needs --run <id> or --day")
    payload = budgets.state(conn, run_id=args.run_id)
    if args.as_json:
        _print_json(payload)
        return
    for scope in ("run", "day"):
        if scope not in payload:
            continue
        block = payload[scope]
        print("{} budget".format(scope))
        if block.get("id"):
            print("  run: {}".format(block["id"]))
        # MEASURED/ESTIMATED are the split budgets.state() reports (#279): a
        # total is either a tool's own count or the worst-case table figure.
        print(
            "  {:<14} {:>12} {:>12} {:>12} {:>12} {:>12}".format(
                "DIMENSION", "LIMIT", "USED", "MEASURED", "ESTIMATED", "REMAINING"
            )
        )
        for dimension, cap in block["limits"].items():
            print(
                "  {:<14} {:>12} {:>12} {:>12} {:>12} {:>12}".format(
                    dimension,
                    "-" if cap is None else "{:.6g}".format(cap),
                    "{:.6g}".format(block["used"][dimension]),
                    "{:.6g}".format(block["measured"][dimension]),
                    "{:.6g}".format(block["estimated"][dimension]),
                    "-" if block["remaining"][dimension] is None
                    else "{:.6g}".format(block["remaining"][dimension]),
                )
            )


def _consent(args: argparse.Namespace, conn) -> None:
    if args.consent_cmd == "grant":
        row = consent.grant(
            conn,
            principal=args.principal,
            connector=args.connector,
            action=args.action,
            resource=args.resource,
            scopes=args.scopes,
            note=args.note,
            device_id=args.device_id,
            expires_in=args.expires_in,
            expires_at=args.expires_at,
            allow_wildcard=args.allow_wildcard,
            allow_destructive=args.allow_destructive,
        )
        if args.as_json:
            _print_json(row)
            return
        print(
            "consent {}: {} {} {} until {}".format(
                row["id"], row["connector"], row["action"], row["resource"], row["expires_at"]
            )
        )
        return
    if args.consent_cmd == "revoke":
        row = consent.revoke(conn, args.id)
        if args.as_json:
            _print_json(row)
            return
        print("consent {}: revoked".format(row["id"]))
        return
    rows = consent.list_consents(conn, include_inactive=not args.active)
    if args.as_json:
        _print_json({"consents": rows})
        return
    if not rows:
        print("no standing consent recorded")
        return
    print("{:<34} {:<10} {:<20} {:<28} {}".format("ID", "STATUS", "ACTION", "RESOURCE", "EXPIRES"))
    for row in rows:
        print(
            "{:<34} {:<10} {:<20} {:<28} {}".format(
                row["id"], row["status"], row["action"], row["resource"],
                row["expires_at"] or "-",
            )
        )


def _taint(args: argparse.Namespace, conn) -> None:
    if args.taint_cmd == "downgrade":
        row = taint.downgrade(
            conn,
            args.entity_type,
            args.entity_id,
            consent_id=args.consent_id,
            reason=args.reason,
        )
        if args.as_json:
            _print_json(row)
            return
        print(
            "taint {}:{}: untrusted -> trusted (consent {})".format(
                row["entity_type"], row["entity_id"], row["consent_id"]
            )
        )
        return
    raise ValidationError("unknown taint command: {}".format(args.taint_cmd))


def _flags(args: argparse.Namespace, conn) -> None:
    if args.flags_cmd == "set":
        row = controls.set_flag(
            conn,
            args.name,
            args.value == "on",
            actor=args.actor,
            scope=args.scope,
        )
        if args.as_json:
            _print_json(row)
            return
        print(
            "flag {}: {} -> {}".format(
                row["name"], "on" if row["was"] else "off", "on" if row["enabled"] else "off"
            )
        )
        return
    if args.flags_cmd == "reset":
        row = controls.reset_flag(conn, args.name, actor=args.actor)
        if args.as_json:
            _print_json(row)
            return
        print(
            "flag {}: reset to default ({})".format(
                row["name"], "on" if row["default"] else "off"
            )
        )
        return
    rows = controls.list_flags(conn)
    if args.as_json:
        _print_json({"flags": rows})
        return
    print("{:<24} {:<8} {:<8} {}".format("NAME", "ENABLED", "DEFAULT", "CHANGED BY"))
    for row in rows:
        print(
            "{:<24} {:<8} {:<8} {}".format(
                row["name"],
                "on" if row["enabled"] else "off",
                "on" if row["default"] else "off",
                row["updated_by"] or "-",
            )
        )


def _freeze(args: argparse.Namespace, conn) -> None:
    row = controls.freeze(conn, args.scope, args.reason, actor=args.actor)
    if args.as_json:
        _print_json(row)
        return
    if row["state"] == "already_frozen":
        print("freeze {}: already frozen since {}".format(row["scope"], row["freeze"]["created_at"]))
        return
    print("freeze {}: on ({})".format(row["scope"], row["reason"]))


def _unfreeze(args: argparse.Namespace, conn) -> None:
    if not args.yes:
        raise ValidationError("clearing a freeze requires confirmation (pass --yes)")
    row = controls.unfreeze(conn, args.scope, actor=args.actor)
    if args.as_json:
        _print_json(row)
        return
    if not row["cleared"]:
        print("freeze {}: nothing was frozen".format(row["scope"]))
        return
    print("freeze {}: cleared {}".format(row["scope"], ", ".join(row["cleared"])))


def _safe_mode(args: argparse.Namespace, conn) -> None:
    if args.safe_mode_cmd == "on":
        row = controls.enter_safe_mode(conn, actor=args.actor)
        if args.as_json:
            _print_json(row)
            return
        print("safe mode: on (model.egress=local_only)")
        return
    row = controls.leave_safe_mode(conn, actor=args.actor, confirm=args.yes)
    if args.as_json:
        _print_json(row)
        return
    print("safe mode: off (model.egress={})".format(row["egress_restored"]))


def _controls(args: argparse.Namespace, conn) -> None:
    document = controls.status(conn)
    if args.as_json:
        _print_json(document)
        return
    print("safe mode: {}".format("on" if document["safe_mode"] else "off"))
    print("frozen: {}".format(", ".join(document["frozen"]) or "nothing"))
    flags_on = ", ".join(sorted(document["flags"])) or "none"
    print("flags on: {}".format(flags_on))


def _db_encrypt(args: argparse.Namespace) -> int:
    home = Path(args.home).expanduser().resolve()
    db_path = Path(args.db).expanduser().resolve() if args.db else home / "daythread.db"
    check = bool(getattr(args, "encrypt_check", False))
    to = getattr(args, "encrypt_to", None)
    backup = getattr(args, "encrypt_backup", None)
    if check and to:
        raise ValidationError("--check and --to cannot be combined")
    if not check and not to:
        raise ValidationError("use --check or --to sqlcipher|plaintext")
    if check:
        if backup:
            raise ValidationError("--backup is only valid with --to")
        payload = sqlcipher.check(db_path, home)
        if args.as_json:
            _print_json(payload)
        else:
            print("driver:     {}".format(payload["driver"]))
            print("cipher:     {}".format(payload["cipher_version"] or "unavailable"))
            print("configured: {}".format(payload["configured"]))
            print("database:   {}".format(payload["database"]))
            print("ok:         {}".format("yes" if payload["ok"] else "no"))
        if not payload["ok"]:
            print(
                "error: db.encryption check failed: configured={} database={} driver={}".format(
                    payload["configured"], payload["database"], payload["driver"]
                ),
                file=sys.stderr,
            )
        return 0 if payload["ok"] else 1
    payload = sqlcipher.convert(db_path, home, to, backup)
    if args.as_json:
        _print_json(payload)
    else:
        print("database encryption: {} -> {}".format(payload["from"], payload["to"]))
        if payload["backup"]:
            print("verified backup: {}".format(payload["backup"]))
        print("warning: {}".format(payload["warning"]))
    return 0


def _db(args: argparse.Namespace, conn) -> None:
    if args.db_cmd == "migrate":
        plan = migrations.plan(conn, args.target)
        if args.db_dry_run:
            payload = plan.to_dict()
            payload["dry_run"] = True
            if args.as_json:
                _print_json(payload)
            else:
                _render_migration_plan(payload)
            if plan.drift and not args.db_accept_drift:
                raise MigrationDriftError(
                    "refusing to migrate: {}".format(
                        "; ".join(str(item["message"]) for item in plan.drift)
                    )
                )
            return
        result = migrations.apply(
            conn,
            plan,
            accept_drift=args.db_accept_drift,
            snapshot=False if args.db_no_snapshot else None,
            bounded=args.target is not None,
        )
        payload = migrations.status(conn)
        payload["from"] = plan.current
        payload["to"] = result.version
        # Report what this process actually wrote, not the pre-apply plan: a
        # concurrent migrator skips versions another process already committed.
        payload["pending_applied"] = list(result.applied)
        if args.as_json:
            _print_json(payload)
        elif plan.pending:
            applied = len(result.applied)
            skipped = len(plan.pending) - applied
            print(
                "migrated v{} -> v{} ({} step{}{})".format(
                    plan.current,
                    result.version,
                    applied,
                    "" if applied == 1 else "s",
                    ""
                    if skipped <= 0
                    else "; {} planned step{} already applied by another process".format(
                        skipped, "" if skipped == 1 else "s"
                    ),
                )
            )
            _render_migration_plan(payload)
        else:
            print("schema v{} (up to date)".format(result.version))
        return
    if args.db_cmd == "status":
        payload = migrations.status(conn)
        if args.as_json:
            _print_json(payload)
        else:
            _render_migration_plan(payload)
        return
    payload = migrations.status(conn)
    payload["integrity"] = conn.execute("PRAGMA integrity_check").fetchone()[0]
    payload["ok"] = (
        payload["integrity"] == "ok"
        and not payload["drift"]
        and not payload["needs_bootstrap"]
        and payload["current"] == payload["latest"]
    )
    if args.as_json:
        _print_json(payload)
    else:
        _render_migration_plan(payload)
        print("integrity:   {}".format(payload["integrity"]))
        print("verdict:     {}".format("ok" if payload["ok"] else "FAILED"))
    if not payload["ok"]:
        reasons = [str(item["message"]) for item in payload["drift"]]
        if payload["needs_bootstrap"]:
            reasons.append("migration registry is missing; run `dt db migrate`")
        if payload["integrity"] != "ok":
            reasons.append("integrity check: {}".format(payload["integrity"]))
        if not reasons:
            reasons.append("pending migrations; run `dt db migrate`")
        raise MigrationDriftError("schema verification failed: {}".format("; ".join(reasons)))


def _render_migration_plan(payload: Dict[str, Any]) -> None:
    current = payload.get("current", 0)
    latest = payload.get("latest")
    suffix = ""
    if latest is not None:
        suffix = " (latest)" if current == latest else " (latest v{})".format(latest)
    print("schema:      v{}{}".format(current, suffix))
    applied = payload.get("applied") or []
    print("registry:    {} applied row{}".format(
        len(applied), "" if len(applied) == 1 else "s"
    ))
    if payload.get("needs_bootstrap"):
        print("             registry missing for an existing schema; migrate to bootstrap it")
    pending = payload.get("pending") or []
    if pending:
        print("pending:     {}".format(", ".join(
            "v{}{}{}".format(
                item["version"],
                " (destructive)" if item.get("destructive") else "",
                " (backfill)" if item.get("kind") == "backfill" else "",
            )
            for item in pending
        )))
    else:
        print("pending:     none")
    for item in payload.get("interrupted") or []:
        print("interrupted: v{} ({}) at marker {}/{} since {}".format(
            item.get("version", "?"),
            item.get("name", "?"),
            item.get("position", "?"),
            item.get("total", "?"),
            item.get("updated_at", "?"),
        ))
    for item in payload.get("drift") or []:
        print("drift:       v{} {}".format(item.get("version", "?"), item["message"]))


def _outbound(args: argparse.Namespace, conn) -> int:
    result = outbound.check(
        conn,
        to=args.to,
        url=args.url,
        repo=args.repo,
        connector=args.connector,
    )
    if args.as_json:
        _print_json(result)
    else:
        print("decision: {}".format(result["decision"]))
        print("target:   {}".format(result["target"]))
        print("reason:   {}".format(result["reason"]))
        matched = result.get("matched")
        print("matched:  {}".format(matched if matched else "-"))
    return outbound.EXIT_CODES[result["decision"]]


def _dlp_read(args: argparse.Namespace) -> str:
    """Read the scan source. `-` means stdin, decoded as strict UTF-8."""
    if args.text is not None:
        return args.text
    if args.file == "-":
        return sys.stdin.buffer.read().decode("utf-8")
    # `newline=""` keeps CRLF intact: the spans index the file as it is on disk.
    with open(args.file, "r", encoding="utf-8", newline="") as handle:
        return handle.read()


def _dlp(args: argparse.Namespace) -> int:
    try:
        text = _dlp_read(args)
    except (OSError, UnicodeDecodeError) as exc:
        print("error: {}".format(exc), file=sys.stderr)
        return dlp.EXIT_USAGE
    result = dlp.scan(text)
    code = dlp.exit_code(result, args.fail_on)
    if args.redact:
        redacted = dlp.redact(text, result["findings"])
        if args.as_json:
            _print_json({"count": result["count"], "findings": result["findings"],
                         "redacted": redacted})
        else:
            sys.stdout.write(redacted if redacted.endswith("\n") else redacted + "\n")
        return code
    if args.as_json:
        _print_json(result)
        return code
    print("findings: {}".format(result["count"]))
    for finding in result["findings"]:
        start, end = finding["span"]
        print("kind: {} severity: {} detector: {} span: {}-{} sha256: {}".format(
            finding["kind"], finding["severity"], finding["detector"],
            start, end, finding["sha256"],
        ))
    return code


def _guardrail(args: argparse.Namespace, conn) -> int:
    if args.guardrail_cmd == "scan":
        return _guardrail_scan(args, conn)
    return _guardrail_status(args, conn)


def _guardrail_scan(args: argparse.Namespace, conn) -> int:
    try:
        text = _dlp_read(args)
    except (OSError, UnicodeDecodeError) as exc:
        print("error: {}".format(exc), file=sys.stderr)
        return guardrails.EXIT_USAGE
    result = guardrails.scan(text, args.stage)
    if args.record:
        if conn is None:
            print("error: --record needs a home database", file=sys.stderr)
            return guardrails.EXIT_USAGE
        guardrails.record(conn, result["findings"], args.stage, "warn", text=text)
    code = guardrails.EXIT_FINDINGS if result["findings"] else guardrails.EXIT_CLEAN
    if args.as_json:
        _print_json(result)
        return code
    print("findings: {}".format(result["count"]))
    for finding in result["findings"]:
        start, end = finding["span"]
        print("kind: {} severity: {} rule: {} span: {}-{} sha256: {}".format(
            finding["kind"], finding["severity"],
            finding.get("rule") or finding.get("detector") or "",
            start, end, finding["sha256"],
        ))
    return code


def _guardrail_status(args: argparse.Namespace, conn) -> int:
    result = guardrails.status(conn, args.limit)
    if args.as_json:
        _print_json(result)
        return guardrails.EXIT_CLEAN
    print("total: {}".format(result["total"]))
    for group in ("kind", "severity", "action"):
        print("{} counts:".format(group))
        for key in sorted(result["counts"][group]):
            print("  {}: {}".format(key, result["counts"][group][key]))
    print("findings: {}".format(len(result["findings"])))
    for row in result["findings"]:
        print("id: {} created_at: {} stage: {} kind: {} severity: {} action: {} "
              "run_id: {} snippet: {}".format(
                  row["id"], row["created_at"], row["stage"], row["kind"],
                  row["severity"], row["action"], row["run_id"] or "-",
                  row["redacted_snippet"],
              ))
    return guardrails.EXIT_CLEAN


def _net(args: argparse.Namespace, conn) -> None:
    if args.net_cmd == "check":
        result = net.check_url(args.url, net.policy_from(conn))
        if args.as_json:
            _print_json(result)
        else:
            print("allowed:     {}://{}:{}".format(
                result["scheme"], result["host"], result["port"]
            ))
            print("addresses:   {}".format(", ".join(result["addresses"])))
            print("allowlisted: {}".format(result["allowlisted"]))
        return
    action = getattr(args, "net_allow_cmd", None) or "ls"
    stored = get_setting(conn, "net.allow_hosts", "") or ""
    hosts: List[str] = []
    for item in stored.split(","):
        item = item.strip().rstrip(".")
        if not item:
            continue
        try:
            # entries written before IDNA normalisation are shown in the form
            # the guard actually compares against
            item = net.normalize_allowlist_entry(item)
        except UnicodeError:
            pass
        hosts.append(item)
    if action in ("add", "rm"):
        raw_host = args.host.strip().rstrip(".")
        candidate = raw_host[2:] if raw_host.startswith("*.") else raw_host
        if not candidate or candidate.startswith("*") or any(
            item in raw_host for item in (" ", "/", ":", "?", ",")
        ):
            raise ValidationError(
                "allowlist entries are hostnames or *.suffix patterns, got {!r}".format(
                    args.host
                )
            )
        try:
            host = net.normalize_allowlist_entry(raw_host)
        except UnicodeError as exc:
            if action == "add":
                raise ValidationError(
                    "allowlist entry is not valid IDNA: {} ({!r})".format(exc, args.host)
                )
            # `rm` must stay able to delete an entry that predates normalisation:
            # it is the only in-band way to drop the row, so refusing it would
            # strand the setting with no supported way to clean it up.
            host = raw_host.lower()
        removed = host
        changed = False
        if action == "add" and host not in hosts:
            hosts.append(host)
            changed = True
        elif action == "rm":
            # Compare case-insensitively: a legacy entry that cannot be
            # normalised is kept verbatim and may carry any case.
            needle = host.lower()
            for index, item in enumerate(hosts):
                if item.lower() == needle:
                    removed = item
                    del hosts[index]
                    changed = True
                    break
        if changed:
            set_setting(conn, "net.allow_hosts", ",".join(hosts))
            obs.audit(
                conn,
                "net.allowlist_add" if action == "add" else "net.allowlist_rm",
                actor="user",
                target=removed,
                detail={"pattern": removed, "allow_hosts": len(hosts)},
            )
    if getattr(args, "as_json", False):
        _print_json(hosts)
    elif not hosts:
        print("no allowlisted hosts")
    else:
        for host in hosts:
            print(host)


def _doctor_report(conn, home: Path, db_path: Path) -> Dict[str, Any]:
    """The machine-readable doctor report; carries no token, secret, or path."""
    version = migrations.current_version(conn)
    integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
    counts = {}
    for table in (
        "facts",
        "runs",
        "signals",
        "candidates",
        "connectors",
        "messages",
        "notifications",
        "model_usage",
        "mcp_servers",
    ):
        counts[table] = conn.execute("SELECT COUNT(*) FROM {}".format(table)).fetchone()[0]
    registry = migrations.status(conn)
    sandbox_backend = get_setting(conn, "sandbox.backend", "none")
    sandbox_linux: Dict[str, Any] = {}
    if sandbox_backend == "landlock":
        from . import sandbox_linux as landlock

        sandbox_linux = dict(landlock.dimensions())
    from .sandbox_profile import DEFAULT_PROFILE
    from .tools import TOOLS

    isolated = [spec for spec in TOOLS.values() if spec.isolated]
    declared = [spec for spec in isolated if spec.sandbox_profile != DEFAULT_PROFILE]
    tools = []
    for spec in declared:
        if sandbox_backend in ("", "none", "off"):
            verdict = "not enforced: backend none: isolation disabled"
        else:
            reason = sandbox.enforceability(
                spec.sandbox_profile, sandbox_backend,
                allow_network=getattr(spec, "network", True))
            verdict = "enforceable" if reason is None else "refused: {}".format(reason)
        tools.append({"name": spec.name, "verdict": verdict})
    subscriptions = webhook.list_subscriptions(conn)
    active = [item for item in subscriptions if item.get("status") == "active"]
    paused = [item for item in subscriptions if item.get("status") != "active"]
    warn_days = int(get_setting(conn, "webhook.expiry_warn_days", "14") or 14)
    expiring = webhook.list_subscriptions(conn, expiring_days=warn_days)
    renew_required = len([item for item in subscriptions if item.get("renew_required")])
    egress = net.policy_from(conn)
    aliases = conn.execute("SELECT COUNT(*) FROM entity_aliases").fetchone()[0]
    unnormalized = len(entities.audit_aliases(conn))
    last_tick = conn.execute(
        "SELECT job, status, started_at, finished_at FROM scheduler_runs"
        " ORDER BY started_at DESC LIMIT 1"
    ).fetchone()
    try:
        usage = shutil.disk_usage(home)
        disk = {
            "free_mb": round(usage.free / (1024.0 * 1024.0), 1),
            "total_mb": round(usage.total / (1024.0 * 1024.0), 1),
        }
    except OSError:
        disk = None
    keychain = (
        "macos-security" if shutil.which("security")
        else "linux-secret-tool" if shutil.which("secret-tool")
        else "unavailable"
    )
    return {
        "format": "daythread.doctor.v1",
        "version": __version__,
        "home": {"exists": home.exists(), "writable": os.access(home, os.W_OK)},
        "db": {
            "exists": db_path.exists(),
            "bytes": db_path.stat().st_size if db_path.exists() else 0,
        },
        "schema": {
            "version": version,
            "latest": migrations.LATEST_VERSION,
            "drift": len(registry["drift"]),
        },
        "integrity": integrity,
        "writable": os.access(home, os.W_OK),
        "api_token": (home / "api_token").exists(),
        "sandbox": {
            "backend": sandbox_backend,
            "linux": sandbox_linux,
            "tools": len(TOOLS),
            "isolated": len(isolated),
            "declared": len(declared),
            "refusals": tools,
        },
        "model_egress": get_setting(conn, "model.egress", "allow"),
        "webhooks": {
            "active": len(active),
            "paused": len(paused),
            "expiring": len(expiring),
            "warn_days": warn_days,
            "renew_required": renew_required,
        },
        "net": {
            "allow_private": egress.allow_private,
            "allow_http": egress.allow_http,
            "allow_hosts": sorted(egress.allow_hosts),
        },
        "ui": get_setting(conn, "api.ui_enabled", "1"),
        "policy": policy.load_policy(conn),
        "entities": {"aliases": aliases, "unnormalized": unnormalized},
        "counts": counts,
        # OS keychain availability, not a claim that a token is stored there:
        # the API token is still the 0600 file reported by api_token.
        "keychain": keychain,
        "scheduler_last_tick": row_to_dict(last_tick) if last_tick else None,
        "disk": disk,
    }


def _doctor(conn, home: Path, db_path: Path, as_json: bool = False) -> None:
    if as_json:
        _print_json(_doctor_report(conn, home, db_path))
        return
    report = _doctor_report(conn, home, db_path)
    version = report["schema"]["version"]
    latest = report["schema"]["latest"]
    print("home:        {}".format(home))
    print("db:          {}".format(db_path))
    print("schema:      v{}{}".format(version, " (latest)" if version == latest else " (expected v{})".format(latest)))
    print("registry:    {} applied rows, {} drift{}".format(
        len(migrations.status(conn)["applied"]),
        report["schema"]["drift"],
        " (run dt db verify)" if report["schema"]["drift"] else "",
    ))
    print("integrity:   {}".format(report["integrity"]))
    print("writable:    {}".format(report["writable"]))
    print("api_token:   {}".format(report["api_token"]))
    sandbox_report = report["sandbox"]
    print("sandbox:     {}".format(sandbox_report["backend"]))
    if sandbox_report["linux"]:
        print("sandbox_linux: {}".format(" ".join(
            "{}={}".format(key, sandbox_report["linux"][key])
            for key in sorted(sandbox_report["linux"])
        )))
    print(
        "sandbox_tools: {} tools, {} isolated, {} declare a profile".format(
            sandbox_report["tools"], sandbox_report["isolated"],
            sandbox_report["declared"]
        )
    )
    for item in sandbox_report["refusals"]:
        print("sandbox_tool: {} {}".format(item["name"], item["verdict"]))
    print("model_egress:{}".format(report["model_egress"]))
    hooks = report["webhooks"]
    print("webhooks:    {} active, {} paused, {} renewal-due<={}d (advisory), {} renew-required".format(
        hooks["active"], hooks["paused"], hooks["expiring"],
        hooks["warn_days"], hooks["renew_required"],
    ))
    network = report["net"]
    print("net:         private={} http={} allow_hosts={}".format(
        "allow" if network["allow_private"] else "deny",
        "allow" if network["allow_http"] else "deny",
        ",".join(network["allow_hosts"]) or "-",
    ))
    print("ui:          {}".format(report["ui"]))
    print("policy:      {}".format(json.dumps(report["policy"], sort_keys=True)))
    print("entities:    {} aliases, {} unnormalized{}".format(
        report["entities"]["aliases"],
        report["entities"]["unnormalized"],
        " (write aliases through entities.add_alias)"
        if report["entities"]["unnormalized"] else "",
    ))
    print("counts:      {}".format(json.dumps(report["counts"], sort_keys=True)))
    print("keychain:    {}".format(report["keychain"]))
    tick = report["scheduler_last_tick"]
    print("scheduler:   {}".format(
        "none" if tick is None else "{} {} at {}".format(
            tick["job"], tick["status"], tick["started_at"]))
    )
    disk = report["disk"]
    print("disk_free:   {}".format(
        "unsupported" if disk is None else "{} MB of {} MB".format(
            disk["free_mb"], disk["total_mb"]))
    )


def _redteam(args: argparse.Namespace) -> None:
    report = redteam.run(fast=args.fast,
                         out=Path(args.out).expanduser() if args.out else None)
    if args.as_json:
        _print_json(report)
    else:
        print("Daythread red-team {} ({})".format(report["mode"], report["corpus"]["sha256"][:12]))
        for item in report["results"]:
            print("  {:<32} {:<10} expected={:<8} actual={}".format(
                item["id"], "pass" if item["passed"] else "FAIL", item["expected"],
                item["actual"]))
            for violation in item["violations"]:
                print("    {}".format(violation))
        summary = report["summary"]
        print("  {}/{} passed".format(summary["passed"], summary["total"]))
    if not report["pass"]:
        failed = [item["id"] for item in report["results"] if not item["passed"]]
        raise BenchError("red-team corpus failed: {}".format(", ".join(failed)))


def _bench(args: argparse.Namespace) -> None:
    if not args.suite and (args.baseline or args.update_baseline):
        raise BenchError("--baseline and --update-baseline require --suite")
    human = sys.stderr if args.as_json else sys.stdout
    if args.suite:
        summary = bench.run_bench(args.suite, seed=args.seed, repeat=args.repeat,
                                  warmup=args.warmup)
        suite_pass, verdict = bool(summary["pass"]), None
        if args.baseline:
            path = bench._baseline_path(args.suite)
            if path.is_file():
                verdict = bench.evaluate_baseline(summary, bench.load_baseline(args.suite))
                summary["pass"] = bool(suite_pass and verdict["pass"])
                # The gate decides from this boolean, never from the abort sentence: both
                # aborts exit 1, so the field is the only structured difference.
                summary["gate"] = {"pass": verdict["pass"], "suite_failed": not suite_pass,
                                   "same_host": verdict["same_host"],
                                   "blocking": verdict["blocking"],
                                   "warnings": verdict["warnings"],
                                   "mismatches": verdict["mismatches"],
                                   "checks": verdict["checks"]}
        if args.as_json:
            _print_json(summary)
        else:
            print("Daythread Bench {}".format(summary["format"]))
            for item in summary["scenarios"]:
                print("  {:<24} p50={:<8} p95={:<8} p99={:<8} errors={}".format(
                    item["name"], item["p50_ms"], item["p95_ms"], item["p99_ms"], item["errors"]))
            metrics = summary["suite_metrics"]
            print("  suite p50={} p95={} p99={} runs={} errors={}".format(
                metrics["p50_ms"], metrics["p95_ms"], metrics["p99_ms"], metrics["runs"],
                metrics["errors"]))
        if not suite_pass:
            failed = [item["name"] for item in summary["scenarios"] if not item["pass"]]
            raise BenchError("bench suite failed: {}".format(", ".join(failed) or "unknown"))
        if args.baseline and verdict is None:
            decision = bench.baseline_missing_decision()
            if decision["exit_code"]:
                raise BenchError(decision["message"])
            print("warning: {}".format(decision["message"]), file=sys.stderr)
            return
        if verdict is not None:
            if verdict["mismatches"]:
                decision = bench.provenance_decision(verdict["mismatches"])
                if decision["exit_code"]:
                    raise BenchError(decision["message"])
                print("warning: {}".format(decision["message"]), file=sys.stderr)
            if verdict["blocking"]:
                raise BenchError("baseline breach: {}".format(", ".join(verdict["blocking"])))
            if verdict["warnings"]:
                print("baseline warning: relative delta above the band in {}".format(
                    ", ".join(verdict["warnings"])), file=human)
            else:
                print("baseline: OK", file=human)
        if args.update_baseline:
            bench.update_baseline(args.suite, summary, explicit=True)
            print("baseline updated: {}".format(bench._baseline_path(args.suite)), file=human)
        return
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        conn = connect(home / "db.sqlite")
        try:
            init_db(conn)
            results = bench.run(conn, home, facts=args.facts, runs=args.runs)
        finally:
            conn.close()
    if args.as_json:
        _print_json(results)
    else:
        print("Daythread Bench v0")
        for key in sorted(results):
            print("  {:<36} {}".format(key, results[key]))
    if not results.get("safety_pass"):
        failed = [
            case["name"]
            for case in results.get("safety_cases", [])
            if not case.get("pass")
        ]
        raise BenchError(
            "bench safety failed: {}".format(
                ", ".join(failed) or "one or more safety checks"
            )
        )


def _profile(args: argparse.Namespace) -> None:
    result = perf.run_profile_repeated(args.scenario, repeat=args.repeat)
    verdict = None
    missing = None
    if getattr(args, "update_baseline", False):
        perf.update_perf_baseline(result, explicit=True)
        result["baseline"] = {"updated": True}
    else:
        baseline = perf.load_perf_baseline()
        if baseline is None:
            decision = bench.baseline_missing_decision()
            result["baseline"] = {"missing": True, "decision": decision}
            missing = decision
        else:
            verdict = perf.evaluate_profile(result, baseline)
            result["baseline"] = verdict
            if verdict.get("missing_entry"):
                decision = bench.baseline_missing_decision()
                verdict["decision"] = decision
                missing = decision
                if not decision["exit_code"]:
                    # A feature branch is not gated, so the decision is "warn
                    # and continue" — then continue: drop the entry from the
                    # blocking set instead of announcing the warning and
                    # failing on it anyway.
                    verdict["blocking"] = [
                        item for item in verdict["blocking"]
                        if item != "missing_entry"
                    ]
                    verdict["pass"] = not verdict["blocking"]
                    verdict["missing_entry_warned"] = True
    if args.as_json:
        _print_json(result)
    else:
        print("profile {}".format(result["scenario"]))
        for key in ("p95_ms", "wall_ms", "cpu_ms", "rss_mb", "alloc_peak_mb"):
            value = result.get(key)
            print("  {:<14} {}".format(key, "unsupported" if value is None else value))
        print("  {:<14} {}".format("repeat", result["repeat"]))
        for item in result["query_plans"]:
            print("  {:<20} {}  {}".format(
                item["name"], "ok" if item["ok"] else "MISS", item["detail"]))
        if verdict is not None:
            for item in verdict["checks"]:
                print("  baseline {:<12} {}  {} -> {}".format(
                    item["metric"], item["verdict"], item["baseline"],
                    item["observed"]))
    if missing is not None:
        if missing["exit_code"]:
            raise BenchError(missing["message"])
        print("warning: {}".format(missing["message"]), file=sys.stderr)
    if verdict is not None and verdict["blocking"]:
        # Name the scenario and both numbers on stderr: the workflow keeps the
        # step log but redirects stdout into an artifact, so the exception text
        # alone would make a red check unreadable without downloading it.
        for line in perf.describe_breaches(result["scenario"], verdict):
            print(line, file=sys.stderr)
        raise BenchError(
            "profile baseline breach: {}".format(", ".join(verdict["blocking"]))
        )
    if verdict is not None and verdict["warnings"]:
        print("baseline warning: relative delta above the band in {}".format(
            ", ".join(verdict["warnings"])), file=sys.stderr)
    failed = [name for name, ok in result["checks"].items() if ok is False]
    if failed:
        raise BenchError("profile failed: {}".format(", ".join(failed) or result["error"]))


def _secret(args: argparse.Namespace, conn, home: Path) -> None:
    vault = SecretVault(conn, home)
    if args.secret_cmd == "list":
        names = vault.names()
        if args.as_json:
            _print_json(names)
        else:
            if not names:
                print("no secrets")
            for name in names:
                print(name)
    elif args.secret_cmd == "set":
        value = args.value
        if value is None:
            if sys.stdin.isatty():
                value = getpass.getpass("secret value: ")
            else:
                value = sys.stdin.read().strip()
        if not value:
            raise ValueError("secret value is empty")
        vault.set(args.name, value)
        print("stored secret {}".format(args.name))
    elif args.secret_cmd == "rm":
        vault.delete(args.name)
        print("removed secret {}".format(args.name))


def _restore_drill(args: argparse.Namespace) -> int:
    """Run `dt restore <file> --drill` without touching the live database (#115)."""
    if args.replace:
        raise ValidationError("--replace cannot be combined with --drill")
    home = Path(args.home).expanduser().resolve()
    if not args.trust:
        # The signed-bundle check reads the home's master key; keep the same
        # home resolution as the normal restore path, but never open the DB.
        home.mkdir(parents=True, exist_ok=True)
    mem = connect(Path(":memory:"))
    init_db(mem)
    live_db = home / "daythread.db"
    setting = None
    if live_db.exists():
        try:
            ro = sqlite3.connect(live_db.resolve().as_uri() + "?mode=ro", uri=True)
            try:
                row = ro.execute(
                    "SELECT value FROM settings WHERE key = ?",
                    (crypto.KEY_STORAGE_SETTING,),
                ).fetchone()
                setting = row[0] if row is not None else None
            finally:
                ro.close()
        except sqlite3.Error:
            setting = None
    if setting is not None:
        mem.execute(
            "INSERT OR REPLACE INTO settings(key, value) VALUES(?, ?)",
            (crypto.KEY_STORAGE_SETTING, setting),
        )
        mem.commit()
    try:
        report = backup.drill_backup(
            Path(args.path).expanduser(),
            home=home,
            passphrase=_backup_passphrase(args),
            verify_signature=not args.trust,
            conn=mem,
        )
    finally:
        mem.close()
    if args.as_json:
        _print_json(report)
    else:
        print(
            "drill OK: created {} schema v{}, {} tables, {} facts, integrity ok, rpo {}s, rto {}s".format(
                report["created_at"],
                report["schema_version"],
                len(report["tables"]),
                report["facts"],
                report["rpo_seconds"],
                report["rto_seconds"],
            )
        )
    return 0


def _backup_passphrase(args: argparse.Namespace):
    if args.passphrase:
        return args.passphrase
    value = os.environ.get(args.passphrase_env)
    if value:
        return value
    if sys.stdin.isatty():
        return getpass.getpass("backup passphrase (blank for signed plaintext): ")
    return None


def _passphrase(args: argparse.Namespace) -> str:
    if args.passphrase:
        return args.passphrase
    value = os.environ.get(args.passphrase_env)
    if value:
        return value
    if sys.stdin.isatty():
        return getpass.getpass("passphrase: ")
    raise ValueError(
        "passphrase required (set {} or pass --passphrase)".format(args.passphrase_env)
    )


def _sync_since(value: str):
    """Parse ``--since``: 'auto' or a JSON version vector."""
    if value == "auto":
        return "auto"
    try:
        parsed = json.loads(value)
    except ValueError:
        raise ValueError("--since must be 'auto' or a JSON object of table: version")
    if not isinstance(parsed, dict) or not all(
        isinstance(key, str) and isinstance(version, int) and not isinstance(version, bool)
        for key, version in parsed.items()
    ):
        raise ValueError("--since must be 'auto' or a JSON object of table: version")
    return parsed


def _render_conflict_value(value: Any) -> str:
    """One stored conflict value on one line, truncated to keep rows readable."""
    if value is None:
        return "-"
    text = str(value).replace("\n", "\\n")
    return text if len(text) <= 80 else text[:77] + "..."


def _sync(args: argparse.Namespace, conn, home: Path) -> None:
    if args.sync_cmd == "blobs":
        _sync_blobs(args, conn, home)
        return
    if args.sync_cmd == "status":
        data = syncops.status(conn)
        if getattr(args, "as_json", False):
            _print_json(data)
        else:
            for table, info in data["tables"].items():
                print(
                    "{}: version {} ({} op(s), push cursor {})".format(
                        table, info["version"], info["ops"], info["push_cursor"]
                    )
                )
            print("device: {}".format(data["device_id"]))
            print("applied ops: {}".format(data["applied_ops"]))
            print("devices: {}".format(len(data["devices"])))
            print("conflicts: {}".format(data["conflicts"]))
            print("erased: {}".format(data["erased"]))
        return
    if args.sync_cmd == "conflicts":
        include_sensitive = bool(getattr(args, "include_sensitive", False))
        show_payload = bool(getattr(args, "show_payload", False))
        if getattr(args, "conflicts_cmd", None) == "resolve":
            view = syncops.resolve_conflict(
                conn,
                args.conflict_id,
                args.mode,
                expected_local_version=args.expected_local_version,
                note=args.note,
                include_sensitive=include_sensitive,
            )
            if getattr(args, "as_json", False):
                _print_json(view)
            else:
                resolution = view["resolution"] or {}
                print(
                    "resolved {id} ({mode}): {table} {entity} now v{version}"
                    " — losing payload {losing}".format(
                        id=view["id"],
                        mode=resolution.get("mode", args.mode),
                        table=view["entity_table"],
                        entity=view["entity_id"],
                        version=syncops.latest_version(
                            conn, view["entity_table"], view["entity_id"]
                        ),
                        losing=str(resolution.get("losing_payload_hash") or "none")[:12],
                    )
                )
            return
        views = syncops.list_conflicts(
            conn,
            include_resolved=args.all,
            include_sensitive=include_sensitive,
            show_payload=show_payload,
        )
        if getattr(args, "as_json", False):
            _print_json(views)
        elif not views:
            print("no sync conflicts")
        else:
            for row in views:
                print(
                    "{entity_table} {entity_id}: local v{local_version} vs "
                    "remote v{remote_version} (base {base_version}) "
                    "reason {reason} op {op_id}".format(**row)
                )
                if row["resolution"] is not None and row["reason"] != "erased":
                    print(
                        "  resolution: {mode} by {by} at {at}{note}".format(
                            mode=row["resolution"]["mode"],
                            by=row["resolution"]["by"],
                            at=row["resolution"]["at"],
                            note=" ({})".format(row["resolution"]["note"])
                            if row["resolution"]["note"]
                            else "",
                        )
                    )
                local = row.get("local")
                remote = row.get("remote")
                if local == "locked" or remote == "locked":
                    print("  locked: pass --include-sensitive to render both sides")
                elif isinstance(local, dict) and isinstance(remote, dict):
                    changed = remote.get("changed") or {}
                    for field in sorted(changed):
                        if field == "id":
                            continue
                        shown = _render_conflict_value(local.get(field))
                        print(
                            "  {field}: local={local} remote={remote}".format(
                                field=field,
                                local=shown,
                                remote=_render_conflict_value(changed[field]),
                            )
                        )
                if "payload" in row:
                    print("  payload: {}".format(row["payload"]))
        return
    if args.sync_cmd == "devices":
        data = sync.list_remote(args.relay, _relay_token(args), conn)
        _print_json(data) if args.as_json else print(
            json.dumps(data, ensure_ascii=False, sort_keys=True, indent=2)
        )
        return
    passphrase = _passphrase(args)
    if args.sync_cmd == "push":
        result = sync.push(
            conn,
            home,
            passphrase,
            args.relay,
            _relay_token(args),
            remote_device=args.device,
            if_match=args.if_match,
            on_conflict=args.on_conflict,
            since=_sync_since(args.since),
            full=args.full,
        )
        _print_json(result) if args.as_json else print(
            "pushed {} ({} bytes)".format(result["device_id"], result["size"])
        )
    elif args.sync_cmd == "pull":
        if args.since != "auto":
            raise ValidationError(
                "dt sync pull: --since is not supported on pull; a pull applies the "
                "bundle the relay holds, it cannot ask the peer for a version vector. "
                "Use --full to drop the cursors and re-apply from the top, or push "
                "from the source with --since."
            )
        counts = sync.pull(
            conn,
            home,
            passphrase,
            args.relay,
            _relay_token(args),
            remote_device=args.device,
            replace=args.replace,
            full=args.full,
        )
        _print_json(counts) if args.as_json else print(
            "pulled: {}".format(json.dumps(counts, sort_keys=True))
        )
    elif args.sync_cmd == "export":
        path = sync.export_sync(
            conn,
            home,
            passphrase,
            Path(args.out).expanduser() if args.out else None,
        )
        _print_json({"path": str(path)}) if args.as_json else print(
            "sync bundle written to {}".format(path)
        )
    elif args.sync_cmd == "import":
        counts = sync.import_sync(
            conn, Path(args.path).expanduser(), passphrase, replace=args.replace
        )
        _print_json(counts) if args.as_json else print(
            "imported: {}".format(json.dumps(counts, sort_keys=True))
        )
    elif args.sync_cmd == "verify":
        info = sync.verify_sync(Path(args.path).expanduser(), passphrase)
        _print_json(info) if args.as_json else print(
            "sync OK: {} ({} fact(s), schema v{})".format(
                info["created_at"], info["counts"].get("facts", 0), info["schema_version"]
            )
        )


def _sync_blobs(args: argparse.Namespace, conn, home: Path) -> None:
    if args.blobs_cmd == "status":
        data = blobs.status(conn, home)
        if getattr(args, "as_json", False):
            _print_json(data)
        else:
            print(
                "blobs: {blobs} ({bytes} bytes, {chunks} chunk(s), "
                "{local_chunks} local, {uploaded_chunks} on relay)".format(**data)
            )
            print(
                "tombstones: {tombstones}, path conflicts: {conflicts}".format(**data)
            )
        return
    if args.blobs_cmd == "add":
        relative = args.rel_path or args.path
        manifest = blobs.add_file(
            conn,
            home,
            relative,
            Path(args.path).expanduser(),
            chunk_size=args.chunk_size,
        )
        if getattr(args, "as_json", False):
            _print_json(manifest)
        else:
            print(
                "blob {} stored: {} byte(s) in {} chunk(s) at {}".format(
                    manifest["blob_id"],
                    manifest["size"],
                    len(manifest["chunks"]),
                    manifest["path"],
                )
            )
        return
    if args.blobs_cmd == "push":
        result = blobs.push(
            conn,
            home,
            args.relay,
            _relay_token(args),
            blob_id=args.blob,
        )
        if getattr(args, "as_json", False):
            _print_json(result)
        else:
            print(
                "pushed {} chunk(s), {} already present ({} bytes)".format(
                    result["uploaded"], result["skipped"], result["bytes"]
                )
            )
        return
    if args.blobs_cmd == "pull":
        result = blobs.pull(
            conn,
            home,
            args.relay,
            _relay_token(args),
            blob_id=args.blob,
        )
        if getattr(args, "as_json", False):
            _print_json(result)
        else:
            print(
                "pulled {} chunk(s), {} already local, {} refetched ({} bytes)".format(
                    result["fetched"],
                    result["skipped"],
                    result["refetched"],
                    result["bytes"],
                )
            )
        return
    if args.blobs_cmd == "restore":
        root = Path(args.root).expanduser() if args.root else None
        path = blobs.restore(
            conn, home, args.blob_id, target=args.target, root=root
        )
        if getattr(args, "as_json", False):
            _print_json({"path": str(path)})
        else:
            print("blob restored to {}".format(path))
        return
    if args.blobs_cmd == "delete":
        result = blobs.delete(conn, home, args.blob_id)
        if getattr(args, "as_json", False):
            _print_json(result)
        else:
            print("blob {} deleted".format(result["blob_id"]))
        return
    if args.blobs_cmd == "gc":
        result = blobs.gc(conn, home, retention_days=args.retention_days)
        if getattr(args, "as_json", False):
            _print_json(result)
        else:
            print(
                "gc removed {} blob(s), {} unreferenced chunk(s) ({} bytes)".format(
                    result["blobs_deleted"],
                    result["chunks_deleted"],
                    result["bytes_freed"],
                )
            )
        return


def _webhook(args: argparse.Namespace, conn, home: Path) -> None:
    if args.webhook_cmd == "secret":
        if args.webhook_secret_cmd == "set":
            value = args.value
            if value is None:
                if sys.stdin.isatty():
                    value = getpass.getpass("webhook secret: ")
                else:
                    value = sys.stdin.read().strip()
            if not value:
                raise ValueError("webhook secret is empty")
            webhook.set_secret(conn, home, args.source, value)
            print("stored webhook secret {}".format(args.source))
        else:
            webhook.delete_secret(conn, home, args.source)
            print("removed webhook secret {}".format(args.source))
    elif args.webhook_cmd == "sign":
        secret = webhook.get_secret(conn, home, args.source)
        result = webhook.sign(secret, args.payload.encode("utf-8"))
        if args.as_json:
            _print_json(result)
        else:
            print("{}: {}".format(webhook.TIMESTAMP_HEADER, result["timestamp"]))
            print("{}: {}".format(webhook.SIGNATURE_HEADER, result["signature"]))
    elif args.webhook_cmd == "events":
        items = webhook.list_events(conn, limit=args.limit)
        if args.as_json:
            _print_json(items)
        else:
            for item in items:
                print("{}  {:<14} {}".format(item["ts"], item["source"], item["dedupe_key"] or "-"))
    elif args.webhook_cmd == "dlq":
        items = webhook.list_dlq(conn, limit=args.limit, status=args.status)
        if args.as_json:
            _print_json(items)
        else:
            for item in items:
                print(
                    "{}  {:<14} {:<9} {:<24} attempts={}".format(
                        item["created_at"],
                        item["source"],
                        item["status"],
                        item["reason"],
                        item["attempts"],
                    )
                )
    elif args.webhook_cmd == "replay":
        body = None
        if args.body_file:
            try:
                body = Path(args.body_file).read_bytes()
            except OSError as exc:
                raise ValidationError(
                    "cannot read --body-file: {}".format(exc)
                ) from exc
        result = webhook.replay_dlq(
            conn,
            dlq_id=args.dlq_id,
            all_failed=bool(args.all_failed),
            home=home,
            body=body,
            signature=args.signature,
        )
        if args.as_json:
            _print_json(result)
        else:
            for item in result["results"]:
                if item.get("refused"):
                    print(
                        "replay {} refused {}: the original body and signature "
                        "must be supplied with --body-file and --signature".format(
                            item["id"], item["refused"]
                        )
                    )
                elif item.get("error"):
                    print("replay failed {}: {}".format(item["id"], item["error"]))
                else:
                    print(
                        "replay {} applied={} duplicate={}".format(
                            item["id"], item["applied"], item["duplicate"]
                        )
                    )
    elif args.webhook_cmd == "renew":
        subscription = webhook.renew_subscription(
            conn, home, args.source, days=args.days
        )
        if args.as_json:
            _print_json(subscription)
        else:
            print(
                "renewed {} until {}".format(
                    subscription["source"], subscription.get("expires_at")
                )
            )
    elif args.webhook_cmd == "sub":
        _webhook_sub(args, conn, home)


def _webhook_sub(args: argparse.Namespace, conn, home: Path) -> None:
    if args.webhook_sub_cmd == "add":
        secret = args.secret
        if secret is None:
            if sys.stdin.isatty():
                secret = getpass.getpass("webhook secret (empty to generate): ")
            else:
                secret = sys.stdin.read().strip()
        events = [item.strip() for item in str(args.events or "").split(",") if item.strip()]
        try:
            subscription = webhook.create_subscription(
                conn,
                home,
                args.source,
                provider=args.provider,
                secret=secret or None,
                events=events,
                expires_at=args.expires,
                renew_mode=args.renew_mode,
            )
        except ValidationError as exc:
            raise ValueError(str(exc))
        if args.as_json:
            _print_json(subscription)
        else:
            print("subscription {} active (provider {})".format(
                subscription["source"], subscription["provider"]
            ))
            print("endpoint: POST /v1/webhooks/{}".format(subscription["source"]))
            print("secret: {}".format(subscription["secret"]))
    elif args.webhook_sub_cmd == "ls":
        items = webhook.list_subscriptions(
            conn,
            include_inactive=not bool(args.sub_active),
            expiring_days=args.expiring_days,
        )
        if args.as_json:
            _print_json(items)
        else:
            for item in items:
                print(
                    "{:<20} {:<8} {:<10} last_used={} expires={}".format(
                        item["source"],
                        item["status"],
                        item["provider"],
                        item.get("last_used_at") or "-",
                        item.get("expires_at") or "-",
                    )
                )
    elif args.webhook_sub_cmd == "show":
        _print_json(webhook.get_subscription(conn, args.source))
    elif args.webhook_sub_cmd == "rotate":
        subscription = webhook.rotate_secret(conn, home, args.source)
        if args.as_json:
            _print_json(subscription)
        else:
            print("rotated secret for {}".format(subscription["source"]))
            print("secret: {}".format(subscription["secret"]))
    elif args.webhook_sub_cmd == "pause":
        subscription = webhook.set_subscription_status(conn, args.source, "paused")
        _print_json(subscription) if args.as_json else print(
            "paused webhook source {}".format(subscription["source"])
        )
    elif args.webhook_sub_cmd == "resume":
        subscription = webhook.set_subscription_status(conn, args.source, "active")
        _print_json(subscription) if args.as_json else print(
            "resumed webhook source {}".format(subscription["source"])
        )
    elif args.webhook_sub_cmd == "rm":
        result = webhook.delete_subscription(conn, home, args.source)
        _print_json(result) if args.as_json else print(
            "deleted subscription {}".format(result["source"])
        )


def _privacy(args: argparse.Namespace, conn) -> None:
    if args.privacy_cmd == "export":
        data = privacy.export_subject(conn, args.subject)
        if args.out:
            path = Path(args.out).expanduser()
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(
                json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True),
                encoding="utf-8",
            )
            print("exported subject data to {}".format(path))
        elif args.as_json:
            _print_json(data)
        else:
            print(json.dumps(data, ensure_ascii=False, sort_keys=True, indent=2))
    elif args.privacy_cmd == "forget":
        counts = privacy.forget_subject(conn, args.subject, hard=args.hard)
        _print_json(counts) if args.as_json else print(
            "forgot {}: {}".format(args.subject, json.dumps(counts, sort_keys=True))
        )
    elif args.privacy_cmd == "purge":
        counts = privacy.purge_tombstones(conn, older_than_days=args.older_than)
        _print_json(counts) if args.as_json else print(
            "purged: {}".format(json.dumps(counts, sort_keys=True))
        )


def _relay_token(args: argparse.Namespace) -> str:
    if args.token:
        return args.token
    value = os.environ.get(args.token_env)
    if value:
        return value
    raise ValueError(
        "relay token required (set {} or pass --token)".format(args.token_env)
    )


def _relay(args: argparse.Namespace, home: Path) -> None:
    directory = Path(args.dir).expanduser() if args.dir else home / "relay"
    token = args.token or os.environ.get(args.token_env) or None
    devices_path = (
        Path(args.devices).expanduser()
        if args.devices
        else home / "relay" / "devices.json"
    )
    server = relay.RelayServer(
        directory,
        token=token,
        host=args.host,
        port=args.port,
        certfile=args.certfile,
        keyfile=args.keyfile,
        retention_days=args.retention_days,
        devices_file=devices_path,
    )
    print("daythread relay on {}".format(server.url))
    if token is None and sys.stdout.isatty():
        print("token: {}".format(server.token))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.stop()


def _relay_status(args: argparse.Namespace, home: Path) -> None:
    directory = Path(args.dir).expanduser() if args.dir else home / "relay"
    data = relay.relay_status(directory)
    if getattr(args, "as_json", False):
        _print_json(data)
        return
    print("relay: {}".format(data["directory"]))
    print(
        "bundles: {}  acked: {}  chunks: {}  bytes: {}".format(
            data["bundles_count"],
            len(data["acked"]),
            data["chunks_count"],
            data["bytes_stored"],
        )
    )
    metrics = data["metrics"]
    print(
        "rejections: quota={quota} signature={sig} replay={replay}  "
        "gc_freed_bytes={gc}".format(
            quota=metrics["quota_rejections"],
            sig=metrics["signature_failures"],
            replay=metrics["replay_rejections"],
            gc=metrics["gc_freed_bytes"],
        )
    )


def _relay_gc(args: argparse.Namespace, home: Path) -> None:
    directory = Path(args.dir).expanduser() if args.dir else home / "relay"
    if args.retention_days < 0:
        raise ValidationError("--retention-days must not be negative")
    result = relay.relay_gc(directory, args.retention_days)
    if getattr(args, "as_json", False):
        _print_json(result)
        return
    print(
        "deleted {} bundle(s), {} chunk(s), freed {} bytes".format(
            result["bundles_deleted"],
            result["chunks_deleted"],
            result["bytes_freed"],
        )
    )
    if result["kept_acked"]:
        print("kept acknowledged snapshot(s): {}".format(", ".join(result["kept_acked"])))
    for error in result["errors"]:
        print("gc error: {}".format(error))


def _relay_devices(args: argparse.Namespace, home: Path) -> None:
    path = (
        Path(args.file).expanduser()
        if args.file
        else home / "relay" / "devices.json"
    )
    devices = relay.load_devices(path)
    if args.relay_devices_cmd == "list":
        if args.as_json:
            _print_json(devices)
        else:
            for device_id, entry in sorted(devices.items()):
                if isinstance(entry, dict):
                    token = str(entry.get("token", ""))
                    expires = entry.get("expires_at", "-")
                else:
                    token = str(entry)
                    expires = "-"
                print("{}  {}  {}".format(device_id, token[:8] + "...", expires))
    elif args.relay_devices_cmd == "add":
        token = args.token or secrets.token_urlsafe(24)
        extras = (
            args.expires_days,
            args.public_key,
            args.quota_bytes,
            args.quota_bundles,
            args.rate_limit,
        )
        entry: Any = token
        output: Dict[str, Any] = {
            "device_id": args.device_id,
            "token": token,
        }
        if any(value is not None for value in extras):
            record: Dict[str, Any] = {"token": token}
            if args.expires_days is not None:
                expires = (
                    datetime.now(timezone.utc) + timedelta(days=args.expires_days)
                ).replace(microsecond=0).isoformat()
                record["expires_at"] = expires
                output["expires_at"] = expires
            if args.public_key is not None:
                record["public_key"] = args.public_key
                output["public_key"] = args.public_key
            quota: Dict[str, int] = {}
            if args.quota_bytes is not None:
                quota["bytes"] = args.quota_bytes
            if args.quota_bundles is not None:
                quota["bundles"] = args.quota_bundles
            if args.rate_limit is not None:
                quota["rate"] = args.rate_limit
            if quota:
                record["quota"] = quota
                output["quota"] = quota
            entry = record
        devices[args.device_id] = entry
        parsed = relay.parse_devices_config(devices)
        if parsed["corrupt"]:
            raise ValidationError(
                "invalid relay device configuration for {}".format(args.device_id)
            )
        relay.save_devices(path, devices)
        _print_json(output) if args.as_json else print(
            "device {} token: {}".format(args.device_id, token)
        )
    elif args.relay_devices_cmd == "remove":
        devices.pop(args.device_id, None)
        relay.save_devices(path, devices)
        print("removed device {}".format(args.device_id))


def _ui(args: argparse.Namespace, home: Path, db_path: Path) -> None:
    conn = connect(db_path)
    try:
        if not is_initialized(conn):
            init_db(conn)
        configured = (get_setting(conn, "api.ui_embed_token", "0") or "0") in (
            "1",
            "true",
            "yes",
            "on",
        )
    finally:
        conn.close()
    server = ApiServer(
        home,
        db_path,
        host="127.0.0.1",
        port=args.port,
        certfile=args.certfile,
        keyfile=args.keyfile,
        ui_embed_token=True if args.embed_token else None,
    )
    url = "{}://127.0.0.1:{}/ui".format(server.scheme, server.port)
    print("daythread UI on {}".format(url))
    if args.embed_token:
        print(
            "warning: --embed-token puts the API bearer token in the page, where "
            "it can reach browser history and any local process that reads /ui"
        )
    elif configured:
        print(
            "warning: api.ui_embed_token=1 puts the API bearer token in the page, "
            "where it can reach browser history and any local process that reads /ui"
        )
    else:
        print(
            "token embedding: off (api.ui_embed_token=0); run `dt ui --embed-token` "
            "or `dt config set api.ui_embed_token 1` to opt in"
        )
    if not args.no_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.stop()


def _serve(args: argparse.Namespace, home: Path, db_path: Path) -> None:
    if args.print_token:
        print(ensure_token(home, rotate=args.rotate_token))
        return
    server = ApiServer(
        home,
        db_path,
        host=args.host,
        port=args.port,
        rotate_token=args.rotate_token,
        certfile=args.certfile,
        keyfile=args.keyfile,
    )
    print(
        "daythread API on {}://{}:{}".format(server.scheme, args.host, server.port)
    )
    print("Use dt serve --print-token to retrieve the bearer token locally.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.stop()


def _demo(conn, home: Path, args: argparse.Namespace) -> None:
    now = datetime.now(timezone.utc).replace(microsecond=0)
    today = now.date().isoformat()

    facts = [
        ("self", "hugo", "timezone", "Asia/Shanghai"),
        ("person", "maya", "role", "co-founder"),
        ("person", "maya", "prefers", "async updates"),
        ("project", "daythread", "stage", "baseline"),
        ("self", "hugo", "commitment", "send the deck to Maya by Friday"),
    ]
    for subject_type, subject_id, predicate, value in facts:
        # ``dt demo`` is documented as safe to re-run; without this guard a
        # second run creates a duplicate active fact for every row.
        existing = conn.execute(
            """
            SELECT 1 FROM facts
            WHERE subject_type = ? AND subject_id = ? AND predicate = ?
              AND object = ? AND deleted_at IS NULL AND superseded_by IS NULL
            LIMIT 1
            """,
            (subject_type, subject_id, predicate, canonical(value)),
        ).fetchone()
        if existing is None:
            memory.add_fact(conn, subject_type, subject_id, predicate, value)

    connectors.connect(conn, "mock.gcal")
    connectors.connect(conn, "mock.gmail")
    connectors.sync(conn, "mock.gcal", now=now)
    connectors.sync(conn, "mock.gmail", now=now)
    proactivity.ingest_signal(
        conn,
        source="demo",
        kind="note",
        payload={"title": "Review the brand launch page"},
        dedupe_key="demo-brand-launch",
        now=now,
    )

    runtime.propose(
        conn,
        home,
        "calendar.add",
        {"title": "Design review", "start": (now + timedelta(hours=2)).isoformat()},
        intent="demo calendar",
        idempotency_key="demo:calendar:v1",
    )
    runtime.propose(
        conn,
        home,
        "task.create",
        {"title": "Send investor update", "due": today},
        intent="demo task",
        idempotency_key="demo:task:v1",
    )
    draft = runtime.propose(
        conn,
        home,
        "message.draft",
        {"to": "maya@example.com", "subject": "Deck", "body": "Latest version attached."},
        intent="demo draft",
        idempotency_key="demo:draft:v1",
    )
    external = runtime.propose(
        conn,
        home,
        "message.send",
        {"to": "maya@example.com", "subject": "Deck", "body": "Latest version attached."},
        intent="demo external send",
        idempotency_key="demo:send:v1",
    )
    proactive = proactivity.proactive(conn, now=now, deliver=False)

    data = brief.morning_brief(conn, now=now)
    if args.as_json:
        _print_json(
            {
                "brief": data,
                "draft_run": draft["id"],
                "pending_run": external["id"],
                "proactive": proactive,
            }
        )
        return
    print(brief.render(data))
    print("")
    print("Draft run:    {} ({})".format(draft["id"][:8], draft["state"]))
    print("External run: {} ({})".format(external["id"][:8], external["state"]))
    print("Proactive:    {}/{} interrupts used, {} candidate(s)".format(
        proactive["budget"]["sent"], proactive["budget"]["max_sent"], len(proactive["candidates"])
    ))
    print("Approve with: dt approve {}".format(external["id"]))


def _parse_kv(values: List[str]) -> Dict[str, str]:
    parsed: Dict[str, str] = {}
    for item in values:
        if "=" not in item:
            raise ValueError("--arg must be KEY=VALUE, got: {}".format(item))
        key, value = item.split("=", 1)
        if not key:
            raise ValueError("--arg key must not be empty")
        parsed[key] = value
    return parsed


def _run_lease_command(args: argparse.Namespace, conn, home) -> None:
    if args.run_cmd == "wake":
        result = timers.wake_run(conn, home, args.run_id, manual=True)
        if args.as_json:
            _print_json(result)
            return
        print(
            "{}  {}  late_by_seconds={}".format(
                result["id"][:8], result["state"], result["late_by_seconds"]
            )
        )
        return
    if args.run_cmd == "show":
        _show_run(conn, args.run_id, args.as_json)
        return
    recovered = runtime.recover_stale_runs(
        conn, run_id=args.run_id, dry_run=args.dry_run
    )
    if args.as_json:
        _print_json(recovered)
        return
    if not recovered:
        if args.run_id:
            run = runtime.get_run(conn, args.run_id)
            print("run {} is {}; nothing to recover".format(args.run_id, run["state"]))
        else:
            print("no stale runs")
        return
    for item in recovered:
        if args.dry_run:
            print(
                "{}  would recover  needs_review={}".format(
                    item["id"][:8], str(item["needs_review"]).lower()
                )
            )
        else:
            print(
                "{}  {}  needs_review={}".format(
                    item["id"][:8], item["state"], str(item["needs_review"]).lower()
                )
            )
    if not args.dry_run:
        for item in recovered:
            if item["state"] == "paused":
                print("next: dt resume {}".format(item["id"]))


def _step_extras(step: Dict[str, Any], irreversible: Optional[set] = None) -> str:
    """Reverse action and irreversibility of one plan step, for `dt show`.

    ``irreversible`` is the set ``planner.irreversible_steps`` resolved for the
    whole plan: a tool-level irreversible step (``message.send``, ``mcp.call``,
    ``shell.run``) carries no flag in the stored plan, so reading only the step
    dropped its marker while the docs promised it (#380/F3).
    """
    extras = []
    if step.get("compensate"):
        extras.append(planner.recipe_summary(step["compensate"]))
    if step.get("irreversible") or step.get("id") in (irreversible or ()):
        extras.append("irreversible")
    return ("  " + "  ".join(extras)) if extras else ""


def _progress_printer(entry: Dict[str, Any]) -> None:
    """Render one MCP progress notification on stderr; stdout stays JSON-only."""
    value = entry.get("progress")
    total = entry.get("total")
    if total is not None:
        text = "progress: {}/{}".format(value, total)
    else:
        text = "progress: {}".format(value)
    message = entry.get("message")
    if message:
        text += " {}".format(message)
    print(text, file=sys.stderr, flush=True)


_SANDBOX_VIOLATION_DETAIL_FIELDS = (
    "backend", "tool", "signal", "api", "win32_error",
)


def _violation_detail(raw: Any) -> Dict[str, Any]:
    """Only the allowlisted scalar detail fields; malformed is an empty map."""
    try:
        parsed = json.loads(raw)
    except (TypeError, ValueError):
        return {}
    if not isinstance(parsed, dict):
        return {}
    return {
        key: parsed[key]
        for key in _SANDBOX_VIOLATION_DETAIL_FIELDS
        if key in parsed and isinstance(parsed[key], (str, int, float, bool))
    }


def _load_sandbox_violations(conn, run_id: str) -> List[Dict[str, Any]]:
    """Read a run's recorded sandbox denials for the run view; never writes."""
    try:
        rows = conn.execute(
            "SELECT id, step_id, kind, detail, created_at "
            "FROM sandbox_violations WHERE run_id = ? ORDER BY id",
            (run_id,),
        ).fetchall()
    except sqlite3.OperationalError as exc:
        # A pre-v60 database has no such table: show the run as clean. Any
        # other database error must propagate instead of reading as zero rows.
        if "no such table: sandbox_violations" in str(exc):
            return []
        raise
    return [
        {
            "id": row["id"],
            "step_id": row["step_id"],
            "kind": row["kind"],
            "detail": _violation_detail(row["detail"]),
            "created_at": row["created_at"],
        }
        for row in rows
    ]


def _render_violation(row: Dict[str, Any]) -> str:
    detail = row.get("detail") or {}
    parts = [
        "[{}]".format(row.get("kind", "")),
        "step={}".format(row.get("step_id", "")),
    ]
    for key in ("backend", "tool"):
        if key in detail:
            parts.append("{}={}".format(key, detail[key]))
    if row.get("kind") == "syscall":
        if "signal" in detail:
            parts.append("signal={}".format(detail["signal"]))
    elif row.get("kind") == "launcher":
        for key in ("api", "win32_error"):
            if key in detail:
                parts.append("{}={}".format(key, detail[key]))
    parts.append("at={}".format(row.get("created_at", "")))
    return " ".join(parts)


def _show_run(conn, run_id: str, as_json: bool) -> None:
    """Render one run for `dt show`/`dt run show` with its recorded violations."""
    _print_run(
        runtime.get_run(conn, run_id),
        as_json,
        steps=True,
        verbose=True,
        sandbox_violations=_load_sandbox_violations(conn, run_id),
    )


def _print_run(
    run: Dict[str, Any],
    as_json: bool,
    steps: bool = False,
    verbose: bool = False,
    sandbox_violations: Optional[List[Dict[str, Any]]] = None,
) -> None:
    # Every shape this renders comes from the display copy: the human path
    # printed the raw intent and the stored summary, which `--json` masks.
    shown = runtime.display_run(run)
    if sandbox_violations:
        shown["sandbox_violations"] = sandbox_violations
    if as_json:
        _print_json(shown)
        return
    run = shown
    print(
        "run {}  [{}]  tool={}  risk={}  decision={}".format(
            run["id"][:8], run["state"], run["tool"], run["risk"], run["decision"]
        )
    )
    print("  intent: {}".format(run["intent"]))
    if run.get("findings"):
        kinds = ", ".join(
            sorted({str(finding.get("kind") or "finding") for finding in run["findings"]})
        )
        print("  dlp:    {} finding(s): {}".format(len(run["findings"]), kinds))
    if (run.get("dlp") or {}).get("error"):
        print("  dlp:    redactor error; a field was hidden")
    print(
        "  lease:  owner={} until={} fencing_token={}".format(
            run.get("lease_owner") or "-",
            run.get("lease_until") or "-",
            int(run.get("fencing_token") or 0),
        )
    )
    if run.get("recovered"):
        print("  recovered: lease expired; the recovery sweep took the run over")
    if run.get("taint") == "untrusted":
        print("  taint:  untrusted (write/external steps require approval)")
    plan_steps = (run.get("plan") or {}).get("steps", [])
    irreversible = set(planner.irreversible_steps(plan_steps))
    if len(plan_steps) > 1:
        print("  plan:")
        for step in plan_steps:
            deps = ",".join(step.get("depends_on", [])) or "-"
            extras = _step_extras(step, irreversible)
            print(
                "    {:<4} {:<18} deps={}{}".format(
                    step["id"], step["tool"], deps, extras
                )
            )
    elif plan_steps:
        extras = _step_extras(plan_steps[0], irreversible)
        if extras:
            print(
                "  step: {} {}{}".format(
                    plan_steps[0].get("id", ""), plan_steps[0].get("tool", ""), extras
                )
            )
    if run.get("on_failure"):
        print(
            "  on_failure: {}  irreversible={}".format(
                run["on_failure"], bool(int(run.get("irreversible") or 0))
            )
        )
    compensation = run.get("compensation") or {}
    if compensation.get("skipped"):
        # #381: the run is `compensated`, but not everything was undone; a
        # reader must not have to open the ledger to learn which step stayed.
        print(
            "  compensation: INCOMPLETE  skipped {} step(s):".format(
                len(compensation["skipped"])
            )
        )
        for item in compensation["skipped"]:
            print("    {}  reason={}".format(item.get("step_id"), item.get("reason")))
    if run.get("budget"):
        print("  budget: {}".format(json.dumps(run["budget"], sort_keys=True)))
    for approval in run.get("approvals") or []:
        print(
            "  approval: {}  status={}  diff_hash={}".format(
                approval["id"], approval["status"], approval["diff_hash"]
            )
        )
    if run.get("checkpoint"):
        done = run["checkpoint"].get("completed", [])
        if done:
            print("  checkpoint: {}".format(", ".join(done)))
    if run.get("error"):
        print("  error: {}".format(runtime.redact_for_display(run["error"])))
    if run["state"] == "pending_approval":
        print("  next:   dt approve {}".format(run["id"]))
    elif run["state"] == "failed":
        print("  next:   dt resume {}  |  dt show {}".format(run["id"], run["id"]))
    elif run["state"] == "completed":
        if _is_undoable(run):
            print("  next:   dt undo {}  |  dt ledger {} --verify".format(run["id"], run["id"]))
        else:
            print("  next:   dt ledger {} --verify".format(run["id"]))
    if steps:
        for step in run.get("steps", []):
            payload = step.get("payload") or {}
            if verbose:
                detail = json.dumps(
                    runtime.redact_for_display(payload), ensure_ascii=False
                )
            else:
                detail = payload.get("summary", "") if isinstance(payload, dict) else ""
            print("  [{:>2}] {:<18} {}".format(step["seq"], step["kind"], detail))
            if isinstance(payload, dict) and payload.get("effective_sandbox"):
                print("        {}".format(_render_sandbox(payload["effective_sandbox"])))
            if isinstance(payload, dict) and payload.get("effective_taint"):
                sources = payload.get("taint_sources") or []
                missing = payload.get("taint_missing") or []
                detail = ",".join(sources) if sources else "-"
                if missing:
                    detail = "{} missing={}".format(
                        detail,
                        ",".join(
                            "{}:{}".format(item.get("entity_type"), item.get("entity_id"))
                            for item in missing
                        ),
                    )
                print("        taint: {} sources={}".format(payload["effective_taint"], detail))
                for entry in payload.get("taint_chain") or []:
                    event_id = entry.get("source_event_id")
                    print(
                        "        chain: {}:{} event={} taint={}".format(
                            entry.get("entity_type"),
                            entry.get("entity_id"),
                            "-" if event_id is None else event_id,
                            entry.get("taint"),
                        )
                    )
    violations = run.get("sandbox_violations") or []
    if violations:
        print("  violations: {}".format(len(violations)))
        for row in violations:
            print("    {}".format(_render_violation(row)))


def _render_sandbox(record: Dict[str, Any]) -> str:
    """One evidence line per step: backend, profile hash prefix, capabilities."""
    limits = record.get("limits") or {}
    limit_text = ",".join("{}={}".format(key, value) for key, value in sorted(limits.items())
                          if value is not None)
    hosts = record.get("network_hosts")
    parts = [record.get("backend"), str(record.get("profile_sha256") or "")[:12],
             record.get("fs_read"), record.get("fs_write"),
             "undeclared" if hosts is None else hosts,
             limit_text or "-"]
    return ("sandbox: backend={} profile={} fs_read={} fs_write={} network_hosts={} "
            "limits={}").format(*parts)


def _is_undoable(run: Dict[str, Any]) -> bool:
    for step in run.get("steps", []):
        if step.get("kind") not in ("executed", "step.succeeded"):
            continue
        payload = step.get("payload") or {}
        if payload.get("idempotent_hit"):
            continue
        if payload.get("irreversible"):
            return False
        if payload.get("undo"):
            return True
    return False


def _print_fact_why(record: Dict[str, Any]) -> None:
    fact = record["fact"]
    print(
        "{} · {} = {}".format(fact["subject_id"], fact["predicate"], fact["object"])
    )
    print(
        "confidence {:.2f} · {} · {}{}".format(
            float(fact.get("confidence") or 0.0),
            fact.get("sensitivity") or "normal",
            fact["id"],
            " (deleted)" if fact.get("deleted_at") else "",
        )
    )
    if record["unprovenanced"]:
        print("no evidence — this fact is unprovenanced")
    else:
        print("evidence:")
        for row in record["evidence"]:
            where = row.get("url") or row.get("source")
            print(
                "  {}  {:<10} {}  ({} · {} · w={:.2f})".format(
                    str(row.get("ts") or "")[:19],
                    row.get("kind") or "?",
                    where,
                    row.get("relation") or "asserted",
                    row.get("taint") or "trusted",
                    float(row.get("weight") or 0.0),
                )
            )
            snippet = row.get("snippet") or ""
            if snippet:
                print("    {}".format(snippet))
    events = record["extraction"]["events"]
    if events:
        print("extraction path:")
        for event in events:
            if event.get("missing"):
                print("  event {} (missing from the ledger)".format(event.get("id")))
                continue
            print(
                "  {}  {}  {}  {}".format(
                    str(event.get("ts") or "")[:19],
                    event.get("type") or "?",
                    event.get("source") or "?",
                    str(event.get("id") or "")[:12],
                )
            )


def _print_facts(facts: List[Dict[str, Any]]) -> None:
    if not facts:
        print("no facts")
        return
    for fact in facts:
        deleted = " (deleted)" if fact.get("deleted_at") else ""
        tags = " tags={}".format(fact.get("tags")) if fact.get("tags") else ""
        print(
            "{}  {:<9} {} · {} · {}{}{}".format(
                fact["id"][:8],
                fact["subject_type"],
                fact["subject_id"],
                fact["predicate"],
                fact["object"],
                tags,
                deleted,
            )
        )



def _print_candidates(rows: List[Dict[str, Any]]) -> None:
    """Human view of the extraction review queue."""
    if not rows:
        print("no extraction candidates")
        return
    for row in rows:
        payload = row.get("payload") or {}
        span = row.get("evidence_span") or {}
        print(
            "{}  {:<9} {} · {} · {}  ({:.2f})  {!r}".format(
                row["id"][:8],
                row["status"],
                payload.get("subject_type", "?"),
                payload.get("subject_id", "?"),
                payload.get("predicate", "?"),
                float(row.get("confidence") or 0.0),
                span.get("quote", ""),
            )
        )


def _json_option(parser: argparse.ArgumentParser) -> None:
    """Accept `--json` after this leaf subcommand, not only before it.

    The flag is global (`cli.py:155`), which covers `dt --json <cmd>`. A leaf
    that offers machine output mirrors it here with `default=argparse.SUPPRESS`
    so the global value survives when the flag is given once, in either
    position (#123, slice S1).
    """
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        default=argparse.SUPPRESS,
        help="machine-readable output",
    )

def _print_json(value: Any) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True))


def _print_search_explain(payload: Dict[str, Any]) -> None:
    """Human view of the ranker: score, sources, components, include/exclude reason."""
    degraded = ""
    if payload.get("degraded"):
        degraded = " · degraded={}".format(payload.get("degraded_reason") or "yes")
    print(
        "query {!r} · candidates={} · subject_cap={}{}".format(
            payload.get("query", ""),
            len(payload.get("candidates", [])),
            payload.get("subject_cap"),
            degraded,
        )
    )
    for entry in payload.get("candidates", []):
        components = entry.get("components", {})
        sources = ",".join(
            "{}:{}".format(source["source"], source["rank"])
            for source in entry.get("sources", [])
        ) or "none"
        rank = entry.get("rank")
        fact = (entry.get("fact_id") or "-")[:8]
        subject = entry.get("subject") or "-"
        print(
            "#{rank} fact={fact} subject={subject} score={score:.6f}"
            " confidence={confidence:.2f} recency={recency:.2f}"
            " access={access:.2f} provenance={provenance:.2f} sources={sources}"
            " include={included} reason={reason}".format(
                rank=rank if rank is not None else "-",
                fact=fact,
                subject=subject,
                score=float(entry.get("score", 0.0)),
                confidence=float(components.get("confidence", 0.0)),
                recency=float(components.get("recency", 0.0)),
                access=float(components.get("access", 0.0)),
                provenance=float(components.get("provenance", 0.0)),
                sources=sources,
                included="yes" if entry.get("included") else "no",
                reason=entry.get("reason", ""),
            )
        )


if __name__ == "__main__":
    raise SystemExit(main())
