"""Exportable compliance evidence for local deployments."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, urlencode, urlsplit

from . import __version__, connector_trust, crypto, maintenance, migrations, obs, policy, taint
from .db import canonical, utc_now
from .errors import ValidationError
from .syncops import SYNCABLE_TABLES

SENSITIVE = ("token", "secret", "password", "api_key", "cookie")


def _is_sensitive_setting(key: str) -> bool:
    """Whether a settings key must not be written into evidence."""
    lowered = key.lower()
    return lowered == "otel.headers" or any(marker in lowered for marker in SENSITIVE)

INVENTORY_CLASSIFICATIONS = ("public", "personal", "sensitive", "secret", "operational")

DPIA_FORMAT = "daythread.compliance.dpia.v1"

DSAR_FORMAT = "daythread.compliance.dsar.v1"
DSAR_KINDS = ("export", "delete")
DEFAULT_DSAR_SLA_DAYS = 30

RETAIN_FORMAT = "daythread.compliance.retention.v1"
RETENTION_PROOF_FILE = "compliance-retention-proof.json"

_DPIA_EGRESS_SETTINGS = (
    "model.egress",
    "model.base_url",
    "model.local.base_url",
    "model.local.allow_remote",
    "audit.sink.enabled",
    "audit.sink.endpoint",
    "audit.sink.allow_hosts",
    "otel.enabled",
    "otel.endpoint",
    "otel.allow_hosts",
    "net.allow_hosts",
    "net.allow_private",
    "net.allow_http",
)

# URL-valued settings can carry credentials in userinfo or query parameters.
_DPIA_URL_SETTINGS = ("model.base_url", "audit.sink.endpoint", "otel.endpoint")
_DPIA_URL_QUERY_ALLOWLIST = ("mode", "version", "api-version")

BUNDLE_FORMAT = "daythread.compliance.bundle.v1"
BUNDLE_EVIDENCE = "evidence.json"
BUNDLE_MANIFEST = "manifest.json"
BUNDLE_SIGNATURE = "manifest.sig"
_BUNDLE_NAMES = (BUNDLE_EVIDENCE, BUNDLE_MANIFEST, BUNDLE_SIGNATURE)

# Kept in a named constant because the taxonomy scanner reads a literal
# mapping from the error column to a lowercase value as an emitted error code.
_CLASS_SENSITIVE = "sensitive"


class UnclassifiedSchemaError(ValueError):
    """A live table or column is missing from the checked-in inventory registry."""


# Update this registry in the same change as a migration. Tuple layout:
# (purpose, retention, default classification, live column names,
#  encrypted column names, per-column classification overrides).
# sync_included is derived from syncops.SYNCABLE_TABLES so the two cannot drift.
_INVENTORY_REGISTRY: Dict[
    str, Tuple[str, str, str, str, Tuple[str, ...], Dict[str, str]]
] = {
    "api_rate": ("API rate-limit window counters", "2 days", "operational",
        "key window_start count", (), {}),
    "approvals": (
        "tool approval requests, decisions and receipts", "kept with run until pruned", "operational",
        "id run_id step_id action resource diff_json diff_hash risk taint scope status expires_at decided_at approver receipt_json legacy created_at session_id consumed_at note", (), {"diff_json": "sensitive", "note": "sensitive", "approver": "personal"},
    ),
    "audit": (
        "hash-chained audit log of actor actions", "pruned behind verified export", "operational",
        "id ts actor action target detail trace_id seq prev_hash hash legacy", (), {"actor": "personal", "detail": "sensitive"},
    ),
    "audit_checkpoints": (
        "signed checkpoints of the audit hash chain", "until user deletes", "operational",
        "id start_seq end_seq root_hash prev_checkpoint_hash signature created_at", (), {},
    ),
    "backup_chunks": (
        "content-addressed backup chunk index rows", "until backup run pruned", "operational",
        "run_id idx hash size", (), {},
    ),
    "backup_runs": (
        "chunked backup run manifests and payload metadata", "until user deletes", "operational",
        "id created_at schema_version payload_sha256 payload_bytes chunk_count chunk_bytes manifest_path status pruned_at", (), {"manifest_path": "personal"},
    ),
    "blob_chunks": (
        "encrypted blob chunk manifests and hashes", "until blob deleted", "operational",
        "blob_id idx hash size uploaded_at", (), {},
    ),
    "blobs": (
        "encrypted attachment/blob metadata", "until user deletes", "operational",
        "id path size chunk_size manifest_json created_at updated_at deleted_at", (), {"path": "personal", "manifest_json": "personal"},
    ),
    "briefings": (
        "scheduled briefing delivery records", "retention window (maintenance.prune)", "personal",
        "id kind date payload delivered_at created_at", (), {"payload": "sensitive"},
    ),
    "briefs": (
        "generated daily briefs with citations", "until user deletes", "personal",
        "id kind local_date generated_at model context_hash sections_json citations_json framing status degraded fallback_reason delivered_at notification_id length", (), {"sections_json": "sensitive", "citations_json": "sensitive", "fallback_reason": "sensitive"},
    ),
    "budgets": (
        "notification delivery budgets per channel/date", "until user deletes", "operational",
        "date channel sent max_sent", (), {},
    ),
    "calendar_events": (
        "imported calendar events", "until user deletes", "personal",
        "id title start end source_run created_at external_id connector", (), {"title": "sensitive"},
    ),
    "candidates": (
        "proactivity candidates derived from signals", "retention window (maintenance.prune)", "personal",
        "id signal_id kind title body score urgency actionability novelty status created_at taint", (), {"title": "sensitive", "body": "sensitive"},
    ),
    "circuit_breakers": (
        "provider circuit-breaker state", "until replaced or cleared", "operational",
        "key state failures opened_at next_probe_at updated_at probe_deadline probe_owner", (), {},
    ),
    "commitments": (
        "tracked promises and follow-ups", "until user deletes", "personal",
        "id description counterparty direction due_at due_raw status needs_clarification sensitivity source fact_id run_id reminder_policy completed_evidence_id completed_source review_reason created_at updated_at confirmed_at completed_at snoozed_until", (), {"description": "sensitive", "completed_source": "sensitive"},
    ),
    "compensations": (
        "compensation actions executed for failed steps", "kept with run until pruned", "operational",
        "id run_id step_id status recipe_hash result created_at updated_at", (), {"result": "sensitive"},
    ),
    "conflict_clusters": (
        "merge conflict clusters awaiting resolution", "until resolved or deleted", "operational",
        "id subject_type subject_id predicate status created_at resolved_at resolution_json", (), {"resolution_json": "sensitive"},
    ),
    "conflict_members": (
        "facts belonging to a merge conflict cluster", "until resolved or deleted", "personal",
        "cluster_id fact_id", (), {},
    ),
    "connector_items": (
        "ingested connector items", "retention window (maintenance.prune)", "personal",
        "id connector kind external_id payload ts", (), {"payload": "sensitive"},
    ),
    "connector_limits": (
        "per-connector rate limits", "until replaced or cleared", "operational",
        "connector action rpm daily burst retry_after updated_at", (), {},
    ),
    "connector_publishers": (
        "trusted connector publisher signing keys", "until revoked or deleted", "public",
        "fingerprint name trust first_seen revoked_at", (), {"trust": "operational"},
    ),
    "connector_signatures": (
        "installed connector manifest signatures", "until user deletes", "operational",
        "connector_id version manifest_hash adapter_hash signature publisher created_at", (), {},
    ),
    "connector_state": (
        "per-connector sync cursors and opaque state", "until replaced or cleared", "operational",
        "connector key value updated_at", (), {"value": "sensitive"},
    ),
    "connector_usage": (
        "connector governor usage windows", "2 days", "operational",
        "connector action window_start count", (), {},
    ),
    "connectors": (
        "configured connector authorizations and status", "until revoked or deleted", "operational",
        "id version status scopes connected_at last_sync token_ref error token_version last_refresh_at", (), {"token_ref": "secret", "scopes": "sensitive", "error": _CLASS_SENSITIVE},
    ),
    "consents": (
        "recorded consent grants and revocations", "until revoked or deleted", "personal",
        "id principal device_id connector action resource scopes note policy_version granted_at expires_at revoked_at revoked_by", (), {"note": "sensitive"},
    ),
    "context_manifests": (
        "persisted context compilation manifests for answered requests", "until user deletes", "personal",
        "id run_id model token_budget sections_json dropped_json context_hash created_at", (), {"sections_json": "sensitive", "dropped_json": "sensitive"},
    ),
    "control_counters": (
        "control-plane monotonic counters", "until user deletes", "operational",
        "name bucket value", (), {},
    ),
    "cost_ledger": (
        "per-run model cost ledger entries", "kept with run until pruned", "operational",
        "id run_id step_id dimension amount unit provider model created_at estimated", (), {},
    ),
    "cost_rates": (
        "provider/model token pricing table", "until replaced or cleared", "operational",
        "provider model input_per_1k output_per_1k updated_at", (), {},
    ),
    "device_pairings": (
        "pending device pairing codes and keys", "until expired or paired", "operational",
        "id code_hash initiator_key expires_at status created_at", (), {"code_hash": "secret", "initiator_key": "public"},
    ),
    "devices": (
        "paired sync devices and public keys", "until revoked or deleted", "operational",
        "device_id name platform public_key fingerprint status key_version key_storage paired_at last_seen revoked_at created_at", (), {"name": "personal", "public_key": "public", "fingerprint": "public"},
    ),
    "embedding_meta": (
        "embedding model metadata", "until replaced or cleared", "operational",
        "model dim created_at source", (), {},
    ),
    "emergency_interrupts": (
        "per-UTC-day emergency urgency lane interrupt counts", "until user deletes", "operational",
        "date sent", (), {},
    ),
    "entities": (
        "resolved entities (people, orgs, places)", "until user deletes", "personal",
        "id type canonical_name created_at updated_at merged_into name_key", (), {"type": "operational", "merged_into": "operational"},
    ),
    "entity_aliases": (
        "entity name aliases", "until user deletes", "personal",
        "alias entity_id source confidence created_at", (), {"source": "operational"},
    ),
    "entity_merge_moves": (
        "audit moves performed by entity merges", "until user deletes", "operational",
        "merge_id kind row_id from_entity to_entity", (), {},
    ),
    "entity_merge_splits": (
        "records of reversible entity merge splits", "until user deletes", "operational",
        "merge_id split_at actor restored_facts restored_aliases kept_facts kept_aliases", (), {"actor": "personal"},
    ),
    "entity_merges": (
        "merge history between entities", "until user deletes", "operational",
        "id from_entity to_entity merged_at actor reason reversible", (), {"reason": "personal", "actor": "personal"},
    ),
    "event_log": (
        "internal event log", "retention window (maintenance.prune)", "operational",
        "id type payload_json created_at", (), {"payload_json": "sensitive"},
    ),
    "events": (
        "ingested event stream", "retention window (maintenance.prune)", "operational",
        "id ts source type payload taint prev_hash hash", (), {"payload": "sensitive", "type": "sensitive"},
    ),
    "evidence": (
        "evidence snippets backing facts", "until user deletes", "sensitive",
        "id source kind snippet url content_hash ts taint metadata", (), {"id": "operational", "source": "operational", "kind": "operational", "content_hash": "operational", "ts": "operational", "taint": "operational", "url": "sensitive", "snippet": "sensitive", "metadata": "sensitive"},
    ),
    "extraction_candidates": (
        "model-extracted fact candidates awaiting review", "until reviewed or deleted", "personal",
        "id source_event_id payload_json status confidence evidence_span model created_at reviewed_at reviewed_by fact_id", (), {"payload_json": "sensitive", "evidence_span": "sensitive"},
    ),
    "fact_embeddings": (
        "local vector embeddings for facts", "until fact deleted", "personal",
        "fact_id model dim vector content_hash sensitivity updated_at", (), {"vector": "sensitive", "content_hash": "operational", "sensitivity": "operational", "updated_at": "operational", "model": "operational", "dim": "operational", "fact_id": "operational"},
    ),
    "fact_evidence": (
        "links between facts and evidence", "until fact deleted", "personal",
        "fact_id evidence_id relation weight created_at", (), {"weight": "operational", "relation": "operational"},
    ),
    "fact_history": (
        "bitemporal history snapshots of facts", "until user deletes", "personal",
        "id fact_id event_id action before after ts recorded_at", (), {"before": "sensitive", "after": "sensitive", "event_id": "operational", "id": "operational", "ts": "operational", "recorded_at": "operational", "action": "operational"},
    ),
    "facts": (
        "durable facts with validity, provenance and sensitivity", "until user deletes", "operational",
        "id subject_type subject_id predicate object confidence provenance valid_from valid_to superseded_by created_by deleted_at updated_at sensitivity tags metadata score last_accessed_at supersedes pinned importance archived_at decay_exempt last_decayed_at last_decay_factor decay_base primary_evidence_id entity_id recorded_at enc_version", (), {"subject_id": "personal", "predicate": "personal", "object": "sensitive", "tags": "sensitive", "metadata": "sensitive", "subject_type": "personal", "created_by": "personal"},
    ),
    "feedback": (
        "proactivity feedback and bandit rewards", "retention window (maintenance.prune)", "operational",
        "id target action ts arm_id reward", (), {},
    ),
    "flags": (
        "feature flag state", "until replaced or cleared", "operational",
        "name enabled scope updated_at updated_by", (), {},
    ),
    "freezes": (
        "safety freeze windows and clearance", "until user deletes", "operational",
        "id scope reason created_at cleared_at cleared_by", (), {"reason": "sensitive"},
    ),
    "guardrail_findings": (
        "redacted guardrail findings for runs", "kept with run until pruned", "operational",
        "id run_id stage kind severity action redacted_snippet created_at", (), {"redacted_snippet": "sensitive"},
    ),
    "human_tasks": (
        "human-in-the-loop approval prompts and responses", "kept with run until pruned", "operational",
        "id run_id step_id prompt schema_json assignee status response_json expires_at created_at decided_at", (), {"prompt": "sensitive", "response_json": "sensitive"},
    ),
    "idempotency": (
        "idempotency keys and cached results", "retention window (maintenance.prune)", "operational",
        "key run_id step_key status result ts", (), {"result": "sensitive"},
    ),
    "import_runs": (
        "bulk import run summaries", "until user deletes", "operational",
        "id format root counts_json created_at", (), {"root": "sensitive"},
    ),
    "ledger_checkpoints": (
        "signed checkpoints of the run ledger", "until user deletes", "operational",
        "id run_id start_seq end_seq root_hash prev_checkpoint_hash signature created_at", (), {},
    ),
    "mcp_schema_history": (
        "MCP server tool schema change history", "until user deletes", "operational",
        "id server_id schema_hash diff_json approved created_at", (), {"diff_json": "sensitive"},
    ),
    "mcp_servers": (
        "configured MCP servers and tool allowlists", "until replaced or cleared", "operational",
        "id command args env status created_at last_error version binary_hash schema_hash allowed_tools_json limits_json pinned_at", (), {"env": "secret", "args": "sensitive"},
    ),
    "mcp_sessions": (
        "MCP session state", "until session closed", "operational",
        "id server_id request_id state progress_json started_at closed_at error", (), {"progress_json": "sensitive", "error": _CLASS_SENSITIVE},
    ),
    "messages": (
        "ingested messages and excerpts", "retention window (maintenance.prune)", "personal",
        "id external_id thread_id sender subject snippet body ts taint", (), {"body": "sensitive", "snippet": "sensitive"},
    ),
    "meta": (
        "database schema and instance metadata", "until replaced or cleared", "operational",
        "key value", (), {},
    ),
    "metrics": (
        "gauge metrics for /metrics", "until replaced or cleared", "operational",
        "name value updated_at", (), {},
    ),
    "model_cache": (
        "encrypted model response cache", "until expiry or pruned", "operational",
        "key provider model response created_at expires_at sensitivity", ("response",), {"response": "sensitive"},
    ),
    "model_capabilities": (
        "probed capabilities for local models", "until replaced or cleared", "operational",
        "model caps_json checked_at", (), {},
    ),
    "model_tool_calls": (
        "model-requested tool call records", "until user deletes", "operational",
        "id run_id model tool args_hash status created_at", (), {},
    ),
    "model_usage": (
        "per-call model usage telemetry", "retention window (maintenance.prune)", "operational",
        "id ts provider model task prompt_tokens completion_tokens latency_ms ok cached error", (), {"error": _CLASS_SENSITIVE},
    ),
    "notifications": (
        "delivered notification records", "retention window (maintenance.prune)", "operational",
        "id ts kind title body status delivered_at attempts last_error ack_at claimed_at", (), {"title": "sensitive", "body": "sensitive"},
    ),
    "policy_rules": (
        "policy rules matched against tool calls", "until replaced or cleared", "operational",
        "id version priority enabled match_json decision reason created_at updated_at", (), {},
    ),
    "policy_versions": (
        "versioned policy documents and digests", "until user deletes", "operational",
        "version document_json digest created_at created_by", (), {},
    ),
    "proactivity_arms": (
        "bandit arm statistics for proactivity", "until user deletes", "operational",
        "arm_id kind bucket channel alpha beta mean variance pulls updated_at", (), {},
    ),
    "proactivity_decisions": (
        "proactivity scoring decisions and explanations", "until user deletes", "operational",
        "candidate_id arm_id kind bucket channel weights_version contributions_json prior_mean sampled_value formula fallback_reason reset_reason created_at", (), {"contributions_json": "sensitive", "fallback_reason": "sensitive", "reset_reason": "sensitive"},
    ),
    "proactivity_reports": (
        "weekly proactivity evaluation reports", "until user deletes", "operational",
        "id week_start week_end timezone generated_at counts_json checksum status incomplete incomplete_reason delivered_at notification_id", (), {"counts_json": "sensitive"},
    ),
    "proactivity_weights": (
        "versioned proactivity scorer weights", "until user deletes", "operational",
        "version weights_json created_at active", (), {},
    ),
    "quiet_windows": (
        "local-time quiet windows for proactive delivery", "until user deletes", "personal",
        "id start_utc end_utc timezone reason", (), {"reason": "sensitive"},
    ),
    "run_recordings": (
        "recorded adapter requests/responses for runs", "kept with run until pruned", "operational",
        "id run_id step_id adapter request_hash response_json created_at", (), {"response_json": "sensitive"},
    ),
    "run_steps": (
        "steps of an agent run", "kept with run until pruned", "operational",
        "id run_id seq kind payload prev_hash hash created_at step_key depends_on attempt status", (), {"payload": "sensitive"},
    ),
    "runs": (
        "agent runs, plans and lease state", "kept with run until pruned", "operational",
        "id intent tool args state risk decision created_at updated_at plan budget checkpoint trace_id idempotency_key error parent_run lease_owner lease_until taint fencing_token recovered budget_state not_replayable on_failure irreversible wake_at waiting_on wait_reason", (), {"intent": "personal", "args": "sensitive", "plan": "sensitive", "checkpoint": "sensitive", "error": _CLASS_SENSITIVE},
    ),
    "sandbox_violations": (
        "sandbox enforcement denials reported by the platform backend", "until user deletes", "operational",
        "id run_id step_id kind detail created_at", (), {"detail": "sensitive"},
    ),
    "scheduler_runs": (
        "scheduler tick history", "retention window (maintenance.prune)", "operational",
        "id job scheduled_for started_at finished_at status detail", (), {"detail": "sensitive"},
    ),
    "schema_migrations": (
        "applied database migrations and checksums", "until user deletes", "operational",
        "version name checksum applied_at duration_ms legacy", (), {},
    ),
    "secrets": (
        "AES-GCM encrypted secret values", "until replaced or deleted", "secret",
        "name nonce ciphertext created_at updated_at", ("nonce", "ciphertext"), {},
    ),
    "sensitive_keys": (
        "wrapped data-encryption keys per sensitivity level", "until retired", "secret",
        "sensitivity version wrapped_key created_at retired_at", ("wrapped_key",), {},
    ),
    "sensitive_unlocks": (
        "audit records for temporary sensitive-data unlocks", "until user deletes", "operational",
        "id ts action sensitivity version ttl_seconds detail", (), {"detail": "sensitive"},
    ),
    "settings": (
        "user and runtime settings (secret-like keys excluded from evidence)", "until replaced or cleared", "operational",
        "key value", (), {"value": "sensitive"},
    ),
    "signals": (
        "normalized inbound signals", "retention window (maintenance.prune)", "personal",
        "id source kind payload ts taint dedupe_key processed subject object urgency links_json status error attempts claimed_at", (), {"payload": "sensitive", "subject": "personal", "object": "personal"},
    ),
    "skills": (
        "installed skill manifests", "until replaced or cleared", "operational",
        "id version manifest installed_at enabled", (), {"manifest": "sensitive"},
    ),
    "sync_applied": (
        "applied sync operations per device", "until replaced or cleared", "operational",
        "op_id device_id applied_at", (), {},
    ),
    "sync_conflicts": (
        "sync conflicts awaiting resolution", "until resolved or deleted", "operational",
        "id entity_table entity_id op_id device_id base_version local_version remote_version payload_json payload_hash reason created_at resolved_at", (), {"payload_json": "sensitive"},
    ),
    "sync_cursors": (
        "per-peer sync cursors", "until replaced or cleared", "operational",
        "peer_device entity_table last_version", (), {},
    ),
    "sync_devices": (
        "peer sync device cursors", "until replaced or cleared", "operational",
        "device_id last_seen last_ack_version", (), {},
    ),
    "sync_erased": (
        "erased entity tombstones for sync", "until replaced or cleared", "operational",
        "entity_table entity_id erased_at erase_version tombstone_hash reason", (), {},
    ),
    "sync_ops": (
        "sync change-log operations", "until replaced or cleared", "operational",
        "id entity_table entity_id op version base_version device_id ts payload_hash payload_json tombstone", (), {"payload_json": "sensitive"},
    ),
    "sync_reflected": (
        "reflected sync versions", "until replaced or cleared", "operational",
        "entity_table entity_id version payload_hash", (), {},
    ),
    "sync_state": (
        "per-table sync versions", "until replaced or cleared", "operational",
        "entity_table last_version", (), {},
    ),
    "sync_versions": (
        "per-entity sync versions and hashes", "until replaced or cleared", "operational",
        "entity_table entity_id last_version payload_hash", (), {},
    ),
    "taint_sources": (
        "taint provenance for events and entities", "until user deletes", "operational",
        "entity_type entity_id source_event_id taint created_at", (), {},
    ),
    "tasks": (
        "tracked tasks and due dates", "until user deletes", "personal",
        "id title status due source_run created_at updated_at external_id connector", (), {"title": "sensitive"},
    ),
    "travel_periods": (
        "travel periods selecting the local timezone for quiet hours", "until user deletes", "personal",
        "id start_date end_date timezone", (), {},
    ),
    "webhook_dlq": (
        "failed webhook deliveries with payloads", "retention window (maintenance.prune)", "operational",
        "id source provider event_id reason payload_hash payload_json signature_hash signature_verified verify_timestamp verify_nonce attempts status created_at last_attempt_at", (), {"payload_json": "sensitive", "signature_hash": "secret"},
    ),
    "webhook_events": (
        "received webhook events", "retention window (maintenance.prune)", "operational",
        "id source dedupe_key payload ts status", (), {"payload": "sensitive"},
    ),
    "webhook_subscriptions": (
        "webhook subscription lifecycle and renewal state", "until revoked or deleted", "operational",
        "id source provider events status expires_at last_used_at created_at updated_at renew_mode last_renew_at renew_error", (), {},
    ),
}


def evidence(conn: sqlite3.Connection, home: Path) -> Dict[str, Any]:
    settings = {}
    for row in conn.execute("SELECT key, value FROM settings ORDER BY key"):
        if _is_sensitive_setting(row["key"]):
            continue
        settings[row["key"]] = row["value"]
    return {
        "generated_at": utc_now(),
        "version": __version__,
        "schema_version": migrations.current_version(conn),
        "latest_schema": migrations.LATEST_VERSION,
        "home": str(home),
        "policy": policy.load_policy(conn),
        "settings": settings,
        "stats": maintenance.stats(conn),
        "controls": _controls(),
        "soc2": _soc2_mapping(),
        "gaps": _gaps(),
    }


def write_evidence(conn: sqlite3.Connection, home: Path, out: Path) -> Path:
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(evidence(conn, home), ensure_ascii=False, indent=2, sort_keys=True)
    fd = os.open(str(out), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(payload)
    return out


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_lower_hex(value: Any, length: int) -> bool:
    return (
        isinstance(value, str)
        and len(value) == length
        and all(char in "0123456789abcdef" for char in value)
    )


def _write_private(path: Path, data: bytes) -> None:
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)


def _read_regular(path: Path) -> Optional[bytes]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        chunks = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)
    except OSError:
        return None
    finally:
        os.close(fd)


def _parse_manifest(manifest_bytes: bytes) -> Dict[str, Any]:
    try:
        manifest = json.loads(manifest_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ValidationError("bundle manifest is malformed") from None
    if not isinstance(manifest, dict) or set(manifest) != {
        "format", "generated_at", "files", "signature_alg",
    }:
        raise ValidationError("bundle manifest is malformed")
    if (
        manifest["format"] != BUNDLE_FORMAT
        or manifest["signature_alg"] != "ed25519"
        or not isinstance(manifest["generated_at"], str)
        or not manifest["generated_at"]
    ):
        raise ValidationError("bundle manifest is malformed")
    files = manifest["files"]
    if not isinstance(files, list) or len(files) != 1:
        raise ValidationError("bundle manifest file list mismatch")
    entry = files[0]
    if not isinstance(entry, dict) or set(entry) != {"path", "size", "sha256"}:
        raise ValidationError("bundle manifest file list mismatch")
    size = entry["size"]
    if (
        entry["path"] != BUNDLE_EVIDENCE
        or not isinstance(size, int)
        or isinstance(size, bool)
        or size < 0
        or not _is_lower_hex(entry["sha256"], 64)
    ):
        raise ValidationError("bundle manifest file list mismatch")
    return manifest


def build_bundle(
    conn: sqlite3.Connection, home: Path, out_dir: Any, key_path: Any
) -> Dict[str, Any]:
    """Write a signed evidence bundle (evidence.json, manifest.json, manifest.sig)."""
    out = Path(out_dir).expanduser()
    key = Path(key_path).expanduser()
    out_abs = Path(os.path.realpath(os.path.abspath(str(out))))
    key_abs = Path(os.path.realpath(os.path.abspath(str(key))))
    if key_abs == out_abs or out_abs in key_abs.parents:
        raise ValidationError("signing key must be outside the bundle")
    if out.exists() and (not out.is_dir() or any(out.iterdir())):
        raise ValidationError(
            "bundle directory must not already exist or must be empty: {}".format(out)
        )
    seed = connector_trust.load_seed_file(key)
    evidence_bytes = json.dumps(
        evidence(conn, home), ensure_ascii=False, indent=2, sort_keys=True
    ).encode("utf-8")
    manifest = {
        "format": BUNDLE_FORMAT,
        "generated_at": utc_now(),
        "files": [
            {
                "path": BUNDLE_EVIDENCE,
                "size": len(evidence_bytes),
                "sha256": _sha256_hex(evidence_bytes),
            }
        ],
        "signature_alg": "ed25519",
    }
    manifest_bytes = json.dumps(
        manifest, ensure_ascii=False, indent=2, sort_keys=True
    ).encode("utf-8")
    signature_bytes = crypto.sign_ed25519(seed, manifest_bytes).hex().encode("ascii")
    created: List[Path] = []
    try:
        os.makedirs(str(out), mode=0o700, exist_ok=True)
        for name, data in (
            (BUNDLE_EVIDENCE, evidence_bytes),
            (BUNDLE_MANIFEST, manifest_bytes),
            (BUNDLE_SIGNATURE, signature_bytes),
        ):
            target = out / name
            created.append(target)
            _write_private(target, data)
    except OSError:
        for target in created:
            try:
                os.unlink(str(target))
            except OSError:
                pass
        raise
    return {
        "ok": True,
        "bundle": str(out),
        "manifest_sha256": _sha256_hex(manifest_bytes),
        "signature": str(out / BUNDLE_SIGNATURE),
        "files": manifest["files"],
    }


def verify_bundle(bundle_dir: Any, public_key_hex: str) -> Dict[str, Any]:
    """Verify a signed evidence bundle offline (no home, database or socket)."""
    if not _is_lower_hex(public_key_hex, 64):
        raise ValidationError("public key must be 64 lowercase hex characters")
    public_key = bytes.fromhex(public_key_hex)
    bundle_text = str(bundle_dir)
    path = Path(bundle_dir)
    if os.path.islink(str(path)) or not os.path.isdir(str(path)):
        raise ValidationError("bundle directory is not a directory: {}".format(bundle_text))
    try:
        names = os.listdir(str(path))
    except OSError:
        raise ValidationError(
            "bundle directory is not a directory: {}".format(bundle_text)
        ) from None
    if BUNDLE_MANIFEST not in names:
        raise ValidationError("bundle manifest missing or unreadable")
    if BUNDLE_SIGNATURE not in names:
        raise ValidationError("bundle signature missing")
    if BUNDLE_EVIDENCE not in names:
        raise ValidationError("bundle file missing: {}".format(BUNDLE_EVIDENCE))
    unexpected = sorted(name for name in names if name not in _BUNDLE_NAMES)
    if unexpected:
        raise ValidationError("unexpected file in bundle: {}".format(unexpected[0]))
    for name in sorted(_BUNDLE_NAMES):
        try:
            info = os.lstat(str(path / name))
        except OSError:
            raise ValidationError("bundle file missing: {}".format(name)) from None
        if not stat.S_ISREG(info.st_mode):
            raise ValidationError(
                "bundle file is not a regular file: {}".format(name)
            )
    manifest_bytes = _read_regular(path / BUNDLE_MANIFEST)
    if manifest_bytes is None:
        raise ValidationError("bundle manifest is malformed")
    manifest = _parse_manifest(manifest_bytes)
    signature_raw = _read_regular(path / BUNDLE_SIGNATURE)
    if signature_raw is None:
        raise ValidationError("bundle signature malformed")
    try:
        signature_text = signature_raw.decode("ascii").strip()
    except UnicodeDecodeError:
        raise ValidationError("bundle signature malformed") from None
    if not _is_lower_hex(signature_text, 128):
        raise ValidationError("bundle signature malformed")
    signature = bytes.fromhex(signature_text)
    if not crypto.verify_ed25519(public_key, manifest_bytes, signature):
        raise ValidationError("bundle signature mismatch")
    evidence_bytes = _read_regular(path / BUNDLE_EVIDENCE)
    if evidence_bytes is None:
        raise ValidationError(
            "bundle file unreadable: {}".format(BUNDLE_EVIDENCE)
        )
    entry = manifest["files"][0]
    if (
        len(evidence_bytes) != entry["size"]
        or _sha256_hex(evidence_bytes) != entry["sha256"]
    ):
        raise ValidationError(
            "bundle file digest mismatch: {}".format(BUNDLE_EVIDENCE)
        )
    try:
        evidence_doc = json.loads(evidence_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ValidationError("bundle evidence is not valid JSON") from None
    if not isinstance(evidence_doc, dict):
        raise ValidationError("bundle evidence is not valid JSON")
    return {
        "ok": True,
        "bundle": bundle_text,
        "manifest_sha256": _sha256_hex(manifest_bytes),
        "format": BUNDLE_FORMAT,
        "generated_at": manifest["generated_at"],
        "files": [
            {
                "path": BUNDLE_EVIDENCE,
                "size": entry["size"],
                "sha256": entry["sha256"],
            }
        ],
    }


def _controls() -> List[Dict[str, Any]]:
    return [
        {
            "id": "access-control",
            "name": "Logical access",
            "status": "implemented",
            "evidence": [
                "loopback API",
                "bearer token 0600",
                "Host allowlist",
                "OAuth scopes + revoke",
                "relay device tokens",
                "webhook secret vault + rotation + pause",
            ],
        },
        {
            "id": "change-management",
            "name": "Change management",
            "status": "implemented",
            "evidence": [
                "forward-only migrations",
                "CI lint + tests + coverage gate",
                "contract and migration-matrix tests",
                "release manifest + SBOM + attestation",
                "scripts/verify_release.py end-to-end artifact verification",
                "cosign-compatible Ed25519 public-key export",
            ],
        },
        {
            "id": "data-protection",
            "name": "Data protection",
            "status": "implemented",
            "evidence": [
                "AES-GCM secrets",
                "encrypted model cache",
                "signed/encrypted backups",
                "E2EE sync",
                "sensitivity filters",
            ],
        },
        {
            "id": "monitoring",
            "name": "Monitoring and audit",
            "status": "implemented",
            "evidence": [
                "hash-chained run ledger",
                "audit log",
                "Prometheus /metrics",
                "Grafana starter dashboard",
                "webhook subscription lifecycle audit",
                "scheduler expiry warnings for webhook subscriptions",
            ],
        },
        {
            "id": "resilience",
            "name": "Resilience",
            "status": "implemented",
            "evidence": [
                "atomic run leases",
                "checkpoints/resume/cancel",
                "retention/prune",
                "ETag conflict handling",
                "container and bwrap sandbox execution verified in CI",
            ],
        },
        {
            "id": "privacy",
            "name": "Privacy rights",
            "status": "implemented",
            "evidence": [
                "dt privacy export/forget/purge",
                "retention settings",
                "local-first by default",
            ],
        },
    ]


def _soc2_mapping() -> List[Dict[str, Any]]:
    criteria = {
        "access-control": {
            "criteria": ["CC6.1", "CC6.2", "CC6.3"],
            "note": "Logical access, registration, and credential lifecycle.",
        },
        "change-management": {
            "criteria": ["CC8.1"],
            "note": "Authorized, tested, and approved changes with CI gates.",
        },
        "data-protection": {
            "criteria": ["CC6.7", "CC9.2"],
            "note": "Encrypted transmission/storage and data retention.",
        },
        "monitoring": {
            "criteria": ["CC7.1", "CC7.2", "CC7.3"],
            "note": "Anomalous event detection, monitoring, and evaluation.",
        },
        "resilience": {
            "criteria": ["A1.1", "A1.2", "A1.3"],
            "note": "Capacity, availability, and recovery (backups, checkpoints).",
        },
        "privacy": {
            "criteria": ["P3.1", "P3.2", "P5.1", "P6.1"],
            "note": "Access, retention, and disclosure of personal information.",
        },
    }
    mapping = []
    for control in _controls():
        entry = criteria.get(control["id"], {})
        mapping.append(
            {
                "control": control["id"],
                "criteria": entry.get("criteria", []),
                "note": entry.get("note", ""),
                "status": control["status"],
            }
        )
    return mapping


def _gaps() -> List[str]:
    return [
        "No SOC 2 / ISO 27001 certificate. A readiness mapping of implemented "
        "controls to SOC 2 Trust Services Criteria is included in this export.",
        "No HIPAA/BAA; health features are lifestyle support only.",
        "Single-user local model; no hosted multi-tenant isolation.",
        "Provider-side deletion and model-provider retention are out of scope.",
        "Relay is self-hosted; operators own TLS, ACLs, and retention.",
    ]


def _live_schema(conn: sqlite3.Connection) -> Dict[str, List[str]]:
    """Return the ordinary tables and their columns; exclusions documented below."""
    tables = conn.execute(
        "SELECT name, sql FROM sqlite_master WHERE type = 'table' ORDER BY name"
    ).fetchall()
    virtual = {
        row["name"]
        for row in tables
        if (row["sql"] or "").lstrip().upper().startswith("CREATE VIRTUAL TABLE")
    }
    live: Dict[str, List[str]] = {}
    for row in tables:
        name = row["name"]
        if name.startswith("sqlite_"):
            continue
        if name in virtual or any(name.startswith(table + "_") for table in virtual):
            continue
        quoted = name.replace('"', '""')
        columns = conn.execute('PRAGMA table_info("{}")'.format(quoted)).fetchall()
        live[name] = sorted(column["name"] for column in columns)
    return live


def inventory(conn: sqlite3.Connection) -> Dict[str, Any]:
    """Generate the data inventory from schema metadata only; never reads rows."""
    live = _live_schema(conn)
    entries: List[Dict[str, Any]] = []
    for table in sorted(live):
        registered_table = _INVENTORY_REGISTRY.get(table)
        if registered_table is None:
            raise UnclassifiedSchemaError("unclassified table: {}".format(table))
        (
            purpose,
            retention,
            default_class,
            columns_spec,
            encrypted_columns,
            overrides,
        ) = registered_table
        known_columns = set(columns_spec.split())
        for column in live[table]:
            if column not in known_columns:
                raise UnclassifiedSchemaError(
                    "unclassified column: {}.{}".format(table, column)
                )
            classification = overrides.get(column, default_class)
            if classification not in INVENTORY_CLASSIFICATIONS:
                raise ValueError(
                    "invalid classification for {}.{}: {}".format(
                        table, column, classification
                    )
                )
            entries.append(
                {
                    "table": table,
                    "column": column,
                    "purpose": purpose,
                    "classification": classification,
                    "retention": retention,
                    "encrypted": column in encrypted_columns,
                    "sync_included": table in SYNCABLE_TABLES,
                }
            )
    return {
        "generated_at": utc_now(),
        "schema_version": migrations.current_version(conn),
        "columns": entries,
    }


def write_inventory(conn: sqlite3.Connection, out: Path) -> Path:
    """Write the 0600 inventory; a failed classification writes no file."""
    out = Path(out)
    payload = json.dumps(inventory(conn), ensure_ascii=False, indent=2, sort_keys=True)
    out.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(out), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(payload)
    return out


def _dpia_review(approve: bool, reviewer: Any) -> Dict[str, Any]:
    if not approve:
        if reviewer is not None:
            raise ValidationError("DPIA reviewer requires approve=True")
        return {"status": "draft", "reviewer": None, "reviewed_at": None}
    if not isinstance(reviewer, str) or not reviewer.strip():
        raise ValidationError("approved DPIA requires a non-empty reviewer")
    return {
        "status": "approved",
        "reviewer": reviewer.strip(),
        "reviewed_at": utc_now(),
    }


def _dpia_taint_sources(conn: sqlite3.Connection) -> Dict[str, Any]:
    known = sorted(
        set(taint.REFERENCE_KEYS.values()) | set(taint.RESULT_ENTITY_TYPES.values())
    )
    rows = conn.execute(
        "SELECT entity_type, taint, COUNT(*) AS count FROM taint_sources "
        "GROUP BY entity_type, taint ORDER BY entity_type, taint"
    ).fetchall()
    return {
        "known_types": known,
        "observed": [
            {
                "entity_type": row["entity_type"],
                "taint": row["taint"],
                "count": int(row["count"]),
            }
            for row in rows
        ],
    }


def _dpia_setting_value(key: str, value: str) -> str:
    if key not in _DPIA_URL_SETTINGS:
        return value
    try:
        parts = urlsplit(value)
        if not parts.scheme or not parts.hostname:
            return "[invalid URL]"
        pairs: List[Tuple[str, str]] = []
        for name, item in parse_qsl(
            parts.query.replace(";", "&"), keep_blank_values=True
        ):
            if name.lower() in _DPIA_URL_QUERY_ALLOWLIST:
                pairs.append((name, item))
            else:
                pairs.append((name, "REDACTED"))
        query = urlencode(pairs)
        netloc = parts.netloc.rsplit("@", 1)[-1]
        redacted = "{}://{}{}".format(parts.scheme, netloc, parts.path)
        if query:
            redacted += "?" + query
        return redacted
    except Exception:
        return "[invalid URL]"


def _dpia_egress_points(conn: sqlite3.Connection) -> Dict[str, Any]:
    settings: Dict[str, str] = {}
    for row in conn.execute("SELECT key, value FROM settings ORDER BY key").fetchall():
        key = row["key"]
        if _is_sensitive_setting(key):
            continue
        if key in _DPIA_EGRESS_SETTINGS:
            settings[key] = _dpia_setting_value(key, row["value"])
    connectors = [
        {"id": row["id"], "status": row["status"]}
        for row in conn.execute("SELECT id, status FROM connectors ORDER BY id").fetchall()
    ]
    webhooks = [
        {
            "id": row["id"],
            "source": row["source"],
            "provider": row["provider"],
            "status": row["status"],
        }
        for row in conn.execute(
            "SELECT id, source, provider, status FROM webhook_subscriptions ORDER BY id"
        ).fetchall()
    ]
    mcp_servers = [
        {"id": row["id"], "status": row["status"]}
        for row in conn.execute(
            "SELECT id, status FROM mcp_servers ORDER BY id"
        ).fetchall()
    ]
    return {
        "settings": settings,
        "connectors": connectors,
        "webhooks": webhooks,
        "mcp_servers": mcp_servers,
    }


def dpia(
    conn: sqlite3.Connection, *, approve: bool = False, reviewer: Any = None
) -> Dict[str, Any]:
    """Build the DPIA template from schema metadata and non-value metadata."""
    review = _dpia_review(approve, reviewer)
    inventory_doc = inventory(conn)
    grouped = {classification: [] for classification in INVENTORY_CLASSIFICATIONS}
    for entry in inventory_doc["columns"]:
        grouped[entry["classification"]].append(
            "{}.{}".format(entry["table"], entry["column"])
        )
    data_categories = [
        {
            "classification": classification,
            "columns": sorted(grouped[classification]),
        }
        for classification in INVENTORY_CLASSIFICATIONS
    ]
    mitigations = [
        {
            "id": control["id"],
            "name": control["name"],
            "status": control["status"],
            "evidence": list(control["evidence"]),
        }
        for control in _controls()
    ]
    return {
        "format": DPIA_FORMAT,
        "generated_at": utc_now(),
        "schema_version": migrations.current_version(conn),
        "data_categories": data_categories,
        "taint_sources": _dpia_taint_sources(conn),
        "egress_points": _dpia_egress_points(conn),
        "mitigations": mitigations,
        "review": review,
    }


def write_dpia(
    conn: sqlite3.Connection,
    out: Path,
    *,
    approve: bool = False,
    reviewer: Any = None,
) -> Path:
    """Write the 0600 DPIA; validation and build finish before the file opens."""
    out = Path(out)
    payload = json.dumps(
        dpia(conn, approve=approve, reviewer=reviewer),
        ensure_ascii=False,
        indent=2,
        sort_keys=True,
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(out), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(payload)
    return out


def _dsar_iso_utc(value: datetime) -> str:
    """Render an aware datetime as a UTC second-resolution ISO-8601 string."""
    return value.astimezone(timezone.utc).replace(microsecond=0).isoformat()


def _parse_dsar_requested_at(value: Any) -> datetime:
    """Parse a requested_at string; it must carry an explicit timezone."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(
            "requested_at must be an ISO-8601 timestamp with a timezone"
        )
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        raise ValidationError(
            "requested_at must be an ISO-8601 timestamp with a timezone"
        ) from None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValidationError(
            "requested_at must be an ISO-8601 timestamp with a timezone"
        )
    return parsed


def _parse_dsar_audit_ts(value: Any) -> Optional[datetime]:
    """Parse an audit row timestamp if it is an aware ISO-8601 string."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(timezone.utc).replace(microsecond=0)


def dsar(
    conn: sqlite3.Connection,
    *,
    subject_id: Any,
    kind: Any,
    requested_at: Any,
    sla_days: Any = DEFAULT_DSAR_SLA_DAYS,
    now: Any = None,
) -> Dict[str, Any]:
    """Report the SLA state of one data-subject request from local audit rows.

    Read-only: no audit row is written and no table is changed.  Completion is
    derived from ``privacy.export`` / ``privacy.forget`` audit rows whose
    timestamp falls inside ``requested_at <= ts <= now``.
    """
    if not isinstance(subject_id, str) or not subject_id.strip():
        raise ValidationError("subject_id is required")
    subject = subject_id.strip()
    if kind not in DSAR_KINDS:
        raise ValidationError("kind must be export or delete")
    requested_dt = _parse_dsar_requested_at(requested_at)
    if now is None:
        now_dt = datetime.now(timezone.utc).replace(microsecond=0)
    else:
        if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
            raise ValidationError("now must be an aware datetime")
        now_dt = now.astimezone(timezone.utc).replace(microsecond=0)
    if isinstance(sla_days, bool) or not isinstance(sla_days, int) or not (
        1 <= sla_days <= 365
    ):
        raise ValidationError("sla_days must be an integer between 1 and 365")
    requested_dt = requested_dt.astimezone(timezone.utc).replace(microsecond=0)
    if requested_dt > now_dt:
        raise ValidationError("requested_at must not be in the future")

    action = "privacy.export" if kind == "export" else "privacy.forget"
    rows = conn.execute(
        "SELECT rowid AS rid, id, ts FROM audit "
        "WHERE action = ? AND target = ?",
        (action, subject),
    ).fetchall()
    matches: List[Tuple[datetime, int, str]] = []
    for row in rows:
        row_dt = _parse_dsar_audit_ts(row["ts"])
        if row_dt is None:
            continue
        if requested_dt <= row_dt <= now_dt:
            matches.append((row_dt, int(row["rid"]), str(row["id"])))
    matches.sort(key=lambda item: (item[0], item[1]))

    due_dt = requested_dt + timedelta(days=sla_days)
    if matches:
        completed_dt, _, completion_id = matches[0]
        completed = True
        completed_at: Optional[str] = _dsar_iso_utc(completed_dt)
        completion_audit_id: Optional[str] = completion_id
        overdue = completed_dt > due_dt
        if overdue:
            overdue_seconds = int((completed_dt - due_dt).total_seconds())
        else:
            overdue_seconds = 0
        elapsed_seconds = int((completed_dt - requested_dt).total_seconds())
    else:
        completed = False
        completed_at = None
        completion_audit_id = None
        overdue = now_dt > due_dt
        if overdue:
            overdue_seconds = int((now_dt - due_dt).total_seconds())
        else:
            overdue_seconds = 0
        elapsed_seconds = int((now_dt - requested_dt).total_seconds())

    return {
        "format": DSAR_FORMAT,
        "generated_at": _dsar_iso_utc(now_dt),
        "subject_id": subject,
        "kind": kind,
        "requested_at": _dsar_iso_utc(requested_dt),
        "sla_days": sla_days,
        "due_at": _dsar_iso_utc(due_dt),
        "completed": completed,
        "completed_at": completed_at,
        "completion_audit_id": completion_audit_id,
        "status": "completed" if completed else "pending",
        "overdue": overdue,
        "overdue_seconds": overdue_seconds,
        "elapsed_seconds": elapsed_seconds,
    }


def retention_proof_path(home: Path, out: Any = None) -> Path:
    """Where a retention proof lives: ``out`` when given, else under home."""
    if out is not None:
        return Path(out).expanduser()
    return Path(home) / RETENTION_PROOF_FILE


def _retention_count(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def run_retention(
    conn: sqlite3.Connection,
    home: Path,
    *,
    older_than_days: Any = 90,
    keep_recent_runs: Any = 200,
    out: Any = None,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Prune, record one audit row and write the matching 0600 proof.

    The prune policy is exactly ``maintenance.prune``.  This wrapper only
    normalizes its per-table counts, anchors them in the audit chain and
    writes the latest proof document.
    """
    if not _retention_count(older_than_days):
        raise ValidationError("older_than_days must be a non-negative integer")
    if not _retention_count(keep_recent_runs):
        raise ValidationError("keep_recent_runs must be a non-negative integer")
    raw = maintenance.prune(
        conn,
        older_than_days=older_than_days,
        keep_recent_runs=keep_recent_runs,
        now=now,
    )
    removed = {
        table: int(count)
        for table, count in sorted(raw.items())
        if int(count) > 0
    }
    removed_total = sum(removed.values())
    audit_id = obs.audit(
        conn,
        "compliance.retention",
        actor="user",
        detail={
            "older_than_days": older_than_days,
            "keep_recent_runs": keep_recent_runs,
            "removed": removed,
            "removed_total": removed_total,
        },
    )
    proof: Dict[str, Any] = {
        "format": RETAIN_FORMAT,
        "generated_at": utc_now(),
        "older_than_days": older_than_days,
        "keep_recent_runs": keep_recent_runs,
        "removed": removed,
        "removed_total": removed_total,
        "audit_id": audit_id,
    }
    proof["digest"] = _sha256_hex(
        canonical(proof).encode("utf-8")
    )
    path = retention_proof_path(home, out)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(
        proof, ensure_ascii=False, indent=2, sort_keys=True
    ).encode("utf-8")
    _write_private(path, payload)
    return proof


def verify_retention_proof(
    conn: sqlite3.Connection, path: Any
) -> Dict[str, Any]:
    """Verify one retention proof and its audit-chain anchor, read-only."""
    path = Path(path).expanduser()
    raw = _read_regular(path)
    if raw is None:
        raise ValidationError("retention proof cannot be read: {}".format(path))
    try:
        proof = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ValidationError("retention proof is malformed") from None
    keys = {
        "format", "generated_at", "older_than_days", "keep_recent_runs",
        "removed", "removed_total", "audit_id", "digest",
    }
    if not isinstance(proof, dict) or set(proof) != keys:
        raise ValidationError("retention proof is malformed")
    removed = proof["removed"]
    if (
        not isinstance(proof["format"], str)
        or not isinstance(proof["generated_at"], str)
        or not _retention_count(proof["older_than_days"])
        or not _retention_count(proof["keep_recent_runs"])
        or not isinstance(removed, dict)
        or any(
            not isinstance(table, str)
            or not table
            or not _retention_count(count)
            for table, count in removed.items()
        )
        or not _retention_count(proof["removed_total"])
        or not _is_lower_hex(proof["audit_id"], 32)
        or not _is_lower_hex(proof["digest"], 64)
    ):
        raise ValidationError("retention proof is malformed")
    if proof["format"] != RETAIN_FORMAT:
        raise ValidationError("retention proof format mismatch")
    digest_input = {key: value for key, value in proof.items() if key != "digest"}
    expected = _sha256_hex(canonical(digest_input).encode("utf-8"))
    if proof["digest"] != expected:
        raise ValidationError("retention proof digest mismatch")
    if proof["removed_total"] != sum(removed.values()):
        raise ValidationError("retention proof is malformed")
    row = conn.execute(
        "SELECT id, action, detail FROM audit WHERE id = ?",
        (proof["audit_id"],),
    ).fetchone()
    if row is None:
        raise ValidationError("retention proof audit record missing")
    expected_detail = {
        key: proof[key]
        for key in ("older_than_days", "keep_recent_runs", "removed", "removed_total")
    }
    try:
        detail = json.loads(row["detail"])
    except (TypeError, json.JSONDecodeError):
        detail = None
    if row["action"] != "compliance.retention" or detail != expected_detail:
        raise ValidationError("retention proof audit record mismatch")
    chain = obs.verify_audit(conn)
    if not chain.get("ok") or chain.get("checkpoint_errors"):
        raise ValidationError("retention proof audit chain invalid")
    return {
        "ok": True,
        "format": RETAIN_FORMAT,
        "removed_total": proof["removed_total"],
        "audit_id": proof["audit_id"],
        "older_than_days": proof["older_than_days"],
        "keep_recent_runs": proof["keep_recent_runs"],
    }
