"""Exportable compliance evidence for local deployments."""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path
from typing import Any, Dict, List

from . import __version__, maintenance, migrations, policy
from .db import utc_now

SENSITIVE = ("token", "secret", "password", "api_key", "cookie")


def evidence(conn: sqlite3.Connection, home: Path) -> Dict[str, Any]:
    settings = {}
    for row in conn.execute("SELECT key, value FROM settings ORDER BY key"):
        if any(marker in row["key"].lower() for marker in SENSITIVE):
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
