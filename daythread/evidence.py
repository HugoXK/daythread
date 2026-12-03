"""Evidence graph for facts: citations, ``dt fact why``, and redaction (#71).

A fact without provenance is a rumor. :mod:`daythread.memory` already stores a
list of ledger event ids in ``facts.provenance``; that list says *which* event
produced the fact but not *what* the source said. This module keeps the missing
half: an :class:`~daythread.evidence` row per source, a many-to-many link from
facts to evidence, and one primary evidence row per fact for fast display.

Design rules that the tests pin down:

* a fact with no caller-supplied evidence gets a synthetic ``user`` row, never a
  fabricated quote;
* ``snippet`` is clipped, never executed, and never interpolated into SQL;
* ``url`` loses its query fragment and any query parameter that smells like a
  credential, because URLs are the place tokens leak into ledgers;
* ``content_hash`` is stable for the same source bytes so the backfill is
  idempotent and a re-import dedupes;
* redaction on delete keeps the hash and drops the readable snippet, so an audit
  can still prove *that* a source existed without leaving the secret readable.
"""

from __future__ import annotations

import hashlib
import sqlite3
from typing import Any, Dict, List, Optional, Sequence
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from uuid import uuid4

from .db import canonical, json_load, row_to_dict, utc_now

KINDS = ("event", "document", "url", "import", "synthetic", "legacy")
RELATIONS = ("asserted", "supports", "contradicts", "derived")
TAINTS = ("trusted", "untrusted")
SNIPPET_LIMIT = 500
REDACTED_SNIPPET = "[redacted]"

# A query parameter is dropped when its name contains one of these, or when its
# value looks like an opaque credential. Dropping the whole query string would
# also throw away harmless filters (``?page=2``), so the check is per parameter.
_SECRET_MARKERS = (
    "token",
    "secret",
    "key",
    "sig",
    "password",
    "passwd",
    "auth",
    "credential",
    "session",
    "code",
)


def clip(text: str, limit: int = SNIPPET_LIMIT) -> str:
    """Trim a snippet to a fixed length without splitting a surrogate pair."""
    if not isinstance(text, str):
        text = str(text)
    text = text.strip()
    if len(text) <= limit:
        return text
    return text[: limit - 1] + "\u2026"


def _looks_secret(value: str) -> bool:
    if len(value) < 24:
        return False
    has_digit = any(char.isdigit() for char in value)
    has_alpha = any(char.isalpha() for char in value)
    return has_digit and has_alpha


def sanitize_url(url: Optional[str]) -> Optional[str]:
    """Drop the fragment and every credential-looking query parameter.

    Returns ``None`` for an empty value. A URL that does not parse keeps its
    scheme-less text but still loses everything after ``#``: leaking a token is
    worse than losing a malformed link.
    """
    if not url:
        return None
    url = str(url).strip()
    if not url:
        return None
    url = url.split("#", 1)[0]
    try:
        parts = urlsplit(url)
    except ValueError:
        return url.split("?", 1)[0]
    if not parts.scheme and not parts.netloc:
        return parts.path.split("?", 1)[0]
    netloc = parts.netloc
    if parts.username is not None or parts.password is not None:
        # Credentials in the authority are the one credential position the query
        # checks below never see, so they are dropped, not masked.
        try:
            port = parts.port
        except ValueError:
            port = None
        host = parts.hostname or ""
        if ":" in host and not host.startswith("["):
            host = "[{}]".format(host)
        netloc = host if port is None else "{}:{}".format(host, port)
    kept = []
    for name, value in parse_qsl(parts.query, keep_blank_values=True):
        lowered = name.lower()
        if any(marker in lowered for marker in _SECRET_MARKERS):
            continue
        if _looks_secret(value):
            continue
        kept.append((name, value))
    query = urlencode(kept)
    return urlunsplit((parts.scheme, netloc, parts.path, query, ""))


def content_hash(snippet: str, url: Optional[str] = None, extra: Any = None) -> str:
    """Hash the source bytes an evidence row stands for."""
    payload = {"snippet": snippet, "url": url or "", "extra": extra or ""}
    return hashlib.sha256(canonical(payload).encode("utf-8")).hexdigest()


def _row(row: sqlite3.Row) -> Dict[str, Any]:
    record = row_to_dict(row)
    record["metadata"] = json_load(record.get("metadata") or "{}")
    return record


def add_evidence(
    conn: sqlite3.Connection,
    *,
    source: str,
    kind: str,
    snippet: str = "",
    url: Optional[str] = None,
    taint: str = "trusted",
    metadata: Optional[Dict[str, Any]] = None,
    ts: Optional[str] = None,
    evidence_id: Optional[str] = None,
    commit: bool = True,
) -> Dict[str, Any]:
    """Insert one evidence row and return it."""
    if kind not in KINDS:
        raise ValueError("evidence kind must be one of {}".format(", ".join(KINDS)))
    if taint not in TAINTS:
        raise ValueError("taint must be one of {}".format(", ".join(TAINTS)))
    if not source:
        raise ValueError("evidence source is required")
    if metadata is not None and not isinstance(metadata, dict):
        raise ValueError("metadata must be an object")
    clean_url = sanitize_url(url)
    body = clip(snippet)
    digest = content_hash(body, clean_url)
    record = {
        "id": evidence_id or uuid4().hex,
        "source": str(source),
        "kind": kind,
        "snippet": body,
        "url": clean_url,
        "content_hash": digest,
        "ts": ts or utc_now(),
        "taint": taint,
        "metadata": canonical(dict(metadata or {})),
    }
    conn.execute(
        """
        INSERT INTO evidence(
            id, source, kind, snippet, url, content_hash, ts, taint, metadata
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            record["id"],
            record["source"],
            record["kind"],
            record["snippet"],
            record["url"],
            record["content_hash"],
            record["ts"],
            record["taint"],
            record["metadata"],
        ),
    )
    if commit:
        conn.commit()
    record["metadata"] = dict(metadata or {})
    return record


def get_evidence(conn: sqlite3.Connection, evidence_id: str) -> Dict[str, Any]:
    row = conn.execute("SELECT * FROM evidence WHERE id = ?", (evidence_id,)).fetchone()
    if row is None:
        raise KeyError("evidence not found: {}".format(evidence_id))
    return _row(row)


def link(
    conn: sqlite3.Connection,
    fact_id: str,
    evidence_id: str,
    *,
    relation: str = "asserted",
    weight: float = 1.0,
    commit: bool = True,
) -> Dict[str, Any]:
    """Link a fact to an evidence row. Re-linking the same pair is a no-op."""
    if relation not in RELATIONS:
        raise ValueError("relation must be one of {}".format(", ".join(RELATIONS)))
    if not 0.0 <= float(weight) <= 1.0:
        raise ValueError("weight must be between 0 and 1")
    now = utc_now()
    conn.execute(
        """
        INSERT INTO fact_evidence(fact_id, evidence_id, relation, weight, created_at)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(fact_id, evidence_id, relation) DO UPDATE SET weight = excluded.weight
        """,
        (fact_id, evidence_id, relation, float(weight), now),
    )
    if commit:
        conn.commit()
    return {
        "fact_id": fact_id,
        "evidence_id": evidence_id,
        "relation": relation,
        "weight": float(weight),
    }


def for_fact(conn: sqlite3.Connection, fact_id: str) -> List[Dict[str, Any]]:
    """Return every evidence row linked to a fact, strongest link first."""
    rows = conn.execute(
        """
        SELECT e.*, fe.relation, fe.weight, fe.created_at AS linked_at
        FROM fact_evidence AS fe
        JOIN evidence AS e ON e.id = fe.evidence_id
        WHERE fe.fact_id = ?
        ORDER BY fe.weight DESC, e.ts ASC, e.id ASC
        """,
        (fact_id,),
    ).fetchall()
    return [_row(row) for row in rows]


def _primary(conn: sqlite3.Connection, fact_id: str) -> Optional[str]:
    row = conn.execute(
        "SELECT primary_evidence_id FROM facts WHERE id = ?", (fact_id,)
    ).fetchone()
    return None if row is None else row["primary_evidence_id"]


def explain(conn: sqlite3.Connection, fact_id: str) -> Dict[str, Any]:
    """Everything ``dt fact why`` needs: the fact, its sources, its path."""
    fact = conn.execute("SELECT * FROM facts WHERE id = ?", (fact_id,)).fetchone()
    if fact is None:
        raise KeyError("fact not found: {}".format(fact_id))
    fact_record = row_to_dict(fact)
    evidence = for_fact(conn, fact_id)
    provenance = json_load(fact_record.get("provenance") or "[]")
    if not isinstance(provenance, list):
        provenance = []
    events: List[Dict[str, Any]] = []
    for event_id in provenance:
        if not isinstance(event_id, str):
            continue
        row = conn.execute(
            "SELECT id, ts, source, type, payload, taint FROM events WHERE id = ?",
            (event_id,),
        ).fetchone()
        if row is None:
            events.append({"id": event_id, "missing": True})
        else:
            events.append(row_to_dict(row))
    return {
        "fact": fact_record,
        "evidence": evidence,
        "primary_evidence_id": fact_record.get("primary_evidence_id"),
        "unprovenanced": not evidence,
        "extraction": {"events": events},
    }


def _event_snippet(payload: Dict[str, Any]) -> str:
    """Describe an event without inventing text it does not contain."""
    if "predicate" in payload and "value" in payload:
        return "{} = {}".format(payload["predicate"], canonical(payload["value"]))
    if "text" in payload:
        return clip(str(payload["text"]))
    return clip(canonical(payload))


def backfill(conn: sqlite3.Connection) -> Dict[str, int]:
    """Give every existing fact at least one evidence row.

    Idempotent: evidence ids are derived from the event id, so running it twice
    adds nothing. Called by migration v22 and by ``memory.ensure_evidence``.
    """
    created = 0
    linked = 0
    synthetic = 0
    facts = conn.execute("SELECT id, provenance, subject_id, predicate, object, sensitivity, deleted_at FROM facts").fetchall()
    for fact in facts:
        links = conn.execute(
            "SELECT COUNT(*) AS n FROM fact_evidence WHERE fact_id = ?", (fact["id"],)
        ).fetchone()["n"]
        if links:
            continue
        provenance = json_load(fact["provenance"] or "[]")
        if not isinstance(provenance, list):
            provenance = []
        first_id: Optional[str] = None
        for event_id in provenance:
            if not isinstance(event_id, str) or not event_id:
                continue
            evidence_id = "ev-" + hashlib.sha256(
                "event:{}".format(event_id).encode("utf-8")
            ).hexdigest()[:24]
            row = conn.execute(
                "SELECT ts, source, payload, taint FROM events WHERE id = ?", (event_id,)
            ).fetchone()
            if row is not None:
                payload = json_load(row["payload"])
                if not isinstance(payload, dict):
                    payload = {"payload": payload}
                snippet = _event_snippet(payload)
                source = row["source"]
                taint = row["taint"]
                ts = row["ts"]
                kind = "event"
            else:
                snippet = "{} = {}".format(fact["predicate"], clip(str(fact["object"])))
                source = "migration"
                taint = "trusted"
                ts = utc_now()
                kind = "legacy"
            body = _backfill_snippet(fact, snippet)
            digest = content_hash(body, None)
            conn.execute(
                """
                INSERT OR IGNORE INTO evidence(
                    id, source, kind, snippet, url, content_hash, ts, taint, metadata
                ) VALUES (?, ?, ?, ?, NULL, ?, ?, ?, '{}')
                """,
                (evidence_id, source, kind, body, digest, ts, taint),
            )
            created += 1
            conn.execute(
                """
                INSERT OR IGNORE INTO fact_evidence(
                    fact_id, evidence_id, relation, weight, created_at
                ) VALUES (?, ?, 'asserted', 1.0, ?)
                """,
                (fact["id"], evidence_id, utc_now()),
            )
            linked += 1
            first_id = first_id or evidence_id
        if first_id is None:
            first_id = uuid4().hex
            snippet = _backfill_snippet(
                fact, "{} = {}".format(fact["predicate"], clip(str(fact["object"])))
            )
            conn.execute(
                """
                INSERT INTO evidence(
                    id, source, kind, snippet, url, content_hash, ts, taint, metadata
                ) VALUES (?, 'migration', 'synthetic', ?, NULL, ?, ?, 'trusted', '{}')
                """,
                (first_id, snippet, content_hash(snippet, None), utc_now()),
            )
            conn.execute(
                """
                INSERT OR IGNORE INTO fact_evidence(
                    fact_id, evidence_id, relation, weight, created_at
                ) VALUES (?, ?, 'asserted', 1.0, ?)
                """,
                (fact["id"], first_id, utc_now()),
            )
            created += 1
            linked += 1
            synthetic += 1
        conn.execute(
            "UPDATE facts SET primary_evidence_id = ? WHERE id = ? AND primary_evidence_id IS NULL",
            (first_id, fact["id"]),
        )
    return {"created": created, "linked": linked, "synthetic": synthetic}


def _backfill_snippet(fact: sqlite3.Row, snippet: str) -> str:
    """What the migration may store for one carried-over fact.

    ``add_fact()`` already refuses to copy a secret or health value into evidence;
    the migration walks rows that predate the evidence tables, so it has to make the
    same decision from ``facts.sensitivity`` and from the tombstone flag. A tombstone
    keeps its hash and its source, never a readable value.
    """
    sensitivity = fact["sensitivity"] or "normal"
    if sensitivity in ("secret", "health"):
        return "[redacted: sensitivity={}]".format(sensitivity)
    if fact["deleted_at"]:
        return "[redacted: deleted]"
    return clip(snippet)


def purge_facts(conn: sqlite3.Connection, fact_ids: Sequence[str]) -> Dict[str, int]:
    """Remove the evidence a set of erased facts brought in.

    This is the hard-erasure counterpart of ``redact_fact()``: rows are deleted, not
    blanked. Evidence still held by a fact outside ``fact_ids`` is kept, so erasing
    one subject cannot delete another subject's citation. A citation is held two
    ways: by a ``fact_evidence`` row, or by a live fact's ``primary_evidence_id``
    (a fact whose only citation is the pointer has no link row at all).

    Call order is fixed by the callers: ``privacy.forget_subject()``,
    ``privacy.purge_tombstones()`` and ``tools.apply_undo()`` call this *before*
    deleting the ``facts`` rows named in ``fact_ids``, because the survivor test
    reads ``facts``. The ``id NOT IN`` clause keeps the reversed order correct too.
    """
    ids = [fact_id for fact_id in fact_ids if fact_id]
    if not ids:
        return {"links": 0, "evidence": 0}
    placeholders = ", ".join("?" for _ in ids)
    evidence_ids = [
        row["evidence_id"]
        for row in conn.execute(
            "SELECT DISTINCT evidence_id FROM fact_evidence WHERE fact_id IN ({})".format(
                placeholders
            ),
            ids,
        )
    ]
    links = conn.execute(
        "DELETE FROM fact_evidence WHERE fact_id IN ({})".format(placeholders), ids
    ).rowcount
    removed = 0
    for evidence_id in evidence_ids:
        remaining = conn.execute(
            "SELECT COUNT(*) FROM fact_evidence WHERE evidence_id = ?", (evidence_id,)
        ).fetchone()[0]
        if remaining:
            continue
        # No link row left, but a live fact may still name this row as its primary
        # citation; deleting it would leave that fact citing nothing.
        survivor = conn.execute(
            "SELECT 1 FROM facts WHERE primary_evidence_id = ? "
            "AND deleted_at IS NULL AND id NOT IN ({}) LIMIT 1".format(placeholders),
            [evidence_id, *ids],
        ).fetchone()
        if survivor is not None:
            continue
        removed += conn.execute(
            "DELETE FROM evidence WHERE id = ?", (evidence_id,)
        ).rowcount
    return {"links": links, "evidence": removed}


def redact_fact(conn: sqlite3.Connection, fact_id: str) -> int:
    """Blank readable snippets for evidence only this (deleted) fact used.

    Evidence shared with another live fact is kept: redacting it would silently
    destroy that fact's citation. The hash stays in every case.
    """
    rows = conn.execute(
        """
        SELECT e.id AS evidence_id
        FROM fact_evidence AS fe
        JOIN evidence AS e ON e.id = fe.evidence_id
        WHERE fe.fact_id = ?
          AND EXISTS (
              SELECT 1 FROM fact_evidence AS other
              JOIN facts AS f ON f.id = other.fact_id
              WHERE other.evidence_id = e.id
                AND other.fact_id != ?
                AND f.deleted_at IS NULL
          ) = 0
        """,
        (fact_id, fact_id),
    ).fetchall()
    for row in rows:
        conn.execute(
            "UPDATE evidence SET snippet = ? WHERE id = ? AND snippet != ?",
            (REDACTED_SNIPPET, row["evidence_id"], REDACTED_SNIPPET),
        )
    return len(rows)
