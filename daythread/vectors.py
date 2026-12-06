"""Deterministic local embeddings for the memory vector index (#68 V1).

The feature has to work with zero optional dependencies, offline, on a machine
with no model weights.  So the embedding here is a *hashed character n-gram*
vector: every trigram of the normalised text is hashed into one signed bucket
with ``blake2b``, the vector is L2-normalised, and it is stored as a little
endian float32 blob.  That is not a semantic model, but it is deterministic
across processes and machines, which is what a cache and a resumable reindex
need; V3 layers cosine retrieval on top, and the optional ``sqlite-vec`` path
replaces the ANN search, not this encoding.

Nothing in this module opens a socket.  Embeddings are derived from facts that
may be ``secret``, so the store keeps the fact's sensitivity partition and the
cache key includes it: text embedded for one partition is never reused for
another.
"""

from __future__ import annotations

import hashlib
import math
import sqlite3
import struct
import unicodedata
from datetime import datetime, timezone
from typing import Any, Mapping, Optional

EMBEDDING_FORMAT = "daythread-embedding-v1"
DEFAULT_MODEL = "hash-ngram-v1"
MODEL_VERSION = "1"
DEFAULT_DIM = 256
DIM_MIN = 32
DIM_MAX = 4096
NGRAM_SIZE = 3


def partitions() -> tuple:
    """The sensitivity partitions, imported lazily to avoid an import cycle."""
    from . import memory

    return memory.SENSITIVITIES


def normalize_text(text: Any) -> str:
    """NFKC, casefolded, whitespace-collapsed text; the embedding's only input."""
    if text is None:
        return ""
    folded = unicodedata.normalize("NFKC", str(text)).casefold()
    return " ".join(folded.split())


def _check_model(model: str) -> str:
    if not isinstance(model, str) or not model.strip():
        raise ValueError("model must be a non-empty string")
    return model


def _check_dim(dim: Any) -> int:
    if isinstance(dim, bool) or not isinstance(dim, int):
        raise ValueError("dim must be an integer")
    if dim < DIM_MIN or dim > DIM_MAX:
        raise ValueError(
            "dim must be between {} and {}, got {}".format(DIM_MIN, DIM_MAX, dim)
        )
    return dim


def _check_partition(sensitivity: Any) -> str:
    value = "normal" if sensitivity is None else str(sensitivity)
    if value not in partitions():
        raise ValueError(
            "sensitivity must be one of {}, got {!r}".format(
                ", ".join(partitions()), value
            )
        )
    return value


def content_hash(
    text: Any,
    *,
    model: str = DEFAULT_MODEL,
    version: str = MODEL_VERSION,
    dim: int = DEFAULT_DIM,
    sensitivity: str = "normal",
) -> str:
    """Cache identity: normalised text + model + version + dim + partition.

    The partition is part of the key from the first release.  Adding it later
    would invalidate every cached vector, and reusing a ``normal`` vector for a
    ``secret`` fact would leak across partitions.
    """
    payload = "\x1f".join(
        (
            EMBEDDING_FORMAT,
            _check_model(model),
            str(version),
            str(_check_dim(dim)),
            _check_partition(sensitivity),
            normalize_text(text),
        )
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _ngrams(normalized: str) -> list:
    if not normalized:
        return []
    padded = " " + normalized + " "
    if len(padded) <= NGRAM_SIZE:
        return [padded]
    return [padded[index : index + NGRAM_SIZE] for index in range(len(padded) - NGRAM_SIZE + 1)]


def embed(text: Any, *, model: str = DEFAULT_MODEL, dim: int = DEFAULT_DIM) -> bytes:
    """Encode ``text`` as a signed hashed n-gram vector, float32 little endian.

    Empty text yields the zero vector rather than an error: an empty fact is a
    fact, and cosine() treats a zero vector as no similarity.
    """
    model = _check_model(model)
    dim = _check_dim(dim)
    vector = [0.0] * dim
    for gram in _ngrams(normalize_text(text)):
        digest = hashlib.blake2b(
            model.encode("utf-8") + b"\x1f" + gram.encode("utf-8"),
            digest_size=8,
        ).digest()
        bucket = int.from_bytes(digest[:4], "big") % dim
        sign = 1.0 if digest[4] & 1 else -1.0
        vector[bucket] += sign
    norm = math.sqrt(sum(value * value for value in vector))
    if norm:
        vector = [value / norm for value in vector]
    return struct.pack("<{}f".format(dim), *vector)


def decode(blob: Any, *, dim: Optional[int] = None) -> tuple:
    """Unpack a stored vector, rejecting a wrong length or a non-finite value."""
    if not isinstance(blob, (bytes, bytearray, memoryview)):
        raise ValueError("vector must be bytes, got {}".format(type(blob).__name__))
    raw = bytes(blob)
    if dim is None:
        if len(raw) % 4:
            raise ValueError("vector length {} is not a multiple of 4".format(len(raw)))
        width = len(raw) // 4
    else:
        width = _check_dim(dim)
        if len(raw) != width * 4:
            raise ValueError(
                "vector is {} bytes, expected {} for dim {}".format(
                    len(raw), width * 4, width
                )
            )
    if width == 0:
        raise ValueError("vector is empty")
    values = struct.unpack("<{}f".format(width), raw)
    if not all(math.isfinite(value) for value in values):
        raise ValueError("vector carries a non-finite value")
    return values


def cosine(left: Any, right: Any, *, dim: Optional[int] = None) -> float:
    """Cosine similarity of two stored vectors; a zero vector has none (0.0)."""
    first = decode(left, dim=dim)
    second = decode(right, dim=dim)
    if len(first) != len(second):
        raise ValueError("vectors have different dimensions")
    dot = sum(a * b for a, b in zip(first, second))
    norm = math.sqrt(sum(a * a for a in first)) * math.sqrt(sum(b * b for b in second))
    if not norm:
        return 0.0
    return max(-1.0, min(1.0, dot / norm))


def fact_text(fact: Mapping[str, Any]) -> str:
    """The text an embedding is built from: the fact's four content fields."""
    return " ".join(
        str(fact.get(key) or "")
        for key in ("subject_type", "subject_id", "predicate", "object")
    ).strip()


def _utc_now() -> str:
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def _row_dict(row: Any) -> dict:
    return {key: row[key] for key in row.keys()}


def load(
    conn: sqlite3.Connection,
    fact_id: str,
    *,
    model: str = DEFAULT_MODEL,
    dim: Optional[int] = None,
) -> Optional[dict]:
    """One stored embedding, with the blob validated before it is returned."""
    row = conn.execute(
        "SELECT fact_id, model, dim, vector, content_hash, sensitivity, updated_at"
        " FROM fact_embeddings WHERE fact_id = ? AND model = ?",
        (fact_id, _check_model(model)),
    ).fetchone()
    if row is None:
        return None
    stored = _row_dict(row)
    if dim is not None and stored["dim"] != _check_dim(dim):
        raise ValueError(
            "stored dim {} does not match requested dim {}".format(stored["dim"], dim)
        )
    decode(stored["vector"], dim=stored["dim"])
    return stored


def count(conn: sqlite3.Connection, *, model: str = DEFAULT_MODEL) -> int:
    row = conn.execute(
        "SELECT COUNT(*) AS total FROM fact_embeddings WHERE model = ?",
        (_check_model(model),),
    ).fetchone()
    return int(row["total"])


def _record_meta(conn: sqlite3.Connection, model: str, dim: int, now: str) -> None:
    row = conn.execute(
        "SELECT model, dim FROM embedding_meta WHERE model = ?", (model,)
    ).fetchone()
    if row is None:
        conn.execute(
            "INSERT INTO embedding_meta(model, dim, created_at, source)"
            " VALUES(?, ?, ?, ?)",
            (model, dim, now, "hash"),
        )
        return
    if int(row["dim"]) != dim:
        raise ValueError(
            "model {} is registered at dim {}, refusing dim {}".format(
                model, row["dim"], dim
            )
        )


def store(
    conn: sqlite3.Connection,
    fact_id: str,
    *,
    model: str = DEFAULT_MODEL,
    dim: int = DEFAULT_DIM,
    now: Optional[str] = None,
) -> str:
    """Embed one fact idempotently; returns ``stored``, ``unchanged`` or ``missing``.

    A dimension mismatch against an existing row is an error, not an overwrite:
    vectors from different models are not comparable, and silently mixing them
    would corrupt the index that V3 reads.
    """
    model = _check_model(model)
    dim = _check_dim(dim)
    # Decode through memory.get_fact so the embedded text is exactly what the
    # rest of the product shows: the stored columns are canonical JSON, and
    # hashing the raw row would embed quotes and escape sequences that no
    # display path ever contains.  Lazy import keeps the module order free.
    from . import memory

    try:
        fact = memory.get_fact(conn, fact_id)
    except KeyError:
        return "missing"
    sensitivity = _check_partition(fact.get("sensitivity"))
    text = fact_text(fact)
    fingerprint = content_hash(
        text, model=model, dim=dim, sensitivity=sensitivity
    )
    existing = load(conn, fact_id, model=model)
    stamp = now or _utc_now()
    if existing is not None:
        if int(existing["dim"]) != dim:
            raise ValueError(
                "fact {} is stored at dim {}, refusing dim {}".format(
                    fact_id, existing["dim"], dim
                )
            )
        if existing["content_hash"] == fingerprint:
            _record_meta(conn, model, dim, stamp)
            return "unchanged"
    _record_meta(conn, model, dim, stamp)
    conn.execute(
        "INSERT INTO fact_embeddings"
        "(fact_id, model, dim, vector, content_hash, sensitivity, updated_at)"
        " VALUES(?, ?, ?, ?, ?, ?, ?)"
        " ON CONFLICT(fact_id, model) DO UPDATE SET"
        " dim = excluded.dim, vector = excluded.vector,"
        " content_hash = excluded.content_hash,"
        " sensitivity = excluded.sensitivity, updated_at = excluded.updated_at",
        (
            fact_id,
            model,
            dim,
            embed(text, model=model, dim=dim),
            fingerprint,
            sensitivity,
            stamp,
        ),
    )
    return "stored"


__all__ = [
    "DEFAULT_DIM",
    "DEFAULT_MODEL",
    "DIM_MAX",
    "DIM_MIN",
    "EMBEDDING_FORMAT",
    "MODEL_VERSION",
    "content_hash",
    "cosine",
    "count",
    "decode",
    "embed",
    "fact_text",
    "load",
    "normalize_text",
    "partitions",
    "store",
]
