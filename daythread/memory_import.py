"""Markdown / Obsidian import with provenance, dedupe, and a dry-run (#76).

The parser is deliberately conservative and stdlib-only: YAML/TOML frontmatter
is read as flat key/value pairs, a note's first H1 (or its filename) is the
subject, and every bullet becomes one candidate fact. Note content is never
logged; only counts, relative paths, and line numbers reach the audit trail.
"""

from __future__ import annotations

import hashlib
import os
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple
from uuid import uuid4

from . import evidence as evidence_graph
from . import memory, obs
from .db import canonical, utc_now
from .errors import ValidationError

MARKDOWN_SUFFIXES = (".md", ".markdown")
DEFAULT_MAX_FILE_BYTES = 1_000_000
SKIP_DIRS = {".obsidian", ".git", ".trash", "node_modules", ".venv", "__pycache__"}
SECRET_PREDICATES = {
    "password",
    "passwd",
    "passphrase",
    "secret",
    "secret_key",
    "client_secret",
    "token",
    "api_key",
    "apikey",
    "api_token",
    "access_token",
    "refresh_token",
    "private_key",
    "credential",
    "credentials",
    "ssh_key",
    "bearer",
    "aws_access_key_id",
    "aws_secret_access_key",
    "aws_access_key",
    "aws_secret_key",
    "secret_access_key",
    "secret_key_id",
    "deploy_key",
    "signing_key",
    "encryption_key",
}
PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
# Credential-shaped values are rejected regardless of the predicate.  A note
# can call the line ``aws:`` or ``deploy:`` and still paste an access key; the
# predicate allow-list alone must not decide what is safe to store.
CREDENTIAL_VALUE = re.compile(
    r"(?i)(?:"
    r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16}\b|"
    r"\bgh[pousr]_[A-Za-z0-9]{20,}\b|github_pat_[A-Za-z0-9_]{20,}|"
    r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b|sk-[A-Za-z0-9_-]{16,}|"
    r"\bAIza[0-9A-Za-z_-]{30,}\b|"
    r"\b(?:sk|rk)_live_[A-Za-z0-9]{10,}\b|"
    r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b|"
    r"https?://[^/\s:@]+:[^/\s:@]+@|"
    # An AWS secret is exactly 40 characters of its base64 alphabet.  It need
    # not contain ``/`` or ``+`` (``je7t7a7...v3z1`` does not), so the shape is
    # the length and alphabet; a plain 40-character hex hash (a git or sha1 id,
    # which a note may legitimately carry) is excluded.
    r"\b(?=[A-Za-z0-9/+=]{40}\b)(?![0-9a-fA-F]{40}\b)[A-Za-z0-9/+=]{40}\b"
    r")"
)
SECRET_INLINE = re.compile(
    r"(?i)\b(?:password|passwd|passphrase|secret|token|api[_ -]?key|"
    r"access[_ -]?key|private[_ -]?key|credential)s?\b\s*(?:[:=]|\bis\b)\s*\S+"
)

FRONTMATTER_KEYS = {
    "subject",
    "subject_type",
    "predicate",
    "tags",
    "aliases",
    "date",
    "valid_from",
    "confidence",
    "vault",
    "sensitivity",
}
WIKI_LINK = re.compile(r"\[\[([^\]|#]+)(?:#[^\]|]+)?(?:\|([^\]]+))?\]\]")
FENCE = re.compile(r"^\s*(```|~~~)")
HEADING = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")
BULLET = re.compile(r"^\s*[-*+]\s+(.*)$")
CHECKBOX = re.compile(r"^\[[ xX]\]\s*")
EXPLICIT = re.compile(r"^(?P<predicate>[A-Za-z][\w /-]{0,60}?)\s*:\s*(?P<value>.+)$")
DATE_PREFIX = re.compile(r"^(?P<date>\d{4}-\d{2}-\d{2})\s*[:\-]\s*(?P<rest>.+)$")
INLINE_TAG = re.compile(r"(?<![\w#])#([A-Za-z][\w/-]*)")
SOURCE_LINE = re.compile(r"^\s{0,3}(?:>\s*)?[*+-]\s+")


class MarkdownParseError(ValueError):
    """A single note could not be parsed; import reports it and moves on."""


def _slug(text: str) -> str:
    value = re.sub(r"[^a-z0-9]+", "-", str(text).strip().casefold()).strip("-")
    return value[:120] or "note"


def _merge_taint(old: Any, new: Any) -> str:
    """Taint only ever moves toward ``untrusted``."""
    if old == "untrusted" or new == "untrusted":
        return "untrusted"
    return "trusted"


def _normalize(text: Any) -> str:
    if not isinstance(text, str):
        text = canonical(text)
    return " ".join(re.sub(r"[^\w\s]", " ", text.casefold()).split())


def _scalar(raw: str) -> Any:
    text = raw.strip()
    if not text:
        return ""
    if (text.startswith('"') and text.endswith('"')) or (
        text.startswith("'") and text.endswith("'")
    ):
        return text[1:-1]
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1].strip()
        if not inner:
            return []
        return [_scalar(part) for part in inner.split(",")]
    lowered = text.lower()
    if lowered in ("true", "yes"):
        return True
    if lowered in ("false", "no"):
        return False
    try:
        return int(text)
    except ValueError:
        pass
    try:
        return float(text)
    except ValueError:
        return text


def _strip_frontmatter_comment(raw: str) -> str:
    """Drop an unquoted ``# comment`` from a simple frontmatter value."""
    quote = None
    escaped = False
    for index, char in enumerate(raw):
        if escaped:
            escaped = False
            continue
        if char == "\\" and quote:
            escaped = True
            continue
        if quote:
            if char == quote:
                quote = None
            continue
        if char in ("'", '"'):
            quote = char
            continue
        if char == "#" and (index == 0 or raw[index - 1].isspace()):
            return raw[:index]
    return raw


def _frontmatter(lines: Sequence[str]) -> Tuple[Dict[str, Any], List[str], int]:
    if not lines:
        return {}, list(lines), 1
    marker = lines[0].strip()
    if marker not in ("---", "+++"):
        return {}, list(lines), 1
    for index in range(1, len(lines)):
        if lines[index].strip() == marker:
            block = lines[1:index]
            data: Dict[str, Any] = {}
            pending_list: Optional[str] = None
            ignored_list = False
            for offset, line in enumerate(block, start=2):
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                if stripped.startswith("- ") and pending_list is not None:
                    data[pending_list].append(
                        _scalar(_strip_frontmatter_comment(stripped[2:]))
                    )
                    continue
                if stripped.startswith("- ") and ignored_list:
                    continue
                if ":" in line:
                    key, raw = line.split(":", 1)
                elif marker == "+++" and "=" in line:
                    key, raw = line.split("=", 1)
                else:
                    raise MarkdownParseError(
                        "invalid frontmatter line {}".format(offset)
                    )
                raw = _strip_frontmatter_comment(raw)
                name = key.strip().lower().replace("-", "_")
                pending_list = None
                if name in FRONTMATTER_KEYS:
                    ignored_list = False
                    if not raw.strip() and name in ("tags", "aliases"):
                        data[name] = []
                        pending_list = name
                    else:
                        data[name] = _scalar(raw)
                else:
                    # Unknown keys are intentionally ignored, including their
                    # YAML block-list children; they must not fail the note.
                    ignored_list = not raw.strip()
            return data, list(lines[index + 1 :]), index + 2
    raise MarkdownParseError("unterminated frontmatter")


def _iso_date(value: Any) -> Optional[str]:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.isoformat()


def _evidence_hash(path: str, line: int, text: str) -> str:
    return hashlib.sha256(
        canonical({"path": path, "line": line, "text": text}).encode("utf-8")
    ).hexdigest()


def _evidence_source(vault: Optional[str], relative: str) -> str:
    """A vault name is part of the source identity.

    Two vaults may hold the same relative path; their lines must never collapse
    into one evidence row just because the file name matches.
    """
    return "{}:{}".format(vault, relative) if vault else relative


def _import_snippet(candidate: Dict[str, Any]) -> str:
    """The note line as quoted provenance, never a credential.

    Imported secret-looking lines are already refused, so the only redaction
    left is the frontmatter ``sensitivity`` marker: a ``health`` note must not
    become readable just because it was imported instead of typed.
    """
    if candidate.get("sensitivity") in ("secret", "health"):
        return "[redacted: sensitivity={}]".format(candidate["sensitivity"])
    text = candidate.get("snippet")
    if not text:
        text = "{} = {}".format(candidate["predicate"], candidate["value"])
    return evidence_graph.clip(_display_links(str(text)))


def _sync_import_evidence(
    conn: sqlite3.Connection,
    fact_id: str,
    candidate: Dict[str, Any],
    taint: str,
    run_id: Optional[str],
) -> Optional[Dict[str, Any]]:
    """Attach a note line to the M05 evidence graph, idempotently (#76).

    ``facts.metadata.evidence`` is the importer's own re-import index; the
    graph is what ``dt fact why`` reads. Both carry the same ``path``/``line``.
    A re-import of an unchanged line finds the existing row by source, content
    hash and line and only re-points ``primary_evidence_id``; a changed line
    adds one row and keeps the older row linked as history.
    """
    vault = candidate["metadata"].get("vault")
    relative = candidate["path"]
    line = int(candidate["line"])
    source = _evidence_source(vault, relative)
    body = _import_snippet(candidate)
    digest = evidence_graph.content_hash(body, None)
    row = None
    for item in evidence_graph.for_fact(conn, fact_id):
        metadata = item.get("metadata") or {}
        if (
            item.get("kind") == "import"
            and item.get("source") == source
            and item.get("content_hash") == digest
            and metadata.get("path") == relative
            and int(metadata.get("line") or -1) == line
            and metadata.get("vault") == vault
        ):
            row = item
            break
    if row is None:
        row = evidence_graph.add_evidence(
            conn,
            source=source,
            kind="import",
            snippet=body,
            taint=taint,
            metadata={
                "vault": vault,
                "path": relative,
                "line": line,
                "format": "markdown",
                "import_id": run_id,
            },
            commit=False,
        )
        evidence_graph.link(conn, fact_id, row["id"], commit=False)
    else:
        current = conn.execute(
            "SELECT primary_evidence_id FROM facts WHERE id = ?", (fact_id,)
        ).fetchone()
        if current is not None and current[0] == row["id"]:
            # Re-import of an unchanged line: the graph already says this.
            return row
    conn.execute(
        "UPDATE facts SET primary_evidence_id = ? WHERE id = ?",
        (row["id"], fact_id),
    )
    conn.commit()
    return row


def _display_links(text: str) -> str:
    return WIKI_LINK.sub(lambda match: match.group(2) or match.group(1), text)


def _links(text: str) -> List[str]:
    return [match.group(1).strip() for match in WIKI_LINK.finditer(text)]


def _tags(value: Any) -> List[str]:
    if isinstance(value, list):
        return [str(item).strip().lstrip("#") for item in value if str(item).strip()]
    if isinstance(value, str):
        return [item.strip().lstrip("#") for item in value.split(",") if item.strip()]
    return []


def _read_note(
    path: Path, max_file_bytes: int
) -> Optional[Tuple[Dict[str, Any], List[str], int]]:
    """Read one note; ``None`` means ignored as binary or oversized."""
    if path.stat().st_size > max_file_bytes:
        return None
    raw = path.read_bytes()
    if b"\x00" in raw[:4096]:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    front, body, base_line = _frontmatter(text.splitlines())
    return front, body, base_line


def _known_names(files: Sequence[Path], max_file_bytes: int) -> set:
    """Note stems, frontmatter subjects, and heading titles, before parsing."""
    known = set()
    for path in files:
        known.add(path.stem.casefold())
        known.add(_slug(path.stem))
        try:
            note = _read_note(path, max_file_bytes)
        except (MarkdownParseError, OSError):
            continue
        if note is None:
            continue
        front, body, _ = note
        if front.get("subject"):
            known.add(_slug(str(front["subject"])))
            known.add(str(front["subject"]).casefold())
        aliases = front.get("aliases")
        if isinstance(aliases, str):
            aliases = [aliases]
        for alias in aliases or []:
            known.add(_slug(str(alias)))
            known.add(str(alias).casefold())
        for line in body:
            heading = HEADING.match(line)
            if heading:
                known.add(_slug(_display_links(heading.group(2))))
    return known


def _parse_file(
    path: Path,
    relative: str,
    vault: Optional[str],
    max_file_bytes: int,
    known_names: set,
) -> Tuple[
    List[Dict[str, Any]], List[Tuple[str, int]], List[str], List[Tuple[int, str]]
]:
    """Return candidates, wiki-link targets, and the note's heading titles."""
    note = _read_note(path, max_file_bytes)
    if note is None:
        return [], [], [], []
    front, body, base_line = note

    subject = str(front.get("subject") or "").strip()
    subject_type = str(front.get("subject_type") or "").strip().lower() or "self"
    if subject_type not in memory.SUBJECT_TYPES:
        raise MarkdownParseError("unknown subject_type: {}".format(subject_type))
    confidence = front.get("confidence", 0.8)
    if isinstance(confidence, bool):
        raise MarkdownParseError("confidence must be numeric")
    try:
        confidence = float(confidence)
    except (TypeError, ValueError):
        raise MarkdownParseError("confidence must be numeric")
    if not (0.0 <= confidence <= 1.0):
        raise MarkdownParseError("confidence must be between 0 and 1")
    sensitivity = str(front.get("sensitivity") or "normal").lower()
    if sensitivity not in memory.SENSITIVITIES:
        raise MarkdownParseError("unknown sensitivity: {}".format(sensitivity))
    tags = _tags(front.get("tags"))
    raw_date = front.get("valid_from") or front.get("date")
    front_date = _iso_date(raw_date)
    if raw_date and front_date is None:
        raise MarkdownParseError("invalid date: {}".format(raw_date))
    default_predicate = str(front.get("predicate") or "").strip()
    metadata = {"source_path": relative, "format": "markdown"}
    if vault:
        metadata["vault"] = vault

    title_seen = bool(subject)
    section_tags: Dict[int, str] = {}
    candidates: List[Dict[str, Any]] = []
    link_targets: List[Tuple[str, int]] = []
    titles: List[str] = []
    secret_skips: List[Tuple[int, str]] = []
    secret_indent: Optional[int] = None
    in_fence = False

    for offset, line in enumerate(body):
        line_number = base_line + offset
        indent = len(line) - len(line.lstrip())
        if secret_indent is not None:
            if not line.strip() or indent > secret_indent:
                # A credential label can introduce a nested block instead of
                # an inline value.  Suppress that whole block rather than
                # lifting the child line into a fact.
                continue
            secret_indent = None
        if FENCE.match(line):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        heading = HEADING.match(line)
        if heading:
            level = len(heading.group(1))
            title = _display_links(heading.group(2)).strip()
            if title:
                titles.append(title)
            if level == 1:
                section_tags.clear()
                if not title_seen and title:
                    subject = title
                    title_seen = True
            elif level >= 2 and title:
                for stale in [key for key in section_tags if key >= level]:
                    del section_tags[stale]
                section_tags[level] = _slug(title)
            link_targets.extend(
                (target, line_number) for target in _links(heading.group(2))
            )
            continue
        bullet = BULLET.match(line)
        if not bullet:
            continue
        raw_content = CHECKBOX.sub("", bullet.group(1).strip())
        if not raw_content:
            continue
        probe = re.match(
            r"(?i)^([A-Za-z][\w /-]{0,60}?)\s*[:=]\s*", raw_content
        )
        probe_predicate = _slug(probe.group(1)) if probe else ""
        if (
            probe_predicate.replace("-", "_") in SECRET_PREDICATES
            or PRIVATE_KEY.search(raw_content)
            or CREDENTIAL_VALUE.search(raw_content)
            or SECRET_INLINE.search(raw_content)
        ):
            secret_indent = indent
            secret_skips.append((line_number, probe_predicate or "note"))
            continue
        link_targets.extend((target, line_number) for target in _links(raw_content))
        content = raw_content
        valid_from = front_date
        date_match = DATE_PREFIX.match(content)
        if date_match:
            parsed_date = _iso_date(date_match.group("date"))
            if parsed_date is None:
                raise MarkdownParseError(
                    "invalid date on line {}".format(line_number)
                )
            valid_from = parsed_date
            content = date_match.group("rest").strip()
        bullet_subject = subject or _slug(path.stem)
        bullet_type = subject_type
        first_link = WIKI_LINK.match(content)
        if first_link:
            target = first_link.group(1).strip()
            if target.casefold() in known_names or _slug(target) in known_names:
                bullet_subject = _slug(target)
                bullet_type = "person"
                content = content[first_link.end() :].strip()
                if content.startswith((":", "-", "—")):
                    content = content[1:].strip()
                if not content:
                    content = first_link.group(2) or target
        explicit = EXPLICIT.match(content)
        if explicit and not content.startswith(("http://", "https://")):
            predicate = _slug(explicit.group("predicate"))
            value = explicit.group("value").strip()
        elif default_predicate:
            predicate = _slug(default_predicate)
            value = content
        else:
            predicate = "note"
            value = content
        inline = [tag for tag in INLINE_TAG.findall(content) if not tag.isdigit()]
        value = re.sub(r"\s+", " ", INLINE_TAG.sub("", _display_links(value))).strip()
        if not value:
            continue
        if predicate.replace("-", "_") in SECRET_PREDICATES:
            # A custom frontmatter predicate can still name a credential.
            secret_indent = indent
            secret_skips.append((line_number, predicate))
            continue
        item_tags = sorted(set(tags + list(section_tags.values()) + inline))
        candidates.append(
            {
                "subject_type": bullet_type,
                "subject_id": _slug(bullet_subject),
                "predicate": predicate,
                "value": value,
                "confidence": confidence,
                "sensitivity": sensitivity,
                "tags": item_tags,
                "valid_from": valid_from,
                "metadata": dict(
                    metadata,
                    line=line_number,
                    evidence=[
                        {
                            "path": relative,
                            "line": line_number,
                            "vault": vault,
                            "hash": _evidence_hash(relative, line_number, line),
                        }
                    ],
                ),
                "path": relative,
                "line": line_number,
                # Kept out of ``metadata`` on purpose: this is the quoted
                # source line for the evidence row, not a second copy of the
                # note that would live on the fact forever.
                "snippet": _display_links(raw_content),
            }
        )
    return candidates, link_targets, titles, secret_skips


def _walk(root: Path, max_file_bytes: int) -> Tuple[List[Path], List[Dict[str, Any]]]:
    files: List[Path] = []
    errors: List[Dict[str, Any]] = []
    for current, dirs, names in os.walk(root, followlinks=False):
        kept_dirs = []
        for name in sorted(dirs):
            if name in SKIP_DIRS or name.startswith("."):
                continue
            directory = Path(current) / name
            if directory.is_symlink():
                try:
                    directory.resolve(strict=True).relative_to(root)
                except (OSError, ValueError):
                    errors.append(
                        {
                            "path": str(directory),
                            "error": "path escapes the vault root",
                        }
                    )
                    continue
            kept_dirs.append(name)
        dirs[:] = kept_dirs
        for name in sorted(names):
            if name.startswith("."):
                continue
            path = Path(current) / name
            try:
                resolved = path.resolve(strict=True)
            except OSError as exc:
                errors.append({"path": name, "error": "unreadable: {}".format(exc)})
                continue
            try:
                resolved.relative_to(root)
            except ValueError:
                errors.append(
                    {"path": str(path), "error": "path escapes the vault root"}
                )
                continue
            if not resolved.is_file():
                continue
            if path.suffix.lower() not in MARKDOWN_SUFFIXES:
                continue
            if resolved.stat().st_size > max_file_bytes:
                # Ignored by policy, not a parse failure: --strict still imports
                # the rest of a vault that happens to contain a large note.
                continue
            files.append(resolved)
    return files, errors


def import_markdown(
    conn: sqlite3.Connection,
    root: str,
    vault_name: Optional[str] = None,
    dry_run: bool = False,
    strict: bool = False,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    trusted: bool = False,
) -> Dict[str, Any]:
    """Import a Markdown vault. Returns counts, provenance warnings, and errors."""
    root_path = Path(root).expanduser()
    if not root_path.exists():
        raise ValidationError("import path does not exist: {}".format(root))
    if not root_path.is_dir():
        raise ValidationError("markdown import needs a directory: {}".format(root))
    root_path = root_path.resolve()
    if max_file_bytes <= 0:
        raise ValidationError("max_file_bytes must be positive")

    files, errors = _walk(root_path, max_file_bytes)
    run_id = uuid4().hex
    imported_at = utc_now()
    parsed: List[Dict[str, Any]] = []
    link_targets: List[Tuple[str, int, str]] = []
    secret_warnings: List[Dict[str, Any]] = []
    known_names = _known_names(files, max_file_bytes)
    for path in files:
        relative = path.relative_to(root_path).as_posix()
        try:
            candidates, targets, titles, secret_skips = _parse_file(
                path, relative, vault_name, max_file_bytes, known_names
            )
        except MarkdownParseError as exc:
            errors.append(
                {"path": relative, "error": str(exc)}
            )
            continue
        except OSError as exc:
            errors.append({"path": relative, "error": "unreadable: {}".format(exc)})
            continue
        for title in titles:
            known_names.add(_slug(title))
        for target, line in targets:
            link_targets.append((relative, line, target))
        for line, predicate in secret_skips:
            secret_warnings.append(
                {
                    "path": relative,
                    "line": line,
                    "predicate": predicate,
                    "warning": "looks like a secret; skipped",
                }
            )
        for candidate in candidates:
            for evidence in candidate["metadata"].get("evidence", []):
                evidence["import_id"] = run_id
                evidence["imported_at"] = imported_at
        parsed.extend(candidates)

    if strict and errors:
        raise ValidationError(
            "markdown import failed in strict mode",
            details={"errors": errors[:20], "error_count": len(errors)},
        )

    warnings = list(secret_warnings)
    for relative, line, target in link_targets:
        cleaned = target.strip()
        if not cleaned or cleaned.startswith(("http://", "https://", "mailto:")):
            continue
        if cleaned.casefold() in known_names or _slug(cleaned) in known_names:
            continue
        warnings.append(
            {
                "path": relative,
                "line": line or None,
                "target": cleaned,
                "warning": "missing wiki-link target; kept the link text",
            }
        )

    all_existing = memory.list_facts(
        conn,
        include_deleted=True,
        include_superseded=True,
        include_sensitive=True,
        include_archived=True,
    )
    # Tombstones are deliberately kept in the provenance index: a deleted or
    # superseded fact must never be recreated under a new id by a re-import.
    active_existing = [
        fact
        for fact in all_existing
        if not fact["deleted_at"] and not fact["superseded_by"]
    ]
    index: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    by_predicate: Dict[Tuple[str, str, str], List[Dict[str, Any]]] = {}
    for fact in active_existing:
        key = (
            fact["subject_type"],
            fact["subject_id"],
            fact["predicate"],
            _normalize(fact["object"]),
        )
        index[key] = fact
        by_predicate.setdefault(key[:3], []).append(fact)
    for fact in all_existing:
        # Tombstones stay in the value index when no live row owns the value:
        # a deleted or superseded fact must not be recreated at a new id just
        # because its note line moved.
        if fact["deleted_at"] or fact["superseded_by"]:
            key = (
                fact["subject_type"],
                fact["subject_id"],
                fact["predicate"],
                _normalize(fact["object"]),
            )
            index.setdefault(key, fact)
    # A vault can be re-imported under a different name, and two vaults can
    # share a relative path.  Provenance lookup is therefore scoped by vault
    # as well as path/line, so one vault never edits another's fact.
    by_location: Dict[Tuple[Optional[str], str, int], Dict[str, Any]] = {}
    for fact in all_existing:
        metadata = fact.get("metadata") or {}
        vault = metadata.get("vault")
        for evidence in metadata.get("evidence") or []:
            if isinstance(evidence, dict) and evidence.get("path") and evidence.get("line"):
                by_location[(vault, evidence["path"], int(evidence["line"]))] = fact
        if metadata.get("source_path") and metadata.get("line"):
            by_location[(vault, metadata["source_path"], int(metadata["line"]))] = fact

    counts = {
        "files": len(files),
        "facts": 0,
        "new": 0,
        "updated": 0,
        "skipped": len(secret_warnings),
        "conflicts": 0,
    }
    items: List[Dict[str, Any]] = []

    for candidate in parsed:
        key = (
            candidate["subject_type"],
            candidate["subject_id"],
            candidate["predicate"],
            _normalize(candidate["value"]),
        )
        base_key = key[:3]
        metadata = dict(
            candidate["metadata"],
            taint="trusted" if trusted else "untrusted",
            import_value=candidate["value"],
        )
        if not dry_run:
            metadata = dict(
                metadata, import_id=run_id, imported_at=imported_at
            )
        new_evidence = metadata["evidence"][0]
        duplicate = index.get(key)
        location_key = (
            metadata.get("vault"),
            candidate["path"],
            candidate["line"],
        )
        location = by_location.get(location_key)
        if duplicate is not None and (
            duplicate["deleted_at"] or duplicate["superseded_by"]
        ):
            counts["skipped"] += 1
            warnings.append(
                {
                    "path": candidate["path"],
                    "line": candidate["line"],
                    "predicate": candidate["predicate"],
                    "warning": "source fact was deleted or superseded; skipped",
                }
            )
            items.append(
                {
                    **candidate,
                    "status": "skipped",
                    "reason": (
                        "deleted; tombstone kept"
                        if duplicate["deleted_at"]
                        else "superseded; history kept"
                    ),
                }
            )
            continue
        if location is not None and (
            location["subject_type"],
            location["subject_id"],
        ) != (candidate["subject_type"], candidate["subject_id"]):
            # A changed note heading is a different entity; never rewrite the
            # previous entity merely because the line number is unchanged.
            location = None
        if duplicate is None and location is not None and (
            location["deleted_at"] or location["superseded_by"]
        ):
            counts["skipped"] += 1
            warnings.append(
                {
                    "path": candidate["path"],
                    "line": candidate["line"],
                    "predicate": candidate["predicate"],
                    "warning": "source fact was deleted or superseded; skipped",
                }
            )
            items.append(
                {
                    **candidate,
                    "status": "skipped",
                    "reason": (
                        "deleted; tombstone kept"
                        if location["deleted_at"]
                        else "superseded; history kept"
                    ),
                }
            )
            continue
        if (location is not None and location.get("archived_at")) or (
            duplicate is not None and duplicate.get("archived_at")
        ):
            # An archived fact is out of default search on purpose; a re-import
            # must not quietly revive it or rewrite it behind that decision.
            counts["skipped"] += 1
            items.append(
                {
                    **candidate,
                    "status": "skipped",
                    "reason": "archived; the import does not revive an archived fact",
                }
            )
            continue
        if duplicate is None and location is not None:
            # The same note line now carries a different value or predicate.
            old_metadata = dict(location.get("metadata") or {})
            old_value = canonical(location["object"])
            imported_value = (
                canonical(old_metadata["import_value"])
                if "import_value" in old_metadata
                else None
            )
            # A value a person chose is not the import's to overwrite.  Facts
            # imported before the marker existed are treated the same way:
            # silently rewriting them on the next import would lose the user's
            # edit.  New imports always record their source value and never
            # stamp ``user_confirmed``.
            value_changed = _normalize(location["object"]) != key[3]
            user_confirmed = bool(old_metadata.get("user_confirmed"))
            legacy_confirmed = (
                "import_value" not in old_metadata or imported_value != old_value
            )
            if value_changed and (user_confirmed or legacy_confirmed):
                counts["conflicts"] += 1
                warnings.append(
                    {
                        "path": candidate["path"],
                        "line": candidate["line"],
                        "predicate": candidate["predicate"],
                        "warning": "user-confirmed value kept; the import differs",
                    }
                )
                items.append(
                    {
                        **candidate,
                        "status": "conflict",
                        "reason": "user-confirmed value kept",
                    }
                )
                continue
            counts["updated"] += 1
            items.append({**candidate, "status": "updated"})
            old_key = (
                location["subject_type"],
                location["subject_id"],
                location["predicate"],
                _normalize(location["object"]),
            )
            old_base = old_key[:3]
            old_taint = old_metadata.get("taint", "trusted")
            new_taint = _merge_taint(old_taint, metadata["taint"])
            if not dry_run:
                evidence = list(old_metadata.get("evidence") or [])
                old_metadata["evidence"] = evidence + metadata["evidence"]
                old_metadata["source_path"] = candidate["path"]
                old_metadata["line"] = candidate["line"]
                old_metadata["taint"] = new_taint
                old_metadata["import_value"] = candidate["value"]
                updated = memory.edit_fact(
                    conn,
                    location["id"],
                    value=candidate["value"],
                    confidence=candidate["confidence"],
                    tags=candidate["tags"],
                    sensitivity=candidate["sensitivity"],
                    metadata=old_metadata,
                    predicate=(
                        candidate["predicate"]
                        if candidate["predicate"] != location["predicate"]
                        else None
                    ),
                    taint=new_taint,
                    confirmed=False,
                )
                _sync_import_evidence(
                    conn, updated["id"], candidate, new_taint, run_id
                )
                by_location[location_key] = updated
                location = updated
            else:
                location = dict(
                    location,
                    predicate=candidate["predicate"],
                    object=candidate["value"],
                    confidence=candidate["confidence"],
                    tags=list(candidate["tags"]),
                    sensitivity=candidate["sensitivity"],
                    metadata=dict(
                        metadata,
                        import_value=candidate["value"],
                    ),
                )
                by_location[location_key] = location
            if old_base == base_key:
                siblings = by_predicate.setdefault(base_key, [])
                for position, fact in enumerate(siblings):
                    if fact["id"] == location["id"]:
                        siblings[position] = location
                        break
            else:
                by_predicate[old_base] = [
                    fact
                    for fact in by_predicate.get(old_base, [])
                    if fact["id"] != location["id"]
                ]
                by_predicate.setdefault(base_key, []).append(location)
            index.pop(old_key, None)
            index[key] = location
            continue
        if duplicate is not None:
            evidence = (duplicate.get("metadata") or {}).get("evidence") or []
            if any(
                isinstance(item, dict)
                and (
                    item.get("hash") == new_evidence["hash"]
                    if item.get("hash") and new_evidence.get("hash")
                    else (item.get("path"), item.get("line"))
                    == (new_evidence["path"], new_evidence["line"])
                )
                and item.get("vault") in (None, new_evidence.get("vault"))
                for item in evidence
            ):
                counts["skipped"] += 1
                items.append({**candidate, "status": "skipped"})
                if not dry_run:
                    # The metadata index already matched, but an import made
                    # before the evidence graph existed has no row. Re-sync so
                    # a re-import repairs provenance without duplicating it.
                    _sync_import_evidence(
                        conn,
                        duplicate["id"],
                        candidate,
                        (duplicate.get("metadata") or {}).get("taint")
                        or metadata["taint"],
                        run_id,
                    )
                continue
            counts["updated"] += 1
            items.append({**candidate, "status": "updated"})
            if not dry_run:
                merged = list(evidence) + metadata["evidence"]
                updated_metadata = dict(duplicate.get("metadata") or {})
                updated_metadata["evidence"] = merged
                updated_metadata["source_path"] = candidate["path"]
                updated_metadata["line"] = candidate["line"]
                updated_metadata["taint"] = _merge_taint(
                    updated_metadata.get("taint"), metadata["taint"]
                )
                memory.edit_fact(
                    conn,
                    duplicate["id"],
                    metadata=updated_metadata,
                    taint=updated_metadata["taint"],
                    confirmed=False,
                )
                _sync_import_evidence(
                    conn,
                    duplicate["id"],
                    candidate,
                    updated_metadata["taint"],
                    run_id,
                )
                duplicate["metadata"] = updated_metadata
            continue

        siblings = by_predicate.get(base_key, [])
        conflict = any(
            _normalize(fact["object"]) != key[3] for fact in siblings
        )
        if conflict:
            counts["conflicts"] += 1
        status = "conflict" if conflict else "new"
        items.append({**candidate, "status": status})
        if dry_run:
            counts["new"] += 1
            counts["facts"] += 1
            synthetic = {
                "id": "dry-run-{}".format(len(items)),
                "subject_type": candidate["subject_type"],
                "subject_id": candidate["subject_id"],
                "predicate": candidate["predicate"],
                "object": candidate["value"],
                "confidence": candidate["confidence"],
                "sensitivity": candidate["sensitivity"],
                "tags": list(candidate["tags"]),
                "metadata": metadata,
            }
            index[key] = synthetic
            by_predicate.setdefault(base_key, []).append(synthetic)
            continue
        fact = memory.add_fact(
            conn,
            candidate["subject_type"],
            candidate["subject_id"],
            candidate["predicate"],
            candidate["value"],
            confidence=candidate["confidence"],
            source="import",
            created_by="import",
            valid_from=candidate["valid_from"],
            sensitivity=candidate["sensitivity"],
            tags=candidate["tags"],
            metadata=metadata,
            taint=metadata["taint"],
        )
        _sync_import_evidence(
            conn, fact["id"], candidate, metadata["taint"], run_id
        )
        index[key] = fact
        by_predicate.setdefault(base_key, []).append(fact)
        by_location[location_key] = fact
        counts["new"] += 1
        counts["facts"] += 1

    if counts["updated"]:
        counts["facts"] += counts["updated"]
    if not dry_run:
        conn.execute(
            """
            INSERT INTO import_runs(id, format, root, counts_json, created_at)
            VALUES (?, 'markdown', ?, ?, ?)
            """,
            (
                run_id,
                str(root_path),
                canonical(dict(counts, errors=len(errors), warnings=len(warnings))),
                imported_at,
            ),
        )
        conn.commit()
        obs.incr(conn, "import.files", counts["files"])
        obs.incr(conn, "import.facts", counts["facts"])
        obs.incr(conn, "import.skipped", counts["skipped"])
        obs.incr(conn, "import.conflicts", counts["conflicts"])
        obs.audit(
            conn,
            "memory.imported",
            actor="user",
            target=root_path.name,
            detail={
                "format": "markdown",
                "vault": vault_name or root_path.name,
                "files": counts["files"],
                "facts": counts["facts"],
                "new": counts["new"],
                "updated": counts["updated"],
                "skipped": counts["skipped"],
                "conflicts": counts["conflicts"],
                "errors": len(errors),
                "warnings": len(warnings),
            },
        )
    return {
        "format": "markdown",
        "root": str(root_path),
        "vault": vault_name,
        "dry_run": dry_run,
        "import_id": None if dry_run else run_id,
        "counts": counts,
        "errors": errors,
        "warnings": warnings,
        "items": items,
    }
