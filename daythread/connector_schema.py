"""Connector manifest schema v1: a fail-closed validator, loader and digest (#321).

The schema documents are data, not code: ``daythread/schema/connector.v1.json``
ships inside the wheel and this module reads it through ``importlib.resources``.
The validator implements exactly the keywords that document uses and refuses a
schema that names any other directive, so an unimplemented rule can never be
ignored. Nothing here executes a manifest, opens a socket or touches the
database: validation is a pure read of one file.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import stat
from functools import lru_cache
from importlib import resources
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .db import canonical
from .errors import ManifestInvalid, ManifestUnreadable, NotFoundError, ValidationError

SCHEMA_VERSION = "connector.v1"
SCHEMA_NAME = "connector.v1.json"
MAX_MANIFEST_BYTES = 256 * 1024

# Documentation-only keys are allowed because they change no decision; every
# other keyword must be implemented below or the schema document is refused.
_DOCUMENTATION_KEYWORDS = frozenset({"title", "$comment", "$schema", "description"})
SUPPORTED_KEYWORDS = frozenset(
    {
        "type",
        "required",
        "additionalProperties",
        "properties",
        "enum",
        "pattern",
        "minLength",
        "maxLength",
        "minimum",
        "maximum",
        "items",
        "maxItems",
        "uniqueItems",
    }
) | _DOCUMENTATION_KEYWORDS

_JSON_TYPES = ("object", "array", "string", "integer", "number", "boolean", "null")


class SchemaUnsupported(ValidationError):
    """The schema document named a directive this validator does not implement.

    Refusing the document (not the manifest) is the point: silently ignoring a
    rule would turn an unenforced declaration into an accepted one.
    """


def schema_path() -> Path:
    """Where the schema document loads from, as a path for display and logs.

    In a source checkout that is a real file path. In a zipped install it is
    the string form of a ``zipfile.Path`` (``...whl/daythread/schema/...``),
    which is *not* openable with ``open()``: read it with ``_schema_text()``.
    """
    return Path(str(_schema_traversable()))


def _schema_traversable():
    """The schema file inside the package, source checkout or wheel.

    ``joinpath`` takes one segment on 3.9 (the multisegment form only arrived
    later), so the two steps are spelled out: this has to work from a zip on
    ``sys.path``, which is how a wheel behaves.
    """
    return resources.files("daythread").joinpath("schema").joinpath(SCHEMA_NAME)


@lru_cache(maxsize=1)
def _schema_text() -> str:
    return _schema_traversable().read_text(encoding="utf-8")


def load_schema() -> Dict[str, Any]:
    """Load the shipped v1 schema and refuse it if it uses an unknown keyword."""
    document = json.loads(_schema_text())
    _check_schema(document)
    return document


def _check_schema(node: Any, path: str = "") -> None:
    if not isinstance(node, dict):
        raise SchemaUnsupported(
            "schema uses a non-object directive at '{}': expected an object".format(path or "<root>")
        )
    for keyword in node:
        if keyword not in SUPPORTED_KEYWORDS:
            raise SchemaUnsupported(
                "schema uses unsupported keyword '{}' at '{}'".format(keyword, path or "<root>")
            )
    for documentation_key in ("$comment", "$schema", "title", "description"):
        value = node.get(documentation_key)
        if value is not None and not isinstance(value, str):
            raise SchemaUnsupported(
                "schema uses a non-string '{}' at '{}'".format(documentation_key, path or "<root>")
            )
    for key, child in node.get("properties", {}).items():
        _check_schema(child, "{}.{}".format(path, key) if path else key)
    if isinstance(node.get("items"), dict):
        _check_schema(node["items"], "{}[]".format(path) if path else "[]")
    if isinstance(node.get("additionalProperties"), dict):
        _check_schema(node["additionalProperties"], "{}[*]".format(path) if path else "[*]")


def _json_type(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, (list, tuple)):
        return "array"
    if isinstance(value, dict):
        return "object"
    return type(value).__name__


def _at(path: str, text: str) -> str:
    return "{}: {}".format(path, text) if path else text


def _expectation(node: Dict[str, Any]) -> str:
    """How a human would say the expected shape, for the error message."""
    if "enum" in node:
        return "one of " + "|".join(str(item) for item in node["enum"])
    declared = node.get("type")
    if declared == "string" and "pattern" in node:
        return "string matching {}".format(node["pattern"])
    return str(declared) if declared else "value"


def _first_error(value: Any, node: Dict[str, Any], path: str) -> Optional[str]:
    """Return the first refusal for ``value`` under ``node``, or ``None``."""
    declared = node.get("type")
    if declared is not None:
        if declared not in _JSON_TYPES:
            raise SchemaUnsupported(
                "schema uses unknown type '{}' at '{}'".format(declared, path or "<root>")
            )
        actual = _json_type(value)
        if declared == "number" and actual == "integer":
            actual = "number"
        if actual != declared:
            if not path and declared == "object":
                return "expected object at the root (got {})".format(actual)
            return _at(path, "expected {} (got {})".format(_expectation(node), actual))
    if "enum" in node and value not in node["enum"]:
        return _at(path, "expected {}".format(_expectation(node)))
    if isinstance(value, str):
        # fullmatch, not search: Python's ``$`` matches before a trailing
        # newline, so search() would accept "example.echo\n" against
        # ``^[a-z0-9]+(\.[a-z0-9-]+)*$`` and the anchored grammar would leak.
        if "pattern" in node and re.fullmatch(node["pattern"], value) is None:
            return _at(path, "expected string matching {}".format(node["pattern"]))
        if "minLength" in node and len(value) < int(node["minLength"]):
            return _at(path, "expected at least {} character(s)".format(node["minLength"]))
        if "maxLength" in node and len(value) > int(node["maxLength"]):
            return _at(path, "expected at most {} character(s)".format(node["maxLength"]))
        return None
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        if "minimum" in node and value < int(node["minimum"]):
            return _at(path, "expected at least {}".format(node["minimum"]))
        if "maximum" in node and value > int(node["maximum"]):
            return _at(path, "expected at most {}".format(node["maximum"]))
        return None
    if isinstance(value, list):
        if "maxItems" in node and len(value) > int(node["maxItems"]):
            return _at(path, "expected at most {} items (got {})".format(node["maxItems"], len(value)))
        if node.get("uniqueItems"):
            seen: List[str] = []
            for index, item in enumerate(value):
                encoded = canonical(item)
                if encoded in seen:
                    return _at(
                        path,
                        "expected unique items, duplicate at index {} (same as index {})".format(
                            index, seen.index(encoded)
                        ),
                    )
                seen.append(encoded)
        items = node.get("items")
        if isinstance(items, dict):
            for index, item in enumerate(value):
                refusal = _first_error(item, items, "{}[{}]".format(path, index))
                if refusal is not None:
                    return refusal
        return None
    if isinstance(value, dict):
        missing = [field for field in node.get("required", ()) if field not in value]
        if missing:
            return _at(path, "expected required field(s) {}".format(", ".join(missing)))
        additional = node.get("additionalProperties", True)
        known = node.get("properties", {})
        if additional is False:
            unknown = sorted(key for key in value if key not in known)
            if unknown:
                return _at(
                    path, "unexpected property {}".format(", ".join(repr(key) for key in unknown))
                )
        elif isinstance(additional, dict):
            for key in value:
                if key in known:
                    continue
                refusal = _first_error(value[key], additional, "{}[{}]".format(path, repr(key)))
                if refusal is not None:
                    return refusal
        for key, child in known.items():
            if key not in value:
                continue
            refusal = _first_error(value[key], child, "{}.{}".format(path, key) if path else key)
            if refusal is not None:
                return refusal
        return None
    return None


def _declared_names(manifest: Dict[str, Any]) -> List[str]:
    actions = manifest.get("actions", ())
    if not isinstance(actions, (list, tuple)):
        return []
    return [str(action.get("name")) for action in actions if isinstance(action, dict)]


def _semantic_error(manifest: Dict[str, Any]) -> Optional[str]:
    """The checks a schema cannot express; each one names the action it refuses."""
    declared = _declared_names(manifest)
    seen: List[str] = []
    for index, name in enumerate(declared):
        if name in seen:
            return "actions[{}].name: duplicate action name '{}' (first declared at actions[{}])".format(
                index, name, seen.index(name)
            )
        seen.append(name)
    for index, action in enumerate(manifest.get("actions", ())):
        if not isinstance(action, dict):
            continue
        undo = action.get("undo")
        if isinstance(undo, dict) and undo.get("action") not in declared:
            return (
                "actions[{}].undo.action: expected an action declared in this manifest (got '{}')".format(
                    index, undo.get("action")
                )
            )
        compensate = action.get("compensate")
        if compensate is not None and compensate not in declared:
            return (
                "actions[{}].compensate: expected an action declared in this manifest (got '{}')".format(
                    index, compensate
                )
            )
        if action.get("risk") == "high" and action.get("idempotent") is not True and not compensate:
            return (
                "actions[{}].risk: expected idempotent=true or a compensate action for risk=high".format(
                    index
                )
            )
    return None


def digest(manifest: Dict[str, Any]) -> str:
    """The canonical digest of a parsed manifest (never of the file bytes)."""
    return hashlib.sha256(canonical(manifest).encode("utf-8")).hexdigest()


def validate(document: Any) -> Tuple[Dict[str, Any], str]:
    """Validate a parsed manifest; return it with its canonical digest."""
    refusal = _first_error(document, load_schema(), "")
    if refusal is not None:
        raise ManifestInvalid(refusal, details={"refusal": refusal})
    if not isinstance(document, dict):  # pragma: no cover - the schema guarantees this
        raise ManifestInvalid("expected object at the root (got {})".format(_json_type(document)))
    semantic = _semantic_error(document)
    if semantic is not None:
        raise ManifestInvalid(semantic, details={"refusal": semantic})
    return document, digest(document)


def _decoding_failure_position(data: bytes, exc: UnicodeDecodeError) -> Tuple[int, int]:
    """The 1-based line and character column of the byte that failed to decode.

    ``exc.start`` is a byte offset: it is neither a line nor a column once the
    file contains newlines or multi-byte characters. The prefix before the
    failure always decodes cleanly (strict decoding stopped there), so counting
    its newlines and characters gives the position the author needs to see.
    """
    prefix = data[: exc.start].decode("utf-8")
    line = prefix.count("\n") + 1
    column = len(prefix) - (prefix.rfind("\n") + 1) + 1
    return line, column


def load_manifest(path: Path) -> Tuple[Dict[str, Any], str]:
    """Read, validate and digest one manifest file.

    Every refusal carries the file, the JSON path and what was expected; the
    file is read once, never executed, and nothing else is opened.
    """
    target = Path(path).expanduser()
    try:
        info = os.lstat(str(target))
    except FileNotFoundError:
        raise NotFoundError("connector manifest not found: {}".format(target)) from None
    except OSError as exc:
        raise ManifestUnreadable(
            "connector manifest cannot be inspected: {} ({})".format(target, exc.strerror or exc)
        ) from None
    if stat.S_ISLNK(info.st_mode):
        raise ValidationError(
            "refusing a symlink as a connector manifest: {}".format(target),
            details={"path": str(target)},
        )
    if not stat.S_ISREG(info.st_mode):
        raise ValidationError("not a regular file: {}".format(target), details={"path": str(target)})
    if info.st_size > MAX_MANIFEST_BYTES:
        raise ManifestInvalid(
            "{}: expected at most {} bytes (limit {} bytes, got {} bytes)".format(
                target, MAX_MANIFEST_BYTES, MAX_MANIFEST_BYTES, info.st_size
            ),
            details={"limit": MAX_MANIFEST_BYTES, "size": info.st_size},
        )
    # Read through the descriptor that was checked: lstat then read_bytes() can be
    # raced by swapping a symlink in between, and the file must be the one that
    # was measured.  O_NOFOLLOW refuses the swap itself; the inode comparison
    # catches a replacement between the two calls.
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        handle = os.open(str(target), flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValidationError(
                "refusing a symlink as a connector manifest: {}".format(target),
                details={"path": str(target)},
            ) from None
        raise ManifestUnreadable(
            "connector manifest cannot be read: {} ({})".format(target, exc.strerror or exc),
            details={"path": str(target)},
        ) from None
    try:
        opened = os.fstat(handle)
        if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
            raise ValidationError(
                "connector manifest changed while it was opened: {}".format(target),
                details={"path": str(target)},
            )
        if not stat.S_ISREG(opened.st_mode):
            raise ValidationError(
                "not a regular file: {}".format(target), details={"path": str(target)}
            )
        chunks = []
        total = 0
        while True:
            chunk = os.read(handle, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_MANIFEST_BYTES:
                raise ManifestInvalid(
                    "{}: expected at most {} bytes (limit {} bytes, got more)".format(
                        target, MAX_MANIFEST_BYTES, MAX_MANIFEST_BYTES
                    ),
                    details={"limit": MAX_MANIFEST_BYTES},
                )
            chunks.append(chunk)
        data = b"".join(chunks)
    except OSError as exc:
        # #387: os.lstat and os.open already map OSError; the descriptor is
        # then stat-ed and drained with no handler, so an EIO from a failing
        # mount (NFS, FUSE) escaped ``main()`` as a bare traceback. Every
        # failure on the read path reports the same framed error as a refusal
        # to open, and the descriptor is still closed by the finally below.
        # #403: the failure is environmental, not bad input, so it carries the
        # retryable ``connector_manifest_unreadable`` code instead of a 400.
        raise ManifestUnreadable(
            "connector manifest cannot be read: {} ({})".format(target, exc.strerror or exc),
            details={"path": str(target)},
        ) from None
    finally:
        # #403: a failing close must not replace the framed error above (or a
        # successful return) with a traceback. The descriptor is valid at this
        # point, so a close failure is an environmental fault we can only drop.
        try:
            os.close(handle)
        except OSError:
            pass
    if data.startswith(b"\xef\xbb\xbf"):
        raise ManifestInvalid(
            "{}: line 1 column 1: expected UTF-8 without a byte-order mark".format(target)
        )
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        line, column = _decoding_failure_position(data, exc)
        raise ManifestInvalid(
            "{}: line {} column {}: expected UTF-8 text (the file is not)".format(
                target, line, column
            )
        ) from None
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ManifestInvalid(
            "{}: line {} column {}: expected valid JSON ({})".format(
                target, exc.lineno, exc.colno, exc.msg
            )
        ) from None
    try:
        return validate(document)
    except ManifestInvalid as exc:
        raise ManifestInvalid("{}: {}".format(target, str(exc)), details=exc.details) from None
