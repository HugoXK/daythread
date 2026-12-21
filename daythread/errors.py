"""Domain errors with a stable, documented taxonomy for CLI, HTTP and MCP.

Every failure a user can see carries: a stable snake_case ``code``, a
``category`` (usage/auth/policy/budget/network/conflict/internal), a
``retryable`` flag, human ``remediation`` text, a ``docs_url`` anchor and a
random ``trace_id``. Unknown exceptions are converted at the boundaries with
:func:`coerce_error`, so no traceback reaches a user unless ``--debug`` was
asked for.

``CATALOG`` is the single source of truth: classes pull their fields from it at
class creation, the HTTP problem document is built from an instance, and
``docs/ERRORS.md`` is rendered from it. Regenerate the document with
``python3 -m daythread.errors``; ``tests/test_error_contract.py`` fails when
the file is stale, a raised code is missing, or two classes share a code.
"""

from __future__ import annotations

import re
import secrets
from typing import Any, Dict, Mapping, NamedTuple, Optional

DOCS_BASE = "https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md"
CATEGORIES = ("usage", "auth", "policy", "budget", "network", "conflict", "internal")

_SAFE_MESSAGE = "An unexpected internal error occurred. Attach the trace id when reporting it."

# code -> (status, category, retryable, remediation, title)
_TAXONOMY = {
    # class-backed domain errors
    "internal_error": (500, "internal", False, "Retry once; if it persists run `dt doctor` and attach the trace id.", "Internal error"),
    "validation_error": (400, "usage", False, "Fix the input named in the detail and retry; `dt --help` lists accepted values.", "Invalid input"),
    "not_found": (404, "usage", False, "Check the identifier or path; `dt --help` lists the objects that exist.", "Not found"),
    "policy_denied": (403, "policy", False, "Review the policy rule that refused this action and change it deliberately.", "Policy denied"),
    "budget_exceeded": (429, "budget", False, "Raise the budget for this run or wait for the window to reset, then retry.", "Budget exceeded"),
    "budget_charge_failed": (500, "budget", False, "The step's own outcome stands; inspect the run and the `budget.charge_failed` audit row, clear disk or lock pressure, then resume the run.", "Charge failed"),
    "lease_lost": (409, "conflict", True, "Another executor owns this run now; re-read the run and continue from its state.", "Lease lost"),
    "approval_stale": (409, "conflict", False, "Re-read the run and approve the new diff: the plan changed after the approval was recorded.", "Approval stale"),
    "approval_scope": (409, "conflict", False, "Re-read the approval: it was already consumed, or it is bound to a different session than the one presenting it.", "Approval scope"),
    "uncertain_outcome": (409, "conflict", False, "Inspect the step result before resuming; a non-idempotent call may have run.", "Uncertain outcome"),
    "fencing_rejected": (409, "conflict", False, "Re-read the run: a newer claim owns it, so this executor must stop without writing.", "Stale fencing token"),
    "provider_error": (502, "network", True, "Reconnect the provider (`dt connector connect <name>`) and retry; rate limits clear on their own.", "Provider failed"),
    "backup_error": (400, "internal", False, "Check the backup path and free space, then run `dt backup --out <dir>` again.", "Backup failed"),
    "blob_store_full": (507, "internal", False, "Free disk space in the local blob store (home/blobs), then retry the blob add or pull; no manifest was written.", "Blob store full"),
    "blob_integrity": (500, "internal", True, "Retry `dt sync blobs pull --relay <url> --token-env DAYTHREAD_RELAY_TOKEN` to refetch the chunk from the relay; if it still mismatches, the source blob must be re-added.", "Blob integrity mismatch"),
    "migration_error": (500, "internal", False, "Run `dt db status`; if the plan fails again, restore from `dt backup --out <dir>`.", "Migration failed"),
    "migration_drift": (409, "conflict", False, "Restore the matching build or run `dt db migrate --accept-drift` deliberately.", "Migration drift"),
    "mcp_error": (502, "network", True, "Restart the MCP server and retry; check `dt mcp list` for its status.", "MCP server failed"),
    "bench_error": (500, "internal", False, "Fix the failing bench scenario; `dt --json bench` names the case.", "Bench failed"),
    "ledger_corrupt": (500, "internal", False, "Restore with `dt backup --out <dir>`, then replace the current ledger with `dt restore <file> --replace`; a corrupted step cannot be replayed.", "Ledger corrupt"),
    "egress_denied": (403, "policy", False, "Add the host to the network policy with `dt net allowlist add <host>` if it is intended.", "Egress denied"),
    "recording_error": (500, "internal", False, "Inspect the run step named in the detail; the response could not be redacted or stored, so replay reports a missing recording instead of using it.", "Recording failed"),
    "token_permission": (500, "internal", False, "Fix the token file mode or path named in the detail, then restart the API.", "Token permission"),
    "crypto_unavailable": (501, "usage", False, "Install the optional dependency: pip install 'daythread[crypto]'.", "Encryption unavailable"),
    "key_unavailable": (503, "internal", True, "Unlock the OS keychain or fix the keychain helper named in the detail, then retry; switch storage deliberately with `dt keys storage --to fallback`.", "Root key unavailable"),
    "keychain_error": (500, "internal", False, "Inspect the OS keychain helper named in the detail; no key bytes were read or written.", "Keychain failed"),
    "root_key_mismatch": (409, "conflict", False, "The OS keychain entry and `master.key` hold different root keys; reconcile them before any encryption or decryption.", "Root key mismatch"),
    "breaker_open": (503, "network", True, "Wait for the probe window or `dt breaker reset <key>` after the upstream recovers.", "Circuit breaker open"),
    # boundary-only codes (HTTP payloads and connector paths)
    "unauthorized": (401, "auth", False, "Send the bearer token printed by `dt serve` and retry.", "Unauthorized"),
    "rate_limited": (429, "network", True, "Wait for the Retry-After window, then retry the request.", "Rate limited"),
    "method_not_allowed": (405, "usage", False, "Use the documented HTTP method for this path (`GET /v1/openapi.json`).", "Method not allowed"),
    "csrf_failed": (403, "auth", False, "Reload the page so the CSRF token matches, then submit again.", "CSRF check failed"),
    "invalid_decision": (400, "usage", False, "Send a decision of approve or reject for a pending run.", "Invalid decision"),
    "conflict": (409, "conflict", False, "Re-read the object; it changed since it was loaded.", "Conflict"),
    "invalid_webhook_source": (400, "usage", False, "Register the sending provider with `dt webhook sub add <source>` before delivering events.", "Unknown webhook source"),
    "webhook_paused": (409, "conflict", True, "Resume the subscription with `dt webhook sub resume <id>` and resend the event.", "Webhook paused"),
    "invalid_signature": (401, "auth", False, "For a webhook, check the subscription secret matches the sender; for a connector bundle, verify the publisher key and that the manifest and adapter files have not changed, then re-sign with `dt connector sign <bundle> --key <seed>`.", "Invalid signature"),
    "invalid_json": (400, "usage", False, "Send a JSON object as the request body (`GET /v1/openapi.json` lists shapes).", "Invalid JSON"),
    "payload_must_be_object": (400, "usage", False, "Wrap the request body in a JSON object; arrays and scalars are rejected.", "Payload must be an object"),
    "version_conflict": (409, "conflict", False, "Re-read the peer's state and retry the sync from the current version.", "Version conflict"),
    "sync_conflict_stale": (409, "conflict", False, "Re-read the sync conflict and retry with the entity's current version; a stale resolve wrote nothing.", "Sync conflict stale"),
    "sync_conflict_gone": (409, "conflict", False, "The entity was erased or the conflict was already resolved; re-read `dt sync conflicts --all` and pick a row that is still open.", "Sync conflict gone"),
    "sync_conflict_tombstoned": (409, "conflict", False, "The local row is deleted, so `keep_remote` would resurrect it; close the row with `--mode keep_local` so the peer converges on the deletion.", "Sync conflict tombstoned"),
    "sync_conflict_locked": (403, "policy", False, "Re-read the conflict with the sensitive opt-in (`--include-sensitive`) only if you mean to see and overwrite that value.", "Sync conflict locked"),
    # relay v2 write-path and verification codes (#81)
    "quota_exceeded": (429, "budget", True, "Wait for the Retry-After window, then retry; raise the device quota in devices.json or spread the upload over time.", "Relay quota exceeded"),
    "signature_required": (401, "auth", False, "Sign the relay write with the device identity (`dt device init --name <name>`); v2 bundles and chunk PUTs reject unsigned requests.", "Signature required"),
    "stale_request": (401, "auth", True, "Retry with a fresh signed request: the request timestamp is outside the relay clock window.", "Stale signed request"),
    "replay_detected": (409, "conflict", False, "Retry with a new nonce; a signed request is single-use and this one was already seen.", "Replay detected"),
    "untrusted_device": (403, "auth", False, "Register the device public key on the relay with `dt relay devices add <id> --public-key <key>` before writing.", "Untrusted device"),
    "device_revoked": (403, "auth", False, "This device was revoked on the relay; pair a new device identity and use that device id for writes.", "Device revoked"),
    "device_mismatch": (403, "auth", False, "Sign the request with the device named in the request path; the relay binds the signer to that device.", "Device mismatch"),
    "verifier_unavailable": (503, "internal", True, "The relay could not verify signatures (crypto support missing or unreadable); restore it and retry.", "Verifier unavailable"),
    "metadata_corrupt": (503, "internal", False, "The relay devices metadata is unreadable; restore devices.json and retry writes once it parses.", "Relay metadata corrupt"),
    "stale_bundle": (409, "conflict", False, "Pull the latest bundle first; the relay refuses a bundle older than the one it already stored.", "Stale bundle"),
    "ack_failed": (500, "internal", True, "Retry the pull; the relay could not persist the acknowledged snapshot, so GC will not treat it as kept yet.", "Ack failed"),
    "precondition_required": (428, "usage", False, "Read the fact and send its ETag in `If-Match`; the API does not accept an unconditional fact write.", "Precondition required"),
    "precondition_failed": (412, "conflict", False, "The fact changed since that ETag; `GET /v1/facts/<id>` again and retry with the fresh tag.", "Precondition failed"),
    "invalid_cursor": (400, "usage", False, "Resync from the first page: drop `cursor` and walk `limit` again; a cursor is bound to one endpoint, one filter set and one home.", "Invalid cursor"),
    "invalid_host": (400, "usage", False, "Request the API through the loopback host printed by `dt serve`.", "Invalid host"),
    "connector_manifest_invalid": (400, "usage", False, "Fix the manifest field named in the detail; `dt connector validate <path>` reports the JSON path and the expected shape.", "Invalid connector manifest"),
    "connector_manifest_unreadable": (500, "internal", True, "Retry when the file or mount is reachable again; if it persists, copy the manifest to local disk and rerun `dt connector validate <path>`.", "Connector manifest unreadable"),
}
_SECRET_KEYS = (
    "token",
    "secret",
    "password",
    "passphrase",
    "authorization",
    "api_key",
    "apikey",
    "credential",
    "cookie",
)
_SECRET_PATTERN = re.compile(
    r"(?i)\b(token|secret|password|passphrase|api[_-]?key|authorization)\b\s*[=:]\s*\S+"
)
_BEARER_PATTERN = re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]+")
_PATH_PATTERN = re.compile(
    r"(?:/(?:home|Users|root|tmp)/[^\s:'\",;]+|[A-Za-z]:\\Users\\[^\s:'\",;]+)"
)


class CatalogEntry(NamedTuple):
    code: str
    status: int
    category: str
    retryable: bool
    remediation: str
    title: str

    @property
    def docs_url(self) -> str:
        return _doc_url(self.code)

    @property
    def exit_code(self) -> int:
        return exit_code_for(self.code, self.category)


def _doc_url(code: str) -> str:
    return "{}#{}".format(DOCS_BASE, code)


def new_trace_id() -> str:
    """A random, unguessable trace id (32 hex characters)."""
    return secrets.token_hex(16)


#: Process exit codes for the CLI. 0 and 1 keep their historical meaning
#: (success, generic handled failure); 2-8 name a family so a script can branch
#: without parsing English. The category owns the mapping, with one exception:
#: ``not_found`` is a ``usage`` entry but a distinct exit, because a script that
#: retries a typo is not the same as one that retries a denied action.
EXIT_OK = 0
EXIT_FAILED = 1
NOT_FOUND_EXIT = 3
EXIT_CODES = {
    "usage": 2,
    "conflict": 4,
    "auth": 5,
    "policy": 5,
    "budget": 6,
    "network": 7,
    "internal": 8,
}


#: Codes that report a verdict rather than an error. A bench regression or a
#: red-team corpus failure is the command's answer, so it keeps the generic
#: ``1``; a caller branches on the JSON report, not on ``internal``.
VERDICT_CODES = {"bench_error"}


def exit_code_for(code: str, category: str) -> int:
    """The process exit code for one taxonomy entry."""
    if code in VERDICT_CODES:
        return EXIT_FAILED
    if code == "not_found":
        return NOT_FOUND_EXIT
    return EXIT_CODES.get(category, EXIT_FAILED)


CATALOG = {
    code: CatalogEntry(code, status, category, retryable, remediation, title)
    for code, (status, category, retryable, remediation, title) in _TAXONOMY.items()
}


def redact(text: str, *, paths: bool = True) -> str:
    """Strip secrets from a user-facing string; ``paths`` also masks internal paths."""
    cleaned = _BEARER_PATTERN.sub("Bearer <redacted>", str(text))
    cleaned = _SECRET_PATTERN.sub(lambda m: "{}={}".format(m.group(1), "<redacted>"), cleaned)
    return _PATH_PATTERN.sub("<path>", cleaned) if paths else cleaned


def _safe_value(value: Any) -> Any:
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, Mapping):
        return _safe_details(value)
    if isinstance(value, (list, tuple)):
        return [_safe_value(item) for item in value]
    return value


def _safe_details(details: Optional[Mapping[str, Any]]) -> Dict[str, Any]:
    safe: Dict[str, Any] = {}
    for key, value in (details or {}).items():
        if any(marker in str(key).lower() for marker in _SECRET_KEYS):
            safe[str(key)] = "<redacted>"
        else:
            safe[str(key)] = _safe_value(value)
    return safe


class DaythreadError(Exception):
    code = "internal_error"
    status = 500
    category = "internal"
    retryable = False
    remediation = _TAXONOMY["internal_error"][3]
    title = _TAXONOMY["internal_error"][4]

    def __init_subclass__(cls, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        row = _TAXONOMY.get(getattr(cls, "code", ""))
        if row is None:
            raise RuntimeError("undocumented error code on {}: {}".format(cls.__name__, cls.code))
        cls.status, cls.category, cls.retryable, cls.remediation, cls.title = row

    def __init__(
        self,
        message: str = "",
        *,
        details: Optional[Mapping[str, Any]] = None,
        trace_id: Optional[str] = None,
    ) -> None:
        super().__init__(message)
        self.message = str(message) if message not in (None, "") else self.title
        self.details = _safe_details(details)
        self.trace_id = trace_id or new_trace_id()

    @property
    def docs_url(self) -> str:
        return _doc_url(self.code)

    @property
    def exit_code(self) -> int:
        return exit_code_for(self.code, self.category)

    def problem(self, *, status: Optional[int] = None) -> Dict[str, Any]:
        """The RFC 9457 document for this error; the CLI --json form is the same."""
        document: Dict[str, Any] = {
            "type": self.docs_url,
            "title": self.title,
            "status": int(self.status if status is None else status),
            "detail": redact(self.message, paths=False),
            "code": self.code,
            "category": self.category,
            "retryable": bool(self.retryable),
            "remediation": self.remediation,
            "trace_id": self.trace_id,
        }
        if self.details:
            document["details"] = self.details
        return document


class ValidationError(DaythreadError, ValueError):
    code = "validation_error"


class SandboxUnsupported(ValidationError):
    """A declared capability the selected sandbox backend cannot express.

    Deliberately a :class:`ValidationError`: the run path already treats that
    as "no child was spawned" and audits it as ``sandbox.unsupported``, and an
    unenforceable profile is the same refusal one step later — not an internal
    error, and never a reason to run the step unwrapped.
    """


class InvalidSignature(ValidationError):
    """A webhook delivery or connector bundle whose signature does not verify.

    It maps to the existing ``invalid_signature`` catalog entry (status 401,
    exit 5) while staying a ``ValidationError`` for the command boundary. Both
    consumer paths share this one class so no two exception classes claim the
    same error code (#84).
    """

    code = "invalid_signature"


class ManifestInvalid(ValidationError):
    """A connector manifest the v1 schema refuses.

    A ``ValidationError`` on purpose: the manifest is user input, the refusal is
    the command's answer, and no connector or step was created on the way out.
    """

    code = "connector_manifest_invalid"


class ManifestUnreadable(ManifestInvalid):
    """The manifest file could not be read because the filesystem failed.

    Kept under :class:`ManifestInvalid` so callers that handle a refused
    manifest keep handling this one, but it is not the user's input to fix:
    the catalogue maps it to an internal, retryable error (#403). The code is
    the distinction the operator sees; the class only keeps the call sites
    compatible.
    """

    code = "connector_manifest_unreadable"


class NotFoundError(DaythreadError, KeyError):
    code = "not_found"

    def __str__(self) -> str:
        return str(self.args[0]) if self.args else "not found"


class PolicyDeniedError(DaythreadError):
    code = "policy_denied"


class BudgetExceededError(DaythreadError):
    code = "budget_exceeded"


class BudgetChargeFailedError(DaythreadError):
    """The ledger write for a spent step failed; the step's outcome still stands."""

    code = "budget_charge_failed"


class LeaseLostError(DaythreadError):
    """The run lease was taken over; this executor must stop."""

    code = "lease_lost"


class FencingRejectedError(LeaseLostError):
    """A write carried an older fencing token than the run's current claim."""

    code = "fencing_rejected"


class RunConflictError(DaythreadError):
    """Another writer held the database past the bounded claim retry budget."""

    code = "conflict"


class UncertainOutcomeError(DaythreadError):
    """A non-idempotent external step may have run; review before resuming."""

    code = "uncertain_outcome"


class ProviderError(DaythreadError):
    code = "provider_error"

    def __init__(
        self,
        message: str = "",
        *,
        details: Optional[Mapping[str, Any]] = None,
        trace_id: Optional[str] = None,
    ) -> None:
        super().__init__(message, details=details, trace_id=trace_id)
        self._classify(str(message))

    def _classify(self, message: str) -> None:
        lowered = message.lower()
        if any(word in lowered for word in ("rate limit", "429", "too many")):
            self.category = "network"
            self.retryable = True
            self.remediation = (
                "Wait for the provider's rate-limit window, then retry; the circuit "
                "breaker will admit one probe."
            )
        elif any(word in lowered for word in ("expired", "revoked")):
            self.category = "auth"
            self.retryable = False
            self.remediation = (
                "Reconnect the provider (`dt provider connect <name>`) to refresh the "
                "expired credential, then retry."
            )
        elif any(word in lowered for word in ("unauthorized", "forbidden", "401", "403")):
            self.category = "auth"
            self.retryable = False
            self.remediation = (
                "Reconnect the provider (`dt provider connect <name>`); a rejected "
                "credential does not fix itself."
            )
        elif any(word in lowered for word in ("validation", "invalid", "400")):
            self.category = "usage"
            self.retryable = False
            self.remediation = "Fix the input the provider rejected, then retry."
        elif any(word in lowered for word in ("timeout", "timed out", "503", "502", "unavailable")):
            self.category = "network"
            self.retryable = True
            self.remediation = (
                "Retry shortly; the provider is transiently unavailable and the call "
                "is safe to repeat."
            )


class BackupError(DaythreadError):
    code = "backup_error"


class BlobStoreFull(DaythreadError):
    """The local blob store ran out of space; the manifest was not written."""

    code = "blob_store_full"


class BlobIntegrityError(DaythreadError):
    """A blob chunk or restored content failed its hash/authentication check."""

    code = "blob_integrity"


class ApprovalStaleError(DaythreadError):
    """The plan changed after the approval was recorded; execution is refused."""

    code = "approval_stale"


class ApprovalScopeError(DaythreadError):
    """The approval's scope forbids this use: consumed, or a different session."""

    code = "approval_scope"


class SyncConflictStale(DaythreadError):
    """The entity moved after the caller read the conflict; nothing was written.

    A distinct code, not ``validation_error``: the caller's request was valid
    when it was built and only the entity's version changed under it, which is
    the same race category as ``approval_stale``.
    """

    code = "sync_conflict_stale"


class SyncConflictGone(DaythreadError):
    """The conflict cannot be resolved: erased, already resolved, or row gone.

    ``409`` and never a rendered payload: an erased entity has no bytes left to
    show, and a resolution is recorded once.
    """

    code = "sync_conflict_gone"


class SyncConflictLocked(DaythreadError):
    """A sensitive sync conflict needs the explicit ``include_sensitive`` opt-in."""

    code = "sync_conflict_locked"


class SyncConflictTombstoned(DaythreadError):
    """The local side of this conflict is a soft-deleted row.

    ``keep_local`` closes such a row (the peer converges on the tombstone), so
    this refusal is only for ``keep_remote``: merging the peer's live bytes back
    in would resurrect a row the user deleted, which is the one resurrection the
    contract only sanctions through backup import. It is ``409`` and its own
    code, never ``sync_conflict_gone``: the row is present and the conflict is
    still open, so ``gone`` would point the caller at a row that does not exist.
    """

    code = "sync_conflict_tombstoned"


class MigrationError(DaythreadError):
    """A schema migration could not be planned, verified, or applied."""

    code = "migration_error"


class MigrationDriftError(MigrationError):
    """Applied migrations no longer match this build; refuse to continue."""

    code = "migration_drift"


class McpError(DaythreadError):
    code = "mcp_error"


class BenchError(DaythreadError):
    """Bench safety cases failed: a user-facing, fail-closed bench result."""

    code = "bench_error"


class LedgerCorruptError(DaythreadError):
    """A ledger row cannot be read back as the shape it was written in."""

    code = "ledger_corrupt"


class RecordingError(DaythreadError):
    """An external response could not be redacted, bounded, or stored."""

    code = "recording_error"


class KeyUnavailable(DaythreadError):
    """The root key cannot be resolved from the configured storage."""

    code = "key_unavailable"


class KeychainError(DaythreadError):
    """An OS keychain helper failed or returned malformed root-key material."""

    code = "keychain_error"


class RootKeyMismatch(DaythreadError):
    """The OS keychain entry and ``master.key`` hold different root keys."""

    code = "root_key_mismatch"


class EgressDenied(DaythreadError):
    """An outbound request violated the network egress policy."""

    code = "egress_denied"

    def __init__(self, message: str, *, reason: str = "denied", host: str = "") -> None:
        super().__init__(message)
        self.reason = reason
        self.host = host


def _subclasses(cls: type) -> list:
    found = []
    for child in cls.__subclasses__():
        found.append(child)
        found.extend(_subclasses(child))
    return found


def _error_class(code: str) -> type:
    for cls in _subclasses(DaythreadError):
        if cls.code == code:
            return cls
    return DaythreadError


def error_for_code(
    code: str,
    detail: str = "",
    *,
    status: Optional[int] = None,
    trace_id: Optional[str] = None,
) -> DaythreadError:
    """Build a domain error for a catalog code that has no exception class."""
    entry = CATALOG[code]
    cls = _error_class(code)
    exc = cls(detail or entry.title, trace_id=trace_id)
    # Catalog-only codes have no dedicated class, and the base class carries
    # ``internal_error``; bind the requested entry so the document cannot lie.
    exc.code = entry.code
    exc.category = entry.category
    exc.retryable = entry.retryable
    exc.remediation = entry.remediation
    exc.title = entry.title
    exc.status = int(entry.status if status is None else status)
    return exc


def coerce_error(exc: BaseException, *, debug: bool = False) -> DaythreadError:
    """Map any exception to a domain error, preserving one that already is one."""
    if isinstance(exc, DaythreadError):
        return exc
    if isinstance(exc, KeyError):
        detail = str(exc.args[0]) if exc.args else "object not found"
        return error_for_code("not_found", detail)
    if isinstance(exc, ValueError):
        return error_for_code("validation_error", str(exc))
    return DaythreadError(redact(str(exc)) if debug and str(exc) else _SAFE_MESSAGE)


def render_catalog() -> str:
    """Render docs/ERRORS.md. Deterministic: the contract test compares bytes."""
    lines = [
        "# Error catalogue",
        "",
        "Generated from `daythread/errors.py` — do not edit by hand.",
        "Regenerate with `python3 -m daythread.errors`; the contract test fails when",
        "this file is stale, a raised code is missing here, or two classes share a code.",
        "",
        "Every user-facing failure carries the fields below; the HTTP surface sends them",
        "as RFC 9457 `application/problem+json` (`type`, `title`, `status`, `detail`,",
        "`code`, `remediation`, `trace_id`), and `dt --json` prints the same document.",
        "",
        "| code | status | category | retryable | what to do |",
        "| --- | --- | --- | --- | --- |",
    ]
    for code in sorted(CATALOG):
        entry = CATALOG[code]
        remediation = entry.remediation.replace("|", "\\|")
        lines.append(
            "| [`{}`]({}) | {} | {} | {} | {} |".format(
                code,
                _doc_url(code),
                entry.status,
                entry.category,
                "yes" if entry.retryable else "no",
                remediation,
            )
        )
    lines.append("")
    return "\n".join(lines)


def write_catalog_document(target: Optional[str] = None) -> str:
    """Write docs/ERRORS.md and return the path used."""
    from pathlib import Path

    path = Path(target) if target else Path("docs") / "ERRORS.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_catalog(), encoding="utf-8")
    return str(path)


def main() -> int:
    """Regenerate docs/ERRORS.md from the working directory (repo root)."""
    print("wrote {}".format(write_catalog_document()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
