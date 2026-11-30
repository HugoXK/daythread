"""Domain errors with stable codes for CLI and HTTP mapping."""

from __future__ import annotations


class DaythreadError(Exception):
    code = "daythread_error"
    status = 500


class ValidationError(DaythreadError, ValueError):
    code = "validation_error"
    status = 400


class NotFoundError(DaythreadError, KeyError):
    code = "not_found"
    status = 404

    def __str__(self) -> str:
        return str(self.args[0]) if self.args else "not found"


class PolicyDeniedError(DaythreadError):
    code = "policy_denied"
    status = 403


class BudgetExceededError(DaythreadError):
    code = "budget_exceeded"
    status = 429


class LeaseLostError(DaythreadError):
    """The run lease was taken over; this executor must stop."""

    code = "lease_lost"
    status = 409


class UncertainOutcomeError(DaythreadError):
    """A non-idempotent external step may have run; review before resuming."""

    code = "uncertain_outcome"
    status = 409


class ProviderError(DaythreadError):
    code = "provider_error"
    status = 502


class BackupError(DaythreadError):
    code = "backup_error"
    status = 400


class MigrationError(DaythreadError):
    """A schema migration could not be planned, verified, or applied."""

    code = "migration_error"
    status = 500


class MigrationDriftError(MigrationError):
    """Applied migrations no longer match this build; refuse to continue."""

    code = "migration_drift"
    status = 409


class McpError(DaythreadError):
    code = "mcp_error"
    status = 502


class BenchError(DaythreadError):
    """Bench safety cases failed: a user-facing, fail-closed bench result."""

    code = "bench_error"
    status = 500


class EgressDenied(DaythreadError):
    """An outbound request violated the network egress policy."""

    code = "egress_denied"
    status = 403

    def __init__(self, message: str, *, reason: str = "denied", host: str = "") -> None:
        super().__init__(message)
        self.reason = reason
        self.host = host
