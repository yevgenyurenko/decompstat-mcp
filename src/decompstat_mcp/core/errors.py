"""Structured, actionable error types and exception mapping."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from decompstat.schema import SchemaError


class DecompStatMCPError(Exception):
    """Domain error with machine-readable code and actionable recovery hint."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        hint: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.hint = hint
        self.details = details or {}

    def format_for_tool(self) -> str:
        parts = [f"[{self.code}] {self.message}"]
        if self.hint:
            parts.append(f"Hint: {self.hint}")
        return " ".join(parts)


def _safe_os_filename(exc: OSError) -> str:
    raw = exc.filename
    if isinstance(raw, (str, bytes)):
        name = Path(raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else raw).name
        if name:
            return name
    return "<file>"


def map_exception(exc: Exception) -> DecompStatMCPError:
    """Map DecompStat and Python exceptions into actionable, path-safe DecompStatMCPError instances."""
    if isinstance(exc, DecompStatMCPError):
        return exc
    if isinstance(exc, FileNotFoundError):
        return DecompStatMCPError(
            "FILE_NOT_FOUND",
            "Requested file was not found inside the allowlisted workspace.",
            hint="Verify the path exists inside a configured --workspace directory.",
        )
    if isinstance(exc, PermissionError):
        return DecompStatMCPError(
            "PERMISSION_DENIED",
            f"Permission denied while accessing file: {_safe_os_filename(exc)!r}.",
            hint="Verify filesystem read/write permissions inside the configured workspace.",
        )
    if isinstance(exc, OSError):
        reason = exc.strerror or type(exc).__name__
        return DecompStatMCPError(
            "IO_ERROR",
            f"I/O error while accessing file {_safe_os_filename(exc)!r}: {reason}.",
            hint="Verify the file is readable and not locked by another process.",
        )
    if isinstance(exc, SchemaError):
        msg = str(exc)
        low = msg.lower()
        if "snapshots_shared_across_methods" in low:
            return DecompStatMCPError(
                "SNAPSHOT_ASSERTION_REQUIRED",
                msg,
                hint=(
                    "Set snapshots_shared_across_methods: true in the metadata sidecar ONLY if "
                    "matching sample_id rows represent the exact same physical MD snapshots."
                ),
            )
        if "single replica" in low:
            return DecompStatMCPError(
                "MULTI_REPLICA_REJECTED",
                msg,
                hint="Filter to one replica_id in your selector; independent trajectories must not be concatenated as one time series.",
            )
        if "single analysis group" in low:
            return DecompStatMCPError(
                "MULTI_GROUP_REJECTED",
                msg,
                hint="Refine the selector to uniquely identify one (system_id, state_id, method_id) group. Run ds1_summarize_inventory first.",
            )
        if "rectangular" in low:
            return DecompStatMCPError(
                "NON_RECTANGULAR_GRID",
                msg,
                hint="Ensure every sample_id in the selected group contains the exact same (res_1, res_2, component) entity inventory.",
            )
        if "full key overlap" in low:
            return DecompStatMCPError(
                "PARTIAL_OVERLAP_REJECTED",
                msg,
                hint="Align snapshot/entity keys across ref and target, or pass allow_partial_overlap=true to compare only common keys with an explicit warning.",
            )
        if "duplicate unique keys" in low:
            return DecompStatMCPError(
                "DUPLICATE_KEYS",
                msg,
                hint="Remove or disambiguate duplicate (system_id, state_id, method_id, sample_id, res_1, res_2, component) rows.",
            )
        if "mixed energy_unit" in low or "conflicts with metadata energy_unit" in low:
            return DecompStatMCPError(
                "UNIT_MISMATCH",
                msg,
                hint="Use a single consistent energy unit (kcal/mol or kJ/mol) across the CSV table and metadata sidecar.",
            )
        if "unknown metadata field" in low:
            return DecompStatMCPError(
                "SCHEMA_VIOLATION",
                "Metadata sidecar contains unrecognized field(s) not permitted by DecompStat schema v0.1.",
                hint="Consult resource decompstat://schema/canonical-v0.1 or generate a valid template with ds1_generate_metadata_template.",
            )
        if "invalid yaml metadata" in low or "invalid json metadata" in low:
            return DecompStatMCPError(
                "SCHEMA_VIOLATION",
                "Metadata sidecar contains invalid or unsupported YAML/JSON syntax.",
                hint="Verify the metadata file is plain UTF-8 YAML or JSON without explicit tags, aliases, or syntax errors.",
            )
        return DecompStatMCPError(
            "SCHEMA_VIOLATION",
            msg,
            hint="Run ds1_validate_dataset or consult resource decompstat://schema/canonical-v0.1.",
        )
    if isinstance(exc, ValueError):
        return DecompStatMCPError(
            "INVALID_PARAMETER",
            str(exc),
            hint="Check parameter bounds, finiteness of numeric values, and selector syntax (col=val,col2=val2).",
        )
    return DecompStatMCPError(
        "EXECUTION_ERROR",
        f"{type(exc).__name__}: internal execution failure.",
        hint="Inspect input formatting and parameters; no silent fallback was applied.",
    )
