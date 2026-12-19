"""Cryptographic provenance and deterministic reproducibility metadata."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import decompstat
import numpy as np
from pydantic import BaseModel, Field

from decompstat_mcp import __version__ as MCP_VERSION


def sha256_file(path: Path) -> str:
    """Stream SHA-256 hex digest of a file."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_float_array(values: list[float]) -> str:
    """Deterministic SHA-256 of an ordered float64 sequence in little-endian IEEE-754 layout."""
    arr = np.asarray(values, dtype="<f8")
    return hashlib.sha256(arr.tobytes()).hexdigest()


class ProvenanceEnvelope(BaseModel):
    """Standard reproducibility and audit envelope returned by every DecompStat MCP tool."""

    mcp_server_version: str = Field(description="Version of decompstat-mcp.")
    backend_package: str = Field(description="Exact scientific library version used for calculation.")
    tool_name: str = Field(description="Logical tool identifier.")
    timestamp_utc: str = Field(description="ISO-8601 UTC execution timestamp.")
    input_files_sha256: dict[str, str] = Field(
        default_factory=dict,
        description="SHA-256 digests of input files or canonical numeric payloads.",
    )
    output_files_sha256: dict[str, str] = Field(
        default_factory=dict,
        description="SHA-256 digests of any output artifacts written to disk.",
    )
    parameters: dict[str, Any] = Field(
        default_factory=dict,
        description="Exact resolved tool parameters including seeds and bootstrap settings.",
    )
    units: dict[str, str] = Field(
        default_factory=dict,
        description="Physical units applicable to returned quantities.",
    )
    conventions: dict[str, str] = Field(
        default_factory=dict,
        description="Explicit sign, ranking, and statistical conventions.",
    )
    warnings: list[str] = Field(
        default_factory=list,
        description="Methodological or sampling warnings; never silently suppressed.",
    )


def build_provenance(
    *,
    tool_name: str,
    input_files_sha256: dict[str, str] | None = None,
    output_files_sha256: dict[str, str] | None = None,
    parameters: dict[str, Any] | None = None,
    units: dict[str, str] | None = None,
    conventions: dict[str, str] | None = None,
    warnings: list[str] | None = None,
    backend_package: str | None = None,
) -> ProvenanceEnvelope:
    return ProvenanceEnvelope(
        mcp_server_version=MCP_VERSION,
        backend_package=backend_package or f"decompstat=={decompstat.__version__}",
        tool_name=tool_name,
        timestamp_utc=datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        input_files_sha256=input_files_sha256 or {},
        output_files_sha256=output_files_sha256 or {},
        parameters=parameters or {},
        units=units or {},
        conventions=conventions or {},
        warnings=list(dict.fromkeys(w for w in (warnings or []) if w)),
    )
