"""Deterministic exclusive report writing and JSON-safe numeric helpers."""

from __future__ import annotations

import math
import os
import tempfile
from pathlib import Path
from typing import Any

import pandas as pd
from decompstat.report import write_report

from .errors import DecompStatMCPError
from .provenance import sha256_file

ALLOWED_REPORT_SUFFIXES = frozenset({".csv", ".json", ".md"})


def clean_optional_float(value: Any) -> float | None:
    """Return a JSON-safe Python float, converting NaN/None to None."""
    if value is None:
        return None
    f = float(value)
    if math.isnan(f):
        return None
    return f


def validate_report_suffix(out_path: Path) -> None:
    """Validate supported report suffix before creating parent directories or files."""
    if out_path.suffix.lower() not in ALLOWED_REPORT_SUFFIXES:
        raise DecompStatMCPError(
            "INVALID_PARAMETER",
            f"Unsupported report suffix {out_path.suffix!r} for {out_path.name!r}.",
            hint="Use a .csv, .json, or .md output filename.",
        )


def write_bytes_exclusive(out_path: Path, data: bytes) -> str:
    """Atomically create a new file without replacing any existing file and return its SHA-256."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    try:
        fd = os.open(str(out_path), flags, 0o644)
    except FileExistsError:
        raise DecompStatMCPError(
            "OUTPUT_FILE_EXISTS",
            f"Refusing to overwrite existing file: {out_path.name!r}",
            hint="Choose a new output filename; existing files are never silently overwritten.",
        ) from None
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
    except Exception:
        try:
            out_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return sha256_file(out_path)


def write_deterministic_report(
    table: pd.DataFrame,
    out_path: Path,
    *,
    title: str,
    provenance: dict[str, Any],
) -> str:
    """Write a deterministic DecompStat report (.csv, .json, or .md) exclusively without overwriting."""
    validate_report_suffix(out_path)
    suffix = out_path.suffix.lower()
    if suffix == ".csv":
        payload = table.to_csv(index=False, lineterminator="\n").encode("utf-8")
        return write_bytes_exclusive(out_path, payload)

    with tempfile.TemporaryDirectory(prefix="decompstat_report_") as td:
        tmp_file = Path(td) / f"report{suffix}"
        write_report(table, tmp_file, title=title, provenance=provenance)
        payload = tmp_file.read_bytes()
    return write_bytes_exclusive(out_path, payload)
