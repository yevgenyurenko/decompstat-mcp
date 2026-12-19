"""Shared portable pytest fixtures for decompstat-mcp test suite."""

from __future__ import annotations

import os
import shutil
import zipfile
from pathlib import Path

import pytest

from decompstat_mcp.core.sandbox import WorkspaceSandbox

REPO_ROOT = Path(__file__).resolve().parent.parent
SYNTHETIC_DIR = REPO_ROOT / "examples" / "synthetic_ar1"


def get_optional_diclo_root() -> Path | None:
    """Return optional published Diclofenac-COX2 archive directory from env var, if set and present."""
    raw = os.environ.get("DECOMPSTAT_REF_DICLO_DIR", "").strip()
    if not raw:
        return None
    p = Path(raw).expanduser()
    return p if p.is_dir() else None


def get_optional_rc5_zip() -> Path | None:
    """Return optional published Zenodo RC5 ZIP path from env var, if set and present."""
    raw = os.environ.get("DECOMPSTAT_REF_RC5_ZIP", "").strip()
    if not raw:
        return None
    p = Path(raw).expanduser()
    return p if p.is_file() else None


@pytest.fixture()
def synthetic_workspace(tmp_path: Path) -> tuple[Path, Path, Path]:
    """Copy deterministic synthetic AR(1) example into an isolated workspace directory."""
    ws = tmp_path / "workspace"
    ws.mkdir()
    csv_dst = ws / "energies.csv"
    meta_dst = ws / "metadata.yaml"
    shutil.copy2(SYNTHETIC_DIR / "energies.csv", csv_dst)
    shutil.copy2(SYNTHETIC_DIR / "metadata.yaml", meta_dst)
    return ws, csv_dst, meta_dst


@pytest.fixture()
def readonly_sandbox(synthetic_workspace: tuple[Path, Path, Path]) -> WorkspaceSandbox:
    ws, _, _ = synthetic_workspace
    return WorkspaceSandbox.create([ws], allow_write=False)


@pytest.fixture()
def writable_sandbox(synthetic_workspace: tuple[Path, Path, Path]) -> WorkspaceSandbox:
    ws, _, _ = synthetic_workspace
    return WorkspaceSandbox.create([ws], allow_write=True)


@pytest.fixture()
def rc5_braf_workspace(tmp_path: Path) -> tuple[Path, Path, Path] | None:
    """Extract BRAF_RUN1 from optional verified RC5 Zenodo ZIP into tmp_path when configured."""
    rc5_zip = get_optional_rc5_zip()
    if rc5_zip is None:
        return None
    ws = tmp_path / "rc5_braf"
    ws.mkdir()
    with zipfile.ZipFile(rc5_zip, "r") as zf:
        (ws / "BRAF_RUN1.csv.gz").write_bytes(zf.read("canonical/BRAF_RUN1.csv.gz"))
        (ws / "BRAF_RUN1_metadata.json").write_bytes(zf.read("canonical/BRAF_RUN1_metadata.json"))
    return ws, ws / "BRAF_RUN1.csv.gz", ws / "BRAF_RUN1_metadata.json"
