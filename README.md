# decompstat-mcp

Open scientific **Model Context Protocol (MCP)** server for the validated **DecompStat** statistical analysis framework (`decompstat==1.0.1`).

`decompstat-mcp` exposes deterministic, provenance-tracked statistical comparison and hotspot rank-stability auditing of already-computed residue-level and residue-pair MM/PBSA and MM/GBSA interaction-energy decompositions to MCP-compatible AI assistants (**Cherry Studio**, **Claude Code**, **Cline**, **Cursor**, **Claude Desktop**).

> **Scientific & Software Scope (`v0.1.1`, `stats`-only):** `decompstat-mcp` is open-source reproducibility and accessibility software infrastructure—not a new statistical estimator, not an MD/QM engine, and not an experimental binding-affinity predictor. All numerical calculations delegate directly to unmodified `decompstat==1.0.1` Python/NumPy/SciPy code; no statistical quantities are approximated by an LLM. Release `v0.1.1` exposes the DecompStat-1 `stats` module under the **MIT License** only; the `polar` module is reserved for a future release, and AmberTools22 GPL-3.0 GB8 components and unpublished datasets are strictly excluded.

---

## Architecture & Module Status (`0.1.1`)

- **Shared Core (`decompstat_mcp.core`):** Explicit workspace allowlist (`--workspace` or `DECOMPSTAT_MCP_WORKSPACES` required; no implicit CWD fallback), pre-resolution rejection of UNC/device paths, **read-only by default** (`--allow-write` opt-in with non-overwriting exclusive file creation), `.csv`/`.csv.gz`-only dataset allowlist with bounded compressed/decompressed caps (`--max-input-mb`), bounded YAML/JSON metadata sidecar checks (1 MiB cap, YAML anchors/aliases and duplicate YAML/JSON keys disallowed), workspace-relative SHA-256 provenance envelopes and path-safe OS/parse errors, actionable error codes, and deterministic LF report export.
- **`stats` Module (Active in `0.1.1`):** Thin FastMCP bindings over framework-independent Python wrappers around `decompstat==1.0.1` (`10.5281/zenodo.23954247`):
  1. `ds1_validate_dataset` — Validate canonical v0.1 CSV (`.csv`/`.csv.gz`) table and metadata sidecar.
  2. `ds1_summarize_inventory` — Summarize `(system_id, state_id, method_id, component)` groups, snapshot counts, and energy ranges.
  3. `ds1_paired_comparison` — Strictly paired `target - ref` analysis (`negative_is_stabilizing`) with nominal moving-block bootstrap 95% CIs (rows must already be chronologically ordered; no multiple-testing correction across pairs; enforces `snapshots_shared_across_methods=true`, single replica, rectangular grid, full overlap by default; warns on `n_boot < 1000` and non-monotonic or duplicate `frame_id`/`time_ps`). Also reproduces `decompstat.compare.mutant_scan` via selectors such as `ref="state_id=WT"`, `target="state_id=MUT"`. Note: `sort_by` orders inline `preview_rows` only; `out_path` exports canonical `(component, res_1, res_2)` (`key_asc`) order.
  4. `ds1_rank_stability` — Whole-snapshot moving-block bootstrap hotspot rank stability (`negative_is_stabilizing` dense ranking where rank 1 = most negative mean energy, median rank, nominal 95% rank CI, `top_k_probability`; rows must already be chronologically ordered; warns on `n_boot < 1000` and non-monotonic or duplicate `frame_id`/`time_ps`).
  5. `ds1_rank_agreement` — Cross-protocol Spearman $\rho$ (note: `spearman_pvalue` assumes independent pairs) and top-$k$ Jaccard overlap on the common residue-pair universe (fails closed on multi-replica or mixed missing/explicit `replica_id` selections by default; warns on universe subsets AND incomplete per-entity snapshot coverage mirroring `decompstat` CLI).
  6. `ds1_score_summary` — Summary statistics and threshold pass fractions for precomputed snapshot-level scores.
  7. `ds1_block_bootstrap_series` — Statistical inefficiency $g$, $N_{\text{eff}}$, automatic block length, and nominal moving-block bootstrap CI on a chronologically ordered 1D numeric series (warns on `n_boot < 1000`; `naive_sem_comparison_only` clearly segregated).
  8. `ds1_generate_metadata_template` — Conservative metadata template (`snapshots_shared_across_methods: false`).
  9. `ds_verify_artifact_provenance` — SHA-256 verification and active module/license manifest.
- **`polar` Module (Reserved):** Reserved namespace for a future release implementing generalized MIT GB polar-response spatial accounting. AmberTools22 GPL-3.0 GB8 components are strictly excluded from this MIT package.

---

## Installation

> **Requirements & Distribution Note:** Requires **Python `>=3.11`** and **`fastmcp>=4.2.9,<5.0`** (for HTTP `Host`/`Origin` DNS-rebinding protection). `decompstat==1.0.1` is published on Zenodo (`10.5281/zenodo.23954247`) and GitHub (`v1.0.1`), **not** on PyPI, so `decompstat-mcp` `v0.1.1` is distributed via GitHub/Zenodo archives rather than PyPI. Install `requirements.txt` (which pins the exact Zenodo wheel by SHA-256) before or alongside `decompstat-mcp`.

### Linux / macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
pip install --no-deps -e .
```

### Native Windows (PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
pip install --no-deps -e .
```

### Development & Test Dependencies

```bash
pip install -r requirements-dev.txt
pip install --no-deps -e .
ruff check src tests examples
pytest -v
```

Verify installation:

```bash
decompstat-mcp --version
```

### Reproducible Dependency Capture for Published Analyses

`requirements.txt` pins `decompstat==1.0.1` by exact Zenodo SHA-256 while keeping portable version ranges for `numpy`, `pandas`, `scipy`, `pydantic`, `PyYAML`, and `fastmcp` so installation works across Linux, Windows, and macOS. For archival manuscript reproducibility, capture the exact resolved environment used in your study alongside tool `ProvenanceEnvelope` JSON outputs and `ds_verify_artifact_provenance` checksums:

```bash
python -m pip freeze > environment.lock.txt
```

*(Note: Optional published reference regression tests in `tests/test_reference_regression.py` are skipped automatically unless you set `DECOMPSTAT_REF_DICLO_DIR` [Zenodo `10.5281/zenodo.22045660`, v1.0.2, derived from Figshare `10.6084/m9.figshare.30675641.v1`] and/or `DECOMPSTAT_REF_RC5_ZIP` [Zenodo `10.5281/zenodo.24034056`, v1.0.0] to local copies of the published archives.)*

---

## CLI Usage & Security Model

By default, `decompstat-mcp` runs over `stdio` in **strict read-only mode** restricted to explicitly configured `--workspace` directories (or `DECOMPSTAT_MCP_WORKSPACES`; required, no implicit CWD fallback), with a 256 MiB uncompressed/decompressed input guard:

```bash
# Read-only mode (recommended default)
decompstat-mcp --workspace /path/to/decomposition_tables --modules stats

# Optional: allow creating new deterministic reports (.csv/.json/.md) inside a dedicated output dir
# (existing files and active input files are never overwritten)
decompstat-mcp --workspace /path/to/data --allow-write --output-dir /path/to/reports --modules stats

# Optional: raise input-size cap for very large tables (in MiB)
decompstat-mcp --workspace /path/to/data --max-input-mb 512 --modules stats

# Optional: local loopback-only Streamable HTTP transport (non-loopback hosts are rejected)
decompstat-mcp --workspace /path/to/data --transport streamable-http --host 127.0.0.1 --port 8765
```

---

## Client Configuration

### Cherry Studio (Native Windows `stdio`)

Add a new **STDIO** MCP Server in **Settings → MCP Servers**:

- **Command:** `C:\path\to\decompstat-mcp\.venv\Scripts\decompstat-mcp.exe`
- **Arguments:**
  ```json
  [
    "--workspace",
    "C:\\path\\to\\your\\workspace",
    "--modules",
    "stats"
  ]
  ```

### Cherry Studio (Windows + WSL `stdio`)

- **Command:** `wsl.exe`
- **Arguments:**
  ```json
  [
    "--exec",
    "/path/to/decompstat-mcp/.venv/bin/decompstat-mcp",
    "--workspace",
    "/path/to/your/workspace",
    "--modules",
    "stats"
  ]
  ```

### Claude Code

```bash
claude mcp add decompstat -- /path/to/decompstat-mcp/.venv/bin/decompstat-mcp --workspace . --modules stats
```

### Cline (`cline_mcp_settings.json`)

```json
{
  "mcpServers": {
    "decompstat": {
      "command": "/path/to/decompstat-mcp/.venv/bin/decompstat-mcp",
      "args": ["--workspace", "/path/to/data", "--modules", "stats"],
      "disabled": false,
      "autoApprove": [
        "ds1_validate_dataset",
        "ds1_summarize_inventory",
        "ds1_rank_agreement",
        "ds1_block_bootstrap_series",
        "ds_verify_artifact_provenance"
      ]
    }
  }
}
```

### Claude Desktop / Cursor / Generic `stdio` MCP Client

Add to `claude_desktop_config.json` (or `.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "decompstat": {
      "command": "/path/to/decompstat-mcp/.venv/bin/decompstat-mcp",
      "args": [
        "--workspace",
        "/path/to/your/workspace",
        "--modules",
        "stats"
      ]
    }
  }
}
```

*(On native Windows, replace `command` with `"C:\\path\\to\\decompstat-mcp\\.venv\\Scripts\\decompstat-mcp.exe"` and use a Windows workspace path. All client examples above run in **strict read-only mode** by default.)*

---

## Quick Example (Synthetic AR(1))

A deterministic synthetic AR(1) dataset is bundled under `examples/synthetic_ar1/`:
- `examples/synthetic_ar1/energies.csv` (`720` rows, `60` paired frames × `6` residue pairs × `2` protocols `GB_IGB2` / `GB_IGB5`)
- `examples/synthetic_ar1/metadata.yaml`

Ask your MCP client:
> *"Validate `energies.csv` with `metadata.yaml`, summarize its groups, compute top-3 rank agreement between `GB_IGB2` and `GB_IGB5`, run a paired comparison (`GB_IGB5` minus `GB_IGB2`, `n_boot=500`, `seed=12345`), and check top-3 hotspot rank stability for `GB_IGB2`."*

For WT-vs-mutant scanning (equivalent to `decompstat.compare.mutant_scan`), invoke `ds1_paired_comparison` with `ref="state_id=WT"` and `target="state_id=MUT"` on paired snapshots.

---

## License & Citation

- **License:** MIT (`LICENSE`, `THIRD_PARTY_NOTICES.md`).
- **Changelog:** See `CHANGELOG.md`.
- **Citation:** See `CITATION.cff`. Please cite `decompstat-mcp`, `DecompStat v1.0.1` (`10.5281/zenodo.23954247`), and the DecompStat manuscript (`10.26434/chemrxiv.15007333/v2`).
