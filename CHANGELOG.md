# Changelog

All notable changes to `decompstat-mcp` are documented in this file.

## [0.1.1] — 2026-12-19

First publication-ready stats-only release (`stats` module wrapping unmodified `decompstat==1.0.1`; `polar` module reserved; zero GPL-3.0 components):

- **HTTP DNS-rebinding & runtime requirements:** Raised minimum requirements to Python `>=3.11`, `fastmcp>=4.2.9,<5.0` (with an explicit runtime startup guard rejecting `fastmcp < 4.2.9` for `streamable-http` even under `--no-deps` installs), `pydantic>=2.12.0,<3.0`, and pinned `decompstat==1.0.1`; added automated live HTTP `Host`/`Origin` and runtime version-guard regression tests.
- **Pre-resolution Windows UNC & device-path blocking:** Rejected UNC shares (`\\host\share`, `//host/share`, mixed separators), extended/device namespaces (`\\?\`, `\\.\`), and reserved device names before any `Path.resolve()` or filesystem/network I/O.
- **Backend CLI warning parity & scientific caveats:** Restored `decompstat` v1.0.1 CLI incomplete common-entity snapshot-coverage warnings in `ds1_rank_agreement` and low-`n_boot` (`< 1000`) warnings across bootstrap tools (with zero numerical changes); clarified nominal CI coverage, lack of multiplicity control, Spearman p-value independence assumptions, and chronological input order across tool docstrings, output field descriptions, and MCP resources.
- **Metadata, error & workspace hardening:** Rejected duplicate YAML/JSON metadata keys (`DUPLICATE_METADATA_KEY`) and explicit YAML tags (`UNSAFE_YAML_TAG`); sanitized OS-level (`PermissionError`/`OSError`), YAML/JSON parse, and backend YAML constructor errors so host paths, secrets, and source-line excerpts are never disclosed; required explicit `--workspace` or `DECOMPSTAT_MCP_WORKSPACES` (removed implicit CWD fallback); prevented vacuous `all_matched: true` in `ds_verify_artifact_provenance` (`all_matched: null` when `n_verified == 0`).
- **Complete sdist, citation schema & CI:** Added `MANIFEST.in` so the source distribution includes `tests/conftest.py`, `examples/`, docs, and `requirements*.txt` and passes `pytest` directly; fixed `CITATION.cff` (`type: data`, full titles, Diclofenac–COX2 archive DOI `10.5281/zenodo.22045660`) and added isolated `cffconvert --validate` and sdist test steps to `.github/workflows/ci.yml` (Ubuntu/Windows/macOS × Python `3.11`–`3.13`).

## [0.1.1rc2] (`v0.1.1-rc.2`) — 2026-12-19

Targeted final hardening following independent verification of `v0.1.1-rc.1`:

- **Dataset & metadata ingestion hardening:** Restricted dataset inputs strictly to `.csv` and `.csv.gz`, rejecting other pandas-inferred compression formats (`.bz2`, `.xz`, `.zip`, `.zst`, etc.) before `pandas.read_csv()` (`UNSUPPORTED_DATA_FORMAT`); enforced exact raw and decompressed byte boundaries, 1 MiB `.yaml`/`.yml`/`.json` metadata cap (`METADATA_TOO_LARGE`), and streaming YAML anchor/alias rejection (`UNSAFE_YAML_ALIAS`).
- **Replica & temporal-index safeguards:** Failed closed on mixed missing and explicit `replica_id` rows in `ds1_rank_agreement` (`AMBIGUOUS_MULTI_REPLICA_RANKING`, with explicit opt-in pooling disclosure); added duplicate `frame_id`/`time_ps` detection warnings (`duplicate_frame_id_values`, `duplicate_time_ps_values`) in `ds1_paired_comparison` and `ds1_rank_stability` without modifying `decompstat==1.0.1` estimators.
- **Workspace-relative provenance & sanitized errors:** Replaced absolute host paths in normal provenance envelopes, `out_path`, `written_path`, and `ArtifactCheckRow.path` with workspace-relative POSIX paths (`WorkspaceSandbox.display_path`), and sanitized absolute input references in error responses.
- **Consistent metadata & reproducible environment guidance:** Unified PEP 440 version (`0.1.1rc2`) across `pyproject.toml`, `__init__.py`, and `CITATION.cff`, and documented `pip freeze > environment.lock.txt` for archival scientific reproducibility.
- **Extended filename & Windows device protection:** Blocked `.envrc`, `.htpasswd`, `*service_account*.json`, `*oauth*token*.json`, `secrets.{yaml,yml,json}`, `id_*pub`, and Windows reserved DOS device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`).

## [0.1.1rc1] (`v0.1.1-rc.1`) — 2026-12-19

Pre-release hardening and remediation candidate based on independent release-readiness auditing of `v0.1.0`.

### Security & Sandbox Hardening
- **Non-overwriting exclusive file writes:** Prevented silent overwrites and active input/output path collisions in `--allow-write` mode (`OUTPUT_COLLIDES_WITH_INPUT`, `OUTPUT_FILE_EXISTS`) using atomic `O_CREAT | O_EXCL` creation; validated report suffixes prior to parent directory creation.
- **Bounded ingestion & gzip-bomb safeguards:** Added configurable uncompressed and streaming `.gz` decompressed input caps (`--max-input-mb` / `DECOMPSTAT_MCP_MAX_INPUT_MB`, default 256 MiB → `INPUT_TOO_LARGE` / `DECOMPRESSED_INPUT_TOO_LARGE`).
- **Loopback-only Streamable HTTP & sanitized errors:** Restricted `--transport streamable-http` strictly to loopback addresses (`127.0.0.1`, `::1`, `localhost`), rejecting unsafe non-loopback binds (`UNSAFE_HTTP_BIND`), and removed absolute host workspace root paths from `PATH_OUTSIDE_WORKSPACE` error hints.
- **Extended sensitive-path blocklist:** Added `.env.*`, `credentials.json`, `client_secret*.json`, `.git`, key/certificate extensions (`.pem`, `.key`, `.p12`, `.pfx`, `.kdbx`), and NTFS Alternate Data Stream (`:`) rejection.

### Scientific Safeguards & MCP Protocol
- **Explicit replica-pooling & temporal-order safeguards:** `ds1_rank_agreement` now rejects ambiguous multi-replica selections by default (`AMBIGUOUS_MULTI_REPLICA_RANKING`) unless `allow_replica_pooling=true` is explicitly passed (with provenance warning); `ds1_paired_comparison` and `ds1_rank_stability` emit explicit provenance warnings on non-monotonic `frame_id`/`time_ps` ordering without modifying `decompstat==1.0.1` estimators.
- **Protocol & annotation accuracy:** Fixed `serverInfo.version` on `initialize` to report `decompstat-mcp` version (`0.1.1rc1`) instead of the FastMCP framework version; made `ToolAnnotations` mode-dependent (`readOnlyHint=True` in read-only mode; `destructiveHint=False`, `idempotentHint=False` in `--allow-write` mode).
- **Clarified tool documentation:** Explicitly documented `negative_is_stabilizing` sign conventions, `target - ref` interpretation, preview vs. `out_path` sort ordering, and `mutant_scan` equivalence via `ds1_paired_comparison`.

### Packaging, Hygiene & Tests
- **Forensic & fixture hygiene:** Replaced host-specific paths in `tests/conftest.py` with optional environment variables (`DECOMPSTAT_REF_DICLO_DIR`, `DECOMPSTAT_REF_RC5_ZIP`); expanded `tests/test_forensic_hygiene.py` to scan the entire repository with non-identifying generic patterns; removed internal development-phase labels.
- **Cross-platform packaging:** Raised PEP 639 build requirement to `setuptools>=77.0.3`; replaced platform-specific `requirements.lock` with portable `requirements.txt` and `requirements-dev.txt`; added `[project.urls]` (`pyproject.toml`), `repository-code` (`CITATION.cff`), and native Windows configuration docs (`README.md`).
- **Regression test coverage:** Added focused regression tests for every remediated finding (overwrite prevention, gzip-bomb limits, loopback HTTP validation, `--output-dir` isolation, replica pooling, non-monotonic ordering, concurrency, live `stdio` version & `ConstantInputWarning` isolation, and Windows NTFS junction blocking).

## [0.1.0] — 2026-12-19

Initial private implementation of the DecompStat-1 (`stats`) MCP server wrapping unmodified `decompstat==1.0.1`.
