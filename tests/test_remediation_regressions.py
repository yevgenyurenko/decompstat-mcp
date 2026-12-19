"""Focused regression tests covering all remediated audit findings (F-01 through F-15)."""

from __future__ import annotations

import bz2
import concurrent.futures
import gzip
import json
import lzma
import subprocess
import sys
import zipfile
from pathlib import Path

import pandas as pd
import pytest
import yaml
from decompstat.compare import mutant_scan, paired_comparison
from decompstat.io import read_dataset
from decompstat.ranking import rank_agreement, rank_stability
from fastmcp import Client

from decompstat_mcp import __version__ as MCP_VERSION
from decompstat_mcp.core.errors import DecompStatMCPError
from decompstat_mcp.core.sandbox import WorkspaceSandbox
from decompstat_mcp.server import create_server, main, validate_http_bind_host
from decompstat_mcp.stats.bindings import (
    run_generate_metadata_template,
    run_paired_comparison,
    run_rank_agreement,
    run_rank_stability,
    run_score_summary,
    run_summarize_inventory,
    run_validate_dataset,
    run_verify_artifact_provenance,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_f02_f14_packaging_and_portable_requirements():
    """Verify PEP 639 setuptools>=77.0.3, [project.urls], CITATION.cff, and portable requirements."""
    import tomllib

    pyproj = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    requires = pyproj["build-system"]["requires"]
    assert any("setuptools>=77.0.3" in r for r in requires), requires
    assert "urls" in pyproj["project"] and "Repository" in pyproj["project"]["urls"]

    req_rt = (REPO_ROOT / "requirements.txt").read_text(encoding="utf-8")
    for forbidden in ("caio==", "aiofile==", "pytest", "ruff", "build"):
        assert forbidden not in req_rt, f"Unexpected non-portable/dev entry in requirements.txt: {forbidden}"
    assert "decompstat @" in req_rt and "#sha256=" in req_rt

    req_dev = (REPO_ROOT / "requirements-dev.txt").read_text(encoding="utf-8")
    assert "-r requirements.txt" in req_dev
    assert "pytest" in req_dev

    cff = yaml.safe_load((REPO_ROOT / "CITATION.cff").read_text(encoding="utf-8"))
    assert cff.get("repository-code")
    assert cff["authors"][0]["orcid"] == "https://orcid.org/0009-0003-9252-4791"


def test_f03_f09_no_silent_overwrite_collision_and_no_orphan_dir(writable_sandbox: WorkspaceSandbox, synthetic_workspace):
    """Prevent silent overwrites, input/output collisions, and orphan dirs on invalid suffix."""
    ws, csv_path, meta_path = synthetic_workspace
    orig_bytes = csv_path.read_bytes()

    # 1. Input/output collision refused unconditionally
    with pytest.raises(DecompStatMCPError) as exc_col:
        run_summarize_inventory(
            writable_sandbox,
            data_path=str(csv_path),
            metadata_path=str(meta_path),
            out_path=str(csv_path),
        )
    assert exc_col.value.code == "OUTPUT_COLLIDES_WITH_INPUT"
    assert csv_path.read_bytes() == orig_bytes

    # 2. First write succeeds; second write to same path refuses to overwrite
    out_csv = ws / "inv.csv"
    res1 = run_summarize_inventory(
        writable_sandbox,
        data_path=str(csv_path),
        metadata_path=str(meta_path),
        out_path=str(out_csv),
    )
    assert out_csv.is_file()
    first_bytes = out_csv.read_bytes()
    assert res1.out_path == "inv.csv"

    with pytest.raises(DecompStatMCPError) as exc_exists:
        run_summarize_inventory(
            writable_sandbox,
            data_path=str(csv_path),
            metadata_path=str(meta_path),
            out_path=str(out_csv),
        )
    assert exc_exists.value.code == "OUTPUT_FILE_EXISTS"
    assert out_csv.read_bytes() == first_bytes

    # 3. Template write also refuses overwrite
    tpl = ws / "meta_tpl.yaml"
    run_generate_metadata_template(writable_sandbox, format="yaml", out_path=str(tpl))
    with pytest.raises(DecompStatMCPError) as exc_tpl:
        run_generate_metadata_template(writable_sandbox, format="yaml", out_path=str(tpl))
    assert exc_tpl.value.code == "OUTPUT_FILE_EXISTS"

    # 4. Invalid output suffix fails BEFORE creating parent directory (F-09)
    orphan_dir = ws / "orphan_subdir"
    with pytest.raises(DecompStatMCPError) as exc_ext:
        run_summarize_inventory(
            writable_sandbox,
            data_path=str(csv_path),
            metadata_path=str(meta_path),
            out_path="orphan_subdir/report.txt",
        )
    assert exc_ext.value.code == "INVALID_PARAMETER"
    assert not orphan_dir.exists()


def test_f04_input_size_and_gzip_bomb_safeguards(synthetic_workspace):
    """Verify configurable uncompressed and bounded gzip-decompression caps."""
    ws, csv_path, meta_path = synthetic_workspace

    # 1. Uncompressed file exceeding configured cap is rejected before pandas ingestion
    tiny_sb = WorkspaceSandbox.create([ws], allow_write=False, max_input_bytes=1024)
    with pytest.raises(DecompStatMCPError) as exc_big:
        run_validate_dataset(tiny_sb, data_path=str(csv_path), metadata_path=str(meta_path))
    assert exc_big.value.code == "INPUT_TOO_LARGE"

    # 2. High-ratio .csv.gz (tiny compressed file, large decompressed stream) rejected by streaming cap
    gz_path = ws / "bomb_test.csv.gz"
    raw_lines = ["sample_id,system_id,state_id,method_id,res_1,res_2,energy_total,energy_unit,component"]
    for i in range(4000):
        raw_lines.append(f"F{i:04d},SYS,ST,M1,R:ASP:1,L:LIG:1,-1.5,kcal/mol,total")
    raw_payload = ("\n".join(raw_lines) + "\n").encode("utf-8")
    with gzip.open(gz_path, "wb") as gz:
        gz.write(raw_payload)

    assert gz_path.stat().st_size < 40_000
    assert len(raw_payload) > 150_000

    # Cap between compressed size (40 KB) and uncompressed size (150+ KB) catches gzip expansion!
    gz_sb = WorkspaceSandbox.create([ws], allow_write=False, max_input_bytes=80_000)
    with pytest.raises(DecompStatMCPError) as exc_gz:
        run_validate_dataset(gz_sb, data_path=str(gz_path))
    assert exc_gz.value.code == "DECOMPRESSED_INPUT_TOO_LARGE"

    # 3. Same .csv.gz succeeds cleanly when cap accommodates legitimate decompressed size
    ok_sb = WorkspaceSandbox.create([ws], allow_write=False, max_input_bytes=1_000_000)
    res = run_validate_dataset(ok_sb, data_path=str(gz_path))
    assert res.valid is True
    assert res.n_rows == 4000


@pytest.mark.asyncio
async def test_f05_f06_server_version_and_mode_dependent_annotations(synthetic_workspace):
    """Verify serverInfo.version and dynamic mode-dependent ToolAnnotations."""
    ws, _, _ = synthetic_workspace

    # Read-only server: all 9 tools advertise read_only_hint=True, destructive_hint=False, idempotent_hint=True
    ro_server = create_server(WorkspaceSandbox.create([ws], allow_write=False), modules=("stats",))
    assert ro_server.version == MCP_VERSION
    async with Client(ro_server) as client:
        tools = await client.list_tools()
        for tool in tools:
            ann = tool.annotations
            assert ann is not None
            assert ann.read_only_hint is True, f"{tool.name} should be read_only_hint=True in read-only mode"
            assert ann.destructive_hint is False
            assert ann.idempotent_hint is True

    # Write-enabled server: optional-write tools advertise read_only_hint=False, destructive_hint=False, idempotent_hint=False
    optional_write_names = {
        "ds1_summarize_inventory",
        "ds1_paired_comparison",
        "ds1_rank_stability",
        "ds1_score_summary",
        "ds1_generate_metadata_template",
    }
    rw_server = create_server(WorkspaceSandbox.create([ws], allow_write=True), modules=("stats",))
    async with Client(rw_server) as client:
        for tool in await client.list_tools():
            ann = tool.annotations
            assert ann is not None
            assert ann.destructive_hint is False
            if tool.name in optional_write_names:
                assert ann.read_only_hint is False
                assert ann.idempotent_hint is False
            else:
                assert ann.read_only_hint is True
                assert ann.idempotent_hint is True


def test_f07_loopback_http_output_dir_and_no_host_path_leak(tmp_path: Path, synthetic_workspace, capsys):
    """Verify loopback-only HTTP validation, --output-dir isolation, and sanitized PATH_OUTSIDE_WORKSPACE hints."""
    ws, csv_path, meta_path = synthetic_workspace

    for ok_host in ("127.0.0.1", "::1", "localhost"):
        assert validate_http_bind_host(ok_host) == ok_host

    for bad_host in ("0.0.0.0", "192.168.1.10", "example.com", "::"):
        with pytest.raises(DecompStatMCPError) as exc:
            validate_http_bind_host(bad_host)
        assert exc.value.code == "UNSAFE_HTTP_BIND"

    rc = main(["--workspace", str(ws), "--transport", "streamable-http", "--host", "0.0.0.0"])
    captured = capsys.readouterr()
    assert rc == 2
    assert "UNSAFE_HTTP_BIND" in captured.err

    # Dedicated --output-dir allows writing inside out_dir while rejecting writes into ws
    out_dir = tmp_path / "reports_only"
    out_dir.mkdir()
    sb = WorkspaceSandbox.create([ws], allow_write=True, output_dirs=[out_dir])
    with pytest.raises(DecompStatMCPError) as exc_w:
        run_summarize_inventory(sb, data_path=str(csv_path), metadata_path=str(meta_path), out_path="../workspace/denied.csv")
    assert exc_w.value.code == "PATH_OUTSIDE_WORKSPACE"
    assert str(ws) not in exc_w.value.format_for_tool()
    assert str(out_dir) not in exc_w.value.format_for_tool()

    ok_res = run_summarize_inventory(sb, data_path=str(csv_path), metadata_path=str(meta_path), out_path=str(out_dir / "inv.csv"))
    assert ok_res.out_path == "output/inv.csv"
    assert (out_dir / "inv.csv").is_file()

    # Read outside workspace does not leak host path
    with pytest.raises(DecompStatMCPError) as exc_r:
        sb.resolve_read("../outside.csv")
    assert exc_r.value.code == "PATH_OUTSIDE_WORKSPACE"
    assert str(ws) not in exc_r.value.format_for_tool()


def test_f08_extended_sensitive_files_and_ads_blocked(synthetic_workspace):
    """Verify extended credential/key blocklist and NTFS Alternate Data Stream rejection."""
    ws, _, _ = synthetic_workspace
    sb = WorkspaceSandbox.create([ws], allow_write=True)

    for fname in (".env.local", ".env.production", "credentials.json", "client_secret_abc.json", "cert.pem", "priv.key"):
        p = ws / fname
        p.write_text("SECRET=1\n", encoding="utf-8")
        with pytest.raises(DecompStatMCPError) as exc:
            sb.resolve_read(str(p))
        assert exc.value.code == "SENSITIVE_PATH_BLOCKED", fname

    git_dir = ws / ".git"
    git_dir.mkdir()
    git_cfg = git_dir / "config"
    git_cfg.write_text("[core]\n", encoding="utf-8")
    with pytest.raises(DecompStatMCPError) as exc_git:
        sb.resolve_read(str(git_cfg))
    assert exc_git.value.code == "SENSITIVE_PATH_BLOCKED"

    # Windows NTFS ADS colon rejected on all platforms
    with pytest.raises(DecompStatMCPError) as exc_ads:
        sb.resolve_write("energies.csv:hidden_stream")
    assert exc_ads.value.code == "INVALID_PATH"


def test_f10_replica_pooling_and_non_monotonic_order_safeguards(writable_sandbox: WorkspaceSandbox, synthetic_workspace):
    """Verify explicit replica-pooling opt-in and non-monotonic time-order warnings without altering estimators."""
    ws, csv_path, meta_path = synthetic_workspace
    df = pd.read_csv(csv_path)

    # 1. Multi-replica rank_agreement rejected by default, allowed explicitly with provenance warning & exact parity
    mr_csv = ws / "multi_replica.csv"
    df_mr = df.copy()
    df_mr.loc[df_mr["frame_id"] > 30, "replica_id"] = "R2"
    df_mr.to_csv(mr_csv, index=False)

    with pytest.raises(DecompStatMCPError) as exc_mr:
        run_rank_agreement(
            writable_sandbox,
            data_path=str(mr_csv),
            metadata_path=str(meta_path),
            group_a="method_id=GB_IGB2",
            group_b="method_id=GB_IGB5",
            top_k=3,
        )
    assert exc_mr.value.code == "AMBIGUOUS_MULTI_REPLICA_RANKING"

    df_mr_read, meta_mr = read_dataset(mr_csv, meta_path)
    api_ra = rank_agreement(df_mr_read, meta_mr, "method_id=GB_IGB2", "method_id=GB_IGB5", top_k=3)
    mcp_ra = run_rank_agreement(
        writable_sandbox,
        data_path=str(mr_csv),
        metadata_path=str(meta_path),
        group_a="method_id=GB_IGB2",
        group_b="method_id=GB_IGB5",
        top_k=3,
        allow_replica_pooling=True,
    )
    assert mcp_ra.spearman_rho == pytest.approx(api_ra["spearman_rho"], abs=0.0)
    assert mcp_ra.top_k_jaccard == pytest.approx(api_ra["top_k_jaccard"], abs=0.0)
    assert any("replica_pooling_enabled" in w for w in mcp_ra.provenance.warnings)

    # 2. Non-monotonic frame_id/time_ps emits warnings while preserving exact 0.0 parity with decompstat==1.0.1
    shuf_csv = ws / "shuffled.csv"
    df_shuf = df.sample(frac=1.0, random_state=42).reset_index(drop=True)
    df_shuf.to_csv(shuf_csv, index=False)

    df_s_read, meta_s = read_dataset(shuf_csv, meta_path)
    api_cmp, _ = paired_comparison(df_s_read, meta_s, "method_id=GB_IGB2", "method_id=GB_IGB5", n_boot=100, seed=7)
    mcp_cmp = run_paired_comparison(
        writable_sandbox,
        data_path=str(shuf_csv),
        metadata_path=str(meta_path),
        ref="method_id=GB_IGB2",
        target="method_id=GB_IGB5",
        n_boot=100,
        seed=7,
        sort_by="key_asc",
    )
    assert any("non_monotonic_frame_id_order" in w for w in mcp_cmp.provenance.warnings)
    assert any("non_monotonic_time_ps_order" in w for w in mcp_cmp.provenance.warnings)
    for row_m, (_, row_a) in zip(mcp_cmp.preview_rows, api_cmp.iterrows(), strict=True):
        assert row_m.g == pytest.approx(float(row_a["g"]), abs=0.0)
        assert row_m.mean_diff_target_minus_ref == pytest.approx(float(row_a["mean_diff_target_minus_ref"]), abs=0.0)

    api_rs = rank_stability(df_s_read, meta_s, "method_id=GB_IGB2", top_k=3, n_boot=100, seed=7)
    mcp_rs = run_rank_stability(
        writable_sandbox,
        data_path=str(shuf_csv),
        metadata_path=str(meta_path),
        group="method_id=GB_IGB2",
        top_k=3,
        n_boot=100,
        seed=7,
    )
    assert any("non_monotonic_frame_id_order" in w for w in mcp_rs.provenance.warnings)
    assert mcp_rs.g == pytest.approx(float(api_rs.iloc[0]["g"]), abs=0.0)


def test_f13_f15_concurrency_empty_score_mutant_scan_and_live_stdio_constant_rank(
    readonly_sandbox: WorkspaceSandbox,
    synthetic_workspace,
):
    """Verify concurrency determinism, empty score warning, mutant_scan parity, and live stdio constant-rank hygiene."""
    ws, csv_path, meta_path = synthetic_workspace

    # 1. 16-thread deterministic concurrency
    def _worker(_i: int) -> tuple[float, float]:
        res = run_paired_comparison(
            readonly_sandbox,
            data_path=str(csv_path),
            metadata_path=str(meta_path),
            ref="method_id=GB_IGB2",
            target="method_id=GB_IGB5",
            n_boot=100,
            seed=12345,
            sort_by="key_asc",
        )
        return (res.preview_rows[0].mean_diff_target_minus_ref, res.preview_rows[0].ci_low)

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        outputs = list(pool.map(_worker, range(16)))
    assert len(set(outputs)) == 1

    # 2. Empty score summary warning
    sc_empty = run_score_summary(
        readonly_sandbox,
        data_path=str(csv_path),
        metadata_path=str(meta_path),
        group="method_id=GB_IGB2",
        min_samples=9999,
    )
    assert sc_empty.n_entities == 0
    assert any("produced no rows" in w for w in sc_empty.provenance.warnings)

    # 3. mutant_scan exact API equivalence via ds1_paired_comparison
    df = pd.read_csv(csv_path)
    df_mut = df.copy()
    df_mut.loc[df_mut["method_id"] == "GB_IGB2", "state_id"] = "WT"
    df_mut.loc[df_mut["method_id"] == "GB_IGB5", "state_id"] = "MUT"
    df_mut["method_id"] = "GB_COMMON"
    mut_csv = ws / "mutant_scan.csv"
    df_mut.to_csv(mut_csv, index=False)

    df_m, meta_m = read_dataset(mut_csv, meta_path)
    api_mut, _ = mutant_scan(df_m, meta_m, method_id="GB_COMMON", wt_state="WT", mutant_state="MUT", n_boot=100, seed=55)
    mcp_mut = run_paired_comparison(
        readonly_sandbox,
        data_path=str(mut_csv),
        metadata_path=str(meta_path),
        ref="state_id=WT",
        target="state_id=MUT",
        n_boot=100,
        seed=55,
        sort_by="key_asc",
    )
    for row_m, (_, row_a) in zip(mcp_mut.preview_rows, api_mut.iterrows(), strict=True):
        assert row_m.mean_diff_target_minus_ref == pytest.approx(float(row_a["mean_diff_target_minus_ref"]), abs=0.0)
        assert row_m.ci_low == pytest.approx(float(row_a["ci_low"]), abs=0.0)
        assert row_m.ci_high == pytest.approx(float(row_a["ci_high"]), abs=0.0)

    # 4. Live stdio: serverInfo.version == MCP_VERSION + ConstantInputWarning isolated to stderr
    const_rows = []
    for s in ("S1", "S2", "S3"):
        for r in ("ASP1", "GLU2", "LYS3"):
            const_rows.append(
                {
                    "system_id": "SYS",
                    "state_id": "WT",
                    "method_id": "M1",
                    "sample_id": s,
                    "res_1": "LIG",
                    "res_2": r,
                    "component": "total",
                    "energy_total": -1.0,
                    "energy_unit": "kcal/mol",
                }
            )
            const_rows.append(
                {
                    "system_id": "SYS",
                    "state_id": "WT",
                    "method_id": "M2",
                    "sample_id": s,
                    "res_1": "LIG",
                    "res_2": r,
                    "component": "total",
                    "energy_total": -2.0 if r == "ASP1" else -1.0,
                    "energy_unit": "kcal/mol",
                }
            )
    pd.DataFrame(const_rows).to_csv(ws / "const_rank.csv", index=False)

    proc = subprocess.Popen(
        [sys.executable, "-m", "decompstat_mcp.server", "--workspace", str(ws), "--modules", "stats"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
    try:
        proc.stdin.write(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {},
                        "clientInfo": {"name": "pytest-f05", "version": "1.0"},
                    },
                }
            )
            + "\n"
        )
        proc.stdin.flush()
        init_res = json.loads(proc.stdout.readline())
        assert init_res["result"]["serverInfo"]["version"] == MCP_VERSION

        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}) + "\n")
        proc.stdin.write(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "ds1_rank_agreement",
                        "arguments": {
                            "data_path": "const_rank.csv",
                            "group_a": "method_id=M1",
                            "group_b": "method_id=M2",
                            "top_k": 2,
                        },
                    },
                }
            )
            + "\n"
        )
        proc.stdin.flush()
        ra_res = json.loads(proc.stdout.readline())
        assert ra_res["result"]["isError"] is False
        sc = ra_res["result"]["structuredContent"]
        assert sc["spearman_rho"] is None
        assert "spearman_rho_undefined_constant_ranks" in sc["provenance"]["warnings"]
    finally:
        proc.stdin.close()
        stderr_out = proc.stderr.read()
        proc.wait(timeout=15)
    assert proc.returncode == 0
    assert "ConstantInputWarning" in stderr_out


@pytest.mark.skipif(sys.platform != "win32", reason="Windows NTFS junction sandbox test")
def test_windows_ntfs_junction_escape_blocked(tmp_path: Path):
    """Verify real Windows NTFS directory junctions (mklink /J) cannot escape WorkspaceSandbox."""
    ws = tmp_path / "ws"
    outside = tmp_path / "outside"
    ws.mkdir()
    outside.mkdir()
    (outside / "secret.csv").write_text("a,b\n1,2\n", encoding="utf-8")
    junc = ws / "junc_escape"
    cp = subprocess.run(["cmd", "/c", "mklink", "/J", str(junc), str(outside)], capture_output=True, text=True)
    assert cp.returncode == 0, cp.stderr
    try:
        sb = WorkspaceSandbox.create([ws], allow_write=True)
        with pytest.raises(DecompStatMCPError) as exc_r:
            sb.resolve_read(r"junc_escape\secret.csv")
        assert exc_r.value.code == "PATH_OUTSIDE_WORKSPACE"

        with pytest.raises(DecompStatMCPError) as exc_w:
            sb.resolve_write(r"junc_escape\out.csv")
        assert exc_w.value.code == "PATH_OUTSIDE_WORKSPACE"
    finally:
        subprocess.run(["cmd", "/c", "rmdir", str(junc)], capture_output=True)


def test_p2d01_dataset_format_boundaries_metadata_and_yaml_aliases(synthetic_workspace):
    """Verify strict .csv/.csv.gz allowlist, exact byte boundaries, metadata caps, and YAML alias rejection."""
    ws, csv_path, meta_path = synthetic_workspace
    raw_bytes = csv_path.read_bytes()

    # 1. Reject non-gzip pandas-inferred compression formats BEFORE pandas ingestion
    bz2_p = ws / "alt.csv.bz2"
    with bz2.open(bz2_p, "wb") as fh:
        fh.write(raw_bytes)
    xz_p = ws / "alt.csv.xz"
    with lzma.open(xz_p, "wb") as fh:
        fh.write(raw_bytes)
    zip_p = ws / "alt.csv.zip"
    with zipfile.ZipFile(zip_p, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("alt.csv", raw_bytes)
    zst_p = ws / "alt.csv.zst"
    zst_p.write_bytes(b"fake-zst")
    tsv_gz = ws / "alt.tsv.gz"
    with gzip.open(tsv_gz, "wb") as fh:
        fh.write(raw_bytes)
    txt_p = ws / "alt.txt"
    txt_p.write_bytes(raw_bytes)

    sb_default = WorkspaceSandbox.create([ws], allow_write=False)
    for bad_data in (bz2_p, xz_p, zip_p, zst_p, tsv_gz, txt_p):
        with pytest.raises(DecompStatMCPError) as exc:
            run_validate_dataset(sb_default, data_path=bad_data.name)
        assert exc.value.code == "UNSUPPORTED_DATA_FORMAT", bad_data.name

    # 2. Exact uncompressed byte boundary: == limit PASSES, limit - 1 FAILS
    exact_csv_sb = WorkspaceSandbox.create([ws], allow_write=False, max_input_bytes=len(raw_bytes))
    assert run_validate_dataset(exact_csv_sb, data_path="energies.csv", metadata_path="metadata.yaml").valid is True

    under_csv_sb = WorkspaceSandbox.create([ws], allow_write=False, max_input_bytes=len(raw_bytes) - 1)
    with pytest.raises(DecompStatMCPError) as exc_csv:
        run_validate_dataset(under_csv_sb, data_path="energies.csv", metadata_path="metadata.yaml")
    assert exc_csv.value.code == "INPUT_TOO_LARGE"

    # 3. Exact gzip decompressed AND compressed byte boundaries
    gz_p = ws / "exact.csv.gz"
    with gzip.open(gz_p, "wb") as fh:
        fh.write(raw_bytes)
    gz_comp_len = gz_p.stat().st_size
    assert gz_comp_len < len(raw_bytes)

    exact_gz_sb = WorkspaceSandbox.create([ws], allow_write=False, max_input_bytes=len(raw_bytes))
    assert run_validate_dataset(exact_gz_sb, data_path="exact.csv.gz", metadata_path="metadata.yaml").valid is True

    under_gz_decomp_sb = WorkspaceSandbox.create([ws], allow_write=False, max_input_bytes=len(raw_bytes) - 1)
    with pytest.raises(DecompStatMCPError) as exc_gz_d:
        run_validate_dataset(under_gz_decomp_sb, data_path="exact.csv.gz", metadata_path="metadata.yaml")
    assert exc_gz_d.value.code == "DECOMPRESSED_INPUT_TOO_LARGE"

    under_gz_comp_sb = WorkspaceSandbox.create([ws], allow_write=False, max_input_bytes=gz_comp_len - 1)
    with pytest.raises(DecompStatMCPError) as exc_gz_c:
        run_validate_dataset(under_gz_comp_sb, data_path="exact.csv.gz", metadata_path="metadata.yaml")
    assert exc_gz_c.value.code == "INPUT_TOO_LARGE"

    # 4. Metadata format allowlist, exact size boundary, and YAML anchor/alias bomb rejection
    bad_meta_ext = ws / "meta.yaml.gz"
    with gzip.open(bad_meta_ext, "wb") as fh:
        fh.write(meta_path.read_bytes())
    with pytest.raises(DecompStatMCPError) as exc_mfmt:
        run_validate_dataset(sb_default, data_path="energies.csv", metadata_path="meta.yaml.gz")
    assert exc_mfmt.value.code == "UNSUPPORTED_METADATA_FORMAT"

    meta_bytes = meta_path.stat().st_size
    exact_meta_sb = WorkspaceSandbox.create([ws], allow_write=False, max_metadata_bytes=meta_bytes)
    assert run_validate_dataset(exact_meta_sb, data_path="energies.csv", metadata_path="metadata.yaml").valid is True

    under_meta_sb = WorkspaceSandbox.create([ws], allow_write=False, max_metadata_bytes=meta_bytes - 1)
    with pytest.raises(DecompStatMCPError) as exc_msz:
        run_validate_dataset(under_meta_sb, data_path="energies.csv", metadata_path="metadata.yaml")
    assert exc_msz.value.code == "METADATA_TOO_LARGE"

    # YAML billion-laughs alias bomb nested inside allowed 'provenance' field rejected BEFORE expansion
    alias_meta = ws / "alias_bomb.yaml"
    alias_meta.write_text(
        "schema_version: '0.1'\n"
        "energy_unit: kcal/mol\n"
        "sign_convention: negative_is_stabilizing\n"
        "snapshots_shared_across_methods: false\n"
        "provenance:\n"
        "  a: &a ['x','x','x','x','x','x','x','x','x','x']\n"
        "  b: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a,*a]\n"
        "  c: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b,*b]\n"
        "  d: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c,*c]\n",
        encoding="utf-8",
    )
    with pytest.raises(DecompStatMCPError) as exc_alias:
        run_validate_dataset(sb_default, data_path="energies.csv", metadata_path="alias_bomb.yaml")
    assert exc_alias.value.code == "UNSAFE_YAML_ALIAS"


def test_p2d02_mixed_missing_and_explicit_replica_id_fails_closed(readonly_sandbox: WorkspaceSandbox, synthetic_workspace):
    """Fail closed when replica_id mixes explicit labels with NaN/blank rows in ds1_rank_agreement."""
    ws, csv_path, meta_path = synthetic_workspace
    df = pd.read_csv(csv_path)

    for missing_val, fname in [(float("nan"), "mixed_nan_rep.csv"), ("", "mixed_blank_rep.csv")]:
        df_mix = df.copy()
        df_mix.loc[df_mix["frame_id"] > 30, "replica_id"] = missing_val
        p = ws / fname
        df_mix.to_csv(p, index=False)

        with pytest.raises(DecompStatMCPError) as exc:
            run_rank_agreement(
                readonly_sandbox,
                data_path=fname,
                metadata_path="metadata.yaml",
                group_a="method_id=GB_IGB2",
                group_b="method_id=GB_IGB5",
                top_k=3,
            )
        assert exc.value.code == "AMBIGUOUS_MULTI_REPLICA_RANKING"
        assert "mixed missing and explicit" in exc.value.message

        # Explicit opt-in still succeeds with 0.0 numerical parity and explicit warnings
        df_r, meta_r = read_dataset(p, meta_path)
        api_ra = rank_agreement(df_r, meta_r, "method_id=GB_IGB2", "method_id=GB_IGB5", top_k=3)
        mcp_ra = run_rank_agreement(
            readonly_sandbox,
            data_path=fname,
            metadata_path="metadata.yaml",
            group_a="method_id=GB_IGB2",
            group_b="method_id=GB_IGB5",
            top_k=3,
            allow_replica_pooling=True,
        )
        assert mcp_ra.spearman_rho == pytest.approx(api_ra["spearman_rho"], abs=0.0)
        assert "mixed_missing_and_explicit_replica_id_pooled" in mcp_ra.provenance.warnings
        assert any("replica_pooling_enabled" in w for w in mcp_ra.provenance.warnings)


def test_p2d03_duplicate_frame_id_and_time_ps_warnings(readonly_sandbox: WorkspaceSandbox, synthetic_workspace):
    """Detect and report duplicate frame_id and time_ps values without altering decompstat estimators."""
    ws, csv_path, meta_path = synthetic_workspace
    df = pd.read_csv(csv_path)

    # Normal unique monotonic dataset emits zero duplicate/non_monotonic warnings
    ok_rs = run_rank_stability(
        readonly_sandbox,
        data_path="energies.csv",
        metadata_path="metadata.yaml",
        group="method_id=GB_IGB2",
        n_boot=50,
        seed=7,
    )
    assert not any("duplicate_" in w or "non_monotonic_" in w for w in ok_rs.provenance.warnings)

    # Constant/duplicate frame_id and time_ps emits explicit duplicate warnings with exact 0.0 parity
    df_dup = df.copy()
    df_dup["frame_id"] = 1
    df_dup["time_ps"] = 0.0
    dup_p = ws / "dup_indices.csv"
    df_dup.to_csv(dup_p, index=False)

    df_r, meta_r = read_dataset(dup_p, meta_path)
    api_rs = rank_stability(df_r, meta_r, "method_id=GB_IGB2", top_k=3, n_boot=50, seed=7)
    mcp_rs = run_rank_stability(
        readonly_sandbox,
        data_path="dup_indices.csv",
        metadata_path="metadata.yaml",
        group="method_id=GB_IGB2",
        top_k=3,
        n_boot=50,
        seed=7,
    )
    assert any("duplicate_frame_id_values" in w for w in mcp_rs.provenance.warnings)
    assert any("duplicate_time_ps_values" in w for w in mcp_rs.provenance.warnings)
    assert mcp_rs.g == pytest.approx(float(api_rs.iloc[0]["g"]), abs=0.0)

    api_cmp, _ = paired_comparison(df_r, meta_r, "method_id=GB_IGB2", "method_id=GB_IGB5", n_boot=50, seed=7)
    mcp_cmp = run_paired_comparison(
        readonly_sandbox,
        data_path="dup_indices.csv",
        metadata_path="metadata.yaml",
        ref="method_id=GB_IGB2",
        target="method_id=GB_IGB5",
        n_boot=50,
        seed=7,
        sort_by="key_asc",
    )
    assert any("duplicate_frame_id_values (ref)" in w for w in mcp_cmp.provenance.warnings)
    assert any("duplicate_time_ps_values (target)" in w for w in mcp_cmp.provenance.warnings)
    assert mcp_cmp.preview_rows[0].g == pytest.approx(float(api_cmp.iloc[0]["g"]), abs=0.0)


def test_p2d04_no_absolute_host_paths_in_provenance_or_errors(writable_sandbox: WorkspaceSandbox, synthetic_workspace):
    """Ensure neither normal provenance responses nor error responses expose absolute host workspace paths."""
    ws, csv_path, meta_path = synthetic_workspace
    ws_str = str(ws.resolve())

    results = [
        run_validate_dataset(writable_sandbox, data_path=str(csv_path), metadata_path=str(meta_path)),
        run_summarize_inventory(writable_sandbox, data_path=str(csv_path), metadata_path=str(meta_path), out_path="sub/inv.csv"),
        run_paired_comparison(
            writable_sandbox,
            data_path=str(csv_path),
            metadata_path=str(meta_path),
            ref="method_id=GB_IGB2",
            target="method_id=GB_IGB5",
            n_boot=20,
            out_path="cmp.csv",
        ),
        run_rank_stability(
            writable_sandbox,
            data_path=str(csv_path),
            metadata_path=str(meta_path),
            group="method_id=GB_IGB2",
            n_boot=20,
            out_path="rs.csv",
        ),
        run_score_summary(
            writable_sandbox,
            data_path=str(csv_path),
            metadata_path=str(meta_path),
            group="method_id=GB_IGB2",
            out_path="sc.csv",
        ),
        run_generate_metadata_template(writable_sandbox, format="yaml", out_path="tpl.yaml"),
        run_verify_artifact_provenance(writable_sandbox, paths=[str(csv_path)]),
    ]
    for model in results:
        dumped = model.model_dump_json()
        assert ws_str not in dumped, f"Absolute host path leaked in {type(model).__name__}: {dumped}"

    assert results[0].provenance.parameters["data_path"] == "energies.csv"
    assert results[1].out_path == "sub/inv.csv"
    assert "sub/inv.csv" in results[1].provenance.output_files_sha256
    assert results[6].files[0].path == "energies.csv"

    # Error paths also sanitize absolute paths
    for fn, kwargs in [
        (writable_sandbox.resolve_read, {"raw_path": str(ws / "missing.csv")}),
        (writable_sandbox.resolve_write, {"raw_path": str(ws / "cmp.csv")}),
        (writable_sandbox.resolve_write, {"raw_path": str(csv_path), "forbid_paths": (csv_path,)}),
    ]:
        with pytest.raises(DecompStatMCPError) as exc:
            fn(**kwargs)
        assert ws_str not in exc.value.format_for_tool()


def test_p2d05_consistent_version_metadata_and_repro_docs():
    """Verify consistent PEP 440 version across pyproject.toml, __init__.py, and CITATION.cff + pip freeze docs."""
    import tomllib

    pyproj = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    cff = yaml.safe_load((REPO_ROOT / "CITATION.cff").read_text(encoding="utf-8"))
    assert pyproj["project"]["version"] == MCP_VERSION == cff["version"]

    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "pip freeze" in readme


def test_p2d06_extended_sensitive_names_and_windows_reserved_devices(synthetic_workspace):
    """Verify extended credential filename protections and cross-platform Windows reserved device rejection."""
    ws, _, _ = synthetic_workspace
    sb = WorkspaceSandbox.create([ws], allow_write=True)

    for sens_name in (
        ".envrc",
        ".htpasswd",
        "service_account.json",
        "gcp_service_account_key.json",
        "oauth_token.json",
        "secrets.yaml",
        "secrets.json",
        "id_rsa.pub",
        "id_ed25519.pub",
    ):
        p = ws / sens_name
        p.write_text("SECRET=1\n", encoding="utf-8")
        with pytest.raises(DecompStatMCPError) as exc:
            sb.resolve_read(sens_name)
        assert exc.value.code == "SENSITIVE_PATH_BLOCKED", sens_name

    for reserved in ("CON", "PRN", "AUX", "NUL", "CON.csv", "nul.yaml", "COM1.csv", "LPT9.json", "sub/aux.csv"):
        with pytest.raises(DecompStatMCPError) as exc_r:
            sb.resolve_write(reserved)
        assert exc_r.value.code == "INVALID_PATH", reserved

