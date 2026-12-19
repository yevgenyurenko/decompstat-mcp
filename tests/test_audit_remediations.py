"""Focused regression tests for HTTP Host/Origin protection, pre-resolve UNC/device blocking,
coverage and low-n_boot warning parity, metadata hardening, non-vacuous provenance, and sdist hygiene."""

from __future__ import annotations

import gzip
import http.client
import json
import os
import socket
import subprocess
import sys
import time
import tomllib
from pathlib import Path
from unittest.mock import patch

import fastmcp
import numpy as np
import pandas as pd
import pytest
import yaml
from decompstat.compare import paired_comparison
from decompstat.io import read_dataset
from decompstat.ranking import rank_agreement, rank_stability
from decompstat.schema import SchemaError
from decompstat.uncertainty import block_bootstrap_mean
from fastmcp import Client

from decompstat_mcp.core.errors import DecompStatMCPError, map_exception
from decompstat_mcp.core.sandbox import WorkspaceSandbox
from decompstat_mcp.server import create_server, main, validate_fastmcp_http_version
from decompstat_mcp.stats.bindings import (
    run_block_bootstrap_series,
    run_paired_comparison,
    run_rank_agreement,
    run_rank_stability,
    run_validate_dataset,
    run_verify_artifact_provenance,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_tcp(port: int, proc: subprocess.Popen[str] | None = None, timeout: float = 45.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            _, err = proc.communicate(timeout=5)
            raise RuntimeError(f"HTTP server exited early (rc={proc.returncode}): {err}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return
        except OSError:
            time.sleep(0.1)
    raise TimeoutError(f"HTTP server did not bind 127.0.0.1:{port} within {timeout}s")


def _http_post_mcp(port: int, *, host_header: str, origin: str | None = None) -> tuple[int, str]:
    payload = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "http-security-test", "version": "1.0"},
            },
        }
    )
    headers = {
        "Host": host_header,
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    if origin is not None:
        headers["Origin"] = origin

    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        conn.putrequest("POST", "/mcp", skip_host=True, skip_accept_encoding=True)
        for k, v in headers.items():
            conn.putheader(k, v)
        conn.putheader("Content-Length", str(len(payload.encode("utf-8"))))
        conn.endheaders()
        conn.send(payload.encode("utf-8"))
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", errors="replace")
        return resp.status, body
    finally:
        conn.close()


def test_http_host_and_origin_validation(synthetic_workspace):
    """Verify Python >=3.11 / FastMCP >=4.2.9 metadata and live HTTP Host/Origin DNS-rebinding checks."""
    pyproj = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproj["project"]["requires-python"] == ">=3.11"
    deps = pyproj["project"]["dependencies"]
    assert "decompstat==1.0.1" in deps
    assert "fastmcp>=4.2.9,<5.0" in deps
    assert "pydantic>=2.12.0,<3.0" in deps

    req_txt = (REPO_ROOT / "requirements.txt").read_text(encoding="utf-8")
    assert "fastmcp>=4.2.9,<5.0" in req_txt
    assert "pydantic>=2.12.0,<3.0" in req_txt

    ws, _, _ = synthetic_workspace
    port = _free_loopback_port()
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "decompstat_mcp.server",
            "--workspace",
            str(ws),
            "--modules",
            "stats",
            "--transport",
            "streamable-http",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        _wait_tcp(port, proc=proc)
        # Foreign Host header must be rejected (421 Misdirected Request)
        status_host, _ = _http_post_mcp(port, host_header="evil.example")
        assert status_host == 421, f"Expected 421 for foreign Host, got {status_host}"

        # Foreign Origin header must be rejected (403 Forbidden)
        status_origin, _ = _http_post_mcp(
            port,
            host_header=f"127.0.0.1:{port}",
            origin="http://evil.example",
        )
        assert status_origin == 403, f"Expected 403 for foreign Origin, got {status_origin}"

        # Legitimate localhost client without Origin must succeed (200)
        status_ok, body_ok = _http_post_mcp(port, host_header=f"127.0.0.1:{port}")
        assert status_ok == 200, f"Expected 200 for legitimate localhost client, got {status_ok}: {body_ok}"
        assert "decompstat-mcp" in body_ok

        # Legitimate localhost client with matching localhost Origin must succeed (200)
        status_ok_orig, _ = _http_post_mcp(
            port,
            host_header=f"127.0.0.1:{port}",
            origin=f"http://127.0.0.1:{port}",
        )
        assert status_ok_orig == 200, f"Expected 200 for localhost Origin, got {status_ok_orig}"
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()


def test_unc_and_device_paths_rejected_before_resolve(synthetic_workspace):
    """Prove UNC shares, mixed-separator network paths, device namespaces, and DOS devices never reach resolve/realpath."""
    ws, _, _ = synthetic_workspace
    sb = WorkspaceSandbox.create([ws], allow_write=True)

    probes = [
        r"\\127.0.0.1\nonexistent_share\x.csv",
        r"\\invalid.invalid\share\x.csv",
        "//invalid.invalid/share/x.csv",
        r"/\invalid.invalid\share\x.csv",
        r"\/invalid.invalid/share/x.csv",
        r"\\invalid.invalid@SSL@443\DavWWWRoot\x.csv",
        r"\\?\UNC\invalid.invalid\share\x.csv",
        r"\\?\C:\Windows\win.ini",
        r"\\.\pipe\nonexistent_pipe",
        "CON",
        "CONIN$",
        "CONOUT$",
        "NUL.csv",
        "C:relative_drive.csv",
        "energies.csv:ads",
    ]

    resolve_calls: list[str] = []
    realpath_calls: list[str] = []
    orig_resolve = Path.resolve
    orig_realpath = os.path.realpath

    def spy_resolve(self: Path, strict: bool = False) -> Path:
        resolve_calls.append(str(self))
        return orig_resolve(self, strict=strict)

    def spy_realpath(path, *args, **kwargs):
        realpath_calls.append(str(path))
        return orig_realpath(path, *args, **kwargs)

    with patch.object(Path, "resolve", spy_resolve), patch("os.path.realpath", spy_realpath):
        for probe in probes:
            resolve_calls.clear()
            realpath_calls.clear()
            with pytest.raises(DecompStatMCPError) as ei_r:
                sb.resolve_read(probe)
            assert ei_r.value.code == "INVALID_PATH", f"Read probe {probe!r} got {ei_r.value.code}"
            assert not resolve_calls, f"Path.resolve() was called for read probe {probe!r}: {resolve_calls}"
            assert not realpath_calls, f"os.path.realpath() was called for read probe {probe!r}: {realpath_calls}"
            assert "invalid.invalid" not in ei_r.value.format_for_tool()

            with pytest.raises(DecompStatMCPError) as ei_w:
                sb.resolve_write(probe)
            assert ei_w.value.code == "INVALID_PATH", f"Write probe {probe!r} got {ei_w.value.code}"
            assert not resolve_calls, f"Path.resolve() was called for write probe {probe!r}: {resolve_calls}"
            assert not realpath_calls, f"os.path.realpath() was called for write probe {probe!r}: {realpath_calls}"


def test_rank_agreement_incomplete_coverage_warning_and_parity(tmp_path: Path):
    """Reproduce cutoff-filtered unequal coverage counterexample, verify warning parity and exact numerical parity."""
    ws = tmp_path / "cov_ws"
    ws.mkdir()

    rng = np.random.default_rng(7)
    n_frames = 100
    n_pairs = 8
    rows = []
    for p in range(n_pairs):
        res_1 = f"R:RES:{100 + p}"
        phi = float(rng.uniform(0.2, 0.95))
        eps = rng.normal(0.0, 0.4, size=n_frames)
        shared = np.empty(n_frames)
        shared[0] = eps[0] / np.sqrt(max(1e-12, 1 - phi**2))
        for t in range(1, n_frames):
            shared[t] = phi * shared[t - 1] + eps[t]
        base = float(rng.normal(-2.0, 2.0))
        for m_idx, method in enumerate(["A", "B"]):
            offset = float(rng.normal(0.0, 0.8)) + 0.15 * m_idx
            series = base + offset + shared + rng.normal(0.0, 0.15, size=n_frames)
            for t in range(n_frames):
                rows.append(
                    {
                        "sample_id": f"S{t + 1:05d}",
                        "system_id": "SYN",
                        "state_id": "BOUND",
                        "method_id": method,
                        "res_1": res_1,
                        "res_2": "L:LIG:1",
                        "energy_total": round(float(series[t]), 6),
                        "frame_id": t + 1,
                        "replica_id": "R1",
                        "time_ps": float(10 * t),
                        "energy_unit": "kcal/mol",
                        "component": "total",
                    }
                )
    df_full = pd.DataFrame(rows)
    mask_pair = (df_full["method_id"] == "A") & (df_full["res_1"] == "R:RES:100")
    thr = df_full.loc[mask_pair, "energy_total"].median()
    df_cov = df_full[~(mask_pair & (df_full["energy_total"] > thr))]

    csv_p = ws / "coverage_gap.csv"
    df_cov.to_csv(csv_p, index=False, lineterminator="\n")
    meta_p = ws / "coverage_gap.yaml"
    meta_p.write_text(
        yaml.safe_dump(
            {
                "schema_version": "0.1",
                "energy_unit": "kcal/mol",
                "sign_convention": "negative_is_stabilizing",
                "snapshots_shared_across_methods": False,
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )

    sb = WorkspaceSandbox.create([ws], allow_write=False)
    mcp_res = run_rank_agreement(
        sb,
        data_path="coverage_gap.csv",
        metadata_path="coverage_gap.yaml",
        group_a="method_id=A",
        group_b="method_id=B",
        top_k=3,
    )

    # Exact numerical parity with decompstat 1.0.1 API
    df_api, meta_api = read_dataset(csv_p, meta_p)
    api_res = rank_agreement(df_api, meta_api, "method_id=A", "method_id=B", top_k=3)
    assert mcp_res.n_common_pairs == int(api_res["n_common_pairs"])
    assert mcp_res.spearman_rho == float(api_res["spearman_rho"])
    assert mcp_res.spearman_pvalue == float(api_res["spearman_pvalue"])
    assert mcp_res.top_k_jaccard == float(api_res["top_k_jaccard"])

    # Backend CLI incomplete-coverage warning must be emitted
    cov_warnings = [w for w in mcp_res.provenance.warnings if w.startswith("incomplete_common_entity_coverage:")]
    assert len(cov_warnings) == 1
    assert "in group_a; 1 of 8 common entities have fewer than 100 contributing samples" in cov_warnings[0]

    # Existing universe_intersection_subset warning must also remain preserved when an entity is absent from one group
    df_both = df_cov[~((df_cov["method_id"] == "B") & (df_cov["res_1"] == "R:RES:107"))]
    csv_both = ws / "cov_and_subset.csv"
    df_both.to_csv(csv_both, index=False, lineterminator="\n")
    res_both = run_rank_agreement(
        sb,
        data_path="cov_and_subset.csv",
        metadata_path="coverage_gap.yaml",
        group_a="method_id=A",
        group_b="method_id=B",
        top_k=3,
    )
    assert any(w.startswith("universe_intersection_subset:") for w in res_both.provenance.warnings)
    assert any(w.startswith("incomplete_common_entity_coverage:") for w in res_both.provenance.warnings)


def test_low_n_boot_warning_and_exact_parity(readonly_sandbox: WorkspaceSandbox, synthetic_workspace):
    """Restore backend CLI low-n_boot (<1000) warning across all bootstrap tools without altering numbers."""
    ws, csv_p, meta_p = synthetic_workspace
    df_api, meta_api = read_dataset(csv_p, meta_p)

    # 1. Paired comparison
    pc_low = run_paired_comparison(
        readonly_sandbox,
        data_path="energies.csv",
        metadata_path="metadata.yaml",
        ref="method_id=GB_IGB2",
        target="method_id=GB_IGB5",
        n_boot=20,
        seed=42,
    )
    assert any(w.startswith("low_n_boot:") and "low n_boot=20" in w for w in pc_low.provenance.warnings)
    api_pc, _ = paired_comparison(df_api, meta_api, "method_id=GB_IGB2", "method_id=GB_IGB5", n_boot=20, seed=42)
    api_map = {(r["res_1"], r["res_2"]): r for _, r in api_pc.iterrows()}
    for row in pc_low.preview_rows:
        assert row.ci_low == float(api_map[(row.res_1, row.res_2)]["ci_low"])
        assert row.ci_high == float(api_map[(row.res_1, row.res_2)]["ci_high"])

    pc_ok = run_paired_comparison(
        readonly_sandbox,
        data_path="energies.csv",
        metadata_path="metadata.yaml",
        ref="method_id=GB_IGB2",
        target="method_id=GB_IGB5",
        n_boot=1000,
        seed=42,
    )
    assert not any(w.startswith("low_n_boot:") for w in pc_ok.provenance.warnings)

    # 2. Rank stability
    rs_low = run_rank_stability(
        readonly_sandbox,
        data_path="energies.csv",
        metadata_path="metadata.yaml",
        group="method_id=GB_IGB2",
        top_k=3,
        n_boot=20,
        seed=42,
    )
    assert any(w.startswith("low_n_boot:") and "low n_boot=20" in w for w in rs_low.provenance.warnings)
    api_rs = rank_stability(df_api, meta_api, "method_id=GB_IGB2", top_k=3, n_boot=20, seed=42)
    assert rs_low.preview_rows[0].top_k_probability == float(api_rs.iloc[0]["top_k_probability"])

    # 3. 1D block bootstrap series
    vals = [-1.0, -2.0, -1.5, -2.5, -1.8, -2.2, -1.4, -2.6, -1.9, -2.1]
    bb_low = run_block_bootstrap_series(values=vals, n_boot=20, seed=42)
    assert any(w.startswith("low_n_boot:") and "low n_boot=20" in w for w in bb_low.provenance.warnings)
    api_bb = block_bootstrap_mean(np.asarray(vals, dtype=float), n_boot=20, seed=42)
    assert bb_low.ci_low == float(api_bb.ci_low) and bb_low.ci_high == float(api_bb.ci_high)


def test_os_errors_and_parse_errors_never_leak_host_paths_or_source(tmp_path: Path):
    """Verify OS-level PermissionError/OSError and malformed YAML/JSON errors never leak host paths or source lines."""
    secret_dir = tmp_path / "very_private_workspace_dir"
    secret_dir.mkdir()
    sb = WorkspaceSandbox.create([secret_dir], allow_write=False)

    # Direct OSError mapping checks (platform-independent)
    pe = PermissionError(13, "Permission denied", str(secret_dir / "locked.csv"))
    mapped_pe = map_exception(pe)
    assert mapped_pe.code == "PERMISSION_DENIED"
    assert "very_private_workspace_dir" not in mapped_pe.format_for_tool()
    assert "locked.csv" in mapped_pe.format_for_tool()

    oe = OSError(5, "Input/output error", str(secret_dir / "corrupt.csv"))
    mapped_oe = map_exception(oe)
    assert mapped_oe.code == "IO_ERROR"
    assert "very_private_workspace_dir" not in mapped_oe.format_for_tool()

    # Duplicate YAML keys (top-level and nested) rejected
    dup_yaml = secret_dir / "dup.yaml"
    dup_yaml.write_text(
        "schema_version: '0.1'\nsnapshots_shared_across_methods: false\nsnapshots_shared_across_methods: true\n",
        encoding="utf-8",
    )
    with pytest.raises(DecompStatMCPError) as ei:
        sb.validate_metadata_file(dup_yaml)
    assert ei.value.code == "DUPLICATE_METADATA_KEY"

    nested_dup_yaml = secret_dir / "nested_dup.yaml"
    nested_dup_yaml.write_text(
        "schema_version: '0.1'\nprovenance:\n  seed: 1\n  seed: 2\n",
        encoding="utf-8",
    )
    with pytest.raises(DecompStatMCPError) as ei:
        sb.validate_metadata_file(nested_dup_yaml)
    assert ei.value.code == "DUPLICATE_METADATA_KEY"

    # Duplicate JSON keys rejected
    dup_json = secret_dir / "dup.json"
    dup_json.write_text(
        '{"schema_version": "0.1", "snapshots_shared_across_methods": false, "snapshots_shared_across_methods": true}',
        encoding="utf-8",
    )
    with pytest.raises(DecompStatMCPError) as ei:
        sb.validate_metadata_file(dup_json)
    assert ei.value.code == "DUPLICATE_METADATA_KEY"

    # Malformed YAML/JSON must NOT echo secret source content
    bad_yaml = secret_dir / "bad.yaml"
    bad_yaml.write_text("TOP_SECRET_YAML_VALUE_98765: [unclosed\n", encoding="utf-8")
    with pytest.raises(DecompStatMCPError) as ei:
        sb.validate_metadata_file(bad_yaml)
    assert "TOP_SECRET_YAML_VALUE_98765" not in ei.value.format_for_tool()
    assert "very_private_workspace_dir" not in ei.value.format_for_tool()

    bad_json = secret_dir / "bad.json"
    bad_json.write_text('{"TOP_SECRET_JSON_54321": ]}', encoding="utf-8")
    with pytest.raises(DecompStatMCPError) as ei:
        sb.validate_metadata_file(bad_json)
    assert "TOP_SECRET_JSON_54321" not in ei.value.format_for_tool()
    assert "very_private_workspace_dir" not in ei.value.format_for_tool()

    # Foreign YAML with unknown top-level keys must NOT echo foreign key names
    csv_ok = secret_dir / "ok.csv"
    csv_ok.write_text(
        "sample_id,system_id,state_id,method_id,res_1,res_2,energy_total\n"
        "F1,S,ST,M,R1,L1,-1.0\n",
        encoding="utf-8",
    )
    foreign_yaml = secret_dir / "foreign.yaml"
    foreign_yaml.write_text("SECRET_INTERNAL_SERVICE_KEY: value\n", encoding="utf-8")
    with pytest.raises(Exception) as ei_raw:
        run_validate_dataset(sb, data_path="ok.csv", metadata_path="foreign.yaml")
    mapped_foreign = map_exception(ei_raw.value)
    assert mapped_foreign.code == "SCHEMA_VIOLATION"
    assert "SECRET_INTERNAL_SERVICE_KEY" not in mapped_foreign.format_for_tool()

    # Real POSIX permission-denied test when running as non-root
    if sys.platform != "win32" and os.geteuid() != 0:
        locked_csv = secret_dir / "locked.csv"
        locked_csv.write_text("a,b\n1,2\n", encoding="utf-8")
        locked_gz = secret_dir / "locked.csv.gz"
        with gzip.open(locked_gz, "wb") as fh:
            fh.write(b"a,b\n1,2\n")
        locked_yaml = secret_dir / "locked.yaml"
        locked_yaml.write_text("schema_version: '0.1'\n", encoding="utf-8")
        for p in (locked_csv, locked_gz, locked_yaml):
            os.chmod(p, 0o000)
        try:
            for fn in (
                lambda: run_validate_dataset(sb, data_path="locked.csv"),
                lambda: run_validate_dataset(sb, data_path="locked.csv.gz"),
                lambda: run_validate_dataset(sb, data_path="ok.csv", metadata_path="locked.yaml"),
                lambda: run_verify_artifact_provenance(sb, paths=["locked.csv"]),
            ):
                with pytest.raises(Exception) as ei_perm:
                    fn()
                err_txt = map_exception(ei_perm.value).format_for_tool()
                assert "very_private_workspace_dir" not in err_txt, f"Host path leaked: {err_txt}"
                assert str(tmp_path) not in err_txt, f"Temp root leaked: {err_txt}"
        finally:
            for p in (locked_csv, locked_gz, locked_yaml):
                os.chmod(p, 0o600)


def test_explicit_workspace_required(monkeypatch, capsys):
    """Require explicit --workspace or DECOMPSTAT_MCP_WORKSPACES (no implicit CWD fallback)."""
    with pytest.raises(DecompStatMCPError) as ei:
        WorkspaceSandbox.create(None)
    assert ei.value.code == "WORKSPACE_REQUIRED"

    with pytest.raises(DecompStatMCPError) as ei2:
        WorkspaceSandbox.create([])
    assert ei2.value.code == "WORKSPACE_REQUIRED"

    monkeypatch.delenv("DECOMPSTAT_MCP_WORKSPACES", raising=False)
    rc = main(["--modules", "stats"])
    err = capsys.readouterr().err
    assert rc == 2
    assert "WORKSPACE_REQUIRED" in err


def test_verify_artifact_provenance_non_vacuous(readonly_sandbox: WorkspaceSandbox, synthetic_workspace):
    """Ensure all_matched is None when no expected hashes were provided, True on match, False on mismatch."""
    res_unverified = run_verify_artifact_provenance(readonly_sandbox, paths=["energies.csv"], expected_sha256=None)
    assert res_unverified.all_matched is None
    assert res_unverified.n_checked == 1
    assert res_unverified.n_verified == 0
    assert res_unverified.n_mismatched == 0

    res_empty_exp = run_verify_artifact_provenance(readonly_sandbox, paths=["energies.csv"], expected_sha256={})
    assert res_empty_exp.all_matched is None
    assert res_empty_exp.n_verified == 0

    digest = res_unverified.files[0].sha256
    res_ok = run_verify_artifact_provenance(
        readonly_sandbox,
        paths=["energies.csv"],
        expected_sha256={"energies.csv": digest},
    )
    assert res_ok.all_matched is True
    assert res_ok.n_verified == 1
    assert res_ok.n_mismatched == 0

    res_bad = run_verify_artifact_provenance(
        readonly_sandbox,
        paths=["energies.csv"],
        expected_sha256={"energies.csv": "0" * 64},
    )
    assert res_bad.all_matched is False
    assert res_bad.n_verified == 1
    assert res_bad.n_mismatched == 1


@pytest.mark.asyncio
async def test_ai_facing_caveats_and_output_schema_descriptions(readonly_sandbox: WorkspaceSandbox):
    """Verify tool docstrings, output schema descriptions, and conventions resource state key scientific caveats."""
    server = create_server(readonly_sandbox, modules=("stats",))
    async with Client(server) as client:
        tools = {t.name: t for t in await client.list_tools()}
        pc_doc = (tools["ds1_paired_comparison"].description or "").lower()
        assert "nominal" in pc_doc
        assert "not reordered" in pc_doc
        assert "multiple-testing" in pc_doc

        ra_doc = (tools["ds1_rank_agreement"].description or "").lower()
        assert "spearman_pvalue" in ra_doc and "independent" in ra_doc

        # Verify output_schema carries key field descriptions
        pc_schema = tools["ds1_paired_comparison"].output_schema
        assert pc_schema is not None
        assert "description" in pc_schema["properties"]["n_ci_excludes_zero"]
        ra_schema = tools["ds1_rank_agreement"].output_schema
        assert ra_schema is not None
        assert "description" in ra_schema["properties"]["spearman_pvalue"]
        vp_schema = tools["ds_verify_artifact_provenance"].output_schema
        assert vp_schema is not None
        assert "n_verified" in vp_schema["properties"]

        conv_raw = await client.read_resource("decompstat://conventions/units-and-signs")
        conv = json.loads(conv_raw[0].text)
        assert "multiplicity_and_pvalues" in conv
        assert "nominal" in conv["uncertainty_estimator"].lower()


def test_citation_cff_and_manifest_in_hygiene():
    """Verify CITATION.cff uses valid CFF 1.2.0 'data' reference type, exact titles, and complete MANIFEST.in."""
    cff_text = (REPO_ROOT / "CITATION.cff").read_text(encoding="utf-8")
    assert "Verified live via ORCID" not in cff_text
    cff = yaml.safe_load(cff_text)
    ref_types = [r["type"] for r in cff["references"]]
    assert "dataset" not in ref_types
    assert ref_types.count("data") == 2
    dois = {r.get("doi") for r in cff["references"]}
    assert {
        "10.5281/zenodo.23954247",
        "10.5281/zenodo.24034056",
        "10.5281/zenodo.22045660",
        "10.26434/chemrxiv.15007333/v2",
    }.issubset(dois)
    rc5_ref = next(r for r in cff["references"] if r.get("doi") == "10.5281/zenodo.24034056")
    assert "finite-record ranking comparisons" in rc5_ref["title"]

    manifest_txt = (REPO_ROOT / "MANIFEST.in").read_text(encoding="utf-8")
    for req_entry in ("CITATION.cff", "CHANGELOG.md", "SECURITY.md", "tests", "examples"):
        assert req_entry in manifest_txt


def test_tagged_yaml_and_backend_yaml_errors_sanitized(tmp_path: Path):
    """Ensure explicit YAML tags and backend SchemaError YAML/JSON exceptions never leak raw content, secrets, or paths."""
    ws = tmp_path / "secret_yaml_ws"
    ws.mkdir()
    sb = WorkspaceSandbox.create([ws], allow_write=False)

    csv_ok = ws / "ok.csv"
    csv_ok.write_text(
        "sample_id,system_id,state_id,method_id,res_1,res_2,energy_total\n"
        "F1,S,ST,M,R1,L1,-1.0\n",
        encoding="utf-8",
    )

    # 1. Explicit custom tag (!vault) and !!binary tag rejected pre-parse without leaking secret values
    tagged_cases = [
        ("vault.yaml", "api_token: !vault TOP_SECRET_TOKEN_abc123\n", "TOP_SECRET_TOKEN_abc123"),
        ("binary.yaml", "db_password: !!binary NOT-BASE64-SECRET-PW!\n", "NOT-BASE64-SECRET-PW!"),
    ]
    for fname, body, secret in tagged_cases:
        p = ws / fname
        p.write_text(body, encoding="utf-8")
        with pytest.raises(DecompStatMCPError) as ei:
            run_validate_dataset(sb, data_path="ok.csv", metadata_path=fname)
        assert ei.value.code == "UNSAFE_YAML_TAG"
        msg = ei.value.format_for_tool()
        assert secret not in msg
        assert "secret_yaml_ws" not in msg

    # 2. Direct defense-in-depth test: even if backend raises SchemaError("Invalid YAML metadata: ..."), sanitize fully
    backend_exc = SchemaError(
        'Invalid YAML metadata: could not determine a constructor for the tag \'!vault\'\n'
        '  in "/private/host/dir/meta.yaml", line 2, column 12:\n'
        '    api_token: !vault TOP_SECRET_TOKEN_abc123\n'
        '               ^'
    )
    mapped = map_exception(backend_exc)
    assert mapped.code == "SCHEMA_VIOLATION"
    formatted = mapped.format_for_tool()
    assert "TOP_SECRET_TOKEN_abc123" not in formatted
    assert "/private/host/dir" not in formatted
    assert "!vault" not in formatted

    backend_json_exc = SchemaError(
        'Invalid JSON metadata: Expecting value: line 1 column 15 (char 14) {"secret": "RAW_JSON_SECRET"}'
    )
    mapped_json = map_exception(backend_json_exc)
    assert mapped_json.code == "SCHEMA_VIOLATION"
    assert "RAW_JSON_SECRET" not in mapped_json.format_for_tool()


def test_http_runtime_fastmcp_version_guard(synthetic_workspace, monkeypatch, capsys):
    """Reject streamable-http startup at runtime whenever fastmcp < 4.2.9 (including --no-deps downgrades)."""
    for unsafe_ver in ("4.2.8", "4.1.8", "4.0.0", "3.9.9", "4.2.9rc1", "4.2.9.dev0", "", "unknown"):
        with pytest.raises(DecompStatMCPError) as ei:
            validate_fastmcp_http_version(unsafe_ver)
        assert ei.value.code == "UNSAFE_HTTP_FASTMCP_VERSION"

    for safe_ver in ("4.2.9", "4.2.10", "4.3.0", "4.99.0", "5.0.0"):
        validate_fastmcp_http_version(safe_ver)

    ws, _, _ = synthetic_workspace
    monkeypatch.setattr(fastmcp, "__version__", "4.2.8")
    rc = main(["--workspace", str(ws), "--transport", "streamable-http", "--host", "127.0.0.1"])
    err = capsys.readouterr().err
    assert rc == 2
    assert "UNSAFE_HTTP_FASTMCP_VERSION" in err

