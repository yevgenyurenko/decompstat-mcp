"""Tier 1 tests: malformed inputs, non-finite rejection, statistical safeguards, path traversal, and read-only defaults."""

from __future__ import annotations

from pathlib import Path

import pandas as pd
import pytest
import yaml

from decompstat_mcp.core.errors import DecompStatMCPError, map_exception
from decompstat_mcp.core.sandbox import WorkspaceSandbox
from decompstat_mcp.server import create_server
from decompstat_mcp.stats.bindings import (
    run_block_bootstrap_series,
    run_generate_metadata_template,
    run_paired_comparison,
    run_rank_agreement,
    run_rank_stability,
    run_score_summary,
    run_summarize_inventory,
    run_validate_dataset,
    run_verify_artifact_provenance,
)


def test_readonly_default_blocks_writes(readonly_sandbox: WorkspaceSandbox, synthetic_workspace):
    _, csv_path, meta_path = synthetic_workspace
    with pytest.raises(DecompStatMCPError) as exc_info:
        run_summarize_inventory(
            readonly_sandbox,
            data_path=str(csv_path),
            metadata_path=str(meta_path),
            out_path="inventory.csv",
        )
    assert exc_info.value.code == "WRITE_DISABLED_READONLY_MODE"

    with pytest.raises(DecompStatMCPError) as exc_info2:
        run_generate_metadata_template(readonly_sandbox, format="yaml", out_path="template.yaml")
    assert exc_info2.value.code == "WRITE_DISABLED_READONLY_MODE"

    # In-memory template still works in read-only mode
    res = run_generate_metadata_template(readonly_sandbox, format="yaml")
    assert res.written_path is None
    assert "snapshots_shared_across_methods: false" in res.template_content


def test_path_traversal_and_symlink_escape_blocked(tmp_path: Path, synthetic_workspace):
    ws, _, _ = synthetic_workspace
    outside = tmp_path / "secret_outside.csv"
    outside.write_text("a,b\n1,2\n", encoding="utf-8")

    bad_paths = ["../secret_outside.csv", str(outside), "energies.csv\x00.txt"]
    symlink_escape = ws / "escape_link.csv"
    try:
        symlink_escape.symlink_to(outside)
        bad_paths.append(str(symlink_escape))
    except OSError:
        # Unprivileged Windows environments without SeCreateSymbolicLinkPrivilege cannot create
        # file symlinks (WinError 1314); Windows NTFS junctions are covered separately.
        pass

    env_file = ws / ".env"
    env_file.write_text("SECRET=123\n", encoding="utf-8")

    sandbox = WorkspaceSandbox.create([ws], allow_write=True)

    for bad in bad_paths:
        with pytest.raises(DecompStatMCPError) as exc:
            sandbox.resolve_read(bad)
        assert exc.value.code in {"PATH_OUTSIDE_WORKSPACE", "INVALID_PATH"}

    with pytest.raises(DecompStatMCPError) as exc_env:
        sandbox.resolve_read(str(env_file))
    assert exc_env.value.code == "SENSITIVE_PATH_BLOCKED"

    with pytest.raises(DecompStatMCPError) as exc_write:
        sandbox.resolve_write("../escape_out.csv")
    assert exc_write.value.code == "PATH_OUTSIDE_WORKSPACE"


def test_reserved_polar_module_rejected(readonly_sandbox: WorkspaceSandbox):
    with pytest.raises(DecompStatMCPError) as exc:
        create_server(readonly_sandbox, modules=("polar",))
    assert exc.value.code == "MODULE_RESERVED"


def test_malformed_tables_rejected(writable_sandbox: WorkspaceSandbox, synthetic_workspace):
    ws, csv_path, meta_path = synthetic_workspace
    df = pd.read_csv(csv_path)

    # 1. Missing required column
    bad_cols = ws / "bad_cols.csv"
    df.drop(columns=["energy_total"]).to_csv(bad_cols, index=False)
    with pytest.raises(Exception) as exc:
        run_validate_dataset(writable_sandbox, data_path=str(bad_cols), metadata_path=str(meta_path))
    assert map_exception(exc.value).code == "SCHEMA_VIOLATION"

    # 2. Non-finite energy (Inf & NaN)
    for bad_val in [float("nan"), float("inf"), float("-inf")]:
        bad_nf = ws / "bad_nf.csv"
        df_nf = df.copy()
        df_nf.loc[0, "energy_total"] = bad_val
        df_nf.to_csv(bad_nf, index=False)
        with pytest.raises(Exception) as exc:
            run_validate_dataset(writable_sandbox, data_path=str(bad_nf), metadata_path=str(meta_path))
        assert map_exception(exc.value).code == "SCHEMA_VIOLATION"

    # 3. Duplicate unique keys
    bad_dup = ws / "bad_dup.csv"
    pd.concat([df, df.iloc[[0]]], ignore_index=True).to_csv(bad_dup, index=False)
    with pytest.raises(Exception) as exc:
        run_validate_dataset(writable_sandbox, data_path=str(bad_dup), metadata_path=str(meta_path))
    assert map_exception(exc.value).code == "DUPLICATE_KEYS"

    # 4. Unit conflict (row kJ/mol vs metadata kcal/mol)
    bad_unit = ws / "bad_unit.csv"
    df_u = df.copy()
    df_u["energy_unit"] = "kJ/mol"
    df_u.to_csv(bad_unit, index=False)
    with pytest.raises(Exception) as exc:
        run_validate_dataset(writable_sandbox, data_path=str(bad_unit), metadata_path=str(meta_path))
    assert map_exception(exc.value).code == "UNIT_MISMATCH"

    # 5. Sentinel identifier ("nan")
    bad_sent = ws / "bad_sent.csv"
    df_s = df.copy()
    df_s.loc[0, "res_1"] = "null"
    df_s.to_csv(bad_sent, index=False)
    with pytest.raises(Exception) as exc:
        run_validate_dataset(writable_sandbox, data_path=str(bad_sent), metadata_path=str(meta_path))
    assert map_exception(exc.value).code == "SCHEMA_VIOLATION"


def test_statistical_safeguards_preserved(writable_sandbox: WorkspaceSandbox, synthetic_workspace):
    ws, csv_path, meta_path = synthetic_workspace
    df = pd.read_csv(csv_path)

    # 1. Missing snapshots_shared_across_methods=true rejected in paired comparison
    meta_false = ws / "meta_false.yaml"
    m = yaml.safe_load(meta_path.read_text(encoding="utf-8"))
    m["snapshots_shared_across_methods"] = False
    meta_false.write_text(yaml.safe_dump(m), encoding="utf-8")
    with pytest.raises(Exception) as exc:
        run_paired_comparison(
            writable_sandbox,
            data_path=str(csv_path),
            metadata_path=str(meta_false),
            ref="method_id=GB_IGB2",
            target="method_id=GB_IGB5",
            n_boot=20,
        )
    assert map_exception(exc.value).code == "SNAPSHOT_ASSERTION_REQUIRED"

    # 2. Multi-replica time series rejected
    multi_rep = ws / "multi_rep.csv"
    df_mr = df.copy()
    df_mr.loc[df_mr["frame_id"] > 30, "replica_id"] = "R2"
    df_mr.to_csv(multi_rep, index=False)
    with pytest.raises(Exception) as exc:
        run_rank_stability(
            writable_sandbox,
            data_path=str(multi_rep),
            metadata_path=str(meta_path),
            group="method_id=GB_IGB2",
            n_boot=20,
        )
    assert map_exception(exc.value).code == "MULTI_REPLICA_REJECTED"

    # 3. Non-rectangular grid rejected
    non_rect = ws / "non_rect.csv"
    df.iloc[1:].to_csv(non_rect, index=False)
    with pytest.raises(Exception) as exc:
        run_rank_stability(
            writable_sandbox,
            data_path=str(non_rect),
            metadata_path=str(meta_path),
            group="method_id=GB_IGB2",
            n_boot=20,
        )
    assert map_exception(exc.value).code == "NON_RECTANGULAR_GRID"

    # 4. Partial overlap rejected by default, permitted with explicit flag & warning
    partial = ws / "partial.csv"
    df_part = df[~((df["method_id"] == "GB_IGB5") & (df["sample_id"] == "F0060"))]
    df_part.to_csv(partial, index=False)
    with pytest.raises(Exception) as exc:
        run_paired_comparison(
            writable_sandbox,
            data_path=str(partial),
            metadata_path=str(meta_path),
            ref="method_id=GB_IGB2",
            target="method_id=GB_IGB5",
            n_boot=20,
        )
    assert map_exception(exc.value).code == "PARTIAL_OVERLAP_REJECTED"

    res_part = run_paired_comparison(
        writable_sandbox,
        data_path=str(partial),
        metadata_path=str(meta_path),
        ref="method_id=GB_IGB2",
        target="method_id=GB_IGB5",
        n_boot=20,
        allow_partial_overlap=True,
    )
    assert res_part.coverage.n_dropped_from_a == 6
    assert "partial_pair_key_overlap" in res_part.provenance.warnings

    # 5. Duplicate selector key rejected (v1.0.1 guard)
    with pytest.raises(Exception) as exc:
        run_rank_agreement(
            writable_sandbox,
            data_path=str(csv_path),
            metadata_path=str(meta_path),
            group_a="method_id=GB_IGB2,method_id=GB_IGB5",
            group_b="method_id=GB_IGB5",
        )
    assert map_exception(exc.value).code == "INVALID_PARAMETER"

    # 6. Non-finite values in series bootstrap & score_summary threshold rejected
    with pytest.raises(Exception) as exc:
        run_block_bootstrap_series(values=[1.0, float("nan"), 2.0], n_boot=20)
    assert map_exception(exc.value).code == "INVALID_PARAMETER"

    with pytest.raises(DecompStatMCPError) as exc2:
        run_block_bootstrap_series(values=[1.0, 2.0, 3.0], n_boot=1)
    assert exc2.value.code == "INVALID_PARAMETER"

    with pytest.raises(DecompStatMCPError) as exc3:
        run_score_summary(
            writable_sandbox,
            data_path=str(csv_path),
            metadata_path=str(meta_path),
            threshold=float("inf"),
        )
    assert exc3.value.code == "INVALID_PARAMETER"


def test_provenance_checksum_verification(readonly_sandbox: WorkspaceSandbox, synthetic_workspace):
    _, csv_path, _ = synthetic_workspace
    first = run_verify_artifact_provenance(readonly_sandbox, paths=[str(csv_path)])
    assert first.all_matched is None and first.n_verified == 0
    actual_sha = first.files[0].sha256

    ok = run_verify_artifact_provenance(
        readonly_sandbox,
        paths=[str(csv_path)],
        expected_sha256={"energies.csv": actual_sha},
    )
    assert ok.all_matched is True and ok.n_mismatched == 0

    bad = run_verify_artifact_provenance(
        readonly_sandbox,
        paths=[str(csv_path)],
        expected_sha256={"energies.csv": "0" * 64},
    )
    assert bad.all_matched is False and bad.n_mismatched == 1
