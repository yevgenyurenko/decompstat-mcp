"""Tier 2 regression tests against deterministic synthetic and optional published public DecompStat datasets."""

from __future__ import annotations

import shutil
from pathlib import Path

import pandas as pd
import pytest
from conftest import get_optional_diclo_root
from decompstat.io import read_dataset
from decompstat.ranking import rank_agreement

from decompstat_mcp.core.sandbox import WorkspaceSandbox
from decompstat_mcp.stats.bindings import (
    run_paired_comparison,
    run_rank_agreement,
    run_rank_stability,
    run_summarize_inventory,
    run_validate_dataset,
)


def test_synthetic_ar1_pinned_regression(readonly_sandbox: WorkspaceSandbox, synthetic_workspace):
    """Self-contained CI regression test pinning exact deterministic statistics."""
    _, csv_path, meta_path = synthetic_workspace
    val = run_validate_dataset(
        readonly_sandbox,
        data_path=str(csv_path),
        metadata_path=str(meta_path),
        require_snapshot_assertion=True,
    )
    assert val.valid is True
    assert val.n_rows == 720
    assert val.n_samples == 60
    assert val.groups_count == 2

    ra = run_rank_agreement(
        readonly_sandbox,
        data_path=str(csv_path),
        metadata_path=str(meta_path),
        group_a="method_id=GB_IGB2",
        group_b="method_id=GB_IGB5",
        top_k=3,
    )
    assert ra.n_common_pairs == 6
    assert ra.top_k_jaccard == pytest.approx(1.0, abs=1e-12)
    assert ra.spearman_rho is not None and ra.spearman_rho > 0.7

    cmp_res = run_paired_comparison(
        readonly_sandbox,
        data_path=str(csv_path),
        metadata_path=str(meta_path),
        ref="method_id=GB_IGB2",
        target="method_id=GB_IGB5",
        n_boot=300,
        seed=12345,
        sort_by="key_asc",
    )
    assert cmp_res.n_pairs_compared == 6
    assert cmp_res.coverage.n_common_keys == 360
    assert cmp_res.n_ci_excludes_zero >= 3


def test_public_diclofenac_cox2_regression(tmp_path: Path):
    """Regression against published DecompStat Diclofenac-COX2 canonical inputs & outputs."""
    diclo_root = get_optional_diclo_root()
    if diclo_root is None:
        pytest.skip("Set DECOMPSTAT_REF_DICLO_DIR to run optional published Diclofenac-COX2 regression")

    ws = tmp_path / "diclo_ws"
    ws.mkdir()
    src_csv = diclo_root / "canonical_inputs" / "diclofenac_cox2" / "diclo_protein27_decompstat_canonical.csv"
    src_meta = diclo_root / "metadata" / "diclofenac_cox2" / "diclo_decompstat_metadata.yaml"
    ref_agree = diclo_root / "decompstat_outputs_diclofenac_cox2" / "diclo_rank_agreement.csv"
    ref_cmp = diclo_root / "decompstat_outputs_diclofenac_cox2" / "compare_gb5_vs_gb2.csv"

    csv_copy = ws / src_csv.name
    meta_copy = ws / src_meta.name
    shutil.copy2(src_csv, csv_copy)
    shutil.copy2(src_meta, meta_copy)

    sandbox = WorkspaceSandbox.create([ws], allow_write=False)

    # Verify exact rank agreement against archived published diclo_rank_agreement.csv
    ref_df = pd.read_csv(ref_agree).set_index("comparison")
    pairs = [
        ("gb2_vs_pb_top10", "method_id=gb_igb2_pbc_corrected", "method_id=pb_pbc_corrected_mpi4", 10),
        ("gb5_vs_gb2_top10", "method_id=gb_igb5_pbc_corrected", "method_id=gb_igb2_pbc_corrected", 10),
        ("gb5_vs_pb_top5", "method_id=gb_igb5_pbc_corrected", "method_id=pb_pbc_corrected_mpi4", 5),
    ]
    for label, ga, gb, k in pairs:
        res = run_rank_agreement(sandbox, data_path=str(csv_copy), metadata_path=str(meta_copy), group_a=ga, group_b=gb, top_k=k)
        assert res.n_common_pairs == int(ref_df.loc[label, "n_common_pairs"])
        assert res.spearman_rho == pytest.approx(float(ref_df.loc[label, "spearman_rho"]), abs=1e-12)
        assert res.top_k_jaccard == pytest.approx(float(ref_df.loc[label, "top_k_jaccard"]), abs=1e-12)

    # Verify paired comparison (compare_gb5_vs_gb2.csv uses ref=gb_igb5, target=gb_igb2)
    ref_cmp_df = pd.read_csv(ref_cmp)
    cmp_res = run_paired_comparison(
        sandbox,
        data_path=str(csv_copy),
        metadata_path=str(meta_copy),
        ref="method_id=gb_igb5_pbc_corrected",
        target="method_id=gb_igb2_pbc_corrected",
        n_boot=1000,
        seed=12345,
        max_preview_rows=50,
        sort_by="key_asc",
    )
    assert cmp_res.n_pairs_compared == len(ref_cmp_df) == 27
    for mcp_row, (_, ref_row) in zip(cmp_res.preview_rows, ref_cmp_df.iterrows(), strict=True):
        assert mcp_row.res_1 == ref_row["res_1"]
        assert mcp_row.mean_ref == pytest.approx(float(ref_row["mean_ref"]), abs=1e-12)
        assert mcp_row.mean_target == pytest.approx(float(ref_row["mean_target"]), abs=1e-12)
        assert mcp_row.mean_diff_target_minus_ref == pytest.approx(float(ref_row["mean_diff_target_minus_ref"]), abs=1e-12)
        assert mcp_row.g == pytest.approx(float(ref_row["g"]), abs=1e-12)
        assert mcp_row.block_length == int(ref_row["block_length"])

    # Also smoke-check rank stability on published Diclofenac-COX2 GB5
    rs = run_rank_stability(
        sandbox,
        data_path=str(csv_copy),
        metadata_path=str(meta_copy),
        group="method_id=gb_igb5_pbc_corrected",
        top_k=5,
        n_boot=100,
        seed=12345,
    )
    assert rs.n_entities == 27
    assert rs.preview_rows[0].point_rank == 1


def test_public_rc5_zenodo_braf_regression(rc5_braf_workspace):
    """Regression against published Zenodo RC5 (10.5281/zenodo.24034056) BRAF_RUN1.csv.gz."""
    if rc5_braf_workspace is None:
        pytest.skip("Set DECOMPSTAT_REF_RC5_ZIP to run optional published RC5 BRAF regression")
    ws, braf_gz, braf_meta = rc5_braf_workspace
    sandbox = WorkspaceSandbox.create([ws], allow_write=False)

    val = run_validate_dataset(
        sandbox,
        data_path=str(braf_gz),
        metadata_path=str(braf_meta),
        require_snapshot_assertion=True,
    )
    assert val.valid is True
    assert val.n_rows == 412_500  # 5 protocols x 300 frames x 275 residues
    assert val.n_samples == 300
    assert val.groups_count == 5

    inv = run_summarize_inventory(sandbox, data_path=str(braf_gz), metadata_path=str(braf_meta))
    assert {r.method_id for r in inv.rows} == {
        "GB2_MBONDI2",
        "GB5_MBONDI2",
        "GB8_MBONDI3",
        "GB8_MBONDI2_CONTROL",
        "PB_MBONDI2_RADIOPT0",
    }

    # Exact parity with direct decompstat v1.0.1 API on 412,500-row published table
    df, meta = read_dataset(braf_gz, braf_meta)
    api_ra = rank_agreement(df, meta, "method_id=GB2_MBONDI2", "method_id=GB5_MBONDI2", top_k=20)
    mcp_ra = run_rank_agreement(
        sandbox,
        data_path=str(braf_gz),
        metadata_path=str(braf_meta),
        group_a="method_id=GB2_MBONDI2",
        group_b="method_id=GB5_MBONDI2",
        top_k=20,
    )
    assert mcp_ra.n_common_pairs == api_ra["n_common_pairs"] == 275
    assert mcp_ra.spearman_rho == pytest.approx(api_ra["spearman_rho"], abs=0.0)
    assert mcp_ra.top_k_jaccard == pytest.approx(api_ra["top_k_jaccard"], abs=0.0)
