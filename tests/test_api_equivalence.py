"""Tier 3 tests: exact numerical equivalence between MCP bindings and direct decompstat v1.0.1 Python API."""

from __future__ import annotations

import numpy as np
import pytest
from decompstat.compare import paired_comparison
from decompstat.io import read_dataset
from decompstat.ranking import rank_agreement, rank_stability
from decompstat.score import score_summary
from decompstat.uncertainty import block_bootstrap_mean, naive_sem
from decompstat.validate import summarize_inventory

from decompstat_mcp.core.sandbox import WorkspaceSandbox
from decompstat_mcp.stats.bindings import (
    run_block_bootstrap_series,
    run_paired_comparison,
    run_rank_agreement,
    run_rank_stability,
    run_score_summary,
    run_summarize_inventory,
)


def test_exact_equivalence_all_stats_apis(writable_sandbox: WorkspaceSandbox, synthetic_workspace):
    ws, csv_path, meta_path = synthetic_workspace
    df, meta = read_dataset(csv_path, meta_path)

    # 1. Inventory equivalence
    inv_api = summarize_inventory(df)
    inv_mcp = run_summarize_inventory(writable_sandbox, data_path=str(csv_path), metadata_path=str(meta_path))
    assert inv_mcp.n_groups == len(inv_api)
    for row_mcp, (_, row_api) in zip(inv_mcp.rows, inv_api.iterrows(), strict=True):
        assert row_mcp.method_id == row_api["method_id"]
        assert row_mcp.n_rows == int(row_api["n_rows"])
        assert row_mcp.energy_min == pytest.approx(float(row_api["energy_min"]), abs=0.0)
        assert row_mcp.energy_max == pytest.approx(float(row_api["energy_max"]), abs=0.0)

    # 2. Paired comparison exact equivalence + deterministic CSV byte repeatability
    ref_sel = "state_id=BOUND,method_id=GB_IGB2"
    tgt_sel = "state_id=BOUND,method_id=GB_IGB5"
    cmp_api, cov_api = paired_comparison(df, meta, ref_sel, tgt_sel, n_boot=250, seed=777)

    out1 = ws / "cmp_run1.csv"
    out2 = ws / "cmp_run2.csv"
    cmp_mcp1 = run_paired_comparison(
        writable_sandbox,
        data_path=str(csv_path),
        metadata_path=str(meta_path),
        ref=ref_sel,
        target=tgt_sel,
        n_boot=250,
        seed=777,
        out_path=str(out1),
        sort_by="key_asc",
    )
    cmp_mcp2 = run_paired_comparison(
        writable_sandbox,
        data_path=str(csv_path),
        metadata_path=str(meta_path),
        ref=ref_sel,
        target=tgt_sel,
        n_boot=250,
        seed=777,
        out_path=str(out2),
        sort_by="key_asc",
    )
    assert cmp_mcp1.coverage.model_dump() == cov_api
    assert cmp_mcp1.provenance.output_files_sha256["cmp_run1.csv"] == cmp_mcp2.provenance.output_files_sha256["cmp_run2.csv"]
    assert out1.read_bytes() == out2.read_bytes()

    for row_mcp, (_, row_api) in zip(cmp_mcp1.preview_rows, cmp_api.iterrows(), strict=True):
        assert row_mcp.res_1 == row_api["res_1"]
        assert row_mcp.mean_diff_target_minus_ref == pytest.approx(float(row_api["mean_diff_target_minus_ref"]), abs=0.0)
        assert row_mcp.ci_low == pytest.approx(float(row_api["ci_low"]), abs=0.0)
        assert row_mcp.ci_high == pytest.approx(float(row_api["ci_high"]), abs=0.0)
        assert row_mcp.g == pytest.approx(float(row_api["g"]), abs=0.0)
        assert row_mcp.block_length == int(row_api["block_length"])

    # 3. Rank stability exact equivalence
    rs_api = rank_stability(df, meta, ref_sel, top_k=3, n_boot=250, seed=777)
    rs_mcp = run_rank_stability(
        writable_sandbox,
        data_path=str(csv_path),
        metadata_path=str(meta_path),
        group=ref_sel,
        top_k=3,
        n_boot=250,
        seed=777,
    )
    assert rs_mcp.n_entities == len(rs_api)
    for row_mcp, (_, row_api) in zip(rs_mcp.preview_rows, rs_api.iterrows(), strict=True):
        assert row_mcp.res_1 == row_api["res_1"]
        assert row_mcp.point_rank == int(row_api["point_rank"])
        assert row_mcp.median_rank == pytest.approx(float(row_api["median_rank"]), abs=0.0)
        assert row_mcp.top_k_probability == pytest.approx(float(row_api["top_k_probability"]), abs=0.0)

    # 4. Rank agreement exact equivalence
    ra_api = rank_agreement(df, meta, ref_sel, tgt_sel, top_k=3)
    ra_mcp = run_rank_agreement(
        writable_sandbox,
        data_path=str(csv_path),
        metadata_path=str(meta_path),
        group_a=ref_sel,
        group_b=tgt_sel,
        top_k=3,
    )
    assert ra_mcp.n_common_pairs == ra_api["n_common_pairs"]
    assert ra_mcp.spearman_rho == pytest.approx(ra_api["spearman_rho"], abs=0.0)
    assert ra_mcp.top_k_jaccard == pytest.approx(ra_api["top_k_jaccard"], abs=0.0)

    # 5. Score summary exact equivalence
    sc_api = score_summary(df, meta, group=ref_sel, threshold=-2.5, min_samples=10)
    sc_mcp = run_score_summary(
        writable_sandbox,
        data_path=str(csv_path),
        metadata_path=str(meta_path),
        group=ref_sel,
        threshold=-2.5,
        min_samples=10,
    )
    assert sc_mcp.n_entities == len(sc_api)
    for row_mcp, (_, row_api) in zip(sc_mcp.preview_rows, sc_api.iterrows(), strict=True):
        assert row_mcp.mean_score == pytest.approx(float(row_api["mean_score"]), abs=0.0)
        assert row_mcp.fraction_favourable == pytest.approx(float(row_api["fraction_favourable"]), abs=0.0)
        assert row_mcp.rank_by_mean_score == int(row_api["rank_by_mean_score"])

    # 6. Block bootstrap series exact equivalence
    series = df[df["method_id"] == "GB_IGB2"].groupby("sample_id")["energy_total"].mean().to_list()
    bb_api = block_bootstrap_mean(np.asarray(series), n_boot=300, ci=0.95, seed=99)
    bb_mcp = run_block_bootstrap_series(values=series, n_boot=300, ci=0.95, seed=99)
    assert bb_mcp.mean == pytest.approx(bb_api.mean, abs=0.0)
    assert bb_mcp.ci_low == pytest.approx(bb_api.ci_low, abs=0.0)
    assert bb_mcp.ci_high == pytest.approx(bb_api.ci_high, abs=0.0)
    assert bb_mcp.g == pytest.approx(bb_api.g, abs=0.0)
    assert bb_mcp.naive_sem_comparison_only == pytest.approx(naive_sem(np.asarray(series)), abs=0.0)
