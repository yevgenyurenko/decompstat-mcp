"""Framework-independent scientific bindings wrapping unmodified decompstat==1.0.1.

Zero FastMCP/MCP imports live here so the scientific wrapper remains independently
testable, auditable, and portable across MCP SDK versions.
"""

from __future__ import annotations

import json
import math
import tempfile
from pathlib import Path
from typing import Literal

import decompstat
import numpy as np
import pandas as pd
import yaml
from decompstat.compare import OBJECT_KEYS, filter_by_selector, paired_comparison
from decompstat.io import read_dataset
from decompstat.ranking import rank_agreement, rank_stability
from decompstat.schema import dump_metadata_template
from decompstat.score import score_summary
from decompstat.uncertainty import block_bootstrap_mean, naive_sem
from decompstat.validate import summarize_inventory, validate_dataset

from decompstat_mcp.core.errors import DecompStatMCPError
from decompstat_mcp.core.io_helpers import (
    clean_optional_float,
    validate_report_suffix,
    write_bytes_exclusive,
    write_deterministic_report,
)
from decompstat_mcp.core.provenance import build_provenance, sha256_file, sha256_float_array
from decompstat_mcp.core.sandbox import WorkspaceSandbox

from .models import (
    ArtifactCheckRow,
    ArtifactProvenanceResult,
    BlockBootstrapSeriesResult,
    InventoryGroupRow,
    InventoryResult,
    MetadataTemplateResult,
    OverlapCoverage,
    PairedComparisonResult,
    PairedComparisonRow,
    RankAgreementResult,
    RankStabilityResult,
    RankStabilityRow,
    ScoreSummaryResult,
    ScoreSummaryRow,
    ValidateDatasetResult,
)

MAX_BOOTSTRAP_SAMPLES = 50_000
MAX_PREVIEW_CAP = 200
MAX_SERIES_LEN = 100_000


def _resolve_input_pair(
    sandbox: WorkspaceSandbox,
    data_path: str,
    metadata_path: str | None,
) -> tuple[Path, Path | None, dict[str, str]]:
    dpath = sandbox.resolve_read(data_path)
    sandbox.validate_dataset_file(dpath)
    mpath = sandbox.resolve_read(metadata_path) if metadata_path is not None else None
    if mpath is not None:
        sandbox.validate_metadata_file(mpath)
    hashes = {"data": sha256_file(dpath)}
    if mpath is not None:
        hashes["metadata"] = sha256_file(mpath)
    return dpath, mpath, hashes


def _resolve_report_out(
    sandbox: WorkspaceSandbox,
    out_path: str | None,
    *,
    dpath: Path,
    mpath: Path | None,
) -> Path | None:
    if out_path is None:
        return None
    forbid = (dpath, mpath) if mpath is not None else (dpath,)
    resolved = sandbox.resolve_write(out_path, forbid_paths=forbid)
    validate_report_suffix(resolved)
    return resolved


def _validate_preview_limit(max_preview_rows: int) -> int:
    if max_preview_rows < 1 or max_preview_rows > MAX_PREVIEW_CAP:
        raise DecompStatMCPError(
            "INVALID_PARAMETER",
            f"max_preview_rows must be between 1 and {MAX_PREVIEW_CAP}; got {max_preview_rows}.",
        )
    return int(max_preview_rows)


def _validate_n_boot(n_boot: int) -> int:
    if n_boot < 2:
        raise DecompStatMCPError(
            "INVALID_PARAMETER",
            f"n_boot must be >= 2 (matching decompstat v1.0.1); got {n_boot}.",
        )
    if n_boot > MAX_BOOTSTRAP_SAMPLES:
        raise DecompStatMCPError(
            "RESOURCE_LIMIT_EXCEEDED",
            f"n_boot={n_boot} exceeds local interactive cap ({MAX_BOOTSTRAP_SAMPLES}).",
            hint="Use n_boot <= 50000 for interactive MCP calls.",
        )
    return int(n_boot)


def _low_n_boot_warning(n_boot: int) -> str | None:
    """Mirror decompstat v1.0.1 CLI low-n_boot warning (decompstat/cli.py:302-308)."""
    if 2 <= n_boot < 1000:
        return (
            f"low_n_boot: WARNING: low n_boot={n_boot}; "
            "Monte Carlo precision may be poor. "
            "Consider n_boot >= 1000 for more stable estimates; "
            "this does not guarantee calibrated 95% CI coverage."
        )
    return None


def _detect_temporal_order_warnings(subset: pd.DataFrame, *, label: str = "") -> list[str]:
    """Detect non-monotonic or duplicate frame_id/time_ps values without mutating decompstat's estimator."""
    warnings: list[str] = []
    if subset.empty:
        return warnings
    suffix = f" ({label})" if label else ""
    group_cols = [c for c in OBJECT_KEYS if c in subset.columns]
    for col in ("frame_id", "time_ps"):
        if col not in subset.columns:
            continue
        non_monotonic = False
        has_duplicates = False
        if group_cols:
            for _, grp in subset.groupby(group_cols, sort=False):
                vals = pd.to_numeric(grp[col], errors="coerce").dropna()
                if len(vals) >= 2:
                    if not vals.is_monotonic_increasing:
                        non_monotonic = True
                    if not vals.is_unique:
                        has_duplicates = True
                    if non_monotonic and has_duplicates:
                        break
        else:
            vals = pd.to_numeric(subset[col], errors="coerce").dropna()
            if len(vals) >= 2:
                if not vals.is_monotonic_increasing:
                    non_monotonic = True
                if not vals.is_unique:
                    has_duplicates = True
        if non_monotonic:
            warnings.append(
                f"non_monotonic_{col}_order{suffix}: autocorrelation g and moving-block bootstrap "
                "depend on input row order; verify trajectory rows are chronologically sorted."
            )
        if has_duplicates:
            warnings.append(
                f"duplicate_{col}_values{suffix}: repeated {col} values detected within an entity series; "
                "verify frame/time indexing and autocorrelation assumptions."
            )
    return warnings


def _replica_state_summary(subset: pd.DataFrame) -> tuple[int, bool]:
    """Return (distinct_replica_state_count, has_mixed_missing_and_explicit).

    If a subset mixes explicit replica_id labels with missing/blank replica_id rows,
    treat missing/blank rows as an additional distinct state so mixed rows fail closed
    instead of being silently pooled.
    """
    if "replica_id" not in subset.columns or subset.empty:
        return 1, False
    raw = subset["replica_id"]
    is_missing = raw.isna() | (raw.astype(str).str.strip() == "")
    explicit = raw[~is_missing].astype(str).str.strip()
    n_explicit = int(explicit.nunique())
    has_missing = bool(is_missing.any())
    if n_explicit == 0:
        return 1, False
    if has_missing:
        return n_explicit + 1, True
    return n_explicit, False


def run_validate_dataset(
    sandbox: WorkspaceSandbox,
    *,
    data_path: str,
    metadata_path: str | None = None,
    require_snapshot_assertion: bool = False,
) -> ValidateDatasetResult:
    dpath, mpath, input_hashes = _resolve_input_pair(sandbox, data_path, metadata_path)
    df, meta = read_dataset(dpath, mpath)
    validate_dataset(df, meta, require_snapshot_assertion=require_snapshot_assertion)
    inv = summarize_inventory(df)
    prov = build_provenance(
        tool_name="ds1_validate_dataset",
        input_files_sha256=input_hashes,
        parameters={
            "data_path": sandbox.display_path(dpath),
            "metadata_path": sandbox.display_path(mpath) if mpath else None,
            "require_snapshot_assertion": require_snapshot_assertion,
        },
        units={"energy": meta.energy_unit},
        conventions={"sign_convention": meta.sign_convention, "schema_version": meta.schema_version},
    )
    return ValidateDatasetResult(
        valid=True,
        n_rows=int(len(df)),
        n_samples=int(df["sample_id"].nunique()),
        groups_count=int(len(inv)),
        schema_version=meta.schema_version,
        energy_unit=meta.energy_unit,  # type: ignore[arg-type]
        sign_convention=meta.sign_convention,  # type: ignore[arg-type]
        snapshots_shared_across_methods=bool(meta.snapshots_shared_across_methods),
        provenance=prov,
    )


def run_summarize_inventory(
    sandbox: WorkspaceSandbox,
    *,
    data_path: str,
    metadata_path: str | None = None,
    out_path: str | None = None,
    max_preview_rows: int = 50,
) -> InventoryResult:
    limit = _validate_preview_limit(max_preview_rows)
    dpath, mpath, input_hashes = _resolve_input_pair(sandbox, data_path, metadata_path)
    resolved_out = _resolve_report_out(sandbox, out_path, dpath=dpath, mpath=mpath)
    display_out = sandbox.display_path(resolved_out) if resolved_out is not None else None

    df, meta = read_dataset(dpath, mpath)
    inv = summarize_inventory(df)

    out_hashes: dict[str, str] = {}
    if resolved_out is not None and display_out is not None:
        out_hashes[display_out] = write_deterministic_report(
            inv,
            resolved_out,
            title="DecompStat inventory summary",
            provenance={"input_sha256": input_hashes["data"], "metadata_sha256": input_hashes.get("metadata")},
        )

    rows = [
        InventoryGroupRow(
            system_id=str(r["system_id"]),
            state_id=str(r["state_id"]),
            method_id=str(r["method_id"]),
            component=str(r["component"]),
            n_rows=int(r["n_rows"]),
            n_samples=int(r["n_samples"]),
            n_res_1=int(r["n_res_1"]),
            n_res_2=int(r["n_res_2"]),
            n_unique_pairs=int(r["n_unique_pairs"]),
            energy_min=float(r["energy_min"]),
            energy_max=float(r["energy_max"]),
        )
        for _, r in inv.head(limit).iterrows()
    ]
    prov = build_provenance(
        tool_name="ds1_summarize_inventory",
        input_files_sha256=input_hashes,
        output_files_sha256=out_hashes,
        parameters={"max_preview_rows": limit, "out_path": display_out},
        units={"energy": meta.energy_unit},
        conventions={"sign_convention": meta.sign_convention},
    )
    return InventoryResult(
        n_groups=int(len(inv)),
        rows=rows,
        truncated=len(inv) > limit,
        out_path=display_out,
        provenance=prov,
    )


def run_paired_comparison(
    sandbox: WorkspaceSandbox,
    *,
    data_path: str,
    metadata_path: str,
    ref: dict[str, str] | str,
    target: dict[str, str] | str,
    n_boot: int = 1000,
    seed: int = 12345,
    min_overlap: int = 2,
    allow_partial_overlap: bool = False,
    out_path: str | None = None,
    max_preview_rows: int = 25,
    sort_by: Literal["abs_diff_desc", "key_asc"] = "abs_diff_desc",
) -> PairedComparisonResult:
    limit = _validate_preview_limit(max_preview_rows)
    n_boot_ok = _validate_n_boot(n_boot)
    dpath, mpath, input_hashes = _resolve_input_pair(sandbox, data_path, metadata_path)
    resolved_out = _resolve_report_out(sandbox, out_path, dpath=dpath, mpath=mpath)
    display_out = sandbox.display_path(resolved_out) if resolved_out is not None else None

    df, meta = read_dataset(dpath, mpath)
    table, coverage = paired_comparison(
        df,
        meta,
        ref,
        target,
        n_boot=n_boot_ok,
        seed=seed,
        min_overlap=min_overlap,
        allow_partial_overlap=allow_partial_overlap,
    )

    out_hashes: dict[str, str] = {}
    if resolved_out is not None and display_out is not None:
        out_hashes[display_out] = write_deterministic_report(
            table,
            resolved_out,
            title="DecompStat paired comparison (target - ref)",
            provenance={
                "input_sha256": input_hashes["data"],
                "metadata_sha256": input_hashes.get("metadata"),
                "ref": str(ref),
                "target": str(target),
                "n_boot": n_boot_ok,
                "seed": seed,
            },
        )

    display_df = table
    if sort_by == "abs_diff_desc" and not table.empty:
        display_df = (
            table.assign(_abs_diff=table["mean_diff_target_minus_ref"].abs())
            .sort_values(["_abs_diff", "component", "res_1", "res_2"], ascending=[False, True, True, True], kind="mergesort")
            .drop(columns=["_abs_diff"])
        )

    preview_rows = [
        PairedComparisonRow(
            res_1=str(r["res_1"]),
            res_2=str(r["res_2"]),
            component=str(r["component"]),
            n_samples_used=int(r["n_samples_used"]),
            n_pair_keys_ref=int(r["n_pair_keys_ref"]),
            n_pair_keys_target=int(r["n_pair_keys_target"]),
            n_pair_keys_common=int(r["n_pair_keys_common"]),
            n_pair_keys_dropped_from_ref=int(r["n_pair_keys_dropped_from_ref"]),
            n_pair_keys_dropped_from_target=int(r["n_pair_keys_dropped_from_target"]),
            mean_ref=float(r["mean_ref"]),
            mean_target=float(r["mean_target"]),
            mean_diff_target_minus_ref=float(r["mean_diff_target_minus_ref"]),
            ci_low=float(r["ci_low"]),
            ci_high=float(r["ci_high"]),
            ci_excludes_zero=bool(r["ci_excludes_zero"]),
            g=float(r["g"]),
            g_backend=str(r["g_backend"]),
            n_eff=float(r["n_eff"]),
            block_length=int(r["block_length"]),
            warning=str(r["warning"]),
        )
        for _, r in display_df.head(limit).iterrows()
    ]

    warnings: list[str] = []
    low_boot_msg = _low_n_boot_warning(n_boot_ok)
    if low_boot_msg is not None:
        warnings.append(low_boot_msg)
    if not table.empty:
        for w in table["warning"].dropna().astype(str).unique():
            for token in w.split(";"):
                if token.strip():
                    warnings.append(token.strip())

    # Inspect chronological ordering and duplicate indices without altering decompstat's estimator
    warnings.extend(_detect_temporal_order_warnings(filter_by_selector(df, ref), label="ref"))
    warnings.extend(_detect_temporal_order_warnings(filter_by_selector(df, target), label="target"))

    prov = build_provenance(
        tool_name="ds1_paired_comparison",
        input_files_sha256=input_hashes,
        output_files_sha256=out_hashes,
        parameters={
            "ref": ref,
            "target": target,
            "n_boot": n_boot_ok,
            "seed": seed,
            "min_overlap": min_overlap,
            "allow_partial_overlap": allow_partial_overlap,
            "sort_by": sort_by,
            "out_path": display_out,
        },
        units={"energy": meta.energy_unit},
        conventions={
            "difference": "target_minus_ref",
            "sign_convention": meta.sign_convention,
            "uncertainty": "moving_block_bootstrap_95pct_ci",
            "export_row_order": "key_asc (component, res_1, res_2); sort_by affects preview_rows only",
            "temporal_ordering": "input_row_order_preserved_no_silent_resorting",
        },
        warnings=warnings,
    )
    return PairedComparisonResult(
        coverage=OverlapCoverage(**coverage),
        n_pairs_compared=int(len(table)),
        n_ci_excludes_zero=int(table["ci_excludes_zero"].sum()) if not table.empty else 0,
        preview_rows=preview_rows,
        truncated=len(table) > limit,
        out_path=display_out,
        provenance=prov,
    )


def run_rank_stability(
    sandbox: WorkspaceSandbox,
    *,
    data_path: str,
    metadata_path: str | None = None,
    group: dict[str, str] | str,
    top_k: int = 10,
    n_boot: int = 1000,
    seed: int = 12345,
    out_path: str | None = None,
    max_preview_rows: int = 25,
) -> RankStabilityResult:
    limit = _validate_preview_limit(max_preview_rows)
    n_boot_ok = _validate_n_boot(n_boot)
    dpath, mpath, input_hashes = _resolve_input_pair(sandbox, data_path, metadata_path)
    resolved_out = _resolve_report_out(sandbox, out_path, dpath=dpath, mpath=mpath)
    display_out = sandbox.display_path(resolved_out) if resolved_out is not None else None

    df, meta = read_dataset(dpath, mpath)
    table = rank_stability(df, meta, group, top_k=top_k, n_boot=n_boot_ok, seed=seed)

    out_hashes: dict[str, str] = {}
    if resolved_out is not None and display_out is not None:
        out_hashes[display_out] = write_deterministic_report(
            table,
            resolved_out,
            title="DecompStat hotspot rank stability",
            provenance={
                "input_sha256": input_hashes["data"],
                "metadata_sha256": input_hashes.get("metadata"),
                "group": str(group),
                "top_k": top_k,
                "n_boot": n_boot_ok,
                "seed": seed,
            },
        )

    preview_rows = [
        RankStabilityRow(
            res_1=str(r["res_1"]),
            res_2=str(r["res_2"]),
            component=str(r["component"]),
            mean_energy=float(r["mean_energy"]),
            point_rank=int(r["point_rank"]),
            median_rank=float(r["median_rank"]),
            rank_ci_low=float(r["rank_ci_low"]),
            rank_ci_high=float(r["rank_ci_high"]),
            top_k_probability=float(r["top_k_probability"]),
            g=float(r["g"]),
            g_backend=str(r["g_backend"]),
            n_eff=float(r["n_eff"]),
            block_length=int(r["block_length"]),
            warning=str(r["warning"]),
        )
        for _, r in table.head(limit).iterrows()
    ]

    first = table.iloc[0]
    warnings = [str(first["warning"])] if str(first["warning"]) else []
    low_boot_msg = _low_n_boot_warning(n_boot_ok)
    if low_boot_msg is not None:
        warnings.append(low_boot_msg)
    warnings.extend(_detect_temporal_order_warnings(filter_by_selector(df, group), label="group"))

    prov = build_provenance(
        tool_name="ds1_rank_stability",
        input_files_sha256=input_hashes,
        output_files_sha256=out_hashes,
        parameters={"group": group, "top_k": top_k, "n_boot": n_boot_ok, "seed": seed, "out_path": display_out},
        units={"energy": meta.energy_unit, "top_k_probability": "dimensionless [0,1]"},
        conventions={
            "ranking": "dense_more_negative_first",
            "sign_convention": meta.sign_convention,
            "temporal_ordering": "input_row_order_preserved_no_silent_resorting",
        },
        warnings=warnings,
    )
    return RankStabilityResult(
        n_entities=int(len(table)),
        top_k=int(top_k),
        g=float(first["g"]),
        g_backend=str(first["g_backend"]),
        n_eff=float(first["n_eff"]),
        block_length=int(first["block_length"]),
        preview_rows=preview_rows,
        truncated=len(table) > limit,
        out_path=display_out,
        provenance=prov,
    )


def run_rank_agreement(
    sandbox: WorkspaceSandbox,
    *,
    data_path: str,
    metadata_path: str | None = None,
    group_a: dict[str, str] | str,
    group_b: dict[str, str] | str,
    top_k: int = 10,
    allow_replica_pooling: bool = False,
) -> RankAgreementResult:
    dpath, mpath, input_hashes = _resolve_input_pair(sandbox, data_path, metadata_path)
    df, meta = read_dataset(dpath, mpath)

    # Check multi-replica and mixed missing/explicit replica ambiguity before unmodified rank_agreement
    sel_a = filter_by_selector(df, group_a)
    sel_b = filter_by_selector(df, group_b)
    n_rep_a, mixed_a = _replica_state_summary(sel_a)
    n_rep_b, mixed_b = _replica_state_summary(sel_b)
    if (n_rep_a > 1 or n_rep_b > 1) and not allow_replica_pooling:
        mixed_note = " (includes mixed missing and explicit replica_id rows)" if (mixed_a or mixed_b) else ""
        raise DecompStatMCPError(
            "AMBIGUOUS_MULTI_REPLICA_RANKING",
            (
                f"Selected groups span multiple replica states (group_a={n_rep_a}, "
                f"group_b={n_rep_b}){mixed_note}; silent replica pooling is disabled by default."
            ),
            hint=(
                "Filter to a single explicit replica_id in group_a/group_b, populate missing replica_id labels, "
                "or pass allow_replica_pooling=true to explicitly average energies across replicas before ranking."
            ),
        )

    res = rank_agreement(df, meta, group_a, group_b, top_k=top_k)

    # Mirror v1.0.1 CLI common-key inventory AND incomplete common-entity coverage checks (decompstat/cli.py:163-200)
    keys_a = sel_a[OBJECT_KEYS].drop_duplicates()
    keys_b = sel_b[OBJECT_KEYS].drop_duplicates()
    common_keys = keys_a.merge(keys_b, on=OBJECT_KEYS, how="inner", validate="one_to_one")
    n_a = int(keys_a.shape[0])
    n_b = int(keys_b.shape[0])
    warnings: list[str] = []
    if n_rep_a > 1 or n_rep_b > 1:
        warnings.append(
            f"replica_pooling_enabled: group_a_replica_states={n_rep_a}, group_b_replica_states={n_rep_b}"
        )
    if mixed_a or mixed_b:
        warnings.append("mixed_missing_and_explicit_replica_id_pooled")
    if int(res["n_common_pairs"]) < max(n_a, n_b):
        warnings.append(
            f"universe_intersection_subset: common={res['n_common_pairs']}, group_a={n_a}, group_b={n_b}"
        )
    for label, selected in (("group_a", sel_a), ("group_b", sel_b)):
        n_samples = int(selected["sample_id"].nunique())
        counts = (
            selected.groupby(OBJECT_KEYS)["sample_id"]
            .nunique()
            .rename("_samples_present")
            .reset_index()
        )
        common_counts = common_keys.merge(counts, on=OBJECT_KEYS, how="left", validate="one_to_one")
        n_incomplete = int((common_counts["_samples_present"] < n_samples).sum())
        if n_incomplete:
            warnings.append(
                "incomplete_common_entity_coverage: WARNING: rank-agreement incomplete common-entity coverage "
                f"in {label}; {n_incomplete} of {len(common_keys)} common "
                f"entities have fewer than {n_samples} contributing samples. "
                "Rankings may be affected by unequal observation coverage."
            )
    if res["spearman_rho"] is None:
        warnings.append("spearman_rho_undefined_constant_ranks")

    prov = build_provenance(
        tool_name="ds1_rank_agreement",
        input_files_sha256=input_hashes,
        parameters={
            "group_a": group_a,
            "group_b": group_b,
            "top_k": top_k,
            "allow_replica_pooling": allow_replica_pooling,
        },
        units={"spearman_rho": "dimensionless [-1,1]", "top_k_jaccard": "dimensionless [0,1]"},
        conventions={
            "ranking": "dense_more_negative_first_on_common_universe",
            "sign_convention": meta.sign_convention,
            "replica_pooling": "explicit_opt_in_only",
        },
        warnings=warnings,
    )
    return RankAgreementResult(
        n_common_pairs=int(res["n_common_pairs"]),
        spearman_rho=clean_optional_float(res["spearman_rho"]),
        spearman_pvalue=clean_optional_float(res["spearman_pvalue"]),
        top_k=int(res["top_k"]),
        top_k_size_a=int(res["top_k_size_a"]),
        top_k_size_b=int(res["top_k_size_b"]),
        top_k_intersection=int(res["top_k_intersection"]),
        top_k_union=int(res["top_k_union"]),
        top_k_jaccard=float(res["top_k_jaccard"]),
        provenance=prov,
    )


def run_score_summary(
    sandbox: WorkspaceSandbox,
    *,
    data_path: str,
    metadata_path: str | None = None,
    group: dict[str, str] | str | None = None,
    threshold: float = 0.5,
    min_samples: int = 1,
    out_path: str | None = None,
    max_preview_rows: int = 25,
) -> ScoreSummaryResult:
    limit = _validate_preview_limit(max_preview_rows)
    if not math.isfinite(threshold):
        raise DecompStatMCPError("INVALID_PARAMETER", "threshold must be finite.")
    dpath, mpath, input_hashes = _resolve_input_pair(sandbox, data_path, metadata_path)
    resolved_out = _resolve_report_out(sandbox, out_path, dpath=dpath, mpath=mpath)
    display_out = sandbox.display_path(resolved_out) if resolved_out is not None else None

    df, meta = read_dataset(dpath, mpath)
    table = score_summary(df, meta, group=group, threshold=threshold, min_samples=min_samples)

    out_hashes: dict[str, str] = {}
    if resolved_out is not None and display_out is not None:
        out_hashes[display_out] = write_deterministic_report(
            table,
            resolved_out,
            title="DecompStat score summary",
            provenance={
                "input_sha256": input_hashes["data"],
                "metadata_sha256": input_hashes.get("metadata"),
                "group": str(group),
                "threshold": str(threshold),
                "min_samples": min_samples,
            },
        )

    warnings: list[str] = []
    if table.empty:
        warnings.append("score_summary produced no rows; check group and min_samples.")

    preview_rows = [
        ScoreSummaryRow(
            system_id=str(r["system_id"]),
            state_id=str(r["state_id"]),
            method_id=str(r["method_id"]),
            res_1=str(r["res_1"]),
            res_2=str(r["res_2"]),
            component=str(r["component"]),
            mutation_id=str(r["mutation_id"]) if "mutation_id" in table.columns else None,
            n_rows=int(r["n_rows"]),
            n_samples=int(r["n_samples"]),
            mean_score=float(r["mean_score"]),
            sd_score=float(r["sd_score"]),
            min_score=float(r["min_score"]),
            max_score=float(r["max_score"]),
            threshold=float(r["threshold"]),
            n_favourable=int(r["n_favourable"]),
            fraction_favourable=float(r["fraction_favourable"]),
            rank_by_mean_score=int(r["rank_by_mean_score"]),
        )
        for _, r in table.head(limit).iterrows()
    ]

    prov = build_provenance(
        tool_name="ds1_score_summary",
        input_files_sha256=input_hashes,
        output_files_sha256=out_hashes,
        parameters={"group": group, "threshold": threshold, "min_samples": min_samples, "out_path": display_out},
        units={"score": meta.energy_unit},
        conventions={"favourable": "score <= threshold", "ranking": "ascending_min_rank"},
        warnings=warnings,
    )
    return ScoreSummaryResult(
        n_entities=int(len(table)),
        threshold=float(threshold),
        min_samples=int(min_samples),
        preview_rows=preview_rows,
        truncated=len(table) > limit,
        out_path=display_out,
        provenance=prov,
    )


def run_block_bootstrap_series(
    *,
    values: list[float],
    n_boot: int = 1000,
    ci: float = 0.95,
    seed: int = 12345,
    block_length: int | None = None,
    unit: str = "kcal/mol",
) -> BlockBootstrapSeriesResult:
    n_boot_ok = _validate_n_boot(n_boot)
    if len(values) == 0:
        raise DecompStatMCPError("INVALID_PARAMETER", "values must be non-empty.")
    if len(values) > MAX_SERIES_LEN:
        raise DecompStatMCPError(
            "RESOURCE_LIMIT_EXCEEDED",
            f"Series length {len(values)} exceeds interactive cap ({MAX_SERIES_LEN}).",
        )
    if block_length is not None and block_length < 1:
        raise DecompStatMCPError("INVALID_PARAMETER", "block_length must be >= 1 when provided.")

    arr = np.asarray(values, dtype=float)
    res = block_bootstrap_mean(arr, n_boot=n_boot_ok, ci=ci, seed=seed, block_length=block_length)
    n_sem = clean_optional_float(naive_sem(arr))

    prov = build_provenance(
        tool_name="ds1_block_bootstrap_series",
        input_files_sha256={"values_float64_le": sha256_float_array(values)},
        parameters={
            "n": len(values),
            "n_boot": n_boot_ok,
            "ci": ci,
            "seed": seed,
            "block_length": block_length,
        },
        units={"value": unit},
        conventions={
            "primary_uncertainty": "moving_block_bootstrap_ci",
            "naive_sem": "comparison_only_do_not_use_as_primary_uncertainty",
            "g_estimator": "single_lag_positive_prefix_retained_label_initial_positive_sequence",
        },
        warnings=[w for w in (_low_n_boot_warning(n_boot_ok), str(res.warning) or None) if w],
    )
    return BlockBootstrapSeriesResult(
        mean=float(res.mean),
        ci_low=float(res.ci_low),
        ci_high=float(res.ci_high),
        naive_sem_comparison_only=n_sem,
        n=int(res.n),
        g=float(res.g),
        n_eff=float(res.n_eff),
        block_length=int(res.block_length),
        g_backend=str(res.g_backend),
        warning=str(res.warning),
        provenance=prov,
    )


def run_generate_metadata_template(
    sandbox: WorkspaceSandbox,
    *,
    format: Literal["yaml", "json"] = "yaml",
    out_path: str | None = None,
) -> MetadataTemplateResult:
    template = {
        "schema_version": "0.1",
        "energy_unit": "kcal/mol",
        "sign_convention": "negative_is_stabilizing",
        "snapshots_shared_across_methods": False,
        "snapshot_definition": "",
        "provenance": {
            "MM_MM": "custom workflow",
            "SQM_MM": "custom workflow",
        },
    }
    if format == "yaml":
        content = yaml.safe_dump(template, sort_keys=False)
    elif format == "json":
        content = json.dumps(template, indent=2) + "\n"
    else:
        raise DecompStatMCPError("INVALID_PARAMETER", f"Unsupported template format: {format!r}")

    out_hashes: dict[str, str] = {}
    resolved_out: Path | None = None
    display_out: str | None = None
    if out_path is not None:
        resolved_out = sandbox.resolve_write(out_path)
        expected_exts = {".yaml", ".yml"} if format == "yaml" else {".json"}
        if resolved_out.suffix.lower() not in expected_exts:
            raise DecompStatMCPError(
                "INVALID_PARAMETER",
                f"out_path suffix {resolved_out.suffix!r} does not match format={format!r}.",
            )
        display_out = sandbox.display_path(resolved_out)
        with tempfile.TemporaryDirectory(prefix="decompstat_tpl_") as td:
            tmp_file = Path(td) / f"metadata{resolved_out.suffix.lower()}"
            dump_metadata_template(tmp_file)
            payload = tmp_file.read_bytes()
        out_hashes[display_out] = write_bytes_exclusive(resolved_out, payload)
        content = payload.decode("utf-8")

    prov = build_provenance(
        tool_name="ds1_generate_metadata_template",
        output_files_sha256=out_hashes,
        parameters={"format": format, "out_path": display_out},
        conventions={"snapshots_shared_across_methods_default": "false_explicit_user_assertion_required"},
    )
    return MetadataTemplateResult(
        format=format,
        template_content=content,
        written_path=display_out,
        provenance=prov,
    )


def run_verify_artifact_provenance(
    sandbox: WorkspaceSandbox,
    *,
    paths: list[str],
    expected_sha256: dict[str, str] | None = None,
    active_modules: list[str] | None = None,
) -> ArtifactProvenanceResult:
    if not paths:
        raise DecompStatMCPError("INVALID_PARAMETER", "paths must contain at least one file path.")
    expected = expected_sha256 or {}
    rows: list[ArtifactCheckRow] = []
    hashes: dict[str, str] = {}
    mismatched = 0
    for raw in paths:
        resolved = sandbox.resolve_read(raw)
        rel_display = sandbox.display_path(resolved)
        digest = sha256_file(resolved)
        hashes[rel_display] = digest
        exp = expected.get(raw) or expected.get(rel_display) or expected.get(resolved.name)
        matched: bool | None = None
        if exp is not None:
            matched = digest.lower() == exp.strip().lower()
            if not matched:
                mismatched += 1
        rows.append(
            ArtifactCheckRow(
                path=rel_display,
                sha256=digest,
                bytes=int(resolved.stat().st_size),
                expected_sha256=exp,
                matched=matched,
            )
        )

    n_verified = sum(1 for row in rows if row.matched is not None)
    all_matched: bool | None = None if n_verified == 0 else (mismatched == 0)

    prov = build_provenance(
        tool_name="ds_verify_artifact_provenance",
        input_files_sha256=hashes,
        parameters={"n_paths": len(paths), "n_expected_checks": len(expected), "n_verified": n_verified},
        backend_package=f"decompstat=={decompstat.__version__}",
    )
    return ArtifactProvenanceResult(
        all_matched=all_matched,
        n_checked=len(rows),
        n_verified=n_verified,
        n_mismatched=mismatched,
        files=rows,
        active_modules=active_modules or ["stats"],
        reserved_modules=["polar (reserved for a future release)"],
        excluded_components=["AmberTools22 GPL-3.0 GB8 (gbneck.h / gb8_scoped_replay.py)"],
        license="MIT",
        provenance=prov,
    )
