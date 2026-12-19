"""Thin FastMCP tool bindings for the DecompStat-1 (`stats`) module.

All scientific calculations live in `decompstat_mcp.stats.bindings` (which delegates
directly to unmodified `decompstat==1.0.1`). This module only handles MCP tool
registration, typed parameter annotations, mode-dependent ToolAnnotations, and ToolError mapping.
"""

from __future__ import annotations

from typing import Annotated, Literal

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import Field

from decompstat_mcp.core.errors import map_exception
from decompstat_mcp.core.sandbox import WorkspaceSandbox

from .bindings import (
    run_block_bootstrap_series,
    run_generate_metadata_template,
    run_paired_comparison,
    run_rank_agreement,
    run_rank_stability,
    run_score_summary,
    run_summarize_inventory,
    run_validate_dataset,
)
from .models import (
    BlockBootstrapSeriesResult,
    InventoryResult,
    MetadataTemplateResult,
    PairedComparisonResult,
    RankAgreementResult,
    RankStabilityResult,
    ScoreSummaryResult,
    ValidateDatasetResult,
)

READ_ONLY_ANNOTATIONS = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=False,
)


def _call(fn, /, **kwargs):
    try:
        return fn(**kwargs)
    except Exception as exc:
        raise ToolError(map_exception(exc).format_for_tool()) from None


def create_stats_server(sandbox: WorkspaceSandbox) -> FastMCP:
    """Create the composable FastMCP sub-server for DecompStat-1 (`stats`)."""
    mcp = FastMCP("decompstat-stats")

    # Mode-dependent annotations accurately reflect actual runtime side effects:
    # - In strict read-only mode (allow_write=False): read_only_hint=True, idempotent_hint=True.
    # - In --allow-write mode: creates new files exclusively (never overwrites existing files),
    #   so destructive_hint=False while read_only_hint=False and idempotent_hint=False.
    optional_write_annotations = ToolAnnotations(
        read_only_hint=not sandbox.allow_write,
        destructive_hint=False,
        idempotent_hint=not sandbox.allow_write,
        open_world_hint=False,
    )

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    def ds1_validate_dataset(
        data_path: Annotated[str, Field(description="Path to canonical DecompStat CSV table inside an allowlisted workspace.")],
        metadata_path: Annotated[str | None, Field(description="Optional path to YAML/JSON metadata sidecar.")] = None,
        require_snapshot_assertion: Annotated[
            bool,
            Field(description="If true, require metadata.snapshots_shared_across_methods=true."),
        ] = False,
    ) -> ValidateDatasetResult:
        """Validate a canonical DecompStat v0.1 table and metadata sidecar without modifying files."""
        return _call(
            run_validate_dataset,
            sandbox=sandbox,
            data_path=data_path,
            metadata_path=metadata_path,
            require_snapshot_assertion=require_snapshot_assertion,
        )

    @mcp.tool(annotations=optional_write_annotations)
    def ds1_summarize_inventory(
        data_path: Annotated[str, Field(description="Path to canonical DecompStat CSV table.")],
        metadata_path: Annotated[str | None, Field(description="Optional path to YAML/JSON metadata sidecar.")] = None,
        out_path: Annotated[
            str | None,
            Field(description="Optional new output report path (.csv/.json/.md); requires --allow-write and never overwrites existing files."),
        ] = None,
        max_preview_rows: Annotated[int, Field(ge=1, le=200, description="Maximum inventory rows returned inline.")] = 50,
    ) -> InventoryResult:
        """Summarize available (system_id, state_id, method_id, component) groups, sample counts, and energy ranges."""
        return _call(
            run_summarize_inventory,
            sandbox=sandbox,
            data_path=data_path,
            metadata_path=metadata_path,
            out_path=out_path,
            max_preview_rows=max_preview_rows,
        )

    @mcp.tool(annotations=optional_write_annotations)
    def ds1_paired_comparison(
        data_path: Annotated[str, Field(description="Path to canonical DecompStat CSV table.")],
        metadata_path: Annotated[str, Field(description="Path to metadata sidecar asserting snapshots_shared_across_methods=true.")],
        ref: Annotated[str | dict[str, str], Field(description="Reference group selector, e.g. 'state_id=WT,method_id=METHOD_A' or dict.")],
        target: Annotated[str | dict[str, str], Field(description="Target group selector (computes target - ref; also reproduces decompstat.compare.mutant_scan with ref='state_id=WT', target='state_id=MUT').")],
        n_boot: Annotated[int, Field(ge=2, le=50000, description="Number of moving-block bootstrap replicates (>=2).")] = 1000,
        seed: Annotated[int, Field(description="Deterministic PRNG seed for moving-block bootstrap.")] = 12345,
        min_overlap: Annotated[int, Field(ge=1, description="Minimum common paired keys required.")] = 2,
        allow_partial_overlap: Annotated[bool, Field(description="If false (default), refuse comparisons with unaligned keys.")] = False,
        out_path: Annotated[
            str | None,
            Field(description="Optional new output report path (.csv/.json/.md) exported in canonical key_asc order; requires --allow-write and never overwrites existing files."),
        ] = None,
        max_preview_rows: Annotated[int, Field(ge=1, le=200, description="Maximum rows returned inline.")] = 25,
        sort_by: Annotated[
            Literal["abs_diff_desc", "key_asc"],
            Field(description="Ordering for inline preview_rows only (out_path always exports canonical key_asc order)."),
        ] = "abs_diff_desc",
    ) -> PairedComparisonResult:
        """Compare two strictly paired groups (target - ref; negative_is_stabilizing, so negative diff means target is more stabilizing) using nominal moving-block bootstrap 95% CIs. Input rows MUST already be chronologically ordered (rows are not reordered); actual CI coverage can be lower for strongly autocorrelated or short trajectories, and ci_excludes_zero / n_ci_excludes_zero apply NO multiple-testing correction across residue pairs."""
        return _call(
            run_paired_comparison,
            sandbox=sandbox,
            data_path=data_path,
            metadata_path=metadata_path,
            ref=ref,
            target=target,
            n_boot=n_boot,
            seed=seed,
            min_overlap=min_overlap,
            allow_partial_overlap=allow_partial_overlap,
            out_path=out_path,
            max_preview_rows=max_preview_rows,
            sort_by=sort_by,
        )

    @mcp.tool(annotations=optional_write_annotations)
    def ds1_rank_stability(
        data_path: Annotated[str, Field(description="Path to canonical DecompStat CSV table.")],
        group: Annotated[str | dict[str, str], Field(description="Single-group, single-replica selector.")],
        metadata_path: Annotated[str | None, Field(description="Optional path to YAML/JSON metadata sidecar.")] = None,
        top_k: Annotated[int, Field(ge=1, description="Top-k hotspot threshold for membership probability.")] = 10,
        n_boot: Annotated[int, Field(ge=2, le=50000, description="Number of whole-snapshot moving-block bootstrap replicates.")] = 1000,
        seed: Annotated[int, Field(description="Deterministic PRNG seed.")] = 12345,
        out_path: Annotated[
            str | None,
            Field(description="Optional new output report path (.csv/.json/.md); requires --allow-write and never overwrites existing files."),
        ] = None,
        max_preview_rows: Annotated[int, Field(ge=1, le=200, description="Maximum ranked entities returned inline.")] = 25,
    ) -> RankStabilityResult:
        """Bootstrap hotspot rank stability with nominal moving-block bootstrap rank intervals (negative_is_stabilizing: more negative mean energy receives rank 1). Input snapshots MUST already be chronologically ordered (rows are not reordered); actual interval coverage can be lower for strongly autocorrelated or short trajectories."""
        return _call(
            run_rank_stability,
            sandbox=sandbox,
            data_path=data_path,
            metadata_path=metadata_path,
            group=group,
            top_k=top_k,
            n_boot=n_boot,
            seed=seed,
            out_path=out_path,
            max_preview_rows=max_preview_rows,
        )

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    def ds1_rank_agreement(
        data_path: Annotated[str, Field(description="Path to canonical DecompStat CSV table.")],
        group_a: Annotated[str | dict[str, str], Field(description="First single-group selector.")],
        group_b: Annotated[str | dict[str, str], Field(description="Second single-group selector.")],
        metadata_path: Annotated[str | None, Field(description="Optional path to YAML/JSON metadata sidecar.")] = None,
        top_k: Annotated[int, Field(ge=1, description="Top-k cutoff for Jaccard overlap.")] = 10,
        allow_replica_pooling: Annotated[
            bool,
            Field(description="If false (default), refuse ambiguous multi-replica selections; set true to explicitly average across replicas before ranking."),
        ] = False,
    ) -> RankAgreementResult:
        """Compare hotspot rankings (negative_is_stabilizing: rank 1 = most negative) between two groups on their common residue-pair universe (Spearman rho and top-k Jaccard). Note: spearman_pvalue assumes independent observations across residue pairs, which generally does not hold for coupled molecular interactions."""
        return _call(
            run_rank_agreement,
            sandbox=sandbox,
            data_path=data_path,
            metadata_path=metadata_path,
            group_a=group_a,
            group_b=group_b,
            top_k=top_k,
            allow_replica_pooling=allow_replica_pooling,
        )

    @mcp.tool(annotations=optional_write_annotations)
    def ds1_score_summary(
        data_path: Annotated[str, Field(description="Path to canonical DecompStat CSV table containing precomputed scores.")],
        metadata_path: Annotated[str | None, Field(description="Optional path to YAML/JSON metadata sidecar.")] = None,
        group: Annotated[str | dict[str, str] | None, Field(description="Optional group selector.")] = None,
        threshold: Annotated[float, Field(description="Finite threshold; scores <= threshold count as favourable.")] = 0.5,
        min_samples: Annotated[int, Field(ge=1, description="Minimum distinct samples required to include an entity.")] = 1,
        out_path: Annotated[
            str | None,
            Field(description="Optional new output report path (.csv/.json/.md); requires --allow-write and never overwrites existing files."),
        ] = None,
        max_preview_rows: Annotated[int, Field(ge=1, le=200, description="Maximum summary rows returned inline.")] = 25,
    ) -> ScoreSummaryResult:
        """Summarize precomputed snapshot-level scores (no reference-state subtraction)."""
        return _call(
            run_score_summary,
            sandbox=sandbox,
            data_path=data_path,
            metadata_path=metadata_path,
            group=group,
            threshold=threshold,
            min_samples=min_samples,
            out_path=out_path,
            max_preview_rows=max_preview_rows,
        )

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    def ds1_block_bootstrap_series(
        values: Annotated[list[float], Field(min_length=1, max_length=100000, description="Ordered 1D numeric time series (finite values only).")],
        n_boot: Annotated[int, Field(ge=2, le=50000, description="Number of moving-block bootstrap replicates.")] = 1000,
        ci: Annotated[float, Field(gt=0.0, lt=1.0, description="Confidence level strictly between 0 and 1.")] = 0.95,
        seed: Annotated[int, Field(description="Deterministic PRNG seed.")] = 12345,
        block_length: Annotated[int | None, Field(ge=1, description="Optional fixed block length; auto-selected from g when omitted.")] = None,
        unit: Annotated[str, Field(description="Physical unit label echoed in provenance.")] = "kcal/mol",
    ) -> BlockBootstrapSeriesResult:
        """Estimate statistical inefficiency g, N_eff, and a nominal moving-block bootstrap CI for a numeric series that MUST already be chronologically ordered (rows are not reordered; actual CI coverage can be lower for strongly autocorrelated or short series)."""
        return _call(
            run_block_bootstrap_series,
            values=values,
            n_boot=n_boot,
            ci=ci,
            seed=seed,
            block_length=block_length,
            unit=unit,
        )

    @mcp.tool(annotations=optional_write_annotations)
    def ds1_generate_metadata_template(
        format: Annotated[Literal["yaml", "json"], Field(description="Template serialization format.")] = "yaml",
        out_path: Annotated[
            str | None,
            Field(description="Optional new output path (.yaml/.yml/.json); requires --allow-write and never overwrites existing files."),
        ] = None,
    ) -> MetadataTemplateResult:
        """Generate a conservative DecompStat v0.1 metadata template (snapshots_shared_across_methods=false by default)."""
        return _call(
            run_generate_metadata_template,
            sandbox=sandbox,
            format=format,
            out_path=out_path,
        )

    return mcp
