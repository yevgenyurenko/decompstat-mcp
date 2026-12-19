"""Typed Pydantic v2 output schemas for DecompStat-1 and core provenance tools."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from decompstat_mcp.core.provenance import ProvenanceEnvelope


class ValidateDatasetResult(BaseModel):
    valid: bool
    n_rows: int
    n_samples: int
    groups_count: int
    schema_version: str
    energy_unit: Literal["kcal/mol", "kJ/mol"]
    sign_convention: Literal["negative_is_stabilizing"]
    snapshots_shared_across_methods: bool
    provenance: ProvenanceEnvelope


class InventoryGroupRow(BaseModel):
    system_id: str
    state_id: str
    method_id: str
    component: str
    n_rows: int
    n_samples: int
    n_res_1: int
    n_res_2: int
    n_unique_pairs: int
    energy_min: float
    energy_max: float


class InventoryResult(BaseModel):
    n_groups: int
    rows: list[InventoryGroupRow]
    truncated: bool
    out_path: str | None = None
    provenance: ProvenanceEnvelope


class OverlapCoverage(BaseModel):
    n_keys_a: int
    n_keys_b: int
    n_common_keys: int
    n_dropped_from_a: int
    n_dropped_from_b: int


class PairedComparisonRow(BaseModel):
    res_1: str
    res_2: str
    component: str
    n_samples_used: int
    n_pair_keys_ref: int
    n_pair_keys_target: int
    n_pair_keys_common: int
    n_pair_keys_dropped_from_ref: int
    n_pair_keys_dropped_from_target: int
    mean_ref: float
    mean_target: float
    mean_diff_target_minus_ref: float = Field(
        description="Mean paired difference (target minus ref); negative means target is more stabilizing under negative_is_stabilizing."
    )
    ci_low: float = Field(
        description="Lower bound of nominal moving-block bootstrap CI; actual coverage can be lower for strongly autocorrelated or short series."
    )
    ci_high: float = Field(
        description="Upper bound of nominal moving-block bootstrap CI; actual coverage can be lower for strongly autocorrelated or short series."
    )
    ci_excludes_zero: bool = Field(
        description="Whether this pair's nominal CI excludes 0; per-pair indicator with NO multiple-testing correction."
    )
    g: float = Field(
        description="Single-lag positive-prefix statistical inefficiency estimate (>= 1.0); depends on input row order."
    )
    g_backend: str
    n_eff: float = Field(description="Effective sample size n_samples_used / g.")
    block_length: int = Field(description="Moving-block bootstrap block length.")
    warning: str


class PairedComparisonResult(BaseModel):
    coverage: OverlapCoverage
    n_pairs_compared: int
    n_ci_excludes_zero: int = Field(
        description="Count of residue pairs whose nominal per-pair CI excludes 0; NOT multiplicity-adjusted across pairs."
    )
    preview_rows: list[PairedComparisonRow]
    truncated: bool
    out_path: str | None = None
    provenance: ProvenanceEnvelope


class RankStabilityRow(BaseModel):
    res_1: str
    res_2: str
    component: str
    mean_energy: float
    point_rank: int = Field(description="Dense ascending rank of point mean energy (rank 1 = most negative / stabilizing).")
    median_rank: float = Field(description="Median bootstrap rank across whole-snapshot resamples.")
    rank_ci_low: float = Field(description="Lower bound of nominal moving-block bootstrap rank interval.")
    rank_ci_high: float = Field(description="Upper bound of nominal moving-block bootstrap rank interval.")
    top_k_probability: float = Field(
        description="Fraction of whole-snapshot bootstrap replicates in which this entity ranks within the top k."
    )
    g: float = Field(description="Single-lag positive-prefix statistical inefficiency estimate on per-snapshot mean.")
    g_backend: str
    n_eff: float = Field(description="Effective sample size n_snapshots / g.")
    block_length: int = Field(description="Whole-snapshot moving-block bootstrap block length.")
    warning: str


class RankStabilityResult(BaseModel):
    n_entities: int
    top_k: int
    g: float = Field(description="Statistical inefficiency estimate for whole-snapshot block resampling.")
    g_backend: str
    n_eff: float = Field(description="Effective snapshot count n_snapshots / g.")
    block_length: int
    preview_rows: list[RankStabilityRow]
    truncated: bool
    out_path: str | None = None
    provenance: ProvenanceEnvelope


class RankAgreementResult(BaseModel):
    n_common_pairs: int = Field(description="Number of residue-pair entities present in both groups.")
    spearman_rho: float | None = Field(
        description="Spearman rank correlation on dense point-estimate ranks over the common universe (None if ranks are constant)."
    )
    spearman_pvalue: float | None = Field(
        description="Two-sided Spearman p-value assuming independent observations across residue pairs; generally invalid as a calibrated p-value for coupled molecular interactions."
    )
    top_k: int
    top_k_size_a: int
    top_k_size_b: int
    top_k_intersection: int
    top_k_union: int
    top_k_jaccard: float = Field(description="Jaccard overlap |Top-k(A) ∩ Top-k(B)| / |Top-k(A) ∪ Top-k(B)| on the common universe.")
    provenance: ProvenanceEnvelope


class ScoreSummaryRow(BaseModel):
    system_id: str
    state_id: str
    method_id: str
    res_1: str
    res_2: str
    component: str
    mutation_id: str | None = None
    n_rows: int
    n_samples: int
    mean_score: float
    sd_score: float
    min_score: float
    max_score: float
    threshold: float
    n_favourable: int
    fraction_favourable: float
    rank_by_mean_score: int


class ScoreSummaryResult(BaseModel):
    n_entities: int
    threshold: float
    min_samples: int
    preview_rows: list[ScoreSummaryRow]
    truncated: bool
    out_path: str | None = None
    provenance: ProvenanceEnvelope


class BlockBootstrapSeriesResult(BaseModel):
    mean: float
    ci_low: float = Field(
        description="Lower bound of nominal moving-block bootstrap CI; actual coverage can be lower for strongly autocorrelated or short series."
    )
    ci_high: float = Field(
        description="Upper bound of nominal moving-block bootstrap CI; actual coverage can be lower for strongly autocorrelated or short series."
    )
    naive_sem_comparison_only: float | None = Field(
        description="Naive i.i.d. SEM for comparison only; do NOT use as primary uncertainty for correlated trajectories."
    )
    n: int
    g: float = Field(description="Single-lag positive-prefix statistical inefficiency estimate (>= 1.0); depends on input row order.")
    n_eff: float = Field(description="Effective sample size n / g.")
    block_length: int
    g_backend: str
    warning: str
    provenance: ProvenanceEnvelope


class MetadataTemplateResult(BaseModel):
    format: Literal["yaml", "json"]
    template_content: str
    written_path: str | None = None
    provenance: ProvenanceEnvelope


class ArtifactCheckRow(BaseModel):
    path: str
    sha256: str
    bytes: int
    expected_sha256: str | None = None
    matched: bool | None = None


class ArtifactProvenanceResult(BaseModel):
    all_matched: bool | None = Field(
        description=(
            "True only when at least one expected SHA-256 digest was supplied and every checked digest matched; "
            "False if any mismatch occurred; None when no expected digests were supplied (hashes computed only, not verified)."
        )
    )
    n_checked: int = Field(description="Total number of files hashed.")
    n_verified: int = Field(description="Number of files compared against a caller-supplied expected SHA-256 digest.")
    n_mismatched: int = Field(description="Number of verified files whose SHA-256 did not match the expected digest.")
    files: list[ArtifactCheckRow]
    active_modules: list[str]
    reserved_modules: list[str]
    excluded_components: list[str]
    license: str
    provenance: ProvenanceEnvelope
