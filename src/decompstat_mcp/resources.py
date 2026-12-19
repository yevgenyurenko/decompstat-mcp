"""Read-only MCP resources documenting schemas, conventions, and licensing boundaries."""

from __future__ import annotations

import json

import decompstat
from decompstat.schema import (
    DEFAULT_COMPONENT,
    OPTIONAL_COLUMNS,
    REQUIRED_COLUMNS,
    VALID_SCHEMA_VERSIONS,
    VALID_SIGN_CONVENTIONS,
    VALID_UNITS,
)
from fastmcp import FastMCP

from decompstat_mcp import __version__ as MCP_VERSION


def register_resources(mcp: FastMCP) -> None:
    """Register static read-only scientific contract resources."""

    @mcp.resource("decompstat://schema/canonical-v0.1", mime_type="application/json")
    def canonical_schema_resource() -> str:
        """Canonical DecompStat v0.1 table schema and metadata rules."""
        payload = {
            "schema_version": sorted(VALID_SCHEMA_VERSIONS),
            "required_columns": REQUIRED_COLUMNS,
            "optional_columns": OPTIONAL_COLUMNS,
            "default_component": DEFAULT_COMPONENT,
            "unique_key": [
                "system_id",
                "state_id",
                "method_id",
                "sample_id",
                "res_1",
                "res_2",
                "component",
            ],
            "valid_energy_units": sorted(VALID_UNITS),
            "valid_sign_conventions": sorted(VALID_SIGN_CONVENTIONS),
            "pairing_rule": (
                "Paired comparisons require metadata.snapshots_shared_across_methods=true "
                "asserting that identical sample_id values denote the exact same physical snapshots."
            ),
            "time_series_rule": (
                "Bootstrap analyses require a single (system_id, state_id, method_id) group, "
                "a single replica_id, a rectangular sample_id x (res_1, res_2, component) grid, "
                "and chronologically ordered unique trajectory rows (non-monotonic or duplicate frame_id/time_ps triggers a warning)."
            ),
            "replica_pooling_rule": (
                "ds1_rank_agreement rejects ambiguous multi-replica or mixed missing/explicit replica_id selections by default; "
                "set allow_replica_pooling=true to explicitly average across replicas with provenance disclosure."
            ),
        }
        return json.dumps(payload, indent=2)

    @mcp.resource("decompstat://conventions/units-and-signs", mime_type="application/json")
    def conventions_resource() -> str:
        """Units, sign conventions, ranking definitions, and estimator boundaries."""
        payload = {
            "energy_units": ["kcal/mol", "kJ/mol"],
            "sign_convention": "negative_is_stabilizing",
            "paired_difference": "target - ref (computed per matching physical snapshot and residue pair; negative diff means target is more stabilizing)",
            "hotspot_ranking": "dense rank ascending (more negative mean energy receives rank 1)",
            "uncertainty_estimator": (
                "Nominal percentile moving-block bootstrap CI with block length ceil(g) from single-lag positive-prefix "
                "integrated autocorrelation estimate (retained g_backend label: initial_positive_sequence). "
                "Actual CI coverage can be lower than the nominal level for strongly autocorrelated or short trajectories. "
                "Input rows MUST already be chronologically ordered; rows are never silently reordered. "
                "naive_sem is reported for comparison only."
            ),
            "multiplicity_and_pvalues": (
                "Per-pair ci_excludes_zero and aggregate n_ci_excludes_zero apply NO multiple-testing correction. "
                "spearman_pvalue assumes independent observations across residue pairs, which generally does not hold "
                "for coupled molecular interactions."
            ),
            "scientific_scope": (
                "DecompStat performs statistical comparison and rank-stability auditing of precomputed "
                "decomposition tables. It does not compute energies, run MD/QM, or validate experimental affinity."
            ),
        }
        return json.dumps(payload, indent=2)

    @mcp.resource("decompstat://licensing/scope", mime_type="application/json")
    def licensing_resource() -> str:
        """Licensing, provenance, and module availability scope."""
        payload = {
            "decompstat_mcp_version": MCP_VERSION,
            "decompstat_backend_version": decompstat.__version__,
            "license": "MIT",
            "active_modules": ["stats (DecompStat-1)"],
            "reserved_modules": ["polar (DecompStat-2 MIT — reserved for a future release)"],
            "excluded_components": [
                "AmberTools22 GPL-3.0 GB8 components",
                "Unlicensed upstream third-party trajectories (e.g., PC1/p17 Figshare)",
                "Unpublished primary research datasets",
            ],
            "upstream_dois": {
                "decompstat_software_v1_0_1": "10.5281/zenodo.23954247",
                "decompstat_rc5_dataset": "10.5281/zenodo.24034056",
                "decompstat_repro_archive_v1_0_2": "10.5281/zenodo.22045660",
                "diclofenac_cox2_source_trajectories": "10.6084/m9.figshare.30675641.v1",
                "chemrxiv_preprint_v2": "10.26434/chemrxiv.15007333/v2",
            },
        }
        return json.dumps(payload, indent=2)
