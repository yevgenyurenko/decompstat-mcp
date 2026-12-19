"""Guided MCP prompts enforcing scientifically rigorous DecompStat workflows."""

from __future__ import annotations

from fastmcp import FastMCP


def register_prompts(mcp: FastMCP) -> None:
    """Register domain-grounded scientific workflow prompts."""

    @mcp.prompt()
    def audit_protocol_sensitivity(
        data_path: str,
        metadata_path: str = "",
    ) -> str:
        """Guide an AI assistant through a complete, safeguarded DecompStat-1 protocol sensitivity audit."""
        meta_clause = f" with metadata sidecar `{metadata_path}`" if metadata_path else ""
        return (
            f"Audit the residue interaction-energy decomposition dataset at `{data_path}`{meta_clause} "
            "using DecompStat-1 MCP tools:\n"
            "1. Call `ds1_validate_dataset` first to verify schema v0.1 compliance, energy units, and snapshot pairing assertion.\n"
            "2. Call `ds1_summarize_inventory` to list exact `(system_id, state_id, method_id, component)` groups and sample counts.\n"
            "3. For cross-protocol hotspot comparison, call `ds1_rank_agreement` on the common residue-pair universe.\n"
            "4. ONLY if `snapshots_shared_across_methods=true` is asserted in metadata, call `ds1_paired_comparison` "
            "(reporting exact `target - ref` sign, moving-block bootstrap 95% CIs, `g`, `n_eff`, and all warnings).\n"
            "5. Call `ds1_rank_stability` for each protocol of interest to report median ranks, 95% rank CIs, and `top_k_probability`.\n"
            "Scientific guardrails: never compute statistics manually in prose, never use `naive_sem` as primary uncertainty, "
            "never pool independent replicas into one time series, and never interpret protocol agreement as experimental accuracy."
        )
