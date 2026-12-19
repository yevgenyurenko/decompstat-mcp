"""Tier 4 tests: FastMCP in-memory protocol conformance and live stdio JSON-RPC framing."""

from __future__ import annotations

import json
import subprocess
import sys

import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

from decompstat_mcp.core.sandbox import WorkspaceSandbox
from decompstat_mcp.server import create_server

EXPECTED_TOOLS = {
    "ds1_validate_dataset",
    "ds1_summarize_inventory",
    "ds1_paired_comparison",
    "ds1_rank_stability",
    "ds1_rank_agreement",
    "ds1_score_summary",
    "ds1_block_bootstrap_series",
    "ds1_generate_metadata_template",
    "ds_verify_artifact_provenance",
}


@pytest.mark.asyncio
async def test_fastmcp_inmemory_protocol_conformance(readonly_sandbox: WorkspaceSandbox, synthetic_workspace):
    _, csv_path, meta_path = synthetic_workspace
    server = create_server(readonly_sandbox, modules=("stats",))

    async with Client(server) as client:
        tools = await client.list_tools()
        names = {t.name for t in tools}
        assert names == EXPECTED_TOOLS

        # Every tool must declare an output_schema and ToolAnnotations
        for t in tools:
            assert t.output_schema is not None, f"{t.name} missing output_schema"
            assert t.annotations is not None, f"{t.name} missing ToolAnnotations"

        # Resources and prompts registered
        resources = await client.list_resources()
        uris = {str(r.uri) for r in resources}
        assert {
            "decompstat://schema/canonical-v0.1",
            "decompstat://conventions/units-and-signs",
            "decompstat://licensing/scope",
        }.issubset(uris)

        prompts = await client.list_prompts()
        assert "audit_protocol_sensitivity" in {p.name for p in prompts}

        # Structured content call: validate
        res_val = await client.call_tool(
            "ds1_validate_dataset",
            {"data_path": str(csv_path), "metadata_path": str(meta_path), "require_snapshot_assertion": True},
        )
        assert res_val.is_error is False
        assert res_val.structured_content is not None
        assert res_val.structured_content["valid"] is True
        assert res_val.structured_content["n_rows"] == 720
        assert res_val.structured_content["provenance"]["backend_package"] == "decompstat==1.0.1"

        # Structured content call: rank agreement
        res_ra = await client.call_tool(
            "ds1_rank_agreement",
            {
                "data_path": str(csv_path),
                "metadata_path": str(meta_path),
                "group_a": "method_id=GB_IGB2",
                "group_b": "method_id=GB_IGB5",
                "top_k": 3,
            },
        )
        assert res_ra.structured_content["n_common_pairs"] == 6
        assert res_ra.structured_content["top_k_jaccard"] == 1.0

        # Error call: path traversal raises ToolError with actionable code
        with pytest.raises(ToolError, match="PATH_OUTSIDE_WORKSPACE"):
            await client.call_tool("ds1_validate_dataset", {"data_path": "../outside.csv"})

        # Error call: read-only write blocked
        with pytest.raises(ToolError, match="WRITE_DISABLED_READONLY_MODE"):
            await client.call_tool(
                "ds1_summarize_inventory",
                {"data_path": str(csv_path), "out_path": "out.csv"},
            )


def test_live_stdio_jsonrpc_framing_zero_stdout_pollution(synthetic_workspace):
    """Spawn the real CLI over stdio and assert every stdout line is strictly valid JSON-RPC."""
    ws, csv_path, meta_path = synthetic_workspace
    proc = subprocess.Popen(
        [sys.executable, "-m", "decompstat_mcp.server", "--workspace", str(ws), "--modules", "stats"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdin is not None and proc.stdout is not None

    def send(obj: dict) -> None:
        assert proc.stdin is not None
        proc.stdin.write(json.dumps(obj) + "\n")
        proc.stdin.flush()

    def recv() -> dict:
        assert proc.stdout is not None
        line = proc.stdout.readline()
        assert line.strip(), "Unexpected EOF from MCP stdio server"
        parsed = json.loads(line)  # Must not raise JSONDecodeError (zero stdout pollution)
        assert parsed.get("jsonrpc") == "2.0"
        return parsed

    try:
        send(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "pytest-stdio", "version": "1.0"},
                },
            }
        )
        r1 = recv()
        assert r1["id"] == 1 and "result" in r1

        send({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})

        send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        r2 = recv()
        assert r2["id"] == 2 and len(r2["result"]["tools"]) == len(EXPECTED_TOOLS)

        send(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "ds1_validate_dataset",
                    "arguments": {"data_path": str(csv_path), "metadata_path": str(meta_path)},
                },
            }
        )
        r3 = recv()
        assert r3["id"] == 3 and r3["result"]["isError"] is False
        assert r3["result"]["structuredContent"]["valid"] is True
    finally:
        proc.stdin.close()
        proc.wait(timeout=15)
    assert proc.returncode == 0
