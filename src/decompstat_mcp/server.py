"""Composable FastMCP root server and CLI entrypoint for decompstat-mcp."""

from __future__ import annotations

import argparse
import ipaddress
import os
import re
import sys
import warnings
from pathlib import Path
from typing import Annotated, Literal

import decompstat
import fastmcp
from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import Field

from decompstat_mcp import __version__ as MCP_VERSION
from decompstat_mcp.core.errors import DecompStatMCPError, map_exception
from decompstat_mcp.core.sandbox import DEFAULT_MAX_INPUT_MB, WorkspaceSandbox
from decompstat_mcp.prompts import register_prompts
from decompstat_mcp.resources import register_resources
from decompstat_mcp.stats.bindings import run_verify_artifact_provenance
from decompstat_mcp.stats.mcp_tools import create_stats_server
from decompstat_mcp.stats.models import ArtifactProvenanceResult

READ_ONLY_ANNOTATIONS = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=False,
)


MIN_HTTP_FASTMCP_VERSION = (4, 2, 9)
_VERSION_RE = re.compile(r"^\s*(\d+)\.(\d+)\.(\d+)(.*)\s*$")


def validate_fastmcp_http_version(version_str: str | None = None) -> None:
    """Enforce fastmcp >= 4.2.9 at runtime before starting streamable-http transport."""
    raw = str(version_str if version_str is not None else getattr(fastmcp, "__version__", "")).strip()
    m = _VERSION_RE.match(raw)
    is_safe = False
    if m:
        ver_tuple = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
        suffix = m.group(4).lower()
        is_prerelease = bool(re.match(r"^(?:a|b|rc|\.?dev)", suffix))
        if ver_tuple > MIN_HTTP_FASTMCP_VERSION or (ver_tuple == MIN_HTTP_FASTMCP_VERSION and not is_prerelease):
            is_safe = True
    if not is_safe:
        raise DecompStatMCPError(
            "UNSAFE_HTTP_FASTMCP_VERSION",
            (
                "Streamable HTTP transport requires fastmcp>=4.2.9 for Host/Origin DNS-rebinding "
                f"protection; found fastmcp=={raw or 'unknown'}."
            ),
            hint="Upgrade fastmcp to >=4.2.9,<5.0 or use the default --transport stdio.",
        )


def validate_http_bind_host(host: str) -> str:
    """Restrict unauthenticated streamable-http transport strictly to loopback hosts."""
    cleaned = host.strip()
    if cleaned.lower() == "localhost":
        return cleaned
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        addr = None
    if addr is not None and addr.is_loopback:
        return cleaned
    raise DecompStatMCPError(
        "UNSAFE_HTTP_BIND",
        f"Refusing to bind unauthenticated streamable-http transport to non-loopback host {host!r}.",
        hint=(
            "Use stdio (default) or bind streamable-http strictly to a loopback address "
            "(127.0.0.1, ::1, or localhost). For remote access, front a loopback instance with "
            "an authenticated TLS reverse proxy enforcing Origin validation."
        ),
    )


def create_server(
    sandbox: WorkspaceSandbox,
    *,
    modules: tuple[str, ...] = ("stats",),
) -> FastMCP:
    """Build the root composable decompstat-mcp FastMCP server."""
    active: list[str] = []
    for mod in modules:
        m = mod.strip().lower()
        if m == "stats":
            active.append("stats")
        elif m == "polar":
            raise DecompStatMCPError(
                "MODULE_RESERVED",
                "The 'polar' (DecompStat-2) module is reserved for a future release and is not active in this version.",
                hint="Start the server with --modules stats.",
            )
        else:
            raise DecompStatMCPError(
                "INVALID_MODULE",
                f"Unknown module {mod!r}. Available: ['stats']. Reserved: ['polar'].",
            )

    root = FastMCP(
        name="decompstat-mcp",
        version=MCP_VERSION,
        instructions=(
            f"Deterministic scientific MCP server for DecompStat-1 (decompstat=={decompstat.__version__}). "
            "All statistical calculations execute in validated Python/NumPy/SciPy code. "
            "Respect units, sign conventions (negative_is_stabilizing; rank 1 = most negative), "
            "snapshot-pairing assertions, single-replica rules, chronological trajectory ordering, "
            "and autocorrelation warnings."
        ),
    )

    if "stats" in active:
        root.mount(create_stats_server(sandbox))

    @root.tool(annotations=READ_ONLY_ANNOTATIONS)
    def ds_verify_artifact_provenance(
        paths: Annotated[list[str], Field(min_length=1, description="List of file paths inside allowlisted workspaces to hash/verify.")],
        expected_sha256: Annotated[
            dict[str, str] | None,
            Field(description="Optional mapping of path or filename to expected SHA-256 hex digest."),
        ] = None,
    ) -> ArtifactProvenanceResult:
        """Compute and optionally verify SHA-256 checksums of workspace files and report active module/license manifest."""
        try:
            return run_verify_artifact_provenance(
                sandbox,
                paths=paths,
                expected_sha256=expected_sha256,
                active_modules=active,
            )
        except Exception as exc:
            raise ToolError(map_exception(exc).format_for_tool()) from None

    register_resources(root)
    register_prompts(root)
    return root


def _parse_env_workspaces() -> list[str]:
    raw = os.environ.get("DECOMPSTAT_MCP_WORKSPACES", "").strip()
    if not raw:
        return []
    return [part.strip() for part in raw.split(os.pathsep) if part.strip()]


def _parse_env_max_input_mb() -> int:
    raw = os.environ.get("DECOMPSTAT_MCP_MAX_INPUT_MB", "").strip()
    if not raw:
        return DEFAULT_MAX_INPUT_MB
    try:
        val = int(raw)
    except ValueError as exc:
        raise DecompStatMCPError(
            "INVALID_PARAMETER",
            f"DECOMPSTAT_MCP_MAX_INPUT_MB must be a positive integer; got {raw!r}.",
        ) from exc
    if val < 1:
        raise DecompStatMCPError(
            "INVALID_PARAMETER",
            f"DECOMPSTAT_MCP_MAX_INPUT_MB must be >= 1; got {val}.",
        )
    return val


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="decompstat-mcp",
        description="Open scientific MCP server wrapping validated DecompStat v1.0.1.",
    )
    parser.add_argument("--version", action="version", version=f"decompstat-mcp {MCP_VERSION}")
    parser.add_argument(
        "--workspace",
        action="append",
        default=None,
        help="Allowlisted workspace directory (repeatable; required unless DECOMPSTAT_MCP_WORKSPACES is set).",
    )
    parser.add_argument(
        "--allow-write",
        action="store_true",
        default=os.environ.get("DECOMPSTAT_MCP_ALLOW_WRITE", "").strip().lower() in {"1", "true", "yes"},
        help=(
            "Enable creating new output reports (out_path) inside allowlisted workspace/output directories. "
            "Disabled (read-only) by default; existing files are never overwritten."
        ),
    )
    parser.add_argument(
        "--output-dir",
        action="append",
        default=None,
        help="Optional dedicated write-allowlisted output directory (repeatable; requires --allow-write).",
    )
    parser.add_argument(
        "--max-input-mb",
        type=int,
        default=None,
        help=(
            f"Maximum uncompressed/decompressed input file size in MiB before ingestion "
            f"(default: DECOMPSTAT_MCP_MAX_INPUT_MB or {DEFAULT_MAX_INPUT_MB} MiB)."
        ),
    )
    parser.add_argument(
        "--modules",
        default="stats",
        help="Comma-separated scientific modules to mount (default: 'stats'; 'polar' reserved for a future release).",
    )
    parser.add_argument(
        "--transport",
        choices=["stdio", "streamable-http"],
        default="stdio",
        help="MCP transport protocol (default: stdio).",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Loopback bind host for streamable-http transport (127.0.0.1, ::1, or localhost only).",
    )
    parser.add_argument("--port", type=int, default=8765, help="Bind port for streamable-http transport.")
    return parser


def main(argv: list[str] | None = None) -> int:
    # Keep stdout strictly clean for MCP stdio JSON-RPC framing.
    warnings.simplefilter("default")
    original_showwarning = warnings.showwarning

    def _stderr_warning(message, category, filename, lineno, file=None, line=None):
        original_showwarning(message, category, filename, lineno, file=sys.stderr, line=line)

    warnings.showwarning = _stderr_warning

    parser = build_arg_parser()
    args = parser.parse_args(argv)

    workspaces: list[str | Path] = args.workspace or _parse_env_workspaces()
    modules = tuple(m.strip() for m in args.modules.split(",") if m.strip())

    try:
        max_input_mb = args.max_input_mb if args.max_input_mb is not None else _parse_env_max_input_mb()
        if max_input_mb < 1:
            raise DecompStatMCPError("INVALID_PARAMETER", f"--max-input-mb must be >= 1; got {max_input_mb}.")
        if args.transport == "streamable-http":
            validate_http_bind_host(args.host)
            validate_fastmcp_http_version()
        sandbox = WorkspaceSandbox.create(
            workspaces=workspaces,
            allow_write=bool(args.allow_write),
            output_dirs=args.output_dir,
            max_input_bytes=max_input_mb * 1024 * 1024,
        )
        server = create_server(sandbox, modules=modules)
    except DecompStatMCPError as exc:
        print(exc.format_for_tool(), file=sys.stderr)
        return 2

    transport: Literal["stdio", "streamable-http"] = args.transport
    if transport == "stdio":
        server.run(transport="stdio", show_banner=False)
    else:
        server.run(transport="streamable-http", host=args.host, port=args.port, show_banner=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
