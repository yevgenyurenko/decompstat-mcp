"""Strict workspace allowlist sandboxing, read-only defaults, and bounded input guards."""

from __future__ import annotations

import gzip
import json
import re
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from typing import Any

import yaml

from .errors import DecompStatMCPError

# Default bounded ingestion caps to protect against oversized CSVs, gzip bombs,
# and abusive metadata sidecars while comfortably supporting large scientific tables.
DEFAULT_MAX_INPUT_MB = 256
DEFAULT_MAX_INPUT_BYTES = DEFAULT_MAX_INPUT_MB * 1024 * 1024
DEFAULT_MAX_METADATA_BYTES = 1 * 1024 * 1024  # 1 MiB

ALLOWED_DATASET_SUFFIXES = (".csv", ".csv.gz")
ALLOWED_METADATA_SUFFIXES = (".yaml", ".yml", ".json")

# Defense-in-depth blocklist for sensitive credential/config paths even if inside a broad root.
SENSITIVE_PATH_PARTS = frozenset({".ssh", ".gnupg", ".aws", ".kube", ".git", "gdoc-read"})
SENSITIVE_FILENAMES = frozenset(
    {
        ".env",
        ".envrc",
        ".htpasswd",
        "token.json",
        "oauth_token.json",
        "credentials.json",
        "client_secret.json",
        "service_account.json",
        "secrets.yaml",
        "secrets.yml",
        "secrets.json",
        "id_rsa",
        "id_rsa.pub",
        "id_ed25519",
        "id_ed25519.pub",
        "id_dsa",
        "id_dsa.pub",
        "id_ecdsa",
        "id_ecdsa.pub",
        ".netrc",
        ".npmrc",
        ".pypirc",
    }
)
SENSITIVE_SUFFIXES = frozenset({".pem", ".key", ".p12", ".pfx", ".kdbx"})

# Windows reserved DOS device names (disallowed as filename stems on all platforms for portability).
WINDOWS_RESERVED_DEVICES = frozenset(
    {
        "con",
        "conin$",
        "conout$",
        "prn",
        "aux",
        "nul",
        "com1",
        "com2",
        "com3",
        "com4",
        "com5",
        "com6",
        "com7",
        "com8",
        "com9",
        "lpt1",
        "lpt2",
        "lpt3",
        "lpt4",
        "lpt5",
        "lpt6",
        "lpt7",
        "lpt8",
        "lpt9",
    }
)

_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:(?:[\\/]|$)")
_UNSAFE_NETWORK_OR_DEVICE_PREFIXES = ("\\\\", "//", "\\/", "/\\")


def _check_sensitive(resolved: Path) -> None:
    lower_parts = {part.lower() for part in resolved.parts}
    # Strip trailing dots/spaces (Windows NTFS normalization defense-in-depth)
    name_low = resolved.name.lower().rstrip(". ")
    is_sensitive_name = (
        name_low in SENSITIVE_FILENAMES
        or name_low.startswith(".env.")
        or (name_low.startswith("client_secret") and name_low.endswith(".json"))
        or ("service_account" in name_low and name_low.endswith(".json"))
        or ("oauth" in name_low and "token" in name_low and name_low.endswith(".json"))
        or resolved.suffix.lower() in SENSITIVE_SUFFIXES
    )
    if (lower_parts & SENSITIVE_PATH_PARTS) or is_sensitive_name:
        raise DecompStatMCPError(
            "SENSITIVE_PATH_BLOCKED",
            f"Access to sensitive path is blocked: {resolved.name}",
            hint="Only scientific data and metadata files inside the workspace allowlist are accessible.",
        )


def _check_unsafe_network_and_device_paths(raw_path: str) -> None:
    """Reject UNC network shares and Windows device namespaces BEFORE any filesystem resolution or I/O."""
    if raw_path.startswith(_UNSAFE_NETWORK_OR_DEVICE_PREFIXES) or PureWindowsPath(raw_path).drive.startswith("\\"):
        raise DecompStatMCPError(
            "INVALID_PATH",
            "Network UNC paths and Windows device namespaces are not allowed.",
            hint="Use a local file path inside an explicitly configured --workspace directory.",
        )


def _check_ads_and_reserved_names(raw_path: str) -> None:
    """Reject NTFS Alternate Data Streams (':'), drive-relative paths, and Windows reserved device names."""
    stripped = raw_path[2:] if _WINDOWS_DRIVE_RE.match(raw_path) else raw_path
    if ":" in stripped:
        raise DecompStatMCPError(
            "INVALID_PATH",
            "File path must not contain ':' outside a Windows drive prefix.",
            hint="Use a standard workspace-relative or absolute file path without alternate data streams.",
        )
    for segment in re.split(r"[\\/]+", stripped):
        if not segment or segment in {".", ".."}:
            continue
        stem = segment.split(".", 1)[0].rstrip(" ").lower()
        if stem in WINDOWS_RESERVED_DEVICES:
            raise DecompStatMCPError(
                "INVALID_PATH",
                f"Reserved device name is not allowed in file path: {segment!r}",
                hint="Use a standard non-reserved filename.",
            )


def _is_within_any(resolved: Path, roots: tuple[Path, ...]) -> bool:
    for root in roots:
        try:
            resolved.relative_to(root)
            return True
        except ValueError:
            continue
    return False


def _sanitize_error_ref(raw_path: str) -> str:
    """Avoid echoing absolute host directories or UNC server/share names in error responses."""
    if raw_path.startswith(_UNSAFE_NETWORK_OR_DEVICE_PREFIXES) or PureWindowsPath(raw_path).drive.startswith("\\"):
        return "<unsafe-path>"
    p = Path(raw_path)
    if p.is_absolute() or _WINDOWS_DRIVE_RE.match(raw_path):
        return p.name or "<path>"
    return raw_path


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]], *, filename: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise DecompStatMCPError(
                "DUPLICATE_METADATA_KEY",
                f"Duplicate key {key!r} in metadata file {filename!r}.",
                hint="Remove duplicate metadata keys so scientific assertions (such as snapshots_shared_across_methods) are unambiguous.",
            )
        out[key] = value
    return out


def _validate_yaml_events(raw_text: str, *, filename: str) -> None:
    """Stream YAML events to reject anchors/aliases and duplicate mapping keys without expanding aliases."""
    stack: list[dict[str, Any]] = []
    for event in yaml.parse(raw_text, Loader=yaml.SafeLoader):
        if isinstance(event, yaml.AliasEvent):
            raise DecompStatMCPError(
                "UNSAFE_YAML_ALIAS",
                f"YAML aliases are disallowed in metadata file {filename!r}.",
                hint="Write explicit YAML values without &anchors or *aliases.",
            )
        if isinstance(event, yaml.NodeEvent) and event.anchor is not None:
            raise DecompStatMCPError(
                "UNSAFE_YAML_ALIAS",
                f"YAML anchors are disallowed in metadata file {filename!r}.",
                hint="Write explicit YAML values without &anchors or *aliases.",
            )
        if isinstance(event, yaml.NodeEvent) and event.tag is not None:
            raise DecompStatMCPError(
                "UNSAFE_YAML_TAG",
                f"Explicit YAML tags are disallowed in metadata file {filename!r}.",
                hint="Use plain untagged YAML scalars, mappings, and sequences in metadata sidecars.",
            )

        if isinstance(event, yaml.MappingStartEvent):
            if stack and stack[-1]["kind"] == "map":
                stack[-1]["expect_key"] = not stack[-1]["expect_key"]
            stack.append({"kind": "map", "expect_key": True, "seen": set()})
        elif isinstance(event, yaml.SequenceStartEvent):
            if stack and stack[-1]["kind"] == "map":
                stack[-1]["expect_key"] = not stack[-1]["expect_key"]
            stack.append({"kind": "seq"})
        elif isinstance(event, (yaml.MappingEndEvent, yaml.SequenceEndEvent)):
            if stack:
                stack.pop()
        elif isinstance(event, yaml.ScalarEvent):
            if stack and stack[-1]["kind"] == "map":
                top = stack[-1]
                if top["expect_key"]:
                    key = event.value
                    if key in top["seen"]:
                        raise DecompStatMCPError(
                            "DUPLICATE_METADATA_KEY",
                            f"Duplicate key {key!r} in metadata file {filename!r}.",
                            hint="Remove duplicate metadata keys so scientific assertions (such as snapshots_shared_across_methods) are unambiguous.",
                        )
                    top["seen"].add(key)
                    top["expect_key"] = False
                else:
                    top["expect_key"] = True


def _format_yaml_error_safely(exc: yaml.YAMLError, *, filename: str) -> str:
    """Format a YAML syntax error using only problem + line/column without echoing file source lines."""
    problem = getattr(exc, "problem", None) or "invalid YAML syntax"
    mark = getattr(exc, "problem_mark", None)
    if mark is not None:
        return f"Malformed YAML metadata file {filename!r} at line {mark.line + 1}, column {mark.column + 1}: {problem}."
    return f"Malformed YAML metadata file {filename!r}: {problem}."


@dataclass(frozen=True)
class WorkspaceSandbox:
    """Enforces workspace allowlists, anti-traversal checks, read-only defaults, and bounded ingestion."""

    read_roots: tuple[Path, ...]
    allow_write: bool = False
    write_roots: tuple[Path, ...] = ()
    max_input_bytes: int = DEFAULT_MAX_INPUT_BYTES
    max_metadata_bytes: int = DEFAULT_MAX_METADATA_BYTES

    @classmethod
    def create(
        cls,
        workspaces: list[str | Path] | None = None,
        *,
        allow_write: bool = False,
        output_dirs: list[str | Path] | None = None,
        max_input_bytes: int = DEFAULT_MAX_INPUT_BYTES,
        max_metadata_bytes: int = DEFAULT_MAX_METADATA_BYTES,
    ) -> WorkspaceSandbox:
        if max_input_bytes < 1:
            raise DecompStatMCPError(
                "INVALID_PARAMETER",
                f"max_input_bytes must be >= 1; got {max_input_bytes}.",
            )
        if max_metadata_bytes < 1:
            raise DecompStatMCPError(
                "INVALID_PARAMETER",
                f"max_metadata_bytes must be >= 1; got {max_metadata_bytes}.",
            )
        if not workspaces:
            raise DecompStatMCPError(
                "WORKSPACE_REQUIRED",
                "At least one workspace directory must be explicitly configured.",
                hint="Pass --workspace <dir> (repeatable) or set DECOMPSTAT_MCP_WORKSPACES.",
            )
        resolved_roots: list[Path] = []
        for item in workspaces:
            raw_item = str(item)
            _check_unsafe_network_and_device_paths(raw_item)
            p = Path(item).expanduser().resolve()
            if not p.exists() or not p.is_dir():
                raise DecompStatMCPError(
                    "INVALID_WORKSPACE_ROOT",
                    f"Workspace directory does not exist or is not a directory: {Path(item).name or '<workspace>'}",
                )
            resolved_roots.append(p)

        resolved_write: list[Path] = []
        if output_dirs:
            for item in output_dirs:
                raw_item = str(item)
                _check_unsafe_network_and_device_paths(raw_item)
                p = Path(item).expanduser().resolve()
                if not p.exists() or not p.is_dir():
                    raise DecompStatMCPError(
                        "INVALID_OUTPUT_ROOT",
                        f"Output directory does not exist or is not a directory: {Path(item).name or '<output_dir>'}",
                    )
                resolved_write.append(p)

        return cls(
            read_roots=tuple(dict.fromkeys(resolved_roots)),
            allow_write=bool(allow_write),
            write_roots=tuple(dict.fromkeys(resolved_write)),
            max_input_bytes=int(max_input_bytes),
            max_metadata_bytes=int(max_metadata_bytes),
        )

    def display_path(self, resolved: Path) -> str:
        """Return a clean workspace-relative POSIX path without exposing absolute host directories."""
        for idx, root in enumerate(self.read_roots):
            try:
                rel = resolved.relative_to(root).as_posix()
                return rel if len(self.read_roots) == 1 else f"workspace[{idx}]/{rel}"
            except ValueError:
                continue
        for idx, root in enumerate(self.write_roots):
            try:
                rel = resolved.relative_to(root).as_posix()
                return f"output/{rel}" if len(self.write_roots) == 1 else f"output[{idx}]/{rel}"
            except ValueError:
                continue
        return resolved.name

    def _normalize_candidate(self, raw_path: str, base_root: Path) -> Path:
        if not isinstance(raw_path, str) or not raw_path.strip():
            raise DecompStatMCPError("INVALID_PATH", "File path must be a non-empty string.")
        if "\x00" in raw_path:
            raise DecompStatMCPError("INVALID_PATH", "File path must not contain null bytes.")
        # Reject UNC network shares, device namespaces, ADS, and reserved device names BEFORE any Path/I/O call.
        _check_unsafe_network_and_device_paths(raw_path)
        _check_ads_and_reserved_names(raw_path)
        candidate = Path(raw_path).expanduser()
        if not candidate.is_absolute():
            candidate = base_root / candidate
        return candidate.resolve(strict=False)

    def resolve_read(self, raw_path: str) -> Path:
        """Resolve and authorize a readable file inside allowlisted read_roots."""
        resolved = self._normalize_candidate(raw_path, self.read_roots[0])
        safe_ref = _sanitize_error_ref(raw_path)
        if not _is_within_any(resolved, self.read_roots):
            raise DecompStatMCPError(
                "PATH_OUTSIDE_WORKSPACE",
                f"Read path resolves outside allowlisted workspace: {safe_ref!r}",
                hint="Provide a relative path inside an explicitly configured --workspace directory.",
            )
        _check_sensitive(resolved)
        if not resolved.exists():
            raise DecompStatMCPError(
                "FILE_NOT_FOUND",
                f"Input file does not exist: {safe_ref!r}",
                hint="Check the relative path inside your workspace.",
            )
        if not resolved.is_file():
            raise DecompStatMCPError(
                "INVALID_PATH",
                f"Input path is not a regular file: {safe_ref!r}",
            )
        return resolved

    def validate_dataset_file(self, resolved: Path) -> int:
        """Allow only .csv and .csv.gz datasets and enforce bounded raw/decompressed byte limits before pandas."""
        name_low = resolved.name.lower()
        if not name_low.endswith(ALLOWED_DATASET_SUFFIXES):
            raise DecompStatMCPError(
                "UNSUPPORTED_DATA_FORMAT",
                f"Unsupported dataset format for {resolved.name!r}; only .csv and .csv.gz files are accepted.",
                hint="Provide a plain UTF-8 .csv or gzip-compressed .csv.gz canonical DecompStat table.",
            )

        file_bytes = int(resolved.stat().st_size)
        if file_bytes > self.max_input_bytes:
            raise DecompStatMCPError(
                "INPUT_TOO_LARGE",
                f"Input file {resolved.name!r} ({file_bytes} bytes) exceeds limit ({self.max_input_bytes} bytes).",
                hint=(
                    "Increase --max-input-mb or DECOMPSTAT_MCP_MAX_INPUT_MB "
                    "if analyzing a legitimately larger scientific dataset."
                ),
            )

        if name_low.endswith(".csv.gz"):
            total_decompressed = 0
            try:
                with gzip.open(resolved, "rb") as gz:
                    while True:
                        chunk = gz.read(65536)
                        if not chunk:
                            break
                        total_decompressed += len(chunk)
                        if total_decompressed > self.max_input_bytes:
                            raise DecompStatMCPError(
                                "DECOMPRESSED_INPUT_TOO_LARGE",
                                (
                                    f"Decompressed stream for {resolved.name!r} exceeds limit "
                                    f"({self.max_input_bytes} bytes)."
                                ),
                                hint=(
                                    "Increase --max-input-mb or DECOMPSTAT_MCP_MAX_INPUT_MB "
                                    "if analyzing a legitimately larger compressed dataset."
                                ),
                            )
            except DecompStatMCPError:
                raise
            except PermissionError:
                raise DecompStatMCPError(
                    "PERMISSION_DENIED",
                    f"Permission denied while reading compressed file {resolved.name!r}.",
                    hint="Verify read permissions on the input file inside the workspace.",
                ) from None
            except (gzip.BadGzipFile, EOFError, OSError) as exc:
                reason = exc.strerror if isinstance(exc, OSError) and exc.strerror else "invalid or corrupted gzip stream"
                raise DecompStatMCPError(
                    "INVALID_PARAMETER",
                    f"Malformed or unreadable gzip file {resolved.name!r}: {reason}.",
                    hint="Verify the .csv.gz archive is valid and uncorrupted.",
                ) from None
            return total_decompressed

        return file_bytes

    def validate_metadata_file(self, resolved: Path) -> int:
        """Allow only .yaml/.yml/.json metadata sidecars, enforce size limit, block YAML aliases & duplicate keys."""
        suffix = resolved.suffix.lower()
        if suffix not in ALLOWED_METADATA_SUFFIXES:
            raise DecompStatMCPError(
                "UNSUPPORTED_METADATA_FORMAT",
                f"Unsupported metadata format for {resolved.name!r}; only .yaml, .yml, or .json are accepted.",
                hint="Provide a plain YAML (.yaml/.yml) or JSON (.json) metadata sidecar.",
            )

        file_bytes = int(resolved.stat().st_size)
        if file_bytes > self.max_metadata_bytes:
            raise DecompStatMCPError(
                "METADATA_TOO_LARGE",
                f"Metadata file {resolved.name!r} ({file_bytes} bytes) exceeds limit ({self.max_metadata_bytes} bytes).",
                hint="Metadata sidecars must be compact YAML/JSON documents.",
            )

        try:
            raw_text = resolved.read_text(encoding="utf-8")
        except PermissionError:
            raise DecompStatMCPError(
                "PERMISSION_DENIED",
                f"Permission denied while reading metadata file {resolved.name!r}.",
                hint="Verify read permissions on the metadata file inside the workspace.",
            ) from None
        except UnicodeDecodeError as exc:
            raise DecompStatMCPError(
                "INVALID_PARAMETER",
                f"Metadata file {resolved.name!r} is not valid UTF-8 (byte offset {exc.start}).",
                hint="Save the metadata sidecar using UTF-8 encoding.",
            ) from None

        if suffix in {".yaml", ".yml"}:
            try:
                _validate_yaml_events(raw_text, filename=resolved.name)
            except DecompStatMCPError:
                raise
            except yaml.YAMLError as exc:
                raise DecompStatMCPError(
                    "INVALID_PARAMETER",
                    _format_yaml_error_safely(exc, filename=resolved.name),
                    hint="Verify the metadata file is valid UTF-8 YAML without duplicate keys or aliases.",
                ) from None
        elif suffix == ".json":
            try:
                json.loads(
                    raw_text,
                    object_pairs_hook=lambda pairs: _reject_duplicate_json_keys(pairs, filename=resolved.name),
                )
            except DecompStatMCPError:
                raise
            except json.JSONDecodeError as exc:
                raise DecompStatMCPError(
                    "INVALID_PARAMETER",
                    f"Malformed JSON metadata file {resolved.name!r} at line {exc.lineno}, column {exc.colno}: {exc.msg}.",
                    hint="Verify the metadata file is valid UTF-8 JSON without duplicate keys.",
                ) from None

        return file_bytes

    def validate_input_size(self, resolved: Path) -> int:
        """Backward-compatible wrapper validating dataset file format and size limits."""
        return self.validate_dataset_file(resolved)

    def resolve_write(
        self,
        raw_path: str,
        *,
        forbid_paths: tuple[Path, ...] = (),
        allow_overwrite: bool = False,
    ) -> Path:
        """Resolve and authorize a writable output file path (requires allow_write=True).

        Existing files and active input paths are never silently overwritten.
        """
        if not self.allow_write:
            raise DecompStatMCPError(
                "WRITE_DISABLED_READONLY_MODE",
                "File export (out_path) is disabled because the server is running in read-only mode.",
                hint="Restart the server with --allow-write (and optionally --output-dir <dir>), or omit out_path for inline results.",
            )
        roots = self.write_roots if self.write_roots else self.read_roots
        resolved = self._normalize_candidate(raw_path, roots[0])
        safe_ref = _sanitize_error_ref(raw_path)
        if not _is_within_any(resolved, roots):
            raise DecompStatMCPError(
                "PATH_OUTSIDE_WORKSPACE",
                f"Write path resolves outside allowlisted write directories: {safe_ref!r}",
                hint="Choose an output path inside a configured --output-dir or --workspace.",
            )
        _check_sensitive(resolved)
        if resolved in forbid_paths:
            raise DecompStatMCPError(
                "OUTPUT_COLLIDES_WITH_INPUT",
                f"Refusing to write output onto an active input file: {safe_ref!r}",
                hint="Choose a distinct output filename that does not match any input dataset or metadata file.",
            )
        if not allow_overwrite and resolved.exists():
            raise DecompStatMCPError(
                "OUTPUT_FILE_EXISTS",
                f"Refusing to overwrite existing file: {safe_ref!r}",
                hint="Choose a new output filename; existing files are never silently overwritten.",
            )
        return resolved
