"""Whole-repository forensic hygiene gate: verify zero GPL-3.0 code, private paths, credentials, or internal jargon."""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

SKIP_DIR_NAMES = frozenset({".venv", ".git", "__pycache__", "build", "dist", ".pytest_cache", ".ruff_cache"})
SCAN_SUFFIXES = frozenset({".py", ".md", ".toml", ".cff", ".yaml", ".yml", ".txt", ".json", ".lock"})

# Constructed dynamically so this test file never embeds literal forbidden strings itself.
FORBIDDEN_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("gpl_neck_max_pos", re.compile("neck" + "MaxPos")),
    ("gpl_neck_max_val", re.compile("neck" + "MaxVal")),
    ("gpl_gbneckcut", re.compile("GBNECK" + "CUT")),
    ("gpl_micro04_header", re.compile("micro04_" + r"gbneck\.h")),
    ("private_google_doc", re.compile(r"docs\.google" + r"\.com/document/d/")),
    ("private_google_drive", re.compile(r"drive\.google" + r"\.com/(?:file|drive)/")),
    ("unix_home_user_path", re.compile(r"/ho" + r"me/[A-Za-z0-9._-]+/")),
    ("macos_user_path", re.compile(r"/Use" + r"rs/[A-Za-z0-9._-]+/")),
    ("wsl_windows_user_path", re.compile(r"/mnt/[a-z]/Use" + r"rs/")),
    ("windows_user_path", re.compile(r"[A-Za-z]:\\Use" + r"rs\\[^\\\s\"']+")),
    ("oauth_client_secret_id", re.compile(r"client_secret_" + r"[A-Za-z0-9]{8,}")),
    ("oauth_refresh_token_json", re.compile(r'"refresh_' + r'token"\s*:')),
    ("private_key_header", re.compile("-----BEGIN (?:RSA |OPENSSH |EC )?" + "PRIVATE KEY-----")),
    ("github_pat", re.compile("ghp_" + r"[0-9A-Za-z]{36}")),
    ("internal_phase_label", re.compile(r"\bPhase\s+" + r"2[A-F]\b")),
    ("internal_decision_ref", re.compile(r"\bdecisions?\s+" + r"D[1-7]\b")),
]


def _iter_repo_text_files() -> list[Path]:
    files: list[Path] = []
    for path in sorted(REPO_ROOT.rglob("*")):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(REPO_ROOT).parts
        if any(part in SKIP_DIR_NAMES or part.endswith(".egg-info") for part in rel_parts):
            continue
        if path.suffix.lower() in SCAN_SUFFIXES:
            files.append(path)
    return files


def test_whole_repo_forensic_hygiene():
    """Scan all source, test, example, CI, and documentation files in the repository."""
    violations: list[str] = []
    for path in _iter_repo_text_files():
        text = path.read_text(encoding="utf-8", errors="replace")
        rel = path.relative_to(REPO_ROOT).as_posix()
        for label, pattern in FORBIDDEN_PATTERNS:
            for match in pattern.finditer(text):
                violations.append(f"{rel}: [{label}] matched {match.group(0)!r}")
    assert not violations, "Forensic hygiene violations found:\n" + "\n".join(violations)


def test_no_gpl_files_in_repo():
    for path in REPO_ROOT.rglob("*"):
        rel_parts = path.relative_to(REPO_ROOT).parts
        if any(part in SKIP_DIR_NAMES or part.endswith(".egg-info") for part in rel_parts):
            continue
        name = path.name.lower()
        assert ("gb" + "neck") not in name, f"GPL-3.0 file forbidden in MIT repo: {path}"
        assert ("gb8_scoped_" + "replay") not in name, f"GPL-3.0 file forbidden in MIT repo: {path}"
