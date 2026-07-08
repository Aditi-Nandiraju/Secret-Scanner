"""
scanner.py
Core scanning engine: walks files (or reads diff/blob content) and applies
pattern + entropy detectors, producing structured Finding objects.
"""

import os
import fnmatch
from dataclasses import dataclass, field
from typing import List, Optional

from .patterns import COMPILED_PATTERNS, ALLOWLIST_HINTS
from .entropy import find_entropy_matches

# Directories we never want to descend into.
DEFAULT_EXCLUDE_DIRS = {
    ".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build",
    ".tox", ".mypy_cache", "target", ".idea", ".vscode", "vendor",
}

# File extensions that are essentially never going to contain source secrets
# (binaries, media, fonts) -- skipped to save time / avoid noise.
BINARY_EXT_SKIP = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".pdf", ".woff", ".woff2",
    ".ttf", ".eot", ".zip", ".tar", ".gz", ".7z", ".exe", ".dll", ".so", ".dylib",
    ".mp4", ".mp3", ".mov", ".class", ".jar", ".pyc",
}

MAX_FILE_SIZE_BYTES = 5 * 1024 * 1024  # 5 MB safety cap per file


@dataclass
class Finding:
    file_path: str
    line_number: int
    secret_type: str
    severity: str
    matched_snippet: str          # redacted preview
    raw_line_preview: str         # redacted full line
    source: str = "pattern"       # "pattern" or "entropy"
    commit: Optional[str] = None  # git commit hash, if scanning history


def redact(value: str, keep: int = 4) -> str:
    """Redact a secret value, keeping a few edge characters for identification."""
    if len(value) <= keep * 2:
        return "*" * len(value)
    return f"{value[:keep]}{'*' * (len(value) - keep * 2)}{value[-keep:]}"


def _is_allowlisted(line: str) -> bool:
    lower = line.lower()
    return any(hint.lower() in lower for hint in ALLOWLIST_HINTS)


def _redact_line(line: str, secret_value: str) -> str:
    if secret_value and secret_value in line:
        return line.replace(secret_value, redact(secret_value))
    return line.strip()


def scan_text(content: str, file_path: str, commit: Optional[str] = None,
              use_entropy: bool = True) -> List[Finding]:
    """Scan a chunk of text content line-by-line and return Finding objects."""
    findings: List[Finding] = []

    for lineno, line in enumerate(content.splitlines(), start=1):
        if not line.strip():
            continue
        if _is_allowlisted(line):
            continue

        # 1. Known vendor / format patterns
        for name, regex, severity in COMPILED_PATTERNS:
            m = regex.search(line)
            if m:
                matched = m.group(0)
                findings.append(Finding(
                    file_path=file_path,
                    line_number=lineno,
                    secret_type=name,
                    severity=severity,
                    matched_snippet=redact(matched),
                    raw_line_preview=_redact_line(line, matched),
                    source="pattern",
                    commit=commit,
                ))

        # 2. Entropy-based generic detection (catches unknown key formats)
        if use_entropy:
            for value, context in find_entropy_matches(line):
                findings.append(Finding(
                    file_path=file_path,
                    line_number=lineno,
                    secret_type=f"High-Entropy Secret ({context})",
                    severity="MEDIUM",
                    matched_snippet=redact(value),
                    raw_line_preview=_redact_line(line, value),
                    source="entropy",
                    commit=commit,
                ))

    return findings


def _should_skip_dir(dirname: str, exclude_dirs) -> bool:
    return dirname in exclude_dirs


def _should_skip_file(path: str, exclude_globs) -> bool:
    ext = os.path.splitext(path)[1].lower()
    if ext in BINARY_EXT_SKIP:
        return True
    for pattern in exclude_globs:
        if fnmatch.fnmatch(path, pattern):
            return True
    return False


def scan_path(root: str, exclude_dirs=None, exclude_globs=None,
              use_entropy: bool = True) -> List[Finding]:
    """
    Recursively scan a directory (or a single file) on disk.
    """
    exclude_dirs = set(exclude_dirs) if exclude_dirs else set(DEFAULT_EXCLUDE_DIRS)
    exclude_globs = exclude_globs or []

    findings: List[Finding] = []

    if os.path.isfile(root):
        candidates = [root]
    else:
        candidates = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if not _should_skip_dir(d, exclude_dirs)]
            for fn in filenames:
                candidates.append(os.path.join(dirpath, fn))

    for path in candidates:
        if _should_skip_file(path, exclude_globs):
            continue
        try:
            if os.path.getsize(path) > MAX_FILE_SIZE_BYTES:
                continue
        except OSError:
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
        except (OSError, UnicodeDecodeError):
            continue

        rel_path = os.path.relpath(path, root if os.path.isdir(root) else os.path.dirname(root) or ".")
        findings.extend(scan_text(content, rel_path, use_entropy=use_entropy))

    return findings
