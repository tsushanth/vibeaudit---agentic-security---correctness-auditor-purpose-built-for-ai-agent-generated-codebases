"""Hardcoded-secret check: regex scan for common credential shapes."""

import math
import os
import re
from collections import Counter
from pathlib import Path

from ..report import Finding, is_ignored

# Number of findings skipped via `vibeaudit:ignore` during the last check() call.
suppressed_count = 0

_SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}

# Files larger than this are skipped (generated bundles, lockfiles, dumps).
# Kept generous on purpose: a secret inside a bigger file would be missed.
MAX_FILE_BYTES = 1024 * 1024
# A NUL byte in the first chunk marks a file as binary; binary files are skipped.
_BINARY_SNIFF_BYTES = 8192


def _is_scannable(file_path):
    try:
        if file_path.stat().st_size > MAX_FILE_BYTES:
            return False
        with open(file_path, "rb") as fh:
            return b"\0" not in fh.read(_BINARY_SNIFF_BYTES)
    except OSError:
        return False


def iter_source_files(root, suffixes=None):
    """Yield text files under root in sorted order.

    Prunes _SKIP_DIRS before descending, so vendored trees are never walked,
    and skips files over MAX_FILE_BYTES or with a NUL byte in the first 8 KB.
    If suffixes is given, only files with one of those suffixes are yielded.
    """
    for dirpath, dirnames, files in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        for name in sorted(files):
            file_path = Path(dirpath) / name
            if suffixes is not None and file_path.suffix not in suffixes:
                continue
            if file_path.is_file() and _is_scannable(file_path):
                yield file_path

_PATTERNS = [
    ("aws access key id", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("private key", re.compile(r"-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    ("slack token", re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,48}")),
    ("github token", re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}")),
]

# Variable name containing a secret keyword, optionally with `_`/`-` separated
# prefixes (OPENAI_API_KEY, DB_PASSWORD). Only known secret suffixes are allowed
# (SECRET_KEY, CLIENT_SECRET_TOKEN), so names that describe a secret rather than
# hold one (TOKEN_URL, PASSWORD_RESET_PATH, SECRET_NAME) don't match.
_NAME = (
    r"\b(?:[A-Za-z0-9]+[_-])*"
    r"(api[_-]?key|secret|password|passwd|token|access[_-]?key)"
    r"(?:[_-](?:key|secret|token))?\b"
)

_ASSIGNMENT_RE = re.compile(rf"""(?i){_NAME}\s*[:=]\s*["']([^"']{{16,}})["']""")

# Unquoted NAME=value lines; only applied to .env files.
_ENV_ASSIGNMENT_RE = re.compile(
    rf"""(?i)^\s*(?:export\s+)?{_NAME}\s*=\s*([^\s"'#]{{16,}})\s*(?:#.*)?$"""
)

_ENV_TEMPLATE_NAMES = {".env.example", ".env.sample"}

_PLACEHOLDER_RE = re.compile(
    r"(?i)^(changeme|your[_-].*|example.*|xxx+|placeholder.*|\.\.\.|<.*>|\$\{.*\}|none|null|test.*)$"
)

_ENTROPY_THRESHOLD = 3.5


def _shannon_entropy(value):
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((n / length) * math.log2(n / length) for n in counts.values())


def _is_env_file(file_path):
    name = file_path.name
    if name in _ENV_TEMPLATE_NAMES:
        return False
    return name == ".env" or name.startswith(".env.")


def _scan_line(line, rel, lineno, env_file=False):
    findings = []
    for label, pattern in _PATTERNS:
        if pattern.search(line):
            findings.append(Finding(
                category="secret",
                severity="high",
                file=rel,
                line=lineno,
                message=f"hardcoded {label} detected",
            ))
    if findings:
        return findings

    matches = list(_ASSIGNMENT_RE.finditer(line))
    if env_file and not matches:
        matches = list(_ENV_ASSIGNMENT_RE.finditer(line))
    for match in matches:
        value = match.group(2)
        if _PLACEHOLDER_RE.match(value):
            continue
        if _shannon_entropy(value) >= _ENTROPY_THRESHOLD:
            findings.append(Finding(
                category="secret",
                severity="medium",
                file=rel,
                line=lineno,
                message=f"hardcoded {match.group(1)} with high-entropy value",
            ))
    return findings


def _scan_file(file_path, root):
    """Return (findings, suppressed) for one file. Findings on lines carrying
    the `vibeaudit:ignore` marker are counted in `suppressed` instead."""
    findings = []
    suppressed = 0
    try:
        text = file_path.read_text(errors="ignore")
    except OSError:
        return findings, suppressed

    rel = str(file_path.relative_to(root))
    env_file = _is_env_file(file_path)
    for lineno, line in enumerate(text.splitlines(), start=1):
        line_findings = _scan_line(line, rel, lineno, env_file)
        if line_findings and is_ignored(line):
            suppressed += len(line_findings)
        else:
            findings.extend(line_findings)
    return findings, suppressed


def check(path):
    global suppressed_count
    suppressed_count = 0
    root = Path(path)
    findings = []
    for file_path in iter_source_files(root):
        file_findings, suppressed = _scan_file(file_path, root)
        findings.extend(file_findings)
        suppressed_count += suppressed
    return findings
