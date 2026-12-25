"""Insecure IaC defaults check: Terraform open security groups (IPv4/IPv6),
public buckets and databases; Kubernetes root, privileged, privilege-escalating
or host-namespace containers."""

import re
from pathlib import Path

from ..report import Finding, is_ignored

# Number of findings skipped via `vibeaudit:ignore` during the last check() call.
suppressed_count = 0

_SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}

_TF_PATTERNS = [
    (
        re.compile(r'cidr_blocks\s*=\s*\[[^\]]*0\.0\.0\.0/0[^\]]*\]'),
        "security group rule open to 0.0.0.0/0 (all IPs)",
    ),
    (
        re.compile(r'acl\s*=\s*"public-read(-write)?"'),
        "S3 bucket ACL set to public-read",
    ),
    (
        re.compile(r'block_public_acls\s*=\s*false'),
        "S3 bucket public-access block disabled",
    ),
    (
        re.compile(r'ipv6_cidr_blocks\s*=\s*\[[^\]]*"::/0"[^\]]*\]'),
        "security group rule open to ::/0 (all IPv6 addresses)",
    ),
    (
        re.compile(r'publicly_accessible\s*=\s*true\b'),
        "database instance is publicly accessible (publicly_accessible = true)",
    ),
]

_K8S_PATTERNS = [
    (
        re.compile(r'runAsUser:\s*0\b'),
        "container explicitly configured to run as root (runAsUser: 0)",
    ),
    (
        re.compile(r'privileged:\s*true'),
        "container running in privileged mode",
    ),
    (
        re.compile(r'hostNetwork:\s*true\b'),
        "pod shares the host network namespace (hostNetwork: true)",
    ),
    (
        re.compile(r'hostPID:\s*true\b'),
        "pod shares the host PID namespace (hostPID: true)",
    ),
    (
        re.compile(r'allowPrivilegeEscalation:\s*true\b'),
        "container allows privilege escalation (allowPrivilegeEscalation: true)",
    ),
]


def _scan_lines(file_path, root, patterns):
    global suppressed_count
    findings = []
    rel = str(file_path.relative_to(root))
    text = file_path.read_text(errors="ignore")
    for lineno, line in enumerate(text.splitlines(), start=1):
        ignored = is_ignored(line)
        for pattern, message in patterns:
            if pattern.search(line):
                if ignored:
                    suppressed_count += 1
                    continue
                findings.append(Finding(
                    category="iac",
                    severity="high",
                    file=rel,
                    line=lineno,
                    message=message,
                ))
    return findings


def check(path):
    global suppressed_count
    suppressed_count = 0
    root = Path(path)
    findings = []
    for file_path in root.rglob("*"):
        if not file_path.is_file():
            continue
        if any(part in _SKIP_DIRS for part in file_path.parts):
            continue

        if file_path.suffix == ".tf":
            findings.extend(_scan_lines(file_path, root, _TF_PATTERNS))
        elif file_path.suffix in (".yaml", ".yml"):
            text = file_path.read_text(errors="ignore")
            if "kind:" in text:
                findings.extend(_scan_lines(file_path, root, _K8S_PATTERNS))

    return findings
