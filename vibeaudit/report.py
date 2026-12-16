"""Finding data model and text/JSON/SARIF rendering for scan results."""

import json
from dataclasses import asdict, dataclass
from typing import List, Optional

_SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}

IGNORE_MARKER = "vibeaudit:ignore"


def is_ignored(line: str) -> bool:
    """True if a source line carries the inline `vibeaudit:ignore` marker."""
    return IGNORE_MARKER in line


@dataclass
class Finding:
    category: str  # "hallucinated-package" | "secret" | "iac" | "intent"
    severity: str  # "high" | "medium" | "low"
    file: str
    message: str
    line: Optional[int] = None


def at_or_above(finding: Finding, threshold: str) -> bool:
    """True if the finding's severity is at least `threshold` (unknown severities count as high)."""
    return _SEVERITY_ORDER.get(finding.severity, 0) <= _SEVERITY_ORDER[threshold]


def _sort_key(finding: Finding):
    return (_SEVERITY_ORDER.get(finding.severity, 99), finding.category, finding.file, finding.line or 0)


def render_text(findings: List[Finding]) -> str:
    if not findings:
        return "No findings."

    findings = sorted(findings, key=_sort_key)
    lines = [f"{len(findings)} finding(s):", ""]
    for f in findings:
        location = f.file if f.line is None else f"{f.file}:{f.line}"
        lines.append(f"[{f.severity.upper():6}] {f.category:22} {location} - {f.message}")
    return "\n".join(lines)


def render_json(findings: List[Finding]) -> str:
    findings = sorted(findings, key=_sort_key)
    return json.dumps([asdict(f) for f in findings], indent=2)


_SARIF_LEVELS = {"high": "error", "medium": "warning", "low": "note"}


def render_sarif(findings: List[Finding]) -> str:
    """Render findings as a SARIF 2.1.0 document (e.g. for GitHub code scanning)."""
    findings = sorted(findings, key=_sort_key)
    categories = sorted({f.category for f in findings})
    results = []
    for f in findings:
        location = {"artifactLocation": {"uri": f.file.replace("\\", "/")}}
        if f.line is not None and f.line >= 1:
            location["region"] = {"startLine": f.line}
        results.append({
            "ruleId": f.category,
            "ruleIndex": categories.index(f.category),
            "level": _SARIF_LEVELS.get(f.severity, "warning"),
            "message": {"text": f.message},
            "locations": [{"physicalLocation": location}],
        })
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "vibeaudit",
                "rules": [{"id": c, "shortDescription": {"text": c}} for c in categories],
            }},
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2)
