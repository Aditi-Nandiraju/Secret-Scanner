"""
reporter.py
Formats scan findings for console output or machine-readable JSON.
"""

import json
from typing import List
from .scanner import Finding

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

COLOR = {
    "CRITICAL": "\033[91m",  # red
    "HIGH": "\033[93m",      # yellow
    "MEDIUM": "\033[96m",    # cyan
    "LOW": "\033[90m",       # grey
    "RESET": "\033[0m",
    "BOLD": "\033[1m",
}


def sort_findings(findings: List[Finding]) -> List[Finding]:
    return sorted(findings, key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.file_path, f.line_number))


def to_console(findings: List[Finding], use_color: bool = True) -> str:
    if not findings:
        return "\n✅ No secrets detected.\n"

    findings = sort_findings(findings)
    lines = []
    lines.append(f"\n🔎 Secret Scan Report — {len(findings)} potential issue(s) found\n")
    lines.append("-" * 72)

    for f in findings:
        sev = f.severity
        c = COLOR.get(sev, "") if use_color else ""
        r = COLOR["RESET"] if use_color else ""
        b = COLOR["BOLD"] if use_color else ""
        location = f.file_path
        if f.commit:
            location += f" (commit {f.commit})"
        lines.append(f"{c}{b}[{sev}]{r} {f.secret_type}")
        lines.append(f"  File     : {location}:{f.line_number}")
        lines.append(f"  Match    : {f.matched_snippet}")
        lines.append(f"  Context  : {f.raw_line_preview}")
        lines.append(f"  Detector : {f.source}")
        lines.append("-" * 72)

    summary = {}
    for f in findings:
        summary[f.severity] = summary.get(f.severity, 0) + 1
    summary_str = ", ".join(f"{k}: {v}" for k, v in sorted(summary.items(), key=lambda kv: SEVERITY_ORDER.get(kv[0], 9)))
    lines.append(f"Summary -> {summary_str}")
    return "\n".join(lines)


def to_json(findings: List[Finding]) -> str:
    findings = sort_findings(findings)
    payload = [
        {
            "file": f.file_path,
            "line": f.line_number,
            "type": f.secret_type,
            "severity": f.severity,
            "match": f.matched_snippet,
            "context": f.raw_line_preview,
            "detector": f.source,
            "commit": f.commit,
        }
        for f in findings
    ]
    return json.dumps(payload, indent=2)


def exit_code_for(findings: List[Finding], fail_on: str = "HIGH") -> int:
    """
    Return 1 (block commit / fail CI) if any finding meets or exceeds the
    fail_on severity threshold, else 0.
    """
    threshold = SEVERITY_ORDER.get(fail_on.upper(), 1)
    for f in findings:
        if SEVERITY_ORDER.get(f.severity, 9) <= threshold:
            return 1
    return 0
