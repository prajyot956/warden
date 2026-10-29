"""Renders a ScanReport as Markdown or JSON."""

from __future__ import annotations

import json

from warden.models import ScanReport

SEVERITY_EMOJI = {
    "critical": "🔴",
    "high": "🟠",
    "medium": "🟡",
    "low": "🔵",
    "info": "⚪",
}


def to_json(report: ScanReport) -> str:
    return report.model_dump_json(indent=2)


def to_markdown(report: ScanReport) -> str:
    s = report.summary
    lines: list[str] = []
    lines.append(f"# Warden Security Audit Report")
    lines.append("")
    lines.append(f"**Target:** `{s.target_path}`  ")
    lines.append(f"**Scan ID:** `{s.scan_id}`  ")
    if getattr(s, "scan_type", "codebase") == "website":
        lines.append(f"**Type:** Website Security Audit  ")
        lines.append(f"**Endpoints/Assets inspected:** {s.files_scanned}  ")
    else:
        lines.append(f"**Type:** Codebase / Configuration Audit  ")
        lines.append(f"**Files scanned:** {s.files_scanned} (skipped: {s.files_skipped})  ")
    lines.append(f"**Duration:** {s.duration_seconds:.1f}s  ")
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("|---|---|")
    for sev in ("critical", "high", "medium", "low", "info"):
        count = s.by_severity.get(sev, 0)
        lines.append(f"| {SEVERITY_EMOJI[sev]} {sev.title()} | {count} |")
    lines.append("")
    lines.append(f"**Total findings:** {s.total_findings}")
    lines.append("")

    if not report.findings:
        lines.append("No findings. 🎉")
        return "\n".join(lines)

    lines.append("## Findings")
    lines.append("")

    for f in report.findings:
        sev = f.severity if isinstance(f.severity, str) else f.severity.value
        loc = f"{f.file_path}" + (f":{f.line_number}" if f.line_number else "")
        lines.append(f"### {SEVERITY_EMOJI.get(sev, '')} [{sev.upper()}] {f.title}")
        lines.append("")
        lines.append(f"- **Location:** `{loc}`")
        lines.append(f"- **Category:** {f.category}")
        lines.append(f"- **Source:** {f.source} (confidence {f.confidence:.2f})")
        lines.append(f"- **Description:** {f.description}")
        if f.snippet:
            lines.append(f"- **Snippet:** `{f.snippet}`")
        lines.append(f"- **Recommendation:** {f.recommendation}")
        lines.append("")

    return "\n".join(lines)
