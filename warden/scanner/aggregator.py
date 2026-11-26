"""Combines static + LLM findings, dedupes near-identical hits, and orders them."""

from __future__ import annotations

from warden.models import Finding, Severity, SEVERITY_ORDER

# SEVERITY_ORDER is keyed by the Severity enum; because Finding uses
# use_enum_values=True, f.severity comes back as the plain string value,
# so build a string-keyed lookup once here.
_ORDER_BY_VALUE = {sev.value: rank for sev, rank in SEVERITY_ORDER.items()}


def _dedupe_key(f: Finding) -> tuple:
    # Treat two findings as "the same" if they're the same file + line + category,
    # regardless of whether static rules or the LLM caught it. Without a line,
    # include the title so unrelated file-level findings remain distinct.
    return (
        f.file_path,
        f.line_number,
        f.category.lower(),
        f.title.lower() if f.line_number is None else "",
    )


def aggregate(findings: list[Finding]) -> list[Finding]:
    """Dedupe (preferring static findings, which carry higher confidence) and sort."""

    best_by_key: dict[tuple, Finding] = {}

    for f in findings:
        key = _dedupe_key(f)
        existing = best_by_key.get(key)
        if existing is None:
            best_by_key[key] = f
            continue
        # Prefer the static-rule hit (deterministic) over an LLM duplicate,
        # otherwise keep whichever has higher confidence.
        if existing.source != "static" and f.source == "static":
            best_by_key[key] = f
        elif existing.source == f.source and f.confidence > existing.confidence:
            best_by_key[key] = f

    combined = list(best_by_key.values())
    combined.sort(
        key=lambda f: (
            _ORDER_BY_VALUE.get(str(f.severity), 99),
            f.file_path,
            f.line_number or 0,
        )
    )
    return combined


def severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        # use_enum_values=True means f.severity is always a plain str after model construction.
        sev = str(f.severity)
        counts[sev] = counts.get(sev, 0) + 1
    return counts
