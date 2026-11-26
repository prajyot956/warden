"""Top-level orchestration: walk -> static rules -> (optional) LLM review -> aggregate."""

from __future__ import annotations

import time
import uuid

from warden.models import Finding, ScanReport, ScanSummary
from warden.scanner.aggregator import aggregate, severity_counts
from warden.scanner.llm_reviewer import DEFAULT_MODEL, LLMReviewError, review_file
from warden.scanner.static_rules import run_static_rules
from warden.scanner.walker import read_text, walk_target


def run_audit(
    target_path: str,
    use_llm: bool = True,
    max_files: int = 400,
    model: str = DEFAULT_MODEL,
    on_progress=None,
) -> ScanReport:
    """Run a full audit of `target_path` and return a ScanReport.

    `on_progress`, if given, is called as on_progress(current_index, total, relative_path)
    so a caller (CLI or API) can surface progress on larger trees.
    """

    start = time.monotonic()
    walk_result = walk_target(target_path, max_files=max_files)

    all_findings: list[Finding] = []
    llm_errors: list[str] = []

    total = len(walk_result.files)
    for i, candidate in enumerate(walk_result.files, start=1):
        if on_progress:
            on_progress(i, total, candidate.relative_path)

        content = read_text(candidate.path)

        all_findings.extend(
            run_static_rules(candidate.path, candidate.relative_path, content)
        )

        if use_llm:
            try:
                all_findings.extend(
                    review_file(candidate.relative_path, content, model=model)
                )
            except LLMReviewError as e:
                llm_errors.append(f"{candidate.relative_path}: {e}")

    deduped = aggregate(all_findings)
    if llm_errors:
        all_findings.append(
            Finding(
                id="llm:review-incomplete",
                title="Contextual LLM Review Incomplete",
                description=f"LLM review failed for {len(llm_errors)} of {total} scanned files. Static checks completed.",
                severity="info",
                category="review",
                file_path=target_path,
                recommendation="Check GROQ_API_KEY, provider availability, and network access, then rerun the audit.",
                source="llm",
                confidence=1.0,
            )
        )
        deduped = aggregate(all_findings)
    duration = time.monotonic() - start

    summary = ScanSummary(
        scan_id=str(uuid.uuid4()),
        target_path=target_path,
        files_scanned=total,
        files_skipped=walk_result.skipped_too_large + walk_result.skipped_binary,
        total_findings=len(deduped),
        by_severity=severity_counts(deduped),
        duration_seconds=duration,
        scan_type="codebase",
    )

    report = ScanReport(summary=summary, findings=deduped)

    if llm_errors and on_progress:
        on_progress(total, total, f"[warning] LLM review failed for {len(llm_errors)} file(s)")

    return report
