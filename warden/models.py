"""Shared data models for Warden."""

from __future__ import annotations

from enum import Enum
from typing import Optional
from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


# Fixed ordering used for sorting reports, worst first.
SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


class Finding(BaseModel):
    """A single security finding surfaced by a static rule or the LLM reviewer."""

    id: str = Field(..., description="Stable id, e.g. 'static:hardcoded-secret' or 'llm:0012'")
    title: str
    description: str
    severity: Severity
    category: str = Field(..., description="e.g. 'secrets', 'auth', 'crypto', 'deserialization'")
    file_path: str
    line_number: Optional[int] = None
    snippet: Optional[str] = Field(
        default=None, description="Short, redacted code excerpt for context"
    )
    recommendation: str
    source: str = Field(..., description="'static' or 'llm'")
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)

    class Config:
        use_enum_values = True


class ScanSummary(BaseModel):
    scan_id: str
    target_path: str
    files_scanned: int
    files_skipped: int
    total_findings: int
    by_severity: dict[str, int]
    duration_seconds: float
    scan_type: str = "codebase"  # "codebase" | "website"


class ScanReport(BaseModel):
    summary: ScanSummary
    findings: list[Finding]
