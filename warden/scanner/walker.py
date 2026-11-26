"""Walks a target directory and collects candidate files for auditing."""

from __future__ import annotations

import os
from dataclasses import dataclass

# Extensions we treat as "source or config" worth auditing.
INTERESTING_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".rb", ".php",
    ".c", ".cpp", ".h", ".hpp", ".cs", ".rs", ".kt", ".swift",
    ".yml", ".yaml", ".json", ".toml", ".ini", ".cfg", ".conf",
    ".env", ".dockerfile", "dockerfile",
    ".tf", ".tfvars", ".sql", ".sh", ".bash",
    ".xml", ".properties", ".gradle",
}

# Directories we never descend into — build artifacts, deps, VCS metadata.
EXCLUDED_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "venv", ".venv", "env",
    "__pycache__", ".mypy_cache", ".pytest_cache", "dist", "build",
    "target", ".idea", ".vscode", "vendor", ".terraform", "coverage",
}

# Hard cap per file so one giant minified bundle doesn't blow the budget.
MAX_FILE_BYTES = 300_000


@dataclass
class CandidateFile:
    path: str
    relative_path: str
    size_bytes: int


@dataclass
class WalkResult:
    files: list[CandidateFile]
    skipped_too_large: int
    skipped_binary: int


def _is_interesting(filename: str) -> bool:
    lower = filename.lower()
    if lower in {"dockerfile", ".env", ".env.example"}:
        return True
    _, ext = os.path.splitext(lower)
    return ext in INTERESTING_EXTENSIONS


def _looks_binary(path: str, sniff_bytes: int = 2048) -> bool:
    try:
        with open(path, "rb") as f:
            chunk = f.read(sniff_bytes)
    except OSError:
        return True
    if b"\x00" in chunk:
        return True
    return False


def walk_target(root: str, max_files: int = 400) -> WalkResult:
    """Collect candidate files under `root`, applying exclusions and limits."""

    root = os.path.abspath(root)
    files: list[CandidateFile] = []
    skipped_too_large = 0
    skipped_binary = 0

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [
            d for d in dirnames
            if d not in EXCLUDED_DIRS
            and not d.startswith(".git")
            and not os.path.islink(os.path.join(dirpath, d))
        ]

        for filename in filenames:
            if len(files) >= max_files:
                return WalkResult(files, skipped_too_large, skipped_binary)

            if not _is_interesting(filename):
                continue

            full_path = os.path.join(dirpath, filename)
            if os.path.islink(full_path):
                continue
            try:
                size = os.path.getsize(full_path)
            except OSError:
                continue

            if size == 0:
                continue
            if size > MAX_FILE_BYTES:
                skipped_too_large += 1
                continue
            if _looks_binary(full_path):
                skipped_binary += 1
                continue

            rel = os.path.relpath(full_path, root)
            files.append(CandidateFile(path=full_path, relative_path=rel, size_bytes=size))

    return WalkResult(files, skipped_too_large, skipped_binary)


def read_text(path: str) -> str:
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        return f.read()
