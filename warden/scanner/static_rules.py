"""
Deterministic, regex-based static checks.

These are intentionally conservative pattern matches for *detecting* risky
code/config shapes (hardcoded secrets, debug flags left on, weak crypto
primitives, permissive CORS, etc.) — nothing here crafts or sends an
exploit payload against anything. Every rule just flags a location in the
user's own files for them to review and fix.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from warden.models import Finding, Severity


@dataclass
class Rule:
    id: str
    title: str
    category: str
    severity: Severity
    pattern: re.Pattern
    recommendation: str
    file_glob: tuple[str, ...] = ()  # restrict to certain extensions; empty = any


RULES: list[Rule] = [
    Rule(
        id="static:hardcoded-aws-key",
        title="Hardcoded AWS access key",
        category="secrets",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"AKIA[0-9A-Z]{16}"),
        recommendation="Move the credential to a secrets manager or environment variable and rotate the exposed key immediately.",
    ),
    Rule(
        id="static:hardcoded-generic-secret",
        title="Hardcoded secret / API key assignment",
        category="secrets",
        severity=Severity.HIGH,
        pattern=re.compile(
            r"""(?i)\b(api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|password|passwd)\s*[:=]\s*["'][A-Za-z0-9_\-\/\+=]{12,}["']"""
        ),
        recommendation="Load secrets from environment variables or a secrets manager rather than committing them to source.",
    ),
    Rule(
        id="static:private-key-block",
        title="Embedded private key material",
        category="secrets",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
        recommendation="Remove the private key from source control, rotate it, and load keys from a secure store at runtime.",
    ),
    Rule(
        id="static:debug-flag-enabled",
        title="Debug mode enabled",
        category="configuration",
        severity=Severity.MEDIUM,
        pattern=re.compile(r"(?i)\bDEBUG\s*=\s*True\b"),
        recommendation="Ensure DEBUG is False in any production configuration — debug pages can leak stack traces, env vars, and source.",
        file_glob=(".py", ".env", ".cfg", ".ini"),
    ),
    Rule(
        id="static:permissive-cors",
        title="Wildcard CORS origin",
        category="configuration",
        severity=Severity.MEDIUM,
        pattern=re.compile(r"""Access-Control-Allow-Origin["'\s:]*\*|allow_origins\s*[:=]\s*\[\s*["']\*["']\s*\]"""),
        recommendation="Scope CORS to an explicit allow-list of trusted origins instead of '*', especially if credentials are allowed.",
    ),
    Rule(
        id="static:weak-hash-md5-sha1",
        title="Weak hash algorithm (MD5/SHA1) in a security-sensitive context",
        category="crypto",
        severity=Severity.MEDIUM,
        pattern=re.compile(r"(?i)\b(hashlib\.md5|hashlib\.sha1|MessageDigest\.getInstance\(\s*[\"'](MD5|SHA1|SHA-1)[\"']\s*\))"),
        recommendation="Use SHA-256 or better for integrity, and a dedicated password hash (bcrypt/argon2/scrypt) for credentials.",
    ),
    Rule(
        id="static:insecure-deserialization-pickle",
        title="Deserializing untrusted data with pickle",
        category="deserialization",
        severity=Severity.HIGH,
        pattern=re.compile(r"\bpickle\.(load|loads)\s*\("),
        recommendation="Avoid pickle for untrusted input; use a safe serialization format such as JSON, and validate the schema.",
        file_glob=(".py",),
    ),
    Rule(
        id="static:yaml-unsafe-load",
        title="yaml.load without a safe loader",
        category="deserialization",
        severity=Severity.HIGH,
        pattern=re.compile(r"\byaml\.load\s*\((?!.*Loader\s*=\s*yaml\.SafeLoader)"),
        recommendation="Use yaml.safe_load (or pass Loader=yaml.SafeLoader) to prevent arbitrary object construction from untrusted YAML.",
        file_glob=(".py",),
    ),
    Rule(
        id="static:sql-string-concat",
        title="Possible SQL built via string concatenation/formatting",
        category="injection",
        severity=Severity.HIGH,
        pattern=re.compile(
            r"""(?i)(execute|cursor\.execute)\s*\(\s*(f["']|["'][^"']*["']\s*%|["'][^"']*["']\s*\+)"""
        ),
        recommendation="Use parameterized queries / prepared statements instead of building SQL via string formatting or concatenation.",
    ),
    Rule(
        id="static:disabled-tls-verification",
        title="TLS/SSL certificate verification disabled",
        category="transport-security",
        severity=Severity.HIGH,
        pattern=re.compile(r"(?i)(verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|InsecureSkipVerify\s*:\s*true)"),
        recommendation="Keep certificate verification enabled; pin or extend the CA bundle instead of disabling verification.",
    ),
    Rule(
        id="static:shell-true-subprocess",
        title="subprocess call with shell=True",
        category="injection",
        severity=Severity.MEDIUM,
        pattern=re.compile(r"\bshell\s*=\s*True\b"),
        recommendation="Avoid shell=True with any user-influenced input; pass args as a list and avoid shell interpolation entirely.",
        file_glob=(".py",),
    ),
    Rule(
        id="static:jwt-none-alg",
        title="JWT configured to allow the 'none' algorithm",
        category="auth",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"""(?i)algorithms\s*=\s*\[[^\]]*["']none["'][^\]]*\]"""),
        recommendation="Never accept the 'none' algorithm for JWT verification — pin to an explicit, expected algorithm list.",
    ),
    Rule(
        id="static:permissive-file-mode",
        title="World-writable file permissions",
        category="configuration",
        severity=Severity.LOW,
        pattern=re.compile(r"os\.chmod\([^,]+,\s*0o?7[67][67]\)"),
        recommendation="Avoid 0o777/0o776-style permissions; grant the minimum access the file actually needs.",
        file_glob=(".py",),
    ),
]


def _redact(snippet: str) -> str:
    """Mask likely secret values inside a matched line before it goes in a report."""
    # Mask quoted secrets: "abc123..." → "abc***redacted***"
    snippet = re.sub(
        r"""(["'])([A-Za-z0-9_\-/+=]{8,})(["'])""",
        lambda m: f"{m.group(1)}{m.group(2)[:3]}***redacted***{m.group(3)}",
        snippet,
    )
    # Mask bare (unquoted) secrets after = or : e.g. KEY=AKIAIOSFODNN7EXAMPLE
    snippet = re.sub(
        r"([:=]\s*)([A-Za-z0-9_\-/+=]{8,})",
        lambda m: f"{m.group(1)}{m.group(2)[:3]}***redacted***",
        snippet,
    )
    return snippet


def run_static_rules(file_path: str, relative_path: str, content: str) -> list[Finding]:
    findings: list[Finding] = []
    lower_path = relative_path.lower()
    lines = content.splitlines()

    for rule in RULES:
        if rule.file_glob and not any(lower_path.endswith(ext) for ext in rule.file_glob):
            continue

        for match in rule.pattern.finditer(content):
            line_no = content.count("\n", 0, match.start()) + 1
            raw_line = lines[line_no - 1].strip() if 0 < line_no <= len(lines) else match.group(0)
            findings.append(
                Finding(
                    id=rule.id,
                    title=rule.title,
                    description=f"Pattern for '{rule.title}' matched in {relative_path}:{line_no}.",
                    severity=rule.severity,
                    category=rule.category,
                    file_path=relative_path,
                    line_number=line_no,
                    snippet=_redact(raw_line)[:200],
                    recommendation=rule.recommendation,
                    source="static",
                    confidence=0.9,
                )
            )

    return findings
