"""
Groq-LLM-powered contextual review.

This module sends a file's contents to Groq's chat completions endpoint
with a strict "security auditor" system prompt and asks for structured
findings back as JSON. It is explicitly scoped to *reviewing and
explaining* existing code/config for weaknesses — the prompt forbids the
model from writing exploit code, payloads, or attack scripts, and the
parser only accepts a fixed findings schema.
"""

from __future__ import annotations

import json
import os
import re

import requests
from pydantic import ValidationError

from warden.models import Finding, Severity

GROQ_API_URL = "https://api.groq.com/openai/v1/chat/completions"
DEFAULT_MODEL = "openai/gpt-oss-120b"
FALLBACK_MODELS = ["openai/gpt-oss-120b", "openai/gpt-oss-20b", "qwen/qwen3.8-27b", "llama-3.3-70b-versatile"]

# Keep chunks well inside context limits; most config/source files fit in one.
MAX_CHARS_PER_CHUNK = 9000

SYSTEM_PROMPT = """You are a defensive application-security code reviewer.

You will be shown one source or configuration file at a time. Your job is
strictly to REVIEW it for security weaknesses and EXPLAIN them — you must
never write exploit code, attack payloads, proof-of-concept scripts, or
step-by-step attack instructions. Describe each weakness and how to fix it,
not how to abuse it.

Look for things like: hardcoded credentials, weak or missing
authentication/authorization checks, insecure direct object references,
injection risks (SQL/command/template/XXE), insecure deserialization,
weak or missing crypto, permissive CORS/CSP, insecure defaults, missing
input validation, verbose error handling that leaks internals, insecure
session/cookie configuration, and dependency or framework misconfiguration.

Respond with ONLY a JSON array (no prose, no markdown fences). Each element:
{
  "title": short string,
  "description": 1-3 sentences describing the weakness and where it is,
  "severity": one of "critical" | "high" | "medium" | "low" | "info",
  "category": short string, e.g. "auth", "injection", "secrets", "crypto",
  "line_number": integer or null,
  "recommendation": 1-2 sentence concrete fix,
  "confidence": float between 0 and 1
}

If you find nothing noteworthy, respond with an empty JSON array: []
"""


class LLMReviewError(Exception):
    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message

    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.message


def _get_api_key() -> str:
    key = os.environ.get("GROQ_API_KEY")
    if not key:
        raise LLMReviewError(
            "GROQ_API_KEY is not set. Export it or put it in a .env file before running a scan with --use-llm."
        )
    return key


def _chunk(content: str, max_chars: int = MAX_CHARS_PER_CHUNK) -> list[str]:
    if len(content) <= max_chars:
        return [content]
    lines = content.splitlines(keepends=True)
    chunks: list[str] = []
    current = ""
    for line in lines:
        # Guard: a single line longer than the limit gets truncated with a notice.
        if len(line) > max_chars:
            line = line[:max_chars] + "  # [truncated — line exceeded chunk limit]\n"
        if len(current) + len(line) > max_chars and current:
            chunks.append(current)
            current = ""
        current += line
    if current:
        chunks.append(current)
    return chunks


def _extract_json_array(text: str) -> list[dict]:
    text = text.strip()
    # Models sometimes wrap JSON in a fenced block despite instructions; strip it.
    fence_match = re.match(r"^```(?:json)?\s*(.*?)\s*```$", text, re.DOTALL)
    if fence_match:
        text = fence_match.group(1)
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        # Last resort: find the first [...] block.
        bracket_match = re.search(r"\[.*\]", text, re.DOTALL)
        if not bracket_match:
            raise LLMReviewError("LLM response did not contain a valid JSON findings array.")
        try:
            data = json.loads(bracket_match.group(0))
        except json.JSONDecodeError as exc:
            raise LLMReviewError("LLM response contained malformed JSON.") from exc
    if not isinstance(data, list) or any(not isinstance(item, dict) for item in data):
        raise LLMReviewError("LLM response did not match the findings array schema.")
    return data


def _call_groq(model: str, file_path: str, chunk: str, chunk_index: int, api_key: str) -> list[dict]:
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }
    user_prompt = f"File: {file_path} (chunk {chunk_index})\n\n```\n{chunk}\n```"
    payload = {
        "model": model,
        "temperature": 0.1,
        "max_tokens": 2000,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt},
        ],
    }
    models_to_try = [model] + [m for m in FALLBACK_MODELS if m != model]
    last_err = None

    for m in models_to_try:
        payload["model"] = m
        try:
            resp = requests.post(GROQ_API_URL, headers=headers, json=payload, timeout=60)
            if resp.status_code == 404:
                last_err = f"Model {m} not found on Groq"
                continue
            if resp.status_code != 200:
                raise LLMReviewError(f"Groq API error {resp.status_code}: {resp.text[:300]}")

            body = resp.json()
            text = body["choices"][0]["message"]["content"]
            return _extract_json_array(text)
        except requests.RequestException as e:
            last_err = str(e)
            continue

    raise LLMReviewError(f"Groq API error: {last_err}")


def review_file(
    relative_path: str,
    content: str,
    model: str = DEFAULT_MODEL,
    api_key: str | None = None,
) -> list[Finding]:
    """Send one file through the LLM reviewer and return parsed Findings."""

    key = api_key or _get_api_key()
    findings: list[Finding] = []

    for idx, chunk in enumerate(_chunk(content)):
        raw_items = _call_groq(model, relative_path, chunk, idx, key)
        for n, item in enumerate(raw_items):
            required = ("title", "description", "severity", "category", "recommendation")
            if any(not isinstance(item.get(field), str) or not item[field].strip() for field in required):
                raise LLMReviewError("LLM response omitted required finding fields.")
            try:
                severity = Severity(item["severity"].lower())
                confidence = float(item.get("confidence", 0.6))
                line_number = item.get("line_number")
                if line_number is not None and (isinstance(line_number, bool) or not isinstance(line_number, int)):
                    raise ValueError("line_number must be an integer or null")
                if not 0 <= confidence <= 1:
                    raise ValueError("confidence must be between 0 and 1")
                findings.append(Finding(
                    id=f"llm:{relative_path}:{idx}:{n}",
                    title=item["title"][:200],
                    description=item["description"][:1000],
                    severity=severity,
                    category=item["category"][:50],
                    file_path=relative_path,
                    line_number=line_number,
                    snippet=None,
                    recommendation=item["recommendation"][:500],
                    source="llm",
                    confidence=confidence,
                ))
            except (ValueError, TypeError, ValidationError) as exc:
                raise LLMReviewError("LLM response contained invalid finding data.") from exc

    return findings
