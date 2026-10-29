"""Command-line entrypoint: `python -m warden.cli -t ./path [options]`."""

from __future__ import annotations

import argparse
import os
import sys

from dotenv import load_dotenv

from warden.auditor import run_audit
from warden.report import to_json, to_markdown
from warden.scanner.web_scanner import audit_website

load_dotenv()

if sys.platform == "win32" and hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


def _progress(current: int, total: int, label: str) -> None:
    print(f"[{current}/{total}] {label}", file=sys.stderr)


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="warden",
        description="Warden — AI-assisted configuration, code & website security auditor (passive review only).",
    )
    target_group = parser.add_mutually_exclusive_group(required=True)
    target_group.add_argument("-t", "--target", help="Directory of codebase to audit")
    target_group.add_argument("-u", "--url", help="Website URL to audit (e.g. https://example.com)")
    parser.add_argument(
        "--no-llm", action="store_true", help="Skip the Groq-powered contextual review; static rules only"
    )
    parser.add_argument("--max-files", type=int, default=400, help="Max number of files to scan (for codebase audits)")
    parser.add_argument(
        "--model", default="openai/gpt-oss-120b", help="Groq model to use for contextual review"
    )
    parser.add_argument(
        "-f", "--format", choices=["markdown", "json"], default="markdown", help="Report format"
    )
    parser.add_argument("-o", "--output", help="Write report to this file instead of stdout")
    parser.add_argument("--quiet", action="store_true", help="Suppress per-file progress on stderr")

    args = parser.parse_args()

    if args.url or (args.target and (args.target.startswith("http://") or args.target.startswith("https://"))):
        target_url = args.url or args.target
        report = audit_website(
            target_url=target_url,
            use_llm=not args.no_llm,
            model=args.model,
            on_progress=None if args.quiet else _progress,
        )
    else:
        if not os.path.isdir(args.target):
            print(f"error: target directory not found: {args.target}", file=sys.stderr)
            sys.exit(1)

        report = run_audit(
            target_path=args.target,
            use_llm=not args.no_llm,
            max_files=args.max_files,
            model=args.model,
            on_progress=None if args.quiet else _progress,
        )

    rendered = to_markdown(report) if args.format == "markdown" else to_json(report)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(rendered)
        print(f"Report written to {args.output}", file=sys.stderr)
    else:
        print(rendered)

    # Non-zero exit if anything critical/high was found — handy for CI gating.
    high_or_worse = report.summary.by_severity.get("critical", 0) + report.summary.by_severity.get("high", 0)
    sys.exit(1 if high_or_worse > 0 else 0)


if __name__ == "__main__":
    main()
