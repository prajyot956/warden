<p align="center">
  <img src="logo/logo.svg" width="96" height="96" alt="Warden logo" />
</p>

<h1 align="center">Warden</h1>
<p align="center"><b>AI-assisted configuration &amp; code security auditor</b></p>

Warden walks a codebase or configuration tree, runs a set of deterministic
static checks, and layers a [Groq](https://groq.com)-LLM-powered contextual
review on top to flag security misconfigurations, insecure defaults, and
risky coding patterns — with a plain-language explanation and a concrete
fix for each one.

Warden is a **passive auditor**. It reads your files and reports on them;
it never crafts or sends exploit payloads against anything, and the LLM
reviewer's system prompt explicitly forbids it from producing attack code.

## Features

- **Passive Website Security Scanner** — audits target websites and domains
  non-invasively for SSL/TLS certificate validity & protocol, HTTP-to-HTTPS
  redirection, missing or weak HTTP security headers (HSTS, CSP, X-Frame-Options,
  X-Content-Type-Options, Referrer-Policy, Permissions-Policy, COOP), cookie
  security flags (Secure, HttpOnly, SameSite), information disclosure, mixed
  content, sensitive comments, outdated client libraries, and exposed paths
  (`robots.txt`, `security.txt`, `.git`, `.env`).
- **Interactive Web UI Dashboard** — complete cyberpunk-styled dashboard
  served out of the box with real-time audit animations, security posture
  grade (A+ to F), searchable & filterable findings, copyable fix directives,
  Markdown/JSON export, and local scan history.
- **Deterministic static code rules** — hardcoded secrets/API keys, embedded
  private keys, debug flags left on, wildcard CORS, weak hashes (MD5/SHA1)
  in security-sensitive spots, insecure deserialization (`pickle`, unsafe
  `yaml.load`), string-built SQL, disabled TLS verification, `shell=True`
  subprocess calls, JWT `alg: none`, overly permissive file modes.
- **Contextual LLM review** — targets are also reviewed with Groq AI
  with a security-auditor system prompt, catching logic-level issues and
  architectural defense-in-depth gaps.
- **Dedup + severity ranking** — static and LLM findings are merged,
  near-duplicate hits collapsed, and everything sorted critical → info.
- **Google OAuth 2.0 & Session Auth** — legit Google Identity Services
  (GIS) authentication supporting verified Google account sign-in, user avatar
  profiles, and secure session management.
- **Cinematic Mission Briefing Intro** — full briefing landing page with
  cyberpunk sentinel graphics, key threat telemetry pillars, and smooth
  1-click launch redirection to the Security Audit Console.
- **Multi-interface** — interactive Web UI at `http://localhost:8000/`,
  CLI for local/CI use, and a RESTful FastAPI service.
- **CI-friendly** — the CLI exits non-zero if any critical/high finding is
  present, so you can gate a pipeline on it.

## Installation

```bash
git clone <your-fork-url> warden
cd warden
pip install -r requirements.txt
cp .env.example .env   # add your GROQ_API_KEY
```

## Running the Web UI

Launch the FastAPI server and open `http://localhost:8000`:

```bash
uvicorn warden.main:app --reload
```

From the dashboard:
- **Scan Website**: Enter any URL or domain (e.g. `https://example.com`) to run a passive live audit.
- **Scan Codebase**: Drag-and-drop a zipped repository or config directory.
- Filter findings by severity (Critical, High, Medium, Low, Info) or search keywords.
- View copyable remediation code and export reports in Markdown or JSON.
- Sign in with Google or use the demo account before opening the Security Console.
- Configure `WARDEN_ADMIN_EMAILS` with comma-separated Google emails to grant admin access.
  Admins can view registered users and sign-in/scan activity; demo accounts are always regular users.

For Google sign-in, set `GOOGLE_CLIENT_ID` to a Web OAuth client ID and add the exact
application origins (for example `http://localhost:8000` and the production HTTPS origin) under
**Authorized JavaScript origins** in Google Cloud Console. The app uses Google's popup flow and
sets `Cross-Origin-Opener-Policy: same-origin-allow-popups` so the popup can complete.

The web/API scan routes require an authenticated session. Website scans reject private/reserved
network destinations and non-standard ports. Zip uploads are limited to 20 MB, 100 MB expanded,
and 2,000 archive entries. Configure outbound network egress controls in production as defense
in depth against DNS rebinding.

The browser policy is still CSP-Report-Only because the dashboard uses inline event handlers and
CDN-loaded assets. Enforcing CSP requires migrating those handlers/assets first; report-only mode
does not block script execution.

Warden stores users, hashed session tokens, reports, and activity in SQLite. Set
`WARDEN_DB_PATH` to a persistent mounted volume for deployments; the default local database
file is not suitable for ephemeral hosting or multiple app instances.

## CLI Usage

```bash
# Scan a website or web application
python -m warden.cli -u https://example.com

# Full codebase audit (static rules + Groq review), Markdown report to stdout
python -m warden.cli -t /path/to/project

# Static rules only, no LLM calls
python -m warden.cli -u https://example.com --no-llm

# JSON output to a file, for feeding into other tooling
python -m warden.cli -u https://example.com -f json -o report.json
```

| Flag | Description | Default |
|---|---|---|
| `-t, --target` | Directory to audit (required) | — |
| `--no-llm` | Skip the Groq contextual review | off |
| `--max-files` | Max number of files to scan | `400` |
| `--model` | Groq model for contextual review | `llama-3.3-70b-versatile` |
| `-f, --format` | `markdown` or `json` | `markdown` |
| `-o, --output` | Write report to a file | stdout |
| `--quiet` | Suppress per-file progress | off |

### API

```bash
export GROQ_API_KEY=your-key-here
uvicorn warden.main:app --reload
```

```bash
# Sign in through the web UI first so the browser has a session cookie, then:
curl -X POST "http://localhost:8000/scan?use_llm=true" \
  -F "file=@project.zip" | jq

# Fetch a previous report
curl "http://localhost:8000/report/<scan_id>"
curl "http://localhost:8000/report/<scan_id>/markdown"
```

## Architecture

```
warden/
  models.py            Finding / ScanReport / ScanSummary pydantic models
  auditor.py            Orchestrates a full run: walk -> rules -> LLM -> aggregate
  report.py              Markdown / JSON report rendering
  main.py                 FastAPI app (zip upload -> report)
  cli.py                   Command-line entrypoint
  scanner/
    walker.py             Safe, filtered directory walk (skips binaries, vendor/, .git, etc.)
    static_rules.py        Deterministic regex-based checks
    llm_reviewer.py         Groq-backed contextual review, strict JSON findings schema
    aggregator.py           Dedup + severity sort
```

## Roles and activity

Google accounts listed in `WARDEN_ADMIN_EMAILS` receive the admin role after Google verifies
their identity and email. All other Google accounts and the demo login have normal-user access.
The admin panel lists users and activity metadata (sign-ins, sign-outs, and scan target/type/result
counts); uploaded source contents are not included in the activity log. All accounts, including
admins, can access only their own stored reports.

## Extending it

- Add a new static rule: append a `Rule(...)` entry to `warden/scanner/static_rules.py`.
- Swap the LLM provider: `warden/scanner/llm_reviewer.py` talks to Groq's
  OpenAI-compatible `/chat/completions` endpoint over plain HTTP — point
  `GROQ_API_URL` at a different OpenAI-compatible endpoint and it works
  the same way.
- For multi-instance production deployments, replace the local SQLite persistence in
  `warden/storage.py` with a shared database and configure network-level egress controls for scans.

## Security & responsible use

Warden only reads the files you point it at and reports on them — it does
not scan live, third-party systems and does not generate exploit code. Treat
LLM-sourced findings as leads to verify, not ground truth; always have a
human confirm a finding before acting on it, and keep your `GROQ_API_KEY`
out of source control (`.env` is already git-ignored — see `.env.example`).

## License

MIT — see [LICENSE](LICENSE).
