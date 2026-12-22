<p align="center">
  <img src="assets/logo.png" alt="Bill Shock logo" width="220" />
</p>

<h1 align="center">Bill Shock</h1>

<p align="center"><em>Your cloud provider sends thank-you notes to your bugs.</em></p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License" /></a>
  <a href="https://github.com/himanshu5trpth/bill-shock/releases"><img src="https://img.shields.io/badge/version-0.1.0-purple.svg" alt="Release 0.1.0" /></a>
  <a href="#install"><img src="https://img.shields.io/badge/platforms-ChatGPT%20%7C%20Codex%20%7C%20Claude%20%7C%20Antigravity-2ea44f.svg" alt="Supported platforms" /></a>
  <a href="https://github.com/himanshu5trpth/bill-shock/actions/workflows/ci.yml"><img src="https://github.com/himanshu5trpth/bill-shock/actions/workflows/ci.yml/badge.svg" alt="CI status" /></a>
</p>

Bill Shock (`billbomb`) scans code, SQL, Terraform, Serverless, AWS SAM, Docker Compose, Vercel crons, and GitHub Actions for runaway cloud spend before you deploy. It runs offline with Python's standard library (`>= 3.10`), makes zero network calls, and calls zero `eval()`. Every finding prints the exact file and line, the monthly cost formula under your traffic assumption, and a concrete patch snippet.

## Why it matters and who benefits

A single loop calling an LLM API on 500 items, an S3 trigger writing back into its own watched bucket, or a GitHub Actions job missing `timeout-minutes` can drain a month of budget during one quiet weekend. Bill Shock catches those failure modes while the diff still sits on your laptop.

- **Developers** catch N+1 ORM queries, unguarded `while True` retries, and missing `max_tokens` caps during code review instead of reading cloud alerts at 3 a.m.
- **Platform and DevOps teams** enforce `--fail-on detonation` gates in CI and export SARIF 2.1.0 alerts straight into GitHub Code Scanning.
- **Students and indie builders** protect free tiers and prepaid credits from surprise AWS, GCP, BigQuery, and AI API invoices.
- **Researchers and analysts** spot unpartitioned `SELECT *` warehouse scans and runaway batch loops before launching long jobs.

## How it works

<p align="center">
  <img src="assets/overview.png" alt="Bill Shock quick overview diagram" width="900" />
</p>

Bill Shock walks your target paths, runs AST and pattern checks on code plus structural parsers on IaC and CI files, builds a directed event-trigger graph to find closed cycles, estimates worst-case monthly USD spend from an editable pricing catalog, and emits receipts with patch suggestions. Fix the flagged lines and run `billbomb` again to confirm zero detonations.

## See it run

<p align="center">
  <img src="assets/demo.gif" alt="Bill Shock CLI running on defective and fixed SaaS examples alongside the dark-mode HTML dossier" width="880" />
</p>

The recording above runs `billbomb` against `examples/runaway-saas/`, renders the dark-mode offline HTML **Invoice Autopsy Dossier** from the real JSON receipt, and re-runs against `examples/runaway-saas/fixed/` to confirm exit code `0`. Read the verbatim output in [assets/demo-transcript.txt](assets/demo-transcript.txt).

## Install

Pick the host you already use. This repository ships one unified layout with root `plugin.json`, `.claude-plugin/`, `.agents/plugins/`, `skills/`, and `bill-shock/`.

| Host | Command or location | Invocation |
| --- | --- | --- |
| Claude | Marketplace plugin install | `/billbomb` or ask to audit cloud costs |
| Antigravity | Marketplace plugin install | `/billbomb` or mention Bill Shock |
| ChatGPT / Codex | Plugin manifest (`plugin.json`) or copy `skills/billbomb/` | Ask to run `billbomb` on a path |
| Terminal / CI | `pip install -e .` or `./billbomb` / `billbomb.cmd` | `billbomb <path> [options]` |

### Claude

```bash
claude plugin marketplace add https://github.com/himanshu5trpth/bill-shock
claude plugin install bill-shock@bill-shock-marketplace
```

### Antigravity

Clone the repo into your Antigravity plugins directory (or add the marketplace manifest at `.agents/plugins/marketplace.json`):

```bash
git clone https://github.com/himanshu5trpth/bill-shock ~/.gemini/config/plugins/bill-shock
```

Reload Antigravity, then invoke `/billbomb` or pick one of the suggested prompts in `plugin.json`.

### ChatGPT / Codex

Install the skill directory from GitHub into your local Codex skills folder:

```bash
git clone https://github.com/himanshu5trpth/bill-shock /tmp/bill-shock
cp -r /tmp/bill-shock/skills/billbomb ~/.codex/skills/billbomb
```

For ChatGPT plugins that read root manifests, point directly at the repository root containing `plugin.json`.

### Direct ZIP download and CLI

Download the ZIP from [GitHub Releases](https://github.com/himanshu5trpth/bill-shock/releases) or clone and install locally with zero external dependencies:

```bash
git clone https://github.com/himanshu5trpth/bill-shock
cd bill-shock
pip install -e .
billbomb --help
```

You can also skip `pip` and run `./billbomb` on Linux/macOS or `billbomb.cmd` on Windows.

## Quick start

```bash
# Inspect the defective sample repo and print patch snippets
billbomb examples/runaway-saas --traffic-rpm 100 --rows 200 --suggest-fixes --verbose

# Block CI if any detonation-tier loop exists
billbomb ./src --fail-on detonation

# Export SARIF 2.1.0 plus an offline dark-mode HTML dossier
billbomb ./src --format sarif --output billbomb.sarif --html autopsy.html

# Preview output without writing files or failing CI exit codes
billbomb ./src --dry-run --html autopsy.html --fail-on detonation

# Verify the repaired example passes even the strictest gate
billbomb examples/runaway-saas/fixed --fail-on leak
```

## CLI options

| Flag | Default | Purpose |
| --- | --- | --- |
| `PATH...` | `.` | One or more files or directories to scan. |
| `--config FILE` | none | JSON config file setting `traffic_rpm`, `rows`, `pricing_catalog`, `ignore_rules`, `exclude`, and `fail_on`. |
| `--traffic-rpm INT` | `100` | Requests per minute used in the 30-day blast-radius model. |
| `--rows INT` | `200` | Rows or items per loop-amplified request. |
| `--output FILE` | stdout | Write the primary report (`text`, `json`, `sarif`, or `markdown`) to `FILE`. |
| `--html FILE` | none | Write a self-contained dark-mode offline HTML Invoice Autopsy Dossier. |
| `--format CHOICE` | `text` | Choose `text`, `json`, `sarif`, or `markdown`. |
| `--fail-on CHOICE` | none | Exit with code `1` if any finding meets or exceeds `detonation`, `high_burn`, or `leak`. |
| `--suggest-fixes` | off | Include concrete patch snippets in `text` and `markdown` reports. |
| `--dry-run` | off | Run the full scan and print output without writing files or returning exit `1`. |
| `--verbose` | off | Show per-finding cost formulas and pricing model assumptions. |
| `--version` | n/a | Print `billbomb (Bill Shock) 0.1.0`. |
| `--help` | n/a | Print usage instructions and flags. |

## Detailed workflow

<p align="center">
  <img src="assets/architecture.png" alt="Bill Shock full component architecture diagram" width="960" />
</p>

Every stage stays inside `bill-shock/scripts/` and uses Python standard-library modules only:

1. **`billbomb.py`** validates CLI flags, merges optional JSON config (`bill-shock/assets/billbomb.config.example.json`), skips caches and excluded globs, and dispatches each file by extension or path.
2. **`engine/query_loop_scanner.py`** parses Python files with `ast.NodeVisitor` and inspects JS/TS loop/callback depth plus comment-stripped SQL statements. It flags N+1 ORM calls (`BS-PY-001`, `BS-JS-001`), HTTP and cloud SDK loops (`BS-PY-002`, `BS-JS-002`), LLM calls in loops (`BS-PY-003`), unbounded `while True` retries (`BS-PY-004`), missing `max_tokens` or unbounded `.read()` inputs (`BS-PY-005`), unbounded fetches (`BS-PY-006`, `BS-JS-003`), full warehouse scans (`BS-SQL-001`), and `SELECT *` projections (`BS-SQL-002`).
3. **`engine/iac_loop_scanner.py`** parses Terraform HCL blocks, Vercel JSON, and YAML files (GitHub Actions, Serverless Framework, AWS SAM, Docker Compose) via a small stdlib YAML subset parser. It extracts event-trigger edges, runs DFS cycle detection (`BS-IAC-001`), flags CI push loops (`BS-IAC-002`), missing Lambda/Cloud Run concurrency caps (`BS-IAC-003`), missing GitHub Actions `timeout-minutes` or `concurrency` (`BS-IAC-004`), NAT Gateway egress traps (`BS-IAC-005`), and infinite log retention or 1-minute crons (`BS-IAC-006`). Disjoint `filter_prefix`/`OUTPUT_PREFIX` or suffix rules mark cycles `[GUARDED]` so isolated pipelines stay quiet.
4. **`engine/blast_estimator.py`** reads `bill-shock/assets/cloud_pricing_catalog.json` and computes deterministic 30-day worst-case USD estimates from your `--traffic-rpm` and `--rows` values. Every estimate displays its exact math and caps infinite recursion at `100x` so totals stay readable. Replace list prices in the JSON catalog with your own committed cloud rates.
5. **`engine/report_and_fixes.py`** hashes the receipt with SHA-256 and renders plain text, JSON, SARIF 2.1.0, Markdown, or the offline dark-mode HTML Invoice Autopsy Dossier with zero external fonts, scripts, or CDN links.

See [bill-shock/references/rules-and-heuristics.md](bill-shock/references/rules-and-heuristics.md) for every rule formula and false-positive guard, and [bill-shock/references/worked-example.md](bill-shock/references/worked-example.md) for the complete defective-to-repaired SaaS diff.

## Suppressing intentional patterns

Add an inline comment on the flagged line or the line above it when a call is bounded elsewhere:

```python
# billbomb: ignore BS-PY-002
resp = httpx.get(url)
```

Comma-separate rule IDs (`BS-PY-001,BS-PY-006`) or add project-wide entries to `ignore_rules` in your config file.

## Testing

```bash
python -m unittest discover -s tests -v
```

CI runs the test suite on Ubuntu (`Python 3.10` and `3.12`) plus a Windows `billbomb.cmd` smoke test.

## Privacy and limits

Bill Shock analyzes local files only. It never reads environment secrets, calls cloud billing APIs, or sends telemetry. Dollar figures are order-of-magnitude worst-case estimates built from editable list-price approximations, not exact invoice forecasts.

## License

Released under the [MIT License](LICENSE). Copyright (c) 2026 Himanshu Tripathi.
