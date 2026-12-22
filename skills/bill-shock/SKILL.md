---
name: bill-shock
description: Static pre-deploy cloud cost coroner that finds N+1 database/HTTP/LLM loops, recursive S3/Lambda/CI trigger cycles, unbounded retries, missing concurrency caps, and full-table warehouse scans before deployment. Use when asked to audit code, Terraform, Serverless, SAM, Docker Compose, SQL, or GitHub Actions for runaway cloud bills, N+1 queries, infinite trigger loops, or token blowups.
---

# Bill Shock (`billbomb`)

Bill Shock runs locally with Python's standard library (zero network calls, zero `eval()`) to catch runaway cloud spend patterns before deploy.

## When to use

- Auditing Python, JS/TS, SQL, Terraform, Serverless, AWS SAM, Vercel cron, Docker Compose, or GitHub Actions files for surprise cloud bills.
- Checking a PR or branch for N+1 queries, LLM calls inside loops, unbounded `while True` retries, or missing `max_tokens`.
- Mapping S3/Lambda/DynamoDB/CI event-trigger graphs to detect recursive billing loops.
- Generating a deterministic SARIF 2.1.0 report, CI gate (`--fail-on detonation|high_burn|leak`), or offline dark-mode HTML **Invoice Autopsy Dossier**.

## Run the scanner

Use the script directly relative to this skill directory (`scripts/billbomb.py`), or invoke `billbomb` if installed via `pip install -e .`:

```bash
python skills/bill-shock/scripts/billbomb.py <path> --suggest-fixes --verbose
```

Common workflows:

```bash
# CI gate blocking self-amplifying loops or LLM loops
python skills/bill-shock/scripts/billbomb.py ./src --fail-on detonation

# Model heavier traffic and export dark-mode HTML dossier + SARIF
python skills/bill-shock/scripts/billbomb.py ./src --traffic-rpm 500 --rows 1000 --format sarif --output billbomb.sarif --html autopsy.html

# Preview without writing files or failing exit status
python skills/bill-shock/scripts/billbomb.py ./src --dry-run --html autopsy.html
```

## How to respond to the user

1. Run `scripts/billbomb.py` with `--format json` (or read stdout) so every line number, rule ID, trigger cycle, and dollar estimate comes verbatim from the tool.
2. Summarize the blast-radius verdict in the sharp, dry FinOps coroner voice while keeping every diagnosis, dollar assumption, and fix instruction exact and actionable.
3. Explicitly note that monthly USD numbers come from `assets/cloud_pricing_catalog.json` (editable list-price approximations, worst-case order-of-magnitude model).
4. Propose minimal, concrete diffs for each finding starting with `DETONATION`, then `HIGH BURN`, then `LEAK`.
5. After applying fixes, re-run `billbomb.py` on the modified paths and report the before/after finding counts and blast-radius drop.

## Reference files

- `references/rules-and-heuristics.md` — full rule catalog, formulas, false-positive guards, and inline suppressions.
- `references/worked-example.md` — complete defective-to-fixed SaaS walkthrough.
- `assets/cloud_pricing_catalog.json` — editable unit prices and model defaults.
- `assets/billbomb.config.example.json` — sample project configuration.
