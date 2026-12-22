# Worked Example: Taming a Runaway SaaS Repo

This reference pairs defective code from `examples/runaway-saas/`, the resulting `billbomb` diagnosis, and the repaired code from `examples/runaway-saas/fixed/`.

## Input (Defective)

1. `api.py` queries SQLAlchemy inside a `for` loop (`BS-PY-001`), calls `openai.chat.completions.create()` inside a loop (`BS-PY-003`) without `max_tokens` (`BS-PY-005`), retries inside an unbounded `while True:` (`BS-PY-004`), and runs `SELECT *` without `LIMIT` (`BS-PY-006`).
2. `jobs.ts` runs `prisma.account.findUnique()` inside `Promise.all(orders.map(...))` (`BS-JS-001`) plus `axios.get()` inside a loop (`BS-JS-002`) and an unbounded `findMany()` (`BS-JS-003`).
3. `analytics.sql` executes `SELECT * FROM analytics.events;` with no partition predicate and no `LIMIT` (`BS-SQL-001`).
4. `main.tf` triggers `aws_lambda_function.thumbnailer` on `aws_s3_bucket.uploads` writes while passing `OUTPUT_BUCKET = aws_s3_bucket.uploads.id` with no disjoint prefix (`BS-IAC-001`), omits `reserved_concurrent_executions` (`BS-IAC-003`), omits Cloud Run `max_instance_count` (`BS-IAC-003`), declares `aws_nat_gateway` without an S3 VPC endpoint (`BS-IAC-005`), and leaves `aws_cloudwatch_log_group` retaining logs forever (`BS-IAC-006`).
5. `.github/workflows/deploy.yml` runs `git push` under `on: push` with no `[skip ci]` guard (`BS-IAC-002`) and omits `timeout-minutes` and `concurrency` (`BS-IAC-004`).

## Command

```bash
billbomb examples/runaway-saas --traffic-rpm 100 --rows 200 --suggest-fixes --fail-on detonation --html dossier.html
```

Key output highlights:
- `BS-IAC-001` flags the cycle `aws_s3_bucket.uploads -> aws_lambda_function.thumbnailer -> aws_s3_bucket.uploads`.
- `BS-PY-003` and `BS-PY-005` flag the unbounded LLM loop and missing `max_tokens`.
- `BS-PY-001` and `BS-JS-001` flag the N+1 queries scaling linearly with `--rows`.
- Exit code is `1` because `--fail-on detonation` breached.

## Repair Strategy

Apply the minimal additive fixes in `examples/runaway-saas/fixed/`:
- Bulk-fetch related rows with `.in_(...)` / `findMany({ where: { id: { in: ids } }, take: 100 })`.
- Batch LLM prompts outside loops, truncate `.read()` input, and set `max_tokens=512`.
- Bound retries with `MAX_RETRIES = 4` and capped exponential backoff `time.sleep(...)`.
- Filter BigQuery queries on `_PARTITIONDATE` with explicit columns and `LIMIT`.
- Isolate S3 trigger prefix `filter_prefix = "incoming/"` and write outputs to `OUTPUT_PREFIX = "processed/"`.
- Add `reserved_concurrent_executions = 25`, `max_instance_count = 10`, S3 VPC Gateway endpoint, and `retention_in_days = 30`.
- Add `timeout-minutes: 15`, `concurrency.cancel-in-progress: true`, and `[skip ci]` guard in CI.

Re-run:

```bash
billbomb examples/runaway-saas/fixed --fail-on leak
```

Result: `0 DETONATION | 0 HIGH BURN | 0 LEAK`, `$0.00 / month`, exit code `0`.
