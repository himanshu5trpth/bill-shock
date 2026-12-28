# Bill Shock Rules and Heuristics

Every rule in `billbomb` is deterministic, runs offline with Python's standard library, and pairs each alert with an editable blast-radius formula and an additive remediation snippet.

## Severity Tiers

| Tier | Rank | Meaning | Typical CI Gate |
| --- | ---: | --- | --- |
| `detonation` | 3 | Self-amplifying or unbounded spend loop (recursive triggers, LLM calls in loops, unguarded retries, CI push loops). | Block merge (`--fail-on detonation`) |
| `high_burn` | 2 | Linear or burst cost amplification (N+1 queries, HTTP/S3 calls in loops, unbounded LLM tokens, full warehouse scans, missing concurrency/timeout caps). | Block release branch (`--fail-on high_burn`) |
| `leak` | 1 | Steady waste that compounds quietly (missing `LIMIT`, `SELECT *`, NAT gateway missing VPC endpoint, infinite CloudWatch log retention, 1-minute cron polling). | Track in backlog (`--fail-on leak`) |

## Rule Catalog

### Python AST (`engine/query_loop_scanner.py`)

| Rule | Severity | Trigger Condition | Blast Formula | False-Positive Guard |
| --- | --- | --- | --- | --- |
| `BS-PY-001` | `high_burn` | ORM/DB call (`session.execute`, `session.query`, `cursor.execute`, `.objects.get/filter`) inside `for`/`async for`/`while`/comprehension. | `monthly_req * rows * db_query` | Ignores SQL strings already using `IN (` or `ANY(`. |
| `BS-PY-002` | `high_burn` | HTTP (`requests`, `httpx`, `urllib`, `aiohttp`) or cloud SDK (`s3`, `sqs`, `dynamodb`, `boto3`) call inside a loop. | `monthly_req * rows * (s3_get or http_call)` | Skips functions decorated with cache hints (`lru_cache`, `cache`, `memo`, `redis`). |
| `BS-PY-003` | `detonation` | LLM SDK call (`openai`, `anthropic`, `genai`, `chat.completions.create`, `messages.create`, `generate_content`) inside a loop. | `0.1 * monthly_req * rows * (in_tok + out_tok)` | Requires LLM receiver/chain token match to avoid matching generic `.create()`. |
| `BS-PY-004` | `detonation` | `while True:` wrapping an external HTTP, DB, cloud SDK, or LLM call without both a retry bound and a backoff call. | `0.01 * monthly_req * retry_mult * http_call` | Suppressed when the loop checks a retry/attempt counter and calls `sleep`/`backoff`. |
| `BS-PY-005` | `high_burn` | LLM call missing `max_tokens` / `max_output_tokens` / `max_completion_tokens`, or referencing an unbounded `.read()` / `.read_text()` input. | `0.1 * monthly_req * (2*in_tok + unbounded_out_tok)` | Suppressed when an explicit token cap kwarg is set and no unbounded `.read()` feeds the call. |
| `BS-PY-006` | `leak` | Unbounded ORM `.all()` fetch or raw SQL `SELECT *` string without `LIMIT`. | `monthly_req * 2 * db_query` | Ignores lines slicing `[:`, calling `.limit(`, or including `LIMIT`. |

### JS / TS & SQL (`engine/query_loop_scanner.py`)

| Rule | Severity | Trigger Condition | Blast Formula | False-Positive Guard |
| --- | --- | --- | --- | --- |
| `BS-JS-001` | `high_burn` | Prisma/ORM call (`findUnique`, `findFirst`, `findMany`, `query`, `update`, etc.) inside loop, `.map()`, `.forEach()`, or `Promise.all()`. | `monthly_req * rows * db_query` | Skips comments and single-line pure transforms. |
| `BS-JS-002` | `high_burn` / `detonation` | `fetch`/`axios` (`high_burn`) or LLM SDK (`detonation`) inside loop, `.map()`, `.forEach()`, or `Promise.all()`. | HTTP or LLM formula above | Matches only network/LLM receivers. |
| `BS-JS-003` | `leak` | Prisma `findMany(` without `take:`, `limit:`, or `first:` in the following 6 lines. | `monthly_req * 2 * db_query` | Looks ahead 6 lines so multiline options objects are respected. |
| `BS-SQL-001` | `high_burn` | `SELECT ... FROM ...` lacking both a `LIMIT`/`TOP`/`FETCH FIRST` and a partition predicate (`_PARTITIONDATE`, `event_date`, `ds`, etc.). | `720 * avg_bq_gb_per_scan / 1024 * bq_tb_scanned` | Strips SQL line comments; respects partition predicates. |
| `BS-SQL-002` | `leak` | `SELECT *` present even when `LIMIT` or a partition filter exists. | `240 * 0.4 * avg_bq_gb_per_scan / 1024 * bq_tb_scanned` | Explicit column lists pass cleanly. |

### IaC, Trigger Graph & CI (`engine/iac_loop_scanner.py`)

| Rule | Severity | Trigger Condition | Blast Formula | False-Positive Guard |
| --- | --- | --- | --- | --- |
| `BS-IAC-001` | `detonation` | DFS cycle in directed event-trigger graph (e.g., S3 notification -> Lambda -> writes same bucket, or multi-hop `A -> fn1 -> B -> fn2 -> A`). | `max(1000, 0.02 * monthly_req) * 100x * (s3_put + lambda_inv + lambda_gb_s)` | Cycles with disjoint `filter_prefix`/`OUTPUT_PREFIX` or disjoint suffixes are labeled `[GUARDED]` and do not fire `BS-IAC-001`. |
| `BS-IAC-002` | `detonation` | GitHub Actions `on: push` job running `git push` or `git-auto-commit` without loop prevention, or `workflow_run` targeting itself. | `ci_push_loop_runs * 5 * gha_minute` | Suppressed by `[skip ci]`, `[ci skip]`, `paths-ignore`, or `github.actor` guard. |
| `BS-IAC-003` | `high_burn` | AWS Lambda missing `reserved_concurrent_executions`, Serverless missing `reservedConcurrency`, SAM missing `ReservedConcurrentExecutions`, Cloud Run missing `max_instance_count` / `maxScale`, or Kubernetes HPA missing `spec.maxReplicas` or setting it above 10× `max(1, minReplicas)`. | `0.05 * monthly_req * compute_unit`; HPA not priced without replica/cluster pricing. | HPA defaults omitted `minReplicas` to 1, ignores unresolved template values, and passes bounded literal ranges. |
| `BS-IAC-004` | `high_burn` | GitHub Actions job missing `timeout-minutes` or `concurrency` with `cancel-in-progress: true`. | `monthly_stuck_ci_runs * 360 * gha_minute` | Accepts either workflow-level or job-level `concurrency`. |
| `BS-IAC-005` | `leak` | Terraform `aws_nat_gateway` without an `aws_vpc_endpoint` referencing S3. | `monthly_nat_gb * nat_gb` | Suppressed once an S3 gateway endpoint exists in the file. |
| `BS-IAC-006` | `leak` | CloudWatch log group missing `retention_in_days`, Docker Compose `LOG_LEVEL=DEBUG` with no log rotation, Vercel cron running every minute (`* *`), or literal `LOG_LEVEL=DEBUG` in the final Dockerfile stage or a Kubernetes container. | Log GB or 43,200 cron runs/mo | Passes once applicable retention, rotation, slower schedule, or INFO logging is configured. |

### Container cost checks

- Kubernetes YAML: HPA `maxReplicas` must be explicit. A ceiling over ten times the minimum is a heuristic (not a Kubernetes validation error); tune to the actual load and budget or suppress intentional ranges. Multiple YAML documents are checked independently. The built-in subset parser covers ordinary indentation-based manifests, not rendered Helm templates or arbitrary YAML syntax.
- Dockerfile/Containerfile and Pod-based workloads: a literal `LOG_LEVEL=DEBUG` default can increase volume of shipped logs. Dockerfiles support literal modern and legacy ENV assignments in the final stage; inherited image environment and build-time substitutions are not resolved. Kubernetes container `env` literals are checked; envFrom and valueFrom are not resolved. Logging rotation is a runtime/cluster setting, so the finding recommends INFO and bounded runtime retention, not a claim that the manifest proves rotation is absent.

## Inline Suppressions

When a finding is intentional and bounded elsewhere, add a comment on the flagged line or the line directly above it:

```python
# billbomb: ignore BS-PY-002  (pre-capped to 3 static config URLs)
```

Multiple rule IDs may be comma-separated (`billbomb: ignore BS-PY-001,BS-PY-006`).
