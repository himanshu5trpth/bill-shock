"""Static scanners for Python (AST), JS/TS, and SQL cost-amplification bugs."""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Iterable

from .models import CostFinding, Severity

PYTHON_EXTS = {".py", ".pyi"}
JS_TS_EXTS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
SQL_EXTS = {".sql"}

_ORM_CALL_ATTRS = {"execute", "executemany", "scalar", "scalars", "query", "get", "filter", "filter_by", "all", "first", "one", "find_one", "find_many"}
_ORM_RECEIVER_HINTS = {"session", "db", "conn", "cursor", "cur", "engine", "objects", "collection", "table", "repo", "model", "queryset"}
_DJANGO_MANAGER_ATTRS = {"get", "filter", "exclude", "all", "first", "last", "count", "exists", "create", "update", "delete", "get_or_create"}

_HTTP_MODULES = {"requests", "httpx", "urllib", "aiohttp"}
_HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "request", "urlopen"}
_CLOUD_CALL_ATTRS = {
    "get_object", "put_object", "list_objects", "list_objects_v2", "head_object",
    "copy_object", "delete_object", "get_item", "put_item", "update_item",
    "query", "scan", "invoke", "publish", "send_message", "start_execution",
}
_LLM_ATTRS = {"create", "generate", "generate_content", "complete", "invoke", "ainvoke", "astream", "stream"}
_LLM_RECEIVER_HINTS = {
    "openai", "anthropic", "client", "llm", "completions", "messages",
    "responses", "embeddings", "gemini", "vertex", "bedrock", "model", "genai",
}
_LLM_STRONG_CHAIN_HINTS = ("chat", "completions", "messages", "responses", "embeddings", "openai", "anthropic", "genai", "gemini", "bedrock")
_LLM_TOKEN_CAP_KWARGS = {"max_tokens", "max_output_tokens", "max_completion_tokens", "max_new_tokens"}
_BACKOFF_HINTS = {"sleep", "backoff", "retry_after", "wait", "exponential"}
_RETRY_BOUND_HINTS = {"max_retries", "max_attempts", "retries", "attempts", "attempt", "tries", "limit", "deadline", "timeout"}
_CACHE_HINTS = {"cache", "lru_cache", "memo", "seen", "redis"}

_SELECT_STAR_RE = re.compile(r"\bSELECT\s+\*\s+FROM\b", re.IGNORECASE)
_SQL_FROM_RE = re.compile(r"\bSELECT\b[\s\S]{1,400}?\bFROM\s+[`\"\[\]\w.-]+", re.IGNORECASE)
_LIMIT_RE = re.compile(r"\bLIMIT\s+\d+|\bTOP\s+\d+|\bFETCH\s+FIRST\s+\d+", re.IGNORECASE)
_PARTITION_FILTER_RE = re.compile(
    r"\bWHERE\b[\s\S]*?\b(_PARTITIONDATE|_PARTITIONTIME|_TABLE_SUFFIX|event_date|partition_date|created_date|dt|ds|day|date)\b\s*(=|>=|>|BETWEEN|IN)",
    re.IGNORECASE,
)
_IGNORE_RE = re.compile(r"billbomb\s*:\s*ignore(?:\s+([A-Z0-9,-]+))?", re.IGNORECASE)

_JS_PRISMA_RE = re.compile(
    r"\b(prisma|db|tx|knex|sequelize|mongoose)\s*(?:\.\s*\w+)+\s*\.\s*(findUnique|findFirst|findMany|create|update|delete|upsert|count|aggregate|query|execute|raw)\s*\(",
    re.IGNORECASE,
)
_JS_HTTP_RE = re.compile(r"\b(fetch|axios\.(?:get|post|put|patch|delete|request)|got\.(?:get|post|put|patch|delete))\s*\(", re.IGNORECASE)
_JS_LLM_RE = re.compile(
    r"\b(openai|anthropic|genai|client)\s*(?:\.\s*\w+)*\s*\.\s*(create|generateContent|messages\.create|completions\.create)\s*\(",
    re.IGNORECASE,
)
_JS_LOOP_OPEN_RE = re.compile(
    r"(\bfor\s*\(|\bfor\s+await\s*\(|\bwhile\s*\(|\.\s*(map|forEach|flatMap|reduce)\s*\(\s*(?:async\s*)?(?:\([^)]*\)|\w+)\s*=>|\.\s*(map|forEach|flatMap)\s*\(\s*(?:async\s+)?function|\bPromise\.all\s*\()",
)
_JS_TAKE_LIMIT_RE = re.compile(r"\b(take|limit|first)\s*:", re.IGNORECASE)


def _line_ignored(lines: list[str], line_no: int, rule_id: str) -> bool:
    """Return True if line or preceding line carries a matching billbomb: ignore comment."""
    for idx in (line_no - 1, line_no - 2):
        if 0 <= idx < len(lines):
            match = _IGNORE_RE.search(lines[idx])
            if match:
                specified = match.group(1)
                if not specified:
                    return True
                allowed = {tok.strip().upper() for tok in specified.split(",")}
                if rule_id.upper() in allowed:
                    return True
    return False


def _expr_chain(node: ast.AST) -> list[str]:
    """Flatten `a.b.c` or `a.b().c` into lowercase identifier parts."""
    parts: list[str] = []
    cur: ast.AST | None = node
    while cur is not None:
        if isinstance(cur, ast.Attribute):
            parts.append(cur.attr.lower())
            cur = cur.value
        elif isinstance(cur, ast.Name):
            parts.append(cur.id.lower())
            break
        elif isinstance(cur, ast.Call):
            cur = cur.func
        elif isinstance(cur, ast.Subscript):
            cur = cur.value
        else:
            break
    parts.reverse()
    return parts


def _snippet(lines: list[str], line_no: int) -> str:
    if 1 <= line_no <= len(lines):
        return lines[line_no - 1].strip()[:140]
    return ""


def _loop_contains_break_bound(loop_node: ast.While) -> tuple[bool, bool]:
    """Inspect a `while` loop for a retry counter guard and a sleep/backoff call."""
    has_bound = False
    has_backoff = False
    for child in ast.walk(loop_node):
        if isinstance(child, ast.Name) and child.id.lower() in _RETRY_BOUND_HINTS:
            has_bound = True
        if isinstance(child, ast.Call):
            chain = _expr_chain(child.func)
            if any(part in _BACKOFF_HINTS for part in chain):
                has_backoff = True
            if chain and chain[-1] == "range":
                has_bound = True
        if isinstance(child, ast.If):
            # Look for `if attempts >= 3: break` or `raise`
            if any(isinstance(sub, (ast.Break, ast.Raise, ast.Return)) for sub in ast.walk(child)):
                names = {n.id.lower() for n in ast.walk(child.test) if isinstance(n, ast.Name)}
                if names & _RETRY_BOUND_HINTS:
                    has_bound = True
    return has_bound, has_backoff


def _is_unbounded_read_expr(node: ast.AST) -> bool:
    """Return True if node contains `.read()` / `.read_text()` without an arg cap or slice cap."""
    # Allow `Path(p).read_text()[:MAX_CHARS]` or `f.read(4096)`
    if isinstance(node, ast.Subscript) and node.slice is not None:
        return False
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        if node.func.attr.lower() in {"read", "read_text"} and not node.args:
            return True
    for child in ast.iter_child_nodes(node):
        if _is_unbounded_read_expr(child):
            return True
    return False


def _call_uses_unbounded_read(call_node: ast.Call) -> bool:
    """Detect `.read()` or `open(...).read()` fed into LLM call args/kwargs."""
    return _is_unbounded_read_expr(call_node)


def _is_orm_call(chain: list[str], node: ast.Call) -> bool:
    if len(chain) < 2:
        return False
    attr = chain[-1]
    prev = chain[:-1]
    # Django pattern: Model.objects.get(...)
    if "objects" in prev and attr in _DJANGO_MANAGER_ATTRS:
        return True
    # SQLAlchemy / DBAPI / ORM pattern
    if attr in _ORM_CALL_ATTRS and any(p in _ORM_RECEIVER_HINTS for p in prev):
        if attr in {"get", "all", "first", "one", "filter"} and not (
            "session" in prev or "db" in prev or "query" in prev or "objects" in prev or "model" in prev
        ):
            return False
        return True
    if attr in {"execute", "executemany"} and any(
        p in {"cursor", "cur", "conn", "connection", "session", "db", "tx"} for p in prev
    ):
        return True
    return False


def _is_http_or_cloud_call(chain: list[str]) -> tuple[bool, str]:
    if not chain:
        return False, ""
    attr = chain[-1]
    if chain[0] in _HTTP_MODULES and attr in _HTTP_METHODS:
        return True, "http"
    if len(chain) >= 2 and chain[-2] in {"http", "httpx", "requests", "client", "session", "api"} and attr in {"get", "post", "put", "patch", "delete"}:
        if chain[-2] in {"requests", "httpx", "http", "api"}:
            return True, "http"
    if attr in _CLOUD_CALL_ATTRS and any(p in {"s3", "sqs", "sns", "ddb", "dynamo", "dynamodb", "boto3", "lambda_client", "sfn", "kinesis"} for p in chain[:-1]):
        return True, "cloud_sdk"
    return False, ""


def _is_llm_call(chain: list[str]) -> bool:
    if not chain:
        return False
    attr = chain[-1]
    if attr not in _LLM_ATTRS:
        return False
    joined = ".".join(chain[:-1])
    if any(tok in joined for tok in _LLM_STRONG_CHAIN_HINTS):
        return True
    if attr in {"generate_content", "create"} and any(p in _LLM_RECEIVER_HINTS for p in chain[:-1]):
        return True
    return False


def _func_contains_unbounded_read_var(func_node: ast.AST | None, call_node: ast.Call) -> bool:
    """Detect variables assigned from unbounded `.read()` / `.read_text()` and passed to LLM call."""
    if _call_uses_unbounded_read(call_node):
        return True
    if func_node is None:
        return False
    read_vars: set[str] = set()
    for stmt in ast.walk(func_node):
        if isinstance(stmt, ast.Assign):
            if _is_unbounded_read_expr(stmt.value):
                for tgt in stmt.targets:
                    if isinstance(tgt, ast.Name):
                        read_vars.add(tgt.id)
    if not read_vars:
        return False
    for sub in ast.walk(call_node):
        if isinstance(sub, ast.Name) and sub.id in read_vars:
            return True
    return False


def _is_sql_string_select_star(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        text = node.value
        if _SELECT_STAR_RE.search(text) and not _LIMIT_RE.search(text):
            return text.strip().replace("\n", " ")[:120]
    if isinstance(node, ast.JoinedStr):
        joined = "".join(
            part.value if isinstance(part, ast.Constant) and isinstance(part.value, str) else "{expr}"
            for part in node.values
        )
        if _SELECT_STAR_RE.search(joined) and not _LIMIT_RE.search(joined):
            return joined.strip().replace("\n", " ")[:120]
    return None


def _is_batched_sql(call_node: ast.Call) -> bool:
    for arg in call_node.args:
        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
            upper = arg.value.upper()
            if "ANY(" in upper or " IN (" in upper:
                return True
    return False


def scan_python_file(path: Path, rel_path: str) -> tuple[list[CostFinding], list[str]]:
    """Parse Python with `ast` and detect N+1, LLM loops, unbounded retries, and scans."""
    findings: list[CostFinding] = []
    warnings: list[str] = []
    try:
        source = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return [], [f"Could not read {rel_path}: {exc}"]
    lines = source.splitlines()
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError as exc:
        return [], [f"SyntaxError in {rel_path}:{exc.lineno}: {exc.msg}"]

    seen_keys: set[tuple[str, int]] = set()

    def add(finding: CostFinding) -> None:
        key = (finding.rule_id, finding.line)
        if key in seen_keys or _line_ignored(lines, finding.line, finding.rule_id):
            return
        seen_keys.add(key)
        findings.append(finding)

    class Visitor(ast.NodeVisitor):
        def __init__(self) -> None:
            self.loop_stack: list[ast.AST] = []
            self.func_stack: list[ast.AST] = []
            self.func_has_cache: bool = False

        def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
            prev_cache = self.func_has_cache
            self.func_has_cache = any(
                any(h in ast.unparse(dec).lower() for h in _CACHE_HINTS)
                for dec in node.decorator_list
                if hasattr(ast, "unparse")
            )
            self.func_stack.append(node)
            self.generic_visit(node)
            self.func_stack.pop()
            self.func_has_cache = prev_cache

        visit_AsyncFunctionDef = visit_FunctionDef

        def visit_For(self, node: ast.For) -> None:
            self.loop_stack.append(node)
            self.generic_visit(node)
            self.loop_stack.pop()

        visit_AsyncFor = visit_For

        def visit_ListComp(self, node: ast.ListComp) -> None:
            self.loop_stack.append(node)
            self.generic_visit(node)
            self.loop_stack.pop()

        visit_SetComp = visit_ListComp
        visit_DictComp = visit_ListComp
        visit_GeneratorExp = visit_ListComp

        def visit_While(self, node: ast.While) -> None:
            is_unconditional = (
                isinstance(node.test, ast.Constant) and bool(node.test.value) is True
            )
            has_bound, has_backoff = _loop_contains_break_bound(node)
            if is_unconditional and not (has_bound and has_backoff):
                external_calls = []
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Call):
                        chain = _expr_chain(sub.func)
                        is_http, kind = _is_http_or_cloud_call(chain)
                        if _is_llm_call(chain) or _is_orm_call(chain, sub) or is_http:
                            external_calls.append(".".join(chain))
                if external_calls:
                    missing = []
                    if not has_bound:
                        missing.append("max_retries / break counter")
                    if not has_backoff:
                        missing.append("exponential backoff sleep")
                    add(
                        CostFinding(
                            rule_id="BS-PY-004",
                            severity=Severity.DETONATION,
                            category="retry_loop",
                            title="Unbounded while True retry loop around external call",
                            file_path=rel_path,
                            line=node.lineno,
                            column=node.col_offset + 1,
                            evidence=_snippet(lines, node.lineno) + f" -> calls {external_calls[0]}()",
                            why_it_burns=(
                                "One flaky upstream 500 turns this loop into a permanent wallet shredder. "
                                f"Missing: {', '.join(missing)}."
                            ),
                            fix_summary="Cap attempts with MAX_RETRIES and add capped exponential backoff with jitter.",
                            fix_snippet=(
                                "import random, time\n"
                                "MAX_RETRIES = 4\n"
                                "for attempt in range(MAX_RETRIES):\n"
                                "    try:\n"
                                "        return call_upstream()\n"
                                "    except TransientError:\n"
                                "        if attempt == MAX_RETRIES - 1:\n"
                                "            raise\n"
                                "        time.sleep(min(30.0, (2 ** attempt) + random.uniform(0, 0.5)))"
                            ),
                            resource_unit="retry_call",
                            amplification_note="Multiplies failed traffic until timeout or quota exhaustion.",
                            quips="Your retry loop treats rate-limit 429s like a dare.",
                        )
                    )
            # Treat bounded retry `while True` (counter + backoff) as a retry guard, not an N+1 collection loop
            if is_unconditional and has_bound and has_backoff:
                self.generic_visit(node)
                return
            self.loop_stack.append(node)
            self.generic_visit(node)
            self.loop_stack.pop()

        def visit_Call(self, node: ast.Call) -> None:
            chain = _expr_chain(node.func)
            in_loop = bool(self.loop_stack)
            loop_depth = len(self.loop_stack)
            call_str = ".".join(chain)

            # Rule: BS-PY-003 LLM call inside loop
            if _is_llm_call(chain):
                kw_names = {kw.arg for kw in node.keywords if kw.arg}
                has_token_cap = bool(kw_names & _LLM_TOKEN_CAP_KWARGS)
                unbounded_read = _func_contains_unbounded_read_var(
                    self.func_stack[-1] if self.func_stack else None, node
                )
                if in_loop:
                    add(
                        CostFinding(
                            rule_id="BS-PY-003",
                            severity=Severity.DETONATION,
                            category="llm_tokens",
                            title="LLM API call inside a loop",
                            file_path=rel_path,
                            line=node.lineno,
                            column=node.col_offset + 1,
                            evidence=_snippet(lines, node.lineno),
                            why_it_burns=(
                                f"Each iteration fires {call_str}() at per-token cloud pricing. "
                                "A 500-row batch turns one endpoint hit into 500 paid model completions."
                            ),
                            fix_summary="Batch items into one prompt or cached job with a hard concurrency cap and max_tokens.",
                            fix_snippet=(
                                "# Batch items and cap output tokens\n"
                                "BATCH_SIZE = 20\n"
                                "response = client.chat.completions.create(\n"
                                "    model=MODEL,\n"
                                "    messages=[{'role': 'user', 'content': json.dumps(items[:BATCH_SIZE])}],\n"
                                "    max_tokens=512,\n"
                                ")"
                            ),
                            resource_unit="llm_request",
                            amplification_note=f"Loop depth {loop_depth}: multiplies request volume by rows per request.",
                            quips="Every loop iteration tips the GPU landlord.",
                            metadata={"loop_depth": loop_depth, "has_token_cap": has_token_cap},
                        )
                    )
                if not has_token_cap or unbounded_read:
                    reasons = []
                    if not has_token_cap:
                        reasons.append("missing max_tokens / max_output_tokens")
                    if unbounded_read:
                        reasons.append("prompt references unbounded .read() input")
                    add(
                        CostFinding(
                            rule_id="BS-PY-005",
                            severity=Severity.HIGH_BURN,
                            category="llm_tokens",
                            title="Unbounded LLM token budget",
                            file_path=rel_path,
                            line=node.lineno,
                            column=node.col_offset + 1,
                            evidence=_snippet(lines, node.lineno),
                            why_it_burns=(
                                f"Model call has {', '.join(reasons)}. "
                                "One oversized upload or rambling answer burns a full context window on every run."
                            ),
                            fix_summary="Truncate input text before sending and pass an explicit max_tokens cap.",
                            fix_snippet=(
                                "MAX_INPUT_CHARS = 12_000\n"
                                "safe_text = raw_text[:MAX_INPUT_CHARS]\n"
                                "response = client.chat.completions.create(\n"
                                "    model=MODEL,\n"
                                "    messages=[{'role': 'user', 'content': safe_text}],\n"
                                "    max_tokens=512,\n"
                                ")"
                            ),
                            resource_unit="llm_request",
                            amplification_note="Input or output tokens grow without an upper bound.",
                            quips="No max_tokens? Brave of you to hand a novelist your credit card.",
                        )
                    )

            # Rule: BS-PY-001 N+1 ORM/DB call inside loop
            elif _is_orm_call(chain, node) and in_loop and not _is_batched_sql(node):
                if not (chain[-1] == "all" and loop_depth == 0):
                    add(
                        CostFinding(
                            rule_id="BS-PY-001",
                            severity=Severity.HIGH_BURN,
                            category="n_plus_one",
                            title="N+1 database or ORM query inside loop",
                            file_path=rel_path,
                            line=node.lineno,
                            column=node.col_offset + 1,
                            evidence=_snippet(lines, node.lineno),
                            why_it_burns=(
                                f"{call_str}() runs once per loop iteration instead of fetching rows in a single batch. "
                                "Latency and RDS/DB query charges scale linearly with result size."
                            ),
                            fix_summary="Eager-load relations (select_related / prefetch_related / joinedload) or batch with WHERE id IN (...).",
                            fix_snippet=(
                                "# SQLAlchemy: eager-load or bulk fetch once before the loop\n"
                                "rows = session.execute(\n"
                                "    select(Item).where(Item.owner_id.in_(owner_ids))\n"
                                ").scalars().all()\n"
                                "# Django: Order.objects.select_related('customer').prefetch_related('items')"
                            ),
                            resource_unit="db_query",
                            amplification_note=f"Loop depth {loop_depth}: 1 + rows queries per request.",
                            quips="Your ORM just rediscovered the telegraph, one row per beep.",
                            metadata={"loop_depth": loop_depth},
                        )
                    )

            # Rule: BS-PY-002 HTTP or cloud SDK call inside loop
            elif in_loop and not self.func_has_cache:
                is_http, kind = _is_http_or_cloud_call(chain)
                if is_http:
                    # Skip if loop is inside a single batch call or already guarded by cache hint
                    add(
                        CostFinding(
                            rule_id="BS-PY-002",
                            severity=Severity.HIGH_BURN,
                            category="cloud_api_loop" if kind == "cloud_sdk" else "http_loop",
                            title=f"{'Cloud SDK' if kind == 'cloud_sdk' else 'External HTTP'} call inside loop",
                            file_path=rel_path,
                            line=node.lineno,
                            column=node.col_offset + 1,
                            evidence=_snippet(lines, node.lineno),
                            why_it_burns=(
                                f"{call_str}() executes sequentially inside a loop with no batching or cache. "
                                "Per-request API fees, S3 GET charges, and egress add up fast."
                            ),
                            fix_summary="Use batch APIs, local/Redis caching, or bounded concurrency with a semaphore.",
                            fix_snippet=(
                                "# Batch keys or cache lookups before iterating\n"
                                "cached = cache.get_many(keys)\n"
                                "missing = [k for k in keys if k not in cached]"
                            ),
                            resource_unit="s3_get" if "s3" in chain else "http_call",
                            amplification_note=f"Loop depth {loop_depth}: multiplies external calls by loop size.",
                            quips="S3 GET requests are cheap until a for-loop discovers enthusiasm.",
                            metadata={"loop_depth": loop_depth, "call_kind": kind},
                        )
                    )

            # Rule: BS-PY-006 unbounded ORM .all() or SQL SELECT * without LIMIT
            if chain and chain[-1] == "all" and ("objects" in chain[:-1] or "query" in chain[:-1]):
                call_src = _snippet(lines, node.lineno)
                if not any(tok in call_src for tok in ("[:", ".limit(", "[:limit]", "paginate")):
                    add(
                        CostFinding(
                            rule_id="BS-PY-006",
                            severity=Severity.LEAK,
                            category="unbounded_fetch",
                            title="Unbounded ORM .all() fetch without limit or pagination",
                            file_path=rel_path,
                            line=node.lineno,
                            column=node.col_offset + 1,
                            evidence=call_src,
                            why_it_burns=(
                                "Loading an entire table into memory works on 20 seed rows and explodes on 200,000. "
                                "Database I/O, RAM, and egress climb together."
                            ),
                            fix_summary="Add .limit(page_size) or cursor pagination and select only required columns.",
                            fix_snippet=(
                                "rows = session.execute(\n"
                                "    select(User.id, User.email).order_by(User.id).limit(100)\n"
                                ").all()"
                            ),
                            resource_unit="db_query",
                            amplification_note="Full-table scan grows with total table size.",
                            quips="Works fine in staging! Famous last words before row 1,000,001.",
                        )
                    )

            # Check raw SQL literals passed to execute()
            if chain and chain[-1] in {"execute", "text"} and node.args:
                sql_star = _is_sql_string_select_star(node.args[0])
                if sql_star:
                    add(
                        CostFinding(
                            rule_id="BS-PY-006",
                            severity=Severity.LEAK,
                            category="unbounded_fetch",
                            title="Unbounded SELECT * query without LIMIT",
                            file_path=rel_path,
                            line=node.lineno,
                            column=node.col_offset + 1,
                            evidence=sql_star,
                            why_it_burns=(
                                "SELECT * without LIMIT pulls every column and every row on each call, "
                                "inflating database I/O, warehouse bytes scanned, and serialization cost."
                            ),
                            fix_summary="List explicit column names and enforce a LIMIT or partition predicate.",
                            fix_snippet="SELECT id, status, updated_at FROM orders WHERE updated_at >= :since LIMIT 500;",
                            resource_unit="db_query",
                            amplification_note="Bytes scanned grow with both column width and row count.",
                            quips="SELECT * is just asking the database to dump its purse on the table.",
                        )
                    )

            self.generic_visit(node)

    Visitor().visit(tree)
    return findings, warnings


def _js_in_loop_depth(lines: list[str]) -> list[int]:
    """Track rough brace depth of active loop/map/forEach/Promise.all callbacks."""
    depths: list[int] = []
    brace_depth = 0
    loop_open_depths: list[int] = []
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*"):
            depths.append(len(loop_open_depths))
            continue
        opens_loop = bool(_JS_LOOP_OPEN_RE.search(line))
        if opens_loop:
            loop_open_depths.append(brace_depth)
        depths.append(len(loop_open_depths))
        brace_depth += line.count("{") - line.count("}")
        # Single-line arrow without braces like `items.map(x => fetch(x))`
        if opens_loop and "{" not in line:
            # Close after same line unless it spans multiline
            if line.count("(") <= line.count(")"):
                loop_open_depths.pop()
        else:
            while loop_open_depths and brace_depth <= loop_open_depths[-1]:
                loop_open_depths.pop()
    return depths


def scan_js_ts_file(path: Path, rel_path: str) -> tuple[list[CostFinding], list[str]]:
    """Scan JS/TS files for Prisma/ORM, fetch/axios, and LLM calls inside loops."""
    findings: list[CostFinding] = []
    try:
        source = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return [], [f"Could not read {rel_path}: {exc}"]
    lines = source.splitlines()
    loop_depths = _js_in_loop_depth(lines)

    for idx, line in enumerate(lines):
        line_no = idx + 1
        stripped = line.strip()
        if stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*"):
            continue
        depth = loop_depths[idx]
        if depth > 0:
            prisma_match = _JS_PRISMA_RE.search(line)
            if prisma_match and not _line_ignored(lines, line_no, "BS-JS-001"):
                findings.append(
                    CostFinding(
                        rule_id="BS-JS-001",
                        severity=Severity.HIGH_BURN,
                        category="n_plus_one",
                        title="N+1 Prisma/ORM query inside loop or map callback",
                        file_path=rel_path,
                        line=line_no,
                        evidence=stripped[:140],
                        why_it_burns=(
                            f"{prisma_match.group(0).rstrip('(')} runs per item inside a loop or Promise.all().map(). "
                            "One request multiplies DB connections and query spend by array length."
                        ),
                        fix_summary="Replace per-item lookups with one `findMany({ where: { id: { in: ids } } })` or `include`.",
                        fix_snippet=(
                            "const records = await prisma.account.findMany({\n"
                            "  where: { id: { in: items.map((i) => i.accountId) } },\n"
                            "  select: { id: true, plan: true },\n"
                            "});"
                        ),
                        resource_unit="db_query",
                        amplification_note=f"Nested loop/map depth {depth}.",
                        quips="Promise.all over findUnique is just an N+1 bug wearing sneakers.",
                    )
                )
            llm_match = _JS_LLM_RE.search(line)
            if llm_match and not _line_ignored(lines, line_no, "BS-JS-002"):
                findings.append(
                    CostFinding(
                        rule_id="BS-JS-002",
                        severity=Severity.DETONATION,
                        category="llm_tokens",
                        title="LLM API call inside JS/TS loop or map callback",
                        file_path=rel_path,
                        line=line_no,
                        evidence=stripped[:140],
                        why_it_burns=(
                            "Model calls inside loops multiply token spend by input list length "
                            "and fire concurrently under Promise.all()."
                        ),
                        fix_summary="Batch payloads, enforce concurrency limits, and set max_tokens explicitly.",
                        fix_snippet=(
                            "const response = await openai.chat.completions.create({\n"
                            "  model,\n"
                            "  messages: [{ role: 'user', content: JSON.stringify(items.slice(0, 20)) }],\n"
                            "  max_tokens: 512,\n"
                            "});"
                        ),
                        resource_unit="llm_request",
                        amplification_note=f"Loop/map depth {depth}.",
                        quips="Promise.all plus tokens is how prototypes win the surprise-invoice award.",
                    )
                )
            elif _JS_HTTP_RE.search(line) and not _line_ignored(lines, line_no, "BS-JS-002"):
                findings.append(
                    CostFinding(
                        rule_id="BS-JS-002",
                        severity=Severity.HIGH_BURN,
                        category="http_loop",
                        title="External HTTP call inside loop or map callback",
                        file_path=rel_path,
                        line=line_no,
                        evidence=stripped[:140],
                        why_it_burns=(
                            "Each item triggers an external fetch/axios request with no batching or rate cap. "
                            "External API bills and egress multiply linearly."
                        ),
                        fix_summary="Batch IDs into one bulk endpoint or add caching and a bounded concurrency queue.",
                        fix_snippet="const res = await fetch('/api/bulk', { method: 'POST', body: JSON.stringify({ ids }) });",
                        resource_unit="http_call",
                        amplification_note=f"Loop/map depth {depth}.",
                        quips="Congratulations, your .map() is now a homemade load generator.",
                    )
                )

        if "findMany(" in line and not _line_ignored(lines, line_no, "BS-JS-003"):
            window = "\n".join(lines[idx : min(len(lines), idx + 6)])
            if not _JS_TAKE_LIMIT_RE.search(window):
                findings.append(
                    CostFinding(
                        rule_id="BS-JS-003",
                        severity=Severity.LEAK,
                        category="unbounded_fetch",
                        title="Unbounded findMany() without take or limit",
                        file_path=rel_path,
                        line=line_no,
                        evidence=stripped[:140],
                        why_it_burns=(
                            "findMany() without `take` loads every matching row into memory and drags your DB I/O bill upward."
                        ),
                        fix_summary="Pass `take` and `select` only the fields needed.",
                        fix_snippet="const rows = await prisma.order.findMany({ take: 100, select: { id: true, total: true } });",
                        resource_unit="db_query",
                        amplification_note="Unbounded table read.",
                        quips="findMany() with no take? Hope you enjoy paying RAM rent for 2019 orders.",
                    )
                )
    return findings, []


def scan_sql_file(path: Path, rel_path: str) -> tuple[list[CostFinding], list[str]]:
    """Scan SQL statements for missing LIMIT, missing partition filters, and SELECT *."""
    findings: list[CostFinding] = []
    try:
        source = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return [], [f"Could not read {rel_path}: {exc}"]
    lines = source.splitlines()

    # Track statement start lines cleanly while stripping `--` comments
    cleaned_lines: list[str] = []
    for line in lines:
        if "--" in line and not _IGNORE_RE.search(line):
            cleaned_lines.append(line.split("--", 1)[0])
        else:
            cleaned_lines.append(line)

    pos = 0
    for chunk in re.split(r";", "\n".join(cleaned_lines)):
        start_line = source[:pos].count("\n") + 1
        pos += len(chunk) + 1
        stmt = chunk.strip()
        if not stmt or not re.search(r"\bSELECT\b", stmt, re.IGNORECASE):
            continue
        # Advance start_line past leading blank lines/comments in chunk
        leading_lines = len(chunk) - len(chunk.lstrip("\r\n "))
        actual_line = min(len(lines), start_line + chunk[:leading_lines].count("\n"))
        while actual_line < len(lines) and (
            not lines[actual_line - 1].strip() or lines[actual_line - 1].strip().startswith("--")
        ):
            actual_line += 1

        has_star = bool(_SELECT_STAR_RE.search(stmt))
        has_from = bool(_SQL_FROM_RE.search(stmt))
        has_limit = bool(_LIMIT_RE.search(stmt))
        has_partition = bool(_PARTITION_FILTER_RE.search(stmt))
        compact_evidence = " ".join(stmt.split())[:140]

        if has_from and not has_limit and not has_partition:
            if not _line_ignored(lines, actual_line, "BS-SQL-001"):
                findings.append(
                    CostFinding(
                        rule_id="BS-SQL-001",
                        severity=Severity.HIGH_BURN,
                        category="warehouse_scan",
                        title="Unbounded SQL scan missing LIMIT and partition filter",
                        file_path=rel_path,
                        line=actual_line,
                        evidence=compact_evidence,
                        why_it_burns=(
                            "Columnar warehouses (BigQuery, Snowflake) bill per terabyte scanned or warehouse runtime. "
                            "Without a partition predicate or LIMIT, every run sweeps the whole history table."
                        ),
                        fix_summary="Project only required columns, filter on the partition column, and add LIMIT for previews.",
                        fix_snippet=(
                            "SELECT event_id, user_id, created_at\n"
                            "FROM `analytics.events`\n"
                            "WHERE _PARTITIONDATE >= DATE_SUB(CURRENT_DATE(), INTERVAL 7 DAY)\n"
                            "LIMIT 1000;"
                        ),
                        resource_unit="bq_tb_scanned",
                        amplification_note="Full historical table scan per execution.",
                        quips="BigQuery charges by the byte, and you just ordered the all-you-can-scan buffet.",
                    )
                )
        elif has_star and not _line_ignored(lines, actual_line, "BS-SQL-002"):
            findings.append(
                CostFinding(
                    rule_id="BS-SQL-002",
                    severity=Severity.LEAK,
                    category="warehouse_scan",
                    title="SELECT * drags every column off disk",
                    file_path=rel_path,
                    line=actual_line,
                    evidence=compact_evidence,
                    why_it_burns=(
                        "Even with a LIMIT or partition filter, columnar engines bill for every column in SELECT *. "
                        "A wide JSON payload column multiplies scan cost."
                    ),
                    fix_summary="Replace SELECT * with the exact columns downstream code reads.",
                    fix_snippet="SELECT event_id, user_id, event_type FROM `analytics.events` WHERE event_date = CURRENT_DATE();",
                    resource_unit="bq_tb_scanned",
                    amplification_note="Columnar width multiplies bytes read.",
                    quips="SELECT * is paying for 84 columns when you only read 3.",
                )
            )
    return findings, []


def scan_code_file(path: Path, rel_path: str) -> tuple[list[CostFinding], list[str]]:
    """Dispatch code file by extension to the matching static scanner."""
    suffix = path.suffix.lower()
    if suffix in PYTHON_EXTS:
        return scan_python_file(path, rel_path)
    if suffix in JS_TS_EXTS:
        return scan_js_ts_file(path, rel_path)
    if suffix in SQL_EXTS:
        return scan_sql_file(path, rel_path)
    return [], []


def is_code_file(path: Path) -> bool:
    return path.suffix.lower() in (PYTHON_EXTS | JS_TS_EXTS | SQL_EXTS)


def iter_ignored_rules(text: str) -> Iterable[str]:
    for match in _IGNORE_RE.finditer(text):
        if match.group(1):
            for tok in match.group(1).split(","):
                yield tok.strip().upper()
