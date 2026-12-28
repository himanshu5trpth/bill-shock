"""IaC, trigger-graph cycle, and CI runaway scanner (zero external dependencies)."""

from __future__ import annotations

import json
import re
import shlex
from pathlib import Path
from typing import Any

from .models import CostFinding, Severity, TriggerCycle, TriggerEdge

_IGNORE_RE = re.compile(r"billbomb\s*:\s*ignore(?:\s+([A-Z0-9,-]+))?", re.IGNORECASE)
_TF_BLOCK_RE = re.compile(
    r'^\s*(resource|module|data)\s+"([^"]+)"(?:\s+"([^"]+)")?\s*\{',
    re.MULTILINE,
)
_KV_STR_RE = re.compile(r'^\s*([a-zA-Z0-9_-]+)\s*=\s*"([^"]*)"', re.MULTILINE)
_KV_REF_RE = re.compile(r'^\s*([a-zA-Z0-9_-]+)\s*=\s*([a-zA-Z0-9_.\[\]-]+)', re.MULTILINE)
_KV_NUM_RE = re.compile(r'^\s*([a-zA-Z0-9_-]+)\s*=\s*(\d+)', re.MULTILINE)
_ENV_WRITE_HINT_RE = re.compile(r"(BUCKET|OUTPUT|DEST|WRITE|TARGET|TABLE|COLLECTION)", re.IGNORECASE)
_S3_PUT_EVENTS = {"s3:ObjectCreated:*", "s3:ObjectCreated:Put", "s3:ObjectCreated:Post", "s3:ObjectCreated:CompleteMultipartUpload"}


def _line_ignored(lines: list[str], line_no: int, rule_id: str) -> bool:
    for idx in (line_no - 1, line_no - 2):
        if 0 <= idx < len(lines):
            match = _IGNORE_RE.search(lines[idx])
            if match:
                spec = match.group(1)
                if not spec:
                    return True
                if rule_id.upper() in {s.strip().upper() for s in spec.split(",")}:
                    return True
    return False


# ---------------------------------------------------------------------------
# Tiny stdlib YAML subset parser (mappings, lists, scalars, comments)
# ---------------------------------------------------------------------------

def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx].rstrip()
    return line.rstrip()


def _parse_yaml_scalar(value: str) -> Any:
    text = value.strip()
    if not text:
        return ""
    if (text.startswith('"') and text.endswith('"')) or (text.startswith("'") and text.endswith("'")):
        return text[1:-1]
    lower = text.lower()
    if lower in ("true", "yes"):
        return True
    if lower in ("false", "no"):
        return False
    if lower in ("null", "~"):
        return None
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    if re.fullmatch(r"-?\d+\.\d+", text):
        return float(text)
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1].strip()
        if not inner:
            return []
        return [_parse_yaml_scalar(item) for item in inner.split(",")]
    return text


def parse_yaml_subset(text: str) -> Any:
    """Parse indentation-based YAML mappings, lists, and scalars with stdlib only."""
    raw_lines: list[tuple[int, str, int]] = []
    for line_no, raw in enumerate(text.splitlines(), start=1):
        cleaned = _strip_yaml_comment(raw)
        if not cleaned.strip() or cleaned.strip() == "---":
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        raw_lines.append((indent, cleaned.lstrip(" "), line_no))

    if not raw_lines:
        return {}

    def parse_block(idx: int, min_indent: int) -> tuple[Any, int]:
        if idx >= len(raw_lines):
            return {}, idx
        indent, content, _ = raw_lines[idx]
        if content.startswith("- ") or content == "-":
            items: list[Any] = []
            while idx < len(raw_lines):
                cur_indent, cur_content, _ = raw_lines[idx]
                if cur_indent < min_indent or not (cur_content.startswith("- ") or cur_content == "-"):
                    break
                if cur_indent != indent:
                    break
                after = cur_content[1:].lstrip(" ")
                idx += 1
                if not after:
                    if idx < len(raw_lines) and raw_lines[idx][0] > cur_indent:
                        nested, idx = parse_block(idx, raw_lines[idx][0])
                        items.append(nested)
                    else:
                        items.append(None)
                elif ":" in after and not (after.startswith('"') or after.startswith("'") or after.startswith("{")):
                    key, val = after.split(":", 1)
                    entry: dict[str, Any] = {}
                    val = val.strip()
                    if val:
                        entry[key.strip().strip("\"'")] = _parse_yaml_scalar(val)
                    elif idx < len(raw_lines) and raw_lines[idx][0] > cur_indent:
                        nested, idx = parse_block(idx, raw_lines[idx][0])
                        entry[key.strip().strip("\"'")] = nested
                    else:
                        entry[key.strip().strip("\"'")] = None
                    # Consume sibling keys belonging to this list-item mapping
                    if idx < len(raw_lines) and raw_lines[idx][0] > cur_indent:
                        extra, idx = parse_block(idx, raw_lines[idx][0])
                        if isinstance(extra, dict):
                            entry.update(extra)
                    items.append(entry)
                else:
                    items.append(_parse_yaml_scalar(after))
            return items, idx

        mapping: dict[str, Any] = {}
        while idx < len(raw_lines):
            cur_indent, cur_content, _ = raw_lines[idx]
            if cur_indent < min_indent or cur_indent != indent:
                break
            if cur_content.startswith("- "):
                break
            if ":" not in cur_content:
                idx += 1
                continue
            key, val = cur_content.split(":", 1)
            key = key.strip().strip("\"'")
            val = val.strip()
            idx += 1
            if val in ("|", ">", "|-", ">-"):
                block_lines: list[str] = []
                while idx < len(raw_lines) and raw_lines[idx][0] > cur_indent:
                    block_lines.append(raw_lines[idx][1])
                    idx += 1
                mapping[key] = "\n".join(block_lines)
            elif val:
                mapping[key] = _parse_yaml_scalar(val)
            elif idx < len(raw_lines) and (
                raw_lines[idx][0] > cur_indent or
                (raw_lines[idx][0] == cur_indent and raw_lines[idx][1].startswith("- "))
            ):
                nested, idx = parse_block(idx, raw_lines[idx][0])
                mapping[key] = nested
            else:
                mapping[key] = {}
        return mapping, idx

    parsed, _ = parse_block(0, raw_lines[0][0])
    return parsed


# ---------------------------------------------------------------------------
# Terraform HCL lightweight block parser
# ---------------------------------------------------------------------------

def _extract_hcl_blocks(text: str) -> list[dict[str, Any]]:
    blocks: list[dict[str, Any]] = []
    for match in _TF_BLOCK_RE.finditer(text):
        kind, rtype, rname = match.group(1), match.group(2), match.group(3) or ""
        start_brace = match.end() - 1
        depth = 0
        end = start_brace
        for i in range(start_brace, len(text)):
            if text[i] == "{":
                depth += 1
            elif text[i] == "}":
                depth -= 1
                if depth == 0:
                    end = i
                    break
        body = text[start_brace + 1 : end]
        line_no = text[: match.start()].count("\n") + 1
        blocks.append(
            {
                "kind": kind,
                "type": rtype,
                "name": rname,
                "id": f"{rtype}.{rname}" if rname else rtype,
                "body": body,
                "line": line_no,
            }
        )
    return blocks


def _extract_nested_block(body: str, name: str) -> list[str]:
    found: list[str] = []
    for match in re.finditer(rf"\b{re.escape(name)}\s*(?:=\s*)?\{{", body):
        depth = 0
        start = match.end() - 1
        for i in range(start, len(body)):
            if body[i] == "{":
                depth += 1
            elif body[i] == "}":
                depth -= 1
                if depth == 0:
                    found.append(body[start + 1 : i])
                    break
    return found


def _ref_to_resource(val: str) -> str:
    cleaned = val.strip().strip('"').strip("${}")
    parts = cleaned.split(".")
    if len(parts) >= 2:
        return f"{parts[0]}.{parts[1]}"
    return cleaned


def _prefix_disjoint(read_prefix: str, write_prefix: str) -> bool:
    if not read_prefix or not write_prefix:
        return False
    rp = read_prefix.lstrip("/")
    wp = write_prefix.lstrip("/")
    if not rp or not wp:
        return False
    return not rp.startswith(wp) and not wp.startswith(rp)


def _suffix_disjoint(read_suffix: str, write_suffix: str) -> bool:
    if not read_suffix or not write_suffix:
        return False
    return read_suffix != write_suffix and not read_suffix.endswith(write_suffix) and not write_suffix.endswith(read_suffix)


def scan_terraform_file(
    path: Path, rel_path: str
) -> tuple[list[CostFinding], list[TriggerEdge], dict[str, dict[str, Any]]]:
    findings: list[CostFinding] = []
    edges: list[TriggerEdge] = []
    resources: dict[str, dict[str, Any]] = {}
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    blocks = _extract_hcl_blocks(text)

    # First pass: index resource properties (regions, prefixes, buckets, tables)
    for blk in blocks:
        if blk["kind"] != "resource":
            continue
        resources[blk["id"]] = blk
        body = blk["body"]
        rtype = blk["type"]

        # Lambda missing reserved_concurrent_executions
        if rtype == "aws_lambda_function":
            if not re.search(r"\breserved_concurrent_executions\s*=", body):
                if not _line_ignored(lines, blk["line"], "BS-IAC-003"):
                    findings.append(
                        CostFinding(
                            rule_id="BS-IAC-003",
                            severity=Severity.HIGH_BURN,
                            category="missing_cap",
                            title="AWS Lambda missing reserved_concurrent_executions",
                            file_path=rel_path,
                            line=blk["line"],
                            evidence=f'resource "aws_lambda_function" "{blk["name"]}"',
                            why_it_burns=(
                                "Without reserved_concurrent_executions, one traffic spike or event loop "
                                "can consume your entire account concurrency pool (default 1,000+ parallel invocations)."
                            ),
                            fix_summary="Set an explicit reserved_concurrent_executions ceiling matching downstream capacity.",
                            fix_snippet=(
                                f'resource "aws_lambda_function" "{blk["name"]}" {{\n'
                                "  # ... existing settings ...\n"
                                "  reserved_concurrent_executions = 25\n"
                                "  timeout                        = 30\n"
                                "}"
                            ),
                            resource_unit="lambda_invocation",
                            amplification_note="Unbounded horizontal fan-out.",
                            quips="Unlimited Lambda concurrency is how a typo rents a supercomputer.",
                        )
                    )
            # Check env vars for potential bucket/table writes (for trigger graph)
            for env_block in _extract_nested_block(body, "environment"):
                for var_block in _extract_nested_block(env_block, "variables"):
                    for k, v in _KV_REF_RE.findall(var_block):
                        if _ENV_WRITE_HINT_RE.search(k):
                            target = _ref_to_resource(v)
                            if target.startswith("aws_s3_bucket.") or target.startswith("aws_dynamodb_table."):
                                write_prefix = ""
                                prefix_match = re.search(r'(?:OUTPUT|WRITE|DEST)_PREFIX\s*=\s*"([^"]*)"', var_block, re.IGNORECASE)
                                if prefix_match:
                                    write_prefix = prefix_match.group(1)
                                edges.append(
                                    TriggerEdge(
                                        source=blk["id"],
                                        target=target,
                                        kind="writes",
                                        file_path=rel_path,
                                        line=blk["line"],
                                        guard=f"write_prefix={write_prefix}" if write_prefix else "",
                                        detail=f"env {k} -> {target}",
                                    )
                                )
            # Look for explicit inline comment/output_prefix
            raw_bucket_refs = re.findall(r"(aws_s3_bucket\.[a-zA-Z0-9_-]+|aws_dynamodb_table\.[a-zA-Z0-9_-]+)", body)
            for ref in dict.fromkeys(raw_bucket_refs):
                if not any(e.source == blk["id"] and e.target == ref for e in edges):
                    edges.append(
                        TriggerEdge(
                            source=blk["id"],
                            target=ref,
                            kind="writes",
                            file_path=rel_path,
                            line=blk["line"],
                            detail=f"references {ref}",
                        )
                    )

        # Cloud Run missing max_instance_count / max_instances
        if rtype in {"google_cloud_run_v2_service", "google_cloud_run_service"}:
            has_max = bool(
                re.search(r"\bmax_instance_count\s*=\s*\d+", body)
                or re.search(r"autoscaling\.knative\.dev/maxScale", body)
            )
            if not has_max and not _line_ignored(lines, blk["line"], "BS-IAC-003"):
                findings.append(
                    CostFinding(
                        rule_id="BS-IAC-003",
                        severity=Severity.HIGH_BURN,
                        category="missing_cap",
                        title="Cloud Run service missing max_instance_count cap",
                        file_path=rel_path,
                        line=blk["line"],
                        evidence=f'resource "{rtype}" "{blk["name"]}"',
                        why_it_burns=(
                            "Cloud Run defaults allow up to 100 instances per revision (or higher if requested). "
                            "A runaway retry loop or bot wave scales CPU and memory billing automatically."
                        ),
                        fix_summary="Add scaling { max_instance_count = N } inside the template block.",
                        fix_snippet=(
                            "template {\n"
                            "  scaling {\n"
                            "    min_instance_count = 0\n"
                            "    max_instance_count = 10\n"
                            "  }\n"
                            "}"
                        ),
                        resource_unit="cloud_run_vcpu_sec",
                        amplification_note="Unbounded container autoscaling.",
                        quips="Autoscaling loves your bank account the way fire loves dry leaves.",
                    )
                )

        # NAT Gateway without VPC gateway endpoint hint
        if rtype == "aws_nat_gateway":
            has_s3_endpoint = any(
                b["type"] == "aws_vpc_endpoint" and "s3" in b["body"].lower()
                for b in blocks
            )
            if not has_s3_endpoint and not _line_ignored(lines, blk["line"], "BS-IAC-005"):
                findings.append(
                    CostFinding(
                        rule_id="BS-IAC-005",
                        severity=Severity.LEAK,
                        category="egress_trap",
                        title="NAT Gateway without S3 VPC gateway endpoint",
                        file_path=rel_path,
                        line=blk["line"],
                        evidence=f'resource "aws_nat_gateway" "{blk["name"]}"',
                        why_it_burns=(
                            "Every gigabyte between private subnets and S3 or DynamoDB pays NAT data-processing "
                            "fees (~$0.045/GB) instead of traversing a free VPC gateway endpoint."
                        ),
                        fix_summary="Add aws_vpc_endpoint resources for S3 and DynamoDB with service_name ending in .s3 / .dynamodb.",
                        fix_snippet=(
                            'resource "aws_vpc_endpoint" "s3" {\n'
                            "  vpc_id            = aws_vpc.main.id\n"
                            '  service_name      = "com.amazonaws.${var.region}.s3"\n'
                            '  vpc_endpoint_type = "Gateway"\n'
                            "}"
                        ),
                        resource_unit="nat_gb",
                        amplification_note="Charges per GB routed to AWS storage services.",
                        quips="Paying NAT tolls to talk to S3 is tipping yourself for walking down your own hallway.",
                    )
                )

        # CloudWatch log group missing retention_in_days
        if rtype == "aws_cloudwatch_log_group":
            if not re.search(r"\bretention_in_days\s*=\s*\d+", body):
                if not _line_ignored(lines, blk["line"], "BS-IAC-006"):
                    findings.append(
                        CostFinding(
                            rule_id="BS-IAC-006",
                            severity=Severity.LEAK,
                            category="log_retention",
                            title="CloudWatch log group retains logs forever",
                            file_path=rel_path,
                            line=blk["line"],
                            evidence=f'resource "aws_cloudwatch_log_group" "{blk["name"]}"',
                            why_it_burns=(
                                "Omitting retention_in_days stores every debug line indefinitely, compounding "
                                "storage fees month after month."
                            ),
                            fix_summary="Set retention_in_days = 14 or 30 and archive compliance logs to S3 Glacier.",
                            fix_snippet=(
                                f'resource "aws_cloudwatch_log_group" "{blk["name"]}" {{\n'
                                "  retention_in_days = 30\n"
                                "}"
                            ),
                            resource_unit="cloudwatch_gb",
                            amplification_note="Compounding log storage every month.",
                            quips="Keeping INFO logs since 2021 is digital hoarding with an invoice.",
                        )
                    )

        # S3 bucket notification -> Lambda trigger edge
        if rtype == "aws_s3_bucket_notification":
            bucket_match = re.search(r"\bbucket\s*=\s*([a-zA-Z0-9_.\[\]-]+)", body)
            bucket_ref = _ref_to_resource(bucket_match.group(1)) if bucket_match else f"unknown_bucket.{blk['name']}"
            for lf in _extract_nested_block(body, "lambda_function"):
                fn_match = re.search(r"\blambda_function_arn\s*=\s*([a-zA-Z0-9_.\[\]-]+)", lf)
                fn_ref = _ref_to_resource(fn_match.group(1)) if fn_match else f"unknown_fn.{blk['name']}"
                prefix_m = re.search(r'\bfilter_prefix\s*=\s*"([^"]*)"', lf)
                suffix_m = re.search(r'\bfilter_suffix\s*=\s*"([^"]*)"', lf)
                read_prefix = prefix_m.group(1) if prefix_m else ""
                read_suffix = suffix_m.group(1) if suffix_m else ""
                guard_parts = []
                if read_prefix:
                    guard_parts.append(f"read_prefix={read_prefix}")
                if read_suffix:
                    guard_parts.append(f"read_suffix={read_suffix}")
                edges.append(
                    TriggerEdge(
                        source=bucket_ref,
                        target=fn_ref,
                        kind="triggers",
                        file_path=rel_path,
                        line=blk["line"],
                        guard=",".join(guard_parts),
                        detail=f"S3 notification ({', '.join(guard_parts) or 'no prefix/suffix filter'})",
                    )
                )

        # DynamoDB / SQS / SNS event source mappings
        if rtype == "aws_lambda_event_source_mapping":
            src_m = re.search(r"\bevent_source_arn\s*=\s*([a-zA-Z0-9_.\[\]-]+)", body)
            fn_m = re.search(r"\bfunction_name\s*=\s*([a-zA-Z0-9_.\[\]-]+)", body)
            if src_m and fn_m:
                edges.append(
                    TriggerEdge(
                        source=_ref_to_resource(src_m.group(1)),
                        target=_ref_to_resource(fn_m.group(1)),
                        kind="triggers",
                        file_path=rel_path,
                        line=blk["line"],
                        detail="event_source_mapping",
                    )
                )

    return findings, edges, resources


def scan_github_workflow(path: Path, rel_path: str) -> tuple[list[CostFinding], list[TriggerEdge]]:
    """Inspect GitHub Actions YAML for missing timeout-minutes, concurrency, and push loops."""
    findings: list[CostFinding] = []
    edges: list[TriggerEdge] = []
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    data = parse_yaml_subset(text)
    if not isinstance(data, dict):
        return [], []

    on_cfg = data.get("on", data.get(True, {}))
    has_push_trigger = False
    has_paths_ignore = False
    if isinstance(on_cfg, str) and on_cfg == "push":
        has_push_trigger = True
    elif isinstance(on_cfg, list) and "push" in on_cfg:
        has_push_trigger = True
    elif isinstance(on_cfg, dict):
        if "push" in on_cfg:
            has_push_trigger = True
            push_cfg = on_cfg["push"]
            if isinstance(push_cfg, dict) and push_cfg.get("paths-ignore"):
                has_paths_ignore = True
        if "workflow_run" in on_cfg:
            wf_run = on_cfg["workflow_run"]
            wf_name = str(data.get("name", path.stem))
            targets = wf_run.get("workflows", []) if isinstance(wf_run, dict) else []
            if isinstance(targets, list) and wf_name in targets:
                edges.append(
                    TriggerEdge(
                        source=f"workflow:{wf_name}",
                        target=f"workflow:{wf_name}",
                        kind="workflow_run",
                        file_path=rel_path,
                        line=1,
                        detail="workflow_run references itself",
                    )
                )

    has_global_concurrency = isinstance(data.get("concurrency"), dict) and bool(
        data["concurrency"].get("cancel-in-progress")
    )

    jobs = data.get("jobs", {})
    if isinstance(jobs, dict):
        for job_name, job in jobs.items():
            if not isinstance(job, dict):
                continue
            job_line = 1
            for idx, ln in enumerate(lines, start=1):
                if re.match(rf"^\s*{re.escape(str(job_name))}\s*:", ln):
                    job_line = idx
                    break
            missing_caps: list[str] = []
            if "timeout-minutes" not in job:
                missing_caps.append("timeout-minutes (defaults to 360 min)")
            job_conc = job.get("concurrency")
            has_job_conc = isinstance(job_conc, dict) and bool(job_conc.get("cancel-in-progress"))
            if not (has_global_concurrency or has_job_conc):
                missing_caps.append("concurrency with cancel-in-progress: true")

            if missing_caps and not _line_ignored(lines, job_line, "BS-IAC-004"):
                findings.append(
                    CostFinding(
                        rule_id="BS-IAC-004",
                        severity=Severity.HIGH_BURN,
                        category="ci_runaway",
                        title=f"GitHub Actions job '{job_name}' missing CI safety cap",
                        file_path=rel_path,
                        line=job_line,
                        evidence=f"job '{job_name}' missing {', '.join(missing_caps)}",
                        why_it_burns=(
                            "One hung step burns 6 hours of runner minutes before GitHub kills it, "
                            "and rapid pushes stack duplicate builds in parallel."
                        ),
                        fix_summary="Add timeout-minutes and a concurrency group with cancel-in-progress: true.",
                        fix_snippet=(
                            "concurrency:\n"
                            "  group: ${{ github.workflow }}-${{ github.ref }}\n"
                            "  cancel-in-progress: true\n"
                            "jobs:\n"
                            f"  {job_name}:\n"
                            "    timeout-minutes: 15"
                        ),
                        resource_unit="gha_minute",
                        amplification_note="Up to 360 minutes per stuck run.",
                        quips="No timeout-minutes? Your CI runner just booked a six-hour spa day.",
                    )
                )

            # Check for git push self-trigger loop inside steps
            steps = job.get("steps", [])
            if has_push_trigger and isinstance(steps, list):
                job_if = str(job.get("if", ""))
                has_actor_guard = "github.actor" in job_if or "skip ci" in job_if.lower()
                for step in steps:
                    if not isinstance(step, dict):
                        continue
                    run_cmd = str(step.get("run", ""))
                    uses = str(step.get("uses", ""))
                    pushes = ("git push" in run_cmd) or ("git-auto-commit" in uses)
                    if pushes:
                        has_skip_ci = ("[skip ci]" in run_cmd.lower()) or ("[ci skip]" in run_cmd.lower()) or ("skip_ci" in str(step.get("with", "")).lower())
                        if not (has_skip_ci or has_paths_ignore or has_actor_guard):
                            if not _line_ignored(lines, job_line, "BS-IAC-002"):
                                findings.append(
                                    CostFinding(
                                        rule_id="BS-IAC-002",
                                        severity=Severity.DETONATION,
                                        category="trigger_loop",
                                        title=f"GitHub Actions job '{job_name}' pushes commits on push trigger without loop guard",
                                        file_path=rel_path,
                                        line=job_line,
                                        evidence=f"on: push -> job '{job_name}' executes git push",
                                        why_it_burns=(
                                            "Auto-committing back to a watched branch with no [skip ci], paths-ignore, "
                                            "or actor check can re-trigger this workflow repeatedly."
                                        ),
                                        fix_summary="Add [skip ci] to commit messages, guard with paths-ignore, or check github.actor != 'github-actions[bot]'.",
                                        fix_snippet=(
                                            "if: ${{ !contains(github.event.head_commit.message, '[skip ci]') }}\n"
                                            "# and in commit step:\n"
                                            'git commit -m "chore: update artifact [skip ci]"'
                                        ),
                                        resource_unit="gha_minute",
                                        amplification_note="Self-retriggering CI build loop.",
                                        quips="CI pushing to its own trigger branch is basically a snake eating its YAML.",
                                    )
                                )
                                edges.append(
                                    TriggerEdge(
                                        source=f"workflow:{path.stem}",
                                        target=f"branch:push",
                                        kind="git_push",
                                        file_path=rel_path,
                                        line=job_line,
                                    )
                                )
                                edges.append(
                                    TriggerEdge(
                                        source="branch:push",
                                        target=f"workflow:{path.stem}",
                                        kind="triggers",
                                        file_path=rel_path,
                                        line=job_line,
                                    )
                                )

    return findings, edges


def scan_serverless_or_sam(path: Path, rel_path: str) -> tuple[list[CostFinding], list[TriggerEdge]]:
    """Scan serverless.yml or AWS SAM template.yaml for recursion and missing caps."""
    findings: list[CostFinding] = []
    edges: list[TriggerEdge] = []
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    data = parse_yaml_subset(text)
    if not isinstance(data, dict):
        return [], []

    # Serverless Framework format
    functions = data.get("functions", {})
    if isinstance(functions, dict):
        for fn_name, fn_cfg in functions.items():
            if not isinstance(fn_cfg, dict):
                continue
            fn_line = next((i for i, l in enumerate(lines, 1) if l.strip().startswith(f"{fn_name}:")), 1)
            if "reservedConcurrency" not in fn_cfg and not _line_ignored(lines, fn_line, "BS-IAC-003"):
                findings.append(
                    CostFinding(
                        rule_id="BS-IAC-003",
                        severity=Severity.HIGH_BURN,
                        category="missing_cap",
                        title=f"Serverless function '{fn_name}' missing reservedConcurrency",
                        file_path=rel_path,
                        line=fn_line,
                        evidence=f"functions.{fn_name} omits reservedConcurrency",
                        why_it_burns="Function scales freely across account concurrency during spikes or loops.",
                        fix_summary="Add `reservedConcurrency: 25` (or workload-appropriate limit).",
                        fix_snippet=f"functions:\n  {fn_name}:\n    reservedConcurrency: 25",
                        resource_unit="lambda_invocation",
                        amplification_note="Unbounded invocation fan-out.",
                        quips="No reservedConcurrency means your cloud bill plays without a seatbelt.",
                    )
                )
            events = fn_cfg.get("events", [])
            if isinstance(events, list):
                for ev in events:
                    if isinstance(ev, dict) and "s3" in ev:
                        s3_cfg = ev["s3"]
                        bucket = s3_cfg.get("bucket", "") if isinstance(s3_cfg, dict) else str(s3_cfg)
                        if bucket:
                            edges.append(
                                TriggerEdge(
                                    source=f"s3:{bucket}",
                                    target=f"fn:{fn_name}",
                                    kind="triggers",
                                    file_path=rel_path,
                                    line=fn_line,
                                )
                            )
            env = fn_cfg.get("environment", {})
            if isinstance(env, dict):
                for k, v in env.items():
                    if _ENV_WRITE_HINT_RE.search(str(k)) and isinstance(v, str) and f"s3:{v}" in {e.source for e in edges}:
                        edges.append(
                            TriggerEdge(
                                source=f"fn:{fn_name}",
                                target=f"s3:{v}",
                                kind="writes",
                                file_path=rel_path,
                                line=fn_line,
                            )
                        )

    # AWS SAM / CloudFormation format
    resources = data.get("Resources", {})
    if isinstance(resources, dict):
        for res_name, res_cfg in resources.items():
            if not isinstance(res_cfg, dict):
                continue
            rtype = res_cfg.get("Type", "")
            props = res_cfg.get("Properties", {})
            res_line = next((i for i, l in enumerate(lines, 1) if l.strip().startswith(f"{res_name}:")), 1)
            if rtype == "AWS::Serverless::Function" and isinstance(props, dict):
                if "ReservedConcurrentExecutions" not in props and not _line_ignored(lines, res_line, "BS-IAC-003"):
                    findings.append(
                        CostFinding(
                            rule_id="BS-IAC-003",
                            severity=Severity.HIGH_BURN,
                            category="missing_cap",
                            title=f"SAM function '{res_name}' missing ReservedConcurrentExecutions",
                            file_path=rel_path,
                            line=res_line,
                            evidence=f"Resources.{res_name} omits ReservedConcurrentExecutions",
                            why_it_burns="Unbounded Lambda scaling turns retry storms into steep monthly invoices.",
                            fix_summary="Add `ReservedConcurrentExecutions: 25` under Properties.",
                            fix_snippet="Properties:\n  ReservedConcurrentExecutions: 25",
                            resource_unit="lambda_invocation",
                            amplification_note="Unbounded invocation fan-out.",
                            quips="Every serverless fan-out starts cute and ends on Hacker News.",
                        )
                    )
    return findings, edges


def scan_vercel_json(path: Path, rel_path: str) -> tuple[list[CostFinding], list[TriggerEdge]]:
    findings: list[CostFinding] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return [], []
    if not isinstance(data, dict):
        return [], []
    crons = data.get("crons", [])
    if isinstance(crons, list):
        for cron in crons:
            if isinstance(cron, dict):
                schedule = str(cron.get("schedule", ""))
                if schedule.startswith("* *") or schedule.startswith("*/1 "):
                    findings.append(
                        CostFinding(
                            rule_id="BS-IAC-006",
                            severity=Severity.LEAK,
                            category="polling_cron",
                            title="Every-minute serverless cron polling schedule",
                            file_path=rel_path,
                            line=1,
                            evidence=f"cron '{cron.get('path', '')}' schedule='{schedule}'",
                            why_it_burns="43,200 scheduled invocations/month per endpoint even when nothing changed.",
                            fix_summary="Switch to event-driven webhooks or relax polling cadence.",
                            fix_snippet='{ "schedule": "*/15 * * * *" }',
                            resource_unit="lambda_invocation",
                            amplification_note="43,200 cron runs per month.",
                            quips="Checking every 60 seconds is anxiety disguised as architecture.",
                        )
                    )
    return findings, []


def scan_compose_file(path: Path, rel_path: str) -> tuple[list[CostFinding], list[TriggerEdge]]:
    findings: list[CostFinding] = []
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    data = parse_yaml_subset(text)
    if not isinstance(data, dict):
        return [], []
    services = data.get("services", {})
    if isinstance(services, dict):
        for svc_name, svc in services.items():
            if not isinstance(svc, dict):
                continue
            logging_cfg = svc.get("logging", {})
            env = svc.get("environment", {})
            if isinstance(env, dict) and str(env.get("LOG_LEVEL", "")).upper() == "DEBUG":
                if not logging_cfg:
                    line_no = next((i for i, l in enumerate(lines, 1) if "LOG_LEVEL" in l), 1)
                    if not _line_ignored(lines, line_no, "BS-IAC-006"):
                        findings.append(
                            CostFinding(
                                rule_id="BS-IAC-006",
                                severity=Severity.LEAK,
                                category="log_retention",
                                title=f"Service '{svc_name}' enables DEBUG logging without rotation",
                                file_path=rel_path,
                                line=line_no,
                                evidence="LOG_LEVEL=DEBUG without logging max-size/max-file cap",
                                why_it_burns="Debug logs multiply shipped log volume and disk consumption quickly.",
                                fix_summary="Use INFO in production and cap json-file max-size/max-file.",
                                fix_snippet=(
                                    "logging:\n"
                                    "  driver: json-file\n"
                                    "  options:\n"
                                    '    max-size: "10m"\n'
                                    '    max-file: "3"'
                                ),
                                resource_unit="cloudwatch_gb",
                                amplification_note="Verbose log ingestion multiplier.",
                                quips="DEBUG logging in production is printing your stack traces onto gold leaf.",
                            )
                        )
    return findings, []


def _yaml_documents(lines: list[str]) -> list[tuple[int, list[str]]]:
    """Keep per-document source offsets when scanning Kubernetes manifest bundles."""
    documents: list[tuple[int, list[str]]] = []
    start = 0
    for index, line in enumerate(lines):
        if re.fullmatch(r"(?:---|\.\.\.)(?:\s+#.*)?\s*", line):
            documents.append((start, lines[start:index]))
            start = index + 1
    documents.append((start, lines[start:]))
    return documents


def _debug_log_finding(rel_path: str, line: int, subject: str, snippet: str) -> CostFinding:
    return CostFinding(
        rule_id="BS-IAC-006",
        severity=Severity.LEAK,
        category="log_retention",
        title=f"{subject} defaults to DEBUG logging",
        file_path=rel_path,
        line=line,
        evidence="LOG_LEVEL=DEBUG",
        why_it_burns="Verbose production logs increase disk use and log ingestion costs; runtime retention is not known from this file.",
        fix_summary="Default to INFO in production and configure bounded log retention at runtime.",
        fix_snippet=snippet,
        resource_unit="cloudwatch_gb",
        amplification_note="Verbose log ingestion multiplier.",
    )


def scan_kubernetes_file(path: Path, rel_path: str) -> tuple[list[CostFinding], list[TriggerEdge]]:
    """Inspect supported Kubernetes HPA and Pod specs without requiring a cluster."""
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    findings: list[CostFinding] = []
    for offset, doc_lines in _yaml_documents(lines):
        data = parse_yaml_subset("\n".join(doc_lines))
        if not isinstance(data, dict):
            continue
        kind = data.get("kind")
        if not isinstance(data.get("apiVersion"), str):
            continue
        metadata = data.get("metadata")
        name = metadata.get("name", "") if isinstance(metadata, dict) else ""
        subject = f"{kind} '{name}'" if name else str(kind)
        spec = data.get("spec")
        if not isinstance(spec, dict):
            continue
        if kind == "HorizontalPodAutoscaler":
            maximum = spec.get("maxReplicas")
            minimum = spec.get("minReplicas", 1)
            missing = "maxReplicas" not in spec or maximum is None or maximum == {}
            # The scale-to-zero case is evaluated against a baseline of one.
            wide = type(maximum) is int and type(minimum) is int and minimum >= 0 and maximum > 10 * max(1, minimum)
            if missing or wide:
                key = "kind" if missing else "maxReplicas"
                line = offset + next((i for i, value in enumerate(doc_lines, 1)
                                      if re.match(rf"^\s*{key}\s*:", value)), 1)
                if not _line_ignored(lines, line, "BS-IAC-003"):
                    cap = max(1, minimum) * 10 if type(minimum) is int and minimum >= 0 else 10
                    evidence = "spec.maxReplicas missing" if missing else f"spec.maxReplicas={maximum}, minReplicas={minimum}"
                    findings.append(CostFinding(
                        rule_id="BS-IAC-003",
                        severity=Severity.HIGH_BURN,
                        category="missing_cap",
                        title=f"{subject} {'missing maxReplicas' if missing else 'has a wide replica range'}",
                        file_path=rel_path,
                        line=line,
                        evidence=evidence,
                        why_it_burns="Kubernetes requires maxReplicas; an overly large ceiling lets scaling consume disproportionate compute capacity.",
                        fix_summary="Set maxReplicas to a ceiling based on your tested workload capacity and budget (example only).",
                        fix_snippet=f"spec:\n  # Keep existing HPA settings; choose a budgeted capacity.\n  maxReplicas: {cap}",
                        resource_unit="kubernetes_replica",
                        amplification_note="Missing or unusually wide horizontal scaling cap.",
                    ))
            continue
        if kind == "CronJob":
            job = spec.get("jobTemplate")
            spec = job.get("spec") if isinstance(job, dict) else None
        if kind in {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob", "ReplicationController"}:
            template = spec.get("template") if isinstance(spec, dict) else None
            spec = template.get("spec") if isinstance(template, dict) else None
        elif kind != "Pod":
            continue
        if not isinstance(spec, dict):
            continue
        # Match the parsed env entries in source order; use key lines for suppressions.
        cursor = 0
        for section, containers in spec.items():
            if section not in {"initContainers", "containers", "ephemeralContainers"}:
                continue
            if not isinstance(containers, list):
                continue
            for container in containers:
                if not isinstance(container, dict):
                    continue
                env = container.get("env")
                if not isinstance(env, list):
                    continue
                for item in env:
                    if not isinstance(item, dict) or item.get("name") != "LOG_LEVEL":
                        continue
                    # Identify the corresponding occurrence even for non-DEBUG entries.
                    line = next((i for i in range(cursor, len(doc_lines))
                                 if re.match(r"^\s*(?:-\s*)?name\s*:\s*['\"]?LOG_LEVEL['\"]?\s*(?:#.*)?$", doc_lines[i])), None)
                    if line is not None:
                        cursor = line + 1
                    if str(item.get("value", "")).upper() != "DEBUG" or line is None:
                        continue
                    line_no = offset + line + 1
                    if not _line_ignored(lines, line_no, "BS-IAC-006"):
                        findings.append(_debug_log_finding(
                            rel_path, line_no, f"{subject} container '{container.get('name', '')}'",
                            'env:\n  - name: LOG_LEVEL\n    value: "INFO"',
                        ))
    return findings, []


def _is_dockerfile(name: str) -> bool:
    return bool(re.fullmatch(r"(?:dockerfile|containerfile)(?:\.[\w.-]+)?|[\w.-]+\.(?:dockerfile|containerfile)", name))


def scan_dockerfile(path: Path, rel_path: str) -> tuple[list[CostFinding], list[TriggerEdge]]:
    """Check literal LOG_LEVEL defaults in the final Dockerfile build stage."""
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    level: tuple[str, int] | None = None
    pending = ""
    start = 1
    seen_from = False
    for index, line in enumerate(lines, 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not pending:
            start = index
        if line.rstrip().endswith("\\"):
            pending += line.rstrip()[:-1] + " "
            continue
        instruction = pending + line.strip()
        pending = ""
        match = re.match(r"^\s*(FROM|ENV)\s+(.+)$", instruction, re.IGNORECASE)
        if not match:
            continue
        if match[1].upper() == "FROM":
            seen_from = True
            level = None
            continue
        if not seen_from:
            continue
        try:
            tokens = shlex.split(match[2])
        except ValueError:
            continue
        if not tokens:
            continue
        # Both ENV key=value and the legacy ENV key value syntax.
        pairs = [token.split("=", 1) for token in tokens if "=" in token] if "=" in tokens[0] else [(tokens[0], " ".join(tokens[1:]))]
        for name, value in pairs:
            if name == "LOG_LEVEL":
                level = value, start
    if level and level[0].upper() == "DEBUG" and not _line_ignored(lines, level[1], "BS-IAC-006"):
        return [_debug_log_finding(rel_path, level[1], "Dockerfile final stage", "ENV LOG_LEVEL=INFO")], []
    return [], []


def _edge_pair_guarded(cycle_edges: list[TriggerEdge]) -> bool:
    """Return True if read_prefix/write_prefix or suffixes on the cycle are disjoint."""
    read_prefix = write_prefix = read_suffix = write_suffix = ""
    for edge in cycle_edges:
        if edge.guard:
            for item in edge.guard.split(","):
                if "=" not in item:
                    continue
                k, v = item.split("=", 1)
                if k == "read_prefix":
                    read_prefix = v
                elif k == "write_prefix":
                    write_prefix = v
                elif k == "read_suffix":
                    read_suffix = v
                elif k == "write_suffix":
                    write_suffix = v
    return _prefix_disjoint(read_prefix, write_prefix) or _suffix_disjoint(read_suffix, write_suffix)


def detect_trigger_cycles(edges: list[TriggerEdge]) -> tuple[list[TriggerCycle], list[CostFinding]]:
    """Find directed cycles in the event-trigger graph using DFS."""
    adjacency: dict[str, list[TriggerEdge]] = {}
    for edge in edges:
        adjacency.setdefault(edge.source, []).append(edge)

    cycles: list[TriggerCycle] = []
    seen_canonical: set[tuple[str, ...]] = set()
    cycle_findings: list[CostFinding] = []

    def dfs(start: str, current: str, path_nodes: list[str], path_edges: list[TriggerEdge]) -> None:
        for edge in adjacency.get(current, []):
            nxt = edge.target
            if nxt == start and path_edges:
                # Canonicalize rotation so A->B->A and B->A->B deduplicate
                rotations = [
                    tuple(path_nodes[i:] + path_nodes[:i]) for i in range(len(path_nodes))
                ]
                canon = min(rotations)
                if canon in seen_canonical:
                    continue
                seen_canonical.add(canon)
                full_edges = path_edges + [edge]
                guarded = _edge_pair_guarded(full_edges)
                reason = (
                    "Disjoint prefix/suffix guard breaks self-retriggering."
                    if guarded
                    else "Trigger source and write target form a closed cycle without disjoint prefix/suffix filters."
                )
                cycle = TriggerCycle(
                    nodes=list(path_nodes),
                    edges=full_edges,
                    reason=reason,
                    is_guarded=guarded,
                )
                cycles.append(cycle)
                if not guarded and edge.kind != "git_push":
                    # Avoid double-reporting pure git_push cycle already emitted as BS-IAC-002
                    if not (path_nodes[0].startswith("workflow:") and "branch:push" in path_nodes):
                        first_edge = full_edges[0]
                        cycle_findings.append(
                            CostFinding(
                                rule_id="BS-IAC-001",
                                severity=Severity.DETONATION,
                                category="trigger_loop",
                                title="Recursive cloud event-trigger cycle",
                                file_path=first_edge.file_path,
                                line=first_edge.line,
                                evidence=cycle.format_path(),
                                why_it_burns=(
                                    f"Events bounce endlessly around {cycle.format_path()}. "
                                    "Each object write or state update invokes the next run until quotas or budgets collapse."
                                ),
                                fix_summary=(
                                    "Add non-overlapping filter_prefix / filter_suffix rules, write outputs to a separate bucket, "
                                    "or drop an explicit idempotency/origin metadata check."
                                ),
                                fix_snippet=(
                                    'lambda_function {\n'
                                    '  lambda_function_arn = aws_lambda_function.worker.arn\n'
                                    '  events              = ["s3:ObjectCreated:*"]\n'
                                    '  filter_prefix       = "incoming/"\n'
                                    '}\n'
                                    '# Write processed output to "processed/" or a separate bucket.'
                                ),
                                resource_unit="lambda_invocation",
                                amplification_note="Exponential/unbounded self-triggering recursion.",
                                quips="Congratulations, you invented a perpetual motion machine billed by the millisecond.",
                            )
                        )
            elif nxt not in path_nodes and len(path_nodes) < 8:
                dfs(start, nxt, path_nodes + [nxt], path_edges + [edge])

    for node in sorted(adjacency):
        dfs(node, node, [node], [])

    return cycles, cycle_findings


def is_iac_file(path: Path) -> bool:
    name = path.name.lower()
    posix = path.as_posix().lower()
    if name.endswith(".tf"):
        return True
    if name in {"serverless.yml", "serverless.yaml", "template.yml", "template.yaml", "vercel.json"}:
        return True
    if "compose" in name and name.endswith((".yml", ".yaml")):
        return True
    if ".github/workflows/" in posix and name.endswith((".yml", ".yaml")):
        return True
    return name.endswith((".yml", ".yaml")) or _is_dockerfile(name)


def scan_iac_file(path: Path, rel_path: str) -> tuple[list[CostFinding], list[TriggerEdge]]:
    name = path.name.lower()
    posix = path.as_posix().lower()
    if name.endswith(".tf"):
        findings, edges, _ = scan_terraform_file(path, rel_path)
        return findings, edges
    if ".github/workflows/" in posix and name.endswith((".yml", ".yaml")):
        return scan_github_workflow(path, rel_path)
    if name in {"serverless.yml", "serverless.yaml", "template.yml", "template.yaml"}:
        return scan_serverless_or_sam(path, rel_path)
    if name == "vercel.json":
        return scan_vercel_json(path, rel_path)
    if "compose" in name and name.endswith((".yml", ".yaml")):
        return scan_compose_file(path, rel_path)
    if name.endswith((".yml", ".yaml")):
        return scan_kubernetes_file(path, rel_path)
    if _is_dockerfile(name):
        return scan_dockerfile(path, rel_path)
    return [], []
