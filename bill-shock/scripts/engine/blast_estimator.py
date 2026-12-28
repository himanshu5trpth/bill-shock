"""Deterministic worst-case monthly cost blast-radius estimator."""

from __future__ import annotations

import json
from pathlib import Path

from .models import CostFinding, MonthlyBlastRadius, Severity

DEFAULT_CATALOG_PATH = Path(__file__).resolve().parent.parent.parent / "assets" / "cloud_pricing_catalog.json"

FALLBACK_PRICING = {
    "catalog_version": "2026-01-fallback",
    "unit_costs": {
        "lambda_invocation": 0.0000002,
        "lambda_gb_sec": 0.0000166667,
        "cloud_run_vcpu_sec": 0.000024,
        "s3_put": 0.000005,
        "s3_get": 0.0000004,
        "bq_tb_scanned": 6.25,
        "db_query": 0.000015,
        "http_call": 0.000002,
        "llm_input_per_1k_tokens": 0.0025,
        "llm_output_per_1k_tokens": 0.01,
        "gha_minute": 0.008,
        "nat_gb": 0.045,
        "cloudwatch_gb": 0.50,
    },
    "defaults": {
        "avg_lambda_gb_sec": 0.5,
        "avg_cloud_run_vcpu_sec": 1.0,
        "avg_llm_input_tokens": 1200,
        "avg_llm_output_tokens": 600,
        "unbounded_llm_output_tokens": 4096,
        "avg_bq_gb_per_scan": 250.0,
        "trigger_cycle_multiplier": 100,
        "retry_loop_multiplier": 50,
        "monthly_nat_gb": 500.0,
        "monthly_cloudwatch_gb": 120.0,
        "monthly_stuck_ci_runs": 12,
        "ci_stuck_minutes": 360,
        "ci_push_loop_runs": 500,
    },
}


def load_pricing_catalog(catalog_path: Path | None = None) -> dict:
    """Load editable JSON pricing catalog, falling back safely if missing."""
    path = catalog_path or DEFAULT_CATALOG_PATH
    if path.exists():
        data = json.loads(path.read_text(encoding="utf-8"))
        return data
    return FALLBACK_PRICING


def estimate_blast_radius(
    findings: list[CostFinding],
    traffic_rpm: int = 100,
    rows_per_request: int = 200,
    catalog: dict | None = None,
) -> MonthlyBlastRadius:
    """Populate per-finding monthly USD estimates and return an aggregate summary."""
    cat = catalog or load_pricing_catalog()
    prices = cat["unit_costs"]
    defaults = cat["defaults"]
    pricing_version = str(cat.get("catalog_version", "unknown"))

    monthly_requests = max(1, traffic_rpm) * 60 * 24 * 30
    rows = max(1, rows_per_request)

    by_severity: dict[str, float] = {sev.value: 0.0 for sev in Severity}
    by_category: dict[str, float] = {}
    total = 0.0

    for f in findings:
        est = 0.0
        formula = ""
        if f.rule_id in {"BS-PY-001", "BS-JS-001"}:
            # N+1 DB queries per request
            extra_queries = monthly_requests * rows
            est = extra_queries * prices["db_query"]
            formula = f"{monthly_requests:,} req/mo * {rows} rows * ${prices['db_query']:.6f}/query"
        elif f.rule_id in {"BS-PY-002", "BS-JS-002"}:
            if f.category == "llm_tokens":
                in_cost = (defaults["avg_llm_input_tokens"] / 1000.0) * prices["llm_input_per_1k_tokens"]
                out_cost = (defaults["avg_llm_output_tokens"] / 1000.0) * prices["llm_output_per_1k_tokens"]
                per_call = in_cost + out_cost
                # Apply cap factor 0.1 of traffic hitting LLM endpoint unless configured otherwise
                llm_req = monthly_requests * 0.1 * rows
                est = llm_req * per_call
                formula = f"10% of {monthly_requests:,} req/mo * {rows} items * ${per_call:.5f}/call"
            else:
                unit_key = "s3_get" if f.resource_unit == "s3_get" else "http_call"
                calls = monthly_requests * rows
                est = calls * prices[unit_key]
                formula = f"{monthly_requests:,} req/mo * {rows} items * ${prices[unit_key]:.7f}/call"
        elif f.rule_id == "BS-PY-003":
            in_cost = (defaults["avg_llm_input_tokens"] / 1000.0) * prices["llm_input_per_1k_tokens"]
            out_cost = (defaults["avg_llm_output_tokens"] / 1000.0) * prices["llm_output_per_1k_tokens"]
            per_call = in_cost + out_cost
            llm_req = monthly_requests * 0.1 * rows
            est = llm_req * per_call
            formula = f"10% of {monthly_requests:,} req/mo * {rows} items * ${per_call:.5f}/call"
        elif f.rule_id == "BS-PY-005":
            in_cost = (defaults["avg_llm_input_tokens"] * 2 / 1000.0) * prices["llm_input_per_1k_tokens"]
            out_cost = (defaults["unbounded_llm_output_tokens"] / 1000.0) * prices["llm_output_per_1k_tokens"]
            per_call = in_cost + out_cost
            llm_req = monthly_requests * 0.1
            est = llm_req * per_call
            formula = f"10% of {monthly_requests:,} req/mo * {defaults['unbounded_llm_output_tokens']} max out tokens (${per_call:.4f}/call)"
        elif f.rule_id == "BS-PY-004":
            mult = defaults["retry_loop_multiplier"]
            unit = prices["http_call"]
            est = monthly_requests * 0.01 * mult * unit
            formula = f"1% flaky of {monthly_requests:,} req/mo * {mult}x retries * ${unit:.6f}"
        elif f.rule_id in {"BS-PY-006", "BS-JS-003"}:
            extra_queries = monthly_requests * 2
            est = extra_queries * prices["db_query"]
            formula = f"{monthly_requests:,} req/mo * 2x wide scan weight * ${prices['db_query']:.6f}"
        elif f.rule_id == "BS-SQL-001":
            scans_per_month = 30 * 24  # hourly analytics refresh
            tb = (defaults["avg_bq_gb_per_scan"] / 1024.0) * scans_per_month
            est = tb * prices["bq_tb_scanned"]
            formula = f"{scans_per_month} scans/mo * {defaults['avg_bq_gb_per_scan']:.0f} GB/scan * ${prices['bq_tb_scanned']:.2f}/TB"
        elif f.rule_id == "BS-SQL-002":
            scans_per_month = 30 * 8
            tb = (defaults["avg_bq_gb_per_scan"] * 0.4 / 1024.0) * scans_per_month
            est = tb * prices["bq_tb_scanned"]
            formula = f"{scans_per_month} scans/mo * {defaults['avg_bq_gb_per_scan'] * 0.4:.0f} GB extra cols * ${prices['bq_tb_scanned']:.2f}/TB"
        elif f.rule_id == "BS-IAC-001":
            # S3 PUT -> Lambda -> S3 PUT recursion bounded in estimate by 100x burst factor
            mult = defaults["trigger_cycle_multiplier"]
            uploads = max(1000, int(monthly_requests * 0.02))
            per_hop = prices["s3_put"] + prices["lambda_invocation"] + (defaults["avg_lambda_gb_sec"] * prices["lambda_gb_sec"])
            est = uploads * mult * per_hop
            formula = f"{uploads:,} seed events/mo * {mult}x recursion cap * ${per_hop:.6f}/hop"
        elif f.rule_id == "BS-IAC-002":
            mins = defaults["ci_push_loop_runs"] * 5
            est = mins * prices["gha_minute"]
            formula = f"{defaults['ci_push_loop_runs']} triggered loops * 5 min * ${prices['gha_minute']:.3f}/min"
        elif f.rule_id == "BS-IAC-003":
            if f.resource_unit == "kubernetes_replica":
                formula = "Not priced: depends on replica resources, uptime and cluster pricing."
            elif f.resource_unit == "cloud_run_vcpu_sec":
                est = monthly_requests * 0.05 * defaults["avg_cloud_run_vcpu_sec"] * prices["cloud_run_vcpu_sec"]
                formula = f"5% spike of {monthly_requests:,} req/mo * ${prices['cloud_run_vcpu_sec']:.6f}/vCPU-s"
            else:
                per_inv = prices["lambda_invocation"] + defaults["avg_lambda_gb_sec"] * prices["lambda_gb_sec"]
                est = monthly_requests * 0.05 * 2 * per_inv
                formula = f"5% uncapped burst of {monthly_requests:,} req/mo * 2x * ${per_inv:.6f}/inv"
        elif f.rule_id == "BS-IAC-004":
            mins = defaults["monthly_stuck_ci_runs"] * defaults["ci_stuck_minutes"]
            est = mins * prices["gha_minute"]
            formula = f"{defaults['monthly_stuck_ci_runs']} stuck runs * {defaults['ci_stuck_minutes']} min * ${prices['gha_minute']:.3f}/min"
        elif f.rule_id == "BS-IAC-005":
            est = defaults["monthly_nat_gb"] * prices["nat_gb"]
            formula = f"{defaults['monthly_nat_gb']:.0f} GB/mo * ${prices['nat_gb']:.3f}/GB NAT fee"
        elif f.rule_id == "BS-IAC-006":
            if f.resource_unit == "lambda_invocation":
                est = 43200 * (prices["lambda_invocation"] + defaults["avg_lambda_gb_sec"] * prices["lambda_gb_sec"])
                formula = "43,200 1-min cron runs/mo * Lambda duration cost"
            else:
                est = defaults["monthly_cloudwatch_gb"] * prices["cloudwatch_gb"]
                formula = f"{defaults['monthly_cloudwatch_gb']:.0f} GB/mo * ${prices['cloudwatch_gb']:.2f}/GB ingest+storage"

        f.estimated_monthly_usd = round(est, 2)
        f.formula = formula
        total += f.estimated_monthly_usd
        by_severity[f.severity.value] = by_severity.get(f.severity.value, 0.0) + f.estimated_monthly_usd
        by_category[f.category] = by_category.get(f.category, 0.0) + f.estimated_monthly_usd

    assumptions = [
        f"Traffic model: {traffic_rpm:,} requests/min ({monthly_requests:,} requests/month, 30-day month).",
        f"Collection size: {rows:,} rows/items per loop-amplified request.",
        "LLM rules assume 10% of total traffic hits AI endpoints (editable in cloud_pricing_catalog.json).",
        f"Infinite trigger cycles are capped at {defaults['trigger_cycle_multiplier']}x amplification for a readable estimate; real cloud bills stop only at hard quota limits.",
        f"SQL warehouse scans assume hourly refresh at {defaults['avg_bq_gb_per_scan']:.0f} GB per unpartitioned scan.",
        f"Pricing catalog version: {pricing_version} (USD, on-demand list approximations).",
    ]
    disclaimer = (
        "Worst-case order-of-magnitude model built from editable list prices. "
        "It flags blast radius, not an exact invoice prediction."
    )

    return MonthlyBlastRadius(
        total_monthly_usd=round(total, 2),
        by_severity=by_severity,
        by_category=by_category,
        traffic_rpm=traffic_rpm,
        rows_per_request=rows,
        monthly_requests=monthly_requests,
        pricing_version=pricing_version,
        assumptions=assumptions,
        disclaimer=disclaimer,
    )
