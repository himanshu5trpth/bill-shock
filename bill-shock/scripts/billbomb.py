#!/usr/bin/env python3
"""Bill Shock (`billbomb`) — pre-deploy cloud cost coroner."""

from __future__ import annotations

import argparse
import datetime as dt
import fnmatch
import json
import sys
from pathlib import Path
from typing import Sequence

# Ensure sibling `engine` package resolves when executed directly as a script
_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

from engine import __version__
from engine.blast_estimator import estimate_blast_radius, load_pricing_catalog
from engine.iac_loop_scanner import detect_trigger_cycles, is_iac_file, scan_iac_file
from engine.models import CostFinding, CostReceipt, Severity, TriggerEdge
from engine.query_loop_scanner import is_code_file, scan_code_file
from engine.report_and_fixes import (
    compute_receipt_digest,
    render_html,
    render_json,
    render_markdown,
    render_sarif,
    render_text,
)

DEFAULT_EXCLUDES = {
    ".git",
    "__pycache__",
    "node_modules",
    ".venv",
    "venv",
    ".mypy_cache",
    ".pytest_cache",
    "dist",
    "build",
}
FAIL_ON_MAP = {
    "detonation": Severity.DETONATION,
    "high_burn": Severity.HIGH_BURN,
    "leak": Severity.LEAK,
}


def load_config(config_path: Path | None) -> dict:
    if config_path is None:
        return {}
    data = json.loads(config_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Config file must contain a JSON object: {config_path}")
    return data


def _matches_exclude(rel_path: str, patterns: list[str]) -> bool:
    posix = rel_path.replace("\\", "/")
    parts = posix.split("/")
    for part in parts:
        if part in DEFAULT_EXCLUDES:
            return True
    for pat in patterns:
        if fnmatch.fnmatch(posix, pat) or fnmatch.fnmatch(parts[-1], pat):
            return True
    return False


def collect_files(targets: list[Path], exclude_patterns: list[str]) -> tuple[list[tuple[Path, str]], int, list[str]]:
    collected: list[tuple[Path, str]] = []
    skipped = 0
    warnings: list[str] = []
    seen: set[Path] = set()

    for target in targets:
        if not target.exists():
            warnings.append(f"Path not found: {target}")
            continue
        if target.is_file():
            resolved = target.resolve()
            if resolved in seen:
                continue
            seen.add(resolved)
            rel = target.name
            if is_code_file(target) or is_iac_file(target):
                collected.append((target, rel))
            else:
                skipped += 1
            continue

        root = target.resolve()
        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            rel = path.resolve().relative_to(root).as_posix()
            if _matches_exclude(rel, exclude_patterns):
                skipped += 1
                continue
            resolved = path.resolve()
            if resolved in seen:
                continue
            seen.add(resolved)
            if is_code_file(path) or is_iac_file(path):
                collected.append((path, rel))
            else:
                skipped += 1

    return collected, skipped, warnings


def run_scan(
    target_paths: list[str],
    *,
    traffic_rpm: int = 100,
    rows_per_request: int = 200,
    pricing_catalog_path: Path | None = None,
    ignore_rules: set[str] | None = None,
    exclude_patterns: list[str] | None = None,
    fail_on: str | None = None,
    dry_run: bool = False,
) -> CostReceipt:
    """Scan code and IaC paths and return a populated CostReceipt."""
    targets = [Path(p) for p in target_paths]
    files, skipped, warnings = collect_files(targets, exclude_patterns or [])
    findings: list[CostFinding] = []
    edges: list[TriggerEdge] = []

    for path, rel_path in files:
        if is_iac_file(path):
            f_iac, e_iac = scan_iac_file(path, rel_path)
            findings.extend(f_iac)
            edges.extend(e_iac)
        elif is_code_file(path):
            f_code, w_code = scan_code_file(path, rel_path)
            findings.extend(f_code)
            warnings.extend(w_code)

    cycles, cycle_findings = detect_trigger_cycles(edges)
    findings.extend(cycle_findings)

    if ignore_rules:
        upper_ignore = {r.upper() for r in ignore_rules}
        findings = [f for f in findings if f.rule_id.upper() not in upper_ignore]

    catalog = load_pricing_catalog(pricing_catalog_path)
    blast = estimate_blast_radius(
        findings,
        traffic_rpm=traffic_rpm,
        rows_per_request=rows_per_request,
        catalog=catalog,
    )

    threshold_breached = False
    if fail_on:
        min_sev = FAIL_ON_MAP[fail_on]
        threshold_breached = any(f.severity.rank >= min_sev.rank for f in findings)

    receipt = CostReceipt(
        tool_version=__version__,
        generated_at=dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat(),
        target_paths=target_paths,
        files_scanned=len(files),
        files_skipped=skipped,
        findings=findings,
        trigger_edges=edges,
        trigger_cycles=cycles,
        blast_radius=blast,
        fail_on=fail_on,
        threshold_breached=threshold_breached,
        dry_run=dry_run,
        warnings=warnings,
    )
    receipt.sha256_digest = compute_receipt_digest(receipt)
    return receipt


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="billbomb",
        description=(
            "Bill Shock (billbomb): catch N+1 queries, infinite cloud trigger loops, "
            "unbounded LLM calls, and missing CI caps before AWS sends a bouquet."
        ),
        epilog="Example: billbomb ./src --traffic-rpm 250 --rows 500 --suggest-fixes --html dossier.html",
    )
    parser.add_argument(
        "paths",
        nargs="*",
        default=["."],
        metavar="PATH",
        help="Files or directories to scan (default: current directory).",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        metavar="FILE",
        help="JSON config file setting traffic_rpm, rows, pricing_catalog, ignore_rules, exclude, fail_on.",
    )
    parser.add_argument(
        "--traffic-rpm",
        type=int,
        default=None,
        metavar="INT",
        help="Requests per minute used for monthly blast-radius modeling (default: 100).",
    )
    parser.add_argument(
        "--rows",
        type=int,
        default=None,
        metavar="INT",
        help="Estimated rows or items per loop-amplified request (default: 200).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        metavar="FILE",
        help="Write primary report output to FILE instead of stdout.",
    )
    parser.add_argument(
        "--html",
        type=Path,
        default=None,
        metavar="FILE",
        help="Write a self-contained dark-mode HTML Invoice Autopsy Dossier to FILE.",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json", "sarif", "markdown"),
        default=None,
        help="Primary report format (default: text).",
    )
    parser.add_argument(
        "--fail-on",
        choices=("detonation", "high_burn", "leak"),
        default=None,
        help="Exit with code 1 if any finding meets or exceeds this severity tier.",
    )
    parser.add_argument(
        "--suggest-fixes",
        action="store_true",
        help="Include concrete patch snippets in text and markdown output.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Run the scan and print summary without writing --output/--html files or failing CI exit codes.",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Print pricing assumptions, formulas, and file scan diagnostics.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"billbomb (Bill Shock) {__version__}",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        cfg = load_config(args.config)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"billbomb error: failed to load config: {exc}", file=sys.stderr)
        return 2

    traffic_rpm = args.traffic_rpm if args.traffic_rpm is not None else int(cfg.get("traffic_rpm", 100))
    rows = args.rows if args.rows is not None else int(cfg.get("rows", 200))
    fmt = args.format or str(cfg.get("format", "text"))
    fail_on = args.fail_on or cfg.get("fail_on")
    if fail_on and fail_on not in FAIL_ON_MAP:
        print(f"billbomb error: invalid fail_on value '{fail_on}'", file=sys.stderr)
        return 2

    pricing_path = Path(cfg["pricing_catalog"]) if cfg.get("pricing_catalog") else None
    if pricing_path and not pricing_path.is_absolute() and args.config is not None:
        pricing_path = (args.config.parent / pricing_path).resolve()

    ignore_rules = set(cfg.get("ignore_rules", []))
    exclude_patterns = list(cfg.get("exclude", []))

    if traffic_rpm <= 0 or rows <= 0:
        print("billbomb error: --traffic-rpm and --rows must be positive integers.", file=sys.stderr)
        return 2

    target_paths = list(args.paths) if args.paths else list(cfg.get("paths", ["."]))
    missing = [p for p in target_paths if not Path(p).exists()]
    if missing:
        print(f"billbomb error: path does not exist: {', '.join(missing)}", file=sys.stderr)
        return 2

    receipt = run_scan(
        target_paths,
        traffic_rpm=traffic_rpm,
        rows_per_request=rows,
        pricing_catalog_path=pricing_path,
        ignore_rules=ignore_rules,
        exclude_patterns=exclude_patterns,
        fail_on=fail_on,
        dry_run=args.dry_run,
    )

    if fmt == "json":
        rendered = render_json(receipt)
    elif fmt == "sarif":
        rendered = render_sarif(receipt)
    elif fmt == "markdown":
        rendered = render_markdown(receipt, suggest_fixes=args.suggest_fixes)
    else:
        rendered = render_text(receipt, suggest_fixes=args.suggest_fixes, verbose=args.verbose)

    if args.dry_run:
        if args.output:
            print(f"[dry-run] Would write {fmt} report to {args.output} ({len(rendered):,} bytes)", file=sys.stderr)
        if args.html:
            print(f"[dry-run] Would write HTML Invoice Autopsy Dossier to {args.html}", file=sys.stderr)
        sys.stdout.write(rendered)
        return 0

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
        if args.verbose:
            print(f"Wrote {fmt} report to {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(rendered)

    if args.html:
        html_doc = render_html(receipt)
        args.html.parent.mkdir(parents=True, exist_ok=True)
        args.html.write_text(html_doc, encoding="utf-8")
        if args.verbose:
            print(f"Wrote HTML dossier to {args.html}", file=sys.stderr)

    if receipt.threshold_breached:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
