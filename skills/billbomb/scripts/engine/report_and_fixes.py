"""Formatters (text, JSON, SARIF 2.1.0, Markdown) and offline HTML Invoice Autopsy Dossier."""

from __future__ import annotations

import hashlib
import html
import json
from typing import Any

from .models import CostReceipt, Severity


def compute_receipt_digest(receipt: CostReceipt) -> str:
    """Compute a deterministic SHA-256 hash over findings, cycles, and blast radius."""
    payload = {
        "tool_version": receipt.tool_version,
        "findings": [f.to_dict() for f in receipt.findings],
        "trigger_cycles": [c.to_dict() for c in receipt.trigger_cycles],
        "blast_radius": receipt.blast_radius.to_dict(),
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _verdict_line(receipt: CostReceipt) -> str:
    counts = receipt.counts_by_severity()
    if counts["detonation"] > 0:
        return "VERDICT: Your cloud provider just drafted a thank-you card. Do not ship this."
    if counts["high_burn"] > 0:
        return "VERDICT: Survivable at 10 users. CFO summons scheduled at 10,000."
    if counts["leak"] > 0:
        return "VERDICT: No explosions detected, just loose change leaking through the floorboards."
    return "VERDICT: Clean receipt. Your cloud bill stays boring, which is the highest compliment."


def _fmt_usd(value: float) -> str:
    return f"${value:,.2f}"


def render_text(receipt: CostReceipt, suggest_fixes: bool = False, verbose: bool = False) -> str:
    lines: list[str] = []
    counts = receipt.counts_by_severity()
    bar = "=" * 72
    lines.append(bar)
    lines.append("BILL SHOCK // INVOICE AUTOPSY RECEIPT")
    lines.append("alias: billbomb | zero network calls | pure stdlib paranoia")
    lines.append(bar)
    lines.append(f"Targets       : {', '.join(receipt.target_paths)}")
    lines.append(f"Files scanned : {receipt.files_scanned} (skipped: {receipt.files_skipped})")
    lines.append(
        f"Traffic model : {receipt.blast_radius.traffic_rpm:,} rpm | "
        f"{receipt.blast_radius.rows_per_request:,} rows/req | "
        f"{receipt.blast_radius.monthly_requests:,} req/mo"
    )
    lines.append(
        f"Findings      : {counts['detonation']} DETONATION | "
        f"{counts['high_burn']} HIGH BURN | "
        f"{counts['leak']} LEAK"
    )
    lines.append(f"Est. blast    : {_fmt_usd(receipt.blast_radius.total_monthly_usd)} / month (worst-case model)")
    lines.append(f"Receipt hash  : {receipt.sha256_digest[:16]}...")
    if receipt.dry_run:
        lines.append("Mode          : DRY RUN (no files written, exit forced 0)")
    lines.append("-" * 72)
    lines.append(_verdict_line(receipt))
    lines.append("-" * 72)

    if receipt.trigger_cycles:
        lines.append("TRIGGER GRAPH CYCLES:")
        for cyc in receipt.trigger_cycles:
            tag = "[GUARDED]" if cyc.is_guarded else "[OPEN LOOP]"
            lines.append(f"  {tag} {cyc.format_path()} -- {cyc.reason}")
        lines.append("")

    if not receipt.findings:
        lines.append("No runaway cost bugs found. Treat yourself to one quiet weekend.")
    else:
        ordered = sorted(
            receipt.findings,
            key=lambda f: (-f.severity.rank, -f.estimated_monthly_usd, f.file_path, f.line),
        )
        for idx, f in enumerate(ordered, start=1):
            lines.append(
                f"[{idx}] {f.severity.label:<10} {f.rule_id:<10} "
                f"{_fmt_usd(f.estimated_monthly_usd):>12}/mo  {f.title}"
            )
            lines.append(f"    Where : {f.file_path}:{f.line}")
            lines.append(f"    Proof : {f.evidence}")
            lines.append(f"    Burn  : {f.why_it_burns}")
            if verbose and f.formula:
                lines.append(f"    Math  : {f.formula}")
            if f.quips:
                lines.append(f"    Note  : {f.quips}")
            lines.append(f"    Fix   : {f.fix_summary}")
            if suggest_fixes and f.fix_snippet:
                lines.append("    Patch :")
                for snip_line in f.fix_snippet.splitlines():
                    lines.append(f"      | {snip_line}")
            lines.append("")

    if verbose:
        lines.append("ESTIMATE ASSUMPTIONS:")
        for item in receipt.blast_radius.assumptions:
            lines.append(f"  - {item}")
        lines.append(f"  - {receipt.blast_radius.disclaimer}")
        lines.append("")

    if receipt.warnings:
        lines.append("WARNINGS:")
        for w in receipt.warnings:
            lines.append(f"  ! {w}")

    if receipt.fail_on:
        status = "BREACHED" if receipt.threshold_breached else "PASSED"
        lines.append(f"CI Gate (--fail-on {receipt.fail_on}): {status}")

    lines.append(bar)
    return "\n".join(lines) + "\n"


def render_json(receipt: CostReceipt) -> str:
    return json.dumps(receipt.to_dict(), indent=2) + "\n"


def render_sarif(receipt: CostReceipt) -> str:
    """Emit SARIF 2.1.0 compatible with GitHub Code Scanning and IDE diagnostics."""
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in receipt.findings:
        if f.rule_id not in rules_map:
            rules_map[f.rule_id] = {
                "id": f.rule_id,
                "name": f.category,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.why_it_burns},
                "help": {"text": f.fix_summary},
                "defaultConfiguration": {"level": f.severity.sarif_level},
                "properties": {"tags": ["finops", "cloud-cost", f.category]},
            }
        results.append(
            {
                "ruleId": f.rule_id,
                "level": f.severity.sarif_level,
                "message": {
                    "text": (
                        f"{f.title} (est. {_fmt_usd(f.estimated_monthly_usd)}/mo). "
                        f"{f.why_it_burns} Fix: {f.fix_summary}"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file_path.replace("\\", "/")},
                            "region": {"startLine": max(1, f.line), "startColumn": max(1, f.column)},
                        }
                    }
                ],
                "properties": {
                    "severityTier": f.severity.value,
                    "estimatedMonthlyUsd": round(f.estimated_monthly_usd, 2),
                    "formula": f.formula,
                },
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Bill Shock (billbomb)",
                        "version": receipt.tool_version,
                        "informationUri": "https://github.com/himanshu5trpth/bill-shock",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
                "properties": {
                    "sha256Digest": receipt.sha256_digest,
                    "estimatedTotalMonthlyUsd": round(receipt.blast_radius.total_monthly_usd, 2),
                    "pricingVersion": receipt.blast_radius.pricing_version,
                },
            }
        ],
    }
    return json.dumps(sarif, indent=2) + "\n"


def render_markdown(receipt: CostReceipt, suggest_fixes: bool = False) -> str:
    counts = receipt.counts_by_severity()
    lines = [
        "# Bill Shock Invoice Autopsy",
        "",
        f"> {_verdict_line(receipt)}",
        "",
        f"- **Files scanned:** {receipt.files_scanned} (skipped {receipt.files_skipped})",
        f"- **Findings:** {counts['detonation']} detonation, {counts['high_burn']} high burn, {counts['leak']} leak",
        f"- **Worst-case monthly blast radius:** {_fmt_usd(receipt.blast_radius.total_monthly_usd)}/mo",
        f"- **Traffic model:** {receipt.blast_radius.traffic_rpm:,} rpm, {receipt.blast_radius.rows_per_request:,} rows/req",
        f"- **Receipt SHA-256:** `{receipt.sha256_digest[:16]}`",
        "",
    ]
    if receipt.trigger_cycles:
        lines.extend(["## Trigger Graph Cycles", ""])
        for cyc in receipt.trigger_cycles:
            badge = "GUARDED" if cyc.is_guarded else "OPEN LOOP"
            lines.append(f"- **[{badge}]** `{cyc.format_path()}` ({cyc.reason})")
        lines.append("")

    if not receipt.findings:
        lines.append("No runaway cost hazards found.")
        return "\n".join(lines) + "\n"

    lines.extend(
        [
            "## Findings",
            "",
            "| Severity | Rule | Location | Hazard | Est. / mo |",
            "| --- | --- | --- | --- | ---: |",
        ]
    )
    ordered = sorted(
        receipt.findings,
        key=lambda f: (-f.severity.rank, -f.estimated_monthly_usd, f.file_path, f.line),
    )
    for f in ordered:
        lines.append(
            f"| {f.severity.label} | `{f.rule_id}` | `{f.file_path}:{f.line}` | {f.title} | {_fmt_usd(f.estimated_monthly_usd)} |"
        )
    lines.append("")
    if suggest_fixes:
        lines.extend(["## Suggested Fixes", ""])
        for f in ordered:
            lines.append(f"### {f.rule_id} at `{f.file_path}:{f.line}`")
            lines.append("")
            lines.append(f.fix_summary)
            if f.fix_snippet:
                lines.append("")
                lines.append("```")
                lines.append(f.fix_snippet)
                lines.append("```")
            lines.append("")

    lines.extend(["## Assumptions", ""])
    for item in receipt.blast_radius.assumptions:
        lines.append(f"- {item}")
    lines.append("")
    return "\n".join(lines)


def render_html(receipt: CostReceipt) -> str:
    """Render a self-contained dark-mode offline Invoice Autopsy Dossier HTML report."""
    counts = receipt.counts_by_severity()
    ordered = sorted(
        receipt.findings,
        key=lambda f: (-f.severity.rank, -f.estimated_monthly_usd, f.file_path, f.line),
    )
    max_cost = max((f.estimated_monthly_usd for f in ordered), default=1.0) or 1.0

    cards_html: list[str] = []
    for f in ordered:
        pct = max(4, min(100, int((f.estimated_monthly_usd / max_cost) * 100)))
        sev_cls = html.escape(f.severity.value)
        patch_html = (
            f'<pre class="patch">{html.escape(f.fix_snippet)}</pre>' if f.fix_snippet else ""
        )
        cards_html.append(
            f"""
            <article class="card {sev_cls}">
              <div class="card-head">
                <span class="pill {sev_cls}">{html.escape(f.severity.label)}</span>
                <span class="rule">{html.escape(f.rule_id)}</span>
                <span class="loc">{html.escape(f.file_path)}:{f.line}</span>
                <span class="cost">{html.escape(_fmt_usd(f.estimated_monthly_usd))}/mo</span>
              </div>
              <h3>{html.escape(f.title)}</h3>
              <div class="bar-track"><div class="bar-fill {sev_cls}" style="width:{pct}%"></div></div>
              <pre class="evidence">{html.escape(f.evidence)}</pre>
              <p class="burn">{html.escape(f.why_it_burns)}</p>
              <p class="quip">{html.escape(f.quips)}</p>
              <div class="fix-box">
                <strong>Fix:</strong> {html.escape(f.fix_summary)}
                {patch_html}
              </div>
              <p class="formula">Math: {html.escape(f.formula)}</p>
            </article>
            """
        )

    if not cards_html:
        cards_html.append(
            '<div class="empty-pass">Zero runaway cost bugs detected. Boring cloud bills are undefeated.</div>'
        )

    cycles_html = ""
    if receipt.trigger_cycles:
        items = "".join(
            f'<li class="{"guarded" if c.is_guarded else "open"}">'
            f'<strong>{"GUARDED" if c.is_guarded else "OPEN LOOP"}</strong> '
            f'<code>{html.escape(c.format_path())}</code> — {html.escape(c.reason)}</li>'
            for c in receipt.trigger_cycles
        )
        cycles_html = f'<section class="panel"><h2>Event-Trigger Graph Cycles</h2><ul class="cycles">{items}</ul></section>'

    assumptions_html = "".join(
        f"<li>{html.escape(a)}</li>" for a in receipt.blast_radius.assumptions
    )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Bill Shock — Invoice Autopsy Dossier</title>
<style>
  :root {{
    --bg: #0b0e14;
    --panel: #131823;
    --card: #171e2c;
    --border: #253046;
    --text: #e6ecf5;
    --muted: #93a1b8;
    --red: #ff5d6c;
    --amber: #ffb020;
    --blue: #4ea8ff;
    --green: #38d39f;
    --purple: #b388ff;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; padding: 32px 20px;
    background: var(--bg); color: var(--text);
    font-family: "Segoe UI", system-ui, -apple-system, sans-serif;
    line-height: 1.5;
  }}
  .wrap {{ max-width: 1040px; margin: 0 auto; }}
  header {{
    background: linear-gradient(135deg, #161d2e 0%, #1c1528 100%);
    border: 1px solid var(--border);
    border-radius: 16px;
    padding: 26px 28px;
    margin-bottom: 22px;
  }}
  .kicker {{
    color: var(--amber); font-family: Consolas, monospace;
    font-size: 12px; letter-spacing: 0.12em; text-transform: uppercase;
  }}
  h1 {{ margin: 6px 0 8px; font-size: 30px; letter-spacing: -0.02em; }}
  .verdict {{ color: var(--text); font-size: 16px; margin: 0; }}
  .kpis {{
    display: grid; grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 14px; margin-bottom: 22px;
  }}
  .kpi {{
    background: var(--panel); border: 1px solid var(--border);
    border-radius: 12px; padding: 16px;
  }}
  .kpi .label {{ font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.06em; }}
  .kpi .val {{ font-size: 26px; font-weight: 700; margin-top: 4px; font-family: Consolas, monospace; }}
  .kpi.total .val {{ color: var(--red); }}
  .kpi.det .val {{ color: var(--red); }}
  .kpi.high .val {{ color: var(--amber); }}
  .kpi.leak .val {{ color: var(--blue); }}
  .panel {{
    background: var(--panel); border: 1px solid var(--border);
    border-radius: 12px; padding: 18px 20px; margin-bottom: 22px;
  }}
  h2 {{ margin: 0 0 12px; font-size: 18px; }}
  .cycles {{ list-style: none; padding: 0; margin: 0; }}
  .cycles li {{
    padding: 10px 12px; border-radius: 8px; margin-bottom: 8px;
    background: #101520; border-left: 4px solid var(--red); font-size: 14px;
  }}
  .cycles li.guarded {{ border-left-color: var(--green); }}
  .card {{
    background: var(--card); border: 1px solid var(--border);
    border-left: 5px solid var(--blue);
    border-radius: 12px; padding: 18px 20px; margin-bottom: 16px;
  }}
  .card.detonation {{ border-left-color: var(--red); }}
  .card.high_burn {{ border-left-color: var(--amber); }}
  .card.leak {{ border-left-color: var(--blue); }}
  .card-head {{
    display: flex; flex-wrap: wrap; gap: 10px; align-items: center;
    font-family: Consolas, monospace; font-size: 12px;
  }}
  .pill {{
    padding: 3px 9px; border-radius: 999px; font-weight: 700; color: #0b0e14;
  }}
  .pill.detonation {{ background: var(--red); }}
  .pill.high_burn {{ background: var(--amber); }}
  .pill.leak {{ background: var(--blue); }}
  .rule {{ color: var(--purple); }}
  .loc {{ color: var(--muted); }}
  .cost {{ margin-left: auto; font-size: 15px; font-weight: 700; color: var(--text); }}
  h3 {{ margin: 10px 0 8px; font-size: 18px; }}
  .bar-track {{ height: 7px; background: #0e131d; border-radius: 4px; overflow: hidden; margin-bottom: 12px; }}
  .bar-fill {{ height: 100%; border-radius: 4px; }}
  .bar-fill.detonation {{ background: var(--red); }}
  .bar-fill.high_burn {{ background: var(--amber); }}
  .bar-fill.leak {{ background: var(--blue); }}
  pre {{
    background: #0d1118; border: 1px solid #222b3d; border-radius: 8px;
    padding: 10px 12px; overflow-x: auto; font-family: Consolas, monospace;
    font-size: 12.5px; color: #d5e2f5; margin: 8px 0;
  }}
  .burn {{ margin: 8px 0 4px; font-size: 14px; }}
  .quip {{ margin: 4px 0 10px; color: var(--amber); font-style: italic; font-size: 13.5px; }}
  .fix-box {{ background: #101a1c; border: 1px solid #1f3b3a; border-radius: 8px; padding: 10px 12px; font-size: 13.5px; }}
  .formula {{ color: var(--muted); font-family: Consolas, monospace; font-size: 11.5px; margin: 10px 0 0; }}
  .empty-pass {{
    background: #10241e; border: 1px solid #245c49; color: var(--green);
    padding: 28px; border-radius: 12px; text-align: center; font-size: 18px; font-weight: 600;
  }}
  footer {{ color: var(--muted); font-size: 12px; margin-top: 24px; border-top: 1px solid var(--border); padding-top: 14px; }}
  ul.assump {{ margin: 8px 0 0; padding-left: 18px; color: var(--muted); font-size: 13px; }}
  @media (max-width: 720px) {{ .kpis {{ grid-template-columns: repeat(2, 1fr); }} }}
</style>
</head>
<body>
  <div class="wrap">
    <header>
      <div class="kicker">Bill Shock // Offline Invoice Autopsy Dossier // v{html.escape(receipt.tool_version)}</div>
      <h1>Cloud Blast-Radius Receipt</h1>
      <p class="verdict">{html.escape(_verdict_line(receipt))}</p>
    </header>
    <section class="kpis">
      <div class="kpi total"><div class="label">Worst-Case / Month</div><div class="val">{html.escape(_fmt_usd(receipt.blast_radius.total_monthly_usd))}</div></div>
      <div class="kpi det"><div class="label">Detonations</div><div class="val">{counts['detonation']}</div></div>
      <div class="kpi high"><div class="label">High Burn</div><div class="val">{counts['high_burn']}</div></div>
      <div class="kpi leak"><div class="label">Leaks</div><div class="val">{counts['leak']}</div></div>
    </section>
    {cycles_html}
    <section>{''.join(cards_html)}</section>
    <section class="panel">
      <h2>Model Assumptions</h2>
      <ul class="assump">{assumptions_html}</ul>
    </section>
    <footer>
      Receipt SHA-256: <code>{html.escape(receipt.sha256_digest)}</code> |
      Scanned {receipt.files_scanned} files | Zero network calls |
      {html.escape(receipt.blast_radius.disclaimer)}
    </footer>
  </div>
</body>
</html>
"""
