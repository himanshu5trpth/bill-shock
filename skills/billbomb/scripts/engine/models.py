"""Data models for Bill Shock findings, trigger graphs, and receipts."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Severity tiers ordered by how fast they melt your CFO's desk."""

    DETONATION = "detonation"
    HIGH_BURN = "high_burn"
    LEAK = "leak"
    INFO = "info"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]

    @property
    def label(self) -> str:
        return _SEVERITY_LABEL[self]

    @property
    def sarif_level(self) -> str:
        if self in (Severity.DETONATION, Severity.HIGH_BURN):
            return "error"
        if self is Severity.LEAK:
            return "warning"
        return "note"


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LEAK: 1,
    Severity.HIGH_BURN: 2,
    Severity.DETONATION: 3,
}

_SEVERITY_LABEL: dict[Severity, str] = {
    Severity.DETONATION: "DETONATION",
    Severity.HIGH_BURN: "HIGH BURN",
    Severity.LEAK: "LEAK",
    Severity.INFO: "INFO",
}


@dataclass(frozen=True)
class TriggerEdge:
    """Directed event edge in an infrastructure or workflow trigger graph."""

    source: str
    target: str
    kind: str
    file_path: str
    line: int
    guard: str = ""
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class TriggerCycle:
    """Closed cycle of event triggers that can self-amplify until quota dies."""

    nodes: list[str]
    edges: list[TriggerEdge]
    reason: str
    is_guarded: bool = False

    def format_path(self) -> str:
        return " -> ".join(self.nodes + [self.nodes[0]]) if self.nodes else ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "nodes": list(self.nodes),
            "path": self.format_path(),
            "reason": self.reason,
            "is_guarded": self.is_guarded,
            "edges": [edge.to_dict() for edge in self.edges],
        }


@dataclass
class CostFinding:
    """One detected runaway cost hazard with evidence and concrete fix."""

    rule_id: str
    severity: Severity
    category: str
    title: str
    file_path: str
    line: int
    evidence: str
    why_it_burns: str
    fix_summary: str
    fix_snippet: str = ""
    column: int = 1
    resource_unit: str = ""
    amplification_note: str = ""
    estimated_monthly_usd: float = 0.0
    formula: str = ""
    quips: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        data["severity_label"] = self.severity.label
        data["estimated_monthly_usd"] = round(self.estimated_monthly_usd, 2)
        return data


@dataclass
class MonthlyBlastRadius:
    """Aggregated worst-case monthly spend estimate and explicit assumptions."""

    total_monthly_usd: float
    by_severity: dict[str, float]
    by_category: dict[str, float]
    traffic_rpm: int
    rows_per_request: int
    monthly_requests: int
    pricing_version: str
    assumptions: list[str]
    disclaimer: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_monthly_usd": round(self.total_monthly_usd, 2),
            "by_severity": {k: round(v, 2) for k, v in self.by_severity.items()},
            "by_category": {k: round(v, 2) for k, v in self.by_category.items()},
            "traffic_rpm": self.traffic_rpm,
            "rows_per_request": self.rows_per_request,
            "monthly_requests": self.monthly_requests,
            "pricing_version": self.pricing_version,
            "assumptions": list(self.assumptions),
            "disclaimer": self.disclaimer,
        }


@dataclass
class CostReceipt:
    """Complete signed-by-hash Bill Shock autopsy report."""

    tool_version: str
    generated_at: str
    target_paths: list[str]
    files_scanned: int
    files_skipped: int
    findings: list[CostFinding]
    trigger_edges: list[TriggerEdge]
    trigger_cycles: list[TriggerCycle]
    blast_radius: MonthlyBlastRadius
    fail_on: str | None
    threshold_breached: bool
    dry_run: bool
    sha256_digest: str = ""
    warnings: list[str] = field(default_factory=list)

    def counts_by_severity(self) -> dict[str, int]:
        counts = {sev.value: 0 for sev in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "bill-shock",
            "alias": "billbomb",
            "tool_version": self.tool_version,
            "generated_at": self.generated_at,
            "target_paths": list(self.target_paths),
            "files_scanned": self.files_scanned,
            "files_skipped": self.files_skipped,
            "counts": self.counts_by_severity(),
            "findings": [f.to_dict() for f in self.findings],
            "trigger_edges": [e.to_dict() for e in self.trigger_edges],
            "trigger_cycles": [c.to_dict() for c in self.trigger_cycles],
            "blast_radius": self.blast_radius.to_dict(),
            "fail_on": self.fail_on,
            "threshold_breached": self.threshold_breached,
            "dry_run": self.dry_run,
            "sha256_digest": self.sha256_digest,
            "warnings": list(self.warnings),
        }
