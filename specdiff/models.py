from __future__ import annotations

from dataclasses import dataclass, field

SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]


@dataclass
class Finding:
    kind: str                   # e.g. "undocumented_endpoint"
    severity: str               # info / low / medium / high / critical
    method: str
    pattern: str
    message: str
    details: dict = field(default_factory=dict)
    host: str = ""


@dataclass
class DiffResult:
    host: str = ""
    spec_operations: int = 0
    observed_endpoints: int = 0
    matched: list = field(default_factory=list)            # [{"method","pattern","spec_path"}]
    ignored_not_found: list = field(default_factory=list)  # endpoints that only ever returned 404/405
    findings: list = field(default_factory=list)

    def by_kind(self, kind: str) -> list:
        return [f for f in self.findings if f.kind == kind]
