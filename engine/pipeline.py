from __future__ import annotations

from dataclasses import dataclass, field
from fnmatch import fnmatch

from analyzers import analyze
from drift import diff_snapshots, endpoints_from_snapshot
from inventory import InventoryBuilder
from risk import score_endpoints
from specdiff import diff_inventory, load_spec, parse_spec, spec_templates
from specdiff.models import SEVERITY_ORDER


@dataclass
class ScanResult:
    events: int = 0
    endpoints: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    risks: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    spec_results: list = field(default_factory=list)     # one DiffResult per host


def run_scan(events, spec=None, public=(), ignore=(), baseline=None) -> ScanResult:
    """events: RawEvent list.  spec: path to an OpenAPI file, or an already-loaded dict (optional).
    baseline: a loaded snapshot dict (optional, enables drift).  May raise SpecError."""
    events = list(events)
    if isinstance(spec, dict):               # already-loaded spec (the website stores it in its database)
        operations = parse_spec(spec)
    else:
        operations = parse_spec(load_spec(spec)) if spec else None
    templates = spec_templates(operations) if operations else None

    builder = InventoryBuilder()
    assigned = builder.assign(events, templates)
    endpoints = builder.build(events, templates)

    analysis = analyze(events, endpoints, assigned, operations, public, ignore)
    res = ScanResult(events=len(events), endpoints=endpoints,
                     findings=list(analysis.findings), notes=list(analysis.notes))

    if operations:
        for host in sorted({e.host for e in endpoints}):
            d = diff_inventory([e for e in endpoints if e.host == host], operations, host, ignore)
            res.spec_results.append(d)
            res.findings += d.findings
    if baseline:
        res.findings += diff_snapshots(endpoints_from_snapshot(baseline), endpoints, ignore)

    scored = [e for e in endpoints if not any(fnmatch(e.pattern, p) for p in ignore)]
    res.risks = score_endpoints(scored, res.findings)
    res.findings.sort(key=lambda f: (-SEVERITY_ORDER.index(f.severity), f.kind, f.pattern, f.method))
    return res
