"""Run every analyzer and collect the results."""
from __future__ import annotations

from dataclasses import dataclass, field
from fnmatch import fnmatch

from specdiff.models import SEVERITY_ORDER

from .exposure import check_exposure
from .scanner import scan_events
from .unauthenticated import check_unauthenticated
from .versions import check_versions


@dataclass
class AnalysisResult:
    findings: list = field(default_factory=list)
    notes: list = field(default_factory=list)


def analyze(events, endpoints, assigned, operations=None, public_patterns=(), ignore=()) -> AnalysisResult:
    """events/assigned: lined up one to one (InventoryBuilder.assign). endpoints: inventory."""
    skip = lambda pattern: any(fnmatch(pattern, p) for p in ignore)
    endpoints = [e for e in endpoints if not skip(e.pattern)]
    kept = [(ev, key) for ev, key in zip(events, assigned) if not skip(key[2])]
    events = [ev for ev, _ in kept]
    assigned = [key for _, key in kept]

    res = AnalysisResult()
    f, notes = check_unauthenticated(endpoints, operations, public_patterns)
    res.findings += f
    res.notes += notes
    res.findings += scan_events(events, assigned, endpoints)
    res.findings += check_exposure(endpoints)
    f, notes = check_versions(endpoints)
    res.findings += f
    res.notes += notes
    res.findings.sort(key=lambda x: (-SEVERITY_ORDER.index(x.severity), x.kind, x.pattern, x.method))
    return res
