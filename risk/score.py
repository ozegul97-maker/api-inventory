"""One transparent score per endpoint, built from its findings.

How it works (every number is shown in the report as a 'reason'):
  1. Each finding is worth points by severity: critical 40, high 30, medium 18, low 6, info 0.
  2. The worst finding counts fully, the next half, the next a quarter... so ten small
     problems do not outrank one serious one.
  3. The total is never lower than a floor set by the worst finding (critical -> 60).
  4. Then bonuses: +10 for risks from 2+ areas (access, exposure, governance), because risks
     combine; +5 for a write method and +5 for high traffic (only if there is already some risk).
  Score is capped at 100.  Levels: 70+ critical, 50+ high, 25+ medium, 1+ low, 0 none.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from analyzers.common import WRITE_METHODS
from specdiff.diff import shape

SEVERITY_POINTS = {"critical": 40, "high": 30, "medium": 18, "low": 6}
FLOOR = {"critical": 60, "high": 40, "medium": 20, "low": 5}
DECAY = 0.5
COMBO_BONUS = 10
WRITE_BONUS = 5
TRAFFIC_BONUS = 5
HIGH_TRAFFIC_CALLS = 20
LEVELS = [(70, "critical"), (50, "high"), (25, "medium"), (1, "low")]

CATEGORY = {
    "unauthenticated_endpoint": "access", "auth_mismatch": "access", "drift_auth_removed": "access",
    "sensitive_data": "exposure", "sensitive_field_name": "exposure", "credentials_in_url": "exposure",
    "undocumented_response_field": "exposure", "drift_new_response_field": "exposure",
}


@dataclass
class EndpointRisk:
    host: str
    method: str
    pattern: str
    score: int = 0
    level: str = "none"
    call_count: int = 0
    reasons: list = field(default_factory=list)     # [{"kind","severity","points","message"}]


def level_for(score: int) -> str:
    for threshold, name in LEVELS:
        if score >= threshold:
            return name
    return "none"


def _score_one(ep, findings) -> EndpointRisk:
    risk = EndpointRisk(ep.host, ep.method, ep.pattern, call_count=ep.call_count)
    scoring = sorted((f for f in findings if f.severity in SEVERITY_POINTS),
                     key=lambda f: -SEVERITY_POINTS[f.severity])
    if not scoring:
        return risk

    total = 0.0
    for i, f in enumerate(scoring):
        pts = SEVERITY_POINTS[f.severity] * (DECAY ** i)
        total += pts
        risk.reasons.append({"kind": f.kind, "severity": f.severity, "points": round(pts, 1), "message": f.message})

    floor = FLOOR[scoring[0].severity]
    if total < floor:                       # never below the minimum for the worst finding
        risk.reasons.append({"kind": "minimum_for_worst_finding", "severity": "", "points": round(floor - total, 1),
                             "message": f"Raised to the minimum for a {scoring[0].severity} finding"})
        total = floor

    if len({CATEGORY.get(f.kind, "governance") for f in scoring}) >= 2:
        total += COMBO_BONUS
        risk.reasons.append({"kind": "combined_risks", "severity": "", "points": COMBO_BONUS,
                             "message": "Findings from more than one area (access, exposure, governance) add up"})
    if ep.method in WRITE_METHODS:
        total += WRITE_BONUS
        risk.reasons.append({"kind": "write_method", "severity": "", "points": WRITE_BONUS,
                             "message": f"{ep.method} can change data"})
    if ep.call_count >= HIGH_TRAFFIC_CALLS:
        total += TRAFFIC_BONUS
        risk.reasons.append({"kind": "high_traffic", "severity": "", "points": TRAFFIC_BONUS,
                             "message": f"Called {ep.call_count} times, so more exposure"})

    risk.score = min(100, round(total))
    risk.level = level_for(risk.score)
    return risk


def score_endpoints(endpoints, findings) -> list:
    """Ranked list, riskiest first. Endpoints with no findings are included with score 0."""
    by_key = {}
    for f in findings:
        by_key.setdefault((f.host, f.method, shape(f.pattern)), []).append(f)
    risks = [_score_one(ep, by_key.get((ep.host, ep.method, shape(ep.pattern)), [])) for ep in endpoints]
    risks.sort(key=lambda r: (-r.score, r.pattern, r.method))
    return risks
