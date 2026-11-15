"""Full scan: inventory + spec diff + security checks + drift + risk ranking.

    python -m risk.cli samples\\vampi_auth.jsonl --spec samples\\vampi_openapi.json --ignore /openapi.json --ignore /createdb --ignore /
    python -m risk.cli samples\\vampi_auth.jsonl --spec samples\\vampi_openapi.json --baseline snapshots\\baseline.json --top 10 -o report.json
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from dataclasses import asdict

from drift import SnapshotError, load_snapshot
from engine import run_scan
from inventory.cli import load_events
from specdiff.models import SEVERITY_ORDER
from specdiff.spec import SpecError


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="risk")
    p.add_argument("jsonl_file")
    p.add_argument("--spec", help="OpenAPI file")
    p.add_argument("--baseline", help="snapshot (.json) to compare against, enables drift")
    p.add_argument("--public", action="append", default=[], help="endpoint pattern that is intentionally public")
    p.add_argument("--ignore", action="append", default=[], help="endpoint pattern to skip")
    p.add_argument("--top", type=int, default=5, help="explain the top N endpoints (default 5)")
    p.add_argument("-o", "--output", help="write the full report as JSON")
    args = p.parse_args(argv)

    try:
        baseline = load_snapshot(args.baseline) if args.baseline else None
        res = run_scan(load_events(args.jsonl_file), args.spec, args.public, args.ignore, baseline)
    except (SpecError, SnapshotError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1

    print(f"\n=== Risk ranking: {res.events} requests, {len(res.endpoints)} endpoints ===")
    for n in res.notes:
        print(f"NOTE: {n}")
    sev = Counter(f.severity for f in res.findings)
    print("Findings: " + (", ".join(f"{sev[s]} {s}" for s in reversed(SEVERITY_ORDER) if sev[s]) or "none"))

    print(f"\n{'RANK':<5}{'SCORE':<7}{'LEVEL':<10}ENDPOINT")
    for i, r in enumerate(res.risks, 1):
        print(f"{i:<5}{r.score:<7}{r.level:<10}{r.method} {r.pattern}")

    print("\nWHY (top endpoints):")
    for r in [r for r in res.risks if r.score > 0][: args.top]:
        print(f"\n  {r.method} {r.pattern}   score {r.score} ({r.level})")
        for why in r.reasons:
            tag = f"{why['severity']}: " if why["severity"] else ""
            print(f"    +{why['points']:<5} {tag}{why['message']}")

    if args.output:
        report = {"notes": res.notes, "risks": [asdict(r) for r in res.risks],
                  "findings": [asdict(f) for f in res.findings]}
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
        print(f"\nWrote {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
