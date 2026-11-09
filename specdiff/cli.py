"""Compare traffic with an OpenAPI spec.

    python -m specdiff.cli samples\\vampi_large.jsonl samples\\vampi_openapi.json
    python -m specdiff.cli samples\\vampi_large.jsonl samples\\vampi_openapi.json --host localhost:5000 --ignore /openapi.json --ignore /createdb
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from dataclasses import asdict

from inventory.builder import InventoryBuilder
from inventory.cli import load_events

from .diff import diff_inventory
from .models import SEVERITY_ORDER
from .spec import SpecError, load_spec, parse_spec, spec_templates

TITLES = {
    "undocumented_endpoint": "SHADOW APIs (in traffic, not in spec)",
    "undocumented_method": "UNDOCUMENTED METHODS (path is documented, method is not)",
    "auth_mismatch": "AUTH MISMATCH (spec says protected, traffic got in anonymously)",
    "deprecated_in_use": "DEPRECATED BUT STILL USED",
    "undocumented_request_field": "UNDOCUMENTED REQUEST FIELDS (mass-assignment hints)",
    "undocumented_response_field": "UNDOCUMENTED RESPONSE FIELDS (excessive data exposure)",
    "undocumented_request_body": "REQUEST BODIES NOT IN SPEC",
    "undocumented_query_param": "UNDOCUMENTED QUERY PARAMETERS",
    "undocumented_status": "UNDOCUMENTED STATUS CODES",
    "type_mismatch": "TYPE MISMATCHES",
    "not_observed": "NOT OBSERVED (in spec, never seen in traffic)",
}


def print_grouped(items) -> None:
    """Same problem on many endpoints -> show it once."""
    groups = {}
    for f in items:
        groups.setdefault((f.severity, f.message), []).append(f)
    for (severity, message), fs in groups.items():
        if len(fs) == 1:
            print(f"  [{severity:<8}] {fs[0].method:<7} {fs[0].pattern}")
        else:
            names = ", ".join(f"{x.method} {x.pattern}" for x in fs[:3])
            more = f", +{len(fs) - 3} more" if len(fs) > 3 else ""
            print(f"  [{severity:<8}] {len(fs)} endpoints ({names}{more})")
        print(f"             {message}")


def print_result(res, spec_name: str) -> None:
    print(f"\n=== {res.host or 'all hosts'}  vs  {spec_name} ===")
    cov = round(100 * len(res.matched) / res.spec_operations) if res.spec_operations else 0
    print(f"Spec operations: {res.spec_operations}   Observed endpoints: {res.observed_endpoints}   "
          f"Matched: {len(res.matched)}   Coverage: {cov}%")
    sev = Counter(f.severity for f in res.findings)
    print("Findings: " + (", ".join(f"{sev[s]} {s}" for s in reversed(SEVERITY_ORDER) if sev[s]) or "none"))
    if res.ignored_not_found:
        print(f"Ignored {len(res.ignored_not_found)} endpoint(s) that only returned 404/405 (not real endpoints)")

    for kind, title in TITLES.items():
        items = res.by_kind(kind)
        if not items:
            continue
        print(f"\n{title}: {len(items)}")
        print_grouped(items)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="specdiff")
    p.add_argument("jsonl_file")
    p.add_argument("spec_file")
    p.add_argument("--host", action="append", default=[], help="only this host (repeatable)")
    p.add_argument("--ignore", action="append", default=[],
                   help="path pattern to ignore, e.g. /openapi.json or '/assets/*' (repeatable)")
    p.add_argument("-o", "--output", help="write the findings as JSON")
    args = p.parse_args(argv)

    try:
        operations = parse_spec(load_spec(args.spec_file))
    except SpecError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1

    endpoints = InventoryBuilder().build(load_events(args.jsonl_file), templates=spec_templates(operations))
    hosts = sorted({e.host for e in endpoints})
    if args.host:
        wanted = {h.lower() for h in args.host}
        hosts = [h for h in hosts if h in wanted]
    if not hosts:
        print("No traffic found for that host.", file=sys.stderr)
        return 1

    results = []
    for host in hosts:
        res = diff_inventory([e for e in endpoints if e.host == host], operations, host, args.ignore)
        print_result(res, args.spec_file)
        results.append(res)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump([asdict(r) for r in results], f, indent=2)
        print(f"\nWrote {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
