"""Track changes between two moments.

    python -m drift.cli snapshot samples\\vampi_large.jsonl -o snapshots\\baseline.json --spec samples\\vampi_openapi.json
    python -m drift.cli compare snapshots\\baseline.json samples\\vampi_auth.jsonl --spec samples\\vampi_openapi.json

compare accepts a snapshot (.json) or raw traffic (.jsonl) on either side.
Use the same --spec for both so paths are named the same way.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from dataclasses import asdict

from inventory.builder import InventoryBuilder
from inventory.cli import load_events
from specdiff.cli import print_grouped
from specdiff.models import SEVERITY_ORDER
from specdiff.spec import SpecError, load_spec, parse_spec, spec_templates

from .compare import diff_snapshots
from .snapshot import SnapshotError, endpoints_from_snapshot, load_snapshot, make_snapshot, save_snapshot

TITLES = {
    "drift_auth_removed": "AUTHENTICATION REMOVED",
    "drift_new_method": "NEW HTTP METHODS",
    "drift_new_endpoint": "NEW ENDPOINTS",
    "drift_new_request_field": "NEW REQUEST FIELDS (possible mass assignment)",
    "drift_new_response_field": "NEW RESPONSE FIELDS",
    "drift_new_query_param": "NEW QUERY PARAMETERS",
    "drift_new_status": "NEW STATUS CODES",
    "drift_type_change": "FIELD TYPE CHANGES",
    "drift_auth_scheme": "NEW AUTHENTICATION SCHEMES",
    "drift_auth_added": "AUTHENTICATION ADDED",
    "drift_removed_endpoint": "NOT SEEN ANY MORE",
}


def _templates(spec):
    return spec_templates(parse_spec(load_spec(spec))) if spec else None


def _endpoints(path: str, templates):
    if path.lower().endswith(".jsonl"):
        return InventoryBuilder().build(load_events(path), templates)
    return endpoints_from_snapshot(load_snapshot(path))


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="drift")
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("snapshot", help="save the inventory of a .jsonl file as a snapshot")
    s.add_argument("jsonl_file")
    s.add_argument("-o", "--output", required=True)
    s.add_argument("--label", default="")
    s.add_argument("--spec")
    c = sub.add_parser("compare", help="what changed between two snapshots / captures")
    c.add_argument("old")
    c.add_argument("new")
    c.add_argument("--spec")
    c.add_argument("--ignore", action="append", default=[])
    c.add_argument("-o", "--output")
    args = p.parse_args(argv)

    try:
        templates = _templates(args.spec)
        if args.command == "snapshot":
            eps = InventoryBuilder().build(load_events(args.jsonl_file), templates)
            save_snapshot(args.output, make_snapshot(eps, args.label or args.jsonl_file))
            print(f"Saved snapshot of {len(eps)} endpoints to {args.output}")
            return 0
        old, new = _endpoints(args.old, templates), _endpoints(args.new, templates)
    except (SpecError, SnapshotError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1

    findings = diff_snapshots(old, new, args.ignore)
    print(f"\n=== Drift: {args.old}  ->  {args.new} ===")
    print(f"Endpoints before: {len(old)}   after: {len(new)}")
    sev = Counter(f.severity for f in findings)
    print("Changes: " + (", ".join(f"{sev[x]} {x}" for x in reversed(SEVERITY_ORDER) if sev[x]) or "none"))
    for kind, title in TITLES.items():
        items = [f for f in findings if f.kind == kind]
        if items:
            print(f"\n{title}: {len(items)}")
            print_grouped(items)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump([asdict(x) for x in findings], f, indent=2)
        print(f"\nWrote {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
