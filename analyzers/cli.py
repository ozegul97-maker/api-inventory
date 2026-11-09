"""Run the security analyzers on a .jsonl file.

    python -m analyzers.cli samples\\vampi_large.jsonl
    python -m analyzers.cli samples\\vampi_large.jsonl --spec samples\\vampi_openapi.json --ignore /openapi.json --ignore /createdb --ignore /
    python -m analyzers.cli samples\\vampi_large.jsonl --public "/users/v1/login" -o samples\\findings.json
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

from .run import analyze

TITLES = {
    "unauthenticated_endpoint": "UNAUTHENTICATED ENDPOINTS (success without credentials)",
    "sensitive_data": "SENSITIVE DATA IN RESPONSES (values, masked)",
    "sensitive_field_name": "SENSITIVE-LOOKING FIELDS IN RESPONSES (by name)",
    "credentials_in_url": "CREDENTIALS IN URLS",
    "outdated_version": "OUTDATED API VERSIONS STILL RESPONDING",
}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="analyzers")
    p.add_argument("jsonl_file")
    p.add_argument("--spec", help="OpenAPI file (also used to recognise path variables)")
    p.add_argument("--public", action="append", default=[],
                   help="endpoint pattern that is intentionally public, e.g. /health or '/public/*' (repeatable)")
    p.add_argument("--ignore", action="append", default=[], help="endpoint pattern to skip (repeatable)")
    p.add_argument("-o", "--output", help="write the findings as JSON")
    args = p.parse_args(argv)

    operations, templates = None, None
    if args.spec:
        try:
            operations = parse_spec(load_spec(args.spec))
        except SpecError as e:
            print(f"Error: {e}", file=sys.stderr)
            return 1
        templates = spec_templates(operations)

    events = load_events(args.jsonl_file)
    builder = InventoryBuilder()
    assigned = builder.assign(events, templates)
    endpoints = builder.build(events, templates)
    res = analyze(events, endpoints, assigned, operations, args.public, args.ignore)

    print(f"\n=== Security analysis: {len(events)} requests, {len(endpoints)} endpoints ===")
    for n in res.notes:
        print(f"NOTE: {n}")
    sev = Counter(f.severity for f in res.findings)
    print("Findings: " + (", ".join(f"{sev[s]} {s}" for s in reversed(SEVERITY_ORDER) if sev[s]) or "none"))
    for kind, title in TITLES.items():
        items = [f for f in res.findings if f.kind == kind]
        if items:
            print(f"\n{title}: {len(items)}")
            print_grouped(items)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump({"notes": res.notes, "findings": [asdict(x) for x in res.findings]}, f, indent=2)
        print(f"\nWrote {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
