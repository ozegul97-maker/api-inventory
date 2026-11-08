"""Print the API catalog built from a .jsonl file.

    python -m inventory.cli samples\\vampi_large.jsonl
    python -m inventory.cli samples\\vampi_large.jsonl --detail
    python -m inventory.cli samples\\vampi_large.jsonl -o samples\\vampi_inventory.json
"""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict

from collector.models import RawEvent
from .builder import InventoryBuilder


def load_events(path) -> list:
    with open(path, encoding="utf-8") as f:
        return [RawEvent.from_json(line) for line in f if line.strip()]


def _fields_text(schema: dict, limit: int = 12) -> str:
    bodies = schema["bodies"]
    parts = []
    for path, info in sorted(schema["fields"].items()):
        t = "/".join(sorted(info["types"]))
        pct = round(100 * info["seen"] / bodies) if bodies else 0
        parts.append(f"{path} ({t}, {pct}%)")
    more = f" ... +{len(parts) - limit} more" if len(parts) > limit else ""
    return ", ".join(parts[:limit]) + more


def print_table(endpoints) -> None:
    host = None
    for ep in endpoints:
        if ep.host != host:
            host = ep.host
            n = sum(1 for e in endpoints if e.host == host)
            print(f"\n=== {host}  ({n} endpoints) ===")
            print(f"{'METHOD':<7} {'PATH':<38} {'CALLS':>5}  {'STATUS':<12} AUTH")
        status = ",".join(sorted(ep.status_codes))
        a = ep.auth
        flag = "  <-- ANON 2xx" if a["anonymous_success"] else ""
        print(f"{ep.method:<7} {ep.pattern:<38} {ep.call_count:>5}  {status:<12} "
              f"auth={a['authenticated']} anon={a['anonymous']}{flag}")


def print_detail(endpoints) -> None:
    for ep in endpoints:
        print(f"\n{ep.method} {ep.host}{ep.pattern}   (version: {ep.version or '-'})")
        print(f"  calls: {ep.call_count}   distinct URLs: {ep.distinct_paths}   "
              f"seen: {ep.first_seen[:19]} .. {ep.last_seen[:19]}")
        if ep.path_params:
            print(f"  path params: {', '.join(ep.path_params)}")
        if ep.query_params:
            q = ", ".join(f"{k} ({'/'.join(v['types'])})" for k, v in ep.query_params.items())
            print(f"  query params: {q}")
        if ep.auth["schemes"]:
            print(f"  auth schemes: {', '.join(ep.auth['schemes'])}")
        if ep.request_body["bodies"]:
            print(f"  request fields: {_fields_text(ep.request_body)}")
        for status, resp in sorted(ep.responses.items()):
            if resp["bodies"]:
                print(f"  response {status} fields: {_fields_text(resp)}")


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="inventory")
    p.add_argument("jsonl_file")
    p.add_argument("--detail", action="store_true", help="show parameters and fields per endpoint")
    p.add_argument("-o", "--output", help="also write the inventory as JSON")
    p.add_argument("--spec", help="OpenAPI file: use its paths to recognise variables (spec-guided)")
    p.add_argument("--min-distinct", type=int, default=8)
    p.add_argument("--min-distinct-data", type=int, default=2)
    args = p.parse_args(argv)

    templates = None
    if args.spec:
        from specdiff.spec import SpecError, load_spec, parse_spec, spec_templates
        try:
            templates = spec_templates(parse_spec(load_spec(args.spec)))
        except SpecError as e:
            print(f"Error: {e}", file=sys.stderr)
            return 1
    endpoints = InventoryBuilder(args.min_distinct, args.min_distinct_data).build(
        load_events(args.jsonl_file), templates=templates)
    print_table(endpoints)
    if args.detail:
        print_detail(endpoints)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump([asdict(e) for e in endpoints], f, indent=2)
        print(f"\nWrote {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
