"""Command line: python -m collector.cli import-har samples/vampi_small.har -o out.jsonl"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .filters import FilterConfig, filter_events
from .har_importer import HarError, import_har


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="collector")
    sub = p.add_subparsers(dest="command", required=True)

    h = sub.add_parser("import-har", help="Convert a HAR file to a .jsonl file of events")
    h.add_argument("har_file")
    h.add_argument("-o", "--output", default=None, help="Output .jsonl (default: next to input)")
    h.add_argument("--host", action="append", default=[], help="Only keep this host (repeatable), e.g. localhost:5000")
    h.add_argument("--keep-all", action="store_true", help="Do not filter out static files")

    args = p.parse_args(argv)

    try:
        result = import_har(args.har_file)
    except HarError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1

    total = len(result.events)
    events = result.events
    if not args.keep_all:
        events = filter_events(events, FilterConfig(include_hosts=[h.lower() for h in args.host]))

    out = Path(args.output) if args.output else Path(args.har_file).with_suffix(".jsonl")
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8") as f:
        for ev in events:
            f.write(ev.to_json() + "\n")

    print(f"Read {total} entries ({result.skipped} skipped as broken)")
    print(f"Kept {len(events)} API events, dropped {total - len(events)} (static/other)")
    print(f"Wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
