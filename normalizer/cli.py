"""Show the learned endpoint patterns from a .jsonl file.

    python -m normalizer.cli samples\\vampi_small.jsonl
"""
from __future__ import annotations

import argparse
import sys
from collections import defaultdict
from urllib.parse import urlparse

from collector.models import RawEvent
from .learner import PathLearner


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="normalizer")
    p.add_argument("jsonl_file")
    p.add_argument("--min-distinct", type=int, default=8,
                   help="distinct word-like values before a position becomes a variable (default 8)")
    p.add_argument("--min-distinct-data", type=int, default=2,
                   help="same, for values containing digits like name1 (default 2)")
    args = p.parse_args(argv)

    by_host = defaultdict(list)
    with open(args.jsonl_file, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                ev = RawEvent.from_json(line)
                by_host[urlparse(ev.url).netloc].append(ev)

    for host, events in sorted(by_host.items()):
        learner = PathLearner(args.min_distinct, args.min_distinct_data)
        for ev in events:
            learner.add(ev.method, urlparse(ev.url).path)
        patterns = learner.normalize_all()

        stats = defaultdict(lambda: {"calls": 0, "status": set(), "examples": set()})
        for ev, (method, pattern) in zip(events, patterns):
            s = stats[(method, pattern)]
            s["calls"] += 1
            s["status"].add(ev.status_code)
            s["examples"].add(urlparse(ev.url).path)

        print(f"\n=== {host}  ({len(events)} requests -> {len(stats)} endpoints) ===")
        for (method, pattern), s in sorted(stats.items(), key=lambda kv: (kv[0][1], kv[0][0])):
            status = ",".join(str(c) for c in sorted(s["status"]))
            merged = f"   <- {len(s['examples'])} distinct paths" if len(s["examples"]) > 1 else ""
            print(f"{method:<7} {pattern:<50} calls={s['calls']:<3} status={status}{merged}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
