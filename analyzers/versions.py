"""Old API versions that still answer (zombie / outdated APIs)."""
from __future__ import annotations

import re
from collections import defaultdict

from specdiff.models import Finding

from .common import WRITE_METHODS

VERSION_RE = re.compile(r"^v(\d+)(?:\.(\d+))?$", re.IGNORECASE)
STRIP_RE = re.compile(r"/v\d+(?:\.\d+)?(?=/|$)", re.IGNORECASE)


def _ver(v: str):
    m = VERSION_RE.match(v or "")
    return (int(m.group(1)), int(m.group(2) or 0)) if m else None


def _answers(ep) -> bool:
    return any(s.startswith("2") for s in ep.status_codes)


def check_versions(endpoints) -> tuple:
    findings, notes = [], []
    by_host = defaultdict(list)
    for ep in endpoints:
        by_host[ep.host].append(ep)

    for host, eps in by_host.items():
        versioned = [e for e in eps if _ver(e.version)]
        versions = {_ver(e.version) for e in versioned}
        if len(versions) < 2:
            if versions:
                notes.append(f"{host}: only one API version seen (v{next(iter(versions))[0]}), "
                             "so outdated versions cannot be judged.")
            continue
        newest = max(versions)
        groups = defaultdict(set)                     # same endpoint, which versions exist
        for e in versioned:
            groups[(e.method, STRIP_RE.sub("", e.pattern, count=1))].add(_ver(e.version))

        for e in versioned:
            v = _ver(e.version)
            if v >= newest or not _answers(e):
                continue
            successor = any(x > v for x in groups[(e.method, STRIP_RE.sub("", e.pattern, count=1))])
            risky = e.method in WRITE_METHODS or e.auth["anonymous_success"] > 0
            if successor:
                sev = "high" if risky else "medium"
                msg = f"{e.version} still answers although a newer version of this endpoint exists"
            else:
                sev = "medium" if risky else "low"
                msg = f"{e.version} still answers; the newest version seen on this host is v{newest[0]}"
            findings.append(Finding("outdated_version", sev, e.method, e.pattern, msg,
                                    {"version": e.version, "newest": f"v{newest[0]}", "calls": e.call_count,
                                     "has_newer_equivalent": successor}, host))
    return findings, notes
