"""Endpoints that returned a successful response to requests with NO credentials."""
from __future__ import annotations

from fnmatch import fnmatch

from specdiff.diff import shape
from specdiff.models import Finding

from .common import WRITE_METHODS, bump, has_2xx_data, public_reason


def check_unauthenticated(endpoints, operations=None, public_patterns=()) -> tuple:
    """Returns (findings, notes). Nothing is hidden: endpoints that look intentionally
    public are still listed, just as 'info'."""
    ops = {(o.method, shape(o.path)): o for o in operations or []}
    findings, notes = [], []

    if endpoints and sum(e.auth["authenticated"] for e in endpoints) == 0:
        notes.append("No request in this capture carried credentials, so every endpoint looks "
                     "unauthenticated. Record traffic while logged in (Chrome: 'Save all as HAR with "
                     "sensitive data') or these results will contain false positives.")

    for ep in endpoints:
        a = ep.auth
        if a["anonymous_success"] == 0:
            continue
        op = ops.get((ep.method, shape(ep.pattern)))
        flow = public_reason(ep.pattern)
        details = {"anonymous_success": a["anonymous_success"], "authenticated": a["authenticated"],
                   "returns_data": has_2xx_data(ep)}

        if any(fnmatch(ep.pattern, p) for p in public_patterns):
            sev, why = "info", "you marked it as intentionally public"
        elif flow:
            sev, why = "info", f"looks intentional: {flow}"
        else:
            if ep.method in WRITE_METHODS:
                sev = "high"
            elif has_2xx_data(ep):
                sev = "medium"
            else:
                sev = "low"
            why = ""
            if a["authenticated"] > 0:
                sev, why = bump(sev), "also called WITH credentials, so authentication looks optional"
            if op is not None and not op.secured:
                sev = "low" if sev not in ("info", "low") else sev
                why = (why + "; " if why else "") + "the spec documents it as public"
        msg = f"{a['anonymous_success']} request(s) without credentials got a 2xx response"
        findings.append(Finding("unauthenticated_endpoint", sev, ep.method, ep.pattern,
                                msg + (f" ({why})" if why else ""), details, ep.host))
    return findings, notes
