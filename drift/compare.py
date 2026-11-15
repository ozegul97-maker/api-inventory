"""What changed between an older and a newer inventory?

Endpoints are matched by (host, method, SHAPE of the path), so a renamed
variable ({user} -> {username}) is not drift.
"""
from __future__ import annotations

from fnmatch import fnmatch

from analyzers.common import WRITE_METHODS, bump
from specdiff.diff import _sensitive, shape
from specdiff.models import SEVERITY_ORDER, Finding

PRIVILEGE_NAMES = {"admin", "is_admin", "isadmin", "role", "roles", "permissions", "is_staff", "is_superuser"}


def _key(ep):
    return (ep.host, ep.method, shape(ep.pattern))


def _risky_name(path: str) -> bool:
    leaf = path.rsplit(".", 1)[-1].replace("[]", "").lower()
    return _sensitive(path) or leaf in PRIVILEGE_NAMES


def _rejects_anonymous(ep) -> bool:
    a = ep.auth
    return a["anonymous_success"] == 0 and (a["authenticated"] > 0 or any(s in ep.status_codes for s in ("401", "403")))


def _compare(old, new) -> list:
    out = []

    def add(kind, sev, msg, **details):
        out.append(Finding(kind, sev, new.method, new.pattern, msg, details, new.host))

    # authentication requirement
    if _rejects_anonymous(old) and new.auth["anonymous_success"] > 0:
        add("drift_auth_removed", "critical" if new.method in WRITE_METHODS else "high",
            f"Used to reject anonymous requests, now {new.auth['anonymous_success']} got a 2xx response",
            anonymous_success=new.auth["anonymous_success"])
    elif old.auth["anonymous_success"] > 0 and _rejects_anonymous(new):
        add("drift_auth_added", "info", "Used to answer anonymous requests, now it requires credentials")
    added_schemes = sorted(set(new.auth["schemes"]) - set(old.auth["schemes"]))
    if added_schemes and old.auth["schemes"]:
        add("drift_auth_scheme", "low", f"New authentication scheme(s) in use: {', '.join(added_schemes)}",
            schemes=added_schemes)

    # status codes
    for status in sorted(set(new.status_codes) - set(old.status_codes)):
        add("drift_new_status", "medium" if status.startswith("5") else "low",
            f"New status code {status} ({new.status_codes[status]}x)", status=status)

    # query parameters
    q = sorted(set(new.query_params) - set(old.query_params))
    if q:
        add("drift_new_query_param", "low", f"Now accepts new query parameter(s): {', '.join(q)}", params=q)

    # request fields: possible mass assignment
    req = sorted(set(new.request_body["fields"]) - set(old.request_body["fields"]))
    if req:
        add("drift_new_request_field", "high" if any(_risky_name(p) for p in req) else "medium",
            f"Now accepts new request field(s) (possible mass assignment): {', '.join(req)}", fields=req)

    # response fields and types
    for status, resp in sorted(new.responses.items()):
        old_resp = old.responses.get(status)
        if not resp["bodies"] or not old_resp or not old_resp["bodies"]:
            continue
        added = sorted(set(resp["fields"]) - set(old_resp["fields"]))
        if added:
            sev = "high" if any(_risky_name(p) for p in added) else ("low" if status[0] in "45" else "medium")
            add("drift_new_response_field", sev,
                f"Response {status} now returns new field(s): {', '.join(added)}", status=status, fields=added)
        changed = []
        for path, info in resp["fields"].items():
            before = old_resp["fields"].get(path)
            if before:
                gained = set(info["types"]) - set(before["types"]) - {"null"}
                if gained:
                    changed.append(f"{path}: {'/'.join(sorted(before['types']))} -> {'/'.join(sorted(gained))}")
        if changed:
            add("drift_type_change", "low", f"Response {status} field type changed: " + "; ".join(sorted(changed)),
                status=status, changes=sorted(changed))
    return out


def diff_snapshots(old_endpoints, new_endpoints, ignore=()) -> list:
    skip = lambda e: any(fnmatch(e.pattern, p) for p in ignore)
    old = {_key(e): e for e in old_endpoints if not skip(e)}
    new = {_key(e): e for e in new_endpoints if not skip(e)}
    old_paths = {(h, s) for h, _, s in old}
    findings = []

    for key, ne in sorted(new.items(), key=lambda kv: (kv[1].pattern, kv[1].method)):
        oe = old.get(key)
        anon = ne.auth["anonymous_success"] > 0
        if oe is None:
            write = ne.method in WRITE_METHODS
            if (key[0], key[2]) in old_paths:
                sev = "high" if write else "medium"
                findings.append(Finding("drift_new_method", bump(sev) if anon else sev, ne.method, ne.pattern,
                                        f"New HTTP method on an existing path: {ne.method}",
                                        {"calls": ne.call_count, "anonymous_success": ne.auth["anonymous_success"]},
                                        ne.host))
            else:
                sev = "high" if write else "medium"
                findings.append(Finding("drift_new_endpoint", bump(sev) if anon else sev, ne.method, ne.pattern,
                                        f"New endpoint appeared ({ne.call_count} call(s))",
                                        {"calls": ne.call_count, "anonymous_success": ne.auth["anonymous_success"]},
                                        ne.host))
        else:
            findings.extend(_compare(oe, ne))

    for key, oe in sorted(old.items(), key=lambda kv: (kv[1].pattern, kv[1].method)):
        if key not in new:
            findings.append(Finding("drift_removed_endpoint", "info", oe.method, oe.pattern,
                                    "Not seen in the newer capture (removed, or just not called)", {}, oe.host))
    findings.sort(key=lambda f: (-SEVERITY_ORDER.index(f.severity), f.kind, f.pattern, f.method))
    return findings
