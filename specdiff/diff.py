"""Compare what the spec says exists (operations) with what traffic shows (inventory)."""
from __future__ import annotations

import re
from fnmatch import fnmatch

from .models import SEVERITY_ORDER, DiffResult, Finding

WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
SHAPE_RE = re.compile(r"\{[^}]*\}")
SENSITIVE_HINTS = ("password", "passwd", "secret", "token", "hash", "ssn", "credit", "card", "apikey", "api_key")


def shape(pattern: str) -> str:
    """/users/{id}/orders and /users/{user}/orders have the same shape: /users/{}/orders"""
    return SHAPE_RE.sub("{}", pattern)


def _ignored(path: str, ignore) -> bool:
    return any(fnmatch(path, pat) for pat in ignore)


def _sensitive(path: str) -> bool:
    low = path.lower()
    return any(h in low for h in SENSITIVE_HINTS)


def _status_documented(status: str, spec_statuses) -> bool:
    up = {s.upper() for s in spec_statuses}
    return status.upper() in up or "DEFAULT" in up or (status[0] + "XX") in up


def _spec_response(op, status: str):
    wanted = (status.upper(), status[0] + "XX", "DEFAULT")
    for key in wanted:
        for k, v in op.responses.items():
            if k.upper() == key:
                return v
    return None


def _documented(path: str, fields) -> bool:
    if path in fields.types:
        return True
    return any(pre == "" or path == pre or path.startswith(pre + ".") or path.startswith(pre + "[]")
               for pre in fields.open)


def _type_conflicts(observed: dict, spec) -> list:
    out = []
    for path, info in observed.items():
        st = spec.types.get(path)
        if not st:
            continue
        for t in info["types"]:
            if t == "null" or t in st or (t == "integer" and "number" in st):
                continue
            out.append(f"{path}: traffic={t}, spec={'/'.join(sorted(st))}")
    return sorted(set(out))


# ----------------------------------------------------------------------
def _compare(ep, op) -> list:
    f = []

    def add(kind, severity, message, **details):
        f.append(Finding(kind, severity, ep.method, ep.pattern, message, details))

    # authentication: spec says protected, traffic got in anonymously
    if op.secured and ep.auth["anonymous_success"] > 0:
        sev = "critical" if ep.method in WRITE_METHODS else "high"
        add("auth_mismatch", sev,
            f"Spec requires authentication ({', '.join(op.security_schemes) or 'security'}) but "
            f"{ep.auth['anonymous_success']} anonymous request(s) got a 2xx response",
            anonymous_success=ep.auth["anonymous_success"])

    if op.deprecated and ep.call_count > 0:
        add("deprecated_in_use", "medium",
            f"Marked deprecated in the spec but still called {ep.call_count} time(s)",
            calls=ep.call_count)

    # status codes
    spec_statuses = set(op.responses)
    if spec_statuses:
        for status, n in sorted(ep.status_codes.items()):
            if not _status_documented(status, spec_statuses):
                sev = "medium" if status.startswith("5") else "low"
                add("undocumented_status", sev, f"Status {status} seen {n}x but not in the spec",
                    status=status, count=n)

    # query parameters
    documented_q = set(op.parameters.get("query", {}))
    extra_q = sorted(set(ep.query_params) - documented_q)
    if extra_q:
        add("undocumented_query_param", "low",
            f"Query parameter(s) not in the spec: {', '.join(extra_q)}", params=extra_q)

    # request body
    observed_req = ep.request_body["fields"]
    if ep.request_body["bodies"]:
        if not op.request.has_schema:
            add("undocumented_request_body", "low",
                "Requests send a body but the spec defines none", fields=sorted(observed_req))
        else:
            extra = sorted(p for p in observed_req if not _documented(p, op.request))
            if extra:
                sev = "high" if any(_sensitive(p) or p.lower() in ("admin", "role", "isadmin", "is_admin")
                                    for p in extra) else "medium"
                add("undocumented_request_field", sev,
                    f"Request field(s) not in the spec (mass-assignment hint): {', '.join(extra)}",
                    fields=extra)
            tc = _type_conflicts(observed_req, op.request)
            if tc:
                add("type_mismatch", "low", "Request field type differs from spec: " + "; ".join(tc), conflicts=tc)

    # response bodies (excessive data exposure)
    for status, resp in sorted(ep.responses.items()):
        if not resp["bodies"]:
            continue
        spec_resp = _spec_response(op, status)
        if spec_resp is None or not spec_resp.has_schema:
            continue
        extra = sorted(p for p in resp["fields"] if not _documented(p, spec_resp))
        if extra:
            # extra fields in an ERROR body are a documentation gap, not a data leak
            sev = "high" if any(_sensitive(p) for p in extra) else ("low" if status[0] in "45" else "medium")
            add("undocumented_response_field", sev,
                f"Response {status} returns field(s) not in the spec: {', '.join(extra)}",
                status=status, fields=extra)
        tc = _type_conflicts(resp["fields"], spec_resp)
        if tc:
            add("type_mismatch", "low", f"Response {status} field type differs from spec: " + "; ".join(tc),
                status=status, conflicts=tc)
    return f


def diff_inventory(endpoints, operations, host: str = "", ignore=()) -> DiffResult:
    """endpoints: Endpoint list for ONE host. operations: SpecOperation list."""
    ops = {(op.method, shape(op.path)): op for op in operations if not _ignored(op.path, ignore)}
    spec_shapes = {s for _, s in ops}
    eps = {}
    for e in endpoints:
        if not _ignored(e.pattern, ignore):
            eps.setdefault((e.method, shape(e.pattern)), e)

    res = DiffResult(host=host, spec_operations=len(ops), observed_endpoints=len(eps))

    for key, ep in sorted(eps.items(), key=lambda kv: (kv[1].pattern, kv[1].method)):
        op = ops.get(key)
        if op is not None:
            res.matched.append({"method": ep.method, "pattern": ep.pattern, "spec_path": op.path})
            res.findings.extend(_compare(ep, op))
            continue

        if set(ep.status_codes) <= {"404", "405"}:      # nothing real answered here
            res.ignored_not_found.append({"method": ep.method, "pattern": ep.pattern})
            continue

        anon_ok = ep.auth["anonymous_success"] > 0
        if key[1] in spec_shapes:
            documented = sorted(m for (m, s) in ops if s == key[1])
            sev = "high" if ep.method in WRITE_METHODS else "medium"
            if anon_ok and ep.method in WRITE_METHODS:
                sev = "critical"
            res.findings.append(Finding(
                "undocumented_method", sev, ep.method, ep.pattern,
                f"{ep.method} is not in the spec for this path (documented: {', '.join(documented)})",
                {"documented_methods": documented, "calls": ep.call_count,
                 "anonymous_success": ep.auth["anonymous_success"]}))
        else:
            sev = "high" if anon_ok else "medium"
            note = "answered anonymous requests with 2xx" if anon_ok else "status " + ",".join(sorted(ep.status_codes))
            res.findings.append(Finding(
                "undocumented_endpoint", sev, ep.method, ep.pattern,
                f"Shadow API: in traffic ({ep.call_count} call(s)) but not in the spec; {note}",
                {"calls": ep.call_count, "anonymous_success": ep.auth["anonymous_success"],
                 "statuses": sorted(ep.status_codes)}))

    for key, op in sorted(ops.items(), key=lambda kv: (kv[1].path, kv[1].method)):
        if key not in eps:
            res.findings.append(Finding(
                "not_observed", "info", op.method, op.path,
                "In the spec but never seen in traffic (unused, or just not exercised yet)",
                {"deprecated": op.deprecated}))

    for f in res.findings:
        f.host = host
    res.findings.sort(key=lambda x: (-SEVERITY_ORDER.index(x.severity), x.kind, x.pattern, x.method))
    return res
