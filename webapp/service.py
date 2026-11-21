"""Everything the website does with the database. No web code in here."""
from __future__ import annotations

import csv
import hashlib
import io
import json
import re
from collections import Counter, defaultdict
from dataclasses import asdict
from datetime import datetime, timezone
from fnmatch import fnmatch
from pathlib import Path

from engine import run_scan
from inventory.models import Endpoint
from inventory.openapi import endpoints_to_openapi
from specdiff.diff import shape
from specdiff.models import SEVERITY_ORDER

STATUSES = ("open", "acknowledged", "false_positive", "fixed")
STATUS_LABELS = {"open": "Open", "acknowledged": "Acknowledged", "false_positive": "False positive", "fixed": "Fixed"}
ACTIVE = ("open", "acknowledged")
LEVELS = ("critical", "high", "medium", "low")

KIND_LABELS = {
    "unauthenticated_endpoint": "Open without login",
    "sensitive_data": "Sensitive data in response",
    "sensitive_field_name": "Sensitive-looking field",
    "credentials_in_url": "Credentials in URL",
    "outdated_version": "Old version still answering",
    "undocumented_endpoint": "Not in the spec",
    "undocumented_method": "Method not in the spec",
    "auth_mismatch": "Spec says login required",
    "deprecated_in_use": "Deprecated but still used",
    "undocumented_request_field": "Unexpected request field",
    "undocumented_response_field": "Unexpected response field",
    "undocumented_request_body": "Request body not in the spec",
    "undocumented_query_param": "Unexpected query parameter",
    "undocumented_status": "Unexpected status code",
    "type_mismatch": "Type differs from the spec",
    "not_observed": "Never seen in traffic",
    "drift_auth_removed": "Authentication removed",
    "drift_auth_added": "Authentication added",
    "drift_auth_scheme": "New authentication scheme",
    "drift_new_endpoint": "New endpoint",
    "drift_new_method": "New method",
    "drift_removed_endpoint": "No longer seen",
    "drift_new_request_field": "New request field",
    "drift_new_response_field": "New response field",
    "drift_new_query_param": "New query parameter",
    "drift_new_status": "New status code",
    "drift_type_change": "Field type changed",
}
SPEC_KINDS = {"undocumented_endpoint", "undocumented_method", "auth_mismatch", "deprecated_in_use",
              "undocumented_request_field", "undocumented_response_field", "undocumented_request_body",
              "undocumented_query_param", "undocumented_status", "type_mismatch", "not_observed"}
SHADOW_KINDS = {"undocumented_endpoint", "undocumented_method"}
FINGERPRINT_KEYS = ("field", "detector", "fields", "parameter", "params", "status", "version", "category", "schemes")
GENERIC_PREFIXES = {"api", "rest", "v1", "v2", "v3", "services", "public", "internal"}


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def j(value) -> str:
    return json.dumps(value, separators=(",", ":"))


# ---------------------------------------------------------------- users
def user_count(db) -> int:
    return db.execute("SELECT COUNT(*) FROM users").fetchone()[0]


def create_user(db, username: str, password_hash: str, api_key: str) -> int:
    cur = db.execute("INSERT INTO users(username, password_hash, api_key, created_at) VALUES(?,?,?,?)",
                     (username, password_hash, api_key, now()))
    db.commit()
    return cur.lastrowid


def get_user(db, uid):
    return db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone() if uid else None


def get_user_by_name(db, username: str):
    return db.execute("SELECT * FROM users WHERE username=? COLLATE NOCASE", (username,)).fetchone()


def get_user_by_key(db, key: str):
    return db.execute("SELECT * FROM users WHERE api_key=?", (key,)).fetchone() if key else None


def set_api_key(db, uid: int, key: str) -> None:
    db.execute("UPDATE users SET api_key=? WHERE id=?", (key, uid))
    db.commit()


# ---------------------------------------------------------------- projects
def create_project(db, owner_id: int, name: str) -> int:
    cur = db.execute("INSERT INTO projects(owner_id, name, created_at) VALUES(?,?,?)",
                     (owner_id, name.strip()[:80] or "Untitled API", now()))
    db.commit()
    return cur.lastrowid


def get_project(db, owner_id: int, pid: int):
    return db.execute("SELECT * FROM projects WHERE id=? AND owner_id=?", (pid, owner_id)).fetchone()


def list_projects(db, owner_id: int) -> list:
    rows = db.execute("SELECT * FROM projects WHERE owner_id=? ORDER BY id DESC", (owner_id,)).fetchall()
    out = []
    for r in rows:
        cap = latest_capture(db, r["id"])
        out.append({"id": r["id"], "name": r["name"], "created_at": r["created_at"], "capture": cap,
                    "level": level_for_score(cap["max_score"]) if cap else "none"})
    return out


def project_patterns(project) -> tuple:
    return json.loads(project["public_patterns"]), json.loads(project["ignore_patterns"])


def clean_patterns(text: str) -> list:
    out = []
    for line in (text or "").splitlines():
        line = line.strip()
        if line and len(line) <= 200 and line not in out:
            out.append(line)
    return out[:200]


def update_project(db, pid: int, name: str, public: list, ignore: list) -> None:
    db.execute("UPDATE projects SET name=?, public_patterns=?, ignore_patterns=? WHERE id=?",
               (name.strip()[:80] or "Untitled API", j(public), j(ignore), pid))
    db.commit()


def add_public_pattern(db, project, pattern: str) -> None:
    public, ignore = project_patterns(project)
    if pattern and pattern not in public:
        public.append(pattern)
        update_project(db, project["id"], project["name"], public, ignore)


def delete_project(db, pid: int) -> None:
    db.execute("DELETE FROM projects WHERE id=?", (pid,))
    db.commit()


def save_spec(db, pid: int, name: str, doc: dict) -> None:
    db.execute("UPDATE projects SET spec_name=?, spec_json=? WHERE id=?", (name[:120], j(doc), pid))
    db.commit()


def clear_spec(db, pid: int) -> None:
    db.execute("UPDATE projects SET spec_name='', spec_json='' WHERE id=?", (pid,))
    db.commit()


# ---------------------------------------------------------------- captures
def level_for_score(score: int) -> str:
    from risk.score import level_for
    return level_for(score or 0)


def fingerprint(f) -> str:
    """Stable id for 'the same problem' across captures, so a status survives re-uploads."""
    parts = [f.kind, f.host, f.method, shape(f.pattern)]
    parts += [f"{k}={json.dumps(f.details[k], sort_keys=True)}" for k in FINGERPRINT_KEYS if k in f.details]
    return hashlib.sha1("|".join(parts).encode()).hexdigest()[:16]


def _ignored(pattern: str, ignore) -> bool:
    return any(fnmatch(pattern, p) for p in ignore)


def process_capture(db, project, events, label: str, source: str = "upload") -> int:
    """Analyse events with this project's spec and settings, store the results, drop the raw events."""
    spec = json.loads(project["spec_json"]) if project["spec_json"] else None
    public, ignore = project_patterns(project)

    prev = latest_capture(db, project["id"])
    baseline = None
    if prev:
        rows = db.execute("SELECT data FROM endpoints WHERE capture_id=?", (prev["id"],)).fetchall()
        baseline = {"endpoints": [json.loads(r["data"]) for r in rows]}

    res = run_scan(events, spec=spec, public=public, ignore=ignore, baseline=baseline)
    endpoints = [e for e in res.endpoints if not _ignored(e.pattern, ignore)]
    risk = {(r.host, r.method, r.pattern): r for r in res.risks}
    visible = list(res.findings)

    summary = {
        "notes": res.notes,
        "spec": [{"host": d.host, "operations": d.spec_operations, "observed": d.observed_endpoints,
                  "matched": len(d.matched), "matched_keys": [[m["method"], shape(m["pattern"])] for m in d.matched],
                  "ignored_404": len(d.ignored_not_found)} for d in res.spec_results],
        "had_baseline": baseline is not None,
    }
    scored = [r.score for r in res.risks]
    real_findings = [f for f in visible if f.severity != "info"]
    cur = db.execute(
        "INSERT INTO captures(project_id,label,source,created_at,events_count,endpoint_count,finding_count,"
        "max_score,summary) VALUES(?,?,?,?,?,?,?,?,?)",
        (project["id"], (label or "Upload").strip()[:120], source, now(), res.events, len(endpoints),
         len(real_findings), max(scored, default=0), j(summary)))
    cid = cur.lastrowid
    db.executemany(
        "INSERT INTO endpoints(capture_id,host,method,pattern,score,level,reasons,data) VALUES(?,?,?,?,?,?,?,?)",
        [(cid, e.host, e.method, e.pattern,
          risk[(e.host, e.method, e.pattern)].score if (e.host, e.method, e.pattern) in risk else 0,
          risk[(e.host, e.method, e.pattern)].level if (e.host, e.method, e.pattern) in risk else "none",
          j(risk[(e.host, e.method, e.pattern)].reasons if (e.host, e.method, e.pattern) in risk else []),
          j(asdict(e))) for e in endpoints])
    db.executemany(
        "INSERT INTO findings(capture_id,fingerprint,kind,severity,severity_rank,host,method,pattern,message,details)"
        " VALUES(?,?,?,?,?,?,?,?,?,?)",
        [(cid, fingerprint(f), f.kind, f.severity, SEVERITY_ORDER.index(f.severity), f.host, f.method, f.pattern,
          f.message, j(f.details)) for f in visible])
    db.commit()
    return cid


def latest_capture(db, pid: int):
    return db.execute("SELECT * FROM captures WHERE project_id=? ORDER BY id DESC LIMIT 1", (pid,)).fetchone()


def get_capture(db, pid: int, cid: int):
    return db.execute("SELECT * FROM captures WHERE id=? AND project_id=?", (cid, pid)).fetchone()


def capture_summary(capture) -> dict:
    return json.loads(capture["summary"]) if capture else {}


def delete_capture(db, pid: int, cid: int) -> None:
    db.execute("DELETE FROM captures WHERE id=? AND project_id=?", (cid, pid))
    db.commit()


def capture_history(db, pid: int) -> list:
    rows = db.execute("SELECT * FROM captures WHERE project_id=? ORDER BY id", (pid,)).fetchall()
    changes = {r["capture_id"]: r["n"] for r in db.execute(
        "SELECT capture_id, COUNT(*) n FROM findings WHERE kind LIKE 'drift_%' AND severity != 'info' "
        "AND capture_id IN (SELECT id FROM captures WHERE project_id=?) GROUP BY capture_id", (pid,))}
    return [{"id": r["id"], "label": r["label"], "source": r["source"], "created_at": r["created_at"],
             "events": r["events_count"], "endpoints": r["endpoint_count"], "findings": r["finding_count"],
             "max_score": r["max_score"], "level": level_for_score(r["max_score"]),
             "changes": changes.get(r["id"], 0), "first": i == 0} for i, r in enumerate(rows)]


# ---------------------------------------------------------------- endpoints
def access_state(data: dict) -> str:
    a = data["auth"]
    if a["anonymous_success"] > 0:
        return "mixed" if a["authenticated"] > 0 else "open"
    if a["authenticated"] > 0 or "401" in data["status_codes"] or "403" in data["status_codes"]:
        return "protected"
    return "unknown"


def _endpoint_dict(row, matched_keys) -> dict:
    data = json.loads(row["data"])
    reasons = json.loads(row["reasons"])
    in_spec = None if matched_keys is None else ((row["method"], shape(row["pattern"])) in matched_keys)
    return {"id": row["id"], "host": row["host"], "method": row["method"], "pattern": row["pattern"],
            "score": row["score"], "level": row["level"], "reasons": reasons, "data": data,
            "access": access_state(data), "in_spec": in_spec,
            "top_reason": next((r["message"] for r in reasons if r["severity"]), "")}


def _matched_keys(capture):
    spec = capture_summary(capture).get("spec") or []
    if not spec:
        return None
    return {(m, s) for d in spec for m, s in d["matched_keys"]}


def list_endpoints(db, capture, q: str = "", method: str = "", level: str = "", host: str = "",
                   access: str = "", spec: str = "", sort: str = "score") -> list:
    if not capture:
        return []
    keys = _matched_keys(capture)
    rows = db.execute("SELECT * FROM endpoints WHERE capture_id=?", (capture["id"],)).fetchall()
    out = [_endpoint_dict(r, keys) for r in rows]
    if q:
        out = [e for e in out if q.lower() in e["pattern"].lower()]
    if method:
        out = [e for e in out if e["method"] == method.upper()]
    if level:
        out = [e for e in out if e["level"] == level]
    if host:
        out = [e for e in out if e["host"] == host]
    if access:
        out = [e for e in out if e["access"] == access]
    if spec == "missing":
        out = [e for e in out if e["in_spec"] is False]
    elif spec == "documented":
        out = [e for e in out if e["in_spec"] is True]
    keyfn = {"calls": lambda e: (-e["data"]["call_count"], e["pattern"]),
             "path": lambda e: (e["pattern"], e["method"])}.get(sort, lambda e: (-e["score"], e["pattern"], e["method"]))
    return sorted(out, key=keyfn)


def get_endpoint(db, pid: int, eid: int):
    row = db.execute("SELECT e.*, c.project_id FROM endpoints e JOIN captures c ON c.id=e.capture_id "
                     "WHERE e.id=? AND c.project_id=?", (eid, pid)).fetchone()
    if not row:
        return None, None
    capture = db.execute("SELECT * FROM captures WHERE id=?", (row["capture_id"],)).fetchone()
    return _endpoint_dict(row, _matched_keys(capture)), capture


def hosts_in(db, capture) -> list:
    if not capture:
        return []
    return [r[0] for r in db.execute("SELECT DISTINCT host FROM endpoints WHERE capture_id=? ORDER BY host",
                                     (capture["id"],))]


def resource_group(pattern: str) -> str:
    segs = [s for s in pattern.split("/") if s]
    if not segs:
        return "/"
    take = 2 if segs[0].lower() in GENERIC_PREFIXES and len(segs) > 1 and not segs[1].startswith("{") else 1
    return "/" + "/".join(segs[:take])


def map_groups(endpoints: list) -> list:
    groups = defaultdict(list)
    for e in endpoints:
        groups[resource_group(e["pattern"])].append(e)
    order = {lv: i for i, lv in enumerate(("critical", "high", "medium", "low", "none"))}
    return [{"name": name, "endpoints": sorted(items, key=lambda e: (order.get(e["level"], 9), e["pattern"], e["method"]))}
            for name, items in sorted(groups.items(), key=lambda kv: (min(order.get(e["level"], 9) for e in kv[1]), kv[0]))]


# ---------------------------------------------------------------- findings
def list_findings(db, pid: int, capture, severity: str = "", kind: str = "", status: str = "active",
                  q: str = "", group: str = "", host: str = "", method: str = "", pattern: str = "") -> list:
    if not capture:
        return []
    rows = db.execute(
        "SELECT f.*, COALESCE(s.status,'open') AS status, COALESCE(s.note,'') AS note FROM findings f "
        "LEFT JOIN finding_status s ON s.project_id=? AND s.fingerprint=f.fingerprint "
        "WHERE f.capture_id=? ORDER BY f.severity_rank DESC, f.kind, f.pattern, f.method", (pid, capture["id"])).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["details"] = json.loads(r["details"])
        d["kind_label"] = KIND_LABELS.get(r["kind"], r["kind"])
        out.append(d)
    if severity:
        out = [f for f in out if f["severity"] == severity]
    if kind:
        out = [f for f in out if f["kind"] == kind]
    if status == "active":
        out = [f for f in out if f["status"] in ACTIVE]
    elif status in STATUSES:
        out = [f for f in out if f["status"] == status]
    if q:
        out = [f for f in out if q.lower() in (f["pattern"] + " " + f["message"]).lower()]
    if group == "spec":
        out = [f for f in out if f["kind"] in SPEC_KINDS]
    elif group == "drift":
        out = [f for f in out if f["kind"].startswith("drift_")]
    elif group == "security":
        out = [f for f in out if f["kind"] not in SPEC_KINDS and not f["kind"].startswith("drift_")]
    if host:
        out = [f for f in out if f["host"] == host]
    if method:
        out = [f for f in out if f["method"] == method]
    if pattern:
        key = shape(pattern)
        out = [f for f in out if shape(f["pattern"]) == key]
    return out


def set_finding_status(db, pid: int, fp: str, status: str, note: str = "") -> bool:
    if status not in STATUSES or not re.fullmatch(r"[0-9a-f]{16}", fp or ""):
        return False
    if status == "open" and not note:
        db.execute("DELETE FROM finding_status WHERE project_id=? AND fingerprint=?", (pid, fp))
    else:
        db.execute("INSERT INTO finding_status(project_id,fingerprint,status,note,updated_at) VALUES(?,?,?,?,?) "
                   "ON CONFLICT(project_id,fingerprint) DO UPDATE SET status=excluded.status, note=excluded.note, "
                   "updated_at=excluded.updated_at", (pid, fp, status, note[:500], now()))
    db.commit()
    return True


def severity_counts(findings: list) -> dict:
    c = Counter(f["severity"] for f in findings if f["severity"] != "info")
    return {lv: c.get(lv, 0) for lv in LEVELS}


# ---------------------------------------------------------------- dashboard
def dashboard(db, project, capture) -> dict:
    endpoints = list_endpoints(db, capture)
    findings = list_findings(db, project["id"], capture, status="active")
    summary = capture_summary(capture)
    spec = summary.get("spec") or []
    all_f = list_findings(db, project["id"], capture, status="")
    risky = [e for e in endpoints if e["score"] > 0]
    return {
        "endpoints": endpoints, "top": risky[0] if risky else None, "ranking": endpoints[:10],
        "groups": map_groups(endpoints), "findings": findings,
        "sev_counts": severity_counts(findings),
        "needs_review": sum(1 for f in findings if f["severity"] != "info"),
        "shadow": sum(1 for e in endpoints if e["in_spec"] is False),
        "spec": ({"operations": sum(d["operations"] for d in spec), "matched": sum(d["matched"] for d in spec)}
                 if spec else None),
        "notes": summary.get("notes", []), "history": capture_history(db, project["id"])[-8:],
        "open_access": sum(1 for e in endpoints if e["access"] in ("open", "mixed")),
        "total_findings": len([f for f in all_f if f["severity"] != "info"]),
    }


# ---------------------------------------------------------------- exports
def csv_safe(value) -> str:
    """Stop spreadsheet formulas: a cell starting with = + - @ would be run by Excel."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def _csv(header: list, rows) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(header)
    for row in rows:
        w.writerow([csv_safe(c) for c in row])
    return buf.getvalue()


def findings_csv(findings: list) -> str:
    return _csv(["severity", "status", "type", "host", "method", "endpoint", "message"],
                [(f["severity"], f["status"], f["kind_label"], f["host"], f["method"], f["pattern"], f["message"])
                 for f in findings])


def inventory_csv(endpoints: list) -> str:
    rows = []
    for e in endpoints:
        d = e["data"]
        rows.append((e["host"], e["method"], e["pattern"], d["call_count"], " ".join(sorted(d["status_codes"])),
                     e["access"], d["auth"]["authenticated"], d["auth"]["anonymous"], e["score"], e["level"],
                     {True: "yes", False: "no", None: ""}[e["in_spec"]]))
    return _csv(["host", "method", "endpoint", "calls", "statuses", "access", "authenticated_calls",
                 "anonymous_calls", "risk_score", "risk_level", "in_spec"], rows)


def openapi_for(db, capture, host: str = "") -> dict:
    hosts = hosts_in(db, capture)
    if not host and hosts:
        counts = Counter(r["host"] for r in db.execute("SELECT host FROM endpoints WHERE capture_id=?", (capture["id"],)))
        host = counts.most_common(1)[0][0]
    rows = db.execute("SELECT data FROM endpoints WHERE capture_id=? AND host=?", (capture["id"], host)).fetchall()
    eps = [Endpoint(**json.loads(r["data"])) for r in rows]
    return endpoints_to_openapi(eps, title=f"API observed on {host}" if host else "Observed API", host=host)


# ---------------------------------------------------------------- demo
DEMO_DIR = Path(__file__).parent / "demo"
GUEST_PREFIX = "guest-"


def delete_old_guests(db, hours: int = 24) -> None:
    """Visitors who tried the demo get a temporary account that is removed after a day."""
    from datetime import timedelta
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat(timespec="seconds")
    db.execute("DELETE FROM users WHERE username LIKE ? AND created_at < ?", (GUEST_PREFIX + "%", cutoff))
    db.commit()


def create_demo_project(db, owner_id: int) -> int:
    """A ready-made project from a bundled capture of the deliberately vulnerable VAmPI test API.

    Two captures are stored so the Changes tab has something to show: the first one lacks the
    debug and update calls, the second has everything. The spec leaves out the debug endpoint on purpose.
    """
    from collector.models import RawEvent
    events = [RawEvent(source="demo", **e) for e in json.loads((DEMO_DIR / "vampi_events.json").read_text("utf-8"))]
    spec = json.loads((DEMO_DIR / "vampi_spec.json").read_text("utf-8"))
    pid = create_project(db, owner_id, "Demo: VAmPI test API")
    save_spec(db, pid, "vampi_spec.json", spec)
    project = db.execute("SELECT * FROM projects WHERE id=?", (pid,)).fetchone()
    first = [e for e in events if "_debug" not in e.url and e.method != "PUT"]
    process_capture(db, project, first, "Baseline", "demo")
    project = db.execute("SELECT * FROM projects WHERE id=?", (pid,)).fetchone()
    process_capture(db, project, events, "After release", "demo")
    return pid
