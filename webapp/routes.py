from __future__ import annotations

import json
import logging
import os
import re
import tempfile
import time
from pathlib import Path

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import JSONResponse, RedirectResponse, Response

from collector.filters import FilterConfig, filter_events
from collector.har_importer import HarError, import_har
from collector.models import RawEvent
from specdiff.spec import SpecError, load_spec, parse_spec

from . import service
from .app import LoginRequired
from .db import connect
from .security import (MIN_PASSWORD, csrf_ok, hash_password, new_api_key, new_csrf, safe_next, verify_password)

log = logging.getLogger("apiinventory")
router = APIRouter()
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
MAX_EVENTS = 200_000
MAX_BODY = 1_000_000
_DUMMY_HASH = None


# ------------------------------------------------------------------ plumbing
def get_db(request: Request):
    db = connect(request.app.state.settings.db_path)
    try:
        yield db
    finally:
        db.close()


def current_user(request: Request, db=Depends(get_db)):
    return service.get_user(db, request.session.get("uid"))


def require_user(request: Request, user=Depends(current_user)):
    if user is None:
        raise LoginRequired(safe_next(request.url.path + (f"?{request.url.query}" if request.url.query else "")))
    return user


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "?"


def csrf_value(request: Request) -> str:
    return request.session.setdefault("csrf", new_csrf())


def check_csrf(request: Request, token: str) -> None:
    if not csrf_ok(request.session.get("csrf", ""), token):
        raise HTTPException(403, "The form expired. Go back, reload the page and try again.")


def flash(request: Request, kind: str, message: str) -> None:
    request.session["flash"] = request.session.get("flash", []) + [[kind, message]]


def render(request: Request, name: str, **ctx):
    ctx.setdefault("user", None)
    ctx.setdefault("project", None)
    ctx.setdefault("active", "")
    ctx["csrf"] = csrf_value(request)
    ctx["flash"] = request.session.pop("flash", [])
    return request.app.state.templates.TemplateResponse(request, name, ctx)


def project_or_404(db, user, pid: int):
    project = service.get_project(db, user["id"], pid)
    if project is None:
        raise HTTPException(404, "That project doesn't exist, or it belongs to another account.")
    return project


def save_upload(upload: UploadFile, request: Request, max_bytes: int) -> Path:
    suffix = Path(upload.filename or "").suffix.lower()[:10]
    fd, name = tempfile.mkstemp(dir=request.app.state.settings.tmp_dir, suffix=suffix)
    total = 0
    try:
        with os.fdopen(fd, "wb") as out:
            while chunk := upload.file.read(1024 * 1024):
                total += len(chunk)
                if total > max_bytes:
                    raise HTTPException(413, f"That file is larger than {max_bytes // (1024 * 1024)} MB.")
                out.write(chunk)
    except BaseException:
        Path(name).unlink(missing_ok=True)
        raise
    return Path(name)


@router.get("/healthz")
def healthz(db=Depends(get_db)):
    db.execute("SELECT 1").fetchone()
    return {"status": "ok"}


# ------------------------------------------------------------------ accounts
@router.get("/login")
def login_page(request: Request, next: str = "/", user=Depends(current_user), db=Depends(get_db)):
    if user:
        return RedirectResponse(safe_next(next), status_code=303)
    return render(request, "login.html", next=safe_next(next), first_run=service.user_count(db) == 0,
                  can_register=service.user_count(db) == 0 or request.app.state.settings.allow_registration)


@router.post("/login")
def login(request: Request, username: str = Form(""), password: str = Form(""), csrf: str = Form(""),
          next: str = Form("/"), db=Depends(get_db)):
    global _DUMMY_HASH
    check_csrf(request, csrf)
    failures = request.app.state.login_failures
    key = f"{client_ip(request)}|{username.lower()}"
    recent = [t for t in failures.get(key, []) if time.time() - t < 600]
    failures[key] = recent
    if len(recent) >= 8:
        raise HTTPException(429, "Too many failed sign-ins. Wait ten minutes and try again.")

    user = service.get_user_by_name(db, username.strip())
    if user is None:                      # same work either way, so timing doesn't reveal valid names
        _DUMMY_HASH = _DUMMY_HASH or hash_password("not-a-real-password")
        verify_password(password, _DUMMY_HASH)
    if user is None or not verify_password(password, user["password_hash"]):
        failures[key] = recent + [time.time()]
        flash(request, "error", "Wrong username or password.")
        return RedirectResponse(f"/login?next={safe_next(next)}", status_code=303)
    failures.pop(key, None)
    request.session.clear()
    request.session["uid"] = user["id"]
    return RedirectResponse(safe_next(next), status_code=303)


@router.get("/register")
def register_page(request: Request, db=Depends(get_db)):
    if not (service.user_count(db) == 0 or request.app.state.settings.allow_registration):
        raise HTTPException(403, "Registration is closed. Ask the administrator to create your account.")
    return render(request, "register.html", first_run=service.user_count(db) == 0, min_password=MIN_PASSWORD)


@router.post("/register")
def register(request: Request, username: str = Form(""), password: str = Form(""), password2: str = Form(""),
             csrf: str = Form(""), db=Depends(get_db)):
    check_csrf(request, csrf)
    settings = request.app.state.settings
    first = service.user_count(db) == 0
    if not (first or settings.allow_registration):
        raise HTTPException(403, "Registration is closed. Ask the administrator to create your account.")
    if not first and settings.max_users and service.user_count(db) >= settings.max_users:
        raise HTTPException(403, "This site has reached its limit of accounts.")
    signups = request.app.state.signups
    ip = client_ip(request)
    recent = [t for t in signups.get(ip, []) if time.time() - t < 3600]
    signups[ip] = recent
    if len(recent) >= 5:
        raise HTTPException(429, "Too many accounts were created from this address. Try again in an hour.")
    username = username.strip()
    error = ""
    if not USERNAME_RE.match(username):
        error = "Usernames use 3 to 32 letters, numbers, dots, dashes or underscores."
    elif len(password) < MIN_PASSWORD:
        error = f"Use a password of at least {MIN_PASSWORD} characters."
    elif password != password2:
        error = "The two passwords don't match."
    elif service.get_user_by_name(db, username):
        error = "That username is taken."
    if error:
        flash(request, "error", error)
        return RedirectResponse("/register", status_code=303)
    uid = service.create_user(db, username, hash_password(password), new_api_key())
    signups[ip] = recent + [time.time()]
    request.session.clear()
    request.session["uid"] = uid
    return RedirectResponse("/", status_code=303)


@router.post("/logout")
def logout(request: Request, csrf: str = Form("")):
    check_csrf(request, csrf)
    request.session.clear()
    return RedirectResponse("/login", status_code=303)


@router.post("/account/api-key")
def regenerate_key(request: Request, csrf: str = Form(""), next: str = Form("/"), user=Depends(require_user),
                   db=Depends(get_db)):
    check_csrf(request, csrf)
    service.set_api_key(db, user["id"], new_api_key())
    flash(request, "ok", "New API key created. The old one no longer works.")
    return RedirectResponse(safe_next(next), status_code=303)


# ------------------------------------------------------------------ projects
@router.get("/")
def home(request: Request, user=Depends(current_user), db=Depends(get_db)):
    if user is None:
        settings = request.app.state.settings
        return render(request, "landing.html",
                      can_register=service.user_count(db) == 0 or settings.allow_registration,
                      demo_open=service.user_count(db) > 0 and settings.allow_registration)
    return render(request, "projects.html", user=user, projects=service.list_projects(db, user["id"]))


@router.post("/demo")
def start_demo(request: Request, csrf: str = Form(""), user=Depends(current_user), db=Depends(get_db)):
    """Open a ready-made demo project. Visitors without an account get a temporary one."""
    check_csrf(request, csrf)
    settings = request.app.state.settings
    if user is None:
        if not settings.allow_registration:
            raise HTTPException(403, "The demo is not available on this site.")
        service.delete_old_guests(db)
        if settings.max_users and service.user_count(db) >= settings.max_users:
            raise HTTPException(403, "This site has reached its limit of accounts.")
        signups = request.app.state.signups
        ip = client_ip(request)
        recent = [t for t in signups.get(ip, []) if time.time() - t < 3600]
        if len(recent) >= 5:
            raise HTTPException(429, "Too many demos were started from this address. Try again in an hour.")
        signups[ip] = recent + [time.time()]
        uid = service.create_user(db, service.GUEST_PREFIX + new_csrf()[:8].lower(),
                                  hash_password(new_csrf()), new_api_key())
        request.session.clear()
        request.session["uid"] = uid
        flash(request, "ok", "This is a demo with sample data. Your temporary account is deleted after a day. "
                             "Create an account to keep your own work.")
    else:
        if len(service.list_projects(db, user["id"])) >= settings.max_projects:
            flash(request, "error", f"You can have up to {settings.max_projects} projects. Delete one first.")
            return RedirectResponse("/", status_code=303)
        uid = user["id"]
    pid = service.create_demo_project(db, uid)
    return RedirectResponse(f"/p/{pid}", status_code=303)


@router.post("/projects")
def create_project(request: Request, name: str = Form(""), csrf: str = Form(""), user=Depends(require_user),
                   db=Depends(get_db)):
    check_csrf(request, csrf)
    if not name.strip():
        flash(request, "error", "Give the project a name, for example the name of the API.")
        return RedirectResponse("/", status_code=303)
    if len(service.list_projects(db, user["id"])) >= request.app.state.settings.max_projects:
        flash(request, "error", f"You can have up to {request.app.state.settings.max_projects} projects. Delete one first.")
        return RedirectResponse("/", status_code=303)
    pid = service.create_project(db, user["id"], name)
    flash(request, "ok", "Project created. Upload a HAR file to see its endpoints.")
    return RedirectResponse(f"/p/{pid}/captures", status_code=303)


@router.get("/p/{pid}")
def dashboard(request: Request, pid: int, user=Depends(require_user), db=Depends(get_db)):
    project = project_or_404(db, user, pid)
    capture = service.latest_capture(db, pid)
    data = service.dashboard(db, project, capture) if capture else None
    return render(request, "dashboard.html", user=user, project=project, capture=capture, d=data, active="dashboard")


@router.get("/p/{pid}/catalog")
def catalog(request: Request, pid: int, q: str = "", method: str = "", level: str = "", host: str = "",
            access: str = "", spec: str = "", sort: str = "score", user=Depends(require_user), db=Depends(get_db)):
    project = project_or_404(db, user, pid)
    capture = service.latest_capture(db, pid)
    endpoints = service.list_endpoints(db, capture, q, method, level, host, access, spec, sort)
    all_eps = service.list_endpoints(db, capture)
    return render(request, "catalog.html", user=user, project=project, capture=capture, endpoints=endpoints,
                  total=len(all_eps), hosts=service.hosts_in(db, capture), has_spec=bool(project["spec_json"]),
                  methods=sorted({e["method"] for e in all_eps}),
                  f={"q": q, "method": method, "level": level, "host": host, "access": access, "spec": spec,
                     "sort": sort}, active="catalog")


@router.get("/p/{pid}/endpoints/{eid}")
def endpoint_detail(request: Request, pid: int, eid: int, user=Depends(require_user), db=Depends(get_db)):
    project = project_or_404(db, user, pid)
    ep, capture = service.get_endpoint(db, pid, eid)
    if ep is None:
        raise HTTPException(404, "That endpoint isn't in this project.")
    findings = service.list_findings(db, pid, capture, status="", host=ep["host"], method=ep["method"],
                                     pattern=ep["pattern"])
    return render(request, "endpoint.html", user=user, project=project, capture=capture, e=ep, findings=findings,
                  next_url=f"/p/{pid}/endpoints/{eid}", active="catalog")


# ------------------------------------------------------------------ findings
@router.get("/p/{pid}/findings")
def findings_page(request: Request, pid: int, severity: str = "", kind: str = "", status: str = "active",
                  q: str = "", group: str = "", user=Depends(require_user), db=Depends(get_db)):
    project = project_or_404(db, user, pid)
    capture = service.latest_capture(db, pid)
    everything = service.list_findings(db, pid, capture, status="")
    findings = service.list_findings(db, pid, capture, severity, kind, status, q, group)
    query = request.url.query
    return render(request, "findings.html", user=user, project=project, capture=capture, findings=findings,
                  kinds=sorted({f["kind"] for f in everything}), total=len(everything),
                  f={"severity": severity, "kind": kind, "status": status, "q": q, "group": group},
                  next_url=request.url.path + (f"?{query}" if query else ""), active="findings")


@router.post("/p/{pid}/findings/status")
def finding_status(request: Request, pid: int, fingerprint: str = Form(""), status: str = Form(""),
                   note: str = Form(""), csrf: str = Form(""), next: str = Form(""), user=Depends(require_user),
                   db=Depends(get_db)):
    check_csrf(request, csrf)
    project_or_404(db, user, pid)
    if not service.set_finding_status(db, pid, fingerprint, status, note):
        flash(request, "error", "That status isn't valid.")
    return RedirectResponse(safe_next(next, f"/p/{pid}/findings"), status_code=303)


@router.post("/p/{pid}/findings/public")
def mark_public(request: Request, pid: int, pattern: str = Form(""), fingerprint: str = Form(""),
                csrf: str = Form(""), next: str = Form(""), user=Depends(require_user), db=Depends(get_db)):
    check_csrf(request, csrf)
    project = project_or_404(db, user, pid)
    pattern = pattern.strip()[:200]
    if pattern.startswith("/"):
        service.add_public_pattern(db, project, pattern)
        service.set_finding_status(db, pid, fingerprint, "acknowledged", "Marked as intentionally public")
        flash(request, "ok", f"{pattern} is now treated as intentionally public. This applies to the next capture.")
    return RedirectResponse(safe_next(next, f"/p/{pid}/findings"), status_code=303)


# ------------------------------------------------------------------ spec
@router.get("/p/{pid}/spec")
def spec_page(request: Request, pid: int, user=Depends(require_user), db=Depends(get_db)):
    project = project_or_404(db, user, pid)
    capture = service.latest_capture(db, pid)
    sections, info = {}, None
    if capture and project["spec_json"]:
        findings = service.list_findings(db, pid, capture, status="", group="spec")
        sections = {
            "shadow": [f for f in findings if f["kind"] in service.SHADOW_KINDS],
            "unseen": [f for f in findings if f["kind"] == "not_observed"],
            "mismatch": [f for f in findings if f["kind"] not in service.SHADOW_KINDS and f["kind"] != "not_observed"]}
        spec = service.capture_summary(capture).get("spec") or []
        info = {"operations": sum(d["operations"] for d in spec), "matched": sum(d["matched"] for d in spec),
                "observed": sum(d["observed"] for d in spec)}
    return render(request, "spec.html", user=user, project=project, capture=capture, sections=sections, info=info,
                  next_url=f"/p/{pid}/spec", active="spec")


@router.post("/p/{pid}/spec")
def upload_spec(request: Request, pid: int, file: UploadFile = File(...), csrf: str = Form(""),
                user=Depends(require_user), db=Depends(get_db)):
    check_csrf(request, csrf)
    project = project_or_404(db, user, pid)
    limit_mb = request.app.state.settings.max_spec_mb
    try:
        path = save_upload(file, request, limit_mb * 1024 * 1024)
    except HTTPException as e:
        if e.status_code != 413:
            raise
        flash(request, "error", f"That spec is larger than {limit_mb} MB. Remove unused parts such as examples "
                                "and descriptions, or ask the site owner to raise the limit.")
        return RedirectResponse(f"/p/{pid}/spec", status_code=303)
    try:
        doc = load_spec(path)
        operations = parse_spec(doc)
        if not operations:
            raise SpecError("The spec has no operations under 'paths'.")
    except SpecError as e:
        flash(request, "error", str(e))
        return RedirectResponse(f"/p/{pid}/spec", status_code=303)
    finally:
        path.unlink(missing_ok=True)
    service.save_spec(db, pid, file.filename or "spec", doc)
    flash(request, "ok", f"Spec saved: {len(operations)} operations. It is used for the next capture you upload.")
    return RedirectResponse(f"/p/{pid}/spec", status_code=303)


@router.post("/p/{pid}/spec/remove")
def remove_spec(request: Request, pid: int, csrf: str = Form(""), user=Depends(require_user), db=Depends(get_db)):
    check_csrf(request, csrf)
    project_or_404(db, user, pid)
    service.clear_spec(db, pid)
    flash(request, "ok", "Spec removed.")
    return RedirectResponse(f"/p/{pid}/spec", status_code=303)


# ------------------------------------------------------------------ drift
@router.get("/p/{pid}/drift")
def drift_page(request: Request, pid: int, capture_id: int = 0, user=Depends(require_user), db=Depends(get_db)):
    project = project_or_404(db, user, pid)
    history = service.capture_history(db, pid)
    capture = service.get_capture(db, pid, capture_id) if capture_id else service.latest_capture(db, pid)
    changes = service.list_findings(db, pid, capture, status="", group="drift") if capture else []
    changes = [c for c in changes if c["severity"] != "info"] + [c for c in changes if c["severity"] == "info"]
    return render(request, "drift.html", user=user, project=project, capture=capture, history=history,
                  changes=changes, active="drift", next_url=f"/p/{pid}/drift")


# ------------------------------------------------------------------ captures
def _read_events(path: Path, name: str) -> tuple:
    """Returns (events, skipped)."""
    lower = name.lower()
    if lower.endswith(".har"):
        result = import_har(path)
        return result.events, result.skipped
    if lower.endswith((".jsonl", ".ndjson")):
        events, skipped = [], 0
        with open(path, encoding="utf-8-sig") as fh:
            for line in fh:
                if not line.strip():
                    continue
                try:
                    events.append(RawEvent.from_json(line))
                except Exception:
                    skipped += 1
                if len(events) >= MAX_EVENTS:
                    break
        return events, skipped
    raise HarError("Upload a .har file (browser export) or a .jsonl file from the collector.")


@router.get("/p/{pid}/captures")
def captures_page(request: Request, pid: int, user=Depends(require_user), db=Depends(get_db)):
    project = project_or_404(db, user, pid)
    return render(request, "captures.html", user=user, project=project, history=list(reversed(service.capture_history(db, pid))),
                  api_key=user["api_key"], base_url=str(request.base_url).rstrip("/"), active="captures",
                  max_mb=request.app.state.settings.max_upload_mb, next_url=f"/p/{pid}/captures")


@router.post("/p/{pid}/captures")
def upload_capture(request: Request, pid: int, file: UploadFile = File(...), label: str = Form(""),
                   host: str = Form(""), keep_all: str = Form(""), csrf: str = Form(""),
                   user=Depends(require_user), db=Depends(get_db)):
    check_csrf(request, csrf)
    project = project_or_404(db, user, pid)
    back = RedirectResponse(f"/p/{pid}/captures", status_code=303)
    path = save_upload(file, request, request.app.state.settings.max_upload_mb * 1024 * 1024)
    try:
        events, skipped = _read_events(path, file.filename or "")
    except HarError as e:
        flash(request, "error", str(e))
        return back
    except Exception:
        log.exception("could not read upload")
        flash(request, "error", "That file couldn't be read. Is it a HAR export from your browser?")
        return back
    finally:
        path.unlink(missing_ok=True)

    total = len(events)
    if not keep_all:
        hosts = [h.strip().lower() for h in re.split(r"[,\s]+", host) if h.strip()]
        events = filter_events(events, FilterConfig(include_hosts=hosts))
    if not events:
        flash(request, "error", f"No API traffic found in {total} requests. Static files are skipped; "
                                "if your API host is filtered out, clear the host box or tick 'Keep static files'.")
        return back
    try:
        service.process_capture(db, project, events, label or (file.filename or "Upload"), "upload")
    except Exception:
        log.exception("analysis failed")
        flash(request, "error", "The analysis failed. The details are in the server log.")
        return back
    extra = f" {skipped} broken entries were skipped." if skipped else ""
    flash(request, "ok", f"Capture processed: {len(events)} API requests out of {total}.{extra} "
                         "The raw requests were not kept, only the results.")
    return RedirectResponse(f"/p/{pid}", status_code=303)


@router.get("/extension.zip")
def extension_zip():
    """The Chrome extension, zipped on the fly. It contains no secrets, so it needs no login."""
    import io
    import zipfile
    root = Path(__file__).parent / "extension"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for f in sorted(root.iterdir()):
            if f.is_file():
                z.write(f, f"api-inventory-extension/{f.name}")
    return Response(buf.getvalue(), media_type="application/zip",
                    headers={"Content-Disposition": 'attachment; filename="api-inventory-extension.zip"'})


@router.get("/forwarder.zip")
def forwarder_zip():
    """The server-side capture kit (proxy add-on and Python middleware). It contains no secrets."""
    import io
    import zipfile
    root = Path(__file__).parent.parent / "forwarder"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for f in sorted(root.iterdir()):
            if f.is_file() and f.suffix in (".py", ".md"):
                z.write(f, f"forwarder/{f.name}")
    return Response(buf.getvalue(), media_type="application/zip",
                    headers={"Content-Disposition": 'attachment; filename="api-inventory-forwarder.zip"'})


@router.post("/p/{pid}/captures/{cid}/delete")
def delete_capture(request: Request, pid: int, cid: int, csrf: str = Form(""), user=Depends(require_user),
                   db=Depends(get_db)):
    check_csrf(request, csrf)
    project_or_404(db, user, pid)
    service.delete_capture(db, pid, cid)
    flash(request, "ok", "Capture deleted.")
    return RedirectResponse(f"/p/{pid}/captures", status_code=303)


# ------------------------------------------------------------------ settings
@router.get("/p/{pid}/settings")
def settings_page(request: Request, pid: int, user=Depends(require_user), db=Depends(get_db)):
    project = project_or_404(db, user, pid)
    public, ignore = service.project_patterns(project)
    return render(request, "settings.html", user=user, project=project, public="\n".join(public),
                  ignore="\n".join(ignore), active="settings")


@router.post("/p/{pid}/settings")
def save_settings(request: Request, pid: int, name: str = Form(""), public: str = Form(""), ignore: str = Form(""),
                  csrf: str = Form(""), user=Depends(require_user), db=Depends(get_db)):
    check_csrf(request, csrf)
    project_or_404(db, user, pid)
    service.update_project(db, pid, name, service.clean_patterns(public), service.clean_patterns(ignore))
    flash(request, "ok", "Settings saved. They apply to the next capture.")
    return RedirectResponse(f"/p/{pid}/settings", status_code=303)


@router.post("/p/{pid}/delete")
def delete_project(request: Request, pid: int, csrf: str = Form(""), user=Depends(require_user), db=Depends(get_db)):
    check_csrf(request, csrf)
    project_or_404(db, user, pid)
    service.delete_project(db, pid)
    flash(request, "ok", "Project deleted.")
    return RedirectResponse("/", status_code=303)


# ------------------------------------------------------------------ exports
def _download(content: str, media: str, filename: str) -> Response:
    return Response(content, media_type=media, headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@router.get("/p/{pid}/export/openapi.json")
def export_openapi(request: Request, pid: int, host: str = "", user=Depends(require_user), db=Depends(get_db)):
    project_or_404(db, user, pid)
    capture = service.latest_capture(db, pid)
    if not capture:
        raise HTTPException(404, "Upload a capture first.")
    doc = service.openapi_for(db, capture, host)
    return _download(json.dumps(doc, indent=2), "application/json", "openapi-from-traffic.json")


@router.get("/p/{pid}/export/findings.csv")
def export_findings(request: Request, pid: int, user=Depends(require_user), db=Depends(get_db)):
    project_or_404(db, user, pid)
    findings = service.list_findings(db, pid, service.latest_capture(db, pid), status="")
    return _download(service.findings_csv(findings), "text/csv", "findings.csv")


@router.get("/p/{pid}/export/inventory.csv")
def export_inventory(request: Request, pid: int, user=Depends(require_user), db=Depends(get_db)):
    project_or_404(db, user, pid)
    endpoints = service.list_endpoints(db, service.latest_capture(db, pid))
    return _download(service.inventory_csv(endpoints), "text/csv", "inventory.csv")


# ------------------------------------------------------------------ JSON API (API key)
def _api_user(request: Request, db):
    user = service.get_user_by_key(db, request.headers.get("x-api-key", ""))
    if user is None:
        raise HTTPException(401, "Missing or wrong X-API-Key header.")
    return user


def _to_event(d, i: int) -> RawEvent:
    if not isinstance(d, dict):
        raise ValueError(f"event {i} is not an object")
    for k in ("method", "url", "status_code"):
        if k not in d:
            raise ValueError(f"event {i} is missing '{k}'")

    def headers(h):
        return {str(k).lower(): str(v) for k, v in (h or {}).items()} if isinstance(h, dict) else {}

    return RawEvent(timestamp=str(d.get("timestamp", "")), method=str(d["method"]).upper(), url=str(d["url"]),
                    status_code=int(d["status_code"]), request_headers=headers(d.get("request_headers")),
                    request_body=str(d.get("request_body") or "")[:MAX_BODY],
                    response_headers=headers(d.get("response_headers")),
                    response_body=str(d.get("response_body") or "")[:MAX_BODY], source="api")


@router.post("/api/projects/{pid}/captures")
async def api_ingest(request: Request, pid: int, label: str = "Live capture", db=Depends(get_db)):
    from starlette.concurrency import run_in_threadpool
    user = _api_user(request, db)
    project = service.get_project(db, user["id"], pid)
    if project is None:
        raise HTTPException(404, "Project not found.")
    try:
        body = await request.json()
    except ValueError:
        raise HTTPException(422, "Send JSON: a list of events, or {\"events\": [...]}.")
    items = body.get("events") if isinstance(body, dict) else body
    if not isinstance(items, list) or not items:
        raise HTTPException(422, "Send JSON: a list of events, or {\"events\": [...]}.")
    if len(items) > MAX_EVENTS:
        raise HTTPException(413, f"At most {MAX_EVENTS} events per request.")
    try:
        events = [_to_event(d, i) for i, d in enumerate(items)]
    except (ValueError, TypeError) as e:
        raise HTTPException(422, str(e))
    events = filter_events(events, FilterConfig())
    if not events:
        raise HTTPException(422, "None of the events look like API traffic (static files are skipped).")
    cid = await run_in_threadpool(service.process_capture, db, project, events, label[:120], "api")
    cap = service.get_capture(db, pid, cid)
    return JSONResponse({"capture_id": cid, "events": cap["events_count"], "endpoints": cap["endpoint_count"],
                         "findings": cap["finding_count"], "highest_risk_score": cap["max_score"]}, status_code=201)


@router.get("/api/projects/{pid}/report")
def api_report(request: Request, pid: int, db=Depends(get_db)):
    user = _api_user(request, db)
    if service.get_project(db, user["id"], pid) is None:
        raise HTTPException(404, "Project not found.")
    capture = service.latest_capture(db, pid)
    if not capture:
        return {"capture": None, "risks": [], "findings": []}
    eps = service.list_endpoints(db, capture)
    findings = service.list_findings(db, pid, capture, status="")
    return {"capture": {"id": capture["id"], "label": capture["label"], "created_at": capture["created_at"],
                        "events": capture["events_count"]},
            "risks": [{"host": e["host"], "method": e["method"], "endpoint": e["pattern"], "score": e["score"],
                       "level": e["level"], "reasons": e["reasons"]} for e in eps],
            "findings": [{"severity": f["severity"], "type": f["kind"], "host": f["host"], "method": f["method"],
                          "endpoint": f["pattern"], "message": f["message"], "status": f["status"]} for f in findings]}
