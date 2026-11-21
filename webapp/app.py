from __future__ import annotations

import time
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.sessions import SessionMiddleware

from . import service
from .config import Settings, load_settings
from .db import connect, init_db

BASE = Path(__file__).parent

CSP = ("default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; "
       "form-action 'self'; frame-ancestors 'none'; base-uri 'self'")


class LoginRequired(Exception):
    def __init__(self, next_url: str = "/"):
        self.next_url = next_url


def when(value: str) -> str:
    """'2026-11-15T04:18:00+00:00' -> '15 Nov 2026, 04:18 UTC'"""
    from datetime import datetime
    try:
        return datetime.fromisoformat(value).strftime("%d %b %Y, %H:%M UTC").lstrip("0")
    except (ValueError, TypeError):
        return value or ""


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or load_settings()
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    settings.tmp_dir.mkdir(exist_ok=True)

    app = FastAPI(title="API Inventory", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.settings = settings
    app.state.login_failures = {}
    app.state.signups = {}
    conn = connect(settings.db_path)
    init_db(conn)
    conn.close()

    templates = Jinja2Templates(directory=str(BASE / "templates"))
    templates.env.filters["when"] = when
    # Version marker for the stylesheet/script address, so browsers fetch the new file after each update.
    asset_version = str(int(max(f.stat().st_mtime for f in (BASE / "static").glob("*.*"))))
    templates.env.globals.update(asset_v=asset_version,
        kind_label=lambda k: service.KIND_LABELS.get(k, k), STATUS_LABELS=service.STATUS_LABELS,
        STATUSES=service.STATUSES, LEVELS=service.LEVELS)
    app.state.templates = templates

    app.add_middleware(SessionMiddleware, secret_key=settings.secret_key, session_cookie="apiinv_session",
                       same_site="lax", https_only=settings.cookie_secure, max_age=14 * 24 * 3600)

    @app.middleware("http")
    async def guard(request: Request, call_next):
        limit = settings.max_upload_mb * 1024 * 1024 + 1024 * 1024
        length = request.headers.get("content-length")
        if request.method in ("POST", "PUT", "PATCH") and length and length.isdigit() and int(length) > limit:
            return JSONResponse({"detail": f"Upload is larger than {settings.max_upload_mb} MB."}, status_code=413)
        response = await call_next(request)
        response.headers.setdefault("Content-Security-Policy", CSP)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        if request.url.path.startswith("/p/") or request.url.path in ("/", "/login", "/register"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    @app.exception_handler(LoginRequired)
    async def login_required(request: Request, exc: LoginRequired):
        return RedirectResponse(f"/login?next={exc.next_url}", status_code=303)

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException):
        if request.url.path.startswith("/api/"):
            return JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=exc.headers)
        titles = {403: "You can't do that", 404: "Page not found", 413: "Upload too large", 429: "Too many attempts"}
        return templates.TemplateResponse(
            request, "error.html",
            {"code": exc.status_code, "title": titles.get(exc.status_code, "Something went wrong"),
             "detail": exc.detail if isinstance(exc.detail, str) else "", "user": None, "project": None,
             "csrf": "", "flash": []}, status_code=exc.status_code)

    from .routes import router
    app.include_router(router)
    app.mount("/static", StaticFiles(directory=str(BASE / "static")), name="static")
    return app
