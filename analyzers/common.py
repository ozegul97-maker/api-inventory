"""Helpers shared by all analyzers."""
from __future__ import annotations

import re

from specdiff.models import SEVERITY_ORDER

WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

# Endpoints that are SUPPOSED to be reachable without a token.
AUTH_FLOW_NAMES = {"login", "logout", "register", "signup", "signin", "sign-in", "sign-up", "auth",
                   "oauth", "oauth2", "token", "refresh", "forgot", "forgot-password", "reset-password",
                   "verify", "callback", "authenticate"}
PUBLIC_NAMES = {"health", "healthz", "ready", "ping", "status", "version", "docs", "openapi",
                "swagger", "favicon", "robots", "captcha"}


def bump(severity: str, steps: int = 1) -> str:
    return SEVERITY_ORDER[min(SEVERITY_ORDER.index(severity) + steps, len(SEVERITY_ORDER) - 1)]


def public_reason(pattern: str) -> str:
    """Why an endpoint is probably meant to be public ('' if no obvious reason)."""
    segs = [s for s in pattern.split("/") if s]
    if not segs:
        return "root page"
    for seg in segs:
        low = seg.lower().split(".")[0]
        if low in AUTH_FLOW_NAMES:
            return f"login/registration flow ('{seg}')"
        if low in PUBLIC_NAMES:
            return f"public utility page ('{seg}')"
    return ""


def has_2xx_data(ep) -> bool:
    return any(st.startswith("2") and r["bodies"] for st, r in ep.responses.items())
