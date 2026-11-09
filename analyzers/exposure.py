"""Field-NAME heuristics: responses that carry credentials or internal fields.
(The value-based scanner is in scanner.py.)"""
from __future__ import annotations

from specdiff.models import Finding

from .common import bump, public_reason

CREDENTIAL_PARTS = ("password", "passwd", "secret", "private_key", "api_key", "apikey", "passphrase")
TOKEN_EXACT = {"token", "jwt", "access_token", "auth_token", "refresh_token", "session_token", "id_token"}
INTERNAL_EXACT = {"admin", "is_admin", "isadmin", "is_staff", "is_superuser", "superuser",
                  "role", "roles", "permissions", "debug"}


def _leaf(path: str) -> str:
    return path.rsplit(".", 1)[-1].replace("[]", "").lower()


def _category(name: str) -> str:
    if any(p in name for p in CREDENTIAL_PARTS):
        return "credentials"
    if name in TOKEN_EXACT or name.endswith("_token"):
        return "token"
    if name in INTERNAL_EXACT or name.startswith("internal_"):
        return "internal"
    return ""


def check_exposure(endpoints) -> list:
    findings = []
    for ep in endpoints:
        anon = ep.auth["anonymous_success"] > 0
        flow = public_reason(ep.pattern).startswith("login")
        found = {}
        for status, resp in ep.responses.items():
            if not status.startswith("2") or not resp["bodies"]:
                continue
            for path in resp["fields"]:
                cat = _category(_leaf(path))
                if cat:
                    found.setdefault(cat, set()).add(path)
        for cat, paths in sorted(found.items()):
            sev = {"credentials": "high", "token": "medium", "internal": "low"}[cat]
            if cat == "token" and flow:
                sev = "info"                      # a login endpoint is supposed to return a token
            elif anon:
                sev = bump(sev)
            label = {"credentials": "credential-like", "token": "token-like", "internal": "internal/privilege"}[cat]
            findings.append(Finding(
                "sensitive_field_name", sev, ep.method, ep.pattern,
                f"Response contains {label} field(s): {', '.join(sorted(paths))}"
                + (" (returned without credentials)" if anon and sev != "info" else ""),
                {"category": cat, "fields": sorted(paths), "anonymous": anon}, ep.host))
    return findings
