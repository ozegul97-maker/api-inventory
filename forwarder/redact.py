"""Remove secrets from an event before it leaves the owner's server.

Mirrors webapp/extension/lib.js. The website only needs the *kind* of credential
(Bearer, cookie names, API-key header present) and request-body field names/types,
so nothing that identifies a visitor has to be sent.
"""
from __future__ import annotations

import json
import urllib.parse

QUERY_SECRETS = {"api_key", "apikey", "access_token", "token", "key", "auth", "jwt", "password", "passwd",
                 "secret", "signature", "sig", "session", "sessionid", "code"}
KEY_HEADERS = {"x-api-key", "api-key", "apikey", "x-auth-token", "x-access-token", "x-token"}
SCHEMES = {"bearer", "basic", "digest"}


def redact_headers(headers: dict) -> dict:
    out = {}
    for k, v in (headers or {}).items():
        name, value = k.lower(), str(v)
        if name in ("authorization", "proxy-authorization"):
            parts = value.strip().split(" ")
            scheme = parts[0] if parts else ""
            out[name] = f"{scheme} [redacted]" if scheme.lower() in SCHEMES else "[redacted]"
        elif name in KEY_HEADERS:
            out[name] = "[redacted]"
        elif name == "cookie":
            out[name] = "; ".join(f"{n}=[redacted]" for n in
                                  (p.split("=")[0].strip() for p in value.split(";")) if n)
        elif name == "set-cookie":
            out[name] = "\n".join(f"{n}=[redacted]" for n in
                                  (p.split("=")[0].strip() for p in value.split("\n")) if n)
        else:
            out[name] = value
    return out


def redact_url(url: str) -> str:
    try:
        p = urllib.parse.urlsplit(url)
    except ValueError:
        return ""
    host = p.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    netloc = host + (f":{p.port}" if p.port else "")
    pairs = urllib.parse.parse_qsl(p.query, keep_blank_values=True)
    q = urllib.parse.urlencode([(k, "REDACTED" if k.lower() in QUERY_SECRETS else v) for k, v in pairs])
    return urllib.parse.urlunsplit((p.scheme, netloc, p.path, q, ""))


def _mask(v):
    if isinstance(v, list):
        return [_mask(x) for x in v]
    if isinstance(v, dict):
        return {k: _mask(x) for k, x in v.items()}
    if isinstance(v, str):
        return "x"
    if isinstance(v, bool) or v is None:
        return v
    if isinstance(v, int):
        return 0
    if isinstance(v, float):
        return 0.5
    return v


def redact_request_body(body: str, content_type: str = "") -> str:
    """Field names and types only. Anything that is not JSON or a form is dropped."""
    if not body:
        return ""
    ct = (content_type or "").lower()
    if "x-www-form-urlencoded" in ct:
        names = [urllib.parse.unquote_plus(p.split("=")[0]) for p in body.split("&")]
        return "&".join(f"{urllib.parse.quote(n)}=x" for n in names if n)
    try:
        return json.dumps(_mask(json.loads(body)))
    except ValueError:
        return ""


def redact_event(e: dict) -> dict:
    rh = redact_headers(e.get("request_headers"))
    out = dict(e)
    out["url"] = redact_url(e["url"])
    out["request_headers"] = rh
    out["request_body"] = redact_request_body(e.get("request_body", ""), rh.get("content-type", ""))
    out["response_headers"] = redact_headers(e.get("response_headers"))
    return out
