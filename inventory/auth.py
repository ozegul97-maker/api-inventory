"""Work out how (and whether) a request authenticated itself."""
from __future__ import annotations

AUTH_HEADERS = {"x-api-key", "api-key", "apikey", "x-auth-token", "x-access-token", "x-token"}
AUTH_QUERY = {"api_key", "apikey", "access_token", "token", "key", "auth", "jwt"}
AUTH_COOKIE_HINTS = ("session", "token", "auth", "jwt", "sid")


def detect_auth(headers: dict, query_names) -> list:
    """Return the credential types present, e.g. ['bearer'] or []. Empty = anonymous.
    Header names must already be lowercase (the HAR importer does this)."""
    found = []
    authz = headers.get("authorization", "").strip()
    if authz:
        scheme = authz.split(" ", 1)[0].lower()
        found.append(scheme if scheme in ("bearer", "basic", "digest") else "authorization")
    if any(h in headers and headers[h] for h in AUTH_HEADERS):
        found.append("api-key-header")
    cookie = headers.get("cookie", "")
    if cookie:
        names = [c.split("=", 1)[0].strip().lower() for c in cookie.split(";")]
        if any(h in n for n in names for h in AUTH_COOKIE_HINTS):
            found.append("cookie")
    if any(q.lower() in AUTH_QUERY for q in query_names):
        found.append("api-key-query")
    return found
