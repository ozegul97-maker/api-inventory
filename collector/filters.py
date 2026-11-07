"""Keep API-looking traffic, drop static files."""
from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urlparse

STATIC_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".css", ".js",
    ".map", ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3", ".html",
}
API_CONTENT_TYPES = ("application/json", "application/xml", "text/xml", "+json")
# Folders that hold static files, not APIs.
STATIC_DIR_HINTS = ("/assets/", "/static/", "/images/", "/img/", "/fonts/", "/css/", "/js/")
# 304 = "not modified" (a cached file, no real data); 101 = websocket upgrade.
IGNORED_STATUS = {304, 101}


@dataclass
class FilterConfig:
    include_hosts: list = field(default_factory=list)   # empty = all hosts
    exclude_hosts: list = field(default_factory=list)
    keep_empty_responses: bool = True                   # e.g. 204, 401 with no body


def is_api_event(event, config: FilterConfig | None = None) -> bool:
    config = config or FilterConfig()
    parsed = urlparse(event.url)
    host = parsed.netloc.lower()

    if config.include_hosts and host not in config.include_hosts:
        return False
    if host in config.exclude_hosts:
        return False

    path = parsed.path.lower()
    if any(path.endswith(ext) for ext in STATIC_EXTENSIONS):
        return False
    if any(hint in path for hint in STATIC_DIR_HINTS):
        return False
    if event.status_code in IGNORED_STATUS:
        return False

    ctype = event.response_headers.get("content-type", "").lower()
    if any(t in ctype for t in API_CONTENT_TYPES):
        return True
    if not event.response_body and config.keep_empty_responses and not ctype:
        return True
    return False


def filter_events(events, config: FilterConfig | None = None) -> list:
    return [e for e in events if is_api_event(e, config)]
