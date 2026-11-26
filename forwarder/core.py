"""Collects events in memory and posts them to the website in batches.

Kept free of mitmproxy imports so it can be tested without a proxy.
A "post" function is injected; the default uses urllib from the standard library.
"""
from __future__ import annotations

import fnmatch
import json
import logging
import random
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

from .redact import redact_event

log = logging.getLogger("forwarder")
MAX_BODY = 1_000_000
MAX_BUFFER = 5000
SKIP_TYPES = ("image/", "font/", "text/css", "javascript", "text/html", "video/", "audio/")


def flow_to_event(method, url, status, req_headers, req_body, resp_headers, resp_body, timestamp="",
                  redact=True, keep_response_body=True) -> dict | None:
    """Build an ingest event, or None when it is clearly not API traffic.

    Secrets are removed by default (see redact.py). Pass redact=False only for your own test traffic."""
    ctype = {k.lower(): v for k, v in resp_headers.items()}.get("content-type", "").lower()
    if any(t in ctype for t in SKIP_TYPES):
        return None
    event = {
        "timestamp": timestamp or datetime.now(timezone.utc).isoformat(timespec="seconds"), "method": method.upper(), "url": url, "status_code": int(status),
        "request_headers": {k.lower(): v for k, v in req_headers.items()},
        "request_body": (req_body or "")[:MAX_BODY],
        "response_headers": {k.lower(): v for k, v in resp_headers.items()},
        "response_body": (resp_body or "")[:MAX_BODY] if keep_response_body else "",
    }
    return redact_event(event) if redact else event


class Policy:
    """Which requests to send: sampling and path/host rules, so busy sites are not flooded."""

    def __init__(self, sample: float = 1.0, exclude=(), hosts=(), rng=random.random):
        self.sample = max(0.0, min(1.0, float(sample)))
        self.exclude = [p.strip() for p in exclude if p.strip()]
        self.hosts = [h.strip().lower() for h in hosts if h.strip()]
        self._rng = rng

    def allows(self, names, path: str) -> bool:
        """`names`: the spellings of the request's host, e.g. {"shop.com", "shop.com:443"}."""
        if self.hosts and not {n.lower() for n in names} & set(self.hosts):
            return False
        if any(fnmatch.fnmatch(path, p) for p in self.exclude):
            return False
        return self.sample >= 1.0 or self._rng() < self.sample


def http_post(url: str, key: str, payload: dict, timeout: float = 30.0) -> None:
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "X-API-Key": key})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        resp.read()


class Forwarder:
    """Send a batch when `batch_size` events are waiting or `interval` seconds have passed."""

    def __init__(self, server: str, project_id: int, api_key: str, label: str = "Live capture",
                 batch_size: int = 500, interval: float = 300.0, post=None, start_timer: bool = True):
        self.url = f"{server.rstrip('/')}/api/projects/{project_id}/captures"
        self.key, self.label = api_key, label
        self.batch_size, self.interval = batch_size, interval
        self._post = post or (lambda url, key, payload: http_post(url, key, payload))
        self._events: list = []
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self.sent = 0
        self.failed = 0
        self._thread = None
        if start_timer:
            self._thread = threading.Thread(target=self._loop, daemon=True)
            self._thread.start()

    def add(self, event: dict | None) -> None:
        if not event:
            return
        with self._lock:
            if len(self._events) >= MAX_BUFFER:      # server down for a long time: drop the oldest
                self._events.pop(0)
            self._events.append(event)
            ready = len(self._events) >= self.batch_size
        if ready:
            self.flush()

    def flush(self) -> bool:
        with self._lock:
            batch, self._events = self._events, []
        if not batch:
            return True
        stamp = time.strftime("%Y-%m-%d %H:%M", time.localtime())
        try:
            self._post(f"{self.url}?label={urllib.parse.quote(f'{self.label} {stamp}')}", self.key,
                       {"events": batch})
        except (urllib.error.URLError, OSError, ValueError) as e:
            log.warning("could not send %d events: %s (will retry)", len(batch), e)
            with self._lock:                         # keep them for the next attempt
                self._events = (batch + self._events)[-MAX_BUFFER:]
            self.failed += 1
            return False
        self.sent += len(batch)
        log.info("sent %d events", len(batch))
        return True

    def _loop(self) -> None:
        while not self._stop.wait(self.interval):
            self.flush()

    def close(self) -> None:
        self._stop.set()
        self.flush()
