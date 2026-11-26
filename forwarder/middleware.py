"""Drop-in capture for Python web apps. Sends every API request/response (secrets removed) to the website.

FastAPI / Starlette:
    from forwarder.middleware import CaptureMiddleware
    app.add_middleware(CaptureMiddleware, server="https://YOUR-SITE", project_id=1, api_key="aik_...")

Flask / Django (any WSGI app):
    from forwarder.middleware import WSGICaptureMiddleware
    app.wsgi_app = WSGICaptureMiddleware(app.wsgi_app, server="https://YOUR-SITE", project_id=1, api_key="aik_...")

Options for both: sample=0.1, exclude=["/health*"], redact=True, responses=True, batch_size=500, interval=300.
Capture never changes or delays the response; any error inside it is ignored.
"""
from __future__ import annotations

import logging
from io import BytesIO

from .core import MAX_BODY, Forwarder, Policy, flow_to_event

log = logging.getLogger("forwarder")


class _Base:
    def __init__(self, server="", project_id=0, api_key="", *, sample=1.0, exclude=(), redact=True,
                 responses=True, batch_size=500, interval=300.0, forwarder=None, label="Live capture"):
        self.fwd = forwarder or Forwarder(server, project_id, api_key, label, batch_size, interval)
        self.policy = Policy(sample, exclude)
        self.redact, self.responses = redact, responses

    def _record(self, method, url, status, req_headers, req_body, resp_headers, resp_body, host, path):
        try:
            if not self.policy.allows({host}, path):
                return
            self.fwd.add(flow_to_event(method, url, status, req_headers, req_body, resp_headers, resp_body,
                                       redact=self.redact, keep_response_body=self.responses))
        except Exception:                                    # never break the visitor's request
            log.debug("capture failed", exc_info=True)


def _text(b: bytes) -> str:
    return b[:MAX_BODY].decode("utf-8", "replace")


class CaptureMiddleware(_Base):
    """ASGI middleware."""

    def __init__(self, app, **kw):
        super().__init__(**kw)
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not self.policy.allows({_host(scope)}, scope["path"]):
            return await self.app(scope, receive, send)
        req_chunks, resp_chunks, state = [], [], {"size": 0, "rsize": 0}

        async def recv():
            msg = await receive()
            if msg["type"] == "http.request" and state["size"] < MAX_BODY:
                req_chunks.append(msg.get("body", b""))
                state["size"] += len(req_chunks[-1])
            return msg

        async def snd(msg):
            if msg["type"] == "http.response.start":
                state["status"] = msg["status"]
                state["headers"] = {k.decode("latin-1"): v.decode("latin-1") for k, v in msg.get("headers", [])}
            elif msg["type"] == "http.response.body" and state["rsize"] < MAX_BODY:
                resp_chunks.append(msg.get("body", b""))
                state["rsize"] += len(resp_chunks[-1])
            await send(msg)
            if msg["type"] == "http.response.body" and not msg.get("more_body"):
                self._finish(scope, state, req_chunks, resp_chunks)

        await self.app(scope, recv, snd)

    def _finish(self, scope, state, req_chunks, resp_chunks):
        try:
            rh = _join_headers(scope.get("headers", []))
            qs = scope.get("query_string", b"").decode("latin-1")
            url = f"{scope.get('scheme', 'http')}://{_host(scope)}{scope['path']}" + (f"?{qs}" if qs else "")
            self._record(scope["method"], url, state.get("status", 0), rh, _text(b"".join(req_chunks)),
                         state.get("headers", {}), _text(b"".join(resp_chunks)), _host(scope), scope["path"])
        except Exception:
            log.debug("capture failed", exc_info=True)


def _join_headers(raw) -> dict:
    out: dict = {}
    for k, v in raw:
        k, v = k.decode("latin-1").lower(), v.decode("latin-1")
        out[k] = f"{out[k]}; {v}" if k in out and k == "cookie" else (f"{out[k]}, {v}" if k in out else v)
    return out


def _host(scope) -> str:
    h = dict(scope.get("headers", [])).get(b"host")
    if h:
        return h.decode("latin-1")
    server = scope.get("server")
    return f"{server[0]}:{server[1]}" if server else "localhost"


class WSGICaptureMiddleware(_Base):
    """WSGI middleware (Flask, Django, ...)."""

    def __init__(self, app, **kw):
        super().__init__(**kw)
        self.app = app

    def __call__(self, environ, start_response):
        host = environ.get("HTTP_HOST") or environ.get("SERVER_NAME", "localhost")
        path = environ.get("PATH_INFO", "/")
        if not self.policy.allows({host}, path):
            return self.app(environ, start_response)
        try:
            length = int(environ.get("CONTENT_LENGTH") or 0)
        except ValueError:
            length = 0
        body = environ["wsgi.input"].read(length) if length else b""
        environ["wsgi.input"] = BytesIO(body)
        seen: dict = {}

        def sr(status, headers, exc_info=None):
            seen["status"] = int(status.split(" ", 1)[0])
            seen["headers"] = {}
            for k, v in headers:
                k = k.lower()
                seen["headers"][k] = f"{seen['headers'][k]}\n{v}" if k in seen["headers"] else v
            return start_response(status, headers, exc_info)

        result = self.app(environ, sr)
        chunks, size = [], 0
        try:
            for part in result:
                if size < MAX_BODY:
                    chunks.append(part)
                    size += len(part)
                yield part
        finally:
            if hasattr(result, "close"):
                result.close()
            try:
                qs = environ.get("QUERY_STRING", "")
                url = f"{environ.get('wsgi.url_scheme', 'http')}://{host}{path}" + (f"?{qs}" if qs else "")
                rh = {k[5:].replace("_", "-").lower(): v for k, v in environ.items() if k.startswith("HTTP_")}
                if environ.get("CONTENT_TYPE"):
                    rh["content-type"] = environ["CONTENT_TYPE"]
                self._record(environ["REQUEST_METHOD"], url, seen.get("status", 0), rh, _text(body),
                             seen.get("headers", {}), _text(b"".join(chunks)), host, path)
            except Exception:
                log.debug("capture failed", exc_info=True)
