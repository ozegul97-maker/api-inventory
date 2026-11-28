import json
import re

from fastapi.testclient import TestClient

from forwarder import Forwarder, flow_to_event
from webapp import create_app
from webapp.config import Settings

JSON = {"content-type": "application/json"}


def ev(url="http://h/users/1", status=200, body='{"id":1}'):
    return flow_to_event("get", url, status, {"Authorization": "Bearer x"}, "", JSON, body)


def test_event_shape_and_header_lowercase():
    e = ev()
    assert e["method"] == "GET" and e["request_headers"] == {"authorization": "Bearer [redacted]"}
    assert e["timestamp"]


def test_static_and_html_skipped():
    assert flow_to_event("GET", "http://h/a.png", 200, {}, "", {"Content-Type": "image/png"}, "") is None
    assert flow_to_event("GET", "http://h/", 200, {}, "", {"Content-Type": "text/html"}, "<html>") is None


def test_batches_when_full():
    sent = []
    f = Forwarder("http://s", 1, "k", batch_size=3, post=lambda u, k, p: sent.append((u, k, p)), start_timer=False)
    for _ in range(3):
        f.add(ev())
    assert len(sent) == 1 and len(sent[0][2]["events"]) == 3 and sent[0][1] == "k"
    assert "/api/projects/1/captures" in sent[0][0]


def test_failed_send_keeps_events_and_retries():
    calls = []

    def post(u, k, p):
        calls.append(len(p["events"]))
        if len(calls) == 1:
            raise OSError("server down")

    f = Forwarder("http://s", 1, "k", batch_size=100, post=post, start_timer=False)
    f.add(ev()); f.add(ev())
    assert f.flush() is False
    f.add(ev())
    assert f.flush() is True and calls == [2, 3] and f.sent == 3


def test_close_flushes_remaining():
    sent = []
    f = Forwarder("http://s", 1, "k", post=lambda u, k, p: sent.append(p), start_timer=False)
    f.add(ev()); f.close()
    assert len(sent) == 1


def test_end_to_end_into_website(tmp_path):
    app = create_app(Settings(data_dir=tmp_path, secret_key="s"))
    web = TestClient(app, follow_redirects=False)
    t = re.search(r'name="csrf" value="([^"]+)"', web.get("/register").text).group(1)
    web.post("/register", data={"username": "alice", "password": "password1", "password2": "password1", "csrf": t})
    t = re.search(r'name="csrf" value="([^"]+)"', web.get("/").text).group(1)
    pid = int(web.post("/projects", data={"name": "P", "csrf": t}).headers["location"].split("/")[2])
    key = re.search(r"aik_[\w-]+", web.get(f"/p/{pid}/captures").text).group(0)

    def post(url, k, payload):
        r = TestClient(app).post(url.replace("http://s", ""), json=payload, headers={"X-API-Key": k})
        assert r.status_code == 201, r.text

    f = Forwarder("http://s", pid, key, post=post, start_timer=False)
    f.add(ev("http://h/users/1")); f.add(ev("http://h/users/2")); f.add(ev("http://h/books"))
    assert f.flush()
    assert "/users/{id}" in web.get(f"/p/{pid}/catalog").text


# ---- redaction, sampling, middleware -------------------------------------------------

def test_redaction_removes_secrets():
    e = flow_to_event("POST", "http://u:pw@h/x?token=abc&page=2", 200,
                      {"Authorization": "Bearer eyJsecret", "Cookie": "sid=123; theme=dark", "X-Api-Key": "k",
                       "Content-Type": "application/json"},
                      '{"email":"a@b.c","age":30,"tags":["x"]}',
                      {"Content-Type": "application/json", "Set-Cookie": "sid=999; Path=/"}, '{"id":1}')
    text = json.dumps(e)
    for secret in ("eyJsecret", "123", "pw@", "abc", "a@b.c", "999"):
        assert secret not in text
    assert e["request_headers"]["cookie"] == "sid=[redacted]; theme=[redacted]"
    assert e["url"] == "http://h/x?token=REDACTED&page=2"
    assert json.loads(e["request_body"]) == {"email": "x", "age": 0, "tags": ["x"]}


def test_form_and_non_json_bodies():
    from forwarder.redact import redact_request_body
    assert redact_request_body("a=1&b=secret", "application/x-www-form-urlencoded") == "a=x&b=x"
    assert redact_request_body("not json", "text/plain") == ""


def test_redact_false_keeps_raw():
    e = flow_to_event("GET", "http://h/a", 200, {"Authorization": "Bearer t"}, "", JSON, "{}", redact=False)
    assert e["request_headers"]["authorization"] == "Bearer t"


def test_policy_sampling_and_excludes():
    from forwarder import Policy
    assert not Policy(exclude=["/health*"]).allows({"h"}, "/healthz")
    assert Policy(exclude=["/health*"]).allows({"h"}, "/users")
    assert not Policy(sample=0.0).allows({"h"}, "/x")
    assert Policy(sample=0.5, rng=lambda: 0.4).allows({"h"}, "/x")
    assert not Policy(sample=0.5, rng=lambda: 0.6).allows({"h"}, "/x")
    assert not Policy(hosts=["shop.com"]).allows({"other.com"}, "/x")
    assert Policy(hosts=["shop.com"]).allows({"shop.com", "shop.com:443"}, "/x")


def _collect():
    sent = []
    return sent, Forwarder("http://s", 1, "k", batch_size=1000, post=lambda u, k, p: sent.append(p), start_timer=False)


def test_asgi_middleware_captures_and_redacts():
    from fastapi import FastAPI, Request
    from forwarder.middleware import CaptureMiddleware
    sent, fwd = _collect()
    app = FastAPI()

    @app.post("/api/users")
    async def create(request: Request):
        return {"id": 7, "got": (await request.json())["email"]}

    @app.get("/health")
    def health():
        return {"ok": 1}

    app.add_middleware(CaptureMiddleware, forwarder=fwd, exclude=["/health"])
    c = TestClient(app)
    r = c.post("/api/users?token=zzz", json={"email": "a@b.c"}, headers={"Authorization": "Bearer abc"})
    assert r.json() == {"id": 7, "got": "a@b.c"}          # app still works
    c.get("/health")
    fwd.flush()
    events = sent[0]["events"]
    assert len(events) == 1
    e = events[0]
    assert e["method"] == "POST" and e["status_code"] == 200 and e["url"].endswith("/api/users?token=REDACTED")
    assert e["request_headers"]["authorization"] == "Bearer [redacted]"
    assert json.loads(e["request_body"]) == {"email": "x"} and json.loads(e["response_body"])["id"] == 7


def test_wsgi_middleware_captures_flask():
    from flask import Flask, jsonify, request
    from forwarder.middleware import WSGICaptureMiddleware
    sent, fwd = _collect()
    app = Flask(__name__)

    @app.post("/api/items")
    def items():
        return jsonify(id=1, name=request.get_json()["name"]), 201

    app.wsgi_app = WSGICaptureMiddleware(app.wsgi_app, forwarder=fwd)
    client = app.test_client()
    client.set_cookie("sid", "s3cret")
    r = client.post("/api/items", json={"name": "pen"})
    assert r.status_code == 201 and r.get_json()["name"] == "pen"
    fwd.flush()
    e = sent[0]["events"][0]
    assert e["status_code"] == 201 and e["request_headers"]["cookie"] == "sid=[redacted]"
    assert json.loads(e["request_body"]) == {"name": "x"} and "s3cret" not in json.dumps(e)


def test_middleware_survives_forwarder_errors():
    from fastapi import FastAPI
    from forwarder.middleware import CaptureMiddleware

    class Boom:
        def add(self, e):
            raise RuntimeError("down")
    app = FastAPI()

    @app.get("/a")
    def a():
        return {"ok": 1}
    app.add_middleware(CaptureMiddleware, forwarder=Boom())
    assert TestClient(app).get("/a").json() == {"ok": 1}


def test_forwarder_zip_and_captures_panel(tmp_path):
    import io
    import zipfile
    app = create_app(Settings(data_dir=tmp_path, secret_key="test-secret"))
    c = TestClient(app)
    r = c.get("/forwarder.zip")
    names = zipfile.ZipFile(io.BytesIO(r.content)).namelist()
    assert r.status_code == 200 and "forwarder/middleware.py" in names and "forwarder/mitm_addon.py" in names
    assert not any("pycache" in n for n in names)


def test_mitm_addon_accepts_every_option_from_the_command_line():
    """mitmproxy cannot parse float options, so every option must use a supported type."""
    import subprocess, sys
    import pytest
    pytest.importorskip("mitmproxy")
    exe = [sys.executable, "-m", "mitmproxy.tools.main"]
    code = ("import sys; from mitmproxy.tools.main import mitmdump; sys.argv=['mitmdump','-q','-s','forwarder/mitm_addon.py',"
            "'--set','apiinv_sample=0.2','--set','apiinv_exclude=/health*,/admin/*','--set','apiinv_redact=true',"
            "'--set','apiinv_project=1','--set','apiinv_key=k','--set','apiinv_server=http://127.0.0.1:9','-p','0','--mode','reverse:http://127.0.0.1:1'];"
            "mitmdump()")
    p = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        p.wait(timeout=6)
        out = p.stdout.read()
        assert "Failed to parse option" not in out and "Error logged" not in out, out
    except subprocess.TimeoutExpired:
        p.kill()                                           # still running = started fine
        out = p.stdout.read()
        assert "Failed to parse option" not in out, out
