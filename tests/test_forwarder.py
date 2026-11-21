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
    assert e["method"] == "GET" and e["request_headers"] == {"authorization": "Bearer x"}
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
