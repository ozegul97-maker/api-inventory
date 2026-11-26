import json
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from webapp import create_app
from webapp.config import Settings

DATA = Path(__file__).parent / "data"
EVENTS = (DATA / "vampi_small.jsonl").read_bytes()
SPEC = (DATA / "vampi_small_spec.json").read_bytes()


def make_client(tmp_path, **kw):
    s = Settings(data_dir=tmp_path, secret_key="test-secret", **kw)
    return TestClient(create_app(s), follow_redirects=False)


def token(client, url="/login"):
    html = client.get(url).text
    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


def register(client, name="alice", pw="correct horse"):
    t = token(client, "/register")
    return client.post("/register", data={"username": name, "password": pw, "password2": pw, "csrf": t})


@pytest.fixture
def client(tmp_path):
    c = make_client(tmp_path)
    assert register(c).status_code == 303
    return c


def new_project(c, name="Demo"):
    t = token(c, "/")
    r = c.post("/projects", data={"name": name, "csrf": t})
    assert r.status_code == 303
    return int(r.headers["location"].split("/")[2])


def upload(c, pid, content=EVENTS, name="t.jsonl", **data):
    t = token(c, f"/p/{pid}/captures")
    return c.post(f"/p/{pid}/captures", data={"csrf": t, **data}, files={"file": (name, content)})


def test_requires_login(tmp_path):
    c = make_client(tmp_path)
    r = c.get("/p/1")
    assert r.status_code == 303 and r.headers["location"].startswith("/login")
    assert c.get("/").status_code == 200          # the landing page is public


def test_register_closed_after_first_user(client):
    c2 = TestClient(client.app, follow_redirects=False)
    assert c2.get("/register").status_code == 403


def test_login_wrong_and_right_password(client):
    c2 = TestClient(client.app, follow_redirects=False)
    t = token(c2)
    r = c2.post("/login", data={"username": "alice", "password": "nope", "csrf": t})
    assert r.headers["location"].startswith("/login")
    r = c2.post("/login", data={"username": "alice", "password": "correct horse", "csrf": t, "next": "/"})
    assert r.headers["location"] == "/"
    assert c2.get("/").status_code == 200


def test_open_redirect_blocked(client):
    c2 = TestClient(client.app, follow_redirects=False)
    t = token(c2)
    r = c2.post("/login", data={"username": "alice", "password": "correct horse", "csrf": t,
                                "next": "https://evil.example"})
    assert r.headers["location"] == "/"


def test_login_rate_limit(client):
    c2 = TestClient(client.app, follow_redirects=False)
    t = token(c2)
    for _ in range(8):
        c2.post("/login", data={"username": "alice", "password": "x", "csrf": t})
    assert c2.post("/login", data={"username": "alice", "password": "correct horse", "csrf": t}).status_code == 429


def test_csrf_required(client):
    assert client.post("/projects", data={"name": "x", "csrf": "wrong"}).status_code == 403


def test_empty_project_pages_render(client):
    pid = new_project(client)
    for page in ("", "/catalog", "/findings", "/spec", "/drift", "/captures", "/settings"):
        assert client.get(f"/p/{pid}{page}").status_code == 200, page


def test_upload_and_pages(client):
    pid = new_project(client)
    assert upload(client, pid).headers["location"] == f"/p/{pid}"
    html = client.get(f"/p/{pid}").text
    assert "/users/v1/_debug" in html and "RISK SCORE" in html
    cat = client.get(f"/p/{pid}/catalog")
    assert cat.status_code == 200 and "/users/v1/{" in cat.text
    eid = re.search(rf"/p/{pid}/endpoints/(\d+)", cat.text).group(1)
    assert client.get(f"/p/{pid}/endpoints/{eid}").status_code == 200
    assert client.get(f"/p/{pid}/catalog?q=login&level=none&sort=calls").status_code == 200
    assert client.get(f"/p/{pid}/findings?group=security&severity=critical").status_code == 200


def test_raw_values_not_stored(client, tmp_path):
    pid = new_project(client)
    upload(client, pid)
    blob = b"".join(p.read_bytes() for p in tmp_path.glob("apiinventory.db*"))
    assert b"pass1" not in blob


def test_bad_uploads_give_friendly_errors(client):
    pid = new_project(client)
    r = upload(client, pid, b"not json at all", "x.har")
    assert r.status_code == 303
    assert "couldn" in client.get(f"/p/{pid}/captures").text or "HAR" in client.get(f"/p/{pid}/captures").text
    assert upload(client, pid, b"hello", "x.txt").status_code == 303


def test_spec_and_shadow_flow(client):
    pid = new_project(client)
    t = token(client, f"/p/{pid}/spec")
    r = client.post(f"/p/{pid}/spec", data={"csrf": t}, files={"file": ("spec.json", SPEC)})
    assert r.status_code == 303
    upload(client, pid)
    page = client.get(f"/p/{pid}/spec")
    assert page.status_code == 200 and "operations" in page.text
    client.post(f"/p/{pid}/spec", data={"csrf": t}, files={"file": ("bad.json", b"{not json")})
    assert client.get(f"/p/{pid}/spec").status_code == 200


def test_finding_status_and_public_marking(client):
    pid = new_project(client)
    upload(client, pid)
    html = client.get(f"/p/{pid}/findings").text
    fp = re.search(r'name="fingerprint" value="([0-9a-f]{16})"', html).group(1)
    t = token(client, f"/p/{pid}/findings")
    r = client.post(f"/p/{pid}/findings/status", data={"csrf": t, "fingerprint": fp, "status": "false_positive",
                                                       "next": f"/p/{pid}/findings"})
    assert r.status_code == 303
    assert fp not in client.get(f"/p/{pid}/findings").text
    assert fp in client.get(f"/p/{pid}/findings?status=false_positive").text


def test_drift_between_two_captures(client):
    pid = new_project(client)
    upload(client, pid)
    upload(client, pid, label="second")
    assert client.get(f"/p/{pid}/drift").status_code == 200
    assert "second" in client.get(f"/p/{pid}/captures").text


def test_exports(client):
    pid = new_project(client)
    upload(client, pid)
    o = client.get(f"/p/{pid}/export/openapi.json")
    assert o.status_code == 200 and json.loads(o.text)["paths"]
    assert client.get(f"/p/{pid}/export/findings.csv").text.startswith("severity")
    assert client.get(f"/p/{pid}/export/inventory.csv").status_code == 200


def test_projects_are_private(client):
    pid = new_project(client)
    upload(client, pid)
    bob = TestClient(client.app, follow_redirects=False)
    client.app.state.settings = client.app.state.settings.with_overrides(allow_registration=True)
    register(bob, "bob", "another secret")
    for page in ("", "/catalog", "/findings", "/export/findings.csv"):
        assert bob.get(f"/p/{pid}{page}").status_code == 404, page
    t = token(bob, "/")
    assert bob.post(f"/p/{pid}/delete", data={"csrf": t}).status_code == 404
    assert client.get(f"/p/{pid}").status_code == 200


def test_script_in_path_is_escaped(client):
    pid = new_project(client)
    ev = {"method": "GET", "url": "http://h/<script>alert(1)</script>/x", "status_code": 200,
          "response_headers": {"content-type": "application/json"}, "response_body": "{}"}
    upload(client, pid, (json.dumps(ev) + "\n").encode(), "x.jsonl", keep_all="1")
    for page in ("", "/catalog"):
        assert "<script>alert(1)" not in client.get(f"/p/{pid}{page}").text


def test_security_headers(client):
    r = client.get("/login")
    assert "default-src 'self'" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff"


def test_upload_size_limit(tmp_path):
    c = make_client(tmp_path, max_upload_mb=1)
    register(c)
    pid = new_project(c)
    t = token(c, f"/p/{pid}/captures")
    r = c.post(f"/p/{pid}/captures", data={"csrf": t}, files={"file": ("a.jsonl", b"x" * (2 * 1024 * 1024))})
    assert r.status_code == 413


def test_settings_and_delete(client):
    pid = new_project(client)
    t = token(client, f"/p/{pid}/settings")
    client.post(f"/p/{pid}/settings", data={"csrf": t, "name": "Renamed", "public": "/books/v1", "ignore": "/health"})
    page = client.get(f"/p/{pid}/settings").text
    assert "Renamed" in page and "/books/v1" in page
    client.post(f"/p/{pid}/delete", data={"csrf": t})
    assert client.get(f"/p/{pid}").status_code == 404


# ---------- JSON API ----------
def api_key(client, pid):
    return re.search(r"X-API-Key: (aik_[\w-]+)", client.get(f"/p/{pid}/captures").text).group(1)


def test_api_ingest_and_report(client):
    pid = new_project(client)
    key = api_key(client, pid)
    events = [json.loads(l) for l in EVENTS.decode().splitlines()]
    anon = TestClient(client.app)
    assert anon.post(f"/api/projects/{pid}/captures", json=events).status_code == 401
    assert anon.post(f"/api/projects/{pid}/captures", json=events, headers={"X-API-Key": "aik_wrong"}).status_code == 401
    r = anon.post(f"/api/projects/{pid}/captures", json={"events": events}, headers={"X-API-Key": key})
    assert r.status_code == 201 and r.json()["endpoints"] > 0
    rep = anon.get(f"/api/projects/{pid}/report", headers={"X-API-Key": key}).json()
    assert rep["risks"] and rep["findings"]
    assert anon.post(f"/api/projects/{pid}/captures", json=[{"x": 1}], headers={"X-API-Key": key}).status_code == 422
    assert anon.post(f"/api/projects/{pid}/captures", content=b"zzz", headers={"X-API-Key": key}).status_code == 422


# ---------- public-hosting protections ----------
def test_healthz_needs_no_login(tmp_path):
    assert make_client(tmp_path).get("/healthz").json() == {"status": "ok"}


def test_registration_limits(tmp_path):
    c = make_client(tmp_path, allow_registration=True, max_users=2)
    assert register(c, "first1").status_code == 303
    c2 = TestClient(c.app, follow_redirects=False)
    assert register(c2, "second").status_code == 303
    c3 = TestClient(c.app, follow_redirects=False)
    assert register(c3, "third1").status_code == 403


def test_signup_rate_limit_per_address(tmp_path):
    c = make_client(tmp_path, allow_registration=True)
    for i in range(5):
        assert register(TestClient(c.app, follow_redirects=False), f"user{i}x").status_code == 303
    assert register(TestClient(c.app, follow_redirects=False), "user9x").status_code == 429


def test_project_cap(tmp_path):
    c = make_client(tmp_path, max_projects=2)
    register(c)
    new_project(c, "a"); new_project(c, "b")
    t = token(c, "/")
    r = c.post("/projects", data={"name": "c", "csrf": t})
    assert r.headers["location"] == "/"
    assert "up to 2 projects" in c.get("/").text


# ---------- landing page and demo ----------
def test_landing_page_for_visitors(tmp_path):
    c = make_client(tmp_path, allow_registration=True)
    register(c)
    v = TestClient(c.app, follow_redirects=False)
    r = v.get("/")
    assert r.status_code == 200 and "Try the demo" in r.text


def test_demo_gives_visitor_a_ready_project(tmp_path):
    c = make_client(tmp_path, allow_registration=True)
    register(c)
    v = TestClient(c.app, follow_redirects=False)
    t = token(v, "/")
    r = v.post("/demo", data={"csrf": t})
    assert r.status_code == 303
    page = v.get(r.headers["location"])
    assert page.status_code == 200 and "RISK SCORE" in page.text and "_debug" in page.text
    pid = r.headers["location"].split("/")[2]
    spec = v.get(f"/p/{pid}/spec").text
    assert "Shadow endpoints (1)" in spec
    assert "New endpoint" in v.get(f"/p/{pid}/drift").text


def test_demo_closed_when_registration_closed(tmp_path):
    c = make_client(tmp_path)
    register(c)
    v = TestClient(c.app, follow_redirects=False)
    assert v.post("/demo", data={"csrf": token(v, "/login")}).status_code == 403


def test_old_guest_accounts_are_removed(tmp_path):
    from webapp import service
    from webapp.db import connect
    c = make_client(tmp_path, allow_registration=True)
    register(c)
    db = connect(c.app.state.settings.db_path)
    uid = service.create_user(db, "guest-old00000", "x", "aik_x")
    db.execute("UPDATE users SET created_at='2020-01-01T00:00:00+00:00' WHERE id=?", (uid,))
    db.commit()
    service.delete_old_guests(db)
    assert service.get_user_by_name(db, "guest-old00000") is None
    assert service.get_user_by_name(db, "alice") is not None
    db.close()


def test_oversized_spec_gives_friendly_message(tmp_path):
    c = make_client(tmp_path, max_spec_mb=1)
    register(c)
    pid = new_project(c)
    t = token(c, f"/p/{pid}/spec")
    r = c.post(f"/p/{pid}/spec", data={"csrf": t}, files={"file": ("big.json", b" " * (2 * 1024 * 1024))})
    assert r.status_code == 303
    assert "larger than 1 MB" in c.get(f"/p/{pid}/spec").text


def test_spec_between_old_and_new_limit_is_accepted(tmp_path):
    c = make_client(tmp_path)
    register(c)
    pid = new_project(c)
    spec = json.loads(SPEC)
    spec["info"]["description"] = "x" * (6 * 1024 * 1024)
    t = token(c, f"/p/{pid}/spec")
    c.post(f"/p/{pid}/spec", data={"csrf": t}, files={"file": ("big.json", json.dumps(spec).encode())})
    assert "Spec saved" in c.get(f"/p/{pid}/spec").text


# ---------- Chrome extension download ----------
def test_extension_zip_is_public_and_complete(tmp_path):
    import io
    import zipfile
    c = make_client(tmp_path)
    r = c.get("/extension.zip")
    assert r.status_code == 200 and r.headers["content-type"] == "application/zip"
    z = zipfile.ZipFile(io.BytesIO(r.content))
    names = set(z.namelist())
    for f in ("manifest.json", "background.js", "popup.html", "popup.js", "lib.js", "icon128.png"):
        assert f"api-inventory-extension/{f}" in names
    manifest = json.loads(z.read("api-inventory-extension/manifest.json"))
    assert manifest["manifest_version"] == 3 and "debugger" in manifest["permissions"]


def test_captures_page_shows_extension_setup_values(client):
    pid = new_project(client)
    html = client.get(f"/p/{pid}/captures").text
    assert "/extension.zip" in html and 'id="x-key"' in html
    assert f'id="x-project" type="text" readonly value="{pid}"' in html
