import json
from dataclasses import asdict

from collector.models import RawEvent
from inventory import InventoryBuilder
from inventory.auth import detect_auth
from inventory.schema import add_body, flatten, parse_body


def ev(path, method="GET", status=200, body="", req_body="", req_headers=None,
       res_headers=None, host="localhost:5000", ts="2026-11-06T10:00:00Z"):
    rh = {"content-type": "application/json"} if res_headers is None else res_headers
    return RawEvent(timestamp=ts, method=method, url=f"http://{host}{path}", status_code=status,
                    request_headers=req_headers or {}, request_body=req_body,
                    response_headers=rh, response_body=body)


def build(events, **kw):
    return {(e.method, e.pattern): e for e in InventoryBuilder(**kw).build(events)}


# ---------- grouping ----------
def test_grouping_and_counts():
    inv = build([ev("/users/1"), ev("/users/2"), ev("/users/3"), ev("/books")])
    assert inv[("GET", "/users/{id}")].call_count == 3
    assert inv[("GET", "/users/{id}")].distinct_paths == 3
    assert inv[("GET", "/books")].call_count == 1


def test_separate_hosts_not_mixed():
    eps = InventoryBuilder().build([ev("/a", host="h1"), ev("/a", host="h2")])
    assert {e.host for e in eps} == {"h1", "h2"} and len(eps) == 2


def test_version_and_path_params():
    e = build([ev("/api/v2/users/1"), ev("/api/v2/users/2")])[("GET", "/api/v2/users/{id}")]
    assert e.version == "v2" and e.path_params == ["id"]


def test_status_codes_and_timestamps():
    inv = build([ev("/x", status=200, ts="2026-11-06T10:00:00Z"),
                 ev("/x", status=401, ts="2026-11-06T09:00:00Z"),
                 ev("/x", status=200, ts="2026-11-06T11:00:00Z")])
    e = inv[("GET", "/x")]
    assert e.status_codes == {"200": 2, "401": 1}
    assert e.first_seen.startswith("2026-11-06T09") and e.last_seen.startswith("2026-11-06T11")


# ---------- auth ----------
def test_detect_auth_variants():
    assert detect_auth({"authorization": "Bearer abc"}, []) == ["bearer"]
    assert detect_auth({"authorization": "Basic abc"}, []) == ["basic"]
    assert detect_auth({"x-api-key": "k"}, []) == ["api-key-header"]
    assert detect_auth({"cookie": "language=en; token=abc"}, []) == ["cookie"]
    assert detect_auth({"cookie": "language=en; welcome=1"}, []) == []
    assert detect_auth({}, ["api_key"]) == ["api-key-query"]
    assert detect_auth({}, ["page"]) == []


def test_auth_counts_and_anonymous_success():
    inv = build([
        ev("/me", req_headers={"authorization": "Bearer t"}),
        ev("/me", status=401),
        ev("/export", status=200),                  # anonymous AND successful
    ])
    me = inv[("GET", "/me")]
    assert me.auth["authenticated"] == 1 and me.auth["anonymous"] == 1
    assert me.auth["anonymous_success"] == 0
    assert me.auth["schemes"] == {"bearer": 1}
    assert inv[("GET", "/export")].auth["anonymous_success"] == 1


# ---------- parameters ----------
def test_query_params_with_types():
    inv = build([ev("/search?q=abc&page=2"), ev("/search?q=x&page=3&debug=true")])
    q = inv[("GET", "/search")].query_params
    assert q["q"] == {"count": 2, "types": {"string": 2}}
    assert q["page"]["types"] == {"integer": 2}
    assert q["debug"] == {"count": 1, "types": {"boolean": 1}}


# ---------- schema ----------
def test_flatten_nested_and_arrays():
    f = flatten({"user": {"id": 1, "tags": ["a", "b"]}, "ok": True})
    assert f["user"] == {"object"} and f["user.id"] == {"integer"}
    assert f["user.tags"] == {"array"} and f["user.tags[]"] == {"string"}
    assert f["ok"] == {"boolean"}


def test_flatten_root_array():
    assert "[].id" in flatten([{"id": 1}, {"id": 2}])


def test_optional_fields_have_lower_seen_ratio():
    inv = build([
        ev("/u/1", body='{"id": 1, "email": "a@b.com"}'),
        ev("/u/2", body='{"id": 2}'),
    ])
    r = inv[("GET", "/u/{id}")].responses["200"]
    assert r["bodies"] == 2
    assert r["fields"]["id"]["seen"] == 2 and r["fields"]["email"]["seen"] == 1


def test_mixed_types_recorded():
    s = {"bodies": 0, "fields": {}}
    add_body(s, '{"v": 1}', "application/json")
    add_body(s, '{"v": "x"}', "application/json")
    assert s["fields"]["v"]["types"] == {"integer": 1, "string": 1}


def test_request_body_json_and_form():
    inv = build([
        ev("/login", "POST", req_body='{"username": "a", "password": "b"}',
           req_headers={"content-type": "application/json"}),
        ev("/form", "POST", req_body="a=1&b=2",
           req_headers={"content-type": "application/x-www-form-urlencoded"}),
    ])
    assert set(inv[("POST", "/login")].request_body["fields"]) == {"username", "password"}
    assert set(inv[("POST", "/form")].request_body["fields"]) == {"a", "b"}


def test_non_json_and_broken_json_ignored():
    assert parse_body("<html>", "text/html") is None
    assert parse_body('{"a": ', "application/json") is None
    assert parse_body("", "application/json") is None


# ---------- privacy ----------
def test_no_values_stored_in_inventory():
    secret = "SuperSecret123"
    inv = InventoryBuilder().build([
        ev("/login", "POST", body='{"auth_token": "eyJ.hidden.token"}',
           req_body=json.dumps({"password": secret}),
           req_headers={"content-type": "application/json", "authorization": "Bearer topsecrettoken"}),
        ev("/search?q=secretquery"),
    ])
    dump = json.dumps([asdict(e) for e in inv])
    for value in (secret, "eyJ.hidden.token", "topsecrettoken", "secretquery"):
        assert value not in dump


def test_empty_response_bodies_do_not_break():
    inv = build([ev("/x", status=204, body="", res_headers={})])
    assert inv[("GET", "/x")].responses["204"]["bodies"] == 0
