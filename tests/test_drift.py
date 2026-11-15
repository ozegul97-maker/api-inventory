import json

import pytest

from collector.models import RawEvent
from drift import (SnapshotError, diff_snapshots, endpoints_from_snapshot, load_snapshot,
                   make_snapshot, save_snapshot)
from drift import cli as drift_cli
from inventory import InventoryBuilder

AUTH = {"authorization": "Bearer t"}


def ev(path, method="GET", status=200, body="", req_body="", req_headers=None, host="h"):
    rh = {"content-type": "application/json"} if body else {}
    rq = dict(req_headers or {})
    if req_body:
        rq["content-type"] = "application/json"
    return RawEvent(timestamp="2026-11-06T10:00:00Z", method=method, url=f"http://{host}{path}",
                    status_code=status, request_headers=rq, request_body=req_body,
                    response_headers=rh, response_body=body)


def eps(events):
    return InventoryBuilder().build(events)


def drift(old, new, **kw):
    return diff_snapshots(eps(old), eps(new), **kw)


def one(findings, kind):
    got = [f for f in findings if f.kind == kind]
    assert got, f"no {kind} in {[f.kind for f in findings]}"
    return got[0]


def test_identical_captures_have_no_drift():
    e = [ev("/users", body='{"a": 1}', req_headers=AUTH)]
    assert drift(e, e) == []


def test_new_protected_endpoint_is_medium():
    f = drift([ev("/a", req_headers=AUTH)], [ev("/a", req_headers=AUTH), ev("/b", req_headers=AUTH)])
    x = one(f, "drift_new_endpoint")
    assert x.pattern == "/b" and x.severity == "medium"


def test_new_endpoint_open_to_anonymous_is_high():
    f = drift([ev("/a")], [ev("/a"), ev("/b")])
    assert one(f, "drift_new_endpoint").severity == "high"


def test_new_write_endpoint_open_to_anonymous_is_critical():
    f = drift([ev("/a")], [ev("/a"), ev("/x", "POST")])
    assert one(f, "drift_new_endpoint").severity == "critical"        # high + anonymous bump


def test_new_method_on_existing_path():
    f = drift([ev("/users/1", req_headers=AUTH), ev("/users/2", req_headers=AUTH)],
              [ev("/users/1", req_headers=AUTH), ev("/users/2", req_headers=AUTH),
               ev("/users/3", "DELETE", req_headers=AUTH)])
    x = one(f, "drift_new_method")
    assert x.method == "DELETE" and x.severity == "high"
    assert not [y for y in f if y.kind == "drift_new_endpoint"]


def test_renamed_variable_is_not_drift():
    old = eps([ev("/users/1"), ev("/users/2")])
    new = eps([ev("/users/1"), ev("/users/2")])
    new[0].pattern = "/users/{username}"
    assert diff_snapshots(old, new) == []


def test_new_query_param_and_status():
    f = drift([ev("/s?q=1")], [ev("/s?q=1&debug=true"), ev("/s?q=2", status=500)])
    assert one(f, "drift_new_query_param").details["params"] == ["debug"]
    st = one(f, "drift_new_status")
    assert st.details["status"] == "500" and st.severity == "medium"


def test_new_request_field_mass_assignment():
    old = [ev("/register", "POST", req_body='{"username": "a", "password": "b"}')]
    new = [ev("/register", "POST", req_body='{"username": "a", "password": "b", "admin": true}')]
    x = one(drift(old, new), "drift_new_request_field")
    assert x.details["fields"] == ["admin"] and x.severity == "high"


def test_new_harmless_request_field_is_medium():
    old = [ev("/p", "POST", req_body='{"a": 1}')]
    new = [ev("/p", "POST", req_body='{"a": 1, "nickname": "x"}')]
    assert one(drift(old, new), "drift_new_request_field").severity == "medium"


def test_new_response_field_sensitive_is_high():
    old = [ev("/u", body='{"username": "a"}')]
    new = [ev("/u", body='{"username": "a", "password_hash": "x"}')]
    x = one(drift(old, new), "drift_new_response_field")
    assert x.severity == "high" and x.details["fields"] == ["password_hash"]


def test_new_field_in_error_body_is_low():
    old = [ev("/u", status=400, body='{"msg": "x"}')]
    new = [ev("/u", status=400, body='{"msg": "x", "trace": "y"}')]
    assert one(drift(old, new), "drift_new_response_field").severity == "low"


def test_type_change():
    old = [ev("/u", body='{"id": 1}')]
    new = [ev("/u", body='{"id": "abc"}')]
    assert "id: integer -> string" in one(drift(old, new), "drift_type_change").details["changes"][0]


def test_auth_removed():
    old = [ev("/me", status=401), ev("/me", req_headers=AUTH)]
    new = [ev("/me", req_headers=AUTH), ev("/me", status=200, body='{"a": 1}')]
    assert one(drift(old, new), "drift_auth_removed").severity == "high"
    old = [ev("/x", "DELETE", status=401)]
    new = [ev("/x", "DELETE", status=200)]
    assert one(drift(old, new), "drift_auth_removed").severity == "critical"


def test_auth_added_is_info():
    old = [ev("/me", body='{"a": 1}')]
    new = [ev("/me", status=401)]
    assert one(drift(old, new), "drift_auth_added").severity == "info"


def test_new_auth_scheme():
    old = [ev("/me", req_headers=AUTH)]
    new = [ev("/me", req_headers=AUTH), ev("/me", req_headers={"x-api-key": "k"})]
    assert one(drift(old, new), "drift_auth_scheme").details["schemes"] == ["api-key-header"]


def test_removed_endpoint_is_info():
    f = drift([ev("/a"), ev("/b")], [ev("/a")])
    x = one(f, "drift_removed_endpoint")
    assert x.pattern == "/b" and x.severity == "info"


def test_ignore():
    assert drift([ev("/a")], [ev("/a"), ev("/b")], ignore=["/b"]) == []


def test_findings_sorted_worst_first():
    f = drift([ev("/a"), ev("/b")], [ev("/a"), ev("/x", "POST")])
    order = ["info", "low", "medium", "high", "critical"]
    s = [order.index(x.severity) for x in f]
    assert s == sorted(s, reverse=True)


# ---------- snapshot files ----------
def test_snapshot_roundtrip(tmp_path):
    original = eps([ev("/users/1", body='{"a": 1}'), ev("/users/2", body='{"a": 1}')])
    p = tmp_path / "s" / "snap.json"
    save_snapshot(p, make_snapshot(original, "baseline"))
    snap = load_snapshot(p)
    assert snap["label"] == "baseline" and snap["taken_at"]
    assert endpoints_from_snapshot(snap) == original


def test_snapshot_contains_no_values(tmp_path):
    e = eps([ev("/login", "POST", body='{"token": "SecretTokenValue"}', req_body='{"password": "hunter2"}',
                req_headers={"authorization": "Bearer topsecret"})])
    p = tmp_path / "snap.json"
    save_snapshot(p, make_snapshot(e))
    text = p.read_text()
    for v in ("SecretTokenValue", "hunter2", "topsecret"):
        assert v not in text


@pytest.mark.parametrize("content", ["", "{broken", '{"hello": 1}', '{"format": "other", "endpoints": []}'])
def test_bad_snapshot_files(tmp_path, content):
    p = tmp_path / "x.json"
    p.write_text(content)
    with pytest.raises(SnapshotError):
        load_snapshot(p)


def test_missing_snapshot():
    with pytest.raises(SnapshotError):
        load_snapshot("does_not_exist.json")


# ---------- CLI ----------
def test_cli_snapshot_then_compare(tmp_path, capsys):
    old, new = tmp_path / "old.jsonl", tmp_path / "new.jsonl"
    old.write_text("\n".join(e.to_json() for e in [ev("/a", req_headers=AUTH)]))
    new.write_text("\n".join(e.to_json() for e in [ev("/a", req_headers=AUTH),
                                                   ev("/a", "DELETE", req_headers=AUTH)]))
    snap = tmp_path / "base.json"
    assert drift_cli.main(["snapshot", str(old), "-o", str(snap), "--label", "day1"]) == 0
    out_json = tmp_path / "d.json"
    assert drift_cli.main(["compare", str(snap), str(new), "-o", str(out_json)]) == 0
    text = capsys.readouterr().out
    assert "NEW HTTP METHODS" in text and "DELETE" in text
    assert json.loads(out_json.read_text())[0]["kind"] == "drift_new_method"


def test_cli_compare_errors(tmp_path, capsys):
    assert drift_cli.main(["compare", "nope.json", "nope2.json"]) == 1
