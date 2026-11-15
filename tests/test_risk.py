import json

import pytest

from collector.models import RawEvent
from drift import make_snapshot
from engine import run_scan
from inventory import InventoryBuilder
from risk import level_for, score_endpoints
from risk import cli as risk_cli
from risk.score import FLOOR, SEVERITY_POINTS
from specdiff.models import Finding

AUTH = {"authorization": "Bearer t"}


def ev(path, method="GET", status=200, body="", req_body="", req_headers=None, host="h"):
    rh = {"content-type": "application/json"} if body else {}
    rq = dict(req_headers or {})
    if req_body:
        rq["content-type"] = "application/json"
    return RawEvent(timestamp="2026-11-06T10:00:00Z", method=method, url=f"http://{host}{path}",
                    status_code=status, request_headers=rq, request_body=req_body,
                    response_headers=rh, response_body=body)


def finding(sev, kind="undocumented_endpoint", method="GET", pattern="/a", host="h"):
    return Finding(kind, sev, method, pattern, f"{kind} {sev}", {}, host)


def score(findings, events=None):
    e = InventoryBuilder().build(events or [ev("/a")])
    return score_endpoints(e, findings)[0]


# ---------- scoring rules ----------
def test_no_findings_scores_zero():
    r = score([])
    assert r.score == 0 and r.level == "none" and r.reasons == []


def test_info_findings_do_not_score():
    assert score([finding("info")]).score == 0


@pytest.mark.parametrize("sev,expected", [("low", 6), ("medium", 18), ("high", 30), ("critical", 40)])
def test_single_finding_points_with_floor(sev, expected):
    r = score([finding(sev)])
    assert r.score == max(expected, FLOOR[sev])


def test_floor_applies_to_worst_finding():
    r = score([finding("critical")])
    assert r.score == 60 and r.level == "high"
    assert any(x["kind"] == "minimum_for_worst_finding" for x in r.reasons)


def test_diminishing_returns():
    many_low = score([finding("low", kind=f"k{i}") for i in range(10)])
    one_high = score([finding("high")])
    assert many_low.score < one_high.score


def test_combined_areas_bonus():
    same_area = score([finding("medium", "unauthenticated_endpoint"), finding("medium", "auth_mismatch")])
    mixed = score([finding("medium", "unauthenticated_endpoint"), finding("medium", "sensitive_data")])
    assert mixed.score == same_area.score + 10
    assert any(x["kind"] == "combined_risks" for x in mixed.reasons)


def test_write_bonus_only_when_there_is_risk():
    assert score([], [ev("/a", "POST")]).score == 0
    plain = score([finding("medium", method="GET")], [ev("/a", "GET")])
    write = score([finding("medium", method="POST")], [ev("/a", "POST")])
    assert write.score == plain.score + 5


def test_high_traffic_bonus():
    busy = score([finding("medium")], [ev("/a")] * 25)
    quiet = score([finding("medium")], [ev("/a")] * 3)
    assert busy.score == quiet.score + 5


def test_score_capped_at_100():
    fs = [finding("critical", kind=k) for k in
          ("unauthenticated_endpoint", "sensitive_data", "undocumented_endpoint", "auth_mismatch")]
    assert score(fs, [ev("/a", "POST")] * 30).score <= 100


def test_reasons_add_up_to_score():
    r = score([finding("high", "sensitive_data"), finding("medium", "unauthenticated_endpoint")])
    assert abs(sum(x["points"] for x in r.reasons) - r.score) <= 1


def test_levels():
    assert [level_for(s) for s in (0, 1, 24, 25, 49, 50, 69, 70, 100)] == \
        ["none", "low", "low", "medium", "medium", "high", "high", "critical", "critical"]


def test_ranking_orders_by_score_and_matches_by_shape():
    e = InventoryBuilder().build([ev("/safe"), ev("/users/1"), ev("/users/2")])
    fs = [finding("critical", "sensitive_data", pattern="/users/{id}"),
          finding("low", pattern="/safe")]
    ranked = score_endpoints(e, fs)
    assert [r.pattern for r in ranked] == ["/users/{id}", "/safe"]
    fs2 = [Finding("sensitive_data", "critical", "GET", "/users/{username}", "x", {}, "h")]
    assert score_endpoints(e, fs2)[0].score > 0                   # {id} vs {username}: same shape


def test_findings_of_other_hosts_not_mixed():
    e = InventoryBuilder().build([ev("/a", host="h1"), ev("/a", host="h2")])
    ranked = score_endpoints(e, [finding("high", host="h1")])
    assert {r.host: r.score > 0 for r in ranked} == {"h1": True, "h2": False}


# ---------- pipeline ----------
SPEC = {"openapi": "3.0.0", "paths": {
    "/users": {"get": {"security": [{"b": []}], "responses": {"200": {"description": "ok"}}}},
    "/never": {"get": {"responses": {"200": {"description": "ok"}}}}}}


def events():
    return [
        ev("/debug", body='{"users": [{"password": "x", "email": "ali@example.com"}]}'),
        ev("/users", body='{"a": 1}'),                      # spec says protected, got in anonymously
        ev("/users", req_headers=AUTH, body='{"a": 1}'),
        ev("/login", "POST", body='{"auth_token": "t"}'),
    ]


def test_run_scan_without_spec():
    res = run_scan(events())
    assert res.events == 4 and res.risks[0].pattern == "/debug" and res.risks[0].level in ("high", "critical")
    assert not res.spec_results


def test_run_scan_with_spec_and_baseline(tmp_path):
    spec = tmp_path / "spec.json"
    spec.write_text(json.dumps(SPEC))
    base = make_snapshot(InventoryBuilder().build([ev("/users", req_headers=AUTH, body='{"a": 1}')]))
    res = run_scan(events(), spec=str(spec), baseline=base, ignore=["/login"])
    kinds = {f.kind for f in res.findings}
    assert {"undocumented_endpoint", "auth_mismatch", "drift_new_endpoint", "sensitive_data"} <= kinds
    assert res.spec_results and "/login" not in {r.pattern for r in res.risks}
    sev = [f.severity for f in res.findings]
    order = ["info", "low", "medium", "high", "critical"]
    assert [order.index(s) for s in sev] == sorted((order.index(s) for s in sev), reverse=True)


def test_run_scan_empty():
    res = run_scan([])
    assert res.endpoints == [] and res.risks == [] and res.findings == []


# ---------- CLI ----------
def test_cli_end_to_end(tmp_path, capsys):
    j = tmp_path / "t.jsonl"
    j.write_text("\n".join(e.to_json() for e in events()))
    out = tmp_path / "report.json"
    assert risk_cli.main([str(j), "-o", str(out), "--top", "2"]) == 0
    text = capsys.readouterr().out
    assert "RANK" in text and "WHY" in text and "/debug" in text
    report = json.loads(out.read_text())
    assert report["risks"][0]["pattern"] == "/debug" and report["risks"][0]["reasons"]
    assert "ali@example.com" not in out.read_text()


def test_cli_bad_inputs(tmp_path, capsys):
    j = tmp_path / "t.jsonl"
    j.write_text(ev("/a").to_json())
    assert risk_cli.main([str(j), "--baseline", "nope.json"]) == 1
    bad = tmp_path / "s.json"
    bad.write_text("<html>")
    assert risk_cli.main([str(j), "--spec", str(bad)]) == 1
