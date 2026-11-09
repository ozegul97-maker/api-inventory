import json
from dataclasses import asdict

import pytest

from analyzers import analyze
from analyzers import cli as an_cli
from analyzers.exposure import check_exposure
from analyzers.scanner import detect, luhn_ok, mask, walk_strings
from analyzers.unauthenticated import check_unauthenticated
from analyzers.versions import check_versions
from collector.models import RawEvent
from inventory import InventoryBuilder
from specdiff import parse_spec

AUTH = {"authorization": "Bearer t"}


def ev(path, method="GET", status=200, body="", req_headers=None, host="h"):
    rh = {"content-type": "application/json"} if body else {}
    return RawEvent(timestamp="2026-11-06T10:00:00Z", method=method, url=f"http://{host}{path}",
                    status_code=status, request_headers=req_headers or {}, request_body="",
                    response_headers=rh, response_body=body)


def run(events, **kw):
    b = InventoryBuilder()
    return analyze(events, b.build(events), b.assign(events), **kw)


def kinds(res, kind):
    return [f for f in res.findings if f.kind == kind]


# ---------- detectors ----------
def test_luhn():
    assert luhn_ok("4111111111111111") and not luhn_ok("4111111111111112")


def kinds_of(value, field=""):
    return {k for k, _ in detect(value, field)}


def test_card_numbers():
    assert "credit_card" in kinds_of("4111 1111 1111 1111")
    assert "credit_card" in kinds_of("4111-1111-1111-1111")
    assert "credit_card" not in kinds_of("4111111111111112")       # fails Luhn
    assert "credit_card" not in kinds_of("9111111111111111")       # unknown prefix
    assert "credit_card" not in kinds_of("0000000000000000")


def test_email_ssn_jwt_hash_keys():
    assert "email" in kinds_of("contact: ali@example.com please")
    assert "ssn" in kinds_of("123-45-6789")
    assert "jwt" in kinds_of("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.sig_abc")
    assert "password_hash" in kinds_of("$2b$12$" + "a" * 53)
    assert "aws_access_key" in kinds_of("AKIAIOSFODNN7EXAMPLE")
    assert "api_key" in kinds_of("sk_live_" + "a" * 24)
    assert "private_key" in kinds_of("-----BEGIN RSA PRIVATE KEY-----\nabc")


def test_phone_detection_and_false_positives():
    assert "phone" in kinds_of("+923001234567")
    assert "phone" in kinds_of("(555) 123-4567")
    assert "phone" in kinds_of("03001234567", "phone")             # field name makes it likely
    assert "phone" not in kinds_of("03001234567")                  # bare digits: could be any id
    assert "phone" not in kinds_of("192.168.100.200")              # IP address
    assert "phone" not in kinds_of("2026-11-08")                   # date
    assert "phone" not in kinds_of("1234567890")
    assert "phone" not in kinds_of("hello world")


def test_walk_strings_paths():
    got = dict(walk_strings({"users": [{"email": "a"}], "x": {"y": "b"}, "n": 1}))
    assert got == {"users[].email": "a", "x.y": "b"}


def test_masking_never_contains_raw_value():
    for kind, raw in [("credit_card", "4111111111111111"), ("email", "ali@example.com"),
                      ("phone", "+923001234567"), ("ssn", "123-45-6789"),
                      ("jwt", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.sig_abc"),
                      ("aws_access_key", "AKIAIOSFODNN7EXAMPLE")]:
        m = mask(kind, raw)
        assert raw not in m and m != raw
    assert mask("credit_card", "4111111111111111").endswith("1111")


# ---------- scanner through the whole pipeline ----------
def test_sensitive_values_found_and_masked_in_output():
    body = json.dumps({"users": [{"email": "ali@example.com", "phone": "+923001234567",
                                  "card": "4111111111111111"}]})
    res = run([ev("/api/v1/users/export", body=body)])
    got = {f.details["detector"]: f for f in kinds(res, "sensitive_data")}
    assert {"email", "phone", "credit_card"} <= set(got)
    assert got["credit_card"].severity == "critical"
    assert got["email"].severity == "high"                         # medium + anonymous bump
    assert got["email"].details["field"] == "users[].email"
    dump = json.dumps([asdict(f) for f in res.findings])
    for raw in ("ali@example.com", "+923001234567", "4111111111111111"):
        assert raw not in dump


def test_authenticated_endpoint_not_bumped():
    res = run([ev("/me", body='{"email": "ali@example.com"}', req_headers=AUTH)])
    assert kinds(res, "sensitive_data")[0].severity == "medium"


def test_token_from_login_is_info():
    tok = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.sig_abc"
    res = run([ev("/users/v1/login", "POST", body=json.dumps({"auth_token": tok}))])
    assert kinds(res, "sensitive_data")[0].severity == "info"
    assert kinds(res, "sensitive_field_name")[0].severity == "info"


def test_token_elsewhere_is_high():
    tok = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.sig_abc"
    res = run([ev("/profile", body=json.dumps({"session": tok}), req_headers=AUTH)])
    assert kinds(res, "sensitive_data")[0].severity == "high"


def test_credentials_in_url():
    res = run([ev("/data?api_key=abc123&page=2"), ev("/data?api_key=zzz")])
    f = kinds(res, "credentials_in_url")[0]
    assert f.details == {"parameter": "api_key", "count": 2} and f.severity == "high"
    assert "abc123" not in json.dumps(asdict(f))


def test_non_json_and_error_bodies_do_not_crash():
    res = run([ev("/a", body="<html>ali@example.com</html>"), ev("/b", body="{broken")])
    assert not kinds(res, "sensitive_data")


# ---------- unauthenticated ----------
def eps_for(events, templates=None):
    return InventoryBuilder().build(events, templates)


def test_unauthenticated_severities():
    events = [ev("/books", body='{"a": 1}'), ev("/export", "POST", status=200),
              ev("/ping", status=204)]
    f, _ = check_unauthenticated(eps_for(events))
    by = {x.pattern: x for x in f}
    assert by["/books"].severity == "medium"                       # data, no login
    assert by["/export"].severity == "high"                        # write, no login
    assert by["/ping"].severity == "info"                          # utility page


def test_login_and_register_are_info_but_still_listed():
    f, _ = check_unauthenticated(eps_for([ev("/users/v1/login", "POST", body='{"a": 1}'),
                                          ev("/register", "POST")]))
    assert {x.severity for x in f} == {"info"} and len(f) == 2


def test_user_marked_public():
    f, _ = check_unauthenticated(eps_for([ev("/catalog", body='{"a": 1}')]), public_patterns=["/catalog"])
    assert f[0].severity == "info" and "you marked" in f[0].message


def test_mixed_auth_is_bumped():
    f, _ = check_unauthenticated(eps_for([ev("/items", body='{"a": 1}'),
                                          ev("/items", body='{"a": 1}', req_headers=AUTH)]))
    assert f[0].severity == "high" and "optional" in f[0].message


def test_spec_documented_public_is_low():
    ops = parse_spec({"openapi": "3.0.0", "paths": {"/books": {"get": {"responses": {"200": {"description": "x"}}}}}})
    f, _ = check_unauthenticated(eps_for([ev("/books", body='{"a": 1}')]), ops)
    assert f[0].severity == "low" and "spec documents it as public" in f[0].message


def test_note_when_no_credentials_seen_anywhere():
    _, notes = check_unauthenticated(eps_for([ev("/a", body='{"x": 1}')]))
    assert notes and "carried credentials" in notes[0]
    _, notes = check_unauthenticated(eps_for([ev("/a", req_headers=AUTH)]))
    assert not notes


def test_protected_endpoint_not_reported():
    f, _ = check_unauthenticated(eps_for([ev("/me", status=401), ev("/me", req_headers=AUTH)]))
    assert not f


# ---------- field-name exposure ----------
def test_exposure_by_field_name():
    body = '{"users": [{"username": "a", "password": "x", "admin": true}]}'
    f = {x.details["category"]: x for x in check_exposure(eps_for([ev("/users/v1/_debug", body=body)]))}
    assert f["credentials"].severity == "critical"                 # high + anonymous bump
    assert f["internal"].severity == "medium"                      # low + anonymous bump
    assert f["credentials"].details["fields"] == ["users[].password"]


def test_exposure_not_bumped_when_authenticated():
    f = check_exposure(eps_for([ev("/me", body='{"password": "x"}', req_headers=AUTH)]))
    assert f[0].severity == "high"


def test_exposure_ignores_error_responses_and_harmless_names():
    assert not check_exposure(eps_for([ev("/a", status=401, body='{"password": "x"}')]))
    assert not check_exposure(eps_for([ev("/a", body='{"username": "a", "title": "b"}')]))


# ---------- versions ----------
def test_old_version_flagged_when_newer_exists():
    f, _ = check_versions(eps_for([ev("/api/v1/users", body='{"a": 1}'), ev("/api/v2/users", body='{"a": 1}')]))
    assert len(f) == 1 and f[0].pattern == "/api/v1/users"
    assert f[0].details["has_newer_equivalent"] and f[0].severity == "high"     # anonymous 2xx


def test_old_version_with_credentials_is_medium():
    f, _ = check_versions(eps_for([ev("/v1/a", req_headers=AUTH), ev("/v2/a", req_headers=AUTH)]))
    assert f[0].severity == "medium"


def test_old_version_without_equivalent_is_low():
    f, _ = check_versions(eps_for([ev("/v1/old", req_headers=AUTH), ev("/v2/new", req_headers=AUTH)]))
    assert [x.severity for x in f] == ["low"] and not f[0].details["has_newer_equivalent"]


def test_old_version_not_flagged_if_it_fails():
    f, _ = check_versions(eps_for([ev("/v1/a", status=404), ev("/v2/a")]))
    assert not f


def test_single_version_gives_note_not_finding():
    f, notes = check_versions(eps_for([ev("/books/v1"), ev("/users/v1")]))
    assert not f and "only one API version" in notes[0]


# ---------- orchestration and CLI ----------
def test_ignore_skips_endpoints_everywhere():
    res = run([ev("/openapi.json", body='{"a": "ali@example.com"}')], ignore=["/openapi.json"])
    assert not res.findings


def test_findings_sorted_by_severity():
    res = run([ev("/x", body='{"card": "4111111111111111"}'), ev("/y")])
    order = ["info", "low", "medium", "high", "critical"]
    sev = [order.index(f.severity) for f in res.findings]
    assert sev == sorted(sev, reverse=True)


def test_cli_end_to_end(tmp_path, capsys):
    j = tmp_path / "t.jsonl"
    j.write_text("\n".join(e.to_json() for e in [
        ev("/users/export", body='{"email": "ali@example.com"}'), ev("/v1/a"), ev("/v2/a")]))
    out = tmp_path / "f.json"
    assert an_cli.main([str(j), "-o", str(out)]) == 0
    text = capsys.readouterr().out
    assert "UNAUTHENTICATED ENDPOINTS" in text and "SENSITIVE DATA" in text and "OUTDATED API VERSIONS" in text
    saved = json.loads(out.read_text())
    assert saved["findings"] and "ali@example.com" not in out.read_text()


def test_cli_bad_spec(tmp_path, capsys):
    j, s = tmp_path / "t.jsonl", tmp_path / "s.json"
    j.write_text(ev("/a").to_json())
    s.write_text("<html>")
    assert an_cli.main([str(j), "--spec", str(s)]) == 1
