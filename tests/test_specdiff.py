import json

import pytest

from collector.models import RawEvent
from inventory import InventoryBuilder
from normalizer import TemplateMatcher
from specdiff import SpecError, diff_inventory, load_spec, parse_spec, spec_templates
from specdiff import cli as diff_cli


def jbody(props, **extra):
    return {"description": "ok", "content": {"application/json": {"schema": {
        "type": "object", "properties": props, **extra}}}}


S = {"type": "string"}
SPEC = {
    "openapi": "3.0.1", "info": {"title": "t", "version": "1"}, "servers": [{"url": "/"}],
    "security": [],
    "components": {
        "securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}},
        "schemas": {"User": {"type": "object", "properties": {"username": S, "email": S}}},
    },
    "paths": {
        "/users/v1": {"get": {"responses": {"200": {"description": "ok", "content": {"application/json": {
            "schema": {"type": "object", "properties": {"users": {"type": "array",
                       "items": {"$ref": "#/components/schemas/User"}}}}}}}}}},
        "/users/v1/login": {"post": {
            "requestBody": {"content": {"application/json": {"schema": {
                "type": "object", "properties": {"username": S, "password": S}}}}},
            "responses": {"200": jbody({"auth_token": S, "status": S}), "400": jbody({"status": S})}}},
        "/users/v1/{username}": {
            "parameters": [{"name": "username", "in": "path", "required": True, "schema": S}],
            "get": {"security": [{"bearerAuth": []}], "responses": {
                "200": {"description": "ok", "content": {"application/json": {
                    "schema": {"$ref": "#/components/schemas/User"}}}}, "404": {"description": "nf"}}},
            "delete": {"security": [{"bearerAuth": []}], "responses": {"200": {"description": "ok"}}}},
        "/books/v1/{book_title}": {"get": {"security": [{"bearerAuth": []}],
                                           "responses": {"200": jbody({"book_title": S})}}},
        "/old": {"get": {"deprecated": True, "responses": {"200": {"description": "ok"}}}},
        "/never": {"get": {"responses": {"200": {"description": "ok"}}}},
        "/meta": {"get": {"responses": {"200": {"description": "ok", "content": {"application/json": {
            "schema": {"type": "object", "properties": {"extra": {"type": "object"}}}}}}}}},
    },
}
OPS = parse_spec(SPEC)
OPS_BY = {(o.method, o.path): o for o in OPS}
AUTH = {"authorization": "Bearer t"}


def ev(path, method="GET", status=200, body="", req_body="", req_headers=None, host="h"):
    rh = {"content-type": "application/json"} if body else {}
    return RawEvent(timestamp="2026-11-06T10:00:00Z", method=method, url=f"http://{host}{path}",
                    status_code=status, request_headers=req_headers or {}, request_body=req_body,
                    response_headers=rh, response_body=body)


def run(events, ignore=()):
    eps = InventoryBuilder().build(events, templates=spec_templates(OPS))
    return diff_inventory(eps, OPS, "h", ignore)


def kinds(res):
    return {(f.kind, f.method, f.pattern) for f in res.findings}


# ---------- parsing ----------
def test_operations_found():
    assert {("GET", "/users/v1"), ("POST", "/users/v1/login"), ("GET", "/users/v1/{username}"),
            ("DELETE", "/users/v1/{username}")} <= set(OPS_BY)


def test_security_and_deprecated_flags():
    assert OPS_BY[("GET", "/users/v1/{username}")].secured
    assert OPS_BY[("GET", "/users/v1/{username}")].security_schemes == ["bearerAuth"]
    assert not OPS_BY[("GET", "/users/v1")].secured
    assert OPS_BY[("GET", "/old")].deprecated


def test_fields_and_refs_resolved():
    assert "users[].email" in OPS_BY[("GET", "/users/v1")].responses["200"].types
    assert set(OPS_BY[("POST", "/users/v1/login")].request.types) == {"username", "password"}
    assert OPS_BY[("GET", "/users/v1/{username}")].parameters["path"] == {"username": True}


def test_optional_security_is_not_secured():
    doc = {"openapi": "3.0.0", "paths": {"/a": {"get": {"security": [{}, {"k": []}], "responses": {}}}}}
    assert not parse_spec(doc)[0].secured


def test_global_security_inherited():
    doc = {"openapi": "3.0.0", "security": [{"k": []}], "paths": {"/a": {"get": {"responses": {}}}}}
    assert parse_spec(doc)[0].secured


def test_base_path_from_servers():
    doc = {"openapi": "3.0.0", "servers": [{"url": "https://x.com/api/v1"}],
           "paths": {"/users": {"get": {"responses": {}}}}}
    assert parse_spec(doc)[0].path == "/api/v1/users"


def test_swagger2_support():
    doc = {"swagger": "2.0", "basePath": "/v1",
           "paths": {"/pets": {"get": {"responses": {"200": {"description": "ok", "schema": {
               "type": "array", "items": {"$ref": "#/definitions/Pet"}}}}}}},
           "definitions": {"Pet": {"type": "object", "properties": {"name": S}}}}
    op = parse_spec(doc)[0]
    assert op.path == "/v1/pets" and "[].name" in op.responses["200"].types


def test_allof_merged_and_recursive_refs_terminate():
    doc = {"openapi": "3.0.0", "paths": {"/a": {"get": {"responses": {"200": {"description": "x",
           "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Node"}}}}}}}},
           "components": {"schemas": {
               "Node": {"allOf": [{"$ref": "#/components/schemas/Base"}, {"type": "object",
                        "properties": {"child": {"$ref": "#/components/schemas/Node"}}}]},
               "Base": {"type": "object", "properties": {"id": {"type": "integer"}}}}}}
    types = parse_spec(doc)[0].responses["200"].types
    assert "id" in types and "child" in types and "child.child.id" in types


@pytest.mark.parametrize("content,msg", [
    ("<html>nope</html>", "web page"), ("{broken", "valid JSON"),
    ('{"hello": 1}', "Not an OpenAPI"), ("", "valid JSON")])
def test_load_spec_errors(tmp_path, content, msg):
    p = tmp_path / "s.json"
    p.write_text(content)
    with pytest.raises(SpecError, match=msg):
        load_spec(p)


def test_load_spec_missing_file(tmp_path):
    with pytest.raises(SpecError):
        load_spec(tmp_path / "nope.json")


# ---------- template matching ----------
def test_matcher_prefers_literal_over_variable():
    m = TemplateMatcher(["/users/v1/{username}", "/users/v1/_debug"])
    assert m.match("/users/v1/_debug") == "/users/v1/_debug"
    assert m.match("/users/v1/name1") == "/users/v1/{username}"


def test_matcher_length_trailing_slash_and_partial():
    m = TemplateMatcher(["/users/{id}", "/files/{name}.json"])
    assert m.match("/users/5/") == "/users/{id}"
    assert m.match("/users/5/extra") is None
    assert m.match("/files/a.json") == "/files/{name}.json"
    assert m.match("/files/a.xml") is None
    assert m.match("/other") is None


def test_single_sample_now_recognised_via_spec():
    eps = InventoryBuilder().build([ev("/books/v1/bookTitle77", status=401)], templates=spec_templates(OPS))
    assert eps[0].pattern == "/books/v1/{book_title}"


# ---------- diff ----------
def test_shadow_endpoint_and_severity():
    res = run([ev("/export", body='{"a": 1}'), ev("/export2", status=401)])
    got = {(f.pattern): f for f in res.by_kind("undocumented_endpoint")}
    assert got["/export"].severity == "high"        # anonymous 2xx
    assert got["/export2"].severity == "medium"     # 401 proves it exists, but protected


def test_404_only_is_not_a_shadow_api():
    res = run([ev("/probe", status=404)])
    assert not res.by_kind("undocumented_endpoint") and len(res.ignored_not_found) == 1


def test_undocumented_method_on_documented_path():
    res = run([ev("/users/v1/name1", "PUT", 200, req_headers=AUTH)])
    f = res.by_kind("undocumented_method")[0]
    assert f.method == "PUT" and f.severity == "high"
    assert f.details["documented_methods"] == ["DELETE", "GET"]


def test_anonymous_undocumented_write_is_critical():
    res = run([ev("/users/v1/name1", "PATCH")])
    assert res.by_kind("undocumented_method")[0].severity == "critical"


def test_not_observed_listed():
    res = run([ev("/users/v1")])
    missing = {f.pattern for f in res.by_kind("not_observed")}
    assert {"/never", "/old", "/books/v1/{book_title}"} <= missing


def test_matched_and_clean():
    res = run([ev("/users/v1", body='{"users": [{"username": "a", "email": "b"}]}')])
    assert {"method": "GET", "pattern": "/users/v1", "spec_path": "/users/v1"} in res.matched
    assert not [f for f in res.findings if f.kind != "not_observed"]


def test_auth_mismatch():
    res = run([ev("/users/v1/name1", body='{"username": "a"}')])
    assert res.by_kind("auth_mismatch")[0].severity == "high"
    res = run([ev("/users/v1/name1", body='{"username": "a"}', req_headers=AUTH)])
    assert not res.by_kind("auth_mismatch")


def test_auth_mismatch_write_is_critical():
    assert run([ev("/users/v1/name1", "DELETE")]).by_kind("auth_mismatch")[0].severity == "critical"


def test_excessive_response_data_with_sensitive_field():
    res = run([ev("/users/v1", body='{"users": [{"username": "a", "email": "b", "password": "x"}]}')])
    f = res.by_kind("undocumented_response_field")[0]
    assert f.details["fields"] == ["users[].password"] and f.severity == "high"


def test_mass_assignment_hint():
    res = run([ev("/users/v1/login", "POST", req_body='{"username": "a", "password": "b", "admin": true}',
                  req_headers={"content-type": "application/json"}, body='{"auth_token": "t", "status": "ok"}')])
    f = res.by_kind("undocumented_request_field")[0]
    assert f.details["fields"] == ["admin"] and f.severity == "high"


def test_undocumented_query_param_and_status():
    res = run([ev("/users/v1?debug=1"), ev("/users/v1/login", "POST", status=500)])
    assert res.by_kind("undocumented_query_param")[0].details["params"] == ["debug"]
    st = res.by_kind("undocumented_status")[0]
    assert st.details["status"] == "500" and st.severity == "medium"


def test_documented_status_variants_not_flagged():
    doc = {"openapi": "3.0.0", "paths": {"/a": {"get": {"responses": {"2XX": {"description": "x"},
           "default": {"description": "y"}}}}}}
    ops = parse_spec(doc)
    eps = InventoryBuilder().build([ev("/a", status=201), ev("/a", status=418)], templates=spec_templates(ops))
    assert not diff_inventory(eps, ops, "h").by_kind("undocumented_status")


def test_type_mismatch():
    res = run([ev("/users/v1/login", "POST", body='{"auth_token": 5, "status": "ok"}')])
    assert "auth_token: traffic=integer, spec=string" in res.by_kind("type_mismatch")[0].details["conflicts"][0]


def test_free_form_object_fields_not_flagged():
    res = run([ev("/meta", body='{"extra": {"anything": 1, "goes": 2}}')])
    assert not res.by_kind("undocumented_response_field")


def test_deprecated_in_use():
    assert run([ev("/old")]).by_kind("deprecated_in_use")[0].severity == "medium"


def test_ignore_patterns():
    res = run([ev("/openapi.json", body='{"a": 1}'), ev("/never")], ignore=["/openapi.json", "/never"])
    assert not res.by_kind("undocumented_endpoint")
    assert "/never" not in {f.pattern for f in res.by_kind("not_observed")}


def test_param_name_differences_still_match():
    """Learned pattern {user} must match spec {username} by shape."""
    doc = {"openapi": "3.0.0", "paths": {"/users/{username}": {"get": {"responses": {"200": {"description": "x"}}}}}}
    ops = parse_spec(doc)
    eps = InventoryBuilder().build([ev("/users/a1"), ev("/users/b2")])          # no templates: learned
    assert eps[0].pattern == "/users/{user}"
    assert len(diff_inventory(eps, ops, "h").matched) == 1


# ---------- end to end ----------
def test_cli_end_to_end(tmp_path, capsys):
    j, s = tmp_path / "t.jsonl", tmp_path / "spec.json"
    j.write_text("\n".join(e.to_json() for e in [
        ev("/users/v1/name1", body='{"username": "a"}'), ev("/export", body='{"a": 1}')]))
    s.write_text(json.dumps(SPEC))
    assert diff_cli.main([str(j), str(s), "-o", str(tmp_path / "out.json")]) == 0
    out = capsys.readouterr().out
    assert "SHADOW APIs" in out and "/export" in out and "AUTH MISMATCH" in out
    assert json.loads((tmp_path / "out.json").read_text())[0]["findings"]


def test_cli_bad_spec_returns_error(tmp_path, capsys):
    j, s = tmp_path / "t.jsonl", tmp_path / "spec.json"
    j.write_text(ev("/a").to_json())
    s.write_text("<html>")
    assert diff_cli.main([str(j), str(s)]) == 1


def test_array_without_item_schema_does_not_flag_items():
    doc = {"openapi": "3.0.0", "paths": {"/a": {"get": {"responses": {"200": {"description": "x",
           "content": {"application/json": {"schema": {"type": "object",
                       "properties": {"Books": {"type": "array"}}}}}}}}}}}
    ops = parse_spec(doc)
    eps = InventoryBuilder().build([ev("/a", body='{"Books": [{"title": "x", "user": "y"}]}')],
                                   templates=spec_templates(ops))
    assert not diff_inventory(eps, ops, "h").by_kind("undocumented_response_field")


def test_error_response_extra_fields_are_low_severity():
    res = run([ev("/users/v1/login", "POST", status=400, body='{"status": "x", "detail": "d"}')])
    f = res.by_kind("undocumented_response_field")[0]
    assert f.details["status"] == "400" and f.severity == "low"


def test_sensitive_field_in_error_body_still_high():
    res = run([ev("/users/v1/login", "POST", status=400, body='{"status": "x", "password": "p"}')])
    assert res.by_kind("undocumented_response_field")[0].severity == "high"


def test_cli_groups_identical_findings(tmp_path, capsys):
    err = {"description": "x", "content": {"application/json": {"schema": {
        "type": "object", "properties": {"status": S}}}}}
    spec = {"openapi": "3.0.0", "paths": {f"/p{i}": {"get": {"responses": {"401": err}}} for i in range(4)}}
    j, s = tmp_path / "t.jsonl", tmp_path / "s.json"
    j.write_text("\n".join(ev(f"/p{i}", status=401, body='{"status": "x", "detail": "d"}').to_json()
                           for i in range(4)))
    s.write_text(json.dumps(spec))
    assert diff_cli.main([str(j), str(s)]) == 0
    out = capsys.readouterr().out
    assert "4 endpoints (" in out and "+1 more" in out


def test_variable_template_does_not_swallow_real_route_names():
    m = TemplateMatcher(["/users/v1/{username}"])
    assert m.match("/users/v1/name1") == "/users/v1/{username}"
    for name in ("_debug", "export", "login", "admin", "me"):
        assert m.match(f"/users/v1/{name}") is None


def test_endpoint_missing_from_spec_is_reported_as_shadow():
    """The planned experiment: remove /users/v1/_debug from the spec. It must show up as a shadow API."""
    doc = json.loads(json.dumps(SPEC))
    ops = parse_spec(doc)                                        # SPEC has no /_debug path at all
    events = [ev("/users/v1/_debug", body='{"users": []}'), ev("/users/v1/name1", req_headers=AUTH,
                                                                  body='{"username": "a"}')]
    eps = InventoryBuilder().build(events, templates=spec_templates(ops))
    res = diff_inventory(eps, ops, "h")
    shadow = {f.pattern for f in res.by_kind("undocumented_endpoint")}
    assert shadow == {"/users/v1/_debug"}
    assert {"method": "GET", "pattern": "/users/v1/{username}", "spec_path": "/users/v1/{username}"} in res.matched
