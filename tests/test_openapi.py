import json

from collector.models import RawEvent
from inventory import InventoryBuilder
from inventory.openapi import endpoints_to_openapi, fields_to_schema
from specdiff import diff_inventory, parse_spec

AUTH = {"authorization": "Bearer t"}


def ev(path, method="GET", status=200, body="", req_body="", req_headers=None):
    rh = {"content-type": "application/json"} if body else {}
    rq = dict(req_headers or {})
    if req_body:
        rq["content-type"] = "application/json"
    return RawEvent(timestamp="2026-11-06T10:00:00Z", method=method, url=f"http://h{path}", status_code=status,
                    request_headers=rq, request_body=req_body, response_headers=rh, response_body=body)


def traffic():
    return [
        ev("/users/v1", body='{"users": [{"username": "a", "email": "x@y.com", "age": 3}]}'),
        ev("/users/v1/name1", body='{"username": "a", "email": "x@y.com"}', req_headers=AUTH),
        ev("/users/v1/name2", body='{"username": "b"}', req_headers=AUTH),
        ev("/users/v1/login", "POST", req_body='{"username": "a", "password": "b"}',
           body='{"auth_token": "t", "status": "ok"}'),
        ev("/search?q=abc&page=2", body='[{"id": 1, "tags": ["x"]}]'),
        ev("/search?q=abc", status=404),
    ]


def build():
    return InventoryBuilder().build(traffic(), templates=["/users/v1/{username}"])


def test_document_shape():
    doc = endpoints_to_openapi(build())
    assert doc["openapi"].startswith("3.0")
    assert set(doc["paths"]) == {"/users/v1", "/users/v1/login", "/users/v1/{username}", "/search"}
    assert doc["paths"]["/users/v1/{username}"]["parameters"][0]["name"] == "username"
    json.dumps(doc)                                  # must be serialisable


def test_schema_nesting_required_and_arrays():
    ep = {e.pattern: e for e in build()}["/users/v1"]
    s = fields_to_schema(ep.responses["200"])
    item = s["properties"]["users"]["items"]
    assert s["type"] == "object" and item["properties"]["age"] == {"type": "integer"}
    assert s["required"] == ["users"] and item["required"] == ["age", "email", "username"]


def test_root_array_and_nested_array_of_scalars():
    ep = {e.pattern: e for e in build()}["/search"]
    s = fields_to_schema(ep.responses["200"])
    assert s["type"] == "array" and s["items"]["properties"]["tags"] == {"type": "array", "items": {"type": "string"}}


def test_optional_field_not_required():
    ep = {e.pattern: e for e in build()}["/users/v1/{username}"]
    s = fields_to_schema(ep.responses["200"])
    assert s["required"] == ["username"] and "email" in s["properties"]


def test_query_params_and_request_body():
    doc = endpoints_to_openapi(build())
    params = {p["name"]: p for p in doc["paths"]["/search"]["get"]["parameters"]}
    assert params["q"]["required"] is True and params["page"]["required"] is False
    assert params["page"]["schema"] == {"type": "integer"}
    body = doc["paths"]["/users/v1/login"]["post"]["requestBody"]["content"]["application/json"]["schema"]
    assert set(body["properties"]) == {"username", "password"}


def test_security_requirements():
    doc = endpoints_to_openapi(build())
    assert doc["paths"]["/users/v1/{username}"]["get"]["security"] == [{"bearerAuth": []}]
    assert doc["paths"]["/users/v1"]["get"]["security"] == []                  # answered anonymously
    assert doc["components"]["securitySchemes"]["bearerAuth"]["scheme"] == "bearer"


def test_mixed_and_nullable_types():
    s = fields_to_schema({"bodies": 2, "fields": {
        "a": {"types": {"integer": 1, "string": 1}, "seen": 2},
        "b": {"types": {"integer": 1, "number": 1}, "seen": 2},
        "c": {"types": {"string": 1, "null": 1}, "seen": 2}}})
    assert s["properties"]["a"] == {"oneOf": [{"type": "integer"}, {"type": "string"}]}
    assert s["properties"]["b"] == {"type": "number"}
    assert s["properties"]["c"] == {"type": "string", "nullable": True}


def test_generated_spec_matches_its_own_traffic():
    """Round trip: a spec made from traffic must show no differences against that traffic."""
    eps = build()
    ops = parse_spec(endpoints_to_openapi(eps))
    res = diff_inventory(eps, ops, "h")
    assert len(res.matched) == len(eps)
    assert [f for f in res.findings if f.kind != "not_observed"] == []
