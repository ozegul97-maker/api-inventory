"""Build an OpenAPI 3.0 document from what traffic showed: the 'catalog as a spec'."""
from __future__ import annotations

import re

TOKEN_RE = re.compile(r"\[\]|[^.\[\]]+")

SCHEME_DEFS = {
    "bearer": ("bearerAuth", {"type": "http", "scheme": "bearer"}),
    "basic": ("basicAuth", {"type": "http", "scheme": "basic"}),
    "digest": ("digestAuth", {"type": "http", "scheme": "digest"}),
    "authorization": ("authorizationHeader", {"type": "apiKey", "in": "header", "name": "Authorization"}),
    "api-key-header": ("apiKeyHeader", {"type": "apiKey", "in": "header", "name": "X-API-Key",
                                        "description": "Header name is a guess: only 'some API key header' was seen."}),
    "api-key-query": ("apiKeyQuery", {"type": "apiKey", "in": "query", "name": "api_key",
                                      "description": "Parameter name is a guess."}),
    "cookie": ("cookieAuth", {"type": "apiKey", "in": "cookie", "name": "session",
                              "description": "Cookie name is a guess."}),
}


def _node():
    return {"types": set(), "children": {}, "items": None, "seen": 0}


def _tree(fields: dict) -> dict:
    root = _node()
    for path, info in fields.items():
        node = root
        for tok in TOKEN_RE.findall(path):
            if tok == "[]":
                if node["items"] is None:
                    node["items"] = _node()
                node = node["items"]
            else:
                node = node["children"].setdefault(tok, _node())
        node["types"].update(info["types"])
        node["seen"] = max(node["seen"], info["seen"])
    return root


def _leaf(types: set) -> dict:
    types = set(types)
    if types == {"integer", "number"}:
        types = {"number"}
    if not types:
        return {}
    if len(types) == 1:
        return {"type": next(iter(types))}
    return {"oneOf": [{"type": t} for t in sorted(types)]}


def _schema(node: dict, bodies: int) -> dict:
    nullable = "null" in node["types"]
    types = node["types"] - {"null"}
    if node["children"]:
        out = {"type": "object", "properties": {k: _schema(v, bodies) for k, v in sorted(node["children"].items())}}
        req = [k for k, v in sorted(node["children"].items()) if bodies and v["seen"] >= bodies]
        if req:
            out["required"] = req
    elif node["items"] is not None:
        out = {"type": "array", "items": _schema(node["items"], bodies)}
    else:
        out = _leaf(types)
    if nullable and out:
        out["nullable"] = True
    return out


def fields_to_schema(body: dict) -> dict:
    """body = {'bodies': n, 'fields': {path: {'types': {...}, 'seen': n}}}"""
    return _schema(_tree(body["fields"]), body["bodies"])


def _top(counter: dict, default: str) -> str:
    return max(counter, key=counter.get) if counter else default


def _param_schema(name: str) -> dict:
    low = name.lower()
    if low in ("id", "uuid") or low.endswith("_id"):
        return {"type": "integer"} if low != "uuid" else {"type": "string", "format": "uuid"}
    if low == "date":
        return {"type": "string", "format": "date"}
    return {"type": "string"}


def _operation(ep) -> dict:
    op = {"summary": f"{ep.method} {ep.pattern} (observed)",
          "x-observed": {"calls": ep.call_count, "first_seen": ep.first_seen, "last_seen": ep.last_seen}}

    params = []
    for name, info in sorted(ep.query_params.items()):
        params.append({"name": name, "in": "query", "required": info["count"] >= ep.call_count,
                       "schema": _leaf({_top(info["types"], "string")})})
    if params:
        op["parameters"] = params

    if ep.request_body["bodies"]:
        ctype = _top(ep.request_content_types, "application/json")
        op["requestBody"] = {"content": {ctype: {"schema": fields_to_schema(ep.request_body)}}}

    responses = {}
    for status in sorted(ep.status_codes):
        resp = {"description": f"Observed {ep.status_codes[status]} time(s)"}
        body = ep.responses.get(status)
        if body and body["bodies"]:
            ctype = _top(ep.response_content_types, "application/json")
            resp["content"] = {ctype: {"schema": fields_to_schema(body)}}
        responses[status] = resp
    op["responses"] = responses or {"default": {"description": "Observed"}}
    return op


def endpoints_to_openapi(endpoints, title: str = "API observed from traffic", host: str = "") -> dict:
    """endpoints: Endpoint list (normally one host). Open endpoints get 'security: []'."""
    paths, schemes = {}, {}
    for ep in sorted(endpoints, key=lambda e: (e.pattern, e.method)):
        item = paths.setdefault(ep.pattern, {})
        if "parameters" not in item and ep.path_params:
            item["parameters"] = [{"name": n, "in": "path", "required": True, "schema": _param_schema(n)}
                                  for n in ep.path_params]
        op = _operation(ep)
        a = ep.auth
        if a["anonymous_success"] > 0:
            op["security"] = []
        elif a["authenticated"] > 0 and a["schemes"]:
            req = {}
            for key in sorted(a["schemes"], key=lambda k: -a["schemes"][k])[:1]:
                if key in SCHEME_DEFS:
                    name, definition = SCHEME_DEFS[key]
                    schemes[name] = definition
                    req[name] = []
            if req:
                op["security"] = [req]
        item[ep.method.lower()] = op

    doc = {"openapi": "3.0.3",
           "info": {"title": title, "version": "observed",
                    "description": "Generated from observed traffic. It lists only what was seen, so it is "
                                   "incomplete by design. Review before using it as documentation."},
           "paths": paths}
    if host:
        doc["x-observed-host"] = host
    if schemes:
        doc["components"] = {"securitySchemes": schemes}
    return doc
