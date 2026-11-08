"""Read an OpenAPI 3.x or Swagger 2.0 file and list its operations.

An 'operation' is one method on one path, e.g. GET /users/v1/{username}.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from normalizer.rules import split_path

METHODS = ("get", "put", "post", "delete", "patch", "head", "options", "trace")
MAX_DEPTH = 8
MAX_FIELDS = 500


class SpecError(Exception):
    """The spec file is missing, unreadable, or not an OpenAPI/Swagger file."""


@dataclass
class SchemaFields:
    types: dict = field(default_factory=dict)   # "user.id" -> {"integer"}
    open: set = field(default_factory=set)      # prefixes that accept any keys (free-form)
    has_schema: bool = False


@dataclass
class SpecOperation:
    method: str
    path: str                                   # template, base path included
    parameters: dict = field(default_factory=dict)   # {"query": {name: required}, "path": {...}, ...}
    request: SchemaFields = field(default_factory=SchemaFields)
    responses: dict = field(default_factory=dict)    # "200" -> SchemaFields
    secured: bool = False
    security_schemes: list = field(default_factory=list)
    deprecated: bool = False


# ----------------------------------------------------------------------
def load_spec(path) -> dict:
    p = Path(path)
    try:
        text = p.read_text(encoding="utf-8-sig")
    except FileNotFoundError:
        raise SpecError(f"Spec file not found: {path}")
    except UnicodeDecodeError:
        raise SpecError("Spec file is not text (wrong file?)")

    if p.suffix.lower() in (".yaml", ".yml"):
        try:
            import yaml
        except ImportError:
            raise SpecError("YAML specs need PyYAML: pip install pyyaml")
        try:
            doc = yaml.safe_load(text)
        except yaml.YAMLError as e:
            raise SpecError(f"Not valid YAML: {e}")
    else:
        if text.lstrip().startswith("<"):
            raise SpecError("This looks like a web page (HTML), not a spec. "
                            "Open the spec URL and use Save As, or copy the raw JSON.")
        try:
            doc = json.loads(text)
        except json.JSONDecodeError as e:
            raise SpecError(f"Not valid JSON: {e}")

    if not isinstance(doc, dict) or not isinstance(doc.get("paths"), dict) \
            or not ("openapi" in doc or "swagger" in doc):
        raise SpecError("Not an OpenAPI/Swagger spec: needs 'openapi' or 'swagger' and a 'paths' section")
    return doc


class _Resolver:
    """Follows local $ref links such as #/components/schemas/User."""

    def __init__(self, doc):
        self.doc = doc

    def resolve(self, node):
        for _ in range(20):
            if isinstance(node, dict) and "$ref" in node:
                node = self._lookup(node["$ref"])
            else:
                break
        return node if isinstance(node, dict) else {}

    def _lookup(self, ref):
        if not isinstance(ref, str) or not ref.startswith("#/"):
            return {}
        cur = self.doc
        for part in ref[2:].split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                return {}
        return cur


def _types(s: dict) -> set:
    t = s.get("type")
    out = set()
    if isinstance(t, str):
        out.add(t)
    elif isinstance(t, list):
        out.update(x for x in t if isinstance(x, str))
    elif "properties" in s or "allOf" in s:
        out.add("object")
    elif "items" in s:
        out.add("array")
    if s.get("nullable"):
        out.add("null")
    return out


def _walk(r: _Resolver, schema, prefix: str, depth: int, out: SchemaFields) -> None:
    schema = r.resolve(schema)
    if depth > MAX_DEPTH or len(out.types) >= MAX_FIELDS:
        return
    for key in ("allOf", "oneOf", "anyOf"):
        for sub in schema.get(key) or []:
            _walk(r, sub, prefix, depth, out)
    props = schema.get("properties")
    if isinstance(props, dict):
        for name, sub in props.items():
            path = f"{prefix}.{name}" if prefix else str(name)
            sub = r.resolve(sub)
            out.types.setdefault(path, set()).update(_types(sub))
            _walk(r, sub, path, depth + 1, out)
    ap = schema.get("additionalProperties")
    free_form = (schema.get("type") == "object" and not props
                 and not any(schema.get(k) for k in ("allOf", "oneOf", "anyOf")))
    if ap is True or isinstance(ap, dict) or free_form:
        out.open.add(prefix)
    items = schema.get("items")
    if isinstance(items, dict):
        path = prefix + "[]"
        items = r.resolve(items)
        out.types.setdefault(path, set()).update(_types(items))
        _walk(r, items, path, depth + 1, out)
    elif schema.get("type") == "array":
        out.open.add(prefix + "[]")      # array with no item details: contents unknown


def _schema_to_fields(r: _Resolver, schema) -> SchemaFields:
    out = SchemaFields()
    if schema and r.resolve(schema):
        out.has_schema = True
        _walk(r, schema, "", 0, out)
    return out


def _pick_media(content: dict):
    if not isinstance(content, dict) or not content:
        return None
    for key in content:
        if "json" in key.lower():
            return content[key]
    return next(iter(content.values()))


def _base_path(doc: dict) -> str:
    if "swagger" in doc:
        bp = str(doc.get("basePath", "") or "")
    else:
        servers = doc.get("servers") or []
        url = servers[0].get("url", "") if servers and isinstance(servers[0], dict) else ""
        bp = "" if "{" in url else urlparse(url).path
    bp = bp.rstrip("/")
    return "" if bp in ("", "/") else bp


def _build_operation(r, doc, method, path, op, path_level_params) -> SpecOperation:
    params = {"query": {}, "path": {}, "header": {}, "cookie": {}}
    request = SchemaFields()

    for p in list(path_level_params) + list(op.get("parameters") or []):
        p = r.resolve(p)
        loc, name = p.get("in"), p.get("name")
        if loc == "body":                                   # Swagger 2.0
            request = _schema_to_fields(r, p.get("schema"))
        elif loc == "formData" and name:                    # Swagger 2.0
            request.has_schema = True
            request.types[name] = {p["type"]} if isinstance(p.get("type"), str) else set()
        elif loc in params and name:
            params[loc][name] = bool(p.get("required") or loc == "path")

    rb = r.resolve(op.get("requestBody") or {})
    media = _pick_media(rb.get("content"))
    if isinstance(media, dict):
        request = _schema_to_fields(r, media.get("schema"))

    responses = {}
    for status, resp in (op.get("responses") or {}).items():
        resp = r.resolve(resp)
        schema = None
        if "content" in resp:
            m = _pick_media(resp["content"])
            schema = m.get("schema") if isinstance(m, dict) else None
        elif "schema" in resp:
            schema = resp["schema"]
        responses[str(status)] = _schema_to_fields(r, schema)

    sec = op["security"] if "security" in op else doc.get("security")
    sec = sec if isinstance(sec, list) else []
    optional = any(isinstance(req, dict) and not req for req in sec)
    secured = bool(sec) and not optional
    schemes = sorted({name for req in sec if isinstance(req, dict) for name in req})

    return SpecOperation(method=method.upper(), path=path, parameters=params, request=request,
                         responses=responses, secured=secured, security_schemes=schemes,
                         deprecated=bool(op.get("deprecated")))


def parse_spec(doc: dict) -> list:
    r = _Resolver(doc)
    base = _base_path(doc)
    operations = []
    for raw_path, item in (doc.get("paths") or {}).items():
        item = r.resolve(item)
        path = "/" + "/".join(split_path(base + "/" + str(raw_path).lstrip("/")))
        shared = item.get("parameters") or []
        for method in METHODS:
            op = item.get(method)
            if isinstance(op, dict):
                operations.append(_build_operation(r, doc, method, path, op, shared))
    return operations


def spec_templates(operations) -> list:
    """Unique path templates, for spec-guided normalization."""
    return sorted({op.path for op in operations})
