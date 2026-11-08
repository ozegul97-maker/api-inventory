"""Infer the shape of JSON bodies. Only names and types are kept, never values."""
from __future__ import annotations

import json
from urllib.parse import parse_qsl

MAX_DEPTH = 8
MAX_ITEMS = 20          # array items inspected per array
MAX_FIELDS = 500        # safety cap per body (maps keyed by ids can explode)


def json_type(v) -> str:
    if isinstance(v, bool):
        return "boolean"
    if isinstance(v, int):
        return "integer"
    if isinstance(v, float):
        return "number"
    if isinstance(v, str):
        return "string"
    if v is None:
        return "null"
    if isinstance(v, list):
        return "array"
    return "object"


def flatten(value, prefix: str = "", depth: int = 0, out: dict | None = None) -> dict:
    """{'user': {'id': 1, 'tags': ['a']}} -> {'user': {object}, 'user.id': {integer},
    'user.tags': {array}, 'user.tags[]': {string}}"""
    out = {} if out is None else out
    if depth > MAX_DEPTH or len(out) >= MAX_FIELDS:
        return out
    if isinstance(value, dict):
        for k, v in value.items():
            path = f"{prefix}.{k}" if prefix else str(k)
            out.setdefault(path, set()).add(json_type(v))
            flatten(v, path, depth + 1, out)
    elif isinstance(value, list):
        path = prefix + "[]"
        for item in value[:MAX_ITEMS]:
            out.setdefault(path, set()).add(json_type(item))
            flatten(item, path, depth + 1, out)
    return out


def parse_body(text: str, content_type: str = ""):
    """Return a JSON-like python value, or None if the body is not JSON/form data."""
    if not text:
        return None
    ctype = (content_type or "").lower()
    stripped = text.lstrip()
    if "json" in ctype or stripped[:1] in "{[":
        try:
            return json.loads(text)
        except (ValueError, RecursionError):
            return None
    if "x-www-form-urlencoded" in ctype:
        pairs = parse_qsl(text, keep_blank_values=True)
        return {k: v for k, v in pairs} if pairs else None
    return None


def add_body(schema: dict, text: str, content_type: str = "") -> bool:
    """Merge one body into schema = {'bodies': n, 'fields': {path: {'types':{}, 'seen':n}}}."""
    value = parse_body(text, content_type)
    if value is None:
        return False
    schema["bodies"] += 1
    for path, types in flatten(value).items():
        info = schema["fields"].setdefault(path, {"types": {}, "seen": 0})
        info["seen"] += 1
        for t in types:
            info["types"][t] = info["types"].get(t, 0) + 1
    return True


def value_type(raw: str) -> str:
    """Type of a query-string value, by looking at its text."""
    if raw.lower() in ("true", "false"):
        return "boolean"
    try:
        int(raw)
        return "integer"
    except ValueError:
        pass
    try:
        float(raw)
        return "number"
    except ValueError:
        return "string"
