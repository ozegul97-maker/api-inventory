"""Read a HAR file (browser recording) and turn it into RawEvent objects."""
from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field
from pathlib import Path

from .models import RawEvent

MAX_BODY_BYTES = 1_000_000  # truncate bodies larger than ~1 MB


class HarError(Exception):
    """Raised when the HAR file is unreadable or not a HAR file."""


@dataclass
class ImportResult:
    events: list = field(default_factory=list)
    skipped: int = 0
    errors: list = field(default_factory=list)


def _headers_to_dict(headers: list) -> dict:
    """HAR headers are [{'name':..., 'value':...}]. Lowercase names for easy lookup."""
    out = {}
    for h in headers or []:
        name = str(h.get("name", "")).lower()
        if name:
            out[name] = h.get("value", "")
    return out


def _decode_body(content: dict) -> str:
    text = content.get("text") or ""
    if content.get("encoding") == "base64" and text:
        try:
            raw = base64.b64decode(text)
        except Exception:
            return ""
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            return ""  # binary body (image, etc.): skip it
    return text[:MAX_BODY_BYTES]


def _convert_entry(entry: dict) -> RawEvent:
    req = entry["request"]
    res = entry["response"]
    return RawEvent(
        timestamp=entry.get("startedDateTime", ""),
        method=req["method"].upper(),
        url=req["url"],
        status_code=int(res.get("status", 0)),
        request_headers=_headers_to_dict(req.get("headers")),
        request_body=(req.get("postData") or {}).get("text", "")[:MAX_BODY_BYTES],
        response_headers=_headers_to_dict(res.get("headers")),
        response_body=_decode_body(res.get("content") or {}),
        source="har",
    )


def import_har(path) -> ImportResult:
    """Parse a HAR file. Bad entries are skipped and counted, never fatal."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        raise HarError(f"File not found: {path}")
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        raise HarError(f"Not valid JSON: {e}")

    try:
        entries = data["log"]["entries"]
    except (KeyError, TypeError):
        raise HarError("Not a HAR file: missing log.entries")

    result = ImportResult()
    for i, entry in enumerate(entries):
        try:
            result.events.append(_convert_entry(entry))
        except Exception as e:  # malformed entry
            result.skipped += 1
            result.errors.append(f"entry {i}: {e}")
    return result
