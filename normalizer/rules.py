"""Step 1 of normalization: rule-based. Each segment is judged on its own."""
from __future__ import annotations

import re

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
OBJECTID_RE = re.compile(r"^[0-9a-fA-F]{24}$")       # MongoDB ids
HEX_RE = re.compile(r"^[0-9a-fA-F]{16,}$")           # md5 / sha1 / sha256 style hashes
JWT_RE = re.compile(r"^[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}([T ].*)?$")
INT_RE = re.compile(r"^\d+$")
VERSION_RE = re.compile(r"^v\d+(\.\d+)*$", re.IGNORECASE)


def is_version(segment: str) -> bool:
    """v1, v2, v1.2 are literal parts of the path. We never turn them into variables."""
    return bool(VERSION_RE.match(segment))


def classify_segment(segment: str) -> str | None:
    """Return a placeholder name ('id', 'uuid', ...) if the segment is clearly a
    variable value, or None if it is a literal (like 'users')."""
    if not segment or is_version(segment):
        return None
    if UUID_RE.match(segment):
        return "uuid"
    if OBJECTID_RE.match(segment):
        return "id"
    if HEX_RE.match(segment):
        return "hash"
    if JWT_RE.match(segment):
        return "token"
    if DATE_RE.match(segment):
        return "date"
    if INT_RE.match(segment):
        return "id"
    # long random-looking strings: 20+ chars mixing letters and digits
    if len(segment) >= 20 and re.search(r"\d", segment) and re.search(r"[A-Za-z]", segment):
        return "token"
    return None


def split_path(path: str) -> list:
    """'/users/123/' -> ['users', '123']. Query strings are removed first."""
    path = path.split("?", 1)[0].split("#", 1)[0]
    return [s for s in path.split("/") if s != ""]


def normalize_path(path: str) -> str:
    """Rule-based normalization of a single path (no learning across paths)."""
    segs = []
    for s in split_path(path):
        kind = classify_segment(s)
        segs.append("{%s}" % kind if kind else s)
    return "/" + "/".join(segs)
