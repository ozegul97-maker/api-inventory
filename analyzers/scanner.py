"""Value-based sensitive data scanner.

Looks at the VALUES in response bodies (emails, cards, keys, tokens...) and at
credentials placed in URLs. It keeps only MASKED samples: the raw value is never
stored, logged or returned.
"""
from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlparse

from inventory.auth import AUTH_QUERY
from inventory.schema import parse_body
from specdiff.models import Finding

from .common import bump, public_reason

MAX_DEPTH, MAX_ITEMS, MAX_LEAVES, MAX_LEN = 8, 20, 2000, 2000

SEARCH_PATTERNS = [   # kind, regex (searched anywhere inside the string)
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("api_key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b")),
    ("api_key", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("api_key", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")),
    ("password_hash", re.compile(r"\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}")),
    ("password_hash", re.compile(r"\$argon2(?:id|i|d)\$")),
    ("email", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")),
]
SSN_RE = re.compile(r"^\d{3}-\d{2}-\d{4}$")
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
PHONE_CHARS_RE = re.compile(r"^[\d\s().+-]+$")
PHONE_FIELD_HINTS = ("phone", "mobile", "tel", "msisdn", "cell")

BASE_SEVERITY = {"private_key": "critical", "aws_access_key": "critical", "credit_card": "critical",
                 "password_hash": "high", "api_key": "high", "jwt": "high", "ssn": "high",
                 "email": "medium", "phone": "medium"}
LABEL = {"private_key": "private key", "aws_access_key": "AWS access key", "credit_card": "card number",
         "password_hash": "password hash", "api_key": "API key", "jwt": "JWT token", "ssn": "SSN",
         "email": "email address", "phone": "phone number"}


def luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def _card(value: str) -> bool:
    if not re.fullmatch(r"[\d -]{13,23}", value):
        return False
    digits = re.sub(r"\D", "", value)
    if not 13 <= len(digits) <= 19 or len(set(digits)) == 1 or not luhn_ok(digits):
        return False
    return bool(re.match(r"4|5[1-5]|2[2-7]|3[47]|6", digits))     # Visa, MC, Amex, Discover...


def _phone(value: str, field: str) -> bool:
    if not PHONE_CHARS_RE.match(value) or IPV4_RE.match(value):
        return False
    digits = re.sub(r"\D", "", value)
    if any(h in field for h in PHONE_FIELD_HINTS):
        return 7 <= len(digits) <= 15
    has_format = value.startswith("+") or any(c in value for c in " -().")
    return 9 <= len(digits) <= 15 and has_format and not re.match(r"^\d{4}-\d{2}-\d{2}$", value)


def detect(value: str, field: str = "") -> list:
    """Return [(kind, matched_text)] for one string value."""
    value = value[:MAX_LEN]
    field = field.lower()
    hits, kinds = [], set()
    for kind, rx in SEARCH_PATTERNS:
        m = rx.search(value)
        if m and kind not in kinds:
            kinds.add(kind)
            hits.append((kind, m.group(0)))
    v = value.strip()
    if _card(v):
        hits.append(("credit_card", v))
    elif SSN_RE.match(v):
        hits.append(("ssn", v))
    elif _phone(v, field):
        hits.append(("phone", v))
    return hits


def mask(kind: str, text: str) -> str:
    """Safe-to-store version of a sensitive value."""
    if kind == "credit_card":
        digits = re.sub(r"\D", "", text)
        return "*" * (len(digits) - 4) + digits[-4:]
    if kind == "email":
        local, _, domain = text.partition("@")
        tld = domain[domain.rfind("."):] if "." in domain else ""
        return f"{local[:1]}***@{domain[:1]}***{tld}"
    if kind == "private_key":
        return "-----BEGIN PRIVATE KEY----- [redacted]"
    if kind == "phone":
        return re.sub(r"\d(?=(?:\D*\d){2})", "*", text)
    if kind == "ssn":
        return "***-**-" + text[-4:]
    return text[:2] + "***" + text[-2:] if len(text) >= 12 else "***"


def walk_strings(value, prefix: str = "", depth: int = 0, counter=None):
    """Yield (field_path, string) using the same path style as the inventory."""
    counter = counter if counter is not None else [0]
    if depth > MAX_DEPTH or counter[0] > MAX_LEAVES:
        return
    if isinstance(value, dict):
        for k, v in value.items():
            yield from walk_strings(v, f"{prefix}.{k}" if prefix else str(k), depth + 1, counter)
    elif isinstance(value, list):
        for item in value[:MAX_ITEMS]:
            yield from walk_strings(item, prefix + "[]", depth + 1, counter)
    elif isinstance(value, str):
        counter[0] += 1
        yield prefix, value


def scan_events(events, assigned, endpoints=()) -> list:
    """events and assigned (from InventoryBuilder.assign) must line up one to one."""
    ep_by_key = {(e.host, e.method, e.pattern): e for e in endpoints}
    found, url_hits = {}, {}

    for ev, key in zip(events, assigned):
        for name, val in parse_qsl(urlparse(ev.url).query, keep_blank_values=True):
            if name.lower() in AUTH_QUERY and val:
                url_hits[(key, name)] = url_hits.get((key, name), 0) + 1
        if not ev.response_body:
            continue
        ctype = ev.response_headers.get("content-type", "")
        body = parse_body(ev.response_body, ctype)
        if body is None:
            continue
        for path, value in walk_strings(body):
            leaf = path.rsplit(".", 1)[-1].replace("[]", "")
            for kind, text in detect(value, leaf):
                entry = found.setdefault((key, path, kind), {"count": 0, "sample": mask(kind, text)})
                entry["count"] += 1

    findings = []
    for (key, path, kind), info in found.items():
        host, method, pattern = key
        ep = ep_by_key.get(key)
        anon = bool(ep and ep.auth["anonymous_success"] > 0)
        sev = BASE_SEVERITY[kind]
        if kind == "jwt" and public_reason(pattern).startswith("login"):
            sev = "info"                              # login is supposed to return a token
        elif anon:
            sev = bump(sev)
        findings.append(Finding(
            "sensitive_data", sev, method, pattern,
            f"{LABEL[kind]} found in response field '{path or '(body)'}' ({info['count']} value(s), "
            f"e.g. {info['sample']})" + (" - returned without credentials" if anon and sev != "info" else ""),
            {"detector": kind, "field": path, "count": info["count"], "masked_sample": info["sample"],
             "anonymous": anon}, host))

    for (key, name), n in url_hits.items():
        host, method, pattern = key
        findings.append(Finding(
            "credentials_in_url", "high", method, pattern,
            f"Credential-like query parameter '{name}' sent in the URL ({n} request(s)); "
            "URLs end up in logs, browser history and proxies",
            {"parameter": name, "count": n}, host))
    return findings
