"""Tests for the Chrome extension's pure logic (domain filter and secret removal), run with Node."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

EXT = Path(__file__).resolve().parent.parent / "webapp" / "extension"
node = shutil.which("node")
pytestmark = pytest.mark.skipif(node is None, reason="Node.js is not installed")


def js(expr: str):
    code = f"import * as L from {json.dumps((EXT / 'lib.js').as_uri())}; console.log(JSON.stringify({expr}));"
    out = subprocess.run([node, "--input-type=module", "-e", code], capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


def test_hosts_are_parsed_from_what_people_type():
    assert js('L.parseHosts("https://Shop.com/x, *.api.shop.com  localhost:5000")') == \
        ["shop.com", "*.api.shop.com", "localhost:5000"]


@pytest.mark.parametrize("url,hosts,expected", [
    ("https://shop.com/api/x", ["shop.com"], True),
    ("https://api.shop.com/x", ["shop.com"], True),          # subdomains included
    ("https://api.shop.com/x", ["*.shop.com"], True),
    ("https://notshop.com/x", ["shop.com"], False),          # no sloppy suffix match
    ("https://shop.com.evil.io/x", ["shop.com"], False),
    ("https://google.com/x", ["shop.com"], False),
    ("http://localhost:5000/books", ["localhost:5000"], True),
    ("http://localhost:3000/books", ["localhost:5000"], False),
    ("chrome-extension://abc/x", ["shop.com"], False),
    ("data:text/plain,hi", ["shop.com"], False),
])
def test_domain_filter(url, hosts, expected):
    assert js(f"L.hostAllowed({json.dumps(url)}, {json.dumps(hosts)})") is expected


def test_secrets_are_removed_from_headers():
    out = js('''L.redactHeaders({"Authorization":"Bearer eyJsecret.token.value","Cookie":"session=abc123; theme=dark",
        "X-API-Key":"k-123","Content-Type":"application/json","Set-Cookie":"sid=zzz; HttpOnly"})''')
    assert out["authorization"] == "Bearer [redacted]"
    assert out["cookie"] == "session=[redacted]; theme=[redacted]"
    assert out["x-api-key"] == "[redacted]"
    assert out["set-cookie"] == "sid=[redacted]"
    assert out["content-type"] == "application/json"
    assert "secret" not in json.dumps(out) and "abc123" not in json.dumps(out)


def test_url_secrets_removed():
    url = js('L.redactUrl("https://u:p@h.com/a?token=abc&page=2&api_key=zzz")')
    assert "abc" not in url and "zzz" not in url and "u:p" not in url
    assert "page=2" in url and "token=" in url


def test_request_body_values_are_masked_but_names_and_types_kept():
    out = json.loads(js('L.redactRequestBody(\'{"user":"bob","password":"hunter2","age":31,"vip":true,"tags":["a"],"x":1.5}\', "application/json")'))
    assert out == {"user": "x", "password": "x", "age": 0, "vip": True, "tags": ["x"], "x": 0.5}
    assert js('L.redactRequestBody("not json", "text/plain")') == ""
    assert js('L.redactRequestBody("a=1&password=hunter2", "application/x-www-form-urlencoded")') == "a=x&password=x"


def test_built_event_matches_what_the_server_expects():
    ev = js('''L.buildEvent({method:"POST",url:"https://shop.com/api/login?token=t",status:200,time:0,
        reqHeaders:{authorization:"Bearer abc","content-type":"application/json"},reqBody:'{"p":"secret"}',
        respHeaders:{"content-type":"application/json"},respBody:'{"ok":true}'})''')
    assert set(ev) == {"timestamp", "method", "url", "status_code", "request_headers", "request_body",
                       "response_headers", "response_body"}
    assert "secret" not in json.dumps(ev) and "abc" not in json.dumps(ev["request_headers"])
    assert ev["response_body"] == '{"ok":true}'
