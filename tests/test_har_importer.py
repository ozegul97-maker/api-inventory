import base64
import json

import pytest

from collector.har_importer import HarError, import_har
from collector.models import RawEvent


def make_entry(url="http://localhost:5000/books/v1", method="GET", status=200,
               body='{"ok": true}', ctype="application/json", auth=None, encoding=None):
    req_headers = [{"name": "Accept", "value": "*/*"}]
    if auth:
        req_headers.append({"name": "Authorization", "value": auth})
    content = {"mimeType": ctype, "text": body}
    if encoding:
        content["encoding"] = encoding
    return {
        "startedDateTime": "2026-11-06T10:00:00.000Z",
        "request": {"method": method, "url": url, "headers": req_headers},
        "response": {"status": status,
                     "headers": [{"name": "Content-Type", "value": ctype}],
                     "content": content},
    }


def write_har(tmp_path, entries, name="t.har"):
    p = tmp_path / name
    p.write_text(json.dumps({"log": {"version": "1.2", "entries": entries}}))
    return p


def test_valid_har_counts_and_fields(tmp_path):
    p = write_har(tmp_path, [make_entry(), make_entry(url="http://localhost:5000/users/v1", status=401)])
    r = import_har(p)
    assert len(r.events) == 2 and r.skipped == 0
    e = r.events[0]
    assert e.method == "GET" and e.status_code == 200
    assert e.url == "http://localhost:5000/books/v1"
    assert e.response_body == '{"ok": true}'
    assert r.events[1].status_code == 401


def test_header_names_lowercased_and_auth_captured(tmp_path):
    p = write_har(tmp_path, [make_entry(auth="Bearer abc")])
    e = import_har(p).events[0]
    assert e.request_headers["authorization"] == "Bearer abc"
    assert "content-type" in e.response_headers


def test_base64_body_decoded(tmp_path):
    b64 = base64.b64encode(b'{"x": 1}').decode()
    p = write_har(tmp_path, [make_entry(body=b64, encoding="base64")])
    assert import_har(p).events[0].response_body == '{"x": 1}'


def test_binary_base64_body_dropped(tmp_path):
    b64 = base64.b64encode(bytes([0xff, 0xfe, 0x00, 0x80])).decode()
    p = write_har(tmp_path, [make_entry(body=b64, encoding="base64")])
    assert import_har(p).events[0].response_body == ""


def test_malformed_entry_skipped_not_fatal(tmp_path):
    p = write_har(tmp_path, [make_entry(), {"request": {}}, make_entry()])
    r = import_har(p)
    assert len(r.events) == 2 and r.skipped == 1


def test_broken_json_raises_clear_error(tmp_path):
    p = tmp_path / "bad.har"
    p.write_text('{"log": {"entries": [')
    with pytest.raises(HarError):
        import_har(p)


def test_empty_file_raises(tmp_path):
    p = tmp_path / "empty.har"
    p.write_text("")
    with pytest.raises(HarError):
        import_har(p)


def test_not_a_har_raises(tmp_path):
    p = tmp_path / "x.har"
    p.write_text('{"hello": "world"}')
    with pytest.raises(HarError):
        import_har(p)


def test_missing_file_raises(tmp_path):
    with pytest.raises(HarError):
        import_har(tmp_path / "nope.har")


def test_oversized_body_truncated(tmp_path):
    p = write_har(tmp_path, [make_entry(body="a" * 2_000_000)])
    assert len(import_har(p).events[0].response_body) == 1_000_000


def test_jsonl_roundtrip(tmp_path):
    e = import_har(write_har(tmp_path, [make_entry()])).events[0]
    assert RawEvent.from_json(e.to_json()) == e
