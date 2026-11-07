from collector.filters import FilterConfig, filter_events, is_api_event
from collector.models import RawEvent


def ev(url, ctype="application/json", body="{}"):
    return RawEvent(timestamp="t", method="GET", url=url, status_code=200,
                    response_headers={"content-type": ctype} if ctype else {},
                    response_body=body)


def test_json_kept():
    assert is_api_event(ev("http://h/api/users"))


def test_static_files_dropped():
    assert not is_api_event(ev("http://h/logo.png", "image/png"))
    assert not is_api_event(ev("http://h/app.js", "application/javascript"))
    assert not is_api_event(ev("http://h/style.css", "text/css"))


def test_html_page_dropped():
    assert not is_api_event(ev("http://h/", "text/html; charset=utf-8", "<html>"))


def test_vendor_json_kept():
    assert is_api_event(ev("http://h/x", "application/vnd.api+json"))


def test_host_include_and_exclude():
    a, b = ev("http://localhost:5000/books"), ev("http://other.com/books")
    cfg = FilterConfig(include_hosts=["localhost:5000"])
    assert filter_events([a, b], cfg) == [a]
    cfg = FilterConfig(exclude_hosts=["other.com"])
    assert filter_events([a, b], cfg) == [a]


def test_empty_response_without_content_type_kept():
    assert is_api_event(ev("http://h/books/1", None, ""))


def test_cached_static_304_dropped():
    e = ev("http://h/assets/public/images/products/apple_juice", None, "")
    e.status_code = 304
    assert not is_api_event(e)


def test_static_dirs_dropped_even_without_extension():
    assert not is_api_event(ev("http://h/assets/logo", None, ""))


def test_304_and_websocket_ignored():
    for code in (304, 101):
        e = ev("http://h/socket.io", None, "")
        e.status_code = code
        assert not is_api_event(e)
