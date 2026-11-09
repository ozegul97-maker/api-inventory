"""Group events into endpoints and collect facts about each one."""
from __future__ import annotations

import re
from collections import defaultdict
from urllib.parse import parse_qsl, urlparse

from normalizer import PathLearner, TemplateMatcher

from .auth import detect_auth
from .models import Endpoint
from .schema import add_body, value_type

VERSION_IN_PATH = re.compile(r"/(v\d+(?:\.\d+)*)(?=/|$)", re.IGNORECASE)


def _bump(d: dict, key, n: int = 1):
    d[key] = d.get(key, 0) + n


class InventoryBuilder:
    def __init__(self, min_distinct: int = 8, min_distinct_data: int = 2):
        self.min_distinct = min_distinct
        self.min_distinct_data = min_distinct_data

    def assign(self, events, templates=None) -> list:
        """Return (host, METHOD, pattern) for every event, in the same order.
        templates: optional path templates from an OpenAPI spec. Paths that match one
        use the spec's pattern; the rest go through the learner."""
        matcher = TemplateMatcher(templates) if templates else None
        by_host = defaultdict(list)
        for i, ev in enumerate(events):
            by_host[urlparse(ev.url).netloc.lower()].append(i)

        out = [None] * len(events)
        for host, idxs in by_host.items():
            learner = PathLearner(self.min_distinct, self.min_distinct_data)
            hits = {}
            for i in idxs:
                path = urlparse(events[i].url).path
                hits[i] = matcher.match(path) if matcher else None
                if hits[i] is None:
                    learner.add(events[i].method, path)
            learned = iter(learner.normalize_all())
            for i in idxs:
                if hits[i]:
                    out[i] = (host, events[i].method.upper(), hits[i])
                else:
                    method, pattern = next(learned)
                    out[i] = (host, method, pattern)
        return out

    def build(self, events, templates=None) -> list:
        events = list(events)
        table, raw_paths = {}, defaultdict(set)
        for ev, key in zip(events, self.assign(events, templates)):
            host, method, pattern = key
            ep = table.get(key)
            if ep is None:
                ep = table[key] = self._new(host, method, pattern)
            self._add_event(ep, ev)
            raw_paths[key].add(urlparse(ev.url).path)
        for key, ep in table.items():
            ep.distinct_paths = len(raw_paths[key])
        return sorted(table.values(), key=lambda e: (e.host, e.pattern, e.method))

    # ------------------------------------------------------------------
    @staticmethod
    def _new(host, method, pattern) -> Endpoint:
        m = VERSION_IN_PATH.search(pattern)
        return Endpoint(
            host=host, method=method, pattern=pattern,
            version=m.group(1).lower() if m else "",
            path_params=re.findall(r"\{(\w+)\}", pattern),
        )

    @staticmethod
    def _add_event(ep: Endpoint, ev) -> None:
        ep.call_count += 1
        if ev.timestamp:
            if not ep.first_seen or ev.timestamp < ep.first_seen:
                ep.first_seen = ev.timestamp
            if not ep.last_seen or ev.timestamp > ep.last_seen:
                ep.last_seen = ev.timestamp
        _bump(ep.status_codes, str(ev.status_code))

        # query parameters (names and types only)
        query = parse_qsl(urlparse(ev.url).query, keep_blank_values=True)
        for name, raw in query:
            info = ep.query_params.setdefault(name, {"count": 0, "types": {}})
            info["count"] += 1
            _bump(info["types"], value_type(raw))

        # authentication
        schemes = detect_auth(ev.request_headers, [n for n, _ in query])
        if schemes:
            ep.auth["authenticated"] += 1
            for s in schemes:
                _bump(ep.auth["schemes"], s)
        else:
            ep.auth["anonymous"] += 1
            if 200 <= ev.status_code < 300:
                ep.auth["anonymous_success"] += 1

        # request body
        req_ct = ev.request_headers.get("content-type", "").split(";")[0].strip().lower()
        if ev.request_body:
            if req_ct:
                _bump(ep.request_content_types, req_ct)
            add_body(ep.request_body, ev.request_body, req_ct)

        # response body
        res_ct = ev.response_headers.get("content-type", "").split(";")[0].strip().lower()
        if res_ct:
            _bump(ep.response_content_types, res_ct)
        resp = ep.responses.setdefault(str(ev.status_code), {"bodies": 0, "fields": {}})
        add_body(resp, ev.response_body, res_ct)
