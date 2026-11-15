"""Match real paths against known templates such as /users/v1/{username}.

Used for spec-guided normalization: the OpenAPI spec says outright which
positions are variables, so even a single example (/users/v1/name1) can be
recognised without any learning.
"""
from __future__ import annotations

import re

from .learner import DEFAULT_RESERVED
from .rules import split_path


def _could_be_value(segment: str) -> bool:
    """A {variable} in a spec must not swallow names that are clearly real routes
    (login, export, _debug...). Otherwise an undocumented endpoint next to a documented
    {variable} path would be hidden instead of reported as a shadow API.
    Known limit: an ordinary-looking word such as 'stats' is still taken as a value."""
    return not segment.startswith("_") and segment.lower() not in DEFAULT_RESERVED


class TemplateMatcher:
    def __init__(self, templates):
        self._compiled = []
        seen = set()
        for t in templates:
            segs = split_path(t)
            key = tuple(segs)
            if key in seen:
                continue
            seen.add(key)
            regexes = []
            pure_var = []
            literal_segments = literal_chars = 0
            for seg in segs:
                pure_var.append(bool(re.fullmatch(r"\{[^}]*\}", seg)))
                if "{" in seg:
                    parts = re.split(r"(\{[^}]*\})", seg)
                    rx = "".join("[^/]+" if p.startswith("{") else re.escape(p) for p in parts if p)
                    literal_chars += sum(len(p) for p in parts if p and not p.startswith("{"))
                else:
                    rx = re.escape(seg)
                    literal_segments += 1
                    literal_chars += len(seg)
                regexes.append(re.compile("^" + rx + "$"))
            template = "/" + "/".join(segs)
            self._compiled.append(((literal_segments, literal_chars), len(segs), regexes, pure_var, template))

    def match(self, path: str):
        """Return the most specific matching template, or None."""
        segs = split_path(path)
        best = None
        for score, n, regexes, pure_var, template in self._compiled:
            if n != len(segs):
                continue
            if all(rx.match(s) and (not var or _could_be_value(s))
                   for rx, s, var in zip(regexes, segs, pure_var)):
                if best is None or score > best[0]:
                    best = (score, template)
        return best[1] if best else None
