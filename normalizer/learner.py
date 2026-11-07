"""Step 2 of normalization: learn from many paths.

Rules alone cannot tell that /users/john and /users/mary are the same endpoint.
The learner looks at all paths together: if many different values appear in the
same position (same prefix), that position is a variable.

Design choice: we lean CONSERVATIVE. Wrongly merging two real endpoints would
HIDE one of them, which is worse for a security tool than showing a few extra
patterns. So literals only become variables when the evidence is strong.
"""
from __future__ import annotations

import re
from collections import Counter, defaultdict

from .rules import classify_segment, is_version, split_path

# Words that are almost always real endpoint names, never data values.
DEFAULT_RESERVED = {
    "login", "logout", "register", "signup", "signin", "search", "me", "whoami",
    "export", "import", "health", "status", "metrics", "refresh", "token",
    "authenticate", "authorize", "callback", "debug", "admin", "config",
    "users", "user", "books", "book", "products", "product", "orders", "order",
}


def _is_placeholder(seg: str) -> bool:
    return seg.startswith("{") and seg.endswith("}")


def _has_digit(seg: str) -> bool:
    return bool(re.search(r"\d", seg))


class PathLearner:
    """Feed it (method, path) pairs, then ask for the learned patterns.

    min_distinct       distinct word-like values needed to call a position a variable
    min_distinct_data  distinct values needed when values contain digits (name1, item7)
    """

    def __init__(self, min_distinct: int = 8, min_distinct_data: int = 2, reserved=None):
        self.min_distinct = min_distinct
        self.min_distinct_data = min_distinct_data
        self.reserved = set(DEFAULT_RESERVED if reserved is None else reserved)
        self._observations = []      # list of (method, [segments])
        self._counts = Counter()

    def add(self, method: str, path: str) -> None:
        self._observations.append((method.upper(), split_path(path)))

    # ------------------------------------------------------------------
    def _rule_pass(self):
        out = []
        for method, segs in self._observations:
            new = []
            for s in segs:
                kind = classify_segment(s)
                new.append("{%s}" % kind if kind else s)
            out.append((method, new))
        return out

    def _can_be_variable(self, seg: str) -> bool:
        return not (
            _is_placeholder(seg)
            or is_version(seg)
            or seg.startswith("_")
            or seg.lower() in self.reserved
        )

    @staticmethod
    def _param_name(prefix: list) -> str:
        """Name the variable after the nearest literal before it: users -> {user}."""
        for seg in reversed(prefix):
            if not _is_placeholder(seg) and not is_version(seg):
                base = seg.lower()
                base = base[:-1] if base.endswith("s") and len(base) > 3 else base
                base = re.sub(r"[^a-z0-9]+", "_", base).strip("_")
                return "{%s}" % (base or "param")
        return "{param}"

    def _cardinality_pass(self, rows):
        max_depth = max((len(s) for _, s in rows), default=0)
        for d in range(1, max_depth):          # never merge the first segment
            groups = defaultdict(set)          # prefix -> distinct candidate values
            for _, segs in rows:
                if len(segs) > d and self._can_be_variable(segs[d]):
                    groups[tuple(segs[:d])].add(segs[d])

            merge = {}
            for prefix, values in groups.items():
                needed = self.min_distinct_data if any(_has_digit(v) for v in values) else self.min_distinct
                if len(values) >= needed:
                    merge[prefix] = self._param_name(list(prefix))

            if merge:
                for _, segs in rows:
                    if len(segs) > d:
                        key = tuple(segs[:d])
                        if key not in merge:
                            continue
                        # literals become the learned variable; rule placeholders
                        # ({token}, {id}...) at the same position are unified with it
                        # so one endpoint does not appear under two names.
                        if self._can_be_variable(segs[d]) or (
                            _is_placeholder(segs[d]) and not is_version(segs[d])
                        ):
                            segs[d] = merge[key]
        return rows

    # ------------------------------------------------------------------
    def patterns(self) -> dict:
        """Return {(method, pattern): call_count}."""
        rows = self._rule_pass()
        rows = self._cardinality_pass(rows)
        counts = Counter()
        for method, segs in rows:
            counts[(method, "/" + "/".join(segs))] += 1
        return dict(counts)

    def normalize_all(self) -> list:
        """Return the pattern for each observation, in the order they were added."""
        rows = self._cardinality_pass(self._rule_pass())
        return [(m, "/" + "/".join(s)) for m, s in rows]
