"""One Endpoint = one row of the API catalog. Plain dicts so it exports to JSON easily.

PRIVACY RULE: the inventory stores field NAMES and TYPES only, never the values
from request or response bodies.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Endpoint:
    host: str
    method: str
    pattern: str
    version: str = ""                                   # "v1" if the path has one
    path_params: list = field(default_factory=list)     # ["user"] for /users/{user}
    call_count: int = 0
    distinct_paths: int = 0                             # how many real URLs were merged
    first_seen: str = ""
    last_seen: str = ""
    status_codes: dict = field(default_factory=dict)    # {"200": 3, "401": 1}
    query_params: dict = field(default_factory=dict)    # name -> {"count": n, "types": {...}}
    request_content_types: dict = field(default_factory=dict)
    request_body: dict = field(default_factory=lambda: {"bodies": 0, "fields": {}})
    response_content_types: dict = field(default_factory=dict)
    responses: dict = field(default_factory=dict)       # "200" -> {"bodies": n, "fields": {...}}
    auth: dict = field(default_factory=lambda: {
        "authenticated": 0, "anonymous": 0, "anonymous_success": 0, "schemes": {}})

    @property
    def key(self):
        return (self.host, self.method, self.pattern)
