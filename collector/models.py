"""The standard event format. Every collector (HAR, proxy, logs) outputs this."""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field


@dataclass
class RawEvent:
    timestamp: str                      # ISO 8601 text, e.g. 2026-11-06T10:00:00Z
    method: str                         # GET, POST, ...
    url: str                            # full URL
    status_code: int                    # 200, 404, ...
    request_headers: dict = field(default_factory=dict)
    request_body: str = ""
    response_headers: dict = field(default_factory=dict)
    response_body: str = ""
    source: str = "har"                 # "har" or "proxy"

    def to_json(self) -> str:
        return json.dumps(asdict(self), ensure_ascii=False)

    @classmethod
    def from_json(cls, line: str) -> "RawEvent":
        return cls(**json.loads(line))
