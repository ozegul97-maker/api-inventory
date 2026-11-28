"""mitmproxy add-on. Run it with:

    mitmproxy -s forwarder/mitm_addon.py --set apiinv_server=http://127.0.0.1:8000 \
        --set apiinv_project=1 --set apiinv_key=aik_xxx

(use mitmdump instead of mitmproxy for no screen).
Optional: --set apiinv_host=localhost:5000 to forward one host only (several: comma separated),
          --set apiinv_batch=500  --set apiinv_interval=300
          --set apiinv_sample=0.1          send 10% of requests (busy sites)
          --set apiinv_exclude=/health*,/admin/*   never send these paths
          --set apiinv_redact=false        keep raw tokens/bodies (your own test traffic only)
          --set apiinv_responses=false     do not send response bodies

In front of a website (every visitor passes through it):
    mitmdump --mode reverse:http://localhost:5000 -p 8080 -s forwarder/mitm_addon.py ...
"""
from __future__ import annotations

import logging
import sys
from pathlib import Path

# mitmproxy loads this file by path, so make the project folder importable.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from forwarder.core import Forwarder, Policy, flow_to_event

log = logging.getLogger("forwarder")


def _to_float(text, default=1.0):
    try:
        return float(text)
    except (TypeError, ValueError):
        log.warning("apiinv_sample=%r is not a number, sending every request", text)
        return default


class ApiInventoryForwarder:
    def __init__(self):
        self.fwd: Forwarder | None = None
        self.policy = Policy()
        self.redact = True
        self.responses = True

    def load(self, loader):
        loader.add_option("apiinv_server", str, "http://127.0.0.1:8000", "Website address")
        loader.add_option("apiinv_project", int, 0, "Project id (the number in /p/<id>)")
        loader.add_option("apiinv_key", str, "", "Your API key (Captures tab)")
        loader.add_option("apiinv_host", str, "", "Only forward this host, e.g. localhost:5000")
        loader.add_option("apiinv_sample", str, "1.0", "Share of requests to send, 0 to 1 (e.g. 0.2)")
        loader.add_option("apiinv_exclude", str, "", "Comma separated path patterns never sent")
        loader.add_option("apiinv_redact", bool, True, "Remove tokens, cookies and body values")
        loader.add_option("apiinv_responses", bool, True, "Send response bodies")
        loader.add_option("apiinv_batch", int, 500, "Send after this many events")
        loader.add_option("apiinv_interval", int, 300, "Or after this many seconds")

    def configure(self, updated):
        from mitmproxy import ctx
        o = ctx.options
        if not o.apiinv_project or not o.apiinv_key:
            return
        if self.fwd:
            self.fwd.close()
        self.policy = Policy(_to_float(o.apiinv_sample), o.apiinv_exclude.split(","), o.apiinv_host.split(","))
        self.redact, self.responses = o.apiinv_redact, o.apiinv_responses
        self.fwd = Forwarder(o.apiinv_server, o.apiinv_project, o.apiinv_key, "Live capture",
                             o.apiinv_batch, o.apiinv_interval)
        log.warning("API Inventory forwarder ready: %s", self.fwd.url)

    def response(self, flow):
        if not self.fwd or not flow.response:
            return
        req = flow.request
        names = {req.host_header.lower(), f"{req.host}:{req.port}".lower(), req.host.lower()}
        if not self.policy.allows(names, req.path.split("?")[0]):
            return
        self.fwd.add(flow_to_event(
            flow.request.method, flow.request.pretty_url, flow.response.status_code,
            dict(flow.request.headers.items()), flow.request.get_text(strict=False),
            dict(flow.response.headers.items()), flow.response.get_text(strict=False),
            timestamp="", redact=self.redact, keep_response_body=self.responses))

    def done(self):
        if self.fwd:
            self.fwd.close()


addons = [ApiInventoryForwarder()]
