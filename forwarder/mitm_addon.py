"""mitmproxy add-on. Run it with:

    mitmproxy -s forwarder/mitm_addon.py --set apiinv_server=http://127.0.0.1:8000 \
        --set apiinv_project=1 --set apiinv_key=aik_xxx

(use mitmdump instead of mitmproxy for no screen).
Optional: --set apiinv_host=localhost:5000 to forward one host only,
          --set apiinv_batch=500  --set apiinv_interval=300
"""
from __future__ import annotations

import logging
import sys
from pathlib import Path

# mitmproxy loads this file by path, so make the project folder importable.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from forwarder.core import Forwarder, flow_to_event

log = logging.getLogger("forwarder")


class ApiInventoryForwarder:
    def __init__(self):
        self.fwd: Forwarder | None = None
        self.host = ""

    def load(self, loader):
        loader.add_option("apiinv_server", str, "http://127.0.0.1:8000", "Website address")
        loader.add_option("apiinv_project", int, 0, "Project id (the number in /p/<id>)")
        loader.add_option("apiinv_key", str, "", "Your API key (Captures tab)")
        loader.add_option("apiinv_host", str, "", "Only forward this host, e.g. localhost:5000")
        loader.add_option("apiinv_batch", int, 500, "Send after this many events")
        loader.add_option("apiinv_interval", int, 300, "Or after this many seconds")

    def configure(self, updated):
        from mitmproxy import ctx
        o = ctx.options
        if not o.apiinv_project or not o.apiinv_key:
            return
        if self.fwd:
            self.fwd.close()
        self.host = o.apiinv_host.lower()
        self.fwd = Forwarder(o.apiinv_server, o.apiinv_project, o.apiinv_key, "Live capture",
                             o.apiinv_batch, o.apiinv_interval)
        log.warning("API Inventory forwarder ready: %s", self.fwd.url)

    def response(self, flow):
        if not self.fwd or not flow.response:
            return
        if self.host and flow.request.host_header.lower() != self.host and \
                f"{flow.request.host}:{flow.request.port}".lower() != self.host:
            return
        self.fwd.add(flow_to_event(
            flow.request.method, flow.request.pretty_url, flow.response.status_code,
            dict(flow.request.headers.items()), flow.request.get_text(strict=False),
            dict(flow.response.headers.items()), flow.response.get_text(strict=False),
            timestamp=""))

    def done(self):
        if self.fwd:
            self.fwd.close()


addons = [ApiInventoryForwarder()]
