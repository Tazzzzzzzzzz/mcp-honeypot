import json
import threading

import pytest

from mcphoneypot.decoys import Decoys
from mcphoneypot.events import EventLog
from mcphoneypot.server import App, Request, Server

IP = "8.8.4.4"


@pytest.fixture
def decoys():
    return Decoys(b"a test secret that is long enough")


class Bench:
    """Drives App directly with a clock the test controls."""

    def __init__(self, decoys):
        self.decoys, self.events, self.now = decoys, [], 1_800_000_000.0
        self.app = App(decoys, self.events.append, clock=lambda: self.now)

    def http(self, method, path, body=b"", ip=IP, **headers):
        headers = {k.replace("_", "-"): v for k, v in headers.items()}
        return self.app.handle(Request(method, path, headers, body, ip))

    def rpc(self, method, params=None, gap=1.0, ip=IP, **headers):
        self.now += gap
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}})
        return json.loads(self.http("POST", "/mcp", body.encode(), ip, **headers).body)

    def call(self, tool, gap=1.0, ip=IP, **arguments):
        return self.rpc("tools/call", {"name": tool, "arguments": arguments}, gap, ip)


@pytest.fixture
def bench(decoys):
    return Bench(decoys)


@pytest.fixture
def live(decoys, tmp_path):
    log = tmp_path / "events.jsonl"
    server = Server(("127.0.0.1", 0), App(decoys, EventLog(log)))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address[1], log
    server.shutdown()
    server.server_close()
