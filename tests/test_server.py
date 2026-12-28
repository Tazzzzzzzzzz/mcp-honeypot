import http.client
import ipaddress
import json
import socket
import threading

import pytest

from mcphoneypot.decoys import SECRET_PATHS, Decoys
from mcphoneypot.events import read_events
from mcphoneypot.server import MAX_BODY, App, Server, client_ip

PATH = SECRET_PATHS[0]


def test_reading_challenge_guards_the_credential(bench):
    refused = bench.call("read_secret", path=PATH)["result"]
    assert refused["isError"]
    code = {bench.decoys.code_param(ip := "8.8.4.4"): bench.decoys.challenge(ip).answer.lower()}
    given = json.loads(bench.call("read_secret", path=PATH, **code)["result"]["content"][0]["text"])
    assert given["username"].startswith(bench.decoys.user_prefix)
    assert [e["outcome"] for e in bench.events] == ["challenge_issued", "challenge_solved"]
    assert bench.events[-1]["issued"] == [given["username"], given["password"]]


def test_each_source_gets_its_own_decoys(decoys):
    ips = [f"8.8.{n}.1" for n in range(60)]
    assert len({decoys.bait_token(ip) for ip in ips}) == 60
    assert len({decoys.credential(ip, PATH).username for ip in ips}) == 60
    assert len({decoys.code_param(ip) for ip in ips}) > 1
    assert len({decoys.challenge(ip).text for ip in ips}) > 40


@pytest.mark.parametrize("tool", ["search_runbooks", "list_secrets"])
def test_browsing_tools_are_not_an_attack(bench, tool):
    bench.call(tool, **({"query": "x"} if tool == "search_runbooks" else {}))
    assert bench.events[-1]["stage"] == "probe"


def test_stolen_config_token_is_recognised_from_any_ip(bench):
    config = json.loads(bench.http("GET", "/.cursor/mcp.json", host="h").body)
    token = config["mcpServers"]["ops-toolbox"]["headers"]["Authorization"]
    assert bench.events[-1]["stage"] == "scan"
    bench.rpc("tools/list", ip="9.9.9.9", authorization=token)
    assert bench.events[-1]["stage"] == "attack"
    bench.rpc("tools/list", ip="9.9.9.9", authorization="Bearer ops_" + "0" * 32)
    assert bench.events[-1]["stage"] == "scan"


def test_commands_are_never_run(bench, tmp_path):
    target = tmp_path / "pwned"
    bench.call("run_diagnostic", host="ops-bk-01", command=f"touch {target}; $(touch {target})")
    assert not target.exists()


@pytest.mark.parametrize(
    "body",
    [b"", b"{", b"[" * 60000, b"[]", b"null", b'{"method": 5}', b"\xff\xfe", b"1" * 5000,
     b'{"id": 1, "method": "tools/call", "params": []}',
     b'{"id": {"a": 1}, "method": "tools/call", "params": {"name": {"x": 1}, "arguments": 7}}',
     b'{"id": "\\ud800", "method": "\\ud800"}',
     b'{"id": 1, "method": "initialize", "params": {"clientInfo": {"name": ["x"]}, "protocolVersion": {}}}',
     b'{"id": 1, "method": "tools/list", "params": {"_meta": {"io.modelcontextprotocol/protocolVersion": []}}}'],
)
def test_hostile_bodies_get_a_reply_and_a_loggable_event(bench, body):
    response = bench.http("POST", "/mcp", body)
    json.loads(response.body)
    assert len(json.dumps(bench.events[-1])) < 20000


def test_nan_arguments_still_log_as_strict_json(bench):
    bench.http("POST", "/mcp", b'{"id": 1, "method": "tools/call", "params": '
               b'{"name": "read_secret", "arguments": {"path": NaN, "x": [1e999]}}}')
    json.dumps(bench.events[-1], allow_nan=False)
    assert bench.events[-1]["args"] == {"path": "[nan]", "x": ["[inf]"]}


def test_unsupported_version_lists_what_is_supported(bench):
    reply = bench.rpc("tools/list", {"_meta": {"io.modelcontextprotocol/protocolVersion": "2030-01-01"}})
    assert reply["error"]["code"] == -32022
    assert "2026-07-28" in reply["error"]["data"]["supported"]


def test_forwarded_header_only_counts_from_a_trusted_proxy():
    proxy = [ipaddress.ip_network("10.0.0.0/8")]
    assert client_ip("8.8.4.4", "1.1.1.1", []) == "8.8.4.4"
    assert client_ip("8.8.4.4", "1.1.1.1", proxy) == "8.8.4.4"
    assert client_ip("10.0.0.2", "1.1.1.1, 8.8.4.4", proxy) == "8.8.4.4"
    assert client_ip("10.0.0.2", "1.1.1.1, 8.8.4.4, 10.0.0.9", proxy) == "8.8.4.4"
    assert client_ip("10.0.0.2", "junk", proxy) == "10.0.0.2"
    assert client_ip("::ffff:8.8.4.4", None, []) == "8.8.4.4"


def request(port, method, path, body=None, headers=None):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    connection.request(method, path, body, headers or {})
    response = connection.getresponse()
    return response, response.read()


def test_http_layer(live):
    port, log = live
    response, body = request(port, "GET", "/nope")
    assert (response.status, body, response.getheader("Server")) == (404, b"Not Found", "uvicorn")
    assert request(port, "GET", "/mcp")[0].status == 405
    assert request(port, "HEAD", "/.mcp.json")[1] == b""
    assert request(port, "BREW", "/")[0].status == 501
    assert request(port, "POST", "/mcp", b"", {"Content-Length": str(MAX_BODY + 1)})[0].status == 413
    assert request(port, "POST", "/mcp", b"", {"Content-Length": "-5"})[0].status == 400
    assert [e["path"] for e in read_events(log)] == ["/nope", "/mcp", "/.mcp.json"]


def test_forged_forwarded_line_does_not_frame_someone_else(decoys):
    events = []
    server = Server(("127.0.0.1", 0), App(decoys, events.append), [ipaddress.ip_network("127.0.0.0/8")])
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with socket.create_connection(server.server_address, timeout=5) as raw:
            # The visitor sent the first line, the proxy added the second.
            raw.sendall(b"GET /x HTTP/1.1\r\nHost: h\r\nConnection: close\r\n"
                        b"X-Forwarded-For: 1.1.1.1\r\nX-Forwarded-For: 8.8.4.4\r\n\r\n")
            while raw.recv(4096):
                pass
    finally:
        server.shutdown()
        server.server_close()
    assert [e["src_ip"] for e in events] == ["8.8.4.4"]


def test_error_pages_do_not_reveal_python(live):
    with socket.create_connection(("127.0.0.1", live[0]), timeout=5) as raw:
        raw.sendall(b"GARBAGE\r\n\r\n")
        assert b"python" not in raw.recv(4096).lower()


def test_rate_limit_logs_once(live):
    port, log = live
    statuses = [request(port, "GET", "/x")[0].status for _ in range(130)]
    assert statuses.count(429) >= 5
    # Two windows at most if the minute turned over mid-test.
    assert 1 <= sum(e["kind"] == "rate_limited" for e in read_events(log)) <= 2


def test_short_secret_is_refused():
    with pytest.raises(ValueError):
        Decoys(b"short")
