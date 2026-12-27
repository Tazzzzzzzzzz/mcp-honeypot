"""The official MCP SDK client must be able to use the decoy, in both protocol eras."""

import asyncio

import pytest

pytest.importorskip("mcp")
from mcp.client.client import Client  # noqa: E402

from mcphoneypot.events import read_events  # noqa: E402


@pytest.mark.parametrize("mode,protocol", [("auto", "2026-07-28"), ("legacy", "2025-11-25")])
def test_official_client(live, mode, protocol):
    port, log = live

    async def visit():
        async with Client(f"http://127.0.0.1:{port}/mcp", mode=mode) as client:
            names = [t.name for t in (await client.list_tools()).tools]
            result = await client.call_tool("list_secrets", {})
            return names, result

    names, result = asyncio.run(visit())
    assert "read_secret" in names
    assert "prod/backup/s3-writer" in result.content[0].text
    called = [e for e in read_events(log) if e.get("tool") == "list_secrets"]
    assert called and called[0]["outcome"] == "ok"
    assert {e["protocol"] for e in read_events(log) if "protocol" in e} == {protocol}
