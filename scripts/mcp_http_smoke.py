#!/usr/bin/env python3
"""Validate a running HTTP MCP endpoint end to end (sidecar deployment).

    python scripts/mcp_http_smoke.py http://127.0.0.1:8799/mcp

Starts a reverse-shell channel on the remote MCP server, connects a simulated target to the
public Pinggy endpoint, executes a command and stops the channel. Set PINGGY_MCP_HTTP_TOKEN
to send a bearer token.
"""

from __future__ import annotations

import asyncio
import os
import sys

from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

sys.path.insert(0, ".")
from tests.helpers import FakeTarget


def _structured(result) -> dict:
    if result.structuredContent:
        return result.structuredContent
    raise RuntimeError(f"no structured content: {result}")


async def run(url: str) -> None:
    token = os.environ.get("PINGGY_MCP_HTTP_TOKEN", "").strip()
    headers = {"Authorization": f"Bearer {token}"} if token else None
    async with (
        streamablehttp_client(url, headers=headers) as (read, write, _),
        ClientSession(read, write) as session,
    ):
        await session.initialize()
        tools = await session.list_tools()
        print(f"tools: {len(tools.tools)}")

        diag = _structured(await session.call_tool("pinggy_diagnostics", {}))
        print(f"diagnostics ok={diag['ok']} state={diag['state_dir']}")

        started = _structured(
            await session.call_tool("reverse_shell_start", {"transport": "tcp", "wait_seconds": 30})
        )
        channel_id = started["channel_id"]
        endpoint = started["endpoint"]
        print(f"channel={channel_id} endpoint={endpoint['host']}:{endpoint['port']}")

        target = FakeTarget(str(endpoint["host"]), int(endpoint["port"]))
        try:
            waited = _structured(
                await session.call_tool(
                    "shell_wait", {"channel_id": channel_id, "timeout_seconds": 20}
                )
            )
            session_id = waited["session"]["session_id"]
            executed = _structured(
                await session.call_tool(
                    "shell_execute",
                    {
                        "session_id": session_id,
                        "command": "printf 'http-sidecar-ok'; id -u",
                        "timeout_seconds": 30,
                    },
                )
            )
            print(f"execute={executed['output'].strip()!r} exit={executed['exit_code']}")
            assert "http-sidecar-ok" in executed["output"]
        finally:
            target.stop()
            await session.call_tool("reverse_shell_stop", {"channel_id": channel_id})
        print("PASS")


if __name__ == "__main__":
    asyncio.run(run(sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8799/mcp"))
