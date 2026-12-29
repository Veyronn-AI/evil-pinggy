#!/usr/bin/env python3
"""Verify the listener survives a tunnel drop and the endpoint rotates.

Kills the SSH tunnel process behind a live channel, waits for the automatic reconnect, then
delivers a new payload/session to the new endpoint. Requires outbound SSH/443.

    .venv/bin/python scripts/reconnect_smoke.py
"""

from __future__ import annotations

import os
import signal
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("PINGGY_MCP_STATE_DIR", tempfile.mkdtemp(prefix="pinggy-reconnect-"))

from evil_pinggy.channels import ChannelManager
from evil_pinggy.tunnels import TunnelManager
from tests.helpers import FakeTarget


def wait_for(predicate, timeout: float = 40.0, interval: float = 0.2) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()


def main() -> None:
    channels = ChannelManager(TunnelManager())
    channel = channels.start(transport="tcp", wait_seconds=30)
    try:
        first = channel.endpoint()
        assert first, "no initial endpoint"
        print(f"initial endpoint: {first['host']}:{first['port']}")

        process = channel.tunnel._proc
        assert process is not None, "tunnel process missing"
        os.killpg(process.pid, signal.SIGTERM)
        print("killed ssh process; waiting for reconnect...")

        generation = int(channel.tunnel.snapshot()["url_generation"])
        reconnected = wait_for(
            lambda: (
                int(channel.tunnel.snapshot()["url_generation"]) > generation
                and channel.endpoint() is not None
            ),
            timeout=45,
        )
        assert reconnected, "tunnel did not reconnect"

        second = channel.endpoint()
        assert second, "no endpoint after reconnect"
        print(f"new endpoint: {second['host']}:{second['port']}")
        assert (second["host"], second["port"]) != (first["host"], first["port"])

        status = channel.snapshot(include_payloads=False)
        assert status["endpoint_rotated"] is True, status
        assert status["listener"]["state"] == "listening"

        epoch, _ = channel.listener.epoch_and_sessions()
        target = FakeTarget(str(second["host"]), int(second["port"]))
        try:
            session = channel.listener.wait_for_session(epoch, 20)
            assert session is not None, "new target did not reach the listener"
            result = session.execute("printf 'reconnect-ok'", timeout=30)
            assert "reconnect-ok" in str(result["output"])
            print("reconnect-ok: new session works on the rotated endpoint")
        finally:
            target.stop()
        print("PASS")
    finally:
        channel.stop()
        time.sleep(0.3)


if __name__ == "__main__":
    main()
