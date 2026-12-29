#!/usr/bin/env python3
"""End-to-end smoke test through the real Pinggy network.

Starts a channel, connects a simulated target to the public endpoint (out through Pinggy and
back into the local listener), runs commands and moves a file. Requires outbound SSH/443.

    .venv/bin/python scripts/live_smoke.py
    .venv/bin/python scripts/live_smoke.py tls
"""

from __future__ import annotations

import os
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("PINGGY_MCP_STATE_DIR", tempfile.mkdtemp(prefix="pinggy-live-"))

from evil_pinggy.channels import ChannelManager
from evil_pinggy.tunnels import TunnelManager
from tests.helpers import FakeTarget


def run(transport: str) -> None:
    channels = ChannelManager(TunnelManager())
    channel = channels.start(transport=transport, wait_seconds=30)
    try:
        endpoint = channel.endpoint()
        assert endpoint, "no endpoint"
        host, port = str(endpoint["host"]), int(endpoint["port"])
        print(f"[{transport}] public endpoint: {host}:{port}")
        payloads = channel.payloads()
        sample = next(iter(payloads.values()))
        print(f"[{transport}] payload sample: {sample['command'][:120]}...")

        target = FakeTarget(
            host,
            port,
            encrypted=(transport == "tls"),
            server_hostname=host,
        )
        try:
            session = channel.listener.wait_for_session(0, 20)
            assert session is not None, "target did not reach the listener"
            print(f"[{transport}] caught session {session.id} from {session.peer}")

            result = session.execute("printf 'live-ok'; id -u; uname -s", timeout=30)
            print(
                f"[{transport}] execute exit={result['exit_code']} output={result['output'].strip()!r}"
            )
            assert "live-ok" in str(result["output"])

            source = Path(tempfile.mkdtemp(prefix="pgx-live-")) / "loot.bin"
            payload = os.urandom(3000)
            source.write_bytes(payload)
            remote = f"/tmp/pgx-live-{os.getpid()}.bin"
            uploaded = session.upload(source, remote, chunk_bytes=1024)
            print(f"[{transport}] upload verified={uploaded['verified']} bytes={uploaded['bytes']}")

            destination = source.parent / "returned.bin"
            downloaded = session.download(remote, destination, max_bytes=1024 * 1024)
            assert destination.read_bytes() == payload
            print(f"[{transport}] download verified bytes={downloaded['bytes']}")
            session.execute(f"rm -f {remote}", timeout=10)
            print(f"[{transport}] PASS")
        finally:
            target.stop()
    finally:
        channel.stop()
        time.sleep(0.5)


if __name__ == "__main__":
    transport_name = sys.argv[1] if len(sys.argv) > 1 else "tcp"
    run(transport_name)
