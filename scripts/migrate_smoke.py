#!/usr/bin/env python3
"""Verify free-tier zero-downtime migration through the real Pinggy network.

Starts a free TCP channel, connects a simulated target, forces the expiry timer into the past so
the channel watcher triggers auto migration, and verifies the shell moves to a second tunnel via
the target-side keeper (and again via keeper_update on a second renewal) with cwd restored and
the old session id auto-resuming. Requires outbound SSH/443.

    .venv/bin/python scripts/migrate_smoke.py
"""

from __future__ import annotations

import contextlib
import os
import signal
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("PINGGY_MCP_STATE_DIR", tempfile.mkdtemp(prefix="evil-pinggy-migrate-"))

from evil_pinggy.channels import ChannelManager, _keeper_paths
from evil_pinggy.tunnels import TunnelManager
from tests.helpers import FakeTarget


def _wait_until(predicate, timeout: float, interval: float = 0.4) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()


def _cleanup_keeper(channel_id: str) -> None:
    paths = _keeper_paths(channel_id)
    pid_file = Path(paths["pid"])
    if pid_file.exists():
        with contextlib.suppress(Exception):
            pid = int(pid_file.read_text(encoding="utf-8").strip())
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(pid, signal.SIGTERM)
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.kill(pid, signal.SIGTERM)
    for key in ("script", "config", "pid"):
        with contextlib.suppress(OSError):
            Path(paths[key]).unlink()


def _force_expiry(channel) -> None:
    with channel.tunnel._cond:
        channel.tunnel._expires_at = time.time() - 1
        channel.tunnel._cond.notify_all()


def _migration_count(channel) -> int:
    return len(
        [
            entry
            for entry in channel.snapshot(include_payloads=False)["tunnel_history"]
            if entry["reason"] == "migration"
        ]
    )


def main() -> None:
    tunnels = TunnelManager()
    channels = ChannelManager(tunnels)
    channel = channels.start(
        transport="tcp", wait_seconds=30, auto_renew=True, renew_before_seconds=60
    )
    target: FakeTarget | None = None
    try:
        endpoint = channel.endpoint()
        assert endpoint, "no initial endpoint"
        print(
            f"initial endpoint: {endpoint['host']}:{endpoint['port']} mode={channel.renewal_mode}"
        )
        target = FakeTarget(str(endpoint["host"]), int(endpoint["port"]))
        session = channel.listener.wait_for_session(0, 20)
        assert session is not None, "target did not connect"
        session.execute("cd /tmp && pwd", timeout=15)
        old_session_id = session.id
        print(f"session: {old_session_id}")

        _force_expiry(channel)
        assert _wait_until(lambda: _migration_count(channel) >= 1, timeout=60), "no auto migration"
        assert _wait_until(lambda: not session.alive, timeout=15), "old session stayed open"
        live, resumed_from = channels.find_live_session(old_session_id)
        assert resumed_from == old_session_id and live.id != old_session_id
        cwd = live.execute("pwd", timeout=10)["output"].strip()
        assert cwd == "/tmp", f"cwd not restored: {cwd!r}"
        print(f"auto migration #1: {old_session_id} -> {live.id} (cwd restored)")

        first_new_id = live.id
        _force_expiry(channel)
        assert _wait_until(lambda: _migration_count(channel) >= 2, timeout=60), (
            "no second migration"
        )
        assert _wait_until(lambda: not live.alive, timeout=15), "keeper session stayed open"
        live_two, resumed_two = channels.find_live_session(first_new_id)
        assert resumed_two == first_new_id and live_two.id != first_new_id
        assert live_two.execute("pwd", timeout=10)["output"].strip() == "/tmp"
        print(f"keeper_update migration #2: {first_new_id} -> {live_two.id}")
        snapshot = channel.snapshot(include_payloads=False)
        print(
            "tunnel history:",
            [(entry["reason"], entry["tunnel_id"]) for entry in snapshot["tunnel_history"]],
        )
        assert snapshot["tunnel_id"] == channel.tunnel.id
        print("PASS")
    finally:
        _cleanup_keeper(channel.id)
        if target is not None:
            target.stop()
        channels.shutdown()
        tunnels.shutdown()


if __name__ == "__main__":
    main()
