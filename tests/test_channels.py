from __future__ import annotations

import contextlib
import os
import secrets
import signal
import time
from pathlib import Path

import pytest

from evil_pinggy.channels import ChannelManager, ReverseShellChannel, _keeper_paths
from evil_pinggy.shells import ShellListener
from evil_pinggy.stores import utc_iso
from evil_pinggy.tunnels import TunnelManager, TunnelSpec
from tests.helpers import FakeTarget, wait_until


class _FakeTunnel:
    def __init__(
        self, tunnel_id: str, spec: TunnelSpec, endpoint: dict[str, object], deadline=None
    ):
        self.id = tunnel_id
        self.spec = spec
        self._endpoint = dict(endpoint)
        self._deadline = deadline
        self.stopped = False
        self.auto_renew = False
        self.renew_before_seconds = 60.0
        self._generation = 1
        self.renew_calls = 0

    def public_endpoint(self):
        return None if self.stopped else dict(self._endpoint)

    def wait_for_endpoint(self, timeout: float):
        return self.public_endpoint()

    def stop(self) -> None:
        self.stopped = True

    def snapshot(self) -> dict[str, object]:
        return {
            "tunnel_id": self.id,
            "kind": self.spec.kind,
            "state": "stopped" if self.stopped else "active",
            "endpoint": self.public_endpoint(),
            "url_generation": self._generation,
            "recent_lines": [],
        }

    def renew_deadline(self):
        return self._deadline

    def renew_due_in(self):
        return None if self._deadline is None else self._deadline - time.time()

    def renew(self) -> bool:
        self.renew_calls += 1
        return True

    def wait_for_generation(self, previous: int, timeout: float) -> bool:
        return self.renew_calls > 0


class _FakeTunnels:
    def __init__(self, listener_port: int, *, fail_start: bool = False) -> None:
        self.listener_port = listener_port
        self.tunnels: list[_FakeTunnel] = []
        self.fail_start = fail_start
        self.hosts = ("127.0.0.1", "localhost")

    def start(
        self,
        spec: TunnelSpec,
        *,
        auto_reconnect: bool = True,
        auto_renew: bool = True,
        renew_before_seconds: float = 120.0,
        wait_seconds: float = 25.0,
    ) -> _FakeTunnel:
        if self.fail_start:
            raise RuntimeError("simulated tunnel failure")
        index = len(self.tunnels) + 1
        host = self.hosts[(index - 1) % len(self.hosts)]
        endpoint = {
            "scheme": spec.kind,
            "host": host,
            "port": self.listener_port,
            "url": f"{spec.kind}://{host}:{self.listener_port}",
        }
        tunnel = _FakeTunnel(f"tn-fake-{index}", spec, endpoint)
        self.tunnels.append(tunnel)
        return tunnel

    def stop(self, tunnel_id: str):
        for tunnel in self.tunnels:
            if tunnel.id == tunnel_id:
                tunnel.stop()
                return tunnel.snapshot()
        raise KeyError(tunnel_id)


def _cleanup_keeper(channel_id: str) -> None:
    paths = _keeper_paths(channel_id)
    pid_file = Path(paths["pid"])
    if pid_file.exists():
        with contextlib.suppress(OSError, ValueError):
            pid = int(pid_file.read_text(encoding="utf-8").strip())
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(pid, signal.SIGTERM)
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.kill(pid, signal.SIGTERM)
    for key in ("script", "config", "pid"):
        with contextlib.suppress(OSError):
            Path(paths[key]).unlink()


def _build_channel(
    manager: ChannelManager,
    listener: ShellListener,
    channel_id: str,
    fake_tunnels: _FakeTunnels,
    *,
    token: str | None = None,
    deadline: float | None = None,
) -> tuple[ReverseShellChannel, _FakeTunnel]:
    spec = TunnelSpec(kind="tcp", local_port=listener.port, token=token)
    endpoint = {
        "scheme": "tcp",
        "host": "127.0.0.1",
        "port": listener.port,
        "url": f"tcp://127.0.0.1:{listener.port}",
    }
    old_tunnel = _FakeTunnel("tn-old", spec, endpoint, deadline=deadline)
    fake_tunnels.tunnels.append(old_tunnel)
    channel = ReverseShellChannel(
        id=channel_id,
        transport="tcp",
        listener=listener,
        tunnel=old_tunnel,  # type: ignore[arg-type]
        created_at=time.time(),
        initial_endpoint=endpoint,
        auto_renew=True,
        renew_before_seconds=60.0,
    )
    channel.history.append(
        {"tunnel_id": old_tunnel.id, "endpoint": endpoint, "at": utc_iso(), "reason": "start"}
    )
    manager._channels[channel_id] = channel
    return channel, old_tunnel


def _manager_with_listener(listener: ShellListener) -> ChannelManager:
    manager = ChannelManager(TunnelManager())
    channel = ReverseShellChannel(
        id="rs-test",
        transport="tcp",
        listener=listener,
        tunnel=object(),  # type: ignore[arg-type]
        created_at=time.time(),
        initial_endpoint=None,
    )
    manager._channels[channel.id] = channel
    return manager


def test_find_live_session_auto_resumes_unique_successor() -> None:
    listener = ShellListener(port=0)
    manager = _manager_with_listener(listener)
    try:
        first_target = FakeTarget("127.0.0.1", listener.port)
        session_one = listener.wait_for_session(0, 10)
        assert session_one is not None
        try:
            assert manager.find_live_session(session_one.id) == (session_one, None)
            epoch, _ = listener.epoch_and_sessions()
        finally:
            first_target.stop()
        assert wait_until(lambda: not session_one.alive, timeout=5)
        with pytest.raises(RuntimeError, match="no reconnected target"):
            manager.find_live_session(session_one.id)

        second_target = FakeTarget("127.0.0.1", listener.port)
        try:
            session_two = listener.wait_for_session(epoch, 10)
            assert session_two is not None
            live, resumed_from = manager.find_live_session(session_one.id)
            assert live.id == session_two.id
            assert resumed_from == session_one.id

            third_target = FakeTarget("127.0.0.1", listener.port)
            try:
                assert wait_until(lambda: len(listener.alive_sessions()) == 2, timeout=5)
                with pytest.raises(RuntimeError, match="multiple live sessions"):
                    manager.find_live_session(session_one.id)
            finally:
                third_target.stop()
        finally:
            second_target.stop()
    finally:
        listener.stop()


def test_find_live_session_unknown_id_raises_key_error() -> None:
    listener = ShellListener(port=0)
    manager = _manager_with_listener(listener)
    try:
        with pytest.raises(KeyError):
            manager.find_live_session("sh-does-not-exist")
    finally:
        listener.stop()


def test_free_tier_migration_uses_keeper_and_updates_on_next_renew() -> None:
    channel_id = "rs-mig" + secrets.token_hex(2)
    listener = ShellListener(port=0)
    fake_tunnels = _FakeTunnels(listener.port)
    manager = ChannelManager(fake_tunnels)  # type: ignore[arg-type]
    channel, old_tunnel = _build_channel(
        manager, listener, channel_id, fake_tunnels, deadline=time.time() + 3600
    )
    first_target = FakeTarget("127.0.0.1", listener.port)
    try:
        session_one = listener.wait_for_session(0, 10)
        assert session_one is not None
        assert session_one.execute("cd /tmp && pwd", timeout=10)["output"].strip() == "/tmp"

        _, renewal = manager.renew(channel_id, wait_seconds=20)
        assert renewal["renewed"] is True, renewal
        assert renewal["migrated"] is True, renewal
        assert renewal["mode"] == "migration"
        assert renewal["methods"][session_one.id] == "keeper_launch"
        assert old_tunnel.stopped is True
        assert channel.tunnel is not old_tunnel
        new_session_id = renewal["new_sessions"][0]
        new_session = listener.find(new_session_id)
        assert new_session.alive
        assert new_session.execute("pwd", timeout=10)["output"].strip() == "/tmp"

        # the old payload connection dies when its tunnel closes
        first_target.stop()
        assert wait_until(lambda: not session_one.alive, timeout=5)
        live, resumed = manager.find_live_session(session_one.id)
        assert live.id == new_session_id
        assert resumed == session_one.id

        second_tunnel = channel.tunnel
        _, renewal_two = manager.renew(channel_id, wait_seconds=20)
        assert renewal_two["renewed"] is True, renewal_two
        assert renewal_two["migrated"] is True, renewal_two
        assert renewal_two["methods"][new_session_id] == "keeper_update"
        newer_id = renewal_two["new_sessions"][0]
        assert newer_id != new_session_id
        assert second_tunnel.stopped is True
        assert wait_until(lambda: not new_session.alive, timeout=5)
        live_two, resumed_two = manager.find_live_session(new_session_id)
        assert live_two.id == newer_id
        assert resumed_two == new_session_id
        history_reasons = [entry["reason"] for entry in channel.history]
        assert history_reasons[-2:] == ["migration", "migration"]
    finally:
        first_target.stop()
        listener.stop()
        _cleanup_keeper(channel_id)


def test_renew_without_sessions_swaps_tunnel() -> None:
    channel_id = "rs-swp" + secrets.token_hex(2)
    listener = ShellListener(port=0)
    fake_tunnels = _FakeTunnels(listener.port)
    manager = ChannelManager(fake_tunnels)  # type: ignore[arg-type]
    channel, old_tunnel = _build_channel(
        manager, listener, channel_id, fake_tunnels, deadline=time.time() + 3600
    )
    try:
        _, renewal = manager.renew(channel_id, wait_seconds=10)
        assert renewal == {
            **renewal,
            "renewed": True,
            "migrated": False,
            "mode": "swap",
        }
        assert old_tunnel.stopped is True
        assert channel.tunnel is fake_tunnels.tunnels[-1]
        assert channel.history[-1]["reason"] == "swap"
        assert channel.snapshot(include_payloads=False)["renewal_mode"] == "migration"
    finally:
        listener.stop()


def test_auto_renew_watcher_triggers_before_expiry() -> None:
    channel_id = "rs-wat" + secrets.token_hex(2)
    listener = ShellListener(port=0)
    fake_tunnels = _FakeTunnels(listener.port)
    manager = ChannelManager(fake_tunnels)  # type: ignore[arg-type]
    channel, old_tunnel = _build_channel(
        manager, listener, channel_id, fake_tunnels, deadline=time.time() - 1
    )
    manager._start_renewer(channel)
    try:
        assert wait_until(lambda: channel.tunnel is not old_tunnel, timeout=8)
        assert old_tunnel.stopped is True
        assert any(entry["reason"] == "swap" for entry in channel.history)
        snapshot = channel.snapshot(include_payloads=False)
        assert snapshot["auto_renew"] is True
        assert snapshot["tunnel_id"] == fake_tunnels.tunnels[-1].id
    finally:
        manager._stop_renewer(channel_id)
        listener.stop()


def test_pro_token_channel_uses_in_place_tunnel_renew() -> None:
    channel_id = "rs-pro" + secrets.token_hex(2)
    listener = ShellListener(port=0)
    fake_tunnels = _FakeTunnels(listener.port)
    manager = ChannelManager(fake_tunnels)  # type: ignore[arg-type]
    channel, old_tunnel = _build_channel(
        manager, listener, channel_id, fake_tunnels, token="pgTESTTOKEN123456"
    )
    try:
        assert channel.renewal_mode == "tunnel"
        _, renewal = manager.renew(channel_id, wait_seconds=10)
        assert renewal["renewed"] is True
        assert renewal["mode"] == "tunnel_renew"
        assert old_tunnel.renew_calls == 1
        assert old_tunnel.stopped is False
        assert channel.tunnel is old_tunnel
    finally:
        listener.stop()


def test_renewal_failure_keeps_old_tunnel() -> None:
    channel_id = "rs-fail" + secrets.token_hex(2)
    listener = ShellListener(port=0)
    fake_tunnels = _FakeTunnels(listener.port, fail_start=True)
    manager = ChannelManager(fake_tunnels)  # type: ignore[arg-type]
    channel, old_tunnel = _build_channel(
        manager, listener, channel_id, fake_tunnels, deadline=time.time() + 3600
    )
    try:
        _, renewal = manager.renew(channel_id, wait_seconds=5)
        assert renewal["renewed"] is False
        assert renewal["mode"] == "failed"
        assert any("simulated tunnel failure" in str(err) for err in renewal["errors"])
        assert old_tunnel.stopped is False
        assert channel.tunnel is old_tunnel
    finally:
        listener.stop()


def test_renew_without_sessions_fails_cleanly_when_replacement_tunnel_fails() -> None:
    channel_id = "rs-fail2" + secrets.token_hex(2)
    listener = ShellListener(port=0)
    fake_tunnels = _FakeTunnels(listener.port, fail_start=True)
    manager = ChannelManager(fake_tunnels)  # type: ignore[arg-type]
    channel, old_tunnel = _build_channel(manager, listener, channel_id, fake_tunnels)
    try:
        _, renewal = manager.renew(channel_id, wait_seconds=5)
        assert renewal["renewed"] is False
        assert channel.tunnel is old_tunnel
        assert old_tunnel.stopped is False
    finally:
        listener.stop()
