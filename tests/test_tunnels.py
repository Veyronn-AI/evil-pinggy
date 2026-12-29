from __future__ import annotations

import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from evil_pinggy import tunnels as tunnels_module
from evil_pinggy.tunnels import (
    Tunnel,
    TunnelManager,
    TunnelSpec,
    build_ssh_command,
    endpoint_from_urls,
    parse_tunnel_line,
    sanitized_command,
)
from tests.helpers import wait_until


def test_free_tcp_command_shape() -> None:
    spec = TunnelSpec(kind="tcp", local_port=45999)
    command = build_ssh_command(spec, Path("/tmp/known_hosts"))
    assert command[0] == "ssh"
    assert command[-1] == "tcp@free.pinggy.io"
    assert command[command.index("-R") + 1] == "0:127.0.0.1:45999"
    assert "PreferredAuthentications=none" in command
    assert "BatchMode=yes" in command
    assert "-T" in command


def test_free_http_command_omits_username() -> None:
    command = build_ssh_command(TunnelSpec(kind="http", local_port=8000), Path("/tmp/kh"))
    assert command[-1] == "free.pinggy.io"


def test_pro_tcp_command_uses_token_username() -> None:
    token = "pgTESTTOKEN123456"
    command = build_ssh_command(
        TunnelSpec(kind="tcp", local_port=4444, token=token), Path("/tmp/kh")
    )
    assert command[-1] == f"{token}+tcp@pro.pinggy.io"
    assert token not in sanitized_command(
        command, TunnelSpec(kind="tcp", local_port=4444, token=token)
    )


def test_pro_http_command_uses_bare_token() -> None:
    token = "pgTESTTOKEN123456"
    command = build_ssh_command(
        TunnelSpec(kind="http", local_port=8080, token=token), Path("/tmp/kh")
    )
    assert command[-1] == f"{token}@pro.pinggy.io"


def test_whitelist_is_appended_as_remote_command() -> None:
    spec = TunnelSpec(
        kind="tcp",
        local_port=4444,
        ip_whitelist=("203.0.113.7", "10.0.0.0/8"),
    )
    command = build_ssh_command(spec, Path("/tmp/kh"))
    assert command[-2] == "tcp@free.pinggy.io"
    assert command[-1] == "w:203.0.113.7,10.0.0.0/8"


def test_parse_live_output_samples() -> None:
    tcp = parse_tunnel_line("tcp://kymcb-104-28-227-172.run.pinggy-free.link:34349")
    assert tcp == {
        "kind": "tcp",
        "url": "tcp://kymcb-104-28-227-172.run.pinggy-free.link:34349",
        "host": "kymcb-104-28-227-172.run.pinggy-free.link",
        "port": 34349,
    }
    tls = parse_tunnel_line("tls://bwubc-104-28-227-172.run.pinggy-free.link")
    assert tls is not None and tls["port"] == 443
    https = parse_tunnel_line("https://calfp-104-28-227-172.run.pinggy-free.link")
    assert https == {"kind": "http", "url": "https://calfp-104-28-227-172.run.pinggy-free.link"}


def test_marketing_lines_are_ignored() -> None:
    assert parse_tunnel_line("https://dashboard.pinggy.io") is None
    assert (
        parse_tunnel_line(
            "Your tunnel will expire in 60 minutes. Upgrade to Pinggy Pro: https://dashboard.pinggy.io"
        )
        is None
    )


def test_endpoint_selection() -> None:
    urls = [
        "https://calfp-104-28-227-172.run.pinggy-free.link",
        "https://uxvfg-104-28-227-172.free.pinggy.net",
    ]
    assert endpoint_from_urls(urls, "http") == {
        "scheme": "https",
        "url": urls[0],
    }
    tcp_endpoint = endpoint_from_urls(
        ["tcp://yubqc-104-28-227-172.run.pinggy-free.link:34889"], "tcp"
    )
    assert tcp_endpoint is not None and tcp_endpoint["port"] == 34889


def test_tunnel_ingest_sets_url_and_expiry() -> None:
    tunnel = Tunnel(TunnelSpec(kind="tcp", local_port=4444))
    tunnel._ingest("You are not authenticated.")
    tunnel._ingest("Your tunnel will expire in 60 minutes. Upgrade to Pinggy Pro.")
    tunnel._ingest("tcp://test-1-2-3-4.run.pinggy-free.link:35123")
    snapshot = tunnel.snapshot()
    assert snapshot["state"] == "active"
    assert snapshot["endpoint"] == {
        "scheme": "tcp",
        "host": "test-1-2-3-4.run.pinggy-free.link",
        "port": 35123,
        "url": "tcp://test-1-2-3-4.run.pinggy-free.link:35123",
    }
    assert snapshot["url_generation"] == 1
    assert 3500 < snapshot["expires_in_seconds"] <= 3600


def test_tunnel_pro_rejects_malformed_token() -> None:
    spec = TunnelSpec(kind="tcp", local_port=4444, token="bad token with spaces")
    try:
        spec.validate()
    except ValueError as exc:
        assert "token" in str(exc)
    else:
        raise AssertionError("invalid token was accepted")


def test_wait_for_url_scheme_filter_waits_for_https() -> None:
    tunnel = Tunnel(TunnelSpec(kind="http", local_port=8000))
    tunnel._ingest("http://plain-1-2-3-4.run.pinggy-free.link")
    started = time.monotonic()
    delayed = threading.Thread(
        target=lambda: (
            time.sleep(0.25),
            tunnel._ingest("https://secure-1-2-3-4.run.pinggy-free.link"),
        ),
        daemon=True,
    )
    delayed.start()
    urls = tunnel.wait_for_url(5, scheme="https://")
    elapsed = time.monotonic() - started
    delayed.join(timeout=2)
    assert any(url.startswith("https://") for url in urls)
    assert elapsed >= 0.2


def test_tunnel_manager_cleans_up_failed_start(monkeypatch) -> None:
    def _fail_spawn(self):
        raise FileNotFoundError("ssh binary missing")

    monkeypatch.setattr(tunnels_module.Tunnel, "_spawn", _fail_spawn)
    manager = TunnelManager()
    with pytest.raises(RuntimeError, match="tunnel failed to start") as error:
        manager.start(TunnelSpec(kind="tcp", local_port=4444), wait_seconds=2)
    assert "ssh binary missing" in str(error.value)
    assert manager.list(include_stopped=True) == []
    assert manager.stop_all() == 0


def test_url_history_is_bounded() -> None:
    tunnel = Tunnel(TunnelSpec(kind="tcp", local_port=4444))
    for index in range(80):
        tunnel._ingest(f"tcp://host-{index}.run.pinggy-free.link:{40000 + index}")
    snapshot = tunnel.snapshot()
    assert len(snapshot["url_history"]) == 10
    assert tunnel._url_history.maxlen == 64
    assert snapshot["url_generation"] == 1


def test_snapshot_exposes_auto_renew_fields() -> None:
    tunnel = Tunnel(
        TunnelSpec(kind="tcp", local_port=4444), auto_renew=True, renew_before_seconds=90
    )
    tunnel._ingest("Your tunnel will expire in 60 minutes. Upgrade to Pinggy Pro.")
    snapshot = tunnel.snapshot()
    assert snapshot["auto_renew"] is True
    assert snapshot["renew_before_seconds"] == 90
    assert snapshot["renew_at"] is not None
    assert snapshot["consecutive_failures"] == 0


def test_auto_renew_signals_process_before_expiry() -> None:
    tunnel = Tunnel(
        TunnelSpec(kind="tcp", local_port=4444), auto_renew=True, renew_before_seconds=15
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(60)"], start_new_session=True
    )
    tunnel._proc = proc
    try:
        with tunnel._cond:
            tunnel._expires_at = time.time() - 1
        tunnel._renew_thread.start()
        assert wait_until(lambda: proc.poll() is not None, timeout=5), "renew did not signal ssh"
        kinds = [event["kind"] for event in tunnel.snapshot()["events"]]
        assert "auto_renew" in kinds
    finally:
        tunnel._stop.set()
        with tunnel._cond:
            tunnel._cond.notify_all()
        tunnel._renew_thread.join(timeout=3)
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=2)
        tunnel._close_log()


def test_renew_requests_new_epoch_without_process() -> None:
    tunnel = Tunnel(TunnelSpec(kind="tcp", local_port=4444), auto_renew=False)
    assert tunnel.renew() is False
    kinds = [event["kind"] for event in tunnel.snapshot()["events"]]
    assert "renew_requested" in kinds


def test_transient_spawn_failure_retries_forever(monkeypatch) -> None:
    calls = {"count": 0}

    def flaky_spawn(self):
        calls["count"] += 1
        if calls["count"] <= 2:
            raise RuntimeError("temporary ssh failure")
        return subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(10)"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )

    monkeypatch.setattr(tunnels_module.Tunnel, "_spawn", flaky_spawn)
    tunnel = Tunnel(TunnelSpec(kind="tcp", local_port=4444), auto_reconnect=True, auto_renew=False)
    tunnel.start()
    try:
        assert wait_until(lambda: calls["count"] >= 3, timeout=10)
        snapshot = tunnel.snapshot()
        assert snapshot["state"] != "error"
        assert snapshot["consecutive_failures"] == 0
        assert snapshot["reconnect_count"] >= 2
        assert any(event["kind"] == "spawn_failed" for event in snapshot["events"])
    finally:
        tunnel.stop()
    assert calls["count"] >= 3


def test_wait_for_generation_sees_next_epoch() -> None:
    tunnel = Tunnel(TunnelSpec(kind="tcp", local_port=4444))
    tunnel._ingest("tcp://first.run.pinggy-free.link:40001")
    assert tunnel.snapshot()["url_generation"] == 1
    assert tunnel.wait_for_generation(0, 0.1) is True
    assert tunnel.wait_for_generation(1, 0.05) is False
    with tunnel._cond:
        tunnel._urls = []
        tunnel._epoch_urls_seen = 0
    tunnel._ingest("tcp://second.run.pinggy-free.link:40002")
    assert tunnel.wait_for_generation(1, 0.1) is True
    assert tunnel.snapshot()["url_generation"] == 2
