from __future__ import annotations

import shutil
import socket
import subprocess
import sys
import threading
import time

import pytest

from evil_pinggy.pivots import (
    RELAY_SCRIPT,
    PivotEndpoint,
    build_relay_deploy_script,
)


class _EchoServer:
    def __init__(self) -> None:
        self._socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._socket.bind(("127.0.0.1", 0))
        self._socket.listen(8)
        self.port = self._socket.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._socket.accept()
            except OSError:
                break
            threading.Thread(target=self._echo, args=(conn,), daemon=True).start()

    def _echo(self, conn: socket.socket) -> None:
        try:
            while True:
                data = conn.recv(4096)
                if not data:
                    break
                conn.sendall(data)
        except OSError:
            pass
        finally:
            conn.close()

    def stop(self) -> None:
        self._stop.set()
        self._socket.close()


def _wait_until(predicate, timeout: float = 5.0, interval: float = 0.05) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()


def _socks5_echo_request(socks_port: int, dest_port: int, payload: bytes) -> bytes:
    client = socket.create_connection(("127.0.0.1", socks_port), timeout=5)
    client.settimeout(5)
    try:
        client.sendall(b"\x05\x01\x00")
        assert client.recv(2) == b"\x05\x00"
        request = b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + dest_port.to_bytes(2, "big")
        client.sendall(request)
        reply = client.recv(10)
        assert len(reply) == 10 and reply[0] == 5
        assert reply[1] == 0, f"SOCKS failure code {reply[1]}"
        client.sendall(payload)
        received = b""
        while len(received) < len(payload):
            block = client.recv(len(payload) - len(received))
            assert block, "echo connection closed early"
            received += block
        return received
    finally:
        client.close()


def _start_relay(endpoint: PivotEndpoint, token: str, lanes: int = 2, tls: bool = False):
    script_path = f"/tmp/pgx-relay-test-{endpoint.data_port}.py"
    with open(script_path, "w", encoding="utf-8") as handle:
        handle.write(RELAY_SCRIPT)
    args = [sys.executable, script_path, "127.0.0.1", str(endpoint.data_port), token, str(lanes)]
    if tls:
        args.append("1")
    return subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def test_pivot_endpoint_relays_socks5_end_to_end() -> None:
    token = "pivot-secret-token"
    endpoint = PivotEndpoint(token=token, connect_timeout=5.0, handshake_timeout=3.0)
    echo = _EchoServer()
    relay = _start_relay(endpoint, token)
    try:
        assert endpoint.wait_for_lane(10), "relay lane did not register"
        payload = b"pivot-echo-" * 128
        assert _socks5_echo_request(endpoint.socks_port, echo.port, payload) == payload
        stats = endpoint.stats()
        assert stats["socks_connections"] >= 1
        assert stats["lane_connections"] >= 1
        assert stats["bytes_client_to_target"] >= len(payload)
        assert stats["bytes_target_to_client"] >= len(payload)
        assert _wait_until(lambda: endpoint.stats()["active_socks"] == 0, timeout=5)
        assert endpoint.ready_lanes() >= 1
    finally:
        relay.terminate()
        relay.wait(timeout=5)
        endpoint.stop()
        echo.stop()


def test_pivot_endpoint_rejects_wrong_token() -> None:
    endpoint = PivotEndpoint(token="right-token", handshake_timeout=2.0)
    try:
        impostor = socket.create_connection(("127.0.0.1", endpoint.data_port), timeout=5)
        try:
            impostor.sendall(b"PGXPIVOT 1 wrong-token\n")
            time.sleep(0.3)
        finally:
            impostor.close()
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline and endpoint.stats()["rejected_lanes"] < 1:
            time.sleep(0.05)
        stats = endpoint.stats()
        assert stats["rejected_lanes"] >= 1
        assert stats["lanes_ready"] == 0
    finally:
        endpoint.stop()


def test_pivot_endpoint_handles_dead_lane_and_refused_target(monkeypatch) -> None:
    token = "dead-lane-token"
    endpoint = PivotEndpoint(token=token, connect_timeout=3.0, handshake_timeout=2.0)
    echo = _EchoServer()
    relay = _start_relay(endpoint, token, lanes=2)
    try:
        assert endpoint.wait_for_lane(10)
        # ask for a port with no listener
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.bind(("127.0.0.1", 0))
        closed_port = probe.getsockname()[1]
        probe.close()
        client = socket.create_connection(("127.0.0.1", endpoint.socks_port), timeout=5)
        try:
            client.settimeout(5)
            client.sendall(b"\x05\x01\x00")
            assert client.recv(2) == b"\x05\x00"
            request = (
                b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + closed_port.to_bytes(2, "big")
            )
            client.sendall(request)
            reply = client.recv(10)
            assert len(reply) == 10 and reply[1] != 0
        finally:
            client.close()
        # relay lanes reconnect and keep serving after the refusal
        assert endpoint.wait_for_lane(10)
        assert (
            _socks5_echo_request(endpoint.socks_port, echo.port, b"still-alive") == b"still-alive"
        )
        assert endpoint.stats()["errors"] >= 1
    finally:
        relay.terminate()
        relay.wait(timeout=5)
        endpoint.stop()
        echo.stop()


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl required for TLS lanes")
def test_pivot_endpoint_tls_lane() -> None:
    token = "tls-lane-token"
    endpoint = PivotEndpoint(
        token=token, encrypted=True, connect_timeout=5.0, handshake_timeout=4.0
    )
    echo = _EchoServer()
    relay = _start_relay(endpoint, token, lanes=1, tls=True)
    try:
        assert endpoint.wait_for_lane(10), "TLS relay lane did not register"
        assert _socks5_echo_request(endpoint.socks_port, echo.port, b"tls-echo") == b"tls-echo"
    finally:
        relay.terminate()
        relay.wait(timeout=5)
        endpoint.stop()
        echo.stop()


def test_deploy_script_is_valid_posix_shell() -> None:
    script = build_relay_deploy_script(
        "example.pinggy.link", 443, "tok'en", 3, "/tmp/.pgxpivot_test.py", transport="tls"
    )
    assert "PGXRELAY" in script
    assert "'tok'\"'\"'en'" in script
    assert "PLC" not in script
    completed = subprocess.run(
        ["sh", "-n"], input=script, capture_output=True, text=True, timeout=10, check=False
    )
    assert completed.returncode == 0, completed.stderr
