"""Simulated target: bridges a real shell process to a TCP or TLS socket."""

from __future__ import annotations

import contextlib
import os
import socket
import ssl
import subprocess
import threading
import time


class FakeTarget:
    def __init__(
        self,
        host: str,
        port: int,
        encrypted: bool = False,
        shell: str = "/bin/sh",
        shell_args: list[str] | None = None,
        server_hostname: str | None = None,
    ) -> None:
        raw = socket.create_connection((host, port), timeout=10)
        if encrypted:
            context = ssl._create_unverified_context()
            self.socket = context.wrap_socket(raw, server_hostname=server_hostname or "localhost")
        else:
            self.socket = raw
        self.socket.settimeout(None)
        self.process = subprocess.Popen(
            [shell, *(shell_args or [])],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        self._stop = threading.Event()
        self._threads = [
            threading.Thread(target=self._socket_to_shell, daemon=True),
            threading.Thread(target=self._shell_to_socket, daemon=True),
        ]
        for thread in self._threads:
            thread.start()

    def _socket_to_shell(self) -> None:
        while not self._stop.is_set():
            try:
                data = self.socket.recv(65536)
            except OSError:
                break
            if not data:
                break
            try:
                self.process.stdin.write(data)
                self.process.stdin.flush()
            except (BrokenPipeError, OSError):
                break
        self._stop.set()

    def _shell_to_socket(self) -> None:
        while not self._stop.is_set():
            try:
                data = os.read(self.process.stdout.fileno(), 4096)
            except OSError:
                break
            if not data:
                break
            try:
                self.socket.sendall(data)
            except OSError:
                break
        self._stop.set()

    def stop(self) -> None:
        self._stop.set()
        with contextlib.suppress(OSError):
            self.socket.shutdown(socket.SHUT_RDWR)
        with contextlib.suppress(OSError):
            self.socket.close()
        if self.process.poll() is None:
            self.process.terminate()
        try:
            self.process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            self.process.kill()
        for thread in self._threads:
            thread.join(timeout=2)


def wait_until(predicate, timeout: float = 5.0, interval: float = 0.05) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()
