"""Pinggy SSH tunnel lifecycle with automatic reconnection."""

from __future__ import annotations

import contextlib
import ipaddress
import os
import re
import secrets
import shlex
import signal
import subprocess
import threading
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

from .stores import (
    AUDIT,
    KNOWN_HOSTS,
    STATE_DIR,
    TUNNEL_DIR,
    ensure_state,
    redact,
    strip_ansi,
    utc_iso,
)

FREE_HOST = "free.pinggy.io"
PRO_HOST = "pro.pinggy.io"
SUPPORTED_KINDS = ("http", "tcp", "tls")
FREE_TUNNEL_SECONDS = 60 * 60
DEFAULT_RENEW_BEFORE_SECONDS = 120.0
MIN_RENEW_BEFORE_SECONDS = 15.0
MAX_RENEW_BEFORE_SECONDS = 1800.0
_HTTP_LINE = re.compile(r"^(https?://[A-Za-z0-9.\-]+(?::\d+)?/?)$")
_TCP_LINE = re.compile(r"^(tcp|tls)://([A-Za-z0-9.\-]+)(?::(\d+))?$")
_IP_WHITELIST_CMD = re.compile(r"^w:(.+)$")
_IGNORED_HTTP_HOSTS = {
    "pinggy.io",
    "www.pinggy.io",
    "dashboard.pinggy.io",
    "forum.pinggy.io",
    "discord.gg",
}
_TOKEN = re.compile(r"^[A-Za-z0-9._~\-]{8,256}$")


@dataclass(frozen=True)
class TunnelSpec:
    kind: str
    local_port: int
    token: str | None = None
    ip_whitelist: tuple[str, ...] = ()
    local_host: str = "127.0.0.1"

    def validate(self) -> None:
        if self.kind not in SUPPORTED_KINDS:
            raise ValueError(f"kind must be one of {SUPPORTED_KINDS}")
        if not 1 <= self.local_port <= 65535:
            raise ValueError("local_port must be between 1 and 65535")
        if self.token is not None and not _TOKEN.match(self.token):
            raise ValueError("token must be 8-256 token characters without spaces, '@' or '+'")
        for entry in self.ip_whitelist:
            try:
                ipaddress.ip_network(entry, strict=False)
            except ValueError as exc:
                raise ValueError(f"invalid ip_whitelist entry: {entry}") from exc


def build_ssh_command(spec: TunnelSpec, known_hosts: Path) -> list[str]:
    """Build the exact OpenSSH invocation used for a Pinggy tunnel."""
    spec.validate()
    if spec.token:
        username = spec.token if spec.kind == "http" else f"{spec.token}+{spec.kind}"
        destination = f"{username}@{PRO_HOST}"
    else:
        username = "" if spec.kind == "http" else spec.kind
        destination = f"{username}@{FREE_HOST}" if username else FREE_HOST

    command = [
        "ssh",
        "-p",
        "443",
        "-T",
        "-o",
        "BatchMode=yes",
        "-o",
        "PreferredAuthentications=none",
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-o",
        f"UserKnownHostsFile={known_hosts}",
        "-o",
        "ExitOnForwardFailure=yes",
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "ServerAliveCountMax=3",
        "-o",
        "ConnectTimeout=15",
        "-o",
        "LogLevel=ERROR",
        "-R",
        f"0:{spec.local_host}:{spec.local_port}",
        destination,
    ]
    if spec.ip_whitelist:
        command.append("w:" + ",".join(spec.ip_whitelist))
    return command


def sanitized_command(command: list[str], spec: TunnelSpec) -> str:
    rendered = " ".join(shlex.quote(part) for part in command)
    return redact(rendered, [spec.token or ""])


def parse_tunnel_line(line: str) -> dict[str, object] | None:
    """Recognise public endpoint lines printed by the Pinggy SSH server."""
    clean = strip_ansi(line).strip()
    http_match = _HTTP_LINE.match(clean)
    if http_match:
        host = urlparse(clean).hostname or ""
        if host in _IGNORED_HTTP_HOSTS:
            return None
        return {"kind": "http", "url": clean}

    tcp_match = _TCP_LINE.match(clean)
    if tcp_match:
        scheme, host, raw_port = tcp_match.groups()
        port = int(raw_port) if raw_port else 443
        return {"kind": scheme, "url": clean, "host": host, "port": port}
    return None


def endpoint_from_urls(urls: list[str], kind: str) -> dict[str, object] | None:
    for url in urls:
        parsed = parse_tunnel_line(url)
        if not parsed:
            continue
        if kind == "http" and parsed["kind"] == "http":
            return {"scheme": "https", "url": parsed["url"]}
        if kind in ("tcp", "tls") and parsed["kind"] == kind:
            return {
                "scheme": kind,
                "host": parsed["host"],
                "port": parsed["port"],
                "url": parsed["url"],
            }
    return None


class Tunnel:
    def __init__(
        self,
        spec: TunnelSpec,
        auto_reconnect: bool = True,
        auto_renew: bool = True,
        renew_before_seconds: float = DEFAULT_RENEW_BEFORE_SECONDS,
    ) -> None:
        spec.validate()
        ensure_state()
        self.spec = spec
        self.auto_reconnect = auto_reconnect
        self.auto_renew = auto_renew
        self.renew_before_seconds = max(
            MIN_RENEW_BEFORE_SECONDS,
            min(float(renew_before_seconds), MAX_RENEW_BEFORE_SECONDS),
        )
        self.id = "tn-" + secrets.token_hex(3)
        self.created_at = time.time()
        self._state = "starting"
        self._urls: list[str] = []
        self._url_history: deque[dict[str, object]] = deque(maxlen=64)
        self._url_generation = 0
        self._epoch_urls_seen = 0
        self._reconnects = 0
        self._consecutive_failures = 0
        self._expires_at: float | None = None
        self._renew_requested = False
        self._events: deque[dict[str, object]] = deque(maxlen=120)
        self._lines: deque[str] = deque(maxlen=240)
        self._cond = threading.Condition()
        self._stop = threading.Event()
        self._proc: subprocess.Popen[bytes] | None = None
        self._thread = threading.Thread(
            target=self._supervise, name=f"tunnel-{self.id}", daemon=True
        )
        self._renew_thread = threading.Thread(
            target=self._renew_watch, name=f"tunnel-renew-{self.id}", daemon=True
        )
        self._log_path = TUNNEL_DIR / f"{self.id}.log"
        self._log_handle = None
        self._log_lock = threading.Lock()

    # -- lifecycle ---------------------------------------------------------
    def start(self) -> None:
        if self._thread.is_alive():
            return
        self._thread.start()
        if self.auto_renew:
            self._renew_thread.start()

    def stop(self) -> None:
        self._stop.set()
        with self._cond:
            self._cond.notify_all()
        self._terminate_proc()
        if self._thread.is_alive():
            self._thread.join(timeout=8)
        if self._renew_thread.is_alive():
            self._renew_thread.join(timeout=2)
        self._terminate_proc()
        with self._cond:
            self._state = "stopped"
            self._urls = []
            self._cond.notify_all()
        self._close_log()

    def renew(self) -> bool:
        """Force a fresh SSH epoch; auto_renew triggers the same path before expiry."""
        with self._cond:
            self._renew_requested = True
            proc = self._proc
            self._cond.notify_all()
        self._event("renew_requested")
        if proc is None or proc.poll() is not None:
            return False
        self._signal_proc(proc, signal.SIGTERM)
        return True

    def _signal_proc(self, proc: subprocess.Popen[bytes], sig: int) -> None:
        try:
            os.killpg(proc.pid, sig)
        except (ProcessLookupError, PermissionError):
            with contextlib.suppress(OSError):
                proc.terminate()

    def _terminate_proc(self) -> None:
        proc = self._proc
        if proc is None or proc.poll() is not None:
            return
        self._signal_proc(proc, signal.SIGTERM)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(proc.pid, signal.SIGKILL)
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=2)

    def _renew_watch(self) -> None:
        while not self._stop.is_set():
            with self._cond:
                expires_at = self._expires_at
                if expires_at is None:
                    self._cond.wait(timeout=1.0)
                    continue
                renew_at = expires_at - self.renew_before_seconds
                remaining = renew_at - time.time()
                if remaining > 0:
                    self._cond.wait(timeout=min(remaining, 5.0))
                    continue
                proc = self._proc
            if proc is None or proc.poll() is not None:
                with self._cond:
                    self._cond.wait(timeout=0.5)
                continue
            with self._cond:
                self._renew_requested = True
            self._event(
                "auto_renew",
                renew_before_seconds=self.renew_before_seconds,
                expires_at=utc_iso(expires_at),
            )
            self._signal_proc(proc, signal.SIGTERM)
            # wait until supervisor starts the next epoch and clears expiry
            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline and not self._stop.is_set():
                with self._cond:
                    if self._expires_at is None:
                        break
                    self._cond.wait(timeout=0.2)

    def _supervise(self) -> None:
        backoff = 1.0
        first = True
        while not self._stop.is_set():
            with self._cond:
                self._state = "starting" if first else "reconnecting"
                self._expires_at = None
                self._cond.notify_all()
            first = False
            try:
                self._proc = self._spawn()
            except Exception as exc:
                self._event("spawn_failed", error=str(exc))
                with self._cond:
                    self._consecutive_failures += 1
                    retry = self.auto_reconnect and not isinstance(exc, FileNotFoundError)
                    self._state = "reconnecting" if retry else "error"
                    self._cond.notify_all()
                if not retry:
                    return
                self._reconnects += 1
                if self._stop.wait(backoff):
                    break
                backoff = min(backoff * 2, 30.0)
                continue
            with self._cond:
                self._epoch_urls_seen = 0
                self._consecutive_failures = 0
            reason = self._consume_output()
            if self._stop.is_set():
                break

            with self._cond:
                published_endpoint = self._epoch_urls_seen > 0
                renew_requested = self._renew_requested
                self._renew_requested = False
            if published_endpoint:
                backoff = 1.0
            self._event("tunnel_exit", reason=reason, renew_requested=renew_requested)
            with self._cond:
                self._urls = []
                self._state = "reconnecting" if self.auto_reconnect else "error"
                self._cond.notify_all()
            if not self.auto_reconnect:
                break

            self._reconnects += 1
            delay = 0.2 if renew_requested else backoff
            if self._stop.wait(delay):
                break
            backoff = min(backoff * 2, 30.0)

        with self._cond:
            self._state = "stopped"
            self._urls = []
            self._cond.notify_all()

    def _spawn(self) -> subprocess.Popen[bytes]:
        command = build_ssh_command(self.spec, KNOWN_HOSTS)
        self._event("spawn", command=sanitized_command(command, self.spec))
        environment = os.environ.copy()
        environment["LC_ALL"] = "C"
        environment["TERM"] = "dumb"
        return subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            close_fds=True,
            env=environment,
        )

    def _consume_output(self) -> str:
        assert self._proc is not None and self._proc.stdout is not None
        stream = self._proc.stdout
        while not self._stop.is_set():
            raw = stream.readline()
            if not raw:
                break
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            if not line.strip():
                continue
            self._ingest(line)
        try:
            code = self._proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            code = -1
        return f"ssh process exited with code {code}"

    # -- output handling ---------------------------------------------------
    def _ingest(self, raw_line: str) -> None:
        clean = strip_ansi(raw_line).strip()
        if not clean:
            return
        with self._cond:
            self._lines.append(clean)
        self._write_log(clean)

        match = _IP_WHITELIST_CMD.match(clean)
        if match:
            self._event("ip_whitelist_active", entries=match.group(1))
            return

        expiry = re.search(r"expire in (\d+) minutes", clean, re.IGNORECASE)
        if expiry:
            with self._cond:
                self._expires_at = time.time() + int(expiry.group(1)) * 60
                self._cond.notify_all()
            self._event("expiry_notice", minutes=int(expiry.group(1)))
            return

        parsed = parse_tunnel_line(clean)
        if parsed:
            with self._cond:
                if parsed["url"] not in self._urls:
                    self._urls.append(str(parsed["url"]))
                    if self._epoch_urls_seen == 0:
                        self._url_generation += 1
                        self._epoch_urls_seen = 1
                    self._url_history.append(
                        {
                            "url": parsed["url"],
                            "generation": self._url_generation,
                            "at": utc_iso(),
                        }
                    )
                    self._state = "active"
                    self._cond.notify_all()
                self._event("public_url", url=parsed["url"], generation=self._url_generation)
            return

        if any(
            token in clean
            for token in ("Could not setup", "closed by remote host", "Permission denied")
        ):
            self._event("server_error", line=clean)

    def _event(self, kind: str, **fields: object) -> None:
        with self._cond:
            self._events.append({"kind": kind, "at": utc_iso(), **fields})
            self._cond.notify_all()

    def _write_log(self, line: str) -> None:
        with self._log_lock:
            try:
                if self._log_handle is None:
                    self._log_handle = open(  # noqa: SIM115 - tunnel lifetime
                        self._log_path, "a", encoding="utf-8", buffering=1
                    )
                    os.chmod(self._log_path, 0o600)
                self._log_handle.write(f"{utc_iso()} {line}\n")
            except OSError:
                pass

    def _close_log(self) -> None:
        with self._log_lock:
            if self._log_handle is not None:
                with contextlib.suppress(OSError):
                    self._log_handle.close()
                self._log_handle = None

    # -- queries -----------------------------------------------------------
    def wait_for_url(self, timeout: float, *, scheme: str | None = None) -> list[str]:
        """Wait until a public URL is published; optionally require a URL prefix."""
        deadline = time.monotonic() + max(0.0, timeout)
        with self._cond:
            while self._state not in ("error", "stopped"):
                if self._urls and (
                    scheme is None or any(url.startswith(scheme) for url in self._urls)
                ):
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self._cond.wait(min(remaining, 0.5))
            return list(self._urls)

    def wait_for_endpoint(self, timeout: float) -> dict[str, object] | None:
        deadline = time.monotonic() + max(0.0, timeout)
        with self._cond:
            while True:
                endpoint = endpoint_from_urls(list(self._urls), self.spec.kind)
                if endpoint is not None or self._state in ("error", "stopped"):
                    return endpoint
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return endpoint_from_urls(list(self._urls), self.spec.kind)
                self._cond.wait(min(remaining, 0.5))

    def renew_deadline(self) -> float | None:
        """Epoch second when the proactive renewal window opens, or None if no expiry is known."""
        with self._cond:
            if self._expires_at is None:
                return None
            return self._expires_at - self.renew_before_seconds

    def renew_due_in(self) -> float | None:
        deadline = self.renew_deadline()
        return None if deadline is None else deadline - time.time()

    def wait_for_generation(self, previous_generation: int, timeout: float) -> bool:
        deadline = time.monotonic() + max(0.0, timeout)
        with self._cond:
            while self._url_generation <= previous_generation:
                if self._state in ("error", "stopped"):
                    return False
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return self._url_generation > previous_generation
                self._cond.wait(min(remaining, 0.5))
            return True

    def public_endpoint(self) -> dict[str, object] | None:
        with self._cond:
            urls = list(self._urls)
        return endpoint_from_urls(urls, self.spec.kind)

    def tail_log(self, lines: int = 80) -> list[str]:
        limit = max(1, min(lines, 500))
        try:
            with open(self._log_path, encoding="utf-8", errors="replace") as handle:
                content = handle.readlines()
        except OSError:
            return []
        return [line.rstrip("\n") for line in content[-limit:]]

    @property
    def log_path(self) -> Path:
        return self._log_path

    def snapshot(self) -> dict[str, object]:
        with self._cond:
            state = self._state
            urls = list(self._urls)
            lines = list(self._lines)[-40:]
            events = list(self._events)[-12:]
            expires_at = self._expires_at
            generation = self._url_generation
            history = list(self._url_history)[-10:]
            reconnects = self._reconnects
            failures = self._consecutive_failures
        now = time.time()
        renew_at = (
            expires_at - self.renew_before_seconds if expires_at and self.auto_renew else None
        )
        return {
            "tunnel_id": self.id,
            "kind": self.spec.kind,
            "local_target": f"{self.spec.local_host}:{self.spec.local_port}",
            "state": state,
            "urls": urls,
            "endpoint": endpoint_from_urls(urls, self.spec.kind),
            "url_generation": generation,
            "url_history": history,
            "reconnect_count": reconnects,
            "consecutive_failures": failures,
            "auto_reconnect": self.auto_reconnect,
            "auto_renew": self.auto_renew,
            "renew_before_seconds": int(self.renew_before_seconds),
            "token_configured": bool(self.spec.token),
            "ip_whitelist": list(self.spec.ip_whitelist),
            "created_at": utc_iso(self.created_at),
            "expires_at": utc_iso(expires_at) if expires_at else None,
            "expires_in_seconds": max(0, int(expires_at - now)) if expires_at else None,
            "renew_at": utc_iso(renew_at) if renew_at else None,
            "log_path": str(self._log_path),
            "recent_lines": lines,
            "events": events,
        }

    @property
    def state(self) -> str:
        with self._cond:
            return self._state


class TunnelManager:
    def __init__(self) -> None:
        self._tunnels: dict[str, Tunnel] = {}
        self._lock = threading.Lock()

    def start(
        self,
        spec: TunnelSpec,
        *,
        auto_reconnect: bool = True,
        auto_renew: bool = True,
        renew_before_seconds: float = DEFAULT_RENEW_BEFORE_SECONDS,
        wait_seconds: float = 25.0,
    ) -> Tunnel:
        tunnel = Tunnel(
            spec,
            auto_reconnect=auto_reconnect,
            auto_renew=auto_renew,
            renew_before_seconds=renew_before_seconds,
        )
        with self._lock:
            self._tunnels[tunnel.id] = tunnel
        AUDIT.record(
            "tunnel_start",
            tunnel_id=tunnel.id,
            kind=spec.kind,
            local_port=spec.local_port,
            token_configured=bool(spec.token),
            ip_whitelist=list(spec.ip_whitelist),
            auto_reconnect=auto_reconnect,
            auto_renew=auto_renew,
            renew_before_seconds=int(tunnel.renew_before_seconds),
        )
        tunnel.start()
        try:
            tunnel.wait_for_url(wait_seconds)
            snapshot = tunnel.snapshot()
            if snapshot["state"] == "error":
                detail = [str(line) for line in snapshot["recent_lines"][-4:]]
                if not detail:
                    detail = [
                        str(item.get("error") or item.get("line") or item["kind"])
                        for item in snapshot["events"][-2:]
                    ]
                raise RuntimeError("tunnel failed to start: " + "; ".join(detail))
        except Exception:
            tunnel.stop()
            with self._lock:
                self._tunnels.pop(tunnel.id, None)
            AUDIT.record(
                "tunnel_start_failed",
                tunnel_id=tunnel.id,
                kind=spec.kind,
                local_port=spec.local_port,
            )
            raise
        return tunnel

    def get(self, tunnel_id: str) -> Tunnel:
        with self._lock:
            tunnel = self._tunnels.get(tunnel_id)
        if tunnel is None:
            raise KeyError(f"unknown tunnel_id {tunnel_id!r}")
        return tunnel

    def stop(self, tunnel_id: str) -> dict[str, object]:
        tunnel = self.get(tunnel_id)
        tunnel.stop()
        AUDIT.record("tunnel_stop", tunnel_id=tunnel_id)
        return tunnel.snapshot()

    def renew(self, tunnel_id: str) -> Tunnel:
        tunnel = self.get(tunnel_id)
        requested = tunnel.renew()
        AUDIT.record("tunnel_renew", tunnel_id=tunnel_id, signal_sent=requested)
        return tunnel

    def stop_all(self) -> int:
        with self._lock:
            tunnels = list(self._tunnels.values())
        stopped = 0
        for tunnel in tunnels:
            if tunnel.state != "stopped":
                stopped += 1
            tunnel.stop()
        if stopped:
            AUDIT.record("tunnel_stop_all", count=stopped)
        return stopped

    def list(self, include_stopped: bool = False) -> list[dict[str, object]]:
        with self._lock:
            tunnels = list(self._tunnels.values())
        snapshots = [tunnel.snapshot() for tunnel in tunnels]
        if not include_stopped:
            snapshots = [item for item in snapshots if item["state"] != "stopped"]
        return snapshots

    def shutdown(self) -> None:
        for tunnel in list(self._tunnels.values()):
            with contextlib.suppress(Exception):
                tunnel.stop()

    def state_dir(self) -> Path:
        return STATE_DIR
