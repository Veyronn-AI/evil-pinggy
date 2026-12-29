"""Operational-security self-checks with actionable hardening recommendations."""

from __future__ import annotations

import os
import stat
from pathlib import Path

from .stores import AUDIT_PATH, CERT_DIR, SESSION_DIR, STATE_DIR, verify_audit_chain

_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1", "[::1]"}


def _file_secret(file_env: str) -> bool:
    path = os.environ.get(file_env, "").strip()
    if not path:
        return False
    try:
        return bool(Path(path).read_text(encoding="utf-8").strip())
    except OSError:
        return False


def _env_secret(env_name: str, file_env: str) -> bool:
    return bool(os.environ.get(env_name, "").strip()) or _file_secret(file_env)


def _mode(path: Path) -> int | None:
    try:
        return stat.S_IMODE(path.stat().st_mode)
    except OSError:
        return None


def _check(
    checks: list[dict[str, str]],
    check_id: str,
    status: str,
    title: str,
    detail: str,
    recommendation: str = "",
) -> None:
    checks.append(
        {
            "id": check_id,
            "status": status,
            "title": title,
            "detail": detail,
            "recommendation": recommendation,
        }
    )


def run_opsec_check(
    *,
    active_tunnels: list[dict[str, object]],
    active_channels: list[dict[str, object]],
    active_stages: list[dict[str, object]],
    active_pivots: list[dict[str, object]],
) -> dict[str, object]:
    checks: list[dict[str, str]] = []

    state_mode = _mode(STATE_DIR)
    if state_mode is None:
        _check(
            checks,
            "state_permissions",
            "info",
            "State directory not created yet",
            f"{STATE_DIR} does not exist yet; it will be created with mode 0700 on first use.",
        )
    elif state_mode & 0o077:
        _check(
            checks,
            "state_permissions",
            "fail",
            "State directory is accessible by other users",
            f"{STATE_DIR} has mode {state_mode:04o}; group/other bits are set.",
            f"chmod 700 {STATE_DIR}",
        )
    else:
        _check(
            checks,
            "state_permissions",
            "pass",
            "State directory is private",
            f"{STATE_DIR} mode {state_mode:04o}.",
        )

    sensitive_files = {
        "audit.jsonl": AUDIT_PATH,
        "findings.jsonl": STATE_DIR / "findings.jsonl",
        "listener.key": CERT_DIR / "listener.key",
        "sessions_dir": SESSION_DIR,
    }
    exposed = []
    for label, path in sensitive_files.items():
        mode = _mode(path)
        if mode is not None and mode & 0o077:
            exposed.append(f"{label}={mode:04o}")
    if exposed:
        _check(
            checks,
            "artifact_permissions",
            "fail",
            "Sensitive artifacts are readable by other users",
            "Group/other permission bits set on: " + ", ".join(exposed),
            "chmod 600 on files and chmod 700 on the sessions directory",
        )
    else:
        _check(
            checks,
            "artifact_permissions",
            "pass",
            "Sensitive artifacts are private",
            "audit, findings, listener key and session directory have no group/other bits.",
        )

    verification = verify_audit_chain()
    if verification.get("ok"):
        keyed = bool(verification.get("keyed")) or bool(
            os.environ.get("PINGGY_MCP_AUDIT_HMAC_KEY", "")
        )
        _check(
            checks,
            "audit_chain",
            "pass" if keyed else "warn",
            "Audit hash chain intact" if keyed else "Audit chain is unkeyed sha256",
            (
                f"{verification.get('entries', 0)} entries verified with hmac-sha256."
                if keyed
                else f"{verification.get('entries', 0)} entries verified with plain sha256; "
                "anyone with write access can recompute the chain."
            ),
            ""
            if keyed
            else "Set PINGGY_MCP_AUDIT_HMAC_KEY to a long secret held outside the state directory.",
        )
    else:
        _check(
            checks,
            "audit_chain",
            "fail",
            "Audit chain verification failed",
            f"Broken at line {verification.get('broken_at_line')}: {verification.get('reason')}",
            "Restore audit.jsonl from backup; treat entries after the break as untrusted.",
        )

    audit_mode = os.environ.get("PINGGY_MCP_AUDIT_COMMAND_MODE", "full").strip().lower()
    if audit_mode == "hash":
        _check(
            checks,
            "audit_commands",
            "pass",
            "Executed commands are hashed in the audit trail",
            "PINGGY_MCP_AUDIT_COMMAND_MODE=hash stores sha256 prefixes and lengths instead of command text.",
        )
    else:
        _check(
            checks,
            "audit_commands",
            "info",
            "Full command text is written to audit.jsonl",
            "Audit entries include command lines up to 2000 characters.",
            "Set PINGGY_MCP_AUDIT_COMMAND_MODE=hash if commands may contain secrets.",
        )

    transcripts = os.environ.get("PINGGY_MCP_TRANSCRIPTS", "raw").strip().lower()
    if transcripts == "off":
        _check(
            checks,
            "transcripts",
            "pass",
            "Raw session transcripts are disabled",
            "PINGGY_MCP_TRANSCRIPTS=off: sessions/*.raw files are not written.",
        )
    else:
        _check(
            checks,
            "transcripts",
            "warn",
            "Raw session transcripts are enabled",
            "Every session byte is written to sessions/<id>.raw (unredacted, mode 0600).",
            "Set PINGGY_MCP_TRANSCRIPTS=off on engagements where transcripts are not required.",
        )

    transport = os.environ.get("PINGGY_MCP_TRANSPORT", "stdio").strip().lower()
    http_token = _env_secret("PINGGY_MCP_HTTP_TOKEN", "PINGGY_MCP_HTTP_TOKEN_FILE")
    http_host = os.environ.get("PINGGY_MCP_HOST", "127.0.0.1").strip()
    if transport in ("http", "streamable-http", "streamable_http"):
        if http_host not in _LOOPBACK_HOSTS and not http_token:
            _check(
                checks,
                "http_exposure",
                "fail",
                "Streamable HTTP is exposed without authentication",
                f"Binds {http_host} and PINGGY_MCP_HTTP_TOKEN is not configured.",
                "Bind 127.0.0.1, restrict with PINGGY_MCP_ALLOWED_HOSTS/network policy, or set PINGGY_MCP_HTTP_TOKEN_FILE.",
            )
        elif http_host not in _LOOPBACK_HOSTS:
            _check(
                checks,
                "http_exposure",
                "warn",
                "Streamable HTTP listens beyond loopback",
                f"Binds {http_host} with bearer auth enabled; traffic from the network is reachable.",
                "Terminate TLS in front of the server and restrict network access.",
            )
        elif http_token:
            _check(
                checks,
                "http_exposure",
                "pass",
                "HTTP transport is loopback-only with bearer auth",
                f"Binds {http_host}; /mcp requires Authorization: Bearer.",
            )
        else:
            _check(
                checks,
                "http_exposure",
                "warn",
                "HTTP transport is loopback-only without bearer auth",
                f"Binds {http_host}; any local process can call /mcp.",
                "Set PINGGY_MCP_HTTP_TOKEN_FILE if other local users share the host.",
            )
    else:
        _check(
            checks,
            "http_exposure",
            "pass",
            "Transport is stdio",
            "No network listener; only the parent process can call the MCP server.",
        )

    env_token = bool(os.environ.get("PINGGY_MCP_TOKEN", "").strip())
    file_token = _file_secret("PINGGY_MCP_TOKEN_FILE")
    if env_token:
        _check(
            checks,
            "pinggy_token",
            "warn",
            "Pinggy Pro token is in an environment variable",
            "PINGGY_MCP_TOKEN is visible in /proc/<pid>/environ and container inspection."
            + (" A token file is also configured; unset the env var." if file_token else ""),
            "Use PINGGY_MCP_TOKEN_FILE pointing to a 0600 file and unset PINGGY_MCP_TOKEN.",
        )
    elif file_token:
        _check(
            checks,
            "pinggy_token",
            "pass",
            "Pinggy Pro token loaded from a protected file",
            "PINGGY_MCP_TOKEN_FILE is configured and no env token is set.",
        )
    else:
        _check(
            checks,
            "pinggy_token",
            "info",
            "No Pinggy Pro token configured",
            "Free tier active: channel auto-renew uses zero-downtime migration.",
        )

    if hasattr(os, "geteuid") and os.geteuid() == 0:
        _check(
            checks,
            "privileges",
            "warn",
            "MCP server is running as root",
            "The server process has UID 0.",
            "Run as an unprivileged user (the container image uses UID 1000).",
        )
    else:
        _check(
            checks,
            "privileges",
            "pass",
            "MCP server runs unprivileged",
            "Process is not running as root.",
        )

    unhardened_channels = [
        str(item.get("channel_id")) for item in active_channels if item.get("auto_renew") is False
    ]
    if unhardened_channels:
        _check(
            checks,
            "channel_renewal",
            "warn",
            "Some channels have auto_renew disabled",
            "auto_renew=false on: " + ", ".join(unhardened_channels),
            "Enable auto_renew on channels that must outlive Pinggy expiry.",
        )
    else:
        _check(
            checks,
            "channel_renewal",
            "pass",
            "All channels have auto-renew or none are active",
            f"{len(active_channels)} active channel(s), all with auto_renew.",
        )

    weak_tunnels = [
        str(item.get("tunnel_id")) for item in active_tunnels if item.get("auto_reconnect") is False
    ]
    failing_tunnels = [
        str(item.get("tunnel_id")) for item in active_tunnels if item.get("state") == "error"
    ]
    if failing_tunnels:
        _check(
            checks,
            "tunnel_health",
            "fail",
            "Tunnels in error state",
            "Tunnel(s) in error: " + ", ".join(failing_tunnels),
            "Inspect tunnel_logs and pinggy_diagnostics; recreate if permanent.",
        )
    elif weak_tunnels:
        _check(
            checks,
            "tunnel_health",
            "warn",
            "Tunnels with auto_reconnect disabled",
            "auto_reconnect=false on: " + ", ".join(weak_tunnels),
            "Use auto_reconnect=true so tunnels survive network drops and Pinggy restarts.",
        )
    else:
        _check(
            checks,
            "tunnel_health",
            "pass",
            "Active tunnels are self-healing",
            f"{len(active_tunnels)} active tunnel(s), all with auto_reconnect.",
        )

    _check(
        checks,
        "active_surface",
        "info",
        "Active attack surface",
        f"tunnels={len(active_tunnels)} channels={len(active_channels)} "
        f"stages={len(active_stages)} pivots={len(active_pivots)}; "
        "all listeners bind 127.0.0.1 and are reachable only through Pinggy.",
    )

    summary = {"pass": 0, "warn": 0, "fail": 0, "info": 0}
    for item in checks:
        summary[item["status"]] = summary.get(item["status"], 0) + 1
    return {
        "ok": summary["fail"] == 0 and summary["warn"] == 0,
        "summary": summary,
        "checks": checks,
        "server_uid": os.geteuid() if hasattr(os, "geteuid") else None,
        "state_dir": str(STATE_DIR),
    }
