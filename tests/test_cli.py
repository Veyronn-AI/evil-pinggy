from __future__ import annotations

import asyncio
import os
import subprocess
import sys

from evil_pinggy import __version__, server


def test_cli_version_flag() -> None:
    env = os.environ.copy()
    completed = subprocess.run(
        [sys.executable, "-m", "evil_pinggy", "--version"],
        capture_output=True,
        text=True,
        timeout=30,
        env=env,
        check=False,
    )
    assert completed.returncode == 0
    assert __version__ in completed.stdout


def test_cli_help_lists_diagnose() -> None:
    completed = subprocess.run(
        [sys.executable, "-m", "evil_pinggy", "--help"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert completed.returncode == 0
    assert "--diagnose" in completed.stdout


def test_signal_handler_exits_with_cleanup_code() -> None:
    probe = (
        "import os, signal, time\n"
        "from evil_pinggy.server import _install_signal_handlers\n"
        "_install_signal_handlers()\n"
        "os.kill(os.getpid(), signal.SIGTERM)\n"
        "time.sleep(5)\n"
    )
    completed = subprocess.run(
        [sys.executable, "-c", probe], capture_output=True, text=True, timeout=20, check=False
    )
    assert completed.returncode == 128 + 15


def test_resolve_token_supports_secret_file(tmp_path, monkeypatch) -> None:
    token_file = tmp_path / "pinggy_token"
    token_file.write_text("pgFILE_TOKEN_123456\n", encoding="utf-8")
    monkeypatch.delenv("PINGGY_MCP_TOKEN", raising=False)
    monkeypatch.setenv("PINGGY_MCP_TOKEN_FILE", str(token_file))
    assert server._resolve_token(None) == "pgFILE_TOKEN_123456"
    monkeypatch.setenv("PINGGY_MCP_TOKEN", "pgENV_TOKEN_123456")
    assert server._resolve_token(None) == "pgENV_TOKEN_123456"
    assert server._resolve_token("explicit-token") == "explicit-token"
    monkeypatch.delenv("PINGGY_MCP_TOKEN", raising=False)
    monkeypatch.setenv("PINGGY_MCP_TOKEN_FILE", str(tmp_path / "missing-token-file"))
    assert server._resolve_token(None) is None


def test_read_secret_file_rejects_empty_and_missing(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("EVIL_TEST_SECRET_FILE", raising=False)
    assert server._read_secret_file("EVIL_TEST_SECRET_FILE") is None
    empty = tmp_path / "empty"
    empty.write_text("  \n", encoding="utf-8")
    monkeypatch.setenv("EVIL_TEST_SECRET_FILE", str(empty))
    assert server._read_secret_file("EVIL_TEST_SECRET_FILE") is None
    full = tmp_path / "full"
    full.write_text("value-123\n", encoding="utf-8")
    monkeypatch.setenv("EVIL_TEST_SECRET_FILE", str(full))
    assert server._read_secret_file("EVIL_TEST_SECRET_FILE") == "value-123"


def test_diagnostics_reports_offline_state(monkeypatch) -> None:
    def _refuse(*_args, **_kwargs):
        raise OSError("network unreachable")

    monkeypatch.setattr(server.socket, "create_connection", _refuse)
    report = server.pinggy_diagnostics()
    assert report["outbound_pinggy_443"] is False
    assert "network unreachable" in str(report["outbound_error"])
    assert report["state_writable"] is True
    assert report["ok"] is False
    assert report["version"] == __version__
    assert report["active_pivots"] == 0
    assert report["server_name"] == "evil-pinggy"
    assert report["audit_command_mode"] in ("full", "hash")
    assert "transcripts_enabled" in report
    assert "audit_hmac_configured" in report


def test_mcp_exposes_new_tools_with_annotations() -> None:
    tools = asyncio.run(server.mcp.list_tools())
    by_name = {tool.name: tool for tool in tools}
    for expected in (
        "pinggy_diagnostics",
        "opsec_check",
        "tunnel_renew",
        "reverse_shell_start",
        "reverse_shell_renew",
        "shell_execute",
        "shell_run_script",
        "shell_read",
        "shell_survey",
        "shell_network_info",
        "shell_dns_resolve",
        "shell_http_probe",
        "shell_port_scan",
        "pivot_start",
        "pivot_status",
        "pivot_list",
        "pivot_stop",
        "stage_file_start",
        "loot_list",
        "audit_tail",
        "audit_verify",
        "finding_add",
        "finding_list",
        "report_generate",
        "ops_teardown",
    ):
        assert expected in by_name, expected

    assert by_name["audit_verify"].annotations.readOnlyHint is True
    assert by_name["opsec_check"].annotations.readOnlyHint is True
    assert by_name["loot_list"].annotations.readOnlyHint is True
    assert by_name["shell_execute"].annotations.destructiveHint is True
    assert by_name["shell_survey"].annotations.destructiveHint is True
    assert by_name["shell_network_info"].annotations.openWorldHint is True
    assert by_name["shell_http_probe"].annotations.destructiveHint is True
    assert by_name["pivot_start"].annotations.openWorldHint is True
    assert by_name["ops_teardown"].annotations.destructiveHint is True
    shell_read_params = by_name["shell_read"].inputSchema["properties"]
    assert "wait_seconds" in shell_read_params
    assert "auto_resume" in by_name["shell_execute"].inputSchema["properties"]
    assert "auto_renew" in by_name["tunnel_start"].inputSchema["properties"]
    assert "auto_renew" in by_name["reverse_shell_start"].inputSchema["properties"]
    assert "auto_resume" in by_name["shell_survey"].inputSchema["properties"]
    scan_params = by_name["shell_port_scan"].inputSchema["properties"]
    assert {"targets", "ports", "grab_banners", "banner_timeout_ms"} <= set(scan_params)
    assert {"session_id", "urls", "max_body_chars"} <= set(
        by_name["shell_http_probe"].inputSchema["properties"]
    )
    assert {"session_id", "names"} <= set(by_name["shell_dns_resolve"].inputSchema["properties"])
    assert "auto_deploy" in by_name["pivot_start"].inputSchema["properties"]
