from __future__ import annotations

import os

from evil_pinggy import opsec, stores
from evil_pinggy.opsec import run_opsec_check
from evil_pinggy.stores import AuditLog


def _setup_state(tmp_path, monkeypatch, *, dir_mode: int = 0o700):
    state = tmp_path / "state"
    state.mkdir()
    os.chmod(state, dir_mode)
    audit = state / "audit.jsonl"
    monkeypatch.setattr(opsec, "STATE_DIR", state)
    monkeypatch.setattr(opsec, "AUDIT_PATH", audit)
    monkeypatch.setattr(opsec, "SESSION_DIR", state / "sessions")
    monkeypatch.setattr(opsec, "CERT_DIR", state / "certs")
    monkeypatch.setattr(stores, "AUDIT_PATH", audit)
    monkeypatch.delenv("PINGGY_MCP_TOKEN", raising=False)
    monkeypatch.delenv("PINGGY_MCP_TOKEN_FILE", raising=False)
    monkeypatch.delenv("PINGGY_MCP_HTTP_TOKEN", raising=False)
    monkeypatch.delenv("PINGGY_MCP_HTTP_TOKEN_FILE", raising=False)
    monkeypatch.setenv("PINGGY_MCP_TRANSPORT", "stdio")
    monkeypatch.setenv("PINGGY_MCP_TRANSCRIPTS", "off")
    monkeypatch.setenv("PINGGY_MCP_AUDIT_COMMAND_MODE", "hash")
    monkeypatch.setenv("PINGGY_MCP_AUDIT_HMAC_KEY", "opsec-test-key")
    monkeypatch.setattr(opsec.os, "geteuid", lambda: 1000)
    return state, audit


def _checks(report: dict) -> dict[str, dict]:
    return {item["id"]: item for item in report["checks"]}


def _run(**kwargs):
    return run_opsec_check(
        active_tunnels=kwargs.get("tunnels", []),
        active_channels=kwargs.get("channels", []),
        active_stages=[],
        active_pivots=[],
    )


def test_opsec_check_clean_hardened_environment(tmp_path, monkeypatch) -> None:
    _state, audit = _setup_state(tmp_path, monkeypatch)
    AuditLog(audit).record("tunnel_start", tunnel_id="tn-a")
    report = _run(
        tunnels=[{"tunnel_id": "tn-a", "auto_reconnect": True, "state": "active"}],
        channels=[{"channel_id": "rs-a", "auto_renew": True}],
    )
    assert report["ok"] is True, report
    assert report["summary"]["fail"] == 0
    assert report["summary"]["warn"] == 0
    checks = _checks(report)
    assert checks["state_permissions"]["status"] == "pass"
    assert checks["artifact_permissions"]["status"] == "pass"
    assert checks["audit_chain"]["status"] == "pass"
    assert checks["audit_commands"]["status"] == "pass"
    assert checks["transcripts"]["status"] == "pass"
    assert checks["http_exposure"]["status"] == "pass"
    assert checks["pinggy_token"]["status"] == "info"
    assert checks["channel_renewal"]["status"] == "pass"
    assert checks["tunnel_health"]["status"] == "pass"


def test_opsec_check_reports_risky_configuration(tmp_path, monkeypatch) -> None:
    _state, audit = _setup_state(tmp_path, monkeypatch, dir_mode=0o755)
    audit.write_text("", encoding="utf-8")
    os.chmod(audit, 0o644)
    monkeypatch.delenv("PINGGY_MCP_AUDIT_HMAC_KEY", raising=False)
    monkeypatch.setenv("PINGGY_MCP_TRANSCRIPTS", "raw")
    monkeypatch.setenv("PINGGY_MCP_AUDIT_COMMAND_MODE", "full")
    monkeypatch.setenv("PINGGY_MCP_TRANSPORT", "streamable-http")
    monkeypatch.setenv("PINGGY_MCP_HOST", "0.0.0.0")
    monkeypatch.setenv("PINGGY_MCP_TOKEN", "pgENV_SECRET_123456")
    monkeypatch.setattr(opsec.os, "geteuid", lambda: 0)
    AuditLog(audit).record("tunnel_start", tunnel_id="tn-b")
    report = _run(
        tunnels=[{"tunnel_id": "tn-b", "auto_reconnect": False, "state": "active"}],
        channels=[{"channel_id": "rs-b", "auto_renew": False}],
    )
    assert report["ok"] is False
    checks = _checks(report)
    assert checks["state_permissions"]["status"] == "fail"
    assert checks["artifact_permissions"]["status"] == "fail"
    assert checks["audit_chain"]["status"] == "warn"
    assert checks["audit_commands"]["status"] == "info"
    assert checks["transcripts"]["status"] == "warn"
    assert checks["http_exposure"]["status"] == "fail"
    assert checks["pinggy_token"]["status"] == "warn"
    assert checks["privileges"]["status"] == "warn"
    assert checks["channel_renewal"]["status"] == "warn"
    assert checks["tunnel_health"]["status"] == "warn"
    for check in report["checks"]:
        if check["status"] in ("fail", "warn") and check["id"] not in ("audit_chain",):
            assert check["recommendation"], check


def test_opsec_check_flags_broken_audit_chain_and_failed_tunnels(tmp_path, monkeypatch) -> None:
    _, audit = _setup_state(tmp_path, monkeypatch)
    AuditLog(audit).record("tunnel_start", tunnel_id="tn-c")
    audit.write_text(audit.read_text().replace("tn-c", "tn-x"), encoding="utf-8")
    report = _run(tunnels=[{"tunnel_id": "tn-c", "auto_reconnect": True, "state": "error"}])
    checks = _checks(report)
    assert checks["audit_chain"]["status"] == "fail"
    assert "Broken at line" in checks["audit_chain"]["detail"]
    assert checks["tunnel_health"]["status"] == "fail"
    assert report["ok"] is False


def test_opsec_check_env_token_warns_even_with_token_file(tmp_path, monkeypatch) -> None:
    _setup_state(tmp_path, monkeypatch)
    token_file = tmp_path / "pinggy_token"
    token_file.write_text("pgFILE_TOKEN_123456\n", encoding="utf-8")
    monkeypatch.setenv("PINGGY_MCP_TOKEN_FILE", str(token_file))
    monkeypatch.setenv("PINGGY_MCP_TOKEN", "pgENV_TOKEN_123456")
    report = _run()
    check = _checks(report)["pinggy_token"]
    assert check["status"] == "warn"
    assert "also configured" in check["detail"]


def test_opsec_check_http_with_token_and_loopback(tmp_path, monkeypatch) -> None:
    token_file = tmp_path / "http_token"
    token_file.write_text("bearer-secret\n", encoding="utf-8")
    _setup_state(tmp_path, monkeypatch)
    monkeypatch.setenv("PINGGY_MCP_TRANSPORT", "streamable-http")
    monkeypatch.setenv("PINGGY_MCP_HOST", "127.0.0.1")
    monkeypatch.setenv("PINGGY_MCP_HTTP_TOKEN_FILE", str(token_file))
    report = _run()
    checks = _checks(report)
    assert checks["http_exposure"]["status"] == "pass"
    assert "bearer auth" in checks["http_exposure"]["title"].lower()
