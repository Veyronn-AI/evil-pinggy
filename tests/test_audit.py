from __future__ import annotations

import json

from evil_pinggy import stores
from evil_pinggy.stores import AuditLog, audit_command_text, audit_tail, verify_audit_chain


def test_audit_chain_is_valid_and_continues_across_instances(tmp_path) -> None:
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    log.record("tunnel_start", tunnel_id="tn-aaa", local_port=4444, ip_whitelist=["10.0.0.0/8"])
    log.record("shell_execute", session_id="sh-aaa", exit_code=0)
    log.record("tunnel_stop", tunnel_id="tn-aaa")

    report = verify_audit_chain(path)
    assert report["ok"] is True
    assert report["entries"] == 3
    assert len(str(report["head_hash"])) == 64

    lines = [json.loads(line) for line in path.read_text().splitlines()]
    assert [line["seq"] for line in lines] == [1, 2, 3]
    assert lines[0]["prev"] == "0" * 64
    assert lines[1]["prev"] == lines[0]["hash"]

    reopened = AuditLog(path)
    reopened.record("reverse_shell_start", channel_id="rs-aaa")
    final = verify_audit_chain(path)
    assert final["ok"] is True
    assert final["entries"] == 4


def test_audit_chain_detects_tampering(tmp_path) -> None:
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    log.record("stage_start", stage_id="st-aaa", bytes=10)
    log.record("stage_stop", stage_id="st-aaa", downloads=1)

    original = path.read_text()
    path.write_text(original.replace('"downloads": 1', '"downloads": 99'))
    broken = verify_audit_chain(path)
    assert broken["ok"] is False
    assert broken["broken_at_line"] == 2
    assert broken["reason"] == "entry hash mismatch"


def test_audit_tail_filters_and_limits(tmp_path, monkeypatch) -> None:
    path = tmp_path / "audit.jsonl"
    monkeypatch.setattr(stores, "AUDIT_PATH", path)
    log = AuditLog(path)
    for index in range(5):
        log.record("shell_execute", session_id=f"sh-{index}")
    log.record("stage_start", stage_id="st-bbb")

    recent = audit_tail(limit=2)
    assert [entry["action"] for entry in recent] == ["shell_execute", "stage_start"]
    filtered = audit_tail(limit=10, action="shell_execute")
    assert len(filtered) == 5
    assert all(entry["action"] == "shell_execute" for entry in filtered)


def test_verify_missing_audit_file(tmp_path) -> None:
    report = verify_audit_chain(tmp_path / "absent.jsonl")
    assert report["ok"] is True
    assert report["entries"] == 0


def test_global_audit_log_verifies() -> None:
    stores.AUDIT.record("diagnostics_probe", ok=True)
    assert verify_audit_chain()["ok"] is True


def test_audit_hmac_chain_requires_key_and_detects_wrong_key(tmp_path, monkeypatch) -> None:
    path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("PINGGY_MCP_AUDIT_HMAC_KEY", "super-secret-audit-key")
    AuditLog(path).record("tunnel_start", tunnel_id="tn-keyed")
    report = verify_audit_chain(path)
    assert report["ok"] is True
    assert report["keyed"] is True
    entry = json.loads(path.read_text().splitlines()[0])
    assert entry["alg"] == "hmac-sha256"

    monkeypatch.setenv("PINGGY_MCP_AUDIT_HMAC_KEY", "wrong-key")
    assert verify_audit_chain(path)["ok"] is False
    monkeypatch.delenv("PINGGY_MCP_AUDIT_HMAC_KEY")
    no_key = verify_audit_chain(path)
    assert no_key["ok"] is False
    assert "requires" in str(no_key["reason"])


def test_unkeyed_entries_verify_without_hmac_key(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("PINGGY_MCP_AUDIT_HMAC_KEY", raising=False)
    path = tmp_path / "audit.jsonl"
    AuditLog(path).record("stage_start", stage_id="st-plain")
    report = verify_audit_chain(path)
    assert report["ok"] is True
    assert report["keyed"] is False
    assert json.loads(path.read_text().splitlines()[0])["alg"] == "sha256"


def test_audit_command_hash_mode_redacts_command_text(monkeypatch) -> None:
    command = "curl -H 'Authorization: Bearer supersecret' http://internal/api"
    monkeypatch.setenv("PINGGY_MCP_AUDIT_COMMAND_MODE", "full")
    assert "supersecret" in audit_command_text(command)
    monkeypatch.setenv("PINGGY_MCP_AUDIT_COMMAND_MODE", "hash")
    hashed = audit_command_text(command)
    assert hashed.startswith("sha256:")
    assert "supersecret" not in hashed
    assert f"chars={len(command)}" in hashed


def test_audit_invalid_json_reports_line(tmp_path) -> None:
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    log.record("tunnel_start", tunnel_id="tn-ccc")
    with path.open("a", encoding="utf-8") as handle:
        handle.write("not-json\n")
    report = verify_audit_chain(path)
    assert report["ok"] is False
    assert report["broken_at_line"] == 2
    assert "invalid json" in str(report["reason"])
