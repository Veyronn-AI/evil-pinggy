from __future__ import annotations

import pytest

from evil_pinggy.reporting import (
    add_finding,
    build_report,
    list_findings,
    write_report,
)


def test_findings_roundtrip_and_filter(tmp_path) -> None:
    path = tmp_path / "findings.jsonl"
    first = add_finding(
        "Sudo NOPASSWD on /usr/bin/vim",
        "high",
        target="web-01",
        description="vim can spawn a shell as root",
        evidence="sudo -n -l -> NOPASSWD: /usr/bin/vim",
        session_id="sh-aaa",
        cve="CVE-2026-0001",
        path=path,
    )
    second = add_finding("Verbose server banner", "info", target="web-01", path=path)
    assert first["severity"] == "high"
    assert second["id"].startswith("fd-")
    everything = list_findings(path=path)
    assert [item["id"] for item in everything] == [first["id"], second["id"]]
    high_only = list_findings(severity="high", path=path)
    assert [item["title"] for item in high_only] == ["Sudo NOPASSWD on /usr/bin/vim"]
    with pytest.raises(ValueError):
        add_finding("bad", "urgent", path=path)
    with pytest.raises(ValueError):
        add_finding("   ", "high", path=path)


def test_build_report_contains_all_sections() -> None:
    findings = [
        {
            "id": "fd-1111",
            "created_at": "2026-12-28T00:00:00+00:00",
            "title": "Docker socket writable",
            "severity": "critical",
            "target": "app-02",
            "description": "Member of docker group",
            "evidence": "uid=1000(app) groups=...,998(docker)",
        }
    ]
    markdown = build_report(
        version="2.0.0",
        channels=[
            {
                "channel_id": "rs-1",
                "transport": "tls",
                "endpoint": {"host": "x.pinggy.link", "port": 443},
                "state": "ready",
                "endpoint_rotated": False,
                "listener": {"alive_sessions": 1},
            }
        ],
        sessions=[
            {
                "session_id": "sh-1",
                "channel_id": "rs-1",
                "peer": "127.0.0.1:4000",
                "alive": True,
                "encrypted": True,
                "bytes_in": 10,
                "bytes_out": 20,
                "transcript_path": "/state/sessions/sh-1.raw",
            }
        ],
        stages=[
            {
                "stage_id": "st-1",
                "file_path": "/state/loot/tool.elf",
                "public_url": "https://x.pinggy.link/secret",
                "downloads": 1,
                "max_downloads": 1,
            }
        ],
        findings=findings,
        loot=[{"path": "tool.elf", "bytes": 4096, "modified_at": "2026-12-28T00:00:00+00:00"}],
        audit={"ok": True, "entries": 12, "head_hash": "a" * 64, "broken_at_line": None},
        audit_actions={"shell_execute": 5, "finding_added": 1},
        generated_at="2026-12-28T12:00:00+00:00",
    )
    assert "# Evil Pinggy — Engagement Report" in markdown
    assert "### Critical (1)" in markdown
    assert "fd-1111 — Docker socket writable" in markdown
    assert "uid=1000(app)" in markdown
    assert "`x.pinggy.link:443`" in markdown
    assert "| sh-1 | rs-1 |" in markdown
    assert "`https://x.pinggy.link/secret`" in markdown
    assert "`tool.elf` | 4096" in markdown
    assert "Audit chain:** intact" in markdown
    assert "`shell_execute` | 5" in markdown
    assert "Veyronn Technologie" in markdown


def test_build_report_marks_broken_audit_and_empty_state() -> None:
    markdown = build_report(
        version="2.0.0",
        channels=[],
        sessions=[],
        stages=[],
        findings=[],
        loot=[],
        audit={"ok": False, "entries": 3, "broken_at_line": 2, "head_hash": "b" * 64},
        audit_actions={},
        generated_at="2026-12-28T12:00:00+00:00",
    )
    assert "BROKEN at line 2" in markdown
    assert "No findings recorded yet" in markdown
    assert "No channels active" in markdown
    assert "No audit entries recorded" in markdown


def test_write_report_sets_private_mode(tmp_path) -> None:
    destination = tmp_path / "nested" / "report.md"
    write_report("# Report\n", destination)
    assert destination.read_text() == "# Report\n"
    assert destination.stat().st_mode & 0o777 == 0o600
    assert not list(destination.parent.glob("*.part-*"))
