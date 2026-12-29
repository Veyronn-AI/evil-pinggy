"""Findings tracker and engagement report builder for AI-driven workflows."""

from __future__ import annotations

import contextlib
import json
import os
import secrets
import threading
from pathlib import Path

from .stores import AUDIT, STATE_DIR, ensure_state, utc_iso

FINDINGS_PATH = STATE_DIR / "findings.jsonl"
SEVERITIES = ("critical", "high", "medium", "low", "info")
_SEVERITY_LABEL = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Info",
}
_findings_lock = threading.Lock()


def add_finding(
    title: str,
    severity: str = "medium",
    *,
    target: str | None = None,
    description: str | None = None,
    evidence: str | None = None,
    session_id: str | None = None,
    channel_id: str | None = None,
    cve: str | None = None,
    path: Path | None = None,
) -> dict[str, object]:
    ensure_state()
    clean_severity = severity.strip().lower()
    if clean_severity not in SEVERITIES:
        raise ValueError(f"severity must be one of {SEVERITIES}")
    if not title.strip():
        raise ValueError("title must not be empty")
    finding: dict[str, object] = {
        "id": "fd-" + secrets.token_hex(4),
        "created_at": utc_iso(),
        "title": title.strip(),
        "severity": clean_severity,
    }
    optional = {
        "target": target,
        "description": description,
        "evidence": evidence,
        "session_id": session_id,
        "channel_id": channel_id,
        "cve": cve,
    }
    for key, value in optional.items():
        if value is not None and str(value).strip():
            finding[key] = str(value).strip()
    line = json.dumps(finding, ensure_ascii=True)
    target_path = FINDINGS_PATH if path is None else path
    with _findings_lock:
        fd = os.open(target_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as handle:
            handle.write(line + "\n")
    AUDIT.record(
        "finding_added",
        finding_id=finding["id"],
        severity=clean_severity,
        title=finding["title"],
        target=finding.get("target"),
    )
    return finding


def list_findings(
    severity: str | None = None,
    limit: int = 200,
    *,
    path: Path | None = None,
) -> list[dict[str, object]]:
    if severity is not None and severity.strip().lower() not in SEVERITIES:
        raise ValueError(f"severity must be one of {SEVERITIES}")
    target_path = FINDINGS_PATH if path is None else path
    try:
        lines = target_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    findings: list[dict[str, object]] = []
    for line in lines:
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if not isinstance(item, dict):
            continue
        if severity is not None and item.get("severity") != severity.strip().lower():
            continue
        findings.append(item)
    bound = max(1, min(limit, 1000))
    return findings[-bound:]


def _counts_by_severity(findings: list[dict[str, object]]) -> dict[str, int]:
    counts = {severity: 0 for severity in SEVERITIES}
    for finding in findings:
        severity = str(finding.get("severity", "info"))
        counts[severity] = counts.get(severity, 0) + 1
    return counts


def _render_findings(findings: list[dict[str, object]]) -> list[str]:
    lines: list[str] = ["## Findings", ""]
    if not findings:
        lines.extend(["No findings recorded yet. Use `finding_add` as you validate issues.", ""])
        return lines
    for severity in SEVERITIES:
        group = [item for item in findings if item.get("severity") == severity]
        if not group:
            continue
        lines.extend([f"### {_SEVERITY_LABEL[severity]} ({len(group)})", ""])
        for finding in group:
            lines.append(f"#### {finding.get('id', 'fd-?')} — {finding.get('title', 'untitled')}")
            lines.append("")
            lines.append(f"- **Severity:** {severity}")
            for key, label in (
                ("target", "Target"),
                ("cve", "CVE / reference"),
                ("session_id", "Session"),
                ("channel_id", "Channel"),
            ):
                value = finding.get(key)
                if value:
                    lines.append(f"- **{label}:** `{value}`")
            if finding.get("description"):
                lines.append("")
                lines.append(str(finding["description"]))
            if finding.get("evidence"):
                lines.extend(["", "**Evidence**", ""])
                lines.extend(f"    {row}" for row in str(finding["evidence"]).splitlines())
            lines.append("")
    return lines


def _render_channels(channels: list[dict[str, object]]) -> list[str]:
    lines = ["## Reverse-shell channels", ""]
    if not channels:
        lines.extend(["No channels active in this process.", ""])
        return lines
    lines.append("| Channel | Transport | Endpoint | State | Rotated | Alive sessions |")
    lines.append("| --- | --- | --- | --- | --- | --- |")
    for channel in channels:
        endpoint = channel.get("endpoint") or {}
        if channel.get("transport") == "http":
            target = str(endpoint.get("url", "n/a"))
        else:
            target = f"{endpoint.get('host', '?')}:{endpoint.get('port', '?')}"
        listener = channel.get("listener") or {}
        lines.append(
            "| {id} | {transport} | `{target}` | {state} | {rotated} | {alive} |".format(
                id=channel.get("channel_id", "?"),
                transport=channel.get("transport", "?"),
                target=target,
                state=channel.get("state", "?"),
                rotated=channel.get("endpoint_rotated", False),
                alive=listener.get("alive_sessions", 0),
            )
        )
    lines.append("")
    return lines


def _render_sessions(sessions: list[dict[str, object]]) -> list[str]:
    lines = ["## Shell sessions", ""]
    if not sessions:
        lines.extend(["No sessions recorded in this process.", ""])
        return lines
    lines.append("| Session | Channel | Peer | Alive | Encrypted | Bytes in/out | Transcript |")
    lines.append("| --- | --- | --- | --- | --- | --- | --- |")
    for session in sessions:
        lines.append(
            "| {sid} | {cid} | {peer} | {alive} | {encrypted} | {bin}/{bout} | `{transcript}` |".format(
                sid=session.get("session_id", "?"),
                cid=session.get("channel_id") or "?",
                peer=session.get("peer", "?"),
                alive=session.get("alive", False),
                encrypted=session.get("encrypted", False),
                bin=session.get("bytes_in", 0),
                bout=session.get("bytes_out", 0),
                transcript=session.get("transcript_path") or "disabled",
            )
        )
    lines.append("")
    return lines


def _render_stages(stages: list[dict[str, object]]) -> list[str]:
    lines = ["## Staged files", ""]
    if not stages:
        lines.extend(["No active staging servers.", ""])
        return lines
    lines.append("| Stage | File | Public URL | Downloads | Max |")
    lines.append("| --- | --- | --- | --- | --- |")
    for stage in stages:
        lines.append(
            "| {id} | `{file}` | `{url}` | {downloads} | {maximum} |".format(
                id=stage.get("stage_id", "?"),
                file=Path(str(stage.get("file_path", "?"))).name,
                url=stage.get("public_url") or "n/a",
                downloads=stage.get("downloads", 0),
                maximum=stage.get("max_downloads", 0) or "unlimited",
            )
        )
    lines.append("")
    return lines


def _render_loot(loot: list[dict[str, object]]) -> list[str]:
    lines = ["## Loot", ""]
    if not loot:
        lines.extend(["No files under the loot directory.", ""])
        return lines
    lines.append("| File | Bytes | Modified |")
    lines.append("| --- | --- | --- |")
    for item in loot:
        lines.append(
            f"| `{item.get('path', '?')}` | {item.get('bytes', 0)} | {item.get('modified_at', '?')} |"
        )
    lines.append("")
    return lines


def build_report(
    *,
    version: str,
    channels: list[dict[str, object]],
    sessions: list[dict[str, object]],
    stages: list[dict[str, object]],
    findings: list[dict[str, object]],
    loot: list[dict[str, object]],
    audit: dict[str, object],
    audit_actions: dict[str, int],
    generated_at: str | None = None,
) -> str:
    moment = generated_at or utc_iso()
    severity_counts = _counts_by_severity(findings)
    lines: list[str] = [
        "# Evil Pinggy — Engagement Report",
        "",
        f"- **Generated at:** {moment}",
        f"- **Tool version:** {version}",
        f"- **Findings:** {len(findings)} "
        f"(critical {severity_counts.get('critical', 0)}, high {severity_counts.get('high', 0)}, "
        f"medium {severity_counts.get('medium', 0)}, low {severity_counts.get('low', 0)}, "
        f"info {severity_counts.get('info', 0)})",
        f"- **Channels:** {len(channels)} | **Sessions:** {len(sessions)} | "
        f"**Stages:** {len(stages)} | **Loot files:** {len(loot)}",
        f"- **Audit chain:** {'intact' if audit.get('ok') else 'BROKEN at line ' + str(audit.get('broken_at_line'))} "
        f"({audit.get('entries', 0)} entries, head `{audit.get('head_hash', 'n/a')}`)",
        "",
    ]
    lines.extend(_render_findings(findings))
    lines.extend(_render_channels(channels))
    lines.extend(_render_sessions(sessions))
    lines.extend(_render_stages(stages))
    lines.extend(_render_loot(loot))
    lines.extend(["## Audit summary", ""])
    if audit_actions:
        lines.append("| Action | Count |")
        lines.append("| --- | --- |")
        for action, count in list(audit_actions.items())[:40]:
            lines.append(f"| `{action}` | {count} |")
    else:
        lines.append("No audit entries recorded.")
    lines.extend(
        [
            "",
            "---",
            "",
            "Generated by Evil Pinggy (Veyronn Technologie). Use only on authorized engagements.",
            "",
        ]
    )
    return "\n".join(lines)


def write_report(markdown: str, destination: Path) -> Path:
    destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = destination.with_name(destination.name + ".part-" + secrets.token_hex(4))
    try:
        temporary.write_text(markdown, encoding="utf-8")
        with contextlib.suppress(OSError):
            os.chmod(temporary, 0o600)
        os.replace(temporary, destination)
    finally:
        with contextlib.suppress(OSError):
            temporary.unlink()
    return destination
