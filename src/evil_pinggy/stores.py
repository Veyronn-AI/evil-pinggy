"""State directory, hash-chained audit trail, terminal cleanup and path handling."""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
import re
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

_ANSI_CSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_ANSI_OSC = re.compile(r"\x1b\].*?(?:\x07|\x1b\\)", re.DOTALL)
_ANSI_OTHER = re.compile(r"\x1b[@-_]")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_GENESIS_HASH = "0" * 64
_TAIL_SCAN_BYTES = 128 * 1024


def _default_state_dir() -> Path:
    configured = os.environ.get("EVIL_PINGGY_STATE_DIR") or os.environ.get("PINGGY_MCP_STATE_DIR")
    if configured:
        return Path(configured).expanduser()
    return Path.home() / ".local" / "state" / "evil-pinggy"


STATE_DIR = _default_state_dir()
TUNNEL_DIR = STATE_DIR / "tunnels"
SESSION_DIR = STATE_DIR / "sessions"
LOOT_DIR = STATE_DIR / "loot"
CERT_DIR = STATE_DIR / "certs"
KNOWN_HOSTS = STATE_DIR / "known_hosts"
AUDIT_PATH = STATE_DIR / "audit.jsonl"

_ensure_lock = threading.Lock()
_ensured = False


def ensure_state() -> None:
    global _ensured
    if _ensured:
        return
    with _ensure_lock:
        if _ensured:
            return
        for directory in (STATE_DIR, TUNNEL_DIR, SESSION_DIR, LOOT_DIR, CERT_DIR):
            directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            with contextlib.suppress(OSError):
                os.chmod(directory, 0o700)
        _ensured = True


def utc_iso(epoch: float | None = None) -> str:
    moment = time.time() if epoch is None else epoch
    return datetime.fromtimestamp(moment, tz=timezone.utc).isoformat(timespec="seconds")


def strip_ansi(value: str) -> str:
    """Remove ANSI escapes and control bytes so MCP clients see clean text."""
    cleaned = _ANSI_OSC.sub("", value)
    cleaned = _ANSI_CSI.sub("", cleaned)
    cleaned = _ANSI_OTHER.sub("", cleaned)
    cleaned = cleaned.replace("\r\n", "\n").replace("\r", "")
    return _CONTROL.sub("", cleaned)


def redact(value: str, secrets: list[str]) -> str:
    redacted = value
    for secret in secrets:
        if secret:
            redacted = redacted.replace(secret, "<redacted>")
    return redacted


def sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def resolve_local_path(raw_path: str, *, for_write: bool = False) -> Path:
    if not raw_path or not raw_path.strip():
        raise ValueError("local path must not be empty")
    if "\x00" in raw_path:
        raise ValueError("local path must not contain NUL bytes")
    candidate = Path(raw_path).expanduser()
    if not candidate.is_absolute():
        candidate = LOOT_DIR / candidate
    candidate = candidate.resolve()
    if for_write:
        candidate.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    return candidate


def _canonical_event(event: dict[str, object]) -> str:
    return json.dumps(event, default=str, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


def _audit_hmac_key() -> bytes | None:
    key = os.environ.get("PINGGY_MCP_AUDIT_HMAC_KEY", "")
    return key.encode("utf-8") if key else None


def _event_digest(event_without_hash: dict[str, object], alg: str = "sha256") -> str:
    canonical = _canonical_event(event_without_hash).encode("utf-8")
    if alg == "hmac-sha256":
        key = _audit_hmac_key()
        if not key:
            raise ValueError("PINGGY_MCP_AUDIT_HMAC_KEY required for hmac-sha256 entries")
        return hmac.new(key, canonical, hashlib.sha256).hexdigest()
    return hashlib.sha256(canonical).hexdigest()


def audit_command_text(command: str) -> str:
    """Audit representation of a command; hash mode keeps secrets out of audit.jsonl."""
    mode = os.environ.get("PINGGY_MCP_AUDIT_COMMAND_MODE", "full").strip().lower()
    if mode == "hash":
        return f"sha256:{sha256_bytes(command.encode('utf-8'))[:16]} chars={len(command)}"
    return command[:2000]


class AuditLog:
    """Append-only, hash-chained JSONL record of every privileged operation."""

    def __init__(self, path: Path) -> None:
        self._path = path
        self._lock = threading.Lock()
        self._seq = 0
        self._tail_hash = _GENESIS_HASH
        self._loaded = False

    def _load_tail(self) -> None:
        """Recover seq/hash from the last complete entry; caller holds the lock."""
        self._loaded = True
        try:
            size = self._path.stat().st_size
        except OSError:
            return
        if size <= 0:
            return
        try:
            with open(self._path, "rb") as handle:
                handle.seek(max(0, size - _TAIL_SCAN_BYTES))
                chunk = handle.read()
        except OSError:
            return
        for raw_line in reversed(chunk.splitlines()):
            if not raw_line.strip():
                continue
            try:
                entry = json.loads(raw_line.decode("utf-8", "replace"))
            except ValueError:
                continue
            if not isinstance(entry, dict):
                continue
            seq = entry.get("seq")
            digest = entry.get("hash")
            if isinstance(seq, int) and seq > 0 and isinstance(digest, str) and len(digest) == 64:
                self._seq = seq
                self._tail_hash = digest
            return

    def record(self, action: str, **fields: object) -> None:
        ensure_state()
        with self._lock:
            if not self._loaded:
                self._load_tail()
            event: dict[str, object] = {"ts": utc_iso(), "action": action}
            event.update(fields)
            event["seq"] = self._seq + 1
            event["prev"] = self._tail_hash
            alg = "hmac-sha256" if _audit_hmac_key() else "sha256"
            event["alg"] = alg
            digest = _event_digest(event, alg)
            event["hash"] = digest
            line = json.dumps(event, default=str, ensure_ascii=True)
            try:
                fd = os.open(self._path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                with os.fdopen(fd, "a", encoding="utf-8") as handle:
                    handle.write(line + "\n")
            except OSError as exc:
                # Never write to stdout: it carries the MCP stdio protocol.
                print(f"evil-pinggy: audit write failed: {exc}", file=sys.stderr)
                return
            self._seq += 1
            self._tail_hash = digest


AUDIT = AuditLog(AUDIT_PATH)


def audit_tail(limit: int = 50, action: str | None = None) -> list[dict[str, object]]:
    """Return the most recent audit entries in chronological order."""
    bound = max(1, min(limit, 500))
    try:
        size = AUDIT_PATH.stat().st_size
    except OSError:
        return []
    window = 64 * 1024
    while True:
        start = max(0, size - window)
        try:
            with open(AUDIT_PATH, "rb") as handle:
                handle.seek(start)
                chunk = handle.read()
        except OSError:
            return []
        lines = chunk.decode("utf-8", "replace").splitlines()
        if start > 0 and lines:
            lines = lines[1:]
        entries: list[dict[str, object]] = []
        for line in lines:
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            if not isinstance(entry, dict):
                continue
            if action and entry.get("action") != action:
                continue
            entries.append(entry)
        if len(entries) >= bound or start == 0:
            return entries[-bound:]
        window = min(size, window * 4)


def verify_audit_chain(path: Path | None = None) -> dict[str, object]:
    """Recompute the audit hash chain and report the first broken link, if any."""
    target = AUDIT_PATH if path is None else path
    if not target.exists():
        return {
            "ok": True,
            "entries": 0,
            "path": str(target),
            "broken_at_line": None,
            "reason": None,
            "keyed": False,
        }
    previous_hash = _GENESIS_HASH
    entries = 0
    keyed_entries = 0

    def _fail(line_number: int | None, reason: str) -> dict[str, object]:
        return {
            "ok": False,
            "entries": entries,
            "path": str(target),
            "broken_at_line": line_number,
            "reason": reason,
        }

    try:
        with open(target, encoding="utf-8", errors="replace") as handle:
            for line_number, line in enumerate(handle, start=1):
                if not line.strip():
                    continue
                try:
                    entry = json.loads(line)
                except ValueError as exc:
                    return _fail(line_number, f"invalid json: {exc}")
                if not isinstance(entry, dict):
                    return _fail(line_number, "entry is not an object")
                recorded_hash = entry.pop("hash", None)
                if entry.get("seq") != entries + 1:
                    return _fail(line_number, f"unexpected seq {entry.get('seq')!r}")
                if entry.get("prev") != previous_hash:
                    return _fail(line_number, "previous hash mismatch")
                alg = str(entry.get("alg", "sha256"))
                if alg not in ("sha256", "hmac-sha256"):
                    return _fail(line_number, f"unsupported hash algorithm {alg!r}")
                if alg == "hmac-sha256" and _audit_hmac_key() is None:
                    return _fail(
                        line_number,
                        "hmac-sha256 entry requires PINGGY_MCP_AUDIT_HMAC_KEY",
                    )
                computed = _event_digest(entry, alg)
                if not isinstance(recorded_hash, str) or not hmac.compare_digest(
                    computed.encode("utf-8"), recorded_hash.encode("utf-8")
                ):
                    return _fail(line_number, "entry hash mismatch")
                if alg == "hmac-sha256":
                    keyed_entries += 1
                previous_hash = recorded_hash
                entries += 1
    except OSError as exc:
        return {
            "ok": False,
            "entries": entries,
            "path": str(target),
            "broken_at_line": None,
            "reason": str(exc),
        }
    return {
        "ok": True,
        "entries": entries,
        "path": str(target),
        "broken_at_line": None,
        "reason": None,
        "head_hash": previous_hash,
        "keyed": keyed_entries > 0,
    }


def audit_action_counts() -> dict[str, int]:
    """Count audit entries per action across the whole trail."""
    counts: dict[str, int] = {}
    try:
        with open(AUDIT_PATH, encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if not line.strip():
                    continue
                try:
                    entry = json.loads(line)
                except ValueError:
                    continue
                action = entry.get("action") if isinstance(entry, dict) else None
                if isinstance(action, str):
                    counts[action] = counts.get(action, 0) + 1
    except OSError:
        return {}
    return dict(sorted(counts.items(), key=lambda item: (-item[1], item[0])))


def list_loot_files(limit: int = 200) -> list[dict[str, object]]:
    """List files under the loot directory, newest first."""
    ensure_state()
    bound = max(1, min(limit, 1000))
    collected: list[tuple[float, dict[str, object]]] = []
    for root, _dirs, files in os.walk(LOOT_DIR):
        for name in files:
            path = Path(root) / name
            try:
                stat = path.stat()
            except OSError:
                continue
            try:
                relative = str(path.relative_to(LOOT_DIR))
            except ValueError:
                relative = str(path)
            collected.append(
                (
                    stat.st_mtime,
                    {
                        "path": relative,
                        "bytes": stat.st_size,
                        "modified_at": utc_iso(stat.st_mtime),
                        "absolute_path": str(path),
                    },
                )
            )
    collected.sort(key=lambda pair: pair[0], reverse=True)
    return [item for _mtime, item in collected[:bound]]
