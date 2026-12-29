from __future__ import annotations

import base64
import os
import shutil
import threading
import time
from pathlib import Path

import pytest

from evil_pinggy import shells as shells_module
from evil_pinggy.shells import (
    ShellListener,
    ShellSession,
    _ps_script,
    _wrap_command,
)
from evil_pinggy.stores import strip_ansi
from tests.helpers import FakeTarget, wait_until


@pytest.fixture()
def listener():
    server = ShellListener(port=0)
    try:
        yield server
    finally:
        server.stop()


def _connect(listener: ShellListener, timeout: float = 10.0) -> ShellSession:
    session = listener.wait_for_session(0, timeout)
    assert session is not None, "target did not connect"
    return session


def test_execute_returns_output_and_exit_code(listener: ShellListener) -> None:
    target = FakeTarget("127.0.0.1", listener.port)
    try:
        session = _connect(listener)
        result = session.execute("printf 'alpha-beta'")
        assert result["timed_out"] is False
        assert result["output"].strip() == "alpha-beta"
        assert result["exit_code"] == 0

        result = session.execute("false")
        assert result["exit_code"] == 1

        result = session.execute("echo shell-ok")
        assert "shell-ok" in str(result["output"])
    finally:
        target.stop()


def test_single_line_enforcement(listener: ShellListener) -> None:
    target = FakeTarget("127.0.0.1", listener.port)
    try:
        session = _connect(listener)
        with pytest.raises(ValueError):
            session.execute("echo one\necho two")
    finally:
        target.stop()


def test_timeout_returns_partial_output(listener: ShellListener) -> None:
    target = FakeTarget("127.0.0.1", listener.port)
    try:
        session = _connect(listener)
        result = session.execute("printf partial; sleep 2", timeout=1)
        assert result["timed_out"] is True
        assert "partial" in str(result["output"])
    finally:
        target.stop()


def test_read_offsets_are_incremental(listener: ShellListener) -> None:
    target = FakeTarget("127.0.0.1", listener.port)
    try:
        session = _connect(listener)
        session.execute("printf 'offset-check'")
        first = session.read(offset=0)
        assert "offset-check" in str(first["text"])
        assert first["next_offset"] >= first["start_offset"]
        second = session.read(offset=int(first["next_offset"]))
        assert "offset-check" not in str(second["text"])
    finally:
        target.stop()


def test_upload_download_roundtrip(listener: ShellListener, tmp_path) -> None:
    target = FakeTarget("127.0.0.1", listener.port)
    try:
        session = _connect(listener)
        payload = os.urandom(5000) + b"\x00\xff\x00binary"
        local_source = tmp_path / "source.bin"
        local_source.write_bytes(payload)
        remote_path = str(tmp_path / "remote.bin")

        uploaded = session.upload(local_source, remote_path, chunk_bytes=512)
        assert uploaded["verified"] is True
        assert uploaded["bytes"] == len(payload)
        assert Path(remote_path).read_bytes() == payload

        local_copy = tmp_path / "copy.bin"
        downloaded = session.download(remote_path, local_copy, max_bytes=1024 * 1024)
        assert downloaded["bytes"] == len(payload)
        assert local_copy.read_bytes() == payload
        assert local_copy.stat().st_mode & 0o777 == 0o600
        assert downloaded["sha256"] == uploaded["sha256"]
    finally:
        target.stop()


def test_listener_survives_target_reconnect(listener: ShellListener) -> None:
    first = FakeTarget("127.0.0.1", listener.port)
    session_one = _connect(listener)
    assert session_one.execute("printf first")["output"].strip() == "first"
    epoch, _ = listener.epoch_and_sessions()
    first.stop()
    assert wait_until(lambda: not session_one.alive, timeout=5)

    second = FakeTarget("127.0.0.1", listener.port)
    try:
        session_two = listener.wait_for_session(epoch, 10)
        assert session_two is not None
        assert session_two.id != session_one.id
        assert session_two.execute("printf second")["output"].strip() == "second"
    finally:
        second.stop()


def test_encrypted_listener() -> None:
    if shutil.which("openssl") is None:
        pytest.skip("openssl not available")
    secure = ShellListener(port=0, encrypted=True)
    target = FakeTarget("127.0.0.1", secure.port, encrypted=True)
    try:
        session = secure.wait_for_session(0, 10)
        assert session is not None
        assert session.encrypted is True
        result = session.execute("printf 'tls-ok'")
        assert result["output"].strip() == "tls-ok"
    finally:
        target.stop()
        secure.stop()


def test_output_is_truncated_for_agents(listener: ShellListener) -> None:
    target = FakeTarget("127.0.0.1", listener.port)
    try:
        session = _connect(listener)
        result = session.execute("yes x | head -c 6000", max_output_chars=1000)
        assert result["output_truncated"] is True
        assert int(result["output_chars"]) >= 6000
        assert len(str(result["output"])) < 1500
        assert "omitted" in str(result["output"])
    finally:
        target.stop()


def test_pty_echo_upload_download(listener: ShellListener, tmp_path) -> None:
    if shutil.which("script") is None:
        pytest.skip("script not available")
    target = FakeTarget(
        "127.0.0.1",
        listener.port,
        shell="script",
        shell_args=["-qfc", "/bin/sh", "/dev/null"],
    )
    try:
        session = _connect(listener)
        result = session.execute("printf 'pty-ok'", timeout=20)
        assert "pty-ok" in str(result["output"])

        payload = os.urandom(3000)
        source = tmp_path / "pty-source.bin"
        source.write_bytes(payload)
        remote = str(tmp_path / "pty-remote.bin")
        session.upload(source, remote, chunk_bytes=512)
        copy = tmp_path / "pty-copy.bin"
        session.download(remote, copy, max_bytes=1024 * 1024)
        assert copy.read_bytes() == payload
    finally:
        target.stop()


def test_marker_wrappers() -> None:
    posix = _wrap_command("id", "MARKER", "posix")
    assert "MARKER" in posix and "$?" in posix
    powershell = _wrap_command("whoami", "MARKER", "powershell")
    assert "MARKER" in powershell and "$?" in powershell
    cmd = _wrap_command("whoami", "MARKER", "cmd")
    assert "MARKER" in cmd and "unknown" in cmd


def test_ansi_cleanup() -> None:
    raw = "\x1b[31mred\x1b[0m\r\nplain\x07"
    assert strip_ansi(raw) == "red\nplain"


def test_run_script_executes_multiline_posix(listener: ShellListener) -> None:
    target = FakeTarget("127.0.0.1", listener.port)
    try:
        session = _connect(listener)
        script = "value=41\necho $((value + 1))\nprintf 'line-two\\n'\n"
        result = session.run_script(script, timeout=20)
        assert result["timed_out"] is False
        assert result["exit_code"] == 0
        assert "42" in str(result["output"])
        assert "line-two" in str(result["output"])
        assert result["script_chars"] == len(script)
        assert "command" not in result
    finally:
        target.stop()


def test_read_wait_returns_new_output(listener: ShellListener) -> None:
    target = FakeTarget("127.0.0.1", listener.port)
    try:
        session = _connect(listener)
        tip = int(session.read(offset=0)["next_offset"])
        worker = threading.Thread(
            target=lambda: (time.sleep(0.4), session.execute("printf 'late-output'")),
            daemon=True,
        )
        worker.start()
        result = session.read(offset=tip, wait_seconds=5)
        worker.join(timeout=10)
        assert "late-output" in str(result["text"])
    finally:
        target.stop()


def test_busy_session_rejects_concurrent_execute(listener: ShellListener, monkeypatch) -> None:
    target = FakeTarget("127.0.0.1", listener.port)
    try:
        session = _connect(listener)
        monkeypatch.setattr(shells_module, "EXEC_LOCK_GRACE_SECONDS", 0.1)
        assert session._exec_lock.acquire(timeout=1)
        try:
            with pytest.raises(RuntimeError, match="busy running another command"):
                session.execute("printf 'never'")
        finally:
            session._exec_lock.release()
        assert session.execute("printf 'after'")["output"].strip() == "after"
    finally:
        target.stop()


def test_upload_rejects_unknown_shell(listener: ShellListener, tmp_path) -> None:
    target = FakeTarget("127.0.0.1", listener.port)
    try:
        session = _connect(listener)
        source = tmp_path / "payload.bin"
        source.write_bytes(b"data")
        with pytest.raises(ValueError, match="shell must be"):
            session.upload(source, "/tmp/x", shell="fish")
    finally:
        target.stop()


def test_download_missing_file_reports_stat_error(listener: ShellListener, tmp_path) -> None:
    target = FakeTarget("127.0.0.1", listener.port)
    try:
        session = _connect(listener)
        with pytest.raises(RuntimeError, match="stat remote file"):
            session.download(str(tmp_path / "missing.bin"), tmp_path / "out.bin")
    finally:
        target.stop()


def test_transcripts_can_be_disabled(listener: ShellListener, monkeypatch) -> None:
    monkeypatch.setenv("PINGGY_MCP_TRANSCRIPTS", "off")
    target = FakeTarget("127.0.0.1", listener.port)
    try:
        session = _connect(listener)
        info = session.info()
        assert info["transcript_enabled"] is False
        assert info["transcript_path"] is None
        assert info["shell_hint"] == "posix"
        result = session.execute("printf 'no-transcript'")
        assert result["output"].strip() == "no-transcript"
        assert not session._transcript_path.exists()
    finally:
        target.stop()


def test_powershell_wrapper_tracks_exit_code() -> None:
    wrapped = _wrap_command("Get-ChildItem", "MARKER", "powershell")
    assert "LASTEXITCODE=0" in wrapped
    assert "$pgxOk=$?" in wrapped
    assert "MARKER:$pgxCode" in wrapped


def test_ps_script_cmd_bridge_uses_encoded_command() -> None:
    script = 'Write-Output "quoted"; $x = 1'
    bridged = _ps_script("cmd", script)
    prefix = "powershell -NoProfile -NonInteractive -EncodedCommand "
    assert bridged.startswith(prefix)
    decoded = base64.b64decode(bridged[len(prefix) :]).decode("utf-16-le")
    assert decoded == script
    assert _ps_script("powershell", script) == script
