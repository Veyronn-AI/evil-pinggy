from __future__ import annotations

import urllib.error
import urllib.request

import pytest

from evil_pinggy.staging import StageManager, StageServer
from tests.helpers import wait_until


def _get(url: str) -> tuple[int, bytes]:
    with urllib.request.urlopen(url, timeout=10) as response:
        return response.status, response.read()


def test_stage_serves_only_secret_path(tmp_path) -> None:
    source = tmp_path / "stage.bin"
    payload = b"\x7fELF" + b"stage-payload" * 100
    source.write_bytes(payload)
    stage = StageServer(source)
    try:
        url = f"http://127.0.0.1:{stage.port}{stage.secret_path}"
        status, body = _get(url)
        assert status == 200 and body == payload
        assert wait_until(lambda: stage.downloads == 1 and len(stage.hits) == 1, timeout=3)

        with pytest.raises(urllib.error.HTTPError) as error:
            _get(f"http://127.0.0.1:{stage.port}/")
        assert error.value.code == 404
    finally:
        stage.stop()


def test_one_shot_stage(tmp_path) -> None:
    source = tmp_path / "once.txt"
    source.write_bytes(b"one time")
    stage = StageServer(source, max_downloads=1)
    try:
        url = f"http://127.0.0.1:{stage.port}{stage.secret_path}"
        assert _get(url)[1] == b"one time"
        with pytest.raises(urllib.error.HTTPError) as error:
            _get(url)
        assert error.value.code == 404
    finally:
        stage.stop()


def test_stage_rejects_missing_source(tmp_path) -> None:
    with pytest.raises(FileNotFoundError):
        StageServer(tmp_path / "missing.bin")


def test_stage_list_includes_public_url(tmp_path) -> None:
    source = tmp_path / "second-stage.bin"
    source.write_bytes(b"payload")
    manager = StageManager()
    stage = manager.start(source)
    try:
        public_url = f"https://demo.pinggy.link{stage.secret_path}"
        stage.set_public_url(public_url)
        listed = manager.list()
        assert listed[0]["public_url"] == public_url
    finally:
        manager.shutdown()


def test_stage_records_forwarded_peer(tmp_path) -> None:
    source = tmp_path / "forwarded.bin"
    source.write_bytes(b"x" * 64)
    stage = StageServer(source)
    try:
        url = f"http://127.0.0.1:{stage.port}{stage.secret_path}"
        request = urllib.request.Request(url, headers={"X-Forwarded-For": "203.0.113.7, 10.0.0.1"})
        with urllib.request.urlopen(request, timeout=10) as response:
            assert response.status == 200
        assert wait_until(lambda: len(stage.hits) == 1, timeout=3)
        assert stage.hits[0]["peer"] == "203.0.113.7"
    finally:
        stage.stop()


def test_head_does_not_consume_one_shot(tmp_path) -> None:
    source = tmp_path / "head-once.bin"
    payload = b"head-check"
    source.write_bytes(payload)
    stage = StageServer(source, max_downloads=1)
    try:
        url = f"http://127.0.0.1:{stage.port}{stage.secret_path}"
        head = urllib.request.Request(url, method="HEAD")
        with urllib.request.urlopen(head, timeout=10) as response:
            assert response.status == 200
            assert response.read() == b""
        assert stage.downloads == 0
        assert _get(url)[1] == payload
        with pytest.raises(urllib.error.HTTPError) as error:
            urllib.request.urlopen(urllib.request.Request(url, method="HEAD"), timeout=10)
        assert error.value.code == 404
    finally:
        stage.stop()
