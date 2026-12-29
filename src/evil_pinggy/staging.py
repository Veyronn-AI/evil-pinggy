"""Single-file staging server with an unguessable URL path."""

from __future__ import annotations

import contextlib
import hmac
import secrets
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from .stores import AUDIT, ensure_state, sha256_file, utc_iso

_CHUNK = 256 * 1024


class StageServer:
    def __init__(self, file_path: Path, max_downloads: int = 0) -> None:
        ensure_state()
        if not file_path.is_file():
            raise FileNotFoundError(f"staging source is not a regular file: {file_path}")
        if max_downloads < 0:
            raise ValueError("max_downloads must be >= 0 (0 means unlimited)")
        self.id = "st-" + secrets.token_hex(3)
        self.file_path = file_path
        self.file_size = file_path.stat().st_size
        self.file_sha256 = sha256_file(file_path)
        self.secret_path = "/" + secrets.token_urlsafe(24)
        self.max_downloads = max_downloads
        self.downloads = 0
        self.public_url: str | None = None
        self.created_at = time.time()
        self.hits: deque[dict[str, object]] = deque(maxlen=200)
        self._lock = threading.Lock()
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _StageHandler)
        self._server.daemon_threads = True
        self._server.stage = self  # type: ignore[attr-defined]
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(
            target=self._server.serve_forever, name=f"stage-{self.id}", daemon=True
        )
        self._thread.start()
        AUDIT.record(
            "stage_start",
            stage_id=self.id,
            file=str(file_path),
            bytes=self.file_size,
            sha256=self.file_sha256,
            max_downloads=max_downloads,
        )

    def set_public_url(self, public_url: str) -> None:
        with self._lock:
            self.public_url = public_url

    def has_capacity(self) -> bool:
        with self._lock:
            return not self.max_downloads or self.downloads < self.max_downloads

    def reserve_download(self) -> bool:
        with self._lock:
            if self.max_downloads and self.downloads >= self.max_downloads:
                return False
            self.downloads += 1
            return True

    def record_hit(
        self,
        peer: str,
        user_agent: str,
        delivered: int,
        complete: bool,
        status: int,
    ) -> None:
        with self._lock:
            self.hits.append(
                {
                    "at": utc_iso(),
                    "peer": peer,
                    "user_agent": user_agent[:300],
                    "bytes": delivered,
                    "complete": complete,
                    "status": status,
                }
            )
        AUDIT.record(
            "stage_hit",
            stage_id=self.id,
            peer=peer,
            bytes=delivered,
            complete=complete,
            user_agent=user_agent[:300],
        )

    def snapshot(self, public_url: str | None = None) -> dict[str, object]:
        with self._lock:
            hits = list(self.hits)
            downloads = self.downloads
            effective_url = public_url if public_url is not None else self.public_url
        return {
            "stage_id": self.id,
            "file_path": str(self.file_path),
            "bytes": self.file_size,
            "sha256": self.file_sha256,
            "local_port": self.port,
            "secret_path": self.secret_path,
            "public_url": effective_url,
            "max_downloads": self.max_downloads,
            "downloads": downloads,
            "created_at": utc_iso(self.created_at),
            "hits": hits[-20:],
        }

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        if self._thread.is_alive():
            self._thread.join(timeout=5)
        AUDIT.record("stage_stop", stage_id=self.id, downloads=self.downloads)


class _StageHandler(BaseHTTPRequestHandler):
    server_version = "stage/1.0"
    sys_version = ""

    def log_message(self, format: str, *args: object) -> None:
        return

    def do_GET(self) -> None:
        self._serve(head_only=False)

    def do_HEAD(self) -> None:
        self._serve(head_only=True)

    def _client_peer(self) -> str:
        forwarded = self.headers.get("X-Forwarded-For", "")
        if forwarded:
            first = forwarded.split(",")[0].strip()
            if first and len(first) <= 64:
                return first
        real_ip = self.headers.get("X-Real-IP", "").strip()
        if real_ip and len(real_ip) <= 64:
            return real_ip
        return self.client_address[0]

    def _serve(self, head_only: bool) -> None:
        # client drops mid-transfer; keep the server quiet
        with contextlib.suppress(OSError):
            self._serve_unlocked(head_only)

    def _serve_unlocked(self, head_only: bool) -> None:
        stage: StageServer = self.server.stage  # type: ignore[attr-defined]
        requested = urlsplit(self.path).path
        if not hmac.compare_digest(requested, stage.secret_path):
            self._not_found()
            return
        if head_only and not stage.has_capacity():
            self._not_found()
            return

        try:
            handle = open(stage.file_path, "rb")  # noqa: SIM115 - streamed inside the handler
        except OSError:
            self._not_found()
            return

        with handle:
            if head_only:
                if not stage.has_capacity():
                    self._not_found()
                    return
            elif not stage.reserve_download():
                self._not_found()
                return
            peer = self._client_peer()
            user_agent = self.headers.get("User-Agent", "")
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(stage.file_size))
            safe_name = stage.file_path.name.replace('"', "_").replace("\r", "_").replace("\n", "_")
            self.send_header("Content-Disposition", f'attachment; filename="{safe_name}"')
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            if head_only:
                stage.record_hit(peer, user_agent, 0, True, 200)
                return

            delivered = 0
            complete = False
            try:
                while True:
                    block = handle.read(_CHUNK)
                    if not block:
                        complete = True
                        break
                    self.wfile.write(block)
                    delivered += len(block)
            except OSError:
                complete = False
            finally:
                stage.record_hit(peer, user_agent, delivered, complete, 200)

    def _not_found(self) -> None:
        body = b"not found\n"
        self.send_response(404)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)


class StageManager:
    def __init__(self) -> None:
        self._stages: dict[str, StageServer] = {}
        self._lock = threading.Lock()

    def start(self, file_path: Path, max_downloads: int = 0) -> StageServer:
        stage = StageServer(file_path, max_downloads=max_downloads)
        with self._lock:
            self._stages[stage.id] = stage
        return stage

    def get(self, stage_id: str) -> StageServer:
        with self._lock:
            stage = self._stages.get(stage_id)
        if stage is None:
            raise KeyError(f"unknown stage_id {stage_id!r}")
        return stage

    def stop(self, stage_id: str) -> None:
        stage = self.get(stage_id)
        stage.stop()
        with self._lock:
            self._stages.pop(stage_id, None)

    def list(self) -> list[dict[str, object]]:
        with self._lock:
            return [stage.snapshot() for stage in self._stages.values()]

    def shutdown(self) -> None:
        with self._lock:
            stages = list(self._stages.values())
            self._stages.clear()
        for stage in stages:
            with contextlib.suppress(Exception):
                stage.stop()
