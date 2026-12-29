from __future__ import annotations

import asyncio
import json

from evil_pinggy.server import _http_transport_security, _HttpGateway


def test_http_transport_security_allows_sidecar_and_localhost(monkeypatch) -> None:
    monkeypatch.setenv("PINGGY_MCP_ALLOWED_HOSTS", "extra.internal:9000")
    monkeypatch.setenv("PINGGY_MCP_ALLOWED_ORIGINS", "https://console.internal")
    settings = _http_transport_security()
    assert settings.enable_dns_rebinding_protection is True
    assert "127.0.0.1:*" in settings.allowed_hosts
    assert "evil-pinggy:*" in settings.allowed_hosts
    assert "pinggy-redteam:*" in settings.allowed_hosts
    assert "extra.internal:9000" in settings.allowed_hosts
    assert "http://localhost:*" in settings.allowed_origins
    assert "https://console.internal" in settings.allowed_origins


def _call_gateway(gateway: _HttpGateway, path: str, headers=None, method: str = "POST"):
    sent: list[dict] = []
    inner_calls: list[dict] = []

    async def inner_app(scope, receive, send):
        inner_calls.append(scope)
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"inner"})

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        sent.append(message)

    gateway._app = inner_app
    scope = {
        "type": "http",
        "method": method,
        "path": path,
        "headers": headers or [],
        "query_string": b"",
    }
    asyncio.run(gateway(scope, receive, send))
    status = next(
        (message["status"] for message in sent if message["type"] == "http.response.start"), None
    )
    body = b"".join(
        message.get("body", b"") for message in sent if message["type"] == "http.response.body"
    )
    return status, body, inner_calls


def test_gateway_health_endpoint_is_unauthenticated() -> None:
    gateway = _HttpGateway(lambda scope, receive, send: None, token="secret-token")
    status, body, inner = _call_gateway(gateway, "/healthz", method="GET")
    assert status == 200
    payload = json.loads(body)
    assert payload["status"] == "ok"
    assert payload["service"] == "evil-pinggy"
    assert inner == []


def test_gateway_requires_bearer_token_when_configured() -> None:
    gateway = _HttpGateway(lambda scope, receive, send: None, token="secret-token")
    status, body, inner = _call_gateway(gateway, "/mcp")
    assert status == 401
    assert inner == []
    assert json.loads(body) == {"error": "unauthorized"}

    wrong_status, _, wrong_inner = _call_gateway(
        gateway, "/mcp", headers=[(b"authorization", b"Bearer nope")]
    )
    assert wrong_status == 401
    assert wrong_inner == []

    ok_status, ok_body, ok_inner = _call_gateway(
        gateway, "/mcp", headers=[(b"authorization", b"Bearer secret-token")]
    )
    assert ok_status == 200
    assert ok_body == b"inner"
    assert len(ok_inner) == 1


def test_gateway_without_token_passes_through() -> None:
    gateway = _HttpGateway(lambda scope, receive, send: None, token=None)
    status, body, inner = _call_gateway(gateway, "/mcp")
    assert status == 200
    assert body == b"inner"
    assert len(inner) == 1
