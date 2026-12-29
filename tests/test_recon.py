from __future__ import annotations

import shutil
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from evil_pinggy.recon import (
    MAX_SCAN_TARGETS,
    build_dns_resolve_script,
    build_http_probe_script,
    build_network_info_script,
    build_port_scan_script,
    build_survey_script,
    clip_sections,
    expand_targets,
    guess_service,
    parse_dns_resolve_output,
    parse_http_probe_output,
    parse_network_info,
    parse_port_scan_output,
    parse_ports,
    parse_survey_output,
    summarize_survey,
    validate_hostnames,
    validate_urls,
)
from evil_pinggy.shells import ShellListener
from tests.helpers import FakeTarget


def test_parse_ports_handles_lists_and_ranges() -> None:
    assert parse_ports("443, 22, 8000-8002, 22") == [22, 443, 8000, 8001, 8002]


@pytest.mark.parametrize("spec", ["", "0", "70000", "12-9", "abc", "80-"])
def test_parse_ports_rejects_invalid(spec: str) -> None:
    with pytest.raises(ValueError):
        parse_ports(spec)


def test_expand_targets_mixes_hosts_networks_and_dedupes() -> None:
    resolved = expand_targets(["127.0.0.1", "127.0.0.1", "10.0.0.0/30", "internal.lab"])
    assert resolved == ["127.0.0.1", "10.0.0.1", "10.0.0.2", "internal.lab"]


def test_expand_targets_rejects_injection_and_huge_ranges() -> None:
    with pytest.raises(ValueError):
        expand_targets(["host;id"])
    with pytest.raises(ValueError):
        expand_targets(["10.0.0.0/8"])
    assert MAX_SCAN_TARGETS == 256


def test_parse_port_scan_output_handles_partial_results() -> None:
    text = (
        'noise\nPGXOPEN ["10.0.0.5", 22]\nPGXOPEN ["10.0.0.5", 443]\n'
        "PGXDONE 20 1 1.50 1\nPGXERR python3 not found\n"
    )
    parsed = parse_port_scan_output(text)
    assert parsed["open_ports"] == [
        {"host": "10.0.0.5", "port": 22, "banner": ""},
        {"host": "10.0.0.5", "port": 443, "banner": ""},
    ]
    assert parsed["summary"] == {
        "probes": 20,
        "hosts": 1,
        "elapsed_seconds": 1.5,
        "deadline_reached": True,
    }
    assert parsed["errors"] == ["python3 not found"]


def test_parse_survey_output_and_signals() -> None:
    text = (
        "banner\n===PGX_SECTION identity===\nuid=0(root) gid=0(root)\n"
        "===PGX_SECTION sudo===\nUser root may run: NOPASSWD: /usr/bin/id\n"
        "===PGX_SECTION suid===\n/usr/bin/sudo\n/usr/bin/passwd\n"
        "===PGX_SECTION docker===\n/var/run/docker.sock\n"
        "===PGX_SECTION listeners===\n0.0.0.0:22\n"
        "===PGX_SECTION end===\n"
    )
    sections = parse_survey_output(text)
    assert "banner" not in sections
    assert "end" not in sections
    assert sections["identity"].startswith("uid=0")
    signals = summarize_survey(sections)
    assert signals["current_user_root"] is True
    assert signals["sudo_nopasswd"] is True
    assert signals["docker"] is True
    assert signals["suid_binaries"] == 2
    assert signals["listening_services"] == 1


def test_survey_scripts_cover_expected_sections() -> None:
    posix = build_survey_script("posix")
    for section in ("identity", "os", "network", "listeners", "sudo", "suid", "docker", "env_keys"):
        assert f"section {section}" in posix
    powershell = build_survey_script("cmd")
    assert "Section identity" in powershell
    assert "===PGX_SECTION $name===" in powershell
    assert "Get-NetTCPConnection" in powershell
    with pytest.raises(ValueError):
        build_survey_script("fish")


def test_clip_sections_limits_size() -> None:
    clipped = clip_sections({"big": "a" * 9000})
    assert len(clipped["big"]) < 8100
    assert "chars omitted" in clipped["big"]


def _free_local_port() -> int:
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


@pytest.mark.skipif(shutil.which("python3") is None, reason="python3 required on target")
def test_port_scan_executes_on_target() -> None:
    listener = ShellListener(port=0)
    target = FakeTarget("127.0.0.1", listener.port)
    service = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    service.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    service.bind(("127.0.0.1", 0))
    service.listen(4)
    open_port = service.getsockname()[1]
    closed_port = _free_local_port()
    try:
        session = listener.wait_for_session(0, 10)
        assert session is not None
        script = build_port_scan_script(
            ["127.0.0.1"],
            [open_port, closed_port],
            connect_timeout=0.3,
            workers=4,
            deadline_seconds=15,
        )
        result = session.run_script(script, timeout=25, shell="posix")
        assert result["exit_code"] == 0
        parsed = parse_port_scan_output(str(result["output"]))
        open_ports = {(item["host"], item["port"]) for item in parsed["open_ports"]}
        assert ("127.0.0.1", open_port) in open_ports
        assert ("127.0.0.1", closed_port) not in open_ports
        assert parsed["summary"] is not None
        assert parsed["summary"]["deadline_reached"] is False
    finally:
        service.close()
        target.stop()
        listener.stop()


def test_survey_executes_on_target() -> None:
    listener = ShellListener(port=0)
    target = FakeTarget("127.0.0.1", listener.port)
    try:
        session = listener.wait_for_session(0, 10)
        assert session is not None
        result = session.run_script(build_survey_script("posix"), timeout=45, shell="posix")
        sections = parse_survey_output(str(result["output"]))
        assert {"identity", "os", "host", "network"} <= set(sections)
        assert "uid=" in sections["identity"]
        signals = summarize_survey(sections)
        assert "current_user_root" in signals
    finally:
        target.stop()
        listener.stop()


def test_parse_network_info_extracts_topology() -> None:
    sample = (
        "===PGXNET interfaces===\n"
        "1: lo    inet 127.0.0.1/8 scope host lo\n"
        "2: eth0    inet 10.0.4.15/24 brd 10.0.4.255 scope global eth0\n"
        "2: eth0    inet6 fe80::1/64 scope link\n"
        "===PGXNET routes===\n"
        "default via 10.0.4.1 dev eth0\n"
        "10.0.4.0/24 dev eth0 proto kernel scope link src 10.0.4.15\n"
        "172.17.0.0/16 dev docker0 proto kernel scope link src 172.17.0.1\n"
        "===PGXNET dns===\n"
        "nameserver 10.0.4.2\nnameserver 1.1.1.1\n"
        "===PGXNET hosts===\n"
        "10.0.4.20 db.internal db\n"
        "===PGXNET neighbors===\n"
        "10.0.4.1 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE\n"
        "===PGXNET listeners===\n"
        'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))\n'
        'tcp LISTEN 0 128 127.0.0.1:8080 0.0.0.0:* users:(("app",pid=2,fd=4))\n'
        "===PGXNET end===\n"
    )
    parsed = parse_network_info(sample)
    assert {"interfaces", "routes", "dns", "hosts", "neighbors", "listeners"} <= set(
        parsed["sections_found"]
    )
    assert {"name": "eth0", "cidr": "10.0.4.15/24"} in parsed["interfaces"]
    assert {"name": "lo", "cidr": "127.0.0.1/8"} in parsed["interfaces"]
    assert parsed["default_gateways"] == ["10.0.4.1"]
    assert parsed["dns_servers"] == ["10.0.4.2", "1.1.1.1"]
    assert parsed["hosts"] == [{"ip": "10.0.4.20", "names": ["db.internal", "db"]}]
    assert parsed["neighbors"][0]["ip"] == "10.0.4.1"
    assert parsed["neighbors"][0]["mac"] == "aa:bb:cc:dd:ee:ff"
    assert "0.0.0.0:22" in parsed["listen_sockets"]
    assert "127.0.0.1:8080" in parsed["listen_sockets"]
    suggested = parsed["suggested_scan_targets"]
    assert "10.0.4.0/24" in suggested
    # /16 is larger than the scanner target limit (256) and is intentionally excluded
    assert "172.17.0.0/16" not in suggested
    assert "127.0.0.0/8" not in suggested


def test_network_info_executes_on_target() -> None:
    listener = ShellListener(port=0)
    target = FakeTarget("127.0.0.1", listener.port)
    try:
        session = listener.wait_for_session(0, 10)
        assert session is not None
        result = session.run_script(build_network_info_script(), timeout=30, shell="posix")
        parsed = parse_network_info(str(result["output"]))
        assert "interfaces" in parsed["sections_found"]
        assert "routes" in parsed["sections_found"]
        assert "dns" in parsed["sections_found"]
        assert isinstance(parsed["suggested_scan_targets"], list)
    finally:
        target.stop()
        listener.stop()


def test_validate_hostnames_and_urls() -> None:
    assert validate_hostnames(["localhost", "127.0.0.1", "Host.Internal."]) == [
        "localhost",
        "127.0.0.1",
        "Host.Internal",
    ]
    with pytest.raises(ValueError):
        validate_hostnames([])
    with pytest.raises(ValueError):
        validate_hostnames(["bad host"])
    with pytest.raises(ValueError):
        validate_hostnames(["host;id"])
    with pytest.raises(ValueError):
        validate_hostnames(["a" * 300])
    assert validate_urls(["http://127.0.0.1:8080/a", "https://internal.local/"]) == [
        "http://127.0.0.1:8080/a",
        "https://internal.local/",
    ]
    for bad in (["ftp://host/x"], ["file:///etc/passwd"], ["http://"], ["http://host/a b"], []):
        with pytest.raises(ValueError):
            validate_urls(bad)


def test_parse_dns_resolve_output() -> None:
    text = (
        'PGXDNS {"name": "localhost", "ipv4": ["127.0.0.1"], "ipv6": ["::1"]}\n'
        'PGXDNS {"name": "nope.internal", "error": "Name or service not known"}\n'
        "PGXERR python3 not found\n"
    )
    parsed = parse_dns_resolve_output(text)
    assert parsed["results"][0]["ipv4"] == ["127.0.0.1"]
    assert "error" in parsed["results"][1]
    assert parsed["errors"] == ["python3 not found"]


def test_dns_resolve_executes_on_target() -> None:
    if shutil.which("python3") is None:
        pytest.skip("python3 required on target")
    listener = ShellListener(port=0)
    target = FakeTarget("127.0.0.1", listener.port)
    try:
        session = listener.wait_for_session(0, 10)
        assert session is not None
        result = session.run_script(
            build_dns_resolve_script(["localhost"]), timeout=20, shell="posix"
        )
        parsed = parse_dns_resolve_output(str(result["output"]))
        assert parsed["results"], result["output"]
        assert "127.0.0.1" in parsed["results"][0].get("ipv4", [])
    finally:
        target.stop()
        listener.stop()


def test_parse_http_probe_output() -> None:
    text = (
        'PGXHTTP {"url": "http://a/", "status": 200, "title": "App", "headers": {"server": "x"}}\n'
        'PGXHTTP {"url": "http://b/", "error": "timed out"}\n'
    )
    parsed = parse_http_probe_output(text)
    assert parsed["results"][0]["title"] == "App"
    assert parsed["results"][1]["error"] == "timed out"


class _ProbeHandler(BaseHTTPRequestHandler):
    server_version = "ProbeTest/1.0"
    sys_version = ""

    def log_message(self, format: str, *args: object) -> None:
        return

    def do_GET(self) -> None:
        body = b"<html><head><title>Intranet App</title></head><body>hello probe</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Powered-By", "probe-framework")
        self.end_headers()
        self.wfile.write(body)


def test_http_probe_executes_on_target() -> None:
    if shutil.which("python3") is None:
        pytest.skip("python3 required on target")
    server = ThreadingHTTPServer(("127.0.0.1", 0), _ProbeHandler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    listener = ShellListener(port=0)
    target = FakeTarget("127.0.0.1", listener.port)
    try:
        session = listener.wait_for_session(0, 10)
        assert session is not None
        url = f"http://127.0.0.1:{server.server_address[1]}/"
        script = build_http_probe_script([url], per_request_timeout=5.0, max_body_chars=800)
        result = session.run_script(script, timeout=25, shell="posix")
        parsed = parse_http_probe_output(str(result["output"]))
        assert len(parsed["results"]) == 1, result["output"]
        hit = parsed["results"][0]
        assert hit["status"] == 200
        assert hit["title"] == "Intranet App"
        assert "ProbeTest" in hit["headers"].get("server", "")
        assert hit["headers"].get("x-powered-by") == "probe-framework"
        assert "hello probe" in hit["body_preview"]
    finally:
        target.stop()
        listener.stop()
        server.shutdown()
        server.server_close()


def test_port_scan_returns_banner_and_service_label() -> None:
    if shutil.which("python3") is None:
        pytest.skip("python3 required on target")
    banner_server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    banner_server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    banner_server.bind(("127.0.0.1", 0))
    banner_server.listen(4)
    banner_port = banner_server.getsockname()[1]

    def _serve_banner() -> None:
        try:
            conn, _ = banner_server.accept()
        except OSError:
            return
        with conn:
            conn.sendall(b"SSH-2.0-OpenSSH_9.9-test\r\n")
            time.sleep(0.2)

    thread = threading.Thread(target=_serve_banner, daemon=True)
    thread.start()
    listener = ShellListener(port=0)
    target = FakeTarget("127.0.0.1", listener.port)
    try:
        session = listener.wait_for_session(0, 10)
        assert session is not None
        script = build_port_scan_script(
            ["127.0.0.1"],
            [banner_port],
            connect_timeout=0.5,
            workers=2,
            deadline_seconds=10,
            grab_banners=True,
            banner_timeout=1.0,
        )
        result = session.run_script(script, timeout=25, shell="posix")
        parsed = parse_port_scan_output(str(result["output"]))
        assert len(parsed["open_ports"]) == 1, result["output"]
        assert "SSH-2.0-OpenSSH_9.9-test" in parsed["open_ports"][0]["banner"]
        assert guess_service(22) == "ssh"
        assert guess_service(8080) == "http-proxy"
        assert guess_service(65535) == "unknown"
    finally:
        target.stop()
        listener.stop()
        banner_server.close()
        thread.join(timeout=2)
