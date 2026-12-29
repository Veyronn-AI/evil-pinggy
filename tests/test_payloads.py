from __future__ import annotations

import base64

import pytest

from evil_pinggy.payloads import (
    default_payloads,
    payload_catalog,
    validate_endpoint,
)


def test_tcp_catalog_contains_expected_commands() -> None:
    catalog = payload_catalog("abc-1-2-3-4.run.pinggy-free.link", 41000, "tcp")
    assert "bash_dev_tcp" in catalog
    assert "powershell_encoded" in catalog
    bash = catalog["bash_dev_tcp"]["command"]
    assert "abc-1-2-3-4.run.pinggy-free.link" in bash
    assert "/41000" in bash


def test_tls_catalog_filters_plaintext_payloads() -> None:
    catalog = payload_catalog("abc-1-2-3-4.run.pinggy-free.link", 443, "tls")
    assert "bash_dev_tcp" not in catalog
    assert {"python3_tls", "socat_tls", "ncat_tls", "powershell_tls"} <= set(catalog)


def test_powershell_encoded_decodes_to_script() -> None:
    catalog = payload_catalog("abc.pinggy.link", 4444, "tcp", names=["powershell_encoded"])
    command = catalog["powershell_encoded"]["command"]
    encoded = command.split("-EncodedCommand ", 1)[1]
    script = base64.b64decode(encoded).decode("utf-16-le")
    assert "New-Object Net.Sockets.TcpClient" in script
    assert "'abc.pinggy.link',4444" in script


def test_endpoint_validation_rejects_injection() -> None:
    for host in ("host;id", "host name", "https://host", "", "host/evil"):
        with pytest.raises(ValueError):
            validate_endpoint(host, 4444, "tcp")
    with pytest.raises(ValueError):
        validate_endpoint("host", 0, "tcp")
    with pytest.raises(ValueError):
        validate_endpoint("host", 70000, "tcp")
    with pytest.raises(ValueError):
        validate_endpoint("host", 4444, "udp")


def test_unknown_payload_name_is_explicit() -> None:
    with pytest.raises(ValueError) as error:
        payload_catalog("host.pinggy.link", 4444, "tcp", names=["nope"])
    assert "available" in str(error.value)


def test_default_payloads_for_transport() -> None:
    tcp = default_payloads("host.pinggy.link", 4444, "tcp")
    tls = default_payloads("host.pinggy.link", 443, "tls")
    assert "bash_dev_tcp" in tcp
    assert "powershell_tls_encoded" in tls
    assert all(item["transport"] == "tls" for item in tls.values())


def test_expanded_catalog_covers_new_payloads() -> None:
    tcp = payload_catalog("host.pinggy.link", 4444, "tcp")
    assert {"bash_readline", "python2", "node", "telnet_mkfifo"} <= set(tcp)
    tls = payload_catalog("host.pinggy.link", 443, "tls")
    assert {"openssl_tls", "powershell_tls_encoded"} <= set(tls)
    assert "python2 -c" in tcp["python2"]["command"]


def test_powershell_tls_encoded_decodes_to_tls_script() -> None:
    catalog = payload_catalog("host.pinggy.link", 443, "tls", names=["powershell_tls_encoded"])
    encoded = catalog["powershell_tls_encoded"]["command"].split("-EncodedCommand ", 1)[1]
    script = base64.b64decode(encoded).decode("utf-16-le")
    assert "SslStream" in script
    assert "Net.Sockets.TcpClient" in script


def test_catalog_size_and_reconnect_variants() -> None:
    tcp = payload_catalog("host.pinggy.link", 4444, "tcp")
    tls = payload_catalog("host.pinggy.link", 443, "tls")
    assert len(tcp) >= 29
    assert len(tls) >= 15
    assert "while :; do" in tcp["bash_dev_tcp_reconnect"]["command"]
    assert "sleep 2" in tcp["python3_reconnect"]["command"]
    assert "while($true)" in tcp["powershell_reconnect"]["command"]
    assert "while :; do" in tls["python3_tls_reconnect"]["command"]
    assert "rejectUnauthorized:false" in tls["node_tls"]["command"]
    assert "VERIFY_NONE" in tls["ruby_tls"]["command"]
    for catalog in (tcp, tls):
        for name, item in catalog.items():
            assert item["command"].strip()
            assert "\n" not in item["command"], name
            assert item["notes"], name


def test_encoded_reconnect_powershell_variants_decode() -> None:
    for transport, port, name in (
        ("tcp", 4444, "powershell_encoded_reconnect"),
        ("tls", 443, "powershell_tls_encoded_reconnect"),
    ):
        catalog = payload_catalog("host.pinggy.link", port, transport, names=[name])
        encoded = catalog[name]["command"].split("-EncodedCommand ", 1)[1]
        script = base64.b64decode(encoded).decode("utf-16-le")
        assert "while($true)" in script
        assert "Net.Sockets.TcpClient" in script
        if transport == "tls":
            assert "SslStream" in script


def test_default_payloads_include_reconnect_variants() -> None:
    tcp = default_payloads("host.pinggy.link", 4444, "tcp")
    tls = default_payloads("host.pinggy.link", 443, "tls")
    assert "bash_dev_tcp_reconnect" in tcp
    assert "python3_reconnect" in tcp
    assert "python3_tls_reconnect" in tls


def test_platform_filter_windows() -> None:
    windows = payload_catalog("host.pinggy.link", 4444, "tcp", platform="windows")
    assert set(windows) == {
        "powershell",
        "powershell_encoded",
        "powershell_reconnect",
        "powershell_encoded_reconnect",
        "nc_exe",
    }
