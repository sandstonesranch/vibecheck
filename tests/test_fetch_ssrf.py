"""
SSRF guards. These are the tests that matter most: a scanner that can be
pointed at 169.254.169.254 is an attack tool, not a safety tool.

No live network here -- resolution is monkeypatched so the suite is
deterministic and CI-safe.
"""

from __future__ import annotations

import socket

import pytest

from vibecheck.fetch import BlockedTarget, resolve_public, validate_url


def _fake_resolver(mapping: dict[str, list[str]]):
    def getaddrinfo(host, *args, **kwargs):
        if host not in mapping:
            raise socket.gaierror(f"no such host {host}")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0))
                for ip in mapping[host]]
    return getaddrinfo


@pytest.mark.parametrize("target", [
    "http://127.0.0.1/",
    "http://127.0.0.1:8080/admin",
    "https://169.254.169.254/latest/meta-data/",
    "http://10.0.0.1/",
    "http://192.168.1.1/",
    "http://172.16.5.4/",
    "http://[::1]/",
    "http://0.0.0.0/",
    "http://100.100.100.200/",          # Alibaba metadata
    "http://192.0.0.192/",              # Oracle metadata
    "http://100.64.1.1/",               # carrier-grade NAT
])
def test_ip_literals_are_refused(target):
    with pytest.raises(BlockedTarget):
        validate_url(target)


@pytest.mark.parametrize("target", [
    "file:///etc/passwd",
    "gopher://evil.test/",
    "ftp://files.test/",
    "data:text/html,hi",
    "jar:http://x.test!/",
])
def test_non_http_schemes_are_refused(target):
    with pytest.raises(BlockedTarget):
        validate_url(target)


@pytest.mark.parametrize("host", [
    "localhost", "foo.localhost", "db.internal", "svc.cluster.local", "printer.local",
])
def test_internal_hostnames_are_refused(host):
    with pytest.raises(BlockedTarget):
        validate_url(f"http://{host}/")


def test_hostname_resolving_to_private_is_refused(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo",
                        _fake_resolver({"sneaky.test": ["10.1.2.3"]}))
    with pytest.raises(BlockedTarget, match="private"):
        validate_url("https://sneaky.test/")


def test_metadata_via_dns_is_refused(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo",
                        _fake_resolver({"meta.test": ["169.254.169.254"]}))
    with pytest.raises(BlockedTarget):
        validate_url("https://meta.test/")


def test_split_horizon_one_bad_answer_poisons_the_host(monkeypatch):
    """A host answering with one public and one private address is refused.

    Accepting the public answer is exactly how a rebinding setup wins.
    """
    monkeypatch.setattr(socket, "getaddrinfo",
                        _fake_resolver({"mixed.test": ["93.184.216.34", "127.0.0.1"]}))
    with pytest.raises(BlockedTarget):
        validate_url("https://mixed.test/")


def test_ipv4_mapped_ipv6_loopback_is_refused():
    with pytest.raises(BlockedTarget):
        validate_url("http://[::ffff:127.0.0.1]/")


def test_public_host_is_allowed(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo",
                        _fake_resolver({"example.test": ["93.184.216.34"]}))
    url, host = validate_url("https://example.test/path?q=1#frag")
    assert host == "example.test"
    assert url.endswith("/path?q=1")          # fragment stripped
    assert "#" not in url


def test_localhost_allowed_only_when_explicitly_permitted():
    with pytest.raises(BlockedTarget):
        resolve_public("127.0.0.1")
    assert resolve_public("127.0.0.1", allow_private=True) == ["127.0.0.1"]


def test_unresolvable_host_is_refused(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", _fake_resolver({}))
    with pytest.raises(BlockedTarget, match="cannot resolve"):
        validate_url("https://nope.test/")
