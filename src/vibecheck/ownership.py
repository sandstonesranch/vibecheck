"""
Ownership verification.

Active testing against someone else's site is unauthorised access. VibeCheck
will not do it without proof, and the proof is the same challenge/response
shape used elsewhere in the org: a token bound to the host, placed either in
DNS or at a well-known URL, and read back by us rather than asserted by the
caller.

localhost is the one exception, handled by the caller: scanning a dev server
you started yourself needs no ceremony.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import os
import random
import secrets
import socket
import struct
from pathlib import Path
from urllib.parse import urlparse

from .fetch import FetchError, SafeClient, validate_url

DNS_LABEL = "_vibecheck"
WELL_KNOWN_PATH = "/.well-known/vibecheck.txt"
TOKEN_PREFIX = "vibecheck-verify="
DNS_TIMEOUT = 4.0

_SECRET_ENV = "VIBECHECK_SECRET"
_SECRET_FILE = Path(
    os.environ.get("VIBECHECK_HOME", str(Path.home() / ".vibecheck"))
) / "secret.key"


def _secret() -> bytes:
    env = os.environ.get(_SECRET_ENV)
    if env:
        return env.encode()
    try:
        if _SECRET_FILE.exists():
            return _SECRET_FILE.read_bytes().strip()
        _SECRET_FILE.parent.mkdir(parents=True, exist_ok=True)
        value = secrets.token_hex(32).encode()
        _SECRET_FILE.write_bytes(value)
        with contextlib.suppress(OSError):
            _SECRET_FILE.chmod(0o600)
        return value
    except OSError:
        return b"vibecheck-ephemeral"


def host_of(url: str) -> str:
    if "://" not in url:
        url = f"https://{url}"
    host = urlparse(url).hostname
    if not host:
        raise ValueError(f"no hostname in {url!r}")
    return host.lower().strip(".")


def token_for(host: str) -> str:
    """Stable, host-bound token. Re-running gives the same string."""
    digest = hmac.new(_secret(), host.encode(), hashlib.sha256).hexdigest()[:40]
    return f"{TOKEN_PREFIX}{digest}"


def challenge_for(url: str) -> dict[str, str]:
    host = host_of(url)
    token = token_for(host)
    return {
        "host": host,
        "token": token,
        "dns_name": f"{DNS_LABEL}.{host}",
        "well_known_url": f"https://{host}{WELL_KNOWN_PATH}",
    }


# ── DNS TXT (minimal stdlib resolver) ──


def _nameservers() -> list[str]:
    servers: list[str] = []
    try:
        for line in Path("/etc/resolv.conf").read_text().splitlines():
            line = line.strip()
            if line.startswith("nameserver") and len(line.split()) >= 2:
                servers.append(line.split()[1])
    except OSError:
        pass
    for public in ("1.1.1.1", "8.8.8.8"):
        if public not in servers:
            servers.append(public)
    return servers[:4]


def _encode_qname(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        encoded = label.encode("idna") if any(ord(c) > 127 for c in label) else label.encode()
        if not 0 < len(encoded) <= 63:
            raise ValueError(f"bad DNS label: {label!r}")
        out += bytes([len(encoded)]) + encoded
    return out + b"\x00"


def _skip_name(buf: bytes, offset: int) -> int:
    while offset < len(buf):
        length = buf[offset]
        if length == 0:
            return offset + 1
        if length & 0xC0 == 0xC0:
            return offset + 2
        offset += 1 + length
    return offset


def _parse_txt(buf: bytes) -> list[str]:
    if len(buf) < 12:
        return []
    qdcount, ancount = struct.unpack("!HH", buf[4:8])
    offset = 12
    for _ in range(qdcount):
        offset = _skip_name(buf, offset) + 4
    values: list[str] = []
    for _ in range(ancount):
        offset = _skip_name(buf, offset)
        if offset + 10 > len(buf):
            break
        rtype, _cls, _ttl, rdlength = struct.unpack("!HHIH", buf[offset : offset + 10])
        offset += 10
        rdata = buf[offset : offset + rdlength]
        offset += rdlength
        if rtype != 16:
            continue
        pos, chunks = 0, []
        while pos < len(rdata):
            clen = rdata[pos]
            pos += 1
            chunks.append(rdata[pos : pos + clen].decode("utf-8", "replace"))
            pos += clen
        values.append("".join(chunks))
    return values


def _query_txt(name: str, server: str) -> tuple[list[str] | None, str]:
    try:
        question = _encode_qname(name) + struct.pack("!HH", 16, 1)
    except ValueError as exc:
        return None, str(exc)
    txid = random.randrange(0, 0xFFFF)
    packet = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + question
    try:
        family = socket.AF_INET6 if ":" in server else socket.AF_INET
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(DNS_TIMEOUT)
            sock.sendto(packet, (server, 53))
            data, _ = sock.recvfrom(4096)
    except TimeoutError:
        return None, f"DNS query to {server} timed out"
    except OSError as exc:
        return None, f"DNS query to {server} failed: {exc}"
    if len(data) < 12 or struct.unpack("!H", data[:2])[0] != txid:
        return None, f"malformed DNS response from {server}"
    flags = struct.unpack("!H", data[2:4])[0]
    rcode = flags & 0x000F
    if rcode == 3:
        return [], f"no TXT record at {name}"
    if rcode != 0:
        return None, f"DNS lookup failed (rcode {rcode})"
    return _parse_txt(data), ""


def check_dns(host: str, token: str) -> tuple[bool, str]:
    name = f"{DNS_LABEL}.{host}"
    last = f"could not query DNS for {name}"
    for server in _nameservers():
        values, detail = _query_txt(name, server)
        if values is None:
            last = detail or last
            continue
        for value in values:
            if token in value.strip():
                return True, f"token found in TXT at {name}"
        return False, detail or f"no matching TXT record at {name}"
    return False, last


def check_well_known(host: str, token: str) -> tuple[bool, str]:
    url = f"https://{host}{WELL_KNOWN_PATH}"
    try:
        validate_url(url)
    except Exception as exc:
        return False, str(exc)
    try:
        with SafeClient() as client:
            response = client.get(url, max_bytes=8192)
    except FetchError as exc:
        return False, f"could not fetch {url}: {exc}"
    if response.status != 200:
        return False, f"{url} returned HTTP {response.status}"
    if token in response.text:
        return True, f"token found at {url}"
    return False, f"{url} did not contain the token"


def verify_ownership(url: str) -> tuple[bool, str, str]:
    """Returns (verified, method, detail). Never raises for the normal paths."""
    try:
        host = host_of(url)
    except ValueError as exc:
        return False, "", str(exc)
    token = token_for(host)

    ok, detail = check_well_known(host, token)
    if ok:
        return True, "well_known_file", detail
    file_detail = detail

    ok, detail = check_dns(host, token)
    if ok:
        return True, "dns_txt", detail

    return False, "", f"well_known: {file_detail}; dns: {detail}"


__all__ = [
    "challenge_for",
    "check_dns",
    "check_well_known",
    "host_of",
    "token_for",
    "verify_ownership",
]
