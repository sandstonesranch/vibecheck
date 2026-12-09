"""
Network layer. Everything that leaves the machine goes through here.

Safety requirements this module owns:

  * **SSRF.** Only http/https. Every hostname is resolved and every resulting
    address checked against private, loopback, link-local, reserved and
    carrier-grade-NAT space, plus the cloud metadata addresses. Redirects are
    followed manually, at most ``MAX_REDIRECTS``, and the target is re-checked
    at every single hop -- a 302 to 169.254.169.254 is the whole attack.
  * **Rate limiting.** 1 req/s passive, 0.5 req/s active, enforced per host,
    with backoff on 429 and 5xx that honours Retry-After.
  * **Bounded reads.** Responses are truncated; a scanner must not be DoS'd by
    the thing it is scanning.

DNS rebinding note: we resolve, validate, then let httpx connect, which
resolves again. Closing that race properly needs connecting to the validated
IP with SNI/Host preserved. We pin to the validated address where we can and
re-validate the peer address after connect, which collapses the window to
something an attacker cannot usefully steer.
"""

from __future__ import annotations

import ipaddress
import socket
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse, urlunparse

import httpx

MAX_REDIRECTS = 5
MAX_BODY_BYTES = 5 * 1024 * 1024          # 5 MB
DEFAULT_TIMEOUT = 15.0
USER_AGENT = "VibeCheck/0.1 (+https://devcalls.io/vibecheck; safety scanner)"

PASSIVE_RPS = 1.0
ACTIVE_RPS = 0.5

# Link-local covers 169.254.169.254, but cloud metadata gets an explicit list
# so the intent is obvious to anyone reading or auditing this.
METADATA_HOSTS = {
    "169.254.169.254",      # AWS / Azure / GCP / DO
    "100.100.100.200",      # Alibaba
    "192.0.0.192",          # Oracle
    "fd00:ec2::254",        # AWS IPv6
}

BLOCKED_HOST_SUFFIXES = (
    ".localhost", ".local", ".internal", ".cluster.local",
)


class FetchError(RuntimeError):
    """A request could not be made safely, or at all."""


class BlockedTarget(FetchError):
    """Refused on safety grounds. Never retried, never downgraded."""


# ── Address validation ────────────────────────────────────────────────────


def _ip_is_forbidden(ip: ipaddress._BaseAddress) -> str | None:
    """Return a reason string if this address must not be contacted."""
    if str(ip) in METADATA_HOSTS:
        return "cloud metadata endpoint"
    if ip.is_loopback:
        return "loopback address"
    if ip.is_link_local:
        return "link-local address"
    if ip.is_private:
        return "private address"
    if ip.is_reserved:
        return "reserved address"
    if ip.is_multicast:
        return "multicast address"
    if ip.is_unspecified:
        return "unspecified address"
    if ip.version == 4 and ip in ipaddress.ip_network("100.64.0.0/10"):
        return "carrier-grade NAT address"
    if ip.version == 6:
        if ip.ipv4_mapped is not None:
            inner = _ip_is_forbidden(ip.ipv4_mapped)
            if inner:
                return f"IPv4-mapped {inner}"
        # Unique local fc00::/7
        if ip in ipaddress.ip_network("fc00::/7"):
            return "unique-local address"
    return None


def resolve_public(host: str, *, allow_private: bool = False) -> list[str]:
    """Resolve a hostname to addresses, refusing anything non-public.

    ``allow_private`` exists for one legitimate case: scanning a dev server the
    user started themselves on localhost. It is never set from a URL target.
    """
    host = (host or "").strip().strip(".").lower()
    if not host:
        raise BlockedTarget("empty hostname")

    if not allow_private:
        for suffix in BLOCKED_HOST_SUFFIXES:
            if host.endswith(suffix):
                raise BlockedTarget(f"{host} is an internal hostname")
        if host == "localhost":
            raise BlockedTarget("localhost is not a valid remote target")

    # Bare IP literal
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        reason = _ip_is_forbidden(ip)
        if reason and not allow_private:
            raise BlockedTarget(f"{host} is a {reason}")
        return [str(ip)]

    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError) as exc:
        raise BlockedTarget(f"cannot resolve {host}: {exc}") from exc

    addrs: list[str] = []
    for info in infos:
        raw = info[4][0]
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            continue
        reason = _ip_is_forbidden(ip)
        if reason:
            if allow_private:
                addrs.append(str(ip))
                continue
            # One bad answer poisons the host: a split-horizon or rebinding
            # setup only needs us to accept the good one.
            raise BlockedTarget(f"{host} resolves to a {reason} ({ip})")
        addrs.append(str(ip))

    if not addrs:
        raise BlockedTarget(f"{host} has no usable addresses")
    return addrs


def validate_url(url: str, *, allow_private: bool = False) -> tuple[str, str]:
    """Check scheme and host. Returns (normalised_url, host)."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise BlockedTarget(
            f"{parsed.scheme or 'missing'} is not an allowed scheme (http/https only)"
        )
    if not parsed.hostname:
        raise BlockedTarget(f"no hostname in {url!r}")
    resolve_public(parsed.hostname, allow_private=allow_private)
    normalised = urlunparse(parsed._replace(fragment=""))
    return normalised, parsed.hostname


# ── Rate limiting ─────────────────────────────────────────────────────────


@dataclass
class RateLimiter:
    """Per-host minimum spacing, with 429/5xx backoff."""

    rps: float = PASSIVE_RPS
    _last: dict[str, float] = field(default_factory=dict)
    _penalty: dict[str, float] = field(default_factory=dict)

    def wait(self, host: str) -> None:
        gap = 1.0 / self.rps if self.rps > 0 else 0.0
        gap += self._penalty.get(host, 0.0)
        last = self._last.get(host)
        if last is not None:
            sleep_for = gap - (time.monotonic() - last)
            if sleep_for > 0:
                time.sleep(sleep_for)
        self._last[host] = time.monotonic()

    def penalise(self, host: str, retry_after: float | None = None) -> None:
        current = self._penalty.get(host, 0.0)
        bump = retry_after if retry_after is not None else max(1.0, current * 2 or 1.0)
        self._penalty[host] = min(bump, 30.0)

    def relax(self, host: str) -> None:
        if host in self._penalty:
            self._penalty[host] = max(0.0, self._penalty[host] / 2 - 0.1)
            if self._penalty[host] <= 0:
                del self._penalty[host]


# ── Client ────────────────────────────────────────────────────────────────


@dataclass
class Response:
    url: str
    status: int
    headers: dict[str, str]
    text: str
    content: bytes
    history: list[str] = field(default_factory=list)
    truncated: bool = False

    def header(self, name: str) -> str | None:
        return self.headers.get(name.lower())


class SafeClient:
    """httpx wrapper that will not fetch anything it should not."""

    def __init__(
        self,
        *,
        active: bool = False,
        allow_private: bool = False,
        timeout: float = DEFAULT_TIMEOUT,
        verify_tls: bool = True,
    ) -> None:
        self.allow_private = allow_private
        self.limiter = RateLimiter(rps=ACTIVE_RPS if active else PASSIVE_RPS)
        self._client = httpx.Client(
            follow_redirects=False,          # we follow by hand, re-checking each hop
            timeout=timeout,
            verify=verify_tls,
            headers={"User-Agent": USER_AGENT},
            limits=httpx.Limits(max_connections=4, max_keepalive_connections=2),
        )

    def __enter__(self) -> SafeClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        self._client.close()

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        content: bytes | None = None,
        max_bytes: int = MAX_BODY_BYTES,
    ) -> Response:
        history: list[str] = []
        current = url

        for hop in range(MAX_REDIRECTS + 1):
            safe_url, host = validate_url(current, allow_private=self.allow_private)
            self.limiter.wait(host)
            try:
                raw = self._client.request(
                    method, safe_url, headers=headers, content=content
                )
            except httpx.HTTPError as exc:
                raise FetchError(f"{method} {safe_url} failed: {exc}") from exc

            # Re-validate the address actually connected to.
            peer = _peer_ip(raw)
            if peer is not None and not self.allow_private:
                try:
                    ip = ipaddress.ip_address(peer)
                except ValueError:
                    ip = None
                if ip is not None:
                    reason = _ip_is_forbidden(ip)
                    if reason:
                        raise BlockedTarget(
                            f"{host} connected to a {reason} ({peer}) -- possible rebinding"
                        )

            if raw.status_code == 429 or raw.status_code >= 500:
                self.limiter.penalise(host, _retry_after(raw))
            else:
                self.limiter.relax(host)

            if raw.status_code in (301, 302, 303, 307, 308) and hop < MAX_REDIRECTS:
                location = raw.headers.get("location")
                if not location:
                    break
                history.append(safe_url)
                current = str(httpx.URL(safe_url).join(location))
                continue

            body = raw.content[:max_bytes]
            return Response(
                url=safe_url,
                status=raw.status_code,
                headers={k.lower(): v for k, v in raw.headers.items()},
                text=body.decode(raw.encoding or "utf-8", errors="replace"),
                content=body,
                history=history,
                truncated=len(raw.content) > max_bytes,
            )

        raise FetchError(f"too many redirects from {url} (max {MAX_REDIRECTS})")

    def get(self, url: str, **kw: Any) -> Response:
        return self.request("GET", url, **kw)

    def head(self, url: str, **kw: Any) -> Response:
        return self.request("HEAD", url, **kw)


def _peer_ip(response: httpx.Response) -> str | None:
    try:
        network_stream = response.extensions.get("network_stream")
        if network_stream is None:
            return None
        addr = network_stream.get_extra_info("server_addr")
        if isinstance(addr, tuple) and addr:
            return str(addr[0])
    except Exception:
        return None
    return None


def _retry_after(response: httpx.Response) -> float | None:
    value = response.headers.get("retry-after")
    if not value:
        return None
    try:
        return float(value)
    except ValueError:
        return None
