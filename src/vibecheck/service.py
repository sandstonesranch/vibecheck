"""
Scan service: the one place that turns "what the user pointed at" into a
SourceBundle and a report.

The CLI and the MCP server both go through here, so the safety rules (what may
be scanned, when localhost is allowed, what unlocks active checks) cannot drift
between front-ends. A :class:`Policy` says what a given front-end is allowed to
ask for; a hosted, public server is far more restricted than the CLI on your own
machine.
"""

from __future__ import annotations

import shutil
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

from .fetch import BlockedTarget, SafeClient, validate_url
from .inputs import adapters
from .models import Capability, ScanReport, SourceBundle
from .orchestrator import scan
from .ownership import verify_ownership

LOCALHOST_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}  # noqa: S104 - allowlist, not a bind
WEB_PORTS = {None, 80, 443}
# Ports a *remote* host may be scanned on by the local server. VibeCheck is a web
# scanner, so the list stays HTTP-shaped: aiming it at 22/3306/6379 on someone
# else's host is port probing, not a vibe check. Your own machine is exempt below,
# because dev servers land on whatever port they like.
REMOTE_WEB_PORTS = WEB_PORTS | {3000, 3001, 4000, 4200, 5000, 5173, 5174,
                                7860, 8000, 8080, 8081, 8443, 8888, 9000}


class UsageError(ValueError):
    """The request itself is malformed (maps to a usage error, not a refusal)."""


@dataclass(frozen=True)
class Policy:
    """What a front-end may ask this service to do."""

    name: str
    allow_path: bool = True
    allow_archives: bool = True
    allow_github: bool = True
    allow_localhost: bool = True
    allow_attack: bool = True
    allow_browser: bool = True
    allow_deep: bool = True
    web_ports_only: bool = False     # public servers must not become port scanners


LOCAL = Policy("local")
HOSTED = Policy(
    "hosted",
    allow_path=False, allow_archives=False, allow_github=False,
    allow_localhost=False, allow_attack=False, allow_browser=False,
    allow_deep=False, web_ports_only=True,
)


@dataclass
class Prepared:
    bundle: SourceBundle
    localhost_target: bool


def is_localhost_url(url: str | None) -> bool:
    """True when the URL points at the user's own machine."""
    if not url:
        return False
    candidate = url if "://" in url else f"http://{url}"
    host = (urlparse(candidate).hostname or "").lower().strip(".")
    return host in LOCALHOST_HOSTS or host.endswith(".localhost")


def _refuse(policy: Policy, what: str) -> BlockedTarget:
    return BlockedTarget(f"{what} is not available on the {policy.name} server")


def precheck_url(url: str, policy: Policy = LOCAL) -> None:
    """Refuse a URL the policy forbids, with no network access at all."""
    if len(url) > 2048:
        raise UsageError("URL is too long")
    parsed = urlparse(url if "://" in url else f"https://{url}")
    if parsed.scheme not in ("http", "https"):
        raise BlockedTarget(f"{parsed.scheme or 'missing'} is not an allowed scheme "
                            "(http/https only)")
    # Credentials in the URL are never needed and would be copied into reports,
    # logs and evidence excerpts. Refused in every policy, not just the public one.
    if parsed.username or parsed.password:
        raise BlockedTarget("URLs with embedded credentials are refused")
    local_target = is_localhost_url(url)
    if local_target and not policy.allow_localhost:
        raise _refuse(policy, "scanning localhost")
    try:
        port = parsed.port
    except ValueError as exc:
        raise UsageError("invalid port in URL") from exc
    if policy.web_ports_only:
        if port not in WEB_PORTS:
            raise BlockedTarget(f"port {port} refused: the {policy.name} server only "
                                "scans standard web ports (80/443)")
    elif not local_target and port not in REMOTE_WEB_PORTS:
        raise BlockedTarget(
            f"port {port} refused on a remote host: VibeCheck scans web ports, and "
            "probing other ports on a machine that is not yours is port scanning. "
            "Your own localhost may be scanned on any port.")


def prepare(
    *,
    url: str | None = None,
    path: str | Path | None = None,
    zip_path: str | Path | None = None,
    tarball: str | Path | None = None,
    github: str | None = None,
    policy: Policy = LOCAL,
) -> Prepared:
    """Validate the request against ``policy`` and build the bundle.

    Raises :class:`UsageError` for malformed requests and
    :class:`~vibecheck.fetch.BlockedTarget` for anything refused on safety
    grounds (including policy refusals).
    """
    source_inputs = [bool(path), bool(zip_path), bool(tarball), bool(github)]
    # --url may stand alone or accompany exactly one source input.
    if sum(source_inputs) > 1 or (sum(source_inputs) == 0 and not url):
        raise UsageError("Choose one of --path, --zip, --tarball, --github, or --url "
                         "(and --url may be paired with --path or --github).")
    paired = bool(url) and sum(source_inputs) == 1
    if paired and (zip_path or tarball):
        raise UsageError("--url can be paired with --path or --github, not an archive.")

    if path and not policy.allow_path:
        raise _refuse(policy, "scanning a local path")
    if (zip_path or tarball) and not policy.allow_archives:
        raise _refuse(policy, "scanning an archive")
    if github and not policy.allow_github:
        raise _refuse(policy, "scanning a GitHub repository")

    if url:
        precheck_url(url, policy)
    localhost_target = is_localhost_url(url) if url else False

    if url and not paired:
        verified = False
        if policy.allow_attack:    # nothing to unlock otherwise: do not probe the target
            try:
                verified, _, _ = verify_ownership(url)
            except Exception:  # a failed lookup means "not verified"
                verified = False
        bundle = adapters.from_url(url, ownership_verified=verified,
                                   allow_private=localhost_target)
        if localhost_target:
            bundle.capabilities.add(Capability.RUNTIME)
    elif path:
        bundle = adapters.from_path(str(path))
    elif zip_path:
        bundle = adapters.from_archive(str(zip_path))
    elif tarball:
        bundle = adapters.from_archive(str(tarball))
    else:
        with SafeClient() as client:
            bundle = adapters.from_github(github or "", client=client)

    # Paired mode: attach the live instance to the source bundle so the red team
    # probes a running target while discovery reads the tree.
    if paired and url:
        live, host = validate_url(
            url if "://" in url else
            (f"http://{url}" if localhost_target else f"https://{url}"),
            allow_private=localhost_target)
        bundle.live_url = live
        bundle.base_host = host
        bundle.capabilities.add(Capability.LIVE_URL)
        if localhost_target:
            bundle.capabilities.add(Capability.RUNTIME)
        elif policy.allow_attack:
            try:
                verified, _, _ = verify_ownership(url)
            except Exception:
                verified = False
            if verified:
                bundle.capabilities.add(Capability.OWNERSHIP_VERIFIED)

    return Prepared(bundle=bundle, localhost_target=localhost_target)


def run(
    prepared: Prepared,
    *,
    deep: bool = False,
    attack: bool = False,
    browser: bool = False,
    policy: Policy = LOCAL,
) -> ScanReport:
    """Run the scan. Opt-ins the policy forbids are refused, not silently dropped."""
    if attack and not policy.allow_attack:
        raise _refuse(policy, "active red-team testing")
    if browser and not policy.allow_browser:
        raise _refuse(policy, "browser checks")
    if deep and not policy.allow_deep:
        raise _refuse(policy, "deep (certificate transparency) scanning")
    return scan(prepared.bundle, deep=deep,
                allow_private=prepared.localhost_target, attack=attack, browser=browser)


def cleanup(bundle: SourceBundle) -> None:
    """Remove temp directories created for a GitHub download."""
    if bundle.kind != "github" or not bundle.root:
        return
    for parent in Path(bundle.root).parents:
        if parent.name.startswith("vibecheck-gh-"):
            shutil.rmtree(parent, ignore_errors=True)
            return


__all__ = [
    "HOSTED", "LOCAL", "Policy", "Prepared", "UsageError",
    "cleanup", "is_localhost_url", "precheck_url", "prepare", "run",
]
