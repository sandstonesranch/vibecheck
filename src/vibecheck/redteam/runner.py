"""
Red team runner: the gate, then the probes.

This is the one place that decides whether active testing is allowed to happen
at all. It fails closed. If ownership is not proven and the target is not a
localhost runtime the user started, :func:`run_redteam` returns a single
skip-finding explaining why, and never touches the network with an active
probe.

Authorisation, in order of trust:

  1. ``Capability.OWNERSHIP_VERIFIED`` -- the caller passed the DNS/well-known
     ownership challenge for this host. Proven theirs.
  2. ``Capability.RUNTIME`` with a private/loopback target -- the user started
     the server themselves on localhost. Theirs by definition.

Nothing else authorises active testing. Not "the user typed --attack", not "the
site looks like a demo". Opt-in (``--attack``) is necessary but never
sufficient; the capability gate above is what actually unlocks the probes.
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlparse

from ..fetch import SafeClient
from ..models import (
    Capability,
    Confidence,
    Evidence,
    Finding,
    Severity,
    SourceBundle,
)
from .discovery import discover
from .probes import ALL_PROBES

LOCALHOST_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}  # noqa: S104 - allowlist, not a bind


@dataclass
class RedTeamResult:
    ran: bool
    findings: list[Finding]
    skip_reason: str = ""      # set when ran is False


def _is_localhost(host: str) -> bool:
    host = (host or "").lower().strip(".")
    if host in LOCALHOST_HOSTS:
        return True
    return host.endswith(".localhost")


def authorised(bundle: SourceBundle) -> tuple[bool, bool, str]:
    """Decide whether active testing may run.

    Returns ``(allowed, allow_private, reason)``. ``reason`` is only meaningful
    when ``allowed`` is False.
    """
    host = (urlparse(bundle.live_url or "").hostname or bundle.base_host or "")

    if Capability.OWNERSHIP_VERIFIED in bundle.capabilities:
        return True, _is_localhost(host), ""

    if Capability.RUNTIME in bundle.capabilities and _is_localhost(host):
        return True, True, ""

    if Capability.RUNTIME in bundle.capabilities:
        return (False, False,
                "runtime target is not localhost; active testing against a "
                "non-local host needs proven ownership (vibecheck verify --url ...)")

    return (False, False,
            "ownership not proven. Active testing only runs against your own "
            "localhost or a domain you have verified with 'vibecheck verify "
            "--url <target>' (DNS TXT or /.well-known/vibecheck.txt).")


def run_redteam(
    bundle: SourceBundle,
    *,
    landing_html: str = "",
    opted_in: bool = False,
) -> RedTeamResult:
    """Run the red team phase if, and only if, it is authorised and opted into."""
    if not opted_in:
        return RedTeamResult(
            ran=False, findings=[],
            skip_reason="active testing is opt-in; pass --attack to enable it")

    allowed, allow_private, reason = authorised(bundle)
    if not allowed:
        return RedTeamResult(ran=False, findings=[], skip_reason=reason)

    host = (urlparse(bundle.live_url or "").hostname
            or bundle.base_host or "").lower().strip(".")
    base_url = ""
    if bundle.live_url:
        parsed = urlparse(bundle.live_url)
        base_url = f"{parsed.scheme}://{parsed.netloc}"

    target = discover(
        bundle,
        landing_html=landing_html,
        host=host,
        base_url=base_url,
        allow_private=allow_private,
    )

    findings: list[Finding] = []
    # One active-rate-limited client for the whole phase.
    client = SafeClient(active=True, allow_private=allow_private)
    try:
        for probe in ALL_PROBES:
            try:
                findings.extend(probe(client, target))
            except Exception as exc:  # a broken probe must not sink the scan
                findings.append(Finding(
                    code="redteam.probe_error",
                    title=f"Red team probe {probe.__name__} errored",
                    detail=f"The probe raised and was skipped: {exc}",
                    severity=Severity.INFO,
                    confidence=Confidence.FIRM,
                    category="redteam",
                    evidence=[Evidence(source=probe.__name__,
                                       excerpt=str(exc)[:160])],
                ))
    finally:
        client.close()

    if not findings:
        if target.has_api or target.has_supabase:
            findings.append(Finding(
                code="redteam.clean",
                title="Active probes found no obvious holes",
                detail=(
                    "The enabled probes ran against the discovered, in-scope "
                    "surface and found no exploitable response. This is not a "
                    "clean bill of health; it covers only what was discovered."
                    + (" Discovery notes: " + "; ".join(target.notes)
                       if target.notes else "")),
                severity=Severity.INFO,
                confidence=Confidence.TENTATIVE,
                category="redteam",
            ))
        else:
            findings.append(Finding(
                code="redteam.no_surface",
                title="Red Team ran, but found no probeable application surface",
                detail=(
                    "Authorization succeeded, but no API routes or Supabase "
                    "project/key were discovered. No active probes could test "
                    "the application; this is not a clean result. "
                    + "; ".join(target.notes)),
                severity=Severity.INFO,
                confidence=Confidence.FIRM,
                category="redteam",
                remediation=(
                    "Pair the source tree with the running app using --url, "
                    "and ensure API routes or Supabase configuration are "
                    "present in the scanned source."),
            ))

    return RedTeamResult(ran=True, findings=findings)


__all__ = ["RedTeamResult", "authorised", "run_redteam"]
