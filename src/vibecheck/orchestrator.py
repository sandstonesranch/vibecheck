"""
Scan orchestration.

The job here is small and strict: ask the bundle what it can do, run only the
checks it can actually support, and record every check that was skipped along
with the reason. A report that silently omits checks is worse than no report,
because a short findings list reads as a clean bill of health.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlparse

from .checks import attribution, honesty, security, stack, vibe
from .checks import browser as browser_checks
from .fetch import BlockedTarget, FetchError, SafeClient
from .models import (
    Capability,
    Finding,
    ScanReport,
    SkippedCheck,
    SourceBundle,
)

# check name -> capabilities it needs
CHECK_REQUIREMENTS: dict[str, tuple[Capability, ...]] = {
    "stack": (),
    "vibe": (),
    "honesty.static": (Capability.SOURCE,),
    "honesty.live": (Capability.LIVE_URL,),
    "security.headers": (Capability.LIVE_URL,),
    "security.tls": (Capability.LIVE_URL,),
    "security.exposed_paths": (Capability.LIVE_URL,),
    "security.secrets": (Capability.SOURCE,),
    "security.supabase_rls": (Capability.SOURCE,),
    "attribution.source": (),
    "attribution.live": (Capability.LIVE_URL,),
    "attribution.rdap": (Capability.LIVE_URL,),
    "attribution.github": (Capability.REPO_META,),
    "browser": (Capability.LIVE_URL,),
    "honesty.dead_click": (Capability.LIVE_URL,),
    "redteam": (Capability.OWNERSHIP_VERIFIED,),
}

CAPABILITY_HINT = {
    Capability.SOURCE: "needs a source tree (--path, --zip, --tarball or --github)",
    Capability.LIVE_URL: "needs a reachable site (--url)",
    Capability.REPO_META: "needs repository metadata (--github or a git checkout)",
    Capability.RUNTIME: "needs a running instance (--start)",
    Capability.OWNERSHIP_VERIFIED: (
        "needs proof you own the target -- see 'vibecheck verify --url ...'"
    ),
}


class Orchestrator:
    def __init__(
        self,
        bundle: SourceBundle,
        *,
        deep: bool = False,
        allow_private: bool = False,
        attack: bool = False,
        browser: bool = False,
    ) -> None:
        self.bundle = bundle
        self.deep = deep
        self.allow_private = allow_private
        self.attack = attack
        self.browser = browser
        self.report = ScanReport(
            target=bundle.label,
            kind=bundle.kind,
            capabilities=sorted(c.value for c in bundle.capabilities),
        )
        self._html = ""
        self._headers: dict[str, str] = {}

    # ── plumbing ──

    def _skip(self, check: str, extra: str = "") -> None:
        needs = CHECK_REQUIREMENTS.get(check, ())
        missing = [c for c in needs if c not in self.bundle.capabilities]
        reason = extra or "; ".join(
            CAPABILITY_HINT.get(c, c.value) for c in missing
        ) or "not applicable to this input"
        self.report.skipped_checks.append(
            SkippedCheck(check=check, reason=reason, needs=list(missing))
        )

    def _can(self, check: str) -> bool:
        needs = CHECK_REQUIREMENTS.get(check, ())
        if all(c in self.bundle.capabilities for c in needs):
            return True
        self._skip(check)
        return False

    def _add(self, findings: list[Finding]) -> None:
        self.report.findings.extend(findings)

    # ── run ──

    def run(self) -> ScanReport:
        client: SafeClient | None = None
        if Capability.LIVE_URL in self.bundle.capabilities:
            client = SafeClient(allow_private=self.allow_private)

        try:
            self._fetch_landing(client)
            self._run_stack()
            self._run_vibe()
            self._run_honesty(client)
            self._run_security(client)
            self._run_browser()
            self._run_attribution(client)
            self._run_redteam()
        finally:
            if client is not None:
                client.close()

        self.report.finished_at = datetime.now(UTC)
        self.report.findings.sort(key=lambda f: (-f.rank, f.category, f.code))
        return self.report

    def _fetch_landing(self, client: SafeClient | None) -> None:
        if client is None or not self.bundle.live_url:
            return
        try:
            response = client.get(self.bundle.live_url)
        except BlockedTarget as exc:
            self.report.errors.append(f"target refused on safety grounds: {exc}")
            # A blocked target loses every live capability.
            self.bundle.capabilities.discard(Capability.LIVE_URL)
            return
        except FetchError as exc:
            self.report.errors.append(f"could not fetch landing page: {exc}")
            self.bundle.capabilities.discard(Capability.LIVE_URL)
            return
        self._html = response.text
        self._headers = response.headers
        self._landing = response

    def _run_stack(self) -> None:
        detected, findings = stack.detect(self.bundle, self._html, self._headers)
        if self.bundle.root:
            runtimes = stack.parse_manifest_runtimes(Path(self.bundle.root))
            if runtimes:
                detected["runtimes"] = runtimes
        self.report.stack = detected
        self._add(findings)

    def _run_vibe(self) -> None:
        builder = bool(self.report.stack.get("builder"))
        score, band, findings = vibe.score(self.bundle, self._html, builder_detected=builder)
        self.report.vibe_score = score
        self.report.vibe_band = band
        self._add(findings)

    def _run_honesty(self, client: SafeClient | None) -> None:
        if self._can("honesty.static"):
            self._add(honesty.scan_source(self.bundle))
        if self._can("honesty.live") and self._html:
            self._add(honesty.scan_html(self._html, self.bundle.live_url or ""))

    def _run_security(self, client: SafeClient | None) -> None:
        if self._can("security.headers"):
            if self._html or self._headers:
                self._add(security.check_headers(self._landing))
            else:
                self._skip("security.headers", "landing page could not be fetched")

        if self._can("security.tls"):
            host = self.bundle.base_host or ""
            if host and urlparse(self.bundle.live_url or "").scheme == "https":
                self._add(security.check_tls(host))
            else:
                self._skip("security.tls", "target is not https")

        if self._can("security.exposed_paths"):
            if client is not None and self.bundle.live_url:
                self._add(security.check_exposed_paths(client, self.bundle.live_url))

        if self._can("security.secrets"):
            self._add(security.scan_source_secrets(self.bundle))

        if self._can("security.supabase_rls"):
            findings = security.scan_supabase_rls(self.bundle)
            if findings:
                self._add(findings)

    def _run_attribution(self, client: SafeClient | None) -> None:
        info: dict = {}

        source_info, findings = attribution.from_source(self.bundle)
        info.update(source_info)
        self._add(findings)

        if self._can("attribution.live") and self._html:
            live_info, live_findings = attribution.from_html(
                self._html, self.bundle.live_url or "")
            info.update(live_info)
            self._add(live_findings)

        if self._can("attribution.rdap") and client is not None and self.bundle.base_host:
            rdap_info, rdap_findings = attribution.from_rdap(client, self.bundle.base_host)
            info.update(rdap_info)
            self._add(rdap_findings)

        if self._can("attribution.github"):
            repo = self.bundle.repo
            if repo and repo.provider == "github" and repo.owner:
                gh_client = client or SafeClient()
                try:
                    gh_info, gh_findings = attribution.from_github_api(
                        gh_client, repo.owner, repo.name)
                    info.update(gh_info)
                    self._add(gh_findings)
                finally:
                    if client is None:
                        gh_client.close()
            else:
                self._skip("attribution.github", "no GitHub repository for this target")

        if self.deep and client is not None and self.bundle.base_host:
            info.update(attribution.from_crtsh(client, self.bundle.base_host))
        elif not self.deep:
            self._skip("attribution.crtsh", "certificate transparency is --deep only")

        self.report.stack["attribution"] = {
            k: v for k, v in info.items() if v not in (None, [], "", {})
        }

    def _run_browser(self) -> None:
        """Rendered-page checks. Opt-in; clicking is gated like the red team."""
        if not self.browser:
            note = "browser checks are opt-in: pass --browser"
            self._skip("browser", note)
            self._skip("honesty.dead_click", note)
            return
        if not self._can("browser"):
            self._skip("honesty.dead_click")
            return

        from .redteam.runner import authorised

        allowed, _, why = authorised(self.bundle)
        result = browser_checks.run_browser_checks(
            self.bundle.live_url or "",
            allow_private=self.allow_private,
            interactive=allowed,
            interactive_skip=why,
            existing_codes=frozenset(f.code for f in self.report.findings),
        )
        if not result.ran:
            self._skip("browser", result.skip_reason)
            self._skip("honesty.dead_click", result.skip_reason)
            return
        self._add(result.findings)
        if not result.dead_click_ran:
            self._skip(
                "honesty.dead_click",
                "clicking needs your own localhost or a domain you have proven you own "
                f"-- {result.dead_click_skip}",
            )

    def _run_redteam(self) -> None:
        """Active testing. Opt-in, and only against a proven-owned target."""
        from .redteam import run_redteam

        result = run_redteam(
            self.bundle,
            landing_html=self._html,
            opted_in=self.attack,
        )
        if result.ran:
            self._add(result.findings)
        else:
            self._skip("redteam", result.skip_reason)


def scan(bundle: SourceBundle, *, deep: bool = False,
         allow_private: bool = False, attack: bool = False,
         browser: bool = False) -> ScanReport:
    return Orchestrator(bundle, deep=deep, allow_private=allow_private,
                        attack=attack, browser=browser).run()


__all__ = ["CHECK_REQUIREMENTS", "Orchestrator", "scan"]
