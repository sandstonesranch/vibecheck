"""
VibeCheck as an MCP server.

Two deployments of one codebase:

  * **local** (default, stdio) -- runs on your machine next to your agent. Full
    toolset: scan a project directory, a GitHub repo, a URL (including your own
    localhost), opt-in browser checks and red team, and the ownership proof.
    Nothing leaves your machine except the requests the scan itself makes.

  * **hosted** (``--http --hosted``, https://vibe.devcalls.io/mcp) -- a public,
    authless server for *passive scans of public URLs only*. No file paths, no
    localhost, no red team, no browser: a server anyone can reach must not be
    something anyone can aim. On top of the scanner's own SSRF guard it adds
    per-client and global rate limits, a per-target limit so it cannot be used
    to hammer one site, a result cache, a concurrency cap, a timeout, and
    standard web ports only.

Same rules as the CLI: signals with evidence, never verdicts; every skipped
check is listed with the reason; every excerpt is redacted before it leaves.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import logging
import os
import sys
import time
from collections import OrderedDict, deque
from collections.abc import Callable
from functools import partial
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import urlparse
from uuid import UUID

import anyio
import httpx
from pydantic import BaseModel, Field

from datetime import datetime, timezone

from . import __version__, service

_STARTED_MONO = time.monotonic()
_STARTED_WALL = datetime.now(timezone.utc)
from .fetch import BlockedTarget
from .knowledge import HEADER_KNOWLEDGE, KNOWLEDGE, lookup
from .models import ScanReport
from .orchestrator import CHECK_REQUIREMENTS
from .ownership import challenge_for, verify_ownership
from .redact import redact

try:
    from mcp.server.mcpserver import Context, MCPServer
    from mcp.server.mcpserver.exceptions import ToolError
    from mcp.server.transport_security import TransportSecuritySettings
    from mcp.types import ToolAnnotations
except ImportError as exc:  # pragma: no cover - exercised only without the extra
    raise SystemExit(
        "The MCP server needs the 'mcp' package: pip install 'vibecheck[mcp]'"
    ) from exc

log = logging.getLogger("vibecheck.mcp")

SITE = "https://vibe.devcalls.io"
MAX_FINDINGS = 80
MAX_EVIDENCE = 3
SCAN_TIMEOUT_HOSTED = 90.0
SCAN_TIMEOUT_LOCAL = 300.0     # browser + red team take longer

# ── result shapes ───────────────────────────────────────────────────────────


class EvidenceOut(BaseModel):
    source: str
    excerpt: str = ""
    line: int | None = None
    url: str | None = None


class FindingOut(BaseModel):
    code: str
    title: str
    severity: str
    confidence: str
    category: str
    detail: str = ""
    remediation: str = ""
    evidence: list[EvidenceOut] = Field(default_factory=list)


class SkippedOut(BaseModel):
    check: str
    reason: str


class ScanResult(BaseModel):
    target: str
    kind: str
    vibe_score: int | None = Field(
        None, description="0-100, higher = more vibe-coded. A calibration hint, not a quality score.")
    vibe_band: str = ""
    stack: dict[str, Any] = Field(default_factory=dict)
    counts: dict[str, int] = Field(default_factory=dict)
    findings: list[FindingOut] = Field(default_factory=list)
    findings_omitted: int = 0
    skipped_checks: list[SkippedOut] = Field(
        default_factory=list,
        description="Checks that did NOT run, with the reason. A short report is not a clean one.")
    errors: list[str] = Field(default_factory=list)
    capabilities: list[str] = Field(default_factory=list)
    cached: bool = False
    cache_age_seconds: int | None = None
    note: str = "Signals with evidence, not verdicts. A short report is not a clean one."


class CheckInfo(BaseModel):
    id: str
    summary: str
    tier: str
    needs: list[str]
    available_here: bool
    how_to_enable: str = ""


class ChecksResult(BaseModel):
    server_mode: str
    checks: list[CheckInfo]


def build_result(report: ScanReport) -> ScanResult:
    """Trim and sanitise a report for an MCP client. Redaction is applied again here."""
    findings = report.findings
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.severity.value] = counts.get(f.severity.value, 0) + 1

    out: list[FindingOut] = []
    for f in findings[:MAX_FINDINGS]:
        out.append(FindingOut(
            code=f.code, title=redact(f.title), severity=f.severity.value,
            confidence=f.confidence.value, category=f.category,
            detail=redact(f.detail), remediation=redact(f.remediation),
            evidence=[EvidenceOut(source=e.source, excerpt=redact(e.excerpt),
                                  line=e.line, url=e.url)
                      for e in f.evidence[:MAX_EVIDENCE]],
        ))
    stack = json.loads(json.dumps(report.stack, default=str))
    return ScanResult(
        target=report.target, kind=report.kind,
        vibe_score=report.vibe_score, vibe_band=report.vibe_band,
        stack=stack, counts=counts, findings=out,
        findings_omitted=max(0, len(findings) - MAX_FINDINGS),
        skipped_checks=[SkippedOut(check=s.check, reason=s.reason)
                        for s in report.skipped_checks],
        errors=[redact(e) for e in report.errors],
        capabilities=list(report.capabilities),
    )


# ── check catalogue ─────────────────────────────────────────────────────────

# id -> (summary, tier, hosted?, how to enable)
CHECK_CATALOG: dict[str, tuple[str, str, bool, str]] = {
    "stack": ("Fingerprint the framework, backend, host and AI builder.", "passive", True, ""),
    "vibe": ("Vibe score: builder fingerprints, utility-class density, lockfiles, tests.",
             "passive", True, ""),
    "honesty.static": ("Stubs, mocks, empty handlers, dead links and placeholder copy in source.",
                       "static", False, "scan_project / scan_github (local server)"),
    "honesty.live": ("Placeholder copy and dead links on the live page.", "passive", True, ""),
    "honesty.dead_click": ("Click controls in a real browser and report the ones that do nothing.",
                           "browser+gated", False,
                           "local server, browser=true, on your own localhost or a verified domain"),
    "security.headers": ("Missing security headers, CORS and cookie flags.", "passive", True, ""),
    "security.tls": ("Certificate validity, expiry and protocol version.", "passive", True, ""),
    "security.exposed_paths": ("Sensitive files reachable on the live site (.env, .git, dumps).",
                               "passive", True, ""),
    "security.secrets": ("Credential-shaped values in the source tree.", "static", False,
                         "scan_project / scan_github (local server)"),
    "security.supabase_rls": ("Supabase tables created without row-level security.", "static",
                              False, "scan_project / scan_github (local server)"),
    "attribution.source": ("Who built it, from the manifest and git history.", "static", False,
                           "scan_project / scan_github (local server)"),
    "attribution.live": ("Operator, footer and contact details on the live page.", "passive", True, ""),
    "attribution.rdap": ("Domain registration age via RDAP.", "passive", True, ""),
    "attribution.github": ("GitHub account and repository metadata.", "static", False,
                           "scan_github (local server)"),
    "attribution.crtsh": ("Certificate transparency history.", "slow", False,
                          "local server, deep=true"),
    "browser": ("Real-browser checks: runtime errors, broken assets, mixed content, "
                "secrets at runtime, script-injected copy, mobile layout.",
                "browser", False, "local server, browser=true"),
    "redteam": ("Active, read-only probes: unauthenticated API replay, Supabase anon reads, "
                "IDOR, JWT weaknesses.", "active+gated", False,
                "local server, attack=true, your own localhost or a domain proven via "
                "check_ownership"),
}


def checks_for(mode: str) -> ChecksResult:
    hosted = mode == "hosted"
    rows = []
    for cid, (summary, tier, in_hosted, how) in CHECK_CATALOG.items():
        needs = [c.value for c in CHECK_REQUIREMENTS.get(cid, ())]
        rows.append(CheckInfo(
            id=cid, summary=summary, tier=tier, needs=needs,
            available_here=(in_hosted or not hosted), how_to_enable=how if hosted else ""))
    return ChecksResult(server_mode=mode, checks=rows)


# ── hosted limits ───────────────────────────────────────────────────────────


def _sso_cookie_value(headers: Any) -> str:
    """Extract the devcalls_sso cookie value from request headers, or ""."""
    values = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    for part in values.get("cookie", "").split(";"):
        part = part.strip()
        if part.startswith("devcalls_sso="):
            return part.split("=", 1)[1].strip()
    return ""


def _has_devcalls_auth(headers: Any) -> bool:
    """True for DevCalls-authenticated callers (bearer+workspace, or the
    shared SSO cookie). Only used to pick the rate-limit bucket;
    consume_devcalls_quota still validates and charges (fail-closed)."""
    values = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    authorization = values.get("authorization", "")
    workspace = values.get("x-devcalls-workspace", "").strip()
    if authorization.lower().startswith("bearer ") and workspace:
        try:
            UUID(workspace)
            return True
        except (ValueError, TypeError, AttributeError):
            pass
    return bool(_sso_cookie_value(headers))


class Limits:
    """Rate limits, cache and concurrency for the public server."""

    def __init__(self, *, per_ip_per_hour: int = 8, per_ip_auth_per_hour: int = 60,
                 per_host_per_hour: int = 6,
                 global_per_hour: int = 300, cache_ttl: float = 600.0,
                 max_concurrent: int = 3, cache_max: int = 256,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.per_ip = per_ip_per_hour
        self.per_ip_auth = per_ip_auth_per_hour
        self.per_host = per_host_per_hour
        self.global_cap = global_per_hour
        self.cache_ttl = cache_ttl
        self.cache_max = cache_max
        self.clock = clock
        self.slots = anyio.Semaphore(max_concurrent)
        self._ip: dict[str, deque[float]] = {}
        self._host: dict[str, deque[float]] = {}
        self._global: deque[float] = deque()
        self.max_concurrent = max_concurrent
        self.total_admitted = 0
        self.total_denied = 0
        self.cache_hits = 0
        self.cache_misses = 0
        self._cache: OrderedDict[str, tuple[float, ScanResult]] = OrderedDict()

    @staticmethod
    def _trim(q: deque[float], now: float, window: float = 3600.0) -> None:
        while q and now - q[0] > window:
            q.popleft()

    def _bucket(self, table: dict[str, deque[float]], key: str) -> deque[float]:
        if key not in table and len(table) > 10_000:       # bound memory under spoofed keys
            for stale in [k for k, q in table.items() if not q or self.clock() - q[-1] > 3600][:5000]:
                table.pop(stale, None)
        return table.setdefault(key, deque())

    def admit(self, ip: str, host: str, authenticated: bool = False) -> None:
        """Consume one scan from every budget, or raise ToolError saying which is full."""
        now = self.clock()
        g, i, h = self._global, self._bucket(self._ip, ip), self._bucket(self._host, host)
        for q in (g, i, h):
            self._trim(q, now)
        if len(g) >= self.global_cap:
            self.total_denied += 1
            raise ToolError("The public VibeCheck server is at capacity this hour. Try again "
                            "later, or run it locally: pip install 'vibecheck[mcp]' && vibecheck-mcp")
        cap = self.per_ip_auth if authenticated else self.per_ip
        if len(i) >= cap:
            self.total_denied += 1
            wait = int(3600 - (now - i[0])) // 60 + 1
            hint = ("Your DevCalls plan allowance also applies."
                    if authenticated else
                    "Sign in with a DevCalls token (API/MCP) for higher limits, "
                    "or run VibeCheck locally for unlimited scans.")
            raise ToolError(f"Rate limit: {cap} scans per hour per client. Try again in "
                            f"~{wait} min. {hint}")
        if len(h) >= self.per_host:
            self.total_denied += 1
            raise ToolError(f"{host} has been scanned {self.per_host} times in the last hour; "
                            "this server limits scans per target so it cannot be used to "
                            "pressure one site. Reuse a recent result or run VibeCheck locally.")
        g.append(now)
        i.append(now)
        h.append(now)
        self.total_admitted += 1

    def cache_get(self, key: str) -> ScanResult | None:
        hit = self._cache.get(key)
        if not hit:
            self.cache_misses += 1
            return None
        ts, result = hit
        age = self.clock() - ts
        if age > self.cache_ttl:
            self._cache.pop(key, None)
            self.cache_misses += 1
            return None
        self._cache.move_to_end(key)
        self.cache_hits += 1
        return result.model_copy(update={"cached": True, "cache_age_seconds": int(age)})

    def cache_put(self, key: str, result: ScanResult) -> None:
        self._cache[key] = (self.clock(), result)
        self._cache.move_to_end(key)
        while len(self._cache) > self.cache_max:
            self._cache.popitem(last=False)


def cache_key(url: str) -> str:
    parsed = urlparse(url if "://" in url else f"https://{url}")
    host = (parsed.hostname or "").lower().strip(".")
    return f"{parsed.scheme}://{host}{parsed.path or '/'}"


def client_ip(ctx: Context | None) -> str:
    """Best-effort caller identity for rate limiting.

    The hosted server binds loopback behind nginx/Cloudflare, which set these
    headers. They are client-supplied if someone reaches the origin directly, so
    the *global* cap is the backstop that spoofing cannot get around.
    """
    headers = getattr(ctx, "headers", None) if ctx is not None else None
    if headers is None:
        return "local"             # stdio: there is no network caller
    get = {k.lower(): v for k, v in headers.items()}.get
    for name in ("cf-connecting-ip", "x-real-ip", "x-forwarded-for"):
        raw = (get(name) or "").split(",")[0].strip()
        if raw:
            try:
                return str(ipaddress.ip_address(raw))
            except ValueError:
                continue
    return "unknown"


async def _consume_via_sso_cookie(cookie: str, product: str) -> None:
    """Charge via the DevCalls SSO-consume endpoint (cookie peek, no rotation).

    A missing/expired cookie falls back to anonymous silently (the anon
    bucket already applied); a valid cookie is charged fail-closed exactly
    like the bearer path.
    """
    base = os.environ.get("DEVCALLS_SSO_URL", "https://base.devcalls.io").rstrip("/")
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            response = await client.post(
                f"{base}/api/v1/auth/sso-consume",
                json={"product": product},
                headers={
                    "Cookie": f"devcalls_sso={cookie}",
                    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36",
                },
            )
    except httpx.HTTPError as exc:
        raise ToolError("Could not verify DevCalls subscription; scan refused") from exc
    if response.status_code == 401:
        return
    if response.status_code == 429:
        raise ToolError("Your DevCalls monthly VibeCheck allowance is used up")
    if response.status_code in (403, 404):
        # Not entitled (e.g. a free DevCalls account): fall back to the
        # anonymous hosted limits instead of refusing. Board rule
        # (2026-12-10): guests get a free first scan to see it works
        # before any signup/entitlement is expected. Entitled-but-
        # exhausted accounts still fail closed on 429 above.
        return
    if response.status_code != 200:
        raise ToolError("Could not verify DevCalls subscription; scan refused")


async def consume_devcalls_quota(headers: Any, product: str = "vibecheck") -> None:
    """Charge authenticated DevCalls accounts against the central pooled quota.

    Anonymous/free scans retain the separate hosted abuse limits. A request that
    presents either DevCalls credential header must present both, and fails
    closed if the central quota service is unavailable or denies the request.
    """
    values = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    authorization = values.get("authorization", "")
    workspace = values.get("x-devcalls-workspace", "").strip()
    if not authorization and not workspace:
        cookie = _sso_cookie_value(headers)
        if cookie:
            await _consume_via_sso_cookie(cookie, product)
        return
    if not authorization.lower().startswith("bearer ") or not workspace:
        raise ToolError("DevCalls subscription authorization requires a bearer token and workspace id")
    try:
        workspace = str(UUID(workspace))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ToolError("DevCalls workspace id is invalid") from exc
    base = os.environ.get("DEVCALLS_API_URL", "").rstrip("/")
    if not base.startswith("https://"):
        raise ToolError("DevCalls quota verification is not configured for this service")
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            response = await client.post(
                f"{base}/api/v1/workspaces/{workspace}/products/{product}/consume",
                headers={"Authorization": authorization},
            )
        if response.status_code == 429:
            raise ToolError("Your DevCalls monthly VibeCheck allowance is used up")
        if response.status_code in (401, 403, 404):
            raise ToolError("This DevCalls account or subscription is not entitled to VibeCheck")
        response.raise_for_status()
    except ToolError:
        raise
    except (httpx.HTTPError, ValueError) as exc:
        raise ToolError("Could not verify DevCalls subscription; scan refused") from exc


# ── shared scan plumbing ────────────────────────────────────────────────────


def _scan_sync(policy: service.Policy, *, deep: bool = False, attack: bool = False,
               browser: bool = False, **inputs: Any) -> ScanResult:
    """Blocking scan; always run in a worker thread."""
    try:
        prepared = service.prepare(policy=policy, **inputs)
    except BlockedTarget as exc:
        raise ToolError(f"Refused on safety grounds: {exc}") from exc
    except (ValueError, OSError) as exc:
        raise ToolError(str(exc)) from exc
    try:
        report = service.run(prepared, deep=deep, attack=attack, browser=browser, policy=policy)
    except BlockedTarget as exc:
        raise ToolError(f"Refused on safety grounds: {exc}") from exc
    finally:
        service.cleanup(prepared.bundle)
    return build_result(report)


async def _run_scan(policy: service.Policy, timeout: float, **kwargs: Any) -> ScanResult:
    try:
        with anyio.fail_after(timeout):
            # abandon_on_cancel: without it the timeout would wait for the thread. The
            # abandoned thread is bounded by the scanner's own network timeouts.
            return await anyio.to_thread.run_sync(
                partial(_scan_sync, policy, **kwargs), abandon_on_cancel=True)
    except TimeoutError as exc:
        raise ToolError(f"The scan did not finish within {int(timeout)}s and was abandoned.") from exc


def _codes_under(check_id: str) -> list[str]:
    """Finding codes a check with this id can emit."""
    if check_id in ("honesty.static", "honesty.live"):
        prefix = "honesty."
    elif check_id in ("attribution.source", "attribution.live"):
        prefix = "attribution."
    elif check_id in ("security.headers",):
        return sorted(f"security.missing_{h}" for h in HEADER_KNOWLEDGE)
    else:
        prefix = check_id if check_id.endswith(".") else f"{check_id}."
    return sorted(c for c in KNOWLEDGE if c.startswith(prefix))


def _explain(code: str) -> dict[str, Any]:
    raw = (code or "").strip().lower()
    entry = lookup(raw)
    if entry is not None:
        return {"code": code, "known": True, "kind": "finding", "meaning": entry.meaning,
                "why_it_matters": entry.why, "how_to_fix": entry.fix,
                "benign_explanations": entry.benign,
                "reminder": "A signal, not a verdict: confirm before acting."}

    # `list_checks` advertises check ids ('security.headers'), which are a different
    # namespace from finding codes ('security.missing_hsts'). Bridge the two rather
    # than making the caller guess.
    if raw in CHECK_CATALOG:
        summary, tier, _hosted, how = CHECK_CATALOG[raw]
        return {"code": code, "known": True, "kind": "check", "meaning": summary,
                "tier": tier, "how_to_enable": how,
                "emits_finding_codes": _codes_under(raw),
                "hint": "This is a check id, not a finding code. Pass one of "
                        "`emits_finding_codes` for how to fix a specific finding."}

    near = sorted(c for c in KNOWLEDGE if raw and (raw in c or c.startswith(raw.split(".")[0] + ".")))
    return {"code": code, "known": False, "kind": "unknown",
            "hint": "Unknown code. Codes look like 'security.secret_in_source'. "
                    "Use list_checks for what VibeCheck covers.",
            "did_you_mean": near[:8]}


READ_ONLY = ToolAnnotations(read_only_hint=True, destructive_hint=False,
                            idempotent_hint=True, open_world_hint=True)
PURE = ToolAnnotations(read_only_hint=True, destructive_hint=False,
                       idempotent_hint=True, open_world_hint=False)

INSTRUCTIONS_COMMON = """\
VibeCheck scans AI-built ("vibe-coded") apps for leaked secrets, missing row-level security, \
stubbed or dishonest functionality, weak headers/TLS and attribution gaps.

How to use it well:
- Findings are SIGNALS with a confidence level and redacted evidence, never verdicts. Say what \
the evidence shows and what else could explain it; do not declare a site "insecure".
- ALWAYS check `skipped_checks`. A short or empty findings list is not a clean bill of health.
- Evidence is redacted; never try to recover or print a full secret. If a credential is \
reported, tell the user to rotate it first, then move it server-side.
- Use `explain_finding` for what a finding code means and how to fix it.
"""

INSTRUCTIONS_HOSTED = INSTRUCTIONS_COMMON + f"""
This is the public hosted server: PASSIVE scans of PUBLIC URLs only (what any visitor could \
fetch). It cannot read files, scan localhost, drive a browser or run active tests, and it is \
rate limited. For source scanning, localhost, browser checks and the red team, install the local \
server: pip install 'vibecheck[mcp]' then run `vibecheck-mcp`. Docs: {SITE}
"""

INSTRUCTIONS_LOCAL = INSTRUCTIONS_COMMON + """
This is the local server, running on the user's machine:
- `scan_project` (a directory) and `scan_github` read source; `scan_url` checks a live site.
- `browser=true` loads the page in Chromium. Clicking controls to find dead buttons only happens \
on the user's own localhost or a domain they have proven they own.
- `attack=true` runs read-only red-team probes, and ONLY against the user's own localhost or a \
domain proven via `ownership_challenge` + `check_ownership`. It is refused otherwise. Never \
suggest bypassing that; there is no flag for it.
- Pair a project with its running instance: scan_project(path=..., live_url="http://localhost:3000", \
attack=true) uses the source to discover the API surface and the URL as the probe target.
"""


# ── server construction ─────────────────────────────────────────────────────


def build_server(mode: str = "local", *, limits: Limits | None = None) -> MCPServer:
    """Build the MCP server for ``mode`` ('local' or 'hosted')."""
    hosted = mode == "hosted"
    policy = service.HOSTED if hosted else service.LOCAL
    limits = limits or Limits()
    _vc_limits = limits
    _vc_hosted = hosted

    server = MCPServer(
        name="vibecheck",
        title="VibeCheck",
        description="Vibe-coding safety scanner: signals with evidence, not verdicts.",
        instructions=INSTRUCTIONS_HOSTED if hosted else INSTRUCTIONS_LOCAL,
        website_url=SITE,
        version=__version__,
    )

    # ── tools available in both modes ──

    @server.tool(
        title="Scan a public site",
        annotations=READ_ONLY,
        description=(
            "Passively scan a live website the way any visitor could: tech stack and AI-builder "
            "fingerprint, vibe score, security headers/CORS/cookies, TLS, exposed .env/.git/"
            "backup files, placeholder copy and dead links, operator attribution, domain age. "
            "Returns findings with confidence and redacted evidence, plus the checks that did NOT "
            "run. Public http(s) sites only, standard ports."
            + ("" if hosted else " On the local server also accepts your own localhost, "
               "browser=true for real-browser checks, and attack=true for red-team probes "
               "(only against localhost or a domain you've proven you own).")))
    async def scan_url(
        url: Annotated[str, Field(description="Site to scan, e.g. https://myapp.com")],
        ctx: Context,
        browser: Annotated[bool, Field(description="Real-browser checks (local server only).")] = False,
        attack: Annotated[bool, Field(description="Read-only red-team probes; refused unless the "
                                      "target is your localhost or ownership is proven "
                                      "(local server only).")] = False,
        deep: Annotated[bool, Field(description="Include slow checks (local server only).")] = False,
    ) -> ScanResult:
        url = url.strip()
        try:
            service.precheck_url(url, policy)
        except BlockedTarget as exc:
            raise ToolError(f"Refused on safety grounds: {exc}") from exc
        except ValueError as exc:
            raise ToolError(str(exc)) from exc

        if not hosted:
            return await _run_scan(policy, SCAN_TIMEOUT_LOCAL, url=url,
                                   browser=browser, attack=attack, deep=deep)

        if browser or attack or deep:
            raise ToolError("browser, attack and deep are not available on the public server. "
                            f"Install the local server for them: {SITE}")
        key = cache_key(url)
        hit = limits.cache_get(key)
        if hit is not None:
            return hit
        host = key.split("://", 1)[1].split("/", 1)[0]
        limits.admit(client_ip(ctx), host, authenticated=_has_devcalls_auth(getattr(ctx, "headers", None)))
        await consume_devcalls_quota(getattr(ctx, "headers", None))
        started = time.monotonic()
        async with limits.slots:
            result = await _run_scan(policy, SCAN_TIMEOUT_HOSTED, url=url)
        limits.cache_put(key, result)
        log.info("scan host=%s ip=%s findings=%d skipped=%d took=%.1fs", host,
                 hashlib.sha256(client_ip(ctx).encode()).hexdigest()[:10],
                 len(result.findings), len(result.skipped_checks), time.monotonic() - started)
        return result

    @server.tool(
        title="List VibeCheck's checks",
        annotations=PURE,
        description=("What VibeCheck checks, which tier each belongs to (static / passive / "
                      "browser / active), what each needs, and whether it is available on this "
                      "server."))
    def list_checks() -> ChecksResult:
        return checks_for(mode)

    @server.tool(
        title="Explain a finding",
        annotations=PURE,
        description=("What a finding code (e.g. 'security.secret_in_source') means, why it "
                     "matters, how to fix it, and innocent explanations to rule out first."))
    def explain_finding(
        code: Annotated[str, Field(description="Finding code from a scan result")],
    ) -> dict[str, Any]:
        return _explain(code)

    # ── local-only tools ──

    if not hosted:
        @server.tool(
            title="Scan a project directory",
            annotations=READ_ONLY,
            description=(
                "Scan a local source tree: secrets in source, Supabase tables without RLS, "
                "stubs/mocks/empty handlers/dead links, tech stack, vibe score, git attribution. "
                "Optionally pair it with the running app via live_url (your own localhost, or a "
                "domain you've proven you own) so source drives discovery and the URL is the "
                "target for browser/attack."))
        async def scan_project(
            path: Annotated[str, Field(description="Directory to scan (absolute or ~/...)")],
            live_url: Annotated[str | None, Field(description="Running instance, e.g. "
                                                  "http://localhost:3000")] = None,
            browser: Annotated[bool, Field(description="Real-browser checks against live_url.")] = False,
            attack: Annotated[bool, Field(description="Read-only red-team probes against live_url; "
                                          "refused unless localhost or ownership proven.")] = False,
            deep: bool = False,
        ) -> ScanResult:
            root = Path(path).expanduser().resolve()
            if not root.is_dir():
                raise ToolError(f"{path} is not a directory")
            if live_url:
                try:
                    service.precheck_url(live_url, policy)
                except BlockedTarget as exc:
                    raise ToolError(f"Refused on safety grounds: {exc}") from exc
            return await _run_scan(policy, SCAN_TIMEOUT_LOCAL, path=str(root), url=live_url,
                                   browser=browser, attack=attack, deep=deep)

        @server.tool(
            title="Scan a public GitHub repository",
            annotations=READ_ONLY,
            description=("Download a public GitHub repo's default branch and scan its source "
                         "(secrets, RLS, stubs, stack, attribution). Private repos are out of "
                         "scope. Unauthenticated GitHub API: ~60 calls/hour."))
        async def scan_github(
            repo: Annotated[str, Field(description="owner/repo or a github.com URL")],
            deep: bool = False,
        ) -> ScanResult:
            return await _run_scan(policy, SCAN_TIMEOUT_LOCAL, github=repo, deep=deep)

        @server.tool(
            title="Get the ownership challenge for a domain",
            annotations=PURE,
            description=("Active tests against anything other than your own localhost require "
                         "proof you control the domain. Returns the exact DNS TXT record or "
                         "well-known file to publish. Makes no network request."))
        def ownership_challenge(
            url: Annotated[str, Field(description="Site you want to prove you own")],
        ) -> dict[str, str]:
            try:
                challenge = challenge_for(url)
            except ValueError as exc:
                raise ToolError(str(exc)) from exc
            return {**challenge, "next_step": "Publish either proof, then call check_ownership."}

        @server.tool(
            title="Check domain ownership proof",
            annotations=READ_ONLY,
            description=("Check whether the ownership challenge for this domain is published "
                         "(DNS TXT or /.well-known/vibecheck.txt). Verified domains may be "
                         "targeted by attack=true."))
        async def check_ownership(
            url: Annotated[str, Field(description="Site to check")],
        ) -> dict[str, Any]:
            def work() -> dict[str, Any]:
                try:
                    ok, method, detail = verify_ownership(url)
                except (ValueError, BlockedTarget) as exc:
                    raise ToolError(str(exc)) from exc
                return {"verified": ok, "method": method, "detail": detail}
            return await anyio.to_thread.run_sync(work)

    # ── resources and prompts ──

    @server.resource("vibecheck://about", name="about", mime_type="text/markdown",
                     description="What this server is, what it will and will not do.")
    def about() -> str:
        if hosted:
            return (f"# VibeCheck (hosted)\n\nPassive scans of public URLs at {SITE}.\n\n"
                    "- Read-only, SSRF-guarded, secrets redacted.\n"
                    "- Rate limited; results cached for 10 minutes.\n"
                    "- No file access, localhost, browser or red team here.\n\n"
                    "Local server for everything else: `pip install 'vibecheck[mcp]'` "
                    "then `vibecheck-mcp`.\n")
        return ("# VibeCheck (local)\n\nRuns on your machine. Scans source, repos and URLs; "
                "browser checks and red team are opt-in and gated on proven ownership or "
                "localhost.\n")

    @server.resource("vibecheck://checks", name="checks", mime_type="application/json",
                     description="Catalogue of checks and where they are available.")
    def checks_resource() -> str:
        return checks_for(mode).model_dump_json(indent=2)

    @server.prompt(title="Harden my app",
                   description="Scan an app, triage the findings, fix them, re-scan.")
    def harden_my_app(target: str) -> str:
        tool = "scan_url" if (hosted or target.startswith(("http://", "https://"))) \
            else "scan_project"
        return (
            f"Use the VibeCheck `{tool}` tool on {target}.\n\n"
            "1. Read `skipped_checks` first and tell me what was NOT checked and why.\n"
            "2. Group findings by severity. For each CRITICAL/HIGH item: quote the redacted "
            "evidence, call `explain_finding` for the code, and name the innocent explanations "
            "worth ruling out.\n"
            "3. If any credential is reported, say to ROTATE it before anything else.\n"
            "4. Propose concrete fixes, apply the ones I approve, then re-scan and show what "
            "changed.\n"
            "5. Report signals, not verdicts. Never print or reconstruct a full secret."
        )

    server._vc_limits = _vc_limits
    server._vc_hosted = _vc_hosted
    return server


# ── HTTP app (hosted / loopback) ────────────────────────────────────────────


def build_http_app(server: MCPServer, *, host: str, allowed_hosts: list[str]):
    """Starlette app serving /mcp (stateless JSON) and /healthz."""
    from starlette.requests import Request
    from starlette.responses import JSONResponse

    @server.custom_route("/healthz", methods=["GET"])
    async def healthz(_request: Request) -> JSONResponse:
        return JSONResponse({"ok": True, "name": "vibecheck", "version": __version__})

    @server.custom_route("/statusz", methods=["GET"])
    async def statusz(_request: Request) -> JSONResponse:
        payload: dict[str, Any] = {
            "ok": True,
            "name": "vibecheck",
            "version": __version__,
            "mode": "hosted" if _hosted else "local",
            "uptime_seconds": int(time.monotonic() - _STARTED_MONO),
            "started_at": _STARTED_WALL.isoformat(),
        }
        if _limits is not None:
            payload["limits"] = {
                "per_ip_per_hour": _limits.per_ip,
                "per_ip_auth_per_hour": _limits.per_ip_auth,
                "per_host_per_hour": _limits.per_host,
                "global_per_hour": _limits.global_cap,
                "cache_ttl_seconds": int(_limits.cache_ttl),
                "cache_entries": len(_limits._cache),
                "max_concurrent": _limits.max_concurrent,
            }
            payload["counters"] = {
                "admitted": _limits.total_admitted,
                "denied": _limits.total_denied,
                "cache_hits": _limits.cache_hits,
                "cache_misses": _limits.cache_misses,
            }
        return JSONResponse(payload)

    # Plain JSON scan endpoint for the homepage scanner widget. Shares the exact
    # same hosted policy, SSRF guard, rate limits, cache and concurrency cap as
    # the MCP scan_url tool -- one hardened backend, two front doors.
    _limits = getattr(server, "_vc_limits", None)
    _hosted = getattr(server, "_vc_hosted", False)
    _policy = service.HOSTED if _hosted else service.LOCAL

    class _Ctx:
        def __init__(self, headers):
            self.headers = headers

    async def scan_endpoint(request: Request) -> JSONResponse:
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"error": "Send JSON: {\"url\": \"https://...\"}"}, status_code=400)
        url = (body or {}).get("url", "")
        if not isinstance(url, str) or not url.strip():
            return JSONResponse({"error": "A url is required."}, status_code=400)
        url = url.strip()
        try:
            service.precheck_url(url, _policy)
        except BlockedTarget as exc:
            return JSONResponse({"error": f"Refused on safety grounds: {exc}"}, status_code=422)
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

        key = cache_key(url)
        if _limits is not None:
            hit = _limits.cache_get(key)
            if hit is not None:
                return JSONResponse(hit.model_dump(mode="json"))
        host = key.split("://", 1)[1].split("/", 1)[0]
        ip = client_ip(_Ctx(request.headers))
        try:
            if _limits is not None:
                _limits.admit(ip, host, authenticated=_has_devcalls_auth(request.headers))
            await consume_devcalls_quota(request.headers)
        except ToolError as exc:
            message = str(exc)
            status = (
                429 if "allowance is used up" in message or "Rate limit" in message
                else 401 if "requires a bearer token" in message
                else 400 if "workspace id is invalid" in message
                else 403 if "not entitled" in message
                else 503 if "not configured" in message or "Could not verify" in message
                else 429
            )
            return JSONResponse({"error": message}, status_code=status)

        started = time.monotonic()
        try:
            if _limits is not None:
                async with _limits.slots:
                    result = await _run_scan(_policy, SCAN_TIMEOUT_HOSTED, url=url)
            else:
                result = await _run_scan(_policy, SCAN_TIMEOUT_HOSTED, url=url)
        except ToolError as exc:
            return JSONResponse({"error": str(exc)}, status_code=422)
        if _limits is not None:
            _limits.cache_put(key, result)
        log.info("web-scan host=%s ip=%s findings=%d skipped=%d took=%.1fs", host,
                 hashlib.sha256(ip.encode()).hexdigest()[:10],
                 len(result.findings), len(result.skipped_checks),
                 time.monotonic() - started)
        return JSONResponse(result.model_dump(mode="json"))

    @server.custom_route("/scan", methods=["POST"])
    async def scan_post(request: Request) -> JSONResponse:
        return await scan_endpoint(request)

    hosts = list(allowed_hosts)
    for local in ("127.0.0.1", "localhost", "[::1]"):
        hosts += [local, f"{local}:*"]
    security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=hosts,
        allowed_origins=[f"https://{h}" for h in allowed_hosts] + ["http://127.0.0.1:*",
                                                                   "http://localhost:*"],
    )
    return server.streamable_http_app(
        streamable_http_path="/mcp", json_response=True, stateless_http=True,
        transport_security=security, host=host,
    )


# ── entry point ─────────────────────────────────────────────────────────────

LOOPBACK = {"127.0.0.1", "localhost", "::1"}


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(
        prog="vibecheck-mcp",
        description="VibeCheck MCP server. Default: local stdio server for your agent.")
    ap.add_argument("--http", action="store_true", help="serve streamable HTTP instead of stdio")
    ap.add_argument("--hosted", action="store_true",
                    help="public mode: passive public-URL scans only, rate limited (needs --http)")
    ap.add_argument("--host", default="127.0.0.1", help="bind address (default 127.0.0.1)")
    ap.add_argument("--port", type=int, default=8791)
    ap.add_argument("--allowed-host", action="append", default=None,
                    help="Host header to accept in hosted mode (repeatable; default vibe.devcalls.io)")
    ap.add_argument("--version", action="store_true")
    args = ap.parse_args(argv)

    if args.version:
        print(f"vibecheck-mcp {__version__}")
        return
    if args.hosted and not args.http:
        ap.error("--hosted requires --http")
    if args.http and not args.hosted and args.host not in LOOPBACK:
        ap.error("the local (full-power) server may only bind loopback; use --hosted for a "
                 "public bind. A network-reachable server must not be able to read files or "
                 "run active tests.")

    logging.basicConfig(level=logging.INFO, stream=sys.stderr,
                        format="%(asctime)s %(name)s %(levelname)s %(message)s")
    server = build_server("hosted" if args.hosted else "local")

    if not args.http:
        server.run("stdio")
        return

    import uvicorn
    allowed = args.allowed_host or ["vibe.devcalls.io"]
    app = build_http_app(server, host=args.host, allowed_hosts=allowed)
    uvicorn.run(app, host=args.host, port=args.port, log_level="info", workers=1,
                proxy_headers=False, server_header=False)


if __name__ == "__main__":
    main()
