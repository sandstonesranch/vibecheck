"""
Browser checks (Playwright).

What a visitor's browser sees after JavaScript has run, which a static fetch
cannot: console and page errors, broken assets, mixed content, secrets that
only appear at runtime (storage, XHR responses), copy injected by script, and
buttons that do nothing when clicked.

Two tiers, because they carry different risk:

  * **Passive** -- load the page like any visitor would. Allowed on any
    reachable URL, opt-in via ``--browser``.
  * **Interactive** (dead-click detection) -- *clicks things*. Only against
    your own localhost or a domain you have proven you own, the same gate the
    red team uses. Never clicks submit / buy / delete style controls.

Both tiers share one containment layer, because a page is hostile input:

  * every request the page makes is host-checked with the same SSRF rules as
    SafeClient (page JS cannot be used to probe your internal network);
  * every non-GET/HEAD/OPTIONS request is **aborted, never sent** -- the
    browser cannot write anything, whatever the page's JS tries;
  * downloads, permissions and popups are denied; navigation off the target
    host is blocked while clicking;
  * hard caps on requests, elements clicked and wall-clock time.

Signals, never verdicts: every finding carries confidence and redacted
evidence, and a check that could not run is recorded with the reason.
"""

from __future__ import annotations

import base64
import contextlib
import json
import os
import re
import shutil
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from ..fetch import BlockedTarget, resolve_public
from ..models import Confidence, Evidence, Finding, Severity
from ..redact import find_secrets, safe_excerpt
from . import honesty

INSTALL_HINT = ("pip install 'vibecheck[browser]' and have Chromium available "
                "(playwright install chromium, or set VIBECHECK_CHROMIUM=/path/to/chromium)")

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
LOCALHOST_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}  # noqa: S104 - allowlist, not a bind

MAX_REQUESTS = 400            # per run, across all pages
MAX_CLICKS = 12               # elements exercised by dead-click detection
LOAD_TIMEOUT_MS = 20_000
IDLE_TIMEOUT_MS = 5_000
RUN_DEADLINE_S = 100.0        # whole browser phase
MAX_BODY_SCAN = 256 * 1024    # per XHR/fetch response
MAX_HTML_SCAN = 2 * 1024 * 1024

DESKTOP = {"width": 1280, "height": 800}
MOBILE = {"width": 390, "height": 844}

# Controls we will never click: they commit, spend, send, destroy or leave.
SKIP_CLICK_TEXT = re.compile(
    r"(?i)\b(delete|remove|destroy|erase|wipe|pay|buy|purchase|checkout|order|"
    r"subscribe|unsubscribe|sign[\s-]?out|log[\s-]?out|logout|cancel|reset|clear|"
    r"send|submit|confirm|upgrade|donate|book|reserve|register|sign[\s-]?up|"
    r"copy|share|print|download|publish|deploy|revoke|disconnect)\b")

CLICKABLE = ('button, [role="button"], input[type="button"], a[href="#"], '
             'a[href=""], a[href^="javascript:"], [onclick]')

# Secret kinds that are real credentials when found in a browser context.
# google.api_key is excluded: Maps/Firebase keys are public by design.
BROWSER_SECRET_SEVERITY = {
    "aws.access_key": Severity.CRITICAL,
    "github.token": Severity.CRITICAL,
    "openai.key": Severity.CRITICAL,
    "anthropic.key": Severity.CRITICAL,
    "slack.token": Severity.HIGH,
    "stripe.key": Severity.CRITICAL,
    "private.key": Severity.CRITICAL,
    "generic.assignment": Severity.HIGH,
}

PAGE_PROBE_JS = """
() => {
  const safe = (f) => { try { return f(); } catch (e) { return null; } };
  return {
    text: safe(() => document.body ? document.body.innerText : '') || '',
    html: safe(() => document.documentElement.outerHTML) || '',
    local: safe(() => JSON.stringify(Object.fromEntries(Object.entries(localStorage)))) || '',
    session: safe(() => JSON.stringify(Object.fromEntries(Object.entries(sessionStorage)))) || '',
    cookie: safe(() => document.cookie) || '',
    viewportMeta: !!document.querySelector('meta[name="viewport"]'),
    broken: Array.from(document.images)
      .filter(i => i.complete && i.naturalWidth === 0 && i.loading !== 'lazy' && i.currentSrc)
      .map(i => i.currentSrc).slice(0, 10),
    scrollW: document.documentElement.scrollWidth,
    innerW: window.innerWidth,
  };
}
"""

MUTATION_INIT_JS = """
(() => {
  window.__vc = 0;
  try {
    new MutationObserver((m) => { window.__vc += m.length; })
      .observe(document, {subtree: true, childList: true, attributes: true,
                          characterData: true});
  } catch (e) {}
})();
"""

DESCRIBE_JS = """
(el) => ({
  tag: el.tagName.toLowerCase(),
  text: (el.innerText || el.value || el.getAttribute('aria-label') || el.title || '')
          .trim().replace(/\\s+/g, ' ').slice(0, 60),
  type: (el.getAttribute('type') || '').toLowerCase(),
  inForm: !!el.closest('form'),
  disabled: !!el.disabled || el.getAttribute('aria-disabled') === 'true',
})
"""


# ── result type ─────────────────────────────────────────────────────────────


@dataclass
class BrowserResult:
    ran: bool = False
    findings: list[Finding] = field(default_factory=list)
    skip_reason: str = ""
    dead_click_ran: bool = False
    dead_click_skip: str = ""
    stats: dict = field(default_factory=dict)


# ── environment ─────────────────────────────────────────────────────────────


def _resolve_executable(playwright) -> str | None:
    """Pick a Chromium: explicit env var, Playwright's own, then the system's.

    The bundled build is named explicitly rather than left to Playwright. Left to
    itself a headless launch reaches for the separate chrome-headless-shell
    download, which is often absent even when the full browser is installed, and
    the run dies with "Executable doesn't exist". The full browser runs headless
    perfectly well.
    """
    env = os.environ.get("VIBECHECK_CHROMIUM")
    if env and Path(env).exists():
        return env
    try:
        bundled = playwright.chromium.executable_path
        if Path(bundled).exists():
            return bundled
    except Exception:  # noqa: S110
        pass
    for name in ("chromium", "chromium-browser", "google-chrome",
                 "google-chrome-stable", "chrome"):
        found = shutil.which(name)
        if found:
            return found
    return ""  # nothing usable


def _jwt_role(token: str) -> str:
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        data = json.loads(base64.urlsafe_b64decode(payload))
        return str(data.get("role", ""))
    except Exception:
        return ""


# ── containment ─────────────────────────────────────────────────────────────


class Guard:
    """Request-level containment shared by every page in a run."""

    def __init__(self, target_host: str, *, allow_private: bool) -> None:
        self.target_host = target_host.lower()
        self.allow_private = allow_private
        self._hosts: dict[str, str | None] = {}
        self.requests = 0
        self.attempts = 0                       # every request seen; effect signal
        self.blocked: list[tuple[str, str]] = []  # (host, reason)
        self.writes: list[str] = []             # "POST host/path" -- never sent
        self.aborted: set[str] = set()
        self.offsite_navs: list[str] = []
        self.insecure: list[str] = []
        self.lock_navigation = False

    def host_reason(self, host: str) -> str | None:
        """Reason to refuse this host, or None. Cached per host."""
        host = (host or "").lower()
        if host in self._hosts:
            return self._hosts[host]
        # Private addresses are tolerated only for a localhost target talking
        # to localhost -- never for a remote site reaching inward.
        private_ok = self.allow_private and host in LOCALHOST_HOSTS \
            and self.target_host in LOCALHOST_HOSTS
        try:
            resolve_public(host, allow_private=private_ok)
            reason = None
        except BlockedTarget as exc:
            reason = str(exc)
        self._hosts[host] = reason
        return reason

    def handle(self, route, request) -> None:
        self.attempts += 1
        self.requests += 1
        url = request.url
        if self.requests > MAX_REQUESTS:
            self.aborted.add(url)
            return route.abort()
        parsed = urlparse(url)
        scheme = parsed.scheme.lower()
        if scheme in ("data", "blob", "about"):
            return route.continue_()
        if scheme not in ("http", "https", "ws", "wss"):
            self.aborted.add(url)
            self.blocked.append((scheme + ":", "scheme not allowed"))
            return route.abort()

        host = (parsed.hostname or "").lower()
        if scheme in ("http", "ws") and self.target_host not in LOCALHOST_HOSTS \
                and host not in LOCALHOST_HOSTS:
            self.insecure.append(f"{host}{parsed.path}")

        reason = self.host_reason(host)
        if reason:
            self.aborted.add(url)
            self.blocked.append((host, reason))
            return route.abort()

        if request.method.upper() not in SAFE_METHODS:
            self.aborted.add(url)
            self.writes.append(f"{request.method.upper()} {host}{parsed.path}")
            return route.abort()

        if self.lock_navigation and request.is_navigation_request() \
                and request.frame.parent_frame is None and host != self.target_host:
            self.aborted.add(url)
            self.offsite_navs.append(host)
            return route.abort()

        return route.continue_()


# ── helpers ─────────────────────────────────────────────────────────────────


def _is_internal_reason(reason: str) -> bool:
    r = reason.lower()
    return not (r.startswith("cannot resolve") or "no usable addresses" in r)


def _first_party(host: str, target: str) -> bool:
    host, target = host.lower(), target.lower()
    if host == target or host.endswith("." + target) or target.endswith("." + host):
        return True
    a, b = host.split("."), target.split(".")
    return len(a) >= 2 and len(b) >= 2 and a[-2:] == b[-2:]


def _scan_secrets(blob: str, where: str, url: str, seen: set[tuple[str, str]]) -> list[Finding]:
    """Credential-shaped values found in the browser at runtime. Always redacted."""
    out: list[Finding] = []
    if not blob:
        return out
    for hit in find_secrets(blob[:MAX_HTML_SCAN]):
        if hit.likely_placeholder:
            continue
        key = (hit.kind, hit.redacted)
        if key in seen:
            continue

        if hit.kind == "supabase.service_key":
            role = _jwt_role(blob[hit.start:hit.end])
            if role != "service_role":
                continue  # anon / authenticated tokens are expected in a browser
            seen.add(key)
            out.append(Finding(
                code="browser.runtime_service_key",
                title=f"Supabase service-role key reachable in the browser ({where})",
                detail=("The service-role key bypasses row-level security. Anyone who "
                        "loads this page can read it and then read or write every row."),
                severity=Severity.CRITICAL, category="browser",
                confidence=Confidence.FIRM,
                evidence=[Evidence(source=where, url=url,
                                   excerpt=f"service_role JWT {hit.redacted}")],
                remediation="Rotate the key now and move privileged calls server-side.",
            ))
            continue

        severity = BROWSER_SECRET_SEVERITY.get(hit.kind)
        if severity is None:
            continue
        seen.add(key)
        out.append(Finding(
            code="browser.runtime_secret",
            title=f"{hit.label} delivered to the browser ({where})",
            detail=("A credential-shaped value is readable by any visitor at runtime. "
                    "It may not appear in the static source at all."),
            severity=severity, category="browser",
            confidence=Confidence.FIRM if hit.entropy > 3.5 else Confidence.LIKELY,
            evidence=[Evidence(source=where, url=url,
                               excerpt=f"{hit.label}: {hit.redacted}")],
            remediation="Rotate the credential, then keep it server-side.",
        ))
    return out


def _wait_idle(page) -> None:
    with contextlib.suppress(Exception):
        page.wait_for_load_state("networkidle", timeout=IDLE_TIMEOUT_MS)


def _norm_url(url: str) -> str:
    return url.rstrip("#")


# ── the run ─────────────────────────────────────────────────────────────────


def run_browser_checks(
    url: str,
    *,
    allow_private: bool = False,
    interactive: bool = False,
    interactive_skip: str = "",
    existing_codes: frozenset[str] = frozenset(),
) -> BrowserResult:
    """Load ``url`` in Chromium and report what a visitor's browser sees.

    ``interactive`` must already reflect the ownership/localhost gate; this
    module trusts the caller's authorisation decision and never re-derives it.
    """
    result = BrowserResult()
    try:
        from playwright.sync_api import Error as PWError
        from playwright.sync_api import sync_playwright
    except ImportError:
        result.skip_reason = f"Playwright is not installed -- {INSTALL_HINT}"
        return result

    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    started = time.monotonic()

    def out_of_time() -> bool:
        return time.monotonic() - started > RUN_DEADLINE_S

    try:
        with sync_playwright() as pw:
            exe = _resolve_executable(pw)
            if exe == "":
                result.skip_reason = f"no Chromium found -- {INSTALL_HINT}"
                return result
            args = ["--disable-dev-shm-usage", "--disable-extensions", "--mute-audio"]
            if hasattr(os, "geteuid") and os.geteuid() == 0:
                args.append("--no-sandbox")
            launch_kw: dict = {"headless": True, "args": args}
            if exe:
                launch_kw["executable_path"] = exe
            try:
                browser = pw.chromium.launch(**launch_kw)
            except PWError as exc:
                result.skip_reason = f"could not launch Chromium: {str(exc).splitlines()[0][:140]}"
                return result

            guard = Guard(host, allow_private=allow_private)
            ua = (f"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
                  f"Chrome/{browser.version} Safari/537.36 VibeCheck/0.1")
            try:
                result.findings.extend(
                    _passive(browser, url, host, guard, ua, existing_codes, result, out_of_time))
                result.ran = True
                if interactive:
                    if out_of_time():
                        result.dead_click_skip = "browser time budget used up before click checks"
                    else:
                        result.findings.extend(
                            _dead_clicks(browser, url, host, guard, ua, result, out_of_time))
                        result.dead_click_ran = True
                else:
                    result.dead_click_skip = interactive_skip or "interactive checks not authorised"
                result.findings.extend(_guard_findings(guard, url, host))
                result.stats["requests"] = guard.requests
            finally:
                browser.close()
    except PWError as exc:
        if not result.ran:
            result.skip_reason = f"browser run failed: {str(exc).splitlines()[0][:160]}"
    except Exception as exc:
        if not result.ran:
            result.skip_reason = f"browser run failed: {type(exc).__name__}: {str(exc)[:140]}"
    return result


# ── passive tier ────────────────────────────────────────────────────────────


def _new_context(browser, guard: Guard, ua: str, *, mobile: bool, init_js: str = ""):
    ctx = browser.new_context(
        viewport=MOBILE if mobile else DESKTOP,
        is_mobile=mobile, has_touch=mobile,
        device_scale_factor=2 if mobile else 1,
        user_agent=ua, accept_downloads=False, locale="en-US",
        service_workers="block",
    )
    ctx.set_default_timeout(8_000)
    ctx.route("**/*", guard.handle)
    if init_js:
        ctx.add_init_script(init_js)
    return ctx


def _passive(browser, url, host, guard, ua, existing_codes, result, out_of_time) -> list[Finding]:
    findings: list[Finding] = []
    console_errors: list[str] = []
    page_errors: list[str] = []
    mixed_console = 0
    bad_responses: list[tuple[str, int, str]] = []
    failed: list[str] = []
    body_candidates: list = []
    third_parties: set[str] = set()

    ctx = _new_context(browser, guard, ua, mobile=False)
    page = ctx.new_page()

    def on_console(msg) -> None:
        nonlocal mixed_console
        text = msg.text or ""
        if "mixed content" in text.lower():
            mixed_console += 1
        if msg.type == "error" and "failed to load resource" not in text.lower():
            console_errors.append(text)

    def on_response(resp) -> None:
        h = (urlparse(resp.url).hostname or "").lower()
        if h and not _first_party(h, host):
            third_parties.add(h)
        if resp.status >= 400:
            bad_responses.append((resp.request.method, resp.status, resp.url))
        try:
            rtype = resp.request.resource_type
        except Exception:
            rtype = ""
        if rtype in ("fetch", "xhr") and resp.status < 400:
            body_candidates.append(resp)

    def on_failed(req) -> None:
        if req.url not in guard.aborted:
            failed.append(f"{req.method} {urlparse(req.url).netloc}{urlparse(req.url).path}")

    page.on("console", on_console)
    page.on("pageerror", lambda e: page_errors.append(str(e)))
    page.on("response", on_response)
    page.on("requestfailed", on_failed)

    try:
        response = page.goto(url, wait_until="load", timeout=LOAD_TIMEOUT_MS)
    except Exception as exc:
        ctx.close()
        findings.append(Finding(
            code="browser.load_failed",
            title="The page did not finish loading in a real browser",
            detail=f"Chromium could not load {url}: {str(exc).splitlines()[0][:140]}",
            severity=Severity.MEDIUM, category="browser", confidence=Confidence.LIKELY,
            evidence=[Evidence(source=url, url=url, excerpt=safe_excerpt(str(exc)[:200]))],
            remediation="Open the page in a real browser and fix whatever stops it loading (a JavaScript crash, a missing asset, or a server error). Then re-scan to confirm it loads cleanly.",
                
        ))
        return findings
    _wait_idle(page)

    probe = page.evaluate(PAGE_PROBE_JS)
    text = (probe.get("text") or "").strip()
    rendered_html = (probe.get("html") or "")[:MAX_HTML_SCAN]
    result.stats["final_url"] = page.url
    result.stats["status"] = response.status if response else None
    result.stats["visible_chars"] = len(text)

    # 1. Blank render.
    if len(text) < 20:
        findings.append(Finding(
            code="browser.blank_render",
            title="The page renders (almost) no visible text once JavaScript runs",
            detail=("A visitor sees an empty or near-empty page. Usually a crashed client "
                    "bundle, a missing environment variable at build time, or an app that "
                    "never mounts."),
            severity=Severity.MEDIUM, category="browser", confidence=Confidence.LIKELY,
            evidence=[Evidence(source=url, url=url,
                               excerpt=f"{len(text)} visible characters after load")],
            remediation="Open the page with devtools and read the first console error.",
        ))

    # 2. Errors the visitor's browser hit.
    if page_errors:
        findings.append(Finding(
            code="browser.js_errors",
            title=f"{len(page_errors)} uncaught JavaScript error(s) on load",
            detail="Uncaught exceptions mean part of the page is not doing what it was built to do.",
            severity=Severity.LOW, category="browser", confidence=Confidence.FIRM,
            evidence=[Evidence(source=url, url=url, excerpt=safe_excerpt(e, width=200))
                      for e in page_errors[:5]],
            remediation="Open the page, press F12 to open your browser console, and fix the JavaScript errors listed there. They usually point straight at the broken file and line.",
                
        ))
    elif console_errors:
        findings.append(Finding(
            code="browser.console_errors",
            title=f"{len(console_errors)} console error(s) on load",
            detail="Logged errors that did not crash the page, but are worth a look.",
            severity=Severity.INFO, category="browser", confidence=Confidence.FIRM,
            evidence=[Evidence(source=url, url=url, excerpt=safe_excerpt(e, width=200))
                      for e in console_errors[:5]],
        ))

    # 3. Broken requests and images.
    if bad_responses or failed:
        rows = [f"{m} {s} {urlparse(u).netloc}{urlparse(u).path}"
                for m, s, u in bad_responses[:8]] + failed[:4]
        findings.append(Finding(
            code="browser.failed_requests",
            title=f"{len(bad_responses) + len(failed)} request(s) failed while loading the page",
            detail="Assets or API calls the page makes returned errors or never completed.",
            severity=Severity.LOW, category="browser", confidence=Confidence.FIRM,
            evidence=[Evidence(source=url, url=url, excerpt=safe_excerpt(r)) for r in rows[:8]],
        ))
    broken = probe.get("broken") or []
    if broken:
        findings.append(Finding(
            code="browser.broken_images",
            title=f"{len(broken)} image(s) failed to display",
            detail="<img> elements that loaded no pixels: a visitor sees a broken-image icon.",
            severity=Severity.LOW, category="browser", confidence=Confidence.FIRM,
            evidence=[Evidence(source=url, url=url, excerpt=safe_excerpt(b)) for b in broken[:6]],
        ))

    # 4. Mixed content.
    if parsed_https(url) and (guard.insecure or mixed_console):
        rows = [f"http://{h}" for h in guard.insecure[:6]] or ["reported by the browser console"]
        findings.append(Finding(
            code="browser.mixed_content",
            title="An https page loads resources over plain http",
            detail="Browsers block or warn on these, and an attacker on the network can alter them.",
            severity=Severity.MEDIUM, category="browser", confidence=Confidence.FIRM,
            evidence=[Evidence(source=url, url=url, excerpt=safe_excerpt(r)) for r in rows],
            remediation="Serve every sub-resource over https.",
        ))

    # 5. Copy that only exists after JavaScript ran.
    for f in honesty.scan_html(rendered_html, url):
        if f.code in existing_codes:
            continue
        f.detail += " Only visible after JavaScript ran, so a static fetch misses it."
        f.category = "honesty"
        findings.append(f)

    # 6. Secrets at runtime: storage, cookies, XHR/fetch bodies, rendered DOM.
    seen: set[tuple[str, str]] = set()
    findings += _scan_secrets(probe.get("local") or "", "localStorage", url, seen)
    findings += _scan_secrets(probe.get("session") or "", "sessionStorage", url, seen)
    findings += _scan_secrets(probe.get("cookie") or "", "document.cookie", url, seen)
    findings += _scan_secrets(rendered_html, "rendered DOM", url, seen)
    for resp in body_candidates[:30]:
        try:
            ctype = (resp.headers.get("content-type") or "").lower()
            if not any(t in ctype for t in ("json", "text", "javascript")):
                continue
            body = resp.body()
            if len(body) > MAX_BODY_SCAN:
                continue
            where = f"{resp.request.resource_type} response {urlparse(resp.url).path}"
            findings += _scan_secrets(body.decode("utf-8", "replace"), where, resp.url, seen)
        except Exception:  # noqa: S112 - body gone after navigation: skip it
            continue

    # 7. Third-party hosts contacted.
    if third_parties:
        hosts = sorted(third_parties)
        findings.append(Finding(
            code="browser.third_party_hosts",
            title=f"The page contacts {len(hosts)} third-party host(s)",
            detail="Analytics, fonts, CDNs and embeds. Informational: know who sees your visitors.",
            severity=Severity.INFO, category="browser", confidence=Confidence.FIRM,
            evidence=[Evidence(source=url, url=url, excerpt=", ".join(hosts[:15]))],
        ))
    ctx.close()

    # 8. Phone-sized viewport.
    if not out_of_time():
        mctx = _new_context(browser, guard, ua, mobile=True)
        mpage = mctx.new_page()
        try:
            mpage.goto(url, wait_until="load", timeout=LOAD_TIMEOUT_MS)
            _wait_idle(mpage)
            m = mpage.evaluate(PAGE_PROBE_JS)
            if not m.get("viewportMeta"):
                findings.append(Finding(
                    code="browser.no_viewport_meta",
                    title="No viewport meta tag: phones render the desktop layout, zoomed out",
                    detail="Without <meta name=\"viewport\"> mobile browsers assume a ~980px page.",
                    severity=Severity.LOW, category="browser", confidence=Confidence.LIKELY,
                    evidence=[Evidence(source=url, url=url, excerpt="meta[name=viewport] not found")],
                    remediation='Add <meta name="viewport" content="width=device-width, initial-scale=1">.',
                ))
            elif (m.get("scrollW") or 0) > (m.get("innerW") or 0) + 2:
                findings.append(Finding(
                    code="browser.mobile_overflow",
                    title="The page scrolls sideways on a phone-sized screen",
                    detail="Content is wider than a 390px viewport: usually a fixed-width element.",
                    severity=Severity.LOW, category="browser", confidence=Confidence.TENTATIVE,
                    evidence=[Evidence(
                        source=url, url=url,
                        excerpt=f"scrollWidth {m['scrollW']}px > viewport {m['innerW']}px")],
                        remediation="Something on the page is wider than a phone screen (often a fixed-width table, image, or banner). Make wide elements responsive: use max-width: 100% on images/embeds and let tables scroll inside a container instead of stretching the page.",
                
                ))
        except Exception:  # noqa: S110 - mobile pass is best-effort
            pass
        finally:
            mctx.close()
    return findings


def parsed_https(url: str) -> bool:
    return urlparse(url).scheme == "https"


# ── interactive tier: dead clicks ───────────────────────────────────────────


def _state(page, guard: Guard, counters: dict) -> tuple:
    try:
        mut = page.evaluate("window.__vc || 0")
        scroll = page.evaluate("Math.round(window.scrollY)")
    except Exception:
        mut, scroll = -1, -1
    return (_norm_url(page.url), mut, scroll, guard.attempts,
            counters["dialogs"], counters["popups"], counters["downloads"])


def _effect(before: tuple, after: tuple) -> bool:
    if before[0] != after[0]:
        return True
    if after[1] != before[1] or abs(after[2] - before[2]) > 5:
        return True
    return any(after[i] != before[i] for i in (3, 4, 5, 6))


def _dead_clicks(browser, url, host, guard, ua, result, out_of_time) -> list[Finding]:
    counters = {"dialogs": 0, "popups": 0, "downloads": 0}
    ctx = _new_context(browser, guard, ua, mobile=False, init_js=MUTATION_INIT_JS)
    guard.lock_navigation = True
    page = ctx.new_page()

    def on_dialog(d) -> None:
        counters["dialogs"] += 1
        with contextlib.suppress(Exception):
            d.dismiss()

    def on_popup(p) -> None:
        counters["popups"] += 1
        with contextlib.suppress(Exception):
            p.close()

    page.on("dialog", on_dialog)
    page.on("download", lambda _d: counters.__setitem__("downloads", counters["downloads"] + 1))
    ctx.on("page", lambda p: on_popup(p) if p != page else None)

    def reload() -> bool:
        try:
            page.goto(url, wait_until="load", timeout=LOAD_TIMEOUT_MS)
        except Exception:
            return False
        _wait_idle(page)
        page.wait_for_timeout(1000)   # gentle pacing: at most ~1 page load per second
        return True

    if not reload():
        ctx.close()
        guard.lock_navigation = False
        result.dead_click_skip = "page did not load for the click pass"
        return []

    # Enumerate candidates once, by position in the clickable list.
    candidates: list[tuple[int, dict]] = []
    handles = page.query_selector_all(CLICKABLE)
    for i, handle in enumerate(handles):
        if len(candidates) >= MAX_CLICKS * 3:
            break
        try:
            if not handle.is_visible() or not handle.is_enabled():
                continue
            info = handle.evaluate(DESCRIBE_JS)
        except Exception:  # noqa: S112
            continue
        if info["disabled"]:
            continue
        if info["tag"] == "button" and info["inForm"] and info["type"] != "button":
            continue                      # default-submit button inside a form
        if info["type"] in ("submit", "reset", "image"):
            continue
        if SKIP_CLICK_TEXT.search(info["text"]):
            continue
        candidates.append((i, info))
    candidates = candidates[:MAX_CLICKS]

    dead: list[dict] = []
    noisy = 0
    tested = 0
    for idx, info in candidates:
        if out_of_time():
            break
        if tested and not reload():
            break
        loc = page.locator(CLICKABLE).nth(idx)
        try:
            now = loc.evaluate(DESCRIBE_JS)
            if now["text"] != info["text"] or now["tag"] != info["tag"]:
                continue                  # the DOM shifted under us; do not guess
            loc.scroll_into_view_if_needed(timeout=2000)
        except Exception:  # noqa: S112
            continue

        # Idle baseline: a page that mutates on its own (carousel, polling)
        # cannot tell us whether *our click* did anything.
        base_before = _state(page, guard, counters)
        page.wait_for_timeout(500)
        if _effect(base_before, _state(page, guard, counters)):
            noisy += 1
            tested += 1
            continue

        before = _state(page, guard, counters)
        try:
            loc.click(timeout=3000, no_wait_after=True)
        except Exception:
            tested += 1
            continue                      # could not click it: inconclusive, not dead
        page.wait_for_timeout(800)
        tested += 1
        if _effect(before, _state(page, guard, counters)):
            continue

        # Second click from the same state: a real toggle would show *something*.
        before2 = _state(page, guard, counters)
        try:
            loc.click(timeout=3000, no_wait_after=True)
        except Exception:  # noqa: S112
            continue
        page.wait_for_timeout(600)
        if not _effect(before2, _state(page, guard, counters)):
            dead.append(info)

    guard.lock_navigation = False
    ctx.close()
    result.stats.update(click_candidates=len(candidates), clicked=tested,
                        click_noisy=noisy, dead_clicks=len(dead))

    findings: list[Finding] = []
    if dead:
        findings.append(Finding(
            code="honesty.dead_click",
            title=f"{len(dead)} control(s) do nothing when clicked",
            detail=("Clicked in a real browser: no navigation, no page change, no network "
                    "request, no dialog. To a visitor this looks like a broken button. "
                    "VibeCheck blocks every write request, so a button that only tries to "
                    "submit data still counts as wired."),
            severity=Severity.LOW, category="honesty", confidence=Confidence.LIKELY,
            evidence=[Evidence(
                source=url, url=url,
                excerpt=safe_excerpt(f'<{d["tag"]}> "{d["text"] or "(no label)"}"'))
                for d in dead[:8]],
            remediation="Wire the handler, or remove the control until it does something.",
        ))
    return findings


# ── containment report ──────────────────────────────────────────────────────


def _guard_findings(guard: Guard, url: str, host: str) -> list[Finding]:
    out: list[Finding] = []
    internal = sorted({h for h, r in guard.blocked if _is_internal_reason(r)})
    if internal:
        out.append(Finding(
            code="browser.internal_reference",
            title="The page tries to reach internal or non-public addresses",
            detail=("Requests to localhost or private networks from a public page are almost "
                    "always leftover dev configuration (a hard-coded http://localhost:3001 API). "
                    "VibeCheck refused to send them."),
            severity=Severity.LOW, category="browser", confidence=Confidence.LIKELY,
            evidence=[Evidence(source=url, url=url, excerpt=safe_excerpt(h)) for h in internal[:6]],
            remediation="Point the client at the production API and rebuild.",
        ))
    if guard.writes:
        counts: dict[str, int] = {}
        for w in guard.writes:
            counts[w] = counts.get(w, 0) + 1
        out.append(Finding(
            code="browser.writes_blocked",
            title=f"{len(guard.writes)} write request(s) from the page were blocked, not sent",
            detail=("Browser checks are read-only: any POST/PUT/PATCH/DELETE the page tried to "
                    "make was aborted before leaving the machine. Listed so nothing is hidden."),
            severity=Severity.INFO, category="browser", confidence=Confidence.FIRM,
            evidence=[Evidence(source=url, url=url, excerpt=safe_excerpt(f"{k} x{v}"))
                      for k, v in list(counts.items())[:6]],
        ))
    if guard.offsite_navs:
        out.append(Finding(
            code="browser.offsite_navigation_blocked",
            title="A click tried to navigate away from the target site",
            detail="Blocked during click testing. Informational.",
            severity=Severity.INFO, category="browser", confidence=Confidence.FIRM,
            evidence=[Evidence(source=url, url=url, excerpt=safe_excerpt(h))
                      for h in sorted(set(guard.offsite_navs))[:5]],
        ))
    return out


__all__ = [
    "INSTALL_HINT", "BrowserResult", "Guard", "run_browser_checks",
]
