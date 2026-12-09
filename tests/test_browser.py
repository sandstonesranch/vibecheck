"""
Browser checks.

Two layers:

  * containment + gating -- no browser needed, always runs;
  * end-to-end against real Chromium and a local server that *records every
    request it receives*. That record is the proof for the safety claims:
    no write ever arrives, and destructive-looking controls are never clicked.
    Skipped when no Chromium is available.
"""

from __future__ import annotations

import base64
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from typing import ClassVar

import pytest

from vibecheck.checks import browser as bc
from vibecheck.checks.browser import BrowserResult, Guard, run_browser_checks
from vibecheck.models import Capability, SourceBundle
from vibecheck.orchestrator import Orchestrator

# ── containment: Guard ──────────────────────────────────────────────────────


class FakeRoute:
    def __init__(self) -> None:
        self.action = ""

    def abort(self) -> None:
        self.action = "abort"

    def continue_(self) -> None:
        self.action = "continue"


def _req(url: str, method: str = "GET", *, nav: bool = False, top: bool = True):
    return SimpleNamespace(
        url=url, method=method,
        is_navigation_request=lambda: nav,
        frame=SimpleNamespace(parent_frame=None if top else object()),
    )


def test_guard_blocks_internal_hosts_for_remote_target() -> None:
    g = Guard("example.com", allow_private=False)
    for host in ("127.0.0.1", "localhost", "10.0.0.5", "169.254.169.254", "192.168.1.1"):
        assert g.host_reason(host), host


def test_guard_localhost_target_allows_only_localhost_inward() -> None:
    g = Guard("127.0.0.1", allow_private=True)
    assert g.host_reason("127.0.0.1") is None
    assert g.host_reason("localhost") is None
    # A localhost dev app still may not be used to reach the LAN or metadata.
    assert g.host_reason("10.0.0.5")
    assert g.host_reason("169.254.169.254")


def test_guard_remote_target_never_gets_private_even_if_flag_set() -> None:
    g = Guard("example.com", allow_private=True)
    assert g.host_reason("127.0.0.1")
    assert g.host_reason("10.0.0.5")


def test_guard_aborts_every_write_method() -> None:
    g = Guard("127.0.0.1", allow_private=True)
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        route = FakeRoute()
        g.handle(route, _req("http://127.0.0.1:9/api/x", method))
        assert route.action == "abort", method
    assert len(g.writes) == 4
    for method in ("GET", "HEAD", "OPTIONS"):
        route = FakeRoute()
        g.handle(route, _req("http://127.0.0.1:9/ok", method))
        assert route.action == "continue", method


def test_guard_blocks_internal_request_and_records_it() -> None:
    g = Guard("127.0.0.1", allow_private=True)
    route = FakeRoute()
    g.handle(route, _req("http://10.0.0.5/admin"))
    assert route.action == "abort"
    assert g.blocked and g.blocked[0][0] == "10.0.0.5"


def test_guard_blocks_odd_schemes() -> None:
    g = Guard("127.0.0.1", allow_private=True)
    route = FakeRoute()
    g.handle(route, _req("file:///etc/passwd"))
    assert route.action == "abort"
    route = FakeRoute()
    g.handle(route, _req("ftp://127.0.0.1/x"))
    assert route.action == "abort"


def test_guard_offsite_navigation_blocked_only_while_clicking() -> None:
    g = Guard("127.0.0.1", allow_private=True)
    # Isolate the navigation rule from the SSRF rule by pre-clearing the host.
    g._hosts["other.example"] = None
    route = FakeRoute()
    g.handle(route, _req("https://other.example/", nav=True))
    assert route.action == "continue"
    g.lock_navigation = True
    route = FakeRoute()
    g.handle(route, _req("https://other.example/", nav=True))
    assert route.action == "abort" and g.offsite_navs == ["other.example"]
    # Sub-resources are not top-level navigations.
    route = FakeRoute()
    g.handle(route, _req("https://other.example/x.js", nav=False))
    assert route.action == "continue"


def test_guard_request_budget() -> None:
    g = Guard("127.0.0.1", allow_private=True)
    g.requests = bc.MAX_REQUESTS
    route = FakeRoute()
    g.handle(route, _req("http://127.0.0.1:9/x"))
    assert route.action == "abort"


# ── helpers ─────────────────────────────────────────────────────────────────


def _jwt(role: str) -> str:
    def b64(obj: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")
    return f"{b64({'alg': 'HS256'})}.{b64({'role': role, 'exp': 4102444800})}.{'a' * 43}"


def test_jwt_role_decoding() -> None:
    assert bc._jwt_role(_jwt("service_role")) == "service_role"
    assert bc._jwt_role(_jwt("anon")) == "anon"
    assert bc._jwt_role("garbage") == ""


def test_never_click_list() -> None:
    for label in ("Delete account", "Buy now", "Sign out", "Subscribe", "Pay $20",
                  "Checkout", "Send message", "Copy link", "Deploy", "Cancel plan"):
        assert bc.SKIP_CLICK_TEXT.search(label), label
    for label in ("Learn more", "Show details", "Menu", "Pricing", "Get started"):
        assert not bc.SKIP_CLICK_TEXT.search(label), label


def test_secret_scan_only_flags_service_role_jwts_and_redacts() -> None:
    seen: set = set()
    anon = bc._scan_secrets(f'{{"k":"{_jwt("anon")}"}}', "localStorage", "http://x/", seen)
    assert anon == []
    svc_token = _jwt("service_role")
    found = bc._scan_secrets(f'{{"k":"{svc_token}"}}', "localStorage", "http://x/", seen)
    assert len(found) == 1 and found[0].code == "browser.runtime_service_key"
    assert found[0].severity.value == "critical"
    dumped = json.dumps(found[0].model_dump(), default=str)
    assert svc_token not in dumped and svc_token.split(".")[2] not in dumped


def test_secret_scan_ignores_google_keys_and_placeholders() -> None:
    seen: set = set()
    google = "AIza" + "x" * 35
    assert bc._scan_secrets(google, "rendered DOM", "http://x/", seen) == []
    assert bc._scan_secrets('api_key = "your-api-key-goes-here-1234"', "rendered DOM",
                            "http://x/", seen) == []


# ── gating through the orchestrator (no browser launched) ───────────────────


def _bundle(*caps: Capability, url: str = "https://example.com/") -> SourceBundle:
    return SourceBundle(kind="url", label=url, live_url=url, base_host="example.com",
                        capabilities=set(caps))


def _skips(orch: Orchestrator) -> dict[str, str]:
    return {s.check: s.reason for s in orch.report.skipped_checks}


def test_browser_is_opt_in() -> None:
    orch = Orchestrator(_bundle(Capability.LIVE_URL))
    orch._run_browser()
    skips = _skips(orch)
    assert "opt-in" in skips["browser"] and "--browser" in skips["browser"]
    assert "opt-in" in skips["honesty.dead_click"]


def test_browser_needs_a_live_url() -> None:
    orch = Orchestrator(_bundle(Capability.SOURCE), browser=True)
    orch._run_browser()
    skips = _skips(orch)
    assert "--url" in skips["browser"] and "--url" in skips["honesty.dead_click"]


def test_clicking_refused_on_unowned_remote(monkeypatch) -> None:
    seen: dict = {}

    def fake(url, **kw):
        seen.update(kw)
        return BrowserResult(ran=True, dead_click_ran=False,
                             dead_click_skip=kw["interactive_skip"])

    monkeypatch.setattr(bc, "run_browser_checks", fake)
    orch = Orchestrator(_bundle(Capability.LIVE_URL), browser=True)
    orch._run_browser()
    assert seen["interactive"] is False
    assert "proven you own" in _skips(orch)["honesty.dead_click"]
    assert "browser" not in _skips(orch)        # passive tier still ran


def test_clicking_allowed_for_localhost_and_for_proven_ownership(monkeypatch) -> None:
    flags: list[bool] = []

    def fake(url, **kw):
        flags.append(kw["interactive"])
        return BrowserResult(ran=True, dead_click_ran=kw["interactive"])

    monkeypatch.setattr(bc, "run_browser_checks", fake)
    Orchestrator(_bundle(Capability.LIVE_URL, Capability.RUNTIME,
                         url="http://127.0.0.1:3000/"),
                 browser=True, allow_private=True)._run_browser()
    Orchestrator(_bundle(Capability.LIVE_URL, Capability.OWNERSHIP_VERIFIED),
                 browser=True)._run_browser()
    assert flags == [True, True]


def test_remote_runtime_is_not_a_license_to_click(monkeypatch) -> None:
    flags: list[bool] = []
    monkeypatch.setattr(bc, "run_browser_checks",
                        lambda url, **kw: flags.append(kw["interactive"]) or BrowserResult(ran=True))
    Orchestrator(_bundle(Capability.LIVE_URL, Capability.RUNTIME),
                 browser=True)._run_browser()
    assert flags == [False]


def test_missing_playwright_is_a_recorded_skip_not_a_crash(monkeypatch) -> None:
    monkeypatch.setitem(sys.modules, "playwright", None)
    monkeypatch.setitem(sys.modules, "playwright.sync_api", None)
    result = run_browser_checks("http://127.0.0.1:1/", allow_private=True)
    assert not result.ran and "not installed" in result.skip_reason
    orch = Orchestrator(_bundle(Capability.LIVE_URL), browser=True)
    orch._run_browser()
    assert "not installed" in _skips(orch)["browser"]
    assert "not installed" in _skips(orch)["honesty.dead_click"]


# ── end to end: real Chromium, recording server ─────────────────────────────

SERVICE_JWT = _jwt("service_role")
STRIPE_LIKE = "sk_live_" + "Ab3dE9fGh2JkLm5NpQ8rStUv"

APP_HTML = f"""<!doctype html><html><head><meta charset=utf-8>
<meta name=viewport content="width=device-width, initial-scale=1"><title>Demo</title></head>
<body>
<h1>Acme Dashboard</h1>
<p>Welcome back. Everything here is wired up, honest.</p>
<div style="width:2000px;height:4px;background:#ccc"></div>
<button id=dead>Learn more</button>
<a href="#" id=deadlink>Pricing</a>
<button id=alive onclick="document.getElementById('out').textContent='details shown'">Show details</button>
<button id=writer onclick="fetch('/api/save',{{method:'POST',body:'draft'}})">Save draft</button>
<button id=del onclick="fetch('/hit/delete')">Delete account</button>
<form onsubmit="fetch('/hit/form'); return false"><button>Join</button></form>
<div id=out></div>
<img src="/missing.png" width=20 height=20>
<script>
  localStorage.setItem('sb-session', '{SERVICE_JWT}');
  fetch('/api/config').then(r => r.json()).then(c => {{ window.cfg = c; }});
  fetch('/api/beacon', {{method: 'POST', body: 'x'}}).catch(() => {{}});
  fetch('http://10.255.255.1/internal').catch(() => {{}});
  setTimeout(() => {{ throw new Error('boom from the demo'); }}, 50);
  setTimeout(() => {{
    const p = document.createElement('p');
    p.textContent = 'Coming soon: team analytics';
    document.body.appendChild(p);
  }}, 100);
</script>
</body></html>"""

CLEAN_HTML = """<!doctype html><html><head><meta charset=utf-8>
<meta name=viewport content="width=device-width, initial-scale=1"><title>Clean</title></head>
<body><h1>A small honest page</h1><p>Plain content that renders fine and has nothing to hide.</p>
<button onclick="document.getElementById('o').textContent='ok'">Show more</button>
<div id=o></div></body></html>"""


class Recorder(BaseHTTPRequestHandler):
    log: ClassVar[list[tuple[str, str]]] = []

    def _send(self, body: str, ctype: str = "text/html", status: int = 200) -> None:
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        type(self).log.append(("GET", self.path))
        routes = {
            "/": (APP_HTML, "text/html"),
            "/clean": (CLEAN_HTML, "text/html"),
            "/blank": ("<!doctype html><html><body></body></html>", "text/html"),
            "/api/config": (json.dumps({"payments": STRIPE_LIKE}), "application/json"),
        }
        if self.path in routes:
            body, ctype = routes[self.path]
            return self._send(body, ctype)
        return self._send("not found", "text/plain", 404)

    def _write(self) -> None:
        type(self).log.append((self.command, self.path))
        self._send("{}", "application/json")

    do_POST = do_PUT = do_PATCH = do_DELETE = _write  # noqa: N815

    def log_message(self, *a) -> None:
        pass


@pytest.fixture(scope="module")
def server():
    Recorder.log = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Recorder)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def _have_chromium() -> bool:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return False
    try:
        with sync_playwright() as pw:
            return bc._resolve_executable(pw) != ""
    except Exception:
        return False


needs_browser = pytest.mark.skipif(not _have_chromium(), reason="no Chromium available")


@pytest.fixture(scope="module")
def app_result(server):
    Recorder.log.clear()
    result = run_browser_checks(server + "/", allow_private=True, interactive=True)
    return result, list(Recorder.log)


def _codes(result: BrowserResult) -> set[str]:
    return {f.code for f in result.findings}


def _get(result: BrowserResult, code: str):
    return next(f for f in result.findings if f.code == code)


@needs_browser
def test_e2e_ran_both_tiers(app_result) -> None:
    result, _ = app_result
    assert result.ran, result.skip_reason
    assert result.dead_click_ran


@needs_browser
def test_e2e_never_sends_a_write(app_result) -> None:
    _, log = app_result
    writes = [e for e in log if e[0] != "GET"]
    assert writes == [], f"a write reached the server: {writes}"


@needs_browser
def test_e2e_never_clicks_destructive_or_submit_controls(app_result) -> None:
    _, log = app_result
    paths = [p for _, p in log]
    assert "/hit/delete" not in paths, "clicked 'Delete account'"
    assert "/hit/form" not in paths, "submitted the form"


@needs_browser
def test_e2e_dead_click_finds_dead_controls_only(app_result) -> None:
    result, _ = app_result
    dead = _get(result, "honesty.dead_click")
    labels = " ".join(e.excerpt for e in dead.evidence)
    assert "Learn more" in labels and "Pricing" in labels
    assert "Show details" not in labels          # DOM change = alive
    assert "Save draft" not in labels            # attempted request = alive (and blocked)
    assert "Delete" not in labels and "Join" not in labels   # never clicked
    assert dead.category == "honesty"


@needs_browser
def test_e2e_runtime_service_key_in_storage_is_critical_and_redacted(app_result) -> None:
    result, _ = app_result
    f = _get(result, "browser.runtime_service_key")
    assert f.severity.value == "critical" and "localStorage" in f.title
    blob = json.dumps([x.model_dump() for x in result.findings], default=str)
    assert SERVICE_JWT not in blob and SERVICE_JWT.split(".")[2] not in blob


@needs_browser
def test_e2e_secret_in_xhr_response_found_and_redacted(app_result) -> None:
    result, _ = app_result
    secret = [f for f in result.findings if f.code == "browser.runtime_secret"]
    assert secret and "/api/config" in secret[0].title
    blob = json.dumps([x.model_dump() for x in result.findings], default=str)
    assert STRIPE_LIKE not in blob


@needs_browser
def test_e2e_runtime_signals(app_result) -> None:
    result, _ = app_result
    codes = _codes(result)
    assert "browser.js_errors" in codes
    assert "browser.failed_requests" in codes          # /missing.png 404
    assert "browser.broken_images" in codes
    assert "browser.mobile_overflow" in codes          # 2000px element
    assert "browser.writes_blocked" in codes           # beacon + draft
    assert "browser.internal_reference" in codes       # 10.255.255.1


@needs_browser
def test_e2e_script_injected_placeholder_copy_caught(app_result) -> None:
    result, _ = app_result
    f = _get(result, "honesty.coming_soon_live")
    assert "after JavaScript" in f.detail


@needs_browser
def test_e2e_existing_codes_are_not_duplicated(server) -> None:
    result = run_browser_checks(server + "/", allow_private=True,
                                existing_codes=frozenset({"honesty.coming_soon_live"}))
    assert "honesty.coming_soon_live" not in _codes(result)


@needs_browser
def test_e2e_passive_tier_does_not_click(server) -> None:
    Recorder.log.clear()
    result = run_browser_checks(server + "/", allow_private=True, interactive=False,
                                interactive_skip="not authorised")
    assert result.ran and not result.dead_click_ran
    assert "honesty.dead_click" not in _codes(result)
    paths = [p for _, p in Recorder.log]
    assert "/hit/delete" not in paths and "/hit/form" not in paths
    assert [e for e in Recorder.log if e[0] != "GET"] == []


@needs_browser
def test_e2e_blank_page_flagged(server) -> None:
    result = run_browser_checks(server + "/blank", allow_private=True)
    assert "browser.blank_render" in _codes(result)


@needs_browser
def test_e2e_clean_page_stays_quiet(server) -> None:
    result = run_browser_checks(server + "/clean", allow_private=True, interactive=True)
    assert result.ran and result.dead_click_ran
    noisy = {f.code for f in result.findings if f.severity.value != "info"}
    assert noisy == set(), noisy


@needs_browser
def test_e2e_unreachable_target_is_a_finding_not_a_crash() -> None:
    result = run_browser_checks("http://127.0.0.1:1/", allow_private=True)
    assert result.ran
    assert "browser.load_failed" in _codes(result)


@needs_browser
def test_e2e_remote_target_cannot_reach_localhost(server) -> None:
    """A target declared remote must not be able to pull us inward."""
    result = run_browser_checks(server + "/", allow_private=False)
    assert "browser.load_failed" in _codes(result)
