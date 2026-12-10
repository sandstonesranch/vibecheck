"""
MCP server.

The properties that matter most are the *refusals*: a public server must not be
aimable at localhost, other ports, the filesystem, or active testing, and must
not be usable as a scanning proxy against one target. Those are tested as
behaviour through a real in-process MCP client, not by reading the code.
No test touches the live network.
"""

from __future__ import annotations

import json
import re
import socket
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import anyio
import httpx
import pytest
import uvicorn
from mcp import Client

from vibecheck import mcp_server as ms
from vibecheck import service
from vibecheck.fetch import BlockedTarget
from vibecheck.knowledge import KNOWLEDGE, lookup
from vibecheck.models import Confidence, Evidence, Finding, ScanReport, Severity
from vibecheck.orchestrator import CHECK_REQUIREMENTS
from vibecheck.redact import find_secrets

HOSTED_TOOLS = {"scan_url", "list_checks", "explain_finding"}
LOCAL_TOOLS = HOSTED_TOOLS | {"scan_project", "scan_github", "ownership_challenge",
                              "check_ownership"}


def run(coro_fn):
    """Run an async test body without needing an asyncio pytest plugin."""
    return anyio.run(coro_fn)


def _canned(target: str = "https://example.com") -> ms.ScanResult:
    return ms.ScanResult(target=target, kind="url", vibe_score=3, counts={"low": 1},
                         findings=[ms.FindingOut(code="security.missing_referrer_policy",
                                                 title="Missing referrer-policy", severity="low",
                                                 confidence="likely", category="security")])


@pytest.fixture
def fake_scan(monkeypatch):
    calls: list[dict] = []

    def fake(policy, **kw):
        calls.append(kw)
        return _canned(kw.get("url") or "x")

    monkeypatch.setattr(ms, "_scan_sync", fake)
    return calls


async def _call(server, tool, args):
    async with Client(server) as c:
        return await c.call_tool(tool, args)


# ── tool surface per mode ───────────────────────────────────────────────────


def test_hosted_exposes_only_the_safe_tools() -> None:
    async def body():
        async with Client(ms.build_server("hosted")) as c:
            return {t.name for t in (await c.list_tools()).tools}
    assert run(body) == HOSTED_TOOLS


def test_local_exposes_the_full_toolset() -> None:
    async def body():
        async with Client(ms.build_server("local")) as c:
            return {t.name for t in (await c.list_tools()).tools}
    assert run(body) == LOCAL_TOOLS


def test_every_tool_is_annotated_read_only() -> None:
    async def body():
        async with Client(ms.build_server("local")) as c:
            return (await c.list_tools()).tools
    for tool in run(body):
        assert tool.annotations is not None, tool.name
        assert tool.annotations.read_only_hint is True, tool.name
        assert tool.annotations.destructive_hint is False, tool.name


def test_hosted_instructions_tell_the_agent_its_limits() -> None:
    srv = ms.build_server("hosted")
    assert "PASSIVE" in ms.INSTRUCTIONS_HOSTED and "vibecheck-mcp" in ms.INSTRUCTIONS_HOSTED
    assert srv is not None


# ── hosted refusals ─────────────────────────────────────────────────────────


@pytest.mark.parametrize("url", [
    "http://localhost:3000",
    "http://127.0.0.1",
    "http://127.0.0.1:8000/admin",
    "https://app.localhost",
    "https://example.com:8443",
    "https://example.com:22",
    "https://user:pass@example.com",
    "file:///etc/passwd",
    "ftp://example.com",
    "https://example.com/" + "a" * 3000,
])
def test_hosted_refuses_dangerous_targets_before_any_scan_starts(url, fake_scan) -> None:
    """Policy refusals: no budget spent, no scan thread, no network."""
    result = run(lambda: _call(ms.build_server("hosted"), "scan_url", {"url": url}))
    assert result.is_error, url
    assert fake_scan == [], f"scan was started for {url}"


@pytest.mark.parametrize("url", [
    "http://10.0.0.5",
    "http://192.168.1.1",
    "http://169.254.169.254/latest/meta-data",
    "http://[::1]/",
    "http://0x7f.0.0.1/",
])
def test_hosted_ssrf_guard_refuses_internal_addresses(url) -> None:
    """Real scan path (not stubbed): the scanner's SSRF layer refuses before any request.
    IP literals need no DNS, so this stays offline."""
    result = run(lambda: _call(ms.build_server("hosted"), "scan_url", {"url": url}))
    assert result.is_error, url
    assert "Refused" in result.content[0].text or "internal" in result.content[0].text.lower() \
        or "resolve" in result.content[0].text.lower(), result.content[0].text


@pytest.mark.parametrize("flag", ["browser", "attack", "deep"])
def test_hosted_refuses_active_and_heavy_options(flag, fake_scan) -> None:
    result = run(lambda: _call(ms.build_server("hosted"), "scan_url",
                               {"url": "https://example.com", flag: True}))
    assert result.is_error
    assert "not available on the public server" in result.content[0].text
    assert fake_scan == []


def test_hosted_policy_forbids_everything_that_touches_the_machine() -> None:
    p = service.HOSTED
    assert not (p.allow_path or p.allow_archives or p.allow_github or p.allow_localhost
                or p.allow_attack or p.allow_browser or p.allow_deep)
    assert p.web_ports_only
    prepared = SimpleNamespace(bundle=None, localhost_target=False)
    for kw in ({"attack": True}, {"browser": True}, {"deep": True}):
        with pytest.raises(Exception, match="not available on the hosted server"):
            service.run(prepared, policy=p, **kw)
    with pytest.raises(Exception, match="not available on the hosted server"):
        service.prepare(path="/etc", policy=p)
    with pytest.raises(Exception, match="not available on the hosted server"):
        service.prepare(github="a/b", policy=p)


def test_hosted_does_not_probe_the_target_for_ownership(monkeypatch) -> None:
    """No active tests exist there, so touching /.well-known on third parties is pointless."""
    def boom(url):
        raise AssertionError("verify_ownership must not run on the hosted policy")
    monkeypatch.setattr(service, "verify_ownership", boom)
    monkeypatch.setattr(service.adapters, "from_url",
                        lambda *a, **k: SimpleNamespace(capabilities=set(), kind="url"))
    service.prepare(url="https://example.com", policy=service.HOSTED)


# ── hosted limits ───────────────────────────────────────────────────────────


class Clock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


def test_per_client_limit_and_window_expiry() -> None:
    clk = Clock()
    lim = ms.Limits(per_ip_per_hour=3, per_host_per_hour=99, clock=clk)
    for i in range(3):
        lim.admit("1.1.1.1", f"h{i}.com")
    with pytest.raises(ms.ToolError, match="Rate limit"):
        lim.admit("1.1.1.1", "h9.com")
    lim.admit("2.2.2.2", "h9.com")                 # another client is unaffected
    clk.t += 3601                                  # window passes
    lim.admit("1.1.1.1", "h9.com")


def test_per_target_limit_stops_use_as_a_pressure_tool() -> None:
    lim = ms.Limits(per_ip_per_hour=99, per_host_per_hour=2, clock=Clock())
    lim.admit("1.1.1.1", "victim.com")
    lim.admit("2.2.2.2", "victim.com")
    with pytest.raises(ms.ToolError, match=r"victim\.com"):
        lim.admit("3.3.3.3", "victim.com")         # many clients, one target: still capped


def test_global_cap_is_the_backstop_against_spoofed_identities() -> None:
    lim = ms.Limits(per_ip_per_hour=99, per_host_per_hour=99, global_per_hour=3, clock=Clock())
    for i in range(3):
        lim.admit(f"10.0.0.{i}", f"h{i}.com")      # every request claims a new client
    with pytest.raises(ms.ToolError, match="capacity"):
        lim.admit("10.0.0.99", "other.com")


def test_cache_ttl_and_lru() -> None:
    clk = Clock()
    lim = ms.Limits(cache_ttl=100, cache_max=2, clock=clk)
    lim.cache_put("a", _canned("a"))
    clk.t += 40
    hit = lim.cache_get("a")
    assert hit and hit.cached and hit.cache_age_seconds == 40
    clk.t += 70
    assert lim.cache_get("a") is None              # expired
    lim.cache_put("a", _canned("a"))
    lim.cache_put("b", _canned("b"))
    lim.cache_put("c", _canned("c"))
    assert lim.cache_get("a") is None and lim.cache_get("c") is not None


def test_repeat_scan_is_served_from_cache_without_spending_budget(fake_scan) -> None:
    server = ms.build_server("hosted", limits=ms.Limits(per_ip_per_hour=2))

    async def body():
        async with Client(server) as c:
            first = await c.call_tool("scan_url", {"url": "https://example.com"})
            second = await c.call_tool("scan_url", {"url": "https://EXAMPLE.com/"})
            third = await c.call_tool("scan_url", {"url": "https://example.com"})
            return first, second, third
    first, second, third = run(body)
    assert not first.structured_content["cached"]
    assert second.structured_content["cached"] and third.structured_content["cached"]
    assert len(fake_scan) == 1


def test_hosted_rate_limit_through_the_protocol(fake_scan) -> None:
    server = ms.build_server("hosted", limits=ms.Limits(per_ip_per_hour=3))

    async def body():
        async with Client(server) as c:
            return [await c.call_tool("scan_url", {"url": f"https://site{i}.com"})
                    for i in range(5)]
    results = run(body)
    assert [r.is_error for r in results] == [False, False, False, True, True]
    assert "Rate limit" in results[3].content[0].text
    assert len(fake_scan) == 3


def test_scan_timeout_returns_instead_of_hanging(monkeypatch) -> None:
    monkeypatch.setattr(ms, "SCAN_TIMEOUT_HOSTED", 0.3)
    monkeypatch.setattr(ms, "_scan_sync", lambda policy, **kw: time.sleep(3) or _canned())
    started = time.monotonic()
    result = run(lambda: _call(ms.build_server("hosted"), "scan_url",
                               {"url": "https://slow.example.com"}))
    assert result.is_error and "did not finish" in result.content[0].text
    assert time.monotonic() - started < 2.5


def test_client_ip_extraction() -> None:
    def ctx(**h):
        return SimpleNamespace(headers=h)
    assert ms.client_ip(ctx(**{"CF-Connecting-IP": "203.0.113.9"})) == "203.0.113.9"
    assert ms.client_ip(ctx(**{"X-Forwarded-For": "198.51.100.7, 10.0.0.1"})) == "198.51.100.7"
    assert ms.client_ip(ctx(**{"X-Real-IP": "not-an-ip"})) == "unknown"   # garbage never keys state
    assert ms.client_ip(ctx()) == "unknown"
    assert ms.client_ip(None) == "local"
    assert ms.client_ip(SimpleNamespace(headers=None)) == "local"


# ── output safety ───────────────────────────────────────────────────────────


def test_build_result_redacts_again_and_caps_size() -> None:
    raw = "sk_live_" + "Zq8wE3rTy6uI1oPa5sDf9gHj"
    report = ScanReport(target="t", kind="path")
    report.findings.append(Finding(
        code="security.secret_in_source", title=f"Stripe key {raw}", detail=f"found {raw}",
        severity=Severity.CRITICAL, confidence=Confidence.FIRM, category="security",
        evidence=[Evidence(source="a.ts", excerpt=f'key = "{raw}"')]))
    for i in range(ms.MAX_FINDINGS + 25):
        report.findings.append(Finding(code=f"x.{i}", title="n", severity=Severity.INFO))
    dumped = ms.build_result(report).model_dump_json()
    assert raw not in dumped
    assert ms.build_result(report).findings_omitted == 26
    assert len(ms.build_result(report).findings) == ms.MAX_FINDINGS


# ── local tools ─────────────────────────────────────────────────────────────


def test_scan_project_finds_the_planted_problems_and_leaks_nothing(vibed_app: Path) -> None:
    result = run(lambda: _call(ms.build_server("local"), "scan_project", {"path": str(vibed_app)}))
    assert not result.is_error, result.content
    data = result.structured_content
    assert data["counts"]["critical"] == 3
    codes = {f["code"] for f in data["findings"]}
    assert {"security.secret_in_source", "security.supabase_table_without_rls"} <= codes
    text = json.dumps(data)
    live = [h for h in find_secrets(text) if not h.likely_placeholder]
    assert live == [], "a usable credential reached the MCP response"
    # skipped checks are reported, never silently dropped
    assert any(s["check"] == "redteam" for s in data["skipped_checks"])


def test_scan_project_validates_the_path() -> None:
    result = run(lambda: _call(ms.build_server("local"), "scan_project",
                               {"path": "/definitely/not/here"}))
    assert result.is_error and "not a directory" in result.content[0].text


def test_attack_without_ownership_is_skipped_not_run(vibed_app: Path) -> None:
    result = run(lambda: _call(ms.build_server("local"), "scan_project",
                               {"path": str(vibed_app), "attack": True}))
    data = result.structured_content
    skip = next(s for s in data["skipped_checks"] if s["check"] == "redteam")
    assert "ownership" in skip["reason"].lower() or "live" in skip["reason"].lower()
    assert not any(f["category"] == "redteam" for f in data["findings"])


def test_ownership_tools(monkeypatch) -> None:
    server = ms.build_server("local")
    ch = run(lambda: _call(server, "ownership_challenge", {"url": "https://example.com"}))
    data = ch.structured_content
    assert data["dns_name"] == "_vibecheck.example.com" and data["token"].startswith("vibecheck-verify=")
    monkeypatch.setattr(ms, "verify_ownership", lambda url: (False, "", "no record found"))
    chk = run(lambda: _call(server, "check_ownership", {"url": "https://example.com"}))
    assert chk.structured_content["verified"] is False


def test_local_server_cleans_up_github_temp_dirs(tmp_path: Path) -> None:
    from vibecheck.models import SourceBundle
    tmp = tmp_path / "vibecheck-gh-abc"
    (tmp / "src" / "repo").mkdir(parents=True)
    bundle = SourceBundle(kind="github", label="a/b", root=str(tmp / "src" / "repo"))
    service.cleanup(bundle)
    assert not tmp.exists()
    other = tmp_path / "keep-me"
    other.mkdir()
    service.cleanup(SourceBundle(kind="path", label="p", root=str(other)))
    assert other.exists()                      # only our own temp dirs are ever removed


# ── knowledge + catalogue ───────────────────────────────────────────────────


def test_every_code_the_checks_emit_has_an_explanation() -> None:
    src = Path(ms.__file__).parent
    codes: set[str] = set()
    for f in src.rglob("*.py"):
        if f.name in ("knowledge.py", "mcp_server.py"):
            continue
        codes |= set(re.findall(r'code="([a-z_][a-z0-9_.]*\.[a-z0-9_.]+)"', f.read_text()))
    missing = sorted(c for c in codes if lookup(c) is None)
    assert missing == [], f"codes with no explain_finding entry: {missing}"


def test_dynamic_code_families_resolve() -> None:
    for h in ("content_security_policy", "strict_transport_security", "x_frame_options",
              "x_content_type_options", "referrer_policy"):
        assert lookup(f"security.missing_{h}") is not None
    assert lookup("builder.lovable") is not None
    assert lookup("nope.nothing") is None


def test_knowledge_entries_are_complete() -> None:
    for code, e in KNOWLEDGE.items():
        assert e.meaning and e.why and e.fix, code


def test_explain_finding_tool_handles_unknown_codes() -> None:
    r = run(lambda: _call(ms.build_server("hosted"), "explain_finding", {"code": "made.up"}))
    assert not r.is_error and r.structured_content["known"] is False


def test_explain_finding_resolves_every_advertised_check_id() -> None:
    """list_checks ids are a separate namespace from finding codes; both must explain."""
    server = ms.build_server("local")
    listed = run(lambda: _call(server, "list_checks", {}))
    ids = [c["id"] for c in listed.structured_content["checks"]]
    assert ids, "list_checks returned no checks"
    for cid in ids:
        r = run(lambda c=cid: _call(server, "explain_finding", {"code": c}))
        body = r.structured_content
        assert not r.is_error, cid
        assert body["known"] is True, f"check id {cid} unknown to explain_finding"
        assert body["meaning"], cid
        if body["kind"] == "check":
            for emitted in body["emits_finding_codes"]:
                assert lookup(emitted) is not None, f"{cid} -> {emitted}"


def test_explain_finding_suggests_near_matches() -> None:
    r = run(lambda: _call(ms.build_server("hosted"), "explain_finding",
                          {"code": "security.secret"}))
    assert "security.secret_in_source" in r.structured_content["did_you_mean"]


def test_catalogue_covers_every_check_and_marks_hosted_availability() -> None:
    assert set(CHECK_REQUIREMENTS) <= set(ms.CHECK_CATALOG)
    hosted = {c.id: c for c in ms.checks_for("hosted").checks}
    assert hosted["security.headers"].available_here
    for cid in ("redteam", "browser", "honesty.static", "security.secrets", "honesty.dead_click"):
        assert not hosted[cid].available_here and hosted[cid].how_to_enable
    assert all(c.available_here for c in ms.checks_for("local").checks)


def test_resources_and_prompt() -> None:
    async def body():
        async with Client(ms.build_server("hosted")) as c:
            about = await c.read_resource("vibecheck://about")
            checks = await c.read_resource("vibecheck://checks")
            prompt = await c.get_prompt("harden_my_app", {"target": "https://example.com"})
            return about, checks, prompt
    about, checks, prompt = run(body)
    assert "hosted" in about.contents[0].text.lower()
    assert json.loads(checks.contents[0].text)["server_mode"] == "hosted"
    body_text = prompt.messages[0].content.text
    assert "scan_url" in body_text and "skipped_checks" in body_text and "ROTATE" in body_text


# ── entry point guards ──────────────────────────────────────────────────────


def test_cli_guards() -> None:
    with pytest.raises(SystemExit) as e:
        ms.main(["--hosted"])
    assert e.value.code == 2
    with pytest.raises(SystemExit) as e:
        ms.main(["--http", "--host", "0.0.0.0"])
    assert e.value.code == 2, "the full-power server must never bind a public interface"


# ── real HTTP, the way a hosted client connects ─────────────────────────────


@pytest.fixture
def http_server(fake_scan):
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    app = ms.build_http_app(ms.build_server("hosted"), host="127.0.0.1",
                            allowed_hosts=["vibe.devcalls.io"])
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True
    thread.join(timeout=5)


def test_http_end_to_end(http_server) -> None:
    async def body():
        async with Client(f"{http_server}/mcp") as c:
            tools = {t.name for t in (await c.list_tools()).tools}
            r = await c.call_tool("scan_url", {"url": "https://example.com"})
            return tools, r
    tools, r = run(body)
    assert tools == HOSTED_TOOLS
    assert not r.is_error and r.structured_content["target"] == "https://example.com"


def test_http_health_and_dns_rebinding_protection(http_server) -> None:
    assert httpx.get(f"{http_server}/healthz").json()["ok"] is True
    # A page on another origin steering a victim's browser at this server: refused.
    bad = httpx.post(f"{http_server}/mcp", headers={"Host": "evil.example",
                                                   "Content-Type": "application/json",
                                                   "Accept": "application/json, text/event-stream"},
                     json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert bad.status_code in (400, 403, 421), bad.status_code
    bad_origin = httpx.post(f"{http_server}/mcp", headers={"Origin": "https://evil.example",
                                                          "Content-Type": "application/json",
                                                          "Accept": "application/json, text/event-stream"},
                            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert bad_origin.status_code in (400, 403), bad_origin.status_code


# ── remote port policy and URL credentials (local server hardening) ─────────


@pytest.mark.parametrize("url", [
    "http://example.com:22/",       # ssh
    "http://example.com:3306/",     # mysql
    "http://example.com:6379/",     # redis
    "https://example.com:5432/",    # postgres
    "http://example.com:25/",       # smtp
])
def test_local_server_refuses_odd_ports_on_remote_hosts(url) -> None:
    """The local server is still a web scanner, not a port prober for other people."""
    with pytest.raises(BlockedTarget, match="port scanning"):
        service.precheck_url(url, service.LOCAL)


@pytest.mark.parametrize("url", [
    "http://localhost:22/", "http://127.0.0.1:6379/", "http://localhost:3306/",
    "http://dev.localhost:5432/",
])
def test_localhost_may_be_scanned_on_any_port(url) -> None:
    """Dev servers bind wherever they like, and it is the user's own machine."""
    service.precheck_url(url, service.LOCAL)


@pytest.mark.parametrize("url", [
    "https://example.com", "http://example.com:80/", "https://example.com:443/",
    "http://example.com:3000/", "http://example.com:8080/", "http://example.com:8443/",
    "http://example.com:5173/",
])
def test_local_server_allows_web_and_common_dev_ports(url) -> None:
    service.precheck_url(url, service.LOCAL)


@pytest.mark.parametrize("policy_name", ["local", "hosted"])
def test_embedded_credentials_refused_in_every_policy(policy_name) -> None:
    """Credentials in a URL would be copied into reports, logs and evidence."""
    policy = service.LOCAL if policy_name == "local" else service.HOSTED
    with pytest.raises(BlockedTarget, match="embedded credentials"):
        service.precheck_url("https://user:secret@example.com/", policy)


def test_credentials_never_reach_a_scan_through_the_mcp_tool(fake_scan) -> None:
    result = run(lambda: _call(ms.build_server("local"), "scan_url",
                               {"url": "https://user:pw@example.com/"}))
    assert result.is_error
    assert "embedded credentials" in result.content[0].text
    assert "pw" not in result.content[0].text
    assert fake_scan == []


def test_remote_port_refusal_surfaces_through_the_mcp_tool(fake_scan) -> None:
    result = run(lambda: _call(ms.build_server("local"), "scan_url",
                               {"url": "http://example.com:22/"}))
    assert result.is_error
    assert "port scanning" in result.content[0].text
    assert fake_scan == []


def test_authenticated_clients_get_higher_per_ip_cap() -> None:
    lim = ms.Limits(per_ip_per_hour=2, per_ip_auth_per_hour=4,
                    per_host_per_hour=99, clock=Clock())
    for host in ("a.com", "b.com", "c.com", "d.com"):
        lim.admit("1.1.1.1", host, authenticated=True)
    with pytest.raises(ms.ToolError, match="Rate limit"):
        lim.admit("1.1.1.1", "e.com", authenticated=True)
    # anonymous callers from the same IP keep the lower cap
    lim2 = ms.Limits(per_ip_per_hour=2, per_ip_auth_per_hour=4,
                     per_host_per_hour=99, clock=Clock())
    lim2.admit("1.1.1.1", "a.com")
    lim2.admit("1.1.1.1", "b.com")
    with pytest.raises(ms.ToolError, match="Rate limit"):
        lim2.admit("1.1.1.1", "c.com")


def test_sso_cookie_auth_detection() -> None:
    assert ms._has_devcalls_auth({"cookie": "other=1; devcalls_sso=abc123"}) is True
    assert ms._has_devcalls_auth({"cookie": "other=1"}) is False
    assert ms._has_devcalls_auth({}) is False
    assert ms._sso_cookie_value({"Cookie": "a=1; devcalls_sso=xyz; b=2"}) == "xyz"


def test_sso_cookie_quota_paths(monkeypatch) -> None:
    captured = {}

    class FakeResp:
        def __init__(self, status_code):
            self.status_code = status_code

    class FakeClient:
        status = 200

        def __init__(self, *a, **k):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def post(self, url, json=None, headers=None):
            captured["url"] = url
            captured["json"] = json
            captured["headers"] = headers
            return FakeResp(self.status)

    monkeypatch.setattr(ms.httpx, "AsyncClient", FakeClient)
    headers = {"cookie": "devcalls_sso=testcookie"}
    FakeClient.status = 200
    run(lambda: ms.consume_devcalls_quota(headers))
    assert captured["url"].endswith("/api/v1/auth/sso-consume")
    assert "devcalls_sso=testcookie" in captured["headers"]["Cookie"]

    FakeClient.status = 401
    run(lambda: ms.consume_devcalls_quota(headers))  # stale cookie: anonymous fallback

    FakeClient.status = 403
    run(lambda: ms.consume_devcalls_quota(headers))  # not entitled: anonymous fallback (free first scan)

    FakeClient.status = 404
    run(lambda: ms.consume_devcalls_quota(headers))  # no product/access record: anonymous fallback

    FakeClient.status = 429
    with pytest.raises(ms.ToolError, match="allowance is used up"):
        run(lambda: ms.consume_devcalls_quota(headers))


def test_limits_status_counters() -> None:
    lim = ms.Limits(per_ip_per_hour=1, per_host_per_hour=99, clock=Clock())
    lim.admit("1.1.1.1", "a.com")
    with pytest.raises(ms.ToolError, match="Rate limit"):
        lim.admit("1.1.1.1", "b.com")
    assert lim.total_admitted == 1
    assert lim.total_denied == 1
    assert lim.cache_get("https://nope.example/") is None
    assert lim.cache_misses == 1
    assert lim.cache_hits == 0
