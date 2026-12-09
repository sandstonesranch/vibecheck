"""Live stdio handshake against vibecheck-mcp.

Verifies: protocol handshake, tool/resource listing, a real passive scan,
SSRF/scheme refusals, and that hosted mode hides local-only tools.
"""
import asyncio
import json
import sys

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

LOCAL_ONLY = {"scan_project", "scan_github", "ownership_challenge", "check_ownership"}
fails: list[str] = []


def check(ok: bool, label: str) -> None:
    print(("  PASS " if ok else "  FAIL ") + label)
    if not ok:
        fails.append(label)


async def session(mode: str):
    args = ["-m", "vibecheck.mcp_server"] + ([] if mode == "local" else ["--hosted", "--http"])
    return StdioServerParameters(command=sys.executable, args=args)


async def main():
    # ── local mode ──
    print("=== LOCAL MODE ===")
    async with stdio_client(await session("local")) as (r, w), ClientSession(r, w) as s:
        init = await s.initialize()
        print("server:", init.server_info.name, init.server_info.version)
        names = {t.name for t in (await s.list_tools()).tools}
        print("tools:", sorted(names))
        check(names >= LOCAL_ONLY, "local mode exposes local-only tools")
        uris = {str(x.uri) for x in (await s.list_resources()).resources}
        check("vibecheck://about" in uris and "vibecheck://checks" in uris,
              "resources advertised")

        data = json.loads((await s.call_tool("list_checks", {})).content[0].text)
        avail = sum(1 for c in data["checks"] if c.get("available_here"))
        print(f"checks: {len(data['checks'])} total, {avail} available here")
        check(avail == len(data["checks"]), "all checks available in local mode")

        ex = json.loads((await s.call_tool(
            "explain_finding", {"code": "security.secret_in_source"})).content[0].text)
        check(ex.get("known") is True and bool(ex.get("how_to_fix")),
              "explain_finding returns real guidance")
        unk = json.loads((await s.call_tool(
            "explain_finding", {"code": "nope.not_a_code"})).content[0].text)
        check(unk.get("known") is False, "unknown code reports known=false, no crash")

        print("-- live passive scan of vibe.devcalls.io --")
        rep = json.loads((await s.call_tool(
            "scan_url", {"url": "https://vibe.devcalls.io"})).content[0].text)
        print(f"   findings={len(rep['findings'])} skipped={len(rep['skipped_checks'])} "
              f"score={rep.get('vibe_score')} band={rep.get('vibe_band')}")
        for f in rep["findings"][:8]:
            print("    -", f.get("severity"), f.get("code"), "|", str(f.get("title"))[:60])
        check(rep.get("target", "").startswith("http"), "scan returned a real report")
        check("counts" in rep and isinstance(rep["skipped_checks"], list),
              "report lists checks that did NOT run")

        print("-- refusals (dangerous targets) --")
        for u in ["http://169.254.169.254/latest/meta-data/", "file:///etc/passwd",
                  "http://10.0.0.5/", "ftp://example.com/", "http://example.com:22/"]:
            res = await s.call_tool("scan_url", {"url": u})
            msg = res.content[0].text if res.content else ""
            check(bool(getattr(res, "is_error", False)), f"refused {u} -> {msg[:60]}")
        res = await s.call_tool("scan_url", {"url": "http://127.0.0.1:9/"})
        check(not getattr(res, "is_error", False) or "Refused" not in
              (res.content[0].text if res.content else ""),
              "localhost permitted on the local server (by design)")

    # ── hosted mode (HTTP only: --hosted requires --http by design) ──
    print("=== HOSTED MODE (streamable HTTP on loopback) ===")
    port = 8799
    proc = await asyncio.create_subprocess_exec(
        sys.executable, "-m", "vibecheck.mcp_server", "--hosted", "--http",
        "--host", "127.0.0.1", "--port", str(port),
        stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
    try:
        import httpx
        for _ in range(60):
            await asyncio.sleep(0.5)
            try:
                h = httpx.get(f"http://127.0.0.1:{port}/healthz", timeout=2.0)
                if h.status_code == 200:
                    print("healthz:", h.json())
                    check(h.json().get("ok") is True, "hosted /healthz responds ok")
                    break
            except Exception:
                continue
        else:
            check(False, "hosted server failed to start")
            raise SystemExit(1)

        from mcp.client.streamable_http import streamable_http_client
        async with streamable_http_client(f"http://127.0.0.1:{port}/mcp") as (r2, w2):
            async with ClientSession(r2, w2) as s2:
                await s2.initialize()
                names = {t.name for t in (await s2.list_tools()).tools}
                print("tools:", sorted(names))
                check(not (LOCAL_ONLY & names),
                      "hosted mode hides file/repo/ownership tools")
                check("scan_url" in names, "hosted mode still offers scan_url")
                for u, why in [("http://127.0.0.1:8080/", "localhost blocked when hosted"),
                               ("http://192.168.1.10/", "private LAN blocked when hosted"),
                               ("file:///etc/passwd", "file:// blocked when hosted")]:
                    res = await s2.call_tool("scan_url", {"url": u})
                    check(bool(getattr(res, "is_error", False)), why)
                for flag in ("attack", "browser", "deep"):
                    res = await s2.call_tool("scan_url",
                                             {"url": "https://vibe.devcalls.io", flag: True})
                    check(bool(getattr(res, "is_error", False)),
                          f"hosted mode refuses {flag}=true")
                d = json.loads((await s2.call_tool("list_checks", {})).content[0].text)
                av = sum(1 for c in d["checks"] if c.get("available_here"))
                print(f"checks: {av}/{len(d['checks'])} available in hosted mode")
                check(0 < av < len(d["checks"]),
                      "hosted mode advertises a reduced check set")
                check(all(c.get("how_to_enable") for c in d["checks"]
                          if not c.get("available_here")),
                      "unavailable checks explain how to enable them")
    finally:
        proc.terminate()
        await proc.wait()

    print()
    if fails:
        print(f"RESULT: {len(fails)} FAILED")
        for f in fails:
            print("  -", f)
        sys.exit(1)
    print("RESULT: all assertions passed")

asyncio.run(main())
