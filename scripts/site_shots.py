"""Render site/index.html in Chromium and report typography problems.

Serves site/ on loopback, loads the page at desktop and phone widths, and
checks the things a font swap actually breaks: horizontal overflow, the
monospace alignment of the sample-report blocks, and whether the web fonts
loaded at all. Writes screenshots to /tmp/vibecheck-shots/.
"""
import functools
import http.server
import os
import pathlib
import shutil
import socketserver
import sys
import tempfile
import threading

from playwright.sync_api import sync_playwright

SITE = pathlib.Path(__file__).resolve().parent.parent / "site"
OUT = pathlib.Path(tempfile.gettempdir()) / "vibecheck-shots"
WIDTHS = [("desktop", 1280, 900), ("phone", 390, 844)]
fails: list[str] = []


def check(ok: bool, label: str) -> None:
    print(("  PASS " if ok else "  FAIL ") + label)
    if not ok:
        fails.append(label)


def serve() -> int:
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(SITE))
    httpd = socketserver.TCPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd.server_address[1]


def main() -> int:
    OUT.mkdir(exist_ok=True)
    port = serve()
    url = f"http://127.0.0.1:{port}/index.html"
    with sync_playwright() as p:
        # Same resolution as checks/browser.py: the bundled Playwright revision is
        # not downloaded on this arm64 box, so fall back to the system Chromium.
        exe = os.environ.get("VIBECHECK_CHROMIUM") or shutil.which("chromium") or None
        browser = p.chromium.launch(executable_path=exe)
        for name, w, h in WIDTHS:
            page = browser.new_page(viewport={"width": w, "height": h})
            missing: list[str] = []
            page.on("requestfailed", lambda r, m=missing: m.append(r.url))
            page.on("response",
                    lambda r, m=missing: m.append(r.url) if r.status >= 400 else None)
            page.goto(url, wait_until="load")
            page.evaluate("document.fonts.ready")
            page.wait_for_timeout(600)
            print(f"-- {name} {w}x{h}")
            check(not missing, f"{name}: every asset loaded ({len(missing)} failures)")
            if missing:
                for m in missing[:8]:
                    print("     missing:", m)

            loaded = page.evaluate(
                "[...document.fonts].filter(f=>f.status==='loaded').map(f=>f.family)")
            check("VT323" in loaded, f"{name}: VT323 loaded")
            check("Press Start 2P" in loaded, f"{name}: Press Start 2P loaded")

            used = page.evaluate(
                "getComputedStyle(document.querySelector('.lede')).fontFamily")
            check("VT323" in used, f"{name}: body prose uses VT323 ({used.split(',')[0]})")
            h1f = page.evaluate("getComputedStyle(document.querySelector('h1')).fontFamily")
            check("Press Start 2P" in h1f, f"{name}: h1 uses Press Start 2P")
            termf = page.evaluate(
                "getComputedStyle(document.querySelector('.term pre')).fontFamily")
            check("VT323" not in termf and "Press Start" not in termf,
                  f"{name}: sample report stayed on the monospace stack")

            # The ASCII frame only lines up if every row renders the same width.
            widths = page.evaluate("""() => {
              const pre = document.querySelector('.term pre');
              const lines = pre.textContent.split('\\n').filter(l => l.includes('\\u2502'));
              const probe = document.createElement('span');
              probe.style.cssText = 'position:absolute;visibility:hidden;white-space:pre';
              probe.style.font = getComputedStyle(pre).font;
              document.body.appendChild(probe);
              const out = lines.map(l => { probe.textContent = l;
                return Math.round(probe.getBoundingClientRect().width); });
              probe.remove(); return out; }""")
            check(len(set(widths)) == 1,
                  f"{name}: framed report rows are equal width ({sorted(set(widths))})")

            overflow = page.evaluate("""() => {
              const bad = [];
              for (const el of document.querySelectorAll('body *')) {
                if (el.closest('pre') || el.tagName === 'PRE') continue;
                const s = getComputedStyle(el);
                if (s.overflowX !== 'visible' || s.display === 'none') continue;
                if (el.scrollWidth > el.clientWidth + 2 && el.clientWidth > 0)
                  bad.push(el.tagName + '.' + el.className + ' ' + el.scrollWidth +
                           '>' + el.clientWidth);
              } return bad; }""")
            check(not overflow, f"{name}: no element overflows its box")
            for o in overflow[:8]:
                print("     overflow:", o)

            doc = page.evaluate(
                "document.documentElement.scrollWidth - document.documentElement.clientWidth")
            check(doc <= 1, f"{name}: no sideways page scroll ({doc}px)")

            shot = OUT / f"{name}.png"
            page.screenshot(path=str(shot), full_page=True)
            print("     shot:", shot)
            page.close()
        browser.close()
    print("\nRESULT:", "all checks passed" if not fails else f"{len(fails)} FAILED")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
