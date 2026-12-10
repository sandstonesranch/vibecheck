"""
Honesty checks: does the thing do what it appears to do?

This is the gap between a demo and a product. Generated apps are very good at
rendering a complete-looking interface over functions that return mock data or
nothing at all. These checks look for the seams:

  * work markers -- TODO, FIXME, "not implemented"
  * handlers that exist but do nothing
  * hardcoded mock data where an API call belongs
  * links and buttons that cannot go anywhere (``href="#"``, no onClick)

Nothing here is a defect on its own; a TODO in a side module is fine. The
finding is about *density and placement* -- stubs on the paths a user is
invited to click.
"""

from __future__ import annotations

import re
from pathlib import Path

from ..inputs.adapters import iter_source_files, read_text
from ..models import Confidence, Evidence, Finding, Severity, SourceBundle
from ..redact import safe_excerpt

CODE_SUFFIXES = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".svelte",
                 ".vue", ".astro", ".py", ".go", ".rb", ".php"}
MARKUP_SUFFIXES = {".html", ".htm", ".jsx", ".tsx", ".svelte", ".vue", ".astro"}

WORK_MARKER = re.compile(
    r"(?://|#|/\*|<!--)\s*(TODO|FIXME|HACK|XXX|STUB)\b[:\s]*(.{0,110})", re.I)

NOT_IMPLEMENTED = re.compile(
    r"(?:"
    r"throw\s+new\s+Error\(\s*['\"](?:not\s+implemented|unimplemented|todo)"
    r"|raise\s+NotImplementedError"
    r"|console\.(?:log|warn)\(\s*['\"](?:TODO|not implemented|coming soon)"
    r"|alert\(\s*['\"](?:coming soon|not implemented|todo)"
    r")", re.I)

MOCK_DATA = re.compile(
    r"\b(?:const|let|var)\s+(mock[A-Z]\w*|dummy[A-Z]\w*|fake[A-Z]\w*|sample[A-Z]\w*|"
    r"placeholder[A-Z]\w*|testData|MOCK_[A-Z_]+)\s*[:=]")

# An arrow/function body containing only whitespace, a comment, or a bare return.
EMPTY_HANDLER = re.compile(
    r"(?:on[A-Z]\w+|handle[A-Z]\w+)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>\s*\{\s*"
    r"(?://[^\n]*\s*|/\*.*?\*/\s*)?(?:return;?\s*)?\}", re.S)

DEAD_LINK = re.compile(r"""<a\b[^>]*\bhref\s*=\s*["'](#|javascript:void\(0\);?|)["'][^>]*>""", re.I)
BUTTON_NO_HANDLER = re.compile(
    r"<button\b(?![^>]*\b(?:onClick|on:click|@click|v-on:click|type\s*=\s*[\"']submit[\"'])) [^>]*>",
    re.I | re.X)

COMING_SOON = re.compile(
    r"\b(coming soon|under construction|work in progress|not yet available|"
    r"feature coming|stay tuned)\b", re.I)


def _rel(path: Path, root: Path) -> str:
    try:
        return str(path.relative_to(root))
    except ValueError:
        return str(path)


def scan_source(bundle: SourceBundle) -> list[Finding]:
    """Static stub detection across the source tree."""
    if not bundle.root:
        return []
    root = Path(bundle.root)

    markers: list[Evidence] = []
    unimplemented: list[Evidence] = []
    mocks: list[Evidence] = []
    empty: list[Evidence] = []
    dead_links: list[Evidence] = []
    coming_soon: list[Evidence] = []
    files_scanned = 0

    for path in iter_source_files(root, limit=4000):
        suffix = path.suffix.lower()
        if suffix not in CODE_SUFFIXES and suffix not in MARKUP_SUFFIXES:
            continue
        text = read_text(path)
        if not text:
            continue
        files_scanned += 1
        rel = _rel(path, root)

        for match in WORK_MARKER.finditer(text):
            if len(markers) >= 40:
                break
            line = text.count("\n", 0, match.start()) + 1
            markers.append(Evidence(source=rel, line=line,
                                    excerpt=safe_excerpt(match.group(0))))

        for match in NOT_IMPLEMENTED.finditer(text):
            if len(unimplemented) >= 20:
                break
            line = text.count("\n", 0, match.start()) + 1
            unimplemented.append(Evidence(source=rel, line=line,
                                          excerpt=safe_excerpt(match.group(0))))

        for match in MOCK_DATA.finditer(text):
            if len(mocks) >= 20:
                break
            line = text.count("\n", 0, match.start()) + 1
            mocks.append(Evidence(source=rel, line=line,
                                  excerpt=safe_excerpt(match.group(0))))

        for match in EMPTY_HANDLER.finditer(text):
            if len(empty) >= 20:
                break
            line = text.count("\n", 0, match.start()) + 1
            empty.append(Evidence(source=rel, line=line,
                                  excerpt=safe_excerpt(match.group(0))))

        if suffix in MARKUP_SUFFIXES:
            for match in DEAD_LINK.finditer(text):
                if len(dead_links) >= 25:
                    break
                line = text.count("\n", 0, match.start()) + 1
                dead_links.append(Evidence(source=rel, line=line,
                                           excerpt=safe_excerpt(match.group(0))))

        for match in COMING_SOON.finditer(text):
            if len(coming_soon) >= 15:
                break
            line = text.count("\n", 0, match.start()) + 1
            coming_soon.append(Evidence(source=rel, line=line,
                                        excerpt=safe_excerpt(match.group(0))))

    findings: list[Finding] = []

    if unimplemented:
        findings.append(Finding(
            code="honesty.not_implemented",
            title=f"{len(unimplemented)} explicitly unimplemented code path(s)",
            detail=("Code that throws or logs 'not implemented'. If any of these sit "
                    "behind a visible control, the interface promises something the "
                    "app cannot do."),
            severity=Severity.LOW,
            category="honesty", confidence=Confidence.FIRM,
            evidence=unimplemented[:8],
            remediation="Either implement these or remove the UI that reaches them.",
        ))

    if mocks:
        findings.append(Finding(
            code="honesty.mock_data",
            title=f"{len(mocks)} hardcoded mock dataset(s) in application code",
            detail=("Variables named mock/dummy/fake/sample holding inline data. In a "
                    "shipped app this usually means a screen renders fixtures rather "
                    "than anything real."),
            severity=Severity.LOW,
            category="honesty", evidence=mocks[:8],
            remediation="Replace with real data access, or gate behind an explicit demo mode.",
        ))

    if empty:
        findings.append(Finding(
            code="honesty.empty_handlers",
            title=f"{len(empty)} event handler(s) with an empty body",
            detail="Named onX/handleX functions that do nothing. The control looks live and is not.",
            severity=Severity.LOW,
            category="honesty", evidence=empty[:8],
            remediation="Wire each of these handlers up to do something real, or remove the button/link until it works. Search your code for the function names in the evidence to find them.",
                
        ))

    if dead_links:
        findings.append(Finding(
            code="honesty.dead_links",
            title=f"{len(dead_links)} link(s) that go nowhere",
            detail="Anchors with href=\"#\" or javascript:void(0) and no handler.",
            severity=Severity.LOW,
            category="honesty", evidence=dead_links[:8],
            remediation="Point them at a real route or render them as plain text.",
        ))

    if coming_soon:
        findings.append(Finding(
            code="honesty.coming_soon",
            title=f"{len(coming_soon)} 'coming soon' style placeholder(s)",
            detail="Visible copy admitting a feature does not exist yet.",
            severity=Severity.LOW,
            category="honesty", confidence=Confidence.FIRM,
            evidence=coming_soon[:6],
            remediation="Replace the placeholder with the real feature, a working waitlist or notify-me form, or honest status wording like 'in private beta'. Remove placeholder copy from production until it is ready.",
                
        ))

    if markers:
        density = len(markers) / max(files_scanned, 1)
        findings.append(Finding(
            code="honesty.work_markers",
            title=f"{len(markers)} TODO/FIXME marker(s) across {files_scanned} files",
            detail=(f"About {density:.2f} per file. Normal in active development; "
                    "worth reading if they cluster on user-facing paths."),
            category="honesty",
            confidence=Confidence.FIRM if density > 0.3 else Confidence.TENTATIVE,
            evidence=markers[:8],
            remediation="Work through these TODO/FIXME items before launch, or move them into your issue tracker and delete the markers from shipped code so the codebase stays honest about what is finished.",
                
        ))

    return findings


# Script, style and code blocks are not user-facing copy. A page that
# *documents* stub detection would otherwise flag its own examples -- which is
# exactly how this was found, scanning VibeCheck's own landing page.
NON_COPY_BLOCK = re.compile(
    r"<(script|style|pre|code|textarea)\b[^>]*>.*?</\1>", re.I | re.S)


def visible_text(html: str) -> str:
    """HTML with code samples and scripts removed, for copy-level checks."""
    return NON_COPY_BLOCK.sub(" ", html)


def scan_html(html: str, url: str) -> list[Finding]:
    """Stub detection against rendered HTML from a live URL."""
    findings: list[Finding] = []
    copy = visible_text(html)

    dead = [m.group(0) for m in DEAD_LINK.finditer(html)][:25]
    if len(dead) >= 3:
        findings.append(Finding(
            code="honesty.dead_links_live",
            title=f"{len(dead)} link(s) on the live page go nowhere",
            detail="Anchors with href=\"#\" that a visitor can click to no effect.",
            severity=Severity.LOW,
            category="honesty", evidence=[
                Evidence(source=url, url=url, excerpt=safe_excerpt(d)) for d in dead[:6]
            ],
            remediation="Point each dead link at a real page or action, or remove the link. Click every link on the live page and confirm none of them land on '#' or do nothing.",
        ))

    soon = [m.group(0) for m in COMING_SOON.finditer(copy)][:10]
    if soon:
        findings.append(Finding(
            code="honesty.coming_soon_live",
            title="Live page advertises features that do not exist yet",
            detail="'Coming soon' style copy is visible to visitors.",
            severity=Severity.MEDIUM,
            category="honesty", confidence=Confidence.FIRM,
            evidence=[Evidence(source=url, url=url, excerpt=safe_excerpt(s))
                      for s in soon[:5]],
            remediation="Take the 'coming soon' promises off the live page. Replace them with honest status wording (for example 'in private beta — join the waitlist') or a working signup form, so visitors are not promised features that do not exist yet.",
                
        ))

    return findings


__all__ = ["scan_html", "scan_source"]
