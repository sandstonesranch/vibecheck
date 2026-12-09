"""
Vibe scoring: how much does this look AI-generated and un-reviewed?

The score is 0-100 where **higher means more vibe-coded**. It is a signal, not
an accusation -- plenty of good software is AI-assisted, and the score says
nothing about whether the thing works. What it is useful for is calibration:
a 90 means the defaults probably were never touched, which is exactly where
the security checks tend to pay off.

Each signal contributes weighted points and must carry evidence. Signals are
capped per group so one noisy indicator cannot dominate, and the raw total is
squashed so that "a few signals" is mid-band rather than instantly alarming.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from ..inputs.adapters import iter_source_files, read_text
from ..models import Confidence, Evidence, Finding, SourceBundle

# Boilerplate that ships with generated scaffolds and is rarely removed when
# someone has actually read the code.
BOILERPLATE_TEXT = (
    r"Lorem ipsum",
    r"Your (?:Company|Brand|Business|Product) (?:Name|Here)",
    r"Welcome to (?:your )?(?:Next\.js|Vite|React) (?:app|application)",
    r"Edit <code>src/App\.(?:js|tsx?)</code>",
    r"Get started by editing",
    r"Save and see your changes instantly",
    r"This is a placeholder",
    r"example@example\.com",
    r"\+1 \(555\) ",
    r"123 Main (?:St|Street)",
    r"Click here to (?:learn more|get started)",
)

AGENT_ARTEFACTS = (
    ".cursorrules", ".cursor/rules", "CLAUDE.md", ".claude", ".aider.conf.yml",
    ".windsurfrules", "AGENTS.md", ".github/copilot-instructions.md",
    ".bolt/prompt", ".v0", "PROMPT.md", ".continue",
)

DEFAULT_ASSETS = (
    "vite.svg", "react.svg", "next.svg", "vercel.svg", "logo192.png",
    "logo512.png", "favicon.ico.default", "placeholder.svg", "turborepo.svg",
)


@dataclass
class Signal:
    code: str
    title: str
    points: int
    group: str
    detail: str
    evidence: list[Evidence]
    confidence: Confidence = Confidence.LIKELY


GROUP_CAPS = {
    "builder": 40,      # a builder fingerprint is the strongest single signal
    "agent": 18,
    "markup": 22,
    "content": 16,
    "hygiene": 18,
}


def _tailwind_density(html: str) -> tuple[float, str | None]:
    """Mean utility classes per class attribute. Generated UI runs very high."""
    attrs = re.findall(r'class(?:Name)?=["\']([^"\']{0,400})["\']', html)
    if len(attrs) < 12:
        return 0.0, None
    variant = r"(?:(?:sm|md|lg|xl|2xl|hover|focus|active|dark|group-hover|first|last):)*"
    # Utilities that take a value: bg-white, px-4, text-gray-900, max-w-4xl.
    valued = (
        r"(?:p|m)[xytblrse]?|w|h|min-[wh]|max-[wh]|text|bg|border|rounded|shadow|"
        r"gap|space-[xy]|font|tracking|leading|opacity|transition|duration|z|"
        r"ring|from|to|via|grid-cols|col-span|row-span|inset|top|bottom|left|right|"
        r"divide-[xy]|placeholder|fill|stroke|order|basis|flex"
    )
    # Bare utilities that carry no value but are still Tailwind classes. Counting
    # these matters: "flex items-center justify-between" is three of them and is
    # exactly the shape generated markup produces.
    bare = (
        r"flex-col|flex-row|flex-wrap|items-center|items-start|items-end|"
        r"justify-center|justify-between|justify-start|justify-end|"
        r"text-center|text-left|text-right|mx-auto|my-auto|w-full|h-full|"
        r"min-h-screen|overflow-hidden|overflow-auto|inline-block|"
        r"flex|grid|block|inline|hidden|absolute|relative|fixed|sticky|"
        r"truncate|italic|underline|uppercase|lowercase|capitalize|rounded|"
        r"border|shadow|container|antialiased"
    )
    utility = re.compile(
        rf"(?<![\w-]){variant}(?:(?:{valued})-[a-z0-9./\[\]%#-]+|(?:{bare}))(?![\w-])"
    )
    counts = [len(utility.findall(a)) for a in attrs]
    mean = sum(counts) / len(counts)
    worst = max(range(len(attrs)), key=lambda i: counts[i])
    return mean, attrs[worst][:200] if counts[worst] >= 8 else None


def _div_soup(html: str) -> tuple[float, int]:
    """Ratio of <div> to semantic elements. Generated markup is div-heavy."""
    divs = len(re.findall(r"<div\b", html, re.I))
    semantic = len(re.findall(
        r"<(?:main|header|footer|nav|section|article|aside|h[1-6]|ul|ol|li|button|form|label)\b",
        html, re.I))
    if divs < 15:
        return 0.0, divs
    return divs / max(semantic, 1), divs


def collect_signals(bundle: SourceBundle, html: str = "") -> list[Signal]:
    signals: list[Signal] = []
    root = Path(bundle.root) if bundle.root else None

    # ── Agent artefacts left in the tree ──
    if root is not None:
        hits = [name for name in AGENT_ARTEFACTS if (root / name).exists()]
        if hits:
            signals.append(Signal(
                code="vibe.agent_artefacts",
                title="AI coding-agent config files are committed",
                points=12, group="agent",
                detail=("Files like these are instructions to a coding agent. Their "
                        "presence says the code was agent-driven; it does not say it "
                        "was unreviewed."),
                evidence=[Evidence(source=h, excerpt=f"{h} present") for h in hits[:5]],
                confidence=Confidence.FIRM,
            ))

        lockless = (
            (root / "package.json").exists()
            and not any((root / lf).exists() for lf in
                        ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb"))
        )
        if lockless:
            signals.append(Signal(
                code="vibe.no_lockfile",
                title="package.json with no lockfile",
                points=8, group="hygiene",
                detail=("Nobody has installed and committed a resolved dependency set. "
                        "Builds are not reproducible and dependency CVEs cannot be pinned."),
                evidence=[Evidence(source="package.json", excerpt="no lockfile alongside")],
                confidence=Confidence.FIRM,
            ))

        if not any((root / t).exists() for t in
                   ("tests", "test", "__tests__", "spec", "e2e", "cypress")):
            if (root / "package.json").exists() or (root / "pyproject.toml").exists():
                signals.append(Signal(
                    code="vibe.no_tests",
                    title="No test directory anywhere in the tree",
                    points=10, group="hygiene",
                    detail="A project with no tests at all is rarely a reviewed one.",
                    evidence=[Evidence(source=".", excerpt="no tests/ test/ spec/ e2e/")],
                ))

        assets = []
        for path in iter_source_files(root, limit=4000):
            if path.name in DEFAULT_ASSETS:
                assets.append(path)
            if len(assets) >= 6:
                break
        if assets:
            signals.append(Signal(
                code="vibe.default_assets",
                title="Scaffold default assets still present",
                points=6, group="content",
                detail="The starter template's own logos and placeholders were never replaced.",
                evidence=[Evidence(source=str(p.relative_to(root)),
                                   excerpt=p.name) for p in assets[:5]],
            ))

    # ── Markup shape ──
    sample = html
    if not sample and root is not None:
        parts: list[str] = []
        for path in iter_source_files(root, limit=800):
            if path.suffix.lower() in {".html", ".jsx", ".tsx", ".svelte", ".vue", ".astro"}:
                parts.append(read_text(path)[:30_000])
            if len(parts) >= 40:
                break
        sample = "\n".join(parts)

    if sample:
        density, worst = _tailwind_density(sample)
        if density >= 6:
            signals.append(Signal(
                code="vibe.tailwind_density",
                title=f"High Tailwind utility density ({density:.1f} classes/element)",
                points=12 if density >= 9 else 8, group="markup",
                detail=("Generated UI stacks utility classes rather than extracting "
                        "components. High density usually means nobody refactored the output."),
                evidence=[Evidence(source="markup", excerpt=worst or f"mean {density:.1f}")],
            ))

        ratio, divs = _div_soup(sample)
        if ratio >= 3.5:
            signals.append(Signal(
                code="vibe.div_soup",
                title=f"Div-heavy markup ({ratio:.1f} divs per semantic element)",
                points=10 if ratio >= 6 else 6, group="markup",
                detail=("Little semantic HTML. Hurts accessibility and SEO, and is "
                        "characteristic of generated layouts."),
                evidence=[Evidence(source="markup",
                                   excerpt=f"{divs} <div> against semantic elements")],
            ))

        found_text: list[Evidence] = []
        for pattern in BOILERPLATE_TEXT:
            m = re.search(pattern, sample, re.I)
            if m:
                start = max(0, m.start() - 40)
                found_text.append(Evidence(source="content",
                                           excerpt=sample[start : m.end() + 40].strip()))
            if len(found_text) >= 5:
                break
        if found_text:
            signals.append(Signal(
                code="vibe.boilerplate_copy",
                title=f"Template placeholder copy still in the page ({len(found_text)} spots)",
                points=min(5 * len(found_text), 16), group="content",
                detail="Lorem ipsum, 555 numbers and 'Your Company Name' never got replaced.",
                evidence=found_text,
                confidence=Confidence.FIRM,
            ))

    return signals


def score(bundle: SourceBundle, html: str = "",
          builder_detected: bool = False) -> tuple[int, str, list[Finding]]:
    """Return (0-100 score, band label, findings)."""
    signals = collect_signals(bundle, html)

    if builder_detected:
        signals.append(Signal(
            code="vibe.builder_fingerprint",
            title="An AI site builder's fingerprint is present",
            points=34, group="builder",
            detail="See the stack findings for which builder and the evidence.",
            evidence=[Evidence(source="stack", excerpt="builder fingerprint matched")],
            confidence=Confidence.FIRM,
        ))

    per_group: dict[str, int] = {}
    for sig in signals:
        cap = GROUP_CAPS.get(sig.group, 15)
        per_group[sig.group] = min(per_group.get(sig.group, 0) + sig.points, cap)
    raw = sum(per_group.values())

    # Squash: the caps already sum to 114, so clamp and keep the curve gentle
    # at the low end -- two mild signals should not read as "definitely vibed".
    value = int(min(100, round(raw * 0.92)))

    if value >= 70:
        band = "Heavy vibe signals"
    elif value >= 45:
        band = "Mixed signals"
    elif value >= 20:
        band = "Light vibe signals"
    else:
        band = "Few vibe signals"

    findings = [
        Finding(
            code=s.code, title=s.title, detail=s.detail,
            category="vibe", confidence=s.confidence, evidence=s.evidence,
        )
        for s in signals
    ]
    return value, band, findings


__all__ = ["Signal", "collect_signals", "score"]
