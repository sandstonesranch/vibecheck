"""
Tech-stack fingerprinting.

A deliberately small, hand-built rule set rather than a vendored Wappalyzer
database: Wappalyzer's rules are GPLv3 and we do not want that reaching into a
tool we ship. We also only care about a narrow slice -- the AI site builders,
the frameworks they emit, and the backends they default to -- where a focused
set beats a generic one.

Each rule can match on headers, body markers, cookies, or files in the source
tree, and says how strongly a hit implies the technology.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..inputs.adapters import iter_source_files, read_text
from ..models import Confidence, Evidence, Finding, SourceBundle


@dataclass(frozen=True)
class Rule:
    name: str
    category: str                       # framework | builder | backend | hosting | ui | analytics
    headers: dict[str, str] = field(default_factory=dict)   # header -> regex
    body: tuple[str, ...] = ()                              # regexes against HTML
    files: tuple[str, ...] = ()                             # paths relative to root
    deps: tuple[str, ...] = ()                              # package.json dependency names
    cookies: tuple[str, ...] = ()
    confidence: Confidence = Confidence.LIKELY


RULES: tuple[Rule, ...] = (
    # ── AI site builders: the whole point of the tool ──
    Rule("Lovable", "builder",
         body=(r"lovable\.dev", r"lovable-tagger", r"gpteng\.co", r"__lovable"),
         files=("lovable-tagger.config.js",),
         deps=("lovable-tagger",), confidence=Confidence.FIRM),
    Rule("v0 by Vercel", "builder",
         body=(r"v0\.dev", r"v0-generated", r"data-v0-"),
         files=(".v0",), confidence=Confidence.FIRM),
    Rule("Bolt.new", "builder",
         body=(r"bolt\.new", r"stackblitz\.com/edit"),
         files=(".bolt/config.json", ".bolt/prompt"), confidence=Confidence.FIRM),
    Rule("Replit", "builder",
         body=(r"replit\.com", r"repl\.co", r"replit-badge"),
         files=(".replit", "replit.nix"), confidence=Confidence.FIRM),
    Rule("Base44", "builder", body=(r"base44\.",), confidence=Confidence.LIKELY),
    Rule("Framer", "builder", body=(r"framerusercontent\.com", r"framer\.com/m/")),
    Rule("Bubble", "builder", body=(r"bubble\.io", r"bubble_page_load")),
    Rule("Softr", "builder", body=(r"softr\.io", r"softr-")),

    # ── Frameworks ──
    Rule("Next.js", "framework",
         headers={"x-powered-by": r"Next\.js"},
         body=(r"/_next/static/", r"__NEXT_DATA__"),
         files=("next.config.js", "next.config.mjs", "next.config.ts"),
         deps=("next",), confidence=Confidence.FIRM),
    Rule("React", "framework",
         body=(r"data-reactroot", r"__REACT_DEVTOOLS"), deps=("react",)),
    Rule("Vite", "framework",
         body=(r"/@vite/client", r"type=\"module\" src=\"/src/main\."),
         files=("vite.config.js", "vite.config.ts"), deps=("vite",)),
    Rule("Vue", "framework", body=(r"data-v-app", r"__VUE__"), deps=("vue",)),
    Rule("Nuxt", "framework", body=(r"__NUXT__", r"/_nuxt/"), deps=("nuxt",)),
    Rule("SvelteKit", "framework",
         body=(r"/_app/immutable/",), deps=("@sveltejs/kit",)),
    Rule("Astro", "framework", body=(r"astro-island", r"data-astro-"), deps=("astro",)),
    Rule("Angular", "framework", body=(r"ng-version=",), deps=("@angular/core",)),
    Rule("Remix", "framework", body=(r"__remixContext",), deps=("@remix-run/react",)),

    # ── Backends / data ──
    Rule("Supabase", "backend",
         body=(r"supabase\.co", r"createClient\(\s*['\"]https://[a-z0-9]+\.supabase\.co"),
         deps=("@supabase/supabase-js",), confidence=Confidence.FIRM),
    Rule("Firebase", "backend",
         body=(r"firebaseapp\.com", r"firebaseio\.com", r"initializeApp\("),
         files=("firebase.json", ".firebaserc"), deps=("firebase",)),
    Rule("Clerk", "backend", body=(r"clerk\.accounts\.dev", r"__clerk"),
         deps=("@clerk/nextjs", "@clerk/clerk-react")),
    Rule("Auth0", "backend", body=(r"auth0\.com",), deps=("@auth0/auth0-react",)),
    Rule("Prisma", "backend", files=("prisma/schema.prisma",), deps=("prisma", "@prisma/client")),
    Rule("Drizzle", "backend", deps=("drizzle-orm",)),
    Rule("Stripe", "backend", body=(r"js\.stripe\.com",), deps=("stripe", "@stripe/stripe-js")),

    # ── Hosting ──
    Rule("Vercel", "hosting",
         headers={"server": r"(?i)vercel", "x-vercel-id": r".+"},
         files=("vercel.json",), confidence=Confidence.FIRM),
    Rule("Netlify", "hosting",
         headers={"server": r"(?i)netlify", "x-nf-request-id": r".+"},
         files=("netlify.toml",)),
    Rule("Cloudflare", "hosting",
         headers={"server": r"(?i)cloudflare", "cf-ray": r".+"}),
    Rule("GitHub Pages", "hosting", headers={"server": r"(?i)github\.com"}),
    Rule("Render", "hosting", headers={"x-render-origin-server": r".+"}),

    # ── UI ──
    Rule("Tailwind CSS", "ui",
         body=(r"\bbg-(?:white|black|gray-\d{2,3}|slate-\d{2,3})\b", r"tailwind"),
         files=("tailwind.config.js", "tailwind.config.ts"), deps=("tailwindcss",)),
    Rule("shadcn/ui", "ui",
         files=("components.json",), deps=("class-variance-authority",),
         body=(r"data-radix-", r"cn\(")),
    Rule("Radix UI", "ui", deps=("@radix-ui/react-dialog", "@radix-ui/react-slot")),
    Rule("Bootstrap", "ui", body=(r"bootstrap(?:\.min)?\.css",), deps=("bootstrap",)),

    # ── Analytics ──
    Rule("Google Analytics", "analytics",
         body=(r"googletagmanager\.com/gtag", r"google-analytics\.com")),
    Rule("Plausible", "analytics", body=(r"plausible\.io/js",)),
    Rule("PostHog", "analytics", body=(r"posthog\.com",), deps=("posthog-js",)),
)


def _match_rule(
    rule: Rule,
    html: str,
    headers: dict[str, str],
    root: Path | None,
    deps: dict[str, Any],
) -> Evidence | None:
    for header, pattern in rule.headers.items():
        value = headers.get(header.lower())
        if value and re.search(pattern, value):
            return Evidence(source=f"header:{header}", excerpt=f"{header}: {value}")

    for dep in rule.deps:
        if dep in deps:
            return Evidence(source="package.json",
                            excerpt=f"dependency {dep}@{deps[dep]}")

    if root is not None:
        for rel in rule.files:
            candidate = root / rel
            if candidate.exists():
                return Evidence(source=str(rel), excerpt=f"{rel} present")

    for pattern in rule.body:
        match = re.search(pattern, html)
        if match:
            start = max(0, match.start() - 30)
            return Evidence(source="html",
                            excerpt=html[start : match.end() + 30].strip())
    return None


def detect(
    bundle: SourceBundle,
    html: str = "",
    headers: dict[str, str] | None = None,
) -> tuple[dict[str, Any], list[Finding]]:
    """Fingerprint the stack. Returns (stack summary, findings)."""
    headers = {k.lower(): v for k, v in (headers or {}).items()}
    root = Path(bundle.root) if bundle.root else None
    deps = bundle.manifest.get("dependencies") or {}

    # Concatenate a sample of front-end source so body patterns work offline.
    if root is not None and not html:
        chunks: list[str] = []
        budget = 400_000
        for path in iter_source_files(root, limit=600):
            if path.suffix.lower() not in {".html", ".js", ".jsx", ".ts", ".tsx", ".svelte", ".vue", ".astro", ".css"}:
                continue
            text = read_text(path)
            chunks.append(text[:20_000])
            budget -= len(chunks[-1])
            if budget <= 0:
                break
        html = "\n".join(chunks)

    stack: dict[str, Any] = {"builder": [], "framework": [], "backend": [],
                             "hosting": [], "ui": [], "analytics": []}
    findings: list[Finding] = []

    for rule in RULES:
        evidence = _match_rule(rule, html, headers, root, deps)
        if evidence is None:
            continue
        stack.setdefault(rule.category, []).append(rule.name)
        if rule.category == "builder":
            findings.append(Finding(
                code=f"builder.{rule.name.lower().split()[0].replace('.', '')}",
                title=f"Built with {rule.name}",
                detail=(
                    f"{rule.name} fingerprints are present. That is not a flaw in "
                    "itself, but it tells you how the code was produced and which "
                    "default behaviours to check."
                ),
                category="stack", confidence=rule.confidence,
                evidence=[evidence],
            ))

    if bundle.manifest.get("package.json"):
        pkg = bundle.manifest["package.json"]
        stack["name"] = pkg.get("name", "")
        stack["dependency_count"] = len(deps)

    stack = {k: v for k, v in stack.items() if v}
    return stack, findings


def parse_manifest_runtimes(root: Path) -> list[str]:
    """Languages/runtimes implied by manifest files on disk."""
    found: list[str] = []
    probes = {
        "package.json": "Node.js", "pyproject.toml": "Python",
        "requirements.txt": "Python", "go.mod": "Go", "Cargo.toml": "Rust",
        "Gemfile": "Ruby", "composer.json": "PHP", "pom.xml": "Java",
        "Dockerfile": "Docker",
    }
    for name, label in probes.items():
        if (root / name).exists() and label not in found:
            found.append(label)
    return found


__all__ = ["RULES", "Rule", "detect", "parse_manifest_runtimes"]
