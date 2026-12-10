"""
Attribution: who built and who runs this?

Vibe-coded apps are frequently anonymous -- no About page, no company, a domain
registered last month behind privacy protection. That is not misconduct, but
when you are about to hand over a payment method it is worth knowing.

Sources, cheapest first:
  * manifest author, git history, AI co-author trailers  (offline)
  * footer / About scrape                                (live page we already have)
  * GitHub REST metadata                                 (one API call)
  * RDAP registration data                               (one API call)
  * crt.sh certificate transparency                      (one API call, slow)

Everything is a *signal*. "Anonymous" here means "we could not find a name",
never "they are hiding".
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from pathlib import Path

from ..fetch import FetchError, SafeClient
from ..models import Confidence, Evidence, Finding, Severity, SourceBundle
from ..redact import safe_excerpt

RDAP_BASE = "https://rdap.org/domain/"
CRTSH = "https://crt.sh/?q=%25.{domain}&output=json"

# Copyright ranges are written with an en dash ("2024\u20132026"), so the
# character class must carry one.
FOOTER_NAME = re.compile(
    r"(?:©|&copy;|\(c\))\s*(?:\d{4}(?:\s*[-\u2013]\s*\d{4})?\s*)?([A-Z][\w&.,'\- ]{2,60})")
CONTACT_EMAIL = re.compile(r"\bmailto:([^\"'>\s]+@[^\"'>\s]+)")
# Cloudflare's email obfuscation rewrites mailto: links into this, so the
# address is absent from the served HTML even though the page has one.
CF_EMAIL_OBFUSCATED = re.compile(r"/cdn-cgi/l/email-protection|__cf_email__")
# Operator credits are often written without a copyright symbol:
# "a DevCalls.io tool by Pipeline AI Technologies".
BY_LINE = re.compile(
    r"\b(?:by|from|built by|made by|an?\s+\w[\w.]*\s+tool by)\s+"
    r"([A-Z][\w&.,'\-]*(?:\s+[A-Z][\w&.,'\-]*){0,4})")
FOOTER_BLOCK = re.compile(r"<footer\b[^>]*>(.*?)</footer>", re.I | re.S)
TAG = re.compile(r"<[^>]+>")
SOCIAL = re.compile(
    r"https?://(?:www\.)?(github\.com|twitter\.com|x\.com|linkedin\.com)/([\w\-./]{2,60})")

# A single-page app ships an almost-empty HTML shell and paints the real page
# (including the footer) with JavaScript. A URL scan reads the *served* HTML, so
# a JS-rendered operator credit is invisible to it. Detecting the shell lets us
# say "not in the server HTML" instead of the much stronger "anonymous site".
SPA_MOUNT = re.compile(r'<(?:div|main|section)\b[^>]*\bid=["\'](?:root|app|__next|__nuxt|svelte)["\']', re.I)
MODULE_BUNDLE = re.compile(r'<script\b[^>]*\btype=["\']module["\']|<script\b[^>]*\bsrc=["\'][^"\']*/assets/[^"\']+\.m?js', re.I)


def _looks_like_spa(html: str) -> bool:
    """True when the served HTML is a JS app shell, not the rendered page.

    The reliable signal is a known client-render mount node (``<div id="root">``
    and friends) delivered alongside an ES-module/bundle script: that is how a
    SPA ships, and a server-rendered page does not use an empty mount div as its
    delivery mechanism. Body text is deliberately *not* gated on -- many SPAs
    embed static SEO copy in the shell, yet still paint the footer with JS, so
    the operator credit remains invisible to a URL scan. This helper is only
    consulted once no footer/contact/about was found in the served HTML, so a
    server-side footer already short-circuits it upstream.
    """
    return bool(SPA_MOUNT.search(html) and MODULE_BUNDLE.search(html))


def from_source(bundle: SourceBundle) -> tuple[dict, list[Finding]]:
    """Author signals available without touching the network."""
    info: dict = {"authors": [], "ai_coauthors": [], "emails": [], "license": None}
    findings: list[Finding] = []

    pkg = bundle.manifest.get("package.json") or {}
    author = pkg.get("author")
    if isinstance(author, dict):
        author = author.get("name", "")
    if author:
        info["authors"].append(str(author))
    if pkg.get("license"):
        info["license"] = pkg["license"]

    repo = bundle.repo
    if repo:
        info["authors"].extend(a for a in repo.authors if a not in info["authors"])
        info["ai_coauthors"] = list(repo.ai_coauthors)
        info["license"] = info["license"] or repo.license
        if repo.owner:
            info["owner"] = repo.owner

        if repo.ai_coauthors:
            findings.append(Finding(
                code="attribution.ai_coauthor",
                title=f"Git history carries AI co-author trailers ({len(repo.ai_coauthors)})",
                detail=("Commits are explicitly co-authored by a coding agent. This is "
                        "honest practice, and it tells you how the code was produced."),
                category="attribution", confidence=Confidence.FIRM,
                evidence=[Evidence(source="git log", excerpt=a)
                          for a in repo.ai_coauthors[:5]],
            ))

        if repo.commit_count is not None and repo.commit_count <= 3:
            findings.append(Finding(
                code="attribution.single_dump_commit",
                title=f"Entire project is {repo.commit_count} commit(s)",
                detail=("The repository has essentially no history -- consistent with a "
                        "single generated dump rather than iterative development."),
                category="attribution", severity=Severity.INFO,
                confidence=Confidence.FIRM,
                evidence=[Evidence(source="git log",
                                   excerpt=f"{repo.commit_count} commits on {repo.default_branch}")],
            ))

    if bundle.root:
        license_files = [p for p in (Path(bundle.root) / "LICENSE",
                                     Path(bundle.root) / "LICENSE.md",
                                     Path(bundle.root) / "LICENCE") if p.exists()]
        if not license_files and not info["license"]:
            findings.append(Finding(
                code="attribution.no_license",
                title="No licence file and no licence field",
                detail="Unlicensed code is legally 'all rights reserved' by default.",
                category="attribution", severity=Severity.LOW,
                evidence=[Evidence(source=".", excerpt="no LICENSE, no license field")],
                remediation="Add a LICENSE file to your project root (the standard MIT text from choosealicense.com works for most apps, with your name and year filled in). If you use package.json, set its license field too. Without one, the code is legally all-rights-reserved and nobody else may reuse it.",
                
            ))

    return info, findings


def from_html(html: str, url: str) -> tuple[dict, list[Finding]]:
    """Footer and contact scraping from a page we already fetched."""
    info: dict = {"footer_names": [], "emails": [], "socials": []}
    findings: list[Finding] = []

    for match in FOOTER_NAME.finditer(html):
        name = match.group(1).strip().rstrip(".,")
        # Filter out nav text that happens to follow a copyright symbol.
        if 2 < len(name) < 60 and name.lower() not in {"all rights reserved"}:
            if name not in info["footer_names"]:
                info["footer_names"].append(name)
    info["footer_names"] = info["footer_names"][:5]

    # Fall back to the footer's own text when there is no copyright symbol.
    if not info["footer_names"]:
        for block in FOOTER_BLOCK.findall(html):
            text = TAG.sub(" ", block)
            for name in BY_LINE.findall(text):
                name = name.strip().rstrip(".,")
                if 2 < len(name) < 60 and name not in info["footer_names"]:
                    info["footer_names"].append(name)
        info["footer_names"] = info["footer_names"][:5]

    info["emails"] = list(dict.fromkeys(CONTACT_EMAIL.findall(html)))[:5]
    info["email_obfuscated"] = bool(CF_EMAIL_OBFUSCATED.search(html))
    info["socials"] = list(dict.fromkeys(
        f"{host}/{handle}" for host, handle in SOCIAL.findall(html)))[:8]

    has_about = bool(re.search(r'href=["\'][^"\']*(?:about|team|company|imprint|impressum)',
                               html, re.I))
    info["has_about_page"] = has_about

    has_contact = bool(info["emails"]) or info["email_obfuscated"]
    if not info["footer_names"] and not has_contact and not has_about:
        if _looks_like_spa(html):
            # The page is a JS shell; the footer (and any credit) is painted by
            # the bundle we can't execute. Report the gap honestly instead of
            # asserting the site is anonymous.
            info["spa_shell"] = True
            findings.append(Finding(
                code="attribution.anonymous_site",
                title="No operator identified in the server HTML",
                detail=("The page is a JavaScript app shell, so a footer credit or contact "
                        "rendered by the bundle would not appear in the HTML a URL scan reads. "
                        "No operator was found in the server response itself. Re-run with "
                        "--browser, or scan the source, to see what the rendered page shows."),
                severity=Severity.LOW, category="attribution",
                confidence=Confidence.TENTATIVE,
                evidence=[Evidence(source=url, url=url,
                                   excerpt="JS app shell: no operator in pre-render HTML")],
                remediation=("If the rendered footer already names an operator, also put it in "
                             "the server HTML (e.g. schema.org publisher, a <noscript> credit) "
                             "so crawlers and link previews can see it."),
            ))
        else:
            findings.append(Finding(
                code="attribution.anonymous_site",
                title="No operator identified anywhere on the page",
                detail=("No copyright holder, no contact address, no About or Team link. "
                        "You cannot tell who is behind this service or who to contact when "
                        "something goes wrong."),
                severity=Severity.MEDIUM, category="attribution",
                confidence=Confidence.LIKELY,
                evidence=[Evidence(source=url, url=url,
                                   excerpt="no footer name, mailto, or about link found")],
                remediation="Publish an operator name and a working contact address.",
            ))
    else:
        bits = []
        if info["footer_names"]:
            bits.append(f"footer: {info['footer_names'][0]}")
        if info["emails"]:
            bits.append(f"contact: {info['emails'][0]}")
        elif info["email_obfuscated"]:
            bits.append("contact: present (obfuscated by the CDN)")
        findings.append(Finding(
            code="attribution.operator_named",
            title="Operator is identified on the page",
            detail="; ".join(bits) or "about/team link present",
            severity=Severity.INFO, category="attribution",
            confidence=Confidence.LIKELY,
            evidence=[Evidence(source=url, url=url,
                               excerpt=safe_excerpt("; ".join(bits)))],
        ))

    return info, findings


def from_rdap(client: SafeClient, host: str) -> tuple[dict, list[Finding]]:
    """Domain registration age and registrant, where published."""
    info: dict = {}
    findings: list[Finding] = []
    parts = host.split(".")
    domain = ".".join(parts[-2:]) if len(parts) >= 2 else host

    try:
        response = client.get(f"{RDAP_BASE}{domain}", max_bytes=256_000)
    except FetchError as exc:
        return {"rdap_error": str(exc)[:120]}, []
    if response.status != 200:
        return {"rdap_status": response.status}, []

    try:
        data = json.loads(response.text)
    except json.JSONDecodeError:
        return {"rdap_error": "unparseable response"}, []

    registered = None
    for event in data.get("events", []) or []:
        if event.get("eventAction") in ("registration", "created"):
            registered = event.get("eventDate")
            break
    info["domain"] = domain
    info["registered"] = registered

    registrant = None
    for entity in data.get("entities", []) or []:
        roles = entity.get("roles") or []
        if "registrant" in roles or "registrar" in roles:
            vcard = entity.get("vcardArray") or []
            if len(vcard) > 1:
                for item in vcard[1]:
                    if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                        registrant = str(item[3])
                        break
            if registrant and "registrant" in roles:
                break
    info["registrant"] = registrant

    if registered:
        try:
            when = datetime.fromisoformat(registered.replace("Z", "+00:00"))
            age_days = (datetime.now(UTC) - when).days
            info["domain_age_days"] = age_days
            if age_days < 90:
                findings.append(Finding(
                    code="attribution.new_domain",
                    title=f"Domain registered {age_days} days ago",
                    detail=("A very new domain is normal for a new product and also "
                            "normal for a throwaway. Weigh it with the other signals."),
                    severity=Severity.LOW, category="attribution",
                    confidence=Confidence.FIRM,
                    evidence=[Evidence(source=f"rdap:{domain}",
                                       excerpt=f"registered {registered}")],
                    remediation="Nothing to fix directly — this signal fades as the domain gets older. Meanwhile, build trust other ways: a named operator, a working contact address, and privacy/terms pages.",
                
                ))
        except ValueError:
            pass

    if registrant and re.search(r"(?i)privacy|redacted|whois ?guard|proxy", registrant):
        findings.append(Finding(
            code="attribution.privacy_registration",
            title="Domain registration is behind privacy protection",
            detail="Standard practice and widely available; it just means RDAP names nobody.",
            severity=Severity.INFO, category="attribution",
            confidence=Confidence.FIRM,
            evidence=[Evidence(source=f"rdap:{domain}", excerpt=registrant[:120])],
                remediation="Optional: publish your organisation name and a contact address on the site itself (footer or About page) so visitors do not have to rely on registration records.",
                
        ))

    return info, findings


def from_github_api(client: SafeClient, owner: str, name: str) -> tuple[dict, list[Finding]]:
    """Owner type, account age and contributor count."""
    info: dict = {}
    findings: list[Finding] = []
    try:
        response = client.get(f"https://api.github.com/users/{owner}",
                              headers={"Accept": "application/vnd.github+json"})
    except FetchError:
        return info, findings
    if response.status != 200:
        return info, findings
    try:
        data = json.loads(response.text)
    except json.JSONDecodeError:
        return info, findings

    info["github_owner_type"] = data.get("type")
    info["github_name"] = data.get("name")
    info["github_created"] = data.get("created_at")
    info["github_public_repos"] = data.get("public_repos")

    created = data.get("created_at")
    if created:
        try:
            when = datetime.fromisoformat(created.replace("Z", "+00:00"))
            age_days = (datetime.now(UTC) - when).days
            info["github_account_age_days"] = age_days
            if age_days < 60:
                findings.append(Finding(
                    code="attribution.new_github_account",
                    title=f"GitHub account created {age_days} days ago",
                    detail="Little public track record to judge the publisher by.",
                    severity=Severity.LOW, category="attribution",
                    confidence=Confidence.FIRM,
                    evidence=[Evidence(source=f"github:{owner}",
                                       excerpt=f"created {created}")],
                ))
        except ValueError:
            pass

    if data.get("name") or data.get("company") or data.get("blog"):
        findings.append(Finding(
            code="attribution.github_identified",
            title=f"GitHub owner is identified ({data.get('name') or owner})",
            detail=f"{data.get('type', 'Account')} with {data.get('public_repos', 0)} public repos.",
            severity=Severity.INFO, category="attribution",
            evidence=[Evidence(source=f"github:{owner}",
                               excerpt=safe_excerpt(
                                   f"{data.get('name') or ''} {data.get('company') or ''} "
                                   f"{data.get('blog') or ''}"))],
        ))

    return info, findings


def from_crtsh(client: SafeClient, host: str) -> dict:
    """Subdomains seen in certificate transparency. Slow; opt-in."""
    parts = host.split(".")
    domain = ".".join(parts[-2:]) if len(parts) >= 2 else host
    try:
        response = client.get(CRTSH.format(domain=domain), max_bytes=2_000_000)
    except FetchError as exc:
        return {"crtsh_error": str(exc)[:120]}
    if response.status != 200:
        return {"crtsh_status": response.status}
    try:
        entries = json.loads(response.text)
    except json.JSONDecodeError:
        return {"crtsh_error": "unparseable response"}

    names: set[str] = set()
    for entry in entries[:4000]:
        for value in str(entry.get("name_value", "")).splitlines():
            value = value.strip().lstrip("*.").lower()
            if value.endswith(domain):
                names.add(value)
    return {"ct_subdomains": sorted(names)[:60], "ct_subdomain_count": len(names)}


__all__ = ["from_crtsh", "from_github_api", "from_html", "from_rdap", "from_source"]
