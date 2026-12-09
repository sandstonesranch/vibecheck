"""
What each finding code means, why it matters, and how to fix it.

Findings already carry a one-line detail and remediation from the check that
produced them. This is the longer-form companion an AI agent (or a person) can
ask for when deciding what to do about one -- served by the MCP server's
``explain_finding`` tool. Keep entries short, concrete and honest: VibeCheck
reports signals, not verdicts, so every entry says what else could explain it.

A test fails if a check starts emitting a code with no entry here.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Entry:
    meaning: str          # what the signal is
    why: str              # why it matters
    fix: str              # what to do
    benign: str = ""      # innocent explanations, so it is not read as a verdict


def _e(meaning: str, why: str, fix: str, benign: str = "") -> Entry:
    return Entry(meaning, why, fix, benign)


KNOWLEDGE: dict[str, Entry] = {
    # ── security ──
    "security.secret_in_source": _e(
        "A credential-shaped value (API key, token, private key) is in the source tree.",
        "Anything committed or bundled to the client is public the moment it ships; "
        "git history keeps it even after deletion.",
        "Rotate the credential first (assume it is burned), then move it to a server-side "
        "environment variable and add the file to .gitignore.",
        "Test fixtures and documented example keys. Check the value is real before rotating."),
    "security.supabase_service_key_client": _e(
        "A Supabase service-role key is present in code that ships to the browser.",
        "The service-role key bypasses row-level security. Anyone who opens devtools can read "
        "and write every row of every table.",
        "Rotate the key in the Supabase dashboard now. Use the anon key in the client and "
        "perform privileged work in server code or edge functions."),
    "security.supabase_table_without_rls": _e(
        "A migration creates a table without ENABLE ROW LEVEL SECURITY.",
        "Supabase exposes tables through its REST API; without RLS the anon key can read "
        "(and often write) every row.",
        "ALTER TABLE ... ENABLE ROW LEVEL SECURITY; then add explicit policies for each role "
        "that needs access.",
        "A later migration may enable RLS. Check the final schema, not just one file."),
    "security.exposed_file": _e(
        "A sensitive file (.env, .git, backup, credentials) is downloadable from the live site.",
        "These files routinely contain secrets or the full source history.",
        "Remove the file from the web root, block the path at the server, and rotate anything "
        "it contained.",
        "A catch-all SPA fallback can return 200 with HTML; VibeCheck checks for that."),
    "security.cors_wildcard": _e(
        "Access-Control-Allow-Origin: * is returned.",
        "Any website can read this endpoint's responses from a visitor's browser.",
        "Allow only the origins that need it. Fine for genuinely public, unauthenticated data.",
        "Public APIs and static assets legitimately use *."),
    "security.cors_wildcard_credentials": _e(
        "CORS allows any origin together with credentials.",
        "A hostile site can make authenticated requests as the visitor and read the result.",
        "Reflect only an allowlist of trusted origins and never combine * with credentials."),
    "security.cookie_flags": _e(
        "A cookie is missing Secure, HttpOnly or SameSite.",
        "Missing flags expose session cookies to script theft (HttpOnly), plain-http leakage "
        "(Secure) and cross-site request forgery (SameSite).",
        "Set Secure; HttpOnly; SameSite=Lax (or Strict) on session cookies.",
        "Non-session cookies such as preferences may not need HttpOnly."),
    "security.version_disclosure": _e(
        "The Server / X-Powered-By header names exact software and version.",
        "It tells an attacker which known vulnerabilities to try.",
        "Strip or genericise the header at the proxy."),
    "security.tls_unreachable": _e(
        "A TLS handshake could not be completed on port 443.",
        "Visitors cannot reach the site securely.",
        "Check the certificate, the listener on 443 and any firewall in front."),
    "security.tls_invalid": _e(
        "The certificate failed validation (wrong host, untrusted chain, self-signed).",
        "Visitors see a full-page browser warning and cannot safely proceed.",
        "Issue a valid certificate for this hostname (Let's Encrypt is free)."),
    "security.tls_expired": _e(
        "The certificate has expired.",
        "Browsers refuse the site outright.",
        "Renew now and fix auto-renewal."),
    "security.tls_expiring": _e(
        "The certificate expires soon.",
        "If renewal is broken the site will go down on that date.",
        "Verify auto-renewal runs (e.g. certbot renew --dry-run)."),
    "security.tls_old_version": _e(
        "The server still negotiates TLS older than 1.2.",
        "Old protocol versions have known weaknesses and are disabled in current browsers.",
        "Disable TLS 1.0/1.1 and keep 1.2 and 1.3."),
    # ── honesty ──
    "honesty.work_markers": _e(
        "TODO / FIXME / HACK style markers remain in the code.",
        "A pile of them means unfinished work shipped as if it were done.",
        "Resolve or ticket them; delete the ones that are stale.",
        "A handful of TODOs is normal in healthy code."),
    "honesty.not_implemented": _e(
        "Code paths that explicitly throw or return 'not implemented'.",
        "A visitor can reach a feature that does not exist.",
        "Implement it, or remove the entry point until it works."),
    "honesty.mock_data": _e(
        "Hardcoded sample data sits where a real API call belongs.",
        "The UI looks alive but shows invented numbers.",
        "Replace with real data fetching; if it is a demo, label it as one."),
    "honesty.empty_handlers": _e(
        "Event handlers with an empty body (onClick={() => {}}).",
        "Buttons that look wired but do nothing.",
        "Implement the handler or remove the control."),
    "honesty.dead_links": _e(
        "Anchors with href=\"#\", empty or javascript:void(0) in the source.",
        "Links that go nowhere erode trust and hurt navigation.",
        "Point them at real destinations or remove them."),
    "honesty.dead_links_live": _e(
        "The live page has several links that go nowhere.",
        "Visitors click and nothing happens.",
        "Point them at real destinations or remove them."),
    "honesty.coming_soon": _e(
        "'Coming soon' style placeholder copy exists in the source.",
        "Promises features that are not there.",
        "Remove the copy or finish the feature."),
    "honesty.coming_soon_live": _e(
        "Visible 'coming soon' style copy on the live page.",
        "Visitors are told about features that do not exist yet.",
        "Remove it until it ships, or state clearly what is and is not available.",
        "A genuine roadmap section is fine if labelled as such."),
    "honesty.dead_click": _e(
        "Clicked in a real browser, the control caused no navigation, page change, request, "
        "dialog or scroll.",
        "To a visitor it is a broken button.",
        "Wire the handler or remove the control.",
        "A handler that only logs to the console looks dead to users too, so this is "
        "reported at LIKELY, not FIRM."),
    # ── vibe ──
    "vibe.tailwind_density": _e(
        "Very heavy utility-class density per element.",
        "A calibration hint: AI builders emit dense utility markup. Not a quality judgement.",
        "Nothing to fix by itself; it tells you where to look harder.",
        "Hand-written Tailwind projects can be dense too."),
    "vibe.no_tests": _e("No tests found.", "Generated code with no tests is unverified code.",
                        "Add tests for the paths that handle money, auth and data."),
    "vibe.no_lockfile": _e("No dependency lockfile.", "Builds are not reproducible and a "
                           "compromised release can slip in.",
                           "Commit package-lock.json / pnpm-lock.yaml / poetry.lock."),
    "vibe.div_soup": _e("Deeply nested, unsemantic div markup.", "Hurts accessibility and "
                        "maintainability; common in generated UIs.",
                        "Use semantic elements (nav, main, button, ul)."),
    "vibe.default_assets": _e("Default scaffold assets (stock logo/favicon) still in use.",
                              "The project was never made its own.",
                              "Replace with your own brand assets."),
    "vibe.builder_fingerprint": _e("An AI site builder's fingerprint is present.",
                                   "Context for the score; not a problem on its own.",
                                   "See the stack findings for which builder."),
    "vibe.boilerplate_copy": _e("Generic boilerplate copy left in place.",
                                "Signals the content was never reviewed.",
                                "Rewrite the placeholder copy."),
    "vibe.agent_artefacts": _e("Files left behind by AI coding agents (.cursorrules, "
                               "CLAUDE.md, etc.).", "Calibration hint; may expose internal "
                               "instructions if published.",
                               "Keep them out of the deployed web root.",
                               "Many teams commit these on purpose."),
    # ── attribution ──
    "attribution.anonymous_site": _e("No operator is named anywhere on the page.",
                                     "Visitors cannot tell who runs it or how to reach them.",
                                     "Add a named operator, contact route and a (c) line."),
    "attribution.operator_named": _e("An operator is named on the site.", "Informational.",
                                     "Nothing to fix."),
    "attribution.no_license": _e("No licence file or licence field.",
                                 "Without a licence, others have no legal right to use the code.",
                                 "Add a LICENSE file and a licence field in the manifest."),
    "attribution.ai_coauthor": _e("Commits carry AI co-author trailers.",
                                  "Context only: shows how much of the history is AI-assisted.",
                                  "Nothing to fix."),
    "attribution.single_dump_commit": _e("The whole project arrived in one commit.",
                                         "No history to review; common for exported builder "
                                         "projects.", "Nothing to fix; informational."),
    "attribution.github_identified": _e("The GitHub owner could be identified.",
                                        "Informational.", "Nothing to fix."),
    "attribution.new_github_account": _e("The GitHub account is very new.",
                                         "A signal, not a verdict: new accounts have less track "
                                         "record.", "Nothing to fix."),
    "attribution.new_domain": _e("The domain was registered recently (RDAP).",
                                 "A signal: look for who is behind a young domain.",
                                 "Nothing to fix.", "Every site is new once."),
    "attribution.privacy_registration": _e("Domain registration details are privacy-protected.",
                                           "Informational; the owner is not publicly listed.",
                                           "Nothing to fix."),
    # ── browser ──
    "browser.blank_render": _e(
        "A real browser sees almost no visible text after JavaScript runs.",
        "Visitors see an empty page. Usually a crashed bundle or a missing build-time "
        "environment variable.",
        "Open devtools and read the first console error."),
    "browser.js_errors": _e("Uncaught JavaScript exceptions on load.",
                            "Part of the page is not doing what it was built to do.",
                            "Fix the exceptions; start with the first one."),
    "browser.console_errors": _e("Errors were logged to the console.", "May indicate silent "
                                 "failures.", "Review them."),
    "browser.failed_requests": _e("Assets or API calls the page makes failed.",
                                  "Missing images, broken data, hidden outages.",
                                  "Fix or remove the failing requests."),
    "browser.broken_images": _e("Images failed to display.", "Visitors see broken-image icons.",
                                "Fix the paths or remove the images."),
    "browser.mixed_content": _e("An https page loads resources over http.",
                                "Browsers block or warn; a network attacker can alter them.",
                                "Serve every sub-resource over https."),
    "browser.runtime_service_key": _e(
        "A Supabase service-role key is readable in the browser at runtime.",
        "It bypasses row-level security: anyone can read and write every row.",
        "Rotate the key now and move privileged calls server-side."),
    "browser.runtime_secret": _e(
        "A credential-shaped value is delivered to the browser at runtime (storage, cookie, "
        "or an API response) and may not appear in the static source at all.",
        "Any visitor can read it.",
        "Rotate it and keep it server-side."),
    "browser.internal_reference": _e(
        "The page tries to call localhost or a private address.",
        "Almost always leftover dev configuration (a hard-coded http://localhost:3001 API). "
        "The feature is broken for every real visitor.",
        "Point the client at the production API and rebuild.",
        "Rarely, an intranet app legitimately calls internal hosts."),
    "browser.mobile_overflow": _e("The page scrolls sideways on a phone-sized viewport.",
                                  "Usually a fixed-width element; poor mobile experience.",
                                  "Find the element wider than the viewport."),
    "browser.no_viewport_meta": _e("No viewport meta tag.",
                                   "Phones render a zoomed-out desktop layout.",
                                   "Add <meta name=\"viewport\" content=\"width=device-width, "
                                   "initial-scale=1\">."),
    "browser.third_party_hosts": _e("Third-party hosts the page contacts.",
                                    "Informational: analytics, fonts and CDNs see your visitors.",
                                    "Remove what you do not need."),
    "browser.writes_blocked": _e("Write requests the page tried to make were blocked, not sent.",
                                 "Browser checks are read-only by design; this is transparency, "
                                 "not a problem.", "Nothing to fix."),
    "browser.offsite_navigation_blocked": _e("A click tried to leave the target site; blocked.",
                                             "Informational.", "Nothing to fix."),
    "browser.load_failed": _e("The page did not finish loading in a real browser.",
                              "Visitors may see an error or nothing.",
                              "Check the server and any redirects or TLS problems."),
    # ── red team ──
    "redteam.supabase.anon_read": _e(
        "The Supabase anon key can read rows from a table.",
        "If the table holds anything private, anyone on the internet can read it.",
        "Enable RLS on the table and add policies that restrict by user.",
        "Genuinely public tables (e.g. a blog) are meant to be readable."),
    "redteam.supabase.anon_empty": _e(
        "The table answered the anon key with 200 and no rows.",
        "Reachable but empty or filtered by RLS; worth confirming policies.",
        "Verify RLS policies are what you intend."),
    "redteam.api.unauth_replay": _e(
        "An API route returns JSON data to an unauthenticated request.",
        "Anyone can call it without logging in.",
        "Require authentication and authorise per object.",
        "Public data endpoints are intentional."),
    "redteam.api.unauth_denied": _e("An API route correctly refused an unauthenticated request.",
                                    "Informational: this is the healthy outcome.", "Nothing to fix."),
    "redteam.idor": _e(
        "Changing an object id returned different objects with no authentication.",
        "Insecure direct object reference: users can read each other's data by guessing ids.",
        "Check ownership on the server for every object access; do not rely on obscure ids."),
    "redteam.jwt.alg_none": _e("A JWT uses alg=none.", "Tokens can be forged by anyone.",
                               "Reject unsigned tokens and pin the expected algorithm."),
    "redteam.jwt.no_exp": _e("A JWT has no expiry.", "A leaked token works forever.",
                             "Issue short-lived tokens with an exp claim."),
    "redteam.jwt.long_lived": _e("A JWT lives for years.", "A leaked token stays dangerous "
                                 "for years.", "Shorten the lifetime and support rotation.",
                                 "Supabase anon keys are long-lived by design."),
    "redteam.jwt.hs_shared_secret": _e("A JWT is signed with a shared (HS*) secret.",
                                       "Informational: anyone who holds the secret can mint tokens.",
                                       "Keep the secret server-side only."),
    "redteam.probe_error": _e("A red-team probe errored.", "That probe produced no signal.",
                              "Re-run; if it persists the target may be rate limiting."),
    "redteam.clean": _e("The red team ran and found nothing.", "A short report is not a clean "
                        "one: only the probed surface was covered.", "Nothing to fix."),
    "redteam.no_surface": _e(
        "Ownership was verified, but no probeable API or Supabase surface was found.",
        "The active phase ran but did not test application endpoints; this is not a clean result.",
        "Pair the source tree with its running instance and ensure its API routes/config are included."),
}

# security.missing_<header>
HEADER_KNOWLEDGE: dict[str, Entry] = {
    "content_security_policy": _e(
        "No Content-Security-Policy header.", "The main structural defence against XSS is absent.",
        "Add a CSP, starting in report-only mode, then tighten it."),
    "strict_transport_security": _e(
        "No HSTS header.", "Browsers can be downgraded to http on a first or stale visit.",
        "Send Strict-Transport-Security: max-age=31536000; includeSubDomains."),
    "x_content_type_options": _e(
        "No X-Content-Type-Options header.", "Browsers may MIME-sniff responses.",
        "Send X-Content-Type-Options: nosniff."),
    "x_frame_options": _e(
        "No X-Frame-Options / frame-ancestors.", "The page can be framed for clickjacking.",
        "Send X-Frame-Options: DENY or a CSP frame-ancestors directive."),
    "referrer_policy": _e(
        "No Referrer-Policy header.", "Full URLs leak to third parties in the Referer header.",
        "Send Referrer-Policy: strict-origin-when-cross-origin."),
}

BUILDER_ENTRY = _e(
    "A fingerprint of a specific AI site builder (Lovable, v0, Bolt, Replit, ...) was found.",
    "Context: builder defaults have characteristic weaknesses (open Supabase tables, "
    "client-side keys).",
    "Nothing to fix by itself; review the security findings with that builder's defaults in mind.")


def lookup(code: str) -> Entry | None:
    """Entry for a finding code, including the dynamically named families."""
    code = (code or "").strip().lower()
    if code in KNOWLEDGE:
        return KNOWLEDGE[code]
    if code.startswith("security.missing_"):
        return HEADER_KNOWLEDGE.get(code.removeprefix("security.missing_"))
    if code.startswith("builder."):
        return BUILDER_ENTRY
    return None


__all__ = ["BUILDER_ENTRY", "HEADER_KNOWLEDGE", "KNOWLEDGE", "Entry", "lookup"]
