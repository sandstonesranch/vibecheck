"""
Passive security checks. Nothing here sends anything a normal visitor would not.

Two halves:

  * **Live** -- response headers, cookie flags, CORS, TLS, and a small list of
    paths that should never be public (``.env``, ``.git/config``, source maps).
    Reading a published URL is not an attack; everything active lives in
    ``redteam/`` behind ownership verification.
  * **Static** -- the same secret scan over a source tree, plus the things that
    bite generated apps specifically: Supabase tables created without row-level
    security, and client bundles carrying service-role keys.

Secrets are redacted at the point of capture. No raw credential ever reaches a
Finding, a report, or a log line.
"""

from __future__ import annotations

import re
import socket
import ssl
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlparse

from ..fetch import FetchError, Response, SafeClient
from ..inputs.adapters import iter_source_files, read_text
from ..models import Confidence, Evidence, Finding, Severity, SourceBundle
from ..redact import find_secrets, safe_excerpt

# Paths that are a problem purely by existing.
EXPOSED_PATHS = (
    ("/.env", Severity.CRITICAL, "Environment file"),
    ("/.env.local", Severity.CRITICAL, "Local environment file"),
    ("/.env.production", Severity.CRITICAL, "Production environment file"),
    ("/.git/config", Severity.HIGH, "Git repository config"),
    ("/.git/HEAD", Severity.HIGH, "Git repository metadata"),
    ("/config.json", Severity.MEDIUM, "Config file"),
    ("/.DS_Store", Severity.LOW, "macOS directory index"),
    ("/backup.sql", Severity.CRITICAL, "Database dump"),
    ("/.aws/credentials", Severity.CRITICAL, "AWS credentials"),
    ("/server.js.map", Severity.MEDIUM, "Server source map"),
)

SECURITY_HEADERS = {
    "content-security-policy": (Severity.MEDIUM,
        "No Content-Security-Policy. The main structural defence against XSS is absent."),
    "strict-transport-security": (Severity.MEDIUM,
        "No HSTS. Browsers may be downgraded to http on a first or stale visit."),
    "x-content-type-options": (Severity.LOW,
        "No X-Content-Type-Options: nosniff. Browsers may MIME-sniff responses."),
    "x-frame-options": (Severity.LOW,
        "No X-Frame-Options or frame-ancestors. The page can be framed for clickjacking."),
    "referrer-policy": (Severity.LOW,
        "No Referrer-Policy. Full URLs leak to third parties in the Referer header."),
}


# ── Live checks ───────────────────────────────────────────────────────────


def check_headers(response: Response) -> list[Finding]:
    findings: list[Finding] = []
    url = response.url

    for header, (severity, detail) in SECURITY_HEADERS.items():
        if header in response.headers:
            continue
        if header == "x-frame-options":
            csp = response.headers.get("content-security-policy", "")
            if "frame-ancestors" in csp:
                continue
        findings.append(Finding(
            code=f"security.missing_{header.replace('-', '_')}",
            title=f"Missing {header}",
            detail=detail, severity=severity, category="security",
            confidence=Confidence.FIRM,
            evidence=[Evidence(source=f"headers of {url}", url=url,
                               excerpt=f"{header} not present")],
            remediation=f"Set {header} at the edge or in the framework config.",
        ))

    powered = response.header("x-powered-by") or response.header("server")
    if powered and re.search(r"\d", powered):
        findings.append(Finding(
            code="security.version_disclosure",
            title="Server advertises its exact software version",
            detail="Version numbers in response headers let attackers match known CVEs instantly.",
            severity=Severity.LOW, category="security", confidence=Confidence.FIRM,
            evidence=[Evidence(source="headers", url=url, excerpt=powered)],
            remediation="Strip or generalise the Server / X-Powered-By header.",
        ))

    acao = response.header("access-control-allow-origin")
    acac = (response.header("access-control-allow-credentials") or "").lower()
    if acao == "*" and acac == "true":
        findings.append(Finding(
            code="security.cors_wildcard_credentials",
            title="CORS allows any origin *and* credentials",
            detail=("Access-Control-Allow-Origin: * with Allow-Credentials: true lets any "
                    "site read authenticated responses. Browsers reject this combination, "
                    "but its presence means the CORS config was never thought through."),
            severity=Severity.HIGH, category="security", confidence=Confidence.FIRM,
            evidence=[Evidence(source="headers", url=url,
                               excerpt=f"ACAO: {acao}; ACAC: {acac}")],
            remediation="Echo a specific allowed origin, never '*' with credentials.",
        ))
    elif acao == "*":
        findings.append(Finding(
            code="security.cors_wildcard",
            title="CORS allows any origin",
            detail="Fine for public read-only data; a problem if any response is user-specific.",
            severity=Severity.LOW, category="security",
            evidence=[Evidence(source="headers", url=url, excerpt=f"ACAO: {acao}")],
            remediation="If your API data is public and read-only, Access-Control-Allow-Origin: * is acceptable. If any response is specific to a signed-in user, replace '*' with your own domains only (for example https://app.yoursite.com).",
                
        ))

    for raw in _set_cookie_values(response):
        name = raw.split("=", 1)[0].strip()
        low = raw.lower()
        missing = [flag for flag in ("httponly", "secure") if flag not in low]
        if "samesite" not in low:
            missing.append("samesite")
        if missing:
            findings.append(Finding(
                code="security.cookie_flags",
                title=f"Cookie '{name}' missing {', '.join(missing)}",
                detail=("Session cookies without HttpOnly are readable by any script on "
                        "the page; without Secure they can travel in clear text; without "
                        "SameSite they ride along on cross-site requests."),
                severity=Severity.MEDIUM if "httponly" in missing else Severity.LOW,
                category="security", confidence=Confidence.FIRM,
                evidence=[Evidence(source="set-cookie", url=url,
                                   excerpt=safe_excerpt(raw))],
                remediation="Set HttpOnly; Secure; SameSite=Lax on session cookies.",
            ))

    return findings


def _set_cookie_values(response: Response) -> list[str]:
    raw = response.headers.get("set-cookie")
    if not raw:
        return []
    # Split on commas that start a new cookie pair, not ones inside Expires=.
    return [c.strip() for c in re.split(r",(?=\s*[A-Za-z0-9_\-]+\s*=)", raw) if c.strip()]


def check_exposed_paths(client: SafeClient, base_url: str) -> list[Finding]:
    """GET a short list of paths that should never be served."""
    findings: list[Finding] = []
    origin = f"{urlparse(base_url).scheme}://{urlparse(base_url).netloc}"

    for path, severity, label in EXPOSED_PATHS:
        try:
            response = client.get(f"{origin}{path}", max_bytes=16384)
        except FetchError:
            continue
        if response.status != 200:
            continue
        body = response.text.strip()
        if not body or _looks_like_spa_fallback(body):
            continue

        secrets = find_secrets(body)
        detail = f"{label} is publicly readable at {path}."
        severity_final = severity
        if secrets:
            detail += (f" It contains {len(secrets)} credential-shaped value(s): "
                       + ", ".join(sorted({s.label for s in secrets})) + ".")
            severity_final = Severity.CRITICAL

        findings.append(Finding(
            code="security.exposed_file",
            title=f"{label} exposed at {path}",
            detail=detail, severity=severity_final, category="security",
            confidence=Confidence.FIRM,
            evidence=[Evidence(source=path, url=response.url,
                               excerpt=safe_excerpt(body, width=200))],
            remediation=f"Block {path} at the web server and rotate anything it revealed.",
        ))
    return findings


def _looks_like_spa_fallback(body: str) -> bool:
    """Single-page apps answer 200 + index.html for everything."""
    head = body[:400].lower()
    return "<!doctype html" in head or "<html" in head


def check_tls(host: str, port: int = 443) -> list[Finding]:
    """Certificate expiry and hostname validity. No handshake tampering."""
    findings: list[Finding] = []
    try:
        context = ssl.create_default_context()
        with (
            socket.create_connection((host, port), timeout=10) as sock,
            context.wrap_socket(sock, server_hostname=host) as tls,
        ):
            cert = tls.getpeercert()
            version = tls.version()
    except ssl.SSLCertVerificationError as exc:
        return [Finding(
            code="security.tls_invalid",
            title="TLS certificate does not validate",
            detail=f"Verification failed: {exc.verify_message or exc}",
            severity=Severity.HIGH, category="security", confidence=Confidence.FIRM,
            evidence=[Evidence(source=f"tls://{host}", excerpt=str(exc)[:160])],
            remediation="Renew or replace the certificate, and make sure the full chain is served (domain certificate plus intermediates). Then test the result at ssllabs.com/ssltest.",
        )]
    except (OSError, ssl.SSLError) as exc:
        return [Finding(
            code="security.tls_unreachable",
            title="Could not complete a TLS handshake",
            detail=str(exc)[:200], severity=Severity.INFO, category="security",
            confidence=Confidence.TENTATIVE,
            evidence=[Evidence(source=f"tls://{host}", excerpt=str(exc)[:160])],
            remediation="Check the server is listening for TLS on this port and reachable from the internet (firewall/security group), then retest. If the site only recently launched, wait for DNS and certificates to settle and scan again.",
        )]

    if version in ("TLSv1", "TLSv1.1"):
        findings.append(Finding(
            code="security.tls_old_version",
            title=f"Negotiated {version}",
            detail="TLS below 1.2 is deprecated and disabled in current browsers.",
            severity=Severity.MEDIUM, category="security", confidence=Confidence.FIRM,
            evidence=[Evidence(source=f"tls://{host}", excerpt=version or "")],
            remediation="Turn off TLS 1.0/1.1 on the server and allow only TLS 1.2 or newer (in nginx: ssl_protocols TLSv1.2 TLSv1.3;). Modern browsers no longer accept the old versions.",
        ))

    not_after = (cert or {}).get("notAfter")
    if not_after:
        try:
            expires = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=UTC)
        except ValueError:
            expires = None
        if expires:
            days = (expires - datetime.now(UTC)).days
            if days < 0:
                findings.append(Finding(
                    code="security.tls_expired",
                    title=f"TLS certificate expired {abs(days)} days ago",
                    detail="Visitors see a full-page browser warning.",
                    severity=Severity.CRITICAL, category="security",
                    confidence=Confidence.FIRM,
                    evidence=[Evidence(source=f"tls://{host}", excerpt=f"notAfter {not_after}")],
                    remediation="Renew the certificate immediately (most hosts do this automatically with Let's Encrypt — check why renewal stopped), then reload the web server so it picks up the new certificate.",
                ))
            elif days < 14:
                findings.append(Finding(
                    code="security.tls_expiring",
                    title=f"TLS certificate expires in {days} days",
                    detail="Check that automatic renewal is actually running.",
                    severity=Severity.MEDIUM, category="security",
                    confidence=Confidence.FIRM,
                    evidence=[Evidence(source=f"tls://{host}", excerpt=f"notAfter {not_after}")],
                    remediation="Renew the certificate now and check that automatic renewal is actually running (for example a working certbot timer), so the next expiry does not take the site down.",
                ))
    return findings


# ── Static checks ─────────────────────────────────────────────────────────


CLIENT_FILE_HINTS = re.compile(
    r"(?:^|/)(?:src|app|pages|components|public|static|dist|build)/", re.I)

SUPABASE_SERVICE_KEY = re.compile(
    r"(?i)(?:SUPABASE_SERVICE_ROLE_KEY|service_role)\s*[:=]\s*['\"]?(eyJ[\w\-.]{30,})")

CREATE_TABLE = re.compile(
    r"create\s+table\s+(?:if\s+not\s+exists\s+)?[\"`]?(?:public\.)?[\"`]?(\w+)", re.I)
ENABLE_RLS = re.compile(
    r"alter\s+table\s+[\"`]?(?:public\.)?[\"`]?(\w+)[\"`]?\s+enable\s+row\s+level\s+security", re.I)


def scan_source_secrets(bundle: SourceBundle) -> list[Finding]:
    """Credential scan over a source tree, with client-side exposure called out."""
    if not bundle.root:
        return []
    root = Path(bundle.root)
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()

    for path in iter_source_files(root, limit=5000):
        if path.suffix.lower() in {".png", ".jpg", ".jpeg", ".gif", ".webp",
                                   ".ico", ".woff", ".woff2", ".ttf", ".pdf",
                                   ".mp4", ".zip", ".lock"}:
            continue
        text = read_text(path)
        if not text:
            continue
        rel = str(path.relative_to(root))
        in_client = bool(CLIENT_FILE_HINTS.search(f"/{rel}"))
        gitignored = rel.startswith(".env") and (root / ".gitignore").exists() and \
            ".env" in read_text(root / ".gitignore")

        for hit in find_secrets(text):
            if hit.likely_placeholder:
                continue
            key = (hit.kind, hit.redacted)
            if key in seen:
                continue
            seen.add(key)
            line = text.count("\n", 0, hit.start) + 1

            severity = Severity.HIGH
            detail = f"{hit.label} found in {rel}."
            if in_client:
                severity = Severity.CRITICAL
                detail += (" This path is bundled and shipped to the browser, so the "
                           "value is public to anyone who opens devtools.")
            elif gitignored:
                severity = Severity.MEDIUM
                detail += " The file appears to be gitignored, so it may be local-only."

            findings.append(Finding(
                code="security.secret_in_source",
                title=f"{hit.label} in {rel}",
                detail=detail, severity=severity, category="security",
                confidence=Confidence.FIRM if hit.entropy > 3.5 else Confidence.LIKELY,
                evidence=[Evidence(source=rel, line=line,
                                   excerpt=f"{hit.label}: {hit.redacted}")],
                remediation="Rotate the credential, then move it server-side.",
            ))
        if len(findings) >= 60:
            break

    # Supabase service-role key anywhere near client code is game over.
    for path in iter_source_files(root, limit=3000):
        if path.suffix.lower() not in {".js", ".jsx", ".ts", ".tsx", ".env",
                                       ".mjs", ".svelte", ".vue", ".astro"}:
            continue
        text = read_text(path)
        if not text or not SUPABASE_SERVICE_KEY.search(text):
            continue
        rel = str(path.relative_to(root))
        if CLIENT_FILE_HINTS.search(f"/{rel}"):
            findings.append(Finding(
                code="security.supabase_service_key_client",
                title=f"Supabase service-role key in client code ({rel})",
                detail=("The service-role key bypasses row-level security entirely. "
                        "In a client bundle it hands every row of every table to anyone."),
                severity=Severity.CRITICAL, category="security",
                confidence=Confidence.FIRM,
                evidence=[Evidence(source=rel, excerpt="service_role key present (redacted)")],
                remediation="Rotate the key immediately and move all privileged calls server-side.",
            ))

    return findings


def scan_supabase_rls(bundle: SourceBundle) -> list[Finding]:
    """CREATE TABLE without a matching ENABLE ROW LEVEL SECURITY."""
    if not bundle.root:
        return []
    root = Path(bundle.root)
    created: dict[str, tuple[str, int]] = {}
    protected: set[str] = set()

    for path in iter_source_files(root, limit=3000):
        if path.suffix.lower() != ".sql":
            continue
        text = read_text(path)
        if not text:
            continue
        rel = str(path.relative_to(root))
        for match in CREATE_TABLE.finditer(text):
            table = match.group(1).lower()
            line = text.count("\n", 0, match.start()) + 1
            created.setdefault(table, (rel, line))
        for match in ENABLE_RLS.finditer(text):
            protected.add(match.group(1).lower())

    unprotected = {t: loc for t, loc in created.items() if t not in protected}
    if not unprotected:
        return []

    return [Finding(
        code="security.supabase_table_without_rls",
        title=f"{len(unprotected)} Supabase table(s) created without row-level security",
        detail=("A table with RLS disabled is readable, and often writable, by anyone "
                "holding the anon key -- which ships in the browser bundle by design. "
                "This is the single most common way vibe-coded Supabase apps leak data."),
        severity=Severity.CRITICAL, category="security", confidence=Confidence.FIRM,
        evidence=[Evidence(source=loc[0], line=loc[1],
                           excerpt=f"CREATE TABLE {table} with no ENABLE ROW LEVEL SECURITY")
                  for table, loc in list(unprotected.items())[:8]],
        remediation=("ALTER TABLE <t> ENABLE ROW LEVEL SECURITY, then add explicit "
                     "policies. Verify by querying with the anon key."),
    )]


__all__ = [
    "check_exposed_paths",
    "check_headers",
    "check_tls",
    "scan_source_secrets",
    "scan_supabase_rls",
]
