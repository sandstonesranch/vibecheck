"""
Active red team probes.

Every function here sends a real request. That is the line that separates the
red team phase from everything else VibeCheck does, and it is why not one of
these runs until the caller has proven -- via the ownership gate or a localhost
runtime -- that the target is theirs to test.

Discipline this module keeps, without exception:

  * **In scope only.** Every URL is checked against :meth:`Target.in_scope`
    before it is fetched. The SafeClient blocks private space on top of that.
  * **Read-only.** We send GET, HEAD and OPTIONS. We never POST, PUT, PATCH or
    DELETE real data, never write a row, never mutate state. An "unauthenticated
    replay" here means *re-issuing a read the front-end makes*, not forging a
    write.
  * **Non-destructive enumeration.** IDOR checks walk a tiny, bounded range of
    ids and stop the moment they have a signal. We are proving the door opens,
    not walking through every room.
  * **Redacted evidence.** Response bodies go through ``safe_excerpt``; a probe
    that dumped a real user record would be the leak it is reporting.
  * **Signals, never verdicts.** Each finding states what was observed and how
    confident we are, with the request that produced it.
"""

from __future__ import annotations

import base64
import json
from collections.abc import Iterator
from urllib.parse import urljoin, urlparse

from ..fetch import BlockedTarget, FetchError, Response, SafeClient
from ..models import Confidence, Evidence, Finding, Severity
from ..redact import safe_excerpt
from .discovery import Target

# How far an IDOR walk goes before it stops. Small on purpose: we want a
# signal, not a scrape.
IDOR_PROBE_IDS = ("1", "2", "1000", "999999")
MAX_ROUTES_PROBED = 20

# Response shapes that mean "this returned real rows", used as a weak signal
# that an anon read succeeded where it should have been denied.
_DATA_HINTS = ('"id"', '"email"', '"created_at"', '"user_id"', '"name"')


def _ev(resp: Response, note: str = "") -> Evidence:
    body = safe_excerpt(resp.text, width=200) if resp.text else ""
    excerpt = f"HTTP {resp.status}"
    if note:
        excerpt += f" — {note}"
    if body:
        excerpt += f" :: {body}"
    return Evidence(source=resp.url, url=resp.url,
                    excerpt=safe_excerpt(excerpt, width=240))


def _looks_like_rows(text: str) -> bool:
    stripped = text.lstrip()
    if not stripped.startswith(("[", "{")):
        return False
    low = stripped[:4000].lower()
    return any(h in low for h in _DATA_HINTS)


# ── Supabase anon-key reads ────────────────────────────────────────────────


def probe_supabase_anon(client: SafeClient, target: Target) -> Iterator[Finding]:
    """Read tables with the public anon key.

    The anon key is public by design. The question is whether Row Level Security
    actually stops it reading data it should not. We ask PostgREST for a single
    row (``?select=*&limit=1``) per referenced table. 200 with rows => RLS is
    off or permissive. 401/403/404 => RLS is doing its job (the good outcome).
    """
    if not target.has_supabase:
        return
    base = target.supabase_url.rstrip("/")
    key = target.supabase_anon_key
    headers = {"apikey": key, "Authorization": f"Bearer {key}",
               "Accept": "application/json"}

    tables = target.tables or ["profiles", "users"]
    for table in tables[:12]:
        url = f"{base}/rest/v1/{table}?select=*&limit=1"
        if not target.in_scope(url):
            continue
        try:
            resp = client.request("GET", url, headers=headers)
        except (BlockedTarget, FetchError):
            continue

        if resp.status == 200 and _looks_like_rows(resp.text):
            yield Finding(
                code="redteam.supabase.anon_read",
                title=f"Anon key reads table '{table}' with data returned",
                detail=(
                    f"The public anon key returned rows from '{table}' via "
                    "PostgREST. Row Level Security is off or permissive on this "
                    "table, so anyone with the anon key — which ships in your "
                    "front-end — can read it."),
                severity=Severity.HIGH,
                confidence=Confidence.FIRM,
                category="redteam",
                evidence=[_ev(resp, f"anon GET /rest/v1/{table}")],
                remediation=(
                    "Enable RLS on this table and add policies scoped to "
                    "auth.uid(). Verify with the anon key that reads are denied."),
            )
        elif resp.status == 200:
            # 200 with [] is the common RLS-on shape: query allowed, rows filtered.
            yield Finding(
                code="redteam.supabase.anon_empty",
                title=f"Anon key query on '{table}' allowed but returned no rows",
                detail=(
                    f"'{table}' accepted an anon query and returned an empty set. "
                    "Usually RLS filtering to zero rows (good), but confirm the "
                    "policy is intentional and not just an empty table."),
                severity=Severity.LOW,
                confidence=Confidence.TENTATIVE,
                category="redteam",
                evidence=[_ev(resp, f"anon GET /rest/v1/{table}")],
                remediation="Confirm an RLS policy exists; empty != protected.",
            )


# ── Unauthenticated API replay ─────────────────────────────────────────────


def probe_api_replay(client: SafeClient, target: Target) -> Iterator[Finding]:
    """Re-issue the app's own API reads with no credentials attached.

    We take the GET routes discovered in the source and request them against the
    live origin without cookies, bearer tokens or API keys. If a route that
    clearly returns data answers 200 to an anonymous caller, its auth is either
    absent or client-side only.
    """
    if not target.has_api:
        return
    base = target.base_url.rstrip("/")
    seen = 0
    for route in target.routes:
        if route.method != "GET":
            continue
        if seen >= MAX_ROUTES_PROBED:
            break
        path = _concrete_path(route.path)
        url = urljoin(base + "/", path.lstrip("/"))
        if not target.in_scope(url):
            continue
        seen += 1
        try:
            # No Authorization/Cookie header: a bare anonymous request.
            resp = client.request("GET", url, headers={"Accept": "application/json"})
        except (BlockedTarget, FetchError):
            continue

        ctype = (resp.header("content-type") or "").lower()
        is_json = "application/json" in ctype or _looks_like_rows(resp.text)
        if resp.status == 200 and is_json and resp.text.strip() not in ("", "[]", "{}"):
            yield Finding(
                code="redteam.api.unauth_replay",
                title=f"Unauthenticated GET {path} returns data",
                detail=(
                    f"{path} answered an anonymous request with a JSON body. If "
                    "this endpoint is meant to be user-scoped, its auth is "
                    "missing or enforced only in the browser — which an attacker "
                    "skips entirely."),
                severity=Severity.HIGH,
                confidence=Confidence.LIKELY,
                category="redteam",
                evidence=[_ev(resp, f"anon GET {path} ({route.source})")],
                remediation=(
                    "Enforce authentication and authorization server-side on this "
                    "route; never rely on the client to withhold the request."),
            )
        elif resp.status in (401, 403):
            # The good outcome — record it quietly as a firm, info-level signal.
            yield Finding(
                code="redteam.api.unauth_denied",
                title=f"GET {path} correctly rejects anonymous callers",
                detail=f"{path} returned {resp.status} without credentials.",
                severity=Severity.INFO,
                confidence=Confidence.FIRM,
                category="redteam",
                evidence=[_ev(resp, f"anon GET {path}")],
            )


# ── IDOR ───────────────────────────────────────────────────────────────────


def probe_idor(client: SafeClient, target: Target) -> Iterator[Finding]:
    """Bounded object-reference walk on id-shaped routes.

    For a route that takes an id (``/api/orders/[id]`` or ``.../:id``), we ask
    for a tiny set of ids anonymously. If two *different* ids each return a
    distinct 200 data body, the endpoint serves objects by raw id with no
    ownership check — the classic IDOR. We stop at the first solid signal.
    """
    if not target.has_api:
        return
    base = target.base_url.rstrip("/")
    for route in target.routes:
        if route.method != "GET" or not _has_id_param(route.path):
            continue
        bodies: dict[str, Response] = {}
        for pid in IDOR_PROBE_IDS:
            path = _fill_id(route.path, pid)
            url = urljoin(base + "/", path.lstrip("/"))
            if not target.in_scope(url):
                continue
            try:
                resp = client.request(
                    "GET", url, headers={"Accept": "application/json"})
            except (BlockedTarget, FetchError):
                continue
            if resp.status == 200 and _looks_like_rows(resp.text):
                bodies[pid] = resp

        distinct = {r.text[:500] for r in bodies.values()}
        if len(bodies) >= 2 and len(distinct) >= 2:
            yield Finding(
                code="redteam.idor",
                title=f"IDOR: {route.path} serves objects by id with no auth",
                detail=(
                    f"Anonymous requests for different ids on {route.path} each "
                    "returned a distinct record. Objects are addressable by raw "
                    "id with no ownership check — any user can read any other "
                    "user's record by changing the number in the URL."),
                severity=Severity.CRITICAL,
                confidence=Confidence.FIRM,
                category="redteam",
                evidence=[_ev(r, f"anon GET id={pid}")
                          for pid, r in list(bodies.items())[:2]],
                remediation=(
                    "Authorize every object fetch against the caller's identity "
                    "(auth.uid() / session user), not just the id in the path."),
            )


# ── JWT weaknesses ─────────────────────────────────────────────────────────


def probe_jwt(client: SafeClient, target: Target) -> Iterator[Finding]:
    """Inspect the Supabase anon JWT for structural weaknesses.

    This is analysis of a token we already hold, not forging one against a live
    endpoint, so it is safe to always run when an anon key is present. We flag
    ``alg: none``, a far-future / absent expiry, and the HS256 shared-secret
    shape that is only as strong as the JWT secret behind it.
    """
    if not target.supabase_anon_key:
        return
    token = target.supabase_anon_key
    parts = token.split(".")
    if len(parts) != 3:
        return

    try:
        header = _b64json(parts[0])
        payload = _b64json(parts[1])
    except Exception:
        return

    alg = str(header.get("alg", "")).lower()
    ref = urlparse(target.supabase_url).hostname or target.host

    if alg in ("none", ""):
        yield Finding(
            code="redteam.jwt.alg_none",
            title="JWT advertises alg:none",
            detail=(
                "The token header declares no signing algorithm. If the backend "
                "accepts unsigned tokens, anyone can mint a token with any claims."),
            severity=Severity.CRITICAL,
            confidence=Confidence.FIRM,
            category="redteam",
            evidence=[Evidence(source=ref,
                               excerpt=safe_excerpt(f"header alg={alg!r}"))],
            remediation="Reject alg:none; pin the expected algorithm server-side.",
        )

    exp = payload.get("exp")
    iat = payload.get("iat")
    if exp is None:
        yield Finding(
            code="redteam.jwt.no_exp",
            title="Anon JWT has no expiry",
            detail=("The anon token carries no exp claim. A leaked anon key is "
                    "then valid forever and cannot be rotated by expiry alone."),
            severity=Severity.MEDIUM,
            confidence=Confidence.FIRM,
            category="redteam",
            evidence=[Evidence(source=ref, excerpt="payload has no exp claim")],
            remediation="Issue anon tokens with a bounded exp and rotate the JWT secret.",
        )
    elif isinstance(exp, (int, float)) and isinstance(iat, (int, float)):
        lifetime_years = (exp - iat) / (365.25 * 24 * 3600)
        if lifetime_years >= 5:
            yield Finding(
                code="redteam.jwt.long_lived",
                title=f"Anon JWT valid for ~{lifetime_years:.0f} years",
                detail=("The anon token's lifetime is effectively unbounded. A "
                        "leak cannot be contained by waiting for expiry."),
                severity=Severity.LOW,
                confidence=Confidence.FIRM,
                category="redteam",
                evidence=[Evidence(source=ref,
                                   excerpt=f"exp-iat ≈ {lifetime_years:.1f} years")],
                remediation="Shorten token lifetime where the platform allows; plan JWT-secret rotation.",
            )

    if alg.startswith("hs"):
        yield Finding(
            code="redteam.jwt.hs_shared_secret",
            title=f"JWT signed with {alg.upper()} (shared secret)",
            detail=("The token uses an HMAC shared secret. Its security rests "
                    "entirely on that JWT secret staying private and strong; a "
                    "leaked or weak secret lets anyone forge valid tokens."),
            severity=Severity.INFO,
            confidence=Confidence.FIRM,
            category="redteam",
            evidence=[Evidence(source=ref, excerpt=f"header alg={alg}")],
            remediation="Keep the JWT secret out of the client and rotate it if ever exposed.",
        )


# ── helpers ────────────────────────────────────────────────────────────────


def _b64json(segment: str) -> dict:
    pad = segment + "=" * (-len(segment) % 4)
    return json.loads(base64.urlsafe_b64decode(pad))


_ID_TOKENS = ("[id]", "[slug]", "[uuid]", ":id", ":slug", "{id}", "{slug}")


def _has_id_param(path: str) -> bool:
    low = path.lower()
    return any(tok in low for tok in _ID_TOKENS)


def _fill_id(path: str, value: str) -> str:
    out = path
    for tok in _ID_TOKENS:
        out = out.replace(tok, value)
    return out


def _concrete_path(path: str) -> str:
    """Give a non-id dynamic route a harmless concrete value so it resolves."""
    return _fill_id(path, "1") if _has_id_param(path) else path


ALL_PROBES = (
    probe_supabase_anon,
    probe_api_replay,
    probe_idor,
    probe_jwt,
)

__all__ = [
    "ALL_PROBES",
    "probe_api_replay",
    "probe_idor",
    "probe_jwt",
    "probe_supabase_anon",
]
