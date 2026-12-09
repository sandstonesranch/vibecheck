"""
Attack-surface discovery for the red team phase.

Before any active probe runs we work out *what* to poke and *where*. Everything
here is still passive: we read the source tree the user already handed us, and
the landing HTML/JS the passive scan already fetched. The output is a small,
concrete :class:`Target` the probes can act on -- a Supabase origin and its
anon key, the API routes the app ships, and the host we are allowed to touch.

Nothing in this module makes a request. The probes do, and only against the
scope recorded here.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from ..inputs.adapters import iter_source_files, read_text
from ..models import SourceBundle

# A Supabase project URL: https://<ref>.supabase.co
SUPABASE_URL = re.compile(r"https://([a-z0-9]{16,})\.supabase\.(?:co|in)")

# The anon key is a JWT whose payload carries "role":"anon". It is public by
# design -- the finding is never "the anon key leaked", it is "the anon key
# can read a table it should not".
JWT = re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")

# REST routes an AI builder tends to ship: Next.js app/pages API handlers,
# Express/Fastify string routes, and fetch() calls to a relative /api path.
NEXT_API_FILE = re.compile(r"(?:^|/)(?:app|pages)/api/(.+?)/route\.[tj]sx?$|"
                           r"(?:^|/)pages/api/(.+?)\.[tj]sx?$")
ROUTE_LITERAL = re.compile(
    r"""(?:app|router|server|fastify)\.(get|post|put|patch|delete)\(\s*['"`](/[^'"`]+)['"`]""",
    re.I)
FETCH_PATH = re.compile(r"""fetch\(\s*['"`](/api/[^'"`?]+)""")

MAX_ROUTES = 40
MAX_TABLES = 25

# Table names an app references through the Supabase client. We keep this
# deliberately shallow: .from("x") / .from('x') is the overwhelming shape.
SUPABASE_FROM = re.compile(r"""\.from\(\s*['"`]([a-zA-Z_][\w]*)['"`]""")

# Postgres system / internal schemas we must never enumerate as "user data".
SYSTEM_TABLES = {"schema_migrations", "spatial_ref_sys"}


@dataclass
class Route:
    method: str
    path: str
    source: str = ""           # file the route was found in

    def key(self) -> tuple[str, str]:
        return (self.method.upper(), self.path)


@dataclass
class Target:
    """Concrete, in-scope attack surface. All of it optional."""

    host: str = ""                     # the one host probes may contact
    base_url: str = ""                 # scheme://host[:port] of the app
    allow_private: bool = False        # localhost / --start runtime
    supabase_url: str = ""
    supabase_anon_key: str = ""
    tables: list[str] = field(default_factory=list)
    routes: list[Route] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def has_supabase(self) -> bool:
        return bool(self.supabase_url and self.supabase_anon_key)

    @property
    def has_api(self) -> bool:
        return bool(self.base_url and self.routes)

    def in_scope(self, url: str) -> bool:
        """A URL is in scope only if its host matches the one we verified.

        Supabase lives on its own host; we add it explicitly when discovered so
        probes can read it, and nothing else."""
        host = (urlparse(url).hostname or "").lower().strip(".")
        if not host:
            return False
        allowed = {self.host}
        if self.supabase_url:
            sb = (urlparse(self.supabase_url).hostname or "").lower().strip(".")
            if sb:
                allowed.add(sb)
        return host in allowed


def _anon_key_from(text: str) -> str:
    """Pick the anon JWT out of text. Prefer one whose payload says role=anon."""
    import base64
    import json

    best = ""
    for match in JWT.finditer(text):
        token = match.group(0)
        parts = token.split(".")
        if len(parts) != 3:
            continue
        try:
            pad = parts[1] + "=" * (-len(parts[1]) % 4)
            payload = json.loads(base64.urlsafe_b64decode(pad))
        except Exception:  # noqa: S112 - malformed token: not a candidate
            continue
        role = str(payload.get("role", "")).lower()
        if role == "anon":
            return token
        if role == "service_role":
            # service_role is a critical leak but the wrong key for RLS probing;
            # skip it here, security.secrets already reports it.
            continue
        if not best:
            best = token
    return best


def discover(
    bundle: SourceBundle,
    *,
    landing_html: str = "",
    host: str = "",
    base_url: str = "",
    allow_private: bool = False,
) -> Target:
    target = Target(host=host.lower().strip("."), base_url=base_url,
                    allow_private=allow_private)

    corpus: list[str] = []
    if landing_html:
        corpus.append(landing_html)

    if bundle.root:
        root = Path(bundle.root)
        for path in iter_source_files(root):
            suffix = path.suffix.lower()
            if suffix not in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
                              ".env", ".json", ".html", ".svelte", ".vue", ".astro"}:
                continue
            text = read_text(path)
            if not text:
                continue
            corpus.append(text)
            rel = str(path.relative_to(root))
            _routes_from_file(rel, text, target)

    blob = "\n".join(corpus)

    sb = SUPABASE_URL.search(blob)
    if sb:
        target.supabase_url = sb.group(0)
        target.supabase_anon_key = _anon_key_from(blob)

    for match in SUPABASE_FROM.finditer(blob):
        name = match.group(1)
        if name in SYSTEM_TABLES or name in target.tables:
            continue
        target.tables.append(name)
        if len(target.tables) >= MAX_TABLES:
            break

    # De-dupe routes by (method, path), keep order.
    seen: set[tuple[str, str]] = set()
    unique: list[Route] = []
    for route in target.routes:
        if route.key() in seen:
            continue
        seen.add(route.key())
        unique.append(route)
        if len(unique) >= MAX_ROUTES:
            break
    target.routes = unique

    if not target.has_supabase and not target.has_api:
        target.notes.append(
            "no Supabase project or API routes found in the material provided; "
            "red team had nothing concrete to probe")
    return target


def _routes_from_file(rel: str, text: str, target: Target) -> None:
    m = NEXT_API_FILE.search(rel.replace("\\", "/"))
    if m:
        seg = m.group(1) or m.group(2) or ""
        # [id] / [slug] dynamic segments become a concrete probe value later.
        path = "/api/" + seg.strip("/")
        for method in ("GET", "POST"):
            if f'export async function {method}' in text or \
               f'export function {method}' in text or \
               ("export default" in text and method == "GET"):
                target.routes.append(Route(method=method, path=path, source=rel))
        if not any(r.source == rel for r in target.routes):
            target.routes.append(Route(method="GET", path=path, source=rel))

    for method, path in ROUTE_LITERAL.findall(text):
        target.routes.append(Route(method=method.upper(), path=path, source=rel))

    for path in FETCH_PATH.findall(text):
        target.routes.append(Route(method="GET", path=path, source=rel))


__all__ = ["Route", "Target", "discover"]
