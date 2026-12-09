"""
Red team phase.

Two things are on trial here:

  1. **The gate.** Active probes must never run without proof the target is the
     caller's -- ownership verified, or a localhost runtime they started. The
     gate fails closed; these tests hold it to that.
  2. **The probes.** Given a proven target, each probe turns a real weakness
     into the right finding, and a safe target into silence (or an info-level
     "this was denied").

No live network: a fake client answers requests deterministically, so the
suite is CI-safe and the probes are tested against known-shaped responses.
"""

from __future__ import annotations

import base64
import json
import time

import pytest

from vibecheck.fetch import Response
from vibecheck.inputs import adapters
from vibecheck.models import Capability, Severity, SourceBundle
from vibecheck.redteam import authorised, run_redteam
from vibecheck.redteam.discovery import Route, Target, discover
from vibecheck.redteam.probes import (
    probe_api_replay,
    probe_idor,
    probe_jwt,
    probe_supabase_anon,
)

# ── fakes ──────────────────────────────────────────────────────────────────


def _anon_jwt(*, alg="HS256", exp_delta=3600, role="anon", with_exp=True):
    def seg(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    now = int(time.time())
    payload = {"role": role, "iat": now}
    if with_exp:
        payload["exp"] = now + exp_delta
    return f"{seg({'alg': alg, 'typ': 'JWT'})}.{seg(payload)}.{'a' * 43}"


class FakeClient:
    """Answers request() from a {(method, path): Response} routing table."""

    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def request(self, method, url, *, headers=None, content=None, max_bytes=None):
        from urllib.parse import urlparse
        path = urlparse(url).path
        self.calls.append((method, url, headers or {}))
        resp = self.routes.get((method, path))
        if resp is None:
            return Response(url=url, status=404, headers={}, text="", content=b"")
        return resp

    def close(self):
        pass


def _json_resp(url, status, body):
    text = json.dumps(body)
    return Response(url=url, status=status,
                    headers={"content-type": "application/json"},
                    text=text, content=text.encode())


# ── the gate ────────────────────────────────────────────────────────────────


def test_gate_refuses_without_ownership(monkeypatch):
    b = SourceBundle(kind="url", label="x", live_url="https://example.test",
                     base_host="example.test", capabilities={Capability.LIVE_URL})
    allowed, _, reason = authorised(b)
    assert allowed is False
    assert "ownership not proven" in reason


def test_gate_allows_verified_ownership():
    b = SourceBundle(kind="url", label="x", live_url="https://example.test",
                     base_host="example.test",
                     capabilities={Capability.LIVE_URL,
                                   Capability.OWNERSHIP_VERIFIED})
    allowed, allow_private, _ = authorised(b)
    assert allowed is True
    assert allow_private is False       # a real remote host, not localhost


def test_gate_allows_localhost_runtime():
    b = SourceBundle(kind="url", label="x", live_url="http://localhost:3000",
                     base_host="localhost",
                     capabilities={Capability.LIVE_URL, Capability.RUNTIME})
    allowed, allow_private, _ = authorised(b)
    assert allowed is True
    assert allow_private is True


def test_gate_refuses_runtime_on_remote_host():
    """A runtime capability on a non-local host still needs proven ownership."""
    b = SourceBundle(kind="url", label="x", live_url="https://notmine.test",
                     base_host="notmine.test",
                     capabilities={Capability.LIVE_URL, Capability.RUNTIME})
    allowed, _, reason = authorised(b)
    assert allowed is False
    assert "not localhost" in reason


def test_run_redteam_requires_opt_in():
    b = SourceBundle(kind="url", label="x", live_url="https://example.test",
                     base_host="example.test",
                     capabilities={Capability.LIVE_URL,
                                   Capability.OWNERSHIP_VERIFIED})
    result = run_redteam(b, opted_in=False)
    assert result.ran is False
    assert "opt-in" in result.skip_reason


def test_run_redteam_blocks_unowned_even_when_opted_in():
    b = SourceBundle(kind="url", label="x", live_url="https://example.test",
                     base_host="example.test", capabilities={Capability.LIVE_URL})
    result = run_redteam(b, opted_in=True)
    assert result.ran is False
    assert "ownership not proven" in result.skip_reason


# ── discovery ────────────────────────────────────────────────────────────────


def test_discover_finds_supabase_tables_and_routes(tmp_path):
    root = tmp_path / "app"
    (root / "src").mkdir(parents=True)
    tok = _anon_jwt()
    (root / "src" / "db.js").write_text(
        f'const url="https://abcdefghijklmnop.supabase.co";'
        f'const key="{tok}";'
        f'supabase.from("profiles").select("*");'
        f'supabase.from("orders").select("id");'
        f'app.get("/api/orders/:id", h);'
        f'fetch("/api/me");'
    )
    bundle = SourceBundle(kind="path", label="app", root=str(root),
                          capabilities={Capability.SOURCE})
    target = discover(bundle, host="app.test", base_url="https://app.test")
    assert target.supabase_url == "https://abcdefghijklmnop.supabase.co"
    assert target.supabase_anon_key == tok
    assert "profiles" in target.tables and "orders" in target.tables
    paths = {r.path for r in target.routes}
    assert "/api/orders/:id" in paths
    assert "/api/me" in paths


def test_target_scope_allows_only_host_and_supabase():
    t = Target(host="app.test", supabase_url="https://db.supabase.co")
    assert t.in_scope("https://app.test/api/x") is True
    assert t.in_scope("https://db.supabase.co/rest/v1/profiles") is True
    assert t.in_scope("https://evil.test/steal") is False


def test_discover_notes_when_nothing_to_probe(tmp_path):
    root = tmp_path / "empty"
    root.mkdir()
    bundle = SourceBundle(kind="path", label="empty", root=str(root),
                          capabilities={Capability.SOURCE})
    target = discover(bundle, host="empty.test")
    assert target.notes
    assert not target.has_supabase and not target.has_api


# ── probes: supabase anon reads ──────────────────────────────────────────────


def test_anon_read_with_rows_is_high():
    base = "https://db.supabase.co"
    target = Target(host="app.test", supabase_url=base,
                    supabase_anon_key=_anon_jwt(), tables=["profiles"])
    client = FakeClient({
        ("GET", "/rest/v1/profiles"):
            _json_resp(f"{base}/rest/v1/profiles", 200,
                       [{"id": 1, "email": "a@b.test"}]),
    })
    findings = list(probe_supabase_anon(client, target))
    assert any(f.code == "redteam.supabase.anon_read"
               and f.severity == Severity.HIGH for f in findings)


def test_anon_read_denied_is_not_high():
    base = "https://db.supabase.co"
    target = Target(host="app.test", supabase_url=base,
                    supabase_anon_key=_anon_jwt(), tables=["payments"])
    client = FakeClient({
        ("GET", "/rest/v1/payments"):
            Response(url=f"{base}/rest/v1/payments", status=401, headers={},
                     text='{"message":"permission denied"}',
                     content=b'{"message":"permission denied"}'),
    })
    findings = list(probe_supabase_anon(client, target))
    assert not any(f.severity == Severity.HIGH for f in findings)


def test_anon_read_evidence_is_redacted():
    """A probe must never echo a live secret into evidence."""
    base = "https://db.supabase.co"
    leak = "sk_live_51H8xQ2KpLmNvRtYuIoP"
    target = Target(host="app.test", supabase_url=base,
                    supabase_anon_key=_anon_jwt(), tables=["profiles"])
    client = FakeClient({
        ("GET", "/rest/v1/profiles"):
            _json_resp(f"{base}/rest/v1/profiles", 200,
                       [{"id": 1, "email": "a@b.test", "secret": leak}]),
    })
    findings = list(probe_supabase_anon(client, target))
    blob = " ".join(e.excerpt for f in findings for e in f.evidence)
    assert leak not in blob


# ── probes: unauthenticated replay ───────────────────────────────────────────


def test_unauth_replay_returning_data_is_high():
    base = "https://app.test"
    target = Target(host="app.test", base_url=base,
                    routes=[Route("GET", "/api/orders", "app.js")])
    client = FakeClient({
        ("GET", "/api/orders"):
            _json_resp(f"{base}/api/orders", 200, [{"id": 1, "total": 42}]),
    })
    findings = list(probe_api_replay(client, target))
    assert any(f.code == "redteam.api.unauth_replay"
               and f.severity == Severity.HIGH for f in findings)
    # It sent no Authorization header.
    assert all("Authorization" not in h for _, _, h in client.calls)


def test_unauth_replay_rejected_is_info():
    base = "https://app.test"
    target = Target(host="app.test", base_url=base,
                    routes=[Route("GET", "/api/orders", "app.js")])
    client = FakeClient({
        ("GET", "/api/orders"):
            Response(url=f"{base}/api/orders", status=401, headers={}, text="",
                     content=b""),
    })
    findings = list(probe_api_replay(client, target))
    assert any(f.code == "redteam.api.unauth_denied"
               and f.severity == Severity.INFO for f in findings)


# ── probes: IDOR ─────────────────────────────────────────────────────────────


def test_idor_distinct_objects_is_critical():
    base = "https://app.test"
    target = Target(host="app.test", base_url=base,
                    routes=[Route("GET", "/api/orders/:id", "app.js")])
    client = FakeClient({
        ("GET", "/api/orders/1"):
            _json_resp(f"{base}/api/orders/1", 200, {"id": 1, "user_id": 1}),
        ("GET", "/api/orders/2"):
            _json_resp(f"{base}/api/orders/2", 200, {"id": 2, "user_id": 2}),
    })
    findings = list(probe_idor(client, target))
    assert any(f.code == "redteam.idor"
               and f.severity == Severity.CRITICAL for f in findings)


def test_idor_same_or_denied_is_quiet():
    base = "https://app.test"
    target = Target(host="app.test", base_url=base,
                    routes=[Route("GET", "/api/orders/:id", "app.js")])
    client = FakeClient({
        ("GET", "/api/orders/1"):
            Response(url=f"{base}/api/orders/1", status=403, headers={}, text="",
                     content=b""),
        ("GET", "/api/orders/2"):
            Response(url=f"{base}/api/orders/2", status=403, headers={}, text="",
                     content=b""),
    })
    findings = list(probe_idor(client, target))
    assert not any(f.code == "redteam.idor" for f in findings)


# ── probes: JWT ──────────────────────────────────────────────────────────────


def test_jwt_alg_none_is_critical():
    target = Target(host="app.test", supabase_url="https://db.supabase.co",
                    supabase_anon_key=_anon_jwt(alg="none"))
    findings = list(probe_jwt(None, target))
    assert any(f.code == "redteam.jwt.alg_none"
               and f.severity == Severity.CRITICAL for f in findings)


def test_jwt_missing_exp_is_flagged():
    target = Target(host="app.test", supabase_url="https://db.supabase.co",
                    supabase_anon_key=_anon_jwt(with_exp=False))
    findings = list(probe_jwt(None, target))
    assert any(f.code == "redteam.jwt.no_exp" for f in findings)


def test_jwt_long_lived_is_flagged():
    target = Target(host="app.test", supabase_url="https://db.supabase.co",
                    supabase_anon_key=_anon_jwt(exp_delta=10 * 365 * 24 * 3600))
    findings = list(probe_jwt(None, target))
    assert any(f.code == "redteam.jwt.long_lived" for f in findings)


# ── adapter wiring ───────────────────────────────────────────────────────────


def test_from_url_localhost_allowed_only_with_allow_private():
    from vibecheck.fetch import BlockedTarget
    with pytest.raises(BlockedTarget):
        adapters.from_url("http://localhost:3000")
    bundle = adapters.from_url("http://localhost:3000", allow_private=True)
    assert Capability.LIVE_URL in bundle.capabilities
