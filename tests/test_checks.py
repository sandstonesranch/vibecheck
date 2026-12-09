"""Check behaviour against the two fixture apps."""

from __future__ import annotations

from vibecheck.checks import honesty, security, stack, vibe
from vibecheck.inputs import adapters
from vibecheck.models import Capability, Severity
from vibecheck.orchestrator import scan
from vibecheck.redact import find_secrets, redact, safe_excerpt

# ── redaction ────────────────────────────────────────────────────────────


def test_secrets_are_never_returned_raw():
    text = 'const k = "sk_live_51H8xQ2KpLmNvRtYuIoP"'
    hits = find_secrets(text)
    assert hits, "expected the Stripe key to be detected"
    for hit in hits:
        assert "51H8xQ2KpLmNvRtYuIoPaSdFgHjKlZxCvBnM" not in hit.redacted
        assert "chars)" in hit.redacted


def test_redact_rewrites_in_place():
    text = "AWS=AKIAIOSFODNN7EXAMPLE and gh=ghp_" + "a" * 36
    out = redact(text)
    assert "AKIAIOSFODNN7EXAMPLE" not in out
    assert "ghp_" + "a" * 36 not in out


def test_placeholders_are_flagged_as_such():
    hits = find_secrets('api_key = "your-api-key-here-xxxxxxxx"')
    assert all(h.likely_placeholder for h in hits) or not hits


def test_safe_excerpt_redacts_and_truncates():
    out = safe_excerpt("token = 'ghp_" + "b" * 36 + "'" + " padding" * 60)
    assert "ghp_" + "b" * 36 not in out
    assert len(out) <= 160


# ── stack ────────────────────────────────────────────────────────────────


def test_builder_fingerprint_detected(vibed_app):
    bundle = adapters.from_path(str(vibed_app))
    detected, findings = stack.detect(bundle)
    assert "Lovable" in detected.get("builder", [])
    assert "Next.js" in detected.get("framework", [])
    assert "Supabase" in detected.get("backend", [])
    assert any(f.code.startswith("builder.") for f in findings)


def test_careful_app_has_no_builder(careful_app):
    bundle = adapters.from_path(str(careful_app))
    detected, _ = stack.detect(bundle)
    assert not detected.get("builder")


# ── vibe scoring ─────────────────────────────────────────────────────────


def test_vibed_app_scores_higher_than_careful(vibed_app, careful_app):
    vibed_bundle = adapters.from_path(str(vibed_app))
    careful_bundle = adapters.from_path(str(careful_app))
    vibed_score, vibed_band, _ = vibe.score(vibed_bundle, builder_detected=True)
    careful_score, _, _ = vibe.score(careful_bundle, builder_detected=False)
    assert vibed_score >= 70, f"expected heavy signals, got {vibed_score}"
    assert careful_score < 30, f"expected few signals, got {careful_score}"
    assert vibed_band == "Heavy vibe signals"


def test_vibe_signals_all_carry_evidence(vibed_app):
    bundle = adapters.from_path(str(vibed_app))
    _, _, findings = vibe.score(bundle, builder_detected=True)
    assert findings
    for finding in findings:
        assert finding.evidence, f"{finding.code} has no evidence"


def test_specific_vibe_signals_fire(vibed_app):
    bundle = adapters.from_path(str(vibed_app))
    codes = {s.code for s in vibe.collect_signals(bundle)}
    assert "vibe.agent_artefacts" in codes
    assert "vibe.no_lockfile" in codes
    assert "vibe.no_tests" in codes
    assert "vibe.boilerplate_copy" in codes
    assert "vibe.tailwind_density" in codes


def test_careful_app_avoids_hygiene_signals(careful_app):
    bundle = adapters.from_path(str(careful_app))
    codes = {s.code for s in vibe.collect_signals(bundle)}
    assert "vibe.no_lockfile" not in codes
    assert "vibe.no_tests" not in codes
    assert "vibe.agent_artefacts" not in codes


# ── honesty ──────────────────────────────────────────────────────────────


def test_honesty_finds_stubs(vibed_app):
    bundle = adapters.from_path(str(vibed_app))
    codes = {f.code for f in honesty.scan_source(bundle)}
    assert "honesty.not_implemented" in codes
    assert "honesty.mock_data" in codes
    assert "honesty.dead_links" in codes
    assert "honesty.work_markers" in codes


def test_honesty_quiet_on_careful_app(careful_app):
    bundle = adapters.from_path(str(careful_app))
    codes = {f.code for f in honesty.scan_source(bundle)}
    assert "honesty.not_implemented" not in codes
    assert "honesty.mock_data" not in codes


# ── security (static) ────────────────────────────────────────────────────


def test_supabase_tables_without_rls_are_critical(vibed_app):
    bundle = adapters.from_path(str(vibed_app))
    findings = security.scan_supabase_rls(bundle)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity is Severity.CRITICAL
    sources = " ".join(e.excerpt for e in finding.evidence)
    assert "profiles" in sources and "payments" in sources
    assert "audit_log" not in sources, "audit_log has RLS enabled and must not be flagged"


def test_rls_check_silent_when_protected(careful_app):
    bundle = adapters.from_path(str(careful_app))
    assert security.scan_supabase_rls(bundle) == []


def test_client_side_secret_is_critical(vibed_app):
    bundle = adapters.from_path(str(vibed_app))
    findings = security.scan_source_secrets(bundle)
    assert findings
    critical = [f for f in findings if f.severity is Severity.CRITICAL]
    assert critical, "a key under src/ should be CRITICAL, not HIGH"
    for finding in findings:
        for ev in finding.evidence:
            assert "sk_live_51H8xQ2KpLmNvRtYuIoP" not in ev.excerpt


# ── orchestrator ─────────────────────────────────────────────────────────


def test_scan_records_skipped_checks_with_reasons(vibed_app):
    bundle = adapters.from_path(str(vibed_app))
    report = scan(bundle)
    assert report.skipped_checks, "a source-only scan must report skipped live checks"
    skipped = {s.check for s in report.skipped_checks}
    assert "security.headers" in skipped
    assert "security.tls" in skipped
    for entry in report.skipped_checks:
        assert entry.reason, f"{entry.check} skipped with no reason given"


def test_scan_produces_findings_and_score(vibed_app):
    report = scan(adapters.from_path(str(vibed_app)))
    assert report.vibe_score and report.vibe_score >= 70
    assert report.worst() is Severity.CRITICAL
    assert report.by_category("security")
    assert report.by_category("honesty")
    assert report.by_category("vibe")


def test_findings_sorted_worst_first(vibed_app):
    report = scan(adapters.from_path(str(vibed_app)))
    ranks = [f.rank for f in report.findings]
    assert ranks == sorted(ranks, reverse=True)


def test_capabilities_reported(vibed_app):
    report = scan(adapters.from_path(str(vibed_app)))
    assert Capability.SOURCE.value in report.capabilities
    assert Capability.LIVE_URL.value not in report.capabilities


# ── regressions found by scanning VibeCheck's own landing page ───────────


def test_code_samples_are_not_treated_as_ui_copy():
    """A page documenting stub detection must not flag its own examples."""
    from vibecheck.checks import honesty as h
    html = """
      <p>We look for <code>coming soon</code> copy you forgot was live.</p>
      <pre>LOW  1 'coming soon' style placeholder(s)</pre>
    """
    assert not [f for f in h.scan_html(html, "https://x.test")
                if f.code == "honesty.coming_soon_live"]


def test_real_coming_soon_copy_still_fires():
    from vibecheck.checks import honesty as h
    html = "<main><h2>Analytics</h2><p>Coming soon!</p></main>"
    assert [f for f in h.scan_html(html, "https://x.test")
            if f.code == "honesty.coming_soon_live"]


def test_operator_named_without_a_copyright_symbol():
    """'a DevCalls.io tool by Pipeline AI Technologies' is an attribution."""
    from vibecheck.checks import attribution as a
    html = ('<footer><span>VibeCheck — a DevCalls.io tool by '
            'Pipeline AI Technologies.</span></footer>')
    info, findings = a.from_html(html, "https://x.test")
    assert info["footer_names"], "by-line should identify the operator"
    assert not [f for f in findings if f.code == "attribution.anonymous_site"]


def test_cdn_obfuscated_email_counts_as_contact():
    """Cloudflare rewrites mailto: links; the page still has a contact."""
    from vibecheck.checks import attribution as a
    html = '<footer><a href="/cdn-cgi/l/email-protection">Email us</a></footer>'
    info, findings = a.from_html(html, "https://x.test")
    assert info["email_obfuscated"] is True
    assert not [f for f in findings if f.code == "attribution.anonymous_site"]


def test_genuinely_anonymous_page_still_flagged():
    from vibecheck.checks import attribution as a
    html = "<main><h1>Buy now</h1><p>Best prices.</p></main>"
    _, findings = a.from_html(html, "https://x.test")
    assert [f for f in findings if f.code == "attribution.anonymous_site"]
