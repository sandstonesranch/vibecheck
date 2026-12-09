"""
Secret detection and redaction.

Every string that reaches a report passes through :func:`redact`. The scanner
reads source trees and live responses; a report that quoted a live key verbatim
would be a worse leak than anything it set out to find.

Redaction keeps enough to be actionable -- prefix, length, last four -- and
throws away the rest: ``sk-live-4f9c...a1b2 (sk-, 40 chars)``.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

# Ordered: the first pattern to match a span wins, so put specific vendor
# formats before the generic catch-alls.
SECRET_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("aws.access_key", "AWS access key id",
     re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github.token", "GitHub token",
     re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b")),
    ("openai.key", "OpenAI API key",
     re.compile(r"\bsk-(?:proj-|live-)?[A-Za-z0-9_\-]{20,}\b")),
    ("anthropic.key", "Anthropic API key",
     re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b")),
    ("slack.token", "Slack token",
     re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}\b")),
    ("stripe.key", "Stripe key",
     re.compile(r"\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    ("google.api_key", "Google API key",
     re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("supabase.service_key", "Supabase service-role JWT",
     re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")),
    ("private.key", "Private key block",
     re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("generic.assignment", "Secret-looking assignment",
     re.compile(
         r"(?i)\b(?:api[_-]?key|secret|token|password|passwd|credential)"
         r"\s*[:=]\s*['\"]([A-Za-z0-9_\-/+=]{16,})['\"]"
     )),
]

# Values that look secret but are placeholders. Flagging these is noise.
PLACEHOLDER_HINTS = re.compile(
    r"(?i)\b(your[_-]?(api[_-]?)?key|xxx+|placeholder|example|changeme|dummy|"
    r"insert[_-]?here|<[^>]+>|\.\.\.|todo|replace[_-]?me|sample|test[_-]?key)\b"
)


@dataclass(frozen=True)
class SecretHit:
    kind: str           # machine id, e.g. "openai.key"
    label: str          # human name
    redacted: str       # safe to print
    start: int
    end: int
    entropy: float
    likely_placeholder: bool


def shannon_entropy(value: str) -> float:
    """Bits per character. Real keys sit high; "your-api-key-here" does not."""
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def redact_value(value: str, *, keep: int = 4) -> str:
    """``sk-live-4f9c...a1b2 (40 chars)`` -- actionable, not reusable."""
    value = value.strip()
    if not value:
        return ""
    if len(value) <= keep * 2:
        return f"{'*' * len(value)} ({len(value)} chars)"
    prefix_match = re.match(r"^([A-Za-z]{2,6}[-_])", value)
    prefix = prefix_match.group(1) if prefix_match else value[:keep]
    return f"{prefix}{'…'}{value[-keep:]} ({len(value)} chars)"


def find_secrets(text: str, *, min_entropy: float = 3.0) -> list[SecretHit]:
    """Scan text for credential-shaped strings. Never returns raw values."""
    hits: list[SecretHit] = []
    claimed: list[tuple[int, int]] = []

    for kind, label, pattern in SECRET_PATTERNS:
        for match in pattern.finditer(text):
            start, end = match.span()
            if any(start < c_end and end > c_start for c_start, c_end in claimed):
                continue
            raw = match.group(1) if match.groups() else match.group(0)
            entropy = shannon_entropy(raw)
            placeholder = bool(PLACEHOLDER_HINTS.search(raw))

            # Generic assignments need real randomness to count; vendor-prefixed
            # formats are distinctive enough to report on shape alone.
            if kind == "generic.assignment" and entropy < min_entropy:
                continue

            claimed.append((start, end))
            hits.append(
                SecretHit(
                    kind=kind,
                    label=label,
                    redacted=redact_value(raw),
                    start=start,
                    end=end,
                    entropy=round(entropy, 2),
                    likely_placeholder=placeholder,
                )
            )
    return hits


def redact(text: str) -> str:
    """Replace every secret-shaped span in ``text`` with its redacted form."""
    hits = find_secrets(text)
    if not hits:
        return text
    out = text
    for hit in sorted(hits, key=lambda h: h.start, reverse=True):
        out = out[: hit.start] + hit.redacted + out[hit.end :]
    return out


def safe_excerpt(text: str, *, width: int = 160) -> str:
    """Redact, collapse whitespace and truncate. Use for all evidence."""
    cleaned = re.sub(r"\s+", " ", redact(text)).strip()
    if len(cleaned) > width:
        cleaned = cleaned[: width - 1] + "…"
    return cleaned
