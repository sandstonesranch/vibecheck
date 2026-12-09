"""
Core data model.

Two rules shape everything here:

  * **Signals, never verdicts.** Every finding carries a confidence and the
    evidence it was drawn from. VibeCheck says "this looks like X, here's why",
    it does not pronounce a site insecure.
  * **Capabilities gate checks.** A zip has no live URL; a URL has no source
    tree. The orchestrator asks each bundle what it can offer and records every
    check it had to skip, with the reason, so a thin report is never mistaken
    for a clean one.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class Capability(str, Enum):
    """What a SourceBundle can actually support."""

    SOURCE = "source"              # readable file tree
    LIVE_URL = "live_url"          # reachable origin over http(s)
    REPO_META = "repo_meta"        # commits, authors, remote metadata
    RUNTIME = "runtime"            # we can start it and hit localhost
    OWNERSHIP_VERIFIED = "ownership_verified"  # active testing permitted


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Confidence(str, Enum):
    """How much the evidence actually supports the finding."""

    FIRM = "firm"            # directly observed, little room for doubt
    LIKELY = "likely"        # strong indicator, benign explanations exist
    TENTATIVE = "tentative"  # weak or single-source signal


SEVERITY_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class Evidence(BaseModel):
    """Where a finding came from. Always quote, never paraphrase."""

    source: str                        # file path, URL, header name
    excerpt: str = ""                  # redacted snippet
    line: int | None = None
    url: str | None = None

    def short(self, width: int = 90) -> str:
        text = self.excerpt.strip().replace("\n", " ")
        if len(text) > width:
            text = text[: width - 1] + "…"
        return text


class Finding(BaseModel):
    """One observation. Not a verdict."""

    code: str                          # stable machine id, e.g. "builder.lovable"
    title: str                         # one line, plain English
    detail: str = ""                   # what it means and what to do
    severity: Severity = Severity.INFO
    confidence: Confidence = Confidence.LIKELY
    category: str = "general"          # stack | vibe | security | honesty | attribution | redteam
    evidence: list[Evidence] = Field(default_factory=list)
    remediation: str = ""

    @property
    def rank(self) -> int:
        return SEVERITY_RANK[self.severity]


class SkippedCheck(BaseModel):
    """A check that could not run, and why. Thin != clean."""

    check: str
    reason: str
    needs: list[Capability] = Field(default_factory=list)


class RepoMeta(BaseModel):
    provider: str = ""                 # github | local-git | none
    owner: str = ""
    name: str = ""
    default_branch: str = ""
    stars: int | None = None
    pushed_at: str | None = None
    commit_count: int | None = None
    authors: list[str] = Field(default_factory=list)
    ai_coauthors: list[str] = Field(default_factory=list)
    license: str | None = None


class SourceBundle(BaseModel):
    """What an input adapter hands the orchestrator."""

    kind: str                              # url | zip | tarball | path | github
    label: str                             # human description of the target
    root: str | None = None                # local dir holding the source tree
    live_url: str | None = None
    base_host: str | None = None
    repo: RepoMeta | None = None
    manifest: dict[str, Any] = Field(default_factory=dict)   # package.json etc.
    capabilities: set[Capability] = Field(default_factory=set)
    notes: list[str] = Field(default_factory=list)

    model_config = {"arbitrary_types_allowed": True}

    def can(self, *needed: Capability) -> bool:
        return all(c in self.capabilities for c in needed)


class ScanReport(BaseModel):
    target: str
    kind: str
    started_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    finished_at: datetime | None = None
    vibe_score: int | None = None          # 0-100, higher = more vibe-coded
    vibe_band: str = ""                    # plain-English band for the score
    stack: dict[str, Any] = Field(default_factory=dict)
    findings: list[Finding] = Field(default_factory=list)
    skipped_checks: list[SkippedCheck] = Field(default_factory=list)
    capabilities: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    tool_version: str = "0.1.0"

    def by_category(self, category: str) -> list[Finding]:
        return [f for f in self.findings if f.category == category]

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {s.value: 0 for s in Severity}
        for f in self.findings:
            out[f.severity.value] += 1
        return out

    def worst(self) -> Severity:
        if not self.findings:
            return Severity.INFO
        return max((f.severity for f in self.findings), key=lambda s: SEVERITY_RANK[s])
