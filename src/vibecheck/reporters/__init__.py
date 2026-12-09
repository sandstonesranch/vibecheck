"""Report renderers: JSON, Markdown, and a terminal summary."""

from __future__ import annotations

import json
from datetime import datetime

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from ..models import ScanReport, Severity

SEVERITY_STYLE = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}
SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM,
                  Severity.LOW, Severity.INFO]

CATEGORY_TITLE = {
    "stack": "Tech stack",
    "vibe": "Vibe signals",
    "security": "Security",
    "honesty": "Honesty & stubs",
    "attribution": "Attribution",
    "browser": "Browser checks",
    "redteam": "Red team",
}


def _json_default(obj: object) -> str:
    if isinstance(obj, datetime):
        return obj.isoformat()
    if isinstance(obj, set):
        return str(sorted(obj))  # pragma: no cover - defensive
    raise TypeError(f"not serialisable: {type(obj)}")


def to_json(report: ScanReport, *, indent: int = 2) -> str:
    return json.dumps(report.model_dump(mode="json"), indent=indent, default=_json_default)


def to_markdown(report: ScanReport) -> str:
    counts = report.counts()
    lines: list[str] = [
        f"# VibeCheck report: {report.target}",
        "",
        f"- **Input**: `{report.kind}`",
        f"- **Scanned**: {report.started_at.strftime('%Y-%m-%d %H:%M UTC')}",
        f"- **Vibe score**: {report.vibe_score}/100 — {report.vibe_band}",
        "- **Findings**: "
        + ", ".join(f"{counts[s.value]} {s.value}" for s in SEVERITY_ORDER if counts[s.value])
        or "- **Findings**: none",
        "",
        "> VibeCheck reports signals with the evidence behind them. It does not "
        "certify that a site is safe, and a quiet report is not a clean bill of health "
        "— check the skipped list below.",
        "",
    ]

    if report.stack:
        lines += ["## Stack", ""]
        for key, value in report.stack.items():
            if key == "attribution":
                continue
            if isinstance(value, list):
                value = ", ".join(str(v) for v in value)
            lines.append(f"- **{key}**: {value}")
        lines.append("")

    for category in ("security", "honesty", "vibe", "attribution", "stack", "browser", "redteam"):
        items = report.by_category(category)
        if not items:
            continue
        lines += [f"## {CATEGORY_TITLE.get(category, category.title())}", ""]
        for finding in items:
            marker = finding.severity.value.upper()
            lines.append(f"### [{marker}] {finding.title}")
            lines.append("")
            lines.append(f"`{finding.code}` · confidence: {finding.confidence.value}")
            lines.append("")
            if finding.detail:
                lines += [finding.detail, ""]
            if finding.evidence:
                lines.append("Evidence:")
                lines.append("")
                for ev in finding.evidence[:6]:
                    where = ev.source + (f":{ev.line}" if ev.line else "")
                    lines.append(f"- `{where}` — {ev.short(120)}")
                lines.append("")
            if finding.remediation:
                lines += [f"**Fix**: {finding.remediation}", ""]

    if report.skipped_checks:
        lines += ["## Checks that did not run", "",
                  "| Check | Why |", "| --- | --- |"]
        for skipped in report.skipped_checks:
            lines.append(f"| `{skipped.check}` | {skipped.reason} |")
        lines.append("")

    if report.errors:
        lines += ["## Errors", ""]
        lines += [f"- {e}" for e in report.errors]
        lines.append("")

    lines += ["---", f"_VibeCheck {report.tool_version} — vibe.devcalls.io_"]
    return "\n".join(lines)


def to_terminal(report: ScanReport, console: Console | None = None) -> None:
    console = console or Console()
    counts = report.counts()

    score = report.vibe_score or 0
    bar_colour = "red" if score >= 70 else "yellow" if score >= 45 else "green"
    filled = round(score / 5)
    bar = Text("█" * filled + "░" * (20 - filled), style=bar_colour)

    header = Text()
    header.append(f"{report.target}\n", style="bold")
    header.append("Vibe score  ")
    header.append(bar)
    header.append(f"  {score}/100  ", style=bar_colour)
    header.append(report.vibe_band, style="italic")
    console.print(Panel(header, title="VibeCheck", border_style="cyan"))

    if report.stack:
        bits = [
            f"[bold]{k}[/]: {', '.join(v) if isinstance(v, list) else v}"
            for k, v in report.stack.items()
            if k != "attribution" and v
        ]
        if bits:
            console.print("  " + "   ".join(bits))
            console.print()

    summary = "  ".join(
        f"[{SEVERITY_STYLE[s]}] {counts[s.value]} {s.value} [/]"
        for s in SEVERITY_ORDER if counts[s.value]
    )
    console.print(summary or "[dim]  no findings[/]")
    console.print()

    actionable = [f for f in report.findings if f.severity != Severity.INFO]
    if actionable:
        table = Table(show_header=True, header_style="bold", box=None, pad_edge=False)
        table.add_column("", width=8)
        table.add_column("Finding", overflow="fold")
        table.add_column("Where", overflow="fold", style="dim", max_width=36)
        for finding in actionable[:25]:
            where = ""
            if finding.evidence:
                ev = finding.evidence[0]
                where = ev.source + (f":{ev.line}" if ev.line else "")
            table.add_row(
                Text(finding.severity.value.upper(), style=SEVERITY_STYLE[finding.severity]),
                finding.title,
                where,
            )
        console.print(table)
        if len(actionable) > 25:
            console.print(f"  [dim]…and {len(actionable) - 25} more[/]")
        console.print()

    if report.skipped_checks:
        console.print(f"[dim]  {len(report.skipped_checks)} check(s) did not run:[/]")
        for skipped in report.skipped_checks[:6]:
            console.print(f"[dim]    {skipped.check} — {skipped.reason}[/]")
        if len(report.skipped_checks) > 6:
            console.print(f"[dim]    …and {len(report.skipped_checks) - 6} more[/]")
        console.print()

    for error in report.errors:
        console.print(f"[yellow]  ! {error}[/]")

    console.print("[dim]  Signals with evidence, not verdicts. "
                  "A short report is not a clean one.[/]")


__all__ = ["to_json", "to_markdown", "to_terminal"]
