"""VibeCheck command line."""

from __future__ import annotations

from pathlib import Path

import typer
from rich.console import Console

from . import reporters, service
from .fetch import BlockedTarget
from .models import Severity
from .ownership import challenge_for, verify_ownership

app = typer.Typer(
    name="vibecheck",
    help=(
        "Scan a site, repo or archive for vibe-coding signals, security gaps, "
        "stubbed functionality, attribution and tech stack. "
        "Reports signals with evidence, never verdicts."
    ),
    add_completion=False,
    no_args_is_help=True,
)
console = Console()
err = Console(stderr=True)

EXIT_OK = 0
EXIT_FINDINGS = 1      # high or critical findings present
EXIT_USAGE = 2
EXIT_BLOCKED = 3       # refused on safety grounds

@app.command()
def version() -> None:
    """Print the tool version."""
    console.print("vibecheck 0.1.0")


@app.command("verify")
def verify_cmd(
    url: str = typer.Option(..., "--url", help="Site you want to prove you own."),
) -> None:
    """Show the ownership challenge for a site, and check whether it is in place.

    Active testing against anything that is not your own localhost requires
    this. Place either proof, then re-run.
    """
    try:
        challenge = challenge_for(url)
    except ValueError as exc:
        err.print(f"[red]{exc}[/]")
        raise typer.Exit(EXIT_USAGE) from exc

    console.print(f"\n[bold]Ownership challenge for {challenge['host']}[/]\n")
    console.print("  [bold]Option A — DNS TXT[/]")
    console.print(f"    name  [cyan]{challenge['dns_name']}[/]")
    console.print(f"    value [cyan]{challenge['token']}[/]\n")
    console.print("  [bold]Option B — file over HTTPS[/]")
    console.print(f"    url   [cyan]{challenge['well_known_url']}[/]")
    console.print(f"    body  [cyan]{challenge['token']}[/]\n")

    ok, method, detail = verify_ownership(url)
    if ok:
        console.print(f"[green]Verified via {method}.[/] {detail}")
        console.print("Active checks are now permitted for this host.\n")
    else:
        console.print(f"[yellow]Not verified yet.[/] {detail}\n")
        raise typer.Exit(EXIT_FINDINGS)


@app.command("scan")
def scan_cmd(
    url: str | None = typer.Option(None, "--url", help="Live site to scan (passive)."),
    path: Path | None = typer.Option(None, "--path", help="Local source directory."),
    zip_path: Path | None = typer.Option(None, "--zip", help="Zip archive to scan."),
    tarball: Path | None = typer.Option(None, "--tarball", help="Tar.gz archive to scan."),
    github: str | None = typer.Option(None, "--github", help="Public repo as owner/repo."),
    json_out: Path | None = typer.Option(None, "--json", help="Write the JSON report here."),
    md_out: Path | None = typer.Option(None, "--markdown", help="Write the Markdown report here."),
    deep: bool = typer.Option(False, "--deep", help="Include slow checks (certificate transparency)."),
    attack: bool = typer.Option(
        False, "--attack",
        help=("Run active red team probes (unauthenticated replay, Supabase "
              "anon reads, IDOR, JWT). Only ever runs against your own "
              "localhost or a domain you have proven you own via 'vibecheck "
              "verify'. Opt-in; ignored without that proof."),
    ),
    browser: bool = typer.Option(
        False, "--browser",
        help=("Load the live page in a real browser (Chromium via Playwright): runtime "
              "errors, broken assets, mixed content, secrets that only appear at runtime, "
              "script-injected placeholder copy, mobile layout. Clicking controls to find "
              "dead buttons only happens on your own localhost or a domain you have "
              "proven you own. Read-only: every write request is blocked."),
    ),
    quiet: bool = typer.Option(False, "--quiet", help="Suppress the terminal summary."),
    fail_on: str = typer.Option(
        "high", "--fail-on",
        help="Exit non-zero at this severity or above: critical, high, medium, low, never.",
    ),
) -> None:
    """Scan one target. One input is required.

    --path/--github may be paired with --url: the source tree drives discovery
    and static checks, while --url gives the red team a live instance to probe
    (your own localhost, or a domain you've verified).
    """
    try:
        prepared = service.prepare(url=url, path=path, zip_path=zip_path,
                                   tarball=tarball, github=github)
    except BlockedTarget as exc:
        err.print(f"[red]Refused on safety grounds:[/] {exc}")
        raise typer.Exit(EXIT_BLOCKED) from exc
    except (ValueError, OSError) as exc:
        err.print(f"[red]{exc}[/]")
        raise typer.Exit(EXIT_USAGE) from exc
    bundle = prepared.bundle

    if not quiet:
        caps = ", ".join(sorted(c.value for c in bundle.capabilities)) or "none"
        console.print(f"[dim]Scanning {bundle.label}  (capabilities: {caps})[/]\n")

    try:
        report = service.run(prepared, deep=deep, attack=attack, browser=browser)
    finally:
        service.cleanup(bundle)

    if attack and not any(f.category == "redteam" and f.code != "redteam.clean"
                          for f in report.findings):
        skip = next((s for s in report.skipped_checks if s.check == "redteam"), None)
        if skip and not quiet:
            err.print(f"[yellow]Red team skipped:[/] {skip.reason}")

    if browser and not quiet:
        skip = next((s for s in report.skipped_checks if s.check == "browser"), None)
        if skip:
            err.print(f"[yellow]Browser checks skipped:[/] {skip.reason}")

    if json_out:
        json_out.write_text(reporters.to_json(report))
        if not quiet:
            console.print(f"[dim]JSON written to {json_out}[/]")
    if md_out:
        md_out.write_text(reporters.to_markdown(report))
        if not quiet:
            console.print(f"[dim]Markdown written to {md_out}[/]")

    if not quiet:
        reporters.to_terminal(report, console)
    elif not json_out and not md_out:
        console.print(reporters.to_json(report))

    thresholds = {
        "critical": [Severity.CRITICAL],
        "high": [Severity.CRITICAL, Severity.HIGH],
        "medium": [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM],
        "low": [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW],
        "never": [],
    }
    trigger = thresholds.get(fail_on.lower())
    if trigger is None:
        err.print(f"[red]--fail-on must be one of: {', '.join(thresholds)}[/]")
        raise typer.Exit(EXIT_USAGE)
    if any(f.severity in trigger for f in report.findings):
        raise typer.Exit(EXIT_FINDINGS)
    raise typer.Exit(EXIT_OK)


def main() -> None:
    app()


if __name__ == "__main__":
    main()
