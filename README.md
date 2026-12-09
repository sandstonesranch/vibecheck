# VibeCheck

A scanner for AI-generated applications. Point it at a site, a repo, or an
archive and it reports five things with the evidence behind each one:

1. **Vibe signals** — how much this looks like un-reviewed generated code (0–100)
2. **Security** — headers, TLS, exposed files, leaked credentials, Supabase RLS
3. **Honesty** — stubs, mock data, dead links, "coming soon" buttons
4. **Attribution** — who built it, who runs it, how old the domain is
5. **Tech stack** — framework, backend, hosting, and which builder produced it

VibeCheck reports **signals with confidence levels, never verdicts**. It does
not certify anything as safe. A short report is not a clean bill of health —
read the "checks that did not run" section.

```
╭───────────────────────────── VibeCheck ──────────────────────────────╮
│ examples/sample-app                                                  │
│ Vibe score  ██████████████████░░  90/100  Heavy vibe signals         │
╰──────────────────────────────────────────────────────────────────────╯
  builder: Lovable   framework: Next.js, React   backend: Supabase

 3 critical    6 low    10 info

          Finding                                    Where
CRITICAL  Supabase service-role JWT in src/App.tsx   src/App.tsx:6
CRITICAL  Stripe key in src/config.ts                src/config.ts:1
CRITICAL  2 Supabase tables created without RLS      001_init.sql:2
LOW       1 explicitly unimplemented code path(s)    src/App.tsx:21
```

## Install

```bash
pip install -e .            # or: pip install "vibecheck-scanner @ git+https://github.com/sandstonesranch/vibecheck"
vibecheck --help
```

Python 3.11+. No browser needed for the static checks.

## Usage

```bash
vibecheck scan --path ./my-app                   # local source tree
vibecheck scan --github owner/repo               # public GitHub repo
vibecheck scan --zip ./export.zip                # Lovable/Bolt export
vibecheck scan --tarball ./app.tar.gz
vibecheck scan --url https://example.com         # live site, passive only

vibecheck scan --path ./app \
  --json report.json --markdown report.md        # machine + human output

vibecheck scan --url https://example.com --fail-on medium   # CI gate
```

Exit codes: `0` clean, `1` findings at or above `--fail-on` (default `high`),
`2` usage error, `3` target refused on safety grounds.

## What each input can actually test

Checks are gated on what the input can support, and everything skipped is
listed in the report with the reason.

| Check | `--url` | `--path` | `--zip` / `--tarball` | `--github` |
| --- | :-: | :-: | :-: | :-: |
| Tech stack fingerprint | ✅ | ✅ | ✅ | ✅ |
| Vibe score | partial¹ | ✅ | ✅ | ✅ |
| Secrets in source | — | ✅ | ✅ | ✅ |
| Supabase RLS audit | — | ✅ | ✅ | ✅ |
| Stub / mock / dead-link scan | partial² | ✅ | ✅ | ✅ |
| Security headers, cookies, CORS | ✅ | — | — | — |
| TLS certificate | ✅ | — | — | — |
| Exposed `.env` / `.git` | ✅ | — | — | — |
| Attribution: footer, RDAP | ✅ | — | — | — |
| Attribution: git history, AI co-authors | — | ✅³ | — | ✅ |
| Red team (active) | verified only⁴ | localhost only⁴ | — | — |

¹ Rendered HTML only — no access to source, lockfiles or tests.
² Rendered HTML only — finds dead links, not stubbed handlers.
³ Needs a `.git` directory, so a plain copy of a folder gets nothing.
⁴ Phase 6. See SECURITY.md.

**Scan the source, not just the site.** A URL scan cannot see the leaked
service-role key or the table without RLS, which is where the real damage
usually is.

## The vibe score

0–100, higher means more likely generated and un-reviewed. It is **not** a
quality or safety score — plenty of good software is AI-assisted. It is a
calibration hint: a 90 means the defaults probably were never touched, which
is exactly where the security checks tend to pay off.

Signals are grouped and each group is capped, so no single noisy indicator
can dominate:

| Group | Cap | Examples |
| --- | --- | --- |
| builder | 40 | Lovable, v0, Bolt, Replit fingerprints |
| markup | 22 | Tailwind utility density, div-to-semantic ratio |
| agent | 18 | `.cursorrules`, `CLAUDE.md`, `.bolt/prompt` |
| hygiene | 18 | no lockfile, no tests anywhere |
| content | 16 | lorem ipsum, "Your Company Name", 555 numbers |

Bands: 0–19 few signals · 20–44 light · 45–69 mixed · 70+ heavy.

## Safety

VibeCheck is built so it cannot be turned into an attack tool:

- **SSRF-proof.** http/https only; private, loopback, link-local, reserved,
  CGNAT and cloud-metadata addresses are refused; redirects are followed by
  hand with the target re-validated at every hop.
- **Read-only.** Passive checks fetch what any visitor can fetch.
- **Rate limited.** 1 req/s passive, 0.5 req/s active, with 429 backoff.
- **Secrets redacted** at the point of capture — no raw credential reaches a
  report, a log, or your terminal.
- **Archives are hostile input.** Symlinks rejected, traversal rejected,
  50 MB per file and 500 MB total caps.
- **Active testing requires proof of ownership.** See [SECURITY.md](SECURITY.md).

## MCP server

VibeCheck also runs as an [MCP](https://modelcontextprotocol.io) server, so a
coding agent can scan what it just built. One codebase, two deployments.

### Local (default, stdio)

Runs on your machine next to your agent, with the full toolset.

```bash
pip install -e ".[mcp]"
vibecheck-mcp                 # stdio
```

Wire it into any MCP client, for example Claude Desktop or OpenClaw:

```json
{
  "mcpServers": {
    "vibecheck": { "command": "vibecheck-mcp" }
  }
}
```

| Tool | What it does |
| --- | --- |
| `scan_url` | Scan a live site, including your own localhost. |
| `scan_project` | Scan a directory on this machine. |
| `scan_github` | Scan a public GitHub repo. |
| `list_checks` | Every check, its tier and how to enable it. |
| `explain_finding` | What a code means, why it matters, how to fix it, and what else could explain it. Accepts finding codes and the check ids `list_checks` returns. |
| `ownership_challenge` / `check_ownership` | Prove you own a domain, which unlocks clicking and the red team against it. |

Also a `vibecheck://about` and `vibecheck://checks` resource, and a
`harden_my_app` prompt.

`browser=true` and `attack=true` are opt-in per call, and clicking or probing a
remote domain requires localhost or proven ownership. Pair source with a running
instance to let the probes use the discovered API surface:

```text
scan_project(path="./app", live_url="http://localhost:3000", attack=true)
```

### Hosted (public, authless)

```bash
vibecheck-mcp --http --hosted --port 8787
```

A server anyone can reach must not be something anyone can aim, so hosted mode
exposes only `scan_url`, `list_checks` and `explain_finding`: passive scans of
public URLs. No file paths, no localhost or private addresses, no browser, no red
team, standard web ports only. On top of the scanner's SSRF guard it adds
per-IP, per-target and global rate limits, a result cache, a concurrency cap and
a timeout. `/healthz` reports liveness.

## Status

All six phases are done: models, SSRF-guarded fetch, four input adapters, the
capability-gated orchestrator, static checks, three reporters, the red team
(`--attack`), the browser checks (`--browser`) and the MCP server
(`vibecheck-mcp`).

The hosted endpoint at `vibe.devcalls.io/mcp` is **not deployed yet**; today the
MCP server is local-only.

## Browser checks

```bash
pip install -e ".[browser]"      # Playwright; uses Chromium (set VIBECHECK_CHROMIUM to point at one)
vibecheck scan --url https://myapp.com --browser
vibecheck scan --path ./my-app --url http://localhost:3000 --browser
```

Opt-in. Loads the page in a real browser and reports what a visitor sees after
JavaScript runs: uncaught errors, failed requests, broken images, mixed content,
blank renders, "coming soon" copy injected by script, credentials that only
appear at runtime (localStorage, cookies, XHR/fetch responses), pages that
scroll sideways on a phone, and requests to localhost/private addresses left over
from development. A Supabase *service-role* key in the browser is CRITICAL;
anon keys are ignored.

**Dead-click detection** also clicks visible buttons and `href="#"` links and
reports the ones that do nothing (no navigation, DOM change, request, dialog or
scroll). Because that interacts with the page it follows the same gate as the
red team: only your own localhost, or a domain proven via `vibecheck verify`.
Elsewhere it is skipped and the report says why.

Containment (a page is hostile input):

- every request the page makes is host-checked with the SafeClient SSRF rules --
  page JS cannot probe your internal network (a localhost target may only talk
  to localhost);
- every non-GET/HEAD/OPTIONS request is aborted before it leaves the machine, so
  the browser cannot write anything; blocked writes are listed in the report;
- submit/buy/delete/sign-out style controls, and anything inside a form that
  would submit, are never clicked; off-site navigation is blocked while clicking;
- downloads, permissions and service workers are denied; hard caps on requests,
  elements clicked and run time.

## Development

```bash
pip install -e ".[dev]"
pytest                 # no live network; safe in CI
ruff check src tests
mypy src
```

---

Part of [DevCalls.io](https://devcalls.io) — Pipeline AI Technologies.
