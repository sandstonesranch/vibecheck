# VibeCheck report: /home/sandi/vibecheck/examples/sample-app

- **Input**: `path`
- **Scanned**: 2026-12-01 21:19 UTC
- **Vibe score**: 90/100 — Heavy vibe signals
- **Findings**: 3 critical, 6 low, 10 info

> VibeCheck reports signals with the evidence behind them. It does not certify that a site is safe, and a quiet report is not a clean bill of health — check the skipped list below.

## Stack

- **builder**: Lovable
- **framework**: Next.js, React
- **backend**: Supabase
- **ui**: Tailwind CSS
- **name**: my-saas-app
- **dependency_count**: 5
- **runtimes**: Node.js

## Security

### [CRITICAL] Supabase service-role JWT in src/App.tsx

`security.secret_in_source` · confidence: firm

Supabase service-role JWT found in src/App.tsx. This path is bundled and shipped to the browser, so the value is public to anyone who opens devtools.

Evidence:

- `src/App.tsx:6` — Supabase service-role JWT: eyJh…mnop (74 chars)

**Fix**: Rotate the credential, then move it server-side.

### [CRITICAL] Stripe key in src/config.ts

`security.secret_in_source` · confidence: firm

Stripe key found in src/config.ts. This path is bundled and shipped to the browser, so the value is public to anyone who opens devtools.

Evidence:

- `src/config.ts:1` — Stripe key: sk_…vBnM (44 chars)

**Fix**: Rotate the credential, then move it server-side.

### [CRITICAL] 2 Supabase table(s) created without row-level security

`security.supabase_table_without_rls` · confidence: firm

A table with RLS disabled is readable, and often writable, by anyone holding the anon key -- which ships in the browser bundle by design. This is the single most common way vibe-coded Supabase apps leak data.

Evidence:

- `supabase/migrations/001_init.sql:2` — CREATE TABLE profiles with no ENABLE ROW LEVEL SECURITY
- `supabase/migrations/001_init.sql:8` — CREATE TABLE payments with no ENABLE ROW LEVEL SECURITY

**Fix**: ALTER TABLE <t> ENABLE ROW LEVEL SECURITY, then add explicit policies. Verify by querying with the anon key.

## Honesty & stubs

### [LOW] 1 'coming soon' style placeholder(s)

`honesty.coming_soon` · confidence: firm

Visible copy admitting a feature does not exist yet.

Evidence:

- `src/App.tsx:37` — coming soon

### [LOW] 4 link(s) that go nowhere

`honesty.dead_links` · confidence: likely

Anchors with href="#" or javascript:void(0) and no handler.

Evidence:

- `src/App.tsx:29` — <a href="#">
- `src/App.tsx:30` — <a href="#">
- `src/App.tsx:31` — <a href="#">
- `src/App.tsx:32` — <a href="javascript:void(0)">

**Fix**: Point them at a real route or render them as plain text.

### [LOW] 2 event handler(s) with an empty body

`honesty.empty_handlers` · confidence: likely

Named onX/handleX functions that do nothing. The control looks live and is not.

Evidence:

- `src/App.tsx:16` — handleSubmit = async (e) => { }
- `src/App.tsx:17` — handleDelete = (id) => { // TODO: implement deletion }

### [LOW] 1 hardcoded mock dataset(s) in application code

`honesty.mock_data` · confidence: likely

Variables named mock/dummy/fake/sample holding inline data. In a shipped app this usually means a screen renders fixtures rather than anything real.

Evidence:

- `src/App.tsx:9` — const mockUsers =

**Fix**: Replace with real data access, or gate behind an explicit demo mode.

### [LOW] 1 explicitly unimplemented code path(s)

`honesty.not_implemented` · confidence: firm

Code that throws or logs 'not implemented'. If any of these sit behind a visible control, the interface promises something the app cannot do.

Evidence:

- `src/App.tsx:21` — throw new Error('Not implemented

**Fix**: Either implement these or remove the UI that reaches them.

### [INFO] 2 TODO/FIXME marker(s) across 2 files

`honesty.work_markers` · confidence: firm

About 1.00 per file. Normal in active development; worth reading if they cluster on user-facing paths.

Evidence:

- `src/App.tsx:15` — // TODO: wire this up to the real API
- `src/App.tsx:18` — // TODO: implement deletion

## Vibe signals

### [INFO] AI coding-agent config files are committed

`vibe.agent_artefacts` · confidence: firm

Files like these are instructions to a coding agent. Their presence says the code was agent-driven; it does not say it was unreviewed.

Evidence:

- `.cursorrules` — .cursorrules present
- `CLAUDE.md` — CLAUDE.md present

### [INFO] Template placeholder copy still in the page (4 spots)

`vibe.boilerplate_copy` · confidence: firm

Lorem ipsum, 555 numbers and 'Your Company Name' never got replaced.

Evidence:

- `content` — er border-gray-200 flex flex-col gap-2">Lorem ipsum dolor sit amet</div>           <div cla
- `content` — font-bold tracking-tight text-gray-900">Your Company Name</div>           <div className="flex ga
- `content` — [   { id: 1, name: 'Jane Doe', email: 'example@example.com' },   { id: 2, name: 'John Smith', emai
- `content` — er border-gray-200 flex flex-col gap-2">+1 (555) 123-4567</div>         </div>         <d

### [INFO] An AI site builder's fingerprint is present

`vibe.builder_fingerprint` · confidence: firm

See the stack findings for which builder and the evidence.

Evidence:

- `stack` — builder fingerprint matched

### [INFO] Scaffold default assets still present

`vibe.default_assets` · confidence: likely

The starter template's own logos and placeholders were never replaced.

Evidence:

- `public/vite.svg` — vite.svg

### [INFO] Div-heavy markup (17.0 divs per semantic element)

`vibe.div_soup` · confidence: likely

Little semantic HTML. Hurts accessibility and SEO, and is characteristic of generated layouts.

Evidence:

- `markup` — 17 <div> against semantic elements

### [INFO] package.json with no lockfile

`vibe.no_lockfile` · confidence: firm

Nobody has installed and committed a resolved dependency set. Builds are not reproducible and dependency CVEs cannot be pinned.

Evidence:

- `package.json` — no lockfile alongside

### [INFO] No test directory anywhere in the tree

`vibe.no_tests` · confidence: likely

A project with no tests at all is rarely a reviewed one.

Evidence:

- `.` — no tests/ test/ spec/ e2e/

### [INFO] High Tailwind utility density (6.9 classes/element)

`vibe.tailwind_density` · confidence: likely

Generated UI stacks utility classes rather than extracting components. High density usually means nobody refactored the output.

Evidence:

- `markup` — w-full max-w-4xl mx-auto px-4 py-8 bg-white rounded-lg shadow-md border border-gray-200

## Attribution

### [LOW] No licence file and no licence field

`attribution.no_license` · confidence: likely

Unlicensed code is legally 'all rights reserved' by default.

Evidence:

- `.` — no LICENSE, no license field

## Tech stack

### [INFO] Built with Lovable

`builder.lovable` · confidence: firm

Lovable fingerprints are present. That is not a flaw in itself, but it tells you how the code was produced and which default behaviours to check.

Evidence:

- `package.json` — dependency lovable-tagger@^1.0.0

## Checks that did not run

| Check | Why |
| --- | --- |
| `honesty.live` | needs a reachable site (--url) |
| `honesty.dead_click` | Playwright dead-click detection lands in Phase 2 |
| `security.headers` | needs a reachable site (--url) |
| `security.tls` | needs a reachable site (--url) |
| `security.exposed_paths` | needs a reachable site (--url) |
| `attribution.live` | needs a reachable site (--url) |
| `attribution.rdap` | needs a reachable site (--url) |
| `attribution.github` | needs repository metadata (--github or a git checkout) |
| `attribution.crtsh` | certificate transparency is --deep only |
| `redteam` | needs proof you own the target -- see 'vibecheck verify --url ...' |

---
_VibeCheck 0.1.0 — vibe.devcalls.io_