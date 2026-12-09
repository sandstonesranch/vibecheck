# Security

VibeCheck points at other people's systems. That makes the tool itself a
weapon if it is built carelessly, so the safeguards below are not optional
features — they are the reason it can be published at all.

## Ownership verification gates all active testing

Passive checks fetch only what any visitor could fetch. **Active tests are
different**: replaying API calls, probing Supabase tables, testing for IDOR.
Against someone else's system that is unauthorised access regardless of intent.

Two targets may be tested actively:

1. **Your own localhost**, started by you via `--start`. No ceremony needed —
   it is your process on your machine.
2. **A host you have proven you control.**

Proof is challenge/response. The token is an HMAC bound to the hostname, so
it is stable across runs and useless against any other host:

```bash
vibecheck verify --url https://example.com
```

Place **either** proof and re-run:

| Method | Where | What |
| --- | --- | --- |
| DNS TXT | `_vibecheck.example.com` | `vibecheck-verify=<token>` |
| File | `https://example.com/.well-known/vibecheck.txt` | `vibecheck-verify=<token>` |

VibeCheck reads the proof itself. The caller asserting ownership is never
sufficient, and there is no flag to skip this.

## SSRF protection

The scanner takes a URL from an untrusted source and fetches it. Without
guards that is a textbook SSRF primitive — the classic payoff being
`http://169.254.169.254/latest/meta-data/iam/security-credentials/`.

Enforced in `fetch.py` on **every** request and **every** redirect hop:

- **Scheme allowlist** — `http` and `https` only. `file:`, `gopher:`, `data:`,
  `jar:` are refused.
- **Address denylist** — loopback, private (RFC1918), link-local, reserved,
  multicast, unspecified, unique-local, carrier-grade NAT, and the explicit
  cloud metadata addresses for AWS, GCP, Azure, Alibaba, Oracle and DO.
- **IPv4-mapped IPv6 unwrapping** — `[::ffff:127.0.0.1]` is resolved to its
  inner address and judged on that.
- **Internal hostnames** — `localhost`, `*.local`, `*.internal`,
  `*.cluster.local` are refused by name.
- **Split-horizon refusal** — if a hostname resolves to *any* forbidden
  address, the whole host is refused. Accepting the one public answer is
  exactly how a DNS rebinding setup wins.
- **Manual redirect handling** — `follow_redirects=False`, at most 5 hops,
  each target fully re-validated. A 302 into the metadata service is the
  entire attack and it does not work here.
- **Post-connect re-validation** — the address actually connected to is
  checked again, which collapses the rebinding race window.

Covered by `tests/test_fetch_ssrf.py`, which runs with no live network.

## Archive handling

Uploaded archives are attacker-controlled. `inputs/archive_safe.py` enforces:

| Threat | Mitigation |
| --- | --- |
| Path traversal (`../../etc/cron.d/x`) | Member names normalised and rejected; every write re-checked against the extraction root |
| Absolute paths | Rejected, including Windows drive paths |
| Symlink / hardlink escape | Links are skipped entirely, never resolved |
| Device and FIFO entries | Skipped |
| Zip bomb | 50 MB per file, 500 MB total, 20,000 entries |
| Lying headers | Caps checked against bytes **actually written**, not the declared size |

## Secret redaction

Every string entering a report passes through `redact.py`. Detected
credentials are reduced to prefix, length and last four characters:

```
sk-…a1b2 (40 chars)
```

No raw credential reaches a Finding, a report file, stdout, or a log line.
Shannon entropy separates live keys from `your-api-key-here` placeholders.

Reports still contain the *location* of a secret, so treat generated reports
as sensitive: they tell a reader exactly which file to look in.

## Rate limiting and politeness

- 1 req/s passive, 0.5 req/s active, enforced per host
- Exponential backoff on 429 and 5xx, honouring `Retry-After`
- Capped at 4 concurrent connections
- Honest `User-Agent` identifying the tool and linking to its documentation
- Bounded reads (5 MB default) so a scanner cannot be DoS'd by its target

## Local runtime (`--start`, Phase 5)

- Commands run with `shell=False` after `shlex.split`. `npm run dev` needs no
  shell, so the common case stays safe by default.
- `--unsafe-shell` is required **only** when the command contains shell
  metacharacters, and it says so plainly.
- Processes start in their own process group and are killed by group on
  timeout, so orphaned dev servers do not survive the scan.
- Hard wall-clock timeout, always enforced.

## What VibeCheck will not do

- Exploit anything. Detection stops at proof of presence.
- Destructive requests. No `DELETE`, `DROP`, or unbounded `UPDATE` — ever,
  on any target, verified or not.
- Credential harvesting, brute force, or password spraying.
- Scan a non-verified third-party host actively, with any flag.
- Ship a browser extension.

## Reporting a vulnerability

Email **pipelineaitech@gmail.com** with "VibeCheck security" in the subject.
Please include reproduction steps. Do not open a public issue for a finding
that affects users of the tool.
