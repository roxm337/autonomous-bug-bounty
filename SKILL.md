---
name: bug-hunter
description: Autonomous, authorization-gated bug bounty hunting. Recon → active scan → known-vuln intel → reproduction-based triage → report, all scope-enforced and rate-limited. Trigger on "hunt", "scan target", "bug bounty", "test <domain>".
---

# Autonomous Bug Hunter (v3 — working pipeline)

A real, runnable pipeline. The agent (you) drives strategy and judgement; the scripts do the
mechanical, evidence-producing work. Every network call is **scope-gated and rate-limited**, so
nothing is ever tested without explicit authorization.

## 0. AUTHORIZATION GATE — do this first, every time

**Never scan anything until the user confirms they are authorized for that exact domain.**
Before initializing a hunt, ask the user (use the AskUserQuestion tool) to confirm:
1. The exact target domain(s) and whether wildcard subdomains are in scope.
2. That they have authorization (a bug-bounty program that permits automation, or written
   permission). If they cannot confirm, **stop** — do not run any script.
3. Any out-of-scope assets to exclude, and an acceptable request rate.

Then record it:
```bash
python3 scripts/init_hunt.py \
  --domains example.com "*.example.com" \
  --confirmed-by "<who/program>" --rate 3 --note "<scope source>"
# prints the hunt dir on the last line; capture it as $HUNT
```
`init_hunt.py` writes `scope.json` — the record of what the user authorized. Every other script
loads it and **refuses any host not in scope** (`ScopeGuard`, anchored-dot matching so
`evil-example.com` can't slip past `example.com`).

**Authenticated testing (optional).** To enable access-control / IDOR checks, attach a session the
program authorized you to use. Credentials are stored in `scope.json` and only ever sent to
in-scope hosts:
```bash
python3 scripts/init_hunt.py --domains app.example.com \
  --confirmed-by "<program>" --cookie "session=...; csrf=..." \
  --bearer "<jwt>" --auth-header "X-API-Key: ..."
```

If a host isn't pre-listed, that's fine — you don't need it in `scope.json` ahead of time. Just
**confirm authorization with the user first**, then add it (this records the confirmation and
keeps enforcement honest):
```bash
python3 scripts/init_hunt.py --hunt-dir $HUNT --add \
  --domains newasset.example.net --confirmed-by "<who>"
```
This is the intended path when recon surfaces a new in-scope asset mid-hunt.

## 1. Run the hunt

Autonomous, end-to-end, resumable:
```bash
python3 scripts/orchestrate.py --hunt-dir $HUNT
```
Or phase-by-phase (so you can reason between phases and adapt):
```bash
python3 scripts/recon.py     --hunt-dir $HUNT   # assets, live probe, tech, URL collection
python3 scripts/web_scan.py  --hunt-dir $HUNT   # active vuln checks -> raw findings
python3 scripts/cve_intel.py --hunt-dir $HUNT   # nuclei + NVD/Exploit-DB leads
python3 scripts/triage.py    --hunt-dir $HUNT   # reproduce each finding; validate or reject
python3 scripts/report.py    --hunt-dir $HUNT   # validated findings -> reports/INDEX.md
```
`orchestrate.py` records phase completion in `ledger.json`; re-running resumes where it stopped.
Use `--from scan` to force a restart at a phase.

## 2. What each phase covers

| Phase | Script | Detects / does |
|-------|--------|----------------|
| Recon | `recon.py` | subfinder/assetfinder + crt.sh subdomains **+ wordlist candidates**, concurrent live probe, tech fingerprint, gau/Wayback URLs, **content discovery** (wordlists/), **robots/sitemap**, **JS endpoint+param extraction**, **synthesized fuzz URLs** — all scope-filtered |
| Scan | `web_scan.py` | missing headers, **CORS** reflect+creds, **open redirect**, **exposed files**, **secrets**, **subdomain takeover**, **GraphQL introspection**, **SQLi** (error+time), **XSS**, **LFI/path-traversal**, **SSTI**, **SSRF** (metadata/file), **command injection** (time), **CRLF**, **host-header**, **JWT** (alg=none/weak HMAC), and with a session: **broken access control** + **IDOR/BOLA**. Concurrent (`--workers`) |
| CVE | `cve_intel.py` | **nuclei** (if installed); NVD + Exploit-DB leads from fingerprints; enriched with **CISA KEV** + **EPSS** to rank by real-world exploitability |
| Triage | `triage.py` | **differential verification** of every finding — payload triggers the signal, a benign control does not; time-based bugs use repeated baseline-vs-payload medians; SSTI needs two arithmetic proofs; JWT re-derived. Validates / rejects / flags-for-human |
| Report | `report.py` | per-finding markdown + severity-sorted `INDEX.md` with evidence, repro curl, EPSS/KEV, and a correlated **attack-chains** section |

### Why the results are trusted (false-positive discipline)
A raw detection is only a *lead*. Triage promotes it to **validated** only when it is provably
distinguishable from normal behaviour:
- **Differential:** the payload produces the signal and an equivalent benign control does **not**
  (kills always-reflecting pages, generic error pages, always-200 catch-alls).
- **Repeated timing:** time-based SQLi / command injection require a consistent median delta over
  several samples vs a `SLEEP(0)`/`sleep 0` baseline — random latency can't pass.
- **Second proof:** SSTI must evaluate two different expressions (`7*7=49` *and* `8*8=64`).
- **Deterministic:** JWT weaknesses are re-derived cryptographically (alg=none / HMAC re-crack).
- **Honest unknowns:** IDOR ownership and low-confidence CVE leads are never auto-trusted — they go
  to "needs manual review" with the exact reason.

Validated findings carry the verification method in their `validation_note`, so every report line is
defensible.

## 3. Where YOU (the agent) add value beyond the scripts

The scripts handle mechanical detection. Use your reasoning + tools (WebSearch, WebFetch, Bash,
Read) for what automation can't:
- **Profile the target first.** WebSearch the tech stack, recent CVEs, prior disclosed reports;
  feed product names into `cve_intel` keywords.
- **Business logic & access control (IDOR/BOLA, auth bypass, privilege escalation).** These need
  human-style reasoning about the app's intent — automation only flags hints. Test manually with
  the scope-gated `HttpClient` (see `lib/nethttp.py`) or curl within scope.
- **Chain findings** (e.g. open redirect + OAuth = token theft; SSRF + cloud metadata = creds).
- **Verify low-confidence leads** (NVD/Exploit-DB matches, `needs_manual` findings) before reporting.
- **Write the human-facing submission** from the generated markdown — tighten impact and PoC.

## 4. Output layout (`$HUNT/`)
```
scope.json        authorized targets + who confirmed + rate limit
ledger.json       phase/status/stats (resumable)
worklog.jsonl     append-only audit trail of every action
recon.json        hosts, live URLs, tech, collected URLs
evidence/         per-request capture (request+response+repro_curl) — your proof
findings/         raw_/validated_/rejected_ finding json
reports/          per-finding .md + INDEX.md
```

## 5. Tooling
Zero required deps (stdlib `urllib`). Opportunistically uses, if installed: `subfinder`,
`assetfinder`, `gau`, and **`nuclei`** (strongly recommended — biggest coverage boost).
For real wordlists, point recon/fuzzing at SecLists rather than the tiny samples in `wordlists/`.

## 6. Safety invariants (do not weaken)
- No request leaves the machine for a host outside `scope.json`.
- Rate limit is enforced centrally (`ScopeGuard.throttle`); honor the user's chosen rate.
- Third-party intel (crt.sh, NVD, GitHub, EPSS, CISA KEV…) uses a fixed allowlist in
  `lib/nethttp.py:INTEL_HOSTS`, never the target's credentials or arbitrary hosts.
- **Auth credentials** in `scope.json` are injected only *after* the scope gate confirms the host is
  in scope, so a session can never leak to a third party.
- Injection checks are **non-destructive** by design — detection reads a reflected signature or a
  timing delay; no data-modifying payloads are sent.
- Only test and report against authorized scope. If scope is unclear, ask — never assume.
