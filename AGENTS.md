# AGENTS.md — Bug Hunter

Instructions for any coding agent (Codex, etc.) working in this repo.

## What this is
An autonomous, authorization-gated bug bounty pipeline. The full playbook is in `SKILL.md`;
the methodology reference is in `knowledge/methodology.txt`. Read `SKILL.md` before running.

Coverage: recon (subdomains + wordlist + content discovery + JS/param extraction) → active scan
(headers, CORS, open-redirect, exposed files, secrets, takeover, GraphQL, SQLi, XSS, LFI, SSTI,
SSRF, command-injection, CRLF, host-header, JWT, and with a session: access-control + IDOR) →
CVE intel (nuclei + NVD/Exploit-DB, enriched with CISA KEV + EPSS) → **differential verification**
triage → report with correlated attack chains. Scanners run concurrently (`--workers`); the global
rate limit is always honored.

## Accuracy / trust rule
Never report a raw detection. A finding is only "validated" when triage proves it differentially —
the payload triggers the signal and a benign control does not (time-based bugs use repeated
baseline-vs-payload medians; SSTI needs two arithmetic proofs; JWT is re-derived). IDOR ownership
and low-confidence CVE leads are "needs manual review", not validated. Don't weaken this in `triage.py`.

## Hard rules (do not violate)
1. **Authorization first.** Never scan a host until the user explicitly confirms they are
   authorized to test it (a bug-bounty program that permits automation, or written permission).
   If the user cannot confirm, STOP — run nothing against the target.
2. **Scope is enforced.** `init_hunt.py` records authorization in `scope.json`; every script
   refuses any host outside it. To add a host mid-hunt, re-confirm with the user and use
   `init_hunt.py --add`. Do not bypass `lib/scope.py`.
3. **Honor the rate limit** the user set (`--rate`). Do not weaken the guardrails in `lib/`.

## How to run
```bash
# 1. After the user confirms authorization:
python3 scripts/init_hunt.py --domains <domain> [--domains "*.<domain>"] \
  --confirmed-by "<who/program>" --rate 3
#    optional authenticated session (enables access-control / IDOR):
#    --cookie "session=..." --bearer "<jwt>" --auth-header "X-API-Key: ..."
#    -> last printed line is the hunt dir; use it below as HUNT

# 2. Autonomous, resumable hunt:
python3 scripts/orchestrate.py --hunt-dir <HUNT>

# 3. Results: <HUNT>/reports/INDEX.md  (evidence in <HUNT>/evidence/)
```

## Where the agent adds value beyond the scripts
- Profile the target first (web search: tech stack, recent CVEs, prior disclosures).
- Manually test what automation can't: access control (IDOR/BOLA), auth bypass, business logic,
  SSRF chains. Use the scope-gated client in `lib/nethttp.py` or curl within scope.
- Verify low-confidence / `needs_manual` findings before reporting; tighten the human-facing PoC.

## Requirements
Python 3 only (stdlib). Optional, auto-detected: `nuclei`, `subfinder`, `gau`, `assetfinder`.
