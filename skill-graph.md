# Bug Hunter — Skill Graph

A graphic map of the autonomous, authorization-gated bug-bounty agent. The **agent (you)**
drives strategy; the **scripts** do mechanical, evidence-producing work; the **lib** layer
enforces the safety invariants on every network call.

---

## 1. End-to-end pipeline

```mermaid
flowchart TD
    U([User]) -->|"hunt / scan / bug bounty"| GATE

    subgraph GATE["🔒 0. AUTHORIZATION GATE — every time"]
        Q["AskUserQuestion:<br/>exact domains? wildcard?<br/>authorized? out-of-scope? rate?"]
        Q -->|confirmed| INIT["init_hunt.py<br/>writes scope.json"]
        Q -->|cannot confirm| STOP([⛔ STOP — run nothing])
    end

    INIT --> ORCH{orchestrate.py<br/>resumable via ledger.json}

    ORCH --> RECON
    RECON --> SCAN
    SCAN --> CVE
    CVE --> TRIAGE
    TRIAGE --> REPORT
    REPORT --> OUT([reports/INDEX.md])

    subgraph PIPE["1. Phases — each loads scope.json, refuses out-of-scope hosts"]
        RECON["🛰️ recon.py<br/>subdomains · live probe<br/>tech fingerprint · URL collect"]
        SCAN["⚡ web_scan.py<br/>active vuln checks<br/>→ raw_ findings"]
        CVE["📚 cve_intel.py<br/>nuclei + NVD + Exploit-DB"]
        TRIAGE["🔬 triage.py<br/>re-issue request, confirm signal<br/>→ validated_ / rejected_"]
        REPORT["📝 report.py<br/>per-finding md + severity index"]
    end

    classDef gate fill:#ffe0e0,stroke:#c00,stroke-width:2px;
    classDef stop fill:#c00,color:#fff,stroke:#900,stroke-width:2px;
    class GATE,Q,INIT gate;
    class STOP stop;
```

Phase-by-phase is the same scripts, run individually so the agent can reason and adapt between
them. `orchestrate.py` records completion in `ledger.json`; re-running resumes. `--from scan`
forces a restart at a phase.

---

## 2. Layered architecture

```mermaid
flowchart LR
    subgraph AGENT["🧠 AGENT LAYER — judgement (you)"]
        direction TB
        A1["Profile target<br/>(WebSearch CVEs, stack, disclosures)"]
        A2["Access control: IDOR/BOLA, auth bypass"]
        A3["Business logic + chain findings<br/>(redirect+OAuth, SSRF+metadata)"]
        A4["Verify needs_manual leads<br/>write human PoC"]
    end

    subgraph SCRIPTS["⚙️ SCRIPT LAYER — mechanical detection"]
        direction TB
        S1[init_hunt] --> S2[recon] --> S3[web_scan]
        S3 --> S4[cve_intel] --> S5[triage] --> S6[report]
        S7[orchestrate] -.drives.-> S2 & S3 & S4 & S5 & S6
        S8[manual_probe<br/>WP/Magento/Joomla]
    end

    subgraph LIB["🛡️ LIB LAYER — safety invariants (do not weaken)"]
        direction TB
        L1["scope.py<br/>ScopeGuard · anchored-dot match<br/>is_in_scope / assert_in_scope / throttle"]
        L2["nethttp.py<br/>HttpClient: scope-check + throttle + capture<br/>intel_get → INTEL_HOSTS allowlist"]
        L3["findings.py<br/>Finding model · severity/CWE · dedup · markdown"]
        L4["hunt.py<br/>Hunt: ledger + worklog + phase state"]
    end

    AGENT -.uses scope-gated client / curl.-> LIB
    SCRIPTS -->|every network call| LIB
    L2 --> L1
    S1 --> L1 & L4
    S2 & S3 & S4 & S5 --> L2 & L3 & L4
    S6 --> L3 & L4
```

**Hard rule:** no request leaves the machine for a host outside `scope.json`. Third-party intel
(crt.sh, NVD, GitHub…) is restricted to `lib/nethttp.py:INTEL_HOSTS` — never the target's
credentials or arbitrary hosts.

---

## 3. What the scanner detects (web_scan.py)

```mermaid
mindmap
  root((web_scan.py<br/>Scanner))
    Headers
      check_headers — missing security headers
    Cross-origin
      check_cors — reflect + credentials
    Redirection
      check_open_redirect
    Exposure
      check_exposed_files — .git/.env/actuator
      check_secrets — secrets in JS
      check_takeover — dangling subdomain
    API
      check_graphql — introspection
    Injection
      check_sqli — error + double-confirmed time-based
      check_xss — reflected
```

Access control (IDOR/BOLA), business logic, and SSRF chains are **agent-driven** — scripts flag
hints; the agent reasons and tests through the scope-gated client.

---

## 4. Data / evidence flow

```mermaid
flowchart LR
    init[init_hunt.py] -->|writes| scope[(scope.json<br/>authorized + who + rate)]
    init -->|creates| ledger[(ledger.json<br/>resumable phase state)]

    recon[recon.py] -->|writes| reconj[(recon.json<br/>hosts · live URLs · tech)]
    scan[web_scan.py] -->|raw_| findings[(findings/<br/>raw_ / validated_ / rejected_)]
    cve[cve_intel.py] -->|raw_| findings
    scan & cve & recon -->|per-request| evidence[(evidence/<br/>request+response+repro_curl)]

    reconj --> scan
    findings -->|reproduce| triage[triage.py]
    triage -->|validated_ / rejected_| findings
    findings -->|validated only| report[report.py]
    report --> reports[(reports/<br/>per-finding .md + INDEX.md)]

    ALL[every script] -.appends.-> worklog[(worklog.jsonl<br/>append-only audit trail)]
```

Output layout under `$HUNT/`:

| Artifact | Role |
|---|---|
| `scope.json` | authorized targets + who confirmed + rate limit |
| `ledger.json` | phase/status/stats — resumable |
| `worklog.jsonl` | append-only audit trail of every action |
| `recon.json` | hosts, live URLs, tech, collected URLs |
| `evidence/` | per-request capture (request+response+repro curl) — proof |
| `findings/` | `raw_` / `validated_` / `rejected_` finding JSON |
| `reports/` | per-finding `.md` + severity-sorted `INDEX.md` |

---

## 5. Safety invariants (the guardrails)

```mermaid
flowchart TD
    REQ["any outbound request"] --> CHK{host in scope.json?}
    CHK -->|no| REFUSE([⛔ refused before a packet is sent])
    CHK -->|yes| THR["ScopeGuard.throttle<br/>honor user rate (rps)"]
    THR --> CAP["capture evidence<br/>request + response + repro_curl"]
    CAP --> SEND([send])

    INTEL["third-party intel call"] --> ALLOW{host in INTEL_HOSTS?}
    ALLOW -->|no| REFUSE
    ALLOW -->|yes| SEND

    classDef bad fill:#c00,color:#fff,stroke:#900;
    class REFUSE bad;
```

1. No request leaves the machine for a host outside `scope.json`.
2. Rate limit enforced centrally (`ScopeGuard.throttle`) — honor the user's chosen rate.
3. Intel calls use the fixed `INTEL_HOSTS` allowlist, never target creds / arbitrary hosts.
4. Only test and report against authorized scope. If scope is unclear, **ask — never assume.**

---

## Legend

- 🔒 / ⛔ — authorization & safety gates (blocking)
- 🧠 — agent judgement (not automatable)
- ⚙️ — runnable scripts (mechanical)
- 🛡️ — enforced library invariants (do not weaken)
- `(cylinder)` — persisted artifact under `$HUNT/`
