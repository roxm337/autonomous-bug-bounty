#!/usr/bin/env python3
"""
Finding model: severity, CWE, dedup, persistence, and report rendering.

A Finding moves through statuses: "raw" (scanner emitted it) -> "validated" (triage reproduced
it) or "rejected" (triage could not). Only validated findings reach the report.
"""

import hashlib
import json
import os
import time
from dataclasses import asdict, dataclass, field

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

# Default CWE per check type — used for the report and for severity sanity.
CWE_MAP = {
    "sqli": "CWE-89", "xss": "CWE-79", "ssrf": "CWE-918", "idor": "CWE-639",
    "open_redirect": "CWE-601", "cors": "CWE-942", "secret_exposure": "CWE-200",
    "exposed_file": "CWE-538", "subdomain_takeover": "CWE-350", "missing_headers": "CWE-693",
    "graphql_introspection": "CWE-200", "jwt_weakness": "CWE-347", "path_traversal": "CWE-22",
    "cve": "CWE-1395", "ssti": "CWE-1336", "xxe": "CWE-611",
    "lfi": "CWE-98", "command_injection": "CWE-78", "crlf": "CWE-113",
    "host_header": "CWE-644", "cache_poisoning": "CWE-525", "access_control": "CWE-285",
}


@dataclass
class Finding:
    type: str                       # e.g. "ssrf", "cors"
    target: str                     # host the finding belongs to
    url: str                        # specific URL/endpoint
    title: str
    severity: str                   # critical|high|medium|low|info
    description: str = ""
    impact: str = ""
    evidence_ids: list = field(default_factory=list)   # ids in evidence/ dir
    repro: str = ""                 # how to reproduce (curl, steps)
    confidence: int = 50            # 0-100, scanner's self-assessment
    cwe: str = ""
    status: str = "raw"             # raw|validated|rejected
    validation_note: str = ""
    param: str = ""
    # Exploitability enrichment (set by cve_intel for CVE-class findings).
    cvss: float = 0.0
    epss: float = 0.0               # 0-1 probability of exploitation in the wild (EPSS)
    kev: bool = False               # listed in CISA Known Exploited Vulnerabilities
    tags: list = field(default_factory=list)   # free-form: chain ids, "kev", etc.
    discovered_at: str = field(default_factory=lambda: time.strftime("%Y-%m-%dT%H:%M:%S"))
    id: str = ""

    def __post_init__(self):
        self.severity = (self.severity or "info").lower()
        if not self.cwe:
            self.cwe = CWE_MAP.get(self.type, "")
        if not self.id:
            self.id = self.dedup_key()[:12]

    def dedup_key(self) -> str:
        # Same vuln class on the same endpoint+param is one finding.
        basis = f"{self.type}|{self.target}|{_path_only(self.url)}|{self.param}".lower()
        return hashlib.sha1(basis.encode()).hexdigest()


def _path_only(url: str) -> str:
    from urllib.parse import urlsplit
    s = urlsplit(url)
    return f"{s.netloc}{s.path}"


# -- persistence ---------------------------------------------------------
def save(finding: Finding, hunt_dir: str):
    d = os.path.join(hunt_dir, "findings")
    os.makedirs(d, exist_ok=True)
    # Remove any earlier status-copy of the same finding so status transitions don't duplicate.
    for status in ("raw", "validated", "rejected"):
        stale = os.path.join(d, f"{status}_{finding.id}.json")
        if status != finding.status and os.path.exists(stale):
            os.remove(stale)
    with open(os.path.join(d, f"{finding.status}_{finding.id}.json"), "w") as f:
        json.dump(asdict(finding), f, indent=2)


def load_all(hunt_dir: str, status=None):
    d = os.path.join(hunt_dir, "findings")
    out = []
    if not os.path.isdir(d):
        return out
    for fn in sorted(os.listdir(d)):
        if not fn.endswith(".json"):
            continue
        with open(os.path.join(d, fn)) as f:
            data = json.load(f)
        if status and data.get("status") != status:
            continue
        out.append(Finding(**data))
    return out


def dedup(findings):
    seen, out = {}, []
    for f in findings:
        k = f.dedup_key()
        # keep the highest-confidence instance of each unique finding
        if k not in seen or f.confidence > seen[k].confidence:
            seen[k] = f
    for f in seen.values():
        out.append(f)
    # Priority order: severity, then real-world exploitability (KEV > EPSS), then confidence.
    out.sort(key=lambda x: (SEVERITY_ORDER.get(x.severity, 0), int(x.kev),
                            x.epss, x.confidence), reverse=True)
    return out


# -- reporting -----------------------------------------------------------
def _exploitability_rows(f: Finding) -> str:
    rows = ""
    if f.cvss:
        rows += f"\n| **CVSS** | {f.cvss} |"
    if f.epss:
        rows += f"\n| **EPSS** | {f.epss:.1%} chance of exploitation |"
    if f.kev:
        rows += "\n| **CISA KEV** | ⚠️ Known-exploited in the wild |"
    if f.tags:
        rows += f"\n| **Tags** | {', '.join(f.tags)} |"
    return rows


def to_markdown(f: Finding) -> str:
    return f"""# {f.title}

| | |
|---|---|
| **Severity** | {f.severity.upper()} |
| **Type / CWE** | {f.type} / {f.cwe or 'N/A'} |
| **Target** | {f.target} |
| **Endpoint** | {f.url} |
| **Confidence** | {f.confidence}% |
| **Status** | {f.status} |{_exploitability_rows(f)}
| **Discovered** | {f.discovered_at} |

## Description
{f.description or '_n/a_'}

## Impact
{f.impact or '_n/a_'}

## Proof of Concept / Reproduction
```
{f.repro or 'See evidence files: ' + ', '.join(f.evidence_ids)}
```

## Validation
{f.validation_note or '_pending triage_'}

## Evidence
{os.linesep.join('- evidence/' + e + '.json' for e in f.evidence_ids) or '_none_'}

---
*Report only against authorized scope. Generated by the Autonomous Bug Hunter skill.*
"""


def summary_table(findings) -> str:
    if not findings:
        return "_None._"
    lines = ["| Severity | Type | Endpoint | Confidence |", "|---|---|---|---|"]
    for f in findings:
        lines.append(f"| {f.severity.upper()} | {f.type} | {f.url} | {f.confidence}% |")
    return os.linesep.join(lines)
