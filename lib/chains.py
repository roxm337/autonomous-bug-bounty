#!/usr/bin/env python3
"""
Attack-chain correlation.

A single finding is one bug; a chain is the story that turns several into real impact. This pass
groups VALIDATED findings by host and surfaces escalation paths the scanner can't see on its own
— the part a human triager would write up. It never invents findings; every chain only references
bugs that were already verified.
"""
from collections import defaultdict

# Single high-impact findings whose realistic escalation is worth spelling out in the report.
SOLO = {
    "ssrf": ("critical", "SSRF → cloud metadata (169.254.169.254 / metadata.google.internal) → "
             "steal IAM credentials → pivot into internal services / full account compromise."),
    "sqli": ("high", "SQL injection → dump credentials & session tokens → authentication bypass and "
             "lateral access to other tenants' data."),
    "command_injection": ("critical", "Command execution → read secrets / establish foothold → "
                          "full server compromise."),
    "lfi": ("high", "Arbitrary file read → leak source, config and credentials; combine with log/"
            "session poisoning for potential RCE."),
    "ssti": ("high", "Template injection → sandbox escape → remote code execution in most engines."),
    "jwt_weakness": ("high", "Forge a token (alg=none / cracked HMAC) with elevated claims → "
                     "impersonate any user / admin → privilege escalation."),
    "subdomain_takeover": ("high", "Claim the dangling resource → serve content on a trusted "
                           "subdomain → steal scoped cookies, bypass CORS, phish convincingly."),
}

# Pairs that compound when present on the same host: (typeA, typeB) -> (severity, narrative).
PAIRS = {
    frozenset({"open_redirect", "cors"}):
        ("high", "Open redirect + credentialed CORS: bounce a victim through the trusted origin to "
         "leak authenticated responses cross-origin."),
    frozenset({"xss", "missing_headers"}):
        ("high", "Reflected XSS with no CSP/X-Frame-Options: the XSS runs unmitigated — session "
         "theft and clickjacking are both viable."),
    frozenset({"xss", "cors"}):
        ("high", "XSS + permissive CORS: script-driven mass exfiltration of authenticated data."),
    frozenset({"open_redirect", "secret_exposure"}):
        ("high", "Open redirect + exposed OAuth/client secret: redirect_uri abuse to capture "
         "auth codes/tokens."),
    frozenset({"ssrf", "secret_exposure"}):
        ("critical", "SSRF + leaked keys: reach internal services and authenticate to them with the "
         "exposed credentials."),
    frozenset({"idor", "access_control"}):
        ("critical", "Broken object- and function-level authorization together: enumerate and act on "
         "arbitrary users' resources."),
    frozenset({"subdomain_takeover", "cors"}):
        ("critical", "Takeover a trusted subdomain that the CORS policy allows → fully bypass the "
         "same-origin protections for authenticated endpoints."),
}


def derive_chains(findings):
    """Return a list of chain dicts: {host, severity, title, components, narrative}."""
    by_host = defaultdict(list)
    for f in findings:
        by_host[f.target or f.url].append(f)

    chains = []
    for host, fs in sorted(by_host.items()):
        types = {f.type for f in fs}

        for combo, (sev, narrative) in PAIRS.items():
            if combo <= types:
                chains.append({
                    "host": host, "severity": sev,
                    "title": " + ".join(sorted(combo)) + f" chain on {host}",
                    "components": sorted(combo), "narrative": narrative,
                })

        for t, (sev, narrative) in SOLO.items():
            if t in types and not _covered_by_pair(t, types):
                ex = next((f for f in fs if f.type == t), None)
                chains.append({
                    "host": host, "severity": sev,
                    "title": f"{t} escalation on {host}",
                    "components": [t], "narrative": narrative,
                    "endpoint": ex.url if ex else "",
                })

    order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    chains.sort(key=lambda c: order.get(c["severity"], 0), reverse=True)
    return chains


def _covered_by_pair(t, types):
    """Suppress a solo note if the type already appears in a (stronger) pair chain for this host."""
    for combo in PAIRS:
        if t in combo and combo <= types:
            return True
    return False


def to_markdown(chains):
    if not chains:
        return "_No multi-finding attack chains correlated._"
    lines = []
    for c in chains:
        lines.append(f"### [{c['severity'].upper()}] {c['title']}")
        lines.append(f"- **Components:** {', '.join(c['components'])}")
        if c.get("endpoint"):
            lines.append(f"- **Entry point:** {c['endpoint']}")
        lines.append(f"- **Path to impact:** {c['narrative']}")
        lines.append("")
    return "\n".join(lines)
