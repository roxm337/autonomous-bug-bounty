#!/usr/bin/env python3
"""
Agent-driven, read-only manual probes for the bimm.university hunt.

Targets the specific tech we fingerprinted (WordPress / Magento / Joomla) with NON-DESTRUCTIVE,
read-only checks that the generic web_scan does not cover:

  WordPress:  /wp-json/wp/v2/users  (REST user enumeration)
              /xmlrpc.php           (system.listMethods -> pingback/multicall exposure)
              version disclosure     (generator meta / readme.html / ?ver= on core assets)
              /wp-content/debug.log  (WP_DEBUG log leak — esp. staging)
  Magento:    /magento_version       (edition+version -> CosmicSting/SessionReaper exposure mapping)
  Joomla:     /administrator/manifests/files/joomla.xml (version manifest)

Every request goes through the scope-gated, rate-limited, evidence-capturing HttpClient.
A finding is only emitted when THIS request confirms the signal, so it is saved as "validated".
No exploitation payloads (no XXE/RCE/SQLi) are sent — detection is version/behaviour based.
"""
import _bootstrap  # noqa: F401
import argparse
import json
import re

from lib.hunt import Hunt
from lib.findings import Finding, save
from lib.nethttp import HttpClient
from lib.scope import ScopeGuard, normalize_host

WP_HOSTS = []  # filled from recon tech
MAGENTO_HOSTS = []
JOOMLA_HOSTS = []


def emit(hunt, **kw):
    f = Finding(**kw)
    save(f, hunt.dir)
    print(f"  [{f.severity.upper()}] {f.type}: {f.url} (conf {f.confidence}) [{f.status}]")
    hunt.log("finding", type=f.type, severity=f.severity, url=f.url)
    return f


def wp_user_enum(hunt, client, base, host):
    url = base.rstrip("/") + "/wp-json/wp/v2/users?per_page=100"
    r = client.get(url)
    if r.status == 200 and r.body.strip().startswith("[") and '"slug"' in r.body:
        try:
            users = json.loads(r.body)
        except Exception:
            users = []
        names = [f"{u.get('id')}:{u.get('slug')} ({u.get('name')})" for u in users if isinstance(u, dict)]
        if names:
            emit(hunt, type="idor", target=host, url=url, severity="medium", status="validated",
                 title=f"WordPress REST API user enumeration on {host}",
                 description=("Unauthenticated GET /wp-json/wp/v2/users returns the full author list "
                              f"({len(names)} users) including login slugs and display names: "
                              + "; ".join(names[:15]) + ("..." if len(names) > 15 else "")),
                 impact=("Leaks valid usernames (login slugs) for every content author, enabling "
                         "targeted password-spraying / brute force against wp-login.php and xmlrpc."),
                 confidence=95, evidence_ids=[r.evidence_id], cwe="CWE-200",
                 validation_note=f"Confirmed live: HTTP 200 JSON array, {len(names)} user objects with slug+name.",
                 repro=f"curl -sk '{url}'")
            return names
    return []


def wp_xmlrpc(hunt, client, base, host):
    url = base.rstrip("/") + "/xmlrpc.php"
    body = "<?xml version=\"1.0\"?><methodCall><methodName>system.listMethods</methodName><params></params></methodCall>"
    r = client.post(url, data=body, headers={"Content-Type": "text/xml"})
    if r.status == 200 and "methodResponse" in r.body:
        has_pingback = "pingback.ping" in r.body
        has_multicall = "system.multicall" in r.body
        if has_pingback or has_multicall:
            risks = []
            if has_multicall:
                risks.append("system.multicall (brute-force amplification — many logins per request)")
            if has_pingback:
                risks.append("pingback.ping (SSRF / DDoS reflection)")
            emit(hunt, type="cve", target=host, url=url, severity="medium", status="validated",
                 title=f"WordPress XML-RPC enabled with risky methods on {host}",
                 description="xmlrpc.php answers system.listMethods and exposes: " + "; ".join(risks),
                 impact=("Enables credential brute-force amplification via system.multicall and/or "
                         "SSRF/DDoS reflection via pingback.ping."),
                 confidence=90, evidence_ids=[r.evidence_id], cwe="CWE-636",
                 validation_note="Confirmed: HTTP 200 methodResponse listing the methods above.",
                 repro=(f"curl -sk '{url}' -H 'Content-Type: text/xml' "
                        f"--data '<methodCall><methodName>system.listMethods</methodName></methodCall>'"))


def wp_version(hunt, client, base, host):
    r = client.get(base)
    ver = None
    m = re.search(r'<meta name="generator" content="WordPress ([0-9.]+)"', r.body)
    if m:
        ver = m.group(1)
    if not ver:
        m = re.search(r'/wp-(?:includes|admin)/[^"\']*\?ver=([0-9]+\.[0-9]+(?:\.[0-9]+)?)', r.body)
        if m:
            ver = m.group(1)
    if ver:
        # WP 6.1.1 (2022) is years behind; flag as outdated info-level disclosure.
        outdated = tuple(int(x) for x in ver.split(".")) < (6, 5)
        emit(hunt, type="cve", target=host, url=base, severity="low" if outdated else "info",
             status="validated",
             title=f"WordPress version disclosed ({ver}) on {host}",
             description=f"WordPress core version {ver} is disclosed via page source."
                         + (" This release is significantly outdated and missing security fixes." if outdated else ""),
             impact="Lets attackers map the install to known core/plugin CVEs.",
             confidence=90, evidence_ids=[r.evidence_id], cwe="CWE-200",
             validation_note=f"Version {ver} parsed from homepage HTML.",
             repro=f"curl -sk '{base}' | grep -Eo 'WordPress [0-9.]+|ver=[0-9.]+'")
    return ver


def wp_debug_log(hunt, client, base, host):
    url = base.rstrip("/") + "/wp-content/debug.log"
    r = client.get(url)
    if r.status == 200 and len(r.body) > 20 and ("PHP" in r.body or "Stack trace" in r.body or "WordPress database error" in r.body):
        emit(hunt, type="exposed_file", target=host, url=url, severity="high", status="validated",
             title=f"WordPress debug.log publicly readable on {host}",
             description="WP_DEBUG_LOG output is world-readable, leaking PHP errors, paths and queries.",
             impact="Discloses server paths, plugin internals, and sometimes secrets/SQL — aids exploitation.",
             confidence=90, evidence_ids=[r.evidence_id], cwe="CWE-532",
             validation_note=f"HTTP 200, {len(r.body)} bytes containing PHP/error markers.",
             repro=f"curl -sk '{url}'")


# Magento version -> CVE exposure (informational; detection only, no exploitation)
def magento_version(hunt, client, base, host):
    url = base.rstrip("/") + "/magento_version"
    r = client.get(url)
    if r.status == 200 and "Magento" in r.body and len(r.body) < 200:
        ver = r.body.strip()
        emit(hunt, type="cve", target=host, url=url, severity="medium", status="validated",
             title=f"Magento version disclosed via /magento_version on {host}",
             description=f"/magento_version returns: {ver}. This pinpoints the exact build for CVE matching "
                         "(e.g. CosmicSting CVE-2024-34102, SessionReaper CVE-2025-54236).",
             impact="Precise version disclosure lets attackers select known unauth RCE/XXE exploits.",
             confidence=90, evidence_ids=[r.evidence_id], cwe="CWE-200",
             validation_note=f"HTTP 200 body: {ver!r}",
             repro=f"curl -sk '{url}'")
        return ver
    # Even when /magento_version is locked down, note we could not pin the version.
    return None


def joomla_version(hunt, client, base, host):
    url = base.rstrip("/") + "/administrator/manifests/files/joomla.xml"
    r = client.get(url)
    if r.status == 200 and "<version>" in r.body:
        m = re.search(r"<version>([^<]+)</version>", r.body)
        ver = m.group(1) if m else "?"
        emit(hunt, type="cve", target=host, url=url, severity="low", status="validated",
             title=f"Joomla version manifest readable ({ver}) on {host}",
             description=f"joomla.xml manifest is publicly readable, disclosing Joomla version {ver}.",
             impact="Enables precise CVE mapping for the Joomla core/extensions.",
             confidence=90, evidence_ids=[r.evidence_id], cwe="CWE-200",
             validation_note=f"HTTP 200 manifest, version {ver}.",
             repro=f"curl -sk '{url}'")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--hunt-dir", required=True)
    args = p.parse_args()

    hunt = Hunt(args.hunt_dir)
    guard = ScopeGuard.from_hunt(args.hunt_dir)
    client = HttpClient(guard, evidence_dir=hunt.evidence_dir)

    with open(f"{args.hunt_dir}/recon.json") as f:
        recon = json.load(f)

    for url, tech in recon.get("tech", {}).items():
        cms = (tech.get("cms") or "").lower()
        host = normalize_host(url)
        if not guard.is_in_scope(host):
            continue
        print(f"[*] Manual probe {url} ({cms or 'unknown'})")
        if cms == "wordpress":
            wp_version(hunt, client, url, host)
            wp_user_enum(hunt, client, url, host)
            wp_xmlrpc(hunt, client, url, host)
            wp_debug_log(hunt, client, url, host)
        elif cms == "magento":
            magento_version(hunt, client, url, host)
        elif cms == "joomla":
            joomla_version(hunt, client, url, host)

    print("[+] Manual probe complete.")


if __name__ == "__main__":
    main()
