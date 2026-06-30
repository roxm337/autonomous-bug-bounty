#!/usr/bin/env python3
"""
Known-vulnerability intelligence:
  1. nuclei (if installed) against live URLs — the strongest signal, parsed into findings.
  2. NVD keyword search for detected tech -> CVE leads (low confidence; flagged for manual check).
  3. Exploit-DB CSV match for detected products.

CVE leads are emitted as low-confidence raw findings of type "cve" (a research lead, not a
confirmed exploit). nuclei hits are higher confidence since they actively matched.
"""
import _bootstrap  # noqa: F401
import argparse
import csv
import json
import os
import re
import shutil
import subprocess
import time
from urllib.parse import quote

from lib.hunt import Hunt
from lib.findings import Finding, save
from lib.nethttp import intel_get
from lib.scope import ScopeGuard, normalize_host

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={}&resultsPerPage=10"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss?cve={}"
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)


def load_kev(cache_dir):
    """Set of CVE ids in the CISA Known Exploited Vulnerabilities catalog (cached 24h)."""
    os.makedirs(cache_dir, exist_ok=True)
    path = os.path.join(cache_dir, "kev.json")
    if not (os.path.exists(path) and time.time() - os.path.getmtime(path) < 86400):
        r = intel_get(KEV_URL)
        if r.ok and r.body:
            with open(path, "w", encoding="utf-8") as f:
                f.write(r.body)
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        return {v["cveID"].upper() for v in data.get("vulnerabilities", [])}
    except Exception:
        return set()


def epss_scores(cve_ids):
    """Map CVE id -> EPSS probability (0-1) for the given ids (batched)."""
    out = {}
    ids = [c.upper() for c in cve_ids if c]
    for i in range(0, len(ids), 50):
        batch = ",".join(ids[i:i + 50])
        r = intel_get(EPSS_URL.format(batch))
        if not r.ok:
            continue
        try:
            for row in json.loads(r.body).get("data", []):
                out[row["cve"].upper()] = float(row.get("epss", 0) or 0)
        except Exception:
            pass
    return out


def enrich(findings, kev, epss):
    """Attach KEV flag + EPSS score to CVE-class findings and re-prioritize severity/confidence."""
    for f in findings:
        cid_match = CVE_RE.search(f"{f.title} {f.url} {f.description}")
        if not cid_match:
            continue
        cid = cid_match.group(0).upper()
        f.epss = epss.get(cid, f.epss)
        if cid in kev:
            f.kev = True
            f.tags = sorted(set(f.tags + ["kev"]))
            f.severity = "critical"
            f.confidence = max(f.confidence, 80)
        elif f.epss >= 0.5:
            f.confidence = max(f.confidence, 60)
            f.tags = sorted(set(f.tags + ["high-epss"]))


def nvd_leads(keyword):
    r = intel_get(NVD.format(quote(keyword)))
    out = []
    if not r.ok:
        return out
    try:
        data = json.loads(r.body)
    except Exception:
        return out
    for v in data.get("vulnerabilities", []):
        c = v.get("cve", {})
        metrics = c.get("metrics", {})
        score = None
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if key in metrics and metrics[key]:
                score = metrics[key][0]["cvssData"]["baseScore"]
                break
        desc = next((d["value"] for d in c.get("descriptions", []) if d["lang"] == "en"), "")
        out.append({"id": c.get("id"), "cvss": score, "summary": desc[:200]})
    return out


def edb_matches(keyword, csv_path):
    if not os.path.exists(csv_path):
        return []
    out = []
    with open(csv_path, encoding="utf-8", errors="ignore") as f:
        for row in csv.DictReader(f):
            if keyword.lower() in (row.get("description") or "").lower():
                out.append({"id": row.get("id"), "desc": row.get("description"),
                            "codes": row.get("codes", "")})
    return out[:10]


def ensure_edb(cache_dir):
    os.makedirs(cache_dir, exist_ok=True)
    path = os.path.join(cache_dir, "files_exploits.csv")
    if os.path.exists(path) and time.time() - os.path.getmtime(path) < 86400:
        return path
    r = intel_get("https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv")
    if r.ok and r.body:
        with open(path, "w", encoding="utf-8") as f:
            f.write(r.body)
    return path if os.path.exists(path) else None


def run_nuclei(hunt, guard, live_urls):
    if not shutil.which("nuclei"):
        print("[*] nuclei not installed — skipping templated scan (recommended: install it).")
        return []
    targets = [u for u in live_urls if guard.is_in_scope(u)]
    if not targets:
        return []
    tf = os.path.join(hunt.dir, "_nuclei_targets.txt")
    with open(tf, "w") as f:
        f.write("\n".join(targets))
    print(f"[*] Running nuclei against {len(targets)} live URLs")
    findings = []
    try:
        proc = subprocess.run(
            ["nuclei", "-l", tf, "-jsonl", "-silent", "-rate-limit",
             str(int(guard.min_interval and 1 / guard.min_interval or 10)), "-severity",
             "low,medium,high,critical"],
            capture_output=True, text=True, timeout=1800)
        for line in proc.stdout.splitlines():
            try:
                ev = json.loads(line)
            except Exception:
                continue
            info = ev.get("info", {})
            findings.append(Finding(
                type="cve", target=normalize_host(ev.get("host", "")),
                url=ev.get("matched-at", ev.get("host", "")),
                title=f"nuclei: {info.get('name', ev.get('template-id'))}",
                severity=info.get("severity", "info"),
                description=info.get("description", "")[:300],
                impact="; ".join(info.get("tags", [])),
                confidence=85, repro=f"nuclei -id {ev.get('template-id')} -u {ev.get('host')}",
            ))
    except Exception as e:
        print(f"    [!] nuclei error: {e}")
    return findings


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--hunt-dir", required=True)
    args = p.parse_args()

    hunt = Hunt(args.hunt_dir)
    guard = ScopeGuard.from_hunt(args.hunt_dir)
    with open(os.path.join(args.hunt_dir, "recon.json")) as f:
        recon = json.load(f)

    collected = []  # all CVE-class findings; enriched with KEV/EPSS then saved

    # nuclei first (active, high signal)
    live_urls = [l["url"] for l in recon.get("live", [])]
    for f in run_nuclei(hunt, guard, live_urls):
        collected.append(f)
        print(f"    [{f.severity.upper()}] nuclei: {f.title} @ {f.url}")
        hunt.log("finding", type="cve", severity=f.severity, url=f.url)

    # passive CVE/exploit leads from fingerprints
    edb = ensure_edb(os.path.join(args.hunt_dir, "exploit_cache"))
    keywords = set()
    for url, tech in recon.get("tech", {}).items():
        for v in [tech.get("server"), tech.get("powered_by"), tech.get("cms")]:
            if v and len(v) > 2:
                keywords.add(v.split("/")[0].strip())
        for fw in tech.get("frameworks", []):
            keywords.add(fw)

    for kw in list(keywords)[:8]:
        for lead in nvd_leads(kw)[:3]:
            if not lead.get("id"):
                continue
            host = normalize_host(next(iter(recon.get("tech", {})), ""))
            collected.append(Finding(
                type="cve", target=host, url=kw,
                title=f"CVE lead {lead['id']} for {kw}",
                severity=_sev(lead.get("cvss")), cvss=lead.get("cvss") or 0.0,
                description=lead["summary"], confidence=30,
                validation_note="Research lead from NVD keyword match — verify version applies."))
        for m in (edb_matches(kw, edb)[:3] if edb else []):
            collected.append(Finding(
                type="cve", target="", url=kw,
                title=f"Exploit-DB {m['id']} matches '{kw}'",
                severity="info", description=m["desc"], confidence=25,
                repro=f"https://www.exploit-db.com/exploits/{m['id']}",
                validation_note="Exploit-DB keyword match — confirm version/applicability."))

    # Exploit-prediction enrichment: rank leads by real-world exploitation likelihood.
    cve_ids = {CVE_RE.search(f"{f.title} {f.description}").group(0)
               for f in collected if CVE_RE.search(f"{f.title} {f.description}")}
    kev = load_kev(os.path.join(args.hunt_dir, "exploit_cache"))
    epss = epss_scores(cve_ids) if cve_ids else {}
    enrich(collected, kev, epss)
    kev_hits = sum(1 for f in collected if f.kev)
    for f in collected:
        save(f, hunt.dir)

    hunt.stat("cve_leads", len(collected))
    hunt.stat("kev_hits", kev_hits)
    hunt.set_phase("triage")
    print(f"[+] CVE intel complete: {len(collected)} leads ({kev_hits} in CISA KEV, "
          f"{len(epss)} EPSS-scored).")


def _sev(cvss):
    if cvss is None:
        return "info"
    if cvss >= 9: return "critical"
    if cvss >= 7: return "high"
    if cvss >= 4: return "medium"
    return "low"


if __name__ == "__main__":
    main()
