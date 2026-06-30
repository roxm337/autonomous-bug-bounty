#!/usr/bin/env python3
"""
Recon phase: discover assets, probe which are live, fingerprint tech, collect URLs.
Everything is filtered through the authorized scope — discovered hosts outside scope are dropped.

External tools (subfinder/assetfinder/gau) are used opportunistically if installed; otherwise
stdlib-only fallbacks (crt.sh, web.archive.org) keep it working with zero dependencies.
"""
import _bootstrap  # noqa: F401
import argparse
import json
import os
import re
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit, urljoin

from lib.hunt import Hunt
from lib.nethttp import HttpClient, intel_get
from lib.scope import ScopeGuard, normalize_host

SKILL_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# High-value paths probed on every live host (merged with wordlists/directories.txt). Point
# CONTENT_WORDLIST at SecLists for real coverage; this is a sane always-on baseline.
DEFAULT_PATHS = [
    "admin", "login", "api", "api/v1", "api/v2", "graphql", "graphiql", "swagger.json",
    "swagger-ui.html", "openapi.json", "api-docs", "v2/api-docs", "redoc", ".git/config",
    ".env", "backup", "backup.zip", "dump.sql", "config.json", ".well-known/security.txt",
    "actuator", "actuator/health", "actuator/env", "metrics", "server-status", "phpinfo.php",
    "wp-login.php", "wp-json", "user", "users", "account", "dashboard", "console", "debug",
    "health", "info", "status", "test", "dev", "staging", "old", "uploads", "robots.txt",
]


def _load_wordlist(name, default):
    path = os.path.join(SKILL_ROOT, "wordlists", name)
    words = list(default)
    if os.path.exists(path):
        with open(path, encoding="utf-8", errors="ignore") as f:
            words += [l.strip() for l in f if l.strip() and not l.startswith("#")]
    seen, out = set(), []
    for w in words:
        if w not in seen:
            seen.add(w); out.append(w)
    return out


def from_tool(cmd, timeout=120):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return [l.strip() for l in r.stdout.splitlines() if l.strip()]
    except Exception:
        return []


def subdomains(domain, guard):
    found = set()
    if shutil.which("subfinder"):
        found.update(from_tool(["subfinder", "-d", domain, "-silent"]))
    if shutil.which("assetfinder"):
        found.update(from_tool(["assetfinder", "--subs-only", domain]))
    # crt.sh fallback (always available)
    r = intel_get(f"https://crt.sh/?q=%25.{domain}&output=json")
    if r.ok and r.body.strip().startswith("["):
        try:
            for entry in json.loads(r.body):
                for name in str(entry.get("name_value", "")).split("\n"):
                    name = name.strip().lstrip("*.").lower()
                    if name.endswith(domain):
                        found.add(name)
        except Exception:
            pass
    found.add(domain)
    # SAFETY: keep only authorized hosts
    return sorted(h for h in found if guard.is_in_scope(h))


def probe(host, client):
    """Return live URL + status for http/https, or None."""
    for scheme in ("https", "http"):
        r = client.get(f"{scheme}://{host}")
        if r.status is not None:
            return {"url": f"{scheme}://{host}", "status": r.status,
                    "server": r.header("Server"), "title": _title(r.body)}
    return None


def _title(body):
    m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    return (m.group(1).strip()[:120] if m else "")


def fingerprint(url, client):
    r = client.get(url)
    tech = {"server": r.header("Server"), "powered_by": r.header("X-Powered-By"),
            "cms": None, "frameworks": [], "url": url}
    body = r.body.lower()
    hdrs = " ".join(f"{k}:{v}" for k, v in r.headers.items()).lower()
    sigs = {
        "WordPress": "/wp-content/", "Drupal": "drupal-", "Joomla": "joomla",
        "Magento": "mage/", "Shopify": "cdn.shopify",
    }
    for name, sig in sigs.items():
        if sig in body:
            tech["cms"] = name
            break
    for name, sig in {"React": "react", "Vue": "vue.js", "Angular": "ng-version",
                      "Next.js": "/_next/", "Laravel": "laravel_session",
                      "Django": "csrftoken", "Express": "express"}.items():
        if sig in body or sig in hdrs:
            tech["frameworks"].append(name)
    return tech


def collect_urls(domain, guard):
    """Historical URLs from gau (if present) or the Wayback CDX API."""
    urls = set()
    if shutil.which("gau"):
        urls.update(from_tool(["gau", "--subs", domain], timeout=120))
    else:
        r = intel_get(
            f"https://web.archive.org/cdx/search/cdx?url=*.{domain}/*"
            f"&output=text&fl=original&collapse=urlkey&limit=2000"
        )
        if r.ok:
            urls.update(l.strip() for l in r.body.splitlines() if l.strip())
    return sorted(u for u in urls if guard.is_in_scope(u))[:2000]


def discover_content(base, client, words, guard):
    """Probe high-value paths on a live host. Catch-all aware; returns interesting URLs."""
    base = base.rstrip("/")
    rand = client.get(f"{base}/bhqz-nonexistent-9z7x42")
    catchall_body = rand.body if rand.status == 200 else None
    found = []
    for w in words:
        url = f"{base}/{w.lstrip('/')}"
        if not guard.is_in_scope(url):
            continue
        r = client.get(url)
        if r.status is None or r.status == 404:
            continue
        if r.status == 200 and catchall_body is not None and r.body == catchall_body:
            continue  # server 200s everything — not a real hit
        if r.status in (200, 201, 204, 301, 302, 307, 401, 403, 500):
            found.append({"url": url, "status": r.status})
    return found


def parse_robots_sitemap(base, client, guard):
    """Harvest paths from robots.txt and URLs from sitemap.xml (in scope only)."""
    out = set()
    base = base.rstrip("/")
    rb = client.get(f"{base}/robots.txt")
    if rb.status == 200 and len(rb.body) < 100_000:
        for m in re.findall(r"(?:Allow|Disallow|Sitemap)\s*:\s*(\S+)", rb.body, re.I):
            u = m if m.startswith("http") else urljoin(base + "/", m)
            if guard.is_in_scope(u):
                out.add(u)
    sm = client.get(f"{base}/sitemap.xml")
    if sm.status == 200:
        for m in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", sm.body)[:1000]:
            if guard.is_in_scope(m):
                out.add(m)
    return out


JS_ENDPOINT_RES = [
    re.compile(r"""["'`](/[A-Za-z0-9_\-/.]+?\.(?:json|php|aspx?|jsp|do|action))(?:\?[^"'`]*)?["'`]"""),
    re.compile(r"""["'`](/(?:api|v\d+|rest|graphql|internal|admin|account|user)[A-Za-z0-9_\-/.]*)["'`]"""),
    re.compile(r"""(https?://[A-Za-z0-9.\-]+/[^\s"'`<>)]+)"""),
]
PARAM_RES = [
    re.compile(r"""<input[^>]+name=["']([A-Za-z0-9_\-\[\]]+)["']""", re.I),
    re.compile(r"""[?&]([A-Za-z0-9_]{2,30})="""),
    re.compile(r"""["']([A-Za-z0-9_]{2,30})["']\s*:"""),  # JS object keys (param-ish)
]


def extract_from_pages(live_urls, client, guard, max_pages=40):
    """Pull endpoints + candidate param names out of HTML pages and their same-origin JS."""
    endpoints, params = set(), set()
    for purl in live_urls[:max_pages]:
        r = client.get(purl)
        if r.status is None:
            continue
        bodies = [(purl, r.body)]
        for js in re.findall(r'src=["\']([^"\']+\.js[^"\']*)["\']', r.body)[:6]:
            ju = js if js.startswith("http") else urljoin(purl, js)
            if guard.is_in_scope(ju):
                jr = client.get(ju)
                if jr.status == 200:
                    bodies.append((ju, jr.body))
        for src, body in bodies:
            for rex in JS_ENDPOINT_RES:
                for m in rex.findall(body)[:200]:
                    u = m if m.startswith("http") else urljoin(src, m)
                    if guard.is_in_scope(u) and len(u) < 300:
                        endpoints.add(u.split("#")[0])
            for rex in PARAM_RES:
                params.update(m for m in rex.findall(body)[:200] if len(m) <= 30)
    return endpoints, params


# Param names that are worth fuzzing for injection if we can attach them to an endpoint.
INTERESTING_PARAMS = {"id", "user", "uid", "q", "search", "url", "redirect", "next", "file",
                      "path", "page", "name", "query", "lang", "view", "type", "category",
                      "order", "sort", "data", "token", "callback", "ref", "dest", "email"}


def synthesize_param_urls(endpoints, mined_params, guard, limit=60):
    """Attach mined+interesting param names to param-less endpoints so injection checks have inputs."""
    useful = [p for p in mined_params if p.lower() in INTERESTING_PARAMS] or ["id", "q", "url"]
    useful = useful[:6]
    out = []
    for ep in endpoints:
        if "?" in ep:
            continue
        s = urlsplit(ep)
        if "." in s.path.rsplit("/", 1)[-1] and not s.path.endswith((".php", ".jsp", ".do", ".action", ".aspx", ".asp")):
            continue  # skip static assets (.js/.css/.png ...)
        from urllib.parse import urlencode
        test = ep + "?" + urlencode({p: "1" for p in useful})
        if guard.is_in_scope(test):
            out.append(test)
        if len(out) >= limit:
            break
    return out


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--hunt-dir", required=True)
    p.add_argument("--max-probe", type=int, default=200)
    p.add_argument("--no-content-discovery", action="store_true",
                   help="Skip path brute-forcing (faster, quieter).")
    p.add_argument("--workers", type=int, default=8,
                   help="Concurrent workers for probing/discovery (rate limit still global).")
    args = p.parse_args()

    hunt = Hunt(args.hunt_dir)
    guard = ScopeGuard.from_hunt(args.hunt_dir)
    client = HttpClient(guard, evidence_dir=hunt.evidence_dir)

    seeds = [normalize_host(t) for t in hunt.ledger["targets"]]
    apexes = sorted({h.lstrip("*.") for h in seeds})

    sub_words = _load_wordlist("subdomains.txt", ["www", "api", "dev", "staging", "admin",
                                                  "test", "app", "portal", "mail", "vpn"])
    all_subs = set()
    for apex in apexes:
        print(f"[*] Enumerating subdomains for {apex}")
        subs = set(subdomains(apex, guard))
        # add wordlist-guessed subdomains that fall inside authorized scope (probed below)
        subs.update(h for w in sub_words if guard.is_in_scope(h := f"{w}.{apex}"))
        all_subs.update(subs)
        hunt.log("subdomains", apex=apex, count=len(subs))
    print(f"[+] {len(all_subs)} in-scope hosts (incl. wordlist candidates)")

    def probe_and_fp(host):
        info = probe(host, client)
        if not info:
            return None
        return info, fingerprint(info["url"], client)

    live, tech_map = [], {}
    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as ex:
        for res in ex.map(probe_and_fp, sorted(all_subs)[:args.max_probe]):
            if res:
                info, tech = res
                live.append(info)
                tech_map[info["url"]] = tech
                print(f"    [live] {info['url']} ({info['status']}) {tech.get('cms') or ''}")

    urls = set()
    for apex in apexes:
        urls.update(collect_urls(apex, guard))

    live_urls = [l["url"] for l in live]
    discovered = []
    if not args.no_content_discovery:
        words = _load_wordlist("directories.txt", DEFAULT_PATHS)
        print(f"[*] Content discovery: {len(words)} paths x {len(live_urls)} hosts ({args.workers} workers)")

        def discover_host(lu):
            hits = discover_content(lu, client, words, guard)
            return hits, parse_robots_sitemap(lu, client, guard)

        with ThreadPoolExecutor(max_workers=max(1, args.workers)) as ex:
            for hits, sitemap_urls in ex.map(discover_host, live_urls):
                discovered.extend(hits)
                urls.update(h["url"] for h in hits if h["status"] in (200, 301, 302, 307))
                urls.update(sitemap_urls)
        print(f"    [+] {len(discovered)} content hits")

    # endpoints + params from page/JS analysis -> synthesize fuzzable URLs for the scanner
    print("[*] Extracting endpoints & params from pages/JS")
    endpoints, mined_params = extract_from_pages(live_urls, client, guard)
    urls.update(endpoints)
    synth = synthesize_param_urls(endpoints | {h["url"] for h in discovered}, mined_params, guard)
    urls.update(synth)
    print(f"    [+] {len(endpoints)} endpoints, {len(mined_params)} param names, {len(synth)} synthesized fuzz URLs")

    out = {
        "hosts": sorted(all_subs),
        "live": live,
        "tech": tech_map,
        "urls": sorted(urls),
        "discovered": discovered,
        "params": sorted(mined_params)[:300],
    }
    recon_path = os.path.join(args.hunt_dir, "recon.json")
    with open(recon_path, "w") as f:
        json.dump(out, f, indent=2)

    hunt.stat("hosts", len(all_subs))
    hunt.stat("live", len(live))
    hunt.stat("urls", len(out["urls"]))
    hunt.stat("discovered_paths", len(discovered))
    hunt.set_phase("scan")
    print(f"[+] Recon saved -> {recon_path} ({len(live)} live, {len(out['urls'])} urls)")


if __name__ == "__main__":
    main()
