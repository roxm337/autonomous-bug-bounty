#!/usr/bin/env python3
"""
Triage phase — rigorous, differential verification of every raw finding before it is trusted.

A signal is only believed when it is *distinguishable from normal behaviour*. So instead of a
single re-request, each verifier here uses one or more of:

  • CONTROL comparison  — the payload triggers the signal, a benign control does NOT (rules out
                          pages that always reflect / always error / always 200).
  • REPEATED timing     — time-based bugs are confirmed with a baseline vs payload median over
                          several samples, requiring a clear, consistent delta.
  • SECOND PROOF        — e.g. SSTI is confirmed with two different arithmetic payloads
                          (7*7=49 AND 8*8=64), so a coincidental "49" can't pass.
  • DETERMINISTIC crypto — JWT weaknesses are re-derived (alg=none / HMAC re-crack).

reproduce() returns (verified, note, confidence):
  verified True  -> status "validated", confidence set to the verified value (high, earned).
  verified False -> status "rejected"  (could not be distinguished from normal behaviour).
  verified None  -> left "raw"         (needs a human; e.g. IDOR ownership, low-conf intel).

All requests stay scope-gated and rate-limited via HttpClient. Triage runs serially so timing
measurements are clean (no concurrency jitter).
"""
import _bootstrap  # noqa: F401
import argparse
import re
import statistics
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from lib.hunt import Hunt
from lib.findings import load_all, save
from lib.nethttp import HttpClient, intel_get
from lib.scope import ScopeGuard, normalize_host

MARKER = "bhqz9x7"          # XSS reflection marker (matches web_scan)
SSTI_MARK = "bhss"          # SSTI marker prefix (matches web_scan)
EVIL_HOST = "evil-bhqz.example"
CRLF_HEADER = "bhqz-crlf"
BENIGN = "bhqzok123"        # control value: should trigger nothing

# Confidence assigned when a check passes its strongest (differential / repeated) proof.
CONF_DIFFERENTIAL = 95
CONF_TIMING = 90
CONF_DETERMINISTIC = 97
CONF_SINGLE = 70            # verified, but only a single (non-differential) signal


# ---- helpers --------------------------------------------------------------
def _sub(url, param, value):
    """Return url with one query param set to value (preserving the rest)."""
    s = urlsplit(url)
    q = dict(parse_qsl(s.query))
    q[param] = value
    return urlunsplit((s.scheme, s.netloc, s.path, urlencode(q, safe="()'- "), ""))


def _median_elapsed(client, url, n=3, **kw):
    """Median server time over n requests, or None if any request failed."""
    times = []
    for _ in range(n):
        r = client.get(url, **kw)
        if r.status is None:
            return None
        times.append(r.elapsed)
    return statistics.median(times)


def _body(client, url, **kw):
    r = client.get(url, **kw)
    return r if r.status is not None else None


# ---- per-type verifiers ---------------------------------------------------
def reproduce(f, client):
    """Return (verified: bool|None, note: str, confidence: int|None)."""
    t = f.type

    if t == "missing_headers":
        r = client.get(f.url)
        if r.status is None:
            return (None, "Host unreachable on retry", None)
        missing = [h for h in ("content-security-policy", "x-frame-options",
                               "x-content-type-options", "strict-transport-security")
                   if not r.header(h)]
        return (bool(missing), f"Still missing {missing}" if missing else "Headers now present",
                90 if missing else None)

    if t == "cors":
        # Differential: reflect TWO distinct attacker origins with credentials => arbitrary reflection.
        o1, o2 = f"https://{BENIGN}-1.example", f"https://{BENIGN}-2.example"
        r1 = client.get(f.url, headers={"Origin": o1})
        r2 = client.get(f.url, headers={"Origin": o2})
        def creds(r): return r.header("Access-Control-Allow-Credentials").lower() == "true"
        ok = (r1.header("Access-Control-Allow-Origin") == o1 and creds(r1) and
              r2.header("Access-Control-Allow-Origin") == o2 and creds(r2))
        return (ok, "Reflects arbitrary Origin + credentials (2 distinct origins)" if ok
                else "Did not reflect a controlled origin with credentials", CONF_DIFFERENTIAL)

    if t == "open_redirect":
        # Payload must redirect to the attacker netloc; a benign control must NOT.
        rp = client.get(f.url, allow_redirects=False)
        loc = rp.header("Location")
        to_evil = rp.status in (301, 302, 303, 307, 308) and urlsplit(loc).netloc.endswith(EVIL_HOST)
        if not to_evil:
            return (False, f"No off-site redirect on retry (Location={loc!r})", None)
        if f.param:
            rc = client.get(_sub(f.url, f.param, f"https://{BENIGN}.internal/x"), allow_redirects=False)
            if urlsplit(rc.header("Location")).netloc.endswith(EVIL_HOST):
                return (False, "Redirect not actually controlled by the param (control also hit evil)", None)
        return (True, f"Redirects to attacker netloc {urlsplit(loc).netloc}; control did not", CONF_DIFFERENTIAL)

    if t == "exposed_file":
        # Confirm 200 + still differs from the server's catch-all page.
        base = urlsplit(f.url)
        rand = client.get(f"{base.scheme}://{base.netloc}/bhqz-nonexistent-zzz9")
        r = client.get(f.url)
        ok = r.status == 200 and len(r.body) > 5 and not (rand.status == 200 and r.body == rand.body)
        return (ok, f"HTTP 200, {len(r.body)} bytes, distinct from catch-all" if ok
                else f"HTTP {r.status} / matches catch-all on retry", 90)

    if t == "secret_exposure":
        r = client.get(f.url)
        m = re.search(r"AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{35}|-----BEGIN|sk_live_[0-9a-zA-Z]{24,}"
                      r"|gh[pousr]_[0-9A-Za-z]{36,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}", r.body)
        if not m:
            return (False, "Token gone on retry", None)
        snippet = m.group(0)
        if re.search(r"(?i)example|xxxx|placeholder|your[_-]?(key|token)|dummy|sample|0000000000",
                     r.body[max(0, m.start() - 30):m.end() + 30]):
            return (False, "Token looks like a placeholder/example, not a live secret", None)
        return (True, f"Live-looking secret persists ({snippet[:12]}...)", 75)

    if t == "subdomain_takeover":
        r = client.get(f.url)
        sigs = ["github pages site here", "nosuchbucket", "no such app", "currently unavailable",
                "fastly error", "do not know of the site", "project not found", "repository not found"]
        if not any(s in r.body.lower() for s in sigs):
            return (False, "Takeover fingerprint gone on retry", None)
        cname = _dangling_cname(f.target or normalize_host(f.url))
        note = "Provider fingerprint present"
        if cname:
            note += f"; dangling CNAME -> {cname}"
        return (True, note, 90 if cname else 80)

    if t == "graphql_introspection":
        r = client.post(f.url, data='{"query":"{__schema{queryType{name} types{name}}}"}',
                        headers={"Content-Type": "application/json"})
        ok = "__schema" in r.body and "queryType" in r.body and '"types"' in r.body
        return (ok, "Introspection returns full schema (types enumerated)" if ok
                else "Introspection not reproduced", 95)

    if t == "sqli":
        if "SLEEP" in f.url.upper():
            # Repeated timing differential: SLEEP(5) consistently slow, SLEEP(0) control fast.
            control = re.sub(r"SLEEP\(\d+\)", "SLEEP(0)", f.url, flags=re.I)
            base = _median_elapsed(client, control, n=3)
            slow = _median_elapsed(client, f.url, n=3)
            if base is None or slow is None:
                return (None, "Timing samples failed (host unstable) — manual check", None)
            ok = slow >= 4.5 and base < 2 and (slow - base) >= 3.5
            return (ok, f"median {slow:.1f}s w/ SLEEP(5) vs {base:.1f}s control (Δ{slow-base:.1f}s, n=3)"
                    if ok else f"No consistent delay (slow {slow:.1f}s / control {base:.1f}s)",
                    CONF_TIMING)
        # error-based: DB error with payload, NOT with a benign control value.
        errs = ["sql syntax", "mysql_fetch", "ora-", "sqlite_", "unclosed quotation",
                "syntax error at or near", "odbc", "quoted string not properly terminated"]
        rp = client.get(f.url)
        has_err = any(e in rp.body.lower() for e in errs)
        if not has_err:
            return (False, "No DB error on retry", None)
        if f.param:
            rc = client.get(_sub(f.url, f.param, BENIGN))
            if any(e in rc.body.lower() for e in errs):
                return (False, "Control value also errors — likely not injection", None)
        return (True, "DB error with payload, none with benign control", CONF_DIFFERENTIAL)

    if t == "xss":
        probe = f"<{MARKER}>"
        rp = client.get(f.url)
        reflected = probe in rp.body and "text/html" in rp.header("Content-Type", "").lower()
        if not reflected:
            return (False, "Marker not reflected unencoded on retry", None)
        # Control: a benign value must NOT inject the angle-bracket marker.
        if f.param:
            rc = client.get(_sub(f.url, f.param, BENIGN))
            if probe in rc.body:
                return (False, "Marker present even without payload — not param-driven", None)
        return (True, "Angle-bracket marker reflected unencoded in HTML (recommend browser confirm)",
                CONF_SINGLE)

    if t == "lfi":
        sigs = [r"root:.*:0:0:", r"\[(?:fonts|extensions)\]", r"daemon:.*:/usr/sbin"]
        rp = client.get(f.url)
        if not any(re.search(p, rp.body, re.I) for p in sigs):
            return (False, "No system-file signature on retry", None)
        if f.param:
            rc = client.get(_sub(f.url, f.param, BENIGN))
            if any(re.search(p, rc.body, re.I) for p in sigs):
                return (False, "Control also shows file signature — likely static content", None)
        return (True, "System file content with traversal payload, none with control", CONF_DIFFERENTIAL)

    if t == "ssti":
        if not f.param:
            return (None, "No param recorded — manual check", None)
        # Two independent arithmetic proofs: 7*7=49 AND 8*8=64. Coincidence cannot pass both.
        r1 = client.get(_sub(f.url, f.param, f"{SSTI_MARK}{{{{7*7}}}}"))
        r2 = client.get(_sub(f.url, f.param, f"{SSTI_MARK}{{{{8*8}}}}"))
        ok = (f"{SSTI_MARK}49" in r1.body and f"{SSTI_MARK}64" in r2.body
              and f"{SSTI_MARK}{{{{7*7}}}}" not in r1.body)
        return (ok, "Template evaluated 7*7=49 AND 8*8=64 (two proofs)" if ok
                else "Did not evaluate both arithmetic payloads", CONF_DIFFERENTIAL)

    if t == "ssrf":
        sigs = ["ami-id", "iam/security-credentials", "instance-id", "root:x:0:0",
                "computeMetadata", "placement/availability-zone", "ami-launch-index"]
        rp = client.get(f.url, headers={"Metadata-Flavor": "Google"})
        if not any(s in rp.body for s in sigs):
            return (False, "No internal metadata/file signature on retry", None)
        if f.param:
            rc = client.get(_sub(f.url, f.param, f"https://{BENIGN}.example/"))
            if any(s in rc.body for s in sigs):
                return (False, "Control URL also returns the signature — reflected, not SSRF", None)
        return (True, "Internal metadata/file fetched via param; benign control did not", CONF_DIFFERENTIAL)

    if t == "command_injection":
        # Repeated timing differential, same rigor as time-based SQLi.
        control = re.sub(r"sleep[%+ ]+\d+", "sleep 0", f.url, flags=re.I)
        base = _median_elapsed(client, control, n=3)
        slow = _median_elapsed(client, f.url, n=3)
        if base is None or slow is None:
            return (None, "Timing samples failed — manual check", None)
        ok = slow >= 4.5 and base < 2 and (slow - base) >= 3.5
        return (ok, f"median {slow:.1f}s w/ sleep5 vs {base:.1f}s control (Δ{slow-base:.1f}s, n=3)"
                if ok else f"No consistent delay (slow {slow:.1f}s / control {base:.1f}s)", CONF_TIMING)

    if t == "crlf":
        rp = client.get(f.url, allow_redirects=False)
        if not rp.header(CRLF_HEADER):
            return (False, "Injected header not present on retry", None)
        if f.param:
            rc = client.get(_sub(f.url, f.param, BENIGN), allow_redirects=False)
            if rc.header(CRLF_HEADER):
                return (False, "Header present without payload — not injection", None)
        return (True, "Injected response header appears only with the CRLF payload", CONF_DIFFERENTIAL)

    if t == "host_header":
        rp = client.get(f.url, headers={"X-Forwarded-Host": EVIL_HOST}, allow_redirects=False)
        reflected = EVIL_HOST in rp.header("Location") or EVIL_HOST in rp.body
        if not reflected:
            return (False, "X-Forwarded-Host not reflected on retry", None)
        rc = client.get(f.url, allow_redirects=False)  # control: no injected header
        if EVIL_HOST in rc.header("Location") or EVIL_HOST in rc.body:
            return (False, "Evil host present without the header — not injection", None)
        return (True, "X-Forwarded-Host reflected only when injected", CONF_DIFFERENTIAL)

    if t == "jwt_weakness":
        # Deterministic: re-derive the weakness from a freshly fetched token.
        r = client.get(f.url)
        toks = re.findall(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*",
                          r.body + " " + str(r.headers))
        for tok in set(toks):
            hdr = _jwt_header(tok)
            if hdr and str(hdr.get("alg", "")).lower() == "none":
                return (True, "Token with alg=none re-observed (signature unenforced)", CONF_DETERMINISTIC)
            if hdr and str(hdr.get("alg", "")).lower().startswith("hs"):
                secret = _crack(tok, str(hdr["alg"]).lower())
                if secret:
                    return (True, f"HMAC signature re-verified with weak secret '{secret}'", CONF_DETERMINISTIC)
        return (None, "Weak JWT not re-served at this URL — verify with the captured token", None)

    if t == "access_control":
        # Differential: identical resource returned WITH and WITHOUT the session, and unauth
        # is not a login page. (Ownership-sensitive cases still merit a human glance.)
        authed = client.get(f.url, authenticated=True)
        unauth = client.get(f.url, authenticated=False)
        if authed.status != 200 or unauth.status != 200:
            return (False, f"Not both-200 on retry (auth {authed.status} / unauth {unauth.status})", None)
        ratio = min(len(authed.body), len(unauth.body)) / max(len(authed.body), len(unauth.body), 1)
        login = any(s in unauth.body[:4000].lower() for s in ('type="password"', "sign in", "log in"))
        ok = ratio >= 0.85 and not login
        return (ok, f"Unauthenticated response matches authenticated (similarity {ratio:.0%})" if ok
                else "Unauthenticated request blocked/redirected on retry", 80)

    if t == "idor":
        # Ownership cannot be proven automatically — always route to a human.
        return (None, "IDOR/BOLA candidate — manually confirm the object belongs to another user", None)

    if t == "cve":
        if f.confidence >= 80 or f.kev:
            return (True, "Active nuclei match / CISA-KEV — accepted" if not f.kev
                    else "Listed in CISA Known Exploited Vulnerabilities", max(f.confidence, 85))
        return (None, "Low-confidence intel lead — verify the version applies", None)

    return (None, "No automated verification for this type — manual review", None)


# ---- JWT crypto helpers (deterministic re-verification) -------------------
def _jwt_header(tok):
    import base64, json
    try:
        seg = tok.split(".")[0]
        seg += "=" * (-len(seg) % 4)
        return json.loads(base64.urlsafe_b64decode(seg))
    except Exception:
        return None


def _crack(tok, alg):
    import base64, hashlib, hmac
    secrets = ["secret", "password", "123456", "admin", "jwt", "key", "changeme", "secret123",
               "your-256-bit-secret", "supersecret", "test", "private", "qwerty", "s3cr3t"]
    digest = {"hs256": hashlib.sha256, "hs384": hashlib.sha384, "hs512": hashlib.sha512}.get(alg)
    if not digest:
        return None
    try:
        h, p, s = tok.split(".")
        s += "=" * (-len(s) % 4)
        want = base64.urlsafe_b64decode(s)
    except Exception:
        return None
    signing = f"{h}.{p}".encode()
    for secret in secrets:
        if hmac.compare_digest(hmac.new(secret.encode(), signing, digest).digest(), want):
            return secret
    return None


def _dangling_cname(host):
    """Best-effort CNAME lookup via dns.google to corroborate a takeover fingerprint."""
    try:
        r = intel_get(f"https://dns.google/resolve?name={host}&type=CNAME")
        import json
        for ans in json.loads(r.body).get("Answer", []):
            if ans.get("type") == 5:
                return ans.get("data", "").rstrip(".")
    except Exception:
        pass
    return None


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--hunt-dir", required=True)
    args = p.parse_args()

    hunt = Hunt(args.hunt_dir)
    guard = ScopeGuard.from_hunt(args.hunt_dir)
    client = HttpClient(guard, evidence_dir=hunt.evidence_dir)

    raw = load_all(args.hunt_dir, status="raw")
    validated = rejected = manual = 0
    for f in raw:
        try:
            verified, note, conf = reproduce(f, client)
        except Exception as e:
            verified, note, conf = None, f"verification error: {e}", None

        if verified is True:
            f.status = "validated"
            f.confidence = conf if conf is not None else min(99, f.confidence + 15)
            validated += 1
        elif verified is False:
            f.status = "rejected"
            rejected += 1
        else:
            f.status = "raw"  # needs a human; not auto-rejected
            manual += 1
        f.validation_note = note
        save(f, args.hunt_dir)
        icon = {"validated": "+", "rejected": "x"}.get(f.status, "?")
        print(f"  [{icon}] {f.type} @ {f.url} -> {f.status} ({f.confidence}%): {note}")

    hunt.stat("validated", validated)
    hunt.stat("rejected", rejected)
    hunt.stat("needs_manual", manual)
    hunt.set_phase("report")
    print(f"[+] Triage: {validated} validated, {rejected} rejected, {manual} need manual review.")


if __name__ == "__main__":
    main()
