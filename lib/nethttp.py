#!/usr/bin/env python3
"""
Hardened HTTP client (stdlib only) that every scanner uses.

Guarantees on every request:
  - scope-checked (ScopeError before any packet if the host isn't authorized)
  - rate-limited (ScopeGuard.throttle)
  - evidence-captured (request + response saved to <hunt_dir>/evidence/ for the report)
  - non-raising on HTTP errors (4xx/5xx come back as a normal Resp, not an exception)
"""

import gzip
import json
import os
import ssl
import time
import uuid
import zlib
from urllib import request as urlrequest
from urllib.error import HTTPError, URLError

from .scope import ScopeGuard

DEFAULT_UA = "Mozilla/5.0 (compatible; AuthorizedBugHunter/3.0; +bugbounty)"


class Resp:
    """Lightweight response object."""

    def __init__(self, url, status, headers, body, elapsed, error=None, evidence_id=None):
        self.url = url
        self.status = status
        self.headers = headers or {}
        self.body = body or ""
        self.elapsed = elapsed
        self.error = error
        self.evidence_id = evidence_id

    @property
    def ok(self):
        return self.status is not None and 200 <= self.status < 400

    def header(self, name, default=""):
        for k, v in self.headers.items():
            if k.lower() == name.lower():
                return v
        return default


class HttpClient:
    def __init__(self, guard: ScopeGuard, evidence_dir=None, timeout=15,
                 max_body=200_000, verify_tls=False, follow_redirects=True):
        self.guard = guard
        self.evidence_dir = evidence_dir
        self.timeout = timeout
        self.max_body = max_body
        self.follow_redirects = follow_redirects
        if evidence_dir:
            os.makedirs(evidence_dir, exist_ok=True)
        if verify_tls:
            self.ctx = ssl.create_default_context()
        else:
            self.ctx = ssl.create_default_context()
            self.ctx.check_hostname = False
            self.ctx.verify_mode = ssl.CERT_NONE

    def request(self, method, url, headers=None, data=None, allow_redirects=None,
                authenticated=True):
        self.guard.assert_in_scope(url)          # SAFETY GATE
        self.guard.throttle()                    # RATE LIMIT

        hdrs = {"User-Agent": DEFAULT_UA, "Accept": "*/*"}
        # Inject the user-authorized session — but only after the scope gate above has confirmed
        # the host is in scope, so credentials never leak to a third party. authenticated=False
        # lets access-control checks issue a deliberately unauthenticated request for comparison.
        if authenticated:
            hdrs.update(self.guard.auth_headers())
        if headers:
            hdrs.update(headers)
        body_bytes = data.encode() if isinstance(data, str) else data

        opener = self._opener(
            self.follow_redirects if allow_redirects is None else allow_redirects
        )
        req = urlrequest.Request(url, data=body_bytes, headers=hdrs, method=method)

        start = time.monotonic()
        status, resp_headers, body, error = None, {}, "", None
        try:
            with opener.open(req, timeout=self.timeout) as r:
                status = r.status
                resp_headers = dict(r.headers.items())
                body = self._read(r)
        except HTTPError as e:                   # 4xx/5xx are responses, not failures
            status = e.code
            resp_headers = dict(e.headers.items()) if e.headers else {}
            body = self._read(e)
        except (URLError, ssl.SSLError, ConnectionError, TimeoutError, OSError) as e:
            error = f"{type(e).__name__}: {e}"
        except Exception as e:
            error = f"{type(e).__name__}: {e}"
        elapsed = time.monotonic() - start

        ev_id = self._capture(method, url, hdrs, data, status, resp_headers, body, elapsed, error)
        return Resp(url, status, resp_headers, body, elapsed, error, ev_id)

    def get(self, url, **kw):
        return self.request("GET", url, **kw)

    def post(self, url, **kw):
        return self.request("POST", url, **kw)

    def head(self, url, **kw):
        return self.request("HEAD", url, **kw)

    # -- internals --------------------------------------------------------
    def _opener(self, follow):
        handlers = [urlrequest.HTTPSHandler(context=self.ctx)]
        if not follow:
            handlers.append(_NoRedirect())
        return urlrequest.build_opener(*handlers)

    def _read(self, r):
        raw = r.read(self.max_body + 1)
        enc = (r.headers.get("Content-Encoding") or "").lower() if hasattr(r, "headers") else ""
        try:
            if "gzip" in enc:
                raw = gzip.decompress(raw)
            elif "deflate" in enc:
                raw = zlib.decompress(raw)
        except Exception:
            pass
        return raw.decode("utf-8", errors="replace")

    def _capture(self, method, url, req_headers, req_body, status,
                 resp_headers, body, elapsed, error):
        if not self.evidence_dir:
            return None
        ev_id = uuid.uuid4().hex[:12]
        record = {
            "id": ev_id,
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "request": {"method": method, "url": url, "headers": req_headers, "body": req_body},
            "response": {
                "status": status, "headers": resp_headers,
                "elapsed_sec": round(elapsed, 3),
                "body_preview": body[:4000], "body_len": len(body),
            },
            "error": error,
            "repro_curl": _curl(method, url, req_headers, req_body),
        }
        with open(os.path.join(self.evidence_dir, f"{ev_id}.json"), "w") as f:
            json.dump(record, f, indent=2)
        return ev_id


class _NoRedirect(urlrequest.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


# Trusted third-party OSINT/intel hosts. These are NOT the target, so they bypass the
# target scope gate — but only this fixed allowlist is permitted, never arbitrary hosts.
INTEL_HOSTS = {
    "crt.sh", "dns.google", "urlscan.io", "internetdb.shodan.io",
    "services.nvd.nist.gov", "vulnerability.circl.lu", "cve.circl.lu",
    "api.github.com", "web.archive.org", "otx.alienvault.com",
    "gitlab.com", "raw.githubusercontent.com",
    "api.first.org", "www.cisa.gov",  # EPSS exploit-prediction + CISA KEV catalog
}


def intel_get(url, timeout=20, headers=None):
    """Unguarded GET for trusted OSINT APIs only. Returns Resp. Refuses non-allowlisted hosts."""
    from .scope import normalize_host
    host = normalize_host(url)
    if host not in INTEL_HOSTS:
        return Resp(url, None, {}, "", 0.0, error=f"intel host not allowlisted: {host}")
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    hdrs = {"User-Agent": DEFAULT_UA, "Accept": "application/json, */*"}
    if headers:
        hdrs.update(headers)
    req = urlrequest.Request(url, headers=hdrs, method="GET")
    start = time.monotonic()
    try:
        with urlrequest.build_opener(urlrequest.HTTPSHandler(context=ctx)).open(req, timeout=timeout) as r:
            raw = r.read(1_000_000)
            try:
                if "gzip" in (r.headers.get("Content-Encoding") or "").lower():
                    raw = gzip.decompress(raw)
            except Exception:
                pass
            return Resp(url, r.status, dict(r.headers.items()), raw.decode("utf-8", "replace"),
                        time.monotonic() - start)
    except HTTPError as e:
        return Resp(url, e.code, {}, (e.read().decode("utf-8", "replace") if e.fp else ""),
                    time.monotonic() - start)
    except Exception as e:
        return Resp(url, None, {}, "", time.monotonic() - start, error=f"{type(e).__name__}: {e}")


def _curl(method, url, headers, body):
    parts = ["curl", "-sk", "-X", method]
    for k, v in (headers or {}).items():
        parts += ["-H", f"'{k}: {v}'"]
    if body:
        body_str = body if isinstance(body, str) else body.decode("utf-8", errors="replace")
        parts += ["--data", f"'{body_str}'"]
    parts.append(f"'{url}'")
    return " ".join(parts)
