#!/usr/bin/env python3
"""
Scope authorization + rate limiting — the safety gate every network call passes through.

A hunt is only allowed against hosts the user has explicitly authorized. Authorization is
recorded in <hunt_dir>/scope.json (written by init_hunt.py after the user confirms). Every
HTTP request in this skill goes through ScopeGuard.assert_in_scope() first, so an out-of-scope
target is refused before a single packet leaves the machine.
"""

import json
import os
import threading
import time
from urllib.parse import urlsplit


class ScopeError(Exception):
    """Raised when a target is outside the authorized scope."""


def normalize_host(target: str) -> str:
    """Reduce a URL, host:port, or bare host to a lowercase hostname with no port/path."""
    t = target.strip().lower()
    if "://" in t:
        t = urlsplit(t).netloc or urlsplit(t).path
    # strip userinfo and port
    if "@" in t:
        t = t.split("@", 1)[1]
    # IPv6 literal in brackets
    if t.startswith("["):
        return t.split("]", 1)[0] + "]"
    t = t.split("/", 1)[0]
    t = t.split(":", 1)[0]
    return t.rstrip(".")


def _host_matches(host: str, pattern: str) -> bool:
    """
    True if host is covered by an authorized pattern.
      example.com     -> matches example.com exactly
      *.example.com   -> matches example.com (apex) and any subdomain, NOT notexample.com
    Suffix matching is anchored on a dot to avoid the classic endswith() bypass.
    """
    host = host.rstrip(".").lower()
    pattern = pattern.strip().rstrip(".").lower()
    if not pattern:
        return False
    if pattern.startswith("*."):
        base = pattern[2:]
        return host == base or host.endswith("." + base)
    return host == pattern


class ScopeGuard:
    def __init__(self, authorized, rate_limit_rps: float = 3.0, auth=None):
        self.authorized = [p for p in (authorized or []) if p]
        self.min_interval = 1.0 / rate_limit_rps if rate_limit_rps > 0 else 0.0
        # Optional authenticated-session material the user explicitly provided (cookies / bearer /
        # custom headers). Only ever sent to in-scope hosts (HttpClient enforces this).
        self.auth = auth or {}
        self._lock = threading.Lock()
        self._last = 0.0

    @classmethod
    def from_hunt(cls, hunt_dir: str) -> "ScopeGuard":
        path = os.path.join(hunt_dir, "scope.json")
        if not os.path.exists(path):
            raise ScopeError(
                f"No scope.json in {hunt_dir}. Run init_hunt.py and confirm authorization first."
            )
        with open(path) as f:
            data = json.load(f)
        if not data.get("confirmed_at"):
            raise ScopeError("scope.json present but authorization was never confirmed.")
        return cls(data.get("authorized", []), data.get("rate_limit_rps", 3.0),
                   auth=data.get("auth"))

    def auth_headers(self) -> dict:
        """Headers carrying the authorized session (empty if the hunt is unauthenticated)."""
        hdrs = dict(self.auth.get("headers", {}))
        if self.auth.get("cookie"):
            hdrs["Cookie"] = self.auth["cookie"]
        if self.auth.get("bearer"):
            hdrs["Authorization"] = f"Bearer {self.auth['bearer']}"
        return hdrs

    def is_in_scope(self, target: str) -> bool:
        host = normalize_host(target)
        return any(_host_matches(host, p) for p in self.authorized)

    def assert_in_scope(self, target: str) -> None:
        if not self.is_in_scope(target):
            raise ScopeError(
                f"REFUSED: {normalize_host(target)} is not in authorized scope "
                f"{self.authorized}. Out-of-scope testing is blocked."
            )

    def throttle(self) -> None:
        """Block until enough time has passed to respect the configured request rate."""
        if self.min_interval <= 0:
            return
        with self._lock:
            wait = self.min_interval - (time.monotonic() - self._last)
            if wait > 0:
                time.sleep(wait)
            self._last = time.monotonic()


def write_scope(hunt_dir, authorized, confirmed_by, rate_limit_rps=3.0, note="", auth=None):
    """Persist the authorized scope after the user confirms. Returns the scope dict."""
    os.makedirs(hunt_dir, exist_ok=True)
    scope = {
        "authorized": authorized,
        "confirmed_by": confirmed_by,
        "confirmed_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "rate_limit_rps": rate_limit_rps,
        "note": note,
        "auth": auth or {},
    }
    with open(os.path.join(hunt_dir, "scope.json"), "w") as f:
        json.dump(scope, f, indent=2)
    return scope


if __name__ == "__main__":
    # Self-test of the matching logic — run: python3 lib/scope.py
    g = ScopeGuard(["*.example.com", "test.org"])
    checks = [
        ("example.com", True), ("api.example.com", True), ("a.b.example.com", True),
        ("notexample.com", False), ("example.com.evil.com", False),
        ("test.org", True), ("sub.test.org", False), ("https://api.example.com:8443/x", True),
    ]
    ok = all(g.is_in_scope(h) == exp for h, exp in checks)
    for h, exp in checks:
        got = g.is_in_scope(h)
        print(f"  {'OK ' if got == exp else 'FAIL'} {h} -> {got} (want {exp})")
    print("PASS" if ok else "FAILURES PRESENT")
