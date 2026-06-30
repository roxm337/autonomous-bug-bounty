#!/usr/bin/env python3
"""
Initialize a hunt and record authorized scope.

This is the authorization gate. It MUST run before any scanning script, and the agent
should only call it after the user has explicitly confirmed they are authorized to test
the domain(s) (e.g. via a bug-bounty program scope or written permission).

Usage:
  python3 scripts/init_hunt.py --domains example.com "*.example.com" \\
      --confirmed-by "user@email" --rate 3 --note "HackerOne program acme"
"""
import _bootstrap  # noqa: F401
import argparse
import os
import time

from lib.hunt import Hunt
from lib.scope import write_scope


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--domains", nargs="+", required=True,
                   help="Authorized domains. Use *.example.com for wildcard scope.")
    p.add_argument("--confirmed-by", required=True,
                   help="Who confirmed authorization (recorded in scope.json).")
    p.add_argument("--rate", type=float, default=3.0, help="Max requests/sec (default 3).")
    p.add_argument("--note", default="", help="Scope source / program name.")
    p.add_argument("--hunt-dir", default=None)
    p.add_argument("--add", action="store_true",
                   help="Merge --domains into an existing hunt's scope (after re-confirming "
                        "authorization) instead of creating a new hunt.")
    # Optional authenticated session — enables access-control / IDOR testing. Only ever sent to
    # in-scope hosts. Provide what the program authorized you to use (a test-account session).
    p.add_argument("--cookie", default=None, help="Cookie header value for an authorized session.")
    p.add_argument("--bearer", default=None, help="Bearer token for an authorized session.")
    p.add_argument("--auth-header", action="append", default=[], metavar="NAME:VALUE",
                   help="Extra auth header (repeatable), e.g. --auth-header 'X-API-Key: abc'.")
    args = p.parse_args()

    def build_auth():
        auth = {}
        if args.cookie:
            auth["cookie"] = args.cookie
        if args.bearer:
            auth["bearer"] = args.bearer
        hdrs = {}
        for h in args.auth_header:
            if ":" in h:
                k, v = h.split(":", 1)
                hdrs[k.strip()] = v.strip()
        if hdrs:
            auth["headers"] = hdrs
        return auth or None

    # --add: extend an existing, already-authorized hunt's scope mid-run.
    if args.add:
        if not args.hunt_dir or not os.path.exists(os.path.join(args.hunt_dir, "scope.json")):
            p.error("--add requires --hunt-dir pointing to an existing hunt with scope.json")
        import json
        sp = os.path.join(args.hunt_dir, "scope.json")
        with open(sp) as f:
            existing = json.load(f)
        merged = sorted(set(existing.get("authorized", [])) | set(args.domains))
        existing["authorized"] = merged
        new_auth = build_auth()
        if new_auth:  # allow attaching/refreshing an authorized session on --add
            existing["auth"] = new_auth
        with open(sp, "w") as f:
            json.dump(existing, f, indent=2)
        hunt = Hunt(args.hunt_dir)
        hunt.set_targets(merged)
        hunt.log("scope_extended", added=args.domains, by=args.confirmed_by)
        print(f"[+] Scope extended: {merged}")
        return

    hunt_dir = args.hunt_dir or f"hunt_{time.strftime('%Y%m%d_%H%M%S')}"
    os.makedirs(hunt_dir, exist_ok=True)

    auth = build_auth()
    scope = write_scope(hunt_dir, args.domains, args.confirmed_by, args.rate, args.note, auth=auth)
    hunt = Hunt(hunt_dir)
    hunt.set_targets(args.domains)
    hunt.set_phase("recon")
    hunt.log("authorized", domains=args.domains, by=args.confirmed_by, note=args.note,
             authenticated=bool(auth))

    print(f"[+] Hunt initialized: {hunt_dir}")
    print(f"[+] Authorized scope: {scope['authorized']}")
    print(f"[+] Rate limit: {scope['rate_limit_rps']} req/s")
    if auth:
        print(f"[+] Authenticated session attached ({', '.join(auth)}) — access-control/IDOR enabled")
    print(hunt_dir)  # last line = hunt dir, for scripting


if __name__ == "__main__":
    main()
