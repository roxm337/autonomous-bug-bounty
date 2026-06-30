#!/usr/bin/env python3
"""
Run the full autonomous pipeline end-to-end, resumably.

Phases: recon -> scan -> cve -> triage -> report. Each phase records completion in the ledger,
so re-running --resume skips finished phases. Requires an initialized hunt with confirmed scope
(scope.json) — it will refuse to run otherwise.

Usage:
  python3 scripts/orchestrate.py --hunt-dir hunt_XX             # run remaining phases
  python3 scripts/orchestrate.py --hunt-dir hunt_XX --from scan # force restart at a phase
"""
import _bootstrap  # noqa: F401
import argparse
import os
import subprocess
import sys

from lib.hunt import Hunt
from lib.scope import ScopeGuard

PHASES = [
    ("recon", "recon.py"),
    ("scan", "web_scan.py"),
    ("cve", "cve_intel.py"),
    ("triage", "triage.py"),
    ("report", "report.py"),
]
HERE = os.path.dirname(os.path.abspath(__file__))


def run(script, hunt_dir):
    print(f"\n{'='*64}\n[PHASE] {script}\n{'='*64}")
    r = subprocess.run([sys.executable, os.path.join(HERE, script), "--hunt-dir", hunt_dir])
    return r.returncode == 0


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--hunt-dir", required=True)
    p.add_argument("--from", dest="start", choices=[p[0] for p in PHASES],
                   help="Force (re)start at this phase, ignoring completion state.")
    args = p.parse_args()

    # Hard authorization gate before anything runs.
    try:
        ScopeGuard.from_hunt(args.hunt_dir)
    except Exception as e:
        print(f"[ABORT] {e}")
        sys.exit(1)

    hunt = Hunt(args.hunt_dir)
    started = args.start is None
    for name, script in PHASES:
        if not started:
            if name == args.start:
                started = True
            else:
                continue
        if args.start is None and hunt.phase_done(name):
            print(f"[skip] {name} already complete")
            continue
        ok = run(script, args.hunt_dir)
        if not ok:
            print(f"[!] Phase {name} returned non-zero; continuing to next phase.")

    print(f"\n[+] Pipeline finished. See {args.hunt_dir}/reports/INDEX.md")


if __name__ == "__main__":
    main()
