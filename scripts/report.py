#!/usr/bin/env python3
"""
Report phase: aggregate validated findings into per-finding markdown + a summary index.
Only "validated" findings are written as individual reports; raw/needs-manual are listed
separately so nothing is silently dropped.
"""
import _bootstrap  # noqa: F401
import argparse
import json
import os

from lib.hunt import Hunt
from lib.findings import load_all, dedup, to_markdown, summary_table
from lib.chains import derive_chains, to_markdown as chains_to_markdown


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--hunt-dir", required=True)
    args = p.parse_args()

    hunt = Hunt(args.hunt_dir)
    reports_dir = os.path.join(args.hunt_dir, "reports")
    os.makedirs(reports_dir, exist_ok=True)

    validated = dedup(load_all(args.hunt_dir, status="validated"))
    manual = dedup([f for f in load_all(args.hunt_dir) if f.status == "raw"])
    chains = derive_chains(validated)

    for f in validated:
        with open(os.path.join(reports_dir, f"{f.severity}_{f.type}_{f.id}.md"), "w") as out:
            out.write(to_markdown(f))

    counts = {}
    for f in validated:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    index = f"""# Hunt Report — {hunt.ledger.get('hunt_id')}

**Authorized scope:** {hunt.ledger.get('targets')}
**Created:** {hunt.ledger.get('created_at')}
**Stats:** {json.dumps(hunt.ledger.get('stats', {}))}

> Every validated finding below was confirmed by **differential verification** in triage — the
> signal was reproduced with the payload and shown absent in a benign control (time-based bugs use
> a repeated baseline-vs-payload median). Items that could not be distinguished from normal
> behaviour were rejected; items needing human judgement (e.g. IDOR ownership) are listed separately.

## Attack chains ({len(chains)})
{chains_to_markdown(chains)}

## Validated findings ({len(validated)})
Severity breakdown: {counts or 'none'}

{summary_table(validated)}

## Needs manual review ({len(manual)})
These are leads the pipeline would not auto-trust — verify before reporting.

{summary_table(manual)}

---
Individual reports are in `reports/`. Evidence (request/response captures) in `evidence/`.
*Only test and report against authorized scope.*
"""
    with open(os.path.join(reports_dir, "INDEX.md"), "w") as f:
        f.write(index)

    hunt.set_phase("done")
    print(index)
    print(f"[+] {len(validated)} validated reports -> {reports_dir}")


if __name__ == "__main__":
    main()
