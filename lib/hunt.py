#!/usr/bin/env python3
"""
Hunt state: a resumable ledger + worklog. Replaces the broken session_context /
worklog_recorder stubs (one had no `import os`, the other never got written to).

Layout created under <hunt_dir>:
  scope.json        authorized targets (written by init_hunt)
  ledger.json       phase/status/target index — what's done, what's next
  worklog.jsonl     append-only audit trail of every action
  evidence/         per-request capture (HttpClient writes here)
  findings/         raw_/validated_/rejected_ finding json
  reports/          rendered markdown
"""

import json
import os
import time


class Hunt:
    PHASES = ["init", "recon", "scan", "cve", "triage", "report", "done"]

    def __init__(self, hunt_dir):
        self.dir = hunt_dir
        self.ledger_path = os.path.join(hunt_dir, "ledger.json")
        self.worklog_path = os.path.join(hunt_dir, "worklog.jsonl")
        self.evidence_dir = os.path.join(hunt_dir, "evidence")
        self.ledger = self._load()

    def _load(self):
        if os.path.exists(self.ledger_path):
            with open(self.ledger_path) as f:
                return json.load(f)
        return {
            "hunt_id": os.path.basename(self.dir.rstrip("/")),
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "phase": "init",
            "phases_done": [],
            "targets": [],
            "stats": {},
        }

    def save(self):
        os.makedirs(self.dir, exist_ok=True)
        with open(self.ledger_path, "w") as f:
            json.dump(self.ledger, f, indent=2)

    def log(self, action, **details):
        os.makedirs(self.dir, exist_ok=True)
        rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "action": action, **details}
        with open(self.worklog_path, "a") as f:
            f.write(json.dumps(rec) + "\n")

    def set_phase(self, phase):
        if self.ledger.get("phase") and self.ledger["phase"] not in self.ledger["phases_done"]:
            if self.ledger["phase"] != "init":
                self.ledger["phases_done"].append(self.ledger["phase"])
        self.ledger["phase"] = phase
        self.save()
        self.log("phase", phase=phase)

    def phase_done(self, phase) -> bool:
        return phase in self.ledger.get("phases_done", [])

    def set_targets(self, targets):
        self.ledger["targets"] = sorted(set(targets))
        self.save()

    def stat(self, key, value):
        self.ledger.setdefault("stats", {})[key] = value
        self.save()
