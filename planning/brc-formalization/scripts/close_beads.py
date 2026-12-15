#!/usr/bin/env python3
"""Coordinator-only: close per-BRC audit beads (assessment complete != implementation complete). Batches of 40."""
import json, subprocess, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[3]
beads = json.loads((Path(__file__).resolve().parents[1]/"beads.json").read_text(encoding="utf-8"))
ids = [v for k, v in beads.items()]
print(f"closing {len(ids)} beads")
reason = "Requirement-level assessment produced and validated in planning/brc-formalization (reviews/NNNN.json+.md, strict validate.py passes). Completion means assessment complete only; it does not establish implementation or conformance. Material deficiencies traced to grouped follow-ups bsv-j64p.265-271 and pre-existing bsv-av1e/bsv-h1wa work."
for i in range(0, len(ids), 40):
    batch = ids[i:i+40]
    r = subprocess.run(["bd","close"]+batch+["--reason", reason], capture_output=True, text=True, timeout=300, cwd=str(ROOT))
    print(i//40, "rc=", r.returncode, (r.stdout or "")[:120].replace("\n"," "), (r.stderr or "")[:160].replace("\n"," "))
    if r.returncode != 0: sys.exit(1)
print("done")
