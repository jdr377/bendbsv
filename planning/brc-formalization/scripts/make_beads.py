#!/usr/bin/env python3
"""Coordinator-only: create one audit bead per active BRC + one deferred-catalogue bead under epic bsv-j64p.
Skips numbers already in beads.json. Writes beads.json mapping str(number)->bead id."""
import json, subprocess, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[3]
AUD = ROOT/"planning"/"brc-formalization"
EPIC = "bsv-j64p"
cov = json.loads((ROOT/"planning/brc-coverage.json").read_text(encoding="utf-8"))
bp = AUD/"beads.json"
beads = {}
if bp.exists():
    try: beads = json.loads(bp.read_text(encoding="utf-8"))
    except Exception: beads = {}
def create(title, prio, desc, labels="brc-formalization-audit"):
    r = subprocess.run(["bd","create",title,"-t","task","-p",str(prio),"--parent",EPIC,"--silent","-l",labels,"-d",desc], capture_output=True, text=True, timeout=60, cwd=str(ROOT))
    out = (r.stdout or "").strip()
    if r.returncode != 0 or not out.startswith("bsv-"):
        print("FAIL", title, r.returncode, out[:200], (r.stderr or "")[:300]); return None
    return out.splitlines()[-1].strip()
# deferred catalogue bead
if "deferred_catalogue" not in beads:
    deferred = [s for s in cov["standards"] if s["disposition"]!="planned"]
    lst = "; ".join(f"BRC-{s['number']:04d} {s['title']}" for s in deferred)
    bid = create("Deferred BRC catalogue — deferral appropriateness assessment", 3,
        f"Assess whether deferral remains appropriate for all 19 deferred documents: {lst}. Each also gets an individual reviews/NNNN assessment. Cross-reference bsv-av1e/bsv-h1wa. Completion = assessment validated, not implementation.")
    if bid: beads["deferred_catalogue"] = bid; bp.write_text(json.dumps(beads,indent=2)+"\n",encoding="utf-8")
prio_map = {"P0":0,"P1":1,"P2":2}
import re
q = (ROOT/"planning/brc-reviews/QUEUE.md").read_text(encoding="utf-8",errors="ignore")
prio = {}
for m in re.finditer(r"\| (P[012]) \| BRC-(\d+) \|", q): prio[int(m.group(2))] = m.group(1)
todo = [s for s in cov["standards"] if s["disposition"]=="planned" and str(s["number"]) not in beads]
print(f"todo={len(todo)} have={len(beads)}")
for i,s in enumerate(todo):
    n = s["number"]; p = prio_map.get(prio.get(n,"P2"),2)
    desc = (f"BRC-{n:04d} — {s['title']}. Pinned source: {s['path']} sha256={s['sha256']} (disposition {s['disposition']}, category {s['category']}, priority {prio.get(n,'P2')}). "
            f"Existing coverage bead: {s.get('bead')}. Assessment files: planning/brc-formalization/reviews/{n:04d}.json and .md. "
            f"Acceptance: every material requirement in the complete pinned document decomposed with stable IDs (BRC-{n:04d}-R###), source section/lines, nature/impl/evidence/surface/verdict classifications per planning/brc-formalization/METHODOLOGY.md, validated by scripts/validate.py. Completion = assessment produced and validated; it does NOT establish implementation/conformance. Outstanding uncertainties recorded in the review.")
    bid = create(f"BRC-{n:04d} — Requirement-level formalization audit", p, desc)
    if bid:
        beads[str(n)] = bid
        if len(beads) % 25 == 0:
            bp.write_text(json.dumps(beads,indent=2)+"\n",encoding="utf-8"); print(f"progress {len(beads)}")
print("done", len(beads))
bp.write_text(json.dumps(beads,indent=2)+"\n",encoding="utf-8")
