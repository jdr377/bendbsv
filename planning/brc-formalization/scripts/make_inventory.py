#!/usr/bin/env python3
"""Coordinator-only: build INVENTORY.json + assignments.json batches from brc-coverage + QUEUE priority order.
Bead ids: pass --beads beads.json (mapping number(str)->id) created by coordinator via bd; else null.
Re-running preserves existing bead ids/statuses from current assignments.json if present.
"""
import json, re, subprocess, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[3]
AUD = ROOT/"planning"/"brc-formalization"
def git_head(p):
    try: return subprocess.run(["git","-C",str(p),"rev-parse","HEAD"],capture_output=True,text=True,timeout=20).stdout.strip()
    except Exception: return None
cov = json.loads((ROOT/"planning/brc-coverage.json").read_text(encoding="utf-8"))
stds = cov["standards"]
# priority order from QUEUE.md
order = []
q = (ROOT/"planning/brc-reviews/QUEUE.md").read_text(encoding="utf-8", errors="ignore")
prio = {}
for m in re.finditer(r"\| (P[012]) \| BRC-(\d+) \|", q):
    prio[int(m.group(2))] = m.group(1)
    if int(m.group(2)) not in order: order.append(int(m.group(2)))
ASSIGN_PRIORITY = {"bsv-j64p": "epic"}
# existing assignments preserve
existing = {}
ap = AUD/"assignments.json"
if ap.exists():
    try:
        for a in json.loads(ap.read_text(encoding="utf-8")).get("assignments",[]): existing[a["number"]] = a
    except Exception: pass
beads_new = {}
bp = AUD/"beads.json"
if bp.exists():
    try: beads_new = {int(k): v for k,v in json.loads(bp.read_text(encoding="utf-8")).items()}
    except Exception: pass
# batches: queue order; pack by pinned line count, max 4 docs / ~700 lines; single >400-line doc alone (except tiny tail)
linecounts = {}
for s in stds:
    p = ROOT/s["path"]; linecounts[s["number"]] = len(p.read_text(encoding="utf-8",errors="ignore").splitlines()) if p.exists() else 0
by_num = {s["number"]: s for s in stds}
deferred = [s["number"] for s in stds if s["disposition"]!="planned"]
active_ordered = [n for n in order if n in by_num and by_num[n]["disposition"]=="planned"] + [s["number"] for s in stds if s["disposition"]=="planned" and s["number"] not in order]
batch_of = {}; batches = []
cur = []; curlines = 0
def flush():
    global cur, curlines
    if not cur: return
    idx = len(batches)+1
    for n in cur: batch_of[n] = f"B{idx:03d}"
    batches.append({"batch": f"B{idx:03d}", "brcs": list(cur), "lines": curlines})
    cur = []; curlines = 0
for n in active_ordered:
    L = linecounts[n]
    if cur and (len(cur)>=4 or curlines+L>700 or L>400):
        flush()
    cur.append(n); curlines += L
    if L>400 or len(cur)>=4: flush()
flush()
# deferred: groups of up to 4 by number
db = []
for i in range(0, len(deferred), 4):
    grp = deferred[i:i+4]; idx = len(batches)+1
    for n in grp: batch_of[n] = f"B{idx:03d}"
    batches.append({"batch": f"B{idx:03d}", "brcs": grp, "lines": sum(linecounts[n] for n in grp), "deferred": True})
assignments = []
for s in stds:
    n = s["number"]; ex = existing.get(n, {})
    bead = beads_new.get(n) or ex.get("bead")
    assignments.append({
        "number": n, "title": s["title"], "disposition": s["disposition"], "category": s["category"],
        "priority": prio.get(n, "P2" if s["disposition"]=="planned" else "DEFERRED"),
        "path": s["path"], "sha256": s["sha256"], "lines": linecounts[n],
        "bead": bead, "existing_coverage_bead": s.get("bead"),
        "batch": batch_of.get(n), "status": ex.get("status", "UNASSESSED"),
        "assignee": ex.get("assignee"), "prior_review": (ROOT/f"planning/brc-reviews/{n:04d}.md").exists(),
    })
assignments.sort(key=lambda a: (a["batch"] or "", a["number"]))
inv = {
    "schema_version": 1,
    "audit_epic": "bsv-j64p",
    "cross_reference_epics": ["bsv-av1e", "bsv-h1wa"],
    "git_head": git_head(ROOT), "wallet_git_head": git_head(ROOT.parent/"bendbsv-wallet"),
    "bend_version_expected": "2.0.41 (per AGENTS.md; not executed in this audit)",
    "catalogue": {"total": len(stds), "active": sum(1 for s in stds if s["disposition"]=="planned"), "deferred": sum(1 for s in stds if s["disposition"]!="planned")},
    "documents": [{"number": s["number"], "title": s["title"], "disposition": s["disposition"], "category": s["category"], "path": s["path"], "sha256": s["sha256"], "lines": linecounts[s["number"]]} for s in stds],
    "generated_from_reviews": 0, "assessed_documents": [],
}
(AUD/"INVENTORY.json").write_text(json.dumps(inv, indent=2, ensure_ascii=False)+"\n", encoding="utf-8")
(AUD/"assignments.json").write_text(json.dumps({"epic": "bsv-j64p", "deferred_catalogue_bead": (existing.get("__deferred__",{}) or {}).get("bead") if "__deferred__" in existing else None, "batches": batches, "assignments": assignments}, indent=2, ensure_ascii=False)+"\n", encoding="utf-8")
print(f"docs={len(stds)} batches={len(batches)} beads_known={sum(1 for a in assignments if a['bead'])}")
for b in batches[:8]: print(b)
