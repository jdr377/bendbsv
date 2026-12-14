#!/usr/bin/env python3
"""Coordinator-only: mark BRCs COMPLETE (--done 12 43 ...), set assignee label, refresh bead ids from beads.json."""
import json, sys
from pathlib import Path
AUD = Path(__file__).resolve().parents[1]
assign = json.loads((AUD/"assignments.json").read_text(encoding="utf-8"))
beads = {}
if (AUD/"beads.json").exists(): beads = json.loads((AUD/"beads.json").read_text(encoding="utf-8"))
am = {a["number"]: a for a in assign["assignments"]}
for a in assign["assignments"]:
    if str(a["number"]) in beads: a["bead"] = beads[str(a["number"])]
label = None
nums = []
it = iter(sys.argv[1:])
for x in it:
    if x == "--done": continue
    if x == "--label": label = next(it); continue
    try: nums.append(int(x))
    except ValueError: pass
for n in nums:
    if n in am:
        am[n]["status"] = "COMPLETE"
        if label: am[n]["assignee"] = label
        print("COMPLETE", n, am[n]["bead"])
assign["deferred_catalogue_bead"] = beads.get("deferred_catalogue")
(AUD/"assignments.json").write_text(json.dumps(assign, indent=2, ensure_ascii=False)+"\n", encoding="utf-8")
done = sum(1 for a in assign["assignments"] if a["status"] == "COMPLETE")
print(f"complete={done}/250")
