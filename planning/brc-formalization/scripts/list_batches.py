#!/usr/bin/env python3
"""Coordinator-only: list batches (default first 14, or --from N --count K), skipping COMPLETE in --todo mode."""
import json, sys
from pathlib import Path
AUD = Path(__file__).resolve().parents[1]
a = json.loads((AUD/"assignments.json").read_text(encoding="utf-8"))
am = {x["number"]: x for x in a["assignments"]}
args = sys.argv[1:]
frm = int(args[args.index("--from")+1]) if "--from" in args else 0
cnt = int(args[args.index("--count")+1]) if "--count" in args else 14
todo = "--todo" in args
shown = 0
for b in a["batches"][frm:]:
    if todo and all(am[n]["status"] == "COMPLETE" for n in b["brcs"]): continue
    print(b["batch"], b["brcs"], b["lines"], "DEFERRED" if b.get("deferred") else "")
    for n in b["brcs"]:
        x = am[n]
        print(f"  {n} [{x['priority']}/{x['status']}] bead={x['bead']} lines={x['lines']} {x['path']} sha={x['sha256']} prior_review={x['prior_review']} title={x['title']}")
    shown += 1
    if shown >= cnt: break
