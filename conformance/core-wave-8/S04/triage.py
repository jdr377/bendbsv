#!/usr/bin/env python3
"""S04 evidence triage generator (read-only).

Reproduces the per-target stale-fingerprint partition for
scripts/check_capability_evidence.py at HEAD:

  * interface100 fixture bindings (139 in the baseline log)
  * batch-v-main/verify fixture bindings (22)
  * law bsv_plan_wallet_brc100_permissions_fresh_event_origin_imp (2)

Fingerprint semantics mirror scripts/check_capability_evidence.py exactly:
  * fixture: sha256(file bytes with CRLF normalised to LF), whole file;
    then an exact JSONL `id` lookup (resolve_ref returns stale on hash
    mismatch before ever checking the id, so this script re-checks ids).
  * law: sha256 of the statement block from _law_blocks() in LAWS.bend
    (text from `law <name>:` to the next `law` or EOF, trailing newlines
    normalised to one), plus presence of `def Laws.<name>` in PROOF.bend.

For each fixture file the script walks `git log --follow -- <file>`,
recomputes the normalised hash at every touching commit, finds the
latest commit whose hash equals a recorded hash (falling back to the
tree at the commit that introduced the recorded hash into
planning/capability-evidence.json), and compares every cited fixture
row (parsed JSON, and raw line) between that era and HEAD.

Usage (from repo root, light read-only; no Bend is run):
  python3 -B conformance/core-wave-8/S04/triage.py
Prints Markdown tables to stdout. Exit 0 always (analysis only).
"""
import hashlib
import json
import re
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
EVIDENCE = ROOT / "planning" / "capability-evidence.json"
LAWS = ROOT / "LAWS.bend"
PROOF = ROOT / "PROOF.bend"
LAW_ID = "bsv_plan_wallet_brc100_permissions_fresh_event_origin_imp"
FIXTURE_FILES = [
    "conformance/fixtures/interface100/fixtures.jsonl",
    "conformance/fixtures/batch-v-main/verify/fixtures.jsonl",
]
LAW_RE = re.compile(r"^law\s+([A-Za-z][A-Za-z0-9_]*)\s*:", re.MULTILINE)
DEF_RE = re.compile(r"^def\s+Laws\.([A-Za-z][A-Za-z0-9_]*)\s*\([^)]*\)\s*:", re.MULTILINE)


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def norm_hash(b: bytes) -> str:
    return sha(b.replace(b"\r\n", b"\n"))


def git(*args, text=False):
    cmd = ["git", *args]
    out = subprocess.run(cmd, cwd=str(ROOT), capture_output=True)
    if out.returncode != 0:
        raise RuntimeError(f"{cmd} failed: {out.stderr.decode(errors='replace')}")
    return out.stdout if not text else out.stdout.decode("utf-8", errors="replace")


def show_at(rev_path: str) -> bytes:
    return git("show", rev_path)


def parse_jsonl(raw: bytes):
    rows = {}          # id -> (raw_line, parsed|None)
    order = []
    dups = []
    for line in raw.decode("utf-8", errors="replace").splitlines():
        s = line.strip()
        if not s:
            continue
        try:
            rec = json.loads(s)
        except json.JSONDecodeError:
            rec = None
        rid = rec.get("id") if isinstance(rec, dict) else None
        if rid is None:
            continue
        if rid in rows:
            dups.append(rid)
        rows.setdefault(rid, (line, rec))
        order.append(rid)
    return rows, order, dups


def diff_keys(a, b):
    """Top-level keys whose JSON values differ (plus added/removed)."""
    if not isinstance(a, dict) or not isinstance(b, dict):
        return ["<non-object>"] if a != b else []
    keys = set(a) | set(b)
    return sorted(k for k in keys if a.get(k) != b.get(k))


def recursive_diff(a, b, path=""):
    """Yield (path, old, new) for leaves that differ; values truncated by caller."""
    if type(a) is not type(b) and not (isinstance(a, (int, float)) and isinstance(b, (int, float))):
        yield (path or "<root>", a, b)
        return
    if isinstance(a, dict):
        for k in sorted(set(a) | set(b), key=str):
            p = f"{path}.{k}" if path else str(k)
            if k not in a:
                yield (p, "<absent>", b[k])
            elif k not in b:
                yield (p, a[k], "<absent>")
            elif a[k] != b[k]:
                yield from recursive_diff(a[k], b[k], p)
    elif isinstance(a, list):
        if len(a) != len(b):
            yield (path or "<root>", f"<list len {len(a)}>", f"<list len {len(b)}>")
        for i, (x, y) in enumerate(zip(a, b)):
            if x != y:
                yield from recursive_diff(x, y, f"{path}[{i}]")
    elif a != b:
        yield (path or "<root>", a, b)


def trimmed_block(block: str) -> str:
    """profile_fingerprints.block_body logic: drop trailing blank/comment lines."""
    lines = block.splitlines()
    while lines and (not lines[-1].strip() or lines[-1].lstrip().startswith("#")):
        lines.pop()
    return "\n".join(lines)


def law_blocks(src: str):
    matches = list(LAW_RE.finditer(src))
    blocks = {}
    for i, m in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(src)
        blocks[m.group(1)] = src[m.start():end].rstrip("\n") + "\n"
    return blocks


def touching_commits(path: str):
    """HEAD-ancestry commits touching path, newest first: [(sha, subject)]."""
    out = git("log", "--follow", "--format=%H%x09%s", "--", path, text=True)
    res = []
    for line in out.splitlines():
        if "\t" in line:
            h, subj = line.split("\t", 1)
            res.append((h.strip(), subj.strip()))
    return res


def commits_introducing(needle: str, path: str):
    out = git("log", "--format=%H%x09%s", "-S", needle, "--", path, text=True)
    res = []
    for line in out.splitlines():
        if "\t" in line:
            h, subj = line.split("\t", 1)
            res.append((h.strip(), subj.strip()))
    return res


def main() -> int:
    evidence = json.loads(EVIDENCE.read_text(encoding="utf-8"))
    caps = evidence.get("capabilities", {})

    # --- inventory -------------------------------------------------------
    # fixture refs grouped by file; law refs for LAW_ID
    by_file = defaultdict(list)   # file -> [(brc, clause_id, kind, scope, ref)]
    law_refs = []
    for brc in sorted(caps, key=lambda k: int(k) if k.isdigit() else 10**9):
        for clause in caps[brc].get("clauses", []):
            cid = clause.get("id", "?")
            for ref in clause.get("evidence", []):
                if ref.get("type") == "fixture" and ref.get("file") in FIXTURE_FILES:
                    by_file[ref["file"]].append(
                        (brc, cid, clause.get("kind"), ref.get("scope"), ref))
                elif ref.get("type") == "law" and ref.get("id") == LAW_ID:
                    law_refs.append((brc, cid, clause.get("kind"), ref.get("scope"), ref))

    print("## Inventory (HEAD)\n")
    head = git("rev-parse", "HEAD", text=True).strip()
    print(f"- HEAD `{head}`")
    for f in FIXTURE_FILES:
        refs = by_file.get(f, [])
        recorded = sorted({r[4].get("file_sha256") for r in refs})
        cur = norm_hash((ROOT / f).read_bytes())
        ids = [r[4].get("id") for r in refs]
        print(f"- `{f}`: {len(refs)} bindings, {len(set(ids))} unique ids, "
              f"recorded hash(es) {[h[:12] for h in recorded]}, current `{cur}` (match={cur in recorded})")
        # per BRC/clause counts
        grp = defaultdict(int)
        for brc, cid, kind, scope, _r in refs:
            grp[(brc, cid, kind, scope)] += 1
        for (brc, cid, kind, scope), n in sorted(grp.items()):
            print(f"  - BRC-{brc} `{cid}` kind={kind} scope={scope}: {n}")
    print(f"- law `{LAW_ID}`: {len(law_refs)} bindings")
    for brc, cid, kind, scope, ref in law_refs:
        print(f"  - BRC-{brc} `{cid}` kind={kind} scope={scope} "
              f"statement_sha256={ref.get('statement_sha256')} statement_bytes={ref.get('statement_bytes')} "
              f"proof_ref={ref.get('proof_ref')}")
    print()

    # --- per fixture file -------------------------------------------------
    per_file_results = {}
    for f in FIXTURE_FILES:
        refs = by_file.get(f, [])
        recorded = sorted({r[4].get("file_sha256") for r in refs})
        cur_bytes = (ROOT / f).read_bytes()
        cur_hash = norm_hash(cur_bytes)
        cur_rows, cur_order, cur_dups = parse_jsonl(cur_bytes)
        cited_ids = sorted({r[4].get("id") for r in refs})

        print(f"## Target `{f}`\n")
        print(f"- current normalised sha256 `{cur_hash}`; lines={len(cur_order)}; "
              f"duplicate ids in HEAD file: {sorted(set(cur_dups)) or 'none'}")
        missing_now = [i for i in cited_ids if i not in cur_rows]
        print(f"- cited ids missing at HEAD: {missing_now or 'none'}")

        commits = touching_commits(f)  # newest first
        hist = []  # (sha, subject, hash, rows)
        for h, subj in commits:
            try:
                b = show_at(f"{h}:{f}")
            except RuntimeError:
                continue
            hh = norm_hash(b)
            rows, _o, _d = parse_jsonl(b)
            hist.append((h, subj, hh, rows, b))
        print(f"- touching commits (newest first): {len(hist)}")
        for h, subj, hh, _rows, _b in hist:
            tag = []
            if hh in recorded:
                tag.append("RECORDED-HASH")
            if hh == cur_hash:
                tag.append("HEAD-HASH")
            print(f"  - `{h[:12]}` hash=`{hh[:12]}` {' '.join(tag)} {subj}")

        # era baseline: latest (newest) commit whose hash is recorded;
        # else tree of the commit that introduced the recorded hash.
        era = None
        for rec in hist:
            if rec[2] in recorded:
                era = rec
                break
        era_source = "latest touching commit with recorded hash"
        if era is None:
            for rec_hash in recorded:
                intro = commits_introducing(rec_hash, "planning/capability-evidence.json")
                for ih, isubj in intro:
                    try:
                        b = show_at(f"{ih}:{f}")
                    except RuntimeError:
                        continue
                    rows, _o, _d = parse_jsonl(b)
                    era = (ih, f"evidence-introducing commit: {isubj}", norm_hash(b), rows, b)
                    era_source = f"commit that introduced recorded hash {rec_hash[:12]} into capability-evidence.json (file hash at that commit differs)"
                    break
                if era:
                    break
        if era is None:
            print("- NO ERA BASELINE FOUND")
            per_file_results[f] = {}
            continue
        eh, esubj, ehash, erows, ebytes = era
        print(f"- era baseline `{eh}` ({era_source}); era hash `{ehash}` recorded={ehash in recorded}; subject: {esubj}")

        # per-id comparison era -> HEAD
        classes = {}  # id -> (class, detail)
        for rid in cited_ids:
            if rid not in erows:
                classes[rid] = ("missing-at-era", "cited id absent in era file")
                continue
            if rid not in cur_rows:
                classes[rid] = ("missing-evidence", "cited id absent at HEAD")
                continue
            eraw, eobj = erows[rid]
            craw, cobj = cur_rows[rid]
            if craw == eraw:
                classes[rid] = ("byte-identical-row", "raw JSONL line identical")
            elif eobj == cobj:
                classes[rid] = ("formatting-only", "JSON equal; raw line differs (order/spacing/escaping)")
            else:
                dk = diff_keys(eobj, cobj)
                classes[rid] = ("semantic", "JSON differs in: " + ", ".join(dk))
        agg = defaultdict(int)
        for _rid, (c, _d) in classes.items():
            agg[c] += 1
        print(f"- per-cited-id era->HEAD classification (unique ids, n={len(cited_ids)}): {dict(agg)}")
        print(f"- era lines={len(erows)} HEAD lines={len(cur_rows)}")
        cited_counter = {}
        for _b, _c, _k, _s, r in refs:
            cited_counter[r.get("id")] = cited_counter.get(r.get("id"), 0) + 1
        dup_cited = {k: v for k, v in cited_counter.items() if v > 1}
        print(f"- cited ids cited more than once: {dup_cited or 'none'}")
        all_added = sorted(set(cur_rows) - set(erows))
        all_removed = sorted(set(erows) - set(cur_rows))
        all_changed = sorted(i for i in set(erows) & set(cur_rows) if erows[i][1] != cur_rows[i][1])
        print(f"- all-row era->HEAD: added={len(all_added)} {all_added[:20]} removed={len(all_removed)} {all_removed[:20]} changed={len(all_changed)} {all_changed[:20]}")
        for rid in cited_ids:
            c, d = classes[rid]
            if c != "byte-identical-row":
                refs_for = sorted({(b, cid) for b, cid, _k, _s, r in refs if r.get("id") == rid})
                refstr = ", ".join(f"BRC-{b}/{cid}" for b, cid in refs_for)
                print(f"  - `{rid}` [{c}] {d} cited-by: {refstr}")
                if rid in erows and rid in cur_rows:
                    for p, old, new in list(recursive_diff(erows[rid][1], cur_rows[rid][1]))[:10]:
                        print(f"      {p}: era={str(old)[:220]!r} HEAD={str(new)[:220]!r}")

        # drift attribution: cited-id changes per touching commit after era
        # chronological order = reversed newest-first, starting at era index
        era_idx = next((i for i, rec in enumerate(hist) if rec[0] == eh), None)
        drift = []
        if era_idx is not None:
            seq = list(reversed(hist[: era_idx + 1]))  # oldest..era..HEAD-touching
            for prev, nxt in zip(seq, seq[1:]):
                changed = []
                for rid in cited_ids:
                    a = prev[3].get(rid)
                    b = nxt[3].get(rid)
                    if a is None and b is None:
                        continue
                    if a is None or b is None:
                        changed.append((rid, "added" if a is None else "removed"))
                    elif a[1] != b[1]:
                        changed.append((rid, "JSON:" + ",".join(diff_keys(a[1], b[1]))))
                    elif a[0] != b[0]:
                        changed.append((rid, "raw-only"))
                if changed:
                    drift.append((nxt[0], nxt[1], changed))
        print(f"- drift commits after era that changed >=1 cited id (chronological):")
        if drift:
            for h, subj, changed in drift:
                print(f"  - `{h[:12]}` {subj}: {len(changed)} cited id(s): " +
                      ", ".join(f"{i}({w})" for i, w in changed))
        else:
            # also list post-era touching commits that left cited ids untouched
            if era_idx is not None:
                for rec in reversed(hist[:era_idx]):
                    print(f"  - `{rec[0][:12]}` {rec[1]}: no cited-id change (unrelated rows/format only)")
            print("  - (none)")
        per_file_results[f] = {"classes": classes, "era": eh, "era_hash": ehash,
                               "refs": refs, "drift": drift, "hist": hist}
        print()

    # --- law --------------------------------------------------------------
    print(f"## Target law `{LAW_ID}`\n")
    laws_src = LAWS.read_text(encoding="utf-8")
    proof_src = PROOF.read_text(encoding="utf-8")
    blocks = law_blocks(laws_src)
    cur_block = blocks.get(LAW_ID, "")
    cur_hash = sha(cur_block.encode("utf-8"))
    recorded_law = sorted({r[4].get("statement_sha256") for r in law_refs})
    print(f"- current block sha256 `{cur_hash}` recorded {[r for r in recorded_law]} match={cur_hash in recorded_law}")
    print(f"- current statement_bytes (checker block, utf-8)={len(cur_block.encode('utf-8'))} "
          f"recorded statement_bytes={sorted({r[4].get('statement_bytes') for r in law_refs})}")
    print(f"- proof present at HEAD: {LAW_ID in set(DEF_RE.findall(proof_src))}")
    print("- current block:")
    for line in cur_block.splitlines():
        print(f"    {line}")
    # walk LAWS.bend history for block-hash matches
    out = git("log", "--format=%H%x09%s", "--", "LAWS.bend", text=True)
    law_commits = []
    for line in out.splitlines():
        if "\t" in line:
            h, subj = line.split("\t", 1)
            law_commits.append((h.strip(), subj.strip()))
    matches = []
    versions = []  # distinct raw blocks, chronological: dicts
    seen = {}
    for h, subj in reversed(law_commits):
        try:
            # checker reads LAWS.bend via Path.read_text (universal newlines):
            # normalise CRLF the same way before block extraction.
            src = show_at(f"{h}:LAWS.bend").decode("utf-8", errors="replace").replace("\r\n", "\n")
        except RuntimeError:
            continue
        blk = law_blocks(src).get(LAW_ID)
        if blk is None:
            continue
        tb = trimmed_block(blk)
        if blk not in seen:
            seen[blk] = {"first": h, "first_subject": subj, "last": h, "block": blk,
                         "raw_hash": sha(blk.encode("utf-8")), "raw_bytes": len(blk.encode("utf-8")),
                         "trim_hash": sha((tb + "\n").encode("utf-8")), "trim_hash_no_nl": sha(tb.encode("utf-8")),
                         "trim_bytes": len(tb.encode("utf-8")), "trim_bytes_nl": len((tb + "\n").encode("utf-8"))}
            versions.append(seen[blk])
        seen[blk]["last"] = h
        seen[blk]["last_subject"] = subj
        if sha(blk.encode("utf-8")) in recorded_law:
            matches.append((h, subj, blk))
    print(f"- LAWS.bend touching commits scanned: {len(law_commits)}; commits whose block hash == recorded: {len(matches)}")
    for h, subj, blk in matches[:5]:
        print(f"  - `{h[:12]}` {subj}")
    print(f"- distinct raw block versions ({len(versions)}, chronological):")
    for i, v in enumerate(versions):
        print(f"  v{i}: first=`{v['first'][:12]}` last=`{v['last'][:12]}` raw_sha=`{v['raw_hash']}` raw_bytes={v['raw_bytes']} "
              f"trim_sha(+nl)=`{v['trim_hash']}` trim_sha={v['trim_hash_no_nl']} trim_bytes={v['trim_bytes']}/{v['trim_bytes_nl']} "
              f"recorded_match_raw={v['raw_hash'] in recorded_law} recorded_match_trim={v['trim_hash'] in recorded_law or v['trim_hash_no_nl'] in recorded_law}")
        print(f"      first_subject: {v['first_subject']}")
        for line in v["block"].splitlines():
            print(f"      | {line}")
    if matches:
        mh, _ms, mblk = matches[0]
        print(f"- newest recorded-hash block at `{mh[:12]}`:")
        for line in mblk.splitlines():
            print(f"    {line}")
    print()

    # --- binding-level rollup --------------------------------------------
    print("## Binding-level rollup\n")
    for f in FIXTURE_FILES:
        res = per_file_results.get(f)
        if not res or not res.get("classes"):
            continue
        refs = res["refs"]
        bcls = defaultdict(int)
        for _b, _c, _k, _s, r in refs:
            bcls[res["classes"].get(r.get("id"), ("missing-evidence", ""))[0]] += 1
        print(f"- `{f}` bindings by class: {dict(bcls)} (total {len(refs)})")
        # per clause worst-class
        by_clause = defaultdict(list)
        for brc, cid, kind, scope, r in refs:
            by_clause[(brc, cid, kind, scope)].append(res["classes"].get(r.get("id"), ("missing-evidence", ""))[0])
        rank = {"missing-evidence": 3, "missing-at-era": 3, "semantic": 2, "formatting-only": 1, "byte-identical-row": 0}
        for (brc, cid, kind, scope), cs in sorted(by_clause.items()):
            worst = max(cs, key=lambda c: rank.get(c, 0))
            cnt = {c: cs.count(c) for c in sorted(set(cs))}
            print(f"  - BRC-{brc} `{cid}` kind={kind} scope={scope} n={len(cs)} worst={worst} {cnt}")
    print(f"- law bindings: {len(law_refs)} (BRC-{law_refs[0][0]}/{law_refs[0][1]} and " +
          ", ".join(f"BRC-{b}/{c}" for b, c, _k, _s, _r in law_refs[1:]) + ")" if law_refs else "- law bindings: 0")
    return 0


if __name__ == "__main__":
    sys.exit(main())
