#!/usr/bin/env python3
"""Structural validation for planning/brc-formalization. Does not prove semantic completeness."""
import argparse, hashlib, json, re, sys
from pathlib import Path
from functools import lru_cache

ROOT = Path(__file__).resolve().parents[3]
AUD = ROOT / "planning" / "brc-formalization"
COVERAGE = ROOT / "planning" / "brc-coverage.json"

NATURE = {"FORMALIZABLE","COMPUTATIONALLY_EXPENSIVE","HOST_DEPENDENT","INTEROPERABILITY_CHOICE","NON_FORMAL","AMBIGUOUS_SPECIFICATION"}
IMPL = {"IMPLEMENTED","PARTIAL","UNIMPLEMENTED","CONTRADICTION","UNREACHABLE","HOST_CONTRACT","NOT_APPLICABLE","UNKNOWN"}
EVID = {"PROVED","KERNEL_VERIFIED","EXECUTABLE","BOUNDARY_CHECKED","INTEROPERABILITY_TESTED","IMPLEMENTATION_INSPECTED","TEST_PRESENT_UNCONFIRMED","INSUFFICIENT_EVIDENCE","NO_EVIDENCE"}
SURF = {"AVAILABLE","PARTIAL","MISSING","HOST_REQUIRED","NOT_APPLICABLE","UNVERIFIED"}
VERDICT = {"SATISFIED","PARTIALLY_SATISFIED","VIOLATED","UNASSESSED","INDETERMINATE","JUSTIFIED_DEFERRAL"}
STRENGTH = {"MUST","MUST_NOT","SHOULD","SHOULD_NOT","MAY","DEFINITION","AMBIGUOUS"}
CONF = {"HIGH","MEDIUM","LOW"}
EXEC = {"executed_this_audit","retained_record","prior_review","source_inspection_only","stale","unknown"}
CX = {"static_contradiction","reproducible_failure","hypothetical","historical_repaired","not_applicable","unknown"}

def evidence_path(reference):
    # Original audit records used drive-qualified paths, including one backslash path.
    path = reference.replace(chr(92), "/")
    for prefix, base in (("E:/bendbsv-wallet/", ROOT.parent / "bendbsv-wallet"),
                         ("E:/bendbsv/", ROOT)):
        if path.startswith(prefix):
            return base / path[len(prefix):]
    return ROOT / path


@lru_cache(maxsize=128)
def contents(path):
    return path.read_text(encoding="utf8", errors="replace")


def binding(path, symbol):
    """Bind a reviewed declaration or exact fixture ID. Excludes line positions."""
    text = contents(path)
    if path.suffix == ".jsonl":
        matches = [row for row in map(json.loads, text.splitlines()) if row.get("id") == symbol]
        if len(matches) != 1:
            raise ValueError(f"expected exactly one case {symbol}, got {len(matches)}")
        data = json.dumps(matches[0], sort_keys=True, separators=(",", ":"))
    elif path.suffix == ".bend":
        # Hash the declaration and indented body. Preserve strings and indentation.
        matches = re.findall(r"^" + re.escape(symbol) + r"(?=[(: ])[^\n]*(?:\n(?:[ \t][^\n]*|(?=\n)))*",
                             text, flags=re.M)
        if len(matches) != 1:
            raise ValueError(f"expected exactly one declaration {symbol}, got {len(matches)}")
        data = matches[0].rstrip()
    else:
        # JS methods may close over module helpers. Bind the complete file.
        if symbol not in text:
            raise ValueError(f"missing symbol {symbol}")
        data = text
    return hashlib.sha256(data.encode("utf8")).hexdigest()


@lru_cache(maxsize=512)
def line_count(p: Path):
    try: return len(p.read_text(encoding="utf-8", errors="ignore").splitlines())
    except Exception: return 0

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--allow-incomplete", action="store_true", help="Missing assessments are warnings, not errors")
    args = ap.parse_args()
    errors, warnings = [], []
    cov = json.loads(COVERAGE.read_text(encoding="utf-8"))
    stds = cov["standards"]
    by_num = {s["number"]: s for s in stds}
    if len(by_num) != len(stds): errors.append("duplicate BRC numbers in brc-coverage.json")
    # hashes
    for s in stds:
        p = ROOT / s["path"]
        if not p.exists(): errors.append(f"BRC-{s['number']:04d} missing pinned file {s['path']}"); continue
        h = hashlib.sha256(p.read_bytes()).hexdigest()
        if h != s["sha256"]: errors.append(f"BRC-{s['number']:04d} hash mismatch {h} != {s['sha256']}")
    # assignments/inventory consistency
    inv_path = AUD / "INVENTORY.json"
    if inv_path.exists():
        inv = json.loads(inv_path.read_text(encoding="utf-8"))
        inv_nums = {x["number"] for x in inv.get("documents", [])}
        if inv_nums != set(by_num): errors.append("INVENTORY.json numbers differ from brc-coverage.json")
    # per-BRC assessments
    seen_ids = set()
    bead_map = {}
    assign_path = AUD / "assignments.json"
    if assign_path.exists():
        ad = json.loads(assign_path.read_text(encoding="utf-8"))
        bead_map = {a["number"]: a.get("bead") for a in ad.get("assignments", [])}
    for s in stds:
        n = s["number"]
        jpath = AUD / "reviews" / f"{n:04d}.json"
        mpath = AUD / "reviews" / f"{n:04d}.md"
        if not jpath.exists() or not mpath.exists():
            msg = f"BRC-{n:04d} ({s['disposition']}) missing assessment json={jpath.exists()} md={mpath.exists()}"
            (warnings if args.allow_incomplete else errors).append(msg); continue
        if jpath.stat().st_size < 10: errors.append(f"BRC-{n:04d} empty json"); continue
        try: recs = json.loads(jpath.read_text(encoding="utf-8"))
        except Exception as e: errors.append(f"BRC-{n:04d} bad json: {e}"); continue
        if not isinstance(recs, list) or not recs:
            errors.append(f"BRC-{n:04d} json must be non-empty list"); continue
        if s["disposition"] == "planned" and len(recs) < 1:
            errors.append(f"BRC-{n:04d} active with no requirements")
        src_lines = line_count(ROOT / s["path"])
        for r in recs:
            rid = r.get("requirement_id", "?")
            def err(m): errors.append(f"{rid}: {m}")
            if r.get("brc") != n: err(f"brc field {r.get('brc')} != {n}")
            if rid in seen_ids: err("duplicate requirement_id")
            seen_ids.add(rid)
            if not re.fullmatch(rf"BRC-{n:04d}-R[0-9]{{3}}", rid or ""): err("requirement_id pattern mismatch")
            if r.get("normative_strength") not in STRENGTH: err(f"bad normative_strength {r.get('normative_strength')}")
            if len(r.get("requirement","")) < 10: err("requirement too short")
            src = r.get("source", {})
            if src.get("path") != s["path"]: err(f"source.path {src.get('path')} != {s['path']}")
            if src.get("sha256") != s["sha256"]: err("source.sha256 != pinned")
            ln = src.get("lines", [])
            if len(ln) != 2 or not (1 <= ln[0] <= ln[1] <= max(src_lines,1)): err(f"source lines {ln} outside 1..{src_lines}")
            if not src.get("section"): err("source.section empty")
            if not set(r.get("nature", [])) <= NATURE or not r.get("nature"): err(f"bad nature {r.get('nature')}")
            if "NON_FORMAL" in r.get("nature", []) and len(r.get("rationale","")) < 40: err("NON_FORMAL requires rationale >=40 chars explaining non-formality")
            if r.get("implementation_status") not in IMPL: err(f"bad implementation_status {r.get('implementation_status')}")
            if r.get("verdict") not in VERDICT: err(f"bad verdict {r.get('verdict')}")
            if r.get("confidence") not in CONF: err(f"bad confidence {r.get('confidence')}")
            if len(r.get("rationale","")) < 20: err("rationale too short")
            surf = r.get("surfaces", {})
            for k in ["bend","library","cli","c","js","native_wallet","js_wallet"]:
                if surf.get(k) not in SURF: err(f"bad surfaces.{k}={surf.get(k)}")
            cx = r.get("counterexample", {})
            if cx.get("status") not in CX: err(f"bad counterexample.status {cx.get('status')}")
            if r.get("verdict") == "VIOLATED":
                if cx.get("status") not in ("static_contradiction","reproducible_failure"): err("VIOLATED requires static_contradiction or reproducible_failure counterexample")
                if len(cx.get("description","")) < 20: err("VIOLATED counterexample description too short")
            if r.get("implementation_status") == "CONTRADICTION" and cx.get("status") not in ("static_contradiction","reproducible_failure"):
                err("CONTRADICTION impl requires static/reproducible counterexample")
            if (r.get("implementation_status") == "HOST_CONTRACT" or "HOST_DEPENDENT" in r.get("nature",[])) and not r.get("host_responsibilities"):
                err("host-dependent/HOST_CONTRACT requires host_responsibilities")
            evs = r.get("evidence", [])
            if r.get("verdict") == "SATISFIED":
                good = [e for e in evs if e.get("classification") not in ("NO_EVIDENCE", None)]
                if not good: err("SATISFIED requires supporting evidence")
            for e in evs:
                if e.get("classification") not in EVID: err(f"bad evidence classification {e.get('classification')}")
                if e.get("execution_status") not in EXEC: err(f"bad execution_status {e.get('execution_status')}")
                if e.get("classification") == "KERNEL_VERIFIED" and not e.get("revision"): err("KERNEL_VERIFIED requires revision")
                if e.get("classification") == "PROVED" and (not e.get("scope") or not e.get("limitations")): err("PROVED requires scope and limitations (quantified domain/preconditions)")
                if e.get("classification") == "EXECUTABLE" and e.get("execution_status") not in ("executed_this_audit","retained_record"): err("EXECUTABLE requires executed_this_audit or retained_record")
                ep, sym = e.get("path",""), e.get("symbol","")
                if ep:
                    p = evidence_path(ep)
                    if not p.exists(): err(f"evidence path missing {ep}")
                    else:
                        eln = e.get("lines", [])
                        if eln and len(eln)==2 and all(isinstance(x,int) for x in eln):
                            if not (1 <= eln[0] <= eln[1] <= max(line_count(p),1)): err(f"evidence lines {eln} outside {ep}")
                        if "binding_sha256" in e:
                            try:
                                if not sym or binding(p, sym) != e["binding_sha256"]:
                                    err(f"stale binding {ep} {sym}, reassess before renewal")
                            except ValueError as exc:
                                err(f"{ep} {exc}")
                        elif sym:
                            txt = contents(p)
                            if sym not in txt: err(f"evidence symbol {sym!r} not found in {ep}")
                elif e.get("classification") in ("PROVED","KERNEL_VERIFIED","IMPLEMENTATION_INSPECTED"):
                    err(f"{e.get('classification')} requires evidence path")
            # beads: record should mention its audit bead if known
            if bead_map.get(n) and bead_map.get(n) not in r.get("beads", []):
                warnings.append(f"{rid}: audit bead {bead_map.get(n)} not in beads[]")
    for w in warnings: print(f"WARN {w}")
    for e in errors: print(f"ERROR {e}")
    print(f"documents={len(stds)} active={sum(1 for s in stds if s['disposition']=='planned')} deferred={sum(1 for s in stds if s['disposition']!='planned')} requirements={len(seen_ids)} errors={len(errors)} warnings={len(warnings)}")
    return 1 if errors else 0

if __name__ == "__main__":
    sys.exit(main())
