#!/usr/bin/env python3
"""Independent pin extraction check for the BRC-38 SS2-7 field inventory.

Reads ReferenceRepos/BRCs/outpoints/0038.md itself and re-derives the set of
named fields:

  * SS4 top-level object and its sourceStorage object (fenced JSON block);
  * every SS7.1-SS7.14 row form (fenced JSON blocks), including nested members,
    the separate history/notify conformance shapes, the syncMap example (whose
    keys are entity names, checked as a set) and the generic sync error shape;
  * the SS5.2 binary-field list and SS5.3 structured-field list (`TableX.field`);
  * the thirteen tables named by SS4 tables.

It then compares that extraction with conformance/core-wave-9/brc38/fields/
inventory.json and fails when:

  * a field named by the pin is missing from the inventory (dropped mapping);
  * the inventory maps the same (table, field) twice (duplicate mapping);
  * the inventory maps a (table, field) the pin extraction does not name;
  * a table or syncMap entity named by the pin is not covered;
  * a citation points at a line outside its section, or the cited line does
    not contain the field it is cited for.

This extraction is deliberately independent of pkgs/protocols/brc38_document.bend:
it parses the pinned prose only and never imports or inspects the Bend codec.

Usage:
  python3 -B inventory_check.py [--inventory PATH] [--self-test]

--self-test builds in-memory mutants (dropped entry, duplicate entry, extra
entry) and asserts each one is rejected; it never writes files.
"""
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
PIN = ROOT / "ReferenceRepos" / "BRCs" / "outpoints" / "0038.md"
COVERAGE = ROOT / "planning" / "brc-coverage.json"
INVENTORY = HERE / "inventory.json"

TABLE_OF_CLASS = {
    "TableCommission": "commissions",
    "TableOutput": "outputs",
    "TableProvenTx": "provenTxs",
    "TableProvenTxReq": "provenTxReqs",
    "TableTransaction": "transactions",
    "TableSyncState": "syncStates",
}
TABLE_OF_SECTION = {
    "7.1": "user", "7.2": "provenTxs", "7.3": "provenTxReqs",
    "7.4": "outputBaskets", "7.5": "transactions", "7.6": "commissions",
    "7.7": "outputs", "7.8": "outputTags", "7.9": "outputTagMaps",
    "7.10": "txLabels", "7.11": "txLabelMaps", "7.12": "certificates",
    "7.13": "certificateFields", "7.14": "syncStates",
}
# Citations whose `what` is purely a line-range pointer do not contain the
# field name; every other citation must name its field on the cited line.
NON_NAMING_WHAT = {"timestamp form"}


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_pin():
    lines = PIN.read_text(encoding="utf-8").splitlines()
    sections = []  # (line_no, label)
    for n, line in enumerate(lines, 1):
        m = re.match(r"^#{2,4}\s+(\d+(?:\.\d+)?)\.?(?:\s|$)", line)
        if m:
            sections.append((n, m.group(1)))
    return lines, sections


def section_of(sections, line_no):
    label = None
    for n, lab in sections:
        if n <= line_no:
            label = lab
        else:
            break
    return label


def json_blocks(lines, sections):
    """Yield (section_label, first_line, parsed_value)."""
    blocks = []
    i = 0
    while i < len(lines):
        if lines[i].strip() == "```json":
            start = i + 1
            j = start
            while j < len(lines) and lines[j].strip() != "```":
                j += 1
            body = "\n".join(lines[start:j])
            blocks.append((section_of(sections, start), start, json.loads(body)))
            i = j + 1
        else:
            i += 1
    return blocks


def walk_members(value, prefix, out):
    """Add dotted member paths; arrays extend the path with []; syncMap is
    special-cased because its keys are entity names, not field names."""
    if isinstance(value, dict):
        for k, v in value.items():
            p = f"{prefix}.{k}" if prefix else k
            if p == "syncMap":
                out.add(p)
                for entity_value in v.values():
                    walk_members(entity_value, "syncMap[]", out)
            else:
                out.add(p)
                walk_members(v, p, out)
    elif isinstance(value, list):
        for v in value:
            walk_members(v, prefix + "[]", out)


def extract(lines, sections):
    per_table = {}
    tables = set()
    sync_entities = set()
    blocks = json_blocks(lines, sections)
    row_blocks_seen = set()

    def emit(table, prefix, value):
        out = per_table.setdefault(table, set())
        walk_members(value, prefix, out)

    for section, start, value in blocks:
        if section == "4":
            out = per_table.setdefault("document", set())
            for k in value:
                out.add(k)
                if k == "sourceStorage":
                    for sk in value[k]:
                        per_table.setdefault("sourceStorage", set()).add(sk)
                elif k == "tables":
                    tables.update(value[k].keys())
            continue
        if section in TABLE_OF_SECTION:
            table = TABLE_OF_SECTION[section]
            if section not in row_blocks_seen:
                row_blocks_seen.add(section)
                emit(table, "", value)
                if isinstance(value, dict) and isinstance(value.get("syncMap"), dict):
                    sync_entities.update(value["syncMap"].keys())
                continue
            # secondary conformance blocks in the same section
            if isinstance(value, dict) and "notes" in value:
                emit(table, "history", value)
            elif isinstance(value, dict) and "transactionIds" in value:
                emit(table, "notify", value)
            elif isinstance(value, dict) and "code" in value:
                for err in ("errorLocal", "errorOther"):
                    emit(table, err, value)
            else:
                emit(table, "", value)
    # SS5.2 / SS5.3 lists: `TableX.field`
    for n, line in enumerate(lines, 1):
        m = re.match(r"^- `(Table\w+)\.(\w+)`", line.strip())
        if m:
            table = TABLE_OF_CLASS.get(m.group(1))
            if table is None:
                raise SystemExit(f"inventory_check: unknown table class {m.group(1)} at line {n}")
            sec = section_of(sections, n)
            if sec in ("5.2", "5.3"):
                per_table.setdefault(table, set()).add(m.group(2))
    return {(t, f) for t, fs in per_table.items() for f in fs}, tables, sync_entities


def citation_errors(entries, lines, sections):
    errs = []
    for e in entries:
        for cit in e.get("citations", []):
            n = cit.get("line")
            sec = cit.get("section", "").lstrip("§")
            if not isinstance(n, int) or not (1 <= n <= len(lines)):
                errs.append(f"{e['table']}.{e['field']}: citation line {n!r} out of range")
                continue
            actual = section_of(sections, n)
            if actual != sec:
                errs.append(f"{e['table']}.{e['field']}: citation line {n} is in §{actual}, not §{sec}")
            if cit.get("what") in NON_NAMING_WHAT:
                continue
            seg = e["field"].split(".")[-1].replace("[]", "")
            if seg not in lines[n - 1]:
                errs.append(f"{e['table']}.{e['field']}: line {n} does not contain {seg!r}: {lines[n - 1].strip()[:80]!r}")
    return errs


def check(inv, pin_lines, pin_sections, coverage_sha, pin_sha):
    errs = []
    if inv.get("pin", {}).get("sha256") != pin_sha:
        errs.append(f"inventory pin sha256 {inv.get('pin', {}).get('sha256')!r} != actual {pin_sha}")
    if pin_sha != coverage_sha:
        errs.append(f"pin sha256 {pin_sha} != planning/brc-coverage.json standards/37 {coverage_sha}")
    entries = inv.get("entries", [])
    keys = [(e["table"], e["field"]) for e in entries]
    seen = set()
    for k in keys:
        if k in seen:
            errs.append(f"duplicate mapping {k[0]}.{k[1]}")
        seen.add(k)
    pin_fields, pin_tables, pin_entities = extract(pin_lines, pin_sections)
    inv_keys = set(keys)
    for t, f in sorted(pin_fields - inv_keys):
        errs.append(f"pin names {t}.{f} but the inventory has no mapping (dropped field)")
    for t, f in sorted(inv_keys - pin_fields):
        errs.append(f"inventory maps {t}.{f} but the pin extraction does not name it")
    inv_tables = {e["table"] for e in entries}
    for t in sorted(pin_tables - inv_tables):
        errs.append(f"pin names table {t} but the inventory has no entry for it")
    inv_entities = {x["name"] for x in inv.get("sync_map_entities", [])}
    for ent in sorted(pin_entities - inv_entities):
        errs.append(f"pin names syncMap entity {ent} but the inventory does not")
    for ent in sorted(inv_entities - pin_entities):
        errs.append(f"inventory names syncMap entity {ent} but the pin does not")
    errs.extend(citation_errors(entries, pin_lines, pin_sections))
    return errs, len(pin_fields), len(entries)


def self_test(inv, pin_lines, pin_sections):
    import copy
    base = copy.deepcopy(inv)
    cases = []
    dropped = copy.deepcopy(base)
    dropped["entries"].pop(len(dropped["entries"]) // 2)
    cases.append(("dropped entry", dropped, "dropped field"))
    dup = copy.deepcopy(base)
    dup["entries"].append(copy.deepcopy(dup["entries"][0]))
    cases.append(("duplicate entry", dup, "duplicate mapping"))
    extra = copy.deepcopy(base)
    extra["entries"].append({**copy.deepcopy(extra["entries"][0]), "field": "notAField"})
    cases.append(("extra entry", extra, "does not name it"))
    ok = True
    for label, mutant, needle in cases:
        errs, _, _ = check(mutant, pin_lines, pin_sections,
                          sha256(COVERAGE) if COVERAGE.exists() else "",
                          hashlib.sha256(PIN.read_bytes()).hexdigest())
        hit = any(needle in e for e in errs)
        print(f"self-test {label}: {'REJECTED' if hit else 'NOT REJECTED (BUG)'}")
        ok = ok and hit
    return 0 if ok else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description="BRC-38 SS2-7 inventory consistency check")
    ap.add_argument("--inventory", type=Path, default=INVENTORY)
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args(argv)
    if not PIN.exists():
        print(f"inventory_check: missing pin {PIN}", file=sys.stderr)
        return 2
    pin_lines, pin_sections = load_pin()
    pin_sha = sha256(PIN)
    coverage_sha = ""
    if COVERAGE.exists():
        standards = json.loads(COVERAGE.read_text(encoding="utf-8"))["standards"]
        coverage_sha = next(s["sha256"] for s in standards if s.get("number") == 38)
    if args.self_test:
        return self_test(json.loads(args.inventory.read_text(encoding="utf-8")), pin_lines, pin_sections)
    if not args.inventory.exists():
        print(f"inventory_check: missing inventory {args.inventory}", file=sys.stderr)
        return 2
    inv = json.loads(args.inventory.read_text(encoding="utf-8"))
    errs, n_pin, n_inv = check(inv, pin_lines, pin_sections, coverage_sha, pin_sha)
    if errs:
        print(f"inventory_check: FAIL ({len(errs)} problem(s); pin {n_pin} fields, inventory {n_inv} entries)")
        for e in errs:
            print("  - " + e)
        return 1
    print(f"inventory_check: OK pin sha256={pin_sha[:16]}... "
          f"{n_pin} pin fields == {n_inv} inventory entries (no drops, no duplicates)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
