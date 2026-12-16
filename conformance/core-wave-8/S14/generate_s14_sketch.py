#!/usr/bin/env python3
"""Sweep-8 S14 (bsv-av1e.33, BRC-74) malformed-BUMP fixture SKETCH generator.

Status: SKETCH / UNRUN. This generates candidate rows only; no Bend runner
has been executed against them by the S14 worker. The coordinator promotes
the sketch after a compiled run (see NOTES.md coordinator commands).

Oracle: pure-Python hashlib double-SHA256 Merkle trees with odd-tail
duplication and a handwritten CompactSize/BUMP/JSON writer, copied in
structure from conformance/core-wave-6/E/generate_E6.py (same functions,
different txid seeds/block heights so no W6 row bytes are reused). Every
root is computed twice (level fold and recursive fold) and the two must
agree. Expected error strings are derived from the BRC-74 clause plus the
documented first-error order in pkgs/merkle/bump_wire.bend (parse lane:
bad flag byte rejects at read_leaf_hash before any hash is consumed;
duplicate offsets reject after sort_level via canonical_order;
validate lane: missing required sibling -> MissingSibling, duplicate
marker on an even (left) slot -> BadLeaf). If a compiled run disagrees on
an error *name*, that is a finding to triage, not a string to silently
edit (EMBER-SWEEP-8 landing rule 1).

Output: W8-S14-sketch.jsonl next to this file, rows shaped like W6-E rows:
{"id","item","cap","args","expected","note"}; batch line for
runner_wave6e.bend is id|cap|args...|expected (no '|' in args/expected).

Run: python -B conformance/core-wave-8/S14/generate_s14_sketch.py [--check]
--check regenerates in memory and compares with the committed sketch.
"""
import hashlib, json, pathlib, sys

OUT = pathlib.Path(__file__).parent
SKETCH = OUT / "W8-S14-sketch.jsonl"

def H(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()

def txid(i: int) -> bytes:
    return hashlib.sha256(f"w8s14-txid-{i}".encode()).digest()

def levels_of(txids):
    lv = [list(txids)]
    while len(lv[-1]) > 1:
        cur = lv[-1]
        nxt = []
        for k in range(0, len(cur), 2):
            a = cur[k]
            b = cur[k + 1] if k + 1 < len(cur) else a
            nxt.append(H(a + b))
        lv.append(nxt)
    return lv

def root_recursive(nodes):
    if len(nodes) == 1:
        return nodes[0]
    pairs = []
    for k in range(0, len(nodes), 2):
        a = nodes[k]
        b = nodes[k + 1] if k + 1 < len(nodes) else a
        pairs.append(H(a + b))
    return root_recursive(pairs)

def tree_root(node_hashes_levels):
    r1 = node_hashes_levels[-1][0]
    r2 = root_recursive(list(node_hashes_levels[0]))
    assert r1 == r2, "oracle level-fold and recursive fold disagree"
    return r1

def compactsize(n: int) -> bytes:
    assert 0 <= n <= 2**64 - 1
    if n < 253:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")

def build_bump(block_height, txids, targets):
    lv = levels_of(txids)
    if len(txids) == 1:
        return 1, [[(0, 2, txids[0])]]
    th = len(lv) - 1
    working = sorted(targets)
    out_levels = []
    for h in range(th):
        nodes = lv[h]
        width = len(nodes)
        slots = set()
        for w in working:
            slots.add(w)
            slots.add(w ^ 1)
        leaves = []
        for x in sorted(slots):
            if x >= width:
                leaves.append((x, 1, None))
            else:
                fl = 2 if (h == 0 and x in targets) else 0
                leaves.append((x, fl, nodes[x]))
        out_levels.append(leaves)
        working = sorted({w // 2 for w in working})
    return th, out_levels

def bump_wire(block_height, th, levels):
    """Canonical writer: hash bytes follow iff flag != 01."""
    b = compactsize(block_height) + bytes([th])
    for leaves in levels:
        b += compactsize(len(leaves))
        for off, fl, h in leaves:
            b += compactsize(off) + bytes([fl])
            if fl != 1:
                b += h
    return b

def bump_wire_rawflags(block_height, th, levels):
    """Writer for bad-flag rows: emit the (bad) flag byte verbatim, then the
    hash bytes that were present in the tuple. The parser must reject at the
    flag byte (bump_wire.read_leaf_hash catch-all) before consuming them."""
    b = compactsize(block_height) + bytes([th])
    for leaves in levels:
        b += compactsize(len(leaves))
        for off, fl, h in leaves:
            b += compactsize(off) + bytes([fl])
            if h is not None:
                b += h
    return b

def bump_json_compact(block_height, levels):
    path = []
    for leaves in levels:
        lvl = []
        for off, fl, h in leaves:
            if fl == 1:
                lvl.append({"offset": off, "duplicate": True})
            elif fl == 2:
                lvl.append({"offset": off, "txid": True, "hash": h[::-1].hex()})
            else:
                lvl.append({"offset": off, "hash": h[::-1].hex()})
        path.append(lvl)
    return json.dumps({"blockHeight": block_height, "path": path}, separators=(",", ":"))

def desc(block_height, th, levels):
    def u64(n):
        return f"{n & 0xFFFFFFFF}.{(n >> 32) & 0xFFFFFFFF}"
    lv = []
    for leaves in levels:
        if not leaves:
            lv.append("-")
            continue
        parts = []
        for off, fl, h in leaves:
            parts.append(f"{u64(off)}.{fl}.{(h.hex() if h is not None else '-')}")
        lv.append(",".join(parts))
    return f"{u64(block_height)},{th}," + ";".join(lv)

ROWS = []
def row(rid, cap, args, expected, note):
    for a in args:
        assert "|" not in a and "\n" not in a, (rid, a)
    assert "|" not in expected and "\n" not in expected, rid
    ROWS.append({"id": rid, "item": "S14", "cap": cap, "args": args,
                 "expected": expected, "note": note})

H32 = bytes([0x11] * 32)
H32B = bytes([0x22] * 32)

def drop_leaf(levels, lvl, off):
    out = [list(l) for l in levels]
    before = len(out[lvl])
    out[lvl] = [x for x in out[lvl] if x[0] != off]
    assert len(out[lvl]) == before - 1, (lvl, off, levels)
    return out

def odd_tail_rows():
    # Width 6 (new vs W6 widths 1/3/4/5): odd tail appears at level 1
    # (6 leaves -> 3 nodes -> duplicate marker at L1 offset 3).
    tx6 = [txid(300 + i) for i in range(6)]
    lv6 = levels_of(tx6)
    root6 = tree_root(lv6).hex()
    th6, lvls6 = build_bump(3106, tx6, {5})
    assert (3, 1, None) in lvls6[1], lvls6
    wire6 = bump_wire(3106, th6, lvls6).hex()
    row("W8-S14-w6-root-t5", "root", [wire6], "ok:" + root6,
        "width-6 canonical target 5: odd tail at L1 (dup marker offset 3)")
    row("W8-S14-w6-missing-L1-dup-marker", "root",
        [bump_wire(3106, th6, drop_leaf(lvls6, 1, 3)).hex()],
        "fail:MissingSibling",
        "width-6: L1 duplicate-last marker removed, partner must not be assumed")
    expl6 = [list(l) for l in lvls6]
    expl6[1] = [(o, (0 if o == 3 else f), (lv6[1][2] if o == 3 else h))
                for (o, f, h) in expl6[1]]
    row("W8-S14-w6-explicit-L1-dup-hash", "root",
        [bump_wire(3106, th6, expl6).hex()], "ok:" + root6,
        "width-6 permitted neighbour: explicit sibling hash at the dup slot folds identically")
    # Width 7 (new): odd tail at L0 (7 leaves -> dup marker offset 7).
    tx7 = [txid(400 + i) for i in range(7)]
    root7 = tree_root(levels_of(tx7)).hex()
    th7, lvls7 = build_bump(3107, tx7, {6})
    assert (7, 1, None) in lvls7[0], lvls7
    row("W8-S14-w7-root-t6", "root", [bump_wire(3107, th7, lvls7).hex()],
        "ok:" + root7, "width-7 canonical target 6: odd tail at L0")
    row("W8-S14-w7-missing-L0-dup-marker", "root",
        [bump_wire(3107, th7, drop_leaf(lvls7, 0, 7)).hex()],
        "fail:MissingSibling", "width-7: L0 duplicate-last marker removed")
    # Width 5, penultimate-level sibling missing (W6 dropped the L1 sibling).
    tx5 = [txid(500 + i) for i in range(5)]
    th5, lvls5 = build_bump(3105, tx5, {0})
    assert lvls5[2][1][0] == 1, lvls5
    row("W8-S14-w5-t0-missing-L2-sibling", "root",
        [bump_wire(3105, th5, drop_leaf(lvls5, 2, 1)).hex()],
        "fail:MissingSibling", "width-5 target 0: L2 sibling hash leaf removed")
    # Duplicate marker moved onto an even (left) slot, width 6 all-targets.
    th6a, lvls6a = build_bump(3106, tx6, set(range(6)))
    even6 = [list(l) for l in lvls6a]
    even6[0] = [(o, (1 if o == 4 else f), (None if o == 4 else h))
                for (o, f, h) in even6[0]]
    row("W8-S14-w6-dup-marker-even-offset4", "root",
        [bump_wire(3106, th6a, even6).hex()], "fail:BadLeaf",
        "duplicate marker only on the right-hand (odd) slot; offset 4 is even")

def flag_rows():
    tx3 = [txid(600 + i) for i in range(3)]
    th3, lvls3 = build_bump(3103, tx3, {0})
    bad3 = [list(l) for l in lvls3]
    bad3[0][0] = (bad3[0][0][0], 3, bad3[0][0][2])
    row("W8-S14-wire-flag3-L0", "root",
        [bump_wire_rawflags(3103, th3, bad3).hex()], "failwire:BadFlag",
        "flag byte 03 (txid+duplicate bits) undefined in BRC-74 Flags table; parser rejects at flag byte")
    bad4 = [list(l) for l in lvls3]
    bad4[1][1] = (bad4[1][1][0], 4, bad4[1][1][2])
    row("W8-S14-wire-flag04-L1", "root",
        [bump_wire_rawflags(3103, th3, bad4).hex()], "failwire:BadFlag",
        "flag byte 04 at an interior level; parser rejects at flag byte")
    row("W8-S14-enc-flag4-singleton", "enc",
        [desc(3100, 1, [[(0, 4, H32)]])], "fail:BadFlag",
        "typed checked-encode lane: flag 4 is not 00/01/02 (W6 covered flag 3)")
    row("W8-S14-enc-flag0-empty-hash-L1", "enc",
        [desc(3100, 2, [[(0, 2, H32)], [(0, 0, None)]])],
        "fail:BadHashLength",
        "typed encode: flag 00 at an interior level with no hash bytes (hash present iff flags!=01, exactly 32)")

def duplicate_rows():
    tx3 = [txid(600 + i) for i in range(3)]
    th3, lvls3 = build_bump(3103, tx3, {0})
    dup0 = [list(l) for l in lvls3]
    dup0[0] = dup0[0][:1] + [dup0[0][0]] + dup0[0][1:]
    row("W8-S14-wire-duplicate-offset-L0", "root",
        [bump_wire(3103, th3, dup0).hex()], "failwire:DuplicateOffset",
        "wire lane: same L0 offset encoded twice (parser sorts then rejects non-strict order)")
    dup1 = [list(l) for l in lvls3]
    dup1[1] = dup1[1][:1] + [dup1[1][0]] + dup1[1][1:]
    row("W8-S14-wire-duplicate-offset-L1", "root",
        [bump_wire(3103, th3, dup1).hex()], "failwire:DuplicateOffset",
        "wire lane: same L1 offset encoded twice")
    row("W8-S14-enc-duplicate-offset-L1", "enc",
        [desc(3100, 2, [[(0, 2, H32), (1, 0, H32B)],
                        [(0, 0, H32B), (0, 0, H32)]])],
        "fail:DuplicateOffset",
        "typed encode lane: duplicate offset at level 1 (W6-E01 covered level 0)")
    obj = json.loads(bump_json_compact(3103, lvls3))
    obj["path"][1] = obj["path"][1] + [obj["path"][1][0]]
    row("W8-S14-json-duplicate-offset-L1", "fromjson",
        [json.dumps(obj, separators=(",", ":"))], "fail:DuplicateOffset",
        "JSON lane: duplicate offset at level 1 (W6-E03 covered level 0)")
    wire3 = bump_wire(3103, th3, lvls3)
    row("W8-S14-root-trailing-byte", "root", [(wire3 + b"\x00").hex()],
        "failwire:Trailing", "one extra byte after the final level rejects (exact consumption)")
    row("W8-S14-root-truncated-last-hash", "root", [wire3[:-1].hex()],
        "failwire:Truncated", "final hash cut by one byte rejects as truncated, never padded")

def main():
    odd_tail_rows(); flag_rows(); duplicate_rows()
    ids = [r["id"] for r in ROWS]
    assert len(ids) == len(set(ids)), "duplicate ids in sketch"
    text = "".join(json.dumps(r, ensure_ascii=True, separators=(",", ":")) + "\n"
                   for r in ROWS)
    if "--check" in sys.argv:
        assert SKETCH.is_file(), "sketch missing; run without --check first"
        assert SKETCH.read_text(encoding="utf-8") == text, "sketch stale vs generator"
        print(f"SKETCH-CHECK ok ({len(ROWS)} rows, UNRUN in Bend)")
        return
    SKETCH.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {len(ROWS)} sketch rows -> {SKETCH.name} (UNRUN)")

if __name__ == "__main__":
    main()
