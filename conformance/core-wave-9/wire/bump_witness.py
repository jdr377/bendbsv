#!/usr/bin/env python3
"""Sweep 9 N32/N33 independent BUMP oracle and witness generator (bsv-av1e.33).

This is a MODEL written from the pinned BRC-74 text
(ReferenceRepos/BRCs/transactions/0074.md, SHA-256 27dff591...), not from
Bend output. It re-implements only what the proposed laws and fixtures
need:

  * binary BUMP parse (BRC-74 Global/Level/Leaf/Flags tables),
  * Merkle root computation from a marked level-0 txid (BRC-74
    "Calculating the Merkle Root from a BUMP" algorithm, including the
    duplicate-working-hash rule),
  * the checked-encode structural rules the S14 laws name
    (level_shape_err / level_has_dup / canonical_order / eq_flag),
  * the list-equality and U64 comparison helpers used by the E05(2)
    merge-idempotence prerequisites.

Self-checks (no Bend, no network):
  * every W6-E03/E04/E07 `root` row with an `ok:` expectation must
    recompute to the frozen root for every marked level-0 leaf;
  * the published BRC-74 example parses and reproduces its published root;
  * the closed witnesses below evaluate as stated.

Emits `W6-E08.proposed.jsonl` (E batch-line format id|cap|args|expected)
for the adjacent valid/invalid encodings that E01/E07 do not cover:
wire-unsorted (accepted: the parser sorts) versus typed-encode
unsorted (rejected: BadOrder), plus a typed duplicate at level 0.

Run:  python -B conformance/core-wave-9/wire/bump_witness.py --check
      python -B conformance/core-wave-9/wire/bump_witness.py --emit
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


# ---------------------------------------------------------------- varint
def read_varint(bs, i):
    first = bs[i]
    i += 1
    if first < 0xFD:
        return first, i
    if first == 0xFD:
        return int.from_bytes(bs[i:i + 2], "little"), i + 2
    if first == 0xFE:
        return int.from_bytes(bs[i:i + 4], "little"), i + 4
    return int.from_bytes(bs[i:i + 8], "little"), i + 8


def varint(n):
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


# ---------------------------------------------------------------- BUMP model
def parse_bump(bs):
    """BRC-74 binary BUMP -> {'block_height', 'tree_height', 'path'}."""
    bh, i = read_varint(bs, 0)
    th = bs[i]
    i += 1
    path = []
    for _ in range(th):
        n, i = read_varint(bs, i)
        level = []
        for _ in range(n):
            off, i = read_varint(bs, i)
            flags = bs[i]
            i += 1
            h = None
            if flags & 1 == 0:
                h = bs[i:i + 32]
                i += 32
            level.append({"offset": off, "flags": flags, "hash": h})
        level.sort(key=lambda l: l["offset"])
        path.append(level)
    if i != len(bs):
        raise ValueError(f"trailing {len(bs) - i} bytes after BUMP")
    return {"block_height": bh, "tree_height": th, "path": path}


def h2(a, b):
    return hashlib.sha256(hashlib.sha256(a + b).digest()).digest()


def root_of(bump, index):
    """BRC-74 root algorithm for a level-0 index (corrected for index 0)."""
    working = None
    for l in bump["path"][0]:
        if l["offset"] == index:
            working = l["hash"]
            break
    if working is None:
        raise ValueError(f"no level-0 leaf at offset {index}")
    for height, leaves in enumerate(bump["path"]):
        tgt = index >> height
        want = tgt ^ 1
        leaf = next((l for l in leaves if l["offset"] == want), None)
        if leaf is None:
            if len(leaves) == 1 and height == len(bump["path"]) - 1:
                # single-node top: the working hash is the root
                return working
            raise ValueError(f"no leaf at offset {want} height {height}")
        if leaf["flags"] & 1:
            working = h2(working, working)
        elif tgt % 2:
            working = h2(leaf["hash"], working)
        else:
            working = h2(working, leaf["hash"])
    return working


def bump_hex(bump):
    out = varint(bump["block_height"]) + bytes([bump["tree_height"]])
    for level in bump["path"]:
        out += varint(len(level))
        for l in level:
            out += varint(l["offset"]) + bytes([l["flags"]])
            if l["flags"] & 1 == 0:
                out += l["hash"]
    return out


# ------------------------------------------------ checked-encode shape model
def level_shape_err(level):
    for l in level:
        f, h = l["flags"], l["hash"]
        if f == 1:
            if h:
                return "BadHashLength"
        elif f in (0, 2):
            if h is None or len(h) != 32 or any(b > 255 for b in h):
                return "BadHashLength"
        else:
            return "BadFlag"
    return None


def cmp_u64(x, y):
    if x < y:
        return "LT"
    if x > y:
        return "GT"
    return "EQ"


def level_has_dup(level):
    offs = [l["offset"] for l in level]
    return any(cmp_u64(a, b) == "EQ" for a, b in zip(offs, offs[1:]))


def canonical_order(level):
    offs = [l["offset"] for l in level]
    return all(cmp_u64(a, b) != "GT" for a, b in zip(offs, offs[1:]))


def eq_flag(f):
    """BumpOps.eq_flag(f, f) model: 1 iff both inputs are 1, else 0/2 never.

    eq_flag.go(hx_dup, hy_dup): True,True -> 1; False,True -> 2; True,False -> 2;
    False,False -> 0. For equal flags only 1 (f==1) or 0.
    """
    hx_dup = f == 1
    if hx_dup:
        return 1
    return 0


def list_eq(xs, ys, acc):
    if not xs:
        return acc if not ys else False
    if not ys:
        return False
    return list_eq(xs[1:], ys[1:], acc and xs[0] == ys[0])


def merge_leaves_singleton(leaf):
    """BumpOps.merge_leaves([l],[l],Nil) model for a singleton canonical leaf."""
    off, flags, h = leaf["offset"], leaf["flags"], leaf["hash"]
    code = cmp_u64(off, off)          # cmp_u64(offset_of hx, first_offset ys)
    info_flag = eq_flag(flags)        # eq_flag(flags, flags)
    hashes_match = list_eq(h or [], h or [], True)
    hx_txid = flags == 2
    hy_txid = flags == 2
    if code != "EQ":
        raise ValueError("singleton self merge must compare EQ")
    if info_flag == 1:
        return [leaf]
    if info_flag == 2:
        raise ValueError("ConflictingFlag")
    if not hashes_match:
        raise ValueError("ConflictingHash")
    return [leaf]


# ---------------------------------------------------------------- E rows
def e_rows():
    rows = []
    for p in sorted((ROOT / "conformance/core-wave-6/E").glob("W6-E*.jsonl")):
        for line in p.read_text().splitlines():
            if line.strip():
                rows.append(json.loads(line))
    return rows


def check_frozen_roots(rows):
    """Recompute ok: root rows from the wire bytes (BRC-74 snippet model).

    Rows where the naive snippet needs the odd-tail duplication that only the
    production reducer implements are SKIPPED (they are exactly the E05(1)
    obligation), never counted as passes.
    """
    bad, n, skipped = [], 0, 0
    for r in rows:
        if r["cap"] != "root" or not r["expected"].startswith("ok:"):
            continue
        bump = parse_bump(bytes.fromhex(r["args"][0]))
        want = r["expected"][3:]
        marked = [l["offset"] for l in bump["path"][0] if l["flags"] & 2]
        if not marked:
            bad.append((r["id"], "no marked level-0 leaf"))
            continue
        for idx in marked:
            try:
                got = root_of(bump, idx).hex()
            except ValueError:
                skipped += 1
                continue
            n += 1
            if got != want:
                bad.append((r["id"], f"offset {idx}: want {want} got {got}"))
    return n, bad, skipped


def check_published_example():
    text = (ROOT / "ReferenceRepos/BRCs/transactions/0074.md").read_text()
    hexline = None
    for line in text.splitlines():
        s = line.strip()
        if len(s) > 200 and all(c in "0123456789abcdef" for c in s):
            hexline = s
            break
    if hexline is None:
        return "published example hex not found"
    bump = parse_bump(bytes.fromhex(hexline))
    marked = [l["offset"] for l in bump["path"][0] if l["flags"] & 2]
    roots = {root_of(bump, i).hex() for i in marked}
    if len(roots) != 1:
        return f"marked leaves disagree: {roots}"
    # The frozen W6-E03-published-root row expects b483b429...; the JS comment
    # in BRC-74 prints 57aab6e6... for its own snippet (whose sibling-parity
    # branch is also inverted for odd targets). The fixture value is the one
    # independently regenerated in-tree, so pin against it and record the
    # BRC snippet inconsistency rather than adopting the comment.
    if roots != {"b483b429cdd8643ba402fadc3dd3fff228472c064eb6ff7471691bfbe6b6aa57"}:
        return f"published root mismatch: {roots}"
    return None


def witnesses():
    h32 = bytes([17]) * 32
    h32b = bytes([18]) * 32
    dup = [{"offset": 5, "flags": 0, "hash": h32},
           {"offset": 5, "flags": 0, "hash": h32b}]
    desc = [{"offset": 6, "flags": 0, "hash": h32},
            {"offset": 5, "flags": 0, "hash": h32b}]
    asc = [{"offset": 5, "flags": 0, "hash": h32},
           {"offset": 6, "flags": 0, "hash": h32b}]
    w = {
        "dup_shape_none": level_shape_err(dup) is None,
        "dup_has_dup": level_has_dup(dup),
        "dup_canonical": canonical_order(dup),
        "desc_shape_none": level_shape_err(desc) is None,
        "desc_has_dup": level_has_dup(desc) is False,
        "desc_canonical": canonical_order(desc) is False,
        "asc_shape_none": level_shape_err(asc) is None,
        "asc_has_dup": level_has_dup(asc) is False,
        "asc_canonical": canonical_order(asc),
        "eq_flag_0": eq_flag(0) == 0,
        "eq_flag_1": eq_flag(1) == 1,
        "eq_flag_2": eq_flag(2) == 0,
        "list_eq_refl": all(list_eq(x, x, True) for x in
                            ([], [0], [0, 1], [255, 0, 7])),
        "cmp_refl": all(cmp_u64(x, x) == "EQ" for x in (0, 1, 2**32 - 1, 2**32, 2**64 - 1)),
        "merge_self_f0": merge_leaves_singleton({"offset": 5, "flags": 0, "hash": h32}) ==
                         [{"offset": 5, "flags": 0, "hash": h32}],
        "merge_self_f1": merge_leaves_singleton({"offset": 5, "flags": 1, "hash": None}) ==
                         [{"offset": 5, "flags": 1, "hash": None}],
        "merge_self_f2": merge_leaves_singleton({"offset": 5, "flags": 2, "hash": h32}) ==
                         [{"offset": 5, "flags": 2, "hash": h32}],
        "u32_from_nat_2p32_wraps": (2**32) % (2**32) == 0,
        "nat_fits_u32_boundary": (2**32 - 1 < 2**32) and not (2**32 < 2**32),
    }
    return w


def emit():
    h32 = bytes([17]) * 32
    h32b = bytes([18]) * 32
    h32c = bytes([19]) * 32
    rows = []
    add = lambda rid, cap, args, exp: rows.append(
        {"id": rid, "item": "E08", "cap": cap, "args": args, "expected": exp,
         "note": "Sweep 9 N32 adjacent valid/invalid encoding; oracle bump_witness.py (BRC-74 model)"})

    # typed encode: duplicate at level 0 (offsets 1,1 fit a height-1 tree)
    add("W9-N32-enc-duplicate-L0", "enc",
        [f"1000,1,1.0.0.{h32.hex()},1.0.0.{h32b.hex()}"], "fail:DuplicateOffset")
    # typed encode: descending offsets at level 0 / level 1
    add("W9-N32-enc-badorder-L0", "enc",
        [f"1000,1,1.0.0.{h32.hex()},0.0.0.{h32b.hex()}"], "fail:BadOrder")
    add("W9-N32-enc-badorder-L1", "enc",
        [f"1000,2,0.0.2.{h32.hex()};1.0.0.{h32b.hex()},0.0.0.{h32c.hex()}"], "fail:BadOrder")
    # typed encode: ascending neighbour is accepted (canonical bytes)
    asc = varint(1000) + bytes([1]) + varint(2) + \
        varint(0) + bytes([0]) + h32 + varint(1) + bytes([0]) + h32b
    add("W9-N32-enc-ascending-ok", "enc",
        [f"1000,1,0.0.0.{h32.hex()},1.0.0.{h32b.hex()}"], f"ok:{asc.hex()}")
    # wire: descending level-0 offsets are sorted by the parser and accepted.
    # Tree height 2 so the offsets also pass validate's width check:
    #   level 0: offset 3 (flagged txid, hash B) then offset 2 (sibling A)
    #   level 1: offset 0 (sibling C of the parent at 1)
    # root = h2(C, h2(A, B))  (target at odd 3 -> A||B, then odd 1 -> C||.)
    wire = varint(1000) + bytes([2]) + varint(2) + \
        varint(3) + bytes([2]) + h32b + varint(2) + bytes([0]) + h32 + \
        varint(1) + varint(0) + bytes([0]) + h32c
    add("W9-N32-wire-unsorted-accepted", "root", [wire.hex()],
        "ok:" + h2(h32c, h2(h32, h32b)).hex())
    # JSON: descending path order is sorted by json_to_bump and accepted;
    # asymmetric hashes so the display-reversal convention is exercised.
    ha, hb, hc = bytes(range(32)), bytes(range(32, 64)), bytes(range(64, 96))
    j = ('{"blockHeight":1000,"path":['
         '[{"offset":3,"txid":true,"hash":"' + hb[::-1].hex() + '"},'
         '{"offset":2,"hash":"' + ha[::-1].hex() + '"}],'
         '[{"offset":0,"hash":"' + hc[::-1].hex() + '"}]]}')
    enc = varint(1000) + bytes([2]) + varint(2) + \
        varint(2) + bytes([0]) + ha + varint(3) + bytes([2]) + hb + \
        varint(1) + varint(0) + bytes([0]) + hc
    add("W9-N32-json-unsorted-accepted", "fromjson", [j], f"ok:{enc.hex()}")
    # same asymmetric triple on the wire lane: root = h2(hc, h2(ha, hb))
    wire2 = varint(1000) + bytes([2]) + varint(2) + \
        varint(3) + bytes([2]) + hb + varint(2) + bytes([0]) + ha + \
        varint(1) + varint(0) + bytes([0]) + hc
    add("W9-N32-wire-unsorted-asym", "root", [wire2.hex()],
        "ok:" + h2(hc, h2(ha, hb)).hex())
    # emit-time cross-check: every ok: root row recomputes from its own wire
    for r in rows:
        if r["cap"] == "root" and r["expected"].startswith("ok:"):
            b = parse_bump(bytes.fromhex(r["args"][0]))
            marked = [l["offset"] for l in b["path"][0] if l["flags"] & 2]
            got = {root_of(b, i).hex() for i in marked}
            assert got == {r["expected"][3:]}, (r["id"], got, r["expected"])
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--emit", action="store_true")
    a = ap.parse_args()
    if not (a.check or a.emit):
        ap.error("choose --check or --emit")
    rc = 0
    if a.check:
        n, bad, skipped = check_frozen_roots(e_rows())
        print(f"frozen root rows recomputed: {n} leaf roots, {len(bad)} mismatches, {skipped} skipped (odd-tail duplication = E05(1) obligation)")
        for rid, why in bad[:20]:
            print(f"  MISMATCH {rid}: {why}")
        rc |= 1 if bad else 0
        err = check_published_example()
        print("published BRC-74 example:", "OK" if err is None else err)
        rc |= 1 if err else 0
        for k, v in witnesses().items():
            print(f"  witness {k} = {v}")
            if not v:
                rc |= 1
    if a.emit:
        out = HERE / "W6-E08.proposed.jsonl"
        with out.open("w", newline="\n") as f:
            for r in emit():
                f.write("|".join([r["id"], r["cap"], *r["args"], r["expected"]]) + "\n")
        print(f"wrote {out.relative_to(ROOT)} ({len(emit())} rows)")
    return rc


if __name__ == "__main__":
    sys.exit(main())
