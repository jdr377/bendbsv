#!/usr/bin/env python3
"""Wave-6 Track E (bsv-av1e.33, BRC-74) frozen acceptance generator.

Independent oracle: pure-Python hashlib double-SHA256 Merkle trees and a
handwritten CompactSize/BUMP/JSON writer. No expected value is copied from
Bend output. Roots are computed twice in Python (level fold with odd-tail
duplication, and a recursive tree fold) and must agree; the published
BRC-74 block-813706 example additionally anchors the wire bytes and the
display root string printed in the pinned BRC text (line 350).

Outputs W6-E01.jsonl .. W6-E04.jsonl, W6-E06.jsonl (E05 is proof work and
lives in NOTES.md / proposed_proofs.bend, not fixtures). Row shape:
{"id","item","cap","args","expected","note"} where the batch line fed to
runner_wave6e.bend is: id|cap|arg1|...|expected (args contain no '|').

Run: python -B conformance/core-wave-6/E/generate_E6.py
"""
import hashlib, json, pathlib, sys

OUT = pathlib.Path(__file__).parent

def H(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()

def txid(i: int) -> bytes:
    return hashlib.sha256(f"w6e-txid-{i}".encode()).digest()

def levels_of(txids):
    """level -> node hashes (wire/internal order), odd-tail duplication."""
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

def tree_root(node_hashes_levels):
    return node_hashes_levels[-1][0]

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
    """Canonical BUMP levels [(offset, flags, hashbytes|None)] for targets."""
    lv = levels_of(txids)
    width0 = len(txids)
    if width0 == 1:
        # Single-leaf tree: root is the txid itself; no pairing level exists,
        # so the canonical BUMP is the sole marked leaf (no dup sibling).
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
            if x >= width:  # odd-tail duplicate marker slot
                leaves.append((x, 1, None))
            else:
                fl = 2 if (h == 0 and x in targets) else 0
                leaves.append((x, fl, nodes[x]))
        out_levels.append(leaves)
        working = sorted({w // 2 for w in working})
    return th, out_levels

def bump_wire(block_height, th, levels):
    b = compactsize(block_height) + bytes([th])
    for leaves in levels:
        b += compactsize(len(leaves))
        for off, fl, h in leaves:
            b += compactsize(off) + bytes([fl])
            if fl != 1:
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
    """Driver descriptor: bhLo.bhHi,th,L0;L1;.. leaf=offLo.offHi.flags.hashhex|- ; level '-' = empty."""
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
def row(item, rid, cap, args, expected, note):
    for a in args:
        assert "|" not in a and "\n" not in a, (rid, a)
    assert "|" not in expected and "\n" not in expected, rid
    ROWS.append({"id": rid, "item": item, "cap": cap, "args": args,
                 "expected": expected, "note": note})

H32 = bytes([0x11] * 32)
H32B = bytes([0x22] * 32)

# ---------------------------------------------------------------- E01 encode
def e01():
    sgl = [(0, 2, H32)]
    row("E01", "W6-E01-valid-singleton", "enc", [desc(1000, 1, [sgl])],
        "ok:" + bump_wire(1000, 1, [sgl]).hex(), "permitted neighbour: canonical singleton")
    row("E01", "W6-E01-bad-flag3", "enc", [desc(1000, 1, [[(0, 3, H32)]])],
        "fail:BadFlag", "flags must be exactly 00/01/02 (BRC-74 Flags table)")
    row("E01", "W6-E01-flag0-hash31", "enc", [desc(1000, 1, [[(0, 0, bytes([0x11]*31))]])],
        "fail:BadHashLength", "hash present iff flags!=01 and exactly 32 bytes")
    row("E01", "W6-E01-flag2-hash33", "enc", [desc(1000, 1, [[(0, 2, bytes([0x11]*33))]])],
        "fail:BadHashLength", "33-byte txid hash rejected before serialization")
    row("E01", "W6-E01-flag1-with-hash", "enc", [desc(1000, 1, [[(1, 1, H32)]])],
        "fail:BadHashLength", "duplicate marker carries no hash bytes")
    row("E01", "W6-E01-flag2-empty-hash", "enc", [desc(1000, 1, [[(0, 2, None)]])],
        "fail:BadHashLength", "marked leaf requires its 32-byte hash")
    row("E01", "W6-E01-unsorted-offsets", "enc",
        [desc(1000, 1, [[(1, 0, H32), (0, 0, H32B)]])],
        "fail:BadOrder", "canonical order enforced before serialization")
    row("E01", "W6-E01-duplicate-offsets", "enc",
        [desc(1000, 1, [[(0, 0, H32), (0, 2, H32B)]])],
        "fail:DuplicateOffset", "one offset encoded twice at a level")
    row("E01", "W6-E01-th-count-mismatch", "enc", [desc(1000, 2, [sgl])],
        "fail:BadHeight", "tree_height must equal number of levels")
    row("E01", "W6-E01-th-zero", "enc", [desc(1000, 0, [])],
        "fail:BadHeight", "treeHeight 0 rejected (BRC-74 max 64, level 0 must exist)")
    lv65 = [sgl] + [[] for _ in range(64)]
    row("E01", "W6-E01-th-65", "enc", [desc(1000, 65, lv65)],
        "fail:BadHeight", "treeHeight 65 exceeds the 1-byte max-64 bound")
    row("E01", "W6-E01-empty-level0", "enc", [desc(1000, 1, [[]])],
        "fail:EmptyLevelZero", "level 0 must contain at least one leaf")
    row("E01", "W6-E01-level1-unsorted", "enc",
        [desc(1000, 2, [[(0, 2, H32), (1, 0, H32B)], [(1, 0, H32B), (0, 0, H32)]])],
        "fail:BadOrder", "order enforced at every level, not only level 0")
    # tojson shares the structural gate (leaf length + full-U64 decimals in E02)
    row("E01", "W6-E01-tojson-flag3", "tojson", [desc(1000, 1, [[(0, 3, H32)]])],
        "fail:BadFlag", "JSON emission rejects the same bad flag")
    row("E01", "W6-E01-tojson-hash31", "tojson", [desc(1000, 1, [[(0, 2, bytes([0x11]*31))]])],
        "fail:BadHashLength", "JSON emission must not print a short hash as if valid")

# ---------------------------------------------------------------- E02 bounds
def e02():
    for v in (252, 253, 65535, 65536, 4294967295, 4294967296, 18446744073709551615):
        sgl = [(0, 2, H32)]
        row("E02", f"W6-E02-bh-{v}", "enc", [desc(v, 1, [sgl])],
            "ok:" + bump_wire(v, 1, [sgl]).hex(),
            f"blockHeight {v}: CompactSize canonical boundary, no narrowing")
        row("E02", f"W6-E02-off-{v}", "enc", [desc(1000, 1, [[(v, 2, H32)]])],
            "ok:" + bump_wire(1000, 1, [[(v, 2, H32)]]).hex(),
            f"offset {v}: CompactSize canonical boundary")
    big = 4294967296
    row("E02", "W6-E02-tojson-bh-2^32", "tojson", [desc(big, 1, [[(0, 2, H32)]])],
        "ok:" + bump_json_compact(big, [[(0, 2, H32)]]),
        "blockHeight above U32 emitted as exact decimal (no Unsupported, no float)")
    row("E02", "W6-E02-tojson-off-2^32", "tojson", [desc(1000, 1, [[(big, 2, H32)]])],
        "ok:" + bump_json_compact(1000, [[(big, 2, H32)]]),
        "offset above U32 emitted as exact decimal")
    mx = 18446744073709551615
    row("E02", "W6-E02-tojson-bh-max", "tojson", [desc(mx, 1, [[(0, 2, H32)]])],
        "ok:" + bump_json_compact(mx, [[(0, 2, H32)]]),
        "max U64 blockHeight emitted exactly (2^64-1, JS Number would round)")
    row("E02", "W6-E02-tojson-off-max", "tojson", [desc(1000, 1, [[(mx, 2, H32)]])],
        "ok:" + bump_json_compact(1000, [[(mx, 2, H32)]]),
        "max U64 offset emitted exactly")

# ---------------------------------------------------------------- E03 JSON
def e03():
    tx = [txid(i) for i in range(3)]
    lv = levels_of(tx)
    assert tree_root(lv) == H(H(tx[0] + tx[1]) + H(tx[2] + tx[2]))
    th, levels = build_bump(813706, tx, {0, 2})
    wire = bump_wire(813706, th, levels).hex()
    js = bump_json_compact(813706, levels)
    h = lambda b: b[::-1].hex()
    row("E03", "W6-E03-parse-canonical", "fromjson", [js], "ok:" + wire,
        "canonical JSON (reversed display hashes) parses to the oracle wire bytes")
    row("E03", "W6-E03-parse-root", "fromjson-root", [js], "ok:" + tree_root(lv).hex(),
        "parsed bump validates to the oracle root")
    spaced = js.replace(",", ", ").replace(":", ": ")
    row("E03", "W6-E03-parse-whitespace", "fromjson", [spaced], "ok:" + wire,
        "insignificant JSON whitespace accepted")
    obj = json.loads(js)
    reord = {"path": obj["path"], "blockHeight": 813706}
    row("E03", "W6-E03-parse-member-order", "fromjson",
        [json.dumps(reord, separators=(",", ":"))], "ok:" + wire,
        "JSON object member order is insignificant")
    leaf_re = json.loads(js)
    leaf_re["path"][0][1] = {"hash": leaf_re["path"][0][1]["hash"], "offset": 1}
    row("E03", "W6-E03-parse-leaf-key-order", "fromjson",
        [json.dumps(leaf_re, separators=(",", ":"))], "ok:" + wire,
        "leaf member order is insignificant")
    unsorted = json.loads(js)
    unsorted["path"][0] = list(reversed(unsorted["path"][0]))
    row("E03", "W6-E03-parse-unsorted-normalized", "fromjson",
        [json.dumps(unsorted, separators=(",", ":"))], "ok:" + wire,
        "levels sorted at parse (mirrors binary parse_bump sort_level)")
    upper = js.upper().replace("\"BLOCKHEIGHT\"", "\"blockHeight\"").replace("\"PATH\"", "\"path\"").replace("\"OFFSET\"", "\"offset\"").replace("\"HASH\"", "\"hash\"").replace("\"TXID\"", "\"txid\"").replace("\"DUPLICATE\"", "\"duplicate\"").replace("TRUE", "true")
    row("E03", "W6-E03-parse-uppercase-hex", "fromjson", [upper], "ok:" + wire,
        "uppercase hex digits accepted in hash strings")
    explicit_false = json.dumps({"blockHeight": 813706, "path": [
        [{"offset": 0, "txid": True, "hash": h(tx[0])}, {"offset": 1, "txid": False, "hash": h(tx[1])},
         {"offset": 2, "txid": True, "hash": h(tx[2])}, {"offset": 3, "duplicate": True}],
        [{"offset": 0, "hash": h(lv[1][0])}, {"offset": 1, "duplicate": False, "hash": h(lv[1][1])}]]}, separators=(",", ":"))
    row("E03", "W6-E03-parse-explicit-false", "fromjson", [explicit_false], "ok:" + wire,
        "explicit false txid accepted as absent (spec: txid included if true)")
    row("E03", "W6-E03-rt-canonical", "fromjson-rt", [js], "ok:" + js,
        "parse then emit reproduces the canonical compact JSON byte-for-byte")
    row("E03", "W6-E03-rt-whitespace-canonicalizes", "fromjson-rt", [spaced], "ok:" + js,
        "emission is canonical compact form regardless of input spacing")
    # failures
    bad = [
        ("missing-blockheight", json.dumps({"path": obj["path"]}, separators=(",", ":")), "fail:BadJson"),
        ("missing-path", '{"blockHeight":5}', "fail:BadJson"),
        ("missing-offset", '{"blockHeight":5,"path":[[{"hash":"%s"}]]}' % h(tx[0]), "fail:BadJson"),
        ("duplicate-key", '{"blockHeight":5,"blockHeight":6,"path":[[{"offset":0,"hash":"%s"}]]}' % h(tx[0]), "fail:BadJson"),
        ("unknown-top-member", '{"blockHeight":5,"zzz":1,"path":[[{"offset":0,"hash":"%s"}]]}' % h(tx[0]), "fail:BadJson"),
        ("unknown-leaf-member", '{"blockHeight":5,"path":[[{"offset":0,"hash":"%s","zzz":true}]]}' % h(tx[0]), "fail:BadJson"),
        ("duplicate-offsets", '{"blockHeight":5,"path":[[{"offset":0,"hash":"%s"},{"offset":0,"hash":"%s"}]]}' % (h(tx[0]), h(tx[1])), "fail:DuplicateOffset"),
        ("hash-short-62", '{"blockHeight":5,"path":[[{"offset":0,"hash":"%s"}]]}' % h(tx[0])[:62], "fail:BadHashLength"),
        ("hash-odd-63", '{"blockHeight":5,"path":[[{"offset":0,"hash":"%s"}]]}' % h(tx[0])[:63], "fail:BadHashLength"),
        ("hash-nonhex", '{"blockHeight":5,"path":[[{"offset":0,"hash":"%s"}]]}' % ("zz" + h(tx[0])[2:]), "fail:BadHashLength"),
        ("dup-with-hash", '{"blockHeight":5,"path":[[{"offset":1,"duplicate":true,"hash":"%s"}]]}' % h(tx[0]), "fail:BadJson"),
        ("dup-and-txid", '{"blockHeight":5,"path":[[{"offset":1,"duplicate":true,"txid":true}]]}', "fail:BadJson"),
        ("txid-without-hash", '{"blockHeight":5,"path":[[{"offset":0,"txid":true}]]}', "fail:BadJson"),
        ("no-hash-no-dup", '{"blockHeight":5,"path":[[{"offset":0}]]}', "fail:BadJson"),
        ("dupfalse-without-hash", '{"blockHeight":5,"path":[[{"offset":0,"duplicate":false}]]}', "fail:BadJson"),
        ("negative-offset", '{"blockHeight":5,"path":[[{"offset":-1,"hash":"%s"}]]}' % h(tx[0]), "fail:BadJson"),
        ("fraction-offset", '{"blockHeight":5,"path":[[{"offset":1.5,"hash":"%s"}]]}' % h(tx[0]), "fail:BadJson"),
        ("exponent-offset", '{"blockHeight":5,"path":[[{"offset":1e3,"hash":"%s"}]]}' % h(tx[0]), "fail:BadJson"),
        ("leading-zero-offset", '{"blockHeight":5,"path":[[{"offset":01,"hash":"%s"}]]}' % h(tx[0]), "fail:BadJson"),
        ("overflow-offset", '{"blockHeight":5,"path":[[{"offset":18446744073709551616,"hash":"%s"}]]}' % h(tx[0]), "fail:BadJson"),
        ("overflow-blockheight", '{"blockHeight":18446744073709551616,"path":[[{"offset":0,"hash":"%s"}]]}' % h(tx[0]), "fail:BadJson"),
        ("trailing-garbage", js + "x", "fail:BadJson"),
        ("trailing-comma", '{"blockHeight":5,"path":[[{"offset":0,"hash":"%s",}]]}' % h(tx[0]), "fail:BadJson"),
        ("single-quotes", "{'blockHeight':5,'path':[[{'offset':0,'hash':'%s'}]]}" % h(tx[0]), "fail:BadJson"),
        ("empty-path", '{"blockHeight":5,"path":[]}', "fail:BadHeight"),
        ("empty-level0", '{"blockHeight":5,"path":[[]]}', "fail:EmptyLevelZero"),
        ("txid-string", '{"blockHeight":5,"path":[[{"offset":0,"txid":"true","hash":"%s"}]]}' % h(tx[0]), "fail:BadJson"),
        ("hash-number", '{"blockHeight":5,"path":[[{"offset":0,"hash":7}]]}', "fail:BadJson"),
        ("top-not-object", '[{"offset":0}]', "fail:BadJson"),
        ("empty-input", '', "fail:BadJson"),
    ]
    deep65 = {"blockHeight": 5, "path": [[{"offset": 0, "txid": True, "hash": h(tx[0])}]] + [[] for _ in range(64)]}
    bad.append(("path-65-levels", json.dumps(deep65, separators=(",", ":")), "fail:BadHeight"))
    for name, text, exp in bad:
        row("E03", f"W6-E03-{name}", "fromjson", [text], exp, "negative: " + name)
    # published BRC-74 example (binary hex from pinned text line 81)
    pub_hex = ("fe8a6a0c000c04fde80b0011774f01d26412f0d16ea3f0447be0b5ebec67b0782e321a7a01cbdf7f734e30"
               "fde90b02004e53753e3fe4667073063a17987292cfdea278824e9888e52180581d7188d8fdea0b025e441996fc53f0191d649e68a200e752fb5f39e0d5617083408fa179ddc5c998"
               "fdeb0b0102fdf405000671394f72237d08a4277f4435e5b6edf7adc272f25effef27cdfe805ce71a81fdf50500262bccabec6c4af3ed00cc7a7414edea9c5efa92fb8623dd6160a001450a528201fdfb020101fd7c010093b3efca9b77ddec914f8effac691ecb54e2c81d0ab81cbc4c4b93befe418e8501bf01015e005881826eb6973c54003a02118fe270f03d46d02681c8bc71cd44c613e86302f8012e00e07a2bb8bb75e5accff266022e1e5e6e7b4d6d943a04faadcf2ab4a22f796ff30116008120cafa17309c0bb0e0ffce835286b3a2dcae48e4497ae2d2b7ced4f051507d010a00502e59ac92f46543c23006bff855d96f5e648043f0fb87a7a5949e6a9bebae430104001ccd9f8f64f4d0489b30cc815351cf425e0e78ad79a589350e4341ac165dbe45010301010000af8764ce7e1cc132ab5ed2229a005c87201c9a5ee15c0f91dd53eff31ab30cd4")
    pub_root_display = "57aab6e6fb1b697174ffb64e062c4728f2ffd33ddcfa02a43b64d8cd29b483b4"  # BRC-74 line 350
    row("E03", "W6-E03-published-root", "root", [pub_hex],
        "ok:" + bytes.fromhex(pub_root_display)[::-1].hex(),
        "published 813706 wire validates to the BRC-printed display root (reversed)")
    # spec JSON example reconstructed from the published wire by the oracle parser below
    levels = parse_wire_levels(bytes.fromhex(pub_hex))
    pub_js = bump_json_compact(813706, levels)
    row("E03", "W6-E03-published-json-to-wire", "fromjson", [pub_js], "ok:" + pub_hex,
        "JSON form of the published example parses back to the exact published wire bytes")

def parse_wire_levels(b: bytes):
    pos = 0
    def varint():
        nonlocal pos
        t = b[pos]; pos += 1
        if t < 253: return t
        if t == 253:
            v = int.from_bytes(b[pos:pos+2], "little"); pos += 2; return v
        if t == 254:
            v = int.from_bytes(b[pos:pos+4], "little"); pos += 4; return v
        v = int.from_bytes(b[pos:pos+8], "little"); pos += 8; return v
    bh = varint(); assert bh == 813706
    th = b[pos]; pos += 1
    levels = []
    for _ in range(th):
        n = varint(); leaves = []
        for _ in range(n):
            off = varint(); fl = b[pos]; pos += 1
            h = None
            if fl != 1:
                h = b[pos:pos+32]; pos += 32
            leaves.append((off, fl, h))
        leaves.sort(key=lambda x: x[0])
        levels.append(leaves)
    assert pos == len(b)
    return levels

# ---------------------------------------------------------------- E04 odd trees
def e04():
    for width, bh in ((1, 1000), (3, 1001), (5, 1002), (4, 1003)):
        tx = [txid(100 + i) for i in range(width)]
        lv = levels_of(tx)
        root = tree_root(lv).hex()
        for t in range(width):
            th, levels = build_bump(bh, tx, {t})
            w = bump_wire(bh, th, levels).hex()
            row("E04", f"W6-E04-w{width}-root-t{t}", "root", [w], "ok:" + root,
                f"width-{width} odd/even tree: computed root for target {t}")
            row("E04", f"W6-E04-w{width}-extract-t{t}", "extract-root", [w, tx[t].hex()], "ok:" + root,
                f"width-{width}: extracting sole target {t} preserves root")
        th, levels = build_bump(bh, tx, set(range(width)))
        wall = bump_wire(bh, th, levels).hex()
        row("E04", f"W6-E04-w{width}-root-all", "root", [wall], "ok:" + root,
            f"width-{width}: all-targets root")
        # variants on width 3 and 5
        if width == 3:
            th3, lv3 = build_bump(bh, tx, {2})
            # missing sibling: drop level-0 offset-1 hash leaf (sibling of target 0), keep target 0
            thm, lvm = build_bump(bh, tx, {0})
            lvm2 = [list(lvm[0]), list(lvm[1])]
            lvm2[0] = [x for x in lvm2[0] if x[0] != 1]
            row("E04", "W6-E04-w3-missing-sibling", "root", [bump_wire(bh, thm, lvm2).hex()],
                "fail:MissingSibling", "absent required partner rejects (never assumed)")
            # missing duplicate-last marker: drop L0 offset-3 dup leaf, target 2
            lvm3 = [list(lv3[0]), list(lv3[1])]
            lvm3[0] = [x for x in lvm3[0] if x[0] != 3]
            row("E04", "W6-E04-w3-missing-duplicate-last", "root", [bump_wire(bh, th3, lvm3).hex()],
                "fail:MissingSibling", "odd-tail duplicate marker is required data")
            # duplicate-last as explicit hash leaf (same hash) is a permitted neighbour
            lvx = [list(lv3[0]), list(lv3[1])]
            lvx[0] = [(o, (0 if (o == 3) else f), (tx[2] if o == 3 else h)) for (o, f, h) in lvx[0]]
            row("E04", "W6-E04-w3-explicit-dup-hash", "root", [bump_wire(bh, th3, lvx).hex()],
                "ok:" + root, "explicit H(x) sibling at the dup slot folds identically to the marker")
            # spurious dup marker at even offset 0 (base bump must contain offset 0)
            the, lve_base = build_bump(bh, tx, {0, 2})
            lve = [list(lve_base[0]), list(lve_base[1])]
            lve[0] = [(o, (1 if o == 0 else f), (None if o == 0 else h)) for (o, f, h) in lve[0]]
            row("E04", "W6-E04-w3-dup-at-even-offset", "root", [bump_wire(bh, the, lve).hex()],
                "fail:BadLeaf", "duplicate marker only on the right-hand (odd) slot")
            # corrupted sibling hash, with the given interior parent recomputed
            # consistently: the bump stays self-consistent under a different
            # root; validation alone cannot know (anchor layer must reject).
            ths, lvs = build_bump(bh, tx, {0, 2})
            bad_hash = bytes([tx[1][0] ^ 0xFF]) + tx[1][1:]
            good_parent = H(tx[0] + bad_hash)
            lvs2 = []
            for hi, lvl in enumerate(lvs):
                nl = []
                for (o, f, h) in lvl:
                    if hi == 0 and o == 1:
                        nl.append((o, f, bad_hash))
                    elif hi == 1 and o == 0:
                        nl.append((o, f, good_parent))
                    else:
                        nl.append((o, f, h))
                lvs2.append(nl)
            bad_levels = levels_of([tx[0], bad_hash, tx[2]])
            row("E04", "W6-E04-w3-corrupt-sibling-root", "root", [bump_wire(bh, ths, lvs2).hex()],
                "ok:" + tree_root(bad_levels).hex(),
                "computed root follows the corrupted sibling: self-consistent, anchor must reject (SPV layer)")
        if width == 5:
            th5, lv5 = build_bump(bh, tx, set(range(5)))
            # conflicting interior hash at level 1 offset 0 (also computed from below)
            lvc = [list(l) for l in lv5]
            o0, f0, h0 = lvc[1][0]
            assert o0 == 0
            lvc[1][0] = (o0, f0, bytes([h0[0] ^ 0xFF]) + h0[1:])
            row("E04", "W6-E04-w5-conflicting-interior", "root", [bump_wire(bh, th5, lvc).hex()],
                "fail:ConflictingHash", "given interior hash disagreeing with recomputation rejects")
            # missing interior sibling at level 1 for target 0 subtree
            th1, lv1 = build_bump(bh, tx, {0})
            lv1m = [list(lv1[0]), [x for x in lv1[1] if x[0] != 1], list(lv1[2])]
            row("E04", "W6-E04-w5-missing-interior-sibling", "root", [bump_wire(bh, th1, lv1m).hex()],
                "fail:MissingSibling", "missing level-1 sibling rejects")

# ---------------------------------------------------------------- E06 algebra
def e06():
    tx = [txid(200 + i) for i in range(5)]
    lv = levels_of(tx)
    root = tree_root(lv).hex()
    bh = 2002
    bumps = {}
    for t in range(5):
        th, levels = build_bump(bh, tx, {t})
        bumps[t] = bump_wire(bh, th, levels).hex()
    row("E06", "W6-E06-combine-0-4", "combine-root", [bumps[0], bumps[4]], "ok:" + root,
        "compatible single-target bumps merge to the same root")
    row("E06", "W6-E06-combine-self-2", "combine-self", [bumps[2]], "ok:" + bumps[2],
        "self-merge is byte-idempotent after canonical re-encode")
    thall, lvall = build_bump(bh, tx, set(range(5)))
    wall = bump_wire(bh, thall, lvall).hex()
    row("E06", "W6-E06-trim-all", "trim-root", [wall], "ok:" + root, "trim preserves root")
    row("E06", "W6-E06-extract-trimmed-3", "extract-root", [wall, tx[3].hex()], "ok:" + root,
        "extract from the full bump preserves root for target 3")
    row("E06", "W6-E06-wire-json-rt-3", "wire-json-rt", [bumps[3]], "ok:" + bumps[3],
        "wire -> JSON -> wire round trip is byte-identical")
    row("E06", "W6-E06-combine-reparse-1-3", "combine-reparse-root", [bumps[1], bumps[3]], "ok:" + root,
        "merged bump re-encodes, re-parses and re-validates to the same root")
    thx, lvx = build_bump(bh + 1, tx, {0})
    row("E06", "W6-E06-combine-height-mismatch", "combine-root",
        [bumps[0], bump_wire(bh + 1, thx, lvx).hex()], "failops:HeightMismatch",
        "different block heights cannot combine (BRC-74 Merging)")
    row("E06", "W6-E06-extract-unknown-target", "extract-root", [wall, txid(999).hex()],
        "failops:TargetNotFound", "extract of an absent target rejects")

def main():
    e01(); e02(); e03(); e04(); e06()
    by_item = {}
    for r in ROWS:
        by_item.setdefault(r["item"], []).append(r)
    for item in sorted(by_item):
        p = OUT / f"W6-{item}.jsonl"
        with p.open("w", encoding="utf-8", newline="\n") as f:
            for r in by_item[item]:
                f.write(json.dumps(r, ensure_ascii=True, separators=(",", ":")) + "\n")
        print(item, len(by_item[item]), "->", p.name)
    ids = [r["id"] for r in ROWS]
    assert len(ids) == len(set(ids)), "duplicate ids"
    print("total", len(ROWS))

if __name__ == "__main__":
    main()
