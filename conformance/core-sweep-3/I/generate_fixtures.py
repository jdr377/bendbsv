#!/usr/bin/env python3
"""Wave-3 track I (BRC-74 BUMP) frozen-oracle fixture generator.

Independent Python oracle (hashlib double-SHA256, exact CompactSize wire
order) written from the pinned BRC-74 text and the positional Merkle
semantics it defines, BEFORE any Bend run for this track:

  * tree fold: parent = SHA256d(left || right), odd tail duplicates the
    last node (ReferenceRepos/BRCs/transactions/0074.md lines 41, 263-345;
    the snippet's operand order at lines 338-342 is the documented erratum,
    the claimed common root at lines 350-352 requires positional pairing).
  * wire parse: canonical CompactSize only, treeHeight byte 1..64,
    flags 00/01/02 with 32/0 hash bytes, exact-stream (no trailing),
    empty level 0 rejected, duplicate offsets rejected; levels are
    sorted at parse (local canonicalisation, recorded in W3-I12).
  * validate model: per-level width bounds, odd-only duplicate markers,
    complete-pair requirement for every present node, given-parent
    consistency (ConflictingHash), at least one marked level-0 leaf,
    single slot-0 root.  Error-name precedence mirrors the single-fault
    design of each scenario.
  * combine model (BRC-74 lines 356-388): block-height equality first,
    then both-validate, then root equality, then (level,offset) union
    with txid-mark upgrade and conflict rejection.
  * extract model (bump_ops contract): minimal proof for the requested
    marked targets, siblings of the active set per level, absolute
    offsets preserved.

Two scenarios in W3-I11 deliberately freeze the *stated* bump_ops
contract (extract preserves the sole target of a singleton proof;
empty target sets reject as EmptyTargets) rather than the model's
trace of the current Bend code; if Bend disagrees they stay RED.

Calibration: `--calibrate` replays this oracle against the retained
wire fixtures (conformance/fixtures/wire/fixtures.jsonl bump rows,
whose expectations were generated independently of Bend by
generate_wire_fixtures.py) and the published BRC-74 example.

Usage: python -B generate_fixtures.py [--calibrate]
Writes W3-I01.jsonl .. W3-I12.jsonl next to this file.
"""
import hashlib
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def dsha(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def tree_levels(txids):
    levels = [list(txids)]
    cur = list(txids)
    while len(cur) > 1:
        nxt = []
        for i in range(0, len(cur), 2):
            left = cur[i]
            right = cur[i + 1] if i + 1 < len(cur) else left
            nxt.append(dsha(left + right))
        levels.append(nxt)
        cur = nxt
    return levels


def tree_height(n: int) -> int:
    if n <= 1:
        return 1
    h, p = 0, 1
    while p < n:
        p <<= 1
        h += 1
    return h


# Leaf = (offset:int, flag:int, hash:bytes)  hash==b'' iff flag==1 in wire form
# Bump = (bh:int, th:int, levels:list[list[Leaf]])


def encode(bump) -> bytes:
    bh, th, levels = bump
    out = bytearray(varint(bh))
    out.append(th)
    for lvl in levels:
        out += varint(len(lvl))
        for off, fl, h in lvl:
            out += varint(off)
            out.append(fl)
            out += h
    return bytes(out)


def minimal_proof(txids, targets, bh):
    """Canonical minimal BUMP for `targets` (offsets) of the txid tree."""
    levels = tree_levels(txids)
    th = tree_height(len(txids))
    if len(txids) == 1:
        return (bh, 1, [[(0, 2, txids[0])]])
    out_levels = []
    active = set(targets)
    for h in range(th):
        nodes = {}
        for a in active:
            nodes[a] = (a, 2 if (h == 0 and a in targets) else 0, levels[h][a])
            sib = a ^ 1
            if sib < len(levels[h]):
                nodes[sib] = (sib, 2 if (h == 0 and sib in targets) else 0,
                              levels[h][sib])
            else:
                nodes[sib] = (sib, 1, b"")
        out_levels.append([nodes[k] for k in sorted(nodes)])
        active = {a >> 1 for a in active}
    return (bh, th, out_levels)


def chain_proof(bh, th, target, marked, sib_hashes):
    """Deep/large-offset chain proof: marked leaf at `target`, one sibling
    hash per level (sib_hashes[h] for level h). Root by positional fold."""
    levels = []
    for h in range(th):
        a = target >> h
        sib = a ^ 1
        if h == 0:
            lvl = [(target, 2, marked), (sib, 0, sib_hashes[0])]
        else:
            lvl = [(sib, 0, sib_hashes[h])]
        levels.append(sorted(lvl))
    return (bh, th, levels)


class WireError(Exception):
    def __init__(self, name):
        self.name = name


def _read_varint(data, pos):
    if pos >= len(data):
        raise WireError("Truncated")
    b0 = data[pos]
    if b0 < 0xFD:
        return b0, pos + 1
    if b0 == 0xFD:
        if pos + 3 > len(data):
            raise WireError("Truncated")
        v = struct.unpack_from("<H", data, pos + 1)[0]
        if v < 0xFD:
            raise WireError("BadVarint")
        return v, pos + 3
    if b0 == 0xFE:
        if pos + 5 > len(data):
            raise WireError("Truncated")
        v = struct.unpack_from("<I", data, pos + 1)[0]
        if v <= 0xFFFF:
            raise WireError("BadVarint")
        return v, pos + 5
    if pos + 9 > len(data):
        raise WireError("Truncated")
    v = struct.unpack_from("<Q", data, pos + 1)[0]
    if v <= 0xFFFFFFFF:
        raise WireError("BadVarint")
    return v, pos + 9


def parse_wire(data: bytes):
    """Returns canonical Bump (levels sorted) or raises WireError(name)."""
    bh, pos = _read_varint(data, 0)
    if pos >= len(data):
        raise WireError("Truncated")
    th = data[pos]
    pos += 1
    if th < 1 or th > 64:
        raise WireError("BadHeight")
    levels = []
    for _ in range(th):
        n, pos = _read_varint(data, pos)
        lvl = []
        for _i in range(n):
            off, pos = _read_varint(data, pos)
            if pos >= len(data):
                raise WireError("Truncated")
            fl = data[pos]
            pos += 1
            if fl == 1:
                h = b""
            elif fl in (0, 2):
                if pos + 32 > len(data):
                    raise WireError("Truncated")
                h = data[pos:pos + 32]
                pos += 32
            else:
                raise WireError("BadFlag")
            lvl.append((off, fl, h))
        lvl_sorted = sorted(lvl, key=lambda x: x[0])
        if any(lvl_sorted[i][0] == lvl_sorted[i + 1][0]
               for i in range(len(lvl_sorted) - 1)):
            raise WireError("DuplicateOffset")
        levels.append(lvl_sorted)
    if pos != len(data):
        raise WireError("Trailing")
    if not levels or not levels[0]:
        raise WireError("EmptyLevelZero")
    return (bh, th, levels)


class ValError(Exception):
    def __init__(self, name):
        self.name = name


def validate_model(bump):
    """Returns root bytes or raises ValError(name), Bend-documented
    semantics (see module docstring) for parse-produced bumps."""
    bh, th, levels = bump
    if th < 1 or th > 64 or len(levels) != th:
        raise ValError("BadShape")
    for h, lvl in enumerate(levels):
        width = th - h
        for off, _fl, _h in lvl:
            if off >= (1 << width):
                raise ValError("BadOffset")
    # level-0 ingestion
    def ingest(lvl, level_no):
        nodes = {}
        for off, fl, h in lvl:
            if fl == 1:
                if h != b"" or off % 2 == 0:
                    raise ValError("BadLeaf")
                nodes[off] = ("dup", False, b"")
            elif fl in (0, 2):
                if len(h) != 32:
                    raise ValError("BadLeaf")
                nodes[off] = ("hash", fl == 2, h)
            else:
                raise ValError("BadLeaf")
        return nodes

    cur = ingest(levels[0], 0)
    marked = sorted(o for o, v in cur.items() if v[0] == "hash" and v[1])
    if not marked:
        raise ValError("NoMarkedTxid")
    if th == 1 and len(cur) == 1:
        off = next(iter(cur))
        kind, mk, h = cur[off]
        if off == 0 and kind == "hash" and mk:
            return h
        raise ValError("NoMarkedTxid")
    for h in range(th):
        given = ingest(levels[h + 1], h + 1) if h + 1 < th else {}
        parents = {}
        cand = sorted({o >> 1 for o in cur})
        for k in cand:
            L = cur.get(2 * k)
            R = cur.get(2 * k + 1)
            if L is None and R is None:
                continue
            if L is None or R is None:
                raise ValError("MissingSibling")
            if L[0] == "dup":
                raise ValError("BadLeaf")
            if R[0] == "dup":
                parents[k] = ("hash", False, dsha(L[2] + L[2]))
            else:
                parents[k] = ("hash", False, dsha(L[2] + R[2]))
        # merge given next-level nodes with computed parents
        merged = dict(parents)
        for off, node in given.items():
            if off in merged:
                if node[0] == "hash" and merged[off][2] != node[2]:
                    raise ValError("ConflictingHash")
                if node[0] == "dup":
                    pass  # computed hash wins
                else:
                    merged[off] = node
            else:
                merged[off] = node
        cur = merged
        for m in marked:
            node = cur.get(m >> (h + 1))
            if node is None or node[0] != "hash":
                raise ValError("MissingSibling")
    if len(cur) == 1 and 0 in cur and cur[0][0] == "hash":
        return cur[0][2]
    raise ValError("BadOffset")


def fold_root(bump, target_offset):
    """BRC-74 positional fold for one level-0 offset (spec algorithm)."""
    _bh, th, levels = bump
    lvl0 = {o: (f, h) for o, f, h in levels[0]}
    if target_offset not in lvl0:
        raise ValError("MissingSibling")
    _f, working = lvl0[target_offset]
    if th == 1 and len(levels[0]) == 1 and target_offset == 0 and working:
        return working
    idx = target_offset
    for h in range(th):
        sib_off = idx ^ 1
        lvl = {o: (f, hsh) for o, f, hsh in levels[h]}
        if sib_off not in lvl:
            raise ValError("MissingSibling")
        sf, sh = lvl[sib_off]
        if sf == 1:
            working = dsha(working + working)
        elif sib_off < idx:
            working = dsha(sh + working)
        else:
            working = dsha(working + sh)
        idx >>= 1
    return working


def combine_model(a, b):
    """Returns merged Bump or raises ValError/OpsError name string."""
    if a[0] != b[0] or a[1] != b[1]:
        return ("error", "HeightMismatch")
    try:
        ra = validate_model(a)
        rb = validate_model(b)
    except ValError:
        return ("error", "InvalidPath")
    if ra != rb:
        return ("error", "RootMismatch")
    levels = []
    for la, lb in zip(a[2], b[2]):
        ma = {o: (f, h) for o, f, h in la}
        mb = {o: (f, h) for o, f, h in lb}
        out = {}
        for o in sorted(set(ma) | set(mb)):
            if o in ma and o in mb:
                fa, ha = ma[o]
                fb, hb = mb[o]
                if fa == 1 and fb == 1:
                    out[o] = (o, 1, b"")
                elif fa == 1 or fb == 1:
                    return ("error", "ConflictingFlag")
                elif ha != hb:
                    return ("error", "ConflictingHash")
                else:
                    out[o] = (o, 2 if (fa == 2 or fb == 2) else 0, ha)
            elif o in ma:
                out[o] = (o, ma[o][0], ma[o][1])
            else:
                out[o] = (o, mb[o][0], mb[o][1])
        levels.append([out[o] for o in sorted(out)])
    merged = (a[0], a[1], levels)
    try:
        rm = validate_model(merged)
    except ValError:
        return ("error", "RootMismatch")
    if rm != ra:
        return ("error", "RootMismatch")
    return ("ok", merged)


def extract_model(bump, targets):
    """targets: list of 32-byte hashes. Returns Bump or error name.
    Mirrors the documented extract contract (marked targets only,
    sibling-of-active per level). Empty-target and singleton-sibling
    handling follow the same sibling-collection rule; W3-I11 freezes
    the stated contract for those two corners instead (see generator)."""
    try:
        validate_model(bump)
    except ValError:
        return ("error", "RootMismatch")
    bh, th, levels = bump
    lvl0 = levels[0]
    marked = {h: (o, f, h) for o, f, h in lvl0 if f == 2}
    for t in targets:
        if t not in marked:
            return ("error", "TargetNotFound")
    kept = [marked[t] for t in targets]
    # dedupe kept by offset, keep sorted order
    kept = sorted({o: leaf for o, _f, h in [(l[0], l[1], l[2]) for l in kept]
                   for leaf in [(o, _f, h)]}.values()) if kept else []
    by_off0 = {o: (o, f, h) for o, f, h in lvl0}
    def siblings(active, lvl):
        by = {o: (o, f, h) for o, f, h in lvl}
        out = []
        seen = set()
        for a in active:
            s = a ^ 1
            if s not in by:
                return None
            if s not in seen:
                out.append(by[s])
                seen.add(s)
        return sorted(out)
    active = sorted({o for o, _f, _h in kept})
    sib0 = siblings(active, lvl0)
    if sib0 is None:
        return ("error", "TargetNotFound")
    out0 = sorted({l[0]: l for l in kept + sib0}.values())
    out_levels = [out0]
    for h in range(1, th):
        active = sorted({a >> 1 for a in active})
        sib = siblings(active, levels[h])
        if sib is None:
            return ("error", "TargetNotFound")
        out_levels.append(sib)
    return ("ok", (bh, th, out_levels))


def trim_model(bump):
    targets = [h for _o, f, h in bump[2][0] if f == 2]
    return extract_model(bump, targets)


def json_model(bump):
    bh, _th, levels = bump
    if bh > 0xFFFFFFFF:
        return ("error", "Unsupported")
    path = []
    for lvl in levels:
        row = []
        for off, fl, h in lvl:
            if off > 0xFFFFFFFF:
                return ("error", "Unsupported")
            if fl == 0:
                row.append({"offset": off, "hash": h[::-1].hex()})
            elif fl == 1:
                row.append({"offset": off, "duplicate": True})
            elif fl == 2:
                row.append({"offset": off, "txid": True, "hash": h[::-1].hex()})
            else:
                return ("error", "BadFlag")
        path.append(row)
    return ("ok", json.dumps({"blockHeight": bh, "path": path},
                              separators=(",", ":")))


def tx(i):
    return dsha(b"tx-%d" % i)


TX = [tx(i) for i in range(16)]
OTHER = dsha(b"other-tx")


def calibrate():
    rows = [json.loads(l) for l in
            (ROOT / "conformance/fixtures/wire/fixtures.jsonl").read_text().splitlines()
            if l.strip()]
    ok = bad = 0
    for r in rows:
        cap = r["capability"]
        if cap not in ("bump-validate", "bump-validate-full", "bump-combine",
                       "bump-trim", "bump-extract", "bump-extract-one"):
            continue
        exp = r["expected"]
        args = r.get("args") or [r["input_hex"]]
        def parse(arg):
            try:
                return parse_wire(bytes.fromhex(arg))
            except WireError as e:
                return ("WireError", e.name)
        got = None
        if cap in ("bump-validate", "bump-validate-full"):
            p = parse(args[0])
            if isinstance(p, tuple) and p and p[0] == "WireError":
                got = ("error", "DuplicateOffset" if p[1] == "DuplicateOffset"
                       else "BumpParseError")
            else:
                try:
                    root = validate_model(p)
                    if cap == "bump-validate-full":
                        got = ("hex", (struct.pack("<Q", p[0]) + bytes([p[1]]) + root).hex())
                    else:
                        got = ("hex", root.hex())
                except ValError as e:
                    got = ("error", e.name)
        elif cap == "bump-combine":
            pa, pb = parse(args[0]), parse(args[1])
            if (isinstance(pa, tuple) and pa and pa[0] == "WireError") or \
               (isinstance(pb, tuple) and pb and pb[0] == "WireError"):
                got = ("error", "BumpParseError")
            else:
                st, val = combine_model(pa, pb)
                got = ("hex", encode(val).hex()) if st == "ok" else ("error", val)
        elif cap == "bump-trim":
            p = parse(args[0])
            if isinstance(p, tuple) and p and p[0] == "WireError":
                got = ("error", "BumpParseError")
            else:
                st, val = trim_model(p)
                got = ("hex", encode(val).hex()) if st == "ok" else ("error", val)
        elif cap in ("bump-extract", "bump-extract-one"):
            p = parse(args[0])
            if isinstance(p, tuple) and p and p[0] == "WireError":
                got = ("error", "BumpParseError")
            else:
                targets = [bytes.fromhex(a) for a in args[1:]]
                st, val = extract_model(p, targets)
                got = ("hex", encode(val).hex()) if st == "ok" else ("error", val)
        want = (exp["kind"], exp["value"])
        if got == want:
            ok += 1
        else:
            bad += 1
            print(f"CALIBRATE MISMATCH {r['id']}: model={got} retained={want}")
    # published BRC-74 example (extracted verbatim from the pinned text)
    pub = bytes.fromhex(published_hex())
    pb = parse_wire(pub)
    root = validate_model(pb)
    for t in (3049, 3050):
        assert fold_root(pb, t) == root, "published fold mismatch"
    assert encode(pb) == pub, "published roundtrip mismatch"
    assert root.hex() == "b483b429cdd8643ba402fadc3dd3fff228472c064eb6ff7471691bfbe6b6aa57"
    print(f"published BRC-74 example OK (root wire {root.hex()})")
    print(f"calibrate: {ok} ok, {bad} mismatch")
    return bad


# --------------------------------------------------------------------------
# Scenario construction.  Each entry: (card, scenario, capability, args,
# expected_value, source_note).  Expected values are frozen from the
# oracle above (computed at generation time, before any Bend run).
# --------------------------------------------------------------------------

PIN = "ReferenceRepos/BRCs/transactions/0074.md"
SHA = "27dff591ed606a6d80cc1fd5e83c3fa68190cb79b17d62396c61e992ccf7e97c"


def published_hex():
    text = (ROOT / PIN).read_text(encoding="utf-8")
    marker = "```\nfe"
    start = text.index(marker) + len("```\n")
    return text[start:text.index("\n```", start)].strip()


def src(reqs, lines, note):
    return (f"{'; '.join('BRC-0074-' + r for r in reqs)}; {PIN} lines {lines} "
            f"(sha256 {SHA[:8]}...); {note}")


def hx(b):
    return b.hex()


def mutate_leaf(bump, level, offset, flag=None, hash=None):
    bh, th, levels = bump
    new = []
    for h, lvl in enumerate(levels):
        row = []
        for o, f, hh in lvl:
            if h == level and o == offset:
                row.append((o, f if flag is None else flag,
                            hh if hash is None else hash))
            else:
                row.append((o, f, hh))
        new.append(row)
    return (bh, th, new)


def drop_leaf(bump, level, offset):
    bh, th, levels = bump
    new = [[l for l in lvl if not (h == level and l[0] == offset)]
           for h, lvl in enumerate(levels)]
    return (bh, th, new)


def add_leaf(bump, level, leaf):
    bh, th, levels = bump
    new = [list(lvl) for lvl in levels]
    new[level] = sorted(new[level] + [leaf])
    return (bh, th, new)


def scenarios():
    S = []
    def add(card, scen, cap, args, expected, source):
        S.append((card, scen, cap, args, expected, source))
    T1 = minimal_proof(TX[:1], {0}, 0)
    def t1(bh):
        return minimal_proof(TX[:1], {0}, bh)
    # ---------------- I01 block-height CompactSize transitions ----------------
    c = "W3-I01"
    for i, bh in enumerate([0, 252, 253, 65535, 65536, 4294967295,
                            4294967296, 18446744073709551615]):
        b = t1(bh)
        assert parse_wire(encode(b)) == b
        add(c, f"W3-I01-{i+1:02d}-bh{bh}-parse", "bump-parse", [hx(encode(b))],
            hx(encode(b)),
            src(["R003", "R004"], "45-52,86",
                f"blockHeight={bh} canonical CompactSize transition, parse+re-encode identity"))
    b253nm = b"\xfe\xfd\x00\x00\x00" + encode(t1(253))[3:]
    add(c, "W3-I01-09-bh253-nonminimal-fe", "bump-parse", [hx(b253nm)],
        "Wire:BadVarint",
        src(["R004"], "50,86", "253 encoded via 0xfe form is non-canonical"))
    b252nm = b"\xfd\xfc\x00" + encode(t1(252))[1:]
    add(c, "W3-I01-10-bh252-nonminimal-fd", "bump-parse", [hx(b252nm)],
        "Wire:BadVarint",
        src(["R004"], "50,86", "252 encoded via 0xfd form is non-canonical"))
    add(c, "W3-I01-11-bh-truncated-fd", "bump-parse", ["fd"],
        "Wire:Truncated",
        src(["R004"], "50,86", "0xfd prefix with no following bytes"))
    add(c, "W3-I01-12-bh-truncated-ff", "bump-parse", ["ff010203"],
        "Wire:Truncated",
        src(["R004"], "50,86", "0xff prefix with only 3 of 8 payload bytes"))
    b = t1(4294967296)
    add(c, "W3-I01-13-bh2p32-validate-full", "bump-validate-full", [hx(encode(b))],
        hx(struct.pack("<Q", 4294967296) + bytes([1]) + TX[0]),
        src(["R003", "R004"], "45-52",
            "semantic binding: ValidateOk carries blockHeight 2^32 (LE64) + treeHeight + singleton root"))
    b = t1(253)
    add(c, "W3-I01-14-bh253-validate-full", "bump-validate-full", [hx(encode(b))],
        hx(struct.pack("<Q", 253) + bytes([1]) + TX[0]),
        src(["R003", "R004"], "45-52,86",
            "semantic binding at first 0xfd transition height 253"))

    # ---------------- I02 tree height / levels / exact stream ----------------
    c = "W3-I02"
    b = t1(100)
    raw = bytearray(encode(b)); raw[1] = 0
    add(c, "W3-I02-01-treeheight0", "bump-parse", [hx(bytes(raw))],
        "Wire:BadHeight",
        src(["R005"], "51,62", "treeHeight byte 0 rejected (max 64, min 1), BadHeight before level reads"))
    raw = bytearray(encode(b)); raw[1] = 65
    add(c, "W3-I02-02-treeheight65", "bump-parse", [hx(bytes(raw))],
        "Wire:BadHeight",
        src(["R005"], "51", "treeHeight byte 65 exceeds max 64"))
    sibs = [dsha(b"deep64-%d" % h) for h in range(64)]
    deep64 = chain_proof(777, 64, 0, TX[0], sibs)
    root64 = fold_root(deep64, 0)
    assert validate_model(deep64) == root64
    add(c, "W3-I02-03-treeheight64-validate-full", "bump-validate-full",
        [hx(encode(deep64))],
        hx(struct.pack("<Q", 777) + bytes([64]) + root64),
        src(["R005", "R006"], "51-62",
            "treeHeight=64 boundary accepted; root by 64 positional folds"))
    add(c, "W3-I02-04-treeheight64-truncated-last", "bump-parse",
        [hx(encode(deep64)[:-5])], "Wire:Truncated",
        src(["R006"], "53-62", "deep proof missing tail bytes of final level"))
    t2 = minimal_proof(TX[:2], {0}, 100)
    raw = bytearray(encode(t2)); raw[1] = 2
    add(c, "W3-I02-05-th2-one-level-only", "bump-parse", [hx(bytes(raw))],
        "Wire:Truncated",
        src(["R006"], "54-62", "treeHeight=2 but stream ends after level 0"))
    add(c, "W3-I02-06-th1-extra-level-bytes", "bump-parse",
        [hx(encode(t2) + b"\x00")], "Wire:Trailing",
        src(["R006", "R025"], "54-62",
            "exact-stream: bytes after the single encoded level are trailing"))
    add(c, "W3-I02-07-trailing-after-singleton", "bump-parse",
        [hx(encode(t1(100)) + b"\x00")], "Wire:Trailing",
        src(["R025"], "62", "one trailing zero byte after complete singleton BUMP"))
    t4 = minimal_proof(TX[:4], {0}, 100)
    add(c, "W3-I02-08-trailing-after-t4", "bump-parse",
        [hx(encode(t4) + b"\x99")], "Wire:Trailing",
        src(["R025"], "62", "one trailing byte after complete 4-leaf BUMP"))
    add(c, "W3-I02-09-level0-empty-th1", "bump-parse",
        [hx(varint(100) + b"\x01\x00")], "Wire:EmptyLevelZero",
        src(["R006"], "54-59", "nLeaves=0 at level 0"))
    add(c, "W3-I02-10-level0-empty-th2", "bump-parse",
        [hx(varint(100) + b"\x02\x00\x01\x00\x00" + TX[1])],
        "Wire:EmptyLevelZero",
        src(["R006"], "54-59",
            "empty level 0 with a present level-1 leaf still rejects at parse"))
    t4inc = (100, 2, [t4[2][0], []])
    add(c, "W3-I02-11-incomplete-l1-parse-ok", "bump-parse",
        [hx(encode(t4inc))], hx(encode(t4inc)),
        src(["R006"], "54-62",
            "wire parsing accepts empty non-zero level (semantic incompleteness is I02-12)"))
    add(c, "W3-I02-12-incomplete-l1-validate", "bump-validate",
        [hx(encode(t4inc))], "Validate:MissingSibling",
        src(["R006", "R018"], "54-62,326-345",
            "same bytes semantically incomplete: no level-1 sibling for the marked chain"))
    raw = encode(t2)
    cut = raw[:2] + varint(2) + raw[3:3 + 2 + 32]  # bh,th,n=2, leaf(offset+flag+hash) partial second leaf dropped
    add(c, "W3-I02-13-nleaves2-one-leaf", "bump-parse", [hx(cut)],
        "Wire:Truncated",
        src(["R006"], "56-59", "level declares 2 leaves, stream ends after the first"))
    t5 = minimal_proof(TX[:5], {4}, 100)
    add(c, "W3-I02-14-th3-missing-top-level", "bump-parse",
        [hx(encode((100, 3, t5[2][:2])))], "Wire:Truncated",
        src(["R006"], "54-62", "treeHeight=3 with only levels 0-1 present"))
    # ---------------- I03 offsets ----------------
    c = "W3-I03"
    def chain_sibs(tag, th):
        return [dsha(tag + b"-%d" % h) for h in range(th)]
    ch253 = chain_proof(900, 8, 253, TX[0], chain_sibs(b"off253", 8))
    assert validate_model(ch253) == fold_root(ch253, 253)
    add(c, "W3-I03-01-offset253-th8", "bump-validate", [hx(encode(ch253))],
        hx(fold_root(ch253, 253)),
        src(["R007", "R024"], "64-68",
            "offset 253 (0xfd form) at level 0 of treeHeight 8, right-edge target"))
    ch252 = chain_proof(900, 8, 252, TX[0], chain_sibs(b"off252", 8))
    add(c, "W3-I03-02-offset252-th8", "bump-validate", [hx(encode(ch252))],
        hx(fold_root(ch252, 252)),
        src(["R007", "R024"], "64-68",
            "offset 252 (single byte) left-edge target, sibling on right"))
    ch256 = chain_proof(900, 8, 256, TX[0], chain_sibs(b"off256", 8))
    add(c, "W3-I03-03-offset256-parse-ok", "bump-parse", [hx(encode(ch256))],
        hx(encode(ch256)),
        src(["R024"], "66",
            "wire parse accepts offset 256 regardless of tree width (parse-only stage)"))
    add(c, "W3-I03-04-offset256-validate-badoffset", "bump-validate",
        [hx(encode(ch256))], "Validate:BadOffset",
        src(["R024"], "66",
            "offset 256 needs 9 width bits but treeHeight 8 allows <256 at level 0"))
    big = (100, 1, [[(18446744073709551615, 2, TX[0])]])
    add(c, "W3-I03-05-offsetmax-parse-ok", "bump-parse", [hx(encode(big))],
        hx(encode(big)),
        src(["R007", "R024"], "64-68",
            "offset 2^64-1 in 0xff CompactSize form parses at wire stage"))
    add(c, "W3-I03-06-offsetmax-validate", "bump-validate", [hx(encode(big))],
        "Validate:BadOffset",
        src(["R024"], "66", "offset 2^64-1 outside treeHeight-1 width at validation"))
    raw = bytearray(encode(ch253))
    # locate the level-0 sibling offset 252 encoding (single byte 0xfc right
    # after bh varint(900)=fd8403, th=08, nLeaves=02); make it non-minimal fd fc00
    idx = raw.index(b"\x02")
    # rebuild manually instead for determinism: bh900 th8 n2 leaf(253,2) leaf(252 nonminimal,0)
    nm = (varint(900) + b"\x08" + varint(2) + varint(253) + b"\x02" + TX[0]
          + b"\xfd\xfc\x00" + b"\x00" + chain_sibs(b"off253", 8)[0])
    for h in range(1, 8):
        nm += varint(1) + varint((253 >> h) ^ 1) + b"\x00" + chain_sibs(b"off253", 8)[h]
    add(c, "W3-I03-07-offset-nonminimal", "bump-parse", [hx(nm)],
        "Wire:BadVarint",
        src(["R007", "R024"], "64-68",
            "sibling offset 252 encoded via 0xfd form is non-canonical"))
    t4o = minimal_proof(TX[:4], {0}, 100)
    t4o = (100, 2, [t4o[2][0], [(2, 0, t4o[2][1][0][2])]])
    add(c, "W3-I03-08-l1-offset2-th2", "bump-validate", [hx(encode(t4o))],
        "Validate:BadOffset",
        src(["R024"], "66",
            "level-1 offset 2 outside width 2^(2-1) at validation (parse accepts)"))
    ch32 = chain_proof(900, 33, 4294967296, TX[0], chain_sibs(b"off32", 33))
    assert validate_model(ch32) == fold_root(ch32, 4294967296)
    add(c, "W3-I03-09-offset2p32-th33", "bump-validate-full", [hx(encode(ch32))],
        hx(struct.pack("<Q", 900) + bytes([33]) + fold_root(ch32, 4294967296)),
        src(["R007", "R024"], "64-68",
            "offset 2^32 representable in U64 CompactSize and within treeHeight-33 width"))
    ch63 = chain_proof(900, 64, 9223372036854775807, TX[0], chain_sibs(b"off63", 64))
    assert validate_model(ch63) == fold_root(ch63, 9223372036854775807)
    add(c, "W3-I03-10-offset2p63m1-th64", "bump-validate", [hx(encode(ch63))],
        hx(fold_root(ch63, 9223372036854775807)),
        src(["R007", "R024"], "64-68",
            "offset 2^63-1 at treeHeight 64 boundary (65-bit sibling path folds)"))
    single1 = (100, 1, [[(1, 2, TX[0])]])
    add(c, "W3-I03-11-single-marked-offset1", "bump-validate",
        [hx(encode(single1))], "Validate:NoMarkedTxid",
        src(["R019", "R024"], "66,326-345",
            "singleton marked leaf not at offset 0: no marked txid at slot 0 (local one-leaf rule)"))
    t2 = minimal_proof(TX[:2], {0}, 100)
    add(c, "W3-I03-12-offset0-anchor", "bump-validate", [hx(encode(t2))],
        hx(dsha(TX[0] + TX[1])),
        src(["R007"], "64-68", "offset 0 marked anchor, root=H(tx0||tx1)"))
    t8 = minimal_proof(TX[:8], {0}, 100)
    dup_l2 = (100, 3, [t8[2][0], t8[2][1],
                       t8[2][2] + [t8[2][2][0]]])
    add(c, "W3-I03-13-duplicate-offset-l2", "bump-parse", [hx(encode(dup_l2))],
        "Wire:DuplicateOffset",
        src(["R007", "R024"], "64-68",
            "same level-2 offset encoded twice in one level"))
    # ---------------- I04 flags ----------------
    c = "W3-I04"
    t4 = minimal_proof(TX[:4], {0}, 100)
    add(c, "W3-I04-01-flag00-sibling", "bump-validate", [hx(encode(t4))],
        hx(tree_levels(TX[:4])[-1][0]),
        src(["R008"], "71-77", "flag 00 sibling hash present, not a client txid"))
    t4b = minimal_proof(TX[:4], {1}, 100)
    add(c, "W3-I04-02-flag02-right-target", "bump-validate", [hx(encode(t4b))],
        hx(tree_levels(TX[:4])[-1][0]),
        src(["R010"], "71-77", "flag 02 on the right-hand txid, same positional root"))
    t3 = minimal_proof(TX[:3], {2}, 100)
    add(c, "W3-I04-03-flag01-oddtail", "bump-validate", [hx(encode(t3))],
        hx(tree_levels(TX[:3])[-1][0]),
        src(["R009"], "71-77",
            "flag 01 duplicate marker at odd offset 3, zero hash bytes follow"))
    evendup = (100, 1, [[(0, 1, b""), (1, 0, TX[1])]])
    add(c, "W3-I04-04-flag01-even-parse-ok", "bump-parse", [hx(encode(evendup))],
        hx(encode(evendup)),
        src(["R009", "R011"], "64-77",
            "wire stage accepts flag 01 at even offset 0 with exact zero-byte consumption"))
    add(c, "W3-I04-05-flag01-even-validate", "bump-validate", [hx(encode(evendup))],
        "Validate:BadLeaf",
        src(["R009"], "71-77",
            "duplicate marker only ever denotes the right-hand odd slot; even slot rejects"))
    dup2 = (100, 1, [[(0, 2, TX[0]), (1, 1, b"")]])
    add(c, "W3-I04-06-flag01-right-sibling", "bump-validate", [hx(encode(dup2))],
        hx(dsha(TX[0] + TX[0])),
        src(["R009"], "71-77",
            "flag 01 as right sibling: parent duplicates working hash, 0 bytes consumed"))
    f3 = mutate_leaf(minimal_proof(TX[:2], {0}, 100), 0, 0, flag=3)
    add(c, "W3-I04-07-flag03", "bump-parse", [hx(encode(f3))],
        "Wire:BadFlag",
        src(["R011"], "70-77", "combined bits 03 (duplicate+txid) outside {00,01,02}"))
    f4 = mutate_leaf(minimal_proof(TX[:2], {0}, 100), 0, 0, flag=4)
    add(c, "W3-I04-08-flag04", "bump-parse", [hx(encode(f4))],
        "Wire:BadFlag",
        src(["R011"], "70-77", "unsupported bit 04"))
    f80 = mutate_leaf(minimal_proof(TX[:2], {0}, 100), 0, 1, flag=128)
    add(c, "W3-I04-09-flag80", "bump-parse", [hx(encode(f80))],
        "Wire:BadFlag",
        src(["R011"], "70-77", "unsupported high bit 0x80 on sibling leaf"))
    l1flag2 = mutate_leaf(t4, 1, 1, flag=2)
    add(c, "W3-I04-10-flag02-at-level1", "bump-validate", [hx(encode(l1flag2))],
        hx(tree_levels(TX[:4])[-1][0]),
        src(["R010"], "71-77",
            "flag 02 above level 0: hash still consumed and paired positionally (local policy probe)"))
    nomark = (100, 1, [[(0, 0, TX[0]), (1, 0, TX[1])]])
    add(c, "W3-I04-11-flag00-no-marked", "bump-validate", [hx(encode(nomark))],
        "Validate:NoMarkedTxid",
        src(["R008", "R010"], "71-77",
            "no flag-02 leaf at level 0: semantically no client txid"))
    add(c, "W3-I04-12-flag02-hash-truncated", "bump-parse",
        [hx(encode(t1(100))[:-1])], "Wire:Truncated",
        src(["R007", "R011"], "64-77",
            "flag 02 promises 32 hash bytes; stream ends one byte early"))
    t5 = minimal_proof(TX[:5], {4}, 100)
    add(c, "W3-I04-13-flag01-at-l1", "bump-validate", [hx(encode(t5))],
        hx(tree_levels(TX[:5])[-1][0]),
        src(["R009"], "71-77",
            "flag 01 duplicate markers at level 0 (offset 5) and level 1 (offset 3)"))
    evendup1 = (100, 2, [[(0, 2, TX[0]), (1, 0, TX[1])],
                         [(0, 1, b""), (1, 0, TX[5])]])
    add(c, "W3-I04-14-flag01-even-l1", "bump-validate", [hx(encode(evendup1))],
        "Validate:BadLeaf",
        src(["R009"], "71-77", "flag 01 at even level-1 offset 0 rejects at validation"))
    # ---------------- I05 hash length / order / target identity ----------------
    c = "W3-I05"
    t4 = minimal_proof(TX[:4], {0}, 100)
    r4 = tree_levels(TX[:4])[-1][0]
    add(c, "W3-I05-01-root-wire-order", "bump-validate", [hx(encode(t4))],
        hx(r4),
        src(["R012", "R017"], "79-82,263-276",
            "root returned in internal wire byte order (not display-reversed)"))
    t4c = minimal_proof(TX[:4], {2}, 100)
    add(c, "W3-I05-02-other-target-same-root", "bump-validate", [hx(encode(t4c))],
        hx(r4),
        src(["R017", "R019"], "326-352", "marked tx2 folds positionally to the same wire root"))
    rev = mutate_leaf(minimal_proof(TX[:2], {0}, 100), 0, 1, hash=TX[1][::-1])
    add(c, "W3-I05-03-sibling-reversed", "bump-validate", [hx(encode(rev))],
        hx(dsha(TX[0] + TX[1][::-1])),
        src(["R017"], "263-276",
            "sibling hash bytes reversed on the wire fold to a different root (order is exact)"))
    swap = (100, 1, [[(0, 2, TX[1]), (1, 0, TX[0])]])
    add(c, "W3-I05-04-left-right-swapped", "bump-validate", [hx(encode(swap))],
        hx(dsha(TX[1] + TX[0])),
        src(["R017"], "326-345", "swapping left/right leaves swaps concatenation order"))
    sub = mutate_leaf(minimal_proof(TX[:2], {0}, 100), 0, 0, hash=OTHER)
    add(c, "W3-I05-05-marked-substituted", "bump-validate", [hx(encode(sub))],
        hx(dsha(OTHER + TX[1])),
        src(["R017", "R019"], "326-352",
            "marked leaf substituted: structural fold succeeds to the substituted root (trust binding is a caller/SPV duty, not parse/validate)"))
    add(c, "W3-I05-06-hash-31-bytes", "bump-parse",
        [hx(encode(minimal_proof(TX[:2], {0}, 100))[:-1])], "Wire:Truncated",
        src(["R007"], "64-68", "last hash one byte short of 32"))
    add(c, "W3-I05-07-hash-33-bytes", "bump-parse",
        [hx(encode(minimal_proof(TX[:2], {0}, 100)) + b"\x77")], "Wire:Trailing",
        src(["R007", "R025"], "64-68",
            "33rd byte after a 32-byte hash is trailing data under exact-stream parse"))
    zero1 = (100, 1, [[(0, 2, b"\x00" * 32)]])
    add(c, "W3-I05-08-zero-hash-singleton", "bump-validate", [hx(encode(zero1))],
        hx(b"\x00" * 32),
        src(["R007", "R019"], "64-68,326-352", "all-zero txid is a valid singleton root"))
    rev1 = mutate_leaf(t4, 1, 1, hash=t4[2][1][1][2][::-1])
    add(c, "W3-I05-09-l1-sibling-reversed", "bump-validate", [hx(encode(rev1))],
        hx(dsha(tree_levels(TX[:4])[1][0] + tree_levels(TX[:4])[1][1][::-1])),
        src(["R017"], "263-276", "reversed level-1 sibling folds to a different root"))
    t5 = minimal_proof(TX[:5], {4}, 100)
    r5 = tree_levels(TX[:5])[-1][0]
    add(c, "W3-I05-10-t5-validate-full", "bump-validate-full", [hx(encode(t5))],
        hx(struct.pack("<Q", 100) + bytes([3]) + r5),
        src(["R003", "R017"], "45-52,326-345",
            "full binding (bh LE64 || treeHeight || wire root) for odd-tail 5-leaf proof"))
    zerosib = mutate_leaf(minimal_proof(TX[:2], {0}, 100), 0, 1, hash=b"\x00" * 32)
    add(c, "W3-I05-11-zero-sibling", "bump-validate", [hx(encode(zerosib))],
        hx(dsha(TX[0] + b"\x00" * 32)),
        src(["R007", "R017"], "64-68,326-345", "zero sibling hash folds normally"))
    revmark = mutate_leaf(minimal_proof(TX[:2], {0}, 100), 0, 0, hash=TX[0][::-1])
    add(c, "W3-I05-12-marked-reversed", "bump-validate", [hx(encode(revmark))],
        hx(dsha(TX[0][::-1] + TX[1])),
        src(["R017"], "263-276",
            "marked leaf bytes reversed (display order on wire) fold differently"))
    # ---------------- I06 even/odd width, ordering, duplication ----------------
    c = "W3-I06"
    for n, tgt in [(1, 0), (2, 0), (2, 1), (3, 0), (3, 1), (3, 2), (4, 3)]:
        p = minimal_proof(TX[:n], {tgt}, 100)
        root = tree_levels(TX[:n])[-1][0]
        assert validate_model(p) == root and fold_root(p, tgt) == root
        note = ("odd-tail duplicate at level 0" if (n, tgt) == (3, 2)
                else f"{n}-leaf tree target {tgt}")
        add(c, f"W3-I06-{len([x for x in S if x[0]==c])+1:02d}-n{n}t{tgt}",
            "bump-validate", [hx(encode(p))], hx(root),
            src(["R009", "R017", "R018"], "70-77,263-345", note))
    p5 = minimal_proof(TX[:5], {4}, 100)
    add(c, "W3-I06-08-n5t4-double-dup", "bump-validate", [hx(encode(p5))],
        hx(tree_levels(TX[:5])[-1][0]),
        src(["R009", "R018"], "71-77,326-345",
            "5-leaf odd tail duplicates at levels 0 and 1"))
    p5b = minimal_proof(TX[:5], {3}, 100)
    add(c, "W3-I06-09-n5t3", "bump-validate", [hx(encode(p5b))],
        hx(tree_levels(TX[:5])[-1][0]),
        src(["R017", "R018"], "326-345", "5-leaf tree right-pair target"))
    p8 = minimal_proof(TX[:8], {7}, 100)
    add(c, "W3-I06-10-n8t7", "bump-validate", [hx(encode(p8))],
        hx(tree_levels(TX[:8])[-1][0]),
        src(["R017", "R018"], "326-345", "8-leaf tree rightmost target, all right siblings"))
    swapped_pair = mutate_leaf(minimal_proof(TX[:4], {0}, 100), 1, 1,
                               hash=dsha(TX[3] + TX[2]))
    add(c, "W3-I06-11-l1-pair-swapped", "bump-validate", [hx(encode(swapped_pair))],
        hx(dsha(tree_levels(TX[:4])[1][0] + dsha(TX[3] + TX[2]))),
        src(["R017"], "263-276,338-342",
            "sibling subtree built with swapped operands folds to a different root (spec snippet erratum control)"))
    evendup = (100, 3, [[(0, 2, TX[0]), (1, 0, TX[1])],
                        [(0, 1, b""), (1, 0, TX[5])],
                        [(1, 0, TX[6])]])
    add(c, "W3-I06-12-even-dup-l1-t8shape", "bump-validate", [hx(encode(evendup))],
        "Validate:BadLeaf",
        src(["R009"], "71-77", "duplicate marker at even level-1 offset in a height-3 proof"))
    # ---------------- I07 missing sibling / duplicate / conflict ----------------
    c = "W3-I07"
    miss0 = (100, 2, [[(0, 2, TX[0])], [(0, 0, dsha(TX[0] + TX[1]))]])
    add(c, "W3-I07-01-missing-l0-sibling", "bump-validate", [hx(encode(miss0))],
        "Validate:MissingSibling",
        src(["R018"], "326-345",
            "marked leaf alone at level 0 (treeHeight 2, so not the singleton case); a given level-1 parent cannot substitute for the missing sibling"))
    t8 = minimal_proof(TX[:8], {0}, 100)
    miss_top = (100, 3, [t8[2][0], t8[2][1], []])
    add(c, "W3-I07-02-missing-l2-sibling", "bump-validate", [hx(encode(miss_top))],
        "Validate:MissingSibling",
        src(["R018"], "326-345", "top-level sibling absent although lower pairs complete"))
    extra = add_leaf(minimal_proof(TX[:4], {0}, 100), 0, (2, 0, TX[9]))
    add(c, "W3-I07-03-extra-node-missing-partner", "bump-validate", [hx(encode(extra))],
        "Validate:MissingSibling",
        src(["R018"], "326-345",
            "unmarked extra level-0 node without partner rejects (every present node pairs)"))
    missdup = (100, 2, [[(2, 2, TX[2])], [(0, 0, TX[8])]])
    add(c, "W3-I07-04-missing-dup-partner", "bump-validate", [hx(encode(missdup))],
        "Validate:MissingSibling",
        src(["R009", "R018"], "71-77,326-345",
            "odd-tail marked leaf without its duplicate marker slot"))
    t2 = minimal_proof(TX[:2], {0}, 100)
    dup0 = (100, 1, [[(0, 2, TX[0]), (0, 0, TX[9]), (1, 0, TX[1])]])
    # encode in the given (unsorted, duplicated) order manually
    raw = varint(100) + b"\x01" + varint(3) + varint(0) + b"\x02" + TX[0] \
        + varint(0) + b"\x00" + TX[9] + varint(1) + b"\x00" + TX[1]
    add(c, "W3-I07-05-duplicate-offset-l0", "bump-parse", [hx(raw)],
        "Wire:DuplicateOffset",
        src(["R007", "R024"], "64-68", "offset 0 encoded twice at level 0"))
    dup_l2 = (100, 3, [t8[2][0], t8[2][1], t8[2][2] + [t8[2][2][0]]])
    raw = encode((100, 3, [t8[2][0], t8[2][1], t8[2][2]]))[:-0]  # placeholder replaced below
    # manual bytes with duplicated level-2 leaf appended in same level
    lvl2 = t8[2][2]
    raw = (varint(100) + b"\x03"
           + b"".join(varint(len(l)) + b"".join(varint(o) + bytes([f]) + h for o, f, h in l)
                      for l in t8[2][:2])
           + varint(len(lvl2) + 1)
           + b"".join(varint(o) + bytes([f]) + h for o, f, h in lvl2)
           + varint(lvl2[0][0]) + bytes([lvl2[0][1]]) + lvl2[0][2])
    add(c, "W3-I07-06-duplicate-offset-l2", "bump-parse", [hx(raw)],
        "Wire:DuplicateOffset",
        src(["R007", "R024"], "64-68", "level-2 sibling offset encoded twice"))
    conf1 = mutate_leaf(minimal_proof(TX[:4], {0}, 100), 1, 0, hash=TX[7])
    add(c, "W3-I07-07-conflicting-given-parent-l1", "bump-validate",
        [hx(encode(conf1))], "Validate:ConflictingHash",
        src(["R017", "R018"], "326-345",
            "given level-1 parent hash disagrees with the value computed from level 0"))
    t8b = mutate_leaf(minimal_proof(TX[:8], {0}, 100), 1, 0, hash=TX[7])
    add(c, "W3-I07-08-conflicting-given-parent-l1-t8", "bump-validate",
        [hx(encode(t8b))], "Validate:ConflictingHash",
        src(["R017", "R018"], "326-345",
            "same given-parent conflict inside a height-3 proof"))
    missmid = (100, 2, [[(0, 2, TX[0])], t8[2][1][:1] if False else minimal_proof(TX[:4], {0}, 100)[2][1]])
    add(c, "W3-I07-09-missing-sibling-with-l1-present", "bump-validate",
        [hx(encode(missmid))], "Validate:MissingSibling",
        src(["R018"], "326-345",
            "level-1 sibling present but level-0 sibling absent"))
    stray = add_leaf(minimal_proof(TX[:8], {0}, 100), 1, (2, 0, TX[9]))
    add(c, "W3-I07-10-stray-l1-node", "bump-validate", [hx(encode(stray))],
        "Validate:MissingSibling",
        src(["R018"], "326-345",
            "extra level-1 node at offset 2 without partner offset 3"))
    missl1dup = (100, 3, [[(4, 2, TX[4]), (5, 1, b"")],
                          [(2, 0, dsha(TX[4] + TX[4]))],
                          [(1, 0, TX[6])]])
    add(c, "W3-I07-11-missing-l1-dup", "bump-validate", [hx(encode(missl1dup))],
        "Validate:MissingSibling",
        src(["R009", "R018"], "71-77,326-345",
            "computed level-1 parent has no right dup slot at its level"))
    conf2 = mutate_leaf(t8, 2, 0, hash=TX[7])
    add(c, "W3-I07-12-conflicting-given-parent-l2", "bump-validate",
        [hx(encode(conf2))], "Validate:ConflictingHash",
        src(["R017", "R018"], "326-345",
            "given level-2 parent disagrees with computed fold"))
    p8t5 = minimal_proof(TX[:8], {5}, 100)
    add(c, "W3-I07-13-valid-t8t5-anchor", "bump-validate", [hx(encode(p8t5))],
        hx(tree_levels(TX[:8])[-1][0]),
        src(["R017", "R018"], "326-345", "valid neighbour anchor in an 8-leaf tree"))
    # ---------------- I08 root per marked target (shared proof) ----------------
    c = "W3-I08"
    r4 = tree_levels(TX[:4])[-1][0]
    s02 = minimal_proof(TX[:4], {0, 2}, 100)
    s13 = minimal_proof(TX[:4], {1, 3}, 100)
    sall = minimal_proof(TX[:4], {0, 1, 2, 3}, 100)
    for p in (s02, s13, sall):
        assert validate_model(p) == r4
        for _o, f, _h in p[2][0]:
            pass
    full = lambda p: hx(struct.pack("<Q", p[0]) + bytes([p[1]]) + r4)
    add(c, "W3-I08-01-shared-02-full", "bump-validate-full", [hx(encode(s02))],
        full(s02), src(["R001", "R002"], "13-15,45-62",
                        "shared proof marking tx0 and tx2 binds one root"))
    add(c, "W3-I08-02-shared-13-full", "bump-validate-full", [hx(encode(s13))],
        full(s13), src(["R001", "R002"], "13-15,45-62",
                        "shared proof marking tx1 and tx3 binds the same root"))
    add(c, "W3-I08-03-shared-all-full", "bump-validate-full", [hx(encode(sall))],
        full(sall), src(["R001", "R017"], "13-15,326-352",
                        "all four leaves marked bind the same root"))
    add(c, "W3-I08-04-shared-02-root", "bump-validate", [hx(encode(s02))],
        hx(r4), src(["R017", "R019"], "326-352",
                     "compound reduction of the shared proof yields the tree root"))
    st, ex0 = extract_model(sall, [TX[0]])
    assert st == "ok"
    add(c, "W3-I08-05-extract-tx0-from-shared", "bump-extract-one",
        [hx(encode(sall)), hx(TX[0])], hx(encode(ex0)),
        src(["R002"], "13-15",
            "extracting tx0 from the shared proof yields its minimal single-target proof"))
    st, ex3 = extract_model(sall, [TX[3]])
    assert st == "ok"
    add(c, "W3-I08-06-extract-tx3-from-shared", "bump-extract-one",
        [hx(encode(sall)), hx(TX[3])], hx(encode(ex3)),
        src(["R002"], "13-15",
            "extracting tx3 from the shared proof yields its minimal single-target proof"))
    add(c, "W3-I08-07-validate-extracted-tx0", "bump-validate", [hx(encode(ex0))],
        hx(r4), src(["R017", "R019"], "326-352",
                     "extracted tx0 proof folds to the shared root"))
    add(c, "W3-I08-08-validate-extracted-tx3", "bump-validate", [hx(encode(ex3))],
        hx(r4), src(["R017", "R019"], "326-352",
                     "extracted tx3 proof folds to the shared root"))
    st, tr = trim_model(s02)
    assert st == "ok" and encode(tr) == encode(s02)
    add(c, "W3-I08-09-trim-shared-02", "bump-trim", [hx(encode(s02))],
        hx(encode(s02)), src(["R002"], "13-15",
                              "trim of an already-minimal shared proof is identity"))
    sub2 = mutate_leaf(s02, 0, 2, hash=OTHER)
    # recompute consistent level-1 parent for the substituted leaf so the
    # proof stays structurally valid with a different root
    sub2 = mutate_leaf(sub2, 1, 1, hash=dsha(OTHER + TX[3]))
    rsub = fold_root(sub2, 0)
    assert fold_root(sub2, 2) == rsub and validate_model(sub2) == rsub
    add(c, "W3-I08-10-shared-substituted-tx2", "bump-validate", [hx(encode(sub2))],
        hx(rsub), src(["R017", "R019"], "326-352",
                        "substituting one marked leaf moves the shared root for every marked chain"))
    st, ex1 = extract_model(s13, [TX[1]])
    assert st == "ok"
    add(c, "W3-I08-11-extract-tx1-from-13", "bump-extract-one",
        [hx(encode(s13)), hx(TX[1])], hx(encode(ex1)),
        src(["R002"], "13-15", "extract tx1 from the odd-marked shared proof"))
    add(c, "W3-I08-12-validate-extracted-tx1", "bump-validate", [hx(encode(ex1))],
        hx(r4), src(["R017", "R019"], "326-352",
                     "extracted tx1 proof folds to the shared root"))
    # ---------------- I09 merge compatible ----------------
    c = "W3-I09"
    pa = minimal_proof(TX[:4], {0}, 500)
    pb = minimal_proof(TX[:4], {2}, 500)
    pc = minimal_proof(TX[:4], {1}, 500)
    pd = minimal_proof(TX[:4], {3}, 500)
    def merged_bytes(x, y):
        st, v = combine_model(x, y)
        assert st == "ok", v
        return v
    m02 = merged_bytes(pa, pb)
    add(c, "W3-I09-01-combine-a-b", "bump-combine", [hx(encode(pa)), hx(encode(pb))],
        hx(encode(m02)), src(["R020", "R021", "R022"], "356-388",
                             "merge target0 + target2 proofs (same bh/root)"))
    add(c, "W3-I09-02-combine-b-a", "bump-combine", [hx(encode(pb)), hx(encode(pa))],
        hx(encode(m02)), src(["R020", "R022"], "356-388",
                             "merge order reversed yields identical merged bytes"))
    m01 = merged_bytes(pa, pc)
    add(c, "W3-I09-03-combine-mark-upgrade", "bump-combine",
        [hx(encode(pa)), hx(encode(pc))], hx(encode(m01)),
        src(["R022", "R023"], "356-388,380-383",
            "sibling leaf present unmarked in one input upgrades to marked, never downgraded"))
    add(c, "W3-I09-04-combine-mark-upgrade-rev", "bump-combine",
        [hx(encode(pc)), hx(encode(pa))], hx(encode(m01)),
        src(["R022", "R023"], "356-388",
            "mark upgrade in reversed merge order yields identical bytes"))
    add(c, "W3-I09-05-combine-idempotent", "bump-combine",
        [hx(encode(pa)), hx(encode(pa))], hx(encode(pa)),
        src(["R022"], "356-388", "merging a proof with itself is identity"))
    m023 = merged_bytes(m02, pd)
    add(c, "W3-I09-06-combine-merged-with-d", "bump-combine",
        [hx(encode(m02)), hx(encode(pd))], hx(encode(m023)),
        src(["R021", "R022"], "356-388",
            "merged {0,2} proof merges again with target3 proof"))
    p5a = minimal_proof(TX[:5], {0}, 500)
    p5b = minimal_proof(TX[:5], {4}, 500)
    m5 = merged_bytes(p5a, p5b)
    add(c, "W3-I09-07-combine-t5-dups", "bump-combine",
        [hx(encode(p5a)), hx(encode(p5b))], hx(encode(m5)),
        src(["R020", "R022"], "356-388",
            "merging odd-tail 5-leaf proofs preserves duplicate markers"))
    add(c, "W3-I09-08-combine-t5-dups-rev", "bump-combine",
        [hx(encode(p5b)), hx(encode(p5a))], hx(encode(m5)),
        src(["R020", "R022"], "356-388", "reversed merge of the odd-tail proofs"))
    add(c, "W3-I09-09-validate-merged-02", "bump-validate", [hx(encode(m02))],
        hx(tree_levels(TX[:4])[-1][0]),
        src(["R021"], "356-388", "merged {0,2} proof validates to the common root"))
    add(c, "W3-I09-10-validate-merged-01", "bump-validate", [hx(encode(m01))],
        hx(tree_levels(TX[:4])[-1][0]),
        src(["R021", "R023"], "356-388",
            "merged {0,1} proof (mark-upgraded) validates to the common root"))
    pb_red = add_leaf(add_leaf(pb, 0, (0, 0, TX[0])), 0, (1, 0, TX[1]))
    assert validate_model(pb_red) == tree_levels(TX[:4])[-1][0]
    add(c, "W3-I09-11-combine-with-redundant", "bump-combine",
        [hx(encode(pa)), hx(encode(pb_red))], hx(encode(m02)),
        src(["R022"], "356-388",
            "redundant consistent level-1 leaf in one input is already in the union"))
    p8a = minimal_proof(TX[:8], {0}, 500)
    p8b = minimal_proof(TX[:8], {7}, 500)
    m8 = merged_bytes(p8a, p8b)
    add(c, "W3-I09-12-combine-t8-ends", "bump-combine",
        [hx(encode(p8a)), hx(encode(p8b))], hx(encode(m8)),
        src(["R020", "R022"], "356-388",
            "merge opposite ends of an 8-leaf tree, complete target set {0,7}"))
    # ---------------- I10 reject incompatible ----------------
    c = "W3-I10"
    pa = minimal_proof(TX[:4], {0}, 500)
    pb501 = minimal_proof(TX[:4], {2}, 501)
    add(c, "W3-I10-01-blockheight-mismatch", "bump-combine",
        [hx(encode(pa)), hx(encode(pb501))], "Ops:HeightMismatch",
        src(["R020"], "356-363", "blockHeight differs: paths must not combine"))
    pt2 = minimal_proof(TX[:2], {0}, 500)
    add(c, "W3-I10-02-treeheight-mismatch", "bump-combine",
        [hx(encode(pa)), hx(encode(pt2))], "Ops:HeightMismatch",
        src(["R020", "R021"], "356-363",
            "treeHeight differs (2 vs 1) at equal blockHeight: local height gate"))
    pbalt = mutate_leaf(minimal_proof(TX[:4], {2}, 500), 1, 0, hash=TX[6])
    add(c, "W3-I10-03-root-mismatch-alt-sibling", "bump-combine",
        [hx(encode(pa)), hx(encode(pbalt))], "Ops:RootMismatch",
        src(["R021"], "364-369",
            "same heights, both valid, different roots: cannot combine"))
    pbsub = minimal_proof([TX[0], TX[1], OTHER, TX[3]], {2}, 500)
    add(c, "W3-I10-04-root-mismatch-substituted-tree", "bump-combine",
        [hx(encode(pa)), hx(encode(pbsub))], "Ops:RootMismatch",
        src(["R021"], "364-369",
            "structurally valid proof for a different tree/root at same heights"))
    t3dup = minimal_proof(TX[:3], {2}, 500)
    t3exp = mutate_leaf(t3dup, 0, 3, flag=0, hash=TX[2])
    assert validate_model(t3exp) == validate_model(t3dup)
    add(c, "W3-I10-05-conflicting-flag-dup-vs-explicit", "bump-combine",
        [hx(encode(t3dup)), hx(encode(t3exp))], "Ops:ConflictingFlag",
        src(["R022"], "370-383",
            "same slot (level0,offset3) is duplicate-marker in one valid proof and explicit hash in the other, both same root"))
    add(c, "W3-I10-06-conflicting-flag-reversed", "bump-combine",
        [hx(encode(t3exp)), hx(encode(t3dup))], "Ops:ConflictingFlag",
        src(["R022"], "370-383", "flag conflict in reversed merge order"))
    pmiss = drop_leaf(minimal_proof(TX[:4], {2}, 500), 1, 0)
    add(c, "W3-I10-07-invalid-operand-second", "bump-combine",
        [hx(encode(pa)), hx(encode(pmiss))], "Ops:InvalidPath",
        src(["R021"], "364-369", "second operand does not validate (missing level-1 sibling)"))
    add(c, "W3-I10-08-invalid-operand-first", "bump-combine",
        [hx(encode(pmiss)), hx(encode(pa))], "Ops:InvalidPath",
        src(["R021"], "364-369", "first operand does not validate"))
    add(c, "W3-I10-09-wire-truncated-operand", "bump-combine",
        [hx(encode(pa)), hx(encode(minimal_proof(TX[:4], {2}, 500))[:20])],
        "Wire:Truncated",
        src(["R003", "R021"], "45-62,356-369",
            "operand fails wire parsing before any merge precondition"))
    pbalt501 = mutate_leaf(minimal_proof(TX[:4], {2}, 501), 1, 0, hash=TX[6])
    add(c, "W3-I10-10-height-before-root", "bump-combine",
        [hx(encode(pa)), hx(encode(pbalt501))], "Ops:HeightMismatch",
        src(["R020", "R021"], "358-369",
            "height check precedes root check when both would fail"))
    t3expbad = mutate_leaf(mutate_leaf(t3dup, 0, 3, flag=0, hash=OTHER),
                           1, 1, hash=dsha(TX[2] + OTHER))
    add(c, "W3-I10-11-root-before-flag-conflict", "bump-combine",
        [hx(encode(t3dup)), hx(encode(t3expbad))], "Ops:RootMismatch",
        src(["R021", "R022"], "364-383",
            "explicit-hash variant with different hash changes the root, so root gate fires before merge"))
    pt3 = minimal_proof(TX[:3], {0}, 500)
    add(c, "W3-I10-12-same-th-diff-root", "bump-combine",
        [hx(encode(pt3)), hx(encode(pa))], "Ops:RootMismatch",
        src(["R021"], "364-369",
            "equal blockHeight and treeHeight (3-leaf vs 4-leaf, both th=2) but different roots"))
    # ---------------- I11 extract / trim ----------------
    c = "W3-I11"
    sall8 = minimal_proof(TX[:8], set(range(8)), 600)
    s5 = minimal_proof(TX[:8], {0, 2, 5}, 600)
    def ex(srcb, tgts):
        st, v = extract_model(srcb, tgts)
        assert st == "ok", v
        return v
    add(c, "W3-I11-01-extract-tx0", "bump-extract-one",
        [hx(encode(sall8)), hx(TX[0])], hx(encode(ex(sall8, [TX[0]]))),
        src(["R002"], "13-15", "extract tx0 from all-marked 8-leaf proof"))
    add(c, "W3-I11-02-extract-tx7", "bump-extract-one",
        [hx(encode(sall8)), hx(TX[7])], hx(encode(ex(sall8, [TX[7]]))),
        src(["R002"], "13-15", "extract tx7 (rightmost) from all-marked proof"))
    add(c, "W3-I11-03-extract-tx3", "bump-extract-one",
        [hx(encode(sall8)), hx(TX[3])], hx(encode(ex(sall8, [TX[3]]))),
        src(["R002"], "13-15", "extract right-pair target tx3"))
    add(c, "W3-I11-04-extract-two-ends", "bump-extract-two",
        [hx(encode(sall8)), hx(TX[0]), hx(TX[7])],
        hx(encode(ex(sall8, [TX[0], TX[7]]))),
        src(["R002"], "13-15", "extract {tx0,tx7} pair"))
    add(c, "W3-I11-05-extract-two-siblings", "bump-extract-two",
        [hx(encode(sall8)), hx(TX[2]), hx(TX[3])],
        hx(encode(ex(sall8, [TX[2], TX[3]]))),
        src(["R002"], "13-15", "extract sibling pair {tx2,tx3}, no level-0 siblings needed"))
    add(c, "W3-I11-06-extract-two-reversed", "bump-extract-two",
        [hx(encode(sall8)), hx(TX[7]), hx(TX[0])],
        hx(encode(ex(sall8, [TX[0], TX[7]]))),
        src(["R002"], "13-15", "target list order reversed yields identical extracted proof"))
    add(c, "W3-I11-07-trim-all-marked", "bump-trim", [hx(encode(sall8))],
        hx(encode(sall8)), src(["R002"], "13-15",
                                "trim of all-marked proof keeps every needed leaf (identity)"))
    st5, tr5 = extract_model(s5, [TX[0], TX[2], TX[5]])
    assert st5 == "ok"
    add(c, "W3-I11-08-trim-minimal-shared", "bump-trim", [hx(encode(s5))],
        hx(encode(tr5)), src(["R002"], "13-15",
                             "trim of {0,2,5} proof drops reconstructible level-1 parent leaves, keeps needed siblings"))
    tred = minimal_proof(TX[:4], {0}, 600)
    stt, trt = extract_model(tred, [TX[0]])
    assert stt == "ok"
    add(c, "W3-I11-09-trim-redundant", "bump-trim", [hx(encode(tred))],
        hx(encode(trt)),
        src(["R002"], "13-15",
            "trim drops the reconstructible redundant level-1 parent leaf"))
    add(c, "W3-I11-10-extract-unknown", "bump-extract-one",
        [hx(encode(sall8)), hx(OTHER)], "Ops:TargetNotFound",
        src(["R002"], "13-15", "target txid absent from the proof"))
    add(c, "W3-I11-11-extract-unmarked-sibling", "bump-extract-one",
        [hx(encode(s5)), hx(TX[1])], "Ops:TargetNotFound",
        src(["R002"], "13-15",
            "tx1 present only as unmarked sibling in source: not an extractable marked target"))
    add(c, "W3-I11-12-extract-reversed-target", "bump-extract-one",
        [hx(encode(sall8)), hx(TX[0][::-1])], "Ops:TargetNotFound",
        src(["R002"], "13-15",
            "display-reversed target bytes do not match wire txid identity"))
    add(c, "W3-I11-13-extract-empty-targets", "bump-extract-zero",
        [hx(encode(sall8))], "Ops:EmptyTargets",
        src(["R002"], "13-15",
            "stated bump_ops contract: empty target set rejects as EmptyTargets (intentional probe)"))
    t1p = minimal_proof(TX[:1], {0}, 600)
    add(c, "W3-I11-14-extract-singleton", "bump-extract-one",
        [hx(encode(t1p)), hx(TX[0])], hx(encode(t1p)),
        src(["R002"], "13-15",
            "extracting the sole marked target of a singleton proof preserves it (intentional probe)"))
    sinv = drop_leaf(s5, 0, 1)
    add(c, "W3-I11-15-extract-invalid-source", "bump-extract-one",
        [hx(encode(sinv)), hx(TX[0])], "Ops:RootMismatch",
        src(["R002"], "13-15",
            "source fails validation first; extract maps source-validation failure to RootMismatch (local policy)"))
    # ---------------- I12 round-trip / equivalent forms ----------------
    c = "W3-I12"
    t5 = minimal_proof(TX[:5], {4}, 100)
    add(c, "W3-I12-01-parse-identity-t5dup", "bump-parse", [hx(encode(t5))],
        hx(encode(t5)), src(["R016"], "43-62",
                            "canonical dup-form proof round-trips byte-identically (parse sorts already-sorted levels)"))
    pub_hex = published_hex()
    pub = parse_wire(bytes.fromhex(pub_hex))
    assert encode(pub).hex() == pub_hex
    add(c, "W3-I12-02-parse-identity-published", "bump-parse", [pub_hex], pub_hex,
        src(["R012", "R016"], "79-82,84-156",
            "published BRC-74 example round-trips byte-identically"))
    add(c, "W3-I12-03-published-validate-full", "bump-validate-full", [pub_hex],
        hx(struct.pack("<Q", 813706) + bytes([12]) +
           bytes.fromhex("b483b429cdd8643ba402fadc3dd3fff228472c064eb6ff7471691bfbe6b6aa57")),
        src(["R012", "R017"], "79-82,350-352",
            "published root: wire order b483...aa57 is reversal of claimed display root 57aa...b4"))
    t4 = minimal_proof(TX[:4], set(range(4)), 100)
    shuffled0 = (100, 2, [[t4[2][0][i] for i in (2, 0, 3, 1)], t4[2][1]])
    add(c, "W3-I12-04-shuffled-l0-parse", "bump-parse", [hx(encode(shuffled0))],
        hx(encode(t4)),
        src(["R015", "R016"], "158-162,300-301",
            "out-of-order level-0 leaves: parse canonicalises by sorting (local choice), re-encode is sorted form"))
    t4s = minimal_proof(TX[:4], {0}, 100)
    shuffled0b = (100, 2, [[t4s[2][0][1], t4s[2][0][0]], t4s[2][1]])
    add(c, "W3-I12-05-shuffled-l0-validate", "bump-validate",
        [hx(encode(shuffled0b))], hx(tree_levels(TX[:4])[-1][0]),
        src(["R015", "R017"], "300-301,326-352",
            "shuffled level-0 sibling order validates to the same root after parse sorting"))
    t8 = minimal_proof(TX[:8], {0, 7}, 100)
    shuffled1 = (100, 3, [t8[2][0], list(reversed(t8[2][1])), t8[2][2]])
    add(c, "W3-I12-06-shuffled-l1-parse", "bump-parse", [hx(encode(shuffled1))],
        hx(encode(t8)),
        src(["R015", "R016"], "300-301",
            "reversed level-1 leaves canonicalise to sorted encoding at parse"))
    t3dup = minimal_proof(TX[:3], {2}, 100)
    t3exp = mutate_leaf(t3dup, 0, 3, flag=0, hash=TX[2])
    add(c, "W3-I12-07-dup-form-parse", "bump-parse", [hx(encode(t3dup))],
        hx(encode(t3dup)), src(["R009", "R016"], "71-77",
                                "duplicate-marker witness form is preserved verbatim (no canonicalisation to explicit hash)"))
    add(c, "W3-I12-08-explicit-form-parse", "bump-parse", [hx(encode(t3exp))],
        hx(encode(t3exp)), src(["R016"], "64-68",
                                 "explicit duplicate-hash witness form is preserved verbatim"))
    add(c, "W3-I12-09-dup-form-validate", "bump-validate", [hx(encode(t3dup))],
        hx(tree_levels(TX[:3])[-1][0]), src(["R009", "R017"], "71-77,326-345",
                                             "dup-marker form folds to the tree root"))
    add(c, "W3-I12-10-explicit-form-validate", "bump-validate", [hx(encode(t3exp))],
        hx(tree_levels(TX[:3])[-1][0]), src(["R017"], "326-345",
                                             "explicit form folds to the same root (equivalent witnesses, distinct bytes)"))
    tred = t4s
    add(c, "W3-I12-11-redundant-form-parse", "bump-parse", [hx(encode(tred))],
        hx(encode(tred)), src(["R016"], "43-62",
                               "redundant level-1 parent leaf witness form preserved verbatim at parse"))
    add(c, "W3-I12-12-redundant-form-validate", "bump-validate", [hx(encode(tred))],
        hx(tree_levels(TX[:4])[-1][0]), src(["R017"], "326-345",
                                             "redundant consistent parent leaf does not change the root"))
    st, js = json_model(t3dup)
    assert st == "ok"
    add(c, "W3-I12-13-json-dup-form", "bump-json", [hx(encode(t3dup))], js,
        src(["R013", "R014"], "158-162",
            "JSON emission: duplicate leaf has no hash key, hashes display-reversed"))
    st, js_p = json_model(pub)
    spec_json = json.dumps(json.loads((ROOT / PIN).read_text().split("```json\n")[1].split("```")[0]),
                           separators=(",", ":"))
    assert js_p == spec_json, "json model disagrees with spec JSON example"
    add(c, "W3-I12-14-json-published", "bump-json", [pub_hex], js_p,
        src(["R013", "R014", "R015"], "158-261",
            "JSON emission of the published example matches the spec JSON (compact, reversed display hashes)"))
    bigoff = (100, 1, [[(4294967296, 2, TX[0])]])
    add(c, "W3-I12-15-json-offset-too-big", "bump-json", [hx(encode(bigoff))],
        "Wire:Unsupported",
        src(["R014"], "160-162",
            "JSON emission refuses offsets above U32 range (local U32 emitter limit)"))
    return S


def main():
    if "--calibrate" in sys.argv:
        bad = calibrate()
        if bad:
            sys.exit(1)
    rows = scenarios()
    by_card = {}
    for card, scen, cap, args, expected, source in rows:
        by_card.setdefault(card, []).append((scen, cap, args, expected, source))
    for card in sorted(by_card):
        out = []
        seen = set()
        for i, (scen, cap, args, expected, source) in enumerate(by_card[card], 1):
            rid = f"w3-{card[3:].lower()}-{i:02d}"
            assert rid not in seen
            seen.add(rid)
            out.append({
                "id": rid,
                "card": card,
                "scenario": scen,
                "capability": cap,
                "args": args,
                "expected": {"kind": "value", "value": expected},
                "source": source,
            })
        path = HERE / f"{card}.jsonl"
        path.write_text("\n".join(json.dumps(r) for r in out) + "\n", encoding="utf-8")
        distinct = len({(r["capability"], tuple(r["args"])) for r in out})
        print(f"{card}: {len(out)} scenarios, {distinct} distinct (capability,args)")
    total = sum(len(v) for v in by_card.values())
    print(f"total {total} scenarios across {len(by_card)} cards")


if __name__ == "__main__":
    main()
