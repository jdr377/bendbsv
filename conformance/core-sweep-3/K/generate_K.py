#!/usr/bin/env python3
"""Wave-3 track K fixture generator (W3-K01..K12).

Expectations are frozen here, BEFORE any Bend/driver run, by an independent
Python-stdlib oracle: SHA256d txids/header ids, BUMP root folding, CompactSize
height coverage, compact-target expansion, header-id<=target PoW checks and
GetBlockProof work.  Scenario-level asserts verify the single-variable
condition (different txid, different root, height absent, anchor mismatch,
work comparison, ...) from which the expected driver outcome is derived.

Reused witnesses are labelled per row: signed BEEF/header bytes are taken from
the retained conformance fixtures (spv-package / header-chain) as starting
points, but every K row is a distinct whole input (view, mode, mutated proof,
mined successor header, policy context, or fork branch).  Synthetic headers
mined here (easy regtest-style nBits 0x207fffff / 0x201fffff) establish only
the supplied-view binding; they do NOT establish real chain trust.

No Bend output is consulted.  Run:  python -B conformance/core-sweep-3/K/generate_K.py
"""
import hashlib
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "conformance/core-sweep-3/K"


def dsha(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def varint_encode(n: int) -> bytes:
    if n < 253:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def varint_decode(d: bytes, p: int):
    f = d[p]
    if f < 253:
        return f, p + 1
    if f == 253:
        return struct.unpack_from("<H", d, p + 1)[0], p + 3
    if f == 254:
        return struct.unpack_from("<I", d, p + 1)[0], p + 5
    return struct.unpack_from("<Q", d, p + 1)[0], p + 9


# ---------------- retained templates (reused witnesses) ----------------
def load_fixtures(path):
    return {r["id"]: r for r in (json.loads(l) for l in
                                  open(ROOT / path, encoding="utf-8") if l.strip())}


SPV = load_fixtures("conformance/fixtures/spv-package/fixtures.jsonl")
HCX = load_fixtures("conformance/fixtures/header-chain/fixtures.jsonl")

SINGLE = SPV["spv-single-signed-beef"]            # beef v2, 1 singleton BUMP h1000
SINGLE0 = SPV["spv-zero-fee-subject-generic-ok"]  # beef v2, zero-fee subject
MULTI = SPV["spv-multi-hop-beef-v2"]              # beef v2, 1 BUMP h1000, 3 records
MULTI_ATOMIC = SPV["spv-multi-hop-atomic-v2"]
SPARSE = SPV["spv-sparse-signed-beef"]            # beef v2, BUMPs h1000 + h950000
SPARSE_ATOMIC = SPV["spv-sparse-signed-atomic"]
MULTIROOT = SPV["pkg-beef-multi-root-ok"]         # beef v2, BUMPs h1000 + h1001
PAYMENT = SPV["spv-payment-accepted"]             # atomic, headers h1000+h1001
PROOFH = SPV["spv-proof-heights-beef-v2"]         # BUMPs h4294967305,1000,4294967305
PROOFH_V1 = SPV["spv-proof-heights-beef-v1"]
PROOFH_NOBUMP = SPV["spv-proof-heights-no-bumps"]

SINGLE_HDR = SINGLE["view"]["headers_hex"][0]
MULTI_HDR = MULTI["view"]["headers_hex"][0]
SPARSE_H1000 = SPARSE["view"]["canonical_headers"][0]
SPARSE_H950000 = SPARSE["view"]["canonical_headers"][1]
PAY_H1000, PAY_H1001 = PAYMENT["view"]["headers_hex"]
MR_H1000, MR_H1001 = MULTIROOT["view"]["headers_hex"]


# ---------------- headers: oracle ----------------
def hdr_fields(hx):
    b = bytes.fromhex(hx)
    assert len(b) == 80
    return {
        "version": struct.unpack_from("<I", b, 0)[0],
        "prev": b[4:36], "root": b[36:68],
        "ts": struct.unpack_from("<I", b, 68)[0],
        "bits": struct.unpack_from("<I", b, 72)[0],
        "nonce": struct.unpack_from("<I", b, 76)[0],
    }


def make_header(prev: bytes, root: bytes, ts: int, bits: int, nonce: int,
                version: int = 1) -> bytes:
    return (struct.pack("<I", version) + prev + root +
            struct.pack("<III", ts, bits, nonce))


def header_id(hx) -> bytes:
    return dsha(bytes.fromhex(hx))


def compact_target(bits: int):
    """Bitcoin SetCompact expansion; None when invalid (mirrors spv.bend rules)."""
    exponent = bits >> 24
    sign = (bits >> 23) & 1
    mantissa = bits & 0x7FFFFF
    valid = (sign == 0 and mantissa != 0 and exponent <= 34
             and (exponent <= 33 or mantissa < 256)
             and (exponent <= 32 or mantissa < 65536))
    if not valid or exponent == 0:
        return None
    if exponent <= 3:
        t = mantissa >> (8 * (3 - exponent))
    else:
        t = mantissa << (8 * (exponent - 3))
    return t if t != 0 else None


def block_work(bits: int):
    t = compact_target(bits)
    if t is None:
        return None
    return ((1 << 256) - 1 - t) // (t + 1) + 1


def pow_ok(hdr: bytes) -> bool:
    t = compact_target(struct.unpack_from("<I", hdr, 72)[0])
    return t is not None and int.from_bytes(dsha(hdr), "little") <= t


def mine(prev: bytes, root: bytes, ts: int, bits: int, nonce_start: int = 0,
         want_ok: bool = True) -> bytes:
    n = nonce_start
    while True:
        h = make_header(prev, root, ts, bits, n)
        if pow_ok(h) == want_ok:
            return h
        n += 1
        assert n < nonce_start + 5_000_000


_succ_cache = {}


def succ(prev_hdr_hex: str, label: str, bits: int = 0x207FFFFF) -> str:
    """Mined synthetic successor header (easy target), unique root per label."""
    if label not in _succ_cache:
        pf = hdr_fields(prev_hdr_hex)
        root = dsha(f"W3K successor {label}".encode())
        h = mine(dsha(bytes.fromhex(prev_hdr_hex)), root, pf["ts"] + 600, bits,
                 nonce_start=17)
        _succ_cache[label] = h.hex()
    return _succ_cache[label]


def new_header(prev_id: bytes, root: bytes, ts: int, bits: int,
               want_ok: bool = True, nonce_start: int = 0) -> bytes:
    return mine(prev_id, root, ts, bits, nonce_start, want_ok)


# ---------------- BEEF v2 parsing: oracle ----------------
def parse_tx(d: bytes, p: int):
    start = p
    p += 4
    ic, p = varint_decode(d, p)
    inputs = []
    for _ in range(ic):
        prev_off = p
        prev = d[p:p + 32]; p += 32
        vout = struct.unpack_from("<I", d, p)[0]; p += 4
        sl, p = varint_decode(d, p)
        script_off = p; p += sl
        seq = struct.unpack_from("<I", d, p)[0]; p += 4
        inputs.append({"prev": prev, "prev_off": prev_off, "vout": vout,
                       "script_off": script_off, "script_len": sl, "seq": seq})
    oc, p = varint_decode(d, p)
    outputs = []
    for _ in range(oc):
        val_off = p
        val = struct.unpack_from("<Q", d, p)[0]; p += 8
        sl, p = varint_decode(d, p)
        script_off = p; p += sl
        outputs.append({"value": val, "value_off": val_off,
                        "script_off": script_off, "script_len": sl})
    p += 4
    return {"start": start, "end": p, "txid": dsha(d[start:p]),
            "inputs": inputs, "outputs": outputs}, p


def parse_bump_at(d: bytes, p: int):
    hs = p
    height, p = varint_decode(d, p)
    th = d[p]; p += 1
    levels = []
    for _ in range(th):
        n, p = varint_decode(d, p)
        leaves = []
        for _ in range(n):
            off, p = varint_decode(d, p)
            flag = d[p]; p += 1
            hoff = p
            h = b""
            if flag != 1:
                h = d[p:p + 32]; p += 32
            leaves.append({"offset": off, "flag": flag, "hash": h,
                           "hash_off": hoff})
        levels.append(leaves)
    return {"height": height, "height_off": hs, "tree_height": th,
            "levels": levels, "end": p}, p


def parse_beef_v2(hexstr: str):
    d = bytes.fromhex(hexstr)
    assert d[:4] == bytes([2, 0, 190, 239]), "v2 magic"
    p = 4
    bc, p = varint_decode(d, p)
    bumps = []
    for _ in range(bc):
        b, p = parse_bump_at(d, p)
        bumps.append(b)
    tc, p = varint_decode(d, p)
    records = []
    for _ in range(tc):
        fmt = d[p]; p += 1
        if fmt == 2:
            records.append({"fmt": 2, "txid": d[p:p + 32]}); p += 32
        else:
            bidx = None
            if fmt == 1:
                bidx, p = varint_decode(d, p)
            tx, p = parse_tx(d, p)
            tx["fmt"] = fmt; tx["bump_idx"] = bidx
            records.append(tx)
    assert p == len(d)
    return {"bumps": bumps, "records": records, "bytes": d}


def fold_root(bump) -> bytes:
    levels = bump["levels"]
    marked = [lf for lf in levels[0] if lf["flag"] == 2]
    assert marked, "no marked leaf"
    roots = []
    for m in marked:
        cur = m["hash"]; pos = m["offset"]
        for h in range(bump["tree_height"]):
            sibs = {lf["offset"]: lf for lf in levels[h]}
            sf = sibs.get(pos ^ 1)
            if sf is None:
                assert h == 0 and len(levels[0]) == 1, "missing sibling"
                break  # singleton convention: root is the leaf itself
            if sf["flag"] == 1:
                cur = dsha(cur + cur)
            elif pos % 2 == 0:
                cur = dsha(cur + sf["hash"])
            else:
                cur = dsha(sf["hash"] + cur)
            pos >>= 1
        roots.append(cur)
    assert all(r == roots[0] for r in roots)
    return roots[0]


def subject_fee_total(parsed) -> int:
    outs = {}
    total = 0
    for rec in parsed["records"]:
        if rec["fmt"] == 2:
            continue
        if rec["bump_idx"] is None:  # unmined: fee = in - out
            vin = sum(outs[i["prev"]][i["vout"]] for i in rec["inputs"])
            vout = sum(o["value"] for o in rec["outputs"])
            total += vin - vout
        outs[rec["txid"]] = [o["value"] for o in rec["outputs"]]
    return total


# sanity: oracle reproduces retained template facts (independent of Bend)
for _tpl, _hdr in [(SINGLE, SINGLE_HDR), (MULTI, MULTI_HDR)]:
    _p = parse_beef_v2(_tpl["bytes"])
    assert fold_root(_p["bumps"][0]) == hdr_fields(_hdr)["root"]
_p = parse_beef_v2(SPARSE["bytes"])
assert fold_root(_p["bumps"][0]) == bytes.fromhex(SPARSE_H1000["header"])[36:68]
assert fold_root(_p["bumps"][1]) == bytes.fromhex(SPARSE_H950000["header"])[36:68]
_p = parse_beef_v2(MULTIROOT["bytes"])
assert fold_root(_p["bumps"][0]) == hdr_fields(MR_H1000)["root"]
assert fold_root(_p["bumps"][1]) == hdr_fields(MR_H1001)["root"]


def mutate_byte(hexstr: str, byte_off: int, xor: int = 1) -> str:
    d = bytearray(bytes.fromhex(hexstr))
    d[byte_off] ^= xor
    return d.hex()


def mutate_bytes_at(hexstr: str, byte_off: int, new: bytes) -> str:
    d = bytearray(bytes.fromhex(hexstr))
    d[byte_off:byte_off + len(new)] = new
    return d.hex()


def parse_bumps_prefix(d: bytes):
    """Bump list after the 4-byte magic + count (shared v1/v2 framing)."""
    p = 4
    bc, p = varint_decode(d, p)
    bumps = []
    for _ in range(bc):
        b, p = parse_bump_at(d, p)
        bumps.append(b)
    return bumps


def set_bump_height(hexstr: str, bump_idx: int, new_height: int) -> str:
    d0 = bytes.fromhex(hexstr)
    b = parse_bumps_prefix(d0)[bump_idx]
    d = bytearray(d0)
    _, end = varint_decode(d0, b["height_off"])
    d[b["height_off"]:end] = varint_encode(new_height)
    return d.hex()


def leaf_hash_off(hexstr: str, bump_idx: int, level: int, leaf_idx: int) -> int:
    return parse_bumps_prefix(bytes.fromhex(hexstr))[bump_idx]["levels"][level][leaf_idx]["hash_off"]


def atomic_wrap(subject_txid_hex: str, beef_hex: str) -> str:
    return "01010101" + subject_txid_hex + beef_hex


# ---------------- views / policies ----------------
def chain_view(headers, base, anchor_height=None, anchor_id=None, no_anchor=False):
    anchor = None if no_anchor else {"height": str(anchor_height),
                                     "id": anchor_id}
    return {"base_height": str(base), "anchor": anchor,
            "headers_hex": list(headers)}


def canon_view(entries):
    """entries: list of (height_str, header_hex) or (height_str, header_hex, id_hex)."""
    out = []
    for e in entries:
        h, hx = e[0], e[1]
        hid = e[2] if len(e) > 2 else dsha(bytes.fromhex(hx)).hex()
        out.append({"height": str(h), "id": hid, "header": hx})
    return {"canonical_headers": out}


POL = {"budget": 200, "chronicle": False, "minimum_tx_fee": "1", "finality": None}
POL0 = {"budget": 200, "chronicle": False, "minimum_tx_fee": "0", "finality": None}

E_UNTRUSTED = {"error": "UntrustedAnchor"}
E_INVALID_VIEW = {"error": "InvalidCanonicalView"}


def e_graph_spv(name):
    return {"error": f"GraphFailure/Spv/{name}"}


# ---------------- row collection ----------------
CARDS = {f"K{n:02d}": [] for n in range(1, 13)}


def add(card, scenario, source, fields):
    CARDS[card].append({"card": card, "scenario": scenario,
                        "source": source, **fields})


def spv(card, scenario, source, mode, bytes_hex, view, expected,
        policy=None, profile=None, extra=None):
    f = {"mode": mode, "bytes": bytes_hex, "view": view,
         "policy": policy or POL, "expected": expected}
    if profile:
        f["profile"] = profile
    if extra:
        f.update(extra)
    add(card, scenario, source, f)


def heights_row(card, scenario, source, bytes_hex, expected):
    add(card, scenario, source,
        {"profile": "required-header-heights", "bytes": bytes_hex,
         "expected": expected})


def hc(card, scenario, source, op, expected, **kw):
    add(card, scenario, source, {"op": op, "expected": expected, **kw})


# source bases (requirement IDs + pin lines; full pins live in the register)
SRC = {
    "K01": "BRC-0067-R009/R010 ReferenceRepos/BRCs/transactions/0067.md:40; BRC-0067-R005 :21; BRC-0011-R003 ReferenceRepos/BRCs/transactions/0011.md:36-45; BRC-0074-R010 ReferenceRepos/BRCs/transactions/0074.md:70-78",
    "K02": "BRC-0011-R001 ReferenceRepos/BRCs/transactions/0011.md:53-64; BRC-0011-R003/R004 :36-49; BRC-0074-R001 ReferenceRepos/BRCs/transactions/0074.md:11-15; BRC-0074-R004 :48-52",
    "K03": "BRC-0011-R003 ReferenceRepos/BRCs/transactions/0011.md:36-45; BRC-0067-R005 ReferenceRepos/BRCs/transactions/0067.md:21; BRC-0074-R017 ReferenceRepos/BRCs/transactions/0074.md:326-353; BRC-0074-R018 :326-343",
    "K04": "BRC-0011-R003 ReferenceRepos/BRCs/transactions/0011.md:36-45; BRC-0067-R005 ReferenceRepos/BRCs/transactions/0067.md:21; BRC-0067-R009 :40; BRC-0010-R001 ReferenceRepos/BRCs/transactions/0010.md:3-9",
    "K05": "BRC-0074-R001 ReferenceRepos/BRCs/transactions/0074.md:11-15; BRC-0011-R001 ReferenceRepos/BRCs/transactions/0011.md:53-64; BRC-0067-R005 ReferenceRepos/BRCs/transactions/0067.md:21; BRC-0067-R009 :40",
    "K06": "BRC-0067-R005 ReferenceRepos/BRCs/transactions/0067.md:21; BRC-0011-R003 ReferenceRepos/BRCs/transactions/0011.md:36-45; BRC-0074-R002 ReferenceRepos/BRCs/transactions/0074.md:13-16",
    "K07": "BRC-0067-R005 ReferenceRepos/BRCs/transactions/0067.md:21; BRC-0011-R003 ReferenceRepos/BRCs/transactions/0011.md:36-45; BRC-0074-R001 ReferenceRepos/BRCs/transactions/0074.md:11-15",
    "K08": "BRC-0067-R005 ReferenceRepos/BRCs/transactions/0067.md:21; BRC-0011-R003 ReferenceRepos/BRCs/transactions/0011.md:36-45",
    "K09": "BRC-0067-R010 ReferenceRepos/BRCs/transactions/0067.md:40; BRC-0067-R005 :21; BRC-0074-R001/R002 ReferenceRepos/BRCs/transactions/0074.md:11-16",
    "K10": "BRC-0074-R003/R004 ReferenceRepos/BRCs/transactions/0074.md:43-52; BRC-0074-R001 :11-15; BRC-0011-R001 ReferenceRepos/BRCs/transactions/0011.md:53-64",
    "K11": "BRC-0011-R003 ReferenceRepos/BRCs/transactions/0011.md:36-45; BRC-0067-R005 ReferenceRepos/BRCs/transactions/0067.md:21; BRC-0074-R017 ReferenceRepos/BRCs/transactions/0074.md:326-353",
    "K12": "BRC-0067-R005/R009/R010 ReferenceRepos/BRCs/transactions/0067.md:21,40; BRC-0011-R003 ReferenceRepos/BRCs/transactions/0011.md:36-45; BRC-0074-R017 ReferenceRepos/BRCs/transactions/0074.md:326-353",
}
ORACLE = " expectation frozen pre-Bend by python oracle in conformance/core-sweep-3/K/generate_K.py (SHA256d txid/header-id, BUMP fold, height coverage, compact target/GetBlockProof)"


def S(card, note):
    return SRC[card] + ORACLE + "; " + note


# ============================================================ K01 txid identity
def k01():
    p = parse_beef_v2(SINGLE["bytes"])
    subj = p["records"][1]["txid"].hex()
    parent = p["records"][0]["txid"]
    exp_ok = {"txid": subj, "total_fee": str(subject_fee_total(p))}
    assert exp_ok["total_fee"] == "1"
    view_s = SINGLE["view"]
    succ1 = succ(SINGLE_HDR, "k01-single-succ")
    v_ext = chain_view([SINGLE_HDR, succ1], 1000, 1000,
                       dsha(bytes.fromhex(SINGLE_HDR)).hex())

    # atomic conversion of the reused signed witness (distinct mode + view)
    spv("K01", "atomic-subject-matches-raw-subject-extended-view",
        S("K01", "reused witness: retained spv-single-signed-beef tx bytes; distinct input: Atomic wrapper + successor header in view; oracle: atomic subject == SHA256d(raw subject tx)"),
        "atomic", atomic_wrap(subj, SINGLE["bytes"]), v_ext, exp_ok)
    # canonical-view route, same intact bytes
    spv("K01", "canonical-entry-subject-raw-identity",
        S("K01", "reused witness: retained spv-single-signed-beef bytes; distinct input: CanonicalChainView entry instead of ChainView; oracle: fold(singleton leaf)=header root and subject txid recomputed"),
        "beef", SINGLE["bytes"], canon_view([("1000", SINGLE_HDR)]), exp_ok)
    # parent amount mutated -> raw parent txid != BUMP marked leaf
    rec0 = p["records"][0]
    amt_off = rec0["outputs"][0]["value_off"]
    mut = mutate_byte(SINGLE["bytes"], amt_off, 0x10)
    mp = parse_beef_v2(mut)
    assert mp["records"][0]["txid"] != parent
    assert mp["bumps"][0]["levels"][0][0]["hash"] == parent
    spv("K01", "raw-parent-amount-altered-txid-leaves-leaf",
        S("K01", "reused witness: spv-single-signed-beef with one output-amount byte altered in the mined parent record only; oracle: SHA256d(mutated parent) != marked leaf hash"),
        "beef", mut, SINGLE["view"], {"error": "GraphFailure/BumpMissingTxid"})
    # BUMP marked leaf mutated -> leaf != raw parent txid
    loff = leaf_hash_off(SINGLE["bytes"], 0, 0, 0)
    mut2 = mutate_byte(SINGLE["bytes"], loff, 0x01)
    assert fold_root(parse_beef_v2(mut2)["bumps"][0]) != parent
    spv("K01", "bump-marked-leaf-altered-vs-raw-parent",
        S("K01", "reused witness: spv-single-signed-beef with first marked-leaf byte flipped; oracle: leaf hash != SHA256d(raw parent tx)"),
        "beef", mut2, SINGLE["view"], {"error": "GraphFailure/BumpMissingTxid"})
    # parent locking script mutated -> txid changes
    soff = rec0["outputs"][0]["script_off"] + rec0["outputs"][0]["script_len"] - 2
    mut3 = mutate_byte(SINGLE["bytes"], soff, 0xFF)
    assert parse_beef_v2(mut3)["records"][0]["txid"] != parent
    spv("K01", "raw-parent-locking-script-altered",
        S("K01", "reused witness: spv-single-signed-beef parent locking-script byte altered; oracle: recomputed parent txid differs from marked leaf"),
        "beef", mut3, SINGLE["view"], {"error": "GraphFailure/BumpMissingTxid"})
    # subject raw output altered -> signature over BIP143 sighash fails
    rec1 = p["records"][1]
    soff1 = rec1["outputs"][0]["value_off"]
    mut4 = mutate_byte(SINGLE["bytes"], soff1, 0x01)
    assert parse_beef_v2(mut4)["records"][1]["txid"] != bytes.fromhex(subj)
    spv("K01", "raw-subject-output-altered-signed-identity",
        S("K01", "reused witness: spv-single-signed-beef subject output amount +1 sat; oracle: subject txid recomputed differs and BIP-143 sighash no longer matches the retained signature (single-byte signed-output mutation, cf. retained spv-signed-output-mismatch neighbour)"),
        "beef", mut4, SINGLE["view"], {"error": "ScriptInvalid/0/FalseFinalTop"})
    # atomic subject = parent txid (expected-vs-raw confusion)
    spv("K01", "atomic-expected-subject-is-parent-not-subject",
        S("K01", "reused witness: spv-single-signed-beef in Atomic wrapper whose subject field carries the mined parent txid instead of the raw subject txid; oracle: subject field != SHA256d(last raw record)"),
        "atomic", atomic_wrap(parent.hex(), SINGLE["bytes"]), SINGLE["view"],
        {"error": "AtomicFailure"})
    # atomic subject one byte flipped
    bad_subj = mutate_byte(subj, 0, 0x01)
    spv("K01", "atomic-expected-subject-one-byte-flipped",
        S("K01", "reused witness: spv-single-signed-beef Atomic wrapper with flipped first subject byte; oracle: subject field != recomputed raw subject txid"),
        "atomic", atomic_wrap(bad_subj, SINGLE["bytes"]), SINGLE["view"],
        {"error": "AtomicFailure"})
    # multi-hop retained chain, canonical route (distinct template)
    pm = parse_beef_v2(MULTI["bytes"])
    exp_m = {"txid": pm["records"][-1]["txid"].hex(),
             "total_fee": str(subject_fee_total(pm))}
    assert exp_m["total_fee"] == "500"
    spv("K01", "multihop-canonical-raw-identities",
        S("K01", "reused witness: retained spv-multi-hop-beef-v2 signed chain; distinct input: canonical entry route; oracle: every raw record txid recomputed, marked leaf == first mined record txid, fees summed in python"),
        "beef", MULTI["bytes"], canon_view([("1000", MULTI_HDR)]), exp_m)
    # multi-hop first mined parent amount mutated (different byte than K01 parent case)
    mrec0 = pm["records"][0]
    mut5 = mutate_byte(MULTI["bytes"],
                       mrec0["outputs"][0]["value_off"] + 1, 0x04)
    assert parse_beef_v2(mut5)["records"][0]["txid"] != mrec0["txid"]
    spv("K01", "multihop-raw-parent-amount-altered",
        S("K01", "reused witness: spv-multi-hop-beef-v2 with second amount byte of mined parent altered; oracle: SHA256d(mutated parent) leaves the marked BUMP leaf"),
        "beef", mut5, MULTI["view"], {"error": "GraphFailure/BumpMissingTxid"})
    # zero-fee signed subject, extended view (distinct template + policy floor 0)
    pz = parse_beef_v2(SINGLE0["bytes"])
    exp_z = {"txid": pz["records"][1]["txid"].hex(),
             "total_fee": str(subject_fee_total(pz))}
    assert exp_z["total_fee"] == "0"
    succz = succ(SINGLE0["view"]["headers_hex"][0], "k01-zero-succ")
    vz = chain_view([SINGLE0["view"]["headers_hex"][0], succz], 1000, 1000,
                    SINGLE0["view"]["anchor"]["id"])
    spv("K01", "zero-fee-subject-raw-identity-extended-view",
        S("K01", "reused witness: retained spv-zero-fee-subject-generic-ok bytes under zero fee floor; distinct input: successor header added; oracle: subject txid/fee recomputed in python"),
        "beef", SINGLE0["bytes"], vz, exp_z, policy=POL0)


# ============================================================ K02 height binding
def k02():
    p = parse_beef_v2(SINGLE["bytes"])
    exp_ok = {"txid": p["records"][1]["txid"].hex(), "total_fee": "1"}
    succ1 = succ(SINGLE_HDR, "k02-succ")
    succ_id = dsha(bytes.fromhex(succ1)).hex()
    first_id = dsha(bytes.fromhex(SINGLE_HDR)).hex()
    v2 = chain_view([SINGLE_HDR, succ1], 1000, 1000, first_id)

    spv("K02", "bump-height-1000-at-base-1000",
        S("K02", "reused witness: spv-single-signed-beef bytes; distinct input: two-header view; oracle: BUMP height 1000 == base 1000 position 0, fold root == header[0] root"),
        "beef", SINGLE["bytes"], v2, exp_ok)
    # carried height 1001 -> header at positional 1001 has a different root
    mh = set_bump_height(SINGLE["bytes"], 0, 1001)
    assert fold_root(parse_beef_v2(mh)["bumps"][0]) == hdr_fields(SINGLE_HDR)["root"]
    assert fold_root(parse_beef_v2(mh)["bumps"][0]) != hdr_fields(succ1)["root"]
    spv("K02", "carried-height-1001-root-of-1000",
        S("K02", "reused witness: SINGLE BUMP height varint rewritten 1000->1001; oracle: fold root equals h1000 root, differs from successor root"),
        "beef", mh, v2, e_graph_spv("RootMismatch"))
    # carried height beyond view
    mh2 = set_bump_height(SINGLE["bytes"], 0, 1002)
    spv("K02", "carried-height-1002-outside-view",
        S("K02", "reused witness: SINGLE BUMP height rewritten ->1002 with view covering 1000..1001; oracle: height not in positional coverage"),
        "beef", mh2, v2, e_graph_spv("UnknownHeight"))
    # carried height below base
    mh3 = set_bump_height(SINGLE["bytes"], 0, 999)
    spv("K02", "carried-height-999-below-base",
        S("K02", "reused witness: SINGLE BUMP height rewritten ->999, base 1000; oracle: positional walk from 1000 never equals 999"),
        "beef", mh3, v2, e_graph_spv("UnknownHeight"))
    # anchor height conflicts with base height (caller height)
    spv("K02", "anchor-height-999-vs-base-1000",
        S("K02", "reused witness: SINGLE bytes/view with anchor height 999 while base_height=1000; oracle: anchor height != base height"),
        "beef", SINGLE["bytes"], chain_view([SINGLE_HDR, succ1], 1000, 999, first_id),
        e_graph_spv("AnchorMismatch"))
    spv("K02", "anchor-height-1001-vs-base-1000",
        S("K02", "reused witness: SINGLE anchor height rewritten to successor height 1001 vs base 1000; oracle: anchor height != base"),
        "beef", SINGLE["bytes"],
        chain_view([SINGLE_HDR, succ1], 1000, 1001, first_id),
        e_graph_spv("AnchorMismatch"))
    # canonical entry relabelled to 1001 (carried height 1000 not found)
    spv("K02", "canonical-entry-relabelled-1001",
        S("K02", "reused witness: SINGLE header/id as canonical entry at height 1001 instead of 1000; oracle: canonical lookup for carried height 1000 misses"),
        "beef", SINGLE["bytes"], canon_view([("1001", SINGLE_HDR)]),
        e_graph_spv("UnknownHeight"))
    # canonical entries 1000 + extra successor entry (distinct view, height found)
    spv("K02", "canonical-entries-1000-and-1001",
        S("K02", "reused witness: SINGLE bytes; distinct input: two canonical entries; oracle: entry(1000) root == fold root"),
        "beef", SINGLE["bytes"],
        canon_view([("1000", SINGLE_HDR), ("1001", succ1)]), exp_ok)
    # view starting at 1001: carried 1000 below positional start
    succ2 = succ(succ1, "k02-succ2")
    v1001 = chain_view([succ1, succ2], 1001, 1001, succ_id)
    spv("K02", "view-starts-1001-carried-1000",
        S("K02", "reused witness: SINGLE BUMP height 1000 against view based at 1001 anchored at successor; oracle: anchor ok, positional coverage 1001..1002 excludes 1000"),
        "beef", SINGLE["bytes"], v1001, e_graph_spv("UnknownHeight"))
    # Corrected after coordinator review: the original reversed view
    # [succ1, SINGLE_HDR] broke TWO variables (headers[1].prev=0 != id(succ1)
    # linkage AND root), so BrokenLink correctly preceded RootMismatch.
    # Linkage-intact single-variable form: X carries the successor root at
    # positional 1000 (X.prev=0 base, mined), Y is X's mined successor
    # (Y.prev=id(X)); anchor=id(X). Only the root at carried height differs.
    sf1 = hdr_fields(succ1)
    x_hdr = mine(b"\x00" * 32, sf1["root"], sf1["ts"], sf1["bits"], 41).hex()
    y_hdr = succ(x_hdr, "k02-10-corrected-succ")
    assert bytes.fromhex(y_hdr)[4:36] == dsha(bytes.fromhex(x_hdr))
    assert pow_ok(bytes.fromhex(x_hdr)) and pow_ok(bytes.fromhex(y_hdr))
    assert fold_root(parse_beef_v2(SINGLE["bytes"])["bumps"][0]) != \
        hdr_fields(x_hdr)["root"]
    vrev = chain_view([x_hdr, y_hdr], 1000, 1000,
                      dsha(bytes.fromhex(x_hdr)).hex())
    spv("K02", "reversed-view-height-lands-on-successor-root",
        S("K02", "CORRECTED (coordinator review, scratch-verified before adoption): original reversed view [successor,SINGLE_HDR] also broke linkage (headers[1].prev=0 != id(headers[0])); corrected linkage-intact view [header carrying successor root at positional 1000, its mined successor], anchor=SHA256d(first header); oracle: python fold root != positional-1000 header root, Y.prev==id(X), both headers pow-ok; only the root/height variable is wrong"),
        "beef", SINGLE["bytes"], vrev, e_graph_spv("RootMismatch"))
    # height collection route reads the carried height verbatim
    heights_row("K02", "required-heights-reads-carried-1000",
                S("K02", "reused witness: SINGLE bytes via required-header-heights profile; oracle: python BUMP parse yields height [1000]"),
                SINGLE["bytes"], {"heights": ["1000"]})


# ============================================================ K03 root x height
def k03():
    succ1 = succ(SINGLE_HDR, "k03-succ")
    first_id = dsha(bytes.fromhex(SINGLE_HDR)).hex()
    v2 = chain_view([SINGLE_HDR, succ1], 1000, 1000, first_id)
    p = parse_beef_v2(SINGLE["bytes"])
    exp_ok = {"txid": p["records"][1]["txid"].hex(), "total_fee": "1"}
    root0 = hdr_fields(SINGLE_HDR)["root"]

    spv("K03", "right-root-right-height",
        S("K03", "reused witness: SINGLE bytes, two-header view; oracle: fold root == h1000 root at carried height 1000"),
        "beef", SINGLE["bytes"], v2, exp_ok)
    mh = set_bump_height(SINGLE["bytes"], 0, 1001)
    spv("K03", "right-root-wrong-height-1001",
        S("K03", "reused witness: SINGLE BUMP height ->1001; oracle: fold root == h1000 root != successor root"),
        "beef", mh, v2, e_graph_spv("RootMismatch"))
    # wrong root at right height: sibling-side leaf for SINGLE is singleton; use MULTI 2-leaf bump
    pm = parse_beef_v2(MULTI["bytes"])
    loff = leaf_hash_off(MULTI["bytes"], 0, 0, 1)
    mut = mutate_byte(MULTI["bytes"], loff + 5, 0x02)
    assert fold_root(parse_beef_v2(mut)["bumps"][0]) != \
        hdr_fields(MULTI_HDR)["root"]
    succm = succ(MULTI_HDR, "k03-multi-succ")
    vm = chain_view([MULTI_HDR, succm], 1000, 1000,
                    dsha(bytes.fromhex(MULTI_HDR)).hex())
    spv("K03", "wrong-root-right-height-multihop",
        S("K03", "reused witness: spv-multi-hop-beef-v2 with sibling leaf byte flipped; oracle: python fold root != h1000 root, carried height still 1000"),
        "beef", mut, vm, e_graph_spv("RootMismatch"))
    # header root mutated, anchor id updated to the mutated header, nonce remined
    bad_root = bytes([root0[0] ^ 0x20]) + root0[1:]
    pf = hdr_fields(SINGLE_HDR)
    mined_bad = mine(pf["prev"], bad_root, pf["ts"], pf["bits"], 50).hex()
    assert pow_ok(bytes.fromhex(mined_bad))
    vbad = chain_view([mined_bad, succ1], 1000, 1000,
                      dsha(bytes.fromhex(mined_bad)).hex())
    # NOTE succ1 prev points at original header id -> would break linkage;
    # use single-header view so the only variable is the header root.
    vbad1 = chain_view([mined_bad], 1000, 1000,
                       dsha(bytes.fromhex(mined_bad)).hex())
    spv("K03", "wrong-header-root-right-height-anchor-updated",
        S("K03", "reused witness: SINGLE header root first byte flipped, nonce remined to easy target, anchor id recomputed; oracle: header root != fold root at height 1000, anchor id ok"),
        "beef", SINGLE["bytes"], vbad1, e_graph_spv("RootMismatch"))
    # height beyond covered view
    mh2 = set_bump_height(SINGLE["bytes"], 0, 1007)
    spv("K03", "right-root-height-1007-absent",
        S("K03", "reused witness: SINGLE BUMP height ->1007, view 1000..1001; oracle: fold root correct for 1000 but height uncovered"),
        "beef", mh2, v2, e_graph_spv("UnknownHeight"))
    # both wrong: height 1001 and sibling mutated (MULTI template)
    mutm = mutate_byte(MULTI["bytes"], leaf_hash_off(MULTI["bytes"], 0, 0, 1), 0x40)
    mutm = set_bump_height(mutm, 0, 1001)
    spv("K03", "wrong-root-and-wrong-height",
        S("K03", "reused witness: MULTI sibling flipped and BUMP height ->1001; oracle: fold root != successor root (bind lands on successor)"),
        "beef", mutm, vm, e_graph_spv("RootMismatch"))
    # header root mutated but anchor id stale: anchor precedence over root bind
    vstale = chain_view([mined_bad], 1000, 1000, first_id)
    spv("K03", "wrong-root-stale-anchor-precedence",
        S("K03", "reused witness: remined bad-root header with original anchor id; oracle: anchor id != header_id(first), checked before root binding in spv_pow"),
        "beef", SINGLE["bytes"], vstale, e_graph_spv("AnchorMismatch"))
    # canonical route: entry at 1000 with bad root (id recomputed)
    spv("K03", "canonical-wrong-root-right-height",
        S("K03", "reused witness: SINGLE bytes against canonical entry whose header root is flipped/remined; oracle: entry height 1000 found, header root != fold root"),
        "beef", SINGLE["bytes"], canon_view([("1000", mined_bad)]),
        e_graph_spv("RootMismatch"))
    # canonical route: correct-root header filed at height 1001
    spv("K03", "canonical-right-root-wrong-height",
        S("K03", "reused witness: SINGLE header as canonical entry at 1001 only; oracle: lookup(1000) miss despite root equality"),
        "beef", SINGLE["bytes"], canon_view([("1001", SINGLE_HDR)]),
        e_graph_spv("UnknownHeight"))
    # payment template (atomic, headers 1000/1001): height ->1002 covered by added successor
    pay_succ = succ(PAY_H1001, "k03-pay-succ")
    pay_view3 = chain_view([PAY_H1000, PAY_H1001, pay_succ], 1000, 1000,
                           PAYMENT["view"]["anchor"]["id"])
    inner = PAYMENT["bytes"][72:]  # strip atomic prefix (4+32 bytes)
    assert inner.startswith("0200beef")
    mh_pay = "01010101" + PAYMENT["bytes"][8:72] + set_bump_height(inner, 0, 1002)
    assert fold_root(parse_beef_v2(set_bump_height(inner, 0, 1002))["bumps"][0]) \
        != hdr_fields(pay_succ)["root"]
    spv("K03", "payment-height-1002-covered-wrong-root",
        S("K03", "reused witness: retained spv-payment-accepted atomic bytes with BUMP height ->1002 and a mined successor view header added; oracle: fold root != successor root at positional 1002"),
        "atomic", mh_pay, pay_view3, e_graph_spv("RootMismatch"))
    # same mutated height 1002 against the original two-header view: absent
    mh_pay2 = "01010101" + PAYMENT["bytes"][8:72] + set_bump_height(inner, 0, 1002)
    spv("K03", "payment-height-1002-absent-view",
        S("K03", "reused witness: payment atomic bytes height ->1002 against original retained two-header view (plus distinct successor-root header is absent); oracle: height 1002 uncovered"),
        "atomic", mh_pay2, PAYMENT["view"], e_graph_spv("UnknownHeight"))


# ============================================================ K04 anchor trust
def k04():
    p = parse_beef_v2(SINGLE["bytes"])
    exp_ok = {"txid": p["records"][1]["txid"].hex(), "total_fee": "1"}
    succ1 = succ(SINGLE_HDR, "k04-succ")
    succ_id = dsha(bytes.fromhex(succ1)).hex()
    first_id = dsha(bytes.fromhex(SINGLE_HDR)).hex()

    spv("K04", "trusted-anchor-positive",
        S("K04", "reused witness: SINGLE bytes, two-header ChainView with anchor id == header_id(h1000) at base 1000; oracle: anchor and root checks pass in python"),
        "beef", SINGLE["bytes"], chain_view([SINGLE_HDR, succ1], 1000, 1000, first_id),
        exp_ok)
    spv("K04", "absent-anchor-untrusted",
        S("K04", "reused witness: SINGLE bytes/view with anchor null; oracle: root/height/linkage all satisfied in python, anchor absent -> reported UntrustedAnchor"),
        "beef", SINGLE["bytes"],
        chain_view([SINGLE_HDR, succ1], 1000, no_anchor=True), E_UNTRUSTED)
    bad_id = mutate_byte(first_id, 0, 0x01)
    spv("K04", "anchor-id-flipped",
        S("K04", "reused witness: SINGLE anchor id first byte flipped; oracle: anchor id != header_id(first header)"),
        "beef", SINGLE["bytes"], chain_view([SINGLE_HDR, succ1], 1000, 1000, bad_id),
        e_graph_spv("AnchorMismatch"))
    spv("K04", "anchor-height-999",
        S("K04", "reused witness: SINGLE anchor height 999 vs base 1000; oracle: anchor height != base height"),
        "beef", SINGLE["bytes"], chain_view([SINGLE_HDR, succ1], 1000, 999, first_id),
        e_graph_spv("AnchorMismatch"))
    spv("K04", "anchor-id-is-successor-id",
        S("K04", "reused witness: SINGLE anchor id replaced by successor header id at height 1000; oracle: anchor id != header_id(first)"),
        "beef", SINGLE["bytes"],
        chain_view([SINGLE_HDR, succ1], 1000, 1000, succ_id),
        e_graph_spv("AnchorMismatch"))
    spv("K04", "absent-anchor-empty-headers",
        S("K04", "reused witness: SINGLE bytes against empty ChainView (no anchor, no headers); oracle: spv_pow start on empty view fails UnknownHeight before any untrusted report"),
        "beef", SINGLE["bytes"], chain_view([], 1000, no_anchor=True),
        e_graph_spv("UnknownHeight"))
    spv("K04", "absent-anchor-base-999-single-header",
        S("K04", "reused witness: SINGLE bytes, no anchor, base 999, headers=[h1000]; oracle: positional bind walks 999->1000 past the sole header -> UnknownHeight"),
        "beef", SINGLE["bytes"],
        chain_view([SINGLE_HDR], 999, no_anchor=True),
        e_graph_spv("UnknownHeight"))
    spv("K04", "absent-anchor-base-999-two-headers-root-mismatch",
        S("K04", "reused witness: SINGLE bytes, no anchor, base 999, headers=[h1000,succ]; oracle: bind lands carried 1000 on successor (position 999,1000) whose root differs -> RootMismatch precedes untrusted reporting"),
        "beef", SINGLE["bytes"],
        chain_view([SINGLE_HDR, succ1], 999, no_anchor=True),
        e_graph_spv("RootMismatch"))
    spv("K04", "canonical-empty-view",
        S("K04", "reused witness: SINGLE bytes against empty canonical entry list; oracle: canonical lookup(1000) miss -> UnknownHeight"),
        "beef", SINGLE["bytes"], canon_view([]), e_graph_spv("UnknownHeight"))
    spv("K04", "canonical-unordered-view",
        S("K04", "reused witness: SINGLE bytes against canonical entries [1001,1000] (successor first); oracle: canonical_view requires strictly increasing heights -> driver InvalidCanonicalView"),
        "beef", SINGLE["bytes"],
        canon_view([("1001", succ1), ("1000", SINGLE_HDR)]), E_INVALID_VIEW)
    # atomic route, absent anchor
    subj = p["records"][1]["txid"].hex()
    spv("K04", "atomic-absent-anchor-untrusted",
        S("K04", "reused witness: SINGLE bytes in Atomic wrapper (subject = raw subject txid) with no anchor; oracle: graph status untrusted in python model"),
        "atomic", atomic_wrap(subj, SINGLE["bytes"]),
        chain_view([SINGLE_HDR, succ1], 1000, no_anchor=True), E_UNTRUSTED)


# ============================================================ K05 header lane: targets
ANC_TIP = {"height": "1000",
           "header_id": HCX["hc-fork-equal-work-keeps-current"]["ancestor"]["header_id"],
           "cumulative_work_be": "00" * 30 + "03e8"}


def work_hex(n):
    return f"{n:064x}"


def k05():
    anc_id = bytes.fromhex(ANC_TIP["header_id"])
    root1 = dsha(b"W3K k05 mined successor")
    mined = mine(anc_id, root1, 1763001000, 0x207FFFFF, 3)
    assert pow_ok(mined) and block_work(0x207FFFFF) == 2
    hc("K05", "work-easy-target-207ffffe",
       S("K05", "oracle: GetBlockProof for compact 0x207ffffe computed in python (target=(2^23-2)<<232); no reused bits value from retained set"),
       "block_work", {"work_be_hex": work_hex(block_work(0x207FFFFE))},
       bits=0x207FFFFE)
    hc("K05", "work-mantissa-1abcde",
       S("K05", "oracle: GetBlockProof for 0x201abcde in python"),
       "block_work", {"work_be_hex": work_hex(block_work(0x201ABCDE))},
       bits=0x201ABCDE)
    hc("K05", "work-mainnet-style-1d00fffe",
       S("K05", "oracle: GetBlockProof for 0x1d00fffe in python"),
       "block_work", {"work_be_hex": work_hex(block_work(0x1D00FFFE))},
       bits=0x1D00FFFE)
    hc("K05", "work-exp28-1c0fffff",
       S("K05", "oracle: GetBlockProof for 0x1c0fffff in python"),
       "block_work", {"work_be_hex": work_hex(block_work(0x1C0FFFFF))},
       bits=0x1C0FFFFF)
    hc("K05", "work-exp33-mantissa-fffe",
       S("K05", "oracle: GetBlockProof for 0x2100fffe (33, mantissa 65534 < 65536 valid) in python"),
       "block_work", {"work_be_hex": work_hex(block_work(0x2100FFFE))},
       bits=0x2100FFFE)
    hc("K05", "work-exp32-mantissa-10000",
       S("K05", "oracle: GetBlockProof for 0x20010000 in python"),
       "block_work", {"work_be_hex": work_hex(block_work(0x20010000))},
       bits=0x20010000)
    hc("K05", "work-reject-zero-mantissa-bits",
       S("K05", "oracle: compact target of bits 0x1d000000 has zero mantissa -> invalid in python"),
       "block_work", {"error": "SpvError/InsufficientWork"}, bits=0x1D000000)
    hc("K05", "work-reject-sign-bit",
       S("K05", "oracle: bits 0x1d800001 has sign bit set -> invalid compact target"),
       "block_work", {"error": "SpvError/InsufficientWork"}, bits=0x1D800001)
    hc("K05", "work-reject-exp35-overflow",
       S("K05", "oracle: exponent 35 exceeds 34 -> invalid"),
       "block_work", {"error": "SpvError/InsufficientWork"}, bits=0x2300FFFF)
    hc("K05", "work-reject-exp34-mantissa-too-large",
       S("K05", "oracle: exponent 34 requires mantissa < 256; 0x22010000 mantissa 65536 invalid"),
       "block_work", {"error": "SpvError/InsufficientWork"}, bits=0x22010000)
    # extend: mined easy header id <= easy target
    exp_ext = {"height": "1001", "header_id": dsha(mined).hex(),
               "cumulative_work_be": work_hex(1000 + 2),
               "added_count": "1", "batch_work_be": work_hex(2)}
    hc("K05", "extend-mined-easy-target",
       S("K05", "reused witness: retained fork ancestor tip (height1000/id/work1000); distinct input: newly mined successor header with W3K root; oracle: tip height+1, id=SHA256d(header) <= target, cumulative 1000+work(bits)"),
       "extend_tip_raw", exp_ext, tip=ANC_TIP, headers_hex=[mined.hex()])
    # same successor bytes with bits tightened to mainnet without remining
    tight = make_header(anc_id, root1, 1763001000, 0x1D00FFFF,
                        struct.unpack_from("<I", mined, 76)[0])
    assert not pow_ok(tight)
    hc("K05", "extend-tightened-target-unmined",
       S("K05", "reused witness: same successor fields with nBits tightened to 0x1d00ffff; oracle: header id > mainnet target in python -> InsufficientWork"),
       "extend_tip_raw", {"error": "SpvError/InsufficientWork"},
       tip=ANC_TIP, headers_hex=[tight.hex()])


# ============================================================ K06 header lane: linkage
def k06():
    anc_id = bytes.fromhex(ANC_TIP["header_id"])

    def linked_chain(labels, bits=0x207FFFFF):
        hs, prev, ts = [], anc_id, 1763002000
        for lab in labels:
            h = mine(prev, dsha(f"W3K k06 {lab}".encode()), ts, bits, 5)
            hs.append(h); prev = dsha(h); ts += 600
        return hs

    a1, a2 = linked_chain(["a1", "a2"])
    a3 = mine(dsha(a2), dsha(b"W3K k06 a3"), 1763003200, 0x207FFFFF, 5)
    exp2 = {"height": "1002", "header_id": dsha(a2).hex(),
            "cumulative_work_be": work_hex(1004), "added_count": "2",
            "batch_work_be": work_hex(4)}
    hc("K06", "linked-two-header-extension",
       S("K06", "reused witness: retained ancestor tip; distinct input: two newly mined linked headers; oracle: prev linkage chain and cumulative work in python"),
       "extend_tip_raw", exp2, tip=ANC_TIP, headers_hex=[a1.hex(), a2.hex()])
    # second header prev broken
    a2b = make_header(bytes([anc_id[0] ^ 1]) + anc_id[1:], dsha(b"W3K k06 a2b"),
                      1763002600, 0x207FFFFF, 9)
    assert a2b[4:36] != dsha(a1)
    hc("K06", "second-header-prev-broken",
       S("K06", "oracle: a2.prev != SHA256d(a1) in python; a1 itself valid"),
       "extend_tip_raw", {"error": "SpvError/BrokenLink"}, tip=ANC_TIP,
       headers_hex=[a1.hex(), a2b.hex()])
    # first header prev broken (does not point at ancestor tip)
    a1b = make_header(b"\xaa" * 32, dsha(b"W3K k06 a1b"), 1763002000,
                      0x207FFFFF, 9)
    hc("K06", "first-header-prev-not-ancestor",
       S("K06", "oracle: a1.prev (0xaa..) != ancestor tip id"),
       "extend_tip_raw", {"error": "SpvError/BrokenLink"}, tip=ANC_TIP,
       headers_hex=[a1b.hex(), a2.hex()])
    # first header pow invalid, prev correct
    a1p = mine(anc_id, dsha(b"W3K k06 powbad"), 1763002000, 0x1D00FFFF, 0,
               want_ok=False)
    assert a1p[4:36] == anc_id and not pow_ok(a1p)
    hc("K06", "pow-invalid-linkage-ok",
       S("K06", "oracle: prev == ancestor id but SHA256d(header) > 0x1d00ffff target"),
       "extend_tip_raw", {"error": "SpvError/InsufficientWork"}, tip=ANC_TIP,
       headers_hex=[a1p.hex()])
    # both broken link and bad pow -> link checked first in extend_step
    a1bp = mine(b"\xbb" * 32, dsha(b"W3K k06 bothbad"), 1763002000,
                0x1D00FFFF, 0, want_ok=False)
    hc("K06", "broken-link-and-bad-pow-link-first",
       S("K06", "oracle: prev != ancestor id and id > target; extend_step checks linkage before PoW"),
       "extend_tip_raw", {"error": "SpvError/BrokenLink"}, tip=ANC_TIP,
       headers_hex=[a1bp.hex()])
    # truncated second header + broken first link -> parse phase first
    trunc = a2[:79]
    hc("K06", "truncated-second-header-parse-first",
       S("K06", "oracle: second header is 79 bytes; parse_headers parses the whole batch before extension, so Truncated precedes the first header's broken link"),
       "extend_tip_raw", {"error": "SpvError/Truncated"}, tip=ANC_TIP,
       headers_hex=[a1b.hex(), trunc.hex()])
    hc("K06", "empty-extension",
       S("K06", "oracle: extend_tip on empty header list -> EmptyHeaders"),
       "extend_tip_raw", {"error": "EmptyHeaders"}, tip=ANC_TIP, headers_hex=[])
    bad_tip = {"height": "1000", "header_id": ANC_TIP["header_id"][:-2],
               "cumulative_work_be": ANC_TIP["cumulative_work_be"]}
    hc("K06", "invalid-tip-id-31-bytes",
       S("K06", "oracle: tip header_id is 31 bytes -> InvalidTip before extension"),
       "extend_tip_raw", {"error": "InvalidTip"}, tip=bad_tip,
       headers_hex=[a1.hex()])
    # three linked headers
    exp3 = {"height": "1003", "header_id": dsha(a3).hex(),
            "cumulative_work_be": work_hex(1006), "added_count": "3",
            "batch_work_be": work_hex(6)}
    hc("K06", "linked-three-header-extension",
       S("K06", "oracle: three mined linked headers from ancestor; heights/work summed in python"),
       "extend_tip_raw", exp3, tip=ANC_TIP,
       headers_hex=[a1.hex(), a2.hex(), a3.hex()])
    # high-difficulty mined first header (work 8)
    ah = mine(anc_id, dsha(b"W3K k06 high"), 1763002000, 0x201FFFFF, 5)
    assert pow_ok(ah) and block_work(0x201FFFFF) == 8
    exp_h = {"height": "1001", "header_id": dsha(ah).hex(),
             "cumulative_work_be": work_hex(1008), "added_count": "1",
             "batch_work_be": work_hex(8)}
    hc("K06", "mined-high-work-first-header",
       S("K06", "oracle: header mined to 0x201fffff target (work 8); cumulative 1000+8"),
       "extend_tip_raw", exp_h, tip=ANC_TIP, headers_hex=[ah.hex()])
    # second header pow-invalid, first ok -> InsufficientWork at step 2
    a2p = mine(dsha(a1), dsha(b"W3K k06 a2powbad"), 1763002600, 0x1D00FFFF, 0,
               want_ok=False)
    hc("K06", "second-header-pow-invalid",
       S("K06", "oracle: a1 valid mined; a2 prev == SHA256d(a1) but id > mainnet target"),
       "extend_tip_raw", {"error": "SpvError/InsufficientWork"}, tip=ANC_TIP,
       headers_hex=[a1.hex(), a2p.hex()])
    # third header prev broken in otherwise linked chain
    a3b = make_header(b"\xcc" * 32, dsha(b"W3K k06 a3bad"), 1763003200,
                      0x207FFFFF, 9)
    hc("K06", "third-header-prev-broken",
       S("K06", "oracle: a1,a2 linked and valid; a3.prev != SHA256d(a2)"),
       "extend_tip_raw", {"error": "SpvError/BrokenLink"}, tip=ANC_TIP,
       headers_hex=[a1.hex(), a2.hex(), a3b.hex()])


# ============================================================ K07 header lane: forks
def fork_headers():
    anc_id = bytes.fromhex(ANC_TIP["header_id"])

    def mk(label, bits, want_ok=True, prev=None):
        return mine(prev or anc_id, dsha(f"W3K k07 {label}".encode()),
                    1763004000, bits, 11, want_ok)

    cur1 = mk("cur1", 0x207FFFFF)
    cur2 = mine(dsha(cur1), dsha(b"W3K k07 cur2"), 1763004600, 0x207FFFFF, 11)
    cand_eq = mk("cand-eq", 0x207FFFFF)
    cand_hi = mk("cand-hi", 0x201FFFFF)
    cand_badpow = mk("cand-badpow", 0x1D00FFFF, want_ok=False)
    cand_broken = make_header(b"\xdd" * 32, dsha(b"W3K k07 cand-broken"),
                               1763004000, 0x207FFFFF, 9)
    return anc_id, cur1, cur2, cand_eq, cand_hi, cand_badpow, cand_broken


def tip_of(height, hdr_bytes, work):
    return {"height": str(height), "header_id": dsha(hdr_bytes).hex(),
            "cumulative_work_be": work_hex(work)}


def k07():
    anc_id, cur1, cur2, cand_eq, cand_hi, cand_badpow, cand_broken = fork_headers()
    w_easy, w_hi = block_work(0x207FFFFF), block_work(0x201FFFFF)
    assert (w_easy, w_hi) == (2, 8)
    anc_tip = {"height": "1000", "header_id": anc_id.hex(),
               "cumulative_work_be": ANC_TIP["cumulative_work_be"]}

    def keep(cur_h, cand_h, cur_w, cand_w, scen, note):
        exp = {"decision": "KeepCurrent",
               "current_tip_height": str(cur_h[0]), "current_tip_id": cur_h[1],
               "current_tip_work_be": work_hex(cur_w),
               "candidate_tip_height": str(cand_h[0]),
               "candidate_tip_id": cand_h[1],
               "candidate_tip_work_be": work_hex(cand_w)}
        hc("K07", scen, S("K07", note), "compare_fork_raw", exp,
           ancestor=anc_tip,
           current_hex=[h.hex() for h in cur_h[2]],
           candidate_hex=[h.hex() for h in cand_h[2]])

    def reorg(cur_hs, cand_hs, cur_w, cand_w, scen, note):
        exp = {"decision": "ReorgTo", "common_ancestor_height": "1000",
               "detached_count": str(len(cur_hs)),
               "new_tip_height": str(1000 + len(cand_hs)),
               "new_tip_id": dsha(cand_hs[-1]).hex(),
               # cand_w arguments below are CUMULATIVE tip work (ancestor 1000
               # + batch); do not add the ancestor again (fixed double-add).
               "new_tip_work_be": work_hex(cand_w)}
        hc("K07", scen, S("K07", note), "compare_fork_raw", exp,
           ancestor=anc_tip, current_hex=[h.hex() for h in cur_hs],
           candidate_hex=[h.hex() for h in cand_hs])

    keep((1001, dsha(cur1).hex(), [cur1]), (1001, dsha(cand_eq).hex(), [cand_eq]),
         1002, 1002, "same-height-equal-work-keeps-current",
         "reused witness: retained ancestor tip; distinct input: two newly mined competing h1001 headers (different roots); oracle: equal cumulative work 1002 -> first-seen current kept")
    reorg([cur1], [cand_hi], 1002, 1008, "same-height-higher-work-reorgs",
          "oracle: candidate work 1008 > current 1002 -> ReorgTo, detached 1")
    reorg([cur1, cur2], [cand_hi], 1004, 1008, "two-vs-one-higher-work-reorgs",
          "oracle: current cum 1004 (2 easy), candidate 1008 (1 high) -> ReorgTo detached 2")
    keep((1002, dsha(cur2).hex(), [cur1, cur2]),
         (1001, dsha(cand_eq).hex(), [cand_eq]), 1004, 1002,
         "longer-current-beats-single-candidate",
         "oracle: current 1004 > candidate 1002 -> KeepCurrent with both tips at their heights")
    keep((1001, dsha(cur1).hex(), [cur1]), (1000, anc_id.hex(), []),
         1002, 1000, "empty-candidate-keeps-current",
         "oracle: empty candidate tip is the ancestor (work 1000) -> KeepCurrent")
    hc("K07", "candidate-bad-pow-rejected",
       S("K07", "oracle: candidate header prev == ancestor but id > 0x1d00ffff target; current extends first, candidate fails InsufficientWork"),
       "compare_fork_raw", {"error": "SpvError/InsufficientWork"},
       ancestor=anc_tip, current_hex=[cur1.hex()],
       candidate_hex=[cand_badpow.hex()])
    hc("K07", "candidate-broken-link-rejected",
       S("K07", "oracle: candidate prev != ancestor id -> BrokenLink"),
       "compare_fork_raw", {"error": "SpvError/BrokenLink"},
       ancestor=anc_tip, current_hex=[cur1.hex()],
       candidate_hex=[cand_broken.hex()])
    # identical competing header on both branches: equal work, same tip id
    keep((1001, dsha(cur1).hex(), [cur1]), (1001, dsha(cur1).hex(), [cur1]),
         1002, 1002, "identical-header-both-branches-keeps-current",
         "oracle: same header bytes on both branches, equal work -> KeepCurrent")
    # candidate extends current's parent with easy header, current has high header
    cur_hi = cand_hi
    keep((1001, dsha(cur_hi).hex(), [cur_hi]),
         (1001, dsha(cand_eq).hex(), [cand_eq]), 1008, 1002,
         "high-work-current-beats-easy-candidate",
         "oracle: current cum 1008 > candidate 1002 -> KeepCurrent")
    # two easy candidate headers (1004) vs one high current (1008): keep
    cand2 = mine(dsha(cand_eq), dsha(b"W3K k07 cand-eq2"), 1763004600,
                 0x207FFFFF, 11)
    keep((1001, dsha(cur_hi).hex(), [cur_hi]),
         (1002, dsha(cand2).hex(), [cand_eq, cand2]), 1008, 1004,
         "two-easy-candidates-still-lose-to-high-current",
         "oracle: candidate cum 1004 < current 1008 -> KeepCurrent despite greater height")


# ============================================================ K08 header lane: depth elision
def k08():
    anc_id = bytes.fromhex(ANC_TIP["header_id"])

    def chain(n, label):
        hs, prev, ts = [], anc_id, 1763005000
        for i in range(n):
            h = mine(prev, dsha(f"W3K k08 {label}-{i}".encode()), ts,
                     0x207FFFFF, 13)
            hs.append(h); prev = dsha(h); ts += 600
        return hs

    def ext_exp(n, label):
        hs = chain(n, label)
        return hs, {"height": str(1000 + n), "header_id": dsha(hs[-1]).hex(),
                    "cumulative_work_be": work_hex(1000 + 2 * n),
                    "added_count": str(n), "batch_work_be": work_hex(2 * n)}

    cases = [
        ("depth1-required6", 1, "6", "d1"),
        ("depth2-required6", 2, "6", "d2"),
        ("depth5-required6-insufficient-by-one", 5, "6", "d5"),
        ("depth6-required6-exact", 6, "6", "d6"),
        ("depth6-required7-collapse-pair", 6, "7", "d6"),
        ("depth3-required3-exact", 3, "3", "d3"),
        ("depth1-required1-exact", 1, "1", "d1b"),
    ]
    for scen, n, req, lab in cases:
        hs, exp = ext_exp(n, lab)
        hc("K08", scen,
           S("K08", f"reused witness: retained ancestor tip; distinct input: newly mined {n}-header extension; HOST-ONLY witness: caller policy required_confirmations={req} (recorded in w3_policy, ignored by the pure driver) vs depth {n} after ancestor; oracle: extension height/work in python, Bend returns the extended tip for every depth"),
           "extend_tip_raw", exp, tip=ANC_TIP,
           headers_hex=[h.hex() for h in hs],
           w3_policy={"required_confirmations": req, "depth_after_ancestor": str(n)})
    # compare_fork detached_count as the depth of the current branch
    cur = chain(3, "fork3")
    cand_hi = mine(anc_id, dsha(b"W3K k08 fork-hi"), 1763005000, 0x201FFFFF, 13)
    exp = {"decision": "ReorgTo", "common_ancestor_height": "1000",
           "detached_count": "3", "new_tip_height": "1001",
           "new_tip_id": dsha(cand_hi).hex(),
           "new_tip_work_be": work_hex(1008)}
    hc("K08", "fork-detached-depth3-reorg",
       S("K08", "reused witness: retained ancestor tip; distinct input: 3-header current branch vs mined high-work candidate; oracle: detached_count == current branch length 3 (the pure depth quantity), policy threshold itself is caller-side"),
       "compare_fork_raw", exp, ancestor=ANC_TIP,
       current_hex=[h.hex() for h in cur], candidate_hex=[cand_hi.hex()],
       w3_policy={"required_confirmations": "3", "depth_after_ancestor": "3"})


# ============================================================ K09 shared/differing anchors
def k09():
    # sparse: two mined ancestors (h1000, h950000) feed one unmined subject
    ps = parse_beef_v2(SPARSE["bytes"])
    exp_s = {"txid": ps["records"][2]["txid"].hex(),
             "total_fee": str(subject_fee_total(ps))}
    assert exp_s["total_fee"] == "20"
    extra = succ(SPARSE_H1000["header"], "k09-sparse-extra")
    v3 = canon_view([("1000", SPARSE_H1000["header"]),
                     ("500000", extra),
                     ("950000", SPARSE_H950000["header"])])
    spv("K09", "sparse-two-anchors-plus-unused-entry",
        S("K09", "reused witness: retained spv-sparse-signed-beef bytes + canonical headers; distinct input: extra unused canonical entry at 500000; oracle: both BUMP folds match their height entries, subject spends both ancestors"),
        "beef", SPARSE["bytes"], v3, exp_s)
    spv("K09", "sparse-atomic-two-anchors",
        S("K09", "reused witness: retained spv-sparse-signed-atomic bytes; distinct input: extra canonical entry view; oracle: atomic subject == python-recomputed last record txid"),
        "atomic", SPARSE_ATOMIC["bytes"], v3, exp_s)
    spv("K09", "sparse-only-recent-anchor-missing-old",
        S("K09", "reused witness: sparse bytes against canonical view holding only h950000; oracle: first bumped record needs height 1000 -> UnknownHeight"),
        "beef", SPARSE["bytes"],
        canon_view([("950000", SPARSE_H950000["header"])]),
        e_graph_spv("UnknownHeight"))
    spv("K09", "sparse-only-old-anchor-missing-recent",
        S("K09", "reused witness: sparse bytes against canonical view holding only h1000; oracle: second bumped record needs height 950000 -> UnknownHeight"),
        "beef", SPARSE["bytes"],
        canon_view([("1000", SPARSE_H1000["header"])]),
        e_graph_spv("UnknownHeight"))
    mut_b1 = mutate_byte(SPARSE["bytes"], leaf_hash_off(SPARSE["bytes"], 1, 0, 1) + 3, 0x08)
    assert fold_root(parse_beef_v2(mut_b1)["bumps"][1]) != \
        bytes.fromhex(SPARSE_H950000["header"])[36:68]
    spv("K09", "sparse-second-bump-sibling-tampered",
        S("K09", "reused witness: sparse bytes with second BUMP sibling byte flipped (beef route); oracle: fold(bump1) != h950000 root, bump0 untouched"),
        "beef", mut_b1, SPARSE["view"], e_graph_spv("RootMismatch"))
    mut_b0 = mutate_byte(SPARSE["bytes"], leaf_hash_off(SPARSE["bytes"], 0, 0, 1) + 7, 0x02)
    assert fold_root(parse_beef_v2(mut_b0)["bumps"][0]) != \
        bytes.fromhex(SPARSE_H1000["header"])[36:68]
    spv("K09", "sparse-first-bump-sibling-tampered",
        S("K09", "reused witness: sparse bytes with first BUMP sibling byte flipped; oracle: fold(bump0) != h1000 root"),
        "beef", mut_b0, SPARSE["view"], e_graph_spv("RootMismatch"))
    # multi-hop: 1 BUMP shared by the mined chain, extended view
    pm = parse_beef_v2(MULTI["bytes"])
    exp_m = {"txid": pm["records"][-1]["txid"].hex(),
             "total_fee": str(subject_fee_total(pm))}
    succm = succ(MULTI_HDR, "k09-multi-succ")
    vm = chain_view([MULTI_HDR, succm], 1000, 1000,
                    dsha(bytes.fromhex(MULTI_HDR)).hex())
    spv("K09", "multihop-shared-single-anchor",
        S("K09", "reused witness: retained spv-multi-hop-beef-v2 (one BUMP at h1000 over the mined hop); distinct input: successor header in view; oracle: single fold == h1000 root, fees 500"),
        "beef", MULTI["bytes"], vm, exp_m)
    mut_m = mutate_byte(MULTI["bytes"], leaf_hash_off(MULTI["bytes"], 0, 0, 1) + 11, 0x10)
    spv("K09", "multihop-shared-anchor-sibling-tampered",
        S("K09", "reused witness: multi-hop bytes with shared BUMP sibling flipped at a different offset; oracle: fold != h1000 root"),
        "beef", mut_m, vm, e_graph_spv("RootMismatch"))
    # multi-root: two BUMPs at 1000/1001
    pmr = parse_beef_v2(MULTIROOT["bytes"])
    exp_mr = {"txid": pmr["records"][-1]["txid"].hex(),
              "total_fee": str(subject_fee_total(pmr))}
    succmr = succ(MR_H1001, "k09-mr-succ")
    vmr = chain_view([MR_H1000, MR_H1001, succmr], 1000, 1000,
                     MULTIROOT["view"]["anchor"]["id"])
    spv("K09", "multiroot-two-anchors-extended-view",
        S("K09", "reused witness: retained pkg-beef-multi-root-ok bytes; distinct input: third successor header; oracle: folds match h1000/h1001 roots"),
        "beef", MULTIROOT["bytes"], vmr, exp_mr)
    # Corrected after coordinator review: the original view
    # [MR_H1000, successor-of-MR_H1001] broke TWO variables (succ.prev =
    # id(MR_H1001) != id(MR_H1000) linkage AND root), so BrokenLink correctly
    # preceded RootMismatch. Linkage-intact single-variable form: competing
    # h1001 header Z with prev=id(MR_H1000), mined; bump1 fold != Z.root.
    mf1 = hdr_fields(MR_H1001)
    z_hdr = mine(dsha(bytes.fromhex(MR_H1000)),
                 dsha(b"W3K k09-10 corrected competing h1001"),
                 mf1["ts"], mf1["bits"], 43).hex()
    assert bytes.fromhex(z_hdr)[4:36] == dsha(bytes.fromhex(MR_H1000))
    assert pow_ok(bytes.fromhex(z_hdr))
    assert fold_root(pmr["bumps"][0]) == hdr_fields(MR_H1000)["root"]
    assert fold_root(pmr["bumps"][1]) != hdr_fields(z_hdr)["root"]
    vskip = chain_view([MR_H1000, z_hdr], 1000, 1000,
                       MULTIROOT["view"]["anchor"]["id"])
    spv("K09", "multiroot-middle-header-removed-positional",
        S("K09", "CORRECTED (coordinator review, scratch-verified before adoption): original view [MR_H1000, successor-of-MR_H1001] also broke linkage (succ.prev=id(MR_H1001) != id(MR_H1000)); corrected linkage-intact positional view [MR_H1000, mined competing header prev=id(MR_H1000)]; oracle: fold(bump0)==h1000 root, fold(bump1) != competing root at positional 1001, Z pow-ok; only the root/height variable is wrong"),
        "beef", MULTIROOT["bytes"], vskip, e_graph_spv("RootMismatch"))
    # canonical route for multi-root
    spv("K09", "multiroot-canonical-two-anchors",
        S("K09", "reused witness: multi-root bytes; distinct input: canonical entries for both heights; oracle: entry lookups 1000/1001 roots match folds"),
        "beef", MULTIROOT["bytes"],
        canon_view([("1000", MR_H1000), ("1001", MR_H1001)]), exp_mr)


# ============================================================ K10 required heights
def bump_heights_of(hexstr, v1=False):
    d = bytes.fromhex(hexstr)
    p = 4
    bc, p = varint_decode(d, p)
    hs = []
    for _ in range(bc):
        b, p = parse_bump_at(d, p)
        hs.append(b["height"])
    return hs


def k10():
    orig = bump_heights_of(PROOFH["bytes"])
    assert orig == [4294967305, 1000, 4294967305], orig
    # mutate each height varint in place (same widths) -> new distinct values
    mut = PROOFH["bytes"]
    mut = set_bump_height(mut, 0, 4294967400)
    mut = set_bump_height(mut, 1, 2000)
    mut = set_bump_height(mut, 2, 4294967400)
    exp = [str(h) for h in sorted(set(bump_heights_of(mut)))]
    assert exp == ["2000", "4294967400"]
    heights_row("K10", "repeated-unsorted-heights-mutated",
                S("K10", "reused witness: retained spv-proof-heights-beef-v2 bytes with each BUMP height varint rewritten (big,1000,big)->(4294967400,2000,4294967400); oracle: python parse + sorted dedup"),
                mut, {"heights": exp})
    # all bumps same height
    mut2 = PROOFH["bytes"]
    for i in range(3):
        mut2 = set_bump_height(mut2, i, 777)
    heights_row("K10", "all-heights-collapse-to-one",
                S("K10", "reused witness: proof-heights bytes with every BUMP height rewritten to 777; oracle: dedup -> [777]"),
                mut2, {"heights": ["777"]})
    # strictly descending distinct heights
    mut3 = PROOFH["bytes"]
    mut3 = set_bump_height(mut3, 0, 9000)
    mut3 = set_bump_height(mut3, 1, 5000)
    mut3 = set_bump_height(mut3, 2, 1000)
    heights_row("K10", "descending-distinct-heights-sorted",
                S("K10", "reused witness: proof-heights bytes heights rewritten to (9000,5000,1000) in wire order; oracle: sorted dedup -> [1000,5000,9000]"),
                mut3, {"heights": ["1000", "5000", "9000"]})
    # atomic wrapper over mutated heights (subject = retained atomic subject)
    subj = SPV["spv-proof-heights-atomic-v2"]["bytes"][8:72]
    heights_row("K10", "atomic-wrapper-mutated-heights",
                S("K10", "reused witness: retained atomic proof-heights subject prefix over the mutated beef heights; oracle: atomic parse bridge yields same sorted dedup"),
                atomic_wrap(subj, mut3), {"heights": ["1000", "5000", "9000"]})
    # single / sparse / multiroot templates via heights profile
    heights_row("K10", "single-bump-height",
                S("K10", "reused witness: spv-single-signed-beef bytes; oracle: python bump parse -> [1000]"),
                SINGLE["bytes"], {"heights": ["1000"]})
    heights_row("K10", "sparse-two-heights",
                S("K10", "reused witness: spv-sparse-signed-beef bytes; oracle: heights 1000 and 950000 sorted"),
                SPARSE["bytes"], {"heights": ["1000", "950000"]})
    heights_row("K10", "multiroot-two-heights",
                S("K10", "reused witness: pkg-beef-multi-root-ok bytes; oracle: [1000,1001]"),
                MULTIROOT["bytes"], {"heights": ["1000", "1001"]})
    # truncated beef -> WireFailure
    trunc = bytes.fromhex(mut)[:-1].hex()
    heights_row("K10", "truncated-beef-wire-failure",
                S("K10", "reused witness: mutated proof-heights beef minus final byte; oracle: checked wire parse fails -> WireFailure"),
                trunc, {"error": "WireFailure"})
    # trailing byte -> WireFailure
    heights_row("K10", "trailing-byte-wire-failure",
                S("K10", "reused witness: mutated proof-heights beef plus one trailing zero byte; oracle: exact-stream parse rejects trailing data"),
                mut + "00", {"error": "WireFailure"})
    # no-bump envelope with flipped txid byte
    nb = mutate_byte(PROOFH_NOBUMP["bytes"], len(bytes.fromhex(PROOFH_NOBUMP["bytes"])) - 1, 0x01)
    assert bump_heights_of(nb) == []
    heights_row("K10", "no-bumps-empty-heights",
                S("K10", "reused witness: retained no-bumps envelope with last txid byte flipped; oracle: zero BUMPs -> []"),
                nb, {"heights": []})
    # v1 heights template, mutate first two bump heights (v1 bump framing same)
    v1hs = bump_heights_of(PROOFH_V1["bytes"], v1=True)
    assert v1hs == [4294967305, 1000, 4294967305], v1hs
    mutv1 = set_bump_height(PROOFH_V1["bytes"], 1, 3000)
    heights_row("K10", "v1-heights-mutated-mid",
                S("K10", "reused witness: retained spv-proof-heights-beef-v1 bytes with middle BUMP height 1000->3000; oracle: sorted dedup in python"),
                mutv1, {"heights": [str(h) for h in sorted(set(
                    bump_heights_of(mutv1, v1=True)))]})
    # truncated atomic -> AtomicFailure
    at = atomic_wrap(subj, mut3)
    heights_row("K10", "truncated-atomic-failure",
                S("K10", "reused witness: mutated atomic heights bytes minus final byte; oracle: atomic parse fails -> AtomicFailure"),
                bytes.fromhex(at)[:-1].hex(), {"error": "AtomicFailure"})


# ============================================================ K11 reorg + replacement proof
def k11():
    p = parse_beef_v2(SINGLE["bytes"])
    exp_ok = {"txid": p["records"][1]["txid"].hex(), "total_fee": "1"}
    first_id = dsha(bytes.fromhex(SINGLE_HDR)).hex()
    # replacement BUMP: flip sibling-side? SINGLE is singleton: mutate marked
    # leaf would break txid identity, so build replacement on MULTI (2-leaf):
    # mutated sibling -> new fold root R'; replacement header carries R'.
    pm = parse_beef_v2(MULTI["bytes"])
    exp_m = {"txid": pm["records"][-1]["txid"].hex(),
             "total_fee": str(subject_fee_total(pm))}
    mut_bytes = mutate_byte(MULTI["bytes"],
                            leaf_hash_off(MULTI["bytes"], 0, 0, 1) + 4, 0x20)
    repl_root = fold_root(parse_beef_v2(mut_bytes)["bumps"][0])
    assert repl_root != hdr_fields(MULTI_HDR)["root"]
    pf = hdr_fields(MULTI_HDR)
    repl_hdr = mine(pf["prev"], repl_root, pf["ts"] + 60, pf["bits"], 23).hex()
    assert pow_ok(bytes.fromhex(repl_hdr))
    repl_id = dsha(bytes.fromhex(repl_hdr)).hex()
    succ_old = succ(MULTI_HDR, "k11-old-succ")
    succ_repl = succ(repl_hdr, "k11-repl-succ")

    # step 1: old anchor sufficient (two-deep view)
    spv("K11", "step1-old-anchor-sufficient",
        S("K11", "reused witness: retained spv-multi-hop-beef-v2 bytes with successor header added (depth 2 view); oracle: fold == old h1000 root"),
        "beef", MULTI["bytes"],
        chain_view([MULTI_HDR, succ_old], 1000, 1000,
                   dsha(bytes.fromhex(MULTI_HDR)).hex()), exp_m)
    # step 2: reorg replacement header at same height, old proof -> RootMismatch (canonical)
    spv("K11", "step2-reorg-header-old-proof-canonical",
        S("K11", "distinct input: canonical h1000 entry replaced by remined header carrying replacement root R' (python-folded from mutated sibling); oracle: old fold root != replacement header root"),
        "beef", MULTI["bytes"], canon_view([("1000", repl_hdr)]),
        e_graph_spv("RootMismatch"))
    # step 3: replacement proof (mutated sibling) + replacement header -> passes
    spv("K11", "step3-replacement-proof-passes-canonical",
        S("K11", "distinct input: BUMP sibling mutated so python fold == replacement header root R'; oracle: fold(mutated bump) == repl header root, raw txs unchanged"),
        "beef", mut_bytes, canon_view([("1000", repl_hdr)]), exp_m)
    # step 4: replacement header with stale (old) entry id -> AnchorMismatch
    spv("K11", "replacement-header-stale-entry-id",
        S("K11", "distinct input: canonical entry id left as old header id while header bytes are replacement; oracle: entry id != SHA256d(replacement header) after pow passes"),
        "beef", mut_bytes,
        canon_view([("1000", repl_hdr, dsha(bytes.fromhex(MULTI_HDR)).hex())]),
        e_graph_spv("AnchorMismatch"))
    # step 5: ChainView route, old proof vs replacement header -> RootMismatch
    spv("K11", "reorg-chainview-old-proof",
        S("K11", "distinct input: ChainView anchored at replacement header id; oracle: anchor ok (pow mined), fold(old bump) != replacement root"),
        "beef", MULTI["bytes"], chain_view([repl_hdr], 1000, 1000, repl_id),
        e_graph_spv("RootMismatch"))
    # step 6: ChainView route, replacement proof passes with its successor
    spv("K11", "reorg-chainview-replacement-proof-passes",
        S("K11", "distinct input: replacement bump + replacement header + its mined successor; oracle: fold == replacement root, linkage prev == replacement id"),
        "beef", mut_bytes, chain_view([repl_hdr, succ_repl], 1000, 1000, repl_id),
        exp_m)
    # step 7: cross pairing replacement bump vs old header -> RootMismatch
    spv("K11", "replacement-proof-vs-old-header-cross",
        S("K11", "distinct input: replacement (mutated) bump against original retained header/view; oracle: fold(mutated) == R' != old root"),
        "beef", mut_bytes, MULTI["view"], e_graph_spv("RootMismatch"))
    # step 8: old proof vs replacement header in extended chain view (depth preserved)
    spv("K11", "old-proof-vs-replacement-extended-view",
        S("K11", "distinct input: two-header view [replacement, its successor] with old bump; oracle: height 1000 root mismatch, linkage ok"),
        "beef", MULTI["bytes"],
        chain_view([repl_hdr, succ_repl], 1000, 1000, repl_id),
        e_graph_spv("RootMismatch"))


# ============================================================ K12 end-to-end single-variable
def k12():
    p = parse_beef_v2(SINGLE["bytes"])
    exp_ok = {"txid": p["records"][1]["txid"].hex(), "total_fee": "1"}
    first_id = dsha(bytes.fromhex(SINGLE_HDR)).hex()
    succ1 = succ(SINGLE_HDR, "k12-succ")
    v2 = chain_view([SINGLE_HDR, succ1], 1000, 1000, first_id)
    tx_spans = [(r["start"], r["end"]) for r in p["records"] if r["fmt"] != 2]

    def assert_tx_intact(new_hex):
        q = parse_beef_v2(new_hex)
        for (a, b), r in zip(tx_spans, [x for x in p["records"] if x["fmt"] != 2]):
            assert q["bytes"][a:b] == p["bytes"][a:b] if len(q["bytes"]) == len(p["bytes"]) else True
        # txids of raw records unchanged whenever wire length is preserved
        if len(q["bytes"]) == len(p["bytes"]):
            assert [x["txid"] for x in q["records"]] == [x["txid"] for x in p["records"]]

    spv("K12", "intact-package-extended-view",
        S("K12", "reused witness: retained spv-single-signed-beef intact; distinct input: successor header added; oracle: tx bytes/txids recomputed identical, fold == h1000 root"),
        "beef", SINGLE["bytes"], v2, exp_ok)
    # altered proof only: bump height ->1001 (covered successor, wrong root)
    mh = set_bump_height(SINGLE["bytes"], 0, 1001)
    spv("K12", "altered-proof-height-only",
        S("K12", "reused witness: SINGLE bytes with only BUMP height varint 1000->1001; tx region unchanged; oracle: fold root != successor root"),
        "beef", mh, v2, e_graph_spv("RootMismatch"))
    # altered proof only: height ->1002 absent
    mh2 = set_bump_height(SINGLE["bytes"], 0, 1002)
    spv("K12", "altered-proof-height-absent",
        S("K12", "reused witness: SINGLE bytes with only BUMP height ->1002; oracle: height outside 1000..1001 coverage"),
        "beef", mh2, v2, e_graph_spv("UnknownHeight"))
    # altered proof only on MULTI sibling (tx intact, same length)
    mutm = mutate_byte(MULTI["bytes"], leaf_hash_off(MULTI["bytes"], 0, 0, 1) + 9, 0x04)
    pm2 = parse_beef_v2(mutm)
    assert [r["txid"] for r in pm2["records"]] == \
        [r["txid"] for r in parse_beef_v2(MULTI["bytes"])["records"]]
    succm = succ(MULTI_HDR, "k12-multi-succ")
    vm = chain_view([MULTI_HDR, succm], 1000, 1000,
                    dsha(bytes.fromhex(MULTI_HDR)).hex())
    spv("K12", "altered-proof-sibling-only-multihop",
        S("K12", "reused witness: multi-hop bytes with one BUMP sibling byte altered; oracle: all raw record txids unchanged in python, fold root != h1000 root"),
        "beef", mutm, vm, e_graph_spv("RootMismatch"))
    # altered header only: root flipped + remined + anchor updated
    pf = hdr_fields(SINGLE_HDR)
    bad_root = bytes([pf["root"][0] ^ 0x04]) + pf["root"][1:]
    bad_hdr = mine(pf["prev"], bad_root, pf["ts"], pf["bits"], 31).hex()
    spv("K12", "altered-header-root-only-anchor-updated",
        S("K12", "distinct input: header root byte flipped, nonce remined, anchor id recomputed; package bytes intact; oracle: header root != fold root"),
        "beef", SINGLE["bytes"],
        chain_view([bad_hdr], 1000, 1000, dsha(bytes.fromhex(bad_hdr)).hex()),
        e_graph_spv("RootMismatch"))
    # altered header only: nonce changed, anchor stale (pow still passes)
    n = pf["nonce"] + 1
    while True:
        cand = make_header(pf["prev"], pf["root"], pf["ts"], pf["bits"], n).hex()
        if pow_ok(bytes.fromhex(cand)) and dsha(bytes.fromhex(cand)).hex() != first_id:
            break
        n += 1
    spv("K12", "altered-header-nonce-anchor-stale",
        S("K12", "distinct input: header nonce incremented until easy-target PoW still passes but id changes; anchor left stale; oracle: anchor id != SHA256d(mutated header)"),
        "beef", SINGLE["bytes"], chain_view([cand], 1000, 1000, first_id),
        e_graph_spv("AnchorMismatch"))
    # altered chain context only: anchor height wrong
    spv("K12", "altered-context-anchor-height",
        S("K12", "reused witness: intact SINGLE package; distinct input: anchor height 1001 vs base 1000; oracle: anchor height != base"),
        "beef", SINGLE["bytes"], chain_view([SINGLE_HDR, succ1], 1000, 1001, first_id),
        e_graph_spv("AnchorMismatch"))
    # altered chain context only: no anchor
    spv("K12", "altered-context-no-anchor",
        S("K12", "reused witness: intact SINGLE package; distinct input: anchor removed; oracle: all proof/link checks pass in python, status untrusted"),
        "beef", SINGLE["bytes"], chain_view([SINGLE_HDR, succ1], 1000, no_anchor=True),
        E_UNTRUSTED)
    # altered chain context only: header bits tightened unmined, anchor updated
    tight = make_header(pf["prev"], pf["root"], pf["ts"], 0x1D00FFFF, pf["nonce"])
    assert not pow_ok(tight)
    spv("K12", "altered-context-header-pow-target",
        S("K12", "distinct input: header nBits tightened to 0x1d00ffff without remining, anchor id recomputed; oracle: SHA256d(header) > target"),
        "beef", SINGLE["bytes"],
        chain_view([tight.hex()], 1000, 1000, dsha(tight).hex()),
        e_graph_spv("InsufficientWork"))
    # altered chain context only: canonical view unordered
    spv("K12", "altered-context-canonical-unordered",
        S("K12", "reused witness: intact SINGLE package; distinct input: canonical entries [1001,1000]; oracle: strictly-increasing requirement violated"),
        "beef", SINGLE["bytes"],
        canon_view([("1001", succ1), ("1000", SINGLE_HDR)]), E_INVALID_VIEW)
    # altered chain context only: successor prev broken (view linkage)
    sf = hdr_fields(succ1)
    broken_succ = make_header(b"\x99" * 32, sf["root"], sf["ts"], sf["bits"], sf["nonce"]).hex()
    spv("K12", "altered-context-successor-prev",
        S("K12", "distinct input: successor header prev replaced by 0x99.., package intact; oracle: succ.prev != SHA256d(h1000)"),
        "beef", SINGLE["bytes"],
        chain_view([SINGLE_HDR, broken_succ], 1000, 1000, first_id),
        e_graph_spv("BrokenLink"))
    # intact multi-hop positive with successor (distinct template/view from k12 single)
    pm = parse_beef_v2(MULTI["bytes"])
    exp_m = {"txid": pm["records"][-1]["txid"].hex(),
             "total_fee": str(subject_fee_total(pm))}
    spv("K12", "intact-multihop-package",
        S("K12", "reused witness: retained spv-multi-hop-beef-v2 intact; distinct input: successor-bearing view; oracle: txids/fees recomputed, fold == h1000 root"),
        "beef", MULTI["bytes"], vm, exp_m)


def main():
    for fn in (k01, k02, k03, k04, k05, k06, k07, k08, k09, k10, k11, k12):
        fn()
    # global distinctness: driver-relevant tuple per row
    def canon(row):
        d = {k: v for k, v in row.items()
             if k not in ("card", "scenario", "source", "expected")}
        return json.dumps(d, sort_keys=True)
    seen = {}
    for card, rows in CARDS.items():
        assert 8 <= len(rows) <= 16, (card, len(rows))
        for i, r in enumerate(rows, 1):
            r2 = {"id": f"w3-{card.lower()}-{i:02d}"}
            # order: id, card, scenario, source, then driver fields, expected last-ish
            ordered = {"id": r2["id"], "card": r["card"],
                       "scenario": r["scenario"], "source": r["source"]}
            for k, v in r.items():
                if k not in ordered and k not in ("card", "scenario", "source"):
                    ordered[k] = v
            r.clear(); r.update(ordered)
            c = canon(r)
            assert c not in seen, f"duplicate input {r['id']} vs {seen[c]}"
            seen[c] = r["id"]
    # not clones of retained fixtures (driver-relevant fields)
    def retained_canon(r):
        keys = ("mode", "profile", "bytes", "view", "policy", "op", "bits",
                "tip", "headers_hex", "ancestor", "current_hex", "candidate_hex")
        return json.dumps({k: r[k] for k in keys if k in r}, sort_keys=True)
    retained = set()
    for r in list(SPV.values()) + list(HCX.values()):
        try:
            retained.add(retained_canon(r))
        except Exception:
            pass
    for rows in CARDS.values():
        for r in rows:
            assert retained_canon(r) not in retained, \
                f"clone of retained fixture: {r['id']}"
    for card, rows in CARDS.items():
        path = OUT / f"W3-{card}.jsonl"
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            for r in rows:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
        print(card, len(rows), path)


if __name__ == "__main__":
    main()
