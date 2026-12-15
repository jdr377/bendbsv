#!/usr/bin/env python3
"""Wave-3 Track E scenario generator (deterministic, stdlib only).

Regenerate:  python3 conformance/core-sweep-3/E/generate_E.py
Writes one JSONL per card: conformance/core-sweep-3/E/W3-E{01..12}.jsonl

Frozen-expectation method (fixed before any Bend execution):
  * Fresh witnesses are built here from independent Python secp256k1 /
    RFC 6979 / BIP-143 arithmetic: mined parent transactions (PoW header
    search), BRC-62-style BEEF v2 funding packages, unsigned drafts, and
    signed drafts. Transaction ids are double-SHA256 computed in Python
    (display order = reversed digest, wire order = digest bytes).
  * Expected draft-match outcomes follow the pinned BRC-100 text
    (ReferenceRepos/BRCs/wallet/0100.md @ 103d3157...): requested inputs /
    outputs are requirements the prepared draft must satisfy; the wallet
    may add change. randomizeOutputs=false (line 689) preserves the
    requested output order as a subsequence. unlockingScriptLength is the
    mutual-exclusion alternative to unlockingScript (lines 669, 1686-87).
  * Expected post-state summaries are produced by the small Python state
    model below (create reserves, sign spends + inserts, abort releases
    only its own reservation), never from Bend output.
  * Atomic BEEF expectations: exact bytes when the engine packages a
    subject-only Atomic BEEF ([1,1,1,1] + wire txid + BEEFv2 header +
    raw subject); substring containment of the independently serialized
    signed/parent transactions when a parent BEEF is merged in.

Witness material is fresh (keys 41/43/47/53/59, new parents/outputs);
only the witness *construction pattern* follows the retained interface100
generator. No old fixture transaction or unlock bytes are reused.
"""

import base64
import hashlib
import hmac
import json
import struct
from pathlib import Path

# --------------------------------------------------------------------------
# secp256k1 / RFC6979 / BIP-143 (independent reference arithmetic)
# --------------------------------------------------------------------------
P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def dsha(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def hash160(b: bytes) -> bytes:
    return hashlib.new("ripemd160", hashlib.sha256(b).digest()).digest()


def pt_add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    x1, y1 = p
    x2, y2 = q
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    s = (3 * x1 * x1 * pow(2 * y1, -1, P) if x1 == x2 else (y2 - y1) * pow((x2 - x1) % P, -1, P)) % P
    x3 = (s * s - x1 - x2) % P
    return x3, (s * (x1 - x3) - y1) % P


def pt_mul(k: int, pt):
    acc = None
    while k:
        if k & 1:
            acc = pt_add(acc, pt)
        k >>= 1
        pt = pt_add(pt, pt)
    return acc


def be32(v: int) -> bytes:
    return v.to_bytes(32, "big")


def sec(priv: int) -> bytes:
    x, y = pt_mul(priv, G)
    return bytes([2 | (y & 1)]) + be32(x)


def sign_rfc6979(priv: int, digest: bytes):
    z = int.from_bytes(digest, "big") % N
    seed = be32(priv) + be32(z)
    key, val = bytes(32), b"\x01" * 32
    for tag in (b"\x00", b"\x01"):
        key = hmac.digest(key, val + tag + seed, "sha256")
        val = hmac.digest(key, val, "sha256")
    while True:
        val = hmac.digest(key, val, "sha256")
        k = int.from_bytes(val, "big")
        if 0 < k < N:
            r = pt_mul(k, G)[0] % N
            s = ((z + r * priv) * pow(k, -1, N)) % N
            if r and s:
                return r, min(s, N - s)
        key = hmac.digest(key, val + b"\x00", "sha256")
        val = hmac.digest(key, val, "sha256")


def der_int(v: int) -> bytes:
    b = v.to_bytes((v.bit_length() + 7) // 8, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return b"\x02" + bytes([len(b)]) + b


def der_sig(priv: int, digest: bytes) -> bytes:
    r, s = sign_rfc6979(priv, digest)
    body = der_int(r) + der_int(s)
    return b"\x30" + bytes([len(body)]) + body


def u32(v: int) -> bytes:
    return struct.pack("<I", v)


def u64le(v: int) -> bytes:
    return struct.pack("<Q", v)


def compact(v: int) -> bytes:
    return bytes([v]) if v < 253 else b"\xfd" + struct.pack("<H", v)


def varbytes(b: bytes) -> bytes:
    return compact(len(b)) + b


def push(b: bytes) -> bytes:
    return bytes([len(b)]) + b


def p2pkh_lock(pub: bytes) -> bytes:
    return bytes.fromhex("76a914") + hash160(pub) + bytes.fromhex("88ac")


def raw_out(o) -> bytes:
    return u64le(o[0]) + varbytes(o[1])


def raw_tx(inputs, outputs, locktime=0) -> bytes:
    return (
        u32(2)
        + compact(len(inputs))
        + b"".join(t + u32(v) + varbytes(sc) + u32(sq) for t, v, sc, sq in inputs)
        + compact(len(outputs))
        + b"".join(map(raw_out, outputs))
        + u32(locktime)
    )


def bip143_sighash(inputs, outputs, idx, source, scope=0x41) -> bytes:
    sats, lock = source
    txid, vout, _, seq = inputs[idx]
    return dsha(
        u32(2)
        + dsha(b"".join(t + u32(v) for t, v, _, _ in inputs))
        + dsha(b"".join(u32(s) for _, _, _, s in inputs))
        + txid
        + u32(vout)
        + varbytes(lock)
        + u64le(sats)
        + u32(seq)
        + dsha(b"".join(map(raw_out, outputs)))
        + u32(0)
        + u32(scope)
    )


def p2pkh_unlock(priv, inputs, outputs, idx, source) -> bytes:
    sig = der_sig(priv, bip143_sighash(inputs, outputs, idx, source, 0x41)) + b"\x41"
    return push(sig) + push(sec(priv))


def bump_single(mined_tx: bytes, sibling: bytes, height=1000) -> bytes:
    return compact(height) + bytes([1, 2, 0, 2]) + dsha(mined_tx) + bytes([1, 0]) + sibling


def mine_header(root: bytes, valid_pow=True) -> bytes:
    bits = 0x207FFFFF
    target = 0x7FFFFF << (8 * (0x20 - 3))
    prefix = u32(1) + bytes(32) + root + u32(1700000000) + u32(bits)
    for nonce in range(512):
        cand = prefix + u32(nonce)
        if (int.from_bytes(dsha(cand), "little") <= target) == valid_pow:
            return cand
    raise AssertionError("header search failed")


def beef_v2(mined_tx: bytes, unmined, sibling: bytes, height=1000) -> bytes:
    recs = [b"\x01\x00" + mined_tx] + [b"\x00" + tx for tx in unmined]
    return bytes([2, 0, 190, 239, 1]) + bump_single(mined_tx, sibling, height) + compact(len(recs)) + b"".join(recs)


def txid_wire(tx: bytes) -> bytes:
    return dsha(tx)


def txid_display(tx: bytes) -> str:
    return dsha(tx)[::-1].hex()


def atomic_txonly(tx: bytes) -> str:
    return (b"\x01\x01\x01\x01" + dsha(tx) + bytes([2, 0, 190, 239, 0, 1, 0]) + tx).hex()


def tamper(hexstr: str, bytepos: int) -> str:
    b = bytearray(bytes.fromhex(hexstr))
    b[bytepos] ^= 1
    return b.hex()


# --------------------------------------------------------------------------
# Witnesses (fresh)
# --------------------------------------------------------------------------
class Witness:
    pass


def make_witness(name, parent_out_specs, sibling_seed):
    """parent_out_specs: [(sats, spend_priv)]"""
    w = Witness()
    w.name = name
    w.parent_outputs = [(sats, p2pkh_lock(sec(priv))) for sats, priv in parent_out_specs]
    w.parent_privs = [priv for _, priv in parent_out_specs]
    w.parent_tx = raw_tx([(bytes(32), 0xFFFFFFFF, bytes.fromhex("0101"), 0xFFFFFFFF)], w.parent_outputs)
    w.parent_wire = dsha(w.parent_tx)
    w.parent_display = w.parent_wire[::-1].hex()
    sibling = hashlib.sha256(sibling_seed).digest()
    root = dsha(w.parent_wire + sibling)
    w.header = mine_header(root, True)
    w.anchor = dsha(w.header)
    w.beef = beef_v2(w.parent_tx, [], sibling)
    w.sibling = sibling
    w.chain_view = {"height": 1000, "anchor_hex": w.anchor.hex(), "headers_hex": [w.header.hex()]}
    return w


def make_draft(w, input_specs, output_specs, spend_privs):
    """input_specs: [(vout,)] spending w.parent; outputs [(sats, lockbytes)];
    spend_privs[i] signs input i against its actual parent output."""
    inputs = [(w.parent_wire, v, b"", 0xFFFFFFFF) for v, in input_specs]
    outputs = list(output_specs)
    unlocks = []
    for i, (v,) in enumerate(input_specs):
        unlocks.append(p2pkh_unlock(spend_privs[i], inputs, outputs, i, w.parent_outputs[v]))
    draft_tx = raw_tx(inputs, outputs)
    signed_inputs = [(t, v, unlocks[i], sq) for i, (t, v, _, sq) in enumerate(inputs)]
    signed_tx = raw_tx(signed_inputs, outputs)
    return {
        "inputs": inputs,
        "outputs": outputs,
        "unlocks": unlocks,
        "draft_tx": draft_tx,
        "signed_tx": signed_tx,
        "signed_txid_display": txid_display(signed_tx),
        "signed_wire": dsha(signed_tx).hex(),
    }


A = make_witness("A", [(7000, 41)], b"w3e witness A sibling")
A_PAY = (6100, p2pkh_lock(sec(43)))
A_CHG = (500, p2pkh_lock(sec(47)))
dA = make_draft(A, [(0,)], [A_PAY], [41])
dA2 = make_draft(A, [(0,)], [A_PAY, A_CHG], [41])
UNLOCK_A = dA["unlocks"][0].hex()
LEN_A = len(dA["unlocks"][0])
UNLOCK_A_BAD = tamper(UNLOCK_A, 12)
UNLOCK_A_WRONGPK = (dA["unlocks"][0][:-34] + push(sec(99))).hex()

B = make_witness("B", [(9000, 53)], b"w3e witness B sibling")
B_PAY = (8100, p2pkh_lock(sec(59)))
dB = make_draft(B, [(0,)], [B_PAY], [53])
UNLOCK_B = dB["unlocks"][0].hex()

C = make_witness("C", [(7000, 41), (3000, 43)], b"w3e witness C sibling")
C_PAY = (9500, p2pkh_lock(sec(47)))
C_OUT0 = (2500, p2pkh_lock(sec(47)))
C_OUT1 = (6500, p2pkh_lock(sec(47)))
dCboth = make_draft(C, [(0,), (1,)], [C_PAY], [41, 43])
dC1 = make_draft(C, [(1,)], [C_OUT0], [43])   # spends output 1 -> 2500
dC0 = make_draft(C, [(0,)], [C_OUT1], [41])   # spends output 0 -> 6500
UNLOCK_C0 = dCboth["unlocks"][0].hex()
UNLOCK_C1_BOTH = dCboth["unlocks"][1].hex()
UNLOCK_C1_ONLY = dC1["unlocks"][0].hex()
UNLOCK_C0_ONLY = dC0["unlocks"][0].hex()

# chained tx2 for E12: spends signedA:0 (6100 to key43) -> 5500 to key47
TX2_OUT = (5500, p2pkh_lock(sec(47)))
TX2_INPUTS = [(dsha(dA["signed_tx"]), 0, b"", 0xFFFFFFFF)]
UNLOCK_TX2 = p2pkh_unlock(43, TX2_INPUTS, [TX2_OUT], 0, A_PAY)
TX2_SIGNED = raw_tx([(TX2_INPUTS[0][0], 0, UNLOCK_TX2, 0xFFFFFFFF)], [TX2_OUT])
TX2_DRAFT = raw_tx(TX2_INPUTS, [TX2_OUT])
BEEF_CHAIN = beef_v2(A.parent_tx, [dA["signed_tx"]], A.sibling)

# --------------------------------------------------------------------------
# Bend JSON shapes
# --------------------------------------------------------------------------
def some(v):
    return {"$": "Some", "value": v}


NONE = {"$": "None"}


def u64j(n):
    return {"$": "U64", "lo": n & 0xFFFFFFFF, "hi": (n >> 32) & 0xFFFFFFFF}


def opts(**over):
    o = {k: {"$": "None"} for k in (
        "signAndProcess", "acceptDelayedBroadcast", "trustSelf", "knownTxids",
        "returnTXIDOnly", "noSend", "noSendChange", "sendWith", "randomizeOutputs")}
    for k, v in over.items():
        o[k] = v
    return some({"$": "CreateActionOptions", **o})


def sign_opts(**over):
    o = {k: {"$": "None"} for k in ("acceptDelayedBroadcast", "returnTXIDOnly", "noSend", "sendWith")}
    o.update(over)
    return some({"$": "SignActionOptions", **o})


def out_req(sats, script_hex, basket=None, tags=None):
    return {
        "$": "CreateActionOutput",
        "lockingScript": script_hex,
        "satoshis": u64j(sats),
        "outputDescription": "w3e payment output desc",
        "basket": some(basket) if basket else {"$": "None"},
        "customInstructions": {"$": "None"},
        "tags": some(list(tags)) if tags else {"$": "None"},
    }


def in_req(outpoint, unlock=None, length=None, seq=None):
    # unlock/length/seq: None means absent; otherwise the raw value (hex str / int)
    return {
        "$": "CreateActionInput",
        "outpoint": outpoint,
        "inputDescription": "w3e input source desc",
        "unlockingScript": some(unlock) if unlock is not None else {"$": "None"},
        "unlockingScriptLength": some(length) if length is not None else {"$": "None"},
        "sequenceNumber": some(seq) if seq is not None else {"$": "None"},
    }


def create_req(outputs=None, inputs=None, input_beef=None, version=2, locktime=0,
               options=None, description="w3e create action payment"):
    return {
        "$": "ReqCreateAction",
        "args": {
            "$": "CreateActionArgs",
            "description": description,
            "inputBEEF": some(list(input_beef)) if input_beef is not None else {"$": "None"},
            "inputs": some(inputs) if inputs is not None else {"$": "None"},
            "outputs": some(outputs) if outputs is not None else {"$": "None"},
            "lockTime": some(locktime) if locktime is not None else {"$": "None"},
            "version": some(version) if version is not None else {"$": "None"},
            "labels": {"$": "None"},
            "options": options if options is not None else {"$": "None"},
        },
    }


def spend_entry(idx, unlock_hex, seq=None):
    return {"$": "SpendsEntry", "index": idx,
            "spend": {"$": "SignActionSpend", "unlockingScript": unlock_hex,
                      "sequenceNumber": some(seq) if seq is not None else {"$": "None"}}}


def sign_req(spends, reference, options=None):
    return {"$": "ReqSignAction", "args": {
        "$": "SignActionArgs", "spends": spends, "reference": reference,
        "options": options if options is not None else {"$": "None"}}}


def abort_req(reference):
    return {"$": "ReqAbortAction", "args": {"$": "AbortActionArgs", "reference": reference}}


def draft_ctx(ref: bytes, draft_tx: bytes, sources, reserved, new_outputs):
    """sources: [(txid_hex_wire, tx_bytes)]; reserved: [(wire_hex, vout)];
    new_outputs: [(index, basket, [tags])]"""
    return {
        "reference_hex": ref.hex(),
        "draft_tx_hex": draft_tx.hex(),
        "source_txs_hex": [{"txid_hex": t, "tx_hex": tx.hex()} for t, tx in sources],
        "reserved": [{"txid_hex": t, "vout": v} for t, v in reserved],
        "new_outputs": [{"index": i, "basket": b, "tags": tg} for i, b, tg in new_outputs],
    }


def tracked(w: Witness, vout, basket="savings", tags=("seed",)):
    sats, script = w.parent_outputs[vout]
    return {"txid_hex": w.parent_wire.hex(), "vout": vout, "satoshis": sats,
            "locking_script_hex": script.hex(), "basket": basket, "tags": list(tags)}


# --------------------------------------------------------------------------
# Python state model for expected post-state summaries (driver format)
# --------------------------------------------------------------------------
def fmt_outputs(outs):
    return [{"satoshis": str(s), "script": scr.hex()} for s, scr in outs]


def tracked_summary(w: Witness, vout, basket="savings", tags=("seed",), status="Unspent"):
    sats, script = w.parent_outputs[vout]
    return {"outpoint": f"{w.parent_wire.hex()}.{vout}", "satoshis": str(sats),
            "locking_script": script.hex(), "basket": basket, "tags": list(tags), "status": status}


class MState:
    def __init__(self, outputs):
        self.drafts = []
        self.outputs = [dict(o) for o in outputs]
        self.released = []
        self.no_send = []

    def clone(self):
        m = MState([])
        m.drafts = json.loads(json.dumps(self.drafts))
        m.outputs = json.loads(json.dumps(self.outputs))
        m.released = list(self.released)
        m.no_send = list(self.no_send)
        return m

    def summary(self):
        return json.loads(json.dumps({"drafts": self.drafts, "released": self.released,
                "outputs": self.outputs, "no_send_txids": self.no_send}))

    def create(self, ref_hex, reserved_ops, tx_outputs):
        self.drafts.append({"ref": ref_hex, "state": "Pending",
                            "reserved": list(reserved_ops), "tx_outputs": fmt_outputs(tx_outputs)})
        for o in self.outputs:
            if o["outpoint"] in reserved_ops:
                o["status"] = f"Reserved:{ref_hex}"

    def sign(self, ref_hex, signed_outputs, input_ops, new_specs, signed_wire_hex,
             event="Broadcast", send_with_wires=()):
        for d in self.drafts:
            if d["ref"] == ref_hex:
                d["state"] = "Signed"
                d["tx_outputs"] = fmt_outputs(signed_outputs)
                spent = list(dict.fromkeys(list(d["reserved"]) + list(input_ops)))
                break
        else:
            spent = list(input_ops)
        for o in self.outputs:
            if o["outpoint"] in spent:
                o["status"] = "Spent"
        for idx, basket, tags in new_specs:
            sats, scr = signed_outputs[idx]
            self.outputs.append({"outpoint": f"{signed_wire_hex}.{idx}", "satoshis": str(sats),
                                 "locking_script": scr.hex(), "basket": basket,
                                 "tags": list(tags), "status": "Unspent"})
        if event == "NoSend":
            self.no_send.append(signed_wire_hex)
        elif event == "SendWith":
            self.no_send = [t for t in self.no_send if t not in send_with_wires]

    def abort(self, ref_hex):
        for d in self.drafts:
            if d["ref"] == ref_hex:
                d["state"] = "Aborted"
                d["reserved"] = []
        self.released.append(ref_hex)
        for o in self.outputs:
            if o["status"] == f"Reserved:{ref_hex}":
                o["status"] = "Unspent"


def refb(label: str) -> bytes:
    return f"w3e-{label}".encode()


def op(w: Witness, vout) -> str:
    return f"{w.parent_wire.hex()}.{vout}"


def disp(w: Witness, vout) -> str:
    return f"{w.parent_display}.{vout}"


def b64(bs: bytes) -> str:
    return base64.b64encode(bs).decode()


# expected-step builders ------------------------------------------------------
def exp_signable(ref: bytes, draft_tx: bytes, post, tx_contains=None):
    e = {"response": {"kind": "RespCreateAction", "error_code": None, "txid": None,
                      "tx_present": True, "signable_present": True, "reference": b64(ref),
                      "aborted": None},
         "events": [], "post": post}
    if tx_contains is not None:
        e["tx_contains"] = tx_contains
    else:
        e["tx_hex"] = atomic_txonly(draft_tx)
    return e


def exp_error(code, post):
    return {"response": {"kind": "RespError", "error_code": code, "txid": None,
                         "tx_present": False, "signable_present": False, "reference": None,
                         "aborted": None},
            "events": [], "post": post}


def exp_create_ok(txid_disp, post, events, tx_contains):
    return {"response": {"kind": "RespCreateAction", "error_code": None, "txid": txid_disp,
                         "tx_present": True, "signable_present": False, "reference": None,
                         "aborted": None},
            "tx_contains": tx_contains, "events": events, "post": post}


def exp_create_txidonly(txid_disp, post, events):
    return {"response": {"kind": "RespCreateAction", "error_code": None, "txid": txid_disp,
                         "tx_present": False, "signable_present": False, "reference": None,
                         "aborted": None},
            "events": events, "post": post}


def exp_sign_ok(txid_disp, post, events, tx_contains):
    return {"response": {"kind": "RespSignAction", "error_code": None, "txid": txid_disp,
                         "tx_present": True, "signable_present": False, "reference": None,
                         "aborted": None},
            "tx_contains": tx_contains, "events": events, "post": post}


def exp_sign_txidonly(txid_disp, post, events):
    return {"response": {"kind": "RespSignAction", "error_code": None, "txid": txid_disp,
                         "tx_present": False, "signable_present": False, "reference": None,
                         "aborted": None},
            "events": events, "post": post}


def exp_abort_ok(post):
    return {"response": {"kind": "RespAbortAction", "error_code": None, "txid": None,
                         "tx_present": False, "signable_present": False, "reference": None,
                         "aborted": True},
            "events": [], "post": post}


# row assembly ---------------------------------------------------------------
PIN = "ReferenceRepos/BRCs/wallet/0100.md@103d3157"
rows_by_card = {f"E{i:02d}": [] for i in range(1, 13)}


def add(card, slug, steps, reqs, lines, ctx=None, cap="trace", inp=None, expected=None):
    cid = f"W3-{card}"
    row = {"id": f"w3e-{card.lower()}-{slug}", "card": cid, "scenario": slug,
           "source": f"{PIN} {lines} reqs={','.join(reqs)} (fresh E witness)", "capability": cap}
    if ctx is not None:
        row["ctx"] = ctx
    if cap == "trace":
        row["steps"] = steps
    else:
        row["input"] = inp
        row["expected"] = expected
    rows_by_card[card].append(row)


def step(name, ctx, request, expect):
    return {"name": name, "ctx": ctx, "request": request, "expect": expect}


def ctx_draft(w, ref, draft_tx, new_outputs=( (0, "savings", ["pay"]),), sources=None, reserved=None):
    if sources is None:
        sources = [(w.parent_wire.hex(), w.parent_tx)]
    if reserved is None:
        reserved = [(w.parent_wire.hex(), v) for v in range(len(w.parent_outputs))][:1]
    return {"chain_view": w.chain_view,
            "pending_draft": draft_ctx(ref, draft_tx, sources, reserved, list(new_outputs))}


def ctx_funding(w):
    return {"chain_view": w.chain_view, "funding_beef_hex": w.beef.hex()}


def init_state_A():
    return MState([tracked_summary(A, 0)]), {"tracked_outputs": [tracked(A, 0)]}


def create_deferred_A(slug_ref, req, draft=None):
    """returns (ctx, ref, post_after) for a signable create of A draft"""
    d = dA if draft is None else draft
    st, _ = init_state_A()
    st.create(slug_ref.hex(), [op(A, 0)], d["outputs"])
    return ctx_draft(A, slug_ref, d["draft_tx"]), st


REQ_CREATE = "BRC-0100-R021"
REQ_SIGN = "BRC-0100-R022"
REQ_ABORT = "BRC-0100-R023"
REQ_VAL = "BRC-0100-R018"
LINES_CREATE = "L658-740"
LINES_SIGN = "L742-783"
LINES_ABORT = "L785-798"
LINES_VAL = "L312-331"

# ==========================================================================
# E01 requested script vs altered draft script
# ==========================================================================
SCRIPT_A = A_PAY[1].hex()
for slug, script, note in [
    ("anchor-exact", SCRIPT_A, "ok"),
    ("uppercase-exact", SCRIPT_A.upper(), "ok"),
    ("first-byte-altered", "77" + SCRIPT_A[2:], "mismatch"),
    ("last-byte-altered", SCRIPT_A[:-2] + "ad", "mismatch"),
    ("middle-byte-altered", SCRIPT_A[:20] + "00" + SCRIPT_A[22:], "mismatch"),
    ("op-true-script", "51", "mismatch"),
    ("empty-script", "", "mismatch"),
    ("truncated-script", SCRIPT_A[:38], "mismatch"),
    ("extended-script", SCRIPT_A + "00", "mismatch"),
]:
    ref = refb(f"e01-{slug}")
    if note == "ok":
        _, post = create_deferred_A(ref, None)
        exp = exp_signable(ref, dA["draft_tx"], post.summary())
    else:
        st0, _ = init_state_A()
        exp = exp_error("ERR_DRAFT_MISMATCH", st0.summary())
    req = create_req(outputs=[out_req(6100, script)])
    add("E01", slug, [step("create", ctx_draft(A, ref, dA["draft_tx"]), req, exp)],
        [REQ_CREATE], LINES_CREATE, ctx={"tracked_outputs": [tracked(A, 0)]})

# descriptive fields do not change the tx match; version/lockTime do
ref = refb("e01-desc-fields")
_, post = create_deferred_A(ref, None)
req = create_req(outputs=[out_req(6100, SCRIPT_A, basket="savings", tags=["pay"])])
add("E01", "anchor-desc-fields-differ", [step("create", ctx_draft(A, ref, dA["draft_tx"]), req,
    exp_signable(ref, dA["draft_tx"], post.summary()))], [REQ_CREATE], LINES_CREATE,
    ctx={"tracked_outputs": [tracked(A, 0)]})

for slug, kw in [("version-mismatch", {"version": 1}), ("locktime-mismatch", {"locktime": 1})]:
    ref = refb(f"e01-{slug}")
    st0, _ = init_state_A()
    req = create_req(outputs=[out_req(6100, SCRIPT_A)], **kw)
    add("E01", slug, [step("create", ctx_draft(A, ref, dA["draft_tx"]), req,
        exp_error("ERR_DRAFT_MISMATCH", st0.summary()))], [REQ_CREATE], LINES_CREATE,
        ctx={"tracked_outputs": [tracked(A, 0)]})

ref = refb("e01-version-absent")
_, post = create_deferred_A(ref, None)
req = create_req(outputs=[out_req(6100, SCRIPT_A)], version=None)
add("E01", "version-absent", [step("create", ctx_draft(A, ref, dA["draft_tx"]), req,
    exp_signable(ref, dA["draft_tx"], post.summary()))], [REQ_CREATE], LINES_CREATE,
    ctx={"tracked_outputs": [tracked(A, 0)]})

# ==========================================================================
# E02 requested satoshis vs altered draft value
# ==========================================================================
for slug, sats, ok in [
    ("anchor-exact", 6100, True), ("minus-one", 6099, False), ("plus-one", 6101, False),
    ("one-sat", 1, False), ("max-valid-mismatch", 2100000000000000, False),
]:
    ref = refb(f"e02-{slug}")
    if ok:
        _, post = create_deferred_A(ref, None)
        exp = exp_signable(ref, dA["draft_tx"], post.summary())
    else:
        st0, _ = init_state_A()
        exp = exp_error("ERR_DRAFT_MISMATCH", st0.summary())
    req = create_req(outputs=[out_req(sats, SCRIPT_A)])
    add("E02", slug, [step("create", ctx_draft(A, ref, dA["draft_tx"]), req, exp)],
        [REQ_CREATE], LINES_CREATE, ctx={"tracked_outputs": [tracked(A, 0)]})

for slug, sats in [("zero-invalid", 0), ("above-max-invalid", 2100000000000001),
                   ("u64max-invalid", 18446744073709551615)]:
    ref = refb(f"e02-{slug}")
    st0, _ = init_state_A()
    req = create_req(outputs=[out_req(sats, SCRIPT_A)])
    add("E02", slug, [step("create", ctx_draft(A, ref, dA["draft_tx"]), req,
        exp_error("ERR_INVALID_ARGS", st0.summary()))], [REQ_CREATE, REQ_VAL], LINES_CREATE,
        ctx={"tracked_outputs": [tracked(A, 0)]})

# two-output draft: second value exact vs altered
CHG_SCRIPT = A_CHG[1].hex()
for slug, chg_sats, ok in [("change-exact", 500, True), ("change-plus-one", 501, False)]:
    ref = refb(f"e02-{slug}")
    if ok:
        st, _ = init_state_A()
        st.create(ref.hex(), [op(A, 0)], dA2["outputs"])
        exp = exp_signable(ref, dA2["draft_tx"], st.summary())
    else:
        st0, _ = init_state_A()
        exp = exp_error("ERR_DRAFT_MISMATCH", st0.summary())
    req = create_req(outputs=[out_req(6100, SCRIPT_A), out_req(chg_sats, CHG_SCRIPT)])
    add("E02", slug, [step("create", ctx_draft(A, ref, dA2["draft_tx"],
        new_outputs=((0, "savings", ["pay"]), (1, "savings", ["change"]))), req, exp)],
        [REQ_CREATE], LINES_CREATE, ctx={"tracked_outputs": [tracked(A, 0)]})

# ==========================================================================
# E03 missing / duplicated / reordered outputs + ordering options
# (local policy: requested outputs are subsequence requirements; the wallet
#  may add change outputs. randomizeOutputs=false keeps requested order.)
# ==========================================================================
def e03_row(slug, req_outputs, draft, draft_outs_specs, randomize, ok):
    ref = refb(f"e03-{slug}")
    ctx = ctx_draft(A, ref, draft["draft_tx"], new_outputs=draft_outs_specs)
    if ok:
        st, _ = init_state_A()
        st.create(ref.hex(), [op(A, 0)], draft["outputs"])
        exp = exp_signable(ref, draft["draft_tx"], st.summary())
    else:
        st0, _ = init_state_A()
        exp = exp_error("ERR_DRAFT_MISMATCH", st0.summary())
    options = None
    if randomize is not None:
        options = opts(randomizeOutputs=some(randomize))
    req = create_req(outputs=req_outputs, options=options)
    add("E03", slug, [step("create", ctx, req, exp)], [REQ_CREATE], LINES_CREATE,
        ctx={"tracked_outputs": [tracked(A, 0)]})


SPEC1 = ((0, "savings", ["pay"]),)
SPEC2 = ((0, "savings", ["pay"]), (1, "savings", ["change"]))
PAY = out_req(6100, SCRIPT_A)
CHG = out_req(500, CHG_SCRIPT)
e03_row("anchor-single", [PAY], dA, SPEC1, None, True)
e03_row("extra-change-in-draft", [PAY], dA2, SPEC2, None, True)
e03_row("empty-requested-outputs", [], dA, SPEC1, None, True)
e03_row("absent-requested-outputs", None, dA, SPEC1, None, True)
e03_row("duplicate-requested", [PAY, PAY], dA, SPEC1, None, False)
e03_row("ordered-preserved", [PAY, CHG], dA2, SPEC2, False, True)
e03_row("ordered-reversed-request", [CHG, PAY], dA2, SPEC2, False, False)
e03_row("unordered-reversed-request", [CHG, PAY], dA2, SPEC2, None, True)
e03_row("randomize-true-reversed", [CHG, PAY], dA2, SPEC2, True, True)
e03_row("ordered-single-subsequence", [PAY], dA2, SPEC2, False, True)
e03_row("ordered-change-only-subsequence", [CHG], dA2, SPEC2, False, True)
e03_row("missing-requested-output", [out_req(6100, "51")], dA2, SPEC2, None, False)
e03_row("third-duplicate-change", [PAY, CHG, CHG], dA2, SPEC2, None, False)
e03_row("draft-reordered-ordered", [PAY, CHG], dA2, SPEC2, False, True)  # placeholder replaced below
rows_by_card["E03"].pop()  # draft-reordered needs a reordered draft tx (below)

dA2r = make_draft(A, [(0,)], [A_CHG, A_PAY], [41])
ref = refb("e03-draft-reordered")
ctx = ctx_draft(A, ref, dA2r["draft_tx"], new_outputs=((0, "savings", ["change"]), (1, "savings", ["pay"])))
st0, _ = init_state_A()
req = create_req(outputs=[PAY, CHG], options=opts(randomizeOutputs=some(False)))
add("E03", "draft-reordered-ordered", [step("create", ctx, req,
    exp_error("ERR_DRAFT_MISMATCH", st0.summary()))], [REQ_CREATE], LINES_CREATE,
    ctx={"tracked_outputs": [tracked(A, 0)]})

# ==========================================================================
# E04 explicit outpoint vs substituted draft input
# ==========================================================================
def e04_row(slug, inputs, ok):
    ref = refb(f"e04-{slug}")
    if ok:
        _, post = create_deferred_A(ref, None)
        exp = exp_signable(ref, dA["draft_tx"], post.summary())
    else:
        st0, _ = init_state_A()
        exp = exp_error("ERR_DRAFT_MISMATCH", st0.summary())
    req = create_req(outputs=[PAY], inputs=inputs)
    add("E04", slug, [step("create", ctx_draft(A, ref, dA["draft_tx"]), req, exp)],
        [REQ_CREATE], LINES_CREATE, ctx={"tracked_outputs": [tracked(A, 0)]})


e04_row("anchor-exact-outpoint", [in_req(disp(A, 0), length=LEN_A, seq=4294967295)], True)
e04_row("wrong-vout", [in_req(disp(A, 1), length=LEN_A, seq=4294967295)], False)
e04_row("wrong-txid", [in_req("00" * 32 + ".0", length=LEN_A, seq=4294967295)], False)
e04_row("wrong-sequence", [in_req(disp(A, 0), length=LEN_A, seq=0)], False)
e04_row("sequence-absent", [in_req(disp(A, 0), length=LEN_A)], True)
e04_row("unlock-vs-empty-draft", [in_req(disp(A, 0), unlock=UNLOCK_A)], False)
e04_row("duplicate-input", [in_req(disp(A, 0), length=LEN_A), in_req(disp(A, 0), length=LEN_A)], False)
e04_row("empty-inputs-list", [], True)
e04_row("uppercase-outpoint", [in_req(disp(A, 0).upper(), length=LEN_A)], True)

# ==========================================================================
# E05 supplied previous transaction vs actual parent and output index
# ==========================================================================
def e05_sign_trace(slug, sources, draft, unlock_hex, ref_label, expect_sign_ok=False):
    ref = refb(ref_label)
    ctx = ctx_draft(C, ref, draft["draft_tx"], sources=sources,
                    reserved=[(C.parent_wire.hex(), draft["inputs"][0][1])],
                    new_outputs=((0, "savings", ["c-out"]),))
    st, _ = MState([tracked_summary(C, 0), tracked_summary(C, 1)]), None
    st.create(ref.hex(), [f"{C.parent_wire.hex()}.{draft['inputs'][0][1]}"], draft["outputs"])
    post_create = st.summary()
    req_create = create_req(outputs=[out_req(draft["outputs"][0][0], draft["outputs"][0][1].hex())],
                            options=opts(signAndProcess=some(False)))
    steps = [step("create", ctx, req_create, exp_signable(ref, draft["draft_tx"], post_create))]
    tracked_ctx = {"tracked_outputs": [tracked(C, 0), tracked(C, 1)]}
    if expect_sign_ok:
        st.sign(ref.hex(), draft["outputs"], [f"{C.parent_wire.hex()}.{draft['inputs'][0][1]}"],
                [(0, "savings", ["c-out"])], draft["signed_wire"])
        exp = exp_sign_ok(draft["signed_txid_display"], st.summary(),
                          [f"Broadcast:{draft['signed_wire']}"],
                          [draft["signed_tx"].hex(), C.parent_tx.hex()])
    else:
        exp = exp_error("ERR_SIGN_ACTION", post_create)
    steps.append(step("sign", ctx_funding(C),
                      sign_req([spend_entry(0, unlock_hex)], {"$refFrom": "create"}), exp))
    if expect_sign_ok:
        steps.append(step("abort-after-sign", {"chain_view": C.chain_view},
                          abort_req({"$refFrom": "create"}),
                          exp_error("ERR_ABORT_ACTION", st.summary())))
    add("E05", slug, steps, [REQ_CREATE, REQ_SIGN], LINES_CREATE + " " + LINES_SIGN, ctx=tracked_ctx)


srcC = [(C.parent_wire.hex(), C.parent_tx)]
e05_sign_trace("anchor-index1", srcC, dC1, UNLOCK_C1_ONLY, "e05-anchor", expect_sign_ok=True)

bad_txid = bytes([C.parent_wire[0] ^ 1]) + C.parent_wire[1:]
e05_sign_trace("source-txid-altered", [(bad_txid.hex(), C.parent_tx)], dC1, UNLOCK_C1_ONLY, "e05-txid")

e05_sign_trace("source-tx-other-parent", [(C.parent_wire.hex(), A.parent_tx)], dC1, UNLOCK_C1_ONLY, "e05-other")

# draft input vout=2 (parent has outputs 0,1 only)
dCbad_inputs = [(C.parent_wire, 2, b"", 0xFFFFFFFF)]
dCbad = {"inputs": dCbad_inputs, "outputs": [C_OUT0],
         "draft_tx": raw_tx(dCbad_inputs, [C_OUT0])}
e05_sign_trace("draft-vout-out-of-range", srcC, dCbad, UNLOCK_C1_ONLY, "e05-vout2")

# swapped-outputs supplied prev tx (same scripts/sats, reversed order)
parentCswap = raw_tx([(bytes(32), 0xFFFFFFFF, bytes.fromhex("0101"), 0xFFFFFFFF)],
                     [C.parent_outputs[1], C.parent_outputs[0]])
e05_sign_trace("source-outputs-swapped", [(C.parent_wire.hex(), parentCswap)], dC1, UNLOCK_C1_ONLY, "e05-swap")

# signer key for output 0 applied to the input spending output 1
unlock_wrongkey = p2pkh_unlock(41, dC1["inputs"], dC1["outputs"], 0, C.parent_outputs[1]).hex()
e05_sign_trace("wrong-key-for-index", srcC, dC1, unlock_wrongkey, "e05-wrongkey")

# one-step: wrong inputBEEF (valid BEEF for parent A) for a draft spending C:1
ref = refb("e05-wrong-beef")
st0 = MState([tracked_summary(C, 0), tracked_summary(C, 1)])
ctx = ctx_draft(C, ref, dC1["signed_tx"], sources=srcC,
                reserved=[(C.parent_wire.hex(), 1)], new_outputs=((0, "savings", ["c-out"]),))
req = create_req(outputs=[out_req(C_OUT0[0], C_OUT0[1].hex())], input_beef=A.beef)
add("E05", "one-step-wrong-inputbeef", [step("create", ctx, req,
    exp_error("ERR_CREATE_ACTION", st0.summary()))], [REQ_CREATE], LINES_CREATE,
    ctx={"tracked_outputs": [tracked(C, 0), tracked(C, 1)]})

# one-step anchor with correct inputBEEF for index 1
ref = refb("e05-correct-beef")
st = MState([tracked_summary(C, 0), tracked_summary(C, 1)])
st.create(ref.hex(), [op(C, 1)], dC1["outputs"])
st.sign(ref.hex(), dC1["outputs"], [op(C, 1)], [(0, "savings", ["c-out"])], dC1["signed_wire"])
ctx = ctx_draft(C, ref, dC1["signed_tx"], sources=srcC,
                reserved=[(C.parent_wire.hex(), 1)], new_outputs=((0, "savings", ["c-out"]),))
req = create_req(outputs=[out_req(C_OUT0[0], C_OUT0[1].hex())], input_beef=C.beef)
add("E05", "one-step-correct-inputbeef", [step("create", ctx, req,
    exp_create_ok(dC1["signed_txid_display"], st.summary(), [f"Broadcast:{dC1['signed_wire']}"],
                  [dC1["signed_tx"].hex(), C.parent_tx.hex()]))],
    [REQ_CREATE], LINES_CREATE, ctx={"tracked_outputs": [tracked(C, 0), tracked(C, 1)]})

# ==========================================================================
# E06 unlocking script vs declared length / mutual exclusion
# ==========================================================================
def validate_row(slug, inp_entry, val):
    req = create_req(outputs=[PAY], inputs=[inp_entry])
    add("E06", slug, [], [REQ_CREATE, REQ_VAL], LINES_CREATE + " " + LINES_VAL,
        cap="validate_request", inp=req, expected={"value": val})


OP = disp(A, 0)
validate_row("v-unlock-only", in_req(OP, unlock=UNLOCK_A), "ok")
validate_row("v-length-only-anchor", in_req(OP, length=LEN_A), "ok")
validate_row("v-length-only-1", in_req(OP, length=1), "ok")
validate_row("v-length-only-max", in_req(OP, length=4294967295), "ok")
validate_row("v-neither", in_req(OP), "fail:Invalid")
validate_row("v-both-consistent", in_req(OP, unlock=UNLOCK_A, length=LEN_A), "fail:Invalid")
validate_row("v-both-inconsistent", in_req(OP, unlock=UNLOCK_A, length=LEN_A - 1), "fail:Invalid")
validate_row("v-both-consistent-short", in_req(OP, unlock="51", length=1), "fail:Invalid")
validate_row("v-length-zero", in_req(OP, length=0), "fail:Invalid")
validate_row("v-unlock-odd-hex", in_req(OP, unlock="5"), "fail:Invalid")
validate_row("v-unlock-bad-hex", in_req(OP, unlock="zz"), "fail:Invalid")
validate_row("v-unlock-empty", in_req(OP, unlock=""), "ok")
validate_row("v-both-empty-script-len1", in_req(OP, unlock="", length=1), "fail:Invalid")


def validate_multi(slug, entries, val):
    req = create_req(outputs=[PAY], inputs=entries)
    add("E06", slug, [], [REQ_CREATE, REQ_VAL], LINES_CREATE + " " + LINES_VAL,
        cap="validate_request", inp=req, expected={"value": val})


# One both-present input invalidates the whole multi-input request (local
# exclusivity policy); a valid script-only plus length-only pair stays ok.
validate_multi("v-multi-one-both-consistent",
               [in_req(OP, length=LEN_A), in_req(OP, unlock="51", length=1)], "fail:Invalid")
validate_multi("v-multi-valid-forms",
               [in_req(OP, unlock="51"), in_req(OP, length=2)], "ok")

def e06_engine(slug, inputs, options, ok, err=None):
    ref = refb(f"e06-{slug}")
    if ok:
        _, post = create_deferred_A(ref, None)
        exp = exp_signable(ref, dA["draft_tx"], post.summary())
    else:
        st0, _ = init_state_A()
        exp = exp_error(err, st0.summary())
    req = create_req(outputs=[PAY], inputs=inputs, options=options)
    add("E06", slug, [step("create", ctx_draft(A, ref, dA["draft_tx"]), req, exp)],
        [REQ_CREATE], LINES_CREATE, ctx={"tracked_outputs": [tracked(A, 0)]})


e06_engine("eng-length-only-defer", [in_req(OP, length=LEN_A)], None, True)
e06_engine("eng-length-only-signprocess-true", [in_req(OP, length=LEN_A)],
           opts(signAndProcess=some(True)), True)
e06_engine("eng-length-wrong-value-defer", [in_req(OP, length=LEN_A - 1)], None, True)
e06_engine("eng-length-zero-invalid", [in_req(OP, length=0)], None, False, err="ERR_INVALID_ARGS")
e06_engine("eng-both-consistent-invalid", [in_req(OP, unlock="51", length=1)], None, False, err="ERR_INVALID_ARGS")

# ==========================================================================
# E07 one-step creation
# ==========================================================================
def one_step_row(card, slug, w, d, draft_tx, req_extra, unlocks_ok=True, txid_only=False,
                 no_send=False, expected_error=None):
    ref = refb(f"{card.lower()}-{slug}")
    st = MState([tracked_summary(w, 0)])
    ctx = ctx_draft(w, ref, draft_tx)
    req = create_req(outputs=[out_req(d["outputs"][0][0], d["outputs"][0][1].hex())],
                     input_beef=w.beef, **req_extra)
    if expected_error:
        exp = exp_error(expected_error, st.summary())
    else:
        st.create(ref.hex(), [op(w, 0)], d["outputs"])
        st.sign(ref.hex(), d["outputs"], [op(w, 0)], [(0, "savings", ["pay"])], d["signed_wire"],
                event="NoSend" if no_send else "Broadcast")
        ev = [f"{'NoSend' if no_send else 'Broadcast'}:{d['signed_wire']}"]
        if txid_only:
            exp = exp_create_txidonly(d["signed_txid_display"], st.summary(), ev)
        else:
            exp = exp_create_ok(d["signed_txid_display"], st.summary(), ev,
                                [d["signed_tx"].hex(), w.parent_tx.hex()])
    add(card, slug, [step("create", ctx, req, exp)], [REQ_CREATE], LINES_CREATE,
        ctx={"tracked_outputs": [tracked(w, 0)]})


one_step_row("E07", "anchor-absent-opts", A, dA, dA["signed_tx"], {})
one_step_row("E07", "signandprocess-true", A, dA, dA["signed_tx"], {"options": opts(signAndProcess=some(True))})
one_step_row("E07", "returntxidonly", A, dA, dA["signed_tx"],
             {"options": opts(returnTXIDOnly=some(True))}, txid_only=True)
one_step_row("E07", "nosend", A, dA, dA["signed_tx"], {"options": opts(noSend=some(True))}, no_send=True)
one_step_row("E07", "witness-b-anchor", B, dB, dB["signed_tx"], {})
one_step_row("E07", "witness-b-delayed-true", B, dB, dB["signed_tx"],
             {"options": opts(signAndProcess=some(True), acceptDelayedBroadcast=some(True))})

# tampered signature inside the prepared signed draft
bad_unlock = bytes.fromhex(UNLOCK_A_BAD)
tamper_tx = raw_tx([(A.parent_wire, 0, bad_unlock, 0xFFFFFFFF)], dA["outputs"])
one_step_row("E07", "tampered-draft-signature", A, dA, tamper_tx, {}, expected_error="ERR_SIGN_ACTION")

# unsigned draft without signAndProcess=false: deferred, not one-step
ref = refb("e07-unsigned-deferred")
st, _ = init_state_A()
st.create(ref.hex(), [op(A, 0)], dA["outputs"])
ctx = ctx_draft(A, ref, dA["draft_tx"])
req = create_req(outputs=[PAY], input_beef=A.beef)
add("E07", "unsigned-draft-deferred", [step("create", ctx, req,
    exp_signable(ref, dA["draft_tx"], st.summary(), tx_contains=[dA["draft_tx"].hex(), A.parent_tx.hex()]))],
    [REQ_CREATE], LINES_CREATE, ctx={"tracked_outputs": [tracked(A, 0)]})

# ==========================================================================
# E08 two-step creation, signAndProcess disabled
# ==========================================================================
def two_step(card, slug, w, d, create_kwargs, unlock_hex, new_spec=(0, "savings", ["pay"])):
    ref = refb(f"{card.lower()}-{slug}")
    st = MState([tracked_summary(w, 0)])
    ctx = ctx_draft(w, ref, d["draft_tx"], new_outputs=(new_spec,))
    st.create(ref.hex(), [op(w, 0)], d["outputs"])
    post_create = st.summary()
    cont = [d["draft_tx"].hex(), w.parent_tx.hex()] if create_kwargs.get("input_beef") is not None else None
    exp_create = exp_signable(ref, d["draft_tx"], post_create, tx_contains=cont)
    st.sign(ref.hex(), d["outputs"], [op(w, 0)], [new_spec], d["signed_wire"])
    exp_sign = exp_sign_ok(d["signed_txid_display"], st.summary(),
                           [f"Broadcast:{d['signed_wire']}"],
                           [d["signed_tx"].hex(), w.parent_tx.hex()])
    req_create = create_req(outputs=[out_req(d["outputs"][0][0], d["outputs"][0][1].hex())], **create_kwargs)
    steps = [step("create", ctx, req_create, exp_create),
             step("sign", ctx_funding(w),
                  sign_req([spend_entry(0, unlock_hex)], {"$refFrom": "create"}), exp_sign),
             step("sign-again-consumed", ctx_funding(w),
                  sign_req([spend_entry(0, unlock_hex)], {"$refFrom": "create"}),
                  exp_error("ERR_SIGN_ACTION", st.summary()))]
    add(card, slug, steps, [REQ_CREATE, REQ_SIGN], LINES_CREATE + " " + LINES_SIGN,
        ctx={"tracked_outputs": [tracked(w, 0)]})


two_step("E08", "anchor-disabled-then-sign", A, dA,
         {"options": opts(signAndProcess=some(False)), "input_beef": A.beef}, UNLOCK_A)
two_step("E08", "signed-draft-still-deferred", A, dA,
         {"options": opts(signAndProcess=some(False)), "input_beef": A.beef}, UNLOCK_A)
# fix previous row: draft must be the signed tx for that scenario
rows_by_card["E08"].pop()
ref = refb("e08-signed-draft-still-deferred")
st = MState([tracked_summary(A, 0)])
ctx = ctx_draft(A, ref, dA["signed_tx"])
st.create(ref.hex(), [op(A, 0)], dA["outputs"])
exp_create = exp_signable(ref, dA["signed_tx"], st.summary(),
                          tx_contains=[dA["signed_tx"].hex(), A.parent_tx.hex()])
st.sign(ref.hex(), dA["outputs"], [op(A, 0)], [(0, "savings", ["pay"])], dA["signed_wire"])
exp_sign = exp_sign_ok(dA["signed_txid_display"], st.summary(), [f"Broadcast:{dA['signed_wire']}"],
                       [dA["signed_tx"].hex(), A.parent_tx.hex()])
req_create = create_req(outputs=[PAY], input_beef=A.beef, options=opts(signAndProcess=some(False)))
add("E08", "signed-draft-still-deferred",
    [step("create", ctx, req_create, exp_create),
     step("sign", ctx_funding(A), sign_req([spend_entry(0, UNLOCK_A)], {"$refFrom": "create"}), exp_sign),
     step("sign-again-consumed", ctx_funding(A), sign_req([spend_entry(0, UNLOCK_A)], {"$refFrom": "create"}),
          exp_error("ERR_SIGN_ACTION", st.summary()))],
    [REQ_CREATE, REQ_SIGN], LINES_CREATE + " " + LINES_SIGN, ctx={"tracked_outputs": [tracked(A, 0)]})

two_step("E08", "length-only-defers", A, dA,
         {"inputs": [in_req(OP, length=LEN_A)]}, UNLOCK_A)
two_step("E08", "unsigned-no-opts-defers", A, dA, {}, UNLOCK_A)
two_step("E08", "length-defers-despite-signprocess-true", A, dA,
         {"inputs": [in_req(OP, length=LEN_A)], "options": opts(signAndProcess=some(True))}, UNLOCK_A)
two_step("E08", "witness-b-two-step", B, dB,
         {"options": opts(signAndProcess=some(False)), "input_beef": B.beef}, UNLOCK_B)

# ==========================================================================
# E09 altered / unknown / aborted / consumed references
# ==========================================================================
def e09_trace(slug, build):
    ref = refb(f"e09-{slug}")
    st = MState([tracked_summary(A, 0)])
    ctx = ctx_draft(A, ref, dA["draft_tx"])
    st.create(ref.hex(), [op(A, 0)], dA["outputs"])
    steps = build(ref, st.clone())
    steps.insert(0, step("create", ctx,
                         create_req(outputs=[PAY], options=opts(signAndProcess=some(False))),
                         exp_signable(ref, dA["draft_tx"], st.summary())))
    add("E09", slug, steps, [REQ_SIGN, REQ_ABORT], LINES_SIGN + " " + LINES_ABORT,
        ctx={"tracked_outputs": [tracked(A, 0)]})


def sign_step(name, refval, exp, spends=None):
    return step(name, ctx_funding(A),
                sign_req(spends if spends is not None else [spend_entry(0, UNLOCK_A)], refval), exp)


def abort_step(name, refval, exp):
    return step(name, {"chain_view": A.chain_view}, abort_req(refval), exp)


def signed_post(st):
    st.sign(st.drafts[0]["ref"], dA["outputs"], [op(A, 0)], [(0, "savings", ["pay"])], dA["signed_wire"])
    return st.summary()


def ok_sign_exp(st):
    return exp_sign_ok(dA["signed_txid_display"], signed_post(st), [f"Broadcast:{dA['signed_wire']}"],
                       [dA["signed_tx"].hex(), A.parent_tx.hex()])


# unknown reference, single-step from initial state
st0, _ = init_state_A()
add("E09", "unknown-ref-sign", [sign_step("sign", b64(b"w3e-unknown-ref-1"),
    exp_error("ERR_SIGN_ACTION", st0.summary()))], [REQ_SIGN], LINES_SIGN,
    ctx={"tracked_outputs": [tracked(A, 0)]})
add("E09", "unknown-ref-abort", [abort_step("abort", b64(b"w3e-unknown-ref-2"),
    exp_error("ERR_ABORT_ACTION", st0.summary()))], [REQ_ABORT], LINES_ABORT,
    ctx={"tracked_outputs": [tracked(A, 0)]})

def b_alt(ref):
    b = bytearray(ref)
    b[-1] ^= 1
    return b64(bytes(b))


def _aborted_summary(ref):
    st, _ = init_state_A()
    st.create(ref.hex(), [op(A, 0)], dA["outputs"])
    st.abort(ref.hex())
    return st.summary()


def _signed_summary(ref):
    st, _ = init_state_A()
    st.create(ref.hex(), [op(A, 0)], dA["outputs"])
    st.sign(ref.hex(), dA["outputs"], [op(A, 0)], [(0, "savings", ["pay"])], dA["signed_wire"])
    return st.summary()


def _abort_post(st):
    st.abort(st.drafts[0]["ref"])
    return st.summary()


e09_trace("altered-ref-sign-then-valid", lambda ref, st: [
    sign_step("sign-altered", b_alt(ref), exp_error("ERR_SIGN_ACTION", st.summary())),
    sign_step("sign-valid", {"$refFrom": "create"}, ok_sign_exp(st.clone()))])

e09_trace("altered-ref-abort-then-valid", lambda ref, st: [
    abort_step("abort-altered", b_alt(ref), exp_error("ERR_ABORT_ACTION", st.summary())),
    abort_step("abort-valid", {"$refFrom": "create"}, exp_abort_ok(_abort_post(st)))])


e09_trace("sign-after-abort", lambda ref, st: [
    abort_step("abort", {"$refFrom": "create"}, exp_abort_ok(_abort_post(st.clone()))),
    # sign-after-abort needs the aborted post; rebuild expected from aborted state
    sign_step("sign-after", {"$refFrom": "create"}, exp_error("ERR_SIGN_ACTION", _aborted_summary(ref)))])


# fix sign-after-abort: abort step expectation must be the aborted summary
row = rows_by_card["E09"][-1]
row["steps"][1]["expect"] = exp_abort_ok(_aborted_summary(refb("e09-sign-after-abort")))

e09_trace("repeated-abort", lambda ref, st: [
    abort_step("abort1", {"$refFrom": "create"}, exp_abort_ok(_aborted_summary(ref))),
    abort_step("abort2", {"$refFrom": "create"}, exp_error("ERR_ABORT_ACTION", _aborted_summary(ref)))])

e09_trace("sign-consumed-ref", lambda ref, st: [
    sign_step("sign1", {"$refFrom": "create"}, ok_sign_exp(st.clone())),
    sign_step("sign2", {"$refFrom": "create"}, exp_error("ERR_SIGN_ACTION", _signed_summary(ref)))])


e09_trace("abort-after-sign", lambda ref, st: [
    sign_step("sign1", {"$refFrom": "create"}, ok_sign_exp(st.clone())),
    abort_step("abort-after", {"$refFrom": "create"}, exp_error("ERR_ABORT_ACTION", _signed_summary(ref)))])

add("E09", "invalid-b64-sign", [sign_step("sign", "%%%",
    exp_error("ERR_INVALID_ARGS", st0.summary()))], [REQ_SIGN, REQ_VAL], LINES_SIGN,
    ctx={"tracked_outputs": [tracked(A, 0)]})
add("E09", "empty-ref-abort", [abort_step("abort", "",
    exp_error("ERR_INVALID_ARGS", st0.summary()))], [REQ_ABORT, REQ_VAL], LINES_ABORT,
    ctx={"tracked_outputs": [tracked(A, 0)]})
add("E09", "short-b64-sign", [sign_step("sign", "abc",
    exp_error("ERR_INVALID_ARGS", st0.summary()))], [REQ_SIGN, REQ_VAL], LINES_SIGN,
    ctx={"tracked_outputs": [tracked(A, 0)]})

# ==========================================================================
# E10 partial / invalid unlocking updates, failure then valid retry
# ==========================================================================
def e10_trace(slug, bad_spends, draft=None, good_spends=None, w=None, d=None):
    w = A if w is None else w
    d = dA if d is None else d
    good_spends = [spend_entry(0, UNLOCK_A)] if good_spends is None else good_spends
    ref = refb(f"e10-{slug}")
    tracked_list = [tracked(w, i) for i in range(len(w.parent_outputs))]
    st = MState([tracked_summary(w, i) for i in range(len(w.parent_outputs))])
    reserved = [f"{w.parent_wire.hex()}.{inp[1]}" for inp in d["inputs"]]
    ctx = ctx_draft(w, ref, d["draft_tx"],
                    reserved=[(w.parent_wire.hex(), inp[1]) for inp in d["inputs"]],
                    new_outputs=tuple((i, "savings", ["pay"]) for i in range(len(d["outputs"]))))
    st.create(ref.hex(), reserved, d["outputs"])
    post_create = st.summary()
    req_create = create_req(
        outputs=[out_req(s, scr.hex()) for s, scr in d["outputs"]],
        options=opts(signAndProcess=some(False)))
    exp_create = exp_signable(ref, d["draft_tx"], post_create)
    st2 = st.clone()
    st2.sign(ref.hex(), d["outputs"], reserved,
             [(i, "savings", ["pay"]) for i in range(len(d["outputs"]))], d["signed_wire"])
    steps = [
        step("create", ctx, req_create, exp_create),
        step("sign-bad", ctx_funding(w),
             sign_req(bad_spends, {"$refFrom": "create"}), exp_error("ERR_SIGN_ACTION", post_create)),
        step("sign-good", ctx_funding(w),
             sign_req(good_spends, {"$refFrom": "create"}),
             exp_sign_ok(d["signed_txid_display"], st2.summary(), [f"Broadcast:{d['signed_wire']}"],
                         [d["signed_tx"].hex(), w.parent_tx.hex()])),
    ]
    add("E10", slug, steps, [REQ_SIGN], LINES_SIGN, ctx={"tracked_outputs": tracked_list})


e10_trace("tampered-sig-retry", [spend_entry(0, UNLOCK_A_BAD)])
e10_trace("wrong-pubkey-retry", [spend_entry(0, UNLOCK_A_WRONGPK)])
e10_trace("empty-unlock-retry", [spend_entry(0, "")])
e10_trace("wrong-index-retry", [spend_entry(1, UNLOCK_A)])
e10_trace("duplicate-spends-retry", [spend_entry(0, UNLOCK_A), spend_entry(0, UNLOCK_A)])
e10_trace("sequence-zero-retry", [spend_entry(0, UNLOCK_A, seq=0)])
e10_trace("partial-two-input", [spend_entry(0, UNLOCK_C0)], w=C, d=dCboth,
          good_spends=[spend_entry(0, UNLOCK_C0), spend_entry(1, UNLOCK_C1_BOTH)])
e10_trace("second-input-tampered-retry",
          [spend_entry(0, UNLOCK_C0), spend_entry(1, tamper(UNLOCK_C1_BOTH, 12))],
          w=C, d=dCboth,
          good_spends=[spend_entry(0, UNLOCK_C0), spend_entry(1, UNLOCK_C1_BOTH)])

# ==========================================================================
# E11 abort releases only its own reservation
# ==========================================================================
def c_ctx(ref, draft, vout, basket_tags):
    return ctx_draft(C, ref, draft["draft_tx"], reserved=[(C.parent_wire.hex(), vout)],
                     new_outputs=((0, "savings", basket_tags),))


def c_create_req(draft):
    return create_req(outputs=[out_req(draft["outputs"][0][0], draft["outputs"][0][1].hex())],
                      options=opts(signAndProcess=some(False)))


def e11_base():
    st = MState([tracked_summary(C, 0), tracked_summary(C, 1)])
    return st, {"tracked_outputs": [tracked(C, 0), tracked(C, 1)]}


def signC(name, refval, exp, unlock):
    return step(name, ctx_funding(C), sign_req([spend_entry(0, unlock)], refval), exp)


def abortC(name, refval, exp):
    return step(name, {"chain_view": C.chain_view}, abort_req(refval), exp)


# 1: abort A only, B reservation intact, then sign B
refA, refB = refb("e11-a1"), refb("e11-b1")
st, ctx0 = e11_base()
st.create(refA.hex(), [op(C, 0)], dC0["outputs"])
postA = st.summary()
st.create(refB.hex(), [op(C, 1)], dC1["outputs"])
postAB = st.summary()
st.abort(refA.hex())
post_abortA = st.summary()
st_c = st.clone()
st_c.sign(refB.hex(), dC1["outputs"], [op(C, 1)], [(0, "savings", ["b-out"])], dC1["signed_wire"])
add("E11", "abort-a-only-sign-b", [
    step("create-a", c_ctx(refA, dC0, 0, ["a-out"]), c_create_req(dC0), exp_signable(refA, dC0["draft_tx"], postA)),
    step("create-b", c_ctx(refB, dC1, 1, ["b-out"]), c_create_req(dC1), exp_signable(refB, dC1["draft_tx"], postAB)),
    abortC("abort-a", {"$refFrom": "create-a"}, exp_abort_ok(post_abortA)),
    signC("sign-b", {"$refFrom": "create-b"},
          exp_sign_ok(dC1["signed_txid_display"], st_c.summary(), [f"Broadcast:{dC1['signed_wire']}"],
                      [dC1["signed_tx"].hex(), C.parent_tx.hex()]), UNLOCK_C1_ONLY),
], [REQ_ABORT, REQ_SIGN], LINES_ABORT + " " + LINES_SIGN, ctx=ctx0)

# 2: abort B, repeated abort, sign-after-abort B, sign A still works
refA, refB = refb("e11-a2"), refb("e11-b2")
st, ctx0 = e11_base()
st.create(refA.hex(), [op(C, 0)], dC0["outputs"])
postA = st.summary()
st.create(refB.hex(), [op(C, 1)], dC1["outputs"])
postAB = st.summary()
st.abort(refB.hex())
post_abortB = st.summary()
st_c = st.clone()
st_c.sign(refA.hex(), dC0["outputs"], [op(C, 0)], [(0, "savings", ["a-out"])], dC0["signed_wire"])
add("E11", "abort-b-repeat-and-sign-after", [
    step("create-a", c_ctx(refA, dC0, 0, ["a-out"]), c_create_req(dC0), exp_signable(refA, dC0["draft_tx"], postA)),
    step("create-b", c_ctx(refB, dC1, 1, ["b-out"]), c_create_req(dC1), exp_signable(refB, dC1["draft_tx"], postAB)),
    abortC("abort-b", {"$refFrom": "create-b"}, exp_abort_ok(post_abortB)),
    abortC("abort-b-again", {"$refFrom": "create-b"}, exp_error("ERR_ABORT_ACTION", post_abortB)),
    signC("sign-b-after", {"$refFrom": "create-b"}, exp_error("ERR_SIGN_ACTION", post_abortB), UNLOCK_C1_ONLY),
    signC("sign-a", {"$refFrom": "create-a"},
          exp_sign_ok(dC0["signed_txid_display"], st_c.summary(), [f"Broadcast:{dC0['signed_wire']}"],
                      [dC0["signed_tx"].hex(), C.parent_tx.hex()]), UNLOCK_C0_ONLY),
], [REQ_ABORT, REQ_SIGN], LINES_ABORT + " " + LINES_SIGN, ctx=ctx0)

# 3: abort releases outpoint for a fresh draft; old ref stays dead
refA, refCnew = refb("e11-a3"), refb("e11-c3")
st, ctx0 = e11_base()
st.create(refA.hex(), [op(C, 0)], dC0["outputs"])
postA = st.summary()
st.abort(refA.hex())
post_abortA = st.summary()
st.create(refCnew.hex(), [op(C, 0)], dC0["outputs"])
post_recreate = st.summary()
st_c = st.clone()
st_c.sign(refCnew.hex(), dC0["outputs"], [op(C, 0)], [(0, "savings", ["a-out"])], dC0["signed_wire"])
add("E11", "abort-release-recreate-same-outpoint", [
    step("create-a", c_ctx(refA, dC0, 0, ["a-out"]), c_create_req(dC0), exp_signable(refA, dC0["draft_tx"], postA)),
    abortC("abort-a", {"$refFrom": "create-a"}, exp_abort_ok(post_abortA)),
    step("create-c", c_ctx(refCnew, dC0, 0, ["a-out"]), c_create_req(dC0),
         exp_signable(refCnew, dC0["draft_tx"], post_recreate)),
    abortC("abort-a-again", {"$refFrom": "create-a"}, exp_error("ERR_ABORT_ACTION", post_recreate)),
    signC("sign-a-dead", {"$refFrom": "create-a"}, exp_error("ERR_SIGN_ACTION", post_recreate), UNLOCK_C0_ONLY),
    signC("sign-c", {"$refFrom": "create-c"},
          exp_sign_ok(dC0["signed_txid_display"], st_c.summary(), [f"Broadcast:{dC0['signed_wire']}"],
                      [dC0["signed_tx"].hex(), C.parent_tx.hex()]), UNLOCK_C0_ONLY),
], [REQ_ABORT, REQ_CREATE, REQ_SIGN], LINES_ABORT + " " + LINES_CREATE, ctx=ctx0)

# 4: abort of unknown ref does not release a live reservation
refA = refb("e11-a4")
st, ctx0 = e11_base()
st.create(refA.hex(), [op(C, 0)], dC0["outputs"])
postA = st.summary()
st_c = st.clone()
st_c.sign(refA.hex(), dC0["outputs"], [op(C, 0)], [(0, "savings", ["a-out"])], dC0["signed_wire"])
add("E11", "abort-unknown-keeps-reservation", [
    step("create-a", c_ctx(refA, dC0, 0, ["a-out"]), c_create_req(dC0), exp_signable(refA, dC0["draft_tx"], postA)),
    abortC("abort-unknown", b64(b"w3e-e11-unknown"), exp_error("ERR_ABORT_ACTION", postA)),
    signC("sign-a", {"$refFrom": "create-a"},
          exp_sign_ok(dC0["signed_txid_display"], st_c.summary(), [f"Broadcast:{dC0['signed_wire']}"],
                      [dC0["signed_tx"].hex(), C.parent_tx.hex()]), UNLOCK_C0_ONLY),
], [REQ_ABORT, REQ_SIGN], LINES_ABORT, ctx=ctx0)

# 5: conflicting create while reserved, then abort frees it
refA, refCnew = refb("e11-a5"), refb("e11-c5")
st, ctx0 = e11_base()
st.create(refA.hex(), [op(C, 0)], dC0["outputs"])
postA = st.summary()
st.abort(refA.hex())
post_abortA = st.summary()
st.create(refCnew.hex(), [op(C, 0)], dC0["outputs"])
post_recreate = st.summary()
st_c = st.clone()
st_c.sign(refCnew.hex(), dC0["outputs"], [op(C, 0)], [(0, "savings", ["a-out"])], dC0["signed_wire"])
add("E11", "conflict-then-abort-then-create", [
    step("create-a", c_ctx(refA, dC0, 0, ["a-out"]), c_create_req(dC0), exp_signable(refA, dC0["draft_tx"], postA)),
    step("create-conflict", c_ctx(refCnew, dC0, 0, ["a-out"]), c_create_req(dC0),
         exp_error("ERR_CREATE_ACTION", postA)),
    abortC("abort-a", {"$refFrom": "create-a"}, exp_abort_ok(post_abortA)),
    step("create-c", c_ctx(refCnew, dC0, 0, ["a-out"]), c_create_req(dC0),
         exp_signable(refCnew, dC0["draft_tx"], post_recreate)),
    signC("sign-c", {"$refFrom": "create-c"},
          exp_sign_ok(dC0["signed_txid_display"], st_c.summary(), [f"Broadcast:{dC0['signed_wire']}"],
                      [dC0["signed_tx"].hex(), C.parent_tx.hex()]), UNLOCK_C0_ONLY),
], [REQ_CREATE, REQ_ABORT, REQ_SIGN], LINES_CREATE + " " + LINES_ABORT, ctx=ctx0)

# 6: sign-after-abort fails, unrelated draft signs
refA, refB = refb("e11-a6"), refb("e11-b6")
st, ctx0 = e11_base()
st.create(refA.hex(), [op(C, 0)], dC0["outputs"])
postA = st.summary()
st.create(refB.hex(), [op(C, 1)], dC1["outputs"])
postAB = st.summary()
st.abort(refA.hex())
post_abortA = st.summary()
st_c = st.clone()
st_c.sign(refB.hex(), dC1["outputs"], [op(C, 1)], [(0, "savings", ["b-out"])], dC1["signed_wire"])
add("E11", "sign-after-abort-other-unaffected", [
    step("create-a", c_ctx(refA, dC0, 0, ["a-out"]), c_create_req(dC0), exp_signable(refA, dC0["draft_tx"], postA)),
    step("create-b", c_ctx(refB, dC1, 1, ["b-out"]), c_create_req(dC1), exp_signable(refB, dC1["draft_tx"], postAB)),
    abortC("abort-a", {"$refFrom": "create-a"}, exp_abort_ok(post_abortA)),
    signC("sign-a-dead", {"$refFrom": "create-a"}, exp_error("ERR_SIGN_ACTION", post_abortA), UNLOCK_C0_ONLY),
    signC("sign-b", {"$refFrom": "create-b"},
          exp_sign_ok(dC1["signed_txid_display"], st_c.summary(), [f"Broadcast:{dC1['signed_wire']}"],
                      [dC1["signed_tx"].hex(), C.parent_tx.hex()]), UNLOCK_C1_ONLY),
], [REQ_SIGN, REQ_ABORT], LINES_SIGN + " " + LINES_ABORT, ctx=ctx0)

# ==========================================================================
# E12 noSend / delayed broadcast / returnTXIDOnly combinations
# ==========================================================================
def e12_create(slug, options, draft_tx, expect_builder, input_beef=None):
    ref = refb(f"e12-{slug}")
    st = MState([tracked_summary(A, 0)])
    ctx = ctx_draft(A, ref, draft_tx)
    exp = expect_builder(ref, st)
    req = create_req(outputs=[PAY], input_beef=input_beef, options=options)
    add("E12", slug, [step("create", ctx, req, exp)], [REQ_CREATE], LINES_CREATE,
        ctx={"tracked_outputs": [tracked(A, 0)]})


def signable_exp(ref, st):
    st.create(ref.hex(), [op(A, 0)], dA["outputs"])
    return exp_signable(ref, dA["draft_tx"], st.summary())


e12_create("deferred-txidonly-still-signable",
           opts(signAndProcess=some(False), returnTXIDOnly=some(True)), dA["draft_tx"], signable_exp)
e12_create("deferred-nosend-no-event-yet",
           opts(signAndProcess=some(False), noSend=some(True)), dA["draft_tx"], signable_exp)
e12_create("deferred-delayed-false",
           opts(signAndProcess=some(False), acceptDelayedBroadcast=some(False)), dA["draft_tx"], signable_exp)


def one_step_exp(txid_only=False, no_send=False):
    def build(ref, st):
        st.create(ref.hex(), [op(A, 0)], dA["outputs"])
        st.sign(ref.hex(), dA["outputs"], [op(A, 0)], [(0, "savings", ["pay"])], dA["signed_wire"],
                event="NoSend" if no_send else "Broadcast")
        ev = [f"{'NoSend' if no_send else 'Broadcast'}:{dA['signed_wire']}"]
        if txid_only:
            return exp_create_txidonly(dA["signed_txid_display"], st.summary(), ev)
        return exp_create_ok(dA["signed_txid_display"], st.summary(), ev,
                             [dA["signed_tx"].hex(), A.parent_tx.hex()])
    return build


e12_create("one-step-txidonly", opts(returnTXIDOnly=some(True)), dA["signed_tx"],
           one_step_exp(txid_only=True), input_beef=A.beef)
e12_create("one-step-nosend", opts(noSend=some(True)), dA["signed_tx"],
           one_step_exp(no_send=True), input_beef=A.beef)
e12_create("one-step-delayed-false", opts(acceptDelayedBroadcast=some(False)), dA["signed_tx"],
           one_step_exp(), input_beef=A.beef)
e12_create("one-step-nosendchange-with-nosend",
           opts(noSend=some(True), noSendChange=some([])), dA["signed_tx"],
           one_step_exp(no_send=True), input_beef=A.beef)


def e12_create_err(slug, options, code):
    ref = refb(f"e12-{slug}")
    st = MState([tracked_summary(A, 0)])
    ctx = ctx_draft(A, ref, dA["signed_tx"])
    req = create_req(outputs=[PAY], input_beef=A.beef, options=options)
    add("E12", slug, [step("create", ctx, req, exp_error(code, st.summary()))],
        [REQ_CREATE, REQ_VAL], LINES_CREATE, ctx={"tracked_outputs": [tracked(A, 0)]})


UNKNOWN_TXID = "44" * 32
e12_create_err("create-nosend-plus-sendwith-invalid",
               opts(noSend=some(True), sendWith=some([UNKNOWN_TXID])), "ERR_INVALID_ARGS")
e12_create_err("create-sendwith-unknown",
               opts(sendWith=some([UNKNOWN_TXID])), "ERR_CREATE_ACTION")
e12_create_err("create-nosendchange-without-nosend",
               opts(noSendChange=some([disp(A, 0)])), "ERR_INVALID_ARGS")


def e12_sign_trace(slug, sign_options, event="Broadcast", txid_only=False, pre=None, pre_exp=None):
    """create deferred -> sign with options -> (optional valid plain retry in caller)"""
    ref = refb(f"e12-{slug}")
    st = MState([tracked_summary(A, 0)])
    ctx = ctx_draft(A, ref, dA["draft_tx"])
    st.create(ref.hex(), [op(A, 0)], dA["outputs"])
    post_create = st.summary()
    steps = [step("create", ctx, create_req(outputs=[PAY], options=opts(signAndProcess=some(False))),
                  exp_signable(ref, dA["draft_tx"], post_create))]
    if pre is not None:
        steps.append(pre(ref, post_create))
    st2 = st.clone()
    st2.sign(ref.hex(), dA["outputs"], [op(A, 0)], [(0, "savings", ["pay"])], dA["signed_wire"],
             event=event)
    ev = [f"{event}:{dA['signed_wire']}"]
    if txid_only:
        exp = exp_sign_txidonly(dA["signed_txid_display"], st2.summary(), ev)
    else:
        exp = exp_sign_ok(dA["signed_txid_display"], st2.summary(), ev,
                          [dA["signed_tx"].hex(), A.parent_tx.hex()])
    steps.append(step("sign", ctx_funding(A),
                      sign_req([spend_entry(0, UNLOCK_A)], {"$refFrom": "create"}, options=sign_options), exp))
    add("E12", slug, steps, [REQ_CREATE, REQ_SIGN], LINES_CREATE + " " + LINES_SIGN,
        ctx={"tracked_outputs": [tracked(A, 0)]})


e12_sign_trace("sign-txidonly-nosend", sign_opts(returnTXIDOnly=some(True), noSend=some(True)),
               event="NoSend", txid_only=True)
e12_sign_trace("sign-delayed-false", sign_opts(acceptDelayedBroadcast=some(False)))
e12_sign_trace("sign-delayed-true", sign_opts(acceptDelayedBroadcast=some(True)))

# sign with unknown sendWith fails, then plain valid sign succeeds
ref = refb("e12-sign-sendwith-unknown-retry")
st = MState([tracked_summary(A, 0)])
ctx = ctx_draft(A, ref, dA["draft_tx"])
st.create(ref.hex(), [op(A, 0)], dA["outputs"])
post_create = st.summary()
st2 = st.clone()
st2.sign(ref.hex(), dA["outputs"], [op(A, 0)], [(0, "savings", ["pay"])], dA["signed_wire"])
add("E12", "sign-sendwith-unknown-retry", [
    step("create", ctx, create_req(outputs=[PAY], options=opts(signAndProcess=some(False))),
         exp_signable(ref, dA["draft_tx"], post_create)),
    step("sign-unknown-sendwith", ctx_funding(A),
         sign_req([spend_entry(0, UNLOCK_A)], {"$refFrom": "create"},
                  options=sign_opts(sendWith=some([UNKNOWN_TXID]))),
         exp_error("ERR_SIGN_ACTION", post_create)),
    step("sign-valid", ctx_funding(A), sign_req([spend_entry(0, UNLOCK_A)], {"$refFrom": "create"}),
         exp_sign_ok(dA["signed_txid_display"], st2.summary(), [f"Broadcast:{dA['signed_wire']}"],
                     [dA["signed_tx"].hex(), A.parent_tx.hex()])),
], [REQ_SIGN], LINES_SIGN, ctx={"tracked_outputs": [tracked(A, 0)]})

# sign with noSend+sendWith: validation rejects, ref remains usable
ref = refb("e12-sign-nosend-plus-sendwith")
st = MState([tracked_summary(A, 0)])
ctx = ctx_draft(A, ref, dA["draft_tx"])
st.create(ref.hex(), [op(A, 0)], dA["outputs"])
post_create = st.summary()
st2 = st.clone()
st2.sign(ref.hex(), dA["outputs"], [op(A, 0)], [(0, "savings", ["pay"])], dA["signed_wire"])
add("E12", "sign-nosend-plus-sendwith-invalid", [
    step("create", ctx, create_req(outputs=[PAY], options=opts(signAndProcess=some(False))),
         exp_signable(ref, dA["draft_tx"], post_create)),
    step("sign-invalid-combo", ctx_funding(A),
         sign_req([spend_entry(0, UNLOCK_A)], {"$refFrom": "create"},
                  options=sign_opts(noSend=some(True), sendWith=some([UNKNOWN_TXID]))),
         exp_error("ERR_INVALID_ARGS", post_create)),
    step("sign-valid", ctx_funding(A), sign_req([spend_entry(0, UNLOCK_A)], {"$refFrom": "create"}),
         exp_sign_ok(dA["signed_txid_display"], st2.summary(), [f"Broadcast:{dA['signed_wire']}"],
                     [dA["signed_tx"].hex(), A.parent_tx.hex()])),
], [REQ_SIGN, REQ_VAL], LINES_SIGN, ctx={"tracked_outputs": [tracked(A, 0)]})

# chained noSend -> sendWith through one-step creates
ref1, ref2 = refb("e12-chain-1"), refb("e12-chain-2")
st = MState([tracked_summary(A, 0)])
ctx1 = ctx_draft(A, ref1, dA["signed_tx"])
st.create(ref1.hex(), [op(A, 0)], dA["outputs"])
st.sign(ref1.hex(), dA["outputs"], [op(A, 0)], [(0, "savings", ["pay"])], dA["signed_wire"],
        event="NoSend")
post1 = st.summary()
exp1 = exp_create_ok(dA["signed_txid_display"], post1, [f"NoSend:{dA['signed_wire']}"],
                     [dA["signed_tx"].hex(), A.parent_tx.hex()])
tx1_outpoint = f"{dA['signed_wire']}.0"
ctx2 = {
    "chain_view": A.chain_view,
    "pending_draft": draft_ctx(ref2, TX2_SIGNED,
                               [(dA["signed_wire"], dA["signed_tx"])],
                               [(dA["signed_wire"], 0)],
                               [(0, "savings", ["chain2"])]),
}
st.create(ref2.hex(), [tx1_outpoint], [TX2_OUT])
st.sign(ref2.hex(), [TX2_OUT], [tx1_outpoint], [(0, "savings", ["chain2"])],
        dsha(TX2_SIGNED).hex(), event="SendWith", send_with_wires=[dA["signed_wire"]])
post2 = st.summary()
exp2 = exp_create_ok(txid_display(TX2_SIGNED), post2,
                     [f"SendWith:{dA['signed_wire']},{dsha(TX2_SIGNED).hex()}"],
                     [TX2_SIGNED.hex(), dA["signed_tx"].hex(), A.parent_tx.hex()])
add("E12", "chain-nosend-then-sendwith", [
    step("create1", ctx1, create_req(outputs=[PAY], input_beef=A.beef,
                                     options=opts(noSend=some(True))), exp1),
    step("create2", ctx2, create_req(outputs=[out_req(5500, TX2_OUT[1].hex())],
                                     input_beef=BEEF_CHAIN,
                                     options=opts(sendWith=some([dA["signed_txid_display"]]))), exp2),
], [REQ_CREATE], LINES_CREATE, ctx={"tracked_outputs": [tracked(A, 0)]})

# --------------------------------------------------------------------------
outdir = Path(__file__).resolve().parent
for card, rows in rows_by_card.items():
    p = outdir / f"W3-{card}.jsonl"
    with p.open("w", encoding="utf-8", newline="\n") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False, separators=(",", ":")) + "\n")
    print(card, len(rows), p)
