"""Frozen wave-6 Track F acceptance inputs (bsv-av1e.34, F01-F06).

Independent oracle: pure-Python stdlib construction of genuine signed
BEEF V1/V2/Atomic packages (reusing the retained transaction-packages
witness builder in planning/brc-reviews/transaction-packages/check.py,
with its BRC pin check replaced by the hashes verified against
planning/brc-coverage.json from the main checkout), plus byte-layout
expectations computed here from the pinned BRC-62/95/96 tables.
No expected value is copied from Bend output.

Outputs (committed, frozen):
  fixtures.jsonl     lanes for f_driver.mjs (f_runner.bend artifact)
  cli_fixtures.jsonl lanes for cli/verify.mjs (fresh verify_core artifact)
"""
import importlib.util
import json
from hashlib import sha256
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
CHECK = ROOT / "planning/brc-reviews/transaction-packages/check.py"

spec = importlib.util.spec_from_file_location("pkgcheck", CHECK)
pkg = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pkg)
pkg.check_pins = lambda: None  # pins verified separately against brc-coverage.json

V = pkg.generate_vectors()

sha256d = pkg.sha256d
varint = pkg.varint

# Rebuild the named transactions deterministically (same keys/inputs as
# transaction-packages/check.py) to compose further genuine packages.
priv_a, priv_b = 0x22, 0x33
pub_a = pkg.sec_compressed(pkg.scalar_mul(priv_a, pkg.G))
pub_b = pkg.sec_compressed(pkg.scalar_mul(priv_b, pkg.G))
lock_a, lock_b = pkg.p2pkh_lock(pub_a), pkg.p2pkh_lock(pub_b)
parent_a = pkg.serialize_tx(2, [(b"\x00" * 32, 0xFFFFFFFF, b"\x02\x01\x01", 0xFFFFFFFF)],
                            [(10000, lock_a), (6000, lock_b)], 0)
root_r = pkg.serialize_tx(2, [(b"\x00" * 32, 0xFFFFFFFF, b"\x02\x01\x02", 0xFFFFFFFF)],
                          [(8000, lock_b)], 0)
child_c = pkg.sign_p2pkh_tx(priv_a, [(V["txid_a"], 0, 0xFFFFFFFF, 10000, lock_a)], [(9500, lock_b)])
assert sha256d(parent_a) == V["txid_a"] and sha256d(root_r) == V["txid_r"] and sha256d(child_c) == V["txid_c"]
sib = sha256d(b"brc-62-95-96-sibling")
bump_a = pkg.build_bump_2leaf(1000, V["txid_a"], sib)
bump_r = pkg.build_bump_1leaf(1001, V["txid_r"])

VIEW = {"base_height": "1000", "anchor_height": "1000", "anchor_index": 0,
        "headers": [V["hdr_1000"].hex(), V["hdr_1001"].hex()]}
VIEW_U = {"base_height": "0", "anchor_height": None, "headers": []}

def cli_view(anchored=True):
    v = {"base_le_hex": (1000).to_bytes(8, "little").hex() if anchored else (0).to_bytes(8, "little").hex(),
         "headers_hex": VIEW["headers"] if anchored else [], "anchor": None}
    if anchored:
        v["anchor"] = {"height_le_hex": (1000).to_bytes(8, "little").hex(), "id_hex": V["id_1000"].hex()}
    return v

def hx(b): return b.hex()

minimal_raw = bytes.fromhex("01000000" + "00" + "00" + "00000000")  # version1, 0in, 0out
minimal_raw_v2 = bytes.fromhex("02000000" + "00" + "00" + "00000000")
dummy_bump = pkg.build_bump_1leaf(100, b"\x00" * 32)

rows = []
def add(card, lane, expected, **kw):
    row = {"id": kw.pop("id"), "card": card, "lane": lane, "expected": {"value": expected},
           "source": "BRC-62/95/96 pinned tables; independent Python stdlib oracle (see generate_fixtures.py)"}
    row.update(kw)
    rows.append(row)

# ---------------- F02/F04: wire-parsed V2 checked reserialization -----------
def wire2ser(card, rid, raw, expected, **kw):
    add(card, "wire2ser", expected, id=rid, bytes=hx(raw), **kw)

cases = []
# one terminal record, format 00
raw1 = pkg.beef_v2_table([], [(0, minimal_raw, None)])
cases.append(("W6F-F04-01-several-terminal-fmt00-one", raw1, f"Ok bumps=0 txs=1 idx=- hex={hx(raw1)}"))
# one terminal record, format 02
raw2 = pkg.beef_v2_table([], [(2, V["txid_a"], None)])
cases.append(("W6F-F04-02-terminal-fmt02-one", raw2, f"Ok bumps=0 txs=1 idx=T:{hx(V['txid_a'])} hex={hx(raw2)}"))
# several records, mixed proof presence, terminal fmt01 idx0
raw3 = pkg.beef_v2_table([dummy_bump], [(2, V["txid_r"], None), (0, minimal_raw, None), (1, minimal_raw_v2, 0)])
cases.append(("W6F-F04-03-several-mixed-terminal-fmt01", raw3,
              f"Ok bumps=1 txs=3 idx=T:{hx(V['txid_r'])},-,0 hex={hx(raw3)}"))
# CompactSize boundary: terminal idx 252 (single-byte fc), 253 bumps present
bumps253 = [dummy_bump] * 253
raw252 = pkg.beef_v2_table(bumps253, [(1, minimal_raw, 252)])
cases.append(("W6F-F04-04-terminal-idx252", raw252, f"Ok bumps=253 txs=1 idx=252 hex={hx(raw252)}"))
# CompactSize boundary: terminal idx 253 (fd fd00), 254 bumps present
bumps254 = [dummy_bump] * 254
raw253 = pkg.beef_v2_table(bumps254, [(1, minimal_raw, 253)])
cases.append(("W6F-F04-05-terminal-idx253", raw253, f"Ok bumps=254 txs=1 idx=253 hex={hx(raw253)}"))
for rid, raw, exp in cases:
    wire2ser("F04", rid, raw, exp)
# forbidden neighbours: idx == bumps_len (253 with 253 bumps; 252 with 252 bumps)
raw252bad = pkg.beef_v2_table(bumps253, [(1, minimal_raw, 253)])
wire2ser("F02", "W6F-F02-01-wire-idx253-eq-len-reject", raw252bad, "Fail:BadBumpIndex")
raw252bad2 = pkg.beef_v2_table([dummy_bump] * 252, [(1, minimal_raw, 252)])
wire2ser("F02", "W6F-F02-02-wire-idx252-eq-len-reject", raw252bad2, "Fail:BadBumpIndex")
# genuine multi-record V2 reserializes byte-exact under the checked serializer
wire2ser("F04", "W6F-F04-06-genuine-v2-reser", V["v2_ok"],
         f"Ok bumps=1 txs=2 idx=0,- hex={hx(V['v2_ok'])}")
# J03 SPEC_CONFLICT evidence kept intact: the tiny prose-shaped bytes parse
# under the table (index-first) reading as idx=1 (retained W3-J03-03 row).
add("F04", "wire2", "Ok bumps=0 txs=1 idx=1", id="W6F-F04-07-prose-order-table-reading",
    bytes="0200beef0001010100000000000000000000")

# ---------------- F02: typed-input serializer lanes -------------------------
txid32 = [0x43, 0xEC] + [0x11] * 30
add("F02", "typed_txidonly", f"Ok hex={hx(pkg.beef_v2_table([], [(2, bytes(txid32), None)]))}",
    id="W6F-F02-03-typed-txidonly-32-ok", txid_bytes=txid32)
add("F02", "typed_txidonly", "Fail:Truncated", id="W6F-F02-04-typed-txidonly-31-reject",
    txid_bytes=txid32[:31])
add("F02", "typed_txidonly", "Fail:Trailing", id="W6F-F02-05-typed-txidonly-33-reject",
    txid_bytes=txid32 + [0x22])
add("F02", "typed_txidonly", "Fail:BadFormatFlag", id="W6F-F02-06-typed-txidonly-nonbyte-reject",
    txid_bytes=[256] + txid32[1:])
# typed bump index vs proof table length
exp_ok = pkg.beef_v2_table([dummy_bump], [(1, minimal_raw, 0)])
add("F02", "typed_bumpidx", f"Ok hex={hx(exp_ok)}", id="W6F-F02-07-typed-idx0-len1-ok", index=0, bumps=1)
add("F02", "typed_bumpidx", "Fail:BadBumpIndex", id="W6F-F02-08-typed-idx0-len0-reject", index=0, bumps=0)
add("F02", "typed_bumpidx", "Fail:BadBumpIndex", id="W6F-F02-09-typed-idx5-len1-reject", index=5, bumps=1)
# typed raw tx whose script byte is not a byte: not representable on the wire
add("F02", "typed_rawscript", "Fail:BadFormatFlag", id="W6F-F02-10-typed-raw-nonbyte-reject", script_byte=256)
# typed atomic subject widths + inner serializer diagnostics
subj = list(V["txid_c"])
inner_min = pkg.beef_v2_table([], [(0, minimal_raw, None)])
add("F02", "typed_atomic", f"Ok hex={hx(pkg.wrap_atomic(bytes(subj), inner_min))}",
    id="W6F-F03-01-typed-atomic-subject32-ok", subject_bytes=subj, inner_kind=0)
add("F03", "typed_atomic", "Fail:Truncated", id="W6F-F03-02-typed-atomic-subject31-reject",
    subject_bytes=subj[:31], inner_kind=0)
add("F03", "typed_atomic", "Fail:Trailing", id="W6F-F03-03-typed-atomic-subject33-reject",
    subject_bytes=subj + [0x22], inner_kind=0)
add("F03", "typed_atomic", "Fail:BadPrefix", id="W6F-F03-04-typed-atomic-subject-nonbyte-reject",
    subject_bytes=[256] + subj[1:], inner_kind=0)
add("F02", "typed_atomic", "Fail:Inner/Trailing", id="W6F-F02-11-typed-atomic-inner-txid33-reject",
    subject_bytes=subj, inner_kind=2)

# ---------------- F02: checked V1 serializer (Sweep 8 S15) -------------------
# BRC-62 V1 has no txid-only record; the checked serializer validates BUMP
# representability, bump-index range, and rawtx reparseability (mirrors the
# V2 checked serializer), then emits the canonical syntax encoding.
def wire1ser(rid, raw, expected, **kw):
    add("F02", "wire1ser", expected, id=rid, bytes=hx(raw), **kw)

wire1ser("W6F-F02-12-wire1-genuine-reser", V["v1_ok"],
         f"Ok bumps=1 txs=2 idx=0,- hex={hx(V['v1_ok'])}")
v1_min = pkg.beef_v1([], [(minimal_raw, None)])
wire1ser("W6F-F02-13-wire1-minimal-reser", v1_min,
         f"Ok bumps=0 txs=1 idx=- hex={hx(v1_min)}")
v1_b0 = pkg.beef_v1([dummy_bump], [(minimal_raw, 0)])
wire1ser("W6F-F02-14-wire1-bumpidx0-reser", v1_b0,
         f"Ok bumps=1 txs=1 idx=0 hex={hx(v1_b0)}")
# idx == bumps_len rejects in the checked serializer's index pass
wire1ser("W6F-F02-15-wire1-idx-eq-len-reject",
         pkg.beef_v1([dummy_bump], [(minimal_raw, 1)]), "Fail:BadBumpIndex")
wire1ser("W6F-F02-16-wire1-trailing-reject", V["v1_ok"] + b"\x00", "Fail:Trailing")
# header only: the nBUMPs CompactSize read is truncated (beef_wire maps
# CompactSize.Truncated to BeefWireError.Truncated)
wire1ser("W6F-F02-17-wire1-truncated-reject", bytes.fromhex("0100beef"), "Fail:Truncated")
add("F02", "typed_v1_bumpidx", f"Ok hex={hx(v1_b0)}",
    id="W6F-F02-18-typed-v1-idx0-len1-ok", index=0, bumps=1)
add("F02", "typed_v1_bumpidx", "Fail:BadBumpIndex", id="W6F-F02-19-typed-v1-idx0-len0-reject",
    index=0, bumps=0)
add("F02", "typed_v1_bumpidx", "Fail:BadBumpIndex", id="W6F-F02-20-typed-v1-idx5-len1-reject",
    index=5, bumps=1)
add("F02", "typed_v1_rawscript", "Fail:BadFormatFlag", id="W6F-F02-21-typed-v1-raw-nonbyte-reject",
    script_byte=256)

# ---------------- F03: Atomic wire parse + verify ---------------------------
add("F03", "atomic_parse", f"Ok subject={hx(V['txid_c'])} bumps=1 txs=2 idx=0,-",
    id="W6F-F03-05-atomic-v2-parse-ok", bytes=hx(V["atomic_v2_ok"]))
add("F03", "atomic_parse", f"Ok subject={hx(V['txid_c'])} bumps=1 txs=2 idx=0,-",
    id="W6F-F03-06-atomic-v1-parse-ok", bytes=hx(V["atomic_v1_ok"]))
add("F03", "atomic_parse", "Fail:Trailing", id="W6F-F03-07-atomic-trailing-byte-reject",
    bytes=hx(V["atomic_v2_ok"] + b"\x00"))
add("F03", "atomic_parse", "Fail:Truncated", id="W6F-F03-08-atomic-truncated-header-reject",
    bytes=hx(V["atomic_v2_ok"][:20]))
add("F03", "atomic_parse", "Fail:BadPrefix", id="W6F-F03-09-atomic-bad-prefix-reject",
    bytes=hx(b"\x01\x01\x01\x02" + V["atomic_v2_ok"][4:]))
add("F03", "atomic_parse", "Fail:Inner/BadVersion", id="W6F-F03-10-atomic-unknown-inner-version-reject",
    bytes=hx(bytes([1, 1, 1, 1]) + V["txid_c"] + bytes.fromhex("0300beef") + V["v2_ok"][4:]))
add("F03", "atomic_verify", "AtomicOk records=2 anchored=1 agreement=0 status=AtomicVerified subject=" + hx(V["txid_c"]),
    id="W6F-F03-11-atomic-verify-v2-ok", bytes=hx(V["atomic_v2_ok"]), view=VIEW, known=[])
add("F03", "atomic_verify", "Fail:MissingSubject",
    id="W6F-F03-12-atomic-verify-missing-subject-reject", bytes=hx(V["atomic_missing_subject"]), view=VIEW, known=[])
add("F03", "atomic_verify", "Fail:UnrelatedTransaction",
    id="W6F-F03-13-atomic-verify-unrelated-root-reject", bytes=hx(V["atomic_unrelated"]), view=VIEW, known=[])
add("F03", "atomic_verify", "Fail:MissingDependency",
    id="W6F-F03-14-atomic-verify-missing-parent-reject", bytes=hx(V["atomic_missing_parent"]), view=VIEW, known=[])

# ---------------- F05: graph lanes (runner) ---------------------------------
add("F05", "graph1", "GraphOk records=2 anchored=1 agreement=0 status=GraphVerified",
    id="W6F-F05-01-graph-v1-genuine-ok", bytes=hx(V["v1_ok"]), view=VIEW, known=[])
add("F05", "graph2", "GraphOk records=2 anchored=1 agreement=0 status=GraphVerified",
    id="W6F-F05-02-graph-v2-genuine-ok", bytes=hx(V["v2_ok"]), view=VIEW, known=[])
add("F05", "graph2", "Fail:JGraph/MissingDependency",
    id="W6F-F05-03-graph-v2-forward-ref-reject", bytes=hx(V["v2_forward_ref"]), view=VIEW, known=[])
v1_forward = pkg.beef_v1([bump_a], [(child_c, None), (parent_a, 0)])
add("F05", "graph1", "Fail:JGraph/MissingDependency",
    id="W6F-F05-04-graph-v1-forward-ref-reject", bytes=hx(v1_forward), view=VIEW, known=[])
add("F05", "graph2", "Fail:JGraph/MissingDependency",
    id="W6F-F05-05-graph-v2-missing-parent-reject", bytes=hx(V["v2_missing_parent"]), view=VIEW, known=[])
v1_multi = pkg.beef_v1([bump_a, bump_r], [(parent_a, 0), (root_r, 1), (child_c, None)])
add("F05", "graph1", "GraphOk records=3 anchored=2 agreement=0 status=GraphVerified",
    id="W6F-F05-06-graph-v1-multi-root-ok", bytes=hx(v1_multi), view=VIEW, known=[])
add("F05", "graph2", "GraphOk records=3 anchored=2 agreement=0 status=GraphVerified",
    id="W6F-F05-07-graph-v2-multi-root-ok", bytes=hx(V["v2_multi_root"]), view=VIEW, known=[])

# BRC-62 published example, single-line hex exactly as pinned in 0062.md.
BRC62_EXAMPLE = bytes.fromhex(
    "0100beef01fe636d0c0007021400fe507c0c7aa754cef1f7889d5fd395cf1f785dd7de98eed895dbedfe4e5bc70d1502ac4e164f5bc16746bb0868404292ac8318bbac3800e4aad13a014da427adce3e010b00bc4ff395efd11719b277694cface5aa50d085a0bb81f613f70313acd28cf4557010400574b2d9142b8d28b61d88e3b2c3f44d858411356b49a28a4643b6d1a6a092a5201030051a05fc84d531b5d250c23f4f886f6812f9fe3f402d61607f977b4ecd2701c19010000fd781529d58fc2523cf396a7f25440b409857e7e221766c57214b1d38c7b481f01010062f542f45ea3660f86c013ced80534cb5fd4c19d66c56e7e8c5d4bf2d40acc5e010100b121e91836fd7cd5102b654e9f72f3cf6fdbfd0b161c53a9c54b12c841126331020100000001cd4e4cac3c7b56920d1e7655e7e260d31f29d9a388d04910f1bbd72304a79029010000006b483045022100e75279a205a547c445719420aa3138bf14743e3f42618e5f86a19bde14bb95f7022064777d34776b05d816daf1699493fcdf2ef5a5ab1ad710d9c97bfb5b8f7cef3641210263e2dee22b1ddc5e11f6fab8bcd2378bdd19580d640501ea956ec0e786f93e76ffffffff013e660000000000001976a9146bfd5c7fbe21529d45803dbcf0c87dd3c71efbc288ac0000000001000100000001ac4e164f5bc16746bb0868404292ac8318bbac3800e4aad13a014da427adce3e000000006a47304402203a61a2e931612b4bda08d541cfb980885173b8dcf64a3471238ae7abcd368d6402204cbf24f04b9aa2256d8901f0ed97866603d2be8324c2bfb7a37bf8fc90edd5b441210263e2dee22b1ddc5e11f6fab8bcd2378bdd19580d640501ea956ec0e786f93e76ffffffff013c660000000000001976a9146bfd5c7fbe21529d45803dbcf0c87dd3c71efbc288ac0000000000"
)
add("F01", "wire1", "Ok bumps=1 txs=2 idx=0,-", id="W6F-F01-01-brc62-example-wire1-ok",
    bytes=hx(BRC62_EXAMPLE))

# ---------------- CLI fixtures (verify_core via cli/verify.mjs) -------------
cli = []
def cadd(card, rid, mode, payload_hex, expected, anchored=True, known=None, field=None):
    req = {"id": rid, "op": "beef", "mode": mode,
           field or ("beef_hex" if mode == "graph" else "atomic_hex"): payload_hex,
           "view": cli_view(anchored),
           "known": known if known is not None else "none"}
    cli.append({"id": rid, "card": card, "request": req, "expected": expected,
                "source": "BRC-62/95/96 pinned tables; independent Python stdlib oracle (see generate_fixtures.py)"})

def exp(outcome, scope, detail): return {"outcome": outcome, "scope": scope, "detail": detail}

cadd("F01", "W6F-CLI-F01-v1-graph-valid", "graph", hx(V["v1_ok"]), exp("valid", "beef-graph", ""))
cadd("F01", "W6F-CLI-F01-v2-graph-valid", "graph", hx(V["v2_ok"]), exp("valid", "beef-graph", ""))
cadd("F01", "W6F-CLI-F01-atomic-v2-valid", "atomic", hx(V["atomic_v2_ok"]), exp("valid", "atomic-beef", ""))
cadd("F01", "W6F-CLI-F01-atomic-v1-valid", "atomic", hx(V["atomic_v1_ok"]), exp("valid", "atomic-beef", ""))
cadd("F01", "W6F-CLI-F01-unknown-version-reject", "graph", hx(bytes.fromhex("0300beef") + V["v2_ok"][4:]),
     exp("invalid", "beef-graph", "BadVersion"))
cadd("F01", "W6F-CLI-F01-short-input-reject", "graph", "01beef", exp("invalid", "beef-graph", "BadVersion"))
v1_badpresence = bytearray(V["v1_ok"]); v1_badpresence[-1] = 0x02
# v1_ok last record is child with presence 00 at end; flipping it to 02 must
# fail V1 wire parse (BadPresenceFlag) -> CLI beef-parse (detail retained).
cadd("F01", "W6F-CLI-F01-v1-bad-presence-reject", "graph", hx(bytes(v1_badpresence)),
     exp("invalid", "beef-graph", "beef-parse"))
cadd("F01", "W6F-CLI-F01-v1-forward-ref-reject", "graph", hx(v1_forward),
     exp("missing-dependency", "beef-graph", "MissingDependency"))
cadd("F03", "W6F-CLI-F03-atomic-trailing-reject", "atomic", hx(V["atomic_v2_ok"] + b"\x00"),
     exp("invalid", "atomic-beef", "Trailing"))
cadd("F03", "W6F-CLI-F03-atomic-truncated-reject", "atomic", hx(V["atomic_v2_ok"][:20]),
     exp("invalid", "atomic-beef", "Truncated"))
cadd("F03", "W6F-CLI-F03-atomic-bad-prefix-reject", "atomic", hx(b"\x01\x01\x01\x02" + V["atomic_v2_ok"][4:]),
     exp("invalid", "atomic-beef", "BadPrefix"))
cadd("F03", "W6F-CLI-F03-atomic-missing-subject-reject", "atomic", hx(V["atomic_missing_subject"]),
     exp("invalid", "atomic-beef", "MissingSubject"))
cadd("F03", "W6F-CLI-F03-atomic-unrelated-reject", "atomic", hx(V["atomic_unrelated"]),
     exp("invalid", "atomic-beef", "UnrelatedTransaction"))
cadd("F03", "W6F-CLI-F03-bare-multiroot-permitted", "graph", hx(V["v2_multi_root"]),
     exp("valid", "beef-graph", ""))
cadd("F05", "W6F-CLI-F05-v1-multi-root-ok", "graph", hx(v1_multi), exp("valid", "beef-graph", ""))
cadd("F05", "W6F-CLI-F05-v2-forward-ref-reject", "graph", hx(V["v2_forward_ref"]),
     exp("missing-dependency", "beef-graph", "MissingDependency"))
cadd("F05", "W6F-CLI-F05-v2-missing-parent-reject", "graph", hx(V["v2_missing_parent"]),
     exp("missing-dependency", "beef-graph", "MissingDependency"))
cadd("F05", "W6F-CLI-F05-v2-bad-transaction-reject", "graph", "0200beef00010001000000000000000000",
     exp("invalid", "beef-graph", "BadTransaction"))
cadd("F05", "W6F-CLI-F05-v2-txidonly-known-assumed", "graph", hx(V["v2_txid_only"]),
     exp("missing-context", "beef-graph", "known-assumed"),
     known={"txids_hex": [hx(V["txid_a"])]})

(HERE / "fixtures.jsonl").write_text("".join(json.dumps(r, separators=(",", ":")) + "\n" for r in rows))
(HERE / "cli_fixtures.jsonl").write_text("".join(json.dumps(r, separators=(",", ":")) + "\n" for r in cli))
print(f"wrote {len(rows)} runner fixtures, {len(cli)} CLI fixtures")
print("txid_a", hx(V["txid_a"]), "txid_c", hx(V["txid_c"]), "id_1000", hx(V["id_1000"]))
