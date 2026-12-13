#!/usr/bin/env python3
"""Independent BRC-10/11/58/71/119 Merkle proof oracle & C/JS consumer check (bsv-av1e.18 / bsv-h1wa.9)."""
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path


def dsha256(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def build_merkle_tree(txids: list[bytes]) -> list[list[bytes]]:
    assert len(txids) >= 1
    levels = [list(txids)]
    cur = list(txids)
    while len(cur) > 1:
        nxt = []
        for i in range(0, len(cur), 2):
            left = cur[i]
            right = cur[i + 1] if i + 1 < len(cur) else left
            nxt.append(dsha256(left + right))
        levels.append(nxt)
        cur = nxt
    return levels


def tsc_nodes_for(levels: list[list[bytes]], index: int) -> list[tuple[int, bytes]]:
    nodes = []
    idx = index
    for h in range(len(levels) - 1):
        sib = idx ^ 1
        if sib < len(levels[h]):
            nodes.append((0, levels[h][sib]))
        else:
            nodes.append((1, b""))
        idx >>= 1
    return nodes


def encode_tsc(index: int, tx_or_id: bytes, full_tx: bool, target_type: int,
               target_bytes: bytes, nodes: list[tuple[int, bytes]]) -> bytes:
    flags = (target_type << 1) | (1 if full_tx else 0)
    out = bytearray([flags])
    out += varint(index)
    if full_tx:
        out += varint(len(tx_or_id))
    out += tx_or_id
    out += target_bytes
    out += varint(len(nodes))
    for ntype, h in nodes:
        out.append(ntype)
        if ntype == 0:
            out += h
    return bytes(out)


def make_header(version: int, prev: bytes, root: bytes, ts: int, bits: int, nonce: int) -> bytes:
    return struct.pack("<I", version) + prev + root + struct.pack("<III", ts, bits, nonce)


def check_published_vectors() -> None:
    # 1. BRC-10 published binary example & BRC-11 height-800000 twin
    pub_bytes = bytes([
        0, 12, 239, 101, 164, 97, 21, 112, 48, 53, 57, 20, 61, 171, 214, 170,
        100, 219, 208, 244, 30, 216, 144, 116, 64, 109, 192, 231, 205, 37, 28, 241,
        239, 255, 105, 241, 123, 68, 207, 233, 194, 162, 50, 133, 22, 143, 224, 80,
        132, 225, 37, 77, 170, 83, 5, 49, 30, 216, 205, 149, 177, 158, 166, 176,
        237, 117, 5, 0, 142, 102, 216, 16, 38, 221, 178, 218, 224, 189, 136, 8,
        38, 50, 121, 15, 198, 146, 27, 41, 156, 167, 152, 8, 139, 239, 83, 37,
        166, 7, 239, 185, 0, 77, 16, 79, 55, 134, 84, 162, 94, 53, 219, 214,
        165, 57, 80, 90, 30, 61, 219, 186, 127, 146, 66, 4, 20, 56, 123, 181,
        177, 47, 193, 193, 15, 0, 71, 37, 129, 162, 10, 4, 60, 238, 85, 237,
        238, 28, 101, 221, 102, 119, 224, 153, 3, 242, 41, 146, 6, 45, 143, 212,
        184, 213, 93, 231, 176, 96, 0, 111, 204, 151, 139, 63, 153, 154, 61, 187,
        133, 166, 174, 85, 237, 192, 109, 217, 163, 8, 85, 160, 48, 180, 80, 32,
        108, 54, 70, 218, 219, 216, 192, 0, 66, 58, 176, 39, 60, 37, 114, 136,
        12, 220, 0, 48, 3, 76, 114, 236, 48, 14, 201, 221, 123, 188, 125, 63,
        148, 138, 157, 65, 179, 98, 30, 57,
    ])
    idx = pub_bytes[1]
    cur = pub_bytes[2:34]
    pos = 66
    ncount = pub_bytes[pos]
    pos += 1
    assert ncount == 5
    for _ in range(ncount):
        assert pub_bytes[pos] == 0
        sib = pub_bytes[pos + 1:pos + 33]
        pos += 33
        cur = dsha256(sib + cur) if (idx & 1) else dsha256(cur + sib)
        idx >>= 1
    assert pos == len(pub_bytes)
    expected_tsc_root = bytes([
        112, 47, 97, 187, 145, 58, 194, 6, 62, 15, 42, 237, 109, 147, 61, 51,
        134, 35, 77, 165, 200, 235, 158, 48, 228, 152, 239, 210, 95, 183, 203, 150,
    ])
    assert cur == expected_tsc_root, f"TSC root mismatch: {cur.hex()}"

    # 2. BRC-71 / BRC-58 published 130-byte binary path example (index 136, 4 leaves)
    mpb_hex = (
        "8804"
        "0c82025f47b31054e9ad52109ef25b00fd9aaae7153564619bab031d4112f56c"
        "3b6ea708d7b84a078179b53cf2cb2f0636162ffd60a96f81815564bbc6c073cd"
        "efac0f077fca2a10730400da62ebaebaba852bd5fc3fb7770e090a1919d9c8b4"
        "1e81e396da7f63e3989a8bc9bdbefddf95c75da1eb3936944b6a55cf82d87034"
    )
    mpb = bytes.fromhex(mpb_hex)
    assert len(mpb) == 130 and mpb[0] == 136 and mpb[1] == 4
    display_leaves = [mpb[2 + 32 * i:2 + 32 * (i + 1)][::-1].hex() for i in range(4)]
    assert display_leaves == [
        "6cf512411d03ab9b61643515e7aa9afd005bf29e1052ade95410b3475f02820c",
        "cd73c0c6bb645581816fa960fd2f1636062fcbf23cb57981074ab8d708a76e3b",
        "b4c8d919190a090e77b73ffcd52b85babaaeeb62da000473102aca7f070facef",
        "3470d882cf556a4b943639eba15dc795dffdbebdc98b9a98e3637fda96e3811e",
    ]

    # 3. BRC-119 published STUMP hex examples (with & without 32B trailing block hash)
    stump_nohash = bytes.fromhex(
        "0102000211c6900eee6e68d191cd25034a5f872ed29e3b69273906a10e021f39ed866471"
        "0102baadf498a00ca5a44d1c4d9d103b49017f53cd8cb2a70a9c67fc884ecdd622b5"
    )
    stump_withhash = bytes.fromhex(
        "0102000211c6900eee6e68d191cd25034a5f872ed29e3b69273906a10e021f39ed866471"
        "0102baadf498a00ca5a44d1c4d9d103b49017f53cd8cb2a70a9c67fc884ecdd622b5"
        "9fd16010222eea8719743ed124d41b7cf7a555137647b0ac9b12114339b2fff9"
    )
    assert len(stump_withhash) - len(stump_nohash) == 32
    sub_root = dsha256(stump_nohash[4:36] + stump_nohash[38:70])
    second_sub = bytes([
        249, 27, 170, 95, 46, 43, 89, 187, 162, 57, 112, 56, 92, 203, 180, 146,
        158, 244, 27, 47, 228, 141, 216, 100, 87, 174, 223, 179, 210, 174, 94, 1,
    ])
    composed_root = dsha256(sub_root + second_sub)
    expected_stump_root = bytes([
        176, 51, 105, 169, 160, 17, 154, 225, 158, 52, 229, 30, 170, 254, 90, 45,
        237, 212, 239, 37, 189, 210, 39, 134, 2, 90, 235, 31, 11, 115, 197, 74,
    ])
    assert composed_root == expected_stump_root
    print("Python independent BRC-10/11/58/71/119 published vectors OK")


def build_cases() -> list[dict]:
    # Synthetic 5-transaction block (exercises odd-node duplicate padding!)
    full_tx = b"\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00synthetic-tx-4"
    txids = [dsha256(f"tx-{i}".encode()) for i in range(4)] + [dsha256(full_tx)]
    levels = build_merkle_tree(txids)
    root = levels[-1][0]
    nodes_idx4 = tsc_nodes_for(levels, 4)  # index 4 has duplicate sibling at level 0 and level 1!
    nodes_idx2 = tsc_nodes_for(levels, 2)

    h1 = 800100
    hdr1 = make_header(1, b"\x11" * 32, root, 1763000100, 0x1d00ffff, 42)  # impossible PoW, valid header
    bh1 = dsha256(hdr1)

    h2 = 800101
    hdr2 = make_header(1, bh1, dsha256(b"other-block-root"), 1763000160, 0x1d00ffff, 43)
    bh2 = dsha256(hdr2)

    # Real mainnet genesis header (valid PoW + singleton 1-tx block!)
    gen_root = bytes([
        59, 163, 237, 253, 122, 123, 18, 178, 122, 199, 44, 62, 103, 118, 143, 97,
        127, 200, 27, 195, 136, 138, 81, 50, 58, 159, 184, 170, 75, 30, 94, 74,
    ])
    gen_hdr = make_header(1, b"\x00" * 32, gen_root, 1231006505, 486604799, 2083236893)
    gen_bh = dsha256(gen_hdr)
    assert gen_bh == bytes([
        111, 226, 140, 10, 182, 241, 179, 114, 193, 166, 162, 70, 174, 99, 247, 79,
        147, 30, 131, 101, 225, 90, 8, 156, 104, 214, 25, 0, 0, 0, 0, 0,
    ])

    canon_both = [
        {"height": h1, "id": bh1.hex(), "header": hdr1.hex()},
        {"height": h2, "id": bh2.hex(), "header": hdr2.hex()},
    ]
    canon_only_h2 = [{"height": h2, "id": bh2.hex(), "header": hdr2.hex()}]
    canon_unordered = [
        {"height": h2, "id": bh2.hex(), "header": hdr2.hex()},
        {"height": h1, "id": bh1.hex(), "header": hdr1.hex()},
    ]
    canon_genesis = [{"height": 0, "id": gen_bh.hex(), "header": gen_hdr.hex()}]

    p_height_txid = encode_tsc(2, txids[2], False, 3, varint(h1), nodes_idx2)
    p_height_full = encode_tsc(4, full_tx, True, 3, varint(h1), nodes_idx4)
    p_bhash = encode_tsc(2, txids[2], False, 0, bh1, nodes_idx2)
    p_bheader = encode_tsc(2, txids[2], False, 1, hdr1, nodes_idx2)
    p_mroot = encode_tsc(2, txids[2], False, 2, root, nodes_idx2)
    p_genesis = encode_tsc(0, gen_root, False, 3, varint(0), [])

    # Mutated / adversarial proofs
    bad_nodes = [(0, bytes([nodes_idx2[0][1][0] ^ 1]) + nodes_idx2[0][1][1:])] + nodes_idx2[1:]
    p_height_bad_root = encode_tsc(2, txids[2], False, 3, varint(h1), bad_nodes)
    p_bhash_wrong = encode_tsc(2, txids[2], False, 0, bytes([bh1[0] ^ 1]) + bh1[1:], nodes_idx2)
    bad_hdr = make_header(1, b"\x11" * 32, bytes([root[0] ^ 1]) + root[1:], 1763000100, 0x1d00ffff, 42)
    p_bheader_bad_root = encode_tsc(2, txids[2], False, 1, bad_hdr, nodes_idx2)
    p_bheader_wrong_hdr = encode_tsc(2, txids[2], False, 1, hdr2, nodes_idx2)
    p_mroot_bad = encode_tsc(2, txids[2], False, 2, bytes([root[0] ^ 1]) + root[1:], nodes_idx2)
    p_tree_flag = bytes([p_height_txid[0] | 0x08]) + p_height_txid[1:]
    p_comp_flag = bytes([p_height_txid[0] | 0x10]) + p_height_txid[1:]
    p_trailing = p_height_txid + b"\x00"
    p_truncated = p_height_txid[:-4]

    exp_ok_tx2 = {"height": h1, "blockHash": bh1.hex(), "txid": txids[2].hex(), "merkleRoot": root.hex()}
    exp_ok_tx4 = {"height": h1, "blockHash": bh1.hex(), "txid": txids[4].hex(), "merkleRoot": root.hex()}
    exp_ok_gen = {"height": 0, "blockHash": gen_bh.hex(), "txid": gen_root.hex(), "merkleRoot": gen_root.hex()}

    return [
        # Positive cases
        {"name": "pos_height_txid_strict", "proof": p_height_txid.hex(), "headers": canon_both,
         "allowLegacy": False, "checkPow": False, "claimedHeight": h1, "expectedTxid": txids[2].hex(),
         "expectStatus": "ok", "expectCode": 0, "expect": exp_ok_tx2},
        {"name": "pos_height_fulltx_dup", "proof": p_height_full.hex(), "headers": canon_both,
         "allowLegacy": False, "checkPow": False, "claimedHeight": None, "expectedTxid": txids[4].hex(),
         "expectStatus": "ok", "expectCode": 0, "expect": exp_ok_tx4},
        {"name": "pos_legacy_blockhash_by_scan", "proof": p_bhash.hex(), "headers": canon_both,
         "allowLegacy": True, "checkPow": False, "claimedHeight": None, "expectedTxid": txids[2].hex(),
         "expectStatus": "ok", "expectCode": 0, "expect": exp_ok_tx2},
        {"name": "pos_legacy_blockhash_at_height", "proof": p_bhash.hex(), "headers": canon_both,
         "allowLegacy": True, "checkPow": False, "claimedHeight": h1, "expectedTxid": txids[2].hex(),
         "expectStatus": "ok", "expectCode": 0, "expect": exp_ok_tx2},
        {"name": "pos_legacy_header_by_scan", "proof": p_bheader.hex(), "headers": canon_both,
         "allowLegacy": True, "checkPow": False, "claimedHeight": None, "expectedTxid": txids[2].hex(),
         "expectStatus": "ok", "expectCode": 0, "expect": exp_ok_tx2},
        {"name": "pos_legacy_mroot_by_scan", "proof": p_mroot.hex(), "headers": canon_both,
         "allowLegacy": True, "checkPow": False, "claimedHeight": None, "expectedTxid": txids[2].hex(),
         "expectStatus": "ok", "expectCode": 0, "expect": exp_ok_tx2},
        {"name": "pos_genesis_singleton_pow", "proof": p_genesis.hex(), "headers": canon_genesis,
         "allowLegacy": False, "checkPow": True, "claimedHeight": 0, "expectedTxid": gen_root.hex(),
         "expectStatus": "ok", "expectCode": 0, "expect": exp_ok_gen},

        # Adversarial / negative controls
        {"name": "neg_relabel_height_mismatch", "proof": p_height_txid.hex(), "headers": canon_both,
         "allowLegacy": False, "checkPow": False, "claimedHeight": h2, "expectedTxid": txids[2].hex(),
         "expectStatus": "invalid-receipt", "expectCode": 9},
        {"name": "neg_relabel_bhash_wrong_height", "proof": p_bhash.hex(), "headers": canon_both,
         "allowLegacy": True, "checkPow": False, "claimedHeight": h2, "expectedTxid": txids[2].hex(),
         "expectStatus": "invalid-receipt", "expectCode": 9},
        {"name": "neg_relabel_header_wrong_height", "proof": p_bheader.hex(), "headers": canon_both,
         "allowLegacy": True, "checkPow": False, "claimedHeight": h2, "expectedTxid": txids[2].hex(),
         "expectStatus": "invalid-receipt", "expectCode": 9},
        {"name": "neg_relabel_mroot_wrong_height", "proof": p_mroot.hex(), "headers": canon_both,
         "allowLegacy": True, "checkPow": False, "claimedHeight": h2, "expectedTxid": txids[2].hex(),
         "expectStatus": "invalid-receipt", "expectCode": 9},
        {"name": "neg_height_wrong_root", "proof": p_height_bad_root.hex(), "headers": canon_both,
         "allowLegacy": False, "checkPow": False, "claimedHeight": h1, "expectedTxid": txids[2].hex(),
         "expectStatus": "invalid-receipt", "expectCode": 9},
        {"name": "neg_bhash_wrong_hash_at_h1", "proof": p_bhash_wrong.hex(), "headers": canon_both,
         "allowLegacy": True, "checkPow": False, "claimedHeight": h1, "expectedTxid": txids[2].hex(),
         "expectStatus": "invalid-receipt", "expectCode": 9},
        {"name": "neg_header_internal_bad_root_empty_chain", "proof": p_bheader_bad_root.hex(), "headers": [],
         "allowLegacy": True, "checkPow": False, "claimedHeight": None, "expectedTxid": None,
         "expectStatus": "invalid-receipt", "expectCode": 9},
        {"name": "neg_header_wrong_hdr", "proof": p_bheader_wrong_hdr.hex(), "headers": canon_both,
         "allowLegacy": True, "checkPow": False, "claimedHeight": h2, "expectedTxid": None,
         "expectStatus": "invalid-receipt", "expectCode": 9},
        {"name": "neg_mroot_internal_bad_root_empty_chain", "proof": p_mroot_bad.hex(), "headers": [],
         "allowLegacy": True, "checkPow": False, "claimedHeight": None, "expectedTxid": None,
         "expectStatus": "invalid-receipt", "expectCode": 9},
        {"name": "neg_wrong_expected_subject", "proof": p_height_txid.hex(), "headers": canon_both,
         "allowLegacy": False, "checkPow": False, "claimedHeight": h1, "expectedTxid": txids[0].hex(),
         "expectStatus": "invalid-receipt", "expectCode": 9},
        {"name": "neg_deprecated_bhash_policy", "proof": p_bhash.hex(), "headers": canon_both,
         "allowLegacy": False, "checkPow": False, "claimedHeight": None, "expectedTxid": None,
         "expectStatus": "unsupported", "expectCode": 7},
        {"name": "neg_deprecated_header_policy", "proof": p_bheader.hex(), "headers": canon_both,
         "allowLegacy": False, "checkPow": False, "claimedHeight": None, "expectedTxid": None,
         "expectStatus": "unsupported", "expectCode": 7},
        {"name": "neg_deprecated_mroot_policy", "proof": p_mroot.hex(), "headers": canon_both,
         "allowLegacy": False, "checkPow": False, "claimedHeight": None, "expectedTxid": None,
         "expectStatus": "unsupported", "expectCode": 7},
        {"name": "neg_unknown_chain_context_height", "proof": p_height_txid.hex(), "headers": canon_only_h2,
         "allowLegacy": False, "checkPow": False, "claimedHeight": None, "expectedTxid": txids[2].hex(),
         "expectStatus": "missing-dependency", "expectCode": 16},
        {"name": "neg_unknown_chain_context_bhash", "proof": p_bhash.hex(), "headers": canon_only_h2,
         "allowLegacy": True, "checkPow": False, "claimedHeight": None, "expectedTxid": txids[2].hex(),
         "expectStatus": "missing-dependency", "expectCode": 16},
        {"name": "neg_unordered_canonical_view", "proof": p_height_txid.hex(), "headers": canon_unordered,
         "allowLegacy": False, "checkPow": False, "claimedHeight": h1, "expectedTxid": txids[2].hex(),
         "expectStatus": "untrusted-anchor", "expectCode": 10},
        {"name": "neg_pow_insufficient_work", "proof": p_height_txid.hex(), "headers": canon_both,
         "allowLegacy": False, "checkPow": True, "claimedHeight": h1, "expectedTxid": txids[2].hex(),
         "expectStatus": "invalid-receipt", "expectCode": 9},
        {"name": "neg_tree_flag_unsupported", "proof": p_tree_flag.hex(), "headers": canon_both,
         "allowLegacy": True, "checkPow": False, "claimedHeight": None, "expectedTxid": None,
         "expectStatus": "unsupported", "expectCode": 7},
        {"name": "neg_composite_flag_unsupported", "proof": p_comp_flag.hex(), "headers": canon_both,
         "allowLegacy": True, "checkPow": False, "claimedHeight": None, "expectedTxid": None,
         "expectStatus": "unsupported", "expectCode": 7},
        {"name": "neg_trailing_byte", "proof": p_trailing.hex(), "headers": canon_both,
         "allowLegacy": False, "checkPow": False, "claimedHeight": None, "expectedTxid": None,
         "expectStatus": "trailing", "expectCode": 4},
        {"name": "neg_truncated", "proof": p_truncated.hex(), "headers": canon_both,
         "allowLegacy": False, "checkPow": False, "claimedHeight": None, "expectedTxid": None,
         "expectStatus": "truncated", "expectCode": 3},
    ]


def run_js_check(stage: Path, node_bin: str, cases: list[dict]) -> None:
    js_path = (stage / "js" / "esm" / "consumer.mjs").resolve()
    js_code = r"""
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
const [modPath, casesPath] = process.argv.slice(-2);
const mod = await import(pathToFileURL(modPath).href);
const cases = JSON.parse(readFileSync(casesPath, 'utf8'));
const hexToBytes = (h) => new Uint8Array(Buffer.from(h, 'hex'));
const bytesToHex = (b) => Buffer.from(b).toString('hex');
let okCount = 0;
for (const c of cases) {
  const opts = {
    headers: c.headers.map(h => ({ height: BigInt(h.height), id: hexToBytes(h.id), header: hexToBytes(h.header) })),
    allowLegacyTargets: c.allowLegacy,
    checkPow: c.checkPow,
    claimedHeight: c.claimedHeight === null ? null : BigInt(c.claimedHeight),
    expectedTxid: c.expectedTxid === null ? null : hexToBytes(c.expectedTxid),
  };
  const r = mod.verifyTscProof(hexToBytes(c.proof), opts);
  if (r.status !== c.expectStatus) {
    throw new Error(`${c.name}: expected status ${c.expectStatus}, got ${r.status}`);
  }
  if (c.expectStatus === 'ok') {
    const v = r.verified;
    if (v.height !== BigInt(c.expect.height) ||
        bytesToHex(v.blockHash) !== c.expect.blockHash ||
        bytesToHex(v.txid) !== c.expect.txid ||
        bytesToHex(v.merkleRoot) !== c.expect.merkleRoot) {
      throw new Error(`${c.name}: verified mismatch ${JSON.stringify({
        h: v.height.toString(), bh: bytesToHex(v.blockHash), tx: bytesToHex(v.txid), mr: bytesToHex(v.merkleRoot)
      })}`);
    }
  }
  okCount++;
}
console.log(`JS TSC verify consumer OK: ${okCount} cases`);
"""
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, dir="/tmp") as tf:
        json.dump(cases, tf)
        cases_file = tf.name
    try:
        win_mod = subprocess.check_output(["wslpath", "-w", str(js_path)], text=True).strip()
        win_cases = subprocess.check_output(["wslpath", "-w", cases_file], text=True).strip()
        res = subprocess.run([node_bin, "--input-type=module", "-e", js_code, win_mod, win_cases],
                             capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"JS check failed:\nSTDOUT: {res.stdout}\nSTDERR: {res.stderr}")
        print(res.stdout.strip())
    finally:
        os.unlink(cases_file)


def run_c_check(stage: Path, cases: list[dict]) -> None:
    c_dir = (stage / "c").resolve()
    worker = c_dir / "libexec" / "bendbsv-worker"
    inc = c_dir / "include"
    lib = c_dir / "lib" / "libbendbsv.a"

    def c_arr(hex_s: str) -> str:
        bs = bytes.fromhex(hex_s)
        return "{ " + (", ".join(str(b) for b in bs) if bs else "0") + " }"

    c_lines = [
        '#include "bendbsv.h"',
        "#include <stdio.h>",
        "#include <string.h>",
        "int main(int argc, char **argv) {",
        "  if (argc < 2) return 2;",
        "  const char *w = argv[1];",
        "  bendbsv_session *sess = NULL;",
        "  if (bendbsv_session_open(w, NULL, 5000, &sess) != BENDBSV_OK) { fprintf(stderr, \"session_open failed\\n\"); return 3; }",
        "  int checked = 0;",
    ]
    for i, c in enumerate(cases):
        p_len = len(bytes.fromhex(c["proof"]))
        c_lines.append("  {")
        c_lines.append(f"    const uint8_t proof[{max(p_len, 1)}] = {c_arr(c['proof'])};")
        nh = len(c["headers"])
        if nh > 0:
            c_lines.append(f"    bendbsv_canonical_header hdrs[{nh}];")
            for j, h in enumerate(c["headers"]):
                c_lines.append(f"    hdrs[{j}].height = {h['height']}ULL;")
                c_lines.append(f"    const uint8_t hid_{j}[32] = {c_arr(h['id'])}; memcpy(hdrs[{j}].id, hid_{j}, 32);")
                c_lines.append(f"    const uint8_t hb_{j}[80] = {c_arr(h['header'])}; memcpy(hdrs[{j}].header, hb_{j}, 80);")
        c_lines.append("    bendbsv_tsc_verify_options o;")
        c_lines.append("    memset(&o, 0, sizeof o);")
        c_lines.append(f"    o.allow_legacy_targets = {1 if c['allowLegacy'] else 0};")
        c_lines.append(f"    o.check_pow = {1 if c['checkPow'] else 0};")
        if c["claimedHeight"] is not None:
            c_lines.append("    o.has_claimed_height = 1;")
            c_lines.append(f"    o.claimed_height = {c['claimedHeight']}ULL;")
        if c["expectedTxid"] is not None:
            c_lines.append("    o.has_expected_txid = 1;")
            c_lines.append(f"    const uint8_t etx[32] = {c_arr(c['expectedTxid'])}; memcpy(o.expected_txid, etx, 32);")
        if nh > 0:
            c_lines.append(f"    o.headers = hdrs; o.header_count = {nh};")
        c_lines.append("    bendbsv_tsc_verified out;")
        c_lines.append(f"    bendbsv_status st = bendbsv_session_tsc_verify(sess, proof, {p_len}, &o, &out);")
        c_lines.append(f"    if (st != {c['expectCode']}) {{ fprintf(stderr, \"FAIL {c['name']} session: got %d want {c['expectCode']}\\n\", st); return 10; }}")
        if c["expectCode"] == 0:
            ex = c["expect"]
            c_lines.append(f"    const uint8_t ebh[32] = {c_arr(ex['blockHash'])};")
            c_lines.append(f"    const uint8_t etxid[32] = {c_arr(ex['txid'])};")
            c_lines.append(f"    const uint8_t emr[32] = {c_arr(ex['merkleRoot'])};")
            c_lines.append(f"    if (out.height != {ex['height']}ULL || memcmp(out.block_hash, ebh, 32) || memcmp(out.txid, etxid, 32) || memcmp(out.merkle_root, emr, 32)) {{ fprintf(stderr, \"FAIL {c['name']} payload mismatch\\n\"); return 11; }}")
        if i in (0, 6, 7, 20):  # also test stateless oneshot path!
            c_lines.append("    bendbsv_tsc_verified out2;")
            c_lines.append(f"    bendbsv_status st2 = bendbsv_tsc_verify(w, proof, {p_len}, &o, &out2);")
            c_lines.append(f"    if (st2 != {c['expectCode']}) {{ fprintf(stderr, \"FAIL {c['name']} oneshot: got %d want {c['expectCode']}\\n\", st2); return 12; }}")
        c_lines.append("    checked++;")
        c_lines.append("  }")
    c_lines += [
        "  bendbsv_session_close(sess);",
        '  printf("C TSC verify consumer OK: %d cases (session + oneshot)\\n", checked);',
        "  return 0;",
        "}",
    ]
    with tempfile.TemporaryDirectory(prefix="tsc_c_") as td:
        src = Path(td) / "test_tsc.c"
        exe = Path(td) / "test_tsc"
        src.write_text("\n".join(c_lines) + "\n", encoding="utf-8")
        cc = subprocess.run(
            ["clang", "-std=c99", "-Wall", "-Wextra", "-Werror", "-O2",
             f"-I{inc}", str(src), str(lib), "-lpthread", "-o", str(exe)],
            capture_output=True, text=True,
        )
        if cc.returncode != 0:
            raise RuntimeError(f"clang failed:\n{cc.stderr}")
        run = subprocess.run([str(exe), str(worker)], capture_output=True, text=True)
        if run.returncode != 0:
            raise RuntimeError(f"C check failed:\nSTDOUT: {run.stdout}\nSTDERR: {run.stderr}")
        print(run.stdout.strip())


def main() -> None:
    if len(sys.argv) != 3:
        sys.exit("usage: merkle_proofs_check.py <staged-consumer-dir> <node-bin>")
    stage = Path(sys.argv[1])
    node_bin = sys.argv[2]
    check_published_vectors()
    cases = build_cases()
    run_js_check(stage, node_bin, cases)
    run_c_check(stage, cases)


if __name__ == "__main__":
    main()
