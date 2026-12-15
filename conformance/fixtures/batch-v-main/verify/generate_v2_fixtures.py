#!/usr/bin/env python3
"""
Append v2 offline verify CLI end-to-end fixtures (bsv-plan-public-api-v2-cli)
onto the 20 retained baseline fixtures in conformance/fixtures/batch-v-main/verify/fixtures.jsonl.

All vectors come directly from already-pinned conformance suites:
  - Raw mainnet tx from fixtures.jsonl (baseline tx-parses)
  - Multi-input BIP-143 & Chronicle OTDA spends and SPV packages from
    conformance/fixtures/spv-package/fixtures.jsonl
  - Pinned @bsv/sdk@4.0.1 BRC-77/78 message envelopes from
    conformance/fixtures/batch-v-worker/messages-interop/generate_interop_fixtures.py
  - Pinned @bsv/sdk@4.0.1 BRC-52 certificate from
    conformance/fixtures/batch-v-worker/certificates-interop/generate_interop_fixtures.py
"""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
FIXTURES_PATH = HERE / "fixtures.jsonl"

BASELINE_IDS = {
    "tx-parses",
    "tx-truncated",
    "tx-txid",
    "bump-verified",
    "bump-corrupt-sibling",
    "bump-no-anchor",
    "beef-verified",
    "beef-missing-ancestor",
    "beef-conflicting-outpoint",
    "beef-max-vout-graph",
    "beef-max-vout-atomic",
    "script-p2pkh-valid",
    "script-corrupt-sig",
    "script-no-context",
    "script-opcode-unsupported",
    "script-budget-exhausted",
    "malformed-request-json",
    "missing-request-file",
    "beef-known-assumed",
    "beef-bad-transaction",
}


def le64(n: int) -> str:
    return int(n).to_bytes(8, "little").hex()


def le32(n: int) -> str:
    return int(n).to_bytes(4, "little").hex()


def read_varint(b: bytes, p: int):
    v = b[p]
    p += 1
    if v < 253:
        return v, p
    if v == 253:
        return int.from_bytes(b[p : p + 2], "little"), p + 2
    if v == 254:
        return int.from_bytes(b[p : p + 4], "little"), p + 4
    return int.from_bytes(b[p : p + 8], "little"), p + 8


def parse_raw_tx(b: bytes, p: int):
    ver = int.from_bytes(b[p : p + 4], "little")
    p += 4
    n_in, p = read_varint(b, p)
    ins = []
    for _ in range(n_in):
        txid = b[p : p + 32]
        p += 32
        vout = int.from_bytes(b[p : p + 4], "little")
        p += 4
        slen, p = read_varint(b, p)
        script = b[p : p + slen]
        p += slen
        seq = int.from_bytes(b[p : p + 4], "little")
        p += 4
        ins.append({"txid": txid, "vout": vout, "script": script, "sequence": seq})
    n_out, p = read_varint(b, p)
    outs = []
    for _ in range(n_out):
        sats = int.from_bytes(b[p : p + 8], "little")
        p += 8
        slen, p = read_varint(b, p)
        script = b[p : p + slen]
        p += slen
        outs.append({"satoshis": sats, "script": script})
    lt = int.from_bytes(b[p : p + 4], "little")
    p += 4
    return {"version": ver, "inputs": ins, "outputs": outs, "locktime": lt}, p


def parse_beef_v2_txs(beef_hex: str):
    """Extract raw tx records from a BEEF V2 fixture to build multi-input script contexts."""
    b = bytes.fromhex(beef_hex)
    assert b[:4] == b"\x02\x00\xbe\xef"
    p = 4
    n_bumps, p = read_varint(b, p)
    for _ in range(n_bumps):
        _, p = read_varint(b, p)  # block_height
        th = b[p]
        p += 1
        for _ in range(th):
            nl, p = read_varint(b, p)
            for _ in range(nl):
                _, p = read_varint(b, p)
                fl = b[p]
                p += 1
                if fl != 1:
                    p += 32
    n_txs, p = read_varint(b, p)
    txs = []
    for _ in range(n_txs):
        fmt = b[p]
        p += 1
        if fmt == 1:
            _, p = read_varint(b, p)  # bump_index
            tx, p = parse_raw_tx(b, p)
            txs.append(tx)
        elif fmt == 0:
            tx, p = parse_raw_tx(b, p)
            txs.append(tx)
        else:
            p += 32
    return txs


def spv_view_to_cli(v):
    anchor = None
    if v["anchor"] is not None:
        anchor = {"height_le_hex": le64(int(v["anchor"]["height"])), "id_hex": v["anchor"]["id"]}
    return {
        "base_le_hex": le64(int(v["base_height"])),
        "headers_hex": v["headers_hex"],
        "anchor": anchor,
    }


def main():
    existing = [json.loads(l) for l in FIXTURES_PATH.read_text(encoding="utf-8").splitlines() if l.strip()]
    baseline = [c for c in existing if c["id"] in BASELINE_IDS]
    assert len(baseline) == 20, f"expected 20 baseline CLI fixtures, found {len(baseline)}"

    tx_mainnet_hex = next(c for c in baseline if c["id"] == "tx-parses")["request"]["tx_hex"]

    spv_rows = {
        json.loads(l)["id"]: json.loads(l)
        for l in (ROOT / "conformance/fixtures/spv-package/fixtures.jsonl").read_text(encoding="utf-8").splitlines()
        if l.strip()
    }

    # Multi-input BIP-143 tx (hop 1 in spv-multi-hop-beef-v2: 2 inputs spending coinbase outputs 0 & 1)
    txs_bip143 = parse_beef_v2_txs(spv_rows["spv-multi-hop-beef-v2"]["bytes"])
    coinbase_bip143 = txs_bip143[0]
    hop1_bip143 = txs_bip143[1]
    assert len(hop1_bip143["inputs"]) == 2

    # Multi-input Chronicle OTDA tx (hop 1 in spv-multi-input-chronicle: input 1 signed with Chronicle OTDA)
    txs_chron = parse_beef_v2_txs(spv_rows["spv-multi-input-chronicle"]["bytes"])
    coinbase_chron = txs_chron[0]
    hop1_chron = txs_chron[1]
    assert len(hop1_chron["inputs"]) == 2

    def multi_input_req(req_id, tx, parent_tx, idx, flags, mutate_input0=False):
        ins = []
        for i, inp in enumerate(tx["inputs"]):
            txid_b = bytearray(inp["txid"])
            if mutate_input0 and i == 0:
                txid_b[0] ^= 0xFF
            ins.append({"txid_hex": txid_b.hex(), "vout": inp["vout"], "sequence": inp["sequence"]})
        src_out = parent_tx["outputs"][tx["inputs"][idx]["vout"]]
        return {
            "id": req_id,
            "op": "script",
            "unlock_hex": tx["inputs"][idx]["script"].hex(),
            "lock_hex": src_out["script"].hex(),
            "context": {
                "flags": flags,
                "u_fuel": 200,
                "l_fuel": 200,
                "inputs": ins,
                "input_index": idx,
                "source_satoshis_le_hex": le64(src_out["satoshis"]),
                "version_le_hex": le32(tx["version"]),
                "locktime_le_hex": le32(tx["locktime"]),
                "outputs": [
                    {"satoshis_le_hex": le64(o["satoshis"]), "script_hex": o["script"].hex()}
                    for o in tx["outputs"]
                ],
            },
        }

    # Pinned BRC-77/78 SDK vectors
    SDK_DESIGNATED = "4242330102347d79020cf8914031ed69aae2dd7f6e6ce7e036d2976e50c3e3c412165df746035e7c830fcdd0ca30dc875beae26e8c805ba633ae3451ec335550696fff072153b2153481b241890eda06c6833cb2aca815c3782e2aa0a110c7eff8ce05f2e1703045022100fa32f39b525a6b966e6e09adfaa500d73dd4128a14e26dc7669db66d6c00d62d02202eaab6f466c16add43f0d594a72805f023aef123720e18f5a81b0f7b48f6333f"
    SDK_ANYONE = "4242330102347d79020cf8914031ed69aae2dd7f6e6ce7e036d2976e50c3e3c412165df7460067f044466bcfd8ddf09a0ff98d69671692a85e83974490e38458221459cbf39530440220564999309ed01531075346c20bca1efc3063278e22519ac6c10e1db10347a1c30220084085b120dd5287bb30744dd985200c6023ac11f8a1f5fdfb169035b0a05f10"
    SDK_ENCRYPTED = "4242103302347d79020cf8914031ed69aae2dd7f6e6ce7e036d2976e50c3e3c412165df746035e7c830fcdd0ca30dc875beae26e8c805ba633ae3451ec335550696fff07215356a303574313ae58d0132a92faaaeab0e3920f9ba077f19b004594a141bcea7308bfb7d1721b08c6abe1617e665eb37c08a1a0d305556daf84f2da8fc393c81e8399842255d0a74b77cd224d0db7cf771f6a9a0b708ef174c07d4504e7495ab9771f56715bfc5c0d093637cafb472335ac59ba8c882fabf60e148faa82200887c197cffdd2b2a22ad8681fa4"
    SDK_PLAINTEXT = "42656e642d425356204261746368205620776f726b65723a2073656c65637469766520726576656c6174696f6e20696e7465726f7020766563746f72"
    SDK_SIGNED_MSG = b"Bend-BSV Batch V worker: BRC-77/78 SDK interop vector".hex()
    RECIPIENT_PRIV = "20" + "00" * 30 + "02"
    SDK_DESIGNATED_TAMPERED = (
        SDK_DESIGNATED[:-4] + ("%02x" % (int(SDK_DESIGNATED[-4:-2], 16) ^ 0x01)) + SDK_DESIGNATED[-2:]
    )
    SDK_ENCRYPTED_TAMPERED = (
        SDK_ENCRYPTED[:-2] + ("%02x" % (int(SDK_ENCRYPTED[-2:], 16) ^ 0x01))
    )

    # Pinned BRC-52 SDK certificate
    CERT_TYPE = bytes(range(1, 33)).hex()
    CERT_SERIAL = bytes(range(0x65, 0x85)).hex()
    CERT_SUBJECT = "0371102fc86b5c576c72f411e083cc03eb83d1b55065406ba2a483208dbb5074ab"
    CERT_CERTIFIER = "02bb58b5feca505c74edc000d8282fc556e51a1024fc8e7d7e56c6f887c5c8d5f2"
    CERT_REV_TXID = "00" * 31 + "01"

    # Synthetic host observations for the signed certificate's exact outpoint.
    def cert_policy(status):
        return {"trusted_certifiers_hex": [CERT_CERTIFIER], "revocation_outpoints": [
            {"txid_hex": CERT_REV_TXID, "vout": 7, "status": status}
        ]}

    CERT_ALPHA_VAL = b"ooBlpt+No+I4zO2+VWAKFt82i07SPPRmpTRF2uXLCukyHMmL6Jrfmcq9g8cAzkZ4c8ZRhICDSK3GtJDJZ7M1ZFHpGYvq1r1t9YeUOrCazAxucRvjkLLs".hex()
    CERT_BETA_VAL = b"ye27fDrR2f0O7KZNUDWpqjLQl14knckd+A/IyZ/6ySKf9zxr0cl51aOWkw3K3Yx3mShTOrG7kEGV/gmFew==".hex()
    CERT_SIG = "3045022100ae24efa2d99ca747c3f445ca761675be980da3799dd979ab845a2e3162c6bc8f02204bf93543511f9667850f645dfcb297bf8a144176f702961df2e3cd121209e9be"
    CERT_SIG_TAMPERED = CERT_SIG[:-2] + ("%02x" % (int(CERT_SIG[-2:], 16) ^ 0x01))
    CERT_PREIMAGE = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2065666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f80818283840371102fc86b5c576c72f411e083cc03eb83d1b55065406ba2a483208dbb5074ab02bb58b5feca505c74edc000d8282fc556e51a1024fc8e7d7e56c6f887c5c8d5f20000000000000000000000000000000000000000000000000000000000000001070205616c706861746f6f426c70742b4e6f2b49347a4f322b5657414b46743832693037535050526d705452463275584c43756b79484d6d4c364a72666d637139673863417a6b5a3463385a5268494344534b3347744a444a5a374d315a4648704759767131723174395965554f7243617a4178756352766a6b4c4c7304626574615479653237664472523266304f374b5a4e55445770716a4c516c31346b6e636b642b412f49795a2f3679534b66397a787230636c3531614f576b77334b335978336d5368544f7247376b4547562f676d4665773d3d"
    CERT_WIRE = CERT_PREIMAGE + CERT_SIG

    cert_rec = {
        "type_hex": CERT_TYPE,
        "serial_hex": CERT_SERIAL,
        "subject_hex": CERT_SUBJECT,
        "certifier_hex": CERT_CERTIFIER,
        "revocation_txid_hex": CERT_REV_TXID,
        "revocation_vout": 7,
        "fields": [
            {"name_hex": b"alpha".hex(), "value_hex": CERT_ALPHA_VAL},
            {"name_hex": b"beta".hex(), "value_hex": CERT_BETA_VAL},
        ],
        "signature_hex": CERT_SIG,
    }
    cert_rec_bad_sig = dict(cert_rec, signature_hex=CERT_SIG_TAMPERED)

    v2_cases = [
        # (a) Checked deserialize on tx & txid
        {
            "id": "tx-trailing-byte-rejected",
            "op": "tx",
            "request": {"id": "tx-trailing-byte-rejected", "op": "tx", "tx_hex": tx_mainnet_hex + "00"},
            "expected": {"outcome": "invalid", "scope": "syntax", "detail": "tx-parse"},
            "source": {"fixture_id": "raw-mainnet-parse+00", "revision": "bsv-plan-public-api-v2-cli", "note": "deserialize_checked rejects trailing byte"},
        },
        {
            "id": "txid-trailing-byte-rejected",
            "op": "txid",
            "request": {"id": "txid-trailing-byte-rejected", "op": "txid", "tx_hex": tx_mainnet_hex + "00"},
            "expected": {"outcome": "invalid", "scope": "txid", "detail": "tx-parse"},
            "source": {"fixture_id": "raw-mainnet-txid+00", "revision": "bsv-plan-public-api-v2-cli", "note": "txid uses deserialize_checked and rejects trailing byte"},
        },
        # (b) Multi-input script SIGHASH_ALL / FORKID / Chronicle OTDA
        {
            "id": "script-multi-input-forkid-input1-valid",
            "op": "script",
            "request": multi_input_req("script-multi-input-forkid-input1-valid", hop1_bip143, coinbase_bip143, 1, 29, False),
            "expected": {"outcome": "valid", "scope": "script", "detail": ""},
            "source": {"fixture_id": "spv-multi-hop-beef-v2:hop1:in1", "revision": "conformance/fixtures/spv-package/fixtures.jsonl", "note": "2-input BIP-143 spend verified at input_index=1 with full context.inputs"},
        },
        {
            "id": "script-multi-input-chronicle-otda-input1-valid",
            "op": "script",
            "request": multi_input_req("script-multi-input-chronicle-otda-input1-valid", hop1_chron, coinbase_chron, 1, 31, False),
            "expected": {"outcome": "valid", "scope": "script", "detail": ""},
            "source": {"fixture_id": "spv-multi-input-chronicle:hop1:in1", "revision": "conformance/fixtures/spv-package/fixtures.jsonl", "note": "2-input Chronicle OTDA spend verified at input_index=1 with full context.inputs"},
        },
        {
            "id": "script-multi-input-wrong-other-input-reject",
            "op": "script",
            "request": multi_input_req("script-multi-input-wrong-other-input-reject", hop1_bip143, coinbase_bip143, 1, 29, True),
            "expected": {"outcome": "invalid", "scope": "script", "detail": "Signature"},
            "source": {"fixture_id": "spv-multi-hop-beef-v2:hop1:in1-mut-in0", "revision": "conformance/fixtures/spv-package/fixtures.jsonl", "note": "mutating sibling input 0 invalidates input 1 hashPrevouts (NULLFAIL -> Signature)"},
        },
        # (c.1) op: spv-spend
        {
            "id": "spv-spend-beef-v2-valid",
            "op": "spv-spend",
            "request": {
                "id": "spv-spend-beef-v2-valid",
                "op": "spv-spend",
                "mode": "beef",
                "beef_hex": spv_rows["spv-multi-hop-beef-v2"]["bytes"],
                "view": spv_view_to_cli(spv_rows["spv-multi-hop-beef-v2"]["view"]),
                "policy": {"flags": 29, "budget": 200, "minimum_tx_fee_le_hex": le64(1), "finality": None},
            },
            "expected": {"outcome": "valid", "scope": "spv-spend", "detail": spv_rows["spv-multi-hop-beef-v2"]["expected"]["txid"]},
            "source": {"fixture_id": "spv-multi-hop-beef-v2", "revision": "conformance/fixtures/spv-package/fixtures.jsonl", "note": "multi-hop BEEF V2 full SPV + Script spend verification"},
        },
        {
            "id": "spv-spend-atomic-v2-valid",
            "op": "spv-spend",
            "request": {
                "id": "spv-spend-atomic-v2-valid",
                "op": "spv-spend",
                "mode": "atomic",
                "atomic_hex": spv_rows["spv-multi-hop-atomic-v2"]["bytes"],
                "view": spv_view_to_cli(spv_rows["spv-multi-hop-atomic-v2"]["view"]),
                "policy": {"flags": 29, "budget": 200, "minimum_tx_fee_le_hex": le64(1), "finality": None},
            },
            "expected": {"outcome": "valid", "scope": "spv-spend", "detail": spv_rows["spv-multi-hop-atomic-v2"]["expected"]["txid"]},
            "source": {"fixture_id": "spv-multi-hop-atomic-v2", "revision": "conformance/fixtures/spv-package/fixtures.jsonl", "note": "Atomic BEEF full SPV + Script spend verification"},
        },
        {
            "id": "spv-spend-no-anchor-missing-context",
            "op": "spv-spend",
            "request": {
                "id": "spv-spend-no-anchor-missing-context",
                "op": "spv-spend",
                "mode": "beef",
                "beef_hex": spv_rows["spv-no-trusted-anchor"]["bytes"],
                "view": spv_view_to_cli(spv_rows["spv-no-trusted-anchor"]["view"]),
                "policy": {"flags": 29, "budget": 200, "minimum_tx_fee_le_hex": le64(1), "finality": None},
            },
            "expected": {"outcome": "missing-context", "scope": "spv-spend", "detail": "untrusted-anchor"},
            "source": {"fixture_id": "spv-no-trusted-anchor", "revision": "conformance/fixtures/spv-package/fixtures.jsonl", "note": "unanchored view never produces valid spv-spend"},
        },
        {
            "id": "spv-spend-bad-pow-invalid",
            "op": "spv-spend",
            "request": {
                "id": "spv-spend-bad-pow-invalid",
                "op": "spv-spend",
                "mode": "beef",
                "beef_hex": spv_rows["spv-header-work-rejected"]["bytes"],
                "view": spv_view_to_cli(spv_rows["spv-header-work-rejected"]["view"]),
                "policy": {"flags": 29, "budget": 200, "minimum_tx_fee_le_hex": le64(1), "finality": None},
            },
            "expected": {"outcome": "invalid", "scope": "spv-spend", "detail": "InsufficientWork"},
            "source": {"fixture_id": "spv-header-work-rejected", "revision": "conformance/fixtures/spv-package/fixtures.jsonl", "note": "insufficient header PoW rejected"},
        },
        {
            "id": "spv-spend-fee-below-policy-invalid",
            "op": "spv-spend",
            "request": {
                "id": "spv-spend-fee-below-policy-invalid",
                "op": "spv-spend",
                "mode": "beef",
                "beef_hex": spv_rows["spv-multi-hop-beef-v2"]["bytes"],
                "view": spv_view_to_cli(spv_rows["spv-multi-hop-beef-v2"]["view"]),
                "policy": {"flags": 29, "budget": 200, "minimum_tx_fee_le_hex": le64(1000), "finality": None},
            },
            "expected": {"outcome": "invalid", "scope": "spv-spend", "detail": "FeeBelowPolicy"},
            "source": {"fixture_id": "spv-multi-hop-beef-v2:min-fee-1000", "revision": "conformance/fixtures/spv-package/fixtures.jsonl", "note": "minimum_tx_fee policy rejects 300-sat hop fee"},
        },
        # (c.1b) op: spv-spend BRC-67 receipt profile vs generic-package profile (bsv-spv-receipt-profile)
        {
            "id": "spv-spend-zero-fee-generic-valid",
            "op": "spv-spend",
            "request": {
                "id": "spv-spend-zero-fee-generic-valid",
                "op": "spv-spend",
                "mode": "beef",
                "profile": "generic-package",
                "beef_hex": spv_rows["spv-zero-fee-subject-generic-ok"]["bytes"],
                "view": spv_view_to_cli(spv_rows["spv-zero-fee-subject-generic-ok"]["view"]),
                "policy": {"flags": 29, "budget": 200, "minimum_tx_fee_le_hex": le64(0), "finality": None},
            },
            "expected": {
                "outcome": "valid",
                "scope": "spv-package",
                "detail": spv_rows["spv-zero-fee-subject-generic-ok"]["expected"]["txid"],
            },
            "source": {"fixture_id": "spv-zero-fee-subject-generic-ok", "revision": "conformance/fixtures/spv-package/fixtures.jsonl", "note": "zero-fee valid signed subject passes explicit generic-package profile under scope spv-package"},
        },
        {
            "id": "spv-spend-zero-fee-receipt-invalid",
            "op": "spv-spend",
            "request": {
                "id": "spv-spend-zero-fee-receipt-invalid",
                "op": "spv-spend",
                "mode": "beef",
                "beef_hex": spv_rows["spv-zero-fee-subject-receipt-reject"]["bytes"],
                "view": spv_view_to_cli(spv_rows["spv-zero-fee-subject-receipt-reject"]["view"]),
                "policy": {"flags": 29, "budget": 200, "minimum_tx_fee_le_hex": le64(0), "finality": None},
            },
            "expected": {"outcome": "invalid", "scope": "spv-spend", "detail": "SubjectFeeNotPositive"},
            "source": {"fixture_id": "spv-zero-fee-subject-receipt-reject", "revision": "conformance/fixtures/spv-package/fixtures.jsonl", "note": "default brc67-receipt profile rejects zero-fee subject even when minimum_tx_fee is zero"},
        },
        {
            "id": "spv-spend-one-sat-receipt-valid",
            "op": "spv-spend",
            "request": {
                "id": "spv-spend-one-sat-receipt-valid",
                "op": "spv-spend",
                "mode": "beef",
                "beef_hex": spv_rows["spv-one-sat-subject-receipt-ok"]["bytes"],
                "view": spv_view_to_cli(spv_rows["spv-one-sat-subject-receipt-ok"]["view"]),
                "policy": {"flags": 29, "budget": 200, "minimum_tx_fee_le_hex": le64(0), "finality": None},
            },
            "expected": {
                "outcome": "valid",
                "scope": "spv-spend",
                "detail": spv_rows["spv-one-sat-subject-receipt-ok"]["expected"]["txid"],
            },
            "source": {"fixture_id": "spv-one-sat-subject-receipt-ok", "revision": "conformance/fixtures/spv-package/fixtures.jsonl", "note": "1-satoshi signed subject passes default brc67-receipt profile"},
        },
        {
            "id": "spv-spend-pos-ancestor-zero-subject-receipt-invalid",
            "op": "spv-spend",
            "request": {
                "id": "spv-spend-pos-ancestor-zero-subject-receipt-invalid",
                "op": "spv-spend",
                "mode": "atomic",
                "atomic_hex": spv_rows["spv-pos-ancestor-zero-subject-receipt-reject"]["bytes"],
                "view": spv_view_to_cli(spv_rows["spv-pos-ancestor-zero-subject-receipt-reject"]["view"]),
                "policy": {"flags": 29, "budget": 200, "minimum_tx_fee_le_hex": le64(0), "finality": None},
            },
            "expected": {"outcome": "invalid", "scope": "spv-spend", "detail": "SubjectFeeNotPositive"},
            "source": {"fixture_id": "spv-pos-ancestor-zero-subject-receipt-reject", "revision": "conformance/fixtures/spv-package/fixtures.jsonl", "note": "positive 300-sat ancestor fee cannot cover a zero subject fee in default brc67-receipt profile"},
        },
        {
            "id": "spv-spend-mined-subject-generic-valid",
            "op": "spv-spend",
            "request": {
                "id": "spv-spend-mined-subject-generic-valid",
                "op": "spv-spend",
                "mode": "atomic",
                "profile": "generic-package",
                "atomic_hex": spv_rows["spv-mined-subject-generic-ok"]["bytes"],
                "view": spv_view_to_cli(spv_rows["spv-mined-subject-generic-ok"]["view"]),
            },
            "expected": {
                "outcome": "valid",
                "scope": "spv-package",
                "detail": spv_rows["spv-mined-subject-generic-ok"]["expected"]["txid"],
            },
            "source": {"fixture_id": "spv-mined-subject-generic-ok", "revision": "conformance/fixtures/spv-package/fixtures.jsonl", "note": "mined inclusion-only subject passes explicit generic-package profile"},
        },
        {
            "id": "spv-spend-mined-subject-receipt-missing-context",
            "op": "spv-spend",
            "request": {
                "id": "spv-spend-mined-subject-receipt-missing-context",
                "op": "spv-spend",
                "mode": "atomic",
                "atomic_hex": spv_rows["spv-mined-subject-receipt-reject"]["bytes"],
                "view": spv_view_to_cli(spv_rows["spv-mined-subject-receipt-reject"]["view"]),
            },
            "expected": {"outcome": "missing-context", "scope": "spv-spend", "detail": "mined-subject-missing-spend-evidence"},
            "source": {"fixture_id": "spv-mined-subject-receipt-reject", "revision": "conformance/fixtures/spv-package/fixtures.jsonl", "note": "mined inclusion-only subject returns typed missing-context under default brc67-receipt profile"},
        },
        {
            "id": "spv-spend-terms-nondefault-valid",
            "op": "spv-spend",
            "request": {
                "id": "spv-spend-terms-nondefault-valid",
                "op": "spv-spend",
                "mode": "atomic",
                "atomic_hex": spv_rows["spv-terms-nondefault-matching-ok"]["bytes"],
                "view": spv_view_to_cli(spv_rows["spv-terms-nondefault-matching-ok"]["view"]),
                "policy": {
                    "flags": 29,
                    "budget": 200,
                    "minimum_tx_fee_le_hex": le64(0),
                    "finality": {"height_le_hex": le64(1001), "median_time_past_le_hex": le64(0)},
                },
                "payment_terms": spv_rows["spv-terms-nondefault-matching-ok"]["payment_terms"],
            },
            "expected": {
                "outcome": "valid",
                "scope": "spv-spend",
                "detail": spv_rows["spv-terms-nondefault-matching-ok"]["expected"]["txid"],
            },
            "source": {"fixture_id": "spv-terms-nondefault-matching-ok", "revision": "conformance/fixtures/spv-package/fixtures.jsonl", "note": "matching nondefault payment_terms with authenticated finality cutoff above locktime passes"},
        },
        {
            "id": "spv-spend-terms-wrong-locktime-invalid",
            "op": "spv-spend",
            "request": {
                "id": "spv-spend-terms-wrong-locktime-invalid",
                "op": "spv-spend",
                "mode": "atomic",
                "atomic_hex": spv_rows["spv-terms-wrong-locktime-allfinal-reject"]["bytes"],
                "view": spv_view_to_cli(spv_rows["spv-terms-wrong-locktime-allfinal-reject"]["view"]),
            },
            "expected": {"outcome": "invalid", "scope": "spv-spend", "detail": "PaymentTermsLocktimeMismatch"},
            "source": {"fixture_id": "spv-terms-wrong-locktime-allfinal-reject", "revision": "conformance/fixtures/spv-package/fixtures.jsonl", "note": "wrong locktime rejected even when all sequences are UINT_MAX"},
        },
        {
            "id": "spv-spend-terms-wrong-later-sequence-invalid",
            "op": "spv-spend",
            "request": {
                "id": "spv-spend-terms-wrong-later-sequence-invalid",
                "op": "spv-spend",
                "mode": "atomic",
                "atomic_hex": spv_rows["spv-terms-wrong-later-sequence-reject"]["bytes"],
                "view": spv_view_to_cli(spv_rows["spv-terms-wrong-later-sequence-reject"]["view"]),
            },
            "expected": {"outcome": "invalid", "scope": "spv-spend", "detail": "PaymentTermsSequenceMismatch"},
            "source": {"fixture_id": "spv-terms-wrong-later-sequence-reject", "revision": "conformance/fixtures/spv-package/fixtures.jsonl", "note": "wrong second input sequence rejected even when locktime is 0"},
        },
        {
            "id": "spv-spend-terms-wrong-sequence-count-invalid",
            "op": "spv-spend",
            "request": {
                "id": "spv-spend-terms-wrong-sequence-count-invalid",
                "op": "spv-spend",
                "mode": "atomic",
                "atomic_hex": spv_rows["spv-terms-wrong-sequence-count-reject"]["bytes"],
                "view": spv_view_to_cli(spv_rows["spv-terms-wrong-sequence-count-reject"]["view"]),
                "payment_terms": spv_rows["spv-terms-wrong-sequence-count-reject"]["payment_terms"],
            },
            "expected": {"outcome": "invalid", "scope": "spv-spend", "detail": "PaymentTermsSequenceCountMismatch"},
            "source": {"fixture_id": "spv-terms-wrong-sequence-count-reject", "revision": "conformance/fixtures/spv-package/fixtures.jsonl", "note": "explicit payment_terms.sequences length mismatch rejected"},
        },
        {
            "id": "spv-spend-terms-active-locktime-missing-context",
            "op": "spv-spend",
            "request": {
                "id": "spv-spend-terms-active-locktime-missing-context",
                "op": "spv-spend",
                "mode": "atomic",
                "atomic_hex": spv_rows["spv-terms-active-locktime-missing-context-reject"]["bytes"],
                "view": spv_view_to_cli(spv_rows["spv-terms-active-locktime-missing-context-reject"]["view"]),
                "payment_terms": spv_rows["spv-terms-active-locktime-missing-context-reject"]["payment_terms"],
            },
            "expected": {"outcome": "missing-context", "scope": "spv-spend", "detail": "missing-finality-context"},
            "source": {"fixture_id": "spv-terms-active-locktime-missing-context-reject", "revision": "conformance/fixtures/spv-package/fixtures.jsonl", "note": "matched active locktime without finality context returns missing-context"},
        },
        {
            "id": "spv-spend-terms-active-locktime-cutoff-invalid",
            "op": "spv-spend",
            "request": {
                "id": "spv-spend-terms-active-locktime-cutoff-invalid",
                "op": "spv-spend",
                "mode": "atomic",
                "atomic_hex": spv_rows["spv-terms-active-locktime-at-cutoff-reject"]["bytes"],
                "view": spv_view_to_cli(spv_rows["spv-terms-active-locktime-at-cutoff-reject"]["view"]),
                "policy": {
                    "flags": 29,
                    "budget": 200,
                    "minimum_tx_fee_le_hex": le64(0),
                    "finality": {"height_le_hex": le64(1000), "median_time_past_le_hex": le64(0)},
                },
                "payment_terms": spv_rows["spv-terms-active-locktime-at-cutoff-reject"]["payment_terms"],
            },
            "expected": {"outcome": "invalid", "scope": "spv-spend", "detail": "NonFinal"},
            "source": {"fixture_id": "spv-terms-active-locktime-at-cutoff-reject", "revision": "conformance/fixtures/spv-package/fixtures.jsonl", "note": "matched active locktime at equal cutoff fails with NonFinal"},
        },
        # (c.2) op: message (BRC-77 & BRC-78)
        {
            "id": "message-brc77-anyone-valid",
            "op": "message",
            "request": {
                "id": "message-brc77-anyone-valid",
                "op": "message",
                "mode": "signed",
                "envelope_hex": SDK_ANYONE,
                "message_hex": SDK_SIGNED_MSG,
            },
            "expected": {"outcome": "valid", "scope": "message", "detail": "brc77-authenticated"},
            "source": {"fixture_id": "verify-anyone-sdk", "revision": "conformance/fixtures/batch-v-worker/messages-interop/fixtures.jsonl", "note": "BRC-77 anyone-verifiable SDK envelope needs no recipient private key"},
        },
        {
            "id": "message-brc77-designated-valid",
            "op": "message",
            "request": {
                "id": "message-brc77-designated-valid",
                "op": "message",
                "mode": "signed",
                "envelope_hex": SDK_DESIGNATED,
                "message_hex": SDK_SIGNED_MSG,
                "recipient_priv_hex": RECIPIENT_PRIV,
            },
            "expected": {"outcome": "valid", "scope": "message", "detail": "brc77-authenticated"},
            "source": {"fixture_id": "verify-designated-sdk", "revision": "conformance/fixtures/batch-v-worker/messages-interop/fixtures.jsonl", "note": "BRC-77 designated-verifier SDK envelope authenticated with recipient key"},
        },
        {
            "id": "message-brc77-designated-no-key-missing-context",
            "op": "message",
            "request": {
                "id": "message-brc77-designated-no-key-missing-context",
                "op": "message",
                "mode": "signed",
                "envelope_hex": SDK_DESIGNATED,
                "message_hex": SDK_SIGNED_MSG,
            },
            "expected": {"outcome": "missing-context", "scope": "message", "detail": "missing-recipient-key"},
            "source": {"fixture_id": "verify-designated-sdk:no-key", "revision": "conformance/fixtures/batch-v-worker/messages-interop/fixtures.jsonl", "note": "designated-verifier envelope without recipient key reports missing-context"},
        },
        {
            "id": "message-brc77-tampered-sig-invalid",
            "op": "message",
            "request": {
                "id": "message-brc77-tampered-sig-invalid",
                "op": "message",
                "mode": "signed",
                "envelope_hex": SDK_DESIGNATED_TAMPERED,
                "message_hex": SDK_SIGNED_MSG,
                "recipient_priv_hex": RECIPIENT_PRIV,
            },
            "expected": {"outcome": "invalid", "scope": "message", "detail": "BadSignature"},
            "source": {"fixture_id": "verify-tampered-signature", "revision": "conformance/fixtures/batch-v-worker/messages-interop/fixtures.jsonl", "note": "tampered DER signature rejected"},
        },
        {
            "id": "message-brc78-decrypt-valid",
            "op": "message",
            "request": {
                "id": "message-brc78-decrypt-valid",
                "op": "message",
                "mode": "encrypted",
                "envelope_hex": SDK_ENCRYPTED,
                "recipient_priv_hex": RECIPIENT_PRIV,
            },
            "expected": {"outcome": "valid", "scope": "message", "detail": SDK_PLAINTEXT},
            "source": {"fixture_id": "decrypt-sdk-vector", "revision": "conformance/fixtures/batch-v-worker/messages-interop/fixtures.jsonl", "note": "BRC-78 SDK encrypted message decrypted to exact plaintext hex"},
        },
        {
            "id": "message-brc78-tampered-tag-invalid",
            "op": "message",
            "request": {
                "id": "message-brc78-tampered-tag-invalid",
                "op": "message",
                "mode": "encrypted",
                "envelope_hex": SDK_ENCRYPTED_TAMPERED,
                "recipient_priv_hex": RECIPIENT_PRIV,
            },
            "expected": {"outcome": "invalid", "scope": "message", "detail": "BadCiphertext"},
            "source": {"fixture_id": "decrypt-tampered-tag", "revision": "conformance/fixtures/batch-v-worker/messages-interop/fixtures.jsonl", "note": "tampered AES-GCM tag rejected"},
        },
        # (c.3) op: certificate (BRC-52)
        {
            "id": "certificate-brc52-trusted-valid",
            "op": "certificate",
            "request": {
                "id": "certificate-brc52-trusted-valid",
                "op": "certificate",
                "certificate": cert_rec,
                "policy": cert_policy("unspent"),
            },
            "expected": {"outcome": "valid", "scope": "certificate", "detail": "trusted"},
            "source": {"fixture_id": "cert-sdk-verify", "revision": "conformance/fixtures/batch-v-worker/certificates-interop/fixtures.jsonl", "note": "BRC-52 SDK certificate verified under trusted certifier policy"},
        },
        {
            "id": "certificate-brc52-wire-trusted-valid",
            "op": "certificate",
            "request": {
                "id": "certificate-brc52-wire-trusted-valid",
                "op": "certificate",
                "certificate_hex": CERT_WIRE,
                "policy": cert_policy("unspent"),
            },
            "expected": {"outcome": "valid", "scope": "certificate", "detail": "trusted"},
            "source": {"fixture_id": "cert-binary-signed", "revision": "conformance/fixtures/batch-v-worker/certificates-interop/fixtures.jsonl", "note": "BRC-52 binary wire certificate parsed and verified under trusted certifier policy"},
        },
        {
            "id": "certificate-brc52-no-policy-missing-context",
            "op": "certificate",
            "request": {
                "id": "certificate-brc52-no-policy-missing-context",
                "op": "certificate",
                "certificate_hex": CERT_WIRE,
            },
            "expected": {"outcome": "missing-context", "scope": "certificate", "detail": "sig-valid-no-trust-policy"},
            "source": {"fixture_id": "cert-binary-signed:no-policy", "revision": "conformance/fixtures/batch-v-worker/certificates-interop/fixtures.jsonl", "note": "valid signature without trust policy reports missing-context"},
        },
        {
            "id": "certificate-brc52-revoked-invalid",
            "op": "certificate",
            "request": {
                "id": "certificate-brc52-revoked-invalid",
                "op": "certificate",
                "certificate_hex": CERT_WIRE,
                "policy": cert_policy("spent"),
            },
            "expected": {"outcome": "invalid", "scope": "certificate", "detail": "revoked"},
            "source": {"fixture_id": "cert-binary-signed:revoked", "revision": "conformance/fixtures/batch-v-worker/certificates-interop/fixtures.jsonl", "note": "spent revocation outpoint overrides certifier trust"},
        },
        {
            "id": "certificate-brc52-serial-only-missing-context",
            "op": "certificate",
            "request": {
                "id": "certificate-brc52-serial-only-missing-context",
                "op": "certificate",
                "certificate_hex": CERT_WIRE,
                "policy": {"trusted_certifiers_hex": [CERT_CERTIFIER], "revoked_serials_hex": [CERT_SERIAL]},
            },
            "expected": {"outcome": "missing-context", "scope": "certificate", "detail": "unknown-revocation-outpoint"},
            "source": {"fixture_id": "cert-binary-signed:serial-only", "revision": "conformance/fixtures/batch-v-worker/certificates-interop/fixtures.jsonl", "note": "legacy serial list cannot establish outpoint status"},
        },
        {
            "id": "certificate-brc52-sig-tampered-invalid",
            "op": "certificate",
            "request": {
                "id": "certificate-brc52-sig-tampered-invalid",
                "op": "certificate",
                "certificate": cert_rec_bad_sig,
                "policy": {"trusted_certifiers_hex": [CERT_CERTIFIER], "revoked_serials_hex": []},
            },
            "expected": {"outcome": "invalid", "scope": "certificate", "detail": "SigInvalid"},
            "source": {"fixture_id": "cert-sdk-verify-sig-tampered", "revision": "conformance/fixtures/batch-v-worker/certificates-interop/fixtures.jsonl", "note": "tampered DER signature rejected before trust acceptance"},
        },
    ]

    # Other retained suites append CLI cases. Keep their inputs and ordering.
    generated = {row["id"]: row for row in v2_cases}
    all_cases = [generated.pop(row["id"], row) for row in existing]
    all_cases.extend(generated.values())
    FIXTURES_PATH.write_text(
        "\n".join(json.dumps(c) for c in all_cases) + "\n",
        encoding="utf-8",
    )
    print(f"wrote {len(all_cases)} CLI fixtures (including {len(v2_cases)} v2) to {FIXTURES_PATH}")


if __name__ == "__main__":
    main()
