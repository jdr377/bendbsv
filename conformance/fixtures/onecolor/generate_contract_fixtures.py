#!/usr/bin/env python3
"""
Regenerate conformance/fixtures/onecolor/contract_fixtures.jsonl.

The runner conformance/onecolor_contract_runner.bend carries every pinned
constant inline as a Bend literal. The constants below are re-derived from
the BRC-162 wire format rules (or from the pinned decisions recorded in
planning/requirements/onecolor.md); the BRC pins no byte-level test vectors
of its own, and none was invented here: the scripts are the BRC's own
wire-format examples (value/authority/deploy outputs over Pt2PKH-flavoured
rests) plus the pinned boundaries of the amount domain.
"""
import json
import os

lanes = [
    ("onecolor-coin-value-ok", "onecolor-coin-value-ok",
     "value", "ok",
     "BRC-162 §Wire format — <push 32-byte id> <push 5000 (0x88 0x13 LE)> OP_2DROP; a 1Color value output (id present, amount > 0)"),
    ("onecolor-coin-value-36-ok", "onecolor-coin-value-36-ok",
     "value", "ok",
     "BRC-162 §Token identification — 36-byte id (txid internal order + uint32 LE vout 5); only for BRC-161 legacy deploys at a non-zero output; vout != 0 required"),
    ("onecolor-coin-deploy-fixed-ok", "onecolor-coin-deploy-fixed-ok",
     "value", "ok",
     "BRC-162 §Wire format + §Supply models — OP_0 <push 21000000 (0x40 0x6f 0x40 0x01 LE)> OP_2DROP; fixed-supply deploy (empty id, amount > 0)"),
    ("onecolor-coin-deploy-authority-ok", "onecolor-coin-deploy-authority-ok",
     "value", "ok",
     "BRC-162 §Supply models — OP_0 OP_0 OP_2DROP; authority deploy (empty id, amount 0)"),
    ("onecolor-coin-authority-ok", "onecolor-coin-authority-ok",
     "value", "ok",
     "BRC-162 §Roles — <push 32-byte id> OP_0 OP_2DROP; authority output (id present, amount 0)"),
    ("onecolor-coin-payload-ok", "onecolor-coin-payload-ok",
     "value", "ok",
     "BRC-162 §Payload — a single push after OP_2DROP followed by OP_DROP is the payload; opaque bytes, never validated; payload presence never affects validity"),
    ("onecolor-coin-op1-16-amount-ok", "onecolor-coin-op1-16-amount-ok",
     "value", "ok",
     "BRC-162 §Amounts — OP_1..OP_16 are the minimally encoded script numbers 1..16; OP_5 is a valid amount encoding"),
    ("onecolor-coin-max-amount-ok", "onecolor-coin-max-amount-ok",
     "value", "ok",
     "BRC-162 §Amounts — 2^64 - 1 is the maximum; it encodes in nine bytes (8 value bytes + 0x00 sign byte); the boundary value itself is valid"),
    ("onecolor-id-bad-len", "onecolor-id-bad-len",
     "error", "BadId",
     "BRC-162 §Token identification — the id is a direct push of exactly 32 or 36 bytes; a 33-byte push id is invalid"),
    ("onecolor-id-36-vout0-reject", "onecolor-id-36-vout0-reject",
     "error", "BadId",
     "BRC-162 §Token identification — a 36-byte id whose vout is 0 is non-canonical and invalid; a binary-native token id is always <txid>.0 and must use the 32-byte form"),
    ("onecolor-amount-zero-push-reject", "onecolor-amount-zero-push-reject",
     "error", "BadAmount",
     "BRC-162 §Amounts — amount zero is OP_0; a zero-length/redundant push encoding of 0 is non-minimal and invalid"),
    ("onecolor-amount-negative-reject", "onecolor-amount-negative-reject",
     "error", "BadAmount",
     "BRC-162 §Amounts — amounts are non-negative; a script number whose last byte has MSB set encodes a negative value and is invalid"),
    ("onecolor-amount-nonminimal-reject", "onecolor-amount-nonminimal-reject",
     "error", "BadAmount",
     "BRC-162 §Amounts — the amount is minimally encoded; a trailing 0x00 requires a set MSB in the preceding byte; [5, 0] is non-minimal"),
    ("onecolor-id-text-0", "onecolor-id-text-0",
     "value", "201f1e1d1c1b1a191817161514131211100f0e0d0c0b0a090807060504030201_0",
     "BRC-162 §Token identification — the display form is <64 hex display-order txid>_<vout>; the 32 txid bytes are reversed relative to the wire order; a 32-byte id gets vout 0"),
    ("onecolor-id-text-7", "onecolor-id-text-7",
     "value", "201f1e1d1c1b1a191817161514131211100f0e0d0c0b0a090807060504030201_7",
     "BRC-162 §Token identification — same reversal for the string form with an explicit vout"),
    ("onecolor-balance-ok", "onecolor-balance-ok",
     "value", "ok",
     "BRC-162 §Validation rules — value inputs 500+300 = 800, value outputs 400+400 = 800; I >= O admits at exact equality"),
    ("onecolor-balance-over", "onecolor-balance-over",
     "error", "OverBalance",
     "BRC-162 §Validation rules — without a same-token authority spent, value outputs admitted only when I >= O; 500 in, 800 out rejects (all-or-nothing)"),
    ("onecolor-balance-mint-ok", "onecolor-balance-mint-ok",
     "value", "ok",
     "BRC-162 §Value operations — spending a valid same-token authority input admits value outputs without input-balance coverage (mint)"),
    ("onecolor-balance-u64-max-ok", "onecolor-balance-u64-max-ok",
     "value", "ok",
     "BRC-162 §Amounts — sums are computed in an exact 128-bit domain; two uint64-max inputs vs two uint64-max outputs admit exactly (2^65-2 == 2^65-2); single-output sums never lose precision"),
    ("onecolor-needed-backend-missing", "onecolor-needed-backend-missing",
     "value", "MissingDependency",
     "Contract ports — no host crypto/network/storage backend is wired; MissingDependency, never a fabricated verdict"),
]

def main():
    here = os.path.dirname(os.path.abspath(__file__))
    out = os.path.join(here, "contract_fixtures.jsonl")
    ids = [l[0] for l in lanes]
    assert len(ids) == len(set(ids)), "duplicate lane ids"
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        for lane_id, cap, kind, value, note in lanes:
            rec = {"id": lane_id, "capability": cap, "args": [],
                   "expected": {"kind": kind, "value": value},
                   "source": {"oracle": "BRC-162 §Wire format & §Token identification & §Roles & §Amounts & §Payload & §Validation rules; BRC-36 §outpoint formats; BRC-161 §Token identification",
                              "revision": "pinned local BRC text (ReferenceRepos/BRCs)",
                              "note": note}}
            f.write(json.dumps(rec, separators=(",", ":")) + "\n")
    print(f"wrote {len(lanes)} lanes to {out}")

if __name__ == "__main__":
    main()
