#!/usr/bin/env python3
"""
Regenerate conformance/fixtures/bsv21/contract_fixtures.jsonl.

The runner conformance/bsv21_contract_runner.bend carries every pinned
constant inline as a Bend literal; this generator emits the lane list with
expected values derived from the pinned local BRC texts (BRC-161/163/176)
or from the pinned decisions recorded in planning/requirements/bsv21.md.
BRC-161/163/176 pin no byte-level test vectors of their own; every constant
below is either a named pinned constant from the BRC prose or a boundary of
the pinned rule (e.g. uint64 max).
"""
import json
import os

lanes = [
    ("bsv21-op-deploy-mint-ok", "bsv21-op-deploy-mint-ok",
     "value", "ok",
     "BRC-161 §deploy+mint — p=bsv-20, op=deploy+mint, amt \"21000000\", dec \"8\" (deploy-only, string 0..18), sym \"GOLD\", icon \"_0\" (relative same-tx form); id auto = deploy outpoint, MUST NOT be carried"),
    ("bsv21-op-deploy-auth-ok", "bsv21-op-deploy-auth-ok",
     "value", "ok",
     "BRC-161 §deploy+auth — deploy creates no value; amt MUST NOT be present; dec/sym/icon deploy-only"),
    ("bsv21-op-deploy-auth-forbids-amt", "bsv21-op-deploy-auth-forbids-amt",
     "error", "AmountForbidden",
     "BRC-161 §Operations after deploy — amt is prohibited on deploy+auth and auth (field validation summary)"),
    ("bsv21-op-transfer-ok", "bsv21-op-transfer-ok",
     "value", "ok",
     "BRC-161 §transfer — id (txid_vout, 64 lowercase hex), amt uint64 decimal string; dec/sym/icon MUST NOT appear"),
    ("bsv21-op-auth-ok", "bsv21-op-auth-ok",
     "value", "ok",
     "BRC-161 §auth — authority UTXO continues/splits/merges/transfers mint authority; carries no token value; amt MUST NOT be present"),
    ("bsv21-op-auth-forbids-amt", "bsv21-op-auth-forbids-amt",
     "error", "AmountForbidden",
     "BRC-161 §field validation summary — amt prohibited on deploy+auth and auth"),
    ("bsv21-op-mint-missing-amt", "bsv21-op-mint-missing-amt",
     "error", "MissingAmount",
     "BRC-161 §mint — amt is REQUIRED for deploy+mint, mint, transfer, burn"),
    ("bsv21-op-amt-max-ok", "bsv21-op-amt-max-ok",
     "value", "ok",
     "BRC-161 §field validation summary — amt is a decimal string of uint64, max exactly 18446744073709551615 (2^64 - 1); the boundary value itself parses"),
    ("bsv21-op-amt-over-max", "bsv21-op-amt-over-max",
     "error", "BadAmount",
     "BRC-161 §field validation summary — amt exceeds uint64 max (18446744073709551616 > 2^64 - 1); limb-checked parse overflows at the u64 boundary"),
    ("bsv21-op-amt-leading-zero", "bsv21-op-amt-leading-zero",
     "error", "BadAmount",
     "Canonical decimal decision (A3) — no leading zeros outside a single '0'; \"01\" is not a canonical uint64 decimal"),
    ("bsv21-op-id-bad-hex", "bsv21-op-id-bad-hex",
     "error", "BadTokenId",
     "BRC-161 §Token identification — id MUST be 64 lowercase hex txid characters; uppercase rejects"),
    ("bsv21-op-id-bad-vout", "bsv21-op-id-bad-vout",
     "error", "BadTokenId",
     "Canonical decimal decision (A3) — vout is a canonical decimal (no leading zeros outside '0'); \"01\" rejects"),
    ("bsv21-op-deploy-id-presence", "bsv21-op-deploy-id-presence",
     "error", "IdPresence",
     "BRC-161 §Token identification — on deploy ops the id is the deploy outpoint itself, never a field; carrying it rejects"),
    ("bsv21-op-dec-19-reject", "bsv21-op-dec-19-reject",
     "error", "BadDec",
     "BRC-161 §deploy fields — dec is a string integer 0-18; \"19\" is out of range"),
    ("bsv21-op-dec-18-ok", "bsv21-op-dec-18-ok",
     "value", "ok",
     "BRC-161 §deploy fields — dec \"18\" is the upper bound and parses"),
    ("bsv21-op-display-on-transfer", "bsv21-op-display-on-transfer",
     "error", "DisplayFieldPresence",
     "BRC-161 §Deploy display fields — dec/sym/icon MUST NOT appear on later operations (mint/auth/transfer/burn); \"Optional on deploy only\""),
    ("bsv21-basket-ok", "bsv21-basket-ok",
     "value", "ok",
     "BRC-163 §Basket identifier — after BRC-46 normalization (trim + lowercase) the profile MUST use exactly `bsv21`; mixed case + surrounding whitespace normalize to it"),
    ("bsv21-basket-reject", "bsv21-basket-reject",
     "error", "BasketNameMismatch",
     "BRC-163 §Basket identifier — `bsv21x` is not the reserved basket name; fail closed"),
    ("bsv21-basket-eligibility-value", "bsv21-basket-eligibility-value",
     "value", "ok",
     "BRC-163 §Eligibility — balance-bearing value output (deploy+mint/mint/transfer) in basket bsv21; satoshis carried as checked U64, exactly 1"),
    ("bsv21-basket-eligibility-authority", "bsv21-basket-eligibility-authority",
     "error", "BasketNotValueOp",
     "BRC-163 §Eligibility rule 2 — authority-only outputs (deploy+auth/auth) MUST NOT be placed in bsv21; burn carries no spendable token value either"),
    ("bsv21-envelope-subject-v2-ok", "bsv21-envelope-subject-v2-ok",
     "value", "ok",
     "BRC-176 §Packet + BRC-233 — Subject BEEF prefix 0x5709beef, 32-byte txid, then the subject scope; body version 0200beef (BEEF V2)"),
    ("bsv21-envelope-outpoint-v1-ok", "bsv21-envelope-outpoint-v1-ok",
     "value", "ok",
     "BRC-176 §Packet + BRC-158 — Outpoint BEEF prefix 0x16a7beef, 32-byte txid, uint32 LE vout, then body version 0100beef (BEEF V1)"),
    ("bsv21-envelope-bare-v2-ok", "bsv21-envelope-bare-v2-ok",
     "value", "ok",
     "BRC-176 §Packet — Bare BEEF: no prefix; body version 0200beef only; the subject scope travels out-of-band (caller names it)"),
    ("bsv21-envelope-atomic-reject", "bsv21-envelope-atomic-reject",
     "error", "BadEnvelopeMagic",
     "BRC-176 §Packet — a BRC-176 packet is never BRC-95 Atomic BEEF; the 0x01010101 prefix is rejected by name, never silently re-decoded as a packet"),
    ("bsv21-envelope-bad-version", "bsv21-envelope-bad-version",
     "error", "BadBeefVersion",
     "BRC-176 §Packet + BRC-62/96 — the body version is exactly 0100beef (V1) or 0200beef (V2) as raw 4 bytes; anything else is not a packet"),
    ("bsv21-sigma-port-unavailable", "bsv21-sigma-port-unavailable",
     "value", "Unavailable",
     "BRC-163 §Issuer attestation — Sigma signature verification over the value tip is the crypto backend's duty; the port reports Unavailable, never a boolean"),
    ("bsv21-needed-backend-missing", "bsv21-needed-backend-missing",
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
                   "source": {"oracle": "BRC-161 §Token identification & §Content type and inscription & §Supply models & §Field validation summary; BRC-163 §Basket identifier & §Eligibility & §Issuer attestation; BRC-176 §Packet & §Completeness & §Decode/Validation; BRC-158 §encoding & BRC-233 §encoding & BRC-62 §version; BRC-46 §Basket Naming",
                              "revision": "pinned local BRC text (ReferenceRepos/BRCs)",
                              "note": note}}
            f.write(json.dumps(rec, separators=(",", ":")) + "\n")
    print(f"wrote {len(lanes)} lanes to {out}")

if __name__ == "__main__":
    main()
