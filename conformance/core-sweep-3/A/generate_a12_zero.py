#!/usr/bin/env python3
"""W3-A12 zero-result rows for the native crypto-runner tweak-sum lane.

Expectations derived BEFORE any Bend run, independently of Bend, with
planning/brc-reviews/payment-receipt-spend/check.py integer/EC arithmetic:

private lane (crypto_runner.bend brc42_tweak_sum_lane, is_public=False):
  enc(secret_from_bytes(key), digest_to_scalar(tweak_digest))
  - key must be exactly 32 bytes with 1 <= key < n, else PrivateKeyInvalid
  - effective tweak = int(tweak_digest, big-endian) mod n
  - derived = (key + effective_tweak) mod n; derived == 0 -> Internal
    (local fail-closed policy in brc42_child_private.enc), else hex(derived)

public lane (is_public=True):
  brc42_child_public.add(digest_to_scalar(tweak_digest), decode_sec_pubkey(sec))
  - invalid SEC -> PublicKeyInvalid
  - effective tweak as above; cp_point + tweak*G; infinity -> Internal,
    else compressed SEC hex

No HMAC preimage is searched: the lane injects the digest directly
(crypto_runner.bend lines 479-490). Outputs only counts/kinds are printed
by this script when run; all scalars here are public boundary constants.
"""
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location(
    "refcheck", ROOT / "planning/brc-reviews/payment-receipt-spend/check.py")
ref = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ref)

P, N = ref.P, ref.N
SRC = ("BRC-0042-R010 line 35; BRC-0042-R015 line 63; BRC-0042-R013 lines 23-35; "
       "ReferenceRepos/BRCs/key-derivation/0042.md; lane "
       "conformance/crypto_runner.bend brc42_tweak_sum_lane lines 481-490 "
       "(synthetic digest injection, no HMAC preimage search)")


def be32(x):
    return x.to_bytes(32, "big")


def decompress_valid(sec):
    if len(sec) != 33 or sec[0] not in (2, 3):
        return None
    x = int.from_bytes(sec[1:], "big")
    if x >= P:
        return None
    ysq = (pow(x, 3, P) + 7) % P
    if pow(ysq, (P - 1) // 2, P) != 1:
        return None
    y = pow(ysq, (P + 1) // 4, P)
    if (y & 1) != (sec[0] & 1):
        y = P - y
    return (x, y)


def priv_expected(key_int, tweak_digest_int):
    if not (1 <= key_int < N):
        return {"kind": "error", "value": "PrivateKeyInvalid"}
    eff = tweak_digest_int % N
    derived = (key_int + eff) % N
    if derived == 0:
        return {"kind": "error", "value": "Internal"}
    return {"kind": "hex", "value": be32(derived).hex()}


def pub_expected(sec, tweak_digest_int):
    pt = decompress_valid(sec)
    if pt is None:
        return {"kind": "error", "value": "PublicKeyInvalid"}
    eff = tweak_digest_int % N
    result = ref.point_add(pt, ref.point_mul(eff))
    if result is None:
        return {"kind": "error", "value": "Internal"}
    return {"kind": "hex", "value": ref.compress(result).hex()}


def row(idx, capability, args, exp):
    sid = f"W3-A12Z-{idx:02d}"
    return {"id": sid, "card": "W3-A12", "scenario": sid, "source": SRC,
            "capability": capability,
            "args": [a.hex() if isinstance(a, (bytes, bytearray)) else a for a in args],
            "expected": exp}


def main():
    rows = []
    nm1, nm2 = N - 1, N - 2
    max256 = (1 << 256) - 1
    # private lane: (key, tweak_digest, intended_kind_check)
    priv_specs = [
        (nm1, 1, "error"),        # (n-1)+1 = 0 mod n -> Internal (local policy)
        (nm1, 2, "hex"),          # (n-1)+2 = 1 (wrap, nearest nonzero neighbour)
        (nm2, 2, "error"),        # (n-2)+2 = 0 mod n -> Internal, distinct operands
        (0, 0, "error"),          # key 0: secret_from_bytes rejects before add
        (nm1, nm1, "hex"),        # (n-1)+(n-1) = n-2 (wrap)
        (nm1, 3, "hex"),          # (n-1)+3 = 2 (wrap)
        (2, 3, "hex"),            # 2+3 = 5 (ordinary no-wrap valid neighbour)
        (1, N, "hex"),            # digest n -> effective tweak 0; derived 1
        (1, max256, "hex"),       # digest 2^256-1 reduced mod n; derived 1+eff
        (N, 1, "error"),          # key = n: secret_from_bytes rejects before add
    ]
    for i, (key, tweak, want_kind) in enumerate(priv_specs, start=1):
        exp = priv_expected(key, tweak)
        assert exp["kind"] == want_kind, (i, exp)
        rows.append(row(i, "brc42-child-private-tweak-sum",
                        [be32(key), be32(tweak)], exp))
    # exact error-variant pins for the two key-rejection rows / zero rows
    assert rows[0]["expected"] == {"kind": "error", "value": "Internal"}
    assert rows[2]["expected"] == {"kind": "error", "value": "Internal"}
    assert rows[3]["expected"] == {"kind": "error", "value": "PrivateKeyInvalid"}
    assert rows[9]["expected"] == {"kind": "error", "value": "PrivateKeyInvalid"}
    assert rows[1]["expected"]["value"] == be32(1).hex()
    assert rows[4]["expected"]["value"] == be32(N - 2).hex()

    g_sec = ref.compress(ref.point_mul(1))
    g2_sec = ref.compress(ref.point_mul(2))
    g3_sec = ref.compress(ref.point_mul(3))
    bad_sec = b"\x02" + b"\xff" * 32
    # public lane: (sec, tweak_digest, intended_kind_check)
    pub_specs = [
        (g2_sec, N - 2, "error"),   # 2G + (n-2)G = infinity -> Internal
        (g3_sec, N - 3, "error"),   # 3G + (n-3)G = infinity -> Internal
        (g_sec, 1, "hex"),          # G + 1G = 2G (valid neighbour)
        (g2_sec, N, "hex"),         # digest n -> eff 0; returns cp itself (2G)
        (g_sec, 2, "hex"),          # G + 2G = 3G
        (bad_sec, 1, "error"),      # x >= p -> PublicKeyInvalid
    ]
    for j, (sec, tweak, want_kind) in enumerate(pub_specs, start=11):
        exp = pub_expected(sec, tweak)
        assert exp["kind"] == want_kind, (j, exp)
        rows.append(row(j, "brc42-child-public-tweak-sum",
                        [bytes(sec), be32(tweak)], exp))
    assert rows[10]["expected"] == {"kind": "error", "value": "Internal"}
    assert rows[11]["expected"] == {"kind": "error", "value": "Internal"}
    assert rows[12]["expected"]["value"] == g2_sec.hex()
    assert rows[13]["expected"]["value"] == g2_sec.hex()
    assert rows[14]["expected"]["value"] == g3_sec.hex()
    assert rows[15]["expected"] == {"kind": "error", "value": "PublicKeyInvalid"}

    ids = [r["id"] for r in rows]
    assert len(set(ids)) == len(ids) == 16
    whole = {(r["capability"], tuple(r["args"])) for r in rows}
    assert len(whole) == 16
    out = HERE / "W3-A12-zero.jsonl"
    with out.open("w", encoding="utf-8", newline="\n") as f:
        for r in rows:
            f.write(json.dumps(r, separators=(",", ":")) + "\n")
    kinds = {}
    for r in rows:
        kinds[r["expected"]["kind"]] = kinds.get(r["expected"]["kind"], 0) + 1
    print(f"W3-A12-zero: {len(rows)} rows (10 private-tweak-sum, 6 public-tweak-sum), "
          f"expected kinds {kinds}, distinct whole-case {len(whole)}")


if __name__ == "__main__":
    main()
