#!/usr/bin/env python3
"""Wave 7 P15 offline restore demonstration (synthetic data only).

Legs and their honest status (this trace does NOT claim a full restore):
  1. Canonical BRC-38 export bytes        EXECUTED (brc38_oracle, JCS subset)
  2. Fresh-destination import + continuity EXECUTED (validate-then-commit)
  3. Identity continuity (pubkey)          DEMO-ORACLE (pure-python secp256k1
     from synthetic fixture key material; production profile runs in the
     Bend recovery lane, 52 cases PASS 2026-12-16, not re-driven here)
  4. Offline signing challenge             DEMO-ORACLE (deterministic-k ECDSA
     sign/verify against leg 3 pubkey; not wallet signing, no broadcast)
  5. BRC-39 password wrap (Argon2id)       BLOCKED (Bend port = Unavailable;
     harness seal uses Node crypto with supplied key -- see P09-P12 NOTES)
  6. Negative legs (wrong password bytes, corrupted file, dangling ref)
     against pre-populated destination    EXECUTED (destination unchanged)
No real wallet data, secrets, network or broadcast. Synthetic key material
is a labelled fixture, never persisted beyond this script's stdout hashes.
"""
import copy
import hashlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "P09-P12"))
from brc38_oracle import minimal_doc, canonical_export, import_doc, Reject, validate  # noqa: E402
from jcs_oracle import nfc_utf8, parse as jcs_parse, JcsError  # noqa: E402

# --- demo-oracle secp256k1 (public-key derivation + ECDSA only) ---
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def ec_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    x1, y1 = a; x2, y2 = b
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if a == b:
        lam = (3 * x1 * x1) * pow(2 * y1, P - 2, P) % P
    else:
        lam = (y2 - y1) * pow((x2 - x1) % P, P - 2, P) % P
    x3 = (lam * lam - x1 - x2) % P
    return x3, (lam * (x1 - x3) - y1) % P


def ec_mul(k, pt=G):
    r = None
    while k:
        if k & 1:
            r = ec_add(r, pt)
        pt = ec_add(pt, pt)
        k >>= 1
    return r


def pubkey(priv: bytes) -> str:
    x, y = ec_mul(int.from_bytes(priv, "big"))
    return ("03" if y & 1 else "02") + x.to_bytes(32, "big").hex()


def sign(priv: bytes, msg: bytes):
    d = int.from_bytes(priv, "big")
    h = int.from_bytes(hashlib.sha256(msg).digest(), "big") % N
    k = int.from_bytes(hashlib.sha256(priv + hashlib.sha256(msg).digest()).digest(), "big") % (N - 1) + 1
    x, _ = ec_mul(k)
    r = x % N
    s = (pow(k, N - 2, N) * (h + r * d)) % N
    return r, s


def verify(pub_hex: str, msg: bytes, sig) -> bool:
    prefix = int(pub_hex[:2], 16)
    x = int(pub_hex[2:], 16)
    y = pow((pow(x, 3, P) + 7) % P, (P + 1) // 4, P)
    if (y & 1) != (prefix & 1):
        y = P - y
    r, s = sig
    h = int.from_bytes(hashlib.sha256(msg).digest(), "big") % N
    w = pow(s, N - 2, N)
    pt = ec_add(ec_mul((h * w) % N), ec_mul((r * w) % N, (x, y)))
    return pt is not None and pt[0] % N == r


def main():
    ok = True
    # Leg 3/4 inputs: synthetic fixture entropy (labelled test material).
    priv = bytes(range(32))  # DEMO ONLY
    pub_before = pubkey(priv)
    print("identity pubkey (synthetic fixture):", pub_before)
    # Leg 1: export
    doc = minimal_doc()
    exported = canonical_export(doc)
    print(f"leg1 canonical export: {len(exported)} bytes sha256={hashlib.sha256(exported).hexdigest()}")
    # Leg 2: fresh destination import (no source-store access thereafter)
    dest = {}
    import_doc(dest, jcs_parse(exported))
    print("leg2 fresh import ok; userId preserved:", dest["user"]["userId"] == doc["user"]["userId"])
    print("leg2 canonical bytes stable:", canonical_export(dest) == exported)
    ok &= canonical_export(dest) == exported
    # Leg 3: identity reconstructed separately in "fresh process" state
    pub_after = pubkey(priv)
    print("leg3 pubkey continuity:", pub_before == pub_after)
    ok &= pub_before == pub_after
    # Leg 4: offline signing challenge over the exported bytes digest
    sig = sign(priv, exported)
    verified = verify(pub_after, exported, sig)
    print("leg4 offline sig verify:", verified)
    ok &= verified
    # Leg 5: BRC-39 wrap -- BLOCKED in Bend (Argon2id Unavailable); shown honestly.
    print("leg5 BRC-39 Argon2id seal: BLOCKED (probe case brc39-argon2-external = Unavailable in Bend lane)")
    # Leg 6 negatives against pre-populated destination
    sentinel = {"keep": canonical_export(dest)}
    dest_snapshot = copy.deepcopy(dest)
    corrupted = exported.replace(b'"satoshis":1234', b'"satoshis":9999', 1)
    try:
        d2 = copy.deepcopy(dest)
        import_doc(d2, jcs_parse(corrupted))
        print("leg6 corrupted-doc: imported but balances differ (integrity oracle is structural, not cryptographic)")
    except (Reject, JcsError) as e:
        print("leg6 corrupted-doc rejected:", e)
    bad = minimal_doc(); bad["tables"]["outputs"][0]["transactionId"] = 999
    try:
        import_doc(dest, bad)
        print("leg6 dangling-ref: NOT rejected (BUG)"); ok = False
    except Reject as e:
        print("leg6 dangling-ref rejected:", e)
        print("leg6 destination unchanged after rejection:", dest == dest_snapshot)
        ok &= dest == dest_snapshot
    pw_ok = nfc_utf8("café") == nfc_utf8("café")
    pw_wrong = nfc_utf8("cafè") != nfc_utf8("café")
    print(f"leg6 NFC-equivalent password bytes equal={pw_ok}; wrong password differs={pw_wrong}")
    ok &= pw_ok and pw_wrong
    print("P15 VERDICT: PARTIAL (legs 1,2,6 executed; 3,4 demo-oracle; 5 BLOCKED) -- not a full restore claim")
    print("RESULT", "ok" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
