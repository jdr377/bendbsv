#!/usr/bin/env python3
"""Wave-3 Track D fixture generator (deterministic, stdlib only).

Expectations are frozen here from the pinned BRC text BEFORE any Bend run:
decision families follow BRC-0116 §§3.1/4.1/4.2-4.4/5.6/6.2/7.3/7.5/7.6/9.2,
BRC-0073 R006-R018, BRC-0043 lines 37-39 and BRC-0100 seek defaults.
Authorized GetPublicKey pubkeys are computed by a small independent
secp256k1/BRC-42 derivation below, validated at import against the five
published BRC-42 public vectors and the three pre-existing seed anchors
(level 0/1/2 "secure chat"/k1 in conformance/fixtures/interface100).
No Bend output is consulted. Run: python -B conformance/core-sweep-3/D/generate_D.py
"""
import copy, hashlib, hmac, json, pathlib

ROOT = pathlib.Path(__file__).resolve().parents[3]
SEEDS = {}
for line in (ROOT / "conformance/fixtures/interface100/fixtures.jsonl").read_text().splitlines():
    if line.strip():
        r = json.loads(line); SEEDS[r["id"]] = r

# ----- independent secp256k1 / BRC-42 child-public oracle -----
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
def _add(a, b):
    if a is None: return b
    if b is None: return a
    x1, y1 = a; x2, y2 = b
    if x1 == x2 and (y1 + y2) % P == 0: return None
    lam = ((3 * x1 * x1) * pow(2 * y1, P - 2, P) if a == b else (y2 - y1) * pow(x2 - x1, P - 2, P)) % P
    x3 = (lam * lam - x1 - x2) % P
    return (x3, (lam * (x1 - x3) - y1) % P)
def _mul(k, pt=G):
    r = None; a = pt
    while k:
        if k & 1: r = _add(r, a)
        a = _add(a, a); k >>= 1
    return r
def _parse(sec):
    x = int.from_bytes(sec[1:], "big"); y = pow((pow(x, 3, P) + 7) % P, (P + 1) // 4, P)
    return (x, P - y if (y & 1) != (sec[0] & 1) else y)
def _comp(pt): return bytes([2 + (pt[1] & 1)]) + pt[0].to_bytes(32, "big")
def child_pub_hex(priv_bytes, cp_sec, invoice_bytes):
    shared = _comp(_mul(int.from_bytes(priv_bytes, "big"), _parse(cp_sec)))
    tweak = int.from_bytes(hmac.new(shared, invoice_bytes, hashlib.sha256).digest(), "big") % N
    return _comp(_add(_parse(cp_sec), _mul(tweak))).hex()

for _priv, _pub, _inv, _exp in [
    ("583755110a8c059de5cd81b8a04e1be884c46083ade3f779c1e022f6f89da94c", "02c0c1e1a1f7d247827d1bcf399f0ef2deef7695c322fd91a01a91378f101b6ffc", b"IBioA4D/OaE=", "03c1bf5baadee39721ae8c9882b3cf324f0bf3b9eb3fc1b8af8089ca7a7c2e669f"),
    ("2c378b43d887d72200639890c11d79e8f22728d032a5733ba3d7be623d1bb118", "039a9da906ecb8ced5c87971e9c2e7c921e66ad450fd4fc0a7d569fdb5bede8e0f", b"PWYuo9PDKvI=", "0398cdf4b56a3b2e106224ff3be5253afd5b72de735d647831be51c713c9077848"),
    ("d5a5f70b373ce164998dff7ecd93260d7e80356d3d10abf928fb267f0a6c7be6", "02745623f4e5de046b6ab59ce837efa1a959a8f28286ce9154a4781ec033b85029", b"X9pnS+bByrM=", "0273eec9380c1a11c5a905e86c2d036e70cbefd8991d9a0cfca671f5e0bbea4a3c"),
    ("46cd68165fd5d12d2d6519b02feb3f4d9c083109de1bfaa2b5c4836ba717523c", "031e18bb0bbd3162b886007c55214c3c952bb2ae6c33dd06f57d891a60976003b1", b"+ktmYRHv3uQ=", "034c5c6bf2e52e8de8b2eb75883090ed7d1db234270907f1b0d1c2de1ddee5005d"),
    ("7c98b8abd7967485cfb7437f9c56dd1e48ceb21a4085b8cdeb2a647f62012db4", "03c8885f1e1ab4facd0f3272bb7a48b003d2e608e1619fb38b8be69336ab828f37", b"PPfDTTcl1ao=", "03304b41cfa726096ffd9d8907fe0835f888869eda9653bca34eb7bcab870d3779"),
]:
    assert child_pub_hex(bytes.fromhex(_priv), bytes.fromhex(_pub), _inv) == _exp, "BRC42 published vector mismatch"

IDENT_PRIV = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000011")
IDENT_PUB = _comp(_mul(17))
G_SEC = _comp(G)
KEY_A = bytes([2,196,77,18,199,6,93,129,46,138,207,40,215,203,177,159,144,17,236,217,233,253,242,129,176,230,163,181,232,125,34,231,219])
KEY_B = bytes.fromhex("02c0c1e1a1f7d247827d1bcf399f0ef2deef7695c322fd91a01a91378f101b6ffc")
KEY_C = bytes.fromhex("039a9da906ecb8ced5c87971e9c2e7c921e66ad450fd4fc0a7d569fdb5bede8e0f")
for _lvl, _exp in [(2, "029f3c8da8c78e3eae001ab664680d0f0aff2da3320eac3eefd58aba293995d899"),
                    (1, "02e8c36c83d382c81523f308e5beeebc735077bd24713493c5962ac04dcdee700f"),
                    (0, "029a2c2796ccdeab3077c7239ce0851e659d6fd34b10179751bd6e8f1bea0bd0a7")]:
    assert child_pub_hex(IDENT_PRIV, KEY_A, f"{_lvl}-secure chat-k1".encode()) == _exp, "seed anchor mismatch"

def b(s): return list(s.encode()) if isinstance(s, str) else list(s)
W = "wallet.example.com"; OTHER = "other.example.com"; THIRD = "third.example.com"
DENIED = "PermitDenied/error:ERR_PERMISSION_DENIED"
PROMPT = "PermitPromptRequired/error:ERR_PERMISSION_REQUIRED"
INVALID = "PermitDenied/error:ERR_INVALID_ARGS"
def auth_pub(level, name, keyid, cp_sec):
    return "PermitAuthorized/pubkey:" + child_pub_hex(IDENT_PRIV, cp_sec, f"{level}-{name}-{keyid}".encode())
def cp_sec_of(kind, sec=None):
    return IDENT_PUB if kind == "Self" else (G_SEC if kind == "Anyone" else sec)
def req_cp(kind, sec=None):
    if kind == "Explicit": return {"$": "Explicit", "sec": list(sec)}
    return {"$": kind}
def perm_cp(kind, sec=None):
    if kind == "Self": return {"$": "CpSelf"}
    if kind == "Anyone": return {"$": "CpAnyone"}
    return {"$": "CpKey", "key": list(sec)}
def proto_grant(origin, level, name, cp_kind, sec=None, expiry=0, revoked=False):
    return {"$": "WalletGrant", "revoked": revoked, "token": {"$": "Token", "originator": b(origin), "expiry": expiry,
            "scope": {"$": "ProtocolToken", "level": level, "name": b(name), "counterparty": perm_cp(cp_kind, sec)}}}
def basket_grant(origin, basket, expiry=0, revoked=False):
    return {"$": "WalletGrant", "revoked": revoked, "token": {"$": "Token", "originator": b(origin), "expiry": expiry,
            "scope": {"$": "BasketToken", "basket": b(basket)}}}
def cert_grant(origin, cert_type_b, verifier_b, fields, expiry=0, revoked=False, legacy=False):
    scope = ({"$": "CertificateToken", "cert_type": list(cert_type_b), "verifier": list(verifier_b)} if legacy else
             {"$": "CertificateFieldsToken", "cert_type": list(cert_type_b), "verifier": list(verifier_b),
              "granted_fields": [list(f) for f in fields]})
    return {"$": "WalletGrant", "revoked": revoked, "token": {"$": "Token", "originator": b(origin), "expiry": expiry, "scope": scope}}
def spending_grant(origin, amount, expiry=0, revoked=False):
    return {"$": "WalletGrant", "revoked": revoked, "token": {"$": "Token", "originator": b(origin), "expiry": expiry,
            "scope": {"$": "SpendingToken", "authorized_satoshis": {"$": "U64", "lo": amount & 0xFFFFFFFF, "hi": amount >> 32}}}}
def policy(origin=W, grants=None, events=None, now=10, pact=None, ledger=None):
    return {"$": "RequestPolicy", "originator": b(origin), "grants": grants or [], "events": events or [],
            "now": now, "registry": [], "spent_ledger": ledger or [],
            "pact_set": [{"$": "ProtocolId", "level": lv, "name": b(nm)} for lv, nm in (pact or [])]}
def event(origin, approved, level, name, cp_kind, sec=None, nonce=(1,), method="GetPublicKey"):
    # W6-A02: approval events are bound to the exact method decided for;
    # every D crypto() row is a GetPublicKey request.
    return {"$": "ApprovalEvent", "originator": b(origin), "approved": approved,
            "op": {"$": "CryptoOp", "protocol_id": {"$": "ProtocolId", "level": level, "name": b(name)},
                   "counterparty": perm_cp(cp_kind, sec)}, "nonce": list(nonce), "method": {"$": method}}
def some(v): return {"$": "Some", "value": v}
NONE = {"$": "None"}

ROWS = {f"W3-D{i:02d}": [] for i in range(1, 13)}
def crypto(card, note, level, name, keyid, cp_kind, sec, seek, pol, expected, privileged=False, trace=None):
    r = copy.deepcopy(SEEDS["engine-policy-level2"])
    a = r["input"]["args"]
    a["protocolID"] = some({"$": "WalletProtocol", "security": level, "name": b(name)})
    a["keyID"] = some(keyid); a["counterparty"] = some(req_cp(cp_kind, sec))
    a["seekPermission"] = seek
    if privileged:
        a["privileged"] = some(True); a["privilegedReason"] = some("privileged test reason")
    rows = ROWS[card]; n = len(rows) + 1
    r["id"] = f"w3d{int(card[-2:]):02d}-{n:02d}"; r["card"] = card
    r["scenario"] = f"{card}-{n:02d}"; r["seed"] = "engine-policy-level2"
    r["expected"] = {"value": expected}; r["policy"] = pol
    r["source"] = SRC[card] + " | " + note
    if trace: r["trace"] = trace
    rows.append(r); return r

SRC = {
 "W3-D01": "BRC-0116-R009/R023/R038; ReferenceRepos/BRCs/wallet/0116.md lines 486,753-761,1014-1025; BRC-0043-R002/R005/R009/R020; ReferenceRepos/BRCs/key-derivation/0043.md lines 37-39,61; BRC-0100-R003; ReferenceRepos/BRCs/wallet/0100.md lines 341-361 (protocol/basket restrictions)",
 "W3-D02": "BRC-0116-R009; ReferenceRepos/BRCs/wallet/0116.md lines 480-488 (Level1 applies across all counterparties); BRC-0043-R003/R005; ReferenceRepos/BRCs/key-derivation/0043.md lines 37-39,77-84; BRC-0073-R008; ReferenceRepos/BRCs/wallet/0073.md lines 76-78; BRC-0100-R003",
 "W3-D03": "BRC-0116-R009/R016/R019; ReferenceRepos/BRCs/wallet/0116.md lines 480-488,613-617,702-711; BRC-0043-R004/R007/R008; ReferenceRepos/BRCs/key-derivation/0043.md lines 35,37-39,86-93",
 "W3-D04": "BRC-0116-R001/R008/R038; ReferenceRepos/BRCs/wallet/0116.md lines 62-71,455-463,1014-1017; BRC-0073-R014; ReferenceRepos/BRCs/wallet/0073.md lines 61-66",
 "W3-D05": "BRC-0116-R029 (via R009/R010/R019); ReferenceRepos/BRCs/wallet/0116.md lines 888-893 (expiry 0 never; expired iff expiry<now; DSAP expiry 0); BRC-0073-R018; ReferenceRepos/BRCs/wallet/0073.md lines 17-19",
 "W3-D06": "BRC-0116-R032/R033/R034; ReferenceRepos/BRCs/wallet/0116.md lines 952-963 (revocation immediate, prompted again next time),459,909 (ephemeral); BRC-0073-R018; ReferenceRepos/BRCs/wallet/0073.md lines 17-19",
 "W3-D07": "BRC-0116-R023/R027/R031; ReferenceRepos/BRCs/wallet/0116.md lines 751-761,821-824,911-933; BRC-0100-R015/R028/R041/R042; ReferenceRepos/BRCs/wallet/0100.md lines 993-1007 (getPublicKey BooleanDefaultTrue),1398-1407,1441-1450,2402,2443 (discovery BooleanDefaultFalse)",
 "W3-D08": "BRC-0116-R008/R030/R032; ReferenceRepos/BRCs/wallet/0116.md lines 455-463,943-951 (denial ERR_PERMISSION_DENIED, no silent fallback),760-761; BRC-0073-R016; ReferenceRepos/BRCs/wallet/0073.md lines 17-19",
 "W3-D09": "BRC-0116-R016/R018/R019; ReferenceRepos/BRCs/wallet/0116.md lines 613-617,654-656 (both layers may be required),676-711; BRC-0073-R013/R014; pact_set fixed [2 peer messaging, 2 escrow]",
 "W3-D10": "BRC-0116-R001/R016/R018/R019/R038; ReferenceRepos/BRCs/wallet/0116.md lines 62-71,613-632,676-711,1014-1017; pact_set fixed [2 peer messaging, 2 escrow]",
 "W3-D11": "BRC-0116-R007/R011/R014/R015; ReferenceRepos/BRCs/wallet/0116.md lines 442-453,497-524,556-572,576-601; BRC-0073-R005/R010/R011; ReferenceRepos/BRCs/wallet/0073.md lines 61-66,89-103",
 "W3-D12": "BRC-0116-R001/R007/R008/R009/R038; ReferenceRepos/BRCs/wallet/0116.md lines 62-71,442-463,473-488,782 (exact L2 inclusion),1014-1025; BRC-0073-R006/R014/R017; ReferenceRepos/BRCs/wallet/0073.md line 57,61-66,47-55; unspecified precedence labelled in-row where pinned text is silent",
}

# ---------------- D01 Level 0 vs reserved ----------------
crypto("W3-D01", "L0 open, no grants, explicit peer", 0, "open notes", "k-d01-1", "Explicit", KEY_A, some(False), policy(now=11), auth_pub(0, "open notes", "k-d01-1", KEY_A))
crypto("W3-D01", "L0 open, changed caller origin, no grants", 0, "open notes", "k-d01-1", "Explicit", KEY_A, some(False), policy(origin=OTHER, now=12), auth_pub(0, "open notes", "k-d01-1", KEY_A))
crypto("W3-D01", "L0 open, self counterparty, no grants", 0, "open notes", "k-d01-2", "Self", None, some(False), policy(now=13), auth_pub(0, "open notes", "k-d01-2", IDENT_PUB))
crypto("W3-D01", "L0 open, anyone counterparty, no grants", 0, "open notes", "k-d01-3", "Anyone", None, some(False), policy(now=14), auth_pub(0, "open notes", "k-d01-3", G_SEC))
crypto("W3-D01", "L0 open despite revoked unrelated other-origin grant retained", 0, "open notes", "k-d01-4", "Explicit", KEY_B, some(False),
       policy(now=15, grants=[proto_grant(OTHER, 2, "secure chat", "Explicit", KEY_A, revoked=True)]), auth_pub(0, "open notes", "k-d01-4", KEY_B))
crypto("W3-D01", "L0 with seek absent still open (no prompt needed)", 0, "open notes", "k-d01-5", "Explicit", KEY_A, NONE, policy(now=16), auth_pub(0, "open notes", "k-d01-5", KEY_A))
crypto("W3-D01", "L0 reserved admin-prefixed protocol name denied at validation boundary", 0, "admin notes", "k-d01-6", "Explicit", KEY_A, some(False), policy(now=17), INVALID)
crypto("W3-D01", "L0 reserved p-prefix protocol name denied at validation boundary", 0, "p btms token123", "k-d01-7", "Explicit", KEY_A, some(False), policy(now=18), INVALID)
crypto("W3-D01", "L0 empty originator denied by request guard (independent reserved/missing-origin rule)", 0, "open notes", "k-d01-8", "Explicit", KEY_A, some(False), policy(origin=[], now=19), DENIED)
crypto("W3-D01", "L0 admin name with otherwise matching-looking L0-open rule still denied; unrelated live grant retained does not rescue", 0, "admin notes", "k-d01-9", "Self", None, some(True),
       policy(now=20, grants=[basket_grant(W, "savings")]), INVALID)

# ---------------- D02 Level 1 reusable ----------------
NM = "shared notes"
def l1(note, gcp, gsec, rcp, rsec, grants, expected, seek=some(False)):
    return crypto("W3-D02", note, 1, NM, "k-d02", rcp, rsec, seek, policy(now=21, grants=grants), expected)
l1("L1 grant CpSelf, request explicit peer A", "Self", None, "Explicit", KEY_A, [proto_grant(W, 1, NM, "Self")], auth_pub(1, NM, "k-d02", KEY_A))
l1("L1 grant CpSelf, request explicit peer B (reused across peers)", "Self", None, "Explicit", KEY_B, [proto_grant(W, 1, NM, "Self")], auth_pub(1, NM, "k-d02", KEY_B))
l1("L1 grant CpSelf, request self", "Self", None, "Self", None, [proto_grant(W, 1, NM, "Self")], auth_pub(1, NM, "k-d02", IDENT_PUB))
l1("L1 grant CpSelf, request anyone", "Self", None, "Anyone", None, [proto_grant(W, 1, NM, "Self")], auth_pub(1, NM, "k-d02", G_SEC))
l1("L1 grant CpAnyone, request explicit A (grant counterparty ignored at L1)", "Anyone", None, "Explicit", KEY_A, [proto_grant(W, 1, NM, "Anyone")], auth_pub(1, NM, "k-d02", KEY_A))
l1("L1 grant CpKey B, request explicit A (mismatched grant peer ignored at L1)", "Explicit", KEY_B, "Explicit", KEY_A, [proto_grant(W, 1, NM, "Explicit", KEY_B)], auth_pub(1, NM, "k-d02", KEY_A))
l1("nearest forbidden: L2 token same name/peer does not authorize L1 request", "Explicit", KEY_A, "Explicit", KEY_A, [proto_grant(W, 2, NM, "Explicit", KEY_A)], DENIED)
l1("nearest forbidden: L1 token wrong protocol name", "Self", None, "Explicit", KEY_A, [proto_grant(W, 1, "other notes", "Self")], DENIED)
l1("L1 matching grant plus unrelated basket grant coexisting retained", "Self", None, "Explicit", KEY_C, [basket_grant(W, "savings"), proto_grant(W, 1, NM, "Self")], auth_pub(1, NM, "k-d02", KEY_C))
l1("L1 no grant, seek true -> prompt", "Self", None, "Explicit", KEY_A, [], PROMPT, seek=some(True))
l1("L1 revoked matching grant, seek false -> denied", "Self", None, "Explicit", KEY_A, [proto_grant(W, 1, NM, "Self", revoked=True)], DENIED)

# ---------------- D03 Level 2 peer specificity: exhaustive 4x4 ----------------
NM3 = "peer messaging"
CPS = [("Self", None), ("Anyone", None), ("Explicit", KEY_A), ("Explicit", KEY_B)]
for gk, gs in CPS:
    for rk, rs in CPS:
        match = (gk == rk and gs == rs) or (gk == rk and gk in ("Self", "Anyone"))
        exp = auth_pub(2, NM3, "k-d03", cp_sec_of(rk, rs)) if match else DENIED
        crypto("W3-D03", f"exhaustive grant={gk} request={rk} exact-match={match}", 2, NM3, "k-d03", rk, rs, some(False),
               policy(now=22, grants=[proto_grant(W, 2, NM3, gk, gs)]), exp)

# ---------------- D04 Origin isolation ----------------
NM4 = "origin notes"
G_W_A = proto_grant(W, 2, NM4, "Explicit", KEY_A); G_O_A = proto_grant(OTHER, 2, NM4, "Explicit", KEY_A)
TRACE4 = "trace: same grants list, caller W -> other -> third (grants unchanged); counts once as a property trace, three rows counted as scenarios"
crypto("W3-D04", "coexisting W+other grants, caller W", 2, NM4, "k-d04", "Explicit", KEY_A, some(False), policy(grants=[copy.deepcopy(G_W_A), copy.deepcopy(G_O_A)], now=23), auth_pub(2, NM4, "k-d04", KEY_A), trace=TRACE4)
crypto("W3-D04", "same coexisting grants, caller other (its own grant)", 2, NM4, "k-d04", "Explicit", KEY_A, some(False), policy(origin=OTHER, grants=[copy.deepcopy(G_W_A), copy.deepcopy(G_O_A)], now=23), auth_pub(2, NM4, "k-d04", KEY_A), trace=TRACE4)
crypto("W3-D04", "same coexisting grants, caller third origin -> denied", 2, NM4, "k-d04", "Explicit", KEY_A, some(False), policy(origin=THIRD, grants=[copy.deepcopy(G_W_A), copy.deepcopy(G_O_A)], now=23), DENIED, trace=TRACE4)
crypto("W3-D04", "only other-origin grant, caller W -> denied", 2, NM4, "k-d04b", "Explicit", KEY_A, some(False), policy(grants=[copy.deepcopy(G_O_A)], now=24), DENIED)
crypto("W3-D04", "prefix-origin grant (wallet.example.co) does not authorize W caller", 2, NM4, "k-d04c", "Explicit", KEY_A, some(False),
       policy(grants=[proto_grant("wallet.example.co", 2, NM4, "Explicit", KEY_A)], now=25), DENIED)
crypto("W3-D04", "full W grant does not authorize prefix caller wallet.example.co", 2, NM4, "k-d04d", "Explicit", KEY_A, some(False),
       policy(origin="wallet.example.co", grants=[copy.deepcopy(G_W_A)], now=26), DENIED)
crypto("W3-D04", "suffix-origin grant wallet.example.com.evil does not authorize W", 2, NM4, "k-d04e", "Explicit", KEY_A, some(False),
       policy(grants=[proto_grant("wallet.example.com.evil", 2, NM4, "Explicit", KEY_A)], now=27), DENIED)
crypto("W3-D04", "caller W with matching grant plus revoked+expired other-origin grants retained", 2, NM4, "k-d04f", "Explicit", KEY_B, some(False),
       policy(now=28, grants=[proto_grant(OTHER, 2, NM4, "Explicit", KEY_B, revoked=True), proto_grant(OTHER, 2, NM4, "Explicit", KEY_B, expiry=1), proto_grant(W, 2, NM4, "Explicit", KEY_B)]),
       auth_pub(2, NM4, "k-d04f", KEY_B))
crypto("W3-D04", "L1 coexisting grants, caller other uses its own L1 grant", 1, NM4, "k-d04g", "Explicit", KEY_C, some(False),
       policy(origin=OTHER, now=29, grants=[proto_grant(W, 1, NM4, "Self"), proto_grant(OTHER, 1, NM4, "Self")]), auth_pub(1, NM4, "k-d04g", KEY_C))
crypto("W3-D04", "empty caller origin with valid W grant -> denied", 2, NM4, "k-d04h", "Explicit", KEY_A, some(False), policy(origin=[], now=30, grants=[copy.deepcopy(G_W_A)]), DENIED)
crypto("W3-D04", "case-distinct origin bytes are a different origin (exact bytes)", 2, NM4, "k-d04i", "Explicit", KEY_A, some(False),
       policy(origin="Wallet.example.com", grants=[copy.deepcopy(G_W_A)], now=31), DENIED)

# ---------------- D05 Expiry boundary ----------------
NM5 = "expiry notes"
def exp_row(note, expiry, now, expected, extra=None):
    gs = [proto_grant(W, 2, NM5, "Explicit", KEY_A, expiry=expiry)] + (extra or [])
    crypto("W3-D05", note, 2, NM5, "k-d05", "Explicit", KEY_A, some(False), policy(now=now, grants=gs), expected)
exp_row("expiry 999 < now 1000 -> expired", 999, 1000, DENIED)
exp_row("expiry 1000 == now 1000 -> valid (expired iff expiry<now)", 1000, 1000, auth_pub(2, NM5, "k-d05", KEY_A))
exp_row("expiry 1001 > now 1000 -> valid", 1001, 1000, auth_pub(2, NM5, "k-d05", KEY_A))
exp_row("expiry 0 sentinel never-expire, now 1000", 0, 1000, auth_pub(2, NM5, "k-d05", KEY_A))
exp_row("expiry 0 sentinel never-expire, later now 2000", 0, 2000, auth_pub(2, NM5, "k-d05", KEY_A))
exp_row("expiry 1000, now 1001 -> expired", 1000, 1001, DENIED)
exp_row("expiry 1000, now 999 -> valid", 1000, 999, auth_pub(2, NM5, "k-d05", KEY_A))
exp_row("expired matching grant plus unrelated live basket grant retained -> still denied", 999, 1000, DENIED, extra=[basket_grant(W, "savings")])
exp_row("expired matching grant plus second live matching grant -> authorized (any live match)", 999, 1000, auth_pub(2, NM5, "k-d05", KEY_A))
# replace last grants: expired + live protocol (extra above is basket; fix by rebuilding)
ROWS["W3-D05"][-1]["policy"]["grants"] = [proto_grant(W, 2, NM5, "Explicit", KEY_A, expiry=999),
                                          proto_grant(W, 2, NM5, "Explicit", KEY_A, expiry=0)]
exp_row("expiry 1, now 1000 long-expired L2 -> denied even with seek true converted? seek false here", 1, 1000, DENIED)

# ---------------- D06 Revocation trace ----------------
NM6 = "revoke notes"
TR6 = "trace: live grant -> revoked grant -> revoked old + new live grant (later grant); counts once as a property trace, rows counted as scenarios"
crypto("W3-D06", "transition1 live grant before revocation", 2, NM6, "k-d06", "Explicit", KEY_A, some(False),
       policy(now=32, grants=[proto_grant(W, 2, NM6, "Explicit", KEY_A)]), auth_pub(2, NM6, "k-d06", KEY_A), trace=TR6)
crypto("W3-D06", "transition2 same grant revoked after prior success", 2, NM6, "k-d06", "Explicit", KEY_A, some(False),
       policy(now=33, grants=[proto_grant(W, 2, NM6, "Explicit", KEY_A, revoked=True)]), DENIED, trace=TR6)
crypto("W3-D06", "transition3 revoked old retained plus later new live grant", 2, NM6, "k-d06", "Explicit", KEY_A, some(False),
       policy(now=34, grants=[proto_grant(W, 2, NM6, "Explicit", KEY_A, revoked=True), proto_grant(W, 2, NM6, "Explicit", KEY_A, expiry=0)]),
       auth_pub(2, NM6, "k-d06", KEY_A), trace=TR6)
crypto("W3-D06", "revoked old plus new grant that is expired -> denied", 2, NM6, "k-d06b", "Explicit", KEY_A, some(False),
       policy(now=35, grants=[proto_grant(W, 2, NM6, "Explicit", KEY_A, revoked=True), proto_grant(W, 2, NM6, "Explicit", KEY_A, expiry=1)]), DENIED)
crypto("W3-D06", "live duplicate first, revoked duplicate second -> authorized", 2, NM6, "k-d06c", "Explicit", KEY_B, some(False),
       policy(now=36, grants=[proto_grant(W, 2, NM6, "Explicit", KEY_B), proto_grant(W, 2, NM6, "Explicit", KEY_B, revoked=True)]), auth_pub(2, NM6, "k-d06c", KEY_B))
crypto("W3-D06", "revoked duplicate first, live duplicate second -> authorized", 2, NM6, "k-d06d", "Explicit", KEY_B, some(False),
       policy(now=37, grants=[proto_grant(W, 2, NM6, "Explicit", KEY_B, revoked=True), proto_grant(W, 2, NM6, "Explicit", KEY_B)]), auth_pub(2, NM6, "k-d06d", KEY_B))
crypto("W3-D06", "only revoked grant, seek absent -> prompt (revoked enforced, seek may prompt again)", 2, NM6, "k-d06e", "Explicit", KEY_A, NONE,
       policy(now=38, grants=[proto_grant(W, 2, NM6, "Explicit", KEY_A, revoked=True)]), PROMPT)
crypto("W3-D06", "revoked grant for other peer retained, live matching peer grant -> authorized", 2, NM6, "k-d06f", "Explicit", KEY_A, some(False),
       policy(now=39, grants=[proto_grant(W, 2, NM6, "Explicit", KEY_B, revoked=True), proto_grant(W, 2, NM6, "Explicit", KEY_A)]), auth_pub(2, NM6, "k-d06f", KEY_A))
crypto("W3-D06", "L1 grant revoked -> denied (level-independent revocation)", 1, NM6, "k-d06g", "Explicit", KEY_A, some(False),
       policy(now=40, grants=[proto_grant(W, 1, NM6, "Self", revoked=True)]), DENIED)
crypto("W3-D06", "revoked matching grant plus approval event for other origin retained -> denied seek false (event ignored)", 2, NM6, "k-d06h", "Explicit", KEY_A, some(False),
       policy(now=41, grants=[proto_grant(W, 2, NM6, "Explicit", KEY_A, revoked=True)],
              events=[event(OTHER, True, 2, NM6, "Explicit", KEY_A, nonce=(61,))]), DENIED)

# ---------------- D07 Missing permission / seek ----------------
NM7 = "seek notes"
for lvl in (1, 2):
    for seek, exp, lab in ((NONE, PROMPT, "absent -> prompt (BooleanDefaultTrue)"), (some(True), PROMPT, "true -> prompt"), (some(False), DENIED, "false -> denied (no prompt)")):
        crypto("W3-D07", f"GetPublicKey L{lvl} no grant/event seek {lab}", lvl, NM7, "k-d07", "Explicit", KEY_A, seek, policy(now=42), exp)
# basket seek cross via ListOutputs template
def basket_row(card, note, basket, seek, pol, expected, rows_out=None, capability="engine_policy", template="engine-policy-basket-denied"):
    r = copy.deepcopy(SEEDS[template]); rows = ROWS[card]; n = len(rows) + 1
    r["id"] = f"w3d{int(card[-2:]):02d}-{n:02d}"; r["card"] = card; r["scenario"] = f"{card}-{n:02d}"
    r["seed"] = template; r["input"]["args"]["basket"] = basket; r["input"]["args"]["seekPermission"] = seek
    if rows_out is not None: r["ctx"] = {"output_rows": rows_out}
    r["policy"] = pol; r["expected"] = {"value": expected}; r["source"] = SRC[card] + " | " + note
    rows.append(r); return r
OUTROWS = [{"txid_hex": "cc" * 32, "vout": 2, "basket": "savings", "tags": ["t1"], "satoshis": 700, "spendable": True}]
basket_row("W3-D07", "ListOutputs no basket grant seek absent -> prompt", "savings", NONE, policy(now=43), PROMPT, OUTROWS)
basket_row("W3-D07", "ListOutputs no basket grant seek true -> prompt", "savings", some(True), policy(now=44), PROMPT, OUTROWS)
basket_row("W3-D07", "ListOutputs no basket grant seek false -> denied", "savings", some(False), policy(now=45), DENIED, OUTROWS)
# discovery defaults via engine_host lane (outer prompt decision; respect_seek conversion is the tested rule)
def disc_row(note, template, seek, expected):
    r = copy.deepcopy(SEEDS[template]); rows = ROWS["W3-D07"]; n = len(rows) + 1
    r["id"] = f"w3d07-{n:02d}"; r["card"] = "W3-D07"; r["scenario"] = f"W3-D07-{n:02d}"; r["seed"] = template
    a = r["input"]["args"]; a["seekPermission"] = seek
    if "identityKey" in a: a["identityKey"] = KEY_B.hex()
    else: a["attributes"] = [{"$": "CertificateField", "name": "city", "value": "Paris"}]
    a["limit"] = some(7)
    r["ctx"] = {"perm": "prompt"}; r["policy"] = policy(now=46)
    r["expected"] = {"value": expected}; r["source"] = SRC["W3-D07"] + " | " + note
    rows.append(r); return r
disc_row("discoverByIdentityKey seek absent -> denied (BooleanDefaultFalse, no prompt)", "engine-host-discover-id-omitted-no-prompt", NONE, DENIED)
disc_row("discoverByIdentityKey seek true -> prompt required", "engine-host-discover-id-true-prompts-no-grant", some(True), PROMPT)
disc_row("discoverByIdentityKey seek false -> denied", "engine-host-discover-id-false-no-prompt", some(False), DENIED)
disc_row("discoverByAttributes seek absent -> denied (BooleanDefaultFalse)", "engine-host-discover-attr-omitted-no-prompt", NONE, DENIED)
disc_row("discoverByAttributes seek true -> prompt required", "engine-host-discover-attr-true-prompts-no-grant", some(True), PROMPT)

# ---------------- D08 Explicit refusal vs absent / events ----------------
NM8 = "event notes"
def ev_row(note, grants, events, expected, seek=some(True), cpk="Explicit", cps=KEY_A, now=47):
    return crypto("W3-D08", note, 2, NM8, "k-d08", cpk, cps, seek, policy(now=now, grants=grants, events=events), expected)
ev_row("absent decision: no event, no grant, seek true -> prompt", [], [], PROMPT)
ev_row("explicit refusal event exact op/origin, no grant -> denied (not prompt)", [], [event(W, False, 2, NM8, "Explicit", KEY_A, nonce=(81,))], DENIED)
ev_row("explicit refusal event plus matching standing grant -> denied (denial dominates, no silent fallback)", [proto_grant(W, 2, NM8, "Explicit", KEY_A)],
       [event(W, False, 2, NM8, "Explicit", KEY_A, nonce=(82,))], DENIED)
ev_row("approval event exact op/origin approved, no grant -> authorized (ephemeral)", [], [event(W, True, 2, NM8, "Explicit", KEY_A, nonce=(83,))], auth_pub(2, NM8, "k-d08", KEY_A))
ev_row("approval event wrong origin approved -> prompt (ignored)", [], [event(OTHER, True, 2, NM8, "Explicit", KEY_A, nonce=(84,))], PROMPT)
ev_row("refusal event wrong origin plus matching grant -> authorized via grant (other-origin event inert)", [proto_grant(W, 2, NM8, "Explicit", KEY_A)],
       [event(OTHER, False, 2, NM8, "Explicit", KEY_A, nonce=(85,))], auth_pub(2, NM8, "k-d08", KEY_A))
ev_row("approval event wrong protocol name -> prompt", [], [event(W, True, 2, "other notes", "Explicit", KEY_A, nonce=(86,))], PROMPT)
ev_row("refusal event wrong peer -> prompt, seek true", [], [event(W, False, 2, NM8, "Explicit", KEY_B, nonce=(87,))], PROMPT)
ev_row("two exact events [refuse(nonce88), approve(nonce89)] -> denied; first-match precedence UNSPECIFIED in pinned text (Bend first-match is the observable under test)", [],
       [event(W, False, 2, NM8, "Explicit", KEY_A, nonce=(88,)), event(W, True, 2, NM8, "Explicit", KEY_A, nonce=(89,))], DENIED)
ev_row("two exact events [approve(nonce90), refuse(nonce91)] -> authorized; first-match precedence UNSPECIFIED in pinned text", [],
       [event(W, True, 2, NM8, "Explicit", KEY_A, nonce=(90,)), event(W, False, 2, NM8, "Explicit", KEY_A, nonce=(91,))], auth_pub(2, NM8, "k-d08", KEY_A))
ev_row("approval event exact but for self peer, request explicit A -> prompt (op mismatch)", [], [event(W, True, 2, NM8, "Self", nonce=(92,))], PROMPT)
ev_row("no event, matching grant, seek absent -> authorized via grant (absent event does not block grant)", [proto_grant(W, 2, NM8, "Explicit", KEY_A)], [], auth_pub(2, NM8, "k-d08", KEY_A), seek=NONE)

# ---------------- D09 PACT fixed set ----------------
PACT = [(2, "peer messaging"), (2, "escrow")]
def pact_grant(name, cpk="Explicit", sec=KEY_A, origin=W, **kw): return proto_grant(origin, 2, name, cpk, sec, **kw)
def pact_row(note, grants, expected, seek=some(True), events=None, pact=PACT, origin=W, rcp="Explicit", rsec=KEY_A, reqname="peer messaging", now=48):
    return crypto("W3-D09", note, 2, reqname, "k-d09", rcp, rsec, seek, policy(origin=origin, now=now, grants=grants, events=events or [], pact=pact), expected)
pact_row("PACT complete: both required protocols granted for W+peerA, request peer messaging", [pact_grant("peer messaging"), pact_grant("escrow")], auth_pub(2, "peer messaging", "k-d09", KEY_A))
pact_row("PACT partial: only requested protocol granted, escrow missing -> pact prompt", [pact_grant("peer messaging")], PROMPT)
pact_row("PACT partial only requested granted, seek false -> denied (pact prompt suppressed)", [pact_grant("peer messaging")], DENIED, seek=some(False))
pact_row("PACT partial: only escrow granted, requested missing -> prompt", [pact_grant("escrow")], PROMPT)
pact_row("PACT none granted -> prompt", [], PROMPT)
pact_row("PACT revoked member: peer messaging live, escrow revoked -> prompt", [pact_grant("peer messaging"), pact_grant("escrow", revoked=True)], PROMPT)
pact_row("PACT expired member: escrow expiry 999 < now 1000", [pact_grant("peer messaging"), pact_grant("escrow", expiry=999)], PROMPT, now=1000)
pact_row("PACT complete tokens present but requested-protocol token revoked, escrow live -> prompt", [pact_grant("peer messaging", revoked=True), pact_grant("escrow")], PROMPT)
pact_row("no counterpartyPermissions (empty pact_set): requested grant alone -> authorized", [pact_grant("peer messaging")], auth_pub(2, "peer messaging", "k-d09", KEY_A), pact=[])
pact_row("pact_set only requested protocol, granted -> authorized (complete size-1 set)", [pact_grant("peer messaging")], auth_pub(2, "peer messaging", "k-d09", KEY_A), pact=[(2, "peer messaging")])
pact_row("pact_set contains only L1 same-name entry: not a PACT requirement -> authorized with L2 grant", [pact_grant("peer messaging")], auth_pub(2, "peer messaging", "k-d09", KEY_A), pact=[(1, "peer messaging")])
pact_row("approval event for requested protocol but PACT partial (escrow missing) -> pact prompt (both layers required)", [pact_grant("peer messaging")], PROMPT,
         events=[event(W, True, 2, "peer messaging", "Explicit", KEY_A, nonce=(93,))])

# ---------------- D10 PACT isolation ----------------
def d10(note, grants, expected, origin=W, rcp="Explicit", rsec=KEY_A, reqname="peer messaging", seek=some(True), now=49):
    return crypto("W3-D10", note, 2, reqname, "k-d10", rcp, rsec, seek, policy(origin=origin, now=now, grants=grants, pact=PACT), expected)
COMPLETE_A = [pact_grant("peer messaging"), pact_grant("escrow")]
COMPLETE_A_OTHER = [pact_grant("peer messaging", origin=OTHER), pact_grant("escrow", origin=OTHER)]
TR10 = "trace: identical grant list, peer/caller rotated A->B->other-origin; counts once as a property trace, rows counted as scenarios"
crypto("W3-D10", "complete PACT W+peerA with unrelated other-origin complete PACT coexisting retained", 2, "peer messaging", "k-d10", "Explicit", KEY_A, some(True),
       policy(now=49, grants=COMPLETE_A + COMPLETE_A_OTHER, pact=PACT), auth_pub(2, "peer messaging", "k-d10", KEY_A), trace=TR10)
crypto("W3-D10", "same list, request peerB: peerA complete PACT does not carry to peerB (peerB tokens absent) -> prompt", 2, "peer messaging", "k-d10", "Explicit", KEY_B, some(True),
       policy(now=49, grants=copy.deepcopy(COMPLETE_A + COMPLETE_A_OTHER), pact=PACT), PROMPT, trace=TR10)
crypto("W3-D10", "same list, caller other origin peerA: other-origin complete -> authorized", 2, "peer messaging", "k-d10", "Explicit", KEY_A, some(True),
       policy(origin=OTHER, now=49, grants=copy.deepcopy(COMPLETE_A + COMPLETE_A_OTHER), pact=PACT), auth_pub(2, "peer messaging", "k-d10", KEY_A), trace=TR10)
d10("peerB partial (peer messaging only for peerB) while peerA complete coexists -> prompt for peerB", COMPLETE_A + [pact_grant("peer messaging", sec=KEY_B)], PROMPT, rsec=KEY_B)
d10("other-origin partial while W complete coexists, caller other -> prompt", COMPLETE_A + [pact_grant("peer messaging", origin=OTHER)], PROMPT, origin=OTHER)
d10("prefix-origin complete tokens do not satisfy W caller PACT -> prompt", [pact_grant("peer messaging", origin="wallet.example.co"), pact_grant("escrow", origin="wallet.example.co")], PROMPT)
d10("request self peer with peerA complete PACT retained: individual L2 self grant absent -> prompt", COMPLETE_A, PROMPT, rcp="Self", rsec=None)
d10("request anyone peer with peerA complete PACT retained: individual L2 anyone grant absent -> prompt", COMPLETE_A, PROMPT, rcp="Anyone", rsec=None)
d10("basket token named escrow does not substitute escrow protocol PACT member -> prompt", [pact_grant("peer messaging"), basket_grant(W, "escrow")], PROMPT)
d10("duplicate complete tokens for other peer retained, target peerA complete -> authorized", COMPLETE_A + [pact_grant("peer messaging", sec=KEY_B), pact_grant("escrow", sec=KEY_B), pact_grant("peer messaging", sec=KEY_B)], auth_pub(2, "peer messaging", "k-d10", KEY_A), seek=some(False))

# ---------------- D11 Bucket separation ----------------
CERT_TYPE = b("certtype320000000000000000000000")
VERIF_A = list(KEY_A); VERIF_SEED = list(bytes.fromhex("03b3cdc640968020354df274114ee081ad918b8c8c77f7bcac53da682caaa50d46"))
def cert_row(card, note, template, grants, expected, reveal=None, verifier_hex=None, add_field=False, now=50):
    r = copy.deepcopy(SEEDS[template]); rows = ROWS[card]; n = len(rows) + 1
    r["id"] = f"w3d{int(card[-2:]):02d}-{n:02d}"; r["card"] = card; r["scenario"] = f"{card}-{n:02d}"; r["seed"] = template
    if reveal is not None: r["input"]["args"]["fieldsToReveal"] = reveal
    if verifier_hex is not None: r["input"]["args"]["verifier"] = verifier_hex
    if add_field:
        r["input"]["args"]["certificate"]["fields"]["value"].append({"$": "CertificateField", "name": "fieldTwo", "value": "valueTwo"})
    r["policy"] = policy(now=now, grants=grants); r["expected"] = {"value": expected}
    r["source"] = SRC[card] + " | " + note; rows.append(r); return r
def label_row(note, grants, expected, now=51):
    r = copy.deepcopy(SEEDS["engine-policy-history-action-label-pay"]); rows = ROWS["W3-D11"]; n = len(rows) + 1
    r["id"] = f"w3d11-{n:02d}"; r["card"] = "W3-D11"; r["scenario"] = f"W3-D11-{n:02d}"; r["seed"] = "engine-policy-history-action-label-pay"
    r["input"]["args"]["labels"] = ["shop"]
    r["ctx"] = {"action_rows": [{"txid_hex": "dd" * 32, "labels": ["shop"], "satoshis": 1234, "status": "ActionCompleted", "outgoing": True, "description": "Payment to merchant", "version": 2, "lock_time": 37},
                                {"txid_hex": "ee" * 32, "labels": ["other"], "satoshis": 900, "status": "ActionUnproven", "outgoing": False, "description": "Received payment", "version": 1, "lock_time": 0}]}
    r["policy"] = policy(now=now, grants=grants); r["expected"] = {"value": expected}
    r["source"] = SRC["W3-D11"] + " | " + note; rows.append(r); return r
AUTH_OUT = "PermitAuthorized/outputs:1:[" + "cc" * 32 + ".2:700:true]"
OTHER_OUTROWS = [{"txid_hex": "ff" * 32, "vout": 0, "basket": "other notes", "tags": [], "satoshis": 300, "spendable": True}]
# protocol -> basket denied ; basket positive/neighbors
basket_row("W3-D11", "protocol grant (peer messaging) does not authorize basket savings listing", "savings", some(False),
           policy(now=52, grants=[proto_grant(W, 2, "peer messaging", "Explicit", KEY_A)]), DENIED, OUTROWS)
basket_row("W3-D11", "basket grant savings authorizes savings listing (positive anchor)", "savings", some(False),
           policy(now=53, grants=[basket_grant(W, "savings")]), AUTH_OUT, OUTROWS)
basket_row("W3-D11", "basket grant for other basket does not authorize savings", "savings", some(False),
           policy(now=54, grants=[basket_grant(W, "other notes")]), DENIED, OUTROWS)
basket_row("W3-D11", "basket grant savings does not authorize other-notes listing", "other notes", some(False),
           policy(now=55, grants=[basket_grant(W, "savings")]), DENIED, OTHER_OUTROWS)
basket_row("W3-D11", "certificate-fields grant does not authorize basket listing", "savings", some(False),
           policy(now=56, grants=[cert_grant(W, CERT_TYPE, VERIF_SEED, [b("fieldOne")])]), DENIED, OUTROWS)
basket_row("W3-D11", "protocol token whose name collides with basket name does not authorize basket", "savings", some(False),
           policy(now=57, grants=[proto_grant(W, 1, "savings", "Self")]), DENIED, OUTROWS)
crypto("W3-D11", "certificate-fields grant does not authorize crypto protocol op", 2, "peer messaging", "k-d11b", "Explicit", KEY_A, some(False),
       policy(now=58, grants=[cert_grant(W, CERT_TYPE, VERIF_SEED, [b("fieldOne")])]), DENIED)
crypto("W3-D11", "basket token named like protocol does not authorize crypto op (name-collision cross-bucket)", 2, "peer messaging", "k-d11c", "Explicit", KEY_A, some(False),
       policy(now=59, grants=[basket_grant(W, "peer messaging")]), DENIED)
cert_row("W3-D11", "certificate-fields grant exact type+verifier+fieldOne authorizes prove (positive anchor; execution unsupported sans host)", "engine-policy-cert-scoped-host",
         [basket_grant(W, "savings"), cert_grant(W, CERT_TYPE, VERIF_A, [b("fieldOne")])], "PermitAuthorized/unsupported", verifier_hex=KEY_A.hex())
cert_row("W3-D11", "certificate grant fieldOne does not authorize revealing fieldTwo", "engine-policy-cert-wrong-field",
         [cert_grant(W, CERT_TYPE, VERIF_SEED, [b("fieldOne")])], PROMPT, reveal=["fieldTwo"], add_field=True)
cert_row("W3-D11", "certificate grant wrong verifier (peerB) for request verifier seed -> prompt", "engine-policy-cert-wrong-field",
         [cert_grant(W, CERT_TYPE, list(KEY_B), [b("fieldOne")])], PROMPT, reveal=["fieldOne"])
cert_row("W3-D11", "legacy certificate token (no fields) does not authorize field reveal -> prompt", "engine-policy-cert-wrong-field",
         [cert_grant(W, CERT_TYPE, VERIF_SEED, [], legacy=True)], PROMPT, reveal=["fieldOne"])
label_row("broad action-label grant [1 action label shop] authorizes listing shop (positive anchor)", [proto_grant(W, 1, "action label shop", "Self")],
          "PermitAuthorized/actions:1:[" + "dd" * 32 + ":1234]")
label_row("narrow admin-label-apply grant does not authorize listing (apply != list)", [proto_grant(W, 1, "admin label apply shop", "Self")], PROMPT)
label_row("narrow admin-label-list grant authorizes listing shop", [proto_grant(W, 1, "admin label list shop", "Self")],
          "PermitAuthorized/actions:1:[" + "dd" * 32 + ":1234]")
label_row("basket token named shop does not authorize action-label listing", [basket_grant(W, "shop")], PROMPT)

# ---------------- D12 Duplicates / mismatched / escalation ----------------
NM12 = "dup notes"
def d12(note, grants, expected, level=2, name=NM12, cpk="Explicit", cps=KEY_A, seek=some(False), now=60, privileged=False):
    return crypto("W3-D12", note, level, name, "k-d12", cpk, cps, seek, policy(now=now, grants=grants), expected, privileged=privileged)
d12("duplicate identical live grants x2 -> authorized (duplication confers nothing extra)", [proto_grant(W, 2, NM12, "Explicit", KEY_A), proto_grant(W, 2, NM12, "Explicit", KEY_A)], auth_pub(2, NM12, "k-d12", KEY_A))
d12("duplicate identical revoked grants x2 -> denied", [proto_grant(W, 2, NM12, "Explicit", KEY_A, revoked=True), proto_grant(W, 2, NM12, "Explicit", KEY_A, revoked=True)], DENIED)
d12("reordered [unrelated basket, matching] -> authorized", [basket_grant(W, "savings"), proto_grant(W, 2, NM12, "Explicit", KEY_A)], auth_pub(2, NM12, "k-d12", KEY_A))
d12("reordered [matching, unrelated basket] -> authorized (same decision, order swapped)", [proto_grant(W, 2, NM12, "Explicit", KEY_A), basket_grant(W, "savings")], auth_pub(2, NM12, "k-d12", KEY_A))
d12("reordered [revoked matching, live matching] -> authorized", [proto_grant(W, 2, NM12, "Explicit", KEY_A, revoked=True), proto_grant(W, 2, NM12, "Explicit", KEY_A)], auth_pub(2, NM12, "k-d12", KEY_A))
d12("reordered [live matching, revoked matching] -> authorized", [proto_grant(W, 2, NM12, "Explicit", KEY_A), proto_grant(W, 2, NM12, "Explicit", KEY_A, revoked=True)], auth_pub(2, NM12, "k-d12", KEY_A))
d12("L2 anyone grant does not widen to specific peerA request -> denied; pinned text silent on anyone-token widening, fail-closed exact-scope expectation (0116 lines 480-488,782)", [proto_grant(W, 2, NM12, "Anyone")], DENIED)
d12("L2 self grant does not escalate to peerA request -> denied", [proto_grant(W, 2, NM12, "Self")], DENIED)
d12("L1 grant does not escalate to L2 request same name/peer -> denied", [proto_grant(W, 1, NM12, "Explicit", KEY_A)], DENIED)
d12("L2 grant does not authorize lower-level L1 request same name/peer -> denied (level exact)", [proto_grant(W, 2, NM12, "Explicit", KEY_A)], DENIED, level=1)
d12("basket token named as protocol does not escalate to crypto op -> denied", [basket_grant(W, NM12)], DENIED)
d12("spending token with huge amount does not escalate to crypto op -> denied", [spending_grant(W, 2**63)], DENIED)
d12("certificate-fields superset grant does not escalate to crypto op -> denied", [cert_grant(W, CERT_TYPE, VERIF_SEED, [b("fieldOne"), b("fieldTwo")])], DENIED)
d12("combined escalation attempt: L1 self grant for L2 peerB request -> denied", [proto_grant(W, 1, NM12, "Self")], DENIED, cps=KEY_B)
d12("PRIVILEGED request with matching standing L2 grant: grouped grants must NOT cover privileged usage (0073 line57) -> expected denied; operation scope elides privileged flag", [proto_grant(W, 2, NM12, "Explicit", KEY_A)], DENIED, privileged=True)
d12("prefix-name grant (dup notesx) does not authorize dup notes -> denied (no prefix widening)", [proto_grant(W, 2, "dup notesx", "Explicit", KEY_A)], DENIED)

# fix D10 stray placeholders: rows added via crypto() are correct; ensure counts
out = ROOT / "conformance/core-sweep-3/D"
out.mkdir(parents=True, exist_ok=True)
summary = {}
all_ids = []
for card in sorted(ROWS):
    rows = ROWS[card]
    assert 1 <= len(rows) <= 16, (card, len(rows))
    fn = out / f"{card}.jsonl"
    with fn.open("w", encoding="utf-8", newline="\n") as f:
        for r in rows:
            all_ids.append(r["id"]); f.write(json.dumps(r, separators=(",", ":")) + "\n")
    canon = {json.dumps({k: r[k] for k in ("capability", "input", "ctx", "policy") if k in r}, sort_keys=True) for r in rows}
    summary[card] = (len(rows), len(canon))
assert len(all_ids) == len(set(all_ids)), "duplicate ids"
for card, (n, d) in summary.items(): print(card, n, "distinct", d)
print("total", sum(n for n, _ in summary.values()))
