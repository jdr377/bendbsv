#!/usr/bin/env python3
"""Independent model of the proposed HTTP 402 settlement staging (Sweep 9 N35).

Stdlib only. It encodes the pinned rules directly and derives outcomes; it
never calls Bend and never copies Bend output.

Pinned sources:
- BRC-121 (payments/0121.md, sha256 da3ef884...): the paid request must repeat
  the original request; server order = headers -> +/-30 s freshness ->
  Atomic BEEF/internalize -> isMerge replay reject -> serve.
- BRC-166 (payments/0166.md, sha256 3f575c28...): the origin resolves the
  invoice, matches the resource, re-serves an already-settled invoice
  (idempotency, before expiry), refuses an expired invoice, sums outputs to
  lockingScriptHex (underpay rejects, overpay accepted), broadcasts, and only
  then marks the invoice settled.

Stages modelled: preflight (shape only) -> verified (real verifier returned a
paid amount) -> settled (wallet/broadcast accepted AND the durable save
succeeded). A failed durable save stays verified and is retryable; it is never
reported settled.

Amounts are derived here (freshness from the two clocks, the single-output
BRC-121 check, the checked-U64 BRC-166 sum) so underpay/overpay/wrong
destination/stale are computed, not asserted.

Usage:
  python -B .../http402_stage_oracle.py --check   # compare tracked vectors
  python -B .../http402_stage_oracle.py --emit    # rewrite tracked vectors
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent

FRESH_MS = 30000
U64_MAX = (1 << 64) - 1


def fresh(now_ms, time_ms):
    """BRC-121 s5 step 2: reject when |now - time| is MORE than 30 s."""
    return abs(now_ms - time_ms) <= FRESH_MS


def request_bound(original, paid):
    """BRC-121 s4 / BRC-166 s5.5: same method, URL and body bytes."""
    return original == paid


def offer_bound(issued, accepted):
    """BRC-166 s5.1/s5.5: selected offer is the issued invoice offer.

    maxTimeoutSeconds / submitUrl / perCallSats are advisory or optional and
    are deliberately not compared.
    """
    keys = ("scheme", "network", "amount", "asset", "payTo", "chain", "unit",
            "invoiceId", "lockingScriptHex", "payloadFormatKind")
    for k in keys:
        if k == "lockingScriptHex":
            if issued[k].lower() != accepted[k].lower():
                return False
        elif issued[k] != accepted[k]:
            return False
    return True


def verify_simple(script_match, output_sats, required_sats):
    """BRC-121 s5: the output at vout must pay the derived script >= sats."""
    if not script_match:
        return {"kind": "fail"}
    if output_sats < required_sats:
        return {"kind": "fail"}
    return {"kind": "done", "paid": output_sats}


def verify_p2pkh(outputs, target_script, amount):
    """BRC-166 s5.6 step 6 with checked U64 addition; overpay accepted."""
    paid = 0
    for sats, script in outputs:
        if script.lower() != target_script.lower():
            continue
        paid += sats
        if paid > U64_MAX:
            return {"kind": "fail"}
    if paid == 0:
        return {"kind": "fail"}
    if paid < amount:
        return {"kind": "fail"}
    return {"kind": "done", "paid": paid}


def stage_simple(c):
    """BRC-121 staging. isMerge replay always refuses (stateless pin)."""
    if c["preflight"] != "accepted":
        return f"refused:{c['preflight']}"
    if not request_bound(c["original"], c["paid"]):
        return "refused:request-mismatch"
    if not c["chainPresent"]:
        return "refused:missing-chain-evidence"
    if not fresh(c["nowMs"], c["timeMs"]):
        return "refused:stale-time"
    if not c["verifyAttempted"]:
        return "preflight:accepted"
    v = verify_simple(c["scriptMatch"], c["outputSats"], c["requiredSats"])
    if v["kind"] == "fail":
        return "refused:verification-failed"
    paid = v["paid"]
    w = c["wallet"]
    if w is None:
        return f"verified:{paid}"
    if w["kind"] == "rejected":
        return "refused:wallet-rejected"
    if w["isMerge"]:
        return "refused:replay"
    d = c["durable"]
    if d is None or d["kind"] == "save-failed":
        return f"verified:{paid}"
    if d["kind"] == "saved-settled":
        return f"settled:{paid}:from-record"
    return f"settled:{paid}:new"


def stage_p2pkh(c):
    """BRC-166 staging. Already-settled invoice re-serves before expiry."""
    if c["preflight"] != "accepted":
        return f"refused:{c['preflight']}"
    if not offer_bound(c["issued"], c["accepted"]):
        return "refused:offer-mismatch"
    if not request_bound(c["original"], c["paid"]):
        return "refused:request-mismatch"
    d = c["durable"]
    if d is not None and d["kind"] == "saved-settled":
        v = verify_p2pkh(c["outputs"], c["targetScript"], c["amount"])
        if v["kind"] == "done":
            return f"settled:{v['paid']}:from-record"
        return "refused:record-without-payment"
    if c["nowMs"] >= c["expiresAtMs"]:
        return "refused:invoice-expired"
    if not c["verifyAttempted"]:
        return "preflight:accepted"
    v = verify_p2pkh(c["outputs"], c["targetScript"], c["amount"])
    if v["kind"] == "fail":
        return "refused:verification-failed"
    paid = v["paid"]
    b = c["broadcast"]
    if b is None:
        return f"verified:{paid}"
    if b == "rejected":
        return "refused:broadcast-rejected"
    if b == "unavailable":
        return f"verified:{paid}"
    if d is None or d["kind"] == "save-failed":
        return f"verified:{paid}"
    if d["kind"] == "saved-settled":
        return f"settled:{paid}:from-record"
    return f"settled:{paid}:new"


WALLET_OK = {"kind": "accepted", "isMerge": False}
WALLET_MERGE = {"kind": "accepted", "isMerge": True}
WALLET_REJECT = {"kind": "rejected"}
SAVE_FAIL = {"kind": "save-failed"}
SAVE_NEW = {"kind": "saved-new"}
SAVE_SETTLED = {"kind": "saved-settled", "txid": "aa" * 32}

T0 = 1719500000000
REQ = "GET /p/1 body"
REQ2 = "GET /p/2 body"
SCRIPT = "76a914" + "11" * 20 + "88ac"
OTHER = "76a914" + "22" * 20 + "88ac"

OFFER = {"scheme": "exact", "network": "bsv:mainnet", "amount": "2000", "asset": "BSV",
         "payTo": "1Dy8XGHcuyjsfSs2QpyEiP1w4cVNQaXHYn", "chain": "bsv", "unit": "satoshi",
         "invoiceId": "inv-1", "lockingScriptHex": SCRIPT.upper(), "payloadFormatKind": "p2pkh-rawtx"}
OFFER_LOWER = dict(OFFER, lockingScriptHex=SCRIPT.lower())
OFFER_CHEAP = dict(OFFER, amount="1", lockingScriptHex=OTHER)
OFFER_OTHER_SCRIPT = dict(OFFER, lockingScriptHex=OTHER)

BASE_SIMPLE = {
    "profile": "simple402", "preflight": "accepted",
    "original": REQ, "paid": REQ, "chainPresent": True,
    "nowMs": T0, "timeMs": T0,
    "scriptMatch": True, "outputSats": 1200, "requiredSats": 1200,
    "verifyAttempted": True, "wallet": None, "durable": None,
}


def simple(**kw):
    c = dict(BASE_SIMPLE)
    c.update(kw)
    return c


BASE_P2PKH = {
    "profile": "p2pkh402", "preflight": "accepted",
    "issued": OFFER, "accepted": OFFER_LOWER,
    "original": REQ, "paid": REQ, "nowMs": T0, "expiresAtMs": T0 + 100000,
    "outputs": [[2500, SCRIPT]], "targetScript": SCRIPT, "amount": 2000,
    "verifyAttempted": True, "broadcast": None, "durable": None,
}


def p2pkh(**kw):
    c = dict(BASE_P2PKH)
    c.update(kw)
    return c


CASES = [
    # ---- BRC-121 ----
    ("n35-simple-preflight-bad-sats", simple(preflight="rejected:sats")),
    ("n35-simple-preflight-only", simple(verifyAttempted=False)),
    ("n35-simple-request-swapped", simple(paid=REQ2)),
    ("n35-simple-chain-missing", simple(chainPresent=False)),
    ("n35-simple-fresh-boundary-30000", simple(nowMs=T0 + 30000)),
    ("n35-simple-stale-30001", simple(nowMs=T0 + 30001)),
    ("n35-simple-future-30001", simple(nowMs=T0 - 30001)),
    ("n35-simple-underpay", simple(outputSats=1199)),
    ("n35-simple-wrong-destination", simple(scriptMatch=False, outputSats=1200)),
    ("n35-simple-overpay-verified", simple(outputSats=1500)),
    ("n35-simple-wallet-rejected", simple(wallet=WALLET_REJECT)),
    ("n35-simple-replay-ismerge", simple(wallet=WALLET_MERGE)),
    ("n35-simple-failed-save-retry", simple(wallet=WALLET_OK, durable=SAVE_FAIL)),
    ("n35-simple-settled-new", simple(wallet=WALLET_OK, durable=SAVE_NEW)),
    ("n35-simple-overpay-settled", simple(outputSats=1500, wallet=WALLET_OK, durable=SAVE_NEW)),
    # ---- BRC-166 ----
    ("n35-p2pkh-preflight-bad-kind", p2pkh(preflight="rejected:payload-format")),
    ("n35-p2pkh-offer-mismatch", p2pkh(accepted=OFFER_CHEAP)),
    ("n35-p2pkh-request-swapped", p2pkh(paid=REQ2)),
    ("n35-p2pkh-preflight-only", p2pkh(verifyAttempted=False)),
    ("n35-p2pkh-expired", p2pkh(expiresAtMs=T0)),
    ("n35-p2pkh-underpay", p2pkh(outputs=[[1999, SCRIPT]])),
    ("n35-p2pkh-wrong-destination", p2pkh(outputs=[[2500, OTHER]])),
    ("n35-p2pkh-overpay-verified", p2pkh(outputs=[[2500, SCRIPT]])),
    ("n35-p2pkh-broadcast-unavailable", p2pkh(broadcast="unavailable")),
    ("n35-p2pkh-broadcast-rejected", p2pkh(broadcast="rejected")),
    ("n35-p2pkh-failed-save-retry", p2pkh(broadcast="accepted", durable=SAVE_FAIL)),
    ("n35-p2pkh-settled-new", p2pkh(broadcast="accepted", durable=SAVE_NEW)),
    ("n35-p2pkh-exact-boundary-settled", p2pkh(outputs=[[2000, SCRIPT]], broadcast="accepted", durable=SAVE_NEW)),
    ("n35-p2pkh-settled-record-expired-reserves", p2pkh(expiresAtMs=T0, durable=SAVE_SETTLED)),
    ("n35-p2pkh-record-without-payment", p2pkh(durable=SAVE_SETTLED, outputs=[[0, SCRIPT]])),
]


def derive(case):
    if case["profile"] == "simple402":
        return stage_simple(case)
    return stage_p2pkh(case)


def request_of(c):
    """Resolve raw case inputs to the fields the proposed consumer op takes."""
    if c["profile"] == "simple402":
        v = verify_simple(c["scriptMatch"], c["outputSats"], c["requiredSats"])
        w, d = c["wallet"], c["durable"]
        return {
            "profile": "simple402", "preflight": c["preflight"],
            "original": c["original"], "paid": c["paid"],
            "nowMs": c["nowMs"], "timeMs": c["timeMs"], "expiresAtMs": 0,
            "chainPresent": c["chainPresent"], "offerBound": False,
            "verification": "absent" if not c["verifyAttempted"] else ("done" if v["kind"] == "done" else "failed"),
            "paidSats": v.get("paid", 0),
            "wallet": "absent" if w is None else ("accepted" if w["kind"] == "accepted" else "rejected"),
            "walletIsMerge": bool(w and w["kind"] == "accepted" and w["isMerge"]),
            "durable": "absent" if d is None else d["kind"],
            "durableTxid": (d or {}).get("txid", ""),
            "broadcast": "absent",
        }
    v = verify_p2pkh(c["outputs"], c["targetScript"], c["amount"])
    d = c["durable"]
    return {
        "profile": "p2pkh402", "preflight": c["preflight"],
        "original": c["original"], "paid": c["paid"],
        "nowMs": c["nowMs"], "timeMs": 0, "expiresAtMs": c["expiresAtMs"],
        "chainPresent": True, "offerBound": offer_bound(c["issued"], c["accepted"]),
        "verification": "absent" if not c["verifyAttempted"] else ("done" if v["kind"] == "done" else "failed"),
        "paidSats": v.get("paid", 0),
        "wallet": "absent", "walletIsMerge": False,
        "durable": "absent" if d is None else d["kind"],
        "durableTxid": (d or {}).get("txid", ""),
        "broadcast": c["broadcast"] or "absent",
    }


def rows():
    return [{"id": cid, "request": request_of(case), "expected": derive(case)} for cid, case in CASES]


def main(argv):
    path = HERE.parent / "vectors" / "http402_stage_vectors.jsonl"
    if "--emit" in argv:
        path.write_text("".join(json.dumps(r) + "\n" for r in rows()), encoding="utf-8")
        print(f"wrote {path} ({len(rows())} rows)")
        return 0
    if "--check" not in argv:
        print(__doc__)
        return 2
    frozen = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    fresh_rows = rows()
    if len(frozen) != len(fresh_rows):
        print(f"FAIL count frozen={len(frozen)} fresh={len(fresh_rows)}")
        return 1
    bad = 0
    for a, b in zip(frozen, fresh_rows):
        if a != b:
            print(f"FAIL {b['id']} frozen={a.get('expected')} fresh={b['expected']}")
            bad += 1
    print("RESULT", "ok" if bad == 0 else f"fail ({bad})")
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
