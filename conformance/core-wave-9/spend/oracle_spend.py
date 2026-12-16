#!/usr/bin/env python3
"""Independent expectations for Ember Sweep 9 spend packages N02-N07.

Authored from the pinned BRC text (0116 SS9.2/SS6.2, 0181 SS5.2/SS5.3/SS6/SS9,
0213 SS2/SS7.1, 0214 SS2/SS3) and from the Bitcoin transaction wire format,
never from Bend output or from the Bend implementation.

Two modes:
  --self-test    fixed vectors for every expectation function (cheap, run now)
  --static-check pin hashes and source-shape probes against the current tree
                 (a source presence probe, not executed Bend behaviour)

cases.jsonl references the functions below by name for cases that still need
a Bend run.  Nothing here proves Bend behaviour; it only states what the
pinned text requires so a runner can compare.
"""
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]  # conformance/core-wave-9/spend -> repo root

U64_MAX = (1 << 64) - 1


# ---------------------------------------------------------------------------
# BRC-181 SS5.3 post-build fee re-check (0181.md lines 397-422)
# ---------------------------------------------------------------------------
def fee_verdict(*, knowledge, fee=0, total, period_spent, spent_total,
                period_cap, total_budget, max_fee):
    """Return the normative reason prefix or 'allow'.

    knowledge is one of: 'no-tracking', 'known', 'unknown', 'non-integer',
    'negative'.  The five checks run in BRC order and the first failure wins.
    Pre-build SS5.2 checks are assumed to have passed.
    """
    if knowledge in ("unknown", "non-integer"):
        return "reject:fee could not be determined"
    if knowledge == "negative":
        return "reject:negative fee rejected"
    f = 0 if knowledge == "no-tracking" else fee
    if f > max_fee:
        return "reject:fee cap exceeded"
    if period_spent + total > U64_MAX or period_spent + total + f > U64_MAX:
        return "reject:period cap exceeded"
    if period_spent + total + f > period_cap:
        return "reject:period cap exceeded"
    if spent_total + total > U64_MAX or spent_total + total + f > U64_MAX:
        return "reject:total budget exhausted"
    if spent_total + total + f > total_budget:
        return "reject:total budget exhausted"
    return "allow"


def reserve_debit(*, total, knowledge, fee=0):
    """Debit recorded on the Reservation (BRC-181 SS6 line 552)."""
    if knowledge != "known":
        if knowledge == "no-tracking":
            return total
        raise ValueError("no reservation can be allocated for " + knowledge)
    return total + fee


# ---------------------------------------------------------------------------
# BRC-181 SS5.2 check 6: per-destination cap over PRESENT destinations
# (0181.md line 362)
# ---------------------------------------------------------------------------
def dest_caps_rows_valid(rows):
    """Rows are (dest, cap): canonical unique dest text, positive cap."""
    seen = set()
    for dest, cap in rows:
        if dest in seen or not dest or cap <= 0:
            return False
        seen.add(dest)
    return True


def present_dest_caps_min(rows, dests):
    """min cap over rows whose destination is present in dests, else None."""
    present = [cap for dest, cap in rows if dest in dests]
    return min(present) if present else None


def dest_cap_verdict(*, total, rows, dests):
    m = present_dest_caps_min(rows, dests)
    if m is not None and total > m:
        return "reject:over per-destination cap"
    return "pass"


# ---------------------------------------------------------------------------
# Bitcoin transaction wire parsing (BRC-12): derive input outpoints from the
# exact unsigned draft bytes, independently of any builder report.
# ---------------------------------------------------------------------------
class DraftError(Exception):
    pass


def _read_compact(buf, off):
    if off >= len(buf):
        raise DraftError("truncated compactsize")
    first = buf[off]
    off += 1
    if first < 0xFD:
        return first, off
    size = {0xFD: 2, 0xFE: 4, 0xFF: 8}.get(first)
    if size is None:
        raise DraftError("bad compactsize")
    if off + size > len(buf):
        raise DraftError("truncated compactsize")
    value = int.from_bytes(buf[off:off + size], "little")
    if value < 0xFD or (first == 0xFD and value <= 0xFF):
        raise DraftError("non-minimal compactsize")
    return value, off + size


def parse_draft(raw):
    """Return (inputs, outputs) where inputs are (txid_wire_bytes, vout).

    txid is kept in wire (internal little-endian) order, matching
    Prevout.Outpoint.  Raises DraftError on any malformed draft.
    """
    if len(raw) < 4:
        raise DraftError("truncated version")
    off = 4
    n_in, off = _read_compact(raw, off)
    inputs = []
    for _ in range(n_in):
        if off + 36 > len(raw):
            raise DraftError("truncated input")
        txid = raw[off:off + 32]
        vout = int.from_bytes(raw[off + 32:off + 36], "little")
        off += 36
        script_len, off = _read_compact(raw, off)
        if off + script_len + 4 > len(raw):
            raise DraftError("truncated input script/sequence")
        off += script_len + 4
        inputs.append((txid, vout))
    n_out, off = _read_compact(raw, off)
    outputs = []
    for _ in range(n_out):
        if off + 8 > len(raw):
            raise DraftError("truncated output amount")
        amount = int.from_bytes(raw[off:off + 8], "little")
        off += 8
        script_len, off = _read_compact(raw, off)
        if off + script_len > len(raw):
            raise DraftError("truncated output script")
        outputs.append((amount, raw[off:off + script_len]))
        off += script_len
    if off + 4 != len(raw):
        raise DraftError("trailing bytes or missing locktime")
    return inputs, outputs


def draft_outpoints(raw):
    inputs, _ = parse_draft(raw)
    return inputs


def inputs_correspond(draft_inputs, reported_inputs):
    """Exact ordered correspondence; duplicates in the draft are a defect."""
    if len(draft_inputs) != len(reported_inputs):
        return False
    if len(set(draft_inputs)) != len(draft_inputs):
        return False
    return all(a == b for a, b in zip(draft_inputs, reported_inputs))


def draft_with_inputs(prevouts, output_amount=0, output_script=b""):
    """Build a minimal unsigned draft for tests: prevouts [(txid, vout)]."""
    buf = bytearray((1).to_bytes(4, "little"))
    buf += bytes([len(prevouts)])
    for txid, vout in prevouts:
        if len(txid) != 32:
            raise ValueError("txid must be 32 bytes")
        buf += txid + vout.to_bytes(4, "little") + b"\x00" + b"\xff\xff\xff\xff"
    buf += b"\x01"
    buf += output_amount.to_bytes(8, "little") + bytes([len(output_script)]) + output_script
    buf += (0).to_bytes(4, "little")
    return bytes(buf)


# ---------------------------------------------------------------------------
# BRC-116 approval events (0116.md SS6.2 lines 749-762, SS9.2 lines 1012-1025)
# ---------------------------------------------------------------------------
def approval_match(event, *, originator, method, op):
    """A fresh decision is bound to caller, method, peer/scope and a nonce."""
    return (event["originator"] == originator
            and event["method"] == method
            and len(event["nonce"]) > 0
            and event["op"] == op)


def approval_decision(event, *, originator, method, op):
    if event is None:
        return "prompt-required:no matching grant"
    if not approval_match(event, originator=originator, method=method, op=op):
        return "prompt-required:no matching grant"
    return "authorized:approval-event" if event["approved"] else "denied:approval-denied"


# ---------------------------------------------------------------------------
# BRC-181 SS9 authority order and signing gate (0181.md lines 621-650)
# ---------------------------------------------------------------------------
def authority_relation(candidate, durable):
    """candidate: None or revision dict; durable: 'unavailable'|'empty'|dict."""
    if candidate is None:
        return "authority:candidate-missing"
    if durable == "unavailable":
        return "authority:unavailable"
    if durable == "empty":
        return "authority:first-install"
    cur, cand = durable, candidate
    if (cur["account_id"], cur["origin_token"]) != (cand["account_id"], cand["origin_token"]):
        return "authority:superseded"
    if cand["issued_at"] != cur["issued_at"]:
        order = 1 if cand["issued_at"] > cur["issued_at"] else -1
    else:
        order = (cand["nonce"] > cur["nonce"]) - (cand["nonce"] < cur["nonce"])
    if order > 0:
        return "authority:supersede"
    if order < 0:
        return "authority:superseded"
    return "authority:current-equal" if cand["fingerprint"] == cur["fingerprint"] else "authority:superseded"


def signing_effect(*, seq_found, status, stored_commitment, presented_commitment,
                   frozen=False, now=0, expiry=0, candidate=None, durable="empty"):
    """BRC-181 SS9 order: frozen -> expiry -> authority -> lookup/status/digest."""
    if frozen:
        return "sign:frozen"
    if expiry != 0 and now >= expiry:
        return "sign:policy-expired"
    relation = authority_relation(candidate, durable)
    if relation in ("authority:candidate-missing", "authority:unavailable"):
        return "sign:authority-unavailable"
    if relation == "authority:superseded":
        return "sign:policy-superseded"
    if not seq_found:
        return "sign:unknown-reservation"
    if status == "settled":
        return "sign:already-settled"
    if status == "rolled-back":
        return "sign:not-pending"
    if (len(presented_commitment) != 32 or len(stored_commitment) != 32
            or presented_commitment != stored_commitment):
        return "sign:changed-transaction-refused"
    return "sign:permitted"


# ---------------------------------------------------------------------------
# N07 replay trace over disposable durable state
# ---------------------------------------------------------------------------
def replay_trace(*, save_commit_succeeds):
    """Approve -> reserve -> restart -> sign once -> replay -> settle.

    Returns a dict of the observable pure effects.  Current Bend behaviour is
    modelled from the public functions (reserve/sign/commit/rollback are pure
    and signing does not consume the reservation).  Required is from
    0181.md SS6/SS7: after sign+broadcast the reservation must be settled, and
    a post-broadcast rollback must never re-credit.
    """
    debit = 100
    durable = {"spent_total": 0, "entry": "pending", "seq": 0}
    signed = 0
    # reserve
    durable = {"spent_total": debit, "entry": "pending", "seq": 0}
    # restart: durable reloaded from storage (same value)
    # sign once, then replay without any state change
    sign1 = "sign:permitted"
    signed += 1
    sign2 = "sign:permitted"  # same snapshot: nothing consumed the reservation
    signed += 1
    # broadcast happens outside the pure layer
    if save_commit_succeeds:
        durable = {"spent_total": debit, "entry": "settled", "seq": 0}
        rollback = "rollback:already-settled"
    else:
        # save failed: durable still says pending after restart
        rollback = "rollback:re-credited"
        durable = {"spent_total": 0, "entry": "rolled-back", "seq": 0}
    return {
        "sign1": sign1, "sign2": sign2, "sign_count": signed,
        "rollback": rollback, "spent_total": durable["spent_total"],
        "required": ("broadcast value must stay debited: rollback after sign+broadcast "
                     "is refused; commit must be retried, never re-credited"),
        "current_is_required": rollback == "rollback:already-settled",
    }


# ---------------------------------------------------------------------------
# Pin and source-shape probes
# ---------------------------------------------------------------------------
def _pin(number):
    coverage = json.loads((ROOT / "planning/brc-coverage.json").read_text(encoding="utf-8"))
    return next(s for s in coverage["standards"] if s["number"] == number)


def pin_hashes_match():
    out = {}
    for number in (116, 181, 213, 214):
        spec = _pin(number)
        actual = hashlib.sha256((ROOT / spec["path"]).read_bytes()).hexdigest()
        out[number] = (actual == spec["sha256"], spec["sha256"])
    return out


def pinned_coin_names():
    brc = (ROOT / "ReferenceRepos/BRCs/wallet/0213.md").read_text(encoding="utf-8")
    coin = []
    for line in brc.splitlines():
        if "Coin key protocol" in line:
            coin += re.findall(r'\[2, "([^"]+)"\]', line)
    chain_line = next(l for l in brc.splitlines() if l.startswith("| Field | Litecoin"))
    chains = re.findall(r'`"([a-z]+)"`', chain_line)
    payment_line = next(l for l in brc.splitlines() if l.startswith("The payment key is"))
    payment = set()
    for name in re.findall(r'\[2, "([^"]+)"\]', payment_line):
        if "<chain id>" in name:
            payment |= {name.replace("<chain id>", c) for c in chains}
        else:
            payment.add(name)
    return set(coin), payment


def source_coin_names():
    src = (ROOT / "pkgs/wallet/interface100.bend").read_text(encoding="utf-8")
    block = src[src.index("def reserved_coin_name"):src.index("def reserved_coin_protocol")]
    return set(re.findall(r'String\.eq\(name, "([^"]+)"\)', block))


def reserve_path_uses_draft_bytes_only_for_commitment():
    src = (ROOT / "pkgs/protocols/spend_policy.bend").read_text(encoding="utf-8")
    body = src[src.index("def reserve_draft_spend.request_stage"):src.index("def reserve_draft_spend.derive")]
    after_signature = body.split("\n", 1)[1]  # drop the def line that names the parameter
    uses = re.findall(r"draft_bytes", after_signature)
    parses = "deserialize_checked(draft_bytes" in src or "draft_outpoints" in src
    return uses == ["draft_bytes"] and "draft_commitment(draft_bytes)" in after_signature and not parses


def static_checks():
    checks = []
    pins = pin_hashes_match()
    for number, (ok, expected) in pins.items():
        checks.append((f"pin BRC-{number} sha256", ok, expected))
    coin, payment = pinned_coin_names()
    code = source_coin_names()
    checks.append(("reserved coin names == pinned SS7.1 table", code == coin | payment,
                   f"code={sorted(code)} pin={sorted(coin | payment)}"))
    checks.append(("reserve_draft_spend hashes draft_bytes but never parses it",
                   reserve_path_uses_draft_bytes_only_for_commitment(),
                   "draft_bytes occurs once, inside draft_commitment"))
    return checks


# ---------------------------------------------------------------------------
# Self-test vectors
# ---------------------------------------------------------------------------
def self_test():
    passed = []

    def case(name, fn, *args, **kwargs):
        fn(*args, **kwargs)
        passed.append(name)

    def eq(got, want, label):
        if got != want:
            raise AssertionError(f"{label}: got {got!r} want {want!r}")

    base = dict(total=500, period_spent=0, spent_total=0,
                period_cap=100000, total_budget=100000, max_fee=100)

    eq(fee_verdict(knowledge="no-tracking", **base), "allow", "no-tracking allow")
    eq(fee_verdict(knowledge="known", fee=0, **base), "allow", "fee 0")
    eq(fee_verdict(knowledge="known", fee=99, **base), "allow", "cap-1")
    eq(fee_verdict(knowledge="known", fee=100, **base), "allow", "cap")
    eq(fee_verdict(knowledge="known", fee=101, **base), "reject:fee cap exceeded", "cap+1")
    eq(fee_verdict(knowledge="unknown", **base), "reject:fee could not be determined", "unknown")
    eq(fee_verdict(knowledge="non-integer", **base), "reject:fee could not be determined", "non-integer")
    eq(fee_verdict(knowledge="negative", **base), "reject:negative fee rejected", "negative")
    eq(fee_verdict(knowledge="known", fee=1, total=500, period_spent=99500,
                   spent_total=0, period_cap=100000, total_budget=100000, max_fee=100),
       "reject:period cap exceeded", "period crossing only after fee")
    eq(fee_verdict(knowledge="known", fee=1, total=500, period_spent=0,
                   spent_total=99500, period_cap=100000, total_budget=100000, max_fee=100),
       "reject:total budget exhausted", "total crossing only after fee")
    eq(fee_verdict(knowledge="known", fee=1, total=1, period_spent=U64_MAX - 1,
                   spent_total=0, period_cap=U64_MAX, total_budget=U64_MAX, max_fee=100),
       "reject:period cap exceeded", "checked overflow in period sum")
    eq(reserve_debit(total=500, knowledge="known", fee=100), 600, "debit total+fee")
    eq(reserve_debit(total=500, knowledge="no-tracking"), 500, "debit no fee")
    passed.append("fee pipeline")

    rows = [("A", 10), ("B", 1000)]
    eq(dest_caps_rows_valid(rows), True, "rows valid")
    eq(dest_caps_rows_valid([("A", 10), ("A", 20)]), False, "duplicate row")
    eq(dest_caps_rows_valid([("A", 0)]), False, "zero cap")
    eq(present_dest_caps_min(rows, ["B"]), 1000, "only B present")
    eq(present_dest_caps_min(rows, ["A", "B"]), 10, "both present")
    eq(present_dest_caps_min(rows, ["C"]), None, "none present")
    eq(dest_cap_verdict(total=500, rows=rows, dests=["B"]), "pass", "B 500")
    eq(dest_cap_verdict(total=1000, rows=rows, dests=["B"]), "pass", "B 1000 boundary")
    eq(dest_cap_verdict(total=1001, rows=rows, dests=["B"]), "reject:over per-destination cap", "B 1001")
    eq(dest_cap_verdict(total=50, rows=rows, dests=["A"]), "reject:over per-destination cap", "A 50")
    eq(dest_cap_verdict(total=505, rows=rows, dests=["A", "B"]),
       "reject:over per-destination cap", "total vs min")
    eq(dest_cap_verdict(total=1200, rows=rows, dests=["B", "B"]),
       "reject:over per-destination cap", "repeated payments to B")
    eq(dest_cap_verdict(total=1000, rows=rows, dests=["B", "B"]), "pass", "repeated B boundary")
    eq(dest_cap_verdict(total=505, rows=rows, dests=["A", "B"]),
       "reject:over per-destination cap", "change substitution to A")
    eq(dest_cap_verdict(total=500, rows=rows, dests=["C"]), "pass", "uncapped allowlisted C")
    passed.append("present dest caps")

    txid_a = bytes(range(32))
    txid_b = bytes(range(100, 132))
    raw = draft_with_inputs([(txid_a, 1), (txid_b, 7)], output_amount=900)
    eq(draft_outpoints(raw), [(txid_a, 1), (txid_b, 7)], "draft outpoints")
    eq(inputs_correspond(draft_outpoints(raw), [(txid_a, 1), (txid_b, 7)]), True, "correspond")
    eq(inputs_correspond(draft_outpoints(raw), [(txid_a, 1), (txid_b, 8)]), False, "index substituted")
    eq(inputs_correspond(draft_outpoints(raw), [(txid_b, 7), (txid_a, 1)]), False, "order differs")
    eq(inputs_correspond(draft_outpoints(raw), [(txid_a, 1)]), False, "input omitted")
    eq(inputs_correspond(draft_outpoints(raw), [(txid_a, 1), (txid_b, 7), (txid_a, 1)]), False, "extra input")
    dup = draft_with_inputs([(txid_a, 1), (txid_a, 1)])
    eq(inputs_correspond(draft_outpoints(dup), [(txid_a, 1), (txid_a, 1)]), False, "repeated outpoint")
    for bad in (b"", raw[:-1], raw + b"\x00", raw[:4] + b"\xfd\x01\x00"):
        try:
            parse_draft(bad)
        except DraftError:
            pass
        else:
            raise AssertionError("malformed draft accepted: " + bad.hex())
    passed.append("draft outpoints")

    op = {"protocol": "secure chat", "counterparty": "02" + "11" * 33, "amount": 1000}
    ev = {"originator": "app.example", "approved": True, "op": op,
          "method": "GetPublicKey", "nonce": [1]}
    eq(approval_decision(ev, originator="app.example", method="GetPublicKey", op=op),
       "authorized:approval-event", "explicit approval")
    eq(approval_decision(None, originator="app.example", method="GetPublicKey", op=op),
       "prompt-required:no matching grant", "missing provider")
    eq(approval_decision({**ev, "approved": False}, originator="app.example", method="GetPublicKey", op=op),
       "denied:approval-denied", "rejecting provider")
    eq(approval_decision({**ev, "method": "Encrypt"}, originator="app.example", method="GetPublicKey", op=op),
       "prompt-required:no matching grant", "wrong method")
    eq(approval_decision({**ev, "nonce": []}, originator="app.example", method="GetPublicKey", op=op),
       "prompt-required:no matching grant", "empty nonce")
    eq(approval_decision({**ev, "originator": "evil.example"}, originator="app.example", method="GetPublicKey", op=op),
       "prompt-required:no matching grant", "wrong originator")
    eq(approval_decision({**ev, "op": {**op, "counterparty": "anyone"}}, originator="app.example", method="GetPublicKey", op=op),
       "prompt-required:no matching grant", "wrong peer")
    passed.append("approval binding")

    rev = lambda issued=200, nonce=b"a1", fp=9: {
        "account_id": [7], "origin_token": [97], "issued_at": issued,
        "nonce": nonce, "fingerprint": [fp] * 32}
    eq(authority_relation(rev(), "empty"), "authority:first-install", "first install")
    eq(authority_relation(None, "empty"), "authority:candidate-missing", "missing candidate")
    eq(authority_relation(rev(), "unavailable"), "authority:unavailable", "unavailable durable")
    eq(authority_relation(rev(), rev()), "authority:current-equal", "current equal")
    eq(authority_relation(rev(issued=300), rev()), "authority:supersede", "supersede")
    eq(authority_relation(rev(), rev(issued=300)), "authority:superseded", "superseded")
    eq(authority_relation(rev(fp=8), rev()), "authority:superseded", "same order other fingerprint")
    eq(authority_relation(rev(nonce=b"a2"), rev()), "authority:supersede", "nonce tiebreak")
    commit = [1] * 32
    common = dict(seq_found=True, status="pending", stored_commitment=commit,
                  presented_commitment=commit, candidate=rev(), durable=rev())
    eq(signing_effect(**common), "sign:permitted", "sign permitted")
    eq(signing_effect(**{**common, "presented_commitment": [2] * 32}),
       "sign:changed-transaction-refused", "changed tx")
    eq(signing_effect(**{**common, "presented_commitment": [1]}),
       "sign:changed-transaction-refused", "short presented")
    eq(signing_effect(**{**common, "status": "settled"}), "sign:already-settled", "settled")
    eq(signing_effect(**{**common, "status": "rolled-back"}), "sign:not-pending", "rolled back")
    eq(signing_effect(**{**common, "seq_found": False}), "sign:unknown-reservation", "unknown seq")
    eq(signing_effect(**{**common, "frozen": True, "now": 3000, "expiry": 3000}),
       "sign:frozen", "frozen wins over expiry")
    eq(signing_effect(**{**common, "now": 3000, "expiry": 3000}), "sign:policy-expired", "expired at deadline")
    eq(signing_effect(**{**common, "now": 2999, "expiry": 3000}), "sign:permitted", "not yet expired")
    eq(signing_effect(**{**common, "durable": rev(issued=300)}), "sign:policy-superseded", "superseded")
    eq(signing_effect(**{**common, "durable": "unavailable"}), "sign:authority-unavailable", "unavailable")
    eq(signing_effect(**{**common, "candidate": None}), "sign:authority-unavailable", "candidate missing")
    passed.append("signing gate")

    ok = replay_trace(save_commit_succeeds=True)
    eq(ok["sign2"], "sign:permitted", "second sign before commit is permitted (no consumption)")
    eq(ok["current_is_required"], True, "successful save settles")
    bad = replay_trace(save_commit_succeeds=False)
    eq(bad["rollback"], "rollback:re-credited", "failed save leaves rollback possible")
    eq(bad["spent_total"], 0, "failed save can re-credit broadcast value")
    eq(bad["current_is_required"], False, "failed-save replay is the gap")
    passed.append("replay trace")

    for name in passed:
        print("PASS", name)
    print(f"RESULT ok ({len(passed)} oracle groups)")
    return 0


def main(argv):
    if argv == ["--self-test"]:
        return self_test()
    if argv == ["--static-check"]:
        failed = 0
        for name, ok, detail in static_checks():
            print(("PASS " if ok else "FAIL ") + name + ("" if ok else f" [{detail}]"))
            failed += 0 if ok else 1
        print("RESULT ok" if failed == 0 else f"RESULT fail ({failed})")
        return 0 if failed == 0 else 1
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
