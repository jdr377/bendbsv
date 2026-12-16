#!/usr/bin/env python3
"""Independent BRC-155 model for N22/N23.

Derived from the pinned prose only:
  ReferenceRepos/BRCs/wallet/0155.md (sha256 ca71bc3b...):
  Data model :30-48, Operations :63-73, Callbacks :75-79, Trust :81-89,
  Durability :91-95, Concurrency :97-107, Test vectors :117-119.

This models the *specified* state machine in Python, independently of
pkgs/protocols/receive_discovery.bend. It emits distinguishing cases with
expected values plus RCV1 wire hex (the host codec, format documented at
adapters/consumer/wallet_bridge.bend:3472-3476) so the coordinator can run
them against wallet.mjs / the C consumer without re-deriving expectations.

Where the pin is silent or ambiguous the case records it instead of
inventing a MUST (see "ambiguity" fields).

Usage: python brc155_delivery_oracle.py --write brc155_case_vectors.json
"""

import json
import sys

U64_MAX = (1 << 64) - 1


# ---------------------------------------------------------------- RCV1 codec
def u64le(v):
    return [(v >> (8 * i)) & 0xFF for i in range(8)]


def u16le(v):
    return [v & 0xFF, (v >> 8) & 0xFF]


def enc_blob(bs):
    return u16le(len(bs)) + list(bs)


def rcv1(state):
    out = [82, 67, 86, 49] + u64le(state["next"]) + u16le(len(state["entries"]))
    for e in state["entries"]:
        out += u64le(e["index"]) + [1 if e["active"] else 0]
        out += u16le(len(e["seen"]))
        for op in e["seen"]:
            out += enc_blob(op)
    return bytes(out).hex()


def entry(i, active, seen=()):
    return {"index": i, "active": active, "seen": [list(x) for x in seen]}


def receipt(next_, entries):
    return {"next": next_, "entries": entries}


# ---------------------------------------------------------------- BRC-155 model
def is_stale(created_at, expires_at, now, prune_age):
    """prune: 'Stale = createdAt older than pruneAgeMs, or past expiresAt' (:67).
    'older than' is strict; 'past' is modelled strictly (now > expiresAt) and
    the equality boundary is reported as ambiguous."""
    age = now - created_at > prune_age
    exp = expires_at is not None and now > expires_at
    return age or exp


def decide(event, state):
    """Pure admission (:66). Local cursor/generation is adapter policy (:17-18)."""
    if not all(0 <= b <= 255 for b in event["source"]) or not all(0 <= b <= 255 for b in event["outpoint"]):
        return "reject:malformed-event", None
    if event["source"] != state["source"]:
        return "reject:source-mismatch", None
    if event["generation"] < state["generation"]:
        return "reject:old-generation", None
    if event["generation"] > state["generation"]:
        return "reject:unknown-generation", None
    if event["cursor"] < state["cursor"]:
        return "reject:behind-cursor", None
    if event["outpoint"] in state["seen"]:
        return "skip-duplicate", None
    return "accept", event


def finish(event, state, ingestion):
    """Commit only after verified durable ingestion (BRC-155:58,66,93).
    ingestion: 0 verification failed, 1 persistence failed, 2 durable."""
    if ingestion != 2:
        return state
    verdict, accepted = decide(event, state)
    if verdict != "accept":
        return state
    cursor = min(accepted["cursor"] + 1, U64_MAX)
    return {"source": state["source"], "generation": state["generation"],
            "cursor": cursor, "seen": [accepted["outpoint"]] + state["seen"]}


def adopt(saved, candidate, live):
    """Pure gate only; the durable save and CAS are host duties (:93,99,101-105)."""
    return candidate if saved else live


def adopt_cas(expected_live, candidate, current_live, saved):
    """Proposed helper: reject a stale writer's candidate."""
    if not saved or current_live != expected_live:
        return current_live
    return candidate


def prune(entries, stale_flags, funded_flags, ingestion):
    """prune (:67): retire stale, drained entries; absorb funded stale ones.
    Returns None when the host fact lists are inconsistent or a funded stale
    entry lacks durable ingestion -- the caller keeps the live state (:93)."""
    if len(entries) != len(stale_flags) or len(entries) != len(funded_flags):
        return None
    out = []
    for e, stale, funded in zip(entries, stale_flags, funded_flags):
        blocked = e["active"] and stale and funded
        if blocked and ingestion != 2:
            return None
        if e["active"] and stale and not funded:
            out.append(entry(e["index"], False, e["seen"]))
        else:
            out.append(e)
    return out


def unsee(state, index, op):
    """unsee (:70): reverse one seen mark; a pruned entry holding it is
    resurrected (active=True), an absent mark changes nothing (:119)."""
    out = []
    for e in state["entries"]:
        if e["index"] == index and op in e["seen"]:
            out.append(entry(e["index"], True, [x for x in e["seen"] if x != op]))
        else:
            out.append(e)
    return {"next": state["next"], "entries": out}


def deep_range(state):
    return [e for e in state["entries"] if not e["active"]]


def deep_resurrect(state, index, funded, ingestion):
    out = []
    for e in state["entries"]:
        if e["index"] == index and not e["active"] and funded and ingestion == 2:
            out.append(entry(e["index"], True, e["seen"]))
        else:
            out.append(e)
    return {"next": state["next"], "entries": out}


def recover_full(state, force, counter, n):
    if not (counter <= U64_MAX and n <= U64_MAX):
        return None
    if counter != n:
        return None
    nonempty = state["next"] != 0 or len(state["entries"]) > 0
    if nonempty and not force:
        return None
    return receipt(counter, [entry(i, True) for i in range(n)])


def gap_scan(funded_by_index, gap_limit):
    """recover without counter (:71): best effort, stops after gapLimit
    consecutive empty indices; only already-funded addresses are found."""
    found, gap = [], 0
    for i, funded in enumerate(funded_by_index):
        if funded:
            found.append(i)
            gap = 0
        else:
            gap += 1
            if gap >= gap_limit:
                break
    return found


# ---------------------------------------------------------------- cases
def main(argv):
    op_a, op_b = list(bytes.fromhex("aa" * 32) + b".0"), list(bytes.fromhex("bb" * 32) + b".1")
    op_x = list(bytes.fromhex("cc" * 32) + b".7")
    src = [1, 2, 3]
    state = {"source": src, "generation": 5, "cursor": 100, "seen": [op_a]}
    ev = {"source": src, "generation": 5, "cursor": 100, "outpoint": op_x}
    ev_dup = dict(ev, outpoint=op_a)

    cases = []

    def add(cid, group, inputs, expected, source, ambiguity=None, bend_ref=None):
        cases.append({"id": cid, "group": group, "inputs": inputs, "expected": expected,
                      "source": source, "ambiguity": ambiguity, "bend_ref": bend_ref})

    # --- delivery decide / finish (N23)
    add("w9-n23-decide-fresh-accept", "delivery",
        {"event": ev, "state": state}, decide(ev, state)[0], "0155:66")
    add("w9-n23-decide-duplicate-skip", "delivery",
        {"event": ev_dup, "state": state}, decide(ev_dup, state)[0], "0155:43,66")
    add("w9-n23-decide-behind-cursor", "delivery",
        {"event": dict(ev, cursor=99), "state": state}, decide(dict(ev, cursor=99), state)[0], "0155:16")
    add("w9-n23-decide-old-generation", "delivery",
        {"event": dict(ev, generation=4), "state": state}, decide(dict(ev, generation=4), state)[0], "0155:16")
    add("w9-n23-decide-unknown-generation", "delivery",
        {"event": dict(ev, generation=6), "state": state}, decide(dict(ev, generation=6), state)[0],
        "0155:16", "pin does not name a generation advance rule; reject until host advances")
    add("w9-n23-decide-source-mismatch", "delivery",
        {"event": dict(ev, source=[9]), "state": state}, decide(dict(ev, source=[9]), state)[0], "0155:16")
    add("w9-n23-decide-gap-ahead-accepted", "delivery",
        {"event": dict(ev, cursor=150), "state": state}, decide(dict(ev, cursor=150), state)[0],
        "0155:66", "cursor is a local resume point, not a contiguous sequence")
    add("w9-n23-finish-verification-failed", "delivery",
        {"event": ev, "state": state, "ingestion": 0}, finish(ev, state, 0), "0155:58,66,93")
    add("w9-n23-finish-persistence-failed", "delivery",
        {"event": ev, "state": state, "ingestion": 1}, finish(ev, state, 1), "0155:93")
    committed = finish(ev, state, 2)
    add("w9-n23-finish-durable-commit", "delivery",
        {"event": ev, "state": state, "ingestion": 2}, committed, "0155:58,66")
    add("w9-n23-finish-replay-noop", "delivery",
        {"event": ev, "state": committed, "ingestion": 2}, finish(ev, committed, 2), "0155:58")
    add("w9-n23-finish-stale-generation-noop", "delivery",
        {"event": dict(ev, generation=4), "state": committed, "ingestion": 2},
        finish(dict(ev, generation=4), committed, 2), "0155:16")
    add("w9-n23-adopt-failed-save-keeps-live", "delivery",
        {"saved": False, "candidate": committed, "live": state}, adopt(False, committed, state), "0155:93")
    add("w9-n23-adopt-saved-takes-candidate", "delivery",
        {"saved": True, "candidate": committed, "live": state}, adopt(True, committed, state), "0155:93")
    add("w9-n23-adopt-stale-writer-overwrites-without-cas", "delivery",
        {"saved": True, "candidate": state, "live": committed},
        adopt(True, state, committed), "0155:101-105",
        "pure adopt cannot reject a stale writer; host CAS is REQUIRED",
        "receive_discovery.bend:646-651 adopt_delivery")
    add("w9-n23-adopt-cas-rejects-stale-writer", "delivery",
        {"expected_live": state, "candidate": state, "current_live": committed, "saved": True},
        adopt_cas(state, state, committed, True), "0155:101-105",
        "proposed adopt_delivery_cas (not implemented)")
    seen_receipt = receipt(2, [entry(0, True, [op_x]), entry(1, False)])
    unseen = unsee(seen_receipt, 0, op_x)
    add("w9-n23-unsee-reorg-no-debit", "receipt",
        {"state": seen_receipt, "index": 0, "outpoint": op_x},
        {"state": unseen, "rcv1_in": rcv1(seen_receipt), "rcv1_out": rcv1(unseen),
         "has_balance_field": False, "rediscover_eligible": True}, "0155:70",
        "unsee removes the mark only; the proof monitor must reverse engine credit",
        "receive_discovery.bend:422-423")
    add("w9-n23-unsee-pruned-resurrects", "receipt",
        {"state": receipt(3, [entry(2, False, [op_x])]), "index": 2, "outpoint": op_x},
        unsee(receipt(3, [entry(2, False, [op_x])]), 2, op_x), "0155:70,119")
    add("w9-n23-unsee-absent-keeps-pruned", "receipt",
        {"state": receipt(3, [entry(2, False)]), "index": 2, "outpoint": op_x},
        unsee(receipt(3, [entry(2, False)]), 2, op_x), "0155:70,119")
    add("w9-n23-rediscover-after-unsee", "delivery",
        {"event": ev, "state": {"source": src, "generation": 5, "cursor": 101, "seen": [op_a]}},
        decide(ev, {"source": src, "generation": 5, "cursor": 101, "seen": [op_a]})[0], "0155:70")

    # --- receipt state (N22)
    s_holes = receipt(5, [entry(0, True, [op_a]), entry(2, False), entry(4, True, [op_b])])
    add("w9-n22-snapshot-with-holes-prune", "receipt",
        {"state": s_holes, "stale": [True, True, True], "funded": [False, False, True], "ingestion": 2},
        {"result": prune(s_holes["entries"], [True, True, True], [False, False, True], 2),
         "rcv1_in": rcv1(s_holes)},
        "0155:35,67", "entries are never deleted; index is durable identity")
    add("w9-n22-prune-funded-needs-durable-ingest", "receipt",
        {"state": s_holes, "stale": [True, True, True], "funded": [False, False, True], "ingestion": 0},
        {"result": prune(s_holes["entries"], [True, True, True], [False, False, True], 0)},
        "0155:67,93", "state unchanged on unproven funded deposit")
    add("w9-n22-prune-flag-length-mismatch", "receipt",
        {"state": s_holes, "stale": [True], "funded": [False, False, True], "ingestion": 2},
        {"result": prune(s_holes["entries"], [True], [False, False, True], 2)},
        "0155:93", "local strictness: positional flags must match the snapshot")

    add("w9-n22-stale-boundary-age-equal", "boundary",
        {"created_at": 1000, "expires_at": None, "now": 2000, "prune_age": 1000},
        is_stale(1000, None, 2000, 1000), "0155:67", "strict 'older than': equal is NOT stale")
    add("w9-n22-stale-boundary-age-plus1", "boundary",
        {"created_at": 1000, "expires_at": None, "now": 2001, "prune_age": 1000},
        is_stale(1000, None, 2001, 1000), "0155:67")
    add("w9-n22-stale-boundary-expires-equal", "boundary",
        {"created_at": 1000, "expires_at": 2000, "now": 2000, "prune_age": 10 ** 9},
        is_stale(1000, 2000, 2000, 10 ** 9), "0155:67", "'past expiresAt' read strictly; >= would differ")
    add("w9-n22-stale-boundary-expires-plus1", "boundary",
        {"created_at": 1000, "expires_at": 2000, "now": 2001, "prune_age": 10 ** 9},
        is_stale(1000, 2000, 2001, 10 ** 9), "0155:67")

    s_scan = receipt(4, [entry(0, True), entry(1, False), entry(2, False, [op_x]), entry(3, True, [op_b])])
    add("w9-n22-deep-range-lists-pruned-only", "receipt",
        {"state": s_scan}, [e["index"] for e in deep_range(s_scan)], "0155:68-69")
    restored = deep_resurrect(s_scan, 2, True, 2)
    add("w9-n22-deep-resurrect-funded", "receipt",
        {"state": s_scan, "index": 2, "funded": True, "ingestion": 2}, restored, "0155:68")
    add("w9-n22-deep-overlap-active-unchanged", "receipt",
        {"state": restored, "index": 0, "funded": True, "ingestion": 2},
        deep_resurrect(restored, 0, True, 2), "0155:68", "overlapping scan of an active entry is a no-op")
    add("w9-n22-deep-replay-idempotent", "receipt",
        {"state": restored, "index": 2, "funded": True, "ingestion": 2},
        deep_resurrect(restored, 2, True, 2), "0155:68")
    add("w9-n22-deep-unfunded-unchanged", "receipt",
        {"state": s_scan, "index": 2, "funded": False, "ingestion": 2},
        deep_resurrect(s_scan, 2, False, 2), "0155:68")

    empty = receipt(0, [])
    add("w9-n22-recover-full-empty", "receipt",
        {"state": empty, "force": False, "counter": 3, "n": 3},
        recover_full(empty, False, 3, 3), "0155:71")
    add("w9-n22-recover-nonempty-refused", "receipt",
        {"state": s_scan, "force": False, "counter": 4, "n": 4},
        recover_full(s_scan, False, 4, 4), "0155:71", "SHOULD refuse or warn; this model refuses")
    add("w9-n22-recover-nonempty-forced", "receipt",
        {"state": s_scan, "force": True, "counter": 4, "n": 4},
        recover_full(s_scan, True, 4, 4), "0155:71")
    add("w9-n22-recover-counter-mismatch", "receipt",
        {"state": empty, "force": False, "counter": 3, "n": 2},
        recover_full(empty, False, 3, 2), "0155:71")
    # Not materialized: a counter above 2^32-1 would require a huge entry list.
    # The implementation's count_ok (receive_discovery.bend:607-610) requires
    # the high word to be zero, so it refuses even when counter == n.
    big = (1 << 32) + 5
    add("w9-n22-recover-counter-above-u32", "receipt",
        {"state": empty, "force": False, "counter": big, "n": big},
        {"pin_allows_full_range": True, "impl_count_ok": big < (1 << 32)},
        "0155:71",
        "data model uint is unbounded; a single-word-only counter cannot recover past 2^32-1",
        "receive_discovery.bend:607-610 count_ok requires hi == 0")
    add("w9-n22-gap-scan-stops-after-gap-limit", "receipt",
        {"funded": [False, True, False, False, True, False, False, False], "gap_limit": 3},
        gap_scan([False, True, False, False, True, False, False, False], 3), "0155:71",
        "gap-scan finds only already-funded indices; host scan loop, not a Bend transition")

    add("w9-n22-ports-unavailable", "ports",
        {"scan": "unavailable", "internalize": "unavailable",
         "persistence": "unavailable", "clock": "unavailable"},
        "all-unavailable", "0155:52-61", "explicit evidence; no network scan in this library",
        "receive_discovery.bend:661-671")

    # --- allocate / counter
    add("w9-n22-allocate-exhausted-sentinel", "receipt",
        {"state": receipt(U64_MAX, [])},
        {"outcome": "index-exhausted", "next_untouched": U64_MAX}, "0155:65",
        "maximum counter is a sentinel and is never handed out")

    doc = {
        "oracle": "brc155_delivery_oracle.py",
        "pin": {"path": "ReferenceRepos/BRCs/wallet/0155.md",
                "sha256": "ca71bc3be138800f47c85d82eb988783c5d634def41366aefeea584542fed4fc"},
        "note": "Expected values from the pinned prose, not from receive_discovery.bend. "
                "bend_ref cites the current implementation only for comparison.",
        "rcv1_format": "magic RCV1 | u64le next_index | u16le n_entries | "
                       "per entry: u64le index | u8 active | u16le n_seen | per seen: u16le len + bytes",
        "cases": cases,
    }
    if "--write" in argv:
        path = argv[argv.index("--write") + 1]
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            json.dump(doc, f, indent=1, ensure_ascii=True)
            f.write("\n")
        print(f"wrote {path}: {len(cases)} cases")
    else:
        print(json.dumps(doc, indent=1, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
