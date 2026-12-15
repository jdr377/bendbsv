#!/usr/bin/env python3
"""Generate W3-F01..F12 fixtures (conformance/core-sweep-3/F/W3-Fnn.jsonl).

Expectations are frozen BEFORE any Bend run and computed here from the pinned
BRC texts only (0100.md R024-R027 + 0046/0065/0111/0112/0114/0153/0164),
applied to small hand-built synthetic histories. This generator never calls
Bend. The near-miss interpretations are documented per card in registers/F.json:
  * empty supplied labels/tags lists impose no filter constraint (0100 leaves
    the empty list undefined; the reference storage behaviour treats an empty
    tag/label set as unconstrained -- interop evidence, not normative);
  * synthetic reference/time labels are appended after ordinary labels
    (0153 lines 49-51 / 0114 lines 79-89 require presence+uniqueness, not order);
  * error code strings (ERR_INVALID_ARGS etc.) are the interface100 local
    mapping for the pinned rejection decisions, following retained fixtures.

Driver format (shared conformance/interface100_driver.mjs, engine_call lane):
  actions:<total>:[<txid>:<satoshis>,...]            (generic RespListActions)
  actions:<total>:[<txid>:<label|label|...>,...]     (include_labels_in_output)
  outputs:<totalOutputs>:[<outpoint>:<satoshis>:<spendable>,...]
  relinquished:true | error:<CODE> | <Decision>/<base> (engine_policy lane)
All txids below are single repeated bytes, so wire order == display order.
"""
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
NONE = {"$": "None"}


def some(v):
    return {"$": "Some", "value": v}


def tx(b):
    return f"{b:02x}" * 32


def la_args(labels, mode=None, include_labels=None, limit=None, offset=None):
    return {
        "$": "ReqListActions",
        "args": {
            "$": "ListActionsArgs",
            "labels": labels,
            "labelQueryMode": NONE if mode is None else some({"$": mode}),
            "includeLabels": NONE if include_labels is None else some(include_labels),
            "includeInputs": NONE, "includeInputSourceLockingScripts": NONE,
            "includeInputUnlockingScripts": NONE, "includeOutputs": NONE,
            "includeOutputLockingScripts": NONE,
            "limit": NONE if limit is None else some(limit),
            "offset": NONE if offset is None else some(offset),
            "seekPermission": NONE,
        },
    }


def lo_args(basket, tags="absent", mode=None, limit=None, offset=None):
    if tags == "absent":
        t = NONE
    else:
        t = some(list(tags))
    if offset is None:
        off = NONE
    else:
        kind, n = offset
        off = some({"$": "OffsetFromOldest" if kind == "oldest" else "OffsetFromNewest", "n": n})
    return {
        "$": "ReqListOutputs",
        "args": {
            "$": "ListOutputsArgs", "basket": basket, "tags": t,
            "tagQueryMode": NONE if mode is None else some({"$": mode}),
            "include": NONE, "includeEntireTransactions": NONE,
            "includeCustomInstructions": NONE, "includeTags": NONE,
            "includeLabels": NONE,
            "limit": NONE if limit is None else some(limit),
            "offset": off, "seekPermission": NONE,
        },
    }


def rel_args(basket, output):
    return {"$": "ReqRelinquishOutput",
            "args": {"$": "RelinquishOutputArgs", "basket": basket, "output": output}}


def act(txid_b, labels, sats, ms="plain", ref="absent", status="ActionCompleted"):
    r = {"txid_hex": tx(txid_b), "labels": labels, "satoshis": sats, "status": status,
         "outgoing": True, "description": "Payment history row", "version": 2, "lock_time": 0}
    if ms != "plain":
        r["created_at_ms"] = ms
    if ref != "absent":
        r["reference_hex"] = ref
    return r


def out(txid_b, vout, basket, tags, sats, spendable=True):
    return {"txid_hex": tx(txid_b), "vout": vout, "basket": basket, "tags": tags,
            "satoshis": sats, "spendable": spendable}


def tracked(txid_b, vout, sats, basket, tags):
    return {"txid_hex": tx(txid_b), "vout": vout, "satoshis": sats, "basket": basket,
            "tags": tags, "status": "Unspent"}


def ctx(**kw):
    d = dict(kw)
    d.setdefault("perm", "authorized")
    return d


def bts(s):
    return list(s.encode())


def policy(basket_grants):
    origin = bts("wallet.example")
    return {"$": "RequestPolicy", "originator": origin,
            "grants": [{"$": "WalletGrant", "revoked": False,
                        "token": {"$": "Token", "originator": origin, "expiry": 0,
                                  "scope": {"$": "BasketToken", "basket": bts(b)}}} for b in basket_grants],
            "events": [], "now": 10, "registry": [], "spent_ledger": [], "pact_set": []}


# ---- pin-semantics oracle (never Bend) -------------------------------------

def is_id_tag_pin(s):
    return len(s) >= 4 and s[0] in "iI" and s[1] in "dD" and s[2] == ":"


def tag_eq_pin(a, b):
    if is_id_tag_pin(a) and is_id_tag_pin(b):
        return a.lower() == b.lower()
    return a == b


def match_any_all(row_tags, query_tags, mode):
    if mode == "all":
        return all(any(tag_eq_pin(q, t) for t in row_tags) for q in query_tags)
    return any(any(tag_eq_pin(q, t) for t in row_tags) for q in query_tags)


def page(rows, limit, offset):
    lim = 10 if limit is None else limit
    off = 0 if offset is None else offset
    return rows[off:off + lim]


def exp_actions(rows, labels, mode=None, limit=None, offset=None):
    mode = "all" if mode == "LabelAll" else "any"
    frm = to = None
    ordinary = []
    for l in labels:
        if l.startswith("action time from "):
            frm = int(l[len("action time from "):])
        elif l.startswith("action time to "):
            to = int(l[len("action time to "):])
        else:
            ordinary.append(l)
    has_time = frm is not None or to is not None
    sel = []
    for r in rows:
        if has_time:
            ms = r.get("created_at_ms")
            if ms is None:
                continue
            if frm is not None and ms < frm:
                continue
            if to is not None and ms >= to:
                continue
        if ordinary and not match_any_all(r["labels"], ordinary, mode):
            continue
        sel.append(r)
    pg = page(sel, limit, offset)
    body = ",".join(f"{r['txid_hex']}:{r['satoshis']}" for r in pg)
    return f"actions:{len(sel)}:[{body}]"


def sel_outputs(rows, basket, tags, mode):
    mode = "all" if mode == "TagAll" else "any"
    sel = []
    for r in rows:
        if r["basket"] != basket or not r["spendable"]:
            continue
        if tags and tags != "absent" and not match_any_all(r["tags"], list(tags), mode):
            continue
        sel.append(r)
    return sel


def exp_outputs(rows, basket, tags="absent", mode=None, limit=None, offset=None):
    sel = sel_outputs(rows, basket, tags, mode)
    if offset is not None and offset[0] == "newest":
        sel = list(reversed(sel))
        pg = page(sel, limit, offset[1])
    else:
        pg = page(sel, limit, None if offset is None else offset[1])
    body = ",".join(f"{r['txid_hex']}.{r['vout']}:{r['satoshis']}:{str(r['spendable']).lower()}" for r in pg)
    return f"outputs:{len(sel)}:[{body}]"


def exp_balance(rows, target, tags="absent", mode=None):
    sel = sel_outputs(rows, target, tags, mode)
    return f"outputs:{sum(r['satoshis'] for r in sel)}:[]"


def pin_labels(row, time_filtered):
    labs = [l for l in row["labels"] if not l.startswith("reference ")]
    ref = row.get("reference_hex")
    if ref:
        labs.append(f"reference {ref}")
    if time_filtered:
        t = f"action time {row['created_at_ms']}"
        if t not in labs:
            labs.append(t)
    return labs


def exp_actions_labelled(rows, page_rows, total, time_filtered):
    body = ",".join(f"{r['txid_hex']}:{'|'.join(pin_labels(r, time_filtered))}" for r in page_rows)
    return f"actions:{total}:[{body}]"


# ---- scenario assembly ------------------------------------------------------

CARDS = {}


def card(cid):
    CARDS[cid] = []
    return CARDS[cid]


def add(cid, grp, cap, inp, expected, source, ctxv=None, extra=None):
    lst = CARDS[cid]
    n = len(lst) + 1
    row = {"id": f"w3f{int(cid[-2:]):02d}-{n:02d}", "card": cid, "scenario": f"{cid}-{n:02d}",
           "group": grp, "capability": cap, "input": inp, "expected": {"value": expected},
           "source": source}
    if ctxv is not None:
        row["ctx"] = ctxv
    if extra:
        row.update(extra)
    lst.append(row)


SRC100 = "ReferenceRepos/BRCs/wallet/0100.md"

# F01 -------------------------------------------------------------------------
C = "W3-F01"; card(C)
S1 = (f"BRC-0100-R024 (limit default 10, offset default 0); {SRC100} lines 800-871, "
      f"812-813, 828-829; BRC-0065-R001; ReferenceRepos/BRCs/wallet/0065.md lines 17-19, 61-62")
H11 = [act(b, ["pay"], 100 * (i + 1)) for i, b in enumerate(
    [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB])]
add(C, "actions", "engine_call", la_args(["pay"]), exp_actions(H11, ["pay"]), S1, ctx(action_rows=H11), {"check_response_valid": True})
add(C, "actions", "engine_call", la_args(["pay"], offset=10), exp_actions(H11, ["pay"], offset=10), S1, ctx(action_rows=H11), {"check_response_valid": True})
add(C, "actions", "engine_call", la_args(["pay"], limit=10), exp_actions(H11, ["pay"], limit=10), S1, ctx(action_rows=H11), {"check_response_valid": True})
add(C, "actions", "engine_call", la_args(["pay"], limit=11), exp_actions(H11, ["pay"], limit=11), S1, ctx(action_rows=H11), {"check_response_valid": True})
add(C, "actions", "engine_call", la_args(["pay"], limit=5, offset=5), exp_actions(H11, ["pay"], limit=5, offset=5), S1, ctx(action_rows=H11), {"check_response_valid": True})
add(C, "actions", "engine_call", la_args(["pay"], offset=11), exp_actions(H11, ["pay"], offset=11), S1, ctx(action_rows=H11), {"check_response_valid": True})
H13 = H11 + [act(0xCC, ["pay"], 1200), act(0xDD, ["pay"], 1300)]
add(C, "actions", "engine_call", la_args(["pay"]), exp_actions(H13, ["pay"]), S1, ctx(action_rows=H13), {"check_response_valid": True})
HF = [act(0x11, ["pay"], 100), act(0x22, ["other"], 200), act(0x33, ["pay"], 300),
      act(0x44, ["pay"], 400), act(0x55, ["other"], 500), act(0x66, ["pay"], 600),
      act(0x77, ["pay"], 700), act(0x88, ["pay"], 800), act(0x99, ["pay"], 900),
      act(0xAA, ["pay"], 1000), act(0xBB, ["pay"], 1100), act(0xCC, ["pay"], 1200),
      act(0xDD, ["pay"], 1300)]
add(C, "actions", "engine_call", la_args(["pay"]), exp_actions(HF, ["pay"]), S1, ctx(action_rows=HF), {"check_response_valid": True})
add(C, "actions", "engine_call", la_args([], limit=1), exp_actions(H11, [], limit=1), S1, ctx(action_rows=H11), {"check_response_valid": True})
add(C, "actions", "engine_call", la_args(["pay"], limit=1, offset=10), exp_actions(H11, ["pay"], limit=1, offset=10), S1, ctx(action_rows=H11), {"check_response_valid": True})
add(C, "actions", "engine_call", la_args(["pay"], limit=10000), exp_actions(H11, ["pay"], limit=10000), S1, ctx(action_rows=H11), {"check_response_valid": True})
HV = [act(b, ["pay", "vip"], 100 * (i + 1)) for i, b in enumerate(
    [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB])]
add(C, "actions", "engine_call", la_args(["pay", "vip"], mode="LabelAll"), exp_actions(HV, ["pay", "vip"], mode="LabelAll"), S1, ctx(action_rows=HV), {"check_response_valid": True})

# F02 -------------------------------------------------------------------------
C = "W3-F02"; card(C)
S2 = (f"BRC-0100-R026 (limit default 10; ordinary listing spendable); {SRC100} lines 919-963, "
      f"920, 930, 945, 957; BRC-0046-R001; ReferenceRepos/BRCs/wallet/0046.md lines 15-17, 80-81")
O11 = [out(b, i, "savings", ["t1"], 100 * (i + 1)) for i, b in enumerate(
    [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB])]
add(C, "outputs", "engine_call", lo_args("savings"), exp_outputs(O11, "savings"), S2, ctx(output_rows=O11), {"check_response_valid": True})
add(C, "outputs", "engine_call", lo_args("savings", offset=("oldest", 10)), exp_outputs(O11, "savings", offset=("oldest", 10)), S2, ctx(output_rows=O11), {"check_response_valid": True})
add(C, "outputs", "engine_call", lo_args("savings", limit=10), exp_outputs(O11, "savings", limit=10), S2, ctx(output_rows=O11), {"check_response_valid": True})
add(C, "outputs", "engine_call", lo_args("savings", limit=3), exp_outputs(O11, "savings", limit=3), S2, ctx(output_rows=O11), {"check_response_valid": True})
add(C, "outputs", "engine_call", lo_args("savings", limit=3, offset=("oldest", 3)), exp_outputs(O11, "savings", limit=3, offset=("oldest", 3)), S2, ctx(output_rows=O11), {"check_response_valid": True})
add(C, "outputs", "engine_call", lo_args("savings", limit=3, offset=("oldest", 9)), exp_outputs(O11, "savings", limit=3, offset=("oldest", 9)), S2, ctx(output_rows=O11), {"check_response_valid": True})
add(C, "outputs", "engine_call", lo_args("savings", limit=3, offset=("oldest", 11)), exp_outputs(O11, "savings", limit=3, offset=("oldest", 11)), S2, ctx(output_rows=O11), {"check_response_valid": True})
OM = [out(0x11, 0, "savings", ["t1"], 100), out(0x22, 1, "savings", ["t1"], 200, spendable=False),
      out(0x33, 2, "savings", ["t1"], 300), out(0x44, 3, "savings", ["t1"], 400, spendable=False),
      out(0x55, 4, "savings", ["t1"], 500)]
add(C, "outputs", "engine_call", lo_args("savings"), exp_outputs(OM, "savings"), S2, ctx(output_rows=OM), {"check_response_valid": True})
OB = O11 + [out(0xCC, 0, "vault1", ["t1"], 50), out(0xDD, 1, "vault1", ["t1"], 60)]
add(C, "outputs", "engine_call", lo_args("savings"), exp_outputs(OB, "savings"), S2, ctx(output_rows=OB), {"check_response_valid": True})
add(C, "outputs", "engine_call", lo_args("savings", limit=1, offset=("oldest", 10)), exp_outputs(O11, "savings", limit=1, offset=("oldest", 10)), S2, ctx(output_rows=O11), {"check_response_valid": True})
add(C, "outputs", "engine_call", lo_args("savings", offset=("oldest", 0)), exp_outputs(O11, "savings", offset=("oldest", 0)), S2, ctx(output_rows=O11), {"check_response_valid": True})
O10 = O11[:10]
add(C, "outputs", "engine_call", lo_args("savings"), exp_outputs(O10, "savings"), S2, ctx(output_rows=O10), {"check_response_valid": True})

# F03 -------------------------------------------------------------------------
C = "W3-F03"; card(C)
S3 = (f"BRC-0100-R026 (offset >=0 oldest-first; negative newest-first, -1 = newest); {SRC100} lines "
      f"919-963, 931, 946; BRC-0046-R001; ReferenceRepos/BRCs/wallet/0046.md lines 15-17, 81")
O8 = [out(b, i, "savings", ["t1"], 100 + 7 * i) for i, b in enumerate(
    [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88])]
for args, off in [(dict(limit=3, offset=("oldest", 0)), ("oldest", 0)),
                  (dict(limit=3, offset=("oldest", 2)), ("oldest", 2)),
                  (dict(limit=3, offset=("oldest", 7)), ("oldest", 7)),
                  (dict(limit=3, offset=("oldest", 8)), ("oldest", 8)),
                  (dict(limit=3, offset=("newest", 0)), ("newest", 0)),
                  (dict(limit=3, offset=("newest", 1)), ("newest", 1)),
                  (dict(limit=2, offset=("newest", 3)), ("newest", 3)),
                  (dict(limit=3, offset=("newest", 7)), ("newest", 7)),
                  (dict(limit=3, offset=("newest", 8)), ("newest", 8)),
                  (dict(offset=("newest", 0)), ("newest", 0)),
                  (dict(offset=("oldest", 0)), ("oldest", 0)),
                  (dict(limit=100, offset=("newest", 2)), ("newest", 2))]:
    add(C, "outputs", "engine_call", lo_args("savings", **args),
        exp_outputs(O8, "savings", limit=args.get("limit"), offset=off), S3, ctx(output_rows=O8), {"check_response_valid": True})

# F04 -------------------------------------------------------------------------
C = "W3-F04"; card(C)
S4 = (f"BRC-0100-R024 (labelQueryMode any|all default any; totalActions over filtered set); {SRC100} "
      f"lines 800-871, 804-805, 820-821, 834; BRC-0065-R001; ReferenceRepos/BRCs/wallet/0065.md lines 17-19, 54")
A6 = [act(0x11, ["pay", "vip"], 100), act(0x22, ["pay"], 200), act(0x33, ["vip"], 300),
      act(0x44, ["pay", "vip", "shop"], 400), act(0x55, ["shop"], 500), act(0x66, [], 600)]
for labs, mode, lim, off in [(["pay", "vip"], "LabelAny", 10, 0), (["pay", "vip"], "LabelAll", 10, 0),
                             (["pay", "vip"], None, 10, 0), (["pay", "vip"], "LabelAny", 2, 0),
                             (["pay", "vip"], "LabelAny", 2, 2), (["pay", "vip"], "LabelAny", 2, 4),
                             (["pay", "vip"], "LabelAll", 1, 1), (["pay", "vip"], "LabelAll", 1, 0),
                             (["shop"], "LabelAny", 10, 0), (["missing"], "LabelAny", 10, 0),
                             (["pay", "vip", "shop"], "LabelAll", 10, 0),
                             (["pay", "vip", "shop"], "LabelAny", 10, 0)]:
    add(C, "actions", "engine_call", la_args(labs, mode=mode, limit=lim, offset=off),
        exp_actions(A6, labs, mode=mode, limit=lim, offset=off), S4, ctx(action_rows=A6), {"check_response_valid": True})

# F05 -------------------------------------------------------------------------
C = "W3-F05"; card(C)
S5 = (f"BRC-0100-R026 (tags filter; tagQueryMode any default|all); {SRC100} lines 919-963, 924-925, 939-940; "
      f"BRC-0046-R001; ReferenceRepos/BRCs/wallet/0046.md lines 15-17, 74-75")
O5 = [out(0x11, 0, "savings", ["open", "urgent"], 100), out(0x22, 1, "savings", ["open"], 200),
      out(0x33, 2, "savings", ["closed", "urgent"], 300), out(0x44, 3, "savings", [], 400),
      out(0x55, 0, "vault1", ["open", "urgent"], 500)]
for basket, tags, mode, lim, off in [
        ("savings", "absent", None, 10, None), ("savings", [], None, 10, None),
        ("savings", ["open"], None, 10, None), ("savings", ["open"], "TagAll", 10, None),
        ("savings", ["open", "urgent"], "TagAny", 10, None),
        ("savings", ["open", "urgent"], "TagAll", 10, None),
        ("savings", ["missing"], "TagAny", 10, None),
        ("savings", ["open", "missing"], "TagAll", 10, None),
        ("savings", ["urgent"], "TagAll", 1, None),
        ("vault1", ["open", "urgent"], "TagAll", 10, None),
        ("savings", ["closed"], "TagAny", 10, None),
        ("savings", "absent", None, 2, ("oldest", 2))]:
    add(C, "outputs", "engine_call", lo_args(basket, tags=tags, mode=mode, limit=lim, offset=off),
        exp_outputs(O5, basket, tags=tags, mode=mode, limit=lim, offset=off), S5,
        ctx(output_rows=O5), {"check_response_valid": True})

# F06 -------------------------------------------------------------------------
C = "W3-F06"; card(C)
S6 = (f"BRC-0164-R001/R003 (id:<key> reader equality case-insensitive; ordinary tags normal equality); "
      f"ReferenceRepos/BRCs/wallet/0164.md lines 17-29, 27; BRC-0100-R026; {SRC100} lines 919-963, 924-925")
O6 = [out(0x11, 0, "savings", ["id:AbC123", "Open"], 500), out(0x22, 1, "savings", ["id:other", "open"], 700),
      out(0x33, 2, "savings", ["id:abc123", "Open"], 999), out(0x44, 3, "savings", ["ID:UPPER9", "Closed"], 300),
      out(0x55, 4, "savings", ["id:A"], 111), out(0x66, 5, "savings", ["id:AB"], 222),
      out(0x77, 6, "savings", ["xid:AbC"], 333)]
for q in ["id:abc123", "ID:ABC123", "Id:AbC123", "open", "Open", "OPEN", "id:OTHER", "id:ab",
          "id:a", "ID:A", "xid:abc", "id:missing", "id:ABC12"]:
    add(C, "outputs", "engine_call", lo_args("savings", tags=[q], mode="TagAll", limit=10),
        exp_outputs(O6, "savings", tags=[q], mode="TagAll", limit=10), S6,
        ctx(output_rows=O6), {"check_response_valid": True})

# F07 -------------------------------------------------------------------------
C = "W3-F07"; card(C)
S7 = (f"BRC-0114-R004/R005/R008 (partition; from inclusive, to exclusive; no-timestamp excluded under "
      f"time filter); ReferenceRepos/BRCs/wallet/0114.md lines 53-71, 91-95; BRC-0114-R002/R003/R009 "
      f"lines 97-106, 44-51; BRC-0100-R024; {SRC100} lines 800-871")
A7 = [act(0x11, ["pay"], 100, ms=1000), act(0x22, ["pay"], 200, ms=2000),
      act(0x33, ["pay"], 300, ms=3000), act(0x44, ["pay"], 400, ms=4000),
      act(0x55, ["pay"], 500, ms=None), act(0x66, ["vip"], 600, ms=2500),
      act(0x77, ["action time foo"], 700, ms=1000), act(0x88, ["action time 2000"], 800, ms=9999)]
F = "action time from "; T = "action time to "
for labs, exp in [([F + "1000", T + "3000"], None), ([F + "1001", T + "3000"], None),
                  ([F + "1000", T + "1001"], None), ([T + "2000"], None),
                  ([F + "3000"], None), ([F + "4000", T + "4001"], None),
                  ([F + "4001"], None), ([F + "2000", T + "2000"], "error:ERR_QUERY_FAILED"),
                  ([F + "1000", F + "1500"], "error:ERR_QUERY_FAILED"),
                  ([F + "abc"], "error:ERR_QUERY_FAILED"),
                  (["action time foo"], None), (["action time 2000"], None),
                  ([F + "0", T + "1000"], None), ([F + "2500", T + "2501"], None)]:
    e = exp if exp else exp_actions(A7, labs)
    add(C, "actions", "engine_call", la_args(labs, limit=10), e, S7, ctx(action_rows=A7), {"check_response_valid": True})

# F08 -------------------------------------------------------------------------
C = "W3-F08"; card(C)
S8 = (f"BRC-0114-R004/R005/R006 (timestamp first, then ordinary BRC-100 labels; total/limit/offset over "
      f"fully filtered set); ReferenceRepos/BRCs/wallet/0114.md lines 53-71; BRC-0100-R024; {SRC100} lines 800-871")
A8 = [act(0x11, ["pay"], 100, ms=1000), act(0x22, ["pay", "vip"], 200, ms=2000),
      act(0x33, ["pay"], 300, ms=3000), act(0x44, ["vip"], 400, ms=2000),
      act(0x55, ["pay", "vip"], 500, ms=None), act(0x66, ["pay"], 600, ms=2500),
      act(0x77, ["pay", "vip", "shop"], 700, ms=1500), act(0x88, ["action time foo", "pay"], 800, ms=2000)]
W = [F + "1500", T + "3000"]
for labs, mode, lim, off, exp in [
        (W + ["pay"], "LabelAny", 10, 0, None), (W + ["pay"], "LabelAll", 10, 0, None),
        (W + ["pay", "vip"], "LabelAll", 10, 0, None), (W + ["pay", "vip"], "LabelAny", 10, 0, None),
        (W + ["pay"], "LabelAny", 1, 1, None), (W + ["pay", "vip"], "LabelAll", 1, 0, None),
        (W, None, 2, 2, None), ([F + "3000", T + "4000", "pay"], "LabelAny", 10, 0, None),
        ([T + "2000", "vip"], "LabelAny", 10, 0, None), ([F + "2000", "pay"], "LabelAll", 10, 0, None),
        ([F + "1000", T + "4000", "action time foo"], "LabelAny", 10, 0, None),
        ([F + "1000", T + "3000", T + "3500", "pay"], "LabelAny", 10, 0, "error:ERR_QUERY_FAILED")]:
    e = exp if exp else exp_actions(A8, labs, mode=mode, limit=lim, offset=off)
    add(C, "actions", "engine_call", la_args(labs, mode=mode, limit=lim, offset=off), e, S8,
        ctx(action_rows=A8), {"check_response_valid": True})

# F09 -------------------------------------------------------------------------
C = "W3-F09"; card(C)
S9 = (f"BRC-0153-R001/R002/R003/R005 (reference <hex> synthetic, exactly one when includeLabels true, "
      f"forged reference entries replaced, only then); ReferenceRepos/BRCs/wallet/0153.md lines 21-53; "
      f"BRC-0114-R007; ReferenceRepos/BRCs/wallet/0114.md lines 77-89; BRC-0100-R024; {SRC100} lines 800-871")
A9 = [act(0x11, ["pay", "reference fffffff0"], 100, ms=1000, ref="cafe01"),
      act(0x22, ["vip", "pay"], 200, ms=2000, ref="0011aa"),
      act(0x33, ["reference aaaa", "shop", "reference bbbb"], 300, ms=3000, ref="dead"),
      act(0x44, ["pay"], 400, ms=None, ref="00")]


def labelled_expected(rows, labs, include, time_filtered=False, lim=10, off=0):
    sel = []
    for r in rows:
        if labs and not match_any_all(r["labels"], labs, "any"):
            continue
        if time_filtered:
            ms = r.get("created_at_ms")
            if ms is None or ms < 0:
                continue
        sel.append(r)
    pg = page(sel, lim, off)
    if not include:
        body = ",".join(f"{r['txid_hex']}:none" for r in pg)
        return f"actions:{len(sel)}:[{body}]"
    return exp_actions_labelled(rows, pg, len(sel), time_filtered)


add(C, "actions", "engine_call", la_args([], include_labels=True),
    labelled_expected(A9, [], True), S9, ctx(action_rows=A9),
    {"check_response_valid": True, "include_labels_in_output": True})
add(C, "actions", "engine_call", la_args(["pay"], include_labels=True),
    labelled_expected(A9, ["pay"], True), S9, ctx(action_rows=A9),
    {"check_response_valid": True, "include_labels_in_output": True})
add(C, "actions", "engine_call", la_args(["shop"], include_labels=True),
    labelled_expected(A9, ["shop"], True), S9, ctx(action_rows=A9),
    {"check_response_valid": True, "include_labels_in_output": True})
add(C, "actions", "engine_call", la_args(["pay"], include_labels=False),
    labelled_expected(A9, ["pay"], False), S9, ctx(action_rows=A9),
    {"check_response_valid": True, "include_labels_in_output": True})
add(C, "actions", "engine_call", la_args(["pay"], include_labels=None),
    labelled_expected(A9, ["pay"], False), S9, ctx(action_rows=A9),
    {"check_response_valid": True, "include_labels_in_output": True})
add(C, "actions", "engine_call", la_args(["vip"], include_labels=True),
    labelled_expected(A9, ["vip"], True), S9, ctx(action_rows=A9),
    {"check_response_valid": True, "include_labels_in_output": True})
add(C, "actions", "engine_call", la_args([F + "0", "pay"], include_labels=True),
    labelled_expected([r for r in A9 if r.get("created_at_ms") is not None], ["pay"], True, time_filtered=True),
    S9, ctx(action_rows=A9), {"check_response_valid": True, "include_labels_in_output": True})
add(C, "actions", "engine_call", la_args([F + "0", "pay"], include_labels=False),
    labelled_expected([r for r in A9 if r.get("created_at_ms") is not None], ["pay"], False, time_filtered=True),
    S9, ctx(action_rows=A9), {"check_response_valid": True, "include_labels_in_output": True})
add(C, "actions", "engine_call", la_args(["missing"], include_labels=True),
    labelled_expected(A9, ["missing"], True), S9, ctx(action_rows=A9),
    {"check_response_valid": True, "include_labels_in_output": True})
add(C, "actions", "engine_call", la_args(["pay"], include_labels=True, limit=1, offset=1),
    labelled_expected(A9, ["pay"], True, lim=1, off=1), S9, ctx(action_rows=A9),
    {"check_response_valid": True, "include_labels_in_output": True})

# Wave-4 missing-reference boundary (EMBER-SWEEP-4 section 3): labels requested
# but any projected row lacks a supplied stable reference -> whole-result
# missing-dependency signal; no dropped/partial rows, no fabricated reference.
# Labels disabled keeps the legacy/no-reference domain unchanged.
S9B = S9 + "; wave-4 boundary: includeLabels true without a supplied stable reference signals ERR_MISSING_REFERENCE for the whole result (no fabricated reference, no partial rows)"
MISS = "error:ERR_MISSING_REFERENCE"
LEG = [act(0x55, ["pay"], 500)]
add(C, "actions", "engine_call", la_args([], include_labels=True), MISS, S9B,
    ctx(action_rows=LEG), {"check_response_valid": True, "include_labels_in_output": True})
add(C, "actions", "engine_call", la_args([], include_labels=True), MISS, S9B,
    ctx(action_rows=[act(0x66, ["pay", "reference aaaa"], 600, ms=1000, ref=None)]),
    {"check_response_valid": True, "include_labels_in_output": True})
add(C, "actions", "engine_call", la_args([], include_labels=True), MISS, S9B,
    ctx(action_rows=[act(0x77, ["pay"], 700, ms=1000, ref="")]),
    {"check_response_valid": True, "include_labels_in_output": True})
add(C, "actions", "engine_call", la_args([], include_labels=True), MISS, S9B,
    ctx(action_rows=[act(0x11, ["pay"], 100, ms=1000, ref="cafe01"), act(0x55, ["pay"], 500)]),
    {"check_response_valid": True, "include_labels_in_output": True})
add(C, "actions", "engine_call", la_args([], include_labels=False),
    labelled_expected(LEG, [], False), S9B, ctx(action_rows=LEG),
    {"check_response_valid": True, "include_labels_in_output": True})
add(C, "actions", "engine_call", la_args([], include_labels=False),
    labelled_expected([act(0x66, ["pay"], 600, ms=1000, ref=None)], [], False), S9B,
    ctx(action_rows=[act(0x66, ["pay"], 600, ms=1000, ref=None)]),
    {"check_response_valid": True, "include_labels_in_output": True})
IDENT = [act(0x77, ["pay"], 700, ms=1000, ref="aa01"), act(0x88, ["pay"], 700, ms=1000, ref="bb02")]
add(C, "actions", "engine_call", la_args([], include_labels=True),
    labelled_expected(IDENT, [], True), S9, ctx(action_rows=IDENT),
    {"check_response_valid": True, "include_labels_in_output": True})
add(C, "actions", "engine_call", la_args(["pay"], include_labels=True),
    labelled_expected([act(0x11, ["pay", "reference fffffff0"], 100, ms=1000, ref="cafe01", status="ActionUnproven")], ["pay"], True),
    S9, ctx(action_rows=[act(0x11, ["pay", "reference fffffff0"], 100, ms=1000, ref="cafe01", status="ActionUnproven")]),
    {"check_response_valid": True, "include_labels_in_output": True})
add(C, "actions", "engine_call", la_args([], include_labels=True),
    labelled_expected([act(0x11, ["pay", "reference fffffff0"], 100, ms=1000, ref="cafe01")], [], True),
    S9, ctx(action_rows=[act(0x11, ["pay", "reference fffffff0"], 100, ms=1000, ref="cafe01")]),
    {"check_response_valid": True, "include_labels_in_output": True})
REF_E06 = "7733652d6530362d656e672d6c656e6774682d6f6e6c792d6465666572"
add(C, "actions", "engine_call", la_args([], include_labels=True),
    labelled_expected([act(0x99, ["pay"], 900, ms=4000, ref=REF_E06)], [], True),
    S9 + "; supplied bytes are the E06 eng-length-only-defer draft reference (w3e-e06-eng-length-only-defer), whose base64 signable form signAction accepts (E08/E09 traces)",
    ctx(action_rows=[act(0x99, ["pay"], 900, ms=4000, ref=REF_E06)]),
    {"check_response_valid": True, "include_labels_in_output": True})

# F10 -------------------------------------------------------------------------
C = "W3-F10"; card(C)
S10 = (f"BRC-0112-R001/R002/R003/R004/R006/R008/R014 (balance prefix re-purposes totalOutputs, no outputs, "
       f"underlying permission, limit/offset ignored, balance p module never allowed); "
       f"ReferenceRepos/BRCs/wallet/0112.md lines 15-39, 73-77; BRC-0100-R026; {SRC100} lines 919-963, 920, 957")
O10 = [out(0x11, 0, "savings", ["id:AbC123", "open"], 500), out(0x22, 1, "savings", ["id:other", "closed"], 700),
       out(0x33, 2, "savings", ["id:abc123", "open"], 999, spendable=False),
       out(0x44, 0, "vault1", ["open"], 300), out(0x55, 3, "savings", [], 1)]
add(C, "outputs", "engine_call", lo_args("balance savings"), exp_balance(O10, "savings"), S10, ctx(output_rows=O10), {"check_response_valid": True})
add(C, "outputs", "engine_call", lo_args("balance savings", tags=["open"]), exp_balance(O10, "savings", tags=["open"]), S10, ctx(output_rows=O10), {"check_response_valid": True})
add(C, "outputs", "engine_call", lo_args("balance savings", tags=["id:abc123"]), exp_balance(O10, "savings", tags=["id:abc123"]), S10, ctx(output_rows=O10), {"check_response_valid": True})
add(C, "outputs", "engine_call", lo_args("balance savings", limit=1, offset=("oldest", 5)), exp_balance(O10, "savings"), S10, ctx(output_rows=O10), {"check_response_valid": True})
add(C, "outputs", "engine_call", lo_args("balance vault1"), exp_balance(O10, "vault1"), S10, ctx(output_rows=O10), {"check_response_valid": True})
add(C, "outputs", "engine_call", lo_args("balance nosuchbasket"), "outputs:0:[]", S10, ctx(output_rows=O10), {"check_response_valid": True})
add(C, "outputs", "engine_call", lo_args("savings"), exp_outputs(O10, "savings"), S10, ctx(output_rows=O10), {"check_response_valid": True})
for bad in ["balance p mod savings", "balance P mod savings", "balance ", "balance  savings"]:
    add(C, "outputs", "engine_call", lo_args(bad), "error:ERR_INVALID_ARGS", S10, ctx(output_rows=O10))
add(C, "outputs", "engine_policy", lo_args("balance savings"), "PermitAuthorized/" + exp_balance(O10, "savings"),
    S10, ctx(output_rows=O10), {"policy": policy(["savings"])})
add(C, "outputs", "engine_policy", lo_args("balance savings"), "PermitPromptRequired/error:ERR_PERMISSION_REQUIRED",
    S10, ctx(output_rows=O10), {"policy": policy(["vault1"])})

# F11 -------------------------------------------------------------------------
C = "W3-F11"; card(C)
S11 = (f"BRC-0100-R027 (relinquished:true; untrack from basket without spending); {SRC100} lines 965-980; "
       f"BRC-0046-R001; ReferenceRepos/BRCs/wallet/0046.md lines 119-134")
T1 = tracked(0x11, 0, 500, "savings", ["t1"])
T2 = tracked(0x22, 1, 700, "savings", ["t2"])
T3 = tracked(0x33, 0, 300, "vault1", ["t3"])
T1N = tracked(0x11, 0, 500, None, ["t1"])
add(C, "outputs", "engine_call", rel_args("savings", tx(0x11) + ".0"), "relinquished:true", S11,
    ctx(tracked_outputs=[T1]), {"check_response_valid": True, "check_relinquish_cleared": True})
add(C, "outputs", "engine_call", rel_args("savings", tx(0x11) + ".0"), "error:ERR_OUTPUT_NOT_FOUND", S11,
    ctx(tracked_outputs=[T1N]))
add(C, "outputs", "engine_call", rel_args("savings", tx(0x11) + ".1"), "error:ERR_OUTPUT_NOT_FOUND", S11,
    ctx(tracked_outputs=[T1]))
add(C, "outputs", "engine_call", rel_args("savings", tx(0x33) + ".0"), "error:ERR_OUTPUT_NOT_FOUND", S11,
    ctx(tracked_outputs=[T3]))
add(C, "outputs", "engine_call", rel_args("savings", tx(0x22) + ".1"), "relinquished:true", S11,
    ctx(tracked_outputs=[T1, T2, T3]), {"check_response_valid": True})
add(C, "outputs", "engine_call", rel_args("vault1", tx(0x33) + ".0"), "relinquished:true", S11,
    ctx(tracked_outputs=[T1, T2, T3]), {"check_response_valid": True})
add(C, "outputs", "engine_call", rel_args("savings", tx(0x11) + ".0"), "error:ERR_OUTPUT_NOT_FOUND", S11,
    ctx(tracked_outputs=[T1N, T2]))
add(C, "outputs", "engine_call", rel_args("vault1", tx(0x11) + ".0"), "error:ERR_OUTPUT_NOT_FOUND", S11,
    ctx(tracked_outputs=[T1]))
add(C, "outputs", "engine_call", rel_args("savings", tx(0x22) + ".1"), "relinquished:true", S11,
    ctx(tracked_outputs=[T2]), {"check_response_valid": True, "check_relinquish_cleared": True})
add(C, "outputs", "engine_policy", rel_args("savings", tx(0x11) + ".0"), "PermitAuthorized/relinquished:true",
    S11, ctx(tracked_outputs=[T1]), {"policy": policy(["savings"])})

# F12 -------------------------------------------------------------------------
C = "W3-F12"; card(C)
S12 = (f"BRC-0100-R027 (basket+output identify the tracked association); {SRC100} lines 965-980; "
       f"BRC-0046-R001; ReferenceRepos/BRCs/wallet/0046.md lines 119-134 (permission before basket ops)")
add(C, "outputs", "engine_policy", rel_args("vault1", tx(0x11) + ".0"), "PermitAuthorized/error:ERR_OUTPUT_NOT_FOUND",
    S12, ctx(tracked_outputs=[T1]), {"policy": policy(["vault1"])})
add(C, "outputs", "engine_policy", rel_args("savings", tx(0x11) + ".1"), "PermitAuthorized/error:ERR_OUTPUT_NOT_FOUND",
    S12, ctx(tracked_outputs=[T1]), {"policy": policy(["savings"])})
add(C, "outputs", "engine_policy", rel_args("savings", tx(0x99) + ".0"), "PermitAuthorized/error:ERR_OUTPUT_NOT_FOUND",
    S12, ctx(tracked_outputs=[T1]), {"policy": policy(["savings"])})
add(C, "outputs", "engine_call", rel_args("savings", tx(0x11) + ".0"), "error:ERR_PERMISSION_DENIED",
    S12, ctx(tracked_outputs=[T1], perm="denied"))
add(C, "outputs", "engine_policy", rel_args("savings", tx(0x11) + ".0"), "PermitPromptRequired/error:ERR_PERMISSION_REQUIRED",
    S12, ctx(tracked_outputs=[T1]), {"policy": policy(["vault1"])})
add(C, "outputs", "engine_policy", rel_args("vault1", tx(0x99) + ".3"), "PermitAuthorized/error:ERR_OUTPUT_NOT_FOUND",
    S12, ctx(tracked_outputs=[T1]), {"policy": policy(["vault1"])})
add(C, "outputs", "engine_policy", rel_args("savings", tx(0x33) + ".0"), "PermitAuthorized/error:ERR_OUTPUT_NOT_FOUND",
    S12, ctx(tracked_outputs=[T3]), {"policy": policy(["savings"])})
add(C, "outputs", "engine_policy", rel_args("savings", tx(0x11) + ".0"), "PermitAuthorized/error:ERR_OUTPUT_NOT_FOUND",
    S12, ctx(tracked_outputs=[T1N]), {"policy": policy(["savings"])})
add(C, "outputs", "engine_call", rel_args("savings", tx(0x99) + ".9"), "error:ERR_PERMISSION_DENIED",
    S12, ctx(tracked_outputs=[T1], perm="denied"))
add(C, "outputs", "engine_policy", rel_args("savings", tx(0x11) + ".0"), "PermitAuthorized/relinquished:true",
    S12, ctx(tracked_outputs=[T1]), {"policy": policy(["savings"])})

# ---- write + self-check ------------------------------------------------------
for cid, rows in CARDS.items():
    canon = []
    for r in rows:
        case = {k: v for k, v in r.items() if k not in ("id", "card", "scenario", "source", "expected")}
        canon.append(json.dumps(case, sort_keys=True, ensure_ascii=False))
    assert len(set(canon)) == len(canon), f"{cid}: duplicate whole-case inputs"
    cap = 24 if cid == "W3-F09" else 16
    assert len(rows) <= cap, f"{cid}: over {cap} scenarios"
    path = os.path.join(HERE, f"W3-F{cid[-2:]}.jsonl")
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False, separators=(",", ":")) + "\n")
    print(f"{cid}: {len(rows)} scenarios -> {path}")
print("GENERATED_OK")
