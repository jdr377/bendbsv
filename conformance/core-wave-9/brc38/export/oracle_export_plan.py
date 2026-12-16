#!/usr/bin/env python3
"""Independent host-side oracle and import-plan model for BRC-38 SS6, SS8,
SS9 and SS10 (Sweep 9 package N17-N20).

This is NOT the Bend production codec (pkgs/protocols/brc38_document.bend).
It is a pure-Python model over plain dicts used to

  * freeze expected values for cases.jsonl,
  * show that the two historical Wave-8 defects (S16 NOTES.md: pk Nil-case
    shadowing, replace_member value corruption) and one SS8 sort defect found
    during this review are distinguished by the regression cases,
  * model export -> validate -> plan -> disposable atomic apply -> export
    with no database, network or filesystem writes.

Pinned text: ReferenceRepos/BRCs/outpoints/0038.md
sha256 57371dab5f7a770644af591aad489a8b50723988a099fc65efe045c7ef782ce6
(verified against planning/brc-coverage.json).

Usage:
  python -B oracle_export_plan.py --run cases.jsonl
  python -B oracle_export_plan.py --self-test
  python -B oracle_export_plan.py --freeze cases.jsonl
  python -B oracle_export_plan.py --emit-driver cases.jsonl out.jsonl
"""
import copy
import json
import re
import sys
from datetime import datetime

BRC38_SHA256 = "57371dab5f7a770644af591aad489a8b50723988a099fc65efe045c7ef782ce6"

# SS4 order (pin 87-101); the same names the Bend codec uses.
TABLE_NAMES = [
    "provenTxs", "provenTxReqs", "outputBaskets", "transactions",
    "commissions", "outputs", "outputTags", "outputTagMaps", "txLabels",
    "txLabelMaps", "certificates", "certificateFields", "syncStates",
]

# SS8 sort tuples (pin 517-534).
PK_SPECS = {
    "provenTxs": ("provenTxId",),
    "provenTxReqs": ("provenTxReqId",),
    "outputBaskets": ("basketId",),
    "transactions": ("transactionId",),
    "commissions": ("commissionId",),
    "outputs": ("outputId",),
    "outputTags": ("outputTagId",),
    "outputTagMaps": ("outputId", "outputTagId"),
    "txLabels": ("txLabelId",),
    "txLabelMaps": ("transactionId", "txLabelId"),
    "certificates": ("certificateId",),
    "certificateFields": ("certificateId", "fieldName"),
    "syncStates": ("syncStateId",),
}

# SS6.2 user-owned tables (pin 177-190).
USER_TABLES = [
    "outputBaskets", "transactions", "commissions", "outputs", "outputTags",
    "txLabels", "certificates", "certificateFields", "syncStates",
]

# SS6.3 map table -> (foreign field, referenced exported table) (pin 191-202).
MAP_TABLES = {
    "txLabelMaps": ("txLabelId", "txLabels"),
    "outputTagMaps": ("outputTagId", "outputTags"),
}

SETTINGS_KEYS = [
    "created_at", "updated_at", "storageIdentityKey", "storageName",
    "chain", "dbtype", "maxOutputScript",
]

# Tables carrying userId: current Bend list (brc38_document.bend:722-723)
# plus certificateFields (SS7.13 shows userId and SS6.2 selects by it).
UID_TABLES = [
    "transactions", "outputs", "commissions", "outputBaskets", "outputTags",
    "txLabels", "certificates", "syncStates", "provenTxs", "provenTxReqs",
    "certificateFields",
]
# SS9 names transaction.userId and output.userId as MUST: presence required.
UID_REQUIRED = ["transactions", "outputs"]

# SS9 minimum FK edges (pin 539-549).  Other references (basketId, spentBy,
# provenTxId, revocationOutpoint) are optional-unresolved by pin exception.
FK_EDGES = [
    ("outputs", "transactionId", "transactions"),
    ("commissions", "transactionId", "transactions"),
    ("txLabelMaps", "transactionId", "transactions"),
    ("txLabelMaps", "txLabelId", "txLabels"),
    ("outputTagMaps", "outputId", "outputs"),
    ("outputTagMaps", "outputTagId", "outputTags"),
    ("certificateFields", "certificateId", "certificates"),
]

# SS10 dependency order for a preserve-ID insert plan (parents first).
IMPORT_ORDER = [
    "provenTxs", "outputBaskets", "transactions", "provenTxReqs",
    "commissions", "outputs", "outputTags", "txLabels", "certificates",
    "outputTagMaps", "txLabelMaps", "certificateFields", "syncStates",
]

TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")
TS_KEYS = ("created_at", "updated_at", "exportedAt", "when")
SECRET_MARKERS = ("privateKey", "rootKey", "mnemonic", "seed", "password")

# Required portable fields beyond the primary key (SS7 forms; the Bend typed
# layer N16 calls these PReq).
REQ_FIELDS = {
    "provenTxs": ["provenTxId"],
    "provenTxReqs": ["provenTxReqId", "history", "notify"],
    "outputBaskets": ["basketId"],
    "transactions": ["transactionId"],
    "commissions": ["commissionId", "transactionId"],
    "outputs": ["outputId", "transactionId"],
    "outputTags": ["outputTagId"],
    "outputTagMaps": ["outputTagId", "outputId"],
    "txLabels": ["txLabelId"],
    "txLabelMaps": ["txLabelId", "transactionId"],
    "certificates": ["certificateId"],
    "certificateFields": ["certificateId", "fieldName"],
    "syncStates": ["syncStateId", "syncMap"],
}


class Reject(Exception):
    """Typed rejection: .tag is a Br38Error constructor name."""

    def __init__(self, tag):
        super().__init__(tag)
        self.tag = tag


class ApplyError(Exception):
    pass


def is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


# ---------------------------------------------------------------- JCS render

def canon(v):
    """RFC 8785 subset for the BRC-38 domain: objects sorted by UTF-16 code
    units, integers only, strings escaped as ECMAScript JSON.stringify."""
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, list):
        return "[" + ",".join(canon(x) for x in v) + "]"
    if isinstance(v, dict):
        keys = sorted(v, key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(canon(k) + ":" + canon(v[k]) for k in keys) + "}"
    raise TypeError(f"not a JSON value: {v!r}")


def doc_bytes(doc):
    return json.dumps(doc, ensure_ascii=False).encode("utf-8")


# ---------------------------------------------------------------- primitives

def ts_ok(v):
    if not isinstance(v, str) or not TS_RE.match(v):
        return False
    try:
        datetime.strptime(v, "%Y-%m-%dT%H:%M:%S.%fZ")
    except ValueError:
        return False
    return True


def walk_ts(v):
    if isinstance(v, dict):
        for k, x in v.items():
            if k in TS_KEYS and not ts_ok(x):
                raise Reject("BadTimestamp")
            walk_ts(x)
    elif isinstance(v, list):
        for x in v:
            walk_ts(x)


def walk_secrets(v):
    if isinstance(v, dict):
        for k, x in v.items():
            if any(m.lower() in k.lower() for m in SECRET_MARKERS):
                raise Reject("SecretLikeField")
            walk_secrets(x)
    elif isinstance(v, list):
        for x in v:
            walk_secrets(x)


def pk_tuple(table, row):
    if not isinstance(row, dict):
        raise Reject("WrongType")
    out = []
    for k in PK_SPECS[table]:
        if k not in row:
            raise Reject("MissingKey")
        out.append(row[k])
    return tuple(out)


def sort_rows(table, rows):
    return sorted(rows, key=lambda r: pk_tuple(table, r))


def check_row_schema(table, row):
    if not isinstance(row, dict):
        raise Reject("WrongType")
    for f in REQ_FIELDS.get(table, []):
        if f not in row:
            raise Reject("MissingKey")
    for f in PK_SPECS[table]:
        if f not in row:
            continue
        if f == "fieldName":
            if not isinstance(row[f], str):
                raise Reject("WrongType")
        elif not is_int(row[f]):
            raise Reject("WrongType")
    if table == "provenTxReqs":
        for f in ("history", "notify"):
            if not isinstance(row.get(f), dict):
                raise Reject("WrongType")
    if table == "syncStates" and not isinstance(row.get("syncMap"), dict):
        raise Reject("WrongType")


def check_order_dup(table, rows):
    seen = set()
    prev = None
    for row in rows:
        key = pk_tuple(table, row)
        if key in seen:
            raise Reject("DuplicateIdentity")
        seen.add(key)
        if prev is not None and key < prev:
            raise Reject("UnsortedTable")
        prev = key


# ---------------------------------------------------------------- validate

def validate(doc):
    """Target acceptance model: SS4, SS5, SS8, SS9 minimum edges."""
    if not isinstance(doc, dict):
        raise Reject("BadDocument")
    if doc.get("brc") != 38:
        raise Reject("BadExportHeader")
    if doc.get("title") != "User Wallet Data Format":
        raise Reject("BadExportHeader")
    if doc.get("formatVersion") != 1:
        raise Reject("BadExportHeader")
    if not ts_ok(doc.get("exportedAt")):
        raise Reject("BadTimestamp")
    ss = doc.get("sourceStorage")
    if not isinstance(ss, dict):
        raise Reject("BadDocument")
    for k in SETTINGS_KEYS:
        if k not in ss:
            raise Reject("BadDocument")
    user = doc.get("user")
    if not isinstance(user, dict) or not is_int(user.get("userId")):
        raise Reject("BadDocument")
    tables = doc.get("tables")
    if not isinstance(tables, dict):
        raise Reject("MissingTable")
    for t in TABLE_NAMES:
        if not isinstance(tables.get(t), list):
            raise Reject("MissingTable")
    # typed rows (Bend: br38_check_document_rows, before unknown/order)
    for t in TABLE_NAMES:
        for row in tables[t]:
            check_row_schema(t, row)
    for k in tables:
        if k not in TABLE_NAMES:
            raise Reject("UnknownTable")
    walk_ts(doc)
    walk_secrets(doc)
    for t in TABLE_NAMES:
        check_order_dup(t, tables[t])
    uid = user["userId"]
    for t in UID_TABLES:
        for row in tables[t]:
            if "userId" in row and row["userId"] != uid:
                raise Reject("UserMismatch")
    for t in UID_REQUIRED:
        for row in tables[t]:
            if "userId" not in row:
                raise Reject("UserMismatch")
    for src, field, dst in FK_EDGES:
        ids = {pk_tuple(dst, r)[0] for r in tables[dst]}
        for row in tables[src]:
            ref = row.get(field)
            if ref is None or ref not in ids:
                raise Reject("DanglingReference")
    return True


def canonical_export(doc):
    """SS8 sort every table, then JCS. Export form: no relationship check."""
    d = copy.deepcopy(doc)
    tables = d.get("tables")
    if not isinstance(tables, dict):
        raise Reject("MissingTable")
    for t in TABLE_NAMES:
        if not isinstance(tables.get(t), list):
            raise Reject("MissingTable")
        tables[t] = sort_rows(t, tables[t])
    return canon(d)


# ---------------------------------------------------------------- SS8 sort defect model

def replace_member(members, name, value):
    """Fixed brc38_replace_member (brc38_document.bend:2209-2219)."""
    out = []
    eq = bool(members) and members[0][0] == name
    rest = list(members)
    while rest:
        k, orig = rest[0]
        out.append((k, value if eq else orig))
        rest = rest[1:]
        eq = bool(rest) and rest[0][0] == name
    return out


def replace_member_buggy(members, name, value):
    """Historical Wave-8 defect model (S16 NOTES.md 10-11): the non-matching
    branch wrote `value` instead of the original member value, so every
    visited member ended up holding the replacement."""
    return [(k, value) for (k, _orig) in members]


def sort_tables_fixed(tables):
    t = copy.deepcopy(tables)
    h, sorted_val = "", None
    for name in TABLE_NAMES:
        if h:
            t[h] = sorted_val
        sorted_val = sort_rows(name, t[name])
        h = name
    if h:
        t[h] = sorted_val
    return t


def sort_tables_buggy(tables):
    """Mirrors brc38_sort_tables.loop (brc38_document.bend:2221-2236): the
    final table's sorted result is never written back."""
    t = copy.deepcopy(tables)
    h, sorted_val = "", None
    for name in TABLE_NAMES:
        if h:
            t = dict(replace_member(list(t.items()), h, sorted_val))
        sorted_val = sort_rows(name, t[name])
        h = name
    return t


# ---------------------------------------------------------------- SS6 selection

def _rows(source, name):
    rows = source.get(name)
    if not isinstance(rows, list):
        raise Reject("MissingTable")
    return rows


def select_export(source, user_id):
    """SS6.1-6.3 + SS6.5 over a supplied snapshot keyed by BRC-38 names.
    Extra snapshot members: users, settings, monitorEvents (never exported).
    Returns {user, sourceStorage, tables} with exactly the 13 tables."""
    users = source.get("users")
    if not isinstance(users, list):
        raise Reject("MissingTable")
    matched = [u for u in users if isinstance(u, dict) and u.get("userId") == user_id]
    if not matched:
        raise Reject("MissingKey")
    if len(matched) > 1:
        raise Reject("DuplicateIdentity")
    user = copy.deepcopy(matched[0])
    settings = source.get("settings")
    if not isinstance(settings, dict):
        raise Reject("BadDocument")
    source_storage = {}
    for k in SETTINGS_KEYS:
        if k not in settings:
            raise Reject("MissingKey")
        source_storage[k] = settings[k]
    tables = {}
    for t in TABLE_NAMES:
        rows = _rows(source, t)
        if t in USER_TABLES:
            tables[t] = [copy.deepcopy(r) for r in rows
                         if isinstance(r, dict) and r.get("userId") == user_id]
        else:
            tables[t] = [copy.deepcopy(r) for r in rows]
    # SS6.3: maps whose tag/label is exported (no other filter, in particular
    # no transaction/output filter -- that is the SS9 SHOULD/verify edge).
    for t, (field, target) in MAP_TABLES.items():
        ids = {r.get(k) for r in tables[target] for k in PK_SPECS[target]}
        tables[t] = [r for r in tables[t] if r.get(field) in ids]
    # SS6.4: requests by exported-transaction txid.
    txids = {r.get("txid") for r in tables["transactions"] if "txid" in r}
    tables["provenTxReqs"] = [r for r in tables["provenTxReqs"]
                              if r.get("txid") in txids]
    # SS6.4: proofs referenced by exported transactions or those requests.
    refs = set()
    for r in tables["transactions"] + tables["provenTxReqs"]:
        if r.get("provenTxId") is not None:
            refs.add(r["provenTxId"])
    tables["provenTxs"] = [r for r in tables["provenTxs"]
                           if r.get("provenTxId") in refs]
    return {"user": user, "sourceStorage": source_storage, "tables": tables}


def proof_closure(source, tables):
    """SS6.4 proof closure as a separate step. source needs provenTxs and
    provenTxReqs; tables needs transactions (and may hold provenTxReqs).
    Returns selected proof rows, selected requests and unresolved references
    (referenced ids with no supplied source row -- never invented)."""
    proofs_src = _rows(source, "provenTxs")
    reqs_src = _rows(source, "provenTxReqs")
    txs = tables.get("transactions", [])
    txids = {r.get("txid") for r in txs if "txid" in r}
    reqs = [copy.deepcopy(r) for r in reqs_src if r.get("txid") in txids]
    refs = set()
    for r in txs + reqs:
        if r.get("provenTxId") is not None:
            refs.add(r["provenTxId"])
    proofs = [copy.deepcopy(r) for r in proofs_src
              if r.get("provenTxId") in refs]
    have = {r.get("provenTxId") for r in proofs_src}
    unresolved = sorted(i for i in refs if i not in have)
    return {"provenTxs": proofs, "provenTxReqs": reqs, "unresolved": unresolved}


def importer_proof_view(tables):
    """What an importer can check from the document alone: every included
    request's txid matches an exported transaction; a referenced proof id is
    allowed to be unresolved (SS9 optional unresolved reference).  An importer
    cannot know about source rows the exporter omitted."""
    txids = {r.get("txid") for r in tables.get("transactions", []) if "txid" in r}
    for r in tables.get("provenTxReqs", []):
        if r.get("txid") not in txids:
            return "bad:req-txid"
    return "ok:unresolved-allowed"


# ---------------------------------------------------------------- SS10 plan / apply

def plan_import(doc):
    """Pure import plan: validated document -> dependency-ordered ops that
    carry rows verbatim (numeric IDs preserved; SS10 MAY, not mandatory)."""
    validate(doc)
    ops = [{"table": "user", "row": copy.deepcopy(doc["user"])}]
    for t in IMPORT_ORDER:
        for r in sort_rows(t, doc["tables"][t]):
            ops.append({"table": t, "row": copy.deepcopy(r)})
    return {
        "exportedAt": doc["exportedAt"],
        "user": copy.deepcopy(doc["user"]),
        "sourceStorage": copy.deepcopy(doc["sourceStorage"]),
        "ops": ops,
    }


class Store:
    def __init__(self):
        self.data = None


def store_bytes(store):
    return "EMPTY" if store.data is None else canon(store.data)


def check_op(op):
    t, r = op["table"], op["row"]
    if t == "user":
        if not isinstance(r, dict) or not is_int(r.get("userId")):
            raise Reject("MissingKey")
        return
    check_row_schema(t, r)


def apply_plan(store, plan, fail_at=None, fail_kind=None):
    """Disposable atomic apply.  Every op is validated while staging; commit
    happens only after the last op.  Injected failure leaves the store
    byte-unchanged (host model, HOST_ONLY -- not Bend evidence)."""
    staged = {t: [] for t in TABLE_NAMES}
    for i, op in enumerate(plan["ops"]):
        row = copy.deepcopy(op["row"])
        if fail_at == i and fail_kind == "validate":
            if op["table"] == "user":
                row.pop("userId", None)
            else:
                row.pop(PK_SPECS[op["table"]][0], None)
        check_op({"table": op["table"], "row": row})
        if op["table"] != "user":
            staged[op["table"]].append(row)
        if fail_at == i and fail_kind == "save":
            raise ApplyError("save")
    store.data = {
        "exportedAt": plan["exportedAt"],
        "user": plan["user"],
        "sourceStorage": plan["sourceStorage"],
        "tables": staged,
    }


def export_store(store):
    d = store.data
    doc = {
        "brc": 38,
        "title": "User Wallet Data Format",
        "formatVersion": 1,
        "exportedAt": d["exportedAt"],
        "sourceStorage": d["sourceStorage"],
        "user": d["user"],
        "tables": d["tables"],
    }
    return canonical_export(doc)


def _tombstone_count(tables):
    n = 0
    for rows in tables.values():
        for r in rows:
            if isinstance(r, dict) and r.get("isDeleted") is True:
                n += 1
    return n


def _status_sig(tables):
    out = []
    for t in TABLE_NAMES:
        for r in tables.get(t, []):
            if isinstance(r, dict) and "status" in r:
                out.append((t, list(pk_tuple(t, r)), r["status"]))
    return sorted(out, key=lambda x: (x[0], x[1], x[2]))


def _rel_sig(tables):
    out = []
    for src, field, dst in FK_EDGES:
        ids = {pk_tuple(dst, r)[0] for r in tables.get(dst, [])}
        for r in tables.get(src, []):
            out.append((src, field, list(pk_tuple(src, r)), r.get(field),
                        r.get(field) in ids))
    return sorted(out)


def import_roundtrip(doc, fail_at=None, fail_kind=None):
    store = Store()
    before = store_bytes(store)
    try:
        plan = plan_import(doc)
    except Reject as e:
        return f"Fail:{e.tag};store={'unchanged' if store_bytes(store) == before else 'changed'}"
    try:
        apply_plan(store, plan, fail_at, fail_kind)
    except (ApplyError, Reject) as e:
        tag = "late-validation" if isinstance(e, Reject) else e.args[0]
        return f"Fail:{tag};store={'unchanged' if store_bytes(store) == before else 'changed'}"
    exp = export_store(store)
    same = exp == canonical_export(doc)
    active = store.data["user"].get("activeStorage") == doc["user"].get("activeStorage")
    tomb = _tombstone_count(store.data["tables"]) == _tombstone_count(doc["tables"])
    status = _status_sig(store.data["tables"]) == _status_sig(doc["tables"])
    rels = _rel_sig(store.data["tables"]) == _rel_sig(doc["tables"])
    sync = store.data["tables"]["syncStates"] == sort_rows("syncStates", doc["tables"]["syncStates"])
    flags = (f"roundtrip={'identical' if same else 'DIFF'}"
             f";activeStorage={'preserved' if active else 'LOST'}"
             f";tombstones={'preserved' if tomb else 'LOST'}"
             f";statuses={'preserved' if status else 'LOST'}"
             f";relationships={'preserved' if rels else 'LOST'}"
             f";syncStates={'preserved' if sync else 'LOST'}")
    if same and active and tomb and status and rels and sync:
        return "ok:" + flags
    return "Fail:" + flags


def composed_roundtrip(source, user_id):
    """N17-N20 end to end: select -> validate -> plan -> apply -> export."""
    sel = select_export(source, user_id)
    doc = {
        "brc": 38, "title": "User Wallet Data Format", "formatVersion": 1,
        "exportedAt": ts(0), "sourceStorage": sel["sourceStorage"],
        "user": sel["user"], "tables": sel["tables"],
    }
    validate(doc)
    return "select=user" + str(user_id) + ";" + import_roundtrip(doc)


# ---------------------------------------------------------------- case model

def tables_summary(tables):
    out = {}
    for t in TABLE_NAMES:
        out[t] = sorted([list(pk_tuple(t, r)) for r in tables[t]])
    return json.dumps(out, ensure_ascii=False, separators=(",", ":"))


def select_summary(sel):
    return (f"user={sel['user'].get('userId')};settings={len(sel['sourceStorage'])};"
            + tables_summary(sel["tables"]))


def proof_summary(pc):
    ids = sorted([r.get("provenTxId") for r in pc["provenTxs"]])
    reqs = sorted([r.get("provenTxReqId") for r in pc["provenTxReqs"]])
    return (f"provenTxs={ids};provenTxReqs={reqs};unresolved={pc['unresolved']}")


def run_case(case):
    cap = case["capability"]
    inp = case["input"]
    try:
        if cap == "validate_brc38":
            validate(inp["document"])
            return "ok"
        if cap == "canonical_brc38":
            return "ok:" + canonical_export(inp["document"])
        if cap == "validated_canonical_brc38":
            validate(inp["document"])
            return "ok:" + canonical_export(inp["document"])
        if cap == "select_export":
            return "ok:" + select_summary(select_export(inp["source"], inp["user_id"]))
        if cap == "proof_closure":
            return "ok:" + proof_summary(proof_closure(inp["source"], inp["tables"]))
        if cap == "importer_proof_view":
            return importer_proof_view(inp["tables"])
        if cap == "import_plan":
            plan = plan_import(inp["document"])
            ids = all(op["row"].get(PK_SPECS[op["table"]][0]) is not None
                      for op in plan["ops"] if op["table"] != "user")
            return (f"ok:ops={len(plan['ops'])};ids={'preserved' if ids else 'REMAPPED'};"
                    f"first={plan['ops'][0]['table']};last={plan['ops'][-1]['table']}")
        if cap == "import_roundtrip":
            return import_roundtrip(inp["document"], inp.get("fail_at"), inp.get("fail_kind"))
        if cap == "export_import_roundtrip":
            return composed_roundtrip(inp["source"], inp["user_id"])
    except Reject as e:
        return f"Fail:{e.tag}"
    raise SystemExit(f"unknown capability {cap}")


# ---------------------------------------------------------------- fixtures

def ts(n=0):
    # n is only a label: keep every generated timestamp calendar-valid.
    return f"2026-04-10T20:{n % 60:02d}:{n % 60:02d}.000Z"


def pt(i):
    return {"created_at": ts(i), "updated_at": ts(i), "provenTxId": i,
            "txid": f"tx{i:02d}", "height": 900000 + i, "index": i,
            "merklePath": "AAAA", "rawTx": "AQID",
            "blockHash": "bb", "merkleRoot": "cc"}


def req(i, txid, pid=None):
    r = {"created_at": ts(i), "updated_at": ts(i), "provenTxReqId": i,
         "status": "completed", "attempts": 1, "notified": True,
         "txid": txid, "batch": "b",
         "history": {"notes": [{"when": ts(i), "what": "sent"}]},
         "notify": {"transactionIds": [1]},
         "rawTx": "AQID", "inputBEEF": "BAUG"}
    if pid is not None:
        r["provenTxId"] = pid
    return r


def tx(i, txid, uid=1, pid=None):
    r = {"created_at": ts(i), "updated_at": ts(i), "transactionId": i,
         "userId": uid, "status": "completed", "reference": "AAAA",
         "isOutgoing": True, "satoshis": 100 + i, "description": "d",
         "version": 1, "lockTime": 0, "txid": txid,
         "inputBEEF": "AQID", "rawTx": "BAUG"}
    if pid is not None:
        r["provenTxId"] = pid
    return r


def out(i, txid, uid=1, basket=None, spent_by=None):
    r = {"created_at": ts(i), "updated_at": ts(i), "outputId": i,
         "userId": uid, "transactionId": txid, "spendable": True,
         "change": False, "outputDescription": "o", "vout": 0,
         "satoshis": 100 + i, "providedBy": "you", "purpose": "payment",
         "type": "P2PKH", "txid": f"tt{i:02d}", "senderIdentityKey": "02aa",
         "derivationPrefix": "AAAA", "derivationSuffix": "AAAB",
         "sequenceNumber": 0, "scriptLength": 25, "scriptOffset": 0,
         "lockingScript": "AQID"}
    if basket is not None:
        r["basketId"] = basket
    if spent_by is not None:
        r["spentBy"] = spent_by
    return r


def comm(i, txid, uid=1):
    return {"created_at": ts(i), "updated_at": ts(i), "commissionId": i,
            "userId": uid, "transactionId": txid, "satoshis": 5,
            "keyOffset": "k", "isRedeemed": False, "lockingScript": "AQID"}


def basket(i, uid=1, deleted=False):
    return {"created_at": ts(i), "updated_at": ts(i), "basketId": i,
            "userId": uid, "name": f"b{i}", "numberOfDesiredUTXOs": 1,
            "minimumDesiredUTXOValue": 1, "isDeleted": deleted}


def tag(i, uid=1, deleted=False):
    return {"created_at": ts(i), "updated_at": ts(i), "outputTagId": i,
            "userId": uid, "tag": f"t{i}", "isDeleted": deleted}


def label(i, uid=1, deleted=False):
    return {"created_at": ts(i), "updated_at": ts(i), "txLabelId": i,
            "userId": uid, "label": f"l{i}", "isDeleted": deleted}


def otm(oid, tid, deleted=False):
    return {"created_at": ts(oid), "updated_at": ts(oid),
            "outputId": oid, "outputTagId": tid, "isDeleted": deleted}


def tlm(txid, lid, deleted=False):
    return {"created_at": ts(lid), "updated_at": ts(lid),
            "transactionId": txid, "txLabelId": lid, "isDeleted": deleted}


def cert(i, uid=1, deleted=False):
    return {"created_at": ts(i), "updated_at": ts(i), "certificateId": i,
            "userId": uid, "type": "AAAA", "serialNumber": "AAAB",
            "certifier": "02cc", "subject": "02dd", "verifier": "02ee",
            "revocationOutpoint": "aa.0", "signature": "ff", "isDeleted": deleted}


def cf(i, name, uid=1):
    return {"created_at": ts(i), "updated_at": ts(i), "userId": uid,
            "certificateId": i, "fieldName": name,
            "fieldValue": "v", "masterKey": "AAAA"}


def sync(i, uid=1):
    return {"created_at": ts(i), "updated_at": ts(i), "syncStateId": i,
            "userId": uid, "storageIdentityKey": "02abc",
            "storageName": "Backup", "status": "success", "init": True,
            "refNum": "r",
            "syncMap": {"transaction": {"entityName": "transaction",
                                        "idMap": {}, "count": 0}},
            "when": ts(i), "satoshis": 123,
            "errorLocal": {"code": "c", "description": "d"}}


def user_row(i=1, active="02abc"):
    return {"created_at": ts(0), "updated_at": ts(0), "userId": i,
            "identityKey": f"02{i:02d}", "activeStorage": active}


def settings_row():
    return {"created_at": ts(0), "updated_at": ts(0),
            "storageIdentityKey": "02abc", "storageName": "Primary",
            "chain": "main", "dbtype": "SQLite", "maxOutputScript": 1024}


def make_doc(tables=None, user=None, ss=None, exported_at=None, sort=True):
    tables = tables or {}
    full = {}
    for t in TABLE_NAMES:
        rows = copy.deepcopy(tables.get(t, []))
        full[t] = sort_rows(t, rows) if sort else rows
    return {
        "brc": 38, "title": "User Wallet Data Format", "formatVersion": 1,
        "exportedAt": exported_at or ts(0),
        "sourceStorage": ss or settings_row(),
        "user": user or user_row(1, "02abc"),
        "tables": full,
    }


def minimal_document():
    return make_doc({
        "transactions": [tx(42, "T42")],
        "outputs": [out(11, 42)],
        "outputBaskets": [basket(2)],
        "outputTags": [tag(4)],
        "outputTagMaps": [otm(11, 4)],
    })


def full_document():
    return make_doc({
        "provenTxs": [pt(7), pt(8), pt(9)],
        "provenTxReqs": [req(80, "T42", 8), req(81, "T43", 7)],
        "outputBaskets": [basket(2), basket(3, deleted=True)],
        "transactions": [tx(42, "T42", pid=7), tx(43, "T43")],
        "commissions": [comm(3, 42)],
        "outputs": [out(11, 42, basket=2), out(12, 43, basket=3, spent_by=11)],
        "outputTags": [tag(4), tag(5, deleted=True)],
        "outputTagMaps": [otm(11, 4), otm(12, 5, deleted=True)],
        "txLabels": [label(5), label(6, deleted=True)],
        "txLabelMaps": [tlm(42, 5), tlm(43, 6, deleted=True)],
        "certificates": [cert(6, deleted=True)],
        "certificateFields": [cf(6, "email")],
        "syncStates": [sync(9)],
    }, user=user_row(1, "02other"))


def full_source():
    """Snapshot for SS6 selection: user 1 rows + user 2 rows + global rows."""
    doc = full_document()
    src = {t: copy.deepcopy(doc["tables"][t]) for t in TABLE_NAMES}
    src["users"] = [copy.deepcopy(doc["user"]), user_row(2, "02zzz")]
    src["settings"] = dict(settings_row(), storageId=1)
    src["monitorEvents"] = [{"id": 1, "event": "global-a"},
                            {"id": 2, "event": "global-b"}]
    src["provenTxs"].append(pt(19))
    src["provenTxReqs"].append(req(180, "T142", 19))
    src["outputBaskets"].append(basket(20, uid=2))
    src["transactions"].append(tx(142, "T142", uid=2))
    src["commissions"].append(comm(13, 142, uid=2))
    src["outputs"].append(out(111, 142, uid=2))
    src["outputTags"].append(tag(14, uid=2))
    src["outputTagMaps"].append(otm(111, 14))
    src["txLabels"].append(label(15, uid=2))
    src["txLabelMaps"].append(tlm(142, 15))
    src["certificates"].append(cert(16, uid=2))
    src["certificateFields"].append(cf(16, "x", uid=2))
    src["syncStates"].append(sync(19, uid=2))
    return src


def proof_source():
    src = {t: [] for t in TABLE_NAMES}
    src["provenTxs"] = [pt(7), pt(8), pt(9)]
    src["provenTxReqs"] = [req(80, "T1", 8), req(81, "T1", 7), req(82, "T2", 9)]
    src["transactions"] = [tx(42, "T1", pid=7)]
    src["users"] = [user_row(1)]
    src["settings"] = settings_row()
    return src


# ---------------------------------------------------------------- case list

def case(cid, requirement, capability, inp, expected=None, **extra):
    d = {"id": cid, "requirement": requirement, "capability": capability,
         "input": inp}
    if expected is not None:
        d["expected"] = {"value": expected}
    d.update(extra)
    return d


def with_table(doc, table, rows, sort=True):
    d = copy.deepcopy(doc)
    d["tables"][table] = sort_rows(table, rows) if sort else rows
    return d


def build_cases():
    cs = []

    def add_doc(cid, req_id, cap, doc, expected=None, **extra):
        cs.append(case(cid, req_id, cap, {"document": doc}, expected, **extra))

    # ---------------- N19: SS8 tuples, duplicates, membership ------------
    add_doc("w9-n19-dup-final-transactions", "BRC-0038-R020", "validate_brc38",
            with_table(minimal_document(), "transactions",
                       [tx(42, "T42"), tx(42, "T42")], sort=False),
            "Fail:DuplicateIdentity", note="duplicate of the FINAL element (Wave-8 pk Nil-shadowing regression)")
    add_doc("w9-n19-one-row-membership", "BRC-0038-R021", "validate_brc38",
            minimal_document(), "ok", note="single-row table membership (Wave-8 regression)")
    add_doc("w9-n19-dup-final-composite", "BRC-0038-R020", "validate_brc38",
            with_table(minimal_document(), "outputTagMaps",
                       [otm(11, 4), otm(11, 4)], sort=False),
            "Fail:DuplicateIdentity", note="final-element duplicate on composite tuple")
    add_doc("w9-n19-dup-final-proven", "BRC-0038-R020", "validate_brc38",
            with_table(full_document(), "provenTxs", [pt(7), pt(7)], sort=False),
            "Fail:DuplicateIdentity")

    # one per table: two rows reversed -> UnsortedTable on that table's tuple
    empty = make_doc()
    two_row = {
        "provenTxs": [pt(8), pt(7)],
        "provenTxReqs": [req(81, "T43", 7), req(80, "T42", 8)],
        "outputBaskets": [basket(3), basket(2)],
        "transactions": [tx(43, "T43"), tx(42, "T42")],
        "commissions": [comm(4, 43), comm(3, 42)],
        "outputs": [out(12, 43), out(11, 42)],
        "outputTags": [tag(5), tag(4)],
        "outputTagMaps": [otm(11, 5), otm(11, 4)],
        "txLabels": [label(6), label(5)],
        "txLabelMaps": [tlm(42, 6), tlm(42, 5)],
        "certificates": [cert(7), cert(6)],
        "certificateFields": [cf(6, "email"), cf(6, "a")],
        "syncStates": [sync(10), sync(9)],
    }
    for t in TABLE_NAMES:
        doc = copy.deepcopy(empty)
        doc["tables"] = {n: sort_rows(n, []) for n in TABLE_NAMES}
        # dependencies needed for rows to be schema-valid: add referenced rows
        base = full_document()
        for dep in TABLE_NAMES:
            doc["tables"][dep] = copy.deepcopy(base["tables"][dep])
        doc["tables"][t] = two_row[t]
        add_doc(f"w9-n19-sort-{t}", "BRC-0038-R020", "validate_brc38", doc,
                "Fail:UnsortedTable", note=f"SS8 tuple for {t}")

    # all thirteen tables reversed: canonical export must sort every one.
    # The current Bend drops the final table's sort (brc38_sort_tables.loop);
    # syncStates gets a second row so the final-table drop is observable.
    rev = full_document()
    for t in TABLE_NAMES:
        rev["tables"][t] = list(reversed(sort_rows(t, rev["tables"][t])))
    rev["tables"]["syncStates"] = [sync(10), sync(9)]
    add_doc("w9-n19-canonical-all-reversed", "BRC-0038-R020", "canonical_brc38", rev,
            note="regression: final table (syncStates) sort was dropped; also non-target table preservation")
    add_doc("w9-n19-canonical-minimal", "BRC-0038-R020", "canonical_brc38",
            minimal_document())
    add_doc("w9-n19-canonical-nontarget", "BRC-0038-R020", "canonical_brc38",
            with_table(with_table(full_document(), "transactions",
                                  [tx(43, "T43"), tx(42, "T42", pid=7)], sort=False),
                       "outputs", [out(12, 43), out(11, 42)], sort=False),
            note="Wave-8 replace_member regression: other tables keep their values")
    add_doc("w9-n19-validated-unsorted", "BRC-0038-R020",
            "validated_canonical_brc38",
            with_table(minimal_document(), "transactions",
                       [tx(43, "T43"), tx(42, "T42")], sort=False),
            "Fail:UnsortedTable")

    # ---------------- N19: SS9 edges and optional-unresolved -------------
    def edge_doc(table, index, field, value):
        d = full_document()
        d["tables"][table][index] = dict(d["tables"][table][index], **{field: value})
        return d

    add_doc("w9-n19-edge-output-tx", "BRC-0038-R021", "validate_brc38",
            edge_doc("outputs", 0, "transactionId", 999), "Fail:DanglingReference",
            note="already checked by current Bend")
    add_doc("w9-n19-edge-commission-tx", "BRC-0038-R021", "validate_brc38",
            edge_doc("commissions", 0, "transactionId", 999), "Fail:DanglingReference",
            pre_fix_fail=True)
    add_doc("w9-n19-edge-txlabelmap-tx", "BRC-0038-R021", "validate_brc38",
            edge_doc("txLabelMaps", 1, "transactionId", 999), "Fail:DanglingReference",
            pre_fix_fail=True, note="last row keeps the SS8 tuple ascending so the FK check is reached")
    add_doc("w9-n19-edge-txlabelmap-label", "BRC-0038-R021", "validate_brc38",
            edge_doc("txLabelMaps", 0, "txLabelId", 999), "Fail:DanglingReference",
            pre_fix_fail=True)
    add_doc("w9-n19-edge-outputtagmap-output", "BRC-0038-R021", "validate_brc38",
            edge_doc("outputTagMaps", 1, "outputId", 999), "Fail:DanglingReference",
            pre_fix_fail=True, note="last row keeps the SS8 tuple ascending so the FK check is reached")
    add_doc("w9-n19-edge-outputtagmap-tag", "BRC-0038-R021", "validate_brc38",
            edge_doc("outputTagMaps", 0, "outputTagId", 999), "Fail:DanglingReference",
            pre_fix_fail=True)
    add_doc("w9-n19-edge-certfield-cert", "BRC-0038-R021", "validate_brc38",
            edge_doc("certificateFields", 0, "certificateId", 999),
            "Fail:DanglingReference", pre_fix_fail=True)
    add_doc("w9-n19-uid-transaction", "BRC-0038-R021", "validate_brc38",
            edge_doc("transactions", 0, "userId", 2), "Fail:UserMismatch")
    add_doc("w9-n19-uid-output", "BRC-0038-R021", "validate_brc38",
            edge_doc("outputs", 0, "userId", 2), "Fail:UserMismatch")
    d = full_document()
    del d["tables"]["transactions"][0]["userId"]
    add_doc("w9-n19-uid-transaction-missing", "BRC-0038-R021", "validate_brc38", d,
            "Fail:UserMismatch", pre_fix_fail=True,
            note="SS9 names transaction.userId as MUST; current check is if-present")
    d = full_document()
    del d["tables"]["outputs"][0]["userId"]
    add_doc("w9-n19-uid-output-missing", "BRC-0038-R021", "validate_brc38", d,
            "Fail:UserMismatch", pre_fix_fail=True)
    add_doc("w9-n19-uid-certfield", "BRC-0038-R021", "validate_brc38",
            edge_doc("certificateFields", 0, "userId", 2), "Fail:UserMismatch",
            pre_fix_fail=True, note="certificateFields absent from current uid table list")
    d = full_document()
    d["tables"]["outputs"][0]["basketId"] = 999
    d["tables"]["outputs"][0]["spentBy"] = 99
    d["tables"]["transactions"][0]["provenTxId"] = 777
    add_doc("w9-n19-optional-unresolved", "BRC-0038-R021", "validate_brc38", d,
            "ok", note="SS9 exception: optional unresolved refs outside the minimum list")
    add_doc("w9-n19-unknown-table", "BRC-0038-R014", "validate_brc38",
            dict(full_document(), tables=dict(full_document()["tables"],
                 monitorEvents=[{"id": 1}])), "Fail:UnknownTable")
    d = full_document()
    del d["tables"]["outputs"]
    add_doc("w9-n19-missing-table", "BRC-0038-R011", "validate_brc38", d,
            "Fail:MissingTable")

    # ---------------- N17: SS6.1-6.3 / SS6.5 selection --------------------
    src = full_source()
    cs.append(case("w9-n17-two-owners", "BRC-0038-R011", "select_export",
                   {"source": src, "user_id": 1},
                   "ok:user=1;settings=7;" + tables_summary(select_export(src, 1)["tables"]),
                   note="exact selected IDs; user-2 rows absent"))
    cs.append(case("w9-n17-other-user-only", "BRC-0038-R011", "select_export",
                   {"source": dict(src, users=[user_row(1)]), "user_id": 1},
                   "ok:user=1;settings=7;" + tables_summary(
                       select_export(dict(src, users=[user_row(1)]), 1)["tables"]),
                   note="every user-owned row belongs to user 2 -> empty selection"))
    cs.append(case("w9-n17-empty-source", "BRC-0038-R011", "select_export",
                   {"source": {"users": [user_row(1)], "settings": settings_row(),
                               **{t: [] for t in TABLE_NAMES}}, "user_id": 1},
                   "ok:user=1;settings=7;" + tables_summary({t: [] for t in TABLE_NAMES}),
                   note="all 13 tables present and empty"))
    cs.append(case("w9-n17-global-excluded", "BRC-0038-R014", "select_export",
                   {"source": src, "user_id": 1},
                   "ok:user=1;settings=7;" + tables_summary(select_export(src, 1)["tables"]),
                   note="monitorEvents supplied but never selected"))
    cs.append(case("w9-n17-missing-user", "BRC-0038-R011", "select_export",
                   {"source": dict(src, users=[]), "user_id": 1}, "Fail:MissingKey"))
    cs.append(case("w9-n17-duplicate-user", "BRC-0038-R011", "select_export",
                   {"source": dict(src, users=[user_row(1), user_row(1)]),
                    "user_id": 1}, "Fail:DuplicateIdentity"))
    cs.append(case("w9-n17-missing-settings", "BRC-0038-R011", "select_export",
                   {"source": {k: v for k, v in src.items() if k != "settings"},
                    "user_id": 1}, "Fail:BadDocument"))
    cs.append(case("w9-n17-missing-settings-key", "BRC-0038-R011", "select_export",
                   {"source": dict(src, settings={k: v for k, v in settings_row().items() if k != "chain"}),
                    "user_id": 1}, "Fail:MissingKey"))
    cs.append(case("w9-n17-missing-table", "BRC-0038-R011", "select_export",
                   {"source": {k: v for k, v in src.items() if k != "certificates"},
                    "user_id": 1}, "Fail:MissingTable"))
    owned = ["outputBaskets", "transactions", "commissions", "outputs",
             "outputTags", "txLabels", "certificates", "certificateFields",
             "syncStates"]
    ids_ok = True
    sel = select_export(src, 1)
    for t in owned:
        if any(r.get("userId") != 1 for r in sel["tables"][t]):
            ids_ok = False
    cs.append(case("w9-n17-no-other-user-data", "BRC-0038-R011", "select_export",
                   {"source": src, "user_id": 1},
                   "ok:user=1;settings=7;" + tables_summary(sel["tables"]),
                   note=f"assert every row of the 9 owned tables has userId 1: {ids_ok}"))
    tension = full_source()
    tension["outputTagMaps"] = [otm(111, 4)]
    cs.append(case("w9-n17-map-cross-owner", "BRC-0038-R012", "select_export",
                   {"source": tension, "user_id": 1},
                   "ok:user=1;settings=7;" + tables_summary(select_export(tension, 1)["tables"]),
                   note="SS6.3 MUST includes the map (user-1 tag); its output 111 belongs to user 2, so SS9 rejects the assembled document: the exporter must fail loudly, never silently prune the map row"))

    # ---------------- N18: SS6.4 proof closure ---------------------------
    psrc = proof_source()
    tabs = {"transactions": [tx(42, "T1", pid=7)]}
    cs.append(case("w9-n18-request-only-proof", "BRC-0038-R013", "proof_closure",
                   {"source": psrc, "tables": tabs},
                   "ok:" + proof_summary(proof_closure(psrc, tabs)),
                   note="req 80 references proof 8; tx references 7"))
    cs.append(case("w9-n18-shared-proof", "BRC-0038-R013", "proof_closure",
                   {"source": psrc, "tables": {"transactions": [tx(42, "T1", pid=7)]}},
                   "ok:" + proof_summary(proof_closure(psrc, {"transactions": [tx(42, "T1", pid=7)]})),
                   note="proof 7 referenced by tx 42 and req 81 -> one row"))
    cs.append(case("w9-n18-unrelated-proof", "BRC-0038-R013", "proof_closure",
                   {"source": psrc, "tables": tabs},
                   "ok:" + proof_summary(proof_closure(psrc, tabs)),
                   note="proof 9 is referenced only by req 82 (txid T2) -> excluded"))
    msrc = copy.deepcopy(psrc)
    msrc["provenTxReqs"].append(req(83, "T1", 99))
    cs.append(case("w9-n18-missing-source-row", "BRC-0038-R013", "proof_closure",
                   {"source": msrc, "tables": tabs},
                   "ok:" + proof_summary(proof_closure(msrc, tabs)),
                   note="referenced proof 99 has no source row: never invented, reported unresolved"))
    cs.append(case("w9-n18-duplicate-references", "BRC-0038-R013", "proof_closure",
                   {"source": psrc, "tables": {"transactions": [tx(42, "T1", pid=7)]}},
                   "ok:" + proof_summary(proof_closure(psrc, {"transactions": [tx(42, "T1", pid=7)]})),
                   note="proof 7 referenced twice -> single exported row"))
    cs.append(case("w9-n18-req-txid-join", "BRC-0038-R013", "proof_closure",
                   {"source": psrc, "tables": {"transactions": [tx(42, "T1")]}},
                   "ok:" + proof_summary(proof_closure(psrc, {"transactions": [tx(42, "T1")]})),
                   note="both reqs match T1 despite no tx proof reference"))
    cs.append(case("w9-n18-importer-view", "BRC-0038-R013", "importer_proof_view",
                   {"tables": {"transactions": [tx(42, "T1", pid=7)],
                               "provenTxReqs": [req(81, "T1", 7)],
                               "provenTxs": [pt(7)]}},
                   "ok:unresolved-allowed",
                   note="importer cannot know completeness; unresolved optional reference is allowed"))
    cs.append(case("w9-n18-importer-bad-req", "BRC-0038-R013", "importer_proof_view",
                   {"tables": {"transactions": [tx(42, "T1")],
                               "provenTxReqs": [req(82, "T2", 9)],
                               "provenTxs": [pt(9)]}},
                   "bad:req-txid",
                   note="importer CAN check an included req's txid joins an exported tx"))
    ns = proof_source()
    ns["transactions"] = []
    cs.append(case("w9-n18-no-txid", "BRC-0038-R013", "proof_closure",
                   {"source": ns, "tables": {"transactions": []}},
                   "ok:" + proof_summary(proof_closure(ns, {"transactions": []})),
                   note="transaction without txid matches no request"))

    # ---------------- N20: SS10 plan / apply / roundtrip -----------------
    full = full_document()
    cs.append(case("w9-n20-plan-full", "BRC-0038-R022", "import_plan",
                   {"document": full},
                   f"ok:ops={len(plan_import(full)['ops'])};ids=preserved;first=user;last=syncStates"))
    cs.append(case("w9-n20-roundtrip-full", "BRC-0038-R022", "import_roundtrip",
                   {"document": full},
                   "ok:roundtrip=identical;activeStorage=preserved;tombstones=preserved;statuses=preserved;relationships=preserved;syncStates=preserved",
                   note="tombstones, statuses, activeStorage ('02other' != source key) and sync state survive"))
    cs.append(case("w9-n20-roundtrip-minimal", "BRC-0038-R022", "import_roundtrip",
                   {"document": minimal_document()},
                   "ok:roundtrip=identical;activeStorage=preserved;tombstones=preserved;statuses=preserved;relationships=preserved;syncStates=preserved"))
    cs.append(case("w9-n20-apply-save-failure", "BRC-0038-R022", "import_roundtrip",
                   {"document": full, "fail_at": 5, "fail_kind": "save"},
                   "Fail:save;store=unchanged",
                   note="injected host save failure at op 5; no partial commit"))
    cs.append(case("w9-n20-apply-late-validation", "BRC-0038-R022", "import_roundtrip",
                   {"document": full, "fail_at": 5, "fail_kind": "validate"},
                   "Fail:late-validation;store=unchanged",
                   note="op 5 loses its primary key -> rejected during staging"))
    bad = full_document()
    bad["tables"]["outputs"][0]["transactionId"] = 999
    cs.append(case("w9-n20-refuse-invalid", "BRC-0038-R022", "import_roundtrip",
                   {"document": bad},
                   "Fail:DanglingReference;store=unchanged",
                   note="plan refuses an invalid document; live bytes unchanged"))
    same_ids = full_document()
    same_ids["tables"]["outputs"].append(out(42, 43))
    same_ids["tables"]["outputTags"].append(tag(42))
    same_ids = make_doc({t: same_ids["tables"][t] for t in TABLE_NAMES},
                        user=same_ids["user"])
    cs.append(case("w9-n20-roundtrip-same-number-cross-table", "BRC-0038-R022",
                   "import_roundtrip", {"document": same_ids},
                   "ok:roundtrip=identical;activeStorage=preserved;tombstones=preserved;statuses=preserved;relationships=preserved;syncStates=preserved",
                   note="id 42 exists in transactions, outputs and outputTags: no mandatory remap, no cross-table confusion"))
    cs.append(case("w9-n20-roundtrip-sync-sensitive", "BRC-0038-R023",
                   "import_roundtrip", {"document": full},
                   "ok:roundtrip=identical;activeStorage=preserved;tombstones=preserved;statuses=preserved;relationships=preserved;syncStates=preserved",
                   note="SS10 MAY defer activation but MUST preserve activeStorage and syncStates values"))
    cs.append(case("w9-n20-composed-source", "BRC-0038-R022",
                   "export_import_roundtrip",
                   {"source": full_source(), "user_id": 1},
                   "select=user1;ok:roundtrip=identical;activeStorage=preserved;tombstones=preserved;statuses=preserved;relationships=preserved;syncStates=preserved",
                   note="N17-N20 composed over supplied source: select -> validate -> plan -> apply -> export"))
    return cs


# ---------------------------------------------------------------- self-test

def pk_in_buggy(pks, pk):
    """Historical Wave-8 pk_in: the Nil case shadowed eq=True, so a match on
    the final element (or a one-row table) was missed."""
    if not pks:
        return False
    rest, eq = list(pks[1:]), pks[0] == pk
    while True:
        if not rest:
            return False
        if eq:
            return True
        rest, eq = rest[1:], rest[0] == pk


def self_test():
    # JCS render vectors
    assert canon({"b": 1, "a": [True, None, "é"]}) == '{"a":[true,null,"é"],"b":1}'
    assert canon({"n": -3}) == '{"n":-3}'
    # document models
    assert validate(minimal_document())
    assert validate(full_document())
    for bad in (
        with_table(minimal_document(), "transactions", [tx(1, "A"), tx(1, "A")], sort=False),
        with_table(minimal_document(), "outputs", [out(11, 999)], sort=False),
    ):
        try:
            validate(bad)
            raise AssertionError("expected reject")
        except Reject:
            pass
    # Wave-8 pk Nil-shadowing: one-row and final-element membership
    assert pk_in_buggy([(42,)], (42,)) is False
    assert (42,) in [(42,)]
    assert pk_in_buggy([(1,), (42,)], (42,)) is False
    assert (42,) in [(1,), (42,)]
    # Wave-8 replace_member corruption
    members = [("a", [1]), ("b", [2]), ("c", [3])]
    fixed = dict(replace_member(members, "b", [9]))
    buggy = dict(replace_member_buggy(members, "b", [9]))
    assert fixed == {"a": [1], "b": [9], "c": [3]}
    assert buggy == {"a": [9], "b": [9], "c": [9]}
    # SS8 final-table sort drop
    tabs = {t: [] for t in TABLE_NAMES}
    tabs["transactions"] = [tx(2, "B"), tx(1, "A")]
    tabs["syncStates"] = [sync(10), sync(9)]
    assert sort_tables_fixed(tabs)["syncStates"] == [sync(9), sync(10)]
    assert sort_tables_buggy(tabs)["syncStates"] == [sync(10), sync(9)]
    assert sort_tables_fixed(tabs)["transactions"] == sort_tables_buggy(tabs)["transactions"]
    # SS6 selection: hand-asserted exact IDs
    src = full_source()
    sel = select_export(src, 1)
    ids = {t: sorted(pk_tuple(t, r) for r in sel["tables"][t]) for t in TABLE_NAMES}
    assert ids["provenTxs"] == [(7,), (8,)], ids["provenTxs"]
    assert ids["provenTxReqs"] == [(80,), (81,)]
    assert ids["transactions"] == [(42,), (43,)]
    assert ids["outputs"] == [(11,), (12,)]
    assert ids["outputTagMaps"] == [(11, 4), (12, 5)]
    assert ids["txLabelMaps"] == [(42, 5), (43, 6)]
    assert ids["certificates"] == [(6,)]
    assert ids["certificateFields"] == [(6, "email")]
    assert ids["syncStates"] == [(9,)]
    assert sel["user"]["userId"] == 1
    for t in USER_TABLES:
        assert all(r.get("userId") == 1 for r in sel["tables"][t]), t
    # SS6.4 proof closure
    pc = proof_closure(proof_source(), {"transactions": [tx(42, "T1", pid=7)]})
    assert [r["provenTxId"] for r in pc["provenTxs"]] == [7, 8]
    assert [r["provenTxReqId"] for r in pc["provenTxReqs"]] == [80, 81]
    assert pc["unresolved"] == []
    # SS10 roundtrip and atomic refusal
    assert import_roundtrip(full_document()).startswith("ok:roundtrip=identical")
    assert import_roundtrip(full_document(), 5, "save") == "Fail:save;store=unchanged"
    assert import_roundtrip(full_document(), 5, "validate") == "Fail:late-validation;store=unchanged"
    # the frozen regression cases really distinguish the historical defects
    by_id = {c["id"]: c for c in build_cases()}
    c = by_id["w9-n19-canonical-all-reversed"]
    doc = c["input"]["document"]
    fixed = canonical_export(doc)
    assert fixed == run_case(c)[len("ok:"):]
    buggy_doc = copy.deepcopy(doc)
    buggy_doc["tables"] = sort_tables_buggy(doc["tables"])
    assert canon(buggy_doc) != fixed, "last-table sort regression case does not distinguish"
    c = by_id["w9-n19-canonical-nontarget"]
    doc = c["input"]["document"]
    fixed = canonical_export(doc)
    corrupt = copy.deepcopy(doc)
    corrupt["tables"] = dict(replace_member_buggy(
        list(doc["tables"].items()), "outputs",
        sort_rows("outputs", doc["tables"]["outputs"])))
    assert canon(corrupt) != fixed, "replace_member regression case does not distinguish"
    print("SELF-TEST ok")


# ---------------------------------------------------------------- CLI

def main(argv):
    if not argv:
        print(__doc__)
        return 2
    cmd = argv[0]
    if cmd == "--self-test":
        self_test()
        return 0
    if cmd == "--run" and len(argv) == 2:
        cases = [json.loads(l) for l in open(argv[1], encoding="utf-8") if l.strip()]
        bad = 0
        for c in cases:
            got = run_case(c)
            want = (c.get("expected") or {}).get("value")
            if want is None:
                print(f"NO-EXPECTED {c['id']} got={got}")
                bad += 1
            elif want != got:
                print(f"FAIL {c['id']} want={want} got={got}")
                bad += 1
            else:
                print(f"PASS {c['id']}")
        print("RESULT ok" if bad == 0 else f"RESULT fail ({bad})")
        return 0 if bad == 0 else 1
    if cmd == "--freeze" and len(argv) == 2:
        cases = build_cases()
        for c in cases:
            got = run_case(c)
            want = (c.get("expected") or {}).get("value")
            if want is not None and want != got:
                raise SystemExit(f"freeze mismatch {c['id']}: hand expected {want!r} != model {got!r}")
            c["expected"] = {"value": got}
        with open(argv[1], "w", encoding="utf-8", newline="\n") as f:
            for c in cases:
                f.write(json.dumps(c, ensure_ascii=False) + "\n")
        print(f"froze {len(cases)} cases -> {argv[1]}")
        return 0
    if cmd == "--emit-driver" and len(argv) == 3:
        cases = [json.loads(l) for l in open(argv[1], encoding="utf-8") if l.strip()]
        kept = 0
        with open(argv[2], "w", encoding="utf-8", newline="\n") as f:
            for c in cases:
                if c["capability"] not in ("validate_brc38", "canonical_brc38",
                                           "validated_canonical_brc38"):
                    continue
                doc = c["input"]["document"]
                row = {"id": c["id"] + "-doc", "capability": c["capability"],
                       "input": {"bytes_hex": doc_bytes(doc).hex()},
                       "expected": c["expected"]}
                f.write(json.dumps(row, ensure_ascii=False) + "\n")
                kept += 1
        print(f"emitted {kept} driver rows -> {argv[2]}")
        return 0
    print(f"unknown arguments: {argv}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
