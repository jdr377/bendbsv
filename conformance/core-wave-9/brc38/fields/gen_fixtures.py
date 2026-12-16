#!/usr/bin/env python3
"""Independent BRC-38 field oracle and Wave-9 fixture generator (N09-N15).

Written from the pinned prose only:
  ReferenceRepos/BRCs/outpoints/0038.md
  sha256 57371dab5f7a770644af591aad489a8b50723988a099fc65efe045c7ef782ce6
(verified at startup; the same value is pinned in planning/brc-coverage.json).

This file NEVER imports or reads pkgs/protocols/brc38_document.bend and does not
copy its schema.  Row-field metadata (which fields the pin names, their value
kinds and presence classes) comes from the independently extracted
inventory.json next to this file; the oracle logic, SS8 sort tuples, SS9
relations and tag policy below were written from the pinned text.  JCS bytes
come from the Wave-7 jcs_oracle (RFC 8785 subset) as permitted.

Usage:
  python3 -B gen_fixtures.py             # write fixtures.jsonl
  python3 -B gen_fixtures.py --check     # read-only: compare with fixtures.jsonl
  python3 -B gen_fixtures.py --check P   # read-only: compare with P
  python3 -B gen_fixtures.py --summary   # per-group counts

Oracle policy (tag assignment, documented because the pin does not name tags):
  * unparseable JSON text, duplicate object members, non-integer numbers,
    integers outside |n| <= 2^53-1, invalid UTF-8, trailing bytes -> BadDocument
  * brc/title/formatVersion missing or wrong -> BadExportHeader
  * exportedAt missing/malformed/calendar-invalid -> BadTimestamp
  * sourceStorage/user shape (missing, not an object, missing singleton key) ->
    BadDocument; a present member with the wrong JSON type -> WrongType
  * tables missing/not an object, a listed table missing or not an array ->
    MissingTable; any other tables member -> UnknownTable
  * row not an object, wrong-typed or malformed row field (timestamp form,
    base64 grammar, structured shape) -> WrongType
  * required row key absent (primary key, SS9 foreign key, history/notify/
    syncMap whose shape SS7 says MUST conform) -> MissingKey
  * duplicate primary key -> DuplicateIdentity; SS8 order -> UnsortedTable
  * row userId != user.userId -> UserMismatch
  * SS9 reference that does not resolve -> DanglingReference
  * key containing privatekey/rootkey/mnemonic/seed/password (case-insensitive)
    -> SecretLikeField (local policy reading of SS1/SS11; the pin does not spell
    out a marker list)

Every negative document carries exactly ONE defect, so the tag is unambiguous.
Rows with status "DISCREPANCY" record a static disagreement between this
oracle's expectation and the current production codec (see FINDINGS.md);
they were never tuned to the Bend implementation.
"""
import argparse
import copy
import json
import re
import sys
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
PIN = ROOT / "ReferenceRepos" / "BRCs" / "outpoints" / "0038.md"
PIN_SHA = "57371dab5f7a770644af591aad489a8b50723988a099fc65efe045c7ef782ce6"
sys.path.insert(0, str(ROOT / "conformance" / "core-wave-7" / "P09-P12"))
from jcs_oracle import canon, _escape, JcsError, parse as jcs_parse  # noqa: E402

MAX_SAFE = 2 ** 53 - 1
TS = "2026-04-23T20:00:00.000Z"
TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")
SECRET_MARKERS = ("privatekey", "rootkey", "mnemonic", "seed", "password")
B64VAL = {c: i for i, c in enumerate(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")}

TABLES = ["provenTxs", "provenTxReqs", "outputBaskets", "transactions",
          "commissions", "outputs", "outputTags", "outputTagMaps", "txLabels",
          "txLabelMaps", "certificates", "certificateFields", "syncStates"]

# SS8 sort tuples, in pin order.  The bool marks a string key.
SORT_KEYS = {
    "provenTxs": (("provenTxId", False),),
    "provenTxReqs": (("provenTxReqId", False),),
    "outputBaskets": (("basketId", False),),
    "transactions": (("transactionId", False),),
    "commissions": (("commissionId", False),),
    "outputs": (("outputId", False),),
    "outputTags": (("outputTagId", False),),
    "outputTagMaps": (("outputId", False), ("outputTagId", False)),
    "txLabels": (("txLabelId", False),),
    "txLabelMaps": (("transactionId", False), ("txLabelId", False)),
    "certificates": (("certificateId", False),),
    "certificateFields": (("certificateId", False), ("fieldName", True)),
    "syncStates": (("syncStateId", False),),
}

SYNC_ENTITIES = ["provenTx", "outputBasket", "transaction", "provenTxReq",
                 "txLabel", "txLabelMap", "output", "outputTag", "outputTagMap",
                 "certificate", "certificateField", "commission"]


# =============================================================================
# Independent oracle: strict JSON text -> BRC-38 checks -> tag
# =============================================================================

class Reject(Exception):
    def __init__(self, tag):
        super().__init__(tag)
        self.tag = tag


def is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def ts_ok(v):
    if not isinstance(v, str) or not TS_RE.match(v):
        return False
    try:
        datetime.strptime(v, "%Y-%m-%dT%H:%M:%S.%fZ")
    except ValueError:
        return False
    return True


def b64_ok(v):
    """RFC 4648 SS4 standard alphabet, padding required, no whitespace."""
    if not isinstance(v, str) or len(v) % 4 != 0:
        return False
    if not re.fullmatch(r"[A-Za-z0-9+/]*(?:={0,2})", v):
        return False
    body = v.rstrip("=")
    pad = len(v) - len(body)
    if pad > 2:
        return False
    if pad == 1 and len(body) % 4 != 3:
        return False
    if pad == 2 and len(body) % 4 != 2:
        return False
    if pad and body:
        last = B64VAL[body[-1]]
        if pad == 1 and last % 4 != 0:
            return False
        if pad == 2 and last % 16 != 0:
            return False
    return True


def parse_strict(text):
    if isinstance(text, bytes):
        text = text.decode("utf-8")  # strict; invalid UTF-8 -> UnicodeDecodeError
    return jcs_parse(text)


def int_domain_ok(v):
    if isinstance(v, dict):
        return all(int_domain_ok(x) for x in v.values())
    if isinstance(v, list):
        return all(int_domain_ok(x) for x in v)
    if is_int(v):
        return abs(v) <= MAX_SAFE
    return True


def load_inventory():
    inv = json.loads((HERE / "inventory.json").read_text(encoding="utf-8"))
    schema = {}
    for e in inv["entries"]:
        schema.setdefault(e["table"], []).append((e["field"], e["kind"], e["optionality"]))
    return schema


ROW_SCHEMA = load_inventory()


def specs_of(table):
    return ROW_SCHEMA.get(table, [])


def kind_ok(kind, v):
    if kind == "int":
        return is_int(v)
    if kind == "string":
        return isinstance(v, str)
    if kind == "bool":
        return isinstance(v, bool)
    if kind == "timestamp":
        return ts_ok(v)
    if kind == "base64":
        return b64_ok(v)
    if kind == "history":
        if not isinstance(v, dict) or not isinstance(v.get("notes"), list):
            return False
        for note in v["notes"]:
            if not isinstance(note, dict):
                return False
            if not ts_ok(note.get("when")) or not isinstance(note.get("what"), str):
                return False
        return True
    if kind == "notify":
        if not isinstance(v, dict) or not isinstance(v.get("transactionIds"), list):
            return False
        return all(is_int(x) for x in v["transactionIds"])
    if kind == "syncMap":
        return isinstance(v, dict)          # inner shape is exemplified only
    if kind == "error":
        if not isinstance(v, dict):
            return False
        if not isinstance(v.get("code"), str) or not isinstance(v.get("description"), str):
            return False
        return "stack" not in v or isinstance(v["stack"], str)
    if kind == "object":
        return isinstance(v, dict)
    if kind == "array":
        return isinstance(v, list)
    if kind == "array<int>":
        return isinstance(v, list) and all(is_int(x) for x in v)
    raise AssertionError(f"unknown kind {kind}")


def check_members(table, obj):
    for k, v in obj.items():
        spec = next((s for s in specs_of(table) if s[0] == k), None)
        if spec is None:
            continue                       # pin defines no closed row schema
        if not kind_ok(spec[1], v):
            raise Reject("WrongType")


def check_required(table, obj):
    for field, _kind, opt in specs_of(table):
        if opt == "required" and "." not in field and field not in obj:
            raise Reject("MissingKey")


def walk_secrets(v):
    if isinstance(v, dict):
        for k, x in v.items():
            if any(m in k.lower() for m in SECRET_MARKERS):
                raise Reject("SecretLikeField")
            walk_secrets(x)
    elif isinstance(v, list):
        for x in v:
            walk_secrets(x)


def pk_tuple(row, table):
    return tuple(row[k] for k, _s in SORT_KEYS[table])


def check_singleton(table, obj):
    """SS4 singleton: a missing required member is a bad document; a present
    member with the wrong JSON type is a type defect."""
    for field, _kind, opt in specs_of(table):
        if opt == "required" and field not in obj:
            raise Reject("BadDocument")
    check_members(table, obj)


def walk_timestamps(v):
    """SS5.1 applies to every timestamp-named member, typed or not."""
    if isinstance(v, dict):
        for k, x in v.items():
            if k in ("created_at", "updated_at", "when") and not ts_ok(x):
                raise Reject("BadTimestamp")
            walk_timestamps(x)
    elif isinstance(v, list):
        for x in v:
            walk_timestamps(x)


def check_document(doc):
    if not isinstance(doc, dict):
        raise Reject("BadDocument")
    if not int_domain_ok(doc):
        raise Reject("BadDocument")
    # ---- SS4 header
    if doc.get("brc") != 38 or isinstance(doc.get("brc"), bool):
        raise Reject("BadExportHeader")
    if doc.get("title") != "User Wallet Data Format":
        raise Reject("BadExportHeader")
    if doc.get("formatVersion") != 1 or isinstance(doc.get("formatVersion"), bool):
        raise Reject("BadExportHeader")
    # ---- SS4/SS5.1 exportedAt
    if "exportedAt" not in doc or not ts_ok(doc["exportedAt"]):
        raise Reject("BadTimestamp")
    # ---- SS4 sourceStorage singleton
    ss = doc.get("sourceStorage")
    if not isinstance(ss, dict):
        raise Reject("BadDocument")
    check_singleton("sourceStorage", ss)
    # ---- SS4/SS6.1/SS7.1 user singleton
    user = doc.get("user")
    if not isinstance(user, dict) or "userId" not in user:
        raise Reject("BadDocument")
    check_singleton("user", user)
    # ---- SS4 tables
    tables = doc.get("tables")
    if not isinstance(tables, dict):
        raise Reject("MissingTable")
    for name in TABLES:
        if name not in tables or not isinstance(tables[name], list):
            raise Reject("MissingTable")
    for name in tables:
        if name not in TABLES:
            raise Reject("UnknownTable")
    # ---- SS7 row forms
    for name in TABLES:
        for row in tables[name]:
            if not isinstance(row, dict):
                raise Reject("WrongType")
            check_members(name, row)
            check_required(name, row)
    # ---- SS5.1 timestamp walk over anything the row schemas did not type
    walk_timestamps(doc)
    # ---- secret-like exclusion (local policy)
    walk_secrets(doc)
    # ---- SS8 identity and order
    for name in TABLES:
        seen = set()
        prev = None
        for row in tables[name]:
            key = pk_tuple(row, name)
            if key in seen:
                raise Reject("DuplicateIdentity")
            seen.add(key)
            if prev is not None and key < prev:
                raise Reject("UnsortedTable")
            prev = key
    # ---- SS6.2/SS9 userId agreement
    uid = user["userId"]
    for name in TABLES:
        for row in tables[name]:
            if "userId" in row and row["userId"] != uid:
                raise Reject("UserMismatch")
    # ---- SS9 foreign-key closure (the pin's minimum list)
    tx = {k[0] for k in (pk_tuple(r, "transactions") for r in tables["transactions"])}
    label = {k[0] for k in (pk_tuple(r, "txLabels") for r in tables["txLabels"])}
    tag = {k[0] for k in (pk_tuple(r, "outputTags") for r in tables["outputTags"])}
    out = {k[0] for k in (pk_tuple(r, "outputs") for r in tables["outputs"])}
    cert = {k[0] for k in (pk_tuple(r, "certificates") for r in tables["certificates"])}
    for row in tables["outputs"]:
        if row["transactionId"] not in tx:
            raise Reject("DanglingReference")
    for row in tables["commissions"]:
        if row["transactionId"] not in tx:
            raise Reject("DanglingReference")
    for row in tables["txLabelMaps"]:
        if row["txLabelId"] not in label or row["transactionId"] not in tx:
            raise Reject("DanglingReference")
    for row in tables["outputTagMaps"]:
        if row["outputTagId"] not in tag or row["outputId"] not in out:
            raise Reject("DanglingReference")
    for row in tables["certificateFields"]:
        if row["certificateId"] not in cert:
            raise Reject("DanglingReference")


def oracle_validate(doc=None, text=None):
    try:
        d = parse_strict(text) if text is not None else doc
    except (JcsError, UnicodeDecodeError, ValueError):
        return "Fail:BadDocument"
    try:
        check_document(d)
    except Reject as e:
        return "Fail:" + e.tag
    return "ok"


def sort_tables(doc):
    if not isinstance(doc, dict):
        raise Reject("BadDocument")
    tables = doc.get("tables")
    if not isinstance(tables, dict):
        raise Reject("MissingTable")
    out = copy.deepcopy(doc)
    for name, keys in SORT_KEYS.items():
        rows = tables.get(name)
        if not isinstance(rows, list):
            raise Reject("MissingTable")
        for row in rows:
            if not isinstance(row, dict):
                raise Reject("WrongType")
            for k, is_str in keys:
                v = row.get(k)
                if is_str:
                    if not isinstance(v, str):
                        raise Reject("MissingKey")
                elif not is_int(v):
                    raise Reject("MissingKey")
        out["tables"][name] = sorted(rows, key=lambda r: tuple(r[k] for k, _s in keys))
    return out


def oracle_canonical(doc=None, text=None):
    try:
        d = parse_strict(text) if text is not None else doc
    except (JcsError, UnicodeDecodeError, ValueError):
        return "Fail:BadDocument"
    try:
        return "ok:" + canon(sort_tables(d))
    except Reject as e:
        return "Fail:" + e.tag
    except JcsError:
        return "Fail:BadDocument"


def oracle_validated(doc=None, text=None):
    v = oracle_validate(doc=doc, text=text)
    if v != "ok":
        return v
    return oracle_canonical(doc=doc, text=text)


ORACLES = {
    "validate_brc38": oracle_validate,
    "canonical_brc38": oracle_canonical,
    "validated_canonical_brc38": oracle_validated,
}


# =============================================================================
# Raw JSON rendering (allows deliberately malformed lexemes in one place)
# =============================================================================

class Raw(str):
    """A pre-rendered JSON fragment inserted verbatim."""


def render(v):
    if isinstance(v, Raw):
        return str(v)
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if is_int(v):
        return str(v)
    if isinstance(v, str):
        return _escape(v)
    if isinstance(v, list):
        return "[" + ",".join(render(x) for x in v) + "]"
    if isinstance(v, dict):
        keys = sorted(v, key=lambda k: k.encode("utf-16-be", "surrogatepass"))
        return "{" + ",".join(_escape(k) + ":" + render(v[k]) for k in keys) + "}"
    raise ValueError(f"cannot render {type(v)}")


def bytes_hex(text):
    data = text if isinstance(text, bytes) else text.encode("utf-8")
    return data.hex()


# =============================================================================
# Independently authored valid document pieces (from SS7 examples)
# =============================================================================

def source_storage():
    return {"created_at": TS, "updated_at": TS,
            "storageIdentityKey": "02" + "88" * 32,
            "storageName": "Primary Wallet Storage", "chain": "main",
            "dbtype": "SQLite", "maxOutputScript": 1024}


def user_row():
    return {"created_at": TS, "updated_at": TS, "userId": 1,
            "identityKey": "02" + "11" * 32, "activeStorage": "02" + "22" * 32}


def proven_tx_row():
    return {"created_at": TS, "updated_at": TS, "provenTxId": 7,
            "txid": "aa" * 32, "height": 900000, "index": 12,
            "merklePath": "TWVya2xlUGF0aA==", "rawTx": "cmF3VHg=",
            "blockHash": "bb" * 32, "merkleRoot": "cc" * 32}


def proven_tx_req_row():
    return {"created_at": TS, "updated_at": TS, "provenTxReqId": 8,
            "provenTxId": 7, "status": "completed", "attempts": 2,
            "notified": True, "txid": "aa" * 32, "batch": "abc123",
            "history": {"notes": [{"when": TS, "what": "sent"}]},
            "notify": {"transactionIds": [42]},
            "rawTx": "cmF3VHg=", "inputBEEF": "aW5wdXQ="}


def basket_row():
    return {"created_at": TS, "updated_at": TS, "basketId": 2, "userId": 1,
            "name": "default", "numberOfDesiredUTXOs": 32,
            "minimumDesiredUTXOValue": 1000, "isDeleted": False}


def tx_row():
    return {"created_at": TS, "updated_at": TS, "transactionId": 42,
            "userId": 1, "provenTxId": 7, "status": "completed",
            "reference": "cmVm", "isOutgoing": True, "satoshis": 1234,
            "description": "Payment", "version": 1, "lockTime": 0,
            "txid": "dd" * 32, "inputBEEF": "aW5wdXQ=", "rawTx": "cmF3VHg="}


def commission_row():
    return {"created_at": TS, "updated_at": TS, "commissionId": 3,
            "userId": 1, "transactionId": 42, "satoshis": 5,
            "keyOffset": "offset", "isRedeemed": False,
            "lockingScript": "bG9jaw=="}


def output_row():
    return {"created_at": TS, "updated_at": TS, "outputId": 11, "userId": 1,
            "transactionId": 42, "basketId": 2, "spendable": True,
            "change": False, "outputDescription": "payment output", "vout": 0,
            "satoshis": 1234, "providedBy": "you", "purpose": "payment",
            "type": "P2PKH", "txid": "dd" * 32,
            "senderIdentityKey": "02" + "33" * 32,
            "derivationPrefix": "cHJl", "derivationSuffix": "c3Vm",
            "customInstructions": "optional", "spentBy": 99,
            "sequenceNumber": 0, "spendingDescription": "optional",
            "scriptLength": 25, "scriptOffset": 0, "lockingScript": "bG9jaw=="}


def output_tag_row():
    return {"created_at": TS, "updated_at": TS, "outputTagId": 4,
            "userId": 1, "tag": "invoice", "isDeleted": False}


def output_tag_map_row():
    return {"created_at": TS, "updated_at": TS, "outputTagId": 4,
            "outputId": 11, "isDeleted": False}


def tx_label_row():
    return {"created_at": TS, "updated_at": TS, "txLabelId": 5, "userId": 1,
            "label": "expenses", "isDeleted": False}


def tx_label_map_row():
    return {"created_at": TS, "updated_at": TS, "txLabelId": 5,
            "transactionId": 42, "isDeleted": False}


def certificate_row():
    return {"created_at": TS, "updated_at": TS, "certificateId": 6,
            "userId": 1, "type": "dHlwZQ==", "serialNumber": "c2VyaWFs",
            "certifier": "02" + "44" * 32, "subject": "02" + "55" * 32,
            "verifier": "02" + "66" * 32,
            "revocationOutpoint": "ee" * 32 + ".0",
            "signature": "ff" * 32, "isDeleted": False}


def certificate_field_row():
    return {"created_at": TS, "updated_at": TS, "userId": 1,
            "certificateId": 6, "fieldName": "email",
            "fieldValue": "alice@example.com", "masterKey": "bWFzdGVy"}


def sync_map():
    return {name: {"entityName": name, "idMap": {}, "count": 0}
            for name in SYNC_ENTITIES}


def sync_state_row():
    return {"created_at": TS, "updated_at": TS, "syncStateId": 9, "userId": 1,
            "storageIdentityKey": "02" + "77" * 32,
            "storageName": "Backup Storage", "status": "success",
            "init": True, "refNum": "ref", "syncMap": sync_map(), "when": TS,
            "satoshis": 123456,
            "errorLocal": {"code": "example", "description": "example",
                           "stack": "optional"},
            "errorOther": {"code": "example", "description": "example"}}


def doc(**kw):
    d = {"brc": 38, "title": "User Wallet Data Format", "formatVersion": 1,
         "exportedAt": TS, "sourceStorage": source_storage(),
         "user": user_row(),
         "tables": {name: [] for name in TABLES}}
    if "tables" in kw:
        d["tables"] = kw.pop("tables")
    for k, v in kw.items():
        if isinstance(d["tables"], dict) and k in d["tables"]:
            d["tables"][k] = v
        elif k in ("brc", "title", "formatVersion", "exportedAt", "sourceStorage", "user"):
            d[k] = v
        else:
            raise KeyError(k)
    return d


def full_doc():
    return doc(provenTxs=[proven_tx_row()], provenTxReqs=[proven_tx_req_row()],
               outputBaskets=[basket_row()], transactions=[tx_row()],
               commissions=[commission_row()], outputs=[output_row()],
               outputTags=[output_tag_row()], outputTagMaps=[output_tag_map_row()],
               txLabels=[tx_label_row()], txLabelMaps=[tx_label_map_row()],
               certificates=[certificate_row()],
               certificateFields=[certificate_field_row()],
               syncStates=[sync_state_row()])


DEL = object()


def patch(row, **fields):
    r = copy.deepcopy(row)
    for k, v in fields.items():
        if v is DEL:
            r.pop(k, None)
        else:
            r[k] = v
    return r


# =============================================================================
# Fixture registration
# =============================================================================

ROWS = []
COUNTERS = {}


SECTION_OF_TABLE = {
    "user": "§7.1 lines 224-234", "provenTxs": "§7.2 lines 236-251",
    "provenTxReqs": "§7.3 lines 253-297", "outputBaskets": "§7.4 lines 298-311",
    "transactions": "§7.5 lines 313-333", "commissions": "§7.6 lines 335-349",
    "outputs": "§7.7 lines 351-381", "outputTags": "§7.8 lines 383-394",
    "outputTagMaps": "§7.9 lines 396-406", "txLabels": "§7.10 lines 408-419",
    "txLabelMaps": "§7.11 lines 421-431", "certificates": "§7.12 lines 433-450",
    "certificateFields": "§7.13 lines 452-464", "syncStates": "§7.14 lines 466-516",
}
ORACLE_OF_TAG = {
    "Fail:BadDocument": "§3/§4 JSON text or document shape",
    "Fail:BadExportHeader": "§4 header triple (brc/title/formatVersion)",
    "Fail:BadTimestamp": "§5.1 timestamp form",
    "Fail:MissingTable": "§4 tables must contain all 13 arrays",
    "Fail:UnknownTable": "§4/§6.5 closed tables set (monitor_events excluded)",
    "Fail:MissingKey": "required §7 row key absent",
    "Fail:DuplicateIdentity": "§8 primary-key uniqueness",
    "Fail:UnsortedTable": "§8 ascending order",
    "Fail:DanglingReference": "§9 reference closure",
    "Fail:SecretLikeField": "§1/§11 secret-like key exclusion (local marker policy)",
    "Fail:UserMismatch": "§6.2/§9 userId agreement",
    "Fail:WrongType": "§5/§7 field type or encoding",
    "ok": "conforming document",
}


def default_pin(docu):
    if not isinstance(docu, dict) or not isinstance(docu.get("tables"), dict):
        return "§4 lines 65-114"
    secs = [SECTION_OF_TABLE[t] for t in TABLES if docu["tables"].get(t)]
    return "; ".join(secs) if secs else "§4 lines 65-114"


def fx(group, slug, cap, docu=None, expected=None, oracle="", note="",
       pin="", status="ok", text=None, raw=None):
    n = COUNTERS.get(group, 0) + 1
    COUNTERS[group] = n
    rid = f"w9-{group.lower()}-{n:02d}-{slug}"
    if raw is not None:
        data = raw if isinstance(raw, bytes) else raw.encode("utf-8")
    elif text is not None:
        data = text.encode("utf-8")
    else:
        data = render(docu).encode("utf-8")
    if expected is None:
        expected = ORACLES[cap](doc=docu, text=text)
    if not oracle:
        oracle = ORACLE_OF_TAG.get(expected, "see note")
    if not pin:
        pin = default_pin(docu)
    ROWS.append({"id": rid, "group": group, "capability": cap, "status": status,
                 "input": {"bytes_hex": data.hex()},
                 "expected": {"value": expected},
                 "oracle": oracle, "note": note, "pin": pin})


def V(group, slug, d, oracle, note="", pin="", status="ok", text=None):
    fx(group, slug, "validate_brc38", docu=d, oracle=oracle, note=note,
       pin=pin, status=status, text=text)


def C(group, slug, d, oracle, note="", pin="", status="ok", text=None):
    fx(group, slug, "canonical_brc38", docu=d, oracle=oracle, note=note,
       pin=pin, status=status, text=text)


def VC(group, slug, d, oracle, note="", pin="", status="ok", text=None):
    fx(group, slug, "validated_canonical_brc38", docu=d, oracle=oracle,
       note=note, pin=pin, status=status, text=text)


# ----------------------------------------------------------------------- N09
def gen_n09():
    G = "N09"
    P4 = "§4 lines 65-114"
    P51 = "§5.1 lines 117-124"
    P54 = "§5.4 lines 162-165"
    V(G, "minimal-valid", doc(),
      "SS4 shape: header triple, exportedAt, sourceStorage settings row, one user, 13 empty tables",
      "smallest conforming document; every table present even if empty", P4)
    V(G, "full-valid", full_doc(),
      "SS4-SS9 over one row per table", "every portable row form populated", P4)
    V(G, "null-optional-row-field",
      doc(transactions=[tx_row()], outputs=[patch(output_row(), customInstructions=None)]),
      "SS5.4: absent MUST be omitted, never null; KStr sees JSON null",
      "explicit null is a present wrong-typed value, not an omission", P54 + "; §7.7 line 373")
    V(G, "null-error-local",
      doc(syncStates=[patch(sync_state_row(), errorLocal=None)]),
      "SS5.3: errorLocal is object-or-omitted; null is neither",
      "", "§5.3 lines 142-161")
    V(G, "omitted-optional-row-fields",
      doc(transactions=[tx_row()],
          outputs=[patch(output_row(), customInstructions=DEL, spendingDescription=DEL)]),
      "SS5.4: absent fields are legal", "", P54)
    V(G, "false-present", doc(outputTags=[output_tag_row()]),
      "SS5.4 only covers absence; false is a present value and must be kept",
      "isDeleted:false", "§7.8 line 392")
    V(G, "zero-present",
      doc(transactions=[tx_row()],
          outputs=[patch(output_row(), vout=0, satoshis=0, scriptLength=0, scriptOffset=0)]),
      "zero is a present value, distinct from omitted", "", "§7.7 lines 364-378")
    V(G, "empty-string-present",
      doc(transactions=[tx_row()],
          outputs=[patch(output_row(), outputDescription="", providedBy="", purpose="")]),
      "empty string is a present value, distinct from omitted", "", "§7.7 lines 363-367")

    d = doc()
    del d["exportedAt"]
    V(G, "ts-exported-at-absent", d, "SS4: exportedAt MUST be present", "structural absence", P4)
    V(G, "ts-exported-at-null", doc(exportedAt=None), "SS5.1: timestamp MUST be a string", "", P51)
    V(G, "ts-exported-at-no-millis", doc(exportedAt="2026-04-23T20:00:00Z"),
      "SS5.1 exact form requires .sss", "precision boundary: 0 fractional digits", P51)
    V(G, "ts-exported-at-one-frac", doc(exportedAt="2026-04-23T20:00:00.0Z"),
      "SS5.1 exact form requires exactly 3 fractional digits", "precision boundary: 1 digit", P51)
    V(G, "ts-exported-at-six-frac", doc(exportedAt="2026-04-23T20:00:00.000000Z"),
      "SS5.1 exact form requires exactly 3 fractional digits", "precision boundary: 6 digits", P51)
    V(G, "ts-exported-at-offset", doc(exportedAt="2026-04-23T20:00:00.000+00:00"),
      "SS5.1: offsets other than Z MUST NOT be used", "", P51)
    V(G, "ts-exported-at-lower-z", doc(exportedAt="2026-04-23T20:00:00.000z"),
      "SS5.1 exact form ends in uppercase Z", "", P51)
    V(G, "ts-exported-at-space", doc(exportedAt="2026-04-23 20:00:00.000Z"),
      "SS5.1 exact form uses T", "", P51)
    V(G, "ts-exported-at-leap-valid", doc(exportedAt="2024-02-29T20:00:00.000Z"),
      "calendar-valid leap day", "2024 is a leap year", P51)
    V(G, "ts-exported-at-leap-invalid", doc(exportedAt="2023-02-29T20:00:00.000Z"),
      "calendar-invalid leap day", "2023 is not a leap year", P51)
    V(G, "ts-exported-at-feb30", doc(exportedAt="2026-02-30T20:00:00.000Z"),
      "calendar-invalid day for February", "", P51)
    V(G, "ts-exported-at-apr31", doc(exportedAt="2026-04-31T20:00:00.000Z"),
      "calendar-invalid day for April", "", P51)
    V(G, "ts-exported-at-month13", doc(exportedAt="2026-13-23T20:00:00.000Z"),
      "month outside 1-12", "", P51)
    V(G, "ts-exported-at-day00", doc(exportedAt="2026-04-00T20:00:00.000Z"),
      "day 00 is not a calendar day", "", P51)
    V(G, "ts-exported-at-hour24", doc(exportedAt="2026-04-23T24:00:00.000Z"),
      "hour outside 0-23", "", P51)
    V(G, "ts-exported-at-minute60", doc(exportedAt="2026-04-23T20:60:00.000Z"),
      "minute outside 0-59", "", P51)
    V(G, "ts-exported-at-second60", doc(exportedAt="2026-04-23T20:00:60.000Z"),
      "second outside 0-59 (no leap-second form in the pin)", "", P51)
    V(G, "ts-row-created-at-feb31",
      doc(transactions=[patch(tx_row(), created_at="2026-02-31T20:00:00.000Z")]),
      "row timestamp field is part of the row shape: malformed -> WrongType",
      "distinguishes row timestamps (WrongType) from exportedAt (BadTimestamp)",
      "§5.1 lines 117-124; §7.5 line 317")
    V(G, "ts-row-created-at-no-millis",
      doc(transactions=[patch(tx_row(), updated_at="2026-04-23T20:00:00Z")]),
      "row timestamp precision", "", "§5.1; §7.5 line 318")
    V(G, "ts-history-when-malformed",
      doc(provenTxReqs=[patch(proven_tx_req_row(), history={"notes": [{"when": "not-a-date", "what": "sent"}]})]),
      "history MUST conform to {notes:[{when: timestamp, what: string}]}",
      "", "§5.1; §7.3 lines 277-288")
    V(G, "number-max-safe",
      doc(transactions=[tx_row()], outputs=[patch(output_row(), satoshis=MAX_SAFE)]),
      "largest exactly representable JCS integer", "2^53-1 boundary", "§3 (RFC 8785)")
    V(G, "number-above-max-safe",
      doc(transactions=[tx_row()], outputs=[patch(output_row(), satoshis=Raw("9007199254740992"))]),
      "integer outside the exact JCS domain", "2^53 boundary rejected, never rounded",
      "§3 (RFC 8785)", text=render(doc(transactions=[tx_row()], outputs=[patch(output_row(), satoshis=Raw("9007199254740992"))])))
    V(G, "number-fraction",
      doc(transactions=[tx_row()], outputs=[patch(output_row(), satoshis=Raw("1.0"))]),
      "strict-number behavior: no fraction token", "", "§3 (RFC 8785)",
      text=render(doc(transactions=[tx_row()], outputs=[patch(output_row(), satoshis=Raw("1.0"))])))
    V(G, "number-exponent",
      doc(transactions=[tx_row()], outputs=[patch(output_row(), satoshis=Raw("1e3"))]),
      "strict-number behavior: no exponent token", "", "§3 (RFC 8785)",
      text=render(doc(transactions=[tx_row()], outputs=[patch(output_row(), satoshis=Raw("1e3"))])))
    V(G, "number-leading-zero",
      doc(transactions=[patch(tx_row(), lockTime=Raw("01"))]),
      "JSON number grammar forbids leading zeros", "", "§3 (RFC 8785)",
      text=render(doc(transactions=[patch(tx_row(), lockTime=Raw("01"))])))
    dup = render(doc(transactions=[tx_row()])).replace('"lockTime":0', '"lockTime":0,"lockTime":0', 1)
    fx(G, "duplicate-member", "validate_brc38", text=dup,
       oracle="exactly one member named lockTime", note="duplicate object member is a parse error",
       pin="§3 (RFC 8785) / §7.5 line 328")
    V(G, "neg-zero", doc(transactions=[patch(tx_row(), lockTime=Raw("-0"))]),
      "-0 is the integer zero; JCS serializes it as 0", "", "§3 (RFC 8785)",
      text=render(doc(transactions=[patch(tx_row(), lockTime=Raw("-0"))])))
    C(G, "canonical-neg-zero", doc(transactions=[patch(tx_row(), lockTime=Raw("-0"))]),
      "canonical form normalizes -0 to 0", "accepted input vs canonical output",
      "§3; §8", text=render(doc(transactions=[patch(tx_row(), lockTime=Raw("-0"))])))
    V(G, "doc-top-level-array", None, "top level MUST be the SS4 object", "",
      P4, text="[]")
    V(G, "header-brc-string", doc(brc="38"), "brc MUST equal 38 (integer)", "", "§4 line 107")
    V(G, "header-brc-39", doc(brc=39), "brc MUST equal 38", "", "§4 line 107")
    V(G, "header-title-wrong", doc(title="Wallet Data"), "title MUST equal the pin text", "", "§4 line 108")
    V(G, "header-version-2", doc(formatVersion=2), "formatVersion MUST equal 1", "", "§4 line 109")
    V(G, "header-version-float", doc(formatVersion=Raw("1.0")),
      "strict-number behavior at the header", "", "§4 line 109; §3",
      text=render(doc(formatVersion=Raw("1.0"))))
    V(G, "tables-absent", {k: v for k, v in doc().items() if k != "tables"},
      "SS4: tables MUST contain every array", "", "§4 line 113")
    V(G, "tables-array", doc(tables=[]), "tables must be an object", "", "§4 line 87")
    d = doc()
    del d["tables"]["outputs"]
    V(G, "tables-outputs-absent", d, "SS4: every listed array present even if empty", "", "§4 line 113")
    V(G, "tables-outputs-null", doc(outputs=None), "null is not an array", "", "§4 line 113")
    extra = doc()
    extra["tables"]["monitorEvents"] = []
    V(G, "tables-unknown-monitor-events", extra,
      "SS6.5: storage-global monitor_events MUST NOT be included", "", "§6.5 lines 212-219")
    d = doc()
    d["extraField"] = 1
    V(G, "top-level-unknown-member", d,
      "the pin does not close the top-level object beyond the required members",
      "AMBIGUITY: unknown top-level members are not forbidden explicitly", P4)
    V(G, "row-not-object", doc(outputs=[5]), "a table row must be the SS7 object form", "", "§7 lines 220-222")
    V(G, "duplicate-primary-key", doc(transactions=[tx_row(), tx_row()]),
      "two rows with the same transactionId", "identity, not order", "§8 line 524")
    V(G, "unsorted-table",
      doc(transactions=[patch(tx_row(), transactionId=43), tx_row()]),
      "rows must ascend by transactionId", "43 before 42", "§8 line 524")
    m = doc()
    m["user"]["note"] = "a/b"
    m["user"]["letter"] = "A"
    shuffled = {k: m[k] for k in reversed(list(m))}
    txt = json.dumps(shuffled, ensure_ascii=False, separators=(",", ":"))
    txt = txt.replace("a/b", "a\\/b").replace('"A"', '"\\u0041"')
    C(G, "canonical-member-order-and-escapes", m,
      "member order and escapes are re-rendered canonically",
      'input has \\/ and \\u0041 escapes plus reversed top-level members',
      "§3 lines 55-58", text=txt)
    C(G, "canonical-unsorted-sorts",
      doc(transactions=[patch(tx_row(), transactionId=43), tx_row()]),
      "canonical export SS8-sorts every table", "unsorted input, sorted output", "§8 lines 517-534")


# ----------------------------------------------------------------------- N10
def gen_n10():
    G = "N10"
    def od(**fields):
        return doc(transactions=[tx_row()], outputs=[patch(output_row(), **fields)])
    P52 = "§5.2 lines 125-141"
    cases = [
        ("provenTxs", "merklePath", ""),
        ("provenTxs", "rawTx", "QQ=="),
        ("provenTxReqs", "rawTx", "QUI="),
        ("provenTxReqs", "inputBEEF", "QUJD"),
        ("transactions", "inputBEEF", ""),
        ("transactions", "rawTx", "QQ=="),
        ("commissions", "lockingScript", "QUI="),
        ("outputs", "lockingScript", "QUJD"),
    ]
    makers = {
        "provenTxs": lambda f, v: doc(provenTxs=[patch(proven_tx_row(), **{f: v})]),
        "provenTxReqs": lambda f, v: doc(provenTxReqs=[patch(proven_tx_req_row(), **{f: v})]),
        "transactions": lambda f, v: doc(transactions=[patch(tx_row(), **{f: v})]),
        "commissions": lambda f, v: doc(transactions=[tx_row()],
                                        commissions=[patch(commission_row(), **{f: v})]),
        "outputs": lambda f, v: doc(transactions=[tx_row()],
                                    outputs=[patch(output_row(), **{f: v})]),
    }
    for table, field, value in cases:
        residue = len(value.rstrip("=")) * 3 // 4
        V(G, f"valid-{table}-{field}-{residue}bytes", makers[table](field, value),
          "SS5.2 standard padded base64", f"{residue}-byte residue", P52)
    all8 = doc(
        provenTxs=[patch(proven_tx_row(), merklePath="QQ==", rawTx="QUI=")],
        provenTxReqs=[patch(proven_tx_req_row(), rawTx="QUJD", inputBEEF="")],
        transactions=[patch(tx_row(), inputBEEF="QQ==", rawTx="QUI=")],
        commissions=[patch(commission_row(), lockingScript="QUJD")],
        outputs=[patch(output_row(), lockingScript="")])
    V(G, "valid-all-eight-fields", all8,
      "every SS5.2-listed field accepts a valid padded value", "0-3 byte residues across all eight", P52)
    C(G, "canonical-preserves-base64-text", all8,
      "canonical export must not re-encode binary fields", "text identical to input", P52)
    V(G, "missing-padding", od(lockingScript="QQ"),
      "SS5.2 requires padding", "", P52 + "; §7.7 line 379")
    V(G, "missing-padding-two", od(lockingScript="QUI"),
      "SS5.2 requires padding", "", P52)
    V(G, "excess-padding", od(lockingScript="QQ==="),
      "at most two '=' and only for the final quantum", "", P52)
    V(G, "padding-after-full-quantum", od(lockingScript="QUJD="),
      "no padding after a complete quantum", "", P52)
    V(G, "whitespace-inner", od(lockingScript="QQ =="),
      "SS5.2: no whitespace permitted", "", P52)
    V(G, "whitespace-leading", od(lockingScript=" QQ=="),
      "SS5.2: no whitespace permitted", "", P52)
    V(G, "whitespace-trailing", od(lockingScript="QQ== "),
      "SS5.2: no whitespace permitted", "", P52)
    V(G, "whitespace-newline", od(lockingScript="QQ==\n"),
      "SS5.2: no whitespace permitted", "", P52)
    V(G, "url-safe-alphabet", od(lockingScript="_-8="),
      "standard alphabet only (- and _ are the URL-safe alphabet)", "", P52)
    V(G, "standard-alphabet-plus-slash", od(lockingScript="+/8="),
      "standard alphabet includes + and /", "accepted-input control", P52)
    V(G, "malformed-placement", od(lockingScript="=QQ="),
      "'=' only as final padding", "", P52)
    V(G, "pad-in-middle", od(lockingScript="QQ=A"),
      "'=' only as final padding", "", P52)
    V(G, "single-char", od(lockingScript="A"),
      "length must be a multiple of four", "", P52)
    V(G, "non-canonical-trailing-bits", od(lockingScript="QR=="),
      "RFC 4648 canonical encoding: unused trailing bits are zero", "", P52)
    V(G, "invalid-alphabet-char", od(lockingScript="Q*=="),
      "character outside the base64 alphabet", "", P52)
    V(G, "padding-only", od(lockingScript="===="),
      "padding without data", "", P52)
    V(G, "non-binary-field-no-grammar", doc(transactions=[patch(tx_row(), txid="not-a-hex-txid!")]),
      "hex-shaped example values carry no mandated grammar", "accepted input", "§7.5 line 329")
    V(G, "hex-looking-value-is-valid-base64", od(lockingScript="deadbeef"),
      "the field is base64, not hex: 'deadbeef' is a valid base64 text",
      "accepted-input documentation", P52)
    V(G, "ss7-reference-valid", doc(transactions=[patch(tx_row(), reference="cmVm")]),
      "base64 shown in SS7 for reference", "SS5.2 does not list this field (pin ambiguity)", "§7.5 line 323")
    V(G, "ss7-reference-invalid", doc(transactions=[patch(tx_row(), reference="cmVm!")]),
      "base64 shown in SS7 for reference", "pin ambiguity: not in the SS5.2 list", "§7.5 line 323")
    V(G, "ss7-derivation-prefix-valid", doc(transactions=[tx_row()],
                                          outputs=[patch(output_row(), derivationPrefix="cHJl")]),
      "base64 shown in SS7 for derivationPrefix", "pin ambiguity: not in the SS5.2 list", "§7.7 line 371")
    V(G, "ss7-master-key-invalid", doc(certificates=[certificate_row()],
                                       certificateFields=[patch(certificate_field_row(), masterKey="x")]),
      "base64 shown in SS7 for masterKey", "pin ambiguity: not in the SS5.2 list", "§7.13 line 462")
    V(G, "ss7-certificate-type-invalid", doc(certificates=[patch(certificate_row(), type="!!")]),
      "base64 shown in SS7 for certificate.type", "pin ambiguity: not in the SS5.2 list", "§7.12 line 441")


# ----------------------------------------------------------------------- N11
def gen_n11():
    G = "N11"
    P53 = "§5.3 lines 142-161"
    base = lambda **kw: doc(provenTxReqs=[patch(proven_tx_req_row(), **kw)])
    sync = lambda **kw: doc(syncStates=[patch(sync_state_row(), **kw)])
    V(G, "history-empty", base(history={"notes": []}), "history object with empty notes", "", P53)
    V(G, "history-note", base(history={"notes": [{"when": TS, "what": "sent"}]}),
      "history notes entry conforms to {when, what}", "", "§7.3 lines 277-288")
    V(G, "history-note-extra-field",
      base(history={"notes": [{"when": TS, "what": "sent", "extra": 1}]}),
      "the stated shape is a lower bound; extra members are not forbidden",
      "AMBIGUITY: 'MUST conform to' could be read as exact", "§7.3 lines 277-288")
    V(G, "history-as-string", base(history='{"notes":[]}'),
      "SS5.3: decoded JSON value, never an embedded JSON string", "double encoding rejected", P53)
    V(G, "history-as-array", base(history=[]), "history portable form is an object", "", P53)
    V(G, "history-missing-notes", base(history={}), "history shape requires notes", "", "§7.3 line 281")
    V(G, "history-notes-not-array", base(history={"notes": {}}),
      "notes must be an array", "", "§7.3 line 281")
    V(G, "history-note-not-object", base(history={"notes": [5]}),
      "each note is an object", "", "§7.3 lines 282-286")
    V(G, "history-note-missing-what", base(history={"notes": [{"when": TS}]}),
      "each note carries what", "", "§7.3 line 284")
    V(G, "history-note-what-int", base(history={"notes": [{"when": TS, "what": 5}]}),
      "what is a string", "", "§7.3 line 284")
    V(G, "history-note-when-bad", base(history={"notes": [{"when": "not-a-date", "what": "sent"}]}),
      "when is a SS5.1 timestamp", "", "§5.1; §7.3 line 283")
    V(G, "history-absent", doc(provenTxReqs=[patch(proven_tx_req_row(), history=DEL)]),
      "history shape MUST conform, so the object is required", "", "§7.3 lines 266,277")
    V(G, "notify-empty", base(notify={"transactionIds": []}), "transactionIds array", "", "§7.3 line 294")
    V(G, "notify-element-string", base(notify={"transactionIds": ["1"]}),
      "transactionIds are integers", "", "§7.3 line 294")
    V(G, "notify-missing-ids", base(notify={}), "notify shape requires transactionIds", "", "§7.3 line 294")
    V(G, "notify-ids-not-array", base(notify={"transactionIds": 1}),
      "transactionIds is an array", "", "§7.3 line 294")
    V(G, "notify-absent", doc(provenTxReqs=[patch(proven_tx_req_row(), notify=DEL)]),
      "notify shape MUST conform, so the object is required", "", "§7.3 lines 269,290")
    V(G, "syncmap-full-example", sync(syncMap=sync_map()), "SS7.14 syncMap example", "", "§7.14 lines 479-492")
    V(G, "syncmap-empty-object", sync(syncMap={}),
      "syncMap portable form is an object; the inner shape is exemplified only",
      "AMBIGUITY: no normative inner shape", "§5.3 line 157")
    V(G, "syncmap-arbitrary-nested",
      sync(syncMap={"provenTx": {"weird": [1, {"x": True}]}}),
      "inner syncMap shape is not mandated", "accepted-input documentation", "§7.14 lines 479-492")
    V(G, "syncmap-as-string", sync(syncMap="{}"),
      "SS5.3: decoded value, never an embedded JSON string", "", P53)
    V(G, "syncmap-as-array", sync(syncMap=[]), "syncMap portable form is an object", "", P53)
    V(G, "syncmap-absent", doc(syncStates=[patch(sync_state_row(), syncMap=DEL)]),
      "syncMap is required by the SS5.3/S7.14 form", "", "§7.14 line 479")
    V(G, "error-local-valid", sync(errorLocal={"code": "x", "description": "y", "stack": "z"}),
      "sync error object conforms to {code, description, stack?}", "", "§7.14 lines 507-515")
    V(G, "error-local-absent", doc(syncStates=[patch(sync_state_row(), errorLocal=DEL)]),
      "errorLocal may be omitted", "", "§5.3 line 159")
    V(G, "error-local-empty", sync(errorLocal={}), "code and description are required", "", "§7.14 lines 507-515")
    V(G, "error-local-code-int", sync(errorLocal={"code": 1, "description": "y"}),
      "code is a string", "", "§7.14 line 511")
    V(G, "error-local-stack-int",
      sync(errorLocal={"code": "x", "description": "y", "stack": 1}),
      "stack is a string when present", "", "§7.14 line 513")
    V(G, "error-local-null", sync(errorLocal=None), "object or omitted, never null", "", "§5.3 line 159")
    V(G, "error-local-string", sync(errorLocal="oops"), "errorLocal is an object", "", "§5.3 line 159")
    V(G, "error-other-valid", doc(syncStates=[patch(sync_state_row(), errorOther={"code": "c", "description": "d"})]),
      "errorOther object without stack", "", "§7.14 line 500")
    VC(G, "canonical-escapes",
       doc(certificates=[certificate_row()],
           certificateFields=[patch(certificate_field_row(),
                                    fieldValue='a"b\\c\nd\te\x01fé')]),
       "canonical JCS escaping of quote, backslash, controls and non-ASCII",
       "", "§3 lines 55-58")
    weird_row = output_row()
    for k, v in [("\ufffd", 1), ("\U00010000", 2), ("z", 3), ("\u00e9", 4)]:
        weird_row[k] = v
    order_doc = doc(transactions=[tx_row()], outputs=[weird_row])
    C(G, "canonical-non-ascii-order", order_doc,
      "RFC 8785 orders members by UTF-16 code units, not code points",
      "UTF-16 order: z < é < U+10000 < U+FFFD; code-point order would put U+FFFD first",
      "§3 lines 55-58",
      text=json.dumps(order_doc, ensure_ascii=False, separators=(",", ":")))
    C(G, "canonical-no-double-encoding",
      doc(certificates=[certificate_row()],
          certificateFields=[patch(certificate_field_row(), fieldValue='{"a":1}')]),
      "a JSON-looking string stays a string; it is never decoded",
      "", P53)
    C(G, "canonical-newline-parity",
      doc(provenTxReqs=[patch(proven_tx_req_row(), history={"notes": [{"when": TS, "what": "line1\nline2"}]})]),
      "newline is escaped as \\n in canonical output", "", "§3 lines 55-58")


# ----------------------------------------------------------------------- N12
def gen_n12():
    G = "N12"
    P = "§7.1-7.3 lines 224-297"
    V(G, "user-valid", doc(), "SS7.1 user row", "", "§7.1 lines 224-234")
    V(G, "proven-tx-valid", doc(provenTxs=[proven_tx_row()]), "SS7.2 row", "", "§7.2 lines 236-251")
    V(G, "proven-tx-req-valid", doc(provenTxReqs=[proven_tx_req_row()]), "SS7.3 row", "", "§7.3 lines 253-297")
    V(G, "three-rows-valid", doc(provenTxs=[proven_tx_row()], provenTxReqs=[proven_tx_req_row()]),
      "all SS7.1-3 rows together", "", P)
    V(G, "active-storage-mismatch-preserved",
      doc(user=patch(user_row(), activeStorage="02" + "99" * 32)),
      "SS9: activeStorage MUST be preserved exactly even when it differs from sourceStorage",
      "not a rejection", "§9 line 551")
    V(G, "user-id-absent", doc(user={k: v for k, v in user_row().items() if k != "userId"}),
      "the singleton user row must carry userId", "", "§7.1 line 230")
    V(G, "user-id-string", doc(user=patch(user_row(), userId="1")),
      "type defect: userId is an integer", "user singleton", "§7.1 line 230",
      status="DISCREPANCY")
    V(G, "user-not-object", doc(user=[]),
      "SS4/SS6.1: user is exactly one exported user row", "", "§4 line 112")
    V(G, "user-absent", {k: v for k, v in doc().items() if k != "user"},
      "SS6.1: exactly one user row is required", "", "§6.1 lines 170-175")
    V(G, "secret-like-user-field", doc(user=patch(user_row(), rootKey="deadbeef")),
      "SS1 excludes root-key material; SS11 treats exports as sensitive",
      "local marker policy: 'rootKey'", "§1 lines 38-46; §11 lines 572-586")
    V(G, "source-storage-absent",
      {k: v for k, v in doc().items() if k != "sourceStorage"},
      "SS4: sourceStorage MUST contain the settings row", "", "§4 line 111")
    V(G, "source-storage-missing-key",
      doc(sourceStorage={k: v for k, v in source_storage().items() if k != "chain"}),
      "SS4: the settings row fields are required", "", "§4 lines 75-82")
    V(G, "user-identity-key-int", doc(user=patch(user_row(), identityKey=5)),
      "identityKey is a string", "", "§7.1 line 231")
    V(G, "user-created-at-bad", doc(user=patch(user_row(), created_at="bad")),
      "created_at is a SS5.1 timestamp", "", "§5.1; §7.1 line 228")
    V(G, "proven-tx-id-absent", doc(provenTxs=[patch(proven_tx_row(), provenTxId=DEL)]),
      "primary key required", "", "§7.2 line 242; §8 line 521")
    V(G, "proven-tx-id-string", doc(provenTxs=[patch(proven_tx_row(), provenTxId="7")]),
      "type defect on a primary key", "", "§7.2 line 242")
    V(G, "proven-tx-txid-int", doc(provenTxs=[patch(proven_tx_row(), txid=5)]),
      "txid is a string", "", "§7.2 line 243")
    V(G, "proven-tx-height-zero", doc(provenTxs=[patch(proven_tx_row(), height=0)]),
      "zero is a present value", "", "§7.2 line 244")
    V(G, "proven-tx-index-zero", doc(provenTxs=[patch(proven_tx_row(), index=0)]),
      "zero is a present value", "", "§7.2 line 245")
    V(G, "proven-tx-merkle-path-invalid", doc(provenTxs=[patch(proven_tx_row(), merklePath="!")]),
      "SS5.2 base64 grammar", "", "§5.2 line 135")
    V(G, "proven-tx-raw-tx-empty", doc(provenTxs=[patch(proven_tx_row(), rawTx="")]),
      "empty base64 is the zero-byte encoding", "AMBIGUITY: pin does not state empties are allowed", "§5.2 line 136")
    V(G, "proven-tx-req-history-absent",
      doc(provenTxReqs=[patch(proven_tx_req_row(), history=DEL)]),
      "history shape MUST conform", "", "§7.3 line 266")
    V(G, "proven-tx-req-notify-absent",
      doc(provenTxReqs=[patch(proven_tx_req_row(), notify=DEL)]),
      "notify shape MUST conform", "", "§7.3 line 269")
    V(G, "proven-tx-req-status-int",
      doc(provenTxReqs=[patch(proven_tx_req_row(), status=1)]),
      "status is a string", "", "§7.3 line 261")
    V(G, "proven-tx-req-attempts-zero",
      doc(provenTxReqs=[patch(proven_tx_req_row(), attempts=0)]),
      "zero is a present value", "", "§7.3 line 262")
    V(G, "proven-tx-req-attempts-negative",
      doc(provenTxReqs=[patch(proven_tx_req_row(), attempts=-1)]),
      "the pin states no range for attempts", "AMBIGUITY: negative accepted", "§7.3 line 262")
    V(G, "proven-tx-req-notified-false",
      doc(provenTxReqs=[patch(proven_tx_req_row(), notified=False)]),
      "false is a present value", "", "§7.3 line 263")
    V(G, "proven-tx-req-proven-tx-unresolved",
      doc(provenTxReqs=[patch(proven_tx_req_row(), provenTxId=999)]),
      "SS9 does not require provenTx closure", "optional unresolved reference", "§9 lines 535-552")
    V(G, "proven-tx-req-txid-not-equal",
      doc(transactions=[tx_row()],
          provenTxReqs=[patch(proven_tx_req_row(), txid="ff" * 32)]),
      "txid equality is a SS6.4 export-selection rule, not document integrity",
      "accepted; the importer cannot know the source rows", "§6.4 lines 203-211")
    V(G, "proven-tx-duplicate-id",
      doc(provenTxs=[proven_tx_row(), proven_tx_row()]), "", "", "§8 line 521")
    V(G, "proven-tx-unsorted",
      doc(provenTxs=[patch(proven_tx_row(), provenTxId=8), proven_tx_row()]), "", "", "§8 line 521")


# ----------------------------------------------------------------------- N13
def gen_n13():
    G = "N13"
    P = "§7.4-7.7 lines 298-381"
    linked = doc(outputBaskets=[basket_row()], transactions=[tx_row()],
                 commissions=[commission_row()], outputs=[output_row()])
    V(G, "linked-payment-valid", linked,
      "one payment connected to a basket, an output and a commissioning record",
      "output.transactionId and commission.transactionId resolve to tx 42", P)
    V(G, "basket-name-int", doc(outputBaskets=[patch(basket_row(), name=1)]), "", "", "§7.4 line 306")
    V(G, "basket-is-deleted-int", doc(outputBaskets=[patch(basket_row(), isDeleted=0)]),
      "isDeleted is a boolean, not 0", "", "§7.4 line 309")
    V(G, "basket-user-mismatch", doc(outputBaskets=[patch(basket_row(), userId=2)]),
      "SS6.2/SS9 user-owned row has another user", "", "§9 line 541")
    V(G, "basket-id-absent", doc(outputBaskets=[patch(basket_row(), basketId=DEL)]), "", "", "§8 line 523")
    V(G, "tx-id-absent", doc(transactions=[patch(tx_row(), transactionId=DEL)]), "", "", "§8 line 524")
    V(G, "tx-satoshis-negative", doc(transactions=[patch(tx_row(), satoshis=-1)]),
      "the pin states no range for satoshis", "AMBIGUITY: accepted", "§7.5 line 325")
    V(G, "tx-satoshis-max-safe", doc(transactions=[patch(tx_row(), satoshis=MAX_SAFE)]),
      "largest exact JCS integer", "boundary", "§7.5 line 325; §3")
    V(G, "tx-satoshis-above-max-safe",
      doc(transactions=[patch(tx_row(), satoshis=Raw("9007199254740992"))]),
      "integer outside the exact JCS domain", "boundary", "§7.5 line 325; §3",
      text=render(doc(transactions=[patch(tx_row(), satoshis=Raw("9007199254740992"))])))
    V(G, "tx-version-float", doc(transactions=[patch(tx_row(), version=Raw("1.0"))]),
      "strict-number behavior", "", "§7.5 line 327; §3",
      text=render(doc(transactions=[patch(tx_row(), version=Raw("1.0"))])))
    V(G, "tx-is-outgoing-int", doc(transactions=[patch(tx_row(), isOutgoing=1)]),
      "isOutgoing is a boolean", "", "§7.5 line 324")
    V(G, "tx-reference-invalid", doc(transactions=[patch(tx_row(), reference="!")]),
      "base64 shown in SS7", "pin ambiguity: not in the SS5.2 list", "§7.5 line 323")
    V(G, "tx-txid-int", doc(transactions=[patch(tx_row(), txid=5)]), "", "", "§7.5 line 329")
    V(G, "tx-description-empty", doc(transactions=[patch(tx_row(), description="")]),
      "empty string is a present value", "", "§7.5 line 326")
    V(G, "commission-key-offset-int", doc(transactions=[tx_row()],
                                          commissions=[patch(commission_row(), keyOffset=1)]),
      "", "", "§7.6 line 345")
    V(G, "commission-dangling-tx", doc(transactions=[tx_row()],
                                       commissions=[patch(commission_row(), transactionId=999)]),
      "SS9: commission.transactionId MUST reference an exported transaction",
      "production codec checks only outputs (FINDINGS)", "§9 line 544", status="DISCREPANCY")
    V(G, "commission-tx-absent", doc(transactions=[tx_row()],
                                     commissions=[patch(commission_row(), transactionId=DEL)]),
      "SS9 foreign key is structurally required", "", "§9 line 544")
    V(G, "commission-is-redeemed-false",
      doc(transactions=[tx_row()], commissions=[commission_row()]),
      "isRedeemed false is a present value", "", "§7.6 line 346")
    V(G, "output-valid", doc(transactions=[tx_row()], outputs=[output_row()]),
      "SS7.7 full row", "", "§7.7 lines 353-381")
    V(G, "output-spent-by-absent",
      doc(transactions=[tx_row()], outputs=[patch(output_row(), spentBy=DEL)]),
      "spentBy may be omitted", "", "§5.4; §7.7 line 374")
    V(G, "output-spent-by-unresolved",
      doc(transactions=[tx_row()], outputs=[patch(output_row(), spentBy=99)]),
      "spentBy is an intentionally unresolved optional reference", "", "§9 lines 535-552")
    V(G, "output-basket-unresolved",
      doc(transactions=[tx_row()], outputs=[patch(output_row(), basketId=999)]),
      "SS9 does not require basket closure", "optional unresolved reference", "§9 lines 535-552")
    V(G, "output-dangling-tx",
      doc(transactions=[tx_row()], outputs=[patch(output_row(), transactionId=999)]),
      "SS9: output.transactionId MUST resolve", "", "§9 line 543")
    V(G, "output-locking-script-invalid",
      doc(transactions=[tx_row()], outputs=[patch(output_row(), lockingScript="!")]),
      "SS5.2 base64 grammar", "", "§5.2 line 134")
    V(G, "output-derivation-prefix-valid",
      doc(transactions=[tx_row()], outputs=[patch(output_row(), derivationPrefix="cHJl")]),
      "base64 shown in SS7", "pin ambiguity: not in the SS5.2 list", "§7.7 line 371")
    V(G, "output-zero-boundaries",
      doc(transactions=[tx_row()],
          outputs=[patch(output_row(), vout=0, scriptLength=0, scriptOffset=0)]),
      "zero boundaries are present values", "", "§7.7 lines 364-378")
    V(G, "output-flags-inverted",
      doc(transactions=[tx_row()], outputs=[patch(output_row(), spendable=False, change=True)]),
      "boolean flags preserve arbitrary combinations", "", "§7.7 lines 361-362")


# ----------------------------------------------------------------------- N14
def gen_n14():
    G = "N14"
    P = "§7.8-7.11 lines 383-432"
    base = dict(transactions=[tx_row()], outputs=[output_row()],
                outputTags=[output_tag_row()], outputTagMaps=[output_tag_map_row()],
                txLabels=[tx_label_row()], txLabelMaps=[tx_label_map_row()])
    V(G, "all-four-rows-valid", doc(**base), "SS7.8-7.11 rows with resolvable maps", "", P)
    V(G, "same-numeric-id-different-tables",
      doc(transactions=[tx_row()], outputs=[output_row()],
          outputTags=[output_tag_row()], txLabels=[patch(tx_label_row(), txLabelId=4)],
          outputTagMaps=[output_tag_map_row()], txLabelMaps=[patch(tx_label_map_row(), txLabelId=4)]),
      "identities are per-table: id 4 in outputTags and txLabels is not a collision",
      "", "§8 lines 527-530")
    V(G, "duplicate-composite-output-tag-map",
      doc(transactions=[tx_row()], outputs=[output_row()], outputTags=[output_tag_row()],
          outputTagMaps=[output_tag_map_row(), output_tag_map_row()]),
      "composite identity (outputId, outputTagId) repeats", "", "§8 line 528")
    V(G, "duplicate-composite-tx-label-map",
      doc(transactions=[tx_row()], txLabels=[tx_label_row()],
          txLabelMaps=[tx_label_map_row(), tx_label_map_row()]),
      "composite identity (transactionId, txLabelId) repeats", "", "§8 line 530")
    V(G, "output-tag-maps-unsorted",
      doc(transactions=[tx_row()], outputs=[output_row()],
          outputTags=[output_tag_row(), patch(output_tag_row(), outputTagId=5)],
          outputTagMaps=[patch(output_tag_map_row(), outputTagId=5), output_tag_map_row()]),
      "same outputId, tags must ascend", "5 before 4", "§8 line 528")
    V(G, "output-tag-maps-sorted",
      doc(transactions=[tx_row()], outputs=[output_row()],
          outputTags=[output_tag_row(), patch(output_tag_row(), outputTagId=5)],
          outputTagMaps=[output_tag_map_row(), patch(output_tag_map_row(), outputTagId=5)]),
      "same outputId, tags ascend", "", "§8 line 528")
    V(G, "output-tag-user-mismatch",
      doc(outputTags=[patch(output_tag_row(), userId=2)]),
      "user-owned row carries another user", "", "§9 line 541")
    V(G, "output-tag-map-dangling-output",
      doc(transactions=[tx_row()], outputs=[output_row()], outputTags=[output_tag_row()],
          outputTagMaps=[patch(output_tag_map_row(), outputId=999)]),
      "SS9: outputTagMap.outputId MUST reference an exported output",
      "production codec does not check map tables (FINDINGS)", "§9 line 548", status="DISCREPANCY")
    V(G, "output-tag-map-dangling-tag",
      doc(transactions=[tx_row()], outputs=[output_row()], outputTags=[output_tag_row()],
          outputTagMaps=[patch(output_tag_map_row(), outputTagId=999)]),
      "SS9: outputTagMap.outputTagId MUST reference an exported output tag",
      "production codec does not check map tables (FINDINGS)", "§9 line 547", status="DISCREPANCY")
    V(G, "tx-label-map-dangling-label",
      doc(transactions=[tx_row()], txLabels=[tx_label_row()],
          txLabelMaps=[patch(tx_label_map_row(), txLabelId=999)]),
      "SS9: txLabelMap.txLabelId MUST reference an exported label",
      "production codec does not check map tables (FINDINGS)", "§9 line 545", status="DISCREPANCY")
    V(G, "tx-label-map-dangling-tx",
      doc(transactions=[tx_row()], txLabels=[tx_label_row()],
          txLabelMaps=[patch(tx_label_map_row(), transactionId=999)]),
      "SS9: txLabelMap.transactionId MUST reference an exported transaction",
      "production codec does not check map tables (FINDINGS)", "§9 line 546", status="DISCREPANCY")
    V(G, "output-tag-map-tag-id-absent",
      doc(transactions=[tx_row()], outputs=[output_row()],
          outputTagMaps=[patch(output_tag_map_row(), outputTagId=DEL)]),
      "composite key member required", "", "§8 line 528")
    V(G, "output-tag-map-is-deleted-string",
      doc(transactions=[tx_row()], outputs=[output_row()], outputTags=[output_tag_row()],
          outputTagMaps=[patch(output_tag_map_row(), isDeleted="false")]),
      "isDeleted is a boolean", "", "§7.9 line 404")
    V(G, "tx-label-label-int", doc(txLabels=[patch(tx_label_row(), label=1)]), "", "", "§7.10 line 416")
    V(G, "output-tag-tombstone",
      doc(outputTags=[patch(output_tag_row(), isDeleted=True)]),
      "tombstones are preserved, not filtered", "", "§10 line 562")
    V(G, "tx-label-map-tombstone",
      doc(transactions=[tx_row()], txLabels=[tx_label_row()],
          txLabelMaps=[patch(tx_label_map_row(), isDeleted=True)]),
      "tombstones are preserved, not filtered", "", "§10 line 562")
    V(G, "tx-label-map-tx-absent",
      doc(transactions=[tx_row()], txLabels=[tx_label_row()],
          txLabelMaps=[patch(tx_label_map_row(), transactionId=DEL)]),
      "SS9 foreign key is structurally required", "", "§9 line 546")


# ----------------------------------------------------------------------- N15
def gen_n15():
    G = "N15"
    P = "§7.12-7.14 lines 433-516"
    V(G, "all-three-rows-valid",
      doc(certificates=[certificate_row()], certificateFields=[certificate_field_row()],
          syncStates=[sync_state_row()]),
      "SS7.12-7.14 rows", "", P)
    V(G, "revocation-outpoint-arbitrary",
      doc(certificates=[patch(certificate_row(), revocationOutpoint="not-an-outpoint")]),
      "the pin shows '<txid>.<vout>' but mandates no grammar",
      "accepted-input documentation", "§7.12 line 446")
    V(G, "revocation-outpoint-int",
      doc(certificates=[patch(certificate_row(), revocationOutpoint=1)]),
      "revocationOutpoint is a string", "", "§7.12 line 446")
    V(G, "certificate-type-invalid",
      doc(certificates=[patch(certificate_row(), type="!")]),
      "base64 shown in SS7", "pin ambiguity: not in the SS5.2 list", "§7.12 line 441")
    V(G, "certificate-signature-empty",
      doc(certificates=[patch(certificate_row(), signature="")]),
      "hex is only an example; empty string is a string", "accepted", "§7.12 line 447")
    V(G, "certificate-field-duplicate",
      doc(certificates=[certificate_row()],
          certificateFields=[certificate_field_row(), certificate_field_row()]),
      "composite identity (certificateId, fieldName) repeats", "", "§8 line 532")
    V(G, "certificate-field-unsorted",
      doc(certificates=[certificate_row()],
          certificateFields=[patch(certificate_field_row(), fieldName="zeta"),
                             patch(certificate_field_row(), fieldName="alpha")]),
      "fields of one certificate sort by fieldName", "", "§8 line 532")
    V(G, "certificate-field-two-names",
      doc(certificates=[certificate_row()],
          certificateFields=[certificate_field_row(),
                             patch(certificate_field_row(), fieldName="phone")]),
      "distinct fieldName is a distinct identity", "", "§8 line 532")
    V(G, "certificate-field-dangling-cert",
      doc(certificates=[certificate_row()],
          certificateFields=[patch(certificate_field_row(), certificateId=999)]),
      "SS9: certificateField.certificateId MUST reference an exported certificate",
      "production codec does not check certificateFields (FINDINGS)",
      "§9 line 549", status="DISCREPANCY")
    V(G, "master-key-invalid",
      doc(certificates=[certificate_row()],
          certificateFields=[patch(certificate_field_row(), masterKey="!")]),
      "base64 shown in SS7", "pin ambiguity: not in the SS5.2 list", "§7.13 line 462")
    V(G, "field-value-json-looking",
      doc(certificates=[certificate_row()],
          certificateFields=[patch(certificate_field_row(), fieldValue='{"a":1}')]),
      "fieldValue is an opaque string, never decoded", "", "§7.13 line 461")
    V(G, "sync-state-valid", doc(syncStates=[sync_state_row()]), "", "", "§7.14 lines 466-516")
    V(G, "sync-state-errors-absent",
      doc(syncStates=[patch(sync_state_row(), errorLocal=DEL, errorOther=DEL)]),
      "both errors may be omitted", "", "§5.3 lines 159-160")
    V(G, "sync-state-error-local-empty",
      doc(syncStates=[patch(sync_state_row(), errorLocal={})]), "", "", "§7.14 lines 507-515")
    V(G, "sync-state-syncmap-absent",
      doc(syncStates=[patch(sync_state_row(), syncMap=DEL)]), "", "", "§7.14 line 479")
    V(G, "sync-state-syncmap-string",
      doc(syncStates=[patch(sync_state_row(), syncMap="{}")]), "", "", "§5.3 line 157")
    V(G, "sync-state-status-int",
      doc(syncStates=[patch(sync_state_row(), status=1)]), "", "", "§7.14 line 476")
    V(G, "sync-state-init-false",
      doc(syncStates=[patch(sync_state_row(), init=False)]),
      "false is a present value", "", "§7.14 line 477")
    V(G, "sync-state-satoshis-zero",
      doc(syncStates=[patch(sync_state_row(), satoshis=0)]),
      "zero is a present value", "", "§7.14 line 494")
    V(G, "sync-state-when-malformed",
      doc(syncStates=[patch(sync_state_row(), when="bad")]), "", "", "§5.1; §7.14 line 493")
    V(G, "sync-state-error-local-null",
      doc(syncStates=[patch(sync_state_row(), errorLocal=None)]), "", "", "§5.3 line 159")
    V(G, "sync-state-duplicate-id",
      doc(syncStates=[sync_state_row(), sync_state_row()]), "", "", "§8 line 533")
    V(G, "sync-state-error-other-stack",
      doc(syncStates=[patch(sync_state_row(), errorOther={"code": "c", "description": "d", "stack": "s"})]),
      "", "", "§7.14 lines 507-515")
    V(G, "sync-state-error-stack-int",
      doc(syncStates=[patch(sync_state_row(), errorLocal={"code": "c", "description": "d", "stack": 1})]),
      "", "", "§7.14 line 513")
    inactive = patch(sync_state_row(), status="error", init=False,
                     syncMap={name: {"entityName": name, "idMap": {"1": 2}, "count": 3}
                              for name in SYNC_ENTITIES},
                     errorLocal={"code": "e", "description": "d", "stack": "s"},
                     errorOther={"code": "e2", "description": "d2"})
    V(G, "sync-state-inactive-preserved", doc(syncStates=[inactive]),
      "operational values are parsed and preserved, never auto-activated",
      "", "§10 lines 565-571")
    VC(G, "canonical-inactive-preserved", doc(syncStates=[inactive]),
      "canonical output keeps status/init/syncMap/error values exactly",
      "", "§10 lines 565-571")


def generate():
    for fn in (gen_n09, gen_n10, gen_n11, gen_n12, gen_n13, gen_n14, gen_n15):
        fn()
    ids = [r["id"] for r in ROWS]
    assert len(ids) == len(set(ids)), "duplicate fixture ids"
    for r in ROWS:
        data = bytes.fromhex(r["input"]["bytes_hex"])
        value = r["expected"]["value"]
        if value == "ok":
            assert parse_strict(data) is not None, r["id"]
        if value.startswith("ok:"):
            text = value[3:]
            # the expected canonical text must itself be canonical JCS
            assert canon(jcs_parse(text)) == text, r["id"]
    return ROWS


def payload(rows):
    return ("\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n").encode("utf-8")


def main(argv=None):
    ap = argparse.ArgumentParser(description="BRC-38 field fixture oracle (N09-N15)")
    ap.add_argument("--check", nargs="?", const="__default__", metavar="PATH")
    ap.add_argument("--summary", action="store_true")
    args = ap.parse_args(argv)
    pin_sha = __import__("hashlib").sha256(PIN.read_bytes()).hexdigest()
    if pin_sha != PIN_SHA:
        print(f"gen_fixtures: pin sha256 {pin_sha} != expected {PIN_SHA}", file=sys.stderr)
        return 2
    rows = generate()
    if args.summary:
        counts = {}
        for r in rows:
            counts[r["group"]] = counts.get(r["group"], 0) + 1
        print(" ".join(f"{g}={counts.get(g, 0)}" for g in
                       ("N09", "N10", "N11", "N12", "N13", "N14", "N15")), f"total={len(rows)}")
        return 0
    data = payload(rows)
    if args.check is not None:
        target = HERE / "fixtures.jsonl" if args.check == "__default__" else Path(args.check)
        if not target.exists():
            print(f"gen_fixtures --check: MISSING {target}")
            return 2
        actual = target.read_bytes()
        if actual != data:
            want = data.split(b"\n")
            got = actual.split(b"\n")
            print(f"gen_fixtures --check: MISMATCH {target} "
                  f"(generated {len(data)} B / tracked {len(actual)} B)")
            for n, (w, g) in enumerate(zip(want, got), 1):
                if w != g:
                    print(f"  first differing line {n}:\n    generated: {w.decode('utf-8', 'replace')[:300]}"
                          f"\n    tracked  : {g.decode('utf-8', 'replace')[:300]}")
                    break
            else:
                print("  tracked file has extra/missing trailing lines")
            return 1
        print(f"gen_fixtures --check: OK {len(rows)} rows, {len(data)} bytes, "
              f"sha256={__import__('hashlib').sha256(data).hexdigest()}")
        return 0
    (HERE / "fixtures.jsonl").write_bytes(data)
    print(f"wrote {len(rows)} rows -> {HERE / 'fixtures.jsonl'} ({len(data)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
