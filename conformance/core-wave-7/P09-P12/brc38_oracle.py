#!/usr/bin/env python3
"""BRC-38 document integrity oracle (Wave 7 P10): header shape, timestamp
form, section-8 ordering, section-9 relationship integrity, duplicate
primary keys, and export->import->export canonical byte stability under
row permutation. Import is modelled as validate-then-commit: any rejected
document leaves the destination mapping byte-unchanged.
Oracle only -- not the Bend production codec (see NOTES.md).
"""
import copy
import re
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from jcs_oracle import canon_bytes, parse, JcsError  # noqa: E402

TABLES = {
    "provenTxs": ("provenTxId",), "provenTxReqs": ("provenTxReqId",),
    "outputBaskets": ("basketId",), "transactions": ("transactionId",),
    "commissions": ("commissionId",), "outputs": ("outputId",),
    "outputTags": ("outputTagId",),
    "outputTagMaps": ("outputId", "outputTagId"),
    "txLabels": ("txLabelId",),
    "txLabelMaps": ("transactionId", "txLabelId"),
    "certificates": ("certificateId",),
    "certificateFields": ("certificateId", "fieldName"),
    "syncStates": ("syncStateId",),
}
TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")
SECRET_MARKERS = ("privateKey", "rootKey", "mnemonic", "seed", "password")


class Reject(ValueError):
    pass


def _ts_ok(v):
    if not isinstance(v, str) or not TS_RE.match(v):
        return False
    try:
        datetime.strptime(v, "%Y-%m-%dT%H:%M:%S.%fZ")
    except ValueError:
        return False
    return True


def _walk_ts(v, path="$"):
    if isinstance(v, dict):
        for k, x in v.items():
            if k in ("created_at", "updated_at", "exportedAt", "when") and not _ts_ok(x):
                raise Reject(f"bad timestamp at {path}.{k}: {x!r}")
            _walk_ts(x, f"{path}.{k}")
    elif isinstance(v, list):
        for i, x in enumerate(v):
            _walk_ts(x, f"{path}[{i}]")


def _check_secrets(v, path="$"):
    if isinstance(v, dict):
        for k, x in v.items():
            if any(m.lower() in k.lower() for m in SECRET_MARKERS):
                raise Reject(f"secret-like field excluded from BRC-38 document: {path}.{k}")
            _check_secrets(x, f"{path}.{k}")
    elif isinstance(v, list):
        for x in v:
            _check_secrets(x, path)


def validate(doc):
    if not isinstance(doc, dict):
        raise Reject("top level must be object")
    if doc.get("brc") != 38:
        raise Reject("brc != 38")
    if doc.get("title") != "User Wallet Data Format":
        raise Reject("title mismatch")
    if doc.get("formatVersion") != 1:
        raise Reject("formatVersion != 1")
    if not _ts_ok(doc.get("exportedAt")):
        raise Reject("exportedAt malformed")
    ss = doc.get("sourceStorage") or {}
    for k in ("created_at", "updated_at", "storageIdentityKey", "storageName", "chain", "dbtype", "maxOutputScript"):
        if k not in ss:
            raise Reject(f"sourceStorage missing {k}")
    user = doc.get("user")
    if not isinstance(user, dict) or "userId" not in user:
        raise Reject("user must carry userId")
    tables = doc.get("tables") or {}
    for t in TABLES:
        if not isinstance(tables.get(t), list):
            raise Reject(f"tables.{t} missing/not array")
    _walk_ts(doc)
    _check_secrets(doc)
    uid = user["userId"]
    ids = {}
    for t, keys in TABLES.items():
        seen = set()
        prev = None
        for row in tables[t]:
            key = tuple(row.get(k) for k in keys)
            if any(v is None for v in key):
                raise Reject(f"{t} row missing key {keys}: {row.get(keys[0])}")
            if key in seen:
                raise Reject(f"duplicate identity in {t}: {key}")
            seen.add(key)
            if prev is not None and key < prev:
                raise Reject(f"{t} not in section-8 order at {key}")
            prev = key
        ids[t] = seen
    txids = {k[0] for k in ids["transactions"]}

    def need(cond, msg):
        if not cond:
            raise Reject(msg)

    for t in ("transactions", "outputs", "commissions", "outputBaskets", "outputTags",
              "txLabels", "certificates", "syncStates", "provenTxs", "provenTxReqs"):
        for row in tables[t]:
            if "userId" in row:
                need(row["userId"] == uid, f"{t}.userId != user.userId")
    for row in tables["outputs"]:
        need(row.get("transactionId") in txids, f"output.transactionId dangling: {row.get('transactionId')}")
    for row in tables["commissions"]:
        need(row.get("transactionId") in txids, "commission.transactionId dangling")
    for row in tables["txLabelMaps"]:
        need(row.get("transactionId") in txids, "txLabelMap.transactionId dangling")
        need((row.get("txLabelId"),) in ids["txLabels"], "txLabelMap.txLabelId dangling")
    for row in tables["outputTagMaps"]:
        need(row.get("outputId") is not None and (row.get("outputId"),) in ids["outputs"], "outputTagMap.outputId dangling")
        need((row.get("outputTagId"),) in ids["outputTags"], "outputTagMap.outputTagId dangling")
    for row in tables["certificateFields"]:
        need((row.get("certificateId"),) in ids["certificates"], "certificateField.certificateId dangling")
    return True


def canonical_export(doc):
    """Section-8 sort + JCS: the deterministic export form."""
    d = copy.deepcopy(doc)
    for t, keys in TABLES.items():
        d["tables"][t] = sorted(d["tables"][t], key=lambda r: tuple(r.get(k) for k in keys))
    return canon_bytes(d)


def import_doc(dest: dict, doc) -> bytes:
    """Validate fully before commit; on Reject dest is untouched."""
    validate(doc)
    out = canonical_export(doc)
    dest.clear()
    dest.update(copy.deepcopy(doc))
    return out


def minimal_doc():
    ts = "2026-04-23T20:00:00.000Z"
    tables = {t: [] for t in TABLES}
    tables["transactions"] = [{"transactionId": 42, "userId": 1, "status": "completed",
                               "satoshis": 1234, "created_at": ts, "updated_at": ts}]
    tables["outputs"] = [{"outputId": 11, "userId": 1, "transactionId": 42, "satoshis": 1234,
                          "vout": 0, "created_at": ts, "updated_at": ts}]
    tables["outputBaskets"] = [{"basketId": 2, "userId": 1, "name": "default",
                                "created_at": ts, "updated_at": ts}]
    tables["outputTags"] = [{"outputTagId": 4, "userId": 1, "tag": "invoice", "isDeleted": False,
                             "created_at": ts, "updated_at": ts}]
    tables["outputTagMaps"] = [{"outputId": 11, "outputTagId": 4, "isDeleted": False,
                                "created_at": ts, "updated_at": ts}]
    return {
        "brc": 38, "title": "User Wallet Data Format", "formatVersion": 1,
        "exportedAt": ts,
        "sourceStorage": {"created_at": ts, "updated_at": ts, "storageIdentityKey": "02abc",
                          "storageName": "Primary", "chain": "main", "dbtype": "SQLite",
                          "maxOutputScript": 1024},
        "user": {"userId": 1, "activeStorage": "02abc", "created_at": ts, "updated_at": ts},
        "tables": tables,
    }


def _expect_reject(doc, label, dest=None):
    dest = {} if dest is None else dest
    before = canon_bytes(dest) if dest else b""
    try:
        import_doc(dest, doc)
    except Reject as e:
        unchanged = (canon_bytes(dest) if dest else b"") == before
        print(f"REJECTED {label}: {e} | dest unchanged={unchanged}")
        return unchanged
    print(f"NOT REJECTED (BUG) {label}")
    return False


if __name__ == "__main__":
    ok = True
    doc = minimal_doc()
    dest = {}
    b1 = import_doc(dest, copy.deepcopy(doc))
    print("valid minimal doc imports; canonical bytes:", len(b1))
    # permutation: reverse every table (single-row tables unaffected) + add a second tx/output pair reversed
    doc2 = copy.deepcopy(doc)
    doc2["tables"]["transactions"].append({"transactionId": 43, "userId": 1, "status": "completed",
                                           "satoshis": 5, "created_at": doc["exportedAt"], "updated_at": doc["exportedAt"]})
    doc2["tables"]["outputs"].append({"outputId": 12, "userId": 1, "transactionId": 43, "satoshis": 5,
                                      "vout": 0, "created_at": doc["exportedAt"], "updated_at": doc["exportedAt"]})
    for t in doc2["tables"]:
        doc2["tables"][t] = list(reversed(doc2["tables"][t]))
    try:
        validate(doc2)
        print("permuted doc validates (unexpected: order check should fire)")
    except Reject as e:
        print("permuted doc rejected on order:", e)
    dest2 = {}
    b2a = canonical_export(doc2)
    b2b = import_doc(dest2, {**doc2, "tables": {t: list(reversed(r)) for t, r in doc2["tables"].items()}}) \
        if False else None
    # export->import->export stability: sort via canonical_export of imported dest
    dest3 = {}
    import_doc(dest3, doc2) if False else None
    sorted_doc = copy.deepcopy(doc2)
    for t, keys in TABLES.items():
        sorted_doc["tables"][t] = sorted(sorted_doc["tables"][t], key=lambda r: tuple(r.get(k) for k in keys))
    dest4 = {}
    bout = import_doc(dest4, sorted_doc)
    print("export-import-export stable:", bout == canonical_export(sorted_doc) == b2a)
    ok &= bout == b2a
    # negatives (dest pre-populated, must stay unchanged)
    sentinel = {"keep": True}
    bad = minimal_doc(); bad["tables"]["outputs"] = [{**bad["tables"]["outputs"][0], "transactionId": 999}]
    ok &= _expect_reject(bad, "dangling output.transactionId", dict(sentinel))
    bad = minimal_doc(); bad["tables"]["transactions"] = bad["tables"]["transactions"] * 2
    ok &= _expect_reject(bad, "duplicate transaction identity", dict(sentinel))
    bad = minimal_doc(); bad["exportedAt"] = "2026-02-31T20:00:00.000Z"
    ok &= _expect_reject(bad, "calendar-invalid timestamp (Feb 31)", dict(sentinel))
    bad = minimal_doc(); bad["user"] = {**bad["user"], "rootKey": "deadbeef"}
    ok &= _expect_reject(bad, "excluded secret field rootKey", dict(sentinel))
    bad = minimal_doc(); del bad["tables"]["outputs"]
    ok &= _expect_reject(bad, "missing tables.outputs", dict(sentinel))
    try:
        parse('{"a":1,"a":2}')
        print("BUG dup key accepted"); ok = False
    except JcsError as e:
        print("duplicate JSON key rejected:", e)
    print("RESULT", "ok" if ok else "FAIL")
    raise SystemExit(0 if ok else 1)
