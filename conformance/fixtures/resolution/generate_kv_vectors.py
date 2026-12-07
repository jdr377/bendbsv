"""BRC-35 BRC-42 key derivations and RFC6979 signatures for fixed test keys."""
from pathlib import Path
import hashlib
import json
import runpy

root = Path(__file__).resolve().parents[1]
o = runpy.run_path(str(root / "auth-real" / "generate_fixtures.py"))
scalar = (19).to_bytes(32, "big")
root_key = o["pub_sec"](scalar)
anyone = o["pub_sec"]((1).to_bytes(32, "big"))
key = "café"
plain = "value ☕"

def global_case(value, tags=None, protocol='[1,"kvstore"]', invoice_name='kvstore'):
    fields = [protocol.encode(), key.encode(), value, root_key]
    if tags is not None:
        fields.append(tags.encode())
    payload = b"".join(fields)
    invoice = f"1-{invoice_name}-{key}".encode()
    child = o["brc42_child_priv"](scalar, anyone, invoice)
    h = hashlib.sha256(payload).digest()
    d = int.from_bytes(child, "big")
    n = o["N"]
    k = o["rfc6979_k"](d, h)
    r = o["pt_mul"](k, o["G"])[0] % n
    s = ((int.from_bytes(h, "big") + r * d) * pow(k, -1, n)) % n
    der = o["der_int"](r) + o["der_int"](min(s, n - s))
    fields.append(bytes([48, len(der)]) + der)
    return {"fields": [entry.hex() for entry in fields], "lock": o["pub_sec"](child).hex()}

child = o["brc42_child_priv"](scalar, root_key, f"2-kv local-{key}".encode())
d = int.from_bytes(child, "big")
symmetric = o["pt_mul"]((d * d) % o["N"], o["G"])[0].to_bytes(32, "big")
vectors = {
    "globalTagged": global_case(plain.encode(), '["topic","☕"]'),
    "globalLegacy": global_case(plain.encode()),
    "globalAlternateJson": global_case(plain.encode(), protocol=r' [1 , "k\u0076store"] '),
    "globalEmpty": global_case(b"", '[]'),
    "globalBadValue": global_case(b"\xff"),
    "globalBadTags": global_case(plain.encode(), '[1]'),
    "local": {"private": scalar.hex(), "lock": o["pub_sec"](child).hex(), "symmetric_key": symmetric.hex(), "context": "kv local", "key": key, "value": plain},
}
target = Path(__file__).with_name("kv_vectors.json")
target.write_text(json.dumps(vectors, indent=2) + "\n", encoding="utf-8", newline="\n")
