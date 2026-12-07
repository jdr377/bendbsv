"""Independent BRC-42/BRC-3 SHIP/SLAP advertisement vectors."""
from pathlib import Path
import hashlib
import json
import runpy

root = Path(__file__).resolve().parents[1]
oracle = runpy.run_path(str(root / "auth-real" / "generate_fixtures.py"))
N, G = oracle["N"], oracle["G"]
point, public = oracle["pt_mul"], oracle["pub_sec"]
child_private, nonce, der_int = (oracle[name] for name in ("brc42_child_priv", "rfc6979_k", "der_int"))

secret = (7).to_bytes(32, "big")
identity = public(secret)
anyone = public((1).to_bytes(32, "big"))
base = b"https://overlay.example/host"

def row(tag, name, counterparty, key_id="1", url=base):
    protocol = {"SHIP": "service host interconnect", "SLAP": "service lookup availability"}[tag]
    invoice = f"2-{protocol}-{key_id}".encode("ascii")
    child = child_private(secret, identity if counterparty == "self" else anyone, invoice)
    digest = hashlib.sha256(tag.encode("ascii") + identity + url + name).digest()
    d = int.from_bytes(child, "big")
    k = nonce(d, digest)
    r = point(k, G)[0] % N
    s = ((int.from_bytes(digest, "big") + r * d) * pow(k, -1, N)) % N
    s = min(s, N - s)
    encoded = der_int(r) + der_int(s)
    return dict(tag=tag, identity=identity.hex(), url=url.decode("ascii"), name=name.decode("ascii"),
                child=public(child).hex(), signature=(bytes([0x30, len(encoded)]) + encoded).hex())

vectors = {
    "secret": secret.hex(),
    "shipSelf": row("SHIP", b"tm_coins", "self"),
    "slapSelf": row("SLAP", b"ls_coins", "self"),
    "shipAnyone": row("SHIP", b"tm_coins", "anyone"),
    "slapAnyone": row("SLAP", b"ls_coins", "anyone"),
    "wrongKeyId": row("SHIP", b"tm_coins", "anyone", key_id="2"),
    "localHttp": row("SHIP", b"tm_coins", "anyone", url=b"http://localhost:8080"),
    "ambiguous": row("SHIP", b"tm_atm_b", "anyone", url=b"https://overlay.example/"),
}
target = Path(__file__).with_name("discovery_vectors.json")
target.write_text(json.dumps(vectors, indent=2) + "\n", encoding="utf-8", newline="\n")
