"""Offline witnesses for bsv-av1e.10. Use an existing C/JS build on Linux/WSL."""
from hashlib import sha256, new
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def digest(data):
    return sha256(sha256(data).digest()).digest()


def le(value, size=4):
    return value.to_bytes(size, "little")


def short(data):
    assert len(data) < 253
    return bytes([len(data)]) + data


def vectors():
    manifest = json.loads((ROOT / "planning/brc-coverage.json").read_text())
    pins = {}
    for spec in manifest["standards"]:
        if spec["number"] in (12, 14, 16, 36, 44):
            raw = (ROOT / spec["path"]).read_bytes()
            assert spec["sha256"] in {sha256(v).hexdigest() for v in (raw, raw.replace(b"\r\n", b"\n"))}
            pins[spec["number"]] = raw.decode().splitlines()
    assert len(pins) == 5
    # BRC-12 asymmetric input ID, nontrivial LE fields, two outputs, boundary amounts.
    outpoint = bytes(range(32)) + le(0x04030201)
    inputs = outpoint + short(b"") + le(0xfedcba98)
    raw = le(2) + b"\x01" + inputs + b"\x02" + le(2100000000000000, 8) + short(b"\x51") + le(1, 8) + short(b"") + le(12)
    header = bytes.fromhex("e3e1f3e802bf0100") + digest(raw) + len(raw).to_bytes(4, "big")
    assert len(header) == 44
    # BRC-14's four examples must carry the same 20-byte hash.
    script = bytes.fromhex(pins[14][29])
    assert bytes.fromhex(pins[14][21].removeprefix("<Buffer ").removesuffix(">")) == script
    asm, sasm = pins[14][39], pins[14][47]
    assert script == bytes.fromhex("76a914" + asm.split()[2] + "88ac")
    assert sasm == asm.replace("OP_", "").lower()
    # BRC-16 Base58Check is over version || hash. Check both published examples.
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    for line, version in [(47, 0), (49, 111)]:
        addr = pins[16][line-1].split("`")[1]
        value = 0
        for char in addr:
            value = value * 58 + alphabet.index(char)
        decoded = value.to_bytes(25, "big")
        assert decoded[0] == version and decoded[-4:] == digest(decoded[:-4])[:4]
    # Reconstruct the forkID|ALL preimage independently of the consumer wrappers.
    fixture = ROOT / "conformance/fixtures/crypto/checksig.jsonl"
    ctx = next(x for x in map(json.loads, fixture.read_text().splitlines()) if x["id"] == "checksig-forkid-all-valid")
    pub, sig = map(bytes.fromhex, ctx["stack"])
    tx = ctx["context"]["tx"]
    lock = bytes.fromhex(ctx["context"]["script"])
    pkh = new("ripemd160", sha256(pub).digest()).digest()
    assert lock == b"\x76\xa9\x14" + pkh + b"\x88\xac"
    assert len(tx["inputs"]) == 1 and len(tx["outputs"]) == 2 and sig[-1] == 65
    prev = tx["inputs"][0]
    point = bytes.fromhex(prev["txid"]) + le(prev["vout"])
    seq = le(prev["sequence"])
    outs = b"".join(le(o["amount"], 8) + short(bytes.fromhex(o["script"])) for o in tx["outputs"])
    draft = le(tx["version"]) + b"\x01" + point + b"\x00" + seq + b"\x02" + outs + le(tx["locktime"])
    assert tx["source_satoshis"] == 100000
    preimage = (le(tx["version"]) + digest(point) + digest(seq) + point + short(lock)
                + le(100000, 8) + seq + digest(outs) + le(tx["locktime"]) + le(65))
    return dict(raw=raw, txid=digest(raw), point=outpoint, first=le(2100000000000000, 8),
                wide=raw[:47] + b"\xff"*8 + raw[55:],
                nonminimal=raw[:4] + bytes.fromhex("fd0100") + raw[5:],
                frame=header+raw, script=script, assembly=asm.encode(), sasm=sasm.encode(),
                lock=lock, pkh=pkh, draft=draft, pub=pub, sig=sig[:-1], sighash=digest(preimage),
                unlock=short(sig)+short(pub), wrong_pub=bytes([pub[0]^1])+pub[1:])


def main():
    prefix = Path(sys.argv[1]).resolve()
    js = prefix / "js/esm"
    c = prefix / "c"
    data = vectors()
    node = sys.argv[2] if len(sys.argv) > 2 else "node"
    def native(path):
        if node.endswith(".exe"):
            return subprocess.check_output(["wslpath", "-w", str(path)], text=True).strip()
        return str(path)
    wallet = [native(Path(sys.argv[3]).resolve())] if len(sys.argv) > 3 else []
    subprocess.run([node, native(HERE/"consumer.mjs"), native(js), *wallet],
                   input=json.dumps({k: v.hex() for k, v in data.items()}), text=True, check=True)
    with tempfile.TemporaryDirectory() as td:
        generated = Path(td)/"vectors.h"
        generated.write_text("".join(
            f'static const unsigned char {k}[] = {{' + ",".join(map(str, v)) + '};\n'
            for k, v in data.items() if k not in ("assembly", "sasm")))
        exe = Path(td)/"consumer"
        subprocess.run(["clang", "-std=c99", "-Wall", "-Wextra", "-Werror", "-I", td,
                        "-I", c/"include", HERE/"consumer.c", c/"lib/libbendbsv.a", "-pthread", "-o", exe], check=True)
        subprocess.run([exe, c/"libexec/bendbsv-worker", c/"libexec/bendbsv-wallet-worker"], check=True)


if __name__ == "__main__":
    main()
