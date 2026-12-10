#!/usr/bin/env python3
"""Retain shared difficulty fixtures from a contiguous mainnet BHA1 archive."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct


POW_LIMIT = (1 << 224) - 1
CASES = {
    "genesis-bootstrap-and-resume": (1, 3, [1, 2]),
    "first-epoch-cap": (2015, 2017, [1, 2]),
    "first-changed-epoch": (32255, 32257, [2, 1]),
    "august-2017-fork": (478558, 478560, [1, 2]),
    "emergency-difficulty": (478576, 478579, [1, 1, 2]),
    "cw144-activation": (504030, 504034, [2, 1, 2]),
    "cw144-steady-state": (504104, 504106, [1, 2]),
    "cw144-later-epoch-boundary": (506015, 506017, [1, 2]),
}


def block_id(header):
    return sha256(sha256(header).digest()).digest()


def target(bits):
    exponent = bits >> 24
    mantissa = bits & 0x7fffff
    if exponent < 3:
        return mantissa >> (8 * (3 - exponent))
    return mantissa << (8 * (exponent - 3))


def compact(value):
    size = (value.bit_length() + 7) // 8
    mantissa = value >> (8 * (size - 3)) if size >= 3 else value << (8 * (3 - size))
    if mantissa & 0x800000:
        size += 1
        mantissa >>= 8
    return size << 24 | mantissa


def clamp(value, minimum, maximum):
    return max(minimum, min(maximum, value))


def suitable(times, i):
    a, b, c = i - 2, i - 1, i
    if times[a] > times[c]:
        a, c = c, a
    if times[a] > times[b]:
        a, b = b, a
    if times[b] > times[c]:
        b, c = c, b
    return b


def expected_bits(height, times, bits, work):
    if height == 0:
        return 0x1d00ffff
    if height >= 504032:
        first = suitable(times, height - 145)
        last = suitable(times, height - 1)
        span = clamp(times[last] - times[first], 43200, 172800)
        rate = (work[last] - work[first]) * 600 // span
        return compact(min(POW_LIMIT, (1 << 256) // rate - 1))
    previous = bits[-1]
    if height % 2016 == 0:
        span = clamp(times[-1] - times[height - 2016], 302400, 4838400)
        return compact(min(POW_LIMIT, target(previous) * span // 1209600))
    if previous != 0x1d00ffff:
        recent = sorted(times[-11:])[5]
        older = sorted(times[-17:-6])[5]
        if recent - older >= 43200:
            prior_target = target(previous)
            return compact(min(POW_LIMIT, prior_target + prior_target // 4))
    return previous


def generate(archive):
    heights = {32255}
    for first, last, chunks in CASES.values():
        heights.add(first - 1)
        end = first - 1
        for size in chunks:
            end += size
            heights.add(end)
        assert end == last

    captured_states = {}
    captured_headers = {}
    times, bits, work = [], [], []
    previous = bytes(32)
    for segment in sorted(archive.glob("*.bha")):
        data = segment.read_bytes()
        start, count = struct.unpack_from("<QI", data, 4)
        assert data[:4] == b"BHA1" and start == len(times) and len(data) == 80 * (1 + count)
        for offset in range(80, len(data), 80):
            height = len(times)
            header = data[offset:offset + 80]
            timestamp, declared = struct.unpack_from("<II", header, 68)
            assert declared == expected_bits(height, times, bits, work), height
            assert header[4:36] == previous, height
            previous = block_id(header)
            expanded = target(declared)
            assert 0 < expanded <= POW_LIMIT and int.from_bytes(previous, "little") <= expanded, height
            times.append(timestamp)
            bits.append(declared)
            work.append((work[-1] if work else 0) + (1 << 256) // (expanded + 1))

            if height in heights:
                context = bytearray(struct.pack("<Q", height) + previous + work[-1].to_bytes(32, "big"))
                context.extend(struct.pack("<BI", 1, times[height - (height % 2016)]))
                for i in range(height, max(-1, height - 147), -1):
                    context.extend(struct.pack("<II", times[i], bits[i]))
                    context.extend(work[i].to_bytes(32, "big"))
                captured_states[height] = bytes(context)
            if any(first <= height <= last for first, last, _ in CASES.values()):
                captured_headers[height] = header
        assert previous == data[16:48] and work[-1].to_bytes(32, "big") == data[48:80], segment

    rows = []
    for name, (first, last, chunks) in CASES.items():
        prior = captured_states[first - 1] if first > 1 else b""
        offset = first
        calls = []
        for size in chunks:
            after = offset + size - 1
            calls.append({
                "headers": [captured_headers[h].hex() for h in range(offset, after + 1)],
                "status": "ok",
                "tip": captured_states[after][:72].hex(),
                "stateSha256": sha256(captured_states[after]).hexdigest(),
            })
            offset += size
        rows.append({"id": name, "prior": prior.hex(), "calls": calls})

    # The candidate is linked to Genesis and really satisfies its declared
    # target. It is rejected by the mainnet schedule before work is credited.
    easy = bytearray(captured_headers[1])
    struct.pack_into("<I", easy, 72, 0x207fffff)
    for nonce in range(1000):
        struct.pack_into("<I", easy, 76, nonce)
        if int.from_bytes(block_id(easy), "little") <= target(0x207fffff):
            break
    else:
        raise AssertionError("could not prepare easy-target negative control")
    rows.append({"id": "valid-declared-pow-wrong-mainnet-target", "prior": "", "calls": [
        {"headers": [easy.hex()], "status": "invalid-difficulty"},
    ]})

    # The block still has its valid real mainnet nBits and hash. Changing only
    # the supplied prior epoch timestamp changes the expected retarget result.
    altered = bytearray(captured_states[32255])
    struct.pack_into("<I", altered, 73, times[32255] - 302400)
    rows.append({"id": "valid-mainnet-pow-wrong-epoch-target", "prior": altered.hex(), "calls": [
        {"headers": [captured_headers[32256].hex()], "status": "invalid-difficulty"},
    ]})
    rows.append({"id": "short-cw144-history", "prior": captured_states[504031][:-40].hex(), "calls": [
        {"headers": [captured_headers[504032].hex()], "status": "invalid-format"},
    ]})
    broken = bytearray(captured_headers[1])
    broken[4] ^= 1
    rows.append({"id": "broken-link", "prior": "", "calls": [
        {"headers": [broken.hex()], "status": "invalid-receipt"},
    ]})
    weak = bytearray(captured_headers[1])
    struct.pack_into("<I", weak, 76, 0)
    assert int.from_bytes(block_id(weak), "little") > target(0x1d00ffff)
    rows.append({"id": "insufficient-work", "prior": "", "calls": [
        {"headers": [weak.hex()], "status": "crypto-invalid"},
    ]})

    return {
        "source": {
            "headers": "Mainnet 1sat-stack BHA1 export, checked by independent integer replay",
            "height": len(times) - 1,
            "tip": previous[::-1].hex(),
            "chainwork": f"{work[-1]:064x}",
            "rules": "Bitcoin SV Node GetNextWorkRequired in src/pow.cpp and mainnet src/chainparams.cpp",
        },
        "cases": rows,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    args = parser.parse_args()
    path = Path(__file__).with_name("mainnet-difficulty.json")
    path.write_text(json.dumps(generate(args.archive), indent=2) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
