#!/usr/bin/env python3
"""
Regenerate the block-frames contract corpus (bsv-plan-cat-block-frames).

  conformance/fixtures/block-frames/contract_fixtures.jsonl
  conformance/fixtures/block-frames/contract_fixtures.txt

Sources: BRC-143 (Subtree Data Frame Format), BRC-144 (Block Frame Format),
BRC-148 (Multicast Shard Domain Partitioning and the BEEF Object Plane, incl.
the per-domain Domains manifest descriptor section), with the BRC-139 successor
block layout reused by the descriptor. Expected values are pinned from the BRC
texts; frames are hand-built here; nothing is taken from the implementation
under test. All multi-byte frame integers are big-endian; the block header
Version/Timestamp/Bits/Nonce and the transaction bytes are little-endian and
are carried opaque. Hashes are non-palindromic where order is load-bearing.
Self-contained; pure stdlib.
"""

import hashlib
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))

SUBTREE_ROOT = bytes.fromhex("baadf498a00ca5a44d1c4d9d103b49017f53cd8cb2a70a9c67fc884ecdd622b5")
NODE_A = bytes([0xAA] * 32)
NODE_B = bytes([0xBB] * 32)
NODE_C = bytes([0xCC] * 32)
COINBASE_PLACEHOLDER = b"\xff" * 32
TXID = bytes([0x11] * 32)
SCRIPT_P2PKH = bytes([0x76, 0xA9, 0x14]) + bytes.fromhex("00112233445566778899aabbccddeeff00112233") + bytes([0x88, 0xAC])


def sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def raw_tx(value_sats: int = 100000000, out_script: bytes = SCRIPT_P2PKH) -> bytes:
    out = bytes.fromhex("02000000")
    out += b"\x01"
    out += TXID
    out += b"\xff\xff\xff\xff"
    out += b"\x00"
    out += b"\xff\xff\xff\xff"
    out += b"\x01"
    out += value_sats.to_bytes(8, "little")
    out += bytes([len(out_script)])
    out += out_script
    out += b"\x00\x00\x00\x00"
    return out


def u32be(n: int) -> bytes:
    return n.to_bytes(4, "big")


def u64be(n: int) -> bytes:
    return n.to_bytes(8, "big")


def block_header_bytes() -> bytes:
    return (bytes.fromhex("20000000")
            + bytes.fromhex("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
            + bytes.fromhex("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210")
            + bytes.fromhex("665B1A00") + bytes.fromhex("1D00FFFF") + bytes.fromhex("12345678"))


COINBASE = raw_tx(value_sats=625000000)
BLOCK_HEADER = block_header_bytes()
SUBTREE_0 = bytes([0xD1] * 32)
SUBTREE_1 = bytes([0xD2] * 32)


def subtree_frame(node_hashes: list, root: bytes = SUBTREE_ROOT) -> bytes:
    return root + u64be(len(node_hashes)) + b"".join(node_hashes)


def block_object(subtree_count: int, coinbase: bytes, height: int = 800000,
                 bump_len: int = 0, bump: bytes = b"") -> bytes:
    out = BLOCK_HEADER
    out += u64be(2)             # TransactionCount
    out += u64be(1000)          # SizeInBytes
    out += u64be(subtree_count)
    for _ in range(subtree_count):
        out += SUBTREE_0
    out += coinbase
    out += u64be(height)
    out += u64be(bump_len)
    if bump_len:
        out += bump
    return out


def descriptor(domain: int, shard_bits: int, slot_span: int, flags: int,
               generation_id: bytes = bytes([0x47] * 16), version: int = 0) -> bytes:
    return (bytes([domain, shard_bits, slot_span, flags, version])
            + b"\x00" * 3
            + generation_id)


def successor(succ_bits: int, generation_id: bytes = bytes([0x53] * 16)) -> bytes:
    return (generation_id
            + bytes([succ_bits])
            + b"\x00"           # SuccessorFlags: 0 (no SSM flip, reserved 0)
            + b"\x00" * 2       # Reserved
            + u32be(0x665B1A00))


def domains_section(descriptors: list) -> bytes:
    return bytes([len(descriptors)]) + b"".join(descriptors)


CASES = []


def add(cid, capability, expected_value, source_oracle, note, expected_kind="value"):
    CASES.append({
        "id": cid,
        "capability": capability,
        "input_hex": None,
        "expected": {"kind": expected_kind, "value": expected_value},
        "source": {"oracle": source_oracle, "note": note},
    })


def add_frame(cid, capability, frame_bytes, expected_value, source_oracle, note):
    add(cid, capability, expected_value, source_oracle, note)
    CASES[-1]["input_hex"] = frame_bytes.hex()


def add_hex(cid, capability, hex_str, expected_value, source_oracle, note):
    add(cid, capability, expected_value, source_oracle, note)
    CASES[-1]["input_hex"] = hex_str


TOPIC = bytes.fromhex("1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef")

# ---------------- BRC-143 subtree push frame ---------------------------------
add_frame("mc143-valid", "mc143-subtree", subtree_frame([NODE_A, NODE_B]), "accepted",
          "BRC-143 §Frame layout (root 32B || NodeCount u64BE || NodeCount x 32B hashes)",
          "a two-node subtree frame is accepted")
add_frame("mc143-valid-placeholder", "mc143-subtree",
          subtree_frame([COINBASE_PLACEHOLDER, NODE_A]), "accepted",
          "BRC-143 §Coinbase placeholder (32 bytes of 0xFF at NodeHashes[0]; detected by value, no flag)",
          "the coinbase placeholder 0xFF x 32 is not rejected as data")
add_frame("mc143-valid-single", "mc143-subtree", subtree_frame([NODE_C]), "accepted",
          "BRC-143 §Frame layout (NodeCount = 1)",
          "a single-node subtree is accepted")
add_frame("mc143-bad-nodecount-zero", "mc143-subtree", subtree_frame([]), "rejected:subtree-count",
          "BRC-143 §Reconstruction (tree height derived as ceil(log2(N)); N == 0 is degenerate — derived rejection)",
          "NodeCount zero is rejected as subtree-count")
NODE_COUNT_CAP = u64be(0x80000000)
add_frame("mc143-bad-nodecount-cap", "mc143-subtree",
          SUBTREE_ROOT + NODE_COUNT_CAP + NODE_A, "rejected:subtree-count",
          "derived work bound (NodeCount high word must be zero and low word < 2^21; see ledger)",
          "a NodeCount above the derived cap is rejected as subtree-count")
add_hex("mc143-truncated-root", "mc143-subtree", (SUBTREE_ROOT + u64be(1))[:20].hex(), "rejected:truncated",
        "BRC-143 §Frame layout (40-byte header)",
        "a datagram shorter than root + NodeCount is rejected as truncated")
add_hex("mc143-truncated-nodecount", "mc143-subtree", SUBTREE_ROOT[:36].hex(), "rejected:truncated",
        "BRC-143 §Frame layout (NodeCount at bytes 32-39)",
        "a datagram shorter than 40 bytes is rejected as truncated")
add_hex("mc143-truncated-hashes", "mc143-subtree",
        (SUBTREE_ROOT + u64be(2) + NODE_A + NODE_B[:10]).hex(), "rejected:truncated",
        "BRC-143 §Frame layout (NodeCount x 32 bytes of node hashes)",
        "fewer than NodeCount x 32 bytes of hashes is rejected as truncated")
add_frame("mc143-trailing-junk", "mc143-subtree",
          subtree_frame([NODE_A]) + b"\x00", "rejected:trailing",
          "BRC-143 §Frame layout (the frame is self-delimiting; NodeCount x 32 ends it)",
          "a trailing byte is rejected as trailing")
add_hex("mc143-payload-empty", "mc143-subtree", "", "rejected:truncated",
        "BRC-143 §Frame layout (root at byte 0)",
        "an empty datagram is rejected as truncated")

# ---------------- BRC-144 block push frame -----------------------------------
BUMP4 = b"\xde\xad\xbe\xef"
add_frame("bc144-valid", "bc144-block", block_object(2, COINBASE), "accepted",
          "BRC-144 §Frame layout (header 80B + counts 24B + SubtreeHashes + coinbase + Height + BUMPLen 0)",
          "a block object with two subtrees is accepted")
add_frame("bc144-valid-empty", "bc144-block", block_object(0, COINBASE), "accepted",
          "BRC-144 §Frame layout (SubtreeCount may be zero)",
          "a zero-subtree block object is accepted")
add_frame("bc144-valid-bump", "bc144-block", block_object(1, COINBASE, bump_len=4, bump=BUMP4), "accepted",
          "BRC-144 §Frame layout (CoinbaseBUMP present when CoinbaseBUMPLen > 0)",
          "a block object with a 4-byte coinbase BUMP is accepted")
add_frame("bc144-bad-coinbase", "bc144-block", block_object(1, b"\x41" * 20), "rejected:payload",
          "BRC-144 §Coinbase (the coinbase is a full raw transaction, self-delimiting by structure)",
          "a block object whose coinbase does not parse is rejected as payload")
BLOCK_TRUNC = block_object(2, COINBASE)[:104 + 40]
add_frame("bc144-truncated-subtrees", "bc144-block", BLOCK_TRUNC, "rejected:truncated",
          "BRC-144 §Frame layout (SubtreeCount x 32 bytes of subtree hashes)",
          "SubtreeCount 2 but fewer than 64 bytes of subtree hashes is rejected as truncated")
add_frame("bc144-bump-truncated", "bc144-block",
          block_object(1, COINBASE, bump_len=4, bump=BUMP4)[:-2], "rejected:payload-length",
          "BRC-144 §Frame layout (CoinbaseBUMPLen declares exactly that many bytes)",
          "a declared CoinbaseBUMPLen longer than the remaining bytes is rejected as payload-length")
BUMP_SURPLUS = block_object(1, COINBASE, bump_len=4, bump=BUMP4)
BUMP_SURPLUS = BUMP_SURPLUS[:-4] + b"\x01\x02"
add_frame("bc144-bump-surplus", "bc144-block", BUMP_SURPLUS, "rejected:payload-length",
          "BRC-144 §Frame layout (CoinbaseBUMPLen bytes exactly; no surplus or deficit)",
          "a CoinbaseBUMP that does not fill CoinbaseBUMPLen is rejected as payload-length")
add_frame("bc144-trailing-junk", "bc144-block",
          block_object(1, COINBASE) + b"\x99", "rejected:trailing",
          "BRC-144 §Frame layout (the frame ends exactly after CoinbaseBUMP)",
          "a trailing byte is rejected as trailing")
add_hex("bc144-truncated-header", "bc144-block", BLOCK_HEADER[:40].hex(), "rejected:truncated",
        "BRC-144 §Block header (80 bytes)",
        "a datagram shorter than the 80-byte header is rejected as truncated")
add_frame("bc144-cap-subtreecount", "bc144-block",
          BLOCK_HEADER + u64be(2) + u64be(1000) + u64be(0x80000000) + NODE_A, "rejected:subtree-count",
          "derived work bound (SubtreeCount high word must be zero and low word < 2^21; see ledger)",
          "a SubtreeCount above the derived cap is rejected as subtree-count")
add_hex("bc144-truncated-counts", "bc144-block", (BLOCK_HEADER + u64be(2)).hex(), "rejected:truncated",
        "BRC-144 §Frame layout (TransactionCount / SizeInBytes / SubtreeCount at bytes 80-103)",
        "a datagram shorter than 104 bytes is rejected as truncated")
NOHEIGHT4 = BLOCK_HEADER + u64be(2) + u64be(1000) + u64be(0) + COINBASE + b"\x00\x00\x0c\x35"
add_hex("bc144-truncated-height", "bc144-block", NOHEIGHT4.hex(), "rejected:truncated",
        "BRC-144 §Frame layout (Height at the byte after the coinbase; 8 bytes)",
        "only 4 of the 8 Height bytes are present is rejected as truncated")

# ---------------- BRC-148 Domains descriptor section -------------------------
GEN_A = bytes([0x47] * 16)
GEN_B = bytes([0x53] * 16)
add_frame("bc148-domains-valid", "bc148-domains",
          domains_section([descriptor(1, 12, 1, 0)]), "accepted",
          "BRC-148 §Domains payload section (DomainCount 1..15; descriptor 24-byte core)",
          "a single BEEF-plane descriptor is accepted")
add_frame("bc148-domains-valid-successor", "bc148-domains",
          domains_section([descriptor(1, 12, 1, 0x02, GEN_A) + successor(11, GEN_B)]), "accepted",
          "BRC-148 §Domain Descriptor (Successor block present iff DomainFlags.SuccessorValid)",
          "a descriptor with a successor one shard-bit down is accepted")
add_frame("bc148-domains-domain0", "bc148-domains",
          domains_section([descriptor(0, 12, 1, 0)]), "accepted",
          "BRC-148 §Validation (a domain-0x00 descriptor must carry ShardBits <= 12)",
          "a domain-0 descriptor with ShardBits 12 is accepted")
add_frame("bc148-domains-two", "bc148-domains",
          domains_section([descriptor(1, 12, 1, 0), descriptor(2, 12, 1, 0)]), "accepted",
          "BRC-148 §Validation (DomainCount descriptors; DomainIDs unique; slots must not overlap)",
          "two disjoint descriptors are accepted")
add_frame("bc148-domains-wide", "bc148-domains",
          domains_section([descriptor(4, 15, 8, 0)]), "accepted",
          "BRC-148 §Wide Planes (a plane may operate shard_bits > 12; SlotSpan >= ceil(2^sb/4096))",
          "a wide plane with the full 8-slot span is accepted")
add_hex("bc148-domains-count-zero", "bc148-domains", "00", "rejected:domain-count",
        "BRC-148 §Validation (DomainsValid = 1 with DomainCount = 0 is malformed)",
        "DomainCount zero is rejected as domain-count")
add_hex("bc148-domains-count-16", "bc148-domains", "10", "rejected:domain-count",
        "BRC-148 §Domains payload section (DomainCount 1..15)",
        "DomainCount 16 is rejected as domain-count")
add_frame("bc148-domains-domain-0f", "bc148-domains",
          domains_section([descriptor(0x0F, 12, 1, 0)]), "rejected:domain-id",
          "BRC-148 §Domain registry (0x0F is Forbidden; overlaps the control plane)",
          "DomainID 0x0F is rejected as domain-id")
add_frame("bc148-domains-domain-10", "bc148-domains",
          domains_section([descriptor(0x10, 12, 1, 0)]), "rejected:domain-id",
          "BRC-148 §Domains payload section (DomainID 0x00-0x0E)",
          "DomainID 0x10 is rejected as domain-id")
add_frame("bc148-domains-domain0-sb13", "bc148-domains",
          domains_section([descriptor(0, 13, 2, 0)]), "rejected:domain-bits",
          "BRC-148 §Validation (a domain-0x00 descriptor MUST carry ShardBits <= 12)",
          "a domain-0 descriptor with ShardBits 13 is rejected as domain-bits")
add_frame("bc148-domains-sb16", "bc148-domains",
          domains_section([descriptor(1, 16, 8, 0)]), "rejected:domain-bits",
          "BRC-148 §Domain Descriptor (ShardBits 0-15)",
          "ShardBits 16 is rejected as domain-bits")
add_frame("bc148-domains-span-too-small", "bc148-domains",
          domains_section([descriptor(1, 13, 1, 0)]), "rejected:domain-span",
          "BRC-148 §Domain Descriptor (SlotSpan >= ceil(2^ShardBits/4096))",
          "ShardBits 13 with SlotSpan 1 is rejected as domain-span")
add_frame("bc148-domains-range", "bc148-domains",
          domains_section([descriptor(8, 15, 8, 0)]), "rejected:domain-range",
          "BRC-148 §Wide Planes (planeBase + 2^ShardBits <= 0xF800)",
          "a wide plane whose slot runway reaches past 0xF800 is rejected as domain-range")
add_frame("bc148-domains-overlap", "bc148-domains",
          domains_section([descriptor(1, 15, 8, 0), descriptor(5, 1, 1, 0)]), "rejected:domain-overlap",
          "BRC-148 §Validation (the reserved slot ranges of distinct descriptors MUST NOT overlap)",
          "a descriptor whose slot is inside a wider plane's runway is rejected as domain-overlap")
add_frame("bc148-domains-dup", "bc148-domains",
          domains_section([descriptor(1, 12, 1, 0), descriptor(1, 12, 1, 0)]), "rejected:domain-dup",
          "BRC-148 §Validation (DomainID values MUST be unique within a datagram)",
          "two descriptors for the same domain are rejected as domain-dup")
add_frame("bc148-domains-successor-jump", "bc148-domains",
          domains_section([descriptor(1, 12, 1, 0x02, GEN_A) + successor(14, GEN_B)]), "rejected:successor",
          "BRC-148 §Validation (successor's ShardBits differ from the descriptor's by at most ±1)",
          "a successor jump of 2 shard-bits is rejected as successor")
add_frame("bc148-domains-successor-range", "bc148-domains",
          domains_section([descriptor(14, 12, 1, 0x02, GEN_A) + successor(13, GEN_B)]), "rejected:successor",
          "BRC-148 §Validation (the slot-range constraint applies to the successor's ShardBits equally)",
          "a successor whose range passes 0xF800 is rejected as successor")
add_hex("bc148-domains-truncated", "bc148-domains",
        domains_section([descriptor(1, 12, 1, 0)])[:20].hex(), "rejected:truncated",
        "BRC-148 §Domain Descriptor (24-byte core)",
        "a descriptor cut short is rejected as truncated")
add_frame("bc148-domains-trailing", "bc148-domains",
          domains_section([descriptor(1, 12, 1, 0)]) + b"\x00", "rejected:trailing",
          "BRC-148 §Domains payload section (the section ends exactly after the last descriptor)",
          "trailing bytes past the last descriptor are rejected as trailing")

# ---------------- BRC-148 plane index / range / BEEF markers ------------------
def topic4(tx: bytes) -> bytes:
    return tx[:4]

add_frame("bc148-plane-domain0", "bc148-plane-index",
          bytes([0, 8]) + TOPIC, "00000012",
          "BRC-148 §Domain-Partitioned Shard Index (IDX = planeBase + shardIndex; domain 0x0 reduces to BRC-129)",
          "domain 0, shard_bits 8 over BE(topic[0:4]) >> 24 -> 0x12")
add_frame("bc148-plane-domain1", "bc148-plane-index",
          bytes([1, 8]) + TOPIC, "00001012",
          "BRC-148 §Plane base and address derivation (planeBase = domain << 12; IDX = 0x1000 + shardIndex)",
          "domain 1, shard_bits 8 -> 0x1000 + 0x12")
add_frame("bc148-plane-single-group", "bc148-plane-index",
          bytes([1, 0]) + TOPIC, "00001000",
          "BRC-148 §Domain-Partitioned Shard Index (shardBits = 0 MUST be special-cased; shardIndex is 0)",
          "domain 1, shard_bits 0 -> IDX = planeBase = 0x1000")
add_frame("bc148-plane-bad-domain", "bc148-plane-index",
          bytes([15, 8]) + TOPIC, "rejected:domain-id",
          "BRC-148 §Domain registry (0x0F is Forbidden)",
          "domain 0x0F is rejected as domain-id")
add_frame("bc148-plane-bad-bits", "bc148-plane-index",
          bytes([1, 16]) + TOPIC, "rejected:domain-bits",
          "BRC-148 §Domain Descriptor (ShardBits 0-15)",
          "shard_bits 16 is rejected as domain-bits")
add_hex("bc148-range-ok", "bc148-range", "010f", "range-ok",
        "BRC-148 §Wide Planes (planeBase + 2^ShardBits <= 0xF800)",
        "domain 1 shard_bits 15: 0x1000 + 0x8000 <= 0xF800")
add_hex("bc148-range-ok-14", "bc148-range", "0e0c", "range-ok",
        "BRC-148 §Wide Planes (planeBase + 2^ShardBits <= 0xF800)",
        "domain 0x0E shard_bits 12: 0xE000 + 0x1000 <= 0xF800")
add_hex("bc148-range-rejected", "bc148-range", "0e0d", "range-rejected",
        "BRC-148 §Wide Planes (planeBase + 2^ShardBits <= 0xF800)",
        "domain 0x0E shard_bits 13 passes 0xF800")
add_hex("bc148-range-rejected-8", "bc148-range", "080f", "range-rejected",
        "BRC-148 §Wide Planes (planeBase + 2^ShardBits <= 0xF800)",
        "domain 8 shard_bits 15 passes 0xF800")
add_frame("bc148-beef-v1", "bc148-beef-marker",
          bytes.fromhex("0100beef") + b"\x00" * 8, "beef",
          "BRC-148 §Payload (BEEF leading marker 0100BEEF)",
          "the BEEF V1 marker is recognised")
add_frame("bc148-beef-v2", "bc148-beef-marker",
          bytes.fromhex("0200beef") + b"\x00" * 8, "beef-v2",
          "BRC-148 §Payload (BEEF V2 leading marker 0200BEEF)",
          "the BEEF V2 marker is recognised")
add_frame("bc148-atomic-beef", "bc148-beef-marker",
          bytes.fromhex("01010101") + TXID, "atomic-beef",
          "BRC-148 §Payload (Atomic BEEF leading marker 01010101 + 32-byte TXID)",
          "the Atomic BEEF marker is recognised")
add_frame("bc148-unknown-marker", "bc148-beef-marker",
          bytes.fromhex("0900beef") + b"\x00" * 8, "unknown",
          "BRC-148 §Payload (only the three markers exist)",
          "an unlisted marker is unknown")

jsonl = os.path.join(HERE, "contract_fixtures.jsonl")
with open(jsonl, "w", encoding="utf-8", newline="\n") as f:
    for c in CASES:
        f.write(json.dumps(c, sort_keys=False) + "\n")

batch = os.path.join(HERE, "contract_fixtures.txt")
with open(batch, "w", encoding="utf-8", newline="\n") as f:
    for c in CASES:
        f.write("{}|{}|{}|{}|{}\n".format(c["id"], c["capability"], c["input_hex"],
                                           c["expected"]["kind"], c["expected"]["value"]))

print("wrote", jsonl, "(%d fixtures)" % len(CASES))
