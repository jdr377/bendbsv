#!/usr/bin/env python3
"""
Regenerate the multicast-fragments contract corpus (bsv-plan-cat-multicast-fragments).

  conformance/fixtures/multicast-fragments/contract_fixtures.jsonl
  conformance/fixtures/multicast-fragments/contract_fixtures.txt

Sources: BRC-130 (Multicast Transaction Frame Fragmentation, FrameVer 0x03),
BRC-131 (Multicast Block Announcement Frame Format, FrameVer 0x04), and
BRC-132 (Multicast Subtree Data Frame Format, FrameVer 0x05). Expected values
are pinned from the BRC texts; frames are hand-built here; nothing is taken
from any implementation under test. Self-contained; pure stdlib.
"""

import hashlib
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))

MAGIC = bytes([0xE3, 0xE1, 0xF3, 0xE8])
PROTO = bytes([0x02, 0xBF])
TXID = bytes([0x11] * 32)
HASHKEY = bytes.fromhex("a1b2c3d400000001")
SEQNUM = bytes.fromhex("00000000000004d2")
SUBTREE = bytes.fromhex("baadf498a00ca5a44d1c4d9d103b49017f53cd8cb2a70a9c67fc884ecdd622b5")
P2PKH = bytes.fromhex("00112233445566778899aabbccddeeff00112233")
SCRIPT_P2PKH = bytes([0x76, 0xA9, 0x14]) + P2PKH + bytes([0x88, 0xAC])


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


def u16be(n: int) -> bytes:
    return n.to_bytes(2, "big")


def u64be(n: int) -> bytes:
    return n.to_bytes(8, "big")


def u8(n: int) -> bytes:
    return bytes([n])


RAWTX = raw_tx()


def frag_frame(msg_type: int, txid_bytes: bytes, payload: bytes,
               frag_index: int, frag_total: int, orig_payload_len: int,
               orig_frame_ver: int = 0x02, reserved: bytes = b"\x00\x00\x00",
               hashkey: bytes = HASHKEY, seqnum: bytes = SEQNUM) -> bytes:
    header = (MAGIC + PROTO + b"\x03" + bytes([msg_type]) + txid_bytes
              + hashkey + seqnum + SUBTREE
              + u32be(len(payload)) + u32be(orig_payload_len)
              + u16be(frag_index) + u16be(frag_total) + bytes([orig_frame_ver])
              + reserved)
    return header + payload


def frame_92(ver: int, msg_type: int, payload: bytes, content: bytes = TXID) -> bytes:
    return (MAGIC + PROTO + bytes([ver, msg_type]) + content
            + HASHKEY + SEQNUM + b"\x00" * 32
            + u32be(len(payload)) + payload)


def block_header_bytes() -> bytes:
    # version 20000000 LE + prevhash 00..00 + merkleroot aabbccdd.. + timestamp + bits + nonce
    return (bytes.fromhex("20000000") + b"\x00" * 32
            + bytes([0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44,
                     0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC,
                     0xDD, 0xEE, 0xFF, 0x00, 0x11, 0x22, 0x33, 0x44,
                     0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC])
            + bytes.fromhex("665B1A00") + bytes.fromhex("1D00FFFF") + bytes.fromhex("12345678"))


def block_object(subtree_count: int, coinbase: bytes, height: int = 800000,
                 bump_len: int = 0, bump: bytes = b"") -> bytes:
    out = block_header_bytes()
    out += u64be(2)             # TransactionCount
    out += u64be(1000)          # SizeInBytes
    out += u64be(subtree_count)
    for _ in range(subtree_count):
        out += SUBTREE
    out += coinbase
    out += u64be(height)
    out += u64be(bump_len)
    if bump_len:
        out += bump
    return out


def subtree_payload(node_kind: int, nodes: list, conflict_count: int = 0,
                    conflicts: list | None = None, fees: list | None = None,
                    sizes: list | None = None) -> bytes:
    out = u64be(sum(fees) if fees else 26174)
    out += u64be(sum(sizes) if sizes else 2000)
    out += u64be(len(nodes))
    if node_kind == 1:
        for n in nodes:
            out += n
    else:
        for i in range(len(nodes)):
            n = nodes[i]
            f = fees[i] if fees else 26174
            sz = sizes[i] if sizes else 1000
            out += n + u64be(f) + u64be(sz)
    out += u64be(conflict_count)
    if conflicts:
        for c in conflicts:
            out += c
    return out


HASH_A = bytes([0xAA] * 32)
HASH_B = bytes([0xBB] * 32)
HASH_C = bytes([0xCC] * 32)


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


# ---------------- BRC-130 fragments -------------------------------------------
FRAG0 = frag_frame(0x00, TXID, b"\xAA" * 1348, 0, 2, 2000)
FRAG1 = frag_frame(0x00, TXID, b"\xBB" * 652, 1, 2, 2000)
add_frame("mc130-valid", "mc130-fragment", FRAG0, "accepted",
          "BRC-130 §Fragment Header (MsgType carried; FragIndex 0/FragTotal 2; layout-identical to BRC-124)",
          "fragment 0 of 2 is accepted")
add_frame("mc130-valid-last", "mc130-fragment", FRAG1, "accepted",
          "BRC-130 §Fragment Header (FragIndex 1 == FragTotal-1; PayloadLen = 652)",
          "the last fragment is accepted")
DEGEN = frag_frame(0x00, TXID, b"\xCC" * 200, 0, 1, 200)
add_frame("mc130-degenerate", "mc130-fragment", DEGEN, "accepted",
          "BRC-130 §OrigPayloadLen (FragTotal = 1 is a degenerate case, used only for testing)",
          "a one-fragment degenerate frame whose payload fills OrigPayloadLen is accepted")
add_frame("mc130-orig-0x00", "mc130-fragment", frag_frame(0x00, TXID, b"\xCC" * 200, 0, 1, 200, orig_frame_ver=0x00), "accepted",
          "BRC-130 §OrigFrameVer (0x00 defaults to 0x02)",
          "OrigFrameVer 0x00 (defaults to 0x02) is accepted")
add_frame("mc130-orig-0x04", "mc130-fragment", frag_frame(0x00, TXID, b"\xCC" * 200, 0, 1, 200, orig_frame_ver=0x04), "accepted",
          "BRC-130 §OrigFrameVer (0x04 = BRC-131)",
          "OrigFrameVer 0x04 is accepted")
add_frame("mc130-orig-0x05", "mc130-fragment", frag_frame(0x00, TXID, b"\xCC" * 200, 0, 1, 200, orig_frame_ver=0x05), "accepted",
          "BRC-130 §OrigFrameVer (0x05 = BRC-132)",
          "OrigFrameVer 0x05 is accepted")
add_frame("mc130-orig-0x09", "mc130-fragment", frag_frame(0x00, TXID, b"\xCC" * 200, 0, 1, 200, orig_frame_ver=0x09), "accepted",
          "BRC-130 §OrigFrameVer (0x09 = BRC-149 BEEF object)",
          "OrigFrameVer 0x09 is accepted")
add_frame("mc130-bad-orig-frame-ver", "mc130-fragment", frag_frame(0x00, TXID, b"\xCC" * 200, 0, 1, 200, orig_frame_ver=0x06), "rejected:frame-version",
          "BRC-130 §OrigFrameVer (0x00/0x02/0x04/0x05/0x09 only)",
          "OrigFrameVer 0x06 is rejected as frame-version")
add_frame("mc130-bad-frag-index", "mc130-fragment", frag_frame(0x00, TXID, b"\xAA" * 1348, 2, 2, 2000), "rejected:frag-index",
          "BRC-130 §FragIndex (values range from 0 to FragTotal - 1) + §Error Handling (FragIndex ≥ FragTotal: silent drop)",
          "FragIndex 2 == FragTotal 2 is rejected as frag-index")
add_frame("mc130-bad-frag-total", "mc130-fragment", frag_frame(0x00, TXID, b"\xCC" * 200, 0, 0, 200), "rejected:frag-total",
          "BRC-130 §Error Handling (FragTotal = 0: silent drop)",
          "FragTotal 0 is rejected as frag-total")
add_frame("mc130-bad-msgtype", "mc130-fragment", frag_frame(0x07, TXID, b"\xCC" * 200, 0, 1, 200), "rejected:msg-type",
          "BRC-130 §MsgType (carried-through frame type: 0x00 transaction, 0x01 block/subtree, 0x02 block/subtree)",
          "MsgType 0x07 is rejected as msg-type")
add_frame("mc130-bad-magic", "mc130-fragment", bytearray(FRAG0)[:3] + b"\xE9" + FRAG0[4:], "rejected:magic",
          "BRC-130 §Fragment Header (magic 0xE3E1F3E8)",
          "a corrupt magic is rejected as magic")
add_hex("mc130-header-truncated", "mc130-fragment", FRAG0[:100].hex(), "rejected:truncated",
        "BRC-130 §Fragment Header (104-byte header)",
        "a datagram shorter than the 104-byte header is rejected as truncated")
TRUNC_PAYLOAD = bytearray(FRAG0); TRUNC_PAYLOAD = TRUNC_PAYLOAD[:104 + 100]
add_frame("mc130-payload-truncated", "mc130-fragment", bytes(TRUNC_PAYLOAD), "rejected:payload-length",
          "BRC-130 §PayloadLen (uint32 BE; datagram shorter than header + PayloadLen is dropped)",
          "a fragment whose declared PayloadLen exceeds the datagram is rejected as payload-length")
add_frame("mc130-reserved-nonzero", "mc130-fragment", frag_frame(0x00, TXID, b"\xCC" * 200, 0, 1, 200, reserved=b"\x01\x00\x00"), "rejected:reserved",
          "BRC-130 §Reserved (bytes 101-103 must be 0x000000)",
          "a non-zero reserved byte is rejected as reserved")
add_frame("mc130-orig-len-zero", "mc130-fragment", frag_frame(0x00, TXID, b"\xCC" * 10, 0, 1, 0), "rejected:payload-length",
          "BRC-130 §Error Handling (OrigPayloadLen = 0: silent drop)",
          "OrigPayloadLen 0 is rejected as payload-length")
add_frame("mc130-degenerate-mismatch", "mc130-fragment", frag_frame(0x00, TXID, b"\xCC" * 100, 0, 1, 200), "rejected:payload-length",
          "BRC-130 §PayloadLen (for FragTotal = 1, the fragment carries the whole payload)",
          "a one-fragment frame whose PayloadLen != OrigPayloadLen is rejected as payload-length")

# ---------------- BRC-131 block announcement -----------------------------------
BLOCK_OBJ = block_object(1, RAWTX, height=800000, bump_len=0)
FRAME_131_BLOCK = frame_92(0x04, 0x01, BLOCK_OBJ, content=bytes([0x99] * 32))
add_frame("mc131-valid-block", "mc131-block-announce", FRAME_131_BLOCK, "accepted",
          "BRC-131 §BlockAnnounce Payload (BlockHeader 80B + counts + 1 subtree + coinbase + Height + BUMPLen 0)",
          "a block announcement with one subtree is accepted")
BLOCK_EMPTY = block_object(0, RAWTX, height=800000, bump_len=0)
FRAME_131_EMPTY = frame_92(0x04, 0x01, BLOCK_EMPTY, content=bytes([0x99] * 32))
add_frame("mc131-valid-block-empty", "mc131-block-announce", FRAME_131_EMPTY, "accepted",
          "BRC-131 §BlockAnnounce Payload (M may be zero for empty blocks; BUMPLen 0)",
          "a zero-subtree block announcement is accepted")
BLOCK_BUMP = block_object(1, RAWTX, height=800000, bump_len=4, bump=b"\xAB\xCD\xEF\xFE")
FRAME_131_BUMP = frame_92(0x04, 0x01, BLOCK_BUMP, content=bytes([0x99] * 32))
add_frame("mc131-block-bump-ok", "mc131-block-announce", FRAME_131_BUMP, "accepted",
          "BRC-131 §BlockAnnounce Payload (CoinbaseBUMP present when CoinbaseBUMPLen > 0)",
          "a block announcement with a 4-byte coinbase BUMP is accepted")
BLOCK_M2 = block_object(2, RAWTX, height=800000, bump_len=0)
FRAME_131_M2 = frame_92(0x04, 0x01, BLOCK_M2, content=bytes([0x99] * 32))
add_frame("mc131-valid-m2", "mc131-block-announce", FRAME_131_M2, "accepted",
          "BRC-131 §BlockAnnounce Payload (SubtreeCount = 2; regression pin for the M >= 2 exact-span fix)",
          "a two-subtree block announcement is accepted")
FRAME_131_LEGACY = frame_92(0x04, 0x02, RAWTX)
add_frame("mc131-valid-coinbase-legacy", "mc131-block-announce", FRAME_131_LEGACY, "accepted",
          "BRC-131 §CoinbaseTx Payload (deprecated but retained; raw coinbase transaction bytes)",
          "a legacy CoinbaseTx frame is accepted")
add_frame("mc131-bad-msgtype", "mc131-block-announce", frame_92(0x04, 0x03, RAWTX), "rejected:msg-type",
          "BRC-131 §MsgType (0x01 BlockAnnounce, 0x02 CoinbaseTx; any other value is rejected)",
          "MsgType 0x03 is rejected as msg-type")
RESERVED32 = frame_92(0x04, 0x01, BLOCK_OBJ, content=bytes([0x99] * 32))
_reserved = bytearray(RESERVED32); _reserved[56] = 0x01
add_frame("mc131-reserved32-nonzero", "mc131-block-announce", bytes(_reserved), "rejected:reserved",
          "BRC-131 §Distinction from BRC-124 (bytes 56-87 Reserved32 must be all zeros)",
          "a non-zero byte in Reserved32 is rejected as reserved")
add_frame("mc131-bad-magic", "mc131-block-announce", bytearray(FRAME_131_BLOCK)[:3] + b"\xE9" + FRAME_131_BLOCK[4:], "rejected:magic",
          "BRC-131 §Network Magic (0xE3E1F3E8)",
          "a corrupt magic is rejected as magic")
BLOCK_BAD_COINBASE = block_object(0, b"\x41" * 20, height=800000, bump_len=0)
FRAME_131_BAD_CB = frame_92(0x04, 0x01, BLOCK_BAD_COINBASE, content=bytes([0x99] * 32))
add_frame("mc131-block-bad-coinbase", "mc131-block-announce", FRAME_131_BAD_CB, "rejected:payload",
          "BRC-131 §BlockAnnounce Payload (the payload carries the full coinbase transaction)",
          "a block object whose coinbase does not parse is rejected as payload")
bump_bad = BLOCK_BUMP[:-2]
FRAME_131_BUMP_BAD = frame_92(0x04, 0x01, bump_bad, content=bytes([0x99] * 32))
add_frame("mc131-block-bump-truncated", "mc131-block-announce", FRAME_131_BUMP_BAD, "rejected:payload-length",
          "BRC-131 §BlockAnnounce Payload (CoinbaseBUMPLen > 0 requires exactly that many bytes)",
          "a declared CoinbaseBUMPLen longer than the remaining bytes is rejected as payload-length")
BLOCK_TRUNC = block_object(2, RAWTX)[:104 + 20]
FRAME_131_TRUNC = frame_92(0x04, 0x01, BLOCK_TRUNC, content=bytes([0x99] * 32))
add_frame("mc131-block-truncated-subtrees", "mc131-block-announce", FRAME_131_TRUNC, "rejected:payload-length",
          "BRC-131 §BlockAnnounce Payload (SubtreeCount x 32 bytes of subtree hashes)",
          "SubtreeCount 2 but fewer than 32 bytes of subtree hashes remain is rejected as payload-length")
BLOCK_RUNT = block_object(2, RAWTX)[:104 + 40]
FRAME_131_RUNT = frame_92(0x04, 0x01, BLOCK_RUNT, content=bytes([0x99] * 32))
add_frame("mc131-block-runt-subtree-tail", "mc131-block-announce", FRAME_131_RUNT, "rejected:payload-length",
          "BRC-131 §BlockAnnounce Payload (the subtree-hash span must contain exactly SubtreeCount x 32 bytes; the exact-consumption split fails)",
          "a ragged subtree-hash tail fails the exact-consumption span (supersedes the earlier coinbase-boundary diagnostic; fixed with the M >= 2 fuel regression)")
add_hex("mc131-header-truncated", "mc131-block-announce", FRAME_131_BLOCK[:70].hex(), "rejected:truncated",
        "BRC-131 §Header Format (92-byte header)",
        "a datagram shorter than the 92-byte header is rejected as truncated")

# ---------------- BRC-132 subtree data -----------------------------------------
SUBTREE_HASHONLY = subtree_payload(1, [HASH_A, HASH_B], conflict_count=0)
FRAME_132_HASHONLY = frame_92(0x05, 0x01, SUBTREE_HASHONLY)
add_frame("mc132-valid-hashonly", "mc132-subtree-data", FRAME_132_HASHONLY, "accepted",
          "BRC-132 §Payload Format (HashesOnly: TxHashes only, 32 bytes per node)",
          "a HashesOnly subtree with two nodes and zero conflicts is accepted")
SUBTREE_FULLNODES = subtree_payload(2, [HASH_A, HASH_B], conflict_count=0, fees=[26174, 10000], sizes=[1000, 2000])
FRAME_132_FULLNODES = frame_92(0x05, 0x02, SUBTREE_FULLNODES)
add_frame("mc132-valid-fullnodes", "mc132-subtree-data", FRAME_132_FULLNODES, "accepted",
          "BRC-132 §Payload Format (FullNodes: TxHash 32B || Fee 8B BE || Size 8B BE per node)",
          "a FullNodes subtree with fee and size per node is accepted")
SUBTREE_CONFLICT = subtree_payload(1, [HASH_A, HASH_B], conflict_count=1, conflicts=[HASH_C], fees=[26174, 10000], sizes=[1000, 2000])
FRAME_132_CONFLICT = frame_92(0x05, 0x01, SUBTREE_CONFLICT)
add_frame("mc132-valid-conflict-hashonly", "mc132-subtree-data", FRAME_132_CONFLICT, "accepted",
          "BRC-132 §Payload Format (HashesOnly: Nodes then ConflictCount then ConflictHashes)",
          "a HashesOnly subtree with one conflict is accepted")
SUBTREE_CONFLICT_TRASH = SUBTREE_CONFLICT + b"\x00"
FRAME_132_CONFLICT_TRASH = frame_92(0x05, 0x01, SUBTREE_CONFLICT_TRASH)
add_frame("mc132-conflict-trailing-junk", "mc132-subtree-data", FRAME_132_CONFLICT_TRASH, "rejected:conflict-count",
          "BRC-132 §Payload Format (the payload ends exactly after ConflictHashes)",
          "trailing bytes past the conflict section are rejected as conflict-count")
SUBTREE_FULLNODES_ZERO = subtree_payload(2, [HASH_A, HASH_B], conflict_count=0, fees=[0, 0], sizes=[0, 0])
FRAME_132_FULLNODES_ZERO = frame_92(0x05, 0x02, SUBTREE_FULLNODES_ZERO)
add_frame("mc132-valid-fullnodes-zero", "mc132-subtree-data", FRAME_132_FULLNODES_ZERO, "accepted",
          "BRC-132 §Payload Format (FullNodes carries Fee and Size per node; zero is a value, not an absence)",
          "a FullNodes subtree with zero fee and zero size is accepted")
add_frame("mc132-bad-msgtype", "mc132-subtree-data", frame_92(0x05, 0x03, SUBTREE_HASHONLY), "rejected:msg-type",
          "BRC-132 §MsgType Values (0x01 HashesOnly, 0x02 FullNodes; any other value is rejected)",
          "MsgType 0x03 is rejected as msg-type")
LAYOUTPAD = frame_92(0x05, 0x01, SUBTREE_HASHONLY)
_lp = bytearray(LAYOUTPAD); _lp[56] = 0x01
add_frame("mc132-layoutpad-nonzero", "mc132-subtree-data", bytes(_lp), "rejected:reserved",
          "BRC-132 §Frame Header Format (LayoutPad32, bytes 56-87, must be all zeros)",
          "a non-zero byte in LayoutPad32 is rejected as reserved")
add_frame("mc132-bad-magic", "mc132-subtree-data", bytearray(FRAME_132_HASHONLY)[:3] + b"\xE9" + FRAME_132_HASHONLY[4:], "rejected:magic",
          "BRC-132 §Error Handling (bad magic: silent drop)",
          "a corrupt magic is rejected as magic")
add_hex("mc132-hashonly-truncated", "mc132-subtree-data", FRAME_132_HASHONLY[:60].hex(), "rejected:truncated",
        "BRC-132 §Frame Header Format (92-byte header)",
        "a datagram shorter than the 92-byte header is rejected as truncated")
SUBTREE_COUNT_3 = u64be(26174) + u64be(2000) + u64be(3) + HASH_A + HASH_B + u64be(0)
FRAME_132_SHORT = frame_92(0x05, 0x01, SUBTREE_COUNT_3)
add_frame("mc132-nodecount-inconsistent", "mc132-subtree-data", FRAME_132_SHORT, "rejected:payload-length",
          "BRC-132 §Payload Format (NodeCount x node size bytes of node entries)",
          "NodeCount 3 with bytes for only two 32-byte nodes is rejected as payload-length")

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
