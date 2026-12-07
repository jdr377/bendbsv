#!/usr/bin/env python3
"""
Regenerate the multicast-anchors contract corpus (bsv-plan-cat-multicast-anchors).

  conformance/fixtures/multicast-anchors/contract_fixtures.jsonl
  conformance/fixtures/multicast-anchors/contract_fixtures.txt

Sources: BRC-133 (Multicast Coinbase Transaction Frame Format, deprecated
retained), BRC-134 (Multicast Anchor Transaction Frame Format), BRC-135
(Multicast Block Header Frame Format, datagram + bare stream forms). Expected
values are pinned from the BRC texts; frames are hand-built here; nothing is
taken from the implementation under test. All multi-byte transaction and
block-header integer fields are little-endian on the wire; header PayloadLen
is uint32 BE; hashes are carried in internal (non-reversed) byte order, and
every fixture hash chosen here is deliberately non-palindromic so that
byte-order transposition is detectable. Self-contained; pure stdlib.
"""

import hashlib
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))

MAGIC = bytes([0xE3, 0xE1, 0xF3, 0xE8])
PROTO = bytes([0x02, 0xBF])
PREV = bytes.fromhex("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
MERKLE = bytes.fromhex("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210")
TXID = bytes([0x11] * 32)
HASHKEY = bytes.fromhex("a1b2c3d400000001")
SEQNUM = bytes.fromhex("00000000000004d2")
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


def frame(ver: int, byte7: int, id32: bytes, payload: bytes) -> bytes:
    return (MAGIC + PROTO + bytes([ver, byte7]) + id32
            + HASHKEY + SEQNUM + b"\x00" * 32
            + u32be(len(payload)) + payload)


def block_header_bytes() -> bytes:
    return (bytes.fromhex("20000000") + PREV + MERKLE
            + bytes.fromhex("665B1A00") + bytes.fromhex("1D00FFFF") + bytes.fromhex("12345678"))


RAWTX = raw_tx()
ANCHOR_TX = raw_tx(value_sats=50000)   # an "anchor"-shaped spend, hand-built
COINBASE_TX = raw_tx(value_sats=625000000, out_script=SCRIPT_P2PKH)
BLOCK_HEADER = block_header_bytes()
BLOCKHASH = sha256d(BLOCK_HEADER)
ANCHOR_TXID = sha256d(ANCHOR_TX)
COINBASE_ID = sha256d(COINBASE_TX)

ANCHOR_FRAME = frame(0x06, 0x00, ANCHOR_TXID, ANCHOR_TX)
COINBASE_FRAME = frame(0x04, 0x02, COINBASE_ID, COINBASE_TX)
BH_FRAME = frame(0x07, 0x00, BLOCKHASH, BLOCK_HEADER)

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


def reserved_nonzero(frame_bytes: bytes, offset: int) -> bytes:
    b = bytearray(frame_bytes)
    b[offset] = 0x01
    return bytes(b)


def layoutpad_nonzero(frame_bytes: bytes) -> bytes:
    b = bytearray(frame_bytes)
    b[56] = 0x01
    return bytes(b)


def truncated(frame_bytes: bytes, keep: int) -> bytes:
    return frame_bytes[:keep]


# ---------------- BRC-134 anchor frame ---------------------------------------
add_frame("mc134-valid", "mc134-anchor", ANCHOR_FRAME, "accepted",
          "BRC-134 §Frame Header Format (FrameVer 0x06, Reserved 0x00, LayoutPad32 zero)",
          "an anchor frame carrying a raw anchor transaction is accepted")
add_frame("mc134-txid-ok", "mc134-txid", ANCHOR_FRAME, "id-ok",
          "BRC-134 §Frame Header Format (TxID = SHA256d of the anchor transaction, internal byte order)",
          "the TxID commits to the anchor payload")
bad_txid = bytearray(ANCHOR_FRAME); bad_txid[20] ^= 0x01
add_frame("mc134-txid-mismatch", "mc134-txid", bytes(bad_txid), "id-mismatch",
          "BRC-134 §Frame Header Format (TxID = SHA256d of the anchor transaction)",
          "a flipped TxID byte does not commit")
rev = bytearray(ANCHOR_FRAME); rev[8:40] = ANCHOR_TXID[::-1]
add_frame("mc134-txid-reversed", "mc134-txid", bytes(rev), "id-mismatch",
          "BRC-134 §Frame Header Format (internal byte order; not reversed display order)",
          "a reversed (display-order) TxID does not commit — byte order is pinned")
add_frame("mc134-bad-framever", "mc134-anchor", frame(0x04, 0x00, ANCHOR_TXID, ANCHOR_TX), "rejected:frame-version",
          "BRC-134 §Frame Header Format (FrameVersion 0x06)",
          "FrameVer 0x04 is not an anchor frame")
add_frame("mc134-bad-magic", "mc134-anchor", bytearray(ANCHOR_FRAME)[:3] + b"\xE9" + ANCHOR_FRAME[4:], "rejected:magic",
          "BRC-134 §Frame Header Format (magic 0xE3E1F3E8)",
          "a corrupt magic is rejected as magic")
add_frame("mc134-reserved-nonzero", "mc134-anchor", reserved_nonzero(ANCHOR_FRAME, 7), "rejected:reserved",
          "BRC-134 §Frame Header Format (Reserved must be 0x00)",
          "a non-zero Reserved byte is rejected as reserved")
def reserved_ff(frame_bytes: bytes, offset: int) -> bytes:
    b = bytearray(frame_bytes)
    b[offset] = 0xFF
    return bytes(b)


add_frame("mc134-reserved-0xff", "mc134-anchor", reserved_ff(ANCHOR_FRAME, 7), "rejected:reserved",
          "BRC-134 §Frame Header Format (Reserved must be 0x00)",
          "a 0xFF Reserved byte is rejected as reserved")
add_frame("mc134-layoutpad-nonzero", "mc134-anchor", layoutpad_nonzero(ANCHOR_FRAME), "rejected:reserved",
          "BRC-134 §Frame Header Format (LayoutPad32 all zeros)",
          "a non-zero LayoutPad32 byte is rejected as reserved")
add_hex("mc134-header-truncated", "mc134-anchor", ANCHOR_FRAME[:80].hex(), "rejected:truncated",
        "BRC-134 §Frame Header Format (92-byte header)",
        "a datagram shorter than the 92-byte header is rejected as truncated")
add_hex("mc134-payload-truncated", "mc134-anchor", frame(0x06, 0x00, ANCHOR_TXID, ANCHOR_TX)[:92 + 30].hex(), "rejected:payload-length",
        "BRC-134 §PayloadLen (uint32 BE; datagram shorter than header + payload is dropped)",
        "a fragment whose declared PayloadLen exceeds the datagram is rejected as payload-length")
BAD_ANCHOR = frame(0x06, 0x00, ANCHOR_TXID, b"\xde\xad\xbe\xef\x01")
add_frame("mc134-bad-payload", "mc134-anchor", BAD_ANCHOR, "rejected:payload",
          "BRC-134 §Payload encoding (raw serialised transaction)",
          "a payload that is not a well-formed transaction is rejected as payload")
add_frame("mc134-payload-len-zero", "mc134-anchor", frame(0x06, 0x00, ANCHOR_TXID, b""), "rejected:payload-length",
          "BRC-134 §PayloadLen (anchor payload is a raw transaction; zero bytes is malformed)",
          "a zero PayloadLen is rejected as payload-length")
add_frame("mc134-trailing-tolerated", "mc134-anchor", ANCHOR_FRAME + b"\xde\xad\xbe\xef", "accepted",
          "house boundary rule (the declared payload is consumed exactly; trailing bytes are not an error at this boundary — see ledger)",
          "trailing bytes after the declared payload are tolerated")

# ---------------- BRC-133 coinbase carriage profile ---------------------------
add_frame("mc133-valid", "mc133-coinbase", COINBASE_FRAME, "accepted",
          "BRC-133 §Wire Format (FrameVer 0x04, MsgType 0x02 BlockMsgCoinbase; deprecated, retained)",
          "a CoinbaseTx frame carrying a raw coinbase transaction is accepted")
add_frame("mc133-coinbase-id-ok", "mc133-coinbase-id", COINBASE_FRAME, "id-ok",
          "BRC-133 §Wire Format (ContentID = SHA256d of the raw coinbase tx bytes, internal byte order)",
          "the ContentID commits to the coinbase payload")
bad_cb = bytearray(COINBASE_FRAME); bad_cb[25] ^= 0x40
add_frame("mc133-coinbase-id-mismatch", "mc133-coinbase-id", bytes(bad_cb), "id-mismatch",
          "BRC-133 §Wire Format (ContentID = SHA256d of the raw coinbase tx bytes)",
          "a flipped ContentID byte does not commit")
rev_cb = bytearray(COINBASE_FRAME); rev_cb[8:40] = COINBASE_ID[::-1]
add_frame("mc133-coinbase-id-reversed", "mc133-coinbase-id", bytes(rev_cb), "id-mismatch",
          "BRC-133 §Wire Format (internal byte order; not reversed display order)",
          "a reversed (display-order) CoinbaseTxID does not commit — byte order is pinned")
add_frame("mc133-bad-msgtype", "mc133-coinbase", frame(0x04, 0x01, COINBASE_ID, COINBASE_TX), "rejected:msg-type",
          "BRC-133 §Status Note (MsgType 0x02 BlockMsgCoinbase; 0x01 is BRC-131 BlockAnnounce, not coinbase carriage)",
          "MsgType 0x01 in the coinbase profile is rejected as msg-type")
add_frame("mc133-bad-msgtype-0x03", "mc133-coinbase", frame(0x04, 0x03, COINBASE_ID, COINBASE_TX), "rejected:msg-type",
          "BRC-133 §Status Note (MsgType 0x02 only; reserved values must not be reassigned)",
          "MsgType 0x03 is rejected as msg-type")
add_frame("mc133-bad-framever", "mc133-coinbase", frame(0x06, 0x02, COINBASE_ID, COINBASE_TX), "rejected:frame-version",
          "BRC-133 §Wire Format (FrameVersion 0x04)",
          "FrameVer 0x06 is not the coinbase carriage frame")
add_frame("mc133-bad-magic", "mc133-coinbase", bytearray(COINBASE_FRAME)[:3] + b"\xE9" + COINBASE_FRAME[4:], "rejected:magic",
          "BRC-133 §Wire Format (magic 0xE3E1F3E8)",
          "a corrupt magic is rejected as magic")
add_frame("mc133-layoutpad-nonzero", "mc133-coinbase", layoutpad_nonzero(COINBASE_FRAME), "rejected:reserved",
          "BRC-133 §Wire Format (LayoutPad32 all zeros)",
          "a non-zero LayoutPad32 byte is rejected as reserved")
add_hex("mc133-header-truncated", "mc133-coinbase", COINBASE_FRAME[:70].hex(), "rejected:truncated",
        "BRC-133 §Wire Format (92-byte header, layout-identical to BRC-124)",
        "a datagram shorter than the 92-byte header is rejected as truncated")
add_hex("mc133-payload-truncated", "mc133-coinbase", COINBASE_FRAME[:92 + 20].hex(), "rejected:payload-length",
        "BRC-133 §Wire Format (PayloadLen covers the raw coinbase tx bytes)",
        "a datagram shorter than header + PayloadLen is rejected as payload-length")
BAD_CB = frame(0x04, 0x02, COINBASE_ID, b"\x41\x41\x41\x41\x41")
add_frame("mc133-bad-payload", "mc133-coinbase", BAD_CB, "rejected:payload",
          "BRC-133 §Wire Format (payload is a raw serialised transaction)",
          "a payload that is not a well-formed transaction is rejected as payload")
add_frame("mc133-payload-len-zero", "mc133-coinbase", frame(0x04, 0x02, COINBASE_ID, b""), "rejected:payload-length",
          "BRC-133 §Wire Format (PayloadLen of a raw transaction is never zero)",
          "a zero PayloadLen is rejected as payload-length")

# ---------------- BRC-135 block-header frame (datagram form) ------------------
add_frame("mc135-valid", "mc135-block-header", BH_FRAME, "accepted",
          "BRC-135 §Frame Header Format (FrameVer 0x07, Reserved 0x00, PayloadLen 80)",
          "a 172-byte block-header frame is accepted")
add_frame("mc135-blockhash-ok", "mc135-blockhash", BH_FRAME, "hash-ok",
          "BRC-135 §Field Definitions (BlockHash = SHA256d of the 80-byte block header, internal byte order)",
          "the BlockHash commits to the 80-byte header")
bad_bh = bytearray(BH_FRAME); bad_bh[30] ^= 0x08
add_frame("mc135-blockhash-mismatch", "mc135-blockhash", bytes(bad_bh), "hash-mismatch",
          "BRC-135 §Field Definitions (BlockHash = SHA256d of the 80-byte block header)",
          "a flipped BlockHash byte does not commit")
rev_bh = bytearray(BH_FRAME); rev_bh[8:40] = BLOCKHASH[::-1]
add_frame("mc135-blockhash-reversed", "mc135-blockhash", bytes(rev_bh), "hash-mismatch",
          "BRC-135 §Field Definitions (internal byte order; not reversed display order)",
          "a reversed (display-order) BlockHash does not commit — byte order is pinned")
add_frame("mc135-bad-framever", "mc135-block-header", frame(0x06, 0x00, BLOCKHASH, BLOCK_HEADER), "rejected:frame-version",
          "BRC-135 §Frame Header Format (FrameVersion 0x07)",
          "FrameVer 0x06 is not a block-header frame")
add_frame("mc135-bad-magic", "mc135-block-header", bytearray(BH_FRAME)[:3] + b"\xE9" + BH_FRAME[4:], "rejected:magic",
          "BRC-135 §Field Definitions (magic 0xE3E1F3E8)",
          "a corrupt magic is rejected as magic")
add_frame("mc135-reserved-nonzero", "mc135-block-header", reserved_nonzero(BH_FRAME, 7), "rejected:reserved",
          "BRC-135 §Field Definitions (Reserved must be 0x00; no message subtypes)",
          "a non-zero Reserved byte is rejected as reserved")
add_frame("mc135-layoutpad-nonzero", "mc135-block-header", layoutpad_nonzero(BH_FRAME), "rejected:reserved",
          "BRC-135 §Field Definitions (LayoutPad32 all zeros)",
          "a non-zero LayoutPad32 byte is rejected as reserved")
add_frame("mc135-bad-payload-len-79", "mc135-block-header", frame(0x07, 0x00, BLOCKHASH, BLOCK_HEADER[:79]), "rejected:payload-length",
          "BRC-135 §Field Definitions (PayloadLen is always 0x00000050; any other value MUST be rejected)",
          "PayloadLen 79 is rejected as payload-length")
add_frame("mc135-bad-payload-len-81", "mc135-block-header", frame(0x07, 0x00, BLOCKHASH, BLOCK_HEADER + b"\x00"), "rejected:payload-length",
          "BRC-135 §Field Definitions (PayloadLen is always 0x00000050; any other value MUST be rejected)",
          "PayloadLen 81 is rejected as payload-length")
add_hex("mc135-header-truncated", "mc135-block-header", BH_FRAME[:80].hex(), "rejected:truncated",
        "BRC-135 §Frame Header Format (92-byte header)",
        "a datagram shorter than the 92-byte header is rejected as truncated")
add_hex("mc135-payload-truncated", "mc135-block-header", BH_FRAME[:92 + 79].hex(), "rejected:payload-length",
        "BRC-135 §Error Handling (a datagram shorter than 172 bytes is dropped; ErrTooShort)",
        "a datagram carrying 79 of the 80 header bytes is rejected as payload-length")
add_frame("mc135-trailing-tolerated", "mc135-block-header", BH_FRAME + b"\x99", "accepted",
          "house boundary rule (the declared payload is consumed exactly; trailing bytes are not an error at this boundary — see ledger)",
          "trailing bytes after the 80-byte payload are tolerated")

# ---------------- BRC-135 bare stream form -----------------------------------
add_frame("mc135-stream-one-header", "mc135-stream", BLOCK_HEADER, "accepted",
          "BRC-135 §Stream Delivery Form (a stream of 80-byte headers, self-delimiting)",
          "a one-header stream is accepted")
add_frame("mc135-stream-two-headers", "mc135-stream", BLOCK_HEADER + BLOCK_HEADER, "accepted",
          "BRC-135 §Stream Delivery Form (the Nth header begins at byte offset 80*(N-1))",
          "a two-header stream is accepted")
BLOCK2 = bytes.fromhex("20000000") + BLOCKHASH + MERKLE + bytes.fromhex("665B1A00") + bytes.fromhex("1D00FFFF") + bytes.fromhex("87654321")
add_frame("mc135-stream-three-headers", "mc135-stream", BLOCK_HEADER + BLOCK2 + BLOCK_HEADER, "accepted",
          "BRC-135 §Stream Delivery Form (self-delimiting 80-byte records)",
          "a three-header stream is accepted")
add_frame("mc135-stream-short", "mc135-stream", BLOCK_HEADER[:79], "rejected:length",
          "BRC-135 §Stream Delivery Form (a consumer reads exactly 80 bytes)",
          "a short stream is rejected as length")
add_frame("mc135-stream-odd", "mc135-stream", BLOCK_HEADER + b"\x00", "rejected:length",
          "BRC-135 §Stream Delivery Form (self-delimiting; a stray byte desynchronises the record)",
          "an 81-byte stream is rejected as length")
add_hex("mc135-stream-empty", "mc135-stream", "", "rejected:length",
        "BRC-135 §Stream Delivery Form (a positive number of 80-byte headers)",
        "an empty stream is rejected as length")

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
