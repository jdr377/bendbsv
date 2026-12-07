#!/usr/bin/env python3
"""
Regenerate the multicast-data contract corpus (bsv-plan-cat-multicast-data).

  conformance/fixtures/multicast-data/contract_fixtures.jsonl
  conformance/fixtures/multicast-data/contract_fixtures.txt

Sources: BRC-124 (Multicast Transaction Frame Format, 92-byte header,
FrameVer 0x02), BRC-128 (BRC-30 Extended Format payload self-identification,
no frame-version bump), BRC-142 (FrameVer 0x08 bundle, 66-byte header,
TxIDsPresent / GroupIdx / ShardBits / TxCount / payload length), and BRC-149
(Multicast BEEF Object Frame, FrameVer 0x09, DeliverCount legacy 0-as-1,
submission record 0xBEEF grammar, 0100BEEF / 0200BEEF / 01010101 version word,
TopicID == SHA256(first topic), ContentID == SHA256d(payload)).
Expected values are pinned from the BRC texts; frames are hand-built here
with Python's hashlib; they are NOT taken from any implementation under test.
Self-contained; pure stdlib.
"""

import hashlib
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))

MAGIC = bytes([0xE3, 0xE1, 0xF3, 0xE8])
PROTO_BE = bytes([0x02, 0xBF])

TXID = bytes(range(32)) if False else bytes([0x11] * 32)
HASHKEY = bytes.fromhex("a1b2c3d400000001")
SEQNUM = bytes.fromhex("00000000000004d2")
SUBTREE = bytes.fromhex("baadf498a00ca5a44d1c4d9d103b49017f53cd8cb2a70a9c67fc884ecdd622b5")
P2PKH = bytes.fromhex("00112233445566778899aabbccddeeff00112233")
SCRIPT_P2PKH = bytes([0x76, 0xA9, 0x14]) + P2PKH + bytes([0x88, 0xAC])


def varint(n: int) -> bytes:
    if n < 253:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def raw_tx(value_sats: int = 100000000, out_script: bytes = SCRIPT_P2PKH) -> bytes:
    out = bytes.fromhex("02000000")          # version 2
    out += b"\x01"                            # one input
    out += TXID                              # prev hash
    out += b"\xff\xff\xff\xff"               # prev vout
    out += b"\x00"                            # empty scriptSig
    out += b"\xff\xff\xff\xff"               # sequence
    out += b"\x01"                            # one output
    out += value_sats.to_bytes(8, "little")  # value
    out += bytes([len(out_script)])          # script length (25 < 253)
    out += out_script
    out += b"\x00\x00\x00\x00"               # locktime
    return out


def ef_tx(value_sats: int = 26172, prev_sats: int = 26174) -> bytes:
    out = bytes.fromhex("02000000")          # version 2
    out += b"\x00\x00\x00\x00\x00\xef"       # EF marker
    out += b"\x01"                            # one input
    out += TXID + b"\xff\xff\xff\xff"         # prev hash + vout
    out += b"\x00"                            # empty scriptSig
    out += b"\xff\xff\xff\xff"                # sequence
    out += prev_sats.to_bytes(8, "little")    # EF: previous sats
    out += b"\x00"                            # EF: previous script len 0
    out += b"\x01"                            # one output
    out += value_sats.to_bytes(8, "little")
    out += bytes([len(SCRIPT_P2PKH)]) + SCRIPT_P2PKH
    out += b"\x00\x00\x00\x00"                # locktime
    return out


def u32be(n: int) -> bytes:
    return n.to_bytes(4, "big")


def u16be(n: int) -> bytes:
    return n.to_bytes(2, "big")


def frame_92(ver: int, b7: int, field32: bytes, payload: bytes, proto=PROTO_BE) -> bytes:
    return (MAGIC + proto + bytes([ver, b7]) + TXID
            + HASHKEY + SEQNUM + field32
            + u32be(len(payload)) + payload)


def frame_data(payload: bytes, b7: int = 0x00, proto=PROTO_BE) -> bytes:
    return frame_92(0x02, b7, SUBTREE, payload, proto)


def frame_beef(deliver: int, topic_id: bytes, payload: bytes, ver: int = 0x09) -> bytes:
    content_id = hashlib.sha256(hashlib.sha256(payload).digest()).digest()
    return (MAGIC + PROTO_BE + bytes([ver, deliver]) + content_id
            + HASHKEY + SEQNUM + topic_id
            + u32be(len(payload)) + payload)


def bundle_frame(flags: int, members: list, group_idx: int = 3, shard_bits: int = 4,
                 reserved: int = 0, payload_len_override=None, tx_count: int | None = None) -> bytes:
    section = b"".join(members)
    header = (MAGIC + PROTO_BE + b"\x08" + bytes([flags])
              + SUBTREE + HASHKEY + SEQNUM
              + u16be(group_idx) + bytes([shard_bits, reserved])
              + u16be(len(members) if tx_count is None else tx_count)
              + u32be(len(section) if payload_len_override is None else payload_len_override))
    return header + section


def member(raw: bytes, with_txid: bool = True) -> bytes:
    out = u16be(len(raw))
    if with_txid:
        out += hashlib.sha256(hashlib.sha256(raw).digest()).digest()
    return out + raw


RAWTX = raw_tx()
EFTX = ef_tx()
MEMBER_A = member(RAWTX, True)
MEMBER_B = member(RAWTX, True)
MEMBER_NO_TXID = member(RAWTX, False)

TOPIC_0 = b"tm_uhrp_files"
TOPIC_1 = b"tm_map"


def submission_record(topics=(TOPIC_0, TOPIC_1), record_ver=1, topic_count=None,
                      object_marker=bytes([1, 0, 190, 239]), object_tail=b"\x02" * 40,
                      object_len=None, name_len_override=None) -> bytes:
    tc = len(topics) if topic_count is None else topic_count
    rec = b"\xbe\xef" + bytes([record_ver, tc])
    for t in topics:
        nl = name_len_override if name_len_override is not None else len(t)
        rec += bytes([nl]) + t
    obj = object_marker + object_tail
    if object_len is None:
        object_len = len(obj)
    rec += u32be(object_len)
    rec += obj[:object_len]
    return rec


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


# ---------------- BRC-124 (FrameVer 0x02, BRC-12 raw payload) ---------------
FRAME_124_VALID = frame_data(RAWTX)
add_frame("mc124-valid", "mc124-frame", FRAME_124_VALID, "accepted",
          "BRC-124 \u00a7Header Format + \u00a7Payload (92-byte header, FrameVer 0x02, BRC-12 raw tx parses)",
          "well-formed BRC-124 frame carrying a deserializable raw transaction is accepted")
FRAME_124_PROTO = frame_data(RAWTX, b7=0x00, proto=b"\x02\x00")
add_frame("mc124-protover-informational", "mc124-frame", FRAME_124_PROTO, "accepted",
          "BRC-124 \u00a7Protocol Version (the field is informational; receivers do not validate it)",
          "a non-0x02BF protocol version is not validated and stays accepted")
FRAME_124_BAD_MAGIC = bytearray(FRAME_124_VALID); FRAME_124_BAD_MAGIC[3] = 0xE9
add_frame("mc124-bad-magic", "mc124-frame", bytes(FRAME_124_BAD_MAGIC), "rejected:magic",
          "BRC-124 \u00a7Network Magic (frames with incorrect magic are rejected)",
          "magic 0xE3E1F3E9 is rejected at the preamble check")
FRAME_124_RESERVED = frame_data(RAWTX, b7=0x01)
add_frame("mc124-bad-reserved", "mc124-frame", FRAME_124_RESERVED, "rejected:reserved",
          "BRC-124 \u00a7Reserved (byte 7 must be 0x00)",
          "a non-zero reserved byte is rejected")
FRAME_124_WRONG_TAG = bytearray(FRAME_124_VALID); FRAME_124_WRONG_TAG[6] = 0x07
add_frame("mc124-wrong-tag", "mc124-frame", bytes(FRAME_124_WRONG_TAG), "rejected:frame-version",
          "BRC-124 \u00a7Frame Version (any other value causes the frame to be rejected)",
          "FrameVer 0x07 in a BRC-124 frame is rejected as frame-version")
add_hex("mc124-header-truncated", "mc124-frame", FRAME_124_VALID[:60].hex(), "rejected:truncated",
        "BRC-124 \u00a7TCP Transport (reads the 92-byte header before PayLen)",
        "a datagram shorter than the 92-byte header is rejected as truncated")
FRAME_124_TRUNC = u32be(200) + RAWTX[:50]
FRAME_124_TRUNC = MAGIC + PROTO_BE + b"\x02\x00" + TXID + HASHKEY + SEQNUM + SUBTREE + u32be(200) + RAWTX[:50]
add_frame("mc124-payload-truncated", "mc124-frame", FRAME_124_TRUNC, "rejected:payload-length",
          "BRC-124 \u00a7Payload Length (uint32 BE; datagram shorter than PayLen is dropped)",
          "PayloadLen 200 but only 50 payload bytes present is rejected as payload-length")
FRAME_124_BAD_PAYLOAD = frame_data(b"\x41" * 20)
add_frame("mc124-bad-payload", "mc124-frame", FRAME_124_BAD_PAYLOAD, "rejected:payload",
          "BRC-124 \u00a7Payload (BRC-12 raw transaction; must deserialize)",
          "framing is valid but the payload does not deserialize, so the payload is rejected")

# ---------------- BRC-128 (FrameVer 0x02, BRC-30 EF payload) ----------------
FRAME_128_VALID = frame_data(EFTX)
add_frame("mc128-valid", "mc128-frame", FRAME_128_VALID, "accepted",
          "BRC-128 \u00a7Payload Format (BRC-30 EF marker 00 00 00 00 00 EF at payload bytes 4..9)",
          "a well-formed EF payload (marker + ExtendedTx structure) is accepted")
FRAME_128_BAD_MARKER = MAGIC + PROTO_BE + b"\x02\x00" + TXID + HASHKEY + SEQNUM + SUBTREE + u32be(len(RAWTX)) + RAWTX
add_frame("mc128-bad-marker", "mc128-frame", FRAME_128_BAD_MARKER, "rejected:ef-marker",
          "BRC-128 \u00a7Payload Format Detection (BRC-12 raw never matches the EF marker pattern)",
          "payload without the EF marker is rejected at the marker check")
FRAME_128_EF_FAIL = frame_data(bytes.fromhex("02000000" + "0000000000ef") + b"\x01" + b"\x11\x11")
add_frame("mc128-ef-parse-fail", "mc128-frame", FRAME_128_EF_FAIL, "rejected:payload",
          "BRC-128 \u00a7Payload Format (BRC-30 EF; the EF marker is present but the body does not parse)",
          "EF marker present but the EF body does not deserialize, rejected as payload")
FRAME_128_BAD_COUNT = frame_data(bytes.fromhex("02000000" + "0000000000ef") + b"\xfe\xff\xff\xff\xff")
add_frame("mc128-invalid-count-ef", "mc128-frame", FRAME_128_BAD_COUNT, "rejected:payload",
          "BRC-128 \u00a7Payload Format (BRC-30 EF; the declared n_in (4294967295, 4-byte CompactSize) exceeds the remaining cursor bytes; rejected by the checked fits guard, not by unary Nat)",
          "EF marker present; declared n_in is rejected by the checked count guard, rejected as payload")
add_hex("mc128-header-truncated", "mc128-frame", FRAME_128_VALID[:60].hex(), "rejected:truncated",
        "BRC-124 \u00a7TCP Transport (BRC-128 reuses the 92-byte BRC-124 header)",
        "a datagram shorter than the 92-byte header is rejected as truncated")

# -------------------- BRC-142 (FrameVer 0x08 bundle) -------------------------
FRAME_142_VALID = bundle_frame(1, [MEMBER_A, MEMBER_B], group_idx=3, shard_bits=4)
add_frame("mc142-valid", "mc142-frame", FRAME_142_VALID, "accepted",
          "BRC-142 \u00a7Bundle Header + \u00a7Member Format (TxIDsPresent set, GroupIdx within ShardBits, members parse)",
          "two raw members with per-member TxIDs are accepted")
FRAME_142_NO_TXIDS = bundle_frame(0, [MEMBER_NO_TXID, MEMBER_NO_TXID], group_idx=3, shard_bits=4)
add_frame("mc142-valid-no-txids", "mc142-frame", FRAME_142_NO_TXIDS, "accepted",
          "BRC-142 \u00a7Member Format (per-member TxID present only when Flags.TxIDsPresent)",
          "members without TxIDs are accepted when the flag is clear")
FRAME_142_BAD_FLAGS = bundle_frame(2, [MEMBER_NO_TXID], group_idx=3, shard_bits=4)
add_frame("mc142-bad-flags", "mc142-frame", FRAME_142_BAD_FLAGS, "rejected:flags",
          "BRC-142 \u00a7Flags (bits 1-7 reserved, must be 0)",
          "Flags 0x02 is rejected at the reserved-bits check")
FRAME_142_BAD_BITS = bundle_frame(0, [MEMBER_NO_TXID], group_idx=3, shard_bits=13)
add_frame("mc142-bad-shard-bits", "mc142-frame", FRAME_142_BAD_BITS, "rejected:shard-bits",
          "BRC-142 \u00a7ShardBits (1-12 per BRC-129; 0 is unset)",
          "ShardBits 13 is rejected at the shard-bits bound")
FRAME_142_BAD_GROUP = bundle_frame(0, [MEMBER_NO_TXID], group_idx=16, shard_bits=3)
add_frame("mc142-bad-group-idx", "mc142-frame", FRAME_142_BAD_GROUP, "rejected:group-idx",
          "BRC-142 \u00a7GroupIdx + BRC-129 (group index derives at ShardBits, idx < 2^ShardBits)",
          "GroupIdx 16 at ShardBits 3 (idx must be < 8) is rejected as group-idx")
FRAME_142_BAD_RESERVED = bundle_frame(0, [MEMBER_NO_TXID], group_idx=3, shard_bits=4, reserved=1)
add_frame("mc142-bad-reserved", "mc142-frame", FRAME_142_BAD_RESERVED, "rejected:reserved",
          "BRC-142 \u00a7Bundle Header (byte 59 Reserved must be 0x00)",
          "a non-zero reserved byte is rejected")
add_hex("mc142-header-truncated", "mc142-frame", FRAME_142_VALID[:40].hex(), "rejected:truncated",
        "BRC-142 \u00a7Bundle Header (66 bytes fixed)",
        "a datagram shorter than the 66-byte bundle header is rejected as truncated")
FRAME_142_PAST_END = bundle_frame(0, [u16be(500) + b"\x42" * 20], group_idx=3, shard_bits=4)
add_frame("mc142-member-past-end", "mc142-frame", FRAME_142_PAST_END, "rejected:member",
          "BRC-142 \u00a7Error Handling (Member runs past PayloadLen: silent drop, malformed)",
          "a member TxLen that runs past the member section is rejected as member")
FRAME_142_BAD_MEMBER_TX = bundle_frame(0, [u16be(40) + b"\x42" * 40], group_idx=3, shard_bits=4)
add_frame("mc142-member-tx", "mc142-frame", FRAME_142_BAD_MEMBER_TX, "rejected:member-tx",
          "BRC-142 \u00a7Member Format (a member is a BRC-12 raw or BRC-30 EF transaction)",
          "member bytes that parse as neither BRC-12 nor BRC-30 EF are rejected as member-tx")
MEMBER_EF = member(EFTX, True)
FRAME_142_VALID_EF_MEMBER = bundle_frame(1, [MEMBER_EF], group_idx=3, shard_bits=4)
add_frame("mc142-member-valid-ef", "mc142-frame", FRAME_142_VALID_EF_MEMBER, "accepted",
          "BRC-142 \u00a7Member Format (a member is a BRC-12 raw or BRC-30 EF transaction) + BRC-30 Extended Format",
          "a member that is a well-formed BRC-30 EF transaction (marker + ExtendedTx; EF checked decoder) is accepted")
EF_TX_BAD_COUNT = bytes.fromhex("02000000" + "0000000000ef") + b"\xfe\xff\xff\xff\xff"
MEMBER_BAD_COUNT = member(EF_TX_BAD_COUNT, False)
FRAME_142_BAD_COUNT = bundle_frame(0, [MEMBER_BAD_COUNT], group_idx=3, shard_bits=4)
add_frame("mc142-member-invalid-count-ef", "mc142-frame", FRAME_142_BAD_COUNT, "rejected:member-tx",
          "BRC-142 \u00a7Member Format + BRC-30 (the declared n_in of the EF member (4294967295, 4-byte CompactSize) exceeds the remaining cursor bytes; rejected by the checked fits guard)",
          "an EF member whose declared n_in fails the checked count guard is rejected as member-tx")
FRAME_142_COUNT_MISMATCH = bundle_frame(0, [MEMBER_NO_TXID], group_idx=3, shard_bits=4, tx_count=2)
add_frame("mc142-member-count-mismatch", "mc142-frame", FRAME_142_COUNT_MISMATCH, "rejected:member-count",
          "BRC-142 \u00a7Member Format (TxCount is a cross-check; parsers read members until PayloadLen)",
          "TxCount 2 but only one member present is rejected as member-count")

# ------------- BRC-149 (FrameVer 0x09 BEEF object frame) --------------------
TOP0 = TOPIC_0
TOP1 = TOPIC_1
TOPIC_ID0 = hashlib.sha256(TOP0).digest()
RECORD = submission_record((TOP0, TOP1), record_ver=1)
FRAME_149_RECORD = frame_beef(1, TOPIC_ID0, RECORD)
add_frame("mc149-valid-record", "mc149-frame", FRAME_149_RECORD, "accepted",
          "BRC-149 \u00a7Submission record (Tag 0xBEEF, RecordVer 0x01, TopicCount 1..15, ObjectLen >= 1) + \u00a7TopicID (SHA256 of first topic)",
          "a well-formed submission record with TopicID == SHA256(first topic) is accepted")
FRAME_149_RECORD_ZERO = frame_beef(0, TOPIC_ID0, RECORD)
add_frame("mc149-valid-record-deliver-zero", "mc149-frame", FRAME_149_RECORD_ZERO, "accepted",
          "BRC-149 \u00a7DeliverCount (0 is the legacy encoding, read as 1)",
          "DeliverCount 0 is accepted as the legacy encoding")
BARE_0200 = bytes([2, 0, 190, 239]) + b"\x03" * 44
FRAME_149_BARE = frame_beef(2, TOPIC_ID0, BARE_0200)
add_frame("mc149-valid-bare-object", "mc149-frame", FRAME_149_BARE, "accepted",
          "BRC-149 \u00a7Object leading bytes (0200BEEF = BEEF V2)",
          "a bare BEEF V2 object is accepted")
BARE_ATOMIC = bytes([1, 1, 1, 1]) + TXID
FRAME_149_ATOMIC = frame_beef(1, TOPIC_ID0, BARE_ATOMIC)
add_frame("mc149-valid-atomic-bare", "mc149-frame", FRAME_149_ATOMIC, "accepted",
          "BRC-149 \u00a7Object leading bytes (01010101 + 32-byte subject TxID = Atomic BEEF)",
          "a bare Atomic BEEF object is accepted")
RECORD_BADVW = submission_record((TOP0,), record_ver=1, object_marker=bytes([0xDE, 0xAD, 0xBE, 0xEF]), object_tail=b"\x00" * 40)
FRAME_149_BADVW = frame_beef(1, TOPIC_ID0, RECORD_BADVW)
add_frame("mc149-bad-version-word", "mc149-frame", FRAME_149_BADVW, "rejected:version-word",
          "BRC-149 \u00a7Object leading bytes (version word must be 0100BEEF, 0200BEEF or 01010101)",
          "an object with an unknown leading marker is rejected as version-word")
RECORD_BADVER = submission_record((TOP0,), record_ver=2)
FRAME_149_BADVER = frame_beef(1, TOPIC_ID0, RECORD_BADVER)
add_frame("mc149-bad-record-version", "mc149-frame", FRAME_149_BADVER, "rejected:record-version",
          "BRC-149 \u00a7Submission record (RecordVer is 0x01)",
          "RecordVer 0x02 is rejected as record-version")
RECORD_ZERO_TC = b"\xbe\xef" + bytes([1, 0]) + u32be(4) + bytes([1, 0, 190, 239])
FRAME_149_ZERO_TC = frame_beef(1, TOPIC_ID0, RECORD_ZERO_TC)
add_frame("mc149-bad-topic-count", "mc149-frame", FRAME_149_ZERO_TC, "rejected:topic-count",
          "BRC-149 \u00a7Submission record (TopicCount 1..15)",
          "TopicCount 0 is rejected as topic-count")
RECORD_BAD_NL = submission_record((TOP0,), name_len_override=65)
FRAME_149_BAD_NL = frame_beef(1, TOPIC_ID0, RECORD_BAD_NL)
add_frame("mc149-bad-name-len", "mc149-frame", FRAME_149_BAD_NL, "rejected:name-len",
          "BRC-149 \u00a7Submission record (NameLen 1..64)",
          "a NameLen byte of 65 is rejected as name-len")
RECORD_ZERO_OL = submission_record((TOP0,), object_tail=b"", object_len=0)
FRAME_149_ZERO_OL = frame_beef(1, TOPIC_ID0, RECORD_ZERO_OL)
add_frame("mc149-bad-object-len", "mc149-frame", FRAME_149_ZERO_OL, "rejected:object-len",
          "BRC-149 \u00a7Submission record (ObjectLen >= 1)",
          "ObjectLen 0 is rejected as object-len")
FRAME_149_WRONG_TOPIC = frame_beef(1, hashlib.sha256(b"tm_other").digest(), RECORD)
add_frame("mc149-topic-id-mismatch", "mc149-frame", FRAME_149_WRONG_TOPIC, "rejected:topic-id",
          "BRC-149 \u00a7Submission record (an ingress MUST reject a pre-framed record whose header TopicID is not the hash of its first topic)",
          "header TopicID != SHA256(first topic) is rejected as topic-id")
FRAME_149_DELIVER3 = frame_beef(3, TOPIC_ID0, RECORD)
add_frame("mc149-deliver-exceeds", "mc149-frame", FRAME_149_DELIVER3, "rejected:deliver-count",
          "BRC-149 \u00a7DeliverCount (how many of the payload record's leading topics are deliverable; normalized 0 reads as 1)",
          "DeliverCount 3 with a 2-topic record exceeds the deliverable prefix, rejected as deliver-count")
FRAME_149_WRONG = bytearray(FRAME_149_RECORD); FRAME_149_WRONG[6] = 0x05
add_frame("mc149-wrong-tag", "mc149-frame", bytes(FRAME_149_WRONG), "rejected:frame-version",
          "BRC-149 \u00a7BEEF object frame (FrameVer 0x09; any other value is handled by a different decoder)",
          "FrameVer 0x05 in a BRC-149 frame is rejected as frame-version")
add_hex("mc149-header-truncated", "mc149-frame", FRAME_149_RECORD[:60].hex(), "rejected:truncated",
        "BRC-149 \u00a7BEEF object frame (92-byte header layout reuse)",
        "a datagram shorter than the 92-byte header is rejected as truncated")
FRAME_149_TRUNC = MAGIC + PROTO_BE + b"\x09\x01" + hashlib.sha256(hashlib.sha256(RECORD).digest()).digest() + HASHKEY + SEQNUM + TOPIC_ID0 + u32be(500) + RECORD[:20]
add_frame("mc149-payload-truncated", "mc149-frame", FRAME_149_TRUNC, "rejected:payload-length",
        "BRC-149 \u00a7BEEF object frame (PayloadLen uint32 BE; datagram longer/shorter than PayloadLen is rejected)",
        "PayloadLen 500 but only 20 payload bytes present is rejected as payload-length")
ARG = RECORD[:8]  # unused, keeps generator shape uniform
add_frame("mc149-content-id-match", "mc149-content-id", FRAME_149_RECORD, "content-id-match",
          "BRC-149 \u00a7BEEF object frame (ContentID = SHA256d(payload bytes))",
          "ContentID verification over the payload matches, report content-id-match")
FRAME_149_BAD_CID = bytearray(FRAME_149_RECORD); FRAME_149_BAD_CID[8] ^= 0xFF
add_frame("mc149-content-id-mismatch", "mc149-content-id", bytes(FRAME_149_BAD_CID), "content-id-mismatch",
          "BRC-149 \u00a7BEEF object frame (ContentID is the object's identity over the payload as carried)",
          "ContentID verification over the payload does not match, report content-id-mismatch")
DELIVERY_PAYLOAD = RECORD
DELIVERY = TOPIC_ID0 + u32be(len(DELIVERY_PAYLOAD)) + DELIVERY_PAYLOAD
add_frame("mc149-delivery-record-ok", "mc149-delivery-record", DELIVERY, "accepted",
          "BRC-149 \u00a7Delivery record (TopicID 32B + PayloadLen uint32 BE >= 1 + payload verbatim)",
          "a well-formed delivery record is accepted")
DELIVERY_ZERO = TOPIC_ID0 + u32be(0)
add_frame("mc149-delivery-record-zero-len", "mc149-delivery-record", DELIVERY_ZERO, "rejected:payload-length",
          "BRC-149 \u00a7Delivery record (PayloadLen >= 1)",
          "PayloadLen 0 in a delivery record is rejected as payload-length")

jsonl = os.path.join(HERE, "contract_fixtures.jsonl")
with open(jsonl, "w", encoding="utf-8", newline="\n") as f:
    for c in CASES:
        f.write(json.dumps({k: v for k, v in c.items() if v is not None}, sort_keys=False) + "\n")

batch = os.path.join(HERE, "contract_fixtures.txt")
with open(batch, "w", encoding="utf-8", newline="\n") as f:
    for c in CASES:
        f.write("{}|{}|{}|{}|{}\n".format(c["id"], c["capability"], c["input_hex"],
                                          c["expected"]["kind"], c["expected"]["value"]))

print("wrote", jsonl, "(%d fixtures)" % len(CASES))
