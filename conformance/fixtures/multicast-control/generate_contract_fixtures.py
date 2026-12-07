#!/usr/bin/env python3
"""
Regenerate the multicast-control contract corpus (bsv-plan-cat-multicast-control).

  conformance/fixtures/multicast-control/contract_fixtures.jsonl
  conformance/fixtures/multicast-control/contract_fixtures.txt

Sources: BRC-126 (NACK/MISS/ACK/THROTTLED/ADVERT), BRC-127 (SubtreeGroupAnnounce),
BRC-129 (multicast group address assignments), BRC-139 (ShardManifest), BRC-82
(background, no wire form). Expected values are pinned from the BRC texts;
frames are hand-built here with Python hashlib for SHA-256 and an inline
CRC-32C; frames are NOT taken from any implementation under test. Self-contained;
pure stdlib.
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
GROUP_ID = bytes.fromhex("a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6")
SRCID = bytes.fromhex("fd20") + b"\x00" * 13 + b"\x24"  # fd20::24


# ---------------- CRC-32C (Castagnoli, reflected) ----------------------------
def crc32c(msg: bytes) -> int:
    crc = 0xFFFFFFFF
    for b in msg:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F63B78 if crc & 1 else 0)
    return crc ^ 0xFFFFFFFF


def u32be(n: int) -> bytes:
    return n.to_bytes(4, "big")


def u16be(n: int) -> bytes:
    return n.to_bytes(2, "big")


def u64be(n: int) -> bytes:
    return n.to_bytes(8, "big")


def preamble(msgtype: int) -> bytes:
    return MAGIC + PROTO + bytes([msgtype])


# ---------------- BRC-126 datagrams -------------------------------------------
def nack(flags=0, hashkey=HASHKEY, start=1235, end=1235, subtree=SUBTREE) -> bytes:
    return (preamble(0x10) + bytes([flags]) + hashkey + u64be(start) + u64be(end) + subtree)


def fixed16(msgtype, flags=0, seq=1235) -> bytes:
    return preamble(msgtype) + bytes([flags]) + u64be(seq)


def advert(scope=0x05, nack_port=9300, tier=0, pref=128, beacon=60, flags=0x10,
           instance_id=0xA1B2C3D4, reserved4=b"\x00\x00\x00\x00", reserved16=b"\x00" * 16) -> bytes:
    return (preamble(0x20) + bytes([scope]) + SRCID + u16be(nack_port) + bytes([tier, pref])
            + u16be(beacon) + u16be(flags) + u32be(instance_id)
            + reserved4 + reserved16)


# ---------------- BRC-127 datagrams -------------------------------------------
def group_announce(flags=0, subtree=SUBTREE, group_id=GROUP_ID, epoch=1746800000, ttl=0, reserved=0) -> bytes:
    return (preamble(0x30) + bytes([flags]) + subtree + group_id + u32be(epoch) + u16be(ttl) + u16be(reserved))


# ---------------- BRC-129 constants -------------------------------------------
def first4(b0, b1, b2, b3) -> bytes:
    return bytes([b0, b1, b2, b3])


# ---------------- BRC-139 manifest ---------------------------------------------
GEN = bytes.fromhex("00112233445566778899aabbccddeeff")


def manifest(flags=0x02, shard_bits=12, role=0, groups=None, bitmap=None,
             sources=(), ttl=900, interval=300, epoch=1700000000,
             succ_shard_bits=None, succ_flags=0, domains=b"\x01\x0c\x01\x04\x00\x00\x00\x10" + bytes(16),
             instance_id=0xA1B2C3D4, generation_id=GEN,
             source_count_override=None, group_count_override=None,
             bitmap_bytes_override=None, crc_patch=True) -> bytes:
    """flags bit0 GroupsValid, bit1 Authoritative, bit4 SourcesValid, bit5 PilotOnly, bit6 SuccessorValid, bit7 DomainsValid."""
    groups_valid = bool(flags & 0x01)
    sources_valid = bool(flags & 0x10)
    successor_valid = bool(flags & 0x40)
    domains_valid = bool(flags & 0x80)
    if groups is None and bitmap is None:
        list_payload = b""
        bitmap_payload = b""
        group_count = 0
        bitmap_bytes = 0
    elif bitmap is not None:
        list_payload = b""
        bitmap_payload = bytes(bitmap)
        group_count = 0
        bitmap_bytes = len(bitmap_payload)
    else:
        list_payload = b"".join(u16be(g) for g in groups)
        bitmap_payload = b""
        group_count = len(groups)
        bitmap_bytes = 0
    if source_count_override is not None:
        source_count = source_count_override
    else:
        source_count = len(sources)
    if group_count_override is not None:
        group_count = group_count_override
    if bitmap_bytes_override is not None:
        bitmap_bytes = bitmap_bytes_override
    sources_payload = b"".join(bytes(16) for _ in sources)
    if successor_valid:
        succ = GEN + bytes([succ_shard_bits, succ_flags]) + b"\x00\x00" + u32be(1700000600)
    else:
        succ = b""
    if domains_valid:
        domains_payload = bytes([1]) + domains
    else:
        domains_payload = b""
    body = (preamble(0x40) + bytes([flags]) + SRCID + u32be(instance_id) + u32be(epoch)
            + u16be(ttl) + u16be(interval) + bytes([shard_bits, role])
            + u16be(group_count) + u16be(bitmap_bytes) + u16be(source_count)
            + b"\x00\x00\x00\x00" + generation_id
            + list_payload + bitmap_payload + sources_payload + succ + domains_payload)
    if crc_patch:
        crc = crc32c(body)
        body = body[:44] + u32be(crc) + body[48:]
    return body


# ---------------- corpus --------------------------------------------------------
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


# ---------------- BRC-126 — NACK + 16-byte responses + ADVERT -----------------
add_frame("mc126-nack-valid", "nack-frame", nack(), "accepted",
          "BRC-126 §NACK Wire Format (magic, MsgType 0x10, Flags 0x00 reserved, StartSeq <= EndSeq)",
          "a well-formed NACK with StartSeq == EndSeq is accepted")
add_frame("mc126-nack-proxied", "nack-frame", nack(flags=0x01), "accepted",
          "BRC-126 §NACK Wire Format (bit 0 Proxied; bits 1-7 reserved, must be 0)",
          "the Proxied flag alone is accepted")
add_frame("mc126-nack-bad-flags", "nack-frame", nack(flags=0x02), "rejected:flags",
          "BRC-126 §NACK Wire Format (bits 1-7 reserved, must be 0)",
          "a non-Proxied bit in the flags byte is rejected")
add_frame("mc126-nack-range-reversed", "nack-frame", nack(start=1235, end=10), "rejected:seq-range",
          "BRC-126 §NACK Wire Format (StartSeq / EndSeq; StartSeq <= EndSeq)",
          "StartSeq > EndSeq is rejected as seq-range")
add_frame("mc126-miss-valid", "fixed16-frame", fixed16(0x11, flags=0, seq=0), "accepted",
          "BRC-126 §MISS Response (Flags must be 0x00; SeqNum always 0 on MISS)",
          "a MISS with flags 0 and SeqNum 0 is accepted")
add_frame("mc126-miss-nonzero-flags", "fixed16-frame", fixed16(0x11, flags=0x01, seq=0), "rejected:flags",
          "BRC-126 §MISS Response (Flags reserved, must be 0x00)",
          "a MISS with a non-zero flags byte is rejected as flags")
add_frame("mc126-miss-nonzero-seq", "fixed16-frame", fixed16(0x11, flags=0, seq=5), "rejected:seq-zero",
          "BRC-126 §MISS Response (SeqNum always 0 on MISS)",
          "a MISS with SeqNum 5 is rejected as seq-zero")
add_frame("mc126-ack-valid", "fixed16-frame", fixed16(0x12, flags=0x01, seq=1235), "accepted",
          "BRC-126 §ACK Response (Flags 0x01 = multicast sent)",
          "an ACK with the multicast-sent bit is accepted")
add_frame("mc126-ack-unicast", "fixed16-frame", fixed16(0x12, flags=0x02, seq=1235), "accepted",
          "BRC-126 §ACK Response (Flags 0x02 = unicast sent)",
          "an ACK with the unicast-sent bit is accepted")
add_frame("mc126-ack-bad-flags", "fixed16-frame", fixed16(0x12, flags=0x04, seq=1235), "rejected:flags",
          "BRC-126 §ACK Response (bits 2-7 reserved, must be 0)",
          "an ACK with a reserved bit set is rejected as flags")
add_frame("mc126-throttled-valid", "fixed16-frame", fixed16(0x13, flags=0x03, seq=1235), "accepted",
          "BRC-126 §THROTTLED Response (bits 0-3 = backoff bucket; bits 4-7 reserved)",
          "a THROTTLED with backoff bucket 3 (~1 s) is accepted")
add_frame("mc126-throttled-bad-flags", "fixed16-frame", fixed16(0x13, flags=0x10, seq=1235), "rejected:flags",
          "BRC-126 §THROTTLED Response (bits 4-7 reserved)",
          "a THROTTLED with bit 4 set is rejected as flags")
add_frame("mc126-advert-valid", "advert-frame", advert(), "accepted",
          "BRC-126 §ADVERT Wire Format (Scope 0x05/0x08/0x0E or 0xFF all-scopes; Tier 0-254; reserved fields zero)",
          "a well-formed site-scope ADVERT is accepted")
add_frame("mc126-advert-bad-scope", "advert-frame", advert(scope=0x01), "rejected:scope",
          "BRC-126 §ADVERT Wire Format / §Beacon Scopes (0x05, 0x08, 0x0E; 0xFF is the all-scopes encoding)",
          "a scope byte outside the defined set is rejected as scope")
add_frame("mc126-advert-static-tier", "advert-frame", advert(tier=0xFF), "rejected:tier",
          "BRC-126 §Tier / Preference Model (ADVERT-discovered endpoints carry Tier 0-254; 0xFF is static-seed only)",
          "Tier 0xFF on the wire is rejected as tier")
add_frame("mc126-advert-bad-flags", "advert-frame", advert(flags=0x01), "rejected:flags",
          "BRC-126 §ADVERT Flags Bitmask (0x01 reserved, must be zero; only 0x02/0x04/0x08/0x10 are named)",
          "the reserved flag bit 0x01 is rejected as flags")
add_frame("mc126-advert-bad-flags-0x20", "advert-frame", advert(flags=0x20), "rejected:flags",
          "BRC-126 §ADVERT Flags Bitmask (bits 5-7 are unnamed and must be zero)",
          "an unnamed flag bit (0x20) is rejected as flags")
add_frame("mc126-advert-reserved4-nonzero", "advert-frame", advert(reserved4=b"\x00\x00\x00\x01"), "rejected:reserved",
          "BRC-126 §ADVERT Wire Format (offset 36 Reserved must be 0x00000000)",
          "a non-zero reserved4 field is rejected as reserved")
add_frame("mc126-advert-reserved16-nonzero", "advert-frame", advert(reserved16=b"\x00" * 15 + b"\x01"), "rejected:reserved",
          "BRC-126 §ADVERT Wire Format (offset 40 Reserved, 16 bytes, must be all zeros)",
          "a non-zero reserved16 field is rejected as reserved")

# ---------------- BRC-127 — SubtreeGroupAnnounce ------------------------------
add_frame("mc127-valid", "group-announce-frame", group_announce(), "accepted",
          "BRC-127 §SubtreeGroupAnnounce Wire Format (magic, MsgType 0x30, Flags 0x00, SubtreeID, GroupID, Epoch, TTL, Reserved 0x0000)",
          "a well-formed SubtreeGroupAnnounce is accepted")
add_frame("mc127-bad-flags", "group-announce-frame", group_announce(flags=0x01), "rejected:flags",
          "BRC-127 §Flags (all bits reserved, must be zero)",
          "a non-zero flags byte is rejected as flags")
add_frame("mc127-bad-reserved", "group-announce-frame", group_announce(reserved=1), "rejected:reserved",
          "BRC-127 §SubtreeGroupAnnounce Wire Format (Reserved must be 0x0000)",
          "a non-zero reserved field is rejected as reserved")
add_frame("mc127-bad-magic", "group-announce-frame", bytearray(group_announce())[:3] + b"\xE9" + group_announce()[4:], "rejected:magic",
          "BRC-127 §SubtreeGroupAnnounce Wire Format (network magic 0xE3E1F3E8)",
          "a corrupt magic is rejected as magic")

# ---------------- BRC-129 — address derivation and bounds -----------------------
add_frame("mc129-group-index-8bit", "mc129-group-index", first4(0x12, 0x34, 0x56, 0x78) + bytes([8]), "00000012",
          "BRC-129 §Data-Plane Shard Groups (groupIndex = BE(txid[0:4]) >> (32 - shardBits) & (2^shardBits - 1))",
          "0x12345678 at shardBits 8 yields group index 18 (0x12)")
add_frame("mc129-group-index-12bit", "mc129-group-index", first4(0x12, 0x34, 0x56, 0x78) + bytes([12]), "00000123",
          "BRC-129 §Data-Plane Shard Groups (shardBits <= 12 keeps indices within 0x0000-0x0FFF)",
          "0x12345678 at shardBits 12 yields group index 291 (0x123)")
add_frame("mc129-group-index-0bit", "mc129-group-index", first4(0x12, 0x34, 0x56, 0x78) + bytes([0]), "00000000",
          "BRC-129 §Data-Plane Shard Groups (shardBits == 0 is the single-group plane; index 0 for every object)",
          "shardBits 0 yields group index 0")
add_frame("mc129-shard-index-max", "mc129-shard", bytes([0x0F, 0xFF]), "accepted",
          "BRC-129 §Data-Plane Shard Groups (shard group indices MUST occupy 0x0000-0x0FFF)",
          "0x0FFF is a legal maximum shard group index")
add_frame("mc129-shard-index-over", "mc129-shard", bytes([0x10, 0x00]), "rejected:shard-bits",
          "BRC-129 §Data-Plane Shard Groups (indices at or above 0x1000 MUST NOT be used as shard group indices)",
          "0x1000 is rejected as a shard group index")
add_frame("mc129-control-fffd", "mc129-control", bytes([0xFF, 0xFD]), "control",
          "BRC-129 §Control-Plane Reserved Indices (0xF800-0xFFFF) — 0xFFFD is the beacon group",
          "0xFFFD is classified as the control plane")
add_frame("mc129-control-f7ff", "mc129-control", bytes([0xF7, 0xFF]), "data",
          "BRC-129 §Free Space and Specialty Transmission Domains (0x1000-0xF7FF are not control-plane)",
          "0xF7FF is classified as data-plane free space")

# ---------------- BRC-139 — ShardManifest --------------------------------------
GROUP_LIST = manifest(flags=0x03, shard_bits=12, groups=[1, 3])
add_frame("mc139-valid-list", "manifest-frame", GROUP_LIST, "accepted",
          "BRC-139 §ShardManifest Wire Format (list-form payload: sorted ascending, no duplicates) + §ManifestCRC",
          "an authoritative list-form manifest with a valid CRC is accepted")
BITMAP_OK = manifest(flags=0x03, shard_bits=4, bitmap=[0x05, 0x00])
add_frame("mc139-valid-bitmap", "manifest-frame", BITMAP_OK, "accepted",
          "BRC-139 §Encoding-form rules (bitmap form: exactly BitmapBytes bytes; bits at positions >= 2^ShardBits are zero)",
          "a bitmap with bits 0 and 2 set at shardBits 4 is accepted")
add_frame("mc139-bitmap-beyond-shard", "manifest-frame", manifest(flags=0x03, shard_bits=4, bitmap=[0x05, 0x00, 0x01]), "rejected:malformed-groups",
          "BRC-139 §Encoding-form rules (bits at positions >= 2^ShardBits MUST be zero)",
          "a bitmap with bit 16 set at shardBits 4 is rejected as malformed-groups")
add_frame("mc139-list-beyond-shard", "manifest-frame", manifest(flags=0x03, shard_bits=4, groups=[16]), "rejected:group-idx",
          "BRC-129 §Data-Plane Shard Groups (groupIndex << (32 - shardBits) remains within 2^shardBits)",
          "a list entry of 16 at shardBits 4 is rejected as group-idx")
add_frame("mc139-list-unsorted", "manifest-frame", manifest(flags=0x03, shard_bits=12, groups=[3, 1]), "rejected:malformed-groups",
          "BRC-139 §Encoding-form rules (list form: sorted ascending, no duplicates)",
          "a descending list is rejected as malformed-groups")
add_frame("mc139-list-dupe", "manifest-frame", manifest(flags=0x03, shard_bits=12, groups=[1, 1]), "rejected:malformed-groups",
          "BRC-139 §Encoding-form rules (list form: no duplicates)",
          "a duplicate list entry is rejected as malformed-groups")
add_frame("mc139-groups-both-zero", "manifest-frame", manifest(flags=0x01, shard_bits=12, groups=None, bitmap=None), "rejected:malformed-groups",
          "BRC-139 §Encoding-form rules (GroupsValid=1 with both BitmapBytes and GroupCount zero is malformed)",
          "GroupsValid=1 with both counts zero is rejected as malformed-groups")
_BOTH_FORMS = (preamble(0x40) + bytes([0x01]) + SRCID + u32be(0xA1B2C3D4) + u32be(1700000000)
               + u16be(900) + u16be(300) + bytes([12, 0])
               + u16be(2) + u16be(1) + u16be(0) + b"\x00\x00\x00\x00" + GEN
               + u16be(1) + u16be(3) + bytes([5]))
_BOTH_FORMS = _BOTH_FORMS[:44] + u32be(crc32c(_BOTH_FORMS)) + _BOTH_FORMS[48:]
add_frame("mc139-groups-both-forms", "manifest-frame", _BOTH_FORMS, "rejected:malformed-groups",
          "BRC-139 §Encoding-form rules (GroupsValid=1 with both BitmapBytes>0 and GroupCount>0 is malformed)",
          "GroupsValid=1 with both forms present is rejected as malformed-groups")
add_frame("mc139-pilot-no-auth", "manifest-frame", manifest(flags=0x20, shard_bits=12, role=3), "rejected:flags",
          "BRC-139 §Flags (Consumers MUST reject PilotOnly=1 && Authoritative=0 as malformed)",
          "PilotOnly=1 without Authoritative=1 is rejected as flags")
add_frame("mc139-successor-no-auth", "manifest-frame", manifest(flags=0x40, shard_bits=12, succ_shard_bits=12), "rejected:flags",
          "BRC-139 §Flags (Consumers MUST reject SuccessorValid=1 && Authoritative=0 as malformed)",
          "SuccessorValid=1 without Authoritative=1 is rejected as flags")
add_frame("mc139-bad-shard-bits", "manifest-frame", manifest(flags=0x02, shard_bits=13), "rejected:shard-bits",
          "BRC-139 §ShardBits (MUST be <= 12 per BRC-129)",
          "ShardBits 13 is rejected as shard-bits")
add_frame("mc139-role-8", "manifest-frame", manifest(flags=0x02, shard_bits=12, role=8), "rejected:role",
          "BRC-139 §RoleHint (values 6 and 7 are assigned by BRC-148; values above those remain reserved)",
          "RoleHint 8 is rejected as role")
add_frame("mc139-sources-zero", "manifest-frame", manifest(flags=0x12, shard_bits=12, sources=(), source_count_override=0), "rejected:malformed-sources",
          "BRC-139 §Sources payload (Consumers MUST reject the datagram when SourcesValid=1 && SourceCount=0)",
          "SourcesValid=1 with SourceCount=0 is rejected as malformed-sources")
add_frame("mc139-sourcecount-without-valid", "manifest-frame", manifest(flags=0x02, shard_bits=12, sources=(b"\x01" * 16,), source_count_override=1), "rejected:malformed-sources",
          "BRC-139 §Sources payload (Consumers MUST reject the datagram when SourcesValid=0 && SourceCount>0)",
          "SourceCount=1 with SourcesValid=0 is rejected as malformed-sources")
add_frame("mc139-successor-jump", "manifest-frame", manifest(flags=0x42, shard_bits=12, succ_shard_bits=9), "rejected:malformed-successor",
          "BRC-139 §Successor block (SuccessorShardBits MUST satisfy |SuccessorShardBits - ShardBits| <= 1)",
          "a successor shard bits jump of 3 is rejected as malformed-successor")
add_frame("mc139-successor-ok", "manifest-frame", manifest(flags=0x42, shard_bits=12, succ_shard_bits=11), "accepted",
          "BRC-139 §Successor block (SuccessorShardBits within one of ShardBits, 0-12, is accepted; requires Authoritative)",
          "a successor within one shard bit is accepted")
add_frame("mc139-crc-mismatch", "manifest-frame", bytearray(GROUP_LIST)[:44] + bytearray([(GROUP_LIST[44] + 1) & 0xFF]) + GROUP_LIST[45:], "rejected:crc",
          "BRC-139 §ManifestCRC (CRC32C over the whole datagram with the CRC bytes treated as zero; MUST verify)",
          "a manifest with a bad ManifestCRC is rejected as crc")

add_frame("mc139-shutdown-ok", "manifest-frame", manifest(flags=0x06, shard_bits=12), "accepted",
          "BRC-139 §Flags (Shutdown is bit 2; consumers MAY evict immediately; it is not an error)",
          "a manifest with Authoritative|Shutdown is accepted")
add_frame("mc139-domains-valid-ok", "manifest-frame", manifest(flags=0x82, shard_bits=12), "accepted",
          "BRC-148/BRC-139 §Flags (bit 7 DomainsValid; a non-BRC-148 consumer must not interpret the Domains section yet may accept the datagram)",
          "a manifest with DomainsValid set and a Domains descriptor appended is accepted (bit 7 ignored)")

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
