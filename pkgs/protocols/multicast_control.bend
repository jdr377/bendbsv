import Base
import ../primitives/u64.bend as U64
import ../primitives/cursor.bend as Cursor
import ../primitives/bytes.bend as Bytes
import ../primitives/hash.bend as Hash
import ../primitives/validated.bend as Validated

# ==============================================================================
# BRC-82 / BRC-126 / BRC-127 / BRC-129 / BRC-139 multicast control records
# (bsv-plan-cat-multicast-control)
# References: ReferenceRepos/BRCs/peer-to-peer/0082.md (BRC-82, scalable IPv6 multicast for BSV broadcast)
#             ReferenceRepos/BRCs/transactions/0126.md (BRC-126, NACK retransmission protocol)
#             ReferenceRepos/BRCs/transactions/0127.md (BRC-127, Subtree group announcement frame)
#             ReferenceRepos/BRCs/transactions/0129.md (BRC-129, IPv6 multicast group address assignments)
#             ReferenceRepos/BRCs/transactions/0139.md (BRC-139, Multicast shard manifest announcement)
#
# WHAT THIS MODULE IS
#   * Checked discriminants, widths and reserved-bit/flag gates for the five
#     control datagrams:
#       BRC-126 NACK (MsgType 0x10, 64B): magic; Flags with bit0 Proxied and
#         bits 1-7 reserved-zero; StartSeq <= EndSeq as checked U64 comparison
#         (single-frame retrieval pins StartSeq == EndSeq; range requests are
#         reserved). HashKey == 0 is legal and explicitly bypasses the retry
#         endpoint's per-flow NACK-storm cap (never an error).
#       BRC-126 MISS / ACK / THROTTLED (MsgType 0x11 / 0x12 / 0x13, 16B):
#         MISS requires Flags == 0 and SeqNum == 0; ACK flags are a two-bit
#         mask {0, 1, 2} (multicast/unicast sent; bits 2-7 reserved-zero);
#         THROTTLED flags are a four-bit backoff bucket (bits 4-7 reserved).
#       BRC-126 ADVERT (MsgType 0x20, 56B): Scope in {5, 8, 14, 255} (site /
#         org / global / all-scopes); Tier 0..254 (0xFF is reserved for
#         static seeds — it is not legal on the wire); Flags restricted to
#         the named capability bits {0x02, 0x04, 0x08, 0x10}; reserved fields
#         must be zero.
#       BRC-127 SubtreeGroupAnnounce (MsgType 0x30, 64B): magic; Flags must be
#         0; SubtreeID (32B) and GroupID (16B) carried opaque; Epoch uint32
#         BE; TTL uint16 BE; reserved 2-byte field must be 0x0000.
#       BRC-129 addressing rules: the group derivation
#         (groupIndex = BE(txid[0:4]) >> (32 - ShardBits) & (2^ShardBits - 1)),
#         the data-plane shard index bound (<= 0x0FFF), the control-plane
#         reserved range (0xF800-0xFFFF) and the pinned control indices
#         (0xFFFA block-header egress, 0xFFFB subtree announce,
#         0xFFFC subtree group announce, 0xFFFD beacon,
#         0xFFFE block broadcast) as pure predicates/derivers.
#       BRC-139 ShardManifest (MsgType 0x40, 64-byte header + variable
#         payload): magic; Flags with the named bits; PilotOnly=1 &&
#         Authoritative=0 is malformed (explicit MUST); SuccessorValid=1 &&
#         Authoritative=0 is malformed (explicit MUST); ShardBits <= 12; the
#         encoding-form rules (GroupsValid=1 with both BitmapBytes and
#         GroupCount zero, or both nonzero, is malformed); list-form payload
#         (GroupCount uint16 BE entries, sorted ascending, unique, each
#         < 2^ShardBits); bitmap form (bits >= 2^ShardBits must be zero);
#         sources (SourcesValid=1 requires SourceCount >= 1 and vice versa);
#         successor (SuccessorValid requires the successor's ShardBits to
#         differ by <= 1); RoleHint 0..7 accepted (6, 7 are the BRC-148
#         hints, accepted and not interpreted); ManifestCRC (CRC32C over the
#         whole datagram with the CRC bytes zeroed) MUST verify.
#   * BRC-82 (scalable IPv6 multicast architecture) is background context:
#     it specifies routers, tiers and payment integration, none of which has
#     a wire form. Every BRC-82-adjacent statement is ledgered as a
#     dependency or adapter duty, never as parsed evidence.
#
# WHAT THIS MODULE IS NOT
#   * No joins, no multicast operations, no registry maintenance, no eviction
#     timers, no NACK dispatch, no beacon emission, no retransmission.
#     Joining is an MLD/mBGP/routing concern (BRC-82), a host duty; NACK
#     dispatch, the escalation state machine and tier/preference ordering are
#     host duties (BRC-126), never wired here.
#   * No liveness or TTL evaluation, no conflict tracking, no concurrency.
#   * No authentication of announcements; parsing a record never proves
#     issuer identity (ADVERT/announces carry no signatures at this boundary).
# ==============================================================================

# A closed failure family for the control boundary.

type McControlError is Data:
  BadMagic{}
  BadMsgType{}
  BadFlags{}
  BadScope{}
  BadTier{}
  BadSeqRange{}
  BadSeqZero{}
  BadShardBits{}
  BadGroupIndex{}
  MalformedGroups{}
  MalformedSources{}
  MalformedSuccessor{}
  BadRoleHint{}
  BadCrc{}
  BadEpoch{}
  BadReserved{}
  TruncatedHeader{}
  TruncatedPayload{}
  SectionOverflow{}
  ResourceLimitExceeded{}
  InvalidByteDomain{}

type McU16 is Data:
  McU16{value: U32, rest: Cursor.Cursor}

type McU32 is Data:
  McU32{value: U32, rest: Cursor.Cursor}

type McU64 is Data:
  McU64{value: U64.U64, rest: Cursor.Cursor}

type McBytes32 is Data:
  McBytes32{bytes: +List<U32>, rest: Cursor.Cursor}

type McByte is Data:
  McByte{value: U32, rest: Cursor.Cursor}

type McPreamble is Data:
  McPreamble{proto_ver: U32, rest: Cursor.Cursor}

type Nack is Data:
  Nack{hashkey: U64.U64, start_seq: U64.U64, end_seq: U64.U64}

type Fixed16 is Data:
  Fixed16{msg_type: U32, flags: U32, seq: U64.U64}

type Advert is Data:
  Advert{scope: U32, nack_port: U32, tier: U32, preference: U32, beacon_interval: U32, flags: U32}

type GroupAnnounce is Data:
  GroupAnnounce{subtree: +List<U32>, group_id: +List<U32>, epoch: U32, ttl: U32}

type Manifest is Data:
  Manifest{shard_bits: U32, groups_valid: Bool, authoritative: Bool, source_mode_ssm: Bool, sources_valid: Bool, pilot_only: Bool, successor_valid: Bool, domains_valid: Bool, group_count: U32, bitmap_bytes: U32, source_count: U32}

type ManifestBitmapPend is Data:
  PendBitmapHead{c: Cursor.Cursor, remaining: Nat, +idx: U32}
  PendBitmapRead{r: Result<&2, &2, McControlError, McByte>, remaining: Nat, +idx: U32}
  PendBitmapCheck{c: Cursor.Cursor, +idx: U32, bit_ok: Bool, remaining: Nat}

type ManifestListPend is Data:
  PendListHead{c: Cursor.Cursor, remaining: Nat, prev: U32, prev_set: Bool}
  PendListEntry{r: Result<&2, &2, McControlError, McU16>, remaining: Nat, prev: U32, prev_set: Bool}
  PendListBound{c: Cursor.Cursor, +value: U32, bound_ok: Bool, remaining: Nat, prev: U32, prev_set: Bool}
  PendListBoundOk{c: Cursor.Cursor, +value: U32, ok: Bool, remaining: Nat}

def mc_control_error_tag(e: McControlError) -> String:
  match e:
    case BadMagic{}:
      "rejected:magic"
    case BadMsgType{}:
      "rejected:msg-type"
    case BadFlags{}:
      "rejected:flags"
    case BadScope{}:
      "rejected:scope"
    case BadTier{}:
      "rejected:tier"
    case BadSeqRange{}:
      "rejected:seq-range"
    case BadSeqZero{}:
      "rejected:seq-zero"
    case BadShardBits{}:
      "rejected:shard-bits"
    case BadGroupIndex{}:
      "rejected:group-idx"
    case MalformedGroups{}:
      "rejected:malformed-groups"
    case MalformedSources{}:
      "rejected:malformed-sources"
    case MalformedSuccessor{}:
      "rejected:malformed-successor"
    case BadRoleHint{}:
      "rejected:role"
    case BadCrc{}:
      "rejected:crc"
    case BadEpoch{}:
      "rejected:epoch"
    case BadReserved{}:
      "rejected:reserved"
    case TruncatedHeader{}:
      "rejected:truncated"
    case TruncatedPayload{}:
      "rejected:payload-length"
    case SectionOverflow{}:
      "rejected:payload-length"
    case ResourceLimitExceeded{}:
      "rejected:resource-limit"
    case InvalidByteDomain{}:
      "rejected:byte-domain"

def is_zero_nat(n: Nat) -> Bool:
  match n:
    case 0n:
      True{}
    case _:
      False{}

def u32_abs_diff_go(a_lt_b: Bool, +a: U32, +b: U32) -> U32:
  match a_lt_b:
    case True{}:
      U32.sub(b, a)
    case False{}:
      U32.sub(a, b)

def u32_abs_diff(+a: U32, +b: U32) -> U32:
  u32_abs_diff_go(U32.is_lt(a, b), a, b)

def andb(+a: Bool, +b: Bool) -> Bool:
  match a:
    case True{}:
      b
    case False{}:
      False{}

def or_bool(+a: Bool, +b: Bool) -> Bool:
  match a:
    case True{}:
      True{}
    case False{}:
      b

def u32_le(+a: U32, +b: U32) -> Bool:
  or_bool(U32.is_eq(a, b), U32.is_lt(a, b))

def u32_ge(+a: U32, +b: U32) -> Bool:
  or_bool(U32.is_eq(a, b), U32.is_lt(b, a))

def bytes_eq_go(+a: +List<U32>, +b: +List<U32>, +acc: Bool) -> Bool:
  match a:
    case Nil{}:
      match b:
        case Nil{}:
          acc
        case _:
          False{}
    case +x <> +xa:
      match b:
        case Nil{}:
          False{}
        case +y <> +xb:
          bytes_eq_go(xa, xb, andb(acc, U32.is_eq(x, y)))

def bytes_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  bytes_eq_go(a, b, True{})

def take_nat_go(+h: U32, m: Maybe<+List<U32>>) -> Maybe<+List<U32>>:
  match m:
    case Some{+t}:
      Some{h <> t}
    case None{}:
      None{}

def take_nat(+n: Nat, +xs: +List<U32>) -> Maybe<+List<U32>>:
  match n:
    case 0n:
      Some{Nil{}}
    case 1n+p:
      match xs:
        case +h <> +t:
          take_nat_go(h, take_nat(p, t))
        case Nil{}:
          None{}

def skip_nat(+n: Nat, +xs: +List<U32>) -> Maybe<+List<U32>>:
  match n:
    case 0n:
      Some{xs}
    case 1n+p:
      match xs:
        case +h <> +t:
          skip_nat(p, t)
        case Nil{}:
          None{}

def cursor_of_some(m: Maybe<Cursor.Cursor>) -> Result<&2, &2, McControlError, Cursor.Cursor>:
  match m:
    case Some{c}:
      Done{c}
    case None{}:
      Fail{InvalidByteDomain{}}

# --------------------------------------------------------------------------
# CRC-32C (Castagnoli) — BRC-139 ManifestCRC. Bitwise; no table.
# --------------------------------------------------------------------------

def cursor_of(+bs: +List<U32>) -> Result<&2, &2, McControlError, Cursor.Cursor>:
  cursor_of_some(Cursor.new_cursor(bs))

def all_ones() -> U32:
  U32.sub(0, 1)

def crc32_step_go(+bit: Bool, +crc: U32) -> U32:
  match bit:
    case True{}:
      U32.xor(U32.shrn(crc, 1n), 2197175160)
    case False{}:
      U32.shrn(crc, 1n)

def crc32_step(+crc: U32) -> U32:
  +bit = U32.and(crc, 1)
  crc32_step_go(U32.is_eq(bit, 1), crc)

def crc32_bits(+n: Nat, +crc: U32) -> U32:
  match n:
    case 0n:
      crc
    case 1n+p:
      crc32_bits(p, crc32_step(crc))

def crc32_byte(+crc: U32, +b: U32) -> U32:
  crc32_bits(8n, U32.xor(crc, b))

def crc32c_continue(+msg: +List<U32>, +crc: U32) -> U32:
  match msg:
    case Nil{}:
      crc
    case +b <> +rest:
      crc32c_continue(rest, crc32_byte(crc, b))

def crc32c(+msg: +List<U32>) -> U32:
  +h = crc32c_continue(msg, all_ones())
  U32.xor(h, all_ones())

def stored_crc_word(+w: +List<U32>) -> U32:
  match w:
    case [b0, b1, b2, b3]:
      (b0 * 16777216 + b1 * 65536 + b2 * 256 + b3 : U32)
    case _:
      0

def stored_crc_word_of(m: Maybe<+List<U32>>) -> U32:
  match m:
    case Some{+w}:
      stored_crc_word(w)
    case None{}:
      0

def stored_crc_of_mid(m: Maybe<+List<U32>>) -> U32:
  match m:
    case Some{+t}:
      stored_crc_word_of(take_nat(4n, t))
    case None{}:
      0

def stored_crc_of(+bs: +List<U32>) -> U32:
  stored_crc_of_mid(skip_nat(44n, bs))

def crc32c_verify_suf(suf: Maybe<+List<U32>>, +h2: U32, +stored: U32) -> Bool:
  match suf:
    case Some{+s}:
      +h3 = crc32c_continue(s, h2)
      U32.is_eq(U32.xor(h3, all_ones()), stored)
    case None{}:
      False{}

# --------------------------------------------------------------------------
# Checked reads (uint, BE widths; every failure typed McControlError)
# --------------------------------------------------------------------------

def crc32c_verify_after(pre: Maybe<+List<U32>>, suf: Maybe<+List<U32>>, +stored: U32) -> Bool:
  match pre:
    case None{}:
      False{}
    case Some{+p}:
      crc32c_verify_suf(suf, crc32c_continue([0, 0, 0, 0], crc32c_continue(p, all_ones())), stored)

def crc32c_verify_bytes(ok: Bool, +bs: +List<U32>) -> Bool:
  match ok:
    case True{}:
      crc32c_verify_after(take_nat(44n, bs), skip_nat(48n, bs), stored_crc_of(bs))
    case False{}:
      False{}

def crc32c_verify(+bs: +List<U32>) -> Bool:
  crc32c_verify_bytes(Validated.bytes_ok(bs), bs)

def read_header_exact_go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Result<&2, &2, McControlError, Cursor.CursorExact>:
  match r:
    case Done{rec}:
      Done{rec}
    case Fail{Cursor.UnexpectedEof{}}:
      Fail{TruncatedHeader{}}
    case Fail{Cursor.BadByte{}}:
      Fail{TruncatedHeader{}}
    case Fail{Cursor.ResourceLimit{}}:
      Fail{ResourceLimitExceeded{}}

def read_header_exact(+n: U32, c: Cursor.Cursor) -> Result<&2, &2, McControlError, Cursor.CursorExact>:
  read_header_exact_go(Cursor.read_exact(65536, n, c))

def read_payload_exact_go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Result<&2, &2, McControlError, Cursor.CursorExact>:
  match r:
    case Done{rec}:
      Done{rec}
    case Fail{Cursor.UnexpectedEof{}}:
      Fail{TruncatedPayload{}}
    case Fail{Cursor.BadByte{}}:
      Fail{TruncatedPayload{}}
    case Fail{Cursor.ResourceLimit{}}:
      Fail{ResourceLimitExceeded{}}

def read_payload_exact(+n: U32, c: Cursor.Cursor) -> Result<&2, &2, McControlError, Cursor.CursorExact>:
  read_payload_exact_go(Cursor.read_exact(16777216, n, c))

def read_byte_res_go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorU32>) -> Result<&2, &2, McControlError, McByte>:
  match r:
    case Done{r2}:
      match r2:
        case Cursor.CursorU32{+value, rest}:
          Done{McByte{value, rest}}
    case Fail{Cursor.UnexpectedEof{}}:
      Fail{TruncatedHeader{}}
    case Fail{Cursor.BadByte{}}:
      Fail{TruncatedHeader{}}
    case Fail{Cursor.ResourceLimit{}}:
      Fail{ResourceLimitExceeded{}}

def read_byte_res(c: Cursor.Cursor) -> Result<&2, &2, McControlError, McByte>:
  read_byte_res_go(Cursor.read_byte(c))

def read_u16_be_go(rec: Cursor.CursorExact) -> Result<&2, &2, McControlError, McU16>:
  match rec:
    case Cursor.CursorExact{+bytes, rest}:
      match bytes:
        case [b0, b1]:
          Done{McU16{(b0 * 256 + b1 : U32), rest}}
        case _:
          Fail{TruncatedHeader{}}

def read_u16_be_res(r: Result<&2, &2, McControlError, Cursor.CursorExact>) -> Result<&2, &2, McControlError, McU16>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      read_u16_be_go(rec)

def read_u16_be(c: Cursor.Cursor) -> Result<&2, &2, McControlError, McU16>:
  read_u16_be_res(read_header_exact(2, c))

def read_u32_be_go(rec: Cursor.CursorExact) -> Result<&2, &2, McControlError, McU32>:
  match rec:
    case Cursor.CursorExact{+bytes, rest}:
      match bytes:
        case [b0, b1, b2, b3]:
          Done{McU32{(b0 * 16777216 + b1 * 65536 + b2 * 256 + b3 : U32), rest}}
        case _:
          Fail{TruncatedHeader{}}

def read_u32_be_res(r: Result<&2, &2, McControlError, Cursor.CursorExact>) -> Result<&2, &2, McControlError, McU32>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      read_u32_be_go(rec)

def read_u32_be(c: Cursor.Cursor) -> Result<&2, &2, McControlError, McU32>:
  read_u32_be_res(read_header_exact(4, c))

def read_u64_be_inner(m: Maybe<U64.U64>, rest: Cursor.Cursor) -> Result<&2, &2, McControlError, McU64>:
  match m:
    case Some{v}:
      Done{McU64{v, rest}}
    case None{}:
      Fail{TruncatedHeader{}}

def read_u64_be_go(rec: Cursor.CursorExact) -> Result<&2, &2, McControlError, McU64>:
  match rec:
    case Cursor.CursorExact{+bytes, rest}:
      read_u64_be_inner(U64.from_be_bytes(bytes), rest)

def read_u64_be_res(r: Result<&2, &2, McControlError, Cursor.CursorExact>) -> Result<&2, &2, McControlError, McU64>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      read_u64_be_go(rec)

def read_u64_be(c: Cursor.Cursor) -> Result<&2, &2, McControlError, McU64>:
  read_u64_be_res(read_header_exact(8, c))

def read_32_res(r: Result<&2, &2, McControlError, Cursor.CursorExact>) -> Result<&2, &2, McControlError, McBytes32>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      match rec:
        case Cursor.CursorExact{+bytes, rest}:
          Done{McBytes32{bytes, rest}}

def read_32(c: Cursor.Cursor) -> Result<&2, &2, McControlError, McBytes32>:
  read_32_res(read_header_exact(32, c))

def read_exact_res(r: Result<&2, &2, McControlError, Cursor.CursorExact>) -> Result<&2, &2, McControlError, McBytes32>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      match rec:
        case Cursor.CursorExact{+bytes, rest}:
          Done{McBytes32{bytes, rest}}

# --------------------------------------------------------------------------
# Preamble: network magic (rejected on mismatch) + informational protocol version
# --------------------------------------------------------------------------

def read_exact(c: Cursor.Cursor, +n: U32) -> Result<&2, &2, McControlError, McBytes32>:
  read_exact_res(read_header_exact(n, c))

def preamble_magic(+mag_ok: Bool, +proto_ver: U32, rest: Cursor.Cursor) -> Result<&2, &2, McControlError, McPreamble>:
  match mag_ok:
    case True{}:
      Done{McPreamble{proto_ver, rest}}
    case False{}:
      Fail{BadMagic{}}

def preamble_go(rec: Cursor.CursorExact) -> Result<&2, &2, McControlError, McPreamble>:
  match rec:
    case Cursor.CursorExact{+bytes, rest}:
      match bytes:
        case [b0, b1, b2, b3, b4, b5]:
          +mag = andb(andb(U32.is_eq(b0, 227), U32.is_eq(b1, 225)), andb(U32.is_eq(b2, 243), U32.is_eq(b3, 232)))
          preamble_magic(mag, (b4 * 256 + b5 : U32), rest)
        case _:
          Fail{TruncatedHeader{}}

def preamble_res(r: Result<&2, &2, McControlError, Cursor.CursorExact>) -> Result<&2, &2, McControlError, McPreamble>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      preamble_go(rec)

def preamble(c: Cursor.Cursor) -> Result<&2, &2, McControlError, McPreamble>:
  preamble_res(read_header_exact(6, c))

# --------------------------------------------------------------------------
# BRC-129 — address derivation and reserved ranges
# --------------------------------------------------------------------------

# groupIndex = BE(txid[0:4]) >> (32 - shardBits) & (2^shardBits - 1)

def group_index_shift(+shard_bits: U32, +v: U32) -> U32:
  +shift = U32.to_nat(shard_bits)
  +mask = U32.sub(U32.shln(1, shift), 1)
  U32.and(U32.shrn(v, U32.to_nat(U32.sub(32, shard_bits))), mask)

def group_index_range_gate(+bits_in_range: Bool, +shard_bits: U32, +v: U32) -> U32:
  match bits_in_range:
    case True{}:
      group_index_shift(shard_bits, v)
    case False{}:
      0

def group_index_gate(+is_zero_bits: Bool, +bits_in_range: Bool, +shard_bits: U32, +v: U32) -> U32:
  match is_zero_bits:
    case True{}:
      0
    case False{}:
      group_index_range_gate(bits_in_range, shard_bits, v)

def group_index_pick(+shard_bits: U32, +v: U32) -> U32:
  group_index_gate(U32.is_eq(shard_bits, 0), U32.is_lt(shard_bits, 13), shard_bits, v)

def group_index_words(+w: +List<U32>, +shard_bits: U32) -> U32:
  match w:
    case [b0, b1, b2, b3]:
      +v = (b0 * 16777216 + b1 * 65536 + b2 * 256 + b3 : U32)
      group_index_pick(shard_bits, v)
    case _:
      0

def group_index_via(m: Maybe<+List<U32>>, +shard_bits: U32) -> U32:
  match m:
    case Some{+w}:
      group_index_words(w, shard_bits)
    case None{}:
      0

def group_index_checked_range(+bits_ok: Bool, +shard_bits: U32, +v: U32) -> Result<&2, &2, McControlError, U32>:
  match bits_ok:
    case True{}:
      Done{group_index_shift(shard_bits, v)}
    case False{}:
      Fail{BadShardBits{}}

def group_index_checked_words(+w: +List<U32>, +shard_bits: U32) -> Result<&2, &2, McControlError, U32>:
  match w:
    case [b0, b1, b2, b3]:
      +v = (b0 * 16777216 + b1 * 65536 + b2 * 256 + b3 : U32)
      +bits_ok = andb(U32.is_lt(0, shard_bits), U32.is_lt(shard_bits, 13))
      group_index_checked_range(bits_ok, shard_bits, v)
    case _:
      Fail{TruncatedHeader{}}

def group_index_checked_via(m: Maybe<+List<U32>>, +shard_bits: U32) -> Result<&2, &2, McControlError, U32>:
  match m:
    case Some{+w}:
      group_index_checked_words(w, shard_bits)
    case None{}:
      Fail{TruncatedHeader{}}

def group_index_checked_bytes(ok: Bool, +first4: +List<U32>, +shard_bits: U32) -> Result<&2, &2, McControlError, U32>:
  match ok:
    case True{}:
      group_index_checked_via(take_nat(4n, first4), shard_bits)
    case False{}:
      Fail{InvalidByteDomain{}}

def group_index_checked(+first4: +List<U32>, +shard_bits: U32) -> Result<&2, &2, McControlError, U32>:
  group_index_checked_bytes(Validated.bytes_ok(first4), first4, shard_bits)

def group_index_bytes(ok: Bool, +first4: +List<U32>, +shard_bits: U32) -> U32:
  match ok:
    case True{}:
      group_index_via(take_nat(4n, first4), shard_bits)
    case False{}:
      0

def group_index(+first4: +List<U32>, +shard_bits: U32) -> U32:
  group_index_bytes(Validated.bytes_ok(first4), first4, shard_bits)

def shard_index_ok(+idx: U32) -> Bool:
  U32.is_lt(idx, 4096)

def control_plane_reserved(+idx: U32) -> Bool:
  u32_ge(idx, 63488)

def control_index_pinned(+idx: U32) -> Bool:
  or_bool(or_bool(U32.is_eq(idx, 65530), U32.is_eq(idx, 65531)), or_bool(U32.is_eq(idx, 65532), or_bool(U32.is_eq(idx, 65533), U32.is_eq(idx, 65534))))

def seq_range_pick(c: Cmp) -> Bool:
  match c:
    case LT{}:
      True{}
    case EQ{}:
      True{}
    case GT{}:
      False{}

def seq_range_ok(+a: U64.U64, +b: U64.U64) -> Bool:
  +c = U64.cmp_u64(a, b)
  seq_range_pick(c)

def bytes_all_zero_go(+bs: +List<U32>, +acc: Bool) -> Bool:
  match bs:
    case Nil{}:
      acc
    case +x <> +rest:
      bytes_all_zero_go(rest, andb(acc, U32.is_eq(x, 0)))

def bytes_all_zero(+bs: +List<U32>) -> Bool:
  bytes_all_zero_go(bs, True{})

# ==============================================================================
# BRC-126 — NACK (0x10), MISS (0x11), ACK (0x12), THROTTLED (0x13)
# ==============================================================================

def nack_subtree(n: Nack) -> Result<&2, &2, McControlError, Nack>:
  Done{n}

def nack_range_gate(+ok: Bool, +hashkey: U64.U64, +start_seq: U64.U64, +end_seq: U64.U64) -> Result<&2, &2, McControlError, Nack>:
  match ok:
    case True{}:
      nack_subtree(Nack{hashkey, start_seq, end_seq})
    case False{}:
      Fail{BadSeqRange{}}

def nack_range(+end_seq: U64.U64, +start_seq_x: U64.U64, +hashkey: U64.U64) -> Result<&2, &2, McControlError, Nack>:
  nack_range_gate(seq_range_ok(start_seq_x, end_seq), hashkey, start_seq_x, end_seq)

def nack_end_go(r: Result<&2, &2, McControlError, McU64>, +hashkey: U64.U64, +start_seq: U64.U64) -> Result<&2, &2, McControlError, Nack>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ru}:
      match ru:
        case McU64{+value, rest}:
          nack_range(value, start_seq, hashkey)

def nack_end(rest: Cursor.Cursor, +hashkey: U64.U64, +start_seq: U64.U64) -> Result<&2, &2, McControlError, Nack>:
  nack_end_go(read_u64_be(rest), hashkey, start_seq)

def nack_start_go(r: Result<&2, &2, McControlError, McU64>, +hashkey: U64.U64) -> Result<&2, &2, McControlError, Nack>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ru}:
      match ru:
        case McU64{+value, rest}:
          nack_end(rest, hashkey, value)

def nack_start(rest: Cursor.Cursor, +hashkey: U64.U64) -> Result<&2, &2, McControlError, Nack>:
  nack_start_go(read_u64_be(rest), hashkey)

def nack_hashkey(r: Result<&2, &2, McControlError, McU64>) -> Result<&2, &2, McControlError, Nack>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ru}:
      match ru:
        case McU64{+value, rest}:
          nack_start(rest, value)

def nack_open(rest: Cursor.Cursor) -> Result<&2, &2, McControlError, Nack>:
  nack_hashkey(read_u64_be(rest))

def nack_flags_go(+flags_ok: Bool, rest: Cursor.Cursor) -> Result<&2, &2, McControlError, Nack>:
  match flags_ok:
    case True{}:
      nack_open(rest)
    case False{}:
      Fail{BadFlags{}}

def nack_flags_after(r: Result<&2, &2, McControlError, McByte>) -> Result<&2, &2, McControlError, Nack>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      match rb:
        case McByte{+value, rest}:
          +ok = U32.is_lt(value, 2)
          nack_flags_go(ok, rest)

def nack_msgtype_go(+is_nack: Bool, rest: Cursor.Cursor) -> Result<&2, &2, McControlError, Nack>:
  match is_nack:
    case True{}:
      nack_flags_after(read_byte_res(rest))
    case False{}:
      Fail{BadMsgType{}}

def nack_msgtype_after(r: Result<&2, &2, McControlError, McByte>) -> Result<&2, &2, McControlError, Nack>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      match rb:
        case McByte{+value, rest}:
          +is_nack = U32.is_eq(value, 16)
          nack_msgtype_go(is_nack, rest)

# --------------------------------------------------------------------------
# 16-byte responses (MISS / ACK / THROTTLED) — dedicated parsers
# --------------------------------------------------------------------------

def nack_msgtype(c: Cursor.Cursor) -> Result<&2, &2, McControlError, Nack>:
  nack_msgtype_after(read_byte_res(c))

def fixed16_finish(+msg_type: U32, +flags: U32, +seq: U64.U64) -> Result<&2, &2, McControlError, Fixed16>:
  Done{Fixed16{msg_type, flags, seq}}

def fixed16_seq_go(r: Result<&2, &2, McControlError, McU64>, +msg_type: U32, +flags: U32) -> Result<&2, &2, McControlError, Fixed16>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{r2}:
      match r2:
        case McU64{+value, _}:
          fixed16_finish(msg_type, flags, value)

def fixed16_seq(rest: Cursor.Cursor, +msg_type: U32, +flags: U32) -> Result<&2, &2, McControlError, Fixed16>:
  fixed16_seq_go(read_u64_be(rest), msg_type, flags)

def miss_seq_go(+seq_zero: Bool, +seq: U64.U64) -> Result<&2, &2, McControlError, Fixed16>:
  match seq_zero:
    case True{}:
      Done{Fixed16{17, 0, seq}}
    case False{}:
      Fail{BadSeqZero{}}

def fixed16_miss_seq(r: Result<&2, &2, McControlError, McU64>) -> Result<&2, &2, McControlError, Fixed16>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{r2}:
      match r2:
        case McU64{+value, _}:
          miss_seq_go(U64.is_zero(value), value)

def miss_flags_go(+flags_zero: Bool, rest: Cursor.Cursor) -> Result<&2, &2, McControlError, Fixed16>:
  match flags_zero:
    case True{}:
      fixed16_miss_seq(read_u64_be(rest))
    case False{}:
      Fail{BadFlags{}}

def miss_flags_after(r: Result<&2, &2, McControlError, McByte>) -> Result<&2, &2, McControlError, Fixed16>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      match rb:
        case McByte{+value, rest}:
          miss_flags_go(U32.is_eq(value, 0), rest)

def fixed16_ack_flags_go(+ok: Bool, +flags: U32, rest: Cursor.Cursor, +msg_type: U32) -> Result<&2, &2, McControlError, Fixed16>:
  match ok:
    case True{}:
      fixed16_seq(rest, msg_type, flags)
    case False{}:
      Fail{BadFlags{}}

def fixed16_throt_flags_go(+ok: Bool, +flags: U32, rest: Cursor.Cursor, +msg_type: U32) -> Result<&2, &2, McControlError, Fixed16>:
  match ok:
    case True{}:
      fixed16_seq(rest, msg_type, flags)
    case False{}:
      Fail{BadFlags{}}

def ga_reserved_gate(+ok: Bool, rest: Cursor.Cursor, +subtree: +List<U32>, +group_id: +List<U32>, +epoch: U32, +ttl: U32) -> Result<&2, &2, McControlError, GroupAnnounce>:
  match ok:
    case True{}:
      Done{GroupAnnounce{subtree, group_id, epoch, ttl}}
    case False{}:
      Fail{BadReserved{}}

def ga_reserved_go(r: Result<&2, &2, McControlError, McU16>, +subtree: +List<U32>, +group_id: +List<U32>, +epoch: U32, +ttl: U32) -> Result<&2, &2, McControlError, GroupAnnounce>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ru}:
      match ru:
        case McU16{+value, rest}:
          ga_reserved_gate(U32.is_eq(value, 0), rest, subtree, group_id, epoch, ttl)

def ga_reserved(rest: Cursor.Cursor, +subtree: +List<U32>, +group_id: +List<U32>, +epoch: U32, +ttl: U32) -> Result<&2, &2, McControlError, GroupAnnounce>:
  ga_reserved_go(read_u16_be(rest), subtree, group_id, epoch, ttl)

def ga_ttl_go(r: Result<&2, &2, McControlError, McU16>, +subtree: +List<U32>, +group_id: +List<U32>, +epoch: U32) -> Result<&2, &2, McControlError, GroupAnnounce>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ru}:
      match ru:
        case McU16{+value, rest}:
          ga_reserved(rest, subtree, group_id, epoch, value)

def ga_ttl(rest: Cursor.Cursor, +subtree: +List<U32>, +group_id: +List<U32>, +epoch: U32) -> Result<&2, &2, McControlError, GroupAnnounce>:
  ga_ttl_go(read_u16_be(rest), subtree, group_id, epoch)

def ga_epoch_go(r: Result<&2, &2, McControlError, McU32>, +subtree: +List<U32>, +group_id: +List<U32>) -> Result<&2, &2, McControlError, GroupAnnounce>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ru}:
      match ru:
        case McU32{+value, rest}:
          ga_ttl(rest, subtree, group_id, value)

def ga_group_go(r: Result<&2, &2, McControlError, McBytes32>, +subtree: +List<U32>) -> Result<&2, &2, McControlError, GroupAnnounce>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      match rb:
        case McBytes32{+bytes, rest}:
          ga_epoch_go(read_u32_be(rest), subtree, bytes)

def ga_group(rest: Cursor.Cursor, +subtree: +List<U32>) -> Result<&2, &2, McControlError, GroupAnnounce>:
  ga_group_go(read_exact(rest, 16), subtree)

def ga_subtree(r: Result<&2, &2, McControlError, McBytes32>) -> Result<&2, &2, McControlError, GroupAnnounce>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      match rb:
        case McBytes32{+bytes, rest}:
          ga_group(rest, bytes)

def ga_body(rest: Cursor.Cursor) -> Result<&2, &2, McControlError, GroupAnnounce>:
  ga_subtree(read_32(rest))

def ga_flags_gate(+ok: Bool, rest: Cursor.Cursor) -> Result<&2, &2, McControlError, GroupAnnounce>:
  match ok:
    case True{}:
      ga_body(rest)
    case False{}:
      Fail{BadFlags{}}

def ga_flags_after(r: Result<&2, &2, McControlError, McByte>) -> Result<&2, &2, McControlError, GroupAnnounce>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      match rb:
        case McByte{+value, rest}:
          +ok = U32.is_eq(value, 0)
          ga_flags_gate(ok, rest)

def ga_msgtype_go(+is_ga: Bool, rest: Cursor.Cursor) -> Result<&2, &2, McControlError, GroupAnnounce>:
  match is_ga:
    case True{}:
      ga_flags_after(read_byte_res(rest))
    case False{}:
      Fail{BadMsgType{}}

def ga_msgtype_after(r: Result<&2, &2, McControlError, McByte>) -> Result<&2, &2, McControlError, GroupAnnounce>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      match rb:
        case McByte{+value, rest}:
          +is_ga = U32.is_eq(value, 48)
          ga_msgtype_go(is_ga, rest)

def ga_msgtype(c: Cursor.Cursor) -> Result<&2, &2, McControlError, GroupAnnounce>:
  ga_msgtype_after(read_byte_res(c))

# ==============================================================================
# BRC-139 — ShardManifest (MsgType 0x40, 64-byte header + variable payload)
# ==============================================================================

def notb(+b: Bool) -> Bool:
  match b:
    case True{}:
      False{}
    case False{}:
      True{}

def groups_form_gate_go(+groups_valid: Bool, +zero_both: Bool, +both_set: Bool) -> Bool:
  match groups_valid:
    case True{}:
      or_bool(zero_both, both_set)
    case False{}:
      notb(zero_both)

def groups_form_gate(+groups_valid: Bool, +bitmap_bytes: U32, +group_count: U32) -> Bool:
  groups_form_gate_go(groups_valid, andb(U32.is_eq(bitmap_bytes, 0), U32.is_eq(group_count, 0)), andb(U32.is_lt(0, bitmap_bytes), U32.is_lt(0, group_count)))

def list_prev_ok(+prev_set: Bool, +prev: U32, +value: U32) -> Bool:
  match prev_set:
    case True{}:
      U32.is_lt(prev, value)
    case False{}:
      True{}

def allowed_low_gate(+shift_ok: Bool, +i: U32, +sb: U32) -> U32:
  match shift_ok:
    case True{}:
      U32.and(U32.shrn(U32.sub(U32.shln(1, U32.to_nat(sb)), 1), U32.to_nat(U32.mul(i, 8))), 255)
    case False{}:
      0

def allowed_low(+i: U32, +sb: U32) -> U32:
  allowed_low_gate(U32.is_lt(i, 4), i, sb)

def bitmap_byte_ok(+b: U32, +i: U32, +sb: U32) -> Bool:
  +allowed = allowed_low(i, sb)
  U32.is_eq(U32.and(b, allowed), b)

def sources_consistency_go(+ok: Bool, +source_count: U32) -> Result<&2, &2, McControlError, Bool>:
  match ok:
    case True{}:
      Done{True{}}
    case False{}:
      Fail{MalformedSources{}}

def sources_consistency_pick(+sources_valid: Bool, +has: Bool) -> Result<&2, &2, McControlError, Bool>:
  match sources_valid:
    case True{}:
      sources_consistency_go(has, 1)
    case False{}:
      sources_consistency_go(notb(has), 1)

def sources_consistency(+sources_valid: Bool, +source_count: U32) -> Result<&2, &2, McControlError, Bool>:
  sources_consistency_pick(sources_valid, U32.is_lt(0, source_count))

def is_nil_bytes(rest: Cursor.Cursor) -> Bool:
  +left = Cursor.remaining(rest)
  is_zero_nat(left)

def advert_done(r: Result<&2, &2, McControlError, Advert>) -> String:
  match r:
    case Fail{e}:
      mc_control_error_tag(e)
    case Done{_}:
      "accepted"

def nack_preamble(r: Result<&2, &2, McControlError, McPreamble>) -> Result<&2, &2, McControlError, Nack>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{p}:
      match p:
        case McPreamble{_, rest}:
          nack_msgtype(rest)

def nack_frame(r: Result<&2, &2, McControlError, Cursor.Cursor>) -> Result<&2, &2, McControlError, Nack>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{c0}:
      nack_preamble(preamble(c0))

def nack_done(r: Result<&2, &2, McControlError, Nack>) -> String:
  match r:
    case Fail{e}:
      mc_control_error_tag(e)
    case Done{_}:
      "accepted"

def nack_decision(+bs: +List<U32>) -> String:
  nack_done(nack_frame(cursor_of(bs)))

def fixed16_done(r: Result<&2, &2, McControlError, Fixed16>) -> String:
  match r:
    case Fail{e}:
      mc_control_error_tag(e)
    case Done{_}:
      "accepted"

def group_announce_preamble(r: Result<&2, &2, McControlError, McPreamble>) -> Result<&2, &2, McControlError, GroupAnnounce>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{p}:
      match p:
        case McPreamble{_, rest}:
          ga_msgtype(rest)

def group_announce_frame(r: Result<&2, &2, McControlError, Cursor.Cursor>) -> Result<&2, &2, McControlError, GroupAnnounce>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{c0}:
      group_announce_preamble(preamble(c0))

def group_announce_done(r: Result<&2, &2, McControlError, GroupAnnounce>) -> String:
  match r:
    case Fail{e}:
      mc_control_error_tag(e)
    case Done{_}:
      "accepted"

def group_announce_decision(+bs: +List<U32>) -> String:
  group_announce_done(group_announce_frame(cursor_of(bs)))

def manifest_done(r: Result<&2, &2, McControlError, Manifest>) -> String:
  match r:
    case Fail{e}:
      mc_control_error_tag(e)
    case Done{_}:
      "accepted"

def mc129_shard_go(+ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      "rejected:shard-bits"

def mc129_shard_decision(+idx: U32) -> String:
  mc129_shard_go(shard_index_ok(idx))

def mc129_control_go(+ok: Bool) -> String:
  match ok:
    case True{}:
      "control"
    case False{}:
      "data"

def mc129_control_decision(+idx: U32) -> String:
  mc129_control_go(control_plane_reserved(idx))

def mc129_group_index_decision(+first4: +List<U32>, +shard_bits: U32) -> U32:
  group_index(first4, shard_bits)

def manifest_done_of(+flags: U32) -> Manifest:
  +groups_valid = U32.is_eq(U32.and(flags, 1), 1)
  +authoritative = U32.is_eq(U32.and(flags, 2), 2)
  +source_mode_ssm = U32.is_eq(U32.and(flags, 8), 8)
  +sources_valid = U32.is_eq(U32.and(flags, 16), 16)
  +pilot_only = U32.is_eq(U32.and(flags, 32), 32)
  +successor_valid = U32.is_eq(U32.and(flags, 64), 64)
  +domains_valid = U32.is_eq(U32.and(flags, 128), 128)
  Manifest{0, groups_valid, authoritative, source_mode_ssm, sources_valid, pilot_only, successor_valid, domains_valid, 0, 0, 0}

def manifest_end_check(+end_ok: Bool, +flags: U32) -> Result<&2, &2, McControlError, Manifest>:
  match end_ok:
    case True{}:
      Done{manifest_done_of(flags)}
    case False{}:
      Fail{SectionOverflow{}}

# ==============================================================================
# Decisions (fixture-facing). Every decision is a pure function of the supplied
# bytes; nothing here proves delivery, existence, inclusion or authenticity.
# ==============================================================================

def manifest_end_gate(+domains_valid: Bool, rest: Cursor.Cursor, +flags: U32) -> Result<&2, &2, McControlError, Manifest>:
  match domains_valid:
    case True{}:
      Done{manifest_done_of(flags)}
    case False{}:
      manifest_end_check(is_nil_bytes(rest), flags)

def manifest_end(rest: Cursor.Cursor, +flags: U32) -> Result<&2, &2, McControlError, Manifest>:
  +domains_valid = U32.is_eq(U32.and(flags, 128), 128)
  manifest_end_gate(domains_valid, rest, flags)

def manifest_successor_epoch_go(r: Result<&2, &2, McControlError, McU32>, outer: Cursor.Cursor, +flags: U32, +succ_shard_bits: U32, +shard_bits: U32) -> Result<&2, &2, McControlError, Manifest>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ru}:
      match ru:
        case McU32{+value, _}:
          manifest_end(outer, flags)

# --- end of datagram ---

def manifest_successor_epoch(outer: Cursor.Cursor, rest: Cursor.Cursor, +flags: U32, +succ_shard_bits: U32, +shard_bits: U32) -> Result<&2, &2, McControlError, Manifest>:
  manifest_successor_epoch_go(read_u32_be(rest), outer, flags, succ_shard_bits, shard_bits)

def manifest_successor_reserved_ok(+ok: Bool, outer: Cursor.Cursor, rest: Cursor.Cursor, +flags: U32, +succ_shard_bits: U32, +shard_bits: U32) -> Result<&2, &2, McControlError, Manifest>:
  match ok:
    case True{}:
      manifest_successor_epoch(outer, rest, flags, succ_shard_bits, shard_bits)
    case False{}:
      Fail{MalformedSuccessor{}}

def manifest_successor_reserved_go(r: Result<&2, &2, McControlError, McU16>, outer: Cursor.Cursor, +flags: U32, +succ_shard_bits: U32, +shard_bits: U32) -> Result<&2, &2, McControlError, Manifest>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ru}:
      match ru:
        case McU16{+value, rest}:
          manifest_successor_reserved_ok(U32.is_eq(value, 0), outer, rest, flags, succ_shard_bits, shard_bits)

def manifest_successor_reserved(outer: Cursor.Cursor, rest: Cursor.Cursor, +flags: U32, +succ_shard_bits: U32, +shard_bits: U32) -> Result<&2, &2, McControlError, Manifest>:
  manifest_successor_reserved_go(read_u16_be(rest), outer, flags, succ_shard_bits, shard_bits)

def manifest_successor_flags_gate(+flags_ok: Bool, outer: Cursor.Cursor, rest: Cursor.Cursor, +flags: U32, +succ_shard_bits: U32, +shard_bits: U32) -> Result<&2, &2, McControlError, Manifest>:
  match flags_ok:
    case True{}:
      manifest_successor_reserved(outer, rest, flags, succ_shard_bits, shard_bits)
    case False{}:
      Fail{MalformedSuccessor{}}

def manifest_successor_flags_go(r: Result<&2, &2, McControlError, McByte>, outer: Cursor.Cursor, +flags: U32, +succ_shard_bits: U32, +shard_bits: U32) -> Result<&2, &2, McControlError, Manifest>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      match rb:
        case McByte{+value, rest}:
          manifest_successor_flags_gate(U32.is_eq(U32.and(value, 254), 0), outer, rest, flags, succ_shard_bits, shard_bits)

def manifest_successor_flags(outer: Cursor.Cursor, rest: Cursor.Cursor, +flags: U32, +succ_shard_bits: U32, +shard_bits: U32) -> Result<&2, &2, McControlError, Manifest>:
  manifest_successor_flags_go(read_byte_res(rest), outer, flags, succ_shard_bits, shard_bits)

def manifest_successor_diff_gate(+small: Bool, outer: Cursor.Cursor, rest: Cursor.Cursor, +flags: U32, +succ_shard_bits: U32, +shard_bits: U32) -> Result<&2, &2, McControlError, Manifest>:
  match small:
    case True{}:
      manifest_successor_flags(outer, rest, flags, succ_shard_bits, shard_bits)
    case False{}:
      Fail{MalformedSuccessor{}}

def manifest_successor_diff(outer: Cursor.Cursor, rest: Cursor.Cursor, +flags: U32, +succ_shard_bits: U32, +shard_bits: U32) -> Result<&2, &2, McControlError, Manifest>:
  +diff = u32_abs_diff(succ_shard_bits, shard_bits)
  manifest_successor_diff_gate(U32.is_lt(diff, 2), outer, rest, flags, succ_shard_bits, shard_bits)

def manifest_successor_shardbits_gate(+in_range: Bool, +succ_shard_bits: U32, outer: Cursor.Cursor, rest: Cursor.Cursor, +flags: U32, +shard_bits: U32) -> Result<&2, &2, McControlError, Manifest>:
  match in_range:
    case True{}:
      manifest_successor_diff(outer, rest, flags, succ_shard_bits, shard_bits)
    case False{}:
      Fail{MalformedSuccessor{}}

def manifest_successor_shardbits_go(r: Result<&2, &2, McControlError, McByte>, outer: Cursor.Cursor, +flags: U32, +shard_bits: U32) -> Result<&2, &2, McControlError, Manifest>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      match rb:
        case McByte{+value, rest}:
          manifest_successor_shardbits_gate(U32.is_lt(value, 13), value, outer, rest, flags, shard_bits)

def manifest_successor_shardbits(outer: Cursor.Cursor, +flags: U32, +shard_bits: U32, rest: Cursor.Cursor) -> Result<&2, &2, McControlError, Manifest>:
  manifest_successor_shardbits_go(read_byte_res(rest), outer, flags, shard_bits)

def throttled_flags_ok(+f: U32) -> Bool:
  U32.is_lt(f, 16)

def fixed16_throt_flags(+flags: U32, rest: Cursor.Cursor, +msg_type: U32) -> Result<&2, &2, McControlError, Fixed16>:
  fixed16_throt_flags_go(throttled_flags_ok(flags), flags, rest, msg_type)

def fixed16_flags_throt_after(r: Result<&2, &2, McControlError, McByte>, +msg_type: U32) -> Result<&2, &2, McControlError, Fixed16>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      match rb:
        case McByte{+value, rest}:
          fixed16_throt_flags(value, rest, msg_type)

def fixed16_msgtype_throt_gate(+is_19: Bool, +msg_type: U32, rest: Cursor.Cursor) -> Result<&2, &2, McControlError, Fixed16>:
  match is_19:
    case True{}:
      fixed16_flags_throt_after(read_byte_res(rest), msg_type)
    case False{}:
      Fail{BadMsgType{}}

# ==============================================================================
# BRC-127 — SubtreeGroupAnnounce (MsgType 0x30, 64B)
# ==============================================================================

def ack_flags_ok(+f: U32) -> Bool:
  U32.is_lt(f, 4)

def fixed16_ack_flags(+flags: U32, rest: Cursor.Cursor, +msg_type: U32) -> Result<&2, &2, McControlError, Fixed16>:
  fixed16_ack_flags_go(ack_flags_ok(flags), flags, rest, msg_type)

def fixed16_flags_ack_after(r: Result<&2, &2, McControlError, McByte>, +msg_type: U32) -> Result<&2, &2, McControlError, Fixed16>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      match rb:
        case McByte{+value, rest}:
          fixed16_ack_flags(value, rest, msg_type)

def fixed16_msgtype_ack(+is_18: Bool, +msg_type: U32, rest: Cursor.Cursor) -> Result<&2, &2, McControlError, Fixed16>:
  match is_18:
    case True{}:
      fixed16_flags_ack_after(read_byte_res(rest), msg_type)
    case False{}:
      fixed16_msgtype_throt_gate(U32.is_eq(msg_type, 19), msg_type, rest)

def fixed16_msgtype_pick(+is_17: Bool, +is_18: Bool, +msg_type: U32, rest: Cursor.Cursor) -> Result<&2, &2, McControlError, Fixed16>:
  match is_17:
    case True{}:
      miss_flags_after(read_byte_res(rest))
    case False{}:
      fixed16_msgtype_ack(is_18, msg_type, rest)

def fixed16_msgtype_go(+msg_type: U32, rest: Cursor.Cursor) -> Result<&2, &2, McControlError, Fixed16>:
  fixed16_msgtype_pick(U32.is_eq(msg_type, 17), U32.is_eq(msg_type, 18), msg_type, rest)

def fixed16_msgtype_after(r: Result<&2, &2, McControlError, McByte>) -> Result<&2, &2, McControlError, Fixed16>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      match rb:
        case McByte{+value, rest}:
          fixed16_msgtype_go(value, rest)

def fixed16_msgtype(c: Cursor.Cursor) -> Result<&2, &2, McControlError, Fixed16>:
  fixed16_msgtype_after(read_byte_res(c))

def fixed16_preamble(r: Result<&2, &2, McControlError, McPreamble>) -> Result<&2, &2, McControlError, Fixed16>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{p}:
      match p:
        case McPreamble{_, rest}:
          fixed16_msgtype(rest)

def fixed16_frame(r: Result<&2, &2, McControlError, Cursor.Cursor>) -> Result<&2, &2, McControlError, Fixed16>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{c0}:
      fixed16_preamble(preamble(c0))

def fixed16_decision(+bs: +List<U32>) -> String:
  fixed16_done(fixed16_frame(cursor_of(bs)))

def advert_scope_ok(+s: U32) -> Bool:
  or_bool(or_bool(U32.is_eq(s, 5), U32.is_eq(s, 8)), or_bool(U32.is_eq(s, 14), U32.is_eq(s, 255)))

def advert_tier_ok(+t: U32) -> Bool:
  U32.is_lt(t, 255)

def advert_flags_ok(+f: U32) -> Bool:
  U32.is_eq(U32.and(f, 225), 0)

def rt16_magic(+b0: U32, +b1: U32, +b2: U32, +b3: U32) -> Bool:
  andb(andb(U32.is_eq(b0, 227), U32.is_eq(b1, 225)), andb(U32.is_eq(b2, 243), U32.is_eq(b3, 232)))

def rest_of(rb: McBytes32) -> Cursor.Cursor:
  match rb:
    case McBytes32{_, rest}:
      rest

def manifest_successor_id(r: Result<&2, &2, McControlError, McBytes32>, rest: Cursor.Cursor, +flags: U32, +shard_bits: U32) -> Result<&2, &2, McControlError, Manifest>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      manifest_successor_shardbits(rest, flags, shard_bits, rest_of(rb))

def manifest_successor_parse_go(r: Result<&2, &2, McControlError, Cursor.Cursor>, rest: Cursor.Cursor, +flags: U32, +shard_bits: U32) -> Result<&2, &2, McControlError, Manifest>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{sc}:
      manifest_successor_id(read_exact(sc, 16), rest, flags, shard_bits)

def manifest_successor_parse(r: Result<&2, &2, McControlError, Cursor.Cursor>, rest: Cursor.Cursor, +flags: U32, +shard_bits: U32) -> Result<&2, &2, McControlError, Manifest>:
  manifest_successor_parse_go(r, rest, flags, shard_bits)

def manifest_successor_body(r: Result<&2, &2, McControlError, McBytes32>, +flags: U32, +shard_bits: U32) -> Result<&2, &2, McControlError, Manifest>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      match rb:
        case McBytes32{+bytes, outer}:
          manifest_successor_parse(cursor_of(bytes), outer, flags, shard_bits)

def manifest_successor_read(rest: Cursor.Cursor, +flags: U32, +shard_bits: U32) -> Result<&2, &2, McControlError, Manifest>:
  manifest_successor_body(read_exact(rest, 24), flags, shard_bits)

def manifest_successor_pick(+successor_valid: Bool, rest: Cursor.Cursor, +flags: U32, +shard_bits: U32) -> Result<&2, &2, McControlError, Manifest>:
  match successor_valid:
    case True{}:
      manifest_successor_read(rest, flags, shard_bits)
    case False{}:
      manifest_end(rest, flags)

def manifest_successor(rest: Cursor.Cursor, +flags: U32, +shard_bits: U32) -> Result<&2, &2, McControlError, Manifest>:
  manifest_successor_pick(U32.is_eq(U32.and(flags, 64), 64), rest, flags, shard_bits)

def manifest_sources_res(r: Result<&2, &2, McControlError, McBytes32>, +flags: U32, +shard_bits: U32, +source_count: U32) -> Result<&2, &2, McControlError, Manifest>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      match rb:
        case McBytes32{_, rest}:
          manifest_successor(rest, flags, shard_bits)

# --- successor payload ---

def manifest_sources_read(rest: Cursor.Cursor, +flags: U32, +shard_bits: U32, +source_count: U32) -> Result<&2, &2, McControlError, Manifest>:
  +bytes = U32.mul(source_count, 16)
  manifest_sources_res(read_exact(rest, bytes), flags, shard_bits, source_count)

def manifest_sources_gate_go(r: Result<&2, &2, McControlError, Bool>, +flags: U32, +shard_bits: U32, rest: Cursor.Cursor, +source_count: U32) -> Result<&2, &2, McControlError, Manifest>:
  match r:
    case Fail{e}:
      Fail{MalformedSources{}}
    case Done{_}:
      manifest_sources_read(rest, flags, shard_bits, source_count)

def manifest_sources_gate(+flags: U32, +shard_bits: U32, rest: Cursor.Cursor, +source_count: U32) -> Result<&2, &2, McControlError, Manifest>:
  +sources_valid = U32.is_eq(U32.and(flags, 16), 16)
  manifest_sources_gate_go(sources_consistency(sources_valid, source_count), flags, shard_bits, rest, source_count)

def manifest_list_go(+fuel: Nat, pending: ManifestListPend, +flags: U32, +shard_bits: U32, +source_count: U32) -> Result<&2, &2, McControlError, Manifest>:
  match fuel:
    case 0n:
      Fail{ResourceLimitExceeded{}}
    case 1n+q:
      match pending:
        case PendListHead{c, remaining, prev, prev_set}:
          match remaining:
            case 0n:
              manifest_sources_gate(flags, shard_bits, c, source_count)
            case 1n+p:
              manifest_list_go(q, PendListEntry{read_u16_be(c), p, prev, prev_set}, flags, shard_bits, source_count)
        case PendListEntry{+r, remaining, prev, prev_set}:
          match r:
            case Fail{e}:
              Fail{e}
            case Done{ru}:
              match ru:
                case McU16{+value, rest2}:
                  +mask = U32.sub(U32.shln(1, U32.to_nat(shard_bits)), 1)
                  +bound_ok = U32.is_eq(U32.and(value, mask), value)
                  manifest_list_go(q, PendListBound{rest2, value, bound_ok, remaining, prev, prev_set}, flags, shard_bits, source_count)
        case PendListBound{c2, +value, bound_ok, remaining, prev, prev_set}:
          match bound_ok:
            case True{}:
              +ok = list_prev_ok(prev_set, prev, value)
              manifest_list_go(q, PendListBoundOk{c2, value, ok, remaining}, flags, shard_bits, source_count)
            case False{}:
              Fail{BadGroupIndex{}}
        case PendListBoundOk{c, +value, ok, remaining}:
          match ok:
            case True{}:
              manifest_list_go(q, PendListHead{c, remaining, value, True{}}, flags, shard_bits, source_count)
            case False{}:
              Fail{MalformedGroups{}}

# --- bitmap-form groups: exactly BitmapBytes bytes; bits >= 2^shardBits must be zero ---

def manifest_list_start(rest: Cursor.Cursor, +flags: U32, +shard_bits: U32, +group_count: U32, +source_count: U32) -> Result<&2, &2, McControlError, Manifest>:
  +fuel = Nat.add(Nat.mul(U32.to_nat(group_count), 3n), 4n)
  manifest_list_go(fuel, PendListHead{rest, U32.to_nat(group_count), 0, False{}}, flags, shard_bits, source_count)

def manifest_bitmap_go(+fuel: Nat, pending: ManifestBitmapPend, +flags: U32, +shard_bits: U32, +source_count: U32) -> Result<&2, &2, McControlError, Manifest>:
  match fuel:
    case 0n:
      Fail{ResourceLimitExceeded{}}
    case 1n+q:
      match pending:
        case PendBitmapHead{c, remaining, idx}:
          match remaining:
            case 0n:
              manifest_sources_gate(flags, shard_bits, c, source_count)
            case 1n+p:
              manifest_bitmap_go(q, PendBitmapRead{read_byte_res(c), p, idx}, flags, shard_bits, source_count)
        case PendBitmapRead{+r, remaining, idx}:
          match r:
            case Fail{e}:
              Fail{e}
            case Done{rb}:
              match rb:
                case McByte{+value, rest2}:
                  +ok = bitmap_byte_ok(value, idx, shard_bits)
                  manifest_bitmap_go(q, PendBitmapCheck{rest2, idx, ok, remaining}, flags, shard_bits, source_count)
        case PendBitmapCheck{c2, +idx, bit_ok, remaining}:
          match bit_ok:
            case True{}:
              match remaining:
                case 0n:
                  manifest_sources_gate(flags, shard_bits, c2, source_count)
                case 1n+p:
                  manifest_bitmap_go(q, PendBitmapRead{read_byte_res(c2), p, (idx + 1 : U32)}, flags, shard_bits, source_count)
            case False{}:
              Fail{MalformedGroups{}}

# --- sources payload ---

def manifest_bitmap(rest: Cursor.Cursor, +flags: U32, +shard_bits: U32, +bitmap_bytes: U32, +source_count: U32) -> Result<&2, &2, McControlError, Manifest>:
  +fuel = Nat.add(Nat.mul(U32.to_nat(bitmap_bytes), 3n), 4n)
  manifest_bitmap_go(fuel, PendBitmapHead{rest, U32.to_nat(bitmap_bytes), 0}, flags, shard_bits, source_count)

def manifest_form_pick(+is_list: Bool, +flags: U32, +shard_bits: U32, rest: Cursor.Cursor, +group_count: U32, +bitmap_bytes: U32, +source_count: U32) -> Result<&2, &2, McControlError, Manifest>:
  match is_list:
    case True{}:
      manifest_list_start(rest, flags, shard_bits, group_count, source_count)
    case False{}:
      manifest_bitmap(rest, flags, shard_bits, bitmap_bytes, source_count)

# --- list-form groups: count x uint16 BE, sorted ascending, unique, < 2^shardBits ---

def manifest_form_dispatch_go(+groups_valid: Bool, +flags: U32, +shard_bits: U32, rest: Cursor.Cursor, +group_count: U32, +bitmap_bytes: U32, +source_count: U32) -> Result<&2, &2, McControlError, Manifest>:
  match groups_valid:
    case True{}:
      manifest_form_pick(U32.is_lt(0, group_count), flags, shard_bits, rest, group_count, bitmap_bytes, source_count)
    case False{}:
      manifest_sources_gate(flags, shard_bits, rest, source_count)

def manifest_form_dispatch(+flags: U32, +shard_bits: U32, rest: Cursor.Cursor, +group_count: U32, +bitmap_bytes: U32, +source_count: U32) -> Result<&2, &2, McControlError, Manifest>:
  manifest_form_dispatch_go(U32.is_eq(U32.and(flags, 1), 1), flags, shard_bits, rest, group_count, bitmap_bytes, source_count)

def groups_form_go(+form_bad: Bool, +flags: U32, +shard_bits: U32, rest: Cursor.Cursor, +group_count: U32, +bitmap_bytes: U32, +source_count: U32) -> Result<&2, &2, McControlError, Manifest>:
  match form_bad:
    case True{}:
      Fail{MalformedGroups{}}
    case False{}:
      manifest_form_dispatch(flags, shard_bits, rest, group_count, bitmap_bytes, source_count)

def manifest_form(rest: Cursor.Cursor, +flags: U32, +shard_bits: U32, +group_count: U32, +bitmap_bytes: U32, +source_count: U32) -> Result<&2, &2, McControlError, Manifest>:
  +groups_valid = U32.is_eq(U32.and(flags, 1), 1)
  +form_bad = groups_form_gate(groups_valid, bitmap_bytes, group_count)
  groups_form_go(form_bad, flags, shard_bits, rest, group_count, bitmap_bytes, source_count)

def manifest_genid_go(r: Result<&2, &2, McControlError, McBytes32>, +flags: U32, +shard_bits: U32, +role_hint: U32, +instance_id: U32, +epoch: U32, +ttl: U32, +announce_interval: U32, +group_count: U32, +bitmap_bytes: U32, +source_count: U32, +manifest_crc: U32) -> Result<&2, &2, McControlError, Manifest>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      match rb:
        case McBytes32{_, rest}:
          manifest_form(rest, flags, shard_bits, group_count, bitmap_bytes, source_count)

# ---------------- groups section ----------------

def manifest_genid(rest: Cursor.Cursor, +flags: U32, +shard_bits: U32, +role_hint: U32, +instance_id: U32, +epoch: U32, +ttl: U32, +announce_interval: U32, +group_count: U32, +bitmap_bytes: U32, +source_count: U32, +manifest_crc: U32) -> Result<&2, &2, McControlError, Manifest>:
  manifest_genid_go(read_exact(rest, 16), flags, shard_bits, role_hint, instance_id, epoch, ttl, announce_interval, group_count, bitmap_bytes, source_count, manifest_crc)

def manifest_manifestcrc_go(r: Result<&2, &2, McControlError, McU32>, +flags: U32, +shard_bits: U32, +role_hint: U32, +instance_id: U32, +epoch: U32, +ttl: U32, +announce_interval: U32, +group_count: U32, +bitmap_bytes: U32, +source_count: U32) -> Result<&2, &2, McControlError, Manifest>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ru}:
      match ru:
        case McU32{+value, rest}:
          manifest_genid(rest, flags, shard_bits, role_hint, instance_id, epoch, ttl, announce_interval, group_count, bitmap_bytes, source_count, value)

def manifest_manifestcrc(rest: Cursor.Cursor, +flags: U32, +shard_bits: U32, +role_hint: U32, +instance_id: U32, +epoch: U32, +ttl: U32, +announce_interval: U32, +group_count: U32, +bitmap_bytes: U32, +source_count: U32) -> Result<&2, &2, McControlError, Manifest>:
  manifest_manifestcrc_go(read_u32_be(rest), flags, shard_bits, role_hint, instance_id, epoch, ttl, announce_interval, group_count, bitmap_bytes, source_count)

def manifest_sourcecount_go(r: Result<&2, &2, McControlError, McU16>, +flags: U32, +shard_bits: U32, +role_hint: U32, +instance_id: U32, +epoch: U32, +ttl: U32, +announce_interval: U32, +group_count: U32, +bitmap_bytes: U32) -> Result<&2, &2, McControlError, Manifest>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ru}:
      match ru:
        case McU16{+value, rest}:
          manifest_manifestcrc(rest, flags, shard_bits, role_hint, instance_id, epoch, ttl, announce_interval, group_count, bitmap_bytes, value)

def manifest_sourcecount(rest: Cursor.Cursor, +flags: U32, +shard_bits: U32, +role_hint: U32, +instance_id: U32, +epoch: U32, +ttl: U32, +announce_interval: U32, +group_count: U32, +bitmap_bytes: U32) -> Result<&2, &2, McControlError, Manifest>:
  manifest_sourcecount_go(read_u16_be(rest), flags, shard_bits, role_hint, instance_id, epoch, ttl, announce_interval, group_count, bitmap_bytes)

def manifest_bitmapbytes_go(r: Result<&2, &2, McControlError, McU16>, +flags: U32, +shard_bits: U32, +role_hint: U32, +instance_id: U32, +epoch: U32, +ttl: U32, +announce_interval: U32, +group_count: U32) -> Result<&2, &2, McControlError, Manifest>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ru}:
      match ru:
        case McU16{+value, rest}:
          manifest_sourcecount(rest, flags, shard_bits, role_hint, instance_id, epoch, ttl, announce_interval, group_count, value)

def manifest_bitmapbytes(rest: Cursor.Cursor, +flags: U32, +shard_bits: U32, +role_hint: U32, +instance_id: U32, +epoch: U32, +ttl: U32, +announce_interval: U32, +group_count: U32) -> Result<&2, &2, McControlError, Manifest>:
  manifest_bitmapbytes_go(read_u16_be(rest), flags, shard_bits, role_hint, instance_id, epoch, ttl, announce_interval, group_count)

def manifest_groupcount_go(r: Result<&2, &2, McControlError, McU16>, +flags: U32, +shard_bits: U32, +role_hint: U32, +instance_id: U32, +epoch: U32, +ttl: U32, +announce_interval: U32) -> Result<&2, &2, McControlError, Manifest>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ru}:
      match ru:
        case McU16{+value, rest}:
          manifest_bitmapbytes(rest, flags, shard_bits, role_hint, instance_id, epoch, ttl, announce_interval, value)

def manifest_groupcount(rest: Cursor.Cursor, +flags: U32, +shard_bits: U32, +role_hint: U32, +instance_id: U32, +epoch: U32, +ttl: U32, +announce_interval: U32) -> Result<&2, &2, McControlError, Manifest>:
  manifest_groupcount_go(read_u16_be(rest), flags, shard_bits, role_hint, instance_id, epoch, ttl, announce_interval)

def manifest_role_gate(+ok: Bool, +role_hint: U32, rest: Cursor.Cursor, +flags: U32, +shard_bits: U32, +instance_id: U32, +epoch: U32, +ttl: U32, +announce_interval: U32) -> Result<&2, &2, McControlError, Manifest>:
  match ok:
    case True{}:
      manifest_groupcount(rest, flags, shard_bits, role_hint, instance_id, epoch, ttl, announce_interval)
    case False{}:
      Fail{BadRoleHint{}}

def manifest_role_byte(r: Result<&2, &2, McControlError, McByte>, +flags: U32, +shard_bits: U32, +instance_id: U32, +epoch: U32, +ttl: U32, +announce_interval: U32) -> Result<&2, &2, McControlError, Manifest>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      match rb:
        case McByte{+value, rest}:
          manifest_role_gate(U32.is_lt(value, 8), value, rest, flags, shard_bits, instance_id, epoch, ttl, announce_interval)

def manifest_role(rest: Cursor.Cursor, +flags: U32, +shard_bits: U32, +instance_id: U32, +epoch: U32, +ttl: U32, +announce_interval: U32) -> Result<&2, &2, McControlError, Manifest>:
  manifest_role_byte(read_byte_res(rest), flags, shard_bits, instance_id, epoch, ttl, announce_interval)

def manifest_shardbits_gate(+ok: Bool, +shard_bits: U32, rest: Cursor.Cursor, +flags: U32, +instance_id: U32, +epoch: U32, +ttl: U32, +announce_interval: U32) -> Result<&2, &2, McControlError, Manifest>:
  match ok:
    case True{}:
      manifest_role(rest, flags, shard_bits, instance_id, epoch, ttl, announce_interval)
    case False{}:
      Fail{BadShardBits{}}

def manifest_shardbits_byte(r: Result<&2, &2, McControlError, McByte>, +flags: U32, +instance_id: U32, +epoch: U32, +ttl: U32, +announce_interval: U32) -> Result<&2, &2, McControlError, Manifest>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      match rb:
        case McByte{+value, rest}:
          manifest_shardbits_gate(U32.is_lt(value, 13), value, rest, flags, instance_id, epoch, ttl, announce_interval)

def manifest_shardbits(rest: Cursor.Cursor, +flags: U32, +instance_id: U32, +epoch: U32, +ttl: U32, +announce_interval: U32) -> Result<&2, &2, McControlError, Manifest>:
  manifest_shardbits_byte(read_byte_res(rest), flags, instance_id, epoch, ttl, announce_interval)

def manifest_interval_go(r: Result<&2, &2, McControlError, McU16>, +flags: U32, +instance_id: U32, +epoch: U32, +ttl: U32) -> Result<&2, &2, McControlError, Manifest>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ru}:
      match ru:
        case McU16{+value, rest}:
          manifest_shardbits(rest, flags, instance_id, epoch, ttl, value)

def manifest_interval(rest: Cursor.Cursor, +flags: U32, +instance_id: U32, +epoch: U32, +ttl: U32) -> Result<&2, &2, McControlError, Manifest>:
  manifest_interval_go(read_u16_be(rest), flags, instance_id, epoch, ttl)

def manifest_ttl_go(r: Result<&2, &2, McControlError, McU16>, +flags: U32, +instance_id: U32, +epoch: U32) -> Result<&2, &2, McControlError, Manifest>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ru}:
      match ru:
        case McU16{+value, rest}:
          manifest_interval(rest, flags, instance_id, epoch, value)

def manifest_ttl(rest: Cursor.Cursor, +flags: U32, +instance_id: U32, +epoch: U32) -> Result<&2, &2, McControlError, Manifest>:
  manifest_ttl_go(read_u16_be(rest), flags, instance_id, epoch)

def manifest_epoch_go(r: Result<&2, &2, McControlError, McU32>, +flags: U32, +instance_id: U32) -> Result<&2, &2, McControlError, Manifest>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ru}:
      match ru:
        case McU32{+value, rest}:
          manifest_ttl(rest, flags, instance_id, value)

def manifest_epoch(rest: Cursor.Cursor, +flags: U32, +instance_id: U32) -> Result<&2, &2, McControlError, Manifest>:
  manifest_epoch_go(read_u32_be(rest), flags, instance_id)

def manifest_inst_go(r: Result<&2, &2, McControlError, McU32>, +flags: U32) -> Result<&2, &2, McControlError, Manifest>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ru}:
      match ru:
        case McU32{+value, rest}:
          manifest_epoch(rest, flags, value)

def manifest_inst(rest: Cursor.Cursor, +flags: U32) -> Result<&2, &2, McControlError, Manifest>:
  manifest_inst_go(read_u32_be(rest), flags)

def manifest_srcipv6_after(r: Result<&2, &2, McControlError, McBytes32>, +flags: U32) -> Result<&2, &2, McControlError, Manifest>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      manifest_inst(rest_of(rb), flags)

def manifest_flags_reason(+bad: Bool, +flags: U32, rest: Cursor.Cursor) -> Result<&2, &2, McControlError, Manifest>:
  match bad:
    case True{}:
      Fail{BadFlags{}}
    case False{}:
      manifest_srcipv6_after(read_exact(rest, 16), flags)

def manifest_flags_go(+flags: U32, rest: Cursor.Cursor) -> Result<&2, &2, McControlError, Manifest>:
  +pilot_only = U32.is_eq(U32.and(flags, 32), 32)
  +authoritative = U32.is_eq(U32.and(flags, 2), 2)
  +successor_valid = U32.is_eq(U32.and(flags, 64), 64)
  +bad1 = andb(pilot_only, notb(authoritative))
  +bad2 = andb(successor_valid, notb(authoritative))
  +bad = or_bool(bad1, bad2)
  manifest_flags_reason(bad, flags, rest)

def manifest_flags_after(r: Result<&2, &2, McControlError, McByte>) -> Result<&2, &2, McControlError, Manifest>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      match rb:
        case McByte{+value, rest}:
          manifest_flags_go(value, rest)

def manifest_msgtype_go(+is_manifest: Bool, rest: Cursor.Cursor) -> Result<&2, &2, McControlError, Manifest>:
  match is_manifest:
    case True{}:
      manifest_flags_after(read_byte_res(rest))
    case False{}:
      Fail{BadMsgType{}}

def manifest_msgtype_after(r: Result<&2, &2, McControlError, McByte>) -> Result<&2, &2, McControlError, Manifest>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      match rb:
        case McByte{+value, rest}:
          +is_manifest = U32.is_eq(value, 64)
          manifest_msgtype_go(is_manifest, rest)

def manifest_msgtype(c: Cursor.Cursor) -> Result<&2, &2, McControlError, Manifest>:
  manifest_msgtype_after(read_byte_res(c))

def manifest_preamble(r: Result<&2, &2, McControlError, McPreamble>) -> Result<&2, &2, McControlError, Manifest>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{p}:
      match p:
        case McPreamble{_, rest}:
          manifest_msgtype(rest)

def manifest_frame(r: Result<&2, &2, McControlError, Cursor.Cursor>) -> Result<&2, &2, McControlError, Manifest>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{c0}:
      manifest_preamble(preamble(c0))

def manifest_crc_gate(+crc_ok: Bool, +bs: +List<U32>) -> String:
  match crc_ok:
    case True{}:
      manifest_done(manifest_frame(cursor_of(bs)))
    case False{}:
      "rejected:crc"

def manifest_bytes_gate(ok: Bool, +bs: +List<U32>) -> String:
  match ok:
    case True{}:
      manifest_crc_gate(crc32c_verify(bs), bs)
    case False{}:
      "rejected:byte-domain"

def manifest_decision(+bs: +List<U32>) -> String:
  manifest_bytes_gate(Validated.bytes_ok(bs), bs)

def advert_reserved16_gate(+ok: Bool, rest: Cursor.Cursor, +scope: U32, +nack_port: U32, +tier: U32, +preference: U32, +beacon_interval: U32, +flags: U32) -> Result<&2, &2, McControlError, Advert>:
  match ok:
    case True{}:
      Done{Advert{scope, nack_port, tier, preference, beacon_interval, flags}}
    case False{}:
      Fail{BadReserved{}}

def advert_reserved16_check(r: Result<&2, &2, McControlError, McBytes32>, +scope: U32, +nack_port: U32, +tier: U32, +preference: U32, +beacon_interval: U32, +flags: U32) -> Result<&2, &2, McControlError, Advert>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      match rb:
        case McBytes32{+bytes, rest}:
          advert_reserved16_gate(bytes_all_zero(bytes), rest, scope, nack_port, tier, preference, beacon_interval, flags)

def advert_reserved16(rest: Cursor.Cursor, +scope: U32, +nack_port: U32, +tier: U32, +preference: U32, +beacon_interval: U32, +flags: U32) -> Result<&2, &2, McControlError, Advert>:
  advert_reserved16_check(read_exact(rest, 16), scope, nack_port, tier, preference, beacon_interval, flags)

def advert_reserved4_gate(+ok: Bool, rest: Cursor.Cursor, +scope: U32, +nack_port: U32, +tier: U32, +preference: U32, +beacon_interval: U32, +flags: U32, +instance_id: U32) -> Result<&2, &2, McControlError, Advert>:
  match ok:
    case True{}:
      advert_reserved16(rest, scope, nack_port, tier, preference, beacon_interval, flags)
    case False{}:
      Fail{BadReserved{}}

def advert_reserved4_check(r: Result<&2, &2, McControlError, McBytes32>, +scope: U32, +nack_port: U32, +tier: U32, +preference: U32, +beacon_interval: U32, +flags: U32, +instance_id: U32) -> Result<&2, &2, McControlError, Advert>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      match rb:
        case McBytes32{+bytes, rest}:
          advert_reserved4_gate(bytes_all_zero(bytes), rest, scope, nack_port, tier, preference, beacon_interval, flags, instance_id)

def advert_reserved4(rest: Cursor.Cursor, +scope: U32, +nack_port: U32, +tier: U32, +preference: U32, +beacon_interval: U32, +flags: U32, +instance_id: U32) -> Result<&2, &2, McControlError, Advert>:
  advert_reserved4_check(read_exact(rest, 4), scope, nack_port, tier, preference, beacon_interval, flags, instance_id)

def advert_instid_go(r: Result<&2, &2, McControlError, McU32>, +scope: U32, +nack_port: U32, +tier: U32, +preference: U32, +beacon_interval: U32, +flags: U32) -> Result<&2, &2, McControlError, Advert>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ru}:
      match ru:
        case McU32{+value, rest}:
          advert_reserved4(rest, scope, nack_port, tier, preference, beacon_interval, flags, value)

def advert_instid(rest: Cursor.Cursor, +scope: U32, +nack_port: U32, +tier: U32, +preference: U32, +beacon_interval: U32, +flags: U32) -> Result<&2, &2, McControlError, Advert>:
  advert_instid_go(read_u32_be(rest), scope, nack_port, tier, preference, beacon_interval, flags)

def advert_flags_check(+ok: Bool, +flags: U32, rest: Cursor.Cursor, +scope: U32, +nack_port: U32, +tier: U32, +preference: U32, +beacon_interval: U32) -> Result<&2, &2, McControlError, Advert>:
  match ok:
    case True{}:
      advert_instid(rest, scope, nack_port, tier, preference, beacon_interval, flags)
    case False{}:
      Fail{BadFlags{}}

def advert_flags_gate(+flags: U32, rest: Cursor.Cursor, +scope: U32, +nack_port: U32, +tier: U32, +preference: U32, +beacon_interval: U32) -> Result<&2, &2, McControlError, Advert>:
  advert_flags_check(advert_flags_ok(flags), flags, rest, scope, nack_port, tier, preference, beacon_interval)

def advert_flags_go(r: Result<&2, &2, McControlError, McU16>, +scope: U32, +nack_port: U32, +tier: U32, +preference: U32, +beacon_interval: U32) -> Result<&2, &2, McControlError, Advert>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ru}:
      match ru:
        case McU16{+value, rest}:
          advert_flags_gate(value, rest, scope, nack_port, tier, preference, beacon_interval)

def advert_flags(rest: Cursor.Cursor, +scope: U32, +nack_port: U32, +tier: U32, +preference: U32, +beacon_interval: U32) -> Result<&2, &2, McControlError, Advert>:
  advert_flags_go(read_u16_be(rest), scope, nack_port, tier, preference, beacon_interval)

def advert_interval_go(r: Result<&2, &2, McControlError, McU16>, +scope: U32, +nack_port: U32, +tier: U32, +preference: U32) -> Result<&2, &2, McControlError, Advert>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ru}:
      match ru:
        case McU16{+value, rest}:
          advert_flags(rest, scope, nack_port, tier, preference, value)

def advert_interval(rest: Cursor.Cursor, +scope: U32, +nack_port: U32, +tier: U32, +preference: U32) -> Result<&2, &2, McControlError, Advert>:
  advert_interval_go(read_u16_be(rest), scope, nack_port, tier, preference)

def advert_pref_byte(r: Result<&2, &2, McControlError, McByte>, +scope: U32, +nack_port: U32, +tier: U32) -> Result<&2, &2, McControlError, Advert>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      match rb:
        case McByte{+value, rest}:
          advert_interval(rest, scope, nack_port, tier, value)

def advert_pref(rest: Cursor.Cursor, +scope: U32, +nack_port: U32, +tier: U32) -> Result<&2, &2, McControlError, Advert>:
  advert_pref_byte(read_byte_res(rest), scope, nack_port, tier)

def advert_tier_gate(+ok: Bool, +tier: U32, rest: Cursor.Cursor, +scope: U32, +nack_port: U32) -> Result<&2, &2, McControlError, Advert>:
  match ok:
    case True{}:
      advert_pref(rest, scope, nack_port, tier)
    case False{}:
      Fail{BadTier{}}

def advert_tier_go(+tier: U32, rest: Cursor.Cursor, +scope: U32, +nack_port: U32) -> Result<&2, &2, McControlError, Advert>:
  +ok = advert_tier_ok(tier)
  advert_tier_gate(ok, tier, rest, scope, nack_port)

def advert_tier_byte(r: Result<&2, &2, McControlError, McByte>, +scope: U32, +nack_port: U32) -> Result<&2, &2, McControlError, Advert>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      match rb:
        case McByte{+value, rest}:
          advert_tier_go(value, rest, scope, nack_port)

def advert_tier(rest: Cursor.Cursor, +scope: U32, +nack_port: U32) -> Result<&2, &2, McControlError, Advert>:
  advert_tier_byte(read_byte_res(rest), scope, nack_port)

def advert_port_go(r: Result<&2, &2, McControlError, McU16>, +scope: U32) -> Result<&2, &2, McControlError, Advert>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ru}:
      match ru:
        case McU16{+value, rest}:
          advert_tier(rest, scope, value)

def advert_port(rest: Cursor.Cursor, +scope: U32) -> Result<&2, &2, McControlError, Advert>:
  advert_port_go(read_u16_be(rest), scope)

def advert_addr_res(r: Result<&2, &2, McControlError, McBytes32>, +scope: U32) -> Result<&2, &2, McControlError, Advert>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      advert_port(rest_of(rb), scope)

def advert_addr(rest: Cursor.Cursor, +scope: U32) -> Result<&2, &2, McControlError, Advert>:
  advert_addr_res(read_exact(rest, 16), scope)

def advert_scope_gate(+ok: Bool, +scope: U32, rest: Cursor.Cursor) -> Result<&2, &2, McControlError, Advert>:
  match ok:
    case True{}:
      advert_addr(rest, scope)
    case False{}:
      Fail{BadScope{}}

def advert_scope_go(+scope: U32, rest: Cursor.Cursor) -> Result<&2, &2, McControlError, Advert>:
  +ok = advert_scope_ok(scope)
  advert_scope_gate(ok, scope, rest)

def advert_scope(r: Result<&2, &2, McControlError, McByte>) -> Result<&2, &2, McControlError, Advert>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      match rb:
        case McByte{+value, rest}:
          advert_scope_go(value, rest)

def advert_body(rest: Cursor.Cursor) -> Result<&2, &2, McControlError, Advert>:
  advert_scope(read_byte_res(rest))

def advert_msgtype_go(+is_advert: Bool, rest: Cursor.Cursor) -> Result<&2, &2, McControlError, Advert>:
  match is_advert:
    case True{}:
      advert_body(rest)
    case False{}:
      Fail{BadMsgType{}}

def advert_msgtype_after(r: Result<&2, &2, McControlError, McByte>) -> Result<&2, &2, McControlError, Advert>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      match rb:
        case McByte{+value, rest}:
          +is_advert = U32.is_eq(value, 32)
          advert_msgtype_go(is_advert, rest)

def advert_msgtype(c: Cursor.Cursor) -> Result<&2, &2, McControlError, Advert>:
  advert_msgtype_after(read_byte_res(c))

def advert_preamble(r: Result<&2, &2, McControlError, McPreamble>) -> Result<&2, &2, McControlError, Advert>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{p}:
      match p:
        case McPreamble{_, rest}:
          advert_msgtype(rest)

def advert_frame(r: Result<&2, &2, McControlError, Cursor.Cursor>) -> Result<&2, &2, McControlError, Advert>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{c0}:
      advert_preamble(preamble(c0))

def advert_decision(+bs: +List<U32>) -> String:
  advert_done(advert_frame(cursor_of(bs)))

# --------------------------------------------------------------------------
# Checked pure BRC-126 / BRC-129 helpers (verified address assembly & sorting)
# --------------------------------------------------------------------------

def parse_advert(+bs: +List<U32>) -> Result<&2, &2, McControlError, Advert>:
  advert_frame(cursor_of(bs))

def brc129_scope_ok(+scope: U32) -> Bool:
  or_bool(U32.is_eq(scope, 5), or_bool(U32.is_eq(scope, 8), U32.is_eq(scope, 14)))

def brc129_prefix_byte2(+scope: U32, +ssm: Bool) -> U32:
  match ssm:
    case True{}:
      U32.or(48, scope)
    case False{}:
      scope

def brc129_addr_idx_ok(ok: Bool, +scope: U32, +ssm: Bool, +group_id: U32, +idx: U32) -> Result<&2, &2, McControlError, +List<U32>>:
  match ok:
    case True{}:
      +p1 = brc129_prefix_byte2(scope, ssm)
      +g_hi = U32.and(U32.shrn(group_id, 8n), 255)
      +g_lo = U32.and(group_id, 255)
      +i_hi = U32.and(U32.shrn(idx, 8n), 255)
      +i_lo = U32.and(idx, 255)
      Done{[255, p1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, g_hi, g_lo, i_hi, i_lo]}
    case False{}:
      Fail{BadGroupIndex{}}

def brc129_addr_scope_ok(ok: Bool, +scope: U32, +ssm: Bool, +group_id: U32, +idx: U32) -> Result<&2, &2, McControlError, +List<U32>>:
  match ok:
    case True{}:
      +bounds_ok = andb(U32.is_lt(group_id, 65536), U32.is_lt(idx, 65536))
      brc129_addr_idx_ok(bounds_ok, scope, ssm, group_id, idx)
    case False{}:
      Fail{BadScope{}}

# BRC-129 16-byte IPv6 multicast address: [0xFF][0x0S|0x3S][0x00 x 10][group_id BE][idx BE]
def brc129_ipv6_multicast_addr(+scope: U32, +ssm: Bool, +group_id: U32, +idx: U32) -> Result<&2, &2, McControlError, +List<U32>>:
  brc129_addr_scope_ok(brc129_scope_ok(scope), scope, ssm, group_id, idx)

# BRC-126 ADVERT endpoint priority ordering: Tier ASC, Preference DESC.
def advert_better_priority(+a: Advert, +b: Advert) -> Bool:
  match a:
    case Advert{_, _, +at, +ap, _, _}:
      match b:
        case Advert{_, _, +bt, +bp, _, _}:
          or_bool(U32.is_lt(at, bt), andb(U32.is_eq(at, bt), U32.is_lt(bp, ap)))
