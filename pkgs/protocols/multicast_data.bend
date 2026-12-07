import Base
import ../primitives/u64.bend as U64
import ../primitives/cursor.bend as Cursor
import ../primitives/hash.bend as Hash
import ../primitives/bytes.bend as Bytes
import ../primitives/validated.bend as Validated
import ../transactions/tx_bytes.bend as TBytes
import ../transactions/ef_bytes.bend as EfWire
import ../transactions/beef_wire.bend as BeefWire
import ../transactions/atomic_beef.bend as Atomic
import ./common.bend as Common

# ==============================================================================
# BRC-124 / BRC-128 / BRC-142 / BRC-149 multicast data frames (bsv-plan-cat-multicast-data)
# References: ReferenceRepos/BRCs/transactions/0124.md (BRC-124, Multicast Transaction Frame)
#             ReferenceRepos/BRCs/transactions/0128.md (BRC-128, Multicast Extended Transaction Frame)
#             ReferenceRepos/BRCs/transactions/0142.md (BRC-142, Multicast Transaction Bundle Frame)
#             ReferenceRepos/BRCs/transactions/0149.md (BRC-149, Multicast BEEF Object Frame)
#
# WHAT THIS MODULE IS
#   * BRC-124 (FrameVer 0x02, 92-byte header): checked discriminant and width
#     checks (magic, Frame Version, reserved byte must be 0, payload length
#     must fit the supplied datagram) and the BRC-12 raw transaction payload
#     boundary (payload must deserialize through the available checked parser).
#   * BRC-128 (same FrameVer 0x02): identical header checks; the payload
#     boundary is the BRC-30 Extended Format marker (`00 00 00 00 00 EF` at
#     payload bytes 4..9) plus the EF deserializer (self-identifying payload,
#     no frame-version bump, per BRC-128 §Payload Format Detection).
#   * BRC-142 (FrameVer 0x08, 66-byte bundle header): magic, Flags bit 0
#     (TxIDsPresent) with bits 1..7 reserved-zero, GroupIdx consistency at the
#     declared ShardBits, the bundle member-section length check, the member
#     walk (TxLen uint16 BE, optional per-member 32-byte TxID, member bytes
#     must deserialize as BRC-12 raw or BRC-30 EF), and the TxCount
#     cross-check against the members actually parsed.
#   * BRC-149 (FrameVer 0x09, 92-byte header reuse): magic, byte 7 pinned as
#     DeliverCount (0 is the legacy encoding, read as 1), ContentID/TopicID
#     width checks, payload boundary, payload classification (0xBEEF-tagged
#     submission record vs a bare BEEF-family object), the BEEF version-word
#     table (0100BEEF / 0200BEEF / 01010101), the submission-record grammar
#     (RecordVer 0x01, TopicCount 1..15, per-topic NameLen 1..64, ObjectLen
#     >= 1, record must consume the whole payload), the TopicID check for
#     records (TopicID == SHA256(first topic name); an ingress MUST reject a
#     pre-framed record whose header TopicID is not the hash of its first
#     topic), and the deliverable-prefix bound (normalized DeliverCount may
#     not exceed the record's TopicCount). ContentID verification (SHA256d
#     over the payload) is exposed as a SEPARATE check
#     (mc149_content_id_decision); parsing a frame never yields proof that an
#     object exists on the plane.
#   * The unicast delivery record (TopicID 32B + PayloadLen uint32 BE >= 1 +
#     payload) is checked as a pure boundary
#     (mc149_delivery_record_decision).
#
# WHAT THIS MODULE IS NOT
#   * No sockets, no streams, no retransmission, no NACK handling, no gap
#     tracking, no reassembly. Fragmentation (BRC-130) and retransmission
#     (BRC-126) are other boundaries; reassembly is an adapter duty.
#   * No proof-of-work, block or covenant validation. Anchor/header records
#     are inputs to separate verification, and this module never verifies them.
#   * No maximum payload size is pinned by the BRCs ("it is up to the
#     application to determine the maximum allowed payload size", BRC-124
#     §Payload Length). This module uses a 16 MiB work limit for payload
#     reads (a resource outcome, not a protocol maximum).
#   * Protocol version bytes (0x02BF) are informational and are NOT validated
#     (BRC-124 §Protocol Version: "receivers do not validate it").
#   * HashKey == 0 / SeqNum == 0 are "unset" stamps, not errors, at this
#     boundary (BRC-124 §HashKey/§SeqNum).
# ==============================================================================

# A closed failure family for the frame boundary.
type McDataError is Data:
  BadMagic{}
  BadFrameVersion{}
  BadReserved{}
  BadFlags{}
  BadShardBits{}
  BadGroupIdx{}
  BadRecordVersion{}
  BadTopicCount{}
  BadNameLen{}
  BadObjectLen{}
  BadVersionWord{}
  BadTopicId{}
  BadDeliverCount{}
  TruncatedHeader{}
  TruncatedPayload{}
  MemberPastEnd{}
  MemberCountMismatch{}
  MemberTxUnparseable{}
  ResourceLimitExceeded{}
  InvalidByteDomain{}
  HashMismatch{}
  BadBeefObject{}

def mc_data_error_tag(e: McDataError) -> String:
  match e:
    case BadMagic{}:
      "rejected:magic"
    case BadFrameVersion{}:
      "rejected:frame-version"
    case BadReserved{}:
      "rejected:reserved"
    case BadFlags{}:
      "rejected:flags"
    case BadShardBits{}:
      "rejected:shard-bits"
    case BadGroupIdx{}:
      "rejected:group-idx"
    case BadRecordVersion{}:
      "rejected:record-version"
    case BadTopicCount{}:
      "rejected:topic-count"
    case BadNameLen{}:
      "rejected:name-len"
    case BadObjectLen{}:
      "rejected:object-len"
    case BadVersionWord{}:
      "rejected:version-word"
    case BadTopicId{}:
      "rejected:topic-id"
    case BadDeliverCount{}:
      "rejected:deliver-count"
    case TruncatedHeader{}:
      "rejected:truncated"
    case TruncatedPayload{}:
      "rejected:payload-length"
    case MemberPastEnd{}:
      "rejected:member"
    case MemberCountMismatch{}:
      "rejected:member-count"
    case MemberTxUnparseable{}:
      "rejected:member-tx"
    case ResourceLimitExceeded{}:
      "rejected:resource-limit"
    case InvalidByteDomain{}:
      "rejected:byte-domain"
    case HashMismatch{}:
      "rejected:hash-mismatch"
    case BadBeefObject{}:
      "rejected:beef-object"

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

def is_zero_nat(n: Nat) -> Bool:
  match n:
    case 0n:
      True{}
    case _:
      False{}

def u32_le(+a: U32, +b: U32) -> Bool:
  or_bool(U32.is_eq(a, b), U32.is_lt(a, b))

def bytes_eq_go(+a: +List<U32>, +b: +List<U32>, acc: Bool) -> Bool:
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

def skip_nat(n: Nat, +xs: +List<U32>) -> Maybe<+List<U32>>:
  match n:
    case 0n:
      Some{xs}
    case 1n+p:
      match xs:
        case +h <> +t:
          skip_nat(p, t)
        case Nil{}:
          None{}

def take_nat_go(+h: U32, m: Maybe<+List<U32>>) -> Maybe<+List<U32>>:
  match m:
    case Some{+t}:
      Some{h <> t}
    case None{}:
      None{}

def take_nat(n: Nat, +xs: +List<U32>) -> Maybe<+List<U32>>:
  match n:
    case 0n:
      Some{Nil{}}
    case 1n+p:
      match xs:
        case +h <> +t:
          take_nat_go(h, take_nat(p, t))
        case Nil{}:
          None{}

def ef_marker_bytes() -> +List<U32>:
  [0, 0, 0, 0, 0, 239]

def has_ef_marker_cmp(m: Maybe<+List<U32>>) -> Bool:
  match m:
    case Some{+p6}:
      bytes_eq(p6, ef_marker_bytes())
    case None{}:
      False{}

def has_ef_marker_go(m: Maybe<+List<U32>>) -> Bool:
  match m:
    case Some{+p}:
      has_ef_marker_cmp(take_nat(6n, p))
    case None{}:
      False{}

def has_ef_marker(+bs: +List<U32>) -> Bool:
  has_ef_marker_go(skip_nat(4n, bs))

def take_eq_go(m: Maybe<+List<U32>>, +want: +List<U32>) -> Bool:
  match m:
    case Some{+p}:
      bytes_eq(p, want)
    case None{}:
      False{}

def take_eq(+xs: +List<U32>, +n: Nat, +want: +List<U32>) -> Bool:
  take_eq_go(take_nat(n, xs), want)

def cursor_of_some(m: Maybe<Cursor.Cursor>) -> Result<&2, &2, McDataError, Cursor.Cursor>:
  match m:
    case Some{c}:
      Done{c}
    case None{}:
      Fail{InvalidByteDomain{}}

def cursor_of(+bs: +List<U32>) -> Result<&2, &2, McDataError, Cursor.Cursor>:
  cursor_of_some(Cursor.new_cursor(bs))

def member_ef_check(r: Result<&2, &2, EfWire.EfWireError, EfWire.ExtendedTransactionBytes>) -> Bool:
  match r:
    case Done{_}:
      True{}
    case Fail{_}:
      False{}

def member_raw_check(r: Result<&2, &2, TBytes.TxWireError, TBytes.TransactionBytes>) -> Bool:
  match r:
    case Done{_}:
      True{}
    case Fail{_}:
      False{}

def member_tx_pick(is_ef: Bool, +bs: +List<U32>) -> Bool:
  match is_ef:
    case True{}:
      member_ef_check(EfWire.deserialize_checked(bs))
    case False{}:
      member_raw_check(TBytes.deserialize_checked(bs))

def member_tx_ok(+bs: +List<U32>) -> Bool:
  member_tx_pick(has_ef_marker(bs), bs)

# --------------------------------------------------------------------------
# Checked reads (BE widths; every failure typed McDataError). Straight-line
# steps glue through _res/_go worker defs (a match may only scrutinize a
# parameter, a field binding or a match-bound variable).
# --------------------------------------------------------------------------

def read_header_exact_go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Result<&2, &2, McDataError, Cursor.CursorExact>:
  match r:
    case Done{rec}:
      Done{rec}
    case Fail{Cursor.UnexpectedEof{}}:
      Fail{TruncatedHeader{}}
    case Fail{Cursor.BadByte{}}:
      Fail{TruncatedHeader{}}
    case Fail{Cursor.ResourceLimit{}}:
      Fail{ResourceLimitExceeded{}}

def read_header_exact(+n: U32, c: Cursor.Cursor) -> Result<&2, &2, McDataError, Cursor.CursorExact>:
  read_header_exact_go(Cursor.read_exact(65536, n, c))

def read_payload_exact_go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Result<&2, &2, McDataError, Cursor.CursorExact>:
  match r:
    case Done{rec}:
      Done{rec}
    case Fail{Cursor.UnexpectedEof{}}:
      Fail{TruncatedPayload{}}
    case Fail{Cursor.BadByte{}}:
      Fail{TruncatedPayload{}}
    case Fail{Cursor.ResourceLimit{}}:
      Fail{ResourceLimitExceeded{}}

type McU32 is Data:
  McU32{value: U32, rest: Cursor.Cursor}

type McU64 is Data:
  McU64{value: U64.U64, rest: Cursor.Cursor}

type McBytes32 is Data:
  McBytes32{bytes: +List<U32>, rest: Cursor.Cursor}

type McByte is Data:
  McByte{value: U32, rest: Cursor.Cursor}

def read_payload_exact(+n: U32, c: Cursor.Cursor) -> Result<&2, &2, McDataError, Cursor.CursorExact>:
  read_payload_exact_go(Cursor.read_exact(16777216, n, c))

def read_byte_res_go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorU32>) -> Result<&2, &2, McDataError, McByte>:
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

def read_byte_res(c: Cursor.Cursor) -> Result<&2, &2, McDataError, McByte>:
  read_byte_res_go(Cursor.read_byte(c))

def read_rec_byte_go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorU32>) -> Result<&2, &2, McDataError, McByte>:
  match r:
    case Done{r2}:
      match r2:
        case Cursor.CursorU32{+value, rest}:
          Done{McByte{value, rest}}
    case Fail{Cursor.UnexpectedEof{}}:
      Fail{TruncatedPayload{}}
    case Fail{Cursor.BadByte{}}:
      Fail{TruncatedPayload{}}
    case Fail{Cursor.ResourceLimit{}}:
      Fail{ResourceLimitExceeded{}}

def read_rec_byte(c: Cursor.Cursor) -> Result<&2, &2, McDataError, McByte>:
  read_rec_byte_go(Cursor.read_byte(c))

def read_u16_be_go(rec: Cursor.CursorExact) -> Result<&2, &2, McDataError, McU32>:
  match rec:
    case Cursor.CursorExact{+bytes, rest}:
      match bytes:
        case [b0, b1]:
          Done{McU32{(b0 * 256 + b1 : U32), rest}}
        case _:
          Fail{TruncatedHeader{}}

def read_u16_be_res(r: Result<&2, &2, McDataError, Cursor.CursorExact>) -> Result<&2, &2, McDataError, McU32>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      read_u16_be_go(rec)

def read_u16_be(c: Cursor.Cursor) -> Result<&2, &2, McDataError, McU32>:
  read_u16_be_res(read_header_exact(2, c))

def read_u32_be_go(rec: Cursor.CursorExact) -> Result<&2, &2, McDataError, McU32>:
  match rec:
    case Cursor.CursorExact{+bytes, rest}:
      match bytes:
        case [b0, b1, b2, b3]:
          Done{McU32{(b0 * 16777216 + b1 * 65536 + b2 * 256 + b3 : U32), rest}}
        case _:
          Fail{TruncatedHeader{}}

def read_u32_be_res(r: Result<&2, &2, McDataError, Cursor.CursorExact>) -> Result<&2, &2, McDataError, McU32>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      read_u32_be_go(rec)

def read_u32_be(c: Cursor.Cursor) -> Result<&2, &2, McDataError, McU32>:
  read_u32_be_res(read_header_exact(4, c))

def read_rec_u32_be_go(rec: Cursor.CursorExact) -> Result<&2, &2, McDataError, McU32>:
  match rec:
    case Cursor.CursorExact{+bytes, rest}:
      match bytes:
        case [b0, b1, b2, b3]:
          Done{McU32{(b0 * 16777216 + b1 * 65536 + b2 * 256 + b3 : U32), rest}}
        case _:
          Fail{TruncatedPayload{}}

def read_rec_u32_be_res(r: Result<&2, &2, McDataError, Cursor.CursorExact>) -> Result<&2, &2, McDataError, McU32>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      read_rec_u32_be_go(rec)

def read_rec_u32_be(c: Cursor.Cursor) -> Result<&2, &2, McDataError, McU32>:
  read_rec_u32_be_res(read_payload_exact(4, c))

def read_u64_be_inner(m: Maybe<U64.U64>, rest: Cursor.Cursor) -> Result<&2, &2, McDataError, McU64>:
  match m:
    case Some{v}:
      Done{McU64{v, rest}}
    case None{}:
      Fail{TruncatedHeader{}}

def read_u64_be_go(rec: Cursor.CursorExact) -> Result<&2, &2, McDataError, McU64>:
  match rec:
    case Cursor.CursorExact{+bytes, rest}:
      read_u64_be_inner(U64.from_be_bytes(bytes), rest)

def read_u64_be_res(r: Result<&2, &2, McDataError, Cursor.CursorExact>) -> Result<&2, &2, McDataError, McU64>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      read_u64_be_go(rec)

def read_u64_be(c: Cursor.Cursor) -> Result<&2, &2, McDataError, McU64>:
  read_u64_be_res(read_header_exact(8, c))

def read_32_go(rec: Cursor.CursorExact) -> Result<&2, &2, McDataError, McBytes32>:
  match rec:
    case Cursor.CursorExact{+bytes, rest}:
      Done{McBytes32{bytes, rest}}

def read_32_res(r: Result<&2, &2, McDataError, Cursor.CursorExact>) -> Result<&2, &2, McDataError, McBytes32>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      read_32_go(rec)

def read_32(c: Cursor.Cursor) -> Result<&2, &2, McDataError, McBytes32>:
  read_32_res(read_header_exact(32, c))

def read_payload_go(rec: Cursor.CursorExact) -> Result<&2, &2, McDataError, McBytes32>:
  match rec:
    case Cursor.CursorExact{+bytes, rest}:
      Done{McBytes32{bytes, rest}}

def read_payload_res(r: Result<&2, &2, McDataError, Cursor.CursorExact>) -> Result<&2, &2, McDataError, McBytes32>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      read_payload_go(rec)

def read_payload(+n: U32, c: Cursor.Cursor) -> Result<&2, &2, McDataError, McBytes32>:
  read_payload_res(read_payload_exact(n, c))

# --------------------------------------------------------------------------
# Preamble: network magic (rejected on mismatch) + informational protocol version
# --------------------------------------------------------------------------

type McPreamble is Data:
  McPreamble{proto_ver: U32, rest: Cursor.Cursor}

def preamble_magic(mag_ok: Bool, +proto_ver: U32, rest: Cursor.Cursor) -> Result<&2, &2, McDataError, McPreamble>:
  match mag_ok:
    case True{}:
      Done{McPreamble{proto_ver, rest}}
    case False{}:
      Fail{BadMagic{}}

def preamble_go(rec: Cursor.CursorExact) -> Result<&2, &2, McDataError, McPreamble>:
  match rec:
    case Cursor.CursorExact{+bytes, rest}:
      match bytes:
        case [b0, b1, b2, b3, b4, b5]:
          +mag = andb(andb(U32.is_eq(b0, 227), U32.is_eq(b1, 225)), andb(U32.is_eq(b2, 243), U32.is_eq(b3, 232)))
          preamble_magic(mag, (b4 * 256 + b5 : U32), rest)
        case _:
          Fail{TruncatedHeader{}}

def preamble_res(r: Result<&2, &2, McDataError, Cursor.CursorExact>) -> Result<&2, &2, McDataError, McPreamble>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      preamble_go(rec)

def preamble(c: Cursor.Cursor) -> Result<&2, &2, McDataError, McPreamble>:
  preamble_res(read_header_exact(6, c))

# --------------------------------------------------------------------------
# Shared header tail (common to the 92-byte layouts):
#   a32 (32B) | HashKey (8B BE) | SeqNum (8B BE) | rest
# --------------------------------------------------------------------------

type CommonFirst is Data:
  CommonFirst{a32: +List<U32>, hashkey: U64.U64, seqnum: U64.U64, rest: Cursor.Cursor}

def common_first3_sn(r: Result<&2, &2, McDataError, McU64>, +a32: +List<U32>, hashkey: U64.U64) -> Result<&2, &2, McDataError, CommonFirst>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{r64b}:
      match r64b:
        case McU64{+seqnum, rest3}:
          Done{CommonFirst{a32, hashkey, seqnum, rest3}}

type CommonRest is Data:
  CommonRest{a32: +List<U32>, hashkey: U64.U64, seqnum: U64.U64, b32: +List<U32>, rest: Cursor.Cursor}

def common_first3_hk(r: Result<&2, &2, McDataError, McU64>, +a32: +List<U32>) -> Result<&2, &2, McDataError, CommonFirst>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{r64a}:
      match r64a:
        case McU64{+hashkey, rest2}:
          common_first3_sn(read_u64_be(rest2), a32, hashkey)

def common_first3_a32(r: Result<&2, &2, McDataError, McBytes32>) -> Result<&2, &2, McDataError, CommonFirst>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{r32}:
      match r32:
        case McBytes32{a32, rest1}:
          common_first3_hk(read_u64_be(rest1), a32)

def common_first3(c: Cursor.Cursor) -> Result<&2, &2, McDataError, CommonFirst>:
  common_first3_a32(read_32(c))

def common_after_b32(r: Result<&2, &2, McDataError, McBytes32>, +a32: +List<U32>, hashkey: U64.U64, seqnum: U64.U64) -> Result<&2, &2, McDataError, CommonRest>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{r32b}:
      match r32b:
        case McBytes32{b32, rest4}:
          Done{CommonRest{a32, hashkey, seqnum, b32, rest4}}

def common_after_first3(r: Result<&2, &2, McDataError, CommonFirst>) -> Result<&2, &2, McDataError, CommonRest>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{cf}:
      match cf:
        case CommonFirst{a32, hashkey, seqnum, rest1}:
          common_after_b32(read_32(rest1), a32, hashkey, seqnum)

# ==============================================================================
# BRC-124 / BRC-128 — 92-byte header, FrameVer 0x02 (magic + reserved 0x00)
# ==============================================================================

type DataFrame is Data:
  DataFrame{txid: +List<U32>, hashkey: U64.U64, seqnum: U64.U64, subtree: +List<U32>, payload: +List<U32>}

def common_rest(c: Cursor.Cursor) -> Result<&2, &2, McDataError, CommonRest>:
  common_after_first3(common_first3(c))

def data_after_payload(r: Result<&2, &2, McDataError, McBytes32>, +a32: +List<U32>, hashkey: U64.U64, seqnum: U64.U64, +b32: +List<U32>) -> Result<&2, &2, McDataError, DataFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rpay}:
      match rpay:
        case McBytes32{payload, _}:
          Done{DataFrame{a32, hashkey, seqnum, b32, payload}}

def data_after_len(r: Result<&2, &2, McDataError, McU32>, +a32: +List<U32>, hashkey: U64.U64, seqnum: U64.U64, +b32: +List<U32>) -> Result<&2, &2, McDataError, DataFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{r32}:
      match r32:
        case McU32{+value, rest2}:
          data_after_payload(read_payload(value, rest2), a32, hashkey, seqnum, b32)

def data_after_common(r: Result<&2, &2, McDataError, CommonRest>) -> Result<&2, &2, McDataError, DataFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{cr}:
      match cr:
        case CommonRest{a32, hashkey, seqnum, b32, rest1}:
          data_after_len(read_u32_be(rest1), a32, hashkey, seqnum, b32)

def data_frame_common(c: Cursor.Cursor) -> Result<&2, &2, McDataError, DataFrame>:
  data_after_common(common_rest(c))

def data_frame_reserved_go(is_zero: Bool, rest: Cursor.Cursor) -> Result<&2, &2, McDataError, DataFrame>:
  match is_zero:
    case True{}:
      data_frame_common(rest)
    case False{}:
      Fail{BadReserved{}}

def data_frame_reserved_after(r: Result<&2, &2, McDataError, McByte>) -> Result<&2, &2, McDataError, DataFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{r2}:
      match r2:
        case McByte{+value, rest}:
          +is_zero = U32.is_eq(value, 0)
          data_frame_reserved_go(is_zero, rest)

def data_frame_reserved(c: Cursor.Cursor) -> Result<&2, &2, McDataError, DataFrame>:
  data_frame_reserved_after(read_byte_res(c))

def data_frame_ver_go(is_data: Bool, rest: Cursor.Cursor) -> Result<&2, &2, McDataError, DataFrame>:
  match is_data:
    case True{}:
      data_frame_reserved(rest)
    case False{}:
      Fail{BadFrameVersion{}}

def data_frame_ver_after(r: Result<&2, &2, McDataError, McByte>) -> Result<&2, &2, McDataError, DataFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{r2}:
      match r2:
        case McByte{+value, rest}:
          +is_data = U32.is_eq(value, 2)
          data_frame_ver_go(is_data, rest)

def data_frame_ver(c: Cursor.Cursor) -> Result<&2, &2, McDataError, DataFrame>:
  data_frame_ver_after(read_byte_res(c))

def parse_data_frame_pre(r: Result<&2, &2, McDataError, McPreamble>) -> Result<&2, &2, McDataError, DataFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{p}:
      match p:
        case McPreamble{_, rest}:
          data_frame_ver(rest)

# ==============================================================================
# BRC-142 — FrameVer 0x08 bundle, 66-byte header
#   Magic(4) | Proto(2) | FrameVer 0x08 | Flags | SubtreeID(32) | HashKey(8) |
#   SeqNum(8) | GroupIdx (uint16 BE) | ShardBits (1) | Reserved (1, 0x00) |
#   TxCount (uint16 BE) | PayloadLen (uint32 BE) | member section
# ==============================================================================

type BundleFrame is Data:
  BundleFrame{group_idx: U32, shard_bits: U32, +txids_present: Bool, tx_count: U32, member_count: U32, payload_len: U32}

type McMembers is Data:
  McMembers{count: U32}

# The member walk is a single self-recursive def; every phase boundary packs
# its pending state into MemberPend (the Result payloads round-trip through the
# recursive call), so every match scrutinizes a parameter or a match-bound
# variable. The `fuel: Nat` first parameter drives the termination metric; the
# initial budget is ten phase steps per member byte plus a fixed margin.
type MemberPend is Data:
  PendHead{c: Cursor.Cursor}
  PendTx{c: Cursor.Cursor, +tx_len: U32}
  PendSkipRead{r: Result<&2, &2, McDataError, Cursor.CursorExact>, +tx_len: U32}
  PendSpan{c: Cursor.Cursor, +tx_len: U32}
  PendSpanRead{r: Result<&2, &2, McDataError, Cursor.CursorExact>}
  PendVerdict{c: Cursor.Cursor, +tx_ok: Bool}

def bundle_members_go(fuel: Nat, pending: MemberPend, +txids_present: Bool, +count: U32) -> Result<&2, &2, McDataError, McMembers>:
  match fuel:
    case 0n:
      Fail{ResourceLimitExceeded{}}
    case 1n+q:
      match pending:
        case PendHead{c}:
          match c:
            case Cursor.Cursor{+bytes}:
              match bytes:
                case Nil{}:
                  Done{McMembers{count}}
                case +b0 <> +r1:
                  match r1:
                    case Nil{}:
                      Fail{MemberPastEnd{}}
                    case +b1 <> +r2:
                      bundle_members_go(q, PendTx{Cursor.Cursor{r2}, (b0 * 256 + b1 : U32)}, txids_present, count)
        case PendTx{c2, +tx_len}:
          match txids_present:
            case True{}:
              bundle_members_go(q, PendSkipRead{read_payload_exact(32, c2), tx_len}, txids_present, count)
            case False{}:
              bundle_members_go(q, PendSpan{c2, tx_len}, txids_present, count)
        case PendSkipRead{+r, +tx_len}:
          match r:
            case Fail{e}:
              Fail{MemberPastEnd{}}
            case Done{rec}:
              match rec:
                case Cursor.CursorExact{_, c3}:
                  bundle_members_go(q, PendSpan{c3, tx_len}, txids_present, count)
        case PendSpan{c3, +tx_len}:
          bundle_members_go(q, PendSpanRead{read_payload_exact(tx_len, c3)}, txids_present, count)
        case PendSpanRead{+r}:
          match r:
            case Fail{e}:
              Fail{MemberPastEnd{}}
            case Done{rec}:
              match rec:
                case Cursor.CursorExact{+body, c4}:
                  +tx_ok = member_tx_ok(body)
                  bundle_members_go(q, PendVerdict{c4, tx_ok}, txids_present, count)
        case PendVerdict{c4, +tx_ok}:
          match tx_ok:
            case True{}:
              bundle_members_go(q, PendHead{c4}, txids_present, (count + 1 : U32))
            case False{}:
              Fail{MemberTxUnparseable{}}

def parse_data_frame_go(r: Result<&2, &2, McDataError, Cursor.Cursor>) -> Result<&2, &2, McDataError, DataFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{c0}:
      parse_data_frame_pre(preamble(c0))

def parse_data_frame(+bs: +List<U32>) -> Result<&2, &2, McDataError, DataFrame>:
  parse_data_frame_go(cursor_of(bs))

def bundle_finish_go(eq: Bool, +group_idx: U32, +shard_bits: U32, +txids_present: Bool, +tx_count: U32, +member_count: U32, +payload_len: U32) -> Result<&2, &2, McDataError, BundleFrame>:
  match eq:
    case True{}:
      Done{BundleFrame{group_idx, shard_bits, txids_present, tx_count, member_count, payload_len}}
    case False{}:
      Fail{MemberCountMismatch{}}

def bundle_finish(+group_idx: U32, +shard_bits: U32, +txids_present: Bool, +tx_count: U32, +member_count: U32, +payload_len: U32) -> Result<&2, &2, McDataError, BundleFrame>:
  +eq = U32.is_eq(member_count, tx_count)
  bundle_finish_go(eq, group_idx, shard_bits, txids_present, tx_count, member_count, payload_len)

def bundle_members_done(r: Result<&2, &2, McDataError, McMembers>, +txids_present: Bool, +group_idx: U32, +shard_bits: U32, +tx_count: U32, +payload_len: U32) -> Result<&2, &2, McDataError, BundleFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{mm}:
      match mm:
        case McMembers{count}:
          bundle_finish(group_idx, shard_bits, txids_present, tx_count, count, payload_len)

def bundle_members_entry(+txids_present: Bool, +group_idx: U32, +shard_bits: U32, +tx_count: U32, +payload_len: U32, +members_bytes: +List<U32>) -> Result<&2, &2, McDataError, BundleFrame>:
  +len = List.length(&2, U32, members_bytes)
  +fuel = Nat.add(Nat.mul(len, 10n), 16n)
  bundle_members_done(bundle_members_go(fuel, PendHead{Cursor.Cursor{members_bytes}}, txids_present, 0), txids_present, group_idx, shard_bits, tx_count, payload_len)

def bundle_members_start(+txids_present: Bool, +group_idx: U32, +shard_bits: U32, +tx_count: U32, +payload_len: U32, members_bytes: +List<U32>) -> Result<&2, &2, McDataError, BundleFrame>:
  bundle_members_entry(txids_present, group_idx, shard_bits, tx_count, payload_len, members_bytes)

def bundle_members_payload(r: Result<&2, &2, McDataError, McBytes32>, +txids_present: Bool, +group_idx: U32, +shard_bits: U32, +tx_count: U32, +payload_len: U32) -> Result<&2, &2, McDataError, BundleFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rpay}:
      match rpay:
        case McBytes32{bytes, _}:
          bundle_members_start(txids_present, group_idx, shard_bits, tx_count, payload_len, bytes)

def bundle_members(+txids_present: Bool, +group_idx: U32, +shard_bits: U32, +tx_count: U32, +payload_len: U32, c: Cursor.Cursor) -> Result<&2, &2, McDataError, BundleFrame>:
  bundle_members_payload(read_payload(payload_len, c), txids_present, group_idx, shard_bits, tx_count, payload_len)

def bundle_payloadlen_next(r: Result<&2, &2, McDataError, McU32>, +txids_present: Bool, +group_idx: U32, +shard_bits: U32, +tx_count: U32) -> Result<&2, &2, McDataError, BundleFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{r32}:
      match r32:
        case McU32{+value, rest1}:
          bundle_members(txids_present, group_idx, shard_bits, tx_count, value, rest1)

def bundle_payloadlen(+txids_present: Bool, +group_idx: U32, +shard_bits: U32, +tx_count: U32, c: Cursor.Cursor) -> Result<&2, &2, McDataError, BundleFrame>:
  bundle_payloadlen_next(read_u32_be(c), txids_present, group_idx, shard_bits, tx_count)

def bundle_counts_next(r: Result<&2, &2, McDataError, McU32>, +txids_present: Bool, +group_idx: U32, +shard_bits: U32) -> Result<&2, &2, McDataError, BundleFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{r16}:
      match r16:
        case McU32{+value, rest1}:
          bundle_payloadlen(txids_present, group_idx, shard_bits, value, rest1)

def bundle_counts(+txids_present: Bool, +group_idx: U32, +shard_bits: U32, c: Cursor.Cursor) -> Result<&2, &2, McDataError, BundleFrame>:
  bundle_counts_next(read_u16_be(c), txids_present, group_idx, shard_bits)

def bundle_reserved_out(+txids_present: Bool, +group_idx: U32, +shard_bits: U32, is_zero: Bool, rest: Cursor.Cursor) -> Result<&2, &2, McDataError, BundleFrame>:
  match is_zero:
    case True{}:
      bundle_counts(txids_present, group_idx, shard_bits, rest)
    case False{}:
      Fail{BadReserved{}}

def bundle_reserved_after(r: Result<&2, &2, McDataError, McByte>, +txids_present: Bool, +group_idx: U32, +shard_bits: U32) -> Result<&2, &2, McDataError, BundleFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{r2}:
      match r2:
        case McByte{+value, rest}:
          +is_zero = U32.is_eq(value, 0)
          bundle_reserved_out(txids_present, group_idx, shard_bits, is_zero, rest)

def bundle_reserved(+txids_present: Bool, +group_idx: U32, +shard_bits: U32, c: Cursor.Cursor) -> Result<&2, &2, McDataError, BundleFrame>:
  bundle_reserved_after(read_byte_res(c), txids_present, group_idx, shard_bits)

def bundle_group_go(group_ok: Bool, +txids_present: Bool, +group_idx: U32, +shard_bits: U32, c: Cursor.Cursor) -> Result<&2, &2, McDataError, BundleFrame>:
  match group_ok:
    case True{}:
      bundle_reserved(txids_present, group_idx, shard_bits, c)
    case False{}:
      Fail{BadGroupIdx{}}

def bundle_shard_reserved(+txids_present: Bool, +group_idx: U32, +shard_bits: U32, +bits_ok: Bool, +group_ok: Bool, c: Cursor.Cursor) -> Result<&2, &2, McDataError, BundleFrame>:
  match bits_ok:
    case True{}:
      bundle_group_go(group_ok, txids_present, group_idx, shard_bits, c)
    case False{}:
      Fail{BadShardBits{}}

def bundle_shard_check(+txids_present: Bool, +group_idx: U32, +shard_bits: U32, c: Cursor.Cursor) -> Result<&2, &2, McDataError, BundleFrame>:
  +is_zero_bits = U32.is_eq(shard_bits, 0)
  +bits_ok = U32.is_lt(shard_bits, 13)
  +shift = U32.to_nat(shard_bits)
  +top = U32.shrn(group_idx, shift)
  +in_range = U32.is_eq(top, 0)
  +group_ok = or_bool(is_zero_bits, in_range)
  bundle_shard_reserved(txids_present, group_idx, shard_bits, bits_ok, group_ok, c)

def bundle_shardbits_after(r: Result<&2, &2, McDataError, McByte>, +txids_present: Bool, +group_idx: U32) -> Result<&2, &2, McDataError, BundleFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{r2}:
      match r2:
        case McByte{+value, rest1}:
          bundle_shard_check(txids_present, group_idx, value, rest1)

def bundle_shardbits(+txids_present: Bool, +group_idx: U32, c: Cursor.Cursor) -> Result<&2, &2, McDataError, BundleFrame>:
  bundle_shardbits_after(read_byte_res(c), txids_present, group_idx)

def bundle_tail_next(r: Result<&2, &2, McDataError, McU32>, +txids_present: Bool) -> Result<&2, &2, McDataError, BundleFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{r16}:
      match r16:
        case McU32{+value, rest1}:
          bundle_shardbits(txids_present, value, rest1)

def bundle_tail(+txids_present: Bool, c: Cursor.Cursor) -> Result<&2, &2, McDataError, BundleFrame>:
  bundle_tail_next(read_u16_be(c), txids_present)

def bundle_common_first(r: Result<&2, &2, McDataError, CommonFirst>, +txids_present: Bool) -> Result<&2, &2, McDataError, BundleFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{cf}:
      match cf:
        case CommonFirst{_, _, _, rest1}:
          bundle_tail(txids_present, rest1)

def bundle_common(+txids_present: Bool, c: Cursor.Cursor) -> Result<&2, &2, McDataError, BundleFrame>:
  bundle_common_first(common_first3(c), txids_present)

def bundle_flag_go(flags_ok: Bool, +txids_present: Bool, rest: Cursor.Cursor) -> Result<&2, &2, McDataError, BundleFrame>:
  match flags_ok:
    case True{}:
      bundle_common(txids_present, rest)
    case False{}:
      Fail{BadFlags{}}

def bundle_flags_after(r: Result<&2, &2, McDataError, McByte>) -> Result<&2, &2, McDataError, BundleFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{r2}:
      match r2:
        case McByte{+value, rest}:
          +flags_ok = U32.is_lt(value, 2)
          +txids = U32.is_eq(value, 1)
          bundle_flag_go(flags_ok, txids, rest)

def bundle_flags(c: Cursor.Cursor) -> Result<&2, &2, McDataError, BundleFrame>:
  bundle_flags_after(read_byte_res(c))

def bundle_ver_go(is_bundle: Bool, rest: Cursor.Cursor) -> Result<&2, &2, McDataError, BundleFrame>:
  match is_bundle:
    case True{}:
      bundle_flags(rest)
    case False{}:
      Fail{BadFrameVersion{}}

def bundle_ver_after(r: Result<&2, &2, McDataError, McByte>) -> Result<&2, &2, McDataError, BundleFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{r2}:
      match r2:
        case McByte{+value, rest}:
          +is_bundle = U32.is_eq(value, 8)
          bundle_ver_go(is_bundle, rest)

def bundle_ver(c: Cursor.Cursor) -> Result<&2, &2, McDataError, BundleFrame>:
  bundle_ver_after(read_byte_res(c))

def parse_bundle_frame_pre(r: Result<&2, &2, McDataError, McPreamble>) -> Result<&2, &2, McDataError, BundleFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{p}:
      match p:
        case McPreamble{_, rest}:
          bundle_ver(rest)

# ==============================================================================
# BRC-149 — FrameVer 0x09 BEEF object frame, 92-byte header (BRC-124 layout)
#   Magic(4) | Proto(2) | FrameVer 0x09 | DeliverCount (1) | ContentID (32) |
#   HashKey(8) | SeqNum(8) | TopicID (32) | PayloadLen (4) | Payload
# ==============================================================================

type BeefObjectFrame is Data:
  BeefObjectFrame{deliver_count: U32, content_id: +List<U32>, hashkey: U64.U64, seqnum: U64.U64, topic_id: +List<U32>, payload: +List<U32>}

type McRecordInfo is Data:
  McRecordInfo{topic_count: U32, first_topic: +List<U32>, version: +List<U32>}

type McBareInfo is Data:
  McBareInfo{version: +List<U32>}

def parse_bundle_frame_go(r: Result<&2, &2, McDataError, Cursor.Cursor>) -> Result<&2, &2, McDataError, BundleFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{c0}:
      parse_bundle_frame_pre(preamble(c0))

def parse_bundle_frame(+bs: +List<U32>) -> Result<&2, &2, McDataError, BundleFrame>:
  parse_bundle_frame_go(cursor_of(bs))

def beef_after_payload(r: Result<&2, &2, McDataError, McBytes32>, +deliver_count: U32, +a32: +List<U32>, hashkey: U64.U64, seqnum: U64.U64, +b32: +List<U32>) -> Result<&2, &2, McDataError, BeefObjectFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rpay}:
      match rpay:
        case McBytes32{payload, _}:
          Done{BeefObjectFrame{deliver_count, a32, hashkey, seqnum, b32, payload}}

def beef_after_len(r: Result<&2, &2, McDataError, McU32>, +deliver_count: U32, +a32: +List<U32>, hashkey: U64.U64, seqnum: U64.U64, +b32: +List<U32>) -> Result<&2, &2, McDataError, BeefObjectFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{r32}:
      match r32:
        case McU32{+value, rest2}:
          beef_after_payload(read_payload(value, rest2), deliver_count, a32, hashkey, seqnum, b32)

def beef_after_common(r: Result<&2, &2, McDataError, CommonRest>, +deliver_count: U32) -> Result<&2, &2, McDataError, BeefObjectFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{cr}:
      match cr:
        case CommonRest{a32, hashkey, seqnum, b32, rest1}:
          beef_after_len(read_u32_be(rest1), deliver_count, a32, hashkey, seqnum, b32)

def beef_common(deliver_count: U32, c: Cursor.Cursor) -> Result<&2, &2, McDataError, BeefObjectFrame>:
  beef_after_common(common_rest(c), deliver_count)

def beef_deliver_after(r: Result<&2, &2, McDataError, McByte>) -> Result<&2, &2, McDataError, BeefObjectFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{r2}:
      match r2:
        case McByte{+value, rest}:
          beef_common(value, rest)

def beef_deliver(c: Cursor.Cursor) -> Result<&2, &2, McDataError, BeefObjectFrame>:
  beef_deliver_after(read_byte_res(c))

def beef_ver_go(is_beef: Bool, rest: Cursor.Cursor) -> Result<&2, &2, McDataError, BeefObjectFrame>:
  match is_beef:
    case True{}:
      beef_deliver(rest)
    case False{}:
      Fail{BadFrameVersion{}}

def beef_ver_after(r: Result<&2, &2, McDataError, McByte>) -> Result<&2, &2, McDataError, BeefObjectFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{r2}:
      match r2:
        case McByte{+value, rest}:
          +is_beef = U32.is_eq(value, 9)
          beef_ver_go(is_beef, rest)

def beef_ver(c: Cursor.Cursor) -> Result<&2, &2, McDataError, BeefObjectFrame>:
  beef_ver_after(read_byte_res(c))

def parse_beef_frame_pre(r: Result<&2, &2, McDataError, McPreamble>) -> Result<&2, &2, McDataError, BeefObjectFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{p}:
      match p:
        case McPreamble{_, rest}:
          beef_ver(rest)

# --------------------------------------------------------------------------
# Submission record (ingress): Tag 0xBEEF | RecordVer 0x01 | TopicCount 1..15 |
#   Topics: TopicCount x { NameLen 1..64 | UTF-8 name } |
#   ObjectLen uint32 BE >= 1 | Object (version-word lead)
# The topic loop is one self-recursive def; every phase round-trips through the
# `pending` parameter so all matches are on parameters or binding variables.
# --------------------------------------------------------------------------

type RecordPend is Data:
  PendTopicStart{c: Cursor.Cursor, remaining: Nat}
  PendNameLen{r: Result<&2, &2, McDataError, McByte>, remaining: Nat}
  PendNameLenOk{c: Cursor.Cursor, +name_len: U32, ok: Bool, remaining: Nat}
  PendName{c: Cursor.Cursor, +name_len: U32, remaining: Nat}
  PendNameRead{r: Result<&2, &2, McDataError, Cursor.CursorExact>, remaining: Nat}

def parse_beef_frame_go(r: Result<&2, &2, McDataError, Cursor.Cursor>) -> Result<&2, &2, McDataError, BeefObjectFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{c0}:
      parse_beef_frame_pre(preamble(c0))

def parse_beef_frame(+bs: +List<U32>) -> Result<&2, &2, McDataError, BeefObjectFrame>:
  parse_beef_frame_go(cursor_of(bs))

def is_submission_record(+bs: +List<U32>) -> Bool:
  take_eq(bs, 2n, [190, 239])

def record_info_of_first(first: Maybe<+List<U32>>, +decl: U32, +version: +List<U32>) -> Result<&2, &2, McDataError, McRecordInfo>:
  match first:
    case Some{+t}:
      Done{McRecordInfo{decl, t, version}}
    case None{}:
      Fail{BadTopicCount{}}

def record_version_of(+w: +List<U32>, +decl: U32, first: Maybe<+List<U32>>) -> Result<&2, &2, McDataError, McRecordInfo>:
  match w:
    case [v0, v1, v2, v3]:
      record_info_of_first(first, decl, [v0, v1, v2, v3])
    case _:
      Fail{BadVersionWord{}}

def record_version_words(m: Maybe<+List<U32>>, +decl: U32, first: Maybe<+List<U32>>) -> Result<&2, &2, McDataError, McRecordInfo>:
  match m:
    case Some{+w}:
      record_version_of(w, decl, first)
    case None{}:
      Fail{BadVersionWord{}}

def record_version_pick(+object: +List<U32>, +decl: U32, first: Maybe<+List<U32>>) -> Result<&2, &2, McDataError, McRecordInfo>:
  record_version_words(take_nat(4n, object), decl, first)

def record_object_end_go(end: Bool, +decl: U32, first: Maybe<+List<U32>>, +object: +List<U32>) -> Result<&2, &2, McDataError, McRecordInfo>:
  match end:
    case True{}:
      record_version_pick(object, decl, first)
    case False{}:
      Fail{TruncatedPayload{}}

def record_object_end(+object: +List<U32>, +decl: U32, first: Maybe<+List<U32>>, rest: Cursor.Cursor) -> Result<&2, &2, McDataError, McRecordInfo>:
  +left = Cursor.remaining(rest)
  record_object_end_go(is_zero_nat(left), decl, first, object)

def record_object_read_go(r: Result<&2, &2, McDataError, Cursor.CursorExact>, +decl: U32, first: Maybe<+List<U32>>) -> Result<&2, &2, McDataError, McRecordInfo>:
  match r:
    case Fail{e}:
      Fail{TruncatedPayload{}}
    case Done{rec}:
      match rec:
        case Cursor.CursorExact{+object, rest}:
          record_object_end(object, decl, first, rest)

def record_object_read(+object_len: U32, +decl: U32, first: Maybe<+List<U32>>, c: Cursor.Cursor) -> Result<&2, &2, McDataError, McRecordInfo>:
  record_object_read_go(read_payload_exact(object_len, c), decl, first)

def record_object_len_go(ok: Bool, +object_len: U32, +decl: U32, first: Maybe<+List<U32>>, c: Cursor.Cursor) -> Result<&2, &2, McDataError, McRecordInfo>:
  match ok:
    case True{}:
      record_object_read(object_len, decl, first, c)
    case False{}:
      Fail{BadObjectLen{}}

def record_object_next(r: Result<&2, &2, McDataError, McU32>, +decl: U32, first: Maybe<+List<U32>>) -> Result<&2, &2, McDataError, McRecordInfo>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{r32}:
      match r32:
        case McU32{+value, rest}:
          +ok = U32.is_lt(0, value)
          record_object_len_go(ok, value, decl, first, rest)

def record_object(c: Cursor.Cursor, +decl: U32, first: Maybe<+List<U32>>) -> Result<&2, &2, McDataError, McRecordInfo>:
  record_object_next(read_rec_u32_be(c), decl, first)

def record_topics_go(fuel: Nat, pending: RecordPend, first: Maybe<+List<U32>>, +decl: U32) -> Result<&2, &2, McDataError, McRecordInfo>:
  match fuel:
    case 0n:
      Fail{ResourceLimitExceeded{}}
    case 1n+q:
      match pending:
        case PendTopicStart{c, remaining}:
          match remaining:
            case 0n:
              record_object(c, decl, first)
            case 1n+p:
              record_topics_go(q, PendNameLen{read_rec_byte(c), p}, first, decl)
        case PendNameLen{+r, remaining}:
          match r:
            case Fail{e}:
              Fail{e}
            case Done{rb}:
              match rb:
                case McByte{+value, rest}:
                  record_topics_go(q, PendNameLenOk{rest, value, andb(U32.is_lt(0, value), U32.is_lt(value, 65)), remaining}, first, decl)
        case PendNameLenOk{c, +name_len, ok, remaining}:
          match ok:
            case True{}:
              record_topics_go(q, PendName{c, name_len, remaining}, first, decl)
            case False{}:
              Fail{BadNameLen{}}
        case PendName{c, +name_len, remaining}:
          record_topics_go(q, PendNameRead{read_payload_exact(name_len, c), remaining}, first, decl)
        case PendNameRead{+r, remaining}:
          match r:
            case Fail{e}:
              Fail{TruncatedPayload{}}
            case Done{rec}:
              match rec:
                case Cursor.CursorExact{+name, rest}:
                  match first:
                    case None{}:
                      record_topics_go(q, PendTopicStart{rest, remaining}, Some{name}, decl)
                    case Some{+t}:
                      record_topics_go(q, PendTopicStart{rest, remaining}, Some{t}, decl)

def record_topiccount_go(ok: Bool, +topic_count: U32, rest: Cursor.Cursor) -> Result<&2, &2, McDataError, McRecordInfo>:
  match ok:
    case True{}:
      record_topics_go(Nat.add(Nat.mul(U32.to_nat(topic_count), 6n), 6n), PendTopicStart{rest, U32.to_nat(topic_count)}, None{}, topic_count)
    case False{}:
      Fail{BadTopicCount{}}

def record_topiccount_after(r: Result<&2, &2, McDataError, McByte>) -> Result<&2, &2, McDataError, McRecordInfo>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      match rb:
        case McByte{+value, rest}:
          +lo = U32.is_lt(0, value)
          +hi = U32.is_lt(value, 16)
          +ok = andb(lo, hi)
          record_topiccount_go(ok, value, rest)

def record_topiccount(c: Cursor.Cursor) -> Result<&2, &2, McDataError, McRecordInfo>:
  record_topiccount_after(read_rec_byte(c))

def record_ver_go(is_one: Bool, rest: Cursor.Cursor) -> Result<&2, &2, McDataError, McRecordInfo>:
  match is_one:
    case True{}:
      record_topiccount(rest)
    case False{}:
      Fail{BadRecordVersion{}}

def record_ver_after(r: Result<&2, &2, McDataError, McByte>) -> Result<&2, &2, McDataError, McRecordInfo>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      match rb:
        case McByte{+value, rest}:
          +is_one = U32.is_eq(value, 1)
          record_ver_go(is_one, rest)

def record_ver(c: Cursor.Cursor) -> Result<&2, &2, McDataError, McRecordInfo>:
  record_ver_after(read_rec_byte(c))

def record_tag_go(is_record: Bool, rest: Cursor.Cursor) -> Result<&2, &2, McDataError, McRecordInfo>:
  match is_record:
    case True{}:
      record_ver(rest)
    case False{}:
      Fail{BadVersionWord{}}

def record_tag_after(r: Result<&2, &2, McDataError, Cursor.CursorExact>) -> Result<&2, &2, McDataError, McRecordInfo>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      match rec:
        case Cursor.CursorExact{+bytes, rest}:
          +is_record = bytes_eq(bytes, [190, 239])
          record_tag_go(is_record, rest)

def record_tag(c: Cursor.Cursor) -> Result<&2, &2, McDataError, McRecordInfo>:
  record_tag_after(read_payload_exact(2, c))

def record_validate_cursor(r: Result<&2, &2, McDataError, Cursor.Cursor>) -> Result<&2, &2, McDataError, McRecordInfo>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{c}:
      record_tag(c)

# --------------------------------------------------------------------------
# Version-word table and predicates (BRC-149 §Object leading bytes)
# --------------------------------------------------------------------------

def record_validate(+payload: +List<U32>) -> Result<&2, &2, McDataError, McRecordInfo>:
  record_validate_cursor(cursor_of(payload))

def bare_version_pick(+w: +List<U32>) -> Result<&2, &2, McDataError, McBareInfo>:
  match w:
    case [v0, v1, v2, v3]:
      Done{McBareInfo{[v0, v1, v2, v3]}}
    case _:
      Fail{BadVersionWord{}}

def bare_words(m: Maybe<+List<U32>>) -> Result<&2, &2, McDataError, McBareInfo>:
  match m:
    case Some{+w}:
      bare_version_pick(w)
    case None{}:
      Fail{BadVersionWord{}}

def bare_version(+payload: +List<U32>) -> Result<&2, &2, McDataError, McBareInfo>:
  bare_words(take_nat(4n, payload))

def is_beef_word(+w: +List<U32>) -> Bool:
  bytes_eq(w, [1, 0, 190, 239])

def is_beef_v2_word(+w: +List<U32>) -> Bool:
  bytes_eq(w, [2, 0, 190, 239])

def is_atomic_word(+w: +List<U32>) -> Bool:
  bytes_eq(w, [1, 1, 1, 1])

def version_word_ok(+w: +List<U32>) -> Bool:
  or_bool(or_bool(is_beef_word(w), is_beef_v2_word(w)), is_atomic_word(w))

def version_word_pick3(is_atomic: Bool) -> String:
  match is_atomic:
    case True{}:
      "atomic-beef"
    case False{}:
      "rejected:version-word"

def version_word_pick2(is_beefv2: Bool, is_atomic: Bool) -> String:
  match is_beefv2:
    case True{}:
      "beef-v2"
    case False{}:
      version_word_pick3(is_atomic)

def version_word_pick(is_beef: Bool, is_beefv2: Bool, is_atomic: Bool) -> String:
  match is_beef:
    case True{}:
      "beef"
    case False{}:
      version_word_pick2(is_beefv2, is_atomic)

def version_word_tag(+w: +List<U32>) -> String:
  +is_beef = is_beef_word(w)
  +is_beefv2 = is_beef_v2_word(w)
  +is_atomic = is_atomic_word(w)
  version_word_pick(is_beef, is_beefv2, is_atomic)

def deliver_count_pick(is_zero: Bool, +d: U32) -> U32:
  match is_zero:
    case True{}:
      1
    case False{}:
      d

def deliver_count_normalized(+d: U32) -> U32:
  deliver_count_pick(U32.is_eq(d, 0), d)

def topic_id_ok(+first_topic: +List<U32>, topic_id: +List<U32>) -> Bool:
  +digest = Hash.sha256(first_topic)
  bytes_eq(digest, topic_id)

# ==============================================================================
# Decisions (fixture-facing). Every decision is a pure function of the supplied
# bytes; nothing here proves delivery, existence, inclusion or authenticity.
# ==============================================================================

def mc124_payload_decision(r: Result<&2, &2, TBytes.TxWireError, TBytes.TransactionBytes>) -> String:
  match r:
    case Done{_}:
      "accepted"
    case Fail{_}:
      "rejected:payload"

def mc124_done(r: Result<&2, &2, McDataError, DataFrame>) -> String:
  match r:
    case Fail{e}:
      mc_data_error_tag(e)
    case Done{fr}:
      match fr:
        case DataFrame{_, _, _, _, +payload}:
          mc124_payload_decision(TBytes.deserialize_checked(payload))

def mc124_frame_decision(+bs: +List<U32>) -> String:
  mc124_done(parse_data_frame(bs))

def mc128_ef_check(r: Result<&2, &2, EfWire.EfWireError, EfWire.ExtendedTransactionBytes>) -> String:
  match r:
    case Done{_}:
      "accepted"
    case Fail{_}:
      "rejected:payload"

def mc128_marker_pick(is_ef: Bool, +payload: +List<U32>) -> String:
  match is_ef:
    case True{}:
      mc128_ef_check(EfWire.deserialize_checked(payload))
    case False{}:
      "rejected:ef-marker"

def mc128_done(r: Result<&2, &2, McDataError, DataFrame>) -> String:
  match r:
    case Fail{e}:
      mc_data_error_tag(e)
    case Done{fr}:
      match fr:
        case DataFrame{_, _, _, _, +payload}:
          mc128_marker_pick(has_ef_marker(payload), payload)

def mc128_frame_decision(+bs: +List<U32>) -> String:
  mc128_done(parse_data_frame(bs))

def mc142_done(r: Result<&2, &2, McDataError, BundleFrame>) -> String:
  match r:
    case Fail{e}:
      mc_data_error_tag(e)
    case Done{_}:
      "accepted"

def mc142_frame_decision(+bs: +List<U32>) -> String:
  mc142_done(parse_bundle_frame(bs))

def mc149_bare_verdict(v_ok: Bool) -> String:
  match v_ok:
    case True{}:
      "accepted"
    case False{}:
      "rejected:version-word"

def mc149_bare_after(r: Result<&2, &2, McDataError, McBareInfo>) -> String:
  match r:
    case Fail{e}:
      mc_data_error_tag(e)
    case Done{bi}:
      match bi:
        case McBareInfo{version}:
          mc149_bare_verdict(version_word_ok(version))

def mc149_deliver_verdict(d_ok: Bool) -> String:
  match d_ok:
    case True{}:
      "accepted"
    case False{}:
      "rejected:deliver-count"

def mc149_verdict2(t_ok: Bool, d_ok: Bool) -> String:
  match t_ok:
    case True{}:
      mc149_deliver_verdict(d_ok)
    case False{}:
      "rejected:topic-id"

def mc149_verdict(v_ok: Bool, t_ok: Bool, d_ok: Bool) -> String:
  match v_ok:
    case True{}:
      mc149_verdict2(t_ok, d_ok)
    case False{}:
      "rejected:version-word"

def mc149_record_after(r: Result<&2, &2, McDataError, McRecordInfo>, +deliver_count: U32, +topic_id: +List<U32>) -> String:
  match r:
    case Fail{e}:
      mc_data_error_tag(e)
    case Done{ri}:
      match ri:
        case McRecordInfo{+topic_count, first_topic, version}:
          +v_ok = version_word_ok(version)
          +t_ok = topic_id_ok(first_topic, topic_id)
          +d_norm = deliver_count_normalized(deliver_count)
          +d_ok = u32_le(d_norm, topic_count)
          mc149_verdict(v_ok, t_ok, d_ok)

def mc149_payload_pick(is_record: Bool, +deliver_count: U32, +topic_id: +List<U32>, +payload: +List<U32>) -> String:
  match is_record:
    case True{}:
      mc149_record_after(record_validate(payload), deliver_count, topic_id)
    case False{}:
      mc149_bare_after(bare_version(payload))

def mc149_done(r: Result<&2, &2, McDataError, BeefObjectFrame>) -> String:
  match r:
    case Fail{e}:
      mc_data_error_tag(e)
    case Done{fr}:
      match fr:
        case BeefObjectFrame{+deliver_count, _, _, _, +topic_id, +payload}:
          mc149_payload_pick(is_submission_record(payload), deliver_count, topic_id, payload)

def mc149_frame_decision(+bs: +List<U32>) -> String:
  mc149_done(parse_beef_frame(bs))

def mc149_content_verdict(eq: Bool) -> String:
  match eq:
    case True{}:
      "content-id-match"
    case False{}:
      "content-id-mismatch"

def mc149_content_done(r: Result<&2, &2, McDataError, BeefObjectFrame>) -> String:
  match r:
    case Fail{e}:
      mc_data_error_tag(e)
    case Done{fr}:
      match fr:
        case BeefObjectFrame{_, +content_id, _, _, _, +payload}:
          +digest = Hash.hash256(payload)
          mc149_content_verdict(bytes_eq(digest, content_id))

def mc149_content_id_decision(+bs: +List<U32>) -> String:
  mc149_content_done(parse_beef_frame(bs))

def mc149_delivery_end(end: Bool) -> String:
  match end:
    case True{}:
      "accepted"
    case False{}:
      "rejected:payload-length"

def mc149_delivery_payload(r: Result<&2, &2, McDataError, Cursor.CursorExact>) -> String:
  match r:
    case Fail{e}:
      "rejected:payload-length"
    case Done{rec}:
      match rec:
        case Cursor.CursorExact{_, rest}:
          +left = Cursor.remaining(rest)
          mc149_delivery_end(is_zero_nat(left))

def mc149_delivery_len_go2(ok: Bool, +n: U32, c: Cursor.Cursor) -> String:
  match ok:
    case True{}:
      mc149_delivery_payload(read_payload_exact(n, c))
    case False{}:
      "rejected:payload-length"

def mc149_delivery_len(+n: U32, c: Cursor.Cursor) -> String:
  mc149_delivery_len_go2(U32.is_lt(0, n), n, c)

def mc149_delivery_len_go(r: Result<&2, &2, McDataError, McU32>) -> String:
  match r:
    case Fail{e}:
      "rejected:payload-length"
    case Done{rv}:
      match rv:
        case McU32{value, c3}:
          mc149_delivery_len(value, c3)

def mc149_delivery_topic_done(r: Result<&2, &2, McDataError, McBytes32>) -> String:
  match r:
    case Fail{e}:
      "rejected:truncated"
    case Done{r32}:
      match r32:
        case McBytes32{_, c1}:
          mc149_delivery_len_go(read_rec_u32_be(c1))

def mc149_delivery_topic(r: Result<&2, &2, McDataError, Cursor.Cursor>) -> String:
  match r:
    case Fail{e}:
      mc_data_error_tag(e)
    case Done{c0}:
      mc149_delivery_topic_done(read_32(c0))

def mc149_delivery_record_decision(+bs: +List<U32>) -> String:
  mc149_delivery_topic(cursor_of(bs))

# ==============================================================================
# Checked cryptographic & payload verification (BRC-124 / 128 / 142 / 149)
# ==============================================================================

def verify_hash_gate(eq: Bool, +id: +List<U32>) -> Result<&2, &2, McDataError, +List<U32>>:
  match eq:
    case True{}:
      Done{id}
    case False{}:
      Fail{HashMismatch{}}

def verify_mc124_tx(r: Result<&2, &2, TBytes.TxWireError, TBytes.TransactionBytes>, +txid: +List<U32>, +payload: +List<U32>) -> Result<&2, &2, McDataError, +List<U32>>:
  match r:
    case Fail{_}:
      Fail{MemberTxUnparseable{}}
    case Done{_}:
      verify_hash_gate(bytes_eq(txid, Hash.hash256(payload)), txid)

def verify_mc124_parsed(r: Result<&2, &2, McDataError, DataFrame>) -> Result<&2, &2, McDataError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{fr}:
      match fr:
        case DataFrame{+txid, _, _, _, +payload}:
          verify_mc124_tx(TBytes.deserialize_checked(payload), txid, payload)

def verify_mc124_tx_frame(+bs: +List<U32>) -> Result<&2, &2, McDataError, +List<U32>>:
  verify_mc124_parsed(parse_data_frame(bs))

def verify_mc128_ef(r: Result<&2, &2, EfWire.EfWireError, EfWire.ExtendedTransactionBytes>, +txid: +List<U32>) -> Result<&2, &2, McDataError, +List<U32>>:
  match r:
    case Fail{_}:
      Fail{MemberTxUnparseable{}}
    case Done{+ef}:
      verify_hash_gate(bytes_eq(txid, EfWire.txid(ef)), txid)

def verify_mc128_marker(is_ef: Bool, +txid: +List<U32>, +payload: +List<U32>) -> Result<&2, &2, McDataError, +List<U32>>:
  match is_ef:
    case True{}:
      verify_mc128_ef(EfWire.deserialize_checked(payload), txid)
    case False{}:
      Fail{MemberTxUnparseable{}}

def verify_mc128_parsed(r: Result<&2, &2, McDataError, DataFrame>) -> Result<&2, &2, McDataError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{fr}:
      match fr:
        case DataFrame{+txid, _, _, _, +payload}:
          verify_mc128_marker(has_ef_marker(payload), txid, payload)

def verify_mc128_ef_frame(+bs: +List<U32>) -> Result<&2, &2, McDataError, +List<U32>>:
  verify_mc128_parsed(parse_data_frame(bs))

# BRC-142 bundle verification: parses every raw/EF member and, when
# TxIDsPresent is set, verifies each carried 32-byte member TxID matches the
# member's real canonical double-SHA256 TxID.

def member_txid_raw(r: Result<&2, &2, TBytes.TxWireError, TBytes.TransactionBytes>, +body: +List<U32>) -> Result<&2, &2, McDataError, +List<U32>>:
  match r:
    case Done{_}:
      Done{Hash.hash256(body)}
    case Fail{_}:
      Fail{MemberTxUnparseable{}}

def member_txid_ef(r: Result<&2, &2, EfWire.EfWireError, EfWire.ExtendedTransactionBytes>) -> Result<&2, &2, McDataError, +List<U32>>:
  match r:
    case Done{+ef}:
      Done{EfWire.txid(ef)}
    case Fail{_}:
      Fail{MemberTxUnparseable{}}

def member_txid_pick(is_ef: Bool, +body: +List<U32>) -> Result<&2, &2, McDataError, +List<U32>>:
  match is_ef:
    case True{}:
      member_txid_ef(EfWire.deserialize_checked(body))
    case False{}:
      member_txid_raw(TBytes.deserialize_checked(body), body)

def member_txid(+body: +List<U32>) -> Result<&2, &2, McDataError, +List<U32>>:
  member_txid_pick(has_ef_marker(body), body)

def member_verify_cmp(eq: Bool) -> Result<&2, &2, McDataError, Unit>:
  match eq:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{HashMismatch{}}

def member_verify_txid_res(r: Result<&2, &2, McDataError, +List<U32>>, carried: Maybe<&2, +List<U32>>) -> Result<&2, &2, McDataError, Unit>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+computed}:
      match carried:
        case None{}:
          Done{Unit{}}
        case Some{+want}:
          member_verify_cmp(bytes_eq(want, computed))

type VerifyMemberPend is Data:
  VPendHead{c: Cursor.Cursor}
  VPendTx{c: Cursor.Cursor, +tx_len: U32}
  VPendTxidRead{r: Result<&2, &2, McDataError, Cursor.CursorExact>, +tx_len: U32}
  VPendSpan{c: Cursor.Cursor, +tx_len: U32, carried: Maybe<&2, +List<U32>>}
  VPendSpanRead{r: Result<&2, &2, McDataError, Cursor.CursorExact>, carried: Maybe<&2, +List<U32>>}
  VPendVerdict{c: Cursor.Cursor, res: Result<&2, &2, McDataError, Unit>}

def verify_bundle_members_go(fuel: Nat, pending: VerifyMemberPend, +txids_present: Bool, +count: U32) -> Result<&2, &2, McDataError, U32>:
  match fuel:
    case 0n:
      Fail{ResourceLimitExceeded{}}
    case 1n+q:
      match pending:
        case VPendHead{c}:
          match c:
            case Cursor.Cursor{+bytes}:
              match bytes:
                case Nil{}:
                  Done{count}
                case +b0 <> +r1:
                  match r1:
                    case Nil{}:
                      Fail{MemberPastEnd{}}
                    case +b1 <> +r2:
                      verify_bundle_members_go(q, VPendTx{Cursor.Cursor{r2}, (b0 * 256 + b1 : U32)}, txids_present, count)
        case VPendTx{c2, +tx_len}:
          match txids_present:
            case True{}:
              verify_bundle_members_go(q, VPendTxidRead{read_payload_exact(32, c2), tx_len}, txids_present, count)
            case False{}:
              verify_bundle_members_go(q, VPendSpan{c2, tx_len, None{}}, txids_present, count)
        case VPendTxidRead{+r, +tx_len}:
          match r:
            case Fail{_}:
              Fail{MemberPastEnd{}}
            case Done{rec}:
              match rec:
                case Cursor.CursorExact{+cid, c3}:
                  verify_bundle_members_go(q, VPendSpan{c3, tx_len, Some{cid}}, txids_present, count)
        case VPendSpan{c3, +tx_len, carried}:
          verify_bundle_members_go(q, VPendSpanRead{read_payload_exact(tx_len, c3), carried}, txids_present, count)
        case VPendSpanRead{+r, carried}:
          match r:
            case Fail{_}:
              Fail{MemberPastEnd{}}
            case Done{rec}:
              match rec:
                case Cursor.CursorExact{+body, c4}:
                  verify_bundle_members_go(q, VPendVerdict{c4, member_verify_txid_res(member_txid(body), carried)}, txids_present, count)
        case VPendVerdict{c4, res}:
          match res:
            case Fail{e}:
              Fail{e}
            case Done{_}:
              verify_bundle_members_go(q, VPendHead{c4}, txids_present, (count + 1 : U32))

def verify_bundle_count_eq(eq: Bool, +count: U32) -> Result<&2, &2, McDataError, U32>:
  match eq:
    case True{}:
      Done{count}
    case False{}:
      Fail{MemberCountMismatch{}}

def verify_bundle_members_done(r: Result<&2, &2, McDataError, U32>, +tx_count: U32) -> Result<&2, &2, McDataError, U32>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+count}:
      verify_bundle_count_eq(U32.is_eq(count, tx_count), count)

def verify_bundle_members_entry(+txids_present: Bool, +tx_count: U32, +members_bytes: +List<U32>) -> Result<&2, &2, McDataError, U32>:
  +len = List.length(&2, U32, members_bytes)
  +fuel = Nat.add(Nat.mul(len, 10n), 16n)
  verify_bundle_members_done(verify_bundle_members_go(fuel, VPendHead{Cursor.Cursor{members_bytes}}, txids_present, 0), tx_count)

def verify_bundle_payload(r: Result<&2, &2, McDataError, McBytes32>, +txids_present: Bool, +tx_count: U32) -> Result<&2, &2, McDataError, U32>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McBytes32{+bytes, _}}:
      verify_bundle_members_entry(txids_present, tx_count, bytes)

def verify_bundle_paylen_go(r: Result<&2, &2, McDataError, McU32>, +txids_present: Bool, +tx_count: U32) -> Result<&2, &2, McDataError, U32>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McU32{+value, rest1}}:
      verify_bundle_payload(read_payload(value, rest1), txids_present, tx_count)

def verify_bundle_txcount_go(r: Result<&2, &2, McDataError, McU32>, +txids_present: Bool) -> Result<&2, &2, McDataError, U32>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McU32{+value, rest1}}:
      verify_bundle_paylen_go(read_u32_be(rest1), txids_present, value)

def verify_bundle_res_out(+txids_present: Bool, is_zero: Bool, rest: Cursor.Cursor) -> Result<&2, &2, McDataError, U32>:
  match is_zero:
    case True{}:
      verify_bundle_txcount_go(read_u16_be(rest), txids_present)
    case False{}:
      Fail{BadReserved{}}

def verify_bundle_res_after(r: Result<&2, &2, McDataError, McByte>, +txids_present: Bool) -> Result<&2, &2, McDataError, U32>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McByte{+value, rest}}:
      verify_bundle_res_out(txids_present, U32.is_eq(value, 0), rest)

def verify_bundle_group_go(group_ok: Bool, +txids_present: Bool, c: Cursor.Cursor) -> Result<&2, &2, McDataError, U32>:
  match group_ok:
    case True{}:
      verify_bundle_res_after(read_byte_res(c), txids_present)
    case False{}:
      Fail{BadGroupIdx{}}

def verify_bundle_shard_go(bits_ok: Bool, group_ok: Bool, +txids_present: Bool, c: Cursor.Cursor) -> Result<&2, &2, McDataError, U32>:
  match bits_ok:
    case True{}:
      verify_bundle_group_go(group_ok, txids_present, c)
    case False{}:
      Fail{BadShardBits{}}

def verify_bundle_shard_check(+txids_present: Bool, +group_idx: U32, +shard_bits: U32, c: Cursor.Cursor) -> Result<&2, &2, McDataError, U32>:
  +is_zero_bits = U32.is_eq(shard_bits, 0)
  +bits_ok = U32.is_lt(shard_bits, 13)
  +top = U32.shrn(group_idx, U32.to_nat(shard_bits))
  +group_ok = or_bool(is_zero_bits, U32.is_eq(top, 0))
  verify_bundle_shard_go(bits_ok, group_ok, txids_present, c)

def verify_bundle_shardbits_after(r: Result<&2, &2, McDataError, McByte>, +txids_present: Bool, +group_idx: U32) -> Result<&2, &2, McDataError, U32>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McByte{+value, rest1}}:
      verify_bundle_shard_check(txids_present, group_idx, value, rest1)

def verify_bundle_tail_go(r: Result<&2, &2, McDataError, McU32>, +txids_present: Bool) -> Result<&2, &2, McDataError, U32>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McU32{+value, rest1}}:
      verify_bundle_shardbits_after(read_byte_res(rest1), txids_present, value)

def verify_bundle_common_go(r: Result<&2, &2, McDataError, CommonFirst>, +txids_present: Bool) -> Result<&2, &2, McDataError, U32>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{CommonFirst{_, _, _, rest1}}:
      verify_bundle_tail_go(read_u16_be(rest1), txids_present)

def verify_bundle_flag_go(flags_ok: Bool, +txids_present: Bool, rest: Cursor.Cursor) -> Result<&2, &2, McDataError, U32>:
  match flags_ok:
    case True{}:
      verify_bundle_common_go(common_first3(rest), txids_present)
    case False{}:
      Fail{BadFlags{}}

def verify_bundle_flags_after(r: Result<&2, &2, McDataError, McByte>) -> Result<&2, &2, McDataError, U32>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McByte{+value, rest}}:
      verify_bundle_flag_go(U32.is_lt(value, 2), U32.is_eq(value, 1), rest)

def verify_bundle_ver_go(is_bundle: Bool, rest: Cursor.Cursor) -> Result<&2, &2, McDataError, U32>:
  match is_bundle:
    case True{}:
      verify_bundle_flags_after(read_byte_res(rest))
    case False{}:
      Fail{BadFrameVersion{}}

def verify_bundle_ver_after(r: Result<&2, &2, McDataError, McByte>) -> Result<&2, &2, McDataError, U32>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McByte{+value, rest}}:
      verify_bundle_ver_go(U32.is_eq(value, 8), rest)

def verify_bundle_pre(r: Result<&2, &2, McDataError, McPreamble>) -> Result<&2, &2, McDataError, U32>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McPreamble{_, rest}}:
      verify_bundle_ver_after(read_byte_res(rest))

def verify_bundle_cur(r: Result<&2, &2, McDataError, Cursor.Cursor>) -> Result<&2, &2, McDataError, U32>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{c0}:
      verify_bundle_pre(preamble(c0))

def verify_mc142_bundle_frame(+bs: +List<U32>) -> Result<&2, &2, McDataError, U32>:
  verify_bundle_cur(cursor_of(bs))

# BRC-149 verified BEEF object frame: verifies ContentID == SHA256d(payload),
# TopicID == SHA256(first_topic) + DeliverCount <= TopicCount for records, AND
# parses the enclosed BEEF V1 / BEEF V2 / Atomic BEEF bytes through the checked
# BEEF parsers.

type McRecordObject is Data:
  McRecordObject{topic_count: U32, first_topic: +List<U32>, object_bytes: +List<U32>}

def rec_obj_of_first(first: Maybe<&2, +List<U32>>, +decl: U32, +object: +List<U32>) -> Result<&2, &2, McDataError, McRecordObject>:
  match first:
    case Some{+t}:
      Done{McRecordObject{decl, t, object}}
    case None{}:
      Fail{BadTopicCount{}}

def rec_obj_end_go(end: Bool, +decl: U32, first: Maybe<&2, +List<U32>>, +object: +List<U32>) -> Result<&2, &2, McDataError, McRecordObject>:
  match end:
    case True{}:
      rec_obj_of_first(first, decl, object)
    case False{}:
      Fail{TruncatedPayload{}}

def rec_obj_read_go(r: Result<&2, &2, McDataError, Cursor.CursorExact>, +decl: U32, first: Maybe<&2, +List<U32>>) -> Result<&2, &2, McDataError, McRecordObject>:
  match r:
    case Fail{_}:
      Fail{TruncatedPayload{}}
    case Done{Cursor.CursorExact{+object, rest}}:
      rec_obj_end_go(is_zero_nat(Cursor.remaining(rest)), decl, first, object)

def rec_obj_len_go(ok: Bool, +object_len: U32, +decl: U32, first: Maybe<&2, +List<U32>>, c: Cursor.Cursor) -> Result<&2, &2, McDataError, McRecordObject>:
  match ok:
    case True{}:
      rec_obj_read_go(read_payload_exact(object_len, c), decl, first)
    case False{}:
      Fail{BadObjectLen{}}

def rec_obj_next(r: Result<&2, &2, McDataError, McU32>, +decl: U32, first: Maybe<&2, +List<U32>>) -> Result<&2, &2, McDataError, McRecordObject>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McU32{+value, rest}}:
      rec_obj_len_go(U32.is_lt(0, value), value, decl, first, rest)

def rec_obj_topics_go(fuel: Nat, pending: RecordPend, first: Maybe<&2, +List<U32>>, +decl: U32) -> Result<&2, &2, McDataError, McRecordObject>:
  match fuel:
    case 0n:
      Fail{ResourceLimitExceeded{}}
    case 1n+q:
      match pending:
        case PendTopicStart{c, remaining}:
          match remaining:
            case 0n:
              rec_obj_next(read_rec_u32_be(c), decl, first)
            case 1n+p:
              rec_obj_topics_go(q, PendNameLen{read_rec_byte(c), p}, first, decl)
        case PendNameLen{+r, remaining}:
          match r:
            case Fail{e}:
              Fail{e}
            case Done{McByte{+value, rest}}:
              rec_obj_topics_go(q, PendNameLenOk{rest, value, andb(U32.is_lt(0, value), U32.is_lt(value, 65)), remaining}, first, decl)
        case PendNameLenOk{c, +name_len, ok, remaining}:
          match ok:
            case True{}:
              rec_obj_topics_go(q, PendName{c, name_len, remaining}, first, decl)
            case False{}:
              Fail{BadNameLen{}}
        case PendName{c, +name_len, remaining}:
          rec_obj_topics_go(q, PendNameRead{read_payload_exact(name_len, c), remaining}, first, decl)
        case PendNameRead{+r, remaining}:
          match r:
            case Fail{_}:
              Fail{TruncatedPayload{}}
            case Done{Cursor.CursorExact{+name, rest}}:
              match first:
                case None{}:
                  rec_obj_topics_go(q, PendTopicStart{rest, remaining}, Some{name}, decl)
                case Some{+t}:
                  rec_obj_topics_go(q, PendTopicStart{rest, remaining}, Some{t}, decl)

def rec_obj_tc_go(ok: Bool, +topic_count: U32, rest: Cursor.Cursor) -> Result<&2, &2, McDataError, McRecordObject>:
  match ok:
    case True{}:
      rec_obj_topics_go(Nat.add(Nat.mul(U32.to_nat(topic_count), 6n), 6n), PendTopicStart{rest, U32.to_nat(topic_count)}, None{}, topic_count)
    case False{}:
      Fail{BadTopicCount{}}

def rec_obj_tc_after(r: Result<&2, &2, McDataError, McByte>) -> Result<&2, &2, McDataError, McRecordObject>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McByte{+value, rest}}:
      rec_obj_tc_go(andb(U32.is_lt(0, value), U32.is_lt(value, 16)), value, rest)

def rec_obj_ver_go(is_one: Bool, rest: Cursor.Cursor) -> Result<&2, &2, McDataError, McRecordObject>:
  match is_one:
    case True{}:
      rec_obj_tc_after(read_rec_byte(rest))
    case False{}:
      Fail{BadRecordVersion{}}

def rec_obj_ver_after(r: Result<&2, &2, McDataError, McByte>) -> Result<&2, &2, McDataError, McRecordObject>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McByte{+value, rest}}:
      rec_obj_ver_go(U32.is_eq(value, 1), rest)

def rec_obj_tag_go(is_rec: Bool, rest: Cursor.Cursor) -> Result<&2, &2, McDataError, McRecordObject>:
  match is_rec:
    case True{}:
      rec_obj_ver_after(read_rec_byte(rest))
    case False{}:
      Fail{BadVersionWord{}}

def rec_obj_tag_after(r: Result<&2, &2, McDataError, Cursor.CursorExact>) -> Result<&2, &2, McDataError, McRecordObject>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{Cursor.CursorExact{+bytes, rest}}:
      rec_obj_tag_go(bytes_eq(bytes, [190, 239]), rest)

def rec_obj_cur(r: Result<&2, &2, McDataError, Cursor.Cursor>) -> Result<&2, &2, McDataError, McRecordObject>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{c}:
      rec_obj_tag_after(read_payload_exact(2, c))

def parse_record_object(+payload: +List<U32>) -> Result<&2, &2, McDataError, McRecordObject>:
  rec_obj_cur(cursor_of(payload))

def verify_beef_v1_res(r: Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV1>, +cid: +List<U32>) -> Result<&2, &2, McDataError, +List<U32>>:
  match r:
    case Done{_}:
      Done{cid}
    case Fail{_}:
      Fail{BadBeefObject{}}

def verify_beef_v2_res(r: Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV2>, +cid: +List<U32>) -> Result<&2, &2, McDataError, +List<U32>>:
  match r:
    case Done{_}:
      Done{cid}
    case Fail{_}:
      Fail{BadBeefObject{}}

def verify_atomic_res(r: Result<&2, &2, Atomic.AtomicError, Atomic.AtomicParts>, +cid: +List<U32>) -> Result<&2, &2, McDataError, +List<U32>>:
  match r:
    case Done{_}:
      Done{cid}
    case Fail{_}:
      Fail{BadBeefObject{}}

def verify_beef_dispatch3(is_atomic: Bool, +obj: +List<U32>, +cid: +List<U32>) -> Result<&2, &2, McDataError, +List<U32>>:
  match is_atomic:
    case True{}:
      verify_atomic_res(Atomic.atomic_parse(obj), cid)
    case False{}:
      Fail{BadVersionWord{}}

def verify_beef_dispatch2(is_v2: Bool, is_atomic: Bool, +obj: +List<U32>, +cid: +List<U32>) -> Result<&2, &2, McDataError, +List<U32>>:
  match is_v2:
    case True{}:
      verify_beef_v2_res(BeefWire.deserialize_v2_checked(obj), cid)
    case False{}:
      verify_beef_dispatch3(is_atomic, obj, cid)

def verify_beef_dispatch1(is_v1: Bool, is_v2: Bool, is_atomic: Bool, +obj: +List<U32>, +cid: +List<U32>) -> Result<&2, &2, McDataError, +List<U32>>:
  match is_v1:
    case True{}:
      verify_beef_v1_res(BeefWire.deserialize_checked(obj), cid)
    case False{}:
      verify_beef_dispatch2(is_v2, is_atomic, obj, cid)

def verify_beef_words(m: Maybe<+List<U32>>, +obj: +List<U32>, +cid: +List<U32>) -> Result<&2, &2, McDataError, +List<U32>>:
  match m:
    case None{}:
      Fail{BadVersionWord{}}
    case Some{+w}:
      verify_beef_dispatch1(is_beef_word(w), is_beef_v2_word(w), is_atomic_word(w), obj, cid)

def verify_beef_object(+obj: +List<U32>, +cid: +List<U32>) -> Result<&2, &2, McDataError, +List<U32>>:
  verify_beef_words(take_nat(4n, obj), obj, cid)

def verify_mc149_rec_deliver(d_ok: Bool, +obj: +List<U32>, +cid: +List<U32>) -> Result<&2, &2, McDataError, +List<U32>>:
  match d_ok:
    case True{}:
      verify_beef_object(obj, cid)
    case False{}:
      Fail{BadDeliverCount{}}

def verify_mc149_rec_topic(t_ok: Bool, d_ok: Bool, +obj: +List<U32>, +cid: +List<U32>) -> Result<&2, &2, McDataError, +List<U32>>:
  match t_ok:
    case True{}:
      verify_mc149_rec_deliver(d_ok, obj, cid)
    case False{}:
      Fail{BadTopicId{}}

def verify_mc149_rec_after(r: Result<&2, &2, McDataError, McRecordObject>, +deliver_count: U32, +topic_id: +List<U32>, +cid: +List<U32>) -> Result<&2, &2, McDataError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McRecordObject{+tc, +first_topic, +obj}}:
      verify_mc149_rec_topic(topic_id_ok(first_topic, topic_id), u32_le(deliver_count_normalized(deliver_count), tc), obj, cid)

def verify_mc149_pick(is_rec: Bool, +deliver_count: U32, +topic_id: +List<U32>, +cid: +List<U32>, +payload: +List<U32>) -> Result<&2, &2, McDataError, +List<U32>>:
  match is_rec:
    case True{}:
      verify_mc149_rec_after(parse_record_object(payload), deliver_count, topic_id, cid)
    case False{}:
      verify_beef_object(payload, cid)

def verify_mc149_cid_gate(eq: Bool, +deliver_count: U32, +topic_id: +List<U32>, +cid: +List<U32>, +payload: +List<U32>) -> Result<&2, &2, McDataError, +List<U32>>:
  match eq:
    case True{}:
      verify_mc149_pick(is_submission_record(payload), deliver_count, topic_id, cid, payload)
    case False{}:
      Fail{HashMismatch{}}

def verify_mc149_parsed(r: Result<&2, &2, McDataError, BeefObjectFrame>) -> Result<&2, &2, McDataError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{BeefObjectFrame{+deliver_count, +cid, _, _, +topic_id, +payload}}:
      verify_mc149_cid_gate(bytes_eq(cid, Hash.hash256(payload)), deliver_count, topic_id, cid, payload)

def verify_mc149_beef_frame(+bs: +List<U32>) -> Result<&2, &2, McDataError, +List<U32>>:
  verify_mc149_parsed(parse_beef_frame(bs))
