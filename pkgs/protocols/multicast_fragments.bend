import Base
import ../primitives/u64.bend as U64
import ../primitives/cursor.bend as Cursor
import ../primitives/bytes.bend as Bytes
import ../primitives/hash.bend as Hash
import ../primitives/validated.bend as Validated
import ../merkle/spv.bend as Spv
import ../merkle/tree.bend as Tree
import ../merkle/bump_wire.bend as BumpWire
import ../merkle/bump_validate.bend as BumpValidate
import ../transactions/tx_bytes.bend as TBytes
import ../transactions/tx_bytes.bend as TxBytes
import ./common.bend as Common

# ==============================================================================
# BRC-130 / BRC-131 / BRC-132 multicast fragments and subtree frames (bsv-plan-cat-multicast-fragments)
# References: ReferenceRepos/BRCs/transactions/0130.md (BRC-130, Multicast Transaction Frame Fragmentation)
#             ReferenceRepos/BRCs/transactions/0131.md (BRC-131, Multicast Block Announcement Frame Format)
#             ReferenceRepos/BRCs/transactions/0132.md (BRC-132, Multicast Subtree Data Frame Format)
#
# WHAT THIS MODULE IS
#   * BRC-130 fragment frame (FrameVer 0x03, 104-byte header): checked magic,
#     the carried-through MsgType byte, and width checks for TxID (32B),
#     HashKey, SeqNum, Subtree ID, PayloadLen (this fragment), OrigPayloadLen
#     (total), FragIndex and FragTotal (uint16 BE), OrigFrameVer (must be one
#     of 0x00 (defaults to 0x02), 0x02, 0x04, 0x05, 0x09) and the three
#     Reserved bytes (must be 0). Consistency gates: FragTotal >= 1,
#     FragIndex < FragTotal, OrigPayloadLen >= 1, and (for the degenerate
#     one-fragment case) PayloadLen == OrigPayloadLen. The member-section
#     payload is sliced bounded by PayloadLen; a datagram shorter than
#     header + PayloadLen is rejected.
#   * BRC-131 block announcement (FrameVer 0x04, 92-byte header): checked
#     magic, MsgType (0x01 BlockAnnounce carrying a BRC-144 block object,
#     0x02 deprecated CoinbaseTx), Reserved32 (must be all zero), and bounded
#     slice/parse of the announce payload: TransactionCount / SizeInBytes /
#     SubtreeCount (uint64 BE), SubtreeHashes (32 x M), the self-delimiting
#     coinbase transaction (parsed through the available checked parser,
#     stopping at its end), Height (uint64 BE), CoinbaseBUMPLen (uint64 BE)
#     and exactly that many bytes of CoinbaseBUMP. Reserved32 (56..87) is
#     pinned to zero.
#   * BRC-132 subtree data frame (FrameVer 0x05, 92-byte header): checked
#     magic, MsgType (0x01 HashesOnly, 0x02 FullNodes), LayoutPad32 (must be
#     all zero) and bounded parse of the shared 24-byte metadata prefix
#     (TotalFees / TotalSizeBytes / NodeCount, uint64 BE), the node section
#     (32 bytes per node for HashesOnly, 48 bytes per node for FullNodes —
#     TxHash 32B || Fee 8B BE || Size 8B BE), ConflictCount (uint64 BE) and
#     exactly that many bytes of ConflictHashes. NodeCount, TotalFees and
#     TotalSizeBytes are checked reads; the section lengths are matched
#     exactly against the declared counts.
#   * HashKey / SeqNum are width-checked; stamping, gap tracking, NACK
#     recovery, fragment TTL, reassembly slots and merkle-root recomputation
#     are out of scope.
#
# WHAT THIS MODULE IS NOT
#   * No stateful reassembly. The reassembly buffer, slot allocation, the
#     (ContentID, TopicID) keying, the received-fragment bitmask, the 10 s
#     TTL and the slot limit are an ADAPTER (BRC-130 §Reassembly; this
#     module never buffers fragments).
#   * No proof-of-work validation, no coinbase covenant checks, no block
#     assembly, no Merkle recomputation. Parsed frames are inputs to separate
#     verification; the block hash in ContentID is carried, never recomputed.
#   * No range checks on TransactionCount/SizeInBytes/Height magnitudes
#     (they are carried as checked U64 values; consensus validity is out of
#     boundary scope).
#   * HashKey == 0 / SeqNum == 0 are unset stamps, not errors.
# ==============================================================================

# A closed failure family for the fragments boundary.

type McFragmentsError is Data:
  BadMagic{}
  BadFrameVersion{}
  BadMsgType{}
  BadOrigFrameVer{}
  BadFragIndex{}
  BadFragTotal{}
  BadPayloadLen{}
  BadReserved{}
  TruncatedHeader{}
  TruncatedPayload{}
  BadNodeCount{}
  BadConflictCount{}
  BadCoinbase{}
  BadBumpLen{}
  ResourceLimitExceeded{}
  InvalidByteDomain{}
  HashMismatch{}
  InsufficientWork{}
  BadBump{}
  MerkleMismatch{}
  TotalsMismatch{}
  IncompleteFragments{}
  InconsistentFragment{}
  DuplicateFragment{}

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

type CommonFirst is Data:
  CommonFirst{a32: +List<U32>, hashkey: U64.U64, seqnum: U64.U64, rest: Cursor.Cursor}

type CommonRest is Data:
  CommonRest{a32: +List<U32>, hashkey: U64.U64, seqnum: U64.U64, b32: +List<U32>, rest: Cursor.Cursor}

type Fragment is Data:
  Fragment{orig_frame_ver: U32, frag_index: U32, frag_total: U32, orig_payload_len: U32, payload_len: U32}

type BlockFrame is Data:
  BlockFrame{msg_type: U32, content_id: +List<U32>, payload: +List<U32>}

type SubtreeFrame is Data:
  SubtreeFrame{msg_type: U32, subtree_id: +List<U32>, payload: +List<U32>}

type McCut is Data:
  McCut{head: +List<U32>, rest: +List<U32>}

def mc_fragments_error_tag(e: McFragmentsError) -> String:
  match e:
    case BadMagic{}:
      "rejected:magic"
    case BadFrameVersion{}:
      "rejected:frame-version"
    case BadMsgType{}:
      "rejected:msg-type"
    case BadOrigFrameVer{}:
      "rejected:frame-version"
    case BadFragIndex{}:
      "rejected:frag-index"
    case BadFragTotal{}:
      "rejected:frag-total"
    case BadPayloadLen{}:
      "rejected:payload-length"
    case BadReserved{}:
      "rejected:reserved"
    case TruncatedHeader{}:
      "rejected:truncated"
    case TruncatedPayload{}:
      "rejected:payload-length"
    case BadNodeCount{}:
      "rejected:node-count"
    case BadConflictCount{}:
      "rejected:conflict-count"
    case BadCoinbase{}:
      "rejected:payload"
    case BadBumpLen{}:
      "rejected:payload-length"
    case ResourceLimitExceeded{}:
      "rejected:resource-limit"
    case InvalidByteDomain{}:
      "rejected:byte-domain"
    case HashMismatch{}:
      "rejected:hash-mismatch"
    case InsufficientWork{}:
      "rejected:pow"
    case BadBump{}:
      "rejected:bump"
    case MerkleMismatch{}:
      "rejected:merkle-mismatch"
    case TotalsMismatch{}:
      "rejected:totals-mismatch"
    case IncompleteFragments{}:
      "rejected:incomplete-fragments"
    case InconsistentFragment{}:
      "rejected:inconsistent-fragment"
    case DuplicateFragment{}:
      "rejected:duplicate-fragment"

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

def cursor_of_some(m: Maybe<Cursor.Cursor>) -> Result<&2, &2, McFragmentsError, Cursor.Cursor>:
  match m:
    case Some{c}:
      Done{c}
    case None{}:
      Fail{InvalidByteDomain{}}

def cursor_of(+bs: +List<U32>) -> Result<&2, &2, McFragmentsError, Cursor.Cursor>:
  cursor_of_some(Cursor.new_cursor(bs))

def is_zero_nat(n: Nat) -> Bool:
  match n:
    case 0n:
      True{}
    case _:
      False{}

def bytes_all_zero_go(+bs: +List<U32>, acc: Bool) -> Bool:
  match bs:
    case Nil{}:
      acc
    case +x <> +rest:
      bytes_all_zero_go(rest, andb(acc, U32.is_eq(x, 0)))

def bytes_all_zero(+bs: +List<U32>) -> Bool:
  bytes_all_zero_go(bs, True{})

# --------------------------------------------------------------------------
# Checked reads (uint, BE widths; every failure typed McFragmentsError)
# --------------------------------------------------------------------------

def read_header_exact_go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Result<&2, &2, McFragmentsError, Cursor.CursorExact>:
  match r:
    case Done{rec}:
      Done{rec}
    case Fail{Cursor.UnexpectedEof{}}:
      Fail{TruncatedHeader{}}
    case Fail{Cursor.BadByte{}}:
      Fail{TruncatedHeader{}}
    case Fail{Cursor.ResourceLimit{}}:
      Fail{ResourceLimitExceeded{}}

def read_header_exact(+n: U32, c: Cursor.Cursor) -> Result<&2, &2, McFragmentsError, Cursor.CursorExact>:
  read_header_exact_go(Cursor.read_exact(65536, n, c))

def read_payload_exact_go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Result<&2, &2, McFragmentsError, Cursor.CursorExact>:
  match r:
    case Done{rec}:
      Done{rec}
    case Fail{Cursor.UnexpectedEof{}}:
      Fail{TruncatedPayload{}}
    case Fail{Cursor.BadByte{}}:
      Fail{TruncatedPayload{}}
    case Fail{Cursor.ResourceLimit{}}:
      Fail{ResourceLimitExceeded{}}

def read_payload_exact(+n: U32, c: Cursor.Cursor) -> Result<&2, &2, McFragmentsError, Cursor.CursorExact>:
  read_payload_exact_go(Cursor.read_exact(134217728, n, c))

def read_byte_res_go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorU32>) -> Result<&2, &2, McFragmentsError, McByte>:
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

def read_byte_res(c: Cursor.Cursor) -> Result<&2, &2, McFragmentsError, McByte>:
  read_byte_res_go(Cursor.read_byte(c))

def read_u16_be_go(rec: Cursor.CursorExact) -> Result<&2, &2, McFragmentsError, McU16>:
  match rec:
    case Cursor.CursorExact{+bytes, rest}:
      match bytes:
        case [b0, b1]:
          Done{McU16{(b0 * 256 + b1 : U32), rest}}
        case _:
          Fail{TruncatedHeader{}}

def read_u16_be_res(r: Result<&2, &2, McFragmentsError, Cursor.CursorExact>) -> Result<&2, &2, McFragmentsError, McU16>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      read_u16_be_go(rec)

def read_u16_be(c: Cursor.Cursor) -> Result<&2, &2, McFragmentsError, McU16>:
  read_u16_be_res(read_header_exact(2, c))

def read_u32_be_go(rec: Cursor.CursorExact) -> Result<&2, &2, McFragmentsError, McU32>:
  match rec:
    case Cursor.CursorExact{+bytes, rest}:
      match bytes:
        case [b0, b1, b2, b3]:
          Done{McU32{(b0 * 16777216 + b1 * 65536 + b2 * 256 + b3 : U32), rest}}
        case _:
          Fail{TruncatedHeader{}}

def read_u32_be_res(r: Result<&2, &2, McFragmentsError, Cursor.CursorExact>) -> Result<&2, &2, McFragmentsError, McU32>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      read_u32_be_go(rec)

def read_u32_be(c: Cursor.Cursor) -> Result<&2, &2, McFragmentsError, McU32>:
  read_u32_be_res(read_header_exact(4, c))

def read_u64_be_inner(m: Maybe<U64.U64>, rest: Cursor.Cursor) -> Result<&2, &2, McFragmentsError, McU64>:
  match m:
    case Some{v}:
      Done{McU64{v, rest}}
    case None{}:
      Fail{TruncatedHeader{}}

def read_u64_be_go(rec: Cursor.CursorExact) -> Result<&2, &2, McFragmentsError, McU64>:
  match rec:
    case Cursor.CursorExact{+bytes, rest}:
      read_u64_be_inner(U64.from_be_bytes(bytes), rest)

def read_u64_be_res(r: Result<&2, &2, McFragmentsError, Cursor.CursorExact>) -> Result<&2, &2, McFragmentsError, McU64>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      read_u64_be_go(rec)

def read_u64_be(c: Cursor.Cursor) -> Result<&2, &2, McFragmentsError, McU64>:
  read_u64_be_res(read_header_exact(8, c))

def read_32_res(r: Result<&2, &2, McFragmentsError, Cursor.CursorExact>) -> Result<&2, &2, McFragmentsError, McBytes32>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      match rec:
        case Cursor.CursorExact{+bytes, rest}:
          Done{McBytes32{bytes, rest}}

def read_32(c: Cursor.Cursor) -> Result<&2, &2, McFragmentsError, McBytes32>:
  read_32_res(read_header_exact(32, c))

def read_exact_res(r: Result<&2, &2, McFragmentsError, Cursor.CursorExact>) -> Result<&2, &2, McFragmentsError, McBytes32>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      match rec:
        case Cursor.CursorExact{+bytes, rest}:
          Done{McBytes32{bytes, rest}}

def read_exact(c: Cursor.Cursor, +n: U32) -> Result<&2, &2, McFragmentsError, McBytes32>:
  read_exact_res(read_header_exact(n, c))

def read_payload_go(r: Result<&2, &2, McFragmentsError, Cursor.CursorExact>) -> Result<&2, &2, McFragmentsError, McBytes32>:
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

def read_payload(+n: U32, c: Cursor.Cursor) -> Result<&2, &2, McFragmentsError, McBytes32>:
  read_payload_go(read_payload_exact(n, c))

def preamble_magic(mag_ok: Bool, +proto_ver: U32, rest: Cursor.Cursor) -> Result<&2, &2, McFragmentsError, McPreamble>:
  match mag_ok:
    case True{}:
      Done{McPreamble{proto_ver, rest}}
    case False{}:
      Fail{BadMagic{}}

def preamble_go(rec: Cursor.CursorExact) -> Result<&2, &2, McFragmentsError, McPreamble>:
  match rec:
    case Cursor.CursorExact{+bytes, rest}:
      match bytes:
        case [b0, b1, b2, b3, b4, b5]:
          +mag = andb(andb(U32.is_eq(b0, 227), U32.is_eq(b1, 225)), andb(U32.is_eq(b2, 243), U32.is_eq(b3, 232)))
          preamble_magic(mag, (b4 * 256 + b5 : U32), rest)
        case _:
          Fail{TruncatedHeader{}}

def preamble_res(r: Result<&2, &2, McFragmentsError, Cursor.CursorExact>) -> Result<&2, &2, McFragmentsError, McPreamble>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      preamble_go(rec)

def preamble(c: Cursor.Cursor) -> Result<&2, &2, McFragmentsError, McPreamble>:
  preamble_res(read_header_exact(6, c))

# --------------------------------------------------------------------------
# Shared header tail: a32 | HashKey (8B BE) | SeqNum (8B BE) | b32 | rest
# --------------------------------------------------------------------------

def common_first3_sn(r: Result<&2, &2, McFragmentsError, McU64>, +a32: +List<U32>, +hashkey: U64.U64) -> Result<&2, &2, McFragmentsError, CommonFirst>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{r64b}:
      match r64b:
        case McU64{+seqnum, rest3}:
          Done{CommonFirst{a32, hashkey, seqnum, rest3}}

def common_first3_hk(r: Result<&2, &2, McFragmentsError, McU64>, +a32: +List<U32>) -> Result<&2, &2, McFragmentsError, CommonFirst>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{r64a}:
      match r64a:
        case McU64{+hashkey, rest2}:
          common_first3_sn(read_u64_be(rest2), a32, hashkey)

def common_first3_a32(r: Result<&2, &2, McFragmentsError, McBytes32>) -> Result<&2, &2, McFragmentsError, CommonFirst>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{r32}:
      match r32:
        case McBytes32{a32, rest1}:
          common_first3_hk(read_u64_be(rest1), a32)

def common_first3(c: Cursor.Cursor) -> Result<&2, &2, McFragmentsError, CommonFirst>:
  common_first3_a32(read_32(c))

def common_after_b32(r: Result<&2, &2, McFragmentsError, McBytes32>, +a32: +List<U32>, +hashkey: U64.U64, +seqnum: U64.U64) -> Result<&2, &2, McFragmentsError, CommonRest>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{r32b}:
      match r32b:
        case McBytes32{b32, rest4}:
          Done{CommonRest{a32, hashkey, seqnum, b32, rest4}}

def common_after_first3(r: Result<&2, &2, McFragmentsError, CommonFirst>) -> Result<&2, &2, McFragmentsError, CommonRest>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{cf}:
      match cf:
        case CommonFirst{a32, hashkey, seqnum, rest1}:
          common_after_b32(read_32(rest1), a32, hashkey, seqnum)

# ==============================================================================
# BRC-130 — fragment frame (FrameVer 0x03, 104-byte header)
# ==============================================================================

def common_rest(c: Cursor.Cursor) -> Result<&2, &2, McFragmentsError, CommonRest>:
  common_after_first3(common_first3(c))

def orig_frame_ver_ok(+v: U32) -> Bool:
  or_bool(or_bool(U32.is_eq(v, 0), U32.is_eq(v, 2)), or_bool(or_bool(U32.is_eq(v, 4), U32.is_eq(v, 5)), U32.is_eq(v, 9)))

def frag_msgtype_ok(+v: U32) -> Bool:
  or_bool(or_bool(U32.is_eq(v, 0), U32.is_eq(v, 1)), U32.is_eq(v, 2))

def rest_of(rb: McByte) -> Cursor.Cursor:
  match rb:
    case McByte{_, rest}:
      rest

def rest_of32(rb: McBytes32) -> Cursor.Cursor:
  match rb:
    case McBytes32{_, rest}:
      rest

def u32_gate_positive(+v: U32) -> Bool:
  U32.is_lt(0, v)

def frag_done(+orig_frame_ver: U32, +frag_index: U32, +frag_total: U32, +orig_payload_len: U32, +payload_len: U32) -> Result<&2, &2, McFragmentsError, Fragment>:
  Done{Fragment{orig_frame_ver, frag_index, frag_total, orig_payload_len, payload_len}}

# ==============================================================================
# BRC-131 — block announcement frame (FrameVer 0x04, 92-byte header)
#   MsgType 0x01: BlockAnnounce (payload = BRC-144 block object)
#   MsgType 0x02: CoinbaseTx (deprecated, reserved; raw coinbase tx bytes)
# ==============================================================================

def frag_payload_end_check(ok: Bool, +orig_payload_len: U32, +payload_len: U32, +frag_index: U32, +frag_total: U32, +orig_frame_ver: U32) -> Result<&2, &2, McFragmentsError, Fragment>:
  match ok:
    case True{}:
      frag_done(orig_frame_ver, frag_index, frag_total, orig_payload_len, payload_len)
    case False{}:
      Fail{BadPayloadLen{}}

def frag_payload_end_go(degenerate: Bool, +orig_payload_len: U32, +payload_len: U32, +frag_index: U32, +frag_total: U32, +orig_frame_ver: U32) -> Result<&2, &2, McFragmentsError, Fragment>:
  match degenerate:
    case True{}:
      frag_payload_end_check(U32.is_eq(payload_len, orig_payload_len), orig_payload_len, payload_len, frag_index, frag_total, orig_frame_ver)
    case False{}:
      frag_done(orig_frame_ver, frag_index, frag_total, orig_payload_len, payload_len)

def frag_payload_end(+orig_payload_len: U32, +payload_len: U32, +frag_index: U32, +frag_total: U32, +orig_frame_ver: U32) -> Result<&2, &2, McFragmentsError, Fragment>:
  frag_payload_end_go(U32.is_eq(frag_total, 1), orig_payload_len, payload_len, frag_index, frag_total, orig_frame_ver)

def frag_payload_go(r: Result<&2, &2, McFragmentsError, McBytes32>, +orig_frame_ver: U32, +frag_index: U32, +frag_total: U32, +orig_payload_len: U32, +payload_len: U32) -> Result<&2, &2, McFragmentsError, Fragment>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rp}:
      match rp:
        case McBytes32{_, _}:
          frag_payload_end(orig_payload_len, payload_len, frag_index, frag_total, orig_frame_ver)

def frag_payload(rest: Cursor.Cursor, +orig_payload_len: U32, +payload_len: U32, +frag_index: U32, +frag_total: U32, +orig_frame_ver: U32) -> Result<&2, &2, McFragmentsError, Fragment>:
  frag_payload_go(read_payload(payload_len, rest), orig_frame_ver, frag_index, frag_total, orig_payload_len, payload_len)

def frag_reserved_gate(ok: Bool, rest: Cursor.Cursor, +orig_payload_len: U32, +payload_len: U32, +frag_index: U32, +frag_total: U32, +orig_frame_ver: U32) -> Result<&2, &2, McFragmentsError, Fragment>:
  match ok:
    case True{}:
      frag_payload(rest, orig_payload_len, payload_len, frag_index, frag_total, orig_frame_ver)
    case False{}:
      Fail{BadReserved{}}

def frag_reserved_go(r: Result<&2, &2, McFragmentsError, McBytes32>, +orig_payload_len: U32, +payload_len: U32, +frag_index: U32, +frag_total: U32, +orig_frame_ver: U32) -> Result<&2, &2, McFragmentsError, Fragment>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      match rb:
        case McBytes32{+bytes, rest}:
          frag_reserved_gate(bytes_all_zero(bytes), rest, orig_payload_len, payload_len, frag_index, frag_total, orig_frame_ver)

def frag_reserved(rest: Cursor.Cursor, +orig_payload_len: U32, +payload_len: U32, +frag_index: U32, +frag_total: U32, +orig_frame_ver: U32) -> Result<&2, &2, McFragmentsError, Fragment>:
  frag_reserved_go(read_exact(rest, 3), orig_payload_len, payload_len, frag_index, frag_total, orig_frame_ver)

def frag_orig_frame_ver_gate(ok: Bool, +orig_frame_ver: U32, rest: Cursor.Cursor, +orig_payload_len: U32, +payload_len: U32, +frag_index: U32, +frag_total: U32) -> Result<&2, &2, McFragmentsError, Fragment>:
  match ok:
    case True{}:
      frag_reserved(rest, orig_payload_len, payload_len, frag_index, frag_total, orig_frame_ver)
    case False{}:
      Fail{BadOrigFrameVer{}}

def frag_orig_frame_ver_byte(r: Result<&2, &2, McFragmentsError, McByte>, +orig_payload_len: U32, +payload_len: U32, +frag_index: U32, +frag_total: U32) -> Result<&2, &2, McFragmentsError, Fragment>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      match rb:
        case McByte{+value, rest}:
          frag_orig_frame_ver_gate(orig_frame_ver_ok(value), value, rest, orig_payload_len, payload_len, frag_index, frag_total)

def frag_orig_frame_ver(rest: Cursor.Cursor, +orig_payload_len: U32, +payload_len: U32, +frag_index: U32, +frag_total: U32) -> Result<&2, &2, McFragmentsError, Fragment>:
  frag_orig_frame_ver_byte(read_byte_res(rest), orig_payload_len, payload_len, frag_index, frag_total)

def frag_index_gate(ok: Bool, +orig_payload_len: U32, +payload_len: U32, +frag_index: U32, +frag_total: U32, rest: Cursor.Cursor) -> Result<&2, &2, McFragmentsError, Fragment>:
  match ok:
    case True{}:
      frag_orig_frame_ver(rest, orig_payload_len, payload_len, frag_index, frag_total)
    case False{}:
      Fail{BadFragIndex{}}

def frag_total_gate(ok: Bool, +orig_payload_len: U32, +payload_len: U32, +frag_index: U32, +frag_total: U32, rest: Cursor.Cursor) -> Result<&2, &2, McFragmentsError, Fragment>:
  match ok:
    case True{}:
      frag_index_gate(U32.is_lt(frag_index, frag_total), orig_payload_len, payload_len, frag_index, frag_total, rest)
    case False{}:
      Fail{BadFragTotal{}}

def frag_total_go(r: Result<&2, &2, McFragmentsError, McU16>, +orig_payload_len: U32, +payload_len: U32, +frag_index: U32) -> Result<&2, &2, McFragmentsError, Fragment>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ru}:
      match ru:
        case McU16{+value, rest}:
          frag_total_gate(U32.is_lt(0, value), orig_payload_len, payload_len, frag_index, value, rest)

def frag_total(rest: Cursor.Cursor, +orig_payload_len: U32, +payload_len: U32, +frag_index: U32) -> Result<&2, &2, McFragmentsError, Fragment>:
  frag_total_go(read_u16_be(rest), orig_payload_len, payload_len, frag_index)

def frag_index_go(r: Result<&2, &2, McFragmentsError, McU16>, +orig_payload_len: U32, +payload_len: U32) -> Result<&2, &2, McFragmentsError, Fragment>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ru}:
      match ru:
        case McU16{+value, rest}:
          frag_total(rest, orig_payload_len, payload_len, value)

def frag_index(rest: Cursor.Cursor, +orig_payload_len: U32, +payload_len: U32) -> Result<&2, &2, McFragmentsError, Fragment>:
  frag_index_go(read_u16_be(rest), orig_payload_len, payload_len)

def frag_orig_paylen_gate(ok: Bool, +orig_payload_len: U32, rest: Cursor.Cursor, +payload_len: U32) -> Result<&2, &2, McFragmentsError, Fragment>:
  match ok:
    case True{}:
      frag_index(rest, orig_payload_len, payload_len)
    case False{}:
      Fail{BadPayloadLen{}}

def frag_orig_paylen_go(r: Result<&2, &2, McFragmentsError, McU32>, +payload_len: U32) -> Result<&2, &2, McFragmentsError, Fragment>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ru}:
      match ru:
        case McU32{+value, rest}:
          frag_orig_paylen_gate(u32_gate_positive(value), value, rest, payload_len)

def frag_orig_paylen(rest: Cursor.Cursor, +payload_len: U32) -> Result<&2, &2, McFragmentsError, Fragment>:
  frag_orig_paylen_go(read_u32_be(rest), payload_len)

def frag_paylen_go(r: Result<&2, &2, McFragmentsError, McU32>) -> Result<&2, &2, McFragmentsError, Fragment>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ru}:
      match ru:
        case McU32{+value, rest}:
          frag_orig_paylen(rest, value)

def frag_paylen(c: Cursor.Cursor) -> Result<&2, &2, McFragmentsError, Fragment>:
  frag_paylen_go(read_u32_be(c))

def frag_subtree(r: Result<&2, &2, McFragmentsError, McBytes32>) -> Result<&2, &2, McFragmentsError, Fragment>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      frag_paylen(rest_of32(rb))

def frag_after_common(r: Result<&2, &2, McFragmentsError, CommonFirst>) -> Result<&2, &2, McFragmentsError, Fragment>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{cf}:
      match cf:
        case CommonFirst{_, _, _, rest1}:
          frag_subtree(read_32(rest1))

def frag_common(c: Cursor.Cursor) -> Result<&2, &2, McFragmentsError, Fragment>:
  frag_after_common(common_first3(c))

def frag_msgtype_go(ok: Bool, rest: Cursor.Cursor) -> Result<&2, &2, McFragmentsError, Fragment>:
  match ok:
    case True{}:
      frag_common(rest)
    case False{}:
      Fail{BadMsgType{}}

def frag_msgtype(r: Result<&2, &2, McFragmentsError, McByte>) -> Result<&2, &2, McFragmentsError, Fragment>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      match rb:
        case McByte{+value, rest}:
          +ok = frag_msgtype_ok(value)
          frag_msgtype_go(ok, rest)

def frag_ver_go(is_frag: Bool, rest: Cursor.Cursor) -> Result<&2, &2, McFragmentsError, Fragment>:
  match is_frag:
    case True{}:
      frag_msgtype(read_byte_res(rest))
    case False{}:
      Fail{BadFrameVersion{}}

def frag_ver(r: Result<&2, &2, McFragmentsError, McByte>) -> Result<&2, &2, McFragmentsError, Fragment>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      match rb:
        case McByte{+value, rest}:
          +is_frag = U32.is_eq(value, 3)
          frag_ver_go(is_frag, rest)

def frag_header(c: Cursor.Cursor) -> Result<&2, &2, McFragmentsError, Fragment>:
  frag_ver(read_byte_res(c))

def block_msgtype_ok(+v: U32) -> Bool:
  or_bool(U32.is_eq(v, 1), U32.is_eq(v, 2))

def block_payload(r: Result<&2, &2, McFragmentsError, McBytes32>, +a32: +List<U32>, +msg_type: U32) -> Result<&2, &2, McFragmentsError, BlockFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rp}:
      match rp:
        case McBytes32{+payload, _}:
          Done{BlockFrame{msg_type, a32, payload}}

def block_paylen_gate(ok: Bool, +a32: +List<U32>, +payload_len: U32, rest: Cursor.Cursor, +msg_type: U32) -> Result<&2, &2, McFragmentsError, BlockFrame>:
  match ok:
    case True{}:
      block_payload(read_payload(payload_len, rest), a32, msg_type)
    case False{}:
      Fail{BadPayloadLen{}}

def block_paylen_go(r: Result<&2, &2, McFragmentsError, McU32>, +a32: +List<U32>, +msg_type: U32) -> Result<&2, &2, McFragmentsError, BlockFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ru}:
      match ru:
        case McU32{+value, rest}:
          block_paylen_gate(u32_gate_positive(value), a32, value, rest, msg_type)

def block_paylen(+a32: +List<U32>, rest: Cursor.Cursor, +msg_type: U32) -> Result<&2, &2, McFragmentsError, BlockFrame>:
  block_paylen_go(read_u32_be(rest), a32, msg_type)

def block_reserved32_gate(ok: Bool, +a32: +List<U32>, rest: Cursor.Cursor, +msg_type: U32) -> Result<&2, &2, McFragmentsError, BlockFrame>:
  match ok:
    case True{}:
      block_paylen(a32, rest, msg_type)
    case False{}:
      Fail{BadReserved{}}

def block_after_b32(r: Result<&2, &2, McFragmentsError, CommonRest>, +msg_type: U32) -> Result<&2, &2, McFragmentsError, BlockFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{cr}:
      match cr:
        case CommonRest{+a32, _, _, +b32, rest1}:
          block_reserved32_gate(bytes_all_zero(b32), a32, rest1, msg_type)

def block_after_common(r: Result<&2, &2, McFragmentsError, CommonFirst>, +msg_type: U32) -> Result<&2, &2, McFragmentsError, BlockFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{cf}:
      match cf:
        case CommonFirst{a32, hashkey, seqnum, rest1}:
          block_after_b32(common_after_b32(read_32(rest1), a32, hashkey, seqnum), msg_type)

def block_common(+msg_type: U32, c: Cursor.Cursor) -> Result<&2, &2, McFragmentsError, BlockFrame>:
  block_after_common(common_first3(c), msg_type)

def block_msgtype_go(ok: Bool, +msg_type: U32, rest: Cursor.Cursor) -> Result<&2, &2, McFragmentsError, BlockFrame>:
  match ok:
    case True{}:
      block_common(msg_type, rest)
    case False{}:
      Fail{BadMsgType{}}

def block_msgtype_after(r: Result<&2, &2, McFragmentsError, McByte>) -> Result<&2, &2, McFragmentsError, BlockFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      match rb:
        case McByte{+value, rest}:
          +ok = block_msgtype_ok(value)
          block_msgtype_go(ok, value, rest)

def block_msgtype(c: Cursor.Cursor) -> Result<&2, &2, McFragmentsError, BlockFrame>:
  block_msgtype_after(read_byte_res(c))

def block_ver_go(is_block: Bool, rest: Cursor.Cursor) -> Result<&2, &2, McFragmentsError, BlockFrame>:
  match is_block:
    case True{}:
      block_msgtype(rest)
    case False{}:
      Fail{BadFrameVersion{}}

def block_ver_after(r: Result<&2, &2, McFragmentsError, McByte>) -> Result<&2, &2, McFragmentsError, BlockFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      match rb:
        case McByte{+value, rest}:
          +is_block = U32.is_eq(value, 4)
          block_ver_go(is_block, rest)

def block_ver(c: Cursor.Cursor) -> Result<&2, &2, McFragmentsError, BlockFrame>:
  block_ver_after(read_byte_res(c))

def parse_block_frame_pre(r: Result<&2, &2, McFragmentsError, McPreamble>) -> Result<&2, &2, McFragmentsError, BlockFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{p}:
      match p:
        case McPreamble{_, rest}:
          block_ver(rest)

# ==============================================================================
# BRC-132 — subtree data frame (FrameVer 0x05, 92-byte header)
# ==============================================================================

def parse_block_frame_go(r: Result<&2, &2, McFragmentsError, Cursor.Cursor>) -> Result<&2, &2, McFragmentsError, BlockFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{c0}:
      parse_block_frame_pre(preamble(c0))

def parse_block_frame(+bs: +List<U32>) -> Result<&2, &2, McFragmentsError, BlockFrame>:
  parse_block_frame_go(cursor_of(bs))

def subtree_msgtype_ok(+v: U32) -> Bool:
  or_bool(U32.is_eq(v, 1), U32.is_eq(v, 2))

def subtree_payload(r: Result<&2, &2, McFragmentsError, McBytes32>, +a32: +List<U32>, +msg_type: U32) -> Result<&2, &2, McFragmentsError, SubtreeFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rp}:
      match rp:
        case McBytes32{+payload, _}:
          Done{SubtreeFrame{msg_type, a32, payload}}

def subtree_paylen_gate(ok: Bool, +a32: +List<U32>, +payload_len: U32, rest: Cursor.Cursor, +msg_type: U32) -> Result<&2, &2, McFragmentsError, SubtreeFrame>:
  match ok:
    case True{}:
      subtree_payload(read_payload(payload_len, rest), a32, msg_type)
    case False{}:
      Fail{BadPayloadLen{}}

def subtree_paylen_go(r: Result<&2, &2, McFragmentsError, McU32>, +a32: +List<U32>, +msg_type: U32) -> Result<&2, &2, McFragmentsError, SubtreeFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ru}:
      match ru:
        case McU32{+value, rest}:
          subtree_paylen_gate(u32_gate_positive(value), a32, value, rest, msg_type)

def subtree_paylen(+a32: +List<U32>, rest: Cursor.Cursor, +msg_type: U32) -> Result<&2, &2, McFragmentsError, SubtreeFrame>:
  subtree_paylen_go(read_u32_be(rest), a32, msg_type)

def subtree_layoutpad_gate(ok: Bool, +a32: +List<U32>, rest: Cursor.Cursor, +msg_type: U32) -> Result<&2, &2, McFragmentsError, SubtreeFrame>:
  match ok:
    case True{}:
      subtree_paylen(a32, rest, msg_type)
    case False{}:
      Fail{BadReserved{}}

def subtree_after_b32(r: Result<&2, &2, McFragmentsError, CommonRest>, +msg_type: U32) -> Result<&2, &2, McFragmentsError, SubtreeFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{cr}:
      match cr:
        case CommonRest{+a32, _, _, +b32, rest1}:
          subtree_layoutpad_gate(bytes_all_zero(b32), a32, rest1, msg_type)

def subtree_after_common(r: Result<&2, &2, McFragmentsError, CommonFirst>, +msg_type: U32) -> Result<&2, &2, McFragmentsError, SubtreeFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{cf}:
      match cf:
        case CommonFirst{a32, hashkey, seqnum, rest1}:
          subtree_after_b32(common_after_b32(read_32(rest1), a32, hashkey, seqnum), msg_type)

def subtree_common(+msg_type: U32, c: Cursor.Cursor) -> Result<&2, &2, McFragmentsError, SubtreeFrame>:
  subtree_after_common(common_first3(c), msg_type)

def subtree_msgtype_go(ok: Bool, +msg_type: U32, rest: Cursor.Cursor) -> Result<&2, &2, McFragmentsError, SubtreeFrame>:
  match ok:
    case True{}:
      subtree_common(msg_type, rest)
    case False{}:
      Fail{BadMsgType{}}

def subtree_msgtype_after(r: Result<&2, &2, McFragmentsError, McByte>) -> Result<&2, &2, McFragmentsError, SubtreeFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      match rb:
        case McByte{+value, rest}:
          +ok = subtree_msgtype_ok(value)
          subtree_msgtype_go(ok, value, rest)

def subtree_msgtype(c: Cursor.Cursor) -> Result<&2, &2, McFragmentsError, SubtreeFrame>:
  subtree_msgtype_after(read_byte_res(c))

def subtree_ver_go(is_subtree: Bool, rest: Cursor.Cursor) -> Result<&2, &2, McFragmentsError, SubtreeFrame>:
  match is_subtree:
    case True{}:
      subtree_msgtype(rest)
    case False{}:
      Fail{BadFrameVersion{}}

def subtree_ver_after(r: Result<&2, &2, McFragmentsError, McByte>) -> Result<&2, &2, McFragmentsError, SubtreeFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      match rb:
        case McByte{+value, rest}:
          +is_subtree = U32.is_eq(value, 5)
          subtree_ver_go(is_subtree, rest)

def subtree_ver(c: Cursor.Cursor) -> Result<&2, &2, McFragmentsError, SubtreeFrame>:
  subtree_ver_after(read_byte_res(c))

def parse_subtree_frame_pre(r: Result<&2, &2, McFragmentsError, McPreamble>) -> Result<&2, &2, McFragmentsError, SubtreeFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{p}:
      match p:
        case McPreamble{_, rest}:
          subtree_ver(rest)

def parse_subtree_frame_go(r: Result<&2, &2, McFragmentsError, Cursor.Cursor>) -> Result<&2, &2, McFragmentsError, SubtreeFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{c0}:
      parse_subtree_frame_pre(preamble(c0))

def parse_subtree_frame(+bs: +List<U32>) -> Result<&2, &2, McFragmentsError, SubtreeFrame>:
  parse_subtree_frame_go(cursor_of(bs))

def parse_fragment_pre(r: Result<&2, &2, McFragmentsError, McPreamble>) -> Result<&2, &2, McFragmentsError, Fragment>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{p}:
      match p:
        case McPreamble{_, rest}:
          frag_header(rest)

# --------------------------------------------------------------------------
# Exact-split walk for payloads (returns head and remainder; failure if the
# payload is too short). Mirrors the cursor read pattern without needing a
# cursor or a Nat→U32 conversion at the boundary.
# --------------------------------------------------------------------------

def parse_fragment_go(r: Result<&2, &2, McFragmentsError, Cursor.Cursor>) -> Result<&2, &2, McFragmentsError, Fragment>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{c0}:
      parse_fragment_pre(preamble(c0))

def parse_fragment(+bs: +List<U32>) -> Result<&2, &2, McFragmentsError, Fragment>:
  parse_fragment_go(cursor_of(bs))

def split_end(+n: Nat, +acc: +List<U32>) -> Result<&2, &2, McFragmentsError, McCut>:
  match n:
    case 0n:
      Done{McCut{Bytes.reverse(acc), Nil{}}}
    case _:
      Fail{TruncatedPayload{}}

def split_go(+rest: +List<U32>, +n: Nat, +acc: +List<U32>) -> Result<&2, &2, McFragmentsError, McCut>:
  match rest:
    case Nil{}:
      split_end(n, acc)
    case +h <> +t:
      match n:
        case 0n:
          Done{McCut{Bytes.reverse(acc), h <> t}}
        case 1n+p:
          split_go(t, p, h <> acc)

def split_or_fail(+n: Nat, +bs: +List<U32>) -> Result<&2, &2, McFragmentsError, McCut>:
  split_go(bs, n, Nil{})

def u64_of_maybe(m: Maybe<U64.U64>) -> Result<&2, &2, McFragmentsError, McU64>:
  match m:
    case Some{v}:
      Done{McU64{v, Cursor.Cursor{Nil{}}}}
    case None{}:
      Fail{TruncatedPayload{}}

def u64_of_words(+w: +List<U32>) -> Result<&2, &2, McFragmentsError, McU64>:
  m = U64.from_be_bytes(w)
  u64_of_maybe(m)

def u64_of_m(m: Maybe<+List<U32>>) -> Result<&2, &2, McFragmentsError, McU64>:
  match m:
    case Some{+w}:
      u64_of_words(w)
    case None{}:
      Fail{TruncatedPayload{}}

def u64_lo(v: U64.U64) -> U32:
  match v:
    case U64.U64{lo, hi}:
      lo

def u64_hi(v: U64.U64) -> U32:
  match v:
    case U64.U64{lo, hi}:
      hi

def u64_cap_lo(+v: U64.U64, +cap: U32) -> Bool:
  andb(U32.is_eq(u64_hi(v), 0), U32.is_lt(u64_lo(v), cap))

def u32_cut_go(+w: +List<U32>) -> Maybe<U32>:
  match w:
    case [b0, b1, b2, b3]:
      Some{(b0 * 16777216 + b1 * 65536 + b2 * 256 + b3 : U32)}
    case _:
      None{}

def u32_of_maybe(m: Maybe<U32>) -> Result<&2, &2, McFragmentsError, U32>:
  match m:
    case Some{v}:
      Done{v}
    case None{}:
      Fail{TruncatedPayload{}}

def u32_of_words(+w: +List<U32>) -> Result<&2, &2, McFragmentsError, U32>:
  m = u32_cut_go(w)
  u32_of_maybe(m)

def u32_of_m(m: Maybe<+List<U32>>) -> Result<&2, &2, McFragmentsError, U32>:
  match m:
    case Some{+w}:
      u32_of_words(w)
    case None{}:
      Fail{TruncatedPayload{}}

def u64_of_list(m: Maybe<+List<U32>>) -> Result<&2, &2, McFragmentsError, McU64>:
  u64_of_m(m)

# --------------------------------------------------------------------------
# BRC-131 BlockAnnounce (MsgType 0x01) bounded payload parser
# --------------------------------------------------------------------------

def block_bump_exact_go(ok: Bool) -> Result<&2, &2, McFragmentsError, Bool>:
  match ok:
    case True{}:
      Done{True{}}
    case False{}:
      Fail{BadBumpLen{}}

def block_bump_exact(+bump_nat: Nat, +r7: +List<U32>) -> Result<&2, &2, McFragmentsError, Bool>:
  +left = List.length(&2, U32, r7)
  block_bump_exact_go(Nat.is_eq(left, bump_nat))

def block_bump_gate(ok: Bool, +r7: +List<U32>, +bump_nat: Nat) -> Result<&2, &2, McFragmentsError, Bool>:
  match ok:
    case True{}:
      block_bump_exact(bump_nat, r7)
    case False{}:
      Fail{ResourceLimitExceeded{}}

def block_bumplen_go(r: Result<&2, &2, McFragmentsError, McU64>, +r7: +List<U32>) -> Result<&2, &2, McFragmentsError, Bool>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ru64}:
      match ru64:
        case McU64{+value, _}:
          block_bump_gate(u64_cap_lo(value, 16777216), r7, U32.to_nat(u64_lo(value)))

def block_bumplen(r: Result<&2, &2, McFragmentsError, McCut>) -> Result<&2, &2, McFragmentsError, Bool>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{cut}:
      match cut:
        case McCut{+head, +r7}:
          block_bumplen_go(u64_of_list(take_nat(8n, head)), r7)

def block_height_go(r: Result<&2, &2, McFragmentsError, McCut>) -> Result<&2, &2, McFragmentsError, Bool>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{cut}:
      match cut:
        case McCut{_, +r6}:
          block_bumplen(split_or_fail(8n, r6))

def block_height(+rest: +List<U32>) -> Result<&2, &2, McFragmentsError, Bool>:
  block_height_go(split_or_fail(8n, rest))

def raw_coinbase_parse_go(m: Maybe<TxBytes.TransactionPrefix>) -> Result<&2, &2, McFragmentsError, Bool>:
  match m:
    case None{}:
      Fail{BadCoinbase{}}
    case Some{pair}:
      match pair:
        case TxBytes.TransactionPrefix{_, +rest}:
          block_height(rest)

def raw_coinbase_parse(+bs: +List<U32>) -> Result<&2, &2, McFragmentsError, Bool>:
  raw_coinbase_parse_go(TxBytes.parse_prefix(bs))

def block_subtrees_go(r: Result<&2, &2, McFragmentsError, McCut>) -> Result<&2, &2, McFragmentsError, Bool>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{cut}:
      match cut:
        case McCut{_, +rest}:
          raw_coinbase_parse(rest)

def block_subtrees(rest: +List<U32>, span: Nat) -> Result<&2, &2, McFragmentsError, Bool>:
  block_subtrees_go(split_or_fail(span, rest))

def block_cap_gate(ok: Bool, +r4: +List<U32>, +m_nat: Nat) -> Result<&2, &2, McFragmentsError, Bool>:
  match ok:
    case True{}:
      block_subtrees(r4, Nat.mul(m_nat, 32n))
    case False{}:
      Fail{ResourceLimitExceeded{}}

def parse_block_announce_cap(r: Result<&2, &2, McFragmentsError, McU64>, +r4: +List<U32>) -> Result<&2, &2, McFragmentsError, Bool>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ru64}:
      match ru64:
        case McU64{+value, _}:
          block_cap_gate(u64_cap_lo(value, 2097152), r4, U32.to_nat(u64_lo(value)))

# --------------------------------------------------------------------------
# BRC-132 subtree data shared payload parser
# --------------------------------------------------------------------------

def parse_block_announce_subtrees(r: Result<&2, &2, McFragmentsError, McCut>) -> Result<&2, &2, McFragmentsError, Bool>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{cut}:
      match cut:
        case McCut{+head, +r4}:
          parse_block_announce_cap(u64_of_list(take_nat(8n, head)), r4)

def parse_block_announce_size(r: Result<&2, &2, McFragmentsError, McCut>) -> Result<&2, &2, McFragmentsError, Bool>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{cut}:
      match cut:
        case McCut{_, +r3}:
          parse_block_announce_subtrees(split_or_fail(8n, r3))

def parse_block_announce_counts(r: Result<&2, &2, McFragmentsError, McCut>) -> Result<&2, &2, McFragmentsError, Bool>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{cut}:
      match cut:
        case McCut{_, +r2}:
          parse_block_announce_size(split_or_fail(8n, r2))

def parse_block_announce_header(r: Result<&2, &2, McFragmentsError, McCut>) -> Result<&2, &2, McFragmentsError, Bool>:
  match r:
    case Done{cut}:
      match cut:
        case McCut{_, +r1}:
          parse_block_announce_counts(split_or_fail(8n, r1))
    case Fail{e}:
      Fail{e}

def parse_block_announce_bytes(ok: Bool, +payload: +List<U32>) -> Result<&2, &2, McFragmentsError, Bool>:
  match ok:
    case True{}:
      parse_block_announce_header(split_or_fail(80n, payload))
    case False{}:
      Fail{InvalidByteDomain{}}

def parse_block_announce(+payload: +List<U32>) -> Result<&2, &2, McFragmentsError, Bool>:
  parse_block_announce_bytes(Validated.bytes_ok(payload), payload)

def parse_subtree_end(nil_rest: Bool) -> Result<&2, &2, McFragmentsError, Bool>:
  match nil_rest:
    case True{}:
      Done{True{}}
    case False{}:
      Fail{BadConflictCount{}}

# ==============================================================================
# Decisions (fixture-facing). Every decision is a pure function of the supplied
# bytes; nothing here proves delivery, existence, inclusion or authenticity.
# ==============================================================================

def parse_subtree_conflicts_go(r: Result<&2, &2, McFragmentsError, McCut>) -> Result<&2, &2, McFragmentsError, Bool>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{cut}:
      match cut:
        case McCut{_, +r6}:
          parse_subtree_end(is_zero_nat(List.length(&2, U32, r6)))

def parse_subtree_conflicts(+r5: +List<U32>, +span: Nat) -> Result<&2, &2, McFragmentsError, Bool>:
  parse_subtree_conflicts_go(split_or_fail(span, r5))

def parse_subtree_conflictcount_cap(ok: Bool, +value: U64.U64, +r5: +List<U32>) -> Result<&2, &2, McFragmentsError, Bool>:
  match ok:
    case True{}:
      parse_subtree_conflicts(r5, Nat.mul(U32.to_nat(u64_lo(value)), 32n))
    case False{}:
      Fail{ResourceLimitExceeded{}}

def parse_subtree_conflictcount_go(r: Result<&2, &2, McFragmentsError, McU64>, +r5: +List<U32>) -> Result<&2, &2, McFragmentsError, Bool>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ru64}:
      match ru64:
        case McU64{+value, _}:
          parse_subtree_conflictcount_cap(u64_cap_lo(value, 2097152), value, r5)

def parse_subtree_conflictcount(r: Result<&2, &2, McFragmentsError, McCut>) -> Result<&2, &2, McFragmentsError, Bool>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{cut}:
      match cut:
        case McCut{+head, +r5}:
          parse_subtree_conflictcount_go(u64_of_list(take_nat(8n, head)), r5)

def parse_subtree_nodes_go(r: Result<&2, &2, McFragmentsError, McCut>) -> Result<&2, &2, McFragmentsError, Bool>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{cut}:
      match cut:
        case McCut{_, +r4}:
          parse_subtree_conflictcount(split_or_fail(8n, r4))

def parse_subtree_nodes(+r3: +List<U32>, +span: Nat) -> Result<&2, &2, McFragmentsError, Bool>:
  parse_subtree_nodes_go(split_or_fail(span, r3))

def parse_subtree_nodecount_cap(ok: Bool, +value: U64.U64, +r3: +List<U32>, +node_size: Nat) -> Result<&2, &2, McFragmentsError, Bool>:
  match ok:
    case True{}:
      parse_subtree_nodes(r3, Nat.mul(U32.to_nat(u64_lo(value)), node_size))
    case False{}:
      Fail{ResourceLimitExceeded{}}

def parse_subtree_nodecount_go(r: Result<&2, &2, McFragmentsError, McU64>, +r3: +List<U32>, +node_size: Nat) -> Result<&2, &2, McFragmentsError, Bool>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ru64}:
      match ru64:
        case McU64{+value, _}:
          parse_subtree_nodecount_cap(u64_cap_lo(value, 2097152), value, r3, node_size)

def parse_subtree_nodecount(r: Result<&2, &2, McFragmentsError, McCut>, +node_size: Nat) -> Result<&2, &2, McFragmentsError, Bool>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{cut}:
      match cut:
        case McCut{+head, +r3}:
          parse_subtree_nodecount_go(u64_of_list(take_nat(8n, head)), r3, node_size)

def parse_subtree_sizebytes(r: Result<&2, &2, McFragmentsError, McCut>, +node_size: Nat) -> Result<&2, &2, McFragmentsError, Bool>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{cut}:
      match cut:
        case McCut{_, +r2}:
          parse_subtree_nodecount(split_or_fail(8n, r2), node_size)

def parse_subtree_payload_head(r: Result<&2, &2, McFragmentsError, McCut>, +node_size: Nat) -> Result<&2, &2, McFragmentsError, Bool>:
  match r:
    case Done{cut}:
      match cut:
        case McCut{_, +r1}:
          parse_subtree_sizebytes(split_or_fail(8n, r1), node_size)
    case Fail{e}:
      Fail{e}

def parse_subtree_payload_bytes(ok: Bool, +payload: +List<U32>, +node_size: Nat) -> Result<&2, &2, McFragmentsError, Bool>:
  match ok:
    case True{}:
      parse_subtree_payload_head(split_or_fail(8n, payload), node_size)
    case False{}:
      Fail{InvalidByteDomain{}}

def parse_subtree_payload(+payload: +List<U32>, +node_size: Nat) -> Result<&2, &2, McFragmentsError, Bool>:
  parse_subtree_payload_bytes(Validated.bytes_ok(payload), payload, node_size)

def mc130_frag_done(r: Result<&2, &2, McFragmentsError, Fragment>) -> String:
  match r:
    case Fail{e}:
      mc_fragments_error_tag(e)
    case Done{_}:
      "accepted"

def mc130_frag_decision(+bs: +List<U32>) -> String:
  mc130_frag_done(parse_fragment(bs))

def mc131_announce_parse(r: Result<&2, &2, McFragmentsError, Bool>) -> String:
  match r:
    case Fail{e}:
      mc_fragments_error_tag(e)
    case Done{_}:
      "accepted"

def mc131_coinbase_check(r: Result<&2, &2, TBytes.TxWireError, TBytes.TransactionBytes>) -> String:
  match r:
    case Fail{e}:
      "rejected:payload"
    case Done{_}:
      "accepted"

def mc131_payload_pick_coinbase(is_two: Bool, +payload: +List<U32>) -> String:
  match is_two:
    case True{}:
      mc131_coinbase_check(TBytes.deserialize_checked(payload))
    case False{}:
      "rejected:msg-type"

def mc131_payload_pick_go(is_one: Bool, +msg_type: U32, +payload: +List<U32>) -> String:
  match is_one:
    case True{}:
      mc131_announce_parse(parse_block_announce(payload))
    case False{}:
      mc131_payload_pick_coinbase(U32.is_eq(msg_type, 2), payload)

def mc131_payload_pick(+msg_type: U32, +payload: +List<U32>) -> String:
  mc131_payload_pick_go(U32.is_eq(msg_type, 1), msg_type, payload)

def mc131_block_announce_done(r: Result<&2, &2, McFragmentsError, BlockFrame>) -> String:
  match r:
    case Fail{e}:
      mc_fragments_error_tag(e)
    case Done{fr}:
      match fr:
        case BlockFrame{+msg_type, _, +payload}:
          mc131_payload_pick(msg_type, payload)

def mc131_block_announce_decision(+bs: +List<U32>) -> String:
  mc131_block_announce_done(parse_block_frame(bs))

def mc132_parse(r: Result<&2, &2, McFragmentsError, Bool>) -> String:
  match r:
    case Fail{e}:
      mc_fragments_error_tag(e)
    case Done{_}:
      "accepted"

def mc132_payload_pick_full(is_two: Bool, +payload: +List<U32>) -> String:
  match is_two:
    case True{}:
      mc132_parse(parse_subtree_payload(payload, 48n))
    case False{}:
      "rejected:msg-type"

def mc132_payload_pick_go(is_one: Bool, +msg_type: U32, +payload: +List<U32>) -> String:
  match is_one:
    case True{}:
      mc132_parse(parse_subtree_payload(payload, 32n))
    case False{}:
      mc132_payload_pick_full(U32.is_eq(msg_type, 2), payload)

def mc132_payload_pick(+msg_type: U32, +payload: +List<U32>) -> String:
  mc132_payload_pick_go(U32.is_eq(msg_type, 1), msg_type, payload)

def mc132_subtree_done(r: Result<&2, &2, McFragmentsError, SubtreeFrame>) -> String:
  match r:
    case Fail{e}:
      mc_fragments_error_tag(e)
    case Done{fr}:
      match fr:
        case SubtreeFrame{+msg_type, _, +payload}:
          mc132_payload_pick(msg_type, payload)

def mc132_subtree_data_decision(+bs: +List<U32>) -> String:
  mc132_subtree_done(parse_subtree_frame(bs))

# ==============================================================================
# Checked pure verification (BRC-130 reassembly, BRC-131 block + BUMP, BRC-132 Merkle + sums)
# ==============================================================================

type FragmentFull is Data:
  FragmentFull{msg_type: U32, content_id: +List<U32>, orig_frame_ver: U32, frag_index: U32, frag_total: U32, orig_payload_len: U32, payload_len: U32, payload: +List<U32>}

def ffull_degen_gate(eq: Bool, +msg_type: U32, +cid: +List<U32>, +orig_frame_ver: U32, +frag_index: U32, +frag_total: U32, +orig_payload_len: U32, +payload_len: U32, +payload: +List<U32>) -> Result<&2, &2, McFragmentsError, FragmentFull>:
  match eq:
    case True{}:
      Done{FragmentFull{msg_type, cid, orig_frame_ver, frag_index, frag_total, orig_payload_len, payload_len, payload}}
    case False{}:
      Fail{BadPayloadLen{}}

def ffull_end_go(is_one: Bool, +msg_type: U32, +cid: +List<U32>, +orig_frame_ver: U32, +frag_index: U32, +frag_total: U32, +orig_payload_len: U32, +payload_len: U32, +payload: +List<U32>) -> Result<&2, &2, McFragmentsError, FragmentFull>:
  match is_one:
    case True{}:
      ffull_degen_gate(U32.is_eq(orig_payload_len, payload_len), msg_type, cid, orig_frame_ver, frag_index, frag_total, orig_payload_len, payload_len, payload)
    case False{}:
      Done{FragmentFull{msg_type, cid, orig_frame_ver, frag_index, frag_total, orig_payload_len, payload_len, payload}}

def ffull_payload_go(r: Result<&2, &2, McFragmentsError, McBytes32>, +msg_type: U32, +cid: +List<U32>, +orig_frame_ver: U32, +frag_index: U32, +frag_total: U32, +orig_payload_len: U32, +payload_len: U32) -> Result<&2, &2, McFragmentsError, FragmentFull>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McBytes32{+payload, _}}:
      ffull_end_go(U32.is_eq(frag_total, 1), msg_type, cid, orig_frame_ver, frag_index, frag_total, orig_payload_len, payload_len, payload)

def ffull_res_gate(ok: Bool, rest: Cursor.Cursor, +msg_type: U32, +cid: +List<U32>, +orig_frame_ver: U32, +frag_index: U32, +frag_total: U32, +orig_payload_len: U32, +payload_len: U32) -> Result<&2, &2, McFragmentsError, FragmentFull>:
  match ok:
    case True{}:
      ffull_payload_go(read_payload(payload_len, rest), msg_type, cid, orig_frame_ver, frag_index, frag_total, orig_payload_len, payload_len)
    case False{}:
      Fail{BadReserved{}}

def ffull_res_go(r: Result<&2, &2, McFragmentsError, McBytes32>, +msg_type: U32, +cid: +List<U32>, +orig_frame_ver: U32, +frag_index: U32, +frag_total: U32, +orig_payload_len: U32, +payload_len: U32) -> Result<&2, &2, McFragmentsError, FragmentFull>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McBytes32{+bytes, rest}}:
      ffull_res_gate(bytes_all_zero(bytes), rest, msg_type, cid, orig_frame_ver, frag_index, frag_total, orig_payload_len, payload_len)

def ffull_origver_gate(ok: Bool, +orig_frame_ver: U32, rest: Cursor.Cursor, +msg_type: U32, +cid: +List<U32>, +frag_index: U32, +frag_total: U32, +orig_payload_len: U32, +payload_len: U32) -> Result<&2, &2, McFragmentsError, FragmentFull>:
  match ok:
    case True{}:
      ffull_res_go(read_exact(rest, 3), msg_type, cid, orig_frame_ver, frag_index, frag_total, orig_payload_len, payload_len)
    case False{}:
      Fail{BadOrigFrameVer{}}

def ffull_origver_go(r: Result<&2, &2, McFragmentsError, McByte>, +msg_type: U32, +cid: +List<U32>, +frag_index: U32, +frag_total: U32, +orig_payload_len: U32, +payload_len: U32) -> Result<&2, &2, McFragmentsError, FragmentFull>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McByte{+value, rest}}:
      ffull_origver_gate(orig_frame_ver_ok(value), value, rest, msg_type, cid, frag_index, frag_total, orig_payload_len, payload_len)

def ffull_idx_gate(ok: Bool, +msg_type: U32, +cid: +List<U32>, +frag_index: U32, +frag_total: U32, +orig_payload_len: U32, +payload_len: U32, rest: Cursor.Cursor) -> Result<&2, &2, McFragmentsError, FragmentFull>:
  match ok:
    case True{}:
      ffull_origver_go(read_byte_res(rest), msg_type, cid, frag_index, frag_total, orig_payload_len, payload_len)
    case False{}:
      Fail{BadFragIndex{}}

def ffull_tot_gate(ok: Bool, +msg_type: U32, +cid: +List<U32>, +frag_index: U32, +frag_total: U32, +orig_payload_len: U32, +payload_len: U32, rest: Cursor.Cursor) -> Result<&2, &2, McFragmentsError, FragmentFull>:
  match ok:
    case True{}:
      ffull_idx_gate(U32.is_lt(frag_index, frag_total), msg_type, cid, frag_index, frag_total, orig_payload_len, payload_len, rest)
    case False{}:
      Fail{BadFragTotal{}}

def ffull_tot_go(r: Result<&2, &2, McFragmentsError, McU16>, +msg_type: U32, +cid: +List<U32>, +frag_index: U32, +orig_payload_len: U32, +payload_len: U32) -> Result<&2, &2, McFragmentsError, FragmentFull>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McU16{+value, rest}}:
      ffull_tot_gate(U32.is_lt(0, value), msg_type, cid, frag_index, value, orig_payload_len, payload_len, rest)

def ffull_idx_go(r: Result<&2, &2, McFragmentsError, McU16>, +msg_type: U32, +cid: +List<U32>, +orig_payload_len: U32, +payload_len: U32) -> Result<&2, &2, McFragmentsError, FragmentFull>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McU16{+value, rest}}:
      ffull_tot_go(read_u16_be(rest), msg_type, cid, value, orig_payload_len, payload_len)

def ffull_origlen_gate(ok: Bool, +msg_type: U32, +cid: +List<U32>, +orig_payload_len: U32, +payload_len: U32, rest: Cursor.Cursor) -> Result<&2, &2, McFragmentsError, FragmentFull>:
  match ok:
    case True{}:
      ffull_idx_go(read_u16_be(rest), msg_type, cid, orig_payload_len, payload_len)
    case False{}:
      Fail{BadPayloadLen{}}

def ffull_origlen_go(r: Result<&2, &2, McFragmentsError, McU32>, +msg_type: U32, +cid: +List<U32>, +payload_len: U32) -> Result<&2, &2, McFragmentsError, FragmentFull>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McU32{+value, rest}}:
      ffull_origlen_gate(u32_gate_positive(value), msg_type, cid, value, payload_len, rest)

def ffull_paylen_go(r: Result<&2, &2, McFragmentsError, McU32>, +msg_type: U32, +cid: +List<U32>) -> Result<&2, &2, McFragmentsError, FragmentFull>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McU32{+value, rest}}:
      ffull_origlen_go(read_u32_be(rest), msg_type, cid, value)

def ffull_subtree_go(r: Result<&2, &2, McFragmentsError, McBytes32>, +msg_type: U32, +cid: +List<U32>) -> Result<&2, &2, McFragmentsError, FragmentFull>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      ffull_paylen_go(read_u32_be(rest_of32(rb)), msg_type, cid)

def ffull_common_go(r: Result<&2, &2, McFragmentsError, CommonFirst>, +msg_type: U32) -> Result<&2, &2, McFragmentsError, FragmentFull>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{CommonFirst{+a32, _, _, rest1}}:
      ffull_subtree_go(read_32(rest1), msg_type, a32)

def ffull_msgtype_gate(ok: Bool, +msg_type: U32, rest: Cursor.Cursor) -> Result<&2, &2, McFragmentsError, FragmentFull>:
  match ok:
    case True{}:
      ffull_common_go(common_first3(rest), msg_type)
    case False{}:
      Fail{BadMsgType{}}

def ffull_msgtype_go(r: Result<&2, &2, McFragmentsError, McByte>) -> Result<&2, &2, McFragmentsError, FragmentFull>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McByte{+value, rest}}:
      ffull_msgtype_gate(frag_msgtype_ok(value), value, rest)

def ffull_ver_gate(ok: Bool, rest: Cursor.Cursor) -> Result<&2, &2, McFragmentsError, FragmentFull>:
  match ok:
    case True{}:
      ffull_msgtype_go(read_byte_res(rest))
    case False{}:
      Fail{BadFrameVersion{}}

def ffull_ver_go(r: Result<&2, &2, McFragmentsError, McByte>) -> Result<&2, &2, McFragmentsError, FragmentFull>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McByte{+value, rest}}:
      ffull_ver_gate(U32.is_eq(value, 3), rest)

def ffull_pre(r: Result<&2, &2, McFragmentsError, McPreamble>) -> Result<&2, &2, McFragmentsError, FragmentFull>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McPreamble{_, rest}}:
      ffull_ver_go(read_byte_res(rest))

def ffull_cur(r: Result<&2, &2, McFragmentsError, Cursor.Cursor>) -> Result<&2, &2, McFragmentsError, FragmentFull>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{c0}:
      ffull_pre(preamble(c0))

def parse_fragment_full(+bs: +List<U32>) -> Result<&2, &2, McFragmentsError, FragmentFull>:
  ffull_cur(cursor_of(bs))

type ParseFragsPend is Data:
  PFragNext{xs: +List<+List<U32>>}
  PFragRes{r: Result<&2, &2, McFragmentsError, FragmentFull>, rest: +List<+List<U32>>}

def parse_all_frags_go(fuel: Nat, pend: ParseFragsPend, +acc: +List<FragmentFull>) -> Result<&2, &2, McFragmentsError, +List<FragmentFull>>:
  match fuel:
    case 0n:
      Fail{ResourceLimitExceeded{}}
    case 1n+q:
      match pend:
        case PFragNext{xs}:
          match xs:
            case Nil{}:
              Done{acc}
            case +h <> +t:
              parse_all_frags_go(q, PFragRes{parse_fragment_full(h), t}, acc)
        case PFragRes{r, rest}:
          match r:
            case Fail{e}:
              Fail{e}
            case Done{f}:
              parse_all_frags_go(q, PFragNext{rest}, f <> acc)

def frag_matches_meta(+f: FragmentFull, +msg_type: U32, +cid: +List<U32>, +orig_ver: U32, +orig_len: U32, +total: U32) -> Bool:
  match f:
    case FragmentFull{+mt, +c, +ov, _, +ft, +ol, _, _}:
      andb(U32.is_eq(mt, msg_type),
        andb(bytes_eq(c, cid),
          andb(U32.is_eq(ov, orig_ver),
            andb(U32.is_eq(ol, orig_len), U32.is_eq(ft, total)))))

def frags_meta_ok(+fs: +List<FragmentFull>, +msg_type: U32, +cid: +List<U32>, +orig_ver: U32, +orig_len: U32, +total: U32) -> Bool:
  match fs:
    case Nil{}:
      True{}
    case +f <> +rest:
      andb(frag_matches_meta(f, msg_type, cid, orig_ver, orig_len, total),
        frags_meta_ok(rest, msg_type, cid, orig_ver, orig_len, total))

type FindFragRes is Data:
  FoundNone{}
  FoundOne{payload: +List<U32>}
  FoundDup{}

def find_frag_merge(hit: Bool, +payload: +List<U32>, prev: FindFragRes) -> FindFragRes:
  match hit:
    case False{}:
      prev
    case True{}:
      match prev:
        case FoundNone{}:
          FoundOne{payload}
        case FoundOne{_}:
          FoundDup{}
        case FoundDup{}:
          FoundDup{}

def find_frag_idx(+fs: +List<FragmentFull>, +idx: U32, acc: FindFragRes) -> FindFragRes:
  match fs:
    case Nil{}:
      acc
    case FragmentFull{_, _, _, +fi, _, _, _, +pl} <> +rest:
      find_frag_idx(rest, idx, find_frag_merge(U32.is_eq(fi, idx), pl, acc))

type CollectFragsPend is Data:
  CFragStep{rem: Nat, +idx: U32}
  CFragHit{res: FindFragRes, rem: Nat, +idx: U32}

def collect_frags_go(fuel: Nat, pend: CollectFragsPend, +fs: +List<FragmentFull>, +acc: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match fuel:
    case 0n:
      Fail{ResourceLimitExceeded{}}
    case 1n+q:
      match pend:
        case CFragStep{rem, +idx}:
          match rem:
            case 0n:
              Done{acc}
            case 1n+p:
              collect_frags_go(q, CFragHit{find_frag_idx(fs, idx, FoundNone{}), p, idx}, fs, acc)
        case CFragHit{res, rem, +idx}:
          match res:
            case FoundNone{}:
              Fail{IncompleteFragments{}}
            case FoundDup{}:
              Fail{DuplicateFragment{}}
            case FoundOne{+pl}:
              collect_frags_go(q, CFragStep{rem, (idx + 1 : U32)}, fs, List.append(&2, U32, acc, pl))

def reassemble_hash_needed(+orig_ver: U32) -> Bool:
  or_bool(U32.is_eq(orig_ver, 0), or_bool(U32.is_eq(orig_ver, 2), U32.is_eq(orig_ver, 9)))

def reassemble_hash_gate(eq: Bool, +out: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match eq:
    case True{}:
      Done{out}
    case False{}:
      Fail{HashMismatch{}}

def reassemble_hash_check(need_hash: Bool, +cid: +List<U32>, +out: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match need_hash:
    case True{}:
      reassemble_hash_gate(bytes_eq(Hash.hash256(out), cid), out)
    case False{}:
      Done{out}

def reassemble_len_gate(len_ok: Bool, +orig_ver: U32, +cid: +List<U32>, +out: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match len_ok:
    case True{}:
      reassemble_hash_check(reassemble_hash_needed(orig_ver), cid, out)
    case False{}:
      Fail{BadPayloadLen{}}

def reassemble_collected(r: Result<&2, &2, McFragmentsError, +List<U32>>, +orig_ver: U32, +orig_len: U32, +cid: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+out}:
      reassemble_len_gate(Nat.is_eq(List.length(&2, U32, out), U32.to_nat(orig_len)), orig_ver, cid, out)

def reassemble_count_gate(cnt_ok: Bool, +orig_ver: U32, +orig_len: U32, +total: U32, +cid: +List<U32>, +fs: +List<FragmentFull>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match cnt_ok:
    case True{}:
      +tn = U32.to_nat(total)
      +cfuel = Nat.add(Nat.mul(tn, 3n), 4n)
      reassemble_collected(collect_frags_go(cfuel, CFragStep{tn, 0}, fs, Nil{}), orig_ver, orig_len, cid)
    case False{}:
      Fail{IncompleteFragments{}}

def reassemble_meta_gate(meta_ok: Bool, +orig_ver: U32, +orig_len: U32, +total: U32, +cid: +List<U32>, +fs: +List<FragmentFull>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match meta_ok:
    case True{}:
      reassemble_count_gate(Nat.is_eq(List.length(&2, FragmentFull, fs), U32.to_nat(total)), orig_ver, orig_len, total, cid, fs)
    case False{}:
      Fail{InconsistentFragment{}}

def reassemble_parsed(r: Result<&2, &2, McFragmentsError, +List<FragmentFull>>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+fs}:
      match fs:
        case Nil{}:
          Fail{IncompleteFragments{}}
        case FragmentFull{+mt, +cid, +ov, _, +ft, +ol, _, _} <> _:
          reassemble_meta_gate(frags_meta_ok(fs, mt, cid, ov, ol, ft), ov, ol, ft, cid, fs)

def reassemble_mc130_fragments(+frags: +List<+List<U32>>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  +fn = List.length(&2, +List<U32>, frags)
  +pfuel = Nat.add(Nat.mul(fn, 3n), 4n)
  reassemble_parsed(parse_all_frags_go(pfuel, PFragNext{frags}, Nil{}))

# BRC-131 verified block announcement (header hash, optional PoW, coinbase + BUMP verification)

def mc131_u64_eq(+a: U64.U64, +b: U64.U64) -> Bool:
  match a:
    case U64.U64{+alo, +ahi}:
      match b:
        case U64.U64{+blo, +bhi}:
          andb(U32.is_eq(alo, blo), U32.is_eq(ahi, bhi))

def bump_level0_has_txid(+leaves: +List<BumpWire.Leaf>, +cb_txid: +List<U32>) -> Bool:
  match leaves:
    case Nil{}:
      False{}
    case BumpWire.Leaf{+off, +flags, +h} <> +rest:
      +hit = andb(U64.is_zero(off), andb(U32.is_eq(flags, 2), bytes_eq(h, cb_txid)))
      or_bool(hit, bump_level0_has_txid(rest, cb_txid))

def bump_marks_coinbase(b: BumpWire.Bump, +cb_txid: +List<U32>) -> Bool:
  match b:
    case BumpWire.Bump{_, _, +levels}:
      match levels:
        case Nil{}:
          False{}
        case +lvl0 <> _:
          bump_level0_has_txid(lvl0, cb_txid)

def mc131_bump_merkle_gate(ok: Bool, +cid: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match ok:
    case True{}:
      Done{cid}
    case False{}:
      Fail{MerkleMismatch{}}

def mc131_bump_validated(r: Result<&2, &2, BumpValidate.BumpValidateError, BumpValidate.ValidateOk>, +bump: BumpWire.Bump, +height: U64.U64, +mroot: +List<U32>, +cb_txid: +List<U32>, +cid: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match r:
    case Fail{_}:
      Fail{BadBump{}}
    case Done{BumpValidate.ValidateOk{+bh, _, +root}}:
      +ok = andb(mc131_u64_eq(bh, height), andb(bytes_eq(root, mroot), bump_marks_coinbase(bump, cb_txid)))
      mc131_bump_merkle_gate(ok, cid)

def mc131_bump_parsed(r: Result<&2, &2, BumpWire.BumpError, BumpWire.Bump>, +height: U64.U64, +mroot: +List<U32>, +cb_txid: +List<U32>, +cid: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match r:
    case Fail{_}:
      Fail{BadBump{}}
    case Done{+bump}:
      mc131_bump_validated(BumpValidate.validate_bump(bump), bump, height, mroot, cb_txid, cid)

def mc131_bump_nonempty(is_zero: Bool, +bump_bytes: +List<U32>, +height: U64.U64, +mroot: +List<U32>, +cb_txid: +List<U32>, +cid: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match is_zero:
    case True{}:
      Done{cid}
    case False{}:
      mc131_bump_parsed(BumpWire.parse_bump(bump_bytes), height, mroot, cb_txid, cid)

def mc131_bump_exact_go(ok: Bool, +bump_nat: Nat, +r7: +List<U32>, +height: U64.U64, +mroot: +List<U32>, +cb_txid: +List<U32>, +cid: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match ok:
    case True{}:
      mc131_bump_nonempty(Nat.is_eq(bump_nat, 0n), r7, height, mroot, cb_txid, cid)
    case False{}:
      Fail{BadBumpLen{}}

def mc131_bump_gate(ok: Bool, +r7: +List<U32>, +bump_nat: Nat, +height: U64.U64, +mroot: +List<U32>, +cb_txid: +List<U32>, +cid: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match ok:
    case True{}:
      mc131_bump_exact_go(Nat.is_eq(List.length(&2, U32, r7), bump_nat), bump_nat, r7, height, mroot, cb_txid, cid)
    case False{}:
      Fail{ResourceLimitExceeded{}}

def mc131_bumplen_go(r: Result<&2, &2, McFragmentsError, McU64>, +r7: +List<U32>, +height: U64.U64, +mroot: +List<U32>, +cb_txid: +List<U32>, +cid: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McU64{+value, _}}:
      mc131_bump_gate(u64_cap_lo(value, 16777216), r7, U32.to_nat(u64_lo(value)), height, mroot, cb_txid, cid)

def mc131_bumplen(r: Result<&2, &2, McFragmentsError, McCut>, +height: U64.U64, +mroot: +List<U32>, +cb_txid: +List<U32>, +cid: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McCut{+head, +r7}}:
      mc131_bumplen_go(u64_of_list(take_nat(8n, head)), r7, height, mroot, cb_txid, cid)

def mc131_height_u64(r: Result<&2, &2, McFragmentsError, McU64>, +r6: +List<U32>, +mroot: +List<U32>, +cb_txid: +List<U32>, +cid: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McU64{+height, _}}:
      mc131_bumplen(split_or_fail(8n, r6), height, mroot, cb_txid, cid)

def mc131_height_cut(r: Result<&2, &2, McFragmentsError, McCut>, +mroot: +List<U32>, +cb_txid: +List<U32>, +cid: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McCut{+head, +r6}}:
      mc131_height_u64(u64_of_list(take_nat(8n, head)), r6, mroot, cb_txid, cid)

def mc131_cb_go(m: Maybe<TxBytes.TransactionPrefix>, +mroot: +List<U32>, +cid: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match m:
    case None{}:
      Fail{BadCoinbase{}}
    case Some{TxBytes.TransactionPrefix{+cb_tx, +rest}}:
      mc131_height_cut(split_or_fail(8n, rest), mroot, TxBytes.txid(cb_tx), cid)

def mc131_subtrees_cut(r: Result<&2, &2, McFragmentsError, McCut>, +mroot: +List<U32>, +cid: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McCut{_, +rest}}:
      mc131_cb_go(TxBytes.parse_prefix(rest), mroot, cid)

def mc131_subtrees_cap(ok: Bool, +r4: +List<U32>, +m_nat: Nat, +mroot: +List<U32>, +cid: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match ok:
    case True{}:
      mc131_subtrees_cut(split_or_fail(Nat.mul(m_nat, 32n), r4), mroot, cid)
    case False{}:
      Fail{ResourceLimitExceeded{}}

def mc131_subtrees_u64(r: Result<&2, &2, McFragmentsError, McU64>, +r4: +List<U32>, +mroot: +List<U32>, +cid: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McU64{+value, _}}:
      mc131_subtrees_cap(u64_cap_lo(value, 2097152), r4, U32.to_nat(u64_lo(value)), mroot, cid)

def mc131_subtrees_len(r: Result<&2, &2, McFragmentsError, McCut>, +mroot: +List<U32>, +cid: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McCut{+head, +r4}}:
      mc131_subtrees_u64(u64_of_list(take_nat(8n, head)), r4, mroot, cid)

def mc131_size_cut(r: Result<&2, &2, McFragmentsError, McCut>, +mroot: +List<U32>, +cid: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McCut{_, +r3}}:
      mc131_subtrees_len(split_or_fail(8n, r3), mroot, cid)

def mc131_txcount_cut(r: Result<&2, &2, McFragmentsError, McCut>, +mroot: +List<U32>, +cid: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McCut{_, +r2}}:
      mc131_size_cut(split_or_fail(8n, r2), mroot, cid)

def hdr_merkle_root(+h: Spv.BlockHeader) -> +List<U32>:
  match h:
    case Spv.BlockHeader{_, _, +mroot, _, _, _}:
      mroot

def mc131_pow_res(r: Result<&2, &2, Spv.SpvError, Unit>, +r1: +List<U32>, +mroot: +List<U32>, +cid: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match r:
    case Done{_}:
      mc131_txcount_cut(split_or_fail(8n, r1), mroot, cid)
    case Fail{_}:
      Fail{InsufficientWork{}}

def mc131_pow_check(+check_pow: Bool, +hdr: Spv.BlockHeader, +r1: +List<U32>, +cid: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match check_pow:
    case True{}:
      mc131_pow_res(Spv.check_header_pow(hdr), r1, hdr_merkle_root(hdr), cid)
    case False{}:
      mc131_txcount_cut(split_or_fail(8n, r1), hdr_merkle_root(hdr), cid)

def mc131_hdr_hash_gate(eq: Bool, +check_pow: Bool, +hdr: Spv.BlockHeader, +r1: +List<U32>, +cid: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match eq:
    case True{}:
      mc131_pow_check(check_pow, hdr, r1, cid)
    case False{}:
      Fail{HashMismatch{}}

def mc131_hdr_parsed(r: Result<&2, &2, Spv.SpvError, Spv.BlockHeader>, +r1: +List<U32>, +cid: +List<U32>, +check_pow: Bool) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match r:
    case Fail{_}:
      Fail{TruncatedPayload{}}
    case Done{+hdr}:
      mc131_hdr_hash_gate(bytes_eq(cid, Spv.header_id(hdr)), check_pow, hdr, r1, cid)

def mc131_hdr_cut(r: Result<&2, &2, McFragmentsError, McCut>, +cid: +List<U32>, +check_pow: Bool) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McCut{+hdr80, +r1}}:
      mc131_hdr_parsed(Spv.parse_header(hdr80), r1, cid, check_pow)

def mc131_legacy_cb_hash(eq: Bool, +cid: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match eq:
    case True{}:
      Done{cid}
    case False{}:
      Fail{HashMismatch{}}

def mc131_legacy_cb_tx(r: Result<&2, &2, TBytes.TxWireError, TBytes.TransactionBytes>, +cid: +List<U32>, +payload: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match r:
    case Fail{_}:
      Fail{BadCoinbase{}}
    case Done{_}:
      mc131_legacy_cb_hash(bytes_eq(cid, Hash.hash256(payload)), cid)

def mc131_verify_pick2(is_two: Bool, +cid: +List<U32>, +payload: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match is_two:
    case True{}:
      mc131_legacy_cb_tx(TBytes.deserialize_checked(payload), cid, payload)
    case False{}:
      Fail{BadMsgType{}}

def mc131_verify_pick1(is_one: Bool, +msg_type: U32, +cid: +List<U32>, +payload: +List<U32>, +check_pow: Bool) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match is_one:
    case True{}:
      mc131_hdr_cut(split_or_fail(80n, payload), cid, check_pow)
    case False{}:
      mc131_verify_pick2(U32.is_eq(msg_type, 2), cid, payload)

def mc131_verify_frame(r: Result<&2, &2, McFragmentsError, BlockFrame>, +check_pow: Bool) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{BlockFrame{+mt, +cid, +payload}}:
      mc131_verify_pick1(U32.is_eq(mt, 1), mt, cid, payload, check_pow)

def verify_mc131_block_announce(+bs: +List<U32>, +check_pow: Bool) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  mc131_verify_frame(parse_block_frame(bs), check_pow)

# BRC-132 verified subtree data frame (recomputed double-SHA256 Merkle root + FullNodes totals)

type SubtreeNodesOut is Data:
  SubtreeNodesOut{hashes: +List<+List<U32>>, fee_sum: U64.U64, size_sum: U64.U64, rest: +List<U32>}

def u64_add_check(r: Result<&2, &2, U64.AmountError, U64.U64>) -> Result<&2, &2, McFragmentsError, U64.U64>:
  match r:
    case Done{v}:
      Done{v}
    case Fail{_}:
      Fail{TotalsMismatch{}}

type ExtractHashPend is Data:
  EHStart{rem: Nat, bs: +List<U32>}
  EHCut{r: Result<&2, &2, McFragmentsError, McCut>, rem: Nat}

def extract_hashes_go(fuel: Nat, pend: ExtractHashPend, +acc: +List<+List<U32>>) -> Result<&2, &2, McFragmentsError, SubtreeNodesOut>:
  match fuel:
    case 0n:
      Fail{ResourceLimitExceeded{}}
    case 1n+q:
      match pend:
        case EHStart{rem, +bs}:
          match rem:
            case 0n:
              Done{SubtreeNodesOut{acc, U64.U64{0, 0}, U64.U64{0, 0}, bs}}
            case 1n+p:
              extract_hashes_go(q, EHCut{split_or_fail(32n, bs), p}, acc)
        case EHCut{r, rem}:
          match r:
            case Fail{e}:
              Fail{e}
            case Done{McCut{+h32, +rest}}:
              extract_hashes_go(q, EHStart{rem, rest}, List.append(&2, +List<U32>, acc, [h32]))

type FullNodeItem is Data:
  FullNodeItem{hash: +List<U32>, fee: U64.U64, size: U64.U64, rest: +List<U32>}

def parse_one_full_sz_u64(r: Result<&2, &2, McFragmentsError, McU64>, +h32: +List<U32>, +fee: U64.U64, +rest: +List<U32>) -> Result<&2, &2, McFragmentsError, FullNodeItem>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McU64{+sz, _}}:
      Done{FullNodeItem{h32, fee, sz, rest}}

def parse_one_full_sz(r: Result<&2, &2, McFragmentsError, McCut>, +h32: +List<U32>, +fee: U64.U64) -> Result<&2, &2, McFragmentsError, FullNodeItem>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McCut{+sz8, +rest}}:
      parse_one_full_sz_u64(u64_of_list(take_nat(8n, sz8)), h32, fee, rest)

def parse_one_full_fee_u64(r: Result<&2, &2, McFragmentsError, McU64>, +h32: +List<U32>, +r1: +List<U32>) -> Result<&2, &2, McFragmentsError, FullNodeItem>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McU64{+fee, _}}:
      parse_one_full_sz(split_or_fail(8n, r1), h32, fee)

def parse_one_full_fee(r: Result<&2, &2, McFragmentsError, McCut>, +h32: +List<U32>) -> Result<&2, &2, McFragmentsError, FullNodeItem>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McCut{+fee8, +r1}}:
      parse_one_full_fee_u64(u64_of_list(take_nat(8n, fee8)), h32, r1)

def parse_one_full_hash(r: Result<&2, &2, McFragmentsError, McCut>) -> Result<&2, &2, McFragmentsError, FullNodeItem>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McCut{+h32, +r0}}:
      parse_one_full_fee(split_or_fail(8n, r0), h32)

def parse_one_full_node(+bs: +List<U32>) -> Result<&2, &2, McFragmentsError, FullNodeItem>:
  parse_one_full_hash(split_or_fail(32n, bs))

type ExtractFullPend is Data:
  EFStart{rem: Nat, bs: +List<U32>}
  EFNode{r: Result<&2, &2, McFragmentsError, FullNodeItem>, rem: Nat}
  EFSum{rf: Result<&2, &2, McFragmentsError, U64.U64>, rs: Result<&2, &2, McFragmentsError, U64.U64>, rem: Nat, rest: +List<U32>}

def extract_full_go(fuel: Nat, pend: ExtractFullPend, +acc: +List<+List<U32>>, +fsum: U64.U64, +ssum: U64.U64) -> Result<&2, &2, McFragmentsError, SubtreeNodesOut>:
  match fuel:
    case 0n:
      Fail{ResourceLimitExceeded{}}
    case 1n+q:
      match pend:
        case EFStart{rem, +bs}:
          match rem:
            case 0n:
              Done{SubtreeNodesOut{acc, fsum, ssum, bs}}
            case 1n+p:
              extract_full_go(q, EFNode{parse_one_full_node(bs), p}, acc, fsum, ssum)
        case EFNode{r, rem}:
          match r:
            case Fail{e}:
              Fail{e}
            case Done{FullNodeItem{+h32, +fee, +sz, +rest}}:
              extract_full_go(q, EFSum{u64_add_check(U64.add(fsum, fee)), u64_add_check(U64.add(ssum, sz)), rem, rest}, List.append(&2, +List<U32>, acc, [h32]), fsum, ssum)
        case EFSum{rf, rs, rem, +rest}:
          match rf:
            case Fail{e}:
              Fail{e}
            case Done{+nfsum}:
              match rs:
                case Fail{e}:
                  Fail{e}
                case Done{+nssum}:
                  extract_full_go(q, EFStart{rem, rest}, acc, nfsum, nssum)

def mc132_root_gate(ok: Bool, +sid: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match ok:
    case True{}:
      Done{sid}
    case False{}:
      Fail{MerkleMismatch{}}

def mc132_tree_root(m: Maybe<Tree.MerkleTree>, +sid: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match m:
    case None{}:
      mc132_root_gate(bytes_all_zero(sid), sid)
    case Some{tree}:
      mc132_root_gate(bytes_eq(Tree.root(tree), sid), sid)

def mc132_verify_end(nil_rest: Bool, +hashes: +List<+List<U32>>, +sid: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match nil_rest:
    case True{}:
      mc132_tree_root(Tree.tree_from_txids(hashes), sid)
    case False{}:
      Fail{BadConflictCount{}}

def mc132_is_nil(xs: +List<U32>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case _:
      False{}

def mc132_conflicts_cut(r: Result<&2, &2, McFragmentsError, McCut>, +hashes: +List<+List<U32>>, +sid: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McCut{_, +rest}}:
      mc132_verify_end(mc132_is_nil(rest), hashes, sid)

def mc132_conflicts_cap(ok: Bool, +c_nat: Nat, +r5: +List<U32>, +hashes: +List<+List<U32>>, +sid: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match ok:
    case True{}:
      mc132_conflicts_cut(split_or_fail(Nat.mul(c_nat, 32n), r5), hashes, sid)
    case False{}:
      Fail{ResourceLimitExceeded{}}

def mc132_conflicts_u64(r: Result<&2, &2, McFragmentsError, McU64>, +r5: +List<U32>, +hashes: +List<+List<U32>>, +sid: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McU64{+value, _}}:
      mc132_conflicts_cap(u64_cap_lo(value, 2097152), U32.to_nat(u64_lo(value)), r5, hashes, sid)

def mc132_conflicts_len(r: Result<&2, &2, McFragmentsError, McCut>, +hashes: +List<+List<U32>>, +sid: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McCut{+head, +r5}}:
      mc132_conflicts_u64(u64_of_list(take_nat(8n, head)), r5, hashes, sid)

def mc132_totals_gate(ok: Bool, +rest: +List<U32>, +hashes: +List<+List<U32>>, +sid: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match ok:
    case True{}:
      mc132_conflicts_len(split_or_fail(8n, rest), hashes, sid)
    case False{}:
      Fail{TotalsMismatch{}}

def mc132_nodes_done(r: Result<&2, &2, McFragmentsError, SubtreeNodesOut>, +is_full: Bool, +total_fees: U64.U64, +total_size: U64.U64, +sid: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{SubtreeNodesOut{+hashes, +fsum, +ssum, +rest}}:
      match is_full:
        case False{}:
          mc132_conflicts_len(split_or_fail(8n, rest), hashes, sid)
        case True{}:
          mc132_totals_gate(andb(mc131_u64_eq(fsum, total_fees), mc131_u64_eq(ssum, total_size)), rest, hashes, sid)

def mc132_extract_pick(+is_full: Bool, +n_nat: Nat, +r3: +List<U32>, +total_fees: U64.U64, +total_size: U64.U64, +sid: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match is_full:
    case False{}:
      +hfuel = Nat.add(Nat.mul(n_nat, 3n), 4n)
      mc132_nodes_done(extract_hashes_go(hfuel, EHStart{n_nat, r3}, Nil{}), False{}, total_fees, total_size, sid)
    case True{}:
      +ffuel = Nat.add(Nat.mul(n_nat, 4n), 4n)
      mc132_nodes_done(extract_full_go(ffuel, EFStart{n_nat, r3}, Nil{}, U64.U64{0, 0}, U64.U64{0, 0}), True{}, total_fees, total_size, sid)

def mc132_nc_cap(ok: Bool, +n_nat: Nat, +r3: +List<U32>, +is_full: Bool, +total_fees: U64.U64, +total_size: U64.U64, +sid: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match ok:
    case True{}:
      mc132_extract_pick(is_full, n_nat, r3, total_fees, total_size, sid)
    case False{}:
      Fail{ResourceLimitExceeded{}}

def mc132_nc_u64(r: Result<&2, &2, McFragmentsError, McU64>, +r3: +List<U32>, +is_full: Bool, +total_fees: U64.U64, +total_size: U64.U64, +sid: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McU64{+value, _}}:
      mc132_nc_cap(u64_cap_lo(value, 2097152), U32.to_nat(u64_lo(value)), r3, is_full, total_fees, total_size, sid)

def mc132_nc_cut(r: Result<&2, &2, McFragmentsError, McCut>, +is_full: Bool, +total_fees: U64.U64, +total_size: U64.U64, +sid: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McCut{+head, +r3}}:
      mc132_nc_u64(u64_of_list(take_nat(8n, head)), r3, is_full, total_fees, total_size, sid)

def mc132_tsize_u64(r: Result<&2, &2, McFragmentsError, McU64>, +r2: +List<U32>, +is_full: Bool, +total_fees: U64.U64, +sid: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McU64{+total_size, _}}:
      mc132_nc_cut(split_or_fail(8n, r2), is_full, total_fees, total_size, sid)

def mc132_tsize_cut(r: Result<&2, &2, McFragmentsError, McCut>, +is_full: Bool, +total_fees: U64.U64, +sid: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McCut{+head, +r2}}:
      mc132_tsize_u64(u64_of_list(take_nat(8n, head)), r2, is_full, total_fees, sid)

def mc132_tfees_u64(r: Result<&2, &2, McFragmentsError, McU64>, +r1: +List<U32>, +is_full: Bool, +sid: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McU64{+total_fees, _}}:
      mc132_tsize_cut(split_or_fail(8n, r1), is_full, total_fees, sid)

def mc132_tfees_cut(r: Result<&2, &2, McFragmentsError, McCut>, +is_full: Bool, +sid: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McCut{+head, +r1}}:
      mc132_tfees_u64(u64_of_list(take_nat(8n, head)), r1, is_full, sid)

def mc132_verify_pick2(is_two: Bool, +payload: +List<U32>, +sid: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match is_two:
    case True{}:
      mc132_tfees_cut(split_or_fail(8n, payload), True{}, sid)
    case False{}:
      Fail{BadMsgType{}}

def mc132_verify_pick1(is_one: Bool, +msg_type: U32, +payload: +List<U32>, +sid: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match is_one:
    case True{}:
      mc132_tfees_cut(split_or_fail(8n, payload), False{}, sid)
    case False{}:
      mc132_verify_pick2(U32.is_eq(msg_type, 2), payload, sid)

def mc132_verify_frame(r: Result<&2, &2, McFragmentsError, SubtreeFrame>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{SubtreeFrame{+mt, +sid, +payload}}:
      mc132_verify_pick1(U32.is_eq(mt, 1), mt, payload, sid)

def verify_mc132_subtree_frame(+bs: +List<U32>) -> Result<&2, &2, McFragmentsError, +List<U32>>:
  mc132_verify_frame(parse_subtree_frame(bs))
