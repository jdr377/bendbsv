import Base
import ../primitives/cursor.bend as Cursor
import ../primitives/hash.bend as Hash
import ../primitives/validated.bend as Validated
import ../merkle/spv.bend as Spv
import ../transactions/tx_bytes.bend as TBytes

# ==============================================================================
# BRC-133 / BRC-134 / BRC-135 multicast anchor, coinbase and block-header frames
# (bsv-plan-cat-multicast-anchors)
# References: ReferenceRepos/BRCs/transactions/0133.md (BRC-133, Multicast
#             Coinbase Transaction Frame Format — deprecated, retained)
#             ReferenceRepos/BRCs/transactions/0134.md (BRC-134, Multicast
#             Anchor Transaction Frame Format)
#             ReferenceRepos/BRCs/transactions/0135.md (BRC-135, Multicast
#             Block Header Frame Format — datagram + bare stream forms)
#
# WHAT THIS MODULE IS
#   * BRC-134 anchor frame (FrameVer 0x06, 92-byte header): checked magic,
#     FrameVersion discriminant, Reserved byte 0x00, LayoutPad32 all zeros,
#     TxID (32B, internal byte order, carried opaque), HashKey / SeqNum
#     width-checked, PayloadLen > 0, and a raw serialised anchor transaction
#     payload parsed through the checked transaction boundary
#     (TBytes.deserialize_checked: exact consumption demanded).
#   * BRC-133 coinbase-carriage profile (FrameVer 0x04, MsgType 0x02,
#     deprecated and retained): the BRC-131 layout with LayoutPad32 all
#     zeros; payload parsed through the same checked transaction boundary.
#     The standalone form is never produced by current implementations and is
#     dropped by the default block-control gate; it is retained for decode
#     and for a future re-split design (BRC-133 status note).
#   * BRC-135 block-header frame (FrameVer 0x07, 92-byte header, datagram
#     form): Reserved byte 0x00 (no message subtypes), LayoutPad32 all
#     zeros, PayloadLen MUST be exactly 80, payload MUST be exactly the
#     80-byte block header (BlockHash bytes 8-39 carried opaque; header
#     Version/PrevBlockHash/MerkleRoot/Timestamp/Bits/Nonce carried as
#     opaque bytes — LE fields are never range-checked, and no chain rules
#     are applied).
#   * BRC-135 bare stream form (no frame): a single-class byte stream
#     carrying nothing but 80-byte headers; validated only for total length
#     (a positive multiple of 80 bytes). Chain validation (PrevBlockHash
#     chaining, identification, SPV proofs) is consumer duty and is NOT
#     performed here.
#   * Content-commitment checks exposed as SEPARATE decisions, never as
#     framing gates: mc134_txid_decision (TxID == SHA256d(payload)),
#     mc133_coinbase_id_decision (ContentID == SHA256d(payload)),
#     mc135_blockhash_decision (BlockHash == SHA256d(80-byte header)).
#     Comparison is byte-list equality on the internal (non-reversed) byte
#     order; a reversed digest does not commit.
#   * HashKey == 0 / SeqNum == 0 are unset stamps, not errors.
#
# WHAT THIS MODULE IS NOT
#   * No proof-of-work validation, no chain-state validation, no Merkle
#     recomputation, no covenant checks, no block-assembly. Parsed frames
#     are inputs to separate verification.
#   * No SHA256d is recomputed at the framing layer; hash decisions are
#     opt-in checks over datagram bytes only.
#   * No HashKey/SeqNum derivation, stamping, gap tracking, NACK recovery,
#     retransmission or group addressing (FF0E::B:FFFE, FF3E::B:FFFE,
#     egress 0xFFFA) — all host/adapter duties.
# ==============================================================================

# A closed failure family for the anchors boundary.

type McAnchorsError is Data:
  BadMagic{}
  BadFrameVersion{}
  BadMsgType{}
  BadReserved{}
  TruncatedHeader{}
  TruncatedPayload{}
  BadPayloadLen{}
  BadTransaction{}
  ResourceLimitExceeded{}
  InvalidByteDomain{}
  HashMismatch{}
  InsufficientWork{}
  BrokenChainLink{}

type McByte is Data:
  McByte{value: U32, rest: Cursor.Cursor}

type McBytes32 is Data:
  McBytes32{bytes: +List<U32>, rest: Cursor.Cursor}

type McU32 is Data:
  McU32{value: U32, rest: Cursor.Cursor}

type McPreamble is Data:
  McPreamble{rest: Cursor.Cursor}

type CommonRest is Data:
  CommonRest{a32: +List<U32>, rest: Cursor.Cursor}

type AnchorFrame is Data:
  AnchorFrame{a32: +List<U32>}

type AnchorRaw is Data:
  AnchorRaw{a32: +List<U32>, payload: +List<U32>}

type CoinbaseFrame is Data:
  CoinbaseFrame{a32: +List<U32>}

type CoinbaseRaw is Data:
  CoinbaseRaw{a32: +List<U32>, payload: +List<U32>}

type BlockHeaderFrame is Data:
  BlockHeaderFrame{a32: +List<U32>, payload: +List<U32>}

def mc_anchors_error_tag(e: McAnchorsError) -> String:
  match e:
    case BadMagic{}:
      "rejected:magic"
    case BadFrameVersion{}:
      "rejected:frame-version"
    case BadMsgType{}:
      "rejected:msg-type"
    case BadReserved{}:
      "rejected:reserved"
    case TruncatedHeader{}:
      "rejected:truncated"
    case TruncatedPayload{}:
      "rejected:payload-length"
    case BadPayloadLen{}:
      "rejected:payload-length"
    case BadTransaction{}:
      "rejected:payload"
    case ResourceLimitExceeded{}:
      "rejected:resource-limit"
    case InvalidByteDomain{}:
      "rejected:byte-domain"
    case HashMismatch{}:
      "rejected:hash-mismatch"
    case InsufficientWork{}:
      "rejected:pow"
    case BrokenChainLink{}:
      "rejected:chain-link"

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

def bytes_all_zero_go(+bs: +List<U32>, acc: Bool) -> Bool:
  match bs:
    case Nil{}:
      acc
    case +x <> +rest:
      bytes_all_zero_go(rest, andb(acc, U32.is_eq(x, 0)))

def bytes_all_zero(+bs: +List<U32>) -> Bool:
  bytes_all_zero_go(bs, True{})

def skip_nat(+n: Nat, +xs: +List<U32>) -> Maybe<+List<U32>>:
  match n:
    case 0n:
      Some{xs}
    case 1n+p:
      match xs:
        case +_h <> +t:
          skip_nat(p, t)
        case Nil{}:
          None{}

def cursor_of_some(m: Maybe<Cursor.Cursor>) -> Result<&2, &2, McAnchorsError, Cursor.Cursor>:
  match m:
    case Some{c}:
      Done{c}
    case None{}:
      Fail{InvalidByteDomain{}}

def cursor_of(+bs: +List<U32>) -> Result<&2, &2, McAnchorsError, Cursor.Cursor>:
  cursor_of_some(Cursor.new_cursor(bs))

# --------------------------------------------------------------------------
# Checked reads (BE widths for header fields; every failure typed McAnchorsError)
# --------------------------------------------------------------------------

def read_header_exact_go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Result<&2, &2, McAnchorsError, Cursor.CursorExact>:
  match r:
    case Done{rec}:
      Done{rec}
    case Fail{Cursor.UnexpectedEof{}}:
      Fail{TruncatedHeader{}}
    case Fail{Cursor.BadByte{}}:
      Fail{TruncatedHeader{}}
    case Fail{Cursor.ResourceLimit{}}:
      Fail{ResourceLimitExceeded{}}

def read_header_exact(+n: U32, c: Cursor.Cursor) -> Result<&2, &2, McAnchorsError, Cursor.CursorExact>:
  read_header_exact_go(Cursor.read_exact(65536, n, c))

def read_payload_exact_go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Result<&2, &2, McAnchorsError, Cursor.CursorExact>:
  match r:
    case Done{rec}:
      Done{rec}
    case Fail{Cursor.UnexpectedEof{}}:
      Fail{TruncatedPayload{}}
    case Fail{Cursor.BadByte{}}:
      Fail{TruncatedPayload{}}
    case Fail{Cursor.ResourceLimit{}}:
      Fail{ResourceLimitExceeded{}}

def read_payload_exact(+n: U32, c: Cursor.Cursor) -> Result<&2, &2, McAnchorsError, Cursor.CursorExact>:
  read_payload_exact_go(Cursor.read_exact(134217728, n, c))

def read_byte_res_go(r: Result<&2, &2, McAnchorsError, Cursor.CursorExact>) -> Result<&2, &2, McAnchorsError, McByte>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      match rec:
        case Cursor.CursorExact{+bytes, rest}:
          match bytes:
            case [b0]:
              Done{McByte{b0, rest}}
            case _:
              Fail{TruncatedHeader{}}

def read_byte_res(c: Cursor.Cursor) -> Result<&2, &2, McAnchorsError, McByte>:
  read_byte_res_go(read_header_exact(1, c))

def read_u32_be_go(rec: Cursor.CursorExact) -> Result<&2, &2, McAnchorsError, McU32>:
  match rec:
    case Cursor.CursorExact{+bytes, rest}:
      match bytes:
        case [b0, b1, b2, b3]:
          Done{McU32{(b0 * 16777216 + b1 * 65536 + b2 * 256 + b3 : U32), rest}}
        case _:
          Fail{TruncatedHeader{}}

def read_u32_be_res(r: Result<&2, &2, McAnchorsError, Cursor.CursorExact>) -> Result<&2, &2, McAnchorsError, McU32>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      read_u32_be_go(rec)

def read_u32_be(c: Cursor.Cursor) -> Result<&2, &2, McAnchorsError, McU32>:
  read_u32_be_res(read_header_exact(4, c))

def read_32_go(r: Result<&2, &2, McAnchorsError, Cursor.CursorExact>) -> Result<&2, &2, McAnchorsError, McBytes32>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      match rec:
        case Cursor.CursorExact{+bytes, rest}:
          Done{McBytes32{bytes, rest}}

def read_32(c: Cursor.Cursor) -> Result<&2, &2, McAnchorsError, McBytes32>:
  read_32_go(read_header_exact(32, c))

def read_payload_go(r: Result<&2, &2, McAnchorsError, Cursor.CursorExact>) -> Result<&2, &2, McAnchorsError, McBytes32>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      match rec:
        case Cursor.CursorExact{+bytes, rest}:
          Done{McBytes32{bytes, rest}}

def read_payload(+n: U32, c: Cursor.Cursor) -> Result<&2, &2, McAnchorsError, McBytes32>:
  read_payload_go(read_payload_exact(n, c))

def u32_gate_positive(+v: U32) -> Bool:
  U32.is_lt(0, v)

def block_header_payload_len_ok(+v: U32) -> Bool:
  U32.is_eq(v, 80)

def reserved_byte_ok(+v: U32) -> Bool:
  U32.is_eq(v, 0)

def preamble_proto(r: Result<&2, &2, McAnchorsError, Cursor.CursorExact>) -> Result<&2, &2, McAnchorsError, McPreamble>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      match rec:
        case Cursor.CursorExact{_, rest}:
          Done{McPreamble{rest}}

def preamble_magic_check(ok: Bool, rest: Cursor.Cursor) -> Result<&2, &2, McAnchorsError, McPreamble>:
  match ok:
    case True{}:
      preamble_proto(read_header_exact(2, rest))
    case False{}:
      Fail{BadMagic{}}

def preamble_go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Result<&2, &2, McAnchorsError, McPreamble>:
  match r:
    case Done{rec}:
      match rec:
        case Cursor.CursorExact{+bytes, rest}:
          preamble_magic_check(bytes_eq(bytes, [227, 225, 243, 232]), rest)
    case Fail{Cursor.UnexpectedEof{}}:
      Fail{TruncatedHeader{}}
    case Fail{Cursor.BadByte{}}:
      Fail{TruncatedHeader{}}
    case Fail{Cursor.ResourceLimit{}}:
      Fail{ResourceLimitExceeded{}}

def preamble(c: Cursor.Cursor) -> Result<&2, &2, McAnchorsError, McPreamble>:
  preamble_go(Cursor.read_exact(65536, 4, c))

def coinbase_msgtype_ok(+v: U32) -> Bool:
  U32.is_eq(v, 2)

# --------------------------------------------------------------------------
# Shared preamble (magic gate; proto ver informational) and common fields
# --------------------------------------------------------------------------

def common_pad_gate(ok: Bool, +a32: +List<U32>, rest: Cursor.Cursor) -> Result<&2, &2, McAnchorsError, CommonRest>:
  match ok:
    case True{}:
      Done{CommonRest{a32, rest}}
    case False{}:
      Fail{BadReserved{}}

def common_pad(r: Result<&2, &2, McAnchorsError, McBytes32>, +a32: +List<U32>) -> Result<&2, &2, McAnchorsError, CommonRest>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      match rb:
        case McBytes32{+pad, rest}:
          common_pad_gate(bytes_all_zero(pad), a32, rest)

def common_seqnum(r: Result<&2, &2, McAnchorsError, Cursor.CursorExact>, +a32: +List<U32>) -> Result<&2, &2, McAnchorsError, CommonRest>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      match rec:
        case Cursor.CursorExact{_, rest}:
          common_pad(read_32(rest), a32)

def common_hashkey(r: Result<&2, &2, McAnchorsError, Cursor.CursorExact>, +a32: +List<U32>) -> Result<&2, &2, McAnchorsError, CommonRest>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      match rec:
        case Cursor.CursorExact{_, rest}:
          common_seqnum(read_header_exact(8, rest), a32)

def common_a32(r: Result<&2, &2, McAnchorsError, McBytes32>) -> Result<&2, &2, McAnchorsError, CommonRest>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      match rb:
        case McBytes32{+a32, rest}:
          common_hashkey(read_header_exact(8, rest), a32)

def common_rest(c: Cursor.Cursor) -> Result<&2, &2, McAnchorsError, CommonRest>:
  common_a32(read_32(c))

# ==============================================================================
# BRC-134 — anchor frame (FrameVer 0x06, 92-byte header)
# ==============================================================================

def anchor_raw_end(r: Result<&2, &2, McAnchorsError, McBytes32>, +a32: +List<U32>) -> Result<&2, &2, McAnchorsError, AnchorRaw>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rp}:
      match rp:
        case McBytes32{+payload, _}:
          Done{AnchorRaw{a32, payload}}

def anchor_paylen_gate(ok: Bool, +payload_len: U32, rest: Cursor.Cursor, +a32: +List<U32>) -> Result<&2, &2, McAnchorsError, AnchorRaw>:
  match ok:
    case True{}:
      anchor_raw_end(read_payload(payload_len, rest), a32)
    case False{}:
      Fail{BadPayloadLen{}}

def anchor_paylen_go(r: Result<&2, &2, McAnchorsError, McU32>, +a32: +List<U32>) -> Result<&2, &2, McAnchorsError, AnchorRaw>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ru}:
      match ru:
        case McU32{+value, rest}:
          anchor_paylen_gate(u32_gate_positive(value), value, rest, a32)

def anchor_paylen(rest: Cursor.Cursor, +a32: +List<U32>) -> Result<&2, &2, McAnchorsError, AnchorRaw>:
  anchor_paylen_go(read_u32_be(rest), a32)

def anchor_after_common(r: Result<&2, &2, McAnchorsError, CommonRest>) -> Result<&2, &2, McAnchorsError, AnchorRaw>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{cr}:
      match cr:
        case CommonRest{+a32, rest}:
          anchor_paylen(rest, a32)

def anchor_b7_go(ok: Bool, rest: Cursor.Cursor) -> Result<&2, &2, McAnchorsError, AnchorRaw>:
  match ok:
    case True{}:
      anchor_after_common(common_rest(rest))
    case False{}:
      Fail{BadReserved{}}

def anchor_b7(r: Result<&2, &2, McAnchorsError, McByte>) -> Result<&2, &2, McAnchorsError, AnchorRaw>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      match rb:
        case McByte{+value, rest}:
          anchor_b7_go(reserved_byte_ok(value), rest)

def anchor_ver_go(is_anchor: Bool, rest: Cursor.Cursor) -> Result<&2, &2, McAnchorsError, AnchorRaw>:
  match is_anchor:
    case True{}:
      anchor_b7(read_byte_res(rest))
    case False{}:
      Fail{BadFrameVersion{}}

def anchor_ver(r: Result<&2, &2, McAnchorsError, McByte>) -> Result<&2, &2, McAnchorsError, AnchorRaw>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      match rb:
        case McByte{+value, rest}:
          anchor_ver_go(U32.is_eq(value, 6), rest)

def parse_anchor_frame_pre(r: Result<&2, &2, McAnchorsError, McPreamble>) -> Result<&2, &2, McAnchorsError, AnchorRaw>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{p}:
      match p:
        case McPreamble{rest}:
          anchor_ver(read_byte_res(rest))

def parse_anchor_frame_go(r: Result<&2, &2, McAnchorsError, Cursor.Cursor>) -> Result<&2, &2, McAnchorsError, AnchorRaw>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{c0}:
      parse_anchor_frame_pre(preamble(c0))

def parse_anchor_frame(+bs: +List<U32>) -> Result<&2, &2, McAnchorsError, AnchorRaw>:
  parse_anchor_frame_go(cursor_of(bs))

# ==============================================================================
# BRC-133 — coinbase carriage profile (FrameVer 0x04, MsgType 0x02; deprecated, retained)
# ==============================================================================

def coinbase_raw_end(r: Result<&2, &2, McAnchorsError, McBytes32>, +a32: +List<U32>) -> Result<&2, &2, McAnchorsError, CoinbaseRaw>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rp}:
      match rp:
        case McBytes32{+payload, _}:
          Done{CoinbaseRaw{a32, payload}}

def coinbase_paylen_gate(ok: Bool, +payload_len: U32, rest: Cursor.Cursor, +a32: +List<U32>) -> Result<&2, &2, McAnchorsError, CoinbaseRaw>:
  match ok:
    case True{}:
      coinbase_raw_end(read_payload(payload_len, rest), a32)
    case False{}:
      Fail{BadPayloadLen{}}

def coinbase_paylen_go(r: Result<&2, &2, McAnchorsError, McU32>, +a32: +List<U32>) -> Result<&2, &2, McAnchorsError, CoinbaseRaw>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ru}:
      match ru:
        case McU32{+value, rest}:
          coinbase_paylen_gate(u32_gate_positive(value), value, rest, a32)

def coinbase_paylen(rest: Cursor.Cursor, +a32: +List<U32>) -> Result<&2, &2, McAnchorsError, CoinbaseRaw>:
  coinbase_paylen_go(read_u32_be(rest), a32)

def coinbase_after_common(r: Result<&2, &2, McAnchorsError, CommonRest>) -> Result<&2, &2, McAnchorsError, CoinbaseRaw>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{cr}:
      match cr:
        case CommonRest{+a32, rest}:
          coinbase_paylen(rest, a32)

def coinbase_b7_go(ok: Bool, rest: Cursor.Cursor) -> Result<&2, &2, McAnchorsError, CoinbaseRaw>:
  match ok:
    case True{}:
      coinbase_after_common(common_rest(rest))
    case False{}:
      Fail{BadMsgType{}}

def coinbase_b7(r: Result<&2, &2, McAnchorsError, McByte>) -> Result<&2, &2, McAnchorsError, CoinbaseRaw>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      match rb:
        case McByte{+value, rest}:
          coinbase_b7_go(coinbase_msgtype_ok(value), rest)

def coinbase_ver_go(is_coinbase: Bool, rest: Cursor.Cursor) -> Result<&2, &2, McAnchorsError, CoinbaseRaw>:
  match is_coinbase:
    case True{}:
      coinbase_b7(read_byte_res(rest))
    case False{}:
      Fail{BadFrameVersion{}}

def coinbase_ver(r: Result<&2, &2, McAnchorsError, McByte>) -> Result<&2, &2, McAnchorsError, CoinbaseRaw>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      match rb:
        case McByte{+value, rest}:
          coinbase_ver_go(U32.is_eq(value, 4), rest)

def parse_coinbase_frame_pre(r: Result<&2, &2, McAnchorsError, McPreamble>) -> Result<&2, &2, McAnchorsError, CoinbaseRaw>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{p}:
      match p:
        case McPreamble{rest}:
          coinbase_ver(read_byte_res(rest))

def parse_coinbase_frame_go(r: Result<&2, &2, McAnchorsError, Cursor.Cursor>) -> Result<&2, &2, McAnchorsError, CoinbaseRaw>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{c0}:
      parse_coinbase_frame_pre(preamble(c0))

def parse_coinbase_frame(+bs: +List<U32>) -> Result<&2, &2, McAnchorsError, CoinbaseRaw>:
  parse_coinbase_frame_go(cursor_of(bs))

# ==============================================================================
# BRC-135 — block-header frame (FrameVer 0x07, 92-byte header, datagram form)
# ==============================================================================

def bh_end(r: Result<&2, &2, McAnchorsError, McBytes32>, +a32: +List<U32>) -> Result<&2, &2, McAnchorsError, BlockHeaderFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rp}:
      match rp:
        case McBytes32{+payload, _}:
          Done{BlockHeaderFrame{a32, payload}}

def bh_paylen_gate(ok: Bool, rest: Cursor.Cursor, +a32: +List<U32>) -> Result<&2, &2, McAnchorsError, BlockHeaderFrame>:
  match ok:
    case True{}:
      bh_end(read_payload(80, rest), a32)
    case False{}:
      Fail{BadPayloadLen{}}

def bh_paylen_go(r: Result<&2, &2, McAnchorsError, McU32>, +a32: +List<U32>) -> Result<&2, &2, McAnchorsError, BlockHeaderFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ru}:
      match ru:
        case McU32{+value, rest}:
          bh_paylen_gate(block_header_payload_len_ok(value), rest, a32)

def bh_paylen(rest: Cursor.Cursor, +a32: +List<U32>) -> Result<&2, &2, McAnchorsError, BlockHeaderFrame>:
  bh_paylen_go(read_u32_be(rest), a32)

def bh_after_common(r: Result<&2, &2, McAnchorsError, CommonRest>) -> Result<&2, &2, McAnchorsError, BlockHeaderFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{cr}:
      match cr:
        case CommonRest{+a32, rest}:
          bh_paylen(rest, a32)

def bh_b7_go(ok: Bool, rest: Cursor.Cursor) -> Result<&2, &2, McAnchorsError, BlockHeaderFrame>:
  match ok:
    case True{}:
      bh_after_common(common_rest(rest))
    case False{}:
      Fail{BadReserved{}}

def bh_b7(r: Result<&2, &2, McAnchorsError, McByte>) -> Result<&2, &2, McAnchorsError, BlockHeaderFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      match rb:
        case McByte{+value, rest}:
          bh_b7_go(reserved_byte_ok(value), rest)

def bh_ver_go(is_bh: Bool, rest: Cursor.Cursor) -> Result<&2, &2, McAnchorsError, BlockHeaderFrame>:
  match is_bh:
    case True{}:
      bh_b7(read_byte_res(rest))
    case False{}:
      Fail{BadFrameVersion{}}

def bh_ver(r: Result<&2, &2, McAnchorsError, McByte>) -> Result<&2, &2, McAnchorsError, BlockHeaderFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      match rb:
        case McByte{+value, rest}:
          bh_ver_go(U32.is_eq(value, 7), rest)

def parse_block_header_pre(r: Result<&2, &2, McAnchorsError, McPreamble>) -> Result<&2, &2, McAnchorsError, BlockHeaderFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{p}:
      match p:
        case McPreamble{rest}:
          bh_ver(read_byte_res(rest))

def parse_block_header_go(r: Result<&2, &2, McAnchorsError, Cursor.Cursor>) -> Result<&2, &2, McAnchorsError, BlockHeaderFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{c0}:
      parse_block_header_pre(preamble(c0))

def parse_block_header(+bs: +List<U32>) -> Result<&2, &2, McAnchorsError, BlockHeaderFrame>:
  parse_block_header_go(cursor_of(bs))

# ==============================================================================
# BRC-135 — bare 80-byte header stream (no frame, no length prefix)
# ==============================================================================

def stream_go(fuel: Nat, pending: Maybe<+List<U32>>, +bs: +List<U32>) -> Bool:
  match fuel:
    case 0n:
      False{}
    case 1n+p:
      match pending:
        case Some{+t}:
          stream_go(p, None{}, t)
        case None{}:
          match bs:
            case Nil{}:
              True{}
            case _:
              stream_go(p, skip_nat(80n, bs), bs)

def stream_decision_go(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      "rejected:length"

def stream_bytes_gate(ok: Bool, +bs: +List<U32>) -> String:
  match ok:
    case True{}:
      +n = List.length(&2, U32, bs)
      stream_decision_go(stream_go(n, None{}, bs))
    case False{}:
      "rejected:byte-domain"

def mc135_stream_header_decision(+bs: +List<U32>) -> String:
  stream_bytes_gate(Validated.bytes_ok(bs), bs)

# ==============================================================================
# Decisions (fixture-facing). Every decision is a pure function of the supplied
# bytes; nothing here proves delivery, existence, inclusion or authenticity.
# ==============================================================================

def mc134_payload_checked(r: Result<&2, &2, TBytes.TxWireError, TBytes.TransactionBytes>) -> String:
  match r:
    case Fail{_}:
      "rejected:payload"
    case Done{_}:
      "accepted"

def mc134_anchor_done(r: Result<&2, &2, McAnchorsError, AnchorRaw>) -> String:
  match r:
    case Fail{e}:
      mc_anchors_error_tag(e)
    case Done{ar}:
      match ar:
        case AnchorRaw{_, +payload}:
          mc134_payload_checked(TBytes.deserialize_checked(payload))

def mc134_anchor_decision(+bs: +List<U32>) -> String:
  mc134_anchor_done(parse_anchor_frame(bs))

def id_verdict(eq: Bool) -> String:
  match eq:
    case True{}:
      "id-ok"
    case False{}:
      "id-mismatch"

def hash_verdict(eq: Bool) -> String:
  match eq:
    case True{}:
      "hash-ok"
    case False{}:
      "hash-mismatch"

def mc134_txid_done(r: Result<&2, &2, McAnchorsError, AnchorRaw>) -> String:
  match r:
    case Fail{e}:
      mc_anchors_error_tag(e)
    case Done{ar}:
      match ar:
        case AnchorRaw{+a32, +payload}:
          id_verdict(bytes_eq(a32, Hash.hash256(payload)))

def mc134_txid_decision(+bs: +List<U32>) -> String:
  mc134_txid_done(parse_anchor_frame(bs))

def mc133_payload_checked(r: Result<&2, &2, TBytes.TxWireError, TBytes.TransactionBytes>) -> String:
  match r:
    case Fail{_}:
      "rejected:payload"
    case Done{_}:
      "accepted"

def mc133_coinbase_done(r: Result<&2, &2, McAnchorsError, CoinbaseRaw>) -> String:
  match r:
    case Fail{e}:
      mc_anchors_error_tag(e)
    case Done{cr}:
      match cr:
        case CoinbaseRaw{_, +payload}:
          mc133_payload_checked(TBytes.deserialize_checked(payload))

def mc133_coinbase_decision(+bs: +List<U32>) -> String:
  mc133_coinbase_done(parse_coinbase_frame(bs))

def mc133_coinbase_id_done(r: Result<&2, &2, McAnchorsError, CoinbaseRaw>) -> String:
  match r:
    case Fail{e}:
      mc_anchors_error_tag(e)
    case Done{cr}:
      match cr:
        case CoinbaseRaw{+a32, +payload}:
          id_verdict(bytes_eq(a32, Hash.hash256(payload)))

def mc133_coinbase_id_decision(+bs: +List<U32>) -> String:
  mc133_coinbase_id_done(parse_coinbase_frame(bs))

def mc135_block_header_done(r: Result<&2, &2, McAnchorsError, BlockHeaderFrame>) -> String:
  match r:
    case Fail{e}:
      mc_anchors_error_tag(e)
    case Done{_}:
      "accepted"

def mc135_block_header_decision(+bs: +List<U32>) -> String:
  mc135_block_header_done(parse_block_header(bs))

def mc135_blockhash_done(r: Result<&2, &2, McAnchorsError, BlockHeaderFrame>) -> String:
  match r:
    case Fail{e}:
      mc_anchors_error_tag(e)
    case Done{fr}:
      match fr:
        case BlockHeaderFrame{+a32, +payload}:
          hash_verdict(bytes_eq(a32, Hash.hash256(payload)))

def mc135_blockhash_decision(+bs: +List<U32>) -> String:
  mc135_blockhash_done(parse_block_header(bs))

# ==============================================================================
# Checked cryptographic & header-chain verification (BRC-133 / BRC-134 / BRC-135)
# ==============================================================================

def verify_anchor_hash_gate(eq: Bool, +ar: AnchorRaw) -> Result<&2, &2, McAnchorsError, AnchorRaw>:
  match eq:
    case True{}:
      Done{ar}
    case False{}:
      Fail{HashMismatch{}}

def verify_anchor_tx(r: Result<&2, &2, TBytes.TxWireError, TBytes.TransactionBytes>, +a32: +List<U32>, +payload: +List<U32>) -> Result<&2, &2, McAnchorsError, AnchorRaw>:
  match r:
    case Fail{_}:
      Fail{BadTransaction{}}
    case Done{_}:
      verify_anchor_hash_gate(bytes_eq(a32, Hash.hash256(payload)), AnchorRaw{a32, payload})

def verify_anchor_parsed(r: Result<&2, &2, McAnchorsError, AnchorRaw>) -> Result<&2, &2, McAnchorsError, AnchorRaw>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ar}:
      match ar:
        case AnchorRaw{+a32, +payload}:
          verify_anchor_tx(TBytes.deserialize_checked(payload), a32, payload)

def verify_anchor_frame(+bs: +List<U32>) -> Result<&2, &2, McAnchorsError, AnchorRaw>:
  verify_anchor_parsed(parse_anchor_frame(bs))

def verify_coinbase_hash_gate(eq: Bool, +cr: CoinbaseRaw) -> Result<&2, &2, McAnchorsError, CoinbaseRaw>:
  match eq:
    case True{}:
      Done{cr}
    case False{}:
      Fail{HashMismatch{}}

def verify_coinbase_tx(r: Result<&2, &2, TBytes.TxWireError, TBytes.TransactionBytes>, +a32: +List<U32>, +payload: +List<U32>) -> Result<&2, &2, McAnchorsError, CoinbaseRaw>:
  match r:
    case Fail{_}:
      Fail{BadTransaction{}}
    case Done{_}:
      verify_coinbase_hash_gate(bytes_eq(a32, Hash.hash256(payload)), CoinbaseRaw{a32, payload})

def verify_coinbase_parsed(r: Result<&2, &2, McAnchorsError, CoinbaseRaw>) -> Result<&2, &2, McAnchorsError, CoinbaseRaw>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{cr}:
      match cr:
        case CoinbaseRaw{+a32, +payload}:
          verify_coinbase_tx(TBytes.deserialize_checked(payload), a32, payload)

def verify_coinbase_frame(+bs: +List<U32>) -> Result<&2, &2, McAnchorsError, CoinbaseRaw>:
  verify_coinbase_parsed(parse_coinbase_frame(bs))

def verify_bh_pow_res(r: Result<&2, &2, Spv.SpvError, Unit>, +hdr: Spv.BlockHeader) -> Result<&2, &2, McAnchorsError, Spv.BlockHeader>:
  match r:
    case Done{_}:
      Done{hdr}
    case Fail{_}:
      Fail{InsufficientWork{}}

def verify_bh_pow(+check_pow: Bool, +hdr: Spv.BlockHeader) -> Result<&2, &2, McAnchorsError, Spv.BlockHeader>:
  match check_pow:
    case True{}:
      verify_bh_pow_res(Spv.check_header_pow(hdr), hdr)
    case False{}:
      Done{hdr}

def verify_bh_hash_gate(eq: Bool, +check_pow: Bool, +hdr: Spv.BlockHeader) -> Result<&2, &2, McAnchorsError, Spv.BlockHeader>:
  match eq:
    case True{}:
      verify_bh_pow(check_pow, hdr)
    case False{}:
      Fail{HashMismatch{}}

def verify_bh_header(r: Result<&2, &2, Spv.SpvError, Spv.BlockHeader>, +a32: +List<U32>, +check_pow: Bool) -> Result<&2, &2, McAnchorsError, Spv.BlockHeader>:
  match r:
    case Fail{_}:
      Fail{BadPayloadLen{}}
    case Done{+hdr}:
      verify_bh_hash_gate(bytes_eq(a32, Spv.header_id(hdr)), check_pow, hdr)

def verify_bh_parsed(r: Result<&2, &2, McAnchorsError, BlockHeaderFrame>, +check_pow: Bool) -> Result<&2, &2, McAnchorsError, Spv.BlockHeader>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{fr}:
      match fr:
        case BlockHeaderFrame{+a32, +payload}:
          verify_bh_header(Spv.parse_header(payload), a32, check_pow)

def verify_block_header_frame(+bs: +List<U32>, +check_pow: Bool) -> Result<&2, &2, McAnchorsError, Spv.BlockHeader>:
  verify_bh_parsed(parse_block_header(bs), check_pow)

# BRC-135 bare 80-byte header stream chain & PoW verification.
type HeaderChunk is Data:
  HeaderChunk{head: +List<U32>, rest: +List<U32>}

def split80_cons(+h: U32, m: Maybe<&2, HeaderChunk>) -> Maybe<&2, HeaderChunk>:
  match m:
    case None{}:
      None{}
    case Some{HeaderChunk{+hd, +tl}}:
      Some{HeaderChunk{h <> hd, tl}}

def split80_go(+n: Nat, +xs: +List<U32>) -> Maybe<&2, HeaderChunk>:
  match n:
    case 0n:
      Some{HeaderChunk{Nil{}, xs}}
    case 1n+p:
      match xs:
        case Nil{}:
          None{}
        case +h <> +t:
          split80_cons(h, split80_go(p, t))

def hdr_prev_block(+h: Spv.BlockHeader) -> +List<U32>:
  match h:
    case Spv.BlockHeader{_, +prev, _, _, _, _}:
      prev

def chain_prev_ok(expected: Maybe<&2, +List<U32>>, +actual_prev: +List<U32>) -> Bool:
  match expected:
    case None{}:
      True{}
    case Some{+want}:
      bytes_eq(want, actual_prev)

def chain_step_pow_res(r: Result<&2, &2, Spv.SpvError, Unit>, +hdr_id: +List<U32>) -> Result<&2, &2, McAnchorsError, +List<U32>>:
  match r:
    case Done{_}:
      Done{hdr_id}
    case Fail{_}:
      Fail{InsufficientWork{}}

def chain_step_pow(+check_pow: Bool, +hdr: Spv.BlockHeader) -> Result<&2, &2, McAnchorsError, +List<U32>>:
  match check_pow:
    case True{}:
      chain_step_pow_res(Spv.check_header_pow(hdr), Spv.header_id(hdr))
    case False{}:
      Done{Spv.header_id(hdr)}

def chain_step_link(link_ok: Bool, +check_pow: Bool, +hdr: Spv.BlockHeader) -> Result<&2, &2, McAnchorsError, +List<U32>>:
  match link_ok:
    case True{}:
      chain_step_pow(check_pow, hdr)
    case False{}:
      Fail{BrokenChainLink{}}

def chain_step_parsed(r: Result<&2, &2, Spv.SpvError, Spv.BlockHeader>, expected: Maybe<&2, +List<U32>>, +check_pow: Bool) -> Result<&2, &2, McAnchorsError, +List<U32>>:
  match r:
    case Fail{_}:
      Fail{BadPayloadLen{}}
    case Done{+hdr}:
      chain_step_link(chain_prev_ok(expected, hdr_prev_block(hdr)), check_pow, hdr)

def chain_step(+chunk: +List<U32>, expected: Maybe<&2, +List<U32>>, +check_pow: Bool) -> Result<&2, &2, McAnchorsError, +List<U32>>:
  chain_step_parsed(Spv.parse_header(chunk), expected, check_pow)

type StreamChainPend is Data:
  ChainRead{bs: +List<U32>, expected: Maybe<&2, +List<U32>>, last_id: Maybe<&2, +List<U32>>}
  ChainSplit{m: Maybe<&2, HeaderChunk>, expected: Maybe<&2, +List<U32>>}
  ChainEval{r: Result<&2, &2, McAnchorsError, +List<U32>>, rest: +List<U32>}

def verify_stream_done(last_id: Maybe<&2, +List<U32>>) -> Result<&2, &2, McAnchorsError, +List<U32>>:
  match last_id:
    case Some{+tip}:
      Done{tip}
    case None{}:
      Fail{BadPayloadLen{}}

def verify_stream_go(fuel: Nat, pend: StreamChainPend, +check_pow: Bool) -> Result<&2, &2, McAnchorsError, +List<U32>>:
  match fuel:
    case 0n:
      Fail{ResourceLimitExceeded{}}
    case 1n+p:
      match pend:
        case ChainRead{+bs, expected, last_id}:
          match bs:
            case Nil{}:
              verify_stream_done(last_id)
            case _:
              verify_stream_go(p, ChainSplit{split80_go(80n, bs), expected}, check_pow)
        case ChainSplit{m, expected}:
          match m:
            case None{}:
              Fail{BadPayloadLen{}}
            case Some{HeaderChunk{+hdr_bytes, +rest}}:
              verify_stream_go(p, ChainEval{chain_step(hdr_bytes, expected, check_pow), rest}, check_pow)
        case ChainEval{r, +rest}:
          match r:
            case Fail{e}:
              Fail{e}
            case Done{+hid}:
              verify_stream_go(p, ChainRead{rest, Some{hid}, Some{hid}}, check_pow)

def anchor_hash_len(ok: Bool, +h: +List<U32>) -> Result<&2, &2, McAnchorsError, Maybe<&2, +List<U32>>>:
  match ok:
    case True{}:
      Done{Some{h}}
    case False{}:
      Fail{BadPayloadLen{}}

def anchor_hash_bytes(ok: Bool, +h: +List<U32>) -> Result<&2, &2, McAnchorsError, Maybe<&2, +List<U32>>>:
  match ok:
    case True{}:
      anchor_hash_len(Validated.exactly_32(h), h)
    case False{}:
      Fail{InvalidByteDomain{}}

def anchor_hash_ok(anchor: Maybe<&2, +List<U32>>) -> Result<&2, &2, McAnchorsError, Maybe<&2, +List<U32>>>:
  match anchor:
    case None{}:
      Done{None{}}
    case Some{+h}:
      anchor_hash_bytes(Validated.bytes_ok(h), h)

def verify_header_stream_start(ar: Result<&2, &2, McAnchorsError, Maybe<&2, +List<U32>>>, +stream: +List<U32>, +check_pow: Bool) -> Result<&2, &2, McAnchorsError, +List<U32>>:
  match ar:
    case Fail{e}:
      Fail{e}
    case Done{anchor}:
      +n = List.length(&2, U32, stream)
      +fuel = Nat.add(Nat.mul(n, 4n), 8n)
      verify_stream_go(fuel, ChainRead{stream, anchor, None{}}, check_pow)

def verify_header_stream_bytes(ok: Bool, +stream: +List<U32>, anchor: Maybe<&2, +List<U32>>, +check_pow: Bool) -> Result<&2, &2, McAnchorsError, +List<U32>>:
  match ok:
    case True{}:
      verify_header_stream_start(anchor_hash_ok(anchor), stream, check_pow)
    case False{}:
      Fail{InvalidByteDomain{}}

def verify_header_stream_chain(+stream: +List<U32>, anchor_prev_hash: Maybe<&2, +List<U32>>, +check_pow: Bool) -> Result<&2, &2, McAnchorsError, +List<U32>>:
  verify_header_stream_bytes(Validated.bytes_ok(stream), stream, anchor_prev_hash, check_pow)
