import Base
import ../primitives/cursor.bend as Cursor
import ../primitives/hash.bend as Hash
import ./tx_bytes.bend as Tx

# ==============================================================================
# BRC-12 transaction wire frame (bsv-av1e.29, Wave-6 Track C)
#
# Reference: BRC-12 frame table (transactions/0012.md, pinned sha256 in
# planning/brc-coverage.json). The 44-byte header precedes the raw payload:
#   offset 0  size 4   Network Magic    0xE3E1F3E8; receiver MUST reject others
#   offset 4  size 2   Protocol Version 0x02BF on emission; informational,
#                      the receiver does NOT validate it
#   offset 6  size 1   Frame Version    0x01; receiver MUST reject unknown
#   offset 7  size 1   Reserved         MUST be 0x00 on receipt
#   offset 8  size 32  Transaction ID   internal byte order, i.e. exactly
#                      Hash.hash256(payload); the display TXID is its reverse
#   offset 40 size 4   Payload Length   uint32 big-endian
#   offset 44 size *   Payload          raw transaction (Tx.deserialize_checked)
#
# Semantics, deliberately distinct operations:
#   * decode_frame_stream consumes exactly 44 + declared bytes and returns
#     the unconsumed suffix as `leftover`, untouched.
#   * decode_frame_exact additionally requires the input to end exactly at
#     44 + declared; any leftover is TrailingBytes.
#   * decode_frame_header only reads and checks the 44-byte header (plus the
#     resource cap below) and returns the remaining bytes whole.
#
# Bounded length handling: the declared length is compared (as U32) against
# max_frame_payload() BEFORE anything is read. Above the cap the outcome is
# ResourceLimitExceeded -- a local work limit (16 MiB, the same payload-read
# limit used by pkgs/protocols/multicast_data.bend), not a BRC maximum.
# At or below the cap, Cursor.read_exact checks the declared count against
# the actual remaining bytes without converting it to a Nat magnitude or
# allocating the claimed length; a shortfall is TruncatedPayload.
#
# Check precedence (pinned by conformance/core-wave-6/C): byte domain,
# then the header fields sequentially in wire order, then the resource cap,
# then the payload slice, then (exact mode) leftover emptiness, then TXID
# recomputation over the payload slice, then payload syntax through the
# existing checked raw decoder. This module is syntax-only at the payload
# layer, exactly like Tx.deserialize_checked: valid_transaction shape
# policy (nonempty inputs/outputs, money range) is a separate caller layer.
# The multicast formats (BRC-124/128/142/149, 92-byte and 66-byte headers,
# FrameVer 0x02/0x08/0x09) are a different protocol and are rejected here
# at the frame-version byte.
# ==============================================================================

type TxFrameError is Data:
  BadByte{}                 # Invalid: a byte was out of the U32<256 range
  BadMagic{}                # Invalid: network magic mismatch
  BadFrameVersion{}         # Invalid: frame version byte is not 0x01
  BadReserved{}             # Invalid: reserved byte is not 0x00
  TruncatedHeader{}         # Invalid: input ended inside the 44-byte header
  TruncatedPayload{}        # Invalid: declared length exceeds remaining bytes
  TrailingBytes{}           # Invalid: exact input has bytes past the payload
  ResourceLimitExceeded{}   # ResourceLimit: declared length above the local cap
  TxidMismatch{}            # Invalid: header TXID != hash256(payload slice)
  BadPayload{wire: Tx.TxWireError}  # Invalid: payload slice fails raw parsing

def wire_error_tag(+e: Tx.TxWireError) -> String:
  match e:
    case Tx.BadByte{}:
      "bad-byte"
    case Tx.Truncated{}:
      "truncated"
    case Tx.Trailing{}:
      "trailing"
    case Tx.NonMinimal{}:
      "non-minimal"
    case Tx.TooLong{}:
      "too-long"
    case Tx.Unsupported{}:
      "unsupported"

def frame_error_tag(+e: TxFrameError) -> String:
  match e:
    case BadByte{}:
      "rejected:bad-byte"
    case BadMagic{}:
      "rejected:magic"
    case BadFrameVersion{}:
      "rejected:frame-version"
    case BadReserved{}:
      "rejected:reserved"
    case TruncatedHeader{}:
      "rejected:truncated-header"
    case TruncatedPayload{}:
      "rejected:truncated-payload"
    case TrailingBytes{}:
      "rejected:trailing"
    case ResourceLimitExceeded{}:
      "rejected:resource-limit"
    case TxidMismatch{}:
      "rejected:txid-mismatch"
    case BadPayload{+wire}:
      "rejected:payload-" ++ wire_error_tag(wire)

# Local work limit for a single framed payload (see header comment).
def max_frame_payload() -> U32:
  16777216

type TxFrameHeader is Data:
  TxFrameHeader{
    proto_version: U32,
    txid: +List<U32>,
    payload_len: U32,
    rest: +List<U32>
  }

type TxFrame is Data:
  TxFrame{
    proto_version: U32,
    txid: +List<U32>,
    payload: +List<U32>,
    tx: Tx.TransactionBytes
  }

type TxFrameStream is Data:
  TxFrameStream{frame: TxFrame, leftover: +List<U32>}

type FrameU32 is Data:
  FrameU32{value: U32, rest: Cursor.Cursor}

type FrameBytes is Data:
  FrameBytes{bytes: +List<U32>, rest: Cursor.Cursor}

def andb(+a: Bool, +b: Bool) -> Bool:
  match a:
    case True{}:
      b
    case False{}:
      False{}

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

def is_nil_bytes(+xs: +List<U32>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case _:
      False{}

# --- cursor reads with phase-specific error mapping ---

def cursor_of_some(m: Maybe<Cursor.Cursor>) -> Result<&2, &2, TxFrameError, Cursor.Cursor>:
  match m:
    case Some{c}:
      Done{c}
    case None{}:
      Fail{BadByte{}}

def cursor_result(+bs: +List<U32>) -> Result<&2, &2, TxFrameError, Cursor.Cursor>:
  cursor_of_some(Cursor.new_cursor(bs))

def hdr_read_go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Result<&2, &2, TxFrameError, Cursor.CursorExact>:
  match r:
    case Done{rec}:
      Done{rec}
    case Fail{Cursor.UnexpectedEof{}}:
      Fail{TruncatedHeader{}}
    case Fail{Cursor.BadByte{}}:
      Fail{BadByte{}}
    case Fail{Cursor.ResourceLimit{}}:
      Fail{ResourceLimitExceeded{}}

def hdr_exact(+n: U32, c: Cursor.Cursor) -> Result<&2, &2, TxFrameError, Cursor.CursorExact>:
  hdr_read_go(Cursor.read_exact(65536, n, c))

def payload_read_go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Result<&2, &2, TxFrameError, Cursor.CursorExact>:
  match r:
    case Done{rec}:
      Done{rec}
    case Fail{Cursor.UnexpectedEof{}}:
      Fail{TruncatedPayload{}}
    case Fail{Cursor.BadByte{}}:
      Fail{BadByte{}}
    case Fail{Cursor.ResourceLimit{}}:
      Fail{ResourceLimitExceeded{}}

def payload_exact(+n: U32, c: Cursor.Cursor) -> Result<&2, &2, TxFrameError, Cursor.CursorExact>:
  payload_read_go(Cursor.read_exact(max_frame_payload(), n, c))

# --- exact-record extractors (widths are enforced by the reads above) ---

def exact_bytes(r: Result<&2, &2, TxFrameError, Cursor.CursorExact>) -> Result<&2, &2, TxFrameError, FrameBytes>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      match rec:
        case Cursor.CursorExact{+bytes, rest}:
          Done{FrameBytes{bytes, rest}}

def exact_u32_be_go(rec: Cursor.CursorExact) -> Result<&2, &2, TxFrameError, FrameU32>:
  match rec:
    case Cursor.CursorExact{+bytes, rest}:
      match bytes:
        case [b0, b1, b2, b3]:
          Done{FrameU32{(b0 * 16777216 + b1 * 65536 + b2 * 256 + b3 : U32), rest}}
        case _:
          Fail{TruncatedHeader{}}

def exact_u32_be(r: Result<&2, &2, TxFrameError, Cursor.CursorExact>) -> Result<&2, &2, TxFrameError, FrameU32>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      exact_u32_be_go(rec)

def exact_u16_be_go(rec: Cursor.CursorExact) -> Result<&2, &2, TxFrameError, FrameU32>:
  match rec:
    case Cursor.CursorExact{+bytes, rest}:
      match bytes:
        case [b0, b1]:
          Done{FrameU32{(b0 * 256 + b1 : U32), rest}}
        case _:
          Fail{TruncatedHeader{}}

def exact_u16_be(r: Result<&2, &2, TxFrameError, Cursor.CursorExact>) -> Result<&2, &2, TxFrameError, FrameU32>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      exact_u16_be_go(rec)

def exact_byte_go(rec: Cursor.CursorExact) -> Result<&2, &2, TxFrameError, FrameU32>:
  match rec:
    case Cursor.CursorExact{+bytes, rest}:
      match bytes:
        case [b0]:
          Done{FrameU32{b0, rest}}
        case _:
          Fail{TruncatedHeader{}}

def exact_byte(r: Result<&2, &2, TxFrameError, Cursor.CursorExact>) -> Result<&2, &2, TxFrameError, FrameU32>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      exact_byte_go(rec)

# --- sequential header stages (each stage consumes a Cursor and checks its
# --- field before the next field is read) ---

type FMagic is Data:
  FMagic{rest: Cursor.Cursor}

type FProto is Data:
  FProto{proto: U32, rest: Cursor.Cursor}

type FVer is Data:
  FVer{proto: U32, rest: Cursor.Cursor}

type FRes is Data:
  FRes{proto: U32, rest: Cursor.Cursor}

type FTxid is Data:
  FTxid{proto: U32, txid: +List<U32>, rest: Cursor.Cursor}

def magic_go(ok: Bool, rest: Cursor.Cursor) -> Result<&2, &2, TxFrameError, FMagic>:
  match ok:
    case True{}:
      Done{FMagic{rest}}
    case False{}:
      Fail{BadMagic{}}

def magic_stage_go(rec: Cursor.CursorExact) -> Result<&2, &2, TxFrameError, FMagic>:
  match rec:
    case Cursor.CursorExact{+bytes, rest}:
      match bytes:
        case [b0, b1, b2, b3]:
          +ok = andb(andb(U32.is_eq(b0, 227), U32.is_eq(b1, 225)),
                     andb(U32.is_eq(b2, 243), U32.is_eq(b3, 232)))
          magic_go(ok, rest)
        case _:
          Fail{TruncatedHeader{}}

def magic_exact_stage(r: Result<&2, &2, TxFrameError, Cursor.CursorExact>) -> Result<&2, &2, TxFrameError, FMagic>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      magic_stage_go(rec)

def magic_stage(r: Result<&2, &2, TxFrameError, Cursor.Cursor>) -> Result<&2, &2, TxFrameError, FMagic>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{c}:
      magic_exact_stage(hdr_exact(4, c))

def proto_stage_go(r: Result<&2, &2, TxFrameError, FrameU32>) -> Result<&2, &2, TxFrameError, FProto>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{u}:
      match u:
        case FrameU32{+value, rest}:
          Done{FProto{value, rest}}

def proto_stage(r: Result<&2, &2, TxFrameError, FMagic>) -> Result<&2, &2, TxFrameError, FProto>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{st}:
      match st:
        case FMagic{rest}:
          proto_stage_go(exact_u16_be(hdr_exact(2, rest)))

def ver_go(ok: Bool, +proto: U32, rest: Cursor.Cursor) -> Result<&2, &2, TxFrameError, FVer>:
  match ok:
    case True{}:
      Done{FVer{proto, rest}}
    case False{}:
      Fail{BadFrameVersion{}}

def ver_stage_go(r: Result<&2, &2, TxFrameError, FrameU32>, +proto: U32) -> Result<&2, &2, TxFrameError, FVer>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{u}:
      match u:
        case FrameU32{+value, rest}:
          ver_go(U32.is_eq(value, 1), proto, rest)

def ver_stage(r: Result<&2, &2, TxFrameError, FProto>) -> Result<&2, &2, TxFrameError, FVer>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{st}:
      match st:
        case FProto{+proto, rest}:
          ver_stage_go(exact_byte(hdr_exact(1, rest)), proto)

def res_go(ok: Bool, +proto: U32, rest: Cursor.Cursor) -> Result<&2, &2, TxFrameError, FRes>:
  match ok:
    case True{}:
      Done{FRes{proto, rest}}
    case False{}:
      Fail{BadReserved{}}

def res_stage_go(r: Result<&2, &2, TxFrameError, FrameU32>, +proto: U32) -> Result<&2, &2, TxFrameError, FRes>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{u}:
      match u:
        case FrameU32{+value, rest}:
          res_go(U32.is_eq(value, 0), proto, rest)

def res_stage(r: Result<&2, &2, TxFrameError, FVer>) -> Result<&2, &2, TxFrameError, FRes>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{st}:
      match st:
        case FVer{+proto, rest}:
          res_stage_go(exact_byte(hdr_exact(1, rest)), proto)

def txid_stage_go(r: Result<&2, &2, TxFrameError, FrameBytes>, +proto: U32) -> Result<&2, &2, TxFrameError, FTxid>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{fb}:
      match fb:
        case FrameBytes{+bytes, rest}:
          Done{FTxid{proto, bytes, rest}}

def txid_stage(r: Result<&2, &2, TxFrameError, FRes>) -> Result<&2, &2, TxFrameError, FTxid>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{st}:
      match st:
        case FRes{+proto, rest}:
          txid_stage_go(exact_bytes(hdr_exact(32, rest)), proto)

def len_cap_go(too_big: Bool, +proto: U32, +txid: +List<U32>, +declared: U32, rest: Cursor.Cursor) -> Result<&2, &2, TxFrameError, TxFrameHeader>:
  match too_big:
    case True{}:
      Fail{ResourceLimitExceeded{}}
    case False{}:
      match rest:
        case Cursor.Cursor{+bytes}:
          Done{TxFrameHeader{proto, txid, declared, bytes}}

def len_stage_go(r: Result<&2, &2, TxFrameError, FrameU32>, +proto: U32, +txid: +List<U32>) -> Result<&2, &2, TxFrameError, TxFrameHeader>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{u}:
      match u:
        case FrameU32{+value, rest}:
          len_cap_go(U32.is_lt(max_frame_payload(), value), proto, txid, value, rest)

def len_stage(r: Result<&2, &2, TxFrameError, FTxid>) -> Result<&2, &2, TxFrameError, TxFrameHeader>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{st}:
      match st:
        case FTxid{+proto, +txid, rest}:
          len_stage_go(exact_u32_be(hdr_exact(4, rest)), proto, txid)

def decode_frame_header(+bs: +List<U32>) -> Result<&2, &2, TxFrameError, TxFrameHeader>:
  len_stage(txid_stage(res_stage(ver_stage(proto_stage(magic_stage(cursor_result(bs)))))))

# --- payload slice, exactness, TXID binding, payload parse ---

type FrameSlice is Data:
  FrameSlice{header: TxFrameHeader, payload: +List<U32>, leftover: +List<U32>}

def slice_exact_go(is_exact: Bool, is_nil: Bool, +slice: FrameSlice) -> Result<&2, &2, TxFrameError, FrameSlice>:
  match is_exact:
    case True{}:
      match is_nil:
        case True{}:
          Done{slice}
        case False{}:
          Fail{TrailingBytes{}}
    case False{}:
      Done{slice}

def txid_stage2(ok: Bool, +slice: FrameSlice) -> Result<&2, &2, TxFrameError, FrameSlice>:
  match ok:
    case True{}:
      Done{slice}
    case False{}:
      Fail{TxidMismatch{}}

def txid_check(r: Result<&2, &2, TxFrameError, FrameSlice>) -> Result<&2, &2, TxFrameError, FrameSlice>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{slice}:
      match slice:
        case FrameSlice{hdr, +payload, _}:
          match hdr:
            case TxFrameHeader{_, +want, _, _}:
              txid_stage2(bytes_eq(Hash.hash256(payload), want), slice)

def parse_payload_done(r: Result<&2, &2, Tx.TxWireError, Tx.TransactionBytes>, +slice: FrameSlice) -> Result<&2, &2, TxFrameError, TxFrameStream>:
  match r:
    case Fail{wire}:
      Fail{BadPayload{wire}}
    case Done{tx}:
      match slice:
        case FrameSlice{hdr, +payload, +leftover}:
          match hdr:
            case TxFrameHeader{+proto, +txid, _, _}:
              Done{TxFrameStream{TxFrame{proto, txid, payload, tx}, leftover}}

def parse_slice(r: Result<&2, &2, TxFrameError, FrameSlice>) -> Result<&2, &2, TxFrameError, TxFrameStream>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{slice}:
      match slice:
        case FrameSlice{_, +payload, _}:
          parse_payload_done(Tx.deserialize_checked(payload), slice)

def payload_stage(r: Result<&2, &2, TxFrameError, FrameBytes>, hdr: TxFrameHeader, exact: Bool) -> Result<&2, &2, TxFrameError, TxFrameStream>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{fb}:
      match fb:
        case FrameBytes{+payload, rest}:
          match rest:
            case Cursor.Cursor{+leftover}:
              parse_slice(txid_check(slice_exact_go(exact, is_nil_bytes(leftover),
                                  FrameSlice{hdr, payload, leftover})))

def stream_from_header(r: Result<&2, &2, TxFrameError, TxFrameHeader>, exact: Bool) -> Result<&2, &2, TxFrameError, TxFrameStream>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{hdr}:
      match hdr:
        case TxFrameHeader{_, _, +declared, +rest}:
          payload_stage(exact_bytes(payload_exact(declared, Cursor.Cursor{rest})), hdr, exact)

def decode_frame_go(+bs: +List<U32>, exact: Bool) -> Result<&2, &2, TxFrameError, TxFrameStream>:
  stream_from_header(decode_frame_header(bs), exact)

def decode_frame_stream(+bs: +List<U32>) -> Result<&2, &2, TxFrameError, TxFrameStream>:
  decode_frame_go(bs, False{})

def exact_unwrap(r: Result<&2, &2, TxFrameError, TxFrameStream>) -> Result<&2, &2, TxFrameError, TxFrame>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{st}:
      match st:
        case TxFrameStream{frame, _}:
          Done{frame}

def decode_frame_exact(+bs: +List<U32>) -> Result<&2, &2, TxFrameError, TxFrame>:
  exact_unwrap(decode_frame_go(bs, True{}))

# --- canonical encoding ---

def frame_header(+txid: +List<U32>, +payload_len: U32) -> +List<U32>:
  List.append(&2, U32, [227, 225, 243, 232, 2, 191, 1, 0],
    List.append(&2, U32, txid, Hash.put_u32_be(payload_len)))

def encode_frame(tx: Tx.TransactionBytes) -> +List<U32>:
  +payload = Tx.serialize(tx)
  List.append(&2, U32,
    frame_header(Hash.hash256(payload),
                 U32.from_nat(List.length(&2, U32, payload))),
    payload)

def encode_raw_done(r: Result<&2, &2, Tx.TxWireError, Tx.TransactionBytes>, +payload: +List<U32>) -> Result<&2, &2, TxFrameError, +List<U32>>:
  match r:
    case Fail{wire}:
      Fail{BadPayload{wire}}
    case Done{_}:
      Done{List.append(&2, U32,
             frame_header(Hash.hash256(payload),
                          U32.from_nat(List.length(&2, U32, payload))),
             payload)}

def encode_frame_raw(+payload: +List<U32>) -> Result<&2, &2, TxFrameError, +List<U32>>:
  encode_raw_done(Tx.deserialize_checked(payload), payload)
