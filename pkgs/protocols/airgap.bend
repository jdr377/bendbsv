import Base
import ../primitives/u64.bend as U64
import ../primitives/hash.bend as Hash
import ../primitives/bytes.bend as Bytes
import ./common.bend as Common
import ../merkle/spv.bend as Spv
import ../merkle/spv_package.bend as SpvPackage

# ==============================================================================
# BRC-141 (Fountain, "air-gap:") and BRC-225 (TKQR1) transport packet boundaries
# (bsv-plan-cat-airgap). References: ReferenceRepos/BRCs/peer-to-peer/0141.md,
#                                       ReferenceRepos/BRCs/peer-to-peer/0225.md
#
# WHAT THIS MODULE IS
#   * BRC-141 part boundary: part grammar with the `air-gap:` prefix, unpadded
#     base64url of a 23-byte BE header + one fixed-size body; header decode; K
#     and msgLen consistency vs the decoded body length (blockBytes = body
#     length); CRC-32 IEEE primitive (payload integrity, vector A) and the pure
#     systematic part encoder `part_at`. Coded emission returns a typed unavailable result.
#   * BRC-225 frame boundary: pipe-delimited `TKQR1|tag|seq|total|chunk64` frame
#     grammar, tag binding via truncated SHA-256 of the payload (SHA-256 over the
#     whole payload, first 8 bytes, lowercase hex); length and character gates;
#     pure bounded collector (first-seen tag/total binding, idempotent duplicate
#     replacement, uniform slot cap, completeness and final tag re-verification);
#     pure encoder (empty payload yields one empty-chunk frame).
#
# WHAT THIS MODULE IS NOT
#   * No camera, no QR rendering, no animation cadence, no peer IO, no socket,
#     no screen. Camera/screen work are behind explicit typed ports below
#     (Available{}/Unavailable{}); the IO surface is never implicitly available.
#   * No reassembly state machine for BRC-141 parts (session locking rules,
#     switch-after-3-foreign, peel solver, bounded mixing buffers): that is a
#     full decoder and is deliberately not implemented here (see
#     planning/requirements/airgap.md, Gaps). The BRC-141 boundary validates a
#     part and exposes independent CRC verification.
#   * No authenticity or confidentiality CLAIMS. CRC-32 and the TKQR1 tag detect
#     corruption and stream mixing; they do not authenticate anything ("No
#     authenticity", BRC-141 Security Considerations; BRC-225 likewise).
#   * No maximum payload pinned by BRC-225; a bounded work cap of 4096 frames is
#     applied at this boundary and documented as such (BRC-225 A8 bound style).
# ==============================================================================

# --- ports -------------------------------------------------------------------

type AirGapPort is Data:
  Available{}
  Unavailable{}

def camera_in_port() -> AirGapPort:
  Unavailable{}

def screen_out_port() -> AirGapPort:
  Unavailable{}

def peer_network_port() -> AirGapPort:
  Unavailable{}

# Necessary external capability for the assembly pipeline. Typed, never a bare
# boolean.
def needed_backend_port(tag: String) -> Result<&2, &2, AirGapFountainError, Unit>:
  Fail{MissingDependency{tag}}

# --- error families -----------------------------------------------------------

type AirGapFountainError is Data:
  BadPrefix{}             # missing "air-gap:" prefix
  PartTooLong{}           # longer than the 2,770 character pre-decode ceiling
  BadBase64Padding{}      # '=' or whitespace anywhere in the body text
  BadBase64Char{}         # character outside the unpadded url-safe alphabet
  BadBase64Length{}       # length ≡ 1 (mod 4)
  BadHeaderLength{}       # decoded bytes not 23 + blockBytes, or body length out of 1..2048
  BadVer{}                # ver != 0x01
  BadMsgLen{}             # msgLen == 0 or msgLen > 65536
  BadK{}                  # K == 0, or ceil(msgLen / blockBytes) != K
  KOverflow{}             # ceil(msgLen / blockBytes) does not fit uint16
  BadSessionId{}          # encoder-side: session ID must have eight bytes
  EmptyPayload{}          # encoder-side: BRC-141 payloads are never empty
  BadBlockBytes{}         # blockBytes not in 1..2048
  PayloadTooBig{}         # encoder-side: msgLen > 65536
  MissingDependency{capability: String}   # a required external capability is absent

def fountain_error_tag(e: AirGapFountainError) -> String:
  match e:
    case BadPrefix{}:
      "bad-prefix"
    case PartTooLong{}:
      "part-too-long"
    case BadBase64Padding{}:
      "bad-base64-padding"
    case BadBase64Char{}:
      "bad-base64-char"
    case BadBase64Length{}:
      "bad-base64-length"
    case BadHeaderLength{}:
      "bad-header-length"
    case BadVer{}:
      "bad-version"
    case BadMsgLen{}:
      "bad-msg-length"
    case BadK{}:
      "bad-k"
    case KOverflow{}:
      "k-overflow"
    case BadSessionId{}:
      "bad-session-id"
    case EmptyPayload{}:
      "empty-payload"
    case BadBlockBytes{}:
      "bad-block-bytes"
    case PayloadTooBig{}:
      "payload-too-big"
    case MissingDependency{capability}:
      "missing-dependency:" ++ capability

type AirGapFrameError is Data:
  BadFramePrefix{}
  FieldCount{}
  InvalidPayloadByte{}
  BadChunkSize{}             # encoder-side: max_chunk_bytes must be > 0
  BadSeq{}                   # seq not base-10 zero-based no leading zeros, or seq >= total
  BadTotal{}              # total not base-10, no leading zeros, or < 1
  BadTag{}                # tag not 16 lowercase hex
  BadChunkChar{}          # chunk contains a character outside the url-safe base64 alphabet/padding
  SlotsExhausted{}        # the 4096-frame collector cap would be exceeded
  TagMismatch{}           # frame tag differs from the locked collector's tag
  TotalMismatch{}         # frame total differs from the locked collector's total
  MissingSlots{indices: +List<U32>} # finalize requested while one or more frames are absent
  PayloadHashMismatch{}   # rebuilt payload re-hashes to a different tag

def framing_error_tag(e: AirGapFrameError) -> String:
  match e:
    case BadFramePrefix{}:
      "bad-frame-prefix"
    case FieldCount{}:
      "field-count"
    case InvalidPayloadByte{}:
      "invalid-payload-byte"
    case BadChunkSize{}:
      "bad-chunk-size"
    case BadSeq{}:
      "bad-seq"
    case BadTotal{}:
      "bad-total"
    case BadTag{}:
      "bad-tag"
    case BadChunkChar{}:
      "bad-chunk-char"
    case SlotsExhausted{}:
      "slots-exhausted"
    case TagMismatch{}:
      "tag-mismatch"
    case TotalMismatch{}:
      "total-mismatch"
    case MissingSlots{_}:
      "missing-slots"
    case PayloadHashMismatch{}:
      "payload-hash-mismatch"

# --- CRC-32 (IEEE reflected, table-free) --------------------------------------
# Polynomial 0xEDB88320 (reflected), init 0xFFFFFFFF, final XOR 0xFFFFFFFF.
# Check value expected on ASCII "123456789" is 0xCBF43926 (BRC-141 Vector A).

def crc32_bit(+need_xor: Bool, +x: U32) -> U32:
  match need_xor:
    case True{}:
      U32.xor(U32.shrn(x, 1n), 3988292384)
    case False{}:
      U32.shrn(x, 1n)

def crc32_step_go(n: Nat, +x: U32) -> U32:
  match n:
    case 0n:
      x
    case 1n+p:
      crc32_step_go(p, crc32_bit(U32.is_eq(U32.and(x, 1), 1), x))

def crc32_step(+x: U32) -> U32:
  crc32_step_go(8n, x)

def crc32_go(+remaining: +List<U32>, crc: U32) -> U32:
  match remaining:
    case Nil{}:
      U32.xor(crc, 4294967295)
    case +h <> t:
      crc32_go(t, crc32_step(U32.xor(crc, h)))

def crc32(+msg: +List<U32>) -> U32:
  crc32_go(msg, 4294967295)

# --- base64url (RFC 4648 section 5) ------------------------------------------
# Both directions reuse the checked common codec in ./common.bend with an
# explicit url-safe alphabet mapping and length/charset gates.

def neg_bool(+b: Bool) -> Bool:
  match b:
    case True{}:
      False{}
    case False{}:
      True{}

def and_bool(+a: Bool, +b: Bool) -> Bool:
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

def is_lt_b(+x: U32, +bound: U32) -> Bool:
  U32.is_lt(x, bound)

def in_range(+x: U32, +lo: U32, +hi: U32) -> Bool:
  and_bool(is_lt_b(x, hi), neg_bool(is_lt_b(x, lo)))

def is_digit(+x: U32) -> Bool:
  in_range(x, 48, 58)

def is_upper(+x: U32) -> Bool:
  in_range(x, 65, 91)

def is_lower(+x: U32) -> Bool:
  in_range(x, 97, 123)

def is_dash(+x: U32) -> Bool:
  U32.is_eq(x, 45)

def is_usco(+x: U32) -> Bool:
  U32.is_eq(x, 95)

def is_eq_byte(+c: Char, +x: U32) -> Bool:
  match c:
    case Chr{v}:
      U32.is_eq(v, x)

def is_url_b64_mp(+c: Char) -> Bool:
  match c:
    case Chr{x}:
      or_bool(is_dash(x), or_bool(is_usco(x), or_bool(or_bool(is_digit(x), is_upper(x)), is_lower(x))))

def is_url_b64_mp_padded(+c: Char) -> Bool:
  match c:
    case Chr{x}:
      or_bool(U32.is_eq(x, 61), is_url_b64_mp(Chr{x}))

def str_len(+s: String) -> Nat:
  match s:
    case SNil{}:
      0n
    case SCon{_, rest}:
      Nat.add(1n, str_len(rest))

def all_url_b64_mp(+s: String, ok: Bool) -> Bool:
  match s:
    case SNil{}:
      ok
    case SCon{h, t}:
      match ok:
        case True{}:
          all_url_b64_mp(t, is_url_b64_mp(h))
        case False{}:
          False{}

def all_url_b64_mp_padded(+s: String, ok: Bool) -> Bool:
  match s:
    case SNil{}:
      ok
    case SCon{h, t}:
      match ok:
        case True{}:
          all_url_b64_mp_padded(t, is_url_b64_mp_padded(h))
        case False{}:
          False{}

def url_b64_to_common_char(+c: Char) -> Char:
  match c:
    case Chr{45}:
      Chr{43}
    case Chr{95}:
      Chr{47}
    case other:
      other

def url_b64_to_common(+s: String) -> String:
  match s:
    case SNil{}:
      SNil{}
    case SCon{h, t}:
      SCon{url_b64_to_common_char(h), url_b64_to_common(t)}

def common_b64_to_url_char(+c: Char) -> Char:
  match c:
    case Chr{43}:
      Chr{45}
    case Chr{47}:
      Chr{95}
    case other:
      other

def common_b64_to_url(+s: String) -> String:
  match s:
    case SNil{}:
      SNil{}
    case SCon{h, t}:
      SCon{common_b64_to_url_char(h), common_b64_to_url(t)}

def rev_str(+s: String, +acc: String) -> String:
  match s:
    case SNil{}:
      acc
    case SCon{h, t}:
      rev_str(t, SCon{h, acc})

def trim_forward(+s: String) -> String:
  match s:
    case SNil{}:
      SNil{}
    case SCon{Chr{61}, t}:
      trim_forward(t)
    case SCon{c, t}:
      rev_str(SCon{c, t}, SNil{})

def strip_trailing_pad(+s: String) -> String:
  trim_forward(rev_str(s, SNil{}))

def add_pad_match(n: Nat, +s: String) -> String:
  match n:
    case 0n:
      s
    case 2n:
      s ++ "=="
    case 3n:
      s ++ "="
    case _:
      s ++ "=="

def add_pad(+s: String) -> String:
  add_pad_match(Nat.mod(str_len(s), 4n), s)

def b64url_unpadded_common(+r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Result<&2, &2, AirGapFountainError, +List<U32>>:
  match r:
    case Fail{_}:
      Fail{BadBase64Char{}}
    case Done{bs}:
      Done{bs}
def b64url_padded_common(+r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Result<&2, &2, AirGapFrameError, +List<U32>>:
  match r:
    case Fail{_}:
      Fail{BadChunkChar{}}
    case Done{bs}:
      Done{bs}
def b64url_unpadded_finish(bad: Bool, +s: String) -> Result<&2, &2, AirGapFountainError, +List<U32>>:
  match bad:
    case True{}:
      Fail{BadBase64Length{}}
    case False{}:
      b64url_unpadded_common(Common.b64_decode(url_b64_to_common(add_pad(s))))
def b64url_padded_finish(bad: Bool, +s: String) -> Result<&2, &2, AirGapFrameError, +List<U32>>:
  match bad:
    case True{}:
      Fail{BadChunkChar{}}
    case False{}:
      b64url_padded_common(Common.b64_decode(url_b64_to_common(add_pad(s))))
def b64url_unpadded_pick(ok: Bool, +s: String) -> Result<&2, &2, AirGapFountainError, +List<U32>>:
  match ok:
    case False{}:
      Fail{BadBase64Char{}}
    case True{}:
      b64url_unpadded_finish(Nat.is_eq(Nat.mod(str_len(s), 4n), 1n), s)
def b64url_padded_pick(ok: Bool, +s: String) -> Result<&2, &2, AirGapFrameError, +List<U32>>:
  match ok:
    case False{}:
      Fail{BadChunkChar{}}
    case True{}:
      +rem = Nat.mod(str_len(s), 4n)
      # Only fully unpadded input may be completed. A partial "=" is invalid.
      partial = neg_bool(Nat.is_eq(rem, 0n)) && neg_bool(all_url_b64_mp(s, True{}))
      b64url_padded_finish(or_bool(partial, Nat.is_eq(rem, 1n)), s)
def b64url_unpadded_decode(+s: String) -> Result<&2, &2, AirGapFountainError, +List<U32>>:
  b64url_unpadded_pick(all_url_b64_mp(s, True{}), s)
def b64url_padded_decode(+s: String) -> Result<&2, &2, AirGapFrameError, +List<U32>>:
  b64url_padded_pick(all_url_b64_mp_padded(s, True{}), s)
def b64url_unpadded_encode(+bytes: +List<U32>) -> String:
  strip_trailing_pad(common_b64_to_url(Common.b64_encode(bytes)))
def b64url_padded_encode(+bytes: +List<U32>) -> String:
  common_b64_to_url(Common.b64_encode(bytes))



# --- shared byte helpers -------------------------------------------------------

def rev_u32list.go(+xs: +List<U32>, +acc: +List<U32>) -> +List<U32>:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      rev_u32list.go(t, Con{h, acc})

def rev_u32list(+xs: +List<U32>) -> +List<U32>:
  rev_u32list.go(xs, Nil{})

def take_bytes.go(+xs: +List<U32>, n: Nat, +acc: +List<U32>) -> +List<U32>:
  match xs:
    case Nil{}:
      rev_u32list(acc)
    case +h <> t:
      match n:
        case 0n:
          rev_u32list(acc)
        case 1n+p:
          take_bytes.go(t, p, Con{h, acc})

def take_bytes(+xs: +List<U32>, n: Nat) -> +List<U32>:
  take_bytes.go(xs, n, Nil{})

def drop_bytes.go(+xs: +List<U32>, n: Nat) -> +List<U32>:
  match xs:
    case Nil{}:
      Nil{}
    case +h <> t:
      match n:
        case 0n:
          Con{h, t}
        case 1n+p:
          drop_bytes.go(t, p)

def drop_bytes(+xs: +List<U32>, n: Nat) -> +List<U32>:
  drop_bytes.go(xs, n)

def bytes_eq(+a: +List<U32>, +b: +List<U32>, ok: Bool) -> Bool:
  match a:
    case Nil{}:
      match b:
        case Nil{}:
          ok
        case _:
          False{}
    case +ha <> ta:
      match b:
        case Nil{}:
          False{}
        case +hb <> tb:
          match ok:
            case False{}:
              False{}
            case True{}:
              bytes_eq(ta, tb, U32.is_eq(ha, hb))

def list_len_u32(+xs: +List<U32>) -> Nat:
  match xs:
    case Nil{}:
      0n
    case +_ <> t:
      Nat.add(1n, list_len_u32(t))

def chr_eq(+a: Char, +b: Char) -> Bool:
  match a:
    case Chr{x}:
      match b:
        case Chr{y}:
          U32.is_eq(x, y)

def string_eq_go(+a: String, +b: String, ok: Bool) -> Bool:
  match a:
    case SNil{}:
      match b:
        case SNil{}:
          ok
        case _:
          False{}
    case SCon{ha, ta}:
      match b:
        case SNil{}:
          False{}
        case SCon{hb, tb}:
          match ok:
            case False{}:
              False{}
            case True{}:
              string_eq_go(ta, tb, chr_eq(ha, hb))

def string_eq(+a: String, +b: String) -> Bool:
  string_eq_go(a, b, True{})

def seg_eq(+s: String, +want: String) -> Bool:
  string_eq(s, want)

def hex_digit_pick(+d: Nat, b: Bool) -> Char:
  match b:
    case True{}:
      Chr{U32.from_nat(Nat.add(48n, d))}
    case False{}:
      Chr{U32.from_nat(Nat.add(87n, d))}

def hex_digit_fn(+d: Nat) -> Char:
  hex_digit_pick(d, Nat.is_lt(d, 10n))

def hex_digit_nat(+x: U32) -> Char:
  hex_digit_fn(Nat.mod(U32.to_nat(x), 16n))

def nibble_pick(+b: U32, hi: Bool) -> Char:
  match hi:
    case True{}:
      hex_digit_nat(U32.shrn(b, 4n))
    case False{}:
      hex_digit_nat(b)

def byte_hex_fn(+b: U32) -> String:
  SCon{nibble_pick(b, True{}), SCon{nibble_pick(b, False{}), SNil{}}}

def hex2(+xs: +List<U32>) -> String:
  match xs:
    case Nil{}:
      SNil{}
    case +h <> t:
      byte_hex_fn(h) ++ hex2(t)

def zero_done2(v: U32) -> Bool:
  U32.is_eq(v, 0)

def digit_char2(rem: U32) -> String:
  SCon{Chr{U32.add(48, rem)}, SNil{}}

def u32_dec_go(fuel: Nat, done: Bool, +v: U32, +acc: String) -> String:
  match fuel:
    case 0n:
      acc
    case 1n+p:
      match done:
        case True{}:
          acc
        case False{}:
          u32_dec_go(p, zero_done2(U32.div(v, 10)), U32.div(v, 10), digit_char2(U32.mod(v, 10)) ++ acc)

def u32_dec_start(done: Bool, +v: U32) -> String:
  match done:
    case True{}:
      "0"
    case False{}:
      u32_dec_go(10n, zero_done2(v), v, SNil{})

def u32_dec(+v: U32) -> String:
  u32_dec_start(zero_done2(v), v)


# --- BRC-225 (TKQR1) frame family ---------------------------------------------

def frame_tag(+payload: +List<U32>) -> +List<U32>:
  take_bytes(Hash.sha256(payload), 8n)

def divmod_fst(r: (Nat & Nat)) -> Nat:
  match r:
    case (q, _):
      q

def divmod_snd(r: (Nat & Nat)) -> Nat:
  match r:
    case (_, r2):
      r2

def ceil_frames(n: Nat, +m: Nat) -> Nat:
  match n:
    case 0n:
      1n
    case _:
      divmod_fst(Nat.divmod(Nat.add(Nat.sub(n, 1n), m), m))

def tkqr1_frame_str(+tag: +List<U32>, seq: U32, total: U32, +chunk: +List<U32>) -> String:
  "TKQR1|" ++ hex2(tag) ++ "|" ++ u32_dec(seq) ++ "|" ++ u32_dec(total) ++ "|" ++ b64url_padded_encode(chunk)

def rev_string_list.go(+xs: +List<String>, +acc: +List<String>) -> +List<String>:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      rev_string_list.go(t, Con{h, acc})

def rev_string_list(+xs: +List<String>) -> +List<String>:
  rev_string_list.go(xs, Nil{})

type ChunkPair is Data:
  ChunkPair{chunk: +List<U32>, rest: +List<U32>}

def take_chunk_go(need: Nat, +xs: +List<U32>, acc: +List<U32>) -> ChunkPair:
  match need:
    case 0n:
      ChunkPair{rev_u32list(acc), xs}
    case 1n+p:
      match xs:
        case Nil{}:
          ChunkPair{rev_u32list(acc), Nil{}}
        case +h <> t:
          take_chunk_go(p, t, Con{h, acc})

def split_chunk(+xs: +List<U32>, +m: Nat) -> ChunkPair:
  take_chunk_go(m, xs, Nil{})

def ChunkPair.chunk(+p: ChunkPair) -> +List<U32>:
  match p:
    case ChunkPair{chunk, _}:
      chunk

def ChunkPair.rest(+p: ChunkPair) -> +List<U32>:
  match p:
    case ChunkPair{_, rest}:
      rest

def encode_next(p: Nat, +remaining: +List<U32>, +m: Nat, +seq: Nat, +total: Nat, +tag: +List<U32>, +acc: +List<String>) -> +List<String>:
  match p:
    case 0n:
      rev_string_list(acc)
    case 1n+q:
      +pair: ChunkPair = split_chunk(remaining, m)
      +frame: String = tkqr1_frame_str(tag, U32.from_nat(seq), U32.from_nat(total), ChunkPair.chunk(pair))
      encode_next(q, ChunkPair.rest(pair), m, Nat.add(seq, 1n), total, tag, Con{frame, acc})

def air_gap_slot_cap() -> Nat:
  4096n

def encode_bounded(over: Bool, +total: Nat, +payload: +List<U32>, +mp: Nat, +tag: +List<U32>) -> Result<&2, &2, AirGapFrameError, +List<String>>:
  match over:
    case True{}:
      Fail{SlotsExhausted{}}
    case False{}:
      Done{encode_next(total, payload, mp, 0n, total, tag, Nil{})}

def encode_frames_fn(+payload: +List<U32>, +m: U32) -> Result<&2, &2, AirGapFrameError, +List<String>>:
  match payload:
    case Nil{}:
      +tag: +List<U32> = frame_tag(Nil{})
      +frame: String = tkqr1_frame_str(tag, 0, 1, Nil{})
      Done{Con{frame, Nil{}}}
    case _:
      +tag: +List<U32> = frame_tag(payload)
      +mp: Nat = U32.to_nat(m)
      +total: Nat = ceil_frames(list_len_u32(payload), mp)
      encode_bounded(Nat.is_lt(air_gap_slot_cap(), total), total, payload, mp, tag)

def encode_frames_go(m_zero: Bool, valid: Bool, +payload: +List<U32>, +m: U32) -> Result<&2, &2, AirGapFrameError, +List<String>>:
  match m_zero valid:
    case True{} _:
      Fail{BadChunkSize{}}
    case _ False{}:
      Fail{InvalidPayloadByte{}}
    case False{} True{}:
      encode_frames_fn(payload, m)

def encode_frames(+payload: +List<U32>, +m: U32) -> Result<&2, &2, AirGapFrameError, +List<String>>:
  encode_frames_go(U32.is_eq(m, 0), Common.bytes_ok(payload), payload, m)



# --- frame parsing -------------------------------------------------------------

type AirGapFrame is Data:
  AirGapFrame{tag: +List<U32>, seq: U32, total: U32, bytes: +List<U32>}

def AirGapFrame.seq(+f: AirGapFrame) -> U32:
  match f:
    case AirGapFrame{_, seq, _, _}:
      seq

def AirGapFrame.total(+f: AirGapFrame) -> U32:
  match f:
    case AirGapFrame{_, _, total, _}:
      total

def AirGapFrame.tag(+f: AirGapFrame) -> +List<U32>:
  match f:
    case AirGapFrame{tag, _, _, _}:
      tag

def AirGapFrame.bytes(+f: AirGapFrame) -> +List<U32>:
  match f:
    case AirGapFrame{_, _, _, bytes}:
      bytes

def strip_leading_ws(+s: String) -> String:
  match s:
    case SCon{Chr{32}, rest}:
      strip_leading_ws(rest)
    case SCon{Chr{9}, rest}:
      strip_leading_ws(rest)
    case SCon{Chr{10}, rest}:
      strip_leading_ws(rest)
    case SCon{Chr{11}, rest}:
      strip_leading_ws(rest)
    case SCon{Chr{12}, rest}:
      strip_leading_ws(rest)
    case SCon{Chr{13}, rest}:
      strip_leading_ws(rest)
    case _:
      s

def strip_ws(+s: String) -> String:
  rev_str(strip_leading_ws(rev_str(strip_leading_ws(s), SNil{})), SNil{})

def split_frame_go(+s: String, cur: String, +fields: +List<String>) -> +List<String>:
  match s:
    case SNil{}:
      List.append(&2, String, fields, [cur])
    case SCon{Chr{124}, rest}:
      split_frame_go(rest, SNil{}, List.append(&2, String, fields, [cur]))
    case SCon{c, rest}:
      split_frame_go(rest, cur ++ SCon{c, SNil{}}, fields)

def split_frame(+s: String) -> +List<String>:
  split_frame_go(s, SNil{}, Nil{})

# BRC-225 section 2. Reject before multiplying a U32, including on the last digit.
def parse_digit(ok: Bool, acc: U32, d: U32) -> Maybe<&2, U32>:
  match ok:
    case False{}:
      None{}
    case True{}:
      Some{U32.add(U32.mul(acc, 10), U32.sub(d, 48))}

def parse_dec_go(+s: String, state: Maybe<&2, U32>) -> Result<&2, &2, AirGapFrameError, U32>:
  match s state:
    case _ None{}:
      Fail{BadSeq{}}
    case SNil{} Some{acc}:
      Done{acc}
    case SCon{Chr{+d}, rest} Some{+acc}:
      +fits = or_bool(U32.is_lt(acc, 429496729), U32.is_eq(acc, 429496729) && U32.is_lt(d, 54))
      parse_dec_go(rest, parse_digit(is_digit(d) && fits, acc, d))

def parse_dec_strict(+s: String) -> Result<&2, &2, AirGapFrameError, U32>:
  match s:
    case SNil{}:
      Fail{BadSeq{}}
    case SCon{Chr{48}, SCon{_, _}}:
      Fail{BadSeq{}}
    case _:
      parse_dec_go(s, Some{0})

type HexStep is Data:
  HexStep{valid: Bool, nib: U32}

def HexStep.valid(+s: HexStep) -> Bool:
  match s:
    case HexStep{valid, _}:
      valid

def HexStep.nib(+s: HexStep) -> U32:
  match s:
    case HexStep{_, nib}:
      nib

def hex16_step(x: U32) -> HexStep:
  match x:
    case 48:
      HexStep{True{}, 0}
    case 49:
      HexStep{True{}, 1}
    case 50:
      HexStep{True{}, 2}
    case 51:
      HexStep{True{}, 3}
    case 52:
      HexStep{True{}, 4}
    case 53:
      HexStep{True{}, 5}
    case 54:
      HexStep{True{}, 6}
    case 55:
      HexStep{True{}, 7}
    case 56:
      HexStep{True{}, 8}
    case 57:
      HexStep{True{}, 9}
    case 97:
      HexStep{True{}, 10}
    case 98:
      HexStep{True{}, 11}
    case 99:
      HexStep{True{}, 12}
    case 100:
      HexStep{True{}, 13}
    case 101:
      HexStep{True{}, 14}
    case 102:
      HexStep{True{}, 15}
    case _:
      HexStep{False{}, 0}

def hex16_go(+s: String, ok: Bool, acc: +List<U32>) -> Result<&2, &2, AirGapFrameError, +List<U32>>:
  match s:
    case SNil{}:
      match ok:
        case True{}:
          Done{rev_u32list(acc)}
        case False{}:
          Fail{BadTag{}}
    case SCon{Chr{x}, rest}:
      match ok:
        case False{}:
          Fail{BadTag{}}
        case True{}:
          hex16_go(rest, HexStep.valid(hex16_step(x)), Con{HexStep.nib(hex16_step(x)), acc})

def hex16_tail(+vals: +List<U32>, acc: +List<U32>) -> Result<&2, &2, AirGapFrameError, +List<U32>>:
  match vals:
    case +hi <> +rest0:
      match rest0:
        case +lo <> +tail:
          hex16_tail(tail, Con{U32.add(U32.mul(hi, 16), lo), acc})
        case _:
          Fail{BadTag{}}
    case _:
      Done{rev_u32list(acc)}


def hex16_bytes(result: Result<&2, &2, AirGapFrameError, +List<U32>>) -> Result<&2, &2, AirGapFrameError, +List<U32>>:
  match result:
    case Fail{e}:
      Fail{e}
    case Done{vals}:
      hex16_tail(vals, Nil{})

def hex16_prove(+s: String) -> Result<&2, &2, AirGapFrameError, +List<U32>>:
  hex16_bytes(hex16_go(s, True{}, Nil{}))

def parse_hex16_gate(ok: Bool, +s: String) -> Result<&2, &2, AirGapFrameError, +List<U32>>:
  match ok:
    case False{}:
      Fail{BadTag{}}
    case True{}:
      hex16_prove(s)

def list_len_str(+xs: String) -> Nat:
  match xs:
    case SNil{}:
      0n
    case SCon{_, t}:
      Nat.add(1n, list_len_str(t))

def parse_hex16_strict(+s: String) -> Result<&2, &2, AirGapFrameError, +List<U32>>:
  parse_hex16_gate(Nat.is_eq(list_len_str(s), 16n), s)


# --- collector (bounded, pure) --------------------------------------------------

type AirGapSlot is Data:
  AirGapSlot{seq: U32, bytes: +List<U32>}

type AirGapCollector is Data:
  AirGapCollector{tag: Maybe<&2, +List<U32>>, total: Maybe<&2, U32>, slots: +List<AirGapSlot>, cap: Nat}

def collector_new() -> AirGapCollector:
  AirGapCollector{None{}, None{}, Nil{}, air_gap_slot_cap()}

def seq_of(+h: AirGapSlot) -> U32:
  match h:
    case AirGapSlot{seq, _}:
      seq

def bytes_of(+h: AirGapSlot) -> +List<U32>:
  match h:
    case AirGapSlot{_, bytes}:
      bytes

def replace_at(same: Bool, +frame: AirGapFrame, +h: AirGapSlot) -> AirGapSlot:
  match same:
    case True{}:
      AirGapSlot{AirGapFrame.seq(frame), AirGapFrame.bytes(frame)}
    case False{}:
      h

def replace_slot(+frame: AirGapFrame, +slots: +List<AirGapSlot>) -> +List<AirGapSlot>:
  match slots:
    case Nil{}:
      Nil{}
    case +h <> t:
      Con{replace_at(U32.is_eq(AirGapFrame.seq(frame), seq_of(h)), frame, h), replace_slot(frame, t)}

def found(same: Bool, +h: AirGapSlot) -> Maybe<&2, +List<U32>>:
  match same:
    case True{}:
      Some{bytes_of(h)}
    case False{}:
      None{}

def find_slot_go(+slots: +List<AirGapSlot>, +seq: U32, hit: Maybe<&2, +List<U32>>) -> Maybe<&2, +List<U32>>:
  match slots hit:
    case _ Some{bs}:
      Some{bs}
    case Nil{} None{}:
      None{}
    case +h <> t None{}:
      find_slot_go(t, seq, found(U32.is_eq(seq, seq_of(h)), h))

def find_slot(+slots: +List<AirGapSlot>, +seq: U32) -> Maybe<&2, +List<U32>>:
  find_slot_go(slots, seq, None{})

def unreachable_total(+mtotal: Maybe<&2, U32>) -> U32:
  match mtotal:
    case Some{t}:
      t
    case None{}:
      0

def append_go(+ys: +List<U32>, +acc: +List<U32>) -> +List<U32>:
  match ys:
    case Nil{}:
      acc
    case +h <> t:
      append_go(t, Con{h, acc})

def append_bytes(+xs: +List<U32>, +ys: +List<U32>) -> +List<U32>:
  rev_u32list(append_go(ys, rev_u32list(xs)))

def bytes_eq_opt(+a: +List<U32>, +b: +List<U32>) -> Bool:
  bytes_eq(a, b, True{})

def hit_slot_nat(+r: Maybe<&2, +List<U32>>) -> Nat:
  match r:
    case Some{_}:
      1n
    case None{}:
      0n

# --- ingestion ---

def collect_first(+frame: AirGapFrame, slots: Nat) -> Result<&2, &2, AirGapFrameError, AirGapCollector>:
  Done{AirGapCollector{Some{AirGapFrame.tag(frame)}, Some{AirGapFrame.total(frame)}, Con{AirGapSlot{AirGapFrame.seq(frame), AirGapFrame.bytes(frame)}, Nil{}}, Nat.sub(slots, 1n)}}
def collect_insert_zero(+frame: AirGapFrame, +locked: +List<U32>, +locked_total: U32, +slots: +List<AirGapSlot>, +found: Maybe<&2, +List<U32>>) -> Result<&2, &2, AirGapFrameError, AirGapCollector>:
  match found:
    case Some{_}:
      Done{AirGapCollector{Some{locked}, Some{locked_total}, replace_slot(frame, slots), 0n}}
    case None{}:
      Fail{SlotsExhausted{}}

def collect_insert_nonzero(+frame: AirGapFrame, +locked: +List<U32>, +locked_total: U32, +slots: +List<AirGapSlot>, cap: Nat, +found: Maybe<&2, +List<U32>>) -> Result<&2, &2, AirGapFrameError, AirGapCollector>:
  match found:
    case Some{_}:
      Done{AirGapCollector{Some{locked}, Some{locked_total}, replace_slot(frame, slots), 1n+cap}}
    case None{}:
      Done{AirGapCollector{Some{locked}, Some{locked_total}, Con{AirGapSlot{AirGapFrame.seq(frame), AirGapFrame.bytes(frame)}, slots}, cap}}

def collect_insert(+frame: AirGapFrame, +locked: +List<U32>, +locked_total: U32, +slots: +List<AirGapSlot>, cap: Nat, +found: Maybe<&2, +List<U32>>) -> Result<&2, &2, AirGapFrameError, AirGapCollector>:
  match cap:
    case 0n:
      collect_insert_zero(frame, locked, locked_total, slots, found)
    case 1n+p:
      collect_insert_nonzero(frame, locked, locked_total, slots, p, found)

def collect_insert_call(+frame: AirGapFrame, +locked: +List<U32>, +locked_total: U32, +slots: +List<AirGapSlot>, cap: Nat) -> Result<&2, &2, AirGapFrameError, AirGapCollector>:
  collect_insert(frame, locked, locked_total, slots, cap, find_slot(slots, AirGapFrame.seq(frame)))

def collect_total_pick(ok: Bool, +frame: AirGapFrame, +locked: +List<U32>, +locked_total: U32, +slots: +List<AirGapSlot>, cap: Nat) -> Result<&2, &2, AirGapFrameError, AirGapCollector>:
  match ok:
    case False{}:
      Fail{TotalMismatch{}}
    case True{}:
      collect_insert_call(frame, locked, locked_total, slots, cap)

def collect_locked_total(+frame: AirGapFrame, +locked: +List<U32>, +locked_total: U32, +slots: +List<AirGapSlot>, cap: Nat) -> Result<&2, &2, AirGapFrameError, AirGapCollector>:
  collect_total_pick(U32.is_eq(AirGapFrame.total(frame), locked_total), frame, locked, locked_total, slots, cap)

def collect_later_pick(ok: Bool, +frame: AirGapFrame, +locked: +List<U32>, +locked_total: U32, +slots: +List<AirGapSlot>, cap: Nat) -> Result<&2, &2, AirGapFrameError, AirGapCollector>:
  match ok:
    case False{}:
      Fail{TagMismatch{}}
    case True{}:
      collect_locked_total(frame, locked, locked_total, slots, cap)

def collect_later(+frame: AirGapFrame, +locked: +List<U32>, +locked_total: U32, +slots: +List<AirGapSlot>, cap: Nat) -> Result<&2, &2, AirGapFrameError, AirGapCollector>:
  collect_later_pick(bytes_eq_opt(AirGapFrame.tag(frame), locked), frame, locked, locked_total, slots, cap)

def collect_valid(+c: AirGapCollector, +frame: AirGapFrame) -> Result<&2, &2, AirGapFrameError, AirGapCollector>:
  match c:
    case AirGapCollector{mtag, mtotal, slots, cap}:
      match mtag:
        case None{}:
          collect_first(frame, cap)
        case Some{locked}:
          collect_later(frame, locked, unreachable_total(mtotal), slots, cap)

def collect_gate(total_ok: Bool, seq_ok: Bool, tag_ok: Bool, chunk_ok: Bool, c: AirGapCollector, frame: AirGapFrame) -> Result<&2, &2, AirGapFrameError, AirGapCollector>:
  match total_ok seq_ok tag_ok chunk_ok:
    case False{} _ _ _: Fail{BadTotal{}}
    case _ False{} _ _: Fail{BadSeq{}}
    case _ _ False{} _: Fail{BadTag{}}
    case _ _ _ False{}: Fail{BadChunkChar{}}
    case _ _ _ _: collect_valid(c, frame)

def collect_add(c: AirGapCollector, +frame: AirGapFrame) -> Result<&2, &2, AirGapFrameError, AirGapCollector>:
  match frame:
    case AirGapFrame{+tag, seq, +total, +chunk}:
      valid_tag = Nat.is_eq(List.length(&2, U32, tag), 8n) && Common.bytes_ok(tag)
      valid_chunk = Common.bytes_ok(chunk) && or_bool(U32.is_eq(total, 1), neg_bool(Nat.is_eq(List.length(&2, U32, chunk), 0n)))
      collect_gate(Common.in_u32(total, 1, 4096), U32.is_lt(seq, total), valid_tag, valid_chunk, c, frame)

# --- completeness ---

def count_present(+slots: +List<AirGapSlot>, ix_nat: Nat, +ix_u32: U32, acc: Nat) -> Nat:
  match ix_nat:
    case 0n:
      acc
    case 1n+p:
      +hit: Nat = hit_slot_nat(find_slot(slots, ix_u32))
      count_present(slots, p, U32.sub(ix_u32, 1), Nat.add(acc, hit))

def all_present_pick(ok: Bool) -> Bool:
  match ok:
    case False{}:
      False{}
    case True{}:
      True{}

def all_present(+slots: +List<AirGapSlot>, +total: U32) -> Bool:
  +total_nat: Nat = U32.to_nat(total)
  +total_u32: U32 = total
  all_present_pick(Nat.is_eq(count_present(slots, total_nat, U32.sub(total_u32, 1), 0n), total_nat))

# --- finalize ---

def finalize_pick_bytes(+r: Maybe<&2, +List<U32>>) -> +List<U32>:
  match r:
    case Some{bs}:
      bs
    case None{}:
      Nil{}

def finalize_concat_go(fuel_nat: Nat, +slots: +List<AirGapSlot>, +ix_u32: U32, acc: +List<U32>) -> +List<U32>:
  match fuel_nat:
    case 0n:
      acc
    case 1n+p:
      +acc2: +List<U32> = append_bytes(acc, finalize_pick_bytes(find_slot(slots, ix_u32)))
      finalize_concat_go(p, slots, U32.add(ix_u32, 1), acc2)

def collect_finalize_verify(ok: Bool, +rebuilt: +List<U32>) -> Result<&2, &2, AirGapFrameError, +List<U32>>:
  match ok:
    case True{}:
      Done{rebuilt}
    case False{}:
      Fail{PayloadHashMismatch{}}

def collect_finalize_tag(+slots: +List<AirGapSlot>, total: U32, +locked: +List<U32>) -> Result<&2, &2, AirGapFrameError, +List<U32>>:
  +rebuilt: +List<U32> = finalize_concat_go(U32.to_nat(total), slots, 0, Nil{})
  collect_finalize_verify(bytes_eq_opt(frame_tag(rebuilt), locked), rebuilt)

def missing_pick(hit: Nat, ix: U32, +acc: +List<U32>) -> +List<U32>:
  match hit:
    case 0n:
      Con{ix, acc}
    case _:
      acc

def missing_go(fuel_nat: Nat, +slots: +List<AirGapSlot>, +ix_u32: U32, acc: +List<U32>) -> +List<U32>:
  match fuel_nat:
    case 0n:
      acc
    case 1n+p:
      +hit: Nat = hit_slot_nat(find_slot(slots, ix_u32))
      missing_go(p, slots, U32.sub(ix_u32, 1), missing_pick(hit, ix_u32, acc))

def collect_finalize_present(ok: Bool, +slots: +List<AirGapSlot>, +total: U32, +locked: +List<U32>) -> Result<&2, &2, AirGapFrameError, +List<U32>>:
  match ok:
    case False{}:
      Fail{MissingSlots{missing_go(U32.to_nat(total), slots, U32.sub(total, 1), Nil{})}}
    case True{}:
      collect_finalize_tag(slots, total, locked)

def collect_finalize_locked(+mtotal: Maybe<&2, U32>, +locked: +List<U32>, +slots: +List<AirGapSlot>) -> Result<&2, &2, AirGapFrameError, +List<U32>>:
  match mtotal:
    case None{}:
      Fail{MissingSlots{Nil{}}}
    case Some{total}:
      collect_finalize_present(all_present(slots, total), slots, total, locked)

def collect_finalize(+c: AirGapCollector) -> Result<&2, &2, AirGapFrameError, +List<U32>>:
  match c:
    case AirGapCollector{mtag, mtotal, slots, _}:
      match mtag:
        case None{}:
          Fail{MissingSlots{Nil{}}}
        case Some{locked}:
          collect_finalize_locked(mtotal, locked, slots)

# --- missing list ---

def collect_missing_locked(+mtotal: Maybe<&2, U32>, +slots: +List<AirGapSlot>) -> +List<U32>:
  match mtotal:
    case None{}:
      Nil{}
    case Some{total}:
      missing_go(U32.to_nat(total), slots, U32.sub(total, 1), Nil{})

def collect_missing(+c: AirGapCollector) -> +List<U32>:
  match c:
    case AirGapCollector{mtag, mtotal, slots, _}:
      match mtag:
        case None{}:
          Nil{}
        case Some{_}:
          collect_missing_locked(mtotal, slots)

# --- BRC-141 fountain part boundary -------------------------------------------
# Packet identifiers, checksums, chunk counts and bounded fragment records.
# Fountain reconstruction is a decoder-side capability, not in scope here.

type AirGap141Part is Data:
  AirGap141Part{ver: U32, session_id: +List<U32>, seq: U32, k: U32, msg_len: U32, crc32: U32, body: +List<U32>}

def AirGap141Part.ver(+p: AirGap141Part) -> U32:
  match p:
    case AirGap141Part{ver, _, _, _, _, _, _}:
      ver

def AirGap141Part.session_id(+p: AirGap141Part) -> +List<U32>:
  match p:
    case AirGap141Part{_, session_id, _, _, _, _, _}:
      session_id

def AirGap141Part.seq(+p: AirGap141Part) -> U32:
  match p:
    case AirGap141Part{_, _, seq, _, _, _, _}:
      seq

def AirGap141Part.k(+p: AirGap141Part) -> U32:
  match p:
    case AirGap141Part{_, _, _, k, _, _, _}:
      k

def AirGap141Part.msg_len(+p: AirGap141Part) -> U32:
  match p:
    case AirGap141Part{_, _, _, _, msg_len, _, _}:
      msg_len

def AirGap141Part.crc32(+p: AirGap141Part) -> U32:
  match p:
    case AirGap141Part{_, _, _, _, _, crc32, _}:
      crc32

def AirGap141Part.body(+p: AirGap141Part) -> +List<U32>:
  match p:
    case AirGap141Part{_, _, _, _, _, _, body}:
      body

def put_u32_be(+v: U32) -> +List<U32>:
  [U32.shrn(v, 24n), U32.and(U32.shrn(v, 16n), 255), U32.and(U32.shrn(v, 8n), 255), U32.and(v, 255)]

def put_u16_be(+v: U32) -> +List<U32>:
  [U32.shrn(v, 8n), U32.and(v, 255)]

def k_ceil(+msg_len: U32, +block_bytes: U32) -> U32:
  U32.div(U32.add(msg_len, U32.sub(block_bytes, 1)), block_bytes)

def pad_zeros(+n: Nat, acc: +List<U32>) -> +List<U32>:
  match n:
    case 0n:
      rev_u32list(acc)
    case 1n+p:
      pad_zeros(p, Con{0, acc})

def pad_go(+xs: +List<U32>, n: Nat, acc: +List<U32>) -> +List<U32>:
  match xs:
    case Nil{}:
      pad_zeros(n, acc)
    case +h <> t:
      match n:
        case 0n:
          rev_u32list(acc)
        case 1n+p:
          pad_go(t, p, Con{h, acc})

def part_crc_ok(+payload: +List<U32>, crc: U32) -> Bool:
  U32.is_eq(crc32(payload), crc)

def part_at_body(+payload: +List<U32>, +block_bytes: U32, +seq: U32) -> +List<U32>:
  +offset = U32.to_nat(U32.mul(seq, block_bytes))
  pad_go(drop_bytes(payload, offset), U32.to_nat(block_bytes), Nil{})

def part_at_source(ok: Bool, +payload: +List<U32>, +block_bytes: U32, +session_id: +List<U32>, +seq: U32, +k: U32, +msg_len: U32) -> Result<&2, &2, AirGapFountainError, AirGap141Part>:
  match ok:
    case False{}:
      Fail{MissingDependency{"brc141-coded-parts"}}
    case True{}:
      Done{AirGap141Part{1, session_id, seq, k, msg_len, crc32(payload), part_at_body(payload, block_bytes, seq)}}

def part_at_k(too_many: Bool, +payload: +List<U32>, +block_bytes: U32, +session_id: +List<U32>, +seq: U32, +k: U32, +msg_len: U32) -> Result<&2, &2, AirGapFountainError, AirGap141Part>:
  match too_many:
    case True{}:
      Fail{KOverflow{}}
    case False{}:
      part_at_source(U32.is_lt(seq, k), payload, block_bytes, session_id, seq, k, msg_len)

def part_at_count(+payload: +List<U32>, +block_bytes: U32, +session_id: +List<U32>, +seq: U32, +msg_len: U32) -> Result<&2, &2, AirGapFountainError, AirGap141Part>:
  +k = k_ceil(msg_len, block_bytes)
  part_at_k(U32.is_lt(65535, k), payload, block_bytes, session_id, seq, k, msg_len)

def part_at_session(session_ok: Bool, +payload: +List<U32>, +block_bytes: U32, +session_id: +List<U32>, +seq: U32, +msg_len: U32) -> Result<&2, &2, AirGapFountainError, AirGap141Part>:
  match session_ok:
    case False{}:
      Fail{BadSessionId{}}
    case True{}:
      part_at_count(payload, block_bytes, session_id, seq, msg_len)

def part_at_check(bad_block: Bool, too_big: Bool, +payload: +List<U32>, +block_bytes: U32, +session_id: +List<U32>, +seq: U32, +msg_len: U32) -> Result<&2, &2, AirGapFountainError, AirGap141Part>:
  match bad_block too_big:
    case True{} _:
      Fail{BadBlockBytes{}}
    case False{} True{}:
      Fail{PayloadTooBig{}}
    case False{} False{}:
      part_at_session(Nat.is_eq(list_len_u32(session_id), 8n), payload, block_bytes, session_id, seq, msg_len)

def part_at_pick(payload_empty: Bool, +payload: +List<U32>, +block_bytes: U32, +session_id: +List<U32>, +seq: U32, +msg_len: U32) -> Result<&2, &2, AirGapFountainError, AirGap141Part>:
  match payload_empty:
    case True{}:
      Fail{EmptyPayload{}}
    case False{}:
      part_at_check(or_bool(U32.is_lt(block_bytes, 1), U32.is_lt(2048, block_bytes)), U32.is_lt(65536, msg_len), payload, block_bytes, session_id, seq, msg_len)

def part_at(+payload: +List<U32>, +block_bytes: U32, +session_id: +List<U32>, +seq: U32) -> Result<&2, &2, AirGapFountainError, AirGap141Part>:
  +msg_len = U32.from_nat(list_len_u32(payload))
  part_at_pick(U32.is_eq(msg_len, 0), payload, block_bytes, session_id, seq, msg_len)


# --- 141 part encode/decode ---------------------------------------------------

def concat_bytes141(+xs: +List<U32>, +ys: +List<U32>) -> +List<U32>:
  List.append(&2, U32, xs, ys)

def part_concat_header(ver: U32, +session: +List<U32>, seq: U32, k: U32, msg_len: U32, crc32: U32) -> +List<U32>:
  concat_bytes141(concat_bytes141(concat_bytes141(concat_bytes141(concat_bytes141(concat_bytes141(
    [ver], session), put_u32_be(seq)), put_u16_be(k)), put_u32_be(msg_len)), put_u32_be(crc32)), Nil{})

def part_at_bytes(+p: AirGap141Part) -> +List<U32>:
  concat_bytes141(part_concat_header(AirGap141Part.ver(p), AirGap141Part.session_id(p), AirGap141Part.seq(p), AirGap141Part.k(p), AirGap141Part.msg_len(p), AirGap141Part.crc32(p)), AirGap141Part.body(p))

def part_at_string(p: AirGap141Part) -> String:
  "air-gap:" ++ b64url_unpadded_encode(part_at_bytes(p))

def encode_pick(+r: Result<&2, &2, AirGapFountainError, AirGap141Part>) -> Result<&2, &2, AirGapFountainError, String>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{p}:
      Done{part_at_string(p)}

def bytes_take(+xs: +List<U32>, n: Nat) -> +List<U32>:
  take_bytes(xs, n)
def encode_part(+payload: +List<U32>, block_bytes: U32, +session_id: +List<U32>, seq: U32) -> Result<&2, &2, AirGapFountainError, String>:
  encode_pick(part_at(payload, block_bytes, session_id, seq))

def u16_be2_2(+a: U32, +rest: +List<U32>) -> Maybe<&2, U32>:
  match rest:
    case Nil{}:
      None{}
    case +b <> _:
      Some{U32.add(U32.mul(a, 256), b)}

def u16_be2(+xs: +List<U32>) -> Maybe<&2, U32>:
  match xs:
    case Nil{}:
      None{}
    case +a <> +rest:
      u16_be2_2(a, rest)

def u32_be4_4(acc: U32, +c: U32, +rest: +List<U32>) -> Maybe<&2, U32>:
  match rest:
    case Nil{}:
      None{}
    case +d <> _:
      Some{U32.add(acc, U32.add(U32.mul(c, 256), d))}

def u32_be4_3(acc: U32, +b: U32, +rest: +List<U32>) -> Maybe<&2, U32>:
  match rest:
    case Nil{}:
      None{}
    case +c <> +rest:
      u32_be4_4(U32.add(acc, U32.mul(b, 65536)), c, rest)

def u32_be4_2(+a: U32, +rest: +List<U32>) -> Maybe<&2, U32>:
  match rest:
    case Nil{}:
      None{}
    case +b <> +rest:
      u32_be4_3(U32.mul(a, 16777216), b, rest)

def u32_be4(+xs: +List<U32>) -> Maybe<&2, U32>:
  match xs:
    case Nil{}:
      None{}
    case +a <> +rest:
      u32_be4_2(a, rest)






# Parse one BRC-141 part. Session and CRC checks belong to payload assembly.
def part_shape(k_ok: Bool, +part: AirGap141Part) -> Result<&2, &2, AirGapFountainError, AirGap141Part>:
  match k_ok:
    case True{}:
      Done{part}
    case False{}:
      Fail{BadK{}}

def part_check_body(short_body: Bool, long_body: Bool, bad_len: Bool, block_bytes: U32, +part: AirGap141Part) -> Result<&2, &2, AirGapFountainError, AirGap141Part>:
  match short_body long_body bad_len:
    case True{} _ _:
      Fail{BadHeaderLength{}}
    case False{} True{} _:
      Fail{BadHeaderLength{}}
    case False{} False{} True{}:
      Fail{BadMsgLen{}}
    case False{} False{} False{}:
      part_shape(U32.is_eq(AirGap141Part.k(part), k_ceil(AirGap141Part.msg_len(part), block_bytes)), part)

def part_check_shape(+part: AirGap141Part) -> Result<&2, &2, AirGapFountainError, AirGap141Part>:
  +n = U32.from_nat(list_len_u32(AirGap141Part.body(part)))
  +len = AirGap141Part.msg_len(part)
  part_check_body(U32.is_eq(n, 0), U32.is_lt(2048, n), or_bool(U32.is_eq(len, 0), U32.is_lt(65536, len)), n, part)

def part_parse_fields(seq_out: Maybe<&2, U32>, k_out: Maybe<&2, U32>, len_out: Maybe<&2, U32>, crc_out: Maybe<&2, U32>, +rest: +List<U32>) -> Result<&2, &2, AirGapFountainError, AirGap141Part>:
  match seq_out k_out len_out crc_out:
    case Some{seq} Some{k} Some{msg_len} Some{crc}:
      part_check_shape(AirGap141Part{1, take_bytes(rest, 8n), seq, k, msg_len, crc, drop_bytes(rest, 22n)})
    case _ _ _ _:
      Fail{BadHeaderLength{}}

def part_parse_header(+rest: +List<U32>) -> Result<&2, &2, AirGapFountainError, AirGap141Part>:
  part_parse_fields(u32_be4(drop_bytes(rest, 8n)), u16_be2(drop_bytes(rest, 12n)), u32_be4(drop_bytes(rest, 14n)), u32_be4(drop_bytes(rest, 18n)), rest)

def part_parse_bytes(+bytes: +List<U32>) -> Result<&2, &2, AirGapFountainError, AirGap141Part>:
  match bytes:
    case Nil{}:
      Fail{BadHeaderLength{}}
    case 1 <> +rest:
      part_parse_header(rest)
    case _:
      Fail{BadVer{}}

def part_parse_decoded(+decoded: Result<&2, &2, AirGapFountainError, +List<U32>>) -> Result<&2, &2, AirGapFountainError, AirGap141Part>:
  match decoded:
    case Fail{e}:
      Fail{e}
    case Done{bytes}:
      part_parse_bytes(bytes)

def part_text_fits(+s: String, left: Nat) -> Bool:
  match s left:
    case SNil{} _:
      True{}
    case SCon{_, _} 0n:
      False{}
    case SCon{_, rest} 1n+p:
      part_text_fits(rest, p)

def part_strip_prefix(+s: String, +prefix: String, ok: Bool) -> Maybe<&2, String>:
  match s prefix ok:
    case _ _ False{}:
      None{}
    case _ SNil{} True{}:
      Some{s}
    case SNil{} SCon{_, _} True{}:
      None{}
    case SCon{Chr{x}, tail} SCon{Chr{y}, want} True{}:
      part_strip_prefix(tail, want, U32.is_eq(x, y))

def part_parse_payload(fits: Bool, +encoded: String) -> Result<&2, &2, AirGapFountainError, AirGap141Part>:
  match fits:
    case False{}:
      Fail{PartTooLong{}}
    case True{}:
      part_parse_decoded(b64url_unpadded_decode(encoded))

def part_parse_prefix(r: Maybe<&2, String>) -> Result<&2, &2, AirGapFountainError, AirGap141Part>:
  match r:
    case None{}:
      Fail{BadPrefix{}}
    case Some{+encoded}:
      part_parse_payload(part_text_fits(encoded, 2762n), encoded)

def parse_part(+s: String) -> Result<&2, &2, AirGapFountainError, AirGap141Part>:
  part_parse_prefix(part_strip_prefix(s, "air-gap:", True{}))

def strs_len(+xs: +List<String>) -> Nat:
  match xs:
    case Nil{}:
      0n
    case +_ <> t:
      Nat.add(1n, strs_len(t))
# --- TKQR1 frame parsing (param-only scrutinees for the dialect rules) -------

def parse_done_gate2(ok: Bool, +seq: U32, +total: U32, +tag: +List<U32>, +bytes: +List<U32>) -> Result<&2, &2, AirGapFrameError, AirGapFrame>:
  match ok:
    case False{}:
      Fail{BadSeq{}}
    case True{}:
      Done{AirGapFrame{tag, seq, total, bytes}}

def parse_done_f(+seq: U32, +total: U32, +tag: +List<U32>, +bytes: +List<U32>) -> Result<&2, &2, AirGapFrameError, AirGapFrame>:
  parse_done_gate2(U32.is_lt(seq, total), seq, total, tag, bytes)

def parse_chunk_done(+r: Result<&2, &2, AirGapFrameError, +List<U32>>, +tag: +List<U32>, seq: U32, total: U32) -> Result<&2, &2, AirGapFrameError, AirGapFrame>:
  match r:
    case Fail{_}:
      Fail{BadChunkChar{}}
    case Done{bytes}:
      parse_done_f(seq, total, tag, bytes)

def parse_chunk_f2(+f4: String, +tag: +List<U32>, seq: U32, total: U32) -> Result<&2, &2, AirGapFrameError, AirGapFrame>:
  parse_chunk_done(b64url_padded_decode(f4), tag, seq, total)

def parse_empty(single: Bool, +tag: +List<U32>, seq: U32, total: U32) -> Result<&2, &2, AirGapFrameError, AirGapFrame>:
  match single:
    case True{}:
      parse_done_f(seq, total, tag, Nil{})
    case False{}:
      Fail{BadChunkChar{}}

def parse_chunk_gate_ok(ok: Bool, +f4: String, +tag: +List<U32>, +seq: U32, +total: U32) -> Result<&2, &2, AirGapFrameError, AirGapFrame>:
  match ok:
    case True{}:
      Fail{BadTotal{}}
    case False{}:
      match f4:
        case SNil{}:
          parse_empty(U32.is_eq(total, 1), tag, seq, total)
        case _:
          parse_chunk_f2(f4, tag, seq, total)

def parse_chunk_gate_pick(+bad: Bool, +worse: Bool, +f4: String, +tag: +List<U32>, +seq: U32, +total: U32) -> Result<&2, &2, AirGapFrameError, AirGapFrame>:
  parse_chunk_gate_ok(or_bool(bad, worse), f4, tag, seq, total)

def parse_chunk_gate(+f4: String, +tag: +List<U32>, +seq: U32, +total: U32) -> Result<&2, &2, AirGapFrameError, AirGapFrame>:
  parse_chunk_gate_pick(U32.is_eq(total, 0), U32.is_lt(4096, total), f4, tag, seq, total)

def parse_total_done(+r: Result<&2, &2, AirGapFrameError, U32>, +f4: String, +tag: +List<U32>, seq: U32) -> Result<&2, &2, AirGapFrameError, AirGapFrame>:
  match r:
    case Fail{_}:
      Fail{BadTotal{}}
    case Done{total}:
      parse_chunk_gate(f4, tag, seq, total)

def parse_total_f(+f3: String, +f4: String, +tag: +List<U32>, seq: U32) -> Result<&2, &2, AirGapFrameError, AirGapFrame>:
  parse_total_done(parse_dec_strict(f3), f4, tag, seq)

def parse_seq_done(+r: Result<&2, &2, AirGapFrameError, U32>, +f3: String, +f4: String, +tag: +List<U32>) -> Result<&2, &2, AirGapFrameError, AirGapFrame>:
  match r:
    case Fail{_}:
      Fail{BadSeq{}}
    case Done{seq}:
      parse_total_f(f3, f4, tag, seq)

def parse_seq_f(+f2: String, +f3: String, +f4: String, +tag: +List<U32>) -> Result<&2, &2, AirGapFrameError, AirGapFrame>:
  parse_seq_done(parse_dec_strict(f2), f3, f4, tag)

def parse_tag_pick(+r: Result<&2, &2, AirGapFrameError, +List<U32>>, +f2: String, +f3: String, +f4: String) -> Result<&2, &2, AirGapFrameError, AirGapFrame>:
  match r:
    case Fail{_}:
      Fail{BadTag{}}
    case Done{tag}:
      parse_seq_f(f2, f3, f4, tag)

def parse_tag_f(+f1: String, +f2: String, +f3: String, +f4: String) -> Result<&2, &2, AirGapFrameError, AirGapFrame>:
  parse_tag_pick(parse_hex16_strict(f1), f2, f3, f4)

def parse_prefix_done(+f1: String, +f2: String, +f3: String, +f4: String) -> Result<&2, &2, AirGapFrameError, AirGapFrame>:
  parse_tag_f(f1, f2, f3, f4)

def parse_prefix_check(prefix_ok: Bool, +f1: String, +f2: String, +f3: String, +f4: String) -> Result<&2, &2, AirGapFrameError, AirGapFrame>:
  match prefix_ok:
    case True{}:
      parse_prefix_done(f1, f2, f3, f4)
    case False{}:
      Fail{BadFramePrefix{}}

def parse_frame_fields(+f0: String, +f1: String, +f2: String, +f3: String, +f4: String) -> Result<&2, &2, AirGapFrameError, AirGapFrame>:
  parse_prefix_check(seg_eq(f0, "TKQR1"), f1, f2, f3, f4)

def parse_frame_fields_pick(+fields: +List<String>) -> Result<&2, &2, AirGapFrameError, AirGapFrame>:
  match fields:
    case +f0 <> +rest0:
      match rest0:
        case +f1 <> +rest1:
          match rest1:
            case +f2 <> +rest2:
              match rest2:
                case +f3 <> +rest3:
                  match rest3:
                    case +f4 <> Nil{}:
                      parse_frame_fields(f0, f1, f2, f3, f4)
                    case _:
                      Fail{FieldCount{}}
                case _:
                  Fail{FieldCount{}}
            case _:
              Fail{FieldCount{}}
        case _:
          Fail{FieldCount{}}
    case _:
      Fail{FieldCount{}}

def parse_frame_pick_gate(+fields: +List<String>, ok: Bool) -> Result<&2, &2, AirGapFrameError, AirGapFrame>:
  match ok:
    case False{}:
      Fail{FieldCount{}}
    case True{}:
      parse_frame_fields_pick(fields)

def parse_frame_start(+fields: +List<String>) -> Result<&2, &2, AirGapFrameError, AirGapFrame>:
  parse_frame_pick_gate(fields, Nat.is_eq(strs_len(fields), 5n))

def parse_frame(+line: String) -> Result<&2, &2, AirGapFrameError, AirGapFrame>:
  parse_frame_start(split_frame(strip_ws(line)))

# ==============================================================================
# Real AirGap Byte-Domain, CRC-32 + ECDSA Authentication, and BEEF/AtomicBEEF SPV
# (bsv-plan-proto-payments-swaps-real)
# ==============================================================================

def verify_airgap_payload_bytes_ok.go(ok: Bool) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match ok:
    case True{}: Done{Unit{}}
    case False{}: Fail{Common.Invalid{"airgap payload byte out of 0..255 domain"}}

def verify_airgap_payload_bytes_ok(+payload: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  verify_airgap_payload_bytes_ok.go(Common.bytes_ok(payload))

def verify_airgap_beef_payload.res(r: Result<&2, &2, SpvPackage.PackageError, SpvPackage.PackageResult>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match r:
    case Done{_}: Done{Unit{}}
    case Fail{_}: Fail{Common.Invalid{"airgap BEEF SPV verification failed"}}

def verify_airgap_beef_payload.gate(ok: Bool, +payload: +List<U32>, +view: Spv.ChainView, +policy: SpvPackage.PackagePolicy) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match ok:
    case False{}: Fail{Common.Invalid{"airgap BEEF payload byte domain invalid"}}
    case True{}: verify_airgap_beef_payload.res(SpvPackage.verify_beef_spv(payload, view, policy))

def verify_airgap_beef_payload(+payload: +List<U32>, +view: Spv.ChainView, +policy: SpvPackage.PackagePolicy) -> Result<&2, &2, Common.Diagnostic, Unit>:
  verify_airgap_beef_payload.gate(Common.bytes_ok(payload), payload, view, policy)

def verify_airgap_atomic_payload.res(r: Result<&2, &2, SpvPackage.PackageError, SpvPackage.PackageResult>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match r:
    case Done{_}: Done{Unit{}}
    case Fail{_}: Fail{Common.Invalid{"airgap Atomic BEEF SPV verification failed"}}

def verify_airgap_atomic_payload.gate(ok: Bool, +payload: +List<U32>, +view: Spv.ChainView, +policy: SpvPackage.PackagePolicy) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match ok:
    case False{}: Fail{Common.Invalid{"airgap Atomic BEEF payload byte domain invalid"}}
    case True{}: verify_airgap_atomic_payload.res(SpvPackage.verify_atomic_spv(payload, view, policy))

def verify_airgap_atomic_payload(+payload: +List<U32>, +view: Spv.ChainView, +policy: SpvPackage.PackagePolicy) -> Result<&2, &2, Common.Diagnostic, Unit>:
  verify_airgap_atomic_payload.gate(Common.bytes_ok(payload), payload, view, policy)

def verify_signed_airgap_payload.sig(r: Result<&2, &2, Common.Diagnostic, Bool>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match r:
    case Fail{e}: Fail{e}
    case Done{True{}}: Done{Unit{}}
    case Done{False{}}: Fail{Common.Invalid{"airgap payload ECDSA signature invalid"}}

def verify_signed_airgap_payload.crc(crc_ok: Bool, +payload: +List<U32>, +sig_der: +List<U32>, +signer_pub: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match crc_ok:
    case False{}: Fail{Common.Invalid{"airgap payload CRC-32 mismatch"}}
    case True{}: verify_signed_airgap_payload.sig(Common.verify_der_ecdsa(Hash.sha256(payload), sig_der, signer_pub, False{}))

def verify_signed_airgap_payload.gate(ok: Bool, +payload: +List<U32>, +expected_crc32: U32, +sig_der: +List<U32>, +signer_pub: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match ok:
    case False{}: Fail{Common.Invalid{"airgap payload byte domain or signer key invalid"}}
    case True{}: verify_signed_airgap_payload.crc(U32.is_eq(crc32(payload), expected_crc32), payload, sig_der, signer_pub)

def verify_signed_airgap_payload(+payload: +List<U32>, +expected_crc32: U32, +sig_der: +List<U32>, +signer_pub: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  +ok = Common.bytes_ok(payload) && Common.bytes_ok(sig_der) && Common.sec_compressed_ok(signer_pub)
  verify_signed_airgap_payload.gate(ok, payload, expected_crc32, sig_der, signer_pub)
