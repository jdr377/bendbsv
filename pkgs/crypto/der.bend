import Base
import ./scalar256.bend as Scalar
import ../primitives/bytes.bend as Bytes
import ../primitives/validated.bend as Validated

# ==============================================================================
# ECDSA DER signature parsing and encoding (bsv-plan-der)
#
# Reference TS: ReferenceRepos/ts-stack/packages/sdk/src/primitives/Signature.ts
# Reference TS: ReferenceRepos/ts-stack/packages/sdk/src/primitives/TransactionSignature.ts
#
# Strict X.690 DER for the two-INTEGER SEQUENCE used on the wire for ECDSA
# signatures:
#
#     30 len   02 rlen rbytes   02 slen sbytes
#
# Design notes / strictness rules (full-width integers, "strict" per the bead;
# the transaction sighash byte is a CALLER-OWNED field and is NOT handled here):
#   * Short-form lengths only. Every length byte with the high bit set is
#     rejected (a secp256k1-sized SEQUENCE and INTEGERs are < 128 bytes, so
#     the DER short form is mandatory); no long-form length is accepted.
#   * The 0x30 SEQUENCE length must equal the number of content bytes, and the
#     two INTEGERs must consume the content exactly: full consumption, no
#     trailing bytes, and an internal leftover is a length inconsistency.
#   * INTEGERs must be minimally encoded POSITIVE values:
#       - first byte with the high bit set => negative => NegativeInteger{}
#       - leading 0x00 unless the following byte has the high bit set
#                                         => RedundantZero{}
#       - zero length, or a single 0x00    => BadIntLength{} / ZeroValue{}
#       - INTEGER longer than 33 bytes     => BadIntLength{} (a 256-bit scalar
#         with a mandatory sign pad is 33 bytes)
#   * r and s must satisfy 1 <= x < n (n = secp256k1 curve order):
#     zero is ZeroValue{}, x >= n is OutOfRange{}. Range checks are performed
#     with the Scalar256 limb comparison -- no protocol magnitude is a Nat.
#   * Parsing work is linear in the input byte list (the byte list itself is
#     the bound; no fuel gymnastics on magnitudes). Length bytes are converted
#     to Nat only after they are known to be < 128, and only to drive tiny
#     structural recursion over at most 127 bytes; INTEGER magnitudes travel
#     as U32 limbs.
#   * Canonical encoding is produced on output: leading zeros are stripped
#     and a 0x00 sign pad is prepended when the high bit is set. der_encode
#     rejects zero or out-of-range scalars instead of emitting a non-
#     canonical / invalid signature.
# ==============================================================================

type DerSignature is Data:
  DerSig{r: Scalar.Scalar256, +s: Scalar.Scalar256}

type DerError is Data:
  BadByte{}          # input byte was out of the U32<256 range
  BadSequence{}      # leading byte is not 0x30
  LongLength{}       # a length byte with the high bit set (short form only)
  BadSeqLength{}     # 0x30 content length inconsistent with the two INTEGERs
  Trailing{}         # bytes remain after the closing SEQUENCE
  BadIntegerTag{}    # expected an INTEGER (0x02)
  BadIntLength{}     # INTEGER length 0 or longer than 33 bytes
  Truncated{}        # input ended before a field / end-of-input was reached
  NegativeInteger{}  # first INTEGER byte has the high bit set
  RedundantZero{}    # leading 0x00 not required by the sign bit
  ZeroValue{}        # r or s == 0
  OutOfRange{}       # r or s >= n

type IntOut is Data:
  IntOut{bytes: +List<U32>, rest: +List<U32>, ilen: U32}

type ScalarOut is Data:
  ScalarOut{scalar: Scalar.Scalar256, rest: +List<U32>}

# --------------------------------------------------------------------------
# Small U32 predicates and booleans
# --------------------------------------------------------------------------

def bool_not(a: Bool) -> Bool:
  match a:
    case True{}:
      False{}
    case False{}:
      True{}

def bool_and(a: Bool, b: Bool) -> Bool:
  match a:
    case True{}:
      b
    case False{}:
      False{}

def u32_lt.go(code: Cmp) -> Bool:
  match code:
    case LT{}:
      True{}
    case _:
      False{}

def u32_lt(+a: U32, +b: U32) -> Bool:
  u32_lt.go(U32.cmp(a, b))

def u32_eq(+a: U32, +b: U32) -> Bool:
  U32.is_eq(a, b)

# high bit set on a byte-sized U32 (bytes are masked < 256 on entry)
def high_bit(+b: U32) -> Bool:
  bool_not(U32.is_eq(U32.and(b, 128), 0))

def list_len_go(+xs: +List<U32>, acc: Nat) -> Nat:
  match xs:
    case Nil{}:
      acc
    case _ <> t:
      list_len_go(t, Nat.add(acc, 1n))

def list_len(+xs: +List<U32>) -> Nat:
  list_len_go(xs, 0n)

def list_len_u32_go(+xs: +List<U32>, acc: U32) -> U32:
  match xs:
    case Nil{}:
      acc
    case _ <> t:
      list_len_u32_go(t, U32.add(acc, 1))

def list_len_u32(+xs: +List<U32>) -> U32:
  list_len_u32_go(xs, 0)

# --------------------------------------------------------------------------
# take exactly n bytes (n is tiny: <= 33 for INTEGERs, <= 127 for SEQUENCE)
# --------------------------------------------------------------------------

def take_exact.go(n: Nat, +xs: +List<U32>, +acc: +List<U32>, alen: U32) -> Maybe<&2, IntOut>:
  match n:
    case 0n:
      Some{IntOut{Bytes.reverse(acc), xs, alen}}
    case 1n+p:
      match xs:
        case Nil{}:
          None{}
        case h <> t:
          take_exact.go(p, t, h <> acc, U32.add(alen, 1))

def take_exact(n: Nat, +xs: +List<U32>) -> Maybe<&2, IntOut>:
  take_exact.go(n, xs, Nil{}, 0)

# --------------------------------------------------------------------------
# left-pad a magnitude (<= 32 bytes) to exactly 32 big-endian bytes
# --------------------------------------------------------------------------

def zeros_go(n: Nat, +acc: +List<U32>) -> +List<U32>:
  match n:
    case 0n:
      acc
    case 1n+p:
      zeros_go(p, 0 <> acc)

def zeros(n: Nat) -> +List<U32>:
  zeros_go(n, Nil{})

def left_pad32(+mag: +List<U32>, mlen: Nat) -> +List<U32>:
  List.append(&2, U32, zeros(Nat.sub(32n, mlen)), mag)

def be32_to_scalar.go(+padded: +List<U32>) -> Scalar.Scalar256:
  +ds = Scalar.digits_le(padded)
  Scalar.Scalar256{
    Scalar.nth(ds, 0n), Scalar.nth(ds, 1n), Scalar.nth(ds, 2n), Scalar.nth(ds, 3n),
    Scalar.nth(ds, 4n), Scalar.nth(ds, 5n), Scalar.nth(ds, 6n), Scalar.nth(ds, 7n),
    Scalar.nth(ds, 8n), Scalar.nth(ds, 9n), Scalar.nth(ds, 10n), Scalar.nth(ds, 11n),
    Scalar.nth(ds, 12n), Scalar.nth(ds, 13n), Scalar.nth(ds, 14n), Scalar.nth(ds, 15n)
  }

# checked scalar from a validated (nonzero, minimal, positive) magnitude
def scalar_from_mag.range(+s: Scalar.Scalar256, in_range: Bool) -> Result<&2, &2, DerError, Scalar.Scalar256>:
  match in_range:
    case True{}:
      Done{s}
    case False{}:
      Fail{OutOfRange{}}

def scalar_from_mag.is_zero.go(z: Bool, +s: Scalar.Scalar256) -> Result<&2, &2, DerError, Scalar.Scalar256>:
  match z:
    case True{}:
      Fail{ZeroValue{}}
    case False{}:
      scalar_from_mag.range(s, Scalar.lt256s(s, Scalar.n256()))

def scalar_from_mag.finish(+s: Scalar.Scalar256) -> Result<&2, &2, DerError, Scalar.Scalar256>:
  scalar_from_mag.is_zero.go(Scalar.scalar_is_zero(s), s)

def scalar_from_mag(+mag: +List<U32>, mlen: Nat) -> Result<&2, &2, DerError, Scalar.Scalar256>:
  scalar_from_mag.finish(be32_to_scalar.go(left_pad32(mag, mlen)))

# --------------------------------------------------------------------------
# canonical INTEGER (magnitude) encoding (de)serialization helpers
# --------------------------------------------------------------------------

def strip_leading_zeros.tail_zero(+t: +List<U32>) -> Bool:
  match t:
    case Nil{}:
      False{}
    case +h2 <> _:
      u32_eq(h2, 0)

def strip_leading_zeros.go(+xs: +List<U32>, head_zero: Bool) -> +List<U32>:
  match xs:
    case Nil{}:
      Nil{}
    case +h <> t:
      match head_zero:
        case True{}:
          strip_leading_zeros.go(t, strip_leading_zeros.tail_zero(t))
        case False{}:
          xs

def strip_leading_zeros(+xs: +List<U32>) -> +List<U32>:
  match xs:
    case Nil{}:
      Nil{}
    case +h <> t:
      strip_leading_zeros.go(xs, u32_eq(h, 0))

def sign_pad_mag.go(+mag: +List<U32>, +h: U32, hi: Bool) -> +List<U32>:
  match hi:
    case True{}:
      0 <> mag
    case False{}:
      mag

def sign_pad_mag(+mag: +List<U32>) -> +List<U32>:
  match mag:
    case Nil{}:
      Nil{}
    case +h <> _:
      sign_pad_mag.go(mag, h, high_bit(h))

def int_der.finished(+s: Scalar.Scalar256, in_range: Bool) -> Result<&2, &2, DerError, +List<U32>>:
  match in_range:
    case True{}:
      Done{sign_pad_mag(strip_leading_zeros(Scalar.scalar_to_be_bytes(s)))}
    case False{}:
      Fail{OutOfRange{}}

def int_der.is_zero.go(z: Bool, +s: Scalar.Scalar256) -> Result<&2, &2, DerError, +List<U32>>:
  match z:
    case True{}:
      Fail{ZeroValue{}}
    case False{}:
      int_der.finished(s, Scalar.is_well_formed(s))

def int_der(+s: Scalar.Scalar256) -> Result<&2, &2, DerError, +List<U32>>:
  int_der.is_zero.go(Scalar.scalar_is_zero(s), s)

# --------------------------------------------------------------------------
# Parsing
# --------------------------------------------------------------------------

def parse_int.scalar_out.finish.done(+m: Result<&2, &2, DerError, Scalar.Scalar256>, +rest: +List<U32>) -> Result<&2, &2, DerError, ScalarOut>:
  match m:
    case Fail{e}:
      Fail{e}
    case Done{s}:
      Done{ScalarOut{s, rest}}

def parse_int.scalar_out.finish(+mag: +List<U32>, +rest: +List<U32>, mlen: Nat) -> Result<&2, &2, DerError, ScalarOut>:
  parse_int.scalar_out.finish.done(scalar_from_mag(mag, mlen), rest)

def parse_int.scalar_out.branch(+b0: U32, +bs: +List<U32>, +rest: +List<U32>, is_zero: Bool, len: Nat) -> Result<&2, &2, DerError, ScalarOut>:
  match is_zero:
    case True{}:
      parse_int.scalar_out.finish(bs, rest, Nat.sub(len, 1n))
    case False{}:
      parse_int.scalar_out.finish(b0 <> bs, rest, len)

def parse_int.scalar_out(+b0: U32, +bs: +List<U32>, +rest: +List<U32>, len: Nat) -> Result<&2, &2, DerError, ScalarOut>:
  parse_int.scalar_out.branch(b0, bs, rest, u32_eq(b0, 0), len)

def parse_int.single.only(+b0: U32, +rest: +List<U32>, is_zero: Bool) -> Result<&2, &2, DerError, ScalarOut>:
  match is_zero:
    case True{}:
      Fail{ZeroValue{}}
    case False{}:
      parse_int.scalar_out.finish([b0], rest, 1n)

def parse_int.second(+b0: U32, +bs: +List<U32>, +rest: +List<U32>, redundant: Bool, len: Nat) -> Result<&2, &2, DerError, ScalarOut>:
  match redundant:
    case True{}:
      Fail{RedundantZero{}}
    case False{}:
      parse_int.scalar_out(b0, bs, rest, len)

def parse_int.single(+b0: U32, +bs: +List<U32>, +rest: +List<U32>, len: Nat) -> Result<&2, &2, DerError, ScalarOut>:
  match bs:
    case Nil{}:
      parse_int.single.only(b0, rest, u32_eq(b0, 0))
    case +b1 <> _:
      parse_int.second(b0, bs, rest, bool_and(u32_eq(b0, 0), bool_not(high_bit(b1))), len)

def parse_int.check.sign(+b0: U32, +bs: +List<U32>, +rest: +List<U32>, neg: Bool, len: Nat) -> Result<&2, &2, DerError, ScalarOut>:
  match neg:
    case True{}:
      Fail{NegativeInteger{}}
    case False{}:
      parse_int.single(b0, bs, rest, len)

# A 33-byte encoding needs a zero sign octet. Check the width before
# classifying the sign or packing the magnitude into the 32-byte scalar.
def parse_int.check.width(too_wide: Bool, +b0: U32, +bs: +List<U32>, +rest: +List<U32>, len: U32) -> Result<&2, &2, DerError, ScalarOut>:
  match too_wide:
    case True{}:
      Fail{OutOfRange{}}
    case False{}:
      parse_int.check.sign(b0, bs, rest, high_bit(b0), U32.to_nat(len))

def parse_int.check(+out: IntOut) -> Result<&2, &2, DerError, ScalarOut>:
  match out:
    case IntOut{bytes, rest, ilen}:
      match bytes:
        case Nil{}:
          Fail{BadIntLength{}}
        case +b0 <> bs:
          parse_int.check.width(u32_eq(ilen, 33) && U32.is_ne(b0, 0), b0, bs, rest, ilen)

def parse_int.taken(+m: Maybe<&2, IntOut>) -> Result<&2, &2, DerError, ScalarOut>:
  match m:
    case None{}:
      Fail{Truncated{}}
    case Some{out}:
      parse_int.check(out)

def parse_int.too_long(+len: U32, +body: +List<U32>, too_long: Bool) -> Result<&2, &2, DerError, ScalarOut>:
  match too_long:
    case True{}:
      Fail{BadIntLength{}}
    case False{}:
      parse_int.taken(take_exact(U32.to_nat(len), body))

def parse_int.zero_len.go(is_zero: Bool, +len: U32, +body: +List<U32>) -> Result<&2, &2, DerError, ScalarOut>:
  match is_zero:
    case True{}:
      Fail{BadIntLength{}}
    case False{}:
      parse_int.too_long(len, body, u32_lt(33, len))

def parse_int.len_ok(+len: U32, +body: +List<U32>) -> Result<&2, &2, DerError, ScalarOut>:
  parse_int.zero_len.go(u32_eq(len, 0), len, body)

def parse_int.len_byte.go(+len: U32, +body: +List<U32>, hi: Bool) -> Result<&2, &2, DerError, ScalarOut>:
  match hi:
    case True{}:
      Fail{LongLength{}}
    case False{}:
      parse_int.len_ok(len, body)

def parse_int.len_byte(+rest: +List<U32>) -> Result<&2, &2, DerError, ScalarOut>:
  match rest:
    case Nil{}:
      Fail{Truncated{}}
    case +len <> body:
      parse_int.len_byte.go(len, body, high_bit(len))

def parse_int.tag_match(+tag: U32, +rest: +List<U32>, is_int: Bool) -> Result<&2, &2, DerError, ScalarOut>:
  match is_int:
    case True{}:
      parse_int.len_byte(rest)
    case False{}:
      Fail{BadIntegerTag{}}

def parse_int(+bs: +List<U32>) -> Result<&2, &2, DerError, ScalarOut>:
  match bs:
    case Nil{}:
      Fail{Truncated{}}
    case +tag <> rest:
      parse_int.tag_match(tag, rest, u32_eq(tag, 2))

def der_parse.finish.go(+r: Scalar.Scalar256, +s: Scalar.Scalar256, +rest: +List<U32>, is_nil: Bool) -> Result<&2, &2, DerError, DerSignature>:
  match is_nil:
    case True{}:
      Done{DerSig{r, s}}
    case False{}:
      Fail{BadSeqLength{}}

def der_parse.finish(+r: Scalar.Scalar256, +s: Scalar.Scalar256, +rest: +List<U32>) -> Result<&2, &2, DerError, DerSignature>:
  der_parse.finish.go(r, s, rest, Validated.rest_is_nil(rest))

def der_parse.s_done(+m: Result<&2, &2, DerError, ScalarOut>, +r: Scalar.Scalar256) -> Result<&2, &2, DerError, DerSignature>:
  match m:
    case Fail{e}:
      Fail{e}
    case Done{out}:
      match out:
        case ScalarOut{s, rest}:
          der_parse.finish(r, s, rest)

def der_parse.s(+out: ScalarOut) -> Result<&2, &2, DerError, DerSignature>:
  match out:
    case ScalarOut{r, rest}:
      der_parse.s_done(parse_int(rest), r)

def der_parse.r_done(+m: Result<&2, &2, DerError, ScalarOut>) -> Result<&2, &2, DerError, DerSignature>:
  match m:
    case Fail{e}:
      Fail{e}
    case Done{out}:
      der_parse.s(out)

def der_parse.content(+content: +List<U32>) -> Result<&2, &2, DerError, DerSignature>:
  der_parse.r_done(parse_int(content))

def der_parse.len_ok(+content: +List<U32>, at_least: Bool, is_eq: Bool) -> Result<&2, &2, DerError, DerSignature>:
  match at_least:
    case False{}:
      Fail{Truncated{}}
    case True{}:
      match is_eq:
        case False{}:
          Fail{Trailing{}}
        case True{}:
          der_parse.content(content)

def der_parse.seq_len(+slen: U32, +content: +List<U32>) -> Result<&2, &2, DerError, DerSignature>:
  +want = U32.to_nat(slen)
  +remaining = list_len(content)
  der_parse.len_ok(content, Validated.count_at_least(want, content), Nat.is_eq(remaining, want))

def der_parse.len_byte.go(+slen: U32, +content: +List<U32>, hi: Bool) -> Result<&2, &2, DerError, DerSignature>:
  match hi:
    case True{}:
      Fail{LongLength{}}
    case False{}:
      der_parse.seq_len(slen, content)

def der_parse.len_byte(+rest: +List<U32>) -> Result<&2, &2, DerError, DerSignature>:
  match rest:
    case Nil{}:
      Fail{Truncated{}}
    case +slen <> content:
      der_parse.len_byte.go(slen, content, high_bit(slen))

def der_parse.seq_tag.go(+h: U32, +rest: +List<U32>, is_seq: Bool) -> Result<&2, &2, DerError, DerSignature>:
  match is_seq:
    case True{}:
      der_parse.len_byte(rest)
    case False{}:
      Fail{BadSequence{}}

def der_parse.seq_tag(+h: U32, +rest: +List<U32>) -> Result<&2, &2, DerError, DerSignature>:
  der_parse.seq_tag.go(h, rest, u32_eq(h, 48))

def der_parse.bytes_ok.check(+h: U32, +rest: +List<U32>, ok: Bool) -> Result<&2, &2, DerError, DerSignature>:
  match ok:
    case False{}:
      Fail{BadByte{}}
    case True{}:
      der_parse.seq_tag(h, rest)

def der_parse.bytes_ok(+bs: +List<U32>, ok: Bool) -> Result<&2, &2, DerError, DerSignature>:
  match bs:
    case Nil{}:
      Fail{Truncated{}}
    case +h <> rest:
      der_parse.bytes_ok.check(h, rest, ok)

def der_parse(+bs: +List<U32>) -> Result<&2, &2, DerError, DerSignature>:
  der_parse.bytes_ok(bs, Validated.bytes_ok(bs))

# --------------------------------------------------------------------------
# Encoding (canonical; zero / out-of-range scalars rejected)
# --------------------------------------------------------------------------

def der_encode.emit(+rb: +List<U32>, +sb: +List<U32>) -> Result<&2, &2, DerError, +List<U32>>:
  +rint = List.append(&2, U32, [2, list_len_u32(rb)], rb)
  +sint = List.append(&2, U32, [2, list_len_u32(sb)], sb)
  +content = List.append(&2, U32, rint, sint)
  Done{List.append(&2, U32, [48, list_len_u32(content)], content)}

def der_encode.s_go(+m: Result<&2, &2, DerError, +List<U32>>, +rb: +List<U32>) -> Result<&2, &2, DerError, +List<U32>>:
  match m:
    case Fail{e}:
      Fail{e}
    case Done{sb}:
      der_encode.emit(rb, sb)

def der_encode.r_go(+m: Result<&2, &2, DerError, +List<U32>>, +s: Scalar.Scalar256) -> Result<&2, &2, DerError, +List<U32>>:
  match m:
    case Fail{e}:
      Fail{e}
    case Done{rb}:
      der_encode.s_go(int_der(s), rb)

def der_encode(+sig: DerSignature) -> Result<&2, &2, DerError, +List<U32>>:
  match sig:
    case DerSig{r, s}:
      der_encode.r_go(int_der(r), s)
