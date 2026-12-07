import Base
import ../primitives/cursor.bend as Cursor
import ../primitives/hash.bend as Hash
import ../primitives/validated.bend as Validated

# BRC-206 public verification, result encoding and message size.
# Inputs are public. A caller binds the modulus to its expected wallet and
# derivation identity. The public equation does not require factorization.
type Width is Data:
  Bits2048{}
  Bits3072{}
  Bits4096{}

type PublicKey is Data:
  PublicKey{width: Width, modulus: +List<U32>}

type PublicSig is Data:
  PublicSig{width: Width, signature: +List<U32>, padding: U32}

type InvalidReason is Data:
  InvalidByte{}
  MalformedFrame{}
  NonMinimalNumber{}
  NegativeNumber{}
  WrongModulusWidth{}
  InvalidModulusShape{}
  SignatureWidthMismatch{}
  SignatureOutOfRange{}
  PaddingOutOfRange{}
  SignatureMismatch{}

type UnsupportedReason is Data:
  ShortSignatureEncoding{}

type LimitReason is Data:
  MessageBytes{}

type VerifyError is Data:
  Invalid{reason: InvalidReason}
  Unsupported{reason: UnsupportedReason}
  ResourceLimit{reason: LimitReason}

def width_from_bits(bits: U32) -> Maybe<Width>:
  match bits:
    case 2048:
      Some{Bits2048{}}
    case 3072:
      Some{Bits3072{}}
    case 4096:
      Some{Bits4096{}}
    case _:
      None{}

def width_bytes(width: Width) -> U32:
  match width:
    case Bits2048{}:
      256
    case Bits3072{}:
      384
    case Bits4096{}:
      512

def width_limbs(width: Width) -> Nat:
  match width:
    case Bits2048{}:
      128n
    case Bits3072{}:
      192n
    case Bits4096{}:
      256n

def pack(width: Nat, bytes: +List<U32>) -> +List<U32>:
  match width:
    case 0n:
      []
    case 1n+rest:
      match bytes:
        case []:
          0 <> pack(rest, [])
        case [low]:
          low <> pack(rest, [])
        case low <> high <> tail:
          (low + 256 * high : U32) <> pack(rest, tail)

def prepend(word: U32, tail: (U32 & +List<U32>)) -> (U32 & +List<U32>):
  match tail:
    case (top, rest):
      (top, word <> rest)

# With radix 65536, each full intermediate is at most 131071.
def add(xs: +List<U32>, ys: +List<U32>, carry: U32) -> (U32 & +List<U32>):
  match xs ys:
    case Con{x, xt} Con{y, yt}:
      +sum = (x + y + carry : U32)
      prepend((sum % 65536 : U32), add(xt, yt, (sum / 65536 : U32)))
    case _ _:
      (carry, [])

def sub(xs: +List<U32>, ys: +List<U32>, borrow: U32) -> (U32 & +List<U32>):
  match xs ys:
    case Con{x, xt} Con{y, yt}:
      +raw = (65536 + x - y - borrow : U32)
      prepend((raw % 65536 : U32), sub(xt, yt, (1 - raw / 65536 : U32)))
    case _ _:
      (borrow, [])

def choose(keep: Bool, sum: +List<U32>, diff: +List<U32>) -> +List<U32>:
  match keep:
    case True{}:
      sum
    case False{}:
      diff

def reduce_difference(carry: U32, sum: +List<U32>, difference: (U32 & +List<U32>)) -> +List<U32>:
  match difference:
    case (borrow, diff):
      choose((carry < borrow : U32), sum, diff)

def reduce_sum(pair: (U32 & +List<U32>), n: +List<U32>) -> +List<U32>:
  match pair:
    case (carry, +sum):
      reduce_difference(carry, sum, sub(sum, n, 0))

def add_mod(xs: +List<U32>, ys: +List<U32>, n: +List<U32>) -> +List<U32>:
  reduce_sum(add(xs, ys, 0), n)

def add_bit(bit: Bool, acc: +List<U32>, x: +List<U32>, n: +List<U32>) -> +List<U32>:
  match bit:
    case True{}:
      add_mod(acc, x, n)
    case False{}:
      acc

# The accumulator is the consumed bit prefix times x modulo n.
def step_bits(bits: Nat, +word: U32, acc: +List<U32>, +x: +List<U32>, +n: +List<U32>) -> +List<U32>:
  match bits:
    case 0n:
      acc
    case 1n+rest:
      +a = acc
      next = add_bit((word >= 32768 : U32), add_mod(a, a, n), x, n)
      step_bits(rest, (word * 2 % 65536 : U32), next, x, n)

def square_fold(words: +List<U32>, acc: +List<U32>, +x: +List<U32>, +n: +List<U32>) -> +List<U32>:
  match words:
    case Nil{}:
      acc
    case word <> tail:
      square_fold(tail, step_bits(16n, word, acc, x, n), x, n)

def same(xs: +List<U32>, ys: +List<U32>) -> Bool:
  match xs ys:
    case Nil{} Nil{}:
      True{}
    case Con{x, xt} Con{y, yt}:
      U32.is_eq(x, y) && same(xt, yt)
    case _ _:
      False{}

def residue(+count: Nat, +n: +List<U32>, +signature: +List<U32>, padding: U32) -> +List<U32>:
  squared = square_fold(List.reverse(&2, U32, signature), pack(count, []), signature, n)
  add_mod(squared, padding <> pack(Nat.sub(count, 1n), []), n)

def sub_borrow(pair: (U32 & +List<U32>)) -> Bool:
  match pair:
    case (1, _):
      True{}
    case _:
      False{}

def limbs_ok(count: Nat, xs: +List<U32>, +top_min: U32, top_ok: Bool) -> Bool:
  match count xs:
    case 0n Nil{}:
      top_ok
    case 1n+n Con{+h, t}:
      U32.is_lt(h, 65536) && limbs_ok(n, t, top_min, U32.is_le(top_min, h))
    case _ _:
      False{}

def modulus_shape(n: +List<U32>) -> Bool:
  match n:
    case h <> _:
      U32.is_eq(U32.and(h, 3), 1)
    case Nil{}:
      False{}

def checked_key(width: Width, modulus: +List<U32>, width_ok: Bool, shape_ok: Bool) -> Result<&2, &2, VerifyError, PublicKey>:
  match width_ok shape_ok:
    case False{} _:
      Fail{Invalid{WrongModulusWidth{}}}
    case True{} False{}:
      Fail{Invalid{InvalidModulusShape{}}}
    case True{} True{}:
      Done{PublicKey{width, modulus}}

def validate_key(key: PublicKey) -> Result<&2, &2, VerifyError, PublicKey>:
  match key:
    case PublicKey{+width, +modulus}:
      checked_key(width, modulus, limbs_ok(width_limbs(width), modulus, 32768, False{}), modulus_shape(modulus))

def make_public_key.bytes(+width: Width, bytes: +List<U32>, byte_ok: Bool) -> Result<&2, &2, VerifyError, PublicKey>:
  match byte_ok:
    case False{}:
      Fail{Invalid{InvalidByte{}}}
    case True{}:
      validate_key(PublicKey{width, pack(width_limbs(width), bytes)})

def make_public_key.go(width: Width, +bytes: +List<U32>, bounded: Bool) -> Result<&2, &2, VerifyError, PublicKey>:
  match bounded:
    case False{}:
      Fail{Invalid{WrongModulusWidth{}}}
    case True{}:
      make_public_key.bytes(width, bytes, Validated.bytes_ok(bytes))

def make_public_key(+width: Width, +bytes: +List<U32>) -> Result<&2, &2, VerifyError, PublicKey>:
  +size = width_bytes(width)
  make_public_key.go(width, bytes, Cursor.fits(bytes, size) && Bool.not(Cursor.fits(bytes, U32.add(size, 1))))

def make_public_signature.bytes(+width: Width, bytes: +List<U32>, padding: U32, byte_ok: Bool) -> Result<&2, &2, VerifyError, PublicSig>:
  match byte_ok:
    case False{}:
      Fail{Invalid{InvalidByte{}}}
    case True{}:
      Done{PublicSig{width, pack(width_limbs(width), bytes), padding}}

def make_public_signature.go(width: Width, +bytes: +List<U32>, padding: U32, bounded: Bool, pad_ok: Bool) -> Result<&2, &2, VerifyError, PublicSig>:
  match bounded pad_ok:
    case False{} _:
      Fail{Invalid{SignatureWidthMismatch{}}}
    case True{} False{}:
      Fail{Invalid{PaddingOutOfRange{}}}
    case True{} True{}:
      make_public_signature.bytes(width, bytes, padding, Validated.bytes_ok(bytes))

def make_public_signature(+width: Width, +bytes: +List<U32>, +padding: U32) -> Result<&2, &2, VerifyError, PublicSig>:
  make_public_signature.go(width, bytes, padding, Bool.not(Cursor.fits(bytes, U32.add(width_bytes(width), 1))),
    U32.is_lt(padding, 65536))

# BRC-206 result framing. Bound each field before copying its contents.
def field_result(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Result<&2, &2, VerifyError, Cursor.CursorExact>:
  match r:
    case Done{field}:
      Done{field}
    case Fail{Cursor.BadByte{}}:
      Fail{Invalid{InvalidByte{}}}
    case Fail{_}:
      Fail{Invalid{MalformedFrame{}}}

def read_field.body(bytes: +List<U32>, bound: U32, len: U32, len_is_bytes: Bool) -> Result<&2, &2, VerifyError, Cursor.CursorExact>:
  match len_is_bytes:
    case False{}:
      Fail{Invalid{InvalidByte{}}}
    case True{}:
      field_result(Cursor.read_exact(bound, len, Cursor.Cursor{bytes}))

def read_field(bytes: +List<U32>, bound: U32) -> Result<&2, &2, VerifyError, Cursor.CursorExact>:
  match bytes:
    case +lo <> +hi <> rest:
      read_field.body(rest, bound, (lo + 256 * hi : U32), (lo < 256 : U32) && (hi < 256 : U32))
    case _:
      Fail{Invalid{MalformedFrame{}}}

def magnitude.sign(bytes: +List<U32>, needs_sign: Bool) -> Result<&2, &2, VerifyError, +List<U32>>:
  match needs_sign:
    case False{}:
      Fail{Invalid{NonMinimalNumber{}}}
    case True{}:
      Done{List.reverse(&2, U32, bytes)}

def magnitude.positive(bytes: +List<U32>, negative: Bool) -> Result<&2, &2, VerifyError, +List<U32>>:
  match negative:
    case True{}:
      Fail{Invalid{NegativeNumber{}}}
    case False{}:
      Done{List.reverse(&2, U32, bytes)}

def magnitude.reversed(bytes: +List<U32>) -> Result<&2, &2, VerifyError, +List<U32>>:
  match bytes:
    case Nil{}:
      Done{Nil{}}
    case [0]:
      Fail{Invalid{NonMinimalNumber{}}}
    case 0 <> +h <> t:
      magnitude.sign(h <> t, U32.is_le(128, h))
    case +h <> t:
      magnitude.positive(h <> t, U32.is_le(128, h))

def magnitude(bytes: +List<U32>) -> Result<&2, &2, VerifyError, +List<U32>>:
  magnitude.reversed(List.reverse(&2, U32, bytes))

def parse_key.number(width: Width, number: Result<&2, &2, VerifyError, +List<U32>>) -> Result<&2, &2, VerifyError, PublicKey>:
  match number:
    case Fail{e}:
      Fail{e}
    case Done{bytes}:
      make_public_key(width, bytes)

def parse_key.field(width: Width, r: Result<&2, &2, VerifyError, Cursor.CursorExact>) -> Result<&2, &2, VerifyError, PublicKey>:
  match r:
    case Done{Cursor.CursorExact{bytes, Cursor.Cursor{Nil{}}}}:
      parse_key.number(width, magnitude(bytes))
    case Done{_}:
      Fail{Invalid{MalformedFrame{}}}
    case Fail{e}:
      Fail{e}

def parse_key_result(+width: Width, ciphertext: +List<U32>) -> Result<&2, &2, VerifyError, PublicKey>:
  parse_key.field(width, read_field(ciphertext, U32.add(width_bytes(width), 1)))

def padding_value(bytes: +List<U32>) -> Result<&2, &2, VerifyError, U32>:
  match bytes:
    case Nil{}:
      Done{0}
    case [lo]:
      Done{lo}
    case [lo, hi]:
      Done{(lo + 256 * hi : U32)}
    case _:
      Fail{Invalid{PaddingOutOfRange{}}}

def parse_padding(number: Result<&2, &2, VerifyError, +List<U32>>) -> Result<&2, &2, VerifyError, U32>:
  match number:
    case Fail{e}:
      Fail{e}
    case Done{bytes}:
      padding_value(bytes)

def signature_range(sig: PublicSig, below_modulus: Bool) -> Result<&2, &2, VerifyError, PublicSig>:
  match below_modulus:
    case False{}:
      Fail{Invalid{SignatureOutOfRange{}}}
    case True{}:
      Done{sig}

def parse_sign.pack(+width: Width, modulus: +List<U32>, bytes: +List<U32>, padding: U32, short: Bool) -> Result<&2, &2, VerifyError, PublicSig>:
  match short:
    case True{}:
      Fail{Unsupported{ShortSignatureEncoding{}}}
    case False{}:
      +sig = pack(width_limbs(width), bytes)
      signature_range(PublicSig{width, sig, padding}, sub_borrow(sub(sig, modulus, 0)))

def parse_sign.numbers(+width: Width, modulus: +List<U32>, sig: Result<&2, &2, VerifyError, +List<U32>>, pad: Result<&2, &2, VerifyError, U32>, short: Bool) -> Result<&2, &2, VerifyError, PublicSig>:
  match sig pad:
    case Fail{e} _:
      Fail{e}
    case Done{_} Fail{e}:
      Fail{e}
    case Done{bytes} Done{value}:
      parse_sign.pack(width, modulus, bytes, value, short)

def parse_sign.pad(+key: PublicKey, +sig_field: +List<U32>, r: Result<&2, &2, VerifyError, Cursor.CursorExact>) -> Result<&2, &2, VerifyError, PublicSig>:
  match key r:
    case PublicKey{+width, modulus} Done{Cursor.CursorExact{pad, Cursor.Cursor{Nil{}}}}:
      parse_sign.numbers(width, modulus, magnitude(sig_field), parse_padding(magnitude(pad)),
        Bool.not(Cursor.fits(sig_field, width_bytes(width))))
    case _ Fail{e}:
      Fail{e}
    case _ Done{_}:
      Fail{Invalid{MalformedFrame{}}}

def parse_sign.sig(key: PublicKey, r: Result<&2, &2, VerifyError, Cursor.CursorExact>) -> Result<&2, &2, VerifyError, PublicSig>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{Cursor.CursorExact{sig, Cursor.Cursor{rest}}}:
      parse_sign.pad(key, sig, read_field(rest, 3))

def parse_sign.key(r: Result<&2, &2, VerifyError, PublicKey>, ciphertext: +List<U32>) -> Result<&2, &2, VerifyError, PublicSig>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{PublicKey{+width, modulus}}:
      parse_sign.sig(PublicKey{width, modulus}, read_field(ciphertext, U32.add(width_bytes(width), 1)))

def parse_sign_result(key: PublicKey, ciphertext: +List<U32>) -> Result<&2, &2, VerifyError, PublicSig>:
  parse_sign.key(validate_key(key), ciphertext)

# Validate the byte domain and stop when the first extra byte is observed.
# The counter is a U32, bounded at 1 MiB.
def message_length.go(bytes: +List<U32>, +count: U32, byte_ok: Bool) -> Result<&2, &2, VerifyError, U32>:
  match bytes count byte_ok:
    case _ _ False{}:
      Fail{Invalid{InvalidByte{}}}
    case Nil{} _ True{}:
      Done{count}
    case Con{_, _} 1048576 True{}:
      Fail{ResourceLimit{MessageBytes{}}}
    case Con{h, tail} _ True{}:
      message_length.go(tail, U32.add(count, 1), U32.is_lt(h, 256))

def message_length(bytes: +List<U32>) -> Result<&2, &2, VerifyError, U32>:
  message_length.go(bytes, 0, True{})

def final_block(state: Hash.State, +prefix: +List<U32>, length_bytes: +List<U32>, single: Bool) -> +List<U32>:
  match single:
    case True{}:
      Hash.sha256.finish(Hash.compress(state, List.append(&2, U32, prefix, length_bytes)))
    case False{}:
      Hash.sha256.finish(Hash.compress(Hash.compress(state, prefix), Hash.zeros(56n, length_bytes)))

def finalize_padding(bytes_left: U32, count_bits: U32, state: Hash.State, block: +List<U32>, single: Bool) -> +List<U32>:
  length_bytes = List.append(&2, U32, [0, 0, 0, 0], Hash.put_u32_be(count_bits))
  padded = List.reverse(&2, U32, Hash.zeros(U32.to_nat(bytes_left), 128 <> block))
  final_block(state, padded, length_bytes, single)

def finalize_hash.blocks(single: Bool, remaining: U32, count_bits: U32, state: Hash.State, block: +List<U32>) -> +List<U32>:
  match single:
    case True{}:
      finalize_padding(U32.sub(remaining, 8), count_bits, state, block, True{})
    case False{}:
      finalize_padding(remaining, count_bits, state, block, False{})

def finalize_hash(+count: U32, state: Hash.State, block: +List<U32>) -> +List<U32>:
  +remaining = U32.sub(63, U32.mod(count, 64))
  # For a 2-block suffix fill the remainder of the current block first.
  finalize_hash.blocks(U32.is_le(8, remaining), remaining, U32.mul(count, 8), state, block)

def hash_blocks(bytes: +List<U32>, +count: U32, space: Nat, state: Hash.State, block: +List<U32>) -> +List<U32>:
  match bytes space:
    case Nil{} _:
      finalize_hash(count, state, block)
    case Con{h, tail} 0n:
      hash_blocks(tail, count, 63n, Hash.compress(state, List.reverse(&2, U32, h <> block)), Nil{})
    case Con{h, tail} 1n+n:
      hash_blocks(tail, count, n, state, h <> block)

def digest_length(bytes: +List<U32>, r: Result<&2, &2, VerifyError, U32>) -> Result<&2, &2, VerifyError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{count}:
      Done{hash_blocks(bytes, count, 63n, Hash.init_state(), Nil{})}

def message_digest(+bytes: +List<U32>) -> Result<&2, &2, VerifyError, +List<U32>>:
  digest_length(bytes, message_length(bytes))

def verify_equal(ok: Bool) -> Result<&2, &2, VerifyError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{Invalid{SignatureMismatch{}}}

def verify_message(message: +List<U32>, +count: Nat, modulus: +List<U32>, sig: +List<U32>, padding: U32, length: Result<&2, &2, VerifyError, U32>) -> Result<&2, &2, VerifyError, Unit>:
  match length:
    case Fail{e}:
      Fail{e}
    case Done{m}:
      actual digest = residue(count, modulus, sig, padding) hash_blocks(message, m, 63n, Hash.init_state(), Nil{})
      verify_equal(same(actual, pack(count, digest)))

def verify_range(+message: +List<U32>, count: Nat, modulus: +List<U32>, sig: +List<U32>, pad: U32, below_modulus: Bool) -> Result<&2, &2, VerifyError, Unit>:
  match below_modulus:
    case False{}:
      Fail{Invalid{SignatureOutOfRange{}}}
    case True{}:
      verify_message(message, count, modulus, sig, pad, message_length(message))

def verify_signature_shape(message: +List<U32>, count: Nat, +modulus: +List<U32>, +sig: +List<U32>, pad: U32, width_ok: Bool, pad_ok: Bool) -> Result<&2, &2, VerifyError, Unit>:
  match width_ok pad_ok:
    case False{} _:
      Fail{Invalid{SignatureWidthMismatch{}}}
    case True{} False{}:
      Fail{Invalid{PaddingOutOfRange{}}}
    case True{} True{}:
      verify_range(message, count, modulus, sig, pad, sub_borrow(sub(sig, modulus, 0)))

def verify_key(r: Result<&2, &2, VerifyError, PublicKey>, message: +List<U32>, sig: PublicSig) -> Result<&2, &2, VerifyError, Unit>:
  match r sig:
    case Fail{e} _:
      Fail{e}
    case Done{PublicKey{+width, modulus}} PublicSig{sig_width, +limbs, +padding}:
      +count = width_limbs(width)
      verify_signature_shape(message, count, modulus, limbs, padding,
        U32.is_eq(width_bytes(width), width_bytes(sig_width)) && limbs_ok(count, limbs, 0, True{}),
        U32.is_lt(padding, 65536))

def verify(key: PublicKey, message: +List<U32>, signature: PublicSig) -> Result<&2, &2, VerifyError, Unit>:
  verify_key(validate_key(key), message, signature)

def verify_transcript.sig(key: PublicKey, message: +List<U32>, signature: Result<&2, &2, VerifyError, PublicSig>) -> Result<&2, &2, VerifyError, Unit>:
  match signature:
    case Fail{e}:
      Fail{e}
    case Done{sig}:
      verify(key, message, sig)

def verify_transcript.key(key: Result<&2, &2, VerifyError, PublicKey>, message: +List<U32>, sign_result: +List<U32>) -> Result<&2, &2, VerifyError, Unit>:
  match key:
    case Fail{e}:
      Fail{e}
    case Done{+pk}:
      verify_transcript.sig(pk, message, parse_sign_result(pk, sign_result))

def verify_transcript(width: Width, message: +List<U32>, key_result: +List<U32>, sign_result: +List<U32>) -> Result<&2, &2, VerifyError, Unit>:
  verify_transcript.key(parse_key_result(width, key_result), message, sign_result)
