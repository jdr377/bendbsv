import Base
import ../primitives/fe256.bend as Fe256
import ../primitives/bytes.bend as Bytes
import ../primitives/validated.bend as Validated

# ==============================================================================
# Public-key decoding/validation (bsv-plan-publickey-codec)
#
# SEC 1 SEC-encoded secp256k1 public keys.
# ReferenceRepos/BRCs/wallet/0100.md,
# ReferenceRepos/ts-stack/packages/sdk/src/primitives/PublicKey.ts.
# Fe256 is 8 limbs of 32 bits, little-endian; SEC wire coordinates are
# big-endian groups of 4 aligned bytes packed per U32.
#
# Supported encodings:
#   0x02 + 32-byte x-coordinate   compressed, y even
#   0x03 + 32-byte x-coordinate   compressed, y odd
#   0x04 + 64-byte x || y         uncompressed
# Rejected encodings:
#   0x00 (infinity), 0x06 / 0x07 (hybrid), any other prefix byte
#
# Validation:
#   1. prefix in {2,3,4}; exact lengths 33 / 65 bytes; every byte < 256
#   2. x and y are < p (cmp256(x, p256()) == 1n iff x < p)
#   3. curve equation y^2 == x^3 + 7 (mod p) for uncompressed keys;
#      compressed keys recover y via y = (x^3+7)^((p+1)/4) (mod p) and
#      select the root with the prefix parity (only root below p accepted).
# ==============================================================================

type SecError is Data:
  BadPrefix{}
  BadLength{}
  CoordinateOutOfRange{}
  OffCurve{}
  HybridUnsupported{}
  InfinityRejected{}

type SecPubKey is Data:
  SecPubKey{+x: Fe256.Fe256, +y: Fe256.Fe256}

# --- byte <-> Fe256 packing ---

def u32_to_le_bytes(+x: U32) -> +List<U32>:
  [U32.and(x, 255), U32.and(U32.shrn(x, 8n), 255), U32.and(U32.shrn(x, 16n), 255), U32.and(U32.shrn(x, 24n), 255)]

def pack_be(+b0: U32, +b1: U32, +b2: U32, +b3: U32) -> U32:
  U32.add(U32.add(U32.shln(b0, 24n), U32.shln(b1, 16n)), U32.add(U32.shln(b2, 8n), b3))

def bytes_to_fe256(+bs: +List<U32>) -> Fe256.Fe256:
  match bs:
    case b0 <> b1 <> b2 <> b3 <> b4 <> b5 <> b6 <> b7 <> b8 <> b9 <> b10 <> b11 <> b12 <> b13 <> b14 <> b15 <> b16 <> b17 <> b18 <> b19 <> b20 <> b21 <> b22 <> b23 <> b24 <> b25 <> b26 <> b27 <> b28 <> b29 <> b30 <> b31 <> Nil{}:
      Fe256.Fe256{
        pack_be(b28, b29, b30, b31),
        pack_be(b24, b25, b26, b27),
        pack_be(b20, b21, b22, b23),
        pack_be(b16, b17, b18, b19),
        pack_be(b12, b13, b14, b15),
        pack_be(b8, b9, b10, b11),
        pack_be(b4, b5, b6, b7),
        pack_be(b0, b1, b2, b3)
      }
    case _:
      Fe256.Fe256{0, 0, 0, 0, 0, 0, 0, 0}

def pack32(b0: U32, b1: U32, b2: U32, b3: U32, b4: U32, b5: U32, b6: U32, b7: U32,
           b8: U32, b9: U32, b10: U32, b11: U32, b12: U32, b13: U32, b14: U32, b15: U32,
           b16: U32, b17: U32, b18: U32, b19: U32, b20: U32, b21: U32, b22: U32, b23: U32,
           b24: U32, b25: U32, b26: U32, b27: U32, b28: U32, b29: U32, b30: U32, b31: U32) -> Fe256.Fe256:
  Fe256.Fe256{
    pack_be(b28, b29, b30, b31),
    pack_be(b24, b25, b26, b27),
    pack_be(b20, b21, b22, b23),
    pack_be(b16, b17, b18, b19),
    pack_be(b12, b13, b14, b15),
    pack_be(b8, b9, b10, b11),
    pack_be(b4, b5, b6, b7),
    pack_be(b0, b1, b2, b3)
  }

def decode_x64(+bs: +List<U32>) -> Fe256.Fe256:
  match bs:
    case b0 <> b1 <> b2 <> b3 <> b4 <> b5 <> b6 <> b7 <> b8 <> b9 <> b10 <> b11 <> b12 <> b13 <> b14 <> b15 <> b16 <> b17 <> b18 <> b19 <> b20 <> b21 <> b22 <> b23 <> b24 <> b25 <> b26 <> b27 <> b28 <> b29 <> b30 <> b31 <> _:
      pack32(b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15, b16, b17, b18, b19, b20, b21, b22, b23, b24, b25, b26, b27, b28, b29, b30, b31)
    case _:
      Fe256.Fe256{0, 0, 0, 0, 0, 0, 0, 0}

def decode_y64(+bs: +List<U32>) -> Fe256.Fe256:
  match bs:
    case b0 <> b1 <> b2 <> b3 <> b4 <> b5 <> b6 <> b7 <> b8 <> b9 <> b10 <> b11 <> b12 <> b13 <> b14 <> b15 <> b16 <> b17 <> b18 <> b19 <> b20 <> b21 <> b22 <> b23 <> b24 <> b25 <> b26 <> b27 <> b28 <> b29 <> b30 <> b31 <> c0 <> c1 <> c2 <> c3 <> c4 <> c5 <> c6 <> c7 <> c8 <> c9 <> c10 <> c11 <> c12 <> c13 <> c14 <> c15 <> c16 <> c17 <> c18 <> c19 <> c20 <> c21 <> c22 <> c23 <> c24 <> c25 <> c26 <> c27 <> c28 <> c29 <> c30 <> c31 <> Nil{}:
      pack32(c0, c1, c2, c3, c4, c5, c6, c7, c8, c9, c10, c11, c12, c13, c14, c15, c16, c17, c18, c19, c20, c21, c22, c23, c24, c25, c26, c27, c28, c29, c30, c31)
    case _:
      Fe256.Fe256{0, 0, 0, 0, 0, 0, 0, 0}

def value_bytes_decompose(value: Fe256.Fe256) -> +List<U32>:
  match value:
    case Fe256.Fe256{+l0, +l1, +l2, +l3, +l4, +l5, +l6, +l7}:
      List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, u32_to_le_bytes(l0), u32_to_le_bytes(l1)), u32_to_le_bytes(l2)), u32_to_le_bytes(l3)), u32_to_le_bytes(l4)), u32_to_le_bytes(l5)), u32_to_le_bytes(l6)), u32_to_le_bytes(l7))

def fe256_to_be_bytes_reversed(value: Fe256.Fe256) -> +List<U32>:
  Bytes.reverse(value_bytes_decompose(value))

# --- prefix and shape checks ---

def exactly(+n: Nat, +xs: +List<U32>) -> Bool:
  (Validated.count_at_least(n, xs) && Validated.rest_is_nil(Validated.drop_n(n, xs)))

def exactly_32(+xs: +List<U32>) -> Bool:
  exactly(32n, xs)

def exactly_64(+xs: +List<U32>) -> Bool:
  exactly(64n, xs)

def exactly_33(+xs: +List<U32>) -> Bool:
  exactly(33n, xs)

def exactly_65(+xs: +List<U32>) -> Bool:
  exactly(65n, xs)

def bytes_ok(+xs: +List<U32>) -> Bool:
  Validated.bytes_ok(xs)

# --- field arithmetic helpers ---

def seven_fe() -> Fe256.Fe256:
  Fe256.Fe256{7, 0, 0, 0, 0, 0, 0, 0}

def in_range_go(code: Nat) -> Bool:
  match code:
    case 1n:
      True{}
    case 0n:
      False{}
    case _:
      False{}

def in_range(+a: Fe256.Fe256) -> Bool:
  in_range_go(Fe256.cmp256(a, Fe256.p256()))

def curve_eq_final(+y: Fe256.Fe256, rhs_field: Fe256.Fe256) -> Bool:
  Fe256.eq256(Fe256.mul256(y, y), rhs_field)

def curve_eq(+x: Fe256.Fe256, +y: Fe256.Fe256) -> Bool:
  curve_eq_final(y, Fe256.add256(Fe256.mul256(Fe256.mul256(x, x), x), seven_fe()))

def fe_is_odd(y: Fe256.Fe256) -> Bool:
  match y:
    case Fe256.Fe256{+l0, +l1, +l2, +l3, +l4, +l5, +l6, +l7}:
      U32.is_eq(U32.and(l0, 1), 1)

# --- (p+1)/4 square-root chain: y = a ^ ((p+1)/4) mod p, p = 2^256 - 2^32 - 977 ---


def exp_q_bits() -> +List<U32>:
  [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 1, 1, 0, 0]

def mod_pow_go(+bits: +List<U32>, +acc: Fe256.Fe256, +base: Fe256.Fe256) -> Fe256.Fe256:
  match bits:
    case Nil{}:
      acc
    case Con{h, t}:
      match h:
        case 1:
          +sq = Fe256.mul256(acc, acc)
          +plu = Fe256.mul256(sq, base)
          mod_pow_go(t, plu, base)
        case _:
          +sq = Fe256.mul256(acc, acc)
          mod_pow_go(t, sq, base)

def mod_pow(+base: Fe256.Fe256, +bits: +List<U32>) -> Fe256.Fe256:
  mod_pow_go(bits, Fe256.one256(), base)

def sqrt_p(+a: Fe256.Fe256) -> Fe256.Fe256:
  mod_pow(a, exp_q_bits())

# --- decode / encode chain (callees first) ---

def y_checked(+x: Fe256.Fe256) -> Fe256.Fe256:
  sqrt_p(Fe256.add256(Fe256.mul256(Fe256.mul256(x, x), x), seven_fe()))

def decode_compressed_parity_2(+x: Fe256.Fe256, +y: Fe256.Fe256, is_odd: Bool, is_zero: Bool) -> Result<&2, &2, SecError, SecPubKey>:
  match is_odd:
    case True{}:
      match is_zero:
        case True{}:
          Fail{OffCurve{}}
        case False{}:
          Done{SecPubKey{x, Fe256.sub256(Fe256.p256(), y)}}
    case False{}:
      Done{SecPubKey{x, y}}

def decode_compressed_parity_3(+x: Fe256.Fe256, +y: Fe256.Fe256, is_odd: Bool, is_zero: Bool) -> Result<&2, &2, SecError, SecPubKey>:
  match is_odd:
    case True{}:
      Done{SecPubKey{x, y}}
    case False{}:
      match is_zero:
        case True{}:
          Fail{OffCurve{}}
        case False{}:
          Done{SecPubKey{x, Fe256.sub256(Fe256.p256(), y)}}


# --- uncompressed keys ---

def decode_compressed_parity(prefix: U32, +x: Fe256.Fe256, +y: Fe256.Fe256, is_odd: Bool, is_zero: Bool) -> Result<&2, &2, SecError, SecPubKey>:
  match prefix:
    case 2:
      decode_compressed_parity_2(x, y, is_odd, is_zero)
    case _:
      decode_compressed_parity_3(x, y, is_odd, is_zero)

def decode_uncompressed_curve(+x: Fe256.Fe256, +y: Fe256.Fe256, on_curve: Bool) -> Result<&2, &2, SecError, SecPubKey>:
  match on_curve:
    case True{}:
      Done{SecPubKey{x, y}}
    case False{}:
      Fail{OffCurve{}}

# --- top-level dispatch ---

def decode_uncompressed_coords(+x: Fe256.Fe256, +y: Fe256.Fe256, x_ok: Bool, y_ok: Bool) -> Result<&2, &2, SecError, SecPubKey>:
  match x_ok:
    case True{}:
      match y_ok:
        case True{}:
          decode_uncompressed_curve(x, y, curve_eq(x, y))
        case False{}:
          Fail{CoordinateOutOfRange{}}
    case False{}:
      Fail{CoordinateOutOfRange{}}

def decode_uncompressed_bytes(+rest: +List<U32>, ok: Bool) -> Result<&2, &2, SecError, SecPubKey>:
  match ok:
    case True{}:
      +x = decode_x64(rest)
      +y = decode_y64(rest)
      decode_uncompressed_coords(x, y, in_range(x), in_range(y))
    case False{}:
      Fail{BadLength{}}

def decode_uncompressed_shape(+rest: +List<U32>, shape_ok: Bool) -> Result<&2, &2, SecError, SecPubKey>:
  match shape_ok:
    case True{}:
      decode_uncompressed_bytes(rest, bytes_ok(rest))
    case False{}:
      Fail{BadLength{}}

def decode_uncompressed(+rest: +List<U32>) -> Result<&2, &2, SecError, SecPubKey>:
  decode_uncompressed_shape(rest, exactly_64(rest))

def decode_compressed_curve(prefix: U32, +x: Fe256.Fe256, +y: Fe256.Fe256, curve_ok: Bool) -> Result<&2, &2, SecError, SecPubKey>:
  match curve_ok:
    case True{}:
      decode_compressed_parity(prefix, x, y, fe_is_odd(y), Fe256.eq256(y, Fe256.zero256()))
    case False{}:
      Fail{OffCurve{}}

def decode_compressed_range(prefix: U32, +x: Fe256.Fe256, x_ok: Bool) -> Result<&2, &2, SecError, SecPubKey>:
  match x_ok:
    case True{}:
      +y = y_checked(x)
      decode_compressed_curve(prefix, x, y, Fe256.eq256(Fe256.mul256(y, y), Fe256.add256(Fe256.mul256(Fe256.mul256(x, x), x), seven_fe())))
    case False{}:
      Fail{CoordinateOutOfRange{}}

def decode_compressed_bytes(prefix: U32, +rest: +List<U32>, ok: Bool) -> Result<&2, &2, SecError, SecPubKey>:
  match ok:
    case True{}:
      decode_compressed_range(prefix, bytes_to_fe256(rest), in_range(bytes_to_fe256(rest)))
    case False{}:
      Fail{BadLength{}}

def decode_compressed_shape(prefix: U32, +rest: +List<U32>, shape_ok: Bool) -> Result<&2, &2, SecError, SecPubKey>:
  match shape_ok:
    case True{}:
      decode_compressed_bytes(prefix, rest, bytes_ok(rest))
    case False{}:
      Fail{BadLength{}}

def decode_compressed(prefix: U32, +rest: +List<U32>) -> Result<&2, &2, SecError, SecPubKey>:
  decode_compressed_shape(prefix, rest, exactly_32(rest))

def encode_sec_parity(+x: Fe256.Fe256, is_odd: Bool) -> +List<U32>:
  match is_odd:
    case True{}:
      List.append(&2, U32, [3], fe256_to_be_bytes_reversed(x))
    case False{}:
      List.append(&2, U32, [2], fe256_to_be_bytes_reversed(x))

def encode_sec_pubkey(+x: Fe256.Fe256, +y: Fe256.Fe256) -> +List<U32>:
  encode_sec_parity(x, fe_is_odd(y))

def encode_sec_pubkey_checked.curve(on_curve: Bool, +x: Fe256.Fe256, +y: Fe256.Fe256) -> Result<&2, &2, SecError, +List<U32>>:
  match on_curve:
    case True{}:
      Done{encode_sec_pubkey(x, y)}
    case False{}:
      Fail{OffCurve{}}

def encode_sec_pubkey_checked.coords(in_field: Bool, +x: Fe256.Fe256, +y: Fe256.Fe256) -> Result<&2, &2, SecError, +List<U32>>:
  match in_field:
    case True{}:
      encode_sec_pubkey_checked.curve(curve_eq(x, y), x, y)
    case False{}:
      Fail{CoordinateOutOfRange{}}

def encode_sec_pubkey_checked(+x: Fe256.Fe256, +y: Fe256.Fe256) -> Result<&2, &2, SecError, +List<U32>>:
  encode_sec_pubkey_checked.coords(in_range(x) && in_range(y), x, y)

def encode_sec_uncompressed_pubkey(+x: Fe256.Fe256, +y: Fe256.Fe256) -> +List<U32>:
  List.append(&2, U32, List.append(&2, U32, [4], fe256_to_be_bytes_reversed(x)), fe256_to_be_bytes_reversed(y))

def decode_dispatch(prefix: U32, +rest: +List<U32>) -> Result<&2, &2, SecError, SecPubKey>:
  match prefix:
    case 0:
      Fail{InfinityRejected{}}
    case 2:
      decode_compressed(prefix, rest)
    case 3:
      decode_compressed(prefix, rest)
    case 4:
      decode_uncompressed(rest)
    case 6:
      Fail{HybridUnsupported{}}
    case 7:
      Fail{HybridUnsupported{}}
    case _:
      Fail{BadPrefix{}}

def decode_sec_pubkey(+bs: +List<U32>) -> Result<&2, &2, SecError, SecPubKey>:
  match bs:
    case Nil{}:
      Fail{BadLength{}}
    case Con{prefix, rest}:
      decode_dispatch(prefix, rest)

# --- SEC 1 encode ---

