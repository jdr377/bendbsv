import Base

# ==============================================================================
# Byte Utilities: Endianness, Hex, and Conversions
# Reference TS: ReferenceRepos/ts-stack/packages/sdk/src/primitives/hex.ts
# Reference TS: ReferenceRepos/ts-stack/packages/sdk/src/primitives/WriterUint8Array.ts (writeReverse)
# ==============================================================================

# Reverses a byte array. Applied once it converts between little-endian and
# big-endian wire order (Bitcoin txid / Merkle-root byte order); applied twice
# it is the identity. Mirrors the writeReverse/readReverse byte-reversal loop
# of the TypeScript reference implementation.
def reverse(xs: +List<U32>) -> +List<U32>:
  List.reverse(&2, U32, xs)

# Returns the number of bytes in the array.
def len(xs: List<U32>) -> Nat:
  List.length(&1, U32, xs)

# Concatenates two byte arrays.
def append(xs: List<U32>, ys: List<U32>) -> List<U32>:
  List.append(&1, U32, xs, ys)

# Returns the first n bytes of the array (fewer if the array is shorter).
def take(n: Nat, xs: List<U32>) -> List<U32>:
  List.take(&1, U32, xs, n)

# Drops the first n bytes of the array.
def drop(n: Nat, xs: List<U32>) -> List<U32>:
  List.drop(&1, U32, xs, n)

# Returns up to len_ bytes starting at position start (clamped to the array).
def slice(start: Nat, len_: Nat, xs: List<U32>) -> List<U32>:
  take(len_, drop(start, xs))

# ============================================================================
# Hex encode/decode (lowercase, even length — TS hex.ts normalizeHex style)
# ============================================================================

def hex_digit.pick(n: U32, small: Bool) -> Char:
  match small:
    case True{}:
      Chr{(48 + n : U32)}
    case False{}:
      Chr{(87 + n : U32)}

# Maps a nibble value (0..15, reduced modulo 16) to its lowercase hex digit.
def hex_digit(d: U32) -> Char:
  +n = U32.and(d, 15)
  hex_digit.pick(n, U32.is_lt(n, 10))

# Encodes one byte (reduced modulo 256) as two lowercase hex characters.
def byte_hex(+b: U32) -> String:
  SCon{hex_digit(U32.shrn(b, 4n)), SCon{hex_digit(b), SNil{}}}

# Encodes a byte array as a lowercase hexadecimal string (even length).
def to_hex(xs: List<U32>) -> String:
  match xs:
    case Nil{}:
      SNil{}
    case h <> t:
      byte_hex(h) ++ to_hex(t)

def from_hex_digit.step3b(code: U32, gate: Bool) -> Maybe<U32>:
  match gate:
    case True{}:
      Some{U32.sub(code, 48)}
    case False{}:
      None{}

def from_hex_digit.step3(+code: U32) -> Maybe<U32>:
  from_hex_digit.step3b(code, U32.is_lt(U32.sub(code, 48), 10))

def from_hex_digit.step4b(code: U32, gate: Bool) -> Maybe<U32>:
  match gate:
    case True{}:
      Some{U32.sub(code, 55)}
    case False{}:
      from_hex_digit.step3(code)

def from_hex_digit.step4(+code: U32) -> Maybe<U32>:
  from_hex_digit.step4b(code, U32.is_lt(U32.sub(code, 65), 6))

def from_hex_digit.step5(code: U32, gate: Bool) -> Maybe<U32>:
  match gate:
    case True{}:
      Some{U32.sub(code, 87)}
    case False{}:
      from_hex_digit.step4(code)

# Decodes one hex digit: '0'-'9', 'a'-'f' or 'A'-'F' to a nibble value.
def from_hex_digit(+code: Char) -> Maybe<U32>:
  match code:
    case Chr{x}:
      from_hex_digit.step5(x, U32.is_lt(U32.sub(x, 97), 6))

def from_hex.pair_value(d1: Char, d2: Char) -> Maybe<U32>:
  do Maybe<&1, U32>:
    v1 : U32 <- from_hex_digit(d1)
    v2 : U32 <- from_hex_digit(d2)
    return (v1 * 16 + v2 : U32)

# Decodes a lowercase/uppercase hex string to bytes. Odd-length strings and
# invalid digits decode to None.
def from_hex(s: String) -> Maybe<List<U32>>:
  match s:
    case SNil{}:
      Some{Nil{}}
    case SCon{d1, SCon{d2, rest}}:
      do Maybe<&1, List<U32>>:
        b : U32 <- from_hex.pair_value(d1, d2)
        tail : List<U32> <- from_hex(rest)
        return (b <> tail)
    case SCon{odd, SNil{}}:
      None{}
