import Base
import ../primitives/hash.bend as Hash
import ./validated.bend as Validated

# ==============================================================================
# Hash opcodes and bounded-word padding (bsv-plan-hash-extensions)
#
# Reference: ReferenceRepos/ts-stack/packages/sdk/src/primitives/Hash.ts
# Reference: NIST FIPS 180-4 (SHA-1, SHA-256), RIPEMD-160 (CRISP/1995)
#
# What this module is for:
#   * The Script profile's hash opcodes: OP_SHA256 (0xa8), OP_HASH256 (0xaa),
#     OP_SHA1 (0x85), OP_RIPEMD160 (0x86), OP_HASH160 (0xa9) -- direct opcode
#     wrappers reusing the audited functions below.
#   * SHA-1 and the checked Script digest wrappers use the shared 64-bit
#     padding in hash.bend. All length fields use two U32 limbs, and only
#     block positions and the small zero-padding count use Nat.
#
# Exact-output-length contract: sha256_* -> 32 bytes, sha1 -> 20 bytes,
# ripemd160_* -> 20 bytes, hash160 -> 20 bytes.
# ==============================================================================

# --------------------------------------------------------------------------
# SHA-1 (FIPS 180-4), big-endian words, bounded-word padding twin
# --------------------------------------------------------------------------

type S1State is Data:
  S1State{a: U32, b: U32, c: U32, d: U32, e: U32}

def word4_be(b0: U32, b1: U32, b2: U32, b3: U32) -> U32:
  U32.add(
    U32.add(U32.mul(b0, 16777216), U32.mul(b1, 65536)),
    U32.add(U32.mul(b2, 256), b3))

def sha1_init() -> S1State:
  S1State{
    word4_be(103, 69, 35, 1),
    word4_be(239, 205, 171, 137),
    word4_be(152, 186, 220, 254),
    word4_be(16, 50, 84, 118),
    word4_be(195, 210, 225, 240)
  }

def u32_of_k.sel(q20: Nat) -> U32:
  match q20:
    case 0n:
      1518500249   # 0x5A827999 for j in  0..19
    case 1n:
      1859775393   # 0x6ED9EBA1 for j in 20..39
    case 2n:
      2400959708   # 0x8F1BBCDC for j in 40..59
    case _:
      3395469782   # 0xCA62C1D6 for j in 60..79

def u32_of_k(j: Nat) -> U32:
  u32_of_k.sel(Nat.div(j, 20n))

def sha1_f.sel(q20: Nat, +b: U32, +c: U32, +d: U32) -> U32:
  match q20:
    case 0n:
      U32.or(U32.and(b, c), U32.and(U32.not(b), d))
    case 1n:
      U32.xor(U32.xor(b, c), d)
    case 2n:
      U32.or(U32.or(U32.and(b, c), U32.and(b, d)), U32.and(c, d))
    case _:
      U32.xor(U32.xor(b, c), d)

def sha1_f(j: Nat, b: U32, c: U32, d: U32) -> U32:
  sha1_f.sel(Nat.div(j, 20n), b, c, d)

def sha1_rotl(+w: U32, +n: Nat) -> U32:
  U32.or(U32.shln(w, n), U32.shrn(w, Nat.sub(32n, n)))

def sha1_words_go(+block: +List<U32>, k: Nat, +acc: +List<U32>) -> +List<U32>:
  match block:
    case Nil{}:
      acc
    case +b0 <> t0:
      match t0:
        case Nil{}:
          acc
        case +b1 <> t1:
          match t1:
            case Nil{}:
              acc
            case +b2 <> t2:
              match t2:
                case Nil{}:
                  acc
                case +b3 <> rest:
                  match k:
                    case 0n:
                      acc
                    case 1n+p:
                      sha1_words_go(rest, p, List.append(&2, U32, acc, [word4_be(b0, b1, b2, b3)]))

def sha1_words(+block: +List<U32>) -> +List<U32>:
  sha1_words_go(block, 16n, Nil{})

def sha1_nth(xs: +List<U32>, n: Nat) -> U32:
  match xs n:
    case Nil{} _:
      0
    case +h <> t 0n:
      h
    case h <> t 1n+p:
      sha1_nth(t, p)

def sha1_extend_next(+full: +List<U32>) -> U32:
  sha1_rotl(
    U32.xor(U32.xor(sha1_nth(full, Nat.sub(List.length(&2, U32, full), 3n)),
                    sha1_nth(full, Nat.sub(List.length(&2, U32, full), 8n))),
            U32.xor(sha1_nth(full, Nat.sub(List.length(&2, U32, full), 14n)),
                    sha1_nth(full, Nat.sub(List.length(&2, U32, full), 16n)))),
    1n)

def sha1_extend_go(count: Nat, +words: +List<U32>) -> +List<U32>:
  match count:
    case 0n:
      words
    case 1n+p:
      sha1_extend_go(p, List.append(&2, U32, words, [sha1_extend_next(words)]))

def sha1_extend(+words: +List<U32>) -> +List<U32>:
  sha1_extend_go(64n, words)

def sha1_ks_go(+count: Nat, +acc: +List<U32>) -> +List<U32>:
  match count:
    case 0n:
      List.reverse(&2, U32, acc)
    case 1n+p:
      sha1_ks_go(p, u32_of_k(Nat.sub(80n, count)) <> acc)

def sha1_ks() -> +List<U32>:
  sha1_ks_go(80n, Nil{})

def sha1_round_go(ws: +List<U32>, ks: +List<U32>, +a: U32, +b: U32, +c: U32, +d: U32, +e: U32, +j: Nat) -> S1State:
  match ws:
    case Nil{}:
      S1State{a, b, c, d, e}
    case w <> rest:
      match ks:
        case k <> krest:
          sha1_round_go(rest, krest,
            U32.add(U32.add(U32.add(U32.add(sha1_rotl(a, 5n), sha1_f(j, b, c, d)), e), k), w),
            a,
            sha1_rotl(b, 30n),
            c,
            d,
            Nat.add(j, 1n))
        case Nil{}:
          S1State{a, b, c, d, e}

def sha1_block(state: S1State, block: +List<U32>) -> S1State:
  match state:
    case S1State{a, b, c, d, e}:
      sha1_round_go(sha1_extend(sha1_words(block)), sha1_ks(), a, b, c, d, e, 0n)

def sha1_compress.go(r: S1State, state: S1State) -> S1State:
  match r:
    case S1State{na, nb, nc, nd, ne}:
      match state:
        case S1State{oa, ob, oc, od, oe}:
          S1State{U32.add(na, oa), U32.add(nb, ob), U32.add(nc, oc), U32.add(nd, od), U32.add(ne, oe)}

def sha1_compress(+state: S1State, block: +List<U32>) -> S1State:
  sha1_compress.go(sha1_block(state, block), state)

def sha1_process(+msg: +List<U32>, state: S1State, k: Nat, block: +List<U32>) -> S1State:
  match msg:
    case Nil{}:
      state
    case +h <> t:
      match k:
        case 0n:
          state
        case 1n+p:
          match p:
            case 0n:
              sha1_process(t, sha1_compress(state, List.append(&2, U32, block, [h])), 64n, Nil{})
            case 1n+pp:
              sha1_process(t, state, p, List.append(&2, U32, block, [h]))

def put_u32_be_local(+x: U32) -> +List<U32>:
  [ U32.and(U32.shrn(x, 24n), 255), U32.and(U32.shrn(x, 16n), 255),
    U32.and(U32.shrn(x, 8n), 255), U32.and(x, 255) ]

def sha1_finish(state: S1State) -> +List<U32>:
  match state:
    case S1State{a, b, c, d, e}:
      List.append(&2, U32, put_u32_be_local(a),
        List.append(&2, U32, put_u32_be_local(b),
          List.append(&2, U32, put_u32_be_local(c),
            List.append(&2, U32, put_u32_be_local(d), put_u32_be_local(e)))))

# Computes SHA-1 over a byte list (NIST FIPS 180-4), bounded-word padding.
def sha1_unchecked(msg: +List<U32>) -> +List<U32>:
  sha1_finish(sha1_process(Hash.pad(msg), sha1_init(), 64n, Nil{}))

# An empty result is outside every digest width.
def digest_bytes(checked: Result<&2, &2, Hash.HashError, +List<U32>>) -> +List<U32>:
  match checked:
    case Done{digest}:
      digest
    case Fail{_}:
      Nil{}

def sha256_bounded_checked(+msg: +List<U32>) -> Result<&2, &2, Hash.HashError, +List<U32>>:
  Hash.sha256_checked(msg)

def sha256_bounded(+msg: +List<U32>) -> +List<U32>:
  digest_bytes(sha256_bounded_checked(msg))

def hash256_bounded_checked(+msg: +List<U32>) -> Result<&2, &2, Hash.HashError, +List<U32>>:
  Hash.hash256_checked(msg)

def hash256_bounded(+msg: +List<U32>) -> +List<U32>:
  digest_bytes(hash256_bounded_checked(msg))

def ripemd160_bounded_checked(+msg: +List<U32>) -> Result<&2, &2, Hash.HashError, +List<U32>>:
  Hash.ripemd160_checked(msg)

def ripemd160_bounded(+msg: +List<U32>) -> +List<U32>:
  digest_bytes(ripemd160_bounded_checked(msg))

def hash160_bounded_checked(+msg: +List<U32>) -> Result<&2, &2, Hash.HashError, +List<U32>>:
  Hash.checked(~Hash.hash160, msg, Validated.bytes_ok(msg))

def hash160_bounded(+msg: +List<U32>) -> +List<U32>:
  digest_bytes(hash160_bounded_checked(msg))

def sha1_checked(+msg: +List<U32>) -> Result<&2, &2, Hash.HashError, +List<U32>>:
  Hash.checked(~sha1_unchecked, msg, Validated.bytes_ok(msg))

def sha1(+msg: +List<U32>) -> +List<U32>:
  digest_bytes(sha1_checked(msg))

# --------------------------------------------------------------------------
# Script profile hash opcode wrappers (exact-input, exact-output lengths)
# --------------------------------------------------------------------------

def op_sha256(+input: +List<U32>) -> +List<U32>:
  sha256_bounded(input)

def op_hash256(+input: +List<U32>) -> +List<U32>:
  hash256_bounded(input)

def op_sha1(+input: +List<U32>) -> +List<U32>:
  sha1(input)

def op_ripemd160(+input: +List<U32>) -> +List<U32>:
  ripemd160_bounded(input)

def op_hash160(+input: +List<U32>) -> +List<U32>:
  hash160_bounded(input)
