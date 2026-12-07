import Base
import ./u64.bend as U64
import ./validated.bend as Validated

# ==============================================================================
# Bitcoin Hash Functions: SHA-256, HASH256 (Double-SHA), HASH160
# Reference: NIST FIPS 180-4 (SHA-256), BRC-12 (HASH256 serialization)
# ==============================================================================

# Combines four bytes into one 32-bit word (big-endian byte order).
def word4(b0: U32, b1: U32, b2: U32, b3: U32) -> U32:
  (U32.add(
    U32.add(U32.mul(b0, 16777216), U32.mul(b1, 65536)),
    U32.add(U32.mul(b2, 256), b3)))

# ------------------------------------------------------------------------------
# Word primitives
# ------------------------------------------------------------------------------

def rotr(+x: U32, +n: Nat) -> U32:
  U32.or(U32.shrn(x, n), U32.shln(x, Nat.sub(32n, n)))

def S0(+x: U32) -> U32:
  U32.xor(U32.xor(rotr(x, 2n), rotr(x, 13n)), rotr(x, 22n))

def S1(+x: U32) -> U32:
  U32.xor(U32.xor(rotr(x, 6n), rotr(x, 11n)), rotr(x, 25n))

def s0(+x: U32) -> U32:
  U32.xor(U32.xor(rotr(x, 7n), rotr(x, 18n)), U32.shrn(x, 3n))

def s1(+x: U32) -> U32:
  U32.xor(U32.xor(rotr(x, 17n), rotr(x, 19n)), U32.shrn(x, 10n))

def ch(+e: U32, f: U32, g: U32) -> U32:
  U32.or(U32.and(e, f), U32.and(U32.not(e), g))

def maj(+a: U32, +b: U32, +c: U32) -> U32:
  U32.xor(U32.xor(U32.and(a, b), U32.and(a, c)), U32.and(b, c))

# ------------------------------------------------------------------------------
# State and Constants
# ------------------------------------------------------------------------------

type State is Data:
  State{a: U32, b: U32, c: U32, d: U32, e: U32, f: U32, g: U32, h: U32}

def init_state() -> State:
  State{
    (word4(106, 9, 230, 103)),
    (word4(187, 103, 174, 133)),
    (word4(60, 110, 243, 114)),
    (word4(165, 79, 245, 58)),
    (word4(81, 14, 82, 127)),
    (word4(155, 5, 104, 140)),
    (word4(31, 131, 217, 171)),
    (word4(91, 224, 205, 25))
  }

def k_words() -> +List<U32>:
  [
    word4(66, 138, 47, 152),
    word4(113, 55, 68, 145),
    word4(181, 192, 251, 207),
    word4(233, 181, 219, 165),
    word4(57, 86, 194, 91),
    word4(89, 241, 17, 241),
    word4(146, 63, 130, 164),
    word4(171, 28, 94, 213),
    word4(216, 7, 170, 152),
    word4(18, 131, 91, 1),
    word4(36, 49, 133, 190),
    word4(85, 12, 125, 195),
    word4(114, 190, 93, 116),
    word4(128, 222, 177, 254),
    word4(155, 220, 6, 167),
    word4(193, 155, 241, 116),
    word4(228, 155, 105, 193),
    word4(239, 190, 71, 134),
    word4(15, 193, 157, 198),
    word4(36, 12, 161, 204),
    word4(45, 233, 44, 111),
    word4(74, 116, 132, 170),
    word4(92, 176, 169, 220),
    word4(118, 249, 136, 218),
    word4(152, 62, 81, 82),
    word4(168, 49, 198, 109),
    word4(176, 3, 39, 200),
    word4(191, 89, 127, 199),
    word4(198, 224, 11, 243),
    word4(213, 167, 145, 71),
    word4(6, 202, 99, 81),
    word4(20, 41, 41, 103),
    word4(39, 183, 10, 133),
    word4(46, 27, 33, 56),
    word4(77, 44, 109, 252),
    word4(83, 56, 13, 19),
    word4(101, 10, 115, 84),
    word4(118, 106, 10, 187),
    word4(129, 194, 201, 46),
    word4(146, 114, 44, 133),
    word4(162, 191, 232, 161),
    word4(168, 26, 102, 75),
    word4(194, 75, 139, 112),
    word4(199, 108, 81, 163),
    word4(209, 146, 232, 25),
    word4(214, 153, 6, 36),
    word4(244, 14, 53, 133),
    word4(16, 106, 160, 112),
    word4(25, 164, 193, 22),
    word4(30, 55, 108, 8),
    word4(39, 72, 119, 76),
    word4(52, 176, 188, 181),
    word4(57, 28, 12, 179),
    word4(78, 216, 170, 74),
    word4(91, 156, 202, 79),
    word4(104, 46, 111, 243),
    word4(116, 143, 130, 238),
    word4(120, 165, 99, 111),
    word4(132, 200, 120, 20),
    word4(140, 199, 2, 8),
    word4(144, 190, 255, 250),
    word4(164, 80, 108, 235),
    word4(190, 249, 163, 247),
    word4(198, 113, 120, 242)
  ]

# ------------------------------------------------------------------------------
# List helpers
# ------------------------------------------------------------------------------

def nth(xs: +List<U32>, n: Nat) -> U32:
  match xs n:
    case Nil{} _:
      0
    case +h <> t 0n:
      h
    case h <> t 1n+p:
      nth(t, p)

def nth_nat(xs: +List<Nat>, n: Nat) -> Nat:
  match xs n:
    case Nil{} _:
      0n
    case +h <> t 0n:
      h
    case h <> t 1n+p:
      nth_nat(t, p)

def put_u32_be(+x: U32) -> +List<U32>:
  [
    U32.and(U32.shrn(x, 24n), 255),
    U32.and(U32.shrn(x, 16n), 255),
    U32.and(U32.shrn(x, 8n), 255),
    U32.and(x, 255)
  ]

def zeros(n: Nat, acc: +List<U32>) -> +List<U32>:
  match n:
    case 0n:
      acc
    case 1n+p:
      zeros(p, 0 <> acc)

# Walk the input once to get its reversed prefix and 64-bit bit count.
# Only the padding size (0–63) uses Nat.
type MessageLength is Data:
  MessageLength{reversed: +List<U32>, bits: U64.U64}

def count_bits(xs: +List<U32>, rev: +List<U32>, +lo: U32, +hi: U32) -> MessageLength:
  match xs:
    case Nil{}:
      MessageLength{rev, U64.U64{lo, hi}}
    case b <> rest:
      +next = U32.add(lo, 8)
      count_bits(rest, b <> rev, next, U32.add(hi, U64.carry_bit(U32.is_lt(next, lo))))

def pad.length(~encode: @bits: U64.U64 -> +List<U32>, length: MessageLength) -> +List<U32>:
  match length:
    case MessageLength{reversed, U64.U64{+lo, hi}}:
      offset = U32.to_nat(U32.and(U32.shrn(lo, 3n), 63))
      z = Nat.mod(Nat.sub(119n, offset), 64n)
      suffix : +List<U32> = 128 <> zeros(z, encode(U64.U64{lo, hi}))
      List.reverse.go(&2, U32, reversed, suffix)

def pad(msg: +List<U32>) -> +List<U32>:
  pad.length(~U64.to_be_bytes, count_bits(msg, Nil{}, 0, 0))

# ------------------------------------------------------------------------------
# Message schedule and rounds
# ------------------------------------------------------------------------------

def expand.next(+full: +List<U32>) -> U32:
  +L = List.length(&2, U32, full)
  U32.add(
    U32.add(s1(nth(full, Nat.sub(L, 2n))), nth(full, Nat.sub(L, 7n))),
    U32.add(s0(nth(full, Nat.sub(L, 15n))), nth(full, Nat.sub(L, 16n)))
  )

def expand.go(count: Nat, +full: +List<U32>) -> +List<U32>:
  match count:
    case 0n:
      full
    case 1n+p:
      expand.go(p, List.append(&2, U32, full, [expand.next(full)]))

def block_words.go(xs: +List<U32>, k: Nat, acc: +List<U32>) -> +List<U32>:
  match xs k:
    case _ 0n:
      acc
    case Nil{} _:
      acc
    case +b0 <> +b1 <> +b2 <> +b3 <> rest 1n+p:
      block_words.go(rest, p, List.append(&2, U32, acc, [word4(b0, b1, b2, b3)]))
    case +b0 <> +b1 <> +b2 <> Nil{} 1n+p:
      block_words.go(Nil{}, p, List.append(&2, U32, acc, [word4(b0, b1, b2, 0)]))
    case +b0 <> +b1 <> Nil{} 1n+p:
      block_words.go(Nil{}, p, List.append(&2, U32, acc, [word4(b0, b1, 0, 0)]))
    case +b0 <> Nil{} 1n+p:
      block_words.go(Nil{}, p, List.append(&2, U32, acc, [word4(b0, 0, 0, 0)]))
    case Nil{} 1n+p:
      block_words.go(Nil{}, p, List.append(&2, U32, acc, [0]))

def expand(block: +List<U32>) -> +List<U32>:
  expand.go(48n, block_words.go(block, 16n, Nil{}))

def rounds.go(ws: +List<U32>, ks: +List<U32>, +a: U32, +b: U32, +c: U32, d: U32, +e: U32, +f: U32, +g: U32, h: U32) -> State:
  match ws:
    case Nil{}:
      State{a, b, c, d, e, f, g, h}
    case +w <> wstr:
      match ks:
        case Nil{}:
          State{a, b, c, d, e, f, g, h}
        case +k <> ktr:
          chv = ch(e, f, g)
          +t1 = U32.add(U32.add(U32.add(U32.add(h, S1(e)), chv), k), w)
          t2 = U32.add(S0(a), maj(a, b, c))
          rounds.go(
            wstr, ktr,
            U32.add(t1, t2),
            a, b, c,
            U32.add(d, t1),
            e, f, g)

def rounds(state: State, ws: +List<U32>, ks: +List<U32>) -> State:
  match state:
    case State{+a, +b, +c, d, +e, +f, +g, h}:
      rounds.go(ws, ks, a, b, c, d, e, f, g, h)

def compress.add(old: State, new: State) -> State:
  match old new:
    case State{a, b, c, d, e, f, g, h} State{ra, rb, rc, rd, re, rf, rg, rh}:
      State{
        U32.add(a, ra),
        U32.add(b, rb),
        U32.add(c, rc),
        U32.add(d, rd),
        U32.add(e, re),
        U32.add(f, rf),
        U32.add(g, rg),
        U32.add(h, rh)
      }

def compress.go(+a: U32, +b: U32, +c: U32, +d: U32, +e: U32, +f: U32, +g: U32, +h: U32, block: +List<U32>) -> State:
  compress.add(
    State{a, b, c, d, e, f, g, h},
    rounds.go(expand(block), k_words(), a, b, c, d, e, f, g, h))

def compress(state: State, block: +List<U32>) -> State:
  match state:
    case State{a, b, c, d, e, f, g, h}:
      compress.go(a, b, c, d, e, f, g, h, block)

# ------------------------------------------------------------------------------
# Streaming block processor
# ------------------------------------------------------------------------------

def process(msg: +List<U32>, state: State, k: Nat, block: +List<U32>) -> State:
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
              process(t, compress(state, List.append(&2, U32, block, [h])), 64n, Nil{})
            case 1n+pp:
              process(t, state, p, List.append(&2, U32, block, [h]))

# ------------------------------------------------------------------------------
# RIPEMD-160: 80-round dual-line compression over little-endian words
# ------------------------------------------------------------------------------

type Reg5 is Data:
  Reg5{a: U32, b: U32, c: U32, d: U32, e: U32}

type RState is Data:
  RState{left: Reg5, right: Reg5}

def rotl(+w: U32, +n: Nat) -> U32:
  U32.or(U32.shln(w, n), U32.shrn(w, Nat.sub(32n, n)))

def rotl10(+c: U32) -> U32:
  U32.or(U32.shln(c, 10n), U32.shrn(c, 22n))

# Boolean function f(j, x, y, z), 5 branches selected by round index.
def f.c4(x: U32, y: U32, +z: U32, small: Bool) -> U32:
  match small:
    case True{}:
      U32.or(U32.and(x, z), U32.and(y, U32.not(z)))
    case False{}:
      U32.xor(x, U32.or(y, U32.not(z)))

def f.c3(+j: Nat, x: U32, y: U32, z: U32, small: Bool) -> U32:
  match small:
    case True{}:
      U32.xor(U32.or(x, U32.not(y)), z)
    case False{}:
      f.c4(x, y, z, Nat.is_le(j, 63n))

def f.c2(+j: Nat, +x: U32, y: U32, z: U32, small: Bool) -> U32:
  match small:
    case True{}:
      U32.or(U32.and(x, y), U32.and(U32.not(x), z))
    case False{}:
      f.c3(j, x, y, z, Nat.is_le(j, 47n))

def f.c1(+j: Nat, x: U32, y: U32, z: U32, small: Bool) -> U32:
  match small:
    case True{}:
      U32.xor(U32.xor(x, y), z)
    case False{}:
      f.c2(j, x, y, z, Nat.is_le(j, 31n))

def f(+j: Nat, x: U32, y: U32, z: U32) -> U32:
  f.c1(j, x, y, z, Nat.is_le(j, 15n))

def K.c4(+j: Nat, small: Bool) -> U32:
  match small:
    case True{}:
      word4(143, 27, 188, 220)
    case False{}:
      word4(169, 83, 253, 78)

def K.c3(+j: Nat, small: Bool) -> U32:
  match small:
    case True{}:
      word4(110, 217, 235, 161)
    case False{}:
      K.c4(j, Nat.is_le(j, 63n))

def K.c2(+j: Nat, small: Bool) -> U32:
  match small:
    case True{}:
      word4(90, 130, 121, 153)
    case False{}:
      K.c3(j, Nat.is_le(j, 47n))

def K.c1(+j: Nat, small: Bool) -> U32:
  match small:
    case True{}:
      0
    case False{}:
      K.c2(j, Nat.is_le(j, 31n))

def K(+j: Nat) -> U32:
  K.c1(j, Nat.is_le(j, 15n))

def Kh.c4(j: Nat, small: Bool) -> U32:
  match small:
    case True{}:
      word4(122, 109, 118, 233)
    case False{}:
      0

def Kh.c3(+j: Nat, small: Bool) -> U32:
  match small:
    case True{}:
      word4(109, 112, 62, 243)
    case False{}:
      Kh.c4(j, Nat.is_le(j, 63n))

def Kh.c2(+j: Nat, small: Bool) -> U32:
  match small:
    case True{}:
      word4(92, 77, 209, 36)
    case False{}:
      Kh.c3(j, Nat.is_le(j, 47n))

def Kh.c1(+j: Nat, small: Bool) -> U32:
  match small:
    case True{}:
      word4(80, 162, 139, 230)
    case False{}:
      Kh.c2(j, Nat.is_le(j, 31n))

def Kh(+j: Nat) -> U32:
  Kh.c1(j, Nat.is_le(j, 15n))

def r_list() -> +List<Nat>:
  [0n, 1n, 2n, 3n, 4n, 5n, 6n, 7n, 8n, 9n, 10n, 11n, 12n, 13n, 14n, 15n,
   7n, 4n, 13n, 1n, 10n, 6n, 15n, 3n, 12n, 0n, 9n, 5n, 2n, 14n, 11n, 8n,
   3n, 10n, 14n, 4n, 9n, 15n, 8n, 1n, 2n, 7n, 0n, 6n, 13n, 11n, 5n, 12n,
   1n, 9n, 11n, 10n, 0n, 8n, 12n, 4n, 13n, 3n, 7n, 15n, 14n, 5n, 6n, 2n,
   4n, 0n, 5n, 9n, 7n, 12n, 2n, 10n, 14n, 1n, 3n, 8n, 11n, 6n, 15n, 13n]

def rh_list() -> +List<Nat>:
  [5n, 14n, 7n, 0n, 9n, 2n, 11n, 4n, 13n, 6n, 15n, 8n, 1n, 10n, 3n, 12n,
   6n, 11n, 3n, 7n, 0n, 13n, 5n, 10n, 14n, 15n, 8n, 12n, 4n, 9n, 1n, 2n,
   15n, 5n, 1n, 3n, 7n, 14n, 6n, 9n, 11n, 8n, 12n, 2n, 10n, 0n, 4n, 13n,
   8n, 6n, 4n, 1n, 3n, 11n, 15n, 0n, 5n, 12n, 2n, 13n, 9n, 7n, 10n, 14n,
   12n, 15n, 10n, 4n, 1n, 5n, 8n, 7n, 6n, 2n, 13n, 14n, 0n, 3n, 9n, 11n]

def s_list() -> +List<Nat>:
  [11n, 14n, 15n, 12n, 5n, 8n, 7n, 9n, 11n, 13n, 14n, 15n, 6n, 7n, 9n, 8n,
   7n, 6n, 8n, 13n, 11n, 9n, 7n, 15n, 7n, 12n, 15n, 9n, 11n, 7n, 13n, 12n,
   11n, 13n, 6n, 7n, 14n, 9n, 13n, 15n, 14n, 8n, 13n, 6n, 5n, 12n, 7n, 5n,
   11n, 12n, 14n, 15n, 14n, 15n, 9n, 8n, 9n, 14n, 5n, 6n, 8n, 6n, 5n, 12n,
   9n, 15n, 5n, 11n, 6n, 8n, 13n, 12n, 5n, 12n, 13n, 14n, 11n, 8n, 5n, 6n]

def sh_list() -> +List<Nat>:
  [8n, 9n, 9n, 11n, 13n, 15n, 15n, 5n, 7n, 7n, 8n, 11n, 14n, 14n, 12n, 6n,
   9n, 13n, 15n, 7n, 12n, 8n, 9n, 11n, 7n, 7n, 12n, 7n, 6n, 15n, 13n, 11n,
   9n, 7n, 15n, 11n, 8n, 6n, 6n, 14n, 12n, 13n, 5n, 14n, 13n, 13n, 7n, 5n,
   15n, 5n, 8n, 11n, 14n, 14n, 6n, 14n, 6n, 9n, 12n, 9n, 12n, 5n, 15n, 8n,
   8n, 5n, 12n, 9n, 12n, 5n, 14n, 6n, 8n, 13n, 6n, 5n, 15n, 13n, 11n, 11n]

def word_le(b0: U32, b1: U32, b2: U32, b3: U32) -> U32:
  U32.add(
    U32.add(b0, U32.mul(b1, 256)),
    U32.add(U32.mul(b2, 65536), U32.mul(b3, 16777216)))

def put_u32_le(+x: U32) -> +List<U32>:
  [U32.and(x, 255), U32.and(U32.shrn(x, 8n), 255), U32.and(U32.shrn(x, 16n), 255), U32.and(U32.shrn(x, 24n), 255)]

def block_words_ri.go(xs: +List<U32>, k: Nat, acc: +List<U32>) -> +List<U32>:
  match xs k:
    case _ 0n:
      acc
    case Nil{} _:
      acc
    case +b0 <> +b1 <> +b2 <> +b3 <> rest 1n+p:
      block_words_ri.go(rest, p, List.append(&2, U32, acc, [word_le(b0, b1, b2, b3)]))
    case +b0 <> +b1 <> +b2 <> Nil{} 1n+p:
      block_words_ri.go(Nil{}, p, List.append(&2, U32, acc, [word_le(b0, b1, b2, 0)]))
    case +b0 <> +b1 <> Nil{} 1n+p:
      block_words_ri.go(Nil{}, p, List.append(&2, U32, acc, [word_le(b0, b1, 0, 0)]))
    case +b0 <> Nil{} 1n+p:
      block_words_ri.go(Nil{}, p, List.append(&2, U32, acc, [word_le(b0, 0, 0, 0)]))
    case Nil{} 1n+p:
      block_words_ri.go(Nil{}, p, List.append(&2, U32, acc, [0]))

# One RIPEMD-160 line step; both lines share this shape.
def step5(left: Reg5, x: U32, k: U32, +srot: Nat, j: Nat) -> Reg5:
  match left:
    case Reg5{+a, +b, +c, +d, +e}:
      +sum4 = U32.add(U32.add(U32.add(a, f(j, b, c, d)), x), k)
      rot = U32.or(U32.shln(sum4, srot), U32.shrn(sum4, Nat.sub(32n, srot)))
      Reg5{e, U32.add(rot, e), b, rotl10(c), d}

def ri_rounds(+words: +List<U32>, rem: Nat, state: RState) -> RState:
  match rem:
    case 0n:
      state
    case 1n+ +p:
      match state:
        case RState{l, r}:
          ri_rounds(words, p, RState{
            step5(l, nth(words, nth_nat(r_list(), Nat.sub(79n, p))), K(Nat.sub(79n, p)), nth_nat(s_list(), Nat.sub(79n, p)), Nat.sub(79n, p)),
            step5(r, nth(words, nth_nat(rh_list(), Nat.sub(79n, p))), Kh(Nat.sub(79n, p)), nth_nat(sh_list(), Nat.sub(79n, p)), p)
          })

def combine_reg(old: Reg5, l: Reg5, r: Reg5) -> Reg5:
  match old l r:
    case Reg5{oa, ob, oc, od, oe} Reg5{la, lb, lc, ld, le} Reg5{ra, rb, rc, rd, re}:
      Reg5{
        U32.add(U32.add(ob, lc), rd),
        U32.add(U32.add(oc, ld), re),
        U32.add(U32.add(od, le), ra),
        U32.add(U32.add(oe, la), rb),
        U32.add(U32.add(oa, lb), rc)
      }

def block_ri.go(old: Reg5, pair: RState) -> Reg5:
  match pair:
    case RState{nl, nr}:
      combine_reg(old, nl, nr)

def block_ri(words: +List<U32>, +old: Reg5) -> Reg5:
  block_ri.go(old, ri_rounds(words, 80n, RState{old, old}))

def compress_ri(state: Reg5, block: +List<U32>) -> Reg5:
  block_ri(block_words_ri.go(block, 16n, Nil{}), state)

def process_ri(msg: +List<U32>, state: Reg5, k: Nat, block: +List<U32>) -> Reg5:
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
              process_ri(t, compress_ri(state, List.append(&2, U32, block, [h])), 64n, Nil{})
            case 1n+pp:
              process_ri(t, state, p, List.append(&2, U32, block, [h]))

def init_reg() -> Reg5:
  Reg5{
    word4(103, 69, 35, 1),
    word4(239, 205, 171, 137),
    word4(152, 186, 220, 254),
    word4(16, 50, 84, 118),
    word4(195, 210, 225, 240)
  }

# ------------------------------------------------------------------------------
# RIPEMD-160 padding / entry
# ------------------------------------------------------------------------------

def pad_ri(msg: +List<U32>) -> +List<U32>:
  pad.length(~U64.to_le_bytes, count_bits(msg, Nil{}, 0, 0))

def ripemd160.finish(state: Reg5) -> +List<U32>:
  match state:
    case Reg5{a, b, c, d, e}:
      List.append(&2, U32, put_u32_le(a),
        List.append(&2, U32, put_u32_le(b),
          List.append(&2, U32, put_u32_le(c),
            List.append(&2, U32, put_u32_le(d), put_u32_le(e)))))

# Computes RIPEMD-160 over a byte list (little-endian words and length).
def ripemd160(msg: +List<U32>) -> +List<U32>:
  ripemd160.finish(process_ri(pad_ri(msg), init_reg(), 64n, Nil{}))

# ------------------------------------------------------------------------------
# Public entry points
# ------------------------------------------------------------------------------

def sha256.finish(state: State) -> +List<U32>:
  match state:
    case State{a, b, c, d, e, f, g, h}:
      List.append(&2, U32, put_u32_be(a),
        List.append(&2, U32, put_u32_be(b),
          List.append(&2, U32, put_u32_be(c),
            List.append(&2, U32, put_u32_be(d),
              List.append(&2, U32, put_u32_be(e),
                List.append(&2, U32, put_u32_be(f),
                  List.append(&2, U32, put_u32_be(g), put_u32_be(h))))))))

# Computes single SHA-256 over a byte list (NIST FIPS 180-4).
def sha256(msg: +List<U32>) -> +List<U32>:
  sha256.finish(process(pad(msg), init_state(), 64n, Nil{}))

# Computes double-SHA256 (Bitcoin standard txid / block header hash).
def hash256(msg: +List<U32>) -> +List<U32>:
  sha256(sha256(msg))

# Computes RIPEMD160(SHA256(msg)) (Bitcoin standard address / PKH), 20 bytes.
def hash160(msg: +List<U32>) -> +List<U32>:
  ripemd160(sha256(msg))

# Checked boundaries for arbitrary U32 lists. Compression assumes octets.
type HashError is Data:
  BadByte{}

def checked(~digest: @msg: +List<U32> -> +List<U32>, +msg: +List<U32>, ok: Bool) -> Result<&2, &2, HashError, +List<U32>>:
  match ok:
    case True{}:
      Done{digest(msg)}
    case False{}:
      Fail{BadByte{}}

def sha256_checked(+msg: +List<U32>) -> Result<&2, &2, HashError, +List<U32>>:
  checked(~sha256, msg, Validated.bytes_ok(msg))

def hash256_checked(+msg: +List<U32>) -> Result<&2, &2, HashError, +List<U32>>:
  checked(~hash256, msg, Validated.bytes_ok(msg))

def ripemd160_checked(+msg: +List<U32>) -> Result<&2, &2, HashError, +List<U32>>:
  checked(~ripemd160, msg, Validated.bytes_ok(msg))
