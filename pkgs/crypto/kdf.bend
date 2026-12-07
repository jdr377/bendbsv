import Base
import ../primitives/bytes.bend as Bytes
import ../primitives/validated.bend as Validated

# ==============================================================================
# Paired-U32 SHA-512 / HMAC-SHA512 / PBKDF2-HMAC-SHA512 (bsv-plan-sha512-kdf)
# Reference: NIST FIPS 180-4 (SHA-512), RFC 2104 (HMAC), RFC 8018 (PBKDF2),
# BRC-75 / BIP-39 profile (PBKDF2-HMAC-SHA512, 2048 iterations, 64-byte key).
# TS reference: primitives/Hash.ts (SHA512, SHA512HMAC) and compat/Mnemonic.ts
# (mnemonic2Seed uses pbkdf2(mbuf, "mnematic"+passphrase, 2048, 64, "sha512")).
#
# Every 64-bit word is a W64 pair of wrapping U32 limbs (hi covers bits 32..63).
# No 64-bit word, message magnitude or iteration-derived value is ever converted
# to unary Nat. Nat is used only for structural counts (block/limb counts, loop
# counters, the small byte-length of the padded message). Text normalization
# (NFKD) and mnemonic checksum validation are intentionally OUTSIDE this byte
# primitive; callers supply normalized UTF-8 bytes.
#
# Laws in LAWS.bend are closed vectors proved by reduction in PROOF.bend; the
# real 2048-iteration profile is exercised only as a compiled, bounded fixture.
# ==============================================================================

# ------------------------------------------------------------------------------
# 64-bit word: two U32 limbs, wrapping arithmetic, no unary Nat magnitudes.
# ------------------------------------------------------------------------------

type W64 is Data:
  W64{hi: U32, lo: U32}

def carry_bit(c: Bool) -> U32:
  match c:
    case True{}:
      1
    case False{}:
      0

# Wrapping addition modulo 2^64; carry detected per limb.
def add64(a: W64, b: W64) -> W64:
  match a:
    case W64{+ahi, +alo}:
      match b:
        case W64{+bhi, +blo}:
          +lo = (alo + blo : U32)
          +hi1 = (ahi + bhi : U32)
          hi = (hi1 + carry_bit(U32.is_lt(lo, alo)) : U32)
          W64{hi, lo}

def xor64(a: W64, b: W64) -> W64:
  match a:
    case W64{+ahi, +alo}:
      match b:
        case W64{+bhi, +blo}:
          W64{U32.xor(ahi, bhi), U32.xor(alo, blo)}

def and64(a: W64, b: W64) -> W64:
  match a:
    case W64{+ahi, +alo}:
      match b:
        case W64{+bhi, +blo}:
          W64{U32.and(ahi, bhi), U32.and(alo, blo)}

def or64(a: W64, b: W64) -> W64:
  match a:
    case W64{+ahi, +alo}:
      match b:
        case W64{+bhi, +blo}:
          W64{U32.or(ahi, bhi), U32.or(alo, blo)}

def not64(a: W64) -> W64:
  match a:
    case W64{+hi, +lo}:
      W64{U32.not(hi), U32.not(lo)}

# Logical right shift by s, 0 < s < 64.
def shr64.small(+s: Nat, +hi: U32, +lo: U32) -> W64:
  W64{U32.shrn(hi, s), U32.or(U32.shrn(lo, s), U32.shln(hi, Nat.sub(32n, s)))}

def shr64.big(+lo: U32, s: Nat) -> W64:
  W64{U32.shrn(lo, Nat.sub(s, 32n)), 0}

def shr64.pick(is_small: Bool, +s: Nat, +hi: U32, +lo: U32) -> W64:
  match is_small:
    case True{}:
      shr64.small(s, hi, lo)
    case False{}:
      shr64.big(lo, s)

def shr64.go(+s: Nat, +hi: U32, +lo: U32) -> W64:
  shr64.pick(Nat.is_lt(s, 32n), s, hi, lo)

# Rotate right by s, 0 < s < 64 (both sub-32 and super-32 shapes).
def rotr64.small(+s: Nat, +hi: U32, +lo: U32) -> W64:
  +sh = Nat.sub(32n, s)
  W64{
    U32.or(U32.shrn(hi, s), U32.shln(lo, sh)),
    U32.or(U32.shrn(lo, s), U32.shln(hi, sh))
  }

def rotr64.big(s: Nat, +hi: U32, +lo: U32) -> W64:
  +t = Nat.sub(s, 32n)
  +sh = Nat.sub(32n, t)
  W64{
    U32.or(U32.shrn(lo, t), U32.shln(hi, sh)),
    U32.or(U32.shrn(hi, t), U32.shln(lo, sh))
  }

def rotr64.pick(is_small: Bool, +s: Nat, +hi: U32, +lo: U32) -> W64:
  match is_small:
    case True{}:
      rotr64.small(s, hi, lo)
    case False{}:
      rotr64.big(s, hi, lo)

def rotr64.go(+s: Nat, +hi: U32, +lo: U32) -> W64:
  rotr64.pick(Nat.is_lt(s, 32n), s, hi, lo)

def shr64(+w: W64, s: Nat) -> W64:
  match w:
    case W64{+hi, +lo}:
      shr64.go(s, hi, lo)

def rotr64(+w: W64, s: Nat) -> W64:
  match w:
    case W64{+hi, +lo}:
      rotr64.go(s, hi, lo)

# SHA-512 sigma / choice / majority functions (all on W64 words).
def S0(+x: W64) -> W64:
  xor64(xor64(rotr64(x, 28n), rotr64(x, 34n)), rotr64(x, 39n))

def S1(+x: W64) -> W64:
  xor64(xor64(rotr64(x, 14n), rotr64(x, 18n)), rotr64(x, 41n))

def s0(+x: W64) -> W64:
  xor64(xor64(rotr64(x, 1n), rotr64(x, 8n)), shr64(x, 7n))

def s1(+x: W64) -> W64:
  xor64(xor64(rotr64(x, 19n), rotr64(x, 61n)), shr64(x, 6n))

def Ch(+e: W64, +f: W64, +g: W64) -> W64:
  xor64(and64(e, f), and64(not64(e), g))

def Maj(+a: W64, +b: W64, +c: W64) -> W64:
  xor64(xor64(and64(a, b), and64(a, c)), and64(b, c))

# ------------------------------------------------------------------------------
# SHA-512 state and constants.
# ------------------------------------------------------------------------------

type S512 is Data:
  S512{a: W64, b: W64, c: W64, d: W64, e: W64, f: W64, g: W64, h: W64}

def init_state() -> S512:
  S512{
    W64{1779033703, 4089235720},
    W64{3144134277, 2227873595},
    W64{1013904242, 4271175723},
    W64{2773480762, 1595750129},
    W64{1359893119, 2917565137},
    W64{2600822924, 725511199},
    W64{528734635, 4215389547},
    W64{1541459225, 327033209}
  }

def k_words() -> +List<W64>:
  [
    W64{1116352408, 3609767458}, W64{1899447441, 602891725},
    W64{3049323471, 3964484399}, W64{3921009573, 2173295548},
    W64{961987163, 4081628472}, W64{1508970993, 3053834265},
    W64{2453635748, 2937671579}, W64{2870763221, 3664609560},
    W64{3624381080, 2734883394}, W64{310598401, 1164996542},
    W64{607225278, 1323610764}, W64{1426881987, 3590304994},
    W64{1925078388, 4068182383}, W64{2162078206, 991336113},
    W64{2614888103, 633803317}, W64{3248222580, 3479774868},
    W64{3835390401, 2666613458}, W64{4022224774, 944711139},
    W64{264347078, 2341262773}, W64{604807628, 2007800933},
    W64{770255983, 1495990901}, W64{1249150122, 1856431235},
    W64{1555081692, 3175218132}, W64{1996064986, 2198950837},
    W64{2554220882, 3999719339}, W64{2821834349, 766784016},
    W64{2952996808, 2566594879}, W64{3210313671, 3203337956},
    W64{3336571891, 1034457026}, W64{3584528711, 2466948901},
    W64{113926993, 3758326383}, W64{338241895, 168717936},
    W64{666307205, 1188179964}, W64{773529912, 1546045734},
    W64{1294757372, 1522805485}, W64{1396182291, 2643833823},
    W64{1695183700, 2343527390}, W64{1986661051, 1014477480},
    W64{2177026350, 1206759142}, W64{2456956037, 344077627},
    W64{2730485921, 1290863460}, W64{2820302411, 3158454273},
    W64{3259730800, 3505952657}, W64{3345764771, 106217008},
    W64{3516065817, 3606008344}, W64{3600352804, 1432725776},
    W64{4094571909, 1467031594}, W64{275423344, 851169720},
    W64{430227734, 3100823752}, W64{506948616, 1363258195},
    W64{659060556, 3750685593}, W64{883997877, 3785050280},
    W64{958139571, 3318307427}, W64{1322822218, 3812723403},
    W64{1537002063, 2003034995}, W64{1747873779, 3602036899},
    W64{1955562222, 1575990012}, W64{2024104815, 1125592928},
    W64{2227730452, 2716904306}, W64{2361852424, 442776044},
    W64{2428436474, 593698344}, W64{2756734187, 3733110249},
    W64{3204031479, 2999351573}, W64{3329325298, 3815920427},
    W64{3391569614, 3928383900}, W64{3515267271, 566280711},
    W64{3940187606, 3454069534}, W64{4118630271, 4000239992},
    W64{116418474, 1914138554}, W64{174292421, 2731055270},
    W64{289380356, 3203993006}, W64{460393269, 320620315},
    W64{685471733, 587496836}, W64{852142971, 1086792851},
    W64{1017036298, 365543100}, W64{1126000580, 2618297676},
    W64{1288033470, 3409855158}, W64{1501505948, 4234509866},
    W64{1607167915, 987167468}, W64{1816402316, 1246189591}
  ]

# ------------------------------------------------------------------------------
# Byte helpers (counts only; byte values stay U32).
# ------------------------------------------------------------------------------

def word4(b0: U32, b1: U32, b2: U32, b3: U32) -> U32:
  U32.add(
    U32.add(U32.mul(b0, 16777216), U32.mul(b1, 65536)),
    U32.add(U32.mul(b2, 256), b3))

def zeros(n: Nat, acc: +List<U32>) -> +List<U32>:
  match n:
    case 0n:
      acc
    case 1n+p:
      zeros(p, 0 <> acc)

# Big-endian fixed-width byte encoding of a small Nat count.
def be_n.go(k: Nat, +x: Nat, acc: +List<U32>) -> +List<U32>:
  match k:
    case 0n:
      acc
    case 1n+p:
      be_n.go(p, Nat.div(x, 256n), U32.from_nat(Nat.mod(x, 256n)) <> acc)

def be_n(k: Nat, x: Nat) -> +List<U32>:
  be_n.go(k, x, Nil{})

# SHA-512 padding: 0x80, zeros, then a 128-bit (16-byte) big-endian bit length.
def pad512(+msg: +List<U32>) -> +List<U32>:
  +L = List.length(&2, U32, msg)
  z = Nat.mod(Nat.sub(128n, Nat.mod(Nat.add(L, 17n), 128n)), 128n)
  bits = Nat.mul(L, 8n)
  List.append(&2, U32, msg,
    List.append(&2, U32, [128],
      List.append(&2, U32, zeros(z, Nil{}),
        List.append(&2, U32, zeros(8n, Nil{}), be_n(8n, bits)))))

# ------------------------------------------------------------------------------
# Message schedule and compression.
# ------------------------------------------------------------------------------

def nth64(xs: +List<W64>, n: Nat) -> W64:
  match xs n:
    case Nil{} _:
      W64{0, 0}
    case +h <> t 0n:
      h
    case h <> t 1n+p:
      nth64(t, p)

def sched_next(+full: +List<W64>) -> W64:
  +L = List.length(&2, W64, full)
  +t1 = add64(s1(nth64(full, Nat.sub(L, 2n))), nth64(full, Nat.sub(L, 7n)))
  +t2 = add64(s0(nth64(full, Nat.sub(L, 15n))), nth64(full, Nat.sub(L, 16n)))
  add64(t1, t2)

def sched.go(count: Nat, +full: +List<W64>) -> +List<W64>:
  match count:
    case 0n:
      full
    case 1n+p:
      sched.go(p, List.append(&2, W64, full, [sched_next(full)]))

def bytes_to_words.go(+bs: +List<U32>, acc: +List<W64>) -> +List<W64>:
  match bs:
    case +b0 <> +b1 <> +b2 <> +b3 <> +b4 <> +b5 <> +b6 <> +b7 <> rest:
      +w: W64 = W64{word4(b0, b1, b2, b3), word4(b4, b5, b6, b7)}
      bytes_to_words.go(rest, List.append(&2, W64, acc, [w]))
    case _:
      acc

def bytes_to_words(+bs: +List<U32>) -> +List<W64>:
  bytes_to_words.go(bs, Nil{})

def schedule(block: +List<W64>) -> +List<W64>:
  sched.go(64n, block)

def rounds.go(ws: +List<W64>, ks: +List<W64>, +a: W64, +b: W64, +c: W64, d: W64, +e: W64, +f: W64, +g: W64, h: W64) -> S512:
  match ws ks:
    case Nil{} _:
      S512{a, b, c, d, e, f, g, h}
    case _ Nil{}:
      S512{a, b, c, d, e, f, g, h}
    case +w <> wt +k <> kt:
      +t1 = add64(add64(add64(add64(h, S1(e)), Ch(e, f, g)), k), w)
      +t2 = add64(S0(a), Maj(a, b, c))
      rounds.go(wt, kt, add64(t1, t2), a, b, c, add64(d, t1), e, f, g)

def compress.go.after(res: S512, +a: W64, +b: W64, +c: W64, +d: W64, +e: W64, +f: W64, +g: W64, +h: W64) -> S512:
  match res:
    case S512{ra, rb, rc, rd, re, rf, rg, rh}:
      S512{
        add64(a, ra), add64(b, rb), add64(c, rc), add64(d, rd),
        add64(e, re), add64(f, rf), add64(g, rg), add64(h, rh)
      }

def compress.go(+a: W64, +b: W64, +c: W64, +d: W64, +e: W64, +f: W64, +g: W64, +h: W64, block: +List<W64>) -> S512:
  match block:
    case Nil{}:
      S512{a, b, c, d, e, f, g, h}
    case _:
      compress.go.after(rounds.go(schedule(block), k_words(), a, b, c, d, e, f, g, h), a, b, c, d, e, f, g, h)

def compress(state: S512, block: +List<W64>) -> S512:
  match state:
    case S512{a, b, c, d, e, f, g, h}:
      compress.go(a, b, c, d, e, f, g, h, block)

# Stream 16-word (128-byte) blocks.
def process.go(words: +List<W64>, state: S512, k: Nat, block: +List<W64>) -> S512:
  match words:
    case Nil{}:
      state
    case +w <> t:
      match k:
        case 0n:
          state
        case 1n+p:
          match p:
            case 0n:
              process.go(t, compress(state, List.append(&2, W64, block, [w])), 16n, Nil{})
            case 1n+pp:
              process.go(t, state, p, List.append(&2, W64, block, [w]))

# ------------------------------------------------------------------------------
# SHA-512 entry and output serialization.
# ------------------------------------------------------------------------------

def put_u32_be(+x: U32) -> +List<U32>:
  [
    U32.and(U32.shrn(x, 24n), 255),
    U32.and(U32.shrn(x, 16n), 255),
    U32.and(U32.shrn(x, 8n), 255),
    U32.and(x, 255)
  ]

def put_word(+w: W64) -> +List<U32>:
  match w:
    case W64{+hi, +lo}:
      List.append(&2, U32, put_u32_be(hi), put_u32_be(lo))

def finish512(state: S512) -> +List<U32>:
  match state:
    case S512{+a, +b, +c, +d, +e, +f, +g, +h}:
      List.append(&2, U32, put_word(a),
        List.append(&2, U32, put_word(b),
          List.append(&2, U32, put_word(c),
            List.append(&2, U32, put_word(d),
              List.append(&2, U32, put_word(e),
                List.append(&2, U32, put_word(f),
                  List.append(&2, U32, put_word(g), put_word(h))))))))

def sha512_unchecked(msg: +List<U32>) -> +List<U32>:
  finish512(process.go(bytes_to_words(pad512(msg)), init_state(), 16n, Nil{}))

# ------------------------------------------------------------------------------
# HMAC-SHA512 (block size 128 bytes, output 64 bytes).
# ------------------------------------------------------------------------------

def xor_block512(bs: +List<U32>, +pad: U32) -> +List<U32>:
  match bs:
    case Nil{}:
      Nil{}
    case +h <> t:
      U32.xor(h, pad) <> xor_block512(t, pad)

def pad_key512(+k: +List<U32>) -> +List<U32>:
  +L = List.length(&2, U32, k)
  List.append(&2, U32, k, zeros(Nat.sub(128n, L), Nil{}))

def key_block512.pick(is_long: Bool, +key: +List<U32>) -> +List<U32>:
  match is_long:
    case True{}:
      pad_key512(sha512_unchecked(key))
    case False{}:
      pad_key512(key)

def key_block512(+key: +List<U32>) -> +List<U32>:
  +L = List.length(&2, U32, key)
  key_block512.pick(Nat.is_lt(128n, L), key)

def hmac_sha512_unchecked(+key: +List<U32>, +msg: +List<U32>) -> +List<U32>:
  +kb = key_block512(key)
  +inner = sha512_unchecked(List.append(&2, U32, xor_block512(kb, 54), msg))
  sha512_unchecked(List.append(&2, U32, xor_block512(kb, 92), inner))

# ------------------------------------------------------------------------------
# PBKDF2-HMAC-SHA512 with explicit bounded iteration / output-count inputs.
# ------------------------------------------------------------------------------

type KdfError is Data:
  BadIterations{}
  BadDkLen{}
  BadByte{}

def xor_bytes(a: +List<U32>, b: +List<U32>) -> +List<U32>:
  match a b:
    case Nil{} _:
      Nil{}
    case _ Nil{}:
      Nil{}
    case +x <> xt +y <> yt:
      U32.xor(x, y) <> xor_bytes(xt, yt)

# One PBKDF2 block: T = U1 xor U2 xor ... xor Uc (c >= 1).
def pbkdf2.block.go(j: Nat, +pw: +List<U32>, +u: +List<U32>, +acc: +List<U32>) -> +List<U32>:
  match j:
    case 0n:
      acc
    case 1n+p:
      +nu = hmac_sha512_unchecked(pw, u)
      pbkdf2.block.go(p, pw, nu, xor_bytes(acc, nu))

def pbkdf2.block(+pw: +List<U32>, +salt: +List<U32>, i: Nat, c: Nat) -> +List<U32>:
  match c:
    case 0n:
      Nil{}
    case 1n+p:
      +u1 = hmac_sha512_unchecked(pw, List.append(&2, U32, salt, be_n(4n, i)))
      pbkdf2.block.go(p, pw, u1, u1)

def pbkdf2.blocks(remaining: Nat, +i: Nat, +pw: +List<U32>, +salt: +List<U32>, +c: Nat, +acc: +List<U32>) -> +List<U32>:
  match remaining:
    case 0n:
      acc
    case 1n+p:
      +blk = pbkdf2.block(pw, salt, i, c)
      pbkdf2.blocks(p, Nat.add(i, 1n), pw, salt, c, List.append(&2, U32, acc, blk))

def take_bytes(n: Nat, xs: +List<U32>) -> +List<U32>:
  match n xs:
    case 0n _:
      Nil{}
    case _ Nil{}:
      Nil{}
    case 1n+p +h <> t:
      h <> take_bytes(p, t)

# Public PBKDF2 entry. Rejects zero iteration count and zero output length.
def pbkdf2_sha512.check_len(bad_len: Bool, +password: +List<U32>, +salt: +List<U32>, +iterations: Nat, +dklen: Nat) -> Result<&2, &2, KdfError, +List<U32>>:
  match bad_len:
    case True{}:
      Fail{BadDkLen{}}
    case False{}:
      +nblocks = Nat.div(Nat.add(dklen, 63n), 64n)
      +all = pbkdf2.blocks(nblocks, 1n, password, salt, iterations, Nil{})
      Done{take_bytes(dklen, all)}

def pbkdf2_sha512.check_iter(bad_iter: Bool, +password: +List<U32>, +salt: +List<U32>, +iterations: Nat, +dklen: Nat) -> Result<&2, &2, KdfError, +List<U32>>:
  match bad_iter:
    case True{}:
      Fail{BadIterations{}}
    case False{}:
      pbkdf2_sha512.check_len(Nat.is_eq(dklen, 0n), password, salt, iterations, dklen)

def pbkdf2_sha512.check_bytes(ok: Bool, +password: +List<U32>, +salt: +List<U32>, +iterations: Nat, +dklen: Nat) -> Result<&2, &2, KdfError, +List<U32>>:
  match ok:
    case True{}:
      pbkdf2_sha512.check_iter(Nat.is_eq(iterations, 0n), password, salt, iterations, dklen)
    case False{}:
      Fail{BadByte{}}

def pbkdf2_sha512(+password: +List<U32>, +salt: +List<U32>, +iterations: Nat, +dklen: Nat) -> Result<&2, &2, KdfError, +List<U32>>:
  pbkdf2_sha512.check_bytes(Validated.bytes_ok(password) && Validated.bytes_ok(salt), password, salt, iterations, dklen)

def sha512.check_bytes(ok: Bool, +msg: +List<U32>) -> Result<&2, &2, KdfError, +List<U32>>:
  match ok:
    case True{}:
      Done{sha512_unchecked(msg)}
    case False{}:
      Fail{BadByte{}}

def sha512_checked(+msg: +List<U32>) -> Result<&2, &2, KdfError, +List<U32>>:
  sha512.check_bytes(Validated.bytes_ok(msg), msg)

def hmac_sha512.check_bytes(ok: Bool, +key: +List<U32>, +msg: +List<U32>) -> Result<&2, &2, KdfError, +List<U32>>:
  match ok:
    case True{}:
      Done{hmac_sha512_unchecked(key, msg)}
    case False{}:
      Fail{BadByte{}}

def hmac_sha512_checked(+key: +List<U32>, +msg: +List<U32>) -> Result<&2, &2, KdfError, +List<U32>>:
  hmac_sha512.check_bytes(Validated.bytes_ok(key) && Validated.bytes_ok(msg), key, msg)

# Preserve list-returning callers; an empty result is outside the digest width.
def digest_bytes(checked: Result<&2, &2, KdfError, +List<U32>>) -> +List<U32>:
  match checked:
    case Done{digest}:
      digest
    case Fail{_}:
      Nil{}

def sha512(+msg: +List<U32>) -> +List<U32>:
  digest_bytes(sha512_checked(msg))

def hmac_sha512(+key: +List<U32>, +msg: +List<U32>) -> +List<U32>:
  digest_bytes(hmac_sha512_checked(key, msg))
