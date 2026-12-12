# ==============================================================================
# Threshold share / entropy recovery records (BRC-140, BRC-157)
# bsv-plan-cat-recovery
#
# The host supplies entropy and handles key custody and vault transport.
# Split and reconstruction use checked scalar and prime-field arithmetic.
# ==============================================================================

import Base
import ../primitives/fe256.bend as F
import ../primitives/bytes.bend as Bytes
import ../crypto/public_key.bend as Pub
import ../crypto/inverse256.bend as Inv
import ../crypto/kdf.bend as Kdf
import ../primitives/u64.bend as U64
import ../primitives/hash.bend as Hash
import ../primitives/validated.bend as Validated
import ../crypto/scalar256.bend as Scalar
import ../crypto/hd.bend as Hd
import ./hd.bend as Profile
import ./common.bend as Common

type ShareRecord is Data:
  ShareRecord{x_b58: String, y_b58: String, threshold: String, integrity_hex: String}

type ShareDecision is Data:
  ShareOk{}
  ShareX{}
  ShareY{}
  ShareThreshold{}
  ShareIntegrity{}

type ShareTextDecision is Data:
  TextOk{}
  TextDotCount{}
  TextEmptyField{}

type ShareSetDecision is Data:
  SetOk{}
  SetThresholdMismatch{}
  SetIntegrityMismatch{}
  SetDuplicateIndex{}

type BackupOperation is Data:
  BackupOperation{name: String, ok: Bool}

type ShareVaultRequest is Data:
  ShareVaultRequest{operation: String}

type RecoveryAvailability is Data:
  RecoveryComputeUnavailable{}
  RecoveryComputeAvailable{}

type EntropyDecision is Data:
  EntropyOk{}
  EntropyLength{}
  EntropyZero{}
  EntropyByte{}
  EntropyScalarRange{}

type WordCountDecision is Data:
  WordCountOk{}
  WordCountBad{}

# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------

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

def notb(+b: Bool) -> Bool:
  match b:
    case True{}:
      False{}
    case False{}:
      True{}

def le_nat(a: Nat, b: Nat) -> Bool:
  match a:
    case 0n:
      True{}
    case 1n+p:
      match b:
        case 0n:
          False{}
        case 1n+q:
          le_nat(p, q)

def ge_nat(a: Nat, b: Nat) -> Bool:
  le_nat(b, a)

def s_eq(+a: String, +b: String) -> Bool:
  match a:
    case SNil{}:
      match b:
        case SNil{}:
          True{}
        case _:
          False{}
    case SCon{Chr{x}, ra}:
      match b:
        case SNil{}:
          False{}
        case SCon{Chr{y}, rb}:
          andb(U32.is_eq(x, y), s_eq(ra, rb))

def string_nonempty(+s: String) -> Bool:
  match s:
    case SNil{}:
      False{}
    case _:
      True{}

# Base58 (Bitcoin alphabet) charset: no 0, O, I, l.

def b58_char_ok(+c: U32) -> Bool:
  or_bool(andb(U32.is_ge(c, 49), U32.is_le(c, 57)),
          or_bool(andb(andb(U32.is_ge(c, 65), U32.is_le(c, 72)), True{}),
                  or_bool(andb(U32.is_ge(c, 74), U32.is_le(c, 78)),
                          or_bool(andb(U32.is_ge(c, 80), U32.is_le(c, 90)),
                                  or_bool(andb(U32.is_ge(c, 97), U32.is_le(c, 107)),
                                          andb(U32.is_ge(c, 109), U32.is_le(c, 122)))))))

def b58_all(+s: String) -> Bool:
  match s:
    case SNil{}:
      True{}
    case SCon{Chr{c}, rest}:
      andb(b58_char_ok(c), b58_all(rest))

def base58_ok(+s: String) -> Bool:
  andb(string_nonempty(s), b58_all(s))

def hex_digit_ok(+c: U32) -> Bool:
  or_bool(andb(U32.is_ge(c, 48), U32.is_le(c, 57)), andb(U32.is_ge(c, 97), U32.is_le(c, 102)))

def hex_all(+s: String) -> Bool:
  match s:
    case SNil{}:
      True{}
    case SCon{Chr{c}, rest}:
      andb(hex_digit_ok(c), hex_all(rest))

def is_zero_n(n: Nat) -> Bool:
  match n:
    case 0n:
      True{}
    case _:
      False{}

def hex_len_step(+s: String, n: Nat) -> Bool:
  match s:
    case SNil{}:
      is_zero_n(n)
    case SCon{_, rest}:
      match n:
        case 0n:
          False{}
        case 1n+p:
          hex_len_step(rest, p)

def hex_len_ok(+s: String, n: Nat) -> Bool:
  hex_len_step(s, n)

def digit_ok(+c: U32) -> Bool:
  andb(U32.is_ge(c, 48), U32.is_le(c, 57))

def digits_all(+s: String) -> Bool:
  match s:
    case SNil{}:
      True{}
    case SCon{Chr{c}, rest}:
      andb(digit_ok(c), digits_all(rest))

def threshold_single(+c: U32) -> Bool:
  andb(andb(U32.is_ge(c, 50), U32.is_le(c, 57)), True{})

def threshold_multi(+c: U32, +rest: String) -> Bool:
  andb(andb(U32.is_ge(c, 49), U32.is_le(c, 57)), digits_all(rest))

def threshold_first_digit(+c: U32, +rest: String) -> Bool:
  match rest:
    case SNil{}:
      threshold_single(c)
    case SCon{_, _}:
      threshold_multi(c, rest)

def threshold_digits_ge2(+s: String) -> Bool:
  # base-10 integer >= 2; no leading zeros
  match s:
    case SNil{}:
      False{}
    case SCon{Chr{c}, rest}:
      threshold_first_digit(c, rest)

def threshold_ok_text(+s: String) -> Bool:
  andb(string_nonempty(s), threshold_digits_ge2(s))

def threshold_pair_ok(+n: Nat, +m: Nat) -> Bool:
  andb(andb(ge_nat(n, 2n), ge_nat(m, 2n)), le_nat(n, m))

# --------------------------------------------------------------------------
# The share text envelope (4 dot-separated fields)
# --------------------------------------------------------------------------

def dot_count(+s: String) -> Nat:
  match s:
    case SNil{}:
      0n
    case SCon{Chr{46}, rest}:
      Nat.add(1n, dot_count(rest))
    case SCon{_, rest}:
      dot_count(rest)

def three_dots(n: Nat) -> Bool:
  Nat.is_eq(n, 3n)

def seg_step(+s: String) -> Bool:
  match s:
    case SNil{}:
      True{}
    case SCon{Chr{46}, rest}:
      match rest:
        case SNil{}:
          False{}
        case SCon{Chr{46}, _}:
          False{}
        case _:
          seg_step(rest)
    case SCon{_, rest}:
      seg_step(rest)

def segments_clean(+s: String) -> Bool:
  match s:
    case SCon{Chr{46}, _}:
      False{}
    case _:
      seg_step(s)


def share_dots_gate(dots_ok: Bool) -> ShareTextDecision:
  match dots_ok:
    case True{}:
      TextOk{}
    case False{}:
      TextDotCount{}

def share_text_gate(segs_ok: Bool, dots_ok: Bool) -> ShareTextDecision:
  match segs_ok:
    case True{}:
      share_dots_gate(dots_ok)
    case False{}:
      TextEmptyField{}

def share_text_decision(+s: String) -> ShareTextDecision:
  match s:
    case SNil{}:
      TextDotCount{}
    case _:
      share_text_gate(segments_clean(s), three_dots(dot_count(s)))

def share_text_decision_str(+d: ShareTextDecision) -> String:
  match d:
    case TextOk{}:
      "valid"
    case TextDotCount{}:
      "invalid:field-count"
    case TextEmptyField{}:
      "invalid:empty-field"

# --------------------------------------------------------------------------
# Record-level share checks
# --------------------------------------------------------------------------

def share_integrity.width(ok: Bool, +s: String) -> Bool:
  match ok:
    case False{}:
      False{}
    case True{}:
      hex_all(s)

def share_integrity_ok(+s: String) -> Bool:
  share_integrity.width(hex_len_ok(s, 8n), s)

def share_ig_gate(ok: Bool) -> ShareDecision:
  match ok:
    case True{}:
      ShareOk{}
    case False{}:
      ShareIntegrity{}

def share_th_gate(ok: Bool, +integrity_hex: String) -> ShareDecision:
  match ok:
    case True{}:
      share_ig_gate(share_integrity_ok(integrity_hex))
    case False{}:
      ShareThreshold{}

def share_y_gate(ok: Bool, +threshold: String, +integrity_hex: String) -> ShareDecision:
  match ok:
    case True{}:
      share_th_gate(threshold_ok_text(threshold), integrity_hex)
    case False{}:
      ShareY{}

def share_x_gate(ok: Bool, +y_b58: String, +threshold: String, +integrity_hex: String) -> ShareDecision:
  match ok:
    case True{}:
      share_y_gate(base58_ok(y_b58), threshold, integrity_hex)
    case False{}:
      ShareX{}

def share_check(+r: ShareRecord) -> ShareDecision:
  match r:
    case ShareRecord{x_b58, y_b58, threshold, integrity_hex}:
      share_x_gate(base58_ok(x_b58), y_b58, threshold, integrity_hex)

def share_decision_str(+d: ShareDecision) -> String:
  match d:
    case ShareOk{}:
      "valid"
    case ShareX{}:
      "invalid:x"
    case ShareY{}:
      "invalid:y"
    case ShareThreshold{}:
      "invalid:threshold"
    case ShareIntegrity{}:
      "invalid:integrity"

# Consistency of a share pair: same threshold, same integrity, distinct indices.

def set_dup_gate(eq: Bool) -> ShareSetDecision:
  match eq:
    case True{}:
      SetDuplicateIndex{}
    case False{}:
      SetOk{}

def set_ig_gate(eq: Bool, +ax: String, +bx: String) -> ShareSetDecision:
  match eq:
    case True{}:
      set_dup_gate(s_eq(ax, bx))
    case False{}:
      SetIntegrityMismatch{}

def set_th_gate(eq: Bool, +aig: String, +big: String, +ax: String, +bx: String) -> ShareSetDecision:
  match eq:
    case True{}:
      set_ig_gate(s_eq(aig, big), ax, bx)
    case False{}:
      SetThresholdMismatch{}

def share_decide_b(+b: ShareRecord, +ax: String, +ath: String, +aig: String) -> ShareSetDecision:
  match b:
    case ShareRecord{bx, _, bth, big}:
      set_th_gate(s_eq(ath, bth), aig, big, ax, bx)

def set_cons_ok(+a: ShareRecord, +b: ShareRecord) -> ShareSetDecision:
  match a:
    case ShareRecord{ax, _, ath, aig}:
      share_decide_b(b, ax, ath, aig)

def share_set_decision_str(+d: ShareSetDecision) -> String:
  match d:
    case SetOk{}:
      "valid"
    case SetThresholdMismatch{}:
      "threshold-mismatch"
    case SetIntegrityMismatch{}:
      "integrity-mismatch"
    case SetDuplicateIndex{}:
      "duplicate-index"

# --------------------------------------------------------------------------
# BRC-157: entropy / mnemonic boundaries
# --------------------------------------------------------------------------

def bytes_nonzero_go(+bs: +List<U32>, found_nonzero: Bool) -> Bool:
  match bs:
    case Nil{}:
      found_nonzero
    case +h <> t:
      bytes_nonzero_go(t, or_bool(found_nonzero, notb(U32.is_eq(h, 0))))

def bytes_nonzero(+bs: +List<U32>) -> Bool:
  bytes_nonzero_go(bs, False{})

def entropy_length_accepted(+len: Nat) -> Bool:
  or_bool(Nat.is_eq(len, 16n), or_bool(Nat.is_eq(len, 20n),
          or_bool(Nat.is_eq(len, 24n), or_bool(Nat.is_eq(len, 28n), Nat.is_eq(len, 32n)))))

def padded_entropy(+bs: +List<U32>, width: Nat) -> +List<U32>:
  List.append(&2, U32, List.replicate(U32, (32n - width : Nat), 0), bs)

def entropy_range(scalar: Maybe<Scalar.Scalar256>) -> EntropyDecision:
  match scalar:
    case Some{_}:
      EntropyOk{}
    case None{}:
      EntropyScalarRange{}

def entropy_decision.value(octets: Bool, nonzero: Bool, +bs: +List<U32>, width: Nat) -> EntropyDecision:
  match octets nonzero:
    case False{} _:
      EntropyByte{}
    case True{} False{}:
      EntropyZero{}
    case True{} True{}:
      entropy_range(Scalar.secret_from_bytes(padded_entropy(bs, width)))

def entropy_decision.width(allowed: Bool, +bs: +List<U32>, width: Nat) -> EntropyDecision:
  match allowed:
    case False{}:
      EntropyLength{}
    case True{}:
      entropy_decision.value(Common.bytes_ok(bs), bytes_nonzero(bs), bs, width)

def entropy_decision.size(oversized: Bool, +bs: +List<U32>) -> EntropyDecision:
  match oversized:
    case True{}:
      EntropyLength{}
    case False{}:
      +width = List.length(&2, U32, bs)
      entropy_decision.width(entropy_length_accepted(width), bs, width)

def entropy_decision(+bs: +List<U32>) -> EntropyDecision:
  entropy_decision.size(Validated.count_at_least(33n, bs), bs)

def entropy_decision_str(+d: EntropyDecision) -> String:
  match d:
    case EntropyOk{}:
      "valid"
    case EntropyLength{}:
      "invalid:length"
    case EntropyZero{}:
      "invalid:zero"
    case EntropyByte{}:
      "invalid:byte"
    case EntropyScalarRange{}:
      "invalid:scalar-range"

type RecoveryEntropy is Data:
  RecoveryEntropy{entropy: +List<U32>, entropy_key: +List<U32>}

type RecoveryError is Data:
  InvalidEntropy{reason: EntropyDecision}
  InvalidMnemonic{reason: Profile.HdError}
  InvalidIntegrityTag{}
  IntegrityMismatch{}
  InvalidEntropyWidth{}
  RecoveryCrypto{reason: Hd.HdError}

def import_mnemonic.entropy(verdict: EntropyDecision, +bytes: +List<U32>) -> Result<&2, &2, RecoveryError, RecoveryEntropy>:
  match verdict:
    case EntropyOk{}:
      Done{RecoveryEntropy{bytes, padded_entropy(bytes, List.length(&2, U32, bytes))}}
    case error:
      Fail{InvalidEntropy{error}}

def import_mnemonic.decode(input: Result<&2, &2, Profile.HdError, Profile.MnemonicInput>) -> Result<&2, &2, RecoveryError, RecoveryEntropy>:
  match input:
    case Fail{error}:
      Fail{InvalidMnemonic{error}}
    case Done{Profile.MnemonicInput{+entropy}}:
      import_mnemonic.entropy(entropy_decision(entropy), entropy)

def mnemonic_fits(room: Nat, +words: +List<String>) -> Bool:
  match room words:
    case _ Nil{}:
      True{}
    case 0n _ <> _:
      False{}
    case 1n+left _ <> tail:
      mnemonic_fits(left, tail)

def import_mnemonic.bounded(fits: Bool, +words: +List<String>) -> Result<&2, &2, RecoveryError, RecoveryEntropy>:
  match fits:
    case False{}:
      Fail{InvalidMnemonic{Profile.WrongWordCount{}}}
    case True{}:
      import_mnemonic.decode(Profile.mnemonic_input(words))

def import_mnemonic(+words: +List<String>) -> Result<&2, &2, RecoveryError, RecoveryEntropy>:
  import_mnemonic.bounded(mnemonic_fits(24n, words), words)

def zero_prefix(count: Nat, +bytes: +List<U32>) -> Bool:
  match count bytes:
    case 0n _:
      True{}
    case 1n+left +head <> tail:
      U32.is_eq(head, 0) && zero_prefix(left, tail)
    case 1n+_ Nil{}:
      False{}

def fallback_width(at_least_16: Bool, at_least_12: Bool, at_least_8: Bool, at_least_4: Bool) -> Nat:
  match at_least_16 at_least_12 at_least_8 at_least_4:
    case True{} _ _ _:
      16n
    case False{} True{} _ _:
      20n
    case False{} False{} True{} _:
      24n
    case False{} False{} False{} True{}:
      28n
    case False{} False{} False{} False{}:
      32n

def recovered_width(+metadata: Maybe<&2, Nat>, +key: +List<U32>) -> Nat:
  match metadata:
    case Some{width}:
      width
    case None{}:
      fallback_width(zero_prefix(16n, key), zero_prefix(12n, key), zero_prefix(8n, key), zero_prefix(4n, key))

def restore_width(ok: Bool, +key: +List<U32>, drop: Nat) -> Result<&2, &2, RecoveryError, RecoveryEntropy>:
  match ok:
    case False{}:
      Fail{InvalidEntropyWidth{}}
    case True{}:
      Done{RecoveryEntropy{List.drop(&2, U32, key, drop), key}}

def recover_entropy.restore(matches: Bool, +key: +List<U32>, +width: Nat) -> Result<&2, &2, RecoveryError, RecoveryEntropy>:
  match matches:
    case False{}:
      Fail{IntegrityMismatch{}}
    case True{}:
      +drop = (32n - width : Nat)
      restore_width(entropy_length_accepted(width) && zero_prefix(drop, key), key, drop)

def recover_entropy.public_key(pub: Result<&2, &2, Hd.HdError, +List<U32>>, +tag: +List<U32>, +key: +List<U32>, +metadata: Maybe<&2, Nat>) -> Result<&2, &2, RecoveryError, RecoveryEntropy>:
  match pub:
    case Fail{error}:
      Fail{RecoveryCrypto{error}}
    case Done{sec}:
      +actual = List.take(&2, U32, Hash.hash160(sec), 4n)
      recover_entropy.restore(Common.bytes_eq(tag, actual), key, recovered_width(metadata, key))

def recover_entropy.decoded_tag(tag: Result<&2, &2, Common.Diagnostic, +List<U32>>, +key: +List<U32>, +metadata: Maybe<&2, Nat>) -> Result<&2, &2, RecoveryError, RecoveryEntropy>:
  match tag:
    case Fail{_}:
      Fail{InvalidIntegrityTag{}}
    case Done{bytes}:
      recover_entropy.public_key(Hd.public_data.secret(Scalar.secret_from_bytes(key)), bytes, key, metadata)

def recover_entropy.checked(verdict: EntropyDecision, tag_ok: Bool, +tag: String, +key: +List<U32>, +metadata: Maybe<&2, Nat>) -> Result<&2, &2, RecoveryError, RecoveryEntropy>:
  match verdict tag_ok:
    case EntropyOk{} True{}:
      recover_entropy.decoded_tag(Common.hex_decode(tag), key, metadata)
    case EntropyOk{} False{}:
      Fail{InvalidIntegrityTag{}}
    case error _:
      Fail{InvalidEntropy{error}}

def recover_entropy.key_width(width_ok: Bool, +tag: String, +key: +List<U32>, +metadata: Maybe<&2, Nat>) -> Result<&2, &2, RecoveryError, RecoveryEntropy>:
  match width_ok:
    case False{}:
      Fail{InvalidEntropy{EntropyLength{}}}
    case True{}:
      recover_entropy.checked(entropy_decision(key), share_integrity_ok(tag), tag, key, metadata)

# The tag is the integrity value agreed by the original backup shares.
# The reconstruction adapter supplies the 32-byte candidate key.
def recover_entropy(+tag: String, +key: +List<U32>, +original_width: Maybe<&2, Nat>) -> Result<&2, &2, RecoveryError, RecoveryEntropy>:
  recover_entropy.key_width(Validated.exactly_32(key), tag, key, original_width)

def recover_mnemonic.encoded(output: Result<&2, &2, Hd.HdError, +List<String>>) -> Result<&2, &2, RecoveryError, +List<String>>:
  match output:
    case Done{words}:
      Done{words}
    case Fail{error}:
      Fail{RecoveryCrypto{error}}

def recover_mnemonic.from_entropy(result: Result<&2, &2, RecoveryError, RecoveryEntropy>) -> Result<&2, &2, RecoveryError, +List<String>>:
  match result:
    case Fail{error}:
      Fail{error}
    case Done{RecoveryEntropy{bytes, _}}:
      recover_mnemonic.encoded(Hd.mnemonic_from_entropy(bytes))

def recover_mnemonic(+tag: String, +key: +List<U32>, +original_width: Maybe<&2, Nat>) -> Result<&2, &2, RecoveryError, +List<String>>:
  recover_mnemonic.from_entropy(recover_entropy(tag, key, original_width))

def word_count_ok(+count: Nat) -> Bool:
  or_bool(Nat.is_eq(count, 12n), or_bool(Nat.is_eq(count, 15n),
          or_bool(Nat.is_eq(count, 18n), or_bool(Nat.is_eq(count, 21n), Nat.is_eq(count, 24n)))))

def word_count_pick(ok: Bool) -> WordCountDecision:
  match ok:
    case True{}:
      WordCountOk{}
    case False{}:
      WordCountBad{}

def word_count_decision(count: Nat) -> WordCountDecision:
  word_count_pick(word_count_ok(count))

def entropy_length_for_word_count(count: Nat) -> U32:
  match count:
    case 12n:
      16
    case 15n:
      20
    case 18n:
      24
    case 21n:
      28
    case _:
      32

# --------------------------------------------------------------------------
# BRC-154-style share-vault operations (records only)
# --------------------------------------------------------------------------

def backup_operation_ok(+s: String) -> Bool:
  or_bool(s_eq(s, "enroll"), or_bool(s_eq(s, "retrieve"), or_bool(s_eq(s, "rotate"), s_eq(s, "delete"))))

def share_vault_request_decision(+r: ShareVaultRequest) -> BackupOperation:
  match r:
    case ShareVaultRequest{operation}:
      BackupOperation{operation, backup_operation_ok(operation)}

def veridicate(ok: Bool) -> String:
  match ok:
    case True{}:
      "valid"
    case False{}:
      "invalid"

def backup_operation_decision_str(+d: BackupOperation) -> String:
  match d:
    case BackupOperation{_, ok}:
      veridicate(ok)

# --------------------------------------------------------------------------
# Ports: externally performed operations are typed unavailable results.
# --------------------------------------------------------------------------

def recovery_compute_str(+p: RecoveryAvailability) -> String:
  match p:
    case RecoveryComputeUnavailable{}:
      "unavailable"
    case RecoveryComputeAvailable{}:
      "available"

# BRC-140. Coordinates use the field prime p. Only the secret uses the
# group-order range. The host must provide a fresh seed and fresh blocks for
# every split. No randomness is derived from the key or reused on retries.
type ShareError is Data:
  InvalidThreshold{}
  ShareResourceLimit{}
  InvalidSecret{}
  InvalidRandomness{}
  RepeatedCoordinate{}
  AttemptsExhausted{}
  InvalidShare{}
  MixedShares{}
  TooFewShares{}
  WrongIntegrity{}
  InversionFailed{}

type Point140 is Data:
  Point140{x: F.Fe256, y: F.Fe256}

def below_prime(x: F.Fe256) -> Bool:
  Nat.is_eq(F.cmp256(x, F.p256()), 1n)

def reduce_word(lt: Bool, x: F.Fe256) -> F.Fe256:
  match lt:
    case True{}:
      x
    case False{}:
      F.sub256_raw(x, F.p256())

def random_word(bs: +List<U32>) -> F.Fe256:
  +word = Pub.bytes_to_fe256(bs)
  reduce_word(below_prime(word), word)

def reduce_digest(+bs: +List<U32>) -> F.Fe256:
  # 2^256 = 2^32 + 977 (mod p).
  hi lo = random_word(List.take(&2, U32, bs, 32n)) random_word(List.drop(&2, U32, bs, 32n))
  F.add256(F.mul256(hi, F.Fe256{977, 1, 0, 0, 0, 0, 0, 0}), lo)

def fresh_x(+x: F.Fe256, points: +List<Point140>) -> Bool:
  match points:
    case Nil{}:
      notb(F.eq256(x, F.zero256()))
    case Point140{u, _} <> tail:
      notb(F.eq256(x, u)) && fresh_x(x, tail)

# Accumulate numerator and denominator separately, then invert only once.
type Fraction140 is Data:
  Fraction140{num: F.Fe256, den: F.Fe256}

def factor(skip: Bool, +at: F.Fe256, +xi: F.Fe256, +xj: F.Fe256, acc: Fraction140) -> Fraction140:
  match skip acc:
    case True{} f:
      f
    case False{} Fraction140{a, b}:
      Fraction140{F.mul256(a, F.sub256(at, xj)), F.mul256(b, F.sub256(xi, xj))}

def basis(+at: F.Fe256, +xi: F.Fe256, points: +List<Point140>, acc: Fraction140) -> Fraction140:
  match points:
    case Nil{}:
      acc
    case Point140{+xj, _} <> tail:
      basis(at, xi, tail, factor(F.eq256(xi, xj), at, xi, xj, acc))

def plus_fraction(a: Fraction140, b: Fraction140) -> Fraction140:
  match a b:
    case Fraction140{u, +v} Fraction140{w, +z}:
      Fraction140{F.add256(F.mul256(u, z), F.mul256(w, v)), F.mul256(v, z)}

def interpolate_sum(+at: F.Fe256, +points: +List<Point140>, left: +List<Point140>, acc: Fraction140) -> Fraction140:
  match left:
    case Nil{}:
      acc
    case Point140{x, y} <> tail:
      term = basis(at, x, points, Fraction140{y, F.one256()})
      interpolate_sum(at, points, tail, plus_fraction(acc, term))

def quotient(num: F.Fe256, inv: Result<&2, &2, Inv.InverseError, F.Fe256>) -> Result<&2, &2, ShareError, F.Fe256>:
  match inv:
    case Fail{_}:
      Fail{InversionFailed{}}
    case Done{v}:
      Done{F.mul256(num, v)}

def evaluate(f: Fraction140) -> Result<&2, &2, ShareError, F.Fe256>:
  match f:
    case Fraction140{num, den}:
      quotient(num, Inv.inverse_p256(den))

def interpolate(at: F.Fe256, +points: +List<Point140>) -> Result<&2, &2, ShareError, F.Fe256>:
  evaluate(interpolate_sum(at, points, points, Fraction140{F.zero256(), F.one256()}))

def encode_field.zero(zero: Bool, x: F.Fe256) -> String:
  match zero:
    case True{}:
      "1"
    case False{}:
      Hd.base58_encode_digits(Pub.fe256_to_be_bytes_reversed(x), Nil{})

def encode_field(+x: F.Fe256) -> String:
  encode_field.zero(F.eq256(x, F.zero256()), x)

def canonical_field(ok: Bool, x: F.Fe256) -> Maybe<&2, F.Fe256>:
  match ok:
    case False{}:
      None{}
    case True{}:
      Some{x}

def field_width(fits: Bool, +bs: +List<U32>, text: String) -> Maybe<&2, F.Fe256>:
  match fits:
    case False{}:
      None{}
    case True{}:
      +x = Pub.bytes_to_fe256(padded_entropy(bs, List.length(&2, U32, bs)))
      canonical_field(below_prime(x) && s_eq(encode_field(x), text), x)

def decode_digits(fuel: Nat, s: String, original: String, digit: Maybe<U32>, acc: +List<U32>) -> Maybe<&2, F.Fe256>:
  match fuel s digit:
    case _ _ None{}:
      None{}
    case _ SNil{} Some{d}:
      +bs = Bytes.reverse(Hd.radix_step(acc, 58, 256, d))
      field_width(notb(Validated.count_at_least(33n, bs)), bs, original)
    case 0n SCon{_, _} _:
      None{}
    case 1n+left SCon{h, t} Some{d}:
      decode_digits(left, t, original, Hd.base58_digit(Hd.base58_alphabet(), None{}, h, 0), Hd.radix_step(acc, 58, 256, d))

def decode_field(+s: String) -> Maybe<&2, F.Fe256>:
  decode_digits(44n, s, s, Some{0}, Nil{})

def threshold_text.go(left: Nat, done: Bool, +n: U32, acc: String) -> String:
  match left done:
    case 0n _:
      acc
    case _ True{}:
      acc
    case 1n+rest False{}:
      +q = U32.div(n, 10)
      threshold_text.go(rest, U32.is_eq(q, 0), q, SCon{Chr{U32.add(48, U32.mod(n, 10))}, acc})

def threshold_text(n: Nat) -> String:
  threshold_text.go(3n, False{}, U32.from_nat(n), SNil{})

def tag_bytes(xs: +List<U32>) -> List<U32>:
  match xs:
    case Nil{}:
      Nil{}
    case h <> t:
      h <> tag_bytes(t)

def tag_from_public(r: Result<&2, &2, Hd.HdError, +List<U32>>) -> Result<&2, &2, ShareError, String>:
  match r:
    case Fail{_}:
      Fail{InvalidSecret{}}
    case Done{pub}:
      Done{Common.hex_encode(tag_bytes(List.take(&2, U32, Hash.hash160(pub), 4n)))}

def key_tag(bs: +List<U32>) -> Result<&2, &2, ShareError, String>:
  tag_from_public(Hd.public_data.secret(Scalar.secret_from_bytes(bs)))

type Dealer is Data:
  Dealer{points: +List<Point140>, seed: +List<U32>, suffix: String}

type Draw is Data:
  Draw{x: F.Fe256, remaining: +List<+List<U32>>}

def block_ok(+bs: +List<U32>) -> Bool:
  Validated.exactly_32(bs) && Common.bytes_ok(bs)

def draw_x.valid(ok: Bool, seed: +List<U32>, i: U32, attempt: U32, block: +List<U32>, rest: +List<+List<U32>>) -> Result<&2, &2, ShareError, Draw>:
  match ok:
    case False{}:
      Fail{InvalidRandomness{}}
    case True{}:
      Done{Draw{reduce_digest(Kdf.hmac_sha512(seed, Con{i, Con{attempt, block}})), rest}}

def draw_x(seed: +List<U32>, i: U32, attempt: U32, blocks: +List<+List<U32>>) -> Result<&2, &2, ShareError, Draw>:
  match blocks:
    case Nil{}:
      Fail{InvalidRandomness{}}
    case +b <> tail:
      draw_x.valid(block_ok(b), seed, i, attempt, b, tail)

type DrawState is Data:
  Retry{blocks: +List<+List<U32>>}
  Selected{result: Result<&2, &2, ShareError, Draw>}

def check_draw(fresh: Bool, x: F.Fe256, blocks: +List<+List<U32>>) -> DrawState:
  match fresh:
    case True{}:
      Selected{Done{Draw{x, blocks}}}
    case False{}:
      Retry{blocks}

def next_draw(used: +List<Point140>, r: Result<&2, &2, ShareError, Draw>) -> DrawState:
  match r:
    case Fail{e}:
      Selected{Fail{e}}
    case Done{Draw{+x, tail}}:
      check_draw(fresh_x(x, used), x, tail)

def choose_x(fuel: Nat, +seed: +List<U32>, +i: U32, +attempt: U32, +used: +List<Point140>, state: DrawState) -> Result<&2, &2, ShareError, Draw>:
  match fuel state:
    case _ Selected{result}:
      result
    case 0n Retry{_}:
      Fail{AttemptsExhausted{}}
    case 1n+left Retry{blocks}:
      choose_x(left, seed, i, U32.add(attempt, 1), used, next_draw(used, draw_x(seed, i, attempt, blocks)))

type Batch140 is Data:
  Batch140{used: +List<Point140>, blocks: +List<+List<U32>>, shares: +List<String>}

def add_share(+x: F.Fe256, r: Result<&2, &2, ShareError, F.Fe256>, suffix: String, used: +List<Point140>, blocks: +List<+List<U32>>, shares: +List<String>) -> Result<&2, &2, ShareError, Batch140>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+y}:
      text = encode_field(x) ++ "." ++ encode_field(y) ++ suffix
      Done{Batch140{Con{Point140{x, y}, used}, blocks, Con{text, shares}}}

def make_share(r: Result<&2, &2, ShareError, Draw>, points: +List<Point140>, suffix: String, used: +List<Point140>, shares: +List<String>) -> Result<&2, &2, ShareError, Batch140>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{Draw{+x, tail}}:
      add_share(x, interpolate(x, points), suffix, used, tail, shares)

def issue_shares(left: Nat, +i: U32, +dealer: Dealer, state: Result<&2, &2, ShareError, Batch140>) -> Result<&2, &2, ShareError, +List<String>>:
  match left dealer state:
    case _ _ Fail{e}:
      Fail{e}
    case 0n _ Done{Batch140{_, _, shares}}:
      Done{List.reverse(&2, String, shares)}
    case 1n+rest Dealer{+points, +seed, +suffix} Done{Batch140{+used, blocks, shares}}:
      draw = choose_x(5n, seed, i, 0, used, Retry{blocks})
      issue_shares(rest, U32.add(i, 1), dealer, make_share(draw, points, suffix, used, shares))

def defining_points(left: Nat, m: Nat, seed: +List<U32>, suffix: String, blocks: +List<+List<U32>>, +points: +List<Point140>, valid: Bool) -> Result<&2, &2, ShareError, +List<String>>:
  match left blocks valid:
    case _ _ False{}:
      Fail{InvalidRandomness{}}
    case 0n _ True{}:
      issue_shares(m, 0, Dealer{points, seed, suffix}, Done{Batch140{Nil{}, blocks, Nil{}}})
    case 1n+rest +a <> +b <> tail True{}:
      +x = random_word(a)
      ok = block_ok(a) && block_ok(b) && fresh_x(x, points)
      defining_points(rest, m, seed, suffix, tail, Con{Point140{x, random_word(b)}, points}, ok)
    case _ _ _:
      Fail{InvalidRandomness{}}

def split_tag(tag: Result<&2, &2, ShareError, String>, key: +List<U32>, +n: Nat, m: Nat, seed: +List<U32>, blocks: +List<+List<U32>>) -> Result<&2, &2, ShareError, +List<String>>:
  match tag:
    case Fail{e}:
      Fail{e}
    case Done{hex}:
      suffix = "." ++ threshold_text(n) ++ "." ++ hex
      defining_points(Nat.sub(n, 1n), m, seed, suffix, blocks, [Point140{F.zero256(), Pub.bytes_to_fe256(key)}], True{})

def split_valid(pair: Bool, bounded: Bool, key_ok: Bool, seed_ok: Bool, +key: +List<U32>, n: Nat, m: Nat, seed: +List<U32>, blocks: +List<+List<U32>>) -> Result<&2, &2, ShareError, +List<String>>:
  match pair bounded key_ok seed_ok:
    case False{} _ _ _:
      Fail{InvalidThreshold{}}
    case _ False{} _ _:
      Fail{ShareResourceLimit{}}
    case _ _ False{} _:
      Fail{InvalidSecret{}}
    case _ _ _ False{}:
      Fail{InvalidRandomness{}}
    case _ _ _ _:
      split_tag(key_tag(key), key, n, m, seed, blocks)

# The counter carries one byte for the index. Local profile supports 2..256.
# Supply n-1 pairs of defining blocks, then one fresh block per attempted x.
def split_shares(+key: +List<U32>, +n: Nat, +m: Nat, +seed: +List<U32>, blocks: +List<+List<U32>>) -> Result<&2, &2, ShareError, +List<String>>:
  seed_ok = Profile.exactly(64n, seed) && Common.bytes_ok(seed)
  split_valid(threshold_pair_ok(n, m), le_nat(m, 256n), block_ok(key), seed_ok, key, n, m, seed, blocks)

# The envelope is bounded before Base58 arithmetic. Only canonical unsigned
# coordinates may enter interpolation, including for surplus shares.
type Backup140 is Data:
  Backup140{x: F.Fe256, y: F.Fe256, threshold: Nat, tag: String}

def parse_threshold_digits(s: String, +acc: U32) -> U32:
  match s:
    case SNil{}:
      acc
    case SCon{Chr{d}, tail}:
      parse_threshold_digits(tail, U32.add(U32.mul(acc, 10), U32.sub(d, 48)))

def decode_backup.xy(x: Maybe<&2, F.Fe256>, y: Maybe<&2, F.Fe256>, n: Nat, tag: String) -> Result<&2, &2, ShareError, Backup140>:
  match x y:
    case Some{u} Some{v}:
      Done{Backup140{u, v, n, tag}}
    case _ _:
      Fail{InvalidShare{}}

def decode_backup.limit(ok: Bool, x: String, y: String, n: U32, tag: String) -> Result<&2, &2, ShareError, Backup140>:
  match ok:
    case False{}:
      Fail{ShareResourceLimit{}}
    case True{}:
      decode_backup.xy(decode_field(x), decode_field(y), U32.to_nat(n), tag)

def decode_backup.valid(valid: ShareDecision, x: String, y: String, +text: String, tag: String) -> Result<&2, &2, ShareError, Backup140>:
  match valid text:
    case ShareOk{} SCon{_, SCon{_, SCon{_, SCon{_, _}}}}:
      Fail{ShareResourceLimit{}}
    case ShareOk{} _:
      +n = parse_threshold_digits(text, 0)
      decode_backup.limit(U32.is_le(n, 256), x, y, n, tag)
    case _ _:
      Fail{InvalidShare{}}

def decode_backup.fields(reversed: +List<String>, +tag: String) -> Result<&2, &2, ShareError, Backup140>:
  match reversed:
    case +text <> +y <> +x <> Nil{}:
      decode_backup.valid(share_check(ShareRecord{x, y, text, tag}), x, y, text, tag)
    case _:
      Fail{InvalidShare{}}

def decode_backup.go(fuel: Nat, s: String, cur: String, fields: +List<String>) -> Result<&2, &2, ShareError, Backup140>:
  match fuel s:
    case _ SNil{}:
      decode_backup.fields(fields, cur)
    case 0n _:
      Fail{InvalidShare{}}
    case 1n+left SCon{Chr{46}, tail}:
      decode_backup.go(left, tail, SNil{}, Con{cur, fields})
    case 1n+left SCon{c, tail}:
      decode_backup.go(left, tail, cur ++ SCon{c, SNil{}}, fields)

def decode_backup(s: String) -> Result<&2, &2, ShareError, Backup140>:
  decode_backup.go(102n, s, SNil{}, Nil{})

type Quorum is Data:
  Quorum{points: +List<Point140>, n: Nat, tag: String}

def include_point(same: Bool, fresh: Bool, point: Point140, points: +List<Point140>, n: Nat, tag: String) -> Result<&2, &2, ShareError, Quorum>:
  match same fresh:
    case False{} _:
      Fail{MixedShares{}}
    case _ False{}:
      Fail{RepeatedCoordinate{}}
    case _ _:
      Done{Quorum{Con{point, points}, n, tag}}

def include_backup(r: Result<&2, &2, ShareError, Backup140>, +points: +List<Point140>, +n: Nat, +tag: String) -> Result<&2, &2, ShareError, Quorum>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{Backup140{+x, y, threshold, actual}}:
      same = Nat.is_eq(n, threshold) && s_eq(tag, actual)
      include_point(same, fresh_x(x, points), Point140{x, y}, points, n, tag)

def confirm_match(ok: Bool, key: +List<U32>) -> Result<&2, &2, ShareError, +List<U32>>:
  match ok:
    case False{}:
      Fail{WrongIntegrity{}}
    case True{}:
      Done{key}

def confirm_tag(actual: Result<&2, &2, ShareError, String>, tag: String, key: +List<U32>) -> Result<&2, &2, ShareError, +List<U32>>:
  match actual:
    case Fail{e}:
      Fail{e}
    case Done{hex}:
      confirm_match(s_eq(hex, tag), key)

def check_secret(r: Result<&2, &2, ShareError, F.Fe256>, tag: String) -> Result<&2, &2, ShareError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{k}:
      +key = Pub.fe256_to_be_bytes_reversed(k)
      confirm_tag(key_tag(key), tag, key)

def reconstruct.enough(enough: Bool, points: +List<Point140>, n: Nat, tag: String) -> Result<&2, &2, ShareError, +List<U32>>:
  match enough:
    case False{}:
      Fail{TooFewShares{}}
    case True{}:
      selected = List.take(&2, Point140, List.reverse(&2, Point140, points), n)
      check_secret(interpolate(F.zero256(), selected), tag)

def reconstruct.go(room: Nat, shares: +List<String>, q: Result<&2, &2, ShareError, Quorum>) -> Result<&2, &2, ShareError, +List<U32>>:
  match room shares q:
    case _ _ Fail{e}:
      Fail{e}
    case _ Nil{} Done{Quorum{+points, +n, tag}}:
      reconstruct.enough(le_nat(n, List.length(&2, Point140, points)), points, n, tag)
    case 0n _ _:
      Fail{ShareResourceLimit{}}
    case 1n+left h <> tail Done{Quorum{points, n, tag}}:
      reconstruct.go(left, tail, include_backup(decode_backup(h), points, n, tag))

def reconstruct.start(first: Result<&2, &2, ShareError, Backup140>, tail: +List<String>) -> Result<&2, &2, ShareError, +List<U32>>:
  match first:
    case Fail{e}:
      Fail{e}
    case Done{Backup140{+x, y, n, tag}}:
      reconstruct.go(255n, tail, include_point(True{}, fresh_x(x, Nil{}), Point140{x, y}, Nil{}, n, tag))

def reconstruct_shares(shares: +List<String>) -> Result<&2, &2, ShareError, +List<U32>>:
  match shares:
    case Nil{}:
      Fail{TooFewShares{}}
    case h <> tail:
      reconstruct.start(decode_backup(h), tail)
