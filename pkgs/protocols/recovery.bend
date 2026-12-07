# ==============================================================================
# Threshold share / entropy recovery records (BRC-140, BRC-157)
# bsv-plan-cat-recovery
#
# WHAT THIS MODULE IS
#   The contract boundary for BRC-140 shares (4 `.`-separated backup fields;
#   Base58 coordinates; threshold; integrity tag) and BRC-157 entropy and
#   mnemonic validation and backup checksums, plus BRC-154-style share-vault operations
#   (request records only). Pure typed records + validators + closed
#   discriminant decisions.
#
# WHAT THIS MODULE IS NOT
#   No field arithmetic in 𝔽_p, no polynomial evaluation, no HMAC-SHA512
#   coordinate generation or Lagrange interpolation. The caller provides
#   the reconstructed key and the share set integrity tag. Key custody,
#   root derivation and share-vault transport are separate responsibilities.
# ==============================================================================

import Base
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
  # base-10 integer >= 2; no leading zeros; at most 2 digits (threshold << 100 in practice)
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
