import Base
import ../pkgs/primitives/bytes.bend as Bytes
import ../pkgs/protocols/common.bend as Common
import ../pkgs/crypto/scalar256.bend as Scalar
import ../pkgs/crypto/inverse256.bend as Inverse
import ../pkgs/crypto/der.bend as Der
import ../pkgs/primitives/fe256.bend as Fe256
import ../pkgs/crypto/public_key.bend as PubKey
import ../pkgs/crypto/secp256k1_limb.bend as Secp
import ../pkgs/crypto/rfc6979.bend as Rfc
import ../pkgs/crypto/ecdsa_limb.bend as Limb
import ../pkgs/crypto/ecdsa_proofs.bend as EcdsaProofs
import ../pkgs/crypto/brc42_limb.bend as Brc42
import ../pkgs/crypto/brc42_contract.bend as Bkds
import ../pkgs/crypto/brc43_contract.bend as Brc43
import ../pkgs/primitives/hash.bend as Hash

# ==============================================================================
# Crypto regression runner (bsv-plan-crypto-regressions)
#
# Reads a pipe-delimited fixture batch produced by scripts/conformance.py from
# conformance/fixtures/crypto/fixtures.jsonl (host-side JSON; the Bend side
# never parses JSON). One line per fixture:
#   <id>|<capability>|<arg hex...>|<expected.kind>|<expected.value>
#
# Verdicts are PASS <id> / FAIL <id> <reason>; the final line is RESULT ok|fail.
# Exit code: 0 iff no fixture failed, 1 otherwise, 2 on IO/format failure.
# Unsupported capabilities are reported as failures, never as passes.
# Signal path is the full-width backend (pkgs/crypto/*_limb.bend); the toy
# modules are not imported here.
# ==============================================================================

def strip_lf(+s: String) -> String:
  match s:
    case SNil{}:
      SNil{}
    case SCon{Chr{10}, SNil{}}:
      SNil{}
    case SCon{c, rest}:
      SCon{c, strip_lf(rest)}

def split_pipe_go(+s: String, +acc: String, +fields: +List<String>) -> +List<String>:
  match s:
    case SNil{}:
      List.append(&2, String, fields, [acc])
    case SCon{Chr{124}, rest}:
      split_pipe_go(rest, SNil{}, List.append(&2, String, fields, [acc]))
    case SCon{c, rest}:
      split_pipe_go(rest, acc ++ SCon{c, SNil{}}, fields)

def split_pipe(+s: String) -> +List<String>:
  split_pipe_go(s, SNil{}, Nil{})

def hex_to_bytes_go(parsed: Maybe<&1, List<&1, U32>>) -> Maybe<+List<U32>>:
  match parsed:
    case Some{bs}:
      Some{Common.byte_list_copy(bs)}
    case None{}:
      None{}

def hex_to_bytes(+s: String) -> Maybe<+List<U32>>:
  hex_to_bytes_go(Bytes.from_hex(s))

def nib_char_go(+n: U32, small: Bool) -> Char:
  match small:
    case True{}:
      Chr{U32.add(48, n)}
    case False{}:
      Chr{U32.add(87, n)}

def nib_char(+n: U32) -> Char:
  nib_char_go(n, U32.is_lt(n, 10))

def hex_str_go(+bs: +List<U32>, +acc: String) -> String:
  match bs:
    case Nil{}:
      acc
    case +b <> +t:
      hex_str_go(t, acc ++ SCon{nib_char(U32.shrn(b, 4n)), SCon{nib_char(U32.mod(b, 16)), SNil{}}})

# --------------------------------------------------------------------------
# Verdict plumbing: one carrier per decision; every match is on a parameter.
# --------------------------------------------------------------------------

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def bool_str(b: Bool) -> String:
  match b:
    case True{}:
      "true"
    case False{}:
      "false"

def expect_success_hex3(+id: String, computed: String, is_hex: Bool, is_error: Bool, is_bool: Bool, evalue: String) -> (String & Bool):
  match is_hex:
    case True{}:
      verdict_go(id, String.eq(computed, evalue), "hex-mismatch")
    case False{}:
      match is_error:
        case True{}:
          verdict_go(id, False{}, "expected-error-got-success")
        case False{}:
          match is_bool:
            case True{}:
              verdict_go(id, False{}, "expected-bool-got-success")
            case False{}:
              verdict_go(id, False{}, "unknown-expected-kind")

def expect_success_hex(+id: String, computed: String, +ekind: String, evalue: String) -> (String & Bool):
  expect_success_hex3(id, computed, String.eq(ekind, "hex"), String.eq(ekind, "error"), String.eq(ekind, "bool"), evalue)

def bool_done3(+id: String, b: Bool, is_bool: Bool, is_error: Bool, is_hex: Bool, evalue: String) -> (String & Bool):
  match is_bool:
    case True{}:
      verdict_go(id, String.eq(bool_str(b), evalue), "bool-mismatch")
    case False{}:
      match is_error:
        case True{}:
          verdict_go(id, False{}, "expected-error-got-success")
        case False{}:
          match is_hex:
            case True{}:
              verdict_go(id, False{}, "expected-hex-got-success")
            case False{}:
              verdict_go(id, False{}, "unknown-expected-kind")

def bool_done(+id: String, b: Bool, +ekind: String, evalue: String) -> (String & Bool):
  bool_done3(id, b, String.eq(ekind, "bool"), String.eq(ekind, "error"), String.eq(ekind, "hex"), evalue)

def expect_error3(+id: String, got: String, is_error: Bool, is_hex: Bool, is_bool: Bool, evalue: String) -> (String & Bool):
  match is_error:
    case True{}:
      verdict_go(id, String.eq(got, evalue), "wrong-error")
    case False{}:
      match is_hex:
        case True{}:
          verdict_go(id, False{}, "expected-hex-got-error")
        case False{}:
          match is_bool:
            case True{}:
              verdict_go(id, False{}, "expected-bool-got-error")
            case False{}:
              verdict_go(id, False{}, "unknown-expected-kind")

def expect_error(+id: String, got: String, +ekind: String, evalue: String) -> (String & Bool):
  expect_error3(id, got, String.eq(ekind, "error"), String.eq(ekind, "hex"), String.eq(ekind, "bool"), evalue)

# --------------------------------------------------------------------------
# Error-name mappers (variants pinned to the modules under test)
# --------------------------------------------------------------------------

def limb_err_name(e: Limb.EcdsaLimbError) -> String:
  match e:
    case Limb.MalformedDigest{}:
      "MalformedDigest"
    case Limb.ScalarLength{}:
      "ScalarLength"
    case Limb.ZeroScalarR{}:
      "ZeroScalarR"
    case Limb.ZeroScalarS{}:
      "ZeroScalarS"
    case Limb.ScalarNotInRange{}:
      "ScalarNotInRange"
    case Limb.LowSPolicy{}:
      "LowSPolicy"
    case Limb.PublicKeyInvalid{}:
      "PublicKeyInvalid"
    case Limb.ScalarInverseFailed{}:
      "ScalarInverseFailed"
    case Limb.NormalizeFailed{}:
      "NormalizeFailed"

def sign_err_name(e: Limb.EcdsaSignError) -> String:
  match e:
    case Limb.PrivateKeyInvalid{}:
      "PrivateKeyInvalid"
    case Limb.SignMalformedDigest{}:
      "SignMalformedDigest"
    case Limb.ResourceLimit{}:
      "ResourceLimit"
    case Limb.PointAtInfinity{}:
      "PointAtInfinity"
    case Limb.SignNormalizeFailed{}:
      "SignNormalizeFailed"
    case Limb.SignScalarInverseFailed{}:
      "SignScalarInverseFailed"

def der_err_name(e: Der.DerError) -> String:
  match e:
    case Der.BadByte{}:
      "BadByte"
    case Der.BadSequence{}:
      "BadSequence"
    case Der.LongLength{}:
      "LongLength"
    case Der.BadSeqLength{}:
      "BadSeqLength"
    case Der.Trailing{}:
      "Trailing"
    case Der.BadIntegerTag{}:
      "BadIntegerTag"
    case Der.BadIntLength{}:
      "BadIntLength"
    case Der.Truncated{}:
      "Truncated"
    case Der.NegativeInteger{}:
      "NegativeInteger"
    case Der.RedundantZero{}:
      "RedundantZero"
    case Der.ZeroValue{}:
      "ZeroValue"
    case Der.OutOfRange{}:
      "OutOfRange"

def brc42_err_name(e: Brc42.Brc42Error) -> String:
  match e:
    case Brc42.PrivateKeyInvalid{}:
      "PrivateKeyInvalid"
    case Brc42.PublicKeyInvalid{}:
      "PublicKeyInvalid"
    case Brc42.BadInvoice{}:
      "BadInvoice"
    case Brc42.Internal{}:
      "Internal"

def inverse_err_name(e: Inverse.InverseError) -> String:
  "InverseFailed"

# --------------------------------------------------------------------------
# Scalar boundary / inverse lanes
# --------------------------------------------------------------------------

def scalar_hex(s: Scalar.Scalar256) -> String:
  hex_str_go(Scalar.scalar_to_be_bytes(s), SNil{})

def scalar_pair_hex(a: Scalar.Scalar256, b: Scalar.Scalar256) -> String:
  hex_str_go(List.append(&2, U32, Scalar.scalar_to_be_bytes(a), Scalar.scalar_to_be_bytes(b)), SNil{})

def digest_lane_go(s: Scalar.Scalar256, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  expect_success_hex(id, scalar_hex(s), ekind, evalue)

def digest_lane(+id: String, +ekind: String, evalue: String, parsed: Maybe<+List<U32>>) -> (String & Bool):
  match parsed:
    case Some{bs}:
      digest_lane_go(Scalar.digest_to_scalar(bs), id, ekind, evalue)
    case None{}:
      verdict_go(id, False{}, "bad-input-hex")

def add_lane_c(a: Scalar.Scalar256, b: Scalar.Scalar256, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  expect_success_hex(id, scalar_hex(Scalar.add256s(a, b)), ekind, evalue)

def add_lane_b(a: Scalar.Scalar256, mb: Maybe<Scalar.Scalar256>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match mb:
    case Some{b}:
      add_lane_c(a, b, id, ekind, evalue)
    case None{}:
      verdict_go(id, False{}, "bad-scalar-b")

def add_lane_a(ma: Maybe<Scalar.Scalar256>, mb: Maybe<Scalar.Scalar256>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match ma:
    case Some{a}:
      add_lane_b(a, mb, id, ekind, evalue)
    case None{}:
      verdict_go(id, False{}, "bad-scalar-a")

def add_lane_parsed_b(+id: String, +a_bs: +List<U32>, +ekind: String, evalue: String, pb: Maybe<+List<U32>>) -> (String & Bool):
  match pb:
    case Some{b_bs}:
      add_lane_a(Scalar.secret_from_bytes(a_bs), Scalar.secret_from_bytes(b_bs), id, ekind, evalue)
    case None{}:
      verdict_go(id, False{}, "bad-scalar-b-hex")

def add_lane_parsed_a(+id: String, +b_hex: String, +ekind: String, evalue: String, pa: Maybe<+List<U32>>) -> (String & Bool):
  match pa:
    case Some{a_bs}:
      add_lane_parsed_b(id, a_bs, ekind, evalue, hex_to_bytes(b_hex))
    case None{}:
      verdict_go(id, False{}, "bad-scalar-a-hex")

def sub_lane_c(a: Scalar.Scalar256, b: Scalar.Scalar256, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  expect_success_hex(id, scalar_hex(Scalar.sub256s(a, b)), ekind, evalue)

def sub_lane_b(a: Scalar.Scalar256, mb: Maybe<Scalar.Scalar256>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match mb:
    case Some{b}:
      sub_lane_c(a, b, id, ekind, evalue)
    case None{}:
      verdict_go(id, False{}, "bad-scalar-b")

def sub_lane_a(ma: Maybe<Scalar.Scalar256>, mb: Maybe<Scalar.Scalar256>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match ma:
    case Some{a}:
      sub_lane_b(a, mb, id, ekind, evalue)
    case None{}:
      verdict_go(id, False{}, "bad-scalar-a")

def sub_lane_parsed_b(+id: String, +a_bs: +List<U32>, +ekind: String, evalue: String, pb: Maybe<+List<U32>>) -> (String & Bool):
  match pb:
    case Some{b_bs}:
      sub_lane_a(Scalar.secret_from_bytes(a_bs), Scalar.secret_from_bytes(b_bs), id, ekind, evalue)
    case None{}:
      verdict_go(id, False{}, "bad-scalar-b-hex")

def sub_lane_parsed_a(+id: String, +b_hex: String, +ekind: String, evalue: String, pa: Maybe<+List<U32>>) -> (String & Bool):
  match pa:
    case Some{a_bs}:
      sub_lane_parsed_b(id, a_bs, ekind, evalue, hex_to_bytes(b_hex))
    case None{}:
      verdict_go(id, False{}, "bad-scalar-a-hex")

def inv_lane_go(r: Result<&2, &2, Inverse.InverseError, Scalar.Scalar256>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match r:
    case Done{s}:
      expect_success_hex(id, scalar_hex(s), ekind, evalue)
    case Fail{e}:
      expect_error(id, inverse_err_name(e), ekind, evalue)

def inv_lane_scalar(ms: Maybe<Scalar.Scalar256>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match ms:
    case Some{a}:
      inv_lane_go(Inverse.inverse_n256(a), id, ekind, evalue)
    case None{}:
      verdict_go(id, False{}, "scalar-out-of-range")

def inv_lane_parsed(+id: String, +ekind: String, evalue: String, pa: Maybe<+List<U32>>) -> (String & Bool):
  match pa:
    case Some{bs}:
      inv_lane_scalar(Scalar.secret_from_bytes(bs), id, ekind, evalue)
    case None{}:
      verdict_go(id, False{}, "bad-input-hex")

# --------------------------------------------------------------------------
# ECDSA lanes
# --------------------------------------------------------------------------

def sign_lane_out(r: Result<&2, &2, Limb.EcdsaSignError, Limb.EcdsaSignature>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match r:
    case Done{sig}:
      match sig:
        case Limb.EcdsaSignature{+r, +s}:
          expect_success_hex(id, hex_str_go(List.append(&2, U32, r, s), SNil{}), ekind, evalue)
    case Fail{e}:
      expect_error(id, sign_err_name(e), ekind, evalue)

def sign_lane_lows_go(+digest_bs: +List<U32>, +priv_bs: +List<U32>, is_one: Bool, is_zero: Bool, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match is_one:
    case True{}:
      sign_lane_out(Limb.ecdsa_sign(digest_bs, priv_bs, True{}), id, ekind, evalue)
    case False{}:
      match is_zero:
        case True{}:
          sign_lane_out(Limb.ecdsa_sign(digest_bs, priv_bs, False{}), id, ekind, evalue)
        case False{}:
          verdict_go(id, False{}, "bad-low-s-flag")

def sign_lane_lows(+digest_bs: +List<U32>, +priv_bs: +List<U32>, +lows: String, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  sign_lane_lows_go(digest_bs, priv_bs, String.eq(lows, "01"), String.eq(lows, "00"), id, ekind, evalue)

def sign_lane_digest(+priv_bs: +List<U32>, +lows: String, +id: String, +ekind: String, evalue: String, pd: Maybe<+List<U32>>) -> (String & Bool):
  match pd:
    case Some{digest_bs}:
      sign_lane_lows(digest_bs, priv_bs, lows, id, ekind, evalue)
    case None{}:
      verdict_go(id, False{}, "bad-digest-hex")

def sign_lane_priv(+digest_hex: String, +lows: String, +id: String, +ekind: String, evalue: String, pp: Maybe<+List<U32>>) -> (String & Bool):
  match pp:
    case Some{priv_bs}:
      sign_lane_digest(priv_bs, lows, id, ekind, evalue, hex_to_bytes(digest_hex))
    case None{}:
      verdict_go(id, False{}, "bad-private-hex")

def verify_lane_out(r: Result<&2, &2, Limb.EcdsaLimbError, Bool>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match r:
    case Done{b}:
      bool_done(id, b, ekind, evalue)
    case Fail{e}:
      expect_error(id, limb_err_name(e), ekind, evalue)

def verify_lane_lows_go(+digest_bs: +List<U32>, +r_bs: +List<U32>, +s_bs: +List<U32>, +pub_bs: +List<U32>, is_one: Bool, is_zero: Bool, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match is_one:
    case True{}:
      verify_lane_out(Limb.ecdsa_verify(digest_bs, r_bs, s_bs, pub_bs, True{}), id, ekind, evalue)
    case False{}:
      match is_zero:
        case True{}:
          verify_lane_out(Limb.ecdsa_verify(digest_bs, r_bs, s_bs, pub_bs, False{}), id, ekind, evalue)
        case False{}:
          verdict_go(id, False{}, "bad-low-s-flag")

def verify_lane_lows(+digest_bs: +List<U32>, +r_bs: +List<U32>, +s_bs: +List<U32>, +pub_bs: +List<U32>, +lows: String, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  verify_lane_lows_go(digest_bs, r_bs, s_bs, pub_bs, String.eq(lows, "01"), String.eq(lows, "00"), id, ekind, evalue)

def verify_lane_pub(+digest_bs: +List<U32>, +r_bs: +List<U32>, +s_bs: +List<U32>, +lows: String, +id: String, +ekind: String, evalue: String, ppub: Maybe<+List<U32>>) -> (String & Bool):
  match ppub:
    case Some{pub_bs}:
      verify_lane_lows(digest_bs, r_bs, s_bs, pub_bs, lows, id, ekind, evalue)
    case None{}:
      verdict_go(id, False{}, "bad-pubkey-hex")

def verify_lane_s(+digest_bs: +List<U32>, +r_bs: +List<U32>, +s_hex: String, +pub_hex: String, +lows: String, +id: String, +ekind: String, evalue: String, ps: Maybe<+List<U32>>) -> (String & Bool):
  match ps:
    case Some{s_bs}:
      verify_lane_pub(digest_bs, r_bs, s_bs, lows, id, ekind, evalue, hex_to_bytes(pub_hex))
    case None{}:
      verdict_go(id, False{}, "bad-s-hex")

def verify_lane_r(+digest_bs: +List<U32>, +s_hex: String, +pub_hex: String, +lows: String, +id: String, +ekind: String, evalue: String, pr: Maybe<+List<U32>>) -> (String & Bool):
  match pr:
    case Some{r_bs}:
      verify_lane_s(digest_bs, r_bs, s_hex, pub_hex, lows, id, ekind, evalue, hex_to_bytes(s_hex))
    case None{}:
      verdict_go(id, False{}, "bad-r-hex")

def verify_lane_digest(+id: String, +ekind: String, evalue: String, +r_hex: String, +s_hex: String, +pub_hex: String, +lows: String, pd: Maybe<+List<U32>>) -> (String & Bool):
  match pd:
    case Some{digest_bs}:
      verify_lane_r(digest_bs, s_hex, pub_hex, lows, id, ekind, evalue, hex_to_bytes(r_hex))
    case None{}:
      verdict_go(id, False{}, "bad-digest-hex")

# --------------------------------------------------------------------------
# BRC-42 lanes
# --------------------------------------------------------------------------

def brc42_lane_out(r: Result<&2, &2, Brc42.Brc42Error, +List<U32>>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match r:
    case Done{child}:
      expect_success_hex(id, hex_str_go(child, SNil{}), ekind, evalue)
    case Fail{e}:
      expect_error(id, brc42_err_name(e), ekind, evalue)

def brc42_priv_lane_inv(+priv_bs: +List<U32>, +pub_bs: +List<U32>, +id: String, +ekind: String, evalue: String, pi: Maybe<+List<U32>>) -> (String & Bool):
  match pi:
    case Some{inv_bs}:
      brc42_lane_out(Bkds.derive(Bkds.Recipient{}, priv_bs, pub_bs, inv_bs), id, ekind, evalue)
    case None{}:
      verdict_go(id, False{}, "bad-invoice-hex")

def brc42_priv_lane_pub(+priv_bs: +List<U32>, +inv_hex: String, +id: String, +ekind: String, evalue: String, pp: Maybe<+List<U32>>) -> (String & Bool):
  match pp:
    case Some{pub_bs}:
      brc42_priv_lane_inv(priv_bs, pub_bs, id, ekind, evalue, hex_to_bytes(inv_hex))
    case None{}:
      verdict_go(id, False{}, "bad-pubkey-hex")

def brc42_priv_lane_priv(+pub_hex: String, +inv_hex: String, +id: String, +ekind: String, evalue: String, pp: Maybe<+List<U32>>) -> (String & Bool):
  match pp:
    case Some{priv_bs}:
      brc42_priv_lane_pub(priv_bs, inv_hex, id, ekind, evalue, hex_to_bytes(pub_hex))
    case None{}:
      verdict_go(id, False{}, "bad-private-hex")

def brc42_pub_lane_inv(+priv_bs: +List<U32>, +pub_bs: +List<U32>, +id: String, +ekind: String, evalue: String, pi: Maybe<+List<U32>>) -> (String & Bool):
  match pi:
    case Some{inv_bs}:
      brc42_lane_out(Bkds.public_child(Bkds.Sender{}, priv_bs, pub_bs, inv_bs), id, ekind, evalue)
    case None{}:
      verdict_go(id, False{}, "bad-invoice-hex")

def brc42_pub_lane_pub(+priv_bs: +List<U32>, +inv_hex: String, +id: String, +ekind: String, evalue: String, pp: Maybe<+List<U32>>) -> (String & Bool):
  match pp:
    case Some{pub_bs}:
      brc42_pub_lane_inv(priv_bs, pub_bs, id, ekind, evalue, hex_to_bytes(inv_hex))
    case None{}:
      verdict_go(id, False{}, "bad-pubkey-hex")

def brc42_pub_lane_priv(+pub_hex: String, +inv_hex: String, +id: String, +ekind: String, evalue: String, pp: Maybe<+List<U32>>) -> (String & Bool):
  match pp:
    case Some{priv_bs}:
      brc42_pub_lane_pub(priv_bs, inv_hex, id, ekind, evalue, hex_to_bytes(pub_hex))
    case None{}:
      verdict_go(id, False{}, "bad-private-hex")

# Inject the digest only in this fixture lane. This reaches cancellation
# deterministically without searching for an invoice with a chosen HMAC.
def brc42_tweak_sum_lane(key: Maybe<+List<U32>>, tweak: Maybe<+List<U32>>, is_public: Bool, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match key tweak:
    case Some{k} Some{t}:
      match is_public:
        case True{}:
          brc42_lane_out(Brc42.brc42_child_public.add(Scalar.digest_to_scalar(t), PubKey.decode_sec_pubkey(k)), id, ekind, evalue)
        case False{}:
          brc42_lane_out(Brc42.brc42_child_private.enc(Scalar.secret_from_bytes(k), Scalar.digest_to_scalar(t)), id, ekind, evalue)
    case _ _:
      verdict_go(id, False{}, "bad-input-hex")

# --------------------------------------------------------------------------
# BRC-43 structured public-key and explicit-counterparty lanes
# --------------------------------------------------------------------------

def brc43_codepoints_to_string(+codepoints: +List<U32>) -> String:
  match codepoints:
    case Nil{}:
      SNil{}
    case Con{code, tail}:
      SCon{Chr{code}, brc43_codepoints_to_string(tail)}

def brc43_text_decoded(decoded: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Maybe<&2, String>:
  match decoded:
    case Done{codepoints}:
      Some{brc43_codepoints_to_string(codepoints)}
    case Fail{_}:
      None{}

def brc43_text_wire(parsed: Maybe<+List<U32>>) -> Maybe<&2, String>:
  match parsed:
    case Some{wire}:
      brc43_text_decoded(Common.utf8_decode(wire))
    case None{}:
      None{}

def brc43_text(hex: String) -> Maybe<&2, String>:
  brc43_text_wire(hex_to_bytes(hex))

# Fixture tags 00 and 01 denote Self and Anyone. Other inputs are SEC bytes.
def brc43_counterparty(wire: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Brc43.Counterparty>:
  match wire:
    case [0]:
      Done{Brc43.Self{}}
    case [1]:
      Done{Brc43.Anyone{}}
    case _:
      Brc43.make_explicit_counterparty(wire)

def brc43_key_out(r: Result<&2, &2, Common.Diagnostic, +List<U32>>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match r:
    case Done{sec}:
      expect_success_hex(id, hex_str_go(sec, SNil{}), ekind, evalue)
    case Fail{_}:
      expect_error(id, "Invalid", ekind, evalue)

def brc43_public_derive_parsed(key: +List<U32>, level: Result<&2, &2, Common.Diagnostic, Brc43.SecurityLevel>, name: Result<&2, &2, Common.Diagnostic, Brc43.ProtocolName>, key_id: Result<&2, &2, Common.Diagnostic, Common.KeyId>, counterparty: Result<&2, &2, Common.Diagnostic, Brc43.Counterparty>, for_self: Bool, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match level name key_id counterparty:
    case Done{l} Done{n} Done{k} Done{c}:
      brc43_key_out(Brc43.derive_public_key_with_target(key, Brc43.Invoice43{l, n, k}, c, for_self), id, ekind, evalue)
    case _ _ _ _:
      verdict_go(id, False{}, "invalid-structured-fixture")

def brc43_public_derive(key: +List<U32>, counterparty: +List<U32>, level: String, name: String, key_id: String, for_self: Bool, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  brc43_public_derive_parsed(key, Brc43.parse_security_level(level), Brc43.make_protocol_name(name), Brc43.make_key_id(key_id), brc43_counterparty(counterparty), for_self, id, ekind, evalue)

def brc43_public_lane_parsed(key: Maybe<+List<U32>>, counterparty: Maybe<+List<U32>>, level: Maybe<&2, String>, name: Maybe<&2, String>, key_id: Maybe<&2, String>, target: Maybe<+List<U32>>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match key counterparty level name key_id target:
    case Some{sk} Some{c} Some{l} Some{n} Some{k} Some{[0]}:
      brc43_public_derive(sk, c, l, n, k, False{}, id, ekind, evalue)
    case Some{sk} Some{c} Some{l} Some{n} Some{k} Some{[1]}:
      brc43_public_derive(sk, c, l, n, k, True{}, id, ekind, evalue)
    case _ _ _ _ _ _:
      verdict_go(id, False{}, "bad-fixture-encoding")

def brc43_public_lane(key: String, counterparty: String, level: String, name: String, key_id: String, target: String, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  brc43_public_lane_parsed(hex_to_bytes(key), hex_to_bytes(counterparty), brc43_text(level), brc43_text(name), brc43_text(key_id), hex_to_bytes(target), id, ekind, evalue)

def brc43_explicit_out(r: Result<&2, &2, Common.Diagnostic, Brc43.Counterparty>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match r:
    case Done{Brc43.Explicit{kept}}:
      expect_success_hex(id, hex_str_go(kept, SNil{}), ekind, evalue)
    case Done{_}:
      verdict_go(id, False{}, "wrong-counterparty")
    case Fail{_}:
      expect_error(id, "Invalid", ekind, evalue)

def brc43_explicit_lane(wire: Maybe<+List<U32>>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match wire:
    case Some{sec}:
      brc43_explicit_out(Brc43.make_explicit_counterparty(sec), id, ekind, evalue)
    case None{}:
      verdict_go(id, False{}, "bad-input-hex")

# --------------------------------------------------------------------------
# DER lane
# --------------------------------------------------------------------------

def der_lane_out(r: Result<&2, &2, Der.DerError, Der.DerSignature>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match r:
    case Done{sig}:
      match sig:
        case Der.DerSig{r, +s}:
          expect_success_hex(id, scalar_pair_hex(r, s), ekind, evalue)
    case Fail{e}:
      expect_error(id, der_err_name(e), ekind, evalue)

def der_lane_parsed(+id: String, +ekind: String, evalue: String, pd: Maybe<+List<U32>>) -> (String & Bool):
  match pd:
    case Some{der_bs}:
      der_lane_out(Der.der_parse(der_bs), id, ekind, evalue)
    case None{}:
      verdict_go(id, False{}, "bad-der-hex")

# --------------------------------------------------------------------------
# Capability dispatch (exact-arity field matches)
# --------------------------------------------------------------------------

def cap_digest_fields(+id: String, +rest: +List<String>) -> (String & Bool):
  match rest:
    case +input_hex <> +rest1:
      match rest1:
        case +ekind <> +rest2:
          match rest2:
            case +evalue <> +tail:
              match tail:
                case Nil{}:
                  digest_lane(id, ekind, evalue, hex_to_bytes(input_hex))
                case _:
                  verdict_go(id, False{}, "too-many-fields")
            case _:
              verdict_go(id, False{}, "short-line")
        case _:
          verdict_go(id, False{}, "short-line")
    case _:
      verdict_go(id, False{}, "short-line")

def scalar2_fields(+id: String, +rest: +List<String>, is_add: Bool) -> (String & Bool):
  match rest:
    case +a_hex <> +rest1:
      match rest1:
        case +b_hex <> +rest2:
          match rest2:
            case +ekind <> +rest3:
              match rest3:
                case +evalue <> +tail:
                  match tail:
                    case Nil{}:
                      match is_add:
                        case True{}:
                          add_lane_parsed_a(id, b_hex, ekind, evalue, hex_to_bytes(a_hex))
                        case False{}:
                          sub_lane_parsed_a(id, b_hex, ekind, evalue, hex_to_bytes(a_hex))
                    case _:
                      verdict_go(id, False{}, "too-many-fields")
                case _:
                  verdict_go(id, False{}, "short-line")
            case _:
              verdict_go(id, False{}, "short-line")
        case _:
          verdict_go(id, False{}, "short-line")
    case _:
      verdict_go(id, False{}, "short-line")

def cap_inverse_fields(+id: String, +rest: +List<String>) -> (String & Bool):
  match rest:
    case +a_hex <> +rest1:
      match rest1:
        case +ekind <> +rest2:
          match rest2:
            case +evalue <> +tail:
              match tail:
                case Nil{}:
                  inv_lane_parsed(id, ekind, evalue, hex_to_bytes(a_hex))
                case _:
                  verdict_go(id, False{}, "too-many-fields")
            case _:
              verdict_go(id, False{}, "short-line")
        case _:
          verdict_go(id, False{}, "short-line")
    case _:
      verdict_go(id, False{}, "short-line")

def cap_sign_fields(+id: String, +rest: +List<String>) -> (String & Bool):
  match rest:
    case +priv_hex <> +rest1:
      match rest1:
        case +digest_hex <> +rest2:
          match rest2:
            case +lows <> +rest3:
              match rest3:
                case +ekind <> +rest4:
                  match rest4:
                    case +evalue <> +tail:
                      match tail:
                        case Nil{}:
                          sign_lane_priv(digest_hex, lows, id, ekind, evalue, hex_to_bytes(priv_hex))
                        case _:
                          verdict_go(id, False{}, "too-many-fields")
                    case _:
                      verdict_go(id, False{}, "short-line")
                case _:
                  verdict_go(id, False{}, "short-line")
            case _:
              verdict_go(id, False{}, "short-line")
        case _:
          verdict_go(id, False{}, "short-line")
    case _:
      verdict_go(id, False{}, "short-line")

def cap_verify_fields(+id: String, +rest: +List<String>) -> (String & Bool):
  match rest:
    case +digest_hex <> +rest1:
      match rest1:
        case +r_hex <> +rest2:
          match rest2:
            case +s_hex <> +rest3:
              match rest3:
                case +pub_hex <> +rest4:
                  match rest4:
                    case +lows <> +rest5:
                      match rest5:
                        case +ekind <> +rest6:
                          match rest6:
                            case +evalue <> +tail:
                              match tail:
                                case Nil{}:
                                  verify_lane_digest(id, ekind, evalue, r_hex, s_hex, pub_hex, lows, hex_to_bytes(digest_hex))
                                case _:
                                  verdict_go(id, False{}, "too-many-fields")
                            case _:
                              verdict_go(id, False{}, "short-line")
                        case _:
                          verdict_go(id, False{}, "short-line")
                    case _:
                      verdict_go(id, False{}, "short-line")
                case _:
                  verdict_go(id, False{}, "short-line")
            case _:
              verdict_go(id, False{}, "short-line")
        case _:
          verdict_go(id, False{}, "short-line")
    case _:
      verdict_go(id, False{}, "short-line")

def cap_der_fields(+id: String, +rest: +List<String>) -> (String & Bool):
  match rest:
    case +der_hex <> +rest1:
      match rest1:
        case +ekind <> +rest2:
          match rest2:
            case +evalue <> +tail:
              match tail:
                case Nil{}:
                  der_lane_parsed(id, ekind, evalue, hex_to_bytes(der_hex))
                case _:
                  verdict_go(id, False{}, "too-many-fields")
            case _:
              verdict_go(id, False{}, "short-line")
        case _:
          verdict_go(id, False{}, "short-line")
    case _:
      verdict_go(id, False{}, "short-line")

def cap_brc42_fields(+id: String, +rest: +List<String>, is_private: Bool) -> (String & Bool):
  match rest:
    case +priv_hex <> +rest1:
      match rest1:
        case +pub_hex <> +rest2:
          match rest2:
            case +inv_hex <> +rest3:
              match rest3:
                case +ekind <> +rest4:
                  match rest4:
                    case +evalue <> +tail:
                      match tail:
                        case Nil{}:
                          match is_private:
                            case True{}:
                              brc42_priv_lane_priv(pub_hex, inv_hex, id, ekind, evalue, hex_to_bytes(priv_hex))
                            case False{}:
                              brc42_pub_lane_priv(pub_hex, inv_hex, id, ekind, evalue, hex_to_bytes(priv_hex))
                        case _:
                          verdict_go(id, False{}, "too-many-fields")
                    case _:
                      verdict_go(id, False{}, "short-line")
                case _:
                  verdict_go(id, False{}, "short-line")
            case _:
              verdict_go(id, False{}, "short-line")
        case _:
          verdict_go(id, False{}, "short-line")
    case _:
      verdict_go(id, False{}, "short-line")

def route_checksig(+id: String, +cap: String, +fields: +List<String>, is_cs: Bool) -> (String & Bool):
  match is_cs:
    case True{}:
      verdict_go(id, False{}, "checksig-is-driver-only")
    case False{}:
      verdict_go(id, False{}, "unknown-capability")

def route_brc42_pub(+id: String, +cap: String, +fields: +List<String>, is_pub: Bool) -> (String & Bool):
  match is_pub:
    case True{}:
      cap_brc42_fields(id, fields, False{})
    case False{}:
      route_checksig(id, cap, fields, String.eq(cap, "checksig"))

def route_brc42(+id: String, +cap: String, +fields: +List<String>, is_priv: Bool) -> (String & Bool):
  match is_priv:
    case True{}:
      cap_brc42_fields(id, fields, True{})
    case False{}:
      route_brc42_pub(id, cap, fields, String.eq(cap, "brc42-child-public"))

def route_der(+id: String, +cap: String, +fields: +List<String>, is_der: Bool) -> (String & Bool):
  match is_der:
    case True{}:
      cap_der_fields(id, fields)
    case False{}:
      route_brc42(id, cap, fields, String.eq(cap, "brc42-child-private"))

def route_verify(+id: String, +cap: String, +fields: +List<String>, is_verify: Bool) -> (String & Bool):
  match is_verify:
    case True{}:
      cap_verify_fields(id, fields)
    case False{}:
      route_der(id, cap, fields, String.eq(cap, "der-parse"))

def route_sign(+id: String, +cap: String, +fields: +List<String>, is_sign: Bool) -> (String & Bool):
  match is_sign:
    case True{}:
      cap_sign_fields(id, fields)
    case False{}:
      route_verify(id, cap, fields, String.eq(cap, "ecdsa-verify"))

def route_inverse(+id: String, +cap: String, +fields: +List<String>, is_inv: Bool) -> (String & Bool):
  match is_inv:
    case True{}:
      cap_inverse_fields(id, fields)
    case False{}:
      route_sign(id, cap, fields, String.eq(cap, "ecdsa-sign"))

def route_sub(+id: String, +cap: String, +fields: +List<String>, is_sub: Bool) -> (String & Bool):
  match is_sub:
    case True{}:
      scalar2_fields(id, fields, False{})
    case False{}:
      route_inverse(id, cap, fields, String.eq(cap, "inverse-mod-n"))

def route_add(+id: String, +cap: String, +fields: +List<String>, is_add: Bool) -> (String & Bool):
  match is_add:
    case True{}:
      scalar2_fields(id, fields, True{})
    case False{}:
      route_sub(id, cap, fields, String.eq(cap, "scalar-sub256s"))

def route(+id: String, +cap: String, +fields: +List<String>, is_digest: Bool) -> (String & Bool):
  match is_digest:
    case True{}:
      cap_digest_fields(id, fields)
    case False{}:
      route_add(id, cap, fields, String.eq(cap, "scalar-add256s"))

def roundtrip_encoded(r: Result<&2, &2, Der.DerError, +List<U32>>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match r:
    case Fail{e}:
      expect_error(id, der_err_name(e), ekind, evalue)
    case Done{encoded}:
      expect_success_hex(id, hex_str_go(encoded, SNil{}), ekind, evalue)

def roundtrip_lane(r: Result<&2, &2, Der.DerError, Der.DerSignature>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match r:
    case Fail{e}:
      expect_error(id, der_err_name(e), ekind, evalue)
    case Done{sig}:
      roundtrip_encoded(Der.der_encode(sig), id, ekind, evalue)

def roundtrip_bytes(encoded: Maybe<+List<U32>>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match encoded:
    case None{}:
      verdict_go(id, False{}, "bad-der-hex")
    case Some{bytes}:
      roundtrip_lane(Der.der_parse(bytes), id, ekind, evalue)

def sign_verify_lane(sig: Result<&2, &2, Limb.EcdsaSignError, Limb.EcdsaSignature>, +digest: +List<U32>, +pub: +List<U32>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match sig:
    case Fail{e}:
      expect_error(id, sign_err_name(e), ekind, evalue)
    case Done{Limb.EcdsaSignature{r, s}}:
      verify_lane_out(Limb.ecdsa_verify(digest, r, s, pub, True{}), id, ekind, evalue)

def sign_verify_bytes(key: Maybe<+List<U32>>, digest: Maybe<+List<U32>>, pub: Maybe<+List<U32>>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match key digest pub:
    case Some{sk} Some{+d} Some{pk}:
      sign_verify_lane(Limb.ecdsa_sign(d, sk, True{}), d, pk, id, ekind, evalue)
    case _ _ _:
      verdict_go(id, False{}, "bad-input-hex")

def sign_verify_digest_bytes(key: Maybe<+List<U32>>, sdig: Maybe<+List<U32>>, vdig: Maybe<+List<U32>>, pub: Maybe<+List<U32>>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match key sdig vdig pub:
    case Some{sk} Some{sd} Some{+vd} Some{pk}:
      sign_verify_lane(Limb.ecdsa_sign(sd, sk, True{}), vd, pk, id, ekind, evalue)
    case _ _ _ _:
      verdict_go(id, False{}, "bad-input-hex")

def sign_and_verify_hex_check(vr: Result<&2, &2, Limb.EcdsaLimbError, Bool>, +rs_hex: String, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match vr:
    case Done{True{}}:
      expect_success_hex(id, rs_hex, ekind, evalue)
    case Done{False{}}:
      verdict_go(id, False{}, "verify-returned-false")
    case Fail{e}:
      expect_error(id, limb_err_name(e), ekind, evalue)

def sign_and_verify_hex_lane(sig: Result<&2, &2, Limb.EcdsaSignError, Limb.EcdsaSignature>, +digest: +List<U32>, +pub: +List<U32>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match sig:
    case Fail{e}:
      expect_error(id, sign_err_name(e), ekind, evalue)
    case Done{Limb.EcdsaSignature{+r, +s}}:
      sign_and_verify_hex_check(Limb.ecdsa_verify(digest, r, s, pub, True{}), hex_str_go(List.append(&2, U32, r, s), SNil{}), id, ekind, evalue)

def sign_and_verify_hex_bytes(key: Maybe<+List<U32>>, digest: Maybe<+List<U32>>, pub: Maybe<+List<U32>>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match key digest pub:
    case Some{sk} Some{+d} Some{pk}:
      sign_and_verify_hex_lane(Limb.ecdsa_sign(d, sk, True{}), d, pk, id, ekind, evalue)
    case _ _ _:
      verdict_go(id, False{}, "bad-input-hex")

# --------------------------------------------------------------------------
# Real-curve secp256k1 lanes (bsv-plan-crypto-historical-closure / bsv-crypto.2)
# --------------------------------------------------------------------------

def curve_decode_sec_res(r: Result<&2, &2, PubKey.SecError, PubKey.SecPubKey>) -> Result<&2, &2, String, Secp.Point>:
  match r:
    case Done{PubKey.SecPubKey{x, y}}:
      Done{Secp.Jacobian{x, y, Fe256.one256()}}
    case Fail{_}:
      Fail{"PublicKeyInvalid"}

def curve_decode_point_bs(bs: +List<U32>) -> Result<&2, &2, String, Secp.Point>:
  match bs:
    case [0]:
      Done{Secp.Infinity{}}
    case _:
      curve_decode_sec_res(PubKey.decode_sec_pubkey(bs))

def curve_decode_point_opt(parsed: Maybe<+List<U32>>) -> Result<&2, &2, String, Secp.Point>:
  match parsed:
    case Some{bs}:
      curve_decode_point_bs(bs)
    case None{}:
      Fail{"BadInputHex"}

def curve_decode_point(hex: String) -> Result<&2, &2, String, Secp.Point>:
  curve_decode_point_opt(hex_to_bytes(hex))

def curve_encode_norm(r: Result<&2, &2, Inverse.InverseError, Secp.Point>) -> Result<&2, &2, String, String>:
  match r:
    case Done{Secp.Infinity{}}:
      Done{"00"}
    case Done{Secp.Jacobian{x, y, _}}:
      Done{hex_str_go(PubKey.encode_sec_pubkey(x, y), SNil{})}
    case Fail{_}:
      Fail{"NormalizeFailed"}

def curve_encode_point(pt: Secp.Point) -> Result<&2, &2, String, String>:
  curve_encode_norm(Secp.affine_normalize(pt))

def curve_emit_result(r: Result<&2, &2, String, String>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match r:
    case Done{sec_hex}:
      expect_success_hex(id, sec_hex, ekind, evalue)
    case Fail{err}:
      expect_error(id, err, ekind, evalue)

def curve_add_decoded(r1: Result<&2, &2, String, Secp.Point>, r2: Result<&2, &2, String, Secp.Point>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match r1 r2:
    case Done{p1} Done{p2}:
      curve_emit_result(curve_encode_point(Secp.CheckedAdd(p1, p2)), id, ekind, evalue)
    case Fail{e} _:
      expect_error(id, e, ekind, evalue)
    case _ Fail{e}:
      expect_error(id, e, ekind, evalue)

def curve_add_lane(p1h: String, p2h: String, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  curve_add_decoded(curve_decode_point(p1h), curve_decode_point(p2h), id, ekind, evalue)

def curve_double_decoded(rp: Result<&2, &2, String, Secp.Point>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match rp:
    case Done{p}:
      curve_emit_result(curve_encode_point(Secp.CheckedDouble(p)), id, ekind, evalue)
    case Fail{e}:
      expect_error(id, e, ekind, evalue)

def curve_double_lane(ph: String, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  curve_double_decoded(curve_decode_point(ph), id, ekind, evalue)

def curve_assoc_match_hex(eq_str: Bool, +lh: String, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match eq_str:
    case True{}:
      expect_success_hex(id, lh, ekind, evalue)
    case False{}:
      verdict_go(id, False{}, "assoc-norm-mismatch")

def curve_assoc_encoded(rl: Result<&2, &2, String, String>, rr: Result<&2, &2, String, String>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match rl rr:
    case Done{+lh} Done{+rh}:
      curve_assoc_match_hex(String.eq(lh, rh), lh, id, ekind, evalue)
    case Fail{e} _:
      expect_error(id, e, ekind, evalue)
    case _ Fail{e}:
      expect_error(id, e, ekind, evalue)

def curve_assoc_check_eq(eq_pts: Bool, +lhs: Secp.Point, +rhs: Secp.Point, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match eq_pts:
    case False{}:
      verdict_go(id, False{}, "assoc-jacobian-mismatch")
    case True{}:
      curve_assoc_encoded(curve_encode_point(lhs), curve_encode_point(rhs), id, ekind, evalue)

def curve_assoc_pts(+p: Secp.Point, +q: Secp.Point, +r: Secp.Point, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  +lhs = Secp.CheckedAdd(Secp.CheckedAdd(p, q), r)
  +rhs = Secp.CheckedAdd(p, Secp.CheckedAdd(q, r))
  curve_assoc_check_eq(Secp.CheckedEq(lhs, rhs), lhs, rhs, id, ekind, evalue)

def curve_assoc_decoded(rp: Result<&2, &2, String, Secp.Point>, rq: Result<&2, &2, String, Secp.Point>, rr: Result<&2, &2, String, Secp.Point>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match rp rq rr:
    case Done{p} Done{q} Done{r}:
      curve_assoc_pts(p, q, r, id, ekind, evalue)
    case Fail{e} _ _:
      expect_error(id, e, ekind, evalue)
    case _ Fail{e} _:
      expect_error(id, e, ekind, evalue)
    case _ _ Fail{e}:
      expect_error(id, e, ekind, evalue)

def curve_assoc_lane(ph: String, qh: String, rh: String, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  curve_assoc_decoded(curve_decode_point(ph), curve_decode_point(qh), curve_decode_point(rh), id, ekind, evalue)

def route_checked_der(is_der: Bool, +id: String, +cap: String, +fields: +List<String>) -> (String & Bool):
  match is_der:
    case True{}:
      match fields:
        case wire <> +ekind <> evalue <> Nil{}:
          roundtrip_bytes(hex_to_bytes(wire), id, ekind, evalue)
        case _:
          verdict_go(id, False{}, "wrong-field-count")
    case False{}:
      route(id, cap, fields, String.eq(cap, "scalar-digest-to-scalar"))

def route_sign_verify(is_sign_verify: Bool, +id: String, +cap: String, +fields: +List<String>) -> (String & Bool):
  match is_sign_verify:
    case True{}:
      match fields:
        case key <> digest <> pub <> +ekind <> evalue <> Nil{}:
          sign_verify_bytes(hex_to_bytes(key), hex_to_bytes(digest), hex_to_bytes(pub), id, ekind, evalue)
        case _:
          verdict_go(id, False{}, "wrong-field-count")
    case False{}:
      route_checked_der(String.eq(cap, "der-roundtrip"), id, cap, fields)

def nonce_lane(result: Result<&2, &2, Rfc.Rfc6979Error, Scalar.Scalar256>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match result:
    case Done{k}:
      expect_success_hex(id, scalar_hex(k), ekind, evalue)
    case Fail{_}:
      verdict_go(id, False{}, "nonce-rejected")

def nonce_bytes(key: Maybe<+List<U32>>, digest: Maybe<+List<U32>>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match key digest:
    case Some{sk} Some{d}:
      nonce_lane(Rfc.rfc6979_nonce(sk, d, 16n), id, ekind, evalue)
    case _ _:
      verdict_go(id, False{}, "bad-input-hex")

def route_nonce(is_nonce: Bool, +id: String, +cap: String, +fields: +List<String>) -> (String & Bool):
  match is_nonce:
    case True{}:
      match fields:
        case key <> digest <> +ekind <> evalue <> Nil{}:
          nonce_bytes(hex_to_bytes(key), hex_to_bytes(digest), id, ekind, evalue)
        case _:
          verdict_go(id, False{}, "wrong-field-count")
    case False{}:
      route_sign_verify(String.eq(cap, "ecdsa-sign-verify"), id, cap, fields)

def route_brc43_public(is_public: Bool, +id: String, +cap: String, +fields: +List<String>) -> (String & Bool):
  match is_public:
    case True{}:
      match fields:
        case key <> counterparty <> level <> name <> key_id <> target <> +ekind <> evalue <> Nil{}:
          brc43_public_lane(key, counterparty, level, name, key_id, target, id, ekind, evalue)
        case _:
          verdict_go(id, False{}, "wrong-field-count")
    case False{}:
      route_nonce(String.eq(cap, "rfc6979-nonce"), id, cap, fields)

def route_brc43_explicit(is_explicit: Bool, +id: String, +cap: String, +fields: +List<String>) -> (String & Bool):
  match is_explicit:
    case True{}:
      match fields:
        case wire <> +ekind <> evalue <> Nil{}:
          brc43_explicit_lane(hex_to_bytes(wire), id, ekind, evalue)
        case _:
          verdict_go(id, False{}, "wrong-field-count")
    case False{}:
      route_brc43_public(String.eq(cap, "brc43-public-key"), id, cap, fields)

def route_brc42_tweak_sum(is_tweak_sum: Bool, +id: String, +cap: String, +fields: +List<String>) -> (String & Bool):
  match is_tweak_sum:
    case True{}:
      match fields:
        case key <> tweak <> +ekind <> evalue <> Nil{}:
          brc42_tweak_sum_lane(hex_to_bytes(key), hex_to_bytes(tweak), String.eq(cap, "brc42-child-public-tweak-sum"), id, ekind, evalue)
        case _:
          verdict_go(id, False{}, "wrong-field-count")
    case False{}:
      route_brc43_explicit(String.eq(cap, "brc43-explicit-counterparty"), id, cap, fields)

def route_sign_verify_digest(is_svd: Bool, +id: String, +cap: String, +fields: +List<String>) -> (String & Bool):
  match is_svd:
    case True{}:
      match fields:
        case key <> sdig <> vdig <> pub <> +ekind <> evalue <> Nil{}:
          sign_verify_digest_bytes(hex_to_bytes(key), hex_to_bytes(sdig), hex_to_bytes(vdig), hex_to_bytes(pub), id, ekind, evalue)
        case _:
          verdict_go(id, False{}, "wrong-field-count")
    case False{}:
      route_brc42_tweak_sum(Bool.or(String.eq(cap, "brc42-child-private-tweak-sum"), String.eq(cap, "brc42-child-public-tweak-sum")), id, cap, fields)

def route_sign_and_verify_hex(is_svh: Bool, +id: String, +cap: String, +fields: +List<String>) -> (String & Bool):
  match is_svh:
    case True{}:
      match fields:
        case key <> digest <> pub <> +ekind <> evalue <> Nil{}:
          sign_and_verify_hex_bytes(hex_to_bytes(key), hex_to_bytes(digest), hex_to_bytes(pub), id, ekind, evalue)
        case _:
          verdict_go(id, False{}, "wrong-field-count")
    case False{}:
      route_sign_verify_digest(String.eq(cap, "ecdsa-sign-verify-digest"), id, cap, fields)

def route_curve_add(is_add: Bool, +id: String, +cap: String, +fields: +List<String>) -> (String & Bool):
  match is_add:
    case True{}:
      match fields:
        case p1h <> p2h <> +ekind <> evalue <> Nil{}:
          curve_add_lane(p1h, p2h, id, ekind, evalue)
        case _:
          verdict_go(id, False{}, "wrong-field-count")
    case False{}:
      route_sign_and_verify_hex(String.eq(cap, "ecdsa-sign-and-verify-hex"), id, cap, fields)

def route_curve_double(is_dbl: Bool, +id: String, +cap: String, +fields: +List<String>) -> (String & Bool):
  match is_dbl:
    case True{}:
      match fields:
        case ph <> +ekind <> evalue <> Nil{}:
          curve_double_lane(ph, id, ekind, evalue)
        case _:
          verdict_go(id, False{}, "wrong-field-count")
    case False{}:
      route_curve_add(String.eq(cap, "secp256k1-add"), id, cap, fields)

def route_curve_assoc(is_assoc: Bool, +id: String, +cap: String, +fields: +List<String>) -> (String & Bool):
  match is_assoc:
    case True{}:
      match fields:
        case ph <> qh <> rh <> +ekind <> evalue <> Nil{}:
          curve_assoc_lane(ph, qh, rh, id, ekind, evalue)
        case _:
          verdict_go(id, False{}, "wrong-field-count")
    case False{}:
      route_curve_double(String.eq(cap, "secp256k1-double"), id, cap, fields)

def original_curve_verdict(equal: Bool, point: Secp.Point, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match equal:
    case True{}:
      curve_emit_result(curve_encode_point(point), id, ekind, evalue)
    case False{}:
      verdict_go(id, False{}, "original-jacobian-equality-mismatch")

def original_double(+generator: Secp.Point, +two_g: Secp.Point, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  +doubled = (Secp.JacobianDouble(generator) : Secp.Point)
  original_curve_verdict(Secp.JacobianEq(doubled, two_g), doubled, id, ekind, evalue)

def original_self_add(+g: Secp.Point, +two_g: Secp.Point, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  +point = (Secp.JacobianAdd(g, g) : Secp.Point)
  original_curve_verdict(Secp.JacobianEq(point, two_g), point, id, ekind, evalue)

def original_inverse_out(point: Secp.Point, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match point:
    case Secp.Infinity{}:
      expect_success_hex(id, "00", ekind, evalue)
    case _:
      verdict_go(id, False{}, "expected-infinity")

def original_inverse(+g: Secp.Point, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  original_inverse_out(Secp.JacobianAdd(g, Secp.pt_neg(g)), id, ekind, evalue)

def original_assoc(+g: Secp.Point, +two_g: Secp.Point, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  +left = (Secp.JacobianAdd(two_g, g) : Secp.Point)
  right = Secp.JacobianAdd(g, two_g)
  original_curve_verdict(Secp.JacobianEq(left, right), left, id, ekind, evalue)

def original_scalar_two(+g: Secp.Point, +two_g: Secp.Point, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  +point = (Secp.ScalarMul(2n, g) : Secp.Point)
  original_curve_verdict(Secp.JacobianEq(point, two_g), point, id, ekind, evalue)

def original_sign_prep(+nonce: Scalar.Scalar256, +key: Scalar.Scalar256, +z: Scalar.Scalar256, +digest: +List<U32>, +pub: +List<U32>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  verify_lane_out(EcdsaProofs.verify_prep_out(Limb.sign_prep(nonce, key, z, True{}), digest, pub), id, ekind, evalue)

def route_original_prep(is_prep: Bool, +id: String, +cap: String, +fields: +List<String>) -> (String & Bool):
  match is_prep:
    case True{}:
      match fields:
        case +ekind <> evalue <> Nil{}:
          original_sign_prep(Scalar.one256(), Scalar.one256(), Scalar.zero256(), EcdsaProofs.d0(), EcdsaProofs.pub_uncomp_G(), id, ekind, evalue)
        case _:
          verdict_go(id, False{}, "wrong-field-count")
    case False{}:
      route_curve_assoc(String.eq(cap, "secp256k1-assoc"), id, cap, fields)

type OriginalCurveCase is Data:
  OriginalDouble{}
  OriginalSelfAdd{}
  OriginalInverse{}
  OriginalAssoc{}
  OriginalScalarTwo{}
  OtherCryptoCase{}

def original_curve_case(+cap: String) -> OriginalCurveCase:
  match cap:
    case "secp256k1-original-double-vector":
      OriginalDouble{}
    case "secp256k1-original-add-duplicate":
      OriginalSelfAdd{}
    case "secp256k1-original-neg-vector":
      OriginalInverse{}
    case "secp256k1-original-assoc-vector":
      OriginalAssoc{}
    case "secp256k1-original-scalar-two":
      OriginalScalarTwo{}
    case _:
      OtherCryptoCase{}

def check_original_curve(kind: OriginalCurveCase, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match kind:
    case OriginalDouble{}:
      original_double(Secp.generator(), Secp.twoG(), id, ekind, evalue)
    case OriginalSelfAdd{}:
      original_self_add(Secp.generator(), Secp.twoG(), id, ekind, evalue)
    case OriginalInverse{}:
      original_inverse(Secp.generator(), id, ekind, evalue)
    case OriginalAssoc{}:
      original_assoc(Secp.generator(), Secp.twoG(), id, ekind, evalue)
    case OriginalScalarTwo{}:
      original_scalar_two(Secp.generator(), Secp.twoG(), id, ekind, evalue)
    case OtherCryptoCase{}:
      verdict_go(id, False{}, "unknown-original-curve-case")

def route_original_curve(+kind: OriginalCurveCase, +id: String, +cap: String, +fields: +List<String>) -> (String & Bool):
  match kind:
    case OtherCryptoCase{}:
      route_original_prep(String.eq(cap, "crypto-check-sign-prep-k1-original"), id, cap, fields)
    case _:
      match fields:
        case +ekind <> evalue <> Nil{}:
          check_original_curve(kind, id, ekind, evalue)
        case _:
          verdict_go(id, False{}, "wrong-field-count")

def hash_sha256_bytes(m: Maybe<+List<U32>>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match m:
    case Some{bs}:
      expect_success_hex(id, hex_str_go(Hash.sha256(bs), SNil{}), ekind, evalue)
    case None{}:
      verdict_go(id, False{}, "bad-hex")

def route_hash_sha256(is_sha: Bool, +id: String, +cap: String, +fields: +List<String>) -> (String & Bool):
  match is_sha:
    case True{}:
      match fields:
        case msg <> +ekind <> evalue <> Nil{}:
          hash_sha256_bytes(hex_to_bytes(msg), id, ekind, evalue)
        case _:
          verdict_go(id, False{}, "wrong-field-count")
    case False{}:
      route_original_curve(original_curve_case(cap), id, cap, fields)

def hash_ripemd160_bytes(m: Maybe<+List<U32>>, +id: String, +ekind: String, evalue: String) -> (String & Bool):
  match m:
    case Some{bs}:
      expect_success_hex(id, hex_str_go(Hash.ripemd160(bs), SNil{}), ekind, evalue)
    case None{}:
      verdict_go(id, False{}, "bad-hex")

def route_hash_ripemd160(is_rmd: Bool, +id: String, +cap: String, +fields: +List<String>) -> (String & Bool):
  match is_rmd:
    case True{}:
      match fields:
        case msg <> +ekind <> evalue <> Nil{}:
          hash_ripemd160_bytes(hex_to_bytes(msg), id, ekind, evalue)
        case _:
          verdict_go(id, False{}, "wrong-field-count")
    case False{}:
      route_hash_sha256(String.eq(cap, "hash-sha256"), id, cap, fields)

def run_fixture_fields(+fields: +List<String>) -> (String & Bool):
  match fields:
    case Nil{}:
      ("FAIL bad-line empty", False{})
    case +id <> +rest:
      match rest:
        case Nil{}:
          ("FAIL " ++ id ++ " short-line", False{})
        case +cap <> +args:
          route_hash_ripemd160(String.eq(cap, "hash-ripemd160"), id, cap, args)

def run_fixture_line(+line: String) -> (String & Bool):
  run_fixture_fields(split_pipe(line))

# --------------------------------------------------------------------------
# IO driver
# --------------------------------------------------------------------------

def exit_code(fails: Nat) -> U32:
  match fails:
    case 0n:
      0
    case _:
      1

def result_line(fails: Nat) -> String:
  match fails:
    case 0n:
      "RESULT ok\n"
    case _:
      "RESULT fail\n"

def fixture_loop(budget: Nat, verdict: Maybe<(String & Bool)>, pair: File & Result<&1, &1, U32 & String, String>, +passes: Nat, +fails: Nat) -> IO(Unit):
  match budget:
    case 0n:
      IO.bind(Unit, Unit, IO.print("error: fixture budget exhausted\n"), u => IO.exit(2))
    case 1n+p:
      match verdict:
        case None{}:
          match pair:
            case (file2, r):
              match r:
                case Done{raw}:
                  match raw:
                    case SNil{}:
                      IO.bind(Unit, Unit, IO.print(result_line(fails)), u => IO.exit(exit_code(fails)))
                    case _:
                      fixture_loop(p, Some{run_fixture_line(strip_lf(raw))}, (file2, Done{SNil{}}), passes, fails)
                case Fail{_}:
                  IO.exit(2)
        case Some{v}:
          match v:
            case (verdict_line, is_pass):
              match is_pass:
                case True{}:
                  match pair:
                    case (file2, _):
                      IO.bind(Unit, Unit, IO.print(verdict_line ++ "\n"), u =>
                        IO.bind(File & Result<&1, &1, U32 & String, String>, Unit, File.read_line(file2, 65536), pair2 => fixture_loop(p, None{}, pair2, (passes + 1n : Nat), fails)))
                case False{}:
                  match pair:
                    case (file2, _):
                      IO.bind(Unit, Unit, IO.print(verdict_line ++ "\n"), u =>
                        IO.bind(File & Result<&1, &1, U32 & String, String>, Unit, File.read_line(file2, 65536), pair2 => fixture_loop(p, None{}, pair2, passes, (fails + 1n : Nat))))

def run_fixtures(file: File) -> IO(Unit):
  IO.bind(File & Result<&1, &1, U32 & String, String>, Unit, File.read_line(file, 65536),
          pair => fixture_loop(65536n, None{}, pair, 0n, 0n))

def run_file(r: Result<&1, &1, U32 & String, File>) -> IO(Unit):
  match r:
    case Done{f}:
      run_fixtures(f)
    case Fail{_}:
      IO.bind(Unit, Unit, IO.print("error: cannot open batch file\n"), u => IO.exit(2))

def run_args(args: List<String>) -> IO(Unit):
  match args:
    case Nil{}:
      IO.bind(Unit, Unit, IO.print("usage: crypto_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case Nil{}:
          IO.bind(Unit, Unit, IO.print("usage: crypto_runner <batch-file>\n"), u => IO.exit(2))
        case path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"), run_file)

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), run_args)
