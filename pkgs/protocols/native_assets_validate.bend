import Base
import ../primitives/hash.bend as Hash
import ../primitives/u64.bend as U64
import ../primitives/validated.bend as Validated
import ../crypto/brc42_limb.bend as Brc42Limb
import ../crypto/der.bend as Der
import ../crypto/ecdsa_limb.bend as Ecl
import ../crypto/key_linkage.bend as KeyLink
import ../crypto/public_key.bend as Sec
import ../crypto/scalar256.bend as Scalar
import ../transactions/outpoint.bend as Prevout
import ../transactions/tx_bytes.bend as TBytes
import ../transactions/ef_bytes.bend as Ef
import ../transactions/validate.bend as TxVal
import ../merkle/spv_package.bend as SpvPkg
import ../script/binary.bend as ScriptBin
import ../script/interpreter.bend as Engine
import ../script/sighash.bend as Sighash
import ./common.bend as Common
import ./native_assets.bend as NA

# ==============================================================================
# Native-Token Proof & Countersignature Validation Boundary (bsv-plan-native-assets)
#
# Normative references (local BRC text wins over TS behavior):
#   - ReferenceRepos/BRCs/tokens/0251.md (BRC-251: BNT Definition & Wallet Duties)
#   - ReferenceRepos/BRCs/tokens/0252.md (BRC-252: Short Proofs for BNT)
#   - ReferenceRepos/BRCs/tokens/0253.md (BRC-253: Issuer-Permissioned Tokens)
#   - ReferenceRepos/BRCs/tokens/0255.md (BRC-255: BNT Compact Format)
#   - ReferenceRepos/BRCs/transactions/0030.md (BRC-30: Extended Format)
#
# EXPLICIT SUPPORTED CAPABILITIES & VERSIONS
#   - Asset payload / package version: v == 1 only (v != 1 -> UnsupportedAssetVersion).
#   - Asset classes:
#       * Bnt{} (BRC-255, marker "bnt" = 62 6e 74, clause <holder> OP_CHECKSIG)
#       * Ipt{} (BRC-253, marker "ipt" = 69 70 74, countersign clause)
#   - Supported proof modes:
#       * "bnt-walk-v1": full Extended Format lineage walk from subject back to
#         issuer-signed deploy with real Script/ECDSA verification on every asset
#         input, parent-claim binding, closure, 128-bit conservation, authority &
#         cap enforcement, and explicit hop-limit / cycle detection.
#       * "ipt-accepted-v1": offline Extended Format verification of a live IPT
#         transfer where every asset input unlocks on the issuer branch (OP_1)
#         with real Script/ECDSA verification of both holder and issuer signatures,
#         exact deploy countersign-clause closure, and 128-bit conservation.
#       * "bnt-step-1-commitment-only": parses and checks BRC-252 §4 `bnt-step-1`
#         commitment framing, verifying-key digest prefix, txid binding, ascending
#         asset IDs, flags, and target asset membership. Per BRC-252 §4 ("The
#         program and its verifying key are pinned in a revision of this document
#         when the program is frozen. Until then no proof of this type skips a
#         walk"), walk-skipping via Groth16 ALWAYS fails closed with
#         StepProofVerifierUnavailable{}.
#   - Signed IPT statement version: "ipt\nv1" (decisions: refused / cancelled;
#     fee terms), verified with real BRC-42 derived decision key + strict low-S
#     DER ECDSA over SHA-256 of the exact UTF-8 preimage.
#
# INVARIANTS
#   - No signature or Script condition is ever replaced by a schema-only check.
#   - Mining / block headers / proving-service discovery remain external adapter
#     inputs; explicit issuer trust is caller-supplied.
#   - Amounts travel as U64 and 128-bit sums (NA.Sum128); Nat is used strictly
#     for structural counts (lengths, hop budgets, list indices).
# ==============================================================================

type NativeValidError is Data:
  UnsupportedAssetVersion{version: U32}
  UnsupportedProofType{proof_type: String}
  StepProofVerifierUnavailable{}
  MissingVerifyingKey{}
  BadFormat{err: NA.NativeAssetError}
  BadExtendedTx{err: Ef.EfWireError}
  BadIssuerKey{}
  UntrustedIssuer{}
  DeployOutputOutOfRange{}
  DeployNotFound{}
  DeployNotTransfer{}
  DeployIssuerSigFailed{}
  DeployPolicyInvalid{}
  ClassMismatch{}
  ClauseMismatch{}
  DuplicateInput{}
  CycleDetected{}
  MissingDependencyTx{}
  ClaimedPrevoutMismatch{}
  ConservationViolation{}
  AuthorityViolation{}
  CapExceeded{}
  ItemAmountViolation{}
  AmountOverflow{}
  ScriptVerificationFailed{input_index: U32}
  BadUnlockBranch{input_index: U32}
  ReleaseBranchRequiresWalk{input_index: U32}
  BadStatementFormat{}
  BadDecisionSignature{}
  BadRecipientLinkage{}
  StepVkDigestMismatch{}
  StepTxidMismatch{}
  StepAssetMissing{}
  WalkLimitExceeded{}

type CapabilityProfile is Data:
  CapabilityProfile{
    supported_versions: +List<U32>,
    supported_classes: +List<NA.Class>,
    supported_proof_modes: +List<String>,
    signed_statement_version: String,
    step_groth16_walk_skip_supported: Bool
  }

def supported_capabilities() -> CapabilityProfile:
  CapabilityProfile{
    [1],
    [NA.Bnt{}, NA.Ipt{}],
    ["bnt-walk-v1", "ipt-accepted-v1", "bnt-step-1-commitment-only"],
    "ipt\nv1",
    False{}
  }

type DeployPolicy is Data:
  DeployPolicy{
    version: U32,
    asset_class: NA.Class,
    issuer_identity_sec: +List<U32>,
    is_item: Bool,
    has_auth: Bool,
    max_supply: Maybe<&2, U64.U64>,
    max_members: Maybe<&2, U64.U64>
  }

type ValidatedNativeTransfer is Data:
  ValidatedNativeTransfer{
    asset_id: NA.AssetId,
    asset_class: NA.Class,
    subject_txid: +List<U32>,
    verified_hops: Nat,
    total_output_amount: U64.U64,
    proof_mode: String
  }

type VerifiedIptDecision is Data:
  VerifiedIptDecision{
    kind: String,
    asset_id: NA.AssetId,
    request_id: String,
    reason: String,
    decision_key_sec: +List<U32>
  }

type VerifiedIptTerms is Data:
  VerifiedIptTerms{
    asset_id: NA.AssetId,
    fee_decimal: String,
    fee_script: +List<U32>,
    valid_until: String,
    decision_key_sec: +List<U32>
  }

type VerifiedStepCommitment is Data:
  VerifiedStepCommitment{
    proof_type: String,
    vk_digest: +List<U32>,
    txid: +List<U32>,
    asset: NA.ClaimAsset,
    proof_bytes_len: Nat,
    can_skip_walk: Bool
  }

type CheckedDeploy is Data:
  CheckedDeploy{
    asset_id: NA.AssetId,
    deploy_txid: +List<U32>,
    deploy_vout: U32,
    deploy_ef: Ef.ExtendedTransactionBytes,
    supply: U64.U64,
    policy: DeployPolicy,
    issuer_key_sec: +List<U32>,
    ipt_clause_tail: Maybe<&2, +List<ScriptBin.Instruction>>
  }

type OutScanAcc is Data:
  OutScanAcc{sum_out: NA.Sum128, auth_out: Nat, out_units: Maybe<&2, U64.U64>}

type InScanAcc is Data:
  InScanAcc{sum_in: NA.Sum128, auth_in: Nat, in_units: Maybe<&2, U64.U64>, parents: +List<+List<U32>>}

type TxCheckOut is Data:
  TxCheckOut{total_out: U64.U64, parents: +List<+List<U32>>}

type IptUnlockBranch is Data:
  IssuerBranch{}
  ReleaseBranch{}
  MalformedBranch{}

# ------------------------------------------------------------------------------
# Small pure helpers (strict parameter-only matches; structural Nat counts only)
# ------------------------------------------------------------------------------

def bytes_eq.go(+a: +List<U32>, +b: +List<U32>, eq: Bool) -> Bool:
  match a b:
    case Nil{} Nil{}:
      eq
    case Nil{} _:
      False{}
    case _ Nil{}:
      False{}
    case +x <> xt +y <> yt:
      bytes_eq.go(xt, yt, eq && U32.is_eq(x, y))

def bytes_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  bytes_eq.go(a, b, True{})

def exact_len(+n: Nat, +xs: +List<U32>) -> Bool:
  Validated.count_at_least(n, xs) && Validated.rest_is_nil(Validated.drop_n(n, xs))

def take_n.go(n: Nat, xs: +List<U32>, acc: +List<U32>) -> +List<U32>:
  match n xs:
    case 0n _:
      acc
    case _ Nil{}:
      acc
    case 1n+p +h <> t:
      take_n.go(p, t, List.append(&2, U32, acc, [h]))

def take_n(n: Nat, xs: +List<U32>) -> +List<U32>:
  take_n.go(n, xs, Nil{})

def drop_n(n: Nat, xs: +List<U32>) -> +List<U32>:
  match n xs:
    case 0n _:
      xs
    case _ Nil{}:
      Nil{}
    case 1n+p _ <> t:
      drop_n(p, t)

def class_eq(a: NA.Class, b: NA.Class) -> Bool:
  match a b:
    case NA.Bnt{} NA.Bnt{}:
      True{}
    case NA.Ipt{} NA.Ipt{}:
      True{}
    case _ _:
      False{}

def asset_id_bytes(id: NA.AssetId) -> +List<U32>:
  match id:
    case NA.AssetId{bs}:
      bs

def token_amount_u64(a: NA.TokenAmount) -> U64.U64:
  match a:
    case NA.TokenAmount{v}:
      v

def string_utf8_bytes(s: String) -> +List<U32>:
  match s:
    case SNil{}:
      Nil{}
    case SCon{Chr{x}, t}:
      x <> string_utf8_bytes(t)

def last_byte(+xs: +List<U32>) -> U32:
  match xs:
    case Nil{}:
      0
    case +h <> Nil{}:
      h
    case _ <> t:
      last_byte(t)

def bytes_in_list(+needle: +List<U32>, hay: +List<+List<U32>>) -> Bool:
  match hay:
    case Nil{}:
      False{}
    case +h <> t:
      bytes_eq(needle, h) || bytes_in_list(needle, t)

def all_zero_bytes(xs: +List<U32>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case +h <> t:
      U32.is_eq(h, 0) && all_zero_bytes(t)

def u64_eq(a: U64.U64, b: U64.U64) -> Bool:
  match a b:
    case U64.U64{al, ah} U64.U64{bl, bh}:
      U32.is_eq(al, bl) && U32.is_eq(ah, bh)

def cmp_is_le(c: Cmp) -> Bool:
  match c:
    case GT{}:
      False{}
    case _:
      True{}

def u64_le(a: U64.U64, b: U64.U64) -> Bool:
  cmp_is_le(U64.cmp_u64(a, b))

# Exact 128-bit addition via two U64 words with sticky overflow
def sum128_zero() -> NA.Sum128:
  NA.Sum128{U64.U64{0, 0}, U64.U64{0, 0}, False{}}

def sum128_add.hi(rhi: Result<&2, &2, U64.AmountError, U64.U64>, +new_lo: U64.U64) -> NA.Sum128:
  match rhi:
    case Done{new_hi}:
      NA.Sum128{new_lo, new_hi, False{}}
    case Fail{_}:
      NA.Sum128{U64.U64{0, 0}, U64.U64{0, 0}, True{}}

def sum128_add.pair(pair: (U64.U64 & Bool), +hi: U64.U64) -> NA.Sum128:
  match pair:
    case (+new_lo, carry):
      match carry:
        case False{}:
          NA.Sum128{new_lo, hi, False{}}
        case True{}:
          sum128_add.hi(U64.add(hi, U64.U64{1, 0}), new_lo)

def sum128_add(acc: NA.Sum128, +v: U64.U64) -> NA.Sum128:
  match acc:
    case NA.Sum128{lo, hi, over}:
      match over:
        case True{}:
          NA.Sum128{lo, hi, True{}}
        case False{}:
          sum128_add.pair(U64.add_with_flags(lo, v), hi)

def sum128_eq(a: NA.Sum128, b: NA.Sum128) -> Bool:
  match a b:
    case NA.Sum128{al, ah, ao} NA.Sum128{bl, bh, bo}:
      Bool.not(ao) && Bool.not(bo) && u64_eq(al, bl) && u64_eq(ah, bh)

def sum128_is_zero(a: NA.Sum128) -> Bool:
  match a:
    case NA.Sum128{lo, hi, over}:
      Bool.not(over) && U64.is_zero(lo) && U64.is_zero(hi)

def sum128_ge.cmp(c: Cmp, +al: U64.U64, +bl: U64.U64) -> Bool:
  match c:
    case GT{}:
      True{}
    case LT{}:
      False{}
    case EQ{}:
      u64_le(bl, al)

def sum128_ge.over(any_over: Bool, +al: U64.U64, +ah: U64.U64, +bl: U64.U64, +bh: U64.U64) -> Bool:
  match any_over:
    case True{}:
      False{}
    case False{}:
      sum128_ge.cmp(U64.cmp_u64(ah, bh), al, bl)

def sum128_ge(a: NA.Sum128, b: NA.Sum128) -> Bool:
  match a b:
    case NA.Sum128{al, ah, ao} NA.Sum128{bl, bh, bo}:
      sum128_ge.over(ao || bo, al, ah, bl, bh)

def sum128_diff_u64.zero_hi(is_z: Bool, dlo: U64.U64) -> Maybe<&2, U64.U64>:
  match is_z:
    case True{}:
      Some{dlo}
    case False{}:
      None{}

def sum128_diff_u64.one_hi(is_one: Bool, dlo: U64.U64) -> Maybe<&2, U64.U64>:
  match is_one:
    case False{}:
      None{}
    case True{}:
      Some{dlo}

def sum128_diff_u64.pair(pair: (U64.U64 & Bool), +hi_diff: U64.U64) -> Maybe<&2, U64.U64>:
  match pair:
    case (dlo, borrow):
      match borrow:
        case False{}:
          sum128_diff_u64.zero_hi(U64.is_zero(hi_diff), dlo)
        case True{}:
          sum128_diff_u64.one_hi(u64_eq(hi_diff, U64.U64{1, 0}), dlo)

def sum128_diff_u64.hi(rhi: Result<&2, &2, U64.AmountError, U64.U64>, +al: U64.U64, +bl: U64.U64) -> Maybe<&2, U64.U64>:
  match rhi:
    case Fail{_}:
      None{}
    case Done{hi_diff}:
      sum128_diff_u64.pair(U64.sub_with_flags(al, bl), hi_diff)

def sum128_diff_u64.over(any_over: Bool, +al: U64.U64, +ah: U64.U64, +bl: U64.U64, +bh: U64.U64) -> Maybe<&2, U64.U64>:
  match any_over:
    case True{}:
      None{}
    case False{}:
      sum128_diff_u64.hi(U64.sub(ah, bh), al, bl)

def sum128_diff_u64(a: NA.Sum128, b: NA.Sum128) -> Maybe<&2, U64.U64>:
  match a b:
    case NA.Sum128{al, ah, ao} NA.Sum128{bl, bh, bo}:
      sum128_diff_u64.over(ao || bo, al, ah, bl, bh)

# ------------------------------------------------------------------------------
# Layer 1: BRC-42 Issuer / Decision Key Derivation & BRC-253 Transcript ECDSA
# ------------------------------------------------------------------------------

def anyone_priv_bytes() -> +List<U32>:
  [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]

def derive_anyone_key.res(r: Result<&2, &2, Brc42Limb.Brc42Error, +List<U32>>) -> Result<&2, &2, NativeValidError, +List<U32>>:
  match r:
    case Fail{_}:
      Fail{BadIssuerKey{}}
    case Done{pub_sec}:
      Done{pub_sec}

def derive_bnt_issuer_key(+issuer_identity_sec: +List<U32>) -> Result<&2, &2, NativeValidError, +List<U32>>:
  derive_anyone_key.res(Brc42Limb.brc42_child_public(anyone_priv_bytes(), issuer_identity_sec, string_utf8_bytes("2-bnt issuer-1")))

def derive_ipt_issuer_key(+issuer_identity_sec: +List<U32>) -> Result<&2, &2, NativeValidError, +List<U32>>:
  derive_anyone_key.res(Brc42Limb.brc42_child_public(anyone_priv_bytes(), issuer_identity_sec, string_utf8_bytes("2-ipt issuer-1")))

def derive_ipt_decision_key(+issuer_identity_sec: +List<U32>) -> Result<&2, &2, NativeValidError, +List<U32>>:
  derive_anyone_key.res(Brc42Limb.brc42_child_public(anyone_priv_bytes(), issuer_identity_sec, string_utf8_bytes("2-ipt decision-1")))

def derive_issuer_key_for_class(cls: NA.Class, +issuer_identity_sec: +List<U32>) -> Result<&2, &2, NativeValidError, +List<U32>>:
  match cls:
    case NA.Bnt{}:
      derive_bnt_issuer_key(issuer_identity_sec)
    case NA.Ipt{}:
      derive_ipt_issuer_key(issuer_identity_sec)

def ipt_decision_preimage(+kind: String, +asset_hex: String, +request_hex: String, +reason: String) -> +List<U32>:
  string_utf8_bytes(String.concat(["ipt\nv1\n", kind, "\n", asset_hex, "\n", request_hex, "\n", reason]))

def ipt_terms_preimage(+asset_hex: String, +fee_dec: String, +fee_script_hex: String, +valid_until: String) -> +List<U32>:
  string_utf8_bytes(String.concat(["ipt\nv1\nterms\n", asset_hex, "\n", fee_dec, "\n", fee_script_hex, "\n", valid_until]))

def is_valid_refusal_reason(+r: String) -> Bool:
  String.eq(r, "unknown_input") || String.eq(r, "spent") || String.eq(r, "invalid") ||
  String.eq(r, "frozen") || String.eq(r, "recipient") || String.eq(r, "limit") ||
  String.eq(r, "fee") || String.eq(r, "policy") || String.eq(r, "not_acceptor")

def decision_kind_reason_ok.gate(is_ref: Bool, +kind: String, +reason: String) -> Bool:
  match is_ref:
    case True{}:
      is_valid_refusal_reason(reason)
    case False{}:
      String.eq(kind, "cancelled") && String.eq(reason, "")

def decision_kind_reason_ok(+kind: String, +reason: String) -> Bool:
  decision_kind_reason_ok.gate(String.eq(kind, "refused"), kind, reason)

def is_lower_hex_str_len(+s: String, expected_len: Nat) -> Bool:
  Nat.is_eq(NA.string_len(s), expected_len) && NA.all_lower_hex(NA.string_bytes(s))

def is_nonempty_digits(+s: String) -> Bool:
  Nat.is_le(1n, NA.string_len(s)) && NA.all_digits(NA.string_bytes(s))

def verify_der_ecdsa_low_s.check(rv: Result<&2, &2, Ecl.EcdsaLimbError, Bool>) -> Bool:
  match rv:
    case Done{True{}}:
      True{}
    case _:
      False{}

def verify_der_ecdsa_low_s.parsed(rp: Result<&2, &2, Der.DerError, Der.DerSignature>, +digest: +List<U32>, +pub_sec: +List<U32>) -> Bool:
  match rp:
    case Fail{_}:
      False{}
    case Done{Der.DerSig{r, s}}:
      verify_der_ecdsa_low_s.check(Ecl.ecdsa_verify(digest, Scalar.scalar_to_be_bytes(r), Scalar.scalar_to_be_bytes(s), pub_sec, True{}))

def verify_der_ecdsa_low_s(+preimage: +List<U32>, +der_sig: +List<U32>, +pub_sec: +List<U32>) -> Bool:
  verify_der_ecdsa_low_s.parsed(Der.der_parse(der_sig), Hash.sha256(preimage), pub_sec)

def verify_ipt_decision.sig(ok: Bool, +kind: String, +aid: NA.AssetId, +req_hex: String, +reason: String, +dkey: +List<U32>) -> Result<&2, &2, NativeValidError, VerifiedIptDecision>:
  match ok:
    case False{}:
      Fail{BadDecisionSignature{}}
    case True{}:
      Done{VerifiedIptDecision{kind, aid, req_hex, reason, dkey}}

def verify_ipt_decision.dkey(rk: Result<&2, &2, NativeValidError, +List<U32>>, +kind: String, +aid: NA.AssetId, +asset_hex: String, +req_hex: String, +reason: String, +der_sig: +List<U32>) -> Result<&2, &2, NativeValidError, VerifiedIptDecision>:
  match rk:
    case Fail{e}:
      Fail{e}
    case Done{+dkey}:
      +pre = ipt_decision_preimage(kind, asset_hex, req_hex, reason)
      verify_ipt_decision.sig(verify_der_ecdsa_low_s(pre, der_sig, dkey), kind, aid, req_hex, reason, dkey)

def verify_ipt_decision.trust(trusted: Bool, +issuer_id_sec: +List<U32>, +kind: String, +aid: NA.AssetId, +asset_hex: String, +req_hex: String, +reason: String, +der_sig: +List<U32>) -> Result<&2, &2, NativeValidError, VerifiedIptDecision>:
  match trusted:
    case False{}:
      Fail{UntrustedIssuer{}}
    case True{}:
      verify_ipt_decision.dkey(derive_ipt_decision_key(issuer_id_sec), kind, aid, asset_hex, req_hex, reason, der_sig)

def verify_ipt_decision.aid(ra: Result<&2, &2, NA.NativeAssetError, NA.AssetId>, +trusted_issuers: +List<+List<U32>>, +issuer_id_sec: +List<U32>, +kind: String, +asset_hex: String, +req_hex: String, +reason: String, +der_sig: +List<U32>) -> Result<&2, &2, NativeValidError, VerifiedIptDecision>:
  match ra:
    case Fail{e}:
      Fail{BadFormat{e}}
    case Done{+aid}:
      verify_ipt_decision.trust(bytes_in_list(issuer_id_sec, trusted_issuers), issuer_id_sec, kind, aid, asset_hex, req_hex, reason, der_sig)

def verify_ipt_decision.shape(ok: Bool, +trusted_issuers: +List<+List<U32>>, +issuer_id_sec: +List<U32>, +kind: String, +asset_hex: String, +req_hex: String, +reason: String, +der_sig: +List<U32>) -> Result<&2, &2, NativeValidError, VerifiedIptDecision>:
  match ok:
    case False{}:
      Fail{BadStatementFormat{}}
    case True{}:
      verify_ipt_decision.aid(NA.asset_id_from_hex(asset_hex), trusted_issuers, issuer_id_sec, kind, asset_hex, req_hex, reason, der_sig)

def verify_ipt_decision(+trusted_issuers: +List<+List<U32>>, +issuer_id_sec: +List<U32>, +kind: String, +asset_hex: String, +req_hex: String, +reason: String, +der_sig: +List<U32>) -> Result<&2, &2, NativeValidError, VerifiedIptDecision>:
  +ok = decision_kind_reason_ok(kind, reason) && is_lower_hex_str_len(asset_hex, 40n) && is_lower_hex_str_len(req_hex, 64n)
  verify_ipt_decision.shape(ok, trusted_issuers, issuer_id_sec, kind, asset_hex, req_hex, reason, der_sig)

def verify_ipt_terms.sig(ok: Bool, +aid: NA.AssetId, +fee_dec: String, +fee_script: +List<U32>, +valid_until: String, +dkey: +List<U32>) -> Result<&2, &2, NativeValidError, VerifiedIptTerms>:
  match ok:
    case False{}:
      Fail{BadDecisionSignature{}}
    case True{}:
      Done{VerifiedIptTerms{aid, fee_dec, fee_script, valid_until, dkey}}

def verify_ipt_terms.dkey(rk: Result<&2, &2, NativeValidError, +List<U32>>, +aid: NA.AssetId, +asset_hex: String, +fee_dec: String, +fee_script: +List<U32>, +fee_script_hex: String, +valid_until: String, +der_sig: +List<U32>) -> Result<&2, &2, NativeValidError, VerifiedIptTerms>:
  match rk:
    case Fail{e}:
      Fail{e}
    case Done{+dkey}:
      +pre = ipt_terms_preimage(asset_hex, fee_dec, fee_script_hex, valid_until)
      verify_ipt_terms.sig(verify_der_ecdsa_low_s(pre, der_sig, dkey), aid, fee_dec, fee_script, valid_until, dkey)

def verify_ipt_terms.out_id(eq: Bool, +issuer_id_sec: +List<U32>, +aid: NA.AssetId, +asset_hex: String, +fee_dec: String, +fee_script: +List<U32>, +fee_script_hex: String, +valid_until: String, +der_sig: +List<U32>) -> Result<&2, &2, NativeValidError, VerifiedIptTerms>:
  match eq:
    case False{}:
      Fail{BadStatementFormat{}}
    case True{}:
      verify_ipt_terms.dkey(derive_ipt_decision_key(issuer_id_sec), aid, asset_hex, fee_dec, fee_script, fee_script_hex, valid_until, der_sig)

def verify_ipt_terms.out(ro: Result<&2, &2, NA.NativeAssetError, NA.AssetOutput>, +issuer_id_sec: +List<U32>, +aid: NA.AssetId, +asset_hex: String, +fee_dec: String, +fee_script: +List<U32>, +fee_script_hex: String, +valid_until: String, +der_sig: +List<U32>) -> Result<&2, &2, NativeValidError, VerifiedIptTerms>:
  match ro:
    case Done{NA.Held{NA.Ipt{}, +out_id, _}}:
      verify_ipt_terms.out_id(bytes_eq(asset_id_bytes(out_id), asset_id_bytes(aid)), issuer_id_sec, aid, asset_hex, fee_dec, fee_script, fee_script_hex, valid_until, der_sig)
    case _:
      Fail{BadStatementFormat{}}

def verify_ipt_terms.trust(trusted: Bool, +issuer_id_sec: +List<U32>, +aid: NA.AssetId, +asset_hex: String, +fee_dec: String, +fee_script: +List<U32>, +fee_script_hex: String, +valid_until: String, +der_sig: +List<U32>) -> Result<&2, &2, NativeValidError, VerifiedIptTerms>:
  match trusted:
    case False{}:
      Fail{UntrustedIssuer{}}
    case True{}:
      verify_ipt_terms.out(NA.asset_output_check(fee_script), issuer_id_sec, aid, asset_hex, fee_dec, fee_script, fee_script_hex, valid_until, der_sig)

def verify_ipt_terms.aid(ra: Result<&2, &2, NA.NativeAssetError, NA.AssetId>, +trusted_issuers: +List<+List<U32>>, +issuer_id_sec: +List<U32>, +asset_hex: String, +fee_dec: String, +fee_script: +List<U32>, +fee_script_hex: String, +valid_until: String, +der_sig: +List<U32>) -> Result<&2, &2, NativeValidError, VerifiedIptTerms>:
  match ra:
    case Fail{e}:
      Fail{BadFormat{e}}
    case Done{+aid}:
      verify_ipt_terms.trust(bytes_in_list(issuer_id_sec, trusted_issuers), issuer_id_sec, aid, asset_hex, fee_dec, fee_script, fee_script_hex, valid_until, der_sig)

def verify_ipt_terms.shape(ok: Bool, +trusted_issuers: +List<+List<U32>>, +issuer_id_sec: +List<U32>, +asset_hex: String, +fee_dec: String, +fee_script: +List<U32>, +valid_until: String, +der_sig: +List<U32>) -> Result<&2, &2, NativeValidError, VerifiedIptTerms>:
  match ok:
    case False{}:
      Fail{BadStatementFormat{}}
    case True{}:
      +fee_script_hex = NA.hex_of_bytes(fee_script, SNil{})
      verify_ipt_terms.aid(NA.asset_id_from_hex(asset_hex), trusted_issuers, issuer_id_sec, asset_hex, fee_dec, fee_script, fee_script_hex, valid_until, der_sig)

def verify_ipt_terms(+trusted_issuers: +List<+List<U32>>, +issuer_id_sec: +List<U32>, +asset_hex: String, +fee_dec: String, +fee_script: +List<U32>, +valid_until: String, +der_sig: +List<U32>) -> Result<&2, &2, NativeValidError, VerifiedIptTerms>:
  +ok = is_lower_hex_str_len(asset_hex, 40n) && is_nonempty_digits(fee_dec) && is_nonempty_digits(valid_until)
  verify_ipt_terms.shape(ok, trusted_issuers, issuer_id_sec, asset_hex, fee_dec, fee_script, valid_until, der_sig)

# BRC-253 §5: verify recipient linkage identityKey + linkage*G == holderKey
def verify_ipt_recipient_linkage.match(ok: Bool) -> Result<&2, &2, NativeValidError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{BadRecipientLinkage{}}

def verify_ipt_recipient_linkage.holder(rh: Result<&2, &2, Sec.SecError, Sec.SecPubKey>, +derived: +List<U32>) -> Result<&2, &2, NativeValidError, Unit>:
  match rh:
    case Fail{_}:
      Fail{BadRecipientLinkage{}}
    case Done{Sec.SecPubKey{hx, hy}}:
      verify_ipt_recipient_linkage.match(bytes_eq(derived, Sec.encode_sec_pubkey(hx, hy)))

def verify_ipt_recipient_linkage.der(rd: Result<&2, &2, KeyLink.KeyLinkError, +List<U32>>, +holder_sec: +List<U32>) -> Result<&2, &2, NativeValidError, Unit>:
  match rd:
    case Fail{_}:
      Fail{BadRecipientLinkage{}}
    case Done{+derived}:
      verify_ipt_recipient_linkage.holder(Sec.decode_sec_pubkey(holder_sec), derived)

def verify_ipt_recipient_linkage(+identity_sec: +List<U32>, +linkage_offset: +List<U32>, +holder_sec: +List<U32>) -> Result<&2, &2, NativeValidError, Unit>:
  verify_ipt_recipient_linkage.der(KeyLink.derive_child_public_from_offset(linkage_offset, identity_sec), holder_sec)

# ------------------------------------------------------------------------------
# Layer 2: Real Extended Format (BRC-30) Script Execution & Clause Inspection
# ------------------------------------------------------------------------------

def map_ef_inputs(inputs: +List<Ef.EfInputBytes>) -> +List<Sighash.Input>:
  match inputs:
    case Nil{}:
      Nil{}
    case Con{Ef.EfInputBytes{prevout, _, sequence, _, _}, rest}:
      match prevout:
        case Prevout.Outpoint{txid, vout}:
          Con{Sighash.Input{txid, vout, sequence}, map_ef_inputs(rest)}

def map_ef_outputs.add(+script_bytes: +List<U32>, amount: Result<&2, &2, TxVal.TxValueError, U64.U64>, acc: +List<Sighash.Output>) -> Result<&2, &2, NativeValidError, +List<Sighash.Output>>:
  match amount:
    case Fail{_}:
      Fail{BadFormat{NA.BadAmount{}}}
    case Done{v}:
      Done{Con{Sighash.Output{v, script_bytes}, acc}}

def map_ef_outputs(outputs: +List<TBytes.TxOutBytes>, so_far: Result<&2, &2, NativeValidError, +List<Sighash.Output>>) -> Result<&2, &2, NativeValidError, +List<Sighash.Output>>:
  match outputs:
    case Nil{}:
      match so_far:
        case Fail{e}:
          Fail{e}
        case Done{items}:
          Done{List.reverse(&2, Sighash.Output, items)}
    case Con{+out, rest}:
      match out:
        case TBytes.TxOutBytes{_, script_pk}:
          match so_far:
            case Fail{e}:
              Fail{e}
            case Done{items}:
              map_ef_outputs(rest, map_ef_outputs.add(script_pk, TxVal.sat_u64(out), items))

def ef_to_spend.finish(ro: Result<&2, &2, NativeValidError, +List<Sighash.Output>>, version: U32, locktime: U32, inputs: +List<Ef.EfInputBytes>) -> Result<&2, &2, NativeValidError, SpvPkg.SpendTransaction>:
  match ro:
    case Fail{e}:
      Fail{e}
    case Done{outs}:
      Done{SpvPkg.SpendTransaction{version, locktime, map_ef_inputs(inputs), outs}}

def ef_to_spend(ef: Ef.ExtendedTransactionBytes) -> Result<&2, &2, NativeValidError, SpvPkg.SpendTransaction>:
  match ef:
    case Ef.ExtendedTransactionBytes{version, inputs, outputs, locktime}:
      ef_to_spend.finish(map_ef_outputs(outputs, Done{Nil{}}), version, locktime, inputs)

def run_script_eval.res(r: Result<&2, &2, SpvPkg.PackageError, Unit>, +idx: U32) -> Result<&2, &2, NativeValidError, Unit>:
  match r:
    case Done{_}:
      Done{Unit{}}
    case Fail{_}:
      Fail{ScriptVerificationFailed{idx}}

def run_script_eval.parsed(ru: Result<&2, &2, ScriptBin.ScriptError, ScriptBin.Script>, rl: Result<&2, &2, ScriptBin.ScriptError, ScriptBin.Script>,
    +idx: U32, +policy: SpvPkg.PackagePolicy, +spend: SpvPkg.SpendTransaction, amount: U64.U64) -> Result<&2, &2, NativeValidError, Unit>:
  match ru:
    case Fail{_}:
      Fail{ScriptVerificationFailed{idx}}
    case Done{unlock}:
      match rl:
        case Fail{_}:
          Fail{ScriptVerificationFailed{idx}}
        case Done{lock}:
          run_script_eval.res(SpvPkg.script_eval(policy, unlock, lock, spend, idx, amount), idx)

def run_script_eval.amt(ma: Maybe<&1, U64.U64>, +unlock_bs: +List<U32>, +lock_bs: +List<U32>, +idx: U32, +policy: SpvPkg.PackagePolicy, +spend: SpvPkg.SpendTransaction) -> Result<&2, &2, NativeValidError, Unit>:
  match ma:
    case None{}:
      Fail{ScriptVerificationFailed{idx}}
    case Some{amt}:
      run_script_eval.parsed(ScriptBin.parse_script(unlock_bs), ScriptBin.parse_script(lock_bs), idx, policy, spend, amt)

def eval_ef_input(inp: Ef.EfInputBytes, +idx: U32, +policy: SpvPkg.PackagePolicy, +spend: SpvPkg.SpendTransaction) -> Result<&2, &2, NativeValidError, Unit>:
  match inp:
    case Ef.EfInputBytes{_, script_sig, _, prev_satoshis, prev_script_pubkey}:
      run_script_eval.amt(U64.from_le_bytes(prev_satoshis), script_sig, prev_script_pubkey, idx, policy, spend)

def p2pk_script(+pub33: +List<U32>) -> +List<U32>:
  List.append(&2, U32, Con{33, pub33}, [172])

def unlock_single_sig_sighash_41.parsed(rs: Result<&2, &2, ScriptBin.ScriptError, ScriptBin.Script>) -> Bool:
  match rs:
    case Done{ScriptBin.Script{Con{ScriptBin.Push{_, +data, _, _}, Nil{}}}}:
      Nat.is_le(8n, List.length(&2, U32, data)) && U32.is_eq(last_byte(data), 65)
    case _:
      False{}

def unlock_single_sig_sighash_41(+unlock_bs: +List<U32>) -> Bool:
  unlock_single_sig_sighash_41.parsed(ScriptBin.parse_script(unlock_bs))

def is_holder_ipt_sighash(+b: U32) -> Bool:
  U32.is_eq(b, 193) || U32.is_eq(b, 195)

def is_issuer_ipt_sighash(+b: U32) -> Bool:
  U32.is_eq(b, 65)

def classify_ipt_unlock.issuer_ok(ok: Bool) -> IptUnlockBranch:
  match ok:
    case True{}:
      IssuerBranch{}
    case False{}:
      MalformedBranch{}

def classify_ipt_unlock.three(+sig_a: +List<U32>, +flag: ScriptBin.Instruction, +sig_h: +List<U32>) -> IptUnlockBranch:
  match flag:
    case ScriptBin.SmallInt{81, _}:
      classify_ipt_unlock.issuer_ok(is_issuer_ipt_sighash(last_byte(sig_a)) && is_holder_ipt_sighash(last_byte(sig_h)))
    case ScriptBin.SmallInt{0, _}:
      ReleaseBranch{}
    case _:
      MalformedBranch{}

def classify_ipt_unlock.parsed(rs: Result<&2, &2, ScriptBin.ScriptError, ScriptBin.Script>) -> IptUnlockBranch:
  match rs:
    case Done{ScriptBin.Script{Con{ScriptBin.Push{_, sig_a, _, _}, Con{flag, Con{ScriptBin.Push{_, sig_h, _, _}, Nil{}}}}}}:
      classify_ipt_unlock.three(sig_a, flag, sig_h)
    case _:
      MalformedBranch{}

def classify_ipt_unlock(+unlock_bs: +List<U32>) -> IptUnlockBranch:
  classify_ipt_unlock.parsed(ScriptBin.parse_script(unlock_bs))

def bool_eq(a: Bool, b: Bool) -> Bool:
  match a b:
    case True{} True{}:
      True{}
    case False{} False{}:
      True{}
    case _ _:
      False{}

def inst_eq(a: ScriptBin.Instruction, b: ScriptBin.Instruction) -> Bool:
  match a b:
    case ScriptBin.SmallInt{oa, _} ScriptBin.SmallInt{ob, _}:
      U32.is_eq(oa, ob)
    case ScriptBin.ObjectCode{oa, _, _} ScriptBin.ObjectCode{ob, _, _}:
      U32.is_eq(oa, ob)
    case ScriptBin.Push{_, da, _, ma} ScriptBin.Push{_, db, _, mb}:
      bool_eq(ma, mb) && bytes_eq(da, db)
    case _ _:
      False{}

def inst_list_eq(a: +List<ScriptBin.Instruction>, b: +List<ScriptBin.Instruction>) -> Bool:
  match a b:
    case Nil{} Nil{}:
      True{}
    case Con{ha, ta} Con{hb, tb}:
      inst_eq(ha, hb) && inst_list_eq(ta, tb)
    case _ _:
      False{}

def extract_clause.walk(r: Result<&2, &2, NA.NativeAssetError, NA.WalkOut>) -> Result<&2, &2, NativeValidError, +List<ScriptBin.Instruction>>:
  match r:
    case Fail{e}:
      Fail{BadFormat{e}}
    case Done{NA.WalkOut{_, _, _, _, _, _, _, clause}}:
      Done{clause}

def extract_clause.len23(ok: Bool, i0: ScriptBin.Instruction, rest: +List<ScriptBin.Instruction>) -> Result<&2, &2, NativeValidError, +List<ScriptBin.Instruction>>:
  match ok:
    case True{}:
      extract_clause.walk(NA.walk_marked(i0, rest))
    case False{}:
      Fail{BadFormat{NA.BadMarker{}}}

def extract_clause.len(is3: Bool, i0: ScriptBin.Instruction, rest: +List<ScriptBin.Instruction>, +data: +List<U32>) -> Result<&2, &2, NativeValidError, +List<ScriptBin.Instruction>>:
  match is3:
    case True{}:
      extract_clause.walk(NA.walk_deploy(i0, rest))
    case False{}:
      extract_clause.len23(Nat.is_eq(NA.list_len(data, 0n), 23n), i0, rest)

def extract_clause.parsed(rs: Result<&2, &2, ScriptBin.ScriptError, ScriptBin.Script>) -> Result<&2, &2, NativeValidError, +List<ScriptBin.Instruction>>:
  match rs:
    case Fail{_}:
      Fail{BadFormat{NA.ScriptParseFailed{}}}
    case Done{ScriptBin.Script{Con{ScriptBin.Push{enc, +data, off, nm}, rest}}}:
      extract_clause.len(Nat.is_eq(NA.list_len(data, 0n), 3n), ScriptBin.Push{enc, data, off, nm}, rest, data)
    case Done{_}:
      Fail{BadFormat{NA.BadMarker{}}}

def extract_clause(+script_bs: +List<U32>) -> Result<&2, &2, NativeValidError, +List<ScriptBin.Instruction>>:
  extract_clause.parsed(ScriptBin.parse_script(script_bs))

def ipt_clause_tail_and_issuer.eq(eq: Bool, tail: +List<ScriptBin.Instruction>) -> Result<&2, &2, NativeValidError, +List<ScriptBin.Instruction>>:
  match eq:
    case True{}:
      Done{tail}
    case False{}:
      Fail{ClauseMismatch{}}

def ipt_clause_tail_and_issuer.holder(rh: Result<&2, &2, Sec.SecError, Sec.SecPubKey>, +tail: +List<ScriptBin.Instruction>, +expected_issuer_key: +List<U32>) -> Result<&2, &2, NativeValidError, +List<ScriptBin.Instruction>>:
  match rh:
    case Fail{_}:
      Fail{BadFormat{NA.BadHolderKey{}}}
    case Done{_}:
      match tail:
        case Con{i1, Con{i2, Con{ScriptBin.Push{enc, +iss_key, off, nm}, rest}}}:
          ipt_clause_tail_and_issuer.eq(bytes_eq(iss_key, expected_issuer_key), Con{i1, Con{i2, Con{ScriptBin.Push{enc, iss_key, off, nm}, rest}}})
        case _:
          Fail{ClauseMismatch{}}

def ipt_clause_tail_and_issuer(clause: +List<ScriptBin.Instruction>, +expected_issuer_key: +List<U32>) -> Result<&2, &2, NativeValidError, +List<ScriptBin.Instruction>>:
  match clause:
    case Con{ScriptBin.Push{_, holder_key, _, _}, +tail}:
      ipt_clause_tail_and_issuer.holder(Sec.decode_sec_pubkey(holder_key), tail, expected_issuer_key)
    case _:
      Fail{BadFormat{NA.BadCountersign{}}}

def ipt_clause_tail_only.holder(rh: Result<&2, &2, Sec.SecError, Sec.SecPubKey>, tail: +List<ScriptBin.Instruction>) -> Result<&2, &2, NativeValidError, +List<ScriptBin.Instruction>>:
  match rh:
    case Fail{_}:
      Fail{BadFormat{NA.BadHolderKey{}}}
    case Done{_}:
      Done{tail}

def ipt_clause_tail_only(clause: +List<ScriptBin.Instruction>) -> Result<&2, &2, NativeValidError, +List<ScriptBin.Instruction>>:
  match clause:
    case Con{ScriptBin.Push{_, holder_key, _, _}, +tail}:
      ipt_clause_tail_only.holder(Sec.decode_sec_pubkey(holder_key), tail)
    case _:
      Fail{BadFormat{NA.BadCountersign{}}}

def sec_decode_ok(r: Result<&2, &2, Sec.SecError, Sec.SecPubKey>) -> Bool:
  match r:
    case Done{_}:
      True{}
    case Fail{_}:
      False{}

def bnt_clause_point_ok(clause: +List<ScriptBin.Instruction>) -> Bool:
  match clause:
    case Con{ScriptBin.Push{_, holder_key, _, _}, Con{_, Nil{}}}:
      sec_decode_ok(Sec.decode_sec_pubkey(holder_key))
    case _:
      False{}

# ------------------------------------------------------------------------------
# Layer 3: Deploy Validation (BRC-255 §2/§3 & BRC-253 §3)
# ------------------------------------------------------------------------------

def txout_at(outs: +List<TBytes.TxOutBytes>, idx: Nat) -> Maybe<&2, TBytes.TxOutBytes>:
  match outs idx:
    case Nil{} _:
      None{}
    case Con{h, _} 0n:
      Some{h}
    case Con{_, t} 1n+p:
      txout_at(t, p)

def check_issuer_one.eval(r: Result<&2, &2, NativeValidError, Unit>) -> Bool:
  match r:
    case Done{_}:
      True{}
    case Fail{_}:
      False{}

def check_issuer_one.match(matches: Bool, inp: Ef.EfInputBytes, +idx: U32, +policy: SpvPkg.PackagePolicy, +spend: SpvPkg.SpendTransaction) -> Bool:
  match matches:
    case False{}:
      False{}
    case True{}:
      check_issuer_one.eval(eval_ef_input(inp, idx, policy, spend))

def check_issuer_one(inp: Ef.EfInputBytes, +idx: U32, +expected_lock: +List<U32>, +policy: SpvPkg.PackagePolicy, +spend: SpvPkg.SpendTransaction) -> Bool:
  match inp:
    case Ef.EfInputBytes{po, +script_sig, seq, psat, +prev_lock}:
      +ok = bytes_eq(prev_lock, expected_lock) && unlock_single_sig_sighash_41(script_sig)
      check_issuer_one.match(ok, Ef.EfInputBytes{po, script_sig, seq, psat, prev_lock}, idx, policy, spend)

def any_issuer_input_valid(inputs: +List<Ef.EfInputBytes>, +idx: U32, +expected_lock: +List<U32>, +policy: SpvPkg.PackagePolicy, +spend: SpvPkg.SpendTransaction) -> Bool:
  match inputs:
    case Nil{}:
      False{}
    case Con{inp, rest}:
      check_issuer_one(inp, idx, expected_lock, policy, spend) || any_issuer_input_valid(rest, U32.add(idx, 1), expected_lock, policy, spend)

def find_and_verify_issuer_input.res(ok: Bool) -> Result<&2, &2, NativeValidError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{DeployIssuerSigFailed{}}

def find_and_verify_issuer_input(inputs: +List<Ef.EfInputBytes>, +expected_lock: +List<U32>, +policy: SpvPkg.PackagePolicy, +spend: SpvPkg.SpendTransaction) -> Result<&2, &2, NativeValidError, Unit>:
  find_and_verify_issuer_input.res(any_issuer_input_valid(inputs, 0, expected_lock, policy, spend))

def deploy_rules_ok(dp: DeployPolicy, +supply: U64.U64) -> Bool:
  match dp:
    case DeployPolicy{_, _, _, is_item, has_auth, max_supply, max_members}:
      match is_item:
        case True{}:
          match max_supply max_members:
            case None{} None{}:
              u64_eq(supply, U64.U64{1, 0}) && Bool.not(has_auth)
            case _ _:
              False{}
        case False{}:
          match max_supply:
            case None{}:
              match max_members:
                case None{}:
                  True{}
                case Some{_}:
                  has_auth
            case Some{+mx}:
              has_auth && u64_le(supply, mx)

def validate_deploy.sig(rs: Result<&2, &2, NativeValidError, Unit>, +aid: NA.AssetId, +txid: +List<U32>, +vout: U32, +ef: Ef.ExtendedTransactionBytes, +supply: U64.U64, +dp: DeployPolicy, +iss_key: +List<U32>, +tail: Maybe<&2, +List<ScriptBin.Instruction>>) -> Result<&2, &2, NativeValidError, CheckedDeploy>:
  match rs:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      Done{CheckedDeploy{aid, txid, vout, ef, supply, dp, iss_key, tail}}

def validate_deploy.spend(rsp: Result<&2, &2, NativeValidError, SpvPkg.SpendTransaction>, +aid: NA.AssetId, +txid: +List<U32>, +vout: U32, +ef: Ef.ExtendedTransactionBytes, +supply: U64.U64, +dp: DeployPolicy, +iss_key: +List<U32>, +tail: Maybe<&2, +List<ScriptBin.Instruction>>, +spv_policy: SpvPkg.PackagePolicy) -> Result<&2, &2, NativeValidError, CheckedDeploy>:
  match rsp:
    case Fail{e}:
      Fail{e}
    case Done{spend}:
      match ef:
        case Ef.ExtendedTransactionBytes{v, inputs, outs, lt}:
          validate_deploy.sig(
            find_and_verify_issuer_input(inputs, p2pk_script(iss_key), spv_policy, spend),
            aid, txid, vout, Ef.ExtendedTransactionBytes{v, inputs, outs, lt}, supply, dp, iss_key, tail)

def validate_deploy.clause_ipt(rt: Result<&2, &2, NativeValidError, +List<ScriptBin.Instruction>>, +aid: NA.AssetId, +txid: +List<U32>, +vout: U32, +ef: Ef.ExtendedTransactionBytes, +supply: U64.U64, +dp: DeployPolicy, +iss_key: +List<U32>, +spv_policy: SpvPkg.PackagePolicy) -> Result<&2, &2, NativeValidError, CheckedDeploy>:
  match rt:
    case Fail{e}:
      Fail{e}
    case Done{tail}:
      validate_deploy.spend(ef_to_spend(ef), aid, txid, vout, ef, supply, dp, iss_key, Some{tail}, spv_policy)

def validate_deploy.clause_bnt(ok: Bool, +aid: NA.AssetId, +txid: +List<U32>, +vout: U32, +ef: Ef.ExtendedTransactionBytes, +supply: U64.U64, +dp: DeployPolicy, +iss_key: +List<U32>, +spv_policy: SpvPkg.PackagePolicy) -> Result<&2, &2, NativeValidError, CheckedDeploy>:
  match ok:
    case False{}:
      Fail{BadFormat{NA.BadHolderKey{}}}
    case True{}:
      validate_deploy.spend(ef_to_spend(ef), aid, txid, vout, ef, supply, dp, iss_key, None{}, spv_policy)

def validate_deploy.clause(rc: Result<&2, &2, NativeValidError, +List<ScriptBin.Instruction>>, cls: NA.Class, +aid: NA.AssetId, +txid: +List<U32>, +vout: U32, +ef: Ef.ExtendedTransactionBytes, +supply: U64.U64, +dp: DeployPolicy, +iss_key: +List<U32>, +spv_policy: SpvPkg.PackagePolicy) -> Result<&2, &2, NativeValidError, CheckedDeploy>:
  match rc:
    case Fail{e}:
      Fail{e}
    case Done{clause}:
      match cls:
        case NA.Bnt{}:
          validate_deploy.clause_bnt(bnt_clause_point_ok(clause), aid, txid, vout, ef, supply, dp, iss_key, spv_policy)
        case NA.Ipt{}:
          validate_deploy.clause_ipt(ipt_clause_tail_and_issuer(clause, iss_key), aid, txid, vout, ef, supply, dp, iss_key, spv_policy)

def validate_deploy.rules(ok: Bool, cls: NA.Class, +script_pk: +List<U32>, +aid: NA.AssetId, +txid: +List<U32>, +vout: U32, +ef: Ef.ExtendedTransactionBytes, +supply: U64.U64, +dp: DeployPolicy, +iss_key: +List<U32>, +spv_policy: SpvPkg.PackagePolicy) -> Result<&2, &2, NativeValidError, CheckedDeploy>:
  match ok:
    case False{}:
      Fail{DeployPolicyInvalid{}}
    case True{}:
      validate_deploy.clause(extract_clause(script_pk), cls, aid, txid, vout, ef, supply, dp, iss_key, spv_policy)

def validate_deploy.cls_match(ok: Bool, expected_cls: NA.Class, +script_pk: +List<U32>, +aid: NA.AssetId, +txid: +List<U32>, +vout: U32, +ef: Ef.ExtendedTransactionBytes, +supply: U64.U64, +dp: DeployPolicy, +iss_key: +List<U32>, +spv_policy: SpvPkg.PackagePolicy) -> Result<&2, &2, NativeValidError, CheckedDeploy>:
  match ok:
    case False{}:
      Fail{ClassMismatch{}}
    case True{}:
      validate_deploy.rules(deploy_rules_ok(dp, supply), expected_cls, script_pk, aid, txid, vout, ef, supply, dp, iss_key, spv_policy)

def validate_deploy.out_parsed(ro: Result<&2, &2, NA.NativeAssetError, NA.AssetOutput>, +script_pk: +List<U32>, +aid: NA.AssetId, +txid: +List<U32>, +vout: U32, +ef: Ef.ExtendedTransactionBytes, +dp: DeployPolicy, +iss_key: +List<U32>, +spv_policy: SpvPkg.PackagePolicy) -> Result<&2, &2, NativeValidError, CheckedDeploy>:
  match ro:
    case Fail{e}:
      Fail{BadFormat{e}}
    case Done{NA.Deploy{out_cls, supply_amt, _}}:
      match dp:
        case DeployPolicy{ver, +expected_cls, iss_id, is_it, has_au, mx_s, mx_m}:
          +supply = token_amount_u64(supply_amt)
          validate_deploy.cls_match(class_eq(out_cls, expected_cls), expected_cls, script_pk, aid, txid, vout, ef, supply, DeployPolicy{ver, expected_cls, iss_id, is_it, has_au, mx_s, mx_m}, iss_key, spv_policy)
    case Done{_}:
      Fail{DeployNotFound{}}

def validate_deploy.out(mo: Maybe<&2, TBytes.TxOutBytes>, +aid: NA.AssetId, +txid: +List<U32>, +vout: U32, +ef: Ef.ExtendedTransactionBytes, +dp: DeployPolicy, +iss_key: +List<U32>, +spv_policy: SpvPkg.PackagePolicy) -> Result<&2, &2, NativeValidError, CheckedDeploy>:
  match mo:
    case None{}:
      Fail{DeployOutputOutOfRange{}}
    case Some{TBytes.TxOutBytes{_, +script_pk}}:
      validate_deploy.out_parsed(NA.asset_output_check(script_pk), script_pk, aid, txid, vout, ef, dp, iss_key, spv_policy)

def validate_deploy.aid(ra: Result<&2, &2, NA.NativeAssetError, NA.AssetId>, +txid: +List<U32>, +vout: U32, +ef: Ef.ExtendedTransactionBytes, +dp: DeployPolicy, +iss_key: +List<U32>, +spv_policy: SpvPkg.PackagePolicy) -> Result<&2, &2, NativeValidError, CheckedDeploy>:
  match ra:
    case Fail{e}:
      Fail{BadFormat{e}}
    case Done{+aid}:
      match ef:
        case Ef.ExtendedTransactionBytes{v, ins, outs, lt}:
          validate_deploy.out(txout_at(outs, U32.to_nat(vout)), aid, txid, vout, Ef.ExtendedTransactionBytes{v, ins, outs, lt}, dp, iss_key, spv_policy)

def validate_deploy.ef(re: Result<&2, &2, Ef.EfWireError, Ef.ExtendedTransactionBytes>, +vout: U32, +dp: DeployPolicy, +iss_key: +List<U32>, +spv_policy: SpvPkg.PackagePolicy) -> Result<&2, &2, NativeValidError, CheckedDeploy>:
  match re:
    case Fail{e}:
      Fail{BadExtendedTx{e}}
    case Done{+ef}:
      +txid = Ef.txid(ef)
      validate_deploy.aid(NA.asset_id_derive(txid, vout), txid, vout, ef, dp, iss_key, spv_policy)

def validate_deploy.iss_key(rk: Result<&2, &2, NativeValidError, +List<U32>>, +deploy_ef_bytes: +List<U32>, +vout: U32, +dp: DeployPolicy, +spv_policy: SpvPkg.PackagePolicy) -> Result<&2, &2, NativeValidError, CheckedDeploy>:
  match rk:
    case Fail{e}:
      Fail{e}
    case Done{+iss_key}:
      validate_deploy.ef(Ef.deserialize_transaction(deploy_ef_bytes), vout, dp, iss_key, spv_policy)

def validate_deploy.ver(ok: Bool, +deploy_ef_bytes: +List<U32>, +vout: U32, +dp: DeployPolicy, +spv_policy: SpvPkg.PackagePolicy) -> Result<&2, &2, NativeValidError, CheckedDeploy>:
  match ok:
    case False{}:
      match dp:
        case DeployPolicy{ver, _, _, _, _, _, _}:
          Fail{UnsupportedAssetVersion{ver}}
    case True{}:
      match dp:
        case DeployPolicy{ver, cls, +iss_id, is_it, has_au, mx_s, mx_m}:
          validate_deploy.iss_key(derive_issuer_key_for_class(cls, iss_id), deploy_ef_bytes, vout, DeployPolicy{ver, cls, iss_id, is_it, has_au, mx_s, mx_m}, spv_policy)

def validate_deploy(+deploy_ef_bytes: +List<U32>, +deploy_vout: U32, +dp: DeployPolicy, +spv_policy: SpvPkg.PackagePolicy) -> Result<&2, &2, NativeValidError, CheckedDeploy>:
  match dp:
    case DeployPolicy{ver, cls, iss_id, is_it, has_au, mx_s, mx_m}:
      validate_deploy.ver(U32.is_eq(ver, 1), deploy_ef_bytes, deploy_vout, DeployPolicy{ver, cls, iss_id, is_it, has_au, mx_s, mx_m}, spv_policy)

# ------------------------------------------------------------------------------
# Layer 4: Per-Transaction Asset Conservation, Closure, Script & Parent Binding
# ------------------------------------------------------------------------------

def outpoint_eq(a: Prevout.Outpoint, b: Prevout.Outpoint) -> Bool:
  match a b:
    case Prevout.Outpoint{ta, va} Prevout.Outpoint{tb, vb}:
      bytes_eq(ta, tb) && U32.is_eq(va, vb)

def outpoint_in(+op: Prevout.Outpoint, xs: +List<Prevout.Outpoint>) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case Con{h, t}:
      outpoint_eq(op, h) || outpoint_in(op, t)

def check_no_dup_inputs(inputs: +List<Ef.EfInputBytes>, +seen: +List<Prevout.Outpoint>) -> Bool:
  match inputs:
    case Nil{}:
      True{}
    case Con{Ef.EfInputBytes{+op, _, _, _, _}, rest}:
      Bool.not(outpoint_in(op, seen)) && check_no_dup_inputs(rest, Con{op, seen})

def tx_mentions_asset_prefix.marked(rm: Result<&2, &2, NA.NativeAssetError, NA.Marked>, +target_id: +List<U32>) -> Bool:
  match rm:
    case Done{NA.Marked{_, NA.AssetId{id_bs}}}:
      bytes_eq(id_bs, target_id)
    case Fail{_}:
      False{}

def tx_mentions_asset_prefix.parsed(rs: Result<&2, &2, ScriptBin.ScriptError, ScriptBin.Script>, +target_id: +List<U32>) -> Bool:
  match rs:
    case Done{ScriptBin.Script{Con{ScriptBin.Push{_, data, _, _}, _}}}:
      tx_mentions_asset_prefix.marked(NA.marked_check(data), target_id)
    case _:
      False{}

def tx_mentions_asset_prefix(+script_pk: +List<U32>, +target_id: +List<U32>) -> Bool:
  tx_mentions_asset_prefix.parsed(ScriptBin.parse_script(script_pk), target_id)

def check_output_clause.ipt_eq(eq: Bool) -> Result<&2, &2, NativeValidError, Unit>:
  match eq:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{ClauseMismatch{}}

def check_output_clause.ipt_tail(rt: Result<&2, &2, NativeValidError, +List<ScriptBin.Instruction>>, expected_tail: +List<ScriptBin.Instruction>) -> Result<&2, &2, NativeValidError, Unit>:
  match rt:
    case Fail{e}:
      Fail{e}
    case Done{actual_tail}:
      check_output_clause.ipt_eq(inst_list_eq(actual_tail, expected_tail))

def check_output_clause.bnt(ok: Bool) -> Result<&2, &2, NativeValidError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{BadFormat{NA.BadHolderKey{}}}

def check_output_clause.got(rc: Result<&2, &2, NativeValidError, +List<ScriptBin.Instruction>>, cls: NA.Class, +ipt_tail: Maybe<&2, +List<ScriptBin.Instruction>>) -> Result<&2, &2, NativeValidError, Unit>:
  match rc:
    case Fail{e}:
      Fail{e}
    case Done{clause}:
      match cls:
        case NA.Bnt{}:
          check_output_clause.bnt(bnt_clause_point_ok(clause))
        case NA.Ipt{}:
          match ipt_tail:
            case None{}:
              Fail{ClauseMismatch{}}
            case Some{expected_tail}:
              check_output_clause.ipt_tail(ipt_clause_tail_only(clause), expected_tail)

def check_output_clause(cls: NA.Class, +script_pk: +List<U32>, +ipt_tail: Maybe<&2, +List<ScriptBin.Instruction>>) -> Result<&2, &2, NativeValidError, Unit>:
  check_output_clause.got(extract_clause(script_pk), cls, ipt_tail)

# Single-output step function (non-recursive -> enables clean self-recursive scan_outputs)
def step_output.fail_mentions(mentions: Bool, e: NA.NativeAssetError, acc: OutScanAcc) -> Result<&2, &2, NativeValidError, OutScanAcc>:
  match mentions:
    case True{}:
      Fail{BadFormat{e}}
    case False{}:
      Done{acc}

def step_output.clause_done(rc: Result<&2, &2, NativeValidError, Unit>, next_acc: OutScanAcc) -> Result<&2, &2, NativeValidError, OutScanAcc>:
  match rc:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      Done{next_acc}

def step_output.cls_ok(cls_ok: Bool, expected_cls: NA.Class, +script_pk: +List<U32>, +ipt_tail: Maybe<&2, +List<ScriptBin.Instruction>>, next_acc: OutScanAcc) -> Result<&2, &2, NativeValidError, OutScanAcc>:
  match cls_ok:
    case False{}:
      Fail{ClassMismatch{}}
    case True{}:
      step_output.clause_done(check_output_clause(expected_cls, script_pk, ipt_tail), next_acc)

def step_output.id_match(matches: Bool, cls: NA.Class, +expected_cls: NA.Class, +script_pk: +List<U32>, +ipt_tail: Maybe<&2, +List<ScriptBin.Instruction>>, old_acc: OutScanAcc, next_acc: OutScanAcc) -> Result<&2, &2, NativeValidError, OutScanAcc>:
  match matches:
    case False{}:
      Done{old_acc}
    case True{}:
      step_output.cls_ok(class_eq(cls, expected_cls), expected_cls, script_pk, ipt_tail, next_acc)

def step_output.auth_uncapped(matches: Bool, cls: NA.Class, +expected_cls: NA.Class, dmx: Maybe<&2, U64.U64>, +script_pk: +List<U32>, +ipt_tail: Maybe<&2, +List<ScriptBin.Instruction>>, old_acc: OutScanAcc, next_acc: OutScanAcc) -> Result<&2, &2, NativeValidError, OutScanAcc>:
  match matches:
    case False{}:
      Done{old_acc}
    case True{}:
      match dmx:
        case Some{_}:
          Fail{AuthorityViolation{}}
        case None{}:
          step_output.cls_ok(class_eq(cls, expected_cls), expected_cls, script_pk, ipt_tail, next_acc)

def step_output.auth_capped(matches: Bool, cls: NA.Class, +expected_cls: NA.Class, dmx: Maybe<&2, U64.U64>, +script_pk: +List<U32>, +ipt_tail: Maybe<&2, +List<ScriptBin.Instruction>>, old_acc: OutScanAcc, next_acc: OutScanAcc) -> Result<&2, &2, NativeValidError, OutScanAcc>:
  match matches:
    case False{}:
      Done{old_acc}
    case True{}:
      match dmx:
        case None{}:
          Fail{AuthorityViolation{}}
        case Some{_}:
          step_output.cls_ok(class_eq(cls, expected_cls), expected_cls, script_pk, ipt_tail, next_acc)

def step_output.dispatch(ro: Result<&2, &2, NA.NativeAssetError, NA.AssetOutput>, +script_pk: +List<U32>, +aid: NA.AssetId, expected_cls: NA.Class, +dmx: Maybe<&2, U64.U64>, +ipt_tail: Maybe<&2, +List<ScriptBin.Instruction>>, +sum_out: NA.Sum128, +auth_out: Nat, +out_units: Maybe<&2, U64.U64>) -> Result<&2, &2, NativeValidError, OutScanAcc>:
  match ro:
    case Fail{e}:
      step_output.fail_mentions(tx_mentions_asset_prefix(script_pk, asset_id_bytes(aid)), e, OutScanAcc{sum_out, auth_out, out_units})
    case Done{NA.Held{cls, out_id, amt}}:
      step_output.id_match(bytes_eq(asset_id_bytes(out_id), asset_id_bytes(aid)), cls, expected_cls, script_pk, ipt_tail, OutScanAcc{sum_out, auth_out, out_units}, OutScanAcc{sum128_add(sum_out, token_amount_u64(amt)), auth_out, out_units})
    case Done{NA.Authority{cls, out_id}}:
      step_output.auth_uncapped(bytes_eq(asset_id_bytes(out_id), asset_id_bytes(aid)), cls, expected_cls, dmx, script_pk, ipt_tail, OutScanAcc{sum_out, auth_out, out_units}, OutScanAcc{sum_out, Nat.add(auth_out, 1n), out_units})
    case Done{NA.CappedAuthority{cls, out_id, units_amt, _}}:
      step_output.auth_capped(bytes_eq(asset_id_bytes(out_id), asset_id_bytes(aid)), cls, expected_cls, dmx, script_pk, ipt_tail, OutScanAcc{sum_out, auth_out, out_units}, OutScanAcc{sum_out, Nat.add(auth_out, 1n), Some{token_amount_u64(units_amt)}})
    case Done{NA.Deploy{_, _, _}}:
      Done{OutScanAcc{sum_out, auth_out, out_units}}

def step_output.parsed(ro: Result<&2, &2, NA.NativeAssetError, NA.AssetOutput>, +script_pk: +List<U32>, +cd: CheckedDeploy, acc: OutScanAcc) -> Result<&2, &2, NativeValidError, OutScanAcc>:
  match cd acc:
    case CheckedDeploy{aid, _, _, _, _, DeployPolicy{_, expected_cls, _, _, _, dmx, _}, _, ipt_tail} OutScanAcc{sum_out, auth_out, out_units}:
      step_output.dispatch(ro, script_pk, aid, expected_cls, dmx, ipt_tail, sum_out, auth_out, out_units)

def step_output(out: TBytes.TxOutBytes, +cd: CheckedDeploy, acc: OutScanAcc) -> Result<&2, &2, NativeValidError, OutScanAcc>:
  match out:
    case TBytes.TxOutBytes{_, +script_pk}:
      step_output.parsed(NA.asset_output_check(script_pk), script_pk, cd, acc)

def scan_outputs(outs: +List<TBytes.TxOutBytes>, +cd: CheckedDeploy, so_far: Result<&2, &2, NativeValidError, OutScanAcc>) -> Result<&2, &2, NativeValidError, OutScanAcc>:
  match outs:
    case Nil{}:
      so_far
    case Con{out, rest}:
      match so_far:
        case Fail{e}:
          Fail{e}
        case Done{acc}:
          scan_outputs(rest, cd, step_output(out, cd, acc))

# Find parent tx by txid in supplied EF pool
def maybe_ef_or(m: Maybe<&2, Ef.ExtendedTransactionBytes>, fallback: Maybe<&2, Ef.ExtendedTransactionBytes>) -> Maybe<&2, Ef.ExtendedTransactionBytes>:
  match m:
    case Some{found}:
      Some{found}
    case None{}:
      fallback

def find_ef_by_txid.pick(eq: Bool, tx: Ef.ExtendedTransactionBytes) -> Maybe<&2, Ef.ExtendedTransactionBytes>:
  match eq:
    case True{}:
      Some{tx}
    case False{}:
      None{}

def find_ef_by_txid(+target_txid: +List<U32>, pool: +List<Ef.ExtendedTransactionBytes>) -> Maybe<&2, Ef.ExtendedTransactionBytes>:
  match pool:
    case Nil{}:
      None{}
    case Con{+tx, rest}:
      maybe_ef_or(find_ef_by_txid.pick(bytes_eq(Ef.txid(tx), target_txid), tx), find_ef_by_txid(target_txid, rest))

def verify_parent_claim.out(mo: Maybe<&2, TBytes.TxOutBytes>, +prev_sats: +List<U32>, +prev_pk: +List<U32>) -> Bool:
  match mo:
    case None{}:
      False{}
    case Some{TBytes.TxOutBytes{actual_sats, actual_pk}}:
      bytes_eq(prev_sats, actual_sats) && bytes_eq(prev_pk, actual_pk)

def verify_parent_claim.txid(eq: Bool, pouts: +List<TBytes.TxOutBytes>, pvout: U32, +prev_sats: +List<U32>, +prev_pk: +List<U32>) -> Bool:
  match eq:
    case False{}:
      False{}
    case True{}:
      verify_parent_claim.out(txout_at(pouts, U32.to_nat(pvout)), prev_sats, prev_pk)

def verify_parent_claim(inp: Ef.EfInputBytes, parent_tx: Ef.ExtendedTransactionBytes) -> Bool:
  match inp parent_tx:
    case Ef.EfInputBytes{Prevout.Outpoint{ptxid, pvout}, _, _, prev_sats, prev_pk} Ef.ExtendedTransactionBytes{v, ins, +pouts, lt}:
      verify_parent_claim.txid(bytes_eq(ptxid, Ef.txid(Ef.ExtendedTransactionBytes{v, ins, pouts, lt})), pouts, pvout, prev_sats, prev_pk)

def verify_asset_input.ipt_branch(br: IptUnlockBranch, inp: Ef.EfInputBytes, +idx: U32, +spv_policy: SpvPkg.PackagePolicy, +spend: SpvPkg.SpendTransaction) -> Result<&2, &2, NativeValidError, Unit>:
  match br:
    case IssuerBranch{}:
      eval_ef_input(inp, idx, spv_policy, spend)
    case ReleaseBranch{}:
      Fail{ReleaseBranchRequiresWalk{idx}}
    case MalformedBranch{}:
      Fail{BadUnlockBranch{idx}}

def verify_asset_input.clause(rc: Result<&2, &2, NativeValidError, Unit>, inp: Ef.EfInputBytes, +ssig: +List<U32>, +idx: U32, cls: NA.Class, +spv_policy: SpvPkg.PackagePolicy, +spend: SpvPkg.SpendTransaction) -> Result<&2, &2, NativeValidError, Unit>:
  match rc:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      match cls:
        case NA.Bnt{}:
          eval_ef_input(inp, idx, spv_policy, spend)
        case NA.Ipt{}:
          verify_asset_input.ipt_branch(classify_ipt_unlock(ssig), inp, idx, spv_policy, spend)

def verify_asset_input(inp: Ef.EfInputBytes, +idx: U32, +cls: NA.Class, +ipt_tail: Maybe<&2, +List<ScriptBin.Instruction>>, +spv_policy: SpvPkg.PackagePolicy, +spend: SpvPkg.SpendTransaction) -> Result<&2, &2, NativeValidError, Unit>:
  match inp:
    case Ef.EfInputBytes{po, +ssig, seq, +psat, +ppk}:
      verify_asset_input.clause(check_output_clause(cls, ppk, ipt_tail), Ef.EfInputBytes{po, ssig, seq, psat, ppk}, ssig, idx, cls, spv_policy, spend)

def add_parent_if_new.gate(present: Bool, +ptxid: +List<U32>, parents: +List<+List<U32>>) -> +List<+List<U32>>:
  match present:
    case True{}:
      parents
    case False{}:
      Con{ptxid, parents}

def add_parent_if_new(+ptxid: +List<U32>, +parents: +List<+List<U32>>) -> +List<+List<U32>>:
  add_parent_if_new.gate(bytes_in_list(ptxid, parents), ptxid, parents)

# Single-input step function (non-recursive -> enables clean self-recursive scan_inputs)
def step_input.finish(rv: Result<&2, &2, NativeValidError, Unit>, next_acc: InScanAcc) -> Result<&2, &2, NativeValidError, InScanAcc>:
  match rv:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      Done{next_acc}

def step_input.check_parent_ok(ok: Bool, inp: Ef.EfInputBytes, +idx: U32, cls: NA.Class, +ipt_tail: Maybe<&2, +List<ScriptBin.Instruction>>, +spv_policy: SpvPkg.PackagePolicy, +spend: SpvPkg.SpendTransaction, next_acc: InScanAcc) -> Result<&2, &2, NativeValidError, InScanAcc>:
  match ok:
    case False{}:
      Fail{ClaimedPrevoutMismatch{}}
    case True{}:
      step_input.finish(verify_asset_input(inp, idx, cls, ipt_tail, spv_policy, spend), next_acc)

def step_input.check_parent_found(mp: Maybe<&2, Ef.ExtendedTransactionBytes>, +inp: Ef.EfInputBytes, +idx: U32, cls: NA.Class, +ipt_tail: Maybe<&2, +List<ScriptBin.Instruction>>, +spv_policy: SpvPkg.PackagePolicy, +spend: SpvPkg.SpendTransaction, next_acc: InScanAcc) -> Result<&2, &2, NativeValidError, InScanAcc>:
  match mp:
    case None{}:
      Fail{MissingDependencyTx{}}
    case Some{parent_tx}:
      step_input.check_parent_ok(verify_parent_claim(inp, parent_tx), inp, idx, cls, ipt_tail, spv_policy, spend, next_acc)

def step_input.verify_with_parent(require_parent: Bool, +ptxid: +List<U32>, +pool: +List<Ef.ExtendedTransactionBytes>, inp: Ef.EfInputBytes, +idx: U32, cls: NA.Class, +ipt_tail: Maybe<&2, +List<ScriptBin.Instruction>>, +spv_policy: SpvPkg.PackagePolicy, +spend: SpvPkg.SpendTransaction, next_acc: InScanAcc) -> Result<&2, &2, NativeValidError, InScanAcc>:
  match require_parent:
    case True{}:
      step_input.check_parent_found(find_ef_by_txid(ptxid, pool), inp, idx, cls, ipt_tail, spv_policy, spend, next_acc)
    case False{}:
      step_input.finish(verify_asset_input(inp, idx, cls, ipt_tail, spv_policy, spend), next_acc)

def step_input.deploy_auth(dhau: Bool, auth_in: Nat) -> Nat:
  match dhau:
    case True{}: Nat.add(auth_in, 1n)
    case False{}: auth_in

def step_input.deploy_units(dmx: Maybe<&2, U64.U64>, +dsup: U64.U64, in_units: Maybe<&2, U64.U64>) -> Maybe<&2, U64.U64>:
  match dmx:
    case Some{_}: Some{dsup}
    case None{}: in_units

def step_input.deploy_acc(dhau: Bool, dmx: Maybe<&2, U64.U64>, +dsup: U64.U64, acc: InScanAcc) -> InScanAcc:
  match acc:
    case InScanAcc{sum_in, auth_in, in_units, parents}:
      InScanAcc{sum128_add(sum_in, dsup), step_input.deploy_auth(dhau, auth_in), step_input.deploy_units(dmx, dsup, in_units), parents}

def step_input.non_asset(mentions: Bool, old_acc: InScanAcc) -> Result<&2, &2, NativeValidError, InScanAcc>:
  match mentions:
    case True{}:
      Fail{BadFormat{NA.BadMarker{}}}
    case False{}:
      Done{old_acc}

def step_input.cls_gate(cls_ok: Bool, require_parent: Bool, +ptxid: +List<U32>, +pool: +List<Ef.ExtendedTransactionBytes>, inp: Ef.EfInputBytes, +idx: U32, expected_cls: NA.Class, +ipt_tail: Maybe<&2, +List<ScriptBin.Instruction>>, +spv_policy: SpvPkg.PackagePolicy, +spend: SpvPkg.SpendTransaction, next_acc: InScanAcc) -> Result<&2, &2, NativeValidError, InScanAcc>:
  match cls_ok:
    case False{}:
      Fail{ClassMismatch{}}
    case True{}:
      step_input.verify_with_parent(require_parent, ptxid, pool, inp, idx, expected_cls, ipt_tail, spv_policy, spend, next_acc)

def step_input.held(matches: Bool, cls: NA.Class, +expected_cls: NA.Class, require_parent: Bool, +ptxid: +List<U32>, +pool: +List<Ef.ExtendedTransactionBytes>, inp: Ef.EfInputBytes, +idx: U32, +ipt_tail: Maybe<&2, +List<ScriptBin.Instruction>>, +spv_policy: SpvPkg.PackagePolicy, +spend: SpvPkg.SpendTransaction, old_acc: InScanAcc, next_acc: InScanAcc) -> Result<&2, &2, NativeValidError, InScanAcc>:
  match matches:
    case False{}:
      Done{old_acc}
    case True{}:
      step_input.cls_gate(class_eq(cls, expected_cls), require_parent, ptxid, pool, inp, idx, expected_cls, ipt_tail, spv_policy, spend, next_acc)

def step_input.auth_in(matches: Bool, dhau: Bool, cls: NA.Class, +expected_cls: NA.Class, require_parent: Bool, +ptxid: +List<U32>, +pool: +List<Ef.ExtendedTransactionBytes>, inp: Ef.EfInputBytes, +idx: U32, +ipt_tail: Maybe<&2, +List<ScriptBin.Instruction>>, +spv_policy: SpvPkg.PackagePolicy, +spend: SpvPkg.SpendTransaction, old_acc: InScanAcc, next_acc: InScanAcc) -> Result<&2, &2, NativeValidError, InScanAcc>:
  match matches:
    case False{}:
      Done{old_acc}
    case True{}:
      match dhau:
        case False{}:
          Fail{AuthorityViolation{}}
        case True{}:
          step_input.cls_gate(class_eq(cls, expected_cls), require_parent, ptxid, pool, inp, idx, expected_cls, ipt_tail, spv_policy, spend, next_acc)

def step_input.capped_in(matches: Bool, dmx: Maybe<&2, U64.U64>, cls: NA.Class, +expected_cls: NA.Class, require_parent: Bool, +ptxid: +List<U32>, +pool: +List<Ef.ExtendedTransactionBytes>, inp: Ef.EfInputBytes, +idx: U32, +ipt_tail: Maybe<&2, +List<ScriptBin.Instruction>>, +spv_policy: SpvPkg.PackagePolicy, +spend: SpvPkg.SpendTransaction, old_acc: InScanAcc, next_acc: InScanAcc) -> Result<&2, &2, NativeValidError, InScanAcc>:
  match matches:
    case False{}:
      Done{old_acc}
    case True{}:
      match dmx:
        case None{}:
          Fail{AuthorityViolation{}}
        case Some{_}:
          step_input.cls_gate(class_eq(cls, expected_cls), require_parent, ptxid, pool, inp, idx, expected_cls, ipt_tail, spv_policy, spend, next_acc)

def step_input.p_next(require_parent: Bool, +ptxid: +List<U32>, parents: +List<+List<U32>>) -> +List<+List<U32>>:
  match require_parent:
    case True{}: add_parent_if_new(ptxid, parents)
    case False{}: parents

def step_input.dispatch(ro: Result<&2, &2, NA.NativeAssetError, NA.AssetOutput>, inp: Ef.EfInputBytes, +ptxid: +List<U32>, +ppk: +List<U32>, +idx: U32,
    +aid: NA.AssetId, expected_cls: NA.Class, dhau: Bool, +dmx: Maybe<&2, U64.U64>, +ipt_tail: Maybe<&2, +List<ScriptBin.Instruction>>,
    +pool: +List<Ef.ExtendedTransactionBytes>, +require_parent: Bool, +spv_policy: SpvPkg.PackagePolicy, +spend: SpvPkg.SpendTransaction,
    +sum_in: NA.Sum128, +auth_in: Nat, +in_units: Maybe<&2, U64.U64>, +parents: +List<+List<U32>>) -> Result<&2, &2, NativeValidError, InScanAcc>:
  match ro:
    case Done{NA.Held{cls, in_id, amt}}:
      step_input.held(bytes_eq(asset_id_bytes(in_id), asset_id_bytes(aid)), cls, expected_cls, require_parent, ptxid, pool, inp, idx, ipt_tail, spv_policy, spend, InScanAcc{sum_in, auth_in, in_units, parents}, InScanAcc{sum128_add(sum_in, token_amount_u64(amt)), auth_in, in_units, step_input.p_next(require_parent, ptxid, parents)})
    case Done{NA.Authority{cls, in_id}}:
      step_input.auth_in(bytes_eq(asset_id_bytes(in_id), asset_id_bytes(aid)), dhau, cls, expected_cls, require_parent, ptxid, pool, inp, idx, ipt_tail, spv_policy, spend, InScanAcc{sum_in, auth_in, in_units, parents}, InScanAcc{sum_in, Nat.add(auth_in, 1n), in_units, step_input.p_next(require_parent, ptxid, parents)})
    case Done{NA.CappedAuthority{cls, in_id, units_amt, _}}:
      step_input.capped_in(bytes_eq(asset_id_bytes(in_id), asset_id_bytes(aid)), dmx, cls, expected_cls, require_parent, ptxid, pool, inp, idx, ipt_tail, spv_policy, spend, InScanAcc{sum_in, auth_in, in_units, parents}, InScanAcc{sum_in, Nat.add(auth_in, 1n), Some{token_amount_u64(units_amt)}, step_input.p_next(require_parent, ptxid, parents)})
    case _:
      step_input.non_asset(tx_mentions_asset_prefix(ppk, asset_id_bytes(aid)), InScanAcc{sum_in, auth_in, in_units, parents})

def step_input.parsed(ro: Result<&2, &2, NA.NativeAssetError, NA.AssetOutput>, inp: Ef.EfInputBytes, +ptxid: +List<U32>, +ppk: +List<U32>, +idx: U32, +cd: CheckedDeploy, +pool: +List<Ef.ExtendedTransactionBytes>, require_parent: Bool, +spv_policy: SpvPkg.PackagePolicy, +spend: SpvPkg.SpendTransaction, acc: InScanAcc) -> Result<&2, &2, NativeValidError, InScanAcc>:
  match cd acc:
    case CheckedDeploy{aid, _, _, _, _, DeployPolicy{_, expected_cls, _, _, dhau, dmx, _}, _, ipt_tail} InScanAcc{sum_in, auth_in, in_units, parents}:
      step_input.dispatch(ro, inp, ptxid, ppk, idx, aid, expected_cls, dhau, dmx, ipt_tail, pool, require_parent, spv_policy, spend, sum_in, auth_in, in_units, parents)

def step_input.is_deploy(is_dep: Bool, +inp: Ef.EfInputBytes, +ptxid: +List<U32>, +ppk: +List<U32>, +idx: U32, +cd: CheckedDeploy, +pool: +List<Ef.ExtendedTransactionBytes>, require_parent: Bool, +spv_policy: SpvPkg.PackagePolicy, +spend: SpvPkg.SpendTransaction, acc: InScanAcc) -> Result<&2, &2, NativeValidError, InScanAcc>:
  match is_dep:
    case True{}:
      match cd:
        case CheckedDeploy{_, _, _, def_tx, dsup, DeployPolicy{_, expected_cls, _, _, dhau, dmx, _}, _, ipt_tail}:
          +next_acc = step_input.deploy_acc(dhau, dmx, dsup, acc)
          +ok_claim = Bool.not(require_parent) || verify_parent_claim(inp, def_tx)
          step_input.check_parent_ok(ok_claim, inp, idx, expected_cls, ipt_tail, spv_policy, spend, next_acc)
    case False{}:
      step_input.parsed(NA.asset_output_check(ppk), inp, ptxid, ppk, idx, cd, pool, require_parent, spv_policy, spend, acc)

def step_input(inp: Ef.EfInputBytes, +idx: U32, +cd: CheckedDeploy, +pool: +List<Ef.ExtendedTransactionBytes>, require_parent: Bool, +spv_policy: SpvPkg.PackagePolicy, +spend: SpvPkg.SpendTransaction, acc: InScanAcc) -> Result<&2, &2, NativeValidError, InScanAcc>:
  match inp cd:
    case Ef.EfInputBytes{Prevout.Outpoint{+ptxid, +pvout}, ssig, seq, psat, +ppk} CheckedDeploy{aid, +dtxid, +dvout, def_tx, dsup, dp, dik, ipt_tail}:
      step_input.is_deploy(bytes_eq(ptxid, dtxid) && U32.is_eq(pvout, dvout), Ef.EfInputBytes{Prevout.Outpoint{ptxid, pvout}, ssig, seq, psat, ppk}, ptxid, ppk, idx, CheckedDeploy{aid, dtxid, dvout, def_tx, dsup, dp, dik, ipt_tail}, pool, require_parent, spv_policy, spend, acc)

def scan_inputs(inputs: +List<Ef.EfInputBytes>, +idx: U32, +cd: CheckedDeploy, +pool: +List<Ef.ExtendedTransactionBytes>,
    +require_parent: Bool, +spv_policy: SpvPkg.PackagePolicy, +spend: SpvPkg.SpendTransaction, so_far: Result<&2, &2, NativeValidError, InScanAcc>) -> Result<&2, &2, NativeValidError, InScanAcc>:
  match inputs:
    case Nil{}:
      so_far
    case Con{inp, rest}:
      match so_far:
        case Fail{e}:
          Fail{e}
        case Done{acc}:
          scan_inputs(rest, U32.add(idx, 1), cd, pool, require_parent, spv_policy, spend, step_input(inp, idx, cd, pool, require_parent, spv_policy, spend, acc))

# Conservation, authority, cap, and item checks
def check_tx_rules.stated_eq(ok: Bool) -> Result<&2, &2, NativeValidError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{CapExceeded{}}

def check_tx_rules.cap_le(ok: Bool, +after: U64.U64, out_u: Maybe<&2, U64.U64>) -> Result<&2, &2, NativeValidError, Unit>:
  match ok:
    case False{}:
      Fail{CapExceeded{}}
    case True{}:
      match out_u:
        case None{}:
          Done{Unit{}}
        case Some{+stated}:
          check_tx_rules.stated_eq(u64_eq(stated, after))

def check_tx_rules.cap_add(ra: Result<&2, &2, U64.AmountError, U64.U64>, +dp_max: U64.U64, out_u: Maybe<&2, U64.U64>) -> Result<&2, &2, NativeValidError, Unit>:
  match ra:
    case Fail{_}:
      Fail{CapExceeded{}}
    case Done{+after}:
      check_tx_rules.cap_le(u64_le(after, dp_max), after, out_u)

def check_tx_rules.cap_diff(md: Maybe<&2, U64.U64>, +before: U64.U64, +dp_max: U64.U64, out_u: Maybe<&2, U64.U64>) -> Result<&2, &2, NativeValidError, Unit>:
  match md:
    case None{}:
      Fail{CapExceeded{}}
    case Some{+minted}:
      check_tx_rules.cap_add(U64.add(before, minted), dp_max, out_u)

def check_tx_rules.capped(+dp_max: U64.U64, +sum_in: NA.Sum128, +sum_out: NA.Sum128, in_u: Maybe<&2, U64.U64>, out_u: Maybe<&2, U64.U64>) -> Result<&2, &2, NativeValidError, Unit>:
  match in_u:
    case None{}:
      Fail{AuthorityViolation{}}
    case Some{+before}:
      check_tx_rules.cap_diff(sum128_diff_u64(sum_out, sum_in), before, dp_max, out_u)

def check_tx_rules.item_gate(ok: Bool) -> Result<&2, &2, NativeValidError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{ItemAmountViolation{}}

def check_tx_rules.no_auth(auth_out_zero: Bool, cons_ok: Bool) -> Result<&2, &2, NativeValidError, Unit>:
  match auth_out_zero:
    case False{}:
      Fail{AuthorityViolation{}}
    case True{}:
      match cons_ok:
        case True{}:
          Done{Unit{}}
        case False{}:
          Fail{ConservationViolation{}}

def check_tx_rules.with_auth(ge_ok: Bool, +sum_in: NA.Sum128, +sum_out: NA.Sum128, in_u: Maybe<&2, U64.U64>, out_u: Maybe<&2, U64.U64>, max_supply: Maybe<&2, U64.U64>) -> Result<&2, &2, NativeValidError, Unit>:
  match ge_ok:
    case False{}:
      Fail{ConservationViolation{}}
    case True{}:
      match max_supply:
        case None{}:
          Done{Unit{}}
        case Some{+dp_max}:
          check_tx_rules.capped(dp_max, sum_in, sum_out, in_u, out_u)

def check_tx_rules.auth_zero(is_zero: Bool, +sum_in: NA.Sum128, +sum_out: NA.Sum128, auth_out: Nat, in_u: Maybe<&2, U64.U64>, out_u: Maybe<&2, U64.U64>, max_supply: Maybe<&2, U64.U64>) -> Result<&2, &2, NativeValidError, Unit>:
  match is_zero:
    case True{}:
      check_tx_rules.no_auth(Nat.is_eq(auth_out, 0n), Bool.not(sum128_is_zero(sum_in)) && sum128_eq(sum_out, sum_in))
    case False{}:
      check_tx_rules.with_auth(sum128_ge(sum_out, sum_in), sum_in, sum_out, in_u, out_u, max_supply)

def check_tx_rules.auth_bounds(ok: Bool, +sum_in: NA.Sum128, +sum_out: NA.Sum128, auth_in: Nat, auth_out: Nat, in_u: Maybe<&2, U64.U64>, out_u: Maybe<&2, U64.U64>, max_supply: Maybe<&2, U64.U64>) -> Result<&2, &2, NativeValidError, Unit>:
  match ok:
    case False{}:
      Fail{AuthorityViolation{}}
    case True{}:
      check_tx_rules.auth_zero(Nat.is_eq(auth_in, 0n), sum_in, sum_out, auth_out, in_u, out_u, max_supply)

def sum128_one() -> NA.Sum128:
  NA.Sum128{U64.U64{1, 0}, U64.U64{0, 0}, False{}}

def check_tx_rules.by_item(is_item: Bool, +sum_in: NA.Sum128, +sum_out: NA.Sum128, +auth_in: Nat, +auth_out: Nat,
    in_u: Maybe<&2, U64.U64>, out_u: Maybe<&2, U64.U64>, max_supply: Maybe<&2, U64.U64>) -> Result<&2, &2, NativeValidError, Unit>:
  match is_item:
    case True{}:
      +one = sum128_one()
      check_tx_rules.item_gate(Nat.is_eq(auth_in, 0n) && Nat.is_eq(auth_out, 0n) && sum128_eq(sum_in, one) && sum128_eq(sum_out, one))
    case False{}:
      check_tx_rules.auth_bounds(Nat.is_le(auth_in, 1n) && Nat.is_le(auth_out, 1n), sum_in, sum_out, auth_in, auth_out, in_u, out_u, max_supply)

def check_tx_rules.no_ovf(+sum_in: NA.Sum128, +sum_out: NA.Sum128, +auth_in: Nat, +auth_out: Nat,
    in_u: Maybe<&2, U64.U64>, out_u: Maybe<&2, U64.U64>, is_item: Bool, max_supply: Maybe<&2, U64.U64>) -> Result<&2, &2, NativeValidError, Unit>:
  match sum_in sum_out:
    case NA.Sum128{_, _, True{}} _:
      Fail{AmountOverflow{}}
    case _ NA.Sum128{_, _, True{}}:
      Fail{AmountOverflow{}}
    case _ _:
      check_tx_rules.by_item(is_item, sum_in, sum_out, auth_in, auth_out, in_u, out_u, max_supply)

def check_tx_rules.conservation(+sum_in: NA.Sum128, +sum_out: NA.Sum128, +auth_in: Nat, +auth_out: Nat,
    in_u: Maybe<&2, U64.U64>, out_u: Maybe<&2, U64.U64>, dp: DeployPolicy) -> Result<&2, &2, NativeValidError, Unit>:
  match dp:
    case DeployPolicy{_, _, _, is_item, _, max_supply, _}:
      check_tx_rules.no_ovf(sum_in, sum_out, auth_in, auth_out, in_u, out_u, is_item, max_supply)

def extract_u64_sum.gate(ok: Bool, lo: U64.U64) -> Result<&2, &2, NativeValidError, U64.U64>:
  match ok:
    case True{}:
      Done{lo}
    case False{}:
      Fail{AmountOverflow{}}

def extract_u64_sum(s: NA.Sum128) -> Result<&2, &2, NativeValidError, U64.U64>:
  match s:
    case NA.Sum128{lo, hi, over}:
      extract_u64_sum.gate(Bool.not(over) && U64.is_zero(hi), lo)

def check_single_tx.sum(ru: Result<&2, &2, NativeValidError, U64.U64>, parents: +List<+List<U32>>) -> Result<&2, &2, NativeValidError, TxCheckOut>:
  match ru:
    case Fail{e}:
      Fail{e}
    case Done{total}:
      Done{TxCheckOut{total, parents}}

def check_single_tx.cons(rc: Result<&2, &2, NativeValidError, Unit>, +sum_out: NA.Sum128, parents: +List<+List<U32>>) -> Result<&2, &2, NativeValidError, TxCheckOut>:
  match rc:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      check_single_tx.sum(extract_u64_sum(sum_out), parents)

def check_single_tx.outs(ro: Result<&2, &2, NativeValidError, OutScanAcc>, in_acc: InScanAcc, dp: DeployPolicy) -> Result<&2, &2, NativeValidError, TxCheckOut>:
  match ro in_acc:
    case Fail{e} _:
      Fail{e}
    case Done{OutScanAcc{+sum_out, auth_out, out_u}} InScanAcc{sum_in, auth_in, in_u, parents}:
      check_single_tx.cons(check_tx_rules.conservation(sum_in, sum_out, auth_in, auth_out, in_u, out_u, dp), sum_out, parents)

def check_single_tx.ins(ri: Result<&2, &2, NativeValidError, InScanAcc>, outs: +List<TBytes.TxOutBytes>, +cd: CheckedDeploy) -> Result<&2, &2, NativeValidError, TxCheckOut>:
  match ri:
    case Fail{e}:
      Fail{e}
    case Done{in_acc}:
      match cd:
        case CheckedDeploy{aid, dtxid, dvout, def_tx, dsup, +dp, dik, ipt_tail}:
          check_single_tx.outs(scan_outputs(outs, CheckedDeploy{aid, dtxid, dvout, def_tx, dsup, dp, dik, ipt_tail}, Done{OutScanAcc{sum128_zero(), 0n, None{}}}), in_acc, dp)

def check_single_tx.spend(rs: Result<&2, &2, NativeValidError, SpvPkg.SpendTransaction>, ins: +List<Ef.EfInputBytes>, outs: +List<TBytes.TxOutBytes>, +cd: CheckedDeploy, +pool: +List<Ef.ExtendedTransactionBytes>, require_parent: Bool, +spv_policy: SpvPkg.PackagePolicy) -> Result<&2, &2, NativeValidError, TxCheckOut>:
  match rs:
    case Fail{e}:
      Fail{e}
    case Done{spend}:
      check_single_tx.ins(scan_inputs(ins, 0, cd, pool, require_parent, spv_policy, spend, Done{InScanAcc{sum128_zero(), 0n, None{}, Nil{}}}), outs, cd)

def check_single_tx.dup(ok: Bool, tx: Ef.ExtendedTransactionBytes, +cd: CheckedDeploy, +pool: +List<Ef.ExtendedTransactionBytes>, require_parent: Bool, +spv_policy: SpvPkg.PackagePolicy) -> Result<&2, &2, NativeValidError, TxCheckOut>:
  match ok:
    case False{}:
      Fail{DuplicateInput{}}
    case True{}:
      match tx:
        case Ef.ExtendedTransactionBytes{v, +ins, +outs, lt}:
          check_single_tx.spend(ef_to_spend(Ef.ExtendedTransactionBytes{v, ins, outs, lt}), ins, outs, cd, pool, require_parent, spv_policy)

def check_single_tx(+tx: Ef.ExtendedTransactionBytes, +cd: CheckedDeploy, +pool: +List<Ef.ExtendedTransactionBytes>,
    require_parent: Bool, +spv_policy: SpvPkg.PackagePolicy) -> Result<&2, &2, NativeValidError, TxCheckOut>:
  match tx:
    case Ef.ExtendedTransactionBytes{v, +ins, outs, lt}:
      check_single_tx.dup(check_no_dup_inputs(ins, Nil{}), Ef.ExtendedTransactionBytes{v, ins, outs, lt}, cd, pool, require_parent, spv_policy)

# ------------------------------------------------------------------------------
# Layer 5: BNT Full Lineage Walk (BRC-255 §6/§7) & IPT Live Validation (BRC-253 §11)
# ------------------------------------------------------------------------------

def parse_ef_list.one(r: Result<&2, &2, Ef.EfWireError, Ef.ExtendedTransactionBytes>, acc: +List<Ef.ExtendedTransactionBytes>) -> Result<&2, &2, NativeValidError, +List<Ef.ExtendedTransactionBytes>>:
  match r:
    case Fail{e}:
      Fail{BadExtendedTx{e}}
    case Done{ef}:
      Done{Con{ef, acc}}

def parse_ef_list(xs: +List<+List<U32>>, so_far: Result<&2, &2, NativeValidError, +List<Ef.ExtendedTransactionBytes>>) -> Result<&2, &2, NativeValidError, +List<Ef.ExtendedTransactionBytes>>:
  match xs:
    case Nil{}:
      match so_far:
        case Fail{e}:
          Fail{e}
        case Done{acc}:
          Done{List.reverse(&2, Ef.ExtendedTransactionBytes, acc)}
    case Con{bs, rest}:
      match so_far:
        case Fail{e}:
          Fail{e}
        case Done{acc}:
          parse_ef_list(rest, parse_ef_list.one(Ef.deserialize_transaction(bs), acc))

type WalkStep is Data:
  WalkDone{hops: Nat}
  WalkNext{queue: +List<+List<U32>>, visited: +List<+List<U32>>, hops: Nat}

def walk_one.cycle(is_cyc: Bool, +txid: +List<U32>, parents: +List<+List<U32>>, rest_q: +List<+List<U32>>, visited: +List<+List<U32>>, hops: Nat) -> Result<&2, &2, NativeValidError, WalkStep>:
  match is_cyc:
    case True{}:
      Fail{CycleDetected{}}
    case False{}:
      Done{WalkNext{List.append(&2, +List<U32>, parents, rest_q), Con{txid, visited}, Nat.add(hops, 1n)}}

def walk_one.checked(rc: Result<&2, &2, NativeValidError, TxCheckOut>, +txid: +List<U32>, rest_q: +List<+List<U32>>, visited: +List<+List<U32>>, hops: Nat) -> Result<&2, &2, NativeValidError, WalkStep>:
  match rc:
    case Fail{e}:
      Fail{e}
    case Done{TxCheckOut{_, +parents}}:
      walk_one.cycle(bytes_in_list(txid, parents), txid, parents, rest_q, visited, hops)

def walk_one.found(mt: Maybe<&2, Ef.ExtendedTransactionBytes>, +txid: +List<U32>, rest_q: +List<+List<U32>>, visited: +List<+List<U32>>, hops: Nat, +cd: CheckedDeploy, +pool: +List<Ef.ExtendedTransactionBytes>, +spv_policy: SpvPkg.PackagePolicy) -> Result<&2, &2, NativeValidError, WalkStep>:
  match mt:
    case None{}:
      Fail{MissingDependencyTx{}}
    case Some{+tx}:
      walk_one.checked(check_single_tx(tx, cd, pool, True{}, spv_policy), txid, rest_q, visited, hops)

def walk_one.seen(is_seen: Bool, +txid: +List<U32>, rest_q: +List<+List<U32>>, visited: +List<+List<U32>>, hops: Nat, +cd: CheckedDeploy, +pool: +List<Ef.ExtendedTransactionBytes>, +spv_policy: SpvPkg.PackagePolicy) -> Result<&2, &2, NativeValidError, WalkStep>:
  match is_seen:
    case True{}:
      Done{WalkNext{rest_q, visited, hops}}
    case False{}:
      walk_one.found(find_ef_by_txid(txid, pool), txid, rest_q, visited, hops, cd, pool, spv_policy)

def walk_one(queue: +List<+List<U32>>, +visited: +List<+List<U32>>, hops: Nat, +cd: CheckedDeploy, +pool: +List<Ef.ExtendedTransactionBytes>, +spv_policy: SpvPkg.PackagePolicy) -> Result<&2, &2, NativeValidError, WalkStep>:
  match queue:
    case Nil{}:
      Done{WalkDone{hops}}
    case Con{+txid, rest_q}:
      walk_one.seen(bytes_in_list(txid, visited), txid, rest_q, visited, hops, cd, pool, spv_policy)

def walk_loop.zero(q: +List<+List<U32>>, hops: Nat) -> Result<&2, &2, NativeValidError, Nat>:
  match q:
    case Nil{}:
      Done{hops}
    case _:
      Fail{WalkLimitExceeded{}}

def walk_loop(fuel: Nat, st: Result<&2, &2, NativeValidError, WalkStep>, +cd: CheckedDeploy, +pool: +List<Ef.ExtendedTransactionBytes>, +spv_policy: SpvPkg.PackagePolicy) -> Result<&2, &2, NativeValidError, Nat>:
  match fuel st:
    case _ Fail{e}:
      Fail{e}
    case _ Done{WalkDone{hops}}:
      Done{hops}
    case 0n Done{WalkNext{q, _, hops}}:
      walk_loop.zero(q, hops)
    case 1n+rem Done{WalkNext{q, vis, hops}}:
      walk_loop(rem, walk_one(q, vis, hops, cd, pool, spv_policy), cd, pool, spv_policy)

def validate_bnt_proof_package.finish(rw: Result<&2, &2, NativeValidError, Nat>, aid: NA.AssetId, +sub_txid: +List<U32>, sub_total: U64.U64) -> Result<&2, &2, NativeValidError, ValidatedNativeTransfer>:
  match rw:
    case Fail{e}:
      Fail{e}
    case Done{hops}:
      Done{ValidatedNativeTransfer{aid, NA.Bnt{}, sub_txid, hops, sub_total, "bnt-walk-v1"}}

def validate_bnt_proof_package.sub_cyc(is_cyc: Bool, rem: Nat, aid: NA.AssetId, +sub_txid: +List<U32>, sub_total: U64.U64, parents: +List<+List<U32>>, +cd: CheckedDeploy, +pool: +List<Ef.ExtendedTransactionBytes>, +spv_policy: SpvPkg.PackagePolicy) -> Result<&2, &2, NativeValidError, ValidatedNativeTransfer>:
  match is_cyc:
    case True{}:
      Fail{CycleDetected{}}
    case False{}:
      validate_bnt_proof_package.finish(walk_loop(rem, Done{WalkNext{parents, [sub_txid], 1n}}, cd, pool, spv_policy), aid, sub_txid, sub_total)

def validate_bnt_proof_package.sub_chk(rc: Result<&2, &2, NativeValidError, TxCheckOut>, rem: Nat, aid: NA.AssetId, +sub_txid: +List<U32>, +cd: CheckedDeploy, +pool: +List<Ef.ExtendedTransactionBytes>, +spv_policy: SpvPkg.PackagePolicy) -> Result<&2, &2, NativeValidError, ValidatedNativeTransfer>:
  match rc:
    case Fail{e}:
      Fail{e}
    case Done{TxCheckOut{sub_total, +parents}}:
      validate_bnt_proof_package.sub_cyc(bytes_in_list(sub_txid, parents), rem, aid, sub_txid, sub_total, parents, cd, pool, spv_policy)

def validate_bnt_proof_package.not_dep(is_dep: Bool, subject_tx: Ef.ExtendedTransactionBytes, +sub_txid: +List<U32>, aid: NA.AssetId, +cd: CheckedDeploy, +pool: +List<Ef.ExtendedTransactionBytes>, +spv_policy: SpvPkg.PackagePolicy, max_hops: Nat) -> Result<&2, &2, NativeValidError, ValidatedNativeTransfer>:
  match is_dep:
    case True{}:
      Fail{DeployNotTransfer{}}
    case False{}:
      match max_hops:
        case 0n:
          Fail{WalkLimitExceeded{}}
        case 1n+rem:
          validate_bnt_proof_package.sub_chk(check_single_tx(subject_tx, cd, pool, True{}, spv_policy), rem, aid, sub_txid, cd, pool, spv_policy)

def validate_bnt_proof_package.run(pool: +List<Ef.ExtendedTransactionBytes>, cd: CheckedDeploy, +spv_policy: SpvPkg.PackagePolicy, max_hops: Nat) -> Result<&2, &2, NativeValidError, ValidatedNativeTransfer>:
  match pool:
    case Nil{}:
      Fail{MissingDependencyTx{}}
    case Con{+subject_tx, rest}:
      match cd:
        case CheckedDeploy{+aid, +dtxid, dvout, def_tx, dsup, dp, dik, ipt_tail}:
          +sub_txid = Ef.txid(subject_tx)
          validate_bnt_proof_package.not_dep(bytes_eq(sub_txid, dtxid), subject_tx, sub_txid, aid, CheckedDeploy{aid, dtxid, dvout, def_tx, dsup, dp, dik, ipt_tail}, Con{subject_tx, rest}, spv_policy, max_hops)

def validate_bnt_proof_package.pool(rp: Result<&2, &2, NativeValidError, +List<Ef.ExtendedTransactionBytes>>, cd: CheckedDeploy, +spv_policy: SpvPkg.PackagePolicy, max_hops: Nat) -> Result<&2, &2, NativeValidError, ValidatedNativeTransfer>:
  match rp:
    case Fail{e}:
      Fail{e}
    case Done{pool}:
      validate_bnt_proof_package.run(pool, cd, spv_policy, max_hops)

def validate_bnt_proof_package.dep(rd: Result<&2, &2, NativeValidError, CheckedDeploy>, +package_txs_ef: +List<+List<U32>>, +spv_policy: SpvPkg.PackagePolicy, max_hops: Nat) -> Result<&2, &2, NativeValidError, ValidatedNativeTransfer>:
  match rd:
    case Fail{e}:
      Fail{e}
    case Done{cd}:
      validate_bnt_proof_package.pool(parse_ef_list(package_txs_ef, Done{Nil{}}), cd, spv_policy, max_hops)

def validate_bnt_proof_package(+deploy_ef_bytes: +List<U32>, +deploy_vout: U32, +dp: DeployPolicy,
    +package_txs_ef: +List<+List<U32>>, +spv_policy: SpvPkg.PackagePolicy, max_hops: Nat) -> Result<&2, &2, NativeValidError, ValidatedNativeTransfer>:
  match dp:
    case DeployPolicy{ver, NA.Bnt{}, iss, is_it, has_au, mx_s, mx_m}:
      validate_bnt_proof_package.dep(validate_deploy(deploy_ef_bytes, deploy_vout, DeployPolicy{ver, NA.Bnt{}, iss, is_it, has_au, mx_s, mx_m}, spv_policy), package_txs_ef, spv_policy, max_hops)
    case DeployPolicy{_, NA.Ipt{}, _, _, _, _, _}:
      Fail{ClassMismatch{}}

# Live IPT offline single-transaction validation (BRC-253 §11)
def validate_ipt_transfer.chk(rc: Result<&2, &2, NativeValidError, TxCheckOut>, aid: NA.AssetId, +sub_txid: +List<U32>) -> Result<&2, &2, NativeValidError, ValidatedNativeTransfer>:
  match rc:
    case Fail{e}:
      Fail{e}
    case Done{TxCheckOut{sub_total, _}}:
      Done{ValidatedNativeTransfer{aid, NA.Ipt{}, sub_txid, 1n, sub_total, "ipt-accepted-v1"}}

def validate_ipt_transfer.not_dep(is_dep: Bool, tx: Ef.ExtendedTransactionBytes, +sub_txid: +List<U32>, aid: NA.AssetId, +cd: CheckedDeploy, +spv_policy: SpvPkg.PackagePolicy) -> Result<&2, &2, NativeValidError, ValidatedNativeTransfer>:
  match is_dep:
    case True{}:
      Fail{DeployNotTransfer{}}
    case False{}:
      validate_ipt_transfer.chk(check_single_tx(tx, cd, Nil{}, False{}, spv_policy), aid, sub_txid)

def validate_ipt_transfer.tx(re: Result<&2, &2, Ef.EfWireError, Ef.ExtendedTransactionBytes>, cd: CheckedDeploy, +spv_policy: SpvPkg.PackagePolicy) -> Result<&2, &2, NativeValidError, ValidatedNativeTransfer>:
  match re:
    case Fail{e}:
      Fail{BadExtendedTx{e}}
    case Done{+tx}:
      match cd:
        case CheckedDeploy{+aid, +dtxid, dvout, def_tx, dsup, dp, dik, ipt_tail}:
          +sub_txid = Ef.txid(tx)
          validate_ipt_transfer.not_dep(bytes_eq(sub_txid, dtxid), tx, sub_txid, aid, CheckedDeploy{aid, dtxid, dvout, def_tx, dsup, dp, dik, ipt_tail}, spv_policy)

def validate_ipt_transfer.dep(rd: Result<&2, &2, NativeValidError, CheckedDeploy>, +transfer_ef_bytes: +List<U32>, +spv_policy: SpvPkg.PackagePolicy) -> Result<&2, &2, NativeValidError, ValidatedNativeTransfer>:
  match rd:
    case Fail{e}:
      Fail{e}
    case Done{cd}:
      validate_ipt_transfer.tx(Ef.deserialize_transaction(transfer_ef_bytes), cd, spv_policy)

def validate_ipt_transfer(+deploy_ef_bytes: +List<U32>, +deploy_vout: U32, +dp: DeployPolicy,
    +transfer_ef_bytes: +List<U32>, +spv_policy: SpvPkg.PackagePolicy) -> Result<&2, &2, NativeValidError, ValidatedNativeTransfer>:
  match dp:
    case DeployPolicy{ver, NA.Ipt{}, iss, is_it, has_au, mx_s, mx_m}:
      validate_ipt_transfer.dep(validate_deploy(deploy_ef_bytes, deploy_vout, DeployPolicy{ver, NA.Ipt{}, iss, is_it, has_au, mx_s, mx_m}, spv_policy), transfer_ef_bytes, spv_policy)
    case DeployPolicy{_, NA.Bnt{}, _, _, _, _, _}:
      Fail{ClassMismatch{}}

# ------------------------------------------------------------------------------
# Layer 6: BRC-252 §4 Short-Proof Commitment Boundary
# ------------------------------------------------------------------------------

def maybe_claim_or(m: Maybe<&2, NA.ClaimAsset>, fallback: Maybe<&2, NA.ClaimAsset>) -> Maybe<&2, NA.ClaimAsset>:
  match m:
    case Some{found}:
      Some{found}
    case None{}:
      fallback

def find_claim_asset.pick(eq: Bool, item: NA.ClaimAsset) -> Maybe<&2, NA.ClaimAsset>:
  match eq:
    case True{}:
      Some{item}
    case False{}:
      None{}

def find_claim_asset(+target_id: +List<U32>, assets: +List<NA.ClaimAsset>) -> Maybe<&2, NA.ClaimAsset>:
  match assets:
    case Nil{}:
      None{}
    case Con{NA.ClaimAsset{NA.AssetId{+id_bs}, fl, it, au, mx, sz}, rest}:
      maybe_claim_or(find_claim_asset.pick(bytes_eq(id_bs, target_id), NA.ClaimAsset{NA.AssetId{id_bs}, fl, it, au, mx, sz}), find_claim_asset(target_id, rest))

def verify_step_proof_commitment.asset(ma: Maybe<&2, NA.ClaimAsset>, +proof_type: String, +vk_digest: +List<U32>, +claim_txid: +List<U32>, proof_len: Nat) -> Result<&2, &2, NativeValidError, VerifiedStepCommitment>:
  match ma:
    case None{}:
      Fail{StepAssetMissing{}}
    case Some{matched}:
      Done{VerifiedStepCommitment{proof_type, vk_digest, claim_txid, matched, proof_len, False{}}}

def verify_step_proof_commitment.txid(eq: Bool, +proof_type: String, +vk_digest: +List<U32>, +claim_txid: +List<U32>, assets: +List<NA.ClaimAsset>, +expected_asset_id: +List<U32>, proof_len: Nat) -> Result<&2, &2, NativeValidError, VerifiedStepCommitment>:
  match eq:
    case False{}:
      Fail{StepTxidMismatch{}}
    case True{}:
      verify_step_proof_commitment.asset(find_claim_asset(expected_asset_id, assets), proof_type, vk_digest, claim_txid, proof_len)

def verify_step_proof_commitment.claim(rc: Result<&2, &2, NA.NativeAssetError, NA.StepClaim>,
    +proof_type: String, +vk_digest: +List<U32>, +expected_txid: +List<U32>, +expected_asset_id: +List<U32>, proof_len: Nat) -> Result<&2, &2, NativeValidError, VerifiedStepCommitment>:
  match rc:
    case Fail{e}:
      Fail{BadFormat{e}}
    case Done{NA.StepClaim{+claim_txid, assets}}:
      verify_step_proof_commitment.txid(bytes_eq(claim_txid, expected_txid), proof_type, vk_digest, claim_txid, assets, expected_asset_id, proof_len)

def verify_step_proof_commitment.pv(ok_vk: Bool, +proof_type: String, +vk_digest: +List<U32>, +claim_bytes: +List<U32>,
    +expected_txid: +List<U32>, +expected_asset_id: +List<U32>, proof_len: Nat) -> Result<&2, &2, NativeValidError, VerifiedStepCommitment>:
  match ok_vk:
    case False{}:
      Fail{StepVkDigestMismatch{}}
    case True{}:
      verify_step_proof_commitment.claim(NA.step_claim_check(claim_bytes), proof_type, vk_digest, expected_txid, expected_asset_id, proof_len)

def verify_step_proof_commitment.pv_len(ok_len: Bool, +pv: +List<U32>, +proof_type: String, +pinned_vk_digest: +List<U32>, +expected_txid: +List<U32>, +expected_asset_id: +List<U32>, proof_len: Nat) -> Result<&2, &2, NativeValidError, VerifiedStepCommitment>:
  match ok_len:
    case False{}:
      Fail{StepVkDigestMismatch{}}
    case True{}:
      +pv_vk = take_n(32n, pv)
      +claim_bs = drop_n(32n, pv)
      verify_step_proof_commitment.pv(bytes_eq(pv_vk, pinned_vk_digest), proof_type, pv_vk, claim_bs, expected_txid, expected_asset_id, proof_len)

def verify_step_proof_commitment.env(re: Result<&2, &2, NA.NativeAssetError, NA.StepProof>,
    +proof_type: String, +pinned_vk_digest: +List<U32>, +expected_txid: +List<U32>, +expected_asset_id: +List<U32>) -> Result<&2, &2, NativeValidError, VerifiedStepCommitment>:
  match re:
    case Fail{e}:
      Fail{BadFormat{e}}
    case Done{NA.StepProof{+pv, +proof_bs}}:
      verify_step_proof_commitment.pv_len(Nat.is_le(32n, List.length(&2, U32, pv)), pv, proof_type, pinned_vk_digest, expected_txid, expected_asset_id, List.length(&2, U32, proof_bs))

def verify_step_proof_commitment.vk(vk_ok: Bool, +proof_type: String, +envelope_bytes: +List<U32>,
    +pinned_vk_digest: +List<U32>, +expected_txid: +List<U32>, +expected_asset_id: +List<U32>) -> Result<&2, &2, NativeValidError, VerifiedStepCommitment>:
  match vk_ok:
    case False{}:
      Fail{MissingVerifyingKey{}}
    case True{}:
      verify_step_proof_commitment.env(NA.step_envelope_check(envelope_bytes), proof_type, pinned_vk_digest, expected_txid, expected_asset_id)

def verify_step_proof_commitment.type(is_step1: Bool, +proof_type: String, +envelope_bytes: +List<U32>,
    +pinned_vk_digest: +List<U32>, +expected_txid: +List<U32>, +expected_asset_id: +List<U32>) -> Result<&2, &2, NativeValidError, VerifiedStepCommitment>:
  match is_step1:
    case False{}:
      Fail{UnsupportedProofType{proof_type}}
    case True{}:
      +vk_ok = exact_len(32n, pinned_vk_digest) && Validated.bytes_ok(pinned_vk_digest) && Bool.not(all_zero_bytes(pinned_vk_digest))
      verify_step_proof_commitment.vk(vk_ok, proof_type, envelope_bytes, pinned_vk_digest, expected_txid, expected_asset_id)

def verify_step_proof_commitment(+proof_type: String, +envelope_bytes: +List<U32>,
    +pinned_vk_digest: +List<U32>, +expected_txid: +List<U32>, +expected_asset_id: +List<U32>) -> Result<&2, &2, NativeValidError, VerifiedStepCommitment>:
  verify_step_proof_commitment.type(String.eq(proof_type, "bnt-step-1"), proof_type, envelope_bytes, pinned_vk_digest, expected_txid, expected_asset_id)

def request_step_proof_walk_skip.res(r: Result<&2, &2, NativeValidError, VerifiedStepCommitment>) -> Result<&2, &2, NativeValidError, Unit>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      Fail{StepProofVerifierUnavailable{}}

def request_step_proof_walk_skip(+proof_type: String, +envelope_bytes: +List<U32>,
    +pinned_vk_digest: +List<U32>, +expected_txid: +List<U32>, +expected_asset_id: +List<U32>) -> Result<&2, &2, NativeValidError, Unit>:
  request_step_proof_walk_skip.res(verify_step_proof_commitment(proof_type, envelope_bytes, pinned_vk_digest, expected_txid, expected_asset_id))

# ------------------------------------------------------------------------------
# Error String Helper (for conformance drivers and diagnostics)
# ------------------------------------------------------------------------------

def error_str(e: NativeValidError) -> String:
  match e:
    case UnsupportedAssetVersion{_}: "UnsupportedAssetVersion"
    case UnsupportedProofType{_}: "UnsupportedProofType"
    case StepProofVerifierUnavailable{}: "StepProofVerifierUnavailable"
    case MissingVerifyingKey{}: "MissingVerifyingKey"
    case BadFormat{_}: "BadFormat"
    case BadExtendedTx{_}: "BadExtendedTx"
    case BadIssuerKey{}: "BadIssuerKey"
    case UntrustedIssuer{}: "UntrustedIssuer"
    case DeployOutputOutOfRange{}: "DeployOutputOutOfRange"
    case DeployNotFound{}: "DeployNotFound"
    case DeployNotTransfer{}: "DeployNotTransfer"
    case DeployIssuerSigFailed{}: "DeployIssuerSigFailed"
    case DeployPolicyInvalid{}: "DeployPolicyInvalid"
    case ClassMismatch{}: "ClassMismatch"
    case ClauseMismatch{}: "ClauseMismatch"
    case DuplicateInput{}: "DuplicateInput"
    case CycleDetected{}: "CycleDetected"
    case MissingDependencyTx{}: "MissingDependencyTx"
    case ClaimedPrevoutMismatch{}: "ClaimedPrevoutMismatch"
    case ConservationViolation{}: "ConservationViolation"
    case AuthorityViolation{}: "AuthorityViolation"
    case CapExceeded{}: "CapExceeded"
    case ItemAmountViolation{}: "ItemAmountViolation"
    case AmountOverflow{}: "AmountOverflow"
    case ScriptVerificationFailed{_}: "ScriptVerificationFailed"
    case BadUnlockBranch{_}: "BadUnlockBranch"
    case ReleaseBranchRequiresWalk{_}: "ReleaseBranchRequiresWalk"
    case BadStatementFormat{}: "BadStatementFormat"
    case BadDecisionSignature{}: "BadDecisionSignature"
    case BadRecipientLinkage{}: "BadRecipientLinkage"
    case StepVkDigestMismatch{}: "StepVkDigestMismatch"
    case StepTxidMismatch{}: "StepTxidMismatch"
    case StepAssetMissing{}: "StepAssetMissing"
    case WalkLimitExceeded{}: "WalkLimitExceeded"
