import Base
import ./canonical_headers.bend as Canonical
import ./spine_e_bridge.bend as SpineE
import ../../pkgs/primitives/cursor.bend as Cursor
import ../../pkgs/primitives/validated.bend as Validated
import ../../pkgs/primitives/hash.bend as Hash
import ../../pkgs/primitives/u64.bend as U64
import ../../pkgs/crypto/aes_gcm.bend as AesGcm
import ../../pkgs/crypto/hmac.bend as Hmac
import ../../pkgs/crypto/der.bend as Der
# Keep der.bend before fe256/ecdsa/spv_package to avoid Bend 2.0.40 emitter stack overflow.
import ../../pkgs/crypto/scalar256.bend as Scalar
import ../../pkgs/crypto/ecdsa_limb.bend as Ecdsa
import ../../pkgs/crypto/brc42_limb.bend as Brc42
import ../../pkgs/crypto/brc42_contract.bend as Bkds
import ../../pkgs/protocols/hd.bend as HdProfile
import ../../pkgs/protocols/recovery.bend as Recovery
import ../../pkgs/crypto/hd.bend as Hd
import ../../pkgs/protocols/common.bend as Common
import ../../pkgs/protocols/asm.bend as Asm
import ../../pkgs/protocols/outpoint_metadata.bend as OutpointMeta
import ../../pkgs/script/templates.bend as Templates
import ../../pkgs/script/address.bend as Address
import ../../pkgs/script/sighash.bend as Sighash
import ../../pkgs/script/interpreter.bend as Engine
import ../../pkgs/transactions/outpoint.bend as Outpoint
import ../../pkgs/transactions/tx_bytes.bend as Tx
import ../../pkgs/transactions/beef_validate.bend as Graph
import ../../pkgs/transactions/beef_wire.bend as BeefWire
import ../../pkgs/transactions/atomic_beef.bend as Atomic
import ../../pkgs/transactions/tx_frame.bend as TxFrame
import ../../pkgs/transactions/beef_ops.bend as BeefOps
import ../../pkgs/transactions/validate.bend as Value
import ../../pkgs/merkle/bump_wire.bend as BumpWire
import ../../pkgs/merkle/bump_validate.bend as BumpValidate
import ../../pkgs/merkle/bump_ops.bend as BumpOps
import ../../pkgs/merkle/spv.bend as Spv
import ../../pkgs/merkle/spv_package.bend as Package
import ../../pkgs/merkle/tsc_wire.bend as TscWire
import ../../pkgs/merkle/header_chain.bend as HeaderChain
import ../../pkgs/merkle/mainnet_difficulty.bend as Mainnet
import ../../pkgs/wallet/coin_select_v1.bend as Candidates
import ../../pkgs/wallet/tx_builder.bend as TxBuilder
import ../../cli/verify_core.bend as Verify

# Both foreign adapters (JS/ESM and C99 worker) call the same checked entry
# points. Status byte + payload bytes form the private bridge ABI.
#
# Additive status codes (0..18 unchanged from ABI v1 preview):
#   0  = OK
#   1  = BAD_ARGUMENT
#   2  = BAD_BYTE
#   3  = TRUNCATED
#   4  = TRAILING
#   5  = NON_MINIMAL
#   6  = TOO_LONG
#   7  = UNSUPPORTED
#   8  = NO_OUTPUT
#   9  = INVALID_RECEIPT
#   10 = UNTRUSTED_ANCHOR
#   11 = MISSING_FINALITY_CONTEXT
#   12 = MISSING_SPEND_EVIDENCE
#   13 = SUBJECT_FEE_NOT_POSITIVE
#   14 = PAYMENT_TERMS_MISMATCH
#   15 = SCRIPT_INVALID
#   16 = MISSING_DEPENDENCY
#   17 = RESOURCE_LIMIT
#   18 = FEE_BELOW_POLICY
#   24 = CRYPTO_INVALID
#   25 = AUTH_FAILED
#   26 = LOW_S_REQUIRED
#   28 = INSUFFICIENT_FUNDS
#   29 = INVALID_FORMAT
#   39 = INVALID_DIFFICULTY
#   43 = ADDRESS_BAD_CHECKSUM      (W6-D, OP_SCRIPT subops 4-7)
#   44 = ADDRESS_WRONG_VERSION
#   45 = ADDRESS_NETWORK_MISMATCH

def ok_bytes(payload: +List<U32>) -> +List<U32>:
  0 <> payload

def success(id: +List<U32>, amount: +List<U32>) -> +List<U32>:
  0 <> List.append(&2, U32, id, amount)

def u32_le(+v: U32) -> +List<U32>:
  [U32.and(v, 255), U32.and(U32.shrn(v, 8n), 255), U32.and(U32.shrn(v, 16n), 255), U32.and(U32.shrn(v, 24n), 255)]

def take_n(n: Nat, xs: +List<U32>) -> +List<U32>:
  match n:
    case 0n:
      []
    case 1n+k:
      match xs:
        case h <> t:
          h <> take_n(k, t)
        case Nil{}:
          []

def drop_n(n: Nat, xs: +List<U32>) -> +List<U32>:
  match n:
    case 0n:
      xs
    case 1n+k:
      match xs:
        case _ <> t:
          drop_n(k, t)
        case Nil{}:
          []

def bytes_to_string(bs: +List<U32>) -> String:
  match bs:
    case Nil{}:
      SNil{}
    case h <> t:
      SCon{Chr{h}, bytes_to_string(t)}

def rev_bytes.go(xs: +List<U32>, acc: +List<U32>) -> +List<U32>:
  match xs:
    case Nil{}:
      acc
    case h <> t:
      rev_bytes.go(t, h <> acc)

def rev_bytes(xs: +List<U32>) -> +List<U32>:
  rev_bytes.go(xs, [])

def rev_strings.go(xs: +List<String>, acc: +List<String>) -> +List<String>:
  match xs:
    case Nil{}:
      acc
    case h <> t:
      rev_strings.go(t, h <> acc)

type SplitState is Data:
  SplitState{cur: +List<U32>, acc: +List<String>}

def split_spaces.flush(cur: +List<U32>, acc: +List<String>) -> +List<String>:
  match cur:
    case Nil{}:
      acc
    case _:
      bytes_to_string(rev_bytes(cur)) <> acc

def split_spaces.step(is_sp: Bool, h: U32, cur: +List<U32>, acc: +List<String>) -> SplitState:
  match is_sp:
    case True{}:
      SplitState{[], split_spaces.flush(cur, acc)}
    case False{}:
      SplitState{h <> cur, acc}

def split_spaces.go(bs: +List<U32>, st: SplitState) -> +List<String>:
  match bs st:
    case Nil{} SplitState{cur, acc}:
      rev_strings.go(split_spaces.flush(cur, acc), [])
    case +h <> t SplitState{cur, acc}:
      split_spaces.go(t, split_spaces.step(U32.is_eq(h, 32), h, cur, acc))

def split_spaces(bs: +List<U32>) -> +List<String>:
  split_spaces.go(bs, SplitState{[], []})

# ==============================================================================
# OP 1: RAW (BRC-12 raw transaction inspection — unchanged ABI v1)
# ==============================================================================

def raw_outputs(outputs: +List<Tx.TxOutBytes>, id: +List<U32>) -> +List<U32>:
  match outputs:
    case Con{Tx.TxOutBytes{amount, _}, _}:
      success(id, amount)
    case Nil{}:
      [8]

def tx_wire_err(e: Tx.TxWireError) -> +List<U32>:
  match e:
    case Tx.BadByte{}:
      [2]
    case Tx.Truncated{}:
      [3]
    case Tx.Trailing{}:
      [4]
    case Tx.NonMinimal{}:
      [5]
    case Tx.TooLong{}:
      [6]
    case Tx.Unsupported{}:
      [7]

def raw_result(r: Result<&2, &2, Tx.TxWireError, Tx.TransactionBytes>, raw: +List<U32>) -> +List<U32>:
  match r:
    case Done{tx}:
      match tx:
        case Tx.TransactionBytes{_, _, outputs, _}:
          raw_outputs(outputs, Hash.hash256(raw))
    case Fail{e}:
      tx_wire_err(e)

# ==============================================================================
# OP 2 & OP 15: RECEIPT (BRC-67) and VERIFY_SPV (BRC-9/62)
# ==============================================================================

def receipt_error(e: Package.PackageError) -> +List<U32>:
  match e:
    case Package.UntrustedAnchor{}:
      [10]
    case Package.MissingFinalityContext{}:
      [11]
    case Package.MinedSubjectMissingSpendEvidence{}:
      [12]
    case Package.SubjectFeeNotPositive{}:
      [13]
    case Package.PaymentTermsLocktimeMismatch{}:
      [14]
    case Package.PaymentTermsSequenceMismatch{_}:
      [14]
    case Package.PaymentTermsSequenceCountMismatch{}:
      [14]
    case Package.ScriptMalformed{_, _}:
      [15]
    case Package.ScriptInvalid{_, _}:
      [15]
    case Package.ScriptUnsupported{_, Engine.MissingContext{}}:
      [16]
    case Package.ScriptUnsupported{_, _}:
      [7]
    case Package.MissingParentOutput{}:
      [16]
    case Package.GraphFailure{Graph.MissingDependency{}}:
      [16]
    case Package.ScriptBudgetExceeded{_}:
      [17]
    case Package.FeeBelowPolicy{}:
      [18]
    case Package.EmptyPaymentExpectation{}:
      [1]
    case Package.PaymentScriptMismatch{_}:
      [40]
    case Package.PaymentAmountShort{_}:
      [41]
    case _:
      [9]

def receipt_result(r: Result<&2, &2, Package.PackageError, Package.ReceiptResult>) -> +List<U32>:
  match r:
    case Done{Package.ReceiptVerified{id, fee, _}}:
      success(id, U64.to_le_bytes(fee))
    case Done{Package.ConfirmedInclusionVerified{_, _}}:
      [12]
    case Fail{e}:
      receipt_error(e)

def spv_result(r: Result<&2, &2, Package.PackageError, Package.PackageResult>) -> +List<U32>:
  match r:
    case Done{Package.FullSpvVerified{id, total_fee}}:
      success(id, U64.to_le_bytes(total_fee))
    case Fail{e}:
      receipt_error(e)

def receipt_view(atomic: Bool, bytes: +List<U32>, view: Maybe<Spv.ChainView>, policy: Package.PackagePolicy, terms: Package.PaymentTerms) -> +List<U32>:
  match atomic view:
    case _ None{}:
      [9]
    case True{} Some{chain}:
      receipt_result(Package.verify_atomic_receipt(bytes, chain, policy, terms))
    case False{} Some{chain}:
      receipt_result(Package.verify_beef_receipt(bytes, chain, policy, terms))

def spv_view(atomic: Bool, bytes: +List<U32>, view: Maybe<Spv.ChainView>, policy: Package.PackagePolicy) -> +List<U32>:
  match atomic view:
    case _ None{}:
      [9]
    case True{} Some{chain}:
      spv_result(Package.verify_atomic_spv(bytes, chain, policy))
    case False{} Some{chain}:
      spv_result(Package.verify_beef_spv(bytes, chain, policy))

def unpack_sequences(bytes: +List<U32>) -> +List<U32>:
  match bytes:
    case a <> b <> c <> d <> tail:
      U64.reasm_word(a, b, c, d) <> unpack_sequences(tail)
    case _:
      []

def receipt_fields(bytes: +List<U32>, meta: +List<U32>, base: Maybe<U64.U64>, anchor: Maybe<U64.U64>, anchor_id: +List<U32>, fee: Maybe<U64.U64>, height: Maybe<U64.U64>, mtp: Maybe<U64.U64>, sequences: +List<U32>, headers: +List<+List<U32>>) -> +List<U32>:
  match meta base anchor fee height mtp:
    case [mode, has_anchor, has_finality, exact, flags, budget_lo, budget_hi, a, b, c, d] Some{base_value} Some{anchor_value} Some{min_fee} Some{final_height} Some{final_mtp}:
      view = Verify.wrap_view(U32.is_eq(has_anchor, 1), base_value, anchor_value, anchor_id, headers)
      budget = U32.to_nat(U64.reasm_word(budget_lo, budget_hi, 0, 0))
      policy = Verify.spv_spend_policy(flags, budget, min_fee, U32.is_eq(has_finality, 1), final_height, final_mtp)
      terms = Verify.spv_terms_of(U64.reasm_word(a, b, c, d), U32.is_eq(exact, 1), unpack_sequences(sequences))
      receipt_view(U32.is_eq(mode, 1), bytes, view, policy, terms)
    case _ _ _ _ _ _:
      [1]

def spv_fields(bytes: +List<U32>, meta: +List<U32>, base: Maybe<U64.U64>, anchor: Maybe<U64.U64>, anchor_id: +List<U32>, fee: Maybe<U64.U64>, height: Maybe<U64.U64>, mtp: Maybe<U64.U64>, headers: +List<+List<U32>>) -> +List<U32>:
  match meta base anchor fee height mtp:
    case [mode, has_anchor, has_finality, flags, budget_lo, budget_hi] Some{base_value} Some{anchor_value} Some{min_fee} Some{final_height} Some{final_mtp}:
      view = Verify.wrap_view(U32.is_eq(has_anchor, 1), base_value, anchor_value, anchor_id, headers)
      budget = U32.to_nat(U64.reasm_word(budget_lo, budget_hi, 0, 0))
      policy = Verify.spv_spend_policy(flags, budget, min_fee, U32.is_eq(has_finality, 1), final_height, final_mtp)
      spv_view(U32.is_eq(mode, 1), bytes, view, policy)
    case _ _ _ _ _ _:
      [1]

def payment_result(r: Result<&2, &2, Package.PackageError, Package.PaymentResult>) -> +List<U32>:
  match r:
    case Done{Package.PaymentFulfilled{id, fee, _}}:
      success(id, U64.to_le_bytes(fee))
    case Done{Package.ConfirmedPaymentFulfilled{_, _}}:
      [12]
    case Fail{e}:
      receipt_error(e)

type SplitExpected is Data:
  SplitExpected{expected: +List<Package.ExpectedOutput>, headers: +List<+List<U32>>}

def split_expected.join(sats: Maybe<U64.U64>, script: +List<U32>, rest: Maybe<&2, SplitExpected>) -> Maybe<&2, SplitExpected>:
  match sats rest:
    case Some{amount} Some{SplitExpected{items, headers}}:
      Some{SplitExpected{Con{Package.ExpectedOutput{script, amount}, items}, headers}}
    case _ _:
      None{}

def split_expected(n: Nat, fields: +List<+List<U32>>) -> Maybe<&2, SplitExpected>:
  match n fields:
    case 0n rest:
      Some{SplitExpected{Nil{}, rest}}
    case 1n+more sats_bs <> script <> rest:
      split_expected.join(U64.from_le_bytes(sats_bs), script, split_expected(more, rest))
    case _ _:
      None{}

def payment_view(atomic: Bool, bytes: +List<U32>, view: Maybe<Spv.ChainView>, policy: Package.PackagePolicy, terms: Package.PaymentTerms, expected: +List<Package.ExpectedOutput>) -> +List<U32>:
  match atomic view:
    case _ None{}:
      [9]
    case True{} Some{chain}:
      payment_result(Package.verify_atomic_payment(bytes, chain, policy, terms, expected))
    case False{} Some{chain}:
      payment_result(Package.verify_beef_payment(bytes, chain, policy, terms, expected))

def payment_fields.split(split: Maybe<&2, SplitExpected>, bytes: +List<U32>, mode: U32, has_anchor: U32, base_value: U64.U64, anchor_value: U64.U64, anchor_id: +List<U32>, policy: Package.PackagePolicy, terms: Package.PaymentTerms) -> +List<U32>:
  match split:
    case None{}:
      [1]
    case Some{SplitExpected{expected, headers}}:
      view = Verify.wrap_view(U32.is_eq(has_anchor, 1), base_value, anchor_value, anchor_id, headers)
      payment_view(U32.is_eq(mode, 1), bytes, view, policy, terms, expected)

def payment_fields(bytes: +List<U32>, meta: +List<U32>, base: Maybe<U64.U64>, anchor: Maybe<U64.U64>, anchor_id: +List<U32>, fee: Maybe<U64.U64>, height: Maybe<U64.U64>, mtp: Maybe<U64.U64>, sequences: +List<U32>, rest: +List<+List<U32>>) -> +List<U32>:
  match meta base anchor fee height mtp:
    case [mode, has_anchor, has_finality, exact, flags, budget_lo, budget_hi, a, b, c, d, exp_lo, exp_hi] Some{base_value} Some{anchor_value} Some{min_fee} Some{final_height} Some{final_mtp}:
      budget = U32.to_nat(U64.reasm_word(budget_lo, budget_hi, 0, 0))
      exp_count = U32.to_nat(U64.reasm_word(exp_lo, exp_hi, 0, 0))
      policy = Verify.spv_spend_policy(flags, budget, min_fee, U32.is_eq(has_finality, 1), final_height, final_mtp)
      terms = Verify.spv_terms_of(U64.reasm_word(a, b, c, d), U32.is_eq(exact, 1), unpack_sequences(sequences))
      payment_fields.split(split_expected(exp_count, rest), bytes, mode, has_anchor, base_value, anchor_value, anchor_id, policy, terms)
    case _ _ _ _ _ _:
      [1]

def op_verify_payment(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case bytes <> meta <> base <> anchor <> anchor_id <> fee <> height <> mtp <> sequences <> rest:
      payment_fields(bytes, meta, U64.from_le_bytes(base), U64.from_le_bytes(anchor), anchor_id, U64.from_le_bytes(fee), U64.from_le_bytes(height), U64.from_le_bytes(mtp), sequences, rest)
    case _:
      [1]

# ==============================================================================
# OP 3: HASH (0=sha256, 1=hash256, 2=hash160, 3=ripemd160)
# ==============================================================================

def op_hash.sel(a0: Bool, a1: Bool, a2: Bool, a3: Bool, data: +List<U32>) -> +List<U32>:
  match a0 a1 a2 a3:
    case True{} _ _ _:
      ok_bytes(Hash.sha256(data))
    case _ True{} _ _:
      ok_bytes(Hash.hash256(data))
    case _ _ True{} _:
      ok_bytes(Hash.hash160(data))
    case _ _ _ True{}:
      ok_bytes(Hash.ripemd160(data))
    case _ _ _ _:
      [1]

def op_hash.checked(ok: Bool, +alg: U32, data: +List<U32>) -> +List<U32>:
  match ok:
    case False{}:
      [2]
    case True{}:
      op_hash.sel(U32.is_eq(alg, 0), U32.is_eq(alg, 1), U32.is_eq(alg, 2), U32.is_eq(alg, 3), data)

def op_hash(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [[+alg], +data]:
      op_hash.checked(Validated.bytes_ok(data), alg, data)
    case _:
      [1]

# ==============================================================================
# OP 4: PUBKEY (32-byte priv -> 33-byte compressed SEC pubkey)
# ==============================================================================

def op_pubkey.res(r: Result<&2, &2, Hd.HdError, +List<U32>>) -> +List<U32>:
  match r:
    case Done{pub}:
      ok_bytes(pub)
    case Fail{_}:
      [24]

def op_pubkey(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [priv]:
      op_pubkey.res(Hd.public_data.secret(Scalar.secret_from_bytes(priv)))
    case _:
      [1]

# ==============================================================================
# OP 5: ECDSA SIGN (RFC 6979 low-S DER)
# ==============================================================================

def op_ecdsa_sign.der(r: Result<&2, &2, Der.DerError, +List<U32>>) -> +List<U32>:
  match r:
    case Done{der_bytes}:
      ok_bytes(der_bytes)
    case Fail{_}:
      [24]

def op_ecdsa_sign.scalars(mr: Maybe<Scalar.Scalar256>, ms: Maybe<Scalar.Scalar256>) -> +List<U32>:
  match mr ms:
    case Some{rs} Some{ss}:
      op_ecdsa_sign.der(Der.der_encode(Der.DerSig{rs, ss}))
    case _ _:
      [24]

def op_ecdsa_sign.res(r: Result<&2, &2, Ecdsa.EcdsaSignError, Ecdsa.EcdsaSignature>) -> +List<U32>:
  match r:
    case Done{Ecdsa.EcdsaSignature{rb, sb}}:
      op_ecdsa_sign.scalars(Scalar.secret_from_bytes(rb), Scalar.secret_from_bytes(sb))
    case Fail{Ecdsa.ResourceLimit{}}:
      [17]
    case Fail{_}:
      [24]

def op_ecdsa_sign.flag(ok: Bool, low_s: Bool, digest: +List<U32>, priv: +List<U32>) -> +List<U32>:
  match ok:
    case True{}:
      op_ecdsa_sign.res(Ecdsa.ecdsa_sign(digest, priv, low_s))
    case False{}:
      [1]

def op_ecdsa_sign(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [[+low_s], digest, priv]:
      op_ecdsa_sign.flag(U32.is_eq(low_s, 0) || U32.is_eq(low_s, 1), U32.is_eq(low_s, 1), digest, priv)
    case _:
      [1]

# ==============================================================================
# OP 6: ECDSA VERIFY (strict DER + optional low-S policy)
# ==============================================================================

def op_ecdsa_verify.res(r: Result<&2, &2, Ecdsa.EcdsaLimbError, Bool>) -> +List<U32>:
  match r:
    case Done{True{}}:
      [0, 1]
    case Done{False{}}:
      [24]
    case Fail{Ecdsa.LowSPolicy{}}:
      [26]
    case Fail{_}:
      [24]

def op_ecdsa_verify.parsed(low_s: Bool, digest: +List<U32>, pub_sec: +List<U32>, parsed: Result<&2, &2, Der.DerError, Der.DerSignature>) -> +List<U32>:
  match parsed:
    case Fail{_}:
      [24]
    case Done{Der.DerSig{r, s}}:
      op_ecdsa_verify.res(Ecdsa.ecdsa_verify(digest, Scalar.scalar_to_be_bytes(r), Scalar.scalar_to_be_bytes(s), pub_sec, low_s))

def op_ecdsa_verify.flag(ok: Bool, low_s: Bool, digest: +List<U32>, der_sig: +List<U32>, pub_sec: +List<U32>) -> +List<U32>:
  match ok:
    case True{}:
      op_ecdsa_verify.parsed(low_s, digest, pub_sec, Der.der_parse(der_sig))
    case False{}:
      [1]

def op_ecdsa_verify(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [[+low_s], digest, der_sig, pub_sec]:
      op_ecdsa_verify.flag(U32.is_eq(low_s, 0) || U32.is_eq(low_s, 1), U32.is_eq(low_s, 1), digest, der_sig, pub_sec)
    case _:
      [1]

# ==============================================================================
# OP 7: signer-internal private derivation, public projection on either
# side, or low-S signing without a child scalar in the worker reply.
def op_brc42.res(r: Result<&2, &2, Brc42.Brc42Error, +List<U32>>) -> +List<U32>:
  match r:
    case Done{out}: ok_bytes(out)
    case Fail{Brc42.BadInvoice{}}: [1]
    case Fail{_}: [24]

def op_brc42.signed(r: Result<&2, &2, Bkds.SignError, Ecdsa.EcdsaSignature>) -> +List<U32>:
  match r:
    case Done{signature}: op_ecdsa_sign.res(Done{signature})
    case Fail{Bkds.SigningFailed{e}}: op_ecdsa_sign.res(Fail{e})
    case Fail{Bkds.DerivationFailed{e}}: op_brc42.res(Fail{e})

def op_brc42(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [[0], priv, peer, invoice]:
      op_brc42.res(Bkds.derive(Bkds.Recipient{}, priv, peer, invoice))
    case [[1], priv, peer, invoice]:
      op_brc42.res(Bkds.public_child(Bkds.Sender{}, priv, peer, invoice))
    case [[2], priv, peer, invoice]:
      op_brc42.res(Bkds.public_child(Bkds.Recipient{}, priv, peer, invoice))
    case [[3], priv, peer, invoice, digest]:
      op_brc42.signed(Bkds.sign(priv, peer, invoice, digest))
    case _:
      [1]

# ==============================================================================
# OP 8: HMAC-SHA256
# ==============================================================================

def op_hmac.checked(ok: Bool, key: +List<U32>, data: +List<U32>) -> +List<U32>:
  match ok:
    case False{}:
      [2]
    case True{}:
      ok_bytes(Hmac.hmac_sha256(key, data))

def op_hmac(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [+key, +data]:
      op_hmac.checked(Validated.bytes_ok(key) && Validated.bytes_ok(data), key, data)
    case _:
      [1]

# ==============================================================================
# OP 9 & OP 10: AES-GCM ENCRYPT / DECRYPT (BRC-2)
# ==============================================================================

def op_gcm_err(e: AesGcm.GcmError) -> +List<U32>:
  match e:
    case AesGcm.BadByte{}:
      [2]
    case AesGcm.AuthenticationFailed{}:
      [25]
    case _:
      [1]

def op_gcm_enc.res(r: Result<&2, &2, AesGcm.GcmError, AesGcm.GcmBundle>) -> +List<U32>:
  match r:
    case Done{AesGcm.GcmBundle{ct, tag}}:
      ok_bytes(List.append(&2, U32, tag, ct))
    case Fail{e}:
      op_gcm_err(e)

def op_gcm_enc(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [key, iv, aad, pt]:
      op_gcm_enc.res(AesGcm.aes_gcm_encrypt(pt, iv, key, aad))
    case _:
      [1]

def op_gcm_dec.res(r: Result<&2, &2, AesGcm.GcmError, +List<U32>>) -> +List<U32>:
  match r:
    case Done{pt}:
      ok_bytes(pt)
    case Fail{e}:
      op_gcm_err(e)

def op_gcm_dec(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [key, iv, aad, tag, ct]:
      op_gcm_dec.res(AesGcm.aes_gcm_decrypt(ct, tag, iv, key, aad))
    case _:
      [1]

# ==============================================================================
# OP 11: HD & MNEMONIC (BRC-32 / BRC-75)
# ==============================================================================

def op_hd.str(r: Result<&2, &2, Hd.HdError, String>) -> +List<U32>:
  match r:
    case Done{s}:
      ok_bytes(HdProfile.codepoints(s))
    case Fail{_}:
      [29]

def op_hd.key(r: Result<&2, &2, Hd.HdError, HdProfile.ExtendedKey>) -> +List<U32>:
  match r:
    case Done{k}:
      op_hd.str(Hd.encode_base58check(k))
    case Fail{_}:
      [29]

def op_hd.derive(index: U32, r: Result<&2, &2, Hd.HdError, HdProfile.ExtendedKey>) -> +List<U32>:
  match r:
    case Done{k}:
      op_hd.key(Hd.derive_child(k, index))
    case Fail{_}:
      [29]

def op_hd.neuter(r: Result<&2, &2, Hd.HdError, HdProfile.ExtendedKey>) -> +List<U32>:
  match r:
    case Done{k}:
      op_hd.key(Hd.neuter(k))
    case Fail{_}:
      [29]

def op_hd.words(r: Result<&2, &2, Hd.HdError, +List<String>>) -> +List<U32>:
  match r:
    case Done{ws}:
      ok_bytes(HdProfile.codepoints(Hd.mnemonic_sentence(ws)))
    case Fail{_}:
      [29]

def op_hd.bytes(r: Result<&2, &2, Hd.HdError, +List<U32>>) -> +List<U32>:
  match r:
    case Done{bs}:
      ok_bytes(bs)
    case Fail{_}:
      [29]

# --- OP_HD subops 7-11 (BRC-140/157 recovery; Sweep 8 S11) -----------------
# Status discipline (unchanged): [0]+payload ok, [1] bad argument shape,
# [17] ShareResourceLimit only, [29] every other domain failure with no
# payload (no secret echo). Field layouts mirror the Bend signatures.

def hd_exact(n: Nat, +xs: +List<U32>) -> Bool:
  Nat.is_eq(List.length(&2, U32, xs), n)

def hd_u16le(+f: +List<U32>) -> Maybe<&2, Nat>:
  match f:
    case [lo, hi]:
      Some{U32.to_nat(U64.reasm_word(lo, hi, 0, 0))}
    case _:
      None{}

def hd_width_valid(+w: U32) -> Bool:
  U32.is_eq(w, 0) || U32.is_eq(w, 16) || U32.is_eq(w, 20) || U32.is_eq(w, 24) || U32.is_eq(w, 28) || U32.is_eq(w, 32)

def hd_width.check(z: Bool, a: Bool, b: Bool, c: Bool, d: Bool, e: Bool) -> Maybe<&2, Nat>:
  match z a b c d e:
    case True{} _ _ _ _ _:
      None{}
    case _ True{} _ _ _ _:
      Some{16n}
    case _ _ True{} _ _ _:
      Some{20n}
    case _ _ _ True{} _ _:
      Some{24n}
    case _ _ _ _ True{} _:
      Some{28n}
    case _ _ _ _ _ True{}:
      Some{32n}
    case _ _ _ _ _ _:
      None{}

def hd_width(+w: U32) -> Maybe<&2, Nat>:
  hd_width.check(U32.is_eq(w, 0), U32.is_eq(w, 16), U32.is_eq(w, 20), U32.is_eq(w, 24), U32.is_eq(w, 28), U32.is_eq(w, 32))

def hd_rev_blocks.go(xs: +List<+List<U32>>, acc: +List<+List<U32>>) -> +List<+List<U32>>:
  match xs:
    case Nil{}:
      acc
    case h <> t:
      hd_rev_blocks.go(t, h <> acc)

def hd_chunks.finish(zero: Bool, +acc: +List<+List<U32>>) -> Maybe<&2, +List<+List<U32>>>:
  match zero:
    case True{}:
      Some{hd_rev_blocks.go(acc, [])}
    case False{}:
      None{}

def hd_chunks.go(+tape: +List<U32>, +count: U32, +cur: +List<U32>, +acc: +List<+List<U32>>, last: Bool) -> Maybe<&2, +List<+List<U32>>>:
  match tape:
    case Nil{}:
      hd_chunks.finish(U32.is_eq(count, 0), acc)
    case h <> t:
      match last:
        case True{}:
          hd_chunks.go(t, 0, Nil{}, Con{rev_bytes(h <> cur), acc}, False{})
        case False{}:
          hd_chunks.go(t, U32.add(count, 1), h <> cur, acc, U32.is_eq(count, 30))

def hd_chunks(+tape: +List<U32>) -> Maybe<&2, +List<+List<U32>>>:
  hd_chunks.go(tape, 0, Nil{}, Nil{}, False{})

def hd_share_strings.go(+xs: +List<+List<U32>>, +acc: +List<String>) -> +List<String>:
  match xs:
    case Nil{}:
      rev_strings.go(acc, [])
    case h <> t:
      hd_share_strings.go(t, Con{bytes_to_string(h), acc})

def hd_share_strings(+xs: +List<+List<U32>>) -> +List<String>:
  hd_share_strings.go(xs, Nil{})

def hd_join_shares.go(+xs: +List<String>, +acc: +List<U32>) -> +List<U32>:
  match xs:
    case Nil{}:
      acc
    case h <> t:
      match t:
        case Nil{}:
          List.append(&2, U32, acc, HdProfile.codepoints(h))
        case _ <> _:
          hd_join_shares.go(t, List.append(&2, U32, acc, List.append(&2, U32, HdProfile.codepoints(h), [10])))

def hd_join_shares(+xs: +List<String>) -> +List<U32>:
  hd_join_shares.go(xs, [])

def op_hd.share_list(r: Result<&2, &2, Recovery.ShareError, +List<String>>) -> +List<U32>:
  match r:
    case Done{shares}:
      ok_bytes(hd_join_shares(shares))
    case Fail{Recovery.ShareResourceLimit{}}:
      [17]
    case Fail{_}:
      [29]

def op_hd.share_bytes(r: Result<&2, &2, Recovery.ShareError, +List<U32>>) -> +List<U32>:
  match r:
    case Done{bs}:
      ok_bytes(bs)
    case Fail{Recovery.ShareResourceLimit{}}:
      [17]
    case Fail{_}:
      [29]

def op_hd.rec_bytes(r: Result<&2, &2, Recovery.RecoveryError, +List<U32>>) -> +List<U32>:
  match r:
    case Done{bs}:
      ok_bytes(bs)
    case Fail{_}:
      [29]

def op_hd.rec_words(r: Result<&2, &2, Recovery.RecoveryError, +List<String>>) -> +List<U32>:
  match r:
    case Done{ws}:
      ok_bytes(HdProfile.codepoints(Hd.mnemonic_sentence(ws)))
    case Fail{_}:
      [29]

def op_hd.split.go(+key: +List<U32>, +seed: +List<U32>, n: Nat, m: Nat, blocks: +List<+List<U32>>) -> +List<U32>:
  op_hd.share_list(Recovery.split_shares(key, n, m, seed, blocks))

def op_hd.split.gate(kok: Bool, sok: Bool, nr: Maybe<&2, Nat>, mr: Maybe<&2, Nat>, br: Maybe<&2, +List<+List<U32>>>, +key: +List<U32>, +seed: +List<U32>) -> +List<U32>:
  match kok sok nr mr br:
    case True{} True{} Some{n} Some{m} Some{blocks}:
      op_hd.split.go(key, seed, n, m, blocks)
    case _ _ _ _ _:
      [1]

def op_hd.split(+key: +List<U32>, +nf: +List<U32>, +mf: +List<U32>, +seed: +List<U32>, +tape: +List<U32>) -> +List<U32>:
  op_hd.split.gate(hd_exact(32n, key), hd_exact(64n, seed), hd_u16le(nf), hd_u16le(mf), hd_chunks(tape), key, seed)

def op_hd.reconstruct(+fields: +List<+List<U32>>) -> +List<U32>:
  match fields:
    case Nil{}:
      [1]
    case _ <> _:
      op_hd.share_bytes(Recovery.reconstruct_shares(hd_share_strings(fields)))

def op_hd.rec_entropy.go(r: Result<&2, &2, Recovery.RecoveryError, Recovery.RecoveryEntropy>) -> +List<U32>:
  match r:
    case Done{Recovery.RecoveryEntropy{+entropy, _}}:
      ok_bytes(entropy)
    case Fail{_}:
      [29]

def op_hd.rec_entropy.call(+tag: +List<U32>, +key: +List<U32>, width: Maybe<&2, Nat>) -> +List<U32>:
  op_hd.rec_entropy.go(Recovery.recover_entropy(bytes_to_string(tag), key, width))

def op_hd.recover_entropy.gate(tok: Bool, kok: Bool, wok: Bool, +tag: +List<U32>, +key: +List<U32>, +w: U32) -> +List<U32>:
  match tok kok wok:
    case True{} True{} True{}:
      op_hd.rec_entropy.call(tag, key, hd_width(w))
    case _ _ _:
      [1]

def op_hd.recover_entropy(+tag: +List<U32>, +key: +List<U32>, +w: U32) -> +List<U32>:
  op_hd.recover_entropy.gate(hd_exact(8n, tag), hd_exact(32n, key), hd_width_valid(w), tag, key, w)

def op_hd.recover_mnemonic.gate(tok: Bool, kok: Bool, wok: Bool, +tag: +List<U32>, +key: +List<U32>, +w: U32) -> +List<U32>:
  match tok kok wok:
    case True{} True{} True{}:
      op_hd.rec_words(Recovery.recover_mnemonic(bytes_to_string(tag), key, hd_width(w)))
    case _ _ _:
      [1]

def op_hd.recover_mnemonic(+tag: +List<U32>, +key: +List<U32>, +w: U32) -> +List<U32>:
  op_hd.recover_mnemonic.gate(hd_exact(8n, tag), hd_exact(32n, key), hd_width_valid(w), tag, key, w)

def op_hd.s11.seed(r: Result<&2, &2, Hd.HdError, +List<U32>>) -> +List<U32>:
  match r:
    case Done{bs}:
      ok_bytes(bs)
    case Fail{_}:
      [29]

def op_hd.s11.words(r: Result<&2, &2, Recovery.RecoveryError, +List<String>>, +pass: +List<U32>) -> +List<U32>:
  match r:
    case Done{ws}:
      op_hd.s11.seed(Hd.seed_from_mnemonic_nfkd(ws, pass))
    case Fail{_}:
      [29]

def op_hd.s11.entropy(+key: +List<U32>, width: Maybe<&2, Nat>, +pass: +List<U32>, r: Result<&2, &2, Recovery.ShareError, String>) -> +List<U32>:
  match r:
    case Done{tag}:
      op_hd.s11.words(Recovery.recover_mnemonic(tag, key, width), pass)
    case Fail{Recovery.ShareResourceLimit{}}:
      [17]
    case Fail{_}:
      [29]

def op_hd.s11.recon(width: Maybe<&2, Nat>, +pass: +List<U32>, r: Result<&2, &2, Recovery.ShareError, +List<U32>>) -> +List<U32>:
  match r:
    case Done{+key}:
      op_hd.s11.entropy(key, width, pass, Recovery.key_tag(key))
    case Fail{Recovery.ShareResourceLimit{}}:
      [17]
    case Fail{_}:
      [29]

def op_hd.shares_seed.gate(wok: Bool, +w: U32, +pass: +List<U32>, +fields: +List<+List<U32>>) -> +List<U32>:
  match wok fields:
    case True{} Con{_, _}:
      op_hd.s11.recon(hd_width(w), pass, Recovery.reconstruct_shares(hd_share_strings(fields)))
    case _ _:
      [1]

def op_hd.shares_seed(+w: U32, +pass: +List<U32>, +fields: +List<+List<U32>>) -> +List<U32>:
  op_hd.shares_seed.gate(hd_width_valid(w), w, pass, fields)

def op_hd.one(s0: Bool, s2: Bool, s3: Bool, a: +List<U32>) -> +List<U32>:
  match s0 s2 s3:
    case True{} _ _:
      op_hd.key(Hd.master(a))
    case _ True{} _:
      op_hd.neuter(Hd.decode_base58check(bytes_to_string(a)))
    case _ _ True{}:
      op_hd.words(Hd.mnemonic_from_entropy(a))
    case _ _ _:
      [1]

def op_hd.two(s1: Bool, s4: Bool, s5: Bool, a: +List<U32>, b: +List<U32>) -> +List<U32>:
  match s1 s4 s5:
    case True{} _ _:
      match b:
        case [i0, i1, i2, i3]:
          op_hd.derive(U64.reasm_word(i0, i1, i2, i3), Hd.decode_base58check(bytes_to_string(a)))
        case _:
          [1]
    case _ True{} _:
      op_hd.bytes(Hd.seed_from_mnemonic_nfkd(split_spaces(a), b))
    case _ _ True{}:
      op_hd.bytes(Hd.brc75_key_from_mnemonic_nfkd(split_spaces(a), b))
    case _ _ _:
      [1]

# BRC-157 imports additionally require scalar-valid entropy, including short mnemonics.
def op_hd.recovery(validated: Result<&2, &2, Recovery.RecoveryError, Recovery.RecoveryEntropy>, words: +List<String>, passphrase: +List<U32>) -> +List<U32>:
  match validated:
    case Fail{_}: [29]
    case Done{_}: op_hd.bytes(Hd.seed_from_mnemonic_nfkd(words, passphrase))

def op_hd.gate6(+a: +List<U32>, +b: +List<U32>) -> +List<U32>:
  +words = split_spaces(a)
  op_hd.recovery(Recovery.import_mnemonic(words), words, b)

def op_hd.dispatch_tail(s8: Bool, s11: Bool, +h: +List<U32>, +tail: +List<+List<U32>>, +rest: +List<+List<U32>>) -> +List<U32>:
  match s8 s11:
    case _ True{}:
      match h:
        case [w]:
          match tail:
            case pass <> shares:
              op_hd.shares_seed(w, pass, shares)
            case _:
              [1]
        case _:
          [1]
    case True{} _:
      op_hd.reconstruct(rest)
    case _ _:
      [1]

def op_hd.dispatch_var1(+s8: Bool, +s0: Bool, +s2: Bool, +s3: Bool, +a: +List<U32>) -> +List<U32>:
  match s8:
    case True{}:
      op_hd.reconstruct(Con{a, Nil{}})
    case False{}:
      op_hd.one(s0, s2, s3, a)

def op_hd.dispatch_var2(+s8: Bool, +s6: Bool, +s1: Bool, +s4: Bool, +s5: Bool, +a: +List<U32>, +b: +List<U32>) -> +List<U32>:
  match s8 s6:
    case True{} _:
      op_hd.reconstruct(Con{a, Con{b, Nil{}}})
    case _ True{}:
      op_hd.gate6(a, b)
    case _ _:
      op_hd.two(s1, s4, s5, a, b)

def op_hd.dispatch_var3(+s8: Bool, +s9: Bool, +s10: Bool, +a: +List<U32>, +b: +List<U32>, +w: U32) -> +List<U32>:
  match s8 s9 s10:
    case True{} _ _:
      op_hd.reconstruct(Con{a, Con{b, Con{[w], Nil{}}}})
    case _ True{} _:
      op_hd.recover_entropy(a, b, w)
    case _ _ True{}:
      op_hd.recover_mnemonic(a, b, w)
    case _ _ _:
      [1]

def op_hd.dispatch_var5(+s7: Bool, +s8: Bool, +s11: Bool, +key: +List<U32>, +nf: +List<U32>, +mf: +List<U32>, +seed: +List<U32>, +tape: +List<U32>, +rest: +List<+List<U32>>) -> +List<U32>:
  match s7 s8 s11:
    case True{} _ _:
      op_hd.split(key, nf, mf, seed, tape)
    case _ True{} _:
      op_hd.reconstruct(rest)
    case _ _ True{}:
      match rest:
        case _ <> tail:
          op_hd.dispatch_tail(s8, s11, key, tail, rest)
        case _:
          [1]
    case _ _ _:
      [1]

def op_hd.dispatch_var(+s7: Bool, +s8: Bool, +s9: Bool, +s10: Bool, +s11: Bool, +s6: Bool, +s0: Bool, +s2: Bool, +s3: Bool, +s1: Bool, +s4: Bool, +s5: Bool, +rest: +List<+List<U32>>) -> +List<U32>:
  match rest:
    case [a]:
      op_hd.dispatch_var1(s8, s0, s2, s3, a)
    case [a, b]:
      op_hd.dispatch_var2(s8, s6, s1, s4, s5, a, b)
    case [a, b, [w]]:
      op_hd.dispatch_var3(s8, s9, s10, a, b, w)
    case [key, nf, mf, seed, tape]:
      op_hd.dispatch_var5(s7, s8, s11, key, nf, mf, seed, tape, rest)
    case h <> tail:
      op_hd.dispatch_tail(s8, s11, h, tail, rest)
    case _:
      [1]

def op_hd.dispatch(+s: U32, +rest: +List<+List<U32>>) -> +List<U32>:
  op_hd.dispatch_var(U32.is_eq(s, 7), U32.is_eq(s, 8), U32.is_eq(s, 9), U32.is_eq(s, 10), U32.is_eq(s, 11), U32.is_eq(s, 6), U32.is_eq(s, 0), U32.is_eq(s, 2), U32.is_eq(s, 3), U32.is_eq(s, 1), U32.is_eq(s, 4), U32.is_eq(s, 5), rest)

def op_hd.dispatch_field(+f: +List<U32>, +rest: +List<+List<U32>>) -> +List<U32>:
  match f:
    case [s]:
      op_hd.dispatch(s, rest)
    case _:
      [1]

def op_hd(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case h <> rest:
      op_hd.dispatch_field(h, rest)
    case _:
      [1]

# ==============================================================================
# OP 12: SCRIPT TOOL (BRC-16 / BRC-106)
# ==============================================================================

def op_script.lock(r: Result<&2, &2, Common.Diagnostic, Templates.Hash160>) -> +List<U32>:
  match r:
    case Done{h}:
      ok_bytes(Templates.p2pkh_lock_bytes(Templates.P2pkhLock{h}))
    case Fail{_}:
      [29]

def op_script.unlock_bytes(r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> +List<U32>:
  match r:
    case Done{bs}:
      ok_bytes(bs)
    case Fail{_}:
      [29]

def op_script.unlock(sighash_type: U32, rsig: Result<&2, &2, Der.DerError, Der.DerSignature>, rpub: Result<&2, &2, Common.Diagnostic, Templates.SecPubKey>) -> +List<U32>:
  match rsig rpub:
    case Done{sig} Done{pub}:
      op_script.unlock_bytes(Templates.p2pkh_unlock_bytes(Templates.P2pkhUnlock{sig, sighash_type, pub}))
    case _ _:
      [29]

def op_script.asm_enc(r: Result<&2, &2, Asm.AsmError, String>) -> +List<U32>:
  match r:
    case Done{s}:
      ok_bytes(HdProfile.codepoints(s))
    case Fail{_}:
      [29]

def op_script.asm_dec(r: Result<&2, &2, Asm.AsmError, +List<U32>>) -> +List<U32>:
  match r:
    case Done{bs}:
      ok_bytes(bs)
    case Fail{_}:
      [29]

# W6-D (bsv-av1e.30) delimited BRC-16 Base58Check address subops 4-7:
#   4 encode:          [netcode, hash20]            -> address text
#   5 decode/requested:[netcode, address]           -> version||hash||script (46)
#   6 decode/detect:   [address]                    -> version||hash (21)
#   7 script->address: [netcode, script]            -> address text
# netcode 0=mainnet, 1=testnet. Integrator: fold with the consumer ABI docs.
def address_err(e: Address.AddressError) -> +List<U32>:
  match e:
    case Address.TooLong{}:
      [6]
    case Address.BadChecksum{}:
      [43]
    case Address.WrongVersion{}:
      [44]
    case Address.NetworkMismatch{}:
      [45]
    case Address.InvalidScript{}:
      [15]
    case Address.InvalidNetwork{}:
      [1]
    case _:
      [29]

def op_script.addr_text(r: Result<&2, &2, Address.AddressError, String>) -> +List<U32>:
  match r:
    case Done{s}:
      ok_bytes(HdProfile.codepoints(s))
    case Fail{e}:
      address_err(e)

def op_script.addr_encode(netr: Result<&2, &2, Address.AddressError, Address.Network>, +hash: +List<U32>) -> +List<U32>:
  match netr:
    case Done{net}:
      op_script.addr_text(Address.p2pkh_address(net, hash))
    case Fail{e}:
      address_err(e)

def op_script.addr_decode_req_result(r: Result<&2, &2, Address.AddressError, Address.DecodedAddress>) -> +List<U32>:
  match r:
    case Done{Address.DecodedAddress{net, Templates.Hash160{+bytes}}}:
      +script = Templates.p2pkh_lock_bytes(Templates.P2pkhLock{Templates.Hash160{bytes}})
      ok_bytes(List.append(&2, U32, [Address.version_byte(net)], List.append(&2, U32, bytes, script)))
    case Fail{e}:
      address_err(e)

def op_script.addr_decode_req(netr: Result<&2, &2, Address.AddressError, Address.Network>, +addr: +List<U32>) -> +List<U32>:
  match netr:
    case Done{net}:
      op_script.addr_decode_req_result(Address.decode_p2pkh_address_for_network(net, bytes_to_string(addr)))
    case Fail{e}:
      address_err(e)

def op_script.addr_decode_detect(r: Result<&2, &2, Address.AddressError, Address.DecodedAddress>) -> +List<U32>:
  match r:
    case Done{Address.DecodedAddress{net, Templates.Hash160{bytes}}}:
      ok_bytes(List.append(&2, U32, [Address.version_byte(net)], bytes))
    case Fail{e}:
      address_err(e)

def op_script.addr_script(netr: Result<&2, &2, Address.AddressError, Address.Network>, +script: +List<U32>) -> +List<U32>:
  match netr:
    case Done{net}:
      op_script.addr_text(Address.p2pkh_address_of_script(net, script))
    case Fail{e}:
      address_err(e)

def op_script.addr_two(s4: Bool, s5: Bool, s7: Bool, +netcode: U32, +payload: +List<U32>) -> +List<U32>:
  match s4 s5 s7:
    case True{} _ _:
      op_script.addr_encode(Address.network_of_code(netcode), payload)
    case _ True{} _:
      op_script.addr_decode_req(Address.network_of_code(netcode), payload)
    case _ _ True{}:
      op_script.addr_script(Address.network_of_code(netcode), payload)
    case _ _ _:
      [1]

def op_script.one(s0: Bool, s2: Bool, s3: Bool, s6: Bool, a: +List<U32>) -> +List<U32>:
  match s0 s2 s3 s6:
    case True{} _ _ _:
      op_script.lock(Templates.make_hash160(a))
    case _ True{} _ _:
      op_script.asm_enc(Asm.asm_encode(a))
    case _ _ True{} _:
      op_script.asm_dec(Asm.asm_decode(bytes_to_string(a)))
    case _ _ _ True{}:
      op_script.addr_decode_detect(Address.decode_p2pkh_address(bytes_to_string(a)))
    case _ _ _ _:
      [1]

def op_script.unlock_sel(is1: Bool, sh_type: U32, der_sig: +List<U32>, pub_sec: +List<U32>) -> +List<U32>:
  match is1:
    case True{}:
      op_script.unlock(sh_type, Der.der_parse(der_sig), Templates.make_sec_pubkey(pub_sec))
    case False{}:
      [1]

def op_script(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [[+subop], a]:
      op_script.one(U32.is_eq(subop, 0), U32.is_eq(subop, 2), U32.is_eq(subop, 3), U32.is_eq(subop, 6), a)
    case [[+subop], [+netcode], payload]:
      op_script.addr_two(U32.is_eq(subop, 4), U32.is_eq(subop, 5), U32.is_eq(subop, 7), netcode, payload)
    case [[+subop], [sh_type], der_sig, pub_sec]:
      op_script.unlock_sel(U32.is_eq(subop, 1), sh_type, der_sig, pub_sec)
    case _:
      [1]

# ==============================================================================
# OP 13: SIGHASH DIGEST (BIP-143 / FORKID)
# ==============================================================================

def map_sh_inputs(xs: +List<Tx.TxInBytes>) -> +List<Sighash.Input>:
  match xs:
    case Nil{}:
      []
    case Tx.TxInBytes{Outpoint.Outpoint{txid, vout}, _, seq} <> rest:
      Sighash.Input{txid, vout, seq} <> map_sh_inputs(rest)

def map_sh_outputs.join(msat: Maybe<U64.U64>, script: +List<U32>, mrest: Maybe<&2, +List<Sighash.Output>>) -> Maybe<&2, +List<Sighash.Output>>:
  match msat mrest:
    case Some{sat} Some{tail}:
      Some{Sighash.Output{sat, script} <> tail}
    case _ _:
      None{}

def map_sh_outputs(xs: +List<Tx.TxOutBytes>) -> Maybe<&2, +List<Sighash.Output>>:
  match xs:
    case Nil{}:
      Some{[]}
    case Tx.TxOutBytes{sat_bs, script} <> rest:
      map_sh_outputs.join(U64.from_le_bytes(sat_bs), script, map_sh_outputs(rest))

def op_sighash.res(r: Result<&2, &2, Sighash.SighashError, +List<U32>>) -> +List<U32>:
  match r:
    case Done{digest}:
      ok_bytes(digest)
    case Fail{_}:
      [1]

def op_sighash.outs(ver: U32, lock: U32, ins: +List<Tx.TxInBytes>, idx: U32, scope: U32, sat: U64.U64, subscript: +List<U32>, mouts: Maybe<&2, +List<Sighash.Output>>) -> +List<U32>:
  match mouts:
    case None{}:
      [1]
    case Some{sh_outs}:
      op_sighash.res(Sighash.sighash_digest(ver, lock, map_sh_inputs(ins), sh_outs, idx, subscript, sat, scope))

def op_sighash.tx(idx: U32, scope: U32, sat: U64.U64, subscript: +List<U32>, parsed: Result<&2, &2, Tx.TxWireError, Tx.TransactionBytes>) -> +List<U32>:
  match parsed:
    case Fail{e}:
      tx_wire_err(e)
    case Done{Tx.TransactionBytes{ver, ins, outs, lock}}:
      op_sighash.outs(ver, lock, ins, idx, scope, sat, subscript, map_sh_outputs(outs))

def op_sighash.checked(msat: Maybe<U64.U64>, sub_ok: Bool, idx: U32, scope: U32, subscript: +List<U32>, raw_tx: +List<U32>) -> +List<U32>:
  match msat sub_ok:
    case Some{sat} True{}:
      op_sighash.tx(idx, scope, sat, subscript, Tx.deserialize_checked(raw_tx))
    case _ _:
      [1]

def op_sighash(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [[i0, i1, i2, i3, s0, s1, s2, s3], sat_bs, +subscript, raw_tx]:
      op_sighash.checked(U64.from_le_bytes(sat_bs), Validated.bytes_ok(subscript), U64.reasm_word(i0, i1, i2, i3), U64.reasm_word(s0, s1, s2, s3), subscript, raw_tx)
    case _:
      [1]

# ==============================================================================
# OP 14: BUILD TX (BRC-221 deterministic coin selection + unsigned draft)
# ==============================================================================

type ParsedSources is Data:
  ParsedSources{sources: +List<TxBuilder.FundingInput>, rest: +List<+List<U32>>}

def parse_one_source.tail(txid: +List<U32>, after32: +List<U32>, lock: +List<U32>, grp: +List<U32>) -> Maybe<&2, TxBuilder.FundingInput>:
  match after32:
    case v0 <> v1 <> v2 <> v3 <> s0 <> s1 <> s2 <> s3 <> s4 <> s5 <> s6 <> s7 <> u0 <> u1 <> u2 <> u3 <> q0 <> q1 <> q2 <> q3 <> Nil{}:
      vout = U64.reasm_word(v0, v1, v2, v3)
      slo = U64.reasm_word(s0, s1, s2, s3)
      shi = U64.reasm_word(s4, s5, s6, s7)
      ulen = U64.reasm_word(u0, u1, u2, u3)
      seq = U64.reasm_word(q0, q1, q2, q3)
      Some{TxBuilder.FundingInput{Candidates.Cand{txid, vout, U64.U64{slo, shi}, grp}, lock, ulen, seq}}
    case _:
      None{}

def parse_one_source.go(ok: Bool, +meta: +List<U32>, lock: +List<U32>, grp: +List<U32>) -> Maybe<&2, TxBuilder.FundingInput>:
  match ok:
    case False{}:
      None{}
    case True{}:
      parse_one_source.tail(take_n(32n, meta), drop_n(32n, meta), lock, grp)

def parse_one_source(+meta: +List<U32>, lock: +List<U32>, grp: +List<U32>) -> Maybe<&2, TxBuilder.FundingInput>:
  parse_one_source.go(Validated.count_at_least(52n, meta) && Validated.rest_is_nil(Validated.drop_n(52n, meta)), meta, lock, grp)

def parse_sources.join(msrc: Maybe<&2, TxBuilder.FundingInput>, mrest: Maybe<&2, ParsedSources>) -> Maybe<&2, ParsedSources>:
  match msrc mrest:
    case Some{src} Some{ParsedSources{srcs, rest}}:
      Some{ParsedSources{src <> srcs, rest}}
    case _ _:
      None{}

def parse_sources(n: Nat, fields: +List<+List<U32>>) -> Maybe<&2, ParsedSources>:
  match n:
    case 0n:
      Some{ParsedSources{[], fields}}
    case 1n+k:
      match fields:
        case meta <> lock <> grp <> tail:
          parse_sources.join(parse_one_source(meta, lock, grp), parse_sources(k, tail))
        case _:
          None{}

def parse_recipients.join(msat: Maybe<U64.U64>, lock: +List<U32>, mrest: Maybe<&2, +List<TxBuilder.Recipient>>) -> Maybe<&2, +List<TxBuilder.Recipient>>:
  match msat mrest:
    case Some{sat} Some{rcps}:
      Some{TxBuilder.Recipient{sat, lock} <> rcps}
    case _ _:
      None{}

def parse_recipients(n: Nat, fields: +List<+List<U32>>) -> Maybe<&2, +List<TxBuilder.Recipient>>:
  match n:
    case 0n:
      match fields:
        case Nil{}:
          Some{[]}
        case _:
          None{}
    case 1n+k:
      match fields:
        case sat_bs <> lock <> tail:
          parse_recipients.join(U64.from_le_bytes(sat_bs), lock, parse_recipients(k, tail))
        case _:
          None{}

def op_build_tx.res(r: Result<&2, &2, TxBuilder.BuildError, TxBuilder.Draft>) -> +List<U32>:
  match r:
    case Done{TxBuilder.Draft{raw, _, in_tot, out_tot, fee, signed_size, change}}:
      h1 = List.append(&2, U32, U64.to_le_bytes(fee), U64.to_le_bytes(change))
      h2 = List.append(&2, U32, U64.to_le_bytes(in_tot), U64.to_le_bytes(out_tot))
      hdr = List.append(&2, U32, List.append(&2, U32, h1, h2), u32_le(signed_size))
      ok_bytes(List.append(&2, U32, hdr, Tx.serialize(raw)))
    case Fail{TxBuilder.SelectionFailed{_}}:
      [28]
    case Fail{TxBuilder.FundingLimit{}}:
      [28]
    case Fail{TxBuilder.UnfundedDistribution{}}:
      [28]
    case Fail{TxBuilder.SizeLimit{}}:
      [17]
    case Fail{_}:
      [1]

def op_build_tx.change(has_change: Bool, script: +List<U32>) -> Maybe<&2, +List<U32>>:
  match has_change:
    case True{}:
      Some{script}
    case False{}:
      None{}

def op_build_tx.required(count: Nat, sources: +List<TxBuilder.FundingInput>, rev: +List<TxBuilder.FundingInput>, secret: +List<U32>, outputs: +List<TxBuilder.Recipient>, policy: TxBuilder.BuildPolicy) -> +List<U32>:
  match count sources rev:
    case 0n _ Nil{}:
      [1]
    case 0n optional _:
      op_build_tx.res(TxBuilder.build_required(secret, List.reverse(&2, TxBuilder.FundingInput, rev), optional, outputs, policy))
    case 1n+n item <> rest _:
      op_build_tx.required(n, rest, item <> rev, secret, outputs, policy)
    case _ _ _:
      [1]

def op_build_tx.mode(mode: +List<U32>, policy: TxBuilder.BuildPolicy, secret: +List<U32>, sources: +List<TxBuilder.FundingInput>, outputs: +List<TxBuilder.Recipient>) -> +List<U32>:
  match mode:
    case Nil{}:
      op_build_tx.res(TxBuilder.build(secret, sources, outputs, policy))
    case [1]:
      op_build_tx.res(TxBuilder.distribute(TxBuilder.Sweep{}, sources, outputs, policy))
    case [2]:
      op_build_tx.res(TxBuilder.distribute(TxBuilder.Split{}, sources, outputs, policy))
    case [3]:
      op_build_tx.res(TxBuilder.distribute(TxBuilder.Consolidate{}, sources, outputs, policy))
    case [4, lo, hi]:
      op_build_tx.required(U32.to_nat(U64.reasm_word(lo, hi, 0, 0)), sources, [], secret, outputs, policy)
    case _:
      [1]

def op_build_tx.rcps(mode: +List<U32>, policy: TxBuilder.BuildPolicy, secret: +List<U32>, srcs: +List<TxBuilder.FundingInput>, mrcps: Maybe<&2, +List<TxBuilder.Recipient>>) -> +List<U32>:
  match mrcps:
    case None{}:
      [1]
    case Some{rcps}:
      op_build_tx.mode(mode, policy, secret, srcs, rcps)

def op_build_tx.srcs(mode: +List<U32>, policy: TxBuilder.BuildPolicy, secret: +List<U32>, n_rcp: Nat, msrcs: Maybe<&2, ParsedSources>) -> +List<U32>:
  match msrcs:
    case None{}:
      [1]
    case Some{ParsedSources{srcs, rest}}:
      op_build_tx.rcps(mode, policy, secret, srcs, parse_recipients(n_rcp, rest))

def op_build_tx.meta(meta: +List<U32>, secret: +List<U32>, change_script: +List<U32>, ns0: U32, ns1: U32, nr0: U32, nr1: U32, tail: +List<+List<U32>>) -> +List<U32>:
  match meta:
    case v0 <> v1 <> v2 <> v3 <> l0 <> l1 <> l2 <> l3 <> r0 <> r1 <> r2 <> r3 <> d0 <> d1 <> d2 <> d3 <> d4 <> d5 <> d6 <> d7 <> max_att <> has_chg <> mode:
      ver = U64.reasm_word(v0, v1, v2, v3)
      lock = U64.reasm_word(l0, l1, l2, l3)
      rate = U64.reasm_word(r0, r1, r2, r3)
      dlo = U64.reasm_word(d0, d1, d2, d3)
      dhi = U64.reasm_word(d4, d5, d6, d7)
      chg = op_build_tx.change(U32.is_eq(has_chg, 1), change_script)
      n_src = U32.to_nat(U64.reasm_word(ns0, ns1, 0, 0))
      n_rcp = U32.to_nat(U64.reasm_word(nr0, nr1, 0, 0))
      op_build_tx.srcs(mode, TxBuilder.BuildPolicy{ver, lock, rate, U64.U64{dlo, dhi}, chg, U32.to_nat(max_att)}, secret, n_rcp, parse_sources(n_src, tail))
    case _:
      [1]

def op_build_tx(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case meta <> secret <> change_script <> [ns0, ns1, nr0, nr1] <> tail:
      op_build_tx.meta(meta, secret, change_script, ns0, ns1, nr0, nr1, tail)
    case _:
      [1]

# ==============================================================================
# OP 16 & OP 17: Pure PoW Header-Chain Batch Verify & Fork Comparison (BRC-9)
# ==============================================================================

def header_chain_spv_err(e: Spv.SpvError) -> +List<U32>:
  match e:
    case Spv.Truncated{}:
      [3]
    case Spv.Trailing{}:
      [4]
    case Spv.MalformedHeader{}:
      [29]
    case Spv.InsufficientWork{}:
      [24]
    case _:
      [9]

def header_chain_err(e: HeaderChain.HeaderChainError) -> +List<U32>:
  match e:
    case HeaderChain.InvalidTip{}:
      [1]
    case HeaderChain.EmptyHeaders{}:
      [1]
    case HeaderChain.InvalidHeight{}:
      [17]
    case HeaderChain.WorkOverflow{}:
      [17]
    case HeaderChain.WorkUnderflow{}:
      [17]
    case HeaderChain.SpvError{se}:
      header_chain_spv_err(se)

def encode_chain_tip(tip: HeaderChain.ChainTip) -> +List<U32>:
  match tip:
    case HeaderChain.ChainTip{height, id, work}:
      List.append(&2, U32, U64.to_le_bytes(height), List.append(&2, U32, id, HeaderChain.u256_to_be_bytes(work)))

def op_hc_batch.res(r: Result<&2, &2, HeaderChain.HeaderChainError, HeaderChain.BatchResult>) -> +List<U32>:
  match r:
    case Fail{e}:
      header_chain_err(e)
    case Done{HeaderChain.BatchExtended{tip, added, batch_work}}:
      tail = List.append(&2, U32, U64.to_le_bytes(added), HeaderChain.u256_to_be_bytes(batch_work))
      ok_bytes(List.append(&2, U32, encode_chain_tip(tip), tail))

def op_hc_batch.go(mh: Maybe<U64.U64>, id: +List<U32>, mw: Maybe<HeaderChain.U256>, headers: +List<+List<U32>>) -> +List<U32>:
  match mh mw:
    case Some{h} Some{w}:
      op_hc_batch.res(HeaderChain.extend_tip_raw(HeaderChain.ChainTip{h, id, w}, headers))
    case _ _:
      [1]

def op_header_chain_verify_batch(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case height_bs <> id_bs <> work_bs <> headers:
      op_hc_batch.go(U64.from_le_bytes(height_bs), id_bs, HeaderChain.u256_from_be_bytes(work_bs), headers)
    case _:
      [1]

# OP 23: resume a mainnet difficulty batch from an authenticated state.
# State wire layout: 72-byte tip, version byte, epoch timestamp (LE), and
# newest-first records of timestamp (LE), nBits (LE), cumulative work (BE).
def mainnet_encode_samples(history: +List<Mainnet.Sample>) -> +List<U32>:
  match history:
    case Nil{}:
      []
    case Mainnet.Sample{time, bits, work} <> rest:
      row = List.append(&2, U32, u32_le(time), u32_le(bits))
      tail = List.append(&2, U32, HeaderChain.u256_to_be_bytes(work), mainnet_encode_samples(rest))
      List.append(&2, U32, row, tail)

def mainnet_result(result: Result<&2, &2, Mainnet.DifficultyError, Mainnet.State>) -> +List<U32>:
  match result:
    case Fail{Mainnet.InvalidDifficulty{}}:
      [39]
    case Fail{Mainnet.MissingHistory{}}:
      [29]
    case Fail{Mainnet.InvalidChain{error}}:
      header_chain_err(error)
    case Done{Mainnet.State{tip, epoch, history}}:
      data = List.append(&2, U32, u32_le(epoch), mainnet_encode_samples(history))
      ok_bytes(List.append(&2, U32, encode_chain_tip(tip), 1 <> data))

def mainnet_decode_sample(time: U32, bits: U32, work: Maybe<HeaderChain.U256>, tail: Maybe<&2, +List<Mainnet.Sample>>) -> Maybe<&2, +List<Mainnet.Sample>>:
  match work tail:
    case Some{total} Some{rest}:
      Some{Mainnet.Sample{time, bits, total} <> rest}
    case _ _:
      None{}

def mainnet_decode_samples(n: Nat, bytes: +List<U32>) -> Maybe<&2, +List<Mainnet.Sample>>:
  match n:
    case 0n:
      match bytes:
        case Nil{}:
          Some{[]}
        case _:
          None{}
    case 1n+k:
      match bytes:
        case t0 <> t1 <> t2 <> t3 <> b0 <> b1 <> b2 <> b3 <> +tail:
          time = U64.reasm_word(t0, t1, t2, t3)
          bits = U64.reasm_word(b0, b1, b2, b3)
          work = HeaderChain.u256_from_be_bytes(List.take(&2, U32, tail, 32n))
          mainnet_decode_sample(time, bits, work, mainnet_decode_samples(k, List.drop(&2, U32, tail, 32n)))
        case _:
          None{}

def mainnet_samples_count(saturated: Bool, lo: U32) -> Nat:
  match saturated:
    case True{}:
      147n
    case False{}:
      U32.to_nat((lo + 1 : U32))

def mainnet_count(height: U64.U64) -> Nat:
  match height:
    case U64.U64{+lo, hi}:
      mainnet_samples_count(U32.is_lt(0, hi) || U32.is_le(146, lo), lo)

def mainnet_history_ok(state: Mainnet.State, headers: +List<+List<U32>>, matches: Bool) -> +List<U32>:
  match matches:
    case False{}:
      [29]
    case True{}:
      mainnet_result(Mainnet.extend_batch(state, headers))

def mainnet_decoded_history(+tip: HeaderChain.ChainTip, epoch: U32, history: Maybe<&2, +List<Mainnet.Sample>>, headers: +List<+List<U32>>) -> +List<U32>:
  match history:
    case Some{Mainnet.Sample{time, bits, +work} <> tail}:
      same = HeaderChain.eq_u256(work, HeaderChain.tip_work(tip))
      mainnet_history_ok(Mainnet.State{tip, epoch, Mainnet.Sample{time, bits, work} <> tail}, headers, same)
    case _:
      [29]

def mainnet_decode_epoch(tip: HeaderChain.ChainTip, count: Nat, suffix: +List<U32>, headers: +List<+List<U32>>) -> +List<U32>:
  match suffix:
    case 1 <> e0 <> e1 <> e2 <> e3 <> tail:
      mainnet_decoded_history(tip, U64.reasm_word(e0, e1, e2, e3), mainnet_decode_samples(count, tail), headers)
    case _:
      [29]

def mainnet_decode_tip(height: Maybe<U64.U64>, id: +List<U32>, work: Maybe<HeaderChain.U256>, suffix: +List<U32>, headers: +List<+List<U32>>) -> +List<U32>:
  match height work:
    case Some{+h} Some{total}:
      mainnet_decode_epoch(HeaderChain.ChainTip{h, id, total}, mainnet_count(h), suffix, headers)
    case _ _:
      [29]

def mainnet_from_state(+bytes: +List<U32>, headers: +List<+List<U32>>) -> +List<U32>:
  match bytes:
    case Nil{}:
      mainnet_result(Mainnet.extend_batch(Mainnet.genesis(), headers))
    case _:
      mainnet_decode_tip(U64.from_le_bytes(List.take(&2, U32, bytes, 8n)), List.take(&2, U32, List.drop(&2, U32, bytes, 8n), 32n), HeaderChain.u256_from_be_bytes(List.take(&2, U32, List.drop(&2, U32, bytes, 40n), 32n)), List.drop(&2, U32, bytes, 72n), headers)

def op_mainnet_difficulty(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case state <> headers:
      mainnet_from_state(state, headers)
    case _:
      [1]

type SplitHeaders is Data:
  SplitHeaders{taken: +List<+List<U32>>, rest: +List<+List<U32>>}

def rev_header_list.go(xs: +List<+List<U32>>, acc: +List<+List<U32>>) -> +List<+List<U32>>:
  match xs:
    case Nil{}:
      acc
    case h <> t:
      rev_header_list.go(t, h <> acc)

def split_headers.go(n: Nat, xs: +List<+List<U32>>, acc: +List<+List<U32>>) -> Maybe<&2, SplitHeaders>:
  match n:
    case 0n:
      Some{SplitHeaders{rev_header_list.go(acc, []), xs}}
    case 1n+k:
      match xs:
        case Nil{}:
          None{}
        case h <> t:
          split_headers.go(k, t, h <> acc)

def split_headers(n: Nat, xs: +List<+List<U32>>) -> Maybe<&2, SplitHeaders>:
  split_headers.go(n, xs, [])

def op_hc_fork.res(r: Result<&2, &2, HeaderChain.HeaderChainError, HeaderChain.ForkDecision>) -> +List<U32>:
  match r:
    case Fail{e}:
      header_chain_err(e)
    case Done{HeaderChain.KeepCurrent{cur_tip, cand_tip}}:
      ok_bytes(0 <> List.append(&2, U32, encode_chain_tip(cur_tip), encode_chain_tip(cand_tip)))
    case Done{HeaderChain.ReorgTo{anc_h, detached, new_tip}}:
      meta = List.append(&2, U32, U64.to_le_bytes(anc_h), U64.to_le_bytes(detached))
      ok_bytes(1 <> List.append(&2, U32, meta, encode_chain_tip(new_tip)))

def op_hc_fork.cand(anc: HeaderChain.ChainTip, cur_hs: +List<+List<U32>>, mcand: Maybe<&2, SplitHeaders>) -> +List<U32>:
  match mcand:
    case Some{SplitHeaders{cand_hs, Nil{}}}:
      op_hc_fork.res(HeaderChain.compare_fork_raw(anc, cur_hs, cand_hs))
    case _:
      [1]

def op_hc_fork.cur(anc: HeaderChain.ChainTip, n_cand: Nat, mcur: Maybe<&2, SplitHeaders>) -> +List<U32>:
  match mcur:
    case Some{SplitHeaders{cur_hs, rest}}:
      op_hc_fork.cand(anc, cur_hs, split_headers(n_cand, rest))
    case None{}:
      [1]

def op_hc_fork.go(mh: Maybe<U64.U64>, id: +List<U32>, mw: Maybe<HeaderChain.U256>, n_cur: Nat, n_cand: Nat, tail: +List<+List<U32>>) -> +List<U32>:
  match mh mw:
    case Some{h} Some{w}:
      op_hc_fork.cur(HeaderChain.ChainTip{h, id, w}, n_cand, split_headers(n_cur, tail))
    case _ _:
      [1]

def op_header_chain_compare_fork(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case height_bs <> id_bs <> work_bs <> [c0, c1, k0, k1] <> tail:
      n_cur = U32.to_nat(U64.reasm_word(c0, c1, 0, 0))
      n_cand = U32.to_nat(U64.reasm_word(k0, k1, 0, 0))
      op_hc_fork.go(U64.from_le_bytes(height_bs), id_bs, HeaderChain.u256_from_be_bytes(work_bs), n_cur, n_cand, tail)
    case _:
      [1]

# ==============================================================================
# Tagged dispatcher (op = 3..17)
# ==============================================================================

def op_verify_spv(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case bytes <> meta <> base <> anchor <> anchor_id <> fee <> height <> mtp <> headers:
      spv_fields(bytes, meta, U64.from_le_bytes(base), U64.from_le_bytes(anchor), anchor_id, U64.from_le_bytes(fee), U64.from_le_bytes(height), U64.from_le_bytes(mtp), headers)
    case _:
      [1]

def op_spv_at_heights.view(records: Maybe<&2, +List<Spv.CanonicalHeader>>, atomic: Bool, bytes: +List<U32>, policy: Package.PackagePolicy) -> +List<U32>:
  match records:
    case None{}:
      [9]
    case Some{entries}:
      spv_view(atomic, bytes, Spv.canonical_view(entries), policy)

def op_spv_at_heights.fields(meta: +List<U32>, fee: Maybe<U64.U64>, height: Maybe<U64.U64>, mtp: Maybe<U64.U64>, bytes: +List<U32>, entries: +List<+List<U32>>) -> +List<U32>:
  match meta fee height mtp:
    case [mode, has_finality, flags, budget_lo, budget_hi] Some{min_fee} Some{final_height} Some{final_mtp}:
      budget = U32.to_nat(U64.reasm_word(budget_lo, budget_hi, 0, 0))
      policy = Verify.spv_spend_policy(flags, budget, min_fee, U32.is_eq(has_finality, 1), final_height, final_mtp)
      op_spv_at_heights.view(Canonical.canonical_records(entries), U32.is_eq(mode, 1), bytes, policy)
    case _ _ _ _:
      [1]

def op_spv_at_heights(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case bytes <> meta <> fee <> height <> mtp <> records:
      op_spv_at_heights.fields(meta, U64.from_le_bytes(fee), U64.from_le_bytes(height), U64.from_le_bytes(mtp), bytes, records)
    case _:
      [1]

def encode_proof_heights(heights: +List<U64.U64>) -> +List<U32>:
  match heights:
    case Nil{}:
      []
    case h <> rest:
      List.append(&2, U32, U64.to_le_bytes(h), encode_proof_heights(rest))

def op_beef_heights.result(result: Result<&2, &2, Package.PackageError, +List<U64.U64>>) -> +List<U32>:
  match result:
    case Done{heights}:
      ok_bytes(encode_proof_heights(heights))
    case Fail{error}:
      receipt_error(error)

def op_beef_heights(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [bytes]:
      op_beef_heights.result(Package.required_header_heights(bytes))
    case _:
      [1]

def beef_v1_to_v2(parsed: Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV1>) -> Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV2>:
  match parsed:
    case Done{v1}:
      Done{Graph.project_v1(v1)}
    case Fail{error}:
      Fail{error}

def read_bare_beef(+bytes: +List<U32>) -> Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV2>:
  match bytes:
    case Con{1, Con{0, Con{190, Con{239, _}}}}:
      beef_v1_to_v2(BeefWire.deserialize_checked(bytes))
    case _:
      BeefWire.deserialize_v2_checked(bytes)

# The result length is a structural byte count. Stop at the ABI's reply limit.
def beef_reply_fits(bytes: +List<U32>, +remaining: U32, empty: Bool) -> Bool:
  match bytes empty:
    case Nil{} _:
      True{}
    case _ True{}:
      False{}
    case _ <> tail False{}:
      +next = U32.sub(remaining, 1)
      beef_reply_fits(tail, next, U32.is_eq(next, 0))

def beef_reply.checked(fits: Bool, bytes: +List<U32>) -> +List<U32>:
  match fits:
    case True{}:
      ok_bytes(bytes)
    case False{}:
      [17]

def beef_reply(+bytes: +List<U32>) -> +List<U32>:
  beef_reply.checked(beef_reply_fits(bytes, 65024, False{}), bytes)

def beef_reply_checked(r: Result<&2, &2, BeefWire.BeefWireError, +List<U32>>) -> +List<U32>:
  match r:
    case Done{+bs}:
      beef_reply(bs)
    case Fail{_}:
      [9]

def op_beef_merge.result(result: Result<&2, &2, BeefOps.MergeError, BeefWire.BeefV2>) -> +List<U32>:
  match result:
    case Done{beef}:
      beef_reply_checked(BeefWire.serialize_v2(beef))
    case Fail{_}:
      [9]

def op_beef_merge.combine(left: Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV2>, right: Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV2>) -> +List<U32>:
  match left right:
    case Done{a} Done{b}:
      op_beef_merge.result(BeefOps.merge_components(a, b))
    case _ _:
      [9]

def op_beef_merge(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [left, right]:
      op_beef_merge.combine(read_bare_beef(left), read_bare_beef(right))
    case _:
      [1]

def atomic_decode_reply(+subject: +List<U32>, r: Result<&2, &2, BeefWire.BeefWireError, +List<U32>>) -> +List<U32>:
  match r:
    case Done{+bs}:
      beef_reply(List.append(&2, U32, subject, bs))
    case Fail{_}:
      [9]

def op_atomic_decode.result(parsed: Result<&2, &2, Atomic.AtomicError, Atomic.AtomicParts>) -> +List<U32>:
  match parsed:
    case Done{Atomic.AtomicParts{subject, beef}}:
      atomic_decode_reply(subject, BeefWire.serialize_v2(beef))
    case Fail{_}:
      [9]

def op_atomic_decode(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [bytes]:
      op_atomic_decode.result(Atomic.atomic_parse(bytes))
    case _:
      [1]

def atomic_encode_reply(r: Result<&2, &2, Atomic.AtomicError, +List<U32>>) -> +List<U32>:
  match r:
    case Done{+bs}:
      beef_reply(bs)
    case Fail{_}:
      [9]

def op_atomic_encode.result(subject: +List<U32>, parsed: Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV2>) -> +List<U32>:
  match parsed:
    case Done{beef}:
      atomic_encode_reply(Atomic.atomic_serialize(subject, beef))
    case Fail{_}:
      [9]

def op_atomic_encode(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [subject, bare]:
      op_atomic_encode.result(subject, read_bare_beef(bare))
    case _:
      [1]

def dispatch_op.beef(b18: Bool, b19: Bool, b20: Bool, b21: Bool, b22: Bool, args: +List<+List<U32>>) -> +List<U32>:
  match b18 b19 b20 b21 b22:
    case True{} _ _ _ _:
      op_spv_at_heights(args)
    case _ True{} _ _ _:
      op_beef_heights(args)
    case _ _ True{} _ _:
      op_beef_merge(args)
    case _ _ _ True{} _:
      op_atomic_decode(args)
    case _ _ _ _ True{}:
      op_atomic_encode(args)
    case _ _ _ _ _:
      [7]

def dispatch_op.ext(b16: Bool, b17: Bool, +op: U32, args: +List<+List<U32>>) -> +List<U32>:
  match b16 b17:
    case True{} _:
      op_header_chain_verify_batch(args)
    case _ True{}:
      op_header_chain_compare_fork(args)
    case _ _:
      dispatch_op.beef(U32.is_eq(op, 18), U32.is_eq(op, 19), U32.is_eq(op, 20), U32.is_eq(op, 21), U32.is_eq(op, 22), args)

def dispatch_op.hi(b9: Bool, b10: Bool, b11: Bool, b12: Bool, b13: Bool, b14: Bool, b15: Bool, +op: U32, args: +List<+List<U32>>) -> +List<U32>:
  match b9 b10 b11 b12 b13 b14 b15:
    case True{} _ _ _ _ _ _:
      op_gcm_enc(args)
    case _ True{} _ _ _ _ _:
      op_gcm_dec(args)
    case _ _ True{} _ _ _ _:
      op_hd(args)
    case _ _ _ True{} _ _ _:
      op_script(args)
    case _ _ _ _ True{} _ _:
      op_sighash(args)
    case _ _ _ _ _ True{} _:
      op_build_tx(args)
    case _ _ _ _ _ _ True{}:
      op_verify_spv(args)
    case _ _ _ _ _ _ _:
      dispatch_op.ext(U32.is_eq(op, 16), U32.is_eq(op, 17), op, args)

def dispatch_op.lo(b3: Bool, b4: Bool, b5: Bool, b6: Bool, b7: Bool, b8: Bool, +op: U32, args: +List<+List<U32>>) -> +List<U32>:
  match b3 b4 b5 b6 b7 b8:
    case True{} _ _ _ _ _:
      op_hash(args)
    case _ True{} _ _ _ _:
      op_pubkey(args)
    case _ _ True{} _ _ _:
      op_ecdsa_sign(args)
    case _ _ _ True{} _ _:
      op_ecdsa_verify(args)
    case _ _ _ _ True{} _:
      op_brc42(args)
    case _ _ _ _ _ True{}:
      op_hmac(args)
    case _ _ _ _ _ _:
      dispatch_op.hi(U32.is_eq(op, 9), U32.is_eq(op, 10), U32.is_eq(op, 11), U32.is_eq(op, 12), U32.is_eq(op, 13), U32.is_eq(op, 14), U32.is_eq(op, 15), op, args)

def encode_input_outpoints(inputs: +List<Tx.TxInBytes>) -> +List<U32>:
  match inputs:
    case Nil{}:
      []
    case Tx.TxInBytes{Outpoint.Outpoint{id, vout}, _, _} <> rest:
      List.append(&2, U32, id, List.append(&2, U32, u32_le(vout), encode_input_outpoints(rest)))

def op_tx_input_outpoints.result(parsed: Result<&2, &2, Tx.TxWireError, Tx.TransactionBytes>) -> +List<U32>:
  match parsed:
    case Done{Tx.TransactionBytes{_, inputs, _, _}}:
      ok_bytes(encode_input_outpoints(inputs))
    case Fail{_}:
      [29]

def op_tx_input_outpoints(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [raw]:
      op_tx_input_outpoints.result(Tx.deserialize_checked(raw))
    case _:
      [1]

def source_request.join(id: +List<U32>, tail: +List<U32>, rest: Maybe<&2, +List<Tx.TxInBytes>>) -> Maybe<&2, +List<Tx.TxInBytes>>:
  match tail rest:
    case [lo, b1, b2, hi] Some{inputs}:
      Some{Tx.TxInBytes{Outpoint.Outpoint{id, U64.reasm_word(lo, b1, b2, hi)}, [], 0} <> inputs}
    case _ _:
      None{}

def source_request(n: Nat, +data: +List<U32>) -> Maybe<&2, +List<Tx.TxInBytes>>:
  match n:
    case 0n:
      Some{[]}
    case 1n+rest:
      source_request.join(take_n(32n, data), take_n(4n, drop_n(32n, data)), source_request(rest, drop_n(36n, data)))

def encode_source_outputs(outputs: +List<Tx.TxOutBytes>) -> +List<U32>:
  match outputs:
    case Nil{}:
      []
    case Tx.TxOutBytes{amount, +script} <> rest:
      size = U32.from_nat(List.length(&2, U32, script))
      List.append(&2, U32, amount, List.append(&2, U32, u32_le(size), List.append(&2, U32, script, encode_source_outputs(rest))))

def op_source_outputs.result(result: Result<&2, &2, Value.TxValueError, +List<Tx.TxOutBytes>>) -> +List<U32>:
  match result:
    case Done{outputs}:
      beef_reply(encode_source_outputs(outputs))
    case Fail{_}:
      [16]

def op_source_outputs.resolve(beef: Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV2>, inputs: Maybe<&2, +List<Tx.TxInBytes>>) -> +List<U32>:
  match beef inputs:
    case Done{package} Some{rows}:
      op_source_outputs.result(Value.resolve_inputs(rows, BeefOps.sources(package)))
    case Fail{_} _:
      [9]
    case _ _:
      [1]

def op_source_outputs.size(ok: Bool, len: U32, beef: +List<U32>, points: +List<U32>) -> +List<U32>:
  match ok:
    case False{}:
      [1]
    case True{}:
      op_source_outputs.resolve(read_bare_beef(beef), source_request(U32.to_nat(U32.div(len, 36)), points))

def op_source_outputs(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [beef, +points]:
      +len = U32.from_nat(List.length(&2, U32, points))
      op_source_outputs.size(U32.is_gt(len, 0) && U32.is_le(len, 2304) && U32.is_eq(U32.mod(len, 36), 0), len, beef, points)
    case _:
      [1]

# ==============================================================================
# OP 27 & OP 28: BRC-36 Portable Binary/JSON Record Codec & Verified Output
# ==============================================================================

def brc36_str_to_ascii(+s: String) -> +List<U32>:
  match s:
    case SNil{}: []
    case SCon{Chr{c}, t}: c <> brc36_str_to_ascii(t)

def brc36_ascii_to_str(+bs: +List<U32>) -> String:
  match bs:
    case Nil{}: SNil{}
    case b <> t: SCon{Chr{b}, brc36_ascii_to_str(t)}

def brc36_evidence_err(e: OutpointMeta.OutpointEvidenceError) -> +List<U32>:
  match e:
    case OutpointMeta.OutpointEvidenceBadClaim{}: [29]
    case OutpointMeta.OutpointEvidenceBadBytes{}: [29]
    case OutpointMeta.OutpointEvidenceWrongSubject{}: [9]
    case OutpointMeta.OutpointEvidenceMissingOutput{}: [8]
    case OutpointMeta.OutpointEvidenceWrongSatoshis{}: [41]
    case OutpointMeta.OutpointEvidenceWrongScript{}: [40]
    case OutpointMeta.OutpointEvidencePackage{pe}: receipt_error(pe)

def brc36_pack_script(sc: Maybe<&2, +List<U32>>) -> +List<U32>:
  match sc:
    case None{}: [0, 0, 0, 0, 0]
    case Some{+bs}:
      List.append(&2, U32, [1], List.append(&2, U32, u32_le(U32.from_nat(List.length(&2, U32, bs))), bs))

def brc36_pack_record(rec: OutpointMeta.Brc36Record) -> +List<U32>:
  match rec:
    case OutpointMeta.Brc36Record{Outpoint.Outpoint{txid, vout}, sats, sc, +tx}:
      tail = List.append(&2, U32, u32_le(U32.from_nat(List.length(&2, U32, tx))), tx)
      mid = List.append(&2, U32, brc36_pack_script(sc), tail)
      head = List.append(&2, U32, txid, List.append(&2, U32, u32_le(vout), U64.to_le_bytes(sats)))
      ok_bytes(List.append(&2, U32, head, mid))

def brc36_codec_bin_res(r: Result<&2, &2, OutpointMeta.OutpointEvidenceError, +List<U32>>) -> +List<U32>:
  match r:
    case Fail{e}: brc36_evidence_err(e)
    case Done{bs}: ok_bytes(bs)

def brc36_codec_json_res(r: Result<&2, &2, OutpointMeta.OutpointEvidenceError, String>) -> +List<U32>:
  match r:
    case Fail{e}: brc36_evidence_err(e)
    case Done{s}: ok_bytes(brc36_str_to_ascii(s))

def brc36_codec_dec_res(r: Result<&2, &2, OutpointMeta.OutpointEvidenceError, OutpointMeta.Brc36Record>) -> +List<U32>:
  match r:
    case Fail{e}: brc36_evidence_err(e)
    case Done{rec}: brc36_pack_record(rec)

def brc36_make_record_dispatch(is_json: Bool, is0: Bool, is1: Bool, txid: +List<U32>, vout: U32, sats: U64.U64, sc: +List<U32>, tx: +List<U32>) -> +List<U32>:
  match is_json is0 is1:
    case False{} True{} _:
      brc36_codec_bin_res(OutpointMeta.brc36_encode_binary(OutpointMeta.Brc36Record{Outpoint.Outpoint{txid, vout}, sats, None{}, tx}))
    case True{} True{} _:
      brc36_codec_json_res(OutpointMeta.brc36_encode_json(OutpointMeta.Brc36Record{Outpoint.Outpoint{txid, vout}, sats, None{}, tx}))
    case False{} False{} True{}:
      brc36_codec_bin_res(OutpointMeta.brc36_encode_binary(OutpointMeta.Brc36Record{Outpoint.Outpoint{txid, vout}, sats, Some{sc}, tx}))
    case True{} False{} True{}:
      brc36_codec_json_res(OutpointMeta.brc36_encode_json(OutpointMeta.Brc36Record{Outpoint.Outpoint{txid, vout}, sats, Some{sc}, tx}))
    case _ _ _:
      [1]

def brc36_make_record_hs(is_json: Bool, +hs: U32, txid: +List<U32>, vout: U32, sats: U64.U64, sc: +List<U32>, tx: +List<U32>) -> +List<U32>:
  brc36_make_record_dispatch(is_json, U32.is_eq(hs, 0), U32.is_eq(hs, 1), txid, vout, sats, sc, tx)

def brc36_make_record_sats(is_json: Bool, txid: +List<U32>, vout: U32, sats_m: Maybe<U64.U64>, has_sc: +List<U32>, sc: +List<U32>, tx: +List<U32>) -> +List<U32>:
  match sats_m:
    case Some{sats}:
      match has_sc:
        case [hs]:
          brc36_make_record_hs(is_json, hs, txid, vout, sats, sc, tx)
        case _:
          [1]
    case None{}:
      [1]

def brc36_make_record(is_json: Bool, txid: +List<U32>, vout_bs: +List<U32>, sats_m: Maybe<U64.U64>, has_sc: +List<U32>, sc: +List<U32>, tx: +List<U32>) -> +List<U32>:
  match vout_bs:
    case [v0, v1, v2, v3]:
      brc36_make_record_sats(is_json, txid, U64.reasm_word(v0, v1, v2, v3), sats_m, has_sc, sc, tx)
    case _:
      [1]

def brc36_decode_json_checked(ok: Bool, bs: +List<U32>) -> +List<U32>:
  match ok:
    case False{}: [29]
    case True{}: brc36_codec_dec_res(OutpointMeta.brc36_decode_json(brc36_ascii_to_str(bs)))

def op_brc36_codec_enc(is0: Bool, is2: Bool, txid: +List<U32>, vout_bs: +List<U32>, sats_bs: +List<U32>, has_sc: +List<U32>, sc: +List<U32>, tx: +List<U32>) -> +List<U32>:
  match is0 is2:
    case True{} _:
      brc36_make_record(False{}, txid, vout_bs, U64.from_le_bytes(sats_bs), has_sc, sc, tx)
    case False{} True{}:
      brc36_make_record(True{}, txid, vout_bs, U64.from_le_bytes(sats_bs), has_sc, sc, tx)
    case False{} False{}:
      [1]

def op_brc36_codec_enc_sub(+sub: U32, txid: +List<U32>, vout_bs: +List<U32>, sats_bs: +List<U32>, has_sc: +List<U32>, sc: +List<U32>, tx: +List<U32>) -> +List<U32>:
  op_brc36_codec_enc(U32.is_eq(sub, 0), U32.is_eq(sub, 2), txid, vout_bs, sats_bs, has_sc, sc, tx)

def op_brc36_codec_dec(is1: Bool, is3: Bool, +payload: +List<U32>) -> +List<U32>:
  match is1 is3:
    case True{} _:
      brc36_codec_dec_res(OutpointMeta.brc36_decode_binary(payload))
    case False{} True{}:
      brc36_decode_json_checked(Validated.bytes_ok(payload), payload)
    case False{} False{}:
      [1]

def op_brc36_codec_dec_sub(+sub: U32, payload: +List<U32>) -> +List<U32>:
  op_brc36_codec_dec(U32.is_eq(sub, 1), U32.is_eq(sub, 3), payload)

def op_brc36_codec(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [[sub], txid, vout_bs, sats_bs, has_sc, sc, tx]:
      op_brc36_codec_enc_sub(sub, txid, vout_bs, sats_bs, has_sc, sc, tx)
    case [[sub], payload]:
      op_brc36_codec_dec_sub(sub, payload)
    case _:
      [1]

def brc36_verify_res(r: Result<&2, &2, OutpointMeta.OutpointEvidenceError, OutpointMeta.VerifiedOutpoint>) -> +List<U32>:
  match r:
    case Fail{e}: brc36_evidence_err(e)
    case Done{OutpointMeta.VerifiedOutpoint{Outpoint.Outpoint{txid, vout}, sats, sc}}:
      ok_bytes(List.append(&2, U32, txid, List.append(&2, U32, u32_le(vout), List.append(&2, U32, U64.to_le_bytes(sats), sc))))

def brc36_verify_json_checked(ok: Bool, payload: +List<U32>, chain: Spv.ChainView, policy: Package.PackagePolicy) -> +List<U32>:
  match ok:
    case False{}: [29]
    case True{}: brc36_verify_res(OutpointMeta.verify_brc36_json(brc36_ascii_to_str(payload), chain, policy))

def brc36_verify_view(is0: Bool, is1: Bool, +payload: +List<U32>, view: Maybe<Spv.ChainView>, policy: Package.PackagePolicy) -> +List<U32>:
  match is0 is1 view:
    case _ _ None{}: [9]
    case True{} _ Some{chain}:
      brc36_verify_res(OutpointMeta.verify_brc36_binary(payload, chain, policy))
    case False{} True{} Some{chain}:
      brc36_verify_json_checked(Validated.bytes_ok(payload), payload, chain, policy)
    case _ _ _: [1]

def brc36_verify_fmt(+f: U32, payload: +List<U32>, view: Maybe<Spv.ChainView>, policy: Package.PackagePolicy) -> +List<U32>:
  brc36_verify_view(U32.is_eq(f, 0), U32.is_eq(f, 1), payload, view, policy)

def brc36_verify_opts(f: U32, has_anchor: U32, has_finality: U32, flags: U32, budget_lo: U32, budget_hi: U32, payload: +List<U32>, base: Maybe<U64.U64>, anchor: Maybe<U64.U64>, anchor_id: +List<U32>, fee: Maybe<U64.U64>, height: Maybe<U64.U64>, mtp: Maybe<U64.U64>, headers: +List<+List<U32>>) -> +List<U32>:
  match base anchor fee height mtp:
    case Some{base_v} Some{anchor_v} Some{min_fee} Some{final_h} Some{final_mtp}:
      budget = U32.to_nat(U64.reasm_word(budget_lo, budget_hi, 0, 0))
      policy = Verify.spv_spend_policy(flags, budget, min_fee, U32.is_eq(has_finality, 1), final_h, final_mtp)
      view = Verify.wrap_view(U32.is_eq(has_anchor, 1), base_v, anchor_v, anchor_id, headers)
      brc36_verify_fmt(f, payload, view, policy)
    case _ _ _ _ _:
      [1]

def brc36_verify_meta(f: U32, payload: +List<U32>, meta: +List<U32>, base: Maybe<U64.U64>, anchor: Maybe<U64.U64>, anchor_id: +List<U32>, fee: Maybe<U64.U64>, height: Maybe<U64.U64>, mtp: Maybe<U64.U64>, headers: +List<+List<U32>>) -> +List<U32>:
  match meta:
    case [_, has_anchor, has_finality, flags, budget_lo, budget_hi]:
      brc36_verify_opts(f, has_anchor, has_finality, flags, budget_lo, budget_hi, payload, base, anchor, anchor_id, fee, height, mtp, headers)
    case _:
      [1]

def brc36_verify_fields(fmt: +List<U32>, payload: +List<U32>, meta: +List<U32>, base: Maybe<U64.U64>, anchor: Maybe<U64.U64>, anchor_id: +List<U32>, fee: Maybe<U64.U64>, height: Maybe<U64.U64>, mtp: Maybe<U64.U64>, headers: +List<+List<U32>>) -> +List<U32>:
  match fmt:
    case [f]:
      brc36_verify_meta(f, payload, meta, base, anchor, anchor_id, fee, height, mtp, headers)
    case _:
      [1]

def op_brc36_verify(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case fmt <> payload <> meta <> base <> anchor <> anchor_id <> fee <> height <> mtp <> headers:
      brc36_verify_fields(fmt, payload, meta, U64.from_le_bytes(base), U64.from_le_bytes(anchor), anchor_id, U64.from_le_bytes(fee), U64.from_le_bytes(height), U64.from_le_bytes(mtp), headers)
    case _:
      [1]

def tsc_wire_err(e: TscWire.TscWireError) -> +List<U32>:
  match e:
    case TscWire.Truncated{}: [3]
    case TscWire.Trailing{}: [4]
    case TscWire.NonMinimal{}: [5]
    case TscWire.TooLong{}: [6]
    case TscWire.UnsupportedFlag{}: [7]
    case TscWire.UnsupportedNodeType{}: [7]
    case TscWire.Unsupported{}: [7]
    case TscWire.HeightMismatch{}: [9]
    case TscWire.EmptyPath{}: [29]
    case TscWire.ValidateFailed{}: [29]

def tsc_verify_err(e: TscWire.TscVerifyError) -> +List<U32>:
  match e:
    case TscWire.TscWireErr{we}: tsc_wire_err(we)
    case TscWire.TscDeprecatedTarget{}: [7]
    case TscWire.TscSubjectMismatch{}: [9]
    case TscWire.TscHeightMismatch{}: [9]
    case TscWire.TscTargetMismatch{}: [9]
    case TscWire.TscRootMismatch{}: [9]
    case TscWire.TscChainError{_}: [9]
    case TscWire.TscUnknownChainContext{}: [16]
    case TscWire.TscUntrustedChainView{}: [10]

def tsc_verify_res(r: Result<&2, &2, TscWire.TscVerifyError, TscWire.TscVerified>) -> +List<U32>:
  match r:
    case Fail{e}: tsc_verify_err(e)
    case Done{TscWire.TscVerified{height, bh, txid, mr}}:
      ok_bytes(List.append(&2, U32, U64.to_le_bytes(height),
        List.append(&2, U32, bh, List.append(&2, U32, txid, mr))))

def tsc_verify_run(proof: +List<U32>, exp: Maybe<&2, +List<U32>>, entries: Maybe<&2, +List<Spv.CanonicalHeader>>, pol: TscWire.TscVerifyPolicy) -> +List<U32>:
  match entries:
    case None{}: [9]
    case Some{rows}:
      tsc_verify_res(TscWire.verify_tsc_bytes_canonical(proof, exp, rows, pol))

def tsc_verify_opt_tx.chk(ok: Bool, tx_bs: +List<U32>) -> Maybe<&2, Maybe<&2, +List<U32>>>:
  match ok:
    case True{}: Some{Some{tx_bs}}
    case False{}: None{}

def tsc_verify_opt_tx(has_tx: Bool, +tx_bs: +List<U32>) -> Maybe<&2, Maybe<&2, +List<U32>>>:
  match has_tx:
    case False{}:
      match tx_bs:
        case Nil{}: Some{None{}}
        case _: None{}
    case True{}:
      tsc_verify_opt_tx.chk(Validated.exactly_32(tx_bs), tx_bs)

def tsc_verify_opt_h.chk(mh: Maybe<U64.U64>) -> Maybe<&2, Maybe<&2, U64.U64>>:
  match mh:
    case Some{h}: Some{Some{h}}
    case None{}: None{}

def tsc_verify_opt_h(has_h: Bool, +h_bs: +List<U32>) -> Maybe<&2, Maybe<&2, U64.U64>>:
  match has_h:
    case False{}:
      match h_bs:
        case Nil{}: Some{None{}}
        case _: None{}
    case True{}:
      tsc_verify_opt_h.chk(U64.from_le_bytes(h_bs))

def tsc_verify_parsed(proof: +List<U32>, allow_legacy: Bool, check_pow: Bool, mh: Maybe<&2, Maybe<&2, U64.U64>>, mtx: Maybe<&2, Maybe<&2, +List<U32>>>, records: +List<+List<U32>>) -> +List<U32>:
  match mh mtx:
    case Some{claimed} Some{exp}:
      tsc_verify_run(proof, exp, Canonical.canonical_records(records),
        TscWire.TscVerifyPolicy{allow_legacy, check_pow, claimed})
    case _ _:
      [1]

def tsc_verify_flags(valid: Bool, +f: U32, proof: +List<U32>, h_bs: +List<U32>, tx_bs: +List<U32>, records: +List<+List<U32>>) -> +List<U32>:
  match valid:
    case False{}: [1]
    case True{}:
      tsc_verify_parsed(proof,
        U32.is_eq(U32.and(f, 1), 1),
        U32.is_eq(U32.and(f, 2), 2),
        tsc_verify_opt_h(U32.is_eq(U32.and(f, 4), 4), h_bs),
        tsc_verify_opt_tx(U32.is_eq(U32.and(f, 8), 8), tx_bs),
        records)

def tsc_verify_meta(proof: +List<U32>, meta: +List<U32>, h_bs: +List<U32>, tx_bs: +List<U32>, records: +List<+List<U32>>) -> +List<U32>:
  match meta:
    case [+f]:
      tsc_verify_flags(U32.is_le(f, 15), f, proof, h_bs, tx_bs, records)
    case _:
      [1]

def op_tsc_verify(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case proof <> meta <> h_bs <> tx_bs <> records:
      tsc_verify_meta(proof, meta, h_bs, tx_bs, records)
    case _:
      [1]

# OP 30 (Wave 7 P05): BRC-12 transaction frame. Modes: 0 decode-exact,
# 1 decode-stream, 2 encode-raw. Decode success envelope:
#   [0] ++ txid(32) ++ payload_len_be(4) ++ leftover_len_be(4) ++ leftover ++ payload
# Encode success: [0] ++ framed bytes. Frame-specific statuses 46..51.
def op_frame_err(e: TxFrame.TxFrameError) -> +List<U32>:
  match e:
    case TxFrame.BadMagic{}:
      [46]
    case TxFrame.BadFrameVersion{}:
      [47]
    case TxFrame.BadReserved{}:
      [48]
    case TxFrame.TxidMismatch{}:
      [49]
    case TxFrame.TruncatedHeader{}:
      [50]
    case TxFrame.TruncatedPayload{}:
      [51]
    case TxFrame.ResourceLimitExceeded{}:
      [17]
    case _:
      [29]

def op_frame_be(+bs: +List<U32>) -> +List<U32>:
  Hash.put_u32_be(U32.from_nat(List.length(&2, U32, bs)))

def op_frame_done(fr: TxFrame.TxFrame, +leftover: +List<U32>) -> +List<U32>:
  match fr:
    case TxFrame.TxFrame{_, +txid, +payload, _}:
      0 <> List.append(&2, U32, txid,
        List.append(&2, U32, op_frame_be(payload),
          List.append(&2, U32, op_frame_be(leftover),
            List.append(&2, U32, leftover, payload))))

def op_frame_exact(r: Result<&2, &2, TxFrame.TxFrameError, TxFrame.TxFrame>) -> +List<U32>:
  match r:
    case Done{fr}:
      op_frame_done(fr, [])
    case Fail{e}:
      op_frame_err(e)

def op_frame_stream(r: Result<&2, &2, TxFrame.TxFrameError, TxFrame.TxFrameStream>) -> +List<U32>:
  match r:
    case Done{TxFrame.TxFrameStream{fr, +leftover}}:
      op_frame_done(fr, leftover)
    case Fail{e}:
      op_frame_err(e)

def op_frame_encode(r: Result<&2, &2, TxFrame.TxFrameError, +List<U32>>) -> +List<U32>:
  match r:
    case Done{+framed}:
      0 <> framed
    case Fail{e}:
      op_frame_err(e)

def op_frame_pick(is0: Bool, is1: Bool, is2: Bool, +input: +List<U32>) -> +List<U32>:
  match is0 is1 is2:
    case True{} _ _:
      op_frame_exact(TxFrame.decode_frame_exact(input))
    case _ True{} _:
      op_frame_stream(TxFrame.decode_frame_stream(input))
    case _ _ True{}:
      op_frame_encode(TxFrame.encode_frame_raw(input))
    case _ _ _:
      [1]

def op_frame(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [[+mode], +input]:
      op_frame_pick(U32.is_eq(mode, 0), U32.is_eq(mode, 1), U32.is_eq(mode, 2), input)
    case _:
      [1]

# OP 70 (bsv-av1e.52): BRC-74 standalone BUMP operations.
# Modes: 0 validate (returns block_height_le(8) ++ tree_height(1) ++ root(32)),
#        1 combine (two BUMP binary fields -> canonical merged BUMP bytes),
#        2 to-json (binary BUMP -> canonical full-U64 UTF-8 JSON),
#        3 from-json (UTF-8 JSON -> canonical binary BUMP bytes),
#        4 trim (binary BUMP -> trimmed canonical binary BUMP bytes).
def op_bump_wire_err(e: BumpWire.BumpError) -> +List<U32>:
  match e:
    case BumpWire.Truncated{}:
      [3]
    case BumpWire.Trailing{}:
      [4]
    case BumpWire.BadVarint{}:
      [5]
    case BumpWire.Unsupported{}:
      [7]
    case _:
      [29]

def op_bump_validate_go(r: Result<&2, &2, BumpValidate.BumpValidateError, BumpValidate.ValidateOk>) -> +List<U32>:
  match r:
    case Done{BumpValidate.ValidateOk{bh, th, root}}:
      0 <> List.append(&2, U32, U64.to_le_bytes(bh), th <> root)
    case Fail{_}:
      [9]

def op_bump_validate(r: Result<&2, &2, BumpWire.BumpError, BumpWire.Bump>) -> +List<U32>:
  match r:
    case Done{b}:
      op_bump_validate_go(BumpValidate.validate_bump(b))
    case Fail{e}:
      op_bump_wire_err(e)

def op_bump_encode(r: Result<&2, &2, BumpWire.BumpError, +List<U32>>) -> +List<U32>:
  match r:
    case Done{bs}:
      0 <> bs
    case Fail{e}:
      op_bump_wire_err(e)

def op_bump_ops_res(r: Result<&2, &2, BumpOps.BumpOpsError, BumpWire.Bump>) -> +List<U32>:
  match r:
    case Done{b}:
      op_bump_encode(BumpWire.encode_bump(b))
    case Fail{_}:
      [9]

def op_bump_combine_go(ra: Result<&2, &2, BumpWire.BumpError, BumpWire.Bump>, rb: Result<&2, &2, BumpWire.BumpError, BumpWire.Bump>) -> +List<U32>:
  match ra rb:
    case Done{a} Done{b}:
      op_bump_ops_res(BumpOps.combine(a, b))
    case Fail{e} _:
      op_bump_wire_err(e)
    case _ Fail{e}:
      op_bump_wire_err(e)

def op_bump_to_json_str(r: Result<&2, &2, BumpWire.BumpError, String>) -> +List<U32>:
  match r:
    case Done{s}:
      ok_bytes(brc36_str_to_ascii(s))
    case Fail{e}:
      op_bump_wire_err(e)

def op_bump_to_json(r: Result<&2, &2, BumpWire.BumpError, BumpWire.Bump>) -> +List<U32>:
  match r:
    case Done{b}:
      op_bump_to_json_str(BumpWire.bump_to_json(b))
    case Fail{e}:
      op_bump_wire_err(e)

def op_bump_from_json(r: Result<&2, &2, BumpWire.BumpError, BumpWire.Bump>) -> +List<U32>:
  match r:
    case Done{b}:
      op_bump_encode(BumpWire.encode_bump(b))
    case Fail{e}:
      op_bump_wire_err(e)

def op_bump_trim(r: Result<&2, &2, BumpWire.BumpError, BumpWire.Bump>) -> +List<U32>:
  match r:
    case Done{b}:
      op_bump_ops_res(BumpOps.trim(b))
    case Fail{e}:
      op_bump_wire_err(e)

def op_bump_pick1(is0: Bool, is2: Bool, is3: Bool, is4: Bool, +input: +List<U32>) -> +List<U32>:
  match is0 is2 is3 is4:
    case True{} _ _ _:
      op_bump_validate(BumpWire.parse_bump(input))
    case _ True{} _ _:
      op_bump_to_json(BumpWire.parse_bump(input))
    case _ _ True{} _:
      op_bump_from_json(BumpWire.json_to_bump(bytes_to_string(input)))
    case _ _ _ True{}:
      op_bump_trim(BumpWire.parse_bump(input))
    case _ _ _ _:
      [1]

def op_bump_pick2(is1: Bool, +a: +List<U32>, +b: +List<U32>) -> +List<U32>:
  match is1:
    case True{}:
      op_bump_combine_go(BumpWire.parse_bump(a), BumpWire.parse_bump(b))
    case False{}:
      [1]

def op_bump(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [[+mode], +input]:
      op_bump_pick1(U32.is_eq(mode, 0), U32.is_eq(mode, 2), U32.is_eq(mode, 3), U32.is_eq(mode, 4), input)
    case [[+mode], +a, +b]:
      op_bump_pick2(U32.is_eq(mode, 1), a, b)
    case _:
      [1]

# ==============================================================================
# OP 77: OP_SPV_KNOWN (BRC-96 agreed-parent BEEF V2 / Atomic SPV verification)
# ==============================================================================

type SplitKnown is Data:
  SplitKnown{known: +List<Value.SourceOutput>, headers: +List<+List<U32>>}

def parse_known_raw(r: Result<&2, &2, Tx.TxWireError, Tx.TransactionBytes>, +raw: +List<U32>) -> Maybe<&2, Value.SourceOutput>:
  match r:
    case Fail{_}:
      None{}
    case Done{Tx.TransactionBytes{_, _, outputs, _}}:
      Some{Value.SourceOutput{Hash.hash256(raw), outputs}}

def parse_known_outs.eof(is_eof: Bool, +txid: +List<U32>, +outputs: +List<Tx.TxOutBytes>) -> Maybe<&2, Value.SourceOutput>:
  match is_eof:
    case True{}:
      Some{Value.SourceOutput{txid, outputs}}
    case False{}:
      None{}

def parse_known_outs.done(+txid: +List<U32>, r: Result<&2, &2, Tx.TxWireError, Tx.OutputsOut>) -> Maybe<&2, Value.SourceOutput>:
  match r:
    case Fail{_}:
      None{}
    case Done{Tx.OutputsOut{outputs, rest}}:
      parse_known_outs.eof(Nat.is_eq(Cursor.remaining(rest), 0n), txid, outputs)

def parse_known_outs.count(+txid: +List<U32>, r: Result<&2, &2, Tx.TxWireError, Tx.CountOut>) -> Maybe<&2, Value.SourceOutput>:
  match r:
    case Fail{_}:
      None{}
    case Done{Tx.CountOut{n_out, rest}}:
      parse_known_outs.done(txid, Tx.parse_outputs(rest, n_out))

def parse_known_outs.txid(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Maybe<&2, Value.SourceOutput>:
  match r:
    case Fail{_}:
      None{}
    case Done{Cursor.CursorExact{txid, rest}}:
      parse_known_outs.count(txid, Tx.read_count(rest))

def parse_known_outs.checked(ok: Bool, +body: +List<U32>) -> Maybe<&2, Value.SourceOutput>:
  match ok:
    case False{}:
      None{}
    case True{}:
      parse_known_outs.txid(Cursor.read_exact(32, 32, Cursor.Cursor{body}))

def parse_known_parent(entry: +List<U32>) -> Maybe<&2, Value.SourceOutput>:
  match entry:
    case 0 <> +raw:
      parse_known_raw(Tx.deserialize_checked(raw), raw)
    case 1 <> +body:
      parse_known_outs.checked(Validated.bytes_ok(body), body)
    case _:
      None{}

def split_known.join(item: Maybe<&2, Value.SourceOutput>, rest: Maybe<&2, SplitKnown>) -> Maybe<&2, SplitKnown>:
  match item rest:
    case Some{src} Some{SplitKnown{items, headers}}:
      Some{SplitKnown{Con{src, items}, headers}}
    case _ _:
      None{}

def split_known(n: Nat, fields: +List<+List<U32>>) -> Maybe<&2, SplitKnown>:
  match n fields:
    case 0n rest:
      Some{SplitKnown{Nil{}, rest}}
    case 1n+more entry <> rest:
      split_known.join(parse_known_parent(entry), split_known(more, rest))
    case _ _:
      None{}

def known_spv_result(r: Result<&2, &2, Package.PackageError, Package.KnownPackageResult>) -> +List<U32>:
  match r:
    case Done{Package.FullSpv{id, total_fee}}:
      0 <> 0 <> List.append(&2, U32, id, U64.to_le_bytes(total_fee))
    case Done{Package.KnownAssumedSpv{id, total_fee}}:
      0 <> 1 <> List.append(&2, U32, id, U64.to_le_bytes(total_fee))
    case Fail{e}:
      receipt_error(e)

def known_spv_view(atomic: Bool, bytes: +List<U32>, view: Maybe<Spv.ChainView>, policy: Package.PackagePolicy, +known: +List<Value.SourceOutput>) -> +List<U32>:
  match atomic view:
    case _ None{}:
      [9]
    case True{} Some{chain}:
      known_spv_result(Package.verify_atomic_spv_with_known(bytes, chain, policy, known))
    case False{} Some{chain}:
      known_spv_result(Package.verify_beef_spv_with_known(bytes, chain, policy, known))

def known_spv_fields.split(split: Maybe<&2, SplitKnown>, bytes: +List<U32>, mode: U32, has_anchor: U32, base_value: U64.U64, anchor_value: U64.U64, anchor_id: +List<U32>, policy: Package.PackagePolicy) -> +List<U32>:
  match split:
    case None{}:
      [29]
    case Some{SplitKnown{known, headers}}:
      view = Verify.wrap_view(U32.is_eq(has_anchor, 1), base_value, anchor_value, anchor_id, headers)
      known_spv_view(U32.is_eq(mode, 1), bytes, view, policy, known)

def known_spv_fields(bytes: +List<U32>, meta: +List<U32>, base: Maybe<U64.U64>, anchor: Maybe<U64.U64>, anchor_id: +List<U32>, fee: Maybe<U64.U64>, height: Maybe<U64.U64>, mtp: Maybe<U64.U64>, tail: +List<+List<U32>>) -> +List<U32>:
  match meta base anchor fee height mtp:
    case [mode, has_anchor, has_finality, flags, budget_lo, budget_hi, kn_lo, kn_hi] Some{base_value} Some{anchor_value} Some{min_fee} Some{final_height} Some{final_mtp}:
      budget = U32.to_nat(U64.reasm_word(budget_lo, budget_hi, 0, 0))
      kn_count = U32.to_nat(U64.reasm_word(kn_lo, kn_hi, 0, 0))
      policy = Verify.spv_spend_policy(flags, budget, min_fee, U32.is_eq(has_finality, 1), final_height, final_mtp)
      known_spv_fields.split(split_known(kn_count, tail), bytes, mode, has_anchor, base_value, anchor_value, anchor_id, policy)
    case _ _ _ _ _ _:
      [1]

def op_spv_known(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case bytes <> meta <> base <> anchor <> anchor_id <> fee <> height <> mtp <> tail:
      known_spv_fields(bytes, meta, U64.from_le_bytes(base), U64.from_le_bytes(anchor), anchor_id, U64.from_le_bytes(fee), U64.from_le_bytes(height), U64.from_le_bytes(mtp), tail)
    case _:
      [1]

def dispatch_op.spine_e(+op: U32, args: +List<+List<U32>>, b78: Bool, b79: Bool, b80: Bool) -> +List<U32>:
  match b78 b79 b80:
    case True{} _ _:
      SpineE.op_vault154(args)
    case _ True{} _:
      SpineE.op_wallet_data(args)
    case _ _ True{}:
      SpineE.op_gasp76(args)
    case _ _ _:
      dispatch_op.lo(U32.is_eq(op, 3), U32.is_eq(op, 4), U32.is_eq(op, 5), U32.is_eq(op, 6), U32.is_eq(op, 7), U32.is_eq(op, 8), op, args)

def dispatch_op.bump(+op: U32, args: +List<+List<U32>>, b70: Bool, b77: Bool) -> +List<U32>:
  match b70 b77:
    case True{} _:
      op_bump(args)
    case _ True{}:
      op_spv_known(args)
    case _ _:
      dispatch_op.spine_e(op, args, U32.is_eq(op, 78), U32.is_eq(op, 79), U32.is_eq(op, 80))

def dispatch_op.brc36(+op: U32, args: +List<+List<U32>>, b27: Bool, b28: Bool, b29: Bool, b30: Bool) -> +List<U32>:
  match b27 b28 b29 b30:
    case True{} _ _ _:
      op_brc36_codec(args)
    case _ True{} _ _:
      op_brc36_verify(args)
    case _ _ True{} _:
      op_tsc_verify(args)
    case _ _ _ True{}:
      op_frame(args)
    case _ _ _ _:
      dispatch_op.bump(op, args, U32.is_eq(op, 70), U32.is_eq(op, 77))

def dispatch_op.extra(+op: U32, args: +List<+List<U32>>, mainnet: Bool, inputs: Bool, source_outputs: Bool, payment: Bool) -> +List<U32>:
  match mainnet inputs source_outputs payment:
    case True{} _ _ _:
      op_mainnet_difficulty(args)
    case _ True{} _ _:
      op_tx_input_outpoints(args)
    case _ _ True{} _:
      op_source_outputs(args)
    case _ _ _ True{}:
      op_verify_payment(args)
    case _ _ _ _:
      dispatch_op.brc36(op, args, U32.is_eq(op, 27), U32.is_eq(op, 28), U32.is_eq(op, 29), U32.is_eq(op, 30))

def dispatch_op(+op: U32, args: +List<+List<U32>>) -> +List<U32>:
  dispatch_op.extra(op, args, U32.is_eq(op, 23), U32.is_eq(op, 24), U32.is_eq(op, 25), U32.is_eq(op, 26))

def consumer_eval(fields: +List<+List<U32>>) -> +List<U32>:
  match fields:
    case [+raw]:
      raw_result(Tx.deserialize_checked(raw), raw)
    case [66, 83, 86, +op] <> args:
      dispatch_op(op, args)
    case bytes <> meta <> base <> anchor <> anchor_id <> fee <> height <> mtp <> sequences <> headers:
      receipt_fields(bytes, meta, U64.from_le_bytes(base), U64.from_le_bytes(anchor), anchor_id, U64.from_le_bytes(fee), U64.from_le_bytes(height), U64.from_le_bytes(mtp), sequences, headers)
    case _:
      [1]

def bridge_status(result: +List<U32>) -> String:
  match result:
    case status <> _:
      U32.show(status)
    case Nil{}:
      "invalid bridge result"

# This IO root keeps the bridge reachable during C emission. The worker calls
# consumer_eval directly and owns the request and reply streams.
def main() -> IO(Unit):
  do IO<Unit>:
    IO.print(bridge_status(consumer_eval([[0]])))
    return Unit{}
