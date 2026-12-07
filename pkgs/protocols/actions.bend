import Base
import ../primitives/validated.bend as Validated
import ./common.bend as Common
import ../primitives/u64.bend as U64
import ./tx_envelopes.bend as TxEnvelopes

# ==============================================================================
# BRC-1 / BRC-4 / BRC-50 — legacy application action boundaries
#           (bsv-plan-cat-actions)
# References: ReferenceRepos/BRCs/wallet/0001.md (Transaction Creation, historical)
#             ReferenceRepos/BRCs/wallet/0004.md (Input Redemption, historical)
#             ReferenceRepos/BRCs/wallet/0050.md (Received Payments, historical)
#             ReferenceRepos/ts-stack/packages/sdk/src/wallet/Wallet.interfaces.ts
#
# WHAT THIS MODULE IS
#   * Typed request/result/error records for the three named action families:
#       - create     : BRC-1 `createAction` rows (description + outputs)
#       - redeem     : BRC-4 input redemption (subject + outputs-to-redeem)
#       - internalize: BRC-50 received-payment submission (envelope + identity)
#   * Source-output bindings checked structurally: txid exactly 32 bytes;
#     output index < subject outputs_count; unlockingScript non-empty; no
#     duplicate (txid, index) binding.
#   * Required fields per family; every failure is a typed error outcome.
#   * The supplied BRC-8-ish envelope is opaque at this boundary — validity is
#     the tx_envelopes/beef boundary's job; we never parse or verify it.
#
# WHAT THIS MODULE IS NOT
#   * Not a transaction builder/allocator/broadcaster; no coin selection.
#   * No BEEF/SPV/merkle verification; no provider response parsing.
#   * No JSON parsing; typed records only.
# ==============================================================================

# --------------------------------------------------------------------------
# Boolean/Nat helpers
# --------------------------------------------------------------------------

def notb(+b: Bool) -> Bool:
  match b:
    case True{}:
      False{}
    case False{}:
      True{}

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

def eq_nat.go(a: Nat, b: Nat, acc: Bool) -> Bool:
  match a:
    case 0n:
      match b:
        case 0n:
          acc
        case 1n+_:
          False{}
    case 1n+p:
      match b:
        case 0n:
          False{}
        case 1n+q:
          eq_nat.go(p, q, acc)

def lt_nat.go(a: Nat, b: Nat) -> Bool:
  match a:
    case 0n:
      match b:
        case 0n:
          False{}
        case 1n+_:
          True{}
    case 1n+p:
      match b:
        case 0n:
          False{}
        case 1n+q:
          lt_nat.go(p, q)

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

def bytes_len.go(+bs: +List<U32>, n: Nat) -> Nat:
  match bs:
    case Nil{}:
      n
    case +_ <> t:
      bytes_len.go(t, (n + 1n : Nat))

def u64_eq.chk(c: Cmp) -> Bool:
  match c:
    case EQ{}:
      True{}
    case _:
      False{}

def u64_gt.chk(c: Cmp) -> Bool:
  match c:
    case GT{}:
      True{}
    case _:
      False{}

def u64_zero() -> U64.U64:
  U64.U64{0, 0}

# ==============================================================================
# Create family (BRC-1 `createAction`)
# ==============================================================================

type CreateOutput is Data:
  CreateOutput{locking_script: +List<U32>, satoshis: U64.U64}

type CreateError is Data:
  EmptyDescription{}
  NoOutputs{}
  EmptyLockingScript{}
  ZeroSatoshis{}
  CreateInvalidBytes{}

type RedeemBinding is Data:
  RedeemBinding{txid: +List<U32>, out_index: U32, unlocking_script: +List<U32>, spending_description: +List<U32>}

type RedeemSubject is Data:
  RedeemSubject{outpoint_txid: +List<U32>, outputs_count: Nat}

type RedeemError is Data:
  RedeemEmptyDescription{}
  BindingTxidLength{}
  BindingEmptyScript{}
  BindingIndexOutOfRange{}
  DuplicateBinding{}
  RedeemInvalidBytes{}

type InternalizeRequest is Data:
  InternalizeRequest{protocol: +List<U32>, envelope: TxEnvelopes.EverettEnvelope, sender_identity_key: +List<U32>, derivation_prefix: +List<U32>, note: +List<U32>, amount: Maybe<&2, U64.U64>}

type InternalizeError is Data:
  EmptyProtocol{}
  EmptySenderIdentityKey{}
  SenderIdentityKeyLength{}
  EmptyDerivationPrefix{}
  EmptyNote{}
  InternalizeInvalidBytes{}

type ActionPortAvailability is Data:
  ActionUnavailable{}
  ActionAvailable{}

def bytes_eq.go(+a: +List<U32>, +b: +List<U32>, +eq: Bool) -> Bool:
  match a:
    case Nil{}:
      match b:
        case Nil{}:
          eq
        case _ <> _:
          False{}
    case +x <> xa:
      match b:
        case Nil{}:
          False{}
        case +y <> xb:
          bytes_eq.go(xa, xb, andb(eq, U32.is_eq(x, y)))

def eq_nat(a: Nat, b: Nat) -> Bool:
  eq_nat.go(a, b, True{})

def lt_nat(a: Nat, b: Nat) -> Bool:
  lt_nat.go(a, b)

def bytes_len(+bs: +List<U32>) -> Nat:
  bytes_len.go(bs, 0n)

def u64_eq(+a: U64.U64, +b: U64.U64) -> Bool:
  u64_eq.chk(U64.cmp_u64(a, b))

def u64_gt(+a: U64.U64, +b: U64.U64) -> Bool:
  u64_gt.chk(U64.cmp_u64(a, b))

type CreateRequest is Data:
  CreateRequest{description: +List<U32>, outputs: +List<CreateOutput>}

def head_or(+xs: +List<CreateOutput>) -> CreateOutput:
  match xs:
    case Nil{}:
      CreateOutput{Nil{}, u64_zero()}
    case +h <> _:
      h

type CreateVerdict is Data:
  CreateOk{locking_script_ok: Bool, satoshis_ok: Bool}
  CreateErr{error: CreateError}

def create_output_error2(+locking_script: +List<U32>, +satoshis: U64.U64, script_ok: Bool, sat_ok: Bool) -> CreateError:
  match script_ok:
    case False{}:
      EmptyLockingScript{}
    case True{}:
      match sat_ok:
        case True{}:
          EmptyDescription{}
        case False{}:
          ZeroSatoshis{}

def create_error_str(e: CreateError) -> String:
  match e:
    case CreateInvalidBytes{}:
      "create-error:invalid-bytes"
    case EmptyDescription{}:
      "create-error:empty-description"
    case NoOutputs{}:
      "create-error:no-outputs"
    case EmptyLockingScript{}:
      "create-error:empty-locking-script"
    case ZeroSatoshis{}:
      "create-error:zero-satoshis"

# ==============================================================================
# Redeem family (BRC-4 input redemption)
# ==============================================================================

type RedeemRequest is Data:
  RedeemRequest{subject: RedeemSubject, description: +List<U32>, bindings: +List<RedeemBinding>}

def subject_outputs(+subject: RedeemSubject) -> Nat:
  match subject:
    case RedeemSubject{_, outputs_count}:
      outputs_count

type RedeemVerdict is Data:
  RedeemOk{}
  RedeemErr{error: RedeemError}

def redeem_error_str(e: RedeemError) -> String:
  match e:
    case RedeemInvalidBytes{}:
      "redeem-error:invalid-bytes"
    case RedeemEmptyDescription{}:
      "redeem-error:empty-description"
    case BindingTxidLength{}:
      "redeem-error:binding-txid-length"
    case BindingEmptyScript{}:
      "redeem-error:binding-empty-script"
    case BindingIndexOutOfRange{}:
      "redeem-error:binding-index-out-of-range"
    case DuplicateBinding{}:
      "redeem-error:duplicate-binding"

# ==============================================================================
# Internalize family (BRC-50 received payment submission)
# ==============================================================================

def binding_error2.range(in_range: Bool) -> RedeemError:
  match in_range:
    case False{}:
      BindingIndexOutOfRange{}
    case True{}:
      BindingTxidLength{}

type InternalizeVerdict is Data:
  InternalizeOk{}
  InternalizeErr{error: InternalizeError}

def internalize_error_str(e: InternalizeError) -> String:
  match e:
    case InternalizeInvalidBytes{}:
      "internalize-error:invalid-bytes"
    case EmptyProtocol{}:
      "internalize-error:empty-protocol"
    case EmptySenderIdentityKey{}:
      "internalize-error:empty-sender-identity-key"
    case SenderIdentityKeyLength{}:
      "internalize-error:sender-identity-key-length"
    case EmptyDerivationPrefix{}:
      "internalize-error:empty-derivation-prefix"
    case EmptyNote{}:
      "internalize-error:empty-note"

# --------------------------------------------------------------------------
# Host ports (broadcast, SPV/verify, basket write, UI)
# --------------------------------------------------------------------------

def transaction_broadcast_availability() -> ActionPortAvailability:
  ActionUnavailable{}

def internalize_verify_availability() -> ActionPortAvailability:
  ActionUnavailable{}

def basket_write_availability() -> ActionPortAvailability:
  ActionUnavailable{}

def user_prompt_availability() -> ActionPortAvailability:
  ActionUnavailable{}

def action_port_str(+p: ActionPortAvailability) -> String:
  match p:
    case ActionUnavailable{}:
      "unavailable"
    case ActionAvailable{}:
      "available"

def bytes_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  bytes_eq.go(a, b, True{})

def at_least_n(t: Nat, +bs: +List<U32>) -> Bool:
  le_nat(t, bytes_len(bs))

# --------------------------------------------------------------------------
# Byte/U64 helpers
# --------------------------------------------------------------------------

def identity_key_ok(+k: +List<U32>) -> Bool:
  eq_nat(bytes_len(k), 33n) && Common.bytes_ok(k)

def create_verdict_str(+v: CreateVerdict) -> String:
  match v:
    case CreateOk{_, _}:
      "create-ok"
    case CreateErr{error}:
      create_error_str(error)

def redeem_verdict_str(+v: RedeemVerdict) -> String:
  match v:
    case RedeemOk{}:
      "redeem-ok"
    case RedeemErr{error}:
      redeem_error_str(error)

def binding_error2(txid_ok: Bool, script_ok: Bool, in_range: Bool) -> RedeemError:
  match txid_ok:
    case False{}:
      BindingTxidLength{}
    case True{}:
      match script_ok:
        case False{}:
          BindingEmptyScript{}
        case True{}:
          binding_error2.range(in_range)

def decide_internalize.key2(empty: Bool, +k: +List<U32>) -> InternalizeVerdict:
  match empty:
    case True{}:
      InternalizeErr{EmptySenderIdentityKey{}}
    case False{}:
      InternalizeErr{SenderIdentityKeyLength{}}

def internalize_verdict_str(+v: InternalizeVerdict) -> String:
  match v:
    case InternalizeOk{}:
      "internalize-ok"
    case InternalizeErr{error}:
      internalize_error_str(error)

def binding_outpoint_eq2(+t1: +List<U32>, i1: U32, +t2: +List<U32>, i2: U32) -> Bool:
  andb(bytes_eq(t1, t2), U32.is_eq(i1, i2))

def create_output_ok2(+locking_script: +List<U32>, +satoshis: U64.U64) -> Bool:
  at_least_n(1n, locking_script) && Common.bytes_ok(locking_script) && u64_gt(satoshis, u64_zero())

def create_output_error.checked(+locking_script: +List<U32>, +satoshis: U64.U64, checked: Bool) -> CreateError:
  match checked:
    case False{}:
      CreateInvalidBytes{}
    case True{}:
      create_output_error2(locking_script, satoshis, at_least_n(1n, locking_script), u64_gt(satoshis, u64_zero()))

def create_output_error(+o: CreateOutput) -> CreateError:
  match o:
    case CreateOutput{locking_script, satoshis}:
      create_output_error.checked(locking_script, satoshis, Common.bytes_ok(locking_script))

def binding_index_ok.count(out_index: U32, checked: Maybe<U32>) -> Bool:
  match checked:
    case Some{count}:
      U32.is_lt(out_index, count)
    case None{}:
      True{}

def binding_index_ok(out_index: U32, outputs: Nat) -> Bool:
  binding_index_ok.count(out_index, Validated.nat_to_u32_checked(outputs))

def binding_error.checked(+txid: +List<U32>, out_index: U32, +unlocking_script: +List<U32>, +subject: RedeemSubject, checked: Bool) -> RedeemError:
  match checked:
    case False{}:
      RedeemInvalidBytes{}
    case True{}:
      binding_error2(Common.hash32_ok(txid), at_least_n(1n, unlocking_script), binding_index_ok(out_index, subject_outputs(subject)))

def binding_error(+b: RedeemBinding, +subject: RedeemSubject) -> RedeemError:
  match b:
    case RedeemBinding{txid, out_index, unlocking_script, spending_description}:
      binding_error.checked(txid, out_index, unlocking_script, subject, Common.bytes_ok(txid) && Common.bytes_ok(unlocking_script) && Common.bytes_ok(spending_description))

def decide_internalize.key(+k: +List<U32>) -> InternalizeVerdict:
  decide_internalize.key2(eq_nat(bytes_len(k), 0n), k)

def binding_outpoint_eq(+b1: RedeemBinding, +b2: RedeemBinding) -> Bool:
  match b1:
    case RedeemBinding{t1x, i1x, _, _}:
      match b2:
        case RedeemBinding{t2x, i2x, _, _}:
          binding_outpoint_eq2(t1x, i1x, t2x, i2x)

def create_output_ok(+o: CreateOutput) -> Bool:
  match o:
    case CreateOutput{locking_script, satoshis}:
      create_output_ok2(locking_script, satoshis)

def binding_valid(+b: RedeemBinding, +subject: RedeemSubject) -> Bool:
  match b:
    case RedeemBinding{txid, out_index, unlocking_script, spending_description}:
      Common.hash32_ok(txid) && at_least_n(1n, unlocking_script) && Common.bytes_ok(unlocking_script) && Common.bytes_ok(spending_description) && binding_index_ok(out_index, subject_outputs(subject))

def decide_internalize.go(+protocol: +List<U32>, +sender_identity_key: +List<U32>, +derivation_prefix: +List<U32>, +note: +List<U32>, protocol_ok: Bool, key_ok: Bool, prefix_ok: Bool, note_ok: Bool, +amount: Maybe<&2, U64.U64>) -> InternalizeVerdict:
  match protocol_ok:
    case False{}:
      InternalizeErr{EmptyProtocol{}}
    case True{}:
      match key_ok:
        case False{}:
          decide_internalize.key(sender_identity_key)
        case True{}:
          match prefix_ok:
            case False{}:
              InternalizeErr{EmptyDerivationPrefix{}}
            case True{}:
              match note_ok:
                case False{}:
                  InternalizeErr{EmptyNote{}}
                case True{}:
                  InternalizeOk{}

def member_binding(+b: RedeemBinding, +seen: +List<RedeemBinding>) -> Bool:
  match seen:
    case Nil{}:
      False{}
    case +h <> t:
      or_bool(binding_outpoint_eq(b, h), member_binding(b, t))

def create_outputs_ok.go(+xs: +List<CreateOutput>, ok: Bool) -> Bool:
  match xs:
    case Nil{}:
      ok
    case +h <> t:
      create_outputs_ok.go(t, andb(ok, create_output_ok(h)))

def decide_internalize.checked(+protocol: +List<U32>, +sender_identity_key: +List<U32>, +derivation_prefix: +List<U32>, +note: +List<U32>, +amount: Maybe<&2, U64.U64>, checked: Bool) -> InternalizeVerdict:
  match checked:
    case False{}:
      InternalizeErr{InternalizeInvalidBytes{}}
    case True{}:
      decide_internalize.go(protocol, sender_identity_key, derivation_prefix, note,
        at_least_n(1n, protocol),
        identity_key_ok(sender_identity_key),
        at_least_n(1n, derivation_prefix),
        at_least_n(1n, note),
        amount)

def decide_internalize(+req: InternalizeRequest) -> InternalizeVerdict:
  match req:
    case InternalizeRequest{protocol, envelope, sender_identity_key, derivation_prefix, note, amount}:
      decide_internalize.checked(protocol, sender_identity_key, derivation_prefix, note, amount, Common.bytes_ok(protocol) && Common.bytes_ok(sender_identity_key) && Common.bytes_ok(derivation_prefix) && Common.bytes_ok(note))

def create_outputs_ok(+xs: +List<CreateOutput>) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case _:
      create_outputs_ok.go(xs, True{})

type CreateErrAcc is Data:
  AccGood{}
  AccBad{error: CreateError}

def acc_next2(+h: CreateOutput, ok: Bool) -> CreateErrAcc:
  match ok:
    case True{}:
      AccGood{}
    case False{}:
      AccBad{create_output_error(h)}

def acc_next(+h: CreateOutput, +acc: CreateErrAcc) -> CreateErrAcc:
  match acc:
    case AccBad{error}:
      AccBad{error}
    case AccGood{}:
      acc_next2(h, create_output_ok(h))

def acc_or_bad(+acc: CreateErrAcc, fallback: CreateError) -> CreateError:
  match acc:
    case AccBad{error}:
      error
    case AccGood{}:
      fallback

def find_acc(+xs: +List<CreateOutput>, +acc: CreateErrAcc) -> CreateError:
  match xs:
    case Nil{}:
      acc_or_bad(acc, NoOutputs{})
    case +h <> t:
      find_acc(t, acc_next(h, acc))

def decide_create.go2(+outputs: +List<CreateOutput>, outputs_ok: Bool) -> CreateVerdict:
  match outputs_ok:
    case True{}:
      CreateOk{True{}, True{}}
    case False{}:
      CreateErr{find_acc(outputs, AccGood{})}

def has_duplicate(+bindings: +List<RedeemBinding>, +seen: +List<RedeemBinding>) -> Bool:
  match bindings:
    case Nil{}:
      False{}
    case +h <> t:
      or_bool(member_binding(h, seen), has_duplicate(t, Con{h, seen}))

def all_bindings_valid(+bindings: +List<RedeemBinding>, +subject: RedeemSubject) -> Bool:
  match bindings:
    case Nil{}:
      True{}
    case +h <> t:
      andb(binding_valid(h, subject), all_bindings_valid(t, subject))

def re_or_none(+acc: Maybe<&2, RedeemError>) -> RedeemError:
  match acc:
    case Some{e}:
      e
    case None{}:
      RedeemEmptyDescription{}

def rem_next2(+h: RedeemBinding, +subject: RedeemSubject, ok: Bool) -> Maybe<&2, RedeemError>:
  match ok:
    case True{}:
      None{}
    case False{}:
      Some{binding_error(h, subject)}

def rem_next(+h: RedeemBinding, +subject: RedeemSubject, acc: Maybe<&2, RedeemError>) -> Maybe<&2, RedeemError>:
  match acc:
    case Some{e}:
      Some{e}
    case None{}:
      rem_next2(h, subject, binding_valid(h, subject))

def find_re_helper(+bindings: +List<RedeemBinding>, +subject: RedeemSubject, acc: Maybe<&2, RedeemError>) -> RedeemError:
  match bindings:
    case Nil{}:
      re_or_none(acc)
    case +h <> t:
      find_re_helper(t, subject, rem_next(h, subject, acc))

def find_binding_error(+bindings: +List<RedeemBinding>, +subject: RedeemSubject) -> RedeemError:
  find_re_helper(bindings, subject, None{})

def decide_redeem.go2(+bindings: +List<RedeemBinding>, +subject: RedeemSubject, all_ok: Bool) -> RedeemVerdict:
  match all_ok:
    case True{}:
      RedeemOk{}
    case False{}:
      RedeemErr{find_binding_error(bindings, subject)}

def decide_create.go(+description: +List<U32>, +outputs: +List<CreateOutput>, desc_ok: Bool, outputs_ok: Bool) -> CreateVerdict:
  match desc_ok:
    case False{}:
      CreateErr{EmptyDescription{}}
    case True{}:
      decide_create.go2(outputs, outputs_ok)

def decide_redeem.go(+subject: RedeemSubject, +description: +List<U32>, +bindings: +List<RedeemBinding>, desc_ok: Bool, dup: Bool) -> RedeemVerdict:
  match desc_ok:
    case False{}:
      RedeemErr{RedeemEmptyDescription{}}
    case True{}:
      match dup:
        case True{}:
          RedeemErr{DuplicateBinding{}}
        case False{}:
          decide_redeem.go2(bindings, subject, all_bindings_valid(bindings, subject))

def decide_create.checked(+description: +List<U32>, +outputs: +List<CreateOutput>, checked: Bool) -> CreateVerdict:
  match checked:
    case False{}:
      CreateErr{CreateInvalidBytes{}}
    case True{}:
      decide_create.go(description, outputs, at_least_n(1n, description), create_outputs_ok(outputs))

def decide_create(+req: CreateRequest) -> CreateVerdict:
  match req:
    case CreateRequest{description, outputs}:
      decide_create.checked(description, outputs, Common.bytes_ok(description))

def decide_redeem.checked(+subject: RedeemSubject, +description: +List<U32>, +bindings: +List<RedeemBinding>, checked: Bool) -> RedeemVerdict:
  match checked:
    case False{}:
      RedeemErr{RedeemInvalidBytes{}}
    case True{}:
      decide_redeem.go(subject, description, bindings, at_least_n(1n, description), has_duplicate(bindings, Nil{}))

def decide_redeem(+req: RedeemRequest) -> RedeemVerdict:
  match req:
    case RedeemRequest{subject, description, bindings}:
      match subject:
        case RedeemSubject{txid, _}:
          decide_redeem.checked(subject, description, bindings, Common.bytes_ok(description) && Common.bytes_ok(txid))
