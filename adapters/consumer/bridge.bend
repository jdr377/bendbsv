import Base
import ../../cli/verify_core.bend as Verify
import ../../pkgs/merkle/spv.bend as Spv
import ../../pkgs/merkle/spv_package.bend as Package
import ../../pkgs/primitives/hash.bend as Hash
import ../../pkgs/primitives/u64.bend as U64
import ../../pkgs/transactions/beef_validate.bend as Graph
import ../../pkgs/transactions/tx_bytes.bend as Tx
import ../../pkgs/script/interpreter.bend as Engine

# Both foreign adapters call the same checked entry points. Status and result
# bytes are the private bridge ABI, shared with the native worker.
def success(id: +List<U32>, amount: +List<U32>) -> +List<U32>:
  0 <> List.append(&2, U32, id, amount)

def raw_outputs(outputs: +List<Tx.TxOutBytes>, id: +List<U32>) -> +List<U32>:
  match outputs:
    case Con{Tx.TxOutBytes{amount, _}, _}:
      success(id, amount)
    case Nil{}:
      [8]

def raw_result(r: Result<&2, &2, Tx.TxWireError, Tx.TransactionBytes>, raw: +List<U32>) -> +List<U32>:
  match r:
    case Done{tx}:
      match tx:
        case Tx.TransactionBytes{_, _, outputs, _}:
          # The strict decoder has accepted the exact bytes used for the ID.
          raw_outputs(outputs, Hash.hash256(raw))
    case Fail{e}:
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

def receipt_view(atomic: Bool, bytes: +List<U32>, view: Maybe<Spv.ChainView>, policy: Package.PackagePolicy, terms: Package.PaymentTerms) -> +List<U32>:
  match atomic view:
    case _ None{}:
      [9]
    case True{} Some{chain}:
      receipt_result(Package.verify_atomic_receipt(bytes, chain, policy, terms))
    case False{} Some{chain}:
      receipt_result(Package.verify_beef_receipt(bytes, chain, policy, terms))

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

def consumer_eval(fields: +List<+List<U32>>) -> +List<U32>:
  match fields:
    case [+raw]:
      raw_result(Tx.deserialize_checked(raw), raw)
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
