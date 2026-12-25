import Base
import ./spv.bend as Spv
import ./bump_wire.bend as BumpWire
import ../primitives/u64.bend as U64
import ../transactions/tx_bytes.bend as Tx
import ../transactions/outpoint.bend as Prevout
import ../transactions/beef_wire.bend as Wire
import ../transactions/beef_validate.bend as Graph
import ../transactions/atomic_beef.bend as Atomic
import ../transactions/validate.bend as Value
import ../script/binary.bend as Script
import ../script/sighash.bend as Sighash
import ../script/signature_ops.bend as Sig
import ../script/interpreter.bend as Engine

# BRC-9 / BRC-67. The supplied anchor is already trusted by the caller's
# chain adapter. The strict BEEF validator checks the linked header view,
# each header's declared proof of work and each mined record's Merkle proof.
# Raw parent outputs, spent sets and topological order are checked before any
# unmined script executes. No caller agreement substitutes for a raw output.

type Finality is Data:
  UnspecifiedFinality{}
  AuthenticatedFinality{height: U64.U64, median_time_past: U64.U64}

type PackagePolicy is Data:
  PackagePolicy{
    script: Engine.Policy,
    budget_per_script: Nat,
    finality: Finality,
    minimum_tx_fee: U64.U64,
    fork_id_enabled: Bool,
    ignore_chronicle: Bool
  }

type PackageError is Data:
  WireFailure{error: Wire.BeefWireError}
  AtomicFailure{error: Atomic.AtomicError}
  GraphFailure{error: Graph.GraphError}
  UntrustedAnchor{}
  MissingRecords{}
  MissingParentOutput{}
  ValueFailure{error: Value.TxValueError}
  FeeOverflow{}
  InsufficientInputValue{}
  FeeBelowPolicy{}
  MissingFinalityContext{}
  NonFinal{}
  ScriptMalformed{input_index: U32, error: Script.ScriptError}
  ScriptInvalid{input_index: U32, failure: Engine.ScriptFailure}
  ScriptUnsupported{input_index: U32, what: Engine.UnsupportedThing}
  ScriptBudgetExceeded{input_index: U32}
  SubjectFeeNotPositive{}
  MinedSubjectMissingSpendEvidence{}
  PaymentTermsLocktimeMismatch{}
  PaymentTermsSequenceMismatch{input_index: U32}
  PaymentTermsSequenceCountMismatch{}
  EmptyPaymentExpectation{}
  PaymentScriptMismatch{expected_index: U32}
  PaymentAmountShort{expected_index: U32}

type ExpectedOutput is Data:
  ExpectedOutput{locking_script: +List<U32>, satoshis: U64.U64}

type PaymentResult is Data:
  PaymentFulfilled{txid: +List<U32>, subject_fee: U64.U64, total_fee: U64.U64}
  ConfirmedPaymentFulfilled{txid: +List<U32>, total_fee: U64.U64}

type MatchOutputState is Data:
  MatchFound{remaining: +List<Tx.TxOutBytes>}
  MatchShort{}
  MatchAbsent{}

type PackageResult is Data:
  FullSpvVerified{txid: +List<U32>, total_fee: U64.U64}

type ExpectedSequences is Data:
  AllFinalSequences{}
  ExactSequences{sequences: +List<U32>}

type PaymentTerms is Data:
  PaymentTerms{
    locktime: U32,
    sequences: ExpectedSequences
  }

type ReceiptResult is Data:
  ReceiptVerified{txid: +List<U32>, subject_fee: U64.U64, total_fee: U64.U64}
  ConfirmedInclusionVerified{txid: +List<U32>, total_fee: U64.U64}

type SubjectStatus is Data:
  SubjectUnmined{tx: Tx.TransactionBytes, fee: U64.U64}
  SubjectMined{tx: Tx.TransactionBytes}

type ReceiptPrefix is Data:
  ReceiptPrefix{
    sources: +List<Value.SourceOutput>,
    fees: U64.U64,
    last_txid: Maybe<&2, +List<U32>>,
    last_subject: Maybe<&2, SubjectStatus>,
    matched_subject: Maybe<&2, SubjectStatus>
  }

def default_payment_terms() -> PaymentTerms:
  PaymentTerms{0, AllFinalSequences{}}

type SpendTransaction is Data:
  SpendTransaction{
    version: U32,
    locktime: U32,
    inputs: +List<Sighash.Input>,
    outputs: +List<Sighash.Output>
  }

type CheckedPrefix is Data:
  CheckedPrefix{sources: +List<Value.SourceOutput>, fees: U64.U64, last_txid: Maybe<&2, +List<U32>>}

def all_sequences_final(inputs: +List<Tx.TxInBytes>) -> Bool:
  match inputs:
    case Nil{}:
      True{}
    case Con{input, rest}:
      match input:
        case Tx.TxInBytes{_, _, sequence}:
          U32.is_eq(sequence, 4294967295) && all_sequences_final(rest)

def finality.cutoff_result(order: Cmp) -> Result<&2, &2, PackageError, Unit>:
  match order:
    case LT{}:
      Done{Unit{}}
    case _:
      Fail{NonFinal{}}

def finality.cutoff(locktime: U32, cutoff: U64.U64) -> Result<&2, &2, PackageError, Unit>:
  finality.cutoff_result(U64.cmp_u64(U64.U64{locktime, 0}, cutoff))

def finality.limit(+time_based: Bool, height: U64.U64, median: U64.U64, locktime: U32) -> Result<&2, &2, PackageError, Unit>:
  match time_based:
    case False{}:
      finality.cutoff(locktime, height)
    case True{}:
      finality.cutoff(locktime, median)

def finality.context(context: Finality, +locktime: U32) -> Result<&2, &2, PackageError, Unit>:
  match context:
    case UnspecifiedFinality{}:
      Fail{MissingFinalityContext{}}
    case AuthenticatedFinality{height, median}:
      finality.limit(U32.is_le(500000000, locktime), height, median, locktime)

def finality.gate(already_final: Bool, locktime: U32, context: Finality) -> Result<&2, &2, PackageError, Unit>:
  match already_final:
    case True{}:
      Done{Unit{}}
    case False{}:
      finality.context(context, locktime)

def check_finality(+locktime: U32, inputs: +List<Tx.TxInBytes>, context: Finality) -> Result<&2, &2, PackageError, Unit>:
  finality.gate(U32.is_eq(locktime, 0) || all_sequences_final(inputs), locktime, context)

def map_inputs(inputs: +List<Tx.TxInBytes>) -> +List<Sighash.Input>:
  match inputs:
    case Nil{}:
      Nil{}
    case Con{input, rest}:
      match input:
        case Tx.TxInBytes{prev, script_sig, sequence}:
          match prev:
            case Prevout.Outpoint{txid, vout}:
              Con{Sighash.Input{txid, vout, sequence}, map_inputs(rest)}

def map_outputs.add(+script_bytes: +List<U32>, amount: Result<&2, &2, Value.TxValueError, U64.U64>, acc: +List<Sighash.Output>) -> Result<&2, &2, PackageError, +List<Sighash.Output>>:
  match amount:
    case Fail{error}:
      Fail{ValueFailure{error}}
    case Done{value}:
      Done{Con{Sighash.Output{value, script_bytes}, acc}}

def map_outputs(outputs: +List<Tx.TxOutBytes>, so_far: Result<&2, &2, PackageError, +List<Sighash.Output>>) -> Result<&2, &2, PackageError, +List<Sighash.Output>>:
  match outputs:
    case Nil{}:
      match so_far:
        case Fail{error}:
          Fail{error}
        case Done{items}:
          Done{List.reverse(&2, Sighash.Output, items)}
    case Con{+output, rest}:
      match output:
        case Tx.TxOutBytes{_, script_pubkey}:
          match so_far:
            case Fail{error}:
              Fail{error}
            case Done{items}:
              map_outputs(rest, map_outputs.add(script_pubkey, Value.sat_u64(output), items))

def script_terminal(result: Engine.Terminal, index: U32) -> Result<&2, &2, PackageError, Unit>:
  match result:
    case Engine.Verified{_}:
      Done{Unit{}}
    case Engine.Invalid{failure}:
      Fail{ScriptInvalid{index, failure}}
    case Engine.Unsupported{what}:
      Fail{ScriptUnsupported{index, what}}
    case Engine.ResourceLimit{}:
      Fail{ScriptBudgetExceeded{index}}

def script_signatures.view(+policy: PackagePolicy, spend: SpendTransaction, index: U32, locking: Script.Script, amount: U64.U64) -> Sig.SigContext:
  match policy:
    case PackagePolicy{_, _, _, _, fork_id, ignore_chronicle}:
      match spend:
        case SpendTransaction{version, locktime, all_inputs, all_outputs}:
          # evaluate_script binds the Script policy flags and active script
          # separately for unlocking and locking execution.
          Sig.SigContext{fork_id, ignore_chronicle, False{}, False{}, False{}, False{}, version, locktime, all_inputs, all_outputs, index, locking, None{}, amount}

def script_instructions(s: Script.Script) -> +List<Script.Instruction>:
  match s:
    case Script.Script{instructions}:
      instructions

def script_eval(+policy: PackagePolicy, +unlock: Script.Script, +lock: Script.Script, +spend: SpendTransaction, +index: U32, amount: U64.U64) -> Result<&2, &2, PackageError, Unit>:
  match policy:
    case PackagePolicy{script_policy, +budget, _, _, _, _}:
      +context = script_signatures.view(policy, spend, index, lock, amount)
      script_terminal(Engine.evaluate_script(budget, budget, script_instructions(unlock), script_instructions(lock), script_policy, Some{context}), index)

def verify_input.parsed(unlock: Result<&2, &2, Script.ScriptError, Script.Script>, lock: Result<&2, &2, Script.ScriptError, Script.Script>, +index: U32, policy: PackagePolicy, spend: SpendTransaction, amount: U64.U64) -> Result<&2, &2, PackageError, Unit>:
  match unlock:
    case Fail{error}:
      Fail{ScriptMalformed{index, error}}
    case Done{unlocking}:
      match lock:
        case Fail{error}:
          Fail{ScriptMalformed{index, error}}
        case Done{locking}:
          script_eval(policy, unlocking, locking, spend, index, amount)

def verify_input.amount(amount: Result<&2, &2, Value.TxValueError, U64.U64>, input: Tx.TxInBytes, source: Tx.TxOutBytes, index: U32, policy: PackagePolicy, spend: SpendTransaction) -> Result<&2, &2, PackageError, Unit>:
  match amount:
    case Fail{error}:
      Fail{ValueFailure{error}}
    case Done{value}:
      match input:
        case Tx.TxInBytes{_, unlocking, _}:
          match source:
            case Tx.TxOutBytes{_, locking}:
              verify_input.parsed(Script.parse_script(unlocking), Script.parse_script(locking), index, policy, spend, value)

def verify_inputs(inputs: +List<Tx.TxInBytes>, resolved: +List<Tx.TxOutBytes>, so_far: Result<&2, &2, PackageError, Unit>, +index: U32, +policy: PackagePolicy, +spend: SpendTransaction) -> Result<&2, &2, PackageError, Unit>:
  match inputs:
    case Nil{}:
      so_far
    case Con{input, rest}:
      match resolved:
        case Nil{}:
          Fail{MissingParentOutput{}}
        case Con{+source, remaining_sources}:
          match so_far:
            case Fail{error}:
              Fail{error}
            case Done{_}:
              verify_inputs(rest, remaining_sources, verify_input.amount(Value.sat_u64(source), input, source, index, policy, spend), U32.add(index, 1), policy, spend)

def value_error(error: Value.TxValueError) -> PackageError:
  match error:
    case Value.MissingSource{}:
      MissingParentOutput{}
    case Value.InsufficientFunds{}:
      InsufficientInputValue{}
    case other:
      ValueFailure{other}

def verify_spend_scripts.outputs(outputs: Result<&2, &2, PackageError, +List<Sighash.Output>>, +inputs: +List<Tx.TxInBytes>, resolved: +List<Tx.TxOutBytes>, version: U32, locktime: U32, policy: PackagePolicy) -> Result<&2, &2, PackageError, Unit>:
  match outputs:
    case Fail{error}:
      Fail{error}
    case Done{all_outputs}:
      verify_inputs(inputs, resolved, Done{Unit{}}, 0, policy, SpendTransaction{version, locktime, map_inputs(inputs), all_outputs})

def verify_spend_scripts.resolved(resolved: Result<&2, &2, Value.TxValueError, +List<Tx.TxOutBytes>>, tx: Tx.TransactionBytes, policy: PackagePolicy) -> Result<&2, &2, PackageError, Unit>:
  match resolved:
    case Fail{error}:
      Fail{value_error(error)}
    case Done{sources}:
      match tx:
        case Tx.TransactionBytes{version, inputs, outputs, locktime}:
          verify_spend_scripts.outputs(map_outputs(outputs, Done{Nil{}}), inputs, sources, version, locktime, policy)

def verify_unmined.finish(scripts: Result<&2, &2, PackageError, Unit>, fee: U64.U64) -> Result<&2, &2, PackageError, U64.U64>:
  match scripts:
    case Fail{error}:
      Fail{error}
    case Done{_}:
      Done{fee}

def verify_unmined.fee(fee_ok: Bool, +tx: Tx.TransactionBytes, sources: +List<Value.SourceOutput>, policy: PackagePolicy, fee: U64.U64) -> Result<&2, &2, PackageError, U64.U64>:
  match fee_ok:
    case False{}:
      Fail{FeeBelowPolicy{}}
    case True{}:
      match tx:
        case Tx.TransactionBytes{_, inputs, _, _}:
          verify_unmined.finish(verify_spend_scripts.resolved(Value.resolve_inputs(inputs, sources), tx, policy), fee)

def fee_allowed(order: Cmp) -> Bool:
  match order:
    case LT{}:
      False{}
    case _:
      True{}

def verify_unmined.values(values: Result<&2, &2, Value.TxValueError, Value.SpendContext>, tx: Tx.TransactionBytes, sources: +List<Value.SourceOutput>, +policy: PackagePolicy) -> Result<&2, &2, PackageError, U64.U64>:
  match values:
    case Fail{error}:
      Fail{value_error(error)}
    case Done{Value.SpendContext{_, _, +fee}}:
      match policy:
        case PackagePolicy{_, _, _, minimum, _, _}:
          verify_unmined.fee(fee_allowed(U64.cmp_u64(fee, minimum)), tx, sources, policy, fee)

def verify_unmined.finality(finality: Result<&2, &2, PackageError, Unit>, +tx: Tx.TransactionBytes, +sources: +List<Value.SourceOutput>, policy: PackagePolicy) -> Result<&2, &2, PackageError, U64.U64>:
  match finality:
    case Fail{error}:
      Fail{error}
    case Done{_}:
      verify_unmined.values(Value.validate_spend(tx, Value.Standard{}, Tx.max_money(), sources), tx, sources, policy)

def verify_unmined(+tx: Tx.TransactionBytes, sources: +List<Value.SourceOutput>, +policy: PackagePolicy) -> Result<&2, &2, PackageError, U64.U64>:
  match tx:
    case Tx.TransactionBytes{_, inputs, _, locktime}:
      match policy:
        case PackagePolicy{_, _, context, _, _, _}:
          verify_unmined.finality(check_finality(locktime, inputs, context), tx, sources, policy)

def push_verified.sum(added: Result<&2, &2, U64.AmountError, U64.U64>, source: Value.SourceOutput, txid: +List<U32>, sources: +List<Value.SourceOutput>) -> Result<&2, &2, PackageError, CheckedPrefix>:
  match added:
    case Fail{_}:
      Fail{FeeOverflow{}}
    case Done{total}:
      Done{CheckedPrefix{Con{source, sources}, total, Some{txid}}}

def push_verified(fee: Result<&2, &2, PackageError, U64.U64>, +tx: Tx.TransactionBytes, sources: +List<Value.SourceOutput>, total: U64.U64) -> Result<&2, &2, PackageError, CheckedPrefix>:
  match fee:
    case Fail{error}:
      Fail{error}
    case Done{value}:
      match tx:
        case Tx.TransactionBytes{_, _, outputs, _}:
          +id = Tx.txid(tx)
          push_verified.sum(U64.add(total, value), Value.SourceOutput{id, outputs}, id, sources)

def verify_record(record: Wire.BeefV2Record, prefix: CheckedPrefix, policy: PackagePolicy) -> Result<&2, &2, PackageError, CheckedPrefix>:
  match record:
    case Wire.TxidOnlyV2{_}:
      Fail{MissingParentOutput{}}
    case Wire.RawBeefV2{+tx, attach}:
      match attach:
        case Wire.NoBump{}:
          match prefix:
            case CheckedPrefix{+sources, total, _}:
              push_verified(verify_unmined(tx, sources, policy), tx, sources, total)
        case Wire.BumpAt{_}:
          match prefix:
            case CheckedPrefix{sources, total, _}:
              push_verified(Done{U64.U64{0, 0}}, tx, sources, total)

def verify_records(records: +List<Wire.BeefV2Record>, prefix: Result<&2, &2, PackageError, CheckedPrefix>, +policy: PackagePolicy) -> Result<&2, &2, PackageError, CheckedPrefix>:
  match records:
    case Nil{}:
      prefix
    case Con{record, rest}:
      match prefix:
        case Fail{error}:
          Fail{error}
        case Done{verified}:
          verify_records(rest, verify_record(record, verified, policy), policy)

def package_result(prefix: Result<&2, &2, PackageError, CheckedPrefix>) -> Result<&2, &2, PackageError, PackageResult>:
  match prefix:
    case Fail{error}:
      Fail{error}
    case Done{CheckedPrefix{_, fee, subject}}:
      match subject:
        case None{}:
          Fail{MissingRecords{}}
        case Some{txid}:
          Done{FullSpvVerified{txid, fee}}

def verify_graph_records(beef: Wire.BeefV2, policy: PackagePolicy) -> Result<&2, &2, PackageError, PackageResult>:
  match beef:
    case Wire.BeefV2{_, records}:
      package_result(verify_records(records, Done{CheckedPrefix{Nil{}, U64.U64{0, 0}, None{}}}, policy))

def graph_error(error: Graph.GraphError) -> PackageError:
  match error:
    case Graph.MissingDependency{}:
      MissingParentOutput{}
    case other:
      GraphFailure{other}

def verify_graph_status(status: Graph.GraphStatus, beef: Wire.BeefV2, policy: PackagePolicy) -> Result<&2, &2, PackageError, PackageResult>:
  match status:
    case Graph.GraphVerified{}:
      verify_graph_records(beef, policy)
    case Graph.GraphKnownAssumed{}:
      Fail{MissingParentOutput{}}
    case Graph.GraphStructural{}:
      Fail{UntrustedAnchor{}}
    case Graph.GraphUntrustedAnchor{}:
      Fail{UntrustedAnchor{}}

def verify_graph(checked: Result<&2, &2, Graph.GraphError, Graph.GraphOk>, beef: Wire.BeefV2, policy: PackagePolicy) -> Result<&2, &2, PackageError, PackageResult>:
  match checked:
    case Fail{error}:
      Fail{graph_error(error)}
    case Done{Graph.GraphOk{_, _, _, status}}:
      verify_graph_status(status, beef, policy)

def verify_beef_v2(+beef: Wire.BeefV2, view: Spv.ChainView, policy: PackagePolicy) -> Result<&2, &2, PackageError, PackageResult>:
  verify_graph(Graph.graph_verify(beef, view, Nil{}), beef, policy)

def verify_v2_wire(parsed: Result<&2, &2, Wire.BeefWireError, Wire.BeefV2>, view: Spv.ChainView, policy: PackagePolicy) -> Result<&2, &2, PackageError, PackageResult>:
  match parsed:
    case Fail{error}:
      Fail{WireFailure{error}}
    case Done{beef}:
      verify_beef_v2(beef, view, policy)

def verify_v1_wire(parsed: Result<&2, &2, Wire.BeefWireError, Wire.BeefV1>, view: Spv.ChainView, policy: PackagePolicy) -> Result<&2, &2, PackageError, PackageResult>:
  match parsed:
    case Fail{error}:
      Fail{WireFailure{error}}
    case Done{beef}:
      verify_beef_v2(Graph.project_v1(beef), view, policy)

def verify_beef_spv(+bytes: +List<U32>, view: Spv.ChainView, policy: PackagePolicy) -> Result<&2, &2, PackageError, PackageResult>:
  match bytes:
    case Con{1, Con{0, Con{190, Con{239, _}}}}:
      verify_v1_wire(Wire.deserialize_checked(bytes), view, policy)
    case _:
      verify_v2_wire(Wire.deserialize_v2_checked(bytes), view, policy)

# Return a deterministic, deduplicated set of BUMP heights for the host's
# canonical header lookup. The checked wire parsers reject malformed packages.
# The resulting heights only describe the envelope. Proof, anchor, graph and
# Script checks still run through the package verifier.
def compare_first_bump_height(height: U64.U64, heights: +List<U64.U64>) -> Cmp:
  match heights:
    case Nil{}:
      LT{}
    case head <> _:
      U64.cmp_u64(height, head)

def insert_bump_height.go(+height: U64.U64, heights: +List<U64.U64>, order: Cmp) -> +List<U64.U64>:
  match heights order:
    case Nil{} _:
      [height]
    case head <> rest LT{}:
      height <> head <> rest
    case head <> rest EQ{}:
      head <> rest
    case head <> +rest GT{}:
      head <> insert_bump_height.go(height, rest, compare_first_bump_height(height, rest))

def insert_bump_height(+height: U64.U64, +heights: +List<U64.U64>) -> +List<U64.U64>:
  insert_bump_height.go(height, heights, compare_first_bump_height(height, heights))

def collect_bump_heights(bumps: +List<BumpWire.Bump>, heights: +List<U64.U64>) -> +List<U64.U64>:
  match bumps:
    case Nil{}:
      heights
    case BumpWire.Bump{height, _, _} <> rest:
      collect_bump_heights(rest, insert_bump_height(height, heights))

def proof_heights_v1(parsed: Result<&2, &2, Wire.BeefWireError, Wire.BeefV1>) -> Result<&2, &2, PackageError, +List<U64.U64>>:
  match parsed:
    case Fail{error}:
      Fail{WireFailure{error}}
    case Done{Wire.BeefV1{bumps, _}}:
      Done{collect_bump_heights(bumps, [])}

def proof_heights_v2(parsed: Result<&2, &2, Wire.BeefWireError, Wire.BeefV2>) -> Result<&2, &2, PackageError, +List<U64.U64>>:
  match parsed:
    case Fail{error}:
      Fail{WireFailure{error}}
    case Done{Wire.BeefV2{bumps, _}}:
      Done{collect_bump_heights(bumps, [])}

def proof_heights_atomic(parsed: Result<&2, &2, Atomic.AtomicError, Atomic.AtomicParts>) -> Result<&2, &2, PackageError, +List<U64.U64>>:
  match parsed:
    case Fail{error}:
      Fail{AtomicFailure{error}}
    case Done{Atomic.AtomicParts{_, Wire.BeefV2{bumps, _}}}:
      Done{collect_bump_heights(bumps, [])}

def required_header_heights(+bytes: +List<U32>) -> Result<&2, &2, PackageError, +List<U64.U64>>:
  match bytes:
    case Con{1, Con{1, Con{1, Con{1, _}}}}:
      proof_heights_atomic(Atomic.atomic_parse(bytes))
    case Con{1, Con{0, Con{190, Con{239, _}}}}:
      proof_heights_v1(Wire.deserialize_checked(bytes))
    case _:
      proof_heights_v2(Wire.deserialize_v2_checked(bytes))

def atomic_error(error: Atomic.AtomicError) -> PackageError:
  match error:
    case Atomic.MissingDependency{}:
      MissingParentOutput{}
    case Atomic.Graph{e}:
      graph_error(e)
    case other:
      AtomicFailure{other}

def atomic_subject(verified: Result<&2, &2, PackageError, PackageResult>, subject: +List<U32>) -> Result<&2, &2, PackageError, PackageResult>:
  match verified:
    case Fail{error}:
      Fail{error}
    case Done{FullSpvVerified{_, total}}:
      Done{FullSpvVerified{subject, total}}

def verify_atomic_closed(atomic: Result<&2, &2, Atomic.AtomicError, Atomic.AtomicOk>, beef: Wire.BeefV2, policy: PackagePolicy, subject: +List<U32>) -> Result<&2, &2, PackageError, PackageResult>:
  match atomic:
    case Fail{error}:
      Fail{atomic_error(error)}
    case Done{_}:
      atomic_subject(verify_graph_records(beef, policy), subject)

def verify_atomic_graph.status(status: Graph.GraphStatus, +beef: Wire.BeefV2, view: Spv.ChainView, policy: PackagePolicy, +subject: +List<U32>) -> Result<&2, &2, PackageError, PackageResult>:
  match status:
    case Graph.GraphVerified{}:
      verify_atomic_closed(Atomic.verify_atomic.inner(view, Nil{}, subject, beef, True{}), beef, policy, subject)
    case Graph.GraphKnownAssumed{}:
      Fail{MissingParentOutput{}}
    case Graph.GraphStructural{}:
      Fail{UntrustedAnchor{}}
    case Graph.GraphUntrustedAnchor{}:
      Fail{UntrustedAnchor{}}

def verify_atomic_graph(checked: Result<&2, &2, Graph.GraphError, Graph.GraphOk>, beef: Wire.BeefV2, view: Spv.ChainView, policy: PackagePolicy, subject: +List<U32>) -> Result<&2, &2, PackageError, PackageResult>:
  match checked:
    case Fail{error}:
      Fail{graph_error(error)}
    case Done{Graph.GraphOk{_, _, _, status}}:
      verify_atomic_graph.status(status, beef, view, policy, subject)

def verify_atomic_wire(parsed: Result<&2, &2, Atomic.AtomicError, Atomic.AtomicParts>, +view: Spv.ChainView, policy: PackagePolicy) -> Result<&2, &2, PackageError, PackageResult>:
  match parsed:
    case Fail{error}:
      Fail{AtomicFailure{error}}
    case Done{Atomic.AtomicParts{subject, +beef}}:
      verify_atomic_graph(Graph.graph_verify(beef, view, Nil{}), beef, view, policy, subject)

def verify_atomic_spv(bytes: +List<U32>, view: Spv.ChainView, policy: PackagePolicy) -> Result<&2, &2, PackageError, PackageResult>:
  verify_atomic_wire(Atomic.atomic_parse(bytes), view, policy)

# ------------------------------------------------------------------------------
# BRC-67 bounded receipt profile (bsv-spv-receipt-profile)
#
# Reuses the exact same BEEF/Atomic graph checks and per-unmined-record
# verify_unmined (finality, conservation, caller minimum_tx_fee, Script), while
# binding strict subject-fee positivity (inputs > outputs on the exact received
# subject), explicit or default BRC-67 payment terms (locktime + ordered input
# sequences), and mined-subject spend-evidence boundaries.
# ------------------------------------------------------------------------------

def receipt_bytes_eq(a: +List<U32>, b: +List<U32>) -> Bool:
  match a:
    case Nil{}:
      match b:
        case Nil{}:
          True{}
        case _:
          False{}
    case Con{ah, at}:
      match b:
        case Nil{}:
          False{}
        case Con{bh, bt}:
          U32.is_eq(ah, bh) && receipt_bytes_eq(at, bt)

def terms.pick(eq: Bool, err: PackageError, next: Result<&2, &2, PackageError, Unit>) -> Result<&2, &2, PackageError, Unit>:
  match eq:
    case False{}:
      Fail{err}
    case True{}:
      next

def input_sequence(input: Tx.TxInBytes) -> U32:
  match input:
    case Tx.TxInBytes{_, _, sequence}:
      sequence

def terms.check_all_final(inputs: +List<Tx.TxInBytes>, +index: U32) -> Result<&2, &2, PackageError, Unit>:
  match inputs:
    case Nil{}:
      Done{Unit{}}
    case Con{input, rest}:
      terms.pick(U32.is_eq(input_sequence(input), 4294967295), PaymentTermsSequenceMismatch{index}, terms.check_all_final(rest, U32.add(index, 1)))

def terms.check_exact(inputs: +List<Tx.TxInBytes>, expected: +List<U32>, +index: U32) -> Result<&2, &2, PackageError, Unit>:
  match inputs:
    case Nil{}:
      match expected:
        case Nil{}:
          Done{Unit{}}
        case _:
          Fail{PaymentTermsSequenceCountMismatch{}}
    case Con{input, rest_in}:
      match expected:
        case Nil{}:
          Fail{PaymentTermsSequenceCountMismatch{}}
        case Con{exp_seq, rest_exp}:
          terms.pick(U32.is_eq(input_sequence(input), exp_seq), PaymentTermsSequenceMismatch{index}, terms.check_exact(rest_in, rest_exp, U32.add(index, 1)))

def terms.check_exact_len(eq_len: Bool, inputs: +List<Tx.TxInBytes>, expected: +List<U32>) -> Result<&2, &2, PackageError, Unit>:
  match eq_len:
    case False{}:
      Fail{PaymentTermsSequenceCountMismatch{}}
    case True{}:
      terms.check_exact(inputs, expected, 0)

def terms.check_sequences(+inputs: +List<Tx.TxInBytes>, expected: ExpectedSequences) -> Result<&2, &2, PackageError, Unit>:
  match expected:
    case AllFinalSequences{}:
      terms.check_all_final(inputs, 0)
    case ExactSequences{+seqs}:
      terms.check_exact_len(Nat.is_eq(List.length(&2, Tx.TxInBytes, inputs), List.length(&2, U32, seqs)), inputs, seqs)

def terms.check_locktime(eq_lt: Bool, inputs: +List<Tx.TxInBytes>, expected: ExpectedSequences) -> Result<&2, &2, PackageError, Unit>:
  match eq_lt:
    case False{}:
      Fail{PaymentTermsLocktimeMismatch{}}
    case True{}:
      terms.check_sequences(inputs, expected)

def check_payment_terms(tx: Tx.TransactionBytes, terms: PaymentTerms) -> Result<&2, &2, PackageError, Unit>:
  match tx:
    case Tx.TransactionBytes{_, inputs, _, locktime}:
      match terms:
        case PaymentTerms{exp_locktime, exp_sequences}:
          terms.check_locktime(U32.is_eq(locktime, exp_locktime), inputs, exp_sequences)

def fee_is_positive(order: Cmp) -> Bool:
  match order:
    case GT{}:
      True{}
    case _:
      False{}

def check_receipt_subject.terms_done(chk: Result<&2, &2, PackageError, Unit>, txid: +List<U32>, subject_fee: U64.U64, total: U64.U64) -> Result<&2, &2, PackageError, ReceiptResult>:
  match chk:
    case Fail{error}:
      Fail{error}
    case Done{_}:
      Done{ReceiptVerified{txid, subject_fee, total}}

def check_receipt_subject.pos(pos: Bool, txid: +List<U32>, tx: Tx.TransactionBytes, subject_fee: U64.U64, total: U64.U64, terms: PaymentTerms) -> Result<&2, &2, PackageError, ReceiptResult>:
  match pos:
    case False{}:
      Fail{SubjectFeeNotPositive{}}
    case True{}:
      check_receipt_subject.terms_done(check_payment_terms(tx, terms), txid, subject_fee, total)

def check_receipt_subject.mined(allow_mined: Bool, txid: +List<U32>, total: U64.U64) -> Result<&2, &2, PackageError, ReceiptResult>:
  match allow_mined:
    case False{}:
      Fail{MinedSubjectMissingSpendEvidence{}}
    case True{}:
      Done{ConfirmedInclusionVerified{txid, total}}

def check_receipt_subject(txid: +List<U32>, status: SubjectStatus, total: U64.U64, terms: PaymentTerms, allow_mined: Bool) -> Result<&2, &2, PackageError, ReceiptResult>:
  match status:
    case SubjectMined{_}:
      check_receipt_subject.mined(allow_mined, txid, total)
    case SubjectUnmined{tx, +subject_fee}:
      check_receipt_subject.pos(fee_is_positive(U64.cmp_u64(subject_fee, U64.U64{0, 0})), txid, tx, subject_fee, total, terms)

def update_matched_subject.choose(hit: Bool, sub: SubjectStatus, prev: Maybe<&2, SubjectStatus>) -> Maybe<&2, SubjectStatus>:
  match hit:
    case True{}:
      Some{sub}
    case False{}:
      prev

def update_matched_subject(target: Maybe<&2, +List<U32>>, id: +List<U32>, sub: SubjectStatus, prev: Maybe<&2, SubjectStatus>) -> Maybe<&2, SubjectStatus>:
  match target:
    case None{}:
      prev
    case Some{want}:
      update_matched_subject.choose(receipt_bytes_eq(id, want), sub, prev)

def push_receipt.sum(added: Result<&2, &2, U64.AmountError, U64.U64>, source: Value.SourceOutput, +txid: +List<U32>, sources: +List<Value.SourceOutput>, +sub: SubjectStatus, target: Maybe<&2, +List<U32>>, prev_match: Maybe<&2, SubjectStatus>) -> Result<&2, &2, PackageError, ReceiptPrefix>:
  match added:
    case Fail{_}:
      Fail{FeeOverflow{}}
    case Done{total}:
      Done{ReceiptPrefix{Con{source, sources}, total, Some{txid}, Some{sub}, update_matched_subject(target, txid, sub, prev_match)}}

def push_receipt_unmined(fee: Result<&2, &2, PackageError, U64.U64>, +tx: Tx.TransactionBytes, sources: +List<Value.SourceOutput>, total: U64.U64, target: Maybe<&2, +List<U32>>, prev_match: Maybe<&2, SubjectStatus>) -> Result<&2, &2, PackageError, ReceiptPrefix>:
  match fee:
    case Fail{error}:
      Fail{error}
    case Done{+value}:
      match tx:
        case Tx.TransactionBytes{_, _, outputs, _}:
          +id = Tx.txid(tx)
          push_receipt.sum(U64.add(total, value), Value.SourceOutput{id, outputs}, id, sources, SubjectUnmined{tx, value}, target, prev_match)

def push_receipt_mined(+tx: Tx.TransactionBytes, sources: +List<Value.SourceOutput>, total: U64.U64, target: Maybe<&2, +List<U32>>, prev_match: Maybe<&2, SubjectStatus>) -> Result<&2, &2, PackageError, ReceiptPrefix>:
  match tx:
    case Tx.TransactionBytes{_, _, outputs, _}:
      +id = Tx.txid(tx)
      push_receipt.sum(U64.add(total, U64.U64{0, 0}), Value.SourceOutput{id, outputs}, id, sources, SubjectMined{tx}, target, prev_match)

def verify_receipt_record(record: Wire.BeefV2Record, prefix: ReceiptPrefix, policy: PackagePolicy, target: Maybe<&2, +List<U32>>) -> Result<&2, &2, PackageError, ReceiptPrefix>:
  match record:
    case Wire.TxidOnlyV2{_}:
      Fail{MissingParentOutput{}}
    case Wire.RawBeefV2{+tx, attach}:
      match attach:
        case Wire.NoBump{}:
          match prefix:
            case ReceiptPrefix{+sources, total, _, _, prev_match}:
              push_receipt_unmined(verify_unmined(tx, sources, policy), tx, sources, total, target, prev_match)
        case Wire.BumpAt{_}:
          match prefix:
            case ReceiptPrefix{sources, total, _, _, prev_match}:
              push_receipt_mined(tx, sources, total, target, prev_match)

def verify_receipt_records(records: +List<Wire.BeefV2Record>, prefix: Result<&2, &2, PackageError, ReceiptPrefix>, +policy: PackagePolicy, +target: Maybe<&2, +List<U32>>) -> Result<&2, &2, PackageError, ReceiptPrefix>:
  match records:
    case Nil{}:
      prefix
    case Con{record, rest}:
      match prefix:
        case Fail{error}:
          Fail{error}
        case Done{verified}:
          verify_receipt_records(rest, verify_receipt_record(record, verified, policy, target), policy, target)

def finalize_receipt_beef(prefix: Result<&2, &2, PackageError, ReceiptPrefix>, terms: PaymentTerms, allow_mined: Bool) -> Result<&2, &2, PackageError, ReceiptResult>:
  match prefix:
    case Fail{error}:
      Fail{error}
    case Done{ReceiptPrefix{_, total, m_txid, m_sub, _}}:
      match m_txid:
        case None{}:
          Fail{MissingRecords{}}
        case Some{txid}:
          match m_sub:
            case None{}:
              Fail{MissingRecords{}}
            case Some{sub}:
              check_receipt_subject(txid, sub, total, terms, allow_mined)

def finalize_receipt_atomic(prefix: Result<&2, &2, PackageError, ReceiptPrefix>, subject: +List<U32>, terms: PaymentTerms, allow_mined: Bool) -> Result<&2, &2, PackageError, ReceiptResult>:
  match prefix:
    case Fail{error}:
      Fail{error}
    case Done{ReceiptPrefix{_, total, _, _, m_sub}}:
      match m_sub:
        case None{}:
          Fail{MissingRecords{}}
        case Some{sub}:
          check_receipt_subject(subject, sub, total, terms, allow_mined)

def verify_beef_receipt_records(beef: Wire.BeefV2, policy: PackagePolicy, terms: PaymentTerms) -> Result<&2, &2, PackageError, ReceiptResult>:
  match beef:
    case Wire.BeefV2{_, records}:
      finalize_receipt_beef(verify_receipt_records(records, Done{ReceiptPrefix{Nil{}, U64.U64{0, 0}, None{}, None{}, None{}}}, policy, None{}), terms, False{})

def verify_beef_receipt.status(status: Graph.GraphStatus, beef: Wire.BeefV2, policy: PackagePolicy, terms: PaymentTerms) -> Result<&2, &2, PackageError, ReceiptResult>:
  match status:
    case Graph.GraphVerified{}:
      verify_beef_receipt_records(beef, policy, terms)
    case Graph.GraphKnownAssumed{}:
      Fail{MissingParentOutput{}}
    case Graph.GraphStructural{}:
      Fail{UntrustedAnchor{}}
    case Graph.GraphUntrustedAnchor{}:
      Fail{UntrustedAnchor{}}

def verify_beef_receipt.graph(checked: Result<&2, &2, Graph.GraphError, Graph.GraphOk>, beef: Wire.BeefV2, policy: PackagePolicy, terms: PaymentTerms) -> Result<&2, &2, PackageError, ReceiptResult>:
  match checked:
    case Fail{error}:
      Fail{graph_error(error)}
    case Done{Graph.GraphOk{_, _, _, status}}:
      verify_beef_receipt.status(status, beef, policy, terms)

def verify_beef_v2_receipt(+beef: Wire.BeefV2, view: Spv.ChainView, policy: PackagePolicy, terms: PaymentTerms) -> Result<&2, &2, PackageError, ReceiptResult>:
  verify_beef_receipt.graph(Graph.graph_verify(beef, view, Nil{}), beef, policy, terms)

def verify_v2_receipt_wire(parsed: Result<&2, &2, Wire.BeefWireError, Wire.BeefV2>, view: Spv.ChainView, policy: PackagePolicy, terms: PaymentTerms) -> Result<&2, &2, PackageError, ReceiptResult>:
  match parsed:
    case Fail{error}:
      Fail{WireFailure{error}}
    case Done{beef}:
      verify_beef_v2_receipt(beef, view, policy, terms)

def verify_v1_receipt_wire(parsed: Result<&2, &2, Wire.BeefWireError, Wire.BeefV1>, view: Spv.ChainView, policy: PackagePolicy, terms: PaymentTerms) -> Result<&2, &2, PackageError, ReceiptResult>:
  match parsed:
    case Fail{error}:
      Fail{WireFailure{error}}
    case Done{beef}:
      verify_beef_v2_receipt(Graph.project_v1(beef), view, policy, terms)

def verify_beef_receipt(+bytes: +List<U32>, view: Spv.ChainView, policy: PackagePolicy, terms: PaymentTerms) -> Result<&2, &2, PackageError, ReceiptResult>:
  match bytes:
    case Con{1, Con{0, Con{190, Con{239, _}}}}:
      verify_v1_receipt_wire(Wire.deserialize_checked(bytes), view, policy, terms)
    case _:
      verify_v2_receipt_wire(Wire.deserialize_v2_checked(bytes), view, policy, terms)

def verify_atomic_receipt_records(beef: Wire.BeefV2, policy: PackagePolicy, +subject: +List<U32>, terms: PaymentTerms, allow_mined: Bool) -> Result<&2, &2, PackageError, ReceiptResult>:
  match beef:
    case Wire.BeefV2{_, records}:
      finalize_receipt_atomic(verify_receipt_records(records, Done{ReceiptPrefix{Nil{}, U64.U64{0, 0}, None{}, None{}, None{}}}, policy, Some{subject}), subject, terms, allow_mined)

def verify_atomic_receipt.closed(atomic: Result<&2, &2, Atomic.AtomicError, Atomic.AtomicOk>, beef: Wire.BeefV2, policy: PackagePolicy, subject: +List<U32>, terms: PaymentTerms, allow_mined: Bool) -> Result<&2, &2, PackageError, ReceiptResult>:
  match atomic:
    case Fail{error}:
      Fail{atomic_error(error)}
    case Done{_}:
      verify_atomic_receipt_records(beef, policy, subject, terms, allow_mined)

def verify_atomic_receipt.status(status: Graph.GraphStatus, +beef: Wire.BeefV2, view: Spv.ChainView, policy: PackagePolicy, +subject: +List<U32>, terms: PaymentTerms, allow_mined: Bool) -> Result<&2, &2, PackageError, ReceiptResult>:
  match status:
    case Graph.GraphVerified{}:
      verify_atomic_receipt.closed(Atomic.verify_atomic.inner(view, Nil{}, subject, beef, True{}), beef, policy, subject, terms, allow_mined)
    case Graph.GraphKnownAssumed{}:
      Fail{MissingParentOutput{}}
    case Graph.GraphStructural{}:
      Fail{UntrustedAnchor{}}
    case Graph.GraphUntrustedAnchor{}:
      Fail{UntrustedAnchor{}}

def verify_atomic_receipt.graph(checked: Result<&2, &2, Graph.GraphError, Graph.GraphOk>, beef: Wire.BeefV2, view: Spv.ChainView, policy: PackagePolicy, subject: +List<U32>, terms: PaymentTerms, allow_mined: Bool) -> Result<&2, &2, PackageError, ReceiptResult>:
  match checked:
    case Fail{error}:
      Fail{graph_error(error)}
    case Done{Graph.GraphOk{_, _, _, status}}:
      verify_atomic_receipt.status(status, beef, view, policy, subject, terms, allow_mined)

def verify_atomic_receipt.wire(parsed: Result<&2, &2, Atomic.AtomicError, Atomic.AtomicParts>, +view: Spv.ChainView, policy: PackagePolicy, terms: PaymentTerms, allow_mined: Bool) -> Result<&2, &2, PackageError, ReceiptResult>:
  match parsed:
    case Fail{error}:
      Fail{AtomicFailure{error}}
    case Done{Atomic.AtomicParts{subject, +beef}}:
      verify_atomic_receipt.graph(Graph.graph_verify(beef, view, Nil{}), beef, view, policy, subject, terms, allow_mined)

def verify_atomic_receipt(bytes: +List<U32>, view: Spv.ChainView, policy: PackagePolicy, terms: PaymentTerms) -> Result<&2, &2, PackageError, ReceiptResult>:
  verify_atomic_receipt.wire(Atomic.atomic_parse(bytes), view, policy, terms, False{})

# BRC-100 internalizeAction helper: enforces default BRC-67 receipt terms
# (locktime == 0, all sequences == UINT_MAX) and positive subject fee on
# unmined received payments (returning ReceiptVerified), while preserving the
# separately scoped confirmed-payment inclusion path when the subject carries a
# verified BUMP (returning ConfirmedInclusionVerified, never ReceiptVerified or
# FullSpvVerified).
def verify_atomic_internalize_default(bytes: +List<U32>, view: Spv.ChainView, policy: PackagePolicy) -> Result<&2, &2, PackageError, ReceiptResult>:
  verify_atomic_receipt.wire(Atomic.atomic_parse(bytes), view, policy, default_payment_terms(), True{})

# ------------------------------------------------------------------------------
# BRC-9 step 12 payment fulfillment over BRC-67 receipt verification
#
# Separates funded inclusion / spend validity (ReceiptVerified /
# ConfirmedInclusionVerified) from invoice fulfillment (PaymentFulfilled /
# ConfirmedPaymentFulfilled). Each ExpectedOutput must match a distinct subject
# transaction output with exact locking_script bytes and satoshis >= requested.
# ------------------------------------------------------------------------------

type OneOutputMatch is Data:
  OneMatched{}
  OneScriptShort{}
  OneDifferentScript{}

type ScanAcc is Data:
  ScanSearching{prefix_rev: +List<Tx.TxOutBytes>, saw_script: Bool}
  ScanMatched{remaining_rev: +List<Tx.TxOutBytes>}

def match_output.amount(amount: Result<&2, &2, Value.TxValueError, U64.U64>, exp_sats: U64.U64) -> Bool:
  match amount:
    case Fail{_}:
      False{}
    case Done{actual}:
      fee_allowed(U64.cmp_u64(actual, exp_sats))

def classify_output.go(script_ok: Bool, amount_ok: Bool) -> OneOutputMatch:
  match script_ok amount_ok:
    case True{} True{}:
      OneMatched{}
    case True{} False{}:
      OneScriptShort{}
    case False{} _:
      OneDifferentScript{}

def classify_output(+out: Tx.TxOutBytes, exp_script: +List<U32>, exp_sats: U64.U64) -> OneOutputMatch:
  match out:
    case Tx.TxOutBytes{_, lock}:
      classify_output.go(receipt_bytes_eq(lock, exp_script), match_output.amount(Value.sat_u64(out), exp_sats))

def scan_step(acc: ScanAcc, out: Tx.TxOutBytes, kind: OneOutputMatch) -> ScanAcc:
  match acc kind:
    case ScanMatched{rem_rev} _:
      ScanMatched{Con{out, rem_rev}}
    case ScanSearching{prev, _} OneMatched{}:
      ScanMatched{prev}
    case ScanSearching{prev, _} OneScriptShort{}:
      ScanSearching{Con{out, prev}, True{}}
    case ScanSearching{prev, saw} OneDifferentScript{}:
      ScanSearching{Con{out, prev}, saw}

def scan_outputs(outputs: +List<Tx.TxOutBytes>, +exp_script: +List<U32>, +exp_sats: U64.U64, acc: ScanAcc) -> ScanAcc:
  match outputs:
    case Nil{}:
      acc
    case Con{+out, rest}:
      scan_outputs(rest, exp_script, exp_sats, scan_step(acc, out, classify_output(out, exp_script, exp_sats)))

def finish_scan(acc: ScanAcc) -> MatchOutputState:
  match acc:
    case ScanMatched{rem_rev}:
      MatchFound{List.reverse(&2, Tx.TxOutBytes, rem_rev)}
    case ScanSearching{_, True{}}:
      MatchShort{}
    case ScanSearching{_, False{}}:
      MatchAbsent{}

def consume_matching_output(outputs: +List<Tx.TxOutBytes>, exp_script: +List<U32>, exp_sats: U64.U64) -> MatchOutputState:
  finish_scan(scan_outputs(outputs, exp_script, exp_sats, ScanSearching{Nil{}, False{}}))

def verify_payment_one.res(found: MatchOutputState, index: U32) -> Result<&2, &2, PackageError, +List<Tx.TxOutBytes>>:
  match found:
    case MatchAbsent{}:
      Fail{PaymentScriptMismatch{index}}
    case MatchShort{}:
      Fail{PaymentAmountShort{index}}
    case MatchFound{remaining}:
      Done{remaining}

def verify_payment_one(so_far: Result<&2, &2, PackageError, +List<Tx.TxOutBytes>>, item: ExpectedOutput, index: U32) -> Result<&2, &2, PackageError, +List<Tx.TxOutBytes>>:
  match so_far:
    case Fail{err}:
      Fail{err}
    case Done{outputs}:
      match item:
        case ExpectedOutput{exp_script, exp_sats}:
          verify_payment_one.res(consume_matching_output(outputs, exp_script, exp_sats), index)

def verify_payment_outputs.done(so_far: Result<&2, &2, PackageError, +List<Tx.TxOutBytes>>) -> Result<&2, &2, PackageError, Unit>:
  match so_far:
    case Fail{err}:
      Fail{err}
    case Done{_}:
      Done{Unit{}}

def verify_payment_outputs.go(expected: +List<ExpectedOutput>, so_far: Result<&2, &2, PackageError, +List<Tx.TxOutBytes>>, +index: U32) -> Result<&2, &2, PackageError, Unit>:
  match expected:
    case Nil{}:
      verify_payment_outputs.done(so_far)
    case Con{item, rest_exp}:
      verify_payment_outputs.go(rest_exp, verify_payment_one(so_far, item, index), U32.add(index, 1))

def verify_payment_outputs(outputs: +List<Tx.TxOutBytes>, expected: +List<ExpectedOutput>) -> Result<&2, &2, PackageError, Unit>:
  match expected:
    case Nil{}:
      Fail{EmptyPaymentExpectation{}}
    case Con{item, rest_exp}:
      verify_payment_outputs.go(rest_exp, verify_payment_one(Done{outputs}, item, 0), 1)

def subject_tx_outputs(status: SubjectStatus) -> +List<Tx.TxOutBytes>:
  match status:
    case SubjectUnmined{Tx.TransactionBytes{_, _, outputs, _}, _}:
      outputs
    case SubjectMined{Tx.TransactionBytes{_, _, outputs, _}}:
      outputs

def payment_from_receipt(receipt: ReceiptResult, matched: Result<&2, &2, PackageError, Unit>) -> Result<&2, &2, PackageError, PaymentResult>:
  match receipt matched:
    case _ Fail{error}:
      Fail{error}
    case ReceiptVerified{txid, subject_fee, total_fee} Done{_}:
      Done{PaymentFulfilled{txid, subject_fee, total_fee}}
    case ConfirmedInclusionVerified{txid, total_fee} Done{_}:
      Done{ConfirmedPaymentFulfilled{txid, total_fee}}

def check_payment_subject.receipt(res: Result<&2, &2, PackageError, ReceiptResult>, outputs: +List<Tx.TxOutBytes>, expected: +List<ExpectedOutput>) -> Result<&2, &2, PackageError, PaymentResult>:
  match res:
    case Fail{error}:
      Fail{error}
    case Done{receipt}:
      payment_from_receipt(receipt, verify_payment_outputs(outputs, expected))

def check_payment_subject(txid: +List<U32>, +status: SubjectStatus, total: U64.U64, terms: PaymentTerms, expected: +List<ExpectedOutput>, allow_mined: Bool) -> Result<&2, &2, PackageError, PaymentResult>:
  check_payment_subject.receipt(check_receipt_subject(txid, status, total, terms, allow_mined), subject_tx_outputs(status), expected)

def finalize_payment_beef(prefix: Result<&2, &2, PackageError, ReceiptPrefix>, terms: PaymentTerms, expected: +List<ExpectedOutput>, allow_mined: Bool) -> Result<&2, &2, PackageError, PaymentResult>:
  match prefix:
    case Fail{error}:
      Fail{error}
    case Done{ReceiptPrefix{_, total, m_txid, m_sub, _}}:
      match m_txid:
        case None{}:
          Fail{MissingRecords{}}
        case Some{txid}:
          match m_sub:
            case None{}:
              Fail{MissingRecords{}}
            case Some{sub}:
              check_payment_subject(txid, sub, total, terms, expected, allow_mined)

def finalize_payment_atomic(prefix: Result<&2, &2, PackageError, ReceiptPrefix>, subject: +List<U32>, terms: PaymentTerms, expected: +List<ExpectedOutput>, allow_mined: Bool) -> Result<&2, &2, PackageError, PaymentResult>:
  match prefix:
    case Fail{error}:
      Fail{error}
    case Done{ReceiptPrefix{_, total, _, _, m_sub}}:
      match m_sub:
        case None{}:
          Fail{MissingRecords{}}
        case Some{sub}:
          check_payment_subject(subject, sub, total, terms, expected, allow_mined)

def verify_beef_payment_records(beef: Wire.BeefV2, policy: PackagePolicy, terms: PaymentTerms, expected: +List<ExpectedOutput>) -> Result<&2, &2, PackageError, PaymentResult>:
  match beef:
    case Wire.BeefV2{_, records}:
      finalize_payment_beef(verify_receipt_records(records, Done{ReceiptPrefix{Nil{}, U64.U64{0, 0}, None{}, None{}, None{}}}, policy, None{}), terms, expected, False{})

def verify_beef_payment.status(status: Graph.GraphStatus, beef: Wire.BeefV2, policy: PackagePolicy, terms: PaymentTerms, expected: +List<ExpectedOutput>) -> Result<&2, &2, PackageError, PaymentResult>:
  match status:
    case Graph.GraphVerified{}:
      verify_beef_payment_records(beef, policy, terms, expected)
    case Graph.GraphKnownAssumed{}:
      Fail{MissingParentOutput{}}
    case Graph.GraphStructural{}:
      Fail{UntrustedAnchor{}}
    case Graph.GraphUntrustedAnchor{}:
      Fail{UntrustedAnchor{}}

def verify_beef_payment.graph(checked: Result<&2, &2, Graph.GraphError, Graph.GraphOk>, beef: Wire.BeefV2, policy: PackagePolicy, terms: PaymentTerms, expected: +List<ExpectedOutput>) -> Result<&2, &2, PackageError, PaymentResult>:
  match checked:
    case Fail{error}:
      Fail{graph_error(error)}
    case Done{Graph.GraphOk{_, _, _, status}}:
      verify_beef_payment.status(status, beef, policy, terms, expected)

def verify_beef_v2_payment(+beef: Wire.BeefV2, view: Spv.ChainView, policy: PackagePolicy, terms: PaymentTerms, expected: +List<ExpectedOutput>) -> Result<&2, &2, PackageError, PaymentResult>:
  verify_beef_payment.graph(Graph.graph_verify(beef, view, Nil{}), beef, policy, terms, expected)

def verify_v2_payment_wire(parsed: Result<&2, &2, Wire.BeefWireError, Wire.BeefV2>, view: Spv.ChainView, policy: PackagePolicy, terms: PaymentTerms, expected: +List<ExpectedOutput>) -> Result<&2, &2, PackageError, PaymentResult>:
  match parsed:
    case Fail{error}:
      Fail{WireFailure{error}}
    case Done{beef}:
      verify_beef_v2_payment(beef, view, policy, terms, expected)

def verify_v1_payment_wire(parsed: Result<&2, &2, Wire.BeefWireError, Wire.BeefV1>, view: Spv.ChainView, policy: PackagePolicy, terms: PaymentTerms, expected: +List<ExpectedOutput>) -> Result<&2, &2, PackageError, PaymentResult>:
  match parsed:
    case Fail{error}:
      Fail{WireFailure{error}}
    case Done{beef}:
      verify_beef_v2_payment(Graph.project_v1(beef), view, policy, terms, expected)

def verify_beef_payment(+bytes: +List<U32>, view: Spv.ChainView, policy: PackagePolicy, terms: PaymentTerms, expected: +List<ExpectedOutput>) -> Result<&2, &2, PackageError, PaymentResult>:
  match bytes:
    case Con{1, Con{0, Con{190, Con{239, _}}}}:
      verify_v1_payment_wire(Wire.deserialize_checked(bytes), view, policy, terms, expected)
    case _:
      verify_v2_payment_wire(Wire.deserialize_v2_checked(bytes), view, policy, terms, expected)

def verify_atomic_payment_records(beef: Wire.BeefV2, policy: PackagePolicy, +subject: +List<U32>, terms: PaymentTerms, expected: +List<ExpectedOutput>, allow_mined: Bool) -> Result<&2, &2, PackageError, PaymentResult>:
  match beef:
    case Wire.BeefV2{_, records}:
      finalize_payment_atomic(verify_receipt_records(records, Done{ReceiptPrefix{Nil{}, U64.U64{0, 0}, None{}, None{}, None{}}}, policy, Some{subject}), subject, terms, expected, allow_mined)

def verify_atomic_payment.closed(atomic: Result<&2, &2, Atomic.AtomicError, Atomic.AtomicOk>, beef: Wire.BeefV2, policy: PackagePolicy, subject: +List<U32>, terms: PaymentTerms, expected: +List<ExpectedOutput>, allow_mined: Bool) -> Result<&2, &2, PackageError, PaymentResult>:
  match atomic:
    case Fail{error}:
      Fail{atomic_error(error)}
    case Done{_}:
      verify_atomic_payment_records(beef, policy, subject, terms, expected, allow_mined)

def verify_atomic_payment.status(status: Graph.GraphStatus, +beef: Wire.BeefV2, view: Spv.ChainView, policy: PackagePolicy, +subject: +List<U32>, terms: PaymentTerms, expected: +List<ExpectedOutput>, allow_mined: Bool) -> Result<&2, &2, PackageError, PaymentResult>:
  match status:
    case Graph.GraphVerified{}:
      verify_atomic_payment.closed(Atomic.verify_atomic.inner(view, Nil{}, subject, beef, True{}), beef, policy, subject, terms, expected, allow_mined)
    case Graph.GraphKnownAssumed{}:
      Fail{MissingParentOutput{}}
    case Graph.GraphStructural{}:
      Fail{UntrustedAnchor{}}
    case Graph.GraphUntrustedAnchor{}:
      Fail{UntrustedAnchor{}}

def verify_atomic_payment.graph(checked: Result<&2, &2, Graph.GraphError, Graph.GraphOk>, beef: Wire.BeefV2, view: Spv.ChainView, policy: PackagePolicy, subject: +List<U32>, terms: PaymentTerms, expected: +List<ExpectedOutput>, allow_mined: Bool) -> Result<&2, &2, PackageError, PaymentResult>:
  match checked:
    case Fail{error}:
      Fail{graph_error(error)}
    case Done{Graph.GraphOk{_, _, _, status}}:
      verify_atomic_payment.status(status, beef, view, policy, subject, terms, expected, allow_mined)

def verify_atomic_payment.wire(parsed: Result<&2, &2, Atomic.AtomicError, Atomic.AtomicParts>, +view: Spv.ChainView, policy: PackagePolicy, terms: PaymentTerms, expected: +List<ExpectedOutput>, allow_mined: Bool) -> Result<&2, &2, PackageError, PaymentResult>:
  match parsed:
    case Fail{error}:
      Fail{AtomicFailure{error}}
    case Done{Atomic.AtomicParts{subject, +beef}}:
      verify_atomic_payment.graph(Graph.graph_verify(beef, view, Nil{}), beef, view, policy, subject, terms, expected, allow_mined)

def verify_atomic_payment(bytes: +List<U32>, view: Spv.ChainView, policy: PackagePolicy, terms: PaymentTerms, expected: +List<ExpectedOutput>) -> Result<&2, &2, PackageError, PaymentResult>:
  verify_atomic_payment.wire(Atomic.atomic_parse(bytes), view, policy, terms, expected, False{})

def verify_atomic_payment_with_mined(bytes: +List<U32>, view: Spv.ChainView, policy: PackagePolicy, terms: PaymentTerms, expected: +List<ExpectedOutput>, allow_mined: Bool) -> Result<&2, &2, PackageError, PaymentResult>:
  verify_atomic_payment.wire(Atomic.atomic_parse(bytes), view, policy, terms, expected, allow_mined)

# ------------------------------------------------------------------------------
# BRC-96 explicit agreed-parent SPV verification (bsv-av1e.67)
#
# Preserves strict zero-agreement semantics on verify_beef_spv / verify_atomic_spv
# while allowing callers who have previously validated an agreed parent to supply
# explicit SourceOutput records (txid + outputs). Format-02 txid-only records
# MUST still appear before their consumers (BRC-96 line 69), MUST match an entry
# in known_sources, and EVERY child input spending them runs full finality,
# value-conservation, fee-policy, and Bitcoin Script verification against the
# supplied parent outputs. Results using any txid-only agreement return
# KnownAssumedSpv rather than FullSpv.
# ------------------------------------------------------------------------------

type KnownPackageResult is Data:
  FullSpv{txid: +List<U32>, total_fee: U64.U64}
  KnownAssumedSpv{txid: +List<U32>, total_fee: U64.U64}

def known_txids_of(+sources: +List<Value.SourceOutput>) -> +List<+List<U32>>:
  match sources:
    case Nil{}:
      Nil{}
    case Con{Value.SourceOutput{txid, _}, rest}:
      Con{txid, known_txids_of(rest)}

def find_known_source.step(eq: Bool, +head: Value.SourceOutput, next: Maybe<&2, Value.SourceOutput>) -> Maybe<&2, Value.SourceOutput>:
  match eq:
    case True{}:
      Some{head}
    case False{}:
      next

def find_known_source(+sources: +List<Value.SourceOutput>, +txid: +List<U32>) -> Maybe<&2, Value.SourceOutput>:
  match sources:
    case Nil{}:
      None{}
    case Con{Value.SourceOutput{+id, +outs}, rest}:
      find_known_source.step(receipt_bytes_eq(id, txid), Value.SourceOutput{id, outs}, find_known_source(rest, txid))

def push_known_source(found: Maybe<&2, Value.SourceOutput>, +txid: +List<U32>, prefix: CheckedPrefix) -> Result<&2, &2, PackageError, CheckedPrefix>:
  match found:
    case None{}:
      Fail{MissingParentOutput{}}
    case Some{src}:
      match prefix:
        case CheckedPrefix{sources, total, _}:
          Done{CheckedPrefix{Con{src, sources}, total, Some{txid}}}

def verify_record_known(record: Wire.BeefV2Record, prefix: CheckedPrefix, +known_sources: +List<Value.SourceOutput>, policy: PackagePolicy) -> Result<&2, &2, PackageError, CheckedPrefix>:
  match record:
    case Wire.TxidOnlyV2{+txid}:
      push_known_source(find_known_source(known_sources, txid), txid, prefix)
    case Wire.RawBeefV2{+tx, attach}:
      match attach:
        case Wire.NoBump{}:
          match prefix:
            case CheckedPrefix{+sources, total, _}:
              push_verified(verify_unmined(tx, sources, policy), tx, sources, total)
        case Wire.BumpAt{_}:
          match prefix:
            case CheckedPrefix{sources, total, _}:
              push_verified(Done{U64.U64{0, 0}}, tx, sources, total)

def verify_records_known(records: +List<Wire.BeefV2Record>, prefix: Result<&2, &2, PackageError, CheckedPrefix>, +known_sources: +List<Value.SourceOutput>, +policy: PackagePolicy) -> Result<&2, &2, PackageError, CheckedPrefix>:
  match records:
    case Nil{}:
      prefix
    case Con{record, rest}:
      match prefix:
        case Fail{error}:
          Fail{error}
        case Done{verified}:
          verify_records_known(rest, verify_record_known(record, verified, known_sources, policy), known_sources, policy)

def package_known_result.wrap(assumed: Bool, txid: +List<U32>, fee: U64.U64) -> KnownPackageResult:
  match assumed:
    case False{}:
      FullSpv{txid, fee}
    case True{}:
      KnownAssumedSpv{txid, fee}

def package_known_result(assumed: Bool, prefix: Result<&2, &2, PackageError, CheckedPrefix>) -> Result<&2, &2, PackageError, KnownPackageResult>:
  match prefix:
    case Fail{error}:
      Fail{error}
    case Done{CheckedPrefix{_, fee, subject}}:
      match subject:
        case None{}:
          Fail{MissingRecords{}}
        case Some{txid}:
          Done{package_known_result.wrap(assumed, txid, fee)}

def verify_known_graph_records(assumed: Bool, beef: Wire.BeefV2, policy: PackagePolicy, +known_sources: +List<Value.SourceOutput>) -> Result<&2, &2, PackageError, KnownPackageResult>:
  match beef:
    case Wire.BeefV2{_, records}:
      package_known_result(assumed, verify_records_known(records, Done{CheckedPrefix{Nil{}, U64.U64{0, 0}, None{}}}, known_sources, policy))

def verify_known_graph_status(status: Graph.GraphStatus, beef: Wire.BeefV2, policy: PackagePolicy, +known_sources: +List<Value.SourceOutput>) -> Result<&2, &2, PackageError, KnownPackageResult>:
  match status:
    case Graph.GraphVerified{}:
      verify_known_graph_records(False{}, beef, policy, Nil{})
    case Graph.GraphKnownAssumed{}:
      verify_known_graph_records(True{}, beef, policy, known_sources)
    case Graph.GraphStructural{}:
      Fail{UntrustedAnchor{}}
    case Graph.GraphUntrustedAnchor{}:
      Fail{UntrustedAnchor{}}

def verify_known_graph(checked: Result<&2, &2, Graph.GraphError, Graph.GraphOk>, beef: Wire.BeefV2, policy: PackagePolicy, +known_sources: +List<Value.SourceOutput>) -> Result<&2, &2, PackageError, KnownPackageResult>:
  match checked:
    case Fail{error}:
      Fail{graph_error(error)}
    case Done{Graph.GraphOk{_, _, _, status}}:
      verify_known_graph_status(status, beef, policy, known_sources)

def verify_beef_v2_with_known(+beef: Wire.BeefV2, view: Spv.ChainView, policy: PackagePolicy, +known_sources: +List<Value.SourceOutput>) -> Result<&2, &2, PackageError, KnownPackageResult>:
  verify_known_graph(Graph.graph_verify(beef, view, known_txids_of(known_sources)), beef, policy, known_sources)

def verify_v2_wire_with_known(parsed: Result<&2, &2, Wire.BeefWireError, Wire.BeefV2>, view: Spv.ChainView, policy: PackagePolicy, +known_sources: +List<Value.SourceOutput>) -> Result<&2, &2, PackageError, KnownPackageResult>:
  match parsed:
    case Fail{error}:
      Fail{WireFailure{error}}
    case Done{beef}:
      verify_beef_v2_with_known(beef, view, policy, known_sources)

def verify_v1_wire_with_known(parsed: Result<&2, &2, Wire.BeefWireError, Wire.BeefV1>, view: Spv.ChainView, policy: PackagePolicy, +known_sources: +List<Value.SourceOutput>) -> Result<&2, &2, PackageError, KnownPackageResult>:
  match parsed:
    case Fail{error}:
      Fail{WireFailure{error}}
    case Done{beef}:
      verify_beef_v2_with_known(Graph.project_v1(beef), view, policy, known_sources)

def verify_beef_spv_with_known(+bytes: +List<U32>, view: Spv.ChainView, policy: PackagePolicy, +known_sources: +List<Value.SourceOutput>) -> Result<&2, &2, PackageError, KnownPackageResult>:
  match bytes:
    case Con{1, Con{0, Con{190, Con{239, _}}}}:
      verify_v1_wire_with_known(Wire.deserialize_checked(bytes), view, policy, known_sources)
    case _:
      verify_v2_wire_with_known(Wire.deserialize_v2_checked(bytes), view, policy, known_sources)

def atomic_known_subject(verified: Result<&2, &2, PackageError, KnownPackageResult>, subject: +List<U32>) -> Result<&2, &2, PackageError, KnownPackageResult>:
  match verified:
    case Fail{error}:
      Fail{error}
    case Done{FullSpv{_, total}}:
      Done{FullSpv{subject, total}}
    case Done{KnownAssumedSpv{_, total}}:
      Done{KnownAssumedSpv{subject, total}}

def verify_atomic_known_closed(assumed: Bool, atomic: Result<&2, &2, Atomic.AtomicError, Atomic.AtomicOk>, beef: Wire.BeefV2, policy: PackagePolicy, +known_sources: +List<Value.SourceOutput>, subject: +List<U32>) -> Result<&2, &2, PackageError, KnownPackageResult>:
  match atomic:
    case Fail{error}:
      Fail{atomic_error(error)}
    case Done{_}:
      atomic_known_subject(verify_known_graph_records(assumed, beef, policy, known_sources), subject)

def verify_atomic_known_graph.status(status: Graph.GraphStatus, +beef: Wire.BeefV2, view: Spv.ChainView, policy: PackagePolicy, +known_sources: +List<Value.SourceOutput>, +subject: +List<U32>) -> Result<&2, &2, PackageError, KnownPackageResult>:
  match status:
    case Graph.GraphVerified{}:
      verify_atomic_known_closed(False{}, Atomic.verify_atomic.inner(view, Nil{}, subject, beef, True{}), beef, policy, Nil{}, subject)
    case Graph.GraphKnownAssumed{}:
      verify_atomic_known_closed(True{}, Atomic.verify_atomic.inner(view, known_txids_of(known_sources), subject, beef, True{}), beef, policy, known_sources, subject)
    case Graph.GraphStructural{}:
      Fail{UntrustedAnchor{}}
    case Graph.GraphUntrustedAnchor{}:
      Fail{UntrustedAnchor{}}

def verify_atomic_known_graph(checked: Result<&2, &2, Graph.GraphError, Graph.GraphOk>, beef: Wire.BeefV2, view: Spv.ChainView, policy: PackagePolicy, +known_sources: +List<Value.SourceOutput>, subject: +List<U32>) -> Result<&2, &2, PackageError, KnownPackageResult>:
  match checked:
    case Fail{error}:
      Fail{graph_error(error)}
    case Done{Graph.GraphOk{_, _, _, status}}:
      verify_atomic_known_graph.status(status, beef, view, policy, known_sources, subject)

def verify_atomic_known_wire(parsed: Result<&2, &2, Atomic.AtomicError, Atomic.AtomicParts>, +view: Spv.ChainView, policy: PackagePolicy, +known_sources: +List<Value.SourceOutput>) -> Result<&2, &2, PackageError, KnownPackageResult>:
  match parsed:
    case Fail{error}:
      Fail{AtomicFailure{error}}
    case Done{Atomic.AtomicParts{subject, +beef}}:
      verify_atomic_known_graph(Graph.graph_verify(beef, view, known_txids_of(known_sources)), beef, view, policy, known_sources, subject)

def verify_atomic_spv_with_known(bytes: +List<U32>, view: Spv.ChainView, policy: PackagePolicy, +known_sources: +List<Value.SourceOutput>) -> Result<&2, &2, PackageError, KnownPackageResult>:
  verify_atomic_known_wire(Atomic.atomic_parse(bytes), view, policy, known_sources)
