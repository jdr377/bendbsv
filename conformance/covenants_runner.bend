import Base
import ../pkgs/primitives/bytes.bend as Bytes
import ../pkgs/primitives/hash.bend as Hash
import ../pkgs/primitives/u64.bend as U64
import ../pkgs/script/binary.bend as Script
import ../pkgs/script/byte_ops.bend as ScriptBytes
import ../pkgs/script/covenants.bend as Cov
import ../pkgs/script/interpreter.bend as Engine
import ../pkgs/script/sighash.bend as Sighash
import ../pkgs/script/signature_ops.bend as Sig
import ../pkgs/transactions/outpoint.bend as Outpoint
import ../pkgs/transactions/tx_bytes.bend as Tx

type Scenario is Data:
  Bare{form: Cov.GateForm, deadline: U32}
  Keyed{template: Cov.DeadlineTemplate}

def form(chronicle: U32) -> Cov.GateForm:
  match chronicle:
    case 1:
      Cov.Chronicle{}
    case _:
      Cov.Split{}

def scenario(kind: U32, form: Cov.GateForm, deadline: U32, +keys: +List<U32>) -> Scenario:
  match kind:
    case 0:
      Bare{form, deadline}
    case 1:
      Keyed{Cov.GateAndKey{form, deadline, keys}}
    case 2:
      Keyed{Cov.TwoKey{form, deadline, ScriptBytes.take_n(33n, keys), ScriptBytes.drop_n(33n, keys)}}
    case _:
      Keyed{Cov.Threshold{form, deadline, 2,
        [ScriptBytes.take_n(33n, keys), ScriptBytes.take_n(33n, ScriptBytes.drop_n(33n, keys)),
         ScriptBytes.take_n(33n, ScriptBytes.drop_n(66n, keys))], ScriptBytes.drop_n(99n, keys)}}

def covenant_verdict(res: Result<&2, &2, Cov.CovenantError, Unit>) -> String:
  match res:
    case Done{_}:
      "ok"
    case Fail{Cov.MissingAuthenticatedHeight{}}:
      "missing-authenticated-height"
    case Fail{Cov.NotFinal{}}:
      "not-final"
    case Fail{Cov.PreimageMismatch{}}:
      "preimage-mismatch"
    case Fail{Cov.WrongSequence{}}:
      "wrong-sequence"
    case Fail{Cov.UnsupportedActivation{}}:
      "unsupported-activation"
    case Fail{Cov.LocktimeOutsideDeadline{}}:
      "locktime-outside-deadline"
    case Fail{Cov.InvalidInputSet{}}:
      "invalid-input-set"
    case Fail{Cov.TemplateMismatch{}}:
      "template-mismatch"
    case Fail{Cov.ScriptInvalid{_}}:
      "script-invalid"
    case Fail{Cov.ScriptUnsupported{_}}:
      "script-unsupported"
    case Fail{Cov.ScriptBudgetExceeded{}}:
      "script-budget-exceeded"
    case Fail{_}:
      "unexpected-covenant-error"

def template_verdict(s: Scenario, locking: +List<U32>) -> String:
  match s:
    case Bare{form, deadline}:
      covenant_verdict(Cov.require_template(Cov.build_gate(form, deadline), locking))
    case Keyed{template}:
      covenant_verdict(Cov.check_template(template, locking))

def satoshis.decode(value: Maybe<U64.U64>) -> U64.U64:
  match value:
    case Some{amount}:
      amount
    case None{}:
      U64.U64{0, 0}

def satoshis(bytes: +List<U32>) -> U64.U64:
  satoshis.decode(U64.from_le_bytes(bytes))

def as_input(input: Tx.TxInBytes) -> Sighash.Input:
  match input:
    case Tx.TxInBytes{Outpoint.Outpoint{txid, vout}, _, sequence}:
      Sighash.Input{txid, vout, sequence}

def as_output(output: Tx.TxOutBytes) -> Sighash.Output:
  match output:
    case Tx.TxOutBytes{sats, script}:
      Sighash.Output{satoshis(sats), script}

def as_inputs(inputs: +List<Tx.TxInBytes>) -> +List<Sighash.Input>:
  match inputs:
    case Nil{}:
      Nil{}
    case Con{input, rest}:
      Con{as_input(input), as_inputs(rest)}

def as_outputs(outputs: +List<Tx.TxOutBytes>) -> +List<Sighash.Output>:
  match outputs:
    case Nil{}:
      Nil{}
    case Con{output, rest}:
      Con{as_output(output), as_outputs(rest)}

def policy(chronicle: Bool) -> Engine.Policy:
  Engine.PolicyWithMinimal{chronicle, True{}, True{}, True{}, True{}}

def context(version: U32, locktime: U32, inputs: +List<Tx.TxInBytes>, outputs: +List<Tx.TxOutBytes>, locking: Script.Script, amount: U64.U64, chronicle: Bool) -> Sig.SigContext:
  Sig.SigContext{True{}, False{}, True{}, True{}, chronicle, True{}, version, locktime,
    as_inputs(inputs), as_outputs(outputs), 0, locking, None{}, amount}

def script_verdict(result: Engine.Terminal) -> String:
  match result:
    case Engine.Verified{_}:
      "verified"
    case Engine.Invalid{_}:
      "invalid"
    case Engine.Unsupported{_}:
      "unsupported"
    case Engine.ResourceLimit{}:
      "resource-limit"

def to_hex(bytes: +List<U32>) -> String:
  match bytes:
    case Nil{}:
      SNil{}
    case Con{head, rest}:
      Bytes.byte_hex(head) ++ to_hex(rest)

def render_script(result: Engine.Terminal, preimage: Result<&2, &2, Cov.CovenantError, +List<U32>>, txid: +List<U32>) -> String:
  match preimage:
    case Fail{_}:
      "sighash-failure"
    case Done{bytes}:
      script_verdict(result) ++ ":" ++ to_hex(Hash.hash256(bytes)) ++ ":" ++ to_hex(txid)

def execute_script(parsed: Result<&2, &2, Script.ScriptError, Script.Script>, lock: +List<Script.Instruction>, +ctx: Sig.SigContext, chronicle: Bool, txid: +List<U32>) -> String:
  match parsed:
    case Fail{_}:
      "unlock-parse"
    case Done{Script.Script{unlock}}:
      render_script(Engine.evaluate_script(2048n, 2048n, unlock, lock, policy(chronicle), Some{ctx}),
        Cov.push_tx_preimage(ctx), txid)

def script_spend.lock(lock_r: Result<&2, &2, Script.ScriptError, Script.Script>, unlock: +List<U32>, version: U32, locktime: U32, inputs: +List<Tx.TxInBytes>, outputs: +List<Tx.TxOutBytes>, amount: U64.U64, +chronicle: Bool, txid: +List<U32>) -> String:
  match lock_r:
    case Done{Script.Script{+lock}}:
      execute_script(Script.parse_script_strict(unlock), lock,
        context(version, locktime, inputs, outputs, Script.Script{lock}, amount, chronicle), chronicle, txid)
    case Fail{_}:
      "lock-parse"

def script_spend(parsed: Result<&2, &2, Tx.TxWireError, Tx.TransactionBytes>, lock_r: Result<&2, &2, Script.ScriptError, Script.Script>, amount: U64.U64, chronicle: Bool) -> String:
  match parsed:
    case Done{Tx.TransactionBytes{+version, +inputs, +outputs, +locktime}}:
      match inputs:
        case Con{Tx.TxInBytes{_, unlock, _}, _}:
          script_spend.lock(lock_r, unlock, version, locktime, inputs, outputs, amount, chronicle,
            List.reverse(&2, U32, Tx.txid(Tx.TransactionBytes{version, inputs, outputs, locktime})))
        case _:
          "missing-input"
    case Fail{_}:
      "tx-parse"

def delayed_spend(s: Scenario, parsed: Result<&2, &2, Tx.TxWireError, Tx.TransactionBytes>, lock_r: Result<&2, &2, Script.ScriptError, Script.Script>, amount: U64.U64, height: Cov.HeightContext, +chronicle: Bool) -> String:
  match s:
    case Keyed{template}:
      match parsed:
        case Done{Tx.TransactionBytes{version, +inputs, outputs, locktime}}:
          match inputs:
            case Con{Tx.TxInBytes{_, unlock, _}, _}:
              match lock_r:
                case Done{script}:
                  covenant_verdict(Cov.verify_after_deadline(template, unlock,
                    context(version, locktime, inputs, outputs, script, amount, chronicle),
                    height, policy(chronicle), 2048n))
                case Fail{_}:
                  "lock-parse"
            case _:
              "missing-input"
        case Fail{_}:
          "tx-parse"
    case _:
      "missing-keyed-template"

def fixture_template(chronicle: U32, kind: U32, deadline: U32, keys: +List<U32>, locking: +List<U32>) -> String:
  template_verdict(scenario(kind, form(chronicle), deadline, keys), locking)

def fixture_script(chronicle: Bool, locking: +List<U32>, tx: +List<U32>, amount: U64.U64) -> String:
  script_spend(Tx.deserialize_checked(tx), Script.parse_script_strict(locking), amount, chronicle)

def fixture_delayed(+chronicle: U32, kind: U32, deadline: U32, keys: +List<U32>, locking: +List<U32>, tx: +List<U32>, amount: U64.U64, height: Cov.HeightContext) -> String:
  delayed_spend(scenario(kind, form(chronicle), deadline, keys), Tx.deserialize_checked(tx), Script.parse_script_strict(locking), amount, height, U32.is_eq(chronicle, 1))
