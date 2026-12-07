import Base
import ../primitives/u64.bend as U64
import ../crypto/public_key.bend as Sec
import ./binary.bend as Script
import ./byte_ops.bend as Bytes
import ./interpreter.bend as Engine
import ./number.bend as Number
import ./sighash.bend as Sighash
import ./signature_ops.bend as Sig

# The caller's chain adapter supplies the authenticated block height.
# BRC-215 uses a strict nLockTime < candidate block height comparison.
type HeightContext is Data:
  NoAuthenticatedHeight{}
  AuthenticatedHeight{height: U64.U64}

type GateForm is Data:
  Split{}
  Chronicle{}

type DeadlineTemplate is Data:
  GateAndKey{form: GateForm, deadline: U32, after_key: +List<U32>}
  TwoKey{form: GateForm, deadline: U32, anytime_key: +List<U32>, after_key: +List<U32>}
  Threshold{form: GateForm, deadline: U32, required: U32, anytime_keys: +List<+List<U32>>, after_key: +List<U32>}

type CovenantError is Data:
  InvalidDeadline{}
  InvalidKeys{}
  TemplateMismatch{}
  UnsupportedActivation{}
  InvalidUnlockingShape{}
  MissingAuthenticatedHeight{}
  InvalidInputSet{}
  WrongSequence{}
  LocktimeOutsideDeadline{}
  NotFinal{}
  SighashFailure{error: Sighash.SighashError}
  PreimageMismatch{}
  InvalidUnlockingScript{error: Script.ScriptError}
  ScriptInvalid{error: Engine.ScriptFailure}
  ScriptUnsupported{what: Engine.UnsupportedThing}
  ScriptBudgetExceeded{}

# BRC-215 section 2.1 publishes exactly these 942 bytes, with SHA256
# a7689b1f7f38b3a10b1581998d4ffa957a72ebdd371d0a723a3caab29fbbd42b.
def part_a.repeat(count: Nat, +ops: +List<U32>) -> +List<U32>:
  match count:
    case 0n:
      Nil{}
    case 1n+rest:
      Bytes.append_all(ops, part_a.repeat(rest, ops))

def part_a.reverse32() -> +List<U32>:
  Bytes.append_all(part_a.repeat(31n, [81, 127]), part_a.repeat(31n, [124, 126]))

def part_a.low_s() -> +List<U32>:
  [
    1, 0, 126, 129, 33, 129, 43, 36, 224, 93, 148, 225, 127, 210, 106, 48, 202, 153, 232, 201, 209,
    169, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 0, 149, 32, 59,
    100, 131, 56, 222, 43, 187, 110, 12, 49, 50, 29, 140, 230, 230, 143, 113, 225, 104, 80, 89, 138,
    205, 48, 96, 215, 229, 182, 171, 6, 203, 80, 147, 33, 65, 65, 54, 208, 140, 94, 210, 191, 59, 160,
    72, 175, 230, 220, 174, 186, 254, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 0, 151, 118, 32, 160, 32, 27, 104, 70, 47, 233, 223, 29, 80, 164, 87, 115, 110, 87, 93,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 127, 160, 99, 33, 65,
    65, 54, 208, 140, 94, 210, 191, 59, 160, 72, 175, 230, 220, 174, 186, 254, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 0, 124, 148, 104, 1, 32, 128
  ]

def part_a.der_checksig() -> +List<U32>:
  [
    118, 81, 127, 117, 1, 128, 132, 1, 0, 135, 145, 99, 1, 0, 124, 126, 104, 130, 82, 124, 126, 124,
    126, 35, 2, 33, 0, 249, 48, 138, 1, 146, 88, 195, 16, 73, 52, 79, 133, 248, 157, 82, 41, 181, 49,
    200, 69, 131, 111, 153, 176, 134, 1, 241, 19, 188, 224, 54, 249, 124, 126, 130, 1, 48, 124, 126,
    124, 126, 1, 65, 126, 33, 2, 198, 4, 127, 148, 65, 237, 125, 109, 48, 69, 64, 110, 149, 192, 124,
    216, 92, 119, 142, 75, 140, 239, 60, 167, 171, 172, 9, 185, 92, 112, 158, 229, 173
  ]

def part_a() -> +List<U32>:
  170 <> Bytes.append_all(part_a.reverse32(), Bytes.append_all(part_a.low_s(),
    Bytes.append_all(part_a.reverse32(), Bytes.append_all(
      part_a.repeat(31n, [81, 127, 124, 118, 1, 0, 135, 99, 117, 103, 124, 126, 104]),
      part_a.der_checksig()))))

def one_input() -> +List<U32>:
  [118, 84, 127, 119, 1, 32, 127, 1, 32, 127, 119, 1, 36, 127, 117, 170, 136]

def cut_locktime(form: GateForm) -> +List<U32>:
  match form:
    case Split{}:
      [130, 84, 148, 127, 117, 130, 84, 148, 127]
    case Chronicle{}:
      [118, 88, 181, 84, 180]

def check_sequence(form: GateForm) -> +List<U32>:
  match form:
    case Split{}:
      [130, 1, 32, 148, 127, 117, 130, 84, 148, 127, 119, 4, 254, 255, 255, 255, 135]
    case Chronicle{}:
      [1, 44, 181, 84, 180, 4, 254, 255, 255, 255, 135]

def push_deadline.number(digits: +List<U32>) -> +List<U32>:
  match digits:
    case [a]:
      [1, a]
    case [a, b]:
      [2, a, b]
    case [a, b, c]:
      [3, a, b, c]
    case [a, b, c, d]:
      [4, a, b, c, d]
    case _:
      []

def push_deadline.choose(small: Bool, +deadline: U32) -> +List<U32>:
  match small:
    case True{}:
      [U32.add(80, deadline)]
    case False{}:
      push_deadline.number(Number.encode_u32(deadline))

def push_deadline(+deadline: U32) -> +List<U32>:
  push_deadline.choose(U32.is_le(deadline, 16), deadline)

def gate.bytes(+form: GateForm, deadline: U32) -> +List<U32>:
  +guard = Bytes.append_all(push_deadline(deadline), [4, 0, 101, 205, 29, 165, 105])
  118 <> Bytes.append_all(part_a(), Bytes.append_all(one_input(), Bytes.append_all(cut_locktime(form),
    129 <> Bytes.append_all(guard, check_sequence(form)))))

def is_deadline(+deadline: U32) -> Bool:
  U32.is_lt(0, deadline) && U32.is_lt(deadline, 500000000)

def build_gate.height(valid: Bool, form: GateForm, deadline: U32) -> Result<&2, &2, CovenantError, +List<U32>>:
  match valid:
    case True{}:
      Done{gate.bytes(form, deadline)}
    case False{}:
      Fail{InvalidDeadline{}}

def build_gate(form: GateForm, +deadline: U32) -> Result<&2, &2, CovenantError, +List<U32>>:
  build_gate.height(is_deadline(deadline), form, deadline)

def compressed_key.decoded(pub: Result<&2, &2, Sec.SecError, Sec.SecPubKey>) -> Bool:
  match pub:
    case Done{_}:
      True{}
    case Fail{_}:
      False{}

def compressed_key(+key: +List<U32>) -> Bool:
  Sec.exactly_33(key) && compressed_key.decoded(Sec.decode_sec_pubkey(key))

type EncodedKeys is Data:
  EncodedKeys{count: U32, bytes: +List<U32>}

def checked_keys.finish(valid: Bool, +pending: +List<U32>, count: U32, encoded: +List<U32>) -> Result<&2, &2, CovenantError, EncodedKeys>:
  match valid:
    case False{}:
      Fail{InvalidKeys{}}
    case True{}:
      Done{EncodedKeys{count, Bytes.append_all(encoded, pending)}}

def checked_keys.go(keys: +List<+List<U32>>, valid: Bool, +pending: +List<U32>, +count: U32, +encoded: +List<U32>) -> Result<&2, &2, CovenantError, EncodedKeys>:
  match keys:
    case Nil{}:
      checked_keys.finish(valid, pending, count, encoded)
    case Con{+key, rest}:
      match valid:
        case False{}:
          Fail{InvalidKeys{}}
        case True{}:
          checked_keys.go(rest, U32.is_lt(count, 16) && compressed_key(key), 33 <> key, U32.add(count, 1), Bytes.append_all(encoded, pending))

def after_key_bytes(+gate: +List<U32>, +key: +List<U32>) -> +List<U32>:
  Bytes.append_all(gate, 105 <> 33 <> Bytes.append_all(key, [172]))

def build_threshold.count(valid: Bool, +count: U32, +encoded: +List<U32>, +required: U32, +tail: +List<U32>) -> Result<&2, &2, CovenantError, +List<U32>>:
  match valid:
    case False{}:
      Fail{InvalidKeys{}}
    case True{}:
      Done{99 <> U32.add(80, required) <> Bytes.append_all(encoded, U32.add(80, count) <> 174 <> 103 <> Bytes.append_all(tail, [104]))}

def build_threshold(keys: Result<&2, &2, CovenantError, EncodedKeys>, +required: U32, +tail: +List<U32>) -> Result<&2, &2, CovenantError, +List<U32>>:
  match keys:
    case Fail{error}:
      Fail{error}
    case Done{EncodedKeys{+count, encoded}}:
      build_threshold.count(U32.is_lt(0, required) && U32.is_le(required, count), count, encoded, required, tail)

def build_gate_and_key(valid: Bool, +form: GateForm, +deadline: U32, +key: +List<U32>) -> Result<&2, &2, CovenantError, +List<U32>>:
  match valid:
    case True{}:
      Done{after_key_bytes(gate.bytes(form, deadline), key)}
    case False{}:
      Fail{InvalidKeys{}}

def build_two_key(valid: Bool, +form: GateForm, +deadline: U32, +now_key: +List<U32>, +after_key: +List<U32>) -> Result<&2, &2, CovenantError, +List<U32>>:
  match valid:
    case True{}:
      +tail = after_key_bytes(gate.bytes(form, deadline), after_key)
      Done{99 <> 33 <> Bytes.append_all(now_key, 172 <> 103 <> Bytes.append_all(tail, [104]))}
    case False{}:
      Fail{InvalidKeys{}}

def build_threshold.checked(valid: Bool, +form: GateForm, +deadline: U32, +required: U32, +keys: +List<+List<U32>>, +after_key: +List<U32>) -> Result<&2, &2, CovenantError, +List<U32>>:
  match valid:
    case True{}:
      build_threshold(checked_keys.go(keys, True{}, [], 0, []), required, after_key_bytes(gate.bytes(form, deadline), after_key))
    case False{}:
      Fail{InvalidKeys{}}

def build_at_height(valid: Bool, template: DeadlineTemplate) -> Result<&2, &2, CovenantError, +List<U32>>:
  match valid:
    case False{}:
      Fail{InvalidDeadline{}}
    case True{}:
      match template:
        case GateAndKey{form, deadline, +key}:
          build_gate_and_key(compressed_key(key), form, deadline, key)
        case TwoKey{form, deadline, +now_key, +after_key}:
          build_two_key(compressed_key(now_key) && compressed_key(after_key), form, deadline, now_key, after_key)
        case Threshold{form, deadline, required, keys, +after_key}:
          build_threshold.checked(compressed_key(after_key), form, deadline, required, keys, after_key)

def template_deadline(template: DeadlineTemplate) -> U32:
  match template:
    case GateAndKey{_, deadline, _}:
      deadline
    case TwoKey{_, deadline, _, _}:
      deadline
    case Threshold{_, deadline, _, _, _}:
      deadline

def build_locking_script(+template: DeadlineTemplate) -> Result<&2, &2, CovenantError, +List<U32>>:
  build_at_height(is_deadline(template_deadline(template)), template)

def require_template.equal(equal: Bool) -> Result<&2, &2, CovenantError, Unit>:
  match equal:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{TemplateMismatch{}}

def require_template(built: Result<&2, &2, CovenantError, +List<U32>>, locking: +List<U32>) -> Result<&2, &2, CovenantError, Unit>:
  match built:
    case Fail{error}:
      Fail{error}
    case Done{expected}:
      require_template.equal(Bytes.op_equal(expected, locking))

def check_template(template: DeadlineTemplate, locking: +List<U32>) -> Result<&2, &2, CovenantError, Unit>:
  require_template(build_locking_script(template), locking)

# Reconstruct BRC-21's contiguous BIP-143 preimage from the actual spend
# context. The Script calculation below independently checks the signature
# derived on-chain by the published gate.
def push_tx_preimage.checked(result: Result<&2, &2, Sighash.SighashError, +List<U32>>) -> Result<&2, &2, CovenantError, +List<U32>>:
  match result:
    case Done{preimage}:
      Done{preimage}
    case Fail{error}:
      Fail{SighashFailure{error}}

def push_tx_preimage(ctx: Sig.SigContext) -> Result<&2, &2, CovenantError, +List<U32>>:
  match ctx:
    case Sig.SigContext{fork_id, _, _, _, _, _, version, locktime, inputs, outputs, index, script, separator, amount}:
      match fork_id:
        case False{}:
          Fail{UnsupportedActivation{}}
        case True{}:
          push_tx_preimage.checked(Sighash.sighash_preimage(version, locktime, inputs, outputs, index, Sig.subscript_of(script, separator), amount, 65))

def match_preimage.equal(equal: Bool) -> Result<&2, &2, CovenantError, Unit>:
  match equal:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{PreimageMismatch{}}

def match_preimage(expected: Result<&2, &2, CovenantError, +List<U32>>, actual: +List<U32>) -> Result<&2, &2, CovenantError, Unit>:
  match expected:
    case Fail{error}:
      Fail{error}
    case Done{bytes}:
      match_preimage.equal(Bytes.op_equal(bytes, actual))

def check_push_tx_preimage(preimage: +List<U32>, ctx: Sig.SigContext) -> Result<&2, &2, CovenantError, Unit>:
  match_preimage(push_tx_preimage(ctx), preimage)

def check_deadline.compare(order: Cmp) -> Result<&2, &2, CovenantError, Unit>:
  match order:
    case LT{}:
      Done{Unit{}}
    case _:
      Fail{NotFinal{}}

def check_deadline.height(+locktime: U32, context: HeightContext) -> Result<&2, &2, CovenantError, Unit>:
  match context:
    case NoAuthenticatedHeight{}:
      Fail{MissingAuthenticatedHeight{}}
    case AuthenticatedHeight{height}:
      check_deadline.compare(U64.cmp_u64(U64.U64{locktime, 0}, height))

def check_deadline.range(in_range: Bool, +locktime: U32, context: HeightContext) -> Result<&2, &2, CovenantError, Unit>:
  match in_range:
    case True{}:
      check_deadline.height(locktime, context)
    case False{}:
      Fail{LocktimeOutsideDeadline{}}

def check_deadline.sequence(valid: Bool, +deadline: U32, +locktime: U32, context: HeightContext) -> Result<&2, &2, CovenantError, Unit>:
  match valid:
    case False{}:
      Fail{WrongSequence{}}
    case True{}:
      check_deadline.range(U32.is_le(deadline, locktime) && U32.is_lt(locktime, 500000000), locktime, context)

def check_deadline.index(valid: Bool, sequence: U32, +deadline: U32, +locktime: U32, context: HeightContext) -> Result<&2, &2, CovenantError, Unit>:
  match valid:
    case False{}:
      Fail{InvalidInputSet{}}
    case True{}:
      check_deadline.sequence(U32.is_eq(sequence, 4294967294), deadline, locktime, context)

def check_deadline_transaction(+deadline: U32, +locktime: U32, input_index: U32, inputs: +List<Sighash.Input>, context: HeightContext) -> Result<&2, &2, CovenantError, Unit>:
  match inputs:
    case [Sighash.Input{_, _, sequence}]:
      check_deadline.index(U32.is_eq(input_index, 0), sequence, deadline, locktime, context)
    case _:
      Fail{InvalidInputSet{}}

def delayed_preimage.shape(wrapped: Bool, instructions: +List<Script.Instruction>) -> Result<&2, &2, CovenantError, +List<U32>>:
  match wrapped:
    case False{}:
      match instructions:
        case [Script.Push{_, _, _, False{}}, Script.Push{_, preimage, _, False{}}]:
          Done{preimage}
        case _:
          Fail{InvalidUnlockingShape{}}
    case True{}:
      match instructions:
        case [Script.Push{_, _, _, False{}}, Script.Push{_, preimage, _, False{}}, Script.SmallInt{0, _}]:
          Done{preimage}
        case _:
          Fail{InvalidUnlockingShape{}}

def template_has_anytime_branch(template: DeadlineTemplate) -> Bool:
  match template:
    case GateAndKey{_, _, _}:
      False{}
    case _:
      True{}

def template_uses_chronicle(template: DeadlineTemplate) -> Bool:
  match template:
    case GateAndKey{Chronicle{}, _, _}:
      True{}
    case TwoKey{Chronicle{}, _, _, _}:
      True{}
    case Threshold{Chronicle{}, _, _, _, _}:
      True{}
    case _:
      False{}

def eval_gate.result(result: Engine.Terminal) -> Result<&2, &2, CovenantError, Unit>:
  match result:
    case Engine.Verified{_}:
      Done{Unit{}}
    case Engine.Invalid{error}:
      Fail{ScriptInvalid{error}}
    case Engine.Unsupported{what}:
      Fail{ScriptUnsupported{what}}
    case Engine.ResourceLimit{}:
      Fail{ScriptBudgetExceeded{}}

def eval_gate(preimage: Result<&2, &2, CovenantError, Unit>, unlocking: +List<Script.Instruction>, locking: +List<Script.Instruction>, ctx: Sig.SigContext, policy: Engine.Policy, +budget: Nat) -> Result<&2, &2, CovenantError, Unit>:
  match preimage:
    case Fail{error}:
      Fail{error}
    case Done{_}:
      eval_gate.result(Engine.evaluate_script(budget, budget, unlocking, locking, policy, Some{ctx}))

def verify_unlocking.preimage(pushed: Result<&2, &2, CovenantError, +List<U32>>, unlocking: +List<Script.Instruction>, locking: +List<Script.Instruction>, +ctx: Sig.SigContext, policy: Engine.Policy, budget: Nat) -> Result<&2, &2, CovenantError, Unit>:
  match pushed:
    case Fail{error}:
      Fail{error}
    case Done{preimage}:
      eval_gate(check_push_tx_preimage(preimage, ctx), unlocking, locking, ctx, policy, budget)

def verify_unlocking(parsed: Result<&2, &2, Script.ScriptError, Script.Script>, wrapped: Bool, locking: +List<Script.Instruction>, ctx: Sig.SigContext, policy: Engine.Policy, budget: Nat) -> Result<&2, &2, CovenantError, Unit>:
  match parsed:
    case Fail{error}:
      Fail{InvalidUnlockingScript{error}}
    case Done{Script.Script{+unlocking}}:
      verify_unlocking.preimage(delayed_preimage.shape(wrapped, unlocking), unlocking, locking, ctx, policy, budget)

def verify_after_deadline.ready(finality: Result<&2, &2, CovenantError, Unit>, template: DeadlineTemplate, unlocking: +List<U32>, locking: +List<Script.Instruction>, ctx: Sig.SigContext, policy: Engine.Policy, budget: Nat) -> Result<&2, &2, CovenantError, Unit>:
  match finality:
    case Fail{error}:
      Fail{error}
    case Done{_}:
      verify_unlocking(Script.parse_script_strict(unlocking), template_has_anytime_branch(template), locking, ctx, policy, budget)

def verify_after_deadline.parsed(parsed: Result<&2, &2, Script.ScriptError, Script.Script>, +template: DeadlineTemplate, unlocking: +List<U32>, ctx: Sig.SigContext, height: HeightContext, policy: Engine.Policy, budget: Nat) -> Result<&2, &2, CovenantError, Unit>:
  match parsed:
    case Fail{_}:
      Fail{TemplateMismatch{}}
    case Done{Script.Script{+locking}}:
      match ctx:
        case Sig.SigContext{True{}, ignore_chronicle, nullfail, low_s, chronicle, null_dummy, version, +locktime, +inputs, outputs, +index, _, None{}, amount}:
          verify_after_deadline.ready(check_deadline_transaction(template_deadline(template), locktime, index, inputs, height), template, unlocking, locking,
            Sig.SigContext{True{}, ignore_chronicle, nullfail, low_s, chronicle, null_dummy, version, locktime, inputs, outputs, index, Script.Script{locking}, None{}, amount}, policy, budget)
        case _:
          Fail{UnsupportedActivation{}}

def verify_after_deadline.template(verified: Result<&2, &2, CovenantError, Unit>, bytes: +List<U32>, template: DeadlineTemplate, unlocking: +List<U32>, ctx: Sig.SigContext, height: HeightContext, policy: Engine.Policy, budget: Nat) -> Result<&2, &2, CovenantError, Unit>:
  match verified:
    case Fail{error}:
      Fail{error}
    case Done{_}:
      verify_after_deadline.parsed(Script.parse_script_strict(bytes), template, unlocking, ctx, height, policy, budget)

def verify_after_deadline.locking(+bytes: +List<U32>, +template: DeadlineTemplate, unlocking: +List<U32>, ctx: Sig.SigContext, height: HeightContext, policy: Engine.Policy, budget: Nat) -> Result<&2, &2, CovenantError, Unit>:
  verify_after_deadline.template(check_template(template, bytes), bytes, template, unlocking, ctx, height, policy, budget)

def verify_after_deadline.activation(active: Bool, +template: DeadlineTemplate, unlocking: +List<U32>, +ctx: Sig.SigContext, height: HeightContext, policy: Engine.Policy, budget: Nat) -> Result<&2, &2, CovenantError, Unit>:
  match active:
    case False{}:
      Fail{UnsupportedActivation{}}
    case True{}:
      match ctx:
        case Sig.SigContext{_, _, _, _, _, _, _, _, _, _, _, locking, _, _}:
          verify_after_deadline.locking(Script.encode_script(locking), template, unlocking, ctx, height, policy, budget)

# Use the actual spent output's locking Script and satoshi amount in ctx.
# The callback boundary that authenticates a height belongs to the chain adapter.
# The funded output must use the supplied template exactly.
def verify_after_deadline(+template: DeadlineTemplate, unlocking: +List<U32>, ctx: Sig.SigContext, height: HeightContext, +policy: Engine.Policy, budget: Nat) -> Result<&2, &2, CovenantError, Unit>:
  verify_after_deadline.activation(Bool.not(template_uses_chronicle(template)) || Engine.policy_chron(policy), template, unlocking, ctx, height, policy, budget)
