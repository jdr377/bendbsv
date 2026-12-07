import Base
import ../primitives/bytes.bend as Bytes
import ../primitives/hash.bend as Hash
import ../primitives/u64.bend as U64
import ../primitives/validated.bend as Validated
import ../protocols/common.bend as Common
import ../transactions/tx_bytes.bend as Tx
import ../transactions/outpoint.bend as Prev
import ../merkle/spv_package.bend as Package
import ../script/sighash.bend as Sighash
import ../script/binary.bend as Script
import ../script/signature_ops.bend as Sig
import ../script/number.bend as Number

# ==============================================================================
# BRC-60 / BRC-171 / BRC-172 state-machine event-chain records
# (bsv-plan-cat-state-machines)
# ==============================================================================

def repeat_byte.go(n: Nat, +b: U32, acc: +List<U32>) -> +List<U32>:
  match n:
    case 0n:
      acc
    case 1n+p:
      repeat_byte.go(p, b, b <> acc)

def repeat_byte(n: Nat, b: U32) -> +List<U32>:
  repeat_byte.go(n, b, Nil{})

def hash32(+bs: +List<U32>) -> Bool:
  (Validated.bytes_ok(bs) && Nat.is_eq(List.length(&2, U32, bs), 32n))

def list_nonempty(+xs: +List<U32>) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case _:
      True{}

def u64_gt_zero(x: U64.U64) -> Bool:
  match x:
    case U64.U64{0, 0}:
      False{}
    case _:
      True{}

def bytes_eq.go(+a: +List<U32>, +b: +List<U32>, eq: Bool) -> Bool:
  match a:
    case Nil{}:
      match b:
        case Nil{}:
          eq
        case _:
          False{}
    case +x <> xa:
      match b:
        case Nil{}:
          False{}
        case +y <> xb:
          bytes_eq.go(xa, xb, eq && U32.is_eq(x, y))

def bytes_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  bytes_eq.go(a, b, True{})

def u64_gt_go(c: Cmp) -> Bool:
  match c:
    case GT{}:
      True{}
    case _:
      False{}

def u64_gt(+a: U64.U64, +b: U64.U64) -> Bool:
  u64_gt_go(U64.cmp_u64(a, b))

# --------------------------------------------------------------------------
# Records
# --------------------------------------------------------------------------

type StateEvent is Data:
  StateEvent{
    event_id: +List<U32>,
    prev_hash: +List<U32>,
    payload_hash: +List<U32>,
    sequence: U64.U64
  }

type StateEventChain is Data:
  StateEventChain{
    events: +List<StateEvent>,
    head_hash: +List<U32>
  }

type FieldKind is Data:
  NumericField{}
  OpaqueField{}

type StateField is Data:
  StateField{
    name: +List<U32>,
    width: U32,
    kind: FieldKind,
    value: +List<U32>
  }

type CovenantState is Data:
  CovenantState{
    fields: +List<StateField>,
    version: U32,
    prefix: +List<U32>,
    locking_script: +List<U32>
  }

# Authenticated by the application from its covenant instance and transition
# rules. A transaction submitter must not select the key or successor.
type DriverPolicy is Data:
  DriverPolicy{driver_key: +List<U32>, txid: +List<U32>, vout: U32, script_code: +List<U32>, fuel: U64.U64, max_fee: U64.U64, successor_script: +List<U32>}

# --------------------------------------------------------------------------
# Explicit dependency outcomes
# --------------------------------------------------------------------------

type VehicleActionOutcome is Data:
  VehicleActionUnavailable{why: String}
  VehicleActionValid{}
  VehicleActionInvalid{why: String}

def vehicle_action_name(o: VehicleActionOutcome) -> String:
  match o:
    case VehicleActionUnavailable{_}:
      "VehicleActionUnavailable"
    case VehicleActionValid{}:
      "VehicleActionValid"
    case VehicleActionInvalid{_}:
      "VehicleActionInvalid"

def vehicle_action() -> VehicleActionOutcome:
  VehicleActionUnavailable{"vehicle action backend not wired"}

type WalletAuthorityOutcome is Data:
  WalletAuthorityUnavailable{why: String}
  WalletAuthorityValid{}
  WalletAuthorityInvalid{why: String}

def wallet_authority_name(o: WalletAuthorityOutcome) -> String:
  match o:
    case WalletAuthorityUnavailable{_}:
      "WalletAuthorityUnavailable"
    case WalletAuthorityValid{}:
      "WalletAuthorityValid"
    case WalletAuthorityInvalid{_}:
      "WalletAuthorityInvalid"

def wallet_authority() -> WalletAuthorityOutcome:
  WalletAuthorityUnavailable{"wallet authority backend not wired"}

type CovenantExecutionOutcome is Data:
  CovenantExecutionUnavailable{why: String}
  CovenantExecutionValid{}
  CovenantExecutionInvalid{why: String}

def covenant_execution_name(o: CovenantExecutionOutcome) -> String:
  match o:
    case CovenantExecutionUnavailable{_}:
      "CovenantExecutionUnavailable"
    case CovenantExecutionValid{}:
      "CovenantExecutionValid"
    case CovenantExecutionInvalid{_}:
      "CovenantExecutionInvalid"

def covenant_execution() -> CovenantExecutionOutcome:
  CovenantExecutionUnavailable{"covenant execution backend not wired"}

# --------------------------------------------------------------------------
# Validation
# --------------------------------------------------------------------------

def event_valid(+e: StateEvent) -> Bool:
  match e:
    case StateEvent{event_id, prev_hash, payload_hash, sequence}:
      +a = list_nonempty(event_id) && Common.bytes_ok(event_id)
      +p = hash32(prev_hash)
      +q = hash32(payload_hash)
      +s = u64_gt_zero(sequence)
      (a && p && q && s)

# Local BRC-60 event profile. The fixed-width suffix makes the identifier boundary unambiguous.
def event_hash(event_id: +List<U32>, sequence: U64.U64, prev_hash: +List<U32>, payload_hash: +List<U32>) -> +List<U32>:
  +suffix = List.append(&2, U32, prev_hash, payload_hash)
  Hash.hash256(List.append(&2, U32, event_id, List.append(&2, U32, U64.to_le_bytes(sequence), suffix)))

def event_chain_link(valid: Bool, event_id: +List<U32>, sequence: U64.U64, prev_hash: +List<U32>, payload_hash: +List<U32>) -> Maybe<&2, +List<U32>>:
  match valid:
    case False{}:
      None{}
    case True{}:
      Some{event_hash(event_id, sequence, prev_hash, payload_hash)}

def event_chain_go(+events: +List<StateEvent>, +previous: Maybe<&2, +List<U32>>, +prev_seq: U64.U64, +head_hash: +List<U32>) -> Bool:
  match events previous:
    case _ None{}:
      False{}
    case Nil{} Some{digest}:
      bytes_eq(digest, head_hash)
    case (StateEvent{event_id, prev_hash, payload_hash, sequence} <> rest) Some{digest}:
      +linked = bytes_eq(digest, prev_hash) && u64_gt(sequence, prev_seq)
      +valid = event_valid(StateEvent{event_id, prev_hash, payload_hash, sequence})
      +next = event_chain_link(linked && valid, event_id, sequence, prev_hash, payload_hash)
      event_chain_go(rest, next, sequence, head_hash)

def event_chain_valid(+chain: StateEventChain, +predecessor: +List<U32>) -> Bool:
  match chain:
    case StateEventChain{events, head_hash}:
      Common.hash32_ok(predecessor) && Common.hash32_ok(head_hash) && event_chain_go(events, Some{predecessor}, U64.U64{0, 0}, head_hash)

def state_field_width_valid(f: StateField) -> Bool:
  match f:
    case StateField{+name, +width, _, +value}:
      +len = List.length(&2, U32, value)
      list_nonempty(name) && Common.bytes_ok(name) && Common.bytes_ok(value) && Nat.is_le(len, 75n) && U32.is_gt(width, 0) && U32.is_eq(U32.from_nat(len), width)

# Strip an exact prefix, leaving the cursor at the next byte. The walk never
# searches for a field value or interprets opaque bytes as Script numbers.
def consume_bytes.byte(equal: Bool, tail: +List<U32>) -> Maybe<&2, +List<U32>>:
  match equal:
    case True{}: Some{tail}
    case False{}: None{}

def consume_bytes(expected: +List<U32>, rest: Maybe<&2, +List<U32>>) -> Maybe<&2, +List<U32>>:
  match expected rest:
    case Nil{} cursor: cursor
    case a <> more Some{b <> tail}:
      consume_bytes(more, consume_bytes.byte(U32.is_eq(a, b), tail))
    case _ _: None{}

def consume_field(valid: Bool, width: U32, value: +List<U32>, cursor: Maybe<&2, +List<U32>>) -> Maybe<&2, +List<U32>>:
  match valid:
    case False{}: None{}
    case True{}: consume_bytes(width <> value, cursor)

def field_suffix(fields: +List<StateField>, cursor: Maybe<&2, +List<U32>>) -> Maybe<&2, +List<U32>>:
  match fields cursor:
    case Nil{} rest: rest
    case _ None{}: None{}
    case StateField{+name, +width, +kind, +value} <> tail Some{bytes}:
      +valid = state_field_width_valid(StateField{name, width, kind, value})
      field_suffix(tail, consume_field(valid, width, value, Some{bytes}))

def layout_suffix(valid: Bool, fields: +List<StateField>, prefix: +List<U32>, script: +List<U32>) -> Maybe<&2, +List<U32>>:
  match valid fields:
    case True{} first <> tail: field_suffix(first <> tail, consume_bytes(prefix, Some{script}))
    case _ _: None{}

def state_suffix(s: CovenantState) -> Maybe<&2, +List<U32>>:
  match s:
    case CovenantState{fields, version, prefix, +script}:
      layout_suffix(U32.is_eq(version, 1) && Common.bytes_ok(script), fields, prefix, script)

def covenant_state_valid.result(rest: Maybe<&2, +List<U32>>) -> Bool:
  match rest:
    case None{}: False{}
    case Some{_}: True{}

def covenant_state_valid(s: CovenantState) -> Bool:
  covenant_state_valid.result(state_suffix(s))

# Rewrite pre-encoded fields of identical widths, preserving the entire prefix
# and unexamined suffix from the verified layout (BRC-171 sections 4, 5, 8).
def rewrite_fields.step(valid: Bool, next: Unit -> Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match valid:
    case False{}: Fail{Common.Invalid{"replacement does not fit the field"}}
    case True{}: next(Unit{})

def rewrite_fields(fields: +List<StateField>, replacements: +List<+List<U32>>, suffix: +List<U32>, reversed: +List<U32>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match fields replacements:
    case Nil{} Nil{}: Done{List.append(&2, U32, List.reverse(&2, U32, reversed), suffix)}
    case StateField{name, +width, kind, _} <> rest +value <> tail:
      +valid = state_field_width_valid(StateField{name, width, kind, value})
      rewrite_fields.step(valid, _ => rewrite_fields(rest, tail, suffix, List.append(&2, U32, List.reverse(&2, U32, value), width <> reversed)))
    case _ _: Fail{Common.Invalid{"field count mismatch"}}

def rebuild_covenant_state.go(suffix: Maybe<&2, +List<U32>>, fields: +List<StateField>, prefix: +List<U32>, values: +List<+List<U32>>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match suffix:
    case None{}: Fail{Common.Invalid{"source script does not match the declared field layout"}}
    case Some{code}: rewrite_fields(fields, values, code, List.reverse(&2, U32, prefix))

def rebuild_covenant_state(s: CovenantState, replacements: +List<+List<U32>>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match s:
    case CovenantState{+fields, version, +prefix, script}:
      rebuild_covenant_state.go(state_suffix(CovenantState{fields, version, prefix, script}), fields, prefix, replacements)

# BRC-172 sections 2-4. The keyed tick profile uses two script pushes at
# input zero, <DER signature + sighash byte> <ForkID preimage>. The signature
# and supplied preimage must refer to the same ALL or ANYONECANPAY|ALL digest.
def driver_signature(matched: Bool, preimage: +List<U32>, sig: +List<U32>, key: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Bool>:
  match matched:
    case False{}:
      Fail{Common.Invalid{"tick preimage mismatch"}}
    case True{}:
      Common.verify_der_ecdsa(Hash.hash256(preimage), Sig.drop_last(sig), key, False{})

def driver_preimage(computed: Result<&2, &2, Sighash.SighashError, +List<U32>>, supplied: +List<U32>, sig: +List<U32>, key: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Bool>:
  match computed:
    case Fail{_}:
      Fail{Common.Invalid{"invalid tick sighash context"}}
    case Done{+bytes}:
      driver_signature(Common.bytes_eq(bytes, supplied), bytes, sig, key)

def driver_scope(allowed: Bool, scope: U32, version: U32, locktime: U32, inputs: +List<Sighash.Input>, outputs: +List<Sighash.Output>, script: +List<U32>, fuel: U64.U64, preimage: +List<U32>, sig: +List<U32>, key: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Bool>:
  match allowed:
    case False{}:
      Fail{Common.Invalid{"driver signature must commit to every output with ForkID"}}
    case True{}:
      driver_preimage(Sighash.sighash_preimage(version, locktime, inputs, outputs, 0, script, fuel, scope), preimage, sig, key)

def driver_unlock(unlocking: Result<&2, &2, Script.ScriptError, Script.Script>, version: U32, locktime: U32, inputs: +List<Sighash.Input>, outputs: +List<Sighash.Output>, script: +List<U32>, fuel: U64.U64, key: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Bool>:
  match unlocking:
    case Done{Script.Script{[Script.Push{_, +sig, _, _}, Script.Push{_, preimage, _, _}]}}:
      +scope = Number.last_byte(sig)
      driver_scope(U32.is_eq(scope, 65) || U32.is_eq(scope, 193), scope, version, locktime, inputs, outputs, script, fuel, preimage, sig, key)
    case _:
      Fail{Common.Invalid{"expected driver signature and tick preimage pushes"}}

def driver_floor(delta: (U64.U64 & Bool), value: U64.U64) -> Bool:
  match delta:
    case (floor, borrow):
      borrow || Bool.not(u64_gt(floor, value))

def driver_tick(bound: Bool, version: U32, locktime: U32, inputs: +List<Sighash.Input>, outputs: +List<Sighash.Output>, unlocking: +List<U32>, script: +List<U32>, fuel: U64.U64, key: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Bool>:
  match bound:
    case False{}:
      Fail{Common.Invalid{"tick source, successor or fuel floor mismatch"}}
    case True{}:
      driver_unlock(Script.parse_script(unlocking), version, locktime, inputs, outputs, script, fuel, key)

def driver_outputs(mapped: Result<&2, &2, Package.PackageError, +List<Sighash.Output>>, bound: Bool, successor: +List<U32>, max_fee: U64.U64, version: U32, locktime: U32, inputs: +List<Sighash.Input>, unlocking: +List<U32>, script: +List<U32>, +fuel: U64.U64, key: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Bool>:
  match mapped:
    case Done{(Sighash.Output{+value, +first_script} <> rest)}:
      +ok = bound && Common.bytes_eq(first_script, successor) && driver_floor(U64.sub_with_flags(fuel, max_fee), value)
      driver_tick(ok, version, locktime, inputs, Con{Sighash.Output{value, first_script}, rest}, unlocking, script, fuel, key)
    case _:
      Fail{Common.Invalid{"invalid tick outputs"}}

def driver_transaction(tx: Result<&2, &2, Tx.TxWireError, Tx.TransactionBytes>, policy: DriverPolicy) -> Result<&2, &2, Common.Diagnostic, Bool>:
  match tx policy:
    case Done{Tx.TransactionBytes{version, (Tx.TxInBytes{Prev.Outpoint{+actual_id, +actual_index}, unlocking, seq} <> other_inputs), +outs, locktime}} DriverPolicy{key, +id, +index, +script, fuel, max_fee, +successor}:
      +bound = Common.outpoint_ok(id, index) && Common.bytes_eq(actual_id, id) && U32.is_eq(index, actual_index)
      +scripts = list_nonempty(script) && Common.bytes_ok(script) && list_nonempty(successor)
      driver_outputs(Package.map_outputs(outs, Done{Nil{}}), bound && scripts, successor, max_fee, version, locktime, Con{Sighash.Input{actual_id, actual_index, seq}, Package.map_inputs(other_inputs)}, unlocking, script, fuel, key)
    case _ _:
      Fail{Common.Invalid{"invalid tick transaction"}}

def delegated_op_valid(policy: Maybe<&2, DriverPolicy>, raw_tx: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Bool>:
  match policy:
    case None{}:
      Fail{Common.MissingDependency{"authenticated driver policy required"}}
    case Some{driver}:
      driver_transaction(Tx.deserialize_transaction(raw_tx), driver)

# --------------------------------------------------------------------------
# Samples
# --------------------------------------------------------------------------

def sample_hash32() -> +List<U32>:
  (repeat_byte(32n, 1))

def sample_event_valid() -> StateEvent:
  StateEvent{sample_hash32(), sample_hash32(), sample_hash32(), U64.U64{1, 0}}

def sample_event_invalid() -> StateEvent:
  StateEvent{Nil{}, sample_hash32(), sample_hash32(), U64.U64{1, 0}}

def sample_state_field_valid() -> StateField:
  StateField{sample_hash32(), 4, OpaqueField{}, [1, 2, 3, 4]}

def sample_state_field_invalid() -> StateField:
  StateField{sample_hash32(), 4, OpaqueField{}, [1, 2, 3]}

def sample_covenant_state_valid() -> CovenantState:
  CovenantState{[sample_state_field_valid()], 1, Nil{}, [4, 1, 2, 3, 4]}

def sample_covenant_state_invalid() -> CovenantState:
  CovenantState{[sample_state_field_invalid()], 1, Nil{}, [4, 1, 2, 3, 4]}

def sample_event_chain_invalid() -> StateEventChain:
  StateEventChain{[StateEvent{sample_hash32(), repeat_byte(32n, 2), sample_hash32(), U64.U64{1, 0}}], sample_hash32()}

def sample_state_field_invalid_width() -> StateField:
  StateField{sample_hash32(), 0, OpaqueField{}, Nil{}}
