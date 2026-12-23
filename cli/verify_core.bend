import Base
import ../pkgs/primitives/u64.bend as U64
import ../pkgs/transactions/tx_bytes.bend as TBytes
import ../pkgs/transactions/tx_frame.bend as TxFrame
import ../pkgs/merkle/bump_wire.bend as BumpWire
import ../pkgs/merkle/spv.bend as Spv
import ../pkgs/merkle/spv_package.bend as SpvPackage
import ../pkgs/transactions/atomic_beef.bend as Atomic
import ../pkgs/transactions/beef_validate.bend as BeefValidate
import ../pkgs/transactions/beef_wire.bend as BeefWire
import ../pkgs/script/binary.bend as ScriptBin
import ../pkgs/script/signature_ops.bend as SigOps
import ../pkgs/script/sighash.bend as Sighash
import ../pkgs/script/interpreter.bend as Interpreter
import ../pkgs/protocols/messages_real.bend as Messages
import ../pkgs/protocols/certificates_real.bend as Certificates
import ../pkgs/protocols/auth.bend as Auth
import ../pkgs/protocols/auth_real.bend as AuthReal
import ../pkgs/protocols/bsv21_validate.bend as Bsv21Validate

# ==============================================================================
# Verify CLI core (bsv-plan-verify-interface + bsv-plan-public-api-v2-cli)
#
# Pure verification entrypoints over the checked library. No IO, no argv, no
# JSON, no desired-outcome parameters. The Node wrapper (cli/verify.mjs) owns
# argv/stdin/JSON handling and process exit; this module owns protocol
# verdicts. A request never names a desired verdict; every outcome here is
# computed from the supplied evidence.
#
# Outcome record (one per request):
#   VerifyOutcome{outcome, scope, detail}
#   outcome = parsed | valid | invalid | unsupported
#           | missing-context | missing-dependency | resource-limit
#   scope   = syntax | txid | spv | atomic-beef | beef-graph | script
#           | spv-spend | spv-package | spv-payment | message | certificate | auth | bsv21
#   detail  = short machine tag (never a desired verdict; "" when empty)
#
# Caller-supplied context is the only trust anchor. Parsed bytes are never
# trusted as checked evidence; a missing context never becomes a trusted one.
# ==============================================================================

# --- small shared helpers ---------------------------------------------------

type VerifyOutcome is Data:
  VerifyOutcome{outcome: String, scope: String, detail: String}

def outcome(+o: String, +scope: String, +detail: String) -> VerifyOutcome:
  VerifyOutcome{o, scope, detail}

def flag_bool(+bit: U32, flags: U32) -> Bool:
  U32.is_eq(U32.and(flags, bit), bit)

# --- headers ----------------------------------------------------------------

def parse_header_maybe_go(r: Result<&2, &2, Spv.SpvError, Spv.BlockHeader>) -> Maybe<Spv.BlockHeader>:
  match r:
    case Done{h}:
      Some{h}
    case Fail{_}:
      None{}

def parse_header_maybe(+bs: +List<U32>) -> Maybe<Spv.BlockHeader>:
  parse_header_maybe_go(Spv.parse_header(bs))

def parse_all_cons(mh: Maybe<Spv.BlockHeader>, mt: Maybe<+List<Spv.BlockHeader>>) -> Maybe<+List<Spv.BlockHeader>>:
  match mh:
    case None{}:
      None{}
    case Some{h}:
      match mt:
        case None{}:
          None{}
        case Some{t}:
          Some{List.append(&2, Spv.BlockHeader, [h], t)}

def headers_of(raws: +List<+List<U32>>) -> Maybe<+List<Spv.BlockHeader>>:
  match raws:
    case Nil{}:
      Some{Nil{}}
    case +h <> +t:
      parse_all_cons(parse_header_maybe(h), headers_of(t))

def chain_view_anchored(+base: U64.U64, +anchor_height: U64.U64, +anchor_id: +List<U32>, +headers: +List<Spv.BlockHeader>) -> Spv.ChainView:
  Spv.ChainView{Spv.Anchor{Spv.TrustedAnchor{anchor_height, anchor_id}}, base, headers}

def chain_view_unanchored(+base: U64.U64, +headers: +List<Spv.BlockHeader>) -> Spv.ChainView:
  Spv.ChainView{Spv.NoAnchor{}, base, headers}

def view_of(anchored: Bool, +base: U64.U64, +anchor_height: U64.U64, +anchor_id: +List<U32>, +headers: +List<Spv.BlockHeader>) -> Spv.ChainView:
  match anchored:
    case True{}:
      chain_view_anchored(base, anchor_height, anchor_id, headers)
    case False{}:
      chain_view_unanchored(base, headers)

def wrap_headers(anchored: Bool, +base: U64.U64, +anchor_height: U64.U64, +anchor_id: +List<U32>, m: Maybe<+List<Spv.BlockHeader>>) -> Maybe<Spv.ChainView>:
  match m:
    case Some{headers}:
      Some{view_of(anchored, base, anchor_height, anchor_id, headers)}
    case None{}:
      None{}

def wrap_view(anchored: Bool, +base: U64.U64, +anchor_height: U64.U64, +anchor_id: +List<U32>, raw_headers: +List<+List<U32>>) -> Maybe<Spv.ChainView>:
  wrap_headers(anchored, base, anchor_height, anchor_id, headers_of(raw_headers))

# --- tx lane (checked deserializer: rejects trailing bytes and bad byte widths) ---

def tx_deserialize_go(r: Result<&2, &2, TBytes.TxWireError, TBytes.TransactionBytes>) -> VerifyOutcome:
  match r:
    case Done{_}:
      outcome("parsed", "syntax", "")
    case Fail{_}:
      outcome("invalid", "syntax", "tx-parse")

def verify_tx(+tx_bytes: +List<U32>) -> VerifyOutcome:
  tx_deserialize_go(TBytes.deserialize_checked(tx_bytes))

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

def txid_hex(+bs: +List<U32>) -> String:
  hex_str_go(bs, SNil{})

def txid_hex_of(+tx: TBytes.TransactionBytes) -> String:
  txid_hex(TBytes.txid(tx))

def txid_of_go(r: Result<&2, &2, TBytes.TxWireError, TBytes.TransactionBytes>) -> VerifyOutcome:
  match r:
    case Done{tx}:
      outcome("valid", "txid", txid_hex_of(tx))
    case Fail{_}:
      outcome("invalid", "txid", "tx-parse")

def verify_txid(+tx_bytes: +List<U32>) -> VerifyOutcome:
  txid_of_go(TBytes.deserialize_checked(tx_bytes))

# --- tx-frame lane (BRC-12 44-byte v1 wire frame: exact and stream modes) -----

def tx_frame_err_outcome(e: TxFrame.TxFrameError) -> VerifyOutcome:
  match e:
    case TxFrame.ResourceLimitExceeded{}:
      outcome("resource-limit", "tx-frame", TxFrame.frame_error_tag(TxFrame.ResourceLimitExceeded{}))
    case other:
      outcome("invalid", "tx-frame", TxFrame.frame_error_tag(other))

def tx_frame_exact_go(r: Result<&2, &2, TxFrame.TxFrameError, TxFrame.TxFrame>) -> VerifyOutcome:
  match r:
    case Done{TxFrame.TxFrame{_, txid, _, _}}:
      outcome("valid", "tx-frame", txid_hex(txid))
    case Fail{e}:
      tx_frame_err_outcome(e)

def tx_frame_stream_go(r: Result<&2, &2, TxFrame.TxFrameError, TxFrame.TxFrameStream>) -> VerifyOutcome:
  match r:
    case Done{TxFrame.TxFrameStream{TxFrame.TxFrame{_, txid, _, _}, _}}:
      outcome("valid", "tx-frame", txid_hex(txid))
    case Fail{e}:
      tx_frame_err_outcome(e)

def verify_tx_frame_exact(+frame_bytes: +List<U32>) -> VerifyOutcome:
  tx_frame_exact_go(TxFrame.decode_frame_exact(frame_bytes))

def verify_tx_frame_stream(+frame_bytes: +List<U32>) -> VerifyOutcome:
  tx_frame_stream_go(TxFrame.decode_frame_stream(frame_bytes))

# --- bump lane ----------------------------------------------------------------

def spv_error_detail(e: Spv.SpvError) -> String:
  match e:
    case Spv.Truncated{}:
      "Truncated"
    case Spv.Trailing{}:
      "Trailing"
    case Spv.RootMismatch{}:
      "RootMismatch"
    case Spv.AnchorMismatch{}:
      "AnchorMismatch"
    case Spv.BrokenLink{}:
      "BrokenLink"
    case Spv.UnknownHeight{}:
      "UnknownHeight"
    case Spv.MalformedHeader{}:
      "MalformedHeader"
    case Spv.InsufficientWork{}:
      "InsufficientWork"
    case Spv.Bump{_}:
      "Bump"

def bump_outcome(r: Result<&2, &2, Spv.SpvError, Spv.SpvStatus>) -> VerifyOutcome:
  match r:
    case Done{status}:
      match status:
        case Spv.VerifiedHeaderChain{_}:
          outcome("valid", "spv", "")
        case Spv.UntrustedAnchor{}:
          outcome("missing-context", "spv", "untrusted-anchor")
    case Fail{e}:
      outcome("invalid", "spv", spv_error_detail(e))

def bump_outcome_on_parse(bump: Result<&2, &2, BumpWire.BumpError, BumpWire.Bump>, view: Spv.ChainView) -> VerifyOutcome:
  match bump:
    case Done{b}:
      bump_outcome(Spv.spv_verify_pow(b, view))
    case Fail{_}:
      outcome("invalid", "spv", "bump-parse")

def bump_of_view(r: Maybe<Spv.ChainView>, +bump_bytes: +List<U32>) -> VerifyOutcome:
  match r:
    case Some{view}:
      bump_outcome_on_parse(BumpWire.parse_bump(bump_bytes), view)
    case None{}:
      outcome("invalid", "spv", "bad-header-hex")

def verify_bump(+bump_bytes: +List<U32>, +base_height: U64.U64, +anchor_height: U64.U64,
                +anchor_id: +List<U32>, anchored: Bool, raw_headers: +List<+List<U32>>) -> VerifyOutcome:
  bump_of_view(wrap_view(anchored, base_height, anchor_height, anchor_id, raw_headers), bump_bytes)

# --- beef lane ----------------------------------------------------------------

def beef_graph_error_of(e: BeefValidate.GraphError, +scope: String) -> VerifyOutcome:
  match e:
    case BeefValidate.BadTransaction{}:
      outcome("invalid", scope, "BadTransaction")
    case BeefValidate.MissingDependency{}:
      outcome("missing-dependency", scope, "MissingDependency")
    case BeefValidate.OutOfRangeVout{}:
      outcome("invalid", scope, "OutOfRangeVout")
    case BeefValidate.ConflictingOutpoint{}:
      outcome("invalid", scope, "ConflictingOutpoint")
    case BeefValidate.DuplicateTxid{}:
      outcome("invalid", scope, "DuplicateTxid")
    case BeefValidate.BumpIndex{}:
      outcome("invalid", scope, "BumpIndex")
    case BeefValidate.BumpMissingTxid{}:
      outcome("invalid", scope, "BumpMissingTxid")
    case BeefValidate.Bump{_}:
      outcome("invalid", scope, "Bump")
    case BeefValidate.Spv{se}:
      outcome("invalid", scope, spv_error_detail(se))

def graph_status_of(status: BeefValidate.GraphStatus) -> VerifyOutcome:
  match status:
    case BeefValidate.GraphVerified{}:
      outcome("valid", "beef-graph", "")
    case BeefValidate.GraphUntrustedAnchor{}:
      outcome("missing-context", "beef-graph", "untrusted-anchor")
    case BeefValidate.GraphKnownAssumed{}:
      outcome("missing-context", "beef-graph", "known-assumed")
    case BeefValidate.GraphStructural{}:
      outcome("missing-context", "beef-graph", "structural-only")

def graph_outcome(ok: BeefValidate.GraphOk) -> VerifyOutcome:
  match ok:
    case BeefValidate.GraphOk{n_records, n_anchored, n_agreement, status}:
      graph_status_of(status)

def graph_outcome_on_verify(res: Result<&2, &2, BeefValidate.GraphError, BeefValidate.GraphOk>) -> VerifyOutcome:
  match res:
    case Done{ok}:
      graph_outcome(ok)
    case Fail{e}:
      beef_graph_error_of(e, "beef-graph")

def graph_outcome_on_deserialize(r: Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV2>, view: Spv.ChainView, +known: +List<+List<U32>>) -> VerifyOutcome:
  match r:
    case Done{beef}:
      graph_outcome_on_verify(BeefValidate.graph_verify(beef, view, known))
    case Fail{_}:
      outcome("invalid", "beef-graph", "beef-parse")

def graph_outcome_on_deserialize_v1(r: Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV1>, view: Spv.ChainView, +known: +List<+List<U32>>) -> VerifyOutcome:
  match r:
    case Done{beef}:
      graph_outcome_on_verify(BeefValidate.graph_verify_v1(beef, view, known))
    case Fail{_}:
      outcome("invalid", "beef-graph", "beef-parse")

# Version dispatch by the first four bytes (BRC-62 V1 0100beef, BRC-96 V2
# 0200beef); anything else is an explicit BadVersion rejection, never a
# silent fallthrough into the V2 parser.
def beef_graph_dispatch(+beef_bytes: +List<U32>, view: Spv.ChainView, +known: +List<+List<U32>>) -> VerifyOutcome:
  match beef_bytes:
    case Con{1, Con{0, Con{190, Con{239, _}}}}:
      graph_outcome_on_deserialize_v1(BeefWire.deserialize_checked(beef_bytes), view, known)
    case Con{2, Con{0, Con{190, Con{239, _}}}}:
      graph_outcome_on_deserialize(BeefWire.deserialize_v2_checked(beef_bytes), view, known)
    case _:
      outcome("invalid", "beef-graph", "BadVersion")

def beef_graph_of_view(r: Maybe<Spv.ChainView>, +beef_bytes: +List<U32>, known: +List<+List<U32>>) -> VerifyOutcome:
  match r:
    case Some{view}:
      beef_graph_dispatch(beef_bytes, view, known)
    case None{}:
      outcome("invalid", "beef-graph", "bad-header-hex")

def verify_beef_graph(+beef_bytes: +List<U32>, +base_height: U64.U64, +anchor_height: U64.U64,
                      +anchor_id: +List<U32>, anchored: Bool, raw_headers: +List<+List<U32>>,
                      known: +List<+List<U32>>) -> VerifyOutcome:
  beef_graph_of_view(wrap_view(anchored, base_height, anchor_height, anchor_id, raw_headers), beef_bytes, known)

def beef_status_of(status: Atomic.AtomicStatus) -> VerifyOutcome:
  match status:
    case Atomic.AtomicVerified{}:
      outcome("valid", "atomic-beef", "")
    case Atomic.AtomicUntrustedAnchor{}:
      outcome("missing-context", "atomic-beef", "untrusted-anchor")
    case Atomic.AtomicStructural{}:
      outcome("missing-context", "atomic-beef", "structural-only")

def beef_outcome(ok: Atomic.AtomicOk) -> VerifyOutcome:
  match ok:
    case Atomic.AtomicOk{subject_txid, n_records, n_anchored, n_agreement, status}:
      beef_status_of(status)

def beef_error_of(e: Atomic.AtomicError) -> VerifyOutcome:
  match e:
    case Atomic.MissingDependency{}:
      outcome("missing-dependency", "atomic-beef", "MissingDependency")
    case Atomic.UnrelatedTransaction{}:
      outcome("invalid", "atomic-beef", "UnrelatedTransaction")
    case Atomic.DuplicateTxid{}:
      outcome("invalid", "atomic-beef", "DuplicateTxid")
    case Atomic.MissingSubject{}:
      outcome("invalid", "atomic-beef", "MissingSubject")
    case Atomic.OutOfRangeVout{}:
      outcome("invalid", "atomic-beef", "OutOfRangeVout")
    case Atomic.Truncated{}:
      outcome("invalid", "atomic-beef", "Truncated")
    case Atomic.Trailing{}:
      outcome("invalid", "atomic-beef", "Trailing")
    case Atomic.BadPrefix{}:
      outcome("invalid", "atomic-beef", "BadPrefix")
    case Atomic.Inner{_}:
      outcome("invalid", "atomic-beef", "Inner")
    case Atomic.Graph{error}:
      beef_graph_error_of(error, "atomic-beef")

def beef_outcome_on_verify(res: Result<&2, &2, Atomic.AtomicError, Atomic.AtomicOk>) -> VerifyOutcome:
  match res:
    case Done{ok}:
      beef_outcome(ok)
    case Fail{e}:
      beef_error_of(e)

def beef_of_view(r: Maybe<Spv.ChainView>, +atomic_bytes: +List<U32>, known: +List<+List<U32>>) -> VerifyOutcome:
  match r:
    case Some{view}:
      beef_outcome_on_verify(Atomic.verify_atomic(atomic_bytes, view, known))
    case None{}:
      outcome("invalid", "atomic-beef", "bad-header-hex")

def verify_beef(+atomic_bytes: +List<U32>, +base_height: U64.U64, +anchor_height: U64.U64,
                +anchor_id: +List<U32>, anchored: Bool, raw_headers: +List<+List<U32>>,
                known: +List<+List<U32>>) -> VerifyOutcome:
  beef_of_view(wrap_view(anchored, base_height, anchor_height, anchor_id, raw_headers), atomic_bytes, known)

# --- script lane (supports full multi-input SIGHASH/FORKID/OTDA context) ------

def opcode_detail(opcode: U32) -> String:
  match opcode:
    case 98:
      "opcode:98"
    case 101:
      "opcode:101"
    case 102:
      "opcode:102"
    case 126:
      "opcode:126"
    case 131:
      "opcode:131"
    case 141:
      "opcode:141"
    case 142:
      "opcode:142"
    case _:
      "Opcode"

def script_unsupported(what: Interpreter.UnsupportedThing) -> VerifyOutcome:
  match what:
    case Interpreter.MissingContext{}:
      outcome("missing-context", "script", "missing-sig-context")
    case Interpreter.Opcode{opcode}:
      outcome("unsupported", "script", opcode_detail(opcode))

def script_failure_detail(f: Interpreter.ScriptFailure) -> String:
  match f:
    case Interpreter.Flow{_}:
      "Flow"
    case Interpreter.Numeric{_}:
      "Numeric"
    case Interpreter.Byte{_}:
      "Byte"
    case Interpreter.Signature{_}:
      "Signature"
    case Interpreter.FalseFinalTop{}:
      "FalseFinalTop"

def script_outcome(t: Interpreter.Terminal) -> VerifyOutcome:
  match t:
    case Interpreter.Verified{_}:
      outcome("valid", "script", "")
    case Interpreter.Invalid{failure}:
      outcome("invalid", "script", script_failure_detail(failure))
    case Interpreter.Unsupported{what}:
      script_unsupported(what)
    case Interpreter.ResourceLimit{}:
      outcome("resource-limit", "script", "work-budget-exhausted")

def parse_script_maybe_go(r: Result<&2, &2, ScriptBin.ScriptError, ScriptBin.Script>) -> Maybe<ScriptBin.Script>:
  match r:
    case Done{s}:
      Some{s}
    case Fail{_}:
      None{}

def parse_script_maybe(+bs: +List<U32>) -> Maybe<ScriptBin.Script>:
  parse_script_maybe_go(ScriptBin.parse_script(bs))

def unlock_instructions(s: ScriptBin.Script) -> +List<ScriptBin.Instruction>:
  match s:
    case ScriptBin.Script{instructions}:
      instructions

def lock_instructions(s: ScriptBin.Script) -> +List<ScriptBin.Instruction>:
  match s:
    case ScriptBin.Script{instructions}:
      instructions

def script_policy(+flags: U32) -> Interpreter.Policy:
  Interpreter.Policy{flag_bool(2, flags), flag_bool(4, flags), flag_bool(8, flags), flag_bool(16, flags)}

def script_ctx(inputs: +List<Sighash.Input>, src_sats: U64.U64,
               version: U32, locktime: U32, +flags: U32, input_index: U32,
               script: ScriptBin.Script, outputs: +List<Sighash.Output>) -> SigOps.SigContext:
  SigOps.SigContext{flag_bool(1, flags), flag_bool(32, flags), flag_bool(4, flags), flag_bool(8, flags), flag_bool(2, flags), flag_bool(16, flags), version, locktime, inputs, outputs, input_index, script, None{}, src_sats}

def script_eval_of(unlock: ScriptBin.Script, +lock: ScriptBin.Script, +flags: U32,
                   u_fuel: Nat, l_fuel: Nat,
                   inputs: +List<Sighash.Input>, src_sats: U64.U64,
                   version: U32, locktime: U32, input_index: U32,
                   outputs: +List<Sighash.Output>) -> Interpreter.Terminal:
  pol = script_policy(flags)
  ctx = script_ctx(inputs, src_sats, version, locktime, flags, input_index, lock, outputs)
  Interpreter.evaluate_script(u_fuel, l_fuel, unlock_instructions(unlock), lock_instructions(lock), pol, Some{ctx})

def script_of(uo: Maybe<ScriptBin.Script>, lo: Maybe<ScriptBin.Script>, +flags: U32,
              u_fuel: Nat, l_fuel: Nat,
              inputs: +List<Sighash.Input>, src_sats: U64.U64,
              version: U32, locktime: U32, input_index: U32,
              outputs: +List<Sighash.Output>) -> VerifyOutcome:
  match uo:
    case Some{unlock}:
      match lo:
        case Some{lock}:
          script_outcome(script_eval_of(unlock, lock, flags, u_fuel, l_fuel, inputs, src_sats, version, locktime, input_index, outputs))
        case None{}:
          outcome("invalid", "script", "bad-script-hex")
    case None{}:
      outcome("invalid", "script", "bad-script-hex")

def script_missing_context() -> VerifyOutcome:
  outcome("missing-context", "script", "missing-sig-context")

def verify_script(+unlock_bytes: +List<U32>, +lock_bytes: +List<U32>, +flags: U32,
                  u_fuel: Nat, l_fuel: Nat,
                  inputs: +List<Sighash.Input>, src_sats: U64.U64,
                  version: U32, locktime: U32, input_index: U32,
                  outputs: +List<Sighash.Output>, has_context: Bool) -> VerifyOutcome:
  match has_context:
    case True{}:
      script_of(parse_script_maybe(unlock_bytes), parse_script_maybe(lock_bytes), flags, u_fuel, l_fuel, inputs, src_sats, version, locktime, input_index, outputs)
    case False{}:
      script_missing_context()

# --- spv-spend lane (full SpvPackage BEEF+PoW+Merkle+Script spend verifier) ---

def finality_of(has_finality: Bool, height: U64.U64, mtp: U64.U64) -> SpvPackage.Finality:
  match has_finality:
    case True{}:
      SpvPackage.AuthenticatedFinality{height, mtp}
    case False{}:
      SpvPackage.UnspecifiedFinality{}

def spv_spend_policy(+flags: U32, budget: Nat, min_fee: U64.U64, has_finality: Bool, fin_height: U64.U64, fin_mtp: U64.U64) -> SpvPackage.PackagePolicy:
  SpvPackage.PackagePolicy{script_policy(flags), budget, finality_of(has_finality, fin_height, fin_mtp), min_fee, flag_bool(1, flags), flag_bool(32, flags)}

def spv_spend_unsupported(what: Interpreter.UnsupportedThing, scope: String) -> VerifyOutcome:
  match what:
    case Interpreter.MissingContext{}:
      outcome("missing-context", scope, "missing-sig-context")
    case Interpreter.Opcode{opcode}:
      outcome("unsupported", scope, opcode_detail(opcode))

def spv_spend_error_of(e: SpvPackage.PackageError, +scope: String) -> VerifyOutcome:
  match e:
    case SpvPackage.WireFailure{_}:
      outcome("invalid", scope, "WireFailure")
    case SpvPackage.AtomicFailure{_}:
      outcome("invalid", scope, "AtomicFailure")
    case SpvPackage.GraphFailure{ge}:
      beef_graph_error_of(ge, scope)
    case SpvPackage.UntrustedAnchor{}:
      outcome("missing-context", scope, "untrusted-anchor")
    case SpvPackage.MissingRecords{}:
      outcome("invalid", scope, "MissingRecords")
    case SpvPackage.MissingParentOutput{}:
      outcome("missing-dependency", scope, "MissingParentOutput")
    case SpvPackage.ValueFailure{_}:
      outcome("invalid", scope, "ValueFailure")
    case SpvPackage.FeeOverflow{}:
      outcome("invalid", scope, "FeeOverflow")
    case SpvPackage.InsufficientInputValue{}:
      outcome("invalid", scope, "InsufficientInputValue")
    case SpvPackage.FeeBelowPolicy{}:
      outcome("invalid", scope, "FeeBelowPolicy")
    case SpvPackage.MissingFinalityContext{}:
      outcome("missing-context", scope, "missing-finality-context")
    case SpvPackage.NonFinal{}:
      outcome("invalid", scope, "NonFinal")
    case SpvPackage.ScriptMalformed{_, _}:
      outcome("invalid", scope, "ScriptMalformed")
    case SpvPackage.ScriptInvalid{_, failure}:
      outcome("invalid", scope, script_failure_detail(failure))
    case SpvPackage.ScriptUnsupported{_, what}:
      spv_spend_unsupported(what, scope)
    case SpvPackage.ScriptBudgetExceeded{_}:
      outcome("resource-limit", scope, "work-budget-exhausted")
    case SpvPackage.SubjectFeeNotPositive{}:
      outcome("invalid", scope, "SubjectFeeNotPositive")
    case SpvPackage.MinedSubjectMissingSpendEvidence{}:
      outcome("missing-context", scope, "mined-subject-missing-spend-evidence")
    case SpvPackage.PaymentTermsLocktimeMismatch{}:
      outcome("invalid", scope, "PaymentTermsLocktimeMismatch")
    case SpvPackage.PaymentTermsSequenceMismatch{_}:
      outcome("invalid", scope, "PaymentTermsSequenceMismatch")
    case SpvPackage.PaymentTermsSequenceCountMismatch{}:
      outcome("invalid", scope, "PaymentTermsSequenceCountMismatch")
    case SpvPackage.EmptyPaymentExpectation{}:
      outcome("invalid", scope, "EmptyPaymentExpectation")
    case SpvPackage.PaymentScriptMismatch{_}:
      outcome("invalid", scope, "PaymentScriptMismatch")
    case SpvPackage.PaymentAmountShort{_}:
      outcome("invalid", scope, "PaymentAmountShort")

def spv_spend_result_of(r: Result<&2, &2, SpvPackage.PackageError, SpvPackage.PackageResult>, scope: String) -> VerifyOutcome:
  match r:
    case Done{SpvPackage.FullSpvVerified{txid, total_fee}}:
      outcome("valid", scope, txid_hex(txid))
    case Fail{e}:
      spv_spend_error_of(e, scope)

def spv_receipt_result_of(r: Result<&2, &2, SpvPackage.PackageError, SpvPackage.ReceiptResult>, scope: String) -> VerifyOutcome:
  match r:
    case Done{SpvPackage.ReceiptVerified{txid, _, _}}:
      outcome("valid", scope, txid_hex(txid))
    case Done{SpvPackage.ConfirmedInclusionVerified{_, _}}:
      spv_spend_error_of(SpvPackage.MinedSubjectMissingSpendEvidence{}, scope)
    case Fail{e}:
      spv_spend_error_of(e, scope)

def spv_terms_of(locktime: U32, has_sequences: Bool, sequences: +List<U32>) -> SpvPackage.PaymentTerms:
  match has_sequences:
    case False{}:
      SpvPackage.PaymentTerms{locktime, SpvPackage.AllFinalSequences{}}
    case True{}:
      SpvPackage.PaymentTerms{locktime, SpvPackage.ExactSequences{sequences}}

def spv_spend_dispatch(is_atomic: Bool, +bytes: +List<U32>, view: Spv.ChainView, policy: SpvPackage.PackagePolicy) -> VerifyOutcome:
  match is_atomic:
    case True{}:
      spv_spend_result_of(SpvPackage.verify_atomic_spv(bytes, view, policy), "spv-package")
    case False{}:
      spv_spend_result_of(SpvPackage.verify_beef_spv(bytes, view, policy), "spv-package")

def spv_spend_of_view(r: Maybe<Spv.ChainView>, is_atomic: Bool, +bytes: +List<U32>, policy: SpvPackage.PackagePolicy) -> VerifyOutcome:
  match r:
    case Some{view}:
      spv_spend_dispatch(is_atomic, bytes, view, policy)
    case None{}:
      outcome("invalid", "spv-package", "bad-header-hex")

def verify_spv_spend(is_atomic: Bool, +bytes: +List<U32>, +base_height: U64.U64, +anchor_height: U64.U64,
                     +anchor_id: +List<U32>, anchored: Bool, raw_headers: +List<+List<U32>>,
                     +flags: U32, budget: Nat, min_fee: U64.U64,
                     has_finality: Bool, fin_height: U64.U64, fin_mtp: U64.U64) -> VerifyOutcome:
  spv_spend_of_view(wrap_view(anchored, base_height, anchor_height, anchor_id, raw_headers), is_atomic, bytes, spv_spend_policy(flags, budget, min_fee, has_finality, fin_height, fin_mtp))

def spv_receipt_dispatch(is_atomic: Bool, +bytes: +List<U32>, view: Spv.ChainView, policy: SpvPackage.PackagePolicy, terms: SpvPackage.PaymentTerms) -> VerifyOutcome:
  match is_atomic:
    case True{}:
      spv_receipt_result_of(SpvPackage.verify_atomic_receipt(bytes, view, policy, terms), "spv-spend")
    case False{}:
      spv_receipt_result_of(SpvPackage.verify_beef_receipt(bytes, view, policy, terms), "spv-spend")

def spv_receipt_of_view(r: Maybe<Spv.ChainView>, is_atomic: Bool, +bytes: +List<U32>, policy: SpvPackage.PackagePolicy, terms: SpvPackage.PaymentTerms) -> VerifyOutcome:
  match r:
    case Some{view}:
      spv_receipt_dispatch(is_atomic, bytes, view, policy, terms)
    case None{}:
      outcome("invalid", "spv-spend", "bad-header-hex")

def verify_spv_receipt(is_atomic: Bool, +bytes: +List<U32>, +base_height: U64.U64, +anchor_height: U64.U64,
                       +anchor_id: +List<U32>, anchored: Bool, raw_headers: +List<+List<U32>>,
                       +flags: U32, budget: Nat, min_fee: U64.U64,
                       has_finality: Bool, fin_height: U64.U64, fin_mtp: U64.U64,
                       terms_locktime: U32, has_terms_sequences: Bool, terms_sequences: +List<U32>) -> VerifyOutcome:
  spv_receipt_of_view(
    wrap_view(anchored, base_height, anchor_height, anchor_id, raw_headers),
    is_atomic, bytes,
    spv_spend_policy(flags, budget, min_fee, has_finality, fin_height, fin_mtp),
    spv_terms_of(terms_locktime, has_terms_sequences, terms_sequences))

def spv_expected_outputs_of(scripts: +List<+List<U32>>, sats: +List<U64.U64>) -> +List<SpvPackage.ExpectedOutput>:
  match scripts sats:
    case Con{sc, scs} Con{sa, sas}:
      Con{SpvPackage.ExpectedOutput{sc, sa}, spv_expected_outputs_of(scs, sas)}
    case _ _:
      Nil{}

def spv_payment_result_of(r: Result<&2, &2, SpvPackage.PackageError, SpvPackage.PaymentResult>, scope: String) -> VerifyOutcome:
  match r:
    case Done{SpvPackage.PaymentFulfilled{txid, _, _}}:
      outcome("valid", scope, txid_hex(txid))
    case Done{SpvPackage.ConfirmedPaymentFulfilled{_, _}}:
      spv_spend_error_of(SpvPackage.MinedSubjectMissingSpendEvidence{}, scope)
    case Fail{e}:
      spv_spend_error_of(e, scope)

def spv_payment_dispatch(is_atomic: Bool, +bytes: +List<U32>, view: Spv.ChainView, policy: SpvPackage.PackagePolicy, terms: SpvPackage.PaymentTerms, expected: +List<SpvPackage.ExpectedOutput>) -> VerifyOutcome:
  match is_atomic:
    case True{}:
      spv_payment_result_of(SpvPackage.verify_atomic_payment(bytes, view, policy, terms, expected), "spv-payment")
    case False{}:
      spv_payment_result_of(SpvPackage.verify_beef_payment(bytes, view, policy, terms, expected), "spv-payment")

def spv_payment_of_view(r: Maybe<Spv.ChainView>, is_atomic: Bool, +bytes: +List<U32>, policy: SpvPackage.PackagePolicy, terms: SpvPackage.PaymentTerms, expected: +List<SpvPackage.ExpectedOutput>) -> VerifyOutcome:
  match r:
    case Some{view}:
      spv_payment_dispatch(is_atomic, bytes, view, policy, terms, expected)
    case None{}:
      outcome("invalid", "spv-payment", "bad-header-hex")

def verify_spv_payment(is_atomic: Bool, +bytes: +List<U32>, +base_height: U64.U64, +anchor_height: U64.U64,
                       +anchor_id: +List<U32>, anchored: Bool, raw_headers: +List<+List<U32>>,
                       +flags: U32, budget: Nat, min_fee: U64.U64,
                       has_finality: Bool, fin_height: U64.U64, fin_mtp: U64.U64,
                       terms_locktime: U32, has_terms_sequences: Bool, terms_sequences: +List<U32>,
                       expected_scripts: +List<+List<U32>>, expected_satoshis: +List<U64.U64>) -> VerifyOutcome:
  spv_payment_of_view(
    wrap_view(anchored, base_height, anchor_height, anchor_id, raw_headers),
    is_atomic, bytes,
    spv_spend_policy(flags, budget, min_fee, has_finality, fin_height, fin_mtp),
    spv_terms_of(terms_locktime, has_terms_sequences, terms_sequences),
    spv_expected_outputs_of(expected_scripts, expected_satoshis))

# --- message lane (BRC-77 signed & BRC-78 encrypted) --------------------------

def msg_error_detail(e: Messages.MsgError) -> String:
  match e:
    case Messages.BadVersion{}:
      "BadVersion"
    case Messages.ShortInput{}:
      "ShortInput"
    case Messages.BadIdentityKey{}:
      "BadIdentityKey"
    case Messages.MissingRecipient{}:
      "MissingRecipient"
    case Messages.BadSignature{}:
      "BadSignature"
    case Messages.BadCiphertext{}:
      "BadCiphertext"
    case Messages.WrongRecipient{}:
      "WrongRecipient"
    case Messages.CryptoBackend{}:
      "CryptoBackend"
    case Messages.BadKeyId{}:
      "BadKeyId"
    case Messages.MissingDependency{}:
      "MissingDependency"

def signed_auth_outcome(r: Result<&2, &2, Messages.MsgError, Messages.AuthenticatedSigned>) -> VerifyOutcome:
  match r:
    case Done{_}:
      outcome("valid", "message", "brc77-authenticated")
    case Fail{e}:
      outcome("invalid", "message", msg_error_detail(e))

def signed_env_is_anyone(verifier: +List<U32>) -> Bool:
  match verifier:
    case Con{0, Nil{}}:
      True{}
    case _:
      False{}

def verify_signed_with_key(is_anyone: Bool, has_priv: Bool, +message_bytes: +List<U32>, env: Messages.SignedEnvelope, +recipient_priv: +List<U32>) -> VerifyOutcome:
  match is_anyone:
    case True{}:
      signed_auth_outcome(Messages.verify_signed(message_bytes, env, Messages.one_priv_bytes()))
    case False{}:
      match has_priv:
        case False{}:
          outcome("missing-context", "message", "missing-recipient-key")
        case True{}:
          signed_auth_outcome(Messages.verify_signed(message_bytes, env, recipient_priv))

def verify_signed_parsed(r: Result<&2, &2, Messages.MsgError, Messages.SignedEnvelope>, +message_bytes: +List<U32>, +recipient_priv: +List<U32>, has_priv: Bool) -> VerifyOutcome:
  match r:
    case Fail{e}:
      outcome("invalid", "message", msg_error_detail(e))
    case Done{+env}:
      match env:
        case Messages.SignedEnvelope{_, verifier, _, _}:
          verify_signed_with_key(signed_env_is_anyone(verifier), has_priv, message_bytes, env, recipient_priv)

def verify_message_signed(+envelope_bytes: +List<U32>, +message_bytes: +List<U32>, +recipient_priv: +List<U32>, has_priv: Bool) -> VerifyOutcome:
  verify_signed_parsed(Messages.parse_signed(envelope_bytes), message_bytes, recipient_priv, has_priv)

def encrypted_dec_outcome(r: Result<&2, &2, Messages.MsgError, Messages.DecryptedEnvelope>) -> VerifyOutcome:
  match r:
    case Done{Messages.DecryptedEnvelope{_, plaintext}}:
      outcome("valid", "message", txid_hex(plaintext))
    case Fail{e}:
      outcome("invalid", "message", msg_error_detail(e))

def verify_encrypted_parsed(r: Result<&2, &2, Messages.MsgError, Messages.EncryptedEnvelope>, +recipient_priv: +List<U32>, has_priv: Bool) -> VerifyOutcome:
  match r:
    case Fail{e}:
      outcome("invalid", "message", msg_error_detail(e))
    case Done{env}:
      match has_priv:
        case False{}:
          outcome("missing-context", "message", "missing-recipient-key")
        case True{}:
          encrypted_dec_outcome(Messages.decrypt_encrypted(env, recipient_priv))

def verify_message_encrypted(+envelope_bytes: +List<U32>, +recipient_priv: +List<U32>, has_priv: Bool) -> VerifyOutcome:
  verify_encrypted_parsed(Messages.parse_encrypted(envelope_bytes), recipient_priv, has_priv)

# --- certificate lane (BRC-52 binary/record verification + explicit trust policy) ---

def cert_trust_outcome(st: Certificates.TrustStatus) -> VerifyOutcome:
  match st:
    case Certificates.Trusted{}:
      outcome("valid", "certificate", "trusted")
    case Certificates.Revoked{}:
      outcome("invalid", "certificate", "revoked")
    case Certificates.Untrusted{}:
      outcome("invalid", "certificate", "untrusted-certifier")
    case Certificates.UnknownRevocation{}:
      outcome("missing-context", "certificate", "unknown-revocation-outpoint")
    case Certificates.DisabledRevocationPolicyRequired{}:
      outcome("missing-context", "certificate", "missing-disabled-revocation-policy")

def cert_sig_outcome(sig: Certificates.SigValidity, policy: Maybe<&2, Certificates.TrustPolicy>, cert: Certificates.Certificate) -> VerifyOutcome:
  match sig policy:
    case Certificates.SigInvalid{} _:
      outcome("invalid", "certificate", "SigInvalid")
    case Certificates.SigValid{} None{}:
      outcome("missing-context", "certificate", "sig-valid-no-trust-policy")
    case Certificates.SigValid{} Some{trust}:
      cert_trust_outcome(Certificates.trust_status(cert, trust))

def verify_certificate_record(+cert: Certificates.Certificate, policy: Maybe<&2, Certificates.TrustPolicy>) -> VerifyOutcome:
  cert_sig_outcome(Certificates.verify_certificate_signature(cert), policy, cert)

def verify_certificate_parsed(r: Result<&2, &2, Certificates.RevealError, Certificates.Certificate>, policy: Maybe<&2, Certificates.TrustPolicy>) -> VerifyOutcome:
  match r:
    case Fail{_}:
      outcome("invalid", "certificate", "InvalidCertificate")
    case Done{cert}:
      verify_certificate_record(cert, policy)

def verify_certificate_wire(+cert_bytes: +List<U32>, policy: Maybe<&2, Certificates.TrustPolicy>) -> VerifyOutcome:
  verify_certificate_parsed(Certificates.parse_certificate_binary(cert_bytes), policy)

# --- decimal helpers for structured machine tags ------------------------------

def dec_u32_go(fuel: Nat, is_zero: Bool, +v: U32, +acc: String) -> String:
  match fuel:
    case 0n:
      acc
    case 1n+p:
      match is_zero:
        case True{}:
          acc
        case False{}:
          +q = U32.div(v, 10)
          +r = U32.mod(v, 10)
          dec_u32_go(p, U32.is_eq(q, 0), q, SCon{Chr{U32.add(48, r)}, acc})

def dec_u32_pick(is_zero: Bool, +v: U32) -> String:
  match is_zero:
    case True{}:
      "0"
    case False{}:
      dec_u32_go(10n, False{}, v, SNil{})

def dec_u32(+v: U32) -> String:
  dec_u32_pick(U32.is_eq(v, 0), v)

def dec_u64(+v: U64.U64) -> String:
  match v:
    case U64.U64{lo, hi}:
      dec_u32(lo) ++ "_" ++ dec_u32(hi)

# --- bsv21-packet lane (BRC-161/176 supplied validity proofs) -----------------

def bsv21_error_outcome(e: Bsv21Validate.Bsv21ValidError) -> VerifyOutcome:
  match e:
    case Bsv21Validate.UntrustedSpvAnchor{_}:
      outcome("missing-context", "bsv21", "untrusted-anchor")
    case Bsv21Validate.MissingAncestry{}:
      outcome("missing-dependency", "bsv21", "MissingAncestry")
    case Bsv21Validate.ResourceLimit{}:
      outcome("resource-limit", "bsv21", "ResourceLimit")
    case Bsv21Validate.BadEnvelope{}:
      outcome("invalid", "bsv21", "BadEnvelope")
    case Bsv21Validate.AtomicBeefForbidden{}:
      outcome("invalid", "bsv21", "AtomicBeefForbidden")
    case Bsv21Validate.BadBeefWire{_}:
      outcome("invalid", "bsv21", "BadBeefWire")
    case Bsv21Validate.BeefGraphInvalid{_}:
      outcome("invalid", "bsv21", "BeefGraphInvalid")
    case Bsv21Validate.MissingSubjectTx{}:
      outcome("invalid", "bsv21", "MissingSubjectTx")
    case Bsv21Validate.SubjectOutOfRange{}:
      outcome("invalid", "bsv21", "SubjectOutOfRange")
    case Bsv21Validate.NotBsv21Output{}:
      outcome("invalid", "bsv21", "NotBsv21Output")
    case Bsv21Validate.InvalidOperation{}:
      outcome("invalid", "bsv21", "InvalidOperation")
    case Bsv21Validate.DuplicateInput{}:
      outcome("invalid", "bsv21", "DuplicateInput")
    case Bsv21Validate.CycleDetected{}:
      outcome("invalid", "bsv21", "CycleDetected")
    case Bsv21Validate.ConservationViolation{}:
      outcome("invalid", "bsv21", "ConservationViolation")
    case Bsv21Validate.MissingAuthority{}:
      outcome("invalid", "bsv21", "MissingAuthority")
    case Bsv21Validate.AmountOverflow{}:
      outcome("invalid", "bsv21", "AmountOverflow")
    case Bsv21Validate.BasketIneligible{}:
      outcome("invalid", "bsv21", "BasketIneligible")
    case Bsv21Validate.UnverifiedClaimRejected{}:
      outcome("invalid", "bsv21", "UnverifiedClaimRejected")

def bsv21_report_outcome(r: Result<&2, &2, Bsv21Validate.Bsv21ValidError, Bsv21Validate.ProofReport>) -> VerifyOutcome:
  match r:
    case Fail{e}:
      bsv21_error_outcome(e)
    case Done{Bsv21Validate.ProofReport{_, _, _, _, _, _, _, _, subjs}}:
      match subjs:
        case Bsv21Validate.ProvenSubject{_, Bsv21Validate.TokenId{tid, tv}, _, amt, _} <> _:
          outcome("valid", "bsv21", txid_hex(tid) ++ "_" ++ dec_u32(tv) ++ ":" ++ dec_u64(amt))
        case Nil{}:
          outcome("invalid", "bsv21", "EmptySubjects")

def bsv21_bare_subjects(has_subject: Bool, +txid: +List<U32>, vout: U32) -> +List<Bsv21Validate.OutpointKey>:
  match has_subject:
    case True{}:
      Con{Bsv21Validate.OutpointKey{txid, vout}, Nil{}}
    case False{}:
      Nil{}

def bsv21_of_view(r: Maybe<Spv.ChainView>, +packet_bytes: +List<U32>, has_subject: Bool, +subject_txid: +List<U32>, subject_vout: U32, +known: +List<+List<U32>>, require_spv: Bool, budget: Nat) -> VerifyOutcome:
  match r:
    case None{}:
      outcome("invalid", "bsv21", "bad-header-hex")
    case Some{view}:
      +ctx : Bsv21Validate.ProofContext = Bsv21Validate.ProofContext{view, known, require_spv, budget}
      bsv21_report_outcome(Bsv21Validate.verify_bsv21_packet(packet_bytes, bsv21_bare_subjects(has_subject, subject_txid, subject_vout), ctx))

def verify_bsv21_packet(+packet_bytes: +List<U32>, has_subject: Bool, +subject_txid: +List<U32>, subject_vout: U32,
                        +base_height: U64.U64, +anchor_height: U64.U64,
                        +anchor_id: +List<U32>, anchored: Bool,
                        raw_headers: +List<+List<U32>>, known: +List<+List<U32>>,
                        require_spv: Bool, budget: Nat) -> VerifyOutcome:
  bsv21_of_view(wrap_view(anchored, base_height, anchor_height, anchor_id, raw_headers), packet_bytes, has_subject, subject_txid, subject_vout, known, require_spv, budget)

# --- auth-transcript lane (BRC-103/104 authenticated HTTP request) ------------

def auth_error_outcome(e: AuthReal.AuthRealError) -> VerifyOutcome:
  match e:
    case AuthReal.ResourceLimit{}:
      outcome("resource-limit", "auth", "ResourceLimit")
    case AuthReal.InvalidVersion{}:
      outcome("invalid", "auth", "InvalidVersion")
    case AuthReal.InvalidIdentityKey{}:
      outcome("invalid", "auth", "InvalidIdentityKey")
    case AuthReal.IdentityMismatch{}:
      outcome("invalid", "auth", "IdentityMismatch")
    case AuthReal.InvalidNonce{}:
      outcome("invalid", "auth", "InvalidNonce")
    case AuthReal.NonceEchoMismatch{}:
      outcome("invalid", "auth", "NonceEchoMismatch")
    case AuthReal.ReplayedNonce{}:
      outcome("invalid", "auth", "ReplayedNonce")
    case AuthReal.SessionNotFound{}:
      outcome("invalid", "auth", "SessionNotFound")
    case AuthReal.SessionNotAuthenticated{}:
      outcome("invalid", "auth", "SessionNotAuthenticated")
    case AuthReal.SessionExpired{}:
      outcome("invalid", "auth", "SessionExpired")
    case AuthReal.ClockViolation{}:
      outcome("invalid", "auth", "ClockViolation")
    case AuthReal.InvalidSignature{}:
      outcome("invalid", "auth", "InvalidSignature")
    case AuthReal.InvalidTranscript{}:
      outcome("invalid", "auth", "InvalidTranscript")
    case AuthReal.InvalidCertificate{}:
      outcome("invalid", "auth", "InvalidCertificate")
    case AuthReal.UntrustedCertificate{}:
      outcome("invalid", "auth", "UntrustedCertificate")
    case AuthReal.RevokedCertificate{}:
      outcome("invalid", "auth", "RevokedCertificate")
    case AuthReal.UnknownCertificateRevocation{}:
      outcome("missing-context", "auth", "UnknownCertificateRevocation")
    case AuthReal.DisabledRevocationPolicyRequired{}:
      outcome("missing-context", "auth", "DisabledRevocationPolicyRequired")
    case AuthReal.CertificatePolicyMismatch{}:
      outcome("invalid", "auth", "CertificatePolicyMismatch")
    case AuthReal.CertificateRequired{}:
      outcome("invalid", "auth", "CertificateRequired")
    case AuthReal.InvalidHttpFrame{}:
      outcome("invalid", "auth", "InvalidHttpFrame")
    case AuthReal.CryptoBackendError{}:
      outcome("invalid", "auth", "CryptoBackendError")

def opt_bytes_of(present: Bool, +bs: +List<U32>) -> Maybe<&2, +List<U32>>:
  match present:
    case True{}:
      Some{bs}
    case False{}:
      None{}

def zip_auth_headers(names: +List<+List<U32>>, vals: +List<+List<U32>>) -> +List<Auth.AuthHeader>:
  match names vals:
    case Con{n, nt} Con{v, vt}:
      Con{Auth.AuthHeader{n, v}, zip_auth_headers(nt, vt)}
    case _ _:
      Nil{}

def auth_http_outcome(r: Result<&2, &2, AuthReal.AuthRealError, AuthReal.AuthenticatedHttpRequest>) -> VerifyOutcome:
  match r:
    case Fail{e}:
      auth_error_outcome(e)
    case Done{AuthReal.AuthenticatedHttpRequest{_, peer_pub, _}}:
      outcome("valid", "auth", txid_hex(peer_pub))

def verify_auth_transcript.go(has_local_priv: Bool, has_time: Bool, +local_priv: +List<U32>,
                              +now: U64.U64, +ttl: U64.U64, +skew: U64.U64,
                              +session_nonce: +List<U32>, +peer_nonce: +List<U32>,
                              +session_peer_pub: +List<U32>, +last_update: U64.U64,
                              +used_nonces: +List<+List<U32>>,
                              +version: +List<U32>, +claimed_peer_pub: +List<U32>,
                              +msg_nonce: +List<U32>, +your_nonce: +List<U32>,
                              +signature: +List<U32>, +req: Auth.HttpRequestAuth) -> VerifyOutcome:
  match has_local_priv has_time:
    case False{} _:
      outcome("missing-context", "auth", "missing-local-key")
    case True{} False{}:
      outcome("missing-context", "auth", "missing-time-policy")
    case True{} True{}:
      +sess : AuthReal.AuthSession = AuthReal.AuthSession{
        session_nonce,
        Some{peer_nonce},
        Some{session_peer_pub},
        True{},
        False{},
        True{},
        AuthReal.empty_cert_policy(),
        last_update,
        used_nonces
      }
      +st : AuthReal.AuthState = AuthReal.AuthState{Con{sess, Nil{}}, Nil{}}
      +tp : AuthReal.TimePolicy = AuthReal.TimePolicy{now, ttl, skew}
      auth_http_outcome(AuthReal.verify_http_request(st, tp, local_priv, req, version, claimed_peer_pub, msg_nonce, your_nonce, signature))

def verify_auth_transcript(has_local_priv: Bool, has_time: Bool, +local_priv: +List<U32>,
                           +now: U64.U64, +ttl: U64.U64, +skew: U64.U64,
                           +session_nonce: +List<U32>, +peer_nonce: +List<U32>,
                           +session_peer_pub: +List<U32>, +last_update: U64.U64,
                           +used_nonces: +List<+List<U32>>,
                           +version: +List<U32>, +claimed_peer_pub: +List<U32>,
                           +msg_nonce: +List<U32>, +your_nonce: +List<U32>,
                           +signature: +List<U32>,
                           +req_id: +List<U32>, +method: +List<U32>, +path: +List<U32>,
                           has_query: Bool, +query: +List<U32>,
                           +hdr_names: +List<+List<U32>>, +hdr_vals: +List<+List<U32>>,
                           has_body: Bool, +body: +List<U32>) -> VerifyOutcome:
  +req : Auth.HttpRequestAuth = Auth.HttpRequestAuth{
    req_id,
    method,
    path,
    opt_bytes_of(has_query, query),
    zip_auth_headers(hdr_names, hdr_vals),
    opt_bytes_of(has_body, body)
  }
  verify_auth_transcript.go(
    has_local_priv, has_time, local_priv,
    now, ttl, skew,
    session_nonce, peer_nonce, session_peer_pub, last_update, used_nonces,
    version, claimed_peer_pub, msg_nonce, your_nonce, signature,
    req
  )
