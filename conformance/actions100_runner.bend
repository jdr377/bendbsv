import Base
import ../pkgs/primitives/u64.bend as U64
import ../pkgs/transactions/outpoint.bend as Prevout
import ../pkgs/transactions/tx_bytes.bend as Tx
import ../pkgs/transactions/validate.bend as Value
import ../pkgs/merkle/spv.bend as Spv
import ../pkgs/merkle/spv_package.bend as SpvPackage
import ../pkgs/script/interpreter.bend as Engine
import ../pkgs/wallet/actions100.bend as Act

# ==============================================================================
# BRC-100 Action Lifecycle Compiled Conformance Runner
# (bsv-plan-wallet-brc100-actions)
#
# Line format (produced by scripts/conformance.py):
#   <id>|<capability>|<arg0_hex>|...|<argN_hex>|<expected.kind>|<expected.value>
#
# Every cryptographic input (transactions, BIP-143 unlocking scripts, BEEF,
# Atomic BEEF, block headers, trusted anchors, BRC-29 keys/pubkeys, BRC-46
# baskets/customInstructions) is decoded from the fixture's hex arguments and
# executed directly against pkgs/wallet/actions100.bend.
# ==============================================================================

def andb(+a: Bool, +b: Bool) -> Bool:
  match a:
    case True{}:
      b
    case False{}:
      False{}

def if_u32(cond: Bool, +t: U32, +f: U32) -> U32:
  match cond:
    case True{}:
      t
    case False{}:
      f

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

def split_args_tail.cons(+a: String, pair: (+List<String> & String)) -> (+List<String> & String):
  match pair:
    case (args, ev):
      (Con{a, args}, ev)

def split_args_tail(+xs: +List<String>) -> (+List<String> & String):
  match xs:
    case Nil{}:
      (Nil{}, SNil{})
    case +a <> +rest:
      match rest:
        case Nil{}:
          (Nil{}, a)
        case +b <> rest2:
          match rest2:
            case Nil{}:
              (Nil{}, b)
            case _ <> _:
              split_args_tail.cons(a, split_args_tail(rest))

def hex_nibble(+c: U32) -> U32:
  if_u32(andb(U32.is_le(48, c), U32.is_le(c, 57)), U32.sub(c, 48),
    if_u32(andb(U32.is_le(97, c), U32.is_le(c, 102)), U32.sub(c, 87),
      if_u32(andb(U32.is_le(65, c), U32.is_le(c, 70)), U32.sub(c, 55), 0)))

def hex_to_bytes(+s: String) -> +List<U32>:
  match s:
    case SNil{}:
      Nil{}
    case SCon{Chr{h}, rest}:
      match rest:
        case SNil{}:
          Nil{}
        case SCon{Chr{l}, rest2}:
          Con{U32.add(U32.mul(hex_nibble(h), 16), hex_nibble(l)), hex_to_bytes(rest2)}

def nibble_char(+n: U32) -> Char:
  Chr{if_u32(U32.is_lt(n, 10), U32.add(48, n), U32.add(87, n))}

def bytes_to_hex(+bs: +List<U32>) -> String:
  match bs:
    case Nil{}:
      SNil{}
    case +b <> rest:
      SCon{nibble_char(U32.shrn(b, 4n)), SCon{nibble_char(U32.and(b, 15)), bytes_to_hex(rest)}}

def bytes_to_ascii(+bs: +List<U32>) -> String:
  match bs:
    case Nil{}:
      SNil{}
    case +b <> rest:
      SCon{Chr{b}, bytes_to_ascii(rest)}

def u32_le4(+bs: +List<U32>) -> U32:
  match bs:
    case b0 <> Con{b1, Con{b2, Con{b3, _}}}:
      U32.add(b0, U32.add(U32.mul(b1, 256), U32.add(U32.mul(b2, 65536), U32.mul(b3, 16777216))))
    case _:
      0

def arg_at(+xs: +List<String>, idx: Nat) -> String:
  match xs:
    case Nil{}:
      SNil{}
    case h <> t:
      match idx:
        case 0n:
          h
        case 1n+p:
          arg_at(t, p)

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def check(+id: String, +got: String, +want: String) -> (String & Bool):
  verdict_go(id, String.eq(got, want), "got=" ++ got ++ " want=" ++ want)

# ------------------------------------------------------------------------------
# Error formatting
# ------------------------------------------------------------------------------

def pkg_err_name(e: SpvPackage.PackageError) -> String:
  match e:
    case SpvPackage.WireFailure{_}:
      "WireFailure"
    case SpvPackage.AtomicFailure{_}:
      "AtomicFailure"
    case SpvPackage.GraphFailure{_}:
      "GraphFailure"
    case SpvPackage.UntrustedAnchor{}:
      "UntrustedAnchor"
    case SpvPackage.MissingRecords{}:
      "MissingRecords"
    case SpvPackage.MissingParentOutput{}:
      "MissingParentOutput"
    case SpvPackage.ValueFailure{_}:
      "ValueFailure"
    case SpvPackage.FeeOverflow{}:
      "FeeOverflow"
    case SpvPackage.InsufficientInputValue{}:
      "InsufficientInputValue"
    case SpvPackage.FeeBelowPolicy{}:
      "FeeBelowPolicy"
    case SpvPackage.MissingFinalityContext{}:
      "MissingFinalityContext"
    case SpvPackage.NonFinal{}:
      "NonFinal"
    case SpvPackage.ScriptMalformed{_, _}:
      "ScriptMalformed"
    case SpvPackage.ScriptInvalid{_, _}:
      "ScriptInvalid"
    case SpvPackage.ScriptUnsupported{_, _}:
      "ScriptUnsupported"
    case SpvPackage.ScriptBudgetExceeded{_}:
      "ScriptBudgetExceeded"
    case SpvPackage.SubjectFeeNotPositive{}:
      "SubjectFeeNotPositive"
    case SpvPackage.MinedSubjectMissingSpendEvidence{}:
      "MinedSubjectMissingSpendEvidence"
    case SpvPackage.PaymentTermsLocktimeMismatch{}:
      "PaymentTermsLocktimeMismatch"
    case SpvPackage.PaymentTermsSequenceMismatch{_}:
      "PaymentTermsSequenceMismatch"
    case SpvPackage.PaymentTermsSequenceCountMismatch{}:
      "PaymentTermsSequenceCountMismatch"
    case SpvPackage.EmptyPaymentExpectation{}:
      "EmptyPaymentExpectation"
    case SpvPackage.PaymentScriptMismatch{_}:
      "PaymentScriptMismatch"
    case SpvPackage.PaymentAmountShort{_}:
      "PaymentAmountShort"

def err_name(e: Act.ActionError) -> String:
  match e:
    case Act.DuplicateReference{}:
      "DuplicateReference"
    case Act.UnknownReference{}:
      "UnknownReference"
    case Act.ReleasedReference{}:
      "ReleasedReference"
    case Act.OutpointAlreadyReserved{}:
      "OutpointAlreadyReserved"
    case Act.OutpointNotSpendable{}:
      "OutpointNotSpendable"
    case Act.DuplicateReservedInput{}:
      "DuplicateReservedInput"
    case Act.InvalidBeef{pe}:
      "InvalidBeef/" ++ pkg_err_name(pe)
    case Act.InvalidDraftTransaction{}:
      "InvalidDraftTransaction"
    case Act.ScriptVerificationFailed{pe}:
      "ScriptVerificationFailed/" ++ pkg_err_name(pe)
    case Act.InvalidSendWith{}:
      "InvalidSendWith"
    case Act.InvalidTransition{}:
      "InvalidTransition"
    case Act.InvalidRemittance{_}:
      "InvalidRemittance"
    case Act.OutputIndexOutOfRange{}:
      "OutputIndexOutOfRange"
    case Act.Brc29Mismatch{}:
      "Brc29Mismatch"

def fmt_create(r: Result<&2, &2, Act.ActionError, Act.CreateOutcome>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      err_name(e)

def fmt_sign_expect_fail(r: Result<&2, &2, Act.ActionError, Act.SignOutcome>) -> String:
  match r:
    case Done{_}:
      "unexpected-ok"
    case Fail{e}:
      err_name(e)

def fmt_abort_expect_fail(r: Result<&2, &2, Act.ActionError, Act.WalletState>) -> String:
  match r:
    case Done{_}:
      "unexpected-ok"
    case Fail{e}:
      err_name(e)

def fmt_internalize_expect_fail(r: Result<&2, &2, Act.ActionError, Act.InternalizeOutcome>) -> String:
  match r:
    case Done{_}:
      "unexpected-ok"
    case Fail{e}:
      err_name(e)

# ------------------------------------------------------------------------------
# Parsing & state inspection helpers
# ------------------------------------------------------------------------------

def mk_outpoint(+txid: +List<U32>, +vout: U32) -> Prevout.Outpoint:
  Prevout.Outpoint{txid, vout}

def empty_view() -> Spv.ChainView:
  Spv.ChainView{Spv.NoAnchor{}, U64.U64{1000, 0}, Nil{}}

def default_policy() -> SpvPackage.PackagePolicy:
  SpvPackage.PackagePolicy{
    Engine.Policy{False{}, False{}, True{}, True{}},
    200n,
    SpvPackage.UnspecifiedFinality{},
    U64.U64{1, 0},
    True{},
    False{}
  }

def zero_floor_policy() -> SpvPackage.PackagePolicy:
  SpvPackage.PackagePolicy{
    Engine.Policy{False{}, False{}, True{}, True{}},
    200n,
    SpvPackage.UnspecifiedFinality{},
    U64.U64{0, 0},
    True{},
    False{}
  }

def parse_tx_or_empty(r: Result<&2, &2, Tx.TxWireError, Tx.TransactionBytes>) -> Tx.TransactionBytes:
  match r:
    case Done{tx}:
      tx
    case Fail{_}:
      Tx.TransactionBytes{0, Nil{}, Nil{}, 0}

def decode_tx(+hex: String) -> Tx.TransactionBytes:
  parse_tx_or_empty(Tx.deserialize_checked(hex_to_bytes(hex)))

def source_from_tx(+tx: Tx.TransactionBytes) -> Value.SourceOutput:
  match tx:
    case Tx.TransactionBytes{_, _, outputs, _}:
      Value.SourceOutput{Tx.txid(tx), outputs}

def parse_header_list(r: Result<&2, &2, Spv.SpvError, Spv.BlockHeader>) -> +List<Spv.BlockHeader>:
  match r:
    case Done{hdr}:
      [hdr]
    case Fail{_}:
      Nil{}

def make_chain_view.go(+anchor_hex: String, +hdrs: +List<Spv.BlockHeader>) -> Spv.ChainView:
  match anchor_hex:
    case SNil{}:
      Spv.ChainView{Spv.NoAnchor{}, U64.U64{1000, 0}, hdrs}
    case _:
      Spv.ChainView{Spv.Anchor{Spv.TrustedAnchor{U64.U64{1000, 0}, hex_to_bytes(anchor_hex)}}, U64.U64{1000, 0}, hdrs}

def make_chain_view(+anchor_hex: String, +hdr_hex: String) -> Spv.ChainView:
  make_chain_view.go(anchor_hex, parse_header_list(Spv.parse_header(hex_to_bytes(hdr_hex))))

def status_eq(+a: Act.OutputStatus, +b: Act.OutputStatus) -> Bool:
  match a:
    case Act.Unspent{}:
      match b:
        case Act.Unspent{}:
          True{}
        case _:
          False{}
    case Act.Spent{}:
      match b:
        case Act.Spent{}:
          True{}
        case _:
          False{}
    case Act.Reserved{ra}:
      match b:
        case Act.Reserved{rb}:
          Act.bytes_eq(ra, rb)
        case _:
          False{}
    case Act.ChainObserved{_, _, _}:
      False{}

def basket_eq(+a: Maybe<&2, +List<U32>>, +b: Maybe<&2, +List<U32>>) -> Bool:
  match a:
    case None{}:
      match b:
        case None{}:
          True{}
        case Some{_}:
          False{}
    case Some{ba}:
      match b:
        case None{}:
          False{}
        case Some{bb}:
          Act.bytes_eq(ba, bb)

def has_output_matching(+outputs: +List<Act.TrackedOutput>, +op: Prevout.Outpoint, +want_status: Act.OutputStatus, +want_basket: Maybe<&2, +List<U32>>) -> Bool:
  match outputs:
    case Nil{}:
      False{}
    case +o <> rest:
      match o:
        case Act.TrackedOutput{oop, _, _, bsk, _, _, st}:
          Act.or_bool(
            andb(Act.outpoint_eq(oop, op), andb(status_eq(st, want_status), basket_eq(bsk, want_basket))),
            has_output_matching(rest, op, want_status, want_basket))

def state_outputs(+st: Act.WalletState) -> +List<Act.TrackedOutput>:
  match st:
    case Act.WalletState{_, _, outputs, _}:
      outputs

def state_no_send_empty(+st: Act.WalletState) -> Bool:
  match st:
    case Act.WalletState{_, _, _, ns}:
      match ns:
        case Nil{}:
          True{}
        case _ <> _:
          False{}

def event_is_broadcast(+evs: +List<Act.AdapterEvent>, +txid: +List<U32>) -> Bool:
  match evs:
    case Act.Broadcast{t} <> Nil{}:
      Act.bytes_eq(t, txid)
    case _:
      False{}

def event_is_nosend(+evs: +List<Act.AdapterEvent>, +txid: +List<U32>) -> Bool:
  match evs:
    case Act.NoSend{t} <> Nil{}:
      Act.bytes_eq(t, txid)
    case _:
      False{}

def event_is_sendwith2(+evs: +List<Act.AdapterEvent>, +t1: +List<U32>, +t2: +List<U32>) -> Bool:
  match evs:
    case Act.SendWith{Con{a, Con{b, Nil{}}}} <> Nil{}:
      andb(Act.bytes_eq(a, t1), Act.bytes_eq(b, t2))
    case _:
      False{}

def event_is_store(+evs: +List<Act.AdapterEvent>, +txid: +List<U32>) -> Bool:
  match evs:
    case Act.StoreInternalized{t} <> Nil{}:
      Act.bytes_eq(t, txid)
    case _:
      False{}

def seed_tracked_found(+found: Maybe<&2, Tx.TxOutBytes>, +txid: +List<U32>, +vout: U32, +status: Act.OutputStatus) -> +List<Act.TrackedOutput>:
  match found:
    case None{}:
      Nil{}
    case Some{Tx.TxOutBytes{_, sc}}:
      [Act.TrackedOutput{Prevout.Outpoint{txid, vout}, U64.U64{5000, 0}, sc, Some{Act.default_basket_bytes()}, Nil{}, None{}, status}]

def seed_tracked_from_parent(+parent_tx: Tx.TransactionBytes, +vout: U32, +status: Act.OutputStatus) -> +List<Act.TrackedOutput>:
  match parent_tx:
    case Tx.TransactionBytes{_, _, outputs, _}:
      seed_tracked_found(Act.nth_tx_output(outputs, vout), Tx.txid(parent_tx), vout, status)

def seeded_state(+parent_tx: Tx.TransactionBytes, +vout: U32, +status: Act.OutputStatus) -> Act.WalletState:
  Act.WalletState{Nil{}, Nil{}, seed_tracked_from_parent(parent_tx, vout, status), Nil{}}

# ------------------------------------------------------------------------------
# Capability implementations
# ------------------------------------------------------------------------------

def cap_create_with_beef(+args: +List<String>) -> String:
  +ref = hex_to_bytes(arg_at(args, 0n))
  +draft_tx = decode_tx(arg_at(args, 1n))
  +op = mk_outpoint(hex_to_bytes(arg_at(args, 2n)), u32_le4(hex_to_bytes(arg_at(args, 3n))))
  +beef = hex_to_bytes(arg_at(args, 4n))
  +view = make_chain_view(arg_at(args, 5n), arg_at(args, 6n))
  fmt_create(Act.create_action(Act.empty_wallet_state(), ref, draft_tx, Nil{}, [op], Nil{}, Some{beef}, view, default_policy(), False{}, Nil{}))

def cap_create_dup_ref.step(r: Result<&2, &2, Act.ActionError, Act.CreateOutcome>, +ref: +List<U32>, +draft_tx: Tx.TransactionBytes, +op2: Prevout.Outpoint, +view: Spv.ChainView) -> String:
  match r:
    case Fail{e}:
      "setup-fail:" ++ err_name(e)
    case Done{Act.CreateOutcome{st1, _}}:
      fmt_create(Act.create_action(st1, ref, draft_tx, Nil{}, [op2], Nil{}, None{}, view, default_policy(), False{}, Nil{}))

def cap_create_dup_ref(+args: +List<String>) -> String:
  +ref = hex_to_bytes(arg_at(args, 0n))
  +draft_tx = decode_tx(arg_at(args, 1n))
  +txid = hex_to_bytes(arg_at(args, 2n))
  +vout = u32_le4(hex_to_bytes(arg_at(args, 3n)))
  +beef = hex_to_bytes(arg_at(args, 4n))
  +view = make_chain_view(arg_at(args, 5n), arg_at(args, 6n))
  cap_create_dup_ref.step(
    Act.create_action(Act.empty_wallet_state(), ref, draft_tx, Nil{}, [mk_outpoint(txid, vout)], Nil{}, Some{beef}, view, default_policy(), False{}, Nil{}),
    ref, draft_tx, mk_outpoint(txid, U32.add(vout, 1)), view)

def cap_create_conflict.step(r: Result<&2, &2, Act.ActionError, Act.CreateOutcome>, +ref2: +List<U32>, +draft_tx: Tx.TransactionBytes, +op: Prevout.Outpoint, +view: Spv.ChainView) -> String:
  match r:
    case Fail{e}:
      "setup-fail:" ++ err_name(e)
    case Done{Act.CreateOutcome{st1, _}}:
      fmt_create(Act.create_action(st1, ref2, draft_tx, Nil{}, [op], Nil{}, None{}, view, default_policy(), False{}, Nil{}))

def cap_create_conflict(+args: +List<String>) -> String:
  +ref1 = hex_to_bytes(arg_at(args, 0n))
  +ref2 = hex_to_bytes(arg_at(args, 1n))
  +draft_tx = decode_tx(arg_at(args, 2n))
  +op = mk_outpoint(hex_to_bytes(arg_at(args, 3n)), u32_le4(hex_to_bytes(arg_at(args, 4n))))
  +beef = hex_to_bytes(arg_at(args, 5n))
  +view = make_chain_view(arg_at(args, 6n), arg_at(args, 7n))
  cap_create_conflict.step(
    Act.create_action(Act.empty_wallet_state(), ref1, draft_tx, Nil{}, [op], Nil{}, Some{beef}, view, default_policy(), False{}, Nil{}),
    ref2, draft_tx, op, view)

def cap_create_dup_reserved(+args: +List<String>) -> String:
  +ref = hex_to_bytes(arg_at(args, 0n))
  +draft_tx = decode_tx(arg_at(args, 1n))
  +op = mk_outpoint(hex_to_bytes(arg_at(args, 2n)), u32_le4(hex_to_bytes(arg_at(args, 3n))))
  fmt_create(Act.create_action(Act.empty_wallet_state(), ref, draft_tx, Nil{}, [op, op], Nil{}, None{}, empty_view(), default_policy(), False{}, Nil{}))

def cap_create_spent_tracked(+args: +List<String>) -> String:
  +ref = hex_to_bytes(arg_at(args, 0n))
  +draft_tx = decode_tx(arg_at(args, 1n))
  +parent_tx = decode_tx(arg_at(args, 2n))
  +vout = u32_le4(hex_to_bytes(arg_at(args, 3n)))
  +op = mk_outpoint(Tx.txid(parent_tx), vout)
  +st0 = seeded_state(parent_tx, vout, Act.Spent{})
  fmt_create(Act.create_action(st0, ref, draft_tx, [source_from_tx(parent_tx)], [op], Nil{}, None{}, empty_view(), default_policy(), False{}, Nil{}))

def cap_abort_releases.check_st2(ok: Bool) -> String:
  match ok:
    case True{}:
      "ok:reserved-by-ref2"
    case False{}:
      "bad-reservation-state"

def cap_abort_releases.after_create2(r: Result<&2, &2, Act.ActionError, Act.CreateOutcome>, +op: Prevout.Outpoint, +ref2: +List<U32>) -> String:
  match r:
    case Fail{e}:
      "create2-fail:" ++ err_name(e)
    case Done{Act.CreateOutcome{st3, _}}:
      cap_abort_releases.check_st2(has_output_matching(state_outputs(st3), op, Act.Reserved{ref2}, Some{Act.default_basket_bytes()}))

def cap_abort_releases.after_abort(r: Result<&2, &2, Act.ActionError, Act.WalletState>, +ref2: +List<U32>, +draft_tx: Tx.TransactionBytes, +src: Value.SourceOutput, +op: Prevout.Outpoint) -> String:
  match r:
    case Fail{e}:
      "abort-fail:" ++ err_name(e)
    case Done{st2}:
      cap_abort_releases.after_create2(
        Act.create_action(st2, ref2, draft_tx, [src], [op], Nil{}, None{}, empty_view(), default_policy(), False{}, Nil{}),
        op, ref2)

def cap_abort_releases.after_create1(r: Result<&2, &2, Act.ActionError, Act.CreateOutcome>, +ref1: +List<U32>, +ref2: +List<U32>, +draft_tx: Tx.TransactionBytes, +src: Value.SourceOutput, +op: Prevout.Outpoint) -> String:
  match r:
    case Fail{e}:
      "create1-fail:" ++ err_name(e)
    case Done{Act.CreateOutcome{st1, _}}:
      cap_abort_releases.after_abort(Act.abort_action(st1, ref1), ref2, draft_tx, src, op)

def cap_abort_releases(+args: +List<String>) -> String:
  +ref1 = hex_to_bytes(arg_at(args, 0n))
  +ref2 = hex_to_bytes(arg_at(args, 1n))
  +draft_tx = decode_tx(arg_at(args, 2n))
  +parent_tx = decode_tx(arg_at(args, 3n))
  +vout = u32_le4(hex_to_bytes(arg_at(args, 4n)))
  +op = mk_outpoint(Tx.txid(parent_tx), vout)
  +src = source_from_tx(parent_tx)
  +st0 = seeded_state(parent_tx, vout, Act.Unspent{})
  cap_abort_releases.after_create1(
    Act.create_action(st0, ref1, draft_tx, [src], [op], Nil{}, None{}, empty_view(), default_policy(), False{}, Nil{}),
    ref1, ref2, draft_tx, src, op)

def cap_abort_then_sign.after_abort(r: Result<&2, &2, Act.ActionError, Act.WalletState>, +ref: +List<U32>, +unlock: +List<U32>) -> String:
  match r:
    case Fail{e}:
      "abort-fail:" ++ err_name(e)
    case Done{st2}:
      fmt_sign_expect_fail(Act.sign_action(st2, ref, [Act.InputSpend{0, unlock, None{}}], default_policy(), False{}, Nil{}))

def cap_abort_then_sign.after_create(r: Result<&2, &2, Act.ActionError, Act.CreateOutcome>, +ref: +List<U32>, +unlock: +List<U32>) -> String:
  match r:
    case Fail{e}:
      "create-fail:" ++ err_name(e)
    case Done{Act.CreateOutcome{st1, _}}:
      cap_abort_then_sign.after_abort(Act.abort_action(st1, ref), ref, unlock)

def cap_abort_then_sign(+args: +List<String>) -> String:
  +ref = hex_to_bytes(arg_at(args, 0n))
  +draft_tx = decode_tx(arg_at(args, 1n))
  +parent_tx = decode_tx(arg_at(args, 2n))
  +unlock = hex_to_bytes(arg_at(args, 3n))
  +op = mk_outpoint(Tx.txid(parent_tx), 0)
  cap_abort_then_sign.after_create(
    Act.create_action(seeded_state(parent_tx, 0, Act.Unspent{}), ref, draft_tx, [source_from_tx(parent_tx)], [op], Nil{}, None{}, empty_view(), default_policy(), False{}, Nil{}),
    ref, unlock)

def cap_reuse_released.after_abort(r: Result<&2, &2, Act.ActionError, Act.WalletState>, +ref: +List<U32>, +draft_tx: Tx.TransactionBytes, +src: Value.SourceOutput, +op: Prevout.Outpoint) -> String:
  match r:
    case Fail{e}:
      "abort-fail:" ++ err_name(e)
    case Done{st2}:
      fmt_create(Act.create_action(st2, ref, draft_tx, [src], [op], Nil{}, None{}, empty_view(), default_policy(), False{}, Nil{}))

def cap_reuse_released.after_create(r: Result<&2, &2, Act.ActionError, Act.CreateOutcome>, +ref: +List<U32>, +draft_tx: Tx.TransactionBytes, +src: Value.SourceOutput, +op: Prevout.Outpoint) -> String:
  match r:
    case Fail{e}:
      "create-fail:" ++ err_name(e)
    case Done{Act.CreateOutcome{st1, _}}:
      cap_reuse_released.after_abort(Act.abort_action(st1, ref), ref, draft_tx, src, op)

def cap_reuse_released(+args: +List<String>) -> String:
  +ref = hex_to_bytes(arg_at(args, 0n))
  +draft_tx = decode_tx(arg_at(args, 1n))
  +parent_tx = decode_tx(arg_at(args, 2n))
  +op = mk_outpoint(Tx.txid(parent_tx), 0)
  +src = source_from_tx(parent_tx)
  cap_reuse_released.after_create(
    Act.create_action(seeded_state(parent_tx, 0, Act.Unspent{}), ref, draft_tx, [src], [op], Nil{}, None{}, empty_view(), default_policy(), False{}, Nil{}),
    ref, draft_tx, src, op)

def check_sign_post(ok: Bool, +txid: +List<U32>) -> String:
  match ok:
    case True{}:
      "ok:" ++ bytes_to_hex(txid)
    case False{}:
      "bad-post-state"

def cap_sign_real.after_sign(r: Result<&2, &2, Act.ActionError, Act.SignOutcome>, +prev_op: Prevout.Outpoint, +new_basket: +List<U32>) -> String:
  match r:
    case Fail{e}:
      err_name(e)
    case Done{Act.SignOutcome{+st2, Act.SignResult{_, +txid, _, _, evs}}}:
      +old_spent = has_output_matching(state_outputs(st2), prev_op, Act.Spent{}, Some{Act.default_basket_bytes()})
      +new_unspent = has_output_matching(state_outputs(st2), mk_outpoint(txid, 0), Act.Unspent{}, Some{new_basket})
      +ev_ok = event_is_broadcast(evs, txid)
      check_sign_post(andb(old_spent, andb(new_unspent, ev_ok)), txid)

def cap_sign_real.after_create(r: Result<&2, &2, Act.ActionError, Act.CreateOutcome>, +ref: +List<U32>, +unlock: +List<U32>, +prev_op: Prevout.Outpoint, +new_basket: +List<U32>) -> String:
  match r:
    case Fail{e}:
      "create-fail:" ++ err_name(e)
    case Done{Act.CreateOutcome{st1, _}}:
      cap_sign_real.after_sign(
        Act.sign_action(st1, ref, [Act.InputSpend{0, unlock, None{}}], default_policy(), False{}, Nil{}),
        prev_op, new_basket)

def cap_sign_real(+args: +List<String>) -> String:
  +ref = hex_to_bytes(arg_at(args, 0n))
  +draft_tx = decode_tx(arg_at(args, 1n))
  +parent_tx = decode_tx(arg_at(args, 2n))
  +unlock = hex_to_bytes(arg_at(args, 3n))
  +new_basket = hex_to_bytes(arg_at(args, 4n))
  +prev_op = mk_outpoint(Tx.txid(parent_tx), 0)
  cap_sign_real.after_create(
    Act.create_action(seeded_state(parent_tx, 0, Act.Unspent{}), ref, draft_tx, [source_from_tx(parent_tx)], [prev_op], [Act.DraftOutputSpec{0, Some{new_basket}, [[99, 104]], None{}}], None{}, empty_view(), default_policy(), False{}, Nil{}),
    ref, unlock, prev_op, new_basket)

def cap_sign_wrong_ref.after_create(r: Result<&2, &2, Act.ActionError, Act.CreateOutcome>, +ref2: +List<U32>, +unlock: +List<U32>) -> String:
  match r:
    case Fail{e}:
      "create-fail:" ++ err_name(e)
    case Done{Act.CreateOutcome{st1, _}}:
      fmt_sign_expect_fail(Act.sign_action(st1, ref2, [Act.InputSpend{0, unlock, None{}}], default_policy(), False{}, Nil{}))

def cap_sign_wrong_ref(+args: +List<String>) -> String:
  +ref1 = hex_to_bytes(arg_at(args, 0n))
  +ref2 = hex_to_bytes(arg_at(args, 1n))
  +draft_tx = decode_tx(arg_at(args, 2n))
  +parent_tx = decode_tx(arg_at(args, 3n))
  +unlock = hex_to_bytes(arg_at(args, 4n))
  +prev_op = mk_outpoint(Tx.txid(parent_tx), 0)
  cap_sign_wrong_ref.after_create(
    Act.create_action(seeded_state(parent_tx, 0, Act.Unspent{}), ref1, draft_tx, [source_from_tx(parent_tx)], [prev_op], Nil{}, None{}, empty_view(), default_policy(), False{}, Nil{}),
    ref2, unlock)

def cap_sign_transition.dispatch(is_resign: Bool, +st2: Act.WalletState, +ref: +List<U32>, +unlock: +List<U32>) -> String:
  match is_resign:
    case True{}:
      fmt_sign_expect_fail(Act.sign_action(st2, ref, [Act.InputSpend{0, unlock, None{}}], default_policy(), False{}, Nil{}))
    case False{}:
      fmt_abort_expect_fail(Act.abort_action(st2, ref))

def cap_sign_transition.after_sign1(r: Result<&2, &2, Act.ActionError, Act.SignOutcome>, +ref: +List<U32>, +unlock: +List<U32>, +mode: U32) -> String:
  match r:
    case Fail{e}:
      "sign1-fail:" ++ err_name(e)
    case Done{Act.SignOutcome{st2, _}}:
      cap_sign_transition.dispatch(U32.is_eq(mode, 0), st2, ref, unlock)

def cap_sign_transition.after_create(r: Result<&2, &2, Act.ActionError, Act.CreateOutcome>, +ref: +List<U32>, +unlock: +List<U32>, +mode: U32) -> String:
  match r:
    case Fail{e}:
      "create-fail:" ++ err_name(e)
    case Done{Act.CreateOutcome{st1, _}}:
      cap_sign_transition.after_sign1(
        Act.sign_action(st1, ref, [Act.InputSpend{0, unlock, None{}}], default_policy(), False{}, Nil{}),
        ref, unlock, mode)

def cap_sign_transition(+args: +List<String>) -> String:
  +ref = hex_to_bytes(arg_at(args, 0n))
  +draft_tx = decode_tx(arg_at(args, 1n))
  +parent_tx = decode_tx(arg_at(args, 2n))
  +unlock = hex_to_bytes(arg_at(args, 3n))
  +mode = u32_le4(hex_to_bytes(arg_at(args, 4n)))
  +prev_op = mk_outpoint(Tx.txid(parent_tx), 0)
  cap_sign_transition.after_create(
    Act.create_action(seeded_state(parent_tx, 0, Act.Unspent{}), ref, draft_tx, [source_from_tx(parent_tx)], [prev_op], Nil{}, None{}, empty_view(), default_policy(), False{}, Nil{}),
    ref, unlock, mode)

# sendWith chain: sign tx1 with noSend=True, then sign tx2 spending tx1:0 with sendWith=[txid1]
def check_sendwith_post(ok: Bool, +t1: +List<U32>, +t2: +List<U32>) -> String:
  match ok:
    case True{}:
      "ok:sendwith:" ++ bytes_to_hex(t1) ++ ":" ++ bytes_to_hex(t2)
    case False{}:
      "bad-sendwith-state"

def cap_sendwith.after_sign2(r: Result<&2, &2, Act.ActionError, Act.SignOutcome>, +t1: +List<U32>) -> String:
  match r:
    case Fail{e}:
      err_name(e)
    case Done{Act.SignOutcome{+st3, Act.SignResult{_, +t2, _, _, evs}}}:
      +tx1_spent = has_output_matching(state_outputs(st3), mk_outpoint(t1, 0), Act.Spent{}, Some{Act.default_basket_bytes()})
      +tx2_new = has_output_matching(state_outputs(st3), mk_outpoint(t2, 0), Act.Unspent{}, Some{Act.default_basket_bytes()})
      +flushed = state_no_send_empty(st3)
      +ev_ok = event_is_sendwith2(evs, t1, t2)
      check_sendwith_post(andb(tx1_spent, andb(tx2_new, andb(flushed, ev_ok))), t1, t2)

def cap_sendwith.dispatch_sign2(is_m0: Bool, is_m1: Bool, +st2: Act.WalletState, +ref2: +List<U32>, +unlock2: +List<U32>, +t1: +List<U32>) -> String:
  match is_m0:
    case True{}:
      cap_sendwith.after_sign2(
        Act.sign_action(st2, ref2, [Act.InputSpend{0, unlock2, None{}}], default_policy(), False{}, [t1]),
        t1)
    case False{}:
      match is_m1:
        case True{}:
          cap_sendwith.after_sign2(
            Act.sign_action(st2, ref2, [Act.InputSpend{0, unlock2, None{}}], default_policy(), True{}, [t1]),
            t1)
        case False{}:
          cap_sendwith.after_sign2(
            Act.sign_action(st2, ref2, [Act.InputSpend{0, unlock2, None{}}], default_policy(), False{}, [Spv.zeros32()]),
            t1)

def cap_sendwith.after_create2(r: Result<&2, &2, Act.ActionError, Act.CreateOutcome>, +ref2: +List<U32>, +unlock2: +List<U32>, +t1: +List<U32>, +mode: U32) -> String:
  match r:
    case Fail{e}:
      "create2-fail:" ++ err_name(e)
    case Done{Act.CreateOutcome{st2, _}}:
      cap_sendwith.dispatch_sign2(U32.is_eq(mode, 0), U32.is_eq(mode, 1), st2, ref2, unlock2, t1)

def cap_sendwith.check_ns(ns_ok: Bool, +st1b: Act.WalletState, +t1: +List<U32>, +signed1: Tx.TransactionBytes, +ref2: +List<U32>, +draft2: Tx.TransactionBytes, +unlock2: +List<U32>, +mode: U32) -> String:
  match ns_ok:
    case False{}:
      "bad-nosend-event"
    case True{}:
      cap_sendwith.after_create2(
        Act.create_action(st1b, ref2, draft2, [source_from_tx(signed1)], [mk_outpoint(t1, 0)], [Act.DraftOutputSpec{0, Some{Act.default_basket_bytes()}, Nil{}, None{}}], None{}, empty_view(), default_policy(), False{}, Nil{}),
        ref2, unlock2, t1, mode)

def cap_sendwith.after_sign1(r: Result<&2, &2, Act.ActionError, Act.SignOutcome>, +ref2: +List<U32>, +draft2: Tx.TransactionBytes, +unlock2: +List<U32>, +mode: U32) -> String:
  match r:
    case Fail{e}:
      "sign1-fail:" ++ err_name(e)
    case Done{Act.SignOutcome{st1b, Act.SignResult{_, +t1, +signed1, _, evs}}}:
      cap_sendwith.check_ns(event_is_nosend(evs, t1), st1b, t1, signed1, ref2, draft2, unlock2, mode)

def cap_sendwith.after_create1(r: Result<&2, &2, Act.ActionError, Act.CreateOutcome>, +ref1: +List<U32>, +unlock1: +List<U32>, +ref2: +List<U32>, +draft2: Tx.TransactionBytes, +unlock2: +List<U32>, +mode: U32) -> String:
  match r:
    case Fail{e}:
      "create1-fail:" ++ err_name(e)
    case Done{Act.CreateOutcome{st1a, _}}:
      cap_sendwith.after_sign1(
        Act.sign_action(st1a, ref1, [Act.InputSpend{0, unlock1, None{}}], default_policy(), True{}, Nil{}),
        ref2, draft2, unlock2, mode)

def cap_sendwith(+args: +List<String>) -> String:
  +ref1 = hex_to_bytes(arg_at(args, 0n))
  +draft1 = decode_tx(arg_at(args, 1n))
  +parent1 = decode_tx(arg_at(args, 2n))
  +unlock1 = hex_to_bytes(arg_at(args, 3n))
  +ref2 = hex_to_bytes(arg_at(args, 4n))
  +draft2 = decode_tx(arg_at(args, 5n))
  +unlock2 = hex_to_bytes(arg_at(args, 6n))
  +mode = u32_le4(hex_to_bytes(arg_at(args, 7n)))
  +op1 = mk_outpoint(Tx.txid(parent1), 0)
  cap_sendwith.after_create1(
    Act.create_action(seeded_state(parent1, 0, Act.Unspent{}), ref1, draft1, [source_from_tx(parent1)], [op1], [Act.DraftOutputSpec{0, Some{Act.default_basket_bytes()}, Nil{}, None{}}], None{}, empty_view(), default_policy(), True{}, Nil{}),
    ref1, unlock1, ref2, draft2, unlock2, mode)

# internalizeAction: BRC-29 WalletPayment
def check_brc29_post(ok: Bool, +txid: +List<U32>) -> String:
  match ok:
    case True{}:
      "ok:brc29:" ++ bytes_to_hex(txid)
    case False{}:
      "bad-brc29-state"

def cap_internalize_brc29.res(r: Result<&2, &2, Act.ActionError, Act.InternalizeOutcome>, +out_idx: U32) -> String:
  match r:
    case Fail{e}:
      err_name(e)
    case Done{Act.InternalizeOutcome{+st2, +txid, evs}}:
      +tracked_ok = has_output_matching(state_outputs(st2), mk_outpoint(txid, out_idx), Act.Unspent{}, Some{Act.default_basket_bytes()})
      +ev_ok = event_is_store(evs, txid)
      check_brc29_post(andb(tracked_ok, ev_ok), txid)

def cap_internalize_brc29(+args: +List<String>) -> String:
  +atomic_bytes = hex_to_bytes(arg_at(args, 0n))
  +view = make_chain_view(arg_at(args, 1n), arg_at(args, 2n))
  +wallet_priv = hex_to_bytes(arg_at(args, 3n))
  +sender_pub = hex_to_bytes(arg_at(args, 4n))
  +prefix = bytes_to_ascii(hex_to_bytes(arg_at(args, 5n)))
  +suffix = bytes_to_ascii(hex_to_bytes(arg_at(args, 6n)))
  +out_idx = u32_le4(hex_to_bytes(arg_at(args, 7n)))
  cap_internalize_brc29.res(
    Act.internalize_action(Act.empty_wallet_state(), atomic_bytes, view, default_policy(), wallet_priv, [Act.InternalizeOutputSpec{out_idx, Act.WalletPayment{prefix, suffix, sender_pub}}]),
    out_idx)

def cap_internalize_brc29_zero_floor(+args: +List<String>) -> String:
  +atomic_bytes = hex_to_bytes(arg_at(args, 0n))
  +view = make_chain_view(arg_at(args, 1n), arg_at(args, 2n))
  +wallet_priv = hex_to_bytes(arg_at(args, 3n))
  +sender_pub = hex_to_bytes(arg_at(args, 4n))
  +prefix = bytes_to_ascii(hex_to_bytes(arg_at(args, 5n)))
  +suffix = bytes_to_ascii(hex_to_bytes(arg_at(args, 6n)))
  +out_idx = u32_le4(hex_to_bytes(arg_at(args, 7n)))
  cap_internalize_brc29.res(
    Act.internalize_action(Act.empty_wallet_state(), atomic_bytes, view, zero_floor_policy(), wallet_priv, [Act.InternalizeOutputSpec{out_idx, Act.WalletPayment{prefix, suffix, sender_pub}}]),
    out_idx)

# internalizeAction: BRC-46 BasketInsertion
def opt_ci(+bs: +List<U32>) -> Maybe<&2, +List<U32>>:
  match bs:
    case Nil{}:
      None{}
    case _ <> _:
      Some{bs}

def check_brc46_post(ok: Bool, +txid: +List<U32>) -> String:
  match ok:
    case True{}:
      "ok:brc46:" ++ bytes_to_hex(txid)
    case False{}:
      "bad-brc46-state"

def cap_internalize_brc46.res(r: Result<&2, &2, Act.ActionError, Act.InternalizeOutcome>, +out_idx: U32, +basket: +List<U32>) -> String:
  match r:
    case Fail{e}:
      err_name(e)
    case Done{Act.InternalizeOutcome{+st2, +txid, evs}}:
      +tracked_ok = has_output_matching(state_outputs(st2), mk_outpoint(txid, out_idx), Act.Unspent{}, Some{basket})
      +ev_ok = event_is_store(evs, txid)
      check_brc46_post(andb(tracked_ok, ev_ok), txid)

def cap_internalize_brc46(+args: +List<String>) -> String:
  +atomic_bytes = hex_to_bytes(arg_at(args, 0n))
  +view = make_chain_view(arg_at(args, 1n), arg_at(args, 2n))
  +basket = hex_to_bytes(arg_at(args, 3n))
  +ci_bytes = hex_to_bytes(arg_at(args, 4n))
  +tag = hex_to_bytes(arg_at(args, 5n))
  +out_idx = u32_le4(hex_to_bytes(arg_at(args, 6n)))
  cap_internalize_brc46.res(
    Act.internalize_action(Act.empty_wallet_state(), atomic_bytes, view, default_policy(), Nil{}, [Act.InternalizeOutputSpec{out_idx, Act.BasketInsertion{basket, opt_ci(ci_bytes), [tag]}}]),
    out_idx, basket)

def cap_internalize_dup(+args: +List<String>) -> String:
  +atomic_bytes = hex_to_bytes(arg_at(args, 0n))
  +view = make_chain_view(arg_at(args, 1n), arg_at(args, 2n))
  +basket = hex_to_bytes(arg_at(args, 3n))
  +out_idx = u32_le4(hex_to_bytes(arg_at(args, 4n)))
  fmt_internalize_expect_fail(
    Act.internalize_action(Act.empty_wallet_state(), atomic_bytes, view, default_policy(), Nil{}, [
      Act.InternalizeOutputSpec{out_idx, Act.BasketInsertion{basket, None{}, Nil{}}},
      Act.InternalizeOutputSpec{out_idx, Act.BasketInsertion{basket, None{}, Nil{}}}
    ]))

# ------------------------------------------------------------------------------
# Dispatcher and batch I/O loop
# ------------------------------------------------------------------------------

def run(+id: String, +cap: String, +args: +List<String>, +want: String) -> (String & Bool):
  match cap:
    case "create-with-beef":
      check(id, cap_create_with_beef(args), want)
    case "create-dup-ref":
      check(id, cap_create_dup_ref(args), want)
    case "create-conflict-outpoint":
      check(id, cap_create_conflict(args), want)
    case "create-dup-reserved":
      check(id, cap_create_dup_reserved(args), want)
    case "create-spent-tracked":
      check(id, cap_create_spent_tracked(args), want)
    case "abort-releases-reservation":
      check(id, cap_abort_releases(args), want)
    case "abort-then-sign":
      check(id, cap_abort_then_sign(args), want)
    case "reuse-released-ref":
      check(id, cap_reuse_released(args), want)
    case "sign-real-p2pkh":
      check(id, cap_sign_real(args), want)
    case "sign-wrong-ref":
      check(id, cap_sign_wrong_ref(args), want)
    case "sign-transition":
      check(id, cap_sign_transition(args), want)
    case "sign-nosend-sendwith":
      check(id, cap_sendwith(args), want)
    case "internalize-brc29":
      check(id, cap_internalize_brc29(args), want)
    case "internalize-brc29-zero-floor":
      check(id, cap_internalize_brc29_zero_floor(args), want)
    case "internalize-brc46":
      check(id, cap_internalize_brc46(args), want)
    case "internalize-dup-output":
      check(id, cap_internalize_dup(args), want)
    case _:
      verdict_go(id, False{}, "unknown-capability")

def run_split(+id: String, +cap: String, pair: (+List<String> & String)) -> (String & Bool):
  match pair:
    case (args, ev):
      run(id, cap, args, ev)

def run_fields(r: +List<String>) -> (String & Bool):
  match r:
    case +id <> r1:
      match r1:
        case +cap <> rest:
          run_split(id, cap, split_args_tail(rest))
        case _:
          verdict_go(id, False{}, "short-line")
    case _:
      ("FAIL bad-line empty", False{})

def run_line(+line: String) -> (String & Bool):
  run_fields(split_pipe(line))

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
                      fixture_loop(p, Some{run_line(strip_lf(raw))}, (file2, Done{SNil{}}), passes, fails)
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
      IO.bind(Unit, Unit, IO.print("usage: actions100_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case Nil{}:
          IO.bind(Unit, Unit, IO.print("usage: actions100_runner <batch-file>\n"), u => IO.exit(2))
        case path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"), run_file)

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), run_args)
