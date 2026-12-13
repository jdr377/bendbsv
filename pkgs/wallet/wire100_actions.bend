import Base
import ../primitives/u64.bend as U64
import ../primitives/cursor.bend as Cursor
import ../protocols/common.bend as Common
import ./method_types.bend as Methods
import ./wire100_base.bend as W

# ==============================================================================
# BRC-100 Wallet Wire Method Codecs: Actions & Outputs (Calls 1-7)
# Authority: ReferenceRepos/BRCs/wallet/0100.md lines 1662-2033.
# ==============================================================================

type WireUnlocking is Data:
  UnlockScript{script: +List<U32>}
  UnlockDeferred{length: U32}

type OutUnlocking is Data:
  OutUnlocking{val: WireUnlocking, rest: Cursor.Cursor}

type WireCreateInput is Data:
  WireCreateInput{
    outpoint: W.WireOutpoint,
    unlocking: WireUnlocking,
    description: +List<U32>,
    sequence: Maybe<&2, U32>
  }

type OutCreateInput is Data:
  OutCreateInput{val: WireCreateInput, rest: Cursor.Cursor}

type OutOptCreateInputList is Data:
  OutOptCreateInputList{val: Maybe<&2, +List<WireCreateInput>>, rest: Cursor.Cursor}

type WireCreateOutput is Data:
  WireCreateOutput{
    locking_script: +List<U32>,
    satoshis: U64.U64,
    description: +List<U32>,
    basket: Maybe<&2, +List<U32>>,
    custom_instructions: Maybe<&2, +List<U32>>,
    tags: Maybe<&2, +List<+List<U32>>>
  }

type OutCreateOutput is Data:
  OutCreateOutput{val: WireCreateOutput, rest: Cursor.Cursor}

type OutOptCreateOutputList is Data:
  OutOptCreateOutputList{val: Maybe<&2, +List<WireCreateOutput>>, rest: Cursor.Cursor}

type WireCreateOptions is Data:
  WireCreateOptions{
    sign_and_process: Maybe<&2, Bool>,
    accept_delayed_broadcast: Maybe<&2, Bool>,
    trust_self_known: Bool,
    known_txids: Maybe<&2, +List<+List<U32>>>,
    return_txid_only: Maybe<&2, Bool>,
    no_send: Maybe<&2, Bool>,
    no_send_change: Maybe<&2, +List<W.WireOutpoint>>,
    send_with: Maybe<&2, +List<+List<U32>>>,
    randomize_outputs: Maybe<&2, Bool>
  }

type OutOptCreateOptions is Data:
  OutOptCreateOptions{val: Maybe<&2, WireCreateOptions>, rest: Cursor.Cursor}

type WireCreateActionReq is Data:
  WireCreateActionReq{
    description: +List<U32>,
    input_beef: Maybe<&2, +List<U32>>,
    inputs: Maybe<&2, +List<WireCreateInput>>,
    outputs: Maybe<&2, +List<WireCreateOutput>>,
    lock_time: Maybe<&2, U32>,
    version: Maybe<&2, U32>,
    labels: Maybe<&2, +List<+List<U32>>>,
    options: Maybe<&2, WireCreateOptions>
  }

type WireSendWithStatus is Data:
  SwUnproven{}
  SwSending{}
  SwFailed{}

type WireSendWithResult is Data:
  WireSendWithResult{txid: +List<U32>, status: WireSendWithStatus}

type OutOptSwList is Data:
  OutOptSwList{val: Maybe<&2, +List<WireSendWithResult>>, rest: Cursor.Cursor}

type WireSignableTx is Data:
  WireSignableTx{tx: +List<U32>, reference: +List<U32>}

type OutOptSignableTx is Data:
  OutOptSignableTx{val: Maybe<&2, WireSignableTx>, rest: Cursor.Cursor}

type WireCreateActionResp is Data:
  WireCreateActionResp{
    txid: Maybe<&2, +List<U32>>,
    tx: Maybe<&2, +List<U32>>,
    no_send_change: Maybe<&2, +List<W.WireOutpoint>>,
    send_with_results: Maybe<&2, +List<WireSendWithResult>>,
    signable_tx: Maybe<&2, WireSignableTx>
  }

type WireSpend is Data:
  WireSpend{input_index: U32, unlocking_script: +List<U32>, sequence: Maybe<&2, U32>}

type OutSpendList is Data:
  OutSpendList{val: +List<WireSpend>, rest: Cursor.Cursor}

type WireSignOptions is Data:
  WireSignOptions{
    accept_delayed_broadcast: Maybe<&2, Bool>,
    return_txid_only: Maybe<&2, Bool>,
    no_send: Maybe<&2, Bool>,
    send_with: Maybe<&2, +List<+List<U32>>>
  }

type OutOptSignOptions is Data:
  OutOptSignOptions{val: Maybe<&2, WireSignOptions>, rest: Cursor.Cursor}

type WireSignActionReq is Data:
  WireSignActionReq{spends: +List<WireSpend>, reference: +List<U32>, options: Maybe<&2, WireSignOptions>}

type WireSignActionResp is Data:
  WireSignActionResp{
    txid: Maybe<&2, +List<U32>>,
    tx: Maybe<&2, +List<U32>>,
    send_with_results: Maybe<&2, +List<WireSendWithResult>>
  }

type WireQueryMode is Data:
  QmAny{}
  QmAll{}

type OutOptQueryMode is Data:
  OutOptQueryMode{val: Maybe<&2, WireQueryMode>, rest: Cursor.Cursor}

type WireListActionsReq is Data:
  WireListActionsReq{
    labels: +List<+List<U32>>,
    label_query_mode: Maybe<&2, WireQueryMode>,
    include_labels: Maybe<&2, Bool>,
    include_inputs: Maybe<&2, Bool>,
    include_input_source_scripts: Maybe<&2, Bool>,
    include_input_unlocking_scripts: Maybe<&2, Bool>,
    include_outputs: Maybe<&2, Bool>,
    include_output_scripts: Maybe<&2, Bool>,
    limit: Maybe<&2, U32>,
    offset: Maybe<&2, U32>,
    seek_permission: Maybe<&2, Bool>
  }

type WireActionInput is Data:
  WireActionInput{
    source_outpoint: W.WireOutpoint,
    source_satoshis: U64.U64,
    source_locking_script: Maybe<&2, +List<U32>>,
    unlocking_script: Maybe<&2, +List<U32>>,
    description: +List<U32>,
    sequence: U32
  }

type OutActionInput is Data:
  OutActionInput{val: WireActionInput, rest: Cursor.Cursor}

type OutOptActionInputs is Data:
  OutOptActionInputs{val: Maybe<&2, +List<WireActionInput>>, rest: Cursor.Cursor}

type WireActionOutput is Data:
  WireActionOutput{
    output_index: U32,
    satoshis: U64.U64,
    locking_script: Maybe<&2, +List<U32>>,
    spendable: Bool,
    description: +List<U32>,
    basket: Maybe<&2, +List<U32>>,
    tags: Maybe<&2, +List<+List<U32>>>,
    custom_instructions: Maybe<&2, +List<U32>>
  }

type OutActionOutput is Data:
  OutActionOutput{val: WireActionOutput, rest: Cursor.Cursor}

type OutOptActionOutputs is Data:
  OutOptActionOutputs{val: Maybe<&2, +List<WireActionOutput>>, rest: Cursor.Cursor}

type WireActionRow is Data:
  WireActionRow{
    txid: +List<U32>,
    satoshis: W.WireSignedSats,
    status: Methods.ActionStatus,
    is_outgoing: Bool,
    description: +List<U32>,
    labels: Maybe<&2, +List<+List<U32>>>,
    version: U32,
    lock_time: U32,
    inputs: Maybe<&2, +List<WireActionInput>>,
    outputs: Maybe<&2, +List<WireActionOutput>>
  }

type OutActionRow is Data:
  OutActionRow{val: WireActionRow, rest: Cursor.Cursor}

type WireListActionsResp is Data:
  WireListActionsResp{total: U32, actions: +List<WireActionRow>}

type WireInternalizeProto is Data:
  IntWalletPayment{sender_identity_key: +List<U32>, derivation_prefix: +List<U32>, derivation_suffix: +List<U32>}
  IntBasketInsertion{basket: +List<U32>, custom_instructions: Maybe<&2, +List<U32>>, tags: Maybe<&2, +List<+List<U32>>>}

type WireInternalizeOutput is Data:
  WireInternalizeOutput{output_index: U32, proto: WireInternalizeProto}

type OutInternalizeOutput is Data:
  OutInternalizeOutput{val: WireInternalizeOutput, rest: Cursor.Cursor}

type OutInternalizeOutputList is Data:
  OutInternalizeOutputList{val: +List<WireInternalizeOutput>, rest: Cursor.Cursor}

type WireInternalizeReq is Data:
  WireInternalizeReq{
    tx: +List<U32>,
    outputs: +List<WireInternalizeOutput>,
    labels: Maybe<&2, +List<+List<U32>>>,
    description: +List<U32>,
    seek_permission: Maybe<&2, Bool>
  }

type WireOutputInclude is Data:
  IncLockingScripts{}
  IncEntireTransactions{}

type OutOptOutputInclude is Data:
  OutOptOutputInclude{val: Maybe<&2, WireOutputInclude>, rest: Cursor.Cursor}

type WireListOutputsReq is Data:
  WireListOutputsReq{
    basket: +List<U32>,
    tags: Maybe<&2, +List<+List<U32>>>,
    tag_query_mode: Maybe<&2, WireQueryMode>,
    include: Maybe<&2, WireOutputInclude>,
    include_custom_instructions: Maybe<&2, Bool>,
    include_tags: Maybe<&2, Bool>,
    include_labels: Maybe<&2, Bool>,
    limit: Maybe<&2, U32>,
    offset: W.WireSignedOffset,
    seek_permission: Maybe<&2, Bool>,
    encoding_ext_spendable: Bool
  }

type WireOutputRow is Data:
  WireOutputRow{
    outpoint: W.WireOutpoint,
    satoshis: U64.U64,
    locking_script: Maybe<&2, +List<U32>>,
    spendable: Bool,
    custom_instructions: Maybe<&2, +List<U32>>,
    tags: Maybe<&2, +List<+List<U32>>>,
    labels: Maybe<&2, +List<+List<U32>>>
  }

type OutOutputRow is Data:
  OutOutputRow{val: WireOutputRow, rest: Cursor.Cursor}

type WireListOutputsResp is Data:
  WireListOutputsResp{
    total: U64.U64,
    beef: Maybe<&2, +List<U32>>,
    outputs: +List<WireOutputRow>
  }

type WireRelinquishOutputReq is Data:
  WireRelinquishOutputReq{basket: +List<U32>, output: W.WireOutpoint}

# --- Shared helpers ---

def eof_val(A: Data, r: Result<&2, &2, W.WireError, Unit>, val: A) -> Result<&2, &2, W.WireError, A>:
  match r:
    case Fail{e}: Fail{e}
    case Done{_}: Done{val}

def read_sats_ok(ok: Bool, v: U64.U64, rest: Cursor.Cursor) -> Result<&2, &2, W.WireError, W.OutU64>:
  match ok:
    case True{}: Done{W.OutU64{v, rest}}
    case False{}: Fail{W.WireInvalidValue{}}

def read_sats_res(r: Result<&2, &2, W.WireError, W.OutU64>) -> Result<&2, &2, W.WireError, W.OutU64>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutU64{+v, rest}}: read_sats_ok(Common.u64_le(v, W.max_satoshis()), v, rest)

def read_sats(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, W.OutU64>:
  read_sats_res(W.read_varint_u64(c))

def write_sats_ok(ok: Bool, +v: U64.U64) -> Result<&2, &2, W.WireError, +List<U32>>:
  match ok:
    case True{}: Done{W.write_varint_u64(v)}
    case False{}: Fail{W.WireInvalidValue{}}

def write_sats(+v: U64.U64) -> Result<&2, &2, W.WireError, +List<U32>>:
  write_sats_ok(Common.u64_le(v, W.max_satoshis()), v)

def read_opt_txid_tail(r: Result<&2, &2, W.WireError, W.OutBytes>) -> Result<&2, &2, W.WireError, W.OutOptBytes>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{bs, rest}}: Done{W.OutOptBytes{Some{bs}, rest}}

def read_opt_txid_flag(r: Result<&2, &2, W.WireError, W.OutBool>) -> Result<&2, &2, W.WireError, W.OutOptBytes>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBool{False{}, rest}}: Done{W.OutOptBytes{None{}, rest}}
    case Done{W.OutBool{True{}, rest}}: read_opt_txid_tail(W.read_fixed32(rest))

def read_opt_txid(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, W.OutOptBytes>:
  read_opt_txid_flag(W.read_bool(c))

def write_opt_txid(m: Maybe<&2, +List<U32>>) -> Result<&2, &2, W.WireError, +List<U32>>:
  match m:
    case None{}: Done{[0]}
    case Some{bs}: W.cat2(Done{[1]}, W.write_fixed32(bs))

def read_opt_flagged_bytes_tail(r: Result<&2, &2, W.WireError, W.OutBytes>) -> Result<&2, &2, W.WireError, W.OutOptBytes>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{bs, rest}}: Done{W.OutOptBytes{Some{bs}, rest}}

def read_opt_flagged_bytes_flag(r: Result<&2, &2, W.WireError, W.OutBool>) -> Result<&2, &2, W.WireError, W.OutOptBytes>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBool{False{}, rest}}: Done{W.OutOptBytes{None{}, rest}}
    case Done{W.OutBool{True{}, rest}}: read_opt_flagged_bytes_tail(W.read_varint_bytes(rest))

def read_opt_flagged_bytes(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, W.OutOptBytes>:
  read_opt_flagged_bytes_flag(W.read_bool(c))

def write_opt_flagged_bytes(m: Maybe<&2, +List<U32>>) -> Result<&2, &2, W.WireError, +List<U32>>:
  match m:
    case None{}: Done{[0]}
    case Some{bs}: W.cat2(Done{[1]}, W.write_varint_bytes(bs))

# SendWithResults list (shared by Call 1 & Call 2 responses)
def rev_sw_go(+xs: +List<WireSendWithResult>, acc: +List<WireSendWithResult>) -> +List<WireSendWithResult>:
  match xs:
    case Nil{}: acc
    case h <> t: rev_sw_go(t, h <> acc)

type SwLoopSt is Data:
  SwGo{c: Cursor.Cursor, acc: +List<WireSendWithResult>}
  SwErr{e: W.WireError}

def sw_status_pick(is1: Bool, is2: Bool, is3: Bool, txid: +List<U32>, rest: Cursor.Cursor, acc: +List<WireSendWithResult>) -> SwLoopSt:
  match is1 is2 is3:
    case True{} _ _: SwGo{rest, WireSendWithResult{txid, SwUnproven{}} <> acc}
    case False{} True{} _: SwGo{rest, WireSendWithResult{txid, SwSending{}} <> acc}
    case False{} False{} True{}: SwGo{rest, WireSendWithResult{txid, SwFailed{}} <> acc}
    case False{} False{} False{}: SwErr{W.WireBadFlag{}}

def sw_step_st(r: Result<&2, &2, W.WireError, W.OutU8>, txid: +List<U32>, acc: +List<WireSendWithResult>) -> SwLoopSt:
  match r:
    case Fail{e}: SwErr{e}
    case Done{W.OutU8{+b, rest}}: sw_status_pick(U32.is_eq(b, 1), U32.is_eq(b, 2), U32.is_eq(b, 3), txid, rest, acc)

def sw_step_txid(r: Result<&2, &2, W.WireError, W.OutBytes>, acc: +List<WireSendWithResult>) -> SwLoopSt:
  match r:
    case Fail{e}: SwErr{e}
    case Done{W.OutBytes{txid, rest}}: sw_step_st(W.read_u8(rest), txid, acc)

def read_sw_loop(n: Nat, st: SwLoopSt) -> Result<&2, &2, W.WireError, OutOptSwList>:
  match n st:
    case _ SwErr{e}: Fail{e}
    case 0n SwGo{c, acc}: Done{OutOptSwList{Some{rev_sw_go(acc, [])}, c}}
    case 1n+p SwGo{c, acc}: read_sw_loop(p, sw_step_txid(W.read_fixed32(c), acc))

def read_opt_sw_res(r: Result<&2, &2, W.WireError, W.OutOptU32>) -> Result<&2, &2, W.WireError, OutOptSwList>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptU32{None{}, rest}}: Done{OutOptSwList{None{}, rest}}
    case Done{W.OutOptU32{Some{cnt}, rest}}: read_sw_loop(U32.to_nat(cnt), SwGo{rest, []})

def read_opt_sw_list(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, OutOptSwList>:
  read_opt_sw_res(W.read_opt_count_bounded(c))

def sw_status_byte(s: WireSendWithStatus) -> U32:
  match s:
    case SwUnproven{}: 1
    case SwSending{}: 2
    case SwFailed{}: 3

def write_sw_items(+xs: +List<WireSendWithResult>) -> Result<&2, &2, W.WireError, +List<U32>>:
  match xs:
    case Nil{}: Done{[]}
    case WireSendWithResult{txid, st} <> t:
      W.cat3(W.write_fixed32(txid), Done{[sw_status_byte(st)]}, write_sw_items(t))

def write_opt_sw_list(mxs: Maybe<&2, +List<WireSendWithResult>>) -> Result<&2, &2, W.WireError, +List<U32>>:
  match mxs:
    case None{}: Done{W.write_varint_u64(W.varint_minus_one())}
    case Some{+xs}:
      +cnt = U32.from_nat(List.length(&2, WireSendWithResult, xs))
      W.write_list_header(W.u32_le_limit(cnt, W.max_wire_items()), cnt, write_sw_items(xs))

# --- Call 1: createAction ---

def read_unlock_def_ok(ok: Bool, len: U32, rest: Cursor.Cursor) -> Result<&2, &2, W.WireError, OutUnlocking>:
  match ok:
    case True{}: Done{OutUnlocking{UnlockDeferred{len}, rest}}
    case False{}: Fail{W.WireInvalidValue{}}

def read_unlock_def(r: Result<&2, &2, W.WireError, W.OutU32>) -> Result<&2, &2, W.WireError, OutUnlocking>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutU32{+len, rest}}: read_unlock_def_ok(U32.is_gt(len, 0), len, rest)

def read_unlock_res(r: Result<&2, &2, W.WireError, W.OutOptBytes>) -> Result<&2, &2, W.WireError, OutUnlocking>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBytes{Some{sc}, rest}}: Done{OutUnlocking{UnlockScript{sc}, rest}}
    case Done{W.OutOptBytes{None{}, rest}}: read_unlock_def(W.read_varint_u32(rest))

def read_unlocking(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, OutUnlocking>:
  read_unlock_res(W.read_opt_varint_bytes(c))

def write_unlock_def_ok(ok: Bool, len: U32) -> Result<&2, &2, W.WireError, +List<U32>>:
  match ok:
    case True{}: W.cat2(Done{W.write_varint_u64(W.varint_minus_one())}, Done{W.write_varint_u32(len)})
    case False{}: Fail{W.WireInvalidValue{}}

def write_unlocking(u: WireUnlocking) -> Result<&2, &2, W.WireError, +List<U32>>:
  match u:
    case UnlockScript{sc}: W.write_varint_bytes(sc)
    case UnlockDeferred{+len}: write_unlock_def_ok(U32.is_gt(len, 0), len)

def dec_ci_seq(r: Result<&2, &2, W.WireError, W.OutOptU32>, op: W.WireOutpoint, u: WireUnlocking, desc: +List<U32>) -> Result<&2, &2, W.WireError, OutCreateInput>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptU32{seq, rest}}: Done{OutCreateInput{WireCreateInput{op, u, desc, seq}, rest}}

def dec_ci_desc(r: Result<&2, &2, W.WireError, W.OutBytes>, op: W.WireOutpoint, u: WireUnlocking) -> Result<&2, &2, W.WireError, OutCreateInput>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{desc, rest}}: dec_ci_seq(W.read_opt_varint_u32(rest), op, u, desc)

def dec_ci_u(r: Result<&2, &2, W.WireError, OutUnlocking>, op: W.WireOutpoint) -> Result<&2, &2, W.WireError, OutCreateInput>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutUnlocking{u, rest}}: dec_ci_desc(W.read_utf8(rest), op, u)

def dec_ci_op(r: Result<&2, &2, W.WireError, W.OutOutpoint>) -> Result<&2, &2, W.WireError, OutCreateInput>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOutpoint{op, rest}}: dec_ci_u(read_unlocking(rest), op)

def rev_ci_go(+xs: +List<WireCreateInput>, acc: +List<WireCreateInput>) -> +List<WireCreateInput>:
  match xs:
    case Nil{}: acc
    case h <> t: rev_ci_go(t, h <> acc)

type CiLoopSt is Data:
  CiGo{c: Cursor.Cursor, acc: +List<WireCreateInput>}
  CiErr{e: W.WireError}

def ci_step(r: Result<&2, &2, W.WireError, OutCreateInput>, acc: +List<WireCreateInput>) -> CiLoopSt:
  match r:
    case Fail{e}: CiErr{e}
    case Done{OutCreateInput{item, rest}}: CiGo{rest, item <> acc}

def read_ci_loop(n: Nat, st: CiLoopSt) -> Result<&2, &2, W.WireError, OutOptCreateInputList>:
  match n st:
    case _ CiErr{e}: Fail{e}
    case 0n CiGo{c, acc}: Done{OutOptCreateInputList{Some{rev_ci_go(acc, [])}, c}}
    case 1n+p CiGo{c, acc}: read_ci_loop(p, ci_step(dec_ci_op(W.read_outpoint(c)), acc))

def read_opt_ci_res(r: Result<&2, &2, W.WireError, W.OutOptU32>) -> Result<&2, &2, W.WireError, OutOptCreateInputList>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptU32{None{}, rest}}: Done{OutOptCreateInputList{None{}, rest}}
    case Done{W.OutOptU32{Some{cnt}, rest}}: read_ci_loop(U32.to_nat(cnt), CiGo{rest, []})

def write_ci_item(inp: WireCreateInput) -> Result<&2, &2, W.WireError, +List<U32>>:
  match inp:
    case WireCreateInput{op, u, desc, seq}:
      W.cat4(W.write_outpoint(op), write_unlocking(u), W.write_utf8(desc), Done{W.write_opt_varint_u32(seq)})

def write_ci_items(+xs: +List<WireCreateInput>) -> Result<&2, &2, W.WireError, +List<U32>>:
  match xs:
    case Nil{}: Done{[]}
    case h <> t: W.cat2(write_ci_item(h), write_ci_items(t))

def write_opt_ci_list(mxs: Maybe<&2, +List<WireCreateInput>>) -> Result<&2, &2, W.WireError, +List<U32>>:
  match mxs:
    case None{}: Done{W.write_varint_u64(W.varint_minus_one())}
    case Some{+xs}:
      +cnt = U32.from_nat(List.length(&2, WireCreateInput, xs))
      W.write_list_header(W.u32_le_limit(cnt, W.max_wire_items()), cnt, write_ci_items(xs))

def dec_co_tags(r: Result<&2, &2, W.WireError, W.OutOptBytesList>, sc: +List<U32>, sa: U64.U64, desc: +List<U32>, bk: Maybe<&2, +List<U32>>, ci: Maybe<&2, +List<U32>>) -> Result<&2, &2, W.WireError, OutCreateOutput>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBytesList{tags, rest}}: Done{OutCreateOutput{WireCreateOutput{sc, sa, desc, bk, ci, tags}, rest}}

def dec_co_ci(r: Result<&2, &2, W.WireError, W.OutOptBytes>, sc: +List<U32>, sa: U64.U64, desc: +List<U32>, bk: Maybe<&2, +List<U32>>) -> Result<&2, &2, W.WireError, OutCreateOutput>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBytes{ci, rest}}: dec_co_tags(W.read_opt_utf8_list(rest), sc, sa, desc, bk, ci)

def dec_co_bk(r: Result<&2, &2, W.WireError, W.OutOptBytes>, sc: +List<U32>, sa: U64.U64, desc: +List<U32>) -> Result<&2, &2, W.WireError, OutCreateOutput>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBytes{bk, rest}}: dec_co_ci(W.read_opt_utf8(rest), sc, sa, desc, bk)

def dec_co_desc(r: Result<&2, &2, W.WireError, W.OutBytes>, sc: +List<U32>, sa: U64.U64) -> Result<&2, &2, W.WireError, OutCreateOutput>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{desc, rest}}: dec_co_bk(W.read_opt_utf8(rest), sc, sa, desc)

def dec_co_sats(r: Result<&2, &2, W.WireError, W.OutU64>, sc: +List<U32>) -> Result<&2, &2, W.WireError, OutCreateOutput>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutU64{sa, rest}}: dec_co_desc(W.read_utf8(rest), sc, sa)

def dec_co_sc(r: Result<&2, &2, W.WireError, W.OutBytes>) -> Result<&2, &2, W.WireError, OutCreateOutput>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{sc, rest}}: dec_co_sats(read_sats(rest), sc)

def rev_co_go(+xs: +List<WireCreateOutput>, acc: +List<WireCreateOutput>) -> +List<WireCreateOutput>:
  match xs:
    case Nil{}: acc
    case h <> t: rev_co_go(t, h <> acc)

type CoLoopSt is Data:
  CoGo{c: Cursor.Cursor, acc: +List<WireCreateOutput>}
  CoErr{e: W.WireError}

def co_step(r: Result<&2, &2, W.WireError, OutCreateOutput>, acc: +List<WireCreateOutput>) -> CoLoopSt:
  match r:
    case Fail{e}: CoErr{e}
    case Done{OutCreateOutput{item, rest}}: CoGo{rest, item <> acc}

def read_co_loop(n: Nat, st: CoLoopSt) -> Result<&2, &2, W.WireError, OutOptCreateOutputList>:
  match n st:
    case _ CoErr{e}: Fail{e}
    case 0n CoGo{c, acc}: Done{OutOptCreateOutputList{Some{rev_co_go(acc, [])}, c}}
    case 1n+p CoGo{c, acc}: read_co_loop(p, co_step(dec_co_sc(W.read_varint_bytes(c)), acc))

def read_opt_co_res(r: Result<&2, &2, W.WireError, W.OutOptU32>) -> Result<&2, &2, W.WireError, OutOptCreateOutputList>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptU32{None{}, rest}}: Done{OutOptCreateOutputList{None{}, rest}}
    case Done{W.OutOptU32{Some{cnt}, rest}}: read_co_loop(U32.to_nat(cnt), CoGo{rest, []})

def write_co_item(out: WireCreateOutput) -> Result<&2, &2, W.WireError, +List<U32>>:
  match out:
    case WireCreateOutput{sc, sa, desc, bk, ci, tags}:
      W.cat2(
        W.cat3(W.write_varint_bytes(sc), write_sats(sa), W.write_utf8(desc)),
        W.cat3(W.write_opt_utf8(bk), W.write_opt_utf8(ci), W.write_opt_utf8_list(tags)))

def write_co_items(+xs: +List<WireCreateOutput>) -> Result<&2, &2, W.WireError, +List<U32>>:
  match xs:
    case Nil{}: Done{[]}
    case h <> t: W.cat2(write_co_item(h), write_co_items(t))

def write_opt_co_list(mxs: Maybe<&2, +List<WireCreateOutput>>) -> Result<&2, &2, W.WireError, +List<U32>>:
  match mxs:
    case None{}: Done{W.write_varint_u64(W.varint_minus_one())}
    case Some{+xs}:
      +cnt = U32.from_nat(List.length(&2, WireCreateOutput, xs))
      W.write_list_header(W.u32_le_limit(cnt, W.max_wire_items()), cnt, write_co_items(xs))

# CreateAction options
def dec_copt_9(r: Result<&2, &2, W.WireError, W.OutOptBool>, sp: Maybe<&2, Bool>, adb: Maybe<&2, Bool>, ts: Bool, kt: Maybe<&2, +List<+List<U32>>>, rto: Maybe<&2, Bool>, ns: Maybe<&2, Bool>, nsc: Maybe<&2, +List<W.WireOutpoint>>, sw: Maybe<&2, +List<+List<U32>>>) -> Result<&2, &2, W.WireError, OutOptCreateOptions>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBool{ro, rest}}:
      Done{OutOptCreateOptions{Some{WireCreateOptions{sp, adb, ts, kt, rto, ns, nsc, sw, ro}}, rest}}

def dec_copt_8(r: Result<&2, &2, W.WireError, W.OutOptBytesList>, sp: Maybe<&2, Bool>, adb: Maybe<&2, Bool>, ts: Bool, kt: Maybe<&2, +List<+List<U32>>>, rto: Maybe<&2, Bool>, ns: Maybe<&2, Bool>, nsc: Maybe<&2, +List<W.WireOutpoint>>) -> Result<&2, &2, W.WireError, OutOptCreateOptions>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBytesList{sw, rest}}: dec_copt_9(W.read_opt_bool(rest), sp, adb, ts, kt, rto, ns, nsc, sw)

def dec_copt_7(r: Result<&2, &2, W.WireError, W.OutOptOutpointList>, sp: Maybe<&2, Bool>, adb: Maybe<&2, Bool>, ts: Bool, kt: Maybe<&2, +List<+List<U32>>>, rto: Maybe<&2, Bool>, ns: Maybe<&2, Bool>) -> Result<&2, &2, W.WireError, OutOptCreateOptions>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptOutpointList{nsc, rest}}: dec_copt_8(W.read_opt_fixed32_list(rest), sp, adb, ts, kt, rto, ns, nsc)

def dec_copt_6(r: Result<&2, &2, W.WireError, W.OutOptBool>, sp: Maybe<&2, Bool>, adb: Maybe<&2, Bool>, ts: Bool, kt: Maybe<&2, +List<+List<U32>>>, rto: Maybe<&2, Bool>) -> Result<&2, &2, W.WireError, OutOptCreateOptions>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBool{ns, rest}}: dec_copt_7(W.read_opt_outpoint_list(rest), sp, adb, ts, kt, rto, ns)

def dec_copt_5(r: Result<&2, &2, W.WireError, W.OutOptBool>, sp: Maybe<&2, Bool>, adb: Maybe<&2, Bool>, ts: Bool, kt: Maybe<&2, +List<+List<U32>>>) -> Result<&2, &2, W.WireError, OutOptCreateOptions>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBool{rto, rest}}: dec_copt_6(W.read_opt_bool(rest), sp, adb, ts, kt, rto)

def dec_copt_4(r: Result<&2, &2, W.WireError, W.OutOptBytesList>, sp: Maybe<&2, Bool>, adb: Maybe<&2, Bool>, ts: Bool) -> Result<&2, &2, W.WireError, OutOptCreateOptions>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBytesList{kt, rest}}: dec_copt_5(W.read_opt_bool(rest), sp, adb, ts, kt)

def dec_copt_3_pick(is_neg1: Bool, is1: Bool, rest: Cursor.Cursor, sp: Maybe<&2, Bool>, adb: Maybe<&2, Bool>) -> Result<&2, &2, W.WireError, OutOptCreateOptions>:
  match is_neg1 is1:
    case True{} _: dec_copt_4(W.read_opt_fixed32_list(rest), sp, adb, False{})
    case False{} True{}: dec_copt_4(W.read_opt_fixed32_list(rest), sp, adb, True{})
    case False{} False{}: Fail{W.WireBadFlag{}}

def dec_copt_3(r: Result<&2, &2, W.WireError, W.OutU8>, sp: Maybe<&2, Bool>, adb: Maybe<&2, Bool>) -> Result<&2, &2, W.WireError, OutOptCreateOptions>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutU8{+b, rest}}: dec_copt_3_pick(U32.is_eq(b, 255), U32.is_eq(b, 1), rest, sp, adb)

def dec_copt_2(r: Result<&2, &2, W.WireError, W.OutOptBool>, sp: Maybe<&2, Bool>) -> Result<&2, &2, W.WireError, OutOptCreateOptions>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBool{adb, rest}}: dec_copt_3(W.read_u8(rest), sp, adb)

def dec_copt_1(r: Result<&2, &2, W.WireError, W.OutOptBool>) -> Result<&2, &2, W.WireError, OutOptCreateOptions>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBool{sp, rest}}: dec_copt_2(W.read_opt_bool(rest), sp)

def dec_copt_flag(r: Result<&2, &2, W.WireError, W.OutBool>) -> Result<&2, &2, W.WireError, OutOptCreateOptions>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBool{False{}, rest}}: Done{OutOptCreateOptions{None{}, rest}}
    case Done{W.OutBool{True{}, rest}}: dec_copt_1(W.read_opt_bool(rest))

def trust_self_byte(ts: Bool) -> U32:
  match ts:
    case False{}: 255
    case True{}: 1

def write_opt_create_options(mo: Maybe<&2, WireCreateOptions>) -> Result<&2, &2, W.WireError, +List<U32>>:
  match mo:
    case None{}: Done{[0]}
    case Some{WireCreateOptions{sp, adb, ts, kt, rto, ns, nsc, sw, ro}}:
      W.cat2(
        W.cat4(Done{[1]}, Done{W.write_opt_bool(sp)}, Done{W.write_opt_bool(adb)}, Done{[trust_self_byte(ts)]}),
        W.cat2(
          W.cat3(W.write_opt_fixed32_list(kt), Done{W.write_opt_bool(rto)}, Done{W.write_opt_bool(ns)}),
          W.cat3(W.write_opt_outpoint_list(nsc), W.write_opt_fixed32_list(sw), Done{W.write_opt_bool(ro)})))

def dec_ca_8(r: Result<&2, &2, W.WireError, OutOptCreateOptions>, desc: +List<U32>, ib: Maybe<&2, +List<U32>>, ins: Maybe<&2, +List<WireCreateInput>>, outs: Maybe<&2, +List<WireCreateOutput>>, lt: Maybe<&2, U32>, ver: Maybe<&2, U32>, lbs: Maybe<&2, +List<+List<U32>>>) -> Result<&2, &2, W.WireError, WireCreateActionReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutOptCreateOptions{opts, rest}}:
      eof_val(WireCreateActionReq, W.require_eof(rest), WireCreateActionReq{desc, ib, ins, outs, lt, ver, lbs, opts})

def dec_ca_7(r: Result<&2, &2, W.WireError, W.OutOptBytesList>, desc: +List<U32>, ib: Maybe<&2, +List<U32>>, ins: Maybe<&2, +List<WireCreateInput>>, outs: Maybe<&2, +List<WireCreateOutput>>, lt: Maybe<&2, U32>, ver: Maybe<&2, U32>) -> Result<&2, &2, W.WireError, WireCreateActionReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBytesList{lbs, rest}}: dec_ca_8(dec_copt_flag(W.read_bool(rest)), desc, ib, ins, outs, lt, ver, lbs)

def dec_ca_6(r: Result<&2, &2, W.WireError, W.OutOptU32>, desc: +List<U32>, ib: Maybe<&2, +List<U32>>, ins: Maybe<&2, +List<WireCreateInput>>, outs: Maybe<&2, +List<WireCreateOutput>>, lt: Maybe<&2, U32>) -> Result<&2, &2, W.WireError, WireCreateActionReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptU32{ver, rest}}: dec_ca_7(W.read_opt_utf8_list(rest), desc, ib, ins, outs, lt, ver)

def dec_ca_5(r: Result<&2, &2, W.WireError, W.OutOptU32>, desc: +List<U32>, ib: Maybe<&2, +List<U32>>, ins: Maybe<&2, +List<WireCreateInput>>, outs: Maybe<&2, +List<WireCreateOutput>>) -> Result<&2, &2, W.WireError, WireCreateActionReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptU32{lt, rest}}: dec_ca_6(W.read_opt_varint_u32(rest), desc, ib, ins, outs, lt)

def dec_ca_4(r: Result<&2, &2, W.WireError, OutOptCreateOutputList>, desc: +List<U32>, ib: Maybe<&2, +List<U32>>, ins: Maybe<&2, +List<WireCreateInput>>) -> Result<&2, &2, W.WireError, WireCreateActionReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutOptCreateOutputList{outs, rest}}: dec_ca_5(W.read_opt_varint_u32(rest), desc, ib, ins, outs)

def dec_ca_3(r: Result<&2, &2, W.WireError, OutOptCreateInputList>, desc: +List<U32>, ib: Maybe<&2, +List<U32>>) -> Result<&2, &2, W.WireError, WireCreateActionReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutOptCreateInputList{ins, rest}}: dec_ca_4(read_opt_co_res(W.read_opt_count_bounded(rest)), desc, ib, ins)

def dec_ca_2(r: Result<&2, &2, W.WireError, W.OutOptBytes>, desc: +List<U32>) -> Result<&2, &2, W.WireError, WireCreateActionReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBytes{ib, rest}}: dec_ca_3(read_opt_ci_res(W.read_opt_count_bounded(rest)), desc, ib)

def dec_ca_1(r: Result<&2, &2, W.WireError, W.OutBytes>) -> Result<&2, &2, W.WireError, WireCreateActionReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{desc, rest}}: dec_ca_2(W.read_opt_varint_bytes(rest), desc)

def decode_create_action_req(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, WireCreateActionReq>:
  dec_ca_1(W.read_utf8(c))

def encode_create_action_req(req: WireCreateActionReq) -> Result<&2, &2, W.WireError, +List<U32>>:
  match req:
    case WireCreateActionReq{desc, ib, ins, outs, lt, ver, lbs, opts}:
      W.cat2(
        W.cat4(W.write_utf8(desc), W.write_opt_varint_bytes(ib), write_opt_ci_list(ins), write_opt_co_list(outs)),
        W.cat4(Done{W.write_opt_varint_u32(lt)}, Done{W.write_opt_varint_u32(ver)}, W.write_opt_utf8_list(lbs), write_opt_create_options(opts)))

# CreateAction response
def dec_stx_ref(r: Result<&2, &2, W.WireError, W.OutBytes>, tx: +List<U32>) -> Result<&2, &2, W.WireError, OutOptSignableTx>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{ref, rest}}: Done{OutOptSignableTx{Some{WireSignableTx{tx, ref}}, rest}}

def dec_stx_tx(r: Result<&2, &2, W.WireError, W.OutBytes>) -> Result<&2, &2, W.WireError, OutOptSignableTx>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{tx, rest}}: dec_stx_ref(W.read_varint_bytes(rest), tx)

def dec_stx_flag(r: Result<&2, &2, W.WireError, W.OutBool>) -> Result<&2, &2, W.WireError, OutOptSignableTx>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBool{False{}, rest}}: Done{OutOptSignableTx{None{}, rest}}
    case Done{W.OutBool{True{}, rest}}: dec_stx_tx(W.read_varint_bytes(rest))

def dec_car_5(r: Result<&2, &2, W.WireError, OutOptSignableTx>, txid: Maybe<&2, +List<U32>>, tx: Maybe<&2, +List<U32>>, nsc: Maybe<&2, +List<W.WireOutpoint>>, sw: Maybe<&2, +List<WireSendWithResult>>) -> Result<&2, &2, W.WireError, WireCreateActionResp>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutOptSignableTx{stx, rest}}:
      eof_val(WireCreateActionResp, W.require_eof(rest), WireCreateActionResp{txid, tx, nsc, sw, stx})

def dec_car_4(r: Result<&2, &2, W.WireError, OutOptSwList>, txid: Maybe<&2, +List<U32>>, tx: Maybe<&2, +List<U32>>, nsc: Maybe<&2, +List<W.WireOutpoint>>) -> Result<&2, &2, W.WireError, WireCreateActionResp>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutOptSwList{sw, rest}}: dec_car_5(dec_stx_flag(W.read_bool(rest)), txid, tx, nsc, sw)

def dec_car_3(r: Result<&2, &2, W.WireError, W.OutOptOutpointList>, txid: Maybe<&2, +List<U32>>, tx: Maybe<&2, +List<U32>>) -> Result<&2, &2, W.WireError, WireCreateActionResp>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptOutpointList{nsc, rest}}: dec_car_4(read_opt_sw_list(rest), txid, tx, nsc)

def dec_car_2(r: Result<&2, &2, W.WireError, W.OutOptBytes>, txid: Maybe<&2, +List<U32>>) -> Result<&2, &2, W.WireError, WireCreateActionResp>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBytes{tx, rest}}: dec_car_3(W.read_opt_outpoint_list(rest), txid, tx)

def dec_car_1(r: Result<&2, &2, W.WireError, W.OutOptBytes>) -> Result<&2, &2, W.WireError, WireCreateActionResp>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBytes{txid, rest}}: dec_car_2(read_opt_flagged_bytes(rest), txid)

def decode_create_action_resp(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, WireCreateActionResp>:
  dec_car_1(read_opt_txid(c))

def write_opt_signable(m: Maybe<&2, WireSignableTx>) -> Result<&2, &2, W.WireError, +List<U32>>:
  match m:
    case None{}: Done{[0]}
    case Some{WireSignableTx{tx, ref}}: W.cat3(Done{[1]}, W.write_varint_bytes(tx), W.write_varint_bytes(ref))

def encode_create_action_resp(resp: WireCreateActionResp) -> Result<&2, &2, W.WireError, +List<U32>>:
  match resp:
    case WireCreateActionResp{txid, tx, nsc, sw, stx}:
      W.cat2(
        W.cat3(write_opt_txid(txid), write_opt_flagged_bytes(tx), W.write_opt_outpoint_list(nsc)),
        W.cat2(write_opt_sw_list(sw), write_opt_signable(stx)))

# --- Call 2: signAction ---

def rev_spends_go(+xs: +List<WireSpend>, acc: +List<WireSpend>) -> +List<WireSpend>:
  match xs:
    case Nil{}: acc
    case h <> t: rev_spends_go(t, h <> acc)

def spends_has_idx(+xs: +List<WireSpend>, +idx: U32) -> Bool:
  match xs:
    case Nil{}: False{}
    case WireSpend{i, _, _} <> t: U32.is_eq(i, idx) || spends_has_idx(t, idx)

def spends_unique(+xs: +List<WireSpend>) -> Bool:
  match xs:
    case Nil{}: True{}
    case WireSpend{i, _, _} <> t: Bool.not(spends_has_idx(t, i)) && spends_unique(t)

type SpendLoopSt is Data:
  SpendGo{c: Cursor.Cursor, acc: +List<WireSpend>}
  SpendErr{e: W.WireError}

def sp_step_seq(r: Result<&2, &2, W.WireError, W.OutOptU32>, idx: U32, sc: +List<U32>, acc: +List<WireSpend>) -> SpendLoopSt:
  match r:
    case Fail{e}: SpendErr{e}
    case Done{W.OutOptU32{seq, rest}}: SpendGo{rest, WireSpend{idx, sc, seq} <> acc}

def sp_step_sc(r: Result<&2, &2, W.WireError, W.OutBytes>, idx: U32, acc: +List<WireSpend>) -> SpendLoopSt:
  match r:
    case Fail{e}: SpendErr{e}
    case Done{W.OutBytes{sc, rest}}: sp_step_seq(W.read_opt_varint_u32(rest), idx, sc, acc)

def sp_step_dup(dup: Bool, idx: U32, rest: Cursor.Cursor, acc: +List<WireSpend>) -> SpendLoopSt:
  match dup:
    case True{}: SpendErr{W.WireDuplicateKey{}}
    case False{}: sp_step_sc(W.read_varint_bytes(rest), idx, acc)

def sp_step_idx(r: Result<&2, &2, W.WireError, W.OutU32>, +acc: +List<WireSpend>) -> SpendLoopSt:
  match r:
    case Fail{e}: SpendErr{e}
    case Done{W.OutU32{+idx, rest}}: sp_step_dup(spends_has_idx(acc, idx), idx, rest, acc)

def read_spends_loop(n: Nat, st: SpendLoopSt) -> Result<&2, &2, W.WireError, OutSpendList>:
  match n st:
    case _ SpendErr{e}: Fail{e}
    case 0n SpendGo{c, acc}: Done{OutSpendList{rev_spends_go(acc, []), c}}
    case 1n+p SpendGo{c, acc}: read_spends_loop(p, sp_step_idx(W.read_varint_u32(c), acc))

def read_spends_res(r: Result<&2, &2, W.WireError, W.OutU32>) -> Result<&2, &2, W.WireError, OutSpendList>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutU32{cnt, rest}}: read_spends_loop(U32.to_nat(cnt), SpendGo{rest, []})

def dec_sopt_4(r: Result<&2, &2, W.WireError, W.OutOptBytesList>, adb: Maybe<&2, Bool>, rto: Maybe<&2, Bool>, ns: Maybe<&2, Bool>) -> Result<&2, &2, W.WireError, OutOptSignOptions>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBytesList{sw, rest}}: Done{OutOptSignOptions{Some{WireSignOptions{adb, rto, ns, sw}}, rest}}

def dec_sopt_3(r: Result<&2, &2, W.WireError, W.OutOptBool>, adb: Maybe<&2, Bool>, rto: Maybe<&2, Bool>) -> Result<&2, &2, W.WireError, OutOptSignOptions>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBool{ns, rest}}: dec_sopt_4(W.read_opt_fixed32_list(rest), adb, rto, ns)

def dec_sopt_2(r: Result<&2, &2, W.WireError, W.OutOptBool>, adb: Maybe<&2, Bool>) -> Result<&2, &2, W.WireError, OutOptSignOptions>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBool{rto, rest}}: dec_sopt_3(W.read_opt_bool(rest), adb, rto)

def dec_sopt_1(r: Result<&2, &2, W.WireError, W.OutOptBool>) -> Result<&2, &2, W.WireError, OutOptSignOptions>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBool{adb, rest}}: dec_sopt_2(W.read_opt_bool(rest), adb)

def dec_sopt_flag(r: Result<&2, &2, W.WireError, W.OutBool>) -> Result<&2, &2, W.WireError, OutOptSignOptions>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBool{False{}, rest}}: Done{OutOptSignOptions{None{}, rest}}
    case Done{W.OutBool{True{}, rest}}: dec_sopt_1(W.read_opt_bool(rest))

def dec_sa_opts(r: Result<&2, &2, W.WireError, OutOptSignOptions>, sps: +List<WireSpend>, ref: +List<U32>) -> Result<&2, &2, W.WireError, WireSignActionReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutOptSignOptions{opts, rest}}: eof_val(WireSignActionReq, W.require_eof(rest), WireSignActionReq{sps, ref, opts})

def dec_sa_ref(r: Result<&2, &2, W.WireError, W.OutBytes>, sps: +List<WireSpend>) -> Result<&2, &2, W.WireError, WireSignActionReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{ref, rest}}: dec_sa_opts(dec_sopt_flag(W.read_bool(rest)), sps, ref)

def dec_sa_sps(r: Result<&2, &2, W.WireError, OutSpendList>) -> Result<&2, &2, W.WireError, WireSignActionReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutSpendList{sps, rest}}: dec_sa_ref(W.read_varint_bytes(rest), sps)

def decode_sign_action_req(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, WireSignActionReq>:
  dec_sa_sps(read_spends_res(W.read_count_bounded(c)))

def write_spend_items(+xs: +List<WireSpend>) -> Result<&2, &2, W.WireError, +List<U32>>:
  match xs:
    case Nil{}: Done{[]}
    case WireSpend{idx, sc, seq} <> t:
      W.cat4(Done{W.write_varint_u32(idx)}, W.write_varint_bytes(sc), Done{W.write_opt_varint_u32(seq)}, write_spend_items(t))

def write_spends_ok(lim_ok: Bool, uniq_ok: Bool, cnt: U32, xs: +List<WireSpend>) -> Result<&2, &2, W.WireError, +List<U32>>:
  match lim_ok uniq_ok:
    case False{} _: Fail{W.WireResourceLimit{}}
    case True{} False{}: Fail{W.WireDuplicateKey{}}
    case True{} True{}: W.cat2(Done{W.write_varint_u32(cnt)}, write_spend_items(xs))

def write_sign_options(mo: Maybe<&2, WireSignOptions>) -> Result<&2, &2, W.WireError, +List<U32>>:
  match mo:
    case None{}: Done{[0]}
    case Some{WireSignOptions{adb, rto, ns, sw}}:
      W.cat2(
        W.cat3(Done{[1]}, Done{W.write_opt_bool(adb)}, Done{W.write_opt_bool(rto)}),
        W.cat2(Done{W.write_opt_bool(ns)}, W.write_opt_fixed32_list(sw)))

def encode_sign_action_req(req: WireSignActionReq) -> Result<&2, &2, W.WireError, +List<U32>>:
  match req:
    case WireSignActionReq{+sps, ref, opts}:
      +cnt = U32.from_nat(List.length(&2, WireSpend, sps))
      W.cat3(write_spends_ok(W.u32_le_limit(cnt, W.max_wire_items()), spends_unique(sps), cnt, sps), W.write_varint_bytes(ref), write_sign_options(opts))

def dec_sar_3(r: Result<&2, &2, W.WireError, OutOptSwList>, txid: Maybe<&2, +List<U32>>, tx: Maybe<&2, +List<U32>>) -> Result<&2, &2, W.WireError, WireSignActionResp>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutOptSwList{sw, rest}}: eof_val(WireSignActionResp, W.require_eof(rest), WireSignActionResp{txid, tx, sw})

def dec_sar_2(r: Result<&2, &2, W.WireError, W.OutOptBytes>, txid: Maybe<&2, +List<U32>>) -> Result<&2, &2, W.WireError, WireSignActionResp>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBytes{tx, rest}}: dec_sar_3(read_opt_sw_list(rest), txid, tx)

def dec_sar_1(r: Result<&2, &2, W.WireError, W.OutOptBytes>) -> Result<&2, &2, W.WireError, WireSignActionResp>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBytes{txid, rest}}: dec_sar_2(read_opt_flagged_bytes(rest), txid)

def decode_sign_action_resp(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, WireSignActionResp>:
  dec_sar_1(read_opt_txid(c))

def encode_sign_action_resp(resp: WireSignActionResp) -> Result<&2, &2, W.WireError, +List<U32>>:
  match resp:
    case WireSignActionResp{txid, tx, sw}:
      W.cat3(write_opt_txid(txid), write_opt_flagged_bytes(tx), write_opt_sw_list(sw))

# --- Call 3: abortAction ---

def dec_abort_ref(r: Result<&2, &2, W.WireError, W.OutBytes>) -> Result<&2, &2, W.WireError, +List<U32>>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{ref, rest}}: eof_val(+List<U32>, W.require_eof(rest), ref)

def decode_abort_action_req(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, +List<U32>>:
  dec_abort_ref(W.read_varint_bytes(c))

def encode_abort_action_req(+ref: +List<U32>) -> Result<&2, &2, W.WireError, +List<U32>>:
  W.write_varint_bytes(ref)

# --- Call 4: listActions ---

def read_qmode_pick(is_neg1: Bool, is1: Bool, is2: Bool, any_is_1: Bool, rest: Cursor.Cursor) -> Result<&2, &2, W.WireError, OutOptQueryMode>:
  match is_neg1 is1 is2 any_is_1:
    case True{} _ _ _: Done{OutOptQueryMode{None{}, rest}}
    case False{} True{} _ True{}: Done{OutOptQueryMode{Some{QmAny{}}, rest}}
    case False{} True{} _ False{}: Done{OutOptQueryMode{Some{QmAll{}}, rest}}
    case False{} False{} True{} True{}: Done{OutOptQueryMode{Some{QmAll{}}, rest}}
    case False{} False{} True{} False{}: Done{OutOptQueryMode{Some{QmAny{}}, rest}}
    case False{} False{} False{} _: Fail{W.WireBadFlag{}}

def read_qmode_res(r: Result<&2, &2, W.WireError, W.OutU8>, any_is_1: Bool) -> Result<&2, &2, W.WireError, OutOptQueryMode>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutU8{+b, rest}}: read_qmode_pick(U32.is_eq(b, 255), U32.is_eq(b, 1), U32.is_eq(b, 2), any_is_1, rest)

def write_qmode(any_is_1: Bool, mq: Maybe<&2, WireQueryMode>) -> +List<U32>:
  match any_is_1 mq:
    case _ None{}: [255]
    case True{} Some{QmAny{}}: [1]
    case False{} Some{QmAny{}}: [2]
    case True{} Some{QmAll{}}: [2]
    case False{} Some{QmAll{}}: [1]

def dec_la_11(r: Result<&2, &2, W.WireError, W.OutOptBool>, lbs: +List<+List<U32>>, qm: Maybe<&2, WireQueryMode>, i1: Maybe<&2, Bool>, i2: Maybe<&2, Bool>, i3: Maybe<&2, Bool>, i4: Maybe<&2, Bool>, i5: Maybe<&2, Bool>, i6: Maybe<&2, Bool>, lim: Maybe<&2, U32>, off: Maybe<&2, U32>) -> Result<&2, &2, W.WireError, WireListActionsReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBool{seek, rest}}:
      eof_val(WireListActionsReq, W.require_eof(rest), WireListActionsReq{lbs, qm, i1, i2, i3, i4, i5, i6, lim, off, seek})

def dec_la_10(r: Result<&2, &2, W.WireError, W.OutOptU32>, lbs: +List<+List<U32>>, qm: Maybe<&2, WireQueryMode>, i1: Maybe<&2, Bool>, i2: Maybe<&2, Bool>, i3: Maybe<&2, Bool>, i4: Maybe<&2, Bool>, i5: Maybe<&2, Bool>, i6: Maybe<&2, Bool>, lim: Maybe<&2, U32>) -> Result<&2, &2, W.WireError, WireListActionsReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptU32{off, rest}}: dec_la_11(W.read_opt_bool(rest), lbs, qm, i1, i2, i3, i4, i5, i6, lim, off)

def dec_la_9(r: Result<&2, &2, W.WireError, W.OutOptU32>, lbs: +List<+List<U32>>, qm: Maybe<&2, WireQueryMode>, i1: Maybe<&2, Bool>, i2: Maybe<&2, Bool>, i3: Maybe<&2, Bool>, i4: Maybe<&2, Bool>, i5: Maybe<&2, Bool>, i6: Maybe<&2, Bool>) -> Result<&2, &2, W.WireError, WireListActionsReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptU32{lim, rest}}: dec_la_10(W.read_opt_varint_u32(rest), lbs, qm, i1, i2, i3, i4, i5, i6, lim)

def dec_la_8(r: Result<&2, &2, W.WireError, W.OutOptBool>, lbs: +List<+List<U32>>, qm: Maybe<&2, WireQueryMode>, i1: Maybe<&2, Bool>, i2: Maybe<&2, Bool>, i3: Maybe<&2, Bool>, i4: Maybe<&2, Bool>, i5: Maybe<&2, Bool>) -> Result<&2, &2, W.WireError, WireListActionsReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBool{i6, rest}}: dec_la_9(W.read_opt_varint_u32(rest), lbs, qm, i1, i2, i3, i4, i5, i6)

def dec_la_7(r: Result<&2, &2, W.WireError, W.OutOptBool>, lbs: +List<+List<U32>>, qm: Maybe<&2, WireQueryMode>, i1: Maybe<&2, Bool>, i2: Maybe<&2, Bool>, i3: Maybe<&2, Bool>, i4: Maybe<&2, Bool>) -> Result<&2, &2, W.WireError, WireListActionsReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBool{i5, rest}}: dec_la_8(W.read_opt_bool(rest), lbs, qm, i1, i2, i3, i4, i5)

def dec_la_6(r: Result<&2, &2, W.WireError, W.OutOptBool>, lbs: +List<+List<U32>>, qm: Maybe<&2, WireQueryMode>, i1: Maybe<&2, Bool>, i2: Maybe<&2, Bool>, i3: Maybe<&2, Bool>) -> Result<&2, &2, W.WireError, WireListActionsReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBool{i4, rest}}: dec_la_7(W.read_opt_bool(rest), lbs, qm, i1, i2, i3, i4)

def dec_la_5(r: Result<&2, &2, W.WireError, W.OutOptBool>, lbs: +List<+List<U32>>, qm: Maybe<&2, WireQueryMode>, i1: Maybe<&2, Bool>, i2: Maybe<&2, Bool>) -> Result<&2, &2, W.WireError, WireListActionsReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBool{i3, rest}}: dec_la_6(W.read_opt_bool(rest), lbs, qm, i1, i2, i3)

def dec_la_4(r: Result<&2, &2, W.WireError, W.OutOptBool>, lbs: +List<+List<U32>>, qm: Maybe<&2, WireQueryMode>, i1: Maybe<&2, Bool>) -> Result<&2, &2, W.WireError, WireListActionsReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBool{i2, rest}}: dec_la_5(W.read_opt_bool(rest), lbs, qm, i1, i2)

def dec_la_3(r: Result<&2, &2, W.WireError, W.OutOptBool>, lbs: +List<+List<U32>>, qm: Maybe<&2, WireQueryMode>) -> Result<&2, &2, W.WireError, WireListActionsReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBool{i1, rest}}: dec_la_4(W.read_opt_bool(rest), lbs, qm, i1)

def dec_la_2(r: Result<&2, &2, W.WireError, OutOptQueryMode>, lbs: +List<+List<U32>>) -> Result<&2, &2, W.WireError, WireListActionsReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutOptQueryMode{qm, rest}}: dec_la_3(W.read_opt_bool(rest), lbs, qm)

def dec_la_1(r: Result<&2, &2, W.WireError, W.OutBytesList>) -> Result<&2, &2, W.WireError, WireListActionsReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytesList{lbs, rest}}: dec_la_2(read_qmode_res(W.read_u8(rest), True{}), lbs)

def decode_list_actions_req(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, WireListActionsReq>:
  dec_la_1(W.read_utf8_list(c))

def encode_list_actions_req(req: WireListActionsReq) -> Result<&2, &2, W.WireError, +List<U32>>:
  match req:
    case WireListActionsReq{lbs, qm, i1, i2, i3, i4, i5, i6, lim, off, seek}:
      W.cat3(
        W.cat4(W.write_utf8_list(lbs), Done{write_qmode(True{}, qm)}, Done{W.write_opt_bool(i1)}, Done{W.write_opt_bool(i2)}),
        W.cat4(Done{W.write_opt_bool(i3)}, Done{W.write_opt_bool(i4)}, Done{W.write_opt_bool(i5)}, Done{W.write_opt_bool(i6)}),
        W.cat3(Done{W.write_opt_varint_u32(lim)}, Done{W.write_opt_varint_u32(off)}, Done{W.write_opt_bool(seek)}))

# listActions response
def action_status_code(st: Methods.ActionStatus) -> U32:
  match st:
    case Methods.ActionCompleted{}: 1
    case Methods.ActionUnprocessed{}: 2
    case Methods.ActionSending{}: 3
    case Methods.ActionUnproven{}: 4
    case Methods.ActionUnsigned{}: 5
    case Methods.ActionNoSend{}: 6
    case Methods.ActionNonFinal{}: 7
    case Methods.ActionFailed{}: 8

def action_status_from_b(b5: Bool, b6: Bool, b7: Bool, b8: Bool) -> Maybe<&2, Methods.ActionStatus>:
  match b5 b6 b7 b8:
    case True{} _ _ _: Some{Methods.ActionUnsigned{}}
    case _ True{} _ _: Some{Methods.ActionNoSend{}}
    case _ _ True{} _: Some{Methods.ActionNonFinal{}}
    case _ _ _ True{}: Some{Methods.ActionFailed{}}
    case _ _ _ _: None{}

def action_status_from_a(b1: Bool, b2: Bool, b3: Bool, b4: Bool, +c: U32) -> Maybe<&2, Methods.ActionStatus>:
  match b1 b2 b3 b4:
    case True{} _ _ _: Some{Methods.ActionCompleted{}}
    case _ True{} _ _: Some{Methods.ActionUnprocessed{}}
    case _ _ True{} _: Some{Methods.ActionSending{}}
    case _ _ _ True{}: Some{Methods.ActionUnproven{}}
    case _ _ _ _: action_status_from_b(U32.is_eq(c, 5), U32.is_eq(c, 6), U32.is_eq(c, 7), U32.is_eq(c, 8))

def action_status_from_byte(+c: U32) -> Maybe<&2, Methods.ActionStatus>:
  action_status_from_a(U32.is_eq(c, 1), U32.is_eq(c, 2), U32.is_eq(c, 3), U32.is_eq(c, 4), c)

def dec_ai_6(r: Result<&2, &2, W.WireError, W.OutU32>, op: W.WireOutpoint, sa: U64.U64, sls: Maybe<&2, +List<U32>>, us: Maybe<&2, +List<U32>>, desc: +List<U32>) -> Result<&2, &2, W.WireError, OutActionInput>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutU32{seq, rest}}: Done{OutActionInput{WireActionInput{op, sa, sls, us, desc, seq}, rest}}

def dec_ai_5(r: Result<&2, &2, W.WireError, W.OutBytes>, op: W.WireOutpoint, sa: U64.U64, sls: Maybe<&2, +List<U32>>, us: Maybe<&2, +List<U32>>) -> Result<&2, &2, W.WireError, OutActionInput>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{desc, rest}}: dec_ai_6(W.read_varint_u32(rest), op, sa, sls, us, desc)

def dec_ai_4(r: Result<&2, &2, W.WireError, W.OutOptBytes>, op: W.WireOutpoint, sa: U64.U64, sls: Maybe<&2, +List<U32>>) -> Result<&2, &2, W.WireError, OutActionInput>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBytes{us, rest}}: dec_ai_5(W.read_utf8(rest), op, sa, sls, us)

def dec_ai_3(r: Result<&2, &2, W.WireError, W.OutOptBytes>, op: W.WireOutpoint, sa: U64.U64) -> Result<&2, &2, W.WireError, OutActionInput>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBytes{sls, rest}}: dec_ai_4(W.read_opt_varint_bytes(rest), op, sa, sls)

def dec_ai_2(r: Result<&2, &2, W.WireError, W.OutU64>, op: W.WireOutpoint) -> Result<&2, &2, W.WireError, OutActionInput>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutU64{sa, rest}}: dec_ai_3(W.read_opt_varint_bytes(rest), op, sa)

def dec_ai_1(r: Result<&2, &2, W.WireError, W.OutOutpoint>) -> Result<&2, &2, W.WireError, OutActionInput>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOutpoint{op, rest}}: dec_ai_2(read_sats(rest), op)

def rev_ai_go(+xs: +List<WireActionInput>, acc: +List<WireActionInput>) -> +List<WireActionInput>:
  match xs:
    case Nil{}: acc
    case h <> t: rev_ai_go(t, h <> acc)

type AiLoopSt is Data:
  AiGo{c: Cursor.Cursor, acc: +List<WireActionInput>}
  AiErr{e: W.WireError}

def ai_step(r: Result<&2, &2, W.WireError, OutActionInput>, acc: +List<WireActionInput>) -> AiLoopSt:
  match r:
    case Fail{e}: AiErr{e}
    case Done{OutActionInput{item, rest}}: AiGo{rest, item <> acc}

def read_ai_loop(n: Nat, st: AiLoopSt) -> Result<&2, &2, W.WireError, OutOptActionInputs>:
  match n st:
    case _ AiErr{e}: Fail{e}
    case 0n AiGo{c, acc}: Done{OutOptActionInputs{Some{rev_ai_go(acc, [])}, c}}
    case 1n+p AiGo{c, acc}: read_ai_loop(p, ai_step(dec_ai_1(W.read_outpoint(c)), acc))

def read_opt_ai_res(r: Result<&2, &2, W.WireError, W.OutOptU32>) -> Result<&2, &2, W.WireError, OutOptActionInputs>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptU32{None{}, rest}}: Done{OutOptActionInputs{None{}, rest}}
    case Done{W.OutOptU32{Some{cnt}, rest}}: read_ai_loop(U32.to_nat(cnt), AiGo{rest, []})

def write_ai_item(inp: WireActionInput) -> Result<&2, &2, W.WireError, +List<U32>>:
  match inp:
    case WireActionInput{op, sa, sls, us, desc, seq}:
      W.cat2(
        W.cat3(W.write_outpoint(op), write_sats(sa), W.write_opt_varint_bytes(sls)),
        W.cat3(W.write_opt_varint_bytes(us), W.write_utf8(desc), Done{W.write_varint_u32(seq)}))

def write_ai_items(+xs: +List<WireActionInput>) -> Result<&2, &2, W.WireError, +List<U32>>:
  match xs:
    case Nil{}: Done{[]}
    case h <> t: W.cat2(write_ai_item(h), write_ai_items(t))

def write_opt_ai_list(mxs: Maybe<&2, +List<WireActionInput>>) -> Result<&2, &2, W.WireError, +List<U32>>:
  match mxs:
    case None{}: Done{W.write_varint_u64(W.varint_minus_one())}
    case Some{+xs}:
      +cnt = U32.from_nat(List.length(&2, WireActionInput, xs))
      W.write_list_header(W.u32_le_limit(cnt, W.max_wire_items()), cnt, write_ai_items(xs))

def dec_ao_8(r: Result<&2, &2, W.WireError, W.OutOptBytes>, oi: U32, sa: U64.U64, ls: Maybe<&2, +List<U32>>, sp: Bool, desc: +List<U32>, bk: Maybe<&2, +List<U32>>, tags: Maybe<&2, +List<+List<U32>>>) -> Result<&2, &2, W.WireError, OutActionOutput>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBytes{ci, rest}}: Done{OutActionOutput{WireActionOutput{oi, sa, ls, sp, desc, bk, tags, ci}, rest}}

def dec_ao_7(r: Result<&2, &2, W.WireError, W.OutOptBytesList>, oi: U32, sa: U64.U64, ls: Maybe<&2, +List<U32>>, sp: Bool, desc: +List<U32>, bk: Maybe<&2, +List<U32>>) -> Result<&2, &2, W.WireError, OutActionOutput>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBytesList{tags, rest}}: dec_ao_8(W.read_opt_utf8(rest), oi, sa, ls, sp, desc, bk, tags)

def dec_ao_6(r: Result<&2, &2, W.WireError, W.OutOptBytes>, oi: U32, sa: U64.U64, ls: Maybe<&2, +List<U32>>, sp: Bool, desc: +List<U32>) -> Result<&2, &2, W.WireError, OutActionOutput>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBytes{bk, rest}}: dec_ao_7(W.read_opt_utf8_list(rest), oi, sa, ls, sp, desc, bk)

def dec_ao_5(r: Result<&2, &2, W.WireError, W.OutBytes>, oi: U32, sa: U64.U64, ls: Maybe<&2, +List<U32>>, sp: Bool) -> Result<&2, &2, W.WireError, OutActionOutput>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{desc, rest}}: dec_ao_6(W.read_opt_utf8(rest), oi, sa, ls, sp, desc)

def dec_ao_4(r: Result<&2, &2, W.WireError, W.OutBool>, oi: U32, sa: U64.U64, ls: Maybe<&2, +List<U32>>) -> Result<&2, &2, W.WireError, OutActionOutput>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBool{sp, rest}}: dec_ao_5(W.read_utf8(rest), oi, sa, ls, sp)

def dec_ao_3(r: Result<&2, &2, W.WireError, W.OutOptBytes>, oi: U32, sa: U64.U64) -> Result<&2, &2, W.WireError, OutActionOutput>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBytes{ls, rest}}: dec_ao_4(W.read_bool(rest), oi, sa, ls)

def dec_ao_2(r: Result<&2, &2, W.WireError, W.OutU64>, oi: U32) -> Result<&2, &2, W.WireError, OutActionOutput>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutU64{sa, rest}}: dec_ao_3(W.read_opt_varint_bytes(rest), oi, sa)

def dec_ao_1(r: Result<&2, &2, W.WireError, W.OutU32>) -> Result<&2, &2, W.WireError, OutActionOutput>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutU32{oi, rest}}: dec_ao_2(read_sats(rest), oi)

def rev_ao_go(+xs: +List<WireActionOutput>, acc: +List<WireActionOutput>) -> +List<WireActionOutput>:
  match xs:
    case Nil{}: acc
    case h <> t: rev_ao_go(t, h <> acc)

type AoLoopSt is Data:
  AoGo{c: Cursor.Cursor, acc: +List<WireActionOutput>}
  AoErr{e: W.WireError}

def ao_step(r: Result<&2, &2, W.WireError, OutActionOutput>, acc: +List<WireActionOutput>) -> AoLoopSt:
  match r:
    case Fail{e}: AoErr{e}
    case Done{OutActionOutput{item, rest}}: AoGo{rest, item <> acc}

def read_ao_loop(n: Nat, st: AoLoopSt) -> Result<&2, &2, W.WireError, OutOptActionOutputs>:
  match n st:
    case _ AoErr{e}: Fail{e}
    case 0n AoGo{c, acc}: Done{OutOptActionOutputs{Some{rev_ao_go(acc, [])}, c}}
    case 1n+p AoGo{c, acc}: read_ao_loop(p, ao_step(dec_ao_1(W.read_varint_u32(c)), acc))

def read_opt_ao_res(r: Result<&2, &2, W.WireError, W.OutOptU32>) -> Result<&2, &2, W.WireError, OutOptActionOutputs>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptU32{None{}, rest}}: Done{OutOptActionOutputs{None{}, rest}}
    case Done{W.OutOptU32{Some{cnt}, rest}}: read_ao_loop(U32.to_nat(cnt), AoGo{rest, []})

def write_ao_item(out: WireActionOutput) -> Result<&2, &2, W.WireError, +List<U32>>:
  match out:
    case WireActionOutput{oi, sa, ls, sp, desc, bk, tags, ci}:
      W.cat2(
        W.cat4(Done{W.write_varint_u32(oi)}, write_sats(sa), W.write_opt_varint_bytes(ls), Done{W.write_bool(sp)}),
        W.cat4(W.write_utf8(desc), W.write_opt_utf8(bk), W.write_opt_utf8_list(tags), W.write_opt_utf8(ci)))

def write_ao_items(+xs: +List<WireActionOutput>) -> Result<&2, &2, W.WireError, +List<U32>>:
  match xs:
    case Nil{}: Done{[]}
    case h <> t: W.cat2(write_ao_item(h), write_ao_items(t))

def write_opt_ao_list(mxs: Maybe<&2, +List<WireActionOutput>>) -> Result<&2, &2, W.WireError, +List<U32>>:
  match mxs:
    case None{}: Done{W.write_varint_u64(W.varint_minus_one())}
    case Some{+xs}:
      +cnt = U32.from_nat(List.length(&2, WireActionOutput, xs))
      W.write_list_header(W.u32_le_limit(cnt, W.max_wire_items()), cnt, write_ao_items(xs))

def dec_ar_10(r: Result<&2, &2, W.WireError, OutOptActionOutputs>, txid: +List<U32>, sa: W.WireSignedSats, st: Methods.ActionStatus, outg: Bool, desc: +List<U32>, lbs: Maybe<&2, +List<+List<U32>>>, ver: U32, lt: U32, ins: Maybe<&2, +List<WireActionInput>>) -> Result<&2, &2, W.WireError, OutActionRow>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutOptActionOutputs{outs, rest}}: Done{OutActionRow{WireActionRow{txid, sa, st, outg, desc, lbs, ver, lt, ins, outs}, rest}}

def dec_ar_9(r: Result<&2, &2, W.WireError, OutOptActionInputs>, txid: +List<U32>, sa: W.WireSignedSats, st: Methods.ActionStatus, outg: Bool, desc: +List<U32>, lbs: Maybe<&2, +List<+List<U32>>>, ver: U32, lt: U32) -> Result<&2, &2, W.WireError, OutActionRow>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutOptActionInputs{ins, rest}}: dec_ar_10(read_opt_ao_res(W.read_opt_count_bounded(rest)), txid, sa, st, outg, desc, lbs, ver, lt, ins)

def dec_ar_8(r: Result<&2, &2, W.WireError, W.OutU32>, txid: +List<U32>, sa: W.WireSignedSats, st: Methods.ActionStatus, outg: Bool, desc: +List<U32>, lbs: Maybe<&2, +List<+List<U32>>>, ver: U32) -> Result<&2, &2, W.WireError, OutActionRow>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutU32{lt, rest}}: dec_ar_9(read_opt_ai_res(W.read_opt_count_bounded(rest)), txid, sa, st, outg, desc, lbs, ver, lt)

def dec_ar_7(r: Result<&2, &2, W.WireError, W.OutU32>, txid: +List<U32>, sa: W.WireSignedSats, st: Methods.ActionStatus, outg: Bool, desc: +List<U32>, lbs: Maybe<&2, +List<+List<U32>>>) -> Result<&2, &2, W.WireError, OutActionRow>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutU32{ver, rest}}: dec_ar_8(W.read_varint_u32(rest), txid, sa, st, outg, desc, lbs, ver)

def dec_ar_6(r: Result<&2, &2, W.WireError, W.OutOptBytesList>, txid: +List<U32>, sa: W.WireSignedSats, st: Methods.ActionStatus, outg: Bool, desc: +List<U32>) -> Result<&2, &2, W.WireError, OutActionRow>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBytesList{lbs, rest}}: dec_ar_7(W.read_varint_u32(rest), txid, sa, st, outg, desc, lbs)

def dec_ar_5(r: Result<&2, &2, W.WireError, W.OutBytes>, txid: +List<U32>, sa: W.WireSignedSats, st: Methods.ActionStatus, outg: Bool) -> Result<&2, &2, W.WireError, OutActionRow>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{desc, rest}}: dec_ar_6(W.read_opt_utf8_list(rest), txid, sa, st, outg, desc)

def dec_ar_4(r: Result<&2, &2, W.WireError, W.OutBool>, txid: +List<U32>, sa: W.WireSignedSats, st: Methods.ActionStatus) -> Result<&2, &2, W.WireError, OutActionRow>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBool{outg, rest}}: dec_ar_5(W.read_utf8(rest), txid, sa, st, outg)

def dec_ar_3_st(ms: Maybe<&2, Methods.ActionStatus>, rest: Cursor.Cursor, txid: +List<U32>, sa: W.WireSignedSats) -> Result<&2, &2, W.WireError, OutActionRow>:
  match ms:
    case None{}: Fail{W.WireBadFlag{}}
    case Some{st}: dec_ar_4(W.read_bool(rest), txid, sa, st)

def dec_ar_3(r: Result<&2, &2, W.WireError, W.OutU8>, txid: +List<U32>, sa: W.WireSignedSats) -> Result<&2, &2, W.WireError, OutActionRow>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutU8{b, rest}}: dec_ar_3_st(action_status_from_byte(b), rest, txid, sa)

def dec_ar_2(r: Result<&2, &2, W.WireError, W.OutSignedSats>, txid: +List<U32>) -> Result<&2, &2, W.WireError, OutActionRow>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutSignedSats{sa, rest}}: dec_ar_3(W.read_u8(rest), txid, sa)

def dec_ar_1(r: Result<&2, &2, W.WireError, W.OutBytes>) -> Result<&2, &2, W.WireError, OutActionRow>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{txid, rest}}: dec_ar_2(W.read_signed_sats(rest), txid)

def rev_ar_go(+xs: +List<WireActionRow>, acc: +List<WireActionRow>) -> +List<WireActionRow>:
  match xs:
    case Nil{}: acc
    case h <> t: rev_ar_go(t, h <> acc)

type ArLoopSt is Data:
  ArGo{c: Cursor.Cursor, acc: +List<WireActionRow>, count: U32}
  ArDone{acc: +List<WireActionRow>, count: U32}
  ArErr{e: W.WireError}

def ar_step_res(r: Result<&2, &2, W.WireError, OutActionRow>, acc: +List<WireActionRow>, count: U32) -> ArLoopSt:
  match r:
    case Fail{e}: ArErr{e}
    case Done{OutActionRow{row, rest}}: ArGo{rest, row <> acc, (count + 1 : U32)}

def ar_step_eof(c: Cursor.Cursor, acc: +List<WireActionRow>, count: U32) -> ArLoopSt:
  match c:
    case Cursor.Cursor{Nil{}}: ArDone{acc, count}
    case Cursor.Cursor{h <> t}: ar_step_res(dec_ar_1(W.read_fixed32(Cursor.Cursor{h <> t})), acc, count)

def ar_finish_ok(ok: Bool, total: U32, acc: +List<WireActionRow>) -> Result<&2, &2, W.WireError, WireListActionsResp>:
  match ok:
    case True{}: Done{WireListActionsResp{total, rev_ar_go(acc, [])}}
    case False{}: Fail{W.WireBadCount{}}

def ar_resp_loop(fuel: Nat, +total: U32, st: ArLoopSt) -> Result<&2, &2, W.WireError, WireListActionsResp>:
  match fuel st:
    case _ ArErr{e}: Fail{e}
    case _ ArDone{acc, count}: ar_finish_ok(W.u32_le_limit(count, total), total, acc)
    case 0n ArGo{_, _, _}: Fail{W.WireResourceLimit{}}
    case 1n+p ArGo{c, acc, count}: ar_resp_loop(p, total, ar_step_eof(c, acc, count))

def dec_lar_total(r: Result<&2, &2, W.WireError, W.OutU32>) -> Result<&2, &2, W.WireError, WireListActionsResp>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutU32{total, rest}}: ar_resp_loop(U32.to_nat((W.max_wire_items() + 1 : U32)), total, ArGo{rest, [], 0})

def decode_list_actions_resp(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, WireListActionsResp>:
  dec_lar_total(W.read_varint_u32(c))

def write_ar_item(row: WireActionRow) -> Result<&2, &2, W.WireError, +List<U32>>:
  match row:
    case WireActionRow{txid, sa, st, outg, desc, lbs, ver, lt, ins, outs}:
      W.cat3(
        W.cat4(W.write_fixed32(txid), W.write_signed_sats(sa), Done{[action_status_code(st)]}, Done{W.write_bool(outg)}),
        W.cat4(W.write_utf8(desc), W.write_opt_utf8_list(lbs), Done{W.write_varint_u32(ver)}, Done{W.write_varint_u32(lt)}),
        W.cat2(write_opt_ai_list(ins), write_opt_ao_list(outs)))

def write_ar_items(+xs: +List<WireActionRow>) -> Result<&2, &2, W.WireError, +List<U32>>:
  match xs:
    case Nil{}: Done{[]}
    case h <> t: W.cat2(write_ar_item(h), write_ar_items(t))

def encode_lar_ok(ok: Bool, total: U32, xs: +List<WireActionRow>) -> Result<&2, &2, W.WireError, +List<U32>>:
  match ok:
    case False{}: Fail{W.WireBadCount{}}
    case True{}: W.cat2(Done{W.write_varint_u32(total)}, write_ar_items(xs))

def encode_list_actions_resp(resp: WireListActionsResp) -> Result<&2, &2, W.WireError, +List<U32>>:
  match resp:
    case WireListActionsResp{+total, +xs}:
      +cnt = U32.from_nat(List.length(&2, WireActionRow, xs))
      encode_lar_ok(W.u32_le_limit(cnt, total) && W.u32_le_limit(cnt, W.max_wire_items()), total, xs)

# --- Call 5: internalizeAction ---

def dec_io_wp_suf(r: Result<&2, &2, W.WireError, W.OutBytes>, oi: U32, sk: +List<U32>, pref: +List<U32>) -> Result<&2, &2, W.WireError, OutInternalizeOutput>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{suf, rest}}: Done{OutInternalizeOutput{WireInternalizeOutput{oi, IntWalletPayment{sk, pref, suf}}, rest}}

def dec_io_wp_pref(r: Result<&2, &2, W.WireError, W.OutBytes>, oi: U32, sk: +List<U32>) -> Result<&2, &2, W.WireError, OutInternalizeOutput>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{pref, rest}}: dec_io_wp_suf(W.read_varint_bytes(rest), oi, sk, pref)

def dec_io_wp_sk(r: Result<&2, &2, W.WireError, W.OutBytes>, oi: U32) -> Result<&2, &2, W.WireError, OutInternalizeOutput>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{sk, rest}}: dec_io_wp_pref(W.read_varint_bytes(rest), oi, sk)

def dec_io_bi_tags(r: Result<&2, &2, W.WireError, W.OutOptBytesList>, oi: U32, bk: +List<U32>, ci: Maybe<&2, +List<U32>>) -> Result<&2, &2, W.WireError, OutInternalizeOutput>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBytesList{tags, rest}}: Done{OutInternalizeOutput{WireInternalizeOutput{oi, IntBasketInsertion{bk, ci, tags}}, rest}}

def dec_io_bi_ci(r: Result<&2, &2, W.WireError, W.OutOptBytes>, oi: U32, bk: +List<U32>) -> Result<&2, &2, W.WireError, OutInternalizeOutput>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBytes{ci, rest}}: dec_io_bi_tags(W.read_opt_utf8_list(rest), oi, bk, ci)

def dec_io_bi_bk(r: Result<&2, &2, W.WireError, W.OutBytes>, oi: U32) -> Result<&2, &2, W.WireError, OutInternalizeOutput>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{bk, rest}}: dec_io_bi_ci(W.read_opt_utf8(rest), oi, bk)

def dec_io_proto_pick(is1: Bool, is2: Bool, rest: Cursor.Cursor, oi: U32) -> Result<&2, &2, W.WireError, OutInternalizeOutput>:
  match is1 is2:
    case True{} _: dec_io_wp_sk(W.read_pubkey33(rest), oi)
    case False{} True{}: dec_io_bi_bk(W.read_utf8(rest), oi)
    case False{} False{}: Fail{W.WireBadFlag{}}

def dec_io_proto(r: Result<&2, &2, W.WireError, W.OutU8>, oi: U32) -> Result<&2, &2, W.WireError, OutInternalizeOutput>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutU8{+p, rest}}: dec_io_proto_pick(U32.is_eq(p, 1), U32.is_eq(p, 2), rest, oi)

def dec_io_oi(r: Result<&2, &2, W.WireError, W.OutU32>) -> Result<&2, &2, W.WireError, OutInternalizeOutput>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutU32{oi, rest}}: dec_io_proto(W.read_u8(rest), oi)

def rev_io_go(+xs: +List<WireInternalizeOutput>, acc: +List<WireInternalizeOutput>) -> +List<WireInternalizeOutput>:
  match xs:
    case Nil{}: acc
    case h <> t: rev_io_go(t, h <> acc)

type IoLoopSt is Data:
  IoGo{c: Cursor.Cursor, acc: +List<WireInternalizeOutput>}
  IoErr{e: W.WireError}

def io_step(r: Result<&2, &2, W.WireError, OutInternalizeOutput>, acc: +List<WireInternalizeOutput>) -> IoLoopSt:
  match r:
    case Fail{e}: IoErr{e}
    case Done{OutInternalizeOutput{item, rest}}: IoGo{rest, item <> acc}

def read_io_loop(n: Nat, st: IoLoopSt) -> Result<&2, &2, W.WireError, OutInternalizeOutputList>:
  match n st:
    case _ IoErr{e}: Fail{e}
    case 0n IoGo{c, acc}: Done{OutInternalizeOutputList{rev_io_go(acc, []), c}}
    case 1n+p IoGo{c, acc}: read_io_loop(p, io_step(dec_io_oi(W.read_varint_u32(c)), acc))

def read_io_list_res(r: Result<&2, &2, W.WireError, W.OutU32>) -> Result<&2, &2, W.WireError, OutInternalizeOutputList>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutU32{cnt, rest}}: read_io_loop(U32.to_nat(cnt), IoGo{rest, []})

def dec_ia_5(r: Result<&2, &2, W.WireError, W.OutOptBool>, tx: +List<U32>, outs: +List<WireInternalizeOutput>, lbs: Maybe<&2, +List<+List<U32>>>, desc: +List<U32>) -> Result<&2, &2, W.WireError, WireInternalizeReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBool{seek, rest}}: eof_val(WireInternalizeReq, W.require_eof(rest), WireInternalizeReq{tx, outs, lbs, desc, seek})

def dec_ia_4(r: Result<&2, &2, W.WireError, W.OutBytes>, tx: +List<U32>, outs: +List<WireInternalizeOutput>, lbs: Maybe<&2, +List<+List<U32>>>) -> Result<&2, &2, W.WireError, WireInternalizeReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{desc, rest}}: dec_ia_5(W.read_opt_bool(rest), tx, outs, lbs, desc)

def dec_ia_3(r: Result<&2, &2, W.WireError, W.OutOptBytesList>, tx: +List<U32>, outs: +List<WireInternalizeOutput>) -> Result<&2, &2, W.WireError, WireInternalizeReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBytesList{lbs, rest}}: dec_ia_4(W.read_utf8(rest), tx, outs, lbs)

def dec_ia_2(r: Result<&2, &2, W.WireError, OutInternalizeOutputList>, tx: +List<U32>) -> Result<&2, &2, W.WireError, WireInternalizeReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutInternalizeOutputList{outs, rest}}: dec_ia_3(W.read_opt_utf8_list(rest), tx, outs)

def dec_ia_1(r: Result<&2, &2, W.WireError, W.OutBytes>) -> Result<&2, &2, W.WireError, WireInternalizeReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{tx, rest}}: dec_ia_2(read_io_list_res(W.read_count_bounded(rest)), tx)

def decode_internalize_req(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, WireInternalizeReq>:
  dec_ia_1(W.read_varint_bytes(c))

def write_io_proto(p: WireInternalizeProto) -> Result<&2, &2, W.WireError, +List<U32>>:
  match p:
    case IntWalletPayment{sk, pref, suf}:
      W.cat4(Done{[1]}, W.write_pubkey33(sk), W.write_varint_bytes(pref), W.write_varint_bytes(suf))
    case IntBasketInsertion{bk, ci, tags}:
      W.cat4(Done{[2]}, W.write_utf8(bk), W.write_opt_utf8(ci), W.write_opt_utf8_list(tags))

def write_io_items(+xs: +List<WireInternalizeOutput>) -> Result<&2, &2, W.WireError, +List<U32>>:
  match xs:
    case Nil{}: Done{[]}
    case WireInternalizeOutput{oi, p} <> t:
      W.cat3(Done{W.write_varint_u32(oi)}, write_io_proto(p), write_io_items(t))

def write_io_list(+xs: +List<WireInternalizeOutput>) -> Result<&2, &2, W.WireError, +List<U32>>:
  +cnt = U32.from_nat(List.length(&2, WireInternalizeOutput, xs))
  W.write_list_header(W.u32_le_limit(cnt, W.max_wire_items()), cnt, write_io_items(xs))

def encode_internalize_req(req: WireInternalizeReq) -> Result<&2, &2, W.WireError, +List<U32>>:
  match req:
    case WireInternalizeReq{tx, outs, lbs, desc, seek}:
      W.cat2(
        W.cat3(W.write_varint_bytes(tx), write_io_list(outs), W.write_opt_utf8_list(lbs)),
        W.cat2(W.write_utf8(desc), Done{W.write_opt_bool(seek)}))

# --- Call 6: listOutputs (legacy, extension-1 spendable, BRC-112 balance, signed offset) ---

def read_oinc_pick(is_neg1: Bool, is1: Bool, is2: Bool, rest: Cursor.Cursor) -> Result<&2, &2, W.WireError, OutOptOutputInclude>:
  match is_neg1 is1 is2:
    case True{} _ _: Done{OutOptOutputInclude{None{}, rest}}
    case False{} True{} _: Done{OutOptOutputInclude{Some{IncLockingScripts{}}, rest}}
    case False{} False{} True{}: Done{OutOptOutputInclude{Some{IncEntireTransactions{}}, rest}}
    case False{} False{} False{}: Fail{W.WireBadFlag{}}

def read_oinc_res(r: Result<&2, &2, W.WireError, W.OutU8>) -> Result<&2, &2, W.WireError, OutOptOutputInclude>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutU8{+b, rest}}: read_oinc_pick(U32.is_eq(b, 255), U32.is_eq(b, 1), U32.is_eq(b, 2), rest)

def write_oinc(mo: Maybe<&2, WireOutputInclude>) -> +List<U32>:
  match mo:
    case None{}: [255]
    case Some{IncLockingScripts{}}: [1]
    case Some{IncEntireTransactions{}}: [2]

def dec_lo_ext_byte(is1: Bool, rest: Cursor.Cursor, bk: +List<U32>, tags: Maybe<&2, +List<+List<U32>>>, tqm: Maybe<&2, WireQueryMode>, inc: Maybe<&2, WireOutputInclude>, ici: Maybe<&2, Bool>, it: Maybe<&2, Bool>, il: Maybe<&2, Bool>, lim: Maybe<&2, U32>, off: W.WireSignedOffset, seek: Maybe<&2, Bool>) -> Result<&2, &2, W.WireError, WireListOutputsReq>:
  match is1:
    case False{}: Fail{W.WireBadFlag{}}
    case True{}: eof_val(WireListOutputsReq, W.require_eof(rest), WireListOutputsReq{bk, tags, tqm, inc, ici, it, il, lim, off, seek, True{}})

def dec_lo_ext_u8(r: Result<&2, &2, W.WireError, W.OutU8>, bk: +List<U32>, tags: Maybe<&2, +List<+List<U32>>>, tqm: Maybe<&2, WireQueryMode>, inc: Maybe<&2, WireOutputInclude>, ici: Maybe<&2, Bool>, it: Maybe<&2, Bool>, il: Maybe<&2, Bool>, lim: Maybe<&2, U32>, off: W.WireSignedOffset, seek: Maybe<&2, Bool>) -> Result<&2, &2, W.WireError, WireListOutputsReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutU8{b, rest}}: dec_lo_ext_byte(U32.is_eq(b, 1), rest, bk, tags, tqm, inc, ici, it, il, lim, off, seek)

def dec_lo_ext(c: Cursor.Cursor, bk: +List<U32>, tags: Maybe<&2, +List<+List<U32>>>, tqm: Maybe<&2, WireQueryMode>, inc: Maybe<&2, WireOutputInclude>, ici: Maybe<&2, Bool>, it: Maybe<&2, Bool>, il: Maybe<&2, Bool>, lim: Maybe<&2, U32>, off: W.WireSignedOffset, seek: Maybe<&2, Bool>) -> Result<&2, &2, W.WireError, WireListOutputsReq>:
  match c:
    case Cursor.Cursor{Nil{}}: Done{WireListOutputsReq{bk, tags, tqm, inc, ici, it, il, lim, off, seek, False{}}}
    case Cursor.Cursor{h <> t}: dec_lo_ext_u8(W.read_u8(Cursor.Cursor{h <> t}), bk, tags, tqm, inc, ici, it, il, lim, off, seek)

def dec_lo_10(r: Result<&2, &2, W.WireError, W.OutOptBool>, bk: +List<U32>, tags: Maybe<&2, +List<+List<U32>>>, tqm: Maybe<&2, WireQueryMode>, inc: Maybe<&2, WireOutputInclude>, ici: Maybe<&2, Bool>, it: Maybe<&2, Bool>, il: Maybe<&2, Bool>, lim: Maybe<&2, U32>, off: W.WireSignedOffset) -> Result<&2, &2, W.WireError, WireListOutputsReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBool{seek, rest}}: dec_lo_ext(rest, bk, tags, tqm, inc, ici, it, il, lim, off, seek)

def dec_lo_9(r: Result<&2, &2, W.WireError, W.OutSignedOffset>, bk: +List<U32>, tags: Maybe<&2, +List<+List<U32>>>, tqm: Maybe<&2, WireQueryMode>, inc: Maybe<&2, WireOutputInclude>, ici: Maybe<&2, Bool>, it: Maybe<&2, Bool>, il: Maybe<&2, Bool>, lim: Maybe<&2, U32>) -> Result<&2, &2, W.WireError, WireListOutputsReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutSignedOffset{off, rest}}: dec_lo_10(W.read_opt_bool(rest), bk, tags, tqm, inc, ici, it, il, lim, off)

def dec_lo_8(r: Result<&2, &2, W.WireError, W.OutOptU32>, bk: +List<U32>, tags: Maybe<&2, +List<+List<U32>>>, tqm: Maybe<&2, WireQueryMode>, inc: Maybe<&2, WireOutputInclude>, ici: Maybe<&2, Bool>, it: Maybe<&2, Bool>, il: Maybe<&2, Bool>) -> Result<&2, &2, W.WireError, WireListOutputsReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptU32{lim, rest}}: dec_lo_9(W.read_signed_offset(rest), bk, tags, tqm, inc, ici, it, il, lim)

def dec_lo_7(r: Result<&2, &2, W.WireError, W.OutOptBool>, bk: +List<U32>, tags: Maybe<&2, +List<+List<U32>>>, tqm: Maybe<&2, WireQueryMode>, inc: Maybe<&2, WireOutputInclude>, ici: Maybe<&2, Bool>, it: Maybe<&2, Bool>) -> Result<&2, &2, W.WireError, WireListOutputsReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBool{il, rest}}: dec_lo_8(W.read_opt_varint_u32(rest), bk, tags, tqm, inc, ici, it, il)

def dec_lo_6(r: Result<&2, &2, W.WireError, W.OutOptBool>, bk: +List<U32>, tags: Maybe<&2, +List<+List<U32>>>, tqm: Maybe<&2, WireQueryMode>, inc: Maybe<&2, WireOutputInclude>, ici: Maybe<&2, Bool>) -> Result<&2, &2, W.WireError, WireListOutputsReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBool{it, rest}}: dec_lo_7(W.read_opt_bool(rest), bk, tags, tqm, inc, ici, it)

def dec_lo_5(r: Result<&2, &2, W.WireError, W.OutOptBool>, bk: +List<U32>, tags: Maybe<&2, +List<+List<U32>>>, tqm: Maybe<&2, WireQueryMode>, inc: Maybe<&2, WireOutputInclude>) -> Result<&2, &2, W.WireError, WireListOutputsReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBool{ici, rest}}: dec_lo_6(W.read_opt_bool(rest), bk, tags, tqm, inc, ici)

def dec_lo_4(r: Result<&2, &2, W.WireError, OutOptOutputInclude>, bk: +List<U32>, tags: Maybe<&2, +List<+List<U32>>>, tqm: Maybe<&2, WireQueryMode>) -> Result<&2, &2, W.WireError, WireListOutputsReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutOptOutputInclude{inc, rest}}: dec_lo_5(W.read_opt_bool(rest), bk, tags, tqm, inc)

def dec_lo_3(r: Result<&2, &2, W.WireError, OutOptQueryMode>, bk: +List<U32>, tags: Maybe<&2, +List<+List<U32>>>) -> Result<&2, &2, W.WireError, WireListOutputsReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutOptQueryMode{tqm, rest}}: dec_lo_4(read_oinc_res(W.read_u8(rest)), bk, tags, tqm)

def dec_lo_2(r: Result<&2, &2, W.WireError, W.OutOptBytesList>, bk: +List<U32>) -> Result<&2, &2, W.WireError, WireListOutputsReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBytesList{tags, rest}}: dec_lo_3(read_qmode_res(W.read_u8(rest), False{}), bk, tags)

def dec_lo_1(r: Result<&2, &2, W.WireError, W.OutBytes>) -> Result<&2, &2, W.WireError, WireListOutputsReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{bk, rest}}: dec_lo_2(W.read_opt_utf8_list(rest), bk)

def decode_list_outputs_req(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, WireListOutputsReq>:
  dec_lo_1(W.read_utf8(c))

def ext_spendable_tail(ext: Bool) -> +List<U32>:
  match ext:
    case False{}: []
    case True{}: [1]

def encode_list_outputs_req(req: WireListOutputsReq) -> Result<&2, &2, W.WireError, +List<U32>>:
  match req:
    case WireListOutputsReq{bk, tags, tqm, inc, ici, it, il, lim, off, seek, ext}:
      W.cat3(
        W.cat4(W.write_utf8(bk), W.write_opt_utf8_list(tags), Done{write_qmode(False{}, tqm)}, Done{write_oinc(inc)}),
        W.cat4(Done{W.write_opt_bool(ici)}, Done{W.write_opt_bool(it)}, Done{W.write_opt_bool(il)}, Done{W.write_opt_varint_u32(lim)}),
        W.cat3(Done{W.write_signed_offset(off)}, Done{W.write_opt_bool(seek)}, Done{ext_spendable_tail(ext)}))

# listOutputs response (explicit legacy vs ext-1 spendable & balance modes)
def dec_or_7(r: Result<&2, &2, W.WireError, W.OutOptBytesList>, op: W.WireOutpoint, sa: U64.U64, ls: Maybe<&2, +List<U32>>, sp: Bool, ci: Maybe<&2, +List<U32>>, tags: Maybe<&2, +List<+List<U32>>>) -> Result<&2, &2, W.WireError, OutOutputRow>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBytesList{lbs, rest}}: Done{OutOutputRow{WireOutputRow{op, sa, ls, sp, ci, tags, lbs}, rest}}

def dec_or_6(r: Result<&2, &2, W.WireError, W.OutOptBytesList>, op: W.WireOutpoint, sa: U64.U64, ls: Maybe<&2, +List<U32>>, sp: Bool, ci: Maybe<&2, +List<U32>>) -> Result<&2, &2, W.WireError, OutOutputRow>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBytesList{tags, rest}}: dec_or_7(W.read_opt_utf8_list(rest), op, sa, ls, sp, ci, tags)

def dec_or_5(r: Result<&2, &2, W.WireError, W.OutOptBytes>, op: W.WireOutpoint, sa: U64.U64, ls: Maybe<&2, +List<U32>>, sp: Bool) -> Result<&2, &2, W.WireError, OutOutputRow>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBytes{ci, rest}}: dec_or_6(W.read_opt_utf8_list(rest), op, sa, ls, sp, ci)

def dec_or_sp_res(r: Result<&2, &2, W.WireError, W.OutBool>, op: W.WireOutpoint, sa: U64.U64, ls: Maybe<&2, +List<U32>>) -> Result<&2, &2, W.WireError, OutOutputRow>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBool{sp, rest}}: dec_or_5(W.read_opt_utf8(rest), op, sa, ls, sp)

def dec_or_4(ext: Bool, rest: Cursor.Cursor, op: W.WireOutpoint, sa: U64.U64, ls: Maybe<&2, +List<U32>>) -> Result<&2, &2, W.WireError, OutOutputRow>:
  match ext:
    case False{}: dec_or_5(W.read_opt_utf8(rest), op, sa, ls, True{})
    case True{}: dec_or_sp_res(W.read_bool(rest), op, sa, ls)

def dec_or_3(r: Result<&2, &2, W.WireError, W.OutOptBytes>, ext: Bool, op: W.WireOutpoint, sa: U64.U64) -> Result<&2, &2, W.WireError, OutOutputRow>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBytes{ls, rest}}: dec_or_4(ext, rest, op, sa, ls)

def dec_or_2(r: Result<&2, &2, W.WireError, W.OutU64>, ext: Bool, op: W.WireOutpoint) -> Result<&2, &2, W.WireError, OutOutputRow>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutU64{sa, rest}}: dec_or_3(W.read_opt_varint_bytes(rest), ext, op, sa)

def dec_or_1(r: Result<&2, &2, W.WireError, W.OutOutpoint>, ext: Bool) -> Result<&2, &2, W.WireError, OutOutputRow>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOutpoint{op, rest}}: dec_or_2(read_sats(rest), ext, op)

def rev_or_go(+xs: +List<WireOutputRow>, acc: +List<WireOutputRow>) -> +List<WireOutputRow>:
  match xs:
    case Nil{}: acc
    case h <> t: rev_or_go(t, h <> acc)

type OrLoopSt is Data:
  OrGo{c: Cursor.Cursor, acc: +List<WireOutputRow>, count: U32}
  OrDone{acc: +List<WireOutputRow>, count: U32}
  OrErr{e: W.WireError}

def or_step_res(r: Result<&2, &2, W.WireError, OutOutputRow>, acc: +List<WireOutputRow>, count: U32) -> OrLoopSt:
  match r:
    case Fail{e}: OrErr{e}
    case Done{OutOutputRow{row, rest}}: OrGo{rest, row <> acc, (count + 1 : U32)}

def or_step_eof(ext: Bool, c: Cursor.Cursor, acc: +List<WireOutputRow>, count: U32) -> OrLoopSt:
  match c:
    case Cursor.Cursor{Nil{}}: OrDone{acc, count}
    case Cursor.Cursor{h <> t}: or_step_res(dec_or_1(W.read_outpoint(Cursor.Cursor{h <> t}), ext), acc, count)

def or_finish_ok(ok: Bool, total: U64.U64, beef: Maybe<&2, +List<U32>>, acc: +List<WireOutputRow>) -> Result<&2, &2, W.WireError, WireListOutputsResp>:
  match ok:
    case True{}: Done{WireListOutputsResp{total, beef, rev_or_go(acc, [])}}
    case False{}: Fail{W.WireBadCount{}}

def or_resp_loop(fuel: Nat, +ext: Bool, +total: U64.U64, beef: Maybe<&2, +List<U32>>, st: OrLoopSt) -> Result<&2, &2, W.WireError, WireListOutputsResp>:
  match fuel st:
    case _ OrErr{e}: Fail{e}
    case _ OrDone{acc, count}:
      or_finish_ok(Common.u64_le(U64.U64{count, 0}, total), total, beef, acc)
    case 0n OrGo{_, _, _}: Fail{W.WireResourceLimit{}}
    case 1n+p OrGo{c, acc, count}: or_resp_loop(p, ext, total, beef, or_step_eof(ext, c, acc, count))

def dec_lor_beef_bal(beef: Maybe<&2, +List<U32>>, rest: Cursor.Cursor, total: U64.U64) -> Result<&2, &2, W.WireError, WireListOutputsResp>:
  match beef:
    case Some{_}: Fail{W.WireInvalidValue{}}
    case None{}: eof_val(WireListOutputsResp, W.require_eof(rest), WireListOutputsResp{total, None{}, []})

def dec_lor_beef_res(r: Result<&2, &2, W.WireError, W.OutOptBytes>, ext: Bool, is_bal: Bool, total: U64.U64) -> Result<&2, &2, W.WireError, WireListOutputsResp>:
  match r is_bal:
    case Fail{e} _: Fail{e}
    case Done{W.OutOptBytes{beef, rest}} True{}: dec_lor_beef_bal(beef, rest, total)
    case Done{W.OutOptBytes{beef, rest}} False{}:
      or_resp_loop(U32.to_nat((W.max_wire_items() + 1 : U32)), ext, total, beef, OrGo{rest, [], 0})

def dec_lor_total_check(ok: Bool, total: U64.U64, rest: Cursor.Cursor, ext: Bool, is_bal: Bool) -> Result<&2, &2, W.WireError, WireListOutputsResp>:
  match ok:
    case False{}: Fail{W.WireBadCount{}}
    case True{}: dec_lor_beef_res(W.read_opt_varint_bytes(rest), ext, is_bal, total)

def dec_lor_total_res(r: Result<&2, &2, W.WireError, W.OutU64>, ext: Bool, +is_bal: Bool) -> Result<&2, &2, W.WireError, WireListOutputsResp>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutU64{+total, rest}}:
      match total:
        case U64.U64{lo, +hi}:
          dec_lor_total_check(is_bal || U32.is_eq(hi, 0), U64.U64{lo, hi}, rest, ext, is_bal)

def dec_lor_ack_check(is_neg1: Bool, rest: Cursor.Cursor, is_bal: Bool) -> Result<&2, &2, W.WireError, WireListOutputsResp>:
  match is_neg1:
    case False{}: Fail{W.WireBadFlag{}}
    case True{}: dec_lor_total_res(W.read_varint_u64(rest), True{}, is_bal)

def dec_lor_ack_res(r: Result<&2, &2, W.WireError, W.OutU64>, is_bal: Bool) -> Result<&2, &2, W.WireError, WireListOutputsResp>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutU64{v, rest}}: dec_lor_ack_check(Common.u64_eq(v, W.varint_minus_one()), rest, is_bal)

def decode_list_outputs_resp(ext_spendable: Bool, is_balance: Bool, c: Cursor.Cursor) -> Result<&2, &2, W.WireError, WireListOutputsResp>:
  match ext_spendable:
    case True{}: dec_lor_ack_res(W.read_varint_u64(c), is_balance)
    case False{}: dec_lor_total_res(W.read_varint_u64(c), False{}, is_balance)

def write_or_spendable(ext: Bool, sp: Bool) -> Result<&2, &2, W.WireError, +List<U32>>:
  match ext sp:
    case True{} _: Done{W.write_bool(sp)}
    case False{} True{}: Done{[]}
    case False{} False{}: Fail{W.WireAmbiguousEncoding{}}

def write_or_item(ext: Bool, row: WireOutputRow) -> Result<&2, &2, W.WireError, +List<U32>>:
  match row:
    case WireOutputRow{op, sa, ls, sp, ci, tags, lbs}:
      W.cat2(
        W.cat4(W.write_outpoint(op), write_sats(sa), W.write_opt_varint_bytes(ls), write_or_spendable(ext, sp)),
        W.cat3(W.write_opt_utf8(ci), W.write_opt_utf8_list(tags), W.write_opt_utf8_list(lbs)))

def write_or_items(+ext: Bool, +xs: +List<WireOutputRow>) -> Result<&2, &2, W.WireError, +List<U32>>:
  match xs:
    case Nil{}: Done{[]}
    case h <> t: W.cat2(write_or_item(ext, h), write_or_items(ext, t))

def ext_ack_prefix(ext: Bool) -> +List<U32>:
  match ext:
    case False{}: []
    case True{}: W.write_varint_u64(W.varint_minus_one())

def encode_lor_bal_check(is_none: Bool, is_empty: Bool, ext: Bool, +total: U64.U64) -> Result<&2, &2, W.WireError, +List<U32>>:
  match is_none is_empty:
    case True{} True{}:
      W.cat3(Done{ext_ack_prefix(ext)}, Done{W.write_varint_u64(total)}, Done{W.write_varint_u64(W.varint_minus_one())})
    case _ _: Fail{W.WireInvalidValue{}}

def is_none_bytes(m: Maybe<&2, +List<U32>>) -> Bool:
  match m:
    case None{}: True{}
    case Some{_}: False{}

def encode_lor_std_ok(ok: Bool, +ext: Bool, +total: U64.U64, beef: Maybe<&2, +List<U32>>, xs: +List<WireOutputRow>) -> Result<&2, &2, W.WireError, +List<U32>>:
  match ok:
    case False{}: Fail{W.WireBadCount{}}
    case True{}:
      W.cat4(Done{ext_ack_prefix(ext)}, Done{W.write_varint_u64(total)}, W.write_opt_varint_bytes(beef), write_or_items(ext, xs))

def encode_lor_std(ext: Bool, +total: U64.U64, beef: Maybe<&2, +List<U32>>, +xs: +List<WireOutputRow>) -> Result<&2, &2, W.WireError, +List<U32>>:
  match total:
    case U64.U64{lo, +hi}:
      +cnt = U32.from_nat(List.length(&2, WireOutputRow, xs))
      encode_lor_std_ok(
        U32.is_eq(hi, 0) && W.u32_le_limit(cnt, lo) && W.u32_le_limit(cnt, W.max_wire_items()),
        ext, U64.U64{lo, hi}, beef, xs)

def encode_list_outputs_resp(ext_spendable: Bool, is_balance: Bool, resp: WireListOutputsResp) -> Result<&2, &2, W.WireError, +List<U32>>:
  match is_balance resp:
    case True{} WireListOutputsResp{total, beef, xs}:
      encode_lor_bal_check(is_none_bytes(beef), U32.is_eq(U32.from_nat(List.length(&2, WireOutputRow, xs)), 0), ext_spendable, total)
    case False{} WireListOutputsResp{total, beef, xs}:
      encode_lor_std(ext_spendable, total, beef, xs)

# --- Call 7: relinquishOutput ---

def dec_ro_op(r: Result<&2, &2, W.WireError, W.OutOutpoint>, bk: +List<U32>) -> Result<&2, &2, W.WireError, WireRelinquishOutputReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOutpoint{op, rest}}: eof_val(WireRelinquishOutputReq, W.require_eof(rest), WireRelinquishOutputReq{bk, op})

def dec_ro_bk(r: Result<&2, &2, W.WireError, W.OutBytes>) -> Result<&2, &2, W.WireError, WireRelinquishOutputReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{bk, rest}}: dec_ro_op(W.read_outpoint(rest), bk)

def decode_relinquish_output_req(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, WireRelinquishOutputReq>:
  dec_ro_bk(W.read_utf8(c))

def encode_relinquish_output_req(req: WireRelinquishOutputReq) -> Result<&2, &2, W.WireError, +List<U32>>:
  match req:
    case WireRelinquishOutputReq{bk, op}: W.cat2(W.write_utf8(bk), W.write_outpoint(op))
