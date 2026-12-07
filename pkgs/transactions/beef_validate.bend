import Base
import ../primitives/u64.bend as U64
import ../primitives/hash.bend as Hash
import ./outpoint.bend as Prevout
import ../transactions/tx_bytes.bend as TBytes
import ../merkle/bump_wire.bend as BumpWire
import ../merkle/bump_validate.bend as BumpValidate
import ../merkle/spv.bend as Spv
import ./beef_wire.bend as BeefWire

# ==============================================================================
# BEEF graph validation (bsv-plan-beef-graph)
#
# References:
#   ReferenceRepos/ts-stack/packages/sdk/src/transaction/Beef.ts
#     (verifyValid/sortTxs: no duplicate txids; no missing inputs;
#      bump-valid transactions are valid; roots checked by the chain tracker)
#   pkgs/transactions/beef.bend (the toy-model DAG validator this supersedes
#   for the real wire model) and pkgs/merkle/{spv,bump_validate,bump_wire}.bend
#
# WHAT THIS MODULE IS
#   * Binds BEEF graph acceptance to real anchors and source outputs over the
#     checked byte model (BeefV2Records of raw TransactionBytes and txid-only
#     records). Records are checked in serialized order; a record's inputs
#     must resolve against records EARLIER in the list, an explicit
#     caller-owned known-transaction agreement set, or (never) against a
#     later record. Forward, self and cyclic references all reject as
#     MissingDependency{} because of the prefix rule.
#   * BUMP attachment must actually contain the transaction: a BumpAt{i}
#     record requires bumps[i] to carry a marked level-0 leaf whose hash is
#     the record's txid, and the bump must validate AND resolve to a
#     caller-supplied SPV view whose anchor is trusted
#     (Spv.VerifiedHeaderChain); an attachment whose BUMP does not carry the
#     txid rejects as BumpMissingTxid{} even when i is in range. has_bump
#     cuts parent resolution at a mined root. Its historical prevouts may
#     be outside the BEEF, but the spent-outpoint check still covers them.
#   * Duplicate records reject as DuplicateTxid{}; two records spending the
#     same prevout reject as ConflictingOutpoint{}; prevout vout beyond the
#     source's output count rejects as OutOfRangeVout{} (raw sources only —
#     txid-only sources carry no output data and their vout is not
#     checkable; that is what the agreement set is for).
#
# OUTCOMES (GraphError / GraphStatus)
#   * Done{GraphOk{n_records, n_anchored, n_agreement, status}}: the graph is
#     structurally valid. status ∈ {GraphStructural{} (no BUMP-anchored
#     record was accepted), GraphUntrustedAnchor{} (at least one BUMP
#     validated but no caller-trusted anchor resolved it), GraphVerified{}
#     (all BUMP anchors trusted, with no caller agreements)} or
#     GraphKnownAssumed{} (caller agreement was used).
#     n_agreement counts explicit txid-only records and omitted input
#     references accepted on caller agreement.
#   * Fail{GraphError}: DuplicateTxid{} | ConflictingOutpoint{} |
#     OutOfRangeVout{} | MissingDependency{} | BumpIndex{} |
#     BumpMissingTxid{} | Bump{} | Spv{}.
#   * Untrusted anchors are an outcome, not an error; broken supplied
#     evidence (e.g. BrokenLink) is a hard Fail{Spv{}}.
#
# SCOPE NOTES / HONEST LIMITS
#   * This is a syntax-to-anchor binding pass over an ALREADY-PARSED BEEF
#     (BeefV2Records from bsv-plan-beef-v2); it does not re-encode or re-parse
#     and does not check scripts beyond output presence.
#   * V1 uses the same graph pass after projecting its raw records to V2.
#   * Fee/conservation validation of spends is bsv-plan-tx-values' job; this
#     pass provides the graph resolution the caller needs for that work.
#   * Nothing here is consensus-valid; everything consensus-shaped comes from
#     the caller-supplied SPV ChainView and its trust anchor.
# ==============================================================================

type GraphError is Data:
  BadTransaction{}       # invalid raw transaction structure or output amounts
  DuplicateTxid{}         # the same txid appears as more than one record
  ConflictingOutpoint{}   # two records spend the same prevout (txid, vout)
  OutOfRangeVout{}        # prevout vout >= the source output count (raw sources only)
  MissingDependency{}     # input references a txid absent from the index and the caller's known set
  BumpIndex{}             # BumpAt{i} with i >= bumps length
  BumpMissingTxid{}       # bump present and in range, but no marked level-0 leaf == the record's txid
  Bump{error: BumpValidate.BumpValidateError}
  Spv{error: Spv.SpvError}

type GraphStatus is Data:
  GraphKnownAssumed{}    # one or more caller agreements were used
  GraphStructural{}       # structurally valid; nothing consensus-anchored was accepted
  GraphUntrustedAnchor{}  # BUMP-anchored records present, but no caller-trusted anchor resolved them
  GraphVerified{}         # BUMP anchors trusted without caller agreements

type GraphOk is Data:
  GraphOk{n_records: Nat, n_anchored: Nat, n_agreement: Nat, status: GraphStatus}

type SeenEntry is Data:
  SeenRaw{txid: +List<U32>, n_outputs: Nat}
  SeenAgreement{txid: +List<U32>}

type SeenFind is Data:
  SeenMissing{}
  SeenRawFound{n_outputs: Nat}
  SeenAgreementFound{}

type GraphStep is Data:
  GraphStepFail{error: GraphError}
  GraphStepOk{seen: +List<SeenEntry>, spent: +List<+List<U32>>, n_records: Nat, n_anchored: Nat, n_agreement: Nat, any_unverified: Bool}

type InputsOut is Data:
  InputsFail{error: GraphError}
  InputsOk{spent: +List<+List<U32>>}

type BumpOutcome is Data:
  BumpOk{n_anchored: Nat, any_unverified: Bool}
  BumpFail{error: GraphError}

# --- local two-word / list helpers ---

def hash_eq(+xs: +List<U32>, +ys: +List<U32>, acc: Bool) -> Bool:
  match xs:
    case Nil{}:
      match ys:
        case Nil{}:
          acc
        case _:
          False{}
    case Con{h, t}:
      match ys:
        case Nil{}:
          False{}
        case Con{h2, t2}:
          hash_eq(t, t2, acc && U32.is_eq(h, h2))

def list_eq(+xs: +List<U32>, +ys: +List<U32>, acc: Bool) -> Bool:
  hash_eq(xs, ys, acc)

def known_contains.or(found: Bool, eq: Bool) -> Bool:
  match found:
    case True{}:
      True{}
    case False{}:
      eq

def known_contains.loop(+known: +List<+List<U32>>, found: Bool, +txid: +List<U32>) -> Bool:
  match known:
    case Nil{}:
      found
    case Con{h, t}:
      known_contains.loop(t, known_contains.or(found, list_eq(h, txid, True{})), txid)

def known_contains(+txid: +List<U32>, +known: +List<+List<U32>>) -> Bool:
  known_contains.loop(known, False{}, txid)

def list_contains.go(+key: +List<U32>, +xs: +List<+List<U32>>, acc: Bool) -> Bool:
  match xs:
    case Nil{}:
      acc
    case Con{h, t}:
      list_contains.go(key, t, known_contains.or(acc, list_eq(h, key, True{})))

def list_contains(+key: +List<U32>, +xs: +List<+List<U32>>) -> Bool:
  list_contains.go(key, xs, False{})

# --- seen-index lookup ---

def seen_pick.raw(n_outputs: Nat, found: SeenFind, ok: Bool) -> SeenFind:
  match ok:
    case True{}:
      SeenRawFound{n_outputs}
    case False{}:
      found

def seen_pick.agr(found: SeenFind, ok: Bool) -> SeenFind:
  match ok:
    case True{}:
      SeenAgreementFound{}
    case False{}:
      found

def seen_pick(+e: SeenEntry, +find: +List<U32>, found: SeenFind) -> SeenFind:
  match e:
    case SeenRaw{txid, n_outputs}:
      seen_pick.raw(n_outputs, found, hash_eq(txid, find, True{}))
    case SeenAgreement{txid}:
      seen_pick.agr(found, hash_eq(txid, find, True{}))

def seen_find.go(+seen: +List<SeenEntry>, +find: +List<U32>, found: SeenFind) -> SeenFind:
  match seen:
    case Nil{}:
      found
    case Con{h, t}:
      seen_find.go(t, find, seen_pick(h, find, found))

def seen_find(+seen: +List<SeenEntry>, +find: +List<U32>) -> SeenFind:
  seen_find.go(seen, find, SeenMissing{})

# --- raw-source output bounds (bsv-plan-beef-vout-bound) ---
# Walks the existing Nat structural output count exactly once; the U32 index is
# decremented only after the zero check. Never passes through U32.to_nat, so a
# maximal U32 index rejects promptly against a small parent. No new numeric
# allocation or protocol limit changes the decision.
def outputs_in_range.step(n_outputs: Nat, +vout: U32, zero: Bool) -> Bool:
  match n_outputs:
    case 0n:
      False{}
    case 1n+p:
      match zero:
        case True{}:
          True{}
        case False{}:
          outputs_in_range.step(p, U32.sub(vout, 1), U32.is_eq(U32.sub(vout, 1), 0))

def outputs_in_range(+vout: U32, +n_outputs: Nat) -> Bool:
  outputs_in_range.step(n_outputs, vout, U32.is_eq(vout, 0))

# --- spent-outpoint double-spend detection (key = txid ++ vout u32le) ---

def spend_key(+txid: +List<U32>, +vout: U32) -> +List<U32>:
  List.append(&2, U32, txid, Hash.put_u32_le(vout))

# --- BUMP attachment: marked level-0 leaf == txid ---

def leaf_matches2(+hash: +List<U32>, +txid: +List<U32>, is_txid: Bool) -> Bool:
  match is_txid:
    case True{}:
      hash_eq(hash, txid, True{})
    case False{}:
      False{}

def leaf_matches(flag: U32, +hash: +List<U32>, +txid: +List<U32>) -> Bool:
  +is_txid = U32.is_eq(flag, 2)
  leaf_matches2(hash, txid, is_txid)

def leaves_have_txid.or(a: Bool, b: Bool) -> Bool:
  match a:
    case True{}:
      True{}
    case False{}:
      b

def leaves_have_txid.go(+leaves: +List<BumpWire.Leaf>, +txid: +List<U32>, found: Bool) -> Bool:
  match leaves:
    case Nil{}:
      found
    case Con{BumpWire.Leaf{offset, flag, hash}, t}:
      leaves_have_txid.go(t, txid, leaves_have_txid.or(found, leaf_matches(flag, hash, txid)))

def leaves_have_txid(+lvl0: +List<BumpWire.Leaf>, +txid: +List<U32>) -> Bool:
  leaves_have_txid.go(lvl0, txid, False{})

def bump_has_txid(+bump: BumpWire.Bump, +txid: +List<U32>) -> Bool:
  match bump:
    case BumpWire.Bump{block_height, tree_height, levels}:
      match levels:
        case Nil{}:
          False{}
        case Con{lvl0, _}:
          leaves_have_txid(lvl0, txid)

# --- nth helper for the BUMPs array ---

def bumps_at.head(+xs: +List<BumpWire.Bump>) -> Maybe<BumpWire.Bump>:
  match xs:
    case Nil{}:
      None{}
    case Con{h, t}:
      Some{h}

def bumps_at.go2(n: Nat, +xs: +List<BumpWire.Bump>) -> Maybe<BumpWire.Bump>:
  match n:
    case 0n:
      bumps_at.head(xs)
    case 1n+q:
      match xs:
        case Nil{}:
          None{}
        case Con{h, t}:
          bumps_at.go2(q, t)

def bumps_at(+xs: +List<BumpWire.Bump>, n: Nat) -> Maybe<BumpWire.Bump>:
  bumps_at.go2(n, xs)

# --- input resolution (callees first; the loop matches step results) ---

def inputs_spend.go(+seen: +List<SeenEntry>, +known: +List<+List<U32>>, +spent: +List<+List<U32>>, +key: +List<U32>, member: Bool) -> InputsOut:
  match member:
    case True{}:
      InputsFail{ConflictingOutpoint{}}
    case False{}:
      InputsOk{Con{key, spent}}

def inputs_spend(+seen: +List<SeenEntry>, +known: +List<+List<U32>>, +spent: +List<+List<U32>>, +ptxid: +List<U32>, +vout: U32) -> InputsOut:
  +key = spend_key(ptxid, vout)
  inputs_spend.go(seen, known, spent, key, list_contains(key, spent))

def inputs_range(+seen: +List<SeenEntry>, +known: +List<+List<U32>>, +spent: +List<+List<U32>>, +ptxid: +List<U32>, +vout: U32, ok: Bool) -> InputsOut:
  match ok:
    case True{}:
      inputs_spend(seen, known, spent, ptxid, vout)
    case False{}:
      InputsFail{OutOfRangeVout{}}

def inputs_known(+seen: +List<SeenEntry>, +known: +List<+List<U32>>, +spent: +List<+List<U32>>, +ptxid: +List<U32>, +vout: U32, ok: Bool) -> InputsOut:
  match ok:
    case True{}:
      inputs_spend(seen, known, spent, ptxid, vout)
    case False{}:
      InputsFail{MissingDependency{}}

def inputs_found(+seen: +List<SeenEntry>, +known: +List<+List<U32>>, +spent: +List<+List<U32>>, +ptxid: +List<U32>, +vout: U32, found: SeenFind) -> InputsOut:
  match found:
    case SeenRawFound{n_outputs}:
      inputs_range(seen, known, spent, ptxid, vout, outputs_in_range(vout, n_outputs))
    case SeenAgreementFound{}:
      inputs_spend(seen, known, spent, ptxid, vout)
    case SeenMissing{}:
      inputs_known(seen, known, spent, ptxid, vout, known_contains(ptxid, known))

def inputs_resolve(+seen: +List<SeenEntry>, +known: +List<+List<U32>>, +spent: +List<+List<U32>>, +ptxid: +List<U32>, +vout: U32) -> InputsOut:
  inputs_found(seen, known, spent, ptxid, vout, seen_find(seen, ptxid))

def inputs_step(+prevout: Prevout.Outpoint, +seen: +List<SeenEntry>, +spent: +List<+List<U32>>, +known: +List<+List<U32>>) -> InputsOut:
  match prevout:
    case Prevout.Outpoint{txid, vout}:
      inputs_resolve(seen, known, spent, txid, vout)

def inputs_go(+inputs: +List<TBytes.TxInBytes>, +seen: +List<SeenEntry>, +known: +List<+List<U32>>, step: InputsOut) -> InputsOut:
  match inputs:
    case Nil{}:
      step
    case Con{TBytes.TxInBytes{prevout, script_sig, sequence}, t}:
      match step:
        case InputsFail{error}:
          InputsFail{error}
        case InputsOk{spent}:
          inputs_go(t, seen, known, inputs_step(prevout, seen, spent, known))

def resolve_inputs(+inputs: +List<TBytes.TxInBytes>, +seen: +List<SeenEntry>, +spent: +List<+List<U32>>, +known: +List<+List<U32>>) -> InputsOut:
  inputs_go(inputs, seen, known, InputsOk{spent})

# --- record processing (callees first) ---

def graph_status.anchored(none: Bool) -> GraphStatus:
  match none:
    case True{}:
      GraphStructural{}
    case False{}:
      GraphVerified{}

def graph_status.agreement(n_anchored: Nat, has_agreement: Bool) -> GraphStatus:
  match has_agreement:
    case True{}:
      GraphKnownAssumed{}
    case False{}:
      graph_status.anchored(Nat.is_eq(n_anchored, 0n))

def graph_status(any_unverified: Bool, n_anchored: Nat, n_agreement: Nat) -> GraphStatus:
  match any_unverified:
    case True{}:
      GraphUntrustedAnchor{}
    case False{}:
      graph_status.agreement(n_anchored, Bool.not(Nat.is_eq(n_agreement, 0n)))

def seen_entry_id(+e: SeenEntry) -> +List<U32>:
  match e:
    case SeenRaw{txid, n_outputs}:
      txid
    case SeenAgreement{txid}:
      txid

def seen_contains.go(+find: +List<U32>, +xs: +List<SeenEntry>, acc: Bool) -> Bool:
  match xs:
    case Nil{}:
      acc
    case Con{h, t}:
      seen_contains.go(find, t, known_contains.or(acc, list_eq(seen_entry_id(h), find, True{})))

def seen_contains(+seen: +List<SeenEntry>, +find: +List<U32>) -> Bool:
  seen_contains.go(find, seen, False{})

def graph_bump.anchored(+view: Spv.ChainView, n_anchored: Nat, any_unverified: Bool, r: Result<&2, &2, Spv.SpvError, Spv.SpvStatus>) -> BumpOutcome:
  match r:
    case Fail{e}:
      BumpFail{Spv{e}}
    case Done{s}:
      match s:
        case Spv.VerifiedHeaderChain{height}:
          BumpOk{(n_anchored + 1n : Nat), any_unverified}
        case Spv.UntrustedAnchor{}:
          BumpOk{n_anchored, True{}}

def spv_for_bump(+bump: BumpWire.Bump, +view: Spv.ChainView, strict: Bool) -> Result<&2, &2, Spv.SpvError, Spv.SpvStatus>:
  match strict:
    case True{}:
      Spv.spv_verify_pow(bump, view)
    case False{}:
      Spv.spv_verify(bump, view)

def graph_bump.verify(+bump: BumpWire.Bump, +view: Spv.ChainView, n_anchored: Nat, any_unverified: Bool, strict: Bool, r: Result<&2, &2, BumpValidate.BumpValidateError, BumpValidate.ValidateOk>) -> BumpOutcome:
  match r:
    case Fail{e}:
      BumpFail{Bump{e}}
    case Done{_}:
      graph_bump.anchored(view, n_anchored, any_unverified, spv_for_bump(bump, view, strict))

def graph_bump.walk(+bump: BumpWire.Bump, +view: Spv.ChainView, n_anchored: Nat, any_unverified: Bool, strict: Bool, has_txid: Bool) -> BumpOutcome:
  match has_txid:
    case True{}:
      graph_bump.verify(bump, view, n_anchored, any_unverified, strict, BumpValidate.validate_bump(bump))
    case False{}:
      BumpFail{BumpMissingTxid{}}

def graph_bump.find(found: Maybe<BumpWire.Bump>, +txid: +List<U32>, +view: Spv.ChainView, n_anchored: Nat, any_unverified: Bool, strict: Bool) -> BumpOutcome:
  match found:
    case None{}:
      BumpFail{BumpIndex{}}
    case Some{+bump}:
      graph_bump.walk(bump, view, n_anchored, any_unverified, strict, bump_has_txid(bump, txid))

def graph_bump_mode(+bump_index: BeefWire.BumpIndex, +txid: +List<U32>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView, n_anchored: Nat, any_unverified: Bool, strict: Bool) -> BumpOutcome:
  match bump_index:
    case BeefWire.NoBump{}:
      BumpOk{n_anchored, any_unverified}
    case BeefWire.BumpAt{index}:
      graph_bump.find(bumps_at(bumps, index), txid, view, n_anchored, any_unverified, strict)

def graph_bump(+bump_index: BeefWire.BumpIndex, +txid: +List<U32>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView, n_anchored: Nat, any_unverified: Bool) -> BumpOutcome:
  graph_bump_mode(bump_index, txid, bumps, view, n_anchored, any_unverified, True{})

def track_outpoint.add(is_coinbase: Bool, +prevout: Prevout.Outpoint, +spent: +List<+List<U32>>) -> InputsOut:
  match is_coinbase:
    case True{}:
      InputsOk{spent}
    case False{}:
      match prevout:
        case Prevout.Outpoint{txid, vout}:
          inputs_spend(Nil{}, Nil{}, spent, txid, vout)

def track_outpoint(+prevout: Prevout.Outpoint, +spent: +List<+List<U32>>) -> InputsOut:
  track_outpoint.add(TBytes.is_null_outpoint(prevout), prevout, spent)

def track_outpoints(+inputs: +List<TBytes.TxInBytes>, step: InputsOut) -> InputsOut:
  match inputs:
    case Nil{}:
      step
    case Con{TBytes.TxInBytes{prevout, _, _}, rest}:
      match step:
        case InputsFail{e}:
          InputsFail{e}
        case InputsOk{spent}:
          track_outpoints(rest, track_outpoint(prevout, spent))

def omitted_agreement(f: SeenFind) -> Nat:
  match f:
    case SeenMissing{}:
      1n
    case _:
      0n

def count_omitted_agreements(+inputs: +List<TBytes.TxInBytes>, +seen: +List<SeenEntry>, n: Nat) -> Nat:
  match inputs:
    case Nil{}:
      n
    case Con{TBytes.TxInBytes{Prevout.Outpoint{txid, _}, _, _}, rest}:
      count_omitted_agreements(rest, seen, (n + omitted_agreement(seen_find(seen, txid)) : Nat))

def graph_raw.finish(+txid: +List<U32>, +seen: +List<SeenEntry>, n_records: Nat, n_agreement: Nat, n_outs: Nat, r: InputsOut, outcome: BumpOutcome) -> GraphStep:
  match r:
    case InputsFail{e}:
      GraphStepFail{e}
    case InputsOk{spent}:
      match outcome:
        case BumpFail{e}:
          GraphStepFail{e}
        case BumpOk{n_anchored, any_unverified}:
          GraphStepOk{Con{SeenRaw{txid, n_outs}, seen}, spent, (n_records + 1n : Nat), n_anchored, n_agreement, any_unverified}

def graph_raw.inputs(+txid: +List<U32>, +inputs: +List<TBytes.TxInBytes>, +seen: +List<SeenEntry>, +spent: +List<+List<U32>>, +known: +List<+List<U32>>, +n_records: Nat, +n_agreement: Nat, +n_outs: Nat, bump_index: BeefWire.BumpIndex, outcome: BumpOutcome) -> GraphStep:
  match bump_index:
    case BeefWire.BumpAt{_}:
      graph_raw.finish(txid, seen, n_records, n_agreement, n_outs, track_outpoints(inputs, InputsOk{spent}), outcome)
    case BeefWire.NoBump{}:
      graph_raw.finish(txid, seen, n_records, count_omitted_agreements(inputs, seen, n_agreement), n_outs, resolve_inputs(inputs, seen, spent, known), outcome)

def graph_raw.checked(dupe: Bool, +tx: TBytes.TransactionBytes, +txid: +List<U32>, +bump_index: BeefWire.BumpIndex, +seen: +List<SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView, +known: +List<+List<U32>>, n_records: Nat, n_anchored: Nat, n_agreement: Nat, any_unverified: Bool, strict: Bool) -> GraphStep:
  match dupe:
    case True{}:
      GraphStepFail{DuplicateTxid{}}
    case False{}:
      match tx:
        case TBytes.TransactionBytes{_, inputs, outputs, _}:
          graph_raw.inputs(txid, inputs, seen, spent, known, n_records, n_agreement, List.length(&2, TBytes.TxOutBytes, outputs), bump_index, graph_bump_mode(bump_index, txid, bumps, view, n_anchored, any_unverified, strict))

def graph_raw.id(+tx: TBytes.TransactionBytes, +bump_index: BeefWire.BumpIndex, +seen: +List<SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView, +known: +List<+List<U32>>, n_records: Nat, n_anchored: Nat, n_agreement: Nat, any_unverified: Bool, strict: Bool, shape: Bool) -> GraphStep:
  match shape:
    case False{}:
      GraphStepFail{BadTransaction{}}
    case True{}:
      +txid = Hash.hash256(TBytes.serialize(tx))
      graph_raw.checked(seen_contains(seen, txid), tx, txid, bump_index, seen, spent, bumps, view, known, n_records, n_anchored, n_agreement, any_unverified, strict)

def graph_raw(+tx: TBytes.TransactionBytes, bump_index: BeefWire.BumpIndex, +seen: +List<SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView, +known: +List<+List<U32>>, n_records: Nat, n_anchored: Nat, n_agreement: Nat, any_unverified: Bool, strict: Bool) -> GraphStep:
  graph_raw.id(tx, bump_index, seen, spent, bumps, view, known, n_records, n_anchored, n_agreement, any_unverified, strict, TBytes.valid_transaction(tx))

def graph_txid_only3(+txid: +List<U32>, +seen: +List<SeenEntry>, +spent: +List<+List<U32>>, n_records: Nat, n_anchored: Nat, n_agreement: Nat, any_unverified: Bool, ok: Bool) -> GraphStep:
  match ok:
    case True{}:
      GraphStepOk{Con{SeenAgreement{txid}, seen}, spent, (n_records + 1n : Nat), n_anchored, (n_agreement + 1n : Nat), any_unverified}
    case False{}:
      GraphStepFail{MissingDependency{}}

def graph_txid_only2(+txid: +List<U32>, +seen: +List<SeenEntry>, +spent: +List<+List<U32>>, +known: +List<+List<U32>>, n_records: Nat, n_anchored: Nat, n_agreement: Nat, any_unverified: Bool, dup: Bool) -> GraphStep:
  match dup:
    case True{}:
      GraphStepFail{DuplicateTxid{}}
    case False{}:
      graph_txid_only3(txid, seen, spent, n_records, n_anchored, n_agreement, any_unverified, known_contains(txid, known))

def graph_txid_only(+txid: +List<U32>, +seen: +List<SeenEntry>, +spent: +List<+List<U32>>, +known: +List<+List<U32>>, n_records: Nat, n_anchored: Nat, n_agreement: Nat, any_unverified: Bool) -> GraphStep:
  graph_txid_only2(txid, seen, spent, known, n_records, n_anchored, n_agreement, any_unverified, seen_contains(seen, txid))

def graph_step_of(+rec: BeefWire.BeefV2Record, +seen: +List<SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView, +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, n_records: Nat, n_anchored: Nat, n_agreement: Nat, any_unverified: Bool, strict: Bool) -> GraphStep:
  match rec:
    case BeefWire.RawBeefV2{tx, bump_index}:
      graph_raw(tx, bump_index, seen, spent, bumps, view, omitted, n_records, n_anchored, n_agreement, any_unverified, strict)
    case BeefWire.TxidOnlyV2{txid}:
      graph_txid_only(txid, seen, spent, known, n_records, n_anchored, n_agreement, any_unverified)

# --- top-level graph fold (records shrink-first; matches run on params) ---

def mk_graph_ok(+n_records: Nat, +n_anchored: Nat, +n_agreement: Nat, any_unverified: Bool) -> GraphOk:
  GraphOk{n_records, n_anchored, n_agreement, graph_status(any_unverified, n_anchored, n_agreement)}

def graph.go(+rest: +List<BeefWire.BeefV2Record>, step: GraphStep, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView, +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +strict: Bool) -> Result<&2, &2, GraphError, GraphOk>:
  match rest:
    case Nil{}:
      match step:
        case GraphStepFail{error}:
          Fail{error}
        case GraphStepOk{seen, spent, n_records, n_anchored, n_agreement, any_unverified}:
          Done{mk_graph_ok(n_records, n_anchored, n_agreement, any_unverified)}
    case Con{h, t}:
      match step:
        case GraphStepFail{error}:
          Fail{error}
        case GraphStepOk{seen, spent, n_records, n_anchored, n_agreement, any_unverified}:
          graph.go(t, graph_step_of(h, seen, spent, bumps, view, known, omitted, n_records, n_anchored, n_agreement, any_unverified, strict), bumps, view, known, omitted, strict)

def included_id(+record: BeefWire.BeefV2Record) -> +List<U32>:
  match record:
    case BeefWire.RawBeefV2{tx, _}:
      Hash.hash256(TBytes.serialize(tx))
    case BeefWire.TxidOnlyV2{txid}:
      txid

def remove_known.keep(+id: +List<U32>, +tail: +List<+List<U32>>, remove: Bool) -> +List<+List<U32>>:
  match remove:
    case True{}:
      tail
    case False{}:
      Con{id, tail}

def remove_known(+known: +List<+List<U32>>, +included: +List<U32>) -> +List<+List<U32>>:
  match known:
    case Nil{}:
      Nil{}
    case Con{id, rest}:
      remove_known.keep(id, remove_known(rest, included), hash_eq(id, included, True{}))

def omitted_known(+records: +List<BeefWire.BeefV2Record>, +known: +List<+List<U32>>) -> +List<+List<U32>>:
  match records:
    case Nil{}:
      known
    case Con{record, rest}:
      match known:
        case Nil{}:
          Nil{}
        case Con{_, _}:
          omitted_known(rest, remove_known(known, included_id(record)))

def graph_verify.mode(+beef: BeefWire.BeefV2, +view: Spv.ChainView, +known: +List<+List<U32>>, +strict: Bool) -> Result<&2, &2, GraphError, GraphOk>:
  match beef:
    case BeefWire.BeefV2{+bumps, +txs}:
      match txs:
        case Nil{}:
          Done{GraphOk{0n, 0n, 0n, GraphStructural{}}}
        case Con{h, t}:
          +omitted = omitted_known(txs, known)
          graph.go(t, graph_step_of(h, Nil{}, Nil{}, bumps, view, known, omitted, 0n, 0n, 0n, False{}, strict), bumps, view, known, omitted, strict)

# A known txid present in the BEEF still has to appear before its consumers.
def graph_verify(+beef: BeefWire.BeefV2, +view: Spv.ChainView, +known: +List<+List<U32>>) -> Result<&2, &2, GraphError, GraphOk>:
  graph_verify.mode(beef, view, known, True{})

def project_v1_records(+records: +List<BeefWire.BeefTxBytes>) -> +List<BeefWire.BeefV2Record>:
  match records:
    case Nil{}:
      Nil{}
    case Con{BeefWire.BeefTxBytes{tx, bump_index}, rest}:
      Con{BeefWire.RawBeefV2{tx, bump_index}, project_v1_records(rest)}

def project_v1(beef: BeefWire.BeefV1) -> BeefWire.BeefV2:
  match beef:
    case BeefWire.BeefV1{bumps, txs}:
      BeefWire.BeefV2{bumps, project_v1_records(txs)}

def graph_verify_v1(beef: BeefWire.BeefV1, view: Spv.ChainView, known: +List<+List<U32>>) -> Result<&2, &2, GraphError, GraphOk>:
  graph_verify(project_v1(beef), view, known)

# ==========================================================================
# Fixtures (closed conformance constructions; synthetic but wire-faithful)
# ==========================================================================

def script34(+a: U32) -> +List<U32>:
  [a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a]

def satoshis8(lo: U32) -> +List<U32>:
  [lo, 0, 0, 0, 0, 0, 0, 0]

def zeros32() -> +List<U32>:
  [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]

def h1_root() -> +List<U32>:
  [17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17]

def wrong_root() -> +List<U32>:
  [19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19]

def bad_prev() -> +List<U32>:
  [51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51]

def anchor_wrong_id() -> +List<U32>:
  [34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34]

def forged_leaf() -> +List<U32>:
  [99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99]

# Parent A is the mainnet genesis transaction and has one mined output.
def fixture_tx_a() -> TBytes.TransactionBytes:
  TBytes.TransactionBytes{1,
    [TBytes.TxInBytes{Prevout.Outpoint{zeros32(), 4294967295}, [4, 255, 255, 0, 29, 1, 4, 69, 84, 104, 101, 32, 84, 105, 109, 101, 115, 32, 48, 51, 47, 74, 97, 110, 47, 50, 48, 48, 57, 32, 67, 104, 97, 110, 99, 101, 108, 108, 111, 114, 32, 111, 110, 32, 98, 114, 105, 110, 107, 32, 111, 102, 32, 115, 101, 99, 111, 110, 100, 32, 98, 97, 105, 108, 111, 117, 116, 32, 102, 111, 114, 32, 98, 97, 110, 107, 115], 4294967295}],
    [TBytes.TxOutBytes{TBytes.sat8(705032704, 1), [65, 4, 103, 138, 253, 176, 254, 85, 72, 39, 25, 103, 241, 166, 113, 48, 183, 16, 92, 214, 168, 40, 224, 57, 9, 166, 121, 98, 224, 234, 31, 97, 222, 182, 73, 246, 188, 63, 76, 239, 56, 196, 243, 85, 4, 229, 30, 193, 18, 222, 92, 56, 77, 247, 186, 11, 141, 87, 138, 76, 112, 43, 107, 241, 29, 95, 172]}], 0}

# Txids are in the order used on the wire. The genesis txid is the header's
# Merkle root because the block has one transaction. Descendant pins were
# recomputed independently with SHA-256d after using that parent.
def txid_a() -> +List<U32>:
  Spv.mainnet_genesis_root()

def fixture_tx_m_badvout() -> TBytes.TransactionBytes:
  TBytes.TransactionBytes{3, Con{TBytes.TxInBytes{Prevout.Outpoint{txid_a(), 1}, Nil{}, 4294967295}, Nil{}}, Con{TBytes.TxOutBytes{satoshis8(10), script34(187)}, Nil{}}, 0}

# Child M spends A:0.
def fixture_tx_m() -> TBytes.TransactionBytes:
  TBytes.TransactionBytes{3, Con{TBytes.TxInBytes{Prevout.Outpoint{txid_a(), 0}, Nil{}, 4294967295}, Nil{}}, Con{TBytes.TxOutBytes{satoshis8(10), script34(187)}, Nil{}}, 0}

def txid_m() -> +List<U32>:
  [119, 158, 71, 113, 29, 111, 228, 148, 15, 208, 97, 62, 215, 74, 84, 37, 217, 37, 248, 148, 101, 196, 61, 140, 154, 219, 149, 10, 135, 244, 75, 18]

# Child N spends M:0 (block height 1002).
def fixture_tx_n() -> TBytes.TransactionBytes:
  TBytes.TransactionBytes{5, Con{TBytes.TxInBytes{Prevout.Outpoint{txid_m(), 0}, Nil{}, 4294967295}, Nil{}}, Con{TBytes.TxOutBytes{satoshis8(5), script34(187)}, Nil{}}, 0}

def txid_n() -> +List<U32>:
  [131, 208, 122, 73, 201, 139, 184, 43, 17, 99, 48, 53, 238, 228, 158, 126, 45, 228, 169, 204, 97, 40, 147, 144, 11, 114, 199, 109, 216, 168, 122, 148]

# A second, distinct child spending A:0 (conflicts with M on that outpoint).
def fixture_tx_m2() -> TBytes.TransactionBytes:
  TBytes.TransactionBytes{6, Con{TBytes.TxInBytes{Prevout.Outpoint{txid_a(), 0}, Nil{}, 4294967295}, Nil{}}, Con{TBytes.TxOutBytes{satoshis8(10), script34(187)}, Nil{}}, 0}

# A child spending a txid absent from the BEEF and from the known set.
def fixture_tx_d() -> TBytes.TransactionBytes:
  TBytes.TransactionBytes{4, Con{TBytes.TxInBytes{Prevout.Outpoint{forged_leaf(), 0}, Nil{}, 4294967295}, Nil{}}, Con{TBytes.TxOutBytes{satoshis8(7), script34(187)}, Nil{}}, 0}

# Headers for the anchored lanes (synthetic, wire-faithful layout).
def fixture_h1() -> Spv.BlockHeader:
  Spv.BlockHeader{1, zeros32(), h1_root(), 1763000000, 504365055, 111}

def fixture_h2() -> Spv.BlockHeader:
  Spv.BlockHeader{1, Spv.header_id(fixture_h1()), txid_m(), 1763000060, 504365055, 222}

def fixture_h3() -> Spv.BlockHeader:
  Spv.BlockHeader{1, Spv.header_id(fixture_h2()), txid_n(), 1763000120, 504365055, 333}

def h2_bad_root() -> Spv.BlockHeader:
  Spv.BlockHeader{1, Spv.header_id(fixture_h1()), wrong_root(), 1763000060, 504365055, 222}

def h2_bad_link() -> Spv.BlockHeader:
  Spv.BlockHeader{1, bad_prev(), txid_m(), 1763000060, 504365055, 222}

# BUMPs for the anchored lanes (marked level-0 leaf == the record's txid).
def bump_m() -> BumpWire.Bump:
  BumpWire.Bump{U64.U64{1001, 0}, 1, Con{Con{BumpWire.Leaf{U64.U64{0, 0}, 2, txid_m()}, Nil{}}, Nil{}}}

def bump_n() -> BumpWire.Bump:
  BumpWire.Bump{U64.U64{1002, 0}, 1, Con{Con{BumpWire.Leaf{U64.U64{0, 0}, 2, txid_n()}, Nil{}}, Nil{}}}

def bump_forged() -> BumpWire.Bump:
  BumpWire.Bump{U64.U64{1001, 0}, 1, Con{Con{BumpWire.Leaf{U64.U64{0, 0}, 2, forged_leaf()}, Nil{}}, Nil{}}}

# Records and BEEFs.
def rec_a() -> BeefWire.BeefV2Record:
  BeefWire.RawBeefV2{fixture_tx_a(), BeefWire.BumpAt{0n}}

def rec_a_txid_only() -> BeefWire.BeefV2Record:
  BeefWire.TxidOnlyV2{txid_a()}

def rec_m() -> BeefWire.BeefV2Record:
  BeefWire.RawBeefV2{fixture_tx_m(), BeefWire.BumpAt{0n}}

def rec_m1() -> BeefWire.BeefV2Record:
  BeefWire.RawBeefV2{fixture_tx_m(), BeefWire.NoBump{}}

def rec_m_badvout() -> BeefWire.BeefV2Record:
  BeefWire.RawBeefV2{fixture_tx_m_badvout(), BeefWire.NoBump{}}

def rec_m2() -> BeefWire.BeefV2Record:
  BeefWire.RawBeefV2{fixture_tx_m2(), BeefWire.NoBump{}}

def rec_m_idx5() -> BeefWire.BeefV2Record:
  BeefWire.RawBeefV2{fixture_tx_m(), BeefWire.BumpAt{5n}}

def rec_n() -> BeefWire.BeefV2Record:
  BeefWire.RawBeefV2{fixture_tx_n(), BeefWire.BumpAt{1n}}

def rec_d() -> BeefWire.BeefV2Record:
  BeefWire.RawBeefV2{fixture_tx_d(), BeefWire.NoBump{}}

def v2_ok() -> BeefWire.BeefV2:
  BeefWire.BeefV2{[Spv.mainnet_genesis_bump()], [rec_a(), rec_m1()]}

def v2_ok_bumped() -> BeefWire.BeefV2:
  BeefWire.BeefV2{[bump_m()], [rec_m()]}

def v2_multi() -> BeefWire.BeefV2:
  BeefWire.BeefV2{[bump_m(), bump_n()], [rec_m(), rec_n()]}

def v2_dup() -> BeefWire.BeefV2:
  BeefWire.BeefV2{[Spv.mainnet_genesis_bump()], [rec_a(), rec_a()]}

def v2_bad_vout() -> BeefWire.BeefV2:
  BeefWire.BeefV2{[Spv.mainnet_genesis_bump()], [rec_a(), rec_m_badvout()]}

def v2_missing() -> BeefWire.BeefV2:
  BeefWire.BeefV2{Nil{}, Con{rec_d(), Nil{}}}

def v2_forged() -> BeefWire.BeefV2:
  BeefWire.BeefV2{[bump_forged()], [rec_m()]}

def v2_double() -> BeefWire.BeefV2:
  BeefWire.BeefV2{[Spv.mainnet_genesis_bump()], [rec_a(), rec_m1(), rec_m2()]}

def v2_forward() -> BeefWire.BeefV2:
  BeefWire.BeefV2{[Spv.mainnet_genesis_bump()], [rec_m1(), rec_a()]}

def v2_agreement() -> BeefWire.BeefV2:
  BeefWire.BeefV2{Nil{}, Con{rec_a_txid_only(), Con{rec_m1(), Nil{}}}}

def v2_badbump_index() -> BeefWire.BeefV2:
  BeefWire.BeefV2{[bump_m()], [rec_m_idx5()]}

# SPV views for the anchored lanes.
def view_full() -> Spv.ChainView:
  Spv.mainnet_genesis_view()

def view_full3() -> Spv.ChainView:
  Spv.ChainView{Spv.Anchor{Spv.TrustedAnchor{U64.U64{1000, 0}, Spv.header_id(fixture_h1())}}, U64.U64{1000, 0}, Con{fixture_h1(), Con{fixture_h2(), Con{fixture_h3(), Nil{}}}}}

def view_no_anchor() -> Spv.ChainView:
  Spv.ChainView{Spv.NoAnchor{}, U64.U64{1000, 0}, Con{fixture_h1(), Con{fixture_h2(), Nil{}}}}

def view_bad_root() -> Spv.ChainView:
  Spv.ChainView{Spv.Anchor{Spv.TrustedAnchor{U64.U64{1000, 0}, Spv.header_id(fixture_h1())}}, U64.U64{1000, 0}, Con{fixture_h1(), Con{h2_bad_root(), Nil{}}}}

def view_bad_link() -> Spv.ChainView:
  Spv.ChainView{Spv.Anchor{Spv.TrustedAnchor{U64.U64{1000, 0}, Spv.header_id(fixture_h1())}}, U64.U64{1000, 0}, Con{fixture_h1(), Con{h2_bad_link(), Nil{}}}}

def known_matching() -> +List<+List<U32>>:
  Con{txid_a(), Nil{}}

def known_wrong() -> +List<+List<U32>>:
  Con{forged_leaf(), Nil{}}

# WhatsOnChain BSV mainnet block 814435, published with this Merkle root.
# https://api.whatsonchain.com/v1/bsv/main/block/height/814435
def brc62_view() -> Spv.ChainView:
  +height : U64.U64 = U64.U64{814435, 0}
  Spv.ChainView{Spv.Anchor{Spv.TrustedAnchor{height, [43, 103, 76, 151, 253, 146, 191, 136, 130, 33, 28, 56, 254, 176, 5, 194, 16, 204, 88, 192, 247, 155, 244, 3, 0, 0, 0, 0, 0, 0, 0, 0]}}, height,
    [Spv.BlockHeader{594247680, [8, 200, 198, 117, 232, 190, 35, 215, 202, 15, 111, 199, 143, 52, 160, 182, 139, 106, 113, 219, 167, 220, 132, 6, 0, 0, 0, 0, 0, 0, 0, 0], [0, 110, 202, 192, 238, 16, 93, 115, 243, 43, 178, 2, 210, 211, 162, 202, 22, 12, 172, 105, 25, 90, 235, 56, 191, 86, 238, 196, 12, 100, 111, 187], 1697654692, 403450065, 1783718184}]}
