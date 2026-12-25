import Base
import ./certificate_bridge.bend as CertificateBridge
import ./auth_bridge.bend as AuthBridge
import ./permissions_bridge.bend as PermsBridge
import ./linkage_bridge.bend as LinkageBridge
import ../../pkgs/wallet/interface100.bend as Interface100
import ../../pkgs/wallet/action_package100.bend as ActionPackage100
import ../../pkgs/transactions/atomic_beef.bend as Atomic
import ../../pkgs/wallet/method_types.bend as Methods
import ../../pkgs/wallet/listing100.bend as Listing100
import ../../pkgs/wallet/color207.bend as Color207
import ./canonical_headers.bend as Canonical
import ../../pkgs/primitives/validated.bend as Validated
import ../../pkgs/primitives/u64.bend as U64
import ../../pkgs/crypto/der.bend as Der
# Keep der.bend before fe256/ecdsa/spv_package to avoid Bend 2.0.40 emitter stack overflow.
import ../../pkgs/crypto/brc43_contract.bend as Brc43
import ../../pkgs/protocols/common.bend as Common
import ../../pkgs/protocols/spend_policy.bend as SpendPolicy
import ../../pkgs/protocols/messages_real.bend as Msg
import ../../pkgs/script/interpreter.bend as Engine
import ../../pkgs/transactions/outpoint.bend as Outpoint
import ../../pkgs/transactions/tx_bytes.bend as Tx
import ../../pkgs/transactions/validate.bend as Value
import ../../pkgs/transactions/beef_validate.bend as Graph
import ../../pkgs/merkle/spv.bend as Spv
import ../../pkgs/merkle/spv_package.bend as Package
import ../../pkgs/wallet/permissions.bend as WP
import ../../pkgs/wallet/queries100.bend as WQ
import ../../pkgs/wallet/actions100.bend as Actions
import ../../pkgs/wallet/chain_state.bend as Chain
import ../../pkgs/protocols/receive_discovery.bend as Rcv
import ../../pkgs/wallet/nosend177.bend as NoSend
import ../../pkgs/wallet/nosend_batch177.bend as Batch
import ../../pkgs/wallet/nosend_tokens177.bend as Tokens
import ../../pkgs/wallet/nosend_sync177.bend as Sync
import ../../pkgs/wallet/nosend_fence177.bend as Fence
import ../../pkgs/wallet/nosend_delivery177.bend as Delivery
import ../../pkgs/wallet/wire100_base.bend as Wire100Base
import ../../pkgs/wallet/wire100.bend as Wire100
import ../../cli/verify_core.bend as Verify

# Modular Wave 2 Consumer Bridge: BRC-43, BRC-77/78, and scoped working-set
# BRC-100 wallet actions & queries (ABI v1 strictly additive, opcodes 32..41).

def ok_bytes(payload: +List<U32>) -> +List<U32>:
  0 <> payload

# Wallet replies contain serialized working sets that can exceed the JS stack.
def app(a: +List<U32>, b: +List<U32>) -> +List<U32>:
  List.reverse.go(&2, U32, List.reverse(&2, U32, a), b)

def u16_le(+v: U32) -> +List<U32>:
  [U32.and(v, 255), U32.and(U32.shrn(v, 8n), 255)]

def u32_le(+v: U32) -> +List<U32>:
  [U32.and(v, 255), U32.and(U32.shrn(v, 8n), 255), U32.and(U32.shrn(v, 16n), 255), U32.and(U32.shrn(v, 24n), 255)]

def list_len_u32.go(xs: +List<U32>, acc: U32) -> U32:
  match xs:
    case Nil{}:
      acc
    case _ <> t:
      list_len_u32.go(t, U32.add(acc, 1))

def list_len_u32(xs: +List<U32>) -> U32:
  list_len_u32.go(xs, 0)

def list_len_u64.go(xs: +List<U64.U64>, acc: U32) -> U32:
  match xs:
    case Nil{}:
      acc
    case _ <> t:
      list_len_u64.go(t, U32.add(acc, 1))

def list_len_u64(xs: +List<U64.U64>) -> U32:
  list_len_u64.go(xs, 0)

def enc_blob(+bs: +List<U32>) -> +List<U32>:
  app(u16_le(list_len_u32(bs)), bs)

# ==============================================================================
# Simple binary reader over +List<U32> (strictly non-mutual recursion)
# ==============================================================================

type ReadBytes is Data:
  ReadBytes{val: +List<U32>, rest: +List<U32>}

type ReadU32 is Data:
  ReadU32{val: U32, rest: +List<U32>}

type ReadU64 is Data:
  ReadU64{val: U64.U64, rest: +List<U32>}

def rev_u32.go(xs: +List<U32>, acc: +List<U32>) -> +List<U32>:
  match xs:
    case Nil{}:
      acc
    case h <> t:
      rev_u32.go(t, h <> acc)

def read_exact.step(m: Maybe<&2, ReadBytes>) -> Maybe<&2, ReadBytes>:
  match m:
    case None{}:
      None{}
    case Some{ReadBytes{rev, xs}}:
      match xs:
        case Nil{}:
          None{}
        case h <> t:
          Some{ReadBytes{h <> rev, t}}

def read_exact.finish(m: Maybe<&2, ReadBytes>) -> Maybe<&2, ReadBytes>:
  match m:
    case None{}:
      None{}
    case Some{ReadBytes{rev, rest}}:
      Some{ReadBytes{rev_u32.go(rev, []), rest}}

def read_exact.loop(n: Nat, acc: Maybe<&2, ReadBytes>) -> Maybe<&2, ReadBytes>:
  match n:
    case 0n:
      read_exact.finish(acc)
    case 1n+k:
      read_exact.loop(k, read_exact.step(acc))

def read_exact(n: Nat, xs: +List<U32>) -> Maybe<&2, ReadBytes>:
  read_exact.loop(n, Some{ReadBytes{[], xs}})

def read_u8(xs: +List<U32>) -> Maybe<&2, ReadU32>:
  match xs:
    case h <> t:
      Some{ReadU32{h, t}}
    case Nil{}:
      None{}

def read_u16(xs: +List<U32>) -> Maybe<&2, ReadU32>:
  match xs:
    case a <> b <> t:
      Some{ReadU32{U64.reasm_word(a, b, 0, 0), t}}
    case _:
      None{}

def read_u32(xs: +List<U32>) -> Maybe<&2, ReadU32>:
  match xs:
    case a <> b <> c <> d <> t:
      Some{ReadU32{U64.reasm_word(a, b, c, d), t}}
    case _:
      None{}

def read_u64(xs: +List<U32>) -> Maybe<&2, ReadU64>:
  match xs:
    case a <> b <> c <> d <> e <> f <> g <> h <> t:
      Some{ReadU64{U64.U64{U64.reasm_word(a, b, c, d), U64.reasm_word(e, f, g, h)}, t}}
    case _:
      None{}

def read_blob.len(r: Maybe<&2, ReadU32>) -> Maybe<&2, ReadBytes>:
  match r:
    case None{}:
      None{}
    case Some{ReadU32{len, rest}}:
      read_exact(U32.to_nat(len), rest)

def read_blob(xs: +List<U32>) -> Maybe<&2, ReadBytes>:
  read_blob.len(read_u16(xs))

type ReadBlobs is Data:
  ReadBlobs{items: +List<+List<U32>>, rest: +List<U32>}

def rev_blobs.go(xs: +List<+List<U32>>, acc: +List<+List<U32>>) -> +List<+List<U32>>:
  match xs:
    case Nil{}:
      acc
    case h <> t:
      rev_blobs.go(t, h <> acc)

def read_blobs.push(rev: +List<+List<U32>>, r: Maybe<&2, ReadBytes>) -> Maybe<&2, ReadBlobs>:
  match r:
    case None{}:
      None{}
    case Some{ReadBytes{v, rest}}:
      Some{ReadBlobs{v <> rev, rest}}

def read_blobs.step(m: Maybe<&2, ReadBlobs>) -> Maybe<&2, ReadBlobs>:
  match m:
    case None{}:
      None{}
    case Some{ReadBlobs{rev, xs}}:
      read_blobs.push(rev, read_blob(xs))

def read_blobs.finish(m: Maybe<&2, ReadBlobs>) -> Maybe<&2, ReadBlobs>:
  match m:
    case None{}:
      None{}
    case Some{ReadBlobs{rev, rest}}:
      Some{ReadBlobs{rev_blobs.go(rev, []), rest}}

def read_blobs.loop(n: Nat, acc: Maybe<&2, ReadBlobs>) -> Maybe<&2, ReadBlobs>:
  match n:
    case 0n:
      read_blobs.finish(acc)
    case 1n+k:
      read_blobs.loop(k, read_blobs.step(acc))

def read_blobs(n: Nat, xs: +List<U32>) -> Maybe<&2, ReadBlobs>:
  read_blobs.loop(n, Some{ReadBlobs{[], xs}})

def read_txids.step(m: Maybe<&2, ReadBlobs>) -> Maybe<&2, ReadBlobs>:
  match m:
    case None{}:
      None{}
    case Some{ReadBlobs{rev, xs}}:
      read_blobs.push(rev, read_exact(32n, xs))

def read_txids.loop(n: Nat, acc: Maybe<&2, ReadBlobs>) -> Maybe<&2, ReadBlobs>:
  match n:
    case 0n:
      read_blobs.finish(acc)
    case 1n+k:
      read_txids.loop(k, read_txids.step(acc))

def read_txids(n: Nat, xs: +List<U32>) -> Maybe<&2, ReadBlobs>:
  read_txids.loop(n, Some{ReadBlobs{[], xs}})

type ReadOptBlob is Data:
  ReadOptBlob{val: Maybe<&2, +List<U32>>, rest: +List<U32>}

def read_opt_blob.some(r: Maybe<&2, ReadBytes>) -> Maybe<&2, ReadOptBlob>:
  match r:
    case None{}:
      None{}
    case Some{ReadBytes{v, rest}}:
      Some{ReadOptBlob{Some{v}, rest}}

def read_opt_blob.tag(is0: Bool, is1: Bool, rest: +List<U32>) -> Maybe<&2, ReadOptBlob>:
  match is0 is1:
    case True{} _:
      Some{ReadOptBlob{None{}, rest}}
    case _ True{}:
      read_opt_blob.some(read_blob(rest))
    case _ _:
      None{}

def read_opt_blob(xs: +List<U32>) -> Maybe<&2, ReadOptBlob>:
  match xs:
    case +tag <> rest:
      read_opt_blob.tag(U32.is_eq(tag, 0), U32.is_eq(tag, 1), rest)
    case Nil{}:
      None{}

def enc_opt_blob(m: Maybe<&2, +List<U32>>) -> +List<U32>:
  match m:
    case None{}:
      [0]
    case Some{bs}:
      1 <> enc_blob(bs)

def count_blobs.go(xs: +List<+List<U32>>, acc: U32) -> U32:
  match xs:
    case Nil{}:
      acc
    case _ <> t:
      count_blobs.go(t, U32.add(acc, 1))

def enc_blobs.body(xs: +List<+List<U32>>) -> +List<U32>:
  match xs:
    case Nil{}:
      []
    case h <> t:
      app(enc_blob(h), enc_blobs.body(t))

def enc_blobs(+xs: +List<+List<U32>>) -> +List<U32>:
  app(u16_le(count_blobs.go(xs, 0)), enc_blobs.body(xs))

def enc_txids.body(xs: +List<+List<U32>>) -> +List<U32>:
  match xs:
    case Nil{}:
      []
    case h <> t:
      app(h, enc_txids.body(t))

def enc_txids(+xs: +List<+List<U32>>) -> +List<U32>:
  app(u16_le(count_blobs.go(xs, 0)), enc_txids.body(xs))

# ==============================================================================
# WST1 Encoder + EVS1 Encoder
# ==============================================================================

def count_txouts(xs: +List<Tx.TxOutBytes>, acc: U32) -> U32:
  match xs:
    case Nil{}:
      acc
    case _ <> t:
      count_txouts(t, U32.add(acc, 1))

def enc_txouts(xs: +List<Tx.TxOutBytes>) -> +List<U32>:
  match xs:
    case Nil{}:
      []
    case Tx.TxOutBytes{sat, sc} <> t:
      app(app(sat, enc_blob(sc)), enc_txouts(t))

def count_sources(xs: +List<Value.SourceOutput>, acc: U32) -> U32:
  match xs:
    case Nil{}:
      acc
    case _ <> t:
      count_sources(t, U32.add(acc, 1))

def enc_sources.body(xs: +List<Value.SourceOutput>) -> +List<U32>:
  match xs:
    case Nil{}:
      []
    case Value.SourceOutput{txid, +outs} <> t:
      app(app(txid, app(u16_le(count_txouts(outs, 0)), enc_txouts(outs))), enc_sources.body(t))

def enc_sources(+xs: +List<Value.SourceOutput>) -> +List<U32>:
  app(u16_le(count_sources(xs, 0)), enc_sources.body(xs))

def count_outpoints(xs: +List<Outpoint.Outpoint>, acc: U32) -> U32:
  match xs:
    case Nil{}:
      acc
    case _ <> t:
      count_outpoints(t, U32.add(acc, 1))

def enc_outpoints.body(xs: +List<Outpoint.Outpoint>) -> +List<U32>:
  match xs:
    case Nil{}:
      []
    case Outpoint.Outpoint{txid, vout} <> t:
      app(app(txid, u32_le(vout)), enc_outpoints.body(t))

def enc_outpoints(+xs: +List<Outpoint.Outpoint>) -> +List<U32>:
  app(u16_le(count_outpoints(xs, 0)), enc_outpoints.body(xs))

def count_draft_outs(xs: +List<Actions.DraftOutputSpec>, acc: U32) -> U32:
  match xs:
    case Nil{}:
      acc
    case _ <> t:
      count_draft_outs(t, U32.add(acc, 1))

def enc_draft_outs.body(xs: +List<Actions.DraftOutputSpec>) -> +List<U32>:
  match xs:
    case Nil{}:
      []
    case Actions.DraftOutputSpec{idx, basket, tags, ci} <> t:
      item = app(u32_le(idx), app(enc_opt_blob(basket), app(enc_blobs(tags), enc_opt_blob(ci))))
      app(item, enc_draft_outs.body(t))

def enc_draft_outs(+xs: +List<Actions.DraftOutputSpec>) -> +List<U32>:
  app(u16_le(count_draft_outs(xs, 0)), enc_draft_outs.body(xs))

def enc_draft_state(st: Actions.DraftState) -> U32:
  match st:
    case Actions.Pending{}:
      0
    case Actions.Signed{}:
      1
    case Actions.Aborted{}:
      2

def count_drafts(xs: +List<Actions.Draft>, acc: U32) -> U32:
  match xs:
    case Nil{}:
      acc
    case _ <> t:
      count_drafts(t, U32.add(acc, 1))

def enc_drafts.body(xs: +List<Actions.Draft>) -> +List<U32>:
  match xs:
    case Nil{}:
      []
    case Actions.Draft{ref, tx, srcs, resv, nouts, dst} <> t:
      p1 = app(enc_blob(ref), enc_draft_state(dst) <> enc_blob(Tx.serialize(tx)))
      p2 = app(enc_sources(srcs), app(enc_outpoints(resv), enc_draft_outs(nouts)))
      app(app(p1, p2), enc_drafts.body(t))

def enc_drafts(+xs: +List<Actions.Draft>) -> +List<U32>:
  app(u16_le(count_drafts(xs, 0)), enc_drafts.body(xs))

def enc_local_status(st: Actions.OutputStatus) -> +List<U32>:
  match st:
    case Actions.Unspent{}:
      [0]
    case Actions.Reserved{ref}:
      1 <> enc_blob(ref)
    case Actions.Spent{}:
      [2]
    case Actions.ChainObserved{_, _, _}:
      []

def enc_inclusion(evidence: Actions.ChainInclusion) -> +List<U32>:
  match evidence:
    case Actions.ChainInclusion{height, id}:
      app(U64.to_le_bytes(height), id)

def enc_chain_funding(funding: Maybe<&2, Actions.ChainInclusion>) -> +List<U32>:
  match funding:
    case None{}:
      enc_opt_blob(None{})
    case Some{value}:
      enc_opt_blob(Some{enc_inclusion(value)})

def enc_chain_spend(spending: Maybe<&2, Actions.ChainSpend>) -> +List<U32>:
  match spending:
    case None{}:
      enc_opt_blob(None{})
    case Some{Actions.ChainSpend{txid, anchor}}:
      enc_opt_blob(Some{app(txid, enc_inclusion(anchor))})

def enc_out_status(status: Actions.OutputStatus) -> +List<U32>:
  match status:
    case Actions.ChainObserved{local, funding, spending}:
      3 <> app(enc_local_status(local), app(enc_chain_funding(funding), enc_chain_spend(spending)))
    case _:
      enc_local_status(status)

def state_version(outputs: +List<Actions.TrackedOutput>) -> U32:
  match outputs:
    case Nil{}:
      1
    case Actions.TrackedOutput{_, _, _, _, _, _, Actions.ChainObserved{_, _, _}} <> _:
      2
    case _ <> tail:
      state_version(tail)

def count_tracked(xs: +List<Actions.TrackedOutput>, acc: U32) -> U32:
  match xs:
    case Nil{}:
      acc
    case _ <> t:
      count_tracked(t, U32.add(acc, 1))

def enc_tracked.body(xs: +List<Actions.TrackedOutput>) -> +List<U32>:
  match xs:
    case Nil{}:
      []
    case Actions.TrackedOutput{Outpoint.Outpoint{txid, vout}, sat, sc, basket, tags, ci, st} <> t:
      p1 = app(txid, app(u32_le(vout), app(U64.to_le_bytes(sat), enc_blob(sc))))
      p2 = app(enc_opt_blob(basket), app(enc_blobs(tags), app(enc_opt_blob(ci), enc_out_status(st))))
      app(app(p1, p2), enc_tracked.body(t))

def enc_tracked(+xs: +List<Actions.TrackedOutput>) -> +List<U32>:
  app(u16_le(count_tracked(xs, 0)), enc_tracked.body(xs))

def encode_wallet_state(st: Actions.WalletState) -> +List<U32>:
  match st:
    case Actions.WalletState{drafts, released, +outputs, no_send}:
      b1 = app([87, 83, 84, state_version(outputs)], enc_drafts(drafts))
      b2 = app(enc_blobs(released), app(enc_tracked(outputs), enc_txids(no_send)))
      app(b1, b2)

def count_events(xs: +List<Actions.AdapterEvent>, acc: U32) -> U32:
  match xs:
    case Nil{}:
      acc
    case _ <> t:
      count_events(t, U32.add(acc, 1))

def enc_events.body(xs: +List<Actions.AdapterEvent>) -> +List<U32>:
  match xs:
    case Nil{}:
      []
    case Actions.Broadcast{txid} <> t:
      app(0 <> txid, enc_events.body(t))
    case Actions.StoreInternalized{txid} <> t:
      app(1 <> txid, enc_events.body(t))
    case Actions.NoSend{txid} <> t:
      app(2 <> txid, enc_events.body(t))
    case Actions.SendWith{txids} <> t:
      app(3 <> enc_txids(txids), enc_events.body(t))

def encode_events(+xs: +List<Actions.AdapterEvent>) -> +List<U32>:
  app(u16_le(count_events(xs, 0)), enc_events.body(xs))

# ==============================================================================
# WST1 Decoders (tail-loop pattern, zero mutual recursion)
# ==============================================================================

type ReadTxOuts is Data:
  ReadTxOuts{items: +List<Tx.TxOutBytes>, rest: +List<U32>}

def rev_txouts.go(xs: +List<Tx.TxOutBytes>, acc: +List<Tx.TxOutBytes>) -> +List<Tx.TxOutBytes>:
  match xs:
    case Nil{}:
      acc
    case h <> t:
      rev_txouts.go(t, h <> acc)

def read_txouts.sc(rev: +List<Tx.TxOutBytes>, sat: +List<U32>, r: Maybe<&2, ReadBytes>) -> Maybe<&2, ReadTxOuts>:
  match r:
    case None{}:
      None{}
    case Some{ReadBytes{sc, rest}}:
      Some{ReadTxOuts{Tx.TxOutBytes{sat, sc} <> rev, rest}}

def read_txouts.sat(rev: +List<Tx.TxOutBytes>, r: Maybe<&2, ReadBytes>) -> Maybe<&2, ReadTxOuts>:
  match r:
    case None{}:
      None{}
    case Some{ReadBytes{sat, rest}}:
      read_txouts.sc(rev, sat, read_blob(rest))

def read_txouts.step(m: Maybe<&2, ReadTxOuts>) -> Maybe<&2, ReadTxOuts>:
  match m:
    case None{}:
      None{}
    case Some{ReadTxOuts{rev, xs}}:
      read_txouts.sat(rev, read_exact(8n, xs))

def read_txouts.finish(m: Maybe<&2, ReadTxOuts>) -> Maybe<&2, ReadTxOuts>:
  match m:
    case None{}:
      None{}
    case Some{ReadTxOuts{rev, rest}}:
      Some{ReadTxOuts{rev_txouts.go(rev, []), rest}}

def read_txouts.loop(n: Nat, acc: Maybe<&2, ReadTxOuts>) -> Maybe<&2, ReadTxOuts>:
  match n:
    case 0n:
      read_txouts.finish(acc)
    case 1n+k:
      read_txouts.loop(k, read_txouts.step(acc))

def read_txouts(n: Nat, xs: +List<U32>) -> Maybe<&2, ReadTxOuts>:
  read_txouts.loop(n, Some{ReadTxOuts{[], xs}})

type ReadSources is Data:
  ReadSources{items: +List<Value.SourceOutput>, rest: +List<U32>}

def rev_sources.go(xs: +List<Value.SourceOutput>, acc: +List<Value.SourceOutput>) -> +List<Value.SourceOutput>:
  match xs:
    case Nil{}:
      acc
    case h <> t:
      rev_sources.go(t, h <> acc)

def read_sources.outs(rev: +List<Value.SourceOutput>, txid: +List<U32>, r: Maybe<&2, ReadTxOuts>) -> Maybe<&2, ReadSources>:
  match r:
    case None{}:
      None{}
    case Some{ReadTxOuts{outs, rest}}:
      Some{ReadSources{Value.SourceOutput{txid, outs} <> rev, rest}}

def read_sources.cnt(rev: +List<Value.SourceOutput>, txid: +List<U32>, r: Maybe<&2, ReadU32>) -> Maybe<&2, ReadSources>:
  match r:
    case None{}:
      None{}
    case Some{ReadU32{n, rest}}:
      read_sources.outs(rev, txid, read_txouts(U32.to_nat(n), rest))

def read_sources.txid(rev: +List<Value.SourceOutput>, r: Maybe<&2, ReadBytes>) -> Maybe<&2, ReadSources>:
  match r:
    case None{}:
      None{}
    case Some{ReadBytes{txid, rest}}:
      read_sources.cnt(rev, txid, read_u16(rest))

def read_sources.step(m: Maybe<&2, ReadSources>) -> Maybe<&2, ReadSources>:
  match m:
    case None{}:
      None{}
    case Some{ReadSources{rev, xs}}:
      read_sources.txid(rev, read_exact(32n, xs))

def read_sources.finish(m: Maybe<&2, ReadSources>) -> Maybe<&2, ReadSources>:
  match m:
    case None{}:
      None{}
    case Some{ReadSources{rev, rest}}:
      Some{ReadSources{rev_sources.go(rev, []), rest}}

def read_sources.loop(n: Nat, acc: Maybe<&2, ReadSources>) -> Maybe<&2, ReadSources>:
  match n:
    case 0n:
      read_sources.finish(acc)
    case 1n+k:
      read_sources.loop(k, read_sources.step(acc))

def read_sources(n: Nat, xs: +List<U32>) -> Maybe<&2, ReadSources>:
  read_sources.loop(n, Some{ReadSources{[], xs}})

type ReadOutpoints is Data:
  ReadOutpoints{items: +List<Outpoint.Outpoint>, rest: +List<U32>}

def rev_outpoints.go(xs: +List<Outpoint.Outpoint>, acc: +List<Outpoint.Outpoint>) -> +List<Outpoint.Outpoint>:
  match xs:
    case Nil{}:
      acc
    case h <> t:
      rev_outpoints.go(t, h <> acc)

def read_outpoints.vout(rev: +List<Outpoint.Outpoint>, txid: +List<U32>, r: Maybe<&2, ReadU32>) -> Maybe<&2, ReadOutpoints>:
  match r:
    case None{}:
      None{}
    case Some{ReadU32{vout, rest}}:
      Some{ReadOutpoints{Outpoint.Outpoint{txid, vout} <> rev, rest}}

def read_outpoints.txid(rev: +List<Outpoint.Outpoint>, r: Maybe<&2, ReadBytes>) -> Maybe<&2, ReadOutpoints>:
  match r:
    case None{}:
      None{}
    case Some{ReadBytes{txid, rest}}:
      read_outpoints.vout(rev, txid, read_u32(rest))

def read_outpoints.step(m: Maybe<&2, ReadOutpoints>) -> Maybe<&2, ReadOutpoints>:
  match m:
    case None{}:
      None{}
    case Some{ReadOutpoints{rev, xs}}:
      read_outpoints.txid(rev, read_exact(32n, xs))

def read_outpoints.finish(m: Maybe<&2, ReadOutpoints>) -> Maybe<&2, ReadOutpoints>:
  match m:
    case None{}:
      None{}
    case Some{ReadOutpoints{rev, rest}}:
      Some{ReadOutpoints{rev_outpoints.go(rev, []), rest}}

def read_outpoints.loop(n: Nat, acc: Maybe<&2, ReadOutpoints>) -> Maybe<&2, ReadOutpoints>:
  match n:
    case 0n:
      read_outpoints.finish(acc)
    case 1n+k:
      read_outpoints.loop(k, read_outpoints.step(acc))

def read_outpoints(n: Nat, xs: +List<U32>) -> Maybe<&2, ReadOutpoints>:
  read_outpoints.loop(n, Some{ReadOutpoints{[], xs}})

type ReadDraftOuts is Data:
  ReadDraftOuts{items: +List<Actions.DraftOutputSpec>, rest: +List<U32>}

def rev_draft_outs.go(xs: +List<Actions.DraftOutputSpec>, acc: +List<Actions.DraftOutputSpec>) -> +List<Actions.DraftOutputSpec>:
  match xs:
    case Nil{}:
      acc
    case h <> t:
      rev_draft_outs.go(t, h <> acc)

def read_draft_outs.ci(rev: +List<Actions.DraftOutputSpec>, idx: U32, basket: Maybe<&2, +List<U32>>, tags: +List<+List<U32>>, r: Maybe<&2, ReadOptBlob>) -> Maybe<&2, ReadDraftOuts>:
  match r:
    case None{}:
      None{}
    case Some{ReadOptBlob{ci, rest}}:
      Some{ReadDraftOuts{Actions.DraftOutputSpec{idx, basket, tags, ci} <> rev, rest}}

def read_draft_outs.tags(rev: +List<Actions.DraftOutputSpec>, idx: U32, basket: Maybe<&2, +List<U32>>, r: Maybe<&2, ReadBlobs>) -> Maybe<&2, ReadDraftOuts>:
  match r:
    case None{}:
      None{}
    case Some{ReadBlobs{tags, rest}}:
      read_draft_outs.ci(rev, idx, basket, tags, read_opt_blob(rest))

def read_draft_outs.tcnt(rev: +List<Actions.DraftOutputSpec>, idx: U32, basket: Maybe<&2, +List<U32>>, r: Maybe<&2, ReadU32>) -> Maybe<&2, ReadDraftOuts>:
  match r:
    case None{}:
      None{}
    case Some{ReadU32{nt, rest}}:
      read_draft_outs.tags(rev, idx, basket, read_blobs(U32.to_nat(nt), rest))

def read_draft_outs.bask(rev: +List<Actions.DraftOutputSpec>, idx: U32, r: Maybe<&2, ReadOptBlob>) -> Maybe<&2, ReadDraftOuts>:
  match r:
    case None{}:
      None{}
    case Some{ReadOptBlob{basket, rest}}:
      read_draft_outs.tcnt(rev, idx, basket, read_u16(rest))

def read_draft_outs.idx(rev: +List<Actions.DraftOutputSpec>, r: Maybe<&2, ReadU32>) -> Maybe<&2, ReadDraftOuts>:
  match r:
    case None{}:
      None{}
    case Some{ReadU32{idx, rest}}:
      read_draft_outs.bask(rev, idx, read_opt_blob(rest))

def read_draft_outs.step(m: Maybe<&2, ReadDraftOuts>) -> Maybe<&2, ReadDraftOuts>:
  match m:
    case None{}:
      None{}
    case Some{ReadDraftOuts{rev, xs}}:
      read_draft_outs.idx(rev, read_u32(xs))

def read_draft_outs.finish(m: Maybe<&2, ReadDraftOuts>) -> Maybe<&2, ReadDraftOuts>:
  match m:
    case None{}:
      None{}
    case Some{ReadDraftOuts{rev, rest}}:
      Some{ReadDraftOuts{rev_draft_outs.go(rev, []), rest}}

def read_draft_outs.loop(n: Nat, acc: Maybe<&2, ReadDraftOuts>) -> Maybe<&2, ReadDraftOuts>:
  match n:
    case 0n:
      read_draft_outs.finish(acc)
    case 1n+k:
      read_draft_outs.loop(k, read_draft_outs.step(acc))

def read_draft_outs(n: Nat, xs: +List<U32>) -> Maybe<&2, ReadDraftOuts>:
  read_draft_outs.loop(n, Some{ReadDraftOuts{[], xs}})

def decode_draft_state.sel(b0: Bool, b1: Bool, b2: Bool) -> Maybe<Actions.DraftState>:
  match b0 b1 b2:
    case True{} _ _:
      Some{Actions.Pending{}}
    case _ True{} _:
      Some{Actions.Signed{}}
    case _ _ True{}:
      Some{Actions.Aborted{}}
    case _ _ _:
      None{}

type ReadDrafts is Data:
  ReadDrafts{items: +List<Actions.Draft>, rest: +List<U32>}

def rev_drafts.go(xs: +List<Actions.Draft>, acc: +List<Actions.Draft>) -> +List<Actions.Draft>:
  match xs:
    case Nil{}:
      acc
    case h <> t:
      rev_drafts.go(t, h <> acc)

def read_drafts.nouts(rev: +List<Actions.Draft>, ref: +List<U32>, tx: Tx.TransactionBytes, srcs: +List<Value.SourceOutput>, resv: +List<Outpoint.Outpoint>, dst: Actions.DraftState, r: Maybe<&2, ReadDraftOuts>) -> Maybe<&2, ReadDrafts>:
  match r:
    case None{}:
      None{}
    case Some{ReadDraftOuts{nouts, rest}}:
      Some{ReadDrafts{Actions.Draft{ref, tx, srcs, resv, nouts, dst} <> rev, rest}}

def read_drafts.ncnt(rev: +List<Actions.Draft>, ref: +List<U32>, tx: Tx.TransactionBytes, srcs: +List<Value.SourceOutput>, resv: +List<Outpoint.Outpoint>, dst: Actions.DraftState, r: Maybe<&2, ReadU32>) -> Maybe<&2, ReadDrafts>:
  match r:
    case None{}:
      None{}
    case Some{ReadU32{nn, rest}}:
      read_drafts.nouts(rev, ref, tx, srcs, resv, dst, read_draft_outs(U32.to_nat(nn), rest))

def read_drafts.resv(rev: +List<Actions.Draft>, ref: +List<U32>, tx: Tx.TransactionBytes, srcs: +List<Value.SourceOutput>, dst: Actions.DraftState, r: Maybe<&2, ReadOutpoints>) -> Maybe<&2, ReadDrafts>:
  match r:
    case None{}:
      None{}
    case Some{ReadOutpoints{resv, rest}}:
      read_drafts.ncnt(rev, ref, tx, srcs, resv, dst, read_u16(rest))

def read_drafts.rcnt(rev: +List<Actions.Draft>, ref: +List<U32>, tx: Tx.TransactionBytes, srcs: +List<Value.SourceOutput>, dst: Actions.DraftState, r: Maybe<&2, ReadU32>) -> Maybe<&2, ReadDrafts>:
  match r:
    case None{}:
      None{}
    case Some{ReadU32{nr, rest}}:
      read_drafts.resv(rev, ref, tx, srcs, dst, read_outpoints(U32.to_nat(nr), rest))

def read_drafts.srcs(rev: +List<Actions.Draft>, ref: +List<U32>, tx: Tx.TransactionBytes, dst: Actions.DraftState, r: Maybe<&2, ReadSources>) -> Maybe<&2, ReadDrafts>:
  match r:
    case None{}:
      None{}
    case Some{ReadSources{srcs, rest}}:
      read_drafts.rcnt(rev, ref, tx, srcs, dst, read_u16(rest))

def read_drafts.scnt(rev: +List<Actions.Draft>, ref: +List<U32>, tx: Tx.TransactionBytes, dst: Actions.DraftState, r: Maybe<&2, ReadU32>) -> Maybe<&2, ReadDrafts>:
  match r:
    case None{}:
      None{}
    case Some{ReadU32{ns, rest}}:
      read_drafts.srcs(rev, ref, tx, dst, read_sources(U32.to_nat(ns), rest))

def read_drafts.tx_parsed(rev: +List<Actions.Draft>, ref: +List<U32>, dst: Actions.DraftState, rest: +List<U32>, p: Result<&2, &2, Tx.TxWireError, Tx.TransactionBytes>) -> Maybe<&2, ReadDrafts>:
  match p:
    case Fail{_}:
      None{}
    case Done{tx}:
      read_drafts.scnt(rev, ref, tx, dst, read_u16(rest))

def read_drafts.tx(rev: +List<Actions.Draft>, ref: +List<U32>, dst: Actions.DraftState, r: Maybe<&2, ReadBytes>) -> Maybe<&2, ReadDrafts>:
  match r:
    case None{}:
      None{}
    case Some{ReadBytes{tx_bs, rest}}:
      read_drafts.tx_parsed(rev, ref, dst, rest, Tx.deserialize_checked(tx_bs))

def read_drafts.st_sel(rev: +List<Actions.Draft>, ref: +List<U32>, rest: +List<U32>, md: Maybe<Actions.DraftState>) -> Maybe<&2, ReadDrafts>:
  match md:
    case None{}:
      None{}
    case Some{dst}:
      read_drafts.tx(rev, ref, dst, read_blob(rest))

def read_drafts.st(rev: +List<Actions.Draft>, ref: +List<U32>, r: Maybe<&2, ReadU32>) -> Maybe<&2, ReadDrafts>:
  match r:
    case None{}:
      None{}
    case Some{ReadU32{+tag, rest}}:
      read_drafts.st_sel(rev, ref, rest, decode_draft_state.sel(U32.is_eq(tag, 0), U32.is_eq(tag, 1), U32.is_eq(tag, 2)))

def read_drafts.ref(rev: +List<Actions.Draft>, r: Maybe<&2, ReadBytes>) -> Maybe<&2, ReadDrafts>:
  match r:
    case None{}:
      None{}
    case Some{ReadBytes{ref, rest}}:
      read_drafts.st(rev, ref, read_u8(rest))

def read_drafts.step(m: Maybe<&2, ReadDrafts>) -> Maybe<&2, ReadDrafts>:
  match m:
    case None{}:
      None{}
    case Some{ReadDrafts{rev, xs}}:
      read_drafts.ref(rev, read_blob(xs))

def read_drafts.finish(m: Maybe<&2, ReadDrafts>) -> Maybe<&2, ReadDrafts>:
  match m:
    case None{}:
      None{}
    case Some{ReadDrafts{rev, rest}}:
      Some{ReadDrafts{rev_drafts.go(rev, []), rest}}

def read_drafts.loop(n: Nat, acc: Maybe<&2, ReadDrafts>) -> Maybe<&2, ReadDrafts>:
  match n:
    case 0n:
      read_drafts.finish(acc)
    case 1n+k:
      read_drafts.loop(k, read_drafts.step(acc))

def read_drafts(n: Nat, xs: +List<U32>) -> Maybe<&2, ReadDrafts>:
  read_drafts.loop(n, Some{ReadDrafts{[], xs}})

type ReadOutStatus is Data:
  ReadOutStatus{val: Actions.OutputStatus, rest: +List<U32>}

def read_out_status.resv(r: Maybe<&2, ReadBytes>) -> Maybe<&2, ReadOutStatus>:
  match r:
    case None{}:
      None{}
    case Some{ReadBytes{ref, rest}}:
      Some{ReadOutStatus{Actions.Reserved{ref}, rest}}

def read_out_status.tag(b0: Bool, b1: Bool, b2: Bool, rest: +List<U32>) -> Maybe<&2, ReadOutStatus>:
  match b0 b1 b2:
    case True{} _ _:
      Some{ReadOutStatus{Actions.Unspent{}, rest}}
    case _ True{} _:
      read_out_status.resv(read_blob(rest))
    case _ _ True{}:
      Some{ReadOutStatus{Actions.Spent{}, rest}}
    case _ _ _:
      None{}

def read_local_status(xs: +List<U32>) -> Maybe<&2, ReadOutStatus>:
  match xs:
    case +tag <> rest:
      read_out_status.tag(U32.is_eq(tag, 0), U32.is_eq(tag, 1), U32.is_eq(tag, 2), rest)
    case Nil{}:
      None{}

def parse_inclusion.id(height: U64.U64, parsed: Maybe<&2, ReadBytes>) -> Maybe<&2, Actions.ChainInclusion>:
  match parsed:
    case Some{ReadBytes{id, Nil{}}}:
      Some{Actions.ChainInclusion{height, id}}
    case _:
      None{}

def parse_inclusion(parsed: Maybe<&2, ReadU64>) -> Maybe<&2, Actions.ChainInclusion>:
  match parsed:
    case Some{ReadU64{height, rest}}:
      parse_inclusion.id(height, read_exact(32n, rest))
    case None{}:
      None{}

def parse_funding.some(parsed: Maybe<&2, Actions.ChainInclusion>) -> Maybe<&2, Maybe<&2, Actions.ChainInclusion>>:
  match parsed:
    case Some{entry}:
      Some{Some{entry}}
    case None{}:
      None{}

def parse_funding(value: Maybe<&2, +List<U32>>) -> Maybe<&2, Maybe<&2, Actions.ChainInclusion>>:
  match value:
    case None{}:
      Some{None{}}
    case Some{bytes}:
      parse_funding.some(parse_inclusion(read_u64(bytes)))

def parse_spending.inclusion(txid: +List<U32>, parsed: Maybe<&2, Actions.ChainInclusion>) -> Maybe<&2, Maybe<&2, Actions.ChainSpend>>:
  match parsed:
    case Some{entry}:
      Some{Some{Actions.ChainSpend{txid, entry}}}
    case None{}:
      None{}

def parse_spending.txid(parsed: Maybe<&2, ReadBytes>) -> Maybe<&2, Maybe<&2, Actions.ChainSpend>>:
  match parsed:
    case Some{ReadBytes{txid, rest}}:
      parse_spending.inclusion(txid, parse_inclusion(read_u64(rest)))
    case None{}:
      None{}

def parse_spending(value: Maybe<&2, +List<U32>>) -> Maybe<&2, Maybe<&2, Actions.ChainSpend>>:
  match value:
    case None{}:
      Some{None{}}
    case Some{bytes}:
      parse_spending.txid(read_exact(32n, bytes))

def read_observed.done(funding: Maybe<&2, Maybe<&2, Actions.ChainInclusion>>, spending: Maybe<&2, Maybe<&2, Actions.ChainSpend>>, local: Actions.OutputStatus, rest: +List<U32>) -> Maybe<&2, ReadOutStatus>:
  match funding spending:
    case Some{None{}} Some{None{}}:
      None{}
    case Some{f} Some{s}:
      Some{ReadOutStatus{Actions.ChainObserved{local, f, s}, rest}}
    case _ _:
      None{}

def read_observed.spending(parsed: Maybe<&2, ReadOptBlob>, funding: Maybe<&2, +List<U32>>, local: Actions.OutputStatus) -> Maybe<&2, ReadOutStatus>:
  match parsed:
    case Some{ReadOptBlob{value, rest}}:
      read_observed.done(parse_funding(funding), parse_spending(value), local, rest)
    case None{}:
      None{}

def read_observed.funding(parsed: Maybe<&2, ReadOptBlob>, local: Actions.OutputStatus) -> Maybe<&2, ReadOutStatus>:
  match parsed:
    case Some{ReadOptBlob{value, rest}}:
      read_observed.spending(read_opt_blob(rest), value, local)
    case None{}:
      None{}

def read_observed(parsed: Maybe<&2, ReadOutStatus>) -> Maybe<&2, ReadOutStatus>:
  match parsed:
    case Some{ReadOutStatus{local, rest}}:
      read_observed.funding(read_opt_blob(rest), local)
    case None{}:
      None{}

def read_out_status.kind(observed: Bool, tag: U32, rest: +List<U32>) -> Maybe<&2, ReadOutStatus>:
  match observed:
    case True{}:
      read_observed(read_local_status(rest))
    case False{}:
      read_local_status(tag <> rest)

def read_out_status(xs: +List<U32>) -> Maybe<&2, ReadOutStatus>:
  match xs:
    case +tag <> rest:
      read_out_status.kind(U32.is_eq(tag, 3), tag, rest)
    case Nil{}:
      None{}

type ReadTracked is Data:
  ReadTracked{items: +List<Actions.TrackedOutput>, rest: +List<U32>}

def rev_tracked.go(xs: +List<Actions.TrackedOutput>, acc: +List<Actions.TrackedOutput>) -> +List<Actions.TrackedOutput>:
  match xs:
    case Nil{}:
      acc
    case h <> t:
      rev_tracked.go(t, h <> acc)

def read_tracked.st(rev: +List<Actions.TrackedOutput>, txid: +List<U32>, vout: U32, sat: U64.U64, sc: +List<U32>, basket: Maybe<&2, +List<U32>>, tags: +List<+List<U32>>, ci: Maybe<&2, +List<U32>>, r: Maybe<&2, ReadOutStatus>) -> Maybe<&2, ReadTracked>:
  match r:
    case None{}:
      None{}
    case Some{ReadOutStatus{st, rest}}:
      Some{ReadTracked{Actions.TrackedOutput{Outpoint.Outpoint{txid, vout}, sat, sc, basket, tags, ci, st} <> rev, rest}}

def read_tracked.ci(rev: +List<Actions.TrackedOutput>, txid: +List<U32>, vout: U32, sat: U64.U64, sc: +List<U32>, basket: Maybe<&2, +List<U32>>, tags: +List<+List<U32>>, r: Maybe<&2, ReadOptBlob>) -> Maybe<&2, ReadTracked>:
  match r:
    case None{}:
      None{}
    case Some{ReadOptBlob{ci, rest}}:
      read_tracked.st(rev, txid, vout, sat, sc, basket, tags, ci, read_out_status(rest))

def read_tracked.tags(rev: +List<Actions.TrackedOutput>, txid: +List<U32>, vout: U32, sat: U64.U64, sc: +List<U32>, basket: Maybe<&2, +List<U32>>, r: Maybe<&2, ReadBlobs>) -> Maybe<&2, ReadTracked>:
  match r:
    case None{}:
      None{}
    case Some{ReadBlobs{tags, rest}}:
      read_tracked.ci(rev, txid, vout, sat, sc, basket, tags, read_opt_blob(rest))

def read_tracked.tcnt(rev: +List<Actions.TrackedOutput>, txid: +List<U32>, vout: U32, sat: U64.U64, sc: +List<U32>, basket: Maybe<&2, +List<U32>>, r: Maybe<&2, ReadU32>) -> Maybe<&2, ReadTracked>:
  match r:
    case None{}:
      None{}
    case Some{ReadU32{nt, rest}}:
      read_tracked.tags(rev, txid, vout, sat, sc, basket, read_blobs(U32.to_nat(nt), rest))

def read_tracked.bask(rev: +List<Actions.TrackedOutput>, txid: +List<U32>, vout: U32, sat: U64.U64, sc: +List<U32>, r: Maybe<&2, ReadOptBlob>) -> Maybe<&2, ReadTracked>:
  match r:
    case None{}:
      None{}
    case Some{ReadOptBlob{basket, rest}}:
      read_tracked.tcnt(rev, txid, vout, sat, sc, basket, read_u16(rest))

def read_tracked.sc(rev: +List<Actions.TrackedOutput>, txid: +List<U32>, vout: U32, sat: U64.U64, r: Maybe<&2, ReadBytes>) -> Maybe<&2, ReadTracked>:
  match r:
    case None{}:
      None{}
    case Some{ReadBytes{sc, rest}}:
      read_tracked.bask(rev, txid, vout, sat, sc, read_opt_blob(rest))

def read_tracked.sat(rev: +List<Actions.TrackedOutput>, txid: +List<U32>, vout: U32, r: Maybe<&2, ReadU64>) -> Maybe<&2, ReadTracked>:
  match r:
    case None{}:
      None{}
    case Some{ReadU64{sat, rest}}:
      read_tracked.sc(rev, txid, vout, sat, read_blob(rest))

def read_tracked.vout(rev: +List<Actions.TrackedOutput>, txid: +List<U32>, r: Maybe<&2, ReadU32>) -> Maybe<&2, ReadTracked>:
  match r:
    case None{}:
      None{}
    case Some{ReadU32{vout, rest}}:
      read_tracked.sat(rev, txid, vout, read_u64(rest))

def read_tracked.txid(rev: +List<Actions.TrackedOutput>, r: Maybe<&2, ReadBytes>) -> Maybe<&2, ReadTracked>:
  match r:
    case None{}:
      None{}
    case Some{ReadBytes{txid, rest}}:
      read_tracked.vout(rev, txid, read_u32(rest))

def read_tracked.step(m: Maybe<&2, ReadTracked>) -> Maybe<&2, ReadTracked>:
  match m:
    case None{}:
      None{}
    case Some{ReadTracked{rev, xs}}:
      read_tracked.txid(rev, read_exact(32n, xs))

def read_tracked.finish(m: Maybe<&2, ReadTracked>) -> Maybe<&2, ReadTracked>:
  match m:
    case None{}:
      None{}
    case Some{ReadTracked{rev, rest}}:
      Some{ReadTracked{rev_tracked.go(rev, []), rest}}

def read_tracked.loop(n: Nat, acc: Maybe<&2, ReadTracked>) -> Maybe<&2, ReadTracked>:
  match n:
    case 0n:
      read_tracked.finish(acc)
    case 1n+k:
      read_tracked.loop(k, read_tracked.step(acc))

def read_tracked(n: Nat, xs: +List<U32>) -> Maybe<&2, ReadTracked>:
  read_tracked.loop(n, Some{ReadTracked{[], xs}})

def decode_ws.done(drafts: +List<Actions.Draft>, rel: +List<+List<U32>>, outs: +List<Actions.TrackedOutput>, r: Maybe<&2, ReadBlobs>) -> Maybe<&2, Actions.WalletState>:
  match r:
    case Some{ReadBlobs{nosend, Nil{}}}:
      Some{Actions.WalletState{drafts, rel, outs, nosend}}
    case _:
      None{}

def decode_ws.ncnt(drafts: +List<Actions.Draft>, rel: +List<+List<U32>>, outs: +List<Actions.TrackedOutput>, r: Maybe<&2, ReadU32>) -> Maybe<&2, Actions.WalletState>:
  match r:
    case None{}:
      None{}
    case Some{ReadU32{n, rest}}:
      decode_ws.done(drafts, rel, outs, read_txids(U32.to_nat(n), rest))

def decode_ws.outs(drafts: +List<Actions.Draft>, rel: +List<+List<U32>>, r: Maybe<&2, ReadTracked>) -> Maybe<&2, Actions.WalletState>:
  match r:
    case None{}:
      None{}
    case Some{ReadTracked{outs, rest}}:
      decode_ws.ncnt(drafts, rel, outs, read_u16(rest))

def decode_ws.ocnt(drafts: +List<Actions.Draft>, rel: +List<+List<U32>>, r: Maybe<&2, ReadU32>) -> Maybe<&2, Actions.WalletState>:
  match r:
    case None{}:
      None{}
    case Some{ReadU32{n, rest}}:
      decode_ws.outs(drafts, rel, read_tracked(U32.to_nat(n), rest))

def decode_ws.rel(drafts: +List<Actions.Draft>, r: Maybe<&2, ReadBlobs>) -> Maybe<&2, Actions.WalletState>:
  match r:
    case None{}:
      None{}
    case Some{ReadBlobs{rel, rest}}:
      decode_ws.ocnt(drafts, rel, read_u16(rest))

def decode_ws.rcnt(drafts: +List<Actions.Draft>, r: Maybe<&2, ReadU32>) -> Maybe<&2, Actions.WalletState>:
  match r:
    case None{}:
      None{}
    case Some{ReadU32{n, rest}}:
      decode_ws.rel(drafts, read_blobs(U32.to_nat(n), rest))

def decode_ws.drafts(r: Maybe<&2, ReadDrafts>) -> Maybe<&2, Actions.WalletState>:
  match r:
    case None{}:
      None{}
    case Some{ReadDrafts{drafts, rest}}:
      decode_ws.rcnt(drafts, read_u16(rest))

def decode_ws.dcnt(r: Maybe<&2, ReadU32>) -> Maybe<&2, Actions.WalletState>:
  match r:
    case None{}:
      None{}
    case Some{ReadU32{n, rest}}:
      decode_ws.drafts(read_drafts(U32.to_nat(n), rest))

def decode_ws.magic(ok: Bool, rest: +List<U32>) -> Maybe<&2, Actions.WalletState>:
  match ok:
    case False{}:
      None{}
    case True{}:
      decode_ws.dcnt(read_u16(rest))

def decode_ws.version_matches(ok: Bool, state: Actions.WalletState) -> Maybe<&2, Actions.WalletState>:
  match ok:
    case True{}:
      Some{state}
    case False{}:
      None{}

def decode_ws.version(parsed: Maybe<&2, Actions.WalletState>, v: U32) -> Maybe<&2, Actions.WalletState>:
  match parsed:
    case Some{Actions.WalletState{drafts, released, +outputs, no_send}}:
      decode_ws.version_matches(U32.is_eq(state_version(outputs), v), Actions.WalletState{drafts, released, outputs, no_send})
    case None{}:
      None{}

def decode_wallet_state(bs: +List<U32>) -> Maybe<&2, Actions.WalletState>:
  match bs:
    case w <> s <> t <> +v <> rest:
      decode_ws.version(decode_ws.magic(U32.is_eq(w, 87) && U32.is_eq(s, 83) && U32.is_eq(t, 84) && (U32.is_eq(v, 1) || U32.is_eq(v, 2)), rest), v)
    case _:
      None{}

# ==============================================================================
# Error Mappers
# ==============================================================================

def spv_err_code(e: Package.PackageError) -> +List<U32>:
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
    case Package.EmptyPaymentExpectation{}:
      [1]
    case Package.PaymentScriptMismatch{_}:
      [40]
    case Package.PaymentAmountShort{_}:
      [41]
    case _:
      [9]

def action_err_code(e: Actions.ActionError) -> +List<U32>:
  match e:
    case Actions.DuplicateReference{}:
      [30]
    case Actions.UnknownReference{}:
      [31]
    case Actions.ReleasedReference{}:
      [32]
    case Actions.OutpointAlreadyReserved{}:
      [33]
    case Actions.OutpointNotSpendable{}:
      [34]
    case Actions.DuplicateReservedInput{}:
      [1]
    case Actions.InvalidBeef{pe}:
      spv_err_code(pe)
    case Actions.InvalidDraftTransaction{}:
      [29]
    case Actions.ScriptVerificationFailed{pe}:
      spv_err_code(pe)
    case Actions.InvalidSendWith{}:
      [1]
    case Actions.InvalidTransition{}:
      [35]
    case Actions.InvalidRemittance{_}:
      [29]
    case Actions.OutputIndexOutOfRange{}:
      [1]
    case Actions.Brc29Mismatch{}:
      [36]

def msg_err_code(e: Msg.MsgError) -> +List<U32>:
  match e:
    case Msg.WrongRecipient{}:
      [38]
    case Msg.BadCiphertext{}:
      [25]
    case Msg.BadSignature{}:
      [24]
    case Msg.BadIdentityKey{}:
      [24]
    case Msg.CryptoBackend{}:
      [24]
    case Msg.MissingDependency{}:
      [16]
    case _:
      [29]

# ==============================================================================
# OP 32: BRC-43 DERIVATION
# ==============================================================================

def brc43_level(b0: Bool, b1: Bool, b2: Bool) -> Maybe<Brc43.SecurityLevel>:
  match b0 b1 b2:
    case True{} _ _:
      Some{Brc43.Level0{}}
    case _ True{} _:
      Some{Brc43.Level1{}}
    case _ _ True{}:
      Some{Brc43.Level2{}}
    case _ _ _:
      None{}

def brc43_bool_ok(+x: U32) -> Bool:
  (U32.is_eq(x, 0) || U32.is_eq(x, 1))

def brc43_cp_empty(pub: +List<U32>) -> Bool:
  match pub:
    case Nil{}:
      True{}
    case _:
      False{}

def brc43_cp(b0: Bool, b1: Bool, b2: Bool, empty: Bool, pub: +List<U32>) -> Maybe<&2, Brc43.Counterparty>:
  match b0 b1 b2 empty:
    case True{} _ _ True{}:
      Some{Brc43.Self{}}
    case _ True{} _ True{}:
      Some{Brc43.Anyone{}}
    case _ _ True{} _:
      Some{Brc43.Explicit{pub}}
    case _ _ _ _:
      None{}

def op_brc43.res(r: Result<&2, &2, Common.Diagnostic, Brc43.DerivationResult>) -> +List<U32>:
  match r:
    case Done{Brc43.ChildPublic{sec}}:
      ok_bytes(sec)
    case Done{Brc43.ChildPrivate{sk}}:
      ok_bytes(sk)
    case Done{Brc43.NotPermitted{_}}:
      [37]
    case Fail{_}:
      [24]

def op_brc43.pub(r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> +List<U32>:
  match r:
    case Done{sec}:
      ok_bytes(sec)
    case Fail{_}:
      [24]

def op_brc43.run(want_priv: Bool, for_self: Bool, priv: +List<U32>, inv: Brc43.Invoice43, cp: Brc43.Counterparty) -> +List<U32>:
  match want_priv:
    case True{}:
      op_brc43.res(Brc43.derive_child(priv, inv, cp, Brc43.Private{}))
    case False{}:
      op_brc43.pub(Brc43.derive_public_key_with_target(priv, inv, cp, for_self))

def op_brc43.inv(lvl: Brc43.SecurityLevel, cp: Brc43.Counterparty, rp: Result<&2, &2, Common.Diagnostic, Brc43.ProtocolName>, rk: Result<&2, &2, Common.Diagnostic, Common.KeyId>, for_self: Bool, want_priv: Bool, priv: +List<U32>) -> +List<U32>:
  match rp rk:
    case Done{pn} Done{ki}:
      op_brc43.run(want_priv, for_self, priv, Brc43.Invoice43{lvl, pn, ki}, cp)
    case _ _:
      [29]

def op_brc43.meta(flags_ok: Bool, ml: Maybe<Brc43.SecurityLevel>, mcp: Maybe<&2, Brc43.Counterparty>, proto: +List<U32>, kid: +List<U32>, for_self: Bool, want_priv: Bool, priv: +List<U32>) -> +List<U32>:
  match flags_ok ml mcp:
    case True{} Some{lvl} Some{cp}:
      op_brc43.inv(lvl, cp, Brc43.protocol_utf8(proto), Common.key_id_or_invalid(kid), for_self, want_priv, priv)
    case _ _ _:
      [1]

def op_brc43(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [[+lvl, +cpm, +fs, +wp], priv, proto, kid, +cp_pub]:
      op_brc43.meta(
        (brc43_bool_ok(fs) && brc43_bool_ok(wp)),
        brc43_level(U32.is_eq(lvl, 0), U32.is_eq(lvl, 1), U32.is_eq(lvl, 2)),
        brc43_cp(U32.is_eq(cpm, 0), U32.is_eq(cpm, 1), U32.is_eq(cpm, 2), brc43_cp_empty(cp_pub), cp_pub),
        proto,
        kid,
        U32.is_eq(fs, 1),
        U32.is_eq(wp, 1),
        priv
      )
    case _:
      [1]

# ==============================================================================
# OP 33..36: BRC-77 SIGNED MESSAGES & BRC-78 ENCRYPTED MESSAGES
# ==============================================================================

def op_brc77_sign.res(r: Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>) -> +List<U32>:
  match r:
    case Done{env}:
      ok_bytes(Msg.serialize_signed(env))
    case Fail{e}:
      msg_err_code(e)

def op_brc77_sign.sel(is_desig: Bool, priv: +List<U32>, verifier: +List<U32>, key_id: +List<U32>, msg: +List<U32>) -> +List<U32>:
  match is_desig:
    case True{}:
      op_brc77_sign.res(Msg.sign_message_designated(msg, priv, verifier, key_id))
    case False{}:
      op_brc77_sign.res(Msg.sign_message_anyone(msg, priv, key_id))

def op_brc77_sign(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [[+desig], priv, verifier, key_id, msg]:
      op_brc77_sign.sel(U32.is_eq(desig, 1), priv, verifier, key_id, msg)
    case _:
      [1]

def op_brc77_verify.res(r: Result<&2, &2, Msg.MsgError, Msg.AuthenticatedSigned>) -> +List<U32>:
  match r:
    case Done{Msg.AuthenticatedSigned{Msg.SignedEnvelope{signer, _, _, _}, _}}:
      ok_bytes(signer)
    case Fail{e}:
      msg_err_code(e)

def op_brc77_verify.parsed(msg: +List<U32>, rpriv: +List<U32>, p: Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>) -> +List<U32>:
  match p:
    case Fail{e}:
      msg_err_code(e)
    case Done{env}:
      op_brc77_verify.res(Msg.verify_signed(msg, env, rpriv))

def op_brc77_verify(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [env_bs, msg, rpriv]:
      op_brc77_verify.parsed(msg, rpriv, Msg.parse_signed(env_bs))
    case _:
      [1]

def op_brc78_enc.res(r: Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>) -> +List<U32>:
  match r:
    case Done{env}:
      ok_bytes(Msg.serialize_encrypted(env))
    case Fail{e}:
      msg_err_code(e)

def op_brc78_enc(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [spriv, rpub, key_id, iv, pt]:
      op_brc78_enc.res(Msg.encrypt_encrypted(pt, spriv, rpub, key_id, iv))
    case _:
      [1]

def op_brc78_dec.res(r: Result<&2, &2, Msg.MsgError, Msg.DecryptedEnvelope>) -> +List<U32>:
  match r:
    case Done{Msg.DecryptedEnvelope{Msg.EncryptedEnvelope{_, sender, _, _, _}, pt}}:
      ok_bytes(app(sender, pt))
    case Fail{e}:
      msg_err_code(e)

def op_brc78_dec.parsed(rpriv: +List<U32>, p: Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>) -> +List<U32>:
  match p:
    case Fail{e}:
      msg_err_code(e)
    case Done{env}:
      op_brc78_dec.res(Msg.decrypt_encrypted(env, rpriv))

def op_brc78_dec(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [env_bs, rpriv]:
      op_brc78_dec.parsed(rpriv, Msg.parse_encrypted(env_bs))
    case _:
      [1]

# ==============================================================================
# OP 37: WALLET CREATE ACTION (BRC-100)
# ==============================================================================

type ReadSpends is Data:
  ReadSpends{items: +List<Actions.InputSpend>, rest: +List<U32>}

def rev_spends.go(xs: +List<Actions.InputSpend>, acc: +List<Actions.InputSpend>) -> +List<Actions.InputSpend>:
  match xs:
    case Nil{}:
      acc
    case h <> t:
      rev_spends.go(t, h <> acc)

def read_spends.seq_val(rev: +List<Actions.InputSpend>, idx: U32, sc: +List<U32>, r: Maybe<&2, ReadU32>) -> Maybe<&2, ReadSpends>:
  match r:
    case None{}:
      None{}
    case Some{ReadU32{seq, rest}}:
      Some{ReadSpends{Actions.InputSpend{idx, sc, Some{seq}} <> rev, rest}}

def read_spends.seq_tag(b0: Bool, b1: Bool, rev: +List<Actions.InputSpend>, idx: U32, sc: +List<U32>, rest: +List<U32>) -> Maybe<&2, ReadSpends>:
  match b0 b1:
    case True{} _:
      Some{ReadSpends{Actions.InputSpend{idx, sc, None{}} <> rev, rest}}
    case _ True{}:
      read_spends.seq_val(rev, idx, sc, read_u32(rest))
    case _ _:
      None{}

def read_spends.sc(rev: +List<Actions.InputSpend>, idx: U32, r: Maybe<&2, ReadBytes>) -> Maybe<&2, ReadSpends>:
  match r:
    case None{}:
      None{}
    case Some{ReadBytes{sc, rest}}:
      match rest:
        case +tag <> tail:
          read_spends.seq_tag(U32.is_eq(tag, 0), U32.is_eq(tag, 1), rev, idx, sc, tail)
        case Nil{}:
          None{}

def read_spends.idx(rev: +List<Actions.InputSpend>, r: Maybe<&2, ReadU32>) -> Maybe<&2, ReadSpends>:
  match r:
    case None{}:
      None{}
    case Some{ReadU32{idx, rest}}:
      read_spends.sc(rev, idx, read_blob(rest))

def read_spends.step(m: Maybe<&2, ReadSpends>) -> Maybe<&2, ReadSpends>:
  match m:
    case None{}:
      None{}
    case Some{ReadSpends{rev, xs}}:
      read_spends.idx(rev, read_u32(xs))

def read_spends.finish(m: Maybe<&2, ReadSpends>) -> Maybe<&2, ReadSpends>:
  match m:
    case None{}:
      None{}
    case Some{ReadSpends{rev, rest}}:
      Some{ReadSpends{rev_spends.go(rev, []), rest}}

def read_spends.loop(n: Nat, acc: Maybe<&2, ReadSpends>) -> Maybe<&2, ReadSpends>:
  match n:
    case 0n:
      read_spends.finish(acc)
    case 1n+k:
      read_spends.loop(k, read_spends.step(acc))

def read_spends(n: Nat, xs: +List<U32>) -> Maybe<&2, ReadSpends>:
  read_spends.loop(n, Some{ReadSpends{[], xs}})

type CreatePayload is Data:
  CreatePayload{no_send: Bool, sources: +List<Value.SourceOutput>, reserved: +List<Outpoint.Outpoint>, new_outputs: +List<Actions.DraftOutputSpec>, send_with: +List<+List<U32>>, initial_spends: +List<Actions.InputSpend>}

def parse_cp.initial(ns: Bool, srcs: +List<Value.SourceOutput>, resv: +List<Outpoint.Outpoint>, nouts: +List<Actions.DraftOutputSpec>, sw: +List<+List<U32>>, r: Maybe<&2, ReadSpends>) -> Maybe<&2, CreatePayload>:
  match r:
    case Some{ReadSpends{spends, Nil{}}}:
      Some{CreatePayload{ns, srcs, resv, nouts, sw, spends}}
    case _:
      None{}

def parse_cp.done(ns: Bool, srcs: +List<Value.SourceOutput>, resv: +List<Outpoint.Outpoint>, nouts: +List<Actions.DraftOutputSpec>, r: Maybe<&2, ReadBlobs>) -> Maybe<&2, CreatePayload>:
  match r:
    case Some{ReadBlobs{sw, Nil{}}}:
      Some{CreatePayload{ns, srcs, resv, nouts, sw, []}}
    case Some{ReadBlobs{sw, lo <> hi <> tail}}:
      parse_cp.initial(ns, srcs, resv, nouts, sw, read_spends(U32.to_nat(U64.reasm_word(lo, hi, 0, 0)), tail))
    case _:
      None{}

def parse_cp.swcnt(ns: Bool, srcs: +List<Value.SourceOutput>, resv: +List<Outpoint.Outpoint>, nouts: +List<Actions.DraftOutputSpec>, r: Maybe<&2, ReadU32>) -> Maybe<&2, CreatePayload>:
  match r:
    case None{}:
      None{}
    case Some{ReadU32{n, rest}}:
      parse_cp.done(ns, srcs, resv, nouts, read_txids(U32.to_nat(n), rest))

def parse_cp.nouts(ns: Bool, srcs: +List<Value.SourceOutput>, resv: +List<Outpoint.Outpoint>, r: Maybe<&2, ReadDraftOuts>) -> Maybe<&2, CreatePayload>:
  match r:
    case None{}:
      None{}
    case Some{ReadDraftOuts{nouts, rest}}:
      parse_cp.swcnt(ns, srcs, resv, nouts, read_u16(rest))

def parse_cp.ncnt(ns: Bool, srcs: +List<Value.SourceOutput>, resv: +List<Outpoint.Outpoint>, r: Maybe<&2, ReadU32>) -> Maybe<&2, CreatePayload>:
  match r:
    case None{}:
      None{}
    case Some{ReadU32{n, rest}}:
      parse_cp.nouts(ns, srcs, resv, read_draft_outs(U32.to_nat(n), rest))

def parse_cp.resv(ns: Bool, srcs: +List<Value.SourceOutput>, r: Maybe<&2, ReadOutpoints>) -> Maybe<&2, CreatePayload>:
  match r:
    case None{}:
      None{}
    case Some{ReadOutpoints{resv, rest}}:
      parse_cp.ncnt(ns, srcs, resv, read_u16(rest))

def parse_cp.rcnt(ns: Bool, srcs: +List<Value.SourceOutput>, r: Maybe<&2, ReadU32>) -> Maybe<&2, CreatePayload>:
  match r:
    case None{}:
      None{}
    case Some{ReadU32{n, rest}}:
      parse_cp.resv(ns, srcs, read_outpoints(U32.to_nat(n), rest))

def parse_cp.srcs(ns: Bool, r: Maybe<&2, ReadSources>) -> Maybe<&2, CreatePayload>:
  match r:
    case None{}:
      None{}
    case Some{ReadSources{srcs, rest}}:
      parse_cp.rcnt(ns, srcs, read_u16(rest))

def parse_cp.scnt(ns: Bool, r: Maybe<&2, ReadU32>) -> Maybe<&2, CreatePayload>:
  match r:
    case None{}:
      None{}
    case Some{ReadU32{n, rest}}:
      parse_cp.srcs(ns, read_sources(U32.to_nat(n), rest))

def parse_create_payload(bs: +List<U32>) -> Maybe<&2, CreatePayload>:
  match bs:
    case +ns <> rest:
      parse_cp.scnt(U32.is_eq(ns, 1), read_u16(rest))
    case Nil{}:
      None{}

def opt_beef(bs: +List<U32>) -> Maybe<&2, +List<U32>>:
  match bs:
    case Nil{}:
      None{}
    case _:
      Some{bs}

def op_create.res(r: Result<&2, &2, Actions.ActionError, Actions.CreateOutcome>) -> +List<U32>:
  match r:
    case Fail{e}:
      action_err_code(e)
    case Done{Actions.CreateOutcome{st2, Actions.CreateResult{_, evs}}}:
      ok_bytes(app(enc_blob(encode_wallet_state(st2)), encode_events(evs)))

def op_create.with_spends(st: Actions.WalletState, ref: +List<U32>, mtx: Result<&2, &2, Actions.ActionError, Tx.TransactionBytes>,
    srcs: +List<Value.SourceOutput>, resv: +List<Outpoint.Outpoint>, nouts: +List<Actions.DraftOutputSpec>, beef: Maybe<&2, +List<U32>>,
    view: Spv.ChainView, pol: Package.PackagePolicy, ns: Bool, sw: +List<+List<U32>>) -> +List<U32>:
  match mtx:
    case Done{dtx}:
      op_create.res(Actions.create_action(st, ref, dtx, srcs, resv, nouts, beef, view, pol, ns, sw))
    case Fail{e}:
      action_err_code(e)

def op_create.run(mst: Maybe<&2, Actions.WalletState>, mtx: Result<&2, &2, Tx.TxWireError, Tx.TransactionBytes>, mcp: Maybe<&2, CreatePayload>, mview: Maybe<Spv.ChainView>, ref: +List<U32>, beef: Maybe<&2, +List<U32>>, pol: Package.PackagePolicy) -> +List<U32>:
  match mst mtx mcp mview:
    case Some{st} Done{dtx} Some{CreatePayload{ns, srcs, resv, nouts, sw, initial}} Some{view}:
      op_create.with_spends(st, ref, Actions.apply_spends(dtx, initial), srcs, resv, nouts, beef, view, pol, ns, sw)
    case _ Fail{_} _ _:
      [29]
    case _ _ _ _:
      [1]

def op_create.fields(st_bs: +List<U32>, ref: +List<U32>, tx_bs: +List<U32>, cp_bs: +List<U32>, beef_bs: +List<U32>, meta: +List<U32>, base: Maybe<U64.U64>, anchor: Maybe<U64.U64>, anchor_id: +List<U32>, fee: Maybe<U64.U64>, fh: Maybe<U64.U64>, fmtp: Maybe<U64.U64>, headers: +List<+List<U32>>) -> +List<U32>:
  match meta base anchor fee fh fmtp:
    case [_, has_anchor, has_fin, flags, blo, bhi] Some{bv} Some{av} Some{mf} Some{fhv} Some{mv}:
      view = Verify.wrap_view(U32.is_eq(has_anchor, 1), bv, av, anchor_id, headers)
      bud = U32.to_nat(U64.reasm_word(blo, bhi, 0, 0))
      pol = Verify.spv_spend_policy(flags, bud, mf, U32.is_eq(has_fin, 1), fhv, mv)
      op_create.run(decode_wallet_state(st_bs), Tx.deserialize_checked(tx_bs), parse_create_payload(cp_bs), view, ref, opt_beef(beef_bs), pol)
    case _ _ _ _ _ _:
      [1]

def op_create(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case st_bs <> ref <> tx_bs <> cp_bs <> beef_bs <> meta <> base <> anchor <> anchor_id <> fee <> fh <> fmtp <> headers:
      op_create.fields(st_bs, ref, tx_bs, cp_bs, beef_bs, meta, U64.from_le_bytes(base), U64.from_le_bytes(anchor), anchor_id, U64.from_le_bytes(fee), U64.from_le_bytes(fh), U64.from_le_bytes(fmtp), headers)
    case _:
      [1]

# ==============================================================================
# OP 38: WALLET SIGN ACTION (BRC-100)
# ==============================================================================

type SignPayload is Data:
  SignPayload{no_send: Bool, spends: +List<Actions.InputSpend>, send_with: +List<+List<U32>>}

def parse_sp.done(ns: Bool, spends: +List<Actions.InputSpend>, r: Maybe<&2, ReadBlobs>) -> Maybe<&2, SignPayload>:
  match r:
    case Some{ReadBlobs{sw, Nil{}}}:
      Some{SignPayload{ns, spends, sw}}
    case _:
      None{}

def parse_sp.swcnt(ns: Bool, spends: +List<Actions.InputSpend>, r: Maybe<&2, ReadU32>) -> Maybe<&2, SignPayload>:
  match r:
    case None{}:
      None{}
    case Some{ReadU32{n, rest}}:
      parse_sp.done(ns, spends, read_txids(U32.to_nat(n), rest))

def parse_sp.spends(ns: Bool, r: Maybe<&2, ReadSpends>) -> Maybe<&2, SignPayload>:
  match r:
    case None{}:
      None{}
    case Some{ReadSpends{spends, rest}}:
      parse_sp.swcnt(ns, spends, read_u16(rest))

def parse_sp.scnt(ns: Bool, r: Maybe<&2, ReadU32>) -> Maybe<&2, SignPayload>:
  match r:
    case None{}:
      None{}
    case Some{ReadU32{n, rest}}:
      parse_sp.spends(ns, read_spends(U32.to_nat(n), rest))

def parse_sign_payload(bs: +List<U32>) -> Maybe<&2, SignPayload>:
  match bs:
    case +ns <> rest:
      parse_sp.scnt(U32.is_eq(ns, 1), read_u16(rest))
    case Nil{}:
      None{}

def op_sign.res(r: Result<&2, &2, Actions.ActionError, Actions.SignOutcome>) -> +List<U32>:
  match r:
    case Fail{e}:
      action_err_code(e)
    case Done{Actions.SignOutcome{st2, Actions.SignResult{_, txid, tx, fee, evs}}}:
      p1 = app(txid, app(U64.to_le_bytes(fee), enc_blob(Tx.serialize(tx))))
      p2 = app(enc_blob(encode_wallet_state(st2)), encode_events(evs))
      ok_bytes(app(p1, p2))

def op_sign.run(mst: Maybe<&2, Actions.WalletState>, msp: Maybe<&2, SignPayload>, ref: +List<U32>, pol: Package.PackagePolicy) -> +List<U32>:
  match mst msp:
    case Some{st} Some{SignPayload{ns, spends, sw}}:
      op_sign.res(Actions.sign_action(st, ref, spends, pol, ns, sw))
    case _ _:
      [1]

def op_sign.fields(st_bs: +List<U32>, ref: +List<U32>, sp_bs: +List<U32>, meta: +List<U32>, fee: Maybe<U64.U64>, fh: Maybe<U64.U64>, fmtp: Maybe<U64.U64>) -> +List<U32>:
  match meta fee fh fmtp:
    case [_, _, has_fin, flags, blo, bhi] Some{mf} Some{fhv} Some{mv}:
      bud = U32.to_nat(U64.reasm_word(blo, bhi, 0, 0))
      pol = Verify.spv_spend_policy(flags, bud, mf, U32.is_eq(has_fin, 1), fhv, mv)
      op_sign.run(decode_wallet_state(st_bs), parse_sign_payload(sp_bs), ref, pol)
    case _ _ _ _:
      [1]

def op_sign(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [st_bs, ref, sp_bs, meta, fee, fh, fmtp]:
      op_sign.fields(st_bs, ref, sp_bs, meta, U64.from_le_bytes(fee), U64.from_le_bytes(fh), U64.from_le_bytes(fmtp))
    case _:
      [1]

# ==============================================================================
# OP 39: WALLET ABORT ACTION (BRC-100)
# ==============================================================================

def state_transition_reply(r: Result<&2, &2, Actions.ActionError, Actions.WalletState>) -> +List<U32>:
  match r:
    case Fail{e}:
      action_err_code(e)
    case Done{st2}:
      ok_bytes(encode_wallet_state(st2))

def op_abort.run(mst: Maybe<&2, Actions.WalletState>, ref: +List<U32>) -> +List<U32>:
  match mst:
    case None{}:
      [1]
    case Some{st}:
      state_transition_reply(Actions.abort_action(st, ref))

def op_abort(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [st_bs, ref]:
      op_abort.run(decode_wallet_state(st_bs), ref)
    case _:
      [1]

# ==============================================================================
# OP 40: WALLET INTERNALIZE ACTION (BRC-100 / BRC-29 / BRC-46)
# ==============================================================================

type ReadIntSpecs is Data:
  ReadIntSpecs{items: +List<Actions.InternalizeOutputSpec>, rest: +List<U32>}

def rev_int_specs.go(xs: +List<Actions.InternalizeOutputSpec>, acc: +List<Actions.InternalizeOutputSpec>) -> +List<Actions.InternalizeOutputSpec>:
  match xs:
    case Nil{}:
      acc
    case h <> t:
      rev_int_specs.go(t, h <> acc)

def read_int_specs.wp_sender(rev: +List<Actions.InternalizeOutputSpec>, idx: U32, pref: String, suff: String, r: Maybe<&2, ReadBytes>) -> Maybe<&2, ReadIntSpecs>:
  match r:
    case None{}:
      None{}
    case Some{ReadBytes{sender, rest}}:
      Some{ReadIntSpecs{Actions.InternalizeOutputSpec{idx, Actions.WalletPayment{pref, suff, sender}} <> rev, rest}}

def read_int_specs.wp_suff_decoded(rev: +List<Actions.InternalizeOutputSpec>, idx: U32, pref: String, rest: +List<U32>, decoded: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Maybe<&2, ReadIntSpecs>:
  match decoded:
    case Fail{_}: None{}
    case Done{xs}: read_int_specs.wp_sender(rev, idx, pref, Brc43.from_points(xs), read_blob(rest))

def read_int_specs.wp_suff(rev: +List<Actions.InternalizeOutputSpec>, idx: U32, pref: String, r: Maybe<&2, ReadBytes>) -> Maybe<&2, ReadIntSpecs>:
  match r:
    case None{}:
      None{}
    case Some{ReadBytes{suff, rest}}:
      read_int_specs.wp_suff_decoded(rev, idx, pref, rest, Common.utf8_decode(suff))

def read_int_specs.wp_pref_decoded(rev: +List<Actions.InternalizeOutputSpec>, idx: U32, rest: +List<U32>, decoded: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Maybe<&2, ReadIntSpecs>:
  match decoded:
    case Fail{_}: None{}
    case Done{xs}: read_int_specs.wp_suff(rev, idx, Brc43.from_points(xs), read_blob(rest))

def read_int_specs.wp_pref(rev: +List<Actions.InternalizeOutputSpec>, idx: U32, r: Maybe<&2, ReadBytes>) -> Maybe<&2, ReadIntSpecs>:
  match r:
    case None{}:
      None{}
    case Some{ReadBytes{pref, rest}}:
      read_int_specs.wp_pref_decoded(rev, idx, rest, Common.utf8_decode(pref))

def read_int_specs.bi_tags(rev: +List<Actions.InternalizeOutputSpec>, idx: U32, basket: +List<U32>, ci: Maybe<&2, +List<U32>>, r: Maybe<&2, ReadBlobs>) -> Maybe<&2, ReadIntSpecs>:
  match r:
    case None{}:
      None{}
    case Some{ReadBlobs{tags, rest}}:
      Some{ReadIntSpecs{Actions.InternalizeOutputSpec{idx, Actions.BasketInsertion{basket, ci, tags}} <> rev, rest}}

def read_int_specs.bi_tcnt(rev: +List<Actions.InternalizeOutputSpec>, idx: U32, basket: +List<U32>, ci: Maybe<&2, +List<U32>>, r: Maybe<&2, ReadU32>) -> Maybe<&2, ReadIntSpecs>:
  match r:
    case None{}:
      None{}
    case Some{ReadU32{nt, rest}}:
      read_int_specs.bi_tags(rev, idx, basket, ci, read_blobs(U32.to_nat(nt), rest))

def read_int_specs.bi_ci(rev: +List<Actions.InternalizeOutputSpec>, idx: U32, basket: +List<U32>, r: Maybe<&2, ReadOptBlob>) -> Maybe<&2, ReadIntSpecs>:
  match r:
    case None{}:
      None{}
    case Some{ReadOptBlob{ci, rest}}:
      read_int_specs.bi_tcnt(rev, idx, basket, ci, read_u16(rest))

def read_int_specs.bi_bask(rev: +List<Actions.InternalizeOutputSpec>, idx: U32, r: Maybe<&2, ReadBytes>) -> Maybe<&2, ReadIntSpecs>:
  match r:
    case None{}:
      None{}
    case Some{ReadBytes{basket, rest}}:
      read_int_specs.bi_ci(rev, idx, basket, read_opt_blob(rest))

def read_int_specs.kind(b0: Bool, b1: Bool, rev: +List<Actions.InternalizeOutputSpec>, idx: U32, rest: +List<U32>) -> Maybe<&2, ReadIntSpecs>:
  match b0 b1:
    case True{} _:
      read_int_specs.wp_pref(rev, idx, read_blob(rest))
    case _ True{}:
      read_int_specs.bi_bask(rev, idx, read_blob(rest))
    case _ _:
      None{}

def read_int_specs.idx(rev: +List<Actions.InternalizeOutputSpec>, r: Maybe<&2, ReadU32>) -> Maybe<&2, ReadIntSpecs>:
  match r:
    case None{}:
      None{}
    case Some{ReadU32{idx, rest}}:
      match rest:
        case +tag <> tail:
          read_int_specs.kind(U32.is_eq(tag, 0), U32.is_eq(tag, 1), rev, idx, tail)
        case Nil{}:
          None{}

def read_int_specs.step(m: Maybe<&2, ReadIntSpecs>) -> Maybe<&2, ReadIntSpecs>:
  match m:
    case None{}:
      None{}
    case Some{ReadIntSpecs{rev, xs}}:
      read_int_specs.idx(rev, read_u32(xs))

def read_int_specs.finish(m: Maybe<&2, ReadIntSpecs>) -> Maybe<&2, ReadIntSpecs>:
  match m:
    case None{}:
      None{}
    case Some{ReadIntSpecs{rev, rest}}:
      Some{ReadIntSpecs{rev_int_specs.go(rev, []), rest}}

def read_int_specs.loop(n: Nat, acc: Maybe<&2, ReadIntSpecs>) -> Maybe<&2, ReadIntSpecs>:
  match n:
    case 0n:
      read_int_specs.finish(acc)
    case 1n+k:
      read_int_specs.loop(k, read_int_specs.step(acc))

def read_int_specs(n: Nat, xs: +List<U32>) -> Maybe<&2, ReadIntSpecs>:
  read_int_specs.loop(n, Some{ReadIntSpecs{[], xs}})

def parse_int_specs.done(r: Maybe<&2, ReadIntSpecs>) -> Maybe<&2, +List<Actions.InternalizeOutputSpec>>:
  match r:
    case Some{ReadIntSpecs{items, Nil{}}}:
      Some{items}
    case _:
      None{}

def parse_int_specs.cnt(r: Maybe<&2, ReadU32>) -> Maybe<&2, +List<Actions.InternalizeOutputSpec>>:
  match r:
    case None{}:
      None{}
    case Some{ReadU32{n, rest}}:
      parse_int_specs.done(read_int_specs(U32.to_nat(n), rest))

def parse_int_specs(bs: +List<U32>) -> Maybe<&2, +List<Actions.InternalizeOutputSpec>>:
  parse_int_specs.cnt(read_u16(bs))

def op_internalize.res(r: Result<&2, &2, Actions.ActionError, Actions.InternalizeOutcome>) -> +List<U32>:
  match r:
    case Fail{e}:
      action_err_code(e)
    case Done{Actions.InternalizeOutcome{st2, txid, evs}}:
      ok_bytes(app(txid, app(enc_blob(encode_wallet_state(st2)), encode_events(evs))))

def op_internalize.run(mst: Maybe<&2, Actions.WalletState>, mspecs: Maybe<&2, +List<Actions.InternalizeOutputSpec>>, mview: Maybe<Spv.ChainView>, atomic: +List<U32>, wpriv: +List<U32>, pol: Package.PackagePolicy) -> +List<U32>:
  match mst mspecs mview:
    case Some{st} Some{specs} Some{view}:
      op_internalize.res(Actions.internalize_action(st, atomic, view, pol, wpriv, specs))
    case _ _ _:
      [1]

def op_internalize.fields(st_bs: +List<U32>, atomic: +List<U32>, wpriv: +List<U32>, sp_bs: +List<U32>, meta: +List<U32>, base: Maybe<U64.U64>, anchor: Maybe<U64.U64>, anchor_id: +List<U32>, fee: Maybe<U64.U64>, fh: Maybe<U64.U64>, fmtp: Maybe<U64.U64>, headers: +List<+List<U32>>) -> +List<U32>:
  match meta base anchor fee fh fmtp:
    case [_, has_anchor, has_fin, flags, blo, bhi] Some{bv} Some{av} Some{mf} Some{fhv} Some{mv}:
      view = Verify.wrap_view(U32.is_eq(has_anchor, 1), bv, av, anchor_id, headers)
      bud = U32.to_nat(U64.reasm_word(blo, bhi, 0, 0))
      pol = Verify.spv_spend_policy(flags, bud, mf, U32.is_eq(has_fin, 1), fhv, mv)
      op_internalize.run(decode_wallet_state(st_bs), parse_int_specs(sp_bs), view, atomic, wpriv, pol)
    case _ _ _ _ _ _:
      [1]

def op_internalize(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case st_bs <> atomic <> wpriv <> sp_bs <> meta <> base <> anchor <> anchor_id <> fee <> fh <> fmtp <> headers:
      op_internalize.fields(st_bs, atomic, wpriv, sp_bs, meta, U64.from_le_bytes(base), U64.from_le_bytes(anchor), anchor_id, U64.from_le_bytes(fee), U64.from_le_bytes(fh), U64.from_le_bytes(fmtp), headers)
    case _:
      [1]

# ==============================================================================
# OP 41: WALLET LIST OUTPUTS / BRC-112 BALANCE (BRC-100 + BRC-73 permission gate)
# ==============================================================================

type ReadOutRows is Data:
  ReadOutRows{items: +List<WQ.OutputRow>, rest: +List<U32>}

def rev_out_rows.go(xs: +List<WQ.OutputRow>, acc: +List<WQ.OutputRow>) -> +List<WQ.OutputRow>:
  match xs:
    case Nil{}:
      acc
    case h <> t:
      rev_out_rows.go(t, h <> acc)

def read_out_rows.ts(rev: +List<WQ.OutputRow>, txid: +List<U32>, idx: U32, basket: +List<U32>, tags: +List<+List<U32>>, sat: U64.U64, spendable: Bool, r: Maybe<&2, ReadU64>) -> Maybe<&2, ReadOutRows>:
  match r:
    case None{}:
      None{}
    case Some{ReadU64{ts, rest}}:
      Some{ReadOutRows{WQ.OutputRow{txid, idx, basket, tags, sat, spendable, ts} <> rev, rest}}

def read_out_rows.sp(rev: +List<WQ.OutputRow>, txid: +List<U32>, idx: U32, basket: +List<U32>, tags: +List<+List<U32>>, sat: U64.U64, r: Maybe<&2, ReadU32>) -> Maybe<&2, ReadOutRows>:
  match r:
    case None{}:
      None{}
    case Some{ReadU32{sp, rest}}:
      read_out_rows.ts(rev, txid, idx, basket, tags, sat, U32.is_eq(sp, 1), read_u64(rest))

def read_out_rows.sat(rev: +List<WQ.OutputRow>, txid: +List<U32>, idx: U32, basket: +List<U32>, tags: +List<+List<U32>>, r: Maybe<&2, ReadU64>) -> Maybe<&2, ReadOutRows>:
  match r:
    case None{}:
      None{}
    case Some{ReadU64{sat, rest}}:
      read_out_rows.sp(rev, txid, idx, basket, tags, sat, read_u8(rest))

def read_out_rows.tags(rev: +List<WQ.OutputRow>, txid: +List<U32>, idx: U32, basket: +List<U32>, r: Maybe<&2, ReadBlobs>) -> Maybe<&2, ReadOutRows>:
  match r:
    case None{}:
      None{}
    case Some{ReadBlobs{tags, rest}}:
      read_out_rows.sat(rev, txid, idx, basket, tags, read_u64(rest))

def read_out_rows.tcnt(rev: +List<WQ.OutputRow>, txid: +List<U32>, idx: U32, basket: +List<U32>, r: Maybe<&2, ReadU32>) -> Maybe<&2, ReadOutRows>:
  match r:
    case None{}:
      None{}
    case Some{ReadU32{nt, rest}}:
      read_out_rows.tags(rev, txid, idx, basket, read_blobs(U32.to_nat(nt), rest))

def read_out_rows.bask(rev: +List<WQ.OutputRow>, txid: +List<U32>, idx: U32, r: Maybe<&2, ReadBytes>) -> Maybe<&2, ReadOutRows>:
  match r:
    case None{}:
      None{}
    case Some{ReadBytes{basket, rest}}:
      read_out_rows.tcnt(rev, txid, idx, basket, read_u16(rest))

def read_out_rows.idx(rev: +List<WQ.OutputRow>, txid: +List<U32>, r: Maybe<&2, ReadU32>) -> Maybe<&2, ReadOutRows>:
  match r:
    case None{}:
      None{}
    case Some{ReadU32{idx, rest}}:
      read_out_rows.bask(rev, txid, idx, read_blob(rest))

def read_out_rows.txid(rev: +List<WQ.OutputRow>, r: Maybe<&2, ReadBytes>) -> Maybe<&2, ReadOutRows>:
  match r:
    case None{}:
      None{}
    case Some{ReadBytes{txid, rest}}:
      read_out_rows.idx(rev, txid, read_u32(rest))

def read_out_rows.step(m: Maybe<&2, ReadOutRows>) -> Maybe<&2, ReadOutRows>:
  match m:
    case None{}:
      None{}
    case Some{ReadOutRows{rev, xs}}:
      read_out_rows.txid(rev, read_exact(32n, xs))

def read_out_rows.finish(m: Maybe<&2, ReadOutRows>) -> Maybe<&2, ReadOutRows>:
  match m:
    case None{}:
      None{}
    case Some{ReadOutRows{rev, rest}}:
      Some{ReadOutRows{rev_out_rows.go(rev, []), rest}}

def read_out_rows.loop(n: Nat, acc: Maybe<&2, ReadOutRows>) -> Maybe<&2, ReadOutRows>:
  match n:
    case 0n:
      read_out_rows.finish(acc)
    case 1n+k:
      read_out_rows.loop(k, read_out_rows.step(acc))

def read_out_rows(n: Nat, xs: +List<U32>) -> Maybe<&2, ReadOutRows>:
  read_out_rows.loop(n, Some{ReadOutRows{[], xs}})

def count_out_rows(xs: +List<WQ.OutputRow>, acc: U32) -> U32:
  match xs:
    case Nil{}:
      acc
    case _ <> t:
      count_out_rows(t, U32.add(acc, 1))

def bool_byte(b: Bool) -> U32:
  match b:
    case True{}:
      1
    case False{}:
      0

def enc_out_rows.body(xs: +List<WQ.OutputRow>) -> +List<U32>:
  match xs:
    case Nil{}:
      []
    case WQ.OutputRow{txid, idx, basket, tags, sat, sp, ts} <> t:
      p1 = app(txid, app(u32_le(idx), app(enc_blob(basket), enc_blobs(tags))))
      p2 = app(U64.to_le_bytes(sat), bool_byte(sp) <> U64.to_le_bytes(ts))
      app(app(p1, p2), enc_out_rows.body(t))

def enc_out_rows(+xs: +List<WQ.OutputRow>) -> +List<U32>:
  app(u16_le(count_out_rows(xs, 0)), enc_out_rows.body(xs))

def nat_to_u32(n: Nat, acc: U32) -> U32:
  match n:
    case 0n:
      acc
    case 1n+k:
      nat_to_u32(k, U32.add(acc, 1))

def decode_perm(b0: Bool, b1: Bool) -> WP.WalletDecision:
  match b0 b1:
    case True{} _:
      WP.PermitAuthorized{"authorized"}
    case _ True{}:
      WP.PermitPromptRequired{"prompt required"}
    case _ _:
      WP.PermitDenied{"denied"}

def decode_tag_mode(is_all: Bool) -> WQ.TagMode:
  match is_all:
    case True{}:
      WQ.TagAll{}
    case False{}:
      WQ.TagAny{}

def opt_tags(xs: +List<+List<U32>>) -> Maybe<&2, +List<+List<U32>>>:
  match xs:
    case Nil{}:
      None{}
    case _:
      Some{xs}

# Operation 50 selects IDs from an authorized history index. No time or
# status predicates are enabled and no synthetic history leaves this query.
# Mode bit 2 (value 4) additionally requests BRC-153 labels: each row then
# carries its supplied reference bytes, the shared queries100 projection
# (WQ.project_action_page) strips forged `reference ...` labels and appends
# exactly one wallet-authored label, and the reply is total u32 plus, per
# selected row, txid (32 bytes) and labels (u16 count + blobs). A selected
# row without supplied reference bytes fails the whole reply with [42]
# (missing-reference); modes 0-3 keep the legacy txid-only reply.
def action_ids(rows: +List<WQ.ActionRow>) -> +List<+List<U32>>:
  match rows:
    case Nil{}: Nil{}
    case WQ.ActionRow{id, _, _, _, _, _} <> rest: Con{id, action_ids(rest)}

def enc_labelled_rows.body(xs: +List<WQ.LabelledAction>) -> +List<U32>:
  match xs:
    case Nil{}: []
    case WQ.LabelledAction{id, labels} <> rest: app(app(id, enc_blobs(labels)), enc_labelled_rows.body(rest))

def action_reply.page(page: WQ.LabelledPage) -> +List<U32>:
  match page:
    case WQ.LabelledPageOk{total, rows}: ok_bytes(app(u32_le(nat_to_u32(total, 0)), enc_labelled_rows.body(rows)))
    case WQ.LabelledPageMissingReference{_}: [42]

def action_reply.ok_labels(result: WQ.ActionOutcome) -> +List<U32>:
  match result:
    case WQ.OutcomeOkA{rows, total, _}: action_reply.page(WQ.project_action_page(rows, total))
    case WQ.QueryDeniedA{_}: [37]
    case WQ.QueryErrorA{_}: [1]

def action_reply.legacy(result: WQ.ActionOutcome) -> +List<U32>:
  match result:
    case WQ.OutcomeOkA{rows, total, _}: ok_bytes(app(u32_le(nat_to_u32(total, 0)), enc_txids(action_ids(rows))))
    case WQ.QueryDeniedA{_}: [37]
    case WQ.QueryErrorA{_}: [1]

def action_reply(with_labels: Bool, result: WQ.ActionOutcome) -> +List<U32>:
  match with_labels:
    case True{}: action_reply.ok_labels(result)
    case False{}: action_reply.legacy(result)

type ActionIndex is Data:
  ActionIndex{rev: +List<WQ.ActionRow>, rest: +List<U32>}

def action_row_push(rev: +List<WQ.ActionRow>, id: +List<U32>, sat: U64.U64, labels: +List<+List<U32>>, created_ms: Maybe<&2, U64.U64>, ref_bs: Maybe<&2, +List<U32>>, rest: +List<U32>) -> Maybe<&2, ActionIndex>:
  Some{ActionIndex{Con{WQ.ActionRow{id, labels, sat, U64.U64{0, 0}, Methods.ActionUnprocessed{}, WQ.ActionHistoryMeta{False{}, "", 0, 0, Nil{}, Nil{}, created_ms, ref_bs}}, rev}, rest}}

# Zero-length reference bytes count as missing (BRC-153 gate in queries100).
def action_ref_opt(+bs: +List<U32>) -> Maybe<&2, +List<U32>>:
  match bs:
    case Nil{}: None{}
    case _: Some{bs}

def action_ref_val(rev: +List<WQ.ActionRow>, id: +List<U32>, sat: U64.U64, labels: +List<+List<U32>>, created_ms: Maybe<&2, U64.U64>, r: Maybe<&2, ReadBytes>) -> Maybe<&2, ActionIndex>:
  match r:
    case None{}: None{}
    case Some{ReadBytes{bs, rest}}:
      action_row_push(rev, id, sat, labels, created_ms, action_ref_opt(bs), rest)

def action_after_time(has_ref_col: Bool, rev: +List<WQ.ActionRow>, id: +List<U32>, sat: U64.U64, labels: +List<+List<U32>>, created_ms: Maybe<&2, U64.U64>, rest: +List<U32>) -> Maybe<&2, ActionIndex>:
  match has_ref_col:
    case False{}: action_row_push(rev, id, sat, labels, created_ms, None{}, rest)
    case True{}: action_ref_val(rev, id, sat, labels, created_ms, read_blob(rest))

def action_time_val(has_ref_col: Bool, rev: +List<WQ.ActionRow>, id: +List<U32>, sat: U64.U64, labels: +List<+List<U32>>, r: Maybe<&2, ReadU64>) -> Maybe<&2, ActionIndex>:
  match r:
    case None{}: None{}
    case Some{ReadU64{ms, rest}}:
      action_after_time(has_ref_col, rev, id, sat, labels, Some{ms}, rest)

def action_time.flag(has_ref_col: Bool, is_none: Bool, is_some: Bool, rev: +List<WQ.ActionRow>, id: +List<U32>, sat: U64.U64, labels: +List<+List<U32>>, tail: +List<U32>) -> Maybe<&2, ActionIndex>:
  match is_none is_some:
    case True{} _: action_after_time(has_ref_col, rev, id, sat, labels, None{}, tail)
    case False{} True{}: action_time_val(has_ref_col, rev, id, sat, labels, read_u64(tail))
    case _ _: None{}

def action_time(has_time_col: Bool, has_ref_col: Bool, rev: +List<WQ.ActionRow>, id: +List<U32>, sat: U64.U64, labels: +List<+List<U32>>, rest: +List<U32>) -> Maybe<&2, ActionIndex>:
  match has_time_col rest:
    case False{} _:
      action_after_time(has_ref_col, rev, id, sat, labels, None{}, rest)
    case True{} +flag <> tail:
      action_time.flag(has_ref_col, U32.is_eq(flag, 0), U32.is_eq(flag, 1), rev, id, sat, labels, tail)
    case True{} Nil{}:
      None{}

def action_labels(has_time_col: Bool, has_ref_col: Bool, rev: +List<WQ.ActionRow>, id: +List<U32>, sat: U64.U64, r: Maybe<&2, ReadBlobs>) -> Maybe<&2, ActionIndex>:
  match r:
    case None{}: None{}
    case Some{ReadBlobs{labels, rest}}:
      action_time(has_time_col, has_ref_col, rev, id, sat, labels, rest)

def action_count(has_time_col: Bool, has_ref_col: Bool, rev: +List<WQ.ActionRow>, id: +List<U32>, sat: U64.U64, r: Maybe<&2, ReadU32>) -> Maybe<&2, ActionIndex>:
  match r:
    case None{}: None{}
    case Some{ReadU32{count, zs}}:
      action_labels(has_time_col, has_ref_col, rev, id, sat, read_blobs(U32.to_nat(count), zs))

def action_sat(has_time_col: Bool, has_ref_col: Bool, rev: +List<WQ.ActionRow>, id: +List<U32>, r: Maybe<&2, ReadU64>) -> Maybe<&2, ActionIndex>:
  match r:
    case None{}: None{}
    case Some{ReadU64{sat, ys}}:
      action_count(has_time_col, has_ref_col, rev, id, sat, read_u16(ys))

def action_id(has_time_col: Bool, has_ref_col: Bool, rev: +List<WQ.ActionRow>, r: Maybe<&2, ReadBytes>) -> Maybe<&2, ActionIndex>:
  match r:
    case None{}: None{}
    case Some{ReadBytes{id, xs}}:
      action_sat(has_time_col, has_ref_col, rev, id, read_u64(xs))

def action_step(has_time_col: Bool, has_ref_col: Bool, r: Maybe<&2, ActionIndex>) -> Maybe<&2, ActionIndex>:
  match r:
    case None{}: None{}
    case Some{ActionIndex{rev, xs}}: action_id(has_time_col, has_ref_col, rev, read_exact(32n, xs))

def action_index(+has_time_col: Bool, +has_ref_col: Bool, q: WQ.ListActionsQuery, n: Nat, r: Maybe<&2, ActionIndex>) -> +List<U32>:
  match n:
    case 0n:
      match r:
        case Some{ActionIndex{rev, Nil{}}}: action_reply(has_ref_col, WQ.query_100_actions(q, List.reverse(&2, WQ.ActionRow, rev)))
        case _: [1]
    case 1n+k: action_index(has_time_col, has_ref_col, q, k, action_step(has_time_col, has_ref_col, r))

def action_start(has_time_col: Bool, has_ref_col: Bool, q: WQ.ListActionsQuery, r: Maybe<&2, ReadU32>) -> +List<U32>:
  match r:
    case None{}: [1]
    case Some{ReadU32{n, rest}}:
      action_index(has_time_col, has_ref_col, q, U32.to_nat(n), Some{ActionIndex{Nil{}, rest}})

def action_read(has_time_col: Bool, has_ref_col: Bool, perm: WP.WalletDecision, mode: WQ.TagMode, lim: U32, off: U32, r: Maybe<&2, ReadBlobs>) -> +List<U32>:
  match r:
    case None{}: [1]
    case Some{ReadBlobs{labels, ys}}:
      action_start(has_time_col, has_ref_col, WQ.QueryA100{WQ.ActFilter{opt_tags(labels), mode, None{}, None{}, None{}}, lim, off, perm}, read_u16(ys))

def action_terms(has_time_col: Bool, has_ref_col: Bool, perm: WP.WalletDecision, mode: WQ.TagMode, lim: U32, off: U32, r: Maybe<&2, ReadU32>) -> +List<U32>:
  match r:
    case None{}: [1]
    case Some{ReadU32{count, xs}}:
      action_read(has_time_col, has_ref_col, perm, mode, lim, off, read_blobs(U32.to_nat(count), xs))

def action_filter(valid: Bool, has_time_col: Bool, has_ref_col: Bool, perm: WP.WalletDecision, mode: WQ.TagMode, lim: U32, off: U32, bytes: +List<U32>) -> +List<U32>:
  match valid:
    case False{}: [1]
    case True{}: action_terms(has_time_col, has_ref_col, perm, mode, lim, off, read_u16(bytes))

# Mode bit 0: labelQueryMode (0=any, 1=all); bit 1: optional per-row
# createdAtMs; bit 2: includeLabels (per-row reference blob, labels reply).
def op_list_actions(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [+tag <> +mode <> l0 <> l1 <> l2 <> l3 <> o0 <> o1 <> o2 <> o3 <> rest]:
      perm = decode_perm(U32.is_eq(tag, 0), U32.is_eq(tag, 1))
      +lim = U64.reasm_word(l0, l1, l2, l3)
      off = U64.reasm_word(o0, o1, o2, o3)
      action_filter(U32.is_lt(mode, 8) && U32.is_ge(lim, 1) && U32.is_le(lim, 10000), U32.is_eq(mode, 2) || U32.is_eq(mode, 3) || U32.is_eq(mode, 6) || U32.is_eq(mode, 7), U32.is_eq(mode, 4) || U32.is_eq(mode, 5) || U32.is_eq(mode, 6) || U32.is_eq(mode, 7), perm, decode_tag_mode(U32.is_eq(mode, 1) || U32.is_eq(mode, 3) || U32.is_eq(mode, 5) || U32.is_eq(mode, 7)), lim, off, rest)
    case _: [1]


def subject_bytes(subject: Maybe<&2, Tx.TransactionBytes>) -> +List<U32>:
  match subject:
    case None{}: [1]
    case Some{tx}: ok_bytes(Tx.serialize(tx))

def op_list_outputs.res(o: WQ.QueryOutcome) -> +List<U32>:
  match o:
    case WQ.OutcomeOk{rows, total, sat}:
      ok_bytes(app(u32_le(nat_to_u32(total, 0)), app(U64.to_le_bytes(sat), enc_out_rows(rows))))
    case WQ.BalanceOk{sat}:
      ok_bytes(app(u32_le(0), app(U64.to_le_bytes(sat), [0, 0])))
    case WQ.QueryDenied{_}:
      [37]
    case WQ.QueryError{_}:
      [1]

def op_list_outputs.run(newest: Bool, perm: WP.WalletDecision, mode: WQ.TagMode, limit: U32, offset: U32, basket: Maybe<&2, +List<U32>>, tags: Maybe<&2, +List<+List<U32>>>, r: Maybe<&2, ReadOutRows>) -> +List<U32>:
  match r:
    case Some{ReadOutRows{rows, Nil{}}}:
      op_list_outputs.res(WQ.query_100_outputs(WQ.output_query(newest, WQ.OutFilter{basket, tags, mode, None{}, None{}}, limit, offset, perm), rows))
    case _:
      [1]

def op_list_outputs.rcnt(newest: Bool, perm: WP.WalletDecision, mode: WQ.TagMode, limit: U32, offset: U32, basket: Maybe<&2, +List<U32>>, tags: Maybe<&2, +List<+List<U32>>>, r: Maybe<&2, ReadU32>) -> +List<U32>:
  match r:
    case None{}:
      [1]
    case Some{ReadU32{nr, rest}}:
      op_list_outputs.run(newest, perm, mode, limit, offset, basket, tags, read_out_rows(U32.to_nat(nr), rest))

def op_list_outputs.tags(newest: Bool, perm: WP.WalletDecision, mode: WQ.TagMode, limit: U32, offset: U32, basket: Maybe<&2, +List<U32>>, r: Maybe<&2, ReadBlobs>) -> +List<U32>:
  match r:
    case None{}:
      [1]
    case Some{ReadBlobs{tags, rest}}:
      op_list_outputs.rcnt(newest, perm, mode, limit, offset, basket, opt_tags(tags), read_u16(rest))

def op_list_outputs.tcnt(newest: Bool, perm: WP.WalletDecision, mode: WQ.TagMode, limit: U32, offset: U32, basket: Maybe<&2, +List<U32>>, r: Maybe<&2, ReadU32>) -> +List<U32>:
  match r:
    case None{}:
      [1]
    case Some{ReadU32{nt, rest}}:
      op_list_outputs.tags(newest, perm, mode, limit, offset, basket, read_blobs(U32.to_nat(nt), rest))

def op_list_outputs.bask(newest: Bool, perm: WP.WalletDecision, mode: WQ.TagMode, limit: U32, offset: U32, r: Maybe<&2, ReadOptBlob>) -> +List<U32>:
  match r:
    case None{}:
      [1]
    case Some{ReadOptBlob{basket, rest}}:
      op_list_outputs.tcnt(newest, perm, mode, limit, offset, basket, read_u16(rest))

# Consumer query mode bits encode tag matching (bit 0) and direction
# (bit 1). The unsigned offset is a skip count in the chosen direction.
def op_list_outputs.header(valid: Bool, perm: WP.WalletDecision, +flags: U32, lim: U32, off: U32, rest: +List<U32>) -> +List<U32>:
  match valid:
    case False{}: [1]
    case True{}:
      op_list_outputs.bask(U32.is_ge(flags, 2), perm, decode_tag_mode(U32.is_eq(flags, 1) || U32.is_eq(flags, 3)), lim, off, read_opt_blob(rest))

def op_list_outputs(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [+perm_tag <> +tmode <> l0 <> l1 <> l2 <> l3 <> o0 <> o1 <> o2 <> o3 <> rest]:
      perm = decode_perm(U32.is_eq(perm_tag, 0), U32.is_eq(perm_tag, 1))
      +lim = U64.reasm_word(l0, l1, l2, l3)
      off = U64.reasm_word(o0, o1, o2, o3)
      op_list_outputs.header(U32.is_lt(tmode, 4) && U32.is_ge(lim, 1) && U32.is_le(lim, 10000), perm, tmode, lim, off, rest)
    case _:
      [1]

# ==============================================================================
# Wave 2 Dispatcher (op = 32..41)
# ==============================================================================

# Sparse wallet contexts are decoded by the same bridge used for BEEF verification.
def sparse_wallet_view(records: Maybe<&2, +List<Spv.CanonicalHeader>>) -> Maybe<Spv.ChainView>:
  match records:
    case Some{entries}:
      Spv.canonical_view(entries)
    case None{}:
      None{}

def op_create_proven.with_spends(st: Actions.WalletState, ref: +List<U32>, mtx: Result<&2, &2, Actions.ActionError, Tx.TransactionBytes>,
    beef: +List<U32>, headers: Spv.ChainView, pol: Package.PackagePolicy, nouts: +List<Actions.DraftOutputSpec>,
    ns: Bool, sw: +List<+List<U32>>) -> +List<U32>:
  match mtx:
    case Done{dtx}:
      op_create.res(Actions.create_proven_action(st, ref, dtx, beef, headers, pol, nouts, ns, sw))
    case Fail{e}:
      action_err_code(e)

def op_create_proven.run(mst: Maybe<&2, Actions.WalletState>, mtx: Result<&2, &2, Tx.TxWireError, Tx.TransactionBytes>, mcp: Maybe<&2, CreatePayload>, view: Maybe<Spv.ChainView>, ref: +List<U32>, beef: +List<U32>, pol: Package.PackagePolicy) -> +List<U32>:
  match mst mtx mcp view:
    case Some{st} Done{dtx} Some{CreatePayload{ns, Nil{}, Nil{}, nouts, sw, initial}} Some{headers}:
      op_create_proven.with_spends(st, ref, Actions.apply_spends(dtx, initial), beef, headers, pol, nouts, ns, sw)
    case _ Fail{_} _ _:
      [29]
    case _ _ _ None{}:
      [9]
    case _ _ _ _:
      [1]

def op_create_sparse.fields(meta: +List<U32>, fee: Maybe<U64.U64>, height: Maybe<U64.U64>, mtp: Maybe<U64.U64>, st: +List<U32>, ref: +List<U32>, tx: +List<U32>, cp: +List<U32>, beef: +List<U32>, records: +List<+List<U32>>) -> +List<U32>:
  match meta fee height mtp:
    case [0, has_fin, flags, lo, hi] Some{mf} Some{fh} Some{fm}:
      pol = Verify.spv_spend_policy(flags, U32.to_nat(U64.reasm_word(lo, hi, 0, 0)), mf, U32.is_eq(has_fin, 1), fh, fm)
      view = sparse_wallet_view(Canonical.canonical_records(records))
      op_create_proven.run(decode_wallet_state(st), Tx.deserialize_checked(tx), parse_create_payload(cp), view, ref, beef, pol)
    case _ _ _ _:
      [1]

def op_create_sparse(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case st <> ref <> tx <> cp <> beef <> meta <> fee <> height <> mtp <> records:
      op_create_sparse.fields(meta, U64.from_le_bytes(fee), U64.from_le_bytes(height), U64.from_le_bytes(mtp), st, ref, tx, cp, beef, records)
    case _:
      [1]

def op_internalize_sparse.fields(meta: +List<U32>, fee: Maybe<U64.U64>, height: Maybe<U64.U64>, mtp: Maybe<U64.U64>, st: +List<U32>, atomic: +List<U32>, priv: +List<U32>, specs: +List<U32>, records: +List<+List<U32>>) -> +List<U32>:
  match meta fee height mtp:
    case [1, has_fin, flags, lo, hi] Some{mf} Some{fh} Some{fm}:
      pol = Verify.spv_spend_policy(flags, U32.to_nat(U64.reasm_word(lo, hi, 0, 0)), mf, U32.is_eq(has_fin, 1), fh, fm)
      view = sparse_wallet_view(Canonical.canonical_records(records))
      op_internalize.run(decode_wallet_state(st), parse_int_specs(specs), view, atomic, priv, pol)
    case _ _ _ _:
      [1]

def op_internalize_sparse(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case st <> atomic <> priv <> specs <> meta <> fee <> height <> mtp <> records:
      op_internalize_sparse.fields(meta, U64.from_le_bytes(fee), U64.from_le_bytes(height), U64.from_le_bytes(mtp), st, atomic, priv, specs, records)
    case _:
      [1]

def chain_error(error: Chain.ChainError) -> +List<U32>:
  match error:
    case Chain.InvalidProof{e}:
      spv_err_code(e)
    case Chain.Unconfirmed{}:
      [12]
    case Chain.MissingCanonicalHeader{}:
      [16]
    case Chain.InvalidCanonicalHeader{}:
      [9]
    case Chain.BalanceOverflow{}:
      [17]

def chain_result(result: Result<&2, &2, Chain.ChainError, Actions.WalletState>) -> +List<U32>:
  match result:
    case Done{state}:
      ok_bytes(encode_wallet_state(state))
    case Fail{error}:
      chain_error(error)

def op_observe_mined.run(state: Maybe<&2, Actions.WalletState>, view: Maybe<Spv.ChainView>, atomic: +List<U32>, policy: Package.PackagePolicy) -> +List<U32>:
  match state view:
    case Some{st} Some{Spv.CanonicalChainView{records}}:
      chain_result(Chain.observe_mined(st, atomic, records, policy))
    case Some{_} _:
      [9]
    case _ _:
      [1]

def op_observe_mined.fields(meta: +List<U32>, fee: Maybe<U64.U64>, height: Maybe<U64.U64>, mtp: Maybe<U64.U64>, st: +List<U32>, atomic: +List<U32>, records: +List<+List<U32>>) -> +List<U32>:
  match meta fee height mtp:
    case [1, has_fin, flags, lo, hi] Some{mf} Some{fh} Some{fm}:
      policy = Verify.spv_spend_policy(flags, U32.to_nat(U64.reasm_word(lo, hi, 0, 0)), mf, U32.is_eq(has_fin, 1), fh, fm)
      op_observe_mined.run(decode_wallet_state(st), sparse_wallet_view(Canonical.canonical_records(records)), atomic, policy)
    case _ _ _ _:
      [1]

def op_observe_mined(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case st <> atomic <> meta <> fee <> height <> mtp <> records:
      op_observe_mined.fields(meta, U64.from_le_bytes(fee), U64.from_le_bytes(height), U64.from_le_bytes(mtp), st, atomic, records)
    case _:
      [1]

def op_reconcile_chain.run(state: Maybe<&2, Actions.WalletState>, tip: Maybe<U64.U64>, view: Maybe<Spv.ChainView>) -> +List<U32>:
  match state tip view:
    case Some{st} Some{h} Some{Spv.CanonicalChainView{headers}}:
      chain_result(Chain.reconcile(st, h, headers))
    case Some{_} Some{_} _:
      [9]
    case _ _ _:
      [1]

def op_reconcile_chain(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case st <> tip <> records:
      op_reconcile_chain.run(decode_wallet_state(st), U64.from_le_bytes(tip), sparse_wallet_view(Canonical.canonical_records(records)))
    case _:
      [1]

def op_balance.result(result: Result<&2, &2, Chain.ChainError, Chain.Balances>) -> +List<U32>:
  match result:
    case Done{Chain.Balances{confirmed, pending}}:
      ok_bytes(app(U64.to_le_bytes(confirmed), U64.to_le_bytes(pending)))
    case Fail{error}:
      chain_error(error)

def op_balance.run(state: Maybe<&2, Actions.WalletState>, basket: +List<U32>) -> +List<U32>:
  match state basket:
    case Some{st} Nil{}:
      op_balance.result(Chain.balances(st, None{}))
    case Some{st} _:
      op_balance.result(Chain.balances(st, Some{basket}))
    case _ _:
      [1]

def op_balance(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [st, basket]:
      op_balance.run(decode_wallet_state(st), basket)
    case _:
      [1]

def nosend_error(error: NoSend.Error) -> +List<U32>:
  match error:
    case NoSend.InvalidRequest{}: [1]
    case NoSend.UnsupportedPolicy{}: [7]
    case NoSend.Expired{}: [35]
    case NoSend.FundingUnaccepted{}: [16]
    case NoSend.InvalidFunding{_}: [9]
    case NoSend.InvalidAnchor{}: [34]
    case NoSend.InvalidSignature{e}: spv_err_code(e)
    case NoSend.InvalidTransaction{}: [29]

def nosend_deadline(at: NoSend.Deadline) -> +List<U32>:
  match at:
    case NoSend.Time{seconds}: 0 <> U64.to_le_bytes(seconds)
    case NoSend.Height{height}: 1 <> U64.to_le_bytes(height)

def nosend_phase(phase: NoSend.Phase) -> U32:
  match phase:
    case NoSend.Active{}: 0
    case NoSend.Revoking{}: 1
    case NoSend.RootObserved{}: 2
    case NoSend.Signable{}: 3
    case NoSend.Cancelling{}: 4
    case NoSend.Cancelled{}: 5
    case NoSend.Publishing{}: 6

def nosend_directive(directive: NoSend.Directive) -> U32:
  match directive:
    case NoSend.Hold{}: 0
    case NoSend.SubmitReclaim{}: 1
    case NoSend.RootWon{}: 2
    case NoSend.ReclaimWon{}: 3
    case NoSend.OtherWon{}: 4
    case NoSend.AnchorReleased{}: 5

def enc_nosend_record(record: NoSend.Record) -> +List<U32>:
  match record:
    case NoSend.Record{Outpoint.Outpoint{txid, index}, at, root, reclaim, phase, budget}:
      header = app([78, 82, 1, nosend_phase(phase)], app(nosend_deadline(at), app(txid, u32_le(index))))
      app(header, app(enc_blob(Tx.serialize(root)), app(enc_blob(Tx.serialize(reclaim)), NoSend.budget_bytes(budget))))

def parse_nosend_phase(tag: U32) -> Maybe<NoSend.Phase>:
  match tag:
    case 0: Some{NoSend.Active{}}
    case 1: Some{NoSend.Revoking{}}
    case 2: Some{NoSend.RootObserved{}}
    case 3: Some{NoSend.Signable{}}
    case 4: Some{NoSend.Cancelling{}}
    case 5: Some{NoSend.Cancelled{}}
    case 6: Some{NoSend.Publishing{}}
    case _: None{}

def parse_nosend_deadline(tag: U32, at: U64.U64) -> Maybe<NoSend.Deadline>:
  match tag:
    case 0: Some{NoSend.Time{at}}
    case 1: Some{NoSend.Height{at}}
    case _: None{}

def parse_nosend_view(root: Result<&2, &2, Tx.TxWireError, Tx.TransactionBytes>,
    reclaim: Result<&2, &2, Tx.TxWireError, Tx.TransactionBytes>, point: Outpoint.Outpoint,
    at: Maybe<NoSend.Deadline>, phase: Maybe<NoSend.Phase>, budget: Maybe<&2, U32>) -> Maybe<&2, NoSend.Record>:
  match root reclaim at phase:
    case Done{r} Done{c} Some{d} Some{p}: Some{NoSend.Record{point, d, r, c, p, budget}}
    case _ _ _ _: None{}

def parse_nosend_budget(size: Maybe<U64.U64>, root: +List<U32>, reclaim: +List<U32>, point: Outpoint.Outpoint,
    at: Maybe<NoSend.Deadline>, phase: Maybe<NoSend.Phase>) -> Maybe<&2, NoSend.Record>:
  match size:
    case Some{U64.U64{n, 0}}: parse_nosend_view(Tx.deserialize_checked(root), Tx.deserialize_checked(reclaim), point, at, phase, Some{n})
    case _: None{}

def parse_nosend_reclaim(parsed: Maybe<&2, ReadBytes>, root: +List<U32>, point: Outpoint.Outpoint,
    at: Maybe<NoSend.Deadline>, phase: Maybe<NoSend.Phase>) -> Maybe<&2, NoSend.Record>:
  match parsed:
    case Some{ReadBytes{reclaim, Nil{}}}:
      parse_nosend_view(Tx.deserialize_checked(root), Tx.deserialize_checked(reclaim), point, at, phase, None{})
    case Some{ReadBytes{reclaim, rest}}:
      parse_nosend_budget(U64.from_le_bytes(rest), root, reclaim, point, at, phase)
    case None{}: None{}

def parse_nosend_root(parsed: Maybe<&2, ReadBytes>, point: Outpoint.Outpoint, at: Maybe<NoSend.Deadline>,
    phase: Maybe<NoSend.Phase>) -> Maybe<&2, NoSend.Record>:
  match parsed:
    case Some{ReadBytes{root, rest}}: parse_nosend_reclaim(read_blob(rest), root, point, at, phase)
    case None{}: None{}

def parse_nosend_index(parsed: Maybe<&2, ReadU32>, id: +List<U32>, at: Maybe<NoSend.Deadline>,
    phase: Maybe<NoSend.Phase>) -> Maybe<&2, NoSend.Record>:
  match parsed:
    case Some{ReadU32{index, rest}}:
      parse_nosend_root(read_blob(rest), Outpoint.Outpoint{id, index}, at, phase)
    case None{}: None{}

def parse_nosend_txid(parsed: Maybe<&2, ReadBytes>, at: Maybe<NoSend.Deadline>,
    phase: Maybe<NoSend.Phase>) -> Maybe<&2, NoSend.Record>:
  match parsed:
    case Some{ReadBytes{id, rest}}: parse_nosend_index(read_u32(rest), id, at, phase)
    case None{}: None{}

def parse_nosend_time(parsed: Maybe<&2, ReadU64>, tag: U32, phase: U32) -> Maybe<&2, NoSend.Record>:
  match parsed:
    case Some{ReadU64{at, rest}}:
      parse_nosend_txid(read_exact(32n, rest), parse_nosend_deadline(tag, at), parse_nosend_phase(phase))
    case None{}: None{}

def parse_nosend_record(bytes: +List<U32>) -> Maybe<&2, NoSend.Record>:
  match bytes:
    case 78 <> 82 <> 1 <> phase <> tag <> rest: parse_nosend_time(read_u64(rest), tag, phase)
    case _: None{}

def enc_nosend_transition(result: NoSend.Transition) -> +List<U32>:
  match result:
    case NoSend.Transition{state, record, directive}:
      ok_bytes(nosend_directive(directive) <> app(enc_blob(encode_wallet_state(state)), enc_blob(enc_nosend_record(record))))

def nosend_terms(amount: Maybe<U64.U64>, rate: Maybe<&2, ReadU32>, floor: Maybe<U64.U64>,
    recipient: +List<U32>, reclaim: +List<U32>) -> Maybe<NoSend.Terms>:
  match amount rate floor:
    case Some{a} Some{ReadU32{r, Nil{}}} Some{f}: Some{NoSend.Terms{a, r, f, recipient, reclaim}}
    case _ _ _: None{}

def nosend_clock(now: Maybe<U64.U64>, height: Maybe<U64.U64>, label: +List<U32>) -> Result<&2, &2, NoSend.Error, NoSend.Deadline>:
  match now height:
    case Some{n} Some{h}: NoSend.deadline(label, n, h)
    case _ _: Fail{NoSend.InvalidRequest{}}

def nosend_quote.result(result: Result<&2, &2, NoSend.Error, NoSend.Quote>) -> +List<U32>:
  match result:
    case Done{NoSend.Quote{anchor, reclaim}}: ok_bytes(app(U64.to_le_bytes(anchor), U64.to_le_bytes(reclaim)))
    case Fail{e}: nosend_error(e)

def nosend_quote.run(terms: Maybe<NoSend.Terms>, at: Result<&2, &2, NoSend.Error, NoSend.Deadline>) -> +List<U32>:
  match terms at:
    case Some{t} Done{_}: nosend_quote.result(NoSend.quote(t))
    case _ Fail{e}: nosend_error(e)
    case _ _: [1]

def nosend_quote(fields: +List<+List<U32>>) -> +List<U32>:
  match fields:
    case [amount, rate, floor, recipient, reclaim, label, now, height]:
      nosend_quote.run(nosend_terms(U64.from_le_bytes(amount), read_u32(rate), U64.from_le_bytes(floor), recipient, reclaim),
        nosend_clock(U64.from_le_bytes(now), U64.from_le_bytes(height), label))
    case _: [1]

def nosend_point.index(value: Maybe<&2, ReadU32>, id: +List<U32>) -> Maybe<&2, Outpoint.Outpoint>:
  match value:
    case Some{ReadU32{index, Nil{}}}: Some{Outpoint.Outpoint{id, index}}
    case _: None{}

def nosend_point(value: Maybe<&2, ReadBytes>) -> Maybe<&2, Outpoint.Outpoint>:
  match value:
    case Some{ReadBytes{id, rest}}: nosend_point.index(read_u32(rest), id)
    case None{}: None{}

def nosend_seal.result(result: Result<&2, &2, NoSend.Error, NoSend.Transition>) -> +List<U32>:
  match result:
    case Done{transition}: enc_nosend_transition(transition)
    case Fail{e}: nosend_error(e)

def nosend_seal.plan(state: Maybe<&2, Actions.WalletState>, point: Maybe<&2, Outpoint.Outpoint>, view: Maybe<Spv.ChainView>,
    terms: Maybe<NoSend.Terms>, at: Result<&2, &2, NoSend.Error, NoSend.Deadline>,
    root: Result<&2, &2, Tx.TxWireError, Tx.TransactionBytes>, reclaim: Result<&2, &2, Tx.TxWireError, Tx.TransactionBytes>,
    signable: Bool, accepted: Bool, locking: +List<U32>, beef: +List<U32>, policy: Package.PackagePolicy) -> +List<U32>:
  match state point view terms at root reclaim:
    case Some{st} Some{anchor} Some{headers} Some{t} Done{deadline} Done{r} Done{c}:
      nosend_seal.result(NoSend.activate(signable, st, accepted, anchor, locking, beef, headers, policy, t, deadline, r, c))
    case _ _ _ _ Fail{e} _ _: nosend_error(e)
    case _ _ None{} _ _ _ _: [9]
    case _ _ _ _ _ _ _: [1]

def read_caller_inputs.join(id: +List<U32>, point: Maybe<&2, ReadU32>, budget: Maybe<&2, ReadU32>, tail: Maybe<&2, +List<NoSend.CallerInput>>) -> Maybe<&2, +List<NoSend.CallerInput>>:
  match point budget tail:
    case Some{ReadU32{vout, _}} Some{ReadU32{n, _}} Some{items}:
      Some{NoSend.CallerInput{Outpoint.Outpoint{id, vout}, n} <> items}
    case _ _ _: None{}

def drop_caller_vout(bytes: +List<U32>) -> +List<U32>:
  match bytes:
    case _ <> _ <> _ <> _ <> tail: tail
    case _: []

def read_caller_inputs.step(parsed: Maybe<&2, ReadBytes>, rest: Maybe<&2, +List<NoSend.CallerInput>>) -> Maybe<&2, +List<NoSend.CallerInput>>:
  match parsed:
    case Some{ReadBytes{id, +tail}}: read_caller_inputs.join(id, read_u32(tail), read_u32(drop_caller_vout(tail)), rest)
    case None{}: None{}

def read_caller_chunk(bytes: +List<U32>) -> Maybe<&2, ReadBytes>:
  match bytes:
    case Nil{}: Some{ReadBytes{[], []}}
    case +head <> +tail: read_exact(40n, head <> tail)

def read_caller_inputs(fuel: Nat, chunk: Maybe<&2, ReadBytes>) -> Maybe<&2, +List<NoSend.CallerInput>>:
  match fuel chunk:
    case _ Some{ReadBytes{Nil{}, Nil{}}}: Some{[]}
    case 1n+k Some{ReadBytes{item, +tail}}:
      read_caller_inputs.step(read_exact(32n, item), read_caller_inputs(k, read_caller_chunk(tail)))
    case _ _: None{}

def read_caller_items(fields: +List<U32>) -> Maybe<&2, +List<NoSend.CallerInput>>:
  read_caller_inputs(63n, read_caller_chunk(fields))

def nosend_prepare_callers.run(state: Maybe<&2, Actions.WalletState>, point: Maybe<&2, Outpoint.Outpoint>, view: Maybe<Spv.ChainView>,
    terms: Maybe<NoSend.Terms>, at: Result<&2, &2, NoSend.Error, NoSend.Deadline>,
    inputs: Maybe<&2, +List<NoSend.CallerInput>>, reclaim: Result<&2, &2, Tx.TxWireError, Tx.TransactionBytes>,
    accepted: Bool, locking: +List<U32>, beef: +List<U32>, policy: Package.PackagePolicy) -> +List<U32>:
  match state point view terms at inputs reclaim:
    case Some{st} Some{anchor} Some{headers} Some{t} Done{deadline} Some{items} Done{c}:
      nosend_seal.result(NoSend.prepare_callers(st, accepted, anchor, locking, t, items, beef, headers, policy, deadline, c))
    case _ _ _ _ Fail{e} _ _: nosend_error(e)
    case _ _ None{} _ _ _ _: [9]
    case _ _ _ _ _ _ _: [1]

def nosend_prepare_dispatch(mixed: Bool, signable: Bool, state: Maybe<&2, Actions.WalletState>, point: Maybe<&2, Outpoint.Outpoint>,
    view: Maybe<Spv.ChainView>, terms: Maybe<NoSend.Terms>, at: Result<&2, &2, NoSend.Error, NoSend.Deadline>,
    draft: +List<U32>, reclaim: Result<&2, &2, Tx.TxWireError, Tx.TransactionBytes>, accepted: Bool, locking: +List<U32>,
    beef: +List<U32>, policy: Package.PackagePolicy) -> +List<U32>:
  match mixed:
    case True{}: nosend_prepare_callers.run(state, point, view, terms, at, read_caller_items(draft), reclaim, accepted, locking, beef, policy)
    case False{}: nosend_seal.plan(state, point, view, terms, at, Tx.deserialize_checked(draft), reclaim, signable, accepted, locking, beef, policy)

def nosend_seal.context(meta: +List<U32>, fee: Maybe<U64.U64>, finheight: Maybe<U64.U64>, mtp: Maybe<U64.U64>,
    state: +List<U32>, point: +List<U32>, records: +List<+List<U32>>, terms: Maybe<NoSend.Terms>,
    at: Result<&2, &2, NoSend.Error, NoSend.Deadline>, root: +List<U32>, reclaim: +List<U32>,
    mixed: Bool, signable: Bool, accepted: Bool, locking: +List<U32>, beef: +List<U32>) -> +List<U32>:
  match meta fee finheight mtp:
    case [0, finality, flags, lo, hi] Some{min_fee} Some{fh} Some{fm}:
      policy = Verify.spv_spend_policy(flags, U32.to_nat(U64.reasm_word(lo, hi, 0, 0)), min_fee, U32.is_eq(finality, 1), fh, fm)
      nosend_prepare_dispatch(mixed, signable, decode_wallet_state(state), nosend_point(read_exact(32n, point)),
        sparse_wallet_view(Canonical.canonical_records(records)), terms, at, root, Tx.deserialize_checked(reclaim),
        accepted, locking, beef, policy)
    case _ _ _ _: [1]

def nosend_seal(mixed: Bool, signable: Bool, fields: +List<+List<U32>>) -> +List<U32>:
  match fields:
    case st <> label <> now <> height <> [accepted] <> point <> locking <> root <> reclaim <> amount <> rate <> floor <> recipient <> return_script <> beef <> meta <> fee <> finheight <> mtp <> records:
      nosend_seal.context(meta, U64.from_le_bytes(fee), U64.from_le_bytes(finheight), U64.from_le_bytes(mtp),
        st, point, records, nosend_terms(U64.from_le_bytes(amount), read_u32(rate), U64.from_le_bytes(floor), recipient, return_script),
        nosend_clock(U64.from_le_bytes(now), U64.from_le_bytes(height), label), root, reclaim, mixed, signable, U32.is_eq(accepted, 1), locking, beef)
    case _: [1]

def nosend_observation(tag: U32) -> Maybe<NoSend.Observation>:
  match tag:
    case 0: Some{NoSend.Unknown{}}
    case 1: Some{NoSend.AnchorUnspent{}}
    case 2: Some{NoSend.RootAccepted{}}
    case 3: Some{NoSend.PublicationRejected{}}
    case _: None{}

def nosend_advance.run(state: Maybe<&2, Actions.WalletState>, record: Maybe<&2, NoSend.Record>,
    now: Maybe<U64.U64>, height: Maybe<U64.U64>, revoke: Bool, observed: Maybe<NoSend.Observation>) -> +List<U32>:
  match state record now height observed:
    case Some{st} Some{r} Some{n} Some{h} Some{kind}:
      nosend_seal.result(NoSend.advance(st, r, n, h, revoke, kind))
    case _ _ _ _ _: [1]

def nosend_advance(fields: +List<+List<U32>>) -> +List<U32>:
  match fields:
    case [state, record, now, height, [revoke, observation]]:
      nosend_advance.run(decode_wallet_state(state), parse_nosend_record(record), U64.from_le_bytes(now), U64.from_le_bytes(height),
        U32.is_eq(revoke, 1), nosend_observation(observation))
    case _: [1]

def nosend_can_sign.result(result: Result<&2, &2, NoSend.Error, Unit>) -> +List<U32>:
  match result:
    case Done{_}: ok_bytes([])
    case Fail{e}: nosend_error(e)

def nosend_can_sign.run(state: Maybe<&2, Actions.WalletState>, record: Maybe<&2, NoSend.Record>, now: Maybe<U64.U64>, height: Maybe<U64.U64>) -> +List<U32>:
  match state record now height:
    case Some{st} Some{r} Some{n} Some{h}: nosend_can_sign.result(NoSend.authorize_sign(st, r, n, h))
    case _ _ _ _: [1]

def nosend_can_sign(fields: +List<+List<U32>>) -> +List<U32>:
  match fields:
    case [state, record, now, height]:
      nosend_can_sign.run(decode_wallet_state(state), parse_nosend_record(record), U64.from_le_bytes(now), U64.from_le_bytes(height))
    case _: [1]

def nosend_complete_callers(payload: Maybe<&2, SignPayload>, st: Actions.WalletState, record: NoSend.Record, now: U64.U64,
    height: U64.U64, beef: +List<U32>, view: Spv.ChainView, policy: Package.PackagePolicy) -> +List<U32>:
  match payload:
    case Some{SignPayload{True{}, spends, Nil{}}}:
      nosend_seal.result(NoSend.complete_callers(st, record, now, height, spends, beef, view, policy))
    case _: [1]

def nosend_complete_dispatch(mixed: Bool, st: Actions.WalletState, record: NoSend.Record, now: U64.U64, height: U64.U64,
    unlocking: +List<U32>, beef: +List<U32>, view: Spv.ChainView, policy: Package.PackagePolicy) -> +List<U32>:
  match mixed:
    case True{}: nosend_complete_callers(parse_sign_payload(unlocking), st, record, now, height, beef, view, policy)
    case False{}: nosend_seal.result(NoSend.complete(st, record, now, height, unlocking, beef, view, policy))

def nosend_complete.run(mixed: Bool, state: Maybe<&2, Actions.WalletState>, record: Maybe<&2, NoSend.Record>, now: Maybe<U64.U64>, height: Maybe<U64.U64>,
    view: Maybe<Spv.ChainView>, policy: Package.PackagePolicy, unlocking: +List<U32>, beef: +List<U32>) -> +List<U32>:
  match state record now height view:
    case Some{st} Some{r} Some{n} Some{h} Some{headers}: nosend_complete_dispatch(mixed, st, r, n, h, unlocking, beef, headers, policy)
    case Some{_} Some{_} Some{_} Some{_} None{}: [9]
    case _ _ _ _ _: [1]

def nosend_complete.policy(mixed: Bool, meta: +List<U32>, fee: Maybe<U64.U64>, final_height: Maybe<U64.U64>, mtp: Maybe<U64.U64>,
    state: +List<U32>, record: +List<U32>, now: +List<U32>, height: +List<U32>, unlocking: +List<U32>,
    beef: +List<U32>, records: +List<+List<U32>>) -> +List<U32>:
  match meta fee final_height mtp:
    case [0, finality, flags, lo, hi] Some{min_fee} Some{fh} Some{fm}:
      policy = Verify.spv_spend_policy(flags, U32.to_nat(U64.reasm_word(lo, hi, 0, 0)), min_fee, U32.is_eq(finality, 1), fh, fm)
      nosend_complete.run(mixed, decode_wallet_state(state), parse_nosend_record(record), U64.from_le_bytes(now), U64.from_le_bytes(height),
        sparse_wallet_view(Canonical.canonical_records(records)), policy, unlocking, beef)
    case _ _ _ _: [1]

def nosend_complete(mixed: Bool, fields: +List<+List<U32>>) -> +List<U32>:
  match fields:
    case state <> record <> now <> height <> unlocking <> beef <> meta <> fee <> final_height <> mtp <> records:
      nosend_complete.policy(mixed, meta, U64.from_le_bytes(fee), U64.from_le_bytes(final_height), U64.from_le_bytes(mtp),
        state, record, now, height, unlocking, beef, records)
    case _: [1]

def nosend_quote_callers.result(result: Result<&2, &2, NoSend.Error, NoSend.CallerPlan>) -> +List<U32>:
  match result:
    case Done{NoSend.CallerPlan{NoSend.Quote{anchor, reclaim}, _, caller_total, _}}:
      ok_bytes(app(U64.to_le_bytes(anchor), app(U64.to_le_bytes(reclaim), U64.to_le_bytes(caller_total))))
    case Fail{e}: nosend_error(e)

def nosend_quote_callers.run(state: Maybe<&2, Actions.WalletState>, terms: Maybe<NoSend.Terms>, at: Result<&2, &2, NoSend.Error, NoSend.Deadline>,
    inputs: Maybe<&2, +List<NoSend.CallerInput>>, view: Maybe<Spv.ChainView>, beef: +List<U32>, policy: Package.PackagePolicy) -> +List<U32>:
  match state terms at inputs view:
    case Some{st} Some{t} Done{_} Some{items} Some{headers}: nosend_quote_callers.result(NoSend.plan_callers(st, t, items, beef, headers, policy))
    case _ _ Fail{e} _ _: nosend_error(e)
    case _ _ _ _ None{}: [9]
    case _ _ _ _ _: [1]

def nosend_quote_callers.policy(meta: +List<U32>, fee: Maybe<U64.U64>, final_height: Maybe<U64.U64>, mtp: Maybe<U64.U64>,
    state: +List<U32>, terms: Maybe<NoSend.Terms>, at: Result<&2, &2, NoSend.Error, NoSend.Deadline>, inputs: +List<U32>,
    beef: +List<U32>, records: +List<+List<U32>>) -> +List<U32>:
  match meta fee final_height mtp:
    case [0, finality, flags, lo, hi] Some{min_fee} Some{fh} Some{fm}:
      policy = Verify.spv_spend_policy(flags, U32.to_nat(U64.reasm_word(lo, hi, 0, 0)), min_fee, U32.is_eq(finality, 1), fh, fm)
      nosend_quote_callers.run(decode_wallet_state(state), terms, at, read_caller_items(inputs),
        sparse_wallet_view(Canonical.canonical_records(records)), beef, policy)
    case _ _ _ _: [1]

def nosend_quote_callers(fields: +List<+List<U32>>) -> +List<U32>:
  match fields:
    case amount <> rate <> floor <> recipient <> reclaim <> label <> now <> height <> inputs <> state <> beef <> meta <> fee <> final_height <> mtp <> records:
      nosend_quote_callers.policy(meta, U64.from_le_bytes(fee), U64.from_le_bytes(final_height), U64.from_le_bytes(mtp), state,
        nosend_terms(U64.from_le_bytes(amount), read_u32(rate), U64.from_le_bytes(floor), recipient, reclaim),
        nosend_clock(U64.from_le_bytes(now), U64.from_le_bytes(height), label), inputs, beef, records)
    case _: [1]

def nosend_publish.run(state: Maybe<&2, Actions.WalletState>, record: Maybe<&2, NoSend.Record>,
    now: Maybe<U64.U64>, height: Maybe<U64.U64>, id: +List<U32>, consent: Bool) -> +List<U32>:
  match state record now height:
    case Some{st} Some{r} Some{n} Some{h}: nosend_seal.result(NoSend.begin_publication(st, r, id, n, h, consent))
    case _ _ _ _: [1]

def nosend_publish(fields: +List<+List<U32>>) -> +List<U32>:
  match fields:
    case [state, record, now, height, id, [consent]]:
      nosend_publish.run(decode_wallet_state(state), parse_nosend_record(record), U64.from_le_bytes(now), U64.from_le_bytes(height),
        id, U32.is_eq(consent, 1))
    case _: [1]

def batch_record_add(record: Maybe<&2, NoSend.Record>, tail: Maybe<&2, +List<NoSend.Record>>) -> Maybe<&2, +List<NoSend.Record>>:
  match record tail:
    case Some{r} Some{rs}: Some{r <> rs}
    case _ _: None{}

def batch_records(rows: +List<+List<U32>>) -> Maybe<&2, +List<NoSend.Record>>:
  match rows:
    case Nil{}: Some{[]}
    case bytes <> rest: batch_record_add(parse_nosend_record(bytes), batch_records(rest))

def batch_transaction_add(tx: Result<&2, &2, Tx.TxWireError, Tx.TransactionBytes>,
    tail: Maybe<&2, +List<Tx.TransactionBytes>>) -> Maybe<&2, +List<Tx.TransactionBytes>>:
  match tx tail:
    case Done{t} Some{ts}: Some{t <> ts}
    case _ _: None{}

def batch_transactions(rows: +List<+List<U32>>) -> Maybe<&2, +List<Tx.TransactionBytes>>:
  match rows:
    case Nil{}: Some{[]}
    case bytes <> rest: batch_transaction_add(Tx.deserialize_checked(bytes), batch_transactions(rest))

def batch_counted(ok: Bool, count: U32, bytes: +List<U32>) -> Maybe<&2, ReadBlobs>:
  match ok:
    case True{}: read_blobs(U32.to_nat(count), bytes)
    case False{}: None{}

def batch_list.end(decoded: Maybe<&2, ReadBlobs>) -> Maybe<&2, +List<+List<U32>>>:
  match decoded:
    case Some{ReadBlobs{rows, Nil{}}}: Some{rows}
    case _: None{}

def batch_list(bytes: +List<U32>, limit: U32) -> Maybe<&2, +List<+List<U32>>>:
  match bytes:
    case +count <> rest: batch_list.end(batch_counted(Bool.not(U32.is_lt(limit, count)), count, rest))
    case Nil{}: None{}

def enc_batch_members(members: +List<Batch.Member>) -> +List<+List<U32>>:
  match members:
    case Nil{}: []
    case Batch.Member{id, _, roots} <> rest: app(id, enc_txids(roots)) <> enc_batch_members(rest)

def nosend_batch.result(result: Result<&2, &2, NoSend.Error, +List<Batch.Member>>) -> +List<U32>:
  match result:
    case Done{members}: ok_bytes(enc_blobs(enc_batch_members(members)))
    case Fail{e}: nosend_error(e)

type ProtectedEvidence is Data:
  ProtectedEvidence{view: Spv.ChainView, tokens: +List<Tokens.Admission>}
  NoProtectedHeaders{}

def decode_admission.parts(point: Maybe<&2, Outpoint.Outpoint>, asset: Maybe<&2, Outpoint.Outpoint>) -> Maybe<&2, Tokens.Admission>:
  match point asset:
    case Some{p} Some{a}: Some{Tokens.Admission{p, a}}
    case _ _: None{}

def decode_admission.row(raw: Maybe<&2, ReadBytes>) -> Maybe<&2, Tokens.Admission>:
  match raw:
    case Some{ReadBytes{point, asset}}:
      decode_admission.parts(nosend_point(read_exact(32n, point)), nosend_point(read_exact(32n, asset)))
    case None{}: None{}

def decode_admissions.prepend(row: Maybe<&2, Tokens.Admission>, rest: Maybe<&2, +List<Tokens.Admission>>) ->
    Maybe<&2, +List<Tokens.Admission>>:
  match row rest:
    case Some{r} Some{rs}: Some{r <> rs}
    case _ _: None{}

def decode_admissions(rows: +List<+List<U32>>) -> Maybe<&2, +List<Tokens.Admission>>:
  match rows:
    case Nil{}: Some{[]}
    case row <> rest: decode_admissions.prepend(decode_admission.row(read_exact(36n, row)), decode_admissions(rest))

def protected_evidence.view(view: Maybe<Spv.ChainView>, tokens: +List<Tokens.Admission>) -> Maybe<&2, ProtectedEvidence>:
  match view:
    case Some{v}: Some{ProtectedEvidence{v, tokens}}
    case None{}: Some{NoProtectedHeaders{}}

def protected_evidence.tokens(rows: Maybe<&2, +List<Tokens.Admission>>, headers: +List<+List<U32>>) -> Maybe<&2, ProtectedEvidence>:
  match rows:
    case Some{tokens}: protected_evidence.view(sparse_wallet_view(Canonical.canonical_records(headers)), tokens)
    case None{}: None{}

def protected_evidence.rows(rows: Maybe<&2, +List<+List<U32>>>, headers: +List<+List<U32>>) -> Maybe<&2, ProtectedEvidence>:
  match rows:
    case Some{rs}: protected_evidence.tokens(decode_admissions(rs), headers)
    case None{}: None{}

def protected_evidence.head(is_height: Bool, +head: +List<U32>, +rest: +List<+List<U32>>) -> Maybe<&2, ProtectedEvidence>:
  match is_height:
    case True{}: protected_evidence.tokens(Some{[]}, head <> rest)
    case False{}: protected_evidence.rows(batch_list(head, 64), rest)

def protected_evidence(headers: +List<+List<U32>>) -> Maybe<&2, ProtectedEvidence>:
  match headers:
    case Nil{}: protected_evidence.tokens(Some{[]}, [])
    case +head <> rest: protected_evidence.head(Tx.bytes_of_length.go(head, 8n), head, rest)

def decode_token_points.prepend(head: Maybe<&2, Outpoint.Outpoint>, rest: Maybe<&2, +List<Outpoint.Outpoint>>) ->
    Maybe<&2, +List<Outpoint.Outpoint>>:
  match head rest:
    case Some{p} Some{ps}: Some{p <> ps}
    case _ _: None{}

def decode_token_points(rows: +List<+List<U32>>) -> Maybe<&2, +List<Outpoint.Outpoint>>:
  match rows:
    case Nil{}: Some{[]}
    case row <> rest: decode_token_points.prepend(nosend_point(read_exact(32n, row)), decode_token_points(rest))

def encode_token_sources(rows: +List<Tokens.SourceToken>) -> +List<U32>:
  match rows:
    case Nil{}: []
    case Tokens.SourceToken{p, Tokens.TransferValue{a, units, _}} <> rest:
      app(enc_outpoints.body([p, a]), app(U64.to_le_bytes(units), encode_token_sources(rest)))

def describe_tokens.result(result: Result<&2, &2, NoSend.Error, +List<Tokens.SourceToken>>) -> +List<U32>:
  match result:
    case Done{rows}: ok_bytes(encode_token_sources(rows))
    case Fail{e}: nosend_error(e)

def describe_tokens.run(points: Maybe<&2, +List<Outpoint.Outpoint>>, beef: +List<U32>) -> +List<U32>:
  match points:
    case Some{ps}: describe_tokens.result(Tokens.describe(ps, Actions.extract_beef_bytes_sources(beef)))
    case None{}: [1]

def describe_tokens.rows(rows: Maybe<&2, +List<+List<U32>>>, beef: +List<U32>) -> +List<U32>:
  match rows:
    case Some{rs}: describe_tokens.run(decode_token_points(rs), beef)
    case None{}: [1]

def describe_tokens(fields: +List<+List<U32>>) -> +List<U32>:
  match fields:
    case [points, beef]: describe_tokens.rows(batch_list(points, 64), beef)
    case _: [1]

def nosend_batch.run(state: Maybe<&2, Actions.WalletState>, roots: Maybe<&2, +List<NoSend.Record>>,
    children: Maybe<&2, +List<Tx.TransactionBytes>>, ids: +List<+List<U32>>, now: Maybe<U64.U64>, height: Maybe<U64.U64>,
    beef: +List<U32>, context: Maybe<&2, ProtectedEvidence>, policy: Package.PackagePolicy) -> +List<U32>:
  match state roots children now height context:
    case Some{st} Some{rs} Some{ts} Some{n} Some{h} Some{ProtectedEvidence{view, tokens}}:
      nosend_batch.result(Batch.plan(st, rs, ts, ids, beef, view, policy, n, h, tokens))
    case _ _ _ _ _ Some{NoProtectedHeaders{}}: [9]
    case _ _ _ _ _ _: [1]

def nosend_batch.fields(meta: +List<U32>, fee: Maybe<U64.U64>, final_height: Maybe<U64.U64>, mtp: Maybe<U64.U64>,
    roots: Maybe<&2, +List<+List<U32>>>, children: Maybe<&2, +List<+List<U32>>>, ids: Maybe<&2, +List<+List<U32>>>,
    state: +List<U32>, beef: +List<U32>, now: +List<U32>, height: +List<U32>, headers: +List<+List<U32>>) -> +List<U32>:
  match meta fee final_height mtp roots children ids:
    case [0, finality, flags, lo, hi] Some{min_fee} Some{fh} Some{fm} Some{rs} Some{ts} Some{requested}:
      policy = Verify.spv_spend_policy(flags, U32.to_nat(U64.reasm_word(lo, hi, 0, 0)), min_fee, U32.is_eq(finality, 1), fh, fm)
      nosend_batch.run(decode_wallet_state(state), batch_records(rs), batch_transactions(ts), requested,
        U64.from_le_bytes(now), U64.from_le_bytes(height), beef, protected_evidence(headers), policy)
    case _ _ _ _ _ _ _: [1]

def nosend_batch(fields: +List<+List<U32>>) -> +List<U32>:
  match fields:
    case state <> roots <> children <> ids <> beef <> now <> height <> meta <> fee <> final_height <> mtp <> headers:
      nosend_batch.fields(meta, U64.from_le_bytes(fee), U64.from_le_bytes(final_height), U64.from_le_bytes(mtp),
        batch_list(roots, 16), batch_list(children, 48), batch_list(ids, 64), state, beef, now, height, headers)
    case _: [1]

def nosend_lifecycle.result(result: Result<&2, &2, NoSend.Error, +List<U32>>) -> +List<U32>:
  match result:
    case Done{message}: ok_bytes(message)
    case Fail{e}: nosend_error(e)

def nosend_lifecycle.network(network: +List<U32>) -> Maybe<SpendPolicy.LifecycleNetwork>:
  match network:
    case [0]: Some{SpendPolicy.LifecycleMainnet{}}
    case [1]: Some{SpendPolicy.LifecycleTestnet{}}
    case _: None{}

def nosend_lifecycle.run(state: Maybe<&2, Actions.WalletState>, record: Maybe<&2, NoSend.Record>,
    network: Maybe<SpendPolicy.LifecycleNetwork>, signer: +List<U32>, sig: +List<U32>) -> +List<U32>:
  match state record network:
    case Some{st} Some{r} Some{net}: nosend_lifecycle.result(NoSend.lifecycle_for(st, r, net, signer, sig))
    case _ _ _: [1]

def nosend_lifecycle(fields: +List<+List<U32>>) -> +List<U32>:
  match fields:
    case [state, record, network, signer, sig]:
      nosend_lifecycle.run(decode_wallet_state(state), parse_nosend_record(record), nosend_lifecycle.network(network), signer, sig)
    case _: [1]

def nosend_sync.result(result: Result<&2, &2, NoSend.Error, Sync.Merged>) -> +List<U32>:
  match result:
    case Done{Sync.Merged{state, record, revoke}}:
      ok_bytes(bool_byte(revoke) <> app(enc_blob(encode_wallet_state(state)), enc_blob(enc_nosend_record(record))))
    case Fail{e}: nosend_error(e)

def nosend_sync.record(decoded: Maybe<&2, NoSend.Record>) -> Maybe<&2, Maybe<&2, NoSend.Record>>:
  match decoded:
    case Some{r}: Some{Some{r}}
    case None{}: None{}

def nosend_sync.local(+bytes: +List<U32>) -> Maybe<&2, Maybe<&2, NoSend.Record>>:
  match bytes:
    case Nil{}: Some{None{}}
    case _ <> _: nosend_sync.record(parse_nosend_record(bytes))

def nosend_sync.run(local: Maybe<&2, Actions.WalletState>, current: Maybe<&2, Maybe<&2, NoSend.Record>>,
    remote: Maybe<&2, Actions.WalletState>, received: Maybe<&2, NoSend.Record>, revoke: Bool) -> +List<U32>:
  match local current remote received:
    case Some{l} Some{lr} Some{r} Some{rr}: nosend_sync.result(Sync.merge(Sync.Replica{l, lr, revoke}, Sync.Replica{r, Some{rr}, False{}}))
    case _ _ _ _: [1]

def nosend_sync(fields: +List<+List<U32>>) -> +List<U32>:
  match fields:
    case [local, current, remote, received, [revoke]]:
      nosend_sync.run(decode_wallet_state(local), nosend_sync.local(current), decode_wallet_state(remote),
        parse_nosend_record(received), U32.is_eq(revoke, 1))
    case _: [1]

def read_submission(tag: U32) -> Maybe<Sync.Submission>:
  match tag:
    case 0: Some{Sync.Queued{}}
    case 1: Some{Sync.Uncertain{}}
    case 2: Some{Sync.Accepted{}}
    case 3: Some{Sync.Rejected{}}
    case 4: Some{Sync.Expired{}}
    case _: None{}

def prepend_submission(head: Maybe<Sync.Submission>, tail: Maybe<&2, +List<Sync.Submission>>) -> Maybe<&2, +List<Sync.Submission>>:
  match head tail:
    case Some{status} Some{rows}: Some{status <> rows}
    case _ _: None{}

def read_submissions(tags: +List<U32>) -> Maybe<&2, +List<Sync.Submission>>:
  match tags:
    case Nil{}: Some{[]}
    case tag <> rest: prepend_submission(read_submission(tag), read_submissions(rest))

def enc_submission(status: Sync.Submission) -> U32:
  match status:
    case Sync.Queued{}: 0
    case Sync.Uncertain{}: 1
    case Sync.Accepted{}: 2
    case Sync.Rejected{}: 3
    case Sync.Expired{}: 4

def enc_submissions(statuses: +List<Sync.Submission>) -> +List<U32>:
  match statuses:
    case Nil{}: []
    case status <> rest: enc_submission(status) <> enc_submissions(rest)

def merge_intent.result(result: Result<&2, &2, NoSend.Error, +List<Sync.Submission>>) -> +List<U32>:
  match result:
    case Done{facts}: ok_bytes(enc_submissions(facts))
    case Fail{e}: nosend_error(e)

def merge_intent.run(local: Maybe<&2, +List<Sync.Submission>>, peer: Maybe<&2, +List<Sync.Submission>>,
    local_id: +List<U32>, peer_id: +List<U32>) -> +List<U32>:
  match local peer:
    case Some{l} Some{r}: merge_intent.result(Sync.merge_intent(local_id, peer_id, l, r))
    case _ _: [1]

def merge_intent(fields: +List<+List<U32>>) -> +List<U32>:
  match fields:
    case [local_id, local, peer_id, peer]: merge_intent.run(read_submissions(local), read_submissions(peer), local_id, peer_id)
    case _: [1]

def fence_kind(tag: U32) -> Maybe<Fence.Route>:
  match tag:
    case 0: Some{Fence.Original{}}
    case 1: Some{Fence.Reclaim{}}
    case 2: Some{Fence.Child{}}
    case _: None{}

def fence_kind_byte(kind: Fence.Route) -> U32:
  match kind:
    case Fence.Original{}: 0
    case Fence.Reclaim{}: 1
    case Fence.Child{}: 2

def fence_pending(kind: Maybe<Fence.Route>, parts: Maybe<&2, ReadBytes>, flag: U32, bounded: Bool) -> Maybe<&2, Fence.Slot>:
  match kind parts flag bounded:
    case Some{k} Some{ReadBytes{id, ticket}} 0 True{}: Some{Fence.InFlight{k, id, ticket, False{}}}
    case Some{k} Some{ReadBytes{id, ticket}} 1 True{}: Some{Fence.InFlight{k, id, ticket, True{}}}
    case _ _ _ _: None{}

def fence_accepted(kind: Maybe<Fence.Route>, parts: Maybe<&2, ReadBytes>, bounded: Bool) -> Maybe<&2, Fence.Slot>:
  match kind parts bounded:
    case Some{k} Some{ReadBytes{id, ticket}} True{}: Some{Fence.Accepted{k, id, ticket}}
    case _ _ _: None{}

def fence_reclaim(id: +List<U32>, bounded: Bool) -> Maybe<&2, Fence.Slot>:
  match bounded:
    case True{}: Some{Fence.ReclaimOnly{id}}
    case False{}: None{}

def fence_mined.height(id: +List<U32>, parsed: Maybe<&2, ReadU64>) -> Maybe<&2, Fence.Slot>:
  match parsed:
    case Some{ReadU64{height, block}}: Some{Fence.MinedReclaim{id, height, block}}
    case None{}: None{}

def fence_mined(id: Maybe<&2, ReadBytes>, bounded: Bool) -> Maybe<&2, Fence.Slot>:
  match id bounded:
    case Some{ReadBytes{txid, rest}} True{}: fence_mined.height(txid, read_u64(rest))
    case _ _: None{}

def fence_read(bytes: +List<U32>) -> Maybe<&2, Fence.Slot>:
  match bytes:
    case Nil{}: Some{Fence.Open{}}
    case 0 <> kind <> flag <> +rest: fence_pending(fence_kind(kind), read_exact(32n, rest), flag, Tx.bytes_of_length.go(rest, 64n))
    case 1 <> kind <> +rest: fence_accepted(fence_kind(kind), read_exact(32n, rest),
      Tx.bytes_of_length.go(rest, 32n) || Tx.bytes_of_length.go(rest, 64n))
    case 2 <> +id: fence_reclaim(id, Fence.empty(id) || Tx.bytes_of_length.go(id, 32n))
    case 3 <> +rest: fence_mined(read_exact(32n, rest), Tx.bytes_of_length.go(rest, 72n))
    case _: None{}

def fence_encode(slot: Fence.Slot) -> +List<U32>:
  match slot:
    case Fence.Open{}: []
    case Fence.InFlight{kind, id, ticket, revoke}: 0 <> fence_kind_byte(kind) <> bool_byte(revoke) <> app(id, ticket)
    case Fence.Accepted{kind, id, ticket}: 1 <> fence_kind_byte(kind) <> app(id, ticket)
    case Fence.ReclaimOnly{id}: 2 <> id
    case Fence.MinedReclaim{id, height, block}: 3 <> app(id, app(U64.to_le_bytes(height), block))

def fence_reply(result: Maybe<Fence.Transfer>) -> +List<U32>:
  match result:
    case Some{Fence.Transfer{slot, granted}}: ok_bytes(bool_byte(granted) <> fence_encode(slot))
    case None{}: [35]

def fence_run(slot: Maybe<&2, Fence.Slot>, kind: Maybe<Fence.Route>, op: U32, id: +List<U32>, ticket: +List<U32>) -> +List<U32>:
  match slot kind op:
    case Some{s} Some{k} 0: fence_reply(Some{Fence.claim(s, k, id, ticket)})
    case Some{s} Some{k} 1: fence_reply(Fence.finish(s, k, id, ticket, True{}))
    case Some{s} Some{k} 2: fence_reply(Fence.finish(s, k, id, ticket, False{}))
    case _ _ _: [1]

def fence_retry.exact(ok: Bool, slot: Fence.Slot, id: +List<U32>, ticket: +List<U32>, height: U64.U64,
    block: +List<U32>, old: +List<U32>) -> +List<U32>:
  match ok:
    case True{}: fence_reply(Some{Fence.retry(slot, id, ticket, height, old, block)})
    case False{}: [1]

def fence_chain.block(slot: Fence.Slot, id: +List<U32>, ticket: +List<U32>, op: U32, height: U64.U64,
    parsed: Maybe<&2, ReadBytes>) -> +List<U32>:
  match op parsed:
    case 3 Some{ReadBytes{block, Nil{}}}: fence_reply(Fence.mined(slot, id, height, block))
    case 4 Some{ReadBytes{block, +old}}: fence_retry.exact(Tx.bytes_of_length.go(old, 32n), slot, id, ticket, height, block, old)
    case _ _: [1]

def fence_chain(slot: Maybe<&2, Fence.Slot>, id: +List<U32>, ticket: +List<U32>, op: U32,
    parsed: Maybe<&2, ReadU64>) -> +List<U32>:
  match slot parsed:
    case Some{s} Some{ReadU64{height, rest}}: fence_chain.block(s, id, ticket, op, height, read_exact(32n, rest))
    case _ _: [1]

def fence_dispatch(slot: +List<U32>, id: +List<U32>, ticket: +List<U32>, control: +List<U32>) -> +List<U32>:
  match control:
    case [op, kind]: fence_run(fence_read(slot), fence_kind(kind), op, id, ticket)
    case op <> 1 <> evidence: fence_chain(fence_read(slot), id, ticket, op, read_u64(evidence))
    case _: [1]

def op_fence(fields: +List<+List<U32>>) -> +List<U32>:
  match fields:
    case [slot, id, ticket, control]: fence_dispatch(slot, id, ticket, control)
    case _: [1]

def delivery_mode(mode: U32, deadline: Maybe<U64.U64>) -> Maybe<SpendPolicy.LifecycleMode>:
  match mode deadline:
    case 0 Some{at}: Some{SpendPolicy.LifecycleTimestamp{at}}
    case 1 Some{at}: Some{SpendPolicy.LifecycleBlockheight{at}}
    case 2 Some{_}: Some{SpendPolicy.LifecycleNever{}}
    case _ _: None{}

def delivery_root.run(tx: Result<&2, &2, Tx.TxWireError, Tx.TransactionBytes>, anchor: Maybe<&2, Outpoint.Outpoint>,
    network: Maybe<SpendPolicy.LifecycleNetwork>, mode: Maybe<SpendPolicy.LifecycleMode>, id: +List<U32>, wire: +List<U32>,
    signer: +List<U32>, sig: +List<U32>, trusted: +List<U32>, accepted: U32) -> Maybe<&2, Delivery.ForeignRoot>:
  match tx anchor network mode:
    case Done{t} Some{a} Some{n} Some{m}:
      Some{Delivery.ForeignRoot{t, SpendPolicy.LifecycleStatement{n, id, a, m}, wire, signer, sig, trusted, U32.is_eq(accepted, 1)}}
    case _ _ _ _: None{}

def delivery_root.fields(fields: +List<+List<U32>>) -> Maybe<&2, Delivery.ForeignRoot>:
  match fields:
    case [raw, id, anchor, [network, mode, accepted], deadline, wire, signer, sig, trusted]:
      delivery_root.run(Tx.deserialize_checked(raw), nosend_point(read_exact(32n, anchor)), nosend_lifecycle.network([network]),
        delivery_mode(mode, U64.from_le_bytes(deadline)), id, wire, signer, sig, trusted, accepted)
    case _: None{}

def delivery_root(decoded: Maybe<&2, ReadBlobs>) -> Maybe<&2, Delivery.ForeignRoot>:
  match decoded:
    case Some{ReadBlobs{fields, Nil{}}}: delivery_root.fields(fields)
    case _: None{}

def delivery_prepend(root: Maybe<&2, Delivery.ForeignRoot>, rest: Maybe<&2, +List<Delivery.ForeignRoot>>) -> Maybe<&2, +List<Delivery.ForeignRoot>>:
  match root rest:
    case Some{row} Some{rows}: Some{row <> rows}
    case _ _: None{}

def delivery_roots(rows: +List<+List<U32>>) -> Maybe<&2, +List<Delivery.ForeignRoot>>:
  match rows:
    case Nil{}: Some{[]}
    case row <> rest: delivery_prepend(delivery_root(read_blobs(9n, row)), delivery_roots(rest))

type DeliveryLocal is Data:
  DeliveryLocal{state: Actions.WalletState, roots: +List<NoSend.Record>}

def delivery_plan.local(state: Maybe<&2, Actions.WalletState>, roots: Maybe<&2, +List<NoSend.Record>>) -> Maybe<&2, DeliveryLocal>:
  match state roots:
    case Some{st} Some{rs}: Some{DeliveryLocal{st, rs}}
    case _ _: None{}

def delivery_plan.local_rows(state: +List<U32>, roots: Maybe<&2, +List<+List<U32>>>) -> Maybe<&2, DeliveryLocal>:
  match roots:
    case Some{rows}: delivery_plan.local(decode_wallet_state(state), batch_records(rows))
    case None{}: None{}

def delivery_plan.run(net: Maybe<SpendPolicy.LifecycleNetwork>, roots: Maybe<&2, +List<Delivery.ForeignRoot>>,
    upstream: Maybe<&2, +List<Tx.TransactionBytes>>, children: Maybe<&2, +List<Tx.TransactionBytes>>,
    ids: +List<+List<U32>>, now: Maybe<U64.U64>, height: Maybe<U64.U64>, beef: +List<U32>, context: Maybe<&2, ProtectedEvidence>,
    policy: Package.PackagePolicy, local: Maybe<&2, DeliveryLocal>) -> +List<U32>:
  match net roots upstream children now height context local:
    case Some{n} Some{rs} Some{parents} Some{ts} Some{t} Some{h} Some{ProtectedEvidence{view, tokens}} Some{DeliveryLocal{st, own}}:
      nosend_batch.result(Delivery.plan(rs, parents, ts, st, own, ids, beef, view, policy, n, t, h, tokens))
    case _ _ _ _ _ _ Some{NoProtectedHeaders{}} _: [9]
    case _ _ _ _ _ _ _ _: [1]

def delivery_plan.fields(meta: +List<U32>, fee: Maybe<U64.U64>, final_height: Maybe<U64.U64>, mtp: Maybe<U64.U64>,
    roots: Maybe<&2, +List<+List<U32>>>, upstream: Maybe<&2, +List<+List<U32>>>, children: Maybe<&2, +List<+List<U32>>>,
    ids: Maybe<&2, +List<+List<U32>>>, net: +List<U32>, beef: +List<U32>, now: +List<U32>, height: +List<U32>, headers: +List<+List<U32>>,
    local: Maybe<&2, DeliveryLocal>) -> +List<U32>:
  match meta fee final_height mtp roots upstream children ids:
    case [0, finality, flags, lo, hi] Some{min_fee} Some{fh} Some{fm} Some{rs} Some{parents} Some{ts} Some{requested}:
      policy = Verify.spv_spend_policy(flags, U32.to_nat(U64.reasm_word(lo, hi, 0, 0)), min_fee, U32.is_eq(finality, 1), fh, fm)
      delivery_plan.run(nosend_lifecycle.network(net), delivery_roots(rs), batch_transactions(parents), batch_transactions(ts), requested,
        U64.from_le_bytes(now), U64.from_le_bytes(height), beef, protected_evidence(headers), policy, local)
    case _ _ _ _ _ _ _ _: [1]

def delivery_plan(fields: +List<+List<U32>>) -> +List<U32>:
  match fields:
    case net <> roots <> upstream <> children <> ids <> beef <> now <> height <> meta <> fee <> final_height <> mtp <> headers:
      delivery_plan.fields(meta, U64.from_le_bytes(fee), U64.from_le_bytes(final_height), U64.from_le_bytes(mtp),
        batch_list(roots, 16), batch_list(upstream, 48), batch_list(children, 48), batch_list(ids, 64), net, beef, now, height, headers,
        Some{DeliveryLocal{Actions.empty_wallet_state(), []}})
    case _: [1]

def delivery_join(fields: +List<+List<U32>>) -> +List<U32>:
  match fields:
    case net <> roots <> upstream <> children <> ids <> beef <> now <> height <> state <> local <> meta <> fee <> final_height <> mtp <> headers:
      delivery_plan.fields(meta, U64.from_le_bytes(fee), U64.from_le_bytes(final_height), U64.from_le_bytes(mtp),
        batch_list(roots, 16), batch_list(upstream, 48), batch_list(children, 48), batch_list(ids, 64), net, beef, now, height, headers,
        delivery_plan.local_rows(state, batch_list(local, 16)))
    case _: [1]

def signing_child.result(result: Result<&2, &2, NoSend.Error, Batch.ChildResult>) -> +List<U32>:
  match result:
    case Done{Batch.ChildResult{id, signed, +sources, roots}}:
      ok_bytes(app(id, app(enc_blob(signed), app(u16_le(count_txouts(sources, 0)), app(enc_txouts(sources), enc_txids(roots))))))
    case Fail{e}: nosend_error(e)

def signing_child.complete(commitment: +List<U32>, payload: Maybe<&2, SignPayload>, exact: Bool) -> Maybe<&2, Batch.ChildSigning>:
  match payload exact:
    case Some{SignPayload{True{}, spends, Nil{}}} True{}: Some{Batch.CompleteChild{commitment, spends}}
    case _ _: None{}

def signing_child.stage(+commitment: +List<U32>, payload: +List<U32>) -> Maybe<&2, Batch.ChildSigning>:
  match commitment payload:
    case Nil{} Nil{}: Some{Batch.PrepareChild{}}
    case _ _:
      signing_child.complete(commitment, parse_sign_payload(payload), Tx.bytes_of_length.go(commitment, 32n))

type SigningGraph is Data:
  SigningLocal{}
  SigningDelivery{network: SpendPolicy.LifecycleNetwork, roots: +List<Delivery.ForeignRoot>, ancestors: +List<Tx.TransactionBytes>}

def signing_child.decoded_delivery(net: Maybe<SpendPolicy.LifecycleNetwork>, roots: Maybe<&2, +List<Delivery.ForeignRoot>>,
    ancestors: Maybe<&2, +List<Tx.TransactionBytes>>) -> Maybe<&2, SigningGraph>:
  match net roots ancestors:
    case Some{n} Some{rs} Some{parents}: Some{SigningDelivery{n, rs, parents}}
    case _ _ _: None{}

def signing_child.delivery(net: +List<U32>, roots: Maybe<&2, +List<+List<U32>>>,
    ancestors: Maybe<&2, +List<+List<U32>>>) -> Maybe<&2, SigningGraph>:
  match roots ancestors:
    case Some{rs} Some{parents}: signing_child.decoded_delivery(nosend_lifecycle.network(net), delivery_roots(rs), batch_transactions(parents))
    case _ _: None{}

def signing_child.plan(graph: SigningGraph, state: Actions.WalletState, own: +List<NoSend.Record>,
    children: +List<Tx.TransactionBytes>, draft: Tx.TransactionBytes, stage: Batch.ChildSigning,
    beef: +List<U32>, view: Spv.ChainView, policy: Package.PackagePolicy, now: U64.U64, height: U64.U64,
    locking: +List<U32>, tokens: +List<Tokens.Admission>) -> +List<U32>:
  match graph:
    case SigningLocal{}: signing_child.result(Batch.plan_child(state, own, children, draft, stage, beef, view, policy, now, height, locking, tokens))
    case SigningDelivery{net, roots, parents}:
      signing_child.result(Delivery.plan_child(roots, parents, children, state, own, draft, stage, beef, view, policy, net, now, height, locking, tokens))

def signing_child.run(graph: Maybe<&2, SigningGraph>, local: Maybe<&2, DeliveryLocal>, children: Maybe<&2, +List<Tx.TransactionBytes>>,
    tx: Result<&2, &2, Tx.TxWireError, Tx.TransactionBytes>, stage: Maybe<&2, Batch.ChildSigning>,
    now: Maybe<U64.U64>, height: Maybe<U64.U64>, beef: +List<U32>, context: Maybe<&2, ProtectedEvidence>,
    policy: Package.PackagePolicy, locking: +List<U32>) -> +List<U32>:
  match graph local children tx stage now height context:
    case Some{g} Some{DeliveryLocal{st, own}} Some{parents} Done{draft} Some{step} Some{t} Some{h} Some{ProtectedEvidence{view, tokens}}:
      signing_child.plan(g, st, own, parents, draft, step, beef, view, policy, t, h, locking, tokens)
    case _ _ _ _ _ _ _ Some{NoProtectedHeaders{}}: [9]
    case _ _ _ _ _ _ _ _: [1]

def signing_child.fields(meta: +List<U32>, fee: Maybe<U64.U64>, final_height: Maybe<U64.U64>, mtp: Maybe<U64.U64>,
    graph: Maybe<&2, SigningGraph>, local: Maybe<&2, DeliveryLocal>, children: Maybe<&2, +List<+List<U32>>>, draft: +List<U32>,
    stage: Maybe<&2, Batch.ChildSigning>, locking: +List<U32>, beef: +List<U32>, now: +List<U32>, height: +List<U32>, headers: +List<+List<U32>>) -> +List<U32>:
  match meta fee final_height mtp children:
    case [0, finality, flags, lo, hi] Some{min_fee} Some{fh} Some{fm} Some{parents}:
      policy = Verify.spv_spend_policy(flags, U32.to_nat(U64.reasm_word(lo, hi, 0, 0)), min_fee, U32.is_eq(finality, 1), fh, fm)
      signing_child.run(graph, local, batch_transactions(parents), Tx.deserialize_checked(draft), stage, U64.from_le_bytes(now),
        U64.from_le_bytes(height), beef, protected_evidence(headers), policy, locking)
    case _ _ _ _ _: [1]

def signing_child(fields: +List<+List<U32>>) -> +List<U32>:
  match fields:
    case state <> roots <> children <> draft <> locking <> commitment <> payload <> beef <> now <> height <> meta <> fee <> final_height <> mtp <> headers:
      signing_child.fields(meta, U64.from_le_bytes(fee), U64.from_le_bytes(final_height), U64.from_le_bytes(mtp),
        Some{SigningLocal{}}, delivery_plan.local_rows(state, batch_list(roots, 16)), batch_list(children, 48), draft,
        signing_child.stage(commitment, payload), locking, beef, now, height, headers)
    case _: [1]

def signing_delivery_child(fields: +List<+List<U32>>) -> +List<U32>:
  match fields:
    case state <> roots <> children <> draft <> locking <> commitment <> payload <> beef <> now <> height <>
        net <> foreign <> upstream <> meta <> fee <> final_height <> mtp <> headers:
      signing_child.fields(meta, U64.from_le_bytes(fee), U64.from_le_bytes(final_height), U64.from_le_bytes(mtp),
        signing_child.delivery(net, batch_list(foreign, 16), batch_list(upstream, 48)), delivery_plan.local_rows(state, batch_list(roots, 16)),
        batch_list(children, 48), draft, signing_child.stage(commitment, payload), locking, beef, now, height, headers)
    case _: [1]

def release_held.result(result: Result<&2, &2, Actions.ActionError, Actions.WalletState>) -> +List<U32>:
  match result:
    case Fail{e}: action_err_code(e)
    case Done{state}: ok_bytes(encode_wallet_state(state))

def release_held.run(state: Maybe<&2, Actions.WalletState>, txids: Maybe<&2, ReadBlobs>) -> +List<U32>:
  match state txids:
    case Some{st} Some{ReadBlobs{items, Nil{}}}: release_held.result(Actions.release_held(st, items))
    case _ _: [1]

def release_held.count(state: +List<U32>, count: Maybe<&2, ReadU32>) -> +List<U32>:
  match count:
    case Some{ReadU32{n, tail}}:
      release_held.run(decode_wallet_state(state), read_txids(U32.to_nat(n), tail))
    case None{}: [1]

def release_held(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [state, txids]: release_held.count(state, read_u16(txids))
    case _: [1]

def op_nosend(fields: +List<+List<U32>>) -> +List<U32>:
  match fields:
    case [0] <> args: nosend_quote(args)
    case [1] <> args: nosend_seal(False{}, False{}, args)
    case [2] <> args: nosend_advance(args)
    case [3] <> args: nosend_seal(False{}, True{}, args)
    case [4] <> args: nosend_can_sign(args)
    case [5] <> args: nosend_complete(False{}, args)
    case [6] <> args: nosend_quote_callers(args)
    case [7] <> args: nosend_seal(True{}, True{}, args)
    case [8] <> args: nosend_complete(True{}, args)
    case [9] <> args: nosend_publish(args)
    case [10] <> args: nosend_batch(args)
    case [11] <> args: nosend_lifecycle(args)
    case [12] <> args: nosend_sync(args)
    case [13] <> args: merge_intent(args)
    case [14] <> args: op_fence(args)
    case [15] <> args: delivery_plan(args)
    case [16] <> args: delivery_join(args)
    case [17] <> args: signing_child(args)
    case [18] <> args: signing_delivery_child(args)
    case [19] <> args: describe_tokens(args)
    case [20] <> args: release_held(args)
    case _: [1]

def dispatch_wallet.chain(observe: Bool, reconcile: Bool, balance: Bool, nosend: Bool, args: +List<+List<U32>>) -> +List<U32>:
  match observe reconcile balance nosend:
    case True{} _ _ _: op_observe_mined(args)
    case _ True{} _ _: op_reconcile_chain(args)
    case _ _ True{} _: op_balance(args)
    case _ _ _ True{}: op_nosend(args)
    case _ _ _ _: [7]

def dispatch_wallet.hi(b37: Bool, b38: Bool, b39: Bool, b40: Bool, b41: Bool, b42: Bool, b43: Bool, +op: U32, args: +List<+List<U32>>) -> +List<U32>:
  match b37 b38 b39 b40 b41 b42 b43:
    case True{} _ _ _ _ _ _:
      op_create(args)
    case _ True{} _ _ _ _ _:
      op_sign(args)
    case _ _ True{} _ _ _ _:
      op_abort(args)
    case _ _ _ True{} _ _ _:
      op_internalize(args)
    case _ _ _ _ True{} _ _:
      op_list_outputs(args)
    case _ _ _ _ _ True{} _:
      op_create_sparse(args)
    case _ _ _ _ _ _ True{}:
      op_internalize_sparse(args)
    case _ _ _ _ _ _ _:
      dispatch_wallet.chain(U32.is_eq(op, 44), U32.is_eq(op, 45), U32.is_eq(op, 46), U32.is_eq(op, 47), args)

def dispatch_wallet.lo(b32: Bool, b33: Bool, b34: Bool, b35: Bool, b36: Bool, +op: U32, args: +List<+List<U32>>) -> +List<U32>:
  match b32 b33 b34 b35 b36:
    case True{} _ _ _ _:
      op_brc43(args)
    case _ True{} _ _ _:
      op_brc77_sign(args)
    case _ _ True{} _ _:
      op_brc77_verify(args)
    case _ _ _ True{} _:
      op_brc78_enc(args)
    case _ _ _ _ True{}:
      op_brc78_dec(args)
    case _ _ _ _ _:
      dispatch_wallet.hi(U32.is_eq(op, 37), U32.is_eq(op, 38), U32.is_eq(op, 39), U32.is_eq(op, 40), U32.is_eq(op, 41), U32.is_eq(op, 42), U32.is_eq(op, 43), op, args)

# Trusted BRC-100 adapter projection. Never derive a raw module secret for
# an application. Non-discovery operations require a fresh host decision.
def color_response(r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> +List<U32>:
  match r:
    case Done{bytes}: ok_bytes(bytes)
    case Fail{Common.MissingDependency{_}}: [16]
    case Fail{Common.Unsupported{_}}: [7]
    case Fail{_}: [29]

def color_plan(owner: Color207.Owner, basket: +List<U32>, source: +List<U32>, admission: +List<U32>, payment: +List<U32>, a: +List<U32>, b: +List<U32>, ca: +List<U32>, cb: +List<U32>, fee: Maybe<U64.U64>) -> +List<U32>:
  match fee:
    case None{}: [1]
    case Some{value}:
      color_response(Color207.execute(owner, basket, source, admission, Color207.CreateAction{payment, a, b, ca, cb, value}))

def color_authorized(method: U32, fields: +List<+List<U32>>) -> +List<U32>:
  match method fields:
    case 1 root <> peer <> prefix <> suffix <> name <> Nil{}:
      color_response(Color207.get_public_key(Color207.Owner{root, peer, prefix, suffix}, name, True{}))
    case 2 root <> peer <> prefix <> suffix <> name <> Nil{}:
      color_response(Color207.get_public_key(Color207.Owner{root, peer, prefix, suffix}, name, False{}))
    case 3 root <> peer <> prefix <> suffix <> basket <> source <> admission <> Nil{}:
      color_response(Color207.execute(Color207.Owner{root, peer, prefix, suffix}, basket, source, admission, Color207.ListOutputs{}))
    case 4 root <> peer <> prefix <> suffix <> basket <> source <> admission <> payment <> a <> b <> ca <> cb <> fee <> Nil{}:
      color_plan(Color207.Owner{root, peer, prefix, suffix}, basket, source, admission, payment, a, b, ca, cb, U64.from_le_bytes(fee))
    case _ _: [1]

def color_guard(enabled: Bool, method: U32, approved: U32, fields: +List<+List<U32>>) -> +List<U32>:
  match enabled method approved fields:
    case False{} _ _ _: [7]
    case True{} 0 0 Nil{}: [0, 4]
    case True{} _ 1 _: color_authorized(method, fields)
    case _ _ _ _: [37]

def color_call(fields: +List<+List<U32>>) -> +List<U32>:
  match fields:
    case [method, approved] <> version <> args:
      color_guard(Color207.discover(version), method, approved, args)
    case _: [1]

# Page records have the same encoding as the rows of listOutputs.
def page_result(result: Maybe<&2, +List<U32>>) -> +List<U32>:
  match result:
    case None{}: [9]
    case Some{bytes}: ok_bytes(bytes)

def page_run(parsed: Maybe<&2, ReadOutRows>, beef: +List<U32>, view: Maybe<Spv.ChainView>) -> +List<U32>:
  match parsed view:
    case Some{ReadOutRows{+rows, Nil{}}} Some{chain}:
      page_result(Listing100.page_beef(rows, chain, beef))
    case _ _: [1]

def page_read(count: Maybe<&2, ReadU32>, beef: +List<U32>, view: Maybe<Spv.ChainView>) -> +List<U32>:
  match count:
    case Some{ReadU32{n, rest}}: page_run(read_out_rows(U32.to_nat(n), rest), beef, view)
    case None{}: [1]

# A successful create appends its pending draft. This operation consumes
# the exact post-create snapshot, before any subsequent wallet transition.
def signable_packet(ref: +List<U32>, result: Maybe<&2, +List<U32>>) -> +List<U32>:
  match result:
    case Some{packet}: ok_bytes(app(enc_blob(ref), packet))
    case None{}: [9]

def signable_draft(rows: +List<Actions.Draft>, beef: +List<U32>, view: Spv.ChainView) -> +List<U32>:
  match rows:
    case Actions.Draft{ref, +tx, _, _, _, Actions.Pending{}} <> Nil{}:
      signable_packet(ref, ActionPackage100.action_package(Tx.txid(tx), tx, view, Some{beef}))
    case _ <> tail: signable_draft(tail, beef, view)
    case Nil{}: [1]

def signable_state(state: Maybe<&2, Actions.WalletState>, beef: +List<U32>, view: Maybe<Spv.ChainView>) -> +List<U32>:
  match state view:
    case Some{Actions.WalletState{drafts, _, _, _}} Some{chain}: signable_draft(drafts, beef, chain)
    case _ _: [1]

def packaged_subject(result: Result<&2, &2, Tx.TxWireError, Tx.TransactionBytes>, beef: +List<U32>, view: Maybe<Spv.ChainView>) -> +List<U32>:
  match result view:
    case Done{+tx} Some{chain}: page_result(ActionPackage100.action_package(Tx.txid(tx), tx, chain, Some{beef}))
    case _ _: [1]

def project_result(op: U32, rows: +List<U32>, beef: +List<U32>, view: Maybe<Spv.ChainView>) -> +List<U32>:
  match op:
    case 52: signable_state(decode_wallet_state(rows), beef, view)
    case 53: packaged_subject(Tx.deserialize_checked(rows), beef, view)
    case _: page_read(read_u16(rows), beef, view)

def page_dense(op: U32, rows: +List<U32>, beef: +List<U32>, anchor: U32, base: Maybe<U64.U64>, height: Maybe<U64.U64>, id: +List<U32>, headers: +List<+List<U32>>) -> +List<U32>:
  match base height:
    case Some{b} Some{h}:
      project_result(op, rows, beef, Verify.wrap_view(U32.is_eq(anchor, 1), b, h, id, headers))
    case _ _: [1]

def page_call(+op: U32, args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case rows <> beef <> [0, anchored] <> base <> height <> id <> headers:
      page_dense(op, rows, beef, anchored, U64.from_le_bytes(base), U64.from_le_bytes(height), id, headers)
    case rows <> beef <> [1] <> records:
      project_result(op, rows, beef, sparse_wallet_view(Canonical.canonical_records(records)))
    case _: [1]

def wire100_err_code(e: Wire100Base.WireError) -> U32:
  match e:
    case Wire100Base.WireTruncated{}: 3
    case Wire100Base.WireTrailing{}: 4
    case Wire100Base.WireNonMinimal{}: 5
    case Wire100Base.WireBadByte{}: 2
    case Wire100Base.WireResourceLimit{}: 17
    case Wire100Base.WireUnknownCallCode{}: 7
    case _: 29

def wire100_req_res(r: Result<&2, &2, Wire100Base.WireError, Wire100.CanonicalRequestOut>) -> +List<U32>:
  match r:
    case Fail{e}: [wire100_err_code(e)]
    case Done{Wire100.CanonicalRequestOut{code, +orig, canonical}}:
      ok_bytes(code <> (list_len_u32(orig) <> app(orig, canonical)))

def wire100_resp_res(r: Result<&2, &2, Wire100Base.WireError, Wire100.CanonicalResponseOut>) -> +List<U32>:
  match r:
    case Fail{e}: [wire100_err_code(e)]
    case Done{Wire100.CanonicalResponseOut{err_code, canonical}}:
      ok_bytes(err_code <> canonical)

def wire100_resp_go(ok: Bool, code: U32, +flags: U32, frame: +List<U32>) -> +List<U32>:
  match ok:
    case False{}: [1]
    case True{}:
      ext = U32.is_eq(U32.and(flags, 1), 1)
      bal = U32.is_eq(U32.and(flags, 2), 2)
      wire100_resp_res(Wire100.canonical_roundtrip_response(code, ext, bal, frame))

def op_wallet_wire100(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [[0], frame]: wire100_req_res(Wire100.canonical_roundtrip_request(frame))
    case [[1, code, +flags], frame]: wire100_resp_go(Bool.not(U32.is_gt(flags, 3)), code, flags, frame)
    case _: [1]

# OP 55: release only the matching basket association (BRC-46 / BRC-100).
def op_relinquish_output.checked(valid: Bool, +st: Actions.WalletState, +basket: +List<U32>, +target: Outpoint.Outpoint) -> +List<U32>:
  match valid:
    case False{}: [1]
    case True{}: state_transition_reply(Actions.relinquish_output(st, basket, target))

def op_relinquish_output.run(st: Maybe<&2, Actions.WalletState>, name: Result<&2, &2, Common.Diagnostic, +List<U32>>, target: Maybe<&2, ReadOutpoints>, +basket: +List<U32>) -> +List<U32>:
  match st name target:
    case Some{+current} Done{chars} Some{ReadOutpoints{[point], []}}:
      op_relinquish_output.checked(Interface100.basket_in(Brc43.from_points(chars)), current, basket, point)
    case _ _ _: [1]

def op_relinquish_output(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [state, +basket, point]:
      op_relinquish_output.run(decode_wallet_state(state), Common.utf8_decode(basket), read_outpoints(1n, point), basket)
    case _: [1]

# ==============================================================================
# OP_WALLET_RECEIVE_* (57-60, BRC-155): pure ReceiptState transitions.
# Wire blob "RCV1": magic | u64le next_index | u16le n_entries |
# per entry: u64le index | u8 active (0/1) | enc_blobs(seen outpoints).
# Decoding is exact-end; any malformed/truncated/trailing blob is [1].
# The host persists the candidate blob (with wallet state + metadata)
# atomically and only then adopts it (OP 58); storage stays external.
# ==============================================================================

def count_entries.go(xs: +List<Rcv.ReceiptEntry>, acc: U32) -> U32:
  match xs:
    case Nil{}:
      acc
    case _ <> t:
      count_entries.go(t, U32.add(acc, 1))

def enc_receipt_entries.body(xs: +List<Rcv.ReceiptEntry>) -> +List<U32>:
  match xs:
    case Nil{}:
      []
    case Rcv.ReceiptEntry{+index, active, +seen} <> t:
      app(app(U64.to_le_bytes(index), [bool_byte(active)]), app(enc_blobs(seen), enc_receipt_entries.body(t)))

def encode_receipt_state(st: Rcv.ReceiptState) -> +List<U32>:
  match st:
    case Rcv.ReceiptState{+next, +entries}:
      app([82, 67, 86, 49], app(U64.to_le_bytes(next), app(u16_le(count_entries.go(entries, 0)), enc_receipt_entries.body(entries))))

type ReadReceiptEntry is Data:
  ReadReceiptEntry{entry: Rcv.ReceiptEntry, rest: +List<U32>}

type ReadReceiptEntries is Data:
  ReadReceiptEntries{rev: +List<Rcv.ReceiptEntry>, rest: +List<U32>}

def rev_receipt_entries.go(xs: +List<Rcv.ReceiptEntry>, acc: +List<Rcv.ReceiptEntry>) -> +List<Rcv.ReceiptEntry>:
  match xs:
    case Nil{}:
      acc
    case h <> t:
      rev_receipt_entries.go(t, h <> acc)

def read_receipt_entry.active(+index: U64.U64, +seen: +List<+List<U32>>, +rest: +List<U32>, zero: Bool, one: Bool) -> Maybe<&2, ReadReceiptEntry>:
  match zero one:
    case True{} _:
      Some{ReadReceiptEntry{Rcv.ReceiptEntry{index, False{}, seen}, rest}}
    case _ True{}:
      Some{ReadReceiptEntry{Rcv.ReceiptEntry{index, True{}, seen}, rest}}
    case _ _:
      None{}

def read_receipt_entry.seen(+index: U64.U64, +act: U32, r: Maybe<&2, ReadBlobs>) -> Maybe<&2, ReadReceiptEntry>:
  match r:
    case None{}:
      None{}
    case Some{ReadBlobs{items, rest}}:
      read_receipt_entry.active(index, items, rest, U32.is_eq(act, 0), U32.is_eq(act, 1))

def read_receipt_entry.count(+index: U64.U64, +act: U32, r: Maybe<&2, ReadU32>) -> Maybe<&2, ReadReceiptEntry>:
  match r:
    case None{}:
      None{}
    case Some{ReadU32{nseen, rest}}:
      read_receipt_entry.seen(index, act, read_blobs(U32.to_nat(nseen), rest))

def read_receipt_entry.act(+index: U64.U64, r: Maybe<&2, ReadU32>) -> Maybe<&2, ReadReceiptEntry>:
  match r:
    case None{}:
      None{}
    case Some{ReadU32{act, rest}}:
      read_receipt_entry.count(index, act, read_u16(rest))

def read_receipt_entry.head(r: Maybe<&2, ReadU64>) -> Maybe<&2, ReadReceiptEntry>:
  match r:
    case None{}:
      None{}
    case Some{ReadU64{index, rest}}:
      read_receipt_entry.act(index, read_u8(rest))

def read_receipt_entry(+xs: +List<U32>) -> Maybe<&2, ReadReceiptEntry>:
  read_receipt_entry.head(read_u64(xs))

def read_receipt_entries.push(rev: +List<Rcv.ReceiptEntry>, r: Maybe<&2, ReadReceiptEntry>) -> Maybe<&2, ReadReceiptEntries>:
  match r:
    case None{}:
      None{}
    case Some{ReadReceiptEntry{entry, rest}}:
      Some{ReadReceiptEntries{entry <> rev, rest}}

def read_receipt_entries.step(m: Maybe<&2, ReadReceiptEntries>) -> Maybe<&2, ReadReceiptEntries>:
  match m:
    case None{}:
      None{}
    case Some{ReadReceiptEntries{rev, xs}}:
      read_receipt_entries.push(rev, read_receipt_entry(xs))

def read_receipt_entries.finish(m: Maybe<&2, ReadReceiptEntries>) -> Maybe<&2, ReadReceiptEntries>:
  match m:
    case None{}:
      None{}
    case Some{ReadReceiptEntries{rev, rest}}:
      Some{ReadReceiptEntries{rev_receipt_entries.go(rev, []), rest}}

def read_receipt_entries.loop(n: Nat, acc: Maybe<&2, ReadReceiptEntries>) -> Maybe<&2, ReadReceiptEntries>:
  match n:
    case 0n:
      read_receipt_entries.finish(acc)
    case 1n+k:
      read_receipt_entries.loop(k, read_receipt_entries.step(acc))

def read_receipt_entries(n: Nat, xs: +List<U32>) -> Maybe<&2, ReadReceiptEntries>:
  read_receipt_entries.loop(n, Some{ReadReceiptEntries{[], xs}})

def decode_receipt_state.done(+next: U64.U64, +entries: +List<Rcv.ReceiptEntry>, +rest: +List<U32>) -> Maybe<&2, Rcv.ReceiptState>:
  match rest:
    case Nil{}:
      Some{Rcv.ReceiptState{next, entries}}
    case _ <> _:
      None{}

def decode_receipt_state.count(+next: U64.U64, r: Maybe<&2, ReadReceiptEntries>) -> Maybe<&2, Rcv.ReceiptState>:
  match r:
    case None{}:
      None{}
    case Some{ReadReceiptEntries{entries, rest}}:
      decode_receipt_state.done(next, entries, rest)

def decode_receipt_state.head(+next: U64.U64, r: Maybe<&2, ReadU32>) -> Maybe<&2, Rcv.ReceiptState>:
  match r:
    case None{}:
      None{}
    case Some{ReadU32{count, rest}}:
      decode_receipt_state.count(next, read_receipt_entries(U32.to_nat(count), rest))

def decode_receipt_state.body.head(r: Maybe<&2, ReadU64>) -> Maybe<&2, Rcv.ReceiptState>:
  match r:
    case None{}:
      None{}
    case Some{ReadU64{next, rest}}:
      decode_receipt_state.head(next, read_u16(rest))

def decode_receipt_state.body(+xs: +List<U32>) -> Maybe<&2, Rcv.ReceiptState>:
  decode_receipt_state.body.head(read_u64(xs))

def decode_receipt_state.magic(ok: Bool, +rest: +List<U32>) -> Maybe<&2, Rcv.ReceiptState>:
  match ok:
    case True{}:
      decode_receipt_state.body(rest)
    case False{}:
      None{}

def decode_receipt_state(+bs: +List<U32>) -> Maybe<&2, Rcv.ReceiptState>:
  match bs:
    case r <> s <> v1 <> one <> rest:
      decode_receipt_state.magic(U32.is_eq(r, 82) && U32.is_eq(s, 67) && U32.is_eq(v1, 86) && U32.is_eq(one, 49), rest)
    case _:
      None{}

def read_exact_u64.done(value: U64.U64, +rest: +List<U32>) -> Maybe<&2, U64.U64>:
  match rest:
    case Nil{}:
      Some{value}
    case _ <> _:
      None{}

def read_exact_u64.head(r: Maybe<&2, ReadU64>) -> Maybe<&2, U64.U64>:
  match r:
    case None{}:
      None{}
    case Some{ReadU64{value, rest}}:
      read_exact_u64.done(value, rest)

def read_exact_u64(+bs: +List<U32>) -> Maybe<&2, U64.U64>:
  read_exact_u64.head(read_u64(bs))

def ingestion_of.value(is0: Bool, is1: Bool, is2: Bool) -> Maybe<&2, Rcv.Ingestion>:
  match is0 is1 is2:
    case True{} _ _:
      Some{Rcv.VerificationFailed{}}
    case _ True{} _:
      Some{Rcv.PersistenceFailed{}}
    case _ _ True{}:
      Some{Rcv.InternalizedDurably{}}
    case _ _ _:
      None{}

def ingestion_of(+bs: +List<U32>) -> Maybe<&2, Rcv.Ingestion>:
  match bs:
    case [v]:
      ingestion_of.value(U32.is_eq(v, 0), U32.is_eq(v, 1), U32.is_eq(v, 2))
    case _:
      None{}

def op_receive_discover.run(st: Maybe<&2, Rcv.ReceiptState>, index: Maybe<&2, U64.U64>, +op: +List<U32>, ing: Maybe<&2, Rcv.Ingestion>) -> +List<U32>:
  match st index ing:
    case Some{state} Some{idx} Some{result}:
      ok_bytes(enc_blob(encode_receipt_state(Rcv.discover(state, idx, op, result))))
    case _ _ _:
      [1]

def op_receive_discover(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [state_b, index_b, +op_b, ing_b]:
      op_receive_discover.run(decode_receipt_state(state_b), read_exact_u64(index_b), op_b, ingestion_of(ing_b))
    case _:
      [1]

def op_receive_adopt.saved(+cand: Rcv.ReceiptState, +live: Rcv.ReceiptState, is0: Bool, is1: Bool) -> +List<U32>:
  match is0 is1:
    case True{} _:
      ok_bytes(enc_blob(encode_receipt_state(Rcv.adopt_receipt(False{}, cand, live))))
    case _ True{}:
      ok_bytes(enc_blob(encode_receipt_state(Rcv.adopt_receipt(True{}, cand, live))))
    case _ _:
      [1]

def op_receive_adopt.dispatch(cand: Maybe<&2, Rcv.ReceiptState>, live: Maybe<&2, Rcv.ReceiptState>, +v: U32) -> +List<U32>:
  match cand live:
    case Some{c} Some{l}:
      op_receive_adopt.saved(c, l, U32.is_eq(v, 0), U32.is_eq(v, 1))
    case _ _:
      [1]

def op_receive_adopt.run(cand: Maybe<&2, Rcv.ReceiptState>, live: Maybe<&2, Rcv.ReceiptState>, +saved_b: +List<U32>) -> +List<U32>:
  match saved_b:
    case [v]:
      op_receive_adopt.dispatch(cand, live, v)
    case _:
      [1]

def op_receive_adopt(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [cand_b, live_b, +saved_b]:
      op_receive_adopt.run(decode_receipt_state(cand_b), decode_receipt_state(live_b), saved_b)
    case _:
      [1]

def op_receive_allocate.outcome(o: Rcv.AllocateOutcome) -> +List<U32>:
  match o:
    case Rcv.Allocated{+index, +next}:
      ok_bytes(app([1], app(U64.to_le_bytes(index), enc_blob(encode_receipt_state(next)))))
    case Rcv.IndexExhausted{}:
      ok_bytes([0])

def op_receive_allocate.run(st: Maybe<&2, Rcv.ReceiptState>) -> +List<U32>:
  match st:
    case None{}:
      [1]
    case Some{state}:
      op_receive_allocate.outcome(Rcv.allocate_next(state))

def op_receive_allocate(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [state_b]:
      op_receive_allocate.run(decode_receipt_state(state_b))
    case _:
      [1]

def op_receive_unsee.run(st: Maybe<&2, Rcv.ReceiptState>, index: Maybe<&2, U64.U64>, +op: +List<U32>) -> +List<U32>:
  match st index:
    case Some{state} Some{idx}:
      ok_bytes(enc_blob(encode_receipt_state(Rcv.unsee(state, idx, op))))
    case _ _:
      [1]

def op_receive_unsee(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [state_b, index_b, +op_b]:
      op_receive_unsee.run(decode_receipt_state(state_b), read_exact_u64(index_b), op_b)
    case _:
      [1]

# ==============================================================================
# OP_WALLET_RECEIVE_* extensions (61-65, BRC-155, Sweep 10 T15-T16). Ops 57-60
# above are unchanged. Delivery lane: DSV1 state + EVT1 event. Receipt lane:
# prune / deep-resurrect / full-range recover. Exact-end decoders; malformed
# input is bridge status [1] with no usable output. Host persists candidates
# atomically (CAS/fsync host duties) and adopts only after a successful save.
# ==============================================================================

# DSV1 = magic "DSV1" | u16le source_len | source | u64le generation |
#        u64le next_cursor | u16le n_seen | per seen: u16le len + bytes.
def encode_discovery_source(st: Rcv.DiscoverySourceState) -> +List<U32>:
  match st:
    case Rcv.DiscoverySourceState{+source_id, +generation, +next_cursor, +seen}:
      app([68, 83, 86, 49], app(enc_blob(source_id), app(U64.to_le_bytes(generation), app(U64.to_le_bytes(next_cursor), enc_blobs(seen)))))

type ReadDiscoverySource is Data:
  ReadDiscoverySource{source_id: +List<U32>, generation: U64.U64, next_cursor: U64.U64, seen: +List<+List<U32>>, rest: +List<U32>}

def read_discovery_source.seen(+source_id: +List<U32>, +generation: U64.U64, +next_cursor: U64.U64, r: Maybe<&2, ReadBlobs>) -> Maybe<&2, ReadDiscoverySource>:
  match r:
    case None{}:
      None{}
    case Some{ReadBlobs{items, rest}}:
      Some{ReadDiscoverySource{source_id, generation, next_cursor, items, rest}}

def read_discovery_source.count(+source_id: +List<U32>, +generation: U64.U64, +next_cursor: U64.U64, r: Maybe<&2, ReadU32>) -> Maybe<&2, ReadDiscoverySource>:
  match r:
    case None{}:
      None{}
    case Some{ReadU32{val, rest}}:
      read_discovery_source.seen(source_id, generation, next_cursor, read_blobs(U32.to_nat(val), rest))

def read_discovery_source.cursor(+source_id: +List<U32>, +generation: U64.U64, r: Maybe<&2, ReadU64>) -> Maybe<&2, ReadDiscoverySource>:
  match r:
    case None{}:
      None{}
    case Some{ReadU64{val, rest}}:
      read_discovery_source.count(source_id, generation, val, read_u16(rest))

def read_discovery_source.generation(+source_id: +List<U32>, r: Maybe<&2, ReadU64>) -> Maybe<&2, ReadDiscoverySource>:
  match r:
    case None{}:
      None{}
    case Some{ReadU64{val, rest}}:
      read_discovery_source.cursor(source_id, val, read_u64(rest))

def read_discovery_source.source(r: Maybe<&2, ReadBytes>) -> Maybe<&2, ReadDiscoverySource>:
  match r:
    case None{}:
      None{}
    case Some{ReadBytes{val, rest}}:
      read_discovery_source.generation(val, read_u64(rest))

def decode_discovery_source.done(r: Maybe<&2, ReadDiscoverySource>) -> Maybe<&2, Rcv.DiscoverySourceState>:
  match r:
    case None{}:
      None{}
    case Some{ReadDiscoverySource{source_id, generation, next_cursor, seen, rest}}:
      match rest:
        case Nil{}:
          Some{Rcv.DiscoverySourceState{source_id, generation, next_cursor, seen}}
        case _ <> _:
          None{}

def decode_discovery_source.magic(ok: Bool, +rest: +List<U32>) -> Maybe<&2, Rcv.DiscoverySourceState>:
  match ok:
    case True{}:
      decode_discovery_source.done(read_discovery_source.source(read_blob(rest)))
    case False{}:
      None{}

def decode_discovery_source(+bs: +List<U32>) -> Maybe<&2, Rcv.DiscoverySourceState>:
  match bs:
    case a <> b <> c <> d <> rest:
      decode_discovery_source.magic(U32.is_eq(a, 68) && U32.is_eq(b, 83) && U32.is_eq(c, 86) && U32.is_eq(d, 49), rest)
    case _:
      None{}

# EVT1 = u16le source_len | source | u64le generation | u64le cursor |
#        u16le outpoint_len | outpoint | u64le satoshis (opaque to decide/finish).
def encode_delivered_event(ev: Rcv.DeliveredEvent) -> +List<U32>:
  match ev:
    case Rcv.DeliveredEvent{+source_id, +generation, +cursor, +outpoint, +satoshis}:
      app(enc_blob(source_id), app(U64.to_le_bytes(generation), app(U64.to_le_bytes(cursor), app(enc_blob(outpoint), U64.to_le_bytes(satoshis)))))

type ReadDeliveredEvent is Data:
  ReadDeliveredEvent{source_id: +List<U32>, generation: U64.U64, cursor: U64.U64, outpoint: +List<U32>, satoshis: U64.U64, rest: +List<U32>}

def read_delivered_event.sats(+source_id: +List<U32>, +generation: U64.U64, +cursor: U64.U64, +outpoint: +List<U32>, r: Maybe<&2, ReadU64>) -> Maybe<&2, ReadDeliveredEvent>:
  match r:
    case None{}:
      None{}
    case Some{ReadU64{val, rest}}:
      Some{ReadDeliveredEvent{source_id, generation, cursor, outpoint, val, rest}}

def read_delivered_event.outpoint(+source_id: +List<U32>, +generation: U64.U64, +cursor: U64.U64, r: Maybe<&2, ReadBytes>) -> Maybe<&2, ReadDeliveredEvent>:
  match r:
    case None{}:
      None{}
    case Some{ReadBytes{val, rest}}:
      read_delivered_event.sats(source_id, generation, cursor, val, read_u64(rest))

def read_delivered_event.cursor(+source_id: +List<U32>, +generation: U64.U64, r: Maybe<&2, ReadU64>) -> Maybe<&2, ReadDeliveredEvent>:
  match r:
    case None{}:
      None{}
    case Some{ReadU64{val, rest}}:
      read_delivered_event.outpoint(source_id, generation, val, read_blob(rest))

def read_delivered_event.generation(+source_id: +List<U32>, r: Maybe<&2, ReadU64>) -> Maybe<&2, ReadDeliveredEvent>:
  match r:
    case None{}:
      None{}
    case Some{ReadU64{val, rest}}:
      read_delivered_event.cursor(source_id, val, read_u64(rest))

def read_delivered_event.source(r: Maybe<&2, ReadBytes>) -> Maybe<&2, ReadDeliveredEvent>:
  match r:
    case None{}:
      None{}
    case Some{ReadBytes{val, rest}}:
      read_delivered_event.generation(val, read_u64(rest))

def decode_delivered_event.done(r: Maybe<&2, ReadDeliveredEvent>) -> Maybe<&2, Rcv.DeliveredEvent>:
  match r:
    case None{}:
      None{}
    case Some{ReadDeliveredEvent{source_id, generation, cursor, outpoint, satoshis, rest}}:
      match rest:
        case Nil{}:
          Some{Rcv.DeliveredEvent{source_id, generation, cursor, outpoint, satoshis}}
        case _ <> _:
          None{}

def decode_delivered_event(+bs: +List<U32>) -> Maybe<&2, Rcv.DeliveredEvent>:
  decode_delivered_event.done(read_delivered_event.source(read_blob(bs)))

# Decision bytes: [0] accept, [1] skip duplicate, [2, reason]
# reason 0 malformed, 1 source mismatch, 2 old generation,
# 3 unknown generation, 4 behind cursor.
def failure_tag(+e: Rcv.DeliveryFailure) -> U32:
  match e:
    case Rcv.MalformedEvent{}: 0
    case Rcv.SourceMismatch{}: 1
    case Rcv.OldGeneration{}: 2
    case Rcv.UnknownGeneration{}: 3
    case Rcv.BehindCursor{}: 4

def decision_bytes(+d: Rcv.DeliveryDecision) -> +List<U32>:
  match d:
    case Rcv.Accept{_}: [0]
    case Rcv.SkipDuplicate{}: [1]
    case Rcv.RejectEvent{reason}: [2, failure_tag(reason)]

def op_receive_decide.run(st: Maybe<&2, Rcv.DiscoverySourceState>, ev: Maybe<&2, Rcv.DeliveredEvent>) -> +List<U32>:
  match st ev:
    case Some{state} Some{event}:
      ok_bytes(decision_bytes(Rcv.decide_delivery(event, state)))
    case _ _:
      [1]

def op_receive_decide(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [state_b, event_b]:
      op_receive_decide.run(decode_discovery_source(state_b), decode_delivered_event(event_b))
    case _:
      [1]

def op_receive_finish.run(st: Maybe<&2, Rcv.DiscoverySourceState>, ev: Maybe<&2, Rcv.DeliveredEvent>, ing: Maybe<&2, Rcv.Ingestion>) -> +List<U32>:
  match st ev ing:
    case Some{state} Some{event} Some{result}:
      ok_bytes(enc_blob(encode_discovery_source(Rcv.finish_delivery(event, state, result))))
    case _ _ _:
      [1]

def op_receive_finish(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [state_b, event_b, ing_b]:
      op_receive_finish.run(decode_discovery_source(state_b), decode_delivered_event(event_b), ingestion_of(ing_b))
    case _:
      [1]

def read_flags.flag(is0: Bool, is1: Bool) -> Maybe<&2, Bool>:
  match is0 is1:
    case True{} _:
      Some{False{}}
    case _ True{}:
      Some{True{}}
    case _ _:
      None{}

# join prepends the decoded flag to the already-decoded tail; acc is a
# final-order prefix (callers pass Nil{}), so no reverse pass is needed.
def read_flags.join(flag: Maybe<&2, Bool>, recursed: Maybe<&2, +List<Bool>>) -> Maybe<&2, +List<Bool>>:
  match flag:
    case None{}:
      None{}
    case Some{v}:
      match recursed:
        case None{}:
          None{}
        case Some{xs}:
          Some{Con{v, xs}}

def read_flags.go(+xs: +List<U32>, +acc: +List<Bool>) -> Maybe<&2, +List<Bool>>:
  match xs:
    case Nil{}:
      Some{acc}
    case +b <> t:
      read_flags.join(read_flags.flag(U32.is_eq(b, 0), U32.is_eq(b, 1)), read_flags.go(t, acc))

def read_flags(+xs: +List<U32>) -> Maybe<&2, +List<Bool>>:
  read_flags.go(xs, Nil{})

def op_receive_prune.run(st: Maybe<&2, Rcv.ReceiptState>, stale: Maybe<&2, +List<Bool>>, funded: Maybe<&2, +List<Bool>>, ing: Maybe<&2, Rcv.Ingestion>) -> +List<U32>:
  match st stale funded ing:
    case Some{state} Some{sf} Some{ff} Some{result}:
      ok_bytes(enc_blob(encode_receipt_state(Rcv.prune_state(state, sf, ff, result))))
    case _ _ _ _:
      [1]

def op_receive_prune(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [state_b, stale_b, funded_b, ing_b]:
      op_receive_prune.run(decode_receipt_state(state_b), read_flags(stale_b), read_flags(funded_b), ingestion_of(ing_b))
    case _:
      [1]

def bool_of.step(is0: Bool, is1: Bool) -> Maybe<&2, Bool>:
  match is0 is1:
    case True{} _: Some{False{}}
    case _ True{}: Some{True{}}
    case _ _: None{}

def bool_of(+bs: +List<U32>) -> Maybe<&2, Bool>:
  match bs:
    case [v]:
      bool_of.step(U32.is_eq(v, 0), U32.is_eq(v, 1))
    case _:
      None{}

def op_receive_deep.run(st: Maybe<&2, Rcv.ReceiptState>, index: Maybe<&2, U64.U64>, funded: Maybe<&2, Bool>, ing: Maybe<&2, Rcv.Ingestion>) -> +List<U32>:
  match st index funded ing:
    case Some{state} Some{idx} Some{f} Some{result}:
      ok_bytes(enc_blob(encode_receipt_state(Rcv.deep_resurrect(state, idx, f, result))))
    case _ _ _ _:
      [1]

def op_receive_deep(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [state_b, index_b, funded_b, ing_b]:
      op_receive_deep.run(decode_receipt_state(state_b), read_exact_u64(index_b), bool_of(funded_b), ingestion_of(ing_b))
    case _:
      [1]

def read_exact_u32.done(value: U32, +rest: +List<U32>) -> Maybe<&2, U32>:
  match rest:
    case Nil{}: Some{value}
    case _ <> _: None{}

def read_exact_u32.head(r: Maybe<&2, ReadU32>) -> Maybe<&2, U32>:
  match r:
    case None{}: None{}
    case Some{ReadU32{val, rest}}: read_exact_u32.done(val, rest)

def read_exact_u32(+bs: +List<U32>) -> Maybe<&2, U32>:
  read_exact_u32.head(read_u32(bs))

def op_receive_recover.outcome(r: Maybe<&2, Rcv.ReceiptState>) -> +List<U32>:
  match r:
    case Some{state}:
      ok_bytes(app([1], enc_blob(encode_receipt_state(state))))
    case None{}:
      ok_bytes([0])

def op_receive_recover.run(st: Maybe<&2, Rcv.ReceiptState>, force: Maybe<&2, Bool>, counter: Maybe<&2, U64.U64>, n: Maybe<&2, Nat>) -> +List<U32>:
  match st force counter n:
    case Some{state} Some{f} Some{c} Some{count}:
      op_receive_recover.outcome(Rcv.recover_full(state, f, c, count))
    case _ _ _ _:
      [1]

def nat_of_u32(r: Maybe<&2, U32>) -> Maybe<&2, Nat>:
  match r:
    case None{}: None{}
    case Some{v}: Some{U32.to_nat(v)}

def op_receive_recover.force(f: Maybe<&2, Bool>, +state_b: +List<U32>, +counter_b: +List<U32>, +count_b: +List<U32>) -> +List<U32>:
  match f:
    case None{}: [1]
    case Some{forced}:
      op_receive_recover.run(decode_receipt_state(state_b), Some{forced}, read_exact_u64(counter_b), nat_of_u32(read_exact_u32(count_b)))

def op_receive_recover(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [state_b, force_b, counter_b, count_b]:
      op_receive_recover.force(bool_of(force_b), state_b, counter_b, count_b)
    case _:
      [1]

# ==============================================================================
# OP_WALLET_RECEIVE_GAP (69, BRC-155 line 71, Sweep 18): incremental gap
# completion. Inputs: RCV1 state, force flag (0/1), GAP1 progress, a u16 gap
# limit used only when GAP1 is empty (start), observation bytes (one per
# address: 0 empty, 1 activity, 2 unavailable) and a u64 frontier.
# The op folds the observations, then decides: an unfinished scan replies
# [0] + enc_blob(GAP1 progress); a finished one replies [1] + enc_blob(RCV1)
# or [2] refused. Exact-end decoders; malformed input is [1].
#
# GAP1 = magic "GAP1" | u8 tag (0 scanning, 1 stopped) | u64 cursor
#        (next index / last confirmed empty) | u16 misses | u16 gap_limit
#        | u16 n_hits | per hit u64le.
# Exact canonical form (local ABI contract; the pin only supplies the stop
# rule): tag is exactly 0 or 1; a stopped progress carries misses=0,
# gap_limit=0; a scanning progress keeps misses < gap_limit (the invariant of
# gap_step). A hostile blob therefore cannot claim a miss run that would stop
# without a new observation, and the u16 counts bound the Nat->U32 conversion
# on the way out. The whole GAP1 body is also bounded: the reply is
# [0, 0] + u16 length + body and consumers accept at most 65024 payload bytes,
# so a resumed body above 65021 bytes is rejected instead of wrapping the u16
# length (65021 still keeps n_hits <= 8125, far below the u16 hit count).
# ==============================================================================

type ReadGapHits is Data:
  ReadGapHits{rev: +List<U64.U64>, rest: +List<U32>}

def read_gap_hits.push(r: Maybe<&2, ReadU64>, +rev: +List<U64.U64>) -> Maybe<&2, ReadGapHits>:
  match r:
    case None{}:
      None{}
    case Some{ReadU64{val, rest}}:
      Some{ReadGapHits{Con{val, rev}, rest}}

def read_gap_hits.step(acc: Maybe<&2, ReadGapHits>) -> Maybe<&2, ReadGapHits>:
  match acc:
    case None{}:
      None{}
    case Some{ReadGapHits{rev, xs}}:
      read_gap_hits.push(read_u64(xs), rev)

def read_gap_hits.done(acc: Maybe<&2, ReadGapHits>) -> Maybe<&2, ReadGapHits>:
  match acc:
    case None{}:
      None{}
    case Some{ReadGapHits{rev, rest}}:
      Some{ReadGapHits{List.reverse(&2, U64.U64, rev), rest}}

def read_gap_hits.loop(n: Nat, acc: Maybe<&2, ReadGapHits>) -> Maybe<&2, ReadGapHits>:
  match n:
    case 0n:
      read_gap_hits.done(acc)
    case 1n+k:
      read_gap_hits.loop(k, read_gap_hits.step(acc))

def read_gap_hits(n: Nat, +xs: +List<U32>) -> Maybe<&2, ReadGapHits>:
  read_gap_hits.loop(n, Some{ReadGapHits{Nil{}, xs}})

def decode_gap_progress.scanning(ok: Bool, +cursor: U64.U64, +misses: U32, +gap_limit: U32, +hits: +List<U64.U64>) -> Maybe<&2, Rcv.GapProgress>:
  match ok:
    case True{}:
      Some{Rcv.GapScanning{cursor, U32.to_nat(misses), hits, U32.to_nat(gap_limit)}}
    case False{}:
      None{}

def decode_gap_progress.stopped(ok: Bool, +cursor: U64.U64, +hits: +List<U64.U64>) -> Maybe<&2, Rcv.GapProgress>:
  match ok:
    case True{}:
      Some{Rcv.GapStopped{cursor, hits}}
    case False{}:
      None{}

def decode_gap_progress.tag(is0: Bool, is1: Bool, +cursor: U64.U64, +misses: U32, +gap_limit: U32, +hits: +List<U64.U64>) -> Maybe<&2, Rcv.GapProgress>:
  match is0 is1:
    case True{} _:
      decode_gap_progress.scanning(U32.is_lt(misses, gap_limit), cursor, misses, gap_limit, hits)
    case _ True{}:
      decode_gap_progress.stopped(U32.is_eq(misses, 0) && U32.is_eq(gap_limit, 0), cursor, hits)
    case _ _:
      None{}

def decode_gap_progress.hits.done(is0: Bool, is1: Bool, +cursor: U64.U64, +misses: U32, +gap_limit: U32, r: Maybe<&2, ReadGapHits>) -> Maybe<&2, Rcv.GapProgress>:
  match r:
    case None{}:
      None{}
    case Some{ReadGapHits{rev, rest}}:
      match rest:
        case Nil{}:
          decode_gap_progress.tag(is0, is1, cursor, misses, gap_limit, rev)
        case _ <> _:
          None{}

def decode_gap_progress.hits(is0: Bool, is1: Bool, +cursor: U64.U64, +misses: U32, +gap_limit: U32, r: Maybe<&2, ReadU32>) -> Maybe<&2, Rcv.GapProgress>:
  match r:
    case None{}:
      None{}
    case Some{ReadU32{val, rest}}:
      decode_gap_progress.hits.done(is0, is1, cursor, misses, gap_limit, read_gap_hits(U32.to_nat(val), rest))

def decode_gap_progress.limit(is0: Bool, is1: Bool, +cursor: U64.U64, +misses: U32, r: Maybe<&2, ReadU32>) -> Maybe<&2, Rcv.GapProgress>:
  match r:
    case None{}:
      None{}
    case Some{ReadU32{gap_limit, rest}}:
      decode_gap_progress.hits(is0, is1, cursor, misses, gap_limit, read_u16(rest))

def decode_gap_progress.body(is0: Bool, is1: Bool, +cursor: U64.U64, r: Maybe<&2, ReadU32>) -> Maybe<&2, Rcv.GapProgress>:
  match r:
    case None{}:
      None{}
    case Some{ReadU32{misses, rest}}:
      decode_gap_progress.limit(is0, is1, cursor, misses, read_u16(rest))

def decode_gap_progress.cursor(is0: Bool, is1: Bool, r: Maybe<&2, ReadU64>) -> Maybe<&2, Rcv.GapProgress>:
  match r:
    case None{}:
      None{}
    case Some{ReadU64{val, rest}}:
      decode_gap_progress.body(is0, is1, val, read_u16(rest))

def decode_gap_progress(+bs: +List<U32>) -> Maybe<&2, Rcv.GapProgress>:
  match bs:
    case 71 <> 65 <> 80 <> 49 <> tag <> rest:
      decode_gap_progress.cursor(U32.is_eq(tag, 0), U32.is_eq(tag, 1), read_u64(rest))
    case _:
      None{}

def enc_gap_hits(+hits: +List<U64.U64>) -> +List<U32>:
  match hits:
    case Nil{}:
      []
    case h <> rest:
      app(U64.to_le_bytes(h), enc_gap_hits(rest))

def enc_gap_progress.stopped(+stop: U64.U64, +hits: +List<U64.U64>) -> +List<U32>:
  app([71, 65, 80, 49, 1], app(U64.to_le_bytes(stop), app(u16_le(0), app(u16_le(0), app(u16_le(list_len_u64(hits)), enc_gap_hits(hits))))))

def enc_gap_progress.scanning(+next: U64.U64, +misses: Nat, +gap_limit: Nat, +hits: +List<U64.U64>) -> +List<U32>:
  app([71, 65, 80, 49, 0], app(U64.to_le_bytes(next), app(u16_le(U32.from_nat(misses)), app(u16_le(U32.from_nat(gap_limit)), app(u16_le(list_len_u64(hits)), enc_gap_hits(hits))))))

def enc_gap_progress(+p: Rcv.GapProgress) -> +List<U32>:
  match p:
    case Rcv.GapScanning{+next, misses, +hits, gap_limit}:
      enc_gap_progress.scanning(next, misses, gap_limit, hits)
    case Rcv.GapStopped{+stop, +hits}:
      enc_gap_progress.stopped(stop, hits)

def gap_observation_of.pick(is0: Bool, is1: Bool, is2: Bool) -> Maybe<&2, Rcv.GapObservation>:
  match is0 is1 is2:
    case True{} _ _:
      Some{Rcv.GapEmpty{}}
    case _ True{} _:
      Some{Rcv.GapActivity{}}
    case _ _ True{}:
      Some{Rcv.GapUnavailable{}}
    case _ _ _:
      None{}

def gap_observation_of(+v: U32) -> Maybe<&2, Rcv.GapObservation>:
  gap_observation_of.pick(U32.is_eq(v, 0), U32.is_eq(v, 1), U32.is_eq(v, 2))

def gap_observations_of.cons(r: Maybe<&2, Rcv.GapObservation>, rest: Maybe<&2, +List<Rcv.GapObservation>>) -> Maybe<&2, +List<Rcv.GapObservation>>:
  match r rest:
    case Some{o} Some{os}:
      Some{Con{o, os}}
    case _ _:
      None{}

def gap_observations_of.go(+xs: +List<U32>) -> Maybe<&2, +List<Rcv.GapObservation>>:
  match xs:
    case Nil{}:
      Some{Nil{}}
    case v <> rest:
      gap_observations_of.cons(gap_observation_of(v), gap_observations_of.go(rest))

def gap_observations_of(+xs: +List<U32>) -> Maybe<&2, +List<Rcv.GapObservation>>:
  gap_observations_of.go(xs)

def op_receive_gap.begin(ok: Bool, +limit: U32) -> Maybe<&2, Rcv.GapProgress>:
  match ok:
    case True{}:
      Some{Rcv.gap_begin(U32.to_nat(limit))}
    case False{}:
      None{}

def op_receive_gap.progress(+limit: U32, +progress_b: +List<U32>) -> Maybe<&2, Rcv.GapProgress>:
  match progress_b:
    case Nil{}:
      # Local resource bound: u16 keeps the Nat->U32 roundtrip in
      # enc_gap_progress bounded for a hostile start request.
      op_receive_gap.begin(U32.is_le(limit, 65535), limit)
    case _ <> _:
      decode_gap_progress(progress_b)

def op_receive_gap.limit(r: Maybe<&2, U32>, +progress_b: +List<U32>) -> Maybe<&2, Rcv.GapProgress>:
  match r:
    case None{}:
      None{}
    case Some{limit}:
      op_receive_gap.progress(limit, progress_b)

def op_receive_gap.reply_scanning(representable: Bool, +next: U64.U64, +misses: Nat, +gap_limit: Nat, +hits: +List<U64.U64>) -> +List<U32>:
  match representable:
    case True{}:
      app([0, 0], enc_blob(enc_gap_progress.scanning(next, misses, gap_limit, hits)))
    case False{}:
      [1]

# GAP1 body = 19 fixed bytes (magic+tag, cursor, misses, limit, hit count)
# plus 8 per hit. Keep the whole reply inside the consumer budget so neither
# the u16 blob length nor the u16 hit count can wrap on a resumed chunk.
def op_receive_gap.incomplete_scanning(+next: U64.U64, +misses: Nat, +gap_limit: Nat, +hits: +List<U64.U64>) -> +List<U32>:
  op_receive_gap.reply_scanning(
    U32.is_le(U32.add(19, U32.mul(8, list_len_u64(hits))), 65021),
    next, misses, gap_limit, hits)

def op_receive_gap.reply_stopped(representable: Bool, +stop: U64.U64, +hits: +List<U64.U64>) -> +List<U32>:
  match representable:
    case True{}:
      app([0, 0], enc_blob(enc_gap_progress.stopped(stop, hits)))
    case False{}:
      [1]

def op_receive_gap.incomplete_stopped(+stop: U64.U64, +hits: +List<U64.U64>) -> +List<U32>:
  op_receive_gap.reply_stopped(
    U32.is_le(U32.add(19, U32.mul(8, list_len_u64(hits))), 65021),
    stop, hits)

def op_receive_gap.incomplete(+progress: Rcv.GapProgress) -> +List<U32>:
  match progress:
    case Rcv.GapScanning{+next, misses, +hits, gap_limit}:
      op_receive_gap.incomplete_scanning(next, misses, gap_limit, hits)
    case Rcv.GapStopped{+stop, +hits}:
      op_receive_gap.incomplete_stopped(stop, hits)

# A recovered RCV1 grows by one 11-byte entry per collected hit, so the same
# u16 reply budget applies here, not only to resumable progress. The length is
# computed structurally (never by walking the encoded bytes, which can exceed
# the JS call stack) and each summand is a tail-recursive fold.
def seen_len.go(+seen: +List<+List<U32>>, acc: U32) -> U32:
  match seen:
    case Nil{}:
      acc
    case +h <> t:
      seen_len.go(t, U32.add(acc, U32.add(2, list_len_u32(h))))

def receipt_entries_len.go(+entries: +List<Rcv.ReceiptEntry>, acc: U32) -> U32:
  match entries:
    case Nil{}:
      acc
    case Rcv.ReceiptEntry{_, _, +seen} <> rest:
      receipt_entries_len.go(rest, U32.add(acc, U32.add(11, seen_len.go(seen, 0))))

def receipt_state_len(+state: Rcv.ReceiptState) -> U32:
  match state:
    case Rcv.ReceiptState{_, +entries}:
      U32.add(14, receipt_entries_len.go(entries, 0))

def op_receive_gap.reply_state(representable: Bool, +state: Rcv.ReceiptState) -> +List<U32>:
  match representable:
    case True{}:
      app([0, 1], enc_blob(encode_receipt_state(state)))
    case False{}:
      [1]

def op_receive_gap.recovered(+state: Rcv.ReceiptState) -> +List<U32>:
  op_receive_gap.reply_state(U32.is_le(receipt_state_len(state), 65021), state)

def op_receive_gap.outcome(d: Rcv.GapDecision) -> +List<U32>:
  match d:
    case Rcv.GapIncomplete{progress}:
      op_receive_gap.incomplete(progress)
    case Rcv.GapRecovered{state}:
      op_receive_gap.recovered(state)
    case Rcv.GapRefused{}:
      [0, 2]

def op_receive_gap.run(st: Maybe<&2, Rcv.ReceiptState>, force: Maybe<&2, Bool>, progress: Maybe<&2, Rcv.GapProgress>, obs: Maybe<&2, +List<Rcv.GapObservation>>, frontier: Maybe<&2, U64.U64>) -> +List<U32>:
  match st force progress obs frontier:
    case Some{state} Some{f} Some{p} Some{os} Some{fr}:
      op_receive_gap.outcome(Rcv.gap_decide(state, f, Rcv.gap_fold(p, os), fr))
    case _ _ _ _ _:
      [1]

def op_receive_gap(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [state_b, force_b, progress_b, limit_b, obs_b, frontier_b]:
      op_receive_gap.run(decode_receipt_state(state_b), bool_of(force_b), op_receive_gap.limit(read_exact_u32(limit_b), progress_b), gap_observations_of(obs_b), read_exact_u64(frontier_b))
    case _:
      [1]

# ==============================================================================
# OP 71: BRC-3 DIGITAL SIGNATURE CREATION & VERIFICATION (bsv-av1e.57)
# Delegates directly to Interface100.validate_*/exec_* (zero duplicated logic).
# ==============================================================================

def brc3_empty_state() -> Actions.WalletState:
  Actions.WalletState{Nil{}, Nil{}, Nil{}, Nil{}}

def brc3_cp(b0: Bool, b1: Bool, b2: Bool, empty: Bool, pub: +List<U32>) -> Maybe<&2, Interface100.Counterparty>:
  match b0 b1 b2 empty:
    case True{} _ _ True{}:
      Some{Interface100.Self{}}
    case _ True{} _ True{}:
      Some{Interface100.Anyone{}}
    case _ _ True{} _:
      Some{Interface100.Explicit{pub}}
    case _ _ _ _:
      None{}

def brc3_err_code.step(is_perm: Bool, is_sig: Bool, is_fmt: Bool) -> +List<U32>:
  match is_perm is_sig is_fmt:
    case True{} _ _:
      [37]
    case _ True{} _:
      [25]
    case _ _ True{}:
      [29]
    case _ _ _:
      [24]

def brc3_err_code(+code: String) -> +List<U32>:
  brc3_err_code.step(
    (String.eq(code, "ERR_NOT_PERMITTED") || String.eq(code, "ERR_IDENTITY_SIGNING")),
    String.eq(code, "ERR_INVALID_SIGNATURE"),
    (String.eq(code, "ERR_INVALID_PROTOCOL") || String.eq(code, "ERR_INVALID_ARGS")))

def brc3_create_outcome(out: Interface100.EngineOutcome) -> +List<U32>:
  match out:
    case Interface100.EngineOutcome{_, Interface100.RespCreateSignature{Interface100.CreateSignatureResult{der_bs}}, _}:
      ok_bytes(der_bs)
    case Interface100.EngineOutcome{_, Interface100.RespError{Interface100.WalletError{_, code, _, _}}, _}:
      brc3_err_code(code)
    case _:
      [24]

def brc3_verify_outcome(out: Interface100.EngineOutcome) -> +List<U32>:
  match out:
    case Interface100.EngineOutcome{_, Interface100.RespVerifySignature{Interface100.VerifySignatureResult{True{}}}, _}:
      [0, 1]
    case Interface100.EngineOutcome{_, Interface100.RespError{Interface100.WalletError{_, code, _, _}}, _}:
      brc3_err_code(code)
    case _:
      [25]

def brc3_create_checked(v: Result<&2, &2, Common.Diagnostic, Methods.Method>, +args: Interface100.CreateSignatureArgs, +priv: +List<U32>) -> +List<U32>:
  match v:
    case Fail{_}:
      [29]
    case Done{_}:
      brc3_create_outcome(Interface100.exec_create_signature(args, priv, brc3_empty_state()))

def brc3_create_run(+cargs: Interface100.CreateSignatureArgs, +priv: +List<U32>) -> +List<U32>:
  brc3_create_checked(Interface100.validate_create_signature_args(cargs), cargs, priv)

def brc3_create_kid(rk: Result<&2, &2, Common.Diagnostic, +List<U32>>, is_hash: Bool, +lvl: U32, +proto: +List<U32>, +cp: Interface100.Counterparty, +payload: +List<U32>, +priv: +List<U32>) -> +List<U32>:
  match rk is_hash:
    case Fail{_} _:
      [29]
    case Done{cps} False{}:
      brc3_create_run(Interface100.CreateSignatureArgs{Interface100.WalletProtocol{lvl, proto}, Brc43.from_points(cps), Some{cp}, None{}, None{}, None{}, Some{payload}, None{}}, priv)
    case Done{cps} True{}:
      brc3_create_run(Interface100.CreateSignatureArgs{Interface100.WalletProtocol{lvl, proto}, Brc43.from_points(cps), Some{cp}, None{}, None{}, None{}, None{}, Some{payload}}, priv)

def brc3_create_meta(ok: Bool, mcp: Maybe<&2, Interface100.Counterparty>, +lvl: U32, is_hash: Bool, +priv: +List<U32>, +proto: +List<U32>, +kid_bs: +List<U32>, +payload: +List<U32>) -> +List<U32>:
  match ok mcp:
    case True{} Some{cp}:
      brc3_create_kid(Common.utf8_decode(kid_bs), is_hash, lvl, proto, cp, payload, priv)
    case _ _:
      [1]

def brc3_verify_checked(v: Result<&2, &2, Common.Diagnostic, Methods.Method>, +args: Interface100.VerifySignatureArgs, +priv: +List<U32>) -> +List<U32>:
  match v:
    case Fail{_}:
      [29]
    case Done{_}:
      brc3_verify_outcome(Interface100.exec_verify_signature(args, priv, brc3_empty_state()))

def brc3_verify_run(+vargs: Interface100.VerifySignatureArgs, +priv: +List<U32>) -> +List<U32>:
  brc3_verify_checked(Interface100.validate_verify_signature_args(vargs), vargs, priv)

def brc3_verify_kid(rk: Result<&2, &2, Common.Diagnostic, +List<U32>>, is_hash: Bool, +lvl: U32, +proto: +List<U32>, +cp: Interface100.Counterparty, for_self: Bool, +payload: +List<U32>, +sig_bs: +List<U32>, +priv: +List<U32>) -> +List<U32>:
  match rk is_hash:
    case Fail{_} _:
      [29]
    case Done{cps} False{}:
      brc3_verify_run(Interface100.VerifySignatureArgs{Interface100.WalletProtocol{lvl, proto}, Brc43.from_points(cps), Some{cp}, None{}, None{}, None{}, Some{payload}, None{}, sig_bs, Some{for_self}}, priv)
    case Done{cps} True{}:
      brc3_verify_run(Interface100.VerifySignatureArgs{Interface100.WalletProtocol{lvl, proto}, Brc43.from_points(cps), Some{cp}, None{}, None{}, None{}, None{}, Some{payload}, sig_bs, Some{for_self}}, priv)

def brc3_verify_meta(ok: Bool, mcp: Maybe<&2, Interface100.Counterparty>, +lvl: U32, is_hash: Bool, for_self: Bool, +priv: +List<U32>, +proto: +List<U32>, +kid_bs: +List<U32>, +payload: +List<U32>, +sig_bs: +List<U32>) -> +List<U32>:
  match ok mcp:
    case True{} Some{cp}:
      brc3_verify_kid(Common.utf8_decode(kid_bs), is_hash, lvl, proto, cp, for_self, payload, sig_bs, priv)
    case _ _:
      [1]

def op_brc3(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [[0, +lvl, +cpm, +dh], priv, proto, kid_bs, +cp_pub, payload]:
      brc3_create_meta(
        (U32.is_le(lvl, 2) && brc43_bool_ok(dh)),
        brc3_cp(U32.is_eq(cpm, 0), U32.is_eq(cpm, 1), U32.is_eq(cpm, 2), brc43_cp_empty(cp_pub), cp_pub),
        lvl, U32.is_eq(dh, 1), priv, proto, kid_bs, payload)
    case [[1, +lvl, +cpm, +dh, +fs], priv, proto, kid_bs, +cp_pub, payload, sig_bs]:
      brc3_verify_meta(
        (U32.is_le(lvl, 2) && brc43_bool_ok(dh) && brc43_bool_ok(fs)),
        brc3_cp(U32.is_eq(cpm, 0), U32.is_eq(cpm, 1), U32.is_eq(cpm, 2), brc43_cp_empty(cp_pub), cp_pub),
        lvl, U32.is_eq(dh, 1), U32.is_eq(fs, 1), priv, proto, kid_bs, payload, sig_bs)
    case _:
      [1]

# ==============================================================================
# OP 72: BRC-2 DATA ENCRYPTION, DECRYPTION & HMAC (bsv-av1e.58)
# Delegates directly to Interface100.validate_*/exec_* (zero duplicated logic).
# ==============================================================================

def brc2_err_code.step(is_perm: Bool, is_auth: Bool, is_fmt: Bool) -> +List<U32>:
  match is_perm is_auth is_fmt:
    case True{} _ _:
      [37]
    case _ True{} _:
      [25]
    case _ _ True{}:
      [29]
    case _ _ _:
      [24]

def brc2_err_code(+code: String) -> +List<U32>:
  brc2_err_code.step(
    String.eq(code, "ERR_NOT_PERMITTED"),
    (String.eq(code, "ERR_DECRYPTION_FAILED") || String.eq(code, "ERR_INVALID_HMAC")),
    (String.eq(code, "ERR_INVALID_IV") || String.eq(code, "ERR_INVALID_PROTOCOL") || String.eq(code, "ERR_INVALID_ARGS")))

def brc2_enc_outcome(out: Interface100.EngineOutcome) -> +List<U32>:
  match out:
    case Interface100.EngineOutcome{_, Interface100.RespEncrypt{Interface100.WalletEncryptResult{ct}}, _}:
      ok_bytes(ct)
    case Interface100.EngineOutcome{_, Interface100.RespError{Interface100.WalletError{_, code, _, _}}, _}:
      brc2_err_code(code)
    case _:
      [24]

def brc2_dec_outcome(out: Interface100.EngineOutcome) -> +List<U32>:
  match out:
    case Interface100.EngineOutcome{_, Interface100.RespDecrypt{Interface100.WalletDecryptResult{pt}}, _}:
      ok_bytes(pt)
    case Interface100.EngineOutcome{_, Interface100.RespError{Interface100.WalletError{_, code, _, _}}, _}:
      brc2_err_code(code)
    case _:
      [25]

def brc2_hmac_create_outcome(out: Interface100.EngineOutcome) -> +List<U32>:
  match out:
    case Interface100.EngineOutcome{_, Interface100.RespCreateHmac{Interface100.CreateHmacResult{mac}}, _}:
      ok_bytes(mac)
    case Interface100.EngineOutcome{_, Interface100.RespError{Interface100.WalletError{_, code, _, _}}, _}:
      brc2_err_code(code)
    case _:
      [24]

def brc2_hmac_verify_outcome(out: Interface100.EngineOutcome) -> +List<U32>:
  match out:
    case Interface100.EngineOutcome{_, Interface100.RespVerifyHmac{Interface100.VerifyHmacResult{True{}}}, _}:
      [0, 1]
    case Interface100.EngineOutcome{_, Interface100.RespError{Interface100.WalletError{_, code, _, _}}, _}:
      brc2_err_code(code)
    case _:
      [25]

def brc2_enc_checked(v: Result<&2, &2, Common.Diagnostic, Methods.Method>, +args: Interface100.WalletEncryptArgs, +priv: +List<U32>, +iv: +List<U32>) -> +List<U32>:
  match v:
    case Fail{_}:
      [29]
    case Done{_}:
      brc2_enc_outcome(Interface100.exec_encrypt(args, priv, iv, brc3_empty_state()))

def brc2_enc_run(+eargs: Interface100.WalletEncryptArgs, +priv: +List<U32>, +iv: +List<U32>) -> +List<U32>:
  brc2_enc_checked(Interface100.validate_encrypt_args(eargs), eargs, priv, iv)

def brc2_enc_kid(rk: Result<&2, &2, Common.Diagnostic, +List<U32>>, +lvl: U32, +proto: +List<U32>, +cp: Interface100.Counterparty, +iv: +List<U32>, +pt: +List<U32>, +priv: +List<U32>) -> +List<U32>:
  match rk:
    case Fail{_}:
      [29]
    case Done{cps}:
      brc2_enc_run(Interface100.WalletEncryptArgs{Interface100.WalletProtocol{lvl, proto}, Brc43.from_points(cps), Some{cp}, None{}, None{}, None{}, pt}, priv, iv)

def brc2_enc_meta(ok: Bool, mcp: Maybe<&2, Interface100.Counterparty>, +lvl: U32, +priv: +List<U32>, +proto: +List<U32>, +kid_bs: +List<U32>, +iv: +List<U32>, +pt: +List<U32>) -> +List<U32>:
  match ok mcp:
    case True{} Some{cp}:
      brc2_enc_kid(Common.utf8_decode(kid_bs), lvl, proto, cp, iv, pt, priv)
    case _ _:
      [1]

def brc2_dec_checked(v: Result<&2, &2, Common.Diagnostic, Methods.Method>, +args: Interface100.WalletDecryptArgs, +priv: +List<U32>) -> +List<U32>:
  match v:
    case Fail{_}:
      [29]
    case Done{_}:
      brc2_dec_outcome(Interface100.exec_decrypt(args, priv, brc3_empty_state()))

def brc2_dec_run(+dargs: Interface100.WalletDecryptArgs, +priv: +List<U32>) -> +List<U32>:
  brc2_dec_checked(Interface100.validate_decrypt_args(dargs), dargs, priv)

def brc2_dec_kid(rk: Result<&2, &2, Common.Diagnostic, +List<U32>>, +lvl: U32, +proto: +List<U32>, +cp: Interface100.Counterparty, +ct: +List<U32>, +priv: +List<U32>) -> +List<U32>:
  match rk:
    case Fail{_}:
      [29]
    case Done{cps}:
      brc2_dec_run(Interface100.WalletDecryptArgs{Interface100.WalletProtocol{lvl, proto}, Brc43.from_points(cps), Some{cp}, None{}, None{}, None{}, ct}, priv)

def brc2_dec_meta(ok: Bool, mcp: Maybe<&2, Interface100.Counterparty>, +lvl: U32, +priv: +List<U32>, +proto: +List<U32>, +kid_bs: +List<U32>, +ct: +List<U32>) -> +List<U32>:
  match ok mcp:
    case True{} Some{cp}:
      brc2_dec_kid(Common.utf8_decode(kid_bs), lvl, proto, cp, ct, priv)
    case _ _:
      [1]

def brc2_hmc_checked(v: Result<&2, &2, Common.Diagnostic, Methods.Method>, +args: Interface100.CreateHmacArgs, +priv: +List<U32>) -> +List<U32>:
  match v:
    case Fail{_}:
      [29]
    case Done{_}:
      brc2_hmac_create_outcome(Interface100.exec_create_hmac(args, priv, brc3_empty_state()))

def brc2_hmc_run(+hargs: Interface100.CreateHmacArgs, +priv: +List<U32>) -> +List<U32>:
  brc2_hmc_checked(Interface100.validate_create_hmac_args(hargs), hargs, priv)

def brc2_hmc_kid(rk: Result<&2, &2, Common.Diagnostic, +List<U32>>, +lvl: U32, +proto: +List<U32>, +cp: Interface100.Counterparty, +msg: +List<U32>, +priv: +List<U32>) -> +List<U32>:
  match rk:
    case Fail{_}:
      [29]
    case Done{cps}:
      brc2_hmc_run(Interface100.CreateHmacArgs{Interface100.WalletProtocol{lvl, proto}, Brc43.from_points(cps), Some{cp}, None{}, None{}, None{}, msg}, priv)

def brc2_hmc_meta(ok: Bool, mcp: Maybe<&2, Interface100.Counterparty>, +lvl: U32, +priv: +List<U32>, +proto: +List<U32>, +kid_bs: +List<U32>, +msg: +List<U32>) -> +List<U32>:
  match ok mcp:
    case True{} Some{cp}:
      brc2_hmc_kid(Common.utf8_decode(kid_bs), lvl, proto, cp, msg, priv)
    case _ _:
      [1]

def brc2_hmv_checked(v: Result<&2, &2, Common.Diagnostic, Methods.Method>, +args: Interface100.VerifyHmacArgs, +priv: +List<U32>) -> +List<U32>:
  match v:
    case Fail{_}:
      [29]
    case Done{_}:
      brc2_hmac_verify_outcome(Interface100.exec_verify_hmac(args, priv, brc3_empty_state()))

def brc2_hmv_run(+vargs: Interface100.VerifyHmacArgs, +priv: +List<U32>) -> +List<U32>:
  brc2_hmv_checked(Interface100.validate_verify_hmac_args(vargs), vargs, priv)

def brc2_hmv_kid(rk: Result<&2, &2, Common.Diagnostic, +List<U32>>, +lvl: U32, +proto: +List<U32>, +cp: Interface100.Counterparty, +msg: +List<U32>, +mac: +List<U32>, +priv: +List<U32>) -> +List<U32>:
  match rk:
    case Fail{_}:
      [29]
    case Done{cps}:
      brc2_hmv_run(Interface100.VerifyHmacArgs{Interface100.WalletProtocol{lvl, proto}, Brc43.from_points(cps), Some{cp}, None{}, None{}, None{}, msg, mac}, priv)

def brc2_hmv_meta(ok: Bool, mcp: Maybe<&2, Interface100.Counterparty>, +lvl: U32, +priv: +List<U32>, +proto: +List<U32>, +kid_bs: +List<U32>, +msg: +List<U32>, +mac: +List<U32>) -> +List<U32>:
  match ok mcp:
    case True{} Some{cp}:
      brc2_hmv_kid(Common.utf8_decode(kid_bs), lvl, proto, cp, msg, mac, priv)
    case _ _:
      [1]

def op_brc2(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [[0, +lvl, +cpm], priv, proto, kid_bs, +cp_pub, iv, pt]:
      brc2_enc_meta(
        U32.is_le(lvl, 2),
        brc3_cp(U32.is_eq(cpm, 0), U32.is_eq(cpm, 1), U32.is_eq(cpm, 2), brc43_cp_empty(cp_pub), cp_pub),
        lvl, priv, proto, kid_bs, iv, pt)
    case [[1, +lvl, +cpm], priv, proto, kid_bs, +cp_pub, ct]:
      brc2_dec_meta(
        U32.is_le(lvl, 2),
        brc3_cp(U32.is_eq(cpm, 0), U32.is_eq(cpm, 1), U32.is_eq(cpm, 2), brc43_cp_empty(cp_pub), cp_pub),
        lvl, priv, proto, kid_bs, ct)
    case [[2, +lvl, +cpm], priv, proto, kid_bs, +cp_pub, msg]:
      brc2_hmc_meta(
        U32.is_le(lvl, 2),
        brc3_cp(U32.is_eq(cpm, 0), U32.is_eq(cpm, 1), U32.is_eq(cpm, 2), brc43_cp_empty(cp_pub), cp_pub),
        lvl, priv, proto, kid_bs, msg)
    case [[3, +lvl, +cpm], priv, proto, kid_bs, +cp_pub, msg, mac]:
      brc2_hmv_meta(
        U32.is_le(lvl, 2),
        brc3_cp(U32.is_eq(cpm, 0), U32.is_eq(cpm, 1), U32.is_eq(cpm, 2), brc43_cp_empty(cp_pub), cp_pub),
        lvl, priv, proto, kid_bs, msg, mac)
    case _:
      [1]

def wallet_eval(fields: +List<+List<U32>>) -> +List<U32>:
  match fields:
    case [66, 83, 86, 76] <> args: LinkageBridge.call_brc69(args)
    case [66, 83, 86, 75] <> args: PermsBridge.call_brc116(args)
    case [66, 83, 86, 74] <> args: AuthBridge.call_brc104(args)
    case [66, 83, 86, 73] <> args: AuthBridge.call_brc103(args)
    case [66, 83, 86, 72] <> args: op_brc2(args)
    case [66, 83, 86, 71] <> args: op_brc3(args)
    case [66, 83, 86, 69] <> args: op_receive_gap(args)
    case [66, 83, 86, 61] <> args: op_receive_decide(args)
    case [66, 83, 86, 62] <> args: op_receive_finish(args)
    case [66, 83, 86, 63] <> args: op_receive_prune(args)
    case [66, 83, 86, 64] <> args: op_receive_deep(args)
    case [66, 83, 86, 65] <> args: op_receive_recover(args)
    case [66, 83, 86, 57] <> args: op_receive_discover(args)
    case [66, 83, 86, 58] <> args: op_receive_adopt(args)
    case [66, 83, 86, 59] <> args: op_receive_allocate(args)
    case [66, 83, 86, 60] <> args: op_receive_unsee(args)
    case [66, 83, 86, 56] <> args: CertificateBridge.call(args)
    case [66, 83, 86, 55] <> args: op_relinquish_output(args)
    case [66, 83, 86, 54] <> args: op_wallet_wire100(args)
    case [[66, 83, 86, 51], bytes]: subject_bytes(Actions.extract_atomic_subject(Atomic.atomic_parse(bytes)))
    case [66, 83, 86, 50] <> args: op_list_actions(args)
    case [66, 83, 86, 53] <> args: page_call(53, args)
    case [66, 83, 86, 52] <> args: page_call(52, args)
    case [66, 83, 86, 49] <> args: page_call(49, args)
    case [66, 83, 86, 48] <> args:
      color_call(args)
    case [66, 83, 86, +op] <> args:
      dispatch_wallet.lo(U32.is_eq(op, 32), U32.is_eq(op, 33), U32.is_eq(op, 34), U32.is_eq(op, 35), U32.is_eq(op, 36), op, args)
    case _:
      [1]

def bridge_status(result: +List<U32>) -> String:
  match result:
    case status <> _:
      U32.show(status)
    case Nil{}:
      "invalid bridge result"

def main() -> IO(Unit):
  do IO<Unit>:
    IO.print(bridge_status(wallet_eval([[66, 83, 86, 39], [], []])))
    return Unit{}
