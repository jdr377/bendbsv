import Base
import ../primitives/hash.bend as Hash
import ../primitives/u64.bend as U64
import ../merkle/bump_ops.bend as BumpOps
import ../merkle/bump_wire.bend as BumpWire
import ../merkle/spv.bend as Spv
import ../transactions/beef_wire.bend as BeefWire
import ../transactions/tx_bytes.bend as TBytes
import ./atomic_beef.bend as Atomic
import ./beef_validate.bend as Graph
import ./outpoint.bend as Prevout
import ./validate.bend as Value

# ==============================================================================
# BEEF merge and extract (bsv-plan-beef-merge)
#
# References: ReferenceRepos/ts-stack/packages/sdk/src/transaction/Beef.ts
#   (mergeRawTx / #mergeBumpEntry / mergeCompatibleBumpLevels — txid-keyed
#   merge with conflict rejection).
#
# WHAT THIS MODULE IS
#   * merge_components(a, b): merge two BEEF V2 structures into one. The BUMP
#     list is merged by (block_height, tree_height) — same-key proofs via
#     BumpOps.combine (re-validated against the shared root); proofs with
#     the same block identity whose combination fails reject as
#     ConflictingProof{}. Record BUMP indexes are remapped to the merged
#     positions. Raw records take precedence over txid-only placeholders.
#     Equal raw bytes use their first available BUMP. The combined records
#     are ordered with in-package parents before children.
#   * extract_roots(beef, subjects, known, view): produce a BEEF carrying
#     exactly the requested roots and their closures — every record outside
#     the closure is dropped; any requested root missing rejects as
#     MissingSubject{}. Txid-only records flow through the closure exactly
#     as in Atomic BEEF: the caller's known set still covers them, so the
#     trust set is preserved, never widened. The original BUMP list is
#     preserved verbatim so record bump_index fields stay valid.
#
# WHAT THIS MODULE IS NOT
#   * Does NOT SPV-verify the merged BEEF; the caller verifies the merged
#     object exactly as any other BEEF.
#   * Does NOT run script evaluation on any merged record.
#   * Does NOT trim the BUMP list on extract.
#
# OUTCOMES
#   * Fail{MergeError}: ConflictingBytes{} | ConflictingProof{} |
#     MissingSubject{} | ExtractEmpty{} | Beef{error: Atomic.AtomicError}.
#   * Done{BeefV2}: the merged or extracted BEEF.
# ==============================================================================

type MergeError is Data:
  ConflictingBytes{}
  ConflictingProof{}
  MissingSubject{}
  ExtractEmpty{}
  Beef{error: Atomic.AtomicError}

# --- content-hash helpers ---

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

def record_txid(+rec: BeefWire.BeefV2Record) -> +List<U32>:
  match rec:
    case BeefWire.RawBeefV2{tx, _}:
      Hash.hash256(TBytes.serialize(tx))
    case BeefWire.TxidOnlyV2{txid}:
      txid

def bump_index_eq(+a: BeefWire.BumpIndex, +b: BeefWire.BumpIndex) -> Bool:
  match a:
    case BeefWire.NoBump{}:
      match b:
        case BeefWire.NoBump{}:
          True{}
        case _:
          False{}
    case BeefWire.BumpAt{index}:
      match b:
        case BeefWire.BumpAt{index2}:
          Nat.is_eq(index, index2)
        case _:
          False{}

def list_eq_opt(+xs: +List<U32>, +ys: +List<U32>, acc: Bool) -> Bool:
  hash_eq(xs, ys, acc)

def or_bool(a: Bool, b: Bool) -> Bool:
  match a:
    case True{}:
      True{}
    case False{}:
      b

def txid_listed(+txid: +List<U32>, +xs: +List<+List<U32>>) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case Con{h, t}:
      or_bool(list_eq_opt(h, txid, True{}), txid_listed(txid, t))

# The txid index retains the first occurrence's position even when its
# txid-only entry is upgraded. Prefer an existing BUMP over an unproven raw.
type MergeRecord is Data:
  MergeRecord{txid: +List<U32>, record: BeefWire.BeefV2Record}

def with_best_bump(+tx: TBytes.TransactionBytes, left: BeefWire.BumpIndex, right: BeefWire.BumpIndex) -> BeefWire.BeefV2Record:
  match left:
    case BeefWire.NoBump{}:
      BeefWire.RawBeefV2{tx, right}
    case BeefWire.BumpAt{index}:
      BeefWire.RawBeefV2{tx, BeefWire.BumpAt{index}}

def merge_same.bytes(+tx: TBytes.TransactionBytes, left: BeefWire.BumpIndex, right: BeefWire.BumpIndex, same: Bool) -> Result<&2, &2, MergeError, BeefWire.BeefV2Record>:
  match same:
    case True{}:
      Done{with_best_bump(tx, left, right)}
    case False{}:
      Fail{ConflictingBytes{}}

def merge_same(+left: BeefWire.BeefV2Record, +right: BeefWire.BeefV2Record) -> Result<&2, &2, MergeError, BeefWire.BeefV2Record>:
  match left:
    case BeefWire.TxidOnlyV2{_}:
      Done{right}
    case BeefWire.RawBeefV2{tx, bump_index}:
      match right:
        case BeefWire.TxidOnlyV2{_}:
          Done{left}
        case BeefWire.RawBeefV2{tx2, index2}:
          merge_same.bytes(tx, bump_index, index2, hash_eq(TBytes.serialize(tx), TBytes.serialize(tx2), True{}))

def merge_record.replace(+acc: +List<MergeRecord>, +txid: +List<U32>, +rest: +List<MergeRecord>, r: Result<&2, &2, MergeError, BeefWire.BeefV2Record>) -> Result<&2, &2, MergeError, +List<MergeRecord>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{v}:
      Done{List.append(&2, MergeRecord, List.reverse(&2, MergeRecord, acc), Con{MergeRecord{txid, v}, rest})}

def merge_record.matches(+records: +List<MergeRecord>, +txid: +List<U32>) -> Bool:
  match records:
    case Nil{}:
      False{}
    case Con{MergeRecord{id, _}, _}:
      hash_eq(id, txid, True{})

def merge_record.go(+records: +List<MergeRecord>, +txid: +List<U32>, +rec: BeefWire.BeefV2Record, +acc: +List<MergeRecord>, same: Bool) -> Result<&2, &2, MergeError, +List<MergeRecord>>:
  match records:
    case Nil{}:
      Done{Con{MergeRecord{txid, rec}, List.reverse(&2, MergeRecord, acc)}}
    case Con{h, rest}:
      match h:
        case MergeRecord{prev_id, prev}:
          match same:
            case True{}:
              merge_record.replace(acc, txid, rest, merge_same(prev, rec))
            case False{}:
              merge_record.go(rest, txid, rec, Con{h, acc}, merge_record.matches(rest, txid))

def merge_record(+records: +List<MergeRecord>, +rec: BeefWire.BeefV2Record, +txid: +List<U32>) -> Result<&2, &2, MergeError, +List<MergeRecord>>:
  merge_record.go(records, txid, rec, Nil{}, merge_record.matches(records, txid))

def merge_records.go(+rest: +List<BeefWire.BeefV2Record>, step: Result<&2, &2, MergeError, +List<MergeRecord>>) -> Result<&2, &2, MergeError, +List<MergeRecord>>:
  match rest:
    case Nil{}:
      step
    case Con{h, t}:
      match step:
        case Fail{e}:
          Fail{e}
        case Done{records}:
          merge_records.go(t, merge_record(records, h, record_txid(h)))

# --- BUMP merge by (block_height, tree_height) ---

def u64_eq(+a: U64.U64, +b: U64.U64) -> Bool:
  match a:
    case U64.U64{alo, ahi}:
      match b:
        case U64.U64{blo, bhi}:
          (U32.is_eq(alo, blo) && U32.is_eq(ahi, bhi) : Bool)

def bump_same(+h: BumpWire.Bump, +b: BumpWire.Bump) -> Bool:
  match h:
    case BumpWire.Bump{block_height, tree_height, _}:
      match b:
        case BumpWire.Bump{bh, th, _}:
          (u64_eq(block_height, bh) && U32.is_eq(tree_height, th) : Bool)

type AbsorbStep is Data:
  AbsorbWork{acc: +List<BumpWire.Bump>, replaced: Bool}
  AbsorbFailed{}

def bump_absorb.combine_in(+acc: +List<BumpWire.Bump>, r: Result<&2, &2, BumpOps.BumpOpsError, BumpWire.Bump>) -> AbsorbStep:
  match r:
    case Fail{e}:
      AbsorbFailed{}
    case Done{mb}:
      AbsorbWork{Con{mb, acc}, True{}}

def bump_absorb.step(+acc: +List<BumpWire.Bump>, +o: BumpWire.Bump, +b: BumpWire.Bump, same: Bool) -> AbsorbStep:
  match same:
    case True{}:
      bump_absorb.combine_in(acc, BumpOps.combine(o, b))
    case False{}:
      AbsorbWork{Con{o, acc}, False{}}

def bump_absorb.finish(+acc: +List<BumpWire.Bump>, +b: BumpWire.Bump, replaced: Bool) -> Result<&2, &2, MergeError, +List<BumpWire.Bump>>:
  match replaced:
    case True{}:
      Done{List.reverse(&2, BumpWire.Bump, acc)}
    case False{}:
      Done{List.reverse(&2, BumpWire.Bump, Con{b, acc})}

def bump_absorb.loop(+xs: +List<BumpWire.Bump>, +b: BumpWire.Bump, +step: AbsorbStep) -> Result<&2, &2, MergeError, +List<BumpWire.Bump>>:
  match xs:
    case Nil{}:
      match step:
        case AbsorbFailed{}:
          Fail{ConflictingProof{}}
        case AbsorbWork{acc, replaced}:
          bump_absorb.finish(acc, b, replaced)
    case Con{o, t}:
      match step:
        case AbsorbFailed{}:
          Fail{ConflictingProof{}}
        case AbsorbWork{acc, replaced}:
          match replaced:
            case True{}:
              bump_absorb.loop(t, b, AbsorbWork{Con{o, acc}, True{}})
            case False{}:
              bump_absorb.loop(t, b, bump_absorb.step(acc, o, b, bump_same(o, b)))

def bump_absorb(+xs: +List<BumpWire.Bump>, +b: BumpWire.Bump) -> Result<&2, &2, MergeError, +List<BumpWire.Bump>>:
  bump_absorb.loop(xs, b, AbsorbWork{Nil{}, False{}})

def merge_bumps.go(+rest: +List<BumpWire.Bump>, +outs: +List<BumpWire.Bump>, +step: Result<&2, &2, MergeError, +List<BumpWire.Bump>>) -> Result<&2, &2, MergeError, +List<BumpWire.Bump>>:
  match rest:
    case Nil{}:
      step
    case Con{h, t}:
      match step:
        case Fail{e}:
          Fail{e}
        case Done{s}:
          merge_bumps.go(t, s, bump_absorb(s, h))

def merge_bumps(+a: +List<BumpWire.Bump>, +b: +List<BumpWire.Bump>) -> Result<&2, &2, MergeError, +List<BumpWire.Bump>>:
  merge_bumps.go(List.append(&2, BumpWire.Bump, a, b), Nil{}, Done{Nil{}})

# --- remap each record from its source BUMP positions to the merged positions ---

def bump_position.matches(+target: BumpWire.Bump, +merged: +List<BumpWire.Bump>) -> Bool:
  match merged:
    case Nil{}:
      False{}
    case Con{h, _}:
      bump_same(target, h)

def bump_position(+target: BumpWire.Bump, +merged: +List<BumpWire.Bump>, pos: Nat, found: Bool) -> Maybe<Nat>:
  match merged:
    case Nil{}:
      None{}
    case Con{h, t}:
      match found:
        case True{}:
          Some{pos}
        case False{}:
          bump_position(target, t, (pos + 1n : Nat), bump_position.matches(target, t))

def remap_index.find(+merged: +List<BumpWire.Bump>, b: Maybe<BumpWire.Bump>) -> Maybe<Nat>:
  match b:
    case None{}:
      None{}
    case Some{+bump}:
      bump_position(bump, merged, 0n, bump_position.matches(bump, merged))

def remap_record.raw(tx: TBytes.TransactionBytes, index: Maybe<Nat>) -> Result<&2, &2, MergeError, BeefWire.BeefV2Record>:
  match index:
    case None{}:
      Fail{ConflictingProof{}}
    case Some{i}:
      Done{BeefWire.RawBeefV2{tx, BeefWire.BumpAt{i}}}

def remap_record(+rec: BeefWire.BeefV2Record, +old: +List<BumpWire.Bump>, +merged: +List<BumpWire.Bump>) -> Result<&2, &2, MergeError, BeefWire.BeefV2Record>:
  match rec:
    case BeefWire.TxidOnlyV2{_}:
      Done{rec}
    case BeefWire.RawBeefV2{tx, index}:
      match index:
        case BeefWire.NoBump{}:
          Done{rec}
        case BeefWire.BumpAt{i}:
          remap_record.raw(tx, remap_index.find(merged, Graph.bumps_at(old, i)))

def remap_records.go(+records: +List<BeefWire.BeefV2Record>, +old: +List<BumpWire.Bump>, +merged: +List<BumpWire.Bump>, +acc: +List<BeefWire.BeefV2Record>, step: Result<&2, &2, MergeError, BeefWire.BeefV2Record>) -> Result<&2, &2, MergeError, +List<BeefWire.BeefV2Record>>:
  match records:
    case Nil{}:
      Done{List.reverse(&2, BeefWire.BeefV2Record, acc)}
    case Con{h, t}:
      match step:
        case Fail{e}:
          Fail{e}
        case Done{r}:
          remap_records.go(t, old, merged, Con{r, acc}, remap_record(Atomic.build_index_seed(t), old, merged))

def remap_records(+records: +List<BeefWire.BeefV2Record>, +old: +List<BumpWire.Bump>, +merged: +List<BumpWire.Bump>) -> Result<&2, &2, MergeError, +List<BeefWire.BeefV2Record>>:
  remap_records.go(records, old, merged, Nil{}, remap_record(Atomic.build_index_seed(records), old, merged))

# A stable Kahn pass emits records whose in-package parents have been emitted.
# Parents outside both components do not constrain this structural merge.
def merge_ids(+records: +List<MergeRecord>) -> +List<+List<U32>>:
  match records:
    case Nil{}:
      Nil{}
    case Con{MergeRecord{id, _}, rest}:
      Con{id, merge_ids(rest)}

def ready_inputs(+inputs: +List<TBytes.TxInBytes>, +all: +List<+List<U32>>, +emitted: +List<+List<U32>>) -> Bool:
  match inputs:
    case Nil{}:
      True{}
    case Con{TBytes.TxInBytes{Prevout.Outpoint{txid, _}, _, _}, rest}:
      (Bool.not(txid_listed(txid, all)) || txid_listed(txid, emitted)) && ready_inputs(rest, all, emitted)

def ready_record(+r: BeefWire.BeefV2Record, +all: +List<+List<U32>>, +emitted: +List<+List<U32>>) -> Bool:
  match r:
    case BeefWire.TxidOnlyV2{_}:
      True{}
    case BeefWire.RawBeefV2{TBytes.TransactionBytes{_, inputs, _, _}, _}:
      ready_inputs(inputs, all, emitted)

type SortPass is Data:
  SortPass{waiting: +List<MergeRecord>, emitted: +List<+List<U32>>, ordered: +List<BeefWire.BeefV2Record>, progress: Bool}

def sort_pass.add(ready: Bool, +h: MergeRecord, +waiting: +List<MergeRecord>, +emitted: +List<+List<U32>>, +ordered: +List<BeefWire.BeefV2Record>, progress: Bool) -> SortPass:
  match ready:
    case False{}:
      SortPass{Con{h, waiting}, emitted, ordered, progress}
    case True{}:
      match h:
        case MergeRecord{id, r}:
          SortPass{waiting, Con{id, emitted}, Con{r, ordered}, True{}}

def sort_pass.step(+h: MergeRecord, +all: +List<+List<U32>>, step: SortPass) -> SortPass:
  match h:
    case MergeRecord{_, r}:
      match step:
        case SortPass{waiting, +emitted, ordered, progress}:
          sort_pass.add(ready_record(r, all, emitted), h, waiting, emitted, ordered, progress)

def sort_pass(+remaining: +List<MergeRecord>, +all: +List<+List<U32>>, step: SortPass) -> SortPass:
  match remaining:
    case Nil{}:
      step
    case Con{h, t}:
      sort_pass(t, all, sort_pass.step(h, all, step))

def sort_records.go(fuel: Nat, +all: +List<+List<U32>>, step: SortPass) -> Result<&2, &2, MergeError, +List<BeefWire.BeefV2Record>>:
  match fuel:
    case 0n:
      Fail{Beef{Atomic.MissingDependency{}}}
    case 1n+q:
      match step:
        case SortPass{waiting, emitted, ordered, progress}:
          match waiting:
            case Nil{}:
              Done{List.reverse(&2, BeefWire.BeefV2Record, ordered)}
            case Con{_, _}:
              match progress:
                case False{}:
                  Fail{Beef{Atomic.MissingDependency{}}}
                case True{}:
                  sort_records.go(q, all, sort_pass(List.reverse(&2, MergeRecord, waiting), all, SortPass{Nil{}, emitted, ordered, False{}}))

def sort_records(+records: +List<MergeRecord>) -> Result<&2, &2, MergeError, +List<BeefWire.BeefV2Record>>:
  sort_records.go((List.length(&2, MergeRecord, records) + 1n : Nat), merge_ids(records), SortPass{records, Nil{}, Nil{}, True{}})

def merge_components.mk(+m_bumps: +List<BumpWire.Bump>, r: Result<&2, &2, MergeError, +List<BeefWire.BeefV2Record>>) -> Result<&2, &2, MergeError, BeefWire.BeefV2>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{m_txs}:
      Done{BeefWire.BeefV2{m_bumps, m_txs}}

def merge_components.sort(+m_bumps: +List<BumpWire.Bump>, r: Result<&2, &2, MergeError, +List<MergeRecord>>) -> Result<&2, &2, MergeError, BeefWire.BeefV2>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{records}:
      merge_components.mk(m_bumps, sort_records(records))

def merge_components.records(+m_bumps: +List<BumpWire.Bump>, left: Result<&2, &2, MergeError, +List<BeefWire.BeefV2Record>>, right: Result<&2, &2, MergeError, +List<BeefWire.BeefV2Record>>) -> Result<&2, &2, MergeError, BeefWire.BeefV2>:
  match left:
    case Fail{e}:
      Fail{e}
    case Done{at}:
      match right:
        case Fail{e}:
          Fail{e}
        case Done{bt}:
          merge_components.sort(m_bumps, merge_records.go(List.append(&2, BeefWire.BeefV2Record, at, bt), Done{Nil{}}))

def merge_components.go(r: Result<&2, &2, MergeError, +List<BumpWire.Bump>>, +ab: +List<BumpWire.Bump>, +bb: +List<BumpWire.Bump>, +at: +List<BeefWire.BeefV2Record>, +bt: +List<BeefWire.BeefV2Record>) -> Result<&2, &2, MergeError, BeefWire.BeefV2>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+m_bumps}:
      merge_components.records(m_bumps, remap_records(at, ab, m_bumps), remap_records(bt, bb, m_bumps))

def merge_components(+a: BeefWire.BeefV2, +b: BeefWire.BeefV2) -> Result<&2, &2, MergeError, BeefWire.BeefV2>:
  match a:
    case BeefWire.BeefV2{+bumps, +txs}:
      match b:
        case BeefWire.BeefV2{+bumps2, +txs2}:
          merge_components.go(merge_bumps(bumps, bumps2), bumps, bumps2, txs, txs2)
# --- extract: the requested roots and exactly their closure ---

def extract_roots.keep_h(+h: BeefWire.BeefV2Record, +acc: +List<BeefWire.BeefV2Record>, keep: Bool) -> +List<BeefWire.BeefV2Record>:
  match keep:
    case True{}:
      Con{h, acc}
    case False{}:
      acc

def extract_roots.keep_full.go(+xs: +List<BeefWire.BeefV2Record>, +union: +List<+List<U32>>, +acc: +List<BeefWire.BeefV2Record>) -> +List<BeefWire.BeefV2Record>:
  match xs:
    case Nil{}:
      List.reverse(&2, BeefWire.BeefV2Record, acc)
    case Con{h, t}:
      extract_roots.keep_full.go(t, union, extract_roots.keep_h(h, acc, txid_listed(record_txid(h), union)))

def extract_roots.fin(+bumps: +List<BumpWire.Bump>, +kept: +List<BeefWire.BeefV2Record>) -> Result<&2, &2, MergeError, BeefWire.BeefV2>:
  match kept:
    case Nil{}:
      Fail{ExtractEmpty{}}
    case _:
      Done{BeefWire.BeefV2{bumps, kept}}

def extract_roots.keep_caller(+bumps: +List<BumpWire.Bump>, +union: +List<+List<U32>>, +txs: +List<BeefWire.BeefV2Record>) -> Result<&2, &2, MergeError, BeefWire.BeefV2>:
  extract_roots.fin(bumps, extract_roots.keep_full.go(txs, union, Nil{}))

type ExtractStep is Data:
  ExtractOk{union: +List<+List<U32>>}
  ExtractFail{error: MergeError}

def extract_roots.one_walk(+known: +List<+List<U32>>, +union: +List<+List<U32>>, +r: Atomic.WalkOut) -> ExtractStep:
  match r:
    case Atomic.WalkFail{error}:
      ExtractFail{Beef{error}}
    case Atomic.WalkOk{visited, n_anchored, n_agreement, any_unverified, _}:
      ExtractOk{List.append(&2, +List<U32>, visited, union)}

def extract_roots.one(+subject: +List<U32>, +bumps: +List<BumpWire.Bump>, +vertices: +List<Atomic.Vertex>, +view: Spv.ChainView, +known: +List<+List<U32>>, +union: +List<+List<U32>>, strict: Bool, +found: Atomic.VertexFind) -> ExtractStep:
  match found:
    case Atomic.VertexMissing{}:
      ExtractFail{MissingSubject{}}
    case _:
      extract_roots.one_walk(known, union, Atomic.closure.go_mode((Atomic.count_inputs(vertices) + List.length(&2, Atomic.Vertex, vertices) + 2n : Nat), Atomic.WalkStepOk{Con{subject, Nil{}}, Nil{}, 0n, 0n, False{}, False{}}, vertices, bumps, view, known, strict))

def extract_roots.go(+subjects: +List<+List<U32>>, +step: ExtractStep, +txs: +List<BeefWire.BeefV2Record>, +vertices: +List<Atomic.Vertex>, +bumps: +List<BumpWire.Bump>, +known: +List<+List<U32>>, +view: Spv.ChainView, +strict: Bool) -> Result<&2, &2, MergeError, BeefWire.BeefV2>:
  match subjects:
    case Nil{}:
      match step:
        case ExtractFail{error}:
          Fail{error}
        case ExtractOk{union}:
          extract_roots.keep_caller(bumps, union, txs)
    case Con{h, t}:
      match step:
        case ExtractFail{error}:
          Fail{error}
        case ExtractOk{union}:
          extract_roots.go(t, extract_roots.one(h, bumps, vertices, view, known, union, strict, Atomic.find_vertex(vertices, h)), txs, vertices, bumps, known, view, strict)

def extract_roots.index(+bumps: +List<BumpWire.Bump>, +txs: +List<BeefWire.BeefV2Record>, +subjects: +List<+List<U32>>, +known: +List<+List<U32>>, +view: Spv.ChainView, strict: Bool, +r: Atomic.IndexOut) -> Result<&2, &2, MergeError, BeefWire.BeefV2>:
  match r:
    case Atomic.IndexFail{error}:
      Fail{Beef{error}}
    case Atomic.IndexOk{vertices}:
      extract_roots.go(subjects, ExtractOk{Nil{}}, txs, vertices, bumps, known, view, strict)

# Extract a BEEF carrying exactly the requested roots and their closures;
# BUMP list is preserved verbatim so record bump_index fields remain valid.
def extract_roots_mode(+beef: BeefWire.BeefV2, +subjects: +List<+List<U32>>, +known: +List<+List<U32>>, +view: Spv.ChainView, strict: Bool) -> Result<&2, &2, MergeError, BeefWire.BeefV2>:
  match beef:
    case BeefWire.BeefV2{+bumps, +txs}:
      extract_roots.index(bumps, txs, subjects, known, view, strict, Atomic.build_index(txs))

def extract_roots(beef: BeefWire.BeefV2, subjects: +List<+List<U32>>, known: +List<+List<U32>>, view: Spv.ChainView) -> Result<&2, &2, MergeError, BeefWire.BeefV2>:
  extract_roots_mode(beef, subjects, known, view, True{})

# Historical synthetic headers exercise linkage only.
def extract_roots_linkage_fixture(beef: BeefWire.BeefV2, subjects: +List<+List<U32>>, known: +List<+List<U32>>, view: Spv.ChainView) -> Result<&2, &2, MergeError, BeefWire.BeefV2>:
  extract_roots_mode(beef, subjects, known, view, False{})

# ==============================================================================
# Fixtures (shared-ancestor diamond, conflict, self-merge idempotence)
# txids pinned against an independent Python SHA-256d oracle
# (.scratch/atomic_txids3.py)
# ==============================================================================

def txid_p() -> +List<U32>:
  [254, 42, 156, 13, 148, 71, 52, 2, 98, 8, 241, 26, 126, 243, 144, 133, 124, 61, 163, 88, 224, 69, 47, 135, 49, 55, 107, 157, 182, 97, 25, 64]

def txid_q() -> +List<U32>:
  [43, 59, 111, 66, 39, 69, 195, 167, 81, 153, 227, 64, 48, 230, 235, 246, 126, 31, 61, 232, 234, 177, 234, 38, 252, 21, 108, 231, 135, 147, 142, 28]

def fixture_tx_p() -> TBytes.TransactionBytes:
  TBytes.TransactionBytes{9, Con{TBytes.TxInBytes{Prevout.Outpoint{Atomic.txid_u(), 0}, Nil{}, 4294967295}, Nil{}}, Con{TBytes.TxOutBytes{Atomic.satoshis8(5), Atomic.script34(190)}, Nil{}}, 0}

def fixture_tx_q() -> TBytes.TransactionBytes:
  TBytes.TransactionBytes{10, Con{TBytes.TxInBytes{Prevout.Outpoint{Atomic.txid_u(), 0}, Nil{}, 4294967295}, Nil{}}, Con{TBytes.TxOutBytes{Atomic.satoshis8(5), Atomic.script34(206)}, Nil{}}, 0}

def rec_p() -> BeefWire.BeefV2Record:
  BeefWire.RawBeefV2{fixture_tx_p(), BeefWire.NoBump{}}

def rec_q() -> BeefWire.BeefV2Record:
  BeefWire.RawBeefV2{fixture_tx_q(), BeefWire.NoBump{}}

def rec_a_bumped() -> BeefWire.BeefV2Record:
  BeefWire.RawBeefV2{Atomic.fixture_tx_a(), BeefWire.BumpAt{0n}}

# self-merge idempotence fixture
def v2_self() -> BeefWire.BeefV2:
  BeefWire.BeefV2{Con{Atomic.bump_x(), Nil{}}, Con{Atomic.rec_u_bumped(), Nil{}}}

# same bytes, different bump_index -> ConflictingBytes{}
def v2_conflict_l() -> BeefWire.BeefV2:
  BeefWire.BeefV2{Nil{}, Con{Atomic.rec_a(), Nil{}}}

def v2_conflict_r() -> BeefWire.BeefV2:
  BeefWire.BeefV2{Nil{}, Con{rec_a_bumped(), Nil{}}}

# shared-ancestor diamond: P and Q both spend U (rec_u_bumped)
def v2_diamond_l() -> BeefWire.BeefV2:
  BeefWire.BeefV2{Con{Atomic.bump_x(), Nil{}}, Con{Atomic.rec_u_bumped(), Con{rec_p(), Nil{}}}}

def v2_diamond_r() -> BeefWire.BeefV2:
  BeefWire.BeefV2{Con{Atomic.bump_x(), Nil{}}, Con{Atomic.rec_u_bumped(), Con{rec_q(), Nil{}}}}

# ==============================================================================
# Fixtures (accepted diamond: D -> P, D -> Q, S spends both; bump may verify)
# txids pinned against an independent Python SHA-256d oracle
# (.scratch/atomic_txids4.py)
# ==============================================================================

def txid_d() -> +List<U32>:
  [178, 77, 109, 241, 119, 43, 251, 90, 96, 64, 252, 104, 187, 49, 55, 193, 94, 126, 7, 44, 137, 33, 180, 179, 96, 73, 1, 248, 34, 74, 3, 134]

def txid_dp() -> +List<U32>:
  [194, 243, 250, 64, 182, 216, 20, 74, 167, 76, 242, 234, 140, 84, 247, 144, 68, 47, 239, 124, 66, 253, 170, 35, 201, 183, 128, 211, 224, 195, 13, 125]

def txid_dq() -> +List<U32>:
  [248, 56, 1, 73, 135, 106, 251, 175, 245, 138, 37, 182, 86, 129, 80, 34, 171, 125, 36, 141, 67, 161, 104, 234, 86, 164, 49, 87, 23, 36, 189, 132]

def txid_ds() -> +List<U32>:
  [51, 56, 216, 134, 180, 101, 218, 37, 246, 54, 152, 132, 3, 86, 3, 230, 220, 152, 154, 138, 192, 147, 203, 12, 203, 85, 92, 87, 28, 40, 88, 238]

def fixture_tx_d() -> TBytes.TransactionBytes:
  TBytes.TransactionBytes{11, Nil{}, Con{TBytes.TxOutBytes{Atomic.satoshis8(11), Atomic.script34(190)}, Con{TBytes.TxOutBytes{Atomic.satoshis8(12), Atomic.script34(198)}, Nil{}}}, 0}

def fixture_tx_dp() -> TBytes.TransactionBytes:
  TBytes.TransactionBytes{12, Con{TBytes.TxInBytes{Prevout.Outpoint{txid_d(), 0}, Nil{}, 4294967295}, Nil{}}, Con{TBytes.TxOutBytes{Atomic.satoshis8(13), Atomic.script34(190)}, Nil{}}, 0}

def fixture_tx_dq() -> TBytes.TransactionBytes:
  TBytes.TransactionBytes{13, Con{TBytes.TxInBytes{Prevout.Outpoint{txid_d(), 1}, Nil{}, 4294967295}, Nil{}}, Con{TBytes.TxOutBytes{Atomic.satoshis8(14), Atomic.script34(198)}, Nil{}}, 0}

def fixture_tx_ds() -> TBytes.TransactionBytes:
  TBytes.TransactionBytes{14, Con{TBytes.TxInBytes{Prevout.Outpoint{txid_dp(), 0}, Nil{}, 4294967295}, Con{TBytes.TxInBytes{Prevout.Outpoint{txid_dq(), 0}, Nil{}, 4294967295}, Nil{}}}, Con{TBytes.TxOutBytes{Atomic.satoshis8(15), Atomic.script34(206)}, Nil{}}, 0}

def h1_d() -> Spv.BlockHeader:
  Spv.BlockHeader{1, Atomic.zeros32(), txid_d(), 1763000000, 504365055, 777}

def bump_d() -> BumpWire.Bump:
  BumpWire.Bump{U64.U64{3000, 0}, 1, Con{Con{BumpWire.Leaf{U64.U64{0, 0}, 2, txid_d()}, Nil{}}, Nil{}}}

def view_d() -> Spv.ChainView:
  Spv.ChainView{Spv.Anchor{Spv.TrustedAnchor{U64.U64{3000, 0}, Spv.header_id(h1_d())}}, U64.U64{3000, 0}, Con{h1_d(), Nil{}}}

def rec_d_bumped() -> BeefWire.BeefV2Record:
  BeefWire.RawBeefV2{fixture_tx_d(), BeefWire.BumpAt{0n}}

def rec_dp() -> BeefWire.BeefV2Record:
  BeefWire.RawBeefV2{fixture_tx_dp(), BeefWire.NoBump{}}

def rec_dq() -> BeefWire.BeefV2Record:
  BeefWire.RawBeefV2{fixture_tx_dq(), BeefWire.NoBump{}}

def rec_ds() -> BeefWire.BeefV2Record:
  BeefWire.RawBeefV2{fixture_tx_ds(), BeefWire.NoBump{}}

# D -- P -- S   and   D -- Q -- S   (S would be a merged consumer)
def v2_d_l() -> BeefWire.BeefV2:
  BeefWire.BeefV2{Con{bump_d(), Nil{}}, Con{rec_d_bumped(), Con{rec_dp(), Nil{}}}}

def v2_d_r() -> BeefWire.BeefV2:
  BeefWire.BeefV2{Con{bump_d(), Nil{}}, Con{rec_d_bumped(), Con{rec_dq(), Nil{}}}}

def v2_d_s() -> BeefWire.BeefV2:
  BeefWire.BeefV2{Nil{}, Con{rec_ds(), Nil{}}}

# Decode source records only. The caller verifies SPV before trusting their outputs.
def source_records(+records: +List<BeefWire.BeefV2Record>) -> +List<Value.SourceOutput>:
  match records:
    case Nil{}:
      Nil{}
    case BeefWire.TxidOnlyV2{_} <> rest:
      source_records(rest)
    case BeefWire.RawBeefV2{+tx, _} <> rest:
      match tx:
        case TBytes.TransactionBytes{_, _, outputs, _}:
          Value.SourceOutput{TBytes.txid(tx), outputs} <> source_records(rest)

def sources(beef: BeefWire.BeefV2) -> +List<Value.SourceOutput>:
  match beef:
    case BeefWire.BeefV2{_, records}:
      source_records(records)

def serialize_v2(beef: BeefWire.BeefV2) -> Result<&2, &2, BeefWire.BeefWireError, +List<U32>>:
  BeefWire.serialize_v2(beef)

def deserialize_v2_checked(+bs: +List<U32>) -> Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV2>:
  BeefWire.deserialize_v2_checked(bs)
