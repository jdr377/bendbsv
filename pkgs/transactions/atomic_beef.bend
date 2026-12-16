import Base
import ../primitives/cursor.bend as Cursor
import ../primitives/hash.bend as Hash
import ../primitives/validated.bend as Validated
import ../primitives/u64.bend as U64
import ./outpoint.bend as Prevout
import ../transactions/tx_bytes.bend as TBytes
import ../merkle/bump_wire.bend as BumpWire
import ../merkle/spv.bend as Spv
import ./beef_wire.bend as BeefWire
import ./beef_validate.bend as Graph

# ==============================================================================
# BRC-95 Atomic BEEF subject and ancestry validation (bsv-plan-beef-atomic)
#
# Reference: ReferenceRepos/BRCs/transactions/0095.md (Atomic BEEF)
#   ReferenceRepos/ts-stack/packages/sdk/src/transaction/Beef.ts
#   (toBinaryAtomic/fromBinary; isAtomic)
#
# WHAT THIS MODULE IS
#   * Exact Atomic header codec: prefix 0x01010101 followed by the 32-byte
#     subject txid (internal byte order), then a checked BEEF V1 or V2 body.
#   * The subject ancestor closure, computed once over indexed vertices, with
#     each vertex visited at most once. The closure must equal the record set
#     — records outside the closure are unrelated transactions and reject as
#     UnrelatedTransaction{}; a BEEF whose subject txid never appears rejects
#     as MissingSubject{}.
#   * Ancestry authentication reuses the mined-root and txid-only context
#     rules instead of treating every referenced object as authenticated:
#     an ancestor record with a BUMP must validate and resolve to a
#     caller-supplied proof-of-work view (Spv.spv_verify_pow);
#     a bump-verified record terminates the expansion for its own inputs
#     (a mined root covers them). A txid-only ancestor must be covered by
#     the caller's known-transaction set (agreement) — or the expansion
#     rejects as MissingDependency{}.
#
# WHAT THIS MODULE IS NOT
#   * No script/amount validation and no consensus beyond the caller's
#     supplied ChainView; no invented or defaulted view or known set.
#
# OUTCOMES
#   * Fail{AtomicError}: Truncated{} | Trailing{} | BadPrefix{} |
#     Inner{error} | DuplicateTxid{} | MissingSubject{} |
#     UnrelatedTransaction{} | MissingDependency{} | OutOfRangeVout{} |
#     Graph{error} (bump lane failure wrapped).
#   * Done{AtomicOk{subject_txid, n_records, n_anchored, n_agreement, status}}
#     with status ∈ AtomicStructural{} / AtomicUntrustedAnchor{} /
#     AtomicVerified{}.
# ==============================================================================

type AtomicError is Data:
  Truncated{}
  Trailing{}
  BadPrefix{}
  Inner{error: BeefWire.BeefWireError}
  DuplicateTxid{}
  MissingSubject{}
  UnrelatedTransaction{}
  MissingDependency{}
  OutOfRangeVout{}
  Graph{error: Graph.GraphError}

type AtomicStatus is Data:
  AtomicStructural{}
  AtomicUntrustedAnchor{}
  AtomicVerified{}

type AtomicOk is Data:
  AtomicOk{subject_txid: +List<U32>, n_records: Nat, n_anchored: Nat, n_agreement: Nat, status: AtomicStatus}

type AtomicParts is Data:
  AtomicParts{subject_txid: +List<U32>, inner: BeefWire.BeefV2}

type InputRef is Data:
  InputRef{txid: +List<U32>, vout: U32}

type Vertex is Data:
  VertexRaw{txid: +List<U32>, n_outputs: Nat, inputs: +List<InputRef>, bump_index: BeefWire.BumpIndex}
  VertexAgreement{txid: +List<U32>}

type IndexOut is Data:
  IndexFail{error: AtomicError}
  IndexOk{vertices: +List<Vertex>}

type VertexFind is Data:
  VertexMissing{}
  VertexAgreementFound{}
  VertexRawFound{n_outputs: Nat, inputs: +List<InputRef>, bump_index: BeefWire.BumpIndex}

type WalkOut is Data:
  WalkFail{error: AtomicError}
  WalkOk{visited: +List<+List<U32>>, n_anchored: Nat, n_agreement: Nat, any_unverified: Bool, any_agreement: Bool}

type Step is Data:
  StepFail{}
  StepOk{vertex: Vertex, txid: +List<U32>}

type ExpandStep is Data:
  ExpandReady{stack: +List<+List<U32>>, any_agreement: Bool}
  ExpandFail{error: AtomicError}

type WalkStep is Data:
  WalkStepFail{error: AtomicError}
  WalkStepOk{stack: +List<+List<U32>>, visited: +List<+List<U32>>, n_anchored: Nat, n_agreement: Nat, any_unverified: Bool, any_agreement: Bool}

# --- local list helpers ---

def andb(a: Bool, b: Bool) -> Bool:
  match a:
    case True{}:
      b
    case False{}:
      False{}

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

def txid_listed.or(a: Bool, b: Bool) -> Bool:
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
      txid_listed.or(list_eq(h, txid, True{}), txid_listed(txid, t))

def input_ref_go(+inputs: +List<TBytes.TxInBytes>, +acc: +List<InputRef>) -> +List<InputRef>:
  match inputs:
    case Nil{}:
      List.reverse(&2, InputRef, acc)
    case Con{TBytes.TxInBytes{prevout, script_sig, sequence}, t}:
      match prevout:
        case Prevout.Outpoint{txid, vout}:
          input_ref_go(t, Con{InputRef{txid, vout}, acc})

def input_ref_list(+inputs: +List<TBytes.TxInBytes>) -> +List<InputRef>:
  input_ref_go(inputs, Nil{})

def record_txid(+rec: BeefWire.BeefV2Record) -> +List<U32>:
  match rec:
    case BeefWire.RawBeefV2{tx, _}:
      Hash.hash256(TBytes.serialize(tx))
    case BeefWire.TxidOnlyV2{txid}:
      txid

def vertex_of.raw2(+version: U32, +inputs: +List<TBytes.TxInBytes>, +outputs: +List<TBytes.TxOutBytes>, locktime: U32, bump_index: BeefWire.BumpIndex, n_outs: Nat, +ids: +List<InputRef>) -> Vertex:
  VertexRaw{Hash.hash256(TBytes.serialize(TBytes.TransactionBytes{version, inputs, outputs, locktime})), n_outs, ids, bump_index}

def vertex_of.raw(+version: U32, +inputs: +List<TBytes.TxInBytes>, +outputs: +List<TBytes.TxOutBytes>, locktime: U32, bump_index: BeefWire.BumpIndex) -> Vertex:
  vertex_of.raw2(version, inputs, outputs, locktime, bump_index, List.length(&2, TBytes.TxOutBytes, outputs), input_ref_list(inputs))

def vertex_of(+rec: BeefWire.BeefV2Record) -> Vertex:
  match rec:
    case BeefWire.RawBeefV2{tx, bump_index}:
      match tx:
        case TBytes.TransactionBytes{version, inputs, outputs, locktime}:
          vertex_of.raw(version, inputs, outputs, locktime, bump_index)
    case BeefWire.TxidOnlyV2{txid}:
      VertexAgreement{txid}

def vertex_txid(+v: Vertex) -> +List<U32>:
  match v:
    case VertexRaw{txid, _, _, _}:
      txid
    case VertexAgreement{txid}:
      txid

# --- build vertices once over indexed records (dedupe at build time) ---

def verts_txids(+vs: +List<Vertex>) -> +List<+List<U32>>:
  match vs:
    case Nil{}:
      Nil{}
    case Con{h, t}:
      Con{vertex_txid(h), verts_txids(t)}

def build_index.mk_step.go(+v: Vertex, dup: Bool) -> Step:
  match dup:
    case True{}:
      StepFail{}
    case False{}:
      StepOk{v, vertex_txid(v)}

def build_index.mk_step(+t: +List<BeefWire.BeefV2Record>, +vertices: +List<Vertex>, +seen: +List<+List<U32>>, +v: Vertex) -> Step:
  build_index.mk_step.go(v, txid_listed(vertex_txid(v), seen))

def build_index_seed(+t: +List<BeefWire.BeefV2Record>) -> BeefWire.BeefV2Record:
  match t:
    case Con{h, _}:
      h
    case Nil{}:
      BeefWire.TxidOnlyV2{Nil{}}

def build_index.go(+records: +List<BeefWire.BeefV2Record>, +vertices: +List<Vertex>, +seen: +List<+List<U32>>, +step: Step) -> IndexOut:
  match records:
    case Nil{}:
      IndexOk{List.reverse(&2, Vertex, vertices)}
    case Con{h, t}:
      match step:
        case StepFail{}:
          IndexFail{DuplicateTxid{}}
        case StepOk{vertex, txid}:
          build_index.go(t, Con{vertex, vertices}, Con{txid, seen}, build_index.mk_step(t, Con{vertex, vertices}, Con{txid, seen}, vertex_of(build_index_seed(t))))

def build_index(+records: +List<BeefWire.BeefV2Record>) -> IndexOut:
  build_index.go(records, Nil{}, Nil{}, build_index.mk_step(records, Nil{}, Nil{}, vertex_of(build_index_seed(records))))

# --- vertex lookup by txid ---

def find_vertex.raw(n_outputs: Nat, +inputs: +List<InputRef>, bump_index: BeefWire.BumpIndex, +found: VertexFind, ok: Bool) -> VertexFind:
  match ok:
    case True{}:
      VertexRawFound{n_outputs, inputs, bump_index}
    case False{}:
      found

def find_vertex.agr(+found: VertexFind, ok: Bool) -> VertexFind:
  match ok:
    case True{}:
      VertexAgreementFound{}
    case False{}:
      found

def find_vertex.pick(+v: Vertex, +find: +List<U32>, +found: VertexFind) -> VertexFind:
  match v:
    case VertexRaw{txid, n_outputs, inputs, bump_index}:
      find_vertex.raw(n_outputs, inputs, bump_index, found, list_eq(txid, find, True{}))
    case VertexAgreement{txid}:
      find_vertex.agr(found, list_eq(txid, find, True{}))

def find_vertex.go(+vertices: +List<Vertex>, +find: +List<U32>, +found: VertexFind) -> VertexFind:
  match vertices:
    case Nil{}:
      found
    case Con{h, t}:
      find_vertex.go(t, find, find_vertex.pick(h, find, found))

def find_vertex(+vertices: +List<Vertex>, +find: +List<U32>) -> VertexFind:
  find_vertex.go(vertices, find, VertexMissing{})


# --- closure walk (fuel-bounded self-recursion; state lives in the carrier) ---

def closure.expand.range.go(+stack: +List<+List<U32>>, +ptxid: +List<U32>, aa: Bool, ok: Bool) -> ExpandStep:
  match ok:
    case True{}:
      ExpandReady{Con{ptxid, stack}, aa}
    case False{}:
      ExpandFail{OutOfRangeVout{}}

def closure.expand.range(+stack: +List<+List<U32>>, +ptxid: +List<U32>, vout: U32, parent_outs: Nat, aa: Bool) -> ExpandStep:
  closure.expand.range.go(stack, ptxid, aa, Graph.outputs_in_range(vout, parent_outs))

def closure.expand.absent(+stack: +List<+List<U32>>, ok: Bool) -> ExpandStep:
  match ok:
    case True{}:
      ExpandReady{stack, True{}}
    case False{}:
      ExpandFail{MissingDependency{}}

def closure.expand.found(+stack: +List<+List<U32>>, +known: +List<+List<U32>>, +ptxid: +List<U32>, +vout: U32, aa: Bool, +found: VertexFind) -> ExpandStep:
  match found:
    case VertexMissing{}:
      closure.expand.absent(stack, txid_listed(ptxid, known))
    case VertexAgreementFound{}:
      ExpandReady{Con{ptxid, stack}, True{}}
    case VertexRawFound{n_outputs, inputs, bump_index}:
      closure.expand.range(stack, ptxid, vout, n_outputs, aa)

def closure.expand.one(+h: InputRef, +stack: +List<+List<U32>>, +vertices: +List<Vertex>, +known: +List<+List<U32>>, aa: Bool) -> ExpandStep:
  match h:
    case InputRef{txid, vout}:
      closure.expand.found(stack, known, txid, vout, aa, find_vertex(vertices, txid))

def closure.expand.go(+inputs: +List<InputRef>, +stack: +List<+List<U32>>, +vertices: +List<Vertex>, +known: +List<+List<U32>>, +na: Nat, +ag: Nat, +au: Bool, +visited: +List<+List<U32>>, +step: ExpandStep) -> WalkStep:
  match inputs:
    case Nil{}:
      match step:
        case ExpandReady{s, aa}:
          WalkStepOk{s, visited, na, ag, au, aa}
        case ExpandFail{error}:
          WalkStepFail{error}
    case Con{h, t}:
      match step:
        case ExpandFail{error}:
          WalkStepFail{error}
        case ExpandReady{s, aa}:
          closure.expand.go(t, s, vertices, known, na, ag, au, visited, closure.expand.one(h, s, vertices, known, aa))

def closure.expand(+inputs: +List<InputRef>, +stack: +List<+List<U32>>, +vertices: +List<Vertex>, +known: +List<+List<U32>>, +na: Nat, +ag: Nat, +au: Bool, aa: Bool, +visited: +List<+List<U32>>) -> WalkStep:
  closure.expand.go(inputs, stack, vertices, known, na, ag, au, visited, ExpandReady{stack, aa})

def closure.visit.agr(+h: +List<U32>, +rest: +List<+List<U32>>, +known: +List<+List<U32>>, +visited: +List<+List<U32>>, +na: Nat, +ag: Nat, +au: Bool, ok: Bool) -> WalkStep:
  match ok:
    case True{}:
      WalkStepOk{rest, visited, na, (ag + 1n : Nat), au, True{}}
    case False{}:
      WalkStepFail{MissingDependency{}}

def closure.visit.raw.check(+rest: +List<+List<U32>>, +vertices: +List<Vertex>, +known: +List<+List<U32>>, +visited: +List<+List<U32>>, na: Nat, n2: Nat, ag: Nat, au2: Bool, aa: Bool, +inputs: +List<InputRef>, member_verified: Bool) -> WalkStep:
  match member_verified:
    case True{}:
      # bump-verified mined ancestor: its ancestry is covered by the root
      WalkStepOk{rest, visited, n2, ag, au2, aa}
    case False{}:
      closure.expand(inputs, rest, vertices, known, n2, ag, au2, aa, visited)

def closure.visit.raw(+rest: +List<+List<U32>>, +h: +List<U32>, +vertices: +List<Vertex>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView, +known: +List<+List<U32>>, +visited: +List<+List<U32>>, +na: Nat, +ag: Nat, +au: Bool, aa: Bool, +inputs: +List<InputRef>, bump_index: BeefWire.BumpIndex, +outcome: Graph.BumpOutcome) -> WalkStep:
  match outcome:
    case Graph.BumpFail{error}:
      WalkStepFail{Graph{error}}
    case Graph.BumpOk{n_anchored, any_unverified}:
      closure.visit.raw.check(rest, vertices, known, visited, na, n_anchored, ag, any_unverified, aa, inputs, Nat.is_lt(na, n_anchored))

def closure.visit.visit(+h: +List<U32>, +rest: +List<+List<U32>>, +vertices: +List<Vertex>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView, +known: +List<+List<U32>>, +visited: +List<+List<U32>>, +na: Nat, +ag: Nat, +au: Bool, aa: Bool, strict: Bool, +found: VertexFind) -> WalkStep:
  match found:
    case VertexMissing{}:
      WalkStepFail{MissingDependency{}}
    case VertexAgreementFound{}:
      closure.visit.agr(h, rest, known, visited, na, ag, au, txid_listed(h, known))
    case VertexRawFound{n_outputs, inputs, bump_index}:
      closure.visit.raw(rest, h, vertices, bumps, view, known, visited, na, ag, au, aa, inputs, bump_index, Graph.graph_bump_mode(bump_index, h, bumps, view, na, au, strict))

def closure.visit(+h: +List<U32>, +rest: +List<+List<U32>>, +vertices: +List<Vertex>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView, +known: +List<+List<U32>>, +visited: +List<+List<U32>>, +na: Nat, +ag: Nat, +au: Bool, aa: Bool, strict: Bool, already: Bool) -> WalkStep:
  match already:
    case True{}:
      WalkStepOk{rest, visited, na, ag, au, aa}
    case False{}:
      closure.visit.visit(h, rest, vertices, bumps, view, known, Con{h, visited}, na, ag, au, aa, strict, find_vertex(vertices, h))

def closure.go_mode(fuel: Nat, +step: WalkStep, +vertices: +List<Vertex>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView, +known: +List<+List<U32>>, +strict: Bool) -> WalkOut:
  match fuel:
    case 0n:
      WalkFail{MissingDependency{}}
    case 1n+q:
      match step:
        case WalkStepFail{error}:
          WalkFail{error}
        case WalkStepOk{stack, visited, n_anchored, n_agreement, any_unverified, any_agreement}:
          match stack:
            case Nil{}:
              WalkOk{visited, n_anchored, n_agreement, any_unverified, any_agreement}
            case Con{h, rest}:
              closure.go_mode(q, closure.visit(h, rest, vertices, bumps, view, known, visited, n_anchored, n_agreement, any_unverified, any_agreement, strict, txid_listed(h, visited)), vertices, bumps, view, known, strict)

def closure.go(fuel: Nat, step: WalkStep, vertices: +List<Vertex>, bumps: +List<BumpWire.Bump>, view: Spv.ChainView, known: +List<+List<U32>>) -> WalkOut:
  closure.go_mode(fuel, step, vertices, bumps, view, known, True{})

# --- exact Atomic header codec ---

def take_bytes.go(fuel: Nat, +xs: +List<U32>, +acc: +List<U32>) -> +List<U32>:
  match fuel:
    case 0n:
      List.reverse(&2, U32, acc)
    case 1n+q:
      match xs:
        case Nil{}:
          List.reverse(&2, U32, acc)
        case Con{h, t}:
          take_bytes.go(q, t, h <> acc)

def take_bytes(n: Nat, +xs: +List<U32>) -> +List<U32>:
  take_bytes.go(n, xs, Nil{})

def prefix_ok(+xs: +List<U32>) -> Bool:
  match xs:
    case Con{1, Con{1, Con{1, Con{1, Nil{}}}}}:
      True{}
    case _:
      False{}

# Inner trailing bytes are the Atomic-level Trailing{} arm (exact
# diagnostic), not wrapped Inner{}: bytes after the inner BEEF stream are
# trailing bytes of the Atomic package itself.
def atomic_error_of_wire(e: BeefWire.BeefWireError) -> AtomicError:
  match e:
    case BeefWire.Trailing{}:
      Trailing{}
    case _:
      Inner{e}

def atomic_parse.subject2(+subject: +List<U32>, r: Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV2>) -> Result<&2, &2, AtomicError, AtomicParts>:
  match r:
    case Fail{e}:
      Fail{atomic_error_of_wire(e)}
    case Done{beef}:
      Done{AtomicParts{subject, beef}}

def atomic_parse.v1(r: Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV1>) -> Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV2>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{inner}:
      Done{Graph.project_v1(inner)}

def atomic_parse.version(+inner: +List<U32>, +subject: +List<U32>, is_v1: Bool) -> Result<&2, &2, AtomicError, AtomicParts>:
  match is_v1:
    case True{}:
      atomic_parse.subject2(subject, atomic_parse.v1(BeefWire.deserialize_checked(inner)))
    case False{}:
      atomic_parse.subject2(subject, BeefWire.deserialize_v2_checked(inner))

def atomic_parse.subject(+inner: +List<U32>, +subject: +List<U32>) -> Result<&2, &2, AtomicError, AtomicParts>:
  atomic_parse.version(inner, subject, list_eq(take_bytes(4n, inner), [1, 0, 190, 239], True{}))

# Parse-side subject byte domain (mirrors atomic_serialize below): a
# 32-element subject carrying a non-byte word rejects as BadPrefix{}.
# Reachable only from typed callers (hex-decoded bytes are always < 256);
# hex inputs are unaffected. The Atomic-level Trailing{} arm stays
# reachable via atomic_error_of_wire and atomic_serialize.subject_len.
def atomic_parse.subject_ok(+inner: +List<U32>, +subject: +List<U32>, ok: Bool) -> Result<&2, &2, AtomicError, AtomicParts>:
  match ok:
    case True{}:
      atomic_parse.subject(inner, subject)
    case False{}:
      Fail{BadPrefix{}}

def atomic_parse.split.go(+bs: +List<U32>, ok: Bool) -> Result<&2, &2, AtomicError, AtomicParts>:
  match ok:
    case True{}:
      +subject = take_bytes(32n, Validated.drop_n(4n, bs))
      atomic_parse.subject_ok(Validated.drop_n(36n, bs), subject, Validated.bytes_ok(subject))
    case False{}:
      Fail{BadPrefix{}}

def atomic_parse.split(+bs: +List<U32>) -> Result<&2, &2, AtomicError, AtomicParts>:
  atomic_parse.split.go(bs, prefix_ok(take_bytes(4n, bs)))

def atomic_parse.go2(+bs: +List<U32>, too_short: Bool) -> Result<&2, &2, AtomicError, AtomicParts>:
  match too_short:
    case True{}:
      Fail{Truncated{}}
    case False{}:
      atomic_parse.split(bs)

def atomic_parse.go(+bs: +List<U32>, len: Nat) -> Result<&2, &2, AtomicError, AtomicParts>:
  atomic_parse.go2(bs, Nat.is_lt(len, 36n))

def atomic_parse(+bs: +List<U32>) -> Result<&2, &2, AtomicError, AtomicParts>:
  atomic_parse.go(bs, List.length(&2, U32, bs))

# Checked Atomic serializer: the subject must be exactly 32 bytes
# (Truncated{} below, Trailing{} above, BadPrefix{} for a non-byte word)
# and the inner package must pass the checked V2 serializer; no bytes are
# returned on any failure. This guards typed callers that bypass the
# wire parser (and the C/JS host boundary checks) entirely. The inner
# V2 count-fits-U32 gate (BeefWire.serialize_v2) applies transitively to
# nBUMPs/nTransactions, so no separate Atomic count check is needed.
def atomic_serialize.inner(+subject_txid: +List<U32>, +inner: BeefWire.BeefV2, r: Result<&2, &2, BeefWire.BeefWireError, +List<U32>>) -> Result<&2, &2, AtomicError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{Inner{e}}
    case Done{bs}:
      Done{List.append(&2, U32, [1, 1, 1, 1], List.append(&2, U32, subject_txid, bs))}

def atomic_serialize.bytes_ok(+subject_txid: +List<U32>, +inner: BeefWire.BeefV2, ok: Bool) -> Result<&2, &2, AtomicError, +List<U32>>:
  match ok:
    case False{}:
      Fail{BadPrefix{}}
    case True{}:
      atomic_serialize.inner(subject_txid, inner, BeefWire.serialize_v2(inner))

def atomic_serialize.subject_len(+subject_txid: +List<U32>, +inner: BeefWire.BeefV2, small: Bool, big: Bool) -> Result<&2, &2, AtomicError, +List<U32>>:
  match small:
    case True{}:
      Fail{Truncated{}}
    case False{}:
      match big:
        case True{}:
          Fail{Trailing{}}
        case False{}:
          atomic_serialize.bytes_ok(subject_txid, inner, Validated.bytes_ok(subject_txid))

def atomic_serialize(+subject_txid: +List<U32>, +inner: BeefWire.BeefV2) -> Result<&2, &2, AtomicError, +List<U32>>:
  atomic_serialize.subject_len(subject_txid, inner,
    Nat.is_lt(List.length(&2, U32, subject_txid), 32n), Nat.is_lt(32n, List.length(&2, U32, subject_txid)))

# --- input-count cap for the DFS fuel ---

def count_inputs_go(+vertices: +List<Vertex>, acc: Nat) -> Nat:
  match vertices:
    case Nil{}:
      acc
    case Con{v, t}:
      match v:
        case VertexRaw{txid, n_outputs, inputs, bump_index}:
          count_inputs_go(t, (List.length(&2, InputRef, inputs) + acc : Nat))
        case VertexAgreement{txid}:
          count_inputs_go(t, acc)

def count_inputs(+vertices: +List<Vertex>) -> Nat:
  count_inputs_go(vertices, 0n)

# --- statuses and terminal compare ---

def atomic_status.bumped(none: Bool) -> AtomicStatus:
  match none:
    case True{}:
      AtomicStructural{}
    case False{}:
      AtomicVerified{}

def atomic_status.agreement(n_anchored: Nat, any_agreement: Bool) -> AtomicStatus:
  match any_agreement:
    case True{}:
      AtomicStructural{}
    case False{}:
      atomic_status.bumped(Nat.is_eq(n_anchored, 0n))

def atomic_status(any_unverified: Bool, n_anchored: Nat, any_agreement: Bool) -> AtomicStatus:
  match any_unverified:
    case True{}:
      AtomicUntrustedAnchor{}
    case False{}:
      atomic_status.agreement(n_anchored, any_agreement)

def all_visited.and(a: Bool, b: Bool) -> Bool:
  match a:
    case True{}:
      b
    case False{}:
      False{}

def all_visited.go(+vertices: +List<Vertex>, +visited: +List<+List<U32>>, acc: Bool) -> Bool:
  match vertices:
    case Nil{}:
      acc
    case Con{h, t}:
      match h:
        case VertexRaw{txid, _, _, _}:
          all_visited.go(t, visited, all_visited.and(acc, txid_listed(txid, visited)))
        case VertexAgreement{txid}:
          all_visited.go(t, visited, all_visited.and(acc, txid_listed(txid, visited)))

def all_visited(+vertices: +List<Vertex>, +visited: +List<+List<U32>>) -> Bool:
  all_visited.go(vertices, visited, True{})

def mk_atomic_ok(+subject_txid: +List<U32>, +vertices: +List<Vertex>, +n_anchored: Nat, +n_agreement: Nat, any_unverified: Bool, any_agreement: Bool) -> AtomicOk:
  AtomicOk{subject_txid, List.length(&2, Vertex, vertices), n_anchored, n_agreement, atomic_status(any_unverified, n_anchored, any_agreement)}

def verify_atomic.walk.visited(+subject_txid: +List<U32>, +vertices: +List<Vertex>, +n_anchored: Nat, +n_agreement: Nat, any_unverified: Bool, any_agreement: Bool, ok: Bool) -> Result<&2, &2, AtomicError, AtomicOk>:
  match ok:
    case True{}:
      Done{mk_atomic_ok(subject_txid, vertices, n_anchored, n_agreement, any_unverified, any_agreement)}
    case False{}:
      Fail{UnrelatedTransaction{}}

def verify_atomic.walk(+view: Spv.ChainView, +known: +List<+List<U32>>, +subject_txid: +List<U32>, +vertices: +List<Vertex>, +bumps: +List<BumpWire.Bump>, +r: WalkOut) -> Result<&2, &2, AtomicError, AtomicOk>:
  match r:
    case WalkFail{error}:
      Fail{error}
    case WalkOk{visited, n_anchored, n_agreement, any_unverified, any_agreement}:
      verify_atomic.walk.visited(subject_txid, vertices, n_anchored, n_agreement, any_unverified, any_agreement, all_visited(vertices, visited))

def inputs_follow_order(+inputs: +List<InputRef>, +remaining: +List<+List<U32>>) -> Bool:
  match inputs:
    case Nil{}:
      True{}
    case Con{InputRef{txid, _}, rest}:
      Bool.not(txid_listed(txid, remaining)) && inputs_follow_order(rest, remaining)

def ordered_spends.raw(shape: Bool, +tx: TBytes.TransactionBytes, +spent: +List<+List<U32>>) -> Graph.InputsOut:
  match shape:
    case False{}:
      Graph.InputsFail{Graph.BadTransaction{}}
    case True{}:
      match tx:
        case TBytes.TransactionBytes{_, tx_inputs, _, _}:
          Graph.track_outpoints(tx_inputs, Graph.InputsOk{spent})

def ordered_spends.record(+rec: BeefWire.BeefV2Record, +spent: +List<+List<U32>>) -> Graph.InputsOut:
  match rec:
    case BeefWire.TxidOnlyV2{txid}:
      Graph.InputsOk{spent}
    case BeefWire.RawBeefV2{tx, _}:
      ordered_spends.raw(TBytes.valid_transaction(tx), tx, spent)

def ordered_spends.order(+step: Graph.InputsOut, follows: Bool) -> Graph.InputsOut:
  match follows:
    case True{}:
      step
    case False{}:
      Graph.InputsFail{Graph.MissingDependency{}}

def ordered_spends.error(e: Graph.GraphError) -> Result<&2, &2, AtomicError, Unit>:
  match e:
    case Graph.MissingDependency{}:
      Fail{MissingDependency{}}
    case _:
      Fail{Graph{e}}

def ordered_spends.vertex(+v: Vertex, +rec: BeefWire.BeefV2Record, +ids: +List<+List<U32>>, +spent: +List<+List<U32>>) -> Graph.InputsOut:
  match v:
    case VertexRaw{_, _, inputs, _}:
      ordered_spends.order(ordered_spends.record(rec, spent), inputs_follow_order(inputs, ids))
    case VertexAgreement{_}:
      Graph.InputsOk{spent}

def ordered_spends.go(+recs: +List<BeefWire.BeefV2Record>, +step: Graph.InputsOut, +vertices: +List<Vertex>, +ids: +List<+List<U32>>) -> Result<&2, &2, AtomicError, Unit>:
  match recs:
    case Nil{}:
      match step:
        case Graph.InputsFail{e}:
          ordered_spends.error(e)
        case Graph.InputsOk{_}:
          Done{Unit{}}
    case Con{rec, rest}:
      match step:
        case Graph.InputsFail{e}:
          ordered_spends.error(e)
        case Graph.InputsOk{spent}:
          match vertices:
            case Nil{}:
              Fail{MissingDependency{}}
            case Con{v, tail}:
              match ids:
                case Nil{}:
                  Fail{MissingDependency{}}
                case Con{_, next_ids}:
                  ordered_spends.go(rest, ordered_spends.vertex(v, rec, ids, spent), tail, next_ids)

def verify_atomic.subject.walk(+view: Spv.ChainView, +known: +List<+List<U32>>, +subject_txid: +List<U32>, +bumps: +List<BumpWire.Bump>, +vertices: +List<Vertex>, strict: Bool, ordered: Result<&2, &2, AtomicError, Unit>) -> Result<&2, &2, AtomicError, AtomicOk>:
  match ordered:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      +fuel = (count_inputs(vertices) + List.length(&2, Vertex, vertices) + 2n : Nat)
      initial : WalkStep = WalkStepOk{Con{subject_txid, Nil{}}, Nil{}, 0n, 0n, False{}, False{}}
      verify_atomic.walk(view, known, subject_txid, vertices, bumps, closure.go_mode(fuel, initial, vertices, bumps, view, known, strict))

def verify_atomic.subject.seed(+view: Spv.ChainView, +known: +List<+List<U32>>, +subject_txid: +List<U32>, +bumps: +List<BumpWire.Bump>, +vertices: +List<Vertex>, +recs: +List<BeefWire.BeefV2Record>, strict: Bool, found: VertexFind) -> Result<&2, &2, AtomicError, AtomicOk>:
  match found:
    case VertexMissing{}:
      Fail{MissingSubject{}}
    case _:
      verify_atomic.subject.walk(view, known, subject_txid, bumps, vertices, strict, ordered_spends.go(recs, Graph.InputsOk{Nil{}}, vertices, verts_txids(vertices)))

def verify_atomic.records(+view: Spv.ChainView, +known: +List<+List<U32>>, +subject_txid: +List<U32>, +bumps: +List<BumpWire.Bump>, +recs: +List<BeefWire.BeefV2Record>, strict: Bool, r: IndexOut) -> Result<&2, &2, AtomicError, AtomicOk>:
  match r:
    case IndexFail{error}:
      Fail{error}
    case IndexOk{+vertices}:
      verify_atomic.subject.seed(view, known, subject_txid, bumps, vertices, recs, strict, find_vertex(vertices, subject_txid))

def verify_atomic.inner(+view: Spv.ChainView, +known: +List<+List<U32>>, +subject_txid: +List<U32>, +inner: BeefWire.BeefV2, strict: Bool) -> Result<&2, &2, AtomicError, AtomicOk>:
  match inner:
    case BeefWire.BeefV2{+bumps, +txs}:
      verify_atomic.records(view, known, subject_txid, bumps, txs, strict, build_index(txs))

def verify_atomic.go(+view: Spv.ChainView, +known: +List<+List<U32>>, strict: Bool, r: Result<&2, &2, AtomicError, AtomicParts>) -> Result<&2, &2, AtomicError, AtomicOk>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{parts}:
      match parts:
        case AtomicParts{subject_txid, inner}:
          verify_atomic.inner(view, known, subject_txid, inner, strict)

# Verify the exact subject closure and proof of work for each supplied header.
def verify_atomic(+bs: +List<U32>, +view: Spv.ChainView, +known: +List<+List<U32>>) -> Result<&2, &2, AtomicError, AtomicOk>:
  verify_atomic.go(view, known, True{}, atomic_parse(bs))

# Historical fixture headers only demonstrate linkage. Real callers use
# verify_atomic to authenticate the supplied headers' proof of work.
def verify_atomic_linkage_fixture(+bs: +List<U32>, +view: Spv.ChainView, +known: +List<+List<U32>>) -> Result<&2, &2, AtomicError, AtomicOk>:
  verify_atomic.go(view, known, False{}, atomic_parse(bs))


# ==========================================================================
# Fixtures (closed conformance constructions; synthetic but wire-faithful)
#
# Graph used by the lanes:
#   A : coinbase-like parent (no inputs, one 100-sat output)
#   U : spends (forged_leaf, 0); can carry bump_x (block 3000)
#   M : spends A:0 (or U:0 via fixture_tx_m_u) — subject in most lanes
# Txids pinned against an independent Python SHA-256d oracle
# (.scratch/atomic_txids.py); the module-level serialization is cross-checked
# against these literals in the executor probe.
# ==========================================================================

def satoshis8(+lo: U32) -> +List<U32>:
  [lo, 0, 0, 0, 0, 0, 0, 0]

def script34(+a: U32) -> +List<U32>:
  [a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a, a]

def zeros32() -> +List<U32>:
  [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]

def h1_root() -> +List<U32>:
  [17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17]

def bad_prev() -> +List<U32>:
  [51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51]

def wrong_root() -> +List<U32>:
  [19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19]

def forged_leaf() -> +List<U32>:
  [99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99]

def txid_a() -> +List<U32>:
  [179, 136, 225, 177, 5, 92, 244, 163, 207, 254, 174, 234, 32, 217, 222, 129, 131, 55, 34, 13, 6, 232, 106, 128, 14, 109, 76, 207, 133, 201, 87, 189]

def txid_m() -> +List<U32>:
  [60, 232, 44, 219, 246, 20, 219, 201, 110, 181, 22, 217, 165, 21, 255, 210, 59, 200, 72, 65, 234, 34, 149, 191, 6, 208, 229, 229, 149, 41, 200, 166]

def txid_n() -> +List<U32>:
  [193, 196, 104, 224, 235, 28, 17, 160, 12, 95, 83, 83, 52, 194, 90, 166, 254, 79, 192, 16, 108, 215, 110, 157, 97, 125, 33, 207, 49, 83, 226, 119]

def txid_u() -> +List<U32>:
  [13, 31, 26, 127, 208, 219, 200, 69, 159, 154, 248, 245, 105, 18, 150, 66, 200, 201, 119, 232, 131, 81, 65, 168, 80, 240, 73, 12, 102, 3, 16, 244]

def txid_m_u() -> +List<U32>:
  [235, 236, 227, 64, 158, 26, 83, 58, 134, 159, 193, 160, 226, 180, 252, 193, 212, 148, 143, 219, 90, 181, 74, 255, 143, 119, 123, 49, 235, 73, 123, 71]

def fixture_tx_a() -> TBytes.TransactionBytes:
  TBytes.TransactionBytes{1, Nil{}, Con{TBytes.TxOutBytes{satoshis8(100), script34(170)}, Nil{}}, 0}

def fixture_tx_u() -> TBytes.TransactionBytes:
  TBytes.TransactionBytes{7, Con{TBytes.TxInBytes{Prevout.Outpoint{forged_leaf(), 0}, Nil{}, 4294967295}, Nil{}}, Con{TBytes.TxOutBytes{satoshis8(7), script34(187)}, Nil{}}, 0}

def fixture_tx_m() -> TBytes.TransactionBytes:
  TBytes.TransactionBytes{3, Con{TBytes.TxInBytes{Prevout.Outpoint{txid_a(), 0}, Nil{}, 4294967295}, Nil{}}, Con{TBytes.TxOutBytes{satoshis8(10), script34(187)}, Nil{}}, 0}

def fixture_tx_m_u() -> TBytes.TransactionBytes:
  TBytes.TransactionBytes{8, Con{TBytes.TxInBytes{Prevout.Outpoint{txid_u(), 0}, Nil{}, 4294967295}, Nil{}}, Con{TBytes.TxOutBytes{satoshis8(10), script34(187)}, Nil{}}, 0}

def fixture_tx_n() -> TBytes.TransactionBytes:
  TBytes.TransactionBytes{5, Con{TBytes.TxInBytes{Prevout.Outpoint{txid_m(), 0}, Nil{}, 4294967295}, Nil{}}, Con{TBytes.TxOutBytes{satoshis8(5), script34(187)}, Nil{}}, 0}

# Txids pinned against an independent Python SHA-256d oracle
# (.scratch/atomic_txids.py)





def fixture_h1() -> Spv.BlockHeader:
  Spv.BlockHeader{1, zeros32(), h1_root(), 1763000000, 504365055, 111}

def fixture_h1_u() -> Spv.BlockHeader:
  Spv.BlockHeader{1, zeros32(), txid_u(), 1763000000, 504365055, 111}

def fixture_h2() -> Spv.BlockHeader:
  Spv.BlockHeader{1, Spv.header_id(fixture_h1()), txid_m(), 1763000060, 504365055, 222}

def fixture_h2_bad_root() -> Spv.BlockHeader:
  Spv.BlockHeader{1, Spv.header_id(fixture_h1()), wrong_root(), 1763000060, 504365055, 222}

def fixture_h2_bad_link() -> Spv.BlockHeader:
  Spv.BlockHeader{1, bad_prev(), txid_m(), 1763000060, 504365055, 222}

# BUMPs for the anchored lanes (marked level-0 leaf == the record's txid).
def bump_m() -> BumpWire.Bump:
  BumpWire.Bump{U64.U64{3001, 0}, 1, Con{Con{BumpWire.Leaf{U64.U64{0, 0}, 2, txid_m()}, Nil{}}, Nil{}}}

def bump_x() -> BumpWire.Bump:
  BumpWire.Bump{U64.U64{3000, 0}, 1, Con{Con{BumpWire.Leaf{U64.U64{0, 0}, 2, txid_u()}, Nil{}}, Nil{}}}

def bump_forged() -> BumpWire.Bump:
  BumpWire.Bump{U64.U64{3001, 0}, 1, Con{Con{BumpWire.Leaf{U64.U64{0, 0}, 2, forged_leaf()}, Nil{}}, Nil{}}}

# Records and BEEFs.
def rec_a() -> BeefWire.BeefV2Record:
  BeefWire.RawBeefV2{fixture_tx_a(), BeefWire.NoBump{}}

def rec_a2() -> BeefWire.BeefV2Record:
  BeefWire.RawBeefV2{fixture_tx_a(), BeefWire.NoBump{}}

def rec_a_txid_only() -> BeefWire.BeefV2Record:
  BeefWire.TxidOnlyV2{txid_a()}

def rec_u_bumped() -> BeefWire.BeefV2Record:
  BeefWire.RawBeefV2{fixture_tx_u(), BeefWire.BumpAt{0n}}

def rec_u_unbumped() -> BeefWire.BeefV2Record:
  BeefWire.RawBeefV2{fixture_tx_u(), BeefWire.NoBump{}}

def rec_m_bumped() -> BeefWire.BeefV2Record:
  BeefWire.RawBeefV2{fixture_tx_m(), BeefWire.BumpAt{0n}}

def rec_m() -> BeefWire.BeefV2Record:
  BeefWire.RawBeefV2{fixture_tx_m(), BeefWire.NoBump{}}

def rec_m_badidx() -> BeefWire.BeefV2Record:
  BeefWire.RawBeefV2{fixture_tx_m(), BeefWire.BumpAt{5n}}

def rec_m_forget() -> BeefWire.BeefV2Record:
  BeefWire.RawBeefV2{fixture_tx_u(), BeefWire.BumpAt{0n}}

def rec_m_u() -> BeefWire.BeefV2Record:
  BeefWire.RawBeefV2{fixture_tx_m_u(), BeefWire.NoBump{}}

# subject = M; M bump-verified and A also in BEEF (allowed; A is in M's dep graph
# but unnecessary — visited. Here A is required since M needs its input.)
def v2_anchored() -> BeefWire.BeefV2:
  BeefWire.BeefV2{Con{bump_m(), Nil{}}, Con{rec_a(), Con{rec_m_bumped(), Nil{}}}}

# subject = M; M bump-verified alone (minimal Atomic object — ancestry covered by mined root)
def v2_subject_mined() -> BeefWire.BeefV2:
  BeefWire.BeefV2{Con{bump_m(), Nil{}}, Con{rec_m_bumped(), Nil{}}}

# subject = M (unmined); ancestor U bump-verified (terminates ancestry there)
def v2_termination() -> BeefWire.BeefV2:
  BeefWire.BeefV2{Con{bump_x(), Con{bump_m(), Nil{}}}, Con{rec_u_bumped(), Con{rec_m_u(), Nil{}}}}

# subject = M (unmined); ancestor U unmined and its parent absent -> MissingDependency
def v2_missing_ancestor() -> BeefWire.BeefV2:
  BeefWire.BeefV2{Nil{}, Con{rec_u_unbumped(), Con{rec_m_u(), Nil{}}}}

# subject = M (unmined); ancestor A present raw — both visited
def v2_full_raw() -> BeefWire.BeefV2:
  BeefWire.BeefV2{Nil{}, Con{rec_a(), Con{rec_m(), Nil{}}}}

# subject = M (unmined); ancestor A txid-only, covered by known set
def v2_agreement() -> BeefWire.BeefV2:
  BeefWire.BeefV2{Nil{}, Con{rec_a_txid_only(), Con{rec_m(), Nil{}}}}

# subject = M; M bump-verified with verified anchor CUTS the closure at M itself
# (a bump-verified ancestor covers its own ancestry). A is in the BEEF but is
# NOT in the closure -> Atomic kind must reject as UnrelatedTransaction{}.
def v2_anchored_full() -> BeefWire.BeefV2:
  BeefWire.BeefV2{Con{bump_m(), Nil{}}, Con{rec_a(), Con{rec_m_bumped(), Nil{}}}}

# same records, but tested with an untrusted anchor: the bump does not SPV
# verify, ancestry expands into A, records == closure -> accepted with
# UntrustedAnchor.
def v2_anchored_untrusted() -> BeefWire.BeefV2:
  BeefWire.BeefV2{Con{bump_m(), Nil{}}, Con{rec_a(), Con{rec_m_bumped(), Nil{}}}}

# subject = M (unmined); ancestor A txid-only, NOT covered -> MissingDependency
def v2_agreement_missing() -> BeefWire.BeefV2:
  BeefWire.BeefV2{Nil{}, Con{rec_a_txid_only(), Con{rec_m(), Nil{}}}}

# subject = M (unmined); extra record U unrelated (not in M's dep graph) -> UnrelatedTransaction
def v2_unrelated() -> BeefWire.BeefV2:
  BeefWire.BeefV2{Nil{}, Con{rec_u_unbumped(), Con{rec_a(), Con{rec_m(), Nil{}}}}}

# duplicate records
def v2_dup() -> BeefWire.BeefV2:
  BeefWire.BeefV2{Nil{}, Con{rec_a(), Con{rec_m(), Con{rec_a2(), Nil{}}}}}

# subject txid absent
def v2_missing_subject() -> BeefWire.BeefV2:
  BeefWire.BeefV2{Nil{}, Con{rec_a(), Nil{}}}


# bad bump index (txid present but index beyond bumps)
def v2_bad_bump_idx() -> BeefWire.BeefV2:
  BeefWire.BeefV2{Con{bump_m(), Nil{}}, Con{rec_a(), Con{rec_m_badidx(), Nil{}}}}

# forged bump: marked leaf is not the record's txid
def v2_forged_bump() -> BeefWire.BeefV2:
  BeefWire.BeefV2{Con{bump_forged(), Nil{}}, Con{rec_a(), Con{rec_m_bumped(), Nil{}}}}

# SPV lanes
def view_full() -> Spv.ChainView:
  Spv.ChainView{Spv.Anchor{Spv.TrustedAnchor{U64.U64{3000, 0}, Spv.header_id(fixture_h1())}}, U64.U64{3000, 0}, Con{fixture_h1(), Con{fixture_h2(), Nil{}}}}

# Checked-serializer fixture predicates (wave 6, bsv-av1e.34): the checked
# atomic_serialize returns a Result, so law statements unwrap it here.
def ser_missing_subject.done(r: Result<&2, &2, AtomicError, AtomicOk>) -> Bool:
  match r:
    case Fail{MissingSubject{}}:
      True{}
    case _:
      False{}

def ser_missing_subject.go(r: Result<&2, &2, AtomicError, +List<U32>>) -> Bool:
  match r:
    case Fail{_}:
      False{}
    case Done{+bs}:
      ser_missing_subject.done(verify_atomic(bs, view_full(), Nil{}))

def ser_missing_subject_ok() -> Bool:
  ser_missing_subject.go(atomic_serialize(txid_m(), v2_missing_subject()))

def atomic_serialize_done_bytes.go(r: Result<&2, &2, AtomicError, +List<U32>>) -> +List<U32>:
  match r:
    case Fail{_}:
      Nil{}
    case Done{+bs}:
      bs

def atomic_serialize_done_bytes() -> +List<U32>:
  atomic_serialize_done_bytes.go(atomic_serialize(txid_m(), v2_agreement()))

def view_no_anchor() -> Spv.ChainView:
  Spv.ChainView{Spv.NoAnchor{}, U64.U64{3000, 0}, Con{fixture_h1(), Con{fixture_h2(), Nil{}}}}

def view_u() -> Spv.ChainView:
  Spv.ChainView{Spv.Anchor{Spv.TrustedAnchor{U64.U64{3000, 0}, Spv.header_id(fixture_h1_u())}}, U64.U64{3000, 0}, Con{fixture_h1_u(), Nil{}}}

def view_untrusted_u() -> Spv.ChainView:
  Spv.ChainView{Spv.NoAnchor{}, U64.U64{3000, 0}, Con{fixture_h1_u(), Nil{}}}

def view_bad_root() -> Spv.ChainView:
  Spv.ChainView{Spv.Anchor{Spv.TrustedAnchor{U64.U64{3000, 0}, Spv.header_id(fixture_h1())}}, U64.U64{3000, 0}, Con{fixture_h1(), Con{fixture_h2_bad_root(), Nil{}}}}

def view_bad_link() -> Spv.ChainView:
  Spv.ChainView{Spv.Anchor{Spv.TrustedAnchor{U64.U64{3000, 0}, Spv.header_id(fixture_h1())}}, U64.U64{3000, 0}, Con{fixture_h1(), Con{fixture_h2_bad_link(), Nil{}}}}

def known_matching() -> +List<+List<U32>>:
  Con{txid_a(), Nil{}}

def known_wrong() -> +List<+List<U32>>:
  Con{forged_leaf(), Nil{}}
