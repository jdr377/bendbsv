import Base
import ../transactions/tx_bytes.bend as TBytes
import ../transactions/outpoint.bend as Prevout
import ../primitives/u64.bend as U64
import ../primitives/validated.bend as Validated
import ../primitives/hash.bend as Hash
import ../merkle/spv.bend as Spv
import ../merkle/bump_wire.bend as BumpWire
import ../merkle/bump_validate.bend as BumpValidate
import ./common.bend as Common

# ==============================================================================
# BRC-8 / BRC-13 transaction object boundaries (bsv-plan-cat-tx-envelopes)
# References: ReferenceRepos/BRCs/transactions/0008.md (Everett envelope)
#             ReferenceRepos/BRCs/transactions/0013.md (TXO)
#
# WHAT THIS MODULE IS
#   * BRC-8 (Everett-style Transaction Envelope): the named structural
#     boundary. Typed envelope records carrying raw transactions, SPV proof
#     attachments (BRC-10 shape, named fields only), mAPI attachments (opaque
#     payloads) and 80-byte block headers. Validates:
#       - root and every nested envelope: nonempty `rawTx` that deserializes
#         as a checked raw transaction;
#       - proof-or-inputs reference rule at EVERY level (the `inputs` object
#         is required unless `proof` is provided; BRC-8 §Specification);
#       - every `headers` entry decodes to exactly 80 bytes;
#       - every named attachment carries exactly 32 bytes where length is
#         pinned (SPV root/txid, mAPI txid);
#       - tree duplication: the same raw-transaction substance appearing more
#         than once anywhere in the tree requires `pruned: true` at the root,
#         otherwise DuplicateTreeReferenceWithoutPruned{} is returned.
#   * BRC-13 (TXO Transaction Object): the named structural boundary. Typed
#     Level-1 (tx / blk), Level-2 (in/out scripts with push data), Level-3
#     (graph edges) records. Validates:
#       - L1 tx hash exactly 32 bytes; raw tx bytes deserialize checked;
#       - optional blk hash exactly 32 bytes; blk index / time as checked U64;
#       - L2 each entry `i` equals its position in its array;
#       - L2 outgoing edge `i` equals the entry index; amount `v` as checked
#         two-word U64;
#       - L2 incoming edge hash exactly 32 bytes; edge index as Nat;
#       - L2 push-data field indices per kind are strictly increasing within
#         an entry (duplicate or out-of-order indices rejected).
#   * Authedness: NOTHING in either section is an authentication or inclusion
#     decision. Parsed signed bytes never prove ownership, agreement or
#     inclusion; SPV proof verification, BEEF/graph acceptance and mAPI
#     evaluation are supplied by the caller or returned Unavailable over the
#     explicit ports below. Evidence attachments are never accepted graph or
#     chain evidence by virtue of presence.
#
# WHAT THIS MODULE IS NOT
#   * Not the BEEF/Atomic-BEEF acceptance path (bsv-plan-beef-*). Graphs
#     delegate there; a proof attachment here is *presence*, not verification.
#   * Not a JSON parser; encoding-preserving raw bytes in, typed records out.
#   * The SPV proof attachment carries only the fields required for the named
#     boundary (root, txid, height); other BRC-10 fields are an explicit
#     ADAPTER duty (planning/requirements/tx-envelopes.md).
#   * No canonical re-ordering of anything; field order is the caller's.
# ==============================================================================

# ==============================================================================
# Shared helpers
# ==============================================================================

type EnvelopeError is Data:
  MissingRawTx{}
  RawTxUnparsable{}
  MissingProofAndInputs{}
  BadHeaderLength{}
  BadHashLength{}
  DuplicateTreeReferenceWithoutPruned{}

def notb(+b: Bool) -> Bool:
  match b:
    case True{}:
      False{}
    case False{}:
      True{}

def andb(+a: Bool, +b: Bool) -> Bool:
  match a:
    case True{}:
      b
    case False{}:
      False{}

def or_bool(+a: Bool, +b: Bool) -> Bool:
  match a:
    case True{}:
      True{}
    case False{}:
      b

def byte_eq.go(+a: +List<U32>, +b: +List<U32>, +eq: Bool) -> Bool:
  match a:
    case Nil{}:
      match b:
        case Nil{}:
          eq
        case _ <> _:
          False{}
    case +x <> xa:
      match b:
        case Nil{}:
          False{}
        case +y <> xb:
          byte_eq.go(xa, xb, andb(eq, U32.is_eq(x, y)))

def bytes_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  byte_eq.go(a, b, True{})

def eq_nat.go(a: Nat, b: Nat, acc: Bool) -> Bool:
  match a:
    case 0n:
      match b:
        case 0n:
          acc
        case 1n+_:
          False{}
    case 1n+p:
      match b:
        case 0n:
          False{}
        case 1n+q:
          eq_nat.go(p, q, acc)

def eq_nat(a: Nat, b: Nat) -> Bool:
  eq_nat.go(a, b, True{})

def at_least_n(+target: Nat, +bs: +List<U32>) -> Bool:
  Nat.is_le(target, List.length(&2, U32, bs))

def exactly_n(+target: Nat, +bs: +List<U32>) -> Bool:
  eq_nat(List.length(&2, U32, bs), target)

def nat_gt(a: Nat, b: Nat) -> Bool:
  Nat.is_lt(b, a)

def raw_tx_ok.parsed(parsed: Result<&2, &2, TBytes.TxWireError, TBytes.TransactionBytes>) -> Bool:
  match parsed:
    case Done{_}:
      True{}
    case Fail{_}:
      False{}

def raw_tx_ok.chk(nonempty: Bool, parsed: Result<&2, &2, TBytes.TxWireError, TBytes.TransactionBytes>) -> Bool:
  match nonempty:
    case True{}:
      raw_tx_ok.parsed(parsed)
    case False{}:
      False{}

def raw_tx_ok(+bs: +List<U32>) -> Bool:
  raw_tx_ok.chk(at_least_n(1n, bs), TBytes.deserialize_checked(bs))

# ==============================================================================
# BRC-8 (Everett-style Transaction Envelope)
# ==============================================================================

type SpvProofAttachment is Data:
  SpvProofAttachment{root: +List<U32>, txid: +List<U32>, height: U64.U64}

type MapiResponseAttachment is Data:
  MapiResponseAttachment{txid: +List<U32>, payload: +List<U32>}

type EverettInput is Data:
  EverettInput{rawTx: +List<U32>, proof: Maybe<&2, SpvProofAttachment>, mapi: +List<MapiResponseAttachment>, inputs: +List<EverettInput>}

type EverettEnvelope is Data:
  EverettEnvelope{rawTx: +List<U32>, proof: Maybe<&2, SpvProofAttachment>, mapi: +List<MapiResponseAttachment>, inputs: +List<EverettInput>, headers: +List<+List<U32>>, pruned: Bool}




type EverettRec is Data:
  EverettRec{rawTx: +List<U32>, n_proofs: Nat, n_mapi: Nat, error: Maybe<&2, EnvelopeError>}

type EverettOk is Data:
  EverettOk{n_records: Nat, n_proofs: Nat, n_mapi: Nat}

type Tally is Data:
  Tally{n_records: Nat, n_proofs: Nat, n_mapi: Nat}

def mk_input(rawTx: +List<U32>, proof: Maybe<&2, SpvProofAttachment>, mapi: +List<MapiResponseAttachment>, inputs: +List<EverettInput>) -> EverettInput:
  EverettInput{rawTx, proof, mapi, inputs}

def mk_rec(rawTx: +List<U32>, n_proofs: Nat, n_mapi: Nat, error: Maybe<&2, EnvelopeError>) -> EverettRec:
  EverettRec{rawTx, n_proofs, n_mapi, error}

def cons_rec(head: EverettRec, tail: +List<EverettRec>) -> +List<EverettRec>:
  Con{head, tail}

def header_ok(+h: +List<U32>) -> Bool:
  andb(exactly_n(80n, h), Validated.bytes_ok(h))

def proof_attachment_ok(+p: SpvProofAttachment) -> Bool:
  match p:
    case SpvProofAttachment{+root, +txid, +height}:
      andb(andb(exactly_n(32n, root), Validated.bytes_ok(root)), andb(exactly_n(32n, txid), Validated.bytes_ok(txid)))

def mapi_response_ok(+m: MapiResponseAttachment) -> Bool:
  match m:
    case MapiResponseAttachment{+txid, +payload}:
      andb(andb(exactly_n(32n, txid), Validated.bytes_ok(txid)), Validated.bytes_ok(payload))

def every_mapi(+xs: +List<MapiResponseAttachment>, ok: Bool) -> Bool:
  match xs:
    case Nil{}:
      ok
    case +h <> t:
      every_mapi(t, andb(ok, mapi_response_ok(h)))

def every_header(+xs: +List<+List<U32>>, ok: Bool) -> Bool:
  match xs:
    case Nil{}:
      ok
    case +h <> t:
      every_header(t, andb(ok, header_ok(h)))

def proof_opt_ok(+proof: Maybe<&2, SpvProofAttachment>) -> Bool:
  match proof:
    case None{}:
      True{}
    case Some{+p}:
      proof_attachment_ok(p)

def proof_or_inputs_exists(+inputs: +List<EverettInput>) -> Bool:
  match inputs:
    case Con{_, _}:
      True{}
    case Nil{}:
      False{}

def proof_or_inputs_ok(+proof: Maybe<&2, SpvProofAttachment>, +inputs: +List<EverettInput>) -> Bool:
  match proof:
    case Some{_}:
      True{}
    case None{}:
      proof_or_inputs_exists(inputs)

def n_proof_of(+proof: Maybe<&2, SpvProofAttachment>) -> Nat:
  match proof:
    case Some{_}:
      1n
    case None{}:
      0n

def count_mapi(+xs: +List<MapiResponseAttachment>, acc: Nat) -> Nat:
  match xs:
    case Nil{}:
      acc
    case +_ <> t:
      count_mapi(t, (acc + 1n : Nat))

def node_ok_raw(+rawTx: +List<U32>) -> Bool:
  raw_tx_ok(rawTx)

def node_ok_attach(+proof: Maybe<&2, SpvProofAttachment>, +mapi: +List<MapiResponseAttachment>) -> Bool:
  +pr = proof_opt_ok(proof)
  +mp = every_mapi(mapi, True{})
  andb(pr, mp)

def walk.err.rule(rule_ok: Bool) -> Maybe<&2, EnvelopeError>:
  match rule_ok:
    case True{}:
      None{}
    case False{}:
      Some{MissingProofAndInputs{}}

def walk.err.attach(attach_ok: Bool, rule_ok: Bool) -> Maybe<&2, EnvelopeError>:
  match attach_ok:
    case False{}:
      Some{BadHashLength{}}
    case True{}:
      walk.err.rule(rule_ok)

def walk.err.decide(raw_ok: Bool, attach_ok: Bool, rule_ok: Bool) -> Maybe<&2, EnvelopeError>:
  match raw_ok:
    case False{}:
      Some{RawTxUnparsable{}}
    case True{}:
      walk.err.attach(attach_ok, rule_ok)

def walk(+xs: +List<EverettInput>, +refs: +List<EverettRec>) -> +List<EverettRec>:
  match xs:
    case Nil{}:
      refs
    case +h <> t:
      match h:
        case EverettInput{rawTx, proof, mapi, inputs}:
          +raw_ok1 = node_ok_raw(rawTx)
          +attach_ok1 = node_ok_attach(proof, mapi)
          +rule_ok = proof_or_inputs_ok(proof, inputs)
          +error1 = walk.err.decide(raw_ok1, attach_ok1, rule_ok)
          +refs1 = cons_rec(mk_rec(rawTx, n_proof_of(proof), count_mapi(mapi, 0n), error1), refs)
          walk(t, walk(inputs, refs1))


def raw_of(r: EverettRec) -> +List<U32>:
  match r:
    case EverettRec{rawTx, n_proofs, n_mapi, error}:
      rawTx

def n_proofs_of(r: EverettRec) -> Nat:
  match r:
    case EverettRec{rawTx, n_proofs, n_mapi, error}:
      n_proofs

def n_mapi_of(r: EverettRec) -> Nat:
  match r:
    case EverettRec{rawTx, n_proofs, n_mapi, error}:
      n_mapi

def error_of(r: EverettRec) -> Maybe<&2, EnvelopeError>:
  match r:
    case EverettRec{rawTx, n_proofs, n_mapi, error}:
      error

def tally_records(t: Tally) -> Nat:
  match t:
    case Tally{n_records, n_proofs, n_mapi}:
      n_records

def tally_proofs(t: Tally) -> Nat:
  match t:
    case Tally{n_records, n_proofs, n_mapi}:
      n_proofs

def tally_mapi(t: Tally) -> Nat:
  match t:
    case Tally{n_records, n_proofs, n_mapi}:
      n_mapi

def refs_of_recs(+recs: +List<EverettRec>, +acc: +List<+List<U32>>) -> +List<+List<U32>>:
  match recs:
    case Nil{}:
      acc
    case +h <> t:
      refs_of_recs(t, Con{raw_of(h), acc})

def tally_fold(+recs: +List<EverettRec>, +n_records: Nat, +n_proofs: Nat, +n_mapi: Nat) -> Tally:
  match recs:
    case Nil{}:
      Tally{n_records, n_proofs, n_mapi}
    case +h <> t:
      tally_fold(t, (n_records + 1n : Nat), (n_proofs + n_proofs_of(h) : Nat), (n_mapi + n_mapi_of(h) : Nat))


def first_error.keep(+cur: Maybe<&2, EnvelopeError>, +this: Maybe<&2, EnvelopeError>) -> Maybe<&2, EnvelopeError>:
  match cur:
    case Some{_}:
      cur
    case None{}:
      this

def first_error.go(+recs: +List<EverettRec>, +error: Maybe<&2, EnvelopeError>) -> Maybe<&2, EnvelopeError>:
  match recs:
    case Nil{}:
      error
    case +h <> t:
      first_error.go(t, first_error.keep(error, error_of(h)))

def first_error(+recs: +List<EverettRec>) -> Maybe<&2, EnvelopeError>:
  first_error.go(recs, None{})


def refs_contains.go(+needle: +List<U32>, +xs: +List<+List<U32>>, +found: Bool) -> Bool:
  match xs:
    case Nil{}:
      found
    case +h <> t:
      refs_contains.go(needle, t, or_bool(found, bytes_eq(h, needle)))

def refs_contains(+needle: +List<U32>, +xs: +List<+List<U32>>) -> Bool:
  refs_contains.go(needle, xs, False{})

def has_duplicate.go(+remaining: +List<+List<U32>>, +seen: +List<+List<U32>>, +dup: Bool) -> Bool:
  match remaining:
    case Nil{}:
      dup
    case +h <> t:
      +this_dup = refs_contains(h, seen)
      has_duplicate.go(t, Con{h, seen}, or_bool(dup, this_dup))

def has_duplicate(+refs: +List<+List<U32>>) -> Bool:
  has_duplicate.go(refs, Nil{}, False{})

def everett_bad_dup(+dup: Bool, +tally: Tally) -> Result<&2, &2, EnvelopeError, EverettOk>:
  match dup:
    case True{}:
      Fail{DuplicateTreeReferenceWithoutPruned{}}
    case False{}:
      Done{EverettOk{tally_records(tally), tally_proofs(tally), tally_mapi(tally)}}

def everett_ok.dup(+out: Tally, pruned: Bool, +dup: Bool) -> Result<&2, &2, EnvelopeError, EverettOk>:
  match pruned:
    case True{}:
      Done{EverettOk{tally_records(out), tally_proofs(out), tally_mapi(out)}}
    case False{}:
      everett_bad_dup(dup, out)

def everett_ok.pruned(+out: Tally, +dup: Bool, pruned: Bool) -> Result<&2, &2, EnvelopeError, EverettOk>:
  everett_ok.dup(out, pruned, dup)

def everett_ok.headers(+out: Tally, hdrs_ok: Bool, +dup: Bool, pruned: Bool) -> Result<&2, &2, EnvelopeError, EverettOk>:
  match hdrs_ok:
    case False{}:
      Fail{BadHeaderLength{}}
    case True{}:
      everett_ok.pruned(out, dup, pruned)

def everett_ok.finalize(+err: Maybe<&2, EnvelopeError>, +out: Tally, +dup: Bool, hdrs_ok: Bool, pruned: Bool) -> Result<&2, &2, EnvelopeError, EverettOk>:
  match err:
    case Some{e}:
      Fail{e}
    case None{}:
      everett_ok.headers(out, hdrs_ok, dup, pruned)

def everett_envelope(+e: EverettEnvelope) -> Result<&2, &2, EnvelopeError, EverettOk>:
  match e:
    case EverettEnvelope{rawTx, proof, mapi, inputs, headers, pruned}:
      +root = mk_input(rawTx, proof, mapi, inputs)
      +hdrs_ok = every_header(headers, True{})
      +refs = walk(Con{root, Nil{}}, Nil{})
      +tally = tally_fold(refs, 0n, 0n, 0n)
      +err = first_error(refs)
      +dup = has_duplicate(refs_of_recs(refs, Nil{}))
      everett_ok.finalize(err, tally, dup, hdrs_ok, pruned)

# ==============================================================================
# BRC-13 (TXO — Transaction Object Format)
# ==============================================================================

type PushKind is Data:
  PushBinary{}
  PushLargeBinary{}
  PushSearch{}
  PushLargeSearch{}

type TxoPush is Data:
  TxoPush{kind: PushKind, index: Nat, value: String}

type TxoEdgeOut is Data:
  TxoEdgeOut{v: U64.U64, i: Nat, a: Maybe<&2, String>}

type TxoEdgeIn is Data:
  TxoEdgeIn{h: +List<U32>, i: Nat, a: Maybe<&2, String>}

type TxoOut is Data:
  TxoOut{i: Nat, pushes: +List<TxoPush>, s: Maybe<&2, String>, str: Maybe<&2, String>, op: Maybe<&2, U32>, e: TxoEdgeOut}

type TxoIn is Data:
  TxoIn{i: Nat, pushes: +List<TxoPush>, s: Maybe<&2, String>, str: Maybe<&2, String>, op: Maybe<&2, U32>, e: TxoEdgeIn}

type TxoTx is Data:
  TxoTx{h: +List<U32>, r: +List<U32>}

type TxoBlk is Data:
  TxoBlk{i: U64.U64, h: +List<U32>, t: U64.U64}

type Txo is Data:
  Txo{tx: TxoTx, blk: Maybe<&2, TxoBlk>, coinbase: +List<U32>, inputs: +List<TxoIn>, outputs: +List<TxoOut>}

type TxoError is Data:
  TxHashLength{}
  TxRawUnparsable{}
  BlkHashLength{}
  InIndex{}
  InEdgeHashLength{}
  InPushOrder{}
  OutIndex{}
  OutEdgeIndex{}
  OutPushOrder{}

type TxoOk is Data:
  TxoOk{n_in: Nat, n_out: Nat, n_pushes: Nat}

def pushes_ok(+xs: +List<TxoPush>, +last_b: Maybe<&2, Nat>, +last_lb: Maybe<&2, Nat>, +last_s: Maybe<&2, Nat>, +last_ls: Maybe<&2, Nat>, ok: Bool) -> Bool:
  match xs:
    case Nil{}:
      ok
    case +h <> t:
      match h:
        case TxoPush{kind, index, value}:
          match kind:
            case PushBinary{}:
              match last_b:
                case None{}:
                  pushes_ok(t, Some{index}, last_lb, last_s, last_ls, ok)
                case Some{l}:
                  pushes_ok(t, Some{index}, last_lb, last_s, last_ls, andb(ok, Nat.is_lt(l, index)))
            case PushLargeBinary{}:
              match last_lb:
                case None{}:
                  pushes_ok(t, last_b, Some{index}, last_s, last_ls, ok)
                case Some{l}:
                  pushes_ok(t, last_b, Some{index}, last_s, last_ls, andb(ok, Nat.is_lt(l, index)))
            case PushSearch{}:
              match last_s:
                case None{}:
                  pushes_ok(t, last_b, last_lb, Some{index}, last_ls, ok)
                case Some{l}:
                  pushes_ok(t, last_b, last_lb, Some{index}, last_ls, andb(ok, Nat.is_lt(l, index)))
            case PushLargeSearch{}:
              match last_ls:
                case None{}:
                  pushes_ok(t, last_b, last_lb, last_s, Some{index}, ok)
                case Some{l}:
                  pushes_ok(t, last_b, last_lb, last_s, Some{index}, andb(ok, Nat.is_lt(l, index)))

def edge_in_ok(e: TxoEdgeIn) -> Bool:
  match e:
    case TxoEdgeIn{+h, i, a}:
      andb(exactly_n(32n, h), Validated.bytes_ok(h))

def edge_out_ok(e: TxoEdgeOut, position: Nat) -> Bool:
  match e:
    case TxoEdgeOut{v, i, a}:
      eq_nat(i, position)

def entry_pushes_in(e: TxoIn) -> Nat:
  match e:
    case TxoIn{i, pushes, s, str, op, e2}:
      List.length(&2, TxoPush, pushes)

def entry_pushes_out(e: TxoOut) -> Nat:
  match e:
    case TxoOut{i, pushes, s, str, op, e2}:
      List.length(&2, TxoPush, pushes)

def pushes_sum_ins(+xs: +List<TxoIn>, +acc: Nat) -> Nat:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      pushes_sum_ins(t, (acc + entry_pushes_in(h) : Nat))

def pushes_sum_outs(+xs: +List<TxoOut>, +acc: Nat) -> Nat:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      pushes_sum_outs(t, (acc + entry_pushes_out(h) : Nat))

def entry_index_ins(+xs: +List<TxoIn>, +position: Nat, ok: Bool) -> Bool:
  match xs:
    case Nil{}:
      ok
    case +h <> t:
      match h:
        case TxoIn{i, pushes, s, str, op, e2}:
          entry_index_ins(t, (position + 1n : Nat), andb(ok, eq_nat(i, position)))

def entry_index_outs(+xs: +List<TxoOut>, +position: Nat, ok: Bool) -> Bool:
  match xs:
    case Nil{}:
      ok
    case +h <> t:
      match h:
        case TxoOut{i, pushes, s, str, op, e2}:
          entry_index_outs(t, (position + 1n : Nat), andb(ok, eq_nat(i, position)))

def ins_pushes(+xs: +List<TxoIn>, ok: Bool) -> Bool:
  match xs:
    case Nil{}:
      ok
    case +h <> t:
      match h:
        case TxoIn{i, pushes, s, str, op, e2}:
          ins_pushes(t, andb(ok, pushes_ok(pushes, None{}, None{}, None{}, None{}, True{})))

def outs_pushes(+xs: +List<TxoOut>, ok: Bool) -> Bool:
  match xs:
    case Nil{}:
      ok
    case +h <> t:
      match h:
        case TxoOut{i, pushes, s, str, op, e2}:
          outs_pushes(t, andb(ok, pushes_ok(pushes, None{}, None{}, None{}, None{}, True{})))

def edges_in_ok(+xs: +List<TxoIn>, ok: Bool) -> Bool:
  match xs:
    case Nil{}:
      ok
    case +h <> t:
      match h:
        case TxoIn{i, pushes, s, str, op, e2}:
          edges_in_ok(t, andb(ok, edge_in_ok(e2)))

def edges_out_ok(+xs: +List<TxoOut>, +position: Nat, ok: Bool) -> Bool:
  match xs:
    case Nil{}:
      ok
    case +h <> t:
      match h:
        case TxoOut{i, pushes, s, str, op, e2}:
          edges_out_ok(t, (position + 1n : Nat), andb(ok, edge_out_ok(e2, position)))

def tx_l1_hash_ok(tx: TxoTx) -> Bool:
  match tx:
    case TxoTx{+h, r}:
      andb(exactly_n(32n, h), Validated.bytes_ok(h))

def tx_l1_raw_ok(tx: TxoTx) -> Bool:
  match tx:
    case TxoTx{h, r}:
      raw_tx_ok(r)

def blk_hash_ok(x: TxoBlk) -> Bool:
  match x:
    case TxoBlk{i, +h, t}:
      andb(exactly_n(32n, h), Validated.bytes_ok(h))

def blk_ok(b: Maybe<&2, TxoBlk>) -> Bool:
  match b:
    case None{}:
      True{}
    case Some{x}:
      blk_hash_ok(x)

def inputs_index_ok(+xs: +List<TxoIn>) -> Bool:
  entry_index_ins(xs, 0n, True{})

def outputs_index_ok(+xs: +List<TxoOut>) -> Bool:
  entry_index_outs(xs, 0n, True{})

def inputs_push_ok(+xs: +List<TxoIn>) -> Bool:
  ins_pushes(xs, True{})

def outputs_push_ok(+xs: +List<TxoOut>) -> Bool:
  outs_pushes(xs, True{})

def in_edges_ok(+xs: +List<TxoIn>) -> Bool:
  edges_in_ok(xs, True{})

def out_edges_ok(+xs: +List<TxoOut>) -> Bool:
  edges_out_ok(xs, 0n, True{})

def txo_finish.oute(out_edge_ok: Bool, +t: Txo, n_in: Nat, n_out: Nat, n_push: Nat) -> Result<&2, &2, TxoError, TxoOk>:
  match out_edge_ok:
    case False{}:
      Fail{OutEdgeIndex{}}
    case True{}:
      Done{TxoOk{n_in, n_out, n_push}}

def txo_finish.outp(out_push_ok: Bool, out_edge_ok: Bool, +t: Txo, n_in: Nat, n_out: Nat, n_push: Nat) -> Result<&2, &2, TxoError, TxoOk>:
  match out_push_ok:
    case False{}:
      Fail{OutPushOrder{}}
    case True{}:
      txo_finish.oute(out_edge_ok, t, n_in, n_out, n_push)

def txo_finish.outi(out_i_ok: Bool, out_push_ok: Bool, out_edge_ok: Bool, +t: Txo, n_in: Nat, n_out: Nat, n_push: Nat) -> Result<&2, &2, TxoError, TxoOk>:
  match out_i_ok:
    case False{}:
      Fail{OutIndex{}}
    case True{}:
      txo_finish.outp(out_push_ok, out_edge_ok, t, n_in, n_out, n_push)

def txo_finish.ine(in_edge_ok: Bool, out_i_ok: Bool, out_push_ok: Bool, out_edge_ok: Bool, +t: Txo, n_in: Nat, n_out: Nat, n_push: Nat) -> Result<&2, &2, TxoError, TxoOk>:
  match in_edge_ok:
    case False{}:
      Fail{InEdgeHashLength{}}
    case True{}:
      txo_finish.outi(out_i_ok, out_push_ok, out_edge_ok, t, n_in, n_out, n_push)

def txo_finish.inp(in_push_ok: Bool, in_edge_ok: Bool, out_i_ok: Bool, out_push_ok: Bool, out_edge_ok: Bool, +t: Txo, n_in: Nat, n_out: Nat, n_push: Nat) -> Result<&2, &2, TxoError, TxoOk>:
  match in_push_ok:
    case False{}:
      Fail{InPushOrder{}}
    case True{}:
      txo_finish.ine(in_edge_ok, out_i_ok, out_push_ok, out_edge_ok, t, n_in, n_out, n_push)

def txo_finish.ini(in_i_ok: Bool, in_push_ok: Bool, in_edge_ok: Bool, out_i_ok: Bool, out_push_ok: Bool, out_edge_ok: Bool, +t: Txo, n_in: Nat, n_out: Nat, n_push: Nat) -> Result<&2, &2, TxoError, TxoOk>:
  match in_i_ok:
    case False{}:
      Fail{InIndex{}}
    case True{}:
      txo_finish.inp(in_push_ok, in_edge_ok, out_i_ok, out_push_ok, out_edge_ok, t, n_in, n_out, n_push)

def txo_finish.blk(blk_ok2: Bool, in_i_ok: Bool, in_push_ok: Bool, in_edge_ok: Bool, out_i_ok: Bool, out_push_ok: Bool, out_edge_ok: Bool, +t: Txo, n_in: Nat, n_out: Nat, n_push: Nat) -> Result<&2, &2, TxoError, TxoOk>:
  match blk_ok2:
    case False{}:
      Fail{BlkHashLength{}}
    case True{}:
      txo_finish.ini(in_i_ok, in_push_ok, in_edge_ok, out_i_ok, out_push_ok, out_edge_ok, t, n_in, n_out, n_push)

def txo_finish.raw(raw_ok: Bool, blk_ok2: Bool, in_i_ok: Bool, in_push_ok: Bool, in_edge_ok: Bool, out_i_ok: Bool, out_push_ok: Bool, out_edge_ok: Bool, +t: Txo, n_in: Nat, n_out: Nat, n_push: Nat) -> Result<&2, &2, TxoError, TxoOk>:
  match raw_ok:
    case False{}:
      Fail{TxRawUnparsable{}}
    case True{}:
      txo_finish.blk(blk_ok2, in_i_ok, in_push_ok, in_edge_ok, out_i_ok, out_push_ok, out_edge_ok, t, n_in, n_out, n_push)

def txo_finish.go(hash_ok: Bool, raw_ok: Bool, blk_ok2: Bool, in_i_ok: Bool, in_push_ok: Bool, in_edge_ok: Bool, out_i_ok: Bool, out_push_ok: Bool, out_edge_ok: Bool, +t: Txo, n_in: Nat, n_out: Nat, n_push: Nat) -> Result<&2, &2, TxoError, TxoOk>:
  match hash_ok:
    case False{}:
      Fail{TxHashLength{}}
    case True{}:
      txo_finish.raw(raw_ok, blk_ok2, in_i_ok, in_push_ok, in_edge_ok, out_i_ok, out_push_ok, out_edge_ok, t, n_in, n_out, n_push)

def txo_validate(+t: Txo) -> Result<&2, &2, TxoError, TxoOk>:
  match t:
    case Txo{tx, blk, coinbase, inputs, outputs}:
      +hash_ok = tx_l1_hash_ok(tx)
      +raw_ok = tx_l1_raw_ok(tx)
      +blk_ok2 = blk_ok(blk)
      +in_i_ok = inputs_index_ok(inputs)
      +in_push_ok = inputs_push_ok(inputs)
      +in_edge_ok = in_edges_ok(inputs)
      +out_i_ok = outputs_index_ok(outputs)
      +out_push_ok = outputs_push_ok(outputs)
      +out_edge_ok = out_edges_ok(outputs)
      +n_in = List.length(&2, TxoIn, inputs)
      +n_out = List.length(&2, TxoOut, outputs)
      +n_push = (pushes_sum_ins(inputs, pushes_sum_outs(outputs, 0n)) : Nat)
      txo_finish.go(hash_ok, raw_ok, blk_ok2, in_i_ok, in_push_ok, in_edge_ok, out_i_ok, out_push_ok, out_edge_ok, t, n_in, n_out, n_push)

# ==============================================================================
# Host ports (executed by callers, never inside this module)
#
# Every operation the surrounding system performs (SPV proof verification,
# BEEF/graph acceptance, mAPI evaluation, TXO document construction and
# filtering, storage, network, clock, UI) is supplied by the caller or typed
# here as an unavailable port. A presence of an attachment here proves
# nothing about inclusion, agreement or acceptance.
# ==============================================================================

type EnvelopePortAvailability is Data:
  EnvelopeUnavailable{}
  EnvelopeAvailable{}

def spv_proof_verify_availability() -> EnvelopePortAvailability:
  EnvelopeUnavailable{}

def mapi_evaluate_availability() -> EnvelopePortAvailability:
  EnvelopeUnavailable{}

def beef_acceptance_availability() -> EnvelopePortAvailability:
  EnvelopeUnavailable{}

def txo_construct_availability() -> EnvelopePortAvailability:
  EnvelopeUnavailable{}

def txo_filter_availability() -> EnvelopePortAvailability:
  EnvelopeUnavailable{}

# ==============================================================================
# Checked cryptographic & ancestry verification (BRC-8 Everett, BRC-13 TXO)
# ==============================================================================

type EnvelopeVerifyError is Data:
  Structural{error: EnvelopeError}
  HeaderInvalid{}
  InsufficientWork{}
  ProofTxidMismatch{}
  ProofRootUnmatched{}
  MapiTxidMismatch{}
  MissingParentTx{}

def txe_u64_eq(+a: U64.U64, +b: U64.U64) -> Bool:
  match a:
    case U64.U64{+alo, +ahi}:
      match b:
        case U64.U64{+blo, +bhi}:
          andb(U32.is_eq(alo, blo), U32.is_eq(ahi, bhi))

def txe_hdr_mroot(+h: Spv.BlockHeader) -> +List<U32>:
  match h:
    case Spv.BlockHeader{_, _, +mr, _, _, _}:
      mr

def txe_hdrs_have_root(+hdrs: +List<Spv.BlockHeader>, +root: +List<U32>) -> Bool:
  match hdrs:
    case Nil{}:
      False{}
    case +h <> +rest:
      or_bool(bytes_eq(txe_hdr_mroot(h), root), txe_hdrs_have_root(rest, root))

def txe_bump_lvl0_marks(+leaves: +List<BumpWire.Leaf>, +txid: +List<U32>) -> Bool:
  match leaves:
    case Nil{}:
      False{}
    case BumpWire.Leaf{_, +flags, +h} <> +rest:
      or_bool(andb(U32.is_eq(flags, 2), bytes_eq(h, txid)), txe_bump_lvl0_marks(rest, txid))

def txe_bump_marks_txid(b: BumpWire.Bump, +txid: +List<U32>) -> Bool:
  match b:
    case BumpWire.Bump{_, _, +levels}:
      match levels:
        case Nil{}:
          False{}
        case +lvl0 <> _:
          txe_bump_lvl0_marks(lvl0, txid)

def txe_bump_matches_res(r: Result<&2, &2, BumpValidate.BumpValidateError, BumpValidate.ValidateOk>, +b: BumpWire.Bump, +root: +List<U32>, +height: U64.U64, +txid: +List<U32>) -> Bool:
  match r:
    case Fail{_}:
      False{}
    case Done{BumpValidate.ValidateOk{+bh, _, +broot}}:
      andb(txe_u64_eq(bh, height), andb(bytes_eq(broot, root), txe_bump_marks_txid(b, txid)))

def txe_bumps_prove(+bumps: +List<BumpWire.Bump>, +root: +List<U32>, +height: U64.U64, +txid: +List<U32>) -> Bool:
  match bumps:
    case Nil{}:
      False{}
    case +b <> +rest:
      or_bool(txe_bump_matches_res(BumpValidate.validate_bump(b), b, root, height, txid), txe_bumps_prove(rest, root, height, txid))

def txe_parse_hdr_pow_res(r: Result<&2, &2, Spv.SpvError, Unit>, +hdr: Spv.BlockHeader) -> Result<&2, &2, EnvelopeVerifyError, Spv.BlockHeader>:
  match r:
    case Done{_}:
      Done{hdr}
    case Fail{_}:
      Fail{InsufficientWork{}}

def txe_parse_hdr_pow(+check_pow: Bool, +hdr: Spv.BlockHeader) -> Result<&2, &2, EnvelopeVerifyError, Spv.BlockHeader>:
  match check_pow:
    case True{}:
      txe_parse_hdr_pow_res(Spv.check_header_pow(hdr), hdr)
    case False{}:
      Done{hdr}

def txe_parse_one_hdr(r: Result<&2, &2, Spv.SpvError, Spv.BlockHeader>, +check_pow: Bool) -> Result<&2, &2, EnvelopeVerifyError, Spv.BlockHeader>:
  match r:
    case Fail{_}:
      Fail{HeaderInvalid{}}
    case Done{+hdr}:
      txe_parse_hdr_pow(check_pow, hdr)

type TxeHdrsPend is Data:
  THNext{xs: +List<+List<U32>>}
  THRes{r: Result<&2, &2, EnvelopeVerifyError, Spv.BlockHeader>, rest: +List<+List<U32>>}

def txe_parse_hdrs_go(fuel: Nat, pend: TxeHdrsPend, +check_pow: Bool, +acc: +List<Spv.BlockHeader>) -> Result<&2, &2, EnvelopeVerifyError, +List<Spv.BlockHeader>>:
  match fuel:
    case 0n:
      Fail{HeaderInvalid{}}
    case 1n+q:
      match pend:
        case THNext{xs}:
          match xs:
            case Nil{}:
              Done{acc}
            case +h <> +t:
              txe_parse_hdrs_go(q, THRes{txe_parse_one_hdr(Spv.parse_header(h), check_pow), t}, check_pow, acc)
        case THRes{r, rest}:
          match r:
            case Fail{e}:
              Fail{e}
            case Done{hdr}:
              txe_parse_hdrs_go(q, THNext{rest}, check_pow, hdr <> acc)

def txe_mapis_match_txid(+ms: +List<MapiResponseAttachment>, +txid: +List<U32>) -> Bool:
  match ms:
    case Nil{}:
      True{}
    case MapiResponseAttachment{+mt, _} <> +rest:
      andb(bytes_eq(mt, txid), txe_mapis_match_txid(rest, txid))

def txe_list_has_txid(+xs: +List<+List<U32>>, +want: +List<U32>) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case +h <> +t:
      or_bool(bytes_eq(h, want), txe_list_has_txid(t, want))

def txe_tx_inputs_covered(+tx_ins: +List<TBytes.TxInBytes>, +parent_txids: +List<+List<U32>>) -> Bool:
  match tx_ins:
    case Nil{}:
      True{}
    case TBytes.TxInBytes{Prevout.Outpoint{+prev_txid, _}, _, _} <> +rest:
      andb(txe_list_has_txid(parent_txids, prev_txid), txe_tx_inputs_covered(rest, parent_txids))

def txe_proof_root_gate(ok: Bool) -> Result<&2, &2, EnvelopeVerifyError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{ProofRootUnmatched{}}

def txe_proof_txid_gate(eq: Bool, +root: +List<U32>, +height: U64.U64, +txid: +List<U32>, +hdrs: +List<Spv.BlockHeader>, +bumps: +List<BumpWire.Bump>) -> Result<&2, &2, EnvelopeVerifyError, Unit>:
  match eq:
    case False{}:
      Fail{ProofTxidMismatch{}}
    case True{}:
      +in_hdrs = txe_hdrs_have_root(hdrs, root)
      +in_bumps = txe_bumps_prove(bumps, root, height, txid)
      txe_proof_root_gate(or_bool(in_hdrs, in_bumps))

def txe_verify_proof_opt(proof: Maybe<&2, SpvProofAttachment>, +txid: +List<U32>, +hdrs: +List<Spv.BlockHeader>, +bumps: +List<BumpWire.Bump>) -> Result<&2, &2, EnvelopeVerifyError, Unit>:
  match proof:
    case None{}:
      Done{Unit{}}
    case Some{SpvProofAttachment{+root, +ptxid, +height}}:
      txe_proof_txid_gate(bytes_eq(ptxid, txid), root, height, txid, hdrs, bumps)

def txe_verify_mapi_gate(ok: Bool) -> Result<&2, &2, EnvelopeVerifyError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{MapiTxidMismatch{}}

def txe_parent_cover_gate(ok: Bool, +txid: +List<U32>) -> Result<&2, &2, EnvelopeVerifyError, +List<U32>>:
  match ok:
    case True{}:
      Done{txid}
    case False{}:
      Fail{MissingParentTx{}}

def txe_collect_parent_txids(+ins: +List<EverettInput>) -> +List<+List<U32>>:
  match ins:
    case Nil{}:
      Nil{}
    case EverettInput{+rtx, _, _, _} <> +rest:
      Hash.hash256(rtx) <> txe_collect_parent_txids(rest)

def txe_verify_node_inputs(has_proof: Bool, +tx_ins: +List<TBytes.TxInBytes>, +env_ins: +List<EverettInput>, +txid: +List<U32>) -> Result<&2, &2, EnvelopeVerifyError, +List<U32>>:
  match has_proof:
    case True{}:
      Done{txid}
    case False{}:
      txe_parent_cover_gate(txe_tx_inputs_covered(tx_ins, txe_collect_parent_txids(env_ins)), txid)

def txe_has_proof(p: Maybe<&2, SpvProofAttachment>) -> Bool:
  match p:
    case Some{_}:
      True{}
    case None{}:
      False{}

def txe_verify_node_after_mapi(rm: Result<&2, &2, EnvelopeVerifyError, Unit>, +proof: Maybe<&2, SpvProofAttachment>, +tx_ins: +List<TBytes.TxInBytes>, +env_ins: +List<EverettInput>, +txid: +List<U32>) -> Result<&2, &2, EnvelopeVerifyError, +List<U32>>:
  match rm:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      txe_verify_node_inputs(txe_has_proof(proof), tx_ins, env_ins, txid)

def txe_verify_node_after_proof(rp: Result<&2, &2, EnvelopeVerifyError, Unit>, +proof: Maybe<&2, SpvProofAttachment>, +mapi: +List<MapiResponseAttachment>, +tx_ins: +List<TBytes.TxInBytes>, +env_ins: +List<EverettInput>, +txid: +List<U32>) -> Result<&2, &2, EnvelopeVerifyError, +List<U32>>:
  match rp:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      txe_verify_node_after_mapi(txe_verify_mapi_gate(txe_mapis_match_txid(mapi, txid)), proof, tx_ins, env_ins, txid)

def txe_verify_one_node_tx(r: Result<&2, &2, TBytes.TxWireError, TBytes.TransactionBytes>, +proof: Maybe<&2, SpvProofAttachment>, +mapi: +List<MapiResponseAttachment>, +env_ins: +List<EverettInput>, +hdrs: +List<Spv.BlockHeader>, +bumps: +List<BumpWire.Bump>) -> Result<&2, &2, EnvelopeVerifyError, +List<U32>>:
  match r:
    case Fail{_}:
      Fail{Structural{RawTxUnparsable{}}}
    case Done{TBytes.TransactionBytes{+v, +tx_ins, +tx_outs, +lt}}:
      +txid = TBytes.txid(TBytes.TransactionBytes{v, tx_ins, tx_outs, lt})
      txe_verify_node_after_proof(txe_verify_proof_opt(proof, txid, hdrs, bumps), proof, mapi, tx_ins, env_ins, txid)

def txe_verify_one_node(+rawTx: +List<U32>, +proof: Maybe<&2, SpvProofAttachment>, +mapi: +List<MapiResponseAttachment>, +env_ins: +List<EverettInput>, +hdrs: +List<Spv.BlockHeader>, +bumps: +List<BumpWire.Bump>) -> Result<&2, &2, EnvelopeVerifyError, +List<U32>>:
  txe_verify_one_node_tx(TBytes.deserialize_checked(rawTx), proof, mapi, env_ins, hdrs, bumps)

def txe_flatten_inputs(+ins: +List<EverettInput>) -> +List<EverettInput>:
  match ins:
    case Nil{}:
      Nil{}
    case EverettInput{+r, +p, +m, +sub} <> +rest:
      EverettInput{r, p, m, sub} <> List.append(&2, EverettInput, txe_flatten_inputs(sub), txe_flatten_inputs(rest))

type TxeNodesPend is Data:
  TNNext{xs: +List<EverettInput>}
  TNRes{r: Result<&2, &2, EnvelopeVerifyError, +List<U32>>, rest: +List<EverettInput>}

def txe_verify_inputs_go(fuel: Nat, pend: TxeNodesPend, +hdrs: +List<Spv.BlockHeader>, +bumps: +List<BumpWire.Bump>) -> Result<&2, &2, EnvelopeVerifyError, Unit>:
  match fuel:
    case 0n:
      Fail{Structural{MissingProofAndInputs{}}}
    case 1n+q:
      match pend:
        case TNNext{xs}:
          match xs:
            case Nil{}:
              Done{Unit{}}
            case EverettInput{+rtx, +p, +m, +sub} <> +rest:
              txe_verify_inputs_go(q, TNRes{txe_verify_one_node(rtx, p, m, sub, hdrs, bumps), rest}, hdrs, bumps)
        case TNRes{r, rest}:
          match r:
            case Fail{e}:
              Fail{e}
            case Done{_}:
              txe_verify_inputs_go(q, TNNext{rest}, hdrs, bumps)

def txe_verify_after_ins(ri: Result<&2, &2, EnvelopeVerifyError, Unit>, +root_txid: +List<U32>) -> Result<&2, &2, EnvelopeVerifyError, +List<U32>>:
  match ri:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      Done{root_txid}

def txe_verify_after_root(rr: Result<&2, &2, EnvelopeVerifyError, +List<U32>>, +flat: +List<EverettInput>, +hdrs: +List<Spv.BlockHeader>, +bumps: +List<BumpWire.Bump>) -> Result<&2, &2, EnvelopeVerifyError, +List<U32>>:
  match rr:
    case Fail{e}:
      Fail{e}
    case Done{+root_txid}:
      +nfuel = Nat.add(Nat.mul(List.length(&2, EverettInput, flat), 3n), 4n)
      txe_verify_after_ins(txe_verify_inputs_go(nfuel, TNNext{flat}, hdrs, bumps), root_txid)

def txe_verify_after_hdrs(rh: Result<&2, &2, EnvelopeVerifyError, +List<Spv.BlockHeader>>, +rawTx: +List<U32>, +proof: Maybe<&2, SpvProofAttachment>, +mapi: +List<MapiResponseAttachment>, +inputs: +List<EverettInput>, +bumps: +List<BumpWire.Bump>) -> Result<&2, &2, EnvelopeVerifyError, +List<U32>>:
  match rh:
    case Fail{e}:
      Fail{e}
    case Done{+hdrs}:
      txe_verify_after_root(txe_verify_one_node(rawTx, proof, mapi, inputs, hdrs, bumps), txe_flatten_inputs(inputs), hdrs, bumps)

def txe_verify_after_struct(sr: Result<&2, &2, EnvelopeError, EverettOk>, +e: EverettEnvelope, +bumps: +List<BumpWire.Bump>, +check_pow: Bool) -> Result<&2, &2, EnvelopeVerifyError, +List<U32>>:
  match sr:
    case Fail{err}:
      Fail{Structural{err}}
    case Done{_}:
      match e:
        case EverettEnvelope{+rawTx, +proof, +mapi, +inputs, +headers, _}:
          +hfuel = Nat.add(Nat.mul(List.length(&2, +List<U32>, headers), 3n), 4n)
          txe_verify_after_hdrs(txe_parse_hdrs_go(hfuel, THNext{headers}, check_pow, Nil{}), rawTx, proof, mapi, inputs, bumps)

def verify_everett_envelope(+e: EverettEnvelope, +bumps: +List<BumpWire.Bump>, +check_pow: Bool) -> Result<&2, &2, EnvelopeVerifyError, +List<U32>>:
  txe_verify_after_struct(everett_envelope(e), e, bumps, check_pow)

# BRC-13 verified TXO: validates structural TXO AND binds tx.h == TBytes.txid(tx.r),
# input prevout hashes/indices, and output satoshi amounts to the real deserialized raw tx.

type TxoVerifyError is Data:
  TxoStructural{error: TxoError}
  TxidMismatch{}
  InputMismatch{}
  OutputMismatch{}

def txo_inputs_bind(+txo_ins: +List<TxoIn>, +raw_ins: +List<TBytes.TxInBytes>) -> Bool:
  match txo_ins raw_ins:
    case Nil{} Nil{}:
      True{}
    case TxoIn{_, _, _, _, _, TxoEdgeIn{+eh, +ei, _}} <> +tr TBytes.TxInBytes{Prevout.Outpoint{+ph, +pv}, _, _} <> +rr:
      andb(andb(bytes_eq(eh, ph), eq_nat(ei, U32.to_nat(pv))), txo_inputs_bind(tr, rr))
    case _ _:
      False{}

def txo_u64_le_eq_m(+val: U64.U64, m: Maybe<U64.U64>) -> Bool:
  match m:
    case None{}:
      False{}
    case Some{+parsed}:
      txe_u64_eq(val, parsed)

def txo_u64_le_eq(+val: U64.U64, +le8: +List<U32>) -> Bool:
  txo_u64_le_eq_m(val, U64.from_le_bytes(le8))

def txo_outputs_bind(+txo_outs: +List<TxoOut>, +raw_outs: +List<TBytes.TxOutBytes>) -> Bool:
  match txo_outs raw_outs:
    case Nil{} Nil{}:
      True{}
    case TxoOut{_, _, _, _, _, TxoEdgeOut{+ev, _, _}} <> +tr TBytes.TxOutBytes{+sat_le, _} <> +rr:
      andb(txo_u64_le_eq(ev, sat_le), txo_outputs_bind(tr, rr))
    case _ _:
      False{}

def txo_verify_outs(ok: Bool, +txid: +List<U32>) -> Result<&2, &2, TxoVerifyError, +List<U32>>:
  match ok:
    case True{}:
      Done{txid}
    case False{}:
      Fail{OutputMismatch{}}

def txo_verify_ins(ok: Bool, +outs_ok: Bool, +txid: +List<U32>) -> Result<&2, &2, TxoVerifyError, +List<U32>>:
  match ok:
    case True{}:
      txo_verify_outs(outs_ok, txid)
    case False{}:
      Fail{InputMismatch{}}

def txo_verify_txid(eq: Bool, +ins_ok: Bool, +outs_ok: Bool, +txid: +List<U32>) -> Result<&2, &2, TxoVerifyError, +List<U32>>:
  match eq:
    case True{}:
      txo_verify_ins(ins_ok, outs_ok, txid)
    case False{}:
      Fail{TxidMismatch{}}

def txo_verify_parsed(r: Result<&2, &2, TBytes.TxWireError, TBytes.TransactionBytes>, +tx_h: +List<U32>, +txo_ins: +List<TxoIn>, +txo_outs: +List<TxoOut>) -> Result<&2, &2, TxoVerifyError, +List<U32>>:
  match r:
    case Fail{_}:
      Fail{TxoStructural{TxRawUnparsable{}}}
    case Done{TBytes.TransactionBytes{+v, +raw_ins, +raw_outs, +lt}}:
      +txid = TBytes.txid(TBytes.TransactionBytes{v, raw_ins, raw_outs, lt})
      txo_verify_txid(bytes_eq(tx_h, txid), txo_inputs_bind(txo_ins, raw_ins), txo_outputs_bind(txo_outs, raw_outs), txid)

def txo_verify_after_struct(sr: Result<&2, &2, TxoError, TxoOk>, +t: Txo) -> Result<&2, &2, TxoVerifyError, +List<U32>>:
  match sr:
    case Fail{err}:
      Fail{TxoStructural{err}}
    case Done{_}:
      match t:
        case Txo{TxoTx{+h, +r}, _, _, +ins, +outs}:
          txo_verify_parsed(TBytes.deserialize_checked(r), h, ins, outs)

def verify_txo(+t: Txo) -> Result<&2, &2, TxoVerifyError, +List<U32>>:
  txo_verify_after_struct(txo_validate(t), t)
