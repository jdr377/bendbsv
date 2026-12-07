# ==============================================================================
# BRC-221 R1-R6: canonical candidate identity and all-or-nothing groups
# bsv-plan-coin-canonical
# ==============================================================================

import Base
import ../primitives/u64.bend as U64
import ../primitives/validated.bend as Validated

# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------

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

def bytes_len.go(+bs: +List<U32>, n: Nat) -> Nat:
  match bs:
    case Nil{}:
      n
    case +_ <> t:
      bytes_len.go(t, (n + 1n : Nat))

def bytes_len(+bs: +List<U32>) -> Nat:
  bytes_len.go(bs, 0n)

def le_nat(a: Nat, b: Nat) -> Bool:
  match a:
    case 0n:
      True{}
    case 1n+p:
      match b:
        case 0n:
          False{}
        case 1n+q:
          le_nat(p, q)

def at_least_n(+t: Nat, +bs: +List<U32>) -> Bool:
  le_nat(t, bytes_len(bs))

def at_most_n(+t: Nat, +bs: +List<U32>) -> Bool:
  le_nat(bytes_len(bs), t)

def exactly_n(+t: Nat, +bs: +List<U32>) -> Bool:
  andb(at_least_n(t, bs), at_most_n(t, bs))

def vout_le_bytes(+vout: U32) -> +List<U32>:
  Con{U32.and(vout, 255), Con{U32.and(U32.shrn(vout, 8n), 255), Con{U32.and(U32.shrn(vout, 16n), 255), Con{U32.and(U32.shrn(vout, 24n), 255), Nil{}}}}}

def ser_outpoint_go(+txid: +List<U32>, +le: +List<U32>) -> +List<U32>:
  List.append(&2, U32, txid, le)

def ser_outpoint(+txid: +List<U32>, +vout: U32) -> +List<U32>:
  ser_outpoint_go(txid, vout_le_bytes(vout))

def cmp_prefer(state: Cmp, c: Cmp) -> Cmp:
  match state:
    case EQ{}:
      c
    case r:
      r

def cmp_lt_or(acc: Cmp) -> Cmp:
  match acc:
    case EQ{}:
      LT{}
    case r:
      r

def cmp_gt_or(acc: Cmp) -> Cmp:
  match acc:
    case EQ{}:
      GT{}
    case r:
      r

def bytes_cmp.go(+a: +List<U32>, +b: +List<U32>, acc: Cmp) -> Cmp:
  match a:
    case Nil{}:
      match b:
        case Nil{}:
          acc
        case _:
          cmp_lt_or(acc)
    case +x <> xa:
      match b:
        case Nil{}:
          cmp_gt_or(acc)
        case +y <> xb:
          bytes_cmp.go(xa, xb, cmp_prefer(acc, U32.cmp(x, y)))

def bytes_cmp(+a: +List<U32>, +b: +List<U32>) -> Cmp:
  bytes_cmp.go(a, b, EQ{})

def bytes_eq.go(+a: +List<U32>, +b: +List<U32>, +eq: Bool) -> Bool:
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
          bytes_eq.go(xa, xb, andb(eq, U32.is_eq(x, y)))

def bytes_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  bytes_eq.go(a, b, True{})

def cmp_is_lt(c: Cmp) -> Bool:
  match c:
    case LT{}:
      True{}
    case _:
      False{}

def cmp_is_eq(c: Cmp) -> Bool:
  match c:
    case EQ{}:
      True{}
    case _:
      False{}

def cmp_is_le(c: Cmp) -> Bool:
  match c:
    case GT{}:
      False{}
    case _:
      True{}

def u64_is_eq.chk(c: Cmp) -> Bool:
  match c:
    case EQ{}:
      True{}
    case _:
      False{}

def u64_is_eq(+a: U64.U64, +b: U64.U64) -> Bool:
  u64_is_eq.chk(U64.cmp_u64(a, b))

# --------------------------------------------------------------------------
# Types
# --------------------------------------------------------------------------

type Candidate is Data:
  Cand{txid: +List<U32>, vout: U32, satoshis: U64.U64, group_key: +List<U32>}

type CandOutpoint is Data:
  CandOutpoint{txid: +List<U32>, vout: U32}

type CandidateError is Data:
  DuplicateOutpoint{}
  ConflictingOutpoint{}
  BadTxidLength{}
  BadTxidByte{}
  Overflow{}

type CandidateGroup is Data:
  Group{group_key: +List<U32>, members: +List<Candidate>, sort_key: +List<U32>, total_satoshis: U64.U64}

type CanonicalCands is Data:
  CanonOk{groups: +List<CandidateGroup>, total_satoshis: U64.U64}
  CanonErr{reason: CandidateError}

type GroupBuf is Data:
  GroupBuf{group_key: +List<U32>, members_rev: +List<Candidate>, total: U64.U64}

type SumRec is Data:
  SumRec{total: U64.U64, overflowed: Bool}

type FoldStep is Data:
  FoldStep{cur: Maybe<&2, GroupBuf>, acc: +List<CandidateGroup>, total: U64.U64, ovf: Bool, eq: Nat}

# --------------------------------------------------------------------------
# Accessors
# --------------------------------------------------------------------------

def candidate_outpoint(+c: Candidate) -> CandOutpoint:
  match c:
    case Cand{txid, vout, _, _}:
      CandOutpoint{txid, vout}

def outpoint_ser(+c: CandOutpoint) -> +List<U32>:
  match c:
    case CandOutpoint{txid, vout}:
      ser_outpoint(txid, vout)

def candidate_sats(+c: Candidate) -> U64.U64:
  match c:
    case Cand{_, _, satoshis, _}:
      satoshis

def candidate_group_key(+c: Candidate) -> +List<U32>:
  match c:
    case Cand{_, _, _, group_key}:
      group_key

def buf_key(+b: GroupBuf) -> +List<U32>:
  match b:
    case GroupBuf{group_key, _, _}:
      group_key

def buf_members_rev(+b: GroupBuf) -> +List<Candidate>:
  match b:
    case GroupBuf{_, members_rev, _}:
      members_rev

def buf_total(+b: GroupBuf) -> U64.U64:
  match b:
    case GroupBuf{_, _, total}:
      total

def buf_open(+c: Candidate) -> GroupBuf:
  GroupBuf{candidate_group_key(c), Con{c, Nil{}}, candidate_sats(c)}

def SumRec.total(+s: SumRec) -> U64.U64:
  match s:
    case SumRec{total, _}:
      total

def SumRec.overflowed(+s: SumRec) -> Bool:
  match s:
    case SumRec{_, overflowed}:
      overflowed

def u64_zero2() -> U64.U64:
  U64.U64{0, 0}

def sum_rec(+r: Result<&2, &2, U64.AmountError, U64.U64>, ovf: Bool) -> SumRec:
  match r:
    case Done{v}:
      SumRec{v, ovf}
    case Fail{_}:
      SumRec{u64_zero2(), True{}}

def u64_add_checked_pick(+r: Result<&2, &2, U64.AmountError, U64.U64>) -> Maybe<&2, U64.U64>:
  match r:
    case Done{v}:
      Some{v}
    case Fail{_}:
      None{}

def u64_add_checked(+a: U64.U64, +b: U64.U64) -> Maybe<&2, U64.U64>:
  u64_add_checked_pick(U64.add(a, b))

def buf_add_inner(+added: Maybe<&2, U64.U64>, +group_key: +List<U32>, +members_rev: +List<Candidate>, +c: Candidate) -> Maybe<&2, GroupBuf>:
  match added:
    case Some{v}:
      Some{GroupBuf{group_key, Con{c, members_rev}, v}}
    case None{}:
      None{}

def rev.go(+xs: +List<Candidate>, +acc: +List<Candidate>) -> +List<Candidate>:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      rev.go(t, Con{h, acc})

def rev(+xs: +List<Candidate>) -> +List<Candidate>:
  rev.go(xs, Nil{})

def rev_groups.go(+xs: +List<CandidateGroup>, +acc: +List<CandidateGroup>) -> +List<CandidateGroup>:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      rev_groups.go(t, Con{h, acc})

def rev_groups(+xs: +List<CandidateGroup>) -> +List<CandidateGroup>:
  rev_groups.go(xs, Nil{})

def le_candidate_go(c: Cmp) -> Bool:
  match c:
    case GT{}:
      False{}
    case _:
      True{}

def txid_32_ok(+c: Candidate) -> Bool:
  match c:
    case Cand{txid, _, _, _}:
      exactly_n(32n, txid)

def all_txids_32.go(+xs: +List<Candidate>, ok: Bool) -> Bool:
  match xs:
    case Nil{}:
      ok
    case +h <> t:
      all_txids_32.go(t, andb(ok, txid_32_ok(h)))

def all_txids_32(+xs: +List<Candidate>) -> Bool:
  all_txids_32.go(xs, True{})

def all_txid_bytes(+xs: +List<Candidate>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case Con{Cand{txid, _, _, _}, t}:
      Validated.bytes_ok(txid) && all_txid_bytes(t)

def dup_kind_go(+h: Candidate, +n: Candidate, sats_eq: Bool, key_eq: Bool) -> Maybe<&2, CandidateError>:
  match sats_eq:
    case False{}:
      Some{ConflictingOutpoint{}}
    case True{}:
      match key_eq:
        case True{}:
          Some{DuplicateOutpoint{}}
        case False{}:
          Some{ConflictingOutpoint{}}

def dup_kind(+h: Candidate, +n: Candidate) -> Maybe<&2, CandidateError>:
  dup_kind_go(h, n, u64_is_eq(candidate_sats(h), candidate_sats(n)), bytes_eq(candidate_group_key(h), candidate_group_key(n)))

def dup_flow_step(+acc: Maybe<&2, CandidateError>, eq: Bool, +a: Candidate, +b: Candidate) -> Maybe<&2, CandidateError>:
  match acc:
    case Some{_}:
      acc
    case None{}:
      match eq:
        case False{}:
          acc
        case True{}:
          dup_kind(a, b)

def u64_zero() -> U64.U64:
  U64.U64{0, 0}

def gkey_code(+c: Cmp) -> Nat:
  match c:
    case EQ{}:
      0n
    case LT{}:
      1n
    case GT{}:
      2n

def eq_for_head(+t: +List<Candidate>, +hkey: +List<U32>) -> Nat:
  match t:
    case Nil{}:
      1n
    case +n <> _:
      gkey_code(bytes_cmp(hkey, candidate_group_key(n)))

def fold_step_open(+h: Candidate, +t: +List<Candidate>, +acc: +List<CandidateGroup>, total: U64.U64, ovf: Bool) -> FoldStep:
  +sum_r = sum_rec(U64.add(total, candidate_sats(h)), ovf)
  FoldStep{Some{buf_open(h)}, acc, SumRec.total(sum_r), SumRec.overflowed(sum_r), eq_for_head(t, candidate_group_key(h))}

def fold_step_extend_ok(+v: GroupBuf, +t: +List<Candidate>, +acc: +List<CandidateGroup>, +h: Candidate, total: U64.U64, ovf: Bool, +sum_r: SumRec) -> FoldStep:
  FoldStep{Some{v}, acc, SumRec.total(sum_r), SumRec.overflowed(sum_r), eq_for_head(t, candidate_group_key(h))}

def fold_step_extend_fail(+t: +List<Candidate>, +acc: +List<CandidateGroup>, +h: Candidate, total: U64.U64, ovf: Bool, +sum_r: SumRec) -> FoldStep:
  FoldStep{Some{buf_open(h)}, acc, u64_zero2(), True{}, 1n}

def fold_step_extend(+h: Candidate, +t: +List<Candidate>, +b: GroupBuf, +acc: +List<CandidateGroup>, total: U64.U64, ovf: Bool, added: Maybe<&2, GroupBuf>, +sum_r: SumRec) -> FoldStep:
  match added:
    case Some{v}:
      fold_step_extend_ok(v, t, acc, h, total, ovf, sum_r)
    case None{}:
      fold_step_extend_fail(t, acc, h, total, ovf, sum_r)

def FoldStep.cur(+s: FoldStep) -> Maybe<&2, GroupBuf>:
  match s:
    case FoldStep{cur, _, _, _, _}:
      cur

def FoldStep.acc(+s: FoldStep) -> +List<CandidateGroup>:
  match s:
    case FoldStep{_, acc, _, _, _}:
      acc

def FoldStep.total(+s: FoldStep) -> U64.U64:
  match s:
    case FoldStep{_, _, total, _, _}:
      total

def FoldStep.ovf(+s: FoldStep) -> Bool:
  match s:
    case FoldStep{_, _, _, ovf, _}:
      ovf

def FoldStep.eq(+s: FoldStep) -> Nat:
  match s:
    case FoldStep{_, _, _, _, eq}:
      eq

# --------------------------------------------------------------------------
# Doorway and string output
# --------------------------------------------------------------------------

def error_str(+e: CandidateError) -> String:
  match e:
    case DuplicateOutpoint{}:
      "error:duplicate-outpoint"
    case ConflictingOutpoint{}:
      "error:conflicting-outpoint"
    case BadTxidLength{}:
      "error:bad-txid-length"
    case BadTxidByte{}:
      "error:bad-txid-byte"
    case Overflow{}:
      "error:overflow"

def candidate_ser(+c: Candidate) -> +List<U32>:
  outpoint_ser(candidate_outpoint(c))

def buf_add_checked(+b: GroupBuf, +c: Candidate, added: Maybe<&2, U64.U64>) -> Maybe<&2, GroupBuf>:
  match b:
    case GroupBuf{group_key, members_rev, _}:
      buf_add_inner(added, group_key, members_rev, c)

def first_ser(+members_sorted: +List<Candidate>) -> +List<U32>:
  match members_sorted:
    case Nil{}:
      Nil{}
    case +h <> _:
      candidate_ser(h)

def group_of_inner(+b: GroupBuf, +members_sorted: +List<Candidate>) -> CandidateGroup:
  match b:
    case GroupBuf{group_key, _, total}:
      Group{group_key, members_sorted, first_ser(members_sorted), total}

def group_of(+b: GroupBuf) -> CandidateGroup:
  group_of_inner(b, rev(buf_members_rev(b)))

def group_sort_key(+g: CandidateGroup) -> +List<U32>:
  match g:
    case Group{_, _, sort_key, _}:
      sort_key

def le_candidate(x: Candidate, y: Candidate) -> Bool:
  le_candidate_go(bytes_cmp(candidate_ser(x), candidate_ser(y)))

def le_ser_eq(c: Cmp) -> Bool:
  match c:
    case LT{}:
      True{}
    case EQ{}:
      True{}
    case GT{}:
      False{}

def le_group_cand_go(c: Cmp, +ser_x: +List<U32>, +ser_y: +List<U32>) -> Bool:
  match c:
    case LT{}:
      True{}
    case GT{}:
      False{}
    case EQ{}:
      le_ser_eq(bytes_cmp(ser_x, ser_y))

def le_group_cand_split(y: Candidate, +ser_x: +List<U32>, +key_x: +List<U32>) -> Bool:
  match y:
    case Cand{txid, vout, _, key_y}:
      le_group_cand_go(bytes_cmp(key_x, key_y), ser_x, ser_outpoint(txid, vout))

def le_group_cand(x: Candidate, y: Candidate) -> Bool:
  match x:
    case Cand{txid, vout, _, key_x}:
      le_group_cand_split(y, ser_outpoint(txid, vout), key_x)

def le_group_by_key(x: CandidateGroup, y: CandidateGroup) -> Bool:
  cmp_is_le(bytes_cmp(group_sort_key(x), group_sort_key(y)))

def group_sort_keys_strict.go(+gs: +List<CandidateGroup>, +acc: Bool) -> Bool:
  match gs:
    case Nil{}:
      acc
    case +h <> +t:
      match t:
        case Nil{}:
          acc
        case +n <> _:
          group_sort_keys_strict.go(t, andb(acc, cmp_is_lt(bytes_cmp(group_sort_key(h), group_sort_key(n)))))

def group_sort_keys_strict(+gs: +List<CandidateGroup>) -> Bool:
  group_sort_keys_strict.go(gs, True{})

def finish_cands(+groups_in: +List<CandidateGroup>, total: U64.U64, ovf: Bool) -> CanonicalCands:
  match ovf:
    case True{}:
      CanonErr{Overflow{}}
    case False{}:
      CanonOk{List.sort(CandidateGroup, le_group_by_key, groups_in), total}

def flush_last(+cur: Maybe<&2, GroupBuf>, +acc: +List<CandidateGroup>, total: U64.U64, ovf: Bool) -> CanonicalCands:
  match cur:
    case Some{b}:
      finish_cands(rev_groups(Con{group_of(b), acc}), total, ovf)
    case None{}:
      finish_cands(rev_groups(acc), total, ovf)

# --------------------------------------------------------------------------
# Sort + dup detection
# --------------------------------------------------------------------------

def sort_cands(+xs: +List<Candidate>) -> +List<Candidate>:
  List.sort(Candidate, le_candidate, xs)

def dup_flow(+xs: +List<Candidate>, +prev: Maybe<&2, Candidate>, acc: Maybe<&2, CandidateError>) -> Maybe<&2, CandidateError>:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      match prev:
        case None{}:
          dup_flow(t, Some{h}, acc)
        case Some{p}:
          dup_flow(t, Some{h}, dup_flow_step(acc, bytes_eq(candidate_ser(p), candidate_ser(h)), p, h))

def fold_step_new(+h: Candidate, +t: +List<Candidate>, +b: GroupBuf, +acc: +List<CandidateGroup>, total: U64.U64, ovf: Bool, +sum_r: SumRec) -> FoldStep:
  FoldStep{Some{buf_open(h)}, Con{group_of(b), acc}, SumRec.total(sum_r), SumRec.overflowed(sum_r), eq_for_head(t, candidate_group_key(h))}

def fold_step_pick(+b: GroupBuf, +h: Candidate, +t: +List<Candidate>, +acc: +List<CandidateGroup>, total: U64.U64, ovf: Bool, eq: Nat, added: Maybe<&2, GroupBuf>, +sum_r: SumRec) -> FoldStep:
  match eq:
    case 0n:
      fold_step_extend(h, t, b, acc, total, ovf, added, sum_r)
    case _:
      fold_step_new(h, t, b, acc, total, ovf, sum_r)

def canon_str(+r: CanonicalCands) -> String:
  match r:
    case CanonOk{_, _}:
      "ok"
    case CanonErr{reason}:
      error_str(reason)

def buf_add(+b: GroupBuf, +c: Candidate) -> Maybe<&2, GroupBuf>:
  buf_add_checked(b, c, u64_add_checked(buf_total(b), candidate_sats(c)))

def fold_step(+h: Candidate, +t: +List<Candidate>, +cur: Maybe<&2, GroupBuf>, +acc: +List<CandidateGroup>, +total: U64.U64, +ovf: Bool, +eq: Nat) -> FoldStep:
  match cur:
    case None{}:
      fold_step_open(h, t, acc, total, ovf)
    case Some{b}:
      +added = buf_add(b, h)
      fold_step_pick(b, h, t, acc, total, ovf, eq, added, sum_rec(U64.add(total, candidate_sats(h)), ovf))

def fold_groups(+remaining: +List<Candidate>, +cur: Maybe<&2, GroupBuf>, +acc: +List<CandidateGroup>, total: U64.U64, ovf: Bool, +eq: Nat) -> CanonicalCands:
  match remaining:
    case Nil{}:
      flush_last(cur, acc, total, ovf)
    case +h <> t:
      +piece = fold_step(h, t, cur, acc, total, ovf, eq)
      fold_groups(t, FoldStep.cur(piece), FoldStep.acc(piece), FoldStep.total(piece), FoldStep.ovf(piece), FoldStep.eq(piece))

def canonical_after_group(+sorted: +List<Candidate>) -> CanonicalCands:
  fold_groups(sorted, None{}, Nil{}, u64_zero(), False{}, 1n)

def canonical_after_dupscan(dup: Maybe<&2, CandidateError>, +sorted: +List<Candidate>) -> CanonicalCands:
  match dup:
    case Some{e}:
      CanonErr{e}
    case None{}:
      canonical_after_group(List.sort(Candidate, le_group_cand, sorted))

def dup_scan(+xs: +List<Candidate>) -> Maybe<&2, CandidateError>:
  dup_flow(xs, None{}, None{})

# --------------------------------------------------------------------------
# Fold: one step = FoldStep record, recur in fold_groups
# --------------------------------------------------------------------------

def canonical_after_sort(+sorted: +List<Candidate>) -> CanonicalCands:
  canonical_after_dupscan(dup_scan(sorted), sorted)

def canonical_bytes(txids_ok: Bool, +xs: +List<Candidate>) -> CanonicalCands:
  match txids_ok:
    case False{}:
      CanonErr{BadTxidByte{}}
    case True{}:
      canonical_after_sort(sort_cands(xs))

def canonical_width(txids_ok: Bool, +xs: +List<Candidate>) -> CanonicalCands:
  match txids_ok:
    case False{}:
      CanonErr{BadTxidLength{}}
    case True{}:
      canonical_bytes(all_txid_bytes(xs), xs)

def canonical_candidates(+xs: +List<Candidate>) -> CanonicalCands:
  canonical_width(all_txids_32(xs), xs)

def canonical_candidates_str(+xs: +List<Candidate>) -> String:
  canon_str(canonical_candidates(xs))
