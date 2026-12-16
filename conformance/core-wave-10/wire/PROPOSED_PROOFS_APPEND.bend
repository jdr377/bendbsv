import Base
import ../../../pkgs/merkle/bump_ops.bend as BumpOps
import ../../../pkgs/merkle/bump_wire.bend as BumpWire
import ../../../pkgs/primitives/u64.bend as U64
import ../../../pkgs/primitives/u64_proofs.bend as U64Proofs
import ../../../pkgs/primitives/word_proofs.bend as WordProofs
import ../../../pkgs/transactions/beef_wire.bend as BeefWire

# ==========================================================================
# Sweep 10 · worker-b · proposed proof text (bsv-av1e.34 / bsv-av1e.33)
#
# STATUS: UNRUN. Not compiled by this worker (heavy queue is
# coordinator-owned). Placement is coordinator-owned:
#   * u64_cmp_refl / list_eq_refl_acc / u32_is_eq_refl_pf / bool_and_true
#     -> pkgs/merkle/bump_ops_proofs.bend (add U64Proofs/WordProofs imports;
#        no cycle: word_proofs imports Base, u64_proofs imports primitives).
#   * beef_list_eq_refl_acc -> pkgs/transactions/beef_proofs.bend (already
#        imports BeefWire; PROOF.bend already imports BeefProofs).
#   * Standalone helpers MUST live in imported *_proofs.bend modules, never
#     as bare defs in PROOF.bend (proof-group extraction, Sweep 10 §How to
#     prevent another hidden regression). PROOF.bend alias stubs:
#          def Laws.bsv_w6e_bump_u64_cmp_refl(x):
#            BumpOpsProofs.u64_cmp_refl(x)
#          def Laws.bsv_w6e_bump_list_eq_refl(xs):
#            BumpOpsProofs.list_eq_refl_acc(xs, True{})
#          def Laws.w6f_beef_wire_list_eq_refl(xs):
#            BeefProofs.beef_list_eq_refl_acc(xs, True{})
#   * Closed {==} laws (count boundary, wrap witnesses, decimal zero/ten)
#     need no proof-module body; they reduce in LAWS.bend. If a closed
#     2^32 boundary reduction proves too slow for the group budget, drop
#     w6f_beef_count_fits_u32_boundary only (the CodecProofs.nat_fits_u32
#     boundary in the Wave 9 proposal is the documented alternative) —
#     never weaken the gate to fit the proof.
# ==========================================================================

# --------------------------------------------------------------------------
# U64 comparison reflexivity (N33 prerequisite 1) — concrete proof term.
# --------------------------------------------------------------------------

def u64_cmp_refl(+x: U64.U64) -> {U64.cmp_u64(x, x) == EQ{} : Cmp}:
  Equal.trans(Cmp,
    U64.cmp_u64(x, x),
    Word.cmp(64n, U64Proofs.u64_to_word64(x), U64Proofs.u64_to_word64(x)),
    EQ{},
    U64Proofs.u64_cmp_eq_word64_pf(x, x),
    WordProofs.word_cmp_refl(64n, U64Proofs.u64_to_word64(x)))

# --------------------------------------------------------------------------
# U32 equality reflexivity (local; same statement as the in-tree
# bsv_plan_proof_u32_is_eq_refl, proved via the Word bridge).
# --------------------------------------------------------------------------

def u32_is_eq_refl_pf(+a: U32) -> {U32.is_eq(a, a) == True{} : Bool}:
  match a:
    case U32{+w}:
      Equal.cong(Cmp, Bool, Cmp.is_eq, Word.cmp(32n, w, w), EQ{},
        WordProofs.word_cmp_refl(32n, w))

def bool_and_true(+a: Bool) -> {Bool.and(a, True{}) == a : Bool}:
  match a:
    case True{}: {==}
    case False{}: {==}

# --------------------------------------------------------------------------
# BumpOps.list_eq reflexivity (N33 prerequisite 2) — concrete proof term.
# --------------------------------------------------------------------------

def list_eq_refl_acc(+xs: +List<U32>, +acc: Bool) ->
    {BumpOps.list_eq(xs, xs, acc) == acc : Bool}:
  match xs:
    case Nil{}:
      {==}
    case Con{+h, +t}:
      Equal.trans(Bool,
        BumpOps.list_eq(t, t, Bool.and(acc, U32.is_eq(h, h))),
        Bool.and(acc, U32.is_eq(h, h)),
        acc,
        list_eq_refl_acc(t, Bool.and(acc, U32.is_eq(h, h))),
        Equal.trans(Bool,
          Bool.and(acc, U32.is_eq(h, h)),
          Bool.and(acc, True{}),
          acc,
          Equal.cong(Bool, Bool, c => Bool.and(acc, c),
            U32.is_eq(h, h), True{}, u32_is_eq_refl_pf(h)),
          bool_and_true(acc)))

# --------------------------------------------------------------------------
# BeefWire.list_eq reflexivity (N31 prerequisite; same shape, own function)
# — concrete proof term.
# --------------------------------------------------------------------------

def beef_list_eq_refl_acc(+xs: +List<U32>, +acc: Bool) ->
    {BeefWire.list_eq(xs, xs, acc) == acc : Bool}:
  match xs:
    case Nil{}:
      {==}
    case Con{+h, +t}:
      Equal.trans(Bool,
        BeefWire.list_eq(t, t, Bool.and(acc, U32.is_eq(h, h))),
        Bool.and(acc, U32.is_eq(h, h)),
        acc,
        beef_list_eq_refl_acc(t, Bool.and(acc, U32.is_eq(h, h))),
        Equal.trans(Bool,
          Bool.and(acc, U32.is_eq(h, h)),
          Bool.and(acc, True{}),
          acc,
          Equal.cong(Bool, Bool, c => Bool.and(acc, c),
            U32.is_eq(h, h), True{}, u32_is_eq_refl_pf(h)),
          bool_and_true(acc)))

# --------------------------------------------------------------------------
# Quantified laws with exact reduction plans (UNRUN — coordinator compiles
# each in its owning *_proofs.bend / PROOF.bend stub; anchors to verify):
#
# (a) w6f_beef_exactly_32_bounds (N31.1):
#   auxiliaries, proved by induction on n generalizing xs:
#     count_at_least_is_le(n, xs):
#       {Validated.count_at_least(n, xs) == Nat.is_le(n, List.length(&2, U32, xs)) : Bool}
#     rest_nil_drop_is_ge(n, xs):
#       {Validated.rest_is_nil(Validated.drop_n(n, xs)) == Nat.is_le(List.length(&2, U32, xs), n) : Bool}
#   then Nat trichotomy / le-antisymmetry lemmas (none imported today by
#   the proof modules — add them beside the auxiliaries):
#     exactly_32(xs) == Nat.is_le(32n, len) && Nat.is_le(len, 32n)
#                    == !Nat.is_lt(len, 32n) && !Nat.is_lt(32n, len).
#
# (b) w6f_beef_ser_txidonly32_bytes (N31.3): under h32/hok rewrite
#   exactly_32 via (a) so both Nat.is_lt comparisons in
#   serialize_v2_record.txid_len are False; then
#     serialize_v2 -> serialize_v2.gate -> v2_count_gate (lengths 0,1 fit
#       -> Done) -> serialize_v2.checked -> check_bump_indices_v2
#       (txid-only unchanged) -> ser_bumps(Nil) -> serialize_v2_records
#       -> txid_len -> txid_bytes (bytes_ok hok) -> Done,
#   and serialize_v2.records returns encode_v2(beef), the literal bytes.
#
# (c) w6f_beef_deserialize_txidonly32 (N31.3): parser reduction — version,
#   two counts (0,1), format 02, Cursor.read_exact(32, 32) with exactly 32
#   bytes (h32 via (a)), nil remainder at finish_beef_v2.
#
# (d) w6f_beef_ser_txidonly_roundtrip_iff (N31.4): (b)+(c) give the ->
#   direction on the RHS domain; list_eq_refl closes Done{...} matching.
#   <-/contrapositive: if exactly_32 is False, the two Nat.is_lt branches
#   give Truncated/Trailing in txid_len; if bytes_ok is False at length
#   32, txid_bytes gives BadFormatFlag; every Fail branch makes
#   txidonly32_roundtrip_ok False. Bool case analysis on the two
#   predicates; no other precondition needed.
#
# (e) bsv_w6e_bump_encode_rejects_duplicate_offset / _bad_order (N32):
#   encode_shape with tree height 1 and one level reduces check_height
#   and the level-count equality by {==}; hne rewrites level0_ok to True;
#   levels_err([lv]) -> level_err(lv) -> level_err.go(hshape, order):
#   with hshape == None the order term decides:
#     level_order_err.go(True, _) == Some{DuplicateOffset{}} (dup law) or
#     level_order_err.go(False, False) == Some{BadOrder{}} (order law),
#   each by {==} after rewriting level_has_dup/canonical_order with
#   hdup/hnodup+hord; encode_bump.go(Some{e}, b) reduces to Fail{e}.
#
# (f) bsv_w6e_bump_leaf_shape_none_flag0/flag2 (N32): leaf_shape_err.go
#   matches the literal flag (0 / 2 _ branch) and reduces to
#   hash32_err.go(exactly_32(h) && bytes_ok(h)); rewrite with h32/hok
#   (Bool.and(True,True)) then hash32_err.go(True) == None{} by {==}.
#
# (g) bsv_w6e_bump_merge_leaves_self_flag0/1/2 + _merge_levels_self_singleton
#   (N33): expected normal form (anchors unverified):
#     BumpOps.merge_leaves([l], [l], Nil{})
#       == BumpOps.merge_leaves.go(Nil{}, [l], Nil{}, l,
#            U64.cmp_u64(offset_of(l), offset_of(l)),
#            BumpOps.EqInfo{eq_flag(f, f), BumpOps.hash_eq(h, h),
#                           U32.is_eq(f, 2), U32.is_eq(f, 2)})
#   With f a literal 0/1/2 the EqInfo fields reduce (eq_flag(0,0)=0,
#   eq_flag(1,1)=1, eq_flag(2,2)=0); the two symbolic positions are
#   exactly cmp_u64(off, off) and hash_eq(h, h), rewritten to EQ{} / True{}
#   by u64_cmp_refl and list_eq_refl_acc above; the branch then reduces to
#   Done{[l]}. merge_levels_self_singleton is that law under one reverse.
#   Multi-leaf merge idempotence stays OPEN (sortedness preservation).
# --------------------------------------------------------------------------

# --------------------------------------------------------------------------
# Decimal exactness general theorem (N33 OPEN-B). Reduced stuck goals,
# from source inspection (UNRUN — no verbatim normal form claimed):
#
# u64_decimal(x) = u64_decimal.go(20n, divmod10(x), SNil{})
# parse_u64_dec(u64_decimal(x)) = parse_u64_dec.go(skip_ws(u64_decimal(x)))
# and for x != 0 the first character is
#   digit_char(d) = Chr{U32.from_nat(Nat.add(48n, U32.to_nat(d)))}
# with (q, d) = divmod10(x).
#
# Stuck 1: skip_ws / json_digit_val on that character. The match selects
#   literal Chr{32/9/10/13/48..57}; the code is a symbolic U32.from_nat
#   term, so no branch selects even with a bound premise. A proof needs a
#   binary Word(32n) digit representation plus bound invariant; no such
#   digit lemma exists in-tree.
# Stuck 2: division-algorithm reconstruction
#   mul10_add(divmod10(x).first, divmod10(x).second) == Some{x}
#   (10*q + d == x, d < 10) over the four-16-bit-limb divmod10 and the
#   overflow-checked mul10_add. No U32 div/mod reconstruction lemma exists.
# Stuck 3: fuel sufficiency of the 20n iteration bound (10^20 > 2^64).
# Closed neighbours landed as laws: u64_decimal_zero, u64_decimal_ten.
# --------------------------------------------------------------------------
