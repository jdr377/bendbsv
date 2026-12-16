import Base
import ../../../pkgs/merkle/bump_ops.bend as BumpOps
import ../../../pkgs/merkle/bump_wire.bend as BumpWire
import ../../../pkgs/primitives/u64.bend as U64
import ../../../pkgs/primitives/u64_proofs.bend as U64Proofs
import ../../../pkgs/primitives/word_proofs.bend as WordProofs
import ../../../pkgs/transactions/beef_wire.bend as BeefWire

# ==========================================================================
# Sweep 9 · worker-g · N31/N33 proposed proof text (UNRUN - not compiled).
#
# Placement proposal (integrator-owned):
#   * u64_cmp_refl / list_eq_refl_acc / u32_is_eq_refl_pf / bool_and_true
#     -> pkgs/merkle/bump_ops_proofs.bend (needs the two imports above;
#        no cycle: word_proofs imports Base, u64_proofs imports primitives).
#   * beef_list_eq_refl_acc -> pkgs/transactions/beef_proofs.bend (already
#        imports BeefWire; PROOF.bend already imports BeefProofs).
#   * PROOF.bend aliases (mirroring the existing bsv_w6e_ block at
#        PROOF.bend:1491-1524):
#          def Laws.bsv_w6e_bump_u64_cmp_refl(x):
#            BumpOpsProofs.u64_cmp_refl(x)
#          def Laws.bsv_w6e_bump_list_eq_refl(xs):
#            BumpOpsProofs.list_eq_refl_acc(xs, True{})
#          def Laws.w6f_beef_wire_list_eq_refl(xs):
#            BeefProofs.beef_list_eq_refl_acc(xs, True{})
#
# Every proof below is an UNRUN construction. The closed reductions are
# written in the repo's {==} / Equal.cong style; the coordinator must
# compile each module and run one proof prefix per job.
# ==========================================================================

# --------------------------------------------------------------------------
# U64 comparison reflexivity (N33 prerequisite 1)
# --------------------------------------------------------------------------

def u64_cmp_refl(+x: U64.U64) -> {U64.cmp_u64(x, x) == EQ{} : Cmp}:
  Equal.trans(Cmp,
    U64.cmp_u64(x, x),
    Word.cmp(64n, U64Proofs.u64_to_word64(x), U64Proofs.u64_to_word64(x)),
    EQ{},
    U64Proofs.u64_cmp_eq_word64_pf(x, x),
    WordProofs.word_cmp_refl(64n, U64Proofs.u64_to_word64(x)))

# --------------------------------------------------------------------------
# U32 equality reflexivity (local worker; same statement as
# LAWS.bend bsv_plan_proof_u32_is_eq_refl, proved via the Word bridge)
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
# BumpOps.list_eq reflexivity (N33 prerequisite 2)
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
# E05(2) singleton self-merge (N33). EXPECTED FORM, anchors unverified:
#
# BumpOps.merge_leaves([l], [l], Nil{})
#   == BumpOps.merge_leaves.go(Nil{}, [l], Nil{}, l,
#        U64.cmp_u64(offset_of(l), offset_of(l)),
#        BumpOps.EqInfo{eq_flag(f, f), BumpOps.hash_eq(h, h),
#                       U32.is_eq(f, 2), U32.is_eq(f, 2)})
#
# With f a literal 0/1/2 the EqInfo fields reduce (eq_flag(0,0)=0,
# eq_flag(1,1)=1, eq_flag(2,2)=0); the two stuck positions are exactly
# U64.cmp_u64(off, off) and hash_eq(h, h). The two lemmas above rewrite
# them to EQ{} and True{} respectively, after which the branch selection is
# a closed match producing Done{leaf_append(reverse(l <> Nil), Nil)}
# == Done{[l]}. The law statements are in PROPOSED_LAWS.bend; no proof body
# is claimed here until the coordinator can compile the anchors.
# --------------------------------------------------------------------------

# --------------------------------------------------------------------------
# exactly_32 bounds (N31). Auxiliary quantified statements, each
# independent; prove by induction on n generalizing xs, then combine:
#
#   def count_at_least_is_le(n: Nat, +xs: +List<U32>) ->
#       {Validated.count_at_least(n, xs) == Nat.is_le(n, List.length(&2, U32, xs)) : Bool}
#
#   def rest_nil_drop_is_ge(n: Nat, +xs: +List<U32>) ->
#       {Validated.rest_is_nil(Validated.drop_n(n, xs)) == Nat.is_le(List.length(&2, U32, xs), n) : Bool}
#
#   then exactly_32(xs)
#     == Nat.is_le(32n, len) && Nat.is_le(len, 32n)
#     == (Nat.is_lt(len, 32n) || Nat.is_eq(len, 32n))
#        && (Nat.is_lt(32n, len) || Nat.is_eq(len, 32n))   # trichotomy lemmas
#     == the RHS of w6f_beef_exactly_32_bounds
#   Missing: Nat.is_le/is_lt/is_eq trichotomy and le_antisym lemmas in the
#   proof module (none are imported today by bump_ops_proofs).
# --------------------------------------------------------------------------

# --------------------------------------------------------------------------
# Decimal exactness (N33, S14 OPEN-B). Reduced stuck goal, from source
# inspection (UNRUN - no verbatim normal form claimed):
#
# u64_decimal(x) = u64_decimal.go(20n, divmod10(x), SNil{})
# parse_u64_dec(u64_decimal(x))
#   = parse_u64_dec.go(skip_ws(u64_decimal(x)))
# and for x != 0 the first character is
#   digit_char(d) = Chr{U32.from_nat(Nat.add(48n, U32.to_nat(d)))}
# with (q, d) = divmod10(x).
#
# First stuck position: skip_ws on that character. It matches literal
# Chr{32}/Chr{9}/Chr{10}/Chr{13}; the code is a symbolic U32.from_nat term,
# so the match cannot select. Needed lemma (bounded-digit case):
#   for d: U32, h: {U32.is_lt(d, 10n) == True{}}
#   {skip_ws(SCon{Chr{U32.from_nat(Nat.add(48n, U32.to_nat(d)))}, rest})
#      == SCon{Chr{...}, rest} : String}
# A variable U32 cannot be case-split by the normalizer even with h in
# scope; a proof needs a binary Word(32n) representation of d plus a bound
# invariant (no such digit lemma exists in-tree).
#
# Second stuck position: dec_hop/dec_loop accumulate by
#   mul10_add(acc, d)
# so the round trip needs the division-algorithm identity
#   mul10_add(divmod10(x).first, divmod10(x).second) == Some{x}
# i.e. 10*q + d == x with d < 10 for the four-16-bit-limb divmod10
# (bump_wire.bend:851-872) and the overflow-checked add chain
# (bump_wire.bend:1156-1202). No U32 division/modulo reconstruction lemma
# exists today; it is the core remaining obligation.
#
# Third: fuel sufficiency (20n iterations) needs 10^20 > 2^64 and a
# monotone bound on repeated divmod10.
# --------------------------------------------------------------------------
