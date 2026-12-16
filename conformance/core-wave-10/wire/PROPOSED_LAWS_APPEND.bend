# Sweep 10 · worker-b · proposed law append text (bsv-av1e.34 / bsv-av1e.33)
#
# STATUS: UNRUN proposal fragment. NOT compiled by this worker (no Bend /
# proof execution here). The coordinator pastes the active laws into
# LAWS.bend (serialized edit), lands the *_proofs.bend counterparts from
# PROPOSED_PROOFS_APPEND.bend in the same directory, adds one
# planning/LEGACY-LAW-SCOPE.md ledger row per law (ADDED; no law weakened,
# corrected, or retired by this append), updates
# planning/capability-evidence.json citations, then runs
# `python scripts/check_capability_evidence.py` and one proof prefix per
# job (see NOTES.md for exact commands). Use ALLOW_LAW_UPGRADE=1 for the
# pre-commit hook when enabled.
#
# Aliases assumed present in LAWS.bend (verified by reading LAWS.bend
# imports: BumpWire line 21, BumpOps line 22, AtomicBeef line 37,
# CodecProofs line 71, BeefWireS line 75; Validated/U64 are the existing
# primitive aliases used by the neighbouring w6f_beef_ / bsv_w6e_ laws).
#
# Production helpers this append relies on (landed by worker-b in place):
#   * BeefWireS.count_fits_u32 / count_gate (beef_wire.bend, beside
#     u64_from_nat_lo) — gates serialize_v1 / serialize_v2 (and, transitively
#     via serialize_v2, atomic_serialize) before any bytes are emitted.
#   * BeefWireS.txidonly32_roundtrip_ok (beef_wire.bend, V2 fixtures
#     section) — the quantified round-trip predicate.
#
# Pins verified by reading planning/brc-coverage.json (no execution):
#   BRC-62 bfd8343fdd46f5ac4e82837df474ad0bab58480dbf047cecdb8b44cec6d5029c
#   BRC-74 27dff591ed606a6d80cc1fd5e83c3fa68190cb79b17d62396c61e992ccf7e97c
#   BRC-95 fd78fbab40717284461b165484767d534c9baf5804716bd41b06f2f7ef83ae18
#   BRC-96 a926b71552b4bb6f8bb95f0dabd7e21a445beaee7c1360edc9508e8d86944e79
#
# ==========================================================================
# T04/N30 (bsv-av1e.34): overflow witnesses for count/index narrowing.
# Supporting mathematics / local policy: U32.from_nat is the Nat -> U32
# narrowing used by u64_from_nat_lo and bump_index_bytes; a Nat above
# 2^32-1 does not survive it, which is exactly why the checked serializers
# now gate counts with count_fits_u32 first. Closed scalar reductions
# only — no list is ever allocated near a protocol maximum.
# ==========================================================================

# LAW: the production count gate accepts 2^32-1 and rejects 2^32.
law w6f_beef_count_fits_u32_boundary:
  {BeefWireS.count_fits_u32(4294967295n) == True{} && BeefWireS.count_fits_u32(4294967296n) == False{} : Bool}

# LAW: the two-word U64 constructor used for counts/indices wraps at 2^32.
law w6f_beef_u64_from_nat_lo_wraps_at_2pow32:
  {BeefWireS.u64_from_nat_lo(4294967296n) == U64.U64{0, 0} : U64.U64}

# LAW: the V1/V2 syntax bump-index encoder wraps a 2^32 index to varint 0.
# (Unreachable through the checked serializers: indices are range-checked
# against a now-gated U32-fitting BUMPs length.)
law w6f_beef_bump_index_bytes_wraps_at_2pow32:
  {BeefWireS.bump_index_bytes(BeefWireS.BumpAt{4294967296n}) == [1, 0] : +List<U32>}

# ==========================================================================
# T05/N31 (bsv-av1e.34): tractable wire inverse components. Accepted
# domain for the iff: exactly 32 elements (`Validated.exactly_32`) and
# every element a byte (`Validated.bytes_ok`). Decode/re-encode of
# non-canonical wire bytes is a different statement and is NOT claimed;
# general V1/V2 raw/BUMP inverse laws remain OPEN (see NOTES.md).
# ==========================================================================

# LAW: exactly_32 is the same predicate as "neither 32 < len nor len < 32".
# Supporting mathematics over Validated.count_at_least/drop_n/rest_is_nil.
law w6f_beef_exactly_32_bounds:
  for +xs: +List<U32>
  {Validated.exactly_32(xs) ==
     Bool.and(Bool.not(Nat.is_lt(List.length(&2, U32, xs), 32n)),
              Bool.not(Nat.is_lt(32n, List.length(&2, U32, xs)))) : Bool}

# LAW: the BEEF-local byte-list equality is reflexive.
law w6f_beef_wire_list_eq_refl:
  for +xs: +List<U32>
  {BeefWireS.list_eq(xs, xs, True{}) == True{} : Bool}

# LAW: a well-formed 32-byte txid-only record serializes to its exact
# canonical bytes (format byte 02 then the txid, BRC-96 table).
law w6f_beef_ser_txidonly32_bytes:
  for +xs: +List<U32>
  for h32: {Validated.exactly_32(xs) == True{} : Bool}
  for hok: {Validated.bytes_ok(xs) == True{} : Bool}
  {BeefWireS.serialize_v2(BeefWireS.BeefV2{Nil{}, Con{BeefWireS.TxidOnlyV2{xs}, Nil{}}})
     == Done{List.append(&2, U32, [2, 0, 190, 239, 0, 1, 2], xs)}
     : Result<&2, &2, BeefWireS.BeefWireError, +List<U32>>}

# LAW: those canonical bytes parse back to the same singleton package.
law w6f_beef_deserialize_txidonly32:
  for +xs: +List<U32>
  for h32: {Validated.exactly_32(xs) == True{} : Bool}
  for hok: {Validated.bytes_ok(xs) == True{} : Bool}
  {BeefWireS.deserialize_v2_checked(List.append(&2, U32, [2, 0, 190, 239, 0, 1, 2], xs))
     == Done{BeefWireS.BeefV2{Nil{}, Con{BeefWireS.TxidOnlyV2{xs}, Nil{}}}}
     : Result<&2, &2, BeefWireS.BeefWireError, BeefWireS.BeefV2>}

# LAW: the txid-only singleton round trip holds iff the carried txid is a
# well-formed 32-byte hash. Helper landed in beef_wire.bend production
# code (txidonly32_roundtrip_ok, V2 fixtures section).
law w6f_beef_ser_txidonly_roundtrip_iff:
  for +xs: +List<U32>
  {BeefWireS.txidonly32_roundtrip_ok(xs) == (Validated.exactly_32(xs) && Validated.bytes_ok(xs)) : Bool}

# ==========================================================================
# T28/N32 (bsv-av1e.33): S14 OPEN-A duplicate/order quantified encode
# rejects, at their true (adjacent-pair / non-ascending) domain.
# Source: BRC-74 Level/Leaf/Flags tables + LOCAL POLICY checked-encode
# gate (first-error order shape -> duplicate -> order, bump_wire.bend
# encode_shape / level_err / level_order_err).
# ==========================================================================

# LAW: flag 00 leaf with a well-formed 32-byte hash has no shape error.
law bsv_w6e_bump_leaf_shape_none_flag0:
  for +off: U64.U64
  for +h: +List<U32>
  for h32: {Validated.exactly_32(h) == True{} : Bool}
  for hok: {Validated.bytes_ok(h) == True{} : Bool}
  {BumpWire.leaf_shape_err(BumpWire.Leaf{off, 0, h}) == None{} : Maybe<BumpWire.BumpError>}

# LAW: flag 02 leaf with a well-formed 32-byte hash has no shape error.
law bsv_w6e_bump_leaf_shape_none_flag2:
  for +off: U64.U64
  for +h: +List<U32>
  for h32: {Validated.exactly_32(h) == True{} : Bool}
  for hok: {Validated.bytes_ok(h) == True{} : Bool}
  {BumpWire.leaf_shape_err(BumpWire.Leaf{off, 2, h}) == None{} : Maybe<BumpWire.BumpError>}

# LAW (S14 OPEN-A): a shape-valid, non-empty level with an adjacent
# repeated offset is rejected as DuplicateOffset{} before any bytes are
# emitted. Non-vacuous: W6-E01-duplicate-offsets and lane row
# W9-N32-enc-duplicate-L0 are closed instances of all premises.
law bsv_w6e_bump_encode_rejects_duplicate_offset:
  for +lv: +List<BumpWire.Leaf>
  for hshape: {BumpWire.level_shape_err(lv) == None{} : Maybe<BumpWire.BumpError>}
  for hdup: {BumpWire.level_has_dup(lv) == True{} : Bool}
  for hne: {List.is_empty(&2, BumpWire.Leaf, lv) == False{} : Bool}
  {BumpWire.encode_bump(BumpWire.Bump{U64.U64{1000, 0}, 1, Con{lv, Nil{}}})
     == Fail{BumpWire.DuplicateOffset{}}
     : Result<&2, &2, BumpWire.BumpError, +List<U32>>}

# LAW (S14 OPEN-A): a shape-valid, non-empty, duplicate-free level whose
# offsets are not ascending is rejected as BadOrder{}. Non-vacuous:
# W6-E01-unsorted-offsets / W6-E01-level1-unsorted and lane rows
# W9-N32-enc-badorder-L0 / W9-N32-enc-badorder-L1 are closed instances.
law bsv_w6e_bump_encode_rejects_bad_order:
  for +lv: +List<BumpWire.Leaf>
  for hshape: {BumpWire.level_shape_err(lv) == None{} : Maybe<BumpWire.BumpError>}
  for hnodup: {BumpWire.level_has_dup(lv) == False{} : Bool}
  for hord: {BumpWire.canonical_order(lv) == False{} : Bool}
  for hne: {List.is_empty(&2, BumpWire.Leaf, lv) == False{} : Bool}
  {BumpWire.encode_bump(BumpWire.Bump{U64.U64{1000, 0}, 1, Con{lv, Nil{}}})
     == Fail{BumpWire.BadOrder{}}
     : Result<&2, &2, BumpWire.BumpError, +List<U32>>}

# ==========================================================================
# T29/N33 (bsv-av1e.33): E05(2) merge-idempotence prerequisites,
# independently bounded. Together they close the singleton self-merge,
# not the multi-leaf induction (sortedness preservation OPEN).
# ==========================================================================

# LAW: two-word comparison is reflexive (port of WordProofs.word_cmp_refl
# through the U64 bridge U64Proofs.u64_cmp_eq_word64_pf).
law bsv_w6e_bump_u64_cmp_refl:
  for +x: U64.U64
  {U64.cmp_u64(x, x) == EQ{} : Cmp}

# LAW: the BUMP-ops byte-list equality is reflexive.
law bsv_w6e_bump_list_eq_refl:
  for +xs: +List<U32>
  {BumpOps.list_eq(xs, xs, True{}) == True{} : Bool}

# LAW (E05(2) singleton, canonical flag 00): self-merging one leaf returns it.
law bsv_w6e_bump_merge_leaves_self_flag0:
  for +off: U64.U64
  for +h: +List<U32>
  {BumpOps.merge_leaves([BumpWire.Leaf{off, 0, h}], [BumpWire.Leaf{off, 0, h}], Nil{})
     == Done{[BumpWire.Leaf{off, 0, h}]}
     : Result<&2, &2, BumpOps.BumpOpsError, +List<BumpWire.Leaf>>}

# LAW (E05(2) singleton, canonical flag 01).
law bsv_w6e_bump_merge_leaves_self_flag1:
  for +off: U64.U64
  {BumpOps.merge_leaves([BumpWire.Leaf{off, 1, Nil{}}], [BumpWire.Leaf{off, 1, Nil{}}], Nil{})
     == Done{[BumpWire.Leaf{off, 1, Nil{}}]}
     : Result<&2, &2, BumpOps.BumpOpsError, +List<BumpWire.Leaf>>}

# LAW (E05(2) singleton, canonical flag 02).
law bsv_w6e_bump_merge_leaves_self_flag2:
  for +off: U64.U64
  for +h: +List<U32>
  {BumpOps.merge_leaves([BumpWire.Leaf{off, 2, h}], [BumpWire.Leaf{off, 2, h}], Nil{})
     == Done{[BumpWire.Leaf{off, 2, h}]}
     : Result<&2, &2, BumpOps.BumpOpsError, +List<BumpWire.Leaf>>}

# LAW (E05(2) one-level composition): self-merging a singleton level array
# returns it (merge_levels reverses the accumulated level list once).
law bsv_w6e_bump_merge_levels_self_singleton:
  for +l: BumpWire.Leaf
  {BumpOps.merge_levels([[l]], [[l]]) == Done{[[l]]}
     : Result<&2, &2, BumpOps.BumpOpsError, +List<+List<BumpWire.Leaf>>}
}

# ==========================================================================
# T29/N33 decimal exactness: closed boundary cases (tractable now) and
# the general theorem (OPEN — do not land until the proof exists; exact
# reduced stuck goals in PROPOSED_PROOFS_APPEND.bend).
# ==========================================================================

# LAW: zero emits the canonical single digit.
law bsv_w6e_bump_u64_decimal_zero:
  {BumpWire.u64_decimal(U64.U64{0, 0}) == "0" : String}

# LAW: ten exercises one divmod10 step plus the zero terminal.
law bsv_w6e_bump_u64_decimal_ten:
  {BumpWire.u64_decimal(U64.U64{10, 0}) == "10" : String}

# OPEN, NOT LANDABLE YET (S14 OPEN-B):
# law bsv_w6e_bump_json_u64_decimal_exact:
#   for x: U64.U64
#   {BumpWire.parse_u64_dec(BumpWire.u64_decimal(x)) == Done{BumpWire.DecOut{x, SNil{}}}
#      : Result<&2, &2, BumpWire.BumpError, BumpWire.DecOut>}
