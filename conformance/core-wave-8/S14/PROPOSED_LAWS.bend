# Sweep-8 S14 (bsv-av1e.33, BRC-74) — PROPOSED law text for the coordinator.
#
# STATUS: UNRUN proposal fragment. This file is NOT compiled by the S14
# worker and must not be imported as-is. The coordinator pastes the active
# laws below into LAWS.bend (serialize edits; one prefix per proof job),
# supplies PROOF.bend counterparts (expected forms noted per law), a
# LEGACY-LAW-SCOPE ledger row per law (class ADD), then runs the exact
# commands in NOTES.md. Assumed LAWS.bend aliases (verified at LAWS.bend
# lines 18-23,58-59): Hash, Tree, Validate, BumpWire, BumpOps, Validated, U64.
#
# Pinned text: ReferenceRepos/BRCs/transactions/0074.md,
# SHA-256 27dff591ed606a6d80cc1fd5e83c3fa68190cb79b17d62396c61e992ccf7e97c
# (planning/brc-coverage.json number 74; recomputed locally by S14 worker).
# The pinned BRC-74 text states the wire/JSON formats in tables and prose
# and uses no RFC-2119 MUST/SHOULD/MAY keyword for the clauses below;
# strength is therefore cited as "format table" and the checked-encode
# gate is labelled LOCAL POLICY (supporting mathematics / local policy per
# AGENTS.md 3.1), matching the bump_wire.bend header.
#
# ==========================================================================
# JOB 1 — prefix bsv_w6e_bump_  (proof command: --check-prefix bsv_w6e_bump_)
# ==========================================================================

# LAW: checked encode never emits bytes when the structural gate rejects.
# Source: BRC-74 Binary Encoding (Global/Level/Leaf tables) + LOCAL POLICY
# (checked-encode gate and first-error order documented in
# pkgs/merkle/bump_wire.bend header lines 50-60, 520-524).
# Expected proof: one %Equal.sym congruence over encode_bump.go(_, b)
# (pattern: bump_ops_proofs.exact_finish), or a tiny helper in a new
# bump_wire_proofs module if the coordinator prefers delegation.
law bsv_w6e_bump_encode_fails_with_shape_error:
  for +b: BumpWire.Bump
  for +e: BumpWire.BumpError
  for shape: {BumpWire.encode_shape(b) == Some{e} : Maybe<BumpWire.BumpError>}
  {BumpWire.encode_bump(b) == Fail{e} : Result<&2, &2, BumpWire.BumpError, +List<U32>>}

# LAW: checked JSON emission shares the same gate as checked encode.
# Source: BRC-74 JSON Encoding (shape) + LOCAL POLICY (same gate,
# bump_wire.bend lines 1047-1050). Expected proof: as above over
# bump_to_json.go2(_, b).
law bsv_w6e_bump_tojson_fails_with_shape_error:
  for +b: BumpWire.Bump
  for +e: BumpWire.BumpError
  for shape: {BumpWire.encode_shape(b) == Some{e} : Maybe<BumpWire.BumpError>}
  {BumpWire.bump_to_json(b) == Fail{e} : Result<&2, &2, BumpWire.BumpError, String>}

# LAW: a singleton leaf with flag byte 03 is rejected before serialization,
# for every offset and every hash list. Scope is flag 03 ONLY (AGENTS 3.5);
# other bad flag bytes are fixture rows (W6-E01 flag 3 singleton is the
# closed instance; S14 sketch adds wire/enc flag 03/04 rows).
# Source: BRC-74 Flags table (only 00/01/02 defined) + LOCAL POLICY gate.
# Expected proof: {==} (leaf_shape_err.go catch-all on the literal 3).
law bsv_w6e_bump_encode_rejects_bad_flag3:
  for +off: U64.U64
  for +h: +List<U32>
  {BumpWire.encode_bump(BumpWire.Bump{U64.U64{1000, 0}, 1, [[BumpWire.Leaf{off, 3, h}]]}) == Fail{BumpWire.BadFlag{}} : Result<&2, &2, BumpWire.BumpError, +List<U32>>}

# LAW: a duplicate marker (flag 01) carrying any hash bytes is rejected,
# for every offset and every non-empty hash list.
# Source: BRC-74 Flags table (01 = nothing follows) + LOCAL POLICY gate.
# Expected proof: {==} (leaf_shape_err.go case 1 _ after Nil).
law bsv_w6e_bump_encode_rejects_flag1_with_hash:
  for +off: U64.U64
  for +x: U32
  for +rest: +List<U32>
  {BumpWire.encode_bump(BumpWire.Bump{U64.U64{1000, 0}, 1, [[BumpWire.Leaf{off, 1, x <> rest}]]}) == Fail{BumpWire.BadHashLength{}} : Result<&2, &2, BumpWire.BumpError, +List<U32>>}

# LAW: treeHeight 0 is rejected for every blockHeight.
# Source: BRC-74 Global table (tree height max 64; level 0 must exist per
# bump_wire header strictness) + LOCAL POLICY gate. Expected proof: {==}.
law bsv_w6e_bump_encode_rejects_bad_height_zero:
  for +bh: U64.U64
  {BumpWire.encode_bump(BumpWire.Bump{bh, 0, Nil{}}) == Fail{BumpWire.BadHeight{}} : Result<&2, &2, BumpWire.BumpError, +List<U32>>}

# LAW: treeHeight 65 is rejected for every blockHeight (leaf is a fixed
# boundary leaf; the height check fires first in first-error order).
# Source: BRC-74 Global table (tree height, max 64). Expected proof: {==}.
law bsv_w6e_bump_encode_rejects_bad_height_65:
  for +bh: U64.U64
  {BumpWire.encode_bump(BumpWire.Bump{bh, 65, [[BumpWire.Leaf{U64.U64{0, 0}, 2, [17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17]}]]}) == Fail{BumpWire.BadHeight{}} : Result<&2, &2, BumpWire.BumpError, +List<U32>>}

# LAW: a level 0 with zero leaves is rejected for every blockHeight.
# Source: BRC-74 Level encoding (level 0 carries the txids of interest) +
# LOCAL POLICY gate (nLeaves == 0 at level 0). Expected proof: {==}.
law bsv_w6e_bump_encode_rejects_empty_level0:
  for +bh: U64.U64
  {BumpWire.encode_bump(BumpWire.Bump{bh, 1, Con{Nil{}, Nil{}}}) == Fail{BumpWire.EmptyLevelZero{}} : Result<&2, &2, BumpWire.BumpError, +List<U32>>}

# LAW: merging two empty level arrays is the empty result (base case only;
# self-merge idempotence for non-empty canonical levels is OPEN, see NOTES).
# Source: supporting mathematics for BumpOps.merge_levels recursion.
# Expected proof: {==} (already proved track-locally in
# conformance/core-wave-6/E/proposed_proofs.bend merge_levels_nil).
law bsv_w6e_bump_merge_levels_nil:
  {BumpOps.merge_levels(Nil{}, Nil{}) == Done{Nil{}} : Result<&2, &2, BumpOps.BumpOpsError, +List<+List<BumpWire.Leaf>>>}

# ==========================================================================
# JOB 2 — prefix bsv_w6e_tree_  (proof command: --check-prefix bsv_w6e_tree_)
# Tree odd-tail duplication. Supporting mathematics: BRC-74 "duplicate
# working hash" (flag 01) and root calculation duplicate the last node of
# an odd level; pkgs/merkle/tree.bend pair_hashes/pair_trees implement
# that step with NO 32-byte length premise, so these laws claim only the
# structural duplication, never txid validity (a 32-byte premise would
# belong with the OPEN E05(1) validate-fold law). All four are lifts of
# the {==} proofs already in conformance/core-wave-6/E/proposed_proofs.bend
# lines 22-35 (h2 there is inlined here; LAWS.bend has no h2 helper).
# ==========================================================================

# LAW: a singleton level pairs the node with itself.
law bsv_w6e_tree_pair_hashes_singleton_dup:
  for +x: +List<U32>
  {Tree.pair_hashes([x]) == [Hash.hash256(List.append(&2, U32, x, x))] : +List<+List<U32>>}

# LAW: a three-node level pairs (a,b) and duplicates the odd tail c.
law bsv_w6e_tree_pair_hashes_three:
  for +a: +List<U32>
  for +b: +List<U32>
  for +c: +List<U32>
  {Tree.pair_hashes([a, b, c]) == [Hash.hash256(List.append(&2, U32, a, b)), Hash.hash256(List.append(&2, U32, c, c))] : +List<+List<U32>>}

# LAW: the width-3 sequential root duplicates the odd tail c.
law bsv_w6e_tree_root_seq_three:
  for +a: +List<U32>
  for +b: +List<U32>
  for +c: +List<U32>
  {Tree.root_seq_of([a, b, c]) == Some{Hash.hash256(List.append(&2, U32, Hash.hash256(List.append(&2, U32, a, b)), Hash.hash256(List.append(&2, U32, c, c))))} : Maybe<+List<U32>>}

# LAW: a singleton tree level pairs the tree node with itself.
law bsv_w6e_tree_pair_trees_singleton_dup:
  for +x: Tree.MerkleTree
  {Tree.pair_trees([x]) == [Tree.Node{x, x}] : +List<Tree.MerkleTree>}

# ==========================================================================
# OPEN — DO NOT LAND (statements preserved for the record; see NOTES.md E05
# and disposition table). Adding any of these now would either fail its
# proof prefix or weaken a genuine obligation (AGENTS 3.4).
# ==========================================================================
# OPEN-A duplicate/bad-order quantified encode rejects: needs
#   U64.cmp_u64 reflexivity/order lemmas plus Validated.exactly_32/bytes_ok
#   Bool.and decomposition to show the shape error is None before the
#   order error fires (first-error order). Closed instances: W6-E01 rows.
# OPEN-B bsv_w6e_bump_json_u64_decimal_exact (all U64 decimal round trip):
#   needs fuel induction over u64_decimal.go/divmod10 and parse_u64_dec
#   dec_loop (10*q+d reconstruction). Vectors: W6-E02 (incl. 2^64-1 exact).
# OPEN-C bsv_w6e_bump_json_roundtrip (canonical JSON<->wire for all bumps):
#   needs parser/emitter inverse lemmas plus E05(1) congruence work.
#   Vectors: W6-E03/E06. Never replace with samples.
# OPEN-D E05(1) width-3 validate fold == tree fold, and general width form.
# OPEN-E E05(2) merge idempotence merge_levels(sort_levels(lv),...) == lv.
#   Exact stuck goals, assumptions and missing inductions: NOTES.md.
