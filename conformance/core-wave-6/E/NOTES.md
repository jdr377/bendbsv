# Track E · bsv-av1e.33 · BRC-74 checked BUMP encoding and algebra

Base `6b079ca` (branch `w6-e`). Pinned BRC-74 text: submodule
`ReferenceRepos/` is not checked out in this worktree; text was read from
`E:\bendbsv\ReferenceRepos\BRCs\transactions\0074.md` (read-only) and its
SHA-256 `27dff591ed606a6d80cc1fd5e83c3fa68190cb79b17d62396c61e992ccf7e97c`
matches `planning/brc-coverage.json` (number 74). A temporary junction to
that checkout was used only to run the retained wave-3 validator and was
removed before commit; it is not part of any commit.

Retained suite: `python -B conformance/core-wave-6/E/check.py`
(121 frozen cases, independent hashlib oracle in `generate_E6.py`;
altered-expectation control flips one expectation and must FAIL).

## Clause → symbol → caller → test trace (before)

| BRC-74 clause | Reachable Bend symbol | Production callers | Pre-existing test |
|---|---|---|---|
| Binary layout (Global/Level/Leaf/Flags), canonical CompactSize | `BumpWire.parse_bump` | `cli/verify_core.bend`, `BeefWire` cursor parse, `SpvPackage`/STUMP/TSC via `validate_bump` | wire fixtures, track-I runner, closed laws `bsv_bump_wire_*` |
| Root calculation | `BumpValidate.validate_bump` → `ValidateOk.root` (computed, wire order) | `Spv.spv_verify_pow` (binds to trusted anchor headers), `BumpOps.combine/extract/trim` | wire fixtures, `bsv_plan_bump_root_single_tx` |
| Merging (same height, same root) | `BumpOps.combine` | library alias `BumpOps` | `bump-combine-*` wire fixtures |
| JSON encoding (shape, leaf fields, reversed hash hex) | `BumpWire.bump_to_json` (emission only) | library alias `BumpWire` | track-I `bump-json` lane |
| JSON→binary conversion | **none existed** | host adapters only | none |

Defects reproduced on base (RED commit `69d30d1`, checker 61/121):
`encode_bump` serialized any typed record verbatim (bad flags, 31/33-byte
hashes, unsorted/duplicate offsets, treeHeight mismatch/>64 all encoded
to garbage bytes); `bump_to_json` rejected every `blockHeight`/`offset`
above U32 with `Unsupported{}` and printed short hashes unchecked; no
JSON parser existed on any surface.

## E01 — public-path validity before serialization

Typed-tree paths are now split explicitly:

- **Checked (public):** `BumpWire.encode_bump : Bump -> Result<BumpError, bytes>`
  and `BumpWire.bump_to_json` (same gate) validate BEFORE emitting:
  `BadHeight` (treeHeight ∉ 1..64 or ≠ level count), `EmptyLevelZero`,
  per-leaf `BadFlag`/`BadHashLength` (flags exactly 00/01/02 with coupled
  32-byte/empty hash), per-level `DuplicateOffset`/`BadOrder` (strictly
  ascending offsets). First-error order is documented in `bump_wire.bend`.
  Semantic rules (offset width vs treeHeight, marked-txid presence, root
  folding) stay in `validate_bump` and are not duplicated.
- **Internal trusted:** the former unchecked body is now
  `BumpWire.encode_bump_trusted`, labelled INTERNAL, used only where the
  record already came from `parse_bump`/`validate_bump`:
  `BeefWire.encode_bump_bumps` (delimited hunk; Track F owns BEEF
  serializer rejection — see exposure gaps).
- **Bytes paths (already checked):** `parse_bump`/`hex_to_bump` (canonical
  CompactSize, flags, exact consumption, level sorting, duplicate and
  empty-level-0 rejection), `validate_bump` (semantics + computed root).

Before/after (W6-E01, 15 cases): base 2/15 → fix 15/15. Permitted
neighbour (canonical singleton) passes on both; every forbidden neighbour
above failed on base by being silently encoded.

## E02 — U64 boundaries, CompactSize, exact JSON numbers

- CompactSize encode/decode at 252/253, 65535/65536, 2^32−1, 2^32,
  2^64−1 for both `blockHeight` and leaf `offset`: **already correct on
  base** (prior U64 carry/extraction repairs preserved, 14/18 base →
  18/18 fix; the 4 base failures were the JSON U32 limit, not CompactSize).
- `bump_to_json` now emits exact full-U64 decimal for `blockHeight` and
  every `offset` via a 16-bit-limb divmod-10 (`u64_decimal`); no U32
  narrowing of the value (lo/hi are limbs of the result, never truncated
  magnitudes) and no JS Number anywhere in Bend. Max-U64 values emit
  `18446744073709551615` exactly (fixture `tojson-bh-max`/`off-max`).
- `json_to_bump` accumulates decimal into U64 by checked
  multiply-by-10 (per-word carry flags); `18446744073709551616` (2^64) is
  rejected `BadJson` — unrepresentable values are explicit errors, never
  wrapped or rounded. Fractions/exponents/signs/leading zeros likewise.

## E03 — JSON round trip (implemented, precisely bounded)

New pure-Bend `BumpWire.json_to_bump : String -> Result<BumpError, Bump>`
plus strengthened `bump_to_json`; W6-E03: 1/43 base → 43/43 fix.
Bounded domain (also in the `bump_wire.bend` header):

- Object member order insignificant (top level and leaf); duplicate or
  unknown members → `BadJson`. Leaf members exactly: `offset` (required),
  `hash`, `txid`, `duplicate` (booleans; explicit `false` = absent).
- `duplicate:true` ⇒ no `hash`, not a txid; non-duplicate ⇒ `hash`
  required; duplicate+txid, duplicate+hash, txid-without-hash → `BadJson`.
  No binary flag 0x03 is ever produced.
- `hash` must be exactly 64 hex chars (either case); decoded then
  **reversed to wire order** (`Bytes.reverse`), mirroring the emitter's
  display reversal. Short/odd/non-hex → `BadHashLength`.
- Numbers: unsigned decimal integers only, ≤ 2^64−1 (see E02).
- Strings: no escapes (backslash → `BadJson`); keys must match literally.
- Whitespace (space/tab/LF/CR) allowed between tokens; trailing content
  after the closing brace → `BadJson`.
- Levels are **sorted at parse** (mirrors `parse_bump`'s `sort_level`);
  duplicate offsets → `DuplicateOffset`. Path length is treeHeight:
  0 or >64 → `BadHeight`; empty level 0 → `EmptyLevelZero`.
- Round trip: canonical JSON → parse → emit is byte-identical;
  emit → parse → checked-encode reproduces the canonical wire bytes
  (incl. the published 813706 example in both directions).

## E04 — odd-width trees; computed root vs trusted anchor

W6-E04: 37/37 on base and fix (no reducer change; neighbours preserved).
Python-oracle trees of width 1, 3, 4, 5: every single-target and
all-target root, plus `extract` per target, equals the oracle root.
Variants: missing sibling → `MissingSibling`; missing duplicate-last
marker → `MissingSibling`; explicit hash at the duplicate slot folds
identically (permitted neighbour); dup marker at an even offset →
`BadLeaf`; conflicting given interior hash → `ConflictingHash`.
A consistently-corrupted sibling+parent pair validates to the *corrupted*
computed root — by design: `validate_bump` proves self-consistency only.
Trust comes from `Spv.spv_verify_pow` (`pkgs/merkle/spv.bend:641-664`),
which binds `ValidateOk.root` (the computed root) and `block_height` to a
caller-trusted `ChainView`/`TrustedAnchor` header chain. The fixture
`W6-E04-w3-corrupt-sibling-root` pins exactly this distinction.

## E05 — quantified proofs: proved parts and exact stuck goals

Track-local proposals in `proposed_proofs.bend` (compiles clean;
addressed to the integrator — `LAWS.bend`/`PROOF.bend` untouched):

- **Proved by `{==}` over the real functions:** odd-tail duplication at
  `Tree.pair_hashes` (singleton and width-3), `Tree.root_seq_of([a,b,c])`
  fold, `Tree.pair_trees` odd tail, and the `merge_levels(Nil, Nil)` base
  case. (Tree-level root induction already exists as
  `bsv_plan_proof_merkle_induction_root_eq_root_seq`.)
- **OPEN (1) BUMP odd-tail correctness:** quantified
  `validate_bump(width3_bump(a,b,c)) == Done{ValidateOk{…, h2(h2(a,b),h2(c,c))}}`
  under exactly_32/bytes_ok premises. The naive proof reduces to the
  expected root everywhere except the first leaf-ingestion check, stuck
  verbatim at
  `BV.leaf_level.go(…, BV.leaf_step.go(BV.leaf_to_node.hash(…, Bool.and(Bool.and(count_at_least(32n,a), rest_is_nil(drop_n(32n,a))), bytes_ok.go(a, True{})))))`.
  Remaining work: Bool.and congruence rewrites for the ten variable-hash
  checks through `leaf_to_node.hash → leaf_step.go → leaf_level.go →
  seed_of/onel/shape` (`%Equal.sym` style of `bump_proofs.bend`), plus a
  `Hash.hash256` length/byte lemma for interior slots. Full term in
  `proposed_proofs.bend`.
- **OPEN (2) merge idempotence:** quantified
  `merge_levels(sort_levels(lv), sort_levels(lv)) == Done{lv}` under
  canonical-order + leaf-shape premises (the `merged` premise of the
  existing conditional law `bsv_plan_bump_merge_self_after_validation`).
  Stuck verbatim at
  `BO.merge_leaves.go([], [l], [], l, U64.cmp_u64(offset_of(l), offset_of(l)), EqInfo{eq_flag.go(Cmp.is_eq(U32.cmp(flags,1)), …), list_eq(hash,hash,True), Cmp.is_eq(U32.cmp(flags,2)), …})`.
  Needs cmp reflexivity, `list_eq` self-equality by induction, a 3-way
  flag case split, and (multi-leaf) sortedness preservation — none of
  which exist as lemmas today. Neither obligation was weakened.

## E06 — library/consumer exposure

- `library.bend` already aliases `BumpWire`, `BumpValidate`, `BumpOps`
  (capability 15, BRC-74); the checked entries are reachable as
  `Library.BumpWire.encode_bump`, `.bump_to_json`, `.json_to_bump`,
  `.parse_bump`, `Library.BumpValidate.validate_bump`,
  `Library.BumpOps.combine/extract/trim`. Track driver exercises the same
  symbols (identical modules).
- Same target set/roots after merge/trim/extract/re-encode/re-parse and
  wire→JSON→wire: W6-E06 8/8 (base 7/8; the JSON leg was the stub).
- **Gaps (tracked, not hidden):**
  1. `adapters/consumer/` (C/JS bridge) exposes **no BUMP functions**
     (searched all `.c/.h/.js/.mjs/.ts`); library reachability is not
     consumer reachability. Bridge ownership is the integrator's.
  2. `BeefWire.serialize{,_v2}` still uses `encode_bump_trusted` over
     arbitrary records (precondition: parsed/validated) — Track F (F2)
     owns serializer rejection; delimited hunk left in place.
  3. `cli/verify_core.bend` reaches `parse_bump`+`validate_bump` only
     (no JSON lane) — host-adapter territory; `json_to_bump` gives it a
     pure entry when wanted.
  4. `bump_to_hex` return type changed to `Result` with `encode_bump`;
     no in-tree callers existed (checked by grep + module checks).

## Regression evidence (all serialized, bounded defaults)

- Track checker: **121/121 PASS**, `RESULT ok`, altered control rejected.
- Retained wave-3 track I: `python -B conformance/check_core_wave3.py --track I`
  → **GREEN 12/12** after superseding one stale pin (see below).
- Wire fixtures: `python scripts/conformance.py --fixtures
  conformance/fixtures/wire/fixtures.jsonl --runner
  conformance/wire_runner.bend` → exit 0.
- `bend --check-only` exit 0: `bump_wire`, `bump_validate`, `bump_ops`,
  `beef_wire`, `stump_wire`, `tsc_wire`, `wire_runner`, track-I
  `runner_bump`, track-E `runner_wave6e` + `proposed_proofs`, `library.bend`,
  `cli/verify_core.bend`.
- Proof preflight (no law edits): `bsv_bump_wire_` PASS,
  `bsv_plan_bump_` + `bsv_plan_proof_spv_der_script_bump_` PASS (6 groups),
  `bsv_plan_beef_` PASS (5 groups).

### Stale pin superseded (integrator please confirm)

`conformance/core-sweep-3/I/W3-I12.jsonl` row `w3-i12-15` expected
`Wire:Unsupported` for a bump-json case with offset 2^32 (the old U32
emitter limit). E02 removes that limit by design; the row now expects the
exact emitted JSON
`{"blockHeight":100,"path":[[{"offset":4294967296,"txid":true,"hash":"b7743a8c…9fb"}]]}`
with a supersession note in its `source` field (independently verified:
offset decimal exact, hash is the byte-reversal of the wire hash in the
row's args). This is the sole wave-3 fixture change.

## Proposed law texts (integrator-owned LAWS.bend/PROOF.bend)

Draft dispositions (ledger rows owed in `planning/LEGACY-LAW-SCOPE.md`,
evidence citations in `planning/capability-evidence.json` — both
integrator-owned, not edited here). No existing law is weakened,
retired, or rewritten by this track; all are ADDITIONS except the
fixture pin above (moved example, not a law).

1. **ADD quantified** `bsv_w6e_bump_encode_rejects_bad_flag` /
   `…_bad_hash_length` / `…_bad_order` / `…_duplicate_offset` /
   `…_bad_height_shape`: for all `bh th levels` with
   `BumpWire.encode_shape(Bump{bh, th, levels}) == Some{…}` ⇒
   `encode_bump == Fail{…}`. Wording source: BRC-74 Flags/Level tables +
   local canonical-shape policy (label as supporting mathematics).
   Evidence: W6-E01 fixtures (vectors tier) + `encode_shape` structure.
2. **ADD quantified** `bsv_w6e_bump_json_u64_decimal_exact`: for all
   `x : U64`, `u64_decimal` round-trips through `parse_u64_dec`
   (premise: decimal string length ≤ 20). Evidence: W6-E02.
3. **ADD quantified** `bsv_w6e_bump_json_roundtrip`: for all canonical
   `b` (encode_shape ok), `json_to_bump(bump_to_json(b)) == Done{b}`
   modulo level sorting (canonical levels are already sorted). Evidence:
   W6-E03/E06 vectors; general proof = OPEN (same congruence work as
   E05 (1)) — propose as fixture-backed law only when the integrator
   accepts the proof decomposition, else keep vectors.
4. **ADD (proof exists, track-local)** tree odd-tail lemmas from
   `proposed_proofs.bend` (`pair_hashes` singleton/triple,
   `root_seq_of` width-3, `pair_trees` odd tail) — `{==}` proofs,
   integrator to place under the existing tree-law namespace.
5. **OPEN, do not add yet:** E05 (1) validate-fold == tree fold and
   (2) unconditional merge idempotence. Exact stuck goals in
   `proposed_proofs.bend`; original obligations preserved.

## Library export proposal for the integrator (library.bend untouched)

No new import needed (`BumpWire` already aliased, capability 15). Suggest
amending the capability-15 note to:

> "BumpWire, BumpValidate, BumpOps; checked encode (Result) and JSON
> round trip (json_to_bump/bump_to_json, full-U64 exact decimals);
> structure and root recomputation checked; computed root requires
> trusted-anchor binding (Spv)"

and optionally adding signature-pinning examples mirroring the existing
`example_*` defs:
`example_bump_encode_checked`, `example_bump_json_parse`,
`example_bump_root_anchor` (validate → ValidateOk vs Spv anchor).

## Suggested Bead disposition

**Do not close bsv-av1e.33 yet.** E01–E04 and E06 are discharged at the
vectors tier (121/121 + retained suites green). E05 remains open: two
quantified inductions are precisely stuck (goals recorded above, in
`proposed_proofs.bend`), and the JSON-domain bound is documented rather
than universally proved. Close only when the integrator lands the E05
proof work (or explicitly accepts the bounded-unsupported disposition
for the general inductions) together with the ledger/evidence rows.
