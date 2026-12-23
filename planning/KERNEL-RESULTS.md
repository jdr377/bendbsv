# Kernel qualification results

`bsv-plan-kernel-repair` tracks the full BendTT verdict. The existing targeted evidence includes the symbolic RIPEMD-160 checkpoints and selected proof groups. The final section records complete qualification for the committed repair. [RIPEMD evidence](evidence/2026-11-25-wave-1.5-gate.md) · [Approved fuel design](KERNEL-FUEL-DESIGN.md)

## Reproduce

From PowerShell in the shared checkout:

```powershell
pwsh -NoProfile -File scripts/kernel_check.ps1 -PlanOnly
pwsh -NoProfile -File scripts/kernel_check.ps1
pwsh -NoProfile -File scripts/kernel_check.ps1 -Fuel 1600000000
```

The first command emits and fingerprints the canonical proof groups. The second uses Bend 2.0.40 and the repository's Lean 4.34.0 override in the WSL login shell. It checks a true equality and a false equality before running every emitted group sequentially under `run_bounded.py` defaults. Run the second command on a stable source revision after the current shared proof gate finishes. Use `& ./scripts/kernel_check.ps1 -Group 0,129` from PowerShell to diagnose selected groups from the current plan.

The default command uses the stock 400M kernel. The explicit 1.6B command builds a separate kernel in the run directory from the pinned BendTT source. It checks that the only source change is the fuel constant, records the new source and binary hashes, and selects the binary through Bend's `BENDTT` override. The 1.6B path also passes a true and deliberately false translated proposition directly to the rebuilt kernel before any group dispatch. Both modes use the existing 48 MiB Bend machine stack setting and the normal process memory guards. Each run keeps its revision, source status, canonical import fingerprints, emitted pair hashes and command reports under `.scratch/kernel-verdict/`. A full success requires all groups, both expected control outcomes, and unchanged canonical inputs across the run. Selected-group verdicts cover only the selected groups.

## Preparation checked

| Check | Result |
| --- | --- |
| Canonical plan against the staged ordinal and inscription inputs | Exit 0, 130 generated pairs accounting for 2,674 laws |
| Plan with diagnostic selection | Exit 0, exactly two selected groups |
| Plan with an absent group | Exit 1 |
| Version commands through the harness's bounded WSL launcher | Exit 0, Bend 2.0.40 and Lean 4.34.0 |

## Stock kernel run

The full run on 2026-11-28 used Bend 2.0.40 and Lean 4.34.0, starting at `8934b13aea71024d2226dd263b8d39fee1c8d44d` with the ordinal and inscription dispositions staged. The canonical source closure digests were `e54ba745c4ab87bd434cfada71bbede8653723edfed46724903b7c8f04f1351a` for LAWS and `7663a1b272e5ce2dc39c0d2d4ffb32975d8ab3541c26fd4b80b5752cb4011745` for PROOF. Raw reports are under `.scratch/kernel-verdict/20261128-210641-da4ae0de/`.

| Check | Result |
| --- | --- |
| True equality | Exit 0, `ALL PROOFS CHECK`, 0.302 s |
| False equality | Exit 1, `SOME PROOFS FAIL`, expected 1 and observed 2, 0.211 s |
| Full set of emitted proof groups | Exit 1. 105 passed, including group 01 with RIPEMD-160 x1000. Of 25 failures, 24 reported `out of fuel` and group 72 reported a Bend machine-stack overflow. |
| Resources | 3,631.46 s in group checks, 2,314,876 KiB peak group RSS, zero swap and zero watchdog kills |
| Group 72 on the same generated inputs with the existing machine stack setting | Exit 0, `ALL PROOFS CHECK`, 23.98 s, 1,555,832 KiB group RSS, zero swap |
| `& ./scripts/kernel_check.ps1 -Group 72` after the harness update | Exit 0 with both controls and `KERNEL SELECTED GROUPS PASS`. The selected verdict took 23.32 s with 1,502,724 KiB group RSS. |

## Comparing the fuel results

The installed Bend executable, BendTT source and BendTT executable match the three SHA-256 fingerprints in the earlier fuel design. The installed `bendtt.lean:158` sets `FUEL` to 400,000,000. Each definition's type check and value check receive that budget separately. The comparison routines also start fresh bounded passes. The budget limits kernel reduction and comparison work, and gives the kernel a way to stop when it cannot finish a check. The stock BendTT executable accepts a file path only. The design's configurable fuel and suggested ceiling were proposals. This run used neither. [Fuel mechanism and original fingerprints](KERNEL-FUEL-DESIGN.md)

The previous recorded monolithic verdict stopped at the first definition that exhausted fuel, RIPEMD-160 x1000. The ordinary integrated proof gate uses Bend `--check-only`. This verdict ran 130 independent groups and continued after failures. Each fuel diagnostic identifies the first blocked definition in its group and leaves subsequent definitions in that group without a verdict. The older runs therefore provide no comparable count of blocked groups. An earlier targeted verdict did expose the same SHA-512 HMAC blocker now reported in group 39. [Prior monolithic verdict](KERNEL-FUEL-DESIGN.md#2-failure-to-reproduce-exact-commands-exit-codes-versions) · [Earlier targeted evidence](evidence/2026-11-28-beef-resolution-proof.md)

The 24 first-reported blockers are closed examples. All 24 law statements and proof bodies match both the pre-staging revision `8934b13` and the last green integrated batch revision `6c744c5`, ignoring comments and blank lines. That comparison confirms the propositions and bodies were already present. A full verdict at the older revisions would be needed to measure their historical failure counts.

The reviewed dispositions assign 13 of the 24 to fixtures, two to retirement and nine to keep. These dispositions remain separate from the fuel diagnosis. Preserve the original failing baseline and use unchanged statements for fuel experiments. A fixture replacement can establish the stated example through the compiled implementation. It leaves that statement's kernel status unresolved. A retirement requires its own documented rationale and applicable replacement evidence. [Law disposition ledger](law-triage/README.md)

The stack fix changes only this harness. The law ledger delta is zero. Full-corpus kernel qualification remains open.

## 1.6B kernel preflight

`pwsh -NoProfile -File scripts/kernel_check.ps1 -Fuel 1600000000 -Group 5` exited 0. The isolated build took 86.30 s, peaked at 1,138,376 KiB group RSS and used zero swap. The rebuilt kernel accepted the true translated equality and rejected the false one at `witness` with `expected: U32.lit1` and `observed: U32.lit2`. Group 05 passed through Bend `--verdict` in 1.22 s. The source and binary SHA-256 values are `6a996f9e60cc2ecf64bdea12fa5eade16c68d31335767d52e74825b73ba72fc1` and `109f9efb65227902f12e7c3c5227035aa35b8268d012503504ffe5e259995c96`. The original source and installed binary still match their stock fingerprints. Logs are under `.scratch/kernel-verdict/20261128-225551-8f71b463/`.

Windows PowerShell 5.1 split the inline Bash program in the first attempt. The launcher now passes shell script files and requires the build artifacts before proceeding. The 5.1 preflight rebuilt the same binary, ran both direct equality controls, and passed group 05. Build time was 37.51 s and the group verdict took 1.18 s. Logs are under `.scratch/kernel-verdict/20261128-230050-d0e021ca/`.

## 1.6B rerun of the 24 stock fuel failures

The run on 2026-11-28 through 2026-11-29 selected the 24 groups that exhausted fuel at 400M. The canonical import fingerprints and all 24 emitted law/proof pair hashes match the stock run. The isolated kernel binary matched the preflight SHA-256 above. Both equality controls also gave the expected results when invoked directly on BendTT. Reports are under `.scratch/kernel-verdict/20261128-230206-c6881757/`.

- **10 groups passed** at 1.6B. They were 15, 19, 26, 27, 32, 39, 40, 50, 102 and 111.
- **14 groups still exhausted fuel.** Nine reached a later definition before stopping. Five stopped at the same definition. There were zero watchdog kills and zero swap.
- **Cost.** The same 24 groups took 2,212.86 s at 400M and 4,170.35 s at 1.6B. Peak group RSS at 1.6B was 4,496,104 KiB. The 24-group command exited 1.
- **Cumulative evidence on the matching inputs.** 116 of 130 groups have a passing verdict across the stock run, the separate group 72 stack rerun and this 1.6B run. Full-corpus qualification remains open.

| Group | First definition that exhausted fuel at 1.6B | Compared with 400M |
| --- | --- | --- |
| 02 | `bsv_bump_inclusion_4leaf` | Later |
| 03 | `bsv_beef_roundtrip` | Same |
| 10 | `bsv_secp256k1_limb_double_vector` | Later |
| 11 | `bsv_plan_tree_five_leaf_double_dup` | Later |
| 14 | `bsv_plan_bump_root_five_txid_odd_tail` | Later |
| 16 | `bsv_plan_tsc_wire_published_root` | Later |
| 17 | `bsv_plan_bump_merge_combine_roundtrip` | Later |
| 18 | `bsv_plan_beef_graph_duplicate_rejected` | Later |
| 35 | `bsv_plan_proof_merkle_fold_three_leaf_odd_tail` | Later |
| 47 | `bsv_plan_cat_hd_mnemonic_zero_vector_fixture` | Same |
| 48 | `bsv_plan_cat_labels_filter_from_ok` | Same |
| 67 | `bsv_plan_cat_overlay_sessions_attestation_preimage` | Same |
| 112 | `bsv_plan_crypto_sign_prep_then_verify` | Later |
| 115 | `bsv_plan_spv_package_verified_beef_spend` | Same |

The review ledger has five `KEEP` dispositions among these first blockers. The other nine have independently reviewed fixture or retirement dispositions. Use each law's ledger and evidence for any eventual disposition. This run records the kernel failures on unchanged inputs. [Law dispositions](law-triage/README.md)

## Integrity audit of the remaining blockers

All 14 first-reported blockers are closed equalities with reflexivity witnesses. A blocked group contains further definitions whose verdicts are unknown. The audit leaves the original statements in place and identifies the evidence needed for each next step. Pending transfers to conformance provide vector evidence once their exact replacements and altered-expectation controls pass.

The reduction paths below come from the exact generated propositions and the functions they call. A source trace identifies the work demanded by the equality. Component checks below establish which parts independently exhaust fuel in selected cases. Exact fuel attribution within the other operations remains open.

| Group | Reduction demanded by the first blocked equality | Evidence or repair required |
| --- | --- | --- |
| 02 | The legacy BUMP path and the full four-leaf tree compute their roots separately. Both evaluate nested double-SHA256, including the same right subtree. The Nat block height is present in the model and unused by this root calculation. | Retire only on the existing superseded-model rationale. Check the pinned compound BUMP fixtures against independent 32-byte roots and update the BRC-9 and BRC-74 citations. |
| 03 | The legacy BEEF roundtrip serializes a synthetic path and transaction, then reconstructs and compares the whole result. The isolated decoder exhausts fuel on independently supplied exact bytes. It uses Nat CompactSize, Nat-valued satoshis and little-endian accumulation through Nat. | Verify the checked BRC-62 v1 roundtrip and malformed bump-index fixture under the existing superseded-model disposition. Retain the separate checked dependency and graph theorems. |
| 10 | The generator doubling applies full 256-bit field squaring and multiplication. The projective equality to 2G scales both coordinates through further field products before comparison. | Add the exact `JacobianDouble(generator())` lane with an independently expected SEC encoding of 2G and the original equality. The planned `secp256k1-original-double-vector` ID is absent. |
| 11 | The sequential reducer takes the five leaves through levels of 5, 3, 2 and 1 nodes, performing six double-SHA256 pair reductions with odd-tail duplication. The equality compares against a fixed root. | Keep the result. Prove odd-tail correspondence for each level with a symbolic pair hash. Reuse it for the exact statement and check the fixed root against the independent oracle. |
| 14 | Checked BUMP validation checks levels and marked offsets, builds parent candidates from sibling hashes, merges the maps and reduces the three levels before comparing the complete `ValidateOk` value. | `bump5-synthetic` is present. Confirm its exact input, checked fields and odd-tail/root result match the law before transferring the vector. |
| 16 | The published TSC helper first runs checked proof decoding, then reduces the parsed sibling path to the expected root. The outer `Bool` hides both wire decoding and path hashing. | `tsc-published-root` is present. Verify the exact published proof and independently expected root before transferring the vector. |
| 17 | The merge example decodes two proofs, validates both roots, merges their levels, revalidates the merged root and encodes the result for exact byte comparison. | `bump-combine-p1-p2` is present. Verify the merged bytes and required fields before transferring the vector. |
| 18 | The checked graph processes two copies of an anchored raw transaction. The first record has shape, txid and anchor checks. The second record still computes its txid before it can return `DuplicateTxid`. | Keep the exact error. The quantified duplicate-ID theorem passed in stock group 126 and proves nonacceptance. To recover the exact constructor, show the original first-record prefix succeeds and use the second-record duplicate short circuit. |
| 35 | The left side builds the odd-tail tree, extracts the path with sibling roots, then hashes the path. The right side independently reduces the txid levels to a root, which also evaluates double-SHA256. | Keep the three-leaf result. Use arbitrary-tree extraction and fold lemmas plus list-builder odd-tail correspondence. These are the existing `bsv-plan-merkle-induction` and `bsv-plan-proof-merkle` obligations. |
| 47 | The exact 12-word mnemonic uses a full 2,048-entry scan for recognition, then a second full scan per word to get its index. The later step packs entropy and computes the SHA-256 checksum. | Use one bounded lookup per word and preserve first-match and unknown-word semantics. The fixture currently observes only `ok`. Require the exact 16 zero entropy bytes and an altered-expectation control before moving the original law. |
| 48 | A thirteen-digit millisecond value is accumulated through `Nat` arithmetic even though the law ultimately checks only the accepted filter result. This law fails on its own. | Keep `action time from 1738368000000` acceptance. Correct the representation and numeric ordering and retain the three compiled counterexamples below. |
| 67 | BRC-178 formats three byte fields as hex and renders the payload size in decimal. The decimal path converts the two-word U64 through a Nat product with 2^32 even for the size-184 input with a zero high word. | Keep the exact preimage. Render the U64 directly in attestation and delivery, then check the original bytes and wide values. |
| 112 | The fixed nonce feeds generator scalar multiplication and normalization, inversion modulo the order and signing arithmetic. The result immediately enters full public-key decoding and ECDSA verification. | Add the absent `crypto-check-sign-prep-k1-original` lane for the original nonce, digest, low-S setting and public key. The RFC 6979 sign/verify fixture takes a different preparation path. |
| 115 | The closed SPV success decodes BEEF, validates the graph and trusted header/BUMP, resolves the spend, checks fees and executes the `OP_TRUE` script. It compares the checked txid and fee. | Add the absent `spv-beef-op-true-original` lane. Preserve all 206 wire bytes, anchor, header, policy, checked transaction ID and fee of one satoshi. Keep strict receipt and signed-spend evidence scoped to their separate operations. |

### BRC-114 compiled reproduction

The exact group 48 law and witness were extracted from the verified emitted pair. With only the label module and Base imported, the same 1.6B kernel again reported `out of fuel` at that law. Exit 1 in 85.22 s, peak group RSS 4,234,088 KiB, zero swap. Packing is unnecessary to reproduce the failure.

At the failed revision, the parser accumulated a millisecond magnitude as `Nat`. With both bounds supplied, the checked filter compared the original decimal byte strings lexicographically. BRC-114 requires unsigned decimal integer values and rejects `from >= to`. A separate compiled ESM probe of `build_filter` reproduced three incorrect results. Emission and Node execution both exited 0. [Label parser](../pkgs/protocols/labels.bend#L265) · [Bound comparison](../pkgs/protocols/labels.bend#L547) · [BRC-114 validation rules](../ReferenceRepos/BRCs/wallet/0114.md#validation-rules)

| From | To | Required | Compiled result |
| ---: | ---: | --- | --- |
| `9` | `10` | `ok` | `FromGeqTo` |
| `10` | `9` | `FromGeqTo` | `ok` |
| `01` | `1` | `FromGeqTo` | `ok` |

Probe artifacts are under `.scratch/kernel-verdict/label-filter-isolated/`.

The original BRC-178 preimage uses size 184. The former formatter converted the whole U64 to `Nat` before rendering, including a product with 2^32 even for a zero high word. Both attestation and delivery used that formatter.

### Component checks at unchanged fuel

The following scratch diagnostics used the already-built 1.6B kernel from the 24-group run, with the same binary hash and default host guards. They test parts of the original reductions. The canonical law and proof closure fingerprints match the full run. All eight probes used zero swap. Scratch inputs and command reports are under `.scratch/kernel-verdict/blocker-components/`.

| Probe | Result | What it establishes |
| --- | --- | --- |
| Encode the original group 03 BEEF record and compare with independently constructed 77 bytes | Exit 0, 2.57 s | Legacy encoding fits the budget on this input. |
| Decode those 77 bytes to the exact original BEEF record | Exit 1, out of fuel, 82.59 s, peak 3,973,620 KiB | The legacy decode stage reproduces the problem in isolation. Attribution to a specific Nat operation would require finer isolation. |
| Double-SHA256 on the first original 64-byte pair in group 11, checked against Python `hashlib` | Exit 0, 25.00 s | One pair fits. The result leaves the five-leaf multi-level equality unresolved and supports factoring the hash work from the structural proof. |
| `Hd.collect_indices` for the exact twelve mnemonic words, expected eleven zeros followed by index 3 | Exit 1, out of fuel, 53.76 s | Word lookup alone reproduces group 47. The two full traversals per word visit 49,152 entries for this input. |
| `Hd.checksum_ok` for those twelve indices and the expected 16 zero entropy bytes | Exit 0, 10.08 s | Bit extraction, checksum SHA-256 and entropy comparison fit separately. |
| `Nat.show(Sessions.u64_to_nat(U64.U64{184, 0})) == "184"` | Exit 1, out of fuel, 83.88 s, peak 4,435,052 KiB | The numeric conversion/rendering path alone reproduces group 67 with the original low-word size. |
| `Nat.show(184n) == "184"` | Exit 0, 0.42 s | Showing the same small number without the U64 conversion fits. |
| `Sessions.hex_encode` of the original 32-byte query ID, checked against independent lowercase hex | Exit 0, 1.66 s | This hex component fits separately. |

## First repairs at unchanged fuel

`bsv-kernel-representation` corrected the live BRC-114 decimal comparison, replaced the BRC-178 attestation and delivery size formatter with U64 division, and stopped BIP-39 dictionary lookup at the first match. The HD decoder now obtains each word's index in a single lookup. The BRC-114 module carries a normalized decimal digit list, preserving its 20-digit input policy and accepting values above U64 maximum. The module is internal to the v2 library graph. The old BRC-114 runner used unequal byte literals in its equality fixture and had extra trailing zeros in other timestamp literals. The same named fixture cases now supply the timestamps their expectations describe. The overlay generator now also emits the eight previously hand-added BRC-194 ordering fixtures.

The source statements and proof bodies in the three affected groups were kept. Exact extracted statements and re-emitted complete groups ran sequentially with the original 1.6B kernel binary, SHA-256 `109f9efb65227902f12e7c3c5227035aa35b8268d012503504ffe5e259995c96`, Bend 2.0.40 and Lean 4.34.0. Each positive verdict exited 0. The deliberately false label expectation exited 1 with the mismatch. No run used swap.

| Original group | Isolated verdict | Complete group verdict |
| --- | ---: | ---: |
| 47, exact BIP-39 zero entropy | 22.34 s | 33.14 s, 464,568 KiB |
| 48, exact BRC-114 lower bound | 1.03 s | 2.88 s, 158,320 KiB |
| 67, exact BRC-178 attestation bytes | 3.23 s | 20.95 s, 301,136 KiB |

The changed modules and conformance runners passed `--check-only`. The grouped preflight for `bsv_plan_cat_labels_`, `bsv_plan_cat_hd_` and `bsv_plan_cat_overlay_sessions_` exited 0 across groups 46, 47, 48, 67 and 68. Law-change summary for this repair is zero across additions, corrections, strengthening, fixture moves and retirements. The capability-evidence checker passed with 987 references after rebinding existing fixtures to the updated corpus fingerprints. The generated capability claims did not change.

The native and ESM runs used `scripts/conformance.py` with the retained
contract runners. Each altered-expectation run reported the named mismatch and
exited 1 on both backends.

| Suite | Native | ESM | Altered expectation |
| --- | --- | --- | --- |
| Labels | 27/27, 0.25 s | 27/27, 0.11 s | `time-from-nine-to-ten` reports an erroneous rejection. |
| Overlay sessions | 184/184, 2.81 s | 184/184, 0.28 s | `payload-preimage-max` expects the wrong preimage. |
| HD | 40/40, 0.60 s | 40/40, 0.21 s | `hd-mnemonic-brc75-exact-entropy` changes the final entropy byte. |

All three suites also passed under the interpreter backend used by the batch gate.

An earlier overlapping run supplied a labels input to the overlay runner
through the shared temporary batch file. Commit `5ebcc2d` gives every batch a
private input and cleans it up after execution. An overlap control ran two
native batches with both paths live and verified the distinct IDs and
expectations. The native harness self-test also passed. Reports are under
`.scratch/kernel-representation/`.

## Compiled replacement evidence for pending dispositions

`bsv-kernel-crypto-fixtures` adds six exact native cases from the reviewed
crypto dispositions. They use the original production arithmetic and
verification calls with the literal operands of each law. The generator
calculates compressed points or verifies the fixed-nonce signature with
python-ecdsa 0.19.2.

| Case | Exact native result | Altered expectation |
| --- | --- | --- |
| `secp256k1-original-double-vector` | Original Jacobian equality and compressed 2G | Changed SEC parity byte rejected. |
| `secp256k1-original-add-duplicate` | Generator self-addition equals 2G and encodes to the same point. | Changed SEC parity byte rejected. |
| `secp256k1-original-neg-vector` | Generator plus its inverse returns the exact infinity constructor. | Altered infinity encoding rejected. |
| `secp256k1-original-assoc-vector` | Both original addition orders compare equal and encode to 3G. | Changed SEC parity byte rejected. |
| `secp256k1-original-scalar-two` | The original scalar multiplication compares equal to 2G and encodes to the same point. | Changed SEC parity byte rejected. |
| `crypto-check-sign-prep-k1-original` | Typed `Done{True{}}` under the original nonce, key, digest and low-S setting. | Expected `false` rejected. |

The full native crypto suite passed 147/147, exit 0, 46.79 s to compile and
8.34 s to execute. The final runner check-only passed in 17.21 s. Each altered expectation returned exit 1 with its named
mismatch. The first runner draft hit the default RSS guard during
compilation. Passing the concrete operands to separately typed helper
functions reduced normalization during compilation while retaining the
exact calls. Fixture regeneration left the original 141 records and the
CHECKSIG fixture file intact. The evidence checker passed after rebinding the
four existing references to the changed crypto fixture file. The six
reviewed moves are recorded in the law ledger and included in the integrated batch.

The first scratch preview of group 10 skipped only the doubling vector. It
reached generator self-addition and exhausted fuel in 320.41 s, which
prompted qualification of all five reviewed fixed curve examples. The
next preview omitted all five and passed in 76.66 s, leaving the scalar-one
law and the structural statements in place. The scratch group 112 preview
omitted only the fixed-nonce signing example and passed in 78.69 s. That
preview includes the quantified signing composition. Both passing previews
used the same 1.6B kernel with zero swap. The previews hold the original
group boundaries. Canonical repacking and a matching kernel verdict remain
due when the law moves land.

A separate comparison qualified three existing native wire candidates.
The published TSC proof bytes and expected root match the group 16 law.
The two inputs and expected merged bytes match the group 17 law. For
group 14, the five-leaf BUMP matches every original level entry, flag and
offset, and independent double-SHA256 reproduces the odd-tail root.
The current wire runner compares only the root. The replacement still needs
to observe block height 1001 and tree height 3 before the exact law can move.
All three existing lanes passed in a 0.65 s native run. Individually altering
the root or merged bytes produced the expected failure for each lane.

The staged candidate passed the canonical kernel check on groups 10, 46,
47, 67 and 112 at 1.6B fuel. The groups took 122.51, 19.45, 1.52, 14.78 and
64.61 seconds respectively. Source-level and direct-kernel false controls
both rejected the changed proposition. The representation and crypto rows
were repacked before this run. The compiled-fixture moves are recorded in the
law ledger.

The integrated gate passed with exit 0 and its terminal success marker in
2,011.7 seconds. The ordinary proof stage covered 130 groups in 859.0
seconds with 129 fresh and one reused group. It reported 9,191 MiB minimum
available memory and 1,561 MiB peak group RSS. The first run had halted on
the ordinal marker at scripts/verify.ps1:3493 because its regex escaped the
parentheses twice. The corrected marker matched the same positive and
negative batches inside the full rerun.

At that stage, seven previously identified kernel blockers remained.
The later sections record their resolution.

| Groups | Remaining work |
| --- | --- |
| 18 | Preserve the exact duplicate-transaction error and prove the first record is accepted before the duplicate is rejected. The existing nonacceptance theorem is only part of that obligation. |
| 02, 14, 16, 17 | Apply the reviewed Merkle dispositions in `bsv-plan-law-apply-core-legacy-merkle` after the exact compiled checks and independent roots or bytes. |
| 03, 115 | Apply the checked BEEF dispositions and exact native/ESM SPV replacement in `bsv-plan-law-apply-core-legacy-beef`. |

Those group verdicts applied to the source closures at that stage.

## Arbitrary-tree Merkle induction

The new quantified theorem folds the production extractor's selected leaf
and sibling path to the production tree root. The witness encodes the exact
left/right decision and the extractor's adjusted index on a right descent.
Induction recurses on that witness, and the fold append lemma keeps sibling
hashes symbolic. The existing arbitrary-tree parallel/sequential root
theorem remains in the same proof group. A separate list-builder theorem
must relate the valid original transaction-list index to the tree witness.

The source module passed Bend `--check-only` in 1.84 s. The canonical
`--check-prefix bsv_plan_proof_merkle_induction_` preflight passed group 38
in 4.0 s. The complete emitted group passed BendTT `--verdict` at 1.6B fuel
in 4.67 s. All three commands exited 0. The theorem is recorded in the law
ledger. No fixture suite changed.

## Merkle reduction and odd-tail kernel verdicts

The general reduction theorem projects each level of trees to its list of
roots. Pairing before or after that projection yields the same next level,
including the odd tail. Induction over the reducer's structural fuel
connects the actual parallel and sequential reducers. Neither induction
step evaluates a concrete hash.

The original five-leaf root and three-leaf path equations retain their
statements. The five-leaf proof expands the shape symbolically and uses six
separate SHA-256d checkpoints whose bytes were recalculated with Python
hashlib. The three-leaf proof reduces both sides to the same symbolic
pair expression. The ledger records one added law and both proof replacements.

| Check | Exit | Wall seconds |
| --- | ---: | ---: |
| Merkle proof module `--check-only` | 0 | 48.38 |
| Canonical `--check-prefix bsv_plan_proof_merkle_ --check-prefix bsv_plan_tree_` | 0 | 72.3, 80.0, 46.9 for groups 11, 34, 38 |
| Canonical group 11 `--verdict`, 1.6B | 0 | 303.20 |
| Canonical group 34 `--verdict`, 1.6B | 0 | 349.48 |

Group 34 is the repacked group 35. The pinned kernel hash matched before
running both groups. Inventory regeneration and capability evidence checks
passed. The general original-list index-to-witness obligation stays open
under `bsv-plan-proof-merkle`. Full-corpus qualification remains open.

## Merkle original-list indices

The prefix proof follows the production forest reducer. Joining two trees
concatenates their leaves and duplicating an odd tail adds padding after the
original leaves. The tree-size and list-index lemmas construct an exact
left/right position witness from the original list bound. The fold
recomputes the parallel tree root, which agrees with the independent
sequential root by the reduction theorem above. The rejection theorem
covers empty lists and indices at or beyond the original count. These
equations establish commitment consistency without a collision-resistance
assumption. Hash256 is the deterministic pair function at the live boundary.

| Check | Exit | Wall seconds |
| --- | ---: | ---: |
| `path_proofs.bend --check-only` | 0 | 48.12 |
| Canonical preflight for `bsv_plan_proof_merkle_` and `bsv_plan_tree_` | 0 | Groups 11, 34, 35, 38 and 39 in 70.1, 79.5, 45.7, 45.9 and 44.4 |
| Structural proof declarations with the live tree import, 1.6B `--verdict` | 0 | 3.45 |
| Capability evidence check and law inventory regeneration | 0 | 987 evidence references checked |

The structural kernel run used an exact copy of the proof module declarations
through the general reduction theorem, with import paths adjusted for the
evidence directory. The earlier concrete hash checkpoints retain their
separate verdicts. The complete repacked canonical set still needs its final
kernel verdict. The two added laws are recorded in the ledger. No fixture
suite changed.

## Retained Merkle wire replacements

The native wire suite now checks the entire three- and five-leaf BUMP
result, both merge orders, the two marked-leaf upgrade orders, the
published TSC decode fields, and STUMP trailer presence. Independent
transcription of the original BUMP literals matched the pinned encoded
height, levels, offsets, flags and hashes. The expected height, tree
height, root and unmarked error each matched the original law result.
The fixture generator recomputes the positive roots with Python hashlib.

The retained native suite passed 105/105 cases with exit 0. The cold
compile took 28.29 s and execution took 8.79 s. An altered-expectation
batch rejected all 24 named changes, exit 1 in 2.59 s. It changed each
BUMP output field independently and also changed the expected merged
bytes, parser facts, root values and trailer results.

An initial regeneration exposed an older generator that dropped active
wire rows and rewrote the separately maintained Atomic BEEF suite.
The generator now merges its own rows into the retained wire registry
and checks their values. The existing 94 wire rows and all 27 Atomic
BEEF rows were preserved byte-for-byte. A repeated generation added no
rows. The eleven new fixtures were verified while the original laws
were still present.

The wire corpus also contributes to the BRC-12 ESM profile fingerprint.
The emitted decoder passed all 14 retained IDs with Node v22.23.5 and
rejected the wrong amount at raw-distinct-fields. Execution took 0.012 s
for the positive and 0.010 s for the negative run. The profile refresh
changes the ESM inputs fingerprint only. The raw theorem and its proof
closure fingerprints match the previous evidence.

## Exact BEEF duplicate result

The production graph accepts the first genesis-anchored transaction and
returns the exact DuplicateTxid result for the second. The proof establishes
transaction shape, txid and the trusted anchor separately, then applies the
graph-step equalities and transports the result to the exact v2_dup
envelope. The canonical law statement and runtime verifier are unchanged.

The module check passed in 76.84 s and the canonical ordinary group 18
passed in 240.4 s. The pinned 1.6B kernel accepted the complete group
with exit 0 in 726.04 s and no swap kill. A direct BendTT control changed
only the translated canonical result to MissingDependency. It exited 1
in 382.51 s at the duplicate law with an exact expected/observed mismatch.
The checker reports the typed DuplicateTxid result for the original proof.

## Remaining original kernel blockers

Review the proposition and the implementation it reaches before choosing
a proof or fixture. The return type or final comparison does not bound
the work performed to produce it. In particular, check whether a
representation expands protocol values into Nat, whether equality
reduces both sides, and whether an earlier check already establishes the
needed intermediate result.

| Original groups | Source finding | Change |
| --- | --- | --- |
| 02 | The simplified BUMP executes several hashes over one-byte stand-ins using an encoding the public BRC-74 path does not accept. | Retire only the reviewed toy path models. Checked validation and wire fixtures still cover published roots and altered paths. |
| 03 | The toy BEEF uses that same surrogate path and a Nat decoder for CompactSize and transaction amounts. The isolated decode failed on the original 77 bytes. | Retire the reviewed toy envelope laws and bind current checked wire and graph evidence. |
| 14 and 17 | The original computations include marked-path validation and whole-root recalculation over concrete inputs. The old fixture lanes omitted validation fields or merge directions. | Preserve full block height, tree height, root, typed errors and exact marked leaves across both merge orders in the native gate. |
| 16 | A Bool helper hides checked TSC decode, conversion and path hashing. | Preserve the parsed input shape, typed height, both published roots and roundtrip bytes in the native gate. |
| 115 | The equality executes the package decoder, trusted header and path checks, parent binding, Script and fee checks. | The same 206 wire bytes, synthetic trusted header at height 1000, 20-step Script budget, expected txid and one-satoshi fee now run in the retained C and ESM suites. |

A native run passed 107/107 wire cases before the Merkle moves. The
altered-expectation batch rejected all 26 named controls, including
separate errors in BUMP height, depth and root and changes to preserved
marks. The final native run passed 116/116 before the BEEF and SPV moves.
It took 90.39 s to compile and 10.35 s to run, exit 0. All 13 altered
BEEF/SPV expectations returned their named failures, exit 1. ESM SPV
passed 36/36 and returned the same pinned txid and fee as C. Both backends
rejected a two-satoshi expected fee. The five reused raw decoder fixture
rows remain byte-identical, and its 14-case ESM suite and wrong-amount
control passed.

The surviving law bodies were compared before and after the reviewed
dispositions. No surviving statement changed, and every removed proof
had zero external proof callers. The concrete moves supply compiled
vector evidence. The final kernel verdict determines proof evidence for
the retained corpus.

## BUMP merge and extraction composition

The first post-repair run checked eight successor groups for the six
original failures. Groups 01, 02, 12, 13, 112 and 113 passed the 1.6B
kernel. Original group 02 had only reviewed toy-model statements.
Groups 14 and 15 advanced to later BUMP laws that were previously behind
the first failure. The same kernel stopped at the P1 self-merge and the
P_EXTRA unknown-target example in 151.91 s and 332.98 s respectively.

The self-merge reduced the same successful path twice, merged its levels,
and reduced the identical result again. The exact isolated P1 validation
and its independently computed root passed in 39.44 s. Two attempted
compositions of the entire fixed vector hit the default RSS guard
at about 12 GiB. The reviewed disposition now places the concrete
self-merge in the native gate. The proof corpus still contains a
quantified theorem for the production self-merge composition under
explicit validation, unchanged merged-level, copy and equality premises.
The exact P1 height, depth and root are also a kernel checkpoint.

The extraction example reduced an entire eight-leaf BUMP before checking
one absent target. The compiled fixture uses its exact 379 bytes, the
original 32-byte target, and the typed TargetNotFound expectation. The
quantified theorem covers the production error after valid source
validation, level cloning and the actual missing-target decision.

The final native wire suite passed 118/118 with exit 0. Separate controls
changed a marked output flag for self-merge and changed the extraction
expectation to RootMismatch. Each returned exit 1 on its own named case.
The original vectors passed before the two law moves. The BUMP proof
module passed Bend check-only in 13.42 s. No production runtime module
changed in these proof and fixture repairs.

### Final verdicts for the original failure set

The final 1.6B run passed every successor group for the remaining six
original failures and the group containing the separate P1 root checkpoint.
Six successful pairs were reused after matching the final emitted law and
proof bytes. No imported production module changed between those runs.
All nine group reports contain the success marker, and none hit the host
memory or swap guard. The final proof run verified the input hashes before
returning.

| Original group | Retained coverage on the repaired source |
| --- | --- |
| 02 | All original statements belonged to the reviewed toy model. The current wire and anchored path cases cover the public requirements. |
| 03 | Groups 01 and 02 passed. Current BEEF wire and graph fixtures exercise the checked format. |
| 14 | Groups 12 and 13 passed. Native fixtures verify the exact original BUMP height, depth and root. |
| 16 | Group 14 passed. Native fixtures exercise the published TSC forms and checked roots. |
| 17 | Groups 14 and 15 passed. Native fixtures compare the exact BUMP merges and missing-target rejection. |
| 115 | Groups 112 and 113 passed. C and JS execute the exact original SPV package, with the typed success fields and wrong-fee controls. |

| Current group | Exit | Wall seconds | Peak group RSS (KiB) |
| --- | ---: | ---: | ---: |
| 01 | 0 | 282.39 | 275,680 |
| 02 | 0 | 2.85 | 293,204 |
| 12 | 0 | 6.48 | 335,128 |
| 13 | 0 | 9.79 | 209,516 |
| 14 | 0 | 102.73 | 1,165,800 |
| 15 | 0 | 523.34 | 758,836 |
| 112 | 0 | 11.95 | 505,592 |
| 113 | 0 | 37.85 | 2,084,568 |
| 127 | 0 | 42.36 | 1,118,528 |

The ordinary BUMP preflight passed groups 14, 15 and 127 in 36.1 s,
174.9 s and 16.5 s. Per-law dispositions record the exact fixture moves
and the two conditional BUMP theorems. The canonical BEEF error also
retains its direct semantic negative control. These results resolve the
14 original blockers across the recorded canonical revisions.

### Integrated batch gate

The staged repair batch passed scripts/verify.ps1 with exit 0 and the
terminal success marker in 1596.8 s. The ordinary proof phase
passed 128 groups in 545.2 s with one reused group and 127 fresh checks.
The run used four slots, reported 10,241 MiB minimum available memory
and 1,557 MiB peak group RSS. All 187 package module checks and retained
fixture stages passed, including 118 native wire cases, 27 Atomic BEEF
cases and 36 SPV package ESM cases. The separate altered SPV fee and
BUMP controls are recorded above. The 1.6B verdicts account for the
original blockers.

## Complete 1.6B kernel qualification

All 128 canonical groups passed BendTT at 1.6B fuel for proof inputs at
`0adaa2d`. The clean-tree harness invocation
`scripts/kernel_check.ps1 -Fuel 1600000000 -Group <119 remaining IDs>`
returned exit 0 and `KERNEL SELECTED GROUPS PASS (119/128 verified)`.
The other nine groups (01, 02, 12, 13, 14, 15, 112, 113 and 127) have
matching 1.6B success receipts. Their emitted law and proof files matched
the current harness output byte for byte. Together the two sets cover
every canonical group exactly once.

The independently rebuilt kernel has the same SHA-256 as the selected
kernel for the nine receipts. Bend 2.0.40 and Lean 4.34.0 ran the
source positive and false-equality checks and both direct BendTT
controls. The direct false equality was rejected at `witness` with
expected 1 and observed 2. The canonical proof import closure fingerprint
still matched the manifest after the run. No group hit the memory, swap
or time guard.

The 119 fresh group commands took 3702.3 s total with peak group RSS
3,637,424 KiB. The slowest groups were 24 (400.1 s), 16 (355.0 s) and
29 (342.7 s). The harness evidence directory is `.scratch/kernel-verdict/20261130-100306-9f4e5e5e/`. The ordinary batch gate
above checked the same Bend source separately. The kernel result covers
the stated proof corpus and its explicit premises.

### Independent all-fresh 128-group rerun (`d1e5369`)

An independent single-pass rerun of `scripts/kernel_check.ps1 -Fuel 1600000000`
on clean `master` at `d1e536999ebf7931b8bd766cfbce263d9dd285b5` (`source_status: []`)
verified all **128/128 canonical groups** (**2,610 canonical laws**) fresh with
zero reused receipts and exited 0 with `KERNEL ALL GROUPS PASS (128 groups, 2610 canonical laws)`.

- **Kernel and controls:** Rebuilt BendTT 1.6B binary matched the recorded
  hashes (`source_sha256` `6a996f9e60cc2ecf64bdea12fa5eade16c68d31335767d52e74825b73ba72fc1`,
  `binary_sha256` `109f9efb65227902f12e7c3c5227035aa35b8268d012503504ffe5e259995c96`;
  build `34.41 s`). Both source controls (`positive` exit 0 in `0.26 s`,
  `false-equality` exit 1 in `0.21 s`) and both direct BendTT controls
  (`direct-kernel-positive` exit 0 in `0.07 s`, `direct-kernel-false-equality`
  exit 1 in `0.07 s`) returned their required outcomes.
- **Canonical import closures:** `LAWS.bend` set SHA-256
  `d0460cfc02c6dcd11e27ecc923c6eb14ca9fa64f09b0683f78fa85bdf84780f4`;
  `PROOF.bend` set SHA-256
  `ac4d29f3874eafa69db5af36bde3fa5e596472fa68a9e529a18a0c72ad38001b`.
- **Group verdicts and cost:** 128/128 groups exited 0 with `ALL PROOFS CHECK`,
  0 failures, 0 watchdog kills, **0 KiB swap**, peak group RSS
  **1,800,588 KiB**, and **5,304.4 s** total group wall time. Slowest five
  groups: `group_15` (`527.2 s`), `group_24` (`519.1 s`), `group_29`
  (`447.1 s`), `group_32` (`428.6 s`), and `group_16` (`367.3 s`).
- **Raw run directory:** `.scratch/kernel-verdict/20261130-111548-1bbcafd6/`.

### Post-cleanup integrated gate and all-fresh 125-group rerun (`288b75e`)

After removing all 20 retired toy/legacy modules (`bsv-ly5n`), closing the remaining core Merkle/BEEF and Protocols-A law-apply batches (`bsv-plan-law-apply-core-legacy-merkle`, `bsv-plan-law-apply-core-legacy-beef`, `bsv-plan-law-apply-protocols-a`), fixing the remaining 11 unowned triage items (`bsv-vrp6`), and cleaning checker overrides/imports (`288b75ef66d37e104427a0148b26283cd2a21b58`, `source_status: []`), both full gates passed on the reduced **125-group / 2,551-law** corpus:

- **Integrated batch gate (`scripts/verify.ps1`):** `ALL GROUPS CHECK (125 groups, 2551 laws)` and `=== SUCCESS: All proofs, modules and fixtures pass verification! ===` (`exit 0`, `925.1 s` proof wall with 4 slots, `174` memory samples, min `MemAvailable` `10,109 MiB`, max group RSS HWM `1,525 MiB`; `LAWS.bend` SHA-256 `01563419d72911fcf424b051d2e2a1180f6c5a818a2ad58592f3f7230a6afd35`, `PROOF.bend` SHA-256 `8a85fb5239415ac9b761590eaed14106a2a2e679393bec410d309e5639c9f152`).
- **All-fresh 1.6B BendTT kernel check (`scripts/kernel_check.ps1 -Fuel 1600000000`):** exited `0` with `KERNEL ALL GROUPS PASS (125 groups, 2551 canonical laws)`.
  - **Kernel and controls:** Rebuilt BendTT 1.6B binary matched the recorded hashes (`source_sha256` `6a996f9e60cc2ecf64bdea12fa5eade16c68d31335767d52e74825b73ba72fc1`, `binary_sha256` `109f9efb65227902f12e7c3c5227035aa35b8268d012503504ffe5e259995c96`; build `46.34 s`). Both source controls (`positive` exit `0` in `0.29 s`, `false-equality` exit `1` in `0.24 s`) and both direct BendTT controls (`direct-kernel-positive` exit `0` in `0.09 s`, `direct-kernel-false-equality` exit `1` in `0.07 s`) returned their required outcomes.
  - **Canonical import closures:** `LAWS.bend` set SHA-256 `578a5e6c58202d64d579734bf75a35a0567717fcf801d26bdbd1ce5f73fc6cda`; `PROOF.bend` set SHA-256 `1161ddf69a7fc32d6fb20fc5f414e93999220f2b154260253ae50d6ad059de82`.
  - **Group verdicts and cost:** `125/125` groups exited `0` with `ALL PROOFS CHECK`, `0` failures, `0` watchdog kills, **`0 KiB` swap**, peak group RSS **`1,775,272 KiB`**, and **`5,025.8 s`** total group wall time. Slowest five groups: `group_15` (`735.4 s`), `group_29` (`473.2 s`), `group_23` (`413.9 s`), `group_09` (`375.2 s`), and `group_31` (`345.2 s`).
  - **Raw run directory:** `.scratch/kernel-verdict/20261201-213113-66828085/`.

### Final v2 integrated gate and all-fresh 135-group rerun (`95112d5`)

After completing all remaining protocol hardening beads, closing `bsv-plan-catalog-review`, `bsv-x9d4`, `bsv-plan-release-review`, and all four post-review defects (`bsv-nvnj`, `bsv-becn`, `bsv-04ya`, `bsv-z2r9`), a clean-tree run on `95112d527dfb4ddf0580e6205722e8398ad66180` (`source_status: []`) qualified the complete **135-group / 2,807-law** corpus across every gate:

- **Integrated batch gate (`scripts/verify.ps1`):** exited `0` in `1,793.3 s` with `=== SUCCESS: All proofs, modules and fixtures pass verification! ===` (`LAWS.bend` SHA-256 `0ffc1f403d01dbdee7ade9f2784b7f1ff7ab1b904507ec4e4080623b94722c68`, `PROOF.bend` SHA-256 `d6aecf7985aaf327bf49e168ddced137f28c7bef529692f72a3be4d340132aa6`).
- **Modular ESM + native + consumer build (`scripts/build.ps1 -Out .scratch/dist -ConsumerArtifacts`):** exited `0` (`build: PASS`); `74/74` ESM modules emitted (including `asm.mjs`), `65/65` ordinal case-sensitive parity across ESM / native-t1 / native-t4, `4/4` altered-case ID/value controls rejected, and `RESULT ok C/JS 21/21, 4/4 accounting controls rejected`.
- **All-fresh 1.6B BendTT kernel check (`scripts/kernel_check.ps1 -Fuel 1600000000`):** exited `0` with `KERNEL ALL GROUPS PASS (135 groups, 2807 canonical laws)` using Bend 2.0.40 and Lean 4.34.0.
  - **Kernel and controls:** Rebuilt BendTT 1.6B binary matched the recorded hashes (`source_sha256` `6a996f9e60cc2ecf64bdea12fa5eade16c68d31335767d52e74825b73ba72fc1`, `binary_sha256` `109f9efb65227902f12e7c3c5227035aa35b8268d012503504ffe5e259995c96`; build `94.13 s`, peak RSS `1,147,468 KiB`, `0 KiB` swap). Both source controls (`positive` exit `0` in `0.26 s`, `false-equality` exit `1` in `0.24 s` with `expected: 1` / `observed: 2`) and both direct BendTT controls (`direct-kernel-positive` exit `0` in `0.07 s`, `direct-kernel-false-equality` exit `1` in `0.08 s` with `expected: U32.lit1` / `observed: U32.lit2`) returned their required outcomes.
  - **Canonical import closures:** `LAWS.bend` set SHA-256 `e62fcacbfdaf0389876b03c5aa27c3890ffcd9ca524c038d934cc17d1f166214`; `PROOF.bend` set SHA-256 `d6773c7df3e30363eafaaf8aad1c3495c135a5ae01369f5b0ac88663a3eec117`.
  - **Group verdicts and cost:** `135/135` groups exited `0` with `ALL PROOFS CHECK`, `0` failures, `0` watchdog kills, **`0 KiB` swap**, peak group RSS **`8,483,664 KiB`** (`group_134_proof.bend`), and **`5,695.8 s`** (`94.9 m`) total group wall time. Slowest five groups: `group_15` (`691.90 s`), `group_29` (`451.02 s`), `group_23` (`369.30 s`), `group_134` (`236.46 s`), and `group_14` (`225.24 s`).
  - **Raw run directory:** `.scratch/kernel-verdict/20261207-045521-5147983e/`.
  - **Scope note:** This verdict verifies all 2,807 canonical Bend laws and their stated premises under the 1.6B-fuel BendTT Lean 4.34.0 kernel; whole-BRC `kernel_checked` flags in `planning/capabilities.json` remain `false` by policy (`AGENTS.md` §6; `scripts/capabilities.py`).

### Post-BRC-42/43/44 fresh gate and 1.6B kernel checkpoint (`0e6842e`, 23 December 2026)

On clean `main` at `0e6842e5702e43bdef505a82316493f2e70b62b7` (`source_status: []`, **148 groups / 3,105 canonical laws**, Bend 2.0.41 and Lean 4.34.0):

- **Integrated fresh gate (`pwsh -NoProfile -File scripts/verify.ps1 -FreshProofs --ProofsFirst`):** exited `0` with `=== SUCCESS: All proofs, modules and fixtures pass verification! ===` across all **148/148 groups (3,105 laws)**, all modules, and all retained conformance suites.
- **Full 1.6B BendTT kernel run (`pwsh -NoProfile -File scripts/kernel_check.ps1 -Fuel 1600000000`):** exited `1` with **127/148 groups passing** (`ALL PROOFS CHECK`), zero proof/soundness rejections, **0 KiB swap**, peak passing group RSS **`4,771,152 KiB`**, and **`5,519.5 s`** total group wall time.
  - **Kernel and controls:** Rebuilt BendTT 1.6B binary (`source_sha256` `66E50D1321E5B4198FF542432A6F8C51747B0BA083BE64A6BC0DD9FEE09E14AB`, `binary_sha256` `8E2710800ABB7E11F9A70487F4F6E84195744C16F9D887825CE358DEF2968CA4`, build `78.00 s`). All four controls returned their required outcomes (`positive` exit `0` in `0.26 s`, `false-equality` exit `1` in `0.26 s`, `direct-kernel-positive` exit `0` in `0.07 s`, `direct-kernel-false-equality` exit `1` in `0.10 s`).
  - **Canonical import closures:** `LAWS.bend` file SHA-256 `4a2507e667281143238c5a15ba442488ab292e4ad84bdd6112c6133e855fdb69` (set `487758d0303e0723b053dc9406850d03f477ef7dd9ef9d5f807f28b9e9577985`); `PROOF.bend` file SHA-256 `ab59288b2d667f0b0ad1d2ff68f7d8241ef3cd913efac71469f26db5a8dc78f5` (set `9402ab67c6ce90fab1d0526cff380797f149f7e82478b71247b122b83bee28d0`).
  - **BRC-42 / BRC-43 / BRC-44 kernel status:** Every quantified BRC-42, BRC-43, and BRC-44 group passed `--verdict`, including `group_147_proof.bend` (`bsv_bkds_*`, all 10 `bsv_brc43_*`, and all 9 `bsv_brc44_*` laws: `ALL PROOFS CHECK` in `17.3 s`, `1,671,568 KiB` RSS, `0` swap) and groups `17, 18, 32, 34, 113, 139, 140, 142, 143, 146`.
  - **21 non-passing groups (resource/stack/fuel limits only; 0 proof failures):**
    - **18 groups** (`42, 43, 46, 47, 48, 51, 65, 66, 67, 68, 69, 70, 73, 74, 104, 109, 119, 120`): Bun/JavaScriptCore host `48 MiB` stack overflow (`JSC_maxPerThreadStackUsage=50331648`) during Bend's JS translation pass before BendTT ran (~18–21 s each).
    - **2 groups** (`71`, `141`): BendTT `out of fuel` at 1.6B on `bsv_w6b_brc167_chirp_uri_bad_checksum` (`group_71`) and `bsv_av1e_brc100_zero_unlock_length` (`group_141`).
    - **1 group** (`137`): stopped cleanly by `run_bounded.py` RSS cap (`rc=123`, `14,037,680 KiB` RSS, `0` swap).
  - **Raw run directory:** `.scratch/kernel-verdict/20261223-120518-49232783/`. Full-corpus kernel qualification remains open until the 21 resource/stack/fuel blockers are resolved.
