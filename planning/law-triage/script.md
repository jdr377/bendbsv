# Script law assessment

This assessment for `bsv-plan-law-assess-script` is pinned to
`b24b3bde4a6999338ae1a880c548657b52b5eb01` and BRC revision
`99ee33ea5980313a5c2b01a02a1e42569d981fd6`. The original
[inventory](inventory.json) assigned 428 Script laws. All remain in scope,
and four quantified ScriptNum and OP_SIZE checks landed since that
inventory. The [per-law ledger](script.jsonl) covers 397 fixed invocations
and 35 quantified statements. Each row records the precise property,
proof location and dependencies, source and evidence citations.

| Disposition | Rows | First apply batch |
|---|---:|---:|
| KEEP | 343 | 0 |
| RETIRE | 27 | 25 |
| CORRECT | 3 | 2 |
| MOVE-TO-FIXTURE | 59 | 0 |

## First apply batch

`bsv-plan-law-apply-script` owns the two R-puzzle law corrections, the
25 listed retirements and the directly related evidence bindings. This is
the only new task from the assessment. It can land sections independently.

- **Use the same HASH160 width in both v2 builder names.** The original
  builder accepts a 21-byte value and the old law pins that result. The
  checked builder and recognizer already enforce 20 octets, as required by
  BRC-17. Give the original builder the shared validation, retain both
  public signatures, and compare the actual 20-byte template with an
  independently expected script. The compiled fixture also checks 21-byte
  rejection and recognition of the valid template.
  [BRC-17 Serialization Format](../../ReferenceRepos/BRCs/scripts/0017.md#serialization-format-base58)
  [Builder and validation](../../pkgs/script/templates_extra.bend#L274)
- **Bind capability claims to the behavior observed.** BRC-17 currently cites
  generic short numeric pushes. Replace those citations with the corrected
  template and compiled lanes. BRC-29 cites a static P2PKH support report and
  FORKID flag masking. The retained derivation fixtures cover the named
  derivation and authorization behavior directly. Preserve the useful
  push and flag laws as local checkpoints.
  [Capability evidence](../capability-evidence.json)
- **Remove misleading or duplicated evidence.** The toy evaluator and
  small-curve crypto are excluded from the checked public graph. A
  self-equality merely repeats the same evaluation. Two fixed checked ROT
  examples also instantiate the general arbitrary-suffix law. Preserve
  typed underflow, the current `StackOps.rot` theorem, and the retained
  production Script and CHECKSIG fixture paths.
  [Graph exclusions](../../scripts/audit_library_graph.py#L13)
  [ROT theorem](../../LAWS.bend#L3590)
  [Engine fixtures](../../conformance/fixtures/script-engine/fixtures.jsonl)

The comment above the checked builder still says the permissive version is
retained for compatibility. That conflicts with AGENTS.md §3.1. The apply
bead fixes it with the public behavior in the same module.
[Compatibility comment](../../pkgs/script/templates_extra.bend#L304)

## Deferred checklist and coverage gaps

- **Public enum opcode compatibility.** `Ops.step` is in the v2 import
  graph. Its ROT equation describes the opposite direction from
  `StackOps.rot`, and its ADD/SUB laws use an unsigned Nat model.
  The composed interpreter uses the checked stack and signed-magnitude
  arithmetic. Review the public enum route’s callers before changing it,
  preserve its typed API, and validate agreement with the checked
  operations. The ledger proposes the exact ROT replacement and
  marks the arithmetic rows for retirement once the real route is qualified.
  [Enum adapter](../../pkgs/script/opcodes.bend)
  [Checked operations](../../pkgs/script/stack_ops.bend)
- **Move concrete vectors in batches.** The ledger maps 37 sighash and
  SigOps inputs, 21 arithmetic cases, and one multisig byte transcript to
  their exact candidate compiled lane. Digest cases require all digest
  bytes or the original typed error. SigOps requires the same
  policy, context, stack and result. A similar end-to-end outcome
  alone cannot discharge these dispositions. The legacy
  `SIGHASH_SINGLE` sentinel and separate preimage rejection remain
  explicit boundaries.
- **Prove the right Script result.** The OP_SIZE proofs establish
  minimality and nonnegativity. The remaining property is that the
  encoded numeric value equals the actual byte length and that execution
  preserves the original item under that result. The fixed 128- and
  181-byte compiled lanes are useful boundary evidence. The existing
  `bsv-plan-proof-script` owns driver progress and terminal separation.
  Match any added stack-effect theorem to its actual write set or keep it
  under the next relevant Script proof assignment.
  [OP_SIZE implementation](../../pkgs/script/byte_ops.bend#L289)
  [Closely scoped proof evidence](../evidence/2026-11-27-proof-spv-der-script-core.md)
- **Separate multisig scope from unrelated opcode evidence.** The BRC-47
  binding cites the enum SWAP relation and detection of a SIGHASH_SINGLE
  flag. Both laws have local value. A future evidence pass should cite
  the compiled multisig cases for signature order, dummy handling and
  spend acceptance. Assign it with the next matching Script evidence work.
- **Covenant roles.** `Covenants.check_template` checks bytes against a
  supplied descriptor. The Script transcript checks do not establish
  reader discovery of all promised kinds/forms or builder/spender fee and
  dust rules. The BRC-215 R8/R9 reader and R13/R14 funding requirements
  belong with their role-specific caller or adapter. Revisit the
  `bsv-plan-covenants` boundary before extending any conformance claim.
  [BRC-215 requirements](../../ReferenceRepos/BRCs/scripts/0215.md#7-summary-of-requirements)
  [Template and spend checks](../../pkgs/script/covenants.bend#L234)

The deferred checklist is actionable through the ledger. It creates no
additional bead per topic or fixture. Check overlap with active Script
and wire work when a deferred batch is ready to assign.

## Verification

The ledger was checked against the pinned law text, proof references,
and the inventory delta. A separate Python signed-magnitude oracle agreed
with all 111 arithmetic examples and independently checked the exact
20-byte R-puzzle serialization proposed for the first batch. The
assessment changes no law, proof, runtime module, or compiled fixture.
