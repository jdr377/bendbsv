# BRC-171: Fixed-Width State in a Covenant's Own Locking Script — Spot Check (Fence)

- **BRC text:** `ReferenceRepos/BRCs/state-machines/0171.md` (351 lines)
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `07fb20c072f564594191f16f730c713c99bd81943a1a30186fbf63c6079d5370`)
- **Normative dependencies read:** BRC-60 state machines (same module),
  BRC-173 `DIM` width rule (shared 1..75 only — trap §5).
- **Bend modules reviewed:** `pkgs/protocols/state_machines.bend`
  (`state_field_width_valid :215`, `rewrite_fields :273` — verified).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**FENCE (bounded): off-chain layout validator/rebuilder genuinely implemented; covenant execution/offset/binding host-side**).

## 1. What the BRC requires

Layout `PRE‖⟨w₀⟩f₀…‖SUF`, contiguous fields, push byte=width (70–77,
111–117). Width `1≤wᵢ≤75` mandatory, wider splits adjacent (81–88).
Numeric LE sign-magnitude (`OP_NUM2BIN/BIN2NUM`) vs opaque (never
numeric-convert; `OP_EQUAL` only) (94–107). Third-party reader MUST
verify every push opcode, refuse disagreement (119–131). Optional
6-byte `"P"`/version/record header SHOULD (135–146).
`fieldOffset=varIntSize(scriptLen)+headerBytes+1` circular — MUST
build→measure→rebuild (150–170). In-script read/write `OP_SPLIT/CAT`,
byte-rebuild, `hashOutputs` binding (174–201); conformance list (280–289).

## 2. Bend implementation map

| Requirement | Bend disposition (`state_machines.bend`) | Notes |
|---|---|---|
| Width gate | `state_field_width_valid :215` (verified): nonempty name, bytes-ok, len≤75, width>0, width==len (`:215-219`) | Exact |
| Layout walk | Consume prefix then `width‖value` per field, never search/interpret opaque (`:221-256`); validity (`:258-264`) | Reader MUST-verify honored off-chain |
| Rewrite | `rewrite_fields :273` (verified): preserve prefix+suffix, reject width mismatch (`:266-289`) | Byte-rebuild off-chain ✓ |
| In-script SPLIT/CAT/NUM2BIN, hashOutputs binding | **Absent:** grep finds only sighash-preimage call (`:313`); no peel/rebuild execution | Covenant core missing |
| Numeric conversion | Caller pre-encodes (ledger `state-machines.md:80-85`) | Sign-magnitude unchecked |
| fieldOffset derivation | **Absent:** prefix caller-supplied (ledger `:73-78`) | Circular build→measure host duty |
| Header/record parsing | Prefix opaque | Optional header unparsed |

## 3. Correctness argument

Off-chain walk/rewrite equalities are correct: width==push-byte
enforced per field, prefix/suffix preservation, mismatch rejection —
14 compiled layout cases (41→42 rewrite, counterfeit-push/PUSHDATA1
rejects) pin behavior. Script-side execution correctness (SPLIT/CAT
peel, numeric conversion safety, offset derivation, successor
hashOutputs binding) is entirely outside Bend.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed field/layout records | No script-execution types |
| Vectors | 14 compiled layout cases incl counterfeit-push + PUSHDATA1 rejects (`layout.mjs`, recorded not re-run) | Off-chain shapes |
| General proof | Closed vectors wrong-push-width etc. (`LAWS.bend:10721-10735`) | Single-input pins |
| Kernel | No gate re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `fixed-width-covenant-state-validation`
(`delivered-bounded`) accurate for layout slice. Title in ledger
("covenant-state") must be read with off-chain scope.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Covenant execution absent** (main bound, §2).
2. Host/deployer: offset build→measure→rebuild loop, numeric pre-encoding, successor script construction + hashOutputs binding, broadcast.
3. Trap: BRC-173 `DIM` shares width rule only; its StateLayout compile explicitly fails — not 171 evidence.

## 6. Verdict

**FENCE (bounded).** Layout read/rebuild contract genuinely implemented
and fixture-backed; everything making it a *covenant* (script execution,
offset derivation, successor binding) caller/host-resident. Cite layout
lanes only.

## 7. Suggested follow-ups (separate tasks, not done here)

- Implement fieldOffset derivation helper (build→measure→rebuild) in adapter/deployer layer with lanes.
- Keep off-chain vs in-script scope explicit at API docs.
