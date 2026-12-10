# BRC-71: Merkle Path Binary Format (MPB) — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/transactions/0071.md`
  (81 lines; pinned SHA-256 in `planning/brc-coverage.json`:
  `57150ee69ad257986969d0cc7bb866210287991d69783188caf2998f8927d82c`)
- **Normative dependencies read:** BRC-58 (JSON sibling it binary-encodes),
  BRC-74 (distinct modern format — kept strictly separate).
- **Bend modules reviewed:** binary codec in
  `pkgs/protocols/legacy_merkle.bend` (`:33-37, 116-118` — **not**
  `bump_wire.bend`, which is BRC-74-only by its own header `:9-11`).
- **Review date / mode:** 2026-12-09; inspection only. No code
  changed, no gate re-run.
- **Status:** spot-checked with findings (**implemented bounded;
  closed-vector evidence only**).

## 1. What the BRC requires

Whole format (lines 34–43): `VarInt(index) ‖ VarInt(nLeaves) ‖
leaf(32B) × nLeaves`. No blockHeight, treeHeight, offsets, flags, or
version marker. Example index 136, 4 leaves, hex `88 04…` (23–55).
Reference parse reads index, nLeaves, then 32-byte leaves reversed for
display hex only (72–77). Single-path, headerless — nothing identifies
a block.

## 2. Bend implementation map

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| index VarInt | `BinaryPath{index:U64, path}` (`:117-118`); canonical CompactSize decode (`:425-520` per research) | Full two-word U64, no Nat narrowing |
| nLeaves VarInt | Implicit: re-encoded from list length (`u64_len_hashes`, `:391-396`); parse reads count then exact leaves | Not stored — canonical by construction |
| 32B leaves ×n | `read_exact(32)` loop over U64 remaining (`:428-486`) | Wire bytes opaque (reversal display-only, `:54-58`) |
| Exact consumption | Trailing ⇒ `Trailing{}`, short ⇒ `Truncated{}`, non-minimal ⇒ `NonMinimal{}` (`:409-502`) | |
| Empty case | nLeaves=0 legal record (`:481-484`); conversion rejects (`EmptyPath`) | Recorded decision A3 |
| Serialize/roundtrip | `binary_path_to_bytes` = encode(index)‖encode(len)‖concat (`:533-550`) | Published 130B example roundtrips (law) |
| Into BRC-74 | `binary_to_bump` conversion requires caller txid (32B) + blockHeight (MPB carries neither); path length 1..65 gates (`:239-268, 552-555`) | Only exit to modern stack; cross-format feeding lane-rejected (`Trailing`) |

Header distinctness is explicit (`:22-24`): strictly distinct from BRC-58
JSON and BRC-74 BUMP; nothing treats legacy record as BUMP.

## 3. Correctness argument

Codec correctness is positional: canonical varints, exact-32 leaves,
exact consumption, implicit count from length — parse∘serialize is
identity on the published example (law-pinned) and negative classes
(truncated/trailing/nonminimal/cross-format) are lane-pinned. Root
verification exists in-module (direct fold + header check, `:857-992`)
but the BRC-71 record itself carries no txid/block binding — caller
must supply both for any proof use, as with BRC-58.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed `BinaryPath` + closed errors | No header binding representation |
| Vectors | Lanes: ok (index136/n4 exact), truncated, trailing, nonminimal (`fd 88 00`), empty-ok, cross-CMP-rejected, to-bump ok/empty (`contract_fixtures.jsonl:8-15`) | Published example only; no fuzz/property corpus |
| General proof | Closed laws: published-example roundtrip, truncated (`LAWS.bend:6820-6841`) under "exactly cited inputs" header | **No quantified BRC-71 law** |
| Kernel | Reflexivity proofs; not re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `71/cl-71-binary` is `delivered-bounded`
(assumption: cross-format interchange uses canonical BUMP explicitly)
citing only 1 fixture + 1 law of the five properties its text claims —
suite is broader than citation.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Closed-vector evidence only** (main limit): single published example +
   negatives; no quantified roundtrip/fold theorem.
2. **Ambiguities resolved locally, not by spec:** nLeaves=0 legality (A3),
   no version marker (A4) — disclosed decisions.
3. **JSON example has no parser** (host) — minor: normative content is binary.
4. **No self-identification:** conversion needs caller txid+blockHeight;
   MPB alone proves nothing about any block.
5. Stale header line "does not compute a Merkle root" (`:60-64`)
   contradicted by later fold/verify code (`:857ff`).

## 6. Verdict

**Implemented (bounded, closed-vector evidence).** All three wire
fields, canonical-varint strictness, exact consumption, empty-record
handling, and the published 130-byte example roundtrip are implemented
and lane/law-pinned in a codec kept rigorously distinct from BUMP, with
explicit conversion when BUMP semantics are wanted. No quantified law;
`delivered-bounded` is accurate — do not read it as universal proof.

## 7. Suggested follow-ups (separate tasks, not done here)

- Quantified parse∘serialize law (small-vector budget permitting) or
  record fixture-tier explicitly (already assumption-owned).
- Fix stale header line; cite remaining lanes in clause 71.
