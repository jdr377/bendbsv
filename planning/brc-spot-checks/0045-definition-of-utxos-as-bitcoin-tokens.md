# BRC-45: Definition of UTXOs as Bitcoin Tokens — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/tokens/0045.md`
  (34 lines, philosophy proposal; pinned SHA-256 in
  `planning/brc-coverage.json`: `1200c35b6877265a3c7b0d79c59bf641aceb7a1ac507309ed70e6f71f5d985c1`)
- **Normative dependencies read:** BRC-159 (outpoint/origin/1-sat token
  rules the filed clause actually enforces), BRC-147 (`1sat` basket
  profile), BRC-46 (name normalization).
- **Bend modules reviewed:** `pkgs/protocols/ordinal_provenance.bend`
  (sole `BRC-45` code hit is its header citation, `:12`),
  `pkgs/transactions/outpoint.bend` (type only),
  `pkgs/protocols/baskets.bend` (no 1-sat rule).
- **Review date / mode:** 2026-12-09; inspection only (spec keyword
  absence and 1-sat enforcement re-verified directly). No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**non-normative spec;
  capability clause misattributes BRC-159/147 rules to BRC-45**).

## 1. What the BRC requires

Essentially nothing executable (verified by keyword search over the full
text: no `outpoint`, no satoshi amount, no MUST/SHOULD/MAY):
philosophical claim that each UTXO can be seen as a distinct token
(line 15), scripts define spend conditions (17), recipient-side SPV
validation without trusted indexer (8, 26; BRC-9 cross-ref 19, 32),
miners prevent double-spend (30). The repo ledger agrees: "BRC-45
contributes no normative executable clause" (`ordinal-provenance.md:158-160`).

The rules the filed clause names actually come from elsewhere:
outpoint identity + origin = BRC-159 (0159.md lines 38, 45, 59);
1-satoshi token rule = BRC-159 (21, 49–55); `1sat` basket eligibility
(satoshis===1, MUST NOT place multi-sat output in `1sat`) = BRC-147
(0147.md lines 28–40); name normalization = BRC-46 (0046.md line 23).

## 2. Bend implementation map

The cited module is `ordinal_provenance.bend` (BRC-159/147/150 boundary):

| Borrowed rule (real source) | Bend definition (`file:line`) | Notes |
|---|---|---|
| Outpoint = 32B txid + U32 vout (BRC-159) | `Outpoint` + `outpoint()` requires exactly-32 txid (`:101-102, 190-198`) | Generic `transactions/outpoint.bend` type carries no amount/validation |
| Text form `<64hex>(_.\|<decimal>`, dot/underscore equal, canonical vout | Hex/separator scan + leading-zero/U32-overflow rejects (`:178-369` per research) | Leading-zero rule is local AMBIGUITY A3, hex case accepted unnormalized |
| 1-satoshi rule (BRC-147/159) | `one_sat` = `U64{1,0}`; `sat_output` requires 32B txid ∧ one_sat (`:375-392`, verified) | **Only enforcement site for the clause** — generic outpoint/basket types accept any amount |
| `1sat` basket after normalization (BRC-147) | `basket_1sat`: normalize (BRC-46) then exact `"1sat"` (`:405-408`, verified) | No combined eligible-output predicate conjoining both checks |
| Origin claim | `OriginClaim{outpoint}` shape only — "A claim is data, never proof" (`:33-38, 200-209`) | Ancestry/BEEF/SPV behind `Unavailable` ports (`:55-74, 553-567`) |

No construction/transfer/mint/burn/live-set/double-spend function exists
in the cited module; package construction and burn rules are declared
host duties (`:71-74`).

## 3. Correctness argument

For the borrowed slice, checks are exact: 32-byte txid, canonical
decimal vout with overflow guard, dot/underscore equality after parse,
`U64{1,0}` equality for one-sat, normalized exact `1sat`. These prove
*shape* conformance to BRC-159/147 — but since BRC-45 contains no such
clauses, there is no BRC-45 correctness argument to make: conformance to
a philosophy text is vacuous. The honest statement is that a
BRC-159/147-derived validation contract is delivered-bounded.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed `Outpoint`/`SatOutput`/`OriginClaim` in `ordinal_provenance.bend` | Outside public `library.bend` graph (only LAWS/runner import it) |
| Vectors | `op-outpoint-ok`, `op-outpoint-text-vout-overflow` (`4294967296`→`BadOutpointText`), `op-one-sat-reject` (2 sats→`BadOneSatoshi`) (`conformance/fixtures/ordinal-provenance/contract_fixtures.jsonl:1,6,11`) | Fixture notes themselves cite BRC-159/147 — while their `oracle` fields still say "BRC-45 §Scope" (mislabel). Positive `op-one-sat-ok` exists uncited |
| General proof | 3 closed laws (`LAWS.bend:6297-6326`, header attributes rules to BRC-159/147/150 with "no universal claim") | Single-input pins; manifest `quantified: false` |
| Kernel | Reflexivity proofs; manifest `kernel_refs: 0` | Inspection-level verdict only |

Repo cross-check: clause `45/utxo-token-outpoint-and-1sat-validation`
is `delivered-bounded` (assumption: live UTXO-set indexing host) — but
its clause text presents BRC-159/147 rules as "BRC-45 UTXO token
outpoint parsing…, 1-satoshi asset bounds…" and re-cites the same lanes
already bound under BRC-159. Misattribution, not overclaim of strength.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Misattribution (main finding):** outpoint/1-sat/basket rules are
   BRC-159/147, absent from BRC-45's text (grep-verified). Clause and
   fixture oracle labels should be corrected to avoid inventing a
   normative BRC-45 requirement set.
2. **Validation-only:** no token construction/transfer, locking-script
   handling, or combined eligible-`1sat`-output predicate.
3. **Enforcement opt-in:** 1-sat check lives only in
   `OrdinalProvenance.sat_output`; generic `Outpoint`/`BasketOutput`
   types accept any amount with no rejection.
4. **Local-policy rules presented as canonical:** leading-zero vout
   rejection (AMBIGUITY A3); hex case unnormalized.
5. **Actual BRC-45 content is host residue:** live-set membership,
   double-spend prevention, SPV recipient validation, indexer-free
   discovery (spec lines 8, 26, 30) — all adapter, per assumption.

## 6. Verdict

**Bounded-validation pass for a borrowed BRC-159/147 slice; BRC-45
normative conformance N/A — the spec contains no executable clauses.**
Report it exactly that way: `delivered-bounded` validation (outpoint
shape, canonical vout, 1-sat gate at `ordinal_provenance.bend:375-392`)
evidenced by 3 lanes + 3 closed laws, with attribution corrected.
Do not claim BRC-45 requires outpoint identity, 1-satoshi tokens, or
BRC-46 linkage, and do not claim token construction/transfer.

## 7. Suggested follow-ups (separate tasks, not done here)

- Rewrite clause `45/…` text + fixture `oracle` labels to cite
  BRC-159/147 as rule sources and BRC-45 as context only; cite
  `op-one-sat-ok` alongside the reject lane.
- Consider a combined `eligible_1sat_output` predicate if hosts need
  one-call enforcement (currently two separate checks).
