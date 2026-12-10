# BRC-9: Simplified Payment Verification — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/transactions/0009.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `cf082f98bc99ac65754a51ca2aa5e17580c3bebf5af6ef4f1b2ee2755b8280e2`)
- **Normative dependencies read:** BRC-62/67/74/95 (modern successor
  profile Bend implements against), BRC-8 (legacy envelope path).
  BRC-9's own status note (lines 17–19) marks the BRC-8/mAPI framing
  historical.
- **Bend modules reviewed:** `pkgs/merkle/spv.bend`,
  `pkgs/merkle/spv_package.bend`, `pkgs/merkle/bump_validate.bend`,
  `pkgs/merkle/header_chain.bend`, graph gate in
  `pkgs/transactions/beef_validate.bend` (spot-checked).
- **Review date / mode:** 2026-12-09; inspection only (trust-boundary
  contract and the header_chain non-wiring re-verified directly). No
  code changed, no gate re-run.
- **Status:** spot-checked with findings (**delivered-bounded for the
  modern profile; literal 13-step BRC-9 protocol partial**).

## 1. What the BRC requires

Goal (line 7): verify envelope headers/proofs link to genesis on the
most-PoW chain, and the transaction is valid per Bitcoin rules. The 13
steps (lines 23–35): (1) envelope format; (2) add unknown headers to the
chain; (3) all proofs link to genesis + most-PoW chain; (4) mAPI
signatures valid; (5) minerID endorsement of mAPI responses; (6) if only
confirmed inputs allowed, every input directly SPV-proven; (7)
Σinputs ≥ Σoutputs; (8) invoice locktime; (9) future locktime ⇒ all
sequences UINT_MAX (payment-channel exception); (10) locking→unlocking
scripts evaluate; (11) properly signed; (12) invoice output scripts and
amounts; (13) sufficient fee per the model in use. Trust assumption is
explicitly loose: "any wallet that has access to a source of block
headers" (line 41) — the spec presupposes a trusted header source and
never defines its authentication.

## 2. Bend implementation map

**`pkgs/merkle/spv.bend`** — header/root/anchor core. Contract
(`:16-31`, verified): supplied-evidence only; chain selection,
accumulated work, and header acquisition explicitly NOT performed; ts-sdk
`ChainTracker.isValidRootForHeight` is "an external adapter, never
computed here" (`:18-20`). Computes: header parse/id = `SHA256d(80B)`
(`:57-61, 249-277`), declared-nBits PoW (`:175-247` — only the header's
*own* target), prev-linkage + trusted-anchor binding (`:365-475`), BUMP
root byte-equality to the header at the bump height. No anchor ⇒
`Done{UntrustedAnchor{}}`, never `Verified` (`:39-55`). Sparse
height-addressed views supported (`CanonicalChainView`, `:74-81, 576-652`)
with snapshot trust entirely caller's. `spv_verify` = linkage+root only
(no PoW); `spv_verify_pow` adds declared PoW on every header (`:518-574,
654-665`).

**`pkgs/merkle/bump_validate.bend`** — Merkle folding: flags 00/01/02,
every marked txid must fold to the single slot-0 root, missing links
reject (`:14-42, 290-807` per research).

**`pkgs/merkle/spv_package.bend`** — package verification: checked
BEEF V1/V2 + Atomic parsing, strict graph gate (`KnownAssumed`/
txid-only records rejected — no caller agreement substitutes for raw
outputs, `:16-20, 337-426`), then `verify_unmined` in order: absolute
finality (locktime/sequence gates, authenticated context required
otherwise, `:103-144`) → value conservation + caller fee floor
(`FeeBelowPolicy`, overspend `InsufficientInputValue`, `:249-311`) →
per-input Script execution with full multi-input `SigContext`, every
input must reach `Verified` (`:181-272`). Mined records: inclusion-only,
fee 0, no spend replay (`:337-361`). Strict BRC-67 receipt profile
separate: positive subject fee, exact `PaymentTerms` locktime/sequences
(`:566-661`).

**`pkgs/merkle/header_chain.bend`** — steps 2–3 engine: exact 256-bit
`GetBlockProof`, batch extension from a caller tip, `compare_fork` with
strict `candidate_work > current_work ⇒ ReorgTo` (`:482-787` per
research). **Not imported by `spv_package.bend`** (verified: no match) —
see §5.1.

Legacy BRC-8 path: `verify_everett_envelope` in `tx_envelopes.bend`
(structural + txid/root binding, optional caller-flag PoW, no anchor/
most-work/Script) — see BRC-8 doc.

## 3. Correctness argument

The modern profile's chain of custody is: checked parse → graph closure
(every needed parent present as raw bytes) → for mined nodes, BUMP folds
marked leaf to root → root byte-equals the merkle_root of the header at
that height → header links prev-by-prev to a caller-trusted anchor, each
meeting its declared nBits target → for unmined nodes full ancestry to a
mined root + spend replay (conservation, finality, Script). Each step is
fail-closed with typed errors, and `Verified` is unreachable without an
anchor. What the composition cannot establish — that the anchor is on
the best chain, that nBits follows the retarget schedule, that the
view's headers are the network's — is precisely what the module refuses
to claim (`spv.bend:33-38`): those are host-adapter obligations, typed
as inputs rather than silently assumed.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | `ChainView`/`CanonicalChainView`/`TrustedAnchor`/`PackagePolicy` caller-supplied types; `UntrustedAnchor` as a *non-success* outcome (`spv.bend:39-55`) | Trust inputs are assumptions by design |
| Vectors | spv-package suite 51 lanes (`spv-multi-hop-beef-v2/v1`, atomic variants, anchor-mismatch, bad-PoW, no-anchor, fee/script/parent rejects, receipt/terms lanes, sparse-view lanes incl. `spv-sparse-reorg-replaced-root`); wire lanes (`bump-published-813706`, `spv-pow-mainnet-genesis`); header-chain suite 22 lanes (work vectors, extension, fork/reorg decisions) | Fixed headers/BUMPs; host chain selection not exercised end-to-end |
| General proof | Quantified BUMP invariants (marked-txid preservation, slot-0 singleton, `LAWS.bend:12849-12899`), quantified receipt terms (∀ zero-fee/mined/locktime/sequence rejects, `:13633-13685`), quantified header-chain work/fork trichotomy (`:15647-15744`, backed by `header_chain_proofs.bend`). Core spv laws are closed single-input pins with an explicit "Consensus/PoW/most-work was NOT performed in any law below" caveat (`:2190-2191`); PoW domain laws (`:11010-11035`) | Package-level acceptance (`FullSpvVerified`) has no ∀ law |
| Kernel | Proof entries exist for the above; not re-run in this review | Inspection-level verdict only |

Repo cross-check: all five BRC-9 capability clauses are
`delivered-bounded` with assumptions naming exactly the host duties
(difficulty schedule, cumulative work/best-chain selection, header
acquisition, clocks — `capability-evidence.json:1198-1200, 1602-1604`).

## 5. Gaps, divergences, and adapter-delegated parts

1. **Most-work engine not wired into package verification (main
   structural caveat).** `header_chain.compare_fork` exists and is
   law-backed, but `spv_package` never imports it (verified): it consumes
   whatever anchored view the caller selected. A non-best-chain anchored
   view satisfying linkage+declared-PoW+root yields `FullSpvVerified`.
   BRC-9 step 3 ("most proof-of-work chain") therefore holds only if the
   host ran fork choice before constructing the view.
2. **No difficulty-schedule validation anywhere:** only each header's
   declared nBits target is checked. Retarget correctness is a stated
   host obligation.
3. **Reorg = reject, not resolve:** a reorged root fails
   `RootMismatch`/`AnchorMismatch` (fixtured); `ReorgTo` is a pure return
   value — the caller must mutate its tip and re-verify. No
   confirmation-depth logic (spec lines 37 merchant measures are
   optional extras, fairly delegated).
4. **Steps 4–5 unimplemented** (mAPI signatures, minerID endorsement):
   historical per the spec's own status note; legacy gate binds mAPI
   txid only. **Step 12 absent** from the generic path (no invoice
   output expectation input; wallet layer matches remittance after SPV);
   step 8 invoice locktime only in the opt-in receipt profile; step 9's
   payment-channel exception unmodelled.
5. **Fee step 13 reduced to caller absolute floor** (inclusive
   `minimum_tx_fee`; zero fee passes generic verification). Strictness
   lives only in the receipt profile — `FullSpvVerified` alone must not
   be quoted as "BRC-9 satisfied."
6. `spv_verify` (legacy, no PoW) can return `VerifiedHeaderChain` on
   linkage alone — safe only because production graph verification
   defaults strict; direct callers must choose `spv_verify_pow`.

## 6. Verdict

**Delivered-bounded for the modern BRC-62/67/95 reinterpretation;
partial against the literal BRC-8/mAPI 13-step text.** The checkable core
(headers, declared PoW, anchor linkage, BUMP root binding, ancestry
closure, conservation/finality/Script on unmined spends) is implemented
purely, fail-closed, and evidenced by 51+ package lanes plus quantified
BUMP/receipt/header-chain laws — with the trust boundary honestly typed
as caller inputs. The gaps are exactly the spec's historical parts
(mAPI/minerID, invoice matching) plus what Bend correctly refuses to
fake (acquisition, schedule, best-chain) — with the one structural
caveat that `header_chain` fork choice and `spv_package` verification
are separate, unwired engines.

## 7. Suggested follow-ups (separate tasks, not done here)

- Wire (or explicitly document the host contract for) fork choice before
  `ChainView` construction, so step 3 is discharged in one reviewed place.
- Consider a host-helper that runs `compare_fork` over candidate views
  and only then builds the `ChainView` for `spv_package`.
