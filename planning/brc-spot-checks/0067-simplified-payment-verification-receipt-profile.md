# BRC-67: Simplified Payment Verification (Receipt Profile) — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/transactions/0067.md`
  (49 lines; pinned SHA-256 in `planning/brc-coverage.json`: `2cb62d70c5e63b16ffad2f97b00597e2856a6c4d9355d4d543948be8dd88f232`)
- **Normative dependencies read:** BRC-9 (13-step predecessor — see
  `0009-…md`; deltas in §5), BRC-62/95 (package formats).
- **Bend modules reviewed:** `pkgs/merkle/spv_package.bend` (generic +
  receipt profiles), `pkgs/merkle/spv.bend` (anchor/PoW binding),
  `pkgs/transactions/beef_validate.bend` (graph gate).
- **Review date / mode:** 2026-12-09; inspection only (receipt entries
  re-verified). No code changed, no gate re-run.
- **Status:** spot-checked with findings (**PASS-bounded via strict
  receipt profile only; generic profile is not BRC-67 proof**).

## 1. What the BRC requires

Exactly four checks on receipt (lines 13–23): (1) script evaluation of
each unlocking script results in TRUE (unlock+lock concatenated, truthy
top — broader than signature checks, 26–28); (2) **sum-in > sum-out**
(strict; fee-rate discussion reduces to `>` for standard txs, 19, 30–36);
(3) each input associated with a Merkle path to a block — all-mined ⇒
txid→root, otherwise follow full ancestry until inputs come from mined
block (21, 38–42); (4) nLocktime + each nSequence **at expected values**,
defaults `0`/`FFFFFFFF`, non-defaults imply nuanced conditions (23, 47–49).
Encoding/malformed handling explicitly out of definitive list (11);
no invoice/output-matching, fee-rate oracle, or chain-selection clause.

## 2. Bend implementation map — two profiles, central distinction

`spv_package.bend` implements **generic** (`verify_beef_spv:421-426`,
`verify_atomic_spv:538-539`) and **strict receipt**
(`verify_beef_receipt :792`, `verify_atomic_receipt :836`, both verified)
profiles sharing graph/Script machinery:

| BRC-67 check | Generic profile | Strict receipt profile |
|---|---|---|
| 1 Script TRUE per input | ✅ every unmined record/input via `verify_unmined` (`:181-318`) | ✅ same |
| 2 `in > out` on subject | ❌ conservation `in ≥ out` + caller floor only; zero-fee passes | ✅ subject fee >0 via `check_receipt_subject` (`:656-661`, verified `:656`); ancestors never substitute |
| 3 Merkle path / ancestry to mined root | ✅ graph gate: marked leaf + BUMP validate + anchored PoW; txid-only/known-assumed rejected | ✅ same gate |
| 4 Expected locktime/sequences | ❌ absolute-finality gate only (both profiles) | ✅ exact `PaymentTerms` match on subject (`default_payment_terms :89`, verified); defaults 0/AllFinal |
| Mined subject | Accepted inclusion-only (fee 0, no replay) | **Rejected** `MinedSubjectMissingSpendEvidence` (public entries hardwire `allow_mined=False`); only internalize helper returns distinct `ConfirmedInclusionVerified` |

Ancestors are script-checked in both profiles; mined (`BumpAt`) records
skip spend replay in both (trust from inclusion). Absolute-finality gate
(locktime 0 or all-final bypass; else authenticated height/MTP strict `<`)
applies in both, independently of terms matching.

## 3. Correctness argument

Receipt soundness composes: checked parse → strict graph (prefix-resolved
ancestry terminating at anchored mined records, declared PoW, root-at-
height binding) → per-record finality/conservation/floor/Script → subject
identification (last record / Atomic subject) → fee positivity → exact
terms. Each leg is fail-closed typed. The trust boundary is explicit and
typed: anchor/view, terms, finality context, and fee floor are caller
inputs — checks are only as meaningful as those inputs (attacker-influenced
terms pass vacuously). `ReceiptVerified` therefore never by itself proves
invoice payment: no expected-output input exists anywhere in the path.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Four `spv-b67-*` clauses, all `delivered-bounded`, assumptions naming host duties (anchor, terms, finality) (`capability-evidence.json:1617-2311`) | Clause 4 is helper-scope only — proves nothing beyond terminal translation |
| Vectors | Receipt lanes (`fixtures.jsonl:19-35`): zero-fee generic-ok vs receipt-reject (same bytes), 1-sat ok, below-floor reject, mined generic-ok vs receipt-reject, terms defaults/nondefault/active-locktime (missing-context, at-cutoff, MTP)/wrong-locktime/wrong-later-seq/wrong-count; CLI mirrors (`batch-v-main/verify:31-42`; default profile is `brc67-receipt`) | Fixed packages/views; terms supplied by harness |
| General proof | **Quantified rejection laws:** zero subject fee ∀, mined-strict ∀, mined-confirmed-allowed (distinct constructor), locktime mismatch ∀, seq-count mismatch ∀ (`LAWS.bend:13633-13685`) | **No quantified positive receipt theorem**; per-element sequence mismatch + Script execution are fixture/closed-law tier; script law is translation-only helper |
| Kernel | Proof entries for quantified laws; not re-run in this review | Inspection-level verdict only |

## 5. Gaps, divergences, and adapter-delegated parts

1. **Invoice matching absent (main caveat):** receipt entrypoints take
   only `(bytes, view, policy, terms)` — no expected scripts/amounts.
   Wrong-output payments pass `ReceiptVerified`. Host must compare
   subject outputs vs invoice (BRC-9 step 12, dropped in 67's list).
2. **Profile confusion risk:** generic `FullSpvVerified` (≥, mined-ok,
   txid-only-rejecting graph aside) must never be cited as BRC-67 receipt
   proof. CLI defaults correctly to receipt; library callers must choose.
3. **Mined-subject exception asymmetry:** strict receipt rejects mined
   subjects (no replay possible); internalize confirmed path accepts
   inclusion-only with checked remittance — distinct result types, easy
   to conflate. Nondefault terms on mined subjects unchecked there.
4. **Terms/finality are host trust:** defaults applied by wrappers, not
   core; relative sequence locks unmodelled; payment-channel exception
   (BRC-9 step 9) not carried; fee-rate adequacy = caller floor only
   (strict > alone doesn't enforce sat/byte rate).
5. **Chain selection still host:** anchor+linkage+declared-PoW checked;
   difficulty schedule, cumulative work, best-chain selection,
   acquisition, clocks all adapter (see 0009 doc §5.1 — `header_chain`
   engine remains unwired from package path).
6. Beyond-spec additions (fine): checked parsing, conflict tracking,
   budgets, fail-closed unsupported scripts.

Relation to BRC-9 (delta summary): envelope/mAPI steps dropped;
fee `≥`+model → strict `>` on subject; invoice locktime → generic
expected-values for both fields (channel exception dropped); script
steps collapsed to TRUE; genesis/most-PoW text weakened to
Merkle-path-to-a-block (code sits between: anchored linkage+declared
PoW, still no selection).

## 6. Verdict

**PASS-bounded (`delivered-bounded`) for BRC-67's own four checks, via
the strict receipt profile only**, under three host-supplied assumptions:
trusted `ChainView` anchor, correct `PaymentTerms`, authenticated
finality context when locktime is active. Generic package verification
must not be cited as BRC-67 receipt proof, and `ReceiptVerified` alone
is not payment acceptance (invoice matching remains host duty). Claim
exactly that sentence.

## 7. Suggested follow-ups (separate tasks, not done here)

- Positive receipt theorem (fee>0 ∧ terms match ⇒ ReceiptVerified) to
  complement quantified rejections, if proof tier is ever upgraded.
- Host guidance: derive `PaymentTerms` from the invoice/counterparty
  agreement, never forward attacker-influenced terms unchecked.
