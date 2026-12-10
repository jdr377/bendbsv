# BRC-4: Input Redemption — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/wallet/0004.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `1f3816510e15fc01265db4b2e75c4a1f3e67902cbfa252345b5a6b512426a877`)
- **Normative dependencies read:** BRC-1 (request it extends), BRC-8
  (input envelopes), BRC-14 (hex unlocking scripts), BRC-100 (successor,
  0004.md line 15: historical; inputs now via `createAction` `inputBEEF`/
  `inputs[].outpoint`/`unlockingScript[Length]`).
- **Bend modules reviewed:** `pkgs/protocols/actions.bend` (claimed slice),
  `pkgs/wallet/actions100.bend` `sign_action` + `interface100.bend`
  (successor execution path).
- **Review date / mode:** 2026-12-09; inspection only (binding checks
  re-verified directly, including the fail-open edge in §5.2). No code
  changed, no gate re-run.
- **Status:** spot-checked with findings (**historical binding guard only;
  redemption execution lives in BRC-100 `signAction`, not a BRC-4 path**).

## 1. What the BRC requires

The whole specification is three sentences (0004.md lines 19–25), extending
BRC-1's request with:

- `inputs`: object keyed by **TXID**, values are **extended BRC-8
  envelopes** "including all information needed for a wallet to check the
  veracity of any inputs being redeemed" (lines 7, 19).
- Each envelope carries `outputsToRedeem[]`: `index` (output to redeem) +
  `unlockingScript` (line 23), each optionally with `spendingDescription`
  (line 25).

No fee, sequence, coin-selection, or signing mechanics are specified
anywhere in BRC-4 (61 lines total).

## 2. Bend implementation map

**Layer A — claimed slice** (`pkgs/protocols/actions.bend`):

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| `outputsToRedeem[]` shape: index + unlockingScript (+ optional description) | `RedeemBinding{txid, out_index, unlocking_script, spending_description}` (`actions.bend:137-138`); checks at `:425-428` (verified): txid 32B (`hash32_ok`), unlocking ≥1B, octet domains, index < subject count | Shape-faithful, flattened |
| Duplicate (txid,index) rejection | `has_duplicate` (`actions.bend:526-531`); order in `decide_redeem.go`: empty-desc → duplicate → per-binding (`:585-594`) | The one lane the capability clause actually binds |
| TXID-keyed envelope map + veracity info | **Dropped in flattening:** single-subject record `RedeemRequest{RedeemSubject{outpoint_txid, outputs_count}, …}` (`actions.bend:140-141, 238-239`); no envelope/proof/rawTx field (unlike `InternalizeRequest`, `:151-152`); subject tx never decoded, `outputs_count` caller-supplied (ledger `:70`) | Multi-subject maps unrepresentable |
| Binding↔subject correspondence | **Not checked:** `binding_valid` never compares `binding.txid` to `subject.outpoint_txid` (`actions.bend:425-428`, verified) | §5.1 |
| Veracity / execution | **Absent in Layer A:** no Interpreter/SPV, subject never parsed (`actions.bend:27-30`) | Real execution is Layer B |

**Layer B — BRC-100 successor** (claimed under BRC-100): `sign_action`
applies caller `InputSpend{index, unlocking_script, sequence}` to a
pending draft, verifies with `SpvPackage.verify_unmined`
(Interpreter/SigOps + value conservation + caller fee floor), marks
inputs spent (`pkgs/wallet/actions100.bend:685-727, 816-821`;
`pkgs/merkle/spv_package.bend:281-318`). Signing never *creates*
signatures — spends arrive precomputed (templates exist separately).
`createAction.inputs[].unlockingScript[Length]` is validated at the
interface layer then discarded by `exec_create_action` (host-built
draft required instead).

## 3. Correctness argument

Layer A's binding checks (32-byte txid, in-range index, non-empty
unlocking script, no duplicates, optional description carried) are a
faithful transcription of the `outputsToRedeem` *shape*. The two
semantic properties BRC-4's text asserts — envelope-carried veracity
(line 7) and TXID-keyed correspondence (line 19) — are not represented:
the envelope is dropped and the key is never compared to the subject.
Actual redemption correctness (script execution against real prevouts)
exists only in Layer B's generic `signAction`, which knows nothing of
BRC-4's map structure.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed `RedeemBinding`/`RedeemSubject`; closed checks above | Flattened record cannot express the spec's map |
| Vectors | Legacy suite `conformance/fixtures/actions/contract_fixtures.jsonl:5-8` (redeem-ok, duplicate, txid-length, index-out-of-range); successor execution: actions100 `sign-real-p2pkh-verified` + tampered/wrong-key/insufficient-value rejects (BRC-100 evidence, not BRC-4's) | Capability clause binds **only** the duplicate lane |
| General proof | Closed law `bsv_plan_cat_actions_redeem_duplicate_reject` (`LAWS.bend:6714-6715`) — the sole law cited for cl-4 | Single-input evidence |
| Kernel | Reflexivity proof entries; manifest vector-tier | Inspection-level verdict only |

Repo cross-check: `capability-evidence.json` clause `4/cl-4-redeem` is
`delivered-bounded` with assumption "Verification of the subject against
real chain data is a separate boundary; the subject is supplied state."
Accurate — and the boundary is where all of BRC-4's semantics live.

## 5. Gaps, divergences, and adapter-delegated parts

1. **TXID↔subject binding unchecked (correctness-relevant):** a binding
   naming a *different* 32-byte txid with an in-range index passes
   `binding_valid` (`actions.bend:425-428`). The spec's map-key nesting
   (0004.md line 19) is lost in flattening; only duplicate detection
   compares txids (against each other, not the subject).
2. **Fail-open index edge (minor):** `binding_index_ok.count` returns
   `True{}` when `outputs_count` exceeds U32 (`actions.bend:388-393`,
   verified) — every index is then "in range". Unreachable for real
   transactions (output counts ≪ 2³²), but wrong-direction failure.
3. **Envelope/veracity dropped:** no extended BRC-8 envelope is carried
   or checked; `outputs_count` is trusted caller state. A host feeding
   untrusted requests into Layer A gets shape checks only.
4. **Fees:** BRC-4 specifies none; successor enforces only a
   caller-supplied `minimum_tx_fee` floor + conservation. Fee-rate/
   change math is `tx_builder.bend` policy, unwired from both layers.
5. Layer A is outside the public `library.bend` graph.

## 6. Verdict

**Historical binding guard delivered; BRC-4 redemption not conformant as
a protocol.** The flattened shape checks match `outputsToRedeem`'s field
rules, honestly scoped as `delivered-bounded`. The spec's defining
properties — TXID-keyed extended envelopes carrying veracity evidence,
and wallet checking of inputs being redeemed — are absent; real
redemption executes only through BRC-100 `signAction` under BRC-100's
evidence. Quote the claim only with its assumption attached.

## 7. Suggested follow-ups (separate tasks, not done here)

- Add the missing `binding.txid == subject.outpoint_txid` check and make
  the >U32 count edge fail closed in `actions.bend` (small, targeted).
- Bind the remaining legacy redeem lanes (ok/txid-length/index) in
  `capability-evidence.json` or record why only duplicate is bound.
