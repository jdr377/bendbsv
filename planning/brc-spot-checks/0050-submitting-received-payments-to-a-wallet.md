# BRC-50: Submitting Received Payments to a Wallet — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/wallet/0050.md`
  (82 lines; pinned SHA-256 in `planning/brc-coverage.json`: `ce1f3383810a85ff178294b0648c3d6b76afd516cefeb898d42269ea402e0347`.
  Historical — status note line 15: current submission is BRC-100
  `internalizeAction`; legacy `submitDirectTransaction`/BRC-8 payload deprecated.)
- **Normative dependencies read:** BRC-29 (derivation/remittance duties
  BRC-50 presupposes), BRC-62/67/95 (transport/receipt profile),
  BRC-100 §§ internalizeAction (successor).
- **Bend modules reviewed:** `pkgs/protocols/actions.bend` (literal
  historical lane), `pkgs/wallet/actions100.bend` +
  `interface100.bend` (successor), `pkgs/merkle/spv_package.bend`
  (receipt profile). `subject_evidence.bend` is adjacent (BRC-158/233/237),
  **not** wired into internalize (grep-verified).
- **Review date / mode:** 2026-12-09; inspection only (SPV gate entry
  re-verified). No code changed, no gate re-run.
- **Status:** spot-checked with findings (**conditional pass: historical
  lane = opaque boundary; successor core strong, host half open**).

## 1. What the BRC requires

Historical JSON submission message over abstract channel (lines 7, 19,
23): required `protocol` (e.g. `3241645161d8`), `transaction` (BRC-8
envelope incl. BRC-29 Outputs Extension), `senderIdentityKey` (33B
compressed hex, needed to validate payment), `derivationPrefix`, `note`;
optional `amount` — "used to verify that the amount returned from
processing matches" (lines 29–34). One transaction per request (36).
Verification duties delegated: SPV→BRC-9 (S1), derivation→BRC-29 (S5);
message "provides enough information to verify and receive" (38).
Acknowledgment = status + reference number (65–72); errors thrown for
app handling (76). Implementation = `submitDirectTransaction` route
over BRC-1 substrate (80). BRC-50 adds **no** cryptography/format of its
own — only the wallet-facing submission/ack shape.

## 2. Bend implementation map

**Literal lane** (`pkgs/protocols/actions.bend`, outside public graph):
`InternalizeRequest{protocol, envelope, sender_identity_key,
derivation_prefix, note, amount?}` (`:151-152`); decision order
protocol→key→prefix→note (`:430-447`). Envelope opaque by design
(`:24-30`: never parsed/verified, no SPV, no JSON). Weaknesses: sender
key gate length-only 33B (no curve/prefix, `:328-329`); `protocol`
nonempty-only (never `3241645161d8` equality); **`amount` threaded but
never compared** (absent from decision body); no reference ack, no
route, SPV/verify/basket/prompt ports all `Unavailable`.

**Successor lane** (claimed under BRC-100, where the real duties live):

| Duty | Bend definition (`file:line`) | Notes |
|---|---|---|
| SPV gate first | `internalize_action` → `verify_atomic_internalize_default` (`actions100.bend:1106-1107`, verified); failure → `InvalidBeef`, no state change (`:1097-1104`) | Quantified law: SPV-failure rejected before BRC-29/46 (`LAWS.bend:11914-11922`) |
| Receipt profile | Default terms (locktime 0, final sequences) + positive subject fee for unmined; mined → `ConfirmedInclusionVerified` (no fee/terms/replay) (`spv_package.bend:89-90, 621-661, 839-846`) | Nondefault terms = open adapter contract (§5) |
| BRC-29 remittance | Level2 `[2,"3241645161d8"]`, keyID `prefix␣suffix`, Explicit sender, forSelf derivation vs actual script (`actions100.bend:937-969`) | Mismatch → `Brc29Mismatch`; success → default basket |
| BRC-46 insertion | Basket 1..300B, CI ≤1000B (`actions100.bend:971-1004`) | Interface adds trimmed/no-controls/`p `-rejects |
| Sender key (interface) | 66-hex + on-curve via SEC codec; prefix/suffix base64-shape 1..512 (`interface100.bend:2232`) | Stronger than legacy lane; exec passes prefix/suffix **verbatim** (no base64 decode) — interop question §5 |
| Acknowledgment | `{accepted:true}` only; txid discarded in exec (`interface100.bend:3853`); failures collapse to one `ERR_INTERNALIZE` (`:3851-3852`) | No reference number (S12); typed error detail lost |
| Commit | Append tracked rows + `[StoreInternalized{txid}]` event (`actions100.bend:1081-1082`) | **BEEF graph not retained** in state — host must persist |

Adjacent `subject_evidence.bend` verifiers use plain `verify_beef_v2`
(no receipt terms) and are not composed into internalize acceptance.

## 3. Correctness argument

Successor composition is sound where claimed: quantified SPV-first gate
(structured composition, not just fixtures) → receipt profile
(fee/terms for unmined) → derivation-bound remittance check → tracked
commit. Literal BRC-50 lane proves only field presence shapes. The gap
between them is the host layer: persistence of the BEEF graph, consent,
labels/description retention, reference-bearing ack, nondefault terms,
and subject-evidence composition — none supplied by the pure core.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed submission/remittance records both lanes | Legacy lane amounts/protocol-value unchecked |
| Vectors | Legacy: internalize-ok + key-length reject + byte-boundary controls. Successor: 14 real Atomic-BEEF lanes (wallet-payment ok, wrong-suffix/sender `Brc29Mismatch`, invalid-script/untrusted-anchor/bad-merkle, basket ok/oversized-CI/out-of-range, dup, zero-fee, wrong-locktime, nonfinal-seq, mined-ok) + 3 engine lanes (`fixtures.jsonl:22-35,147-149`) | Mined lane proves inclusion path, not fee/terms |
| General proof | Quantified SPV-first rejection law (`LAWS.bend:11914-11922`) + receipt term laws (`:13633-13685`); legacy closed key-reject law | No amount-match, ack-reference, or composition-with-subject-evidence law |
| Kernel | Proof entries for quantified gates; not re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `50/cl-50-internalize` is `delivered-bounded`
(vector) for the *legacy boundary only*, assumption "SPV/BEEF
verification is a separate boundary… envelope never parsed here."
Successor claimed under BRC-100 `unwi-validation` (also bounded, with
nondefault-terms adapter contract flagged open). Both accurate.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Host wallet duties unsupplied:** BEEF persistence (state keeps rows
   only), broadcast (sender's duty; store-only event here), consent
   (`seekPermission` shape-validated then discarded in exec; not
   consulted on internalize dispatch), labels/description retention.
2. **Acknowledgment downgrade:** reference number → bare `accepted:true`.
3. **Amount verification absent in both lanes** (legacy never compares;
   successor has no amount field) — "sufficient payment" stays app-layer.
4. **No JSON/substrate surface** for literal BRC-50 message/route.
5. **Prefix/suffix encoding question:** interface validates base64 shape
   but exec feeds strings verbatim into keyID — confirm SDK semantics
   (decoded bytes vs verbatim) before claiming interop.
6. **Two SPV strictness levels:** receipt profile (internalize) vs plain
   `verify_beef_v2` (subject_evidence), uncomposed; statement validation
   (BRC-237) likewise separate.
7. **Mined-subject asymmetry:** confirmed inclusion skips fee/terms/replay
   that unmined twins must pass (`fixtures:33-35`).
8. **Nondefault payment terms** unreachable via internalize defaults.
9. Error-detail collapse to single `ERR_INTERNALIZE` at engine boundary.
10. Stale header: `actions100.bend:40-42` says `verify_atomic_spv`;
    entry actually uses stronger `verify_atomic_internalize_default`.

## 6. Verdict

**Conditional pass — delivered-bounded, condition: historical lane ≠
wallet endpoint; modern lane = pure core only.** Literal BRC-50 is a
bounded opaque-envelope boundary (honestly labelled; no endpoint, ack
reference, amount check, or SPV). The BRC-100 successor's verification
core is strong (quantified SPV-first gate, receipt profile, BRC-29/46
checks, real-fixture negatives). Residual risk is entirely host/
composition layer items 1–9 — a host wallet must supply all of them
before "submit a received payment and get an acknowledgment" is true
end-to-end.

## 7. Suggested follow-ups (separate tasks, not done here)

- Clarify prefix/suffix byte semantics vs ts-sdk (decode or verbatim) with a lane.
- Preserve typed internalize errors through the engine (don't collapse), retain txid in ack.
- Fix stale `actions100` header; consider composing subject-evidence verification into internalize optionally.
