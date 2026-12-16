# Ember Sweep 9 · worker-a · N02–N07 spend integrity findings

Bead: `bsv-j64p.265`. Repository: `E:\bendbsv` (WSL `/mnt/e/bendbsv`), inspected at
`e962528` (Sweep 9 N01) with a clean worktree at intake.

Method: read `AGENTS.md`, `planning/brc-reviews/EMBER-SWEEP-9.md`, the Wave-6 A
`TRACE.md`/`PROPOSED_LAWS.md` as historical leads, then re-traced every finding against the
current source. Pins were re-hashed against `planning/brc-coverage.json`
(BRC-116 `bd5a71d5…`, BRC-181 `2ce8fe99…`, BRC-213 `04d57f9f…`, BRC-214 `edee9490…`, all
MATCH). No Bend, proof, fixture, build or `verify.ps1` run was performed by this worker (the
coordinator owns the serialized heavy queue); every Bend-side case below is therefore
**prepared**, not executed by me. Cheap Python probes are in
`oracle_spend.py --self-test` / `--static-check` (both exit 0, see the end).

## Verdict summary

| ID | Requirement(s) | Verdict | First missing check |
|---|---|---|---|
| N02 | BRC-0116-R038 | **COMPLIES** in the Bend protected-method path; **BLOCKED** for the JS approval-provider half (sibling wallet is outside the permitted work area) | Sibling `WalletRuntime` default-deny/provider-error behaviour cannot be inspected here |
| N03 | BRC-0181-R019 | **COMPLIES** on the production reserve path; residual host fee attestation | Fee report is caller-supplied and independent of `draft_bytes`; no Bend check can attest it |
| N04 | A03 input substitution (BRC-0181-R019/R025 boundary) | **DISCREPANCY** | `reserve_draft_spend` hashes `draft_bytes` but never parses them; `reserved_inputs` is the builder report |
| N05 | BRC-0181-R025 / §5.2 check 6 | **COMPLIES** on the production reserve path | Direct `decide_spend_post_build_envelope` callers keep the global-min projection (tighten-only) |
| N06 | BRC-0213-R018/R055; BRC-0214-R014/R018 | **COMPLIES** for BRC-213; **DISCREPANCY** for BRC-214 profile rules | BRC-214 `decide_asset` is helper-only (unimported by the wallet engine); `createAction` is amount-only |
| N07 | BRC-0181-R025/R030 | **COMPLIES** for the pure gate checks; host replay/durability gap documented | No post-sign state: a Pending reservation can be signed and rolled back again |

---

## N02 · BRC-116 R038 through protected public methods and approval provider outcomes

**Requirement.** BRC-0116-R038, source `ReferenceRepos/BRCs/wallet/0116.md` lines 1012–1025
(§9.2 General; pin verified). Normative text: “Permissions MUST never be implicitly granted”,
“All permission decisions MUST be user-driven”, plus the §6.1/§6.2 runtime flow (lines
739–762).

**Current code path.**

- Public entries: `execute_with_policy` `pkgs/wallet/interface100.bend:5431-5432` →
  `execute_with_host` `:5420-5421` → `policy_validated_with_host` `:5409-5416` →
  `policy_scoped_with_host` `:5404-5407` → `policy_decision` `:5306-5319` →
  `WP.decide_request` `pkgs/wallet/permissions.bend:1140-1144` →
  `decide_wallet_perm` `:1061-1069`.
- Approval event matching: `find_event` `permissions.bend:785-793`,
  `fresh_event_match4` `:762-763`, `method_eq` `:731-732`, nonce `:690-698`,
  originator `:753`/`:773`, exact operation scope (incl. counterparty) `:446-480`.
- Refusal before effect: `execute_engine_with_host.gate` `interface100.bend:5100-5107`
  returns `engine_err` (`:3647-3648`, state argument returned unchanged) unless the
  decision is `PermitAuthorized`; `authorized`/`admit` (`:5069-5070`, `:5028-5067`) run only
  on that arm. Ledger mutation happens only after a successful `RespCreateAction` /
  `RespSignAction` (`policy_finish` `:5284-5291`).

**Verdict: COMPLIES (Bend).**

| Provider outcome | Bend case | Expected | Evidence |
|---|---|---|---|
| missing (no event, no grant) | `a01-absent-provider-prompt` | `PermitPromptRequired/ERR_PERMISSION_REQUIRED` | `conformance/core-wave-6/A/check_wave6_a.py:99-102` |
| seek disabled | `a01-no-seek-denied` | `PermitDenied/ERR_PERMISSION_DENIED` | `:103-106`, `respect_seek` `permissions.bend:1095-1100` |
| rejecting (`approved=False`) | `a01-explicit-refusal` | `PermitDenied` | `:107-111` |
| malformed / wrong method | `a02-wrong-method-*` | prompt | `:133-141`; law `LAWS.bend:7522` |
| malformed / wrong peer | `a02-wrong-peer-prompt` | prompt | `:142-146` |
| malformed / wrong originator | `a02-wrong-originator-prompt` | prompt | `:147-151` |
| malformed / empty nonce | `a02-empty-nonce-prompt` | prompt | `:152-156`; law `LAWS.bend:7527` |
| explicit approval | `a02-genuine-method-approval` | retained template outcome | `:124-132` |
| privileged + genuine approval | `a02-privileged-genuine-unsupported` | authorized → host unsupported | `:162-167` |

**Distinguishing case (prepared).** `N02-event-amount-mismatch`: same originator, method and
non-empty nonce but `SpendOp{999}` against a `SpendOp{1000}` request must produce
`prompt-required:no matching grant`, never `authorized`. The exact-scope equality
(`op_eq` `permissions.bend:446-480`) is the only mechanism; a kind-only or origin-only match
would fail this case. Oracle: `oracle_spend.py:approval_decision` (self-tested).

**Remaining gap / BLOCKED half.** The JS host provider (`WalletRuntime` constructor default
`authorize: () => 'authorized'`) lives in the sibling wallet `E:\bendbsv-wallet`, which this
worker's hard rules forbid touching. The recorded R038 contradiction
(`planning/brc-formalization/REQUIREMENTS.jsonl`, BRC-0116-R038) is therefore **not re-verified
here**; the Wave-6 trace's sibling fix (`3491e24`, default-deny + provider-error wrapping) is
likewise not re-verified. Nonce single-use consumption and prompt authenticity remain
explicit host duties (`RequestPolicy` comment, `permissions.bend:1102-1106`); no in-tree
approval-provider implementation exists.

---

## N03 · BRC-181 R019 fee ceiling and signed policy binding

**Requirement.** BRC-0181-R019, source `ReferenceRepos/BRCs/wallet/0181.md` lines 397–422
(§5.3; pin verified): five ordered checks after build, before signing, under the §6 lock;
UNKNOWN/non-integer → `"fee could not be determined"`; negative → `"negative fee rejected"`;
`fee > max_fee` → `"fee cap exceeded"`; then period and total re-runs with payout+fee; reject
releases the reservation and debits nothing.

**Current code path.**

- `FeeKnowledge` (five arms) `pkgs/protocols/spend_policy.bend:1422-1427`.
- Ordered checks `decide_spend_post_build.fees` `:1544-1555` → `fee_cap` `:1534-1542` →
  `period` `:1507-1532` → `budget` `:1480-1505`.
- Signed `max_fee` projection `envelope_max_fee` `:1470-1473`; envelope binding
  `decide_spend_post_build_envelope` `:2576-2601` (incomplete wins over mismatch).
- Reserve path: `reserve_autonomous_spend.bound` `:3134-3139` (max_fee must be `Some`,
  supplied record must equal the projection) → `bound_match` `:3126-3132` →
  `decide_spend_post_build` `:1566-1567`.
- Debit is `total + fee` exactly once: `effective_fee` `:2936-2941`,
  `reserve_allocate.next_seq` `:2989-2994`; counters come from the post-build state
  (`:1475-1478`).

**Verdict: COMPLIES** for the five checks and the signed `max_fee` binding on the production
reserve path. No fee field was added to `PolicyRecord`; the signed `max_fee` travels as an
explicit argument from the verified envelope, so a caller cannot widen it on that path.

**Existing distinguishing evidence.**

- `a03-fee-over-maxfee` (fee 101 vs max 100 → reject, ledger unchanged) and
  `a03-fee-at-maxfee-debits-once` (fee 100 → Reserved, `spent_total=600`) in
  `conformance/core-wave-6/A/check_wave6_a_spend.mjs:187-197`.
- Fee lifecycle, UNKNOWN, no-fee, period/total overflow:
  `conformance/core-sweep-3/G/W3-G12.jsonl` and `W3-G12b.jsonl` (`w3g12-01..28`).
- Missing `max_fee` → `reject:signed policy envelope incomplete`
  (`check_spend_freeze_trace.mjs:280-288`).

**Prepared distinguishing cases** (`cases.jsonl`): fee 0, cap−1, cap, cap+1, UNKNOWN,
NonInteger, Negative, no-tracking with a positive `max_fee`, period crossing only after the
fee, total crossing only after the fee, and the independent-report mutation (same
`draft_bytes`, `KnownFee{0}` vs `KnownFee{cap+1}` → allow vs reject).

**Remaining gap (host-attested, not Bend-fixable here).** `knowledge` is a caller-supplied
builder report; it is independent of `draft_bytes` (probe
`oracle_spend.py:reserve_path_uses_draft_bytes_only_for_commitment` PASS). A builder that
reports `KnownFee{0}` for a fee-bearing draft is bounded only by the host. The distinction
between host-attested values and a computed fee is exact: `reserve_draft_spend` receives
input *outpoints* only (no previous-output values) plus typed outputs, so it cannot compute
`fee = sum(inputs) - sum(outputs)` at all; `interface100.policy_draft`
(`interface100.bend:5192-5195`) does hold resolved source values and computes the *payout*
total, but still does not compute a fee. The fee is therefore always the builder report,
never a derived quantity. `NoFeeTracking` is
treated as fee 0 (correct per §5.3 *Builders that report no fee*) and the SHOULD “make it
visible to the operator” is not represented in a pure verdict. Direct callers of
`decide_spend_post_build` still supply their own `max_fee`; only the reserve path derives it
from the verified envelope. No law pins the UNKNOWN / non-integer / negative fee
arms (`LAWS.bend` only calls the post-build path with `NoFeeTracking`), so those arms are
conformance-only.

---

## N04 · A03 input substitution at the real reservation/sign boundary

**Requirement.** Package A03 (bead `bsv-j64p.265`), tied to BRC-0181-R019/R025, source
`0181.md` lines 397–422 and 542–573 (§6 line 552: the engine returns a Reservation carrying
`(debit, tx, reserved_coins, seq)`; §7 lines 575–588 full undo only pre-broadcast). The
Sweep-9 deliverable: “Use the existing transaction parser to derive input outpoints from
draft bytes.”

**Current code path.**

- Production entry `reserve_draft_spend` `spend_policy.bend:3614-3615` → `parsed`
  `:3606-3612` → authority gate → `derive` `:3594-3597` → `request_stage` `:3583-3592`.
- `draft_bytes` is used **only** as `draft_commitment(draft_bytes)` = SHA-256
  (`:3171-3172`, call at `:3590`). The `inputs` parameter is passed through unchanged and is
  stored in the `Reservation` (`reserve_allocate.finish` `:2943-2947`).
- The overlap guard (`reserve_inputs_ok` `:3039-3040`, duplicate/held checks `:2996-3036`)
  operates on that report, not on the draft.
- The same split exists at the action boundary: `Actions100.create_action`
  `pkgs/wallet/actions100.bend:760-765` receives `reserved` separately from `draft_tx`;
  `tx_input_outpoints` already exists at `:312-317`, and `create_proven.verified`
  `:776-787` derives `reserved` from the transaction inputs correctly. The generic
  `create_action` entry does not compare the two. `interface100.bend:4378-4382` passes a
  host-supplied `ActionDraftContext.reserved`.
- The existing parser is already imported by `spend_policy.bend` (`import
  ../transactions/tx_bytes.bend as Tx`, line 8); `Tx.TransactionBytes{version, inputs,
  outputs, locktime}` and `Tx.TxInBytes{prevout, script_sig, sequence}`
  (`pkgs/transactions/tx_bytes.bend:44-56`) expose exactly the outpoints.

**Verdict: DISCREPANCY.** The reservation and signing commitment bind the draft bytes, but
the input set used for overlap/exclusion is a separate builder report. Two reservations can
claim different inputs for the same draft, or the same real input under two different drafts,
as long as the reported lists differ.

**Pre-fix reproducer (already retained).**
`conformance/core-wave-6/A/check_wave6_a_spend.mjs:198-209`
(`a03-input-substitution-host-attested`): two `reserve_draft_spend` calls with identical
`draftBytes` but `inputs=[outpoint(9,0)]` vs `[outpoint(8,3)]` both return `Reserved`, store
the same `draft_commitment`, and each debits once. That case pins the current gap.

**Prepared distinguishing cases** (`cases.jsonl`, need a Bend run):

- `N04-same-draft-substituted-txid`: draft bytes contain input `(txid=A, 0)`; report
  `(txid=B, 0)` → currently `Reserved`, required `ReserveRefused`.
- `N04-same-draft-substituted-index`: report `(txid=A, 1)` → required refusal.
- `N04-two-drafts-one-real-input`: draft1 contains `(A,0)` reported as `(A,0)`; draft2 also
  contains `(A,0)` but reports `(B,0)` → second currently `Reserved` (overlap bypass),
  required `ReserveRefused{input already reserved}`.
- `N04-omitted-input`, `N04-extra-input`, `N04-malformed-draft` (parser fails → required
  refusal, never a commitment-only accept).
- `N04-createAction-reserved-mismatch`: `Actions100.create_action` with `draft_tx` input
  `(A,0)` and `reserved=[(B,0)]` → required `OutpointNotSpendable`/typed refusal.
- `N04-consumer-route`: no consumer/CLI caller exists (`adapters/` and `cli/` have zero
  matches for `reserve_draft_spend`/`signing_authorization`), so the “real consumer” route is
  unavailable; record as a deployment gap, not a claim.

Oracle for the draft side: `oracle_spend.py:draft_outpoints` /
`inputs_correspond` (independent BRC-12 parser, self-tested on substituted txid, substituted
index, reordered, omitted, extra, repeated outpoint and malformed drafts).

**Exact proposed fix (not applied).** In `pkgs/protocols/spend_policy.bend`, insert after
`draft_commitment` (`:3172`):

```bend
# N04/A03: Reservation.reserved_inputs feeds the overlap guard (W5-04), so it
# must be the outpoint list serialized in the exact draft bytes that
# draft_commitment binds -- never a separate builder report. Tx is the
# existing checked BRC-12 parser already imported by this module.
def draft_outpoints.go(+inputs: +List<Tx.TxInBytes>, +acc: +List<Prevout.Outpoint>) -> +List<Prevout.Outpoint>:
  match inputs:
    case Nil{}:
      List.reverse(&2, Prevout.Outpoint, acc)
    case Tx.TxInBytes{prevout, _, _} <> rest:
      draft_outpoints.go(rest, Con{prevout, acc})

def draft_outpoints(parsed: Result<&2, &2, Tx.TxWireError, Tx.TransactionBytes>) -> Maybe<&2, +List<Prevout.Outpoint>>:
  match parsed:
    case Fail{_}:
      None{}
    case Done{Tx.TransactionBytes{_, inputs, _, _}}:
      Some{draft_outpoints.go(inputs, Nil{})}

def inputs_correspond(+draft: +List<Prevout.Outpoint>, +reported: +List<Prevout.Outpoint>) -> Bool:
  match draft reported:
    case Nil{} Nil{}:
      True{}
    case Con{+d, dt} Con{+r, rt}:
      andb(outpoint_eq(d, r), inputs_correspond(dt, rt))
    case _ _:
      False{}
```

and replace `reserve_draft_spend.derive` (`:3594-3597`) with:

```bend
def reserve_draft_spend.derive(+envelope: VerifiedPolicyEnvelope, +policy: PolicyRecord, +facts: PolicyOutputFacts, +draft_bytes: +List<U32>, +inputs: +List<Prevout.Outpoint>, +origin: +List<U32>, +now: U64.U64, +knowledge: FeeKnowledge, +ledger: LifecycleLedger) -> ReserveOutcome:
  match ledger:
    case LifecycleLedger{_, next_seq, entries}:
      match draft_outpoints(Tx.deserialize_checked(draft_bytes)):
        case None{}:
          reserve_draft_spend.refuse("invalid draft transaction", ledger)
        case Some{draft_inputs}:
          match inputs_correspond(draft_inputs, inputs):
            case False{}:
              reserve_draft_spend.refuse("draft inputs do not match draft bytes", ledger)
            case True{}:
              reserve_draft_spend.request_stage(envelope, policy, draft_bytes, inputs, origin, now, knowledge, ledger, entries, next_seq, envelope_origin_bytes(envelope), envelope_dest_allowlist_texts(envelope), envelope_dest_cap_keys(envelope), facts)
```

In `pkgs/wallet/actions100.bend`, insert after `tx_input_outpoints` (`:317`):

```bend
# N04/A03: the reserved set drives overlap guards and output reservation while
# the draft transaction decides what is actually spent; they must agree.
def outpoints_match(+a: +List<Prevout.Outpoint>, +b: +List<Prevout.Outpoint>) -> Bool:
  match a b:
    case Nil{} Nil{}:
      True{}
    case Con{+x, xs} Con{+y, ys}:
      outpoint_eq(x, y) && outpoints_match(xs, ys)
    case _ _:
      False{}

def reserved_matches_draft(+draft_tx: Tx.TransactionBytes, +reserved: +List<Prevout.Outpoint>) -> Bool:
  match draft_tx:
    case Tx.TransactionBytes{_, inputs, _, _}:
      outpoints_match(tx_input_outpoints(inputs), reserved)
```

and change the head of `create_action.core` (`:748-751`) to gate on it:

```bend
def create_action.core(+state: WalletState, +ref: +List<U32>, +draft_tx: Tx.TransactionBytes, +sources: +List<Value.SourceOutput>, +reserved: +List<Prevout.Outpoint>, +new_outputs: +List<DraftOutputSpec>, +no_send: Bool, +send_with: +List<+List<U32>>) -> Result<&2, &2, ActionError, CreateOutcome>:
  match reserved_matches_draft(draft_tx, reserved):
    case False{}:
      Fail{OutpointNotSpendable{}}
    case True{}:
      match state:
        case WalletState{_, _, _, +no_send_txids}:
          create_action.send_with_gate(send_with_valid(no_send, send_with, no_send_txids), state, ref, draft_tx, sources, reserved, new_outputs, no_send, send_with)
```

**Caveat for the integrator.** Every retained spend case that passes synthetic draft bytes
(e.g. `[10, 20, 30, 40, 50]` in `check_spend_freeze_trace.mjs`/`check_spend_overlap.mjs`, and
`library.bend:303` `reserve_draft_spend(..., [1, 2, 3], [], ...)`) would be refused by the new
gate and must be migrated to real serialized drafts (or the examples changed to parseable
ones) in the same change. The patch is uncompiled here.

**Remaining gap after the fix.** Output/payout correspondence to the draft is still
host-attested (payout and destinations are parsed from the typed `PolicyOutput` list, not
from `draft_bytes`; comment `spend_policy.bend:3444-3456`), and input values remain
host-attested sources.

---

## N05 · BRC-181 present-destination cap selection against the signed envelope

**Requirement.** BRC-0181-R025 / §5.2 check 6, source `0181.md` line 362 (pin verified):
`dcaps` are the caps of those `dests` that carry a `dest_caps` entry; reject iff `total >
min(dcaps)`; empty `dcaps` passes. Check 4 already applied the global cap, so an entry can
only tighten.

**Current code path.**

- Envelope projection `envelope_policy_record` `spend_policy.bend:2542-2567` keeps only
  `dest_caps_min` (global min) and `has_dest_caps` in the frozen `PolicyRecord`
  (`:1010-1011`).
- Present-only recomputation `present_dest_caps.next/go` `:3077-3091`,
  `present_dest_caps_of` `:3114-3117`; effective record `policy_with_present_caps`
  `:3119-3124`; applied in `reserve_autonomous_spend.bound_match` `:3126-3132`, reached by
  the production entry `reserve_draft_spend` (`:3590`).
- The supplied record must still equal the global projection before the effective record is
  used (`policy_record_eq`, `:1100-1103`, `:3137`), so the caller cannot widen caps.

**Verdict: COMPLIES** on the production reserve path. Existing distinguishing evidence in
`check_wave6_a_spend.mjs:124-197`: B=500 allowed with the stricter A absent (global min is
10, present min is 1000), B=1000 boundary allowed, B=1001 rejected, A=50 rejected,
A5+B500 rejected against min 10, uncapped allowlisted C=500 allowed.

**Prepared distinguishing cases** (`cases.jsonl`, need a Bend run):

- `N05-repeated-payments-one-recipient`: two outputs to B of 600 each, total 1200 > present
  min 1000 → reject; 500+500=1000 → allow.
- `N05-change-substitution`: change output to A (cap 10) plus payment to B 500, total 505 →
  reject; change to A of 5 alone → allow (5 ≤ 10).
- `N05-two-present-recipients`: A 5 + B 500 → reject against min 10 (existing).
- `N05-direct-envelope-boundary`: `decide_spend_post_build_envelope` with the global-min
  record and a request paying B 500 still rejects, because that helper applies the global
  min. This is a tighten-only deviation, documented at `spend_policy.bend:3141-3152`; it is
  not a widening.

**Remaining general obligation.** The tractable present-only minimum invariant is: for every
destination `d` of the request that has a `dest_caps` row, `present_dest_caps_of(env, dests)
<= cap(d)`; and if no request destination has a row, the result is `None` and check 6 is
skipped. Both hold by construction of the fold (`present_dest_caps.next` only lowers the
accumulator, `:3077-3082`). `PolicyRecord` cannot carry per-destination caps, so the
per-present-destination minimum is recomputed from the envelope in exactly one place
(`bound_match`). A quantified Bend law over arbitrary row lists (list induction showing the
fold equals `min` of the present subset) is not written; the tractable evidence is the
concrete vector set above. Independent expectation:
`oracle_spend.py:present_dest_caps_min` / `dest_cap_verdict` (self-tested).

---

## N06 · BRC-213 R018/R055 and BRC-214 R014/R018 through every engine route

**Requirements.**

- BRC-0213-R018, `0213.md:92` (§2 rule 2): refuse any application request that would
  derive, reveal, sign or decrypt under the coin key, including getPublicKey,
  createSignature, createHmac, encrypt, decrypt and both key-linkage methods.
- BRC-0213-R055, `0213.md:215` (§7.1): `[2, "<chain id> coin payment"]` protocols are
  reserved too (Litecoin uses `[2, "ltc coin payment"]`).
- BRC-0214-R014, `0214.md:100` (rule 2, grants never cross) and BRC-0214-R018,
  `0214.md:104` (rule 6, refuse by profile). Pins verified.

**Current code path (BRC-213).**

- `reserved_coin_name` `interface100.bend:5002-5009`; `reserved_coin_protocol`
  `:5011-5014` (level 2 exact name); `reserved_coin_request` `:5016-5026` covering
  GetPublicKey, RevealSpecificKeyLinkage, Encrypt, Decrypt, CreateHmac, VerifyHmac,
  CreateSignature, VerifySignature; refusal in `execute_engine_with_host.admit`
  `:5028-5031` (`ERR_NOT_PERMITTED`, before any crypto route) via `authorized` `:5069-5070`.
  `ReqRevealCounterpartyKeyLinkage` is refused unconditionally at `:5048-5049`.
- The protocol name set in code equals the pinned §7.1 table plus the §7.1 payment names
  (static probe `oracle_spend.py --static-check`: PASS). Note `[2, "ltc coin"]` is
  deliberately **not** reserved: the pin says Litecoin coins live under `[2, "wltc reserve"]`
  (`0213.md:71,93`), and the retained checker keeps `(2, "ltc coin")` as a non-denial near
  neighbour (`check_coin_reservations.py:89-91`).
- Retained independent runtime checker `conformance/check_coin_reservations.py`: derives the
  name sets from the pin, exercises 8 names × 8 methods plus §2/§7.1 recipes, privileged
  cleared variants, and near-neighbour controls; it also requires an altered expectation to
  fail. Prepared command (heavy, coordinator):
  `bash scripts/agent_job.sh job -- python3 -B conformance/check_coin_reservations.py`.
- Wave-6 genuine-approval downstream cases: `a05-coin-*` and `a05-noncoin-encrypt-*`
  (`check_wave6_a.py:169-188`).

**Verdict BRC-213 R018/R055: COMPLIES** at the production dispatch route
`execute_engine`/`execute_with_policy`/`execute_with_host` (static trace; the retained
checker is the distinguishing runtime test and was **not run by me**).

**Remaining gap (BRC-213).** `exec_crypto_with_key`, `exec_create_signature`, etc. are
module-visible Bend defs; a caller that invokes them directly bypasses `admit`
(documented in Wave-6 `TRACE.md` A05). The consumer bridge and CLI do not dispatch BRC-100
crypto, so this is helper-only, not a reachable production route in-tree.

**Current code path (BRC-214).**

- `pkgs/protocols/wallet_assets.bend` has the closed profile table (`AssetProfile`
  `:114-125`), `parse_profile` `:713-717`, and `decide_asset` `:696-728` refusing unknown
  profiles. No production module imports it: imports exist only in
  `conformance/wallet_assets_contract_runner.bend:3`, `LAWS.bend:112` and `PROOF.bend:65`.
  `pkgs/wallet/interface100.bend` contains no `profile`/`wallet_assets`/`asset` symbol at all
  (grep: zero matches). This is helper-only validation, not reachable execution.
- Crypto custody crossing: closed for the named coin protocols by the BRC-213 reservation
  above (the recorded counterexamples named `[2,"wltc reserve"]`, `[2,"ltc coin"]` and
  `[2,"ltc coin payment"]` reaches).
- `createAction` profile isolation: `policy_scope` produces an amount-only `SpendOp`
  (`interface100.bend:5180-5195`, `:5209-5213`, `:5250-5253`); `Actions100.create_action`
  has no profile concept. A `SpendingToken` grant matches any `SpendOp`
  (`permissions.bend:587-592`), so a payment budget can authorize an action whose inputs
  belong to an asset profile if the host supplies them. Basket scope matching is exact
  (`permissions.bend:558-563`), which is real counter-evidence for the *view* half of R014.

**Verdict BRC-214 R014/R018: DISCREPANCY (partial).** The crypto custody crossing is now
refused; the profile model is not wired into the wallet engine, and `createAction`/payment
budgets are profile-blind.

**Proposed fix.** None that is safe in place within this package: the engine has no profile
resolution for a request (method + inputs + basket → profile), so a profile check would need
a new shared resolution boundary in `pkgs/wallet` using `wallet_assets.AssetProfile`. Sketch:
resolve the request's named basket/profile and every input source's profile, then refuse on
mismatch before signing, and scope `SpendingToken` matches to the resolved profile. This is a
design change, not a one-line gate; record it as an open obligation for the coordinator.

**Remaining gap.** No executed profile-crossing test exists; `decide_asset` has no production
caller; `createAction` cross-profile input refusal is unimplemented.

---

## N07 · Replay and expiry through the public boundary with disposable durable state

**Requirement.** BRC-0181-R025/R030, `0181.md:544-573` (§6: one lock, Reservation, commit/
rollback by seq, settled-once, durability of counters and freeze), `:612-650` (§9: freeze,
revocation, expiry, supersession by durable `(issued_at, nonce)`, one envelope authorizes one
ledger). Pin verified.

**Current code path.**

- Signing gate `signing_authorization` `spend_policy.bend:3243-3246`: order
  frozen (`:3224-3229`) → expiry (`:3217-3222`, `now >= expiry`, 0 = never, `:3203-3204`) →
  durable authority (`:3206-3215`, `:2639-2648`) → lookup/status/commitment
  (`:3174-3201`). `signing_authorization_draft` `:3248-3249` binds the presented bytes to
  the stored SHA-256 commitment.
- Settlement `commit_reservation` `:3272-3294`, `rollback_reservation` `:3307-3391`;
  `ReservationStatus` is `Pending | Settled | RolledBack` (`:2676-2682`).
- Public boundary: `reserve_draft_spend` and `signing_authorization*` are exported through
  `library.bend` (`SpendPolicy`, import at line 79; examples `:279-306`). No consumer/CLI
  caller exists.

**Verdict: COMPLIES** for the checks the pure gate performs (frozen, expiry, supersession,
unavailable/missing durable state, commitment equality, already-settled/not-pending). The
existing evidence covers these: `a04-sign-permitted-before-expiry`, `a04-sign-expired-*`,
`a04-sign-frozen-wins-over-expiry`, `a04-sign-superseded-*`, `a04-sign-unavailable-durable-*`,
`a04-sign-first-install-durable-permitted`, `a04-sign-changed-digest-refused`
(`check_wave6_a_spend.mjs:221-273`), plus `W3-G12b` `w3g12-26..28`.

**Prepared distinguishing cases / replay trace** (`cases.jsonl`; oracle
`oracle_spend.py:replay_trace`, self-tested). The existing public-boundary harness is
`conformance/core-wave-6/A/autonomous_caller.bend` (reserve →
`signing_authorization_draft` → commit/rollback with literal clock and durable revisions);
the replay arms below are extensions of it:

1. `N07-sign-then-replay-without-commit`: reserve seq 0 → `sign:permitted`; call the gate
   again on the **same snapshot** → `sign:permitted` again. Signing is pure and does not
   consume the reservation, so a double-sign of one reservation is permitted until the host
   settles it.
2. `N07-sign-then-rollback`: after signing (and possibly broadcast), `rollback_reservation`
   on the still-Pending entry returns `rollback:re-credited` and restores `spent_total`. The
   pure ledger has no `Signed`/`Broadcast` status, so it cannot distinguish a never-signed
   reservation from a broadcast one. Per §7 lines 583–586 only a **pre-broadcast** failure
   may fully undo; a post-broadcast rollback would re-credit value that left the wallet.
3. `N07-failed-save-restart`: sign → broadcast → commit save fails → restart from the old
   snapshot → the entry is Pending again → sign/replay and rollback are both possible. The
   host must persist the commit atomically before releasing the signed transaction and must
   retry, never roll back, after broadcast uncertainty.
4. `N07-expiry-not-bound-to-candidate`: at `now=4000` with the same durable candidate, the
   gate returns `sign:policy-expired` with `expiry=3000` but `sign:permitted` with
   `expiry=0`. `PolicyRevision` (`spend_policy.bend:2198-2199`) carries no expiry, so the
   expiry value is host-supplied and not cryptographically bound to the signed candidate; a
   stale/wrong `expiry_epoch` argument bypasses check 2.
5. `N07-revoked-token`: the signing gate takes no grant/token input, so bearer-token
   revocation is invisible to it; the host must re-resolve the token before calling the
   gate.
6. `N07-one-envelope-two-ledgers`: two independent empty `LifecycleLedger` values both accept
   the same envelope + `DurableRevisionEmpty` and both reserve. “One envelope authorizes one
   ledger” (`0181.md:614-619`) is enforceable only by shared durable state; the pure layer
   cannot see the second ledger.

**Remaining gap.** The host owns: atomic lock across check→reserve→debit, durability of all
counters/freeze/durable revision, monotonic clock, nonce/signing single-use, and commit-before-
release after signing/broadcast. Bend's pure transition is correct given those inputs, but
`ReservationStatus` has no post-sign state, so replay/rollback after signing is prevented
only by host discipline, not by the pure API. A stronger in-place design would add a
`Signed`/`Broadcast` status or make `signing_authorization` return a ledger with the
reservation marked signed; that changes a public sum type and every caller/law, so it is left
as an explicit obligation rather than proposed as a blind patch.

---

## Reproducible commands run by this worker (cheap only)

| Command | Exit | Result |
|---|---|---|
| `python -B conformance/core-wave-9/spend/oracle_spend.py --self-test` | 0 | `RESULT ok (6 oracle groups)` |
| `python -B conformance/core-wave-9/spend/oracle_spend.py --static-check` | 0 | pins match; reserved coin names == pinned §7.1 set; `reserve_draft_spend` hashes `draft_bytes` and never parses it |
| pin SHA-256 probe against `planning/brc-coverage.json` (inside `--static-check`) | 0 | BRC-116/181/213/214 all MATCH |

No Bend, proof, fixture suite, build or `verify.ps1` was run. Cases in `cases.jsonl` marked
`prepared` still need a Bend run under the coordinator's serialized queue.
