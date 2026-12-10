# BRC-54: Hybrid Payment Mode for DPP — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/payments/0054.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `9d7f34d77d6ebea044ffc393c964064f92a7e5d44b04b17cf4878bca00552b40`)
- **Normative dependencies read:** BRC-27 DPP messages (mode object
  context), BRC-55 transport (separate doc).
- **Bend modules reviewed:** hybrid section of
  `pkgs/protocols/dpp.bend` (shared with BRC-27/28).
- **Review date / mode:** 2026-12-09; inspection only (decision
  signatures re-verified). No code changed, no gate re-run.
- **Status:** spot-checked with findings (**record shapes only; option
  semantics/binding and token outputs absent**).

## 1. What the BRC requires

HybridPaymentMode BRFCID `ef63d9775da5` (line 19). `Options` dict
`{"ID": Transactions}`, min one pair, **OR** relation between options
(lines 23–33); each option is an **AND** set of Transactions (33).
Transaction = outputs/inputs/policies, outputs required (37–48).
Outputs keyed by funding type (`native`, `brfcXYZ`, `tokenABC`, …) each
optional lists (55–62). Native output: `amount` + hex `script` required,
`description` ≤100 (69–73). STAS output requires tokenId+symbol, amount,
recipient (78–85); generic token outputs standard-specific (88–102).
Inputs require scriptSig/txid/vout/value, optional nSequence (109–117).
Policies: fees dict, SPVRequired bool (default false), lockTime
(123–129). Payment mode: `{optionId, transactions[] required,
ancestors?}` under BRFCID key (135–141). ACK mode:
`{transactionIds[] required, peerChannel?}` (147–152) — note worked
example conflicts (`transactions` at :179 vs normative `transactionIds`
:149); Bend follows normative block.

## 2. Bend implementation map (`pkgs/protocols/dpp.bend`)

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| Native output shape | `NativeOutput{amount:U64, script, description?}` (`:101-102`); `hybrid_native_output_decision` (`:498-501`, verified) | **Amount wildcarded** — type-level presence only (0 passes); script hex-only; description ≤100 **bytes** (stricter than string length) |
| Options dict ≥1, OR | `hybrid_options_decision(+List<String>)` (`:469-470`, verified) — count + nonempty ids | Values (Transactions) **not in signature**; no uniqueness; OR semantics unrepresentable |
| Option = Transaction{outputs,inputs,policies} | **No Transaction type exists** (`:59-102` type block) | Absent — host-opaque (ledger IMPLICIT) |
| Token/STAS outputs | — (header `:48-50` admits not shape-checked) | GAP |
| Inputs / policies | — | GAPs (ledger `:84-85`) |
| Payment mode | `hybrid_payment_decision(option_id, transactions)` (`:574-575`, verified): nonempty id + ≥1 tx, each **hex-valid only** | **No `ancestors` param; no parse check** (stronger `tx_parses` helper exists unused here); **no fulfilment binding** — never sees offered options |
| ACK mode | `hybrid_ack_decision(transaction_ids)` (`:577-578`, verified): ≥1 id, each 64-char lowercase hex | `peerChannel` not a parameter (checked only on generic ACK path) |
| BRFCID `ef63d9775da5` | **No occurrence in `pkgs/`** (grep); fixture data only | Unenforced |
| Generic DPP integration | `Payment.mode_payload` opaque String (`:92-93`): whole hybrid object as one nonempty string (`"{}"` passes in runner) | Hybrid decisions are disjoint islands; generic ACK accepts `{"transactionIds":["abc"]}` that hybrid decision would reject |

## 3. Correctness argument

Delivered predicates are surface shapes: hex script + ≤100B description
native outputs, ≥1 nonempty option ids, nonempty optionId + ≥1 hex
transactions, ≥1 lowercase-64-hex ACK ids. Everything that makes the
mode *hybrid* — options dict values, OR/AND fulfilment, token outputs,
inputs/policies/ancestors, BRFCID binding, amount-vs-terms matching — is
absent or host-opaque, so no semantic correctness argument exists beyond
the individual string checks. The two disjoint layers (generic opaque
payloads vs hybrid island decisions) don't even agree on ACK validity.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed hybrid decisions (`dpp.bend:406-578`) | No Transaction/options-map representation |
| Vectors | 9 hybrid lanes: native ok/bad-script/long-description, payment ok (`"zz"` bad-tx reject), ack ok/bad-txid, options ok/empty (`contract_fixtures.jsonl:22-30`) | Records only (`args: []`); no JSON bytes, no fulfilment lanes |
| General proof | Closed laws: hybrid-ack-ok, hybrid-native-output-ok (`LAWS.bend:8626-8630`) | **No laws for options/payment decisions or negatives** |
| Kernel | Reflexivity proofs for the 2 laws; not re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `54/cl-054-hybrid-mode` is
`delivered-bounded` ("hybrid payment mode records (txid ack) and hybrid
native-output records validated… DNS and HTTPS remain adapters";
assumption admits submission↔ack match unverified). Accurate for
ack+native shapes; options/payment lanes exist uncited.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Option fulfilment binding absent** (main gap): payment decision
   never sees offered options; chosen-option membership and funding
   sufficiency unchecked; BRFCID unenforced.
2. **Token outputs, inputs, policies, ancestors absent** (recorded GAPs).
3. **Raw-transaction validity hex-only** on hybrid path (vs parse-checked
   rawtx path elsewhere in same module).
4. **Amount unchecked** on native outputs (wildcard) — 0-amount passes.
5. **Layer disjointness:** generic Payment/ACK accept payloads hybrid
   decisions would reject and vice versa; no composition exists.
6. Description bound in bytes vs spec string length (stricter, minor).

## 7. Verdict

**Bounded-partial (record-shape contract only); not whole-BRC
conformance.** Native-output shape, option-id count/non-emptiness,
payment optionId + ≥1 hex transaction, and ACK txid list are delivered
and fixture/law-evidenced. OR/AND semantics, token/STAS outputs, inputs,
policies, ancestors, BRFCID, and fulfilment binding — everything that
makes the mode hybrid — are absent or host-opaque, exactly as the
capability assumption concedes.

## 8. Suggested follow-ups (separate tasks, not done here)

- Bind payment decision to offered options (optionId ∈ options, txs parse
  and fund chosen option) — requires modelling Transaction/options types.
- Cite options/payment lanes in clause 54; add laws for their negatives.
