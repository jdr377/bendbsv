# BRC-1: Transaction Creation — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/wallet/0001.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `3b5ef5dd80884ffafb0968b7c8c4084c2aba6fc9e1da849c2013492d570d01d2`)
- **Normative dependencies read:** BRC-8 (response envelope), BRC-10
  (proof), BRC-100 (successor — 0001.md line 21: "BRC-1 is historical.
  Current wallet transaction creation is specified by BRC-100
  `createAction`, `signAction`, and `abortAction`").
- **Bend modules reviewed:** `pkgs/protocols/actions.bend` (the claimed
  BRC-1 slice), `pkgs/wallet/actions100.bend` + `pkgs/wallet/interface100.bend`
  + `pkgs/wallet/tx_builder.bend` (the BRC-100 successor, claimed under
  BRC-100, reviewed here only to keep the layers separate).
- **Review date / mode:** 2026-12-09; inspection only (legacy guard checks
  re-verified directly). No code changed, no gate re-run.
- **Status:** spot-checked with findings (**historical shape guard only;
  protocol not implemented**).

## 1. What the BRC requires

Historical JSON protocol (0001.md status lines 21–31: use BRC-100
`createAction` largely verbatim; `lockingScript` not `script`; BEEF not
BRC-8 envelopes; no `/v1` prefix; mAPI legacy). Retained normative core:

- **Request** (app→wallet, JSON): `description` + `outputs` both required
  (lines 64–71); each output: `script` (hex) + `satoshis` (**positive**
  integer) (lines 77–78).
- **Response:** a BRC-8 Transaction Envelope plus `txid` — `rawTx`,
  `inputs` (required unless `proof`), `mapiResponses` (required unless
  `proof`), `proof` (required unless inputs+mAPI) (lines 98–108).
- **Error:** JSON `{status:"error", code:<string>, description:<required>}`
  (lines 160–168).
- **Prerequisites** (lines 37–40): arbitrary outputs/scripts/amounts,
  user prompting, UTXO unlocking + change capture, merkle proofs.
  Arbitrary input redemption is explicitly BRC-4's scope (line 50).

## 2. Bend implementation map

**Layer A — the claimed BRC-1 slice** (`pkgs/protocols/actions.bend`,
`bsv-plan-cat-actions`; self-declared non-executing boundary guard,
header `:8-31`, all host ports return `ActionUnavailable{}`):

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| `description` required | `CreateRequest{description, outputs}` (`actions.bend:196-197`); `decide_create` requires ≥1 byte (`:601`) | Shape-faithful |
| ≥1 output; script nonempty; satoshis > 0 | `create_outputs_ok` (`:480-485`); `create_output_ok2`: script ≥1B, octet domain, `u64_gt(satoshis,0)` (`:373-374`, verified) | Field renamed `locking_script`; hex decoding absent (octet lists) |
| BRC-8 envelope + `txid` response | **Absent** — no envelope field in request/verdict types (`actions.bend:127-208`); ledger GAP (`planning/requirements/actions.md:25-28`) | Not implemented anywhere in Layer A |
| Error object framing | Typed `CreateError` enum → `"create-error:*"` strings (`actions.bend:130-135, 221-232`) | No `status/code/description` JSON |
| JSON framing, prompting, funding/change, proofs | **Absent by declaration** (`actions.bend:27-30`; prompt port `ActionUnavailable` `:308-309`) | Host duties |

Layer A is **outside the public v2 graph** (`library.bend` imports
`actions100`, not legacy `actions`).

**Layer B — BRC-100 successor** (claimed under BRC-100, *not* BRC-1):
`actions100.create_action` stores a **host-built** draft and verifies
`inputBEEF` via SPV (`pkgs/wallet/actions100.bend:585-649`);
`interface100.exec_create_action` discards description/inputs/outputs
and requires a host-supplied draft context, returning an all-`None`
result (`interface100.bend:3791-3805`); transaction *building*
(funding/change/fee math) lives in standalone `tx_builder.bend`,
unwired in the library path. Layer B executes real reservation/SPV
checks but does not "create a transaction from outputs" — and its
validator even permits empty lockingScript / 0 satoshis
(`interface100.bend:1819, 1242-1243`), looser than BRC-1 on exactly the
points Layer A pins.

## 3. Correctness argument

Layer A's checks are faithful shape predicates: non-empty description,
≥1 output, non-empty octet script, positive checked-U64 satoshis. That
is the entire BRC-1 claim that `capability-evidence.json` makes
(`cl-1-create`: "description non-empty; at least one output with
non-empty script and satoshis > 0", assumption "Historical JSON
protocol; encode/decode and wallet-side execution are out of scope;
only typed records at the boundary"). Everything that makes BRC-1 a
*protocol* — JSON, envelope response, prompting, funding — is absent,
by the ledger's own GAP/DEPENDENCY rows.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed `CreateRequest`/`CreateOutput` with the checks above | No response/error framing types |
| Vectors | Legacy suite `conformance/fixtures/actions/contract_fixtures.jsonl:1-4` (create-ok, empty-description, no-outputs, zero-satoshis rejects); BRC-100 successor lanes belong to BRC-100's evidence, not this clause | Canned literals, `args: []`; ledger-recorded 10/10 (not re-run here) |
| General proof | One closed law cited: `bsv_plan_cat_actions_create_ok` (`LAWS.bend:6708-6709`) + zero-satoshis reject (`:6711-6712`) | Single-input `{==}` evidence only (AGENTS §3.5) |
| Kernel | Reflexivity proofs for the closed laws; capability kind is `vector` (cannot promote to validation per file doctrines) | Inspection-level verdict only |

## 5. Gaps, divergences, and adapter-delegated parts

1. **Response path absent:** no BRC-8 envelope construction, no `txid`
   return, no mAPI/proof alternatives in Layer A; Layer B returns
   transaction bytes only via host-built drafts in the consumer adapter.
2. **JSON framing absent** (declared): hex scripts, JSON request/error
   objects have no Bend codec at this boundary.
3. **Successor validator is looser where BRC-1 is strict:** BRC-100
   path allows 0-satoshi outputs and empty locking scripts (recorded
   discrepancy `interface100.bend:76-78`) — if BRC-1's positivity rule
   matters to a consumer, it currently lives only in legacy Layer A,
   which is outside the public graph.
4. Prompting/funding/change/proofs are host duties (ledger DEPENDENCY).

## 6. Verdict

**Historical shape guard delivered; BRC-1 protocol not conformant.**
The claimed bounded slice — request-shape validation in typed records —
is implemented faithfully and honestly scoped in its own ledger
(`delivered-bounded`, vector tier). BRC-1 as a wallet protocol (JSON
framing, envelope response, prompting, funding) is absent from Bend
core, and the executing successor is BRC-100, whose "create" also does
not build transactions from caller outputs in library code. Quote the
claim only with its assumption attached.

## 7. Suggested follow-ups (separate tasks, not done here)

- If BRC-1 compatibility is ever required, the missing pieces are a
  JSON/hex codec, envelope+txid response construction, and wiring
  `tx_builder` funding into `exec_create_action` — each a substantial
  adapter task, none implied by this review.
