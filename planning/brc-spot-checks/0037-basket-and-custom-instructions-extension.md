# BRC-37: Basket and Custom Instructions Extension for Bitcoin Outpoints — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/outpoints/0037.md`
  (pinned SHA-256 in `planning/brc-coverage.json`: `aec169ceb09603b693313511cf79e6ccbbecac8c14631811e6f4465b6acc647e`.
  Deliberately tiny/opaque spec: defines two added fields, no schema.)
- **Normative dependencies read:** BRC-36 (base object), BRC-46 (basket
  naming Bend imports — not in BRC-37 text), BRC-29 `default`-basket
  example (explicitly non-normative, lines 79–111).
- **Bend modules reviewed:** `pkgs/protocols/outpoint_metadata.bend`
  (`BasketAssociation`), `pkgs/wallet/amounts.bend` (BRC-46 name rules).
  `pkgs/protocols/baskets.bend` is BRC-46/66/112 and irrelevant here.
- **Review date / mode:** 2026-12-09; inspection only (constructor entry
  re-verified). No code changed, no gate re-run.
- **Status:** spot-checked with findings (**typed-record boundary passes;
  no JSON codec; imported BRC-46 name strictness**).

## 1. What the BRC requires

Extended object = BRC-36 object plus `basket` (**required**) and
`customInstructions` (optional) (lines 33–41). Semantics (lines 45–54):
basket names interpretation context; customInstructions meaning is
basket-defined; **no universal schema**; software not understanding a
basket may still transport/store the value unchanged. Scope exclusions
(lines 58–63): spendable/change, purpose/type, storage relations are not
standardized. Guidance: preserve unknown customInstructions unchanged;
don't use BRC-37 as a general wallet-state container (lines 115–121).

## 2. Bend implementation map

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| `basket` required, validated | `BasketAssociation{txid, vout, satoshis, basket, custom_instructions: Maybe<String>, tx_payload}` (`outpoint_metadata.bend:123-124`); constructor gates 32B txid + `Amounts.valid_brc46_name` + nonempty payload (`:363-369`, verified), stores **normalized** name | Imports BRC-46 rules (trim/lowercase, 1–300B, no `p ` prefix) the BRC-37 text doesn't state (§5.2) |
| `customInstructions` optional/opaque | `Maybe<String>`, never inspected/re-serialized; `None` first-class (`:34-36, 75-76`) | Typed `String`: cannot carry non-string JSON/binary instructions |
| Exact-outpoint binding of updates | `apply_association_update`: txid+vout byte-equal else `OutpointMismatch`; satoshis/payload preserved, only basket/instructions replaced (`:341-342, 386-396`) | Full-field replacement incl. `None` to clear (recorded ambiguity A2) |
| Full BRC-36+37 object in one record | **No single record:** `BasketAssociation` has no lockingScript field (lives in separate `OutpointClaim`, `:399-403`); header: script handled by host (`:30-36`) | Composition is caller's |
| Unknown-instructions preservation | By construction only (no transport path exists to alter them; ledger `:103-104`) | Host framing duty |
| JSON extension object | **Absent** — no codec (module validates host-decoded records, `:73-74`) | Adapter |

`baskets.bend` (BRC-46/66/112) carries no customInstructions — do not
credit it. BRC-100 interface types have basket+customInstructions
fields adjacently but are not a BRC-37 codec.

## 3. Correctness argument

For what the spec pins, implementation is exact: basket required and
name-checked, instructions optional and untouched, updates bound to the
exact outpoint with amount/payload preserved. Preservation of unknown
instructions holds trivially because Bend never serializes them — the
risk is entirely at the host framing layer the spec actually governs
(JSON extension transport), which Bend doesn't implement.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed `BasketAssociation` + closed mismatch errors | String-typed instructions limit expressiveness |
| Vectors | 7 lanes: association ok/bad-txid/bad-basket/empty-payload, update matching + txid/vout mismatch (`contract_fixtures.jsonl:1-7`); pinned instructions value is synthetic (spec example correctly treated non-normative) | Canned records, no JSON |
| General proof | Closed laws: association ok, update matching/mismatch (`LAWS.bend:6738-6747`) | Single-input pins under "exactly the cited inputs" scope (`:6735`) |
| Kernel | Reflexivity proofs; not re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `37/cl-37-association` is `delivered-bounded`
("bound to exact outpoint; mismatches rejected") citing only the ok
fixture+law; its "encrypted bytes opaque" phrase is BRC-39-flavoured
wording misapplied here (opaque values are instructions/payload).

## 5. Gaps, divergences, and adapter-delegated parts

1. **No JSON extension-object codec:** field addition/ordering/string
   fixity are host framing; transport preservation duty unimplemented in Bend.
2. **BRC-46 name rules heavier than spec:** normalization *alters* names
   (trim/lowercase) and rejects `p `-prefixed baskets a pure BRC-37
   carrier must preserve verbatim — documented reuse, behavioural divergence.
3. **Instructions typed as `String`:** non-string JSON values / binary
   instruction payloads (permitted by basket-defined meaning) unrepresentable.
4. **No unified BRC-36+37 record** (§2): composition left to caller.
5. Basket semantics/interpretation are adapter-defined by the spec itself.

## 6. Verdict

**Pass at the typed-record boundary (delivered-bounded); not a
wire-format conformance claim.** The spec standardizes little beyond
"basket required, customInstructions optional and opaque," and exactly
that — with exact-outpoint update binding — is implemented, law-pinned,
and fixture-covered. Caveats: missing JSON codec, String-typed
instructions, and imported BRC-46 name strictness that alters/rejects
names pure transport must preserve.

## 7. Suggested follow-ups (separate tasks, not done here)

- Consider preserving basket verbatim (validation without normalization)
  for the BRC-37 boundary, or record the alteration as intended policy.
- Fix clause text ("encrypted bytes opaque" → instructions/payload) and
  cite mismatch lanes.
