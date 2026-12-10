# BRC-190: Access Gates for Metanet Rooms — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/apps/0190.md` (802 lines)
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `ae98415cd0c22ab85659f309ff9cb6c51163f74784173d15793f6de81cee5c59`)
- **Normative dependencies read:** BRC-170 LCH (same file, distinct
  section — trace §2), BRC-169 resolution (holding declarations),
  BRC-52 attestations (vouch), RFC8785 canonicalization (host).
- **Bend modules reviewed:** gate section of
  `pkgs/protocols/licensed_content.bend` (`gate_manifest_admission :1143`
  — verified; section `:853-1300` per research). LCH ends `:850`.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**delivered-bounded gate primitives accurate; room client (canonicalization/fact-discovery/roles/fees/rendering) host-side**).

## 1. What the BRC requires

Manifest signed JSON; every on-condition must pass (no OR), on-but-
unconfigured admits (84); readable by room viewers, must not enumerate
identities, changes reported in-room (86); shape
version/counter/signedAt/room/holder required, ungateBurn required while
any on (92–105); conditions token/vouch/renounce/quorum/timelock/fee/
roles, no ban in manifest (111–123); decimal-string thresholds as
decimals, RFC8785 canonical before signing (125); reject >1/type or >16/
array; unknown version⇒all indeterminate (127–129); asset protocol:id
never display name, unregistered⇒indeterminate (135). Integrity holder-
signed (replaced manifest/creation), verify before evaluate, fail⇒
indeterminate never absent, counter>highest accepted (139–143).
Change: non-excluding immediate; excluding/demoting effectiveFrom≥
signedAt+1008 reported, predecessor until then; structural comparison;
≤1 pending with replaces digest (151–159). Ungating irreversible:
conditions-on declares ungateBurn; off needs provably-unspendable ≥amount
verified pre-accept, unverifiable⇒indeterminate (165–169). Strictness
X≥Y iff readers(X)⊆readers(Y); renounce opposite (any-grow stricter);
incomparable=excluding (175–198). Evaluation order **ban→renounce→
vouch→quorum→holding/token→timelock→fee**, first failure; missing⇒
indeterminate distinct state (206–208); freshness ≤min ttl ≤5min absent,
discard key-change (212); verdict data; quantities own-only never
third-party display/log/export; never report evaluation to room/host
(227–236); delegate vs principal (242). Gate types holding/vouch/
renounce/quorum/timelock (amount+blocks, decays, multi sum)/ban-first/
fee-on-minimum (250–335). Disclosure own-arithmetic only (339–349);
roles derived strongest-wins demotion told, ban downward, custody≠rank,
caps, holder unconditional admin, succession (359–475); presentation≠
confidentiality (485–489). Vectors: 351B manifest SHA `75e2c17e…`,
renounce-before-token, decimal `0.2999…<0.3`, third-party redaction
(624–688).

## 2. Bend implementation map

170/190 trace clean: LCH `:190-850` vs gate `:853-1300` (header bundle
`:16` shared file only). Generic `RoomAccess` predates gate primitives.

| Requirement | Bend disposition (`licensed_content.bend`) | Notes |
|---|---|---|
| Admission | Types (`:860-898`); digest SHA256 caller canonical bytes (`:1103-1109`); `verify_gate_manifest_signature` low-S holder key (`:1111-1125`); `gate_manifest_admission :1143` (verified): unknown ver/bad sig⇒Indeterminate, len>16/counter-nonincreasing⇒Rejected (`:1127-1144`) | Sig-valid/length abstracted inputs |
| Exact decimals | `parse_decimal/cmp/add/ge/sum_ge` digit lists zero floats (`:914-1097`) | No binary float anywhere ✓ |
| Evaluation order/redaction | `evaluate_gate_conditions` ban→…→fee first fail/indet wins (`:1162-1169`); `redact_shortfall(False)==None` (`:1151-1154`) | Quantified redaction law |
| Strictness/notice | Vouch any-grow looser (`:1176-1188`); renounce opposite (`:1191-1203`); notice ≥1008 checked U64 incl lowered burn (`:1215-1230`) | Partial order fragments exact |
| Holding declaration | Bidirectional sigs identity+holding low-S (`:1236-1256`) | ✓ |
| Ungate burn | claimed≥required + Atomic Metadata evidence + OP_RETURN/OP_FALSE-OP_RETURN head (`:1262-1300`) | Provably-unspendable via evidence fn |
| Canonicalization/JSON/fact-discovery/roles/fees/succession/rendering/TTL/delegation | **Absent inputs:** caller supplies canonical bytes/keys/counters/ConditionEval facts/views/policies (ledger `:19,27,40`) | Room client host-side |

## 3. Correctness argument

Primitive equalities exact: decimal compare without floats (published
0.2999…<0.3 lane), 7-order first-failure with indeterminate distinctness,
own-only redaction by type (third-party shortfall unrepresentable),
1008-block notice arithmetic, bidirectional declaration signatures,
burn head+evidence+amount conjunction. Fact *acquisition* (indexers,
169 resolution, attestation/lock discovery) and rendering are inputs —
evaluator correctness doesn't compose into room membership by itself.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed gate/manifest/verdict records | No discovery/render types |
| Vectors | Published 351B vector + admission/ordering/decimal/disclosure/strictness1008/holding/burn lanes (Node suite 39 gate cases in 92-case licensed suite, named controls) | Recorded, not re-run here |
| General proof | 2 quantified laws: redaction ∀sf, bad-sig⇒Indeterminate ∀counter/prev/len@ver1 (`LAWS.bend:10697-10707`); decimal/order/notice/holding/burn fixture-only; room_ok closed samples are generic record | Quantified pockets |
| Kernel | No gate re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `190/…` ("room records, redaction, fail-closed
indeterminate on bad sigs", `delivered-bounded`; assumption transport/
membership host) accurate. Ledger 170/190 tables separate — keep separate.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Room client absent** (main bound, §2): RFC8785 canon/JSON parse (dup-condition, replaces/pending rules), holder-binding to predecessor/creation, creation assertion, succession/dormancy, role derivation/ladders/caps, fee discovery/labelling, lock discovery, attestation discovery, ban read/lift, freshness, delegation, rendering.
2. Inputs abstraction: sig_valid/max_len/ConditionEval supplied — composition must supply honestly.
3. Host: room transport, membership state, indexer/169 queries, clocks/heights.

## 6. Verdict

**Delivered-bounded accurate at gate-primitive/evaluator scope; 190-vs-170
trace clean.** Manifest digest/sig/admission, exact decimals, 7-condition
evaluation+redaction, strictness+notice, bidirectional holding, burn
checks implemented + published-vector suite + 2 quantified laws. Not a
complete room/gate client — canonicalization/facts/roles/fees/rendering
remain host adapters.

## 7. Suggested follow-ups (separate tasks, not done here)

- Add RFC8785 canonicalizer adapter lane (manifest bytes→digest end-to-end).
- Quantified decimal/order laws if budget allows.
