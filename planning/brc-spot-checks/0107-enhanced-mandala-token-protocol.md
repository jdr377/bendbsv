# BRC-107: Enhanced Mandala Token Protocol with Cryptographic Commitments — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/tokens/0107.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `0b49f801c978b9e1001017f70137171bccf520110e20131e5f2138f20e608f01`)
- **Normative dependencies read:** BRC-92 (withdrawn predecessor, see
  combined 0080–0092 note), BRC-162 (successor direction).
- **Bend modules reviewed:** `pkgs/protocols/identity_tokens.bend`
  (`fungible_valid :414`, `verify_chain_proof :299` — verified).
  Not in public `library.bend` graph.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**bounded contract only; protocol core — commitment verification — absent**).

## 1. What the BRC requires

Extends BRC-92 with commitments (25–35): fungible output
`21 <assetId> <amount> <commitment> OP_2DROP OP_2DROP OP_DROP…`,
`<assetId>=txid:vout` genesis, amount Bitcoin-number format.
`commitment = SHA256(assetId‖amount‖prevTxid‖nonce)`, nonce optional
32B (39–48); NFT `H(assetId‖prevTxid‖metadata_hash)` (50–58).
Recipient **MUST** verify (99–113): (1) commitment recomputation per
input/output, (2) conservation `sum(in)==sum(out)`, (3) Merkle/SPV
proofs, (4) accept iff all pass. Backward-compat drop pattern (115–121);
privacy via nonce (123–127); wallet/overlay duties (186–200). Test
vectors are placeholders — no byte-exact vector exists in spec.

## 2. Bend implementation map

Module claims 107/108 (`identity_tokens.bend:13-14`); header admits:
"Commitments carried as opaque 32-byte values; hash preimage encoding
left open by BRCs, no encoding invented" (`:21-24`).

| Requirement | Bend disposition | Notes |
|---|---|---|
| Commitment recomputation (MUST 1) | **Absent.** Only `Hash.sha256` in module is cert-preimage hashing (`:350`); no `H(assetId‖amount‖prevTxid‖nonce)` | Records lack nonce/script/wire fields (`:190-201`) |
| Conservation (MUST 2) | **Implemented:** checked U64 sums + overflow flags (`:144-159,526-559`) | The one MUST fully present |
| SPV/Merkle (MUST 3) | Real but **separate**: `verify_chain_proof :299` wraps `BeefValidate.graph_verify` (verified); not composed into `transfer_request_valid` | Host must sequence steps itself |
| Accept iff all pass (MUST 4) | **Absent as composition** — three functions, no composed MUST-flow | A verifier using only transfer check accepts any 32B commitment |
| Wire format (`21…OP_2DROP`) | **Absent.** No locking-script parser/builder; `asset_id` merely nonempty; amount encoding unchecked | Typed records never tied to bytes |

## 3. Correctness argument

Conservation arithmetic (checked U64, overflow-flagged) and the separate
SPV graph gate are sound as standalone predicates. But tamper-evidence —
the protocol's raison d'être (224–228) — is unenforced: commitment is an
opaque 32-byte shape, so amount/prevTxid binding is never checked.
Spec's placeholder vectors + undefined preimage encoding mean Bend
*declines to invent* the missing pin (ledger: AMBIGUITY/GAP) — defensible
restraint, but it leaves the MUST undelivered.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed fungible/NFT records (opaque commitment) | No wire/script representation |
| Vectors | Synthetic contract batch (24; oracle = module's own sample constructors — self-referential) + real chain-proof valid/untrusted-anchor pair (independent Node oracle) | No commitment-vector exists to test against (spec placeholders) |
| General proof | Closed sample laws (`LAWS.bend:10502-10562`) | `fungible_ok` proves sample passes own shape check |
| Kernel | `kernel_refs:0`, `wire_compatible:false` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: clause text ("validate 32-byte commitments, U64
conservation, BEEF/SPV binding") is accurate *as written down* — it does
not claim commitment recomputation; assumption records encoding ambiguity
+ BRC-92 exclusion. Gap is spec-vs-clause scope, not clause-vs-code.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Commitment MUST absent** (main finding, §3).
2. **No wire format:** `21` prefix, drop pattern, `txid:vout`, Bitcoin-number amounts all unparsed/unbuilt.
3. **No composed verification flow** (commitment→conservation→SPV).
4. Hex/placeholder spec vectors leave nothing byte-exact to conform to.
5. Host: nonce entropy/storage, ChainView/header acquisition, overlay queries.

## 6. Verdict

**Bounded contract only — protocol core not delivered.** Conservation +
separate SPV proof are real; headline commitment verification and wire
format absent by recorded design decision (preimage encoding unpinned by
BRCs). Do not cite `transfer_request_valid` as tamper-evidence. Status
`delivered-bounded` accurate only under clause's narrowed reading.

## 7. Suggested follow-ups (separate tasks, not done here)

- Pin commitment preimage encoding as explicit local policy (or upstream), then implement recomputation + composed MUST-flow with vectors.
