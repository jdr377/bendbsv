# BRC-227: Frictionless On-Chain Onboarding via Pre-Funded Claimable Tokens — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/apps/0227.md` (95 lines)
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `4fb6ac436f8e82abb26229ffb33004ff01477fe04ad247821f48d3c50bb14f75`)
- **Normative dependencies read:** BRC-226 covenant acquisition (claim
  spend target), BRC-16 P2PKH voucher locks, BRC-210/300 blended module.
- **Bend modules reviewed:** voucher section of
  `pkgs/protocols/onboarding.bend` (`claimable_voucher_valid :262`,
  `derive_voucher_key :302`, `verify_voucher_funding :345` — verified).
  Module is shared BRC-210/227/300 (header `:16`).
- **Review date / mode:** 2026-12-09; inspection only (done directly after subagent stall). No code changed, no gate re-run.
- **Status:** spot-checked with findings (**credible bounded slice: derivation + P2PKH lock + Atomic funding verification fixture-proven; issuance/claim/recovery/WIF delivery wallet-side**).

## 1. What the BRC requires

Roles publisher/recipient (may have no wallet/coins)/voucher (funded output
+ controlling privkey)/asset covenant token or acquirable output funding
by arbitrary input (30–33). Derivation
`voucherKey_i=SHA256(publisherPrivKey32BE‖collectionRef32‖index4LE)`,
recoverable (publisherPrivKey,collectionRef)+chain no backup (39–45).
Issuing N vouchers one tx i∈[start,start+N) each fundEachSats P2PKH(
address(voucherKey_i)) + change; fundEach MUST cover claim fee+bond+
covenant fees; each WIF claim link (49). Claim recipient wallet fresh key;
voucher UTXO funds spend (fee/bond/royalties voucher signs), asset owned
recipient key payer≠owner, change recipient (53–61). Recovery regenerate
ascending i gap-scan: funded+unspent live, funded+spent claimed, never
funded nextIndex; unclaimed MAY reclaim no local DB (65–71). Link MUST
carry WIF + asset/collection context; WIF bearer credential first redeemer
wins (73–75). Security bearer semantics, voucher SHOULD only needed amount,
publisher key not derivable from voucher (one-way), asset owned recipient
never voucher (79–82).

## 2. Bend implementation map

| Requirement | Bend disposition (`onboarding.bend`) | Notes |
|---|---|---|
| Record shape | `ClaimableVoucher` (`:249-256`); `claimable_voucher_valid :262` (verified) hash32 ids + U32-range index (`:258-269`) | Shape only |
| §2 derivation | `derive_voucher_key :302` (verified): SHA256(publisher‖collection‖LE32(index)) (`:293-303`), scalar-range reject without reduction (`:283-291`); returns raw bearer secret bytes to trusted wallet (no WIF) | Exact formula; WIF encoding absent |
| §3 lock | `voucher_public_key` Self cp (`:310-311`); `voucher_lock` P2PKH compressed ok (`:313-319`) | ✓ |
| §3 sufficiency | `voucher_total_cost` checked fee+bond+covenant (`:326-331`); `verify_voucher_funding :345` (verified) min≤sats + exact outpoint/amount/script Atomic evidence (`:345-350`); costs/view wallet-supplied (`:343-344`) | Real verification |
| §3 batch one-tx issuance+change | Absent (no tx construction) | Wallet duty |
| §4 claim tx (fresh recipient, payer≠owner, change) | Absent | Claim construction host-side |
| §5 gap-scan recovery/reclaim | Absent (no chain scan loop) | Publisher wallet duty |
| §6 link/WIF delivery | Absent (raw secret return, no WIF/link scheme) | Bearer delivery host-side |

## 3. Correctness argument

Derivation equality is exact (preimage order, LE32 index, scalar validity
reject-not-reduce, P2PKH from compressed pubkey) and funding verification
binds exact outpoint/amount/script under Atomic SPV with checked cost sum
(overflow→fail, underfund→fail). System properties — batch atomic issuance,
claim payer/owner decoupling in an actual spend, gap-scan termination,
bearer-link confidentiality — are wallet composition duties Bend cannot prove.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed voucher/costs records + closed errors | No tx/link types |
| Vectors | Compiled Node/OpenSSL suite: derivation zero/endian/max/next/different-collection, scalar rejects, pubkey/P2PKH, funding exact/V1/over/under/overflow/wrong-script/amount/subject/missing/untrusted/nonbyte (`verified_voucher.mjs:19,63-92`, registered controls) | Recorded, not re-run here |
| General proof | Closed voucher_ok/reject sample laws (`LAWS.bend:10604`) + quantified `voucher_all_u32_indices` ∀index (`:10611-10613`, verified present) | Index-domain only; no derivation-output law |
| Kernel | No gate re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `227/claimable-voucher-key-and-funding-validation`
("validate derivation indices over all U32, Atomic P2PKH funding match,
fee/bond coverage", `delivered-bounded`; assumption WIF/claim/spendability
wallet adapters) accurate. Capabilities flags claim quantified:true —
matches the index law; fixtures_cited empty despite compiled suite — bind it.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Lifecycle absent** (main bound, §2): batch issuance tx, claim construction, gap-scan/recovery/reclaim, WIF encoding/link delivery — all wallet adapters (ledger `onboarding.md:24`).
2. Cost inputs + trusted chain view wallet-supplied (§2).
3. Host: publisher key custody, link channel security (bearer credential secrecy), recipient fresh-key generation.
4. Blended module (210/227/300): lanes must be attributed per-BRC.

## 6. Verdict

**Credible bounded slice — derivation, P2PKH lock, and Atomic-BEEF funding
verification implemented and fixture-validated against independent oracle,
with one quantified index-domain law. Not whole-BRC conformance:**
issuing, claiming, recovery-scan, link/WIF unimplemented host duties,
matching `fully_conformant:false`.

## 7. Suggested follow-ups (separate tasks, not done here)

- Bind verified_voucher suite under clause 227 (fixtures_cited currently empty).
- Add derivation-output law (SHA256 preimage → scalar reject boundaries).
