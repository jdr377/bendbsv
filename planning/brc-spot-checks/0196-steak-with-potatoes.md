# BRC-196: STEAK with POTATOES — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/overlays/0196.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `ba49f29ed00c299afe2e6ba62aa9e27e0001dd82da546fd3f0acf711b0bc1c4a`)
- **Normative dependencies read:** BRC-194 profile negotiation, BRC-195
  paid lookup, BRC-197 purchase commitment (doc 0197 — derivation absent),
  BRC-186 essay (precursor fence, combined doc).
- **Bend modules reviewed:** purchase section of
  `pkgs/protocols/overlay_sessions.bend` (`verify_mined_release :5706`,
  `authenticate_purchase_delivery :6001` — verified; records `:2689-3359`
  per research).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**bounded-delivered defensible for typed records/state machine/delivered-binding slice; no endpoints/commitment derivation/durable admission — NOT full protocol**).

## 1. What the BRC requires

POTATOES seller-authorized private result after admitted tx; STEAK topical
processing only, neither mining finality (7–9). Profile via BRC-194, uses
192/195/193 encodings, adds no legacy STEAK fields (11). Preparation:
seller-signed purchase-terms freezes pre-funding;
`acquisitionId=digest("purchase",{chain,seller,recipient,topic,requestId})`,
`requestDigest=digest("purchase-request",Prepare)`; identical retries
original, changed conflict. BRC-197 domainProfile
`…/0197#listing-purchase-v1` (#revenue-listing family), selection requires
**exact family-byte/Script/lineage, not named predicate**. Mined policy
positive confirmations; processor acceptance attributable exact tx —
broadcast ack insufficient (38). `recoveryUntil>=purchaseUntil+86400`;
buyer MUST NOT begin at/after purchaseUntil; seller obligation through
recoveryUntil; prep reserves no UTXO/charges no HTTP fee (40). Envelope:
no STEAK until durable topical succeeds; admitted/delivered MUST include
STEAK; **only delivered POTATOES**; `evidenceDigest=digest("release-evidence",
body)`; delivered MUST exact committed evidence policy/txid match
historical release tx; mined checked `tipHeight-height+1>=confirmations`
(83). 197 purchaseCommitment full 32B SHA256d exact SIGHASH_ALL|FORKID
0x41 preimage input0 pre-mod-n; mandatory in result+POTATOES; never trust
supplied digest/reduced z (85). POTATOES packet seller-signed; secret
schema recipient/content-key/licensing; sig ≠ decrypt proof (87). Topic
verify exact purchase+acq/request/recipient frozen; only recipient
recovers; no second 105 charge (89). Atomicity persist acquisition/
recipient/terms/candidate/txid **before** admission; one acquisition one
spend at most one release; durable admission+policy pre-delivered (93–95).
Recovery same wrapper authenticated recipient no payment; wrong=not-found;
nothing material changes (99). State table STEAK admitted/delivery-failed/
delivered; POTATOES+evidence exactly delivered; decision exactly
admission-rejected/delivery-failed; prepared/expired no txid/commitment
(119–134). Processor IRI `#processor-attestation-v1` signer/policy/chain/
txid/acceptedAt equality (140); mined needs resolved chain-tracker —
"mock tip string insufficient" (142). E2E tests enumerated (109).

## 2. Bend implementation map

Header scopes 178/194/196 (`:25-30`), summary (`:62-77`).

| Requirement | Bend disposition (`overlay_sessions.bend`) | Notes |
|---|---|---|
| Release policy/evidence arithmetic | `ReleasePolicy` positive confirmations (`:2689-2701`); local/processor/mined field consistency (`:2793-2804`); span checked (`:2761-2781`); `release_evidence_ok` (`:2923-2927`) | Exact lanes |
| Terms/recovery floor | `PurchaseTerms` all §1 fields, sig **not verified at record layer** (`:2938-2942`); recovery checked-add floor (`:3011-3032`) | Signing ingress adapter-side |
| Submit/result/transitions/envelope/POTATOES body | `PurchaseSubmit` (`:3034-3066`), matrix helpers (`:3110-3151`), `PurchaseResult` (`:3153-3182`), transitions (`:3237-3269`), envelope delivered-exact (`:3286-3351`), PotatoesBody mandatory commitment (`:3353-3359`) | State machine exact-shape |
| DomainEvidence schema | Opaque bytes, "schema validation host/policy GAP" (`:2933-2936`) | 197 exactness unenforced |
| Delivered verification (deeper) | `verify_mined_release :5706` (verified) anchored context (`:5717-5720` adapter supplies terms+candidate), profile string (`:5744-5745`), frozen binding (`:5905-5917`), policy match (`:5919-5924`), mode dispatch (`:5942-5949`); `authenticate_purchase_delivery :6001` (verified) | Real slice, composition caller-side |
| JCS digests acquisition/request | **Absent GAP** (ledger `:631`); commitment derivation **NOT implemented** (`:654,707`) | §38/85 core missing |
| Endpoints/atomic reserve/topic verify/submit pipeline | Absent adapter (ledger `:657-681`); E2E lanes "do not exist at boundary" (`:673`) | Protocol runtime missing |

## 3. Correctness argument

Typed arithmetic (recovery floor checked-add, confirmations span,
evidence field-mode consistency, state-table envelope exactness,
frozen-binding/policy matching in delivered verifiers) is sound.
Atomicity/durability (persist-before-admit, one-spend-one-release) and
cryptographic derivations (JCS digests, SHA256d commitment from preimage,
processor attestation) are unimplemented — delivered verdicts prove
record coherence under supplied anchored candidate, not release truth.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed terms/submit/result/envelope/policy records | No endpoint/store types |
| Vectors | 39 lanes result-matrix/transitions/envelope/potatoes spec-oracle §§2/5 (`overlay-sessions/...:136-174`) | Recorded, not re-run here |
| General proof | Closed terms/delivered/missing-potatoes/transitions/mined/potatoes/envelope (`LAWS.bend:8072-8104`); quantified trust/anchor negatives (processor-explicit, mined-anchor, processor-needs-mode `LAWS:8288-8344`) + zero-wire local policy | Narrow negatives, no purchase-correctness ∀ |
| Kernel | No gate re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `196/cl-196-purchase` ("records/envelope state
machine; legal/illegal transitions; evidence shape", `delivered-bounded`;
assumption final proof/BEEF settlement adapter) accurate but cites 1
fixture + 1 law vs 39 lanes + quantified family existing. Rebind.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Protocol runtime absent** (main bound, §2): prepare/submit/recover endpoints, JCS digest derivation, commitment derivation, durable atomic admission coordinator, topic verification, submit-order pipeline, alias equivalence.
2. **197 exactness unenforced:** family-byte/Script/lineage ADAPTER/GAP (ledger `:634`) — profile-string check only.
3. Host: chain-tracker context (mock-tip insufficient per spec — caller must supply resolved), settlement broadcast, secret licensing/decrypt.
4. Signed-terms ingress unverified at record layer (§2).

## 6. Verdict

**Bounded-delivered defensible for typed record/state-machine/release-
evidence arithmetic + signed delivered-binding slice; not full
STEAK-with-POTATOES protocol.** No endpoints, commitment derivation,
durable admission, or 197 Script/lineage execution in Bend. Rebind
clause citations to existing lanes/laws.

## 7. Suggested follow-ups (separate tasks, not done here)

- Implement JCS acquisition/request digests + SHA256d commitment derivation from preimage (needs 197 preimage construction).
- Bind quantified laws under clause 196.
