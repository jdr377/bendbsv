# BRC-198: LCH Acquisition through Private Overlays and Listing Covenants — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/apps/0198.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `9f8e586028fbc3dc3cd3985bb9a9468351efa4494b5cafdfd1d9f0a879e21f81`)
- **Normative dependencies read:** BRC-170 LCH core (doc 0170 — settlement
  packet code here is 198's, traced §2), BRC-195 paid lookup, BRC-196
  POTATOES, BRC-197 covenant (doc 0197 — absent core).
- **Bend modules reviewed:** §786–850 block of
  `pkgs/protocols/licensed_content.bend`
  (`verify_brc198_settlement_packet :815`,
  `brc198_recovery_window_ok :832`,
  `verify_brc198_binding_coherence :842` — verified).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**bounded partial with citation defect: real packet slice fixture-backed but capability cites only generic-record laws that never touch it**).

## 1. What the BRC requires

Binds 170 licensing to 105 paid lookup + 197 purchase + 196 POTATOES,
reusing LCH assets/offers/requests/authority/policies/licenses/encryption/
grants (7). CBOR/signatures authoritative; BRC-192 JSON transports complete
LCH bytes b64 MUST NOT rehash diagnostic JSON; unsupported critical⇒
offer unusable pre-payment (9). Extension E (`…/0198#overlay-acquisition-v1`)
critical in Offer; seller=authorized Offer seller; lineageAnchor/
releasePolicy present **exactly** covenant mode (13–28). Bindings requestId=
License Request ID hex, assetId=LCH Asset, termsDigest=LCH Offer ID,
recipient=authenticated buyer; adapter MUST compare pre-payment (30).
acquisition-context returns License+typed evidence+settlement (+purchaseEvidence
exactly covenant); wrapper cannot expand grants (32–45). Paid lookup exactly
one buyer duty payment `…/0170#brc105-single-v1` endpoint
`/overlay/v1/private/acquire`; issuer returns License+grants+BEEF after 105
with authority/offer/consent/policy/ciphertext/key-commitment still checked;
recovery≥Offer recoveryPeriod beyond payable (49–51). Covenant mechanism C
(`…/0198#listing-accumulation-v1`) requires C+E critical, listing mode,
standing-offer S (§5), exactly one fixed-price duty payee seller/collector
amount purchasePrice endpoint `/overlay/v1/purchases/prepare`; multi-payee
unsatisfiable (57). Offer commits existing lineage anchor (no hash cycle);
buyer permissionless 197 purchase via 196 no extra 105 payment; accumulates
to payout (59–61). Seller signs lch-covenant-settlement (prev/successor/txid/
purchaseCommitment/satoshis/releaseEvidenceDigest 63–75); ID digest(body);
issuer MUST independently verify historical tx/predecessor/successor/
increment/receipt/genesis/full commitment/release — seller sig alone
insufficient (77). License maps settlementId→context.settlement not Payment
Receipt; Request/License.subject/key-grant/POTATOES/settlement buyers match
(79). Exactly one duty either mode (81). POTATOES only License+settlement+
grants consistent under release policy; alias no second duty; mined alias
named pre-issuance (85). Conformance/mechanism-exact claims (89). §5 standing
no buyer field late-bound signed License Request (93–105); retries byte-stable
persist original signed CBOR re-signing conflicts (107); capability bindings
required generic insufficient (109); recovery≥cutoff+max(86400,advertised,
Offer) (111); typed evidence pinned types sort max128/depth16/2MiB/256sigs
unknown fail (113); purchaseEvidence lineage incl activation arithmetic
insufficient (115); exhaustive matching (117); paid-lookup profile P packet
(119); reissue retains decrypt-authenticate pre-plaintext (121). §6 collector
CBOR entry-by-entry compare (125–143); same genesis/activation/transition
package sig not replacement (149); only op1 exact receipt satisfies (153).

## 2. Bend implementation map

Trace: LCH §190-780 vs 198 settlement `:783-850` headed
"BRC-198 §§1–5 Overlay acquisition and covenant settlement packets".

| Requirement | Bend disposition (`licensed_content.bend`) | Notes |
|---|---|---|
| Packet verify | Types (`:262-285`); packet bytes covenant/lookup (`:786-793`); preimage `BRC-OUTPUT/1/‖T‖0x00‖JCS(B)` (`:795-805`); `verify_brc198_settlement_packet :815` (verified) compressed seller gate + BRC-77 (`:807-816`) | Real slice; body **opaque bytes** — no typed CovenantSettlement/lookup body parse |
| Recovery window | `brc198_recovery_window_ok :832` (verified) cutoff+max(86400,advertised,offer) checked (`:826-835`) | Exact §111 |
| Binding coherence | `verify_brc198_binding_coherence :842` (verified) buyer/seller/request/offer/asset/duty/release-digest/satoshis equalities (`:837-850`) | Flat claim record, no E/C/S/P CBOR types |
| Extensions E/C/S/P, standing offer, byte-stable request, evidence list, purchaseEvidence lineage | **Absent** (ledger §§1–6 transport/JCS/195/196/197 ADAPTER `:27`) | Acquisition system missing |
| Settlement semantics (77: verify tx/pred/successor/increment/receipt/genesis/commitment/release) | Beyond sig+seller+field equality — **not checked** | Issuer MUSTs host-side |
| POTATOES playback (85) | Absent composition | License/grants/settlement consistency caller-side |

## 3. Correctness argument

Packet signature gating (expected compressed seller, BRC-77 over exact
preimage bytes), recovery arithmetic (checked max+add), and binding
equalities are sound slice logic. Issuer-side semantic verification
(§77 list) and all transport/extension/lineage machinery are absent:
a verified packet proves seller signed opaque bytes, not settlement truth.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Flat BindingClaim + packet verifier | No extension/body types |
| Vectors | **Uncited in capability:** 12 `brc198-*` compiled cases covenant/lookup valid, cross-kind/wrong-seller/tamper, recovery exact/floor/overflow, binding coherent + buyer/duty/satoshis mismatches (`verified_lch.mjs:286-298`, Node primitives) | Recorded, not re-run here |
| General proof | Cited laws are **generic pre-LCH records** (`acquisition_evidence_valid`/`content_acquisition_consistent` hash32/content_id only, `LAWS.bend:10673-10683` via `licensed_content:105-127`) — **no law exercises 198 packet fns**, no quantified 198 law | Citation defect |
| Kernel | No gate re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `198/…` ("acquisition records + content-ID binding
license↔evidence", `delivered-bounded`; assumption discovery/broadcast host)
cites only 4 generic laws, zero fixtures — repoint to packet lanes or
downgrade claim to generic records (which are pre-LCH, see 0170 doc §5 traps).

## 5. Gaps, divergences, and adapter-delegated parts

1. **Acquisition system absent** (main bound, §2): JCS body construction, CBOR Offer/License/Request + E/C/S/P critical extensions, byte-stable persistence, typed evidence validation, purchaseEvidence/lineage + 197 execution, 195/196 transports, settlement semantics, playback binding.
2. **Citation defect** (§4) — fix before citing packet slice.
3. Host: private-overlay discovery, payment broadcast (assumption), issuer verification pipeline (§77), storage/reissue.

## 6. Verdict

**Bounded partial with evidence-citation defect.** §786–850 packet/
recovery/binding slice is real BRC-198 code (not 170) fixture-backed by
12 cases, but capability cites only generic-record laws never touching
it. Full acquisition — extensions/standing-offer/byte-stable/evidence/
covenant-lineage/settlement-semantics/playback — absent or adapter-resident.
`delivered-bounded` defensible only for packet slice; repoint citations.

## 7. Suggested follow-ups (separate tasks, not done here)

- Rebind clause 198 to brc198-* fixtures (or downgrade to generic records).
- Type CovenantSettlement bodies + §77 issuer verification composition.
