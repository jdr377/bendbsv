# BRC-369: Keyed Content and Conditional Key Release — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/peer-to-peer/0369.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `7035390188284e46f1e34c36a6e818881642e093291566605e7c830d1717a962`)
- **Normative dependencies read:** BRC-170 CEK grants (adjacent segmented
  GCM — distinct domains/objects, fence §5), BRC-78 release wrapping,
  BRC-42 derivation, BRC-26 hosting.
- **Bend modules reviewed:** keyed-content section of
  `pkgs/protocols/messages.bend` (domains `:436-531`, split `:873-918`,
  ordered verify `:920-959`, descriptor/release `:961-1070` per research).
  **Not** licensed_content.bend (170/190/198 home).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**delivered-bounded real crypto slice with quantified derivation laws — strongest of five; canonicalization/hosting/release transport adapter-side**).

## 1. What the BRC requires

k fresh uniform [1,n−1] never derived identity/content; symmetric
SHA256("metanet keyed content symmetric v1"‖k); MUST NOT derive from
commitment K (109–113). Commitment exactly one digest
SHA256("metanet keyed content commitment v1"‖k) default or point K=k·G
(MUST split SHOULD NOT otherwise); domains differ; verify pre-decrypt
(119–125). Segmentation IV=4B salt‖BE64(i) fresh salt per-segment 16B tag
(139–144); descriptor MUST ciphertext SHA256+length (149–153). Availability
pre-payment live advertisement+responding host else indeterminate not
failure (159–163). Descriptor RFC8785 canonical sig-removed SHA256=content
id verified vs author resolution (232–235). Release releaser MUST evaluate
condition itself MUST NOT accept assertion MUST reject unknown content id;
wraps k BRC-78/42 protocol `keyed content release` keyID
SHA256(contentId‖epochBE4) (263–285). Three checks in order ciphertext hash→
commitment→GCM tags (289–295). Delegation cert release scope revocation
unspent (322–325); additive m-of-m split per-share points (341–347);
payees sum 10000bps client MUST verify own payment (360–363); gate epochs
rotate lapse-independent previous chain (388–396).

## 2. Bend implementation map

| Requirement | Bend disposition (`messages.bend`) | Notes |
|---|---|---|
| Domains/keys/commitments | Domain strings/key/commitment types (`:436-531`): symmetric SHA256(domain‖k), digest commitment default, point shape-only (on-curve delegated `:527-531`) | Derivation exact; point validation external |
| Segmentation/IV/keyID | KeyID/IV constructions (`:470-496`); descriptor sig check (`:961-984`) | ✓ |
| Split verification | Additive m-of-m share-point verification (`:873-918`) | Real |
| **Ordered verification** | `verify_and_decrypt_keyed_segment :920-959` (verified by research): hash→commitment→tag order enforced (`:954-958`) | Spec order 289–295 exact |
| Release envelope | Open/verify slice (`:986-1068`); payee division bps (`:1070+`) | Sum-to-10000 arithmetic |
| RFC8785 canonicalization | **Port:** content-id hashes caller-supplied canonical bytes (`:462-468`) | Canonicalizer host-side |
| Hosting/availability/indeterminate | Absent (BRC-26 hosting, live advertisement host duties) | §159–163 external |
| Condition evaluation (payment watch / 190 gate), cert revocation checks composition, epoch rotation ops, transport, storage | Absent adapters (capability assumption) | Releaser duties host-side |
| Reader/publisher/releaser conformance levels (:562-568) | Not claimed as levels | Scope explicit |

Fence: licensed_content CEK grants (170) share segmented-GCM vocabulary
only — different domains/objects, never cross-credit.

## 3. Correctness argument

Derivation equalities are quantified-proven: symmetric key ∀key, release
keyID derivation, split-sum rejection empty, content-id nonbyte rejection
— the batch's only derivation-level ∀ laws besides 221. Ordered-check
composition (hash before commitment before tag) prevents oracle-style
short-circuit leaks in verified segment open. Point-commitment on-curve
and canonical-descriptor binding remain caller-supplied facts.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed key/commitment/segment/release records | No hosting/condition types |
| Vectors | Cited content-id + payees-total×3 lanes (messages fixtures); Appendix-A SDK-oracle vectors **not claimed** in clause | Recorded, not re-run here |
| General proof | **Quantified:** symmetric-key derivation ∀key, release keyID, empty-split ∀pts/agg, content-id nonbyte ∀x (`LAWS.bend:5229-5237,13891-13911`) | Derivation tier strong |
| Kernel | No gate re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `369/keyed-content-and-conditional-release-validation`
(`delivered-bounded`; assumption hosting/payment-triggered release transport
adapters) accurate. Bind Appendix-A vectors if claimed later.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Canonicalization/hosting/release ecosystem absent** (main bound, §2): RFC8785 port, JSON descriptor parsing, BRC-26 hosting + availability probing, BRC-169 identity/delegation/messagebox, condition evaluation (payment/gate), epoch rotation operations, transport/storage.
2. Point commitment on-curve delegated (§2).
3. Host: releaser condition watching, payee payment verification UX, key custody/erasure for k/L equivalents.

## 6. Verdict

**Delivered-bounded, real crypto slice.** Derivation/commitment/ordered-
check/split logic genuinely implemented with quantified laws — strongest
Bend evidence of the five — but reader/publisher/releaser conformance levels
not claimed; transport/hosting/condition evaluation remain open adapters.

## 7. Suggested follow-ups (separate tasks, not done here)

- Bind Appendix-A vectors under clause 369; implement RFC8785 canonicalizer adapter-side.
