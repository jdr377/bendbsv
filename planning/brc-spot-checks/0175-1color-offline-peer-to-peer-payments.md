# BRC-175: 1Color Offline Peer-to-Peer Payments — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/payments/0175.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `408e27f1f6d422c3f0bb2962e6a6e0b28b02caf57fa112d98bb386b06f57e5a8`)
- **Normative dependencies read:** BRC-162 token rules (doc 0162),
  BRC-207 getPublicKey ownership, BRC-189 trust anchors, BRC-233
  Subject BEEF acceptance, BRC-33 message-box.
- **Bend modules reviewed:** `pkgs/protocols/offline_swaps.bend`
  (`brc175_bundle_decision :1878` — verified). **No library capability**
  (cap 33 covers 161/162/163 only); imported by LAWS/runners only.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**weakest of token group: structural typing slice only; binary codec/walk-back/acceptance absent; header contradicted by own boundary**).

## 1. What the BRC requires

Bundle signed tx + recognition + overlay attestations; payee walks back
to attested/self-verified outputs, trusts only trust-anchor signers
BRC-189 (7–13,89–91). Attestation `1color-admit:v1:<topic>:<txid>:
<outputs>` topic `tm_color_<assetId>`, outputs ascending/unique/nonempty
(62–67); BRC-42 child of identity, protocol `[2,"color admission
attestation"]`, keyID `"1"`, cp anyone, e=SHA256(msg) DER any-S; MUST NOT
verify bare identity key (73–77); overlay signs complete admitted set
only (79–85). Binary bundle `u8ver1‖33B sender‖VarInt outIdx‖str
prefix‖str suffix‖str assetId‖submissions‖attestations‖str note‖bytes
tx`, minimal CompactSize, reject trailing (97–113); valid points,
canonical assetId, unique submissions, attestations unique
`(txid,signer)`, no txid both, BRC-233 Subject BEEF never Atomic, full
bodies+evidence+deploy body (133–142). Walk-back A attested-omitted⇒
refuse, B missing-body (mined≠admitted), K skip non-token inputs;
anchored=attested∨self-verified-to-deploy (148–185). Acceptance 11
steps decode→output/P2PKH→BRC-207 HASH160 ownership→scripts/finality→
SPV held-semantics→162 rules→walk→session→policy→atomic save→ack
(206–219); settlement parents→tip, admission needs anchor attestation,
broadcast only after (225–245); deferred `color_offline` held handling,
sealed session GCM ≤65536B, BRC-33 bindings, sender blinding `A′=A+r·G`
(251–325). Published vectors: blinded derivation, attestation + bare-key
negative, 294B bundle (370–436).

## 2. Bend implementation map

Header claims attestation/bundle profile (`offline_swaps.bend:17-38`,
cites 175/256 at `:10-12` verified) but body admits: "typed-record
boundary, CompactSize binary codec is documented gap" (`:1878-1883`).

| Requirement | Bend disposition | Notes |
|---|---|---|
| Binary bundle codec | **Absent** (own admission); `brc175_bundle_decision :1878` (verified) typed-record boundary only | Header (`:25-33`) contradicted by boundary (`:1880-1882`) |
| Attestation records | Presence/width only (`:1757-1768`); tx nonempty/bounded only (`:1779-1781`) | No canonical checks really enforced |
| Attestation crypto | Helper ECDSA `SHA256(msg)` vs **caller-supplied** signer_pub (`:2077-2080`) | No BRC-42 attester derivation, no trust-anchor (189) check, no bare-key rejection composed; availability flag says Available (`:163-164`) despite presence-only records |
| BEEF acceptance | Generic helper (`:2092-2093`) | Not BRC-233 Subject-BEEF acceptance (never-Atomic rule unenforced) |
| Walk-back A/B/K, anchored, mustSubmit | **Absent** | Core provenance logic missing |
| Acceptance 11 steps, ownership derivation, SPV held, settlement, session/blinding/messagebox | **Absent:** ports unavailable (`:1150-1151,565-566,216-217`) | Protocol host/overlay-side |
| Published vectors (370–436) | **Not fixture-tested:** synthesized sig + placeholder tx bytes in lanes | Strongest evidence available unused |

## 3. Correctness argument

Typed-record boundary validates field presence/order shapes over
caller-supplied structures. Every load-bearing equality — attester
derivation vs bare key, anchor trust, walk-back coverage, ownership
HASH160 binding, subject-BEEF form — is either helper-only against
caller inputs or absent, so a passing decision is consistent with
forged attestations and missing provenance bodies.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed bundle/session records | No binary/walk types |
| Vectors | 32 `brc175-*` lanes (synthesized sig/placeholder tx) + real-sig helper lanes (synthesized keys) | Spec published vectors untested |
| General proof | Closed vectors only (`LAWS.bend:9693-9755` header reiterates codec NOT implemented); no quantified law | Single-input pins |
| Kernel | `kernel_refs:0` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `175/cl-175-bundle` ("attestation order, typed
bundle/session bindings", `delivered-bounded`; assumption binary framing/
sig verification/settlement separate) accurate — capabilities flags
`validated:false, wire_compatible:false` honest. Header binary claim (§2) is the defect.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Protocol absent** (main finding, §2): binary codec, derivation+anchor trust, walk-back, acceptance pipeline, settlement, blinding/session/messagebox.
2. Host/overlay: admission signing, trust-anchor registry (189), broadcast, double-spend attribution, QR/session transport.
3. Header contradiction (§2) — fix claim text.

## 6. Verdict

**Structural typing slice only — weakest of the four (161/162/163/175).**
Not validated, not wire-compatible, not fully conformant. Header binary
claim contradicted by own boundary admission. Cite only as typed-record
validation; test published vectors before any strengthening.

## 7. Suggested follow-ups (separate tasks, not done here)

- Correct header claim; add published-vector lanes (blinded k/HASH160, derived-key attestation, bare-key negative, 294B bundle) once codec lands.
- Implement BRC-42 attester derivation + anchor check in verifier composition.
