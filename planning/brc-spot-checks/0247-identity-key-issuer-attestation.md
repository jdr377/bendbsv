# BRC-247: Identity-Key Issuer Attestation — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/peer-to-peer/0247.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `428352c9bcb5cddd83896b6d95a18f0e0d5878438aa0dd3bcc2e0a30e8d17fd0`)
- **Normative dependencies read:** BRC-77 signatures, BRC-42 derivation,
  BRC-162 stamp output deploy binding, BRC-248 BAP link (attribution).
- **Bend modules reviewed:** stamp section of
  `pkgs/protocols/identity_discovery.bend`
  (`brc247_stamp_decision :1337`, `brc247_deploy_stamp_decision :1368`
  per research; header `:61-72`).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**delivered-bounded structural tape-shape only; issuer attribution crypto uncomposed/absent — acceptance proves shapes, not issuer**).

## 1. What the BRC requires

Stamp SIGMA tape algorithm BRC77, BRC-77 sig issuer identity addressed
anyone; verifiers MUST take issuer from signature; SIGMA address MUST be
that key's address (29–32). BRC-77 signs BRC-42 child `[2,"message
signing"]` fresh keyID anyone; identity priv never on-chain signs (32).
Writers MUST BRC77; verifier MAY legacy BSM only if signing address ==
MAP-tape issuer address, MUST NOT BSM with no MAP issuer (33). vin ASCII
decimal real input index verifiers MUST reject -1; signed msg
sha256(inputHash‖dataHash) specified hashes (35–38). Issuer sig first
SIGMA tape (40). Layouts 1Sat end inscription; 162 separate stamp output;
JSON deploy end deploy output (44–48). Optional MAP tape 1Sat/JSON, if
present issuer MUST equal signature key (66). 162 stamp: 0sat no token
prefix MUST MAP issuer tape deploy=SHA256(output0 locking script); verifier
MUST hash equality + output0 is 162 deploy; MUST NOT two stamp outputs (86).
MAP keys MUST NOT repeat; script MUST NOT two issuer tapes; mined tape w/o
valid SIGMA asserts nothing (88–90). Wallet MUST NOT sign before funding
outpoint known; stamp complete before input signing; 162 via BRC-100 vin
input itself randomizeOutputs:false (94–96). 163 stamped deploy satisfies;
issuer:<pubkeyHex> tag MUST identity key (100). Deploy MUST NOT name BRC in
req (104). Legacy AIP -1 MAY shown unbound claim MUST NOT stamp (108).
BAP stamps attributable only via 248 link signer active mined height; writers
MUST NOT BAP-sign new (112). Stamp optional unsigned MUST NOT carry tape/
stamp output/tag/CI issuer; wallet warn; receivers accept unknown (120–125).
Held attribution requires 150 (1Sat) or 176 (token) proof to stamped origin;
indexer answer only unproven (131–138).

## 2. Bend implementation map

Header: MAP constant, SET unique ≤64, issuer 66hex, alg exactly BRC77
(BSM out of scope), address 1..64 printable no base58check decode, sig
1..1024 hex bytes, canonical vin (-1 impossible), deploy==caller SHA256(out0)
hash computation port; NOT sig create/verify, derivation, SHA256 in boundary,
network/storage/clock (`identity_discovery:61-91` per research).

| Requirement | Bend disposition | Notes |
|---|---|---|
| Stamp decision chain | `brc247_stamp_decision :1337` (verified): MAP const `1PuQa7K62MiK…`→alg BRC77→address shape→sig state→vin decimal→issuer shape (`:1291-1335`) | Caller strings only |
| Deploy binding | `brc247_deploy_stamp_decision`: deploy==caller-supplied SHA256(out0) both 64-lowerhex (`:1342-1374`) | Hash compute port; output0-is-162 unchecked here |
| MAP keys dup | `brc247_map_keys_decision` dup check ≤64 (`:1423-1430`) — **not composed** into stamp decision | Adapter must invoke separately |
| Script/tape parse + layouts (1Sat end / 162 separate 0sat single / JSON end) | **Absent:** no tape parser, placement/single-stamp checks in decision | §44–90 unenforced |
| BRC-77 sign/verify + input/data hash reconstruction + address↔issuer equality | **Absent in stamp path:** generic cert/output helpers exist uncomposed (`:1636-1653` per research); decision takes caller strings | Attribution crypto missing |
| Legacy BSM MAY path | Rejected outright (stricter than MAY 33) | Local strictness |
| Signing-order/funding, 163 tag, req prohibition, AIP/BAP legacy, unsigned rules, 150/176 held binding | Absent host duties | Wallet/attribution composition missing |

## 3. Correctness argument

Field-shape equalities exact (constants, charset/width gates, vin decimal
canonicality excluding -1 by construction, deploy hash string equality).
Issuer attribution — the spec's purpose — is unproven: any well-shaped
strings pass with no key/address/signature relationship checked, and
MAP-uniqueness gate not even composed. Acceptance must never be quoted
as "stamped by X".

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed stamp/deploy/map decisions | No tape/sig types |
| Vectors | stamp ok/vin-1/BSM/MAP-proto/empty-sig/issuer-shape, deploy ok/mismatch/shape, mapkeys ok/dup lanes; **synthetic** hashes + opaque 72B DER-shaped sig (generator `:19-48`), no real BRC-77/SIGMA vector | Recorded, not re-run here |
| General proof | Closed stamp/deploy/mapkeys laws (`LAWS.bend:9496-9575` "no universal claim") | Single-input pins |
| Kernel | No gate re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `247/…` ("stamp fields and deployment hash binding",
`delivered-bounded`; assumption signer verification separate) accurate —
assumption is the gap. Cite shape lanes only.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Attribution crypto absent** (main finding, §2): tape parsing/layouts, BRC-42/77 sign+verify, hash reconstruction, address equality, BSM MAY path (stricter reject), AIP/BAP legacy, signing-order rules, unsigned UI, 150/176 held binding.
2. Composition: wire map-keys + sig verify + deploy-output0-162 check into one stamp entrypoint.
3. Host: wallet signing order, funding-outpoint knowledge, indexer answers unproven discipline.

## 6. Verdict

**Delivered-bounded structural tape-shape contract only.** Bend acceptance
proves field shapes, not issuer attribution — consistent with capability
assumption. Never cite stamp-ok lane as issuer proof.

## 7. Suggested follow-ups (separate tasks, not done here)

- Compose stamp decision with map-keys + real BRC-77 verification + tape parser; add real SIGMA vector lane.
