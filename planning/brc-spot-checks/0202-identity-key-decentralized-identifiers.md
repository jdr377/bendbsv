# BRC-202: Identity-Key Decentralized Identifiers (did:key) — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/peer-to-peer/0202.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `cf87965a04061f486e299577af514650107d02893f6bd8878933f9d2974b0a45`)
- **Normative dependencies read:** BRC-52 (issuer DID use in verification,
  101–103), secp256k1 point validation (existing `Sec` substrate).
- **Bend modules reviewed:** structural check in
  `pkgs/protocols/identity_discovery.bend`
  (`brc202_did_key_decision :1269` — verified). Generic Base58Check in
  hd/inscriptions fenced (checksum ≠ base58btc, §2).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**partial: identifier shape only; derivation/resolution — the BRC core — absent**).

## 1. What the BRC requires

Encoder MUST decode exactly 33B, prefix 02/03, validate point, reject
malformed/off-curve/infinity; priv/child/address substitutes forbidden
(42). Encoding fixed `e701‖P` base58btc `did:key:z…`, exactly 3 colon
components, no vendor/network/serial substitution (48–57). Decoder MUST
require exact `did:key:z`, canonical base58btc, exactly 35 decoded bytes
starting `e701`, validate remaining 33B as P, re-encode reproduce input;
whitespace/percent/padding/paths/queries/fragments invalid (59).
Resolver MUST construct exact DID document (specimen 65–83), MUST NOT
insert identity attributes (87). `resolve()` MUST return
`{didResolutionMetadata:{},didDocument,didDocumentMetadata:{}}`;
invalid→invalidDid, unsupported→methodNotSupported; no network/invented
metadata (91–93); representation/dereferencing rules (95–97). Encoding
does not prove key control; BRC-52 verification MUST decode issuer DID +
derived-key verify not root (101–103); no rotation/recovery/deactivation
(111). Generator vector `P=0279be66…→D=did:key:zQ3shVc2…` (121–126);
impl MUST declare roles (128).

## 2. Bend implementation map

Only structural check exists; header self-limits (`identity_discovery.bend:54-60,1230-1236,86-91`).

| Requirement | Bend disposition | Notes |
|---|---|---|
| Prefix/alphabet/length shape | `brc202_did_key_decision :1269` (verified): exact `did:key:z`, 48 body chars, base58 alphabet excl 0/I/O/l (`:1239-1274`); error/tag (`:122-164`) | Shape only |
| Base58btc decode / `e701` check | **Absent:** no decoder; generic Base58Check (checksum) in hd/inscriptions unwired + wrong variant | Multicodec unenforced |
| Point validation (02/03, on-curve, ∞) | **Absent in DID path** (structural check cannot detect) | §42/59 unmet |
| Re-encode round-trip (canonicality) | Absent | Non-canonical spellings undetectable |
| DID document / resolve / dereference | **Absent:** `did_decode_availability=Unavailable` (`:1673-1674`) | Core unimplemented |
| Examples tests 3–7 | Unexercised (wrong-multicodec/off-curve undetectable) | Fixture gap |

## 3. Correctness argument

Shape predicate (method prefix, length, alphabet class) is correct as
far as it goes. Every semantic invariant — 35-byte decode, multicodec
prefix, point validity, canonical re-encoding, document construction,
error taxonomy — is ported out, so accepted strings are consistent with
arbitrary garbage payloads of the right length/alphabet.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed decision/errors | No decoded-key/document types |
| Vectors | 6 lanes (generator-ok/wrong-method/zero-alphabet/fragment/short/prefix-case), runner→decision only; capability cites 2 | Structural negatives only |
| General proof | 3 closed laws generator/web-reject/alphabet (`LAWS.bend:9496-9554` "no universal claim") | Single-input pins |
| Kernel | No clause binds kernel; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `202/…` ("did:key method and identifier shape",
`delivered-bounded`; assumption "No DID retrieval claim") accurate.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Core absent** (main finding, §2): encoder P→D, base58btc decode, multicodec/point/re-encode checks, DID document, resolve/dereference, BRC-103 control proof, continuity.
2. Host: JSON document emission, representation negotiation, BRC-52 issuer-DID verification composition.
3. Trap: Base58Check ≠ base58btc — never cite hd/inscription lanes.

## 6. Verdict

**Partial (bounded shape check only).** Status accurate for identifier
*shape*; derivation and resolution — the BRC's core — absent. Cite shape
lanes only; spec generator vector is fixture-level (accepted string),
not derivation proof.

## 7. Suggested follow-ups (separate tasks, not done here)

- Implement base58btc decode/encode + e701/point/re-encode pipeline reusing Sec validation; construct specimen document + resolve() taxonomy with §Examples tests 1–7.
