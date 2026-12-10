# BRC-88: Overlay Services Synchronization Architecture (SHIP/SLAP) — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/overlays/0088.md`
  (126 lines, SHIP/SLAP only; pinned SHA-256 in
  `planning/brc-coverage.json`:
  `3f86208842a2cc4ca6c30c9ef4e11fc06da278e012118413024cc649bf11f880`)
- **Normative dependencies read:** BRC-87 (name grammar, companion doc),
  BRC-136 (TBA/BASM/TAC pure core in same module).
- **Bend modules reviewed:** signed admission in
  `overlay_adverts.bend:807-976`, structural tokens + TBA in
  `overlay_sync.bend:260-912`.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**partial: signed admission
  real; architecture/hosting/resolver absent; spec profile unverifiable publicly**).

## 1. What the BRC requires

Architecture (26–68): every node runs SHIP TMs + SLAP LSs aligned with
actual config (51); hosts copies of both overlays; any node may submit
advertisements to another if it knows its base URL; nodes submit their
own to stay current (55–58); Engine propagates per SHIP, updates LSs,
delegates admission to TMs, returns per-topic admittance (62–68).
Current-implementation notes (30–38): SHIP via BEEF `POST /submit`,
SLAP resolution on `ls_*` names, `tm_` topic expectation, output-list
responses, caching/stale-while-revalidate/backoff; resolvers query
parallel trackers + cache competent hosts (72–75); broadcasters reject
non-`tm_`, use `ls_ship {topics:[…]}`, HTTPS in production (localhost
preset), success iff ≥1 responsive host acks every topic (79–83).
Tokens: PushDrop fields `SHIP|SLAP ‖ identity ‖ baseURL ‖ name`,
locked `[2,"Service Host Interconnect"/"Service Lookup Availability"]`
keyID `1` counterparty **`self`** (91–111). Admission: verify identity↔
signing-key link, identifier, locking key, signature (115–120).

## 2. Bend implementation map

**Signed admission** (`overlay_adverts.bend:807-976`, real crypto):
tag/identity/url/name exact checks, full BRC-87 names, URL grammar
(≤4096, scheme http only under caller local preset, `@#?\` forbidden),
`sec_compressed_ok` identity+locking keys, derived-lock equality,
DER ECDSA over `SHA256(tag‖identity‖url‖name)`, ambiguous-split
rejection, satoshi>0 + script≤8192 caps (local policy).
**Profile split (load-bearing):** `Brc88OwnedSelf` (spec `self` profile,
needs owner priv *inside* verifier) and `SdkAnyone` (anyone/unit-key +
SDK key-first layout) verify; **`Brc88Public` always fails**
`UnsupportedPublicSelfLink` (quantified law `LAWS.bend:5634-5637`) —
spec-profile public verification does not exist. No auto-selection:
caller picks profile explicitly. Signature preimage/layout is
SDK-derived convention (spec pins only "verify locking key and
signature"), incl. ambiguous-partition hardening beyond spec.

**Structural layer** (`overlay_sync.bend:550-664`): tagless/signatureless
`ShipToken`/`SlapToken` records with prefix-only name checks, length-only
identity (no 02/03/curve), hardcoded localhost URL prefixes — strictly
weaker than signed lane (same value can pass here, fail there).
`AdvertiserState` node-local, no encoder/admission path.

**Architecture/hosting:** absent — no creation/revocation/submission,
no alignment/hosting/propagation, no SLAP resolver/cache/backoff, no
broadcaster ack semantics; adverts reachability/trust ports unavailable.
Downstream `live_services` consumes *supplied* outputs via
`admit_discovery_output`, not a resolver.

**Adjacent BRC-136 TBA pure core** (same module, not BRC-88): binary +
JSON TBA codec, BASM construction (order-preserving), anchored
`verify_tba` (root/count/block-hash binding, PoW), TAC chain, pure
`reconcile_tba` difference step. Only TIP_ANCHOR messages typed;
HEIGHT_RANGE/ADMITTED_LIST records and exchange driver absent
(`reconcile_availability = SyncUnavailable`). Header claim "six
messages typed" overstates code.

## 3. Correctness argument

Signed admission soundness: parsed PushDrop (either layout by profile)
→ field/URL/name validation → derived locking-key equality → ECDSA over
exact concatenated fields → satoshi/script caps. Tamper/profile/keyID/
ambiguous-split negatives are lane-pinned against independent generator.
But the *spec* profile (`self`) cannot be publicly verified by design in
this code (`Brc88Public` unsupported) — public verifiability exists only
under SDK-anyone substitution. Architecture-level duties (alignment,
hosting, propagation, resolver/broadcaster) have no code to argue about.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed tokens/state; closed admission errors | Structural lane weaker than signed lane (two strengths) |
| Vectors | Signed discovery 27 cases (SDK-signed, owner-signed, public-self-unavailable, wrong-profile/key-id/owner, ambiguous re-split, zero/malformed sats, nonminimal lock) + structural 28-lane contract suite + BASM lanes (`verified_discovery.mjs:46-72`, `verified_basm.mjs:86-125`) | Token payloads harness-assembled; no live submission/propagation/resolution lanes |
| General proof | Closed: prefix/URL/order/port laws; quantified: public-self unsupported ∀, BASM missing-proof ∀, JSON wire-limit ∀ (`LAWS.bend:5585-5659`) | No quantified signed-admission theorem |
| Kernel | Reflexivity proofs; not re-run in this review | Inspection-level verdict only |

Repo cross-check (**clause defects**): `88/overlay-sync-ship-slap-and-tba`
merges BRC-136 TBA into BRC-88 (TBA fixtures' oracles are BRC-136) and
cites **none** of the signed-discovery evidence — neither the strongest
SHIP/SLAP lanes nor laws. Text ("validates prefixes, endpoints, TBA
roundtrip, size limits") describes the weak structural lane. Split the
clause: 88 = signed admission; 136 = TBA core (see queue).

## 5. Gaps, divergences, and adapter-delegated parts

1. **Spec-profile public verification missing** (main structural gap):
   `self`-locked tokens verifiable only with owner priv in-verifier;
   public path exists only via SDK-anyone substitution (different profile).
2. **Architecture absent:** creation/revocation/submission, alignment,
   hosting/propagation, SLAP resolver (+cache/backoff), broadcaster
   ack rule, Engine delegation — all host.
3. **Two strictness levels** for names/URLs/identity (§2): structural lane
   prefix/length-only vs signed lane full checks.
4. **Preimage/layout SDK-derived**, not pinned by BRC-88 text; ambiguous-
   split rejection + caps are local hardening.
5. **TBA exchange driver missing** (BRC-136 scope): 4 of 6 messages
   untyped, no search/fetch/recompute loop; header overstates typing.
6. **Clause misattribution** (§4): split 88/136 evidence; cite signed lanes under 88.

## 6. Verdict

**Partial / delivered-bounded only as a contract boundary.** Substantiated:
signed SHIP/SLAP admission under owner-self + explicit SDK-anyone
profiles (tamper/profile/URL/name negatives), structural token shapes,
and the BRC-136 TBA/BASM/TAC pure core. Not delivered: spec-profile public
verification, creation/revocation/submission, alignment/hosting/
propagation, resolver/cache/backoff, broadcaster semantics, TBA exchange
driver. The recorded status is accurate only under its host-adapter
assumption; the clause's merging of BRC-136 into BRC-88 should be split.

## 7. Suggested follow-ups (separate tasks, not done here)

- Split clause 88 (signed admission evidence) from BRC-136 (TBA lanes/laws).
- Unify structural lane on full BRC-87/SEC checks (one strength).
- If public verification of `self` tokens is required, design it explicitly
  (spec-as-written needs owner-key derivation — document the SDK-anyone profile as the public path).
