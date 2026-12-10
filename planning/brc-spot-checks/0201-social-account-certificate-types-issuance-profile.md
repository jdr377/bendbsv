# BRC-201: Social Account Certificate Types and Issuance Profile — Spot Check (Fence)

- **BRC text:** `ReferenceRepos/BRCs/peer-to-peer/0201.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `96a42dd43d08bfd3d1f3e343f43abfe0dd98dee54c6fad9d8c0bbc937695bbe3`)
- **Normative dependencies read:** BRC-52 generic substrate (real),
  BRC-100 acquisition flow, BRC-200 sibling fence (shared exclusion).
- **Bend modules reviewed:** generic fields in `certificates.bend`
  (type/serial/field framing per research). Social types **not** in
  `identity_discovery.bend` (68/169/202/247/248 only — trap §5).
  Type-ID grep in `pkgs/`: **no matches** (verified this review).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**FENCE: generic BRC-52 substrate real; social profile itself unimplemented, capability binds wrong-BRC vectors**).

## 1. What the BRC requires

Profile for three types, roles issuer/acquisition/verifier MUST identify
(22); exact b64 type IDs Email `exOl3KM0…`, X `vdDWvftf1H+5…`, Discord
`2TgqRC35B1ze…` MUST use; exact field sets {email}, {userName,profilePhoto}
(37–43); names case-sensitive plaintext UTF-8 (45); profilePhoto MUST
absolute HTTPS URL no credentials, MUST NOT fabricate image (52–54);
issuer MUST sign exactly field set, values preserved, no additions
(56–58). Claim historical access observation only: no time/expiry/account
ID (64), no one-human-one-key (66), presenter control separate (68).
Issuer MUST authenticate subject + fresh bound evidence (mailbox challenge;
authenticated provider response) (76–80), MUST decrypt+validate exact
plaintext reject missing/extra/mismatch (84–88), MUST NOT require
publication/unrelated evidence (92–96). Acquisition BRC-100 validate
subject/issuer/sig/fields/keyring/revocation, revelation separate choice
(100–104); verifier MUST reject spent non-sentinel, MUST NOT treat sentinel
current-valid (124–130); telephone disabled outside profile (146);
conformance table+statements incl "parsing/display alone ≠ conformance" (172).

## 2. Bend implementation map

Module fence: 200/201 adapter/profile obligations not code
(`certificates.bend:57-58` per research).

| Requirement | Bend disposition | Notes |
|---|---|---|
| Exact type IDs (Email/X/Discord) | **Absent:** zero grep hits for IDs/profilePhoto in pkgs/ | Profile core missing |
| Exact field sets/case/UTF-8 | Generic only: field-name UTF-8 1..50B, framing, dup reject, 32B type/serial (`certificates:157-479,718-731`) | Substrate real, sets unchecked |
| profilePhoto HTTPS rule | **Absent** | Pure-checkable gap |
| Issuer auth/evidence/decrypt-exact | Absent (generic reveal machinery is 52/53 substrate) | Issuance host-side |
| Verifier sentinel/no-inference rules | Generic sentinel predicates (52 adjacency) | No social semantics |

## 3. Correctness argument

Generic framing predicates (widths, dup rejection, UTF-8 names) are
sound BRC-52 substrate. Profile invariants — exact IDs, exact sets,
HTTPS-photo, observation-only claim limits, sentinel-not-current for
social types — have no representation: Bend accepts any generic field
set under any 32B type, including non-social wrong-set certs.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Generic field/type records | No social-profile types |
| Vectors | field-entry 50B-ok/51B-reject, duplicate-field-reject — oracles cite **BRC-52**, none cite 201 IDs/sets | Wrong-BRC binding |
| General proof | Closed generic field/type laws (`LAWS.bend:5244-5270`) | Substrate pins |
| Kernel | No gate re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `201/…` ("UTF-8 names/lengths, dup reject,
type/serial widths", `delivered-bounded`; assumption OAuth/platform host)
binds BRC-52 vectors to 201 clause — accurate only as substrate claim.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Profile checker absent** (main finding, §2): exact-ID recognition, per-type field sets, HTTPS-photo validation are pure-checkable and owed if clause retained.
2. Host: OAuth/challenge evidence, provider responses, BRC-100 acquisition, publication UI.
3. Traps: identity_discovery (169 handles) ≠ social certs; generic 52 lanes ≠ 201.

## 6. Verdict

**FENCE: generic BRC-52 substrate real; BRC-201 social profile itself
unimplemented.** Capability binds 52 vectors to 201 clause. Name exact-ID/
field-set/HTTPS checker as implementable gap; promote to full only if built.

## 7. Suggested follow-ups (separate tasks, not done here)

- Implement social-profile checker (IDs + sets + photo URL) reusing generic framing; rebind clause with 201-oracle lanes.
