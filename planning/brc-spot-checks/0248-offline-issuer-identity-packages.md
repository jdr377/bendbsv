# BRC-248: Offline Issuer Identity Packages — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/peer-to-peer/0248.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `a1d8eacf081ec2dffa97629b694f3d7c59651cf5b17bc89b0fa5c3556024c8d6`)
- **Normative dependencies read:** BRC-169 §4.1 handle certs (binding
  helper scope), BRC-247 BAP attribution (link chain port §5).
- **Bend modules reviewed:** package section of
  `pkgs/protocols/identity_discovery.bend`
  (`brc248_package_decision :1571`, `brc248_image_decision :1496` —
  verified; header `:73-103`).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**delivered-bounded envelope/bounds only; no label resolution, cert trust, or BAP linkage**).

## 1. What the BRC requires

Package v:2 identityKey certificates[], images[{url,contentType,bytesB64}],
optional bap{bapId,beefB64}; only v+identityKey required; serialized
≤163,840B; ≤8 certs ≤2 images (46–58). v:1 MAY as bap member of validly
linked identity otherwise MUST ignore (60). Certs MUST verify certifier sig,
subject==package identityKey, decrypt revealed fields, handle certs per
169§4.1 with reader-held certifier key MUST NOT trust in-package key, show
certifier beside label (64–71). Revocation unprovable from package; SHOULD
check if reachable MUST drop revoked; without source MAY show label MUST NOT
value-move (73). Name/image extraction table; name 1–80 no controls no
lead/trail ws; email/phone MUST NOT shown as names (77–82). Images MUST NOT
fetch http(s); UHRP hash==SHA256(decoded); contentType webp/png/jpeg 1–65536B;
MAY data: within limits (86–90). Label order trusted handle > trusted other >
linked BAP > self-published > fingerprint; package order MUST NOT decide;
provenance shown (96–104). BAP dual SIGMA identity BRC77 + BAP BSM same vin
reject -1 both verify signer active mined height; unlink either; latest wins
same-height pair cancels (108–120). BEEF link/records/ALIAS/B-file/unlink/
revocation merkle paths; reader MUST check every root vs headers pre-store
MUST NOT store unchecked (122). BAP chain ≥64 follows first-on-chain
revocation verdicts unknown/revoked/active/retired only active counts (145–167).
AIP recovery/address exactly two protocols (138–143). ALIAS ranking desc≤280
image b:// §3 limits (171–181). Store once/identity MUST NOT copy into
remittance/Atomic; merge receipt; backup/eviction (183–189). Delivery MAY ≤2
in JSON meta.identities priority Atomic/provenance first; MUST NOT gate ingest/
payment/ack store chat/Atomic (193–202). Wallet bap tags/CI ci-matching ID from
script MUST NOT list collectables (206–217).

## 2. Bend implementation map

Header scope v2-only bounds + image hash equality + label rule; IS-NOT BAP
chain port, provenance/label-choice caller shapes-only (`:73-103`).

| Requirement | Bend disposition | Notes |
|---|---|---|
| Package bounds | `brc248_package_decision :1571` (verified): v=="2" (v1 rejected — stricter than MAY-use-as-bap 60), identity 66hex, cert≤8/img≤2/ser≤163840 as **caller-supplied U32 counts** (`:1543-1575`) | Adapter must count actual bytes — counts attested not computed |
| Images | `brc248_image_decision :1496` (verified): type∈webp/png/jpeg, 1..65536, sha==uhrp hex64 (`:1470-1500`); images≤2 (`:1526-1534`) | Hash equality real; fetch/data: extraction host-side |
| Label shape | `label_ok/decision` 1..80 no controls no lead/trail JSON-ws (`:1611-1624`) | **No email/phone ban, no precedence/provenance** (§96–104 absent) |
| Cert loop (sig/subject/decrypt/certifier-held) | **Not composed:** helpers verify_discovery_certificate + verify_image_sha256 exist (`:1636-1653`) but package decision takes counts only; 169 binding rules2–4 only | Trust loop missing |
| Revocation/BAP §§5–7 (dual-SIGMA/AIP/chain/verdicts/ALIAS) | **Absent port** (`:1685-1686` Unavailable); image/revocation ports Unavailable (`:1670-1686`) | Linkage unimplemented |
| SPV merkle-before-store, store/merge/eviction, meta delivery, basket rules | Absent host duties | Lifecycle missing |
| Image decode/render | Absent IS-NOT (`:87-88`) | Presentation host-side |

## 3. Correctness argument

Bounds arithmetic exact as predicates over supplied counts/lengths and
byte arrays (type/size/hash equality). Package *semantics* — counting
actual certs/bytes, certifier trust from reader-held keys, revocation
freshness, label precedence, BAP linkage — are caller assertions: a
Bend-ok counts triple is consistent with oversized/unsigned/mixed packages.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed package/image/label decisions | No cert/BAP/store types |
| Vectors | package ok/overflow/image-overflow/size/keyshape, image types/hash, images 0/2/3, label ok/lead-ws/newline/81 lanes — synthetic hashes/keys oracle (generator `:40-48`) | Recorded, not re-run here |
| General proof | Closed package/image/label/revocation-port laws (`LAWS.bend:9496-9596` "no universal claim") | Single-input pins |
| Kernel | No gate re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `248/…` ("package and image record bounds",
`delivered-bounded`; assumption trust/retrieval adapters) accurate.
Cite bounds lanes only.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Resolution/trust/linkage absent** (main bound, §2): JSON/b64/BEEF parsing + actual counting, cert sig/keyring/subject + pinned-certifier trust, revocation source, UHRP extraction, label precedence/provenance + email/phone ban, BAP dual-SIGMA/chain/verdicts/ALIAS, SPV-before-store, store/merge/backup/eviction, meta delivery, basket rules.
2. v1 stricter (§2) — label local.
3. Host: clocks/heights/headers, image rendering, wallet storage/UI.

## 6. Verdict

**Delivered-bounded envelope/bounds contract only. No offline label
resolution, certificate trust, or BAP linkage implemented.** Assumption
"Trust and retrieval are adapters" is operative claim. Cite bounds only.

## 7. Suggested follow-ups (separate tasks, not done here)

- Compose package decision with real cert verification loop + actual byte counting in adapter parser.
- Implement BAP §§5–7 chain verifier if linkage required (major scoped work).
