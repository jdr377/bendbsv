# BRC-169: Universal Handle Addressing and Resolution for the Metanet — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/peer-to-peer/0169.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `1743697f17f7698e0fd3fcbc8c33383269050b45d811dafe290c9b533538a01e`)
- **Normative dependencies read:** BRC-68 trust anchors, BRC-52 handle↔key
  certs, BRC-88 discovery (SHIP/SLAP index), BRC-174 sibling (doc 0174).
- **Bend modules reviewed:** `pkgs/protocols/identity_discovery.bend`
  (`brc169_handle_decision :979`,
  `brc169_certificate_binding_decision :1178` — verified). **Trap:**
  `resolution.bend` is BRC-26/35/167, not 169.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**delivered-bounded record validators only; resolution/payment/delegation machinery adapter/gap**).

## 1. What the BRC requires

Every identity `@handle@ecosystem`; domain publishes BRC-68 anchor,
BRC-52 attestation, endpoint returning key+cert+messagebox (7–11).
ABNF grammar (51–63); normalize lowercase; no double-assign; dot⇒domain
dotless⇒alias not hostname (65–70); paymail accepted+normalized (71);
bare `@handle`=sender ecosystem (77). Confusable skeleton MUST fold
normative sets, MUST NOT silently substitute (83–85); `+tag` stripped
pre-lookup, preserved in envelope (109–111). Cert table (139–145);
verifier MUST check sig, certifier=manifest key, fields match,
subject=identityKey, revocation unspent (146–152); freshness ≤60s before
value actions (160–165); forwarding verified vs old key, never auto-follow
for value (181–186); key-change warn (192–194); cert custody in wallet,
not summary (221–223). Manifest `metanet.trust/handles`, unsupported
major reject, no-handles unresolvable (237–278). Endpoint 200 fields
incl identityKey/certificate/messagebox/ttl/revoked (286–310); errors
status table, unknown⇒unavailable, never cached-fallback for value
(316–340); cache ≤ttl (344–346). §5.5–5.10 + §§6–10: alias PushDrop order,
bidirectional confirmation, search/reverse probing rules, client algorithm
normalize→manifest→endpoint→cert→key-change, payment resolve-first never
broadcast-by-sender, stale oracle >600s unusable, encrypted envelope,
messagebox scope, toll single-use, delegation caps/chains/display.

## 2. Bend implementation map

| Requirement | Bend disposition (`identity_discovery.bend`) | Notes |
|---|---|---|
| Grammar/skeleton | Records (`:21-36`); `brc169_handle_decision :979` (verified), skeleton `brc169_skeleton` (`:883`) | Normalization/tag-strip ADAPTER per ledger (`:76,85-87`) |
| Response/error shapes | 200-shape + error table records (`:37-46`); resolution decision (`:1036-1044`), error/effective-code (`:1086-1108`) | Shape only, no HTTP |
| Cert binding | Rules 2–4 records (`:47-53`); `brc169_certificate_binding_decision :1178` (verified) equalities | Real sig verifier exists delegating CertificatesReal (`:1636-1637`, Available `:1667`) — newer than header text, uncited in 169 tier |
| Manifest/revocation/freshness | Ports `Unavailable` (`:1664-1671`); handles-object fields unvalidated | ≤60s freshness host/clock duty |
| §§5.5–10 alias/search/reverse/payments/envelope/tolls/delegation | **Absent** (NOT-list `:85-96`: no network/storage/clock/UI); ledger GAP/ADAPTER rows | Majority of spec host-side |
| Resolution.bend trap | BRC-26/35/167 module (`resolution.bend:20`) — naming adjacency only | Never credit |

## 3. Correctness argument

Record validators (grammar/skeleton predicates, response/error shapes,
binding equalities) are sound shape logic, and cert-signature crypto is
real where wired. Resolution *behavior* — manifest fetch, endpoint query,
freshness, forwarding, search discipline, payment/messagebox/delegation —
has no executable form; cache/ttl and never-fallback invariants are
untestable in this layer.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed handle/cert/response/error records | No endpoint/client types |
| Vectors | Cited: handle-fqdn-ok, resolution-ok, cert-subject-mismatch-reject (`identity-discovery/contract_fixtures.jsonl:10,33,47`) | Fixture-tier claim only |
| General proof | Closed laws exist (`LAWS.bend:9508-9545`) but **uncited** by 169 clause | Under-citation defect |
| Kernel | No clause binds kernel; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `169/…` ("handle/resolution/cert-binding records",
`delivered-bounded`; assumption trust/resolution adapters) accurate.
Bind closed laws under clause; cert-sig wiring newer than header/ledger.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Resolution machinery absent** (main bound): manifest/endpoint fetch, cert custody, revocation freshness (clock), forwarding GAP, search/reverse GAP, payments/messagebox/tolls/delegation adapter/gap (ledger `:92-115`).
2. Normalization/tag-strip adapter duties (grammar record ≠ normalizer).
3. Two strictness/header lags: cert-sig Available vs header port text.

## 6. Verdict

**Delivered-bounded — record validators only** (grammar, skeleton,
response/error shapes, binding equalities). Fence vs whole-BRC:
§§3,5.1 handles-object,5.5–5.10,6–10 adapter/gap; network/clock/storage
host duties. Cite fixture tier; bind laws.

## 7. Suggested follow-ups (separate tasks, not done here)

- Cite closed laws under clause 169; refresh header port text for cert-sig availability.
- If resolution required: adapter client implementing §5.7 algorithm with freshness lanes.
