# BRC-192: Application Output Knowledge and Source Adapters — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/apps/0192.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `689a3234b30e6595e0818c1cde153ccdc8d52116a6a286350d046cb6022b8cde`)
- **Normative dependencies read:** BRC-77 signed packets, BRC-9/67 SPV
  evidence (verified layer), JCS canonicalization (host duty §2).
- **Bend modules reviewed:** dedicated `pkgs/protocols/output_knowledge.bend`
  (`validate_batch :543`, `apply_group :706`, `commit_mutation :890`,
  `verify_signed_packet :1097`, `verify_output_evidence :1116` — verified).
  Not overlay_sessions/private_overlays.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**PASS-bounded pure batch/commit + verified-evidence boundary; §10 reconciliation + runtime ports absent — header stale vs verifier**).

## 1. What the BRC requires

Representations Hex32/Identity/Bytes/U64/U32, exclusive expiry, closed
recursive JSON, extensions/critical handling (15–17); strings ≤1024B,
network configured not sender-selected, partition MUST NOT come from
remote payload (40). Signed preimage `UTF8("BRC-OUTPUT/1/"+T)‖0x00‖
UTF8(JCS(B))`, digest excludes signature (19–26). Observation kinds
output/spend/withdraw/assessment-invalidated/proposal(-state/-remove)
exact payloads (44–56); dedup `(partition,scope,id)`, identical replay
no-op, different bytes equivocation+quarantine (60); evidence target
MUST locate asserted tx, derive txid, verify index, never last-bundle-tx
(62). Verifier/currentness/projector separation (66–72); spent requires
verified spending tx + selected policy (68). Ports Source.open /
KnowledgeStore.commit-read-watch / Projector.apply / ActionPort.request;
observing MUST NOT auto-sign/pay/broadcast (78–84). Adapters overlay/
wallet/direct/private-state with bounded ingress overflow=`limited`
(88–94); limits/errors (98–100); conformance incl 2 adapters + restart
store (106–108). §8 structural contract (112–196), §9 representation
boundary (200–204), §10 deterministic spend reconciliation first-seen/
readyAt/finality/overrides (208–294).

## 2. Bend implementation map

Header scopes §§2/8 membership/store/projector/currentness, §10 out,
JSON/JCS host, bounds adapter, ports host (`output_knowledge.bend:18-54`
per research — header "does not verify transactions" `:36-38` now stale).

| Requirement | Bend disposition | Notes |
|---|---|---|
| Batch/membership/dedup/expiry | Records (`:169-273`); `validate_batch :543` (verified), `apply_group :706` (verified), snapshot stage/publish (`:730-772`) | §§2/8 core |
| Store commit/replay | `commit_mutation :890` (verified): replay-same/no-op, equivocation paths, generation/sequence gates | Pure commit logic; durable store host |
| Signed packets (verified layer) | `verify_signed_packet :1097` (verified) BRC-77 anyone/role gates + preimage (`:1071-1097`); `evidence_variant_id`, `verify_output_evidence :1116` (verified) SPV outpoint evidence, `inputs_consume_outpoint` | Beyond header claim — real, JCS body host-supplied |
| §10 reconciliation | **Absent:** no readyAt/candidate-order/first-seen code (header exclusion `:39-43`) | Deterministic spend resolution host/other work |
| Ports | Verification Available; storage/network Unavailable; backend `MissingDependency` (`:994-1005`) | Runtime absent |
| Adapters (overlay/wallet/direct/private) | Absent (transports host duties) | §88–94 unimplemented in library |

## 3. Correctness argument

Batch validation, group application ordering, snapshot staging/publish,
and commit replay/equivocation logic are sound pure transitions;
verified-evidence layer correctly binds signed packets + SPV outpoint
evidence (never last-tx shortcut by construction of selection fn).
Currentness/spent claims depend on caller acceptance policy + supplied
views — library proves evidence validity, not currentness by itself.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed §8 records + batch/store/projector transitions | No §10/runtime types |
| Vectors | 36 contract cases (spec-oracle) + independent verified lane 33 cases (BRC-77 signing, §1/§9 packets), harness controls incl anyone-valid | Recorded, not re-run here |
| General proof | Closed batch/scope/dedup/expiry/spent laws (`LAWS.bend:6965-7063` "closed only") + exactly one quantified `empty_inputs_never_consume` ∀txid/vout (`:7067-7070`) | Capabilities `quantified:false` reflects cited binding, law exists uncited |
| Kernel | `kernel_refs:0` recorded (corpus generic); not re-run here | Inspection-level verdict only |

Repo cross-check: clause `192/cl-192-source-generation` (`delivered-bounded`,
cites stale-replay fixture+law only) understates verified lane. Bind
verified cases + quantified law; refresh stale header line.

## 5. Gaps, divergences, and adapter-delegated parts

1. **§10 absent** (main bound, §2): first-seen ordering, readyAt, finality replacement, chain overrides.
2. Host runtime: durable commit/read/watch + restart, clocks/expiry scheduler, JCS/JSON parsing, all four source adapters, acceptance policy.
3. Header stale vs verifier layer (§2) — fix text.

## 6. Verdict

**PASS-bounded for pure batch/membership/store-commit + verified-evidence
boundary; full BRC-192 OPEN** (ports, §10, durable runtime absent).
Strongest overlay-adjacent pure core in batch. Fix header + citations.

## 7. Suggested follow-ups (separate tasks, not done here)

- Bind verified_knowledge lanes + quantified consumption law under clause 192; refresh header.
