# BRC-255: Bitcoin Native Tokens (BNT) — Compact Format — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/tokens/0255.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `d14065c0896ee34569aca96184eaec88cf9de9e76265b753841d07b8323a4b7b`. Draft
  registry rows referencing it live in modules.bend constants.)
- **Normative dependencies read:** BRC-251 definition (doc 0251 — duties),
  BRC-252 short proofs (step fallback), BRC-207 wallet module (absent).
- **Bend modules reviewed:** codec `pkgs/protocols/native_assets.bend`
  (`asset_id_derive :669` verified), walk
  `native_assets_validate.bend` (`validate_bnt_proof_package :1716` verified).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**PARTIAL strongest of trio: compact codec exact + real bnt-walk; capability scoped to framing under-cites walk, payload/filing/access/delivery adapter-side**).

## 1. What the BRC requires

Asset id deploy txid internal‖1B index HASH160 (47). Marker 62 6e 74 (55);
forms deploy `<marker><supply><payload>OP_2DROP OP_DROP<clause>`, held
`<marker‖id><amount>OP_2DROP<clause>`, authority OP_0, capped OP_0<units>
<members>OP_2DROP OP_2DROP (58–61); units positive members≥0 (64); pushes
exactly 3 deploy/23 held, supply positive (66); clause exactly
`<holder key>OP_CHECKSIG` canonical re-encode else not holding (68–76).
Deploy id=own outpoint (80), DAG-CBOR payload v/mode/kind/iss/m/auth/max/
size/sym/dec/icon/ctype/c/col/hdl/crit (84–100); item⇒supply1 no
dec/auth/max/size (102); max/size need auth supply≤max (103); no URL (104);
mode MUST "open" else refuse (105); asset only issuer-signed (107), issuer
input ALL|FORKID BRC-42 `[2,"bnt issuer"]` keyID1 anyone (113–115).
§4 closure exact conservation (deploy input counts supply), minting ≤1
authority in/out, item total exactly1 no conjuring (121–125); capped
units=before+(written−spent) members=before+m within max/size written
authority exact totals (139). Collections (143–145). §6 package {v1,
subject, txs[0]=subject EF, deploys[]} (151–155); EF script/sats checked
vs parent (157). §7 walk stop only signed deploy or accepted 252 step never
mined/indexer/signature; credit only validated (161–167); finality mined+SPV
(171). Holder keys BRC-42 `[2,"bnt holder"]` (175), remittance delivery
(177–183), filing tags/bntft/bntnft (187–191), app scopes refuse others
(195–208). Spec test is SDK script not Bend (251–253).

## 2. Bend implementation map

| Requirement | Bend disposition | Notes |
|---|---|---|
| Codec forms/markers/clause | Header forms (`native_assets:26-35`); types Deploy/Held/Authority/CappedAuthority (`:101-105`); `asset_id_derive :669` (verified); `asset_output_check` (`:1842`); `proof_package_check` v1/32B (`:1725-1728`) | Frame-exact; **no sig verify, no DAG-CBOR/EF decode, no walk/conservation in codec** (`:50-58`) |
| Walk/conservation/caps (real) | Validator `bnt-walk-v1` EF lineage→signed deploy real Script/ECDSA parent binding 128-bit conservation cap enforcement (`native_assets_validate:34-41`); `validate_bnt_proof_package :1716` (verified); capabilities inventory (`:110-117`); deploy policy caller-supplied (`:119-128`) | Strongest slice; payload semantics via policy input not parsed table |
| Deploy signed/genesis | Validator deploy check (per 251 doc) | Issuer derivation external inputs |
| DAG-CBOR payload table/mode/crit/col | **Opaque** (`native_assets:52`) — fields undecoded | §84–107 unchecked in Bend layers |
| Holder derivation/remittance/filing/access/delivery (§§8–10) | Absent host duties (ledger `:97-102`, G2–G6 `:191-203`) | Wallet layer missing (207 absent) |
| Collections membership beyond shape | Walk/dependency items (ledger `:99,166-169`) | Partial |

## 3. Correctness argument

Codec equalities exact: HASH160 id derivation (3 pinned constants),
marker-first classification, push-width/supply gates, canonical clause
re-encode comparison, package v1/subject shape. Walk equalities (EF
lineage, deploy signature, parent-claim binding, 128-bit conservation,
cap totals) are real where invoked with supplied DeployPolicy — payload
*meaning* (mode/crit/col/auth windows) enters only as caller policy,
so deploy-acceptance semantics are composition-dependent.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed codec/package/walk records | No payload/filing types |
| Vectors | Codec lanes id pins ×3/held/bad-marker + walk lanes valid-2hop/capped-mint (28/28 codec, 40/40 validator recorded w/ negative control) | Recorded, not re-run here |
| General proof | Closed codec pins (`LAWS.bend:6578-6614` "no universal claim") + quantified deploy-version-reject, walk-rejects-IPT, classify-slot (`:15056-15232`) + closed 128-bit boundaries | Quantified pockets exist uncited in flag |
| Kernel | `quantified:false` recorded despite quantified laws (bindings cite closed only); not re-run here | Inspection-level verdict only |

Repo cross-check: clause `255/…` ("packages v=1 subject 32B structurally
validated; three HASH160 pins; authorization witness never proof",
`delivered-bounded`; assumption sig/SP1 ports) accurate for framing but
**under-cites validator walk** that exists in code. Refresh binding.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Payload/wallet layers absent** (main bound, §2): DAG-CBOR semantics, holder derivation/remittance, filing tags/CI, app-access scopes, delivery (78/246/BEEF), collections membership enforcement beyond walk inputs.
2. DeployPolicy caller-supplied (§2) — mode/crit/col/ext enforcement composition host-side.
3. Host: EF package assembly, chain/SPV views, mint/sign/broadcast, custody.

## 6. Verdict

**PARTIAL (delivered-bounded) — strongest of trio.** Compact codec
implemented/pinned exactly and bnt-walk-v1 adds real Script/ECDSA lineage/
conservation/caps; capability claim scoped to structural framing under-cites
walk. Payload/filing/access/delivery adapter-side. Cite codec pins +
walk lanes separately.

## 7. Suggested follow-ups (separate tasks, not done here)

- Rebind clause 255 to validator quantified laws + walk lanes; fix quantified flag.
- Decode DAG-CBOR deploy payload in adapter/wallet layer (207-blocked).
