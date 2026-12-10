# BRC-216: Dead-Man Timed Reveal of a Sealed Secret — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/apps/0216.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `692eba1acc88b71e28ce4baf61da31894bde2848d4f222075b1da8fe83f1c091`)
- **Normative dependencies read:** GF(2⁸) Shamir (absent core, §2),
  BRC-42 fuse derivation, RFC6979 signing (both adapter).
- **Bend modules reviewed:** `pkgs/protocols/timed_reveal.bend`
  (`check_heartbeat :720`, `judge_fuse :797`,
  `authorize_release :958` — verified; full module read per research).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**bounded-delivered wire/fuse/release admission; GF-Shamir core + arming/publication adapter — NOT conformant dead-man switch**).

## 1. What the BRC requires

Roles owner/holder/reader/wallet same verdict (33); timing social: any m
holders disclose anytime, owner MUST choose m/holders presenting this
(74); m=1 owner-controlled only SHOULD log ack (76). Shamir GF(2⁸)/0x11b
1≤m≤n≤32 share x‖y 33B reconstruct x=0; reconstruction no integrity —
auth via key_commitment+Merkle (84–86). 32-leaf tree shuffled+random,
TKDM2 leaf/node domains, 5-sibling/160B path (90–102);
`key_commitment=SHA256("TKDM2/key"‖root‖data_key‖SHA256(sealed_pointer))`
(106–110). Pointer 512B zero-padded AES-256-GCM SHA256("TKDM2/pointer"‖
data_key) AD pointer-ad 540B total carries neither m/n (116–135). Watch
80B v2 holder learns only F,P,k+schedule (139–145). Fuse tweak exactly
SHA256("TKDM2/fuse"‖P‖u16le(j)) reject 0/≥order; RFC6979 MUST NOT randomized
(149–160). Arming/rejection: sole envelope root, length consistency, k fuse
outputs derived scripts ≥1000 sat distinct 1≤k≤1000, doc_vouts 1..24,
token≤300, cutoffs<5·10⁸ (191–199); owner creation clauses (184–189).
Owner: block changes gated CONFIRM_DEPTH=3 (207); re-encoding detected
spending F block-verified stale re-detect (209); coin segregation every
selection path (211). Firing only SPENT block-proven OR UNSPENT own PoW tip
≥cutoff+TIP_AHEAD6 AND ≥MIN_SOURCES2 independent archival complete to
≥cutoff+6; else UNKNOWN MUST NOT fire raise explicitly (215–226). Release
872B bundle 137B header zero-pad MUST relauth SHA256("TKDM2/relauth"‖root‖
key_commitment) master p (232–251); holder RECORDED/SENT/RELEASED apart,
never published pre-SENT, serialise+pin funding (255–261). Reader group exact
header, both Merkle+commitment auth, anchor envelope root==header + arming
paying fuse_script(P,0), relauth under P bound arming, never height/header
elect, root ≥2 commitments DISPUTED (267–280). Caps MAX_RELEASES64/
SWITCHES200 saturation reported ranking advisory unless block-proven (284–294);
metadata bounds per-output skip (298–306); strict JSON (310); wallet MUST
refuse TKSH2/TKSHREG1 first-push (314–316). R1–R30 (320–351).

## 2. Bend implementation map

Self-scope caller supplies block/archive/provisioning (`timed_reveal.bend:8-10`).

| Requirement | Bend disposition | Notes |
|---|---|---|
| Constants/owner clauses | CONFIRM3/TIP6/ceiling5·10⁸ (`:231-238`); creation clauses (`:327-337`) | Exact |
| Pointer/watch/sealed codecs | Pointer validate/encode/decode 512B v2 token≤300 zero-pad (`:380-501`); watch 80B v2 (`:533-588`); sealed 32/32/540 (`:594-609`) | Wire exact |
| Pointer open | Committed recompute→AES-GCM pointer/pointer-ad (`:625-647`); unknown framing Unsupported local (`:657-662`) | Real crypto |
| Heartbeat | v1 seq FFFFFFFE strictly-before-cutoff depth≥3 `check_heartbeat :720` (verified) (`:706-721`) | ✓ |
| Fuse judging | `judge_fuse :797` (verified): pending→Unknown, block-proven+depth→Spent, no-spend→Unspent only tip-floor+quorum distinct sources cursor∈[floor,tip] (`:739-798`) | Quorum logic exact |
| Header/path/relauth | 137B codec sig1..72 zero-pad (`:800-844`); leaf/node fold 5lvl idx<32 share33/path160 (`:866-885`); relauth digest+DER (`:896-906`); `authorize_release :958` (verified) spent→Invalid unknown→Untrusted unspent→sealed+header+path+sig+provisioned (`:922-970`) | Admission real |
| **GF(2⁸) Shamir split/reconstruct** | **Absent proven:** no Shamir/GF/interpolation/Lagrange/0x11b in module (full read) | **Cryptographic core missing** (ledger adapter `:26,40`) |
| Fuse derivation/RFC6979 signing | Absent adapter (ledger `:26-27`) | Holder provisioning supplied |
| Arming tx/F-spend verification/segregation/PoW-source validation | Absent (ledger `:28-29`); publication port stub (`:972-976`) | On-chain duties host-side |
| Bundle framing/states/discovery/ranking/metadata/JSON/marker-refusal | Absent (ledger `:30-33`); snapshot interop unverified unavailable framing (`:41`) | Reader discovery missing |

Holder admission receives already-formed shares/claims (`:856-857`).

## 3. Correctness argument

Admission equalities hold: pointer GCM+commitment recomputation, heartbeat
depth/sequence/cutoff conjunction, fuse quorum (tip+≥2 independent complete
sources — distinct IDs, cursor bounds), Merkle path fold, relauth signature,
provisioned-hash binding — spent/unknown correctly refuse regardless claims
(quantified laws). Dead-man security core (threshold reconstruction
unforgeability, fuse-key derivation secrecy, on-chain arming evidence) is
entirely supplied assertions: Bend accepts holder-provisioned shares whose
provenance it cannot check.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed sealed/watch/header/fuse records | No share/arming types |
| Vectors | Compiled holder-release (§§vectors2–4 Node SHA256) + pointer-opening (Node/OpenSSL GCM) suites, altered-expectation control — **fixtures_cited:[]** in capabilities (uncited) | Recorded, not re-run here |
| General proof | Closed codec laws (`LAWS.bend:10260-10339` "closed timed-reveal vectors") + 2 quantified: release_spent ∀sealed/header/claims, unknown-framing ∀record/key (`:10341-10384`) | Basis of quantified:true flag |
| Kernel | `kernel_refs:0` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `216/…` ("wire/fuse/release contract with 30 laws +
compiled suite; watchtower liveness + chain publication host adapters",
`delivered-bounded`) accurate. Bind compiled suites under clause (currently uncited).

## 5. Gaps, divergences, and adapter-delegated parts

1. **GF-Shamir absent** (main finding, §2): generation + reconstruction + per-share verification reader duties.
2. **On-chain absent:** fuse derivation/RFC6979 signing, arming tx, F-spend block verification, segregation, PoW/source independence validation, unservable recovery.
3. **Reader discovery absent:** bundle framing, RECORDED/SENT/RELEASED lifecycle, marker/discovery/ranking/metadata/JSON/refusal.
4. Host: holder provisioning, archival sources, chain tip, publication.

## 6. Verdict

**Bounded-delivered, not conformant.** Wire codecs, heartbeat/fuse quorum,
and holder admission (path+relaunch+provisioning) genuinely implemented;
cryptographic core making it a dead-man switch (GF Shamir gen/reconstruct),
fuse derivation/signing, arming/publication, discovery/display adapter
obligations. `fully_conformant:false` accurate.

## 7. Suggested follow-ups (separate tasks, not done here)

- Implement GF(2⁸) Shamir split/reconstruct + fuse derivation behind ports with spec vectors.
- Bind holder_release/pointer_opening suites under clause 216.
