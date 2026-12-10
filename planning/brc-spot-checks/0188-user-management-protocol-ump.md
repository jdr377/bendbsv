# BRC-188: User Management Protocol (UMP) — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/wallet/0188.md` (865 lines)
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `3626408a6c286cb8c9c4aee963c0f54fa458a6bfb5acb3015e26f780b2483896`)
- **Normative dependencies read:** BRC-140/154/157 recovery adjacency
  (docs 0140/0154/0157), BRC-52 token-key derivations pattern.
- **Bend modules reviewed:** descriptor slice of
  `pkgs/protocols/vaults.bend` (no standalone UMP module; header `:7-19`).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**delivered-bounded descriptor verifier only — comparatively strong; recovery/lifecycle/overlay/local formats absent**).

## 1. What the BRC requires

Recoverable account = spendable on-chain descriptor with encrypted root
keys, discovery hashes, recovery factors; any two of P/password/R recover,
factor changes spend-replace preserving A/V (7,9,39). Keys/salts 32B,
`H_P=SHA256(P), H_R=SHA256(R)` raw; roots nonzero<n (45–60). Envelope
AES-256-GCM no AAD fresh 32B IV tag16 `IV‖ct‖tag`, 32B→80B, auth fail no
partial/replacement (64–72). Token key from A `[2,"admin user management
token"]` key1 self; K_wrap from V `[2,"admin key wrapping"]` self-ECDH
x-coord — explicitly not V/SHA256(V)/hash(x) (76–101). KDF legacy MUST
PBKDF2-HMAC-SHA512 7777 iters 32B both layouts, absence selects it no
silent fallback (145–153); V3 `03‖alg‖params`, Argon2id defaults
{7,131072KiB,1,32} hashLen must32, PBKDF2-v3 always32, no JSON reserialize
pre-sig, bound work pre-KDF (iter≤20/mem≤262144/lanes≤16/PBKDF≤10⁷/JSON≤1024),
unknown≠legacy fallback (159–183); alg change needs plaintext+fresh salt+
one successor (187–189). Descriptor F0–F10 fixed order, F0/F6/F7 32B
others 80 canonical; compat reader MAY left-pad 1–32B privileged F4/F5,
writers must not (197–213); layouts 11/12, +profiles 12/13, v3 14/15,
v3+profiles 15/16, `03` at field 11/12 binary, profiles omitted-or-envelope
(219–228). Script lock-before-data `PUSH33 OP_CHECKSIG PUSH(F0)…PUSH(sig)
OP_2DROP…[OP_DROP]`, field sig DER by token key over SHA256(concat) verified
same-script key, minimal pushes, whole-script/count/drop checks, 16,777,216B
ceiling (234–252); writers 1-sat output (256–260). Lifecycle: creation
resolve H_P first (fail≠empty), fresh R/S/A/V, tm_users publish, commit on
known success (266–273); 3 factor pairs recover A/V hashes+GCM+token-match
(277–285); R+password w/o old-WAB auth (291–299); updates consume exact
current outpoint one successor same tx no LWW (311–315). Profiles default
zero-ID A/V direct, XOR pads, JSON ≤1000 unique, field E(A,JSON) (338–373).
Overlay tm_users/ls_users reservations/timeouts/selection continuity
(379–521); §12 local formats Toolbox-only (523–563); §13 vectors (567–818).

## 2. Bend implementation map

| Requirement | Bend disposition (`vaults.bend`) | Notes |
|---|---|---|
| Layout/counts/marker | `DescriptorLayout` (`:56-60`), counts 12/13/15/16 (`:276-296`), positions (`:298-307`), widths F0/6/7=32 others 80 (`:309-320`), profiles nonempty-if-present (`:322-327`) | Enumeration exact |
| Authenticated verifier | `verify_account_descriptor` (`:492-493`): strict parse PUSH33+CHECKSIG (`:479-487`), exact drops (`:345-351`), counts, first-11 widths (`:358-465`), aggregate 16,777,216B budget (`:443-454`), DER ECDSA SHA256(concat) script key (`:447`), layout/KDF classification (`:417-425`) | **Real strong verifier** |
| V3 KDF bounds | Alg names, Argon2id iter/mem/lanes/mem≥8·lanes/hashLen32, PBKDF iter≤10⁷ hashLen≤64, 1024B JSON bound (`:374-415`) | **Bounds only:** no PBKDF2/Argon2id execution |
| Factor recovery (pairs, F1–F10 decrypt, A/V/K_wrap derivation) | **Absent:** no GCM/XOR/derivation wired to descriptor | Core UMP missing |
| Creation/updates/continuity/WAB/profiles-decrypt | Absent (ledger GAPs) | Lifecycle host-side |
| tm_users/ls_users, §12 local formats | GAP (ledger `:62-67`) | Overlay/store duties |
| Compat left-pad reader | Deliberately unpinned (ledger `:158-161`) | Local decision recorded |

## 3. Correctness argument

Descriptor verification equalities are exact and comparatively complete:
whole-script structure, drop accounting, width/count/layout agreement,
aggregate budget, same-key signature over canonical concat, KDF-metadata
work bounds — published §13.4 script lengths/hashes + mutations pinned
by independent Node framing suite. Recovery correctness (factor pairs →
same A/V, K_wrap x-coord discipline, legacy-vs-v3 selection without
fallback) is unverifiable in Bend: no decryption/derivation code exists
on this path.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed layouts + verifier errors | No recovery/lifecycle types |
| Vectors | Synthetic descriptor lanes + compiled published-vector suite (Node frames scripts, checks §13.4 lengths/SHA256 pre-call, mutated/wrong-key/sighash/push-drop/order/short/empty-profile/KDF negatives) | Recorded, not re-run here |
| General proof | Only 3 closed descriptor laws (width/counts `LAWS.bend:8816-8829` "closed-vector" header); no quantified UMP law | Weak proof tier vs strong fixtures |
| Kernel | No gate re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `188/…` ("core 11/12 fields, v3 marker 11/12,
widths pinned", `delivered-bounded`; assumption pure field-sig verifier,
recovery/continuity/creation wallet orchestration) accurate — verifier
stronger than clause wording, recovery correctly excluded.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Recovery/lifecycle absent** (main bound, §2): factor decrypt, KDF execution, profiles, creation, spend-continuity successors, WAB flows.
2. Host: tm_users reservations/selection/continuity, ls_users queries, §12 local import, password prompt/entropy.
3. Compat pad-reader deliberately unpinned (§2).

## 6. Verdict

**Delivered-bounded accurate only at descriptor-verifier scope.** Verifier
real/strong (full script+sig+KDF bounds, published-vector compiled suite),
whole-UMP conformance — recovery, updates, overlays, local formats — not
implemented. Do not cite as UMP recovery support.

## 7. Suggested follow-ups (separate tasks, not done here)

- Add factor-recovery composition (GCM open + KDF execute + pair recovery) on verifier substrate with §13 vectors.
- Bind descriptor laws beyond 3 closed pins (quantified width/layout law).
