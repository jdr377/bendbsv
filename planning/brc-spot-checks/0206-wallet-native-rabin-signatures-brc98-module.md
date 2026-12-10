# BRC-206: Wallet-Native Rabin Signatures as a BRC-98 Module — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/wallet/0206.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `1c276cdc5aa306e7c1ccda30e7303698bae3877eb7d80a0d0aeeaeef499387f6`.
  Vectors via @bsv/sdk + independent impl + Script-VM, 352.)
- **Normative dependencies read:** BRC-42/43 seed derivation, BRC-98
  module bypass (permissions solely module-responsible, 289–292),
  BRC-100 encrypt carrier (only carrier, 50).
- **Bend modules reviewed:** public verifier `pkgs/crypto/rabin.bend`
  (`parse_key_result :307`, `parse_sign_result :376` — verified) +
  request/routing in `pkgs/protocols/wallet_math.bend`
  (`route_rabin :805` — verified). Neither in `library.bend`.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**bounded split: grammar/routing + public transcript verifier real vs published vectors; keygen/signing wallet core absent behind port**).

## 1. What the BRC requires

Scheme `rabin` only via BRC-100 `encrypt`; every other `p rabin` method
MUST reject incl decrypt/getPublicKey/createSignature/HMAC/linkage (50);
result ordinary `{ciphertext}` (214–218). Grammar
`p rabin <op> <bits> <logicalID>`, op key|sign, bits 2048/3072/4096
(55–62); keyID/cp/privileged stay BRC-100 fields (84); cp default self,
self|anyone|pubkey allowed (86); key plaintext MUST empty (88). Logical
lowercase/digits/single-spaces 5–272 not ending ` protocol` (94–97);
envelope ≤290 (101); keyID 1–800 UTF-8 bytes counted by module (103).
Seed BRC-42/43 `[s,"p rabin "+L]` keyID K cp C, seed=d 32B BE (115–127);
op/bits NOT in derivation (129); seed private-derived only, never
BRC-2/HMAC/ECDH-shared (131); d HKDF IKM only never secp/returned (133).
Keygen HKDF-SHA256 salt `p rabin v1` info `p rabin v1 <bits>` OKM k/4 split
Xp|Xq (142–148); candidate `x OR 2^(k-1) OR 2^(k-2) OR 3` (153–156);
prime iff no divisor <2¹⁶ AND Miller-Rabin first-32-prime-bases exact
(160–163); search x,x+4 fail ≥2^k (165); MUST fail p=q or |p−q|≤2^(k−100)
(169); n=pq exactly b bits p≡q≡3 mod4 (171–173). Signing h=LE256(SHA256(M))
(180–183); smallest u∈[0,65535] t=(h−u)mod n QR both primes Euler,
principal CRT sig padding=u (187–191); fail no u (193); deterministic exact
MUST NOT n−sig/other roots/larger padding (195); hash-then-sign only (197).
Verify `(sig²+padding)mod n==LE256(SHA256(M))` unreduced RHS (204–208);
**no verify op**, reject op≠key|sign (210). Encoding 2B LE len + minimal
nonneg Script number (220–223); key one field n total b/8+3 (225–231);
sign sig+padding sig b/8|b/8+1 (233–240); minimal-push placement (242);
padding table (248–259); fixed/BE prohibited equal ints identical (261);
msg ≤1MiB MUST accept empty valid (265). Privileged reason 5–50 explicit
auth even L0, same-tuple derivation, fail-closed unavailable, no retention
(275–281); ordinary≠privileged keys (283). Permissions module-sole,
L0 no prompt L1 scoped originator+logical+root L2 +cp, grants non-satisfying
(289–292); seekPermission:false MUST fail no prompt (300–301); **key material
MUST NOT derive before authorization** (305). Scheduling MUST NOT block UI
(worker/≤10ms), bounded queue join same-key busy≠denial, rate-limit cache-miss
post-auth pre-derivation, bounded cache full-identity cleared lock/dispose
never persistent plaintext (313–319). Baskets/labels `p rabin` MUST reject
create/sign/list/relinquish never passthrough (325). Cp pubkey 33B/66hex
02|03 x<p pre-reduce on-curve finite (329). Errors fail w/o deriving listed
cases, distinct busy/rate, MUST NOT reveal cached existence (333–348).
Vectors K1 seed/OKM/pq/n, K2 3072, K3 cp separation, S1–S7, R rejects
(356–553).

## 2. Bend implementation map

| Requirement | Bend disposition | Notes |
|---|---|---|
| Grammar/routing | `wallet_math.bend`: bits/op checks (`:221-228`), logical grammar 272 (`:518-553`), key-empty/sign≤1MiB via Rabin.message_length (`:499-506`), privileged reason 5–50 (`:489-490`), label discipline (`:563-594`), encrypt-only carrier (`:692-693`), envelope≤290 parse `route_rabin :805` (verified), reserved-tag predicate (`:462-512`) | Request boundary real |
| Public verification | `rabin.bend` verifier-only header (`:6-8`): widths, field framing+minimal Script-number parse (`:239-308`), `parse_sign_result :376` (verified), 1MiB cap, SHA256, residue square-add-mod (`:160-451`), sig<n, padding<65536 (`:453-477`); n shape only n≡1 mod4+width/topbit (`:171-199`) | Transcript verify vs published vectors; **short-sig reject:** minimal field <b/8 ⇒ Unsupported ShortSignatureEncoding (`:335-356`, ledger AMBIGUITY `:83` vs spec b/8|b/8+1) |
| Keygen/signing core | **Absent GAP:** HKDF/seed expansion/trial/Miller-Rabin/prime-search/CRT/signing zero code (ledger `wallet-math.md:13-14,30`); `rabin_arithmetic_availability=Unavailable` (`wallet_math:288-290`); route forwards only on host Available (`:744-749`); field_len prefix only value backend-produced (`:295-301`) | Wallet-native core missing |
| Seed derivation for rabin | Absent (BRC-42 path at `:892-898` is BRC-229 ECPM) | §115-133 unimplemented |
| Permissions/scheduling/cache/basket middleware | Predicate/routing only (`:597-600`); prompts/queues/rate-limit/cache host duties | Module behavior host-side |
| Public verifier limits | Accepts any in-range root (ledger `:81-82`) — cannot evidence deterministic MUST choices (195) | By-design verifier weakness |

## 3. Correctness argument

Verification equation implementation is correct: LE256 hash unreduced
RHS, residue+padding mod n, sig<n + padding bounds, minimal-number field
parsing — published K1/S1–S7 transcripts + negatives (changed msg/key/sig/
padding, padding table, 1MiB) oracle-verified independently (CPython).
Generation correctness (deterministic prime search, p≡q≡3, |p−q| bound,
principal-root minimal-padding signing, seed hygiene, pre-auth no-derive)
has no code to argue — signer port correctly typed unavailable.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed request/routing + verifier records | No keygen/sign types |
| Vectors | Request lanes (grammar/privileged/reserved/unavailable) + **published-vector verifier suite S1–S7 + OpenSSL 4096 transcript + short-sig lane**, independent CPython oracle, altered-S1 control wired in verify.ps1 | Verification only; K-gen/S-sign generation unexercised |
| General proof | Closed bits/logical/privileged/route laws (`LAWS.bend:8483-8499,11087-11097`); quantified narrow key-length/width/msg-cap (`:11067-11083`); no soundness/keygen ∀ | Gate pockets |
| Kernel | `kernel_refs:0` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: clauses `206/cl-206-grammar` + `cl-206-encoding-permission`
(`delivered-bounded`; assumptions arithmetic NOT present/adapter-bound,
value-bytes DEPENDENCY, basket ADAPTER, whole-standard NOT claimed)
accurate — but **neither cites Rabin public-vector suite** (bindings lag
verifier). Rebind.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Wallet-native core absent** (main finding, §2): BRC-42 seed, HKDF, prime search/MR exact test, CRT principal signing, privileged-root selection, prompts/grants, scheduling/rate/cache, basket middleware wiring.
2. Short-sig encoding rejection vs spec widths (§2) — resolve AMBIGUITY (accept b/8-minimal or pin stricter local).
3. No verify op by spec design (210) — verifier is library surface only, never wallet method.
4. Host: worker threading, cache custody, permission UI.

## 6. Verdict

**Bounded split delivered: request grammar + routing + public transcript
verifier (published S1–S7/K ciphertexts verify); wallet-native keygen
and signing NOT implemented.** Clauses accurate for signing half but
under-cite verifier suite. Cite verification lanes only; never signing conformance.

## 7. Suggested follow-ups (separate tasks, not done here)

- Bind rabin public_vectors lanes under clause 206; resolve short-sig AMBIGUITY.
- Implement HKDF+prime-search+CRT signing behind existing port with K1–K3 generation vectors.
