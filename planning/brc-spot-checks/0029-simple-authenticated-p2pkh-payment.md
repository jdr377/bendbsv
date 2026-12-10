# BRC-29: Simple Authenticated BSV P2PKH Payment Protocol — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/payments/0029.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `8339e10622f1529d9215e6af85dcd2babd29784f4fcdfc46578c8fc3fa17cf6b`)
- **Normative dependencies read:** BRC-42 (`key-derivation/0042.md`),
  BRC-43 (`key-derivation/0043.md`), BRC-44 (`key-derivation/0044.md`),
  BRC-16 (`scripts/0016.md`); ts-stack `BasicBRC29.ts` (recipient flow,
  `forSelf: true` at line 348) as interoperability reference only.
- **Bend modules reviewed:** `pkgs/crypto/brc42_limb.bend`,
  `pkgs/crypto/brc43_contract.bend`, `pkgs/crypto/scalar256.bend`,
  `pkgs/crypto/secp256k1_limb.bend`, `pkgs/crypto/public_key.bend`,
  `pkgs/crypto/hmac.bend`, `pkgs/primitives/hash.bend`,
  `pkgs/script/templates.bend`, `pkgs/wallet/actions100.bend`,
  `pkgs/wallet/interface100.bend`, `pkgs/protocols/private_remittance.bend`,
  `pkgs/protocols/key_protocols.bend`, `pkgs/protocols/auth.bend`
  (secondary helper only).
- **Review date / mode:** 2026-12-09; inspection only. No code changed and
  no test gate was re-run for this review; fixture claims below refer to
  the retained fixture records in the repo.
- **Status:** spot-checked with findings (evidence-tier limits, §5).

## 1. What the BRC requires (mathematics / wire rules)

BRC-29 adds almost no new mathematics. It pins one BRC-43 invoice format
and one P2PKH construction on top of BRC-42:

- **Invoice** (0029.md lines 36–45):
  `I = UTF8("2-3241645161d8-<derivationPrefix> <derivationSuffix>")` —
  security level `2`, magic protocol `3241645161d8`, keyID
  `"<prefix> <suffix>"`. The tuple `[2, "3241645161d8"]` and the keyID must
  remain unchanged (lines 49–52). Prefix is payment-wide; suffix is
  per-output and must be unique/unlinkable for ordinary payments (lines
  29–30), with one explicit exception: BRC-197's fixed
  `brc197`/`authority`/`anyone` profile (line 32).
- **Sender derivation** (lines 69–73; BRC-42 lines 41–48). With sender
  master scalar `a`, recipient master scalar `b`, `A = aG`, `B = bG` on
  secp256k1:
  ```
  S        = a·B = abG                                (ECDH shared point)
  t        = BE(HMAC-SHA256(SEC(S), UTF8(I)))         (big-endian scalar)
  childPub = B + t·G
  script   = OP_DUP OP_HASH160 HASH160(childPub) OP_EQUALVERIFY OP_CHECKSIG
  ```
- **Recipient derivation** (BRC-42 lines 50–55): `S' = b·A = abG = S`, same
  `t`, then `childPriv = (b + t) mod n`. Correctness is the identity
  `(b+t)G = B + tG`: the recipient's child key **is** the sender's derived
  public key, so only the recipient can spend the output.
- **Recipient validation** (0029.md lines 145–149): recompute the derived
  pubkey from sender identity + prefix + suffix and check the output
  script's hash160; also validate the BEEF per wallet policy (BRC-62/95).
- **Access boundary** (0029.md lines 49–60; BRC-44 lines 26–33): for the
  exact normalized name `3241645161d8`, at every security level,
  application signing/encryption/decryption/HMAC/protocol-specific
  linkage MUST be rejected; public derivation and signature verification
  remain available; wallet-internal BRC-100 flows
  (`createAction`/`internalizeAction`/`signAction`) still work. The
  `anyone` counterparty is scalar `1` (pubkey `G`), not the literal string.
- **Envelope (non-mathematical):** transaction bytes as a JSON numeric
  array in PeerPay; base64 only where a higher-level protocol (e.g.
  BRC-105) specifies it; encoding must preserve bytes exactly (lines
  88–122, 185–194). Legacy BRC-8 envelope deprecated (lines 13–17).

## 2. Bend implementation map

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| Invoice bytes `2-3241645161d8-<prefix> <suffix>` | `invoice43_bytes` (`pkgs/crypto/brc43_contract.bend:293-301`); BRC-29 wrappers pin `Level2{}` + `make_protocol_name("3241645161d8")` + `make_key_id(prefix ++ " " ++ suffix)` at `pkgs/wallet/actions100.bend:965-969`, `pkgs/protocols/private_remittance.bend:368-382`, `pkgs/script/templates.bend:459-471` | KeyID used exactly as given, UTF-8, 1–800 bytes (`brc43_contract.bend:250-251`), matching BRC-43 lines 54–57. Protocol name normalized (trim+lowercase) before checks (`:232-236`). |
| ECDH `S = priv·CounterpartyPub` | `brc42_tweak.k.done` (`pkgs/crypto/brc42_limb.bend:92-100`), shared-point handling `:81-90` | Jacobian/`Fe256` arithmetic; affine-normalize then SEC-compress. |
| Scalar multiplication `k·P` | `ScalarMulBits` LSB-first double-and-add, 16×16-bit chunks (`pkgs/crypto/secp256k1_limb.bend:235-284`); generator `G` at `:33-38` | Curve `y² = x³+7` over `Fe256` (field `p`). |
| Tweak `t = BE(HMAC-SHA256(SEC(S), I)) mod n` | `Hmac.hmac_sha256(shared_sec, invoice)` (`pkgs/crypto/hmac.bend:48-51`) at `brc42_limb.bend:78-79`; `digest_to_scalar` big-endian fold (`pkgs/crypto/scalar256.bend:956-964`) | HMAC key is the **SEC-compressed** shared point, per ts-stack `PrivateKey.ts`/`PublicKey.ts` (cited `brc42_limb.bend:14-32`). This is what makes the published BRC-42 vectors pass. |
| Sender `childPub = B + t·G` | `brc42_child_public` (`brc42_limb.bend:158-175`); structured `Public{}` path (`brc43_contract.bend:460-461, 494-497`); direct helper `pkgs/protocols/auth.bend:1358-1363` | Infinity result → `Fail{Internal{}}` (fail-closed). |
| Recipient `childPriv = (b+t) mod n` | `Scalar.add256s` (`scalar256.bend:217-270`); zero-sum rejection (`brc42_limb.bend:119-142`) | `n` at `scalar256.bend:123-125`. |
| Key validation | `secret_from_bytes`: 32 bytes, `1 ≤ d < n` (`scalar256.bend:924-952`); `decode_sec_pubkey`: prefix ∈ {02,03,04}, `x,y < p`, on-curve, parity `y`-recovery (`pkgs/crypto/public_key.bend:22-27, 331-336`); SEC encode `:284-292` | Fail-closed strengthening over spec text; no mathematical divergence. |
| P2PKH script (BRC-16) | `p2pkh_lock_bytes` (`pkgs/script/templates.bend:175`); `HASH160 = RIPEMD160(SHA256(pub))` (`pkgs/primitives/hash.bend:566-567`); duplicate in `private_remittance.bend:353-354` | Exactly 25 bytes `76 a9 14 <20B> 88 ac`. |
| Recipient check | `brc29_verify_script`/`brc29_check_output` (`pkgs/wallet/actions100.bend:944-969`), per-output at `:1012-1013`; SPV gate first via `internalize_action` (`:1106-1107`). Remittance variant: `private_remittance.bend:457-483` | Mismatch → `Fail{Brc29Mismatch{}}`. See §3 for the `forSelf` route. |
| `anyone` = `G` | `one_priv_bytes()` → `pub_from_scalars` = `1·G` (`brc43_contract.bend:400-411`) | `actions100` path always uses `Explicit{sender_pub}` (`:962`), so `anyone` must arrive as compressed `G` bytes. |
| BRC-44 gate | `namespace_permits` (`brc43_contract.bend:426-431, 485-497`); operation classification (`pkgs/protocols/key_protocols.bend:238-255, 198-208`); `admin*` rejected at `brc43_contract.bend:184-186, 200` | Structured `Private{}` on `3241645161d8` → `NotPermitted`, never a fabricated key. Public derivation/signature verification allowed. |

## 3. Correctness argument

The recipient check does **not** recompute the sender's route `B + t·G`.
It uses `derive_public_key_with_target(..., for_self=True)`
(`brc43_contract.bend:514-519`), which internally computes the child
scalar `(b+t) mod n` through the raw-bytes path (the BRC-44 `Private{}`
refusal applies to structured application requests, not wallet-internal
use) and returns only its public image. It then requires byte-equality:

```
expected = 76 a9 14 HASH160((b+t)·G) 88 ac   ==   actual_script
else Fail{Brc29Mismatch{}}
```

Both sides call the same `brc42_tweak` with swapped (priv, pub) roles, so
cross-party agreement reduces to four lemmas: ECDH symmetry
`a·(bG) = b·(aG)`; correctness of `ScalarMulBits`/`Fe256`/`Scalar256`
arithmetic; SEC encode/decode round-trip (parity, field bounds); and
HMAC/SHA-256/RIPEMD-160 correctness. The vectors in §4 exercise all four
jointly on fixed inputs. The derived-scalar path never emits the child
scalar to the caller of the recipient check (`derived_public_sec` maps
`ChildPrivate` to its public image, `brc43_contract.bend:500-509`).

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | `Invoice43{Level2{}, "3241645161d8", "<prefix> <suffix>"}` pinned in every BRC-29 wrapper (§2); BRC-44 `namespace_permits` gate; `WalletPayment` remittance record (`actions100.bend:124-125`, `interface100.bend:252-259`) | Types encode the clause; they do not prove derivation agreement |
| Vectors | `conformance/fixtures/brc43-derive/fixtures.jsonl`: all 10 published BRC-42 vectors (lines 1–10), `agree-explicit`/`agree-self` agreement lanes (11–12, driver `conformance/brc43_derive_driver.mjs:67-89`), `brc29-public-ok`/`brc29-private-notpermitted` (19–20), anyone/self/non-ASCII and fail-closed lanes. `conformance/fixtures/actions100/fixtures.jsonl:22-35`: `internalize-brc29-wallet-payment-ok` + wrong-suffix/wrong-sender `Brc29Mismatch` negatives + SPV negatives, against an independent Python secp256k1/BRC-42 oracle. `conformance/fixtures/payments-swaps-real/fixtures.jsonl:1-4`: `remit-brc29-valid` + wrong-prefix/collision/untrusted-SPV negatives. `conformance/fixtures/crypto/fixtures.jsonl:134-138`: `brc43-brc29-{self,anyone,explicit}-local` with oracle agreement notes | Fixed inputs. The `brc29-*` derive fixtures use level 1 (invoice `1-3241645161d8-1`); they exercise the level-independent BRC-44 gate, while the Level-2 BRC-29 path is covered by the actions100/payments fixtures |
| General proof | Closed laws: invoice bytes (`LAWS.bend:2530-2531`), namespace recognition (`:2461-2462`), P2PKH lock bytes (`:2491-2492`), BRC-42 rejection lanes (`:4247-4268`). Quantified but definitional: `derive_public_key_with_target` wiring (`:11313-11347`); quantified zero-sum rejection (`:11332-11336`) | **No quantified law states ∀ sender/recipient/invoice: `childPub_sender == pub(childPriv_recipient)`.** `scalar256.bend:74-77` itself notes the CIOS invariant is documented, not machine-checked yet |
| Kernel | `PROOF.bend` entries exist for the laws above; `--verdict` was **not re-run in this review** | Inspection-level verdict only |

Repo cross-check: `planning/capability-evidence.json` clause
`29/payment-derivation` is `delivered-bounded` ("binds
derivation-availability evidence only; the BEEF transaction payload path
is BRC 62/95's evidence"). `planning/brc-coverage.json` still lists
BRC-29 as `planned` — a registry lag against that bounded claim.

## 5. Gaps, divergences, and adapter-delegated parts

1. **No general proof of cross-party agreement** (see §4). Conformance of
   `childPub_sender == pub(childPriv_recipient)` for arbitrary keys rests
   on construction + independent-oracle vectors. *Main mathematical gap;
   does not affect the executed paths beyond proof strength.*
2. **Prefix/suffix uniqueness is adapter-delegated.** Entropy generation
   and per-output uniqueness cannot be enforced by pure functions. Core
   derivation accepts any strings with joined keyID 1–800 UTF-8 bytes,
   including embedded spaces (ambiguous split). The BRC-100 interface
   layer requires base64-shaped prefix/suffix (1–512 decoded bytes) and a
   66-hex sender key (`interface100.bend:2229-2232, 941-942`) — stricter
   than BRC-29's exact-text rule, so a mathematically valid non-base64
   prefix is rejected at that layer. The BRC-197 fixed profile is handled
   in the overlay profile, not the core `WalletPayment` path.
3. **Secondary helper diverges for non-ASCII:** `brc29_payment_invoice`
   (`pkgs/protocols/auth.bend:1341-1349`) uses raw code points, not UTF-8.
   Identical for ASCII; the main BRC-29 paths use UTF-8 via `make_key_id`.
4. **Transport envelope is outside the proven core.** JSON numeric-array
   vs base64 rules and the PeerPay envelope live in adapters; pure Bend
   sees `List<U32>` bytes, preserved exactly by construction. No PeerPay
   envelope conformance is claimed by this review.
5. **Not constant-time:** `scalar256.bend:91-93` declares a
   variable-time conformance reference; `ScalarMulBits` skips the group
   addition on zero bits (`secp256k1_limb.bend:227-233`). Mathematical
   conformance only; production signing belongs to a signer adapter.
6. **Toy-module trap:** legacy `pkgs/crypto/brc42.bend` remains in-tree
   (noted at `brc42_limb.bend:62-63`); all reviewed BRC-29 paths use the
   limb backend. Conformance statements here apply to the limb path only.

## 6. Verdict

**Conforms, boundedly.** The full chain — invoice construction →
ECDH/HMAC tweak → sender `B + t·G` / recipient `(b+t) mod n` →
`HASH160` P2PKH script → recipient byte-equality check, with the BRC-44
private-operation refusal and `anyone = G` — is implemented exactly as
BRC-29/BRC-42/BRC-43/BRC-44/BRC-16 specify, with fail-closed
strengthening on invalid scalars/points and degenerate (infinity/zero)
results. The claim rests on the **Contract** and **Vectors** tiers
(published BRC-42 vectors, cross-party agreement lanes, independent-oracle
end-to-end fixtures with negative controls). It is **not** supported by a
general quantified proof of sender/receiver agreement, and envelope,
entropy/uniqueness, and constant-time properties are adapter-delegated.
No broader conformance claim is made.

## 7. Suggested follow-ups (separate tasks, not done here)

- A quantified agreement law:
  `∀ senderPriv recipientPriv invoice(valid): brc42_child_public(senderPriv, pub(recipientPriv), inv) == pub_from_scalars(secret→brc42_child_private(recipientPriv, pub(senderPriv), inv))`
  under the existing scalar/point validity preconditions.
- Decide whether the interface100 base64-shape restriction on
  prefix/suffix is intended policy or an interop divergence to record in
  `planning/requirements/private-remittance.md`.
- Fix or quarantine the `auth.bend` `str_bytes` invoice helper for
  non-ASCII inputs.
