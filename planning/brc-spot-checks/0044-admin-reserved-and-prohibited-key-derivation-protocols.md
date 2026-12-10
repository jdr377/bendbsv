# BRC-44: Admin-Reserved and Prohibited Key Derivation Protocols — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/key-derivation/0044.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `eb3fca69f910d4cdb8bb819a05a40c99a71a2eccd1ce04a7b8c8b49ba013d99e`)
- **Normative dependencies read:** BRC-43 (invoice/normalization),
  BRC-29 (payment namespace semantics).
- **Bend modules reviewed:** `pkgs/crypto/brc43_contract.bend`,
  `pkgs/protocols/key_protocols.bend`, `pkgs/wallet/interface100.bend`
  (dispatch spot-check), `pkgs/wallet/actions100.bend` (wallet-internal
  bypass path).
- **Review date / mode:** 2026-12-09; inspection only. No code changed, no
  gate re-run.
- **Status:** spot-checked with findings (one bypass to keep honest, §5.2).

## 1. What the BRC requires

Two namespace rules (0044.md lines 20–33), both MUST-strength:

1. **Fully internal namespaces:** any protocol ID starting with `admin`
   is reserved regardless of security level; wallets MUST reject
   application requests involving them.
2. **BRC-29 payment namespace:** for the exact normalized name
   `3241645161d8`, at **every** security level, wallets MUST reject
   application **signing, encryption, decryption, HMAC, and
   protocol-specific linkage** requests, and MUST reject root-linkage
   disclosures exposing protected payment keys. **Public derivation and
   signature verification remain available** under ordinary permissions.
   Generic grants/privileged access/auxiliary methods MUST NOT bypass
   this. Wallet-internal transaction signing/receipt via BRC-100 remains
   available (lines 35–39).

Note the asymmetry: `admin` is a *name-level* rejection (the namespace
never derives), while `3241645161d8` is an *operation-level* restriction
(the name is fine; private-key operations on it are not).

## 2. Bend implementation map

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| `admin*` rejected at name level, all levels | `make_protocol_name` → `protocol_name_tail` rejects `String.starts_with(normalized, "admin")` (`pkgs/crypto/brc43_contract.bend:175-188, 200`); check is on the **normalized** name | Rejection happens before any derivation; level-independent by construction (level is not consulted) |
| `3241645161d8` recognized exactly | `is_brc29_payment_namespace = String.eq(normalized, "3241645161d8")` (`brc43_contract.bend:258-259`); mirror `brc29_namespace_ok` (`pkgs/protocols/key_protocols.bend:118-119`) | Exact-string equality on the normalized name; no prefix matching |
| Private derivation refused (structured path) | `namespace_permits(name, Private{}) = not is_brc29_payment_namespace(name)`; `Public{}` always permitted (`brc43_contract.bend:426-431`); `derive_child` returns `Done{NotPermitted{...}}` when refused (`:485-497`) | Refusal is a typed `NotPermitted` result, not an error — matches fixture expectation `unsupported` |
| Operation layer: sign/encrypt/decrypt/HMAC/linkage refused; public derivation + sig-verify allowed | `privacy_method_classify`: Sign/Encrypt/Decrypt/Hmac/Linkage/RootLinkage → private (`True`); PublicDerivation/SignatureVerify → public (`False`) (`key_protocols.bend:238-255`); `protocol_gate_brc29` combines (`:198-208`) → `Fail{Brc29Payment{}}` | RootLinkage included — covers "root-linkage disclosures" (line 31–32) |
| Wallet-internal receipt still works | `derive_public_key_with_target(..., for_self=True)` uses raw-bytes private derivation internally and returns only the public image (`brc43_contract.bend:511-519`); used by `actions100.brc29_check_output` (`pkgs/wallet/actions100.bend:952-969`) | See §5.2 — this is the designed bypass, and its boundary deserves scrutiny |
| Payment construction (sender public derivation) | Structured `Public{}` path allowed for `3241645161d8` (`namespace_permits` Public branch) | Sender deriving recipient child pubkey is ordinary public derivation — explicitly permitted |

## 3. Correctness argument

The gate is a pure boolean partition applied before derivation:
`derive_child = if namespace_permits(name, op) then BRC42(...) else
NotPermitted`. Two properties follow by construction: (a) no structured
private operation on `3241645161d8` can reach `brc42_child_private`,
because `derive_child_named` branches on `permitted` before calling
`derive_child_bytes` (`brc43_contract.bend:485-497`); (b) the `admin`
rule cannot be reached by derivation at all, because the only
`ProtocolName` constructor `make_protocol_name` refuses the prefix.
Level-independence is structural: neither check reads the security level.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | `namespace_permits` + `privacy_method_classify` boolean partitions; `NotPermitted` as a distinct `DerivationResult` kind (`brc43_contract.bend:352-364`) | Gate correctness is by inspection of one conjunction site per layer |
| Vectors | `conformance/fixtures/brc43-derive/fixtures.jsonl:19-20` `brc29-public-ok` (public derivation exact SEC output) + `brc29-private-notpermitted`; `:23` `admin-protocol-rejected`; `conformance/fixtures/key-protocols/contract_fixtures.jsonl` `keyproto-brc29-sign`, `keyproto-brc29-decrypt`, `keyproto-brc29-public-derivation` | Fixture uses level 1 invoice — valid because the gate is level-independent, and that independence is the point; Level-2 payment flows covered by actions100 fixtures (BRC-29 doc §4) |
| General proof | Closed laws: namespace recognition true/false (`LAWS.bend:2461-2466`), `brc43_name_reserved_admin`, key-protocols namespace/sign-rejected/public-ok pins (`:8540-8549`), quantified definitional `bsv_plan_brc43_public_target_permitted_private_agreement` (`:11340-11347`, conditioned on `namespace_permits == True`) | No quantified law of the form `∀ name op: namespace_permits(name, Private) == False ↔ name == "3241645161d8"` — the predicate is one `String.eq`, so this is a small gap between proof and obviousness |
| Kernel | `PROOF.bend` entries exist for the closed laws; not re-run in this review | Inspection-level verdict only |

Repo cross-check: `planning/capability-evidence.json` clause
`44/cl-044-reserved-namespaces` is `delivered-bounded`, stating the same
admin/private-operation split this review verified.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Two implementations of the same predicate** (`brc43_contract` and
   `key_protocols`) plus the interface layer — currently consistent
   (both exact `String.eq`), but nothing mechanically prevents drift.
   A single source would be stronger; flagging, not fixing.
2. **The `forSelf` raw path is a real (intended) bypass of the gate at
   the Bend-function level.** `derive_child_bytes(..., Private{})` has
   *no* namespace gate (`brc43_contract.bend:480-483`), and
   `derive_public_key_with_target(True)` uses it for **every** namespace,
   returning the public image of the child private key. Semantically
   this computes `(priv + tweak)·G` internally — compliant with BRC-44's
   wallet-internal allowance *only insofar as* (a) callers are
   wallet-internal, and (b) no scalar bytes escape. Both hold for the
   reviewed callers (`actions100`, `private_remittance`,
   `interface100` getPublicKey/verifySignature — the latter two are
   application-facing!): note `interface100.exec_get_public_key` exposes
   `forSelf` to applications (`:3441-3446`), so an application *can*
   obtain its own `(priv+tweak)·G` for the payment namespace via
   `getPublicKey{forSelf:true}`. That is exactly what BRC-44 permits
   ("public derivation remains available"; the TS SDK's BasicBRC29
   recipient flow depends on it) — the scalar never leaves, only its
   public image. But any future caller that wires
   `derive_child_bytes(Private)` output to an application-visible result
   would silently break BRC-44. The boundary is convention + code review,
   not type-level. **This is the finding to carry forward.**
3. **Privileged/generic-grant bypass (spec line 32–33):** Bend core has
   no permission-grant machinery (BRC-43 doc §5.1), so there is nothing
   to bypass *in core*; whether a host wallet's privileged path re-checks
   `3241645161d8` is an adapter property this review cannot certify.
   `key_protocols.protocol_gate_brc29` classifies by operation only and
   ignores privileged flags — correct if every entry point consults it.
4. `admin` check is prefix-on-normalized-name: `"Admin x"` normalizes to
   `admin x` and is rejected (good); `"xadmin"` is allowed (correct per
   "starts with"). A protocol named exactly `"admin"` (5 chars, meets
   BRC-43 minimum) is also rejected — correct per "starts with `admin`".

## 6. Verdict

**Conforms.** Both rules are implemented at the right layer with the
right asymmetry: `admin*` never becomes a valid protocol name;
`3241645161d8` derives publicly at every level and refuses structured
private operations (sign/encrypt/decrypt/HMAC/linkage/root-linkage) with
a typed `NotPermitted`/`Brc29Payment` outcome, while wallet-internal
receipt/signature flows remain available as BRC-44 requires. Evidence is
Contract + Vectors (exact-output public lane, private-refusal lane,
admin-rejection lane, key-protocols operation lanes) plus closed laws.
The one structural caveat is §5.2: the gate is bypassable by design at
the raw-bytes layer, so BRC-44 conformance of the *system* depends on
callers never exposing private-derivation output — a convention the
current callers honour.

## 7. Suggested follow-ups (separate tasks, not done here)

- Add the quantified gate law
  (`∀ name: namespace_permits(name, Private{}) == False ↔ name == "3241645161d8"`)
  to close the small proof gap in §4.
- Consider marking `derive_child_bytes(Private)` call sites with a
  lint/review checklist note, or splitting a wallet-internal-only
  wrapper, so §5.2 stays a designed boundary rather than folklore.
