# BRC-43: Security Levels, Protocol IDs, Key IDs and Counterparties — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/key-derivation/0043.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `dc28137735f01ddc59f7ec431aa44b909419d5cbbc2b5bee110e8d7ecbd538d9`)
- **Normative dependencies read:** BRC-42 (derivation), BRC-44 (reserved
  namespaces, reviewed separately), BRC-98/BRC-100 `p ` prefix (via
  0043.md line 61).
- **Bend modules reviewed:** `pkgs/crypto/brc43_contract.bend` (primary),
  `pkgs/crypto/brc42_limb.bend`, `pkgs/protocols/common.bend` (KeyId/UTF-8
  boundary, via contract imports), `pkgs/wallet/interface100.bend`
  (permission-field plumbing, spot-checked only).
- **Review date / mode:** 2026-12-09; inspection only. No code changed, no
  gate re-run.
- **Status:** spot-checked with findings (permission prompting is
  adapter-delegated, §5.1).

## 1. What the BRC requires

Invoice format `<securityLevel>-<protocolID>-<keyID>` (line 30), UTF-8
encoded (line 59), feeding BRC-42. Rules that are mathematically/bytewise
checkable:

- **Security level** is one digit: `0` = no permission needed, `1` = grant
  per protocol (all counterparties), `2` = grant per protocol **per
  counterparty** (lines 39–41). Prompting mechanics are client-side.
- **Protocol ID normalization:** trim leading/trailing whitespace,
  lowercase; then only `[a-z0-9 ]`, no consecutive spaces, 5–400 chars
  (430 iff it begins `specific linkage revelation `), must not end with
  `" protocol"` (lines 45–52). Names normalizing equal are the same protocol.
- **Key ID:** 1–800 **bytes** in UTF-8; any Unicode incl. hyphens; used
  **exactly as given** — no trim/case-fold/Unicode normalization, so
  canonically-equivalent-but-byte-different strings derive different keys
  (lines 54–58).
- **Counterparty:** `self` (own key both sides), `anyone` (private key 1),
  or an explicit public key (lines 35, 81–83). Internal/reserved protocol
  IDs are governed by BRC-44 (line 63).

## 2. Bend implementation map

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| Level ∈ {0,1,2}, single char | `SecurityLevel` sum type with only `Level0/1/2`; `parse_security_level_code` guards via `U32.is_eq(x,48/49/50)` — `pkgs/crypto/brc43_contract.bend:69-138` | No subtraction/Nat conversion on untrusted code points; `'3'`, `'/'`, NUL, multichar, non-ASCII all reject |
| Protocol normalization + charset | `make_protocol_name`: trim + lowercase, then charset `[a-z0-9 ]`, no double spaces (`brc43_contract.bend:156-236`) | Non-ASCII whitespace/letters fail charset — deliberate, documented (`:35-38`) |
| Length 5–400 (430 specific-linkage) | `protocol_name_bytes_specific`/`_done` with `Common.byte_length_in` (`:190-216`) | Measured in UTF-8 **bytes**; names reaching the check are ASCII so bytes = chars |
| Not ending `" protocol"`; not `p `; not `admin` | `protocol_name_tail` (`:175-188`) | `p ` = BRC-98 (via BRC-100); `admin` = BRC-44. BRC-29 name `3241645161d8` deliberately **not** rejected here (`:48-51`, predicate at `:258-259`) |
| KeyID exact bytes, 1–800 | `make_key_id` → strict UTF-8 encode (surrogates/>U+10FFFF rejected) → `Common.key_id_or_invalid` (`:243-251`) | No trim/fold/normalize anywhere on this path |
| Invoice bytes | `invoice43_bytes = [level] ++ "-" ++ protocolBytes ++ "-" ++ keyBytes` (`:277-301`) | Components are pre-validated values; not re-normalized at assembly |
| Counterparty self/anyone/explicit | `Counterparty` (`:80-83`); `make_explicit_counterparty` validates via SEC decode (`:265-275`); resolution: Self→`priv·G`, Anyone→`1·G`, Explicit→as given (`:404-411`) | `one_priv_bytes` = scalar 1 (`:400-401`) |
| Derivation wiring | `derive_child` applies BRC-44 gate then BRC-42 on exact invoice bytes (`:485-497`); raw-bytes path `derive_child_bytes` has no namespace notion (`:480-483`); `derive_public_key_with_target` forSelf semantics (`:511-519`) | See BRC-42/BRC-44 docs for the math and the gate |

## 3. Correctness argument

Invoice correctness is a byte-concatenation identity over already-validated
components: for any `Invoice43{level, name, key}` constructed through the
`make_*` constructors, `invoice43_bytes` equals
`UTF8(levelDigit ++ "-" ++ normalizedName ++ "-" ++ keyID)`, with the
keyID segment byte-identical to the caller's string encoding. The
constructor discipline (private-by-convention record types built only via
`make_protocol_name`/`make_key_id`/`make_explicit_counterparty`) is what
makes this hold; raw record literals appear in laws/tests with
hand-computed bytes. Derivation then consumes those bytes opaquely
(BRC-42 doc §3) — BRC-43 adds no arithmetic of its own beyond the
`anyone = 1` and `self = priv·G` counterparty resolutions, both of which
reduce to the BRC-42 scalar paths.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Sum-type `SecurityLevel` (only 0/1/2 exist); constructor-only validated `ProtocolName`/`KeyId`/`Counterparty`; `Invoice43` triple (`brc43_contract.bend:69-83`) | Record literals bypass constructors — assembly does not re-validate (by design, documented `:279-280`) |
| Vectors | `conformance/fixtures/brc43-derive/fixtures.jsonl`: structured lanes `structured-1337/structured-e2` (exact invoice threading, last-char sensitivity), `self-structured`, `anyone-structured`, `nonascii-public` (UTF-8 invoice bytes), `late-char-mutation`; `admin-protocol-rejected`, `offcurve-counterparty`, `zero-priv`, `grouporder-priv` negatives | 27-lane suite; fixed inputs |
| General proof | 44 `bsv_plan_brc43_*` laws, mostly closed: level parse accept/reject (`LAWS.bend` level series), name normalization/charset/length/reserved-prefix pins, keyID byte pins (non-ASCII `é`→`[195,169]`, hyphenated, empty/surrogate rejects), invoice-bytes exact vector (`:2457-2458`). Quantified definitional wiring: `bsv_plan_brc43_public_target_*` (`:11313-11347`) | Permission *semantics* (per-counterparty grants at level 2) have no Bend proof obligation — they are UI/adapter behaviour (§5.1). Kind/tag laws (`derive_result_kind_*`, counterparty-kind) are metadata echoes |
| Kernel | `PROOF.bend` entries exist; not re-run in this review | Inspection-level verdict only |

Repo cross-check: `planning/capability-evidence.json` clause
`43/brc43-derive` is `delivered-bounded`.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Permission prompting is not in Bend.** Level 0/1/2 grant scoping
   (spec lines 37–41) requires an interactive client + app identity;
   `interface100.bend` merely plumbs `seekPermission`/`privileged` fields
   through validators (e.g. `:2358-2359, 2380-2393`) and the pure
   derivation layer ignores levels entirely — `invoice43_bytes` includes
   the level digit, but no Bend code distinguishes grant scopes. This
   matches the repo doctrine (UI/clock/entropy are host adapters) and
   BRC-43's own "beyond the scope of this standard" (line 41), but it
   means **BRC-43 permission conformance cannot be claimed from Bend
   core**; it lives or dies in the consumer/wallet host.
2. **Normalization asymmetry is deliberate and spec-adjacent:** protocol
   names are trimmed/lowercased (spec-required), keyIDs are not
   (spec-required). Non-ASCII whitespace at protocol-name edges fails
   rather than trims (`brc43_contract.bend:35-38`); the spec's "removing
   leading and trailing whitespace" arguably includes NBSP-class chars.
   Fail-closed direction; interop risk only for exotic protocol names.
3. **Constructor bypass:** `ProtocolName`/`KeyId` are plain records; any
   in-repo caller can hand-build unvalidated values (laws do). The
   derivation path re-validates the counterparty SEC bytes inside
   `brc42_tweak`, but protocol-name bytes are trusted once assembled.
   Acceptable within the pure-library trust model; worth knowing for
   adapter authors feeding untrusted strings.
4. Spec example 2/3 flows (verifier derives child pub from signer pub,
   lines 77–93) are BRC-42 agreement, covered there; the "no one else can
   verify" property is ECDH secrecy, not a BRC-43 mechanism.

## 6. Verdict

**Conforms on all byte-level obligations; permission semantics
adapter-delegated.** Normalization, charset/length/reserved-prefix
validation, exact keyID byte preservation, invoice assembly, and
self/anyone/explicit counterparty resolution match BRC-43 exactly, with
44 laws (closed boundary pins + definitional quantified wiring) and the
27-lane derive fixture suite as evidence. The level-based prompting
model (the standard's headline permission behaviour) is, by the spec's
own scoping, host/wallet behaviour outside Bend core and is not claimed
here.

## 7. Suggested follow-ups (separate tasks, not done here)

- If host-side permission grants are later implemented in
  `adapters/consumer`, spot-check them against BRC-43 lines 37–41
  (level-1 vs level-2 grant scope, expiry) as their own review.
