# BRC-56: Unified Abstract Wallet-to-Application Messaging Layer — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/wallet/0056.md`
  (286 lines; pinned SHA-256 in `planning/brc-coverage.json`: `d48bd5789ea20d45fdd0c4febafb8ebf34392bf3020855c7302596d65b9ad8ee`.
  Historical — status line 16: current unified interface is BRC-100.)
- **Normative dependencies read:** BRC-100 error object (successor:
  optional `context`, code 10–40 chars, description 20–200 chars,
  lines 305–308, 636–649), BRC-6 envelope (the actual
  `{type:"CWI",…}` source — BRC-56 defines no generic envelope itself).
- **Bend modules reviewed:** `pkgs/protocols/substrates.bend`
  (`CwiErrorRecord` validator), `pkgs/wallet/interface100.bend`
  (`WalletError`/`engine_err`), `pkgs/protocols/wallet_crypto.bend`
  (closed error taxonomy, unmapped).
- **Review date / mode:** 2026-12-09; inspection only (error record
  re-verified at `substrates.bend:41-42, 213-238`). No code changed,
  no gate re-run. Transport absence itself is covered by 0005/0006/0007 docs.
- **Status:** spot-checked with findings (**error-form shape validator
  only; no serialization, no taxonomy unification, no code translation**).

## 1. What the BRC requires

BRC-56 incorporates BRC-1/2/3/4/46/50/53 message types by reference and
defines method forms for HMAC (116–147), Public Key (175–194),
Certificate List (216–229), network/version/auth (255–275, historical
values). Its reusable normative core is the error triple, repeated
verbatim three times (151–167, 198–214, 233–249):
`status` string "error"; `code` machine-readable **string** (extensions
may define codes + additional fields); `description` MUST be present.
Example `ERR_PERMISSION_DENIED`. It defines **no** generic call/result
envelope (that is BRC-6's), no code taxonomy, no length bounds.

## 2. Bend implementation map

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| `{status,code,description}` triple | `CwiErrorRecord{status,code,description}` (`substrates.bend:41-42`, verified) | Field-exact |
| status == "error" | `error_record_ok` exact equality (`:213-216`, verified) | Upgrades spec "should" to exact — documented |
| code nonempty string, extensions open | `string_nonempty(code)` only (`:206-211`) | No whitelist/length — substrate generation faithful |
| description present | Nonempty required (`:209`) | Stronger than "present" (empty rejected); owned by clause |
| Discriminated faults | `error_check` → Ok/Status/Code/Description (`:218-252`) | **`invalid:code` branch has zero evidence** (no fixture/law) |
| Consumption | XDM binder only, via collapsed record; malformed collapses into `BindingExclusive` (0006 doc §5.4). HTTP validator never touches errors; window is name-only | "Shared" at type level only: 1 of 3 substrates consumes |
| Current BRC-100 shape | `WalletError{status,code,description,context?}` (`interface100.bend:432-433`); `wallet_error_ok` enforces BRC-100 lengths 10–40/20–200 (`:3098-3101`) — but sole producer `engine_err` (`:3307-3308`) is **ungated** | Two validators, different generations, no precedence (§5.2) |
| Method shapes (HMAC/pubkey/certlist) | Live in `interface100` as BRC-100 args/results (with BRC-100 additions limit/offset, literal-true verify) | Correct successor home per status note |
| Serialization | **Absent:** "no JSON encoding" (`substrates.bend:16`); consumer adapter uses code-less `{status:'ok'}` shape instead | No wire interop proof anywhere |

Three disconnected taxonomies exist with no converters:
`CwiErrorRecord` (open strings), `WalletError` (ad-hoc engine literals,
ungated), `WalletCryptoError` closed sum (`wallet_crypto.bend:51-59`,
never mapped), plus BRC-326 `WalletFailure` (closed 8-class, description
optional) — none bridged.

## 3. Correctness argument

Validator fidelity is exact for the triple: status equality, nonempty
code, nonempty description, scalar-valid strings, deterministic fault
order. That's all BRC-56's error form demands. Everything interoperability
needs beyond shape — JSON text, code taxonomy/translation, length-bound
precedence between generations, context-field carriage (record type
cannot carry BRC-100 `context`) — is absent, so no wire-level
correctness argument exists.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed record + discriminated checker (`substrates.bend:41-55, 201-252`) | No serializer/parser contract |
| Vectors | `sub-error-form-{ok,missing-description,bad-status}` lanes (canned records, `contract_fixtures.jsonl:18-20`); XDM exclusivity lane; scalar-boundary via binder | **No empty-code lane** despite clause naming nonempty-code half the claim; no JSON-text lane |
| General proof | One closed law: empty-description rejected (`LAWS.bend:8807-8808`) | No positive-case law; BRC-100 side has only tag-dispatch law, never calls `wallet_error_ok` |
| Kernel | Ledger `kernel_checked = 0` for bead; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `56/cl-56-error-form` is `delivered-bounded`
("status error, nonempty code, nonempty description; extension codes
accepted"; assumption "Errors are non-authenticating; only the shape is
validated") — accurate **only** under that assumption. It also binds a
tangential `cwi_type_ok` law (type check, not error form).

## 5. Gaps, divergences, and adapter-delegated parts

1. **Code-type interop fork (main risk):** Bend/spec text = string codes;
   current ts-stack XDM substrate requires **numeric** codes 1–255
   (string codes silently dropped by its guard), and BRC-100 binary wire
   is 1-byte numeric. **No string↔numeric translator exists** — a future
   adapter must invent mapping + unknown-code policy.
2. **No JSON serialization** in any layer (substrates disclaims; consumer
   adapter uses a different code-less shape).
3. **Taxonomy fragmentation** (§2): four error systems, zero converters;
   `engine_err` producers ungated by `wallet_error_ok`.
4. **Length-bound divergence:** substrates-valid short codes/descriptions
   fail BRC-100 `wallet_error_ok`; no stated precedence. Context/
   extension fields uncarriable in `CwiErrorRecord` (silent drop on collapse).
5. **Evidence holes:** empty-code branch unexercised; no positive law.
6. Outside public graph for the substrates validator (`WalletError` inside).

## 6. Verdict

**Bounded error-form validator delivered; BRC-56 messaging layer not
implemented as a wire-compatible substrate.** The triple is modelled
field-exactly with shape validation under its stated assumption
("only the shape is validated"). Method semantics correctly live in
BRC-100 (spec's own successor note). Absent: JSON encode/decode,
string↔numeric code translation, closed taxonomy, converters between
the repo's four error shapes, and gated production of `WalletError`.
Quote the claim only with its assumption.

## 7. Suggested follow-ups (separate tasks, not done here)

- Add empty-code lane + positive `error_record_ok` law; consider
  quantified checker law.
- Decide validator precedence (BRC-56 nonempty vs BRC-100 bounded) and
  gate `engine_err` through `wallet_error_ok` or document producer discipline.
- If an XDM/binary adapter is built, it owns JSON + numeric-code mapping
  with real wire-text fixtures.
