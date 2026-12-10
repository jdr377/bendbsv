# BRC-35: Layered Key-Value Store for Wallets and Overlay Services — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/overlays/0035.md`
  (pinned SHA-256 in `planning/brc-coverage.json`: `1f213ec816846745e945afc1fa98dd0bcd9c9f703bf03807d8aba338222f1bd6`.
  Two profiles — Global (overlay PushDrop tokens) and Local
  (wallet basket-backed, BRC-100 only, no new RPCs).)
- **Normative dependencies read:** BRC-48 PushDrop, BRC-42/43 (lock
  derivation), BRC-2 (local encryption), BRC-24 (lookup composition),
  BRC-64 (history).
- **Bend modules reviewed:** `pkgs/protocols/resolution.bend` (sole home —
  no dedicated kv module; header declares BRC-26/35/167 boundary).
  Outside public `library.bend` graph; no IO.
- **Review date / mode:** 2026-12-09; inspection only (entry points
  re-verified; absence searches per research). No code changed, no gate re-run.
- **Status:** spot-checked with findings (**bounded token-boundary slice;
  not a KV store**).

## 1. What the BRC requires

State = currently unspent PushDrop outputs, not a DB (lines 66–74):
create = mint when no live token, update = spend+successor, delete =
spend (amount non-semantic, SHOULD be 1). Global (§3): canonical names
`ls_kvstore`/`tm_kvstore` (105–108); token fields
`protocolID‖key‖value‖controller‖[tags]‖signature`, lock `before`,
legacy 5-field form valid, empty tags SHOULD be field absence (112–139);
signature over preceding fields in emitted order, readers MUST verify
(143–159); lifecycle ≤1 live per tuple (165–169); query schema
{key, controller, protocolID, tags, tagQueryMode all|any (default all),
limit, skip, sortOrder} ≥1 selector (175–194); history = BRC-64-style
ancestry reconstruction, oldest→newest, same-tuple valid only (200–206).
Local (§4): basket=context, tag=key, reads via basket+tag (234–237);
PushDrop 1 field (+optional opaque sig), 0/>2 invalid, lock derived
`[2,context]`/key/`self` (243–263); encrypted-by-default via BRC-2
unless explicitly plaintext (267–279); get=newest live, set=spend-all+
one successor, remove=spend-all, duplicates collapse (285–289); corrupt
tokens never returned valid (§4.7). Encoding: protocolID = UTF-8 JSON
tuple, controller = "bytes of compressed public key hex" (lines 80–86, 121).

## 2. Bend implementation map (`pkgs/protocols/resolution.bend`)

Two layers — shape helpers and an authenticated path; conflating them
over/understates coverage:

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| Global token parse (legacy 5 + tagged 6, key-first PushDrop) | `kv_key_first` → PushDrop recognizer (`:1760-1807` per research); entries `verify_global_kv_output` (`:1825`, verified) | Reader side only — **no emitter** (signing only in Python fixture generator) |
| Signature verify (lock linkage + DER over concatenated payload) | `kv_verify_fields`: derive lock pub via anyone-priv derivation, byte-equal lock, `verify_der_ecdsa(SHA256(payload), sig, key)` (`:1773-1798`); payload = raw concatenation in emitted order (`:627`) | Correct reader semantics (spec §3.3) |
| Protocol/tags JSON | Authenticated path fully parses (trailing-member rejects, UTF-8 tag array) (`:1670-1758`) | Shape helpers (`protocol_id_check` bracket-only `:529-567`) are weaker — cite exact function |
| Controller encoding | **33 raw bytes** 02/03 + on-curve (authenticated path) | Spec text reads as 66 ASCII hex bytes — documented interop fork (§5.1) |
| Exact-tuple lookup | `verify_global_kv_lookup` → BRC-24 `verify_lookup_answer`, same invoice + byte-equal controller, forged skipped (`:1831-1888`) | Explicitly does **not** assert liveness (`:1885`) |
| Query shape | `KvQuery` + `kv_query_ok` ≥1 selector, all/any, asc/desc (`:651-724`, verified `:722`) | `protocol_id` opaque String (spec `[number,string]`), controller unchecked, limit/skip unbounded — **no execution** (tag match/paging/sort absent) |
| Canonical names | `kv_canonical_name_ok` exact `ls_kvstore`/`tm_kvstore` (`:730-732`, verified) | Recognition only; no services. `tm_` branch has no lane/law |
| Local parse/decrypt | `local_kv_key_first` 1–2 fields, field1=value (`:1902-1915`); Level2 `[2,context]` scope (`:1935-1939`); `read_local_kv_output` derived-lock check + BRC-2 decrypt or UTF-8 plaintext (`:1972`, verified) | Single supplied output; explicit `encoding` param — encrypted-by-default **not enforced** |
| Local encrypt-field | `encrypt_local_kv_value` returns ciphertext field only, wallet-supplied IV (`:1987-1994`) | No output construction |
| Lifecycle/storage/history/services | **Absent:** no live-state, create/update/delete, newest/collapse, history/ancestry, basket/tag methods, `ls_/tm_` services ` (grep-verified absences; ports hostile-available markers only `:1639-1649`) | Host duties |

## 3. Correctness argument

Reader-side global verification is genuinely cryptographic: parse
key-first PushDrop (legacy/tagged), parse protocol JSON for the invoice,
derive the expected lock from the controller (anyone-priv public
derivation), byte-compare lock, DER-verify over the *raw emitted*
concatenation (no re-serialization — alternate legal JSON accepted,
lines pinned). Local read similarly binds derived self-lock before any
decrypt/plaintext release, rejects corrupt tokens by construction.
Everything stateful — liveness, lifecycle, query execution, history,
emitters — is outside the module by its own statement (`:72`), so no
correctness argument for store semantics exists in Bend.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed token/query records; availability markers (constants, not crypto) | Shape helpers weaker than authenticated path — often stricter in one case (empty-tags `"[]"` rejected by shape helper ≥3-len rule, accepted by parser) |
| Vectors | Compiled 41-case suite: global signed/legacy/alternate-JSON/empty-value + mutated sig/value/tags/scope/key rejects, local decrypt/ignore-2nd-field/plaintext/tamper/wrong-key, exact-tuple lookup incl. forged-skip (`verified_kv.mjs:104-145`, independent Node/RFC6979 generator); retained contract lanes for shapes/queries/names/ports | No create/update/delete, tag-execution, history, collapse/newest lanes (Appendix E scenarios uncovered) |
| General proof | Closed shape laws (global ok, controller reject, query reject, local field counts 1-ok/0-reject only, canonical name `ls_` only); quantified: lock-mismatch rejection ∀, lookup missing-output propagation ∀ (`LAWS.bend:7851-7926`) | No laws for verify success, payload concat, JSON parsing, local crypto, lifecycle/history |
| Kernel | Reflexivity proofs; manifest `kernel_refs: 0, wire_compatible: false` | Inspection-level verdict only |

Repo cross-check: clause `35/cl-35-kv-tokens` is `delivered-bounded`
(assumption: host supplies chain + determines live state) — accurate
for the token boundary; `fully_conformant: false` in manifest.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Controller wire-form fork (interop-critical):** spec text
   ("bytes of … hex string", §7.1 example) reads as 66 ASCII hex bytes;
   Bend deliberately implements 33 raw bytes and will not silently accept
   hex form (ledger AMBIGUITY). A literal-text peer is incompatible.
2. **No emitters:** global token emission/signature creation absent in
   Bend (Python generator only); local emitter returns ciphertext field only.
3. **No query execution:** tag all/any, paging, sorting, selector
   semantics beyond shape; exact-tuple lookup is a different API.
4. **No lifecycle/history/services:** live-state determination, newest/
   duplicate-collapse, BRC-64 ancestry, `ls_/tm_kvstore` services,
   wallet basket/tag methods, corruption recovery — all host.
5. **Encrypted-by-default unenforced:** caller-chosen encoding parameter;
   IV wallet-supplied (freshness host duty as in BRC-2).
6. **Local policy beyond spec:** BRC-43 KeyId 1–800B cap on global keys;
   script caps 1MiB global / 2MiB+1KiB local; positive-amount checks.
7. **Shape/parser inconsistency:** shape helpers reject `"[]"` tags the
   authenticated parser accepts; `tm_kvstore` branch untested.
8. Outside public `library.bend` graph; `brc-coverage` still `planned`.

## 6. Verdict

**Delivered-bounded token boundary; not a layered KV store, not full
BRC-35 conformance.** Authenticated global-token verification,
exact-tuple lookup filtering, local self-lock BRC-2 read/encrypt-field,
query-shape validation, and canonical-name recognition are implemented
and fixtured (41 compiled + retained lanes, closed+2 quantified laws).
Emitters, lifecycle/storage/liveness, query execution, overlay
services, history, wallet methods, collapse/newest, and recovery are
absent/host-owned — exactly as the capability assumption states. Flag
the controller-encoding fork and shape-vs-authenticated split in any
interoperability discussion.

## 7. Suggested follow-ups (separate tasks, not done here)

- Resolve/record the controller encoding fork normatively (accept both
  forms on read, or pin 33B in the ledger as canonical-for-this-repo).
- Add `tm_kvstore` lane; align shape-helper empty-tags rule with parser.
- Quantified laws for verify-success payload binding if the token layer
  is to be relied on by hosts.
