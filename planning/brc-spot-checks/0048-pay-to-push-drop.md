# BRC-48: Pay to Push Drop — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/scripts/0048.md`
  (35 lines; pinned SHA-256 in `planning/brc-coverage.json`: `fb205d548059cd55009768f116b4f82c0948ea0020d9ff36f5c6ce0a4bbc381d`)
- **Normative dependencies read:** ts-stack PushDrop reference (named at
  line 27; Bend header notes ts-stack emits *reversed* odd-N order and
  local BRC text wins, `templates_extra.bend:39-41`).
- **Bend modules reviewed:** `pkgs/script/templates_extra.bend`
  (builder/recognizer/unlock), generic interpreter execution (DROP/
  2DROP/CHECKSIG — no PushDrop-specific gate).
- **Review date / mode:** 2026-12-09; inspection only (entry points and
  drop-order builder re-verified). No code changed, no gate re-run.
- **Status:** spot-checked with findings (**template-level only; odd-N
  interop divergence; no bound spend evidence**).

## 1. What the BRC requires

Lock: push arbitrary data fields, drop them, push owner pubkey,
OP_CHECKSIG; unlocking script is owner's signature (line 15). **Each
token output must contain at least one satoshi** (lines 15, 33).
Example (3 fields, lines 21–23): `<data> <data> <data> OP_DROP
OP_2DROP <pubkey> OP_CHECKSIG` — i.e. odd N: one OP_DROP first, then
OP_2DROPs. Even N inferred: OP_2DROPs only. "Any number of stack
elements with arbitrary data" (line 35); no token forms/overlay
validation defined, no canonical-push/pubkey-encoding/field-count
rules, no empty-field rule.

## 2. Bend implementation map (`pkgs/script/templates_extra.bend`)

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| ≥1 field | Builder rejects zero fields (`pushdrop_lock_bytes`, `:963-975`; entry `:972` verified) | Recognizer has no explicit ≥1 check — relies on drops/key interaction (fragile, untested) |
| Field pushes (canonical minimal) | `encode_fields/min_push_data`: empty→OP_0, `[1..16]`→OP_1..16, `[129]`→OP_1NEGATE, else minimal tiers (`:155-189`) | Builder canonical by construction |
| Drop order: odd DROP-then-2DROP*, even 2DROP* | `drop_ops`: odd `[117] ++ (n−1)/2×[109]`, even `n/2×[109]` (`:943-958`, verified `:950,957`) | **Spec order; ts-stack reversed odd order rejected by recognizer** |
| Pubkey push + CHECKSIG terminator | Assembly fields‖drops‖push(sec)‖`[172]` (`:960-961`); recognizer: direct 33/65B push + full SEC decode + exact end (`:1079-1134`) | Builder does **not** SEC-validate key/fields (asymmetry) |
| Recognition strictness | Spec-order drop chain validator with pinned failure message (`:1018-1144`); field pushes accepted iff `nonminimal==false` tier flag | Direct push of `[1]` (`01 01`) accepted though PushDrop-canonical would be OP_1 — binary minimality only flags PUSHDATA tiers (§5.2) |
| Unlock | Single DER+sighash push (`:1183-1205`) | Data construction only |
| Execution | Generic DROP/2DROP + CHECKSIG (`control.bend:432-449`; `signature_ops.bend:543-550`) accepts **either** drop order, any field shapes | No PushDrop gate at execution; ≥1-sat unenforced (no amount in type, `:927-928`) |

Downstream consumers (resolution KV, overlay adverts) exercise the
recognizer on constructed instruction lists, incl. rewriting key-first
forms into spec order — recognition is load-bearing beyond templates.

## 3. Correctness argument

Builder/recognizer implement the spec example exactly (N=3 law-pinned
byte-for-byte) and generalize drop order as spec'd. Execution correctness
is generic script semantics — correct for any well-formed lock, including
the ts-stack reversed order the recognizer refuses. So: *spending*
a PushDrop lock works regardless of order; *recognizing* it in Bend
requires Bend's order. The ≥1-satoshi clause has no representation at
any layer (template type carries no amount).

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed `PushDropLock/Unlock`; strict spec-order recognizer | Builder weaker than recognizer (no SEC/field validation) |
| Vectors | **No dedicated PushDrop fixture lanes exist** (searched script-engine/wire suites: none); indirect only — spv-package generator builds 1-field PushDrop spends end-to-end (not bound to BRC-48 clause) | Capability admits "no retained lane" |
| General proof | Closed laws: N=3 builder bytes exact, min-push field encodings (`LAWS.bend:2562-2592`) | **No recognizer law exists** despite header claiming executor-verified recognizer lanes (`:2549-2551` vs search: no `recognize_pushdrop` law) — discrepancy §5.3 |
| Kernel | Reflexivity proofs for builder/min-push laws; not re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `48/p2pd` is `delivered-bounded`, kind
`prefix`, sole bound evidence = min-push-seventeen law, assumption
verbatim: "No retained P2PD fixture lane; evidence is the min-push
template law only; spending behaviour NOT claimed." Honest — and the
stronger N=3 builder law in-tree is unbound.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Odd-N interop divergence (documented, consequential):** Bend
   builder/recognizer follow BRC example order and reject ts-stack's
   reversed odd order; execution accepts either. ts-stack-produced
   odd-N PushDrops spend fine but fail Bend recognition/downstream
   parsing (KV/adverts consumers). One-directional risk to record.
2. **Canonical-push leniency asymmetry:** recognizer accepts direct
   pushes of small-int values (binary layer flags only PUSHDATA-tier
   nonminimality); header's "minimal pushes" claim is builder-true,
   recognizer-partial. Pubkey push strict by contrast.
3. **Field-count edges thin:** no laws/fixtures for N=1,2,4,large;
   recognizer ≥1-field enforcement implicit/fragile; empty field `[]`
   via OP_0 round-trips (plausible under "arbitrary data", unspecified).
4. **Builder weaker than recognizer:** unchecked sec/fields can emit
   unrecognizable locks.
5. **≥1 satoshi unenforced** everywhere (no amount field) — spec clause
   with no Bend counterpart; token/overlay semantics out of spec scope too.
6. **Evidence self-declared gap** (§4): no bound spend evidence; do not
   upgrade generic CHECKSIG lanes to PushDrop spend verification.

## 6. Verdict

**Delivered-bounded at template level only; spend evidence explicitly
not claimed.** Builder + strict spec-order recognizer match the BRC
example for odd counts (N=3 law-pinned), with generic execution
underneath. Gaps: ts-stack odd-order interop fails recognition, ≥1-sat
unenforced, builder/recognizer asymmetry, and zero bound fixture lanes.
The capability assumption states the evidence limit verbatim — quote it
alongside any claim.

## 7. Suggested follow-ups (separate tasks, not done here)

- Add retained lanes: N=1/2/3/4 builder+recognizer, reversed-order
  reject, and one end-to-end PushDrop spend (promote spv-package 1-field
  shape into a bound lane).
- Decide/document the ts-stack odd-order interop stance in the ledger
  (accept-and-normalize on read vs reject).
