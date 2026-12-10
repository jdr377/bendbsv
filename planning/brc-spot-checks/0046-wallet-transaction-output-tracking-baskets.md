# BRC-46: Wallet Transaction Output Tracking (Output Baskets) — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/wallet/0046.md`
  (pinned SHA-256 in `planning/brc-coverage.json`: `57dfdf61e81e738daa8052023e824914ef36b8014585fd484f677d05ce17f133`.
  **Correction:** the `p ` basket reservation is **BRC-99**, not BRC-98 —
  0046.md line 25; BRC-98 is the parallel protocol-ID rule.)
- **Normative dependencies read:** BRC-100 (operative semantics:
  namespace rules lines 366–374, insertion CI limit line 887,
  listOutputs defaults lines 925–978), BRC-99 (`p ` baskets).
- **Bend modules reviewed:** `pkgs/wallet/amounts.bend` (name boundary +
  wide-U64 sums), `pkgs/protocols/baskets.bend` (BRC-66/112 records),
  `pkgs/wallet/actions100.bend`, `interface100.bend`, `queries100.bend`
  (assignment/listing execution paths).
- **Review date / mode:** 2026-12-09; inspection only (normalization
  entries and default-limit/default-basket sites re-verified). No code
  changed, no gate re-run.
- **Status:** spot-checked with findings (**bounded claim accurate;
  end-to-end normalization, several BRC-100 rules, relinquish execution,
  and persistence missing/divergent**).

## 1. What the BRC requires

BRC-46's own rule (line 23): basket identifiers normalized by trimming
whitespace + lowercasing, 1–300 UTF-8 bytes; `p ` prefix reserved
(BRC-99, line 25); implementations may reserve admin baskets. No min
length >1, charset, consecutive-space, admin/default bans, default
basket name, or numeric CI limit in BRC-46 itself — those come from
BRC-100: ≥5 chars, ≤400 (typedef says 300 — internal tension), lowercase/
digits/spaces only, no trailing ` basket`, no consecutive spaces, no
`admin` prefix, not `default`, no `p ` (0100.md lines 366–374, 546–551);
insertion CI ≤1000 UTF-8 bytes (line 887); consent before listing/
inserting (line 128). Semantics: insert via `createAction` output
`basket` (untracked if absent, 0100.md line 237; 0046.md lines 29–47);
internalize via `protocol:"basket insertion"` + `insertionRemittance`
(lines 51–65, only current protocols are `wallet payment`/`basket insertion`);
`listOutputs` basket required, tags/tagQueryMode (default `any`),
include flags, limit default 10, negative offset from end,
seekPermission default true (lines 71–82); response
`{totalOutputs, outputs[{outpoint,satoshis,lockingScript?,spendable,…}]}`,
optional BEEF (101–117); `relinquishOutput{basket,output}` removes
tracking, not a spend (121–130); spending removes from basket (line 7);
permissions may gate insert/list/relinquish (134).

## 2. Bend implementation map

**Name boundary** (`pkgs/wallet/amounts.bend`): `normalize_brc46_name`
(trim runs, ASCII-lowercase, internal runs kept, `:218`, verified);
`valid_brc46_name` = normalized 1–300 UTF-8 bytes ∧ no `p ` prefix
(`:267-271`, verified). Checked insert/remove reject invalid names;
legacy unchecked variants silently no-op (excluded from checked claims
by the capability assumption itself).

**Execution paths** — three strengths, none end-to-end:

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| Create assignment | `actions100.build_new_tracked_*` copies basket/tags/CI **verbatim, no validation** (`:753-772`); `exec_create_action` discards `args.outputs`, uses host `DraftOutputSpec`s (`interface100.bend:3794-3805`) | Validation of args.outputs never reaches execution; host mis-basketing silently passes |
| Internalize insertion | Length-only gate 1..300B basket + CI ≤1000B (`actions100.bend:971-990`); interface adds trimmed/no-controls + `p `-prefix rejects (`interface100.bend:1186-1187, 2241-2244`) | No normalize/admin/default/≥5/charset checks at actions layer |
| Wallet-payment default basket | Hard-coded `"default"` (`actions100.bend:230-231, 997`, verified) | BRC-46 names none; BRC-100 forbids applicant `default`, yet `basket_in` accepts it → publicly listable (§5.3) |
| listOutputs | Exact-byte match, permission-gated, spendable-only (`queries100.bend:445-491, 574-582, 852-862`); **default limit 10000 ≠ spec 10** (`interface100.bend:3974`, verified); `include*`/`seekPermission` discarded, BEEF always `None` (`:3958-3979`) | Deviations §5.4 |
| relinquishOutput | Validation only; **no engine case** → `RespUnsupported` (`interface100.bend:4031-4044`) | Pure counterparts (`amounts.remove_output`) unconnected |
| Persistence / consent | Ports unavailable (`baskets.bend:501-518`); `StoreInternalized` is an event (`actions100.bend:44,1082`); insert paths take no permission decision (only listing is gated) | Host duties |
| BRC-100 namespace rules (≥5, charset, admin, default-ban, ` basket`, consecutive spaces) | **Enforced nowhere** (all layers) | §5.2 |

## 3. Correctness argument

Bounded claim holds: BRC-46's own normalization (edge trim, ASCII
lowercase, internal runs kept), 1–300 byte bound, `p ` rejection, and
checked wide-U64 sums/conflict handling are implemented in
`amounts.bend`/`baskets.bend` and law/fixture-pinned. End-to-end basket
identity does **not** hold: normalization exists only in amounts/baskets
layers; interface rejects untrimmed but preserves case; actions/queries
copy and compare bytes verbatim — so `"Todo Tokens"` created via BRC-100
path won't match `listOutputs("todo tokens")`, while the amounts path
unifies them. Same-name-different-bytes divergence across entry points.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | `valid_brc46_name` checked boundary; typed insertion remittance (`actions100.bend:129-133`) | Three divergent strength levels by layer (§2) |
| Vectors | wallet-amounts lanes (sums/overflow/dedup/conflict, normalize edges, checked mutation rejects incl. `" P reserved "`); actions100 basket lanes (`internalize-brc46-{ok,rej-oversized-ci,rej-out-of-range}`, sign insert, default-basket note); interface100 (`outputs-list-reserved-basket` reject, relinquish validation-only, spendable-only + denied lanes) | **No lane for `p `-prefixed internalize, >300B basket, create-path rejection, or relinquish execution** |
| General proof | Closed laws over normalization edges, `p ` invalid, insert conservation/no-op-on-invalid (unchecked path), move/remove (`LAWS.bend:4481-4609`) | Single-input pins; no quantified name law, no create/list/relinquish law |
| Kernel | Reflexivity proofs; manifest bounded (`quantified: false`) | Inspection-level verdict only |

Repo cross-check: clause `46/baskets-wide` is `delivered-bounded` for
exactly "wide-U64 sums, name normalization, checked reserved-prefix
rejection on mutation" (assumption excludes legacy silent-noop mutation).
Honest and narrow — do not read it as basket-system conformance.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Normalization split-brain (main finding, §3):** BRC-46:23 normalization is not end-to-end; execution layers compare raw bytes.
2. **BRC-100 namespace rules unenforced everywhere:** ≥5 chars, charset,
   no consecutive spaces, no `admin`, not `default`, no trailing
   ` basket` — none checked at any layer. Direct `actions100` callers
   bypass even interface validation.
3. **Invented `"default"` basket** for wallet-payment internalize,
   listable via public interface despite BRC-100's applicant ban.
4. **`listOutputs` deviations:** default limit 10000 (spec 10);
   `include*` flags discarded; BEEF never returned; labels/CI/tags
   inclusion not honored by pure engine.
5. **`relinquishOutput` execution missing** (validation only).
6. **CI limits path-dependent:** internalize ≤1000 both layers (correct);
   create 1GiB at interface, unchecked in actions (spec sets none for create).
7. **Create wiring:** `exec_create_action` trusts host draft specs; basket
   assignment correctness is host-built, validation of args is decorative.
8. **Persistence/consent host-only:** no durable index; insert consent ungated.
9. Balance semantics differ by layer (amounts counts all candidates;
   queries excludes non-spendable before summing).

## 6. Verdict

**Partial — conforms only within the explicitly bounded claim; not a
complete BRC-46 wallet.** Name normalization + bounds + `p ` rejection +
checked wide-U64 basket arithmetic are delivered as claimed. The
executing paths (create/internalize/list) exist as pure models with
internalize CI≤1000 correct, but with split-brain normalization,
unenforced BRC-100 namespace rules, a 10000-vs-10 default deviation,
ignored include flags, an invented listable `"default"` basket, missing
relinquish execution, and all persistence/consent host-delegated.
Presented as a pure library boundary it's honest; as a BRC-46 wallet it is not complete.

## 7. Suggested follow-ups (separate tasks, not done here)

- Unify basket handling on the checked `amounts` boundary (normalize at
  interface ingress, store normalized) — highest-value fix.
- Decide/record `"default"` basket vs BRC-100 ban; align listOutputs
  default limit to 10 or record deviation in ledger.
- Implement relinquish engine case over `queries100` state.
