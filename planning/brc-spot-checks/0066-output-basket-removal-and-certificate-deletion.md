# BRC-66: Output Basket Removal and Certificate Deletion — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/wallet/0066.md`
  (pinned SHA-256 in `planning/brc-coverage.json`: `a399194fea981ad604670391406b35e60237c55a72727143983595d8d3618dbc`.
  Historical — status line 15: current form is BRC-100
  `relinquishOutput`/`relinquishCertificate`.)
- **Normative dependencies read:** BRC-100 relinquish surface,
  BRC-46 (basket naming/removal semantics).
- **Bend modules reviewed:** three disconnected tracks —
  `pkgs/protocols/baskets.bend` (legacy record validators),
  `pkgs/wallet/interface100.bend` (current validators, no exec),
  `pkgs/wallet/amounts.bend` (pure in-memory removal logic).
- **Review date / mode:** 2026-12-09; inspection only (validator/remove
  entries re-verified; engine fallthrough confirmed). No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**validation-only; no removal
  or deletion is ever performed by Bend**).

## 1. What the BRC requires

Wallet authenticates request and removes output from basket (by
txid+vout+basket) or deletes certificate (by certifier+serial+type);
denied/not-found ⇒ error; removal without spending is the point
(lines 7–31). Responses success/error `{status,code,description}`
(e.g. `ERR_PERMISSION_DENIED`, `ERR_CERTIFICATE_NOT_FOUND`) (33–91).

## 2. Bend implementation map

| Track | Definition (`file:line`) | Notes |
|---|---|---|
| Legacy validators (`baskets.bend`) | `removal_request` (`:269`, verified): 32B txid + tracked_name (normalized, `balance `-prefix forbidden, `p `/length rules); `deletion_request` (`:322`, verified): certifier 33B 02/03, serial/type 32B each | Shape selectors only; **no permission/not-found error variants exist** in error enum (`:79-91`); certifier curve check absent (shape only, ledger GAP G5) |
| Current validators (`interface100`) | Output: basket_in + outpoint-string shape (`:2299-2302`); Certificate: base64 bounds (decoded lengths) + 66-hex pubkey shape (`:2843-2846`) | Result validators require literal `true` — `false` is scheme-Invalid, not a negative answer |
| Execution | **None:** dispatcher has no relinquish case → fallthrough `RespUnsupported` (`:4043-4044`, verified). No `exec_relinquish_*` exists | Host must perform removal/deletion |
| Pure removal logic (`amounts.bend`) | `remove_output` (`:627` silent no-op on bad name) / `remove_output_checked` (`:630-638` fails) / `take_output` (`MoveSourceMissing`) over in-memory wallet | **Disconnected:** never called by either validator track; matches **full candidate equality** (txid+vout+sats+script, `:291-294`) not outpoint-only — host must reconstruct exact candidate |
| Ports | Storage/permission/certificate/module all `Unavailable` (`baskets.bend:501-518`) | Existence/authentication host duties |

Stricter-than-66: `balance ` prefix rejection on tracked names (BRC-112
layer) — a basket legitimately named `balance savings` under BRC-66 text
alone is rejected (justified by later BRC, recorded).

## 3. Correctness argument

Selector validation is correct as far as it goes (widths, prefixes,
normalization, outcome shape). Deletion/removal *semantics* — existence
checks, permission denial, actual store mutation, certificate-store
deletion — have no Bend code path at all: two validator tracks plus an
unconnected in-memory remover that requires more than the selector
carries. The unchecked `remove_output` variant additionally fails
*silently* (wallet unchanged) on invalid names — hosts must use checked
variants (capability assumption says exactly this).

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed selectors/results both generations | No execution contract exists |
| Vectors | Baskets lanes: removal ok/balance-prefixed/casefold/bad-txid/`p `-prefixed, deletion ok/03-prefix/bad-prefix/short-serial/short-type, port-unavailable pins (`contract_fixtures.jsonl:1-12,35-36`); nonbyte boundaries; interface relinquish validation lanes (valid/bad-outpoint/false-result-invalid) | **No performed-removal lane anywhere** (by design — no code path) |
| General proof | Closed laws: removal/deletion fixtures, balance/`p ` rejects; checked-remove name law; remove-exact (`LAWS.bend:4556-4558, 5744-5761, 11410-11412`) | No law for performed removal, not-found, or permission denial |
| Kernel | Reflexivity proofs; not re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `66/basket-removal-and-cert-deletion` is
`delivered-bounded` worded as *"validate reserved prefixes, outpoint
txids, and serial/type lengths"* (assumption: persistence host adapter).
Accurate — provided nobody reads it as removal behaviour.

## 5. Gaps, divergences, and adapter-delegated parts

1. **No execution/persistence on either track** (main gap): authentication,
   existence-or-error, actual basket removal, certificate deletion all host.
2. **Cert deletion shape-only:** no on-curve/existence/revocation/content
   validation; no certificate-store mutation code exists.
3. **Error semantics unrepresented:** denied/not-found `{status,code,
   description}` outcomes have no Bend variants; `false` results are
   scheme-invalid rather than normal negatives.
4. **Selector translation burden:** legacy (txid bytes+vout+normalized
   basket) vs current (outpoint string) vs amounts (full candidate
   equality) — host must reconstruct exact candidate; byte-order deferred.
5. **Silent-no-op trap** in unchecked remove path (§3).
6. Extra-spec `balance ` rejection (justified by BRC-112, recorded).

## 6. Verdict

**Partial — bounded-validation claim accurate, removal/deletion
execution NOT delivered.** Legacy and current selectors/results are
correctly shape-validated; nothing in Bend removes an output from a
basket or deletes a certificate — ports are `Unavailable`, engine
returns `RespUnsupported`, and the only real remover is disconnected
in-memory logic requiring full-candidate reconstruction. The clause is
worded as *validates* under a host-persistence assumption; as a claim
of relinquish *behaviour* it would be false.

## 7. Suggested follow-ups (separate tasks, not done here)

- Wire one track end-to-end in the host adapter (validate → checked
  remove → persist) with performed-removal + not-found/denied lanes.
- Deprecate or loudly fence the silent-noop `remove_output` variant.
