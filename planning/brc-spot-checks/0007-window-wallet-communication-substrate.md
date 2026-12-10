# BRC-7: Window Wallet Communication Substrate — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/wallet/0007.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `839e926a043ea0f5f335521fc4b20131da822251572ee5d657dc086e3a2b9a25`)
- **Normative dependencies read:** BRC-100 (current method set per status
  note, 0007.md line 19).
- **Bend modules reviewed:** `pkgs/protocols/substrates.bend` (sole
  substrate module), `library.bend`, `adapters/consumer/`, `cli/`
  (absence searches).
- **Review date / mode:** 2026-12-09; inspection only. No code changed, no
  gate re-run.
- **Status:** spot-checked with findings (**name table only; substrate
  not implemented** — the thinnest of the BRC-5/6/7 claims).

## 1. What the BRC requires

- After the browser verifies user authentication, an object labeled
  `CWI` "should be added to the window object" (line 25).
- `window.CWI.<functionName>(...)` call surface (lines 30–54; function
  table historical per status note line 19 — current injections SHOULD
  expose BRC-100 methods, e.g. `acquireCertificate`/`listCertificates`
  replacing `createCertificate`/`findCertificates`).
- All required parameters are provided in **an object** to the CWI
  functions (line 58), e.g. `getPublicKey({identityKey:true})`,
  `encrypt({plaintext, protocolID, keyID})` (lines 60–74).
- Expose BRC-100 methods on the window object in a CWI-compatible object
  (line 78).

The normative content is thus object injection + auth gating + a
parameter-object call surface. There is no mathematics.

## 2. Bend implementation map

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| Function-name whitelist (current BRC-100 names; legacy aliases rejected) | `window_cwi_name_ok(+s) = call_name_valid(s)` (`pkgs/protocols/substrates.bend:197-198`); shared 28-name table (`:122-181`) | One-line alias to the generic name check |
| Substrate kind tag | `SubstrateWindowCwi{}` (`substrates.bend:30`), `content_type_ok` constantly `False` for it (`:194-195`) | Tag only |
| `window.CWI` injection, auth gate, param-object handling, dispatch, async semantics | **Absent** — header disclaims window injection (`substrates.bend:14-18`); no matches in `adapters/consumer/`/`cli/` (searched); not in `library.bend` graph (verified) | Ledger rows correctly mark all of these ADAPTER/GAP (`planning/requirements/substrates.md:66-71`) |

False-positive trap avoided: `EpWindow{}` in
`pkgs/protocols/wallet_discovery.bend:155-163` is a BRC-185 endpoint-type
*label*, not a BRC-7 transport (that module states no DOM access).

## 3. Correctness argument

There is almost nothing to prove: `window_cwi_name_ok` is definitionally
the BRC-100 method-name whitelist with legacy aliases excluded. That
whitelist correctly implements the status note's deprecation (line 19)
at the name level. Everything else the BRC requires — injection timing,
authentication, parameter objects — has no Bend representation, so no
correctness argument beyond the name table is possible.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Name-table alias (`substrates.bend:197-198`) | No object/param representation exists |
| Vectors | Two lanes total: `sub-window-function-known` (`getPublicKey` valid), `sub-window-legacy-alias` (`createCertificate` invalid) — `conformance/fixtures/substrates/contract_fixtures.jsonl:16-17`, runner `:114-117` | Both exercise only `call_name_valid` |
| General proof | None specific: only the shared closed law `bsv_plan_cat_substrates_legacy_alias_rejected` (`LAWS.bend:8810-8811`), which is about `call_name_valid`, not `window_cwi_name_ok` | Thinnest evidence of the three substrates |
| Kernel | Shared reflexivity proof; manifest `quantified: false, kernel_checked: false` | Inspection-level verdict only |

Repo cross-check: `capability-evidence.json` clause `7/cl-7-window` is
`delivered-bounded` with the candid assumption "The window.CWI injection
and auth session are host adapters; only the name table is pinned."
`capabilities.json`: `wire_compatible: false`, `fully_conformant: false`.

## 5. Gaps, divergences, and adapter-delegated parts

1. **The substrate itself is absent:** no `window` object creation/
   injection/removal, no authentication gate (line 25), no
   parameter-object handling (line 58), no per-function dispatch. The
   reference TS SDK's Proxy-wrapped `window.CWI` implementation is
   interop evidence only; nothing equivalent ships in
   `adapters/consumer/` (direct worker-opcode calls instead) or `cli/`.
2. **Auth-session semantics** (when injection is permitted) are entirely
   host policy with no Bend hook — an adapter implementing injection
   must invent this boundary itself.
3. The name whitelist is a duplicated literal table (see 0005 doc §5.4);
   drift risk shared with BRC-5/6.

## 6. Verdict

**Name-table only; window substrate not implemented.** "Delivered-
bounded" is accurate solely as a statement about a string whitelist
(pinned current names, legacy alias rejected), two fixtures, and one
shared closed law. BRC-7's actual requirements — `window.CWI` injection
after authentication and the parameter-object call surface — do not
exist in this repo in any layer. The capability ledger's own assumption
says exactly this; the status must not be quoted without it.

## 7. Suggested follow-ups (separate tasks, not done here)

- If a browser adapter is ever built, it owns injection timing, auth
  gating, and param-object → typed-request conversion, with DOM-level
  fixtures rather than name strings.
