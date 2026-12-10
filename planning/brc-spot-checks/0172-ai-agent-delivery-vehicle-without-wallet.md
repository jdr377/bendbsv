# BRC-172: Giving an AI Agent Control of a Delivery Vehicle Without a Wallet — Spot Check (Fence)

- **BRC text:** `ReferenceRepos/BRCs/state-machines/0172.md` (386 lines)
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `9cf73611c41e99dbc61276595d7d518f0fbf2540e26b169d8bd8723a29233879`.
  Spec admits: "No delivery vehicle has been built", 241.)
- **Normative dependencies read:** BRC-171 fixed-width state (battery
  layout substrate), BRC-60 (same module).
- **Bend modules reviewed:** driver slice of
  `pkgs/protocols/state_machines.bend` (`DriverPolicy :113-116`,
  ports `:122-171`, verifier `:291-357` per research). Not public graph beyond module.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**FENCE (bounded), narrowest of batch: keyed-driver verifier only; vehicle/covenant/wallet all unavailable ports**).

## 1. What the BRC requires

Tick: one input (preimage unlocking), out0 first, no funding input
(64–70). Preimage-validated successor; driver authority = advancing only,
value-directing needs distinct key, no implicit admin (78–99). Value
**floor** `out0.value ≥ V−MAX_FEE` never equality; top-up valid tick;
extraction-surface warning (103–126). `MAX_FEE` MUST derive by
serializing/measuring worst-case spend before genesis broadcast
(132–145,224–226). Bounded step recomputed by covenant itself (158–163);
flat-but-resumable, burn rules incl. ownerless-must-not-burn (167–182).

## 2. Bend implementation map

| Requirement | Bend disposition (`state_machines.bend`) | Notes |
|---|---|---|
| Policy record | `DriverPolicy{source,scriptCode,fuel,max_fee,successor,driver_key}` all caller-authenticated (`:113-116`) | Trusted inputs, not derived |
| Vehicle/wallet/covenant execution | **Unavailable ports:** `vehicle_action()` etc. (`:122-171`, `:137,154,171`) | Actuation absent by design |
| Driver verifier (real) | Two-push unlocking, ForkID scope `65‖193`, preimage reconstruction + DER ECDSA (`:291-321`); floor via borrow-or-≤ flags (`:323-338`); full tick parse/binding (`:335-357`) | Genuine slice |
| MAX_FEE derivation, successor rule, covenant step, burn/ownerless, distinct-key enforcement | **Absent:** successor_script/max_fee trusted policy inputs (ledger `state-machines.md:41-56`) | Covenant core missing |
| Trap | `covenant_execution_unavailable` law (`LAWS.bend:10752-10753`) is port marker, not execution evidence | Name trap |

## 3. Correctness argument

Verifier arithmetic is sound for its slice: preimage reconstruction
binds unlocking to successor script, ForkID scoping correct, floor
inequality (≥ V−MAX_FEE) checked with borrow flags — never equality,
matching spec. Authority separation (driver≠value-director) is *assumed*
inverted: policy inputs are caller-authenticated, so Bend cannot prove
distinct-key or no-admin properties; it checks signatures against
supplied keys.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed DriverPolicy + tick records | No battery/vehicle types |
| Vectors | 18 driver cases (recorded `state-machines.md:58-65`) | Supplied-policy predicates |
| General proof | Narrow quantified: missing-policy→MissingDependency ∀tx; empty-tx→Invalid ∀policy (`LAWS.bend:10738-10744`); port law closed | Gate laws only |
| Kernel | No gate re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `walletless-agent-vehicle-policy-validation`
(`delivered-bounded`; assumption fences vehicle actuation + wallet
authority) accurate. Ledger concurs successor/MAX_FEE trusted.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Vehicle absent** (main finding): no battery covenant built/executed, no tick broadcasting, no halting/resume/burn semantics in code.
2. Host/deployer: MAX_FEE worst-case measurement pre-genesis, successor script authoring, distinct owner/driver key custody, vehicle sensing/actuation.
3. Spec itself unbuilt (241) — Bend slice is appropriately anticipatory; do not upgrade.

## 6. Verdict

**FENCE (bounded), narrowest of the five.** Real ForkID driver-signature/
floor verifier over caller-authenticated policy; walletless-agent
covenant itself host/deployer-resident. Research prompt's
"likely no implementation" hypothesis disproved for keyed-driver slice,
confirmed for vehicle/battery proper.

## 7. Suggested follow-ups (separate tasks, not done here)

- Keep port-marker laws clearly labeled non-evidence of execution.
- If vehicle built: MAX_FEE measurement + successor derivation as deployer tooling with lanes.
