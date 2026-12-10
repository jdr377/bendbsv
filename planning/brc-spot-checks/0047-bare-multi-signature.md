# BRC-47: Bare Multi-Signature — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/scripts/0047.md`
  (46 lines; pinned SHA-256 in `planning/brc-coverage.json`: `53a4e128b590880285188b6dc976454b6c00b1e41375960617f3632c6317a7e2`)
- **Normative dependencies read:** none beyond CHECKMULTISIG consensus
  semantics. Spec silence is load-bearing: no M/N bounds, pubkey/sig
  encodings, or canonical-push rules are stated — all Bend bounds are
  local policy (module header `templates_extra.bend:26-32`).
- **Bend modules reviewed:** `pkgs/script/templates_extra.bend`
  (builder/recognizer/unlock), `pkgs/script/signature_ops.bend`
  (CHECKMULTISIG execution), `pkgs/script/interpreter.bend` (dispatch).
- **Review date / mode:** 2026-12-09; inspection only (entry points
  re-verified). No code changed, no gate re-run.
- **Status:** spot-checked with findings (**template + generic execution;
  execution is not template-restricted**).

## 1. What the BRC requires

Lock exactly `<M> <pubkey1>…<pubkeyn> <N> OP_CHECKMULTISIG`
(lines 13–22; 2-of-3 example 26–32). Unlock exactly
`OP_0 <sig1> <sig2>` (lines 34–38): the OP_0 dummy is **required** due
to the CHECKMULTISIG extra-item bug (line 40). Semantics: OP_CHECKMULTISIG
verifies sigs against pubkeys meeting the minimum (line 44). Privacy
trade-off noted (line 46).

## 2. Bend implementation map

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| Lock builder: SmallInt M/N, `1≤M≤N≤16`, keys==N | `multisig_lock_bytes` checks then `[80+m] ++ keys ++ [80+n,174]` (`templates_extra.bend:709-735`; entry `:732`, verified) | Keys minimal-push encoded; **builder never SEC-validates keys** (accepts any blob) |
| Lock recognizer (strict template) | SmallInt 1..16 head, direct nonminimal=false 33..65B keys **with full SEC decode**, counts checked, exact `OP_CHECKMULTISIG` end (`:751-874`) | Stricter than builder — builder can emit locks its recognizer rejects |
| Unlock builder: OP_0 dummy first, DER sigs | `[0] ++ sigs`, each 9..73B DER-valid (sighash split), ≤16 sigs (`:876-941, 1206`, verified unlock entry) | **No M in type:** sig count vs M unchecked; empty sig list → just `[0]` |
| Execution: pop N/keys/M/sigs/dummy, match in order, burn semantics | `checkmultisig` flow (`signature_ops.bend:552-759` per research): M>keys-present rejects, dummy pop required, empty sig → false (burns key), exhausted sigs → True without inspecting remaining keys | Real sighash+ECDSA; counts decoded as ScriptNumbers, not SmallInts |
| Dummy emptiness | **Policy-gated:** `NullDummy` error only when `ctx.null_dummy=True`; flag off → any dummy bytes pass (`signature_ops.bend:631-645`; lane `multisig-dummy-policy-disabled` → verified) | Spec's "OP_0 required" only conditionally enforced |
| Template bounds at execution | **None:** M=0, N>16, non-SmallInt counts accepted subject to ScriptNumber policy; uninspected trailing keys never SEC-checked (law-pinned `…_no_signature_skips_uninspected_key`, `LAWS.bend:11283-11284`; commitment-tail lane verifies a lock recognizer would reject) | Deliberate consensus semantics — execution ≠ template |

Engine requires authenticated `SigContext` (else unsupported, never
verified); policy flags (null_dummy/low_s/chronicle) are authoritative
over caller context (`interpreter.bend:30-32, 550-555, 1050-1067`).

## 3. Correctness argument

Template layer is exact: builder emits spec-shaped locks with local
M/N/key-count policy; recognizer enforces the same plus SEC validity.
Execution layer is correct *generic* CHECKMULTISIG consensus semantics
(real sighash/ECDSA, ordered matching, dummy pop, NULLDUMMY gate under
policy, strict DER/SEC gates per tried pair). The composition claim
"execution enforces BRC-47 template" is false by design: the interpreter
knows nothing of templates, so locks outside the template (M=0, N>16,
garbage trailing keys, non-SmallInt counts) can verify. That's correct
consensus behaviour — but BRC-47 conformance must be claimed at the
template layer only, with execution credited as generic CHECKMULTISIG.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed `MultisigLock/Unlock`; module doctrine "recognition NEVER implies spend validity" (`templates_extra.bend:44-46`); capability report construction-only | Builder/recognizer asymmetry (§2) |
| Vectors | Script-engine: `multisig-2of2-valid`, `-bad-dummy` (NullDummy under policy), `-wrong-profile`, `-dummy-policy-disabled`, `-empty-signature`, `-commitment-tail` (`fixtures.jsonl:6-8,27,51,54`); crypto stack lanes `checkmultisig-2of2-{valid,nonempty-dummy,wrong-profile-sig}` (`checksig.jsonl:14-16`) | No dedicated lane for M=0/N>16/builder-SEC-gap behaviours (execution accepts, template rejects — by design) |
| General proof | Closed: exact 2-of-3 lock bytes (synthetic keys), short-stack/nonempty-dummy/negative-N/M>N execution rejects, uninspected-key skip, non-DER unlock reject (`LAWS.bend:2586-2588, 4217-4231, 11283-11296`); header admits accept lanes exceed normalizer → JS fixtures | No ∀-quantified CHECKMULTISIG correctness law |
| Kernel | Reflexivity proofs for closed laws; not re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `47/bare-multisig` is `delivered-bounded`
("valid 2-of-2 spend and wrong-profile rejection"; assumption: full
sighash matrix not claimed) but binds only generic swap/sighash laws —
not the multisig laws that actually exist.under-cites.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Recognition ≠ execution acceptance** (§3): recognizer rejects
   non-SEC keys/count violations execution happily verifies past
   (commitment-tail lane). Deliberate, but must be stated wherever
   "BRC-47 verified" is claimed.
2. **Dummy rule split:** construction always emits OP_0 and execution
   always pops an extra item, but *emptiness* only under `null_dummy`
   policy — spec's required OP_0 fully enforced only with flag on.
3. **No template bounds at execution:** M=0 succeeds via sigs-exhausted
   path; N>16/non-SmallInt accepted per ScriptNumber policy.
4. **Builder/recognizer asymmetry:** builder accepts non-SEC keys and
   any sig count (incl. zero sigs → `[0]` unlock); recognizer requires
   full SEC decode. Builder emits unrecognizable locks.
5. **Evidence binding weakness:** capability binds generic laws, not
   the multisig-specific laws present.

## 6. Verdict

**Delivered-bounded (template + generic execution); not
template-restricted execution.** Builder/recognizer for the exact
bare-multisig lock exist with local M/N/key policy, and OP_CHECKMULTISIG
executes for real. The template rules live only in the template layer —
execution is generic consensus semantics (uninspected keys, policy-gated
dummy, no M/N bounds). Capability claim is honest about the composite
lane scope; cite the multisig laws actually present, and never claim
"BRC-47 verified" from execution alone.

## 7. Suggested follow-ups (separate tasks, not done here)

- SEC-validate keys in the builder (parity with recognizer) or document as deliberate.
- Rebind clause 47 evidence to the multisig-specific laws/lanes.
