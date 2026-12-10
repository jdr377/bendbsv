# BRC-21: Push TX — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/scripts/0021.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `bce08d0a03e167ad3409bb592807e7fa0663f28018d7b2a2df8146f48b0fbc35`)
- **Normative dependencies read:** none stated in the spec (44 lines, no
  MUST/SHOULD/MAY language, no opcode definition — a *technique*, not a
  wire format). Bend's reconstruction target is BIP-143/FORKID sighash
  preimages; the only executed covenant is BRC-215's published gate.
- **Bend modules reviewed:** `pkgs/script/covenants.bend` (sole Push-TX
  code, shared with BRC-215), `pkgs/script/sighash.bend`,
  `pkgs/script/signature_ops.bend` (CHECKSIG core).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**bounded validation port;
  generic Push-TX construction absent; spec-invented framing in the
  capability clause**).

## 1. What the BRC requires

A technique for enforcing transactional state inside Bitcoin Script via
ECDSA signature messages (lines 3–5): (S2) the sighash **preimage** is
pushed on the stack as part of the unlocking script — one contiguous
blob, multiple elements, or a partial set completed by the locking
script (line 15); (S3) the current transaction is pushed (line 17);
(S4) a dummy private key is pushed (line 19); (S5) an ECDSA signature is
generated **on-chain within the script** from tx + key (line 21); (S6)
the derived pubkey is pushed (line 23); (S7) `OP_CHECKSIG` checks
signature against pubkey, "ensuring that the current transaction is
valid" (line 25); (S8) enforcement list: input count, sequences,
values, script conditions, next script (line 27). Verified absences:
no `OP_PUSH_TX` opcode, no FORKID/BIP-143 pinning, no size limits, no
error semantics, no OP_RETURN.

## 2. Bend implementation map (`pkgs/script/covenants.bend`)

| Spec step | Bend definition (`file:line`) | Notes |
|---|---|---|
| S2 contiguous preimage push (equality) | `push_tx_preimage` reconstructs BIP-143/FORKID preimage (scope 65) from caller `SigContext`; `check_push_tx_preimage` byte-compares pushed value (`covenants.bend:257-288` per research) | FORKID context required, else `UnsupportedActivation{}` — spec never mentions FORKID |
| S2 multi-element / partial+locking completion | **Absent** — library path accepts exactly `[Push, Push(preimage)]` (+ optional wrapped `0`), minimal pushes only (`:332-345`) | Bare single-push gate form works only by bypassing the check (runner path) |
| S3–S6 push tx / dummy key / on-chain sign / derive pubkey | **No generic primitives.** Exists only inside the opaque published 942-byte BRC-215 Part-A script constant, executed by the generic interpreter (`:44-82, 376-381`) | No signing function is invoked in `covenants.bend` |
| S7 CHECKSIG | Generic interpreter/`SigOps.checksig` (`interpreter.bend:505-506`, `signature_ops.bend:546-547`) | Real when gate script executes |
| S8 enforcement list | Implicit: BIP-143 preimage commits to version/prevouts/sequences/outputs/outpoint/scriptCode/amount/locktime/scope — any field change breaks equality (`sighash.bend:21-36, 274-302`); BRC-215 deadline checks add single-input/sequence/locktime rules (`covenants.bend:311-330`) | Enforcement is by preimage commitment, sound |
| Context authenticity | `SigContext` is caller-supplied trusted fields (`signature_ops.bend:115-116`); only the conformance runner builds it from a deserialized wire tx | §5.4 |

Two execution paths: `delayed` (off-chain equality pre-check in Bend
before `evaluate_script`, short-circuits on mismatch) and `script`
(runner executes gate directly, renders preimage hash into expectation,
no equality check).

## 3. Correctness argument

The validation half is sound: reconstructing the FORKID BIP-143 preimage
from the actual spend context and byte-comparing the pushed preimage
proves the pushed blob commits to *this* transaction's full field set —
any tamper (amount, output, sequence…) breaks equality, which is
exactly the S8 enforcement list. The construction half (S3–S6) has no
Bend counterpart: on-chain signing exists only as executed bytes of one
published covenant script. Note the execution-semantics inversion: in
the spec the guarantee is purely on-chain; the Bend `delayed` path
additionally pre-validates off-chain against a caller-supplied context
whose authenticity the spec never needed (on-chain there is no context
to trust) — sound belt-and-braces, but a host duty the spec doesn't impose.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed errors `UnsupportedActivation/SighashFailure/PreimageMismatch` (invented taxonomy, spec defines none) | No construction API to contract |
| Vectors | 92 covenants lanes, **all BRC-215-provenanced** (generator declares BRC-215 vectors from the pinned BRC-215 text): 72 `script`, 12 `delayed`, 8 `template`. Relevant: `brc215-delayed-amount-changed`/`-output-changed` → preimage-mismatch (the equality check); foreign-preimage script lanes → invalid (on-chain idiom) | **One of two capability-cited fixtures (`brc215-template-split-0`) is a template byte-equality lane exercising no preimage at all** — yet it is also the gate's negative-control lane. BRC-21 fixture evidence effectively rests on the delayed mismatch lanes |
| General proof | Exactly one BRC-21 law: quantified non-FORKID rejection ∀preimage (`bsv_plan_covenants_non_forkid_preimage_rejected`, `LAWS.bend:11615-11617`) | **No law for preimage-equality soundness** (match accepted / mismatch rejected under FORKID) |
| Kernel | Reflexivity proof for the FORKID law (`PROOF.bend:8942-8943`); not re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `21/push-tx-preimage-validation` is
`delivered-bounded` with assumption "Bounded OP_PUSH_TX preimage check
in covenants.bend; arbitrary custom covenant authoring remains
application code." The clause text's "OP_PUSH_TX … enforces
SIGHASH_FORKID" names an opcode/regime **the spec never mentions** —
invented framing (see §5.2). `brc-coverage.json` still lists BRC-21 as
`planned` (status tension). No dedicated requirements ledger exists for
covenants. Module is **not** in the public `library.bend` graph
(reachable only via the conformance runner).

## 5. Gaps, divergences, and adapter-delegated parts

1. **Validation ≠ construction:** no builder pushes preimage + tx +
   dummy key for an arbitrary locking script; S3–S6 survive only inside
   the BRC-215 Part-A constant. Arbitrary covenant authoring is
   application code (assumption-conceded).
2. **Invented framing:** "OP_PUSH_TX" opcode and FORKID mandate are
   Bend-side vocabulary. A legacy-sighash preimage — legal under the
   spec's silence — is rejected `UnsupportedActivation`.
3. **Fragmentation absent:** spec explicitly allows multi-element and
   partial+locking completion (line 15); library accepts one contiguous
   minimal push in a fixed 2-push shape.
4. **Context-trust inversion** (§3): off-chain pre-validation is sound
   only if the host's `SigContext` is authentic — an adapter duty the
   on-chain technique doesn't have.
5. **Evidence mis-scope:** all 92 lanes are BRC-215; one of two cited
   BRC-21 fixtures never touches a preimage (§4).
6. No size limits of its own (mirrors spec silence); only shape +
   equality + interpreter budget.

## 6. Verdict

**Partial — delivered-bounded as a validation port, not as the BRC-21
technique.** Reconstruct-FORKID-preimage + byte-compare + execute real
BRC-215 gate spends is real and fixture-backed (12 delayed lanes incl.
mismatch controls, 72 script lanes). Generic construction, fragmented
pushes, and on-chain signing for arbitrary scripts are absent by design,
and the capability clause's "OP_PUSH_TX/FORKID" framing invents spec
language that doesn't exist. Quote the bounded claim with its assumption.

## 7. Suggested follow-ups (separate tasks, not done here)

- Add an equality-soundness law (matching accepted / mismatching
  rejected under FORKID) and replace the template-split citation with a
  preimage lane in `21`'s evidence.
- Correct the clause text to describe the narrowing honestly (no opcode
  is defined by BRC-21); consider a covenants requirements ledger.
