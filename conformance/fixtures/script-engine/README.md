# Script engine fixtures (bsv-plan-script-engine)

Retained 25-lane corpus for the composed real Script execution machine
(`pkgs/script/interpreter.bend`), executed by `conformance/script_engine_driver.mjs`
via `scripts/verify.ps1` step [8/8].

- `fixtures.jsonl` -- 25 lanes (committed)
- `pins.json` -- pinned P2PKH context and signatures (committed)
- `generate_script_fixtures.py` -- regeneration driver (self-checking)

## What the corpus covers

Both Chronicle/Genesis profiles are exercised by policy flags:

- **P2PKH spend end-to-end** -- valid (`Verified`), corrupted signature
  (`Invalid`), corrupted pubkey (`Invalid`), wrong BIP-143 committed amount
  (`Invalid`), raw high-S with `require_low_s` (`Invalid`)
- **2-of-2 multisig** -- valid (`Verified`), non-empty multisig dummy
  (`Invalid`, NULLDUMMY), legacy-profile sig in a FORKID context (`Invalid`)
- **OP_CODESEPARATOR** -- executed separator strips the subscript; the pinned
  signature covers the stripped digest (`Verified`); the same sig over the full
  subscript fails (`Invalid`)
- **Chronicle-gated opcodes** -- `OP_CAT`/`OP_2MUL` executing with
  `chronicle_enabled=false` fail closed to `Unsupported` (never
  consensus-invalid, never verified); the same opcode inside a non-executing
  IF branch is skipped; with `chronicle_enabled=true` the opcode executes
- **Stack ops** -- `OP_ROT` through the canonical `StackOps.rot`; ROT underflow
  (`Invalid`); alt-stack roundtrip and underflow
- **Numeric** -- `OP_ADD`, `OP_DIV` by zero, `NUMEQUALVERIFY` failure
- **Equality** -- `OP_EQUALVERIFY` failure (`Invalid`)
- **Context** -- signature opcodes without an authenticated `SigContext`
  fail closed to `Unsupported:missing-context` (never verified/invalid)
- **Failure shape** -- falsy final top (`Invalid:FalseFinalTop`), reserved
  opcode `0x50` executing (`Unsupported`)

## Why the fixtures are trustworthy

Every pinned signature and digest is **recomputed and asserted** inside
`generate_script_fixtures.py` at regeneration time; any drift aborts
regeneration:

- the pinned BIP-143 digests are re-derived from the pinned transaction
  (double-SHA256 over the BIP-143 preimage, FORKID scope `0x41`);
- the DER signatures (low-S) are verified against the compressed pubkeys with
  python-ecdsa before being written;
- the H160 of pub_a is recomputed and compared;
- the 2-of-2 multisig pubkeys/signatures/digest are recomputed the same way;
- the code-separator lane pins the signature over `encode([OP_CHECKSIG])`
  (subscript after the executed `ab` separator), re-derived at regeneration;
- the P2PKH context is byte-identical to the pinned context used by
  `conformance/fixtures/crypto/checksig.jsonl`.

Expected outcome *classes* are the outcome classes pinned by the bead's
acceptance table (verified / invalid / unsupported), cross-checked by running
the freshly compiled artifact in the gate; `bend PROOF.bend` additionally pins
the four constructor-tag laws (`bsv_plan_script_engine_terminal_kind_*`).

## Regeneration

Requirements: python >= 3.8 and python-ecdsa 0.19.2.

```
python -m pip install --target .scratch/pydeps ecdsa==0.19.2
PYTHONPATH=.scratch/pydeps python conformance/fixtures/script-engine/generate_script_fixtures.py
```

Regeneration asserts every pin before writing; mismatches abort. It writes
`fixtures.jsonl` and `pins.json`. Determinism: no randomness anywhere.

## Honest limits

- The interpreter is **height-free**: upgrade-height selection is not
  implemented; activation is the caller's `Policy` record.
- No stack depth/size caps are enforced (e.g. the 520-item rule); the work
  budget is instruction-counted only.
- `MINIMALIF` / non-minimal push enforcement is not implemented (parser-layer
  doctrine, same as `pkgs/script/binary.bend`).
- Skipped (non-executing) instructions never execute and never activate --
  including `Unsupported` opcodes in skipped branches.
- `OP_ROT` dispatches through the canonical `StackOps.rot`
  ([x,y,z] -> [z,x,y]); the toy evaluator's inverse-rotation branch is never
  routed here.
- Interval/arithmetic analysis of the interpreter's own folds is out of
  scope; the module laws cover the terminal constructors only.
