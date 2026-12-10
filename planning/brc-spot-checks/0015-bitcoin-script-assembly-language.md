# BRC-15: Bitcoin Script Assembly Language — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/scripts/0015.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `fb5c5f1536c01daf537fb1e22950b5aeade8570c70cc3db086f2c5a03fcf6437`)
- **Normative dependencies read:** BRC-106 (the later ecosystem ASM
  standard whose opcode table/aliases Bend reuses — BRC-15's text never
  cites it; it calls itself a discussion-starter, 0015.md line 13).
- **Bend modules reviewed:** `pkgs/protocols/asm.bend` (BASM grammar,
  lines 18–29 of its header keep the two grammars separate; verified).
  There is no `pkgs/script/asm.bend`.
- **Review date / mode:** 2026-12-09; inspection only (module header and
  BASM fixture lane ids re-verified directly). No code changed, no gate re-run.
- **Status:** spot-checked with findings (**`.basm` pipeline conforms
  boundedly; lexicon borrowed from BRC-106; no flow validation**).

## 1. What the BRC requires

Syntax (0015.md lines 21–25): opcodes uppercase **without** `OP_` prefix
(`CHECKSIG`); data as strings, hex values, or template variables;
whitespace separation/indentation; `#` comments to end of line;
`.unlock`/`.lock` boundaries. Data types (lines 42–45): numerics "as
their corresponding opcodes, or in hexadecimal"; strings single-quoted;
hex lowercase without `0x`; templates in angle brackets. Flow control
`IF … ELSE … ENDIF` (line 55, worded "should", no validation rules).
Pipeline (lines 75–82): obtain template values → substitute → strip
comments → compute PUSHDATA → strings to hex → opcode names to bytes →
remove `.unlock`/`.lock` → remove whitespace. `.basm` is a file
extension (lines 67–69) — host concern.

## 2. Bend implementation map (`pkgs/protocols/asm.bend`, BASM half)

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| Bare uppercase opcode names | `basm_opcode_from_name` prepends `OP_`, table lookup (`asm.bend:886-888` per research); non-hexish words classify as `BasmOp` (`:793-855`) | **Lexicon is BRC-106's table**, imported by design (ledger `asm.md:89`) |
| `.unlock`/`.lock` boundaries stripped | Exact-match classify, emit no bytes (`:848-849, 921-924`); other `.foo` → `BadBasmToken` | Spec example pinned as law (below) |
| `#` comments stripped | `strip_comments` before tokenization (`:703-721, 857-858`) | |
| Single-quoted strings → UTF-8 pushes | Closing-quote + min-length checks, UTF-8 encode (`:852-853, 915-916`) | Whitespace-first tokenization: strings with spaces/`#` break (§5.3) |
| Lowercase hex pushes, no `0x` | Lowercase-only hexish test + decoder (`:192-197, 745-775`); uppercase/`0x…` fail name lookup; odd length rejected | Stricter than tolerant assemblers, faithful to lines 21/44 |
| `<template>` substitution | Requires `>` + min length, first matching binding wins, unbound → `UnboundTemplate{}`, bound bytes checked (`:850-902`) | Bindings host-supplied (`:90-91`) |
| Numerics as opcodes (`2 3 ADD`) | 1-digit and 10–16 tokens become `BasmOp` (`:729-791`) | Law: `2 3 ADD → [82,83,147]` (`LAWS.bend:7182-7183`) |
| `IF/ELSE/ENDIF` | Names resolve like any opcode; **no nesting/structure validation** | Ledger AMBIGUITY A6/GAP G1 |
| Pipeline (substitute→strip→PUSHDATA→bytes) | `basm_parse`/`basm_assemble_text` (`:974-985`); minimal PUSHDATA (`:259-278`); strings→UTF-8 bytes directly (no hex intermediate) | String→hex step is host/recorded ADAPTER (ledger `:96`) |

Extra vs spec: `TRUE`/`FALSE`/digit aliases (BRC-106 heritage,
`:341-358`); Reserved/Pseudo/Invalid names assemble fine (bytes, not
executable — recorded).

## 3. Correctness argument

Assembly is tokenize → classify → substitute → minimal-push encode.
Each spec token class maps to exactly one `BasmToken` arm, comments and
boundaries emit no bytes, templates substitute before encoding, and data
pushes use the shared minimal-PUSHDATA encoder — so assembled output is
the canonical minimal-push serialization of the token stream, matching
the pipeline of lines 75–82 modulo the two recorded shortcuts (strings
go straight to UTF-8 bytes instead of via hex, which is byte-identical;
opcode names resolve through BRC-106's table, a superset lexicon).
Execution semantics are explicitly out of scope (module header `:41-43`):
this boundary produces bytes, it does not evaluate them.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | `BasmToken` sum type (`asm.bend:81-88`); typed errors (`BadBasmToken`, `UnboundTemplate`) | No IF-structure or execution contract |
| Vectors | `basm-*` lanes (`conformance/fixtures/asm/contract_fixtures.jsonl:20-30`, ids verified): assemble unlock/lock (expected `0301020376a9ac`), string/hex pushes, template-unbound, unknown-name, comment/boundary stripping, digit opcodes, UTF-8 multibyte string, odd-hex reject, unterminated string | Spec's full-pipeline example is pinned *simplified* (no `<hash>` push); flow-control example (0015 lines 59–65) has no dedicated lane |
| General proof | Closed laws per token class (`LAWS.bend:7170-7219`): assemble vector, `'yes'`, `'€'` UTF-8, `2 3 ADD`, unbound template, unknown name, odd hex; quantified `asm_encode` nonbyte rejection (`:15579-15582`) | Cited capability evidence is only *one* fixture + *one* law (`basm-string-utf8-multibyte`) — much narrower than the suite that exists |
| Kernel | Reflexivity proofs for closed laws; manifest bounded | Inspection-level verdict only |

Repo cross-check: `capability-evidence.json` clause `15/cl-15-basm` is
`delivered-bounded` ("Execution semantics … not evaluated; only text
boundaries and roundtrip preservation") under the title "ASM v1 /
.basm-adjacent text grammar (BRC-106 current family)" — Bend's framing,
accurately describing the borrowed lexicon.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Lexicon provenance:** opcode names/aliases come from BRC-106, which
   BRC-15 never cites. Harmless superset for assembly (bytes out), but a
   strict BRC-15-only reader has no table in the spec to check against —
   conformance here means "BRC-15 grammar + BRC-106 lexicon."
2. **No flow-control validation:** unbalanced `IF/ELSE/ENDIF` assemble
   fine (interpreter validates at execution). Spec's "should" carries no
   rules, so this is a bounded-scope choice, recorded as GAP G1.
3. **Quoted strings are single-token only:** whitespace-first
   tokenization with pre-strip of `#` comments and no quote awareness
   means `'hello world'` or `#` inside quotes mis-assembles. Spec only
   exemplifies single-word strings — probable divergence beyond the
   exemplified grammar, not fixture-pinned either way.
4. **Decimals >16 are not decimal pushes:** even digit runs become hex
   pushes, odd runs are refused (recorded choice for the spec's ambiguous
   line 42). Only the `2 3 ADD` form is pinned.
5. **Strictness beyond tolerant assembly:** uppercase hex, `0x` prefixes,
   and lowercase opcode names all refuse (faithful to lines 21/44).
6. **Host-bound steps:** obtaining template values, `.basm` file
   handling, and the string→hex intermediate step remain adapter duties
   (ledger rows); execution is out of scope by design.

## 6. Verdict

**Conforms (delivered-bounded) as a `.basm` assembler.** The pipeline —
templates, comments, boundaries, quoted strings (UTF-8), lowercase hex,
digit opcodes, minimal PUSHDATA — is implemented and law/fixture-pinned
within the bounded scope the capability ledger states. Bounds: opcode
lexicon imported from BRC-106, no IF-structure validation, quoted
strings effectively single-token, decimals >16 reinterpreted as hex,
and no execution semantics at this boundary.

## 7. Suggested follow-ups (separate tasks, not done here)

- Widen `cl-15-basm` cited evidence to the existing `basm-*` lanes/laws
  (currently one fixture + one law understates the suite).
- Decide quoted-string tokenization (quote-aware lexer) or record
  single-token strings as the supported grammar in the ledger.
