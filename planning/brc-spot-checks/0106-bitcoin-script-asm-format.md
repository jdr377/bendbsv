# BRC-106: Bitcoin Script ASM Format — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/scripts/0106.md`
  (172 lines; pinned SHA-256 in `planning/brc-coverage.json`:
  `13e7a753c813ceff241b443bdc7d46327cc826840e31c876bc52b8f31a132065`)
- **Normative dependencies read:** BRC-14 (binary/hex formats — sole
  reference, line 172), BRC-15 (separate `.basm` grammar hosted in same
  module, not referenced by 106).
- **Bend modules reviewed:** `pkgs/protocols/asm.bend`
  (`asm_encode :639`, `asm_decode :696`, `asm_opcode_canonical_name
  :360`, `asm_chronicle_restored :280` — verified). In public
  `library.bend` (advertised byte-exact, `:130,143` per research).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**strongest of batch; codec
  faithful, capability binding points at wrong evidence**).

## 1. What the BRC requires

Deterministic cross-library ASM translation (7, 11, 17) on top of
BRC-14 formats (18). Additions over 14 (15 `.basm` is separate): boolean
pair canonicalization — emit `[OP_FALSE,OP_TRUE]` for `0x00 0x51`,
"Not: OP_0 OP_1" (19–25); parse aliases to same byte
`parseASM("OP_0")===parseASM("OP_FALSE")→0x00` (31–40); emit most
readable spelling always (41–47). Full opcode→hex table with
Legacy/Chronicles columns (48–169): PUSHDATA range `0x01–0x4b` (53),
Reserved `0x50/0x89/0x8a` (58,115–116), Pseudo `0xfd/0xfe` (167–168),
Invalid `0xff` (169), 8 Chronicle-only opcodes (VER, VERIF, VERNOTIF,
2MUL/2DIV, SUBSTR/LEFT/RIGHT).

## 2. Bend implementation map

| Requirement | Bend definition (`asm.bend`) | Notes |
|---|---|---|
| Canonical `OP_FALSE`/`OP_TRUE` emission | Table entries `{0,"OP_FALSE"}/{81,"OP_TRUE"}` (`:292-293`); `asm_opcode_canonical_name :360` (verified); `asm_token_text :586-591` | |
| Alias parse (OP_0/OP_1) | `alias_adjust :341-358`; decode routes `OP_` tokens (`:661-669`) | |
| Full table + Chronicle set | `asm_opcode_table` (`:292-293`); chronicle list `[98,101,102,141,142,179,180,181]` (`:280-281`, verified) | Spot-matched per research |
| Status taxonomy | `asm_opcode_status` Reserved/Invalid/Pseudo/DisabledInLegacy (`:70-75,363-389`); reserved/invalid/pseudo lists (`:283-290`) | Era policy per output is host/interpreter |
| Codec | `asm_encode :639` via strict binary parser; decode re-encodes minimal PUSHDATA (`:647-697`); push tiering 75/255/65535 (`:259-275`) | Round-trip byte-exact only for minimal-push scripts (labelled ambiguity) |
| BRC-15 separation | `.basm` own tokenizer (`:844-888`); header "TWO GRAMMARS, NEVER UNIFIED" (`:8-29`) | SASM not implemented (`:52`) |

## 3. Correctness argument

Canonicalization is table-driven totality: every byte maps via the same
table to its readable name, aliases normalize before lookup, and
re-encoding uses minimal push headers — so decode(encode(x)) is
byte-exact exactly on minimal-push scripts, the spec's intended domain.
Status classification (reserved/invalid/pseudo/chronicle) is list-membership
over exact opcode sets transcribed from the spec table.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed token/error taxonomy, two-grammar separation | Unnamed bytes 0xbd–0xfc refused both ways (local) |
| Vectors | 33 contract lanes (encode false, alias equivalence, era, reserved/pseudo/invalid) + 8 verified cases incl non-byte reject | Oracle "pinned local BRC text" (no external SDK oracle) |
| General proof | Closed laws only (encode/alias/refusals/era); header admits "no universal claim" (`LAWS.bend:7091`); 1 quantified non-byte law (ledger) | No quantified round-trip/codec theorem |
| Kernel | Reflexivity proofs; not re-run here | Inspection-level verdict only |

Repo cross-check (**binding defect**, main finding): clause `106/asm-structure`
("opcode steps rewrite stack…") binds opcode-step laws, **not** this codec;
`capabilities.json` shows `fixtures_cited: []`, 4 step laws only. Yet
`library.bend` advertises ASM encode/decode delivered byte-exact. Code is
ahead of its registered evidence — rebind clause to codec lanes/laws.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Evidence binding mismatch** (§4): capability record does not evidence the shipped codec.
2. `OP_PUSHDATA` generic name absent (table starts at PUSHDATA1) → decode `UnknownOpcode{}`; spec row is range label, low impact.
3. `OP_RETURN`-tail scripts fail encode (`ReturnTail→UnknownOpcode`, `:543-544`).
4. Uppercase hex pushes rejected (lowercase-only, recorded ambiguity A5).
5. Unnamed bytes 0xbd–0xfc refused (A3); non-minimal pushes don't round-trip (A1) — all labelled local.
6. Era/activation policy, template binding, `.basm` IO host-side.

## 6. Verdict

**Delivered-bounded, strongest of the 106–115 group.** Canonical emission,
alias parse, table, and statuses faithfully implemented and lane-pinned.
Reservation is evidence-tier only: capability-evidence for 106 binds
opcode-step semantics instead of the ASM codec it ships in `library.bend`;
`fully_conformant: false` stands. Rebind before citing.

## 7. Suggested follow-ups (separate tasks, not done here)

- Rebind clause 106 to asm codec fixtures/laws; add `OP_PUSHDATA` alias + OP_RETURN tail handling if desired.
