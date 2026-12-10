# BRC-14: Bitcoin Script Binary and Hex Formats — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/scripts/0014.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `fcf24dfc188c686cb9ae1780eb00f0f8fd9b3a0d87a1dae2a49fb8d90aea16c0`)
- **Normative dependencies read:** BRC-106 (opcode table/push thresholds
  the binary grammar actually comes from; BRC-14 itself does not define
  them numerically), BRC-15 (distinct ASM flavour, line 35 of 0014:
  "Not to be confused with the full BRC-15 Assembly Language").
- **Bend modules reviewed:** `pkgs/script/binary.bend` (codec),
  `pkgs/primitives/bytes.bend` + `pkgs/protocols/common.bend` (generic
  hex), `pkgs/protocols/asm.bend` (ASM flavour of BRC-14),
  `pkgs/script/templates.bend` (minimal-push encoder).
- **Review date / mode:** 2026-12-09; inspection only (binary grammar
  header and ASM fixture lane ids re-verified directly). No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**binary format conforms;
  hex is generic-only; SASM unimplemented**).

## 1. What the BRC requires

A short descriptive standard naming three formats (0014.md lines 1–53):
**Binary** — byte series, one byte per opcode, arguments as subsequent
bytes (example `76 a9 14 … 88 ac`); **Hex** — two hex digits per byte
(`76a91457f5…88ac`); **ASM** — opcode names + inline hex pushes
(`OP_DUP OP_HASH160 57f5… OP_EQUALVERIFY OP_CHECKSIG`); plus **SASM** —
lowercase, no `OP_` prefix (`dup hash160 57f5… checksig`). Conversions
between them are listed (line 53). BRC-14 does **not** numerically define
push thresholds, the opcode table, minimality, or truncation errors —
those are BRC-106/consensus grammar, which Bend's codec header cites
(`binary.bend:12-27`).

## 2. Bend implementation map

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| Binary grammar: `0x00`, direct pushes 1–75, PD1/2/4 LE lengths, small ints, CODEREPARATOR, reserved set | Header grammar + classifier (`pkgs/script/binary.bend:12-27, 140-366` per research; header verified) | `disabled` true only for 80/137/138/255 (`:153-164`); unnamed bytes preserved as `ObjectCode{disabled:False}` |
| Byte-exact roundtrip preserving original push encoding | `push_header`/`encode_script` inverse (`binary.bend:490-527`); nonminimal pushes flagged, re-encoded verbatim (`:59-63, 169-178`) | Lenient `parse_script` vs `parse_script_strict` (`:480-484`); `ReturnTail` opaque-tail handling (`:402-439`) |
| Hex format | Generic only: `Bytes.to_hex/from_hex` lowercase-out, both-case-in, odd→`None` (`pkgs/primitives/bytes.bend:53-115`), wrapped in `Common` (`common.bend:499-510`) | **No script-specific hex API**; script-engine lanes convert hex in the JS host driver (`script_engine_driver.mjs:33,99-100`) |
| ASM format (`OP_` names + inline hex) | `asm_encode` (strict parse → tokens, pushes as inline lowercase hex) / `asm_decode` (whitespace split, `OP_`-names, minimal re-encode) (`pkgs/protocols/asm.bend:533-697` per research; module verified at `:1-45`) | Two grammars kept separate from BRC-15 `.basm` in the same module (`:18-29`) |
| SASM (lowercase, no prefix) | **Not implemented** — `asm_decode` requires `OP_` prefix; SASM input fails as bad hex (ledger GAP G4) | Spec example `dup hash160 …` does not assemble |
| Minimal-push encoding tiers (76/256/65536) | Three copies in agreement: codec `nonminimal_push` thresholds, `templates.push_data` (`templates.bend:146-169`), `asm.push_header_min` (`asm.bend:259-278`) | Sample checks verified: OP_RETURN 106, OP_CHECKSIG 172, OP_DUP 118, PD1/2/4 = 76/77/78 match BRC-106 table |

## 3. Correctness argument

Binary correctness is grammar-exactness: the classifier partitions the
byte space exactly as consensus does (small ints, direct pushes,
PUSHDATA1/2/4 with LE lengths and remaining-length checks, codeseparator
position recording, never-executable set), and encoding is its inverse
**including non-minimal spellings** — so `encode(parse(x)) == x` for every
parseable `x`, with minimality reported as data (`nonminimal` flag)
rather than silently rewritten. The strict/lenient split and
`ReturnTail` handling are deliberate interpreter-boundary choices beyond
BRC-14's descriptive text. Hex correctness reduces to the generic,
law-pinned byte↔hex primitives. ASM-decode minimal re-encoding is the
one place byte-exactness is intentionally *not* preserved (§5.3).

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed instruction sums (`Push{encoding,data,offset,nonminimal}`, `ObjectCode`, `ReturnTail`), typed errors `Truncated/ResourceLimit/BadByte` (`binary.bend:68-88`) | Parser preserves unknown opcodes; ASM layer rejects unnamed ones — layered, must not be conflated |
| Vectors | ASM lanes incl. the BRC-14 P2PKH example: `asm-encode-p2pkh`, `asm-roundtrip-p2pkh`, push-75/76 boundaries, truncation (`conformance/fixtures/asm/contract_fixtures.jsonl:1-2,11-12,19,31`, ids verified); script-engine suite (54 lanes, all hex inputs parsed by Bend codec via JS-host hex→bytes — composite execution evidence) | **No dedicated script-hex roundtrip lane** (capability assumption admits this); hex conversion for script lanes happens in JS, not Bend |
| General proof | Closed laws: push headers at 75/200/256/65536 boundaries, live-vs-disabled pins, small-int edges, encode roundtrips incl. nonminimal PD1 (`LAWS.bend:1500-1589`); generic hex laws (`:237-264`). Header cites a `.scratch` 27/27 probe — retained evidence is laws + asm/script-engine lanes | No ∀-quantified `encode(parse(x)) == x` law found; roundtrip is closed-vector + lane evidence |
| Kernel | Proof entries for closed laws; manifest bounded | Inspection-level verdict only |

Repo cross-check: `capability-evidence.json` clause
`14/script-binary-roundtrip` is `delivered-bounded` ("push-header shapes
roundtrip; bad opcodes reject" — imprecise: the *binary* parser preserves
unknown opcodes, only the *ASM* layer rejects unnamed ones), assumption
admitting no retained script-hex lanes.

## 5. Gaps, divergences, and adapter-delegated parts

1. **SASM not implemented** (ledger GAP G4): the spec's lowercase/no-prefix
   flavour cannot be assembled; `dup hash160 …` fails as bad hex.
2. **No script-specific hex boundary in Bend:** hex↔bytes is generic
   (`Bytes`/`Common`) or JS-host in test lanes. Fine for a pure library,
   but "BRC-14 hex format" evidence is composite, not a codec lane.
3. **Minimality handling differs by layer (by design, easy to misread):**
   binary parser preserves + flags non-minimal pushes; ASM decode
   re-encodes minimally (roundtrip byte-exact only for minimal scripts);
   template recognizers are stricter still (P2PKH lock requires direct
   push — BRC-16 doc §5.2); interpreter accepts non-minimal syntax.
   Consumers must know which layer they are calling.
4. `ReturnTail` leniency (opaque tail after top-level OP_RETURN in
   `parse_script`) is an interpreter-oriented extra beyond BRC-14;
   `asm_encode` uses the strict parser and refuses it.

## 6. Verdict

**Conforms (delivered-bounded) on binary + ASM-example; hex generic-only;
SASM absent.** The binary grammar, push thresholds, disabled-flag
semantics, and encoding-preserving roundtrip match the BRC-106/consensus
grammar BRC-14 describes, with boundary laws and ASM/script-engine lanes
(including the spec's own P2PKH example) as evidence. The honest bounds:
no script-hex API or lane, ASM roundtrip is minimal-push-only, and SASM
is a recorded gap.

## 7. Suggested follow-ups (separate tasks, not done here)

- Add a script-hex roundtrip lane (Bend-side `parse_script` over
  `hex_decode` output) to close the admitted evidence hole.
- Decide SASM: implement as a decode mode or record as permanently out of scope.
