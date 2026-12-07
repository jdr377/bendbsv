# Bitcoin Script ASM grammars — requirements ledger

Bead: `bsv-plan-cat-asm` (Batch VIII, worker lane).
Contract module: `pkgs/protocols/asm.bend`.
Fixture suite: `conformance/fixtures/asm/contract_fixtures.jsonl`
(runner: `conformance/asm_contract_runner.bend`; generator:
`conformance/fixtures/asm/generate_contract_fixtures.py`).

**Coverage statement.** This ledger records the exact named boundary for the
two Bitcoin Script assembly grammars: BRC-106 (Bitcoin Script ASM Format,
the ecosystem ASM standard) and BRC-15 (Bitcoin Script Assembly Language,
the `.basm` grammar) — plus the shared BRC-14 frame they both reference —
with push data re-encoded as minimal PUSHDATA at assembly time. **Contract
coverage is not whole-BRC conformance.** Every normative statement below is
assigned to exactly one of:

- **IMPLEMENTED** — checked by `pkgs/protocols/asm.bend` and/or cited
  fixtures/laws. Scope is exactly the cited inputs; no universal claim.
- **DEPENDENCY** — a named bead/module owns the backing. Nothing is closed
  by this bead.
- **ADAPTER** — an external operation performed by a host (file IO,
  user input, template binding, hex services, execution).
- **GAP** — a normative requirement not implemented and not modeled behind a
  port. Each GAP names why.
- **AMBIGUITY** — a documented decision or open conflict, recorded, not
  resolved by silence.

Parsing signed bytes never proves authentication. Scripts are never
executed here. The two grammars are kept strictly separate — neither is a
dialect of the other; no grammar is unified across them.

**Clause-coverage counts** (§2 rows whose Status cell begins with the
keyword; combined rows count once under their leading keyword):
**IMPLEMENTED 39, DEPENDENCY 1, ADAPTER 4, GAP 2, AMBIGUITY 4**. Rows
carry qualifiers; "IMPLEMENTED" here never implies a whole-BRC claim and
never implies an ADAPTER's unperformed operation. The syntax-level GAPs
(structural script validation, execution semantics) are deferred to the
named module that owns them; nothing here implies any of them works.

## 1. Boundary implemented (exact quantified scope)

| # | BRC | Area | What is checked | What is not |
|---|-----|------|-----------------|-------------|
| 1 | BRC-106 | opcode names both directions | the full 117-entry byte↔name table from the spec; parse with aliases; emit most human-readable; unknown bytes → `UnknownOpcode{}` | execution (**GAP G3**) |
| 2 | BRC-106 | Legacy/Chronicles status table | 8 Chronicle-restored opcodes (`OP_VER`/`OP_VERIF`/`OP_VERNOTIF`/`OP_2MUL`/`OP_2DIV`/`OP_SUBSTR`/`OP_LEFT`/`OP_RIGHT`) `DisabledInLegacy`; `OP_RESERVED`/`OP_RESERVED1`/`OP_RESERVED2` `Reserved`; `OP_INVALIDOPCODE` `Invalid`; `OP_PUBKEYHASH`/`OP_PUBKEY` `Pseudo` | activation-height policy per output (**GAP** / ADAPTER) |
| 3 | BRC-106 | canonical emission | 0x00→`OP_FALSE`, 0x51→`OP_TRUE` (never `OP_0`/`OP_1`); aliases accepted on parse | nothing |
| 4 | BRC-14/BRC-106 | text codec | `asm_encode` bytes→text and `asm_decode` text→bytes; pushed data inline as raw lowercase hex (per BRC-14's ASM example) | SASM (**GAP G4**) |
| 5 | BRC-106 | round-trip | pinned scripts re-encode byte-identically (minimal-push scripts) | non-minimal pushes re-encode minimally (**A1**) |
| 6 | BRC-106 | PUSH tiering | ≤75 direct push; ≤255 `OP_PUSHDATA1`; ≤65535 `OP_PUSHDATA2`; else `OP_PUSHDATA4` | nothing |
| 7 | BRC-106 | exact consumption | parse refuses truncated scripts (`Truncated{}`) — via the checked binary codec | nothing |
| 8 | BRC-15 | `.basm` grammar | uppercase names without `OP_` prefix; single-quoted strings; lowercase hex runs; `<template>` variables; `#` comments to end of line; `.unlock`/`.lock` boundaries | structural validation of script logic (**GAP G3**) |
| 9 | BRC-15 | assembler | template substitution (unbound refused); comment/boundary removal; PUSHDATA computation; string→UTF-8 bytes; opcode names→coded values; whitespace removed | execution (**GAP G3**) |
| 10 | cross | two grammars separate | BRC-106 tokenizes bytes; BRC-15 assembles text; no shared tokenizer, no cross-feeds | nothing |

## 2. Clause ledger

### 2.1 BRC-106 — Bitcoin Script ASM Format (scripts/0106.md)

| Clause (source) | Status | Where / note |
|---|---|---|
| Op-Codes with several names must be parsed into the correct hex/binary byte despite the chosen ASM format name (§Implementation 2, e.g. `OP_0` and `OP_FALSE` both → `0x00`) | **IMPLEMENTED** | `asm_opcode_from_name`, `alias_adjust` (`OP_0`→`OP_FALSE`, `OP_1`→`OP_TRUE`); fixtures `asm-alias-false`, `asm-alias-true` |
| Op-Codes with several names must be output into the most human-readable format (§Implementation 3, e.g. `OP_0` always outputs as `OP_FALSE`) | **IMPLEMENTED** | emission is always the table's canonical name; fixtures `asm-encode-false`, `asm-encode-true`; laws |
| The boolean pair `[OP_0, OP_1]` is represented as its English full-name counterpart `[OP_FALSE, OP_TRUE]` (§Specification rule 3) | **IMPLEMENTED** | canonical emission; fixture `asm-encode-true` |
| The Hexadecimal and Binary representations are defined in BRC-14 (§Specification rule 2) | **DEPENDENCY** | `pkgs/script/binary.bend` (the checked binary codec, bead bsv-plan-script-codec) owns binary↔hex; this module's inline hex helpers are private |
| The dialects must operate correctly regardless of where they were produced or processed (§Specification rule 1) | **IMPLEMENTED** | exact table decode; pinned round-trip (`asm-roundtrip-p2pkh`); byte-identical pinned re-encodes |
| Full Op-Code to Hex Table with Legacy/Chronicles statuses | **IMPLEMENTED** | `asm_opcode_table`, `asm_opcode_status`; the eight Chronicle-restored opcodes (`OP_VER`, `OP_VERIF`, `OP_VERNOTIF`, `OP_2MUL`, `OP_2DIV`, `OP_SUBSTR`, `OP_LEFT`, `OP_RIGHT`) report `DisabledInLegacy{}`; fixtures `asm-era-2mul-*`; laws |
| Reserved opcodes (`OP_RESERVED` 0x50, `OP_RESERVED1` 0x89, `OP_RESERVED2` 0x8a) are Reserved in both eras | **IMPLEMENTED** | `asm_reserved_opcodes`; fixtures `asm-reserved-opcode`, `asm-reserved-encode`; law |
| `OP_PUBKEYHASH` (0xfd) and `OP_PUBKEY` (0xfe) are Pseudo (template-matching params, not executable) | **IMPLEMENTED** | `asm_pseudo_opcodes`; fixture `asm-pseudo-opcode`; law |
| `OP_INVALIDOPCODE` (0xff) is Invalid in both eras | **IMPLEMENTED** | `asm_invalid_opcodes`; fixture `asm-invalid-opcode`; law |
| Direct push opcodes `0x01`–`0x4b` and `OP_PUSHDATA1`/`OP_PUSHDATA2`/`OP_PUSHDATA4` (§Table) | **IMPLEMENTED** | tokenize via the checked binary codec (`pkgs/script/binary.bend`); push tiering at encode (≤75/≤255/≤65535/else PUSHDATA4) |
| A PUSHDATA of exactly 76 bytes uses `OP_PUSHDATA1`; exactly 75 uses a direct push opcode (§Table) | **IMPLEMENTED** | fixtures `asm-push-75-boundary`, `asm-push-76-boundary`; boundary of the tier rule pinned |
| Unnamed opcodes (`0xbd`–`0xfc`) are not in the table | **AMBIGUITY A3** | unnamed bytes are refused on encode (`UnknownOpcode{}`) and refused on decode (`UnknownOpcode{}`); nothing here decides their executability (**A3**) |
| Reserved opcodes are disabled (never executable) — the table's Reserved rows | **IMPLEMENTED (reserved = named, not executable)** | encode emits their names (`asm-reserved-encode`); executability is interpreter-layer scope (**GAP G3**) |
| Deterministic translation to and from ASM across libraries (§Abstract) | **IMPLEMENTED** | same table both directions; aliases parse; emission canonical; round-trip laws pinned |
| The spreadsheet of discrepancies referenced from §Specification (external link) | **ADAPTER** | the pinned table here is the local text of the spec's own table; the external spreadsheet was not consulted (local BRC text wins) |

### 2.2 BRC-15 — Bitcoin Script Assembly Language (scripts/0015.md)

| Clause (source) | Status | Where / note |
|---|---|---|
| Opcodes are expressed in uppercase without `OP_` prefixing, e.g. `CHECKSIG` | **IMPLEMENTED** | `.basm` names resolve as `OP_` ++ name against the BRC-106 table; `DUP`, `HASH160`, `CHECKSIG` assemble to their coded bytes |
| Data to push is represented by strings, hex values, or template variables | **IMPLEMENTED** | single-quoted strings push UTF-8 bytes; lowercase hex runs push decoded bytes; `<name>` templates substitute caller-supplied bindings; comment/boundary tokens push nothing |
| `<name>` template variables are placed in angle brackets (§Data types) | **IMPLEMENTED** | `BasmTemplate`; unbound variable → `UnboundTemplate{}`; fixture `basm-template-unbound`; laws |
| Comments start with `#` and extend to the end of the line | **IMPLEMENTED** | `strip_comments`; fixture `basm-comment-stripped`; law |
| `.unlock` and `.lock` denote the boundary between unlocking and locking scripts | **IMPLEMENTED** | `BasmUnlock`/`BasmLock`; removed during assembly (they carry no bytes); fixture `basm-boundaries-stripped`; law |
| Numeric values are expressed as their corresponding opcodes, or in hexadecimal format | **IMPLEMENTED** | digit-only tokens 2..16 resolve to `OP_2`..`OP_16` (`2 3 ADD` → `525393`); hex values push as data; fixture `basm-digit-opcode-numbers` |
| String values are enclosed in single quotes | **IMPLEMENTED** | UTF-8 encoding (**A4**); multibyte strings pinned (`'€'` → `e282ac`); fixture `basm-string-utf8-multibyte` |
| Hex values are expressed in lowercase, without `0x` prefixing | **IMPLEMENTED** | lowercase hex runs only; uppercase is refused (**A5**); odd lengths refused (`BadBasmToken{}`); fixture `basm-odd-hex-rejected` |
| Template variables are placed in angle brackets like `<hash>` | **IMPLEMENTED** | see above; reuse of the BRC-106 table is by design and is not a grammar unification (**A2**) |
| Conditional statements should use the `IF` opcode, followed by the conditional expression, and the `ELSE` or `ENDIF` opcodes | **AMBIGUITY A6** | the example structure is satisfied by the ordinary name resolution (`IF`, `ELSE`, `ENDIF` resolve like any other opcode); the spec gives no nesting/structure validation, and none is invented (**A6**) |
| `.basm` file extension | **ADAPTER** | filename handling is host |
| Assembling: obtaining template values (programmatically or user input) | **ADAPTER** | host binds a `TemplateBinding` list; the module never reads input |
| Substituting template variable placeholders for the actual values | **IMPLEMENTED** | `basm_template_lookup`; fixture `basm-assemble-unlock-lock`; law |
| Removing comments | **IMPLEMENTED** | see above |
| Computing and adding the correct PUSHDATA opcodes for adding string and hexadecimal values to the stack | **IMPLEMENTED** | minimal-PUSHDATA re-encode (`push_bytes`); tier rule identical to BRC-106 (≤75/≤255/≤65535/else PUSHDATA4) |
| Converting all string values to hexadecimal | **ADAPTER** | the spec's assembly pipeline passes through a hex representation; this module assembles bytes directly (the hex form is an intermediate, not a boundary); no behavior differs |
| Substituting all opcode names for their hexadecimal coded values | **IMPLEMENTED** | `basm_opcode_from_name` |
| Removing `.unlock` and `.lock` annotations if present | **IMPLEMENTED** | see above |
| Removing all whitespace to arrive at the fully-assembled program | **IMPLEMENTED** | the tokenizer splits on whitespace only; nothing else is emitted |
| The format is intended to start discussion and improve in future BRCs | **AMBIGUITY A2** | recorded as a caveat on this grammar's stability, not as a functional defect (**A2**) |

### 2.3 BRC-14 — Bitcoin Script Binary and Hex Formats (scripts/0014.md)

| Clause (source) | Status | Where / note |
|---|---|---|
| Three commonly used formats: binary, hexadecimal, ASM | **IMPLEMENTED** | binary via the checked codec (dependency); ASM text via this module; hex conversion inline |
| Binary: a series of bytes; each opcode a single byte; arguments the following bytes | **IMPLEMENTED** | `ScriptBin.parse_script` is the binary parser |
| Hexadecimal: a string of hexadecimal digits, two per byte | **IMPLEMENTED** | `hex_lower`/`hex_decode` (private inline helpers); BRC-14's hex is not re-exported as a separate boundary product |
| ASM format: each opcode and its arguments represented by a single string (§ASM Format, e.g. `OP_DUP OP_HASH160 57f5... OP_EQUALVERIFY OP_CHECKSIG`) | **IMPLEMENTED** | pinned fixture `asm-encode-p2pkh` is exactly the spec's example |
| Example script encodes to exactly `OP_DUP OP_HASH160 57f50e13... OP_EQUALVERIFY OP_CHECKSIG` (§ASM Format) | **IMPLEMENTED** | fixture `asm-encode-p2pkh`; law `bsv_plan_cat_asm_encode_p2pkh_fixture` |
| Encode-then-decode reproduces the example script (§Implementations) | **IMPLEMENTED** | fixture `asm-roundtrip-p2pkh`; law `bsv_plan_cat_asm_roundtrip_fixture` |
| SASM format (lowercase, no OP_ prefix, shorter forms) | **GAP G4** | the bead scopes the two named grammars; SASM is referenced but not implemented here |
| The ASM format must not be confused with the full BRC-15 assembly language | **IMPLEMENTED** | the two grammars are separate tokenizers with separate rules; this ledger's title says so |

### 2.4 Cross-cutting requirements

| Clause | Status | Where / note |
|---|---|---|
| Parsing signed bytes never proves authentication | **IMPLEMENTED (absence)** | no signature/hash/PoW check exists anywhere; ports report `Unavailable{}` |
| Exact input consumption (no partial parses) | **IMPLEMENTED** | truncated/incomplete pushes refused (`Truncated{}`); odd hex refused; trailing garbage in a script is refused via the checked codec |
| Two grammars are never unified; neither is a dialect of the other | **IMPLEMENTED** | BRC-106 tokenizes bytes; BRC-15 assembles text; the opcode table is shared by design, not by grammar fusion |
| Explicit ports with typed unavailable results (never booleans) | **IMPLEMENTED** | `storage_port_availability()` / `verification_port_availability()` → `Unavailable{}`; `needed_backend_result()` → `Fail{MissingDependency{}}` |
| No execution of scripts at this boundary | **GAP G3** | `script_eval` (the interpreter layer, `pkgs/script/interpreter.bend`) owns semantics; nothing here evaluates |
| Minimal-PUSHDATA is the only output form | **AMBIGUITY A1** | encode always emits the minimal encoding; a script whose re-encoding would differ is re-encoded to the canonical form; round-trip byte-exactness is claimed for minimal-push scripts only (**A1**) |
| Deterministic translation in both directions | **IMPLEMENTED** | both codecs total on their accepted inputs; fixtures pin both directions including error paths |

## 3. Laws, proofs, fixtures

Laws in `LAWS.bend` (block `bsv-plan-cat-asm`), proofs in `PROOF.bend`
(`{==}` against Base):

| Law | What it pins |
|---|---|
| `bsv_plan_cat_asm_encode_p2pkh_fixture` | BRC-14's worked example encodes to exactly its published ASM text |
| `bsv_plan_cat_asm_roundtrip_fixture` | decode reproduces the example script bytes |
| `bsv_plan_cat_asm_encode_false_fixture` / `_true_fixture` | canonical emission: `0x00`→`OP_FALSE`, `0x51`→`OP_TRUE` |
| `bsv_plan_cat_asm_alias_false_fixture` / `_alias_true_fixture` | parse accepts aliases (`OP_0`≡`OP_FALSE`, `OP_1`≡`OP_TRUE`) |
| `bsv_plan_cat_asm_encode_p2pkh_fixture` / `asm-roundtrip-76-boundary-script` | pin coverage of the P2PKH example |
| `bsv_plan_cat_asm_unknown_encode_fixture` / `_unknown_decode_fixture` | unknown opcodes refused in both directions |
| `bsv_plan_cat_asm_bad_hex_decode_fixture` / `_odd_hex_decode_fixture` | malformed hex refused |
| `bsv_plan_cat_asm_push_75_boundary_fixture` / `_push_76_boundary_fixture` | the direct-push/PUSHDATA1 boundary (75 vs 76 bytes) |
| `bsv_plan_cat_asm_era_2mul_chronicles_fixture` / `_era_2mul_legacy_fixture` | OP_2MUL status per era |
| `bsv_plan_cat_asm_reserved_opcode_fixture` / `_pseudo_opcode_fixture` / `_invalid_opcode_fixture` | the Reserved/Pseudo/Invalid classes |
| `bsv_plan_cat_asm_reserved_encode_fixture` | Reserved opcodes encode to their names |
| `bsv_plan_cat_asm_truncation_encode_fixture` | truncated scripts refused |
| `bsv_plan_cat_asm_basm_assemble_vector_fixture` | the `.unlock`/`<sig>` template example assembles byte-exactly |
| `bsv_plan_cat_asm_basm_string_push_fixture` / `_hex_push_fixture` / `_digit_numbers_fixture` / `_comment_stripped_fixture` / `_boundaries_stripped_fixture` / `_string_utf8_fixture` | the .basm data and assembly rules |
| `bsv_plan_cat_asm_basm_template_unbound_fixture` / `_unknown_name_fixture` / `_odd_hex_fixture` / `_string_unterminated_fixture` | the assembler's refusal paths |
| `bsv_plan_cat_asm_needed_backend_fixture` | explicit dependency failure, never a boolean |
| `bsv_plan_cat_asm_port_unavailable_fixture` | the ports report `Unavailable{}` |

**33/33 fixtures PASS under both backends**: interpreter (`--backend interpreter`,
exit 0; `cache_hit=false`; `run_seconds≈6.6`; `peak_rss_kb≈750 MB`) and
native (`--backend native`, `cache_hit=false`; `compiler_seconds≈20.7`;
`run_seconds≈0.41`; `peak_rss_kb≈10,128`; `native_threads=1`, `exit_code=0`).
**Both backends are recorded; the interpreter result is not relabeled native.**

| Proofs | `PROOF.bend`, block `bsv-plan-cat-asm` | `{==}` against Base |
| Fixture corpus | `conformance/fixtures/asm/contract_fixtures.jsonl` | runner `conformance/asm_contract_runner.bend` |
| Generator | `conformance/fixtures/asm/generate_contract_fixtures.py` | deterministic; provenance per lane |

Verification receipts (this candidate state):
- `bend pkgs/protocols/asm.bend --check-only` → **ALL PROOFS CHECK** (exit 0).
- Targeted law-group probes: `group_61_proof.bend` → **ALL PROOFS CHECK** (exit 0; 25 laws),
  `group_62_proof.bend` → **ALL PROOFS CHECK** (exit 0; 25 laws),
  `group_63_proof.bend` → **ALL PROOFS CHECK** (exit 0; 5 laws). 64 groups emitted total (1,557 laws total); the 32 asm laws land in groups 61–63.
- Direct runner batch: **RESULT ok** (33/33).
- No existing law weakened or deleted; `LAWS.bend`/`PROOF.bend` only appended to (CRLF preserved).
- Full global gate (`bend PROOF.bend` → ALL PROOFS CHECK + module loop) is the batch-of-5 obligation and was **not** run here; recorded honestly as pending.

## 4. Gap list (with reasons)

| # | Gap | Reason |
|---|-----|--------|
| G1 | Structural validation of script content (IF nesting, jump targets, stack effects) | the spec's "Flow control" section is an example, not a rule; no structure validation exists at this boundary |
| G2 | Non-minimal PUSHDATA output | encode always emits minimal form; emitting non-minimal output is never required and never happens |
| G3 | Script execution semantics (opcode behavior, CHECKSIG evaluation, stack) | `script_eval` (the interpreter layer, `pkgs/script/interpreter.bend`) owns semantics; nothing here executes |
| G4 | SASM (lowercase, no `OP_` prefix, shorter forms) | the bead scopes the two named grammars; SASM is referenced by BRC-14 but not implemented here |

## 5. Ambiguities & decisions recorded

| # | Ambiguity / decision | Where recorded |
|---|---|---|
| A1 | Round-trip byte-exactness is claimed for minimal-PUSHDATA scripts; scripts with non-minimal pushes parse fine but re-encode to the minimal form | `push_bytes`; fixtures `asm-push-75-boundary`, `asm-push-76-boundary`; this row |
| A2 | BRC-15's status as a starting discussion format means its grammar may change in future BRCs; this module pins exactly the text of the referenced BRC-15 | module header; this row |
| A3 | Unnamed opcodes `0xbd`–`0xfc` are refused on encode and decode (`UnknownOpcode{}`); the spec's table does not name them; nothing here decides their executability (execution is consensus behavior, interpreter layer) | `asm_opcode_status`; `asm_token_of.named`; this row |
| A4 | Single-quoted strings encode as UTF-8 without an explicit spec statement of the encoding; multibyte strings pinned (`'€'` → `e282ac`) | `utf8_encode`; fixture `basm-string-utf8-multibyte`; this row |
| A5 | Uppercase hex is refused (`BasmOp` path → unknown opcode); the spec says hex values are lowercase without a `0x` prefix, and dice-roll tolerance would invent grammar | `is_hexish_char`; fixtures; this row |
| A6 | IF/ELSE/ENDIF structure: the spec's "Flow control" section is an example, not a validation rule; no nesting validation is implemented; structural script analysis is the interpreter layer's | §2.2; GAP G1; this row |

## 6. Pinned constants (fixture provenance)

| Constant | Value / source |
|---|---|
| BRC-14 worked example | `76 a9 14` + `57f50e13db98a88e9e1b8f03f65a809d6e9c9cba` + `88 ac`; encodes to `OP_DUP OP_HASH160 57f50e13... OP_EQUALVERIFY OP_CHECKSIG` |
| `OP_FALSE` / `OP_TRUE` | `0x00` / `0x51`; the spec's boolean-pair example (`0x00 0x51` → `OP_FALSE OP_TRUE`) |
| Aliases | `OP_0` ≡ `OP_FALSE` (`0x00`); `OP_1` ≡ `OP_TRUE` (`0x51`) |
| Chronicle-restored set | `0x62 OP_VER`, `0x65 OP_VERIF`, `0x66 OP_VERNOTIF`, `0x8d OP_2MUL`, `0x8e OP_2DIV`, `0xb3 OP_SUBSTR`, `0xb4 OP_LEFT`, `0xb5 OP_RIGHT` |
| Reserved | `0x50 OP_RESERVED`, `0x89 OP_RESERVED1`, `0x8a OP_RESERVED2` |
| Pseudo | `0xfd OP_PUBKEYHASH`, `0xfe OP_PUBKEY` |
| Invalid | `0xff OP_INVALIDOPCODE` |
| Push boundaries | direct push ≤ 75 bytes; `OP_PUSHDATA1` at 76; `OP_PUSHDATA2` at 256; `OP_PUSHDATA4` at 65536 |
| BRC-15 example | `.unlock` / `<sig>` / `.lock` / `DUP HASH160 CHECKSIG` with `<sig>` → `[1,2,3]` → `03010203 76 a9 ac`; strings UTF-8; numeric values as opcode numbers |
| Fees | none — no amounts exist at this boundary |
| Time | none — no time semantics exist at this boundary |

## 7. Base decisions

| Decision | Effect |
|---|---|
| The opcode table is data in the module (117 entries from the pinned spec) | the two grammars share exactly one source of truth and nothing else |
| Encoding always emits the most human-readable name | emission is never alias-dependent |
| Aliases are accepted on parse | `OP_0`/`OP_1` parse identically to `OP_FALSE`/`OP_TRUE` |
| PUSHDATA tiering is minimal, always | no non-minimal encoding is ever emitted |
| Bytes with no table row have no ASM name | encoding them refuses with `UnknownOpcode{}` |
| `.basm` names are asm names without the `OP_` prefix | the .basm grammar is the asm grammar minus the prefix plus its string/hex/template/comment forms |
| `.basm` strings push UTF-8 bytes | the encoding is recorded as a decision (A4) |
| Comments run to end of line and are dropped at tokenize time | the assembled output never contains them |
| `.unlock`/`.lock` are pure markers with no byte representation | removing them is free and total |
| Exact consumption everywhere | truncated or malformed input is never partially accepted |
| Both grammars refuse rather than repair | no fallback name, no silent hex, no silent push |


## Verified checks & byte-domain hardening (`bsv-plan-protocol-p2p-wire`)

- Added explicit `Validated.bytes_ok` enforcement on `asm_encode`, `basm_instruction_bytes` (`BasmHex`), and `basm_instruction_bytes.template` (`TemplateBinding`) so untrusted non-byte words (`>= 256`) fail closed with `Fail{BadByte{}}`.
- Compiled verification suite: `conformance/fixtures/asm/verified_asm.mjs` (8 cases, 2 altered controls) registered in `conformance/check_receipts_and_positions.mjs`.
- Quantified law added: `bsv_plan_cat_asm_encode_rejects_nonbyte`.
- Genuine host/policy ports unchanged (`Unavailable{}`): `storage_port_availability` (external storage/fetching) and `verification_port_availability` (script execution / activation-height consensus policy).
