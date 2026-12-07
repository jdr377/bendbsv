# BRC-173 Bitcoin BASIC boundary

Normative source is [BRC-173](../../ReferenceRepos/BRCs/scripts/0173.md) at
BRCs revision `99ee33ea5980313a5c2b01a02a1e42569d981fd6`. The canonical BRC-173 blob SHA-256 is `8868118fdbb983b65cad1d7f2838fcbdba38d28ee061706faa6afff7d46c302d`. The TS SDK Script
tree at `52d36a5ab1ae7cb9e3243ff4147558bcccde3c07` is an interoperability
reference for Script chunks. The BASIC grammar and the sample bytes come from
BRC-173 itself.

| Clause | Implemented boundary | Dependency or remaining obligation |
|---|---|---|
| §1 Correspondence | The §6 arithmetic assignment emits only three direct pushes and picks followed by divide, add and nip. | General lowering and compile-time evaluation remain separate. |
| §2 Assignment; line numbers; hex | `parse_line` parses assignment with optional `LET`, optional decimal line label, name and decimal or `&H` literal operands, infix operators and groups. The parser preserves literal spelling and reduces multiplication/division before addition/subtraction. It rejects missing operands, unexpected symbols, malformed literals and unmatched groups. | Local source profile recognizes uppercase keywords, case-sensitive ASCII identifiers and a 512-step lexer budget. The BRC does not prescribe a source file format, identifier case policy or lexer budget. Call-form expressions, comments, unary source syntax and full program parsing remain gaps. |
| §2 Conditionals and §4.1 | `InlineIf` and `BlockIf` distinguish line- and block-scoped ASTs. The compile boundary returns `Unsupported` for each. An `IF` source line reports a deferred source grammar. | Both `END IF` and `ENDIF`, byte equivalence between equivalent inline/block spellings, arm scope and equal output stack shapes must be checked by a full compiler. |
| §2 Verification | `VERIFY expr` parses into `Verify` and validates the expression grammar in scope. | Emission of `OP_VERIFY` is deferred. |
| §2 Loops and §4.2 | `For` preserves the counter, initial value, end, optional step, body and `NEXT` name. Source and compile report `Unsupported`. | Match loop names, require static bounds, bound expansion and emit the unrolled body. A decompiler must never infer a loop that was unrolled. |
| §2 State and §4.3 | `Dimension` separates numeric `%` from opaque `$`. The read and compile boundaries reject widths outside 1..75. Standalone compilation rejects a legal width; layout mode reports `Unsupported`. | Generate state reads and rebuild by name with exact widths and BRC-171 offsets. |
| §2 Two-value result | `Split` carries both named destinations, input and split position. Source and compile report `Unsupported`. | Full parser/lowering must preserve both `OP_SPLIT` results. |
| §3 Opcode correspondence | `opcode_of` names all 35 entries as published, including distinct numeric equality and `SAMEBYTES`, and distinct boolean and bitwise operators. | The lookup table does not expand the supported lowering surface. |
| §4.4 Refuse instead of approximating | Caret is right-associative in the parsed AST. Every lowering outside the named §6 profile fails with a reason. | Arbitrary-precision static power folding, negative or oversized exponent rejection, runtime power rejection with its own diagnostic, and static expansion remain obligations of a broader backend. |
| §5 Reading Script | `decompile` receives raw bytes and uses the existing Script chunk parser. It preserves the input bytes. The §6 pattern can be read with four supplied distinct names in bottom-first order (assignment keywords are excluded as destination names) or with generated names. Invalid chunks and a supplied declaration with fewer stack cells fail explicitly. Other valid encodings and instruction sequences report `Unsupported`. | General stack tracking, unknown-opcode handling and chain lookup are outside the slice. |
| §6 Arithmetic example and §7 round trip | `10 nv = v + force / mass` over `[v, force, mass, nv]` emits and accepts `010379010379010379969377`. Renamed slots with the same layout are supported. Both supplied-name and generated-name recovery recompile byte-identically with the corresponding declared stack (two out of two retained cases). | The balanced conditional, indexing and Rule 110 examples require the deferred lowering. This is evidence for one wire shape rather than a claim of whole-dialect semantic equivalence. |
| §8 Conformance | §3 table and the §6 example are covered at their stated boundaries. The named law and compiled fixture results are closed examples. | Whole-dialect conformance items 2–8 and broader byte-identity measurement remain open. Funding, deployment, authorization and chain storage/retrieval are external. The port reports `MissingDependency`. |

Run `python3 conformance/fixtures/basic/check.py` from WSL. It checks the named
root laws and proofs in isolation with 60 seconds and 2 GiB RSS, compiles and
runs the actual Bend caller with 120 seconds and 1 GiB RSS, and compares exact
values with `expected.json`. It requires the mutated final opcode expectation
to fail specifically at the published positive compile case. Closed laws and
fixtures cover the published positive case, changed expression grouping and
missing operand, malformed hex, strict field width and standalone mode,
numeric/byte equality, unsupported stack order, byte-identical recovery,
short stack declaration, truncated push and valid unsupported Script chunks.


## Verified checks & byte-domain hardening (`bsv-plan-protocol-p2p-wire`)

- Added explicit `Validated.bytes_ok` guard on `decompile` so untrusted non-byte words (`>= 256`) fail closed with `Common.Invalid{"BASIC script byte out of 0..255 domain"}`.
- Compiled verification suite: `conformance/fixtures/basic/verified_basic.mjs` (6 cases, 2 altered controls) registered in `conformance/check_receipts_and_positions.mjs`.
- Quantified law added: `bsv_plan_cat_basic_decompile_rejects_nonbyte`.
- Genuine host/adapter port unchanged (`MissingDependency`): `publish_port()` ("BASIC chain retrieval, authorization and deployment require external adapters").
