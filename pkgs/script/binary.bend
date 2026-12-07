import Base
import ../primitives/cursor.bend as Cursor
import ../primitives/validated.bend as Validated

# ==============================================================================
# Bitcoin Script binary parsing and serialization (bsv-plan-script-codec)
#
# Reference: ReferenceRepos/BRCs/scripts/0014.md
# Reference TS: ReferenceRepos/ts-stack/packages/sdk/src/script/Script.ts
# Reference TS: ReferenceRepos/ts-stack/packages/sdk/src/script/OP.ts
#
# Grammar (binary format):
#   opcode byte:
#     0x00                    OP_0 (small integer)
#     0x01..0x4b (1..75)      direct push of exactly N bytes
#     0x4c (76)               OP_PUSHDATA1: 1-byte length L, then L bytes
#     0x4d (77)               OP_PUSHDATA2: 2-byte LE length L, then L bytes
#     0x4e (78)               OP_PUSHDATA4: 4-byte LE length L, then L bytes
#     0x4f (79)               OP_1NEGATE (small integer)
#     0x51..0x60 (81..96)     OP_1..OP_16 (small integer)
#     0xab (171)              OP_CODESEPARATOR (position recorded for sighash)
#     0x50,0x89,0x8a,0xff     OP_RESERVED (0x50), OP_RESERVED1 (0x89),
#                             OP_RESERVED2 (0x8a), OP_INVALIDOPCODE (0xff)
#                             -- DISABLED (never executable in any consensus
#                             state recognized here; BRC-106 Reserved/Invalid)
#     everything else         ObjectCode (known or unknown, opcode kept,
#                             disabled = False under current Chronicle rules)
#
# disabled-flag semantics (re-audited 2026-11-14 against BRC-106,
# ReferenceRepos/BRCs/scripts/0106.md, with OP.ts as cross-check):
#   * disabled = True only for the four never-executable BRC-106 opcodes
#     above (80, 137, 138, 255). Everything else — including the whole
#     0x7e..0x88 range (OP_CAT..OP_EQUALVERIFY), which was wrongly flagged
#     by an earlier revision — reports disabled = False.
#   * Chronicle-restored opcodes (0x62 OP_VER, 0x65 OP_VERIF, 0x66
#     OP_VERNOTIF, 0x8d OP_2MUL, 0x8e OP_2DIV, 0xb3 OP_SUBSTR, 0xb4 OP_LEFT,
#     0xb5 OP_RIGHT) are ❌ Legacy / ✅ Chronicle per BRC-106 and report
#     disabled = False (rules currently in force). Activation-height policy
#     (which outputs are spent under which rules) is out of a context-free
#     parser's reach and is owned by the interpreter layer, not this codec.
#   * Pseudo opcodes 0xfd OP_PUBKEYHASH / 0xfe OP_PUBKEY are named ASM
#     template-matching params, not executable instructions; the parser
#     preserves them and reports disabled = False.
#   * Unnamed bytes stay parseable with the opcode preserved (design note
#     below); execution-time rejection of unknown opcodes is consensus
#     behavior owned by the interpreter layer.
#   * Encode ignores the flag: encode_script(parse_script(x)) == x holds
#     for every parseable x regardless of classification.
#
# Design notes:
#   * Offsets are U32 byte positions (never unary Nat magnitudes).
#   * Push lengths are U32 (PUSHDATA4's 4-byte length fits two 16-bit limbs of
#     arithmetic in U32; no Nat large enough to hurt, and parsing work is
#     bounded by the input byte count via the cursor).
#   * A length prefix naming more bytes than remain is rejected BEFORE any
#     data read happens (the cursor checks fits first). PUSHDATA4 can never
#     request a giant allocation: the byte list is walked at most
#     min(len, remaining) times and read_exact fails out.
#   * Nonminimal push encodings (e.g. OP_PUSHDATA1 with len <= 75) parse as
#     SYNTAX; the `nonminimal` flag is recorded and left to policy. ASM
#     normalization is out of scope here (bsv-plan-script-templates owns it).
#   * Roundtrip is byte-exact: encode_script(parse_script(x)) == x for every
#     parseable x, including nonminimal pushes.
#   * Parsing is bounded by the input byte count (Nat fuel = remainder).
#   * No protocol magnitudes are converted to unary Nat.
# ==============================================================================

type ScriptError is Data:
  Truncated{}
  ResourceLimit{}
  BadByte{}

type PushSize is Data:
  DirectPush{}
  PushData1{}
  PushData2{}
  PushData4{}

type Instruction is Data:
  SmallInt{opcode: U32, +offset: U32}
  CodeSeparator{+offset: U32}
  Push{encoding: PushSize, data: +List<U32>, +offset: U32, nonminimal: Bool}
  ObjectCode{opcode: U32, +offset: U32, disabled: Bool}
  # Raw suffix beginning at the first decode error after a top-level RETURN.
  ReturnTail{data: +List<U32>, +offset: U32}

type Script is Data:
  Script{instructions: +List<Instruction>}

type InstructionOut is Data:
  InstructionOut{instruction: Instruction, rest: Cursor.Cursor, next_offset: U32}

# --------------------------------------------------------------------------
# Comparisons in the U32 domain (Cmp wrapped to Bool)
# --------------------------------------------------------------------------

def u32_le.go(code: Cmp) -> Bool:
  match code:
    case LT{}:
      True{}
    case EQ{}:
      True{}
    case GT{}:
      False{}

def u32_le(+a: U32, +b: U32) -> Bool:
  u32_le.go(U32.cmp(a, b))

def u32_lt.go(code: Cmp) -> Bool:
  match code:
    case LT{}:
      True{}
    case _:
      False{}

def u32_lt(+a: U32, +b: U32) -> Bool:
  u32_lt.go(U32.cmp(a, b))

def u32_eq(+a: U32, +b: U32) -> Bool:
  U32.is_eq(a, b)

def or_bool(a: Bool, b: Bool) -> Bool:
  match a:
    case True{}:
      True{}
    case False{}:
      b

def and_bool(a: Bool, b: Bool) -> Bool:
  match a:
    case True{}:
      b
    case False{}:
      False{}

# --------------------------------------------------------------------------
# Opcode classification
# --------------------------------------------------------------------------

def small_int_mid(+a: U32) -> Bool:
  and_bool(u32_le(81, a), u32_le(a, 96))

def is_small_int(+op: U32) -> Bool:
  or_bool(u32_eq(op, 0), or_bool(u32_eq(op, 79), small_int_mid(op)))

def is_push_direct(+op: U32) -> Bool:
  and_bool(u32_le(1, op), u32_le(op, 75))

# Exactly the four never-executable BRC-106 opcodes (both Legacy and
# Chronicle columns): 0x50 OP_RESERVED (80), 0x89 OP_RESERVED1 (137),
# 0x8a OP_RESERVED2 (138), 0xff OP_INVALIDOPCODE (255). Local BRC text
# wins; OP.ts cross-check agrees (OP_INVALIDOPCODE is 255, not 254).
def is_disabled.asm(+op: U32) -> Bool:
  match op:
    case 80:
      True{}
    case 137:
      True{}
    case 138:
      True{}
    case 255:
      True{}
    case _:
      False{}

def is_disabled(+op: U32) -> Bool:
  is_disabled.asm(op)

def nonminimal_push(enc: PushSize, +len: U32) -> Bool:
  match enc:
    case DirectPush{}:
      False{}
    case PushData1{}:
      u32_le(len, 75)
    case PushData2{}:
      u32_le(len, 255)
    case PushData4{}:
      u32_le(len, 65535)

def code_separator_op() -> U32:
  171

def pushdata1_op() -> U32:
  76

def pushdata2_op() -> U32:
  77

def pushdata4_op() -> U32:
  78

# --------------------------------------------------------------------------
# Little-endian byte readers (operand bytes are already masked < 256 when the
# input passes bytes_ok at the parse boundary)
# --------------------------------------------------------------------------

def le16(lo: U32, hi: U32) -> U32:
  U32.add(U32.and(lo, 255), U32.mul(U32.and(hi, 255), 256))

def le32(b0: U32, b1: U32, b2: U32, b3: U32) -> U32:
  U32.add(U32.add(U32.add(U32.and(b0, 255), U32.mul(U32.and(b1, 255), 256)),
                  U32.mul(U32.and(b2, 255), 65536)),
          U32.mul(U32.and(b3, 255), 16777216))

# --------------------------------------------------------------------------
# Instruction parsing (callees first, all computed values enter through
# parameter-matching .go helpers)
# --------------------------------------------------------------------------

def map_parse_error(e: Cursor.ParseError) -> ScriptError:
  match e:
    case Cursor.UnexpectedEof{}:
      Truncated{}
    case Cursor.BadByte{}:
      BadByte{}
    case Cursor.ResourceLimit{}:
      ResourceLimit{}

def read_direct_go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>, +offset: U32, +op: U32) -> Result<&2, &2, ScriptError, InstructionOut>:
  match r:
    case Done{rec}:
      match rec:
        case Cursor.CursorExact{bytes, rest}:
          Done{InstructionOut{Push{DirectPush{}, bytes, offset, False{}}, rest, U32.add(U32.add(offset, 1), op)}}
    case Fail{e}:
      Fail{map_parse_error(e)}

def read_direct(rest: Cursor.Cursor, +offset: U32, +op: U32) -> Result<&2, &2, ScriptError, InstructionOut>:
  read_direct_go(Cursor.read_exact(4294967295, op, rest), offset, op)

def read_data_go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>, +offset: U32, +enc: PushSize, +len: U32, +hdr: U32) -> Result<&2, &2, ScriptError, InstructionOut>:
  match r:
    case Done{rec}:
      match rec:
        case Cursor.CursorExact{bytes, rest}:
          Done{InstructionOut{Push{enc, bytes, offset, nonminimal_push(enc, len)}, rest, U32.add(U32.add(offset, hdr), len)}}
    case Fail{e}:
      Fail{map_parse_error(e)}

def read_data(rest: Cursor.Cursor, +offset: U32, +enc: PushSize, +len: U32, +hdr: U32) -> Result<&2, &2, ScriptError, InstructionOut>:
  read_data_go(Cursor.read_exact(4294967295, len, rest), offset, enc, len, hdr)

def read_len1_go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorU32>, +offset: U32) -> Result<&2, &2, ScriptError, InstructionOut>:
  match r:
    case Done{rec}:
      match rec:
        case Cursor.CursorU32{len, rest2}:
          read_data(rest2, offset, PushData1{}, len, 2)
    case Fail{e}:
      Fail{map_parse_error(e)}

def read_pushdata1(rest: Cursor.Cursor, +offset: U32) -> Result<&2, &2, ScriptError, InstructionOut>:
  read_len1_go(Cursor.read_byte(rest), offset)

def read_len2_hi_go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorU32>, +offset: U32, lo: U32) -> Result<&2, &2, ScriptError, InstructionOut>:
  match r:
    case Done{rec}:
      match rec:
        case Cursor.CursorU32{hi, rest2}:
          read_data(rest2, offset, PushData2{}, le16(lo, hi), 3)
    case Fail{e}:
      Fail{map_parse_error(e)}

def read_len2_lo_go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorU32>, +offset: U32) -> Result<&2, &2, ScriptError, InstructionOut>:
  match r:
    case Done{rec}:
      match rec:
        case Cursor.CursorU32{lo, rest2}:
          read_len2_hi_go(Cursor.read_byte(rest2), offset, lo)
    case Fail{e}:
      Fail{map_parse_error(e)}

def read_pushdata2(rest: Cursor.Cursor, +offset: U32) -> Result<&2, &2, ScriptError, InstructionOut>:
  read_len2_lo_go(Cursor.read_byte(rest), offset)

def read_len4_go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorU32>, +offset: U32, lo: U32, mid: U32, hi2: U32) -> Result<&2, &2, ScriptError, InstructionOut>:
  match r:
    case Done{rec}:
      match rec:
        case Cursor.CursorU32{hi, rest2}:
          read_data(rest2, offset, PushData4{}, le32(lo, mid, hi2, hi), 5)
    case Fail{e}:
      Fail{map_parse_error(e)}

def read_len4_b2_go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorU32>, +offset: U32, lo: U32, mid: U32) -> Result<&2, &2, ScriptError, InstructionOut>:
  match r:
    case Done{rec}:
      match rec:
        case Cursor.CursorU32{hi2, rest2}:
          read_len4_go(Cursor.read_byte(rest2), offset, lo, mid, hi2)
    case Fail{e}:
      Fail{map_parse_error(e)}

def read_len4_b1_go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorU32>, +offset: U32, lo: U32) -> Result<&2, &2, ScriptError, InstructionOut>:
  match r:
    case Done{rec}:
      match rec:
        case Cursor.CursorU32{mid, rest2}:
          read_len4_b2_go(Cursor.read_byte(rest2), offset, lo, mid)
    case Fail{e}:
      Fail{map_parse_error(e)}

def read_len4_b0_go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorU32>, +offset: U32) -> Result<&2, &2, ScriptError, InstructionOut>:
  match r:
    case Done{rec}:
      match rec:
        case Cursor.CursorU32{lo, rest2}:
          read_len4_b1_go(Cursor.read_byte(rest2), offset, lo)
    case Fail{e}:
      Fail{map_parse_error(e)}

def read_pushdata4(rest: Cursor.Cursor, +offset: U32) -> Result<&2, &2, ScriptError, InstructionOut>:
  read_len4_b0_go(Cursor.read_byte(rest), offset)

def small_int_out.go(+op: U32, +offset: U32, c: Cursor.Cursor) -> Result<&2, &2, ScriptError, InstructionOut>:
  Done{InstructionOut{SmallInt{op, offset}, c, U32.add(offset, 1)}}

def object_out.go(disabled: Bool, +op: U32, +offset: U32, c: Cursor.Cursor) -> Result<&2, &2, ScriptError, InstructionOut>:
  Done{InstructionOut{ObjectCode{op, offset, disabled}, c, U32.add(offset, 1)}}

def code_separator_out.go(+op: U32, +offset: U32, c: Cursor.Cursor) -> Result<&2, &2, ScriptError, InstructionOut>:
  Done{InstructionOut{CodeSeparator{offset}, c, U32.add(offset, 1)}}

def emit_small_int(+op: U32, +offset: U32, rest: Cursor.Cursor) -> Result<&2, &2, ScriptError, InstructionOut>:
  small_int_out.go(op, offset, rest)

def emit_object(+op: U32, +offset: U32, rest: Cursor.Cursor) -> Result<&2, &2, ScriptError, InstructionOut>:
  object_out.go(is_disabled(op), op, offset, rest)

def emit_code_separator(+op: U32, +offset: U32, rest: Cursor.Cursor) -> Result<&2, &2, ScriptError, InstructionOut>:
  code_separator_out.go(op, offset, rest)

def classify.sep(b: Bool, +op: U32, +offset: U32, rest: Cursor.Cursor) -> Result<&2, &2, ScriptError, InstructionOut>:
  match b:
    case True{}:
      emit_code_separator(op, offset, rest)
    case False{}:
      emit_object(op, offset, rest)

def classify.direct(b: Bool, +op: U32, +offset: U32, rest: Cursor.Cursor) -> Result<&2, &2, ScriptError, InstructionOut>:
  match b:
    case True{}:
      read_direct(rest, offset, op)
    case False{}:
      classify.sep(u32_eq(op, 171), op, offset, rest)

def classify.push(+op: U32, +offset: U32, rest: Cursor.Cursor) -> Result<&2, &2, ScriptError, InstructionOut>:
  match op:
    case 76:
      read_pushdata1(rest, offset)
    case 77:
      read_pushdata2(rest, offset)
    case 78:
      read_pushdata4(rest, offset)
    case _:
      classify.direct(is_push_direct(op), op, offset, rest)

def classify.small(b: Bool, +op: U32, +offset: U32, rest: Cursor.Cursor) -> Result<&2, &2, ScriptError, InstructionOut>:
  match b:
    case True{}:
      emit_small_int(op, offset, rest)
    case False{}:
      classify.push(op, offset, rest)

def classify(+op: U32, +offset: U32, rest: Cursor.Cursor) -> Result<&2, &2, ScriptError, InstructionOut>:
  classify.small(is_small_int(op), op, offset, rest)

def read_instruction.go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorU32>, +offset: U32) -> Result<&2, &2, ScriptError, InstructionOut>:
  match r:
    case Done{rec}:
      match rec:
        case Cursor.CursorU32{op, rest}:
          classify(op, offset, rest)
    case Fail{e}:
      Fail{map_parse_error(e)}

def read_instruction(+offset: U32, c: Cursor.Cursor) -> Result<&2, &2, ScriptError, InstructionOut>:
  read_instruction.go(Cursor.read_byte(c), offset)

# --------------------------------------------------------------------------
# The parse loop (Nat fuel = remaining input bytes; bounded by input size)
# --------------------------------------------------------------------------

type InstructionStep is Data:
  StepDone{instruction: Instruction, rest: Cursor.Cursor, next_offset: U32}
  StepFail{error: ScriptError}

def parse_script.hop(r: Result<&2, &2, ScriptError, InstructionOut>) -> InstructionStep:
  match r:
    case Done{rec}:
      match rec:
        case InstructionOut{instruction, rest, next_offset}:
          StepDone{instruction, rest, next_offset}
    case Fail{e}:
      StepFail{e}

type ParseFrames is Data:
  StrictParse{}
  OpenFrames{depth: Nat}
  AfterReturn{}

def note_parse_opcode(+opcode: U32, +depth: Nat) -> ParseFrames:
  match opcode:
    case 99:
      OpenFrames{Nat.add(depth, 1n)}
    case 100:
      OpenFrames{Nat.add(depth, 1n)}
    case 104:
      OpenFrames{Nat.sub(depth, 1n)}
    case 106:
      match depth:
        case 0n:
          AfterReturn{}
        case 1n+_:
          OpenFrames{depth}
    case _:
      OpenFrames{depth}

def note_parse_frames(frames: ParseFrames, instr: Instruction) -> ParseFrames:
  match frames instr:
    case StrictParse{} _:
      StrictParse{}
    case AfterReturn{} _:
      AfterReturn{}
    case OpenFrames{depth} ObjectCode{opcode, offset, disabled}:
      note_parse_opcode(opcode, depth)
    case OpenFrames{depth} _:
      OpenFrames{depth}

def parse_script.bad(frames: ParseFrames, error: ScriptError, offset: U32, c: Cursor.Cursor, +acc: +List<Instruction>) -> Result<&2, &2, ScriptError, Script>:
  match frames:
    case StrictParse{}:
      Fail{error}
    case OpenFrames{depth}:
      Fail{error}
    case AfterReturn{}:
      match c:
        case Cursor.Cursor{bytes}:
          Done{Script{List.reverse(&2, Instruction, ReturnTail{bytes, offset} <> acc)}}

def parse_script.go(fuel: Nat, +offset: U32, step: InstructionStep, c: Cursor.Cursor, +acc: +List<Instruction>, frames: ParseFrames) -> Result<&2, &2, ScriptError, Script>:
  match fuel:
    case 0n:
      # fuel = initial byte count and every instruction consumes >= 1 byte,
      # so exhaustion means instructions == bytes; if bytes still remain it
      # is a resource failure, never a valid parse.
      match c:
        case Cursor.Cursor{bytes}:
          match bytes:
            case Nil{}:
              Done{Script{List.reverse(&2, Instruction, acc)}}
            case _ <> _:
              Fail{ResourceLimit{}}
    case 1n+q:
      match step:
        case StepDone{+instruction, +rest, +next_offset}:
          match rest:
            case Cursor.Cursor{bytes}:
              match bytes:
                case Nil{}:
                  # final instruction consumed the input exactly
                  Done{Script{List.reverse(&2, Instruction, instruction <> acc)}}
                case h <> t:
                  parse_script.go(q, next_offset, parse_script.hop(read_instruction(next_offset, rest)), rest, instruction <> acc, note_parse_frames(frames, instruction))
        case StepFail{error}:
          parse_script.bad(frames, error, offset, c, acc)

def parse_script.go2(+bs: +List<U32>, frames: ParseFrames) -> Result<&2, &2, ScriptError, Script>:
  parse_script.go(Cursor.remaining(Cursor.Cursor{bs}), 0, parse_script.hop(read_instruction(0, Cursor.Cursor{bs})), Cursor.Cursor{bs}, Nil{}, frames)

def parse_script.wrap(b: Bool, +bs: +List<U32>, frames: ParseFrames) -> Result<&2, &2, ScriptError, Script>:
  match b:
    case True{}:
      parse_script.go2(bs, frames)
    case False{}:
      Fail{BadByte{}}

# Execution can halt at an unconditional OP_RETURN before decoding its tail.
# ReturnTail retains the raw bytes for byte-exact serialization and sighash.
def parse_script(+bs: +List<U32>) -> Result<&2, &2, ScriptError, Script>:
  parse_script.wrap(Validated.bytes_ok(bs), bs, OpenFrames{0n})

def parse_script_strict(+bs: +List<U32>) -> Result<&2, &2, ScriptError, Script>:
  parse_script.wrap(Validated.bytes_ok(bs), bs, StrictParse{})

# --------------------------------------------------------------------------
# Serialization (byte-exact; the inverse of the parser)
# --------------------------------------------------------------------------

def push_header.len(enc: PushSize, +len: U32) -> +List<U32>:
  match enc:
    case DirectPush{}:
      [len]
    case PushData1{}:
      [76, U32.and(len, 255)]
    case PushData2{}:
      [77, U32.and(len, 255), U32.and(U32.shrn(len, 8n), 255)]
    case PushData4{}:
      [78, U32.and(len, 255), U32.and(U32.shrn(len, 8n), 255), U32.and(U32.shrn(len, 16n), 255), U32.and(U32.shrn(len, 24n), 255)]

def push_header(enc: PushSize, +len: U32) -> +List<U32>:
  push_header.len(enc, len)

def encode_instruction(inst: Instruction) -> +List<U32>:
  match inst:
    case SmallInt{opcode, offset}:
      [opcode]
    case CodeSeparator{offset}:
      [code_separator_op()]
    case Push{encoding, +data, offset, nonminimal}:
      List.append(&2, U32, push_header(encoding, U32.from_nat(List.length(&2, U32, data))), data)
    case ObjectCode{opcode, offset, disabled}:
      [opcode]
    case ReturnTail{data, offset}:
      data

def encode_script.go(+insts: +List<Instruction>) -> +List<U32>:
  match insts:
    case Nil{}:
      Nil{}
    case h <> t:
      List.append(&2, U32, encode_instruction(h), encode_script.go(t))

def encode_script(s: Script) -> +List<U32>:
  match s:
    case Script{instructions}:
      encode_script.go(instructions)

# --------------------------------------------------------------------------
# Sighash support: code separator positions, in byte-offset order
# --------------------------------------------------------------------------

def code_separator_positions.go(+insts: +List<Instruction>, +acc: +List<U32>) -> +List<U32>:
  match insts:
    case Nil{}:
      List.reverse(&2, U32, acc)
    case h <> t:
      match h:
        case CodeSeparator{offset}:
          code_separator_positions.go(t, offset <> acc)
        case _:
          code_separator_positions.go(t, acc)

def code_separator_positions(s: Script) -> +List<U32>:
  match s:
    case Script{instructions}:
      code_separator_positions.go(instructions, Nil{})

# --------------------------------------------------------------------------
# Instruction offsets (byte positions of each instruction in the script)
# --------------------------------------------------------------------------

def instruction_offset(inst: Instruction) -> U32:
  match inst:
    case SmallInt{opcode, offset}:
      offset
    case CodeSeparator{offset}:
      offset
    case Push{encoding, data, offset, nonminimal}:
      offset
    case ObjectCode{opcode, offset, disabled}:
      offset
    case ReturnTail{data, offset}:
      offset

def push_header_len(enc: PushSize) -> U32:
  match enc:
    case DirectPush{}:
      1
    case PushData1{}:
      2
    case PushData2{}:
      3
    case PushData4{}:
      5

def instruction_ends(inst: Instruction) -> U32:
  match inst:
    case SmallInt{opcode, offset}:
      U32.add(offset, 1)
    case CodeSeparator{offset}:
      U32.add(offset, 1)
    case Push{encoding, data, offset, nonminimal}:
      U32.add(U32.add(offset, push_header_len(encoding)), U32.from_nat(List.length(&2, U32, data)))
    case ObjectCode{opcode, offset, disabled}:
      U32.add(offset, 1)
    case ReturnTail{data, offset}:
      U32.add(offset, U32.from_nat(List.length(&2, U32, data)))

def instruction_is_nonminimal(inst: Instruction) -> Bool:
  match inst:
    case Push{encoding, data, offset, nonminimal}:
      nonminimal
    case _:
      False{}
