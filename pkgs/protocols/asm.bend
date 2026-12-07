import Base
import ../primitives/u64.bend as U64
import ../primitives/bytes.bend as Bytes
import ../primitives/validated.bend as Validated
import ../script/binary.bend as ScriptBin

# ==============================================================================
# Bitcoin Script ASM grammars (bsv-plan-cat-asm)
# References (local BRC text wins over TS behavior):
#   ReferenceRepos/BRCs/scripts/0015.md   BRC-15 (Bitcoin Script Assembly
#                                    Language; the .basm grammar)
#   ReferenceRepos/BRCs/scripts/0106.md   BRC-106 (Bitcoin Script ASM Format;
#                                    the ecosystem ASM standard)
#   ReferenceRepos/BRCs/scripts/0014.md   BRC-14 (binary/hex/ASM formats;
#                                    ASM: raw hex runs inline, opcodes OP_-prefixed)
#   ReferenceRepos/ts-stack/packages/sdk/src/script/Script.ts
#
# TWO GRAMMARS, NEVER UNIFIED
#   * BRC-106 ("Asm"): the ecosystem ASM text. Opcodes are OP_-prefixed
#     uppercase names WITH aliases; pushed data are lowercase hex runs;
#     names with several spellings parse to the same byte, and emission is
#     always the most human-readable spelling (OP_FALSE/OP_TRUE, never OP_0/OP_1).
#   * BRC-15 ("Basm"): the .basm grammar. Opcodes are UPPERCASE names WITHOUT
#     the OP_ prefix (plus the aliases TRUE/FALSE/digits), data are hex runs,
#     single-quoted strings or <template> variables, comments start with '#',
#     and .unlock/.lock mark the boundary between unlocking and locking
#     scripts. The .basm assembler substitutes template bindings, computes
#     minimal-PUSHDATA encodings for data pushes and drops comments and
#     boundaries.
#
# WHAT THIS MODULE IS
#   * BRC-106 tokenization of a script's bytes into AsmToken values (via the
#     checked binary codec), canonical opcode-name lookup in both directions
#     with the BRC-106 alias rules, the full byte -> name table, the
#     Legacy/Chronicles status table, ASM text encode/decode.
#   * BRC-15 tokenization and assembly of .basm text: comments, boundaries,
#     strings (UTF-8), hex runs, template variables with caller-supplied
#     bindings, minimal-PUSHDATA computation.
#   * The minimal-PUSHDATA push encoder shared by both grammars.
#
# WHAT THIS MODULE IS NOT
#   * It does not execute or evaluate scripts (script_eval is the interpreter
#     layer).
#   * It does not accept non-minimal push encodings as canonical: encoding
#     always emits the minimal form; decoding tolerates any well-formed push
#     form (re-encoding normalizes). Roundtrip byte-exactness is claimed for
#     scripts already in minimal-push form.
#   * The Chronicle-restored opcode set (OP_VER/OP_VERIF/OP_VERNOTIF/OP_2MUL/
#     OP_2DIV/OP_SUBSTR/OP_LEFT/OP_RIGHT) is reported per era; which outputs
#     are spent under which rule era (activation-height policy) belongs to the
#     interpreter layer, not this codec.
#   * BRC-14's SASM (lowercase, no prefix) is NOT implemented; not asked for.
#   * Unnamed bytes (0xbd..0xfc) have no ASM name and are refused on encode
#     (UnknownOpcode{}); parse preserves them as bytes.
# ==============================================================================

type AsmError is Data:
  Truncated{}             # input ended inside a token / instruction
  BadByte{}               # a byte outside any accepted form
  UnknownOpcode{}         # a byte with no BRC-106 table entry / a name with no entry
  BadHex{}                # a hex run with bad characters or odd length
  BadBasmToken{}          # a .basm token that is no recognized form
  UnboundTemplate{}       # a template variable with no binding supplied
  MissingDependency{}     # an explicit dependency is not satisfiable inside this module

type AsmEra is Data:
  Legacy{}
  Chronicles{}

type AsmOpcodeStatus is Data:
  Valid{}            # valid in the requested era
  Reserved{}         # OP_RESERVED / OP_RESERVED1 / OP_RESERVED2
  Invalid{}          # OP_INVALIDOPCODE
  DisabledInLegacy{} # OP_VER/OP_VERIF/OP_VERNOTIF/OP_2MUL/OP_2DIV/OP_SUBSTR/OP_LEFT/OP_RIGHT (legacy: disabled; Chronicles: valid)
  Pseudo{}           # OP_PUBKEYHASH / OP_PUBKEY

type AsmToken is Data:
  AsmOp{opcode: U32}
  AsmPush{bytes: +List<U32>}

type BasmToken is Data:
  BasmOp{name: String}
  BasmHex{bytes: +List<U32>}
  BasmString{text: String}
  BasmTemplate{name: String}
  BasmUnlock{}
  BasmLock{}
  BasmComment{text: String}

type TemplateBinding is Data:
  TemplateBinding{name: String, bytes: +List<U32>}

type AsmPort is Data:
  Available{}
  Unavailable{}

# ==============================================================================
# BRC-106 (ASM) — bitcoin script ASM format
# ==============================================================================

type OpcodeEntry is Data:
  OpcodeEntry{byte: U32, name: String}

# ---- small U32 comparisons (wrapped to Bool) ----

def u32_eq(+a: U32, +b: U32) -> Bool:
  U32.is_eq(a, b)

def u32_lt(+a: U32, +b: U32) -> Bool:
  U32.is_lt(a, b)

def u32_le(+a: U32, +b: U32) -> Bool:
  U32.is_le(a, b)

def bytes_eq.go(+a: +List<U32>, +b: +List<U32>, eq: Bool) -> Bool:
  match a b:
    case Nil{} Nil{}:
      eq
    case Nil{} _:
      False{}
    case _ Nil{}:
      False{}
    case +x <> xt +y <> yt:
      bytes_eq.go(xt, yt, eq && U32.is_eq(x, y))

def bytes_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  bytes_eq.go(a, b, True{})

def list_contains_u32(+xs: +List<U32>, +target: U32) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case +h <> t:
      U32.is_eq(h, target) || list_contains_u32(t, target)

# ---- hex ----

def nib.pick(+lt: Bool, +n: U32) -> Char:
  match lt:
    case True{}:
      Chr{U32.add(n, 48)}
    case False{}:
      Chr{U32.add(n, 87)}

def nib(+n: U32) -> Char:
  nib.pick(u32_lt(n, 10), n)

def is_hex_lower(+c: Char) -> Bool:
  match c:
    case Chr{x}:
      (u32_le(48, x) && u32_le(x, 57)) || (u32_le(97, x) && u32_le(x, 102))

def is_hex_char(+c: Char) -> Bool:
  match c:
    case Chr{x}:
      (u32_le(48, x) && u32_le(x, 57)) || (u32_le(97, x) && u32_le(x, 102)) || (u32_le(65, x) && u32_le(x, 70))

def hex_lower(+xs: +List<U32>) -> String:
  match xs:
    case Nil{}:
      SNil{}
    case +h <> t:
      SCon{nib(U32.and(U32.shrn(h, 4n), 15)), SCon{nib(U32.and(h, 15)), SNil{}}} ++ hex_lower(t)

def char_val_or_zero(+x: U32, +le57: Bool) -> U32:
  match le57:
    case True{}:
      U32.sub(x, 48)
    case False{}:
      U32.sub(x, 87)

def hex_decode.done(+ok: Bool, +n: Nat, +acc: +List<U32>) -> Maybe<&2, +List<U32>>:
  match ok:
    case True{}:
      match n:
        case 0n:
          Some{List.reverse(&2, U32, acc)}
        case _:
          None{}
    case False{}:
      None{}

def hex_decode.go(+s: String, +acc: +List<U32>, +hi: U32, +n: Nat, +ok: Bool) -> Maybe<&2, +List<U32>>:
  match s:
    case SNil{}:
      hex_decode.done(ok, n, acc)
    case SCon{c, rest}:
      match c:
        case Chr{x}:
          match n:
            case 0n:
              hex_decode.go(rest, acc, x, 1n, ok && is_hex_lower(Chr{x}))
            case 1n+p:
              hex_decode.go(rest, U32.or(U32.shln(char_val_or_zero(hi, u32_le(hi, 57)), 4n), char_val_or_zero(x, u32_le(x, 57))) <> acc, x, 0n, ok && is_hex_lower(Chr{x}))

def hex_decode(+s: String) -> Maybe<&2, +List<U32>>:
  hex_decode.go(s, Nil{}, 0, 0n, True{})

def chars_eq(+c1: Char, +c2: Char) -> Bool:
  match c1 c2:
    case Chr{x} Chr{y}:
      U32.is_eq(x, y)

def string_eq.go(+a: String, +b: String, eq: Bool) -> Bool:
  match a b:
    case SNil{} SNil{}:
      eq
    case SNil{} _:
      False{}
    case _ SNil{}:
      False{}
    case SCon{c1, t1} SCon{c2, t2}:
      string_eq.go(t1, t2, eq && chars_eq(c1, c2))

def string_eq(+a: String, +b: String) -> Bool:
  string_eq.go(a, b, True{})

def string_length(+s: String) -> Nat:
  match s:
    case SNil{}:
      0n
    case SCon{_, t}:
      Nat.add(1n, string_length(t))

# ---- UTF-8 (for .basm string pushes) ----

def utf8_encode_codepoint.go2(+n: U32, +is_3: Bool) -> +List<U32>:
  match is_3:
    case True{}:
      [U32.or(224, U32.shrn(n, 12n)), U32.or(128, U32.and(U32.shrn(n, 6n), 63)), U32.or(128, U32.and(n, 63))]
    case False{}:
      [U32.or(240, U32.shrn(n, 18n)), U32.or(128, U32.and(U32.shrn(n, 12n), 63)), U32.or(128, U32.and(U32.shrn(n, 6n), 63)), U32.or(128, U32.and(n, 63))]

def utf8_encode_codepoint.is_1(+lt128: Bool, +lt2048: Bool, +n: U32) -> +List<U32>:
  match lt128:
    case True{}:
      [n]
    case False{}:
      match lt2048:
        case True{}:
          [U32.or(192, U32.shrn(n, 6n)), U32.or(128, U32.and(n, 63))]
        case False{}:
          utf8_encode_codepoint.go2(n, u32_lt(n, 65536))

def utf8_encode_codepoint.go(+n: U32) -> +List<U32>:
  utf8_encode_codepoint.is_1(u32_lt(n, 128), u32_lt(n, 2048), n)

def utf8_encode(+s: String) -> +List<U32>:
  match s:
    case SNil{}:
      Nil{}
    case SCon{c, t}:
      match c:
        case Chr{x}:
          List.append(&2, U32, utf8_encode_codepoint.go(x), utf8_encode(t))

# ---- minimal PUSHDATA encoding (shared by both grammars) ----

def push_header_min.le76(+lt76: Bool, +lt256: Bool, +lt65536: Bool, +len: U32) -> +List<U32>:
  match lt76:
    case True{}:
      [len]
    case False{}:
      match lt256:
        case True{}:
          [76, len]
        case False{}:
          match lt65536:
            case True{}:
              [77, U32.and(len, 255), U32.and(U32.shrn(len, 8n), 255)]
            case False{}:
              [78, U32.and(len, 255), U32.and(U32.shrn(len, 8n), 255), U32.and(U32.shrn(len, 16n), 255), U32.and(U32.shrn(len, 24n), 255)]

def push_header_min(+len: U32) -> +List<U32>:
  push_header_min.le76(u32_lt(len, 76), u32_lt(len, 256), u32_lt(len, 65536), len)

def push_bytes(+data: +List<U32>) -> +List<U32>:
  List.append(&2, U32, push_header_min(U32.from_nat(List.length(&2, U32, data))), data)

def asm_chronicle_restored() -> +List<U32>:
  [98, 101, 102, 141, 142, 179, 180, 181]

def asm_reserved_opcodes() -> +List<U32>:
  [80, 137, 138]

def asm_invalid_opcodes() -> +List<U32>:
  [255]

def asm_pseudo_opcodes() -> +List<U32>:
  [253, 254]

def asm_opcode_table() -> +List<OpcodeEntry>:
  [OpcodeEntry{0, "OP_FALSE"}, OpcodeEntry{76, "OP_PUSHDATA1"}, OpcodeEntry{77, "OP_PUSHDATA2"}, OpcodeEntry{78, "OP_PUSHDATA4"}, OpcodeEntry{79, "OP_1NEGATE"}, OpcodeEntry{80, "OP_RESERVED"}, OpcodeEntry{81, "OP_TRUE"}, OpcodeEntry{82, "OP_2"}, OpcodeEntry{83, "OP_3"}, OpcodeEntry{84, "OP_4"}, OpcodeEntry{85, "OP_5"}, OpcodeEntry{86, "OP_6"}, OpcodeEntry{87, "OP_7"}, OpcodeEntry{88, "OP_8"}, OpcodeEntry{89, "OP_9"}, OpcodeEntry{90, "OP_10"}, OpcodeEntry{91, "OP_11"}, OpcodeEntry{92, "OP_12"}, OpcodeEntry{93, "OP_13"}, OpcodeEntry{94, "OP_14"}, OpcodeEntry{95, "OP_15"}, OpcodeEntry{96, "OP_16"}, OpcodeEntry{97, "OP_NOP"}, OpcodeEntry{98, "OP_VER"}, OpcodeEntry{99, "OP_IF"}, OpcodeEntry{100, "OP_NOTIF"}, OpcodeEntry{101, "OP_VERIF"}, OpcodeEntry{102, "OP_VERNOTIF"}, OpcodeEntry{103, "OP_ELSE"}, OpcodeEntry{104, "OP_ENDIF"}, OpcodeEntry{105, "OP_VERIFY"}, OpcodeEntry{106, "OP_RETURN"}, OpcodeEntry{107, "OP_TOALTSTACK"}, OpcodeEntry{108, "OP_FROMALTSTACK"}, OpcodeEntry{109, "OP_2DROP"}, OpcodeEntry{110, "OP_2DUP"}, OpcodeEntry{111, "OP_3DUP"}, OpcodeEntry{112, "OP_2OVER"}, OpcodeEntry{113, "OP_2ROT"}, OpcodeEntry{114, "OP_2SWAP"}, OpcodeEntry{115, "OP_IFDUP"}, OpcodeEntry{116, "OP_DEPTH"}, OpcodeEntry{117, "OP_DROP"}, OpcodeEntry{118, "OP_DUP"}, OpcodeEntry{119, "OP_NIP"}, OpcodeEntry{120, "OP_OVER"}, OpcodeEntry{121, "OP_PICK"}, OpcodeEntry{122, "OP_ROLL"}, OpcodeEntry{123, "OP_ROT"}, OpcodeEntry{124, "OP_SWAP"}, OpcodeEntry{125, "OP_TUCK"}, OpcodeEntry{126, "OP_CAT"}, OpcodeEntry{127, "OP_SPLIT"}, OpcodeEntry{128, "OP_NUM2BIN"}, OpcodeEntry{129, "OP_BIN2NUM"}, OpcodeEntry{130, "OP_SIZE"}, OpcodeEntry{131, "OP_INVERT"}, OpcodeEntry{132, "OP_AND"}, OpcodeEntry{133, "OP_OR"}, OpcodeEntry{134, "OP_XOR"}, OpcodeEntry{135, "OP_EQUAL"}, OpcodeEntry{136, "OP_EQUALVERIFY"}, OpcodeEntry{137, "OP_RESERVED1"}, OpcodeEntry{138, "OP_RESERVED2"}, OpcodeEntry{139, "OP_1ADD"}, OpcodeEntry{140, "OP_1SUB"}, OpcodeEntry{141, "OP_2MUL"}, OpcodeEntry{142, "OP_2DIV"}, OpcodeEntry{143, "OP_NEGATE"}, OpcodeEntry{144, "OP_ABS"}, OpcodeEntry{145, "OP_NOT"}, OpcodeEntry{146, "OP_0NOTEQUAL"}, OpcodeEntry{147, "OP_ADD"}, OpcodeEntry{148, "OP_SUB"}, OpcodeEntry{149, "OP_MUL"}, OpcodeEntry{150, "OP_DIV"}, OpcodeEntry{151, "OP_MOD"}, OpcodeEntry{152, "OP_LSHIFT"}, OpcodeEntry{153, "OP_RSHIFT"}, OpcodeEntry{154, "OP_BOOLAND"}, OpcodeEntry{155, "OP_BOOLOR"}, OpcodeEntry{156, "OP_NUMEQUAL"}, OpcodeEntry{157, "OP_NUMEQUALVERIFY"}, OpcodeEntry{158, "OP_NUMNOTEQUAL"}, OpcodeEntry{159, "OP_LESSTHAN"}, OpcodeEntry{160, "OP_GREATERTHAN"}, OpcodeEntry{161, "OP_LESSTHANOREQUAL"}, OpcodeEntry{162, "OP_GREATERTHANOREQUAL"}, OpcodeEntry{163, "OP_MIN"}, OpcodeEntry{164, "OP_MAX"}, OpcodeEntry{165, "OP_WITHIN"}, OpcodeEntry{166, "OP_RIPEMD160"}, OpcodeEntry{167, "OP_SHA1"}, OpcodeEntry{168, "OP_SHA256"}, OpcodeEntry{169, "OP_HASH160"}, OpcodeEntry{170, "OP_HASH256"}, OpcodeEntry{171, "OP_CODESEPARATOR"}, OpcodeEntry{172, "OP_CHECKSIG"}, OpcodeEntry{173, "OP_CHECKSIGVERIFY"}, OpcodeEntry{174, "OP_CHECKMULTISIG"}, OpcodeEntry{175, "OP_CHECKMULTISIGVERIFY"}, OpcodeEntry{176, "OP_NOP1"}, OpcodeEntry{177, "OP_NOP2"}, OpcodeEntry{178, "OP_NOP3"}, OpcodeEntry{179, "OP_SUBSTR"}, OpcodeEntry{180, "OP_LEFT"}, OpcodeEntry{181, "OP_RIGHT"}, OpcodeEntry{182, "OP_NOP4"}, OpcodeEntry{183, "OP_NOP5"}, OpcodeEntry{184, "OP_NOP6"}, OpcodeEntry{185, "OP_NOP7"}, OpcodeEntry{186, "OP_NOP8"}, OpcodeEntry{187, "OP_NOP9"}, OpcodeEntry{188, "OP_NOP10"}, OpcodeEntry{253, "OP_PUBKEYHASH"}, OpcodeEntry{254, "OP_PUBKEY"}, OpcodeEntry{255, "OP_INVALIDOPCODE"}]

def table_lookup_name.hit(+same: Bool, +acc: Maybe<&2, U32>, +byte: U32) -> Maybe<&2, U32>:
  match same:
    case True{}:
      match acc:
        case Some{v}:
          Some{v}
        case None{}:
          Some{byte}
    case False{}:
      acc

def table_lookup_name.go(+xs: +List<OpcodeEntry>, +name: String, +acc: Maybe<&2, U32>) -> Maybe<&2, U32>:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      match h:
        case OpcodeEntry{byte, entry}:
          table_lookup_name.go(t, name, table_lookup_name.hit(string_eq(entry, name), acc, byte))

def table_lookup_name(+name: String) -> Maybe<&2, U32>:
  table_lookup_name.go(asm_opcode_table(), name, None{})

def table_lookup_byte.hit(+same: Bool, +acc: Maybe<&2, String>, +name: String) -> Maybe<&2, String>:
  match same:
    case True{}:
      match acc:
        case Some{v}:
          Some{v}
        case None{}:
          Some{name}
    case False{}:
      acc

def table_lookup_byte.go(+xs: +List<OpcodeEntry>, +v: U32, +acc: Maybe<&2, String>) -> Maybe<&2, String>:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      match h:
        case OpcodeEntry{byte, name}:
          table_lookup_byte.go(t, v, table_lookup_byte.hit(u32_eq(byte, v), acc, name))

def table_lookup_byte(+byte: U32) -> Maybe<&2, String>:
  table_lookup_byte.go(asm_opcode_table(), byte, None{})

def alias_adjust.pick(+is_0: Bool, +is_1: Bool, +name: String) -> String:
  match is_0:
    case True{}:
      "OP_FALSE"
    case False{}:
      match is_1:
        case True{}:
          "OP_TRUE"
        case False{}:
          name

def alias_adjust(+name: String) -> String:
  alias_adjust.pick(string_eq(name, "OP_0"), string_eq(name, "OP_1"), name)

# A name with several spellings parses to the same byte; the emission is
# always the most human-readable spelling (OP_FALSE / OP_TRUE, never OP_0/OP_1).
def asm_opcode_from_name(+name: String) -> Maybe<&2, U32>:
  table_lookup_name(alias_adjust(name))

def asm_opcode_canonical_name(+byte: U32) -> Maybe<&2, String>:
  table_lookup_byte(byte)

def asm_opcode_status.pick(+reserved: Bool, +invalid: Bool, +pseudo: Bool, +restored: Bool, +era: AsmEra) -> AsmOpcodeStatus:
  match reserved:
    case True{}:
      Reserved{}
    case False{}:
      match invalid:
        case True{}:
          Invalid{}
        case False{}:
          match pseudo:
            case True{}:
              Pseudo{}
            case False{}:
              match restored:
                case True{}:
                  match era:
                    case Legacy{}:
                      DisabledInLegacy{}
                    case Chronicles{}:
                      Valid{}
                case False{}:
                  Valid{}

# Per BRC-106's Legacy/Chronicles columns. Which outputs are spent under
# which rule era (activation-height policy) is interpreter-layer scope.
def asm_opcode_status(+byte: U32, +era: AsmEra) -> AsmOpcodeStatus:
  asm_opcode_status.pick(list_contains_u32(asm_reserved_opcodes(), byte), list_contains_u32(asm_invalid_opcodes(), byte), list_contains_u32(asm_pseudo_opcodes(), byte), list_contains_u32(asm_chronicle_restored(), byte), era)

# ---- shared literals ----

def drop_string(+s: String, +n: Nat) -> String:
  match s:
    case SNil{}:
      s
    case SCon{_, t}:
      match n:
        case 0n:
          s
        case 1n+p:
          drop_string(t, p)

def take_string(+s: String, +n: Nat) -> String:
  match s:
    case SNil{}:
      SNil{}
    case SCon{c, t}:
      match n:
        case 0n:
          SNil{}
        case 1n+p:
          SCon{c, take_string(t, p)}

def length_at_least(+s: String, +n: Nat) -> Bool:
  match s:
    case SNil{}:
      False{}
    case SCon{_, t}:
      match n:
        case 0n:
          True{}
        case 1n+p:
          length_at_least(t, p)

def inner_of(+raw: String) -> String:
  take_string(drop_string(raw, 1n), Nat.sub(string_length(raw), 2n))

def string_reverse.go(+s: String, +acc: String) -> String:
  match s:
    case SNil{}:
      acc
    case SCon{c, t}:
      string_reverse.go(t, SCon{c, acc})

def string_reverse(+s: String) -> String:
  string_reverse.go(s, SNil{})

def string_suffix.go(+rs: String, +rp: String, +eq: Bool) -> Bool:
  match rs:
    case SNil{}:
      False{}
    case SCon{c2, t2}:
      match rp:
        case SNil{}:
          eq
        case SCon{c1, t1}:
          string_suffix.go(t2, t1, eq && chars_eq(c1, c2))

def string_suffix(+s: String, +suffix: String) -> Bool:
  string_suffix.go(string_reverse(s), string_reverse(suffix), True{})

def is_space(+c: Char) -> Bool:
  match c:
    case Chr{x}:
      U32.is_eq(x, 32) || U32.is_eq(x, 9) || U32.is_eq(x, 10) || U32.is_eq(x, 13)

def string_nonempty(+s: String) -> Bool:
  match s:
    case SNil{}:
      False{}
    case _:
      True{}

# Shared whitespace tokenizer (single self-recursive def; literal arms only).
def string_split.go(+s: String, +cur: String, +acc: +List<String>) -> +List<String>:
  match s:
    case SNil{}:
      match cur:
        case SNil{}:
          List.reverse(&2, String, acc)
        case _:
          List.reverse(&2, String, cur <> acc)
    case SCon{c, rest}:
      match c:
        case Chr{x}:
          match x:
            case 32:
              match cur:
                case SNil{}:
                  string_split.go(rest, cur, acc)
                case _:
                  string_split.go(rest, SNil{}, cur <> acc)
            case 9:
              match cur:
                case SNil{}:
                  string_split.go(rest, cur, acc)
                case _:
                  string_split.go(rest, SNil{}, cur <> acc)
            case 10:
              match cur:
                case SNil{}:
                  string_split.go(rest, cur, acc)
                case _:
                  string_split.go(rest, SNil{}, cur <> acc)
            case 13:
              match cur:
                case SNil{}:
                  string_split.go(rest, cur, acc)
                case _:
                  string_split.go(rest, SNil{}, cur <> acc)
            case _:
              string_split.go(rest, cur ++ SCon{Chr{x}, SNil{}}, acc)

def string_split(+s: String) -> +List<String>:
  string_split.go(s, SNil{}, Nil{})

def string_prefix.go(+s: String, +prefix: String, +eq: Bool) -> Bool:
  match s:
    case SNil{}:
      False{}
    case SCon{c2, t2}:
      match prefix:
        case SNil{}:
          eq
        case SCon{c1, t1}:
          string_prefix.go(t2, t1, eq && chars_eq(c1, c2))

def string_prefix(+s: String, +prefix: String) -> Bool:
  string_prefix.go(s, prefix, True{})

# ==============================================================================
# BRC-106 (ASM) — bitcoin script ASM format
# ==============================================================================

def asm_token_of.named(+opcode: U32, +r: Maybe<&2, String>) -> Result<&2, &2, AsmError, AsmToken>:
  match r:
    case Some{_}:
      Done{AsmOp{opcode}}
    case None{}:
      Fail{UnknownOpcode{}}

def asm_token_of(+inst: ScriptBin.Instruction) -> Result<&2, &2, AsmError, AsmToken>:
  match inst:
    case ScriptBin.SmallInt{opcode, _}:
      Done{AsmOp{opcode}}
    case ScriptBin.CodeSeparator{_}:
      Done{AsmOp{171}}
    case ScriptBin.Push{_, data, _, _}:
      Done{AsmPush{data}}
    case ScriptBin.ObjectCode{opcode, _, _}:
      asm_token_of.named(opcode, table_lookup_byte(opcode))
    case ScriptBin.ReturnTail{data, offset}:
      Fail{UnknownOpcode{}}

# Instruction fold in committed order; takes the current step's Result as a
# parameter (no mutual recursion, no inline computed match).
def asm_tokens_of(+rest: +List<ScriptBin.Instruction>, +acc: +List<AsmToken>, +r: Result<&2, &2, AsmError, AsmToken>) -> Result<&2, &2, AsmError, +List<AsmToken>>:
  match rest:
    case Nil{}:
      match r:
        case Fail{e}:
          Fail{e}
        case Done{token}:
          Done{List.reverse(&2, AsmToken, token <> acc)}
    case +h <> t:
      match r:
        case Fail{e}:
          Fail{e}
        case Done{token}:
          asm_tokens_of(t, token <> acc, asm_token_of(h))

def asm_tokens_of_all(+insts: +List<ScriptBin.Instruction>) -> Result<&2, &2, AsmError, +List<AsmToken>>:
  match insts:
    case Nil{}:
      Done{Nil{}}
    case +h <> t:
      asm_tokens_of(t, Nil{}, asm_token_of(h))

def asm_encode.sberr(+e: ScriptBin.ScriptError) -> AsmError:
  match e:
    case ScriptBin.Truncated{}:
      Truncated{}
    case ScriptBin.BadByte{}:
      BadByte{}
    case ScriptBin.ResourceLimit{}:
      Truncated{}

def asm_token_text.named(+opcode: U32, +r: Maybe<&2, String>) -> Result<&2, &2, AsmError, String>:
  match r:
    case Some{name}:
      Done{name}
    case None{}:
      Fail{UnknownOpcode{}}

def asm_token_text(+token: AsmToken) -> Result<&2, &2, AsmError, String>:
  match token:
    case AsmOp{opcode}:
      asm_token_text.named(opcode, table_lookup_byte(opcode))
    case AsmPush{bytes}:
      Done{hex_lower(bytes)}

# Token fold in committed order; takes the current step's Result as a parameter.
def asm_text(+rest: +List<AsmToken>, +acc: String, +r: Result<&2, &2, AsmError, String>) -> Result<&2, &2, AsmError, String>:
  match rest:
    case Nil{}:
      match r:
        case Fail{e}:
          Fail{e}
        case Done{text}:
          Done{acc ++ text}
    case +h <> t:
      match r:
        case Fail{e}:
          Fail{e}
        case Done{text}:
          asm_text(t, acc ++ text ++ SCon{Chr{32}, SNil{}}, asm_token_text(h))

def asm_text_of(+tokens: +List<AsmToken>) -> Result<&2, &2, AsmError, String>:
  match tokens:
    case Nil{}:
      Done{SNil{}}
    case +h <> t:
      asm_text(t, SNil{}, asm_token_text(h))

def asm_encode.tokens(+r: Result<&2, &2, AsmError, +List<AsmToken>>) -> Result<&2, &2, AsmError, String>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{tokens}:
      asm_text_of(tokens)

def asm_encode.go(+r: Result<&2, &2, ScriptBin.ScriptError, ScriptBin.Script>) -> Result<&2, &2, AsmError, String>:
  match r:
    case Fail{e}:
      Fail{asm_encode.sberr(e)}
    case Done{script}:
      match script:
        case ScriptBin.Script{instructions}:
          asm_encode.tokens(asm_tokens_of_all(instructions))

def asm_encode.bytes(ok: Bool, +bytes: +List<U32>) -> Result<&2, &2, AsmError, String>:
  match ok:
    case False{}:
      Fail{BadByte{}}
    case True{}:
      asm_encode.go(ScriptBin.parse_script_strict(bytes))

def asm_encode(+bytes: +List<U32>) -> Result<&2, &2, AsmError, String>:
  asm_encode.bytes(Validated.bytes_ok(bytes), bytes)

def asm_text_of_all(+tokens: +List<AsmToken>) -> Result<&2, &2, AsmError, String>:
  asm_text_of(tokens)

# ---- decode ----

def asm_decode_token.hexpart(+r: Maybe<&2, +List<U32>>) -> Result<&2, &2, AsmError, +List<U32>>:
  match r:
    case Some{bytes}:
      Done{push_bytes(bytes)}
    case None{}:
      Fail{BadHex{}}

def asm_decode_token.namepart(+r: Maybe<&2, U32>) -> Result<&2, &2, AsmError, +List<U32>>:
  match r:
    case Some{op}:
      Done{[op]}
    case None{}:
      Fail{UnknownOpcode{}}

def asm_decode_token.kind(+tok: String, +is_op: Bool) -> Result<&2, &2, AsmError, +List<U32>>:
  match is_op:
    case True{}:
      asm_decode_token.namepart(asm_opcode_from_name(tok))
    case False{}:
      asm_decode_token.hexpart(hex_decode(tok))

def asm_decode_token(+tok: String) -> Result<&2, &2, AsmError, +List<U32>>:
  asm_decode_token.kind(tok, string_prefix(tok, "OP_"))

# Token fold in committed order; takes the current step's Result as a parameter.
def asm_decode_tokens(+rest: +List<String>, +acc: +List<U32>, +r: Result<&2, &2, AsmError, +List<U32>>) -> Result<&2, &2, AsmError, +List<U32>>:
  match rest:
    case Nil{}:
      match r:
        case Fail{e}:
          Fail{e}
        case Done{bytes}:
          Done{List.append(&2, U32, acc, bytes)}
    case +h <> t:
      match r:
        case Fail{e}:
          Fail{e}
        case Done{bytes}:
          asm_decode_tokens(t, List.append(&2, U32, acc, bytes), asm_decode_token(h))

def asm_decode_tokens_all(+tokens: +List<String>) -> Result<&2, &2, AsmError, +List<U32>>:
  match tokens:
    case Nil{}:
      Done{Nil{}}
    case +h <> t:
      asm_decode_tokens(t, Nil{}, asm_decode_token(h))

# Decode a whitespace-separated ASM text to script bytes. The data re-encode
# is minimal-PUSHDATA.
def asm_decode(+text: String) -> Result<&2, &2, AsmError, +List<U32>>:
  asm_decode_tokens_all(string_split(text))

# ==============================================================================
# BRC-15 (.basm) — bitcoin script assembly language
# ==============================================================================

# Strip comments: everything from '#' to end of line is removed; newlines kept.
def strip_comments(+s: String, +in_comment: Bool, +acc: String) -> String:
  match s:
    case SNil{}:
      acc
    case SCon{c, rest}:
      match c:
        case Chr{x}:
          match x:
            case 35:
              strip_comments(rest, True{}, acc)
            case 10:
              strip_comments(rest, False{}, acc ++ SCon{c, SNil{}})
            case _:
              match in_comment:
                case True{}:
                  strip_comments(rest, True{}, acc)
                case False{}:
                  strip_comments(rest, False{}, acc ++ SCon{c, SNil{}})

def ord_digit(+c: Char) -> U32:
  match c:
    case Chr{x}:
      U32.sub(x, 48)

# a two-digit token fits opcode numbers 10..16 (0x52..0x60)
def digits_fit_16(+raw: String) -> Bool:
  match raw:
    case SCon{Chr{49}, SCon{Chr{b}, SNil{}}}:
      u32_le(48, b) && u32_le(b, 54)
    case _:
      False{}

def all_digits(+s: String) -> Bool:
  match s:
    case SNil{}:
      True{}
    case SCon{c, t}:
      match c:
        case Chr{x}:
          u32_le(48, x) && u32_le(x, 57) && all_digits(t)

def is_hexish_char(+c: Char) -> Bool:
  match c:
    case Chr{x}:
      (u32_le(48, x) && u32_le(x, 57)) || (u32_le(97, x) && u32_le(x, 102))

def all_hexish(+s: String) -> Bool:
  match s:
    case SNil{}:
      True{}
    case SCon{c, t}:
      is_hexish_char(c) && all_hexish(t)

def has_hex_letter(+s: String) -> Bool:
  match s:
    case SNil{}:
      False{}
    case SCon{c, t}:
      match c:
        case Chr{x}:
          (u32_le(97, x) && u32_le(x, 102)) || has_hex_letter(t)

def basm_classify.hexish_push(+raw: String, +even: Bool, +r: Maybe<&2, +List<U32>>) -> Result<&2, &2, AsmError, BasmToken>:
  match even:
    case True{}:
      match r:
        case Some{bytes}:
          Done{BasmHex{bytes}}
        case None{}:
          Fail{BadHex{}}
    case False{}:
      Fail{BadBasmToken{}}

def basm_classify.hexish.push_or_op(+raw: String, +fits_op: Bool, +even: Bool, +r: Maybe<&2, +List<U32>>) -> Result<&2, &2, AsmError, BasmToken>:
  match fits_op:
    case True{}:
      Done{BasmOp{raw}}
    case False{}:
      basm_classify.hexish_push(raw, even, r)

def basm_classify.hexish.smallnum(+raw: String, +even: Bool, +r: Maybe<&2, +List<U32>>) -> Result<&2, &2, AsmError, BasmToken>:
  match raw:
    case SCon{Chr{_}, SNil{}}:
      Done{BasmOp{raw}}
    case SCon{Chr{_}, SCon{Chr{_}, SNil{}}}:
      basm_classify.hexish.push_or_op(raw, digits_fit_16(raw), even, r)
    case _:
      basm_classify.hexish_push(raw, even, r)

def basm_classify.tagged(+raw: String, +hexish: Bool, +even: Bool, +has_letter: Bool, +digits: Bool, +r: Maybe<&2, +List<U32>>) -> Result<&2, &2, AsmError, BasmToken>:
  match hexish:
    case True{}:
      match has_letter:
        case True{}:
          basm_classify.hexish_push(raw, even, r)
        case False{}:
          match digits:
            case True{}:
              basm_classify.hexish.smallnum(raw, even, r)
            case False{}:
              basm_classify.hexish_push(raw, even, r)
    case False{}:
      Done{BasmOp{raw}}

def basm_classify.hexish(+raw: String, +has_letter: Bool, +digits: Bool, +even: Bool, +r: Maybe<&2, +List<U32>>) -> Result<&2, &2, AsmError, BasmToken>:
  match has_letter:
    case True{}:
      basm_classify.hexish_push(raw, even, r)
    case False{}:
      match digits:
        case True{}:
          basm_classify.hexish.smallnum(raw, even, r)
        case False{}:
          basm_classify.hexish_push(raw, even, r)

def basm_classify.boundary(+raw: String, +is_unlock: Bool, +is_lock: Bool) -> Result<&2, &2, AsmError, BasmToken>:
  match is_unlock:
    case True{}:
      Done{BasmUnlock{}}
    case False{}:
      match is_lock:
        case True{}:
          Done{BasmLock{}}
        case False{}:
          Fail{BadBasmToken{}}

def basm_classify.template(+raw: String, +ok: Bool) -> Result<&2, &2, AsmError, BasmToken>:
  match ok:
    case True{}:
      Done{BasmTemplate{inner_of(raw)}}
    case False{}:
      Fail{BadBasmToken{}}

def basm_classify.string(+raw: String, +ok: Bool) -> Result<&2, &2, AsmError, BasmToken>:
  match ok:
    case True{}:
      Done{BasmString{inner_of(raw)}}
    case False{}:
      Fail{BadBasmToken{}}

def basm_classify(+raw: String) -> Result<&2, &2, AsmError, BasmToken>:
  match raw:
    case SCon{Chr{35}, _}:
      Done{BasmComment{raw}}
    case SCon{Chr{46}, _}:
      basm_classify.boundary(raw, string_eq(raw, ".unlock"), string_eq(raw, ".lock"))
    case SCon{Chr{60}, _}:
      basm_classify.template(raw, string_suffix(raw, ">") && length_at_least(raw, 3n))
    case SCon{Chr{39}, _}:
      basm_classify.string(raw, string_suffix(raw, "'") && length_at_least(raw, 2n))
    case _:
      basm_classify.tagged(raw, all_hexish(raw), Nat.is_eq(Nat.mod(string_length(raw), 2n), 0n), has_hex_letter(raw), all_digits(raw), hex_decode(raw))

def basm_tokens(+s: String) -> +List<String>:
  string_split(strip_comments(s, False{}, SNil{}))

def basm_template_lookup.pick(+same: Bool, +bytes: +List<U32>) -> Maybe<&2, +List<U32>>:
  match same:
    case True{}:
      Some{bytes}
    case False{}:
      None{}

def basm_template_lookup.entry(+entry: String, +bytes: +List<U32>, +name: String) -> Maybe<&2, +List<U32>>:
  basm_template_lookup.pick(string_eq(entry, name), bytes)

def basm_template_lookup.go(+rest: +List<TemplateBinding>, +name: String, +r: Maybe<&2, +List<U32>>) -> Maybe<&2, +List<U32>>:
  match rest:
    case Nil{}:
      r
    case +h <> t:
      match h:
        case TemplateBinding{entry, bytes}:
          match r:
            case Some{_}:
              r
            case None{}:
              basm_template_lookup.go(t, name, basm_template_lookup.entry(entry, bytes, name))

def basm_template_lookup(+xs: +List<TemplateBinding>, +name: String) -> Maybe<&2, +List<U32>>:
  basm_template_lookup.go(xs, name, None{})

# .basm names are the asm names without the OP_ prefix (plus TRUE/FALSE/digits).
def basm_opcode_from_name(+name: String) -> Maybe<&2, U32>:
  asm_opcode_from_name("OP_" ++ name)

def basm_push_checked(ok: Bool, +bytes: +List<U32>) -> Result<&2, &2, AsmError, +List<U32>>:
  match ok:
    case False{}:
      Fail{BadByte{}}
    case True{}:
      Done{push_bytes(bytes)}

def basm_instruction_bytes.template(+r: Maybe<&2, +List<U32>>) -> Result<&2, &2, AsmError, +List<U32>>:
  match r:
    case Some{+bytes}:
      basm_push_checked(Validated.bytes_ok(bytes), bytes)
    case None{}:
      Fail{UnboundTemplate{}}

def basm_instruction_bytes.name(+r: Maybe<&2, U32>) -> Result<&2, &2, AsmError, +List<U32>>:
  match r:
    case Some{op}:
      Done{[op]}
    case None{}:
      Fail{UnknownOpcode{}}

def basm_instruction_bytes(+token: BasmToken, +subst: +List<TemplateBinding>) -> Result<&2, &2, AsmError, +List<U32>>:
  match token:
    case BasmHex{+bytes}:
      basm_push_checked(Validated.bytes_ok(bytes), bytes)
    case BasmString{text}:
      Done{push_bytes(utf8_encode(text))}
    case BasmTemplate{name}:
      basm_instruction_bytes.template(basm_template_lookup(subst, name))
    case BasmOp{name}:
      basm_instruction_bytes.name(basm_opcode_from_name(name))
    case BasmUnlock{}:
      Done{Nil{}}
    case BasmLock{}:
      Done{Nil{}}
    case BasmComment{_}:
      Done{Nil{}}

# Instruction fold in committed order; takes the current step's Result as a parameter.
def basm_assemble(+rest: +List<BasmToken>, +acc: +List<U32>, +subst: +List<TemplateBinding>, +r: Result<&2, &2, AsmError, +List<U32>>) -> Result<&2, &2, AsmError, +List<U32>>:
  match rest:
    case Nil{}:
      match r:
        case Fail{e}:
          Fail{e}
        case Done{bytes}:
          Done{List.append(&2, U32, acc, bytes)}
    case +h <> t:
      match r:
        case Fail{e}:
          Fail{e}
        case Done{bytes}:
          basm_assemble(t, List.append(&2, U32, acc, bytes), subst, basm_instruction_bytes(h, subst))

def basm_assemble_all(+tokens: +List<BasmToken>, +subst: +List<TemplateBinding>) -> Result<&2, &2, AsmError, +List<U32>>:
  match tokens:
    case Nil{}:
      Done{Nil{}}
    case +h <> t:
      basm_assemble(t, Nil{}, subst, basm_instruction_bytes(h, subst))

# Classify fold in committed order; takes the current step's Result as a parameter.
def basm_parse.go(+rest: +List<String>, +acc: +List<BasmToken>, +r: Result<&2, &2, AsmError, BasmToken>) -> Result<&2, &2, AsmError, +List<BasmToken>>:
  match rest:
    case Nil{}:
      match r:
        case Fail{e}:
          Fail{e}
        case Done{token}:
          Done{List.reverse(&2, BasmToken, token <> acc)}
    case +h <> t:
      match r:
        case Fail{e}:
          Fail{e}
        case Done{token}:
          basm_parse.go(t, token <> acc, basm_classify(h))

def basm_parse.split(+tokens: +List<String>) -> Result<&2, &2, AsmError, +List<BasmToken>>:
  match tokens:
    case Nil{}:
      Done{Nil{}}
    case +h <> t:
      basm_parse.go(t, Nil{}, basm_classify(h))

def basm_parse(+s: String) -> Result<&2, &2, AsmError, +List<BasmToken>>:
  basm_parse.split(basm_tokens(s))

def basm_assemble.tokens(+r: Result<&2, &2, AsmError, +List<BasmToken>>, +subst: +List<TemplateBinding>) -> Result<&2, &2, AsmError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{tokens}:
      basm_assemble_all(tokens, subst)

def basm_assemble_text(+s: String, +subst: +List<TemplateBinding>) -> Result<&2, &2, AsmError, +List<U32>>:
  basm_assemble.tokens(basm_parse(s), subst)

# ==============================================================================
# Ports with typed unavailable results (never booleans)
# ==============================================================================

def storage_port_availability() -> AsmPort:
  Unavailable{}

def verification_port_availability() -> AsmPort:
  Unavailable{}

def needed_backend_result() -> Result<&2, &2, AsmError, Unit>:
  Fail{MissingDependency{}}

