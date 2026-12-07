import Base
import ./common.bend as Common
import ../primitives/validated.bend as Validated
import ../script/binary.bend as Script

# BRC-173 syntax values. Literal text preserves the decimal or &H spelling
# without interpreting a Script integer as an unbounded unary magnitude.
type Expression is Data:
  Name{identifier: String}
  Literal{spelling: String}
  Unary{operator: String, value: Expression}
  Binary{operator: String, left: Expression, right: Expression}

type Statement is Data:
  Assignment{target: String, value: Expression}
  Verify{value: Expression}
  InlineIf{condition: Expression, yes: Statement, no: Maybe<&2, Statement>}
  BlockIf{condition: Expression, yes: +List<&2, Statement>, no: +List<&2, Statement>}
  For{counter: String, start: Expression, end: Expression, step: Maybe<&2, Expression>, body: +List<&2, Statement>, next: String}
  Dimension{field: String, width: U32, kind: FieldKind}
  Split{left: String, right: String, input: Expression, position: Expression}

type FieldKind is Data:
  Numeric{}
  Opaque{}

type SourceLine is Data:
  SourceLine{line_number: Maybe<&2, String>, statement: Statement}

type Mode is Data:
  Standalone{}
  StateLayout{}

type CompileResult is Data:
  Compiled{script: +List<U32>}

type DecompileResult is Data:
  Decompiled{line: SourceLine, listing: String, original_script: +List<U32>}

def same_text(+a: String, +b: String) -> Bool:
  match a b:
    case SNil{} SNil{}:
      True{}
    case SCon{x, xs} SCon{y, ys}:
      U32.is_eq(Char.to_u32(x), Char.to_u32(y)) && same_text(xs, ys)
    case _ _:
      False{}

# BRC-173 §3, decimal spellings of the published opcode values.
type OpcodeBinding is Data:
  OpcodeBinding{name: String, code: U32}

def opcode_lookup_try(code: U32, yes: Bool) -> Maybe<U32>:
  match yes:
    case True{}:
      Some{code}
    case False{}:
      None{}

def opcode_lookup(table: +List<OpcodeBinding>, +name: String, found: Maybe<U32>) -> Maybe<U32>:
  match table found:
    case OpcodeBinding{key, code} <> rest None{}:
      opcode_lookup(rest, name, opcode_lookup_try(code, same_text(name, key)))
    case _ _:
      found

def opcode_of(name: String) -> Maybe<U32>:
  opcode_lookup([
    OpcodeBinding{"+", 147},
    OpcodeBinding{"-", 148},
    OpcodeBinding{"*", 149},
    OpcodeBinding{"/", 150},
    OpcodeBinding{"AND", 154},
    OpcodeBinding{"OR", 155},
    OpcodeBinding{"=", 156},
    OpcodeBinding{"<>", 158},
    OpcodeBinding{"<", 159},
    OpcodeBinding{">", 160},
    OpcodeBinding{"<=", 161},
    OpcodeBinding{">=", 162},
    OpcodeBinding{"ABS", 144},
    OpcodeBinding{"NOT", 145},
    OpcodeBinding{"NEGATE", 143},
    OpcodeBinding{"ISTRUE", 146},
    OpcodeBinding{"BIN2NUM", 129},
    OpcodeBinding{"INVERT", 131},
    OpcodeBinding{"HASH256", 170},
    OpcodeBinding{"HASH160", 169},
    OpcodeBinding{"SHA256", 168},
    OpcodeBinding{"SHA1", 167},
    OpcodeBinding{"RIPEMD160", 166},
    OpcodeBinding{"MIN", 163},
    OpcodeBinding{"MAX", 164},
    OpcodeBinding{"CAT", 126},
    OpcodeBinding{"NUM2BIN", 128},
    OpcodeBinding{"MOD", 151},
    OpcodeBinding{"BITAND", 132},
    OpcodeBinding{"BITOR", 133},
    OpcodeBinding{"BITXOR", 134},
    OpcodeBinding{"LSHIFT", 152},
    OpcodeBinding{"RSHIFT", 153},
    OpcodeBinding{"SAMEBYTES", 135},
    OpcodeBinding{"CHECKSIG", 172}
  ], name, None{})

def digit(+c: U32) -> Bool:
  (c >= 48 : U32) && (c <= 57 : U32)

def alpha(+c: U32) -> Bool:
  ((c >= 65 : U32) && (c <= 90 : U32)) || ((c >= 97 : U32) && (c <= 122 : U32))

def name_char(+c: U32) -> Bool:
  alpha(c) || digit(c) || U32.is_eq(c, 95)

def decimal_tail(s: String) -> Bool:
  match s:
    case SNil{}:
      True{}
    case SCon{c, rest}:
      digit(Char.to_u32(c)) && decimal_tail(rest)

def decimal(s: String) -> Bool:
  match s:
    case SNil{}:
      False{}
    case SCon{c, rest}:
      digit(Char.to_u32(c)) && decimal_tail(rest)

def name_tail(s: String) -> Bool:
  match s:
    case SNil{}:
      True{}
    case SCon{c, rest}:
      name_char(Char.to_u32(c)) && name_tail(rest)

def identifier(s: String) -> Bool:
  match s:
    case SCon{first, rest}:
      alpha(Char.to_u32(first)) && name_tail(rest)
    case _:
      False{}

def hex_digit(+c: U32) -> Bool:
  digit(c) || ((c >= 65 : U32) && (c <= 70 : U32)) || ((c >= 97 : U32) && (c <= 102 : U32))

def hex_tail(s: String) -> Bool:
  match s:
    case SNil{}:
      True{}
    case SCon{c, rest}:
      hex_digit(Char.to_u32(c)) && hex_tail(rest)

def literal(+s: String) -> Bool:
  match s:
    case SCon{'&', SCon{'H', SCon{first, rest}}}:
      hex_digit(Char.to_u32(first)) && hex_tail(rest)
    case SCon{'&', SCon{'h', SCon{first, rest}}}:
      hex_digit(Char.to_u32(first)) && hex_tail(rest)
    case _:
      decimal(s)

type Token is Data:
  Word{text: String}
  Symbol{text: String}
  Eol{}

def reverse_word(rev: +List<Char>, out: String) -> String:
  match rev:
    case Nil{}:
      out
    case c <> tail:
      reverse_word(tail, SCon{c, out})

def flush_word(rev: +List<Char>, tokens: +List<Token>) -> +List<Token>:
  match rev:
    case Nil{}:
      tokens
    case c <> tail:
      Word{reverse_word(tail, SCon{c, SNil{}})} <> tokens

type LexStep is Data:
  LexNext{tail: String, word: +List<Char>, tokens: +List<Token>}
  LexStop{tokens: +List<Token>}
  LexInvalid{}

def lex_char(word_char: Bool, +c: Char, tail: String, word: +List<Char>, tokens: +List<Token>) -> LexStep:
  match word_char:
    case True{}:
      LexNext{tail, c <> word, tokens}
    case False{}:
      match c:
        case ' ':
          LexNext{tail, [], flush_word(word, tokens)}
        case '\t':
          LexNext{tail, [], flush_word(word, tokens)}
        case '\r':
          LexNext{tail, [], Eol{} <> flush_word(word, tokens)}
        case '\n':
          LexNext{tail, [], Eol{} <> flush_word(word, tokens)}
        case '+':
          LexNext{tail, [], Symbol{"+"} <> flush_word(word, tokens)}
        case '-':
          LexNext{tail, [], Symbol{"-"} <> flush_word(word, tokens)}
        case '*':
          LexNext{tail, [], Symbol{"*"} <> flush_word(word, tokens)}
        case '/':
          LexNext{tail, [], Symbol{"/"} <> flush_word(word, tokens)}
        case '^':
          LexNext{tail, [], Symbol{"^"} <> flush_word(word, tokens)}
        case '=':
          LexNext{tail, [], Symbol{"="} <> flush_word(word, tokens)}
        case '<':
          LexNext{tail, [], Symbol{"<"} <> flush_word(word, tokens)}
        case '>':
          LexNext{tail, [], Symbol{">"} <> flush_word(word, tokens)}
        case '(':
          LexNext{tail, [], Symbol{"("} <> flush_word(word, tokens)}
        case ')':
          LexNext{tail, [], Symbol{")"} <> flush_word(word, tokens)}
        case '%':
          LexNext{tail, [], Symbol{"%"} <> flush_word(word, tokens)}
        case '$':
          LexNext{tail, [], Symbol{"$"} <> flush_word(word, tokens)}
        case ',':
          LexNext{tail, [], Symbol{","} <> flush_word(word, tokens)}
        case ':':
          LexNext{tail, [], Symbol{":"} <> flush_word(word, tokens)}
        case _:
          LexInvalid{}

def lex_one(source: String, word: +List<Char>, tokens: +List<Token>) -> LexStep:
  match source:
    case SNil{}:
      LexStop{flush_word(word, tokens)}
    case SCon{'<', SCon{'=', tail}}:
      LexNext{tail, [], Symbol{"<="} <> flush_word(word, tokens)}
    case SCon{'>', SCon{'=', tail}}:
      LexNext{tail, [], Symbol{">="} <> flush_word(word, tokens)}
    case SCon{'<', SCon{'>', tail}}:
      LexNext{tail, [], Symbol{"<>"} <> flush_word(word, tokens)}
    case SCon{'\r', SCon{'\n', tail}}:
      LexNext{tail, [], Eol{} <> flush_word(word, tokens)}
    case SCon{+c, tail}:
      +n = Char.to_u32(c)
      lex_char(name_char(n) || U32.is_eq(n, 38), c, tail, word, tokens)

def lex(fuel: Nat, step: LexStep) -> Result<&2, &2, Common.Diagnostic, +List<Token>>:
  match fuel step:
    case _ LexStop{tokens}:
      Done{List.reverse(&2, Token, tokens)}
    case _ LexInvalid{}:
      Fail{Common.Invalid{"BASIC source character"}}
    case 0n LexNext{_, _, _}:
      Fail{Common.ResourceLimit{"BASIC source exceeds local tokenization budget"}}
    case 1n+rest LexNext{tail, word, tokens}:
      lex(rest, lex_one(tail, word, tokens))

type Operator is Data:
  Infix{name: String, precedence: U32, right_associative: Bool}
  Group{}

def infix(name: String) -> Maybe<Operator>:
  match name:
    case "OR":
      Some{Infix{"OR", 1, False{}}}
    case "AND":
      Some{Infix{"AND", 2, False{}}}
    case "=":
      Some{Infix{"=", 3, False{}}}
    case "<>":
      Some{Infix{"<>", 3, False{}}}
    case "<":
      Some{Infix{"<", 3, False{}}}
    case ">":
      Some{Infix{">", 3, False{}}}
    case "<=":
      Some{Infix{"<=", 3, False{}}}
    case ">=":
      Some{Infix{">=", 3, False{}}}
    case "+":
      Some{Infix{"+", 4, False{}}}
    case "-":
      Some{Infix{"-", 4, False{}}}
    case "*":
      Some{Infix{"*", 5, False{}}}
    case "/":
      Some{Infix{"/", 5, False{}}}
    case "^":
      Some{Infix{"^", 6, True{}}}
    case _:
      None{}

type ExprStack is Data:
  ExprStack{ops: +List<Operator>, values: +List<Expression>}

type Boundary is Data:
  Incoming{precedence: U32, right_associative: Bool}
  CloseGroup{}
  Finish{}

def reduce_now(boundary: Boundary, +precedence: U32) -> Bool:
  match boundary:
    case Incoming{+next, right}:
      (precedence > next : U32) || (U32.is_eq(precedence, next) && Bool.not(right))
    case _:
      True{}

def reduce_next(+ops: +List<Operator>, boundary: Boundary) -> Bool:
  match ops:
    case Infix{_, precedence, _} <> _:
      reduce_now(boundary, precedence)
    case _:
      False{}

def reduce(+ops: +List<Operator>, reduce_top: Bool, values: +List<Expression>, +boundary: Boundary) -> Result<&2, &2, Common.Diagnostic, ExprStack>:
  match ops:
    case Nil{}:
      match boundary:
        case CloseGroup{}:
          Fail{Common.Invalid{"unmatched BASIC closing parenthesis"}}
        case _:
          Done{ExprStack{[], values}}
    case Group{} <> rest:
      match boundary:
        case CloseGroup{}:
          Done{ExprStack{rest, values}}
        case Finish{}:
          Fail{Common.Invalid{"unclosed BASIC parenthesis"}}
        case Incoming{_, _}:
          Done{ExprStack{ops, values}}
    case Infix{op, _, _} <> +rest:
      match reduce_top:
        case False{}:
          Done{ExprStack{ops, values}}
        case True{}:
          match values:
            case top <> left <> tail:
              reduce(rest, reduce_next(rest, boundary), Binary{op, left, top} <> tail, boundary)
            case _:
              Fail{Common.Invalid{"BASIC operator needs two operands"}}

type Expectation is Data:
  Operand{}
  OperatorOrEnd{}

def atom(+text: String, is_literal: Bool, is_name: Bool) -> Result<&2, &2, Common.Diagnostic, Expression>:
  match is_literal is_name:
    case True{} _:
      Done{Literal{text}}
    case _ True{}:
      Done{Name{text}}
    case _ _:
      Fail{Common.Invalid{"BASIC invalid operand"}}

def push_atom(atom_result: Result<&2, &2, Common.Diagnostic, Expression>, ops: +List<Operator>, values: +List<Expression>) -> Result<&2, &2, Common.Diagnostic, ExprStack>:
  match atom_result:
    case Done{value}:
      Done{ExprStack{ops, value <> values}}
    case Fail{err}:
      Fail{err}

def push_infix(op: Operator, stack: Result<&2, &2, Common.Diagnostic, ExprStack>) -> Result<&2, &2, Common.Diagnostic, ExprStack>:
  match stack:
    case Done{ExprStack{ops, values}}:
      Done{ExprStack{op <> ops, values}}
    case Fail{err}:
      Fail{err}

def incoming_op(candidate: Maybe<Operator>, +ops: +List<Operator>, values: +List<Expression>) -> Result<&2, &2, Common.Diagnostic, ExprStack>:
  match candidate:
    case Some{Infix{op, +precedence, +right}}:
      +incoming: Boundary = Incoming{precedence, right}
      push_infix(Infix{op, precedence, right}, reduce(ops, reduce_next(ops, incoming), values, incoming))
    case _:
      Fail{Common.Invalid{"BASIC expected an infix operator"}}

def finish_expression(stack: Result<&2, &2, Common.Diagnostic, ExprStack>) -> Result<&2, &2, Common.Diagnostic, Expression>:
  match stack:
    case Done{ExprStack{Nil{}, value <> Nil{}}}:
      Done{value}
    case Fail{err}:
      Fail{err}
    case _:
      Fail{Common.Invalid{"BASIC malformed expression"}}

def parse_expression(+tokens: +List<Token>, expect: Expectation, stack: Result<&2, &2, Common.Diagnostic, ExprStack>) -> Result<&2, &2, Common.Diagnostic, Expression>:
  match tokens expect stack:
    case _ _ Fail{err}:
      Fail{err}
    case Nil{} OperatorOrEnd{} Done{ExprStack{+ops, values}}:
      finish_expression(reduce(ops, reduce_next(ops, Finish{}), values, Finish{}))
    case Word{+text} <> rest Operand{} Done{ExprStack{ops, values}}:
      parse_expression(rest, OperatorOrEnd{}, push_atom(atom(text, literal(text), identifier(text)), ops, values))
    case Symbol{"("} <> rest Operand{} Done{ExprStack{ops, values}}:
      parse_expression(rest, Operand{}, Done{ExprStack{Group{} <> ops, values}})
    case Symbol{")"} <> rest OperatorOrEnd{} Done{ExprStack{+ops, values}}:
      parse_expression(rest, OperatorOrEnd{}, reduce(ops, reduce_next(ops, CloseGroup{}), values, CloseGroup{}))
    case Symbol{op} <> rest OperatorOrEnd{} Done{ExprStack{ops, values}}:
      parse_expression(rest, Operand{}, incoming_op(infix(op), ops, values))
    case Word{op} <> rest OperatorOrEnd{} Done{ExprStack{ops, values}}:
      parse_expression(rest, Operand{}, incoming_op(infix(op), ops, values))
    case _ _ _:
      Fail{Common.Invalid{"BASIC expected an expression operand"}}

def expression(tokens: +List<Token>) -> Result<&2, &2, Common.Diagnostic, Expression>:
  parse_expression(tokens, Operand{}, Done{ExprStack{[], []}})

def attach_assignment(target: String, valid: Bool, result: Result<&2, &2, Common.Diagnostic, Expression>) -> Result<&2, &2, Common.Diagnostic, Statement>:
  match valid result:
    case False{} _:
      Fail{Common.Invalid{"BASIC invalid assignment target"}}
    case True{} Done{expr}:
      Done{Assignment{target, expr}}
    case True{} Fail{err}:
      Fail{err}

def attach_verify(result: Result<&2, &2, Common.Diagnostic, Expression>) -> Result<&2, &2, Common.Diagnostic, Statement>:
  match result:
    case Done{expr}:
      Done{Verify{expr}}
    case Fail{err}:
      Fail{err}

def dimension_digits(text: String, +value: U32, valid: Bool) -> Maybe<U32>:
  match text valid:
    case _ False{}:
      None{}
    case SNil{} True{}:
      Some{value}
    case SCon{c, rest} True{}:
      +n = Char.to_u32(c)
      +next = ((value * 10 : U32) + (n - 48 : U32) : U32)
      dimension_digits(rest, next, digit(n) && (next <= 75 : U32))

def dimension_result(field: String, kind: FieldKind, field_ok: Bool, width: Maybe<U32>) -> Result<&2, &2, Common.Diagnostic, Statement>:
  match field_ok width:
    case False{} _:
      Fail{Common.Invalid{"BASIC invalid DIM field name"}}
    case True{} Some{0}:
      Fail{Common.Invalid{"BRC-173 DIM width outside 1..75"}}
    case True{} Some{size}:
      Done{Dimension{field, size, kind}}
    case True{} None{}:
      Fail{Common.Invalid{"BRC-173 DIM width outside 1..75"}}

def parse_dimension(+field: String, width: String, kind: FieldKind) -> Result<&2, &2, Common.Diagnostic, Statement>:
  dimension_result(field, kind, identifier(field), dimension_digits(width, 0, True{}))

def parse_dim_kind(kind: String, field: String, width: String) -> Result<&2, &2, Common.Diagnostic, Statement>:
  match kind:
    case "%":
      parse_dimension(field, width, Numeric{})
    case "$":
      parse_dimension(field, width, Opaque{})
    case _:
      Fail{Common.Invalid{"BASIC expected DIM field marker"}}

def parse_dim_tokens(tokens: +List<Token>) -> Result<&2, &2, Common.Diagnostic, Statement>:
  match tokens:
    case Word{field} <> Symbol{kind} <> Word{width} <> Nil{}:
      parse_dim_kind(kind, field, width)
    case _:
      Fail{Common.Invalid{"BASIC expected DIM name%width or DIM name$width"}}

def assign_after_target(+target: String, tokens: +List<Token>) -> Result<&2, &2, Common.Diagnostic, Statement>:
  match tokens:
    case Symbol{"="} <> rest:
      attach_assignment(target, identifier(target), expression(rest))
    case Symbol{","} <> _:
      Fail{Common.Unsupported{"BASIC SPLIT source parser is outside the single-line expression profile"}}
    case _:
      Fail{Common.Invalid{"BASIC expected target = expression"}}

def parse_let_tokens(tokens: +List<Token>) -> Result<&2, &2, Common.Diagnostic, Statement>:
  match tokens:
    case Word{target} <> rest:
      assign_after_target(target, rest)
    case _:
      Fail{Common.Invalid{"BASIC expected LET target = expression"}}

def statement_after_word(+head: String, tail: +List<Token>) -> Result<&2, &2, Common.Diagnostic, Statement>:
  match head:
    case "LET":
      parse_let_tokens(tail)
    case "VERIFY":
      attach_verify(expression(tail))
    case "DIM":
      parse_dim_tokens(tail)
    case "IF":
      Fail{Common.Unsupported{"BASIC IF source parser is outside the single-line expression profile"}}
    case "FOR":
      Fail{Common.Unsupported{"BASIC FOR source parser is outside the single-line expression profile"}}
    case _:
      assign_after_target(head, tail)

def parse_statement(tokens: +List<Token>) -> Result<&2, &2, Common.Diagnostic, Statement>:
  match tokens:
    case Word{head} <> tail:
      statement_after_word(head, tail)
    case _:
      Fail{Common.Invalid{"BASIC expected a statement"}}

def strip_trailing_eol(tokens: +List<Token>) -> +List<Token>:
  match tokens:
    case Eol{} <> tail:
      strip_trailing_eol(tail)
    case _:
      tokens

def has_eol(tokens: +List<Token>) -> Bool:
  match tokens:
    case Nil{}:
      False{}
    case Eol{} <> _:
      True{}
    case _ <> tail:
      has_eol(tail)

def attach_line(number: Maybe<&2, String>, parsed: Result<&2, &2, Common.Diagnostic, Statement>) -> Result<&2, &2, Common.Diagnostic, SourceLine>:
  match parsed:
    case Done{statement}:
      Done{SourceLine{number, statement}}
    case Fail{err}:
      Fail{err}

def line_number(+text: String, +rest: +List<Token>, numbered: Bool) -> Result<&2, &2, Common.Diagnostic, SourceLine>:
  match numbered:
    case True{}:
      attach_line(Some{text}, parse_statement(rest))
    case False{}:
      attach_line(None{}, parse_statement(Word{text} <> rest))

def parse_line_tokens(tokens: +List<Token>, multiline: Bool) -> Result<&2, &2, Common.Diagnostic, SourceLine>:
  match tokens multiline:
    case _ True{}:
      Fail{Common.Unsupported{"BASIC multiline source needs the program parser"}}
    case Word{+text} <> rest False{}:
      line_number(text, rest, decimal(text))
    case _ False{}:
      Fail{Common.Invalid{"BASIC expected a statement line"}}

def parse_lexed(lexed: Result<&2, &2, Common.Diagnostic, +List<Token>>) -> Result<&2, &2, Common.Diagnostic, SourceLine>:
  match lexed:
    case Fail{err}:
      Fail{err}
    case Done{tokens}:
      +trimmed = List.reverse(&2, Token, strip_trailing_eol(List.reverse(&2, Token, tokens)))
      parse_line_tokens(trimmed, has_eol(trimmed))

def parse_line(text: String) -> Result<&2, &2, Common.Diagnostic, SourceLine>:
  parse_lexed(lex(512n, lex_one(text, [], [])))

# §6 stack order is bottom first. The three picks all have depth three:
# each copied operand increases the depth of subsequent original cells by one.
def expression_script() -> +List<U32>:
  [1, 3, 121, 1, 3, 121, 1, 3, 121, 150, 147, 119]

def no_duplicate(+a: String, +b: String, +c: String, +target: String) -> Bool:
  Bool.not(same_text(a, b) || same_text(a, c) || same_text(a, target) || same_text(b, c) || same_text(b, target) || same_text(c, target))

def assignment_name(+target: String) -> Bool:
  match target:
    case "LET":
      False{}
    case "VERIFY":
      False{}
    case "DIM":
      False{}
    case "IF":
      False{}
    case "FOR":
      False{}
    case _:
      identifier(target)

def entry_names(+a: String, +b: String, +c: String, +target: String) -> Bool:
  identifier(a) && identifier(b) && identifier(c) && assignment_name(target) && no_duplicate(a, b, c, target)

def expression_matches(matches: Bool) -> Result<&2, &2, Common.Diagnostic, CompileResult>:
  match matches:
    case True{}:
      Done{Compiled{expression_script()}}
    case False{}:
      Fail{Common.Unsupported{"BASIC expression stack order is outside the BRC-173 section 6 lowering profile"}}

def compile_expression(entry: +List<String>, target: String, value: Expression) -> Result<&2, &2, Common.Diagnostic, CompileResult>:
  match entry value:
    case +a <> +b <> +c <> +slot <> Nil{} Binary{"+", Name{first}, Binary{"/", Name{second}, Name{third}}}:
      expression_matches(entry_names(a, b, c, slot) && same_text(a, first) && same_text(b, second) && same_text(c, third) && same_text(slot, target))
    case _ _:
      Fail{Common.Unsupported{"BASIC only the BRC-173 section 6 assignment shape is lowered"}}

def compile_dimension(mode: Mode, valid: Bool) -> Result<&2, &2, Common.Diagnostic, CompileResult>:
  match mode valid:
    case _ False{}:
      Fail{Common.Invalid{"BRC-173 DIM width outside 1..75"}}
    case Standalone{} True{}:
      Fail{Common.Invalid{"BRC-173 DIM requires state-layout mode"}}
    case StateLayout{} True{}:
      Fail{Common.Unsupported{"BASIC state peel and rebuild are outside the lowering profile"}}

def compile(mode: Mode, entry: +List<String>, line: SourceLine) -> Result<&2, &2, Common.Diagnostic, CompileResult>:
  match line:
    case SourceLine{_, Assignment{target, value}}:
      compile_expression(entry, target, value)
    case SourceLine{_, Dimension{_, +width, _}}:
      compile_dimension(mode, (width >= 1 : U32) && (width <= 75 : U32))
    case _:
      Fail{Common.Unsupported{"BASIC statement lowering is outside the BRC-173 section 6 expression profile"}}

def compile_parsed(mode: Mode, stack: +List<String>, parsed: Result<&2, &2, Common.Diagnostic, SourceLine>) -> Result<&2, &2, Common.Diagnostic, CompileResult>:
  match parsed:
    case Done{line}:
      compile(mode, stack, line)
    case Fail{err}:
      Fail{err}

def compile_source(mode: Mode, stack: +List<String>, source: String) -> Result<&2, &2, Common.Diagnostic, CompileResult>:
  compile_parsed(mode, stack, parse_line(source))

def make_listing(+a: String, +b: String, +c: String, +target: String, +original: +List<U32>, valid: Bool) -> Result<&2, &2, Common.Diagnostic, DecompileResult>:
  match valid:
    case True{}:
      Done{Decompiled{SourceLine{Some{"10"}, Assignment{target, Binary{"+", Name{a}, Binary{"/", Name{b}, Name{c}}}}},
        "10 " ++ target ++ " = " ++ a ++ " + " ++ b ++ " / " ++ c, original}}
    case False{}:
      Fail{Common.Invalid{"BASIC entry names must be distinct source identifiers"}}

def decompile_entry(entry: Maybe<&2, +List<String>>, original: +List<U32>) -> Result<&2, &2, Common.Diagnostic, DecompileResult>:
  match entry:
    case None{}:
      make_listing("v0", "v1", "v2", "v3", original, True{})
    case Some{+a <> +b <> +c <> +target <> Nil{}}:
      make_listing(a, b, c, target, original, entry_names(a, b, c, target))
    case _:
      Fail{Common.Invalid{"BASIC cannot track the section 6 script with this entry stack"}}

def same_script(a: +List<U32>, b: +List<U32>) -> Bool:
  match a b:
    case Nil{} Nil{}:
      True{}
    case x <> xs y <> ys:
      U32.is_eq(x, y) && same_script(xs, ys)
    case _ _:
      False{}

def recover_sequence(exact: Bool, entry: Maybe<&2, +List<String>>, original: +List<U32>) -> Result<&2, &2, Common.Diagnostic, DecompileResult>:
  match exact:
    case True{}:
      decompile_entry(entry, original)
    case False{}:
      Fail{Common.Unsupported{"BASIC only the BRC-173 section 6 opcode sequence is recovered"}}

def decompile_parsed(parsed: Result<&2, &2, Script.ScriptError, Script.Script>, original: +List<U32>, entry: Maybe<&2, +List<String>>) -> Result<&2, &2, Common.Diagnostic, DecompileResult>:
  match parsed:
    case Done{script}:
      recover_sequence(same_script(Script.encode_script(script), expression_script()), entry, original)
    case Fail{Script.ResourceLimit{}}:
      Fail{Common.ResourceLimit{"BASIC Script parser budget"}}
    case Fail{_}:
      Fail{Common.Invalid{"BASIC malformed Script chunks"}}

def decompile_bytes(ok: Bool, +script: +List<U32>, entry: Maybe<&2, +List<String>>) -> Result<&2, &2, Common.Diagnostic, DecompileResult>:
  match ok:
    case False{}:
      Fail{Common.Invalid{"BASIC script byte out of 0..255 domain"}}
    case True{}:
      decompile_parsed(Script.parse_script(script), script, entry)

def decompile(+script: +List<U32>, entry: Maybe<&2, +List<String>>) -> Result<&2, &2, Common.Diagnostic, DecompileResult>:
  decompile_bytes(Validated.bytes_ok(script), script, entry)

def publish_port() -> Common.Diagnostic:
  Common.MissingDependency{"BASIC chain retrieval, authorization and deployment require external adapters"}
