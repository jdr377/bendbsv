import Base
import ./cases.bend as Cases
import ../../../pkgs/protocols/basic.bend as Basic

def boolean(x: Bool) -> String:
  match x:
    case True{}:
      "true"
    case False{}:
      "false"

def opcode(x: Maybe<U32>) -> String:
  match x:
    case Some{value}:
      U32.show(value)
    case None{}:
      "unsupported"

def main() -> IO(Unit):
  do IO<Unit>:
    IO.print("published-compile:" ++ Cases.as_hex(Basic.compile_source(Basic.Standalone{}, Cases.context(), Cases.expression_source())))
    IO.print("let-compile:" ++ Cases.as_hex(Basic.compile_source(Basic.Standalone{}, Cases.context(), "LET nv = v + force / mass")))
    IO.print("precedence:" ++ boolean(Cases.parse_shape(Basic.parse_line(Cases.expression_source()))))
    IO.print("power-association:" ++ boolean(Cases.caret_shape(Basic.parse_line("val = 2 ^ 3 ^ 4"))))
    IO.print("hex-literal:" ++ U32.show(Cases.status(Basic.SourceLine, Basic.parse_line("VERIFY x = &Hff"))))
    IO.print("bad-hex:" ++ U32.show(Cases.status(Basic.SourceLine, Basic.parse_line("VERIFY x = &HZ"))))
    IO.print("missing-operand:" ++ Cases.as_hex(Basic.compile_source(Basic.Standalone{}, Cases.context(), "nv = v + force /")))
    IO.print("unclosed-parenthesis:" ++ Cases.as_hex(Basic.compile_source(Basic.Standalone{}, Cases.context(), "nv = (v + force / mass")))
    IO.print("different-expression:" ++ Cases.as_hex(Basic.compile_source(Basic.Standalone{}, Cases.context(), "nv = (v + force) / mass")))
    IO.print("wrong-stack-order:" ++ Cases.as_hex(Basic.compile_source(Basic.Standalone{}, ["force", "v", "mass", "nv"], Cases.expression_source())))
    IO.print("dim-at-width-limit:" ++ U32.show(Cases.status(Basic.SourceLine, Basic.parse_line("DIM board%75"))))
    IO.print("dim-above-width-limit:" ++ U32.show(Cases.status(Basic.SourceLine, Basic.parse_line("DIM board%76"))))
    IO.print("dim-standalone:" ++ Cases.as_hex(Basic.compile_source(Basic.Standalone{}, [], "DIM board%2")))
    IO.print("dim-layout-port:" ++ Cases.as_hex(Basic.compile_source(Basic.StateLayout{}, [], "DIM record$2")))
    IO.print("verify-lowering:" ++ Cases.as_hex(Basic.compile_source(Basic.Standalone{}, Cases.context(), "VERIFY v > 0")))
    IO.print("inline-conditional:" ++ Cases.as_hex(Basic.compile_source(Basic.Standalone{}, Cases.context(), "IF v > 0 THEN nv = v ELSE nv = mass")))
    IO.print("compile-time-power:" ++ Cases.as_hex(Basic.compile_source(Basic.Standalone{}, Cases.context(), "nv = 2 ^ 3")))
    IO.print("numeric-equal:" ++ opcode(Basic.opcode_of("=")))
    IO.print("byte-equal:" ++ opcode(Basic.opcode_of("SAMEBYTES")))
    IO.print("byte-and:" ++ opcode(Basic.opcode_of("BITAND")))
    IO.print("boolean-and:" ++ opcode(Basic.opcode_of("AND")))
    IO.print("decompile-with-names:" ++ Cases.listing(Basic.decompile(Cases.published_script(), Some{Cases.context()})))
    IO.print("decompile-generated-names:" ++ Cases.listing(Basic.decompile(Cases.published_script(), None{})))
    IO.print("decompile-recompile:" ++ boolean(Cases.recompile(Basic.decompile(Cases.published_script(), Some{Cases.context()}), Cases.context())))
    IO.print("decompile-generated-recompile:" ++ boolean(Cases.recompile(Basic.decompile(Cases.published_script(), None{}), ["v0", "v1", "v2", "v3"])))
    IO.print("decompile-stack-underflow:" ++ Cases.listing(Basic.decompile(Cases.published_script(), Some{["v", "force", "mass"]})))
    IO.print("decompile-truncated-push:" ++ Cases.listing(Basic.decompile([1], None{})))
    IO.print("decompile-other-opcode:" ++ Cases.listing(Basic.decompile([81], None{})))
    return Unit{}
