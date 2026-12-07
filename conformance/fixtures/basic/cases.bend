import Base
import ../../../pkgs/primitives/bytes.bend as Bytes
import ../../../pkgs/protocols/basic.bend as Basic
import ../../../pkgs/protocols/common.bend as Common

def context() -> +List<String>:
  ["v", "force", "mass", "nv"]

def expression_source() -> String:
  "10 nv = v + force / mass"

# BRC-173 §6 exact hex: 010379010379010379969377.
def published_script() -> +List<U32>:
  [1, 3, 121, 1, 3, 121, 1, 3, 121, 150, 147, 119]

def bytes_hex(s: +List<U32>) -> String:
  match s:
    case Nil{}:
      ""
    case h <> t:
      Bytes.byte_hex(h) ++ bytes_hex(t)

def as_hex(x: Result<&2, &2, Common.Diagnostic, Basic.CompileResult>) -> String:
  match x:
    case Done{Basic.Compiled{bytes}}:
      bytes_hex(bytes)
    case Fail{err}:
      "error:" ++ U32.show(Common.diagnostic_tag(err))

def as_script(x: Result<&2, &2, Common.Diagnostic, Basic.CompileResult>) -> Maybe<&2, +List<U32>>:
  match x:
    case Done{Basic.Compiled{bytes}}:
      Some{bytes}
    case Fail{_}:
      None{}

def status(-A: Data, x: Result<&2, &2, Common.Diagnostic, A>) -> U32:
  match x:
    case Done{_}:
      0
    case Fail{err}:
      Common.diagnostic_tag(err)

def listing(x: Result<&2, &2, Common.Diagnostic, Basic.DecompileResult>) -> String:
  match x:
    case Done{Basic.Decompiled{_, source, _}}:
      source
    case Fail{err}:
      "error:" ++ U32.show(Common.diagnostic_tag(err))

def same_result(original: +List<U32>, compiled: Result<&2, &2, Common.Diagnostic, Basic.CompileResult>) -> Bool:
  match compiled:
    case Done{Basic.Compiled{bytes}}:
      Basic.same_script(bytes, original)
    case Fail{_}:
      False{}

def recompile(x: Result<&2, &2, Common.Diagnostic, Basic.DecompileResult>, stack: +List<String>) -> Bool:
  match x:
    case Done{Basic.Decompiled{_, source, original}}:
      same_result(original, Basic.compile_source(Basic.Standalone{}, stack, source))
    case Fail{_}:
      False{}

def parse_shape(result: Result<&2, &2, Common.Diagnostic, Basic.SourceLine>) -> Bool:
  match result:
    case Done{Basic.SourceLine{Some{"10"}, Basic.Assignment{"nv", Basic.Binary{"+", Basic.Name{"v"}, Basic.Binary{"/", Basic.Name{"force"}, Basic.Name{"mass"}}}}}}:
      True{}
    case _:
      False{}

def caret_shape(result: Result<&2, &2, Common.Diagnostic, Basic.SourceLine>) -> Bool:
  match result:
    case Done{Basic.SourceLine{_, Basic.Assignment{_, Basic.Binary{"^", Basic.Literal{"2"}, Basic.Binary{"^", Basic.Literal{"3"}, Basic.Literal{"4"}}}}}}:
      True{}
    case _:
      False{}
