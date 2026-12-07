import Base
import ../../pkgs/primitives/bytes.bend as Bytes
import ../../pkgs/script/number.bend as ScriptNum
import ../../pkgs/script/signature_ops.bend as SigOps

def hex_bs(+bs: +List<U32>) -> String:
  match bs:
    case Nil{}:
      ""
    case h <> t:
      Bytes.byte_hex(h) ++ hex_bs(t)

def show_u32(x: U32) -> String:
  Bytes.byte_hex(x)

def show_bool(b: Bool) -> String:
  match b:
    case True{}:
      "true"
    case False{}:
      "false"

def show_script_num(r: Result<&2, &2, SigOps.SigOpError, U32>) -> String:
  match r:
    case Done{n}:
      hex_bs([n])
    case Fail{_}:
      "fail"

def main() -> IO(Unit):
  IO.bind(Unit, Unit, IO.print("case=number.bool_from_bytes out=" ++ show_bool(ScriptNum.bool_from_bytes([1])) ++ "\n"), u01 =>
  IO.bind(Unit, Unit, IO.print("case=signature_ops.script_num out=" ++ show_script_num(SigOps.script_num([5])) ++ "\n"), u02 =>
  IO.exit(0)))
