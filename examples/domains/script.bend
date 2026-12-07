import Base
import ../../pkgs/primitives/bytes.bend as Bytes
import ../../pkgs/script/arithmetic.bend as Arithmetic
import ../../pkgs/script/byte_ops.bend as ByteOps
import ../../pkgs/script/sighash.bend as Sighash
import ../../pkgs/script/sighash_legacy.bend as SighashLegacy
import ../../pkgs/script/control.bend as Control

def hex_bs(+bs: +List<U32>) -> String:
  match bs:
    case Nil{}:
      ""
    case h <> t:
      Bytes.byte_hex(h) ++ hex_bs(t)

def show_bool(b: Bool) -> String:
  match b:
    case True{}:
      "true"
    case False{}:
      "false"

def show_execpair(e: Control.ExecPair) -> String:
  match e:
    case Control.ExecPair{exec, machine}:
      show_bool(exec)

def show_u32(x: U32) -> String:
  Bytes.byte_hex(x)

def main() -> IO(Unit):
  IO.bind(Unit, Unit, IO.print("case=byte_ops.op_equal out=" ++ show_bool(ByteOps.op_equal([1, 2, 3], [1, 2, 3])) ++ "\n"), u01 =>
  IO.bind(Unit, Unit, IO.print("case=arithmetic.op_add out=" ++ hex_bs(Arithmetic.op_add([3], [4])) ++ "\n"), u02 =>
  IO.bind(Unit, Unit, IO.print("case=sighash.sighash_all out=" ++ show_u32(Sighash.sighash_all()) ++ "\n"), u03 =>
  IO.bind(Unit, Unit, IO.print("case=sighash_legacy.is_chronicle out=" ++ show_bool(SighashLegacy.is_chronicle(0)) ++ "\n"), u04 =>
  IO.bind(Unit, Unit, IO.print("case=control.empty out=" ++ show_execpair(Control.machine_exec(Control.empty_machine())) ++ "\n"), u05 =>
  IO.exit(0))))))
