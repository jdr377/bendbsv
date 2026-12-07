import Base
import ../../pkgs/script/interpreter.bend as Interpreter
import ../../pkgs/script/stack.bend as Stack
import ../../pkgs/script/control.bend as Control

def show_interp(r: Result<&2, &2, Interpreter.EngineFailure, Control.Machine>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{_}:
      "fail"

def build_result() -> Result<&2, &2, Interpreter.EngineFailure, Control.Machine>:
  Interpreter.exec_num_binary(147, Interpreter.push_pair([2], [3], Stack.ScriptStack{Nil{}}, Nil{}, Nil{}, False{}, None{}, False{}, Stack.ScriptStack{Nil{}}))

def main() -> IO(Unit):
  IO.bind(Unit, Unit, IO.print("case=interpreter.op_add out=" ++ show_interp(build_result()) ++ "\n"), u =>
  IO.exit(0))
