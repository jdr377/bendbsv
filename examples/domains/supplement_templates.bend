import Base
import ../../pkgs/primitives/bytes.bend as Bytes
import ../../pkgs/primitives/hash.bend as Hash
import ../../pkgs/script/templates.bend as Templates
import ../../pkgs/protocols/common.bend as Common

def hex_bs(+bs: +List<U32>) -> String:
  match bs:
    case Nil{}:
      ""
    case h <> t:
      Bytes.byte_hex(h) ++ hex_bs(t)

def show_hash160_r(r: Result<&2, &2, Common.Diagnostic, Templates.Hash160>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{_}:
      "fail"

def main() -> IO(Unit):
  IO.bind(Unit, Unit, IO.print("case=templates.p2pkh.lock out=" ++ hex_bs(Templates.p2pkh_lock_bytes(Templates.P2pkhLock{Templates.Hash160{Hash.hash160([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])}})) ++ "\n"), u01 =>
  IO.bind(Unit, Unit, IO.print("case=templates.make_hash160 out=" ++ show_hash160_r(Templates.make_hash160(Hash.hash160([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]))) ++ "\n"), u02 =>
  IO.exit(0)))
