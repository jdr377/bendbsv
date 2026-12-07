import Base
import ../../pkgs/primitives/bytes.bend as Bytes
import ../../pkgs/crypto/brc43_contract.bend as Brc43
import ../../pkgs/crypto/public_key.bend as PublicKey
import ../../pkgs/protocols/common.bend as Common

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

def show_cn(x: U32) -> String:
  Bytes.byte_hex(x)

def show_level(r: Result<&2, &2, Common.Diagnostic, Brc43.SecurityLevel>) -> String:
  match r:
    case Done{level}:
      show_cn(Brc43.level_byte(level))
    case Fail{_}:
      "fail"

def main() -> IO(Unit):
  IO.bind(Unit, Unit, IO.print("case=brc43.security_level_2 out=" ++ show_level(Brc43.parse_security_level_code(50)) ++ "\n"), u16 =>
  IO.bind(Unit, Unit, IO.print("case=public_key.G.format out=" ++ show_bool(PublicKey.exactly_33([2, 121, 190, 102, 126, 249, 220, 187, 172, 85, 160, 98, 149, 206, 135, 11, 7, 2, 155, 252, 219, 45, 206, 40, 217, 89, 242, 129, 91, 22, 248, 23, 152])) ++ "\n"), u17 =>
  IO.exit(0)))
