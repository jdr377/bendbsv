import Base
import ../../pkgs/primitives/bytes.bend as Bytes
import ../../pkgs/crypto/brc42_limb.bend as Brc42

def hex_bs(+bs: +List<U32>) -> String:
  match bs:
    case Nil{}:
      ""
    case h <> t:
      Bytes.byte_hex(h) ++ hex_bs(t)

def show_brc42(r: Result<&2, &2, Brc42.Brc42Error, +List<U32>>) -> String:
  match r:
    case Done{bs}:
      hex_bs(bs)
    case Fail{_}:
      "fail"

def main() -> IO(Unit):
  IO.bind(Unit, Unit, IO.print("case=brc42.child.priv out=" ++ show_brc42(Brc42.brc42_child_private([7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], [2, 121, 190, 102, 126, 249, 220, 187, 172, 85, 160, 98, 149, 206, 135, 11, 7, 2, 155, 252, 219, 45, 206, 40, 217, 89, 242, 129, 91, 22, 248, 23, 152], [105, 110, 97, 32, 105, 110, 97, 32])) ++ "\n"), u =>
  IO.exit(0))
