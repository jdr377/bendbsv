import Base
import ../../pkgs/primitives/bytes.bend as Bytes
import ../../pkgs/crypto/der.bend as Der
import ../../pkgs/crypto/scalar256.bend as Scalar256

def hex_bs(+bs: +List<U32>) -> String:
  match bs:
    case Nil{}:
      ""
    case h <> t:
      Bytes.byte_hex(h) ++ hex_bs(t)

def show_der(r: Result<&2, &2, Der.DerError, +List<U32>>) -> String:
  match r:
    case Done{bs}:
      hex_bs(bs)
    case Fail{_}:
      "fail"

def main() -> IO(Unit):
  IO.bind(Unit, Unit, IO.print("case=der.roundtrip out=" ++ show_der(Der.der_encode(Der.DerSig{Scalar256.small256s(3), Scalar256.small256s(4)})) ++ "\n"), u14 =>
  IO.exit(0))
