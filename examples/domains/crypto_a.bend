import Base
import ../../pkgs/primitives/bytes.bend as Bytes
import ../../pkgs/primitives/hash.bend as Hash
import ../../pkgs/crypto/kdf.bend as Kdf
import ../../pkgs/crypto/hmac.bend as Hmac

def hex_bs(+bs: +List<U32>) -> String:
  match bs:
    case Nil{}:
      ""
    case h <> t:
      Bytes.byte_hex(h) ++ hex_bs(t)

def show_pbkdf2(r: Result<&2, &2, Kdf.KdfError, +List<U32>>) -> String:
  match r:
    case Done{bs}:
      hex_bs(bs)
    case Fail{_}:
      "fail"

def main() -> IO(Unit):
  IO.bind(Unit, Unit, IO.print("case=hmac.sha256.quickbrownfox out=" ++ hex_bs(Hmac.hmac_sha256([107, 101, 121], [116, 104, 101, 32, 113, 117, 105, 99, 107, 32, 98, 114, 111, 119, 110, 32, 102, 111, 120, 32, 106, 117, 109, 112, 115, 32, 111, 118, 101, 114, 32, 116, 104, 101, 32, 108, 97, 122, 121, 32, 100, 111, 103])) ++ "\n"), u01 =>
  IO.bind(Unit, Unit, IO.print("case=pbkdf2.sha512.password.salt.1.64 out=" ++ show_pbkdf2(Kdf.pbkdf2_sha512([112, 97, 115, 115, 119, 111, 114, 100], [115, 97, 108, 116], 1n, 64n)) ++ "\n"), u02 =>
  IO.bind(Unit, Unit, IO.print("case=pbkdf2.sha512.iter2.32 out=" ++ show_pbkdf2(Kdf.pbkdf2_sha512([107], [115, 115], 2n, 32n)) ++ "\n"), u03 =>
  IO.exit(0))))
