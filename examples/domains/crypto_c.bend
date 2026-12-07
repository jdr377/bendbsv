import Base
import ../../pkgs/primitives/bytes.bend as Bytes
import ../../pkgs/primitives/hash.bend as Hash
import ../../pkgs/crypto/scalar256.bend as Scalar256
import ../../pkgs/crypto/secp256k1_limb.bend as SecpLimb
import ../../pkgs/crypto/rfc6979.bend as Rfc6979

def show_bool(b: Bool) -> String:
  match b:
    case True{}:
      "true"
    case False{}:
      "false"

def limb_bytes(+x: U32) -> +List<U32>:
  [U32.and(x, 255), U32.and(U32.shrn(x, 8n), 255), U32.and(U32.shrn(x, 16n), 255), U32.and(U32.shrn(x, 24n), 255)]

def limb8_bytes(l0: U32, l1: U32, l2: U32, l3: U32, l4: U32, l5: U32, l6: U32, l7: U32) -> +List<U32>:
  List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, limb_bytes(l0), limb_bytes(l1)), limb_bytes(l2)), limb_bytes(l3)), limb_bytes(l4)), limb_bytes(l5)), limb_bytes(l6)), limb_bytes(l7))

def limb16_bytes(l0: U32, l1: U32, l2: U32, l3: U32, l4: U32, l5: U32, l6: U32, l7: U32, l8: U32, l9: U32, l10: U32, l11: U32, l12: U32, l13: U32, l14: U32, l15: U32) -> +List<U32>:
  List.append(&2, U32, limb8_bytes(l0, l1, l2, l3, l4, l5, l6, l7), limb8_bytes(l8, l9, l10, l11, l12, l13, l14, l15))

def hex_bs(+bs: +List<U32>) -> String:
  match bs:
    case Nil{}:
      ""
    case h <> t:
      Bytes.byte_hex(h) ++ hex_bs(t)

def hex16(s: Scalar256.Scalar256) -> String:
  match s:
    case Scalar256.Scalar256{d0, d1, d2, d3, d4, d5, d6, d7, d8, d9, d10, d11, d12, d13, d14, d15}:
      hex_bs(limb16_bytes(d15, d14, d13, d12, d11, d10, d9, d8, d7, d6, d5, d4, d3, d2, d1, d0))

def scalar_be_string(s: Scalar256.Scalar256) -> String:
  match s:
    case Scalar256.Scalar256{d0, d1, d2, d3, d4, d5, d6, d7, d8, d9, d10, d11, d12, d13, d14, d15}:
      hex_bs(limb16_bytes(d15, d14, d13, d12, d11, d10, d9, d8, d7, d6, d5, d4, d3, d2, d1, d0))


def show_rfc(r: Result<&2, &2, Rfc6979.Rfc6979Error, Scalar256.Scalar256>) -> String:
  match r:
    case Done{s}:
      scalar_be_string(s)
    case Fail{_}:
      "fail"


def main() -> IO(Unit):
  IO.bind(Unit, Unit, IO.print("case=scalar256.n256.limb0 out=" ++ hex16(Scalar256.n256()) ++ "\n"), u09 =>
  IO.bind(Unit, Unit, IO.print("case=scalar256.small7 out=" ++ hex16(Scalar256.small256s(7)) ++ "\n"), u10 =>
  IO.bind(Unit, Unit, IO.print("case=secp256k1.doubleG.eq out=" ++ show_bool(SecpLimb.JacobianEq(SecpLimb.CheckedDouble(SecpLimb.generator()), SecpLimb.twoG())) ++ "\n"), u11 =>
  IO.bind(Unit, Unit, IO.print("case=rfc6979.det out=" ++ show_rfc(Rfc6979.rfc6979_nonce([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], Hash.hash256([97, 98, 99]), 1000n)) ++ "\n"), u12 =>
  IO.exit(0)))))
