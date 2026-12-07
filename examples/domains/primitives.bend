import Base
import ../../pkgs/primitives/bytes.bend as Bytes
import ../../pkgs/primitives/u64.bend as U64
import ../../pkgs/primitives/compactsize.bend as CompactSize
import ../../pkgs/primitives/validated.bend as Validated
import ../../pkgs/primitives/hash.bend as Hash
import ../../pkgs/crypto/kdf.bend as Kdf
import ../../pkgs/primitives/fe256.bend as Fe256

def hi_lo(lo: U32, hi: U32) -> U64.U64:
  U64.U64{lo, hi}

def u64_of_go(m: Maybe<U64.U64>) -> U64.U64:
  match m:
    case Some{u}:
      u
    case None{}:
      U64.U64{0, 0}

def u64_of(+bs: +List<U32>) -> U64.U64:
  u64_of_go(U64.from_le_bytes(bs))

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

def show_nat(n: Nat) -> String:
  "01"

def main() -> IO(Unit):
  IO.bind(Unit, Unit, IO.print("case=u64.le.hiword out=" ++ hex_bs(U64.to_le_bytes(hi_lo(4275878552, 2309737967))) ++ "\n"), u01 =>
  IO.bind(Unit, Unit, IO.print("case=u64.be.hiword out=" ++ hex_bs(U64.to_be_bytes(hi_lo(4275878552, 2309737967))) ++ "\n"), u02 =>
  IO.bind(Unit, Unit, IO.print("case=u64.le.roundtrip out=" ++ hex_bs(U64.to_le_bytes(u64_of([152, 186, 220, 254, 239, 205, 171, 137]))) ++ "\n"), u03 =>
  IO.bind(Unit, Unit, IO.print("case=compactsize.encode.252 out=" ++ hex_bs(CompactSize.encode(hi_lo(252, 0))) ++ "\n"), u04 =>
  IO.bind(Unit, Unit, IO.print("case=compactsize.encode.253 out=" ++ hex_bs(CompactSize.encode(hi_lo(253, 0))) ++ "\n"), u05 =>
  IO.bind(Unit, Unit, IO.print("case=compactsize.encode.65536 out=" ++ hex_bs(CompactSize.encode(hi_lo(65536, 0))) ++ "\n"), u06 =>
  IO.bind(Unit, Unit, IO.print("case=compactsize.encode.4294967295 out=" ++ hex_bs(CompactSize.encode(hi_lo(4294967295, 0))) ++ "\n"), u07 =>
  IO.bind(Unit, Unit, IO.print("case=compactsize.encode.4294967296 out=" ++ hex_bs(CompactSize.encode(hi_lo(0, 1))) ++ "\n"), u08 =>
  IO.bind(Unit, Unit, IO.print("case=bytes.reverse out=" ++ hex_bs(Bytes.reverse([1, 2, 3, 4, 5, 6, 7, 8])) ++ "\n"), u09 =>
  IO.bind(Unit, Unit, IO.print("case=validated.count_at_least.2 out=" ++ show_bool(Validated.count_at_least(2n, [1, 2, 3])) ++ "\n"), u10 =>
  IO.bind(Unit, Unit, IO.print("case=hash.sha256.abc out=" ++ hex_bs(Hash.sha256([97, 98, 99])) ++ "\n"), u11 =>
  IO.bind(Unit, Unit, IO.print("case=hash.hash160.abc out=" ++ hex_bs(Hash.hash160([97, 98, 99])) ++ "\n"), u12 =>
  IO.bind(Unit, Unit, IO.print("case=hash.rife160.abc out=" ++ hex_bs(Hash.ripemd160([97, 98, 99])) ++ "\n"), u13 =>
  IO.bind(Unit, Unit, IO.print("case=hash.hash256.abc out=" ++ hex_bs(Hash.hash256([97, 98, 99])) ++ "\n"), u14 =>
  IO.bind(Unit, Unit, IO.print("case=hash.sha512.abc out=" ++ hex_bs(Kdf.sha512([97, 98, 99])) ++ "\n"), u15 =>
  IO.exit(0))))))))))))))))
