import Base
import ../../pkgs/primitives/bytes.bend as Bytes
import ../../pkgs/protocols/common.bend as Common
import ../../pkgs/crypto/brc42_limb.bend as Brc42

# Runtime-supplied narrow BRC-42 driver (native-parity attempt).
#
# Reads the derivation parameters from argv as hex, derives through the
# existing checked Bend implementation (brc42_limb), and prints the result.
# No fixture constants are baked into this file; everything arrives at
# runtime. Usage:
#   supplement_brc42_rt <priv_hex> <pub_hex> <invoice_hex>
# Output:
#   case=brc42.child.priv out=<child_priv_hex>   (or "fail")

def hex_to_bytes_go(parsed: Maybe<&1, List<&1, U32>>) -> Maybe<+List<U32>>:
  match parsed:
    case Some{bs}:
      Some{Common.byte_list_copy(bs)}
    case None{}:
      None{}

def hex_to_bytes(+s: String) -> Maybe<+List<U32>>:
  hex_to_bytes_go(Bytes.from_hex(s))

def show_hex(+bs: +List<U32>) -> String:
  match bs:
    case Nil{}:
      ""
    case h <> t:
      Bytes.byte_hex(h) ++ show_hex(t)

def show_brc42(r: Result<&2, &2, Brc42.Brc42Error, +List<U32>>) -> String:
  match r:
    case Done{bs}:
      show_hex(bs)
    case Fail{_}:
      "fail"

def fail_malformed() -> Result<&2, &2, Brc42.Brc42Error, +List<U32>>:
  Fail{Brc42.BadInvoice{}}

def derive(mpriv: Maybe<+List<U32>>, mpub: Maybe<+List<U32>>, minv: Maybe<+List<U32>>) -> Result<&2, &2, Brc42.Brc42Error, +List<U32>>:
  match mpriv:
    case Some{priv}:
      match mpub:
        case Some{pub}:
          match minv:
            case Some{invoice}:
              Brc42.brc42_child_private(priv, pub, invoice)
            case None{}:
              fail_malformed()
        case None{}:
          fail_malformed()
    case None{}:
      fail_malformed()

def usage_exit() -> IO(Unit):
  IO.bind(Unit, Unit, IO.print("usage: supplement_brc42_rt <priv_hex> <pub_hex> <invoice_hex>\n"), u => IO.exit(2))

def run_args2(args2: List<String>) -> IO(Unit):
  match args2:
    case _ <> rest:
      match rest:
        case +priv_hex <> +pub_hex <> +invoice_hex <> _:
          derived = derive(hex_to_bytes(priv_hex), hex_to_bytes(pub_hex), hex_to_bytes(invoice_hex))
          IO.bind(Unit, Unit, IO.print("case=brc42.child.priv out=" ++ show_brc42(derived) ++ "\n"), u => IO.exit(0))
        case _:
          usage_exit()
    case Nil{}:
      usage_exit()

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args2(args))
