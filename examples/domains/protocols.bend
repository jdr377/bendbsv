import Base
import ../../pkgs/primitives/bytes.bend as Bytes
import ../../pkgs/protocols/common.bend as Common
import ../../pkgs/protocols/messages_real.bend as Messages
import ../../pkgs/protocols/certificates_real.bend as Certificates
import ../../pkgs/wallet/actions100.bend as Actions

def hex_bs(+bs: +List<U32>) -> String:
  match bs:
    case Nil{}:
      ""
    case h <> t:
      Bytes.byte_hex(h) ++ hex_bs(t)

def show_cn(x: U32) -> String:
  Bytes.byte_hex(x)

def show_bool(b: Bool) -> String:
  match b:
    case True{}:
      "true"
    case False{}:
      "false"

def show_diag(d: Common.Diagnostic) -> String:
  show_cn(Common.diagnostic_tag(d))

def show_none(m: Maybe<&2, Actions.Draft>) -> String:
  match m:
    case Some{_}:
      "some"
    case None{}:
      "none"

def main() -> IO(Unit):
  IO.bind(Unit, Unit, IO.print("case=common.diagnostic_tag out=" ++ show_diag(Common.ResourceLimit{"limit"}) ++ "\n"), u01 =>
  IO.bind(Unit, Unit, IO.print("case=messages.valid_compressed_G out=" ++ show_bool(Messages.valid_compressed([2, 121, 190, 102, 126, 249, 220, 187, 172, 85, 160, 98, 149, 206, 135, 11, 7, 2, 155, 252, 219, 45, 206, 40, 217, 89, 242, 129, 91, 22, 248, 23, 152])) ++ "\n"), u02 =>
  IO.bind(Unit, Unit, IO.print("case=certificates.contains out=" ++ show_bool(Certificates.contains([[99], [7]], [7])) ++ "\n"), u03 =>
  IO.bind(Unit, Unit, IO.print("case=actions.find_draft_none out=" ++ show_none(Actions.find_draft([], [1, 1, 1, 1])) ++ "\n"), u04 =>
  IO.exit(0)))))
