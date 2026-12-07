import Base
import ./vectors.bend as V

type Vector is Data:
  Vector{name: String, ok: Bool}

def report(ok: Bool, name: String) -> String:
  match ok:
    case True{}:
      "PASS " ++ name
    case False{}:
      "FAIL " ++ name

def reports(rows: +List<Vector>) -> +List<String>:
  match rows:
    case Nil{}:
      []
    case Con{Vector{name, ok}, tail}:
      report(ok, name) <> reports(tail)

def data(negative_control: Bool) -> +List<Vector>:
  [
    Vector{"negative-control", Bool.not(negative_control) || V.expect("/pay @a 5 sats", None{}, [], "pay|@a=@a|sats:0:6")},
    Vector{"pay", V.pay()},
    Vector{"message", V.message()},
    Vector{"request", V.request()},
    Vector{"tip", V.tip()},
    Vector{"split", V.split()},
    Vector{"subscribe_start", V.subscribe_start()},
    Vector{"subscribe_off", V.subscribe_off()},
    Vector{"whois", V.whois()},
    Vector{"attest", V.attest()},
    Vector{"scope", V.scope()},
    Vector{"trolltoll_set", V.trolltoll_set()},
    Vector{"trolltoll_off", V.trolltoll_off()},
    Vector{"delegate", V.delegate()},
    Vector{"revoke", V.revoke()},
    Vector{"handoff", V.handoff()},
    Vector{"sign", V.sign()},
    Vector{"receipt", V.receipt()},
    Vector{"help", V.help()},
    Vector{"refund", V.refund()},
    Vector{"cancel", V.cancel()},
    Vector{"standing", V.standing()},
    Vector{"send", V.send()},
    Vector{"escrow_asset", V.escrow_asset()},
    Vector{"escrow_amount", V.escrow_amount()},
    Vector{"token", V.token()},
    Vector{"satoshi_range", V.satoshi_range()},
    Vector{"verb_boundary", V.verb_boundary()},
    Vector{"required_binding", V.required_binding()},
    Vector{"reserved", V.reserved()},
    Vector{"quoted", V.quoted()},
    Vector{"input_origin", V.input_origin()},
    Vector{"adapter", V.adapter()}
  ]

def run_all(negative_control: Bool) -> +List<String>:
  reports(data(negative_control))

def render(lines: +List<String>) -> String:
  match lines:
    case Nil{}:
      ""
    case Con{line, rest}:
      line ++ "\n" ++ render(rest)

def main() -> String:
  render(run_all(False{}))

def negative_main() -> String:
  render(run_all(True{}))
