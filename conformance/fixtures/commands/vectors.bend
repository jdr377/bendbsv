import Base
import ../../../pkgs/protocols/commands.bend as Commands
import ../../../pkgs/protocols/common.bend as Common
import ../../../pkgs/primitives/u64.bend as U64

# Each pair is evaluated through Commands.parse. The rendering is a test
# adapter for structural comparisons and is not a command wire format.

def units(unit: Commands.DurationUnit) -> String:
  match unit:
    case Commands.Minutes{}:
      "m"
    case Commands.Hours{}:
      "h"
    case Commands.Days{}:
      "d"

def frequency(period: Commands.Period) -> String:
  match period:
    case Commands.Daily{}:
      "day"
    case Commands.Weekly{}:
      "week"
    case Commands.Monthly{}:
      "month"

def amount(a: Commands.Amount) -> String:
  match a:
    case Commands.Satoshis{U64.U64{lo, hi}}:
      "sats:" ++ U32.show(hi) ++ ":" ++ U32.show(lo)
    case Commands.Fiat{currency, decimal}:
      currency ++ " " ++ decimal
    case Commands.Token{symbol, digits}:
      "token:" ++ digits ++ " " ++ symbol

def argument(a: Commands.Argument) -> String:
  match a:
    case Commands.Recipient{typed, normalized}:
      typed ++ "=" ++ normalized
    case Commands.Value{value}:
      amount(value)
    case Commands.Duration{digits, unit}:
      "duration:" ++ digits ++ units(unit)
    case Commands.Repeat{period}:
      "period:" ++ frequency(period)
    case Commands.FreeText{text}:
      "text:" ++ text
    case Commands.CommandName{verb}:
      "name:" ++ verb
    case Commands.Policy{policy}:
      "policy:" ++ policy
    case Commands.Asset{asset}:
      "asset:" ++ asset
    case Commands.Serial{serial}:
      "serial:" ++ serial
    case Commands.Scope{scope}:
      "scope:" ++ scope
    case Commands.Off{}:
      "off"

def arguments(items: +List<Commands.Argument>) -> String:
  match items:
    case Nil{}:
      ""
    case Con{item, rest}:
      "|" ++ argument(item) ++ arguments(rest)

def binding(b: Maybe<&2, String>) -> String:
  match b:
    case None{}:
      ""
    case Some{target}:
      "|binding:" ++ target

def result(out: Result<&2, &2, Common.Diagnostic, Commands.Input>) -> String:
  match out:
    case Done{Commands.Request{verb, args, target}}:
      verb ++ arguments(args) ++ binding(target)
    case Done{Commands.Chat{text}}:
      "chat:" ++ text
    case Fail{reason}:
      "error:" ++ U32.show(Common.diagnostic_tag(reason))

def expect(line: String, target: Maybe<&2, String>, symbols: +List<String>, expected: String) -> Bool:
  String.eq(result(Commands.parse(Commands.LocalComposer{}, line, target, symbols)), expected)

def quote_result(r: Commands.QuotedResult) -> String:
  match r:
    case Commands.Quoted{text, tail}:
      text ++ "|" ++ tail
    case Commands.MalformedQuote{}:
      "invalid"

def quoted() -> Bool:
  String.eq(quote_result(Commands.parse_quoted("\"say \\\"yes\\\"\" next")), "say \"yes\"| next") &&
  String.eq(quote_result(Commands.parse_quoted("\"unfinished")), "invalid") &&
  String.eq(quote_result(Commands.parse_quoted("\"bad\\q\"")), "invalid")

def input_origin() -> Bool:
  String.eq(result(Commands.parse(Commands.LiteralInput{}, "/pay @a 3 sats", None{}, [])), "chat:/pay @a 3 sats") &&
  String.eq(result(Commands.parse(Commands.LiteralInput{}, "//pay", None{}, [])), "chat://pay") &&
  expect("//pay @a 3 sats", None{}, [], "chat:/pay @a 3 sats") &&
  expect("plain conversation", None{}, [], "chat:plain conversation") &&
  expect("/ pay", None{}, [], "error:1") &&
  expect("/pay\t@a 3 sats", None{}, [], "error:1")

def port_error(o: Commands.DispatchOutcome) -> Bool:
  match o:
    case Commands.Dispatched{}:
      False{}
    case Commands.DispatchError{reason}:
      U32.is_eq(Common.diagnostic_tag(reason), 3)

def adapter() -> Bool:
  port_error(Commands.unavailable_dispatch(Commands.Request{"pay", [], None{}})) &&
  port_error(Commands.unavailable_dispatch(Commands.Chat{"/pay"}))

def pay() -> Bool:
  expect("/PaY @Brandon@HandCash $2.18", None{}, [], "pay|@Brandon@HandCash=@brandon@handcash|USD 2.18") &&
  expect("/pay @brandon@handcash $2.181", None{}, [], "error:1")

def message() -> Bool:
  expect("/message @Alice+Work@Example.NET Hello  there!  ", None{}, [], "message|@Alice+Work@Example.NET=@alice+work@example.net|text:Hello  there!  ") &&
  expect("/message @alice@example.net", None{}, [], "error:1")

def request() -> Bool:
  expect("/request alice@example.net CHF 5 luggage", None{}, [], "request|alice@example.net=@alice@example.net|CHF 5|text:luggage") &&
  expect("/request alice@example.net CHF +5", None{}, [], "error:1")

def tip() -> Bool:
  expect("/tip 12 sats", Some{"m1"}, [], "tip|sats:0:12|binding:m1") &&
  expect("/tip 12 Sat", Some{"m1"}, [], "error:1")

def split() -> Bool:
  expect("/split @a @b @c 21 sat", None{}, [], "split|@a=@a|@b=@b|@c=@c|sats:0:21") &&
  expect("/split @a 21 sat", None{}, [], "error:1")

def subscribe_start() -> Bool:
  expect("/subscribe @a USD $2.18 /week", None{}, [], "subscribe|@a=@a|USD 2.18|period:week") &&
  expect("/subscribe @a $2.18 /year", None{}, [], "error:1")

def subscribe_off() -> Bool:
  expect("/subscribe @a off", None{}, [], "subscribe|@a=@a|off") &&
  expect("/subscribe @a off $3", None{}, [], "error:1")

def whois() -> Bool:
  expect("/whois @A@Example.com", None{}, [], "whois|@A@Example.com=@a@example.com") &&
  expect("/whois @a@b@example.com", None{}, [], "error:1")

def attest() -> Bool:
  expect("/attest @a+work@b", None{}, [], "attest|@a+work@b=@a+work@b") &&
  expect("/attest @-a", None{}, [], "error:1")

def scope() -> Bool:
  expect("/scope contacts @a+tag", None{}, [], "scope|policy:contacts|@a+tag=@a+tag") &&
  expect("/scope contacts @a", None{}, [], "error:1")

def trolltoll_set() -> Bool:
  expect("/trolltoll 300 sats", None{}, [], "trolltoll|sats:0:300") &&
  expect("/trolltoll 300", None{}, [], "error:1")

def trolltoll_off() -> Bool:
  expect("/trolltoll @a off", None{}, [], "trolltoll|@a=@a|off") &&
  expect("/trolltoll @a Off", None{}, [], "error:1")

def delegate() -> Bool:
  expect("/delegate @a pay,sign 3 sats 5d", None{}, [], "delegate|@a=@a|scope:pay,sign|sats:0:3|duration:5d") &&
  expect("/delegate @a pay, 3 sats 5d", None{}, [], "error:1")

def revoke() -> Bool:
  expect("/revoke @a SerialA", None{}, [], "revoke|@a=@a|serial:SerialA") &&
  expect("/revoke @a Serial A", None{}, [], "error:1")

def handoff() -> Bool:
  expect("/handoff @a 30m", None{}, [], "handoff|@a=@a|duration:30m") &&
  expect("/handoff @a 30s", None{}, [], "error:1")

def sign() -> Bool:
  expect("/sign signed text", None{}, [], "sign|text:signed text") &&
  expect("/sign signed\ntext", None{}, [], "error:1")

def receipt() -> Bool:
  expect("/receipt", None{}, [], "receipt") &&
  expect("/receipt @a", None{}, [], "error:1")

def help() -> Bool:
  expect("/help /PAY", None{}, [], "help|name:pay") &&
  expect("/help /pay--", None{}, [], "error:1")

def refund() -> Bool:
  expect("/refund", Some{"m1"}, [], "refund|binding:m1") &&
  expect("/refund $-1", Some{"m1"}, [], "error:1")

def cancel() -> Bool:
  expect("/cancel", Some{"m1"}, [], "cancel|binding:m1") &&
  expect("/cancel now", Some{"m1"}, [], "error:1")

def standing() -> Bool:
  expect("/standing", None{}, [], "standing") &&
  expect("/standing extra", None{}, [], "error:1")

def send() -> Bool:
  expect("/send @a #asset", None{}, [], "send|@a=@a|asset:asset") &&
  expect("/send @a #", None{}, [], "error:1")

def escrow_asset() -> Bool:
  expect("/escrow @a #asset 1d", None{}, [], "escrow|@a=@a|asset:asset|duration:1d") &&
  expect("/escrow @a 1d", None{}, [], "error:1")

def escrow_amount() -> Bool:
  expect("/escrow @a 9 sats 4h", None{}, [], "escrow|@a=@a|sats:0:9|duration:4h") &&
  expect("/escrow @a #asset 9 sats 4h", None{}, [], "error:1")

def token() -> Bool:
  expect("/pay @a 3 Nutri memo", None{}, ["Nutri"], "pay|@a=@a|token:3 Nutri|text:memo") &&
  expect("/pay @a 3 nutri memo", None{}, ["Nutri"], "error:1")

def satoshi_range() -> Bool:
  expect("/pay @a 18446744073709551615 sats", None{}, [], "pay|@a=@a|sats:4294967295:4294967295") &&
  expect("/pay @a 18446744073709551616 sats", None{}, [], "error:5")

def verb_boundary() -> Bool:
  expect("/ABCDEFGHIJKLMNOPQRSTUVWXYZ123456", None{}, [], "error:2") &&
  expect("/abcdefghijklmnopqrstuvwxyz1234567", None{}, [], "error:1")

def required_binding() -> Bool:
  expect("/tip", Some{"m1"}, [], "tip|binding:m1") &&
  expect("/tip", None{}, [], "error:1")

def reserved() -> Bool:
  expect("/bounty", None{}, [], "error:2") &&
  expect("/gate", None{}, [], "error:2")
