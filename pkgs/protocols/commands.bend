import Base
import ./common.bend as Common
import ./pay_identifiers.bend as PayId
import ../primitives/u64.bend as U64
import ../primitives/validated.bend as Validated

# BRC-218 local text grammar. A request is only a description of the user's
# input. Resolution, confirmation, delegation verification and effects belong
# to the caller's dispatch adapter.

type Origin is Data:
  LocalComposer{}
  LiteralInput{}

type Amount is Data:
  Satoshis{value: U64.U64}
  Fiat{currency: String, decimal: String}
  Token{symbol: String, digits: String}

type DurationUnit is Data:
  Minutes{}
  Hours{}
  Days{}

type Period is Data:
  Daily{}
  Weekly{}
  Monthly{}

type Argument is Data:
  Recipient{typed: String, normalized: String}
  Value{amount: Amount}
  Duration{digits: String, unit: DurationUnit}
  Repeat{period: Period}
  FreeText{value: String}
  CommandName{verb: String}
  Policy{value: String}
  Asset{reference: String}
  Serial{value: String}
  Scope{value: String}
  Off{}

type Input is Data:
  Chat{text: String}
  Request{verb: String, args: +List<Argument>, binding: Maybe<&2, String>}

type TokenPart is Data:
  Part{word: String, rest: String}

type Slot is Data:
  NeedRecipient{}
  NeedAmount{}
  MaybeAmount{}
  NeedDuration{}
  MaybeDuration{}
  Memo{}
  RequiredFreeText{}
  MaybeCommand{}
  Reachability{}
  MaybeTaggedRecipient{}
  MaybeRecipient{}
  MaybeSerial{}
  MaybeScope{}
  Subscription{}
  Toll{}
  EscrowSide{}
  SplitTail{}
  NeedAsset{}

type SlotResult is Data:
  Step{found: Maybe<&2, Argument>, rest: String}
  Bad{reason: Common.Diagnostic}

type QuotedResult is Data:
  Quoted{text: String, rest: String}
  MalformedQuote{}

type ScopeScan is Data:
  ScopeVerb{}
  ScopeQualifier{}

def empty(s: String) -> Bool:
  match s:
    case SNil{}:
      True{}
    case _:
      False{}

def reverse(s: String, acc: String) -> String:
  match s:
    case SNil{}:
      acc
    case SCon{c, rest}:
      reverse(rest, SCon{c, acc})

def trim_space(s: String) -> String:
  match s:
    case SCon{Chr{32}, rest}:
      trim_space(rest)
    case other:
      other

def take_word(s: String, acc: String) -> TokenPart:
  match s:
    case SNil{}:
      Part{reverse(acc, ""), ""}
    case SCon{Chr{32}, rest}:
      Part{reverse(acc, ""), SCon{Chr{32}, rest}}
    case SCon{c, rest}:
      take_word(rest, SCon{c, acc})

def word(s: String) -> TokenPart:
  take_word(trim_space(s), "")

def no_newline(s: String) -> Bool:
  match s:
    case SNil{}:
      True{}
    case SCon{Chr{10}, _}:
      False{}
    case SCon{Chr{13}, _}:
      False{}
    case SCon{_, rest}:
      no_newline(rest)

def alnum(+c: U32) -> Bool:
  Common.in_u32(c, 97, 122) || Common.in_u32(c, 48, 57)

def can_continue_verb(+c: U32) -> Bool:
  alnum(c) || U32.is_eq(c, 45)

def verb_tail(s: String, remaining: Nat, last_alnum: Bool) -> Bool:
  match s:
    case SNil{}:
      last_alnum
    case SCon{Chr{+c}, rest}:
      match remaining:
        case 0n:
          False{}
        case 1n+left:
          can_continue_verb(c) && verb_tail(rest, left, alnum(c))

def verb_ok(s: String) -> Bool:
  match s:
    case SNil{}:
      False{}
    case SCon{Chr{c}, rest}:
      alnum(c) && verb_tail(rest, 31n, True{})

def printable_word(s: String, remaining: Nat) -> Bool:
  match s:
    case SNil{}:
      True{}
    case SCon{Chr{c}, rest}:
      match remaining:
        case 0n:
          False{}
        case 1n+left:
          Common.in_u32(c, 33, 126) && printable_word(rest, left)

def word_ok(+s: String) -> Bool:
  Bool.not(empty(s)) && printable_word(s, 64n)

def quote_finish(ok: Bool, acc: String, tail: String) -> QuotedResult:
  match ok:
    case True{}:
      Quoted{reverse(acc, ""), tail}
    case False{}:
      MalformedQuote{}

def quoted_body(s: String, acc: String, +ok: Bool) -> QuotedResult:
  match s:
    case SNil{}:
      MalformedQuote{}
    case SCon{Chr{92}, SCon{Chr{34}, tail}}:
      quoted_body(tail, SCon{Chr{34}, acc}, ok)
    case SCon{Chr{34}, SNil{}}:
      quote_finish(ok, acc, "")
    case SCon{Chr{34}, SCon{Chr{32}, rest}}:
      quote_finish(ok, acc, SCon{Chr{32}, rest})
    case SCon{Chr{34}, _}:
      MalformedQuote{}
    case SCon{Chr{92}, _}:
      MalformedQuote{}
    case SCon{Chr{+c}, rest}:
      quoted_body(rest, SCon{Chr{c}, acc}, ok && Common.in_u32(c, 32, 126))

def parse_quoted(s: String) -> QuotedResult:
  match s:
    case SCon{Chr{34}, rest}:
      quoted_body(rest, "", True{})
    case _:
      MalformedQuote{}

def invalid(reason: String) -> SlotResult:
  Bad{Common.Invalid{reason}}

def arg(a: Argument, rest: String) -> SlotResult:
  Step{Some{a}, rest}

def omit(rest: String) -> SlotResult:
  Step{None{}, rest}

def digits_tail(s: String) -> Bool:
  match s:
    case SNil{}:
      True{}
    case SCon{Chr{c}, rest}:
      Common.in_u32(c, 48, 57) && digits_tail(rest)

def digits(+s: String) -> Bool:
  Bool.not(empty(s)) && digits_tail(s)

def fraction(s: String) -> Bool:
  match s:
    case SCon{Chr{c}, SNil{}}:
      Common.in_u32(c, 48, 57)
    case SCon{Chr{c}, SCon{Chr{d}, SNil{}}}:
      Common.in_u32(c, 48, 57) && Common.in_u32(d, 48, 57)
    case _:
      False{}

def decimal_tail(s: String) -> Bool:
  match s:
    case SNil{}:
      True{}
    case SCon{Chr{46}, rest}:
      fraction(rest)
    case SCon{Chr{c}, rest}:
      Common.in_u32(c, 48, 57) && decimal_tail(rest)

def decimal(s: String) -> Bool:
  match s:
    case SCon{Chr{c}, rest}:
      Common.in_u32(c, 48, 57) && decimal_tail(rest)
    case _:
      False{}

def currency_code(s: String) -> Bool:
  match s:
    case SCon{Chr{a}, SCon{Chr{b}, SCon{Chr{c}, SNil{}}}}:
      Common.in_u32(a, 65, 90) && Common.in_u32(b, 65, 90) && Common.in_u32(c, 65, 90)
    case _:
      False{}

def fiat_check(ok: Bool, s: String, currency: String, rest: String) -> SlotResult:
  match ok:
    case True{}:
      arg(Value{Fiat{currency, s}}, rest)
    case False{}:
      invalid("expected a fiat amount with at most two decimal places")

def fiat_decimal(+s: String, currency: String, rest: String) -> SlotResult:
  fiat_check(decimal(s), s, currency, rest)

def fiat_explicit(s: String, currency: String, rest: String) -> SlotResult:
  match s:
    case SCon{Chr{36}, value}:
      fiat_decimal(value, currency, rest)
    case other:
      fiat_decimal(other, currency, rest)

def known_symbol(+symbol: String, symbols: +List<String>) -> Bool:
  match symbols:
    case Nil{}:
      False{}
    case Con{head, tail}:
      String.eq(symbol, head) || known_symbol(symbol, tail)

def symbol_chars(s: String, remaining: Nat) -> Bool:
  match s:
    case SNil{}:
      True{}
    case SCon{Chr{+c}, rest}:
      match remaining:
        case 0n:
          False{}
        case 1n+left:
          (alnum(c) || Common.in_u32(c, 65, 90)) && symbol_chars(rest, left)

def token_check(ok: Bool, digits_text: String, symbol: String, rest: String) -> SlotResult:
  match ok:
    case True{}:
      arg(Value{Token{symbol, digits_text}}, rest)
    case False{}:
      invalid("expected sat, sats, or a known token symbol")

def token_or_invalid(digits_text: String, +symbol: String, rest: String, symbols: +List<String>) -> SlotResult:
  token_check(Bool.not(empty(symbol)) && symbol_chars(symbol, 12n) && known_symbol(symbol, symbols), digits_text, symbol, rest)

def sat_value(parsed: PayId.Digest, rest: String) -> SlotResult:
  match parsed:
    case PayId.Digest{1n, n}:
      arg(Value{Satoshis{n}}, rest)
    case PayId.Digest{4n, _}:
      Bad{Common.ResourceLimit{"satoshi amount exceeds U64"}}
    case _:
      invalid("expected a decimal satoshi amount")

def digits_unit(is_sat: Bool, number: String, symbol: String, rest: String, symbols: +List<String>) -> SlotResult:
  match is_sat:
    case True{}:
      sat_value(PayId.sats_digits(PayId.string_cps(number)), rest)
    case False{}:
      token_or_invalid(number, symbol, rest, symbols)

def digits_amount(number: String, unit: TokenPart, symbols: +List<String>) -> SlotResult:
  match unit:
    case Part{+symbol, rest}:
      digits_unit(String.eq(symbol, "sat") || String.eq(symbol, "sats"), number, symbol, rest, symbols)

def fiat_unit(parsed: TokenPart, currency: String) -> SlotResult:
  match parsed:
    case Part{number, rest}:
      fiat_explicit(number, currency, rest)

def amount_plain(is_code: Bool, is_digits: Bool, first: String, rest: String, symbols: +List<String>) -> SlotResult:
  match is_code:
    case True{}:
      fiat_unit(word(rest), first)
    case False{}:
      match is_digits:
        case True{}:
          digits_amount(first, word(rest), symbols)
        case False{}:
          invalid("expected an amount")

def amount_first(+first: String, rest: String, symbols: +List<String>) -> SlotResult:
  match first:
    case SCon{Chr{36}, number}:
      fiat_decimal(number, "USD", rest)
    case _:
      amount_plain(currency_code(first), digits(first), first, rest, symbols)

def amount(tokens: TokenPart, symbols: +List<String>) -> SlotResult:
  match tokens:
    case Part{first, rest}:
      amount_first(first, rest, symbols)

def duration_finish(ok: Bool, acc: String, unit: DurationUnit, rest: String) -> SlotResult:
  match ok:
    case True{}:
      arg(Duration{reverse(acc, ""), unit}, rest)
    case False{}:
      invalid("expected duration digits")

def duration_digits(s: String, acc: String, rest: String, +ok: Bool) -> SlotResult:
  match s:
    case SCon{Chr{109}, SNil{}}:
      duration_finish(ok, acc, Minutes{}, rest)
    case SCon{Chr{104}, SNil{}}:
      duration_finish(ok, acc, Hours{}, rest)
    case SCon{Chr{100}, SNil{}}:
      duration_finish(ok, acc, Days{}, rest)
    case SCon{Chr{+c}, tail}:
      duration_digits(tail, SCon{Chr{c}, acc}, rest, ok && Common.in_u32(c, 48, 57))
    case SNil{}:
      invalid("expected a duration in m, h or d")

def duration(tokens: TokenPart) -> SlotResult:
  match tokens:
    case Part{SCon{Chr{+c}, tail}, rest}:
      duration_digits(tail, SCon{Chr{c}, ""}, rest, Common.in_u32(c, 48, 57))
    case _:
      invalid("missing duration")

def valid_recipient(ok: Bool, typed: String, normalized: String, rest: String) -> SlotResult:
  match ok:
    case True{}:
      arg(Recipient{typed, normalized}, rest)
    case False{}:
      invalid("expected a BRC-169 recipient")

# BRC-169 §2.1 address syntax, over normalized ASCII. Keep the input
# spelling separately for display and tag delivery.
type AddressPart is Data:
  AddressPart{valid: Bool, rest: String}

def address_char(+c: U32, punctuation: Bool) -> Bool:
  alnum(c) || U32.is_eq(c, 45) || (punctuation && (U32.is_eq(c, 46) || U32.is_eq(c, 95)))

def address_segment(s: String, remaining: Nat, +punctuation: Bool, +started: Bool, +last_alnum: Bool, +valid: Bool) -> AddressPart:
  match s:
    case SNil{}:
      AddressPart{started && last_alnum && valid, ""}
    case SCon{Chr{43}, rest}:
      AddressPart{started && last_alnum && valid, SCon{Chr{43}, rest}}
    case SCon{Chr{64}, rest}:
      AddressPart{started && last_alnum && valid, SCon{Chr{64}, rest}}
    case SCon{Chr{+c}, rest}:
      match remaining:
        case 0n:
          AddressPart{False{}, ""}
        case 1n+left:
          address_segment(rest, left, punctuation, True{}, alnum(c), valid && address_char(c, punctuation) && (started || alnum(c)))

def address_name(s: String, limit: Nat, punctuation: Bool) -> AddressPart:
  address_segment(s, limit, punctuation, False{}, False{}, True{})

def hostname(s: String, +total: Nat, +label: Nat, +started: Bool, +last_alnum: Bool, +dot: Bool, +valid: Bool) -> Bool:
  match s:
    case SNil{}:
      dot && started && last_alnum && valid
    case SCon{Chr{+c}, rest}:
      match c:
        case 46:
          match total:
            case 0n:
              False{}
            case 1n+total_left:
              hostname(rest, total_left, 63n, False{}, False{}, True{}, valid && started && last_alnum)
        case other:
          match total label:
            case 1n+total_left 1n+label_left:
              hostname(rest, total_left, label_left, True{}, alnum(other), dot, valid && can_continue_verb(other) && (started || alnum(other)))
            case _ _:
              False{}

def fqdn(s: String) -> Bool:
  hostname(s, 253n, 63n, False{}, False{}, False{}, True{})

def plain_segment(part: AddressPart) -> Bool:
  match part:
    case AddressPart{valid, SNil{}}:
      valid
    case _:
      False{}

def ecosystem(+s: String) -> Bool:
  fqdn(s) || plain_segment(address_name(s, 32n, False{}))

def tag_rest(part: AddressPart) -> Bool:
  match part:
    case AddressPart{valid, SNil{}}:
      valid
    case AddressPart{valid, SCon{Chr{64}, name}}:
      valid && ecosystem(name)
    case _:
      False{}

def handle_rest(part: AddressPart, needs_domain: Bool) -> Bool:
  match part:
    case AddressPart{valid, SNil{}}:
      valid && Bool.not(needs_domain)
    case AddressPart{valid, SCon{Chr{43}, rest}}:
      valid && Bool.not(needs_domain) && tag_rest(address_name(rest, 32n, True{}))
    case AddressPart{+valid, SCon{Chr{64}, +name}}:
      match needs_domain:
        case True{}:
          valid && fqdn(name)
        case False{}:
          valid && ecosystem(name)
    case _:
      False{}

def marked_recipient(typed: String, s: String, rest: String) -> SlotResult:
  match s:
    case SCon{Chr{64}, +body}:
      valid_recipient(handle_rest(address_name(body, 64n, True{}), False{}), typed, SCon{Chr{64}, body}, rest)
    case +bare:
      valid_recipient(handle_rest(address_name(bare, 64n, True{}), True{}), typed, SCon{Chr{64}, bare}, rest)

def recipient_word(+s: String, rest: String) -> SlotResult:
  marked_recipient(s, PayId.lower_ascii(s), rest)

def recipient(tokens: TokenPart) -> SlotResult:
  match tokens:
    case Part{s, rest}:
      recipient_word(s, rest)

def has_tag(s: String) -> Bool:
  match s:
    case SNil{}:
      False{}
    case SCon{Chr{43}, _}:
      True{}
    case SCon{_, tail}:
      has_tag(tail)

def tagged_check(ok: Bool, raw: String, norm: String, tail: String) -> SlotResult:
  match ok:
    case True{}:
      arg(Recipient{raw, norm}, tail)
    case False{}:
      invalid("scope target must be a subhandle")

def tagged(r: SlotResult) -> SlotResult:
  match r:
    case Step{Some{Recipient{+raw, norm}}, tail}:
      tagged_check(has_tag(raw), raw, norm, tail)
    case other:
      other

def scope_chars(+c: U32, state: ScopeScan) -> Bool:
  match state:
    case ScopeVerb{}:
      alnum(c) || U32.is_eq(c, 45)
    case ScopeQualifier{}:
      alnum(c) || U32.is_eq(c, 45) || U32.is_eq(c, 95) || U32.is_eq(c, 46)

def scan_scope(s: String, +state: ScopeScan, remaining: Nat, started: Bool) -> Bool:
  match s:
    case SNil{}:
      started
    case SCon{Chr{44}, tail}:
      started && scan_scope(tail, ScopeVerb{}, 32n, False{})
    case SCon{Chr{58}, tail}:
      match state:
        case ScopeVerb{}:
          started && scan_scope(tail, ScopeQualifier{}, 64n, False{})
        case ScopeQualifier{}:
          False{}
    case SCon{Chr{+c}, tail}:
      match remaining:
        case 0n:
          False{}
        case 1n+left:
          scope_chars(c, state) && scan_scope(tail, state, left, True{})

def scope_ok(+s: String) -> Bool:
  String.eq(s, "*") || scan_scope(s, ScopeVerb{}, 32n, False{})

def scope_check(ok: Bool, s: String, tail: String) -> SlotResult:
  match ok:
    case True{}:
      arg(Scope{s}, tail)
    case False{}:
      invalid("expected a delegation scope, amount or duration")

def optional_scope(a: SlotResult, d: SlotResult, tokens: TokenPart, raw: String) -> SlotResult:
  match a:
    case Step{_, _}:
      omit(raw)
    case Bad{Common.ResourceLimit{why}}:
      Bad{Common.ResourceLimit{why}}
    case _:
      match d:
        case Step{_, _}:
          omit(raw)
        case _:
          match tokens:
            case Part{+s, tail}:
              scope_check(scope_ok(s), s, tail)

def maybe_amount(a: SlotResult, d: SlotResult, raw: String) -> SlotResult:
  match a:
    case Bad{Common.Invalid{reason}}:
      match d:
        case Step{_, _}:
          omit(raw)
        case _:
          invalid(reason)
    case other:
      other

def plain_tail(s: String, required: Bool) -> SlotResult:
  match s:
    case SNil{}:
      match required:
        case True{}:
          invalid("missing free text")
        case False{}:
          omit("")
    case other:
      arg(FreeText{other}, "")

def cmd_arg_check(ok: Bool, s: String, tail: String) -> SlotResult:
  match ok:
    case True{}:
      arg(CommandName{s}, tail)
    case False{}:
      invalid("expected a command name")

def cmd_arg(s: String, tail: String) -> SlotResult:
  +verb = PayId.lower_ascii(s)
  cmd_arg_check(verb_ok(verb), verb, tail)

def help_name(tokens: TokenPart) -> SlotResult:
  match tokens:
    case Part{SCon{Chr{47}, name}, tail}:
      cmd_arg(name, tail)
    case Part{name, tail}:
      cmd_arg(name, tail)

def policy_arg(ok: Bool, s: String, rest: String) -> SlotResult:
  match ok:
    case True{}:
      arg(Policy{s}, rest)
    case False{}:
      invalid("expected a reachability policy")

def reachability(tokens: TokenPart) -> SlotResult:
  match tokens:
    case Part{+s, rest}:
      policy_arg(String.eq(s, "everyone") || String.eq(s, "contacts") || String.eq(s, "ecosystem") || String.eq(s, "toll"), s, rest)

def serial_arg(ok: Bool, s: String, rest: String) -> SlotResult:
  match ok:
    case True{}:
      arg(Serial{s}, rest)
    case False{}:
      invalid("expected a serial word")

def serial(tokens: TokenPart) -> SlotResult:
  match tokens:
    case Part{+s, rest}:
      serial_arg(word_ok(s), s, rest)

def asset_arg(ok: Bool, s: String, rest: String) -> SlotResult:
  match ok:
    case True{}:
      arg(Asset{s}, rest)
    case False{}:
      invalid("expected a non-empty asset reference")

def asset(tokens: TokenPart) -> SlotResult:
  match tokens:
    case Part{SCon{Chr{35}, +s}, rest}:
      asset_arg(Bool.not(empty(s)) && printable_word(s, 63n), s, rest)
    case _:
      invalid("expected an asset reference beginning with #")

def escrow_side(+t: TokenPart, symbols: +List<String>) -> SlotResult:
  match t:
    case Part{SCon{Chr{35}, _}, _}:
      asset(t)
    case _:
      amount(t, symbols)

def toll(+t: TokenPart, symbols: +List<String>) -> SlotResult:
  match t:
    case Part{"off", rest}:
      arg(Off{}, rest)
    case _:
      amount(t, symbols)

def period(tokens: TokenPart) -> SlotResult:
  match tokens:
    case Part{"/day", rest}:
      arg(Repeat{Daily{}}, rest)
    case Part{"/week", rest}:
      arg(Repeat{Weekly{}}, rest)
    case Part{"/month", rest}:
      arg(Repeat{Monthly{}}, rest)
    case _:
      invalid("expected /day, /week or /month")

def optional_recipient(r: SlotResult, raw: String) -> SlotResult:
  match r:
    case Step{found, rest}:
      Step{found, rest}
    case _:
      omit(raw)

def slot_step(slot: Slot, +raw: String, +symbols: +List<String>) -> SlotResult:
  match slot:
    case NeedRecipient{}:
      recipient(word(raw))
    case NeedAmount{}:
      amount(word(raw), symbols)
    case MaybeAmount{}:
      match raw:
        case SNil{}:
          omit("")
        case _:
          +t = word(raw)
          maybe_amount(amount(t, symbols), duration(t), raw)
    case NeedDuration{}:
      duration(word(raw))
    case MaybeDuration{}:
      match raw:
        case SNil{}:
          omit("")
        case _:
          duration(word(raw))
    case Memo{}:
      match raw:
        case SNil{}:
          omit("")
        case _:
          plain_tail(trim_space(raw), True{})
    case RequiredFreeText{}:
      plain_tail(trim_space(raw), True{})
    case MaybeCommand{}:
      match raw:
        case SNil{}:
          omit("")
        case _:
          help_name(word(raw))
    case Reachability{}:
      reachability(word(raw))
    case MaybeTaggedRecipient{}:
      match raw:
        case SNil{}:
          omit("")
        case _:
          tagged(recipient(word(raw)))
    case MaybeRecipient{}:
      optional_recipient(recipient(word(raw)), raw)
    case MaybeSerial{}:
      match raw:
        case SNil{}:
          omit("")
        case _:
          serial(word(raw))
    case MaybeScope{}:
      match raw:
        case SNil{}:
          omit("")
        case _:
          +t = word(raw)
          optional_scope(amount(t, symbols), duration(t), t, raw)
    case Toll{}:
      toll(word(raw), symbols)
    case EscrowSide{}:
      escrow_side(word(raw), symbols)
    case NeedAsset{}:
      asset(word(raw))
    case _:
      invalid("internal command grammar slot")

def retain(found: Maybe<&2, Argument>, acc: +List<Argument>) -> +List<Argument>:
  match found:
    case None{}:
      acc
    case Some{item}:
      item <> acc

def finish(+verb: String, tail: String, acc: +List<Argument>, binding: Maybe<&2, String>) -> Result<&2, &2, Common.Diagnostic, Input>:
  match tail:
    case SNil{}:
      Done{Request{verb, List.reverse(&2, Argument, acc), binding}}
    case _:
      Fail{Common.Invalid{"unexpected trailing arguments"}}

# One input character of structural fuel per extra recipient suffices.
def split_probe(rec: SlotResult, tokens: TokenPart, symbols: +List<String>) -> SlotResult:
  match rec:
    case Step{found, rest}:
      Step{found, rest}
    case _:
      amount(tokens, symbols)

def split_step(tail: String, symbols: +List<String>) -> SlotResult:
  +tokens = word(tail)
  split_probe(recipient(tokens), tokens, symbols)

def split_rest(fuel: String, step: SlotResult, +symbols: +List<String>, acc: +List<Argument>, binding: Maybe<&2, String>) -> Result<&2, &2, Common.Diagnostic, Input>:
  match fuel:
    case SNil{}:
      Fail{Common.Invalid{"missing split amount"}}
    case SCon{_, left}:
      match step:
        case Step{Some{Recipient{typed, normalized}}, rest}:
          split_rest(left, split_step(rest, symbols), symbols, Recipient{typed, normalized} <> acc, binding)
        case Step{found, rest}:
          finish("split", rest, retain(found, acc), binding)
        case Bad{reason}:
          Fail{reason}

def subscribe_period(step: SlotResult, acc: +List<Argument>, binding: Maybe<&2, String>) -> Result<&2, &2, Common.Diagnostic, Input>:
  match step:
    case Step{next, rest}:
      finish("subscribe", rest, retain(next, acc), binding)
    case Bad{reason}:
      Fail{reason}

def subscribe_amount(step: SlotResult, acc: +List<Argument>, binding: Maybe<&2, String>) -> Result<&2, &2, Common.Diagnostic, Input>:
  match step:
    case Step{first, remaining}:
      subscribe_period(period(word(remaining)), retain(first, acc), binding)
    case Bad{reason}:
      Fail{reason}

def subscribe_tail(+t: TokenPart, symbols: +List<String>, acc: +List<Argument>, binding: Maybe<&2, String>) -> Result<&2, &2, Common.Diagnostic, Input>:
  match t:
    case Part{"off", tail}:
      finish("subscribe", tail, Off{} <> acc, binding)
    case _:
      subscribe_amount(amount(t, symbols), acc, binding)

def first_step(slots: +List<Slot>, tail: String, symbols: +List<String>) -> SlotResult:
  match slots:
    case Con{slot, _}:
      slot_step(slot, tail, symbols)
    case Nil{}:
      omit("")

def walk(slots: +List<Slot>, tail: String, step: SlotResult, +verb: String, +symbols: +List<String>, acc: +List<Argument>, binding: Maybe<&2, String>) -> Result<&2, &2, Common.Diagnostic, Input>:
  match slots:
    case Nil{}:
      finish(verb, tail, acc, binding)
    case Con{Subscription{}, _}:
      subscribe_tail(word(tail), symbols, acc, binding)
    case Con{SplitTail{}, _}:
      +fuel = tail
      split_rest(fuel, split_step(fuel, symbols), symbols, acc, binding)
    case Con{_, +left}:
      match step:
        case Step{found, +rest}:
          walk(left, rest, first_step(left, rest, symbols), verb, symbols, retain(found, acc), binding)
        case Bad{reason}:
          Fail{reason}

def binding_required(required: Bool, binding: Maybe<&2, String>) -> Bool:
  match required:
    case True{}:
      match binding:
        case None{}:
          True{}
        case Some{_}:
          False{}
    case False{}:
      False{}

def assemble_checked(missing: Bool, invalid_target: Bool, +slots: +List<Slot>, verb: String, +tail: String, +symbols: +List<String>, binding: Maybe<&2, String>) -> Result<&2, &2, Common.Diagnostic, Input>:
  match missing:
    case True{}:
      Fail{Common.Invalid{"command requires an explicit message binding"}}
    case False{}:
      match invalid_target:
        case True{}:
          Fail{Common.Invalid{"empty message binding"}}
        case False{}:
          walk(slots, tail, first_step(slots, tail, symbols), verb, symbols, [], binding)

def binding_empty(binding: Maybe<&2, String>) -> Bool:
  match binding:
    case Some{target}:
      empty(target)
    case None{}:
      False{}

def assemble(slots: +List<Slot>, +verb: String, tail: String, symbols: +List<String>, +binding: Maybe<&2, String>) -> Result<&2, &2, Common.Diagnostic, Input>:
  assemble_checked(binding_required(String.eq(verb, "tip") || String.eq(verb, "refund") || String.eq(verb, "cancel"), binding), binding_empty(binding), slots, verb, tail, symbols, binding)

type VerbSpec is Data:
  VerbSpec{verb: String, slots: +List<Slot>}

def global_verbs() -> +List<VerbSpec>:
  [
    VerbSpec{"pay", [NeedRecipient{}, NeedAmount{}, Memo{}]},
    VerbSpec{"message", [NeedRecipient{}, RequiredFreeText{}]},
    VerbSpec{"request", [NeedRecipient{}, NeedAmount{}, Memo{}]},
    VerbSpec{"tip", [MaybeAmount{}]},
    VerbSpec{"split", [NeedRecipient{}, NeedRecipient{}, SplitTail{}]},
    VerbSpec{"subscribe", [NeedRecipient{}, Subscription{}]},
    VerbSpec{"whois", [NeedRecipient{}]},
    VerbSpec{"attest", [NeedRecipient{}]},
    VerbSpec{"scope", [Reachability{}, MaybeTaggedRecipient{}]},
    VerbSpec{"trolltoll", [MaybeRecipient{}, Toll{}]},
    VerbSpec{"delegate", [NeedRecipient{}, MaybeScope{}, MaybeAmount{}, MaybeDuration{}]},
    VerbSpec{"revoke", [NeedRecipient{}, MaybeSerial{}]},
    VerbSpec{"handoff", [NeedRecipient{}, MaybeAmount{}, MaybeDuration{}]},
    VerbSpec{"sign", [Memo{}]},
    VerbSpec{"receipt", []},
    VerbSpec{"help", [MaybeCommand{}]},
    VerbSpec{"refund", [MaybeAmount{}]},
    VerbSpec{"cancel", []},
    VerbSpec{"standing", []},
    VerbSpec{"send", [NeedRecipient{}, NeedAsset{}]},
    VerbSpec{"escrow", [NeedRecipient{}, EscrowSide{}, NeedDuration{}]}
  ]

def find_verb(specs: +List<VerbSpec>, +verb: String, hit: Bool, slots: +List<Slot>) -> Maybe<&2, +List<Slot>>:
  match specs:
    case Nil{}:
      match hit:
        case True{}:
          Some{slots}
        case False{}:
          None{}
    case Con{VerbSpec{name, candidate}, tail}:
      match hit:
        case True{}:
          Some{slots}
        case False{}:
          find_verb(tail, verb, String.eq(name, verb), candidate)

def dispatch_grammar(spec: Maybe<&2, +List<Slot>>, verb: String, tail: String, symbols: +List<String>, binding: Maybe<&2, String>) -> Result<&2, &2, Common.Diagnostic, Input>:
  match spec:
    case Some{slots}:
      assemble(slots, verb, tail, symbols, binding)
    case None{}:
      Fail{Common.Unsupported{verb}}

def request(+verb: String, tail: String, symbols: +List<String>, binding: Maybe<&2, String>) -> Result<&2, &2, Common.Diagnostic, Input>:
  dispatch_grammar(find_verb(global_verbs(), verb, False{}, []), verb, tail, symbols, binding)

def command_checked(ok: Bool, verb: String, rest: String, symbols: +List<String>, binding: Maybe<&2, String>) -> Result<&2, &2, Common.Diagnostic, Input>:
  match ok:
    case True{}:
      request(verb, rest, symbols, binding)
    case False{}:
      Fail{Common.Invalid{"expected a 1 to 32 character command verb"}}

def command_word(tokens: TokenPart, symbols: +List<String>, binding: Maybe<&2, String>) -> Result<&2, &2, Common.Diagnostic, Input>:
  match tokens:
    case Part{word, rest}:
      +verb = PayId.lower_ascii(word)
      command_checked(verb_ok(verb), verb, rest, symbols, binding)

def one_line(ok: Bool, s: String, symbols: +List<String>, binding: Maybe<&2, String>) -> Result<&2, &2, Common.Diagnostic, Input>:
  match ok:
    case True{}:
      command_word(take_word(s, ""), symbols, binding)
    case False{}:
      Fail{Common.Invalid{"expected a single command line"}}

def parse_command(+s: String, symbols: +List<String>, binding: Maybe<&2, String>) -> Result<&2, &2, Common.Diagnostic, Input>:
  one_line(no_newline(s), s, symbols, binding)

def parse(origin: Origin, line: String, binding: Maybe<&2, String>, symbols: +List<String>) -> Result<&2, &2, Common.Diagnostic, Input>:
  match origin:
    case LiteralInput{}:
      Done{Chat{line}}
    case LocalComposer{}:
      match line:
        case SCon{Chr{47}, SCon{Chr{47}, rest}}:
          Done{Chat{SCon{Chr{47}, rest}}}
        case SCon{Chr{47}, rest}:
          parse_command(rest, symbols, binding)
        case other:
          Done{Chat{other}}

# An integration can implement this function type using verified context and
# an authorization path. No adapter is linked by the pure grammar.
type DispatchOutcome is Data:
  Dispatched{}
  DispatchError{reason: Common.Diagnostic}

def DispatchPort() -> Type:
  Input -> IO(DispatchOutcome)

def unavailable_dispatch(_: Input) -> DispatchOutcome:
  DispatchError{Common.MissingDependency{"BRC-218 dispatch adapter"}}

# Checked raw-byte UTF-8 boundary for BRC-218 command lines.
def cps_to_string(+cps: +List<U32>) -> String:
  match cps:
    case Nil{}:
      SNil{}
    case +cp <> +rest:
      SCon{Chr{cp}, cps_to_string(rest)}

def parse_utf8_decoded(r: Result<&2, &2, Common.Diagnostic, +List<U32>>, origin: Origin, binding: Maybe<&2, String>, symbols: +List<String>) -> Result<&2, &2, Common.Diagnostic, Input>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+cps}:
      parse(origin, cps_to_string(cps), binding, symbols)

def parse_utf8_bytes(ok: Bool, origin: Origin, +line_bytes: +List<U32>, binding: Maybe<&2, String>, symbols: +List<String>) -> Result<&2, &2, Common.Diagnostic, Input>:
  match ok:
    case False{}:
      Fail{Common.Invalid{"BRC-218 command byte out of 0..255 domain"}}
    case True{}:
      parse_utf8_decoded(Common.utf8_decode(line_bytes), origin, binding, symbols)

def parse_utf8(origin: Origin, +line_bytes: +List<U32>, binding: Maybe<&2, String>, symbols: +List<String>) -> Result<&2, &2, Common.Diagnostic, Input>:
  parse_utf8_bytes(Validated.bytes_ok(line_bytes), origin, line_bytes, binding, symbols)
