import Base
import ../primitives/u64.bend as U64
import ./common.bend as Common
import ../wallet/amounts.bend as Amounts

# ==============================================================================
# BSV-21 JSON operations, basket profile and validity-proof envelope
# (bsv-plan-cat-bsv21)
# References (local BRC text wins over TS behavior):
#   ReferenceRepos/BRCs/tokens/0161.md (BRC-161 BSV-21 Fungible Tokens, JSON / Legacy)
#   ReferenceRepos/BRCs/tokens/0163.md (BRC-163 BSV-21 Basket Profile)
#   ReferenceRepos/BRCs/tokens/0176.md (BRC-176 BSV-21 Validity Proofs)
#   ReferenceRepos/ts-stack/packages/sdk/src/transaction (interop evidence only)
#
# WHAT THIS MODULE IS - three DISTINCT boundaries, one per named family:
#   1. OPERATION (BRC-161) - the parsed JSON operation record, validated as
#      typed data (the JSON boundary itself is the host adapter's duty; no
#      JSON parser is invented here):
#        * Protocol field "p" MUST be the string "bsv-20".
#        * op MUST be one of deploy+mint, deploy+auth, mint, auth, transfer, burn.
#        * id (mint/auth/transfer/burn) MUST match
#          ^[0-9a-f]{64}_[0-9]+$ with the vout a canonical decimal
#          (single '0' allowed, no leading zeros otherwise).
#        * amt: required for deploy+mint/mint/transfer/burn; PROHIBITED for
#          deploy+auth/auth; decimal string of uint64 (max exactly
#          18446744073709551615); digit cap 20; checked limb parse (two U32
#          limbs, no unary Nat magnitude); canonical integer.
#        * dec: optional on deploy ops only; string integer 0-18; canonical
#          integer (no leading zeros).
#        * sym: optional on deploy ops only; any string (empty == omitted);
#          content preserved verbatim, never interpreted.
#        * icon: optional on deploy ops only; <txid>_<vout> or the relative
#          form _N (same-transaction reference); validated as an outpoint.
#        * id MUST NOT be present on deploy ops (it is the deploy outpoint,
#          not a field); dec/sym/icon MUST NOT be present on later ops.
#   2. BASKET (BRC-163) - the application basket profile for BSV-21 value
#      outputs: exact name `bsv21` after BRC-46 normalization (trim +
#      lowercase); eligibility is a value op (deploy+mint, mint, transfer;
#      never deploy+auth, auth or burn) and 1 satoshi (the 1-sat fact is a
#      transaction-layer input carried as checked U64, never a caller Bool).
#   3. VALIDITY-PROOF ENVELOPE (BRC-176) - the versioned packet envelope:
#        Subject BEEF    0x5709BEEF + 32-byte txid + body version
#        Outpoint BEEF   0x16A7BEEF + 32-byte txid + 4-byte LE vout + body version
#        Bare BEEF       body version only (subject scope out-of-band)
#      The body version is exactly `0100beef` (BEEF V1) or `0200beef`
#      (BEEF V2), as raw 4 bytes - never a Nat conversion. BRC-95 Atomic
#      BEEF (`01010101`) is rejected: a BRC-176 packet is never Atomic BEEF.
#      Enforcing packet completeness (BEEF verify, the prove() walk, mint
#      conservation) is the graph/transaction bead's cut, not this module's.
#
# WHAT THIS MODULE IS NOT
#   * No JSON parser (the host adapter extracts fields; unrecognized JSON
#     keys are ignored by the typed record itself).
#   * No chain reads, no BEEF decoding, no prove() walk, no conservation
#     sums (transaction layer / graph beads).
#   * No signature verification of any kind; issuer attestation (BRC-163
#     Sigma) is a PORT.
#   * No balance arithmetic beyond the single 1-satoshi comparison.
#
# EFFECTS: every externally performed operation is an explicit typed port
# whose availability this module reports as Unavailable{}.
#
# NUMERIC CONTRACT: byte counts and list lengths travel as Nat; token
# amounts are carried as checked two-word U64 (the wire string is preserved
# verbatim alongside); satoshis appear only at the basket boundary, as U64.
# ==============================================================================

type Bsv21Error is Data:
  # ---- OPERATION (BRC-161) ----
  BadProtocol{}          # "p" is not the string "bsv-20"
  BadOp{}                # op outside {deploy+mint, deploy+auth, mint, auth, transfer, burn}
  MissingId{}            # id absent where required (mint/auth/transfer/burn)
  BadTokenId{}           # id does not match ^[0-9a-f]{64}_[0-9]+$ or bad vout form
  IdPresence{}           # id present on a deploy op (it is the deploy outpoint, never a field)
  MissingAmount{}        # amt absent where required (deploy+mint/mint/transfer/burn)
  BadAmount{}            # amt not a canonical uint64 decimal, or exceeds 18446744073709551615
  AmountForbidden{}      # amt present on deploy+auth or auth
  BadDec{}               # dec not a string integer 0..18, or non-canonical
  DisplayFieldPresence{} # dec/sym/icon present on a non-deploy op
  BadIcon{}              # icon not <txid>_<vout> or _N
  # ---- BASKET (BRC-163) ----
  BasketNameMismatch{}   # normalized basket name is not exactly `bsv21`
  BasketNotValueOp{}     # op is not a value op (deploy+mint/mint/transfer)
  BasketNotOneSat{}      # satoshis != 1
  # ---- VALIDITY-PROOF ENVELOPE (BRC-176) ----
  BadEnvelopeMagic{}     # not a Subject/Outpoint/Bare BEEF envelope (incl. Atomic BEEF 0x01010101)
  BadBeefVersion{}       # body version not exactly `0100beef` (V1) or `0200beef` (V2)
  BadEnvelopeLength{}    # truncated or trailing garbage before the body
  MissingDependency{}

type ProofVersion is Data:
  ProofV1{}
  ProofV2{}

type ValidityEnvelope is Data:
  SubjectEnv{version: ProofVersion, txid: +List<U32>}
  OutpointEnv{version: ProofVersion, txid: +List<U32>, vout: +List<U32>}
  BareEnv{version: ProofVersion}

type Bsv21Operation is Data:
  # The parsed JSON operation record. All fields arrive as typed values from
  # the host adapter; unknown JSON keys never appear here. amt_value is the
  # checked limb parse of amt (present iff amt is present); the wire string
  # is preserved verbatim in amt.
  Bsv21Operation{protocol: String, op: String, id: Maybe<&2, String>, amt: Maybe<&2, String>, amt_value: Maybe<&2, U64.U64>, dec: Maybe<&2, String>, sym: Maybe<&2, String>, icon: Maybe<&2, String>}

type Bsv21Port is Data:
  Available{}
  Unavailable{}


# ==============================================================================
# Record types
# ==============================================================================

type PairBytes is Data:
  PairBytes{first: +List<U32>, rest: +List<U32>}



def notb(+b: Bool) -> Bool:
  match b:
    case True{}:
      False{}
    case False{}:
      True{}
def is_digit(+x: U32) -> Bool:
  U32.is_ge(x, 48) && U32.is_le(x, 57)
def is_lower_hex(+x: U32) -> Bool:
  (U32.is_ge(x, 48) && U32.is_le(x, 57)) || (U32.is_ge(x, 97) && U32.is_le(x, 102))
def list_len(+xs: +List<U32>, acc: Nat) -> Nat:
  match xs:
    case Nil{}:
      acc
    case +_ <> t:
      list_len(t, (acc + 1n : Nat))
def string_len(+s: String) -> Nat:
  match s:
    case SNil{}:
      0n
    case SCon{_, t}:
      (1n + string_len(t) : Nat)
def string_bytes(+s: String) -> +List<U32>:
  match s:
    case SNil{}:
      Nil{}
    case SCon{Chr{x}, t}:
      Con{x, string_bytes(t)}
def bytes_eq.go(+a: +List<U32>, +b: +List<U32>, eq: Bool) -> Bool:
  match a b:
    case Nil{} Nil{}:
      eq
    case Nil{} _:
      False{}
    case _ Nil{}:
      False{}
    case +x <> xt +y <> yt:
      bytes_eq.go(xt, yt, eq && U32.is_eq(x, y))
def take_bytes.go(+xs: +List<U32>, n: Nat, +acc: +List<U32>) -> +List<U32>:
  match xs:
    case Nil{}:
      List.reverse(&2, U32, acc)
    case +h <> t:
      match n:
        case 0n:
          List.reverse(&2, U32, acc)
        case 1n+p:
          take_bytes.go(t, p, Con{h, acc})
def drop_bytes(+xs: +List<U32>, n: Nat) -> +List<U32>:
  match xs:
    case Nil{}:
      Nil{}
    case _ <> t:
      match n:
        case 0n:
          xs
        case 1n+p:
          drop_bytes(t, p)
def take_keep.go(+xs: +List<U32>, n: Nat, +acc: +List<U32>) -> PairBytes:
  match xs:
    case Nil{}:
      PairBytes{List.reverse(&2, U32, acc), Nil{}}
    case +h <> t:
      match n:
        case 0n:
          PairBytes{List.reverse(&2, U32, acc), Con{h, t}}
        case 1n+p:
          take_keep.go(t, p, Con{h, acc})
def u64_parse.finish(+ok: Bool, +lo: U32, +hi: U32) -> Result<&2, &2, Bsv21Error, U64.U64>:
  match ok:
    case True{}:
      Done{U64.U64{lo, hi}}
    case False{}:
      Fail{BadAmount{}}
def all_digits(+bs: +List<U32>) -> Bool:
  match bs:
    case Nil{}:
      True{}
    case +h <> t:
      all_digits(t) && is_digit(h)
def all_lower_hex(+bs: +List<U32>) -> Bool:
  match bs:
    case Nil{}:
      True{}
    case +h <> t:
      all_lower_hex(t) && is_lower_hex(h)
def string_bounded(+s: String, n: Nat) -> Bool:
  Nat.is_le(string_len(s), n)
def bytes_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  bytes_eq.go(a, b, True{})
def take_bytes(+xs: +List<U32>, n: Nat) -> +List<U32>:
  take_bytes.go(xs, n, Nil{})
def take_keep(+xs: +List<U32>, n: Nat) -> PairBytes:
  take_keep.go(xs, n, Nil{})

# canonical decimal vout: '0' | [1-9][0-9]{0,9}, at most 10 digits
def u64_parse.go(+bs: +List<U32>, +lo: U32, +hi: U32, ok: Bool) -> Result<&2, &2, Bsv21Error, U64.U64>:
  match bs:
    case Nil{}:
      u64_parse.finish(ok, lo, hi)
    case +h <> t:
      match ok:
        case False{}:
          Fail{BadAmount{}}
        case True{}:
          +d = U32.sub(h, 48)
          +a = U32.and(lo, 65535)
          +b = U32.shrn(lo, 16n)
          +m = U32.add(U32.mul(a, 10), d)
          +r = U32.and(m, 65535)
          +c1 = U32.shrn(m, 16n)
          +n = U32.add(U32.mul(b, 10), c1)
          +r2 = U32.and(n, 65535)
          +c2 = U32.shrn(n, 16n)
          +nlo = U32.add(U32.mul(r2, 65536), r)
          +a2 = U32.and(hi, 65535)
          +b2 = U32.shrn(hi, 16n)
          +m2 = U32.add(U32.mul(a2, 10), c2)
          +r3 = U32.and(m2, 65535)
          +c3 = U32.shrn(m2, 16n)
          +n2 = U32.add(U32.mul(b2, 10), c3)
          +r4 = U32.and(n2, 65535)
          +carry = U32.shrn(n2, 16n)
          +nhi = U32.add(U32.mul(r4, 65536), r3)
          u64_parse.go(t, nlo, nhi, U32.is_eq(carry, 0))
def canonical_vout.first(+h: U32, +t: +List<U32>) -> Bool:
  match h:
    case 48:
      Nat.is_eq(list_len(t, 0n), 0n)
    case _:
      all_digits(Con{h, t})
def parse_u64.gate(+pre_ok: Bool, +bs: +List<U32>) -> Result<&2, &2, Bsv21Error, U64.U64>:
  match pre_ok:
    case True{}:
      u64_parse.go(bs, 0, 0, True{})
    case False{}:
      Fail{BadAmount{}}
def canonical_vout(+bs: +List<U32>) -> Bool:
  match bs:
    case Nil{}:
      False{}
    case +h <> +t:
      canonical_vout.first(h, t)
def canonical_vout.bounded(+bs: +List<U32>) -> Bool:
  Nat.is_le(1n, list_len(bs, 0n)) && Nat.is_le(list_len(bs, 0n), 10n) && canonical_vout(bs)

# token id: ^[0-9a-f]{64}_[0-9]+$ with canonical vout
def u64_parse.pre(+bs: +List<U32>) -> Bool:
  Nat.is_le(1n, list_len(bs, 0n)) && Nat.is_le(list_len(bs, 0n), 20n) && canonical_vout(bs)
def token_id.vout(+ok: Bool, +t: +List<U32>) -> Bool:
  match ok:
    case False{}:
      False{}
    case True{}:
      canonical_vout.bounded(t)

# canonical uint64 decimal string: all digits, no leading zeros, <= 20 digits,
# limb-wise checked accumulation; the outgoing carry out of the high limb is
# the overflow witness. No Result is ever matched inline.
def parse_u64(+bs: +List<U32>) -> Result<&2, &2, Bsv21Error, U64.U64>:
  parse_u64.gate(u64_parse.pre(bs), bs)
def token_id.underscore(+rest: +List<U32>) -> Bool:
  match rest:
    case Nil{}:
      False{}
    case +h <> +t:
      token_id.vout(U32.is_eq(h, 95), t)
def token_id.rest(+hex_ok: Bool, +txid: +List<U32>, +rest: +List<U32>) -> Bool:
  match hex_ok:
    case False{}:
      False{}
    case True{}:
      token_id.underscore(rest)
def token_id.split(+pair: PairBytes) -> Bool:
  match pair:
    case PairBytes{txid, rest}:
      token_id.rest(all_lower_hex(txid), txid, rest)
def token_id(+bs: +List<U32>) -> Bool:
  match bs:
    case _:
      token_id.split(take_keep(bs, 64n))

def is_opname(+s: String) -> Bool:
  String.eq(s, "deploy+mint") || String.eq(s, "deploy+auth") || String.eq(s, "mint") || String.eq(s, "auth") || String.eq(s, "transfer") || String.eq(s, "burn")

def is_deploy(+s: String) -> Bool:
  String.eq(s, "deploy+mint") || String.eq(s, "deploy+auth")

def is_value_op(+s: String) -> Bool:
  String.eq(s, "deploy+mint") || String.eq(s, "mint") || String.eq(s, "transfer")

def amt_required(+s: String) -> Bool:
  String.eq(s, "deploy+mint") || String.eq(s, "mint") || String.eq(s, "transfer") || String.eq(s, "burn")

def amt_forbidden(+s: String) -> Bool:
  String.eq(s, "deploy+auth") || String.eq(s, "auth")

# display fields (dec/sym/icon) are deploy-only; on later ops they are rejected

def display_field_present(+dec: Maybe<&2, String>, +sym: Maybe<&2, String>, +icon: Maybe<&2, String>) -> Bool:
  match dec:
    case Some{_}:
      True{}
    case None{}:
      match sym:
        case Some{_}:
          True{}
        case None{}:
          match icon:
            case Some{_}:
              True{}
            case None{}:
              False{}

def id_presence_ok(+deploy: Bool, +id: Maybe<&2, String>) -> Bool:
  match deploy:
    case True{}:
      match id:
        case Some{_}:
          False{}
        case None{}:
          True{}
    case False{}:
      match id:
        case Some{_}:
          True{}
        case None{}:
          False{}

def id_format_ok(+deploy: Bool, +id: Maybe<&2, String>) -> Bool:
  match deploy:
    case True{}:
      True{}
    case False{}:
      match id:
        case Some{s}:
          token_id(string_bytes(s))
        case None{}:
          False{}

def has_amt(+amt: Maybe<&2, String>) -> Bool:
  match amt:
    case Some{_}:
      True{}
    case None{}:
      False{}

def amt_presence_ok(+required: Bool, +forbidden: Bool, +has: Bool) -> Bool:
  match required:
    case True{}:
      has
    case False{}:
      match forbidden:
        case True{}:
          notb(has)
        case False{}:
          True{}

# dec: "0".."18" as a string integer; all digits; single digit 0-9 ok; two
# digits must be 10..18

def dec_ok.two_val(+h: U32, +b: U32, +rest: +List<U32>) -> Bool:
  match rest:
    case Nil{}:
      all_digits(Con{h, Con{b, Nil{}}}) && U32.is_eq(h, 49) && U32.is_le(b, 56)
    case _:
      False{}

def icon_ok.first(+is_underscore: Bool, +t: +List<U32>, +bs: +List<U32>) -> Bool:
  match is_underscore:
    case True{}:
      canonical_vout.bounded(t)
    case False{}:
      token_id(bs)

# The gate chain. Field order is fixed and deterministic; each gate carries
# every remaining field.

def op_check.idpres.fail(+deploy: Bool) -> Result<&2, &2, Bsv21Error, Bsv21Operation>:
  match deploy:
    case True{}:
      Fail{IdPresence{}}
    case False{}:
      Fail{MissingId{}}

def op_check.amtreq.fail(+required: Bool) -> Result<&2, &2, Bsv21Error, Bsv21Operation>:
  match required:
    case True{}:
      Fail{MissingAmount{}}
    case False{}:
      Fail{AmountForbidden{}}

def op_check.iconchk.gate(+ok: Bool, +protocol: String, +opname: String, +id: Maybe<&2, String>, +amt: Maybe<&2, String>, +amt_value: Maybe<&2, U64.U64>, +dec: Maybe<&2, String>, +sym: Maybe<&2, String>, +icon: Maybe<&2, String>) -> Result<&2, &2, Bsv21Error, Bsv21Operation>:
  match ok:
    case False{}:
      Fail{BadIcon{}}
    case True{}:
      Done{Bsv21Operation{protocol, opname, id, amt, amt_value, dec, sym, icon}}

def display_field_ok(+deploy: Bool, +dec: Maybe<&2, String>, +sym: Maybe<&2, String>, +icon: Maybe<&2, String>) -> Bool:
  match deploy:
    case True{}:
      True{}
    case False{}:
      notb(display_field_present(dec, sym, icon))

def dec_ok.rest(+h: U32, +t: +List<U32>) -> Bool:
  match t:
    case Nil{}:
      is_digit(h)
    case +b <> +rest:
      dec_ok.two_val(h, b, rest)

def icon_ok.go(+bs: +List<U32>) -> Bool:
  match bs:
    case Nil{}:
      False{}
    case +h <> +t:
      icon_ok.first(U32.is_eq(h, 95), t, bs)

def dec_ok.go(+bs: +List<U32>) -> Bool:
  match bs:
    case Nil{}:
      False{}
    case +h <> t:
      dec_ok.rest(h, t)

def icon_ok(+s: String) -> Bool:
  icon_ok.go(string_bytes(s))

def dec_ok(+s: String) -> Bool:
  dec_ok.go(string_bytes(s))

# icon: full outpoint (<txid>_<vout>) or the relative form _N

def op_check.iconchk(+protocol: String, +opname: String, +id: Maybe<&2, String>, +amt: Maybe<&2, String>, +amt_value: Maybe<&2, U64.U64>, +dec: Maybe<&2, String>, +sym: Maybe<&2, String>, +icon: Maybe<&2, String>) -> Result<&2, &2, Bsv21Error, Bsv21Operation>:
  match icon:
    case Some{s}:
      op_check.iconchk.gate(icon_ok(s), protocol, opname, id, amt, amt_value, dec, sym, icon)
    case None{}:
      Done{Bsv21Operation{protocol, opname, id, amt, amt_value, dec, sym, icon}}

def op_check.decchk.gate(+ok: Bool, +protocol: String, +opname: String, +id: Maybe<&2, String>, +amt: Maybe<&2, String>, +amt_value: Maybe<&2, U64.U64>, +dec: Maybe<&2, String>, +sym: Maybe<&2, String>, +icon: Maybe<&2, String>) -> Result<&2, &2, Bsv21Error, Bsv21Operation>:
  match ok:
    case False{}:
      Fail{BadDec{}}
    case True{}:
      op_check.iconchk(protocol, opname, id, amt, amt_value, dec, sym, icon)

def op_check.decchk(+protocol: String, +opname: String, +id: Maybe<&2, String>, +amt: Maybe<&2, String>, +amt_value: Maybe<&2, U64.U64>, +dec: Maybe<&2, String>, +sym: Maybe<&2, String>, +icon: Maybe<&2, String>) -> Result<&2, &2, Bsv21Error, Bsv21Operation>:
  match dec:
    case Some{s}:
      op_check.decchk.gate(dec_ok(s), protocol, opname, id, amt, amt_value, dec, sym, icon)
    case None{}:
      op_check.iconchk(protocol, opname, id, amt, amt_value, dec, sym, icon)

def op_check.amtparse.gate(+r: Result<&2, &2, Bsv21Error, U64.U64>, +amt: String, +protocol: String, +opname: String, +id: Maybe<&2, String>, +dec: Maybe<&2, String>, +sym: Maybe<&2, String>, +icon: Maybe<&2, String>) -> Result<&2, &2, Bsv21Error, Bsv21Operation>:
  match r:
    case Done{v}:
      op_check.decchk(protocol, opname, id, Some{amt}, Some{v}, dec, sym, icon)
    case Fail{e}:
      Fail{e}

def op_check.amtparse(+amt: Maybe<&2, String>, +protocol: String, +opname: String, +id: Maybe<&2, String>, +dec: Maybe<&2, String>, +sym: Maybe<&2, String>, +icon: Maybe<&2, String>) -> Result<&2, &2, Bsv21Error, Bsv21Operation>:
  match amt:
    case Some{s}:
      op_check.amtparse.gate(parse_u64(string_bytes(s)), s, protocol, opname, id, dec, sym, icon)
    case None{}:
      op_check.decchk(protocol, opname, id, None{}, None{}, dec, sym, icon)

def op_check.amtreq(+ok: Bool, +protocol: String, +opname: String, +id: Maybe<&2, String>, +amt: Maybe<&2, String>, +amt_value: Maybe<&2, U64.U64>, +dec: Maybe<&2, String>, +sym: Maybe<&2, String>, +icon: Maybe<&2, String>) -> Result<&2, &2, Bsv21Error, Bsv21Operation>:
  match ok:
    case False{}:
      op_check.amtreq.fail(amt_required(opname))
    case True{}:
      op_check.amtparse(amt, protocol, opname, id, dec, sym, icon)

def op_check.idfmt(+ok: Bool, +protocol: String, +opname: String, +id: Maybe<&2, String>, +amt: Maybe<&2, String>, +amt_value: Maybe<&2, U64.U64>, +dec: Maybe<&2, String>, +sym: Maybe<&2, String>, +icon: Maybe<&2, String>) -> Result<&2, &2, Bsv21Error, Bsv21Operation>:
  match ok:
    case False{}:
      Fail{BadTokenId{}}
    case True{}:
      op_check.amtreq(amt_presence_ok(amt_required(opname), amt_forbidden(opname), has_amt(amt)), protocol, opname, id, amt, amt_value, dec, sym, icon)

def op_check.idpres(+ok: Bool, +protocol: String, +opname: String, +id: Maybe<&2, String>, +amt: Maybe<&2, String>, +amt_value: Maybe<&2, U64.U64>, +dec: Maybe<&2, String>, +sym: Maybe<&2, String>, +icon: Maybe<&2, String>) -> Result<&2, &2, Bsv21Error, Bsv21Operation>:
  match ok:
    case False{}:
      op_check.idpres.fail(is_deploy(opname))
    case True{}:
      op_check.idfmt(id_format_ok(is_deploy(opname), id), protocol, opname, id, amt, amt_value, dec, sym, icon)

def op_check.disp(+ok: Bool, +protocol: String, +opname: String, +id: Maybe<&2, String>, +amt: Maybe<&2, String>, +amt_value: Maybe<&2, U64.U64>, +dec: Maybe<&2, String>, +sym: Maybe<&2, String>, +icon: Maybe<&2, String>) -> Result<&2, &2, Bsv21Error, Bsv21Operation>:
  match ok:
    case False{}:
      Fail{DisplayFieldPresence{}}
    case True{}:
      op_check.idpres(id_presence_ok(is_deploy(opname), id), protocol, opname, id, amt, amt_value, dec, sym, icon)

def op_check.op(+ok: Bool, +protocol: String, +opname: String, +id: Maybe<&2, String>, +amt: Maybe<&2, String>, +amt_value: Maybe<&2, U64.U64>, +dec: Maybe<&2, String>, +sym: Maybe<&2, String>, +icon: Maybe<&2, String>) -> Result<&2, &2, Bsv21Error, Bsv21Operation>:
  match ok:
    case False{}:
      Fail{BadOp{}}
    case True{}:
      op_check.disp(display_field_ok(is_deploy(opname), dec, sym, icon), protocol, opname, id, amt, amt_value, dec, sym, icon)

def op_check.p.gate(+ok: Bool, +protocol: String, +opname: String, +id: Maybe<&2, String>, +amt: Maybe<&2, String>, +amt_value: Maybe<&2, U64.U64>, +dec: Maybe<&2, String>, +sym: Maybe<&2, String>, +icon: Maybe<&2, String>) -> Result<&2, &2, Bsv21Error, Bsv21Operation>:
  match ok:
    case False{}:
      Fail{BadProtocol{}}
    case True{}:
      op_check.op(is_opname(opname), protocol, opname, id, amt, amt_value, dec, sym, icon)

def op_check.p(+protocol: String, +opname: String, +id: Maybe<&2, String>, +amt: Maybe<&2, String>, +amt_value: Maybe<&2, U64.U64>, +dec: Maybe<&2, String>, +sym: Maybe<&2, String>, +icon: Maybe<&2, String>) -> Result<&2, &2, Bsv21Error, Bsv21Operation>:
  op_check.p.gate(String.eq(protocol, "bsv-20"), protocol, opname, id, amt, amt_value, dec, sym, icon)

def operation_check(+op: Bsv21Operation) -> Result<&2, &2, Bsv21Error, Bsv21Operation>:
  match op:
    case Bsv21Operation{protocol, opname, id, amt, amt_value, dec, sym, icon}:
      op_check.p(protocol, opname, id, amt, amt_value, dec, sym, icon)

# ==============================================================================




# 2. BASKET (BRC-163) - application basket for BSV-21 value outputs




# ==============================================================================





# ==============================================================================




# 3. VALIDITY-PROOF ENVELOPE (BRC-176) - versioned packet framing




# ==============================================================================
# Subject BEEF   0x5709beef + 32-byte txid + body version
# Outpoint BEEF  0x16a7beef + 32-byte txid + 4-byte LE vout + body version
# Bare BEEF      body version only (subject scope out-of-band)
# Body version   exactly `0100beef` (V1) or `0200beef` (V2), as raw bytes
# Atomic BEEF (0x01010101) is never a BRC-176 packet: rejected by name.
# Bytes after the body version are the BEEF bag and are accepted unvalidated
# (BRC-62/96 verification is a dependency, not this module's duty).





# ==============================================================================




# 4. Ports with typed unavailable results




# ==============================================================================

# Issuer attestation (BRC-163 Sigma signature verification over the value
# tip) is the crypto backend's duty; never a caller boolean.




def basket_check.gate(+ok: Bool, +name: String) -> Result<&2, &2, Bsv21Error, String>:
  match ok:
    case True{}:
      Done{"bsv21"}
    case False{}:
      Fail{BasketNameMismatch{}}

def is_one_sat.gate(+cmp: Cmp) -> Bool:
  match cmp:
    case EQ{}:
      True{}
    case _:
      False{}

def basket_eligible.sats(+ok: Bool) -> Result<&2, &2, Bsv21Error, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{BasketNotOneSat{}}

def is_version.v1(+m: +List<U32>) -> Bool:
  bytes_eq(m, [1, 0, 190, 239])

def is_version.v2(+m: +List<U32>) -> Bool:
  bytes_eq(m, [2, 0, 190, 239])

def version_gate.go(+v1: Bool, +v2: Bool) -> Maybe<&2, ProofVersion>:
  match v1:
    case True{}:
      Some{ProofV1{}}
    case False{}:
      match v2:
        case True{}:
          Some{ProofV2{}}
        case False{}:
          None{}

def envelope.finish.subject(+version: ProofVersion, +txid: +List<U32>) -> ValidityEnvelope:
  SubjectEnv{version, txid}

def envelope.finish.outpoint(+version: ProofVersion, +txid: +List<U32>, +vout: +List<U32>) -> ValidityEnvelope:
  OutpointEnv{version, txid, vout}

def envelope.finish.bare(+version: ProofVersion) -> ValidityEnvelope:
  BareEnv{version}

def sigma_port_availability() -> Bsv21Port:
  Unavailable{}

def needed_backend_result() -> Result<&2, &2, Bsv21Error, Unit>:
  Fail{MissingDependency{}}

def basket_check(+name: String) -> Result<&2, &2, Bsv21Error, String>:
  basket_check.gate(String.eq(Amounts.normalize_brc46_name(name), "bsv21"), name)

def is_one_sat(sats: U64.U64) -> Bool:
  is_one_sat.gate(U64.cmp_u64(sats, U64.U64{1, 0}))

def version_gate(+m: +List<U32>) -> Maybe<&2, ProofVersion>:
  version_gate.go(is_version.v1(m), is_version.v2(m))

def envelope.finish.subject.gate(+v: Maybe<&2, ProofVersion>, +txid: +List<U32>) -> Result<&2, &2, Bsv21Error, ValidityEnvelope>:
  match v:
    case Some{version}:
      Done{envelope.finish.subject(version, txid)}
    case None{}:
      Fail{BadBeefVersion{}}

def envelope.finish.outpoint.gate(+v: Maybe<&2, ProofVersion>, +txid: +List<U32>, +vout: +List<U32>) -> Result<&2, &2, Bsv21Error, ValidityEnvelope>:
  match v:
    case Some{version}:
      Done{envelope.finish.outpoint(version, txid, vout)}
    case None{}:
      Fail{BadBeefVersion{}}

def envelope.finish.bare.gate(+v: Maybe<&2, ProofVersion>) -> Result<&2, &2, Bsv21Error, ValidityEnvelope>:
  match v:
    case Some{version}:
      Done{envelope.finish.bare(version)}
    case None{}:
      Fail{BadBeefVersion{}}

def basket_eligible.value(+ok: Bool, +opname: String, sats: U64.U64) -> Result<&2, &2, Bsv21Error, Unit>:
  match ok:
    case False{}:
      Fail{BasketNotValueOp{}}
    case True{}:
      basket_eligible.sats(is_one_sat(sats))

def envelope.check.subject.version(+pair: PairBytes, +txid: +List<U32>) -> Result<&2, &2, Bsv21Error, ValidityEnvelope>:
  match pair:
    case PairBytes{version_bytes, _rest}:
      envelope.finish.subject.gate(version_gate(version_bytes), txid)

def envelope.check.outpoint.split(+pair: PairBytes, +rest: +List<U32>) -> Result<&2, &2, Bsv21Error, ValidityEnvelope>:
  match pair:
    case PairBytes{txid, vout}:
      envelope.finish.outpoint.gate(version_gate(rest), txid, vout)

def envelope.check.classify3(+is_v1: Bool, +is_v2: Bool) -> Result<&2, &2, Bsv21Error, ValidityEnvelope>:
  match is_v1:
    case True{}:
      envelope.finish.bare.gate(Some{ProofV1{}})
    case False{}:
      match is_v2:
        case True{}:
          envelope.finish.bare.gate(Some{ProofV2{}})
        case False{}:
          Fail{BadEnvelopeMagic{}}

def basket_eligible.name(+ok: Bool, +opname: String, sats: U64.U64) -> Result<&2, &2, Bsv21Error, Unit>:
  match ok:
    case False{}:
      Fail{BasketNameMismatch{}}
    case True{}:
      basket_eligible.value(is_value_op(opname), opname, sats)

def envelope.check.subject.take(+pair: PairBytes) -> Result<&2, &2, Bsv21Error, ValidityEnvelope>:
  match pair:
    case PairBytes{txid, rest2}:
      envelope.check.subject.version(take_keep(rest2, 4n), txid)

def envelope.check.outpoint.take(+pair: PairBytes) -> Result<&2, &2, Bsv21Error, ValidityEnvelope>:
  match pair:
    case PairBytes{blob, rest}:
      envelope.check.outpoint.split(take_keep(blob, 32n), rest)

def basket_eligible(+name: String, +opname: String, sats: U64.U64) -> Result<&2, &2, Bsv21Error, Unit>:
  basket_eligible.name(String.eq(Amounts.normalize_brc46_name(name), "bsv21"), opname, sats)

def envelope.check.subject(+rest: +List<U32>, +len_ok: Bool) -> Result<&2, &2, Bsv21Error, ValidityEnvelope>:
  match len_ok:
    case False{}:
      Fail{BadEnvelopeLength{}}
    case True{}:
      envelope.check.subject.take(take_keep(rest, 32n))

def envelope.check.outpoint(+rest: +List<U32>, +len_ok: Bool) -> Result<&2, &2, Bsv21Error, ValidityEnvelope>:
  match len_ok:
    case False{}:
      Fail{BadEnvelopeLength{}}
    case True{}:
      envelope.check.outpoint.take(take_keep(rest, 36n))

def envelope.check.classify2(+is_outpoint: Bool, +is_v1: Bool, +is_v2: Bool, +rest: +List<U32>) -> Result<&2, &2, Bsv21Error, ValidityEnvelope>:
  match is_outpoint:
    case True{}:
      envelope.check.outpoint(rest, Nat.is_le(40n, list_len(rest, 0n)))
    case False{}:
      envelope.check.classify3(is_v1, is_v2)

def envelope.check.classify(+is_subject: Bool, +is_outpoint: Bool, +is_v1: Bool, +is_v2: Bool, +rest: +List<U32>) -> Result<&2, &2, Bsv21Error, ValidityEnvelope>:
  match is_subject:
    case True{}:
      envelope.check.subject(rest, Nat.is_le(36n, list_len(rest, 0n)))
    case False{}:
      envelope.check.classify2(is_outpoint, is_v1, is_v2, rest)

def envelope.check.magic(+pair: PairBytes) -> Result<&2, &2, Bsv21Error, ValidityEnvelope>:
  match pair:
    case PairBytes{magic, rest}:
      envelope.check.classify(bytes_eq(magic, [87, 9, 190, 239]), bytes_eq(magic, [22, 167, 190, 239]), is_version.v1(magic), is_version.v2(magic), rest)

def envelope.check.len(+len_ok: Bool, +bs: +List<U32>) -> Result<&2, &2, Bsv21Error, ValidityEnvelope>:
  match len_ok:
    case False{}:
      Fail{BadEnvelopeLength{}}
    case True{}:
      envelope.check.magic(take_keep(bs, 4n))

def envelope_check(+bs: +List<U32>) -> Result<&2, &2, Bsv21Error, ValidityEnvelope>:
  envelope.check.len(Nat.is_le(4n, list_len(bs, 0n)), bs)
