import Base
import ../transactions/tx_bytes.bend as Tx
import ../primitives/bytes.bend as Bytes
import ../primitives/hash.bend as Hash
import ./onecolor.bend as Color
import ./common.bend as Common
import ../primitives/u64.bend as U64

# ==============================================================================
# BRC-207 / BRC-209 / BRC-213 / BRC-214 wallet-asset boundary
#           (bsv-plan-cat-wallet-assets)
# References: ReferenceRepos/BRCs/wallet/0207.md (BRC-207 1Color Wallet Module)
#             ReferenceRepos/BRCs/wallet/0209.md (BRC-209 minimal resource profile)
#             ReferenceRepos/BRCs/wallet/0213.md (BRC-213 Native UTXO-Chain Coins)
#             ReferenceRepos/BRCs/wallet/0214.md (BRC-214 Wallet asset profiles)
#
# WHAT THIS MODULE IS
#   * The closed BRC-214 profile table, as data + parse over ASCII bytes:
#       bsv | coin:ltc | coin:bch | coin:btc | coin:doge |
#       1sat | bntft | bntnft | iptft | iptnft
#     Unknown profile ids fail closed.
#   * Capability fields per profile (BRC-214 §1): id, spendingScope, BNT flag.
#     These are validated against the registered table (not caller-overridable).
#   * BRC-209 singleton requirements, declaration bytes and receipt budgets.
#
# WHAT THIS MODULE IS NOT
#   * Not an enforcement of conservation, SPV, burial, approval, custody,
#     issuance, authority, or overlay rules (BRC-207 body; entire ops surface).
#   * Not a JSON parser/emitter; profileData is typed records.
#   * Not a proof backend; the announcement/proof walk is a typed unavailable port.
#   * No balance computation, no item listing, no coin sends, no attestations.
# ==============================================================================

# --------------------------------------------------------------------------
# Boolean/Nat helpers
# --------------------------------------------------------------------------

def notb(+b: Bool) -> Bool:
  match b:
    case True{}:
      False{}
    case False{}:
      True{}

def andb(+a: Bool, +b: Bool) -> Bool:
  match a:
    case True{}:
      b
    case False{}:
      False{}

def or_bool(+a: Bool, +b: Bool) -> Bool:
  match a:
    case True{}:
      True{}
    case False{}:
      b

def eq_nat.go(a: Nat, b: Nat, acc: Bool) -> Bool:
  match a:
    case 0n:
      match b:
        case 0n:
          acc
        case 1n+_:
          False{}
    case 1n+p:
      match b:
        case 0n:
          False{}
        case 1n+q:
          eq_nat.go(p, q, acc)

def gt_nat.go(a: Nat, b: Nat, acc: Bool) -> Bool:
  match a:
    case 0n:
      False{}
    case 1n+p:
      match b:
        case 0n:
          True{}
        case 1n+q:
          gt_nat.go(p, q, acc)

def drop_prefix.go(+n: Nat, +xs: +List<U32>) -> +List<U32>:
  match n:
    case 0n:
      xs
    case 1n+p:
      match xs:
        case Nil{}:
          Nil{}
        case +_ <> t:
          drop_prefix.go(p, t)

def bytes_len.go(+bs: +List<U32>, n: Nat) -> Nat:
  match bs:
    case Nil{}:
      n
    case +_ <> t:
      bytes_len.go(t, (n + 1n : Nat))

def le_nat.go(a: Nat, b: Nat, acc: Bool) -> Bool:
  match a:
    case 0n:
      acc
    case 1n+p:
      match b:
        case 0n:
          False{}
        case 1n+q:
          le_nat.go(p, q, acc)

type AssetProfile is Data:
  ProfileBsv{}
  ProfileCoinLtc{}
  ProfileCoinBch{}
  ProfileCoinBtc{}
  ProfileCoinDoge{}
  Profile1Sat{}
  ProfileBntft{}
  ProfileBntnft{}
  ProfileIptft{}
  ProfileIptnft{}
  ProfileUnknown{}

type SpendingScope is Data:
  ScopePayment{}
  ScopePerAction{}

type ProfileByteId is Data:
  ProfileByteId{id: +List<U32>}

def profile_bsv() -> +List<U32>:
  [98, 115, 118]

def profile_coin_ltc() -> +List<U32>:
  [99, 111, 105, 110, 58, 108, 116, 99]

def profile_coin_bch() -> +List<U32>:
  [99, 111, 105, 110, 58, 98, 99, 104]

def profile_coin_btc() -> +List<U32>:
  [99, 111, 105, 110, 58, 98, 116, 99]

def profile_coin_doge() -> +List<U32>:
  [99, 111, 105, 110, 58, 100, 111, 103, 101]

def profile_one_sat() -> +List<U32>:
  [49, 115, 97, 116]

def profile_bntft() -> +List<U32>:
  [98, 110, 116, 102, 116]

def profile_bntnft() -> +List<U32>:
  [98, 110, 116, 110, 102, 116]

def profile_iptft() -> +List<U32>:
  [105, 112, 116, 102, 116]

def profile_iptnft() -> +List<U32>:
  [105, 112, 116, 110, 102, 116]

def bool_eq.go(+x: Bool, +y: Bool, eq: Bool) -> Bool:
  match x:
    case True{}:
      match y:
        case True{}:
          eq
        case False{}:
          False{}
    case False{}:
      match y:
        case True{}:
          False{}
        case False{}:
          eq

# Capability coherence check: supplied claim (id bytes + scope + bnt flag)
# must equal the registered table for that id, field for field.

type ResourceDeclaration is Data:
  ResourceDeclaration{profile_url: +List<U32>, asset_id: String, declaration_tx: String}

type ResourceVerdict is Data:
  ResourceOk{instruction_limit: U32}
  ResourceMalformed{reason: String}
  ResourceUnsupported{reason: String}
  ResourceLimit{instruction_limit: U32}

def profile_url_209() -> +List<U32>:
  [104, 116, 116, 112, 115, 58, 47, 47, 98, 114, 99, 46, 100, 101, 118, 47, 50, 48, 57]

def default_instruction_limit() -> U32:
  1000

def profile_209_instruction_limit() -> U32:
  16777216

type WalletAssetPortAvailability is Data:
  WalletAssetUnavailable{}
  WalletAssetAvailable{}

def bytes_eq.go(+a: +List<U32>, +b: +List<U32>, +eq: Bool) -> Bool:
  match a:
    case Nil{}:
      match b:
        case Nil{}:
          eq
        case _ <> _:
          False{}
    case +x <> xa:
      match b:
        case Nil{}:
          False{}
        case +y <> xb:
          bytes_eq.go(xa, xb, andb(eq, U32.is_eq(x, y)))

def eq_nat(a: Nat, b: Nat) -> Bool:
  eq_nat.go(a, b, True{})

def gt_nat(a: Nat, b: Nat) -> Bool:
  gt_nat.go(a, b, False{})

# --------------------------------------------------------------------------
# Byte helpers
# --------------------------------------------------------------------------

def drop_prefix(+n: Nat, +xs: +List<U32>) -> +List<U32>:
  drop_prefix.go(n, xs)

def bytes_len(+bs: +List<U32>) -> Nat:
  bytes_len.go(bs, 0n)

def le_nat(a: Nat, b: Nat) -> Bool:
  le_nat.go(a, b, True{})

# --------------------------------------------------------------------------
# Closed registered profile table (BRC-214 §2)
# --------------------------------------------------------------------------

def parse_profile.group10(i9: Bool) -> AssetProfile:
  match i9:
    case True{}:
      ProfileIptnft{}
    case False{}:
      ProfileUnknown{}

def is_payment_profile.go(+profile: AssetProfile, b: Bool) -> Bool:
  match profile:
    case ProfileBsv{}:
      b
    case ProfileCoinLtc{}:
      b
    case ProfileCoinBch{}:
      b
    case ProfileCoinBtc{}:
      b
    case ProfileCoinDoge{}:
      b
    case _:
      False{}

def profile_is_bnt.go(+profile: AssetProfile, b: Bool) -> Bool:
  match profile:
    case ProfileBntft{}:
      b
    case ProfileBntnft{}:
      b
    case _:
      False{}

def profile_unknown(+profile: AssetProfile) -> Bool:
  match profile:
    case ProfileUnknown{}:
      True{}
    case _:
      False{}

def profile_id_str(+profile: AssetProfile) -> String:
  match profile:
    case ProfileBsv{}:
      "bsv"
    case ProfileCoinLtc{}:
      "coin:ltc"
    case ProfileCoinBch{}:
      "coin:bch"
    case ProfileCoinBtc{}:
      "coin:btc"
    case ProfileCoinDoge{}:
      "coin:doge"
    case Profile1Sat{}:
      "1sat"
    case ProfileBntft{}:
      "bntft"
    case ProfileBntnft{}:
      "bntnft"
    case ProfileIptft{}:
      "iptft"
    case ProfileIptnft{}:
      "iptnft"
    case ProfileUnknown{}:
      "unknown"

# --------------------------------------------------------------------------
# Host ports (overlay evidence verification, counterparty binding)
# --------------------------------------------------------------------------

type CapabilityFields is Data:
  CapabilityFields{id: +List<U32>, scope: SpendingScope, bnt: Bool}

def profile_scope.go(+profile: AssetProfile, payment: Bool) -> SpendingScope:
  match payment:
    case True{}:
      ScopePayment{}
    case False{}:
      ScopePerAction{}

def spend_scope_str(+s: SpendingScope) -> String:
  match s:
    case ScopePayment{}:
      "payment"
    case ScopePerAction{}:
      "per-action"

type ProfileInput is Data:
  ProfileInput{profile_id_bytes: +List<U32>, scope: SpendingScope, bnt: Bool}

def profile_id.go(+profile: AssetProfile, b: Bool) -> +List<U32>:
  match profile:
    case ProfileBsv{}:
      profile_bsv()
    case ProfileCoinLtc{}:
      profile_coin_ltc()
    case ProfileCoinBch{}:
      profile_coin_bch()
    case ProfileCoinBtc{}:
      profile_coin_btc()
    case ProfileCoinDoge{}:
      profile_coin_doge()
    case Profile1Sat{}:
      profile_one_sat()
    case ProfileBntft{}:
      profile_bntft()
    case ProfileBntnft{}:
      profile_bntnft()
    case ProfileIptft{}:
      profile_iptft()
    case ProfileIptnft{}:
      profile_iptnft()
    case ProfileUnknown{}:
      [999]

def bool_eq(+x: Bool, +y: Bool) -> Bool:
  bool_eq.go(x, y, True{})

def resource_verdict_str(+v: ResourceVerdict) -> String:
  match v:
    case ResourceOk{_}:
      "resource-ok"
    case ResourceMalformed{reason}:
      "resource-malformed:" ++ reason
    case ResourceUnsupported{why}:
      "resource-unsupported:" ++ why
    case ResourceLimit{_}:
      "resource-limit"

# --------------------------------------------------------------------------
# Decision entrypoint (profile table + capability check + resource record)
# --------------------------------------------------------------------------

def asset_proof_verify_availability() -> WalletAssetPortAvailability:
  WalletAssetUnavailable{}

def overlay_evidence_availability() -> WalletAssetPortAvailability:
  WalletAssetUnavailable{}

def instruction_allocation_availability() -> WalletAssetPortAvailability:
  WalletAssetUnavailable{}

def wallet_asset_port_str(+p: WalletAssetPortAvailability) -> String:
  match p:
    case WalletAssetUnavailable{}:
      "unavailable"
    case WalletAssetAvailable{}:
      "available"

def bytes_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  bytes_eq.go(a, b, True{})

def at_least_n(t: Nat, +bs: +List<U32>) -> Bool:
  le_nat.go(t, bytes_len(bs), True{})

def bytes_len_ge(+bs: +List<U32>, t: Nat) -> Bool:
  le_nat(t, bytes_len(bs))

def parse_profile.group9(i8: Bool, i9: Bool) -> AssetProfile:
  match i8:
    case True{}:
      ProfileIptft{}
    case False{}:
      parse_profile.group10(i9)

def is_payment_profile(+profile: AssetProfile) -> Bool:
  is_payment_profile.go(profile, True{})

def profile_is_bnt(+profile: AssetProfile) -> Bool:
  profile_is_bnt.go(profile, True{})

def profile_capability_fields.go(+profile: AssetProfile, +scope: SpendingScope, bnt: Bool, +id: +List<U32>) -> CapabilityFields:
  CapabilityFields{id, scope, bnt}

type AssetCheck is Data:
  AssetOk{profile: AssetProfile, fields: CapabilityFields}
  AssetMalformed{reason: String}
  AssetUnknownProfile{}

def scope_eq(+s1: SpendingScope, +s2: SpendingScope) -> Bool:
  String.eq(spend_scope_str(s1), spend_scope_str(s2))

def input_profile(+input: ProfileInput) -> +List<U32>:
  match input:
    case ProfileInput{profile_id_bytes, _, _}:
      profile_id_bytes

def profile_id(+profile: AssetProfile) -> +List<U32>:
  profile_id.go(profile, True{})

def parse_profile.group8(i7: Bool, i8: Bool, i9: Bool) -> AssetProfile:
  match i7:
    case True{}:
      ProfileBntnft{}
    case False{}:
      parse_profile.group9(i8, i9)

def profile_scope(+profile: AssetProfile) -> SpendingScope:
  profile_scope.go(profile, is_payment_profile(profile))

def asset_check_str(+a: AssetCheck) -> String:
  match a:
    case AssetOk{profile, _}:
      "asset-ok:" ++ profile_id_str(profile)
    case AssetMalformed{reason}:
      "asset-malformed:" ++ reason
    case AssetUnknownProfile{}:
      "asset-unknown-profile"

def decide_asset.verify.fields3(+profile: AssetProfile, +profile_id_bytes: +List<U32>, +scope: SpendingScope, bnt: Bool) -> AssetCheck:
  AssetOk{profile, CapabilityFields{profile_id_bytes, scope, bnt}}

def capability_claims_match.go(+id: +List<U32>, +scope: SpendingScope, bnt: Bool, +id2: +List<U32>, +scope2: SpendingScope, bnt2: Bool) -> Bool:
  andb(andb(bytes_eq(id, id2), scope_eq(scope, scope2)), bool_eq(bnt, bnt2))

# --------------------------------------------------------------------------
# BRC-209 minimal-resource declaration records + bound
# --------------------------------------------------------------------------

# BRC-209, Single mode declaration. Support the canonical singleton req
# and the optional advisory text note used in Appendix A. Unknown metadata,
# additional profiles and ext are unsupported instead of silently skipped.
def descriptor209() -> +List<U32>:
  # {"req":{"https://brc.dev/209":{"params":null,"version":1}}}
  [161,99,114,101,113,161,115,104,116,116,112,115,58,47,47,98,114,99,46,100,101,118,47,50,48,57,162,102,112,97,114,97,109,115,246,103,118,101,114,115,105,111,110,1]

def text_valid(r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Bool:
  match r:
    case Done{_}: True{}
    case Fail{_}: False{}

def note_text(canonical: Bool, n: U32, +bytes: +List<U32>) -> Bool:
  canonical && U32.is_eq(n, U32.from_nat(List.length(&2, U32, bytes))) && text_valid(Common.utf8_decode(bytes))

def note_field(xs: +List<U32>) -> Bool:
  match xs:
    case 100 <> 110 <> 111 <> 116 <> 101 <> 121 <> +hi <> lo <> rest:
      note_text(U32.is_lt(0, hi), U32.add(U32.mul(hi, 256), lo), rest)
    case 100 <> 110 <> 111 <> 116 <> 101 <> 120 <> +n <> rest:
      note_text(U32.is_le(24, n), n, rest)
    case 100 <> 110 <> 111 <> 116 <> 101 <> +n <> rest:
      note_text(U32.is_le(96, n) && U32.is_lt(n, 120), U32.sub(n, 96), rest)
    case _: False{}

def resource_payload(+xs: +List<U32>) -> Bool:
  match xs:
    case 162 <> +tail:
      +size = List.length(&2, U32, descriptor209())
      bytes_eq(161 <> List.take(&2, U32, tail, Nat.sub(size, 1n)), descriptor209()) && note_field(List.drop(&2, U32, tail, Nat.sub(size, 1n)))
    case _:
      bytes_eq(xs, descriptor209())

def descriptor_verdict(supported: Bool) -> ResourceVerdict:
  match supported:
    case True{}: ResourceOk{profile_209_instruction_limit()}
    case False{}: ResourceUnsupported{"unsupported descriptor"}

def resource_coin(r: Result<&2, &2, Color.OneColorError, Color.CoinParse>) -> ResourceVerdict:
  match r:
    case Done{Color.CoinParse{Color.DeployFixed{_}, Some{payload}}}: descriptor_verdict(resource_payload(payload))
    case Done{Color.CoinParse{Color.DeployAuthority{}, Some{payload}}}: descriptor_verdict(resource_payload(payload))
    case _: ResourceMalformed{"missing binary deployment"}

def deployment(r: Result<&2, &2, Tx.TxWireError, Tx.TransactionBytes>) -> ResourceVerdict:
  match r:
    case Done{Tx.TransactionBytes{_, _, Tx.TxOutBytes{_, script} <> _, _}}:
      resource_coin(Color.coin_check(script))
    case _: ResourceMalformed{"invalid declaration transaction"}

def same_text(a: String, b: String) -> Bool:
  match a b:
    case SNil{} SNil{}: True{}
    case SCon{Chr{x}, xs} SCon{Chr{y}, ys}: U32.is_eq(x, y) && same_text(xs, ys)
    case _ _: False{}

def hash_hex(bs: +List<U32>) -> String:
  match bs:
    case Nil{}: SNil{}
    case h <> tail: Bytes.byte_hex(h) ++ hash_hex(tail)

def matches_deployment(matches: Bool, bs: +List<U32>) -> ResourceVerdict:
  match matches:
    case False{}: ResourceMalformed{"asset id mismatch"}
    case True{}: deployment(Tx.deserialize_transaction(bs))

def declaration_bytes(id: String, decoded: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> ResourceVerdict:
  match decoded:
    case Fail{_}: ResourceMalformed{"invalid hex"}
    case Done{+bs}:
      expected = hash_hex(Bytes.reverse(Hash.hash256(bs))) ++ "_0"
      matches_deployment(same_text(id, expected), bs)

def lower_hex(s: String, valid: Bool) -> Bool:
  match s valid:
    case _ False{}: False{}
    case SNil{} True{}: True{}
    case SCon{Chr{+c}, rest} True{}:
      lower_hex(rest, or_bool(Common.in_u32(c, 48, 57), Common.in_u32(c, 97, 102)))

def declaration_shape(octets: Bool, url: Bool, ok: Bool, id: String, hex: String) -> ResourceVerdict:
  match octets url ok:
    case False{} _ _: ResourceMalformed{"invalid profile bytes"}
    case _ False{} _: ResourceUnsupported{"unknown profile url"}
    case _ _ False{}: ResourceMalformed{"invalid hex"}
    case _ _ _: declaration_bytes(id, Common.hex_decode(hex))

def decide_resource(decl: ResourceDeclaration) -> ResourceVerdict:
  match decl:
    case ResourceDeclaration{+url, id, +hex}:
      declaration_shape(Common.bytes_ok(url), bytes_eq(url, profile_url_209()), lower_hex(hex, True{}), id, hex)

# UTF-8 preflight. Charge one scalar at a time, short circuit before any
# declaration hex is decoded. The remaining budget cannot wrap.
def charge(fits: Bool, left: U32, width: U32) -> Maybe<&2, U32>:
  match fits:
    case True{}: Some{U32.sub(left, width)}
    case False{}: None{}

def charge_width(+left: U32, +width: U32) -> Maybe<&2, U32>:
  charge(U32.is_le(width, left), left, width)

def char_width(ascii: Bool, two: Bool, three: Bool, invalid: Bool) -> U32:
  match ascii two three invalid:
    case _ _ _ True{}: 4294967295
    case True{} _ _ _: 1
    case _ True{} _ _: 2
    case _ _ True{} _: 3
    case _ _ _ _: 4

def receipt_bytes(s: String, room: Maybe<&2, U32>) -> Maybe<&2, U32>:
  match s room:
    case _ None{}: None{}
    case SNil{} _ : room
    case SCon{Chr{+ch}, tail} Some{left}:
      bad = or_bool(Common.in_u32(ch, 55296, 57343), U32.is_lt(1114111, ch))
      width = char_width(U32.is_lt(ch, 128), U32.is_lt(ch, 2048), U32.is_lt(ch, 65536), bad)
      receipt_bytes(tail, charge_width(left, width))

type Receipt209 is Data:
  MinimalResource{instructions: String, declaration: ResourceDeclaration}
  OtherColor{instructions: String}
  Ordinary{instructions: String}

def ordinary_room(allowed: Maybe<&2, U32>, room: Maybe<&2, U32>) -> Maybe<&2, U32>:
  match allowed:
    case None{}: None{}
    case Some{_}: room

def receipt_budget(rows: +List<Receipt209>, room: Maybe<&2, U32>) -> Maybe<&2, U32>:
  match rows room:
    case _ None{}: None{}
    case Nil{} _: room
    case MinimalResource{s, _} <> rest _:
      receipt_budget(rest, receipt_bytes(s, room))
    case OtherColor{+s} <> rest _:
      receipt_budget(rest, ordinary_room(receipt_bytes(s, Some{default_instruction_limit()}), receipt_bytes(s, room)))
    case Ordinary{s} <> rest _:
      receipt_budget(rest, ordinary_room(receipt_bytes(s, Some{default_instruction_limit()}), room))

def check_declarations(rows: +List<Receipt209>, result: ResourceVerdict) -> ResourceVerdict:
  match rows result:
    case Nil{} _: result
    case MinimalResource{_, decl} <> tail ResourceOk{_}:
      check_declarations(tail, decide_resource(decl))
    case _ <> tail ResourceOk{_}:
      check_declarations(tail, result)
    case _ _: result

def bounded_receipts(room: Maybe<&2, U32>, rows: +List<Receipt209>) -> ResourceVerdict:
  match room:
    case None{}: ResourceLimit{profile_209_instruction_limit()}
    case Some{_}: check_declarations(rows, ResourceOk{profile_209_instruction_limit()})

# Typed host projection. The caller must strictly decode and bind each leaf
# to its exact original instructions. This gate never grants custody.
def validate_receipt_evidence(+rows: +List<Receipt209>) -> ResourceVerdict:
  bounded_receipts(receipt_budget(rows, Some{profile_209_instruction_limit()}), rows)

def parse_profile.group7(i6: Bool, i7: Bool, i8: Bool, i9: Bool) -> AssetProfile:
  match i6:
    case True{}:
      ProfileBntft{}
    case False{}:
      parse_profile.group8(i7, i8, i9)

def profile_capability_fields(+profile: AssetProfile) -> CapabilityFields:
  profile_capability_fields.go(profile, profile_scope(profile), profile_is_bnt(profile), profile_id(profile))

def decide_asset.verify.fields2(+input: ProfileInput, +profile: AssetProfile, +scope: SpendingScope, bnt: Bool) -> AssetCheck:
  decide_asset.verify.fields3(profile, input_profile(input), scope, bnt)

def capability_claims_match(+fields: CapabilityFields, +registered: CapabilityFields) -> Bool:
  match fields:
    case CapabilityFields{id, scope, bnt}:
      match registered:
        case CapabilityFields{id2, scope2, bnt2}:
          capability_claims_match.go(id, scope, bnt, id2, scope2, bnt2)

def parse_profile.group6(i5: Bool, i6: Bool, i7: Bool, i8: Bool, i9: Bool) -> AssetProfile:
  match i5:
    case True{}:
      Profile1Sat{}
    case False{}:
      parse_profile.group7(i6, i7, i8, i9)

def decide_asset.verify.fields(+input: ProfileInput, +profile: AssetProfile) -> AssetCheck:
  match input:
    case ProfileInput{profile_id_bytes, scope, bnt}:
      decide_asset.verify.fields2(input, profile, scope, bnt)

def parse_profile.group5(i4: Bool, i5: Bool, i6: Bool, i7: Bool, i8: Bool, i9: Bool) -> AssetProfile:
  match i4:
    case True{}:
      ProfileCoinDoge{}
    case False{}:
      parse_profile.group6(i5, i6, i7, i8, i9)

def decide_asset.verify.scope(+input: ProfileInput, +profile: AssetProfile, scope_ok: Bool, bnt_ok: Bool, malformed_scope: String) -> AssetCheck:
  match scope_ok:
    case True{}:
      match bnt_ok:
        case True{}:
          decide_asset.verify.fields(input, profile)
        case False{}:
          AssetMalformed{"bnt flag does not match the registered table"}
    case False{}:
      AssetMalformed{malformed_scope}

def parse_profile.group4(i3: Bool, i4: Bool, i5: Bool, i6: Bool, i7: Bool, i8: Bool, i9: Bool) -> AssetProfile:
  match i3:
    case True{}:
      ProfileCoinBtc{}
    case False{}:
      parse_profile.group5(i4, i5, i6, i7, i8, i9)

def decide_asset.check_scope(+input: ProfileInput, +profile: AssetProfile, +scope: SpendingScope, bnt: Bool, scope_ok: Bool, bnt_ok: Bool) -> AssetCheck:
  decide_asset.verify.scope(input, profile, scope_ok, bnt_ok, "scope does not match the registered table")

def parse_profile.group3(i2: Bool, i3: Bool, i4: Bool, i5: Bool, i6: Bool, i7: Bool, i8: Bool, i9: Bool) -> AssetProfile:
  match i2:
    case True{}:
      ProfileCoinBch{}
    case False{}:
      parse_profile.group4(i3, i4, i5, i6, i7, i8, i9)

def decide_asset.go3(+input: ProfileInput, +profile: AssetProfile) -> AssetCheck:
  match input:
    case ProfileInput{profile_id_bytes, scope, bnt}:
      decide_asset.check_scope(input, profile, scope, bnt, scope_eq(scope, profile_scope(profile)), bool_eq(bnt, profile_is_bnt(profile)))

def parse_profile.group2(i1: Bool, i2: Bool, i3: Bool, i4: Bool, i5: Bool, i6: Bool, i7: Bool, i8: Bool, i9: Bool) -> AssetProfile:
  match i1:
    case True{}:
      ProfileCoinLtc{}
    case False{}:
      parse_profile.group3(i2, i3, i4, i5, i6, i7, i8, i9)

def decide_asset.go2(+input: ProfileInput, +profile: AssetProfile, unknown: Bool) -> AssetCheck:
  match unknown:
    case True{}:
      AssetUnknownProfile{}
    case False{}:
      decide_asset.go3(input, profile)

def parse_profile.group1(i0: Bool, i1: Bool, i2: Bool, i3: Bool, i4: Bool, i5: Bool, i6: Bool, i7: Bool, i8: Bool, i9: Bool) -> AssetProfile:
  match i0:
    case True{}:
      ProfileBsv{}
    case False{}:
      parse_profile.group2(i1, i2, i3, i4, i5, i6, i7, i8, i9)

def decide_asset.go(+input: ProfileInput, +profile: AssetProfile) -> AssetCheck:
  decide_asset.go2(input, profile, profile_unknown(profile))

def parse_profile.pick(+bs: +List<U32>, i0: Bool, i1: Bool, i2: Bool, i3: Bool, i4: Bool, i5: Bool, i6: Bool, i7: Bool, i8: Bool, i9: Bool) -> AssetProfile:
  parse_profile.group1(i0, i1, i2, i3, i4, i5, i6, i7, i8, i9)

def parse_profile(+bs: +List<U32>) -> AssetProfile:
  parse_profile.pick(bs, bytes_eq(bs, profile_bsv()), bytes_eq(bs, profile_coin_ltc()), bytes_eq(bs, profile_coin_bch()), bytes_eq(bs, profile_coin_btc()), bytes_eq(bs, profile_coin_doge()), bytes_eq(bs, profile_one_sat()), bytes_eq(bs, profile_bntft()), bytes_eq(bs, profile_bntnft()), bytes_eq(bs, profile_iptft()), bytes_eq(bs, profile_iptnft()))

def decide_asset.checked(+input: ProfileInput, +profile_id: +List<U32>, checked: Bool) -> AssetCheck:
  match checked:
    case False{}:
      AssetMalformed{"invalid bytes"}
    case True{}:
      decide_asset.go(input, parse_profile(profile_id))

def decide_asset(+input: ProfileInput) -> AssetCheck:
  +profile_id = input_profile(input)
  decide_asset.checked(input, profile_id, Common.bytes_ok(profile_id))
