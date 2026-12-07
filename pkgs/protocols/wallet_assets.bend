import Base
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
#   * BRC-209 minimal-resource records: the typed record shape the profile
#     data envelope carries (profile URL, params version, declarationTx,
#     instruction bound). The bound under `https://brc.dev/209` is 1665 UTF-8
#     bytes (the published example records exactly 1665); every other bound is
#     1000 bytes. A violation is an explicit resource-limit outcome, NOT a
#     protocol-invalidity claim.
#   * Parameters version MUST be exactly 1 (the published params table
#     `{"version":1,"notEk":bool}`); any other version is unsupported.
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
  ResourceDeclaration{profile_url: +List<U32>, asset_id: +List<U32>, declaration_tx: +List<U32>, params_version: U32, instruction_bytes: Nat}

type ResourceVerdict is Data:
  ResourceOk{instruction_limit: Nat}
  ResourceMalformed{reason: String}
  ResourceLimit{instruction_limit: Nat}

def profile_url_209() -> +List<U32>:
  [104, 116, 116, 112, 115, 58, 47, 47, 98, 114, 99, 46, 100, 101, 118, 47, 50, 48, 57]

def default_instruction_limit() -> Nat:
  1000n

def profile_209_instruction_limit() -> Nat:
  1665n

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

def decide_resource2.p2(+v: ResourceVerdict, +decl: ResourceDeclaration, +is_209: Bool, +version_ok: Bool, +declaration_ok: Bool, +asset_ok: Bool, +bytes_ok: Bool, +limit: Nat) -> ResourceVerdict:
  match is_209:
    case False{}:
      ResourceMalformed{"unknown profile url"}
    case True{}:
      match version_ok:
        case False{}:
          ResourceMalformed{"unsupported params version"}
        case True{}:
          match declaration_ok:
            case False{}:
              ResourceMalformed{"empty declaration transaction"}
            case True{}:
              match asset_ok:
                case False{}:
                  ResourceMalformed{"empty asset id"}
                case True{}:
                  match bytes_ok:
                    case True{}:
                      ResourceOk{limit}
                    case False{}:
                      ResourceLimit{limit}

def resource_verdict_str(+v: ResourceVerdict) -> String:
  match v:
    case ResourceOk{_}:
      "resource-ok"
    case ResourceMalformed{reason}:
      "resource-malformed:" ++ reason
    case ResourceLimit{_}:
      "resource-limit"

# --------------------------------------------------------------------------
# Decision entrypoint (profile table + capability check + resource record)
# --------------------------------------------------------------------------

def instruction_limit_for.sel(+profile_url: +List<U32>, is_209: Bool) -> Nat:
  match is_209:
    case True{}:
      profile_209_instruction_limit()
    case False{}:
      default_instruction_limit()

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

def decide_resource2.p(+v: ResourceVerdict, +decl: ResourceDeclaration, +is_209: Bool, +version_ok: Bool, +declaration_ok: Bool, +asset_ok: Bool, +bytes_ok: Bool, +limit: Nat) -> ResourceVerdict:
  decide_resource2.p2(v, decl, is_209, version_ok, declaration_ok, asset_ok, bytes_ok, limit)

def decide_resource.fields(+profile_url: +List<U32>, +asset_id: +List<U32>, +declaration_tx: +List<U32>, +params_version: U32, +instruction_bytes: Nat, +limit: Nat, +is_209: Bool, +version_ok: Bool, +declaration_ok: Bool, +asset_ok: Bool, +bytes_ok: Bool) -> ResourceVerdict:
  decide_resource2.p2(ResourceMalformed{"placeholder"}, ResourceDeclaration{profile_url, asset_id, declaration_tx, params_version, instruction_bytes}, is_209, version_ok, declaration_ok, asset_ok, bytes_ok, limit)

def instruction_limit_for.p(+profile_url: +List<U32>) -> Nat:
  instruction_limit_for.sel(profile_url, bytes_eq(profile_url, profile_url_209()))

def bytes_not_empty(+bs: +List<U32>) -> Bool:
  bytes_len_ge(bs, 1n)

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

def instruction_limit_for(+decl: ResourceDeclaration) -> Nat:
  match decl:
    case ResourceDeclaration{profile_url, _, _, _, _}:
      instruction_limit_for.p(profile_url)

def decide_resource.limit(+profile_url: +List<U32>, +asset_id: +List<U32>, +declaration_tx: +List<U32>, +params_version: U32, +instruction_bytes: Nat, +limit: Nat) -> ResourceVerdict:
  decide_resource.fields(profile_url, asset_id, declaration_tx, params_version, instruction_bytes, limit,
    bytes_eq(profile_url, profile_url_209()),
    U32.is_eq(params_version, 1),
    bytes_not_empty(declaration_tx),
    bytes_not_empty(asset_id),
    le_nat(instruction_bytes, limit))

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

def decide_resource.go(+profile_url: +List<U32>, +asset_id: +List<U32>, +declaration_tx: +List<U32>, +params_version: U32, +instruction_bytes: Nat) -> ResourceVerdict:
  decide_resource.limit(profile_url, asset_id, declaration_tx, params_version, instruction_bytes, instruction_limit_for.p(profile_url))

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

def decide_resource.checked(+profile_url: +List<U32>, +asset_id: +List<U32>, +declaration_tx: +List<U32>, +params_version: U32, +instruction_bytes: Nat, checked: Bool) -> ResourceVerdict:
  match checked:
    case False{}:
      ResourceMalformed{"invalid bytes"}
    case True{}:
      decide_resource.go(profile_url, asset_id, declaration_tx, params_version, instruction_bytes)

def decide_resource(+decl: ResourceDeclaration) -> ResourceVerdict:
  match decl:
    case ResourceDeclaration{profile_url, asset_id, declaration_tx, params_version, instruction_bytes}:
      decide_resource.checked(profile_url, asset_id, declaration_tx, params_version, instruction_bytes, Common.bytes_ok(profile_url) && Common.bytes_ok(asset_id) && Common.bytes_ok(declaration_tx))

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
