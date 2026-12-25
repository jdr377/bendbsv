# ==============================================================================
# Vault records for backup, home, account and device sessions
# (BRC-154, BRC-188, BRC-208, BRC-249, BRC-250)
# bsv-plan-cat-vaults
#
# WHAT THIS MODULE IS
#   The contract boundary for the vault-record family: the BRC-154 backup
#   service /info record and lifecycle decisions; the BRC-188 account
#   descriptor script and field signature; the
#   BRC-249 signed holder record and release-request/accept checks; the
#   BRC-250 host manifest, identifier and device-authority signatures; BRC-208 derivation
#   and reserved-name handling. Pure typed records + validators + closed
#   discriminant decisions.
#
# WHAT THIS MODULE IS NOT
#   No live credentials, no remote storage, no device enrollment, no HTTP,
#   no messagebox routing or history storage. The BRC-249 checks verify
#   account-root signatures. Key custody and timestamps come from the host.
#   Parsing a record never proves authentication.
# ==============================================================================

import Base
import ../primitives/u64.bend as U64
import ../primitives/hash.bend as Hash
import ../crypto/ecdsa_limb.bend as Ecdsa
import ../crypto/brc43_contract.bend as Brc43
import ../script/binary.bend as ScriptBin
import ../script/templates_extra.bend as TemplatesExtra
import ./common.bend as Common
import ./overlay_sessions.bend as Sessions
import ./recovery.bend as Recovery

type BackupLifecycleStatus is Data:
  StatusActive{}
  StatusSunset{}
  StatusRetired{}

type BackupInfoDecision is Data:
  BackupInfoOk{}
  BackupInfoName{}
  BackupInfoRole{}
  BackupInfoAuthMethods{}
  BackupInfoLifecycle{}

type BackupLifecycleDecision is Data:
  LifecycleAllowed{}
  LifecycleRefused{}

type ManifestDecision is Data:
  ManifestOk{}
  ManifestVersion{}
  ManifestAttester{}
  ManifestMailbox{}
  ManifestCircuits{}
  ManifestGoogle{}

type DescriptorLayout is Data:
  LegacyBare{}
  LegacyProfiles{}
  V3Bare{}
  V3Profiles{}

type HolderDecision is Data:
  HolderOk{}
  HolderV{}
  HolderAccount{}
  HolderDevice{}
  HolderSeq{}
  HolderSig{}

type ReleaseDecision is Data:
  ReleaseOk{}
  ReleaseV{}
  ReleaseDevice{}
  ReleaseIdentity{}
  ReleaseNonce{}
  ReleaseAt{}
  ReleaseSig{}
  ReleaseSeq{}

type VaultStorageAvailability is Data:
  VaultStorageUnavailable{}
  VaultStorageAvailable{}

# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------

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

def le_nat(a: Nat, b: Nat) -> Bool:
  match a:
    case 0n:
      True{}
    case 1n+p:
      match b:
        case 0n:
          False{}
        case 1n+q:
          le_nat(p, q)

def ge_nat(a: Nat, b: Nat) -> Bool:
  le_nat(b, a)

def string_nonempty(+s: String) -> Bool:
  match s:
    case SNil{}:
      False{}
    case _:
      True{}

def string_len(+s: String) -> Nat:
  match s:
    case SNil{}:
      0n
    case SCon{_, rest}:
      Nat.add(1n, string_len(rest))

def s_eq(+a: String, +b: String) -> Bool:
  match a:
    case SNil{}:
      match b:
        case SNil{}:
          True{}
        case _:
          False{}
    case SCon{Chr{x}, ra}:
      match b:
        case SNil{}:
          False{}
        case SCon{Chr{y}, rb}:
          andb(U32.is_eq(x, y), s_eq(ra, rb))

def hex_digit_ok(+c: U32) -> Bool:
  or_bool(or_bool(andb(U32.is_ge(c, 48), U32.is_le(c, 57)), andb(U32.is_ge(c, 65), U32.is_le(c, 70))), andb(U32.is_ge(c, 97), U32.is_le(c, 102)))

def hex_all(+s: String) -> Bool:
  match s:
    case SNil{}:
      True{}
    case SCon{Chr{c}, rest}:
      andb(hex_digit_ok(c), hex_all(rest))

def is_zero_n(n: Nat) -> Bool:
  match n:
    case 0n:
      True{}
    case _:
      False{}

def hex_len_ok(+s: String, n: Nat) -> Bool:
  match s:
    case SNil{}:
      is_zero_n(n)
    case SCon{_, rest}:
      match n:
        case 0n:
          False{}
        case 1n+p:
          hex_len_ok(rest, p)

# --------------------------------------------------------------------------
# BRC-154: backup service /info record and lifecycle decisions
# --------------------------------------------------------------------------

type BackupInfo is Data:
  BackupInfo{name: String, role: String, auth_methods: Nat, lifecycle: BackupLifecycleStatus, retire_at_present: Bool}

def enroll_decision(b: Bool) -> BackupLifecycleDecision:
  match b:
    case True{}:
      LifecycleAllowed{}
    case False{}:
      LifecycleRefused{}

def lifecycle_allows_enroll(+s: BackupLifecycleStatus) -> Bool:
  match s:
    case StatusActive{}:
      True{}
    case _:
      False{}

def lifecycle_allows_retrieve(+s: BackupLifecycleStatus) -> Bool:
  match s:
    case StatusActive{}:
      True{}
    case StatusSunset{}:
      True{}
    case StatusRetired{}:
      False{}

def lifecycle_decision(+s: BackupLifecycleStatus, want_enroll: Bool) -> BackupLifecycleDecision:
  match want_enroll:
    case True{}:
      enroll_decision(lifecycle_allows_enroll(s))
    case False{}:
      enroll_decision(lifecycle_allows_retrieve(s))

def backup_info_lifecycle(ok: Bool) -> BackupInfoDecision:
  match ok:
    case True{}:
      BackupInfoOk{}
    case False{}:
      BackupInfoLifecycle{}

def retire_ok(+lifecycle: BackupLifecycleStatus, retire_at_present: Bool) -> Bool:
  match lifecycle:
    case StatusSunset{}:
      retire_at_present
    case _:
      True{}

def backup_info_auth(ok: Bool, +lifecycle: BackupLifecycleStatus, retire_at_present: Bool) -> BackupInfoDecision:
  match ok:
    case True{}:
      backup_info_lifecycle(retire_ok(lifecycle, retire_at_present))
    case False{}:
      BackupInfoAuthMethods{}

def backup_info_role(ok: Bool, auth_methods: Nat, +lifecycle: BackupLifecycleStatus, retire_at_present: Bool) -> BackupInfoDecision:
  match ok:
    case True{}:
      backup_info_auth(ge_nat(auth_methods, 1n), lifecycle, retire_at_present)
    case False{}:
      BackupInfoRole{}

def backup_info_name(ok: Bool, +role: String, auth_methods: Nat, +lifecycle: BackupLifecycleStatus, retire_at_present: Bool) -> BackupInfoDecision:
  match ok:
    case True{}:
      backup_info_role(s_eq(role, "backup-service"), auth_methods, lifecycle, retire_at_present)
    case False{}:
      BackupInfoName{}

def backup_info_check(+r: BackupInfo) -> BackupInfoDecision:
  match r:
    case BackupInfo{name, role, auth_methods, lifecycle, retire_at_present}:
      backup_info_name(string_nonempty(name), role, auth_methods, lifecycle, retire_at_present)

def backup_info_decision_str(+d: BackupInfoDecision) -> String:
  match d:
    case BackupInfoOk{}:
      "valid"
    case BackupInfoName{}:
      "invalid:name"
    case BackupInfoRole{}:
      "invalid:role"
    case BackupInfoAuthMethods{}:
      "invalid:auth-methods"
    case BackupInfoLifecycle{}:
      "invalid:lifecycle"

# Retrieval request/result shapes (BRC-154 §share/retrieve).
type RetrieveResponse is Data:
  RetrieveResponse{share: String, enrolled_at: String}

def retrieve_response_ok(+r: RetrieveResponse) -> Bool:
  match r:
    case RetrieveResponse{share, enrolled_at}:
      andb(string_nonempty(share), string_nonempty(enrolled_at))

# BRC-154 end-to-end pure decisions (bsv-79e9.9):
#   - R007/R009: /info check honoring `role` as SHOULD (not hardened to MUST)
#     and rejecting services whose sole authMethods are root-derived circular keys.
#   - R008: lifecycle retrieve check honoring both `retired` and `now >= retireAt`.
#   - R004/R012: enroll check composing `lifecycle_allows_enroll` + `Recovery.decode_backup`.
#   - R002/R003: deposit plan check allowing empty lists, enforcing distinct origins,
#     at most 1 share per origin, and valid BRC-140 share payloads (never raw keys/mnemonics).
type Vault154Error is Data:
  VaultBadInfo{}
  VaultCircularAuth{}
  VaultLifecycleRefused{}
  VaultInvalidShare{}
  VaultDuplicateOrigin{}
  VaultShareOriginOverflow{}

def brc154_is_circular_auth_method(+m: String) -> Bool:
  or_bool(
    or_bool(s_eq(m, "brc140-sig"), or_bool(s_eq(m, "brc140-key"), s_eq(m, "brc140-signature"))),
    or_bool(s_eq(m, "root-sig"), or_bool(s_eq(m, "root-key"), s_eq(m, "root-signature"))))

def brc154_methods_nonempty(+ms: +List<String>) -> Bool:
  match ms:
    case Nil{}:
      True{}
    case +h <> t:
      andb(string_nonempty(h), brc154_methods_nonempty(t))

def brc154_has_usable_auth(+ms: +List<String>) -> Bool:
  match ms:
    case Nil{}:
      False{}
    case +h <> t:
      or_bool(Bool.not(brc154_is_circular_auth_method(h)), brc154_has_usable_auth(t))

def brc154_info_check.go(name_ok: Bool, list_nonempty: Bool, items_ok: Bool, usable: Bool) -> Result<&2, &2, Vault154Error, Unit>:
  match name_ok list_nonempty items_ok usable:
    case False{} _ _ _:
      Fail{VaultBadInfo{}}
    case True{} False{} _ _:
      Fail{VaultBadInfo{}}
    case True{} True{} False{} _:
      Fail{VaultBadInfo{}}
    case True{} True{} True{} False{}:
      Fail{VaultCircularAuth{}}
    case True{} True{} True{} True{}:
      Done{Unit{}}

def brc154_list_nonempty(+xs: +List<String>) -> Bool:
  match xs:
    case Nil{}: False{}
    case _ <> _: True{}

def brc154_info_check(+name: String, +auth_methods: +List<String>) -> Result<&2, &2, Vault154Error, Unit>:
  brc154_info_check.go(string_nonempty(name), brc154_list_nonempty(auth_methods), brc154_methods_nonempty(auth_methods), brc154_has_usable_auth(auth_methods))

def brc154_retire_not_passed(+retire_at: Maybe<&2, U64.U64>, +now: U64.U64) -> Bool:
  match retire_at:
    case None{}:
      True{}
    case Some{t}:
      Common.u64_lt(now, t)

def brc154_lifecycle_allows_retrieve_at(+s: BackupLifecycleStatus, +retire_at: Maybe<&2, U64.U64>, +now: U64.U64) -> Bool:
  match s:
    case StatusRetired{}:
      False{}
    case StatusActive{}:
      brc154_retire_not_passed(retire_at, now)
    case StatusSunset{}:
      brc154_retire_not_passed(retire_at, now)

def brc154_enroll_share_res(r: Result<&2, &2, Recovery.ShareError, Recovery.Backup140>) -> Result<&2, &2, Vault154Error, Unit>:
  match r:
    case Done{_}:
      Done{Unit{}}
    case Fail{_}:
      Fail{VaultInvalidShare{}}

def brc154_enroll_check.go(allowed: Bool, +share: String) -> Result<&2, &2, Vault154Error, Unit>:
  match allowed:
    case False{}:
      Fail{VaultLifecycleRefused{}}
    case True{}:
      brc154_enroll_share_res(Recovery.decode_backup(share))

def brc154_enroll_check(+s: BackupLifecycleStatus, +share: String) -> Result<&2, &2, Vault154Error, Unit>:
  brc154_enroll_check.go(lifecycle_allows_enroll(s), share)

def brc154_str_in(+x: String, +xs: +List<String>) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case +h <> t:
      or_bool(s_eq(x, h), brc154_str_in(x, t))

def brc154_origins_unique(+xs: +List<String>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case +h <> t:
      andb(string_nonempty(h), andb(Bool.not(brc154_str_in(h, t)), brc154_origins_unique(t)))

def brc154_share_decoded_ok(r: Result<&2, &2, Recovery.ShareError, Recovery.Backup140>) -> Bool:
  match r:
    case Done{_}:
      True{}
    case Fail{_}:
      False{}

def brc154_shares_valid(+xs: +List<String>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case +h <> t:
      andb(brc154_share_decoded_ok(Recovery.decode_backup(h)), brc154_shares_valid(t))

def brc154_deposit_plan.go(unique_ok: Bool, fits_ok: Bool, shares_ok: Bool) -> Result<&2, &2, Vault154Error, Unit>:
  match unique_ok fits_ok shares_ok:
    case False{} _ _:
      Fail{VaultDuplicateOrigin{}}
    case True{} False{} _:
      Fail{VaultShareOriginOverflow{}}
    case True{} True{} False{}:
      Fail{VaultInvalidShare{}}
    case True{} True{} True{}:
      Done{Unit{}}

def brc154_deposit_plan_ok(+origins: +List<String>, +shares: +List<String>) -> Result<&2, &2, Vault154Error, Unit>:
  +o_len = List.length(&2, String, origins)
  +s_len = List.length(&2, String, shares)
  brc154_deposit_plan.go(brc154_origins_unique(origins), le_nat(s_len, o_len), brc154_shares_valid(shares))

# --------------------------------------------------------------------------
# BRC-188: account descriptor layout, v3 marker position, core widths
# --------------------------------------------------------------------------

def descriptor_field_count(+layout: DescriptorLayout) -> U32:
  match layout:
    case LegacyBare{}:
      12
    case LegacyProfiles{}:
      13
    case V3Bare{}:
      15
    case V3Profiles{}:
      16

def descriptor_expected_marker_position(+layout: DescriptorLayout) -> Maybe<U32>:
  match layout:
    case LegacyBare{}:
      None{}
    case LegacyProfiles{}:
      None{}
    case V3Bare{}:
      Some{11}
    case V3Profiles{}:
      Some{12}

def marker_position_ok(+layout: DescriptorLayout, position: U32) -> Bool:
  match layout:
    case LegacyBare{}:
      False{}
    case LegacyProfiles{}:
      False{}
    case V3Bare{}:
      U32.is_eq(position, 11)
    case V3Profiles{}:
      U32.is_eq(position, 12)

def is_salt_field(+field_index: U32) -> Bool:
  or_bool(or_bool(U32.is_eq(field_index, 0), U32.is_eq(field_index, 6)), U32.is_eq(field_index, 7))

def salt_width(ok: Bool, +width: U32) -> Bool:
  match ok:
    case True{}:
      U32.is_eq(width, 32)
    case False{}:
      U32.is_eq(width, 80)

def core_field_width_ok(+field_index: U32, +width: U32) -> Bool:
  andb(U32.is_lt(field_index, 11), salt_width(is_salt_field(field_index), width))

def profiles_envelope_ok(present: Bool, len: U32) -> Bool:
  match present:
    case True{}:
      U32.is_gt(len, 0)
    case False{}:
      True{}

type DescriptorEvidence is Data:
  DescriptorEvidence{layout: DescriptorLayout, locking_key: +List<U32>, fields: +List<+List<U32>>}

type DescriptorError is Data:
  DescriptorMalformed{}
  DescriptorUnsupported{}
  DescriptorResourceLimit{}
  DescriptorInvalidSignature{}

def descriptor_script_fits(+bytes: +List<U32>, +left: U32, room: Bool) -> Bool:
  match bytes room:
    case Nil{} _: True{}
    case _ <> _ False{}: False{}
    case _ <> rest True{}:
      descriptor_script_fits(rest, U32.sub(left, 1), U32.is_gt(left, 1))

def descriptor_drops(+ops: +List<ScriptBin.Instruction>, count: Nat) -> Bool:
  match ops count:
    case Nil{} 0n: True{}
    case [ScriptBin.ObjectCode{117, _, _}] 1n: True{}
    case ScriptBin.ObjectCode{109, _, _} <> rest 2n+left:
      descriptor_drops(rest, left)
    case _ _: False{}

def descriptor_core_width(salt: Bool) -> Nat:
  match salt:
    case True{}: 32n
    case False{}: 80n

def descriptor_core_ok(+fields: +List<+List<U32>>, +index: U32) -> Bool:
  match fields:
    case Nil{}: True{}
    case field <> rest:
      +width = descriptor_core_width(is_salt_field(index))
      Common.exactly_n(width, field) && descriptor_core_ok(rest, U32.add(index, 1))

def descriptor_kdf_uint(value: Maybe<&2, Sessions.PacketJson>, omitted: U32) -> U32:
  match value:
    case Some{Sessions.PacketInteger{Sessions.PacketJsonInteger{U64.U64{lo, 0}, False{}}}}: lo
    case None{}: omitted
    case _: 0

def descriptor_kdf_in_range(+value: U32, ceiling: U32) -> Bool:
  U32.is_gt(value, 0) && U32.is_le(value, ceiling)

def descriptor_kdf_numbers(argon: Bool, +iterations: U32, +memory: U32, +lanes: U32, +length: U32) -> Bool:
  match argon:
    case True{}:
      descriptor_kdf_in_range(iterations, 20) && descriptor_kdf_in_range(memory, 262144) &&
        descriptor_kdf_in_range(lanes, 16) && U32.is_ge(memory, U32.mul(lanes, 8)) && U32.is_eq(length, 32)
    case False{}:
      descriptor_kdf_in_range(iterations, 10000000) && U32.is_gt(memory, 0) &&
        U32.is_gt(lanes, 0) && descriptor_kdf_in_range(length, 64)

def descriptor_kdf_valid(ok: Bool, layout: DescriptorLayout) -> Result<&2, &2, DescriptorError, DescriptorLayout>:
  match ok:
    case True{}: Done{layout}
    case False{}: Fail{DescriptorUnsupported{}}

def descriptor_kdf_checks(+members: +List<Sessions.PacketMember>, +argon: Bool, layout: DescriptorLayout, +omitted: U32) -> Result<&2, &2, DescriptorError, DescriptorLayout>:
  +iterations = descriptor_kdf_uint(Sessions.packet_json_member(members, "iterations"), 0)
  +memory = descriptor_kdf_uint(Sessions.packet_json_member(members, "memoryKiB"), omitted)
  +lanes = descriptor_kdf_uint(Sessions.packet_json_member(members, "parallelism"), omitted)
  +length = descriptor_kdf_uint(Sessions.packet_json_member(members, "hashLength"), omitted)
  descriptor_kdf_valid(descriptor_kdf_numbers(argon, iterations, memory, lanes, length), layout)

def descriptor_kdf_parsed(parsed: Result<&2, &2, Sessions.PacketJsonError, +List<Sessions.PacketMember>>, argon: Bool, layout: DescriptorLayout) -> Result<&2, &2, DescriptorError, DescriptorLayout>:
  match parsed argon:
    case Done{members} True{}: descriptor_kdf_checks(members, True{}, layout, 0)
    case Done{members} False{}: descriptor_kdf_checks(members, False{}, layout, 1)
    case Fail{_} _: Fail{DescriptorMalformed{}}

def descriptor_kdf_bounded(fits: Bool, params: +List<U32>, argon: Bool, layout: DescriptorLayout) -> Result<&2, &2, DescriptorError, DescriptorLayout>:
  match fits:
    case True{}: descriptor_kdf_parsed(Sessions.packet_json_body_utf8(Sessions.PacketBrc211{}, Common.utf8_decode(params)), argon, layout)
    case False{}: Fail{DescriptorResourceLimit{}}

def descriptor_kdf_body(+params: +List<U32>, argon: Bool, layout: DescriptorLayout) -> Result<&2, &2, DescriptorError, DescriptorLayout>:
  descriptor_kdf_bounded(descriptor_script_fits(params, 1024, True{}), params, argon, layout)

def descriptor_kdf(+algorithm: +List<U32>, +params: +List<U32>, layout: DescriptorLayout) -> Result<&2, &2, DescriptorError, DescriptorLayout>:
  match algorithm:
    case [97, 114, 103, 111, 110, 50, 105, 100]:
      descriptor_kdf_body(params, True{}, layout)
    case [112, 98, 107, 100, 102, 50, 45, 115, 104, 97, 53, 49, 50]:
      descriptor_kdf_body(params, False{}, layout)
    case _: Fail{DescriptorUnsupported{}}

def descriptor_features(+extension: +List<+List<U32>>) -> Result<&2, &2, DescriptorError, DescriptorLayout>:
  match extension:
    case []: Done{LegacyBare{}}
    case [head <> tail]: Done{LegacyProfiles{}}
    case [[3], algorithm, params]:
      descriptor_kdf(algorithm, params, V3Bare{})
    case [head <> tail, [3], algorithm, params]:
      descriptor_kdf(algorithm, params, V3Profiles{})
    case _: Fail{DescriptorUnsupported{}}

def descriptor_finish(layout: Result<&2, &2, DescriptorError, DescriptorLayout>, +key: +List<U32>, +fields: +List<+List<U32>>) -> Result<&2, &2, DescriptorError, DescriptorEvidence>:
  match layout:
    case Done{kind}: Done{DescriptorEvidence{kind, key, fields}}
    case Fail{error}: Fail{error}

def descriptor_signature(result: Result<&2, &2, Common.Diagnostic, Bool>, +key: +List<U32>, +fields: +List<+List<U32>>) -> Result<&2, &2, DescriptorError, DescriptorEvidence>:
  match result:
    case Done{True{}}:
      descriptor_finish(descriptor_features(List.drop(&2, +List<U32>, fields, 11n)), key, fields)
    case _: Fail{DescriptorInvalidSignature{}}

def descriptor_fold_fields(+fields: +List<+List<U32>>, +rev: +List<U32>) -> +List<U32>:
  match fields:
    case Nil{}: List.reverse(&2, U32, rev)
    case head <> rest: descriptor_fold_fields(rest, List.reverse.go(&2, U32, head, rev))

def descriptor_check_budget(fits: Bool, +key: +List<U32>, +fields: +List<+List<U32>>, +sig: +List<U32>) -> Result<&2, &2, DescriptorError, DescriptorEvidence>:
  match fits:
    case False{}: Fail{DescriptorResourceLimit{}}
    case True{}:
      descriptor_signature(Common.verify_der_ecdsa(Hash.sha256(descriptor_fold_fields(fields, [])), sig, key, False{}), key, fields)

def descriptor_check_fields(ok: Bool, +key: +List<U32>, +fields: +List<+List<U32>>, +sig: +List<U32>, +with_sig: +List<+List<U32>>) -> Result<&2, &2, DescriptorError, DescriptorEvidence>:
  match ok:
    case False{}: Fail{DescriptorMalformed{}}
    case True{}:
      +bytes = descriptor_fold_fields(with_sig, [])
      descriptor_check_budget(descriptor_script_fits(bytes, 16777216, True{}), key, fields, sig)

def descriptor_count_ok(+n: Nat) -> Bool:
  Nat.is_eq(n, 12n) || Nat.is_eq(n, 13n) || Nat.is_eq(n, 15n) || Nat.is_eq(n, 16n)

def descriptor_split_signature(+split: +List<+List<U32>>, +key: +List<U32>, +ops: +List<ScriptBin.Instruction>) -> Result<&2, &2, DescriptorError, DescriptorEvidence>:
  match split:
    case +sig <> +rev:
      +fields = List.reverse(&2, +List<U32>, rev)
      +core = List.take(&2, +List<U32>, fields, 11n)
      +n = List.length(&2, +List<U32>, split)
      descriptor_check_fields(descriptor_count_ok(n) && descriptor_drops(ops, n) && descriptor_core_ok(core, 0), key, fields, sig, split)
    case Nil{}: Fail{DescriptorMalformed{}}

def descriptor_script_fields(split: Maybe<&2, TemplatesExtra.FieldSplit>, +key: +List<U32>) -> Result<&2, &2, DescriptorError, DescriptorEvidence>:
  match split:
    case Some{TemplatesExtra.FieldSplit{fields, ops}}:
      descriptor_split_signature(List.reverse(&2, +List<U32>, fields), key, ops)
    case None{}: Fail{DescriptorMalformed{}}

def descriptor_script_key(valid: Bool, +ops: +List<ScriptBin.Instruction>, +key: +List<U32>) -> Result<&2, &2, DescriptorError, DescriptorEvidence>:
  match valid:
    case True{}: descriptor_script_fields(TemplatesExtra.collect_pushdrop_fields(ops, []), key)
    case False{}: Fail{DescriptorMalformed{}}

def descriptor_script_parsed(parsed: Result<&2, &2, ScriptBin.ScriptError, ScriptBin.Script>) -> Result<&2, &2, DescriptorError, DescriptorEvidence>:
  match parsed:
    case Done{ScriptBin.Script{ScriptBin.Push{ScriptBin.DirectPush{}, +key, _, False{}} <> ScriptBin.ObjectCode{172, _, _} <> ops}}:
      descriptor_script_key(Common.sec_compressed_ok(key), ops, key)
    case _: Fail{DescriptorMalformed{}}

def descriptor_script_size(fits: Bool, +script: +List<U32>) -> Result<&2, &2, DescriptorError, DescriptorEvidence>:
  match fits:
    case True{}: descriptor_script_parsed(ScriptBin.parse_script_strict(script))
    case False{}: Fail{DescriptorResourceLimit{}}

# The aggregate budget includes the signature. The raw bound also allows
# up to 123 bytes for the fixed lock, 16 push prefixes and the drop sequence.
def verify_account_descriptor(+script: +List<U32>) -> Result<&2, &2, DescriptorError, DescriptorEvidence>:
  descriptor_script_size(descriptor_script_fits(script, 16777339, True{}), script)


# --------------------------------------------------------------------------
# BRC-208: derivation handling, reserved name refusal
# --------------------------------------------------------------------------

type DerivationKind is Data:
  DerivationProfile{}
  DerivationSelfChild{}

def reserved_request_refused(+protocol: String) -> Bool:
  s_eq(protocol, "account")

def self_linkage_refused(+method: String, counterparty_is_self: Bool) -> Bool:
  match method:
    case "revealCounterpartyKeyLinkage":
      counterparty_is_self
    case "revealSpecificKeyLinkage":
      counterparty_is_self
    case _:
      False{}

# --------------------------------------------------------------------------
# BRC-249: holder record, release request/accept messages
# --------------------------------------------------------------------------

type HolderState is Data:
  HolderHeld{}
  HolderReleased{}

type HolderRecord is Data:
  HolderRecord{v: U64.U64, identity_key: String, device_id: String, state: HolderState, seq: U64.U64, at: U64.U64, signature: String}

type ReleaseRequest is Data:
  ReleaseRequest{v: U64.U64, identity_key: String, device_id: String, seq: U64.U64, nonce_hex: String, at: U64.U64, signature: String}

type ReleaseAccept is Data:
  ReleaseAccept{v: U64.U64, identity_key: String, device_id: String, nonce_hex: String, at: U64.U64, signature: String}

def seq_ok(+seq: U64.U64) -> Bool:
  Bool.not(U64.is_zero(seq)) && Common.u64_le(seq, U64.U64{4294967295, 2097151})

def identity_tail(+s: String) -> Bool:
  hex_len_ok(s, 64n) && hex_all(s)

def identity_key_ok(+s: String) -> Bool:
  match s:
    case SCon{Chr{48}, SCon{Chr{50}, rest}}:
      identity_tail(rest)
    case SCon{Chr{48}, SCon{Chr{51}, rest}}:
      identity_tail(rest)
    case _:
      False{}

def lower_hex(+s: String) -> Bool:
  match s:
    case SNil{}:
      True{}
    case SCon{Chr{c}, rest}:
      ((U32.is_ge(c, 48) && U32.is_le(c, 57)) || (U32.is_ge(c, 97) && U32.is_le(c, 102))) && lower_hex(rest)

def account_matches(+key: String, +expected: String) -> Bool:
  identity_key_ok(key) && lower_hex(key) && s_eq(key, expected)

def device_id_fits(+d: String, room: Nat) -> Bool:
  match d room:
    case SNil{} _:
      True{}
    case SCon{_, _} 0n:
      False{}
    case SCon{_, tail} 1n+left:
      device_id_fits(tail, left)

def device_id_ok(+d: String) -> Bool:
  string_nonempty(d) && device_id_fits(d, 128n)

def holder_state_text(+state: HolderState) -> String:
  match state:
    case HolderHeld{}:
      "held"
    case HolderReleased{}:
      "released"

def verify_compact_result(result: Result<&2, &2, Ecdsa.EcdsaLimbError, Bool>) -> Bool:
  match result:
    case Done{valid}:
      valid
    case Fail{_}:
      False{}

def compact_signature_check(pub: Result<&2, &2, Common.Diagnostic, +List<U32>>, sig: Result<&2, &2, Common.Diagnostic, +List<U32>>, message: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Bool:
  match pub sig message:
    case Done{key} Done{+compact} Done{bytes}:
      verify_compact_result(Ecdsa.ecdsa_verify(Hash.sha256(bytes), List.take(&2, U32, compact, 32n), List.drop(&2, U32, compact, 32n), key, False{}))
    case _ _ _:
      False{}

def signed_account_message.preflight(shape: Bool, +key: String, +signature: String, +preimage: String) -> Bool:
  match shape:
    case False{}:
      False{}
    case True{}:
      compact_signature_check(Common.hex_decode(key), Common.hex_decode(signature), Common.utf8_encode(Brc43.codepoints(preimage)))

def signed_account_message(+key: String, +signature: String, +preimage: String) -> Bool:
  signed_account_message.preflight(hex_len_ok(signature, 128n), key, signature, preimage)

def holder_signature_gate(authenticated: Bool) -> HolderDecision:
  match authenticated:
    case True{}:
      HolderOk{}
    case False{}:
      HolderSig{}

def holder_checked(version_ok: Bool, account_ok: Bool, device_ok: Bool, sequence_ok: Bool, +identity_key: String, +device_id: String, +state: HolderState, +seq: U64.U64, +at: U64.U64, +signature: String) -> HolderDecision:
  match version_ok account_ok device_ok sequence_ok:
    case False{} _ _ _:
      HolderV{}
    case True{} False{} _ _:
      HolderAccount{}
    case True{} True{} False{} _:
      HolderDevice{}
    case True{} True{} True{} False{}:
      HolderSeq{}
    case True{} True{} True{} True{}:
      +preimage = "account-holder\nv1\n" ++ identity_key ++ "\n" ++ device_id ++ "\n" ++ holder_state_text(state) ++ "\n" ++ Sessions.size_decimal(seq) ++ "\n" ++ Sessions.size_decimal(at)
      holder_signature_gate(signed_account_message(identity_key, signature, preimage))

def holder_record_check(+r: HolderRecord, +expected_account: String) -> HolderDecision:
  match r:
    case HolderRecord{v, identity_key, device_id, state, seq, at, signature}:
      holder_checked(Common.u64_eq(v, U64.U64{1, 0}), account_matches(identity_key, expected_account), device_id_ok(device_id), seq_ok(seq), identity_key, device_id, state, seq, at, signature)

def holder_decision_str(+d: HolderDecision) -> String:
  match d:
    case HolderOk{}:
      "valid"
    case HolderV{}:
      "invalid:v"
    case HolderAccount{}:
      "invalid:identity-key"
    case HolderDevice{}:
      "invalid:device-id"
    case HolderSeq{}:
      "invalid:seq"
    case HolderSig{}:
      "invalid:signature"

def nonce_ok(+n: String) -> Bool:
  hex_len_ok(n, 32n) && hex_all(n)

def release_fields(version_ok: Bool, account_ok: Bool, device_ok: Bool, valid_nonce: Bool) -> ReleaseDecision:
  match version_ok account_ok device_ok valid_nonce:
    case False{} _ _ _:
      ReleaseV{}
    case True{} False{} _ _:
      ReleaseIdentity{}
    case True{} True{} False{} _:
      ReleaseDevice{}
    case True{} True{} True{} False{}:
      ReleaseNonce{}
    case True{} True{} True{} True{}:
      ReleaseOk{}

def request_age_check(diff: Result<&2, &2, U64.AmountError, U64.U64>) -> Bool:
  match diff:
    case Fail{_}:
      False{}
    case Done{delta}:
      Common.u64_le(delta, U64.U64{600000, 0})

def request_timestamp_ok(order: Cmp, +at: U64.U64, +now: U64.U64) -> Bool:
  match order:
    case LT{}:
      request_age_check(U64.sub(now, at))
    case _:
      request_age_check(U64.sub(at, now))

def release_auth(authenticated: Bool) -> ReleaseDecision:
  match authenticated:
    case True{}:
      ReleaseOk{}
    case False{}:
      ReleaseSig{}

def release_request_context(sequence_ok: Bool, fresh: Bool, +identity_key: String, +device_id: String, +seq: U64.U64, +nonce_hex: String, +at: U64.U64, +signature: String) -> ReleaseDecision:
  match sequence_ok fresh:
    case False{} _:
      ReleaseSeq{}
    case True{} False{}:
      ReleaseAt{}
    case True{} True{}:
      +preimage = "account-release-request\nv1\n" ++ identity_key ++ "\n" ++ device_id ++ "\n" ++ Sessions.size_decimal(seq) ++ "\n" ++ nonce_hex ++ "\n" ++ Sessions.size_decimal(at)
      release_auth(signed_account_message(identity_key, signature, preimage))

def release_request_fields(checked: ReleaseDecision, +r: ReleaseRequest, +held_seq: U64.U64, +now: U64.U64) -> ReleaseDecision:
  match checked:
    case ReleaseOk{}:
      match r:
        case ReleaseRequest{_, identity_key, device_id, seq, nonce_hex, at, signature}:
          release_request_context(seq_ok(seq) && Common.u64_eq(seq, held_seq), request_timestamp_ok(U64.cmp_u64(at, now), at, now), identity_key, device_id, seq, nonce_hex, at, signature)
    case _:
      checked

def release_request_check(+r: ReleaseRequest, +expected_account: String, +held_seq: U64.U64, +now: U64.U64) -> ReleaseDecision:
  match r:
    case ReleaseRequest{v, identity_key, device_id, _, nonce_hex, _, _}:
      release_request_fields(release_fields(Common.u64_eq(v, U64.U64{1, 0}), account_matches(identity_key, expected_account), device_id_ok(device_id), nonce_ok(nonce_hex)), r, held_seq, now)

def release_accept_fields(checked: ReleaseDecision, +r: ReleaseAccept) -> ReleaseDecision:
  match checked:
    case ReleaseOk{}:
      match r:
        case ReleaseAccept{_, identity_key, device_id, nonce_hex, at, signature}:
          +preimage = "account-release-accept\nv1\n" ++ identity_key ++ "\n" ++ device_id ++ "\n" ++ nonce_hex ++ "\n" ++ Sessions.size_decimal(at)
          release_auth(signed_account_message(identity_key, signature, preimage))
    case _:
      checked

def release_accept_check(+r: ReleaseAccept, +expected_account: String, +expected_nonce: String) -> ReleaseDecision:
  match r:
    case ReleaseAccept{v, identity_key, device_id, nonce_hex, _, _}:
      release_accept_fields(release_fields(Common.u64_eq(v, U64.U64{1, 0}), account_matches(identity_key, expected_account), device_id_ok(device_id), nonce_ok(nonce_hex) && s_eq(nonce_hex, expected_nonce)), r)

def release_decision_str(+d: ReleaseDecision) -> String:
  match d:
    case ReleaseOk{}:
      "valid"
    case ReleaseV{}:
      "invalid:v"
    case ReleaseDevice{}:
      "invalid:device-id"
    case ReleaseIdentity{}:
      "invalid:identity-key"
    case ReleaseNonce{}:
      "invalid:nonce"
    case ReleaseAt{}:
      "invalid:at"
    case ReleaseSig{}:
      "invalid:signature"
    case ReleaseSeq{}:
      "invalid:seq"

# --------------------------------------------------------------------------
# BRC-250: host manifest for device login and recovery
# --------------------------------------------------------------------------

type DeviceLoginManifest is Data:
  DeviceLoginManifest{v: U64.U64, attester_key: String, mailbox_local_part: String, mailbox_domain: String, google_clients: Nat, email_zk_id: String, email_zk_url: String, oauth_zk_id: String, oauth_zk_url: String}

def manifest_v_ok(+v: U64.U64) -> Bool:
  match v:
    case U64.U64{l, h}:
      andb(U32.is_eq(l, 1), U32.is_eq(h, 0))

def manifest_circuits_gate(ok: Bool) -> ManifestDecision:
  match ok:
    case True{}:
      ManifestOk{}
    case False{}:
      ManifestCircuits{}

def manifest_google_gate(ok: Bool, +email_zk_id: String, +email_zk_url: String, +oauth_zk_id: String, +oauth_zk_url: String) -> ManifestDecision:
  match ok:
    case True{}:
      manifest_circuits_gate(andb(andb(string_nonempty(email_zk_id), string_nonempty(email_zk_url)), andb(string_nonempty(oauth_zk_id), string_nonempty(oauth_zk_url))))
    case False{}:
      ManifestGoogle{}

def manifest_mailbox_gate(ok: Bool, google_clients: Nat, +email_zk_id: String, +email_zk_url: String, +oauth_zk_id: String, +oauth_zk_url: String) -> ManifestDecision:
  match ok:
    case True{}:
      manifest_google_gate(ge_nat(google_clients, 1n), email_zk_id, email_zk_url, oauth_zk_id, oauth_zk_url)
    case False{}:
      ManifestMailbox{}

def manifest_attester_gate(ok: Bool, +mailbox_local_part: String, +mailbox_domain: String, google_clients: Nat, +email_zk_id: String, +email_zk_url: String, +oauth_zk_id: String, +oauth_zk_url: String) -> ManifestDecision:
  match ok:
    case True{}:
      manifest_mailbox_gate(andb(string_nonempty(mailbox_local_part), string_nonempty(mailbox_domain)), google_clients, email_zk_id, email_zk_url, oauth_zk_id, oauth_zk_url)
    case False{}:
      ManifestAttester{}

def manifest_v_gate(ok: Bool, +attester_key: String, +mailbox_local_part: String, +mailbox_domain: String, google_clients: Nat, +email_zk_id: String, +email_zk_url: String, +oauth_zk_id: String, +oauth_zk_url: String) -> ManifestDecision:
  match ok:
    case True{}:
      manifest_attester_gate(identity_key_ok(attester_key), mailbox_local_part, mailbox_domain, google_clients, email_zk_id, email_zk_url, oauth_zk_id, oauth_zk_url)
    case False{}:
      ManifestVersion{}

def manifest_check(+r: DeviceLoginManifest) -> ManifestDecision:
  match r:
    case DeviceLoginManifest{v, attester_key, mailbox_local_part, mailbox_domain, google_clients, email_zk_id, email_zk_url, oauth_zk_id, oauth_zk_url}:
      manifest_v_gate(manifest_v_ok(v), attester_key, mailbox_local_part, mailbox_domain, google_clients, email_zk_id, email_zk_url, oauth_zk_id, oauth_zk_url)

def manifest_decision_str(+d: ManifestDecision) -> String:
  match d:
    case ManifestOk{}:
      "valid"
    case ManifestVersion{}:
      "invalid:v"
    case ManifestAttester{}:
      "invalid:attester-key"
    case ManifestMailbox{}:
      "invalid:mailbox"
    case ManifestCircuits{}:
      "invalid:circuits"
    case ManifestGoogle{}:
      "invalid:google-clients"

type LoginPurpose is Data:
  LoginForDevice{}
  LoginForEnrollment{}

type LoginIdentifier is Data:
  LoginIdentifier{version: U64.U64, purpose: LoginPurpose, account: String, login_key: String,
    commitment: String, context: String, refusal: String, issued: U64.U64, expires: U64.U64,
    nonce: String, signature: String}

type LoginIdentifierTrust is Data:
  LoginIdentifierTrust{attester: String, purpose: LoginPurpose, account: String, login_key: String,
    commitment: String, now: U64.U64}

type DevicePresenceState is Data:
  DeviceActive{}
  DeviceSignedOut{}

type DeviceLoginStatement is Data:
  LoginPresence{device: String, label: String, state: DevicePresenceState, at: U64.U64}
  LoginPending{at: U64.U64}
  LoginRefusal{binding: String}
  LoginSent{binding: String}
  LoginReenrollment{binding: String}
  LoginRestore{at: U64.U64}
  LoginRestored{binding: String}

type DeviceLoginSignatureError is Data:
  DeviceLoginMalformed{}
  DeviceLoginTimeRejected{}
  DeviceLoginBindingRejected{}
  DeviceLoginSignatureRejected{}

def login_purpose_text(purpose: LoginPurpose) -> String:
  match purpose:
    case LoginForDevice{}: "login"
    case LoginForEnrollment{}: "enroll"

def login_line_ok(text: String) -> Bool:
  match text:
    case SNil{}: True{}
    case SCon{Chr{10}, _}: False{}
    case SCon{Chr{13}, _}: False{}
    case SCon{_, rest}: login_line_ok(rest)

def login_context_size(encoded: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Bool:
  match encoded:
    case Done{bytes}: descriptor_script_fits(bytes, 200, True{})
    case Fail{_}: False{}

def login_url64(base64: String, acc: String) -> String:
  match base64:
    case SNil{}: acc
    case SCon{Chr{61}, _}: acc
    case SCon{Chr{43}, rest}: login_url64(rest, acc ++ "-")
    case SCon{Chr{47}, rest}: login_url64(rest, acc ++ "_")
    case SCon{head, rest}: login_url64(rest, acc ++ SCon{head, SNil{}})

def login_sha_binding(encoded: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Result<&2, &2, DeviceLoginSignatureError, String>:
  match encoded:
    case Fail{_}: Fail{DeviceLoginMalformed{}}
    case Done{bytes}: Done{login_url64(Common.b64_encode(Hash.sha256(bytes)), "")}

def login_time_delta(delta: Result<&2, &2, U64.AmountError, U64.U64>, maximum: U32) -> Bool:
  match delta:
    case Done{diff}: Common.u64_le(diff, U64.U64{maximum, 0})
    case Fail{_}: False{}

def login_clock_ok(order: Cmp, +at: U64.U64, +now: U64.U64) -> Bool:
  match order:
    case LT{}: login_time_delta(U64.sub(now, at), 300)
    case _: login_time_delta(U64.sub(at, now), 300)

def login_require(ok: Bool, error: DeviceLoginSignatureError) -> Result<&2, &2, DeviceLoginSignatureError, Unit>:
  match ok:
    case True{}: Done{Unit{}}
    case False{}: Fail{error}

def login_identifiers_match(+record: LoginIdentifier, +trust: LoginIdentifierTrust) -> Result<&2, &2, DeviceLoginSignatureError, String>:
  match record trust:
    case LoginIdentifier{version, purpose, +account, +login_key, +commitment, +context, +refusal, +issued, +expires, +nonce, signature} LoginIdentifierTrust{+attester, expected_purpose, expected_account, expected_key, expected_commitment, now}:
      do Result<&2, &2, DeviceLoginSignatureError, String>:
        +purpose_text : String = login_purpose_text(purpose)
        _ : Unit <- login_require(manifest_v_ok(version) && identity_tail(account) && identity_tail(commitment) && identity_tail(refusal) && nonce_ok(nonce) && identity_key_ok(login_key), DeviceLoginMalformed{})
        _ : Unit <- login_require(login_line_ok(context) && login_context_size(Common.utf8_encode(Brc43.codepoints(context))), DeviceLoginMalformed{})
        _ : Unit <- login_require(s_eq(purpose_text, login_purpose_text(expected_purpose)) && s_eq(account, expected_account) && s_eq(login_key, expected_key) && s_eq(commitment, expected_commitment), DeviceLoginBindingRejected{})
        _ : Unit <- login_require(login_time_delta(U64.sub(expires, issued), 900) && Common.u64_lt(now, expires), DeviceLoginTimeRejected{})
        +preimage : String = "brc250-identifier\nv1\n" ++ purpose_text ++ "\n" ++ account ++ "\n" ++ login_key ++ "\n" ++ commitment ++ "\n" ++ context ++ "\n" ++ refusal ++ "\n" ++ Sessions.size_decimal(issued) ++ "\n" ++ Sessions.size_decimal(expires) ++ "\n" ++ nonce
        _ : Unit <- login_require(identity_key_ok(attester) && signed_account_message(attester, signature, preimage), DeviceLoginSignatureRejected{})
        login_sha_binding(Common.utf8_encode(Brc43.codepoints(preimage)))

# Returns the authenticated unpadded base64url binding. The caller verifies
# the separate zero-knowledge proof against this binding and its pinned circuit.
def verify_login_identifier(+record: LoginIdentifier, +trust: LoginIdentifierTrust) -> Result<&2, &2, DeviceLoginSignatureError, String>:
  login_identifiers_match(record, trust)

def login_presence_text(state: DevicePresenceState) -> String:
  match state:
    case DeviceActive{}: "active"
    case DeviceSignedOut{}: "signedOut"

def login_timed_preimage(prefix: String, +at: U64.U64, +now: U64.U64) -> Result<&2, &2, DeviceLoginSignatureError, String>:
  do Result<&2, &2, DeviceLoginSignatureError, String>:
    _ : Unit <- login_require(login_clock_ok(U64.cmp_u64(at, now), at, now), DeviceLoginTimeRejected{})
    return (prefix ++ Sessions.size_decimal(at))

def login_bound_preimage(prefix: String, +binding: String, expected: String) -> Result<&2, &2, DeviceLoginSignatureError, String>:
  do Result<&2, &2, DeviceLoginSignatureError, String>:
    _ : Unit <- login_require(string_nonempty(binding) && login_line_ok(binding) && s_eq(binding, expected), DeviceLoginBindingRejected{})
    return (prefix ++ binding)

def login_statement_preimage(+statement: DeviceLoginStatement, +expected_binding: String, +now: U64.U64) -> Result<&2, &2, DeviceLoginSignatureError, String>:
  match statement:
    case LoginPresence{+device, label, state, at}:
      do Result<&2, &2, DeviceLoginSignatureError, String>:
        _ : Unit <- login_require(device_id_ok(device) && hex_all(device), DeviceLoginMalformed{})
        login_timed_preimage("brc250-presence\n" ++ device ++ "\n" ++ label ++ "\n" ++ login_presence_text(state) ++ "\n", at, now)
    case LoginPending{at}: login_timed_preimage("brc250-pending\n", at, now)
    case LoginRestore{at}: login_timed_preimage("brc250-restore\n", at, now)
    case LoginRefusal{binding}: login_bound_preimage("brc250-refuse\n", binding, expected_binding)
    case LoginSent{binding}: login_bound_preimage("brc250-sent\n", binding, expected_binding)
    case LoginReenrollment{binding}: login_bound_preimage("brc250-reenroll\n", binding, expected_binding)
    case LoginRestored{binding}: login_bound_preimage("brc250-restored\n", binding, expected_binding)

# The account's current device authority is a trusted input. For re-enrollment
# it is the enrolled authority, never the replacement key.
def verify_device_login_statement(+statement: DeviceLoginStatement, +authority: String, +expected_binding: String, +now: U64.U64, +signature: String) -> Result<&2, &2, DeviceLoginSignatureError, Unit>:
  do Result<&2, &2, DeviceLoginSignatureError, Unit>:
    preimage : String <- login_statement_preimage(statement, expected_binding, now)
    login_require(identity_key_ok(authority) && signed_account_message(authority, signature, preimage), DeviceLoginSignatureRejected{})


# --------------------------------------------------------------------------
# Ports: externally performed operations are typed unavailable results.
# --------------------------------------------------------------------------

def vault_storage_str(+p: VaultStorageAvailability) -> String:
  match p:
    case VaultStorageUnavailable{}:
      "unavailable"
    case VaultStorageAvailable{}:
      "available"
