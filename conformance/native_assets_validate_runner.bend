import Base
import ../pkgs/primitives/u64.bend as U64
import ../pkgs/script/interpreter.bend as Engine
import ../pkgs/merkle/spv_package.bend as SpvPkg
import ../pkgs/protocols/native_assets.bend as NA
import ../pkgs/protocols/native_assets_validate.bend as NV

def nibble_hex(n: U32) -> String:
  match n:
    case 0: "0"
    case 1: "1"
    case 2: "2"
    case 3: "3"
    case 4: "4"
    case 5: "5"
    case 6: "6"
    case 7: "7"
    case 8: "8"
    case 9: "9"
    case 10: "a"
    case 11: "b"
    case 12: "c"
    case 13: "d"
    case 14: "e"
    case _: "f"

def byte_hex(+b: U32) -> String:
  String.concat([nibble_hex(U32.and(U32.shrn(b, 4n), 15)), nibble_hex(U32.and(b, 15))])

def bytes_hex(bs: +List<U32>) -> String:
  match bs:
    case Nil{}:
      ""
    case +h <> t:
      String.concat([byte_hex(h), bytes_hex(t)])

def bool_str(b: Bool) -> String:
  match b:
    case True{}: "true"
    case False{}: "false"

def class_str(c: NA.Class) -> String:
  match c:
    case NA.Bnt{}: "bnt"
    case NA.Ipt{}: "ipt"

def join_classes(cs: +List<NA.Class>) -> String:
  match cs:
    case Nil{}: ""
    case Con{c, Nil{}}: class_str(c)
    case Con{c, rest}: String.concat([class_str(c), ",", join_classes(rest)])

def join_strs(xs: +List<String>) -> String:
  match xs:
    case Nil{}: ""
    case Con{s, Nil{}}: s
    case Con{s, rest}: String.concat([s, ",", join_strs(rest)])

def nat_small_str(n: Nat) -> String:
  match n:
    case 0n: "0"
    case 1n: "1"
    case 2n: "2"
    case 3n: "3"
    case 4n: "4"
    case 5n: "5"
    case _: "many"

def u32_hex8(+v: U32) -> String:
  String.concat([
    nibble_hex(U32.and(U32.shrn(v, 28n), 15)),
    nibble_hex(U32.and(U32.shrn(v, 24n), 15)),
    nibble_hex(U32.and(U32.shrn(v, 20n), 15)),
    nibble_hex(U32.and(U32.shrn(v, 16n), 15)),
    nibble_hex(U32.and(U32.shrn(v, 12n), 15)),
    nibble_hex(U32.and(U32.shrn(v, 8n), 15)),
    nibble_hex(U32.and(U32.shrn(v, 4n), 15)),
    nibble_hex(U32.and(v, 15))
  ])

def u64_hex(v: U64.U64) -> String:
  match v:
    case U64.U64{lo, hi}:
      String.concat([u32_hex8(hi), u32_hex8(lo)])

def fmt_err(e: NV.NativeValidError) -> String:
  String.concat(["err:", NV.error_str(e)])

def default_spv_policy() -> SpvPkg.PackagePolicy:
  SpvPkg.PackagePolicy{
    Engine.Policy{False{}, True{}, True{}, True{}},
    256n,
    SpvPkg.UnspecifiedFinality{},
    U64.U64{0, 0},
    True{},
    True{}
  }

def class_of(tag: U32) -> NA.Class:
  match tag:
    case 0: NA.Bnt{}
    case _: NA.Ipt{}

def bool_of(tag: U32) -> Bool:
  match tag:
    case 0: False{}
    case _: True{}

def maybe_u64(has: U32, lo: U32, hi: U32) -> Maybe<&2, U64.U64>:
  match has:
    case 0: None{}
    case _: Some{U64.U64{lo, hi}}

def join_u32s(xs: +List<U32>) -> String:
  match xs:
    case Nil{}: ""
    case Con{v, Nil{}}: u32_hex8(v)
    case Con{v, rest}: String.concat([u32_hex8(v), ",", join_u32s(rest)])

def fixture_capabilities.fmt(c: NV.CapabilityProfile) -> String:
  match c:
    case NV.CapabilityProfile{vers, classes, modes, stmt_ver, skip}:
      String.concat([
        "v=", join_u32s(vers),
        "|classes=", join_classes(classes),
        "|modes=", join_strs(modes),
        "|stmt=", bytes_hex(NV.string_utf8_bytes(stmt_ver)),
        "|skip=", bool_str(skip)
      ])

def fixture_capabilities() -> String:
  fixture_capabilities.fmt(NV.supported_capabilities())

def fmt_transfer(r: Result<&2, &2, NV.NativeValidError, NV.ValidatedNativeTransfer>) -> String:
  match r:
    case Fail{e}:
      fmt_err(e)
    case Done{NV.ValidatedNativeTransfer{NA.AssetId{aid}, cls, sub_txid, hops, total, mode}}:
      String.concat(["ok:", class_str(cls), ":", bytes_hex(aid), ":", bytes_hex(sub_txid), ":", nat_small_str(hops), ":", u64_hex(total), ":", mode])

def fixture_bnt_walk(+deploy_ef: +List<U32>, +deploy_vout: U32, +ver: U32, +cls_tag: U32, +iss_id: +List<U32>,
    +is_item_tag: U32, +has_auth_tag: U32, +has_max_tag: U32, +max_lo: U32, +max_hi: U32,
    +max_hops: U32, +package_txs_ef: +List<+List<U32>>) -> String:
  fmt_transfer(NV.validate_bnt_proof_package(
    deploy_ef, deploy_vout,
    NV.DeployPolicy{ver, class_of(cls_tag), iss_id, bool_of(is_item_tag), bool_of(has_auth_tag), maybe_u64(has_max_tag, max_lo, max_hi), None{}},
    package_txs_ef, default_spv_policy(), U32.to_nat(max_hops)
  ))

def fixture_ipt_transfer(+deploy_ef: +List<U32>, +deploy_vout: U32, +ver: U32, +cls_tag: U32, +iss_id: +List<U32>,
    +is_item_tag: U32, +has_auth_tag: U32, +has_max_tag: U32, +max_lo: U32, +max_hi: U32,
    +transfer_ef: +List<U32>) -> String:
  fmt_transfer(NV.validate_ipt_transfer(
    deploy_ef, deploy_vout,
    NV.DeployPolicy{ver, class_of(cls_tag), iss_id, bool_of(is_item_tag), bool_of(has_auth_tag), maybe_u64(has_max_tag, max_lo, max_hi), None{}},
    transfer_ef, default_spv_policy()
  ))

def fmt_decision(r: Result<&2, &2, NV.NativeValidError, NV.VerifiedIptDecision>) -> String:
  match r:
    case Fail{e}:
      fmt_err(e)
    case Done{NV.VerifiedIptDecision{kind, NA.AssetId{aid}, req, reason, dkey}}:
      String.concat(["ok:", kind, ":", bytes_hex(aid), ":", req, ":", reason, ":", bytes_hex(dkey)])

def fixture_ipt_decision(+trusted: +List<+List<U32>>, +iss_id: +List<U32>, +kind: String,
    +asset_hex: String, +req_hex: String, +reason: String, +sig_der: +List<U32>) -> String:
  fmt_decision(NV.verify_ipt_decision(trusted, iss_id, kind, asset_hex, req_hex, reason, sig_der))

def fmt_terms(r: Result<&2, &2, NV.NativeValidError, NV.VerifiedIptTerms>) -> String:
  match r:
    case Fail{e}:
      fmt_err(e)
    case Done{NV.VerifiedIptTerms{NA.AssetId{aid}, fee, _, vu, dkey}}:
      String.concat(["ok:", bytes_hex(aid), ":", fee, ":", vu, ":", bytes_hex(dkey)])

def fixture_ipt_terms(+trusted: +List<+List<U32>>, +iss_id: +List<U32>, +asset_hex: String,
    +fee_str: String, +fee_script: +List<U32>, +valid_until_str: String, +sig_der: +List<U32>) -> String:
  fmt_terms(NV.verify_ipt_terms(trusted, iss_id, asset_hex, fee_str, fee_script, valid_until_str, sig_der))

def fmt_unit(r: Result<&2, &2, NV.NativeValidError, Unit>) -> String:
  match r:
    case Fail{e}:
      fmt_err(e)
    case Done{_}:
      "ok"

def fixture_ipt_linkage(+identity_sec: +List<U32>, +offset32: +List<U32>, +holder_sec: +List<U32>) -> String:
  fmt_unit(NV.verify_ipt_recipient_linkage(identity_sec, offset32, holder_sec))

def fmt_step(r: Result<&2, &2, NV.NativeValidError, NV.VerifiedStepCommitment>) -> String:
  match r:
    case Fail{e}:
      fmt_err(e)
    case Done{NV.VerifiedStepCommitment{pt, _, txid, NA.ClaimAsset{NA.AssetId{aid}, _, _, _, _, _}, _, can_skip}}:
      String.concat(["ok:", pt, ":", bytes_hex(txid), ":", bytes_hex(aid), ":skip=", bool_str(can_skip)])

def fixture_step_commitment(+proof_type: String, +env_bytes: +List<U32>, +vk_digest: +List<U32>,
    +expected_txid: +List<U32>, +expected_aid: +List<U32>) -> String:
  fmt_step(NV.verify_step_proof_commitment(proof_type, env_bytes, vk_digest, expected_txid, expected_aid))

def fixture_step_walk_skip(+proof_type: String, +env_bytes: +List<U32>, +vk_digest: +List<U32>,
    +expected_txid: +List<U32>, +expected_aid: +List<U32>) -> String:
  fmt_unit(NV.request_step_proof_walk_skip(proof_type, env_bytes, vk_digest, expected_txid, expected_aid))
