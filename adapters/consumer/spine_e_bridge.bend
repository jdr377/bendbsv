import Base
import ../../pkgs/primitives/u64.bend as U64
import ../../pkgs/crypto/aes_gcm.bend as Aes
import ../../pkgs/protocols/common.bend as Common
import ../../pkgs/protocols/vaults.bend as Vaults
import ../../pkgs/protocols/outpoint_metadata.bend as OutpointMeta
import ../../pkgs/protocols/brc38_document.bend as Brc38Doc
import ../../pkgs/protocols/graph_sync.bend as GraphSync
import ../../pkgs/merkle/spv.bend as Spv
import ../../pkgs/merkle/spv_package.bend as Package
import ../../cli/verify_core.bend as Verify

# Spine E Consumer Bridge (OP_VAULT154 = 78, OP_WALLET_DATA = 79, OP_GASP76 = 80)
# Covers BRC-154, BRC-38, BRC-39, BRC-40, and BRC-76.

def app(a: +List<U32>, b: +List<U32>) -> +List<U32>:
  List.reverse.go(&2, U32, List.reverse(&2, U32, a), b)

def u32_le(+v: U32) -> +List<U32>:
  [U32.and(v, 255), U32.and(U32.shrn(v, 8n), 255), U32.and(U32.shrn(v, 16n), 255), U32.and(U32.shrn(v, 24n), 255)]

def read_u32_le(+bs: +List<U32>) -> Maybe<U32>:
  match bs:
    case [b0, b1, b2, b3]:
      Some{U64.reasm_word(b0, b1, b2, b3)}
    case _:
      None{}

def cps_to_str(+cps: +List<U32>) -> String:
  match cps:
    case Nil{}: SNil{}
    case c <> t: SCon{Chr{c}, cps_to_str(t)}

def str_to_cps(+s: String) -> +List<U32>:
  match s:
    case SNil{}: Nil{}
    case SCon{Chr{c}, t}: Con{c, str_to_cps(t)}

def decode_utf8_res(r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Maybe<&2, String>:
  match r:
    case Done{cps}: Some{cps_to_str(cps)}
    case Fail{_}: None{}

def decode_utf8_str(+bs: +List<U32>) -> Maybe<&2, String>:
  decode_utf8_res(Common.utf8_decode(bs))

def encode_utf8_ok(res: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> +List<U32>:
  match res:
    case Done{bs}: 0 <> bs
    case Fail{_}: [29]

def encode_utf8_str(+s: String) -> +List<U32>:
  encode_utf8_ok(Common.utf8_encode(str_to_cps(s)))

def decode_strings.step(cur: Maybe<&2, String>, +tail: Maybe<&2, +List<String>>) -> Maybe<&2, +List<String>>:
  match cur tail:
    case Some{s} Some{ts}: Some{Con{s, ts}}
    case _ _: None{}

def decode_strings(+xs: +List<+List<U32>>) -> Maybe<&2, +List<String>>:
  match xs:
    case Nil{}: Some{Nil{}}
    case h <> t: decode_strings.step(decode_utf8_str(h), decode_strings(t))

type FieldSplit is Data:
  FieldSplit{left: +List<+List<U32>>, right: +List<+List<U32>>}

def split_fields(n: Nat, +xs: +List<+List<U32>>, +acc: +List<+List<U32>>) -> Maybe<&2, FieldSplit>:
  match n xs:
    case 0n rest: Some{FieldSplit{List.reverse(&2, +List<U32>, acc), rest}}
    case 1n+k h <> t: split_fields(k, t, Con{h, acc})
    case 1n+_ Nil{}: None{}

# ==============================================================================
# OP_VAULT154 = 78 (BRC-154)
# ==============================================================================

def parse_lifecycle.go(b0: Bool, b1: Bool, b2: Bool) -> Maybe<Vaults.BackupLifecycleStatus>:
  match b0 b1 b2:
    case True{} _ _: Some{Vaults.StatusActive{}}
    case False{} True{} _: Some{Vaults.StatusSunset{}}
    case False{} False{} True{}: Some{Vaults.StatusRetired{}}
    case False{} False{} False{}: None{}

def parse_lifecycle(+b: U32) -> Maybe<Vaults.BackupLifecycleStatus>:
  parse_lifecycle.go(U32.is_eq(b, 0), U32.is_eq(b, 1), U32.is_eq(b, 2))

def vault154_res(r: Result<&2, &2, Vaults.Vault154Error, Unit>) -> +List<U32>:
  match r:
    case Done{_}: [0]
    case Fail{Vaults.VaultCircularAuth{}}: [37]
    case Fail{Vaults.VaultLifecycleRefused{}}: [37]
    case Fail{Vaults.VaultDuplicateOrigin{}}: [37]
    case Fail{Vaults.VaultShareOriginOverflow{}}: [37]
    case Fail{_}: [29]

def op_vault154_info(name_opt: Maybe<&2, String>, methods_opt: Maybe<&2, +List<String>>) -> +List<U32>:
  match name_opt methods_opt:
    case Some{name} Some{methods}: vault154_res(Vaults.brc154_info_check(name, methods))
    case _ _: [29]

def op_vault154_enroll(lc_opt: Maybe<Vaults.BackupLifecycleStatus>, share_opt: Maybe<&2, String>) -> +List<U32>:
  match lc_opt share_opt:
    case Some{lc} Some{share}: vault154_res(Vaults.brc154_enroll_check(lc, share))
    case _ _: [29]

def op_vault154_ret_bool(ok: Bool) -> +List<U32>:
  match ok:
    case True{}: [0, 1]
    case False{}: [37]

def op_vault154_retrieve(lc_opt: Maybe<Vaults.BackupLifecycleStatus>, has_ret: Bool, ret_opt: Maybe<U64.U64>, now_opt: Maybe<U64.U64>) -> +List<U32>:
  match lc_opt has_ret ret_opt now_opt:
    case Some{lc} False{} _ Some{now}:
      op_vault154_ret_bool(Vaults.brc154_lifecycle_allows_retrieve_at(lc, None{}, now))
    case Some{lc} True{} Some{ret} Some{now}:
      op_vault154_ret_bool(Vaults.brc154_lifecycle_allows_retrieve_at(lc, Some{ret}, now))
    case _ _ _ _: [1]

def op_vault154_plan_strs(os_opt: Maybe<&2, +List<String>>, ss_opt: Maybe<&2, +List<String>>) -> +List<U32>:
  match os_opt ss_opt:
    case Some{os} Some{ss}: vault154_res(Vaults.brc154_deposit_plan_ok(os, ss))
    case _ _: [29]

def op_vault154_plan(sp: Maybe<&2, FieldSplit>) -> +List<U32>:
  match sp:
    case None{}: [1]
    case Some{FieldSplit{os, ss}}: op_vault154_plan_strs(decode_strings(os), decode_strings(ss))

def op_vault154_sub0(rest: +List<+List<U32>>) -> +List<U32>:
  match rest:
    case name <> methods: op_vault154_info(decode_utf8_str(name), decode_strings(methods))
    case _: [1]

def op_vault154_sub1(rest: +List<+List<U32>>) -> +List<U32>:
  match rest:
    case [lc] <> share <> Nil{}: op_vault154_enroll(parse_lifecycle(lc), decode_utf8_str(share))
    case _: [1]

def op_vault154_sub2(rest: +List<+List<U32>>) -> +List<U32>:
  match rest:
    case [lc, has_ret] <> ret_b <> now_b <> Nil{}:
      op_vault154_retrieve(parse_lifecycle(lc), U32.is_eq(has_ret, 1), U64.from_le_bytes(ret_b), U64.from_le_bytes(now_b))
    case _: [1]

def op_vault154_sub3(rest: +List<+List<U32>>) -> +List<U32>:
  match rest:
    case [count_b] <> tail: op_vault154_plan(split_fields(U32.to_nat(count_b), tail, Nil{}))
    case _: [1]

def op_vault154_dispatch(b0: Bool, b1: Bool, b2: Bool, b3: Bool, rest: +List<+List<U32>>) -> +List<U32>:
  match b0 b1 b2 b3:
    case True{} _ _ _: op_vault154_sub0(rest)
    case False{} True{} _ _: op_vault154_sub1(rest)
    case False{} False{} True{} _: op_vault154_sub2(rest)
    case False{} False{} False{} True{}: op_vault154_sub3(rest)
    case _ _ _ _: [1]

def op_vault154(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [+sub] <> rest:
      op_vault154_dispatch(U32.is_eq(sub, 0), U32.is_eq(sub, 1), U32.is_eq(sub, 2), U32.is_eq(sub, 3), rest)
    case _: [1]

# ==============================================================================
# OP_WALLET_DATA = 79 (BRC-38, BRC-39, BRC-40)
# ==============================================================================

def br38_unit_res(r: Result<&2, &2, Brc38Doc.Br38Error, Unit>) -> +List<U32>:
  match r:
    case Done{_}: [0]
    case Fail{_}: [29]

def br38_str_res(r: Result<&2, &2, Brc38Doc.Br38Error, String>) -> +List<U32>:
  match r:
    case Done{s}: encode_utf8_str(s)
    case Fail{_}: [29]

def br38_select_uid(bytes: +List<U32>, neg: Bool, mag_opt: Maybe<U64.U64>) -> +List<U32>:
  match mag_opt:
    case None{}: [1]
    case Some{mag}: br38_str_res(Brc38Doc.select_export_from_source_bytes(bytes, neg, mag))

def om_err_code(e: OutpointMeta.OutpointMetaError) -> U32:
  match e:
    case OutpointMeta.Argon2ParamsOutOfBounds{}: 17
    case OutpointMeta.IdMapConflict{}: 35
    case _: 29

def gcm_err_code(ge: Aes.GcmError) -> U32:
  match ge:
    case Aes.AuthenticationFailed{}: 25
    case Aes.BadKeyLength{}: 24
    case _: 29

def brc39_open_err_code(e: OutpointMeta.EnvelopeOpenError) -> U32:
  match e:
    case OutpointMeta.InvalidEnvelope{inner}: om_err_code(inner)
    case OutpointMeta.EnvelopeCryptoFailure{ge}: gcm_err_code(ge)

def brc39_parse_res(r: Result<&2, &2, OutpointMeta.OutpointMetaError, OutpointMeta.EnvelopeHeader>) -> +List<U32>:
  match r:
    case Fail{e}: [om_err_code(e)]
    case Done{OutpointMeta.EnvelopeHeader{ver, inner, kdf, slen, nlen, iters, mem, par, hlen, salt, nonce, _}}:
      app([0, ver, inner, kdf, slen, nlen, par, hlen], app(app(u32_le(iters), u32_le(mem)), app(salt, nonce)))

def brc39_bytes_res(r: Result<&2, &2, OutpointMeta.EnvelopeOpenError, +List<U32>>) -> +List<U32>:
  match r:
    case Fail{e}: [brc39_open_err_code(e)]
    case Done{bs}: 0 <> bs

def brc39_doc_res(r: Result<&2, &2, Brc38Doc.Br38ImportError, +List<U32>>) -> +List<U32>:
  match r:
    case Fail{Brc38Doc.ImportEnvelope{e}}: [brc39_open_err_code(e)]
    case Fail{Brc38Doc.ImportDocument{_}}: [29]
    case Done{bs}: 0 <> bs

def op_brc39_seal.go(validate: Bool, pt: +List<U32>, key: +List<U32>, salt: +List<U32>, nonce: +List<U32>, iters: U32, mem: U32, par: U32) -> +List<U32>:
  match validate:
    case True{}: brc39_doc_res(Brc38Doc.seal_brc38_document(pt, key, salt, nonce, iters, mem, par))
    case False{}: brc39_bytes_res(OutpointMeta.seal_envelope(pt, key, salt, nonce, iters, mem, par))

def op_brc39_seal(pt: +List<U32>, key: +List<U32>, salt: +List<U32>, nonce: +List<U32>, params: +List<U32>) -> +List<U32>:
  match params:
    case [i0, i1, i2, i3, m0, m1, m2, m3, par, validate_flag]:
      op_brc39_seal.go(U32.is_eq(validate_flag, 1), pt, key, salt, nonce, U64.reasm_word(i0, i1, i2, i3), U64.reasm_word(m0, m1, m2, m3), par)
    case _: [1]

def op_brc39_open.go(validate: Bool, env: +List<U32>, key: +List<U32>) -> +List<U32>:
  match validate:
    case True{}: brc39_doc_res(Brc38Doc.open_brc38_document(env, key))
    case False{}: brc39_bytes_res(OutpointMeta.open_envelope(env, key))

def op_brc39_open(env: +List<U32>, key: +List<U32>, validate_flag: U32) -> +List<U32>:
  op_brc39_open.go(U32.is_eq(validate_flag, 1), env, key)

def brc40_make_offsets(+names: +List<String>) -> +List<OutpointMeta.SyncOffset>:
  match names:
    case Nil{}: Nil{}
    case h <> t: Con{OutpointMeta.SyncOffset{h, 0}, brc40_make_offsets(t)}

def op_brc40_offsets_res(r: Result<&2, &2, OutpointMeta.OutpointMetaError, Unit>) -> +List<U32>:
  match r:
    case Done{_}: [0]
    case Fail{e}: [om_err_code(e)]

def op_brc40_offsets(names_opt: Maybe<&2, +List<String>>) -> +List<U32>:
  match names_opt:
    case None{}: [29]
    case Some{names}: op_brc40_offsets_res(OutpointMeta.validate_offsets(brc40_make_offsets(names)))

def unpack_counts12.go(rem: Nat, +bs: +List<U32>, +acc: +List<U32>) -> Maybe<&2, +List<U32>>:
  match rem bs:
    case 0n Nil{}: Some{List.reverse(&2, U32, acc)}
    case 1n+k b0 <> b1 <> b2 <> b3 <> rest:
      unpack_counts12.go(k, rest, Con{U64.reasm_word(b0, b1, b2, b3), acc})
    case _ _: None{}

def unpack_bool_byte(is0: Bool, is1: Bool) -> Maybe<Bool>:
  match is0 is1:
    case True{} _: Some{False{}}
    case False{} True{}: Some{True{}}
    case False{} False{}: None{}

def unpack_bools12.step(cur: Maybe<Bool>, +rest: Maybe<&2, +List<Bool>>) -> Maybe<&2, +List<Bool>>:
  match cur rest:
    case Some{b} Some{bs}: Some{Con{b, bs}}
    case _ _: None{}

def unpack_bools12(rem: Nat, +bs: +List<U32>) -> Maybe<&2, +List<Bool>>:
  match rem bs:
    case 0n Nil{}: Some{Nil{}}
    case 1n+k +b <> rest:
      unpack_bools12.step(unpack_bool_byte(U32.is_eq(b, 0), U32.is_eq(b, 1)), unpack_bools12(k, rest))
    case _ _: None{}

def pack_counts(+cs: +List<U32>) -> +List<U32>:
  match cs:
    case Nil{}: Nil{}
    case h <> t: app(u32_le(h), pack_counts(t))

def wrap_some_str(ms: Maybe<&2, String>) -> Maybe<&2, Maybe<&2, String>>:
  match ms:
    case None{}: None{}
    case Some{s}: Some{Some{s}}

def decode_opt_str(+bs: +List<U32>) -> Maybe<&2, Maybe<&2, String>>:
  match bs:
    case Nil{}: Some{None{}}
    case _: wrap_some_str(decode_utf8_str(bs))

def encode_utf8_raw(r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> +List<U32>:
  match r:
    case Done{bs}: bs
    case Fail{_}: Nil{}

def encode_opt_str(ms: Maybe<&2, String>) -> +List<U32>:
  match ms:
    case None{}: Nil{}
    case Some{s}: encode_utf8_raw(Common.utf8_encode(str_to_cps(s)))

def bool_byte(b: Bool) -> U32:
  match b:
    case True{}: 1
    case False{}: 0

def brc40_adv_finish(complete: Bool, adv: Result<&2, &2, OutpointMeta.OutpointMetaError, OutpointMeta.SyncCursor>) -> +List<U32>:
  match adv:
    case Fail{e}: [om_err_code(e)]
    case Done{OutpointMeta.SyncCursor{new_since, new_counts}}:
      0 <> bool_byte(complete) <> app(pack_counts(new_counts), encode_opt_str(new_since))

def brc40_adv_step(cur_r: Result<&2, &2, OutpointMeta.OutpointMetaError, OutpointMeta.SyncCursor>, comp_r: Result<&2, &2, OutpointMeta.OutpointMetaError, Bool>, cmax: Maybe<&2, String>) -> +List<U32>:
  match cur_r comp_r:
    case Fail{e} _: [om_err_code(e)]
    case _ Fail{e}: [om_err_code(e)]
    case Done{cursor} Done{+complete}:
      brc40_adv_finish(complete, OutpointMeta.sync_cursor_advance(cursor, complete, cmax))

def op_brc40_advance(since_o: Maybe<&2, Maybe<&2, String>>, counts_o: Maybe<&2, +List<U32>>, states_o: Maybe<&2, +List<Bool>>, cmax_o: Maybe<&2, Maybe<&2, String>>) -> +List<U32>:
  match since_o counts_o states_o cmax_o:
    case Some{since} Some{counts} Some{states} Some{cmax}:
      brc40_adv_step(OutpointMeta.sync_cursor(since, counts), OutpointMeta.sync_cycle_complete(states), cmax)
    case _ _ _ _: [1]

def op_brc40_idmap_res(r: Result<&2, &2, OutpointMeta.OutpointMetaError, OutpointMeta.IdMapEntry>) -> +List<U32>:
  match r:
    case Fail{e}: [om_err_code(e)]
    case Done{OutpointMeta.IdMapEntry{p, l}}: 0 <> app(U64.to_le_bytes(p), U64.to_le_bytes(l))

def op_brc40_idmap(has_ex: Bool, ex_opt: Maybe<U64.U64>, pid_opt: Maybe<U64.U64>, lid_opt: Maybe<U64.U64>) -> +List<U32>:
  match has_ex ex_opt pid_opt lid_opt:
    case False{} _ Some{+pid} Some{+lid}:
      op_brc40_idmap_res(OutpointMeta.id_map_advance(None{}, pid, lid))
    case True{} Some{+ex} Some{+pid} Some{+lid}:
      op_brc40_idmap_res(OutpointMeta.id_map_advance(Some{OutpointMeta.IdMapEntry{pid, ex}}, pid, lid))
    case _ _ _ _: [1]

def op_wd_sub0(rest: +List<+List<U32>>) -> +List<U32>:
  match rest:
    case doc <> Nil{}: br38_unit_res(Brc38Doc.validate_document(doc))
    case _: [1]

def op_wd_sub1(rest: +List<+List<U32>>) -> +List<U32>:
  match rest:
    case doc <> Nil{}: br38_str_res(Brc38Doc.canonical_document(doc))
    case _: [1]

def op_wd_sub2(rest: +List<+List<U32>>) -> +List<U32>:
  match rest:
    case doc <> Nil{}: br38_str_res(Brc38Doc.validated_canonical_document(doc))
    case _: [1]

def op_wd_sub3(rest: +List<+List<U32>>) -> +List<U32>:
  match rest:
    case src <> [uid_neg] <> uid_mag <> Nil{}: br38_select_uid(src, U32.is_eq(uid_neg, 1), U64.from_le_bytes(uid_mag))
    case _: [1]

def op_wd_sub4(rest: +List<+List<U32>>) -> +List<U32>:
  match rest:
    case env <> Nil{}: brc39_parse_res(OutpointMeta.parse_envelope(env))
    case _: [1]

def op_wd_sub5(rest: +List<+List<U32>>) -> +List<U32>:
  match rest:
    case pt <> key <> salt <> nonce <> params <> Nil{}: op_brc39_seal(pt, key, salt, nonce, params)
    case _: [1]

def op_wd_sub6(rest: +List<+List<U32>>) -> +List<U32>:
  match rest:
    case env <> key <> [vflag] <> Nil{}: op_brc39_open(env, key, vflag)
    case _: [1]

def op_wd_sub8(rest: +List<+List<U32>>) -> +List<U32>:
  match rest:
    case since_b <> counts_b <> states_b <> cmax_b <> Nil{}:
      op_brc40_advance(decode_opt_str(since_b), unpack_counts12.go(12n, counts_b, Nil{}), unpack_bools12(12n, states_b), decode_opt_str(cmax_b))
    case _: [1]

def op_wd_sub9(rest: +List<+List<U32>>) -> +List<U32>:
  match rest:
    case [has_ex] <> ex_b <> pid_b <> lid_b <> Nil{}:
      op_brc40_idmap(U32.is_eq(has_ex, 1), U64.from_le_bytes(ex_b), U64.from_le_bytes(pid_b), U64.from_le_bytes(lid_b))
    case _: [1]

def op_wallet_data_hi(b5: Bool, b6: Bool, b7: Bool, b8: Bool, b9: Bool, rest: +List<+List<U32>>) -> +List<U32>:
  match b5 b6 b7 b8 b9:
    case True{} _ _ _ _: op_wd_sub5(rest)
    case False{} True{} _ _ _: op_wd_sub6(rest)
    case False{} False{} True{} _ _: op_brc40_offsets(decode_strings(rest))
    case False{} False{} False{} True{} _: op_wd_sub8(rest)
    case False{} False{} False{} False{} True{}: op_wd_sub9(rest)
    case _ _ _ _ _: [1]

def op_wallet_data_lo(+sub: U32, b0: Bool, b1: Bool, b2: Bool, b3: Bool, b4: Bool, rest: +List<+List<U32>>) -> +List<U32>:
  match b0 b1 b2 b3 b4:
    case True{} _ _ _ _: op_wd_sub0(rest)
    case False{} True{} _ _ _: op_wd_sub1(rest)
    case False{} False{} True{} _ _: op_wd_sub2(rest)
    case False{} False{} False{} True{} _: op_wd_sub3(rest)
    case False{} False{} False{} False{} True{}: op_wd_sub4(rest)
    case _ _ _ _ _:
      op_wallet_data_hi(U32.is_eq(sub, 5), U32.is_eq(sub, 6), U32.is_eq(sub, 7), U32.is_eq(sub, 8), U32.is_eq(sub, 9), rest)

def op_wallet_data(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [+sub] <> rest:
      op_wallet_data_lo(sub, U32.is_eq(sub, 0), U32.is_eq(sub, 1), U32.is_eq(sub, 2), U32.is_eq(sub, 3), U32.is_eq(sub, 4), rest)
    case _: [1]

# ==============================================================================
# OP_GASP76 = 80 (BRC-76 GASP)
# ==============================================================================

def gasp_take(n: Nat, +xs: +List<U32>) -> +List<U32>:
  match n xs:
    case 0n _: Nil{}
    case 1n+k h <> t: h <> gasp_take(k, t)
    case _ Nil{}: Nil{}

def gasp_drop(n: Nat, +xs: +List<U32>) -> +List<U32>:
  match n xs:
    case 0n rest: rest
    case 1n+k _ <> t: gasp_drop(k, t)
    case _ Nil{}: Nil{}

def gasp_unpack_one(vout_o: Maybe<U32>, mh_ok: Bool, txid: +List<U32>, mhash: +List<U32>, rest: Maybe<&2, +List<GraphSync.InvSpentInput>>) -> Maybe<&2, +List<GraphSync.InvSpentInput>>:
  match vout_o mh_ok rest:
    case Some{vout} True{} Some{ts}:
      Some{Con{GraphSync.InvSpentInput{GraphSync.InvOutpoint{txid, vout}, mhash}, ts}}
    case _ _ _: None{}

def gasp_unpack_spent(fuel: Nat, +bs: +List<U32>) -> Maybe<&2, +List<GraphSync.InvSpentInput>>:
  match fuel bs:
    case _ Nil{}: Some{Nil{}}
    case 0n _: None{}
    case 1n+left _:
      +txid = gasp_take(32n, bs)
      +after32 = gasp_drop(32n, bs)
      +vout_b = gasp_take(4n, after32)
      +after36 = gasp_drop(4n, after32)
      +mhash = gasp_take(32n, after36)
      +tail = gasp_drop(32n, after36)
      gasp_unpack_one(read_u32_le(vout_b), Common.exactly_n(32n, mhash), txid, mhash, gasp_unpack_spent(left, tail))

def gasp_opt_bytes(+bs: +List<U32>) -> Maybe<&2, +List<U32>>:
  match bs:
    case Nil{}: None{}
    case _: Some{bs}

def gasp_parse_proof.go(b0: Bool, b1: Bool, b2: Bool, +bs: +List<U32>) -> Maybe<&2, Maybe<&2, GraphSync.InvProof>>:
  match b0 b1 b2:
    case True{} _ _: Some{None{}}
    case False{} True{} _: Some{Some{GraphSync.MinedBump{bs}}}
    case False{} False{} True{}: Some{Some{GraphSync.AtomicAncestry{bs}}}
    case False{} False{} False{}: None{}

def gasp_parse_proof(+kind: U32, +bs: +List<U32>) -> Maybe<&2, Maybe<&2, GraphSync.InvProof>>:
  gasp_parse_proof.go(U32.is_eq(kind, 0), U32.is_eq(kind, 1), U32.is_eq(kind, 2), bs)

def gasp_bound_res(ok: Bool) -> +List<U32>:
  match ok:
    case True{}: [0]
    case False{}: [29]

def gasp_inv_finish(r: Result<&2, &2, GraphSync.InvError, GraphSync.InvOk>, raw_opt: Maybe<&2, +List<U32>>, spent: +List<GraphSync.InvSpentInput>) -> +List<U32>:
  match r raw_opt:
    case Fail{_} _: [29]
    case Done{_} None{}: [0]
    case Done{_} Some{raw}: gasp_bound_res(GraphSync.inv_inputs_bound(raw, spent))

def op_gasp_validate(txid: +List<U32>, vout_o: Maybe<U32>, raw: +List<U32>, proof_o: Maybe<&2, Maybe<&2, GraphSync.InvProof>>, meta: +List<U32>, spent_o: Maybe<&2, +List<GraphSync.InvSpentInput>>) -> +List<U32>:
  match vout_o proof_o spent_o:
    case Some{vout} Some{proof} Some{+spent}:
      +raw_opt = gasp_opt_bytes(raw)
      gasp_inv_finish(GraphSync.inv_ok(GraphSync.InvRecord{GraphSync.InvOutpoint{txid, vout}, raw_opt, proof, gasp_opt_bytes(meta), spent}), raw_opt, spent)
    case _ _ _: [29]

def gasp_decision_byte(d: GraphSync.SyncDecision) -> U32:
  match d:
    case GraphSync.NoAction{}: 0
    case GraphSync.RequestTransaction{}: 1
    case GraphSync.RequestMetadata{}: 2

def gasp_scan_out(o: GraphSync.ScanOutcome) -> +List<U32>:
  match o:
    case GraphSync.Accepted{}: [0, 1]
    case GraphSync.Rejected{}: [9]

def op_gasp_scan_view(txid: +List<U32>, vout: U32, raw: +List<U32>, proof: GraphSync.InvProof, view_o: Maybe<Spv.ChainView>, policy: Package.PackagePolicy) -> +List<U32>:
  match view_o:
    case None{}: [9]
    case Some{chain}:
      gasp_scan_out(GraphSync.scan_inv(GraphSync.InvOutpoint{txid, vout}, Some{raw}, Some{proof}, chain, policy))

def op_gasp_scan_meta(meta: +List<U32>, txid: +List<U32>, vout: U32, raw: +List<U32>, proof: GraphSync.InvProof, base_v: U64.U64, anchor_v: U64.U64, anchor_id: +List<U32>, min_fee: U64.U64, fh: U64.U64, fmtp: U64.U64, headers: +List<+List<U32>>) -> +List<U32>:
  match meta:
    case _ <> has_anchor <> has_finality <> flags <> budget_lo <> budget_hi <> Nil{}:
      budget = U32.to_nat(U64.reasm_word(budget_lo, budget_hi, 0, 0))
      policy = Verify.spv_spend_policy(flags, budget, min_fee, U32.is_eq(has_finality, 1), fh, fmtp)
      view = Verify.wrap_view(U32.is_eq(has_anchor, 1), base_v, anchor_v, anchor_id, headers)
      op_gasp_scan_view(txid, vout, raw, proof, view, policy)
    case _: [1]

def op_gasp_scan_fields(txid: +List<U32>, vout_o: Maybe<U32>, raw: +List<U32>, proof_o: Maybe<&2, Maybe<&2, GraphSync.InvProof>>, meta: +List<U32>, base_o: Maybe<U64.U64>, anchor_o: Maybe<U64.U64>, anchor_id: +List<U32>, fee_o: Maybe<U64.U64>, fh_o: Maybe<U64.U64>, fmtp_o: Maybe<U64.U64>, headers: +List<+List<U32>>) -> +List<U32>:
  match vout_o proof_o base_o anchor_o fee_o fh_o fmtp_o:
    case Some{vout} Some{Some{proof}} Some{base_v} Some{anchor_v} Some{min_fee} Some{fh} Some{fmtp}:
      op_gasp_scan_meta(meta, txid, vout, raw, proof, base_v, anchor_v, anchor_id, min_fee, fh, fmtp, headers)
    case _ _ _ _ _ _ _: [1]

def op_gasp76_sub0(rest: +List<+List<U32>>) -> +List<U32>:
  match rest:
    case txid <> vout_b <> raw <> [pkind] <> pbytes <> meta <> spent_b <> Nil{}:
      op_gasp_validate(txid, read_u32_le(vout_b), raw, gasp_parse_proof(pkind, pbytes), meta, gasp_unpack_spent(256n, spent_b))
    case _: [1]

def op_gasp76_sub1(rest: +List<+List<U32>>) -> +List<U32>:
  match rest:
    case [has_tx, meta_ok] <> Nil{}:
      [0, gasp_decision_byte(GraphSync.gasp_next_step(U32.is_eq(has_tx, 1), U32.is_eq(meta_ok, 1)))]
    case _: [1]

def op_gasp76_sub2(rest: +List<+List<U32>>) -> +List<U32>:
  match rest:
    case txid <> vout_b <> raw <> [pkind] <> pbytes <> meta <> base_b <> anchor_b <> anchor_id <> fee_b <> fh_b <> fmtp_b <> headers:
      op_gasp_scan_fields(txid, read_u32_le(vout_b), raw, gasp_parse_proof(pkind, pbytes), meta, U64.from_le_bytes(base_b), U64.from_le_bytes(anchor_b), anchor_id, U64.from_le_bytes(fee_b), U64.from_le_bytes(fh_b), U64.from_le_bytes(fmtp_b), headers)
    case _: [1]

def op_gasp76_dispatch(b0: Bool, b1: Bool, b2: Bool, rest: +List<+List<U32>>) -> +List<U32>:
  match b0 b1 b2:
    case True{} _ _: op_gasp76_sub0(rest)
    case False{} True{} _: op_gasp76_sub1(rest)
    case False{} False{} True{}: op_gasp76_sub2(rest)
    case _ _ _: [1]

def op_gasp76(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [+sub] <> rest:
      op_gasp76_dispatch(U32.is_eq(sub, 0), U32.is_eq(sub, 1), U32.is_eq(sub, 2), rest)
    case _: [1]
