import Base
import ../../pkgs/primitives/u64.bend as U64
import ../../pkgs/primitives/compactsize.bend as CompactSize
import ../../pkgs/protocols/common.bend as Common
import ../../pkgs/crypto/brc43_contract.bend as Brc43
import ../../pkgs/crypto/key_linkage.bend as KeyLink

# ==============================================================================
# BRC-69 / BRC-72 / BRC-94 / BRC-97 Key Linkage Bridge (OP_BRC69_LINKAGE = 76)
# Exposes pure-Bend specific & counterparty linkage provers, verifiers, and
# offset-to-child-pubkey derivation for C & JS consumers and BRC-100 wallets.
# ==============================================================================

def app(a: +List<U32>, b: +List<U32>) -> +List<U32>:
  List.append(&2, U32, a, b)

def varint_u32(+v: U32) -> +List<U32>:
  CompactSize.encode(U64.U64{v, 0})

def framed(+bs: +List<U32>) -> +List<U32>:
  app(varint_u32(U32.from_nat(List.length(&2, U32, bs))), bs)

def level_byte(lv: Brc43.SecurityLevel) -> U32:
  match lv:
    case Brc43.Level0{}: 0
    case Brc43.Level1{}: 1
    case Brc43.Level2{}: 2

def parse_level.go(b0: Bool, b1: Bool, b2: Bool) -> Maybe<Brc43.SecurityLevel>:
  match b0 b1 b2:
    case True{} _ _: Some{Brc43.Level0{}}
    case _ True{} _: Some{Brc43.Level1{}}
    case _ _ True{}: Some{Brc43.Level2{}}
    case _ _ _: None{}

def parse_level(+lv: U32) -> Maybe<Brc43.SecurityLevel>:
  parse_level.go(U32.is_eq(lv, 0), U32.is_eq(lv, 1), U32.is_eq(lv, 2))

def err_code(e: KeyLink.KeyLinkError) -> +List<U32>:
  match e:
    case KeyLink.SelfLinkage{}: [37]
    case KeyLink.BadContext{}: [37]
    case KeyLink.UnsupportedProofType{_}: [7]
    case KeyLink.DecryptionFailed{}: [24]
    case KeyLink.Equation1Failed{}: [24]
    case KeyLink.Equation2Failed{}: [24]
    case KeyLink.CryptoInternal{}: [25]
    case _: [29]

def str_to_utf8.go(s: String) -> +List<U32>:
  match s:
    case SNil{}: Nil{}
    case SCon{Chr{c}, rest}: Con{c, str_to_utf8.go(rest)}

def utf8_to_str.go(r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Maybe<&2, String>:
  match r:
    case Fail{_}: None{}
    case Done{cps}: Some{Brc43.from_points(cps)}

def utf8_to_str(bs: +List<U32>) -> Maybe<&2, String>:
  utf8_to_str.go(Common.utf8_decode(bs))

# --- Sub-op 0: revealSpecificKeyLinkage ---

def op_reveal_spec.res(+kid_bs: +List<U32>, r: Result<&2, &2, KeyLink.KeyLinkError, KeyLink.SpecificRevelation>) -> +List<U32>:
  match r:
    case Fail{e}: err_code(e)
    case Done{KeyLink.SpecificRevelation{prover, verifier, cp, lv, norm, _, enc_l, enc_p}}:
      0 <> app(prover, app(verifier, app(cp,
        level_byte(lv) <> app(framed(str_to_utf8.go(norm)),
          app(framed(kid_bs),
            app(framed(enc_l), app(framed(enc_p), [0])))))))

def op_reveal_spec.go(mlv: Maybe<Brc43.SecurityLevel>, mp: Maybe<&2, String>, mk: Maybe<&2, String>,
    +priv: +List<U32>, +cp: +List<U32>, +ver: +List<U32>, +kid_bs: +List<U32>, +iv_l: +List<U32>, +iv_p: +List<U32>) -> +List<U32>:
  match mlv mp mk:
    case Some{lv} Some{proto} Some{kid}:
      op_reveal_spec.res(kid_bs, KeyLink.reveal_specific_key_linkage(priv, cp, ver, lv, proto, kid, iv_l, iv_p))
    case _ _ _:
      [29]

# --- Sub-op 1: decryptSpecificKeyLinkage ---

def op_decrypt_spec.res(r: Result<&2, &2, KeyLink.KeyLinkError, KeyLink.UnverifiedSpecificLinkage>) -> +List<U32>:
  match r:
    case Fail{e}: err_code(e)
    case Done{KeyLink.UnverifiedSpecificLinkage{prover, cp, inv_bs, offset, _}}:
      0 <> app(prover, app(cp, app(offset, 0 <> framed(inv_bs))))

def op_decrypt_spec.go(mlv: Maybe<Brc43.SecurityLevel>, mp: Maybe<&2, String>, mk: Maybe<&2, String>,
    +vpriv: +List<U32>, +prover: +List<U32>, +cp: +List<U32>, +ver: +List<U32>,
    +enc_l: +List<U32>, +enc_p: +List<U32>) -> +List<U32>:
  match mlv mp mk:
    case Some{lv} Some{proto} Some{kid}:
      op_decrypt_spec.res(KeyLink.decrypt_and_check_specific_revelation(
        vpriv, KeyLink.SpecificRevelation{prover, ver, cp, lv, proto, kid, enc_l, enc_p}))
    case _ _ _:
      [29]

# --- Sub-op 2: revealCounterpartyKeyLinkage ---

def op_reveal_cp.res(+rtime_bs: +List<U32>, r: Result<&2, &2, KeyLink.KeyLinkError, KeyLink.CounterpartyRevelation>) -> +List<U32>:
  match r:
    case Fail{e}: err_code(e)
    case Done{KeyLink.CounterpartyRevelation{prover, verifier, cp, _, enc_l, enc_p}}:
      0 <> app(prover, app(verifier, app(cp,
        app(framed(rtime_bs), app(framed(enc_l), framed(enc_p))))))

def op_reveal_cp.go(mt: Maybe<&2, String>,
    +priv: +List<U32>, +cp: +List<U32>, +ver: +List<U32>, +rtime_bs: +List<U32>,
    +nonce: +List<U32>, +iv_l: +List<U32>, +iv_p: +List<U32>) -> +List<U32>:
  match mt:
    case None{}: [29]
    case Some{rtime}:
      op_reveal_cp.res(rtime_bs, KeyLink.reveal_counterparty_key_linkage(priv, cp, ver, rtime, nonce, iv_l, iv_p))

# --- Sub-op 3: decryptCounterpartyKeyLinkage ---

def op_decrypt_cp.res(r: Result<&2, &2, KeyLink.KeyLinkError, KeyLink.VerifiedCounterpartyLinkage>) -> +List<U32>:
  match r:
    case Fail{e}: err_code(e)
    case Done{KeyLink.VerifiedCounterpartyLinkage{prover, cp, shared, chal}}:
      0 <> app(prover, app(cp, app(shared, chal)))

def op_decrypt_cp.go(mt: Maybe<&2, String>,
    +vpriv: +List<U32>, +prover: +List<U32>, +cp: +List<U32>, +ver: +List<U32>,
    +enc_l: +List<U32>, +enc_p: +List<U32>) -> +List<U32>:
  match mt:
    case None{}: [29]
    case Some{rtime}:
      op_decrypt_cp.res(KeyLink.decrypt_and_verify_counterparty_revelation(
        vpriv, KeyLink.CounterpartyRevelation{prover, ver, cp, rtime, enc_l, enc_p}))

# --- Sub-op 4: deriveChildPublicFromOffset ---

def op_derive_child.res(r: Result<&2, &2, KeyLink.KeyLinkError, +List<U32>>) -> +List<U32>:
  match r:
    case Fail{e}: err_code(e)
    case Done{pub}: 0 <> pub

# --- Sub-op 5: encryptCounterpartyPayload72 (pure BRC-72 Method 1, no BRC-94 proof) ---

def op_enc_cp72.res(+rtime_bs: +List<U32>, r: Result<&2, &2, KeyLink.KeyLinkError, KeyLink.CounterpartyPayload72>) -> +List<U32>:
  match r:
    case Fail{e}: err_code(e)
    case Done{KeyLink.CounterpartyPayload72{prover, verifier, cp, _, enc_l}}:
      0 <> app(prover, app(verifier, app(cp, app(framed(rtime_bs), framed(enc_l)))))

def op_enc_cp72.go(mt: Maybe<&2, String>,
    +priv: +List<U32>, +cp: +List<U32>, +ver: +List<U32>, +rtime_bs: +List<U32>, +iv_l: +List<U32>) -> +List<U32>:
  match mt:
    case None{}: [29]
    case Some{rtime}:
      op_enc_cp72.res(rtime_bs, KeyLink.encrypt_counterparty_payload72(priv, cp, ver, rtime, iv_l))

# --- Sub-op 6: decryptCounterpartyPayload72 (pure BRC-72 Method 1 decrypt, no BRC-94 proof) ---

def op_dec_cp72.res(r: Result<&2, &2, KeyLink.KeyLinkError, KeyLink.DecryptedCounterpartyLinkage72>) -> +List<U32>:
  match r:
    case Fail{e}: err_code(e)
    case Done{KeyLink.DecryptedCounterpartyLinkage72{prover, cp, shared}}:
      0 <> app(prover, app(cp, shared))

def op_dec_cp72.go(mt: Maybe<&2, String>,
    +vpriv: +List<U32>, +prover: +List<U32>, +cp: +List<U32>, +ver: +List<U32>, +enc_l: +List<U32>) -> +List<U32>:
  match mt:
    case None{}: [29]
    case Some{rtime}:
      op_dec_cp72.res(KeyLink.decrypt_counterparty_payload72(
        vpriv, KeyLink.CounterpartyPayload72{prover, ver, cp, rtime, enc_l}))

# --- Sub-op 7: encryptSpecificPayload72 (pure BRC-72 Method 2, no BRC-97 proof) ---

def op_enc_sp72.res(+kid_bs: +List<U32>, r: Result<&2, &2, KeyLink.KeyLinkError, KeyLink.SpecificPayload72>) -> +List<U32>:
  match r:
    case Fail{e}: err_code(e)
    case Done{KeyLink.SpecificPayload72{prover, verifier, cp, lv, norm, _, enc_l}}:
      0 <> app(prover, app(verifier, app(cp,
        level_byte(lv) <> app(framed(str_to_utf8.go(norm)), app(framed(kid_bs), framed(enc_l))))))

def op_enc_sp72.go(mlv: Maybe<Brc43.SecurityLevel>, mp: Maybe<&2, String>, mk: Maybe<&2, String>,
    +priv: +List<U32>, +cp: +List<U32>, +ver: +List<U32>, +kid_bs: +List<U32>, +iv_l: +List<U32>) -> +List<U32>:
  match mlv mp mk:
    case Some{lv} Some{proto} Some{kid}:
      op_enc_sp72.res(kid_bs, KeyLink.encrypt_specific_payload72(priv, cp, ver, lv, proto, kid, iv_l))
    case _ _ _:
      [29]

# --- Sub-op 8: decryptSpecificPayload72 (pure BRC-72 Method 2 decrypt, no BRC-97 proof) ---

def op_dec_sp72.res(r: Result<&2, &2, KeyLink.KeyLinkError, KeyLink.UnverifiedSpecificLinkage>) -> +List<U32>:
  match r:
    case Fail{e}: err_code(e)
    case Done{KeyLink.UnverifiedSpecificLinkage{prover, cp, inv_bs, offset, _}}:
      0 <> app(prover, app(cp, app(offset, framed(inv_bs))))

def op_dec_sp72.go(mlv: Maybe<Brc43.SecurityLevel>, mp: Maybe<&2, String>, mk: Maybe<&2, String>,
    +vpriv: +List<U32>, +prover: +List<U32>, +cp: +List<U32>, +ver: +List<U32>, +enc_l: +List<U32>) -> +List<U32>:
  match mlv mp mk:
    case Some{lv} Some{proto} Some{kid}:
      op_dec_sp72.res(KeyLink.decrypt_specific_payload72(
        vpriv, KeyLink.SpecificPayload72{prover, ver, cp, lv, proto, kid, enc_l}))
    case _ _ _:
      [29]

# --- Sub-op 9: deriveBrc2KeyFromRootSecret (BRC-69 Method 1 pair-wide BRC-2 key) ---

def op_bytes32.res(r: Result<&2, &2, KeyLink.KeyLinkError, +List<U32>>) -> +List<U32>:
  match r:
    case Fail{e}: err_code(e)
    case Done{bs}: 0 <> bs

# --- Entrypoint ---

def call_brc69(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [[0, +lv], priv, cp, ver, proto_bs, +kid_bs, iv_l, iv_p]:
      op_reveal_spec.go(parse_level(lv), utf8_to_str(proto_bs), utf8_to_str(kid_bs), priv, cp, ver, kid_bs, iv_l, iv_p)
    case [[1, +lv], vpriv, prover, cp, ver, proto_bs, kid_bs, enc_l, enc_p]:
      op_decrypt_spec.go(parse_level(lv), utf8_to_str(proto_bs), utf8_to_str(kid_bs), vpriv, prover, cp, ver, enc_l, enc_p)
    case [[2], priv, cp, ver, +rtime_bs, nonce, iv_l, iv_p]:
      op_reveal_cp.go(utf8_to_str(rtime_bs), priv, cp, ver, rtime_bs, nonce, iv_l, iv_p)
    case [[3], vpriv, prover, cp, ver, rtime_bs, enc_l, enc_p]:
      op_decrypt_cp.go(utf8_to_str(rtime_bs), vpriv, prover, cp, ver, enc_l, enc_p)
    case [[4], offset, target_pub]:
      op_derive_child.res(KeyLink.derive_child_public_from_offset(offset, target_pub))
    case [[5], priv, cp, ver, +rtime_bs, iv_l]:
      op_enc_cp72.go(utf8_to_str(rtime_bs), priv, cp, ver, rtime_bs, iv_l)
    case [[6], vpriv, prover, cp, ver, rtime_bs, enc_l]:
      op_dec_cp72.go(utf8_to_str(rtime_bs), vpriv, prover, cp, ver, enc_l)
    case [[7, +lv], priv, cp, ver, proto_bs, +kid_bs, iv_l]:
      op_enc_sp72.go(parse_level(lv), utf8_to_str(proto_bs), utf8_to_str(kid_bs), priv, cp, ver, kid_bs, iv_l)
    case [[8, +lv], vpriv, prover, cp, ver, proto_bs, kid_bs, enc_l]:
      op_dec_sp72.go(parse_level(lv), utf8_to_str(proto_bs), utf8_to_str(kid_bs), vpriv, prover, cp, ver, enc_l)
    case [[9], shared_sec, prover_sec, cp_sec, inv_bs]:
      op_bytes32.res(KeyLink.derive_brc2_key_from_root_secret(shared_sec, prover_sec, cp_sec, inv_bs))
    case [[10], shared_sec, inv_bs]:
      op_bytes32.res(KeyLink.derive_offset_from_shared_secret(shared_sec, inv_bs))
    case _:
      [1]
