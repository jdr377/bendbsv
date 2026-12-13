import Base
import ../primitives/validated.bend as Validated
import ../primitives/cursor.bend as Cursor
import ./wire100_base.bend as W

# ==============================================================================
# BRC-100 Wallet Wire Method Codecs: Crypto & Key Linkage (Calls 8-16)
# Authority: ReferenceRepos/BRCs/wallet/0100.md lines 2034-2263.
# ==============================================================================

type WireSigInput is Data:
  SigData{data: +List<U32>}
  SigHash{digest: +List<U32>}

type OutSigInput is Data:
  OutSigInput{val: WireSigInput, rest: Cursor.Cursor}

type WireGetPubKeyReq is Data:
  GetPubKeyIdentity{priv: W.WirePrivParams, seek: Maybe<&2, Bool>}
  GetPubKeyDerived{kp: W.WireKeyParams, for_self: Maybe<&2, Bool>, seek: Maybe<&2, Bool>}

type WireRevealCounterpartyReq is Data:
  WireRevealCounterpartyReq{priv: W.WirePrivParams, counterparty: +List<U32>, verifier: +List<U32>}

type WireRevealCounterpartyResp is Data:
  WireRevealCounterpartyResp{
    prover: +List<U32>,
    verifier: +List<U32>,
    counterparty: +List<U32>,
    revelation_time: +List<U32>,
    encrypted_linkage: +List<U32>,
    encrypted_linkage_proof: +List<U32>
  }

type WireRevealSpecificReq is Data:
  WireRevealSpecificReq{kp: W.WireKeyParams, verifier: +List<U32>}

type WireRevealSpecificResp is Data:
  WireRevealSpecificResp{
    prover: +List<U32>,
    verifier: +List<U32>,
    counterparty: +List<U32>,
    protocol: W.WireProtocolId,
    key_id: +List<U32>,
    encrypted_linkage: +List<U32>,
    encrypted_linkage_proof: +List<U32>,
    proof_type: U32
  }

type WireBytesOpReq is Data:
  WireBytesOpReq{kp: W.WireKeyParams, payload: +List<U32>, seek: Maybe<&2, Bool>}

type WireVerifyHmacReq is Data:
  WireVerifyHmacReq{kp: W.WireKeyParams, hmac: +List<U32>, data: +List<U32>, seek: Maybe<&2, Bool>}

type WireCreateSigReq is Data:
  WireCreateSigReq{kp: W.WireKeyParams, input: WireSigInput, seek: Maybe<&2, Bool>}

type WireVerifySigReq is Data:
  WireVerifySigReq{kp: W.WireKeyParams, for_self: Maybe<&2, Bool>, signature: +List<U32>, input: WireSigInput, seek: Maybe<&2, Bool>}

# --- Shared helpers ---

def check_eof_val(A: Data, r: Result<&2, &2, W.WireError, Unit>, val: A) -> Result<&2, &2, W.WireError, A>:
  match r:
    case Fail{e}: Fail{e}
    case Done{_}: Done{val}

def read_sig_data_res(r: Result<&2, &2, W.WireError, W.OutBytes>) -> Result<&2, &2, W.WireError, OutSigInput>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{bs, rest}}: Done{OutSigInput{SigData{bs}, rest}}

def read_sig_hash_res(r: Result<&2, &2, W.WireError, W.OutBytes>) -> Result<&2, &2, W.WireError, OutSigInput>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{h, rest}}: Done{OutSigInput{SigHash{h}, rest}}

def read_sig_input_flag(is1: Bool, is2: Bool, rest: Cursor.Cursor) -> Result<&2, &2, W.WireError, OutSigInput>:
  match is1 is2:
    case True{} _: read_sig_data_res(W.read_varint_bytes(rest))
    case False{} True{}: read_sig_hash_res(W.read_fixed32(rest))
    case False{} False{}: Fail{W.WireBadFlag{}}

def read_sig_input_res(r: Result<&2, &2, W.WireError, W.OutU8>) -> Result<&2, &2, W.WireError, OutSigInput>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutU8{+f, rest}}: read_sig_input_flag(U32.is_eq(f, 1), U32.is_eq(f, 2), rest)

def read_sig_input(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, OutSigInput>:
  read_sig_input_res(W.read_u8(c))

def write_sig_input(inp: WireSigInput) -> Result<&2, &2, W.WireError, +List<U32>>:
  match inp:
    case SigData{bs}: W.cat2(Done{[1]}, W.write_varint_bytes(bs))
    case SigHash{h}: W.cat2(Done{[2]}, W.write_fixed32(h))

# --- Call 8: getPublicKey ---

def dec_gpk_id_seek(r: Result<&2, &2, W.WireError, W.OutOptBool>, priv: W.WirePrivParams) -> Result<&2, &2, W.WireError, WireGetPubKeyReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBool{seek, rest}}: check_eof_val(WireGetPubKeyReq, W.require_eof(rest), GetPubKeyIdentity{priv, seek})

def dec_gpk_id_priv(r: Result<&2, &2, W.WireError, W.OutPrivParams>) -> Result<&2, &2, W.WireError, WireGetPubKeyReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutPrivParams{priv, rest}}: dec_gpk_id_seek(W.read_opt_bool(rest), priv)

def dec_gpk_der_seek(r: Result<&2, &2, W.WireError, W.OutOptBool>, kp: W.WireKeyParams, fs: Maybe<&2, Bool>) -> Result<&2, &2, W.WireError, WireGetPubKeyReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBool{seek, rest}}: check_eof_val(WireGetPubKeyReq, W.require_eof(rest), GetPubKeyDerived{kp, fs, seek})

def dec_gpk_der_fs(r: Result<&2, &2, W.WireError, W.OutOptBool>, kp: W.WireKeyParams) -> Result<&2, &2, W.WireError, WireGetPubKeyReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBool{fs, rest}}: dec_gpk_der_seek(W.read_opt_bool(rest), kp, fs)

def dec_gpk_der_kp(r: Result<&2, &2, W.WireError, W.OutKeyParams>) -> Result<&2, &2, W.WireError, WireGetPubKeyReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutKeyParams{kp, rest}}: dec_gpk_der_fs(W.read_opt_bool(rest), kp)

def dec_gpk_flag(r: Result<&2, &2, W.WireError, W.OutBool>) -> Result<&2, &2, W.WireError, WireGetPubKeyReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBool{True{}, rest}}: dec_gpk_id_priv(W.read_priv_params(rest))
    case Done{W.OutBool{False{}, rest}}: dec_gpk_der_kp(W.read_key_params(rest))

def decode_get_public_key_req(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, WireGetPubKeyReq>:
  dec_gpk_flag(W.read_bool(c))

def encode_get_public_key_req(req: WireGetPubKeyReq) -> Result<&2, &2, W.WireError, +List<U32>>:
  match req:
    case GetPubKeyIdentity{priv, seek}:
      W.cat3(Done{[1]}, W.write_priv_params(priv), Done{W.write_opt_bool(seek)})
    case GetPubKeyDerived{kp, fs, seek}:
      W.cat4(Done{[0]}, W.write_key_params(kp), Done{W.write_opt_bool(fs)}, Done{W.write_opt_bool(seek)})

def dec_pub33_eof(r: Result<&2, &2, W.WireError, W.OutBytes>) -> Result<&2, &2, W.WireError, +List<U32>>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{pub, rest}}: check_eof_val(+List<U32>, W.require_eof(rest), pub)

def decode_get_public_key_resp(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, +List<U32>>:
  dec_pub33_eof(W.read_pubkey33(c))

def encode_get_public_key_resp(+pub: +List<U32>) -> Result<&2, &2, W.WireError, +List<U32>>:
  W.write_pubkey33(pub)

# --- Call 9: revealCounterpartyKeyLinkage ---

def dec_rckl_ver(r: Result<&2, &2, W.WireError, W.OutBytes>, priv: W.WirePrivParams, cp: +List<U32>) -> Result<&2, &2, W.WireError, WireRevealCounterpartyReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{ver, rest}}: check_eof_val(WireRevealCounterpartyReq, W.require_eof(rest), WireRevealCounterpartyReq{priv, cp, ver})

def dec_rckl_cp(r: Result<&2, &2, W.WireError, W.OutBytes>, priv: W.WirePrivParams) -> Result<&2, &2, W.WireError, WireRevealCounterpartyReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{cp, rest}}: dec_rckl_ver(W.read_pubkey33(rest), priv, cp)

def dec_rckl_priv(r: Result<&2, &2, W.WireError, W.OutPrivParams>) -> Result<&2, &2, W.WireError, WireRevealCounterpartyReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutPrivParams{priv, rest}}: dec_rckl_cp(W.read_pubkey33(rest), priv)

def decode_reveal_counterparty_req(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, WireRevealCounterpartyReq>:
  dec_rckl_priv(W.read_priv_params(c))

def encode_reveal_counterparty_req(req: WireRevealCounterpartyReq) -> Result<&2, &2, W.WireError, +List<U32>>:
  match req:
    case WireRevealCounterpartyReq{priv, cp, ver}:
      W.cat3(W.write_priv_params(priv), W.write_pubkey33(cp), W.write_pubkey33(ver))

def dec_rckl_r6(r: Result<&2, &2, W.WireError, W.OutBytes>, pr: +List<U32>, vr: +List<U32>, cp: +List<U32>, rt: +List<U32>, el: +List<U32>) -> Result<&2, &2, W.WireError, WireRevealCounterpartyResp>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{ep, rest}}: check_eof_val(WireRevealCounterpartyResp, W.require_eof(rest), WireRevealCounterpartyResp{pr, vr, cp, rt, el, ep})

def dec_rckl_r5(r: Result<&2, &2, W.WireError, W.OutBytes>, pr: +List<U32>, vr: +List<U32>, cp: +List<U32>, rt: +List<U32>) -> Result<&2, &2, W.WireError, WireRevealCounterpartyResp>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{el, rest}}: dec_rckl_r6(W.read_varint_bytes(rest), pr, vr, cp, rt, el)

def dec_rckl_r4(r: Result<&2, &2, W.WireError, W.OutBytes>, pr: +List<U32>, vr: +List<U32>, cp: +List<U32>) -> Result<&2, &2, W.WireError, WireRevealCounterpartyResp>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{rt, rest}}: dec_rckl_r5(W.read_varint_bytes(rest), pr, vr, cp, rt)

def dec_rckl_r3(r: Result<&2, &2, W.WireError, W.OutBytes>, pr: +List<U32>, vr: +List<U32>) -> Result<&2, &2, W.WireError, WireRevealCounterpartyResp>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{cp, rest}}: dec_rckl_r4(W.read_utf8(rest), pr, vr, cp)

def dec_rckl_r2(r: Result<&2, &2, W.WireError, W.OutBytes>, pr: +List<U32>) -> Result<&2, &2, W.WireError, WireRevealCounterpartyResp>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{vr, rest}}: dec_rckl_r3(W.read_pubkey33(rest), pr, vr)

def dec_rckl_r1(r: Result<&2, &2, W.WireError, W.OutBytes>) -> Result<&2, &2, W.WireError, WireRevealCounterpartyResp>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{pr, rest}}: dec_rckl_r2(W.read_pubkey33(rest), pr)

def decode_reveal_counterparty_resp(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, WireRevealCounterpartyResp>:
  dec_rckl_r1(W.read_pubkey33(c))

def encode_reveal_counterparty_resp(resp: WireRevealCounterpartyResp) -> Result<&2, &2, W.WireError, +List<U32>>:
  match resp:
    case WireRevealCounterpartyResp{pr, vr, cp, rt, el, ep}:
      W.cat2(
        W.cat3(W.write_pubkey33(pr), W.write_pubkey33(vr), W.write_pubkey33(cp)),
        W.cat3(W.write_utf8(rt), W.write_varint_bytes(el), W.write_varint_bytes(ep)))

# --- Call 10: revealSpecificKeyLinkage ---

def dec_rskl_ver(r: Result<&2, &2, W.WireError, W.OutBytes>, kp: W.WireKeyParams) -> Result<&2, &2, W.WireError, WireRevealSpecificReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{ver, rest}}: check_eof_val(WireRevealSpecificReq, W.require_eof(rest), WireRevealSpecificReq{kp, ver})

def dec_rskl_kp(r: Result<&2, &2, W.WireError, W.OutKeyParams>) -> Result<&2, &2, W.WireError, WireRevealSpecificReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutKeyParams{kp, rest}}: dec_rskl_ver(W.read_pubkey33(rest), kp)

def decode_reveal_specific_req(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, WireRevealSpecificReq>:
  dec_rskl_kp(W.read_key_params(c))

def encode_reveal_specific_req(req: WireRevealSpecificReq) -> Result<&2, &2, W.WireError, +List<U32>>:
  match req:
    case WireRevealSpecificReq{kp, ver}: W.cat2(W.write_key_params(kp), W.write_pubkey33(ver))

def dec_rskl_r8(r: Result<&2, &2, W.WireError, W.OutU8>, pr: +List<U32>, vr: +List<U32>, cp: +List<U32>, proto: W.WireProtocolId, kid: +List<U32>, el: +List<U32>, ep: +List<U32>) -> Result<&2, &2, W.WireError, WireRevealSpecificResp>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutU8{pt, rest}}: check_eof_val(WireRevealSpecificResp, W.require_eof(rest), WireRevealSpecificResp{pr, vr, cp, proto, kid, el, ep, pt})

def dec_rskl_r7(r: Result<&2, &2, W.WireError, W.OutBytes>, pr: +List<U32>, vr: +List<U32>, cp: +List<U32>, proto: W.WireProtocolId, kid: +List<U32>, el: +List<U32>) -> Result<&2, &2, W.WireError, WireRevealSpecificResp>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{ep, rest}}: dec_rskl_r8(W.read_u8(rest), pr, vr, cp, proto, kid, el, ep)

def dec_rskl_r6(r: Result<&2, &2, W.WireError, W.OutBytes>, pr: +List<U32>, vr: +List<U32>, cp: +List<U32>, proto: W.WireProtocolId, kid: +List<U32>) -> Result<&2, &2, W.WireError, WireRevealSpecificResp>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{el, rest}}: dec_rskl_r7(W.read_varint_bytes(rest), pr, vr, cp, proto, kid, el)

def dec_rskl_r5(r: Result<&2, &2, W.WireError, W.OutBytes>, pr: +List<U32>, vr: +List<U32>, cp: +List<U32>, proto: W.WireProtocolId) -> Result<&2, &2, W.WireError, WireRevealSpecificResp>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{kid, rest}}: dec_rskl_r6(W.read_varint_bytes(rest), pr, vr, cp, proto, kid)

def dec_rskl_r4(r: Result<&2, &2, W.WireError, W.OutProtocolId>, pr: +List<U32>, vr: +List<U32>, cp: +List<U32>) -> Result<&2, &2, W.WireError, WireRevealSpecificResp>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutProtocolId{proto, rest}}: dec_rskl_r5(W.read_utf8(rest), pr, vr, cp, proto)

def dec_rskl_r3(r: Result<&2, &2, W.WireError, W.OutBytes>, pr: +List<U32>, vr: +List<U32>) -> Result<&2, &2, W.WireError, WireRevealSpecificResp>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{cp, rest}}: dec_rskl_r4(W.read_protocol_id(rest), pr, vr, cp)

def dec_rskl_r2(r: Result<&2, &2, W.WireError, W.OutBytes>, pr: +List<U32>) -> Result<&2, &2, W.WireError, WireRevealSpecificResp>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{vr, rest}}: dec_rskl_r3(W.read_pubkey33(rest), pr, vr)

def dec_rskl_r1(r: Result<&2, &2, W.WireError, W.OutBytes>) -> Result<&2, &2, W.WireError, WireRevealSpecificResp>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{pr, rest}}: dec_rskl_r2(W.read_pubkey33(rest), pr)

def decode_reveal_specific_resp(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, WireRevealSpecificResp>:
  dec_rskl_r1(W.read_pubkey33(c))

def encode_reveal_specific_resp(resp: WireRevealSpecificResp) -> Result<&2, &2, W.WireError, +List<U32>>:
  match resp:
    case WireRevealSpecificResp{pr, vr, cp, proto, kid, el, ep, pt}:
      W.cat2(
        W.cat4(W.write_pubkey33(pr), W.write_pubkey33(vr), W.write_pubkey33(cp), W.write_protocol_id(proto)),
        W.cat4(W.write_utf8(kid), W.write_varint_bytes(el), W.write_varint_bytes(ep), W.write_u8(pt)))

# --- Calls 11, 12, 13: encrypt, decrypt, createHmac ---

def dec_bop_seek(r: Result<&2, &2, W.WireError, W.OutOptBool>, kp: W.WireKeyParams, payload: +List<U32>) -> Result<&2, &2, W.WireError, WireBytesOpReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBool{seek, rest}}: check_eof_val(WireBytesOpReq, W.require_eof(rest), WireBytesOpReq{kp, payload, seek})

def dec_bop_payload(r: Result<&2, &2, W.WireError, W.OutBytes>, kp: W.WireKeyParams) -> Result<&2, &2, W.WireError, WireBytesOpReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{payload, rest}}: dec_bop_seek(W.read_opt_bool(rest), kp, payload)

def dec_bop_kp(r: Result<&2, &2, W.WireError, W.OutKeyParams>) -> Result<&2, &2, W.WireError, WireBytesOpReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutKeyParams{kp, rest}}: dec_bop_payload(W.read_varint_bytes(rest), kp)

def decode_bytes_op_req(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, WireBytesOpReq>:
  dec_bop_kp(W.read_key_params(c))

def encode_bytes_op_req(req: WireBytesOpReq) -> Result<&2, &2, W.WireError, +List<U32>>:
  match req:
    case WireBytesOpReq{kp, payload, seek}:
      W.cat3(W.write_key_params(kp), W.write_varint_bytes(payload), Done{W.write_opt_bool(seek)})

def raw_rest_ok(ok: Bool, bs: +List<U32>) -> Result<&2, &2, W.WireError, +List<U32>>:
  match ok:
    case True{}: Done{bs}
    case False{}: Fail{W.WireBadByte{}}

def decode_raw_bytes_resp(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, +List<U32>>:
  +bs = W.remaining_bytes(c)
  raw_rest_ok(Validated.bytes_ok(bs), bs)

def encode_raw_bytes_resp(+bs: +List<U32>) -> Result<&2, &2, W.WireError, +List<U32>>:
  raw_rest_ok(Validated.bytes_ok(bs), bs)

def dec_hmac_eof(r: Result<&2, &2, W.WireError, W.OutBytes>) -> Result<&2, &2, W.WireError, +List<U32>>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{h, rest}}: check_eof_val(+List<U32>, W.require_eof(rest), h)

def decode_create_hmac_resp(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, +List<U32>>:
  dec_hmac_eof(W.read_fixed32(c))

def encode_create_hmac_resp(+h: +List<U32>) -> Result<&2, &2, W.WireError, +List<U32>>:
  W.write_fixed32(h)

# --- Call 14: verifyHmac ---

def dec_vh_seek(r: Result<&2, &2, W.WireError, W.OutOptBool>, kp: W.WireKeyParams, hmac: +List<U32>, data: +List<U32>) -> Result<&2, &2, W.WireError, WireVerifyHmacReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBool{seek, rest}}: check_eof_val(WireVerifyHmacReq, W.require_eof(rest), WireVerifyHmacReq{kp, hmac, data, seek})

def dec_vh_data(r: Result<&2, &2, W.WireError, W.OutBytes>, kp: W.WireKeyParams, hmac: +List<U32>) -> Result<&2, &2, W.WireError, WireVerifyHmacReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{data, rest}}: dec_vh_seek(W.read_opt_bool(rest), kp, hmac, data)

def dec_vh_hmac(r: Result<&2, &2, W.WireError, W.OutBytes>, kp: W.WireKeyParams) -> Result<&2, &2, W.WireError, WireVerifyHmacReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{hmac, rest}}: dec_vh_data(W.read_varint_bytes(rest), kp, hmac)

def dec_vh_kp(r: Result<&2, &2, W.WireError, W.OutKeyParams>) -> Result<&2, &2, W.WireError, WireVerifyHmacReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutKeyParams{kp, rest}}: dec_vh_hmac(W.read_fixed32(rest), kp)

def decode_verify_hmac_req(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, WireVerifyHmacReq>:
  dec_vh_kp(W.read_key_params(c))

def encode_verify_hmac_req(req: WireVerifyHmacReq) -> Result<&2, &2, W.WireError, +List<U32>>:
  match req:
    case WireVerifyHmacReq{kp, hmac, data, seek}:
      W.cat4(W.write_key_params(kp), W.write_fixed32(hmac), W.write_varint_bytes(data), Done{W.write_opt_bool(seek)})

# --- Call 15: createSignature ---

def dec_cs_seek(r: Result<&2, &2, W.WireError, W.OutOptBool>, kp: W.WireKeyParams, inp: WireSigInput) -> Result<&2, &2, W.WireError, WireCreateSigReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBool{seek, rest}}: check_eof_val(WireCreateSigReq, W.require_eof(rest), WireCreateSigReq{kp, inp, seek})

def dec_cs_inp(r: Result<&2, &2, W.WireError, OutSigInput>, kp: W.WireKeyParams) -> Result<&2, &2, W.WireError, WireCreateSigReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutSigInput{inp, rest}}: dec_cs_seek(W.read_opt_bool(rest), kp, inp)

def dec_cs_kp(r: Result<&2, &2, W.WireError, W.OutKeyParams>) -> Result<&2, &2, W.WireError, WireCreateSigReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutKeyParams{kp, rest}}: dec_cs_inp(read_sig_input(rest), kp)

def decode_create_sig_req(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, WireCreateSigReq>:
  dec_cs_kp(W.read_key_params(c))

def encode_create_sig_req(req: WireCreateSigReq) -> Result<&2, &2, W.WireError, +List<U32>>:
  match req:
    case WireCreateSigReq{kp, inp, seek}:
      W.cat3(W.write_key_params(kp), write_sig_input(inp), Done{W.write_opt_bool(seek)})

# --- Call 16: verifySignature ---

def dec_vs_seek(r: Result<&2, &2, W.WireError, W.OutOptBool>, kp: W.WireKeyParams, fs: Maybe<&2, Bool>, sig: +List<U32>, inp: WireSigInput) -> Result<&2, &2, W.WireError, WireVerifySigReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBool{seek, rest}}: check_eof_val(WireVerifySigReq, W.require_eof(rest), WireVerifySigReq{kp, fs, sig, inp, seek})

def dec_vs_inp(r: Result<&2, &2, W.WireError, OutSigInput>, kp: W.WireKeyParams, fs: Maybe<&2, Bool>, sig: +List<U32>) -> Result<&2, &2, W.WireError, WireVerifySigReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutSigInput{inp, rest}}: dec_vs_seek(W.read_opt_bool(rest), kp, fs, sig, inp)

def dec_vs_sig(r: Result<&2, &2, W.WireError, W.OutBytes>, kp: W.WireKeyParams, fs: Maybe<&2, Bool>) -> Result<&2, &2, W.WireError, WireVerifySigReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{sig, rest}}: dec_vs_inp(read_sig_input(rest), kp, fs, sig)

def dec_vs_fs(r: Result<&2, &2, W.WireError, W.OutOptBool>, kp: W.WireKeyParams) -> Result<&2, &2, W.WireError, WireVerifySigReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBool{fs, rest}}: dec_vs_sig(W.read_varint_bytes(rest), kp, fs)

def dec_vs_kp(r: Result<&2, &2, W.WireError, W.OutKeyParams>) -> Result<&2, &2, W.WireError, WireVerifySigReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutKeyParams{kp, rest}}: dec_vs_fs(W.read_opt_bool(rest), kp)

def decode_verify_sig_req(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, WireVerifySigReq>:
  dec_vs_kp(W.read_key_params(c))

def encode_verify_sig_req(req: WireVerifySigReq) -> Result<&2, &2, W.WireError, +List<U32>>:
  match req:
    case WireVerifySigReq{kp, fs, sig, inp, seek}:
      W.cat2(
        W.cat3(W.write_key_params(kp), Done{W.write_opt_bool(fs)}, W.write_varint_bytes(sig)),
        W.cat2(write_sig_input(inp), Done{W.write_opt_bool(seek)}))
