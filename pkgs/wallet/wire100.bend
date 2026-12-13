import Base
import ../primitives/cursor.bend as Cursor
import ./method_types.bend as Methods
import ./wire100_base.bend as W
import ./wire100_actions.bend as WA
import ./wire100_crypto.bend as WC
import ./wire100_certs.bend as WZ

# ==============================================================================
# BRC-100 Wallet Wire Unified 28-Method Codec (bsv-av1e.23)
# Authority: ReferenceRepos/BRCs/wallet/0100.md lines 1552-2564.
# ==============================================================================

type WireRequest is Data:
  ReqCreateAction{v: WA.WireCreateActionReq}
  ReqSignAction{v: WA.WireSignActionReq}
  ReqAbortAction{reference: +List<U32>}
  ReqListActions{v: WA.WireListActionsReq}
  ReqInternalizeAction{v: WA.WireInternalizeReq}
  ReqListOutputs{v: WA.WireListOutputsReq}
  ReqRelinquishOutput{v: WA.WireRelinquishOutputReq}
  ReqGetPublicKey{v: WC.WireGetPubKeyReq}
  ReqRevealCounterpartyKeyLinkage{v: WC.WireRevealCounterpartyReq}
  ReqRevealSpecificKeyLinkage{v: WC.WireRevealSpecificReq}
  ReqEncrypt{v: WC.WireBytesOpReq}
  ReqDecrypt{v: WC.WireBytesOpReq}
  ReqCreateHmac{v: WC.WireBytesOpReq}
  ReqVerifyHmac{v: WC.WireVerifyHmacReq}
  ReqCreateSignature{v: WC.WireCreateSigReq}
  ReqVerifySignature{v: WC.WireVerifySigReq}
  ReqAcquireCertificate{v: WZ.WireAcquireCertReq}
  ReqListCertificates{v: WZ.WireListCertsReq}
  ReqProveCertificate{v: WZ.WireProveCertReq}
  ReqRelinquishCertificate{v: WZ.WireRelinquishCertReq}
  ReqDiscoverByIdentityKey{v: WZ.WireDiscoverKeyReq}
  ReqDiscoverByAttributes{v: WZ.WireDiscoverAttrReq}
  ReqIsAuthenticated{}
  ReqWaitForAuthentication{}
  ReqGetHeight{}
  ReqGetHeaderForHeight{height: U32}
  ReqGetNetwork{}
  ReqGetVersion{}

type WireRequestEnvelope is Data:
  WireRequestEnvelope{originator: +List<U32>, request: WireRequest}

type WireSuccess is Data:
  RespCreateAction{v: WA.WireCreateActionResp}
  RespSignAction{v: WA.WireSignActionResp}
  RespAbortAction{}
  RespListActions{v: WA.WireListActionsResp}
  RespInternalizeAction{}
  RespListOutputs{v: WA.WireListOutputsResp}
  RespRelinquishOutput{}
  RespGetPublicKey{public_key: +List<U32>}
  RespRevealCounterpartyKeyLinkage{v: WC.WireRevealCounterpartyResp}
  RespRevealSpecificKeyLinkage{v: WC.WireRevealSpecificResp}
  RespEncrypt{ciphertext: +List<U32>}
  RespDecrypt{plaintext: +List<U32>}
  RespCreateHmac{hmac: +List<U32>}
  RespVerifyHmac{}
  RespCreateSignature{signature: +List<U32>}
  RespVerifySignature{}
  RespAcquireCertificate{cert: WZ.WireCert}
  RespListCertificates{v: WZ.WireListCertsResp}
  RespProveCertificate{keyring: +List<W.WireKv>}
  RespRelinquishCertificate{}
  RespDiscoverByIdentityKey{v: WZ.WireDiscoveryResp}
  RespDiscoverByAttributes{v: WZ.WireDiscoveryResp}
  RespIsAuthenticated{authenticated: Bool}
  RespWaitForAuthentication{}
  RespGetHeight{height: U32}
  RespGetHeaderForHeight{header: +List<U32>}
  RespGetNetwork{network: WZ.WireNetwork}
  RespGetVersion{version: +List<U32>}

type WireResponse is Data:
  WireSuccessResp{val: WireSuccess}
  WireErrorResp{code: U32, message: +List<U32>, stack: Maybe<&2, +List<U32>>}

type WireRespContext is Data:
  WireRespContext{ext_spendable: Bool, is_balance: Bool}

type CanonicalRequestOut is Data:
  CanonicalRequestOut{call_code: U32, originator: +List<U32>, canonical: +List<U32>}

type CanonicalResponseOut is Data:
  CanonicalResponseOut{error_code: U32, canonical: +List<U32>}

def request_method(r: WireRequest) -> Methods.Method:
  match r:
    case ReqCreateAction{_}: Methods.CreateAction{}
    case ReqSignAction{_}: Methods.SignAction{}
    case ReqAbortAction{_}: Methods.AbortAction{}
    case ReqListActions{_}: Methods.ListActions{}
    case ReqInternalizeAction{_}: Methods.InternalizeAction{}
    case ReqListOutputs{_}: Methods.ListOutputs{}
    case ReqRelinquishOutput{_}: Methods.RelinquishOutput{}
    case ReqGetPublicKey{_}: Methods.GetPublicKey{}
    case ReqRevealCounterpartyKeyLinkage{_}: Methods.RevealCounterpartyKeyLinkage{}
    case ReqRevealSpecificKeyLinkage{_}: Methods.RevealSpecificKeyLinkage{}
    case ReqEncrypt{_}: Methods.Encrypt{}
    case ReqDecrypt{_}: Methods.Decrypt{}
    case ReqCreateHmac{_}: Methods.CreateHmac{}
    case ReqVerifyHmac{_}: Methods.VerifyHmac{}
    case ReqCreateSignature{_}: Methods.CreateSignature{}
    case ReqVerifySignature{_}: Methods.VerifySignature{}
    case ReqAcquireCertificate{_}: Methods.AcquireCertificate{}
    case ReqListCertificates{_}: Methods.ListCertificates{}
    case ReqProveCertificate{_}: Methods.ProveCertificate{}
    case ReqRelinquishCertificate{_}: Methods.RelinquishCertificate{}
    case ReqDiscoverByIdentityKey{_}: Methods.DiscoverByIdentityKey{}
    case ReqDiscoverByAttributes{_}: Methods.DiscoverByAttributes{}
    case ReqIsAuthenticated{}: Methods.IsAuthenticated{}
    case ReqWaitForAuthentication{}: Methods.WaitForAuthentication{}
    case ReqGetHeight{}: Methods.GetHeight{}
    case ReqGetHeaderForHeight{_}: Methods.GetHeaderForHeight{}
    case ReqGetNetwork{}: Methods.GetNetwork{}
    case ReqGetVersion{}: Methods.GetVersion{}

# --- Request body dispatch ---

def wrap_req_0(r: Result<&2, &2, W.WireError, WA.WireCreateActionReq>) -> Result<&2, &2, W.WireError, WireRequest>:
  match r:
    case Fail{e}: Fail{e}
    case Done{v}: Done{ReqCreateAction{v}}

def wrap_req_1(r: Result<&2, &2, W.WireError, WA.WireSignActionReq>) -> Result<&2, &2, W.WireError, WireRequest>:
  match r:
    case Fail{e}: Fail{e}
    case Done{v}: Done{ReqSignAction{v}}

def wrap_req_2(r: Result<&2, &2, W.WireError, +List<U32>>) -> Result<&2, &2, W.WireError, WireRequest>:
  match r:
    case Fail{e}: Fail{e}
    case Done{v}: Done{ReqAbortAction{v}}

def wrap_req_3(r: Result<&2, &2, W.WireError, WA.WireListActionsReq>) -> Result<&2, &2, W.WireError, WireRequest>:
  match r:
    case Fail{e}: Fail{e}
    case Done{v}: Done{ReqListActions{v}}

def wrap_req_4(r: Result<&2, &2, W.WireError, WA.WireInternalizeReq>) -> Result<&2, &2, W.WireError, WireRequest>:
  match r:
    case Fail{e}: Fail{e}
    case Done{v}: Done{ReqInternalizeAction{v}}

def wrap_req_5(r: Result<&2, &2, W.WireError, WA.WireListOutputsReq>) -> Result<&2, &2, W.WireError, WireRequest>:
  match r:
    case Fail{e}: Fail{e}
    case Done{v}: Done{ReqListOutputs{v}}

def wrap_req_6(r: Result<&2, &2, W.WireError, WA.WireRelinquishOutputReq>) -> Result<&2, &2, W.WireError, WireRequest>:
  match r:
    case Fail{e}: Fail{e}
    case Done{v}: Done{ReqRelinquishOutput{v}}

def wrap_req_7(r: Result<&2, &2, W.WireError, WC.WireGetPubKeyReq>) -> Result<&2, &2, W.WireError, WireRequest>:
  match r:
    case Fail{e}: Fail{e}
    case Done{v}: Done{ReqGetPublicKey{v}}

def wrap_req_8(r: Result<&2, &2, W.WireError, WC.WireRevealCounterpartyReq>) -> Result<&2, &2, W.WireError, WireRequest>:
  match r:
    case Fail{e}: Fail{e}
    case Done{v}: Done{ReqRevealCounterpartyKeyLinkage{v}}

def wrap_req_9(r: Result<&2, &2, W.WireError, WC.WireRevealSpecificReq>) -> Result<&2, &2, W.WireError, WireRequest>:
  match r:
    case Fail{e}: Fail{e}
    case Done{v}: Done{ReqRevealSpecificKeyLinkage{v}}

def wrap_req_10(r: Result<&2, &2, W.WireError, WC.WireBytesOpReq>) -> Result<&2, &2, W.WireError, WireRequest>:
  match r:
    case Fail{e}: Fail{e}
    case Done{v}: Done{ReqEncrypt{v}}

def wrap_req_11(r: Result<&2, &2, W.WireError, WC.WireBytesOpReq>) -> Result<&2, &2, W.WireError, WireRequest>:
  match r:
    case Fail{e}: Fail{e}
    case Done{v}: Done{ReqDecrypt{v}}

def wrap_req_12(r: Result<&2, &2, W.WireError, WC.WireBytesOpReq>) -> Result<&2, &2, W.WireError, WireRequest>:
  match r:
    case Fail{e}: Fail{e}
    case Done{v}: Done{ReqCreateHmac{v}}

def wrap_req_13(r: Result<&2, &2, W.WireError, WC.WireVerifyHmacReq>) -> Result<&2, &2, W.WireError, WireRequest>:
  match r:
    case Fail{e}: Fail{e}
    case Done{v}: Done{ReqVerifyHmac{v}}

def wrap_req_14(r: Result<&2, &2, W.WireError, WC.WireCreateSigReq>) -> Result<&2, &2, W.WireError, WireRequest>:
  match r:
    case Fail{e}: Fail{e}
    case Done{v}: Done{ReqCreateSignature{v}}

def wrap_req_15(r: Result<&2, &2, W.WireError, WC.WireVerifySigReq>) -> Result<&2, &2, W.WireError, WireRequest>:
  match r:
    case Fail{e}: Fail{e}
    case Done{v}: Done{ReqVerifySignature{v}}

def wrap_req_16(r: Result<&2, &2, W.WireError, WZ.WireAcquireCertReq>) -> Result<&2, &2, W.WireError, WireRequest>:
  match r:
    case Fail{e}: Fail{e}
    case Done{v}: Done{ReqAcquireCertificate{v}}

def wrap_req_17(r: Result<&2, &2, W.WireError, WZ.WireListCertsReq>) -> Result<&2, &2, W.WireError, WireRequest>:
  match r:
    case Fail{e}: Fail{e}
    case Done{v}: Done{ReqListCertificates{v}}

def wrap_req_18(r: Result<&2, &2, W.WireError, WZ.WireProveCertReq>) -> Result<&2, &2, W.WireError, WireRequest>:
  match r:
    case Fail{e}: Fail{e}
    case Done{v}: Done{ReqProveCertificate{v}}

def wrap_req_19(r: Result<&2, &2, W.WireError, WZ.WireRelinquishCertReq>) -> Result<&2, &2, W.WireError, WireRequest>:
  match r:
    case Fail{e}: Fail{e}
    case Done{v}: Done{ReqRelinquishCertificate{v}}

def wrap_req_20(r: Result<&2, &2, W.WireError, WZ.WireDiscoverKeyReq>) -> Result<&2, &2, W.WireError, WireRequest>:
  match r:
    case Fail{e}: Fail{e}
    case Done{v}: Done{ReqDiscoverByIdentityKey{v}}

def wrap_req_21(r: Result<&2, &2, W.WireError, WZ.WireDiscoverAttrReq>) -> Result<&2, &2, W.WireError, WireRequest>:
  match r:
    case Fail{e}: Fail{e}
    case Done{v}: Done{ReqDiscoverByAttributes{v}}

def wrap_req_22(r: Result<&2, &2, W.WireError, Unit>) -> Result<&2, &2, W.WireError, WireRequest>:
  match r:
    case Fail{e}: Fail{e}
    case Done{_}: Done{ReqIsAuthenticated{}}

def wrap_req_23(r: Result<&2, &2, W.WireError, Unit>) -> Result<&2, &2, W.WireError, WireRequest>:
  match r:
    case Fail{e}: Fail{e}
    case Done{_}: Done{ReqWaitForAuthentication{}}

def wrap_req_24(r: Result<&2, &2, W.WireError, Unit>) -> Result<&2, &2, W.WireError, WireRequest>:
  match r:
    case Fail{e}: Fail{e}
    case Done{_}: Done{ReqGetHeight{}}

def wrap_req_25(r: Result<&2, &2, W.WireError, U32>) -> Result<&2, &2, W.WireError, WireRequest>:
  match r:
    case Fail{e}: Fail{e}
    case Done{h}: Done{ReqGetHeaderForHeight{h}}

def wrap_req_26(r: Result<&2, &2, W.WireError, Unit>) -> Result<&2, &2, W.WireError, WireRequest>:
  match r:
    case Fail{e}: Fail{e}
    case Done{_}: Done{ReqGetNetwork{}}

def wrap_req_27(r: Result<&2, &2, W.WireError, Unit>) -> Result<&2, &2, W.WireError, WireRequest>:
  match r:
    case Fail{e}: Fail{e}
    case Done{_}: Done{ReqGetVersion{}}

def decode_request_body(m: Methods.Method, c: Cursor.Cursor) -> Result<&2, &2, W.WireError, WireRequest>:
  match m:
    case Methods.CreateAction{}: wrap_req_0(WA.decode_create_action_req(c))
    case Methods.SignAction{}: wrap_req_1(WA.decode_sign_action_req(c))
    case Methods.AbortAction{}: wrap_req_2(WA.decode_abort_action_req(c))
    case Methods.ListActions{}: wrap_req_3(WA.decode_list_actions_req(c))
    case Methods.InternalizeAction{}: wrap_req_4(WA.decode_internalize_req(c))
    case Methods.ListOutputs{}: wrap_req_5(WA.decode_list_outputs_req(c))
    case Methods.RelinquishOutput{}: wrap_req_6(WA.decode_relinquish_output_req(c))
    case Methods.GetPublicKey{}: wrap_req_7(WC.decode_get_public_key_req(c))
    case Methods.RevealCounterpartyKeyLinkage{}: wrap_req_8(WC.decode_reveal_counterparty_req(c))
    case Methods.RevealSpecificKeyLinkage{}: wrap_req_9(WC.decode_reveal_specific_req(c))
    case Methods.Encrypt{}: wrap_req_10(WC.decode_bytes_op_req(c))
    case Methods.Decrypt{}: wrap_req_11(WC.decode_bytes_op_req(c))
    case Methods.CreateHmac{}: wrap_req_12(WC.decode_bytes_op_req(c))
    case Methods.VerifyHmac{}: wrap_req_13(WC.decode_verify_hmac_req(c))
    case Methods.CreateSignature{}: wrap_req_14(WC.decode_create_sig_req(c))
    case Methods.VerifySignature{}: wrap_req_15(WC.decode_verify_sig_req(c))
    case Methods.AcquireCertificate{}: wrap_req_16(WZ.decode_acquire_cert_req(c))
    case Methods.ListCertificates{}: wrap_req_17(WZ.decode_list_certs_req(c))
    case Methods.ProveCertificate{}: wrap_req_18(WZ.decode_prove_cert_req(c))
    case Methods.RelinquishCertificate{}: wrap_req_19(WZ.decode_relinquish_cert_req(c))
    case Methods.DiscoverByIdentityKey{}: wrap_req_20(WZ.decode_discover_key_req(c))
    case Methods.DiscoverByAttributes{}: wrap_req_21(WZ.decode_discover_attr_req(c))
    case Methods.IsAuthenticated{}: wrap_req_22(WZ.decode_empty(c))
    case Methods.WaitForAuthentication{}: wrap_req_23(WZ.decode_empty(c))
    case Methods.GetHeight{}: wrap_req_24(WZ.decode_empty(c))
    case Methods.GetHeaderForHeight{}: wrap_req_25(WZ.decode_u32_only(c))
    case Methods.GetNetwork{}: wrap_req_26(WZ.decode_empty(c))
    case Methods.GetVersion{}: wrap_req_27(WZ.decode_empty(c))

def encode_request_body(r: WireRequest) -> Result<&2, &2, W.WireError, +List<U32>>:
  match r:
    case ReqCreateAction{v}: WA.encode_create_action_req(v)
    case ReqSignAction{v}: WA.encode_sign_action_req(v)
    case ReqAbortAction{ref}: WA.encode_abort_action_req(ref)
    case ReqListActions{v}: WA.encode_list_actions_req(v)
    case ReqInternalizeAction{v}: WA.encode_internalize_req(v)
    case ReqListOutputs{v}: WA.encode_list_outputs_req(v)
    case ReqRelinquishOutput{v}: WA.encode_relinquish_output_req(v)
    case ReqGetPublicKey{v}: WC.encode_get_public_key_req(v)
    case ReqRevealCounterpartyKeyLinkage{v}: WC.encode_reveal_counterparty_req(v)
    case ReqRevealSpecificKeyLinkage{v}: WC.encode_reveal_specific_req(v)
    case ReqEncrypt{v}: WC.encode_bytes_op_req(v)
    case ReqDecrypt{v}: WC.encode_bytes_op_req(v)
    case ReqCreateHmac{v}: WC.encode_bytes_op_req(v)
    case ReqVerifyHmac{v}: WC.encode_verify_hmac_req(v)
    case ReqCreateSignature{v}: WC.encode_create_sig_req(v)
    case ReqVerifySignature{v}: WC.encode_verify_sig_req(v)
    case ReqAcquireCertificate{v}: WZ.encode_acquire_cert_req(v)
    case ReqListCertificates{v}: WZ.encode_list_certs_req(v)
    case ReqProveCertificate{v}: WZ.encode_prove_cert_req(v)
    case ReqRelinquishCertificate{v}: WZ.encode_relinquish_cert_req(v)
    case ReqDiscoverByIdentityKey{v}: WZ.encode_discover_key_req(v)
    case ReqDiscoverByAttributes{v}: WZ.encode_discover_attr_req(v)
    case ReqIsAuthenticated{}: Done{[]}
    case ReqWaitForAuthentication{}: Done{[]}
    case ReqGetHeight{}: Done{[]}
    case ReqGetHeaderForHeight{h}: WZ.encode_u32_only(h)
    case ReqGetNetwork{}: Done{[]}
    case ReqGetVersion{}: Done{[]}

def dec_req_wrap(r: Result<&2, &2, W.WireError, WireRequest>, orig: +List<U32>) -> Result<&2, &2, W.WireError, WireRequestEnvelope>:
  match r:
    case Fail{e}: Fail{e}
    case Done{req}: Done{WireRequestEnvelope{orig, req}}

def dec_req_frame_res(r: Result<&2, &2, W.WireError, W.WireRequestFrame>) -> Result<&2, &2, W.WireError, WireRequestEnvelope>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.WireRequestFrame{m, orig, params}}:
      dec_req_wrap(decode_request_body(m, Cursor.Cursor{params}), orig)

def decode_request(+bytes: +List<U32>) -> Result<&2, &2, W.WireError, WireRequestEnvelope>:
  dec_req_frame_res(W.decode_request_frame(bytes))

def enc_req_wrap(r: Result<&2, &2, W.WireError, +List<U32>>, m: Methods.Method, orig: +List<U32>) -> Result<&2, &2, W.WireError, +List<U32>>:
  match r:
    case Fail{e}: Fail{e}
    case Done{params}: W.encode_request_frame(W.WireRequestFrame{m, orig, params})

def encode_request(env: WireRequestEnvelope) -> Result<&2, &2, W.WireError, +List<U32>>:
  match env:
    case WireRequestEnvelope{orig, +req}:
      enc_req_wrap(encode_request_body(req), request_method(req), orig)

# --- Response body dispatch ---

def wrap_resp_0(r: Result<&2, &2, W.WireError, WA.WireCreateActionResp>) -> Result<&2, &2, W.WireError, WireResponse>:
  match r:
    case Fail{e}: Fail{e}
    case Done{v}: Done{WireSuccessResp{RespCreateAction{v}}}

def wrap_resp_1(r: Result<&2, &2, W.WireError, WA.WireSignActionResp>) -> Result<&2, &2, W.WireError, WireResponse>:
  match r:
    case Fail{e}: Fail{e}
    case Done{v}: Done{WireSuccessResp{RespSignAction{v}}}

def wrap_resp_2(r: Result<&2, &2, W.WireError, Unit>) -> Result<&2, &2, W.WireError, WireResponse>:
  match r:
    case Fail{e}: Fail{e}
    case Done{_}: Done{WireSuccessResp{RespAbortAction{}}}

def wrap_resp_3(r: Result<&2, &2, W.WireError, WA.WireListActionsResp>) -> Result<&2, &2, W.WireError, WireResponse>:
  match r:
    case Fail{e}: Fail{e}
    case Done{v}: Done{WireSuccessResp{RespListActions{v}}}

def wrap_resp_4(r: Result<&2, &2, W.WireError, Unit>) -> Result<&2, &2, W.WireError, WireResponse>:
  match r:
    case Fail{e}: Fail{e}
    case Done{_}: Done{WireSuccessResp{RespInternalizeAction{}}}

def wrap_resp_5(r: Result<&2, &2, W.WireError, WA.WireListOutputsResp>) -> Result<&2, &2, W.WireError, WireResponse>:
  match r:
    case Fail{e}: Fail{e}
    case Done{v}: Done{WireSuccessResp{RespListOutputs{v}}}

def wrap_resp_6(r: Result<&2, &2, W.WireError, Unit>) -> Result<&2, &2, W.WireError, WireResponse>:
  match r:
    case Fail{e}: Fail{e}
    case Done{_}: Done{WireSuccessResp{RespRelinquishOutput{}}}

def wrap_resp_7(r: Result<&2, &2, W.WireError, +List<U32>>) -> Result<&2, &2, W.WireError, WireResponse>:
  match r:
    case Fail{e}: Fail{e}
    case Done{v}: Done{WireSuccessResp{RespGetPublicKey{v}}}

def wrap_resp_8(r: Result<&2, &2, W.WireError, WC.WireRevealCounterpartyResp>) -> Result<&2, &2, W.WireError, WireResponse>:
  match r:
    case Fail{e}: Fail{e}
    case Done{v}: Done{WireSuccessResp{RespRevealCounterpartyKeyLinkage{v}}}

def wrap_resp_9(r: Result<&2, &2, W.WireError, WC.WireRevealSpecificResp>) -> Result<&2, &2, W.WireError, WireResponse>:
  match r:
    case Fail{e}: Fail{e}
    case Done{v}: Done{WireSuccessResp{RespRevealSpecificKeyLinkage{v}}}

def wrap_resp_10(r: Result<&2, &2, W.WireError, +List<U32>>) -> Result<&2, &2, W.WireError, WireResponse>:
  match r:
    case Fail{e}: Fail{e}
    case Done{v}: Done{WireSuccessResp{RespEncrypt{v}}}

def wrap_resp_11(r: Result<&2, &2, W.WireError, +List<U32>>) -> Result<&2, &2, W.WireError, WireResponse>:
  match r:
    case Fail{e}: Fail{e}
    case Done{v}: Done{WireSuccessResp{RespDecrypt{v}}}

def wrap_resp_12(r: Result<&2, &2, W.WireError, +List<U32>>) -> Result<&2, &2, W.WireError, WireResponse>:
  match r:
    case Fail{e}: Fail{e}
    case Done{v}: Done{WireSuccessResp{RespCreateHmac{v}}}

def wrap_resp_13(r: Result<&2, &2, W.WireError, Unit>) -> Result<&2, &2, W.WireError, WireResponse>:
  match r:
    case Fail{e}: Fail{e}
    case Done{_}: Done{WireSuccessResp{RespVerifyHmac{}}}

def wrap_resp_14(r: Result<&2, &2, W.WireError, +List<U32>>) -> Result<&2, &2, W.WireError, WireResponse>:
  match r:
    case Fail{e}: Fail{e}
    case Done{v}: Done{WireSuccessResp{RespCreateSignature{v}}}

def wrap_resp_15(r: Result<&2, &2, W.WireError, Unit>) -> Result<&2, &2, W.WireError, WireResponse>:
  match r:
    case Fail{e}: Fail{e}
    case Done{_}: Done{WireSuccessResp{RespVerifySignature{}}}

def wrap_resp_16(r: Result<&2, &2, W.WireError, WZ.WireCert>) -> Result<&2, &2, W.WireError, WireResponse>:
  match r:
    case Fail{e}: Fail{e}
    case Done{v}: Done{WireSuccessResp{RespAcquireCertificate{v}}}

def wrap_resp_17(r: Result<&2, &2, W.WireError, WZ.WireListCertsResp>) -> Result<&2, &2, W.WireError, WireResponse>:
  match r:
    case Fail{e}: Fail{e}
    case Done{v}: Done{WireSuccessResp{RespListCertificates{v}}}

def wrap_resp_18(r: Result<&2, &2, W.WireError, +List<W.WireKv>>) -> Result<&2, &2, W.WireError, WireResponse>:
  match r:
    case Fail{e}: Fail{e}
    case Done{v}: Done{WireSuccessResp{RespProveCertificate{v}}}

def wrap_resp_19(r: Result<&2, &2, W.WireError, Unit>) -> Result<&2, &2, W.WireError, WireResponse>:
  match r:
    case Fail{e}: Fail{e}
    case Done{_}: Done{WireSuccessResp{RespRelinquishCertificate{}}}

def wrap_resp_20(r: Result<&2, &2, W.WireError, WZ.WireDiscoveryResp>) -> Result<&2, &2, W.WireError, WireResponse>:
  match r:
    case Fail{e}: Fail{e}
    case Done{v}: Done{WireSuccessResp{RespDiscoverByIdentityKey{v}}}

def wrap_resp_21(r: Result<&2, &2, W.WireError, WZ.WireDiscoveryResp>) -> Result<&2, &2, W.WireError, WireResponse>:
  match r:
    case Fail{e}: Fail{e}
    case Done{v}: Done{WireSuccessResp{RespDiscoverByAttributes{v}}}

def wrap_resp_22(r: Result<&2, &2, W.WireError, Bool>) -> Result<&2, &2, W.WireError, WireResponse>:
  match r:
    case Fail{e}: Fail{e}
    case Done{b}: Done{WireSuccessResp{RespIsAuthenticated{b}}}

def wrap_resp_23(r: Result<&2, &2, W.WireError, Unit>) -> Result<&2, &2, W.WireError, WireResponse>:
  match r:
    case Fail{e}: Fail{e}
    case Done{_}: Done{WireSuccessResp{RespWaitForAuthentication{}}}

def wrap_resp_24(r: Result<&2, &2, W.WireError, U32>) -> Result<&2, &2, W.WireError, WireResponse>:
  match r:
    case Fail{e}: Fail{e}
    case Done{h}: Done{WireSuccessResp{RespGetHeight{h}}}

def wrap_resp_25(r: Result<&2, &2, W.WireError, +List<U32>>) -> Result<&2, &2, W.WireError, WireResponse>:
  match r:
    case Fail{e}: Fail{e}
    case Done{h}: Done{WireSuccessResp{RespGetHeaderForHeight{h}}}

def wrap_resp_26(r: Result<&2, &2, W.WireError, WZ.WireNetwork>) -> Result<&2, &2, W.WireError, WireResponse>:
  match r:
    case Fail{e}: Fail{e}
    case Done{n}: Done{WireSuccessResp{RespGetNetwork{n}}}

def wrap_resp_27(r: Result<&2, &2, W.WireError, +List<U32>>) -> Result<&2, &2, W.WireError, WireResponse>:
  match r:
    case Fail{e}: Fail{e}
    case Done{v}: Done{WireSuccessResp{RespGetVersion{v}}}

def decode_success_body(m: Methods.Method, ctx: WireRespContext, c: Cursor.Cursor) -> Result<&2, &2, W.WireError, WireResponse>:
  match m ctx:
    case Methods.CreateAction{} _: wrap_resp_0(WA.decode_create_action_resp(c))
    case Methods.SignAction{} _: wrap_resp_1(WA.decode_sign_action_resp(c))
    case Methods.AbortAction{} _: wrap_resp_2(WZ.decode_empty(c))
    case Methods.ListActions{} _: wrap_resp_3(WA.decode_list_actions_resp(c))
    case Methods.InternalizeAction{} _: wrap_resp_4(WZ.decode_empty(c))
    case Methods.ListOutputs{} WireRespContext{ext, bal}:
      wrap_resp_5(WA.decode_list_outputs_resp(ext, bal, c))
    case Methods.RelinquishOutput{} _: wrap_resp_6(WZ.decode_empty(c))
    case Methods.GetPublicKey{} _: wrap_resp_7(WC.decode_get_public_key_resp(c))
    case Methods.RevealCounterpartyKeyLinkage{} _: wrap_resp_8(WC.decode_reveal_counterparty_resp(c))
    case Methods.RevealSpecificKeyLinkage{} _: wrap_resp_9(WC.decode_reveal_specific_resp(c))
    case Methods.Encrypt{} _: wrap_resp_10(WC.decode_raw_bytes_resp(c))
    case Methods.Decrypt{} _: wrap_resp_11(WC.decode_raw_bytes_resp(c))
    case Methods.CreateHmac{} _: wrap_resp_12(WC.decode_create_hmac_resp(c))
    case Methods.VerifyHmac{} _: wrap_resp_13(WZ.decode_empty(c))
    case Methods.CreateSignature{} _: wrap_resp_14(WC.decode_raw_bytes_resp(c))
    case Methods.VerifySignature{} _: wrap_resp_15(WZ.decode_empty(c))
    case Methods.AcquireCertificate{} _: wrap_resp_16(WZ.decode_acquire_cert_resp(c))
    case Methods.ListCertificates{} _: wrap_resp_17(WZ.decode_list_certs_resp(c))
    case Methods.ProveCertificate{} _: wrap_resp_18(WZ.decode_prove_cert_resp(c))
    case Methods.RelinquishCertificate{} _: wrap_resp_19(WZ.decode_empty(c))
    case Methods.DiscoverByIdentityKey{} _: wrap_resp_20(WZ.decode_discovery_resp(c))
    case Methods.DiscoverByAttributes{} _: wrap_resp_21(WZ.decode_discovery_resp(c))
    case Methods.IsAuthenticated{} _: wrap_resp_22(WZ.decode_is_auth_resp(c))
    case Methods.WaitForAuthentication{} _: wrap_resp_23(WZ.decode_empty(c))
    case Methods.GetHeight{} _: wrap_resp_24(WZ.decode_u32_only(c))
    case Methods.GetHeaderForHeight{} _: wrap_resp_25(WZ.decode_header80_resp(c))
    case Methods.GetNetwork{} _: wrap_resp_26(WZ.decode_get_network_resp(c))
    case Methods.GetVersion{} _: wrap_resp_27(WZ.decode_get_version_resp(c))

def encode_success_body(ctx: WireRespContext, s: WireSuccess) -> Result<&2, &2, W.WireError, +List<U32>>:
  match ctx s:
    case _ RespCreateAction{v}: WA.encode_create_action_resp(v)
    case _ RespSignAction{v}: WA.encode_sign_action_resp(v)
    case _ RespAbortAction{}: Done{[]}
    case _ RespListActions{v}: WA.encode_list_actions_resp(v)
    case _ RespInternalizeAction{}: Done{[]}
    case WireRespContext{ext, bal} RespListOutputs{v}: WA.encode_list_outputs_resp(ext, bal, v)
    case _ RespRelinquishOutput{}: Done{[]}
    case _ RespGetPublicKey{pk}: WC.encode_get_public_key_resp(pk)
    case _ RespRevealCounterpartyKeyLinkage{v}: WC.encode_reveal_counterparty_resp(v)
    case _ RespRevealSpecificKeyLinkage{v}: WC.encode_reveal_specific_resp(v)
    case _ RespEncrypt{ct}: WC.encode_raw_bytes_resp(ct)
    case _ RespDecrypt{pt}: WC.encode_raw_bytes_resp(pt)
    case _ RespCreateHmac{h}: WC.encode_create_hmac_resp(h)
    case _ RespVerifyHmac{}: Done{[]}
    case _ RespCreateSignature{sig}: WC.encode_raw_bytes_resp(sig)
    case _ RespVerifySignature{}: Done{[]}
    case _ RespAcquireCertificate{c}: WZ.encode_acquire_cert_resp(c)
    case _ RespListCertificates{v}: WZ.encode_list_certs_resp(v)
    case _ RespProveCertificate{kr}: WZ.encode_prove_cert_resp(kr)
    case _ RespRelinquishCertificate{}: Done{[]}
    case _ RespDiscoverByIdentityKey{v}: WZ.encode_discovery_resp(v)
    case _ RespDiscoverByAttributes{v}: WZ.encode_discovery_resp(v)
    case _ RespIsAuthenticated{b}: WZ.encode_is_auth_resp(b)
    case _ RespWaitForAuthentication{}: Done{[]}
    case _ RespGetHeight{h}: WZ.encode_u32_only(h)
    case _ RespGetHeaderForHeight{h}: WZ.encode_header80_resp(h)
    case _ RespGetNetwork{n}: WZ.encode_get_network_resp(n)
    case _ RespGetVersion{v}: WZ.encode_get_version_resp(v)

def dec_resp_frame_res(r: Result<&2, &2, W.WireError, W.WireResponseFrame>, m: Methods.Method, ctx: WireRespContext) -> Result<&2, &2, W.WireError, WireResponse>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.WireRespErr{code, msg, stack}}: Done{WireErrorResp{code, msg, stack}}
    case Done{W.WireRespOk{data}}: decode_success_body(m, ctx, Cursor.Cursor{data})

def decode_response(m: Methods.Method, ctx: WireRespContext, +bytes: +List<U32>) -> Result<&2, &2, W.WireError, WireResponse>:
  dec_resp_frame_res(W.decode_response_frame(bytes), m, ctx)

def enc_resp_ok_res(r: Result<&2, &2, W.WireError, +List<U32>>) -> Result<&2, &2, W.WireError, +List<U32>>:
  match r:
    case Fail{e}: Fail{e}
    case Done{data}: W.encode_response_frame(W.WireRespOk{data})

def encode_response(ctx: WireRespContext, resp: WireResponse) -> Result<&2, &2, W.WireError, +List<U32>>:
  match resp:
    case WireErrorResp{code, msg, stack}: W.encode_response_frame(W.WireRespErr{code, msg, stack})
    case WireSuccessResp{s}: enc_resp_ok_res(encode_success_body(ctx, s))

# --- Canonical roundtrip entrypoints for consumer C/JS bridges ---

def rt_req_enc(r: Result<&2, &2, W.WireError, +List<U32>>, code: U32, orig: +List<U32>) -> Result<&2, &2, W.WireError, CanonicalRequestOut>:
  match r:
    case Fail{e}: Fail{e}
    case Done{bs}: Done{CanonicalRequestOut{code, orig, bs}}

def rt_req_dec(r: Result<&2, &2, W.WireError, WireRequestEnvelope>) -> Result<&2, &2, W.WireError, CanonicalRequestOut>:
  match r:
    case Fail{e}: Fail{e}
    case Done{WireRequestEnvelope{+orig, +req}}:
      rt_req_enc(encode_request(WireRequestEnvelope{orig, req}), W.method_to_code(request_method(req)), orig)

def canonical_roundtrip_request(+bytes: +List<U32>) -> Result<&2, &2, W.WireError, CanonicalRequestOut>:
  rt_req_dec(decode_request(bytes))

def rt_resp_enc(r: Result<&2, &2, W.WireError, +List<U32>>, err_code: U32) -> Result<&2, &2, W.WireError, CanonicalResponseOut>:
  match r:
    case Fail{e}: Fail{e}
    case Done{bs}: Done{CanonicalResponseOut{err_code, bs}}

def resp_error_code(r: WireResponse) -> U32:
  match r:
    case WireSuccessResp{_}: 0
    case WireErrorResp{code, _, _}: code

def rt_resp_dec(r: Result<&2, &2, W.WireError, WireResponse>, ctx: WireRespContext) -> Result<&2, &2, W.WireError, CanonicalResponseOut>:
  match r:
    case Fail{e}: Fail{e}
    case Done{+resp}: rt_resp_enc(encode_response(ctx, resp), resp_error_code(resp))

def rt_resp_method(mm: Maybe<&2, Methods.Method>, +ctx: WireRespContext, bytes: +List<U32>) -> Result<&2, &2, W.WireError, CanonicalResponseOut>:
  match mm:
    case None{}: Fail{W.WireUnknownCallCode{}}
    case Some{m}: rt_resp_dec(decode_response(m, ctx, bytes), ctx)

def canonical_roundtrip_response(call_code: U32, ext_spendable: Bool, is_balance: Bool, +bytes: +List<U32>) -> Result<&2, &2, W.WireError, CanonicalResponseOut>:
  rt_resp_method(W.code_to_method(call_code), WireRespContext{ext_spendable, is_balance}, bytes)
