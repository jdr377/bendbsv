import Base
import ../pkgs/primitives/u64.bend as U64
import ../pkgs/primitives/bytes.bend as Bytes
import ../pkgs/merkle/spv.bend as Spv
import ../pkgs/transactions/beef_wire.bend as BeefWire
import ../pkgs/protocols/common.bend as Common
import ../pkgs/protocols/certificates_real.bend as CertsReal
import ../pkgs/protocols/modules.bend as Modulos
import ../pkgs/protocols/names.bend as Names
import ../pkgs/protocols/identity_tokens.bend as IT
import ../pkgs/protocols/identity_app.bend as IApp
import ../pkgs/protocols/identity_discovery.bend as IDisc
import ../pkgs/protocols/onecolor.bend as OneColor
import ../pkgs/protocols/proof_tokens.bend as PT
import ../pkgs/protocols/token_markets.bend as TM
import ../pkgs/protocols/asset_permissions.bend as AP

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
    case Nil{}: ""
    case Con{h, t}: String.concat([byte_hex(h), bytes_hex(t)])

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

def ascii_str(bs: +List<U32>) -> String:
  match bs:
    case Nil{}: SNil{}
    case Con{h, t}: SCon{Chr{h}, ascii_str(t)}

def diag_kind(d: Common.Diagnostic) -> String:
  match d:
    case Common.Invalid{_}: "Invalid"
    case Common.Unsupported{_}: "Unsupported"
    case Common.MissingDependency{_}: "MissingDependency"
    case Common.UntrustedAnchor{_}: "UntrustedAnchor"
    case Common.ResourceLimit{_}: "ResourceLimit"

def fmt_unit_res(r: Result<&2, &2, Common.Diagnostic, Unit>) -> String:
  match r:
    case Done{_}: "ok"
    case Fail{e}: String.concat(["err:", diag_kind(e)])

def fmt_bytes_res(r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> String:
  match r:
    case Done{bs}: String.concat(["ok:", bytes_hex(bs)])
    case Fail{e}: String.concat(["err:", diag_kind(e)])

def fmt_u32_res(r: Result<&2, &2, Common.Diagnostic, U32>) -> String:
  match r:
    case Done{w}: String.concat(["ok:", u32_hex8(w)])
    case Fail{e}: String.concat(["err:", diag_kind(e)])

def mk_cert(+type_id: +List<U32>, +serial: +List<U32>, +subject: +List<U32>, +certifier: +List<U32>,
    +rev_txid: +List<U32>, rev_vout: U32, +fname: +List<U32>, +fval: +List<U32>, +sig: +List<U32>) -> CertsReal.Certificate:
  CertsReal.Certificate{type_id, serial, subject, certifier, rev_txid, rev_vout, [CertsReal.CertField{fname, fval}], sig}

# 1. names.bend (BRC-174 real BRC-42/43 lock key + DER ECDSA field signature)
def fixture_names_binding(+asserted_id_key: +List<U32>, +key_id_bytes: +List<U32>, +expected_lock_pub: +List<U32>,
    +fields_payload: +List<U32>, +field_sig_der: +List<U32>) -> String:
  fmt_bytes_res(Names.verify_opns_binding(asserted_id_key, ascii_str(key_id_bytes), expected_lock_pub, fields_payload, field_sig_der))

def fixture_names_sig_hex(+sig_hex_bytes: +List<U32>) -> String:
  u32_hex8(Names.signature_hex_state(ascii_str(sig_hex_bytes)))

# 2. identity_tokens.bend (BRC-52 issuer cert, real SPV/BEEF chain proof, ECDSA compliance, dual cert binding)
def fmt_issuer_auth(o: IT.IssuerAuthOutcome) -> String:
  match o:
    case IT.IssuerAuthValid{}: "valid"
    case IT.IssuerAuthInvalid{_}: "invalid"
    case IT.IssuerAuthUnavailable{_}: "unavailable"

def fixture_idtok_issuer_cert(+type_id: +List<U32>, +serial: +List<U32>, +subject: +List<U32>, +certifier: +List<U32>,
    +rev_txid: +List<U32>, rev_vout: U32, +fname: +List<U32>, +fval: +List<U32>, +sig: +List<U32>) -> String:
  fmt_issuer_auth(IT.verify_issuer_certificate(mk_cert(type_id, serial, subject, certifier, rev_txid, rev_vout, fname, fval, sig)))

def fmt_chain_proof(o: IT.ChainProofOutcome) -> String:
  match o:
    case IT.ChainProofValid{}: "valid"
    case IT.ChainProofInvalid{_}: "invalid"
    case IT.ChainProofUnavailable{_}: "unavailable"

def mk_anchor(has_anchor: U32, base_lo: U32, +anchor_id: +List<U32>) -> Spv.AnchorOption:
  match has_anchor:
    case 0: Spv.NoAnchor{}
    case _: Spv.Anchor{Spv.TrustedAnchor{U64.U64{base_lo, 0}, anchor_id}}

def fixture_idtok_chain_proof.run(rh: Result<&2, &2, Spv.SpvError, Spv.BlockHeader>, rb: Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV2>,
    has_anchor: U32, +base_lo: U32, +anchor_id: +List<U32>) -> String:
  match rh rb:
    case Done{hdr} Done{beef}:
      fmt_chain_proof(IT.verify_chain_proof(beef, Spv.ChainView{mk_anchor(has_anchor, base_lo, anchor_id), U64.U64{base_lo, 0}, [hdr]}, Nil{}))
    case _ _:
      "parse_err"

def fixture_idtok_chain_proof(has_anchor: U32, base_lo: U32, +anchor_id: +List<U32>, +hdr_bytes: +List<U32>, +beef_bytes: +List<U32>) -> String:
  fixture_idtok_chain_proof.run(Spv.parse_header(hdr_bytes), BeefWire.deserialize_v2_checked(beef_bytes), has_anchor, base_lo, anchor_id)

def fixture_idtok_compliance(ver: U32, +check_item: +List<U32>, ts_lo: U32, +sig_der: +List<U32>, +attestor_pub: +List<U32>, +digest32: +List<U32>) -> String:
  fmt_unit_res(IT.verify_compliance_attestation(IT.ComplianceAttestation{ver, [check_item], U64.U64{ts_lo, 0}, sig_der}, attestor_pub, digest32))

def fixture_idtok_cert_binding(
    +st: +List<U32>, +ss: +List<U32>, +ssub: +List<U32>, +sc: +List<U32>, +srtx: +List<U32>, srv: U32, +sfn: +List<U32>, +sfv: +List<U32>, +ssig: +List<U32>,
    +input_cert_hash: +List<U32>,
    +rt: +List<U32>, +rs: +List<U32>, +rsub: +List<U32>, +rc: +List<U32>, +rrtx: +List<U32>, rrv: U32, +rfn: +List<U32>, +rfv: +List<U32>, +rsig: +List<U32>,
    +allowed_type: +List<U32>) -> String:
  +scert = mk_cert(st, ss, ssub, sc, srtx, srv, sfn, sfv, ssig)
  +rcert = mk_cert(rt, rs, rsub, rc, rrtx, rrv, rfn, rfv, rsig)
  fmt_unit_res(IT.verify_identity_certificate_binding(scert, input_cert_hash, rcert, [allowed_type]))

# 3. identity_app.bend (BRC-189 real cert + trust anchor weight, ECDSA issuer statement)
def fixture_idapp_cert(+type_id: +List<U32>, +serial: +List<U32>, +subject: +List<U32>, +certifier: +List<U32>,
    +rev_txid: +List<U32>, rev_vout: U32, +fname: +List<U32>, +fval: +List<U32>, +sig: +List<U32>,
    +anchor_key: +List<U32>, anchor_trust: U32, threshold: U32) -> String:
  +cert = mk_cert(type_id, serial, subject, certifier, rev_txid, rev_vout, fname, fval, sig)
  fmt_u32_res(IApp.verify_identity_certificate(cert, IApp.TrustPolicy{threshold, [IApp.TrustAnchor{anchor_key, anchor_trust}]}))

def fixture_idapp_statement(+payload: +List<U32>, +sig_der: +List<U32>, +issuer_pub: +List<U32>) -> String:
  fmt_unit_res(IApp.verify_signed_issuer_statement(payload, sig_der, issuer_pub))

# 4. identity_discovery.bend (BRC-68/169/247/248 real cert + SHA-256 image/script hashes)
def fixture_idisc_cert(+type_id: +List<U32>, +serial: +List<U32>, +subject: +List<U32>, +certifier: +List<U32>,
    +rev_txid: +List<U32>, rev_vout: U32, +fname: +List<U32>, +fval: +List<U32>, +sig: +List<U32>) -> String:
  fmt_unit_res(IDisc.verify_discovery_certificate(mk_cert(type_id, serial, subject, certifier, rev_txid, rev_vout, fname, fval, sig)))

def fixture_idisc_hash.go(is_script: Bool, +data: +List<U32>, +expected: +List<U32>) -> String:
  match is_script:
    case False{}: fmt_unit_res(IDisc.verify_image_sha256(data, expected))
    case True{}: fmt_unit_res(IDisc.verify_output_script_sha256(data, expected))

def fixture_idisc_hash(kind: U32, +data: +List<U32>, +expected: +List<U32>) -> String:
  fixture_idisc_hash.go(U32.is_eq(kind, 1), data, expected)

# 5. onecolor.bend (BRC-162 outpoint + 128-bit conservation + ECDSA)
def fixture_onecolor_transfer(+txid: +List<U32>, vout: U32, in_lo: U32, in_hi: U32, out_lo: U32, out_hi: U32,
    +digest32: +List<U32>, +sig_der: +List<U32>, +signer_pub: +List<U32>) -> String:
  fmt_unit_res(OneColor.verify_signed_onecolor_transfer(
    OneColor.CoinId{txid, vout},
    [OneColor.TokenAmount{U64.U64{in_lo, in_hi}}],
    [OneColor.TokenAmount{U64.U64{out_lo, out_hi}}],
    Nil{}, digest32, sig_der, signer_pub))

# 6. proof_tokens.bend (BRC-114/115/117 ECDSA merkle token, dual cert det token, ECDSA indexing attestation)
def fmt_proof_verify(o: PT.ProofVerifyOutcome) -> String:
  match o:
    case PT.ProofVerifyValid{}: "valid"
    case PT.ProofVerifyInvalid{_}: "invalid"
    case PT.ProofVerifyUnavailable{_}: "unavailable"

def fmt_indexing_attest(o: PT.IndexingAttestOutcome) -> String:
  match o:
    case PT.IndexingAttestValid{}: "valid"
    case PT.IndexingAttestInvalid{_}: "invalid"
    case PT.IndexingAttestUnavailable{_}: "unavailable"

def fixture_pt_merkle_sig(+genesis: +List<U32>, out_idx: U32, +chunk: +List<U32>, +token_id: +List<U32>,
    +signer_pub: +List<U32>, +sig_der: +List<U32>) -> String:
  fmt_proof_verify(PT.verify_proof_token_signature(PT.MerkleTokenClaim{genesis, out_idx, chunk, token_id}, signer_pub, sig_der))

def fixture_pt_id_det_certs(+comm: +List<U32>, +id_bind: +List<U32>, +sh: +List<U32>, +rh: +List<U32>, +ih: +List<U32>,
    +st: +List<U32>, +ss: +List<U32>, +ssub: +List<U32>, +sc: +List<U32>, +srtx: +List<U32>, srv: U32, +sfn: +List<U32>, +sfv: +List<U32>, +ssig: +List<U32>,
    +rt: +List<U32>, +rs: +List<U32>, +rsub: +List<U32>, +rc: +List<U32>, +rrtx: +List<U32>, rrv: U32, +rfn: +List<U32>, +rfv: +List<U32>, +rsig: +List<U32>) -> String:
  fmt_proof_verify(PT.verify_identity_det_claim_certs(
    PT.IdentityDetTokenClaim{comm, id_bind, sh, rh, ih},
    mk_cert(st, ss, ssub, sc, srtx, srv, sfn, sfv, ssig),
    mk_cert(rt, rs, rsub, rc, rrtx, rrv, rfn, rfv, rsig)))

def fixture_pt_indexing(+work: +List<U32>, +dest: +List<U32>, +nonce: +List<U32>, pow_ok: U32,
    +attestor_pub: +List<U32>, +sig_der: +List<U32>) -> String:
  fmt_indexing_attest(PT.verify_indexing_attestation(
    PT.IndexingMintClaim{work, dest, nonce, Bool.not(U32.is_eq(pow_ok, 0))},
    attestor_pub, sig_der))

# 7. token_markets.bend (BRC-125/126/127 ECDSA offer, dual-party settlement + U64 conservation/overflow, accumulating contribution)
def fmt_msign(o: TM.MarketSignOutcome) -> String:
  match o:
    case TM.MarketSignValid{}: "valid"
    case TM.MarketSignInvalid{_}: "invalid"
    case TM.MarketSignUnavailable{_}: "unavailable"

def fmt_msettle(o: TM.MarketSettleOutcome) -> String:
  match o:
    case TM.MarketSettleValid{}: "valid"
    case TM.MarketSettleInvalid{_}: "invalid"
    case TM.MarketSettleUnavailable{_}: "unavailable"

def fixture_tm_offer_sig(+oid: +List<U32>, +aid: +List<U32>, price_lo: U32, price_hi: U32, +sh: +List<U32>, +bh: +List<U32>,
    +seller_pub: +List<U32>, +sig_der: +List<U32>) -> String:
  fmt_msign(TM.verify_signed_exchange_offer(TM.ExchangeOffer{oid, aid, U64.U64{price_lo, price_hi}, sh, bh}, seller_pub, sig_der))

def fixture_tm_settlement(+oid: +List<U32>, +aid: +List<U32>, price_lo: U32, price_hi: U32, +sh: +List<U32>, +bh: +List<U32>,
    +seller_pub: +List<U32>, +seller_sig: +List<U32>, +buyer_pub: +List<U32>, +buyer_sig: +List<U32>,
    in1_lo: U32, in1_hi: U32, in2_lo: U32, in2_hi: U32, out1_lo: U32, out1_hi: U32, out2_lo: U32, out2_hi: U32,
    +stxid: +List<U32>, svout: U32) -> String:
  fmt_msettle(TM.verify_market_settlement(
    TM.ExchangeOffer{oid, aid, U64.U64{price_lo, price_hi}, sh, bh},
    seller_pub, seller_sig, buyer_pub, buyer_sig,
    [U64.U64{in1_lo, in1_hi}, U64.U64{in2_lo, in2_hi}],
    [U64.U64{out1_lo, out1_hi}, U64.U64{out2_lo, out2_hi}],
    stxid, svout))

def fmt_accum(r: Result<&2, &2, Common.Diagnostic, TM.AccumulatingOffer>) -> String:
  match r:
    case Fail{e}: String.concat(["err:", diag_kind(e)])
    case Done{TM.AccumulatingOffer{_, _, U64.U64{alo, _}, _, U64.U64{clo, _}}}:
      String.concat(["ok:", u32_hex8(alo), ":", u32_hex8(clo)])

def fixture_tm_accum(+oid: +List<U32>, +aid: +List<U32>, acc_lo: U32, acc_hi: U32, tgt_lo: U32, tgt_hi: U32,
    cnt_lo: U32, cnt_hi: U32, delta_lo: U32, delta_hi: U32, +pub: +List<U32>, +sig: +List<U32>) -> String:
  fmt_accum(TM.verify_accumulating_contribution(
    TM.AccumulatingOffer{oid, aid, U64.U64{acc_lo, acc_hi}, U64.U64{tgt_lo, tgt_hi}, U64.U64{cnt_lo, cnt_hi}},
    U64.U64{delta_lo, delta_hi}, pub, sig))

# 8. asset_permissions.bend (BRC-165 real ECDSA approval event + outpoint binding)
def mk_scope(code: U32) -> AP.PermScope:
  match code:
    case 0: AP.ScopeAll{}
    case 1: AP.ScopeCollection{}
    case 2: AP.ScopeApp{}
    case 3: AP.ScopeCreator{}
    case 4: AP.ScopeIdentity{}
    case _: AP.ScopeUnknown{}

def fmt_perm(d: AP.PermDecision) -> String:
  match d:
    case AP.Approved{r}: String.concat(["approved:", r])
    case AP.Denied{r}: String.concat(["denied:", r])

def fixture_ap_signed_event(req_scope: U32, ev_scope: U32, +axis_tag: +List<U32>, +axis_val: +List<U32>,
    +approver_pub: +List<U32>, +sig_der: +List<U32>, +asset_txid: +List<U32>, asset_vout: U32) -> String:
  fmt_perm(AP.verify_signed_approval_event(
    AP.PermRequest{AP.ActionView{}, mk_scope(req_scope), [axis_tag], [axis_val]},
    AP.ApprovalEvent{AP.ActionView{}, mk_scope(ev_scope), [axis_val], True{}, [97, 112, 112]},
    approver_pub, sig_der, asset_txid, asset_vout, Modulos.pinned_basket_registry()))
