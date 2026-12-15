import Base
import ../pkgs/primitives/u64.bend as U64
import ../pkgs/script/interpreter.bend as Engine
import ../pkgs/merkle/spv.bend as Spv
import ../pkgs/merkle/spv_package.bend as SpvPackage
import ../pkgs/protocols/common.bend as Common
import ../pkgs/protocols/certificates_real.bend as CertsReal
import ../pkgs/protocols/private_remittance.bend as PrivRem
import ../pkgs/protocols/http_payments.bend as HttpPay
import ../pkgs/protocols/http402.bend as Http402
import ../pkgs/protocols/pcw.bend as Pcw
import ../pkgs/protocols/offline_swaps.bend as Swaps
import ../pkgs/protocols/dpp.bend as Dpp
import ../pkgs/protocols/pay_identifiers.bend as PayIdent
import ../pkgs/protocols/airgap.bend as AirGap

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

def fmt_unit(r: Result<&2, &2, Common.Diagnostic, Unit>) -> String:
  match r:
    case Done{_}: "ok"
    case Fail{e}: String.concat(["err:", diag_kind(e)])

def fmt_u64(r: Result<&2, &2, Common.Diagnostic, U64.U64>) -> String:
  match r:
    case Done{U64.U64{lo, _}}: String.concat(["ok:", u32_hex8(lo)])
    case Fail{e}: String.concat(["err:", diag_kind(e)])

def mk_anchor(has_anchor: U32, base_lo: U32, +anchor_id: +List<U32>) -> Spv.AnchorOption:
  match has_anchor:
    case 0: Spv.NoAnchor{}
    case _: Spv.Anchor{Spv.TrustedAnchor{U64.U64{base_lo, 0}, anchor_id}}

def std_policy() -> SpvPackage.PackagePolicy:
  SpvPackage.PackagePolicy{
    Engine.Policy{False{}, True{}, False{}, True{}},
    1000n,
    SpvPackage.UnspecifiedFinality{},
    U64.U64{1, 0},
    True{},
    True{}
  }

def mk_cert(+type_id: +List<U32>, +serial: +List<U32>, +subject: +List<U32>, +certifier: +List<U32>,
    +rev_txid: +List<U32>, rev_vout: U32, +fname: +List<U32>, +fval: +List<U32>, +sig: +List<U32>) -> CertsReal.Certificate:
  CertsReal.Certificate{type_id, serial, subject, certifier, rev_txid, rev_vout, [CertsReal.CertField{fname, fval}], sig}

# 1. private_remittance.bend (BRC-29 & BRC-228)
def fixture_remit_brc29.run(rh: Result<&2, &2, Spv.SpvError, Spv.BlockHeader>, has_anchor: U32, +base_lo: U32, +anchor_id: +List<U32>,
    +recip_priv: +List<U32>, +sender_eph_pub: +List<U32>, +sender_lt_pub: +List<U32>, +prefix_b: +List<U32>, +suffix_b: +List<U32>,
    +out_idx: U32, +min_sats_lo: U32, +atomic_beef: +List<U32>) -> String:
  match rh:
    case Fail{_}: "hdr_err"
    case Done{hdr}:
      fmt_u64(PrivRem.verify_brc29_remittance(
        recip_priv, sender_eph_pub, sender_lt_pub,
        ascii_str(prefix_b), ascii_str(suffix_b), out_idx, U64.U64{min_sats_lo, 0},
        atomic_beef, Spv.ChainView{mk_anchor(has_anchor, base_lo, anchor_id), U64.U64{base_lo, 0}, [hdr]}, std_policy()))

def fixture_remit_brc29(has_anchor: U32, base_lo: U32, +anchor_id: +List<U32>, +hdr_bytes: +List<U32>,
    +recip_priv: +List<U32>, +sender_eph_pub: +List<U32>, +sender_lt_pub: +List<U32>, +prefix_b: +List<U32>, +suffix_b: +List<U32>,
    out_idx: U32, min_sats_lo: U32, +atomic_beef: +List<U32>) -> String:
  fixture_remit_brc29.run(Spv.parse_header(hdr_bytes), has_anchor, base_lo, anchor_id,
    recip_priv, sender_eph_pub, sender_lt_pub, prefix_b, suffix_b, out_idx, min_sats_lo, atomic_beef)

# 2. http_payments.bend (BRC-105)
def fixture_http_pay_brc105.run(rh: Result<&2, &2, Spv.SpvError, Spv.BlockHeader>, has_anchor: U32, +base_lo: U32, +anchor_id: +List<U32>,
    +srv_priv: +List<U32>, +payer_pub: +List<U32>, +sats_b: +List<U32>, +pref_b: +List<U32>, +srv_hex_b: +List<U32>,
    +suf_b: +List<U32>, +tx_b64_b: +List<U32>, +out_idx: U32) -> String:
  match rh:
    case Fail{_}: "hdr_err"
    case Done{hdr}:
      fmt_u64(HttpPay.verify_brc105_payment(
        srv_priv, payer_pub,
        HttpPay.PaymentChallenge{"1.0", ascii_str(sats_b), ascii_str(pref_b), ascii_str(srv_hex_b), None{}},
        HttpPay.ParsedPayment{ascii_str(pref_b), Some{ascii_str(suf_b)}, ascii_str(tx_b64_b)},
        out_idx, Spv.ChainView{mk_anchor(has_anchor, base_lo, anchor_id), U64.U64{base_lo, 0}, [hdr]}, std_policy()))

def fixture_http_pay_brc105(has_anchor: U32, base_lo: U32, +anchor_id: +List<U32>, +hdr_bytes: +List<U32>,
    +srv_priv: +List<U32>, +payer_pub: +List<U32>, +sats_b: +List<U32>, +pref_b: +List<U32>, +srv_hex_b: +List<U32>,
    +suf_b: +List<U32>, +tx_b64_b: +List<U32>, out_idx: U32) -> String:
  fixture_http_pay_brc105.run(Spv.parse_header(hdr_bytes), has_anchor, base_lo, anchor_id,
    srv_priv, payer_pub, sats_b, pref_b, srv_hex_b, suf_b, tx_b64_b, out_idx)

def fixture_http_pay_sig(+payload: +List<U32>, +sig_der: +List<U32>, +payer_pub: +List<U32>) -> String:
  fmt_unit(HttpPay.verify_brc105_payment_signature(payload, sig_der, payer_pub))

# 3. http402.bend (BRC-121 / BRC-166)
def fixture_http402_simple.now_of(m: Maybe<&2, U64.U64>) -> U64.U64:
  match m:
    case Some{v}: v
    case None{}: U64.U64{0, 0}

def fixture_http402_simple.run(rh: Result<&2, &2, Spv.SpvError, Spv.BlockHeader>, has_anchor: U32, +base_lo: U32, +anchor_id: +List<U32>,
    +srv_priv: +List<U32>, +sender_pub: +List<U32>, +sats_b: +List<U32>, +srv_hex_b: +List<U32>,
    +beef_b64_b: +List<U32>, +snd_hex_b: +List<U32>, +nonce_b: +List<U32>, +time_b: +List<U32>, +vout_b: +List<U32>) -> String:
  match rh:
    case Fail{_}: "hdr_err"
    case Done{hdr}:
      fmt_u64(Http402.verify_simple402_payment(
        srv_priv, sender_pub,
        Http402.Simple402Challenge{ascii_str(sats_b), ascii_str(srv_hex_b)},
        Http402.Simple402Paid{ascii_str(beef_b64_b), ascii_str(snd_hex_b), ascii_str(nonce_b), ascii_str(time_b), ascii_str(vout_b)},
        fixture_http402_simple.now_of(HttpPay.decimal_header(ascii_str(time_b))), False{},
        Spv.ChainView{mk_anchor(has_anchor, base_lo, anchor_id), U64.U64{base_lo, 0}, [hdr]}, std_policy()))

def fixture_http402_simple(has_anchor: U32, base_lo: U32, +anchor_id: +List<U32>, +hdr_bytes: +List<U32>,
    +srv_priv: +List<U32>, +sender_pub: +List<U32>, +sats_b: +List<U32>, +srv_hex_b: +List<U32>,
    +beef_b64_b: +List<U32>, +snd_hex_b: +List<U32>, +nonce_b: +List<U32>, +time_b: +List<U32>, +vout_b: +List<U32>) -> String:
  fixture_http402_simple.run(Spv.parse_header(hdr_bytes), has_anchor, base_lo, anchor_id,
    srv_priv, sender_pub, sats_b, srv_hex_b, beef_b64_b, snd_hex_b, nonce_b, time_b, vout_b)

def fixture_http402_p2pkh(+amt_b: +List<U32>, +scr_hex_b: +List<U32>, +rawtx: +List<U32>, +payer_pub: +List<U32>, +sig_der: +List<U32>) -> String:
  fmt_u64(Http402.verify_p2pkh402_signed_payment(
    Http402.P2pkhRequirements{
      "exact", "bsv:mainnet", ascii_str(amt_b), "BSV", "1Dest", U64.U64{300, 0},
      Http402.P2pkhExtra{"bsv", "satoshi", "inv-1", ascii_str(scr_hex_b), "2026-12-31T23:59:59Z", "p2pkh-rawtx", None{}}
    },
    rawtx, payer_pub, sig_der))

# 4. pcw.bend
def fmt_pcw(o: Pcw.PcwOutcome) -> String:
  match o:
    case Pcw.PcwDispatch{op}: String.concat(["dispatch:", Pcw.pcw_op_str(op)])
    case Pcw.PcwMalformed{r}: String.concat(["malformed:", r])
    case Pcw.PcwUnknownOperation{r}: String.concat(["unknown:", r])

def fixture_pcw_policy(+pk: +List<U32>, vmin_lo: U32, vmax_lo: U32, ff_lo: U32, +exp: +List<U32>, +sig: +List<U32>) -> String:
  fmt_pcw(Pcw.verify_signed_policy(Pcw.PolicyRecord{pk, U64.U64{vmin_lo, 0}, U64.U64{vmax_lo, 0}, U64.U64{ff_lo, 0}, exp, sig}))

def fixture_pcw_invoice(+num: +List<U32>, +terms: +List<U32>, +unit: +List<U32>, tot_lo: U32, +ph: +List<U32>, +sig: +List<U32>, +pub: +List<U32>) -> String:
  fmt_pcw(Pcw.verify_signed_invoice(Pcw.InvoiceRecord{num, terms, unit, U64.U64{tot_lo, 0}, ph, None{}, sig}, pub))

def fixture_pcw_channel(prev_seq: U32, next_seq: U32, prev_lt: U32, next_lt: U32,
    ba_lo: U32, ba_hi: U32, bb_lo: U32, bb_hi: U32, cap_lo: U32, cap_hi: U32,
    +htlc_h: +List<U32>, +htlc_pre: +List<U32>, +pub_a: +List<U32>, +sig_a: +List<U32>, +pub_b: +List<U32>, +sig_b: +List<U32>) -> String:
  fmt_unit(Pcw.verify_channel_state_update(
    prev_seq, next_seq, prev_lt, next_lt,
    U64.U64{ba_lo, ba_hi}, U64.U64{bb_lo, bb_hi}, U64.U64{cap_lo, cap_hi},
    htlc_h, htlc_pre, pub_a, sig_a, pub_b, sig_b))

# 5. offline_swaps.bend (BRC-175 & BRC-256)
def fixture_swaps_attest(+topic_b: +List<U32>, +txid_b: +List<U32>, +outs_b: +List<U32>, +sig_der: +List<U32>, +signer_pub: +List<U32>) -> String:
  fmt_unit(Swaps.verify_brc175_attestation_signature(ascii_str(topic_b), ascii_str(txid_b), ascii_str(outs_b), sig_der, signer_pub))

def fixture_swaps_beef.run(rh: Result<&2, &2, Spv.SpvError, Spv.BlockHeader>, has_anchor: U32, +base_lo: U32, +anchor_id: +List<U32>, +beef: +List<U32>) -> String:
  match rh:
    case Fail{_}: "hdr_err"
    case Done{hdr}:
      fmt_unit(Swaps.verify_brc175_bundle_beef(beef, Spv.ChainView{mk_anchor(has_anchor, base_lo, anchor_id), U64.U64{base_lo, 0}, [hdr]}, std_policy()))

def fixture_swaps_beef(has_anchor: U32, base_lo: U32, +anchor_id: +List<U32>, +hdr_bytes: +List<U32>, +beef: +List<U32>) -> String:
  fixture_swaps_beef.run(Spv.parse_header(hdr_bytes), has_anchor, base_lo, anchor_id, beef)

def fixture_swaps_htlc(+pre: +List<U32>, +sha: +List<U32>, +h160: +List<U32>) -> String:
  fmt_unit(Swaps.verify_brc256_htlc_preimage(pre, sha, h160))

def fixture_swaps_msg_sig(+msg_b: +List<U32>, +sig_der: +List<U32>, +signer_pub: +List<U32>) -> String:
  fmt_unit(Swaps.verify_brc256_signed_message(ascii_str(msg_b), sig_der, signer_pub))

def fixture_swaps_timelock(t1: U32, t2: U32, pay_lo: U32, pay_hi: U32, fee_lo: U32, fee_hi: U32, tot_lo: U32, tot_hi: U32) -> String:
  fmt_unit(Swaps.verify_brc256_timelock_conservation(t1, t2, U64.U64{pay_lo, pay_hi}, U64.U64{fee_lo, fee_hi}, U64.U64{tot_lo, tot_hi}))

# 6. dpp.bend
def fixture_dpp_sig(+sender_b: +List<U32>, +ref_b: +List<U32>, +payload: +List<U32>, +sig_der: +List<U32>, +signer_pub: +List<U32>) -> String:
  fmt_unit(Dpp.verify_dpp_remittance_signature(ascii_str(sender_b), ascii_str(ref_b), payload, sig_der, signer_pub))

def fixture_dpp_beef.run(rh: Result<&2, &2, Spv.SpvError, Spv.BlockHeader>, has_anchor: U32, +base_lo: U32, +anchor_id: +List<U32>, +beef: +List<U32>) -> String:
  match rh:
    case Fail{_}: "hdr_err"
    case Done{hdr}:
      fmt_unit(Dpp.verify_dpp_beef_spv(beef, Spv.ChainView{mk_anchor(has_anchor, base_lo, anchor_id), U64.U64{base_lo, 0}, [hdr]}, std_policy()))

def fixture_dpp_beef(has_anchor: U32, base_lo: U32, +anchor_id: +List<U32>, +hdr_bytes: +List<U32>, +beef: +List<U32>) -> String:
  fixture_dpp_beef.run(Spv.parse_header(hdr_bytes), has_anchor, base_lo, anchor_id, beef)

# 7. pay_identifiers.bend
def fixture_payid_cert(+t: +List<U32>, +s: +List<U32>, +sub: +List<U32>, +cf: +List<U32>, +rtx: +List<U32>, rv: U32, +fn: +List<U32>, +fv: +List<U32>, +sig: +List<U32>) -> String:
  fmt_unit(PayIdent.verify_paymail_profile_certificate(mk_cert(t, s, sub, cf, rtx, rv, fn, fv, sig)))

def fixture_payid_req_sig(+uri_b: +List<U32>, +sig_der: +List<U32>, +id_pub: +List<U32>) -> String:
  fmt_unit(PayIdent.verify_signed_payment_request(uri_b, sig_der, id_pub))

# 8. airgap.bend
def fixture_airgap_signed(+payload: +List<U32>, crc: U32, +sig_der: +List<U32>, +signer_pub: +List<U32>) -> String:
  fmt_unit(AirGap.verify_signed_airgap_payload(payload, crc, sig_der, signer_pub))

def fixture_airgap_beef.run(is_atomic: Bool, rh: Result<&2, &2, Spv.SpvError, Spv.BlockHeader>, has_anchor: U32, +base_lo: U32, +anchor_id: +List<U32>, +payload: +List<U32>) -> String:
  match is_atomic rh:
    case _ Fail{_}: "hdr_err"
    case False{} Done{hdr}:
      fmt_unit(AirGap.verify_airgap_beef_payload(payload, Spv.ChainView{mk_anchor(has_anchor, base_lo, anchor_id), U64.U64{base_lo, 0}, [hdr]}, std_policy()))
    case True{} Done{hdr}:
      fmt_unit(AirGap.verify_airgap_atomic_payload(payload, Spv.ChainView{mk_anchor(has_anchor, base_lo, anchor_id), U64.U64{base_lo, 0}, [hdr]}, std_policy()))

def fixture_airgap_beef(is_atomic: U32, has_anchor: U32, base_lo: U32, +anchor_id: +List<U32>, +hdr_bytes: +List<U32>, +payload: +List<U32>) -> String:
  fixture_airgap_beef.run(Bool.not(U32.is_eq(is_atomic, 0)), Spv.parse_header(hdr_bytes), has_anchor, base_lo, anchor_id, payload)
