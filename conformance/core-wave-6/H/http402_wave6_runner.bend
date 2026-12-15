import Base
import ../../../pkgs/primitives/u64.bend as U64
import ../../../pkgs/script/interpreter.bend as Engine
import ../../../pkgs/merkle/spv.bend as Spv
import ../../../pkgs/merkle/spv_package.bend as SpvPackage
import ../../../pkgs/protocols/common.bend as Common
import ../../../pkgs/protocols/http402.bend as Http402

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

def diag_str(d: Common.Diagnostic) -> String:
  match d:
    case Common.Invalid{+why}: String.concat(["err:Invalid:", why])
    case Common.Unsupported{+why}: String.concat(["err:Unsupported:", why])
    case Common.MissingDependency{+why}: String.concat(["err:MissingDependency:", why])
    case Common.UntrustedAnchor{+why}: String.concat(["err:UntrustedAnchor:", why])
    case Common.ResourceLimit{+why}: String.concat(["err:ResourceLimit:", why])

def fmt_u64(r: Result<&2, &2, Common.Diagnostic, U64.U64>) -> String:
  match r:
    case Done{U64.U64{lo, _}}: String.concat(["ok:", u32_hex8(lo)])
    case Fail{e}: diag_str(e)

def fmt_suffix(r: Result<&2, &2, Common.Diagnostic, String>) -> String:
  match r:
    case Done{+s}: String.concat(["ok:", s])
    case Fail{e}: diag_str(e)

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

def mk_req(+scheme_b: +List<U32>, +network_b: +List<U32>, +amount_b: +List<U32>, +asset_b: +List<U32>,
    +pay_to_b: +List<U32>, +chain_b: +List<U32>, +unit_b: +List<U32>, +invoice_b: +List<U32>,
    +script_hex_b: +List<U32>, +expires_b: +List<U32>, +kind_b: +List<U32>) -> Http402.P2pkhRequirements:
  Http402.P2pkhRequirements{
    ascii_str(scheme_b), ascii_str(network_b), ascii_str(amount_b), ascii_str(asset_b),
    ascii_str(pay_to_b), U64.U64{900, 0},
    Http402.P2pkhExtra{ascii_str(chain_b), ascii_str(unit_b), ascii_str(invoice_b),
      ascii_str(script_hex_b), ascii_str(expires_b), ascii_str(kind_b), None{}}
  }

def fixed_req(+amount_b: +List<U32>, +script_hex_b: +List<U32>, +invoice_b: +List<U32>) -> Http402.P2pkhRequirements:
  mk_req([101, 120, 97, 99, 116], [98, 115, 118, 58, 109, 97, 105, 110, 110, 101, 116],
    amount_b, [66, 83, 86], [49, 68, 121, 56, 120, 71, 72, 99, 117, 121, 106, 115, 102, 83, 115, 50, 81, 112, 121, 69, 105, 80, 49, 119, 52, 99, 86, 78, 81, 97, 88, 72, 89, 110],
    [98, 115, 118], [115, 97, 116, 111, 115, 104, 105], invoice_b, script_hex_b,
    [50, 48, 50, 54, 45, 49, 50, 45, 51, 49, 84, 50, 51, 58, 53, 57, 58, 53, 57, 90],
    [112, 50, 112, 107, 104, 45, 114, 97, 119, 116, 120])

def w6h_suffix(+time_b: +List<U32>) -> String:
  fmt_suffix(Http402.simple402_time_suffix(ascii_str(time_b)))

def w6h_simple_challenge(+sats_b: +List<U32>, +server_b: +List<U32>) -> String:
  Http402.simple402_challenge_decision(Http402.Simple402Challenge{ascii_str(sats_b), ascii_str(server_b)})

def w6h_p2pkh_req(+scheme_b: +List<U32>, +network_b: +List<U32>, +amount_b: +List<U32>, +asset_b: +List<U32>,
    +pay_to_b: +List<U32>, +chain_b: +List<U32>, +unit_b: +List<U32>, +invoice_b: +List<U32>,
    +script_hex_b: +List<U32>, +expires_b: +List<U32>, +kind_b: +List<U32>) -> String:
  Http402.p2pkh_requirements_decision(mk_req(scheme_b, network_b, amount_b, asset_b, pay_to_b, chain_b, unit_b, invoice_b, script_hex_b, expires_b, kind_b))

def w6h_p2pkh_base(+amount_b: +List<U32>, +script_hex_b: +List<U32>, +invoice_b: +List<U32>, +rawtx: +List<U32>) -> String:
  fmt_u64(Http402.verify_p2pkh402_payment(fixed_req(amount_b, script_hex_b, invoice_b), rawtx))

def w6h_p2pkh_signed(+amount_b: +List<U32>, +script_hex_b: +List<U32>, +invoice_b: +List<U32>, +rawtx: +List<U32>, +payer_pub: +List<U32>, +sig_der: +List<U32>) -> String:
  fmt_u64(Http402.verify_p2pkh402_signed_payment(fixed_req(amount_b, script_hex_b, invoice_b), rawtx, payer_pub, sig_der))

def w6h_p2pkh_shape(+amount_b: +List<U32>, +accepted_script_b: +List<U32>, +payload_script_b: +List<U32>, +rawtx_hex_b: +List<U32>, +invoice_b: +List<U32>) -> String:
  Http402.p2pkh_payment_decision(Http402.P2pkhPaymentPayload{
    U64.U64{2, 0}, fixed_req(amount_b, accepted_script_b, invoice_b),
    Http402.P2pkhPayload{ascii_str(payload_script_b), ascii_str(rawtx_hex_b)}})

def x402_evidence.profile(p: U32, verified: Bool) -> Http402.SettlementEvidence:
  match p:
    case 2: Http402.SettlementEvidence{Http402.EvidenceSimple402{}, x402_evidence.status(verified)}
    case 3: Http402.SettlementEvidence{Http402.EvidenceP2pkh402{}, x402_evidence.status(verified)}
    case _: Http402.SettlementEvidence{Http402.EvidenceX402{}, x402_evidence.status(verified)}

def x402_evidence.status(verified: Bool) -> Http402.EvidenceStatus:
  match verified:
    case True{}: Http402.EvidenceVerified{}
    case False{}: Http402.EvidenceUnverified{}

def w6h_x402(+challenge_b: +List<U32>, +proof_b: +List<U32>, verified_u32: U32, profile_u32: U32) -> String:
  String.concat([
    Http402.x402_settlement_decision(
      Http402.X402Challenge{ascii_str(challenge_b)},
      Http402.X402Proof{ascii_str(proof_b)},
      x402_evidence.profile(profile_u32, Bool.not(U32.is_eq(verified_u32, 0)))),
    ":local-shape-only-not-acceptance"])

def w6h_simple.run(rh: Result<&2, &2, Spv.SpvError, Spv.BlockHeader>, has_anchor: U32, +base_lo: U32, +anchor_id: +List<U32>,
    +server_priv: +List<U32>, +sender_pub: +List<U32>, +sats_b: +List<U32>, +server_hex_b: +List<U32>,
    +beef_b64_b: +List<U32>, +sender_hex_b: +List<U32>, +nonce_b: +List<U32>, +time_b: +List<U32>, +vout_b: +List<U32>,
    now_lo: U32, now_hi: U32, is_merge_u32: U32) -> String:
  match rh:
    case Fail{_}: "hdr_err"
    case Done{hdr}:
      fmt_u64(Http402.verify_simple402_payment(
        server_priv, sender_pub,
        Http402.Simple402Challenge{ascii_str(sats_b), ascii_str(server_hex_b)},
        Http402.Simple402Paid{ascii_str(beef_b64_b), ascii_str(sender_hex_b), ascii_str(nonce_b), ascii_str(time_b), ascii_str(vout_b)},
        U64.U64{now_lo, now_hi}, Bool.not(U32.is_eq(is_merge_u32, 0)),
        Spv.ChainView{mk_anchor(has_anchor, base_lo, anchor_id), U64.U64{base_lo, 0}, [hdr]}, std_policy()))

def w6h_simple(has_anchor: U32, base_lo: U32, +anchor_id: +List<U32>, +hdr_bytes: +List<U32>,
    +server_priv: +List<U32>, +sender_pub: +List<U32>, +sats_b: +List<U32>, +server_hex_b: +List<U32>,
    +beef_b64_b: +List<U32>, +sender_hex_b: +List<U32>, +nonce_b: +List<U32>, +time_b: +List<U32>, +vout_b: +List<U32>,
    now_lo: U32, now_hi: U32, is_merge_u32: U32) -> String:
  w6h_simple.run(Spv.parse_header(hdr_bytes), has_anchor, base_lo, anchor_id,
    server_priv, sender_pub, sats_b, server_hex_b, beef_b64_b, sender_hex_b, nonce_b, time_b, vout_b,
    now_lo, now_hi, is_merge_u32)
