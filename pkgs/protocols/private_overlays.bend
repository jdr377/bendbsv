import Base
import ./common.bend as Common
import ./private_remittance.bend as Remittance
import ../crypto/brc43_contract.bend as Brc43
import ../merkle/spv.bend as Spv
import ../merkle/spv_package.bend as SpvPackage
import ../transactions/atomic_beef.bend as Atomic
import ../transactions/beef_wire.bend as Wire
import ../transactions/tx_bytes.bend as Tx
import ../primitives/u64.bend as U64
import ../primitives/hash.bend as Hash
import ../primitives/bytes.bend as Bytes
import ./overlay_sessions.bend as Sessions

# ==============================================================================
# BRC-81 / BRC-183 / BRC-195 private-overlay admission and paid-lookup
# recovery boundary (bsv-plan-cat-private-overlays)
# References: ReferenceRepos/BRCs/overlays/0081.md (Private Overlays with P2PKH)
#             ReferenceRepos/BRCs/overlays/0183.md (Strict and Federated Overlays)
#             ReferenceRepos/BRCs/overlays/0195.md (Private Overlay Data and
#               Recoverable Paid Lookup)
#             ReferenceRepos/ts-stack/packages/overlays (cross-check only)
#
# WHAT THIS MODULE IS
#   * BRC-81 (Private Overlays with P2PKH): the private-access admission
#     boundary. A tenant reveals an off-chain secret (`d`) and demonstrates
#     that a public key used for receiving outputs was computed as
#     "the recipient key + hash(d)". The record carries the secret hash `h`,
#     the plaintext secret `d`, and the two SEC-1 compressed public keys.
#     Shape checks ONLY: `h` exactly 32 bytes, both keys 33-byte compressed
#     encodings (prefix 0x02/0x03). Curve membership and the claimed key
#     equation are a crypto duty — port `claim_verify_availability()`.
#     The BRC pins neither the hash function nor the lifting of `h` into the
#     curve equation; see AMBIGUITY in the ledger.
#   * BRC-183 (Strict and Federated Overlays): the declaration boundary. A
#     topic's rules/TM doc must explicitly state one of two models
#     ("Strict Overlay" | "Federated Overlay") and explain the state or
#     collection the statement applies to, plus whether lookup answers are
#     intended to be equivalent or differ by provider. Modeled as a typed
#     declaration record with exact audit strings; nothing else is implied.
#   * BRC-195 (Recoverable Paid Lookup): the acquisition request/result
#     boundary. Records: `Outpoint` ({chain, txid, outputIndex} — shared by
#     the acquire `listing` field and the funding record), `AcquireRequest`,
#     `Challenge` (with the challenged amount within the BRC-100 SatoshiValue
#     range and the recovery deadline at least 86,400 s after the payable
#     deadline, checked), `WalletFundingOperation` (with the 64 KiB Atomic
#     BEEF bound), `Acquired` (the 7 status-binding rules from §7 plus the
#     always-the-saved-quote challenge), and the publication-status
#     transition set (absent -> pending -> {ready | rejected | expired};
#     ready -> unavailable; unavailable -> ready only under verified
#     restoration — an external authenticated event, never decided here).
#
# WHAT THIS MODULE IS NOT
#   * BRC-195 funding evidence uses the BRC-29 derivation and strict Atomic
#     BEEF verifier. The BRC-81 key equation has a separate availability port.
#   * Not a trusted-context factory: authenticated caller identity, claim
#     evaluation, policy and funding-reference verification are the host's;
#     `trusted_context_availability()` is typed Unavailable.
#   * Not a storage layer, clock, HTTP client, or UI. SatoshiValue bounds,
#     byte ceilings and the 86,400 s recovery margin are the only bounds
#     enforced; profile allowances are the selected service's concern.
#   * The `publication-request` / `acquisition` / `wallet-funding` semantic
#     digests rely on a canonical serialization that the BRC does not pin;
#     Hex32 fields are carried opaquely and are never recomputed here.
# ==============================================================================

# ==============================================================================
# Shared helpers
# ==============================================================================

type PrivateError is Data:
  BadSecretHash{}
  BadPubKey{}
  BadModel{}
  BadExpectation{}
  BadTopic{}
  BadScope{}
  BadVersion{}
  BadRequestId{}
  BadService{}
  BadAssetId{}
  BadTxid{}
  BadChain{}
  BadTermsDigest{}
  BadRulesDigest{}
  BadRequestDigest{}
  BadAcquisitionId{}
  BadRecipient{}
  BadSeller{}
  BadBuyer{}
  BadAmount{}
  BadDerivationPrefix{}
  BadDerivationSuffix{}
  BadBeef{}
  BadTimestamp{}
  BadStatusBinding{}
  BadTransition{}
  BadRequestBytes{}

type PrivateOk is Data:
  PrivateOk{}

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

def code_in(+b: U32, +lo: U32, +hi: U32) -> Bool:
  # b in [lo, hi]; wrapping subtraction keeps tiny out-of-range values honest.
  U32.is_lt(U32.sub(b, lo), U32.sub(U32.add(hi, 1), lo))

def exactly_n(+target: Nat, +bs: +List<U32>) -> Bool:
  Nat.is_le(List.length(&2, U32, bs), target) && Nat.is_le(target, List.length(&2, U32, bs))

def at_most_n(+target: Nat, +bs: +List<U32>) -> Bool:
  Nat.is_le(List.length(&2, U32, bs), target)

def list_nonempty(+bs: +List<U32>) -> Bool:
  match bs:
    case Nil{}:
      False{}
    case _:
      True{}

def string_len_bytes.go(+s: String, +acc: Nat) -> Nat:
  match s:
    case SNil{}:
      acc
    case SCon{_, rest}:
      string_len_bytes.go(rest, (acc + 1n : Nat))

def string_len_bytes(+s: String) -> Nat:
  string_len_bytes.go(s, 0n)

def string_nonempty(+s: String) -> Bool:
  Nat.is_le(1n, string_len_bytes(s))

def string_rest_ascii(+s: String, ok: Bool) -> Bool:
  # printable ASCII 32..126 only
  match s:
    case SNil{}:
      ok
    case SCon{c, rest}:
      match c:
        case Chr{x}:
          +pok = code_in(x, 32, 126)
          string_rest_ascii(rest, andb(ok, pok))

def string_printable_nonempty(+s: String) -> Bool:
  andb(string_nonempty(s), string_rest_ascii(s, True{}))

def prefix_ok(+k: +List<U32>) -> Bool:
  # SEC-1 compressed encoding: prefix 0x02 or 0x03.
  match k:
    case Nil{}:
      False{}
    case +h <> _:
      or_bool(U32.is_eq(h, 2), U32.is_eq(h, 3))

def compressed_key_ok(+k: +List<U32>) -> Bool:
  andb(exactly_n(33n, k), prefix_ok(k))

def hex32_ok(+bs: +List<U32>) -> Bool:
  Common.hash32_ok(bs)

def cmp_is_eq(c: Cmp) -> Bool:
  match c:
    case EQ{}:
      True{}
    case _:
      False{}

def cmp_not_lt(c: Cmp) -> Bool:
  match c:
    case LT{}:
      False{}
    case _:
      True{}

def u64_eq(x: U64.U64, y: U64.U64) -> Bool:
  cmp_is_eq(U64.cmp_u64(x, y))

def u64_ge(x: U64.U64, y: U64.U64) -> Bool:
  cmp_not_lt(U64.cmp_u64(x, y))

def u64_is_zero(x: U64.U64) -> Bool:
  U64.is_zero(x)

def u64_le_satoshi_max(x: U64.U64) -> Bool:
  # BRC-100 SatoshiValue: minimum 1, maximum 2100000000000000 (2.1e15).
  u64_ge(U64.U64{1510424576, 488944}, x)

def add_or_badts(r: Result<&2, &2, U64.AmountError, U64.U64>) -> Result<&2, &2, PrivateError, U64.U64>:
  match r:
    case Fail{_}:
      Fail{BadTimestamp{}}
    case Done{v}:
      Done{v}

def u64_add_86400(x: U64.U64) -> Result<&2, &2, PrivateError, U64.U64>:
  add_or_badts(U64.add(x, U64.U64{86400, 0}))

# ==============================================================================
# BRC-81 (Private Overlays with P2PKH) — network access secret claim boundary
# ==============================================================================

type NetworkAccessClaim is Data:
  # d: the off-chain secret; h: its claimed hash; recipient_pubkey/final_pubkey:
  # the recipient SEC-1 key and the claimed final key the secret tweaks it to.
  NetworkAccessClaim{d: +List<U32>, h: +List<U32>, recipient_pubkey: +List<U32>, final_pubkey: +List<U32>}

def claim_ok_pick(h_ok: Bool, r_ok: Bool, f_ok: Bool) -> Result<&2, &2, PrivateError, PrivateOk>:
  match h_ok:
    case False{}:
      Fail{BadSecretHash{}}
    case True{}:
      match r_ok:
        case False{}:
          Fail{BadPubKey{}}
        case True{}:
          match f_ok:
            case False{}:
              Fail{BadPubKey{}}
            case True{}:
              Done{PrivateOk{}}

def claim_ok(+c: NetworkAccessClaim) -> Result<&2, &2, PrivateError, PrivateOk>:
  # BRC-81 §Use Case #1: reveals d; the overlay checks the claimed public key.
  # h exactly 32 bytes (a hash output; the BRC pins neither the hash function
  # nor the lifting into the curve equation — see AMBIGUITY). Both keys
  # 33-byte compressed SEC-1 encodings. `d` is carried verbatim; the BRC pins
  # no rule for it and none is invented. The claim EQUATION is never checked
  # here — it is a crypto duty (port `claim_verify_availability`).
  match c:
    case NetworkAccessClaim{_, h, recipient_pubkey, final_pubkey}:
      +h_ok = exactly_n(32n, h)
      +r_ok = compressed_key_ok(recipient_pubkey)
      +f_ok = compressed_key_ok(final_pubkey)
      claim_ok_pick(h_ok, r_ok, f_ok)

# ==============================================================================
# BRC-183 (Strict and Federated Overlays) — declaration boundary
# ==============================================================================

type OverlayDeclaration is Data:
  OverlayDeclaration{model: String, topic: String, scope: String, expectation: String}

def model_ok(+m: String) -> Bool:
  # Exact audit strings from the BRC-183 definitions.
  String.eq(m, "Strict Overlay") || String.eq(m, "Federated Overlay")

def expectation_ok(+e: String) -> Bool:
  # "whether answers are intended to be equivalent or may differ by provider"
  String.eq(e, "equivalent") || String.eq(e, "differs-by-provider")

def declaration_pick(m_ok: Bool, t_ok: Bool, s_ok: Bool, e_ok: Bool) -> Result<&2, &2, PrivateError, PrivateOk>:
  match m_ok:
    case False{}:
      Fail{BadModel{}}
    case True{}:
      match t_ok:
        case False{}:
          Fail{BadTopic{}}
        case True{}:
          match s_ok:
            case False{}:
              Fail{BadScope{}}
            case True{}:
              match e_ok:
                case False{}:
                  Fail{BadExpectation{}}
                case True{}:
                  Done{PrivateOk{}}

def overlay_declaration_ok(+d: OverlayDeclaration) -> Result<&2, &2, PrivateError, PrivateOk>:
  # BRC-183 §Using the Terms: the topic's rules/TM documentation
  # MUST explicitly state Strict or Federated Overlay and explain the state or
  # collection the term applies to, plus whether answers are equivalent or may
  # differ by provider. The rest of the framework is shared vocabulary and is
  # not enforceable here.
  match d:
    case OverlayDeclaration{model, topic, scope, expectation}:
      +m_ok = model_ok(model)
      +t_ok = string_nonempty(topic)
      +s_ok = string_nonempty(scope)
      +e_ok = expectation_ok(expectation)
      declaration_pick(m_ok, t_ok, s_ok, e_ok)

# ==============================================================================
# BRC-195 (Recoverable Paid Lookup) — outpoints and acquisition requests
# ==============================================================================

type Outpoint is Data:
  # Shared by the acquire `listing` field and the funding record (§3, §7).
  Outpoint{chain: Sessions.Chain, txid: +List<U32>, output_index: U32}

def outpoint_ok_pick(c_ok: Bool, t_ok: Bool) -> Result<&2, &2, PrivateError, PrivateOk>:
  match c_ok:
    case False{}:
      Fail{BadChain{}}
    case True{}:
      match t_ok:
        case False{}:
          Fail{BadTxid{}}
        case True{}:
          Done{PrivateOk{}}

def chain_name_ok(encoded: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Bool:
  match encoded:
    case Fail{_}: False{}
    case Done{+bytes}: list_nonempty(bytes) && at_most_n(1024n, bytes)

def outpoint_ok(+o: Outpoint) -> Result<&2, &2, PrivateError, PrivateOk>:
  match o:
    case Outpoint{Sessions.Chain{network, genesis}, txid, _}:
      +c_ok = hex32_ok(genesis) && chain_name_ok(Common.utf8_encode(Sessions.json_codepoints(network)))
      +t_ok = hex32_ok(txid)
      outpoint_ok_pick(c_ok, t_ok)

type AcquireRequest is Data:
  AcquireRequest{version: U32, request_id: String, service: String, asset_id: +List<U32>, listing: Outpoint, terms_digest: +List<U32>, recipient: +List<U32>, request_bytes: +List<U32>}

def acquire_request_pick(v_ok: Bool, id_ok: Bool, s_ok: Bool, a_ok: Bool, l_res: Result<&2, &2, PrivateError, PrivateOk>, t_ok: Bool, r_ok: Bool, b_ok: Bool) -> Result<&2, &2, PrivateError, PrivateOk>:
  match v_ok:
    case False{}:
      Fail{BadVersion{}}
    case True{}:
      match id_ok:
        case False{}:
          Fail{BadRequestId{}}
        case True{}:
          match s_ok:
            case False{}:
              Fail{BadService{}}
            case True{}:
              match a_ok:
                case False{}:
                  Fail{BadAssetId{}}
                case True{}:
                  match l_res:
                    case Fail{e}:
                      Fail{e}
                    case Done{_}:
                      match t_ok:
                        case False{}:
                          Fail{BadTermsDigest{}}
                        case True{}:
                          match r_ok:
                            case False{}:
                              Fail{BadRecipient{}}
                            case True{}:
                              match b_ok:
                                case False{}:
                                  Fail{BadRequestBytes{}}
                                case True{}:
                                  Done{PrivateOk{}}

def acquire_request_ok(+r: AcquireRequest) -> Result<&2, &2, PrivateError, PrivateOk>:
  # BRC-195 §3: version, requestId (BRC-193 retry-ID constraints — DEPENDENCY
  # on BRC-193, checked nonempty+printable only), service, assetId Hex32,
  # listing outpoint, termsDigest Hex32, recipient identity (33-byte
  # compressed), request bytes (bounded by the smaller selected profile
  # allowance and 4 MiB).
  match r:
    case AcquireRequest{version, request_id, service, asset_id, listing, terms_digest, recipient, request_bytes}:
      +v_ok = U32.is_eq(version, 1)
      +id_ok = string_printable_nonempty(request_id)
      +s_ok = string_printable_nonempty(service)
      +a_ok = hex32_ok(asset_id)
      +l_res = outpoint_ok(listing)
      +t_ok = hex32_ok(terms_digest)
      +r_ok = compressed_key_ok(recipient)
      +b_ok = at_most_n(4194304n, request_bytes)
      acquire_request_pick(v_ok, id_ok, s_ok, a_ok, l_res, t_ok, r_ok, b_ok)

# ==============================================================================
# BRC-195 — challenge (BRC-105-style 402) and funding operation records
# ==============================================================================

def challenge_prefix_ok(+s: String) -> Bool:
  andb(string_printable_nonempty(s), Nat.is_le(string_len_bytes(s), 128n))

def derivation_suffix_ok(+s: String) -> Bool:
  andb(string_printable_nonempty(s), Nat.is_le(string_len_bytes(s), 128n))

type Challenge is Data:
  Challenge{version: U32, acquisition_id: +List<U32>, request_digest: +List<U32>, seller: +List<U32>, buyer: +List<U32>, asset_id: +List<U32>, terms_digest: +List<U32>, satoshis: U64.U64, derivation_prefix: String, acceptance_policy: +List<U32>, rules_digest: +List<U32>, payable_until: U64.U64, recovery_until: U64.U64}

def satoshi_amount_ok(+x: U64.U64) -> Bool:
  # BRC-100 SatoshiValue: minimum 1, maximum 2100000000000000 (2.1e15).
  andb(notb(u64_is_zero(x)), u64_le_satoshi_max(x))

def challenge_ts_check(ts_res: Result<&2, &2, PrivateError, PrivateOk>) -> Result<&2, &2, PrivateError, PrivateOk>:
  match ts_res:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      Done{PrivateOk{}}

def challenge_recovery_cmp(ok: Bool) -> Result<&2, &2, PrivateError, PrivateOk>:
  match ok:
    case True{}:
      Done{PrivateOk{}}
    case False{}:
      Fail{BadTimestamp{}}

def challenge_recovery_pick(need: Result<&2, &2, PrivateError, U64.U64>, recovery_until: U64.U64) -> Result<&2, &2, PrivateError, PrivateOk>:
  match need:
    case Fail{e}:
      Fail{e}
    case Done{v}:
      challenge_recovery_cmp(u64_ge(recovery_until, v))

def challenge_ts_check_go(payable_until: U64.U64, recovery_until: U64.U64) -> Result<&2, &2, PrivateError, PrivateOk>:
  # recoveryUntil >= payableUntil + 86400 (checked).
  +need = u64_add_86400(payable_until)
  challenge_recovery_pick(need, recovery_until)

def challenge_pick(v_ok: Bool, aid_ok: Bool, rd_ok: Bool, s_ok: Bool, b_ok: Bool, a_ok: Bool, t_ok: Bool, amt_ok: Bool, p_ok: Bool, pol_ok: Bool, r_ok: Bool, ts_res: Result<&2, &2, PrivateError, PrivateOk>) -> Result<&2, &2, PrivateError, PrivateOk>:
  match v_ok:
    case False{}:
      Fail{BadVersion{}}
    case True{}:
      match aid_ok:
        case False{}:
          Fail{BadAcquisitionId{}}
        case True{}:
          match rd_ok:
            case False{}:
              Fail{BadRequestDigest{}}
            case True{}:
              match s_ok:
                case False{}:
                  Fail{BadSeller{}}
                case True{}:
                  match b_ok:
                    case False{}:
                      Fail{BadBuyer{}}
                    case True{}:
                      match a_ok:
                        case False{}:
                          Fail{BadAssetId{}}
                        case True{}:
                          match t_ok:
                            case False{}:
                              Fail{BadTermsDigest{}}
                            case True{}:
                              match amt_ok:
                                case False{}:
                                  Fail{BadAmount{}}
                                case True{}:
                                  match p_ok:
                                    case False{}:
                                      Fail{BadDerivationPrefix{}}
                                    case True{}:
                                      match pol_ok:
                                        case False{}:
                                          Fail{BadRulesDigest{}}
                                        case True{}:
                                          match r_ok:
                                            case False{}:
                                              Fail{BadRulesDigest{}}
                                            case True{}:
                                              challenge_ts_check(ts_res)

def challenge_ok(+c: Challenge) -> Result<&2, &2, PrivateError, PrivateOk>:
  # BRC-195 §4: version==1; acquisitionId/requestDigest/assetId/termsDigest/
  # rulesDigest Hex32; seller/buyer compressed keys; the challenged amount is
  # positive and fits the BRC-100 SatoshiValue range; derivationPrefix is a
  # nonempty <=128-char ASCII BRC-29-compatible prefix; acceptancePolicy is
  # present (opaque bytes, nonempty); recoveryUntil >= payableUntil + 86400
  # (checked arithmetic). The challenge MUST be exactly the saved quote
  # (see acquired_ok's equality rule).
  match c:
    case Challenge{version, acquisition_id, request_digest, seller, buyer, asset_id, terms_digest, satoshis, derivation_prefix, acceptance_policy, rules_digest, payable_until, recovery_until}:
      +v_ok = U32.is_eq(version, 1)
      +aid_ok = hex32_ok(acquisition_id)
      +rd_ok = hex32_ok(request_digest)
      +s_ok = compressed_key_ok(seller)
      +b_ok = compressed_key_ok(buyer)
      +a_ok = hex32_ok(asset_id)
      +t_ok = hex32_ok(terms_digest)
      +amt_ok = satoshi_amount_ok(satoshis)
      +p_ok = challenge_prefix_ok(derivation_prefix)
      +pol_ok = list_nonempty(acceptance_policy)
      +r_ok = hex32_ok(rules_digest)
      +ts_res = challenge_ts_check_go(payable_until, recovery_until)
      challenge_pick(v_ok, aid_ok, rd_ok, s_ok, b_ok, a_ok, t_ok, amt_ok, p_ok, pol_ok, r_ok, ts_res)

type WalletFundingOperation is Data:
  WalletFundingOperation{id: +List<U32>, acquisition_id: +List<U32>, funding: Outpoint, buyer: +List<U32>, seller: +List<U32>, satoshis: U64.U64, derivation_prefix: String, derivation_suffix: String, beef: +List<U32>}

def funding_operation_pick(i_ok: Bool, aid_ok: Bool, f_res: Result<&2, &2, PrivateError, PrivateOk>, b_ok: Bool, s_ok: Bool, amt_ok: Bool, p_ok: Bool, x_ok: Bool, bf_ok: Bool) -> Result<&2, &2, PrivateError, PrivateOk>:
  match i_ok:
    case False{}:
      Fail{BadAcquisitionId{}}
    case True{}:
      match aid_ok:
        case False{}:
          Fail{BadAcquisitionId{}}
        case True{}:
          match f_res:
            case Fail{e}:
              Fail{e}
            case Done{_}:
              match b_ok:
                case False{}:
                  Fail{BadBuyer{}}
                case True{}:
                  match s_ok:
                    case False{}:
                      Fail{BadSeller{}}
                    case True{}:
                      match amt_ok:
                        case False{}:
                          Fail{BadAmount{}}
                        case True{}:
                          match p_ok:
                            case False{}:
                              Fail{BadDerivationPrefix{}}
                            case True{}:
                              match x_ok:
                                case False{}:
                                  Fail{BadDerivationSuffix{}}
                                case True{}:
                                  match bf_ok:
                                    case False{}:
                                      Fail{BadBeef{}}
                                    case True{}:
                                      Done{PrivateOk{}}

def wallet_funding_operation_ok(+w: WalletFundingOperation) -> Result<&2, &2, PrivateError, PrivateOk>:
  # BRC-195 §4/§7: ids Hex32; funding outpoint valid; buyer/seller compressed
  # keys; amount positive within the SatoshiValue range; prefix/suffix
  # nonempty <=128 ASCII; the Atomic BEEF bound (at most 64 KiB decoded).
  match w:
    case WalletFundingOperation{id, acquisition_id, funding, buyer, seller, satoshis, derivation_prefix, derivation_suffix, beef}:
      +i_ok = hex32_ok(id)
      +aid_ok = hex32_ok(acquisition_id)
      +f_res = outpoint_ok(funding)
      +b_ok = compressed_key_ok(buyer)
      +s_ok = compressed_key_ok(seller)
      +amt_ok = satoshi_amount_ok(satoshis)
      +p_ok = challenge_prefix_ok(derivation_prefix)
      +x_ok = derivation_suffix_ok(derivation_suffix)
      +bf_ok = list_nonempty(beef) && at_most_n(65536n, beef) && Common.bytes_ok(beef)
      funding_operation_pick(i_ok, aid_ok, f_res, b_ok, s_ok, amt_ok, p_ok, x_ok, bf_ok)

# ==============================================================================
# BRC-195 — Acquired result records (the 7 §7 status-binding rules)
# ==============================================================================

type AcquireStatus is Data:
  Quoted{}
  FundingPending{}
  Funded{}
  DeliveryPending{}
  Delivered{}
  Failed{}
  Expired{}

def acquire_status_str(+s: AcquireStatus) -> String:
  match s:
    case Quoted{}:
      "quoted"
    case FundingPending{}:
      "funding-pending"
    case Funded{}:
      "funded"
    case DeliveryPending{}:
      "delivery-pending"
    case Delivered{}:
      "delivered"
    case Failed{}:
      "failed"
    case Expired{}:
      "expired"

type AcquiredResult is Data:
  # BRC-192 Evidence (opaque here), private lookup context, schema name.
  AcquiredResult{evidence: +List<U32>, context: +List<U32>, schema: String}

type Acquired is Data:
  Acquired{version: U32, acquisition_id: +List<U32>, status: AcquireStatus, recovery_until: U64.U64, challenge: Challenge, funding: Maybe<&2, Outpoint>, reason: Maybe<&2, String>, acceptance: Maybe<&2, +List<U32>>, result: Maybe<&2, AcquiredResult>}

type StatusBind is Data:
  StatusBind{has_funding: Bool, has_acceptance: Bool, has_reason: Bool, has_result: Bool}

def maybe_some_outpoint(+m: Maybe<&2, Outpoint>) -> Bool:
  match m:
    case Some{_}:
      True{}
    case None{}:
      False{}

def maybe_some_bytes(+m: Maybe<&2, +List<U32>>) -> Bool:
  match m:
    case Some{_}:
      True{}
    case None{}:
      False{}

def maybe_some_str(+m: Maybe<&2, String>) -> Bool:
  match m:
    case Some{_}:
      True{}
    case None{}:
      False{}

def maybe_some_result(+m: Maybe<&2, AcquiredResult>) -> Bool:
  match m:
    case Some{_}:
      True{}
    case None{}:
      False{}

def status_quoted_go(fu: Bool, ac: Bool, re: Bool, rs: Bool) -> Result<&2, &2, PrivateError, PrivateOk>:
  # quoted: no funding, no acceptance, no result, no reason.
  match fu:
    case True{}:
      Fail{BadStatusBinding{}}
    case False{}:
      match ac:
        case True{}:
          Fail{BadStatusBinding{}}
        case False{}:
          match re:
            case True{}:
              Fail{BadStatusBinding{}}
            case False{}:
              match rs:
                case True{}:
                  Fail{BadStatusBinding{}}
                case False{}:
                  Done{PrivateOk{}}

def status_funding_pending_go(fu: Bool, rs: Bool) -> Result<&2, &2, PrivateError, PrivateOk>:
  # funding-pending: funding present, no result. (acceptance unspecified.)
  match fu:
    case False{}:
      Fail{BadStatusBinding{}}
    case True{}:
      match rs:
        case True{}:
          Fail{BadStatusBinding{}}
        case False{}:
          Done{PrivateOk{}}

def status_funded_go(fu: Bool, ac: Bool, rs: Bool) -> Result<&2, &2, PrivateError, PrivateOk>:
  # funded / delivery-pending: funding plus acceptance, no result.
  match fu:
    case False{}:
      Fail{BadStatusBinding{}}
    case True{}:
      match ac:
        case False{}:
          Fail{BadStatusBinding{}}
        case True{}:
          match rs:
            case True{}:
              Fail{BadStatusBinding{}}
            case False{}:
              Done{PrivateOk{}}

def status_delivered_go(fu: Bool, ac: Bool, rs: Bool) -> Result<&2, &2, PrivateError, PrivateOk>:
  # delivered: funding, acceptance and result all present.
  match fu:
    case False{}:
      Fail{BadStatusBinding{}}
    case True{}:
      match ac:
        case False{}:
          Fail{BadStatusBinding{}}
        case True{}:
          match rs:
            case False{}:
              Fail{BadStatusBinding{}}
            case True{}:
              Done{PrivateOk{}}

def status_failed_go(re: Bool, rs: Bool) -> Result<&2, &2, PrivateError, PrivateOk>:
  # failed: reason present, no result. (funding/acceptance unconstrained.)
  match re:
    case False{}:
      Fail{BadStatusBinding{}}
    case True{}:
      match rs:
        case True{}:
          Fail{BadStatusBinding{}}
        case False{}:
          Done{PrivateOk{}}

def status_expired_go(re: Bool, fu: Bool, rs: Bool) -> Result<&2, &2, PrivateError, PrivateOk>:
  # expired: reason present, no funding, no result.
  match re:
    case False{}:
      Fail{BadStatusBinding{}}
    case True{}:
      match fu:
        case True{}:
          Fail{BadStatusBinding{}}
        case False{}:
          match rs:
            case True{}:
              Fail{BadStatusBinding{}}
            case False{}:
              Done{PrivateOk{}}

def status_quoted_pick(bind: StatusBind) -> Result<&2, &2, PrivateError, PrivateOk>:
  match bind:
    case StatusBind{has_funding, has_acceptance, has_reason, has_result}:
      status_quoted_go(has_funding, has_acceptance, has_reason, has_result)

def status_funding_pending_pick(bind: StatusBind) -> Result<&2, &2, PrivateError, PrivateOk>:
  match bind:
    case StatusBind{has_funding, _, _, has_result}:
      status_funding_pending_go(has_funding, has_result)

def status_funded_pick(bind: StatusBind) -> Result<&2, &2, PrivateError, PrivateOk>:
  match bind:
    case StatusBind{has_funding, has_acceptance, _, has_result}:
      status_funded_go(has_funding, has_acceptance, has_result)

def status_delivered_pick(bind: StatusBind) -> Result<&2, &2, PrivateError, PrivateOk>:
  match bind:
    case StatusBind{has_funding, has_acceptance, _, has_result}:
      status_delivered_go(has_funding, has_acceptance, has_result)

def status_failed_pick(bind: StatusBind) -> Result<&2, &2, PrivateError, PrivateOk>:
  match bind:
    case StatusBind{_, _, has_reason, has_result}:
      status_failed_go(has_reason, has_result)

def status_expired_pick(bind: StatusBind) -> Result<&2, &2, PrivateError, PrivateOk>:
  match bind:
    case StatusBind{has_funding, _, has_reason, has_result}:
      status_expired_go(has_reason, has_funding, has_result)

def status_bind_pick(status: AcquireStatus, bind: StatusBind) -> Result<&2, &2, PrivateError, PrivateOk>:
  match status:
    case Quoted{}:
      status_quoted_pick(bind)
    case FundingPending{}:
      status_funding_pending_pick(bind)
    case Funded{}:
      status_funded_pick(bind)
    case DeliveryPending{}:
      status_funded_pick(bind)
    case Delivered{}:
      status_delivered_pick(bind)
    case Failed{}:
      status_failed_pick(bind)
    case Expired{}:
      status_expired_pick(bind)

def recovery_matches(r1: U64.U64, r2: U64.U64) -> Bool:
  u64_eq(r1, r2)

def acquired_pick(v_ok: Bool, id_ok: Bool, ch_res: Result<&2, &2, PrivateError, PrivateOk>, ts_ok: Bool, bind_res: Result<&2, &2, PrivateError, PrivateOk>) -> Result<&2, &2, PrivateError, PrivateOk>:
  match v_ok:
    case False{}:
      Fail{BadVersion{}}
    case True{}:
      match id_ok:
        case False{}:
          Fail{BadAcquisitionId{}}
        case True{}:
          match ch_res:
            case Fail{e}:
              Fail{e}
            case Done{_}:
              match ts_ok:
                case False{}:
                  Fail{BadTimestamp{}}
                case True{}:
                  bind_res

def acquired_step(v_ok: Bool, id_ok: Bool, ch_res: Result<&2, &2, PrivateError, PrivateOk>, ts_ok: Bool, status: AcquireStatus, bind: StatusBind) -> Result<&2, &2, PrivateError, PrivateOk>:
  acquired_pick(v_ok, id_ok, ch_res, ts_ok, status_bind_pick(status, bind))

def acquired_after_challenge(v_ok: Bool, id_ok: Bool, ch_res: Result<&2, &2, PrivateError, PrivateOk>, status: AcquireStatus, recovery_until: U64.U64, +challenge: Challenge, +funding: Maybe<&2, Outpoint>, +reason: Maybe<&2, String>, +acceptance: Maybe<&2, +List<U32>>, +result: Maybe<&2, AcquiredResult>) -> Result<&2, &2, PrivateError, PrivateOk>:
  match challenge:
    case Challenge{_, _, _, _, _, _, _, _, _, _, _, _, ch_ru}:
      +ts_ok = recovery_matches(recovery_until, ch_ru)
      acquired_step(v_ok, id_ok, ch_res, ts_ok, status, StatusBind{maybe_some_outpoint(funding), maybe_some_bytes(acceptance), maybe_some_str(reason), maybe_some_result(result)})

def acquired_ok(+a: Acquired) -> Result<&2, &2, PrivateError, PrivateOk>:
  # BRC-195 §5/§7: version==1; acquisitionId Hex32; the embedded challenge is
  # re-checked (the Acquired is always bound to the saved quote; its
  # recoveryUntil MUST equal the challenge's — the least-surprise rule for a
  # field the BRC does not restate, recorded as AMBIGUITY); status binding per
  # the seven §7 rules.
  match a:
    case Acquired{version, acquisition_id, status, recovery_until, +challenge, funding, reason, acceptance, result}:
      +v_ok = U32.is_eq(version, 1)
      +id_ok = hex32_ok(acquisition_id)
      +ch_res = challenge_ok(challenge)
      acquired_after_challenge(v_ok, id_ok, ch_res, status, recovery_until, challenge, funding, reason, acceptance, result)

# ==============================================================================
# BRC-195 — publication-status transitions (§7) and host ports
# ==============================================================================

type PublicationStatus is Data:
  PubStatusAbsent{}
  PubStatusPending{}
  PubStatusReady{}
  PubStatusUnavailable{}
  PubStatusRejected{}
  PubStatusExpired{}

def publication_status_str(+s: PublicationStatus) -> String:
  match s:
    case PubStatusAbsent{}:
      "absent"
    case PubStatusPending{}:
      "pending"
    case PubStatusReady{}:
      "ready"
    case PubStatusUnavailable{}:
      "unavailable"
    case PubStatusRejected{}:
      "rejected"
    case PubStatusExpired{}:
      "expired"

def publication_from_absent(+to: PublicationStatus) -> Result<&2, &2, PrivateError, PrivateOk>:
  match to:
    case PubStatusPending{}:
      Done{PrivateOk{}}
    case _:
      Fail{BadTransition{}}

def publication_from_pending(+to: PublicationStatus) -> Result<&2, &2, PrivateError, PrivateOk>:
  match to:
    case PubStatusReady{}:
      Done{PrivateOk{}}
    case PubStatusRejected{}:
      Done{PrivateOk{}}
    case PubStatusExpired{}:
      Done{PrivateOk{}}
    case _:
      Fail{BadTransition{}}

def publication_from_ready(+to: PublicationStatus) -> Result<&2, &2, PrivateError, PrivateOk>:
  match to:
    case PubStatusUnavailable{}:
      Done{PrivateOk{}}
    case _:
      Fail{BadTransition{}}

def publication_from_unavailable(+to: PublicationStatus) -> Result<&2, &2, PrivateError, PrivateOk>:
  match to:
    case PubStatusReady{}:
      Done{PrivateOk{}}
    case _:
      Fail{BadTransition{}}

def publication_transition_ok(+from: PublicationStatus, +to: PublicationStatus) -> Result<&2, &2, PrivateError, PrivateOk>:
  # BRC-195 §7 publication transitions:
  #   absent  -> pending   (authorized bytes plus durable intent)
  #   pending -> ready     (admission and lookup binding durable)
  #   pending -> rejected  (definitive validation/admission failure)
  #   pending -> expired   (staged-work deadline reached before an external effect)
  #   ready   -> unavailable (protected bytes/binding cannot currently be recovered)
  #   unavailable -> ready (verified restoration of the original bytes — an
  #     external authenticated event; permitted, never decided here)
  # Everything else, including pending -> pending and rejected/expired -> *,
  # is rejected. "Rejected/expired records retain request fences and reasons;
  # duplicate status cannot restart the operation."
  match from:
    case PubStatusAbsent{}:
      publication_from_absent(to)
    case PubStatusPending{}:
      publication_from_pending(to)
    case PubStatusReady{}:
      publication_from_ready(to)
    case PubStatusUnavailable{}:
      publication_from_unavailable(to)
    case PubStatusRejected{}:
      Fail{BadTransition{}}
    case PubStatusExpired{}:
      Fail{BadTransition{}}

# ==============================================================================
# Host ports (trust boundary, crypto, storage, clock, UI — never performed here)
# ==============================================================================

type PrivatePortAvailability is Data:
  PrivateUnavailable{}
  PrivateAvailable{}

def trusted_context_availability() -> PrivatePortAvailability:
  # BRC-195 §1: authenticated caller identity, validated certificate/policy
  # claims, evaluated access partition, selected service/profile and any
  # verified funding reference. An application payload MUST NOT be able to set
  # `authenticated`, `paid`, `recipient` or equivalent trusted facts.
  PrivateUnavailable{}

def claim_verify_availability() -> PrivatePortAvailability:
  # BRC-81: the claimed key equation over off-chain secrets (hash of d,
  # addition into the SEC-1 key space, on-curve verification).
  PrivateUnavailable{}

def funding_verify_availability() -> PrivatePortAvailability:
  PrivateAvailable{}

def publication_store_availability() -> PrivatePortAvailability:
  # BRC-195 §2/§7: optional PrivatePublicationStore — atomic reservation,
  # protected payload persistence, binding to exact public evidence,
  # idempotent completion.
  PrivateUnavailable{}

def acquisition_store_availability() -> PrivatePortAvailability:
  # BRC-195 §1/§7: optional AcquisitionStore — challenges, payment
  # association, frozen asset/terms, delivery material, recovery deadlines.
  PrivateUnavailable{}

# ==============================================================================
# BRC-195 — publication request and result records, funding state machine
# ==============================================================================

type PublishRequest is Data:
  PublishRequest{version: U32, request_id: String, topic: String, asset_id: +List<U32>, schema: String, evidence: +List<U32>, private_values: +List<U32>}

def publish_request_pick(v_ok: Bool, id_ok: Bool, t_ok: Bool, a_ok: Bool, s_ok: Bool, pv_ok: Bool) -> Result<&2, &2, PrivateError, PrivateOk>:
  match v_ok:
    case False{}:
      Fail{BadVersion{}}
    case True{}:
      match id_ok:
        case False{}:
          Fail{BadRequestId{}}
        case True{}:
          match t_ok:
            case False{}:
              Fail{BadTopic{}}
            case True{}:
              match a_ok:
                case False{}:
                  Fail{BadAssetId{}}
                case True{}:
                  match s_ok:
                    case False{}:
                      Fail{BadService{}}
                    case True{}:
                      match pv_ok:
                        case False{}:
                          Fail{BadRequestBytes{}}
                        case True{}:
                          Done{PrivateOk{}}

def publish_request_ok(+p: PublishRequest) -> Result<&2, &2, PrivateError, PrivateOk>:
  # BRC-195 §2: version==1; requestId (BRC-193 retry-ID constraints —
  # DEPENDENCY, printable+nonempty only here); topic (nonempty printable; the
  # BRC pins no further format); assetId an immutable domain asset commitment
  # (Hex32 — the schema defines its preimage, a host concern); schema an
  # installed application validation profile (not executable remote code) —
  # nonempty printable; privateValues at most the advertised bound and at
  # most 1 MiB in this profile; evidence carried opaquely (its verification is
  # the admission pipeline's duty).
  match p:
    case PublishRequest{version, request_id, topic, asset_id, schema, _, private_values}:
      +v_ok = U32.is_eq(version, 1)
      +id_ok = string_printable_nonempty(request_id)
      +t_ok = string_printable_nonempty(topic)
      +a_ok = hex32_ok(asset_id)
      +s_ok = string_printable_nonempty(schema)
      +pv_ok = at_most_n(1048576n, private_values)
      publish_request_pick(v_ok, id_ok, t_ok, a_ok, s_ok, pv_ok)

type PublicationResult is Data:
  PublicationResult{version: U32, publication_id: +List<U32>, txid: +List<U32>, status: PublicationStatus, reason: Maybe<&2, String>, updated_at: U64.U64}

def publication_result_pick(v_ok: Bool, p_ok: Bool, t_ok: Bool, s_ok: Bool, r_ok: Bool) -> Result<&2, &2, PrivateError, PrivateOk>:
  match v_ok:
    case False{}:
      Fail{BadVersion{}}
    case True{}:
      match p_ok:
        case False{}:
          Fail{BadAcquisitionId{}}
        case True{}:
          match t_ok:
            case False{}:
              Fail{BadTxid{}}
            case True{}:
              match s_ok:
                case False{}:
                  Fail{BadStatusBinding{}}
                case True{}:
                  match r_ok:
                    case False{}:
                      Fail{BadStatusBinding{}}
                    case True{}:
                      Done{PrivateOk{}}

def status_not_absent(+s: PublicationStatus) -> Bool:
  match s:
    case PubStatusAbsent{}:
      False{}
    case _:
      True{}

def reason_rule(+s: PublicationStatus, +reason: Maybe<&2, String>) -> Bool:
  # rejected/expired records retain request fences and reasons (BRC-195 §7).
  match s:
    case PubStatusRejected{}:
      maybe_some_str(reason)
    case PubStatusExpired{}:
      maybe_some_str(reason)
    case _:
      True{}

def publication_result_ok(+r: PublicationResult) -> Result<&2, &2, PrivateError, PrivateOk>:
  # BRC-195 §7 (PublicationResult): version==1; publicationId Hex32; txid
  # Hex32; status is one of pending/ready/unavailable/rejected/expired (never
  # absent); rejected/expired records retain their fences and MUST carry a
  # reason. ready requires durable admission+binding — a host duty.
  match r:
    case PublicationResult{version, publication_id, txid, status, reason, _}:
      +v_ok = U32.is_eq(version, 1)
      +p_ok = hex32_ok(publication_id)
      +t_ok = hex32_ok(txid)
      +s_ok = status_not_absent(status)
      +r_ok = reason_rule(status, reason)
      publication_result_pick(v_ok, p_ok, t_ok, s_ok, r_ok)

def funding_from_quoted(+to: AcquireStatus) -> Result<&2, &2, PrivateError, PrivateOk>:
  match to:
    case FundingPending{}:
      Done{PrivateOk{}}
    case Expired{}:
      Done{PrivateOk{}}
    case _:
      Fail{BadTransition{}}

def funding_from_funding_pending(+to: AcquireStatus) -> Result<&2, &2, PrivateError, PrivateOk>:
  match to:
    case Funded{}:
      Done{PrivateOk{}}
    case Failed{}:
      Done{PrivateOk{}}
    case _:
      Fail{BadTransition{}}

def funding_from_funded(+to: AcquireStatus) -> Result<&2, &2, PrivateError, PrivateOk>:
  match to:
    case DeliveryPending{}:
      Done{PrivateOk{}}
    case Failed{}:
      Done{PrivateOk{}}
    case _:
      Fail{BadTransition{}}

def funding_from_delivery_pending(+to: AcquireStatus) -> Result<&2, &2, PrivateError, PrivateOk>:
  match to:
    case Delivered{}:
      Done{PrivateOk{}}
    case Failed{}:
      Done{PrivateOk{}}
    case _:
      Fail{BadTransition{}}
def funding_transition_ok(+from: AcquireStatus, +to: AcquireStatus) -> Result<&2, &2, PrivateError, PrivateOk>:
  # BRC-195 §4/§7 wallet-internalization state machine:
  #   quoted -> funding-pending   (payment bytes persisted before the wallet call)
  #   funding-pending -> funded   (wallet receipt recorded, ledger updated)
  #   funding-pending -> failed   (terminal local rejection, retained)
  #   funded -> delivery-pending  (acceptance recorded; delivery intent queued)
  #   funded -> failed            (retained definitive failure)
  #   delivery-pending -> delivered (protected material issued, ledger closed)
  #   delivery-pending -> failed  (retained definitive failure)
  #   quoted -> expired           (payment never arrived at recoveryUntil)
  # Explicitly rejected: funding-pending/expired/delivered/failed outgoing
  # rewrites, anything *->quoted (a quote is never re-generated under a used
  # request ID), and funded/delivery-pending -> expired (once funded the
  # undelivered obligation remains recoverable beyond recoveryUntil).
  match from:
    case Quoted{}:
      funding_from_quoted(to)
    case FundingPending{}:
      funding_from_funding_pending(to)
    case Funded{}:
      funding_from_funded(to)
    case DeliveryPending{}:
      funding_from_delivery_pending(to)
    case Delivered{}:
      Fail{BadTransition{}}
    case Failed{}:
      Fail{BadTransition{}}
    case Expired{}:
      Fail{BadTransition{}}


# BRC-195 §§4, 7. Values here come from the authenticated endpoint and
# retained quote, independently of the submitted funding operation.
type FundingContext is Data:
  FundingContext{chain: Sessions.Chain, authenticated_buyer: +List<U32>, now: U64.U64}

type VerifiedFundingOutput is Data:
  VerifiedFundingOutput{acquisition_id: +List<U32>, funding: Outpoint, satoshis: U64.U64}

type FundingError is Data:
  FundingRecordInvalid{error: PrivateError}
  FundingBuyerMismatch{}
  FundingQuoteMismatch{}
  FundingChainMismatch{}
  FundingRecoveryExpired{}
  FundingOperationIdMismatch{}
  FundingSellerKeyMismatch{}
  FundingDerivationFailed{error: Common.Diagnostic}
  FundingProofFailed{error: SpvPackage.PackageError}
  FundingSubjectMismatch{}
  FundingOutputAbsent{}
  FundingOutputDuplicate{}
  FundingOutputIndexMismatch{}
  FundingOutputAmountMismatch{}

type FundingMatch is Data:
  FundingMatch{index: U32, output: Tx.TxOutBytes}

# Count script matches before checking amount or outpoint index. In
# particular, a second match with a different amount still invalidates it.
def funding_match_step(matches: Bool, output: Tx.TxOutBytes, index: U32, +found: Maybe<&2, FundingMatch>) -> Result<&2, &2, FundingError, Maybe<&2, FundingMatch>>:
  match matches found:
    case True{} Some{_}: Fail{FundingOutputDuplicate{}}
    case True{} None{}: Done{Some{FundingMatch{index, output}}}
    case False{} _: Done{found}

def find_funding_output(+outputs: +List<Tx.TxOutBytes>, +script: +List<U32>, +index: U32, found: Maybe<&2, FundingMatch>) -> Result<&2, &2, FundingError, FundingMatch>:
  match outputs:
    case Nil{}:
      match found:
        case None{}: Fail{FundingOutputAbsent{}}
        case Some{output}: Done{output}
    case +output <> rest:
      match output:
        case Tx.TxOutBytes{_, lock}:
          do Result<&2, &2, FundingError, FundingMatch>:
            next : Maybe<&2, FundingMatch> <- funding_match_step(Common.bytes_eq(lock, script), output, index, found)
            result : FundingMatch <- find_funding_output(rest, script, U32.add(index, 1), next)
            return result

def verify_funding_output.exact(index_ok: Bool, amount_ok: Bool, verified: VerifiedFundingOutput) -> Result<&2, &2, FundingError, VerifiedFundingOutput>:
  match index_ok amount_ok:
    case False{} _: Fail{FundingOutputIndexMismatch{}}
    case True{} False{}: Fail{FundingOutputAmountMismatch{}}
    case True{} True{}: Done{verified}

def verify_funding_output.amount(amount: Result<&2, &2, Tx.TxWireError, U64.U64>, index_ok: Bool, +quoted: U64.U64, id: +List<U32>, funding: Outpoint) -> Result<&2, &2, FundingError, VerifiedFundingOutput>:
  match amount:
    case Fail{_}: Fail{FundingOutputAmountMismatch{}}
    case Done{actual}: verify_funding_output.exact(index_ok, Common.u64_eq(actual, quoted), VerifiedFundingOutput{id, funding, quoted})

def verify_funding_output(found: Result<&2, &2, FundingError, FundingMatch>, quoted: U64.U64, id: +List<U32>, +funding: Outpoint) -> Result<&2, &2, FundingError, VerifiedFundingOutput>:
  match found funding:
    case Fail{error} _: Fail{error}
    case Done{FundingMatch{index, output}} Outpoint{_, _, claimed_index}:
      verify_funding_output.amount(Tx.sat64(output), U32.is_eq(index, claimed_index), quoted, id, funding)

def verify_funding_subject.tx(found: Maybe<&2, Tx.TransactionBytes>, expected_script: +List<U32>, quoted: U64.U64, id: +List<U32>, funding: Outpoint) -> Result<&2, &2, FundingError, VerifiedFundingOutput>:
  match found:
    case None{}: Fail{FundingSubjectMismatch{}}
    case Some{Tx.TransactionBytes{_, _, outputs, _}}:
      verify_funding_output(find_funding_output(outputs, expected_script, 0, None{}), quoted, id, funding)

def verify_funding_subject.proof(verified: Result<&2, &2, SpvPackage.PackageError, SpvPackage.PackageResult>, beef: Wire.BeefV2, expected_script: +List<U32>, quoted: U64.U64, id: +List<U32>, funding: Outpoint) -> Result<&2, &2, FundingError, VerifiedFundingOutput>:
  match verified beef:
    case Fail{error} _: Fail{FundingProofFailed{error}}
    case Done{SpvPackage.FullSpvVerified{subject, _}} Wire.BeefV2{_, records}:
      verify_funding_subject.tx(Remittance.find_subject_tx(records, subject), expected_script, quoted, id, funding)

def verify_funding_subject.match_id(same: Bool, +parts: Atomic.AtomicParts, expected_script: +List<U32>, quoted: U64.U64, id: +List<U32>, funding: Outpoint, view: Spv.ChainView, policy: SpvPackage.PackagePolicy) -> Result<&2, &2, FundingError, VerifiedFundingOutput>:
  match same parts:
    case False{} _: Fail{FundingSubjectMismatch{}}
    case True{} Atomic.AtomicParts{_, beef}:
      verify_funding_subject.proof(SpvPackage.verify_atomic_wire(Done{parts}, view, policy), beef, expected_script, quoted, id, funding)

def verify_funding_subject.parts(+parts: Atomic.AtomicParts, +funding: Outpoint, expected_script: +List<U32>, quoted: U64.U64, id: +List<U32>, view: Spv.ChainView, policy: SpvPackage.PackagePolicy) -> Result<&2, &2, FundingError, VerifiedFundingOutput>:
  match parts funding:
    case Atomic.AtomicParts{subject, _} Outpoint{_, txid, _}:
      verify_funding_subject.match_id(Common.bytes_eq(subject, txid), parts, expected_script, quoted, id, funding, view, policy)

def verify_funding_subject(parsed: Result<&2, &2, Atomic.AtomicError, Atomic.AtomicParts>, expected_script: +List<U32>, quoted: U64.U64, id: +List<U32>, funding: Outpoint, view: Spv.ChainView, policy: SpvPackage.PackagePolicy) -> Result<&2, &2, FundingError, VerifiedFundingOutput>:
  match parsed:
    case Fail{error}: Fail{FundingProofFailed{SpvPackage.AtomicFailure{error}}}
    case Done{parts}: verify_funding_subject.parts(parts, funding, expected_script, quoted, id, view, policy)

def verify_funding_script(derived: Result<&2, &2, Common.Diagnostic, +List<U32>>, w: WalletFundingOperation, view: Spv.ChainView, policy: SpvPackage.PackagePolicy) -> Result<&2, &2, FundingError, VerifiedFundingOutput>:
  match derived w:
    case Fail{error} _: Fail{FundingDerivationFailed{error}}
    case Done{key} WalletFundingOperation{_, id, funding, _, _, sats, _, _, beef}:
      verify_funding_subject(Atomic.atomic_parse(beef), Remittance.brc29_p2pkh_script(key), sats, id, funding, view, policy)

def verify_funding_seller.matches(matches: Bool, seller_key: +List<U32>, w: WalletFundingOperation, view: Spv.ChainView, policy: SpvPackage.PackagePolicy) -> Result<&2, &2, FundingError, VerifiedFundingOutput>:
  match matches w:
    case False{} _: Fail{FundingSellerKeyMismatch{}}
    case True{} +operation:
      match operation:
        case WalletFundingOperation{_, _, _, buyer, _, _, prefix, suffix, _}:
          verify_funding_script(Remittance.derive_brc29_payment_pubkey(seller_key, buyer, prefix, suffix, True{}), operation, view, policy)

def verify_funding_seller(root: Result<&2, &2, Common.Diagnostic, +List<U32>>, seller: +List<U32>, seller_key: +List<U32>, operation: WalletFundingOperation, view: Spv.ChainView, policy: SpvPackage.PackagePolicy) -> Result<&2, &2, FundingError, VerifiedFundingOutput>:
  match root:
    case Fail{_}: Fail{FundingSellerKeyMismatch{}}
    case Done{pub}: verify_funding_seller.matches(Common.bytes_eq(pub, seller), seller_key, operation, view, policy)

# Canonical BRC-192 field order for the closed BRC-195 wallet-funding body.
# The typed outpoint uses internal BEEF txid order. The JSON body uses display order.
def funding_operation_preimage(acquisition: +List<U32>, funding: Outpoint, seller: +List<U32>) -> String:
  match funding:
    case Outpoint{Sessions.Chain{network, genesis}, txid, index}:
      Sessions.capability_prefix("wallet-funding") ++
        "{\"acquisitionId\":\"" ++ Sessions.hex_encode(acquisition) ++
        "\",\"funding\":{\"chain\":{\"genesisHash\":\"" ++ Sessions.hex_encode(genesis) ++
        "\",\"network\":" ++ Sessions.packet_json_string(network) ++
        "},\"outputIndex\":" ++ Sessions.size_decimal(U64.U64{index, 0}) ++
        ",\"txid\":\"" ++ Sessions.hex_encode(Bytes.reverse(txid)) ++
        "\"},\"seller\":\"" ++ Sessions.hex_encode(seller) ++ "\"}"

def funding_operation_id_ok(encoded: Result<&2, &2, Common.Diagnostic, +List<U32>>, claimed: +List<U32>) -> Bool:
  match encoded:
    case Fail{_}: False{}
    case Done{bytes}: Common.bytes_eq(Hash.sha256(bytes), claimed)

def verify_funding_operation_id(matches: Bool, +seller: +List<U32>, +seller_key: +List<U32>, operation: WalletFundingOperation, view: Spv.ChainView, policy: SpvPackage.PackagePolicy) -> Result<&2, &2, FundingError, VerifiedFundingOutput>:
  match matches:
    case False{}: Fail{FundingOperationIdMismatch{}}
    case True{}: verify_funding_seller(Brc43.counterparty_sec_bytes(seller_key, Brc43.Self{}), seller, seller_key, operation, view, policy)

def verify_funding_binding.apply(buyer_ok: Bool, quote_ok: Bool, chain_ok: Bool, in_recovery: Bool, +seller: +List<U32>, +seller_key: +List<U32>, operation: WalletFundingOperation, view: Spv.ChainView, policy: SpvPackage.PackagePolicy) -> Result<&2, &2, FundingError, VerifiedFundingOutput>:
  match buyer_ok quote_ok chain_ok in_recovery operation:
    case False{} _ _ _ _: Fail{FundingBuyerMismatch{}}
    case True{} False{} _ _ _: Fail{FundingQuoteMismatch{}}
    case True{} True{} False{} _ _: Fail{FundingChainMismatch{}}
    case True{} True{} True{} False{} _: Fail{FundingRecoveryExpired{}}
    case True{} True{} True{} True{} +op:
      match op:
        case WalletFundingOperation{claimed, acquisition, funding, _, _, _, _, _, _}:
          +body = funding_operation_preimage(acquisition, funding, seller)
          verify_funding_operation_id(funding_operation_id_ok(Common.utf8_encode(Sessions.json_codepoints(body)), claimed), seller, seller_key, op, view, policy)

def verify_funding_binding(ctx: FundingContext, quote: Challenge, +operation: WalletFundingOperation, seller_key: +List<U32>, view: Spv.ChainView, policy: SpvPackage.PackagePolicy) -> Result<&2, &2, FundingError, VerifiedFundingOutput>:
  match ctx quote operation:
    case FundingContext{chain, caller, now} Challenge{_, aid, _, +seller, +buyer, _, _, sats, prefix, _, _, _, until} WalletFundingOperation{_, op_aid, Outpoint{op_chain, _, _}, op_buyer, op_seller, op_sats, op_prefix, _, _}:
      +buyer_ok = Common.bytes_eq(caller, buyer) && Common.bytes_eq(op_buyer, buyer)
      +quote_ok = Common.bytes_eq(op_aid, aid) && Common.bytes_eq(op_seller, seller) && Common.u64_eq(op_sats, sats) && String.eq(op_prefix, prefix)
      verify_funding_binding.apply(buyer_ok, quote_ok, Sessions.proposal_chain_equal(chain, op_chain), Common.u64_lt(now, until), seller, seller_key, operation, view, policy)

def verify_paid_lookup_funding.shape(quoted: Result<&2, &2, PrivateError, PrivateOk>, proposed: Result<&2, &2, PrivateError, PrivateOk>, ctx: FundingContext, quote: Challenge, operation: WalletFundingOperation, seller_key: +List<U32>, view: Spv.ChainView, policy: SpvPackage.PackagePolicy) -> Result<&2, &2, FundingError, VerifiedFundingOutput>:
  match quoted proposed:
    case Fail{error} _: Fail{FundingRecordInvalid{error}}
    case Done{_} Fail{error}: Fail{FundingRecordInvalid{error}}
    case Done{_} Done{_}: verify_funding_binding(ctx, quote, operation, seller_key, view, policy)

# The outpoint uses the internal BEEF txid order. A verified output can
# proceed to the quote's release-policy and atomic reservation checks.
def verify_paid_lookup_funding(ctx: FundingContext, +quote: Challenge, +operation: WalletFundingOperation, seller_key: +List<U32>, view: Spv.ChainView, policy: SpvPackage.PackagePolicy) -> Result<&2, &2, FundingError, VerifiedFundingOutput>:
  verify_paid_lookup_funding.shape(challenge_ok(quote), wallet_funding_operation_ok(operation), ctx, quote, operation, seller_key, view, policy)
