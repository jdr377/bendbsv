import Base
import ../primitives/u64.bend as U64
import ../primitives/hash.bend as Hash
import ./common.bend as Common
import ./pay_identifiers.bend as PayIdent
import ../transactions/tx_bytes.bend as TxBytes
import ../transactions/beef_wire.bend as BeefWire
import ../merkle/spv.bend as Spv
import ../merkle/spv_package.bend as SpvPackage

# ==============================================================================
# BRC-27 (DPP), BRC-28 (paymail destination), BRC-54 (hybrid payment mode),
# BRC-55 (HTTPS transport), BRC-70 (paymail receive BEEF)
# (bsv-plan-cat-dpp)
# References: ReferenceRepos/BRCs/payments/0027.md (BRC-27 DPP)
#             ReferenceRepos/BRCs/payments/0028.md (BRC-28 paymail)
#             ReferenceRepos/BRCs/payments/0054.md (BRC-54 Hybrid Payment Mode)
#             ReferenceRepos/BRCs/payments/0055.md (BRC-55 HTTPS transport)
#             ReferenceRepos/BRCs/payments/0070.md (BRC-70 Paymail Receive BEEF)
#
# WHAT THIS MODULE IS
#   * Destination negotiation and remittance RECORDS with version handling:
#     DPP PaymentTerms/Payment/PaymentACK typed records with the pinned
#     required-field checks (network, version, paymentUrl https, memo 50
#     bytes, modes non-empty), payment-destination request/result records
#     (BRC-28 §1/§2), hybrid payment mode records (BRC-54: native output,
#     option count, transaction list, payment/ack mode), and paymail receive
#     bodies (BRC-28 §1.2 rawtx; BRC-70 BEEF).
#   * BRC-70 BEEF submission payloads are checked with the existing checked
#     transaction types: the hex decodes and `BeefWire.deserialize_checked` must accept
#     the whole payload, which also enforces the BEEF version bytes
#     (01 00 be ef) exactly once. Trailing bytes reject.
#   * BRC-28 rawtx payloads are decoded and must parse as a Bitcoin raw
#     transaction (TxBytes.parse_prefix); trailing bytes are tolerated (recorded).
#   * Metadata records (sender, pubkey, signature, note) and the response
#     records (txid) are validated; pubkey reuses the pay_identifiers
#     compressed-identity-key check.
#
# WHAT THIS MODULE IS NOT
#   * No DNS, no HTTPS, no HTTP client: all transport is typed ports
#     (`dns_lookup_availability`, `https_post_availability`) reporting typed
#     unavailable results.
#   * No wallet execution: paying is an adapter (`wallet_execute_availability`);
#     nothing here broadcasts, signs, or fetches.
#   * No identity of the payee beyond the supplied record: parsing a signed
#     structure proves bytes, never permission; originator/beneficiary
#     identity is the host's record, not our inference.
#   * No whole-BRC conformance: BRC-27 §Outputs is deprecated pass-through;
#     token (non-native) outputs of BRC-54 are not shape-checked here (the
#     per-token structures are token-defined, not pinned); BRC-55 is a route
#     table and size limits only (transport, not records); BEEF SPV is not
#     performed (that is a BRC-95/96 adapter).
# ==============================================================================

type DppPortAvailability is Data:
  DppUnavailable{}
  DppAvailable{}

type DestinationOutput is Data:
  DestinationOutput{script: String, satoshis: U64.U64}

type DestinationResult is Data:
  DestinationResult{outputs: +List<DestinationOutput>, reference: String}

type RemittanceMetadata is Data:
  RemittanceMetadata{sender: String, pubkey: String, signature: String, note: Maybe<&2, String>}

type RawtxRequest is Data:
  RawtxRequest{hex: String, metadata: RemittanceMetadata, reference: String}

type BeefRequest is Data:
  BeefRequest{beef: String, metadata: RemittanceMetadata, reference: String}

type RawtxResponse is Data:
  RawtxResponse{txid: String, note: Maybe<&2, String>}

type Beneficiary is Data:
  Beneficiary{name: String, email: String, address: String, payment_reference: String}

type PaymentPolicies is Data:
  PaymentPolicies{required_originator_fields: +List<String>}

type PaymentMode is Data:
  PaymentMode{mode_id: String, description: String}

type PaymentTerms is Data:
  PaymentTerms{network: String, version: String, creation_timestamp: U64.U64, expiration_timestamp: Maybe<&2, U64.U64>, memo: Maybe<&2, String>, payment_url: String, beneficiary: Maybe<&2, Beneficiary>, modes: +List<PaymentMode>, policies: Maybe<&2, PaymentPolicies>}

type Originator is Data:
  Originator{name: String, paymail: Maybe<&2, String>, return_address: Maybe<&2, String>, return_script: Maybe<&2, String>, avatar: Maybe<&2, String>}

type Payment is Data:
  Payment{mode_id: String, mode_payload: String, originator: Maybe<&2, Originator>, memo: Maybe<&2, String>}

type PeerChannel is Data:
  PeerChannel{host: String, token: String, channel_id: String}

type PaymentAck is Data:
  PaymentAck{mode_id: String, mode_payload: String, peer_channel: Maybe<&2, PeerChannel>, redirect_url: Maybe<&2, String>}

type NativeOutput is Data:
  NativeOutput{amount: U64.U64, script: String, description: Maybe<&2, String>}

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

def notb(+b: Bool) -> Bool:
  match b:
    case True{}:
      False{}
    case False{}:
      True{}

def string_nonempty(+s: String) -> Bool:
  match s:
    case SNil{}:
      False{}
    case _:
      True{}

def hex_valid.go(+r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Bool:
  match r:
    case Done{_}:
      True{}
    case Fail{_}:
      False{}

def hex_bytes.go(+r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Maybe<&2, +List<U32>>:
  match r:
    case Done{bs}:
      Some{bs}
    case Fail{_}:
      None{}

def tx_parses.go3(m: Maybe<TxBytes.TransactionPrefix>) -> Bool:
  match m:
    case Some{_}:
      True{}
    case None{}:
      False{}

def beef_parses.go3(r: Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV1>) -> Bool:
  match r:
    case Done{_}:
      True{}
    case Fail{_}:
      False{}

def txid_len.go(ok: Bool, +ps: +List<U32>) -> Bool:
  match ok:
    case False{}:
      False{}
    case True{}:
      PayIdent.all_lower_hex(ps)

def https_url(+s: String) -> Bool:
  PayIdent.cps_starts_with(PayIdent.string_cps(s), [104, 116, 116, 112, 115, 58, 47, 47])
def utf8_bytes(+s: String) -> Nat:
  PayIdent.utf8_byte_len(s)

# --------------------------------------------------------------------------
# Typed records and host ports
# --------------------------------------------------------------------------

def dpp_port_str(+p: DppPortAvailability) -> String:
  match p:
    case DppUnavailable{}:
      "unavailable"
    case DppAvailable{}:
      "available"

# DNS resolution of the paymail host/capability template is an adapter;
# nothing here performs it.
def dns_lookup_availability() -> DppPortAvailability:
  DppUnavailable{}

# HTTPS request execution for the DPP/BRC-28/BRC-70 routes is an adapter;
# nothing here performs it.
def https_post_availability() -> DppPortAvailability:
  DppUnavailable{}

# Wallet execution (transaction authorisation and broadcast) is an adapter;
# nothing here performs it.
def wallet_execute_availability() -> DppPortAvailability:
  DppUnavailable{}

# --------------------------------------------------------------------------
# BRC-28 metadata and destination negotiation (§1.3 / §2)
# --------------------------------------------------------------------------

def metadata_decision.signature(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      "rejected:signature"

def destination_result_decision.list(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      "rejected:script"

def rawtx_request_decision.reference(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      "rejected:reference"

def beef_request_decision.reference(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      "rejected:reference"

def rawtx_response_decision.txid(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      "rejected:txid"

# --------------------------------------------------------------------------
# BRC-27 DPP records
# --------------------------------------------------------------------------

def modes_nonempty(+modes: +List<PaymentMode>) -> Bool:
  Nat.is_le(1n, List.length(&2, PaymentMode, modes))

def payment_terms_decision.beneficiary(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      "rejected:beneficiary"

def payment_decision.originator(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      "rejected:originator"

def payment_ack_decision.peer_channel(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      "rejected:peer-channel"

# --------------------------------------------------------------------------
# BRC-54 Hybrid Payment Mode (checks that do not depend on the token class)
# --------------------------------------------------------------------------

def hybrid_native_output_decision.description(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      "rejected:description"

def hybrid_options_decision.list(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      "rejected:options"

def hybrid_payment_decision.list(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      "rejected:transaction"

def hybrid_ack_decision.list(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      "rejected:transaction-id"

def beneficiary_ok(+b: Beneficiary) -> Bool:
  match b:
    case Beneficiary{name, email, address, payment_reference}:
      andb(andb(string_nonempty(name), string_nonempty(email)), andb(string_nonempty(address), string_nonempty(payment_reference)))

def originator_ok(+m: Maybe<&2, Originator>) -> Bool:
  match m:
    case None{}:
      True{}
    case Some{o}:
      match o:
        case Originator{name, _, _, _, _}:
          string_nonempty(name)

def peer_channel_ok(+m: Maybe<&2, PeerChannel>) -> Bool:
  match m:
    case None{}:
      True{}
    case Some{c}:
      match c:
        case PeerChannel{host, token, channel_id}:
          andb(andb(string_nonempty(host), string_nonempty(token)), string_nonempty(channel_id))

def hybrid_options_ok.go(+ids: +List<String>, ok: Bool) -> Bool:
  match ids:
    case Nil{}:
      ok
    case Con{id, +rest}:
      hybrid_options_ok.go(rest, andb(ok, string_nonempty(id)))

def hex_valid(+s: String) -> Bool:
  hex_valid.go(Common.hex_decode(s))

def hex_bytes(+s: String) -> Maybe<&2, +List<U32>>:
  hex_bytes.go(Common.hex_decode(s))

def tx_parses.go2(+m: Maybe<&2, +List<U32>>) -> Bool:
  match m:
    case Some{bs}:
      tx_parses.go3(TxBytes.parse_prefix(bs))
    case None{}:
      False{}

def beef_parses.go2(+m: Maybe<&2, +List<U32>>) -> Bool:
  match m:
    case Some{bs}:
      beef_parses.go3(BeefWire.deserialize_checked(bs))
    case None{}:
      False{}

def txid_len(+ps: +List<U32>) -> Bool:
  txid_len.go(Nat.is_eq(List.length(&2, U32, ps), 64n), ps)

def memo_ok(+m: Maybe<&2, String>) -> Bool:
  match m:
    case None{}:
      True{}
    case Some{d}:
      Nat.is_le(utf8_bytes(d), 50n)

def description_ok(+m: Maybe<&2, String>) -> Bool:
  match m:
    case None{}:
      True{}
    case Some{d}:
      Nat.is_le(utf8_bytes(d), 100n)

def metadata_decision.pubkey(ok: Bool, +signature: String) -> String:
  match ok:
    case False{}:
      "rejected:pubkey"
    case True{}:
      metadata_decision.signature(string_nonempty(signature))

def rawtx_request_decision.meta(d: String, +reference: String) -> String:
  match d:
    case "accepted":
      rawtx_request_decision.reference(string_nonempty(reference))
    case _:
      d

def beef_request_decision.meta(d: String, +reference: String) -> String:
  match d:
    case "accepted":
      beef_request_decision.reference(string_nonempty(reference))
    case _:
      d

def beneficiary_ok_maybe(+m: Maybe<&2, Beneficiary>) -> Bool:
  match m:
    case None{}:
      True{}
    case Some{b}:
      beneficiary_ok(b)

def payment_decision.mode(ok: Bool, +originator: Maybe<&2, Originator>) -> String:
  match ok:
    case False{}:
      "rejected:mode"
    case True{}:
      payment_decision.originator(originator_ok(originator))

def payment_ack_decision.mode(ok: Bool, +peer_channel: Maybe<&2, PeerChannel>) -> String:
  match ok:
    case False{}:
      "rejected:mode"
    case True{}:
      payment_ack_decision.peer_channel(peer_channel_ok(peer_channel))

def hybrid_options_decision.count(ok: Bool, +ids: +List<String>) -> String:
  match ok:
    case False{}:
      "rejected:options"
    case True{}:
      hybrid_options_decision.list(hybrid_options_ok.go(ids, True{}))

def destination_output_ok(+o: DestinationOutput) -> Bool:
  match o:
    case DestinationOutput{script, _}:
      hex_valid(script)

def hybrid_transactions_ok.go(+txs: +List<String>, ok: Bool) -> Bool:
  match txs:
    case Nil{}:
      ok
    case Con{tx, +rest}:
      hybrid_transactions_ok.go(rest, andb(ok, hex_valid(tx)))

def tx_parses(+s: String) -> Bool:
  tx_parses.go2(hex_bytes(s))

def beef_parses(+s: String) -> Bool:
  beef_parses.go2(hex_bytes(s))

def lower_txid(+s: String) -> Bool:
  txid_len(PayIdent.string_cps(s))

def hybrid_native_output_decision.script(ok: Bool, +description: Maybe<&2, String>) -> String:
  match ok:
    case False{}:
      "rejected:script"
    case True{}:
      hybrid_native_output_decision.description(description_ok(description))

def metadata_decision.sender(ok: Bool, +pubkey: String, +signature: String) -> String:
  match ok:
    case False{}:
      "rejected:sender"
    case True{}:
      metadata_decision.pubkey(PayIdent.is_identity_key_hex(pubkey), signature)

def payment_terms_decision.modes(ok: Bool, +beneficiary: Maybe<&2, Beneficiary>) -> String:
  match ok:
    case False{}:
      "rejected:modes"
    case True{}:
      payment_terms_decision.beneficiary(beneficiary_ok_maybe(beneficiary))

def payment_decision.mode_id(ok: Bool, +mode_payload: String, +originator: Maybe<&2, Originator>) -> String:
  match ok:
    case False{}:
      "rejected:mode-id"
    case True{}:
      payment_decision.mode(string_nonempty(mode_payload), originator)

def payment_ack_decision.mode_id(ok: Bool, +mode_payload: String, +peer_channel: Maybe<&2, PeerChannel>) -> String:
  match ok:
    case False{}:
      "rejected:mode-id"
    case True{}:
      payment_ack_decision.mode(string_nonempty(mode_payload), peer_channel)

def hybrid_options_decision(+option_ids: +List<String>) -> String:
  hybrid_options_decision.count(Nat.is_le(1n, List.length(&2, String, option_ids)), option_ids)

def destination_outputs_ok.go(+outputs: +List<DestinationOutput>, ok: Bool) -> Bool:
  match outputs:
    case Nil{}:
      ok
    case Con{o, +rest}:
      destination_outputs_ok.go(rest, andb(ok, destination_output_ok(o)))

def hybrid_payment_decision.txs(ok: Bool, +transactions: +List<String>) -> String:
  match ok:
    case False{}:
      "rejected:transactions"
    case True{}:
      hybrid_payment_decision.list(hybrid_transactions_ok.go(transactions, True{}))

def hybrid_txid_ok.go(+ids: +List<String>, ok: Bool) -> Bool:
  match ids:
    case Nil{}:
      ok
    case Con{id, +rest}:
      hybrid_txid_ok.go(rest, andb(ok, lower_txid(id)))

def rawtx_response_decision(+r: RawtxResponse) -> String:
  match r:
    case RawtxResponse{txid, _}:
      rawtx_response_decision.txid(lower_txid(txid))

def hybrid_native_output_decision(+o: NativeOutput) -> String:
  match o:
    case NativeOutput{_, script, description}:
      hybrid_native_output_decision.script(hex_valid(script), description)

def metadata_decision(+m: RemittanceMetadata) -> String:
  match m:
    case RemittanceMetadata{sender, pubkey, signature, _}:
      metadata_decision.sender(string_nonempty(sender), pubkey, signature)

def payment_terms_decision.url(ok: Bool, +beneficiary: Maybe<&2, Beneficiary>, +modes: +List<PaymentMode>) -> String:
  match ok:
    case False{}:
      "rejected:payment-url"
    case True{}:
      payment_terms_decision.modes(modes_nonempty(modes), beneficiary)

def payment_decision(+p: Payment) -> String:
  match p:
    case Payment{mode_id, mode_payload, originator, _}:
      payment_decision.mode_id(string_nonempty(mode_id), mode_payload, originator)

def payment_ack_decision(+a: PaymentAck) -> String:
  match a:
    case PaymentAck{mode_id, mode_payload, peer_channel, _}:
      payment_ack_decision.mode_id(string_nonempty(mode_id), mode_payload, peer_channel)

def destination_result_decision.outputs(n: Nat, +outputs: +List<DestinationOutput>) -> String:
  match n:
    case 0n:
      "rejected:outputs"
    case _:
      destination_result_decision.list(destination_outputs_ok.go(outputs, True{}))

def hybrid_payment_decision.option(ok: Bool, +transactions: +List<String>) -> String:
  match ok:
    case False{}:
      "rejected:option-id"
    case True{}:
      hybrid_payment_decision.txs(Nat.is_le(1n, List.length(&2, String, transactions)), transactions)

def hybrid_ack_decision.count(ok: Bool, +transaction_ids: +List<String>) -> String:
  match ok:
    case False{}:
      "rejected:transaction-id"
    case True{}:
      hybrid_ack_decision.list(hybrid_txid_ok.go(transaction_ids, True{}))

def rawtx_request_decision.hex(ok: Bool, +metadata: RemittanceMetadata, +reference: String) -> String:
  match ok:
    case False{}:
      "rejected:hex"
    case True{}:
      rawtx_request_decision.meta(metadata_decision(metadata), reference)

def beef_request_decision.beef(ok: Bool, +metadata: RemittanceMetadata, +reference: String) -> String:
  match ok:
    case False{}:
      "rejected:beef"
    case True{}:
      beef_request_decision.meta(metadata_decision(metadata), reference)

def payment_terms_decision.memo(ok: Bool, +payment_url: String, +beneficiary: Maybe<&2, Beneficiary>, +modes: +List<PaymentMode>) -> String:
  match ok:
    case False{}:
      "rejected:memo"
    case True{}:
      payment_terms_decision.url(https_url(payment_url), beneficiary, modes)

def destination_result_decision.reference(ok: Bool, +outputs: +List<DestinationOutput>) -> String:
  match ok:
    case False{}:
      "rejected:reference"
    case True{}:
      destination_result_decision.outputs(List.length(&2, DestinationOutput, outputs), outputs)

def hybrid_payment_decision(+option_id: String, +transactions: +List<String>) -> String:
  hybrid_payment_decision.option(string_nonempty(option_id), transactions)

def hybrid_ack_decision(+transaction_ids: +List<String>) -> String:
  hybrid_ack_decision.count(Nat.is_le(1n, List.length(&2, String, transaction_ids)), transaction_ids)

def rawtx_request_decision(+r: RawtxRequest) -> String:
  match r:
    case RawtxRequest{hex, metadata, reference}:
      rawtx_request_decision.hex(tx_parses(hex), metadata, reference)

def beef_request_decision(+r: BeefRequest) -> String:
  match r:
    case BeefRequest{beef, metadata, reference}:
      beef_request_decision.beef(beef_parses(beef), metadata, reference)

def payment_terms_decision.version(ok: Bool, +memo: Maybe<&2, String>, +payment_url: String, +beneficiary: Maybe<&2, Beneficiary>, +modes: +List<PaymentMode>) -> String:
  match ok:
    case False{}:
      "rejected:version"
    case True{}:
      payment_terms_decision.memo(memo_ok(memo), payment_url, beneficiary, modes)

def destination_result_decision(+r: DestinationResult) -> String:
  match r:
    case DestinationResult{outputs, reference}:
      destination_result_decision.reference(string_nonempty(reference), outputs)

def payment_terms_decision.network(ok: Bool, +version: String, +memo: Maybe<&2, String>, +payment_url: String, +beneficiary: Maybe<&2, Beneficiary>, +modes: +List<PaymentMode>) -> String:
  match ok:
    case False{}:
      "rejected:network"
    case True{}:
      payment_terms_decision.version(string_nonempty(version), memo, payment_url, beneficiary, modes)

def payment_terms_decision(+t: PaymentTerms) -> String:
  match t:
    case PaymentTerms{network, version, _, _, memo, payment_url, beneficiary, modes, _}:
      payment_terms_decision.network(String.eq(network, "bitcoin-sv"), version, memo, payment_url, beneficiary, modes)

# ==============================================================================
# Real DPP ECDSA Remittance Signatures & BEEF SPV Verification
# (bsv-plan-proto-payments-swaps-real)
# ==============================================================================

def dpp_str_bytes(s: String) -> +List<U32>:
  match s:
    case SNil{}: Nil{}
    case SCon{Chr{c}, rest}: Con{c, dpp_str_bytes(rest)}

def dpp_nonempty(+s: String) -> Bool:
  match s:
    case SNil{}: False{}
    case _: True{}

def verify_dpp_remittance_signature.sig(r: Result<&2, &2, Common.Diagnostic, Bool>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match r:
    case Fail{e}: Fail{e}
    case Done{True{}}: Done{Unit{}}
    case Done{False{}}: Fail{Common.Invalid{"DPP remittance ECDSA signature invalid"}}

def verify_dpp_remittance_signature.gate(ok: Bool, +sender: String, +reference: String, +payload: +List<U32>, +sig_der: +List<U32>, +signer_pub: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match ok:
    case False{}: Fail{Common.Invalid{"invalid DPP remittance fields, byte domain, or signer key"}}
    case True{}:
      +pre = List.append(&2, U32, dpp_str_bytes(String.concat([sender, "|", reference])), payload)
      verify_dpp_remittance_signature.sig(Common.verify_der_ecdsa(Hash.sha256(pre), sig_der, signer_pub, False{}))

def verify_dpp_remittance_signature(+sender: String, +reference: String, +payload: +List<U32>, +sig_der: +List<U32>, +signer_pub: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  +ok = dpp_nonempty(sender) && dpp_nonempty(reference) && Common.bytes_ok(payload) && Common.bytes_ok(sig_der) && Common.sec_compressed_ok(signer_pub)
  verify_dpp_remittance_signature.gate(ok, sender, reference, payload, sig_der, signer_pub)

def verify_dpp_beef_spv.res(r: Result<&2, &2, SpvPackage.PackageError, SpvPackage.PackageResult>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match r:
    case Done{_}: Done{Unit{}}
    case Fail{_}: Fail{Common.Invalid{"DPP BEEF SPV verification failed"}}

def verify_dpp_beef_spv.gate(ok: Bool, +beef_bytes: +List<U32>, +view: Spv.ChainView, +policy: SpvPackage.PackagePolicy) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match ok:
    case False{}: Fail{Common.Invalid{"DPP BEEF byte domain invalid"}}
    case True{}: verify_dpp_beef_spv.res(SpvPackage.verify_beef_spv(beef_bytes, view, policy))

def verify_dpp_beef_spv(+beef_bytes: +List<U32>, +view: Spv.ChainView, +policy: SpvPackage.PackagePolicy) -> Result<&2, &2, Common.Diagnostic, Unit>:
  verify_dpp_beef_spv.gate(Common.bytes_ok(beef_bytes), beef_bytes, view, policy)
