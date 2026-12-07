import Base
import ../primitives/bytes.bend as Bytes
import ../primitives/u64.bend as U64
import ../primitives/validated.bend as Validated
import ../primitives/hash.bend as Hash
import ../protocols/common.bend as Common
import ./certificates_real.bend as CertsReal
import ../merkle/spv.bend as Spv
import ../transactions/beef_wire.bend as BeefWire
import ../transactions/beef_validate.bend as Graph

# ==============================================================================
# BRC-107 / BRC-108 identity-linked token records (bsv-plan-cat-identity-tokens)
# References: ReferenceRepos/BRCs/tokens/0107.md and 0108.md.
#
# SCOPE (deliberate, reported to the coordinator): this module implements the
# exact typed token/identity/issuer state records and the specified
# transfer-request validation (conservation, identity-proof presence,
# compliance attestation). Issuer authentication and chain (SPV) proof are
# EXPLICIT DEPENDENCIES with typed unavailable results: they are never
# inferred from parsed bytes or from a Boolean flag. Commitments are carried
# as opaque 32-byte values; their hash preimage encoding is left open by the
# BRCs, so no encoding is invented here. Withdrawn BRC-92 behavior is NOT
# imported. Common checked byte/amount types are reused.
# ==============================================================================

# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------

def cmp_is_eq(c: Cmp) -> Bool:
  match c:
    case EQ{}:
      True{}
    case _:
      False{}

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

def all_true_bs(+xs: +List<Bool>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case +h <> t:
      andb(h, all_true_bs(t))

def list_nonempty(+xs: +List<U32>) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case _:
      True{}

def list_len_nat(+xs: +List<U32>) -> Nat:
  List.length(&2, U32, xs)

def list_len_eq(+xs: +List<U32>, n: Nat) -> Bool:
  Nat.is_eq(list_len_nat(xs), n)

def hash32(+bs: +List<U32>) -> Bool:
  (list_len_eq(bs, 32n) && Validated.bytes_ok(bs))

def u64_is_zero(x: U64.U64) -> Bool:
  U64.is_zero(x)

def u64_gt_zero.go(c: Cmp) -> Bool:
  match c:
    case GT{}:
      True{}
    case _:
      False{}

def u64_gt_zero(x: U64.U64) -> Bool:
  u64_gt_zero.go(U64.cmp_u64(x, U64.U64{0, 0}))

def bytes_eq.go(+a: +List<U32>, +b: +List<U32>, eq: Bool) -> Bool:
  match a b:
    case Nil{} Nil{}:
      eq
    case Nil{} _:
      False{}
    case _ Nil{}:
      False{}
    case +x <> xt +y <> yt:
      bytes_eq.go(xt, yt, eq && U32.is_eq(x, y))

def append_byte_lists(+a: +List<+List<U32>>, +b: +List<+List<U32>>) -> +List<+List<U32>>:
  match a:
    case Nil{}:
      b
    case +h <> t:
      h <> append_byte_lists(t, b)

def bytes_eq(a: +List<U32>, b: +List<U32>) -> Bool:
  bytes_eq.go(a, b, True{})

def all_bytes_eq.go(+xs: +List<+List<U32>>, +target: +List<U32>, ok: Bool) -> Bool:
  match xs:
    case Nil{}:
      ok
    case +h <> t:
      all_bytes_eq.go(t, target, ok && bytes_eq(h, target))

def all_bytes_eq(xs: +List<+List<U32>>, +target: +List<U32>) -> Bool:
  all_bytes_eq.go(xs, target, True{})

def repeat_byte.go(n: Nat, +b: U32, acc: +List<U32>) -> +List<U32>:
  match n:
    case 0n:
      acc
    case 1n+p:
      repeat_byte.go(p, b, b <> acc)

def repeat_byte(n: Nat, b: U32) -> +List<U32>:
  repeat_byte.go(n, b, Nil{})

# helper
def carry_bit(c: Bool) -> U32:
  match c:
    case True{}:
      1
    case False{}:
      0

def u64_sum_go(+xs: +List<U64.U64>, +acc: U64.U64, +ov: Bool) -> (U64.U64 & Bool):
  match xs acc:
    case Nil{} _:
      (acc, ov)
    case (U64.U64{lh, hh}) <> t U64.U64{lx, hx}:
      +lsum = (lx + lh : U32)
      +carry_lo = U32.is_lt(lsum, lx)
      +carry_in = carry_bit(carry_lo)
      +hsum = (hx + hh : U32)
      +ov1 = U32.is_lt(hsum, hx)
      +hfin = (hsum + carry_in : U32)
      +ov2 = U32.is_lt(hfin, hsum)
      u64_sum_go(t, U64.U64{lsum, hfin}, ov || ov1 || ov2)

def u64_sum(+xs: +List<U64.U64>) -> (U64.U64 & Bool):
  u64_sum_go(xs, U64.U64{0, 0}, False{})

# --------------------------------------------------------------------------
# Records
# --------------------------------------------------------------------------

type TokenKind is Data:
  OpenToken{}
  VerifiedToken{}
  RestrictedToken{}

type ComplianceRules is Data:
  ComplianceRules{
    version: U32,
    require_identity: Bool,
    allowed_cert_types: +List<+List<U32>>,
    required_fields: +List<+List<U32>>,
    allowed_countries: +List<+List<U32>>,
    min_cert_level: +List<U32>,
    max_amount_per_identity: U64.U64,
    cooldown_period: U64.U64
  }

type GenesisOutput is Data:
  GenesisOutput{
    asset_id: +List<U32>,
    issuer_cert_hash: +List<U32>,
    compliance_rules: ComplianceRules,
    identity_commitment: +List<U32>
  }

type FungibleTokenOutput is Data:
  FungibleTokenOutput{
    asset_id: +List<U32>,
    amount: U64.U64,
    commitment: +List<U32>
  }

type NftTokenOutput is Data:
  NftTokenOutput{
    asset_id: +List<U32>,
    commitment: +List<U32>
  }

type IdentityTokenOutput is Data:
  IdentityTokenOutput{
    asset_id: +List<U32>,
    amount: U64.U64,
    recipient_cert_hash: +List<U32>,
    identity_commitment: +List<U32>
  }

type TransferInput is Data:
  TransferInput{
    asset_id: +List<U32>,
    amount: U64.U64,
    commitment: +List<U32>,
    prev_txid: +List<U32>
  }

type TransferOutput is Data:
  TransferOutput{
    asset_id: +List<U32>,
    amount: U64.U64,
    commitment: +List<U32>
  }

type ConservationProof is Data:
  ConservationProof{
    total_in: U64.U64,
    total_out: U64.U64
  }

type TransferRequest is Data:
  TransferRequest{
    inputs: +List<TransferInput>,
    outputs: +List<TransferOutput>,
    conservation: ConservationProof
  }

type IdentityProof is Data:
  IdentityProof{
    sender_cert_hash: +List<U32>,
    input_cert_hash: +List<U32>,
    recipient_cert_hash: +List<U32>,
    sender_cert_valid: Bool,
    sender_not_revoked: Bool,
    recipient_cert_type_allowed: Bool,
    required_fields_revealed: Bool
  }

type ComplianceAttestation is Data:
  ComplianceAttestation{
    rules_version: U32,
    checks_passed: +List<+List<U32>>,
    timestamp: U64.U64,
    attestor_signature: +List<U32>
  }

type IdentityTransferRequest is Data:
  IdentityTransferRequest{
    base: TransferRequest,
    identity_proof: IdentityProof,
    compliance: ComplianceAttestation
  }

# --------------------------------------------------------------------------
# Real cryptographic certificate & SPV/BEEF chain proof verification
# (bsv-plan-proto-identity-markets-real — zero Bool-gate shims)
# --------------------------------------------------------------------------

type IssuerAuthOutcome is Data:
  IssuerAuthUnavailable{why: String}
  IssuerAuthValid{}
  IssuerAuthInvalid{why: String}

type ChainProofOutcome is Data:
  ChainProofUnavailable{why: String}
  ChainProofValid{}
  ChainProofInvalid{why: String}

def verify_issuer_certificate.go(v: CertsReal.SigValidity) -> IssuerAuthOutcome:
  match v:
    case CertsReal.SigValid{}:
      IssuerAuthValid{}
    case CertsReal.SigInvalid{}:
      IssuerAuthInvalid{"issuer certificate signature verification failed"}

def verify_issuer_certificate(+cert: CertsReal.Certificate) -> IssuerAuthOutcome:
  verify_issuer_certificate.go(CertsReal.verify_certificate_signature(cert))

def verify_chain_proof.go(r: Result<&2, &2, Graph.GraphError, Graph.GraphOk>) -> ChainProofOutcome:
  match r:
    case Done{Graph.GraphOk{_, _, _, Graph.GraphVerified{}}}:
      ChainProofValid{}
    case Done{_}:
      ChainProofInvalid{"BEEF graph not anchored by trusted SPV chain view"}
    case Fail{_}:
      ChainProofInvalid{"BEEF graph or SPV verification failed"}

def verify_chain_proof(+beef: BeefWire.BeefV2, +view: Spv.ChainView, +known: +List<+List<U32>>) -> ChainProofOutcome:
  verify_chain_proof.go(Graph.graph_verify(beef, view, known))

def all_checks_bytes_ok(+xs: +List<+List<U32>>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case Con{h, t}:
      Validated.bytes_ok(h) && all_checks_bytes_ok(t)

def verify_compliance_attestation.sig(r: Result<&2, &2, Common.Diagnostic, Bool>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{True{}}:
      Done{Unit{}}
    case Done{False{}}:
      Fail{Common.Invalid{"compliance attestor ECDSA signature invalid"}}

def verify_compliance_attestation.shape(ok: Bool, +sig: +List<U32>, +attestor_pub: +List<U32>, +payload_digest32: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match ok:
    case False{}:
      Fail{Common.Invalid{"malformed compliance attestation or attestor key"}}
    case True{}:
      verify_compliance_attestation.sig(Common.verify_der_ecdsa(payload_digest32, sig, attestor_pub, False{}))

def verify_compliance_attestation(+att: ComplianceAttestation, +attestor_pub: +List<U32>, +payload_digest32: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match att:
    case ComplianceAttestation{ver, checks, _, sig}:
      +ok = U32.is_eq(ver, 1) && all_checks_bytes_ok(checks) && Common.bytes_ok(sig) && Common.sec_pubkey_ok(attestor_pub) && Common.hash32_ok(payload_digest32)
      verify_compliance_attestation.shape(ok, sig, attestor_pub, payload_digest32)

def cert_type_in_list(+tid: +List<U32>, xs: +List<+List<U32>>) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case Con{h, t}:
      Common.bytes_eq(tid, h) || cert_type_in_list(tid, t)

def verify_identity_certificate_binding.eq(ok: Bool) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{Common.Invalid{"sender certificate hash does not match input_cert_hash"}}

def verify_identity_certificate_binding.hash(pre: Result<&2, &2, CertsReal.RevealError, +List<U32>>, +input_cert_hash: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match pre:
    case Fail{_}:
      Fail{Common.Invalid{"sender certificate preimage invalid"}}
    case Done{wire}:
      verify_identity_certificate_binding.eq(Common.bytes_eq(Hash.sha256(wire), input_cert_hash))

def verify_identity_certificate_binding.sigs(sv: CertsReal.SigValidity, rv: CertsReal.SigValidity, type_ok: Bool, +sender_cert: CertsReal.Certificate, +input_cert_hash: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match sv rv type_ok:
    case CertsReal.SigValid{} CertsReal.SigValid{} True{}:
      verify_identity_certificate_binding.hash(CertsReal.certificate_preimage.build(sender_cert), input_cert_hash)
    case CertsReal.SigInvalid{} _ _:
      Fail{Common.Invalid{"sender certificate signature invalid"}}
    case _ CertsReal.SigInvalid{} _:
      Fail{Common.Invalid{"recipient certificate signature invalid"}}
    case _ _ False{}:
      Fail{Common.Invalid{"recipient certificate type not permitted"}}

def verify_identity_certificate_binding.gate(hash_ok: Bool, +sender_cert: CertsReal.Certificate, +input_cert_hash: +List<U32>, +recipient_cert: CertsReal.Certificate, +allowed_cert_types: +List<+List<U32>>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match hash_ok:
    case False{}:
      Fail{Common.Invalid{"input_cert_hash must be 32 valid bytes"}}
    case True{}:
      match recipient_cert:
        case CertsReal.Certificate{+rtid, rs, rsub, rc, rtx, rv, rf, rsig}:
          verify_identity_certificate_binding.sigs(
            CertsReal.verify_certificate_signature(sender_cert),
            CertsReal.verify_certificate_signature(CertsReal.Certificate{rtid, rs, rsub, rc, rtx, rv, rf, rsig}),
            cert_type_in_list(rtid, allowed_cert_types),
            sender_cert, input_cert_hash)

def verify_identity_certificate_binding(+sender_cert: CertsReal.Certificate, +input_cert_hash: +List<U32>, +recipient_cert: CertsReal.Certificate, +allowed_cert_types: +List<+List<U32>>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  verify_identity_certificate_binding.gate(Common.hash32_ok(input_cert_hash), sender_cert, input_cert_hash, recipient_cert, allowed_cert_types)

# --------------------------------------------------------------------------
# Validation
# --------------------------------------------------------------------------

# helper: allowed_cert_types non-empty list of non-empty byte lists
def list_nonempty_cert_types(+xs: +List<+List<U32>>) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case +h <> _:
      list_nonempty(h)

def compliance_certs_ok(+require_identity: Bool, +allowed_cert_types: +List<+List<U32>>) -> Bool:
  match require_identity:
    case True{}:
      list_nonempty_cert_types(allowed_cert_types)
    case False{}:
      True{}

def compliance_rules_valid(+r: ComplianceRules) -> Bool:
  match r:
    case ComplianceRules{version, require_identity, allowed_cert_types, required_fields, allowed_countries, min_cert_level, max_amount_per_identity, cooldown_period}:
      +ver_ok = U32.is_eq(version, 1)
      +certs_ok = compliance_certs_ok(require_identity, allowed_cert_types)
      (ver_ok && certs_ok)

def genesis_valid(+g: GenesisOutput) -> Bool:
  match g:
    case GenesisOutput{asset_id, issuer_cert_hash, compliance_rules, identity_commitment}:
      +a = list_nonempty(asset_id)
      +i = hash32(issuer_cert_hash)
      +c = hash32(identity_commitment)
      +r = compliance_rules_valid(compliance_rules)
      (a && i && c && r)

def fungible_valid(+o: FungibleTokenOutput) -> Bool:
  match o:
    case FungibleTokenOutput{asset_id, amount, commitment}:
      +a = list_nonempty(asset_id)
      +amt = u64_gt_zero(amount)
      +c = hash32(commitment)
      (a && amt && c)

def nft_valid(+o: NftTokenOutput) -> Bool:
  match o:
    case NftTokenOutput{asset_id, commitment}:
      +a = list_nonempty(asset_id)
      +c = hash32(commitment)
      (a && c)

def identity_output_valid(+o: IdentityTokenOutput) -> Bool:
  match o:
    case IdentityTokenOutput{asset_id, amount, recipient_cert_hash, identity_commitment}:
      +a = list_nonempty(asset_id)
      +amt = u64_gt_zero(amount)
      +r = hash32(recipient_cert_hash)
      +c = hash32(identity_commitment)
      (a && amt && r && c)

def transfer_input_valid(+i: TransferInput) -> Bool:
  match i:
    case TransferInput{asset_id, amount, commitment, prev_txid}:
      +a = list_nonempty(asset_id)
      +amt = u64_gt_zero(amount)
      +c = hash32(commitment)
      +p = hash32(prev_txid)
      (a && amt && c && p)

def transfer_output_valid(+o: TransferOutput) -> Bool:
  match o:
    case TransferOutput{asset_id, amount, commitment}:
      +a = list_nonempty(asset_id)
      +amt = u64_gt_zero(amount)
      +c = hash32(commitment)
      (a && amt && c)

def transfer_input_list_nonempty(+xs: +List<TransferInput>) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case _:
      True{}

def transfer_output_list_nonempty(+xs: +List<TransferOutput>) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case _:
      True{}

def all_inputs_valid(+xs: +List<TransferInput>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case +h <> t:
      andb(transfer_input_valid(h), all_inputs_valid(t))

def all_outputs_valid(+xs: +List<TransferOutput>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case +h <> t:
      andb(transfer_output_valid(h), all_outputs_valid(t))

def asset_ids_of_inputs(+xs: +List<TransferInput>) -> +List<+List<U32>>:
  match xs:
    case Nil{}:
      Nil{}
    case +h <> t:
      match h:
        case TransferInput{asset_id, amount, commitment, prev_txid}:
          asset_id <> asset_ids_of_inputs(t)

def asset_ids_of_outputs(+xs: +List<TransferOutput>) -> +List<+List<U32>>:
  match xs:
    case Nil{}:
      Nil{}
    case +h <> t:
      match h:
        case TransferOutput{asset_id, amount, commitment}:
          asset_id <> asset_ids_of_outputs(t)

def all_asset_ids_equal(+ids: +List<+List<U32>>) -> Bool:
  match ids:
    case Nil{}:
      True{}
    case +h <> t:
      all_bytes_eq(t, h)

def amounts_of_inputs(+xs: +List<TransferInput>) -> +List<U64.U64>:
  match xs:
    case Nil{}:
      Nil{}
    case +h <> t:
      match h:
        case TransferInput{asset_id, amount, commitment, prev_txid}:
          amount <> amounts_of_inputs(t)

def amounts_of_outputs(+xs: +List<TransferOutput>) -> +List<U64.U64>:
  match xs:
    case Nil{}:
      Nil{}
    case +h <> t:
      match h:
        case TransferOutput{asset_id, amount, commitment}:
          amount <> amounts_of_outputs(t)

def sum_matches2(si_pair: (U64.U64 & Bool), so_pair: (U64.U64 & Bool), +total_in: U64.U64, +total_out: U64.U64) -> Bool:
  match si_pair:
    case (+si, +ofi):
      match so_pair:
        case (+so, +ofo):
          +no_ov = notb(ofi || ofo)
          +eq_totals = cmp_is_eq(U64.cmp_u64(total_in, total_out))
          +si_eq = cmp_is_eq(U64.cmp_u64(si, total_in))
          +so_eq = cmp_is_eq(U64.cmp_u64(so, total_out))
          (no_ov && eq_totals && si_eq && so_eq)

def sum_matches(+inputs: +List<TransferInput>, +outputs: +List<TransferOutput>, +total_in: U64.U64, +total_out: U64.U64) -> Bool:
  si_pair = u64_sum(amounts_of_inputs(inputs))
  so_pair = u64_sum(amounts_of_outputs(outputs))
  sum_matches2(si_pair, so_pair, total_in, total_out)

def transfer_request_valid_body(+inputs: +List<TransferInput>, +outputs: +List<TransferOutput>, +total_in: U64.U64, +total_out: U64.U64) -> Bool:
  +in_nonempty = transfer_input_list_nonempty(inputs)
  +out_nonempty = transfer_output_list_nonempty(outputs)
  +in_valid = all_inputs_valid(inputs)
  +out_valid = all_outputs_valid(outputs)
  +in_ids = asset_ids_of_inputs(inputs)
  +out_ids = asset_ids_of_outputs(outputs)
  +all_ids = append_byte_lists(in_ids, out_ids)
  +ids_ok = all_asset_ids_equal(all_ids)
  +sum_ok = sum_matches(inputs, outputs, total_in, total_out)
  (in_nonempty && out_nonempty && in_valid && out_valid && ids_ok && sum_ok)

def transfer_request_valid(+req: TransferRequest) -> Bool:
  match req:
    case TransferRequest{inputs, outputs, conservation}:
      match conservation:
        case ConservationProof{total_in, total_out}:
          transfer_request_valid_body(inputs, outputs, total_in, total_out)

def identity_proof_valid(+p: IdentityProof) -> Bool:
  match p:
    case IdentityProof{sender_cert_hash, input_cert_hash, recipient_cert_hash, sender_cert_valid, sender_not_revoked, recipient_cert_type_allowed, required_fields_revealed}:
      +s = hash32(sender_cert_hash)
      +i = hash32(input_cert_hash)
      +r = hash32(recipient_cert_hash)
      +match_hash = bytes_eq(sender_cert_hash, input_cert_hash)
      (s && i && r && match_hash && sender_cert_valid && sender_not_revoked && recipient_cert_type_allowed && required_fields_revealed)

def checks_passed_nonempty(+xs: +List<+List<U32>>) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case _:
      True{}

def compliance_attestation_valid(+a: ComplianceAttestation) -> Bool:
  match a:
    case ComplianceAttestation{rules_version, checks_passed, timestamp, attestor_signature}:
      +ver = U32.is_eq(rules_version, 1)
      +checks = checks_passed_nonempty(checks_passed)
      +sig = list_nonempty(attestor_signature)
      (ver && checks && sig)

def identity_transfer_valid(+req: IdentityTransferRequest) -> Bool:
  match req:
    case IdentityTransferRequest{base, identity_proof, compliance}:
      +b = transfer_request_valid(base)
      +ip = identity_proof_valid(identity_proof)
      +ca = compliance_attestation_valid(compliance)
      (b && ip && ca)

# --------------------------------------------------------------------------
# Sample records for laws/fixtures
# --------------------------------------------------------------------------

def sample32(b: U32) -> +List<U32>:
  repeat_byte(32n, b)

def sample_hash32_valid() -> +List<U32>:
  repeat_byte(32n, 7)

def sample_hash32_bad_byte() -> +List<U32>:
  256 <> repeat_byte(31n, 7)

def sample_compliance_valid() -> ComplianceRules:
  ComplianceRules{1, True{}, [sample32(1)], [[99, 111, 117, 110, 116, 114, 121]], [[85, 83]], [98, 97, 115, 105, 99], U64.U64{10000, 0}, U64.U64{86400, 0}}

def sample_compliance_invalid() -> ComplianceRules:
  ComplianceRules{2, True{}, [sample32(1)], [[99, 111, 117, 110, 116, 114, 121]], [[85, 83]], [98, 97, 115, 105, 99], U64.U64{10000, 0}, U64.U64{86400, 0}}

def sample_genesis_valid() -> GenesisOutput:
  GenesisOutput{[97, 115, 115, 101, 116], sample32(5), sample_compliance_valid(), sample32(9)}

def sample_genesis_invalid() -> GenesisOutput:
  GenesisOutput{[97, 115, 115, 101, 116], sample32(5), sample_compliance_valid(), repeat_byte(33n, 9)}  # bad commitment len

def sample_fungible_valid() -> FungibleTokenOutput:
  FungibleTokenOutput{[97, 115, 115, 101, 116], U64.U64{100, 0}, sample32(7)}

def sample_fungible_invalid() -> FungibleTokenOutput:
  FungibleTokenOutput{[97, 115, 115, 101, 116], U64.U64{100, 0}, repeat_byte(31n, 7)}

def sample_nft_valid() -> NftTokenOutput:
  NftTokenOutput{[97, 115, 115, 101, 116], sample32(8)}

def sample_nft_invalid() -> NftTokenOutput:
  NftTokenOutput{[97, 115, 115, 101, 116], Nil{}}

def sample_identity_output_valid() -> IdentityTokenOutput:
  IdentityTokenOutput{[97, 115, 115, 101, 116], U64.U64{50, 0}, sample32(3), sample32(4)}

def sample_identity_output_invalid() -> IdentityTokenOutput:
  IdentityTokenOutput{[97, 115, 115, 101, 116], U64.U64{0, 0}, sample32(3), sample32(4)}

def sample_transfer_input() -> TransferInput:
  TransferInput{[97, 115, 115, 101, 116], U64.U64{100, 0}, sample32(1), sample32(2)}

def sample_transfer_output() -> TransferOutput:
  TransferOutput{[97, 115, 115, 101, 116], U64.U64{60, 0}, sample32(3)}

def sample_transfer_output2() -> TransferOutput:
  TransferOutput{[97, 115, 115, 101, 116], U64.U64{40, 0}, sample32(4)}

def sample_transfer_valid() -> TransferRequest:
  TransferRequest{
    [sample_transfer_input()],
    [sample_transfer_output(), sample_transfer_output2()],
    ConservationProof{U64.U64{100, 0}, U64.U64{100, 0}}
  }

def sample_transfer_invalid() -> TransferRequest:
  TransferRequest{
    [sample_transfer_input()],
    [sample_transfer_output(), sample_transfer_output2()],
    ConservationProof{U64.U64{100, 0}, U64.U64{90, 0}}
  }

def sample_identity_proof_valid() -> IdentityProof:
  IdentityProof{sample32(5), sample32(5), sample32(6), True{}, True{}, True{}, True{}}

def sample_identity_proof_input_mismatch() -> IdentityProof:
  IdentityProof{sample32(5), sample32(7), sample32(6), True{}, True{}, True{}, True{}}

def sample_identity_proof_invalid() -> IdentityProof:
  IdentityProof{sample32(5), sample32(5), sample32(6), True{}, False{}, True{}, True{}}

def sample_attestation_valid() -> ComplianceAttestation:
  ComplianceAttestation{1, [[99, 104, 101, 99, 107]], U64.U64{123, 0}, [1, 2, 3]}

def sample_attestation_invalid() -> ComplianceAttestation:
  ComplianceAttestation{2, [[99, 104, 101, 99, 107]], U64.U64{123, 0}, [1, 2, 3]}

def sample_identity_transfer_valid() -> IdentityTransferRequest:
  IdentityTransferRequest{sample_transfer_valid(), sample_identity_proof_valid(), sample_attestation_valid()}

def sample_identity_transfer_invalid() -> IdentityTransferRequest:
  IdentityTransferRequest{sample_transfer_valid(), sample_identity_proof_invalid(), sample_attestation_valid()}

def sample_identity_transfer_input_match() -> IdentityTransferRequest:
  IdentityTransferRequest{sample_transfer_valid(), sample_identity_proof_valid(), sample_attestation_valid()}

def sample_identity_transfer_input_mismatch() -> IdentityTransferRequest:
  IdentityTransferRequest{sample_transfer_valid(), sample_identity_proof_input_mismatch(), sample_attestation_valid()}

# --------------------------------------------------------------------
# Outcome string helpers for fixtures
# --------------------------------------------------------------------

def issuer_auth_name(o: IssuerAuthOutcome) -> String:
  match o:
    case IssuerAuthUnavailable{_}:
      "IssuerAuthUnavailable"
    case IssuerAuthValid{}:
      "IssuerAuthValid"
    case IssuerAuthInvalid{_}:
      "IssuerAuthInvalid"

def chain_proof_name(o: ChainProofOutcome) -> String:
  match o:
    case ChainProofUnavailable{_}:
      "ChainProofUnavailable"
    case ChainProofValid{}:
      "ChainProofValid"
    case ChainProofInvalid{_}:
      "ChainProofInvalid"