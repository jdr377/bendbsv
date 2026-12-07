# ==============================================================================
# BRC-69 / BRC-72 / BRC-93 / BRC-94 / BRC-97 - protected key-linkage claims
# bsv-plan-cat-linkage
#
# Structural checks bind a revelation to the expected parties and invoice.
# The executable paths use BRC-2 authenticated decryption and BRC-94 DLEQ.
# A BRC-97 proof-type-zero offset remains explicitly unverified.
# ==============================================================================

import Base
import ../crypto/key_linkage.bend as Crypto
import ../crypto/brc43_contract.bend as Brc43
import common.bend as Common

# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------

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

def bytes_len.go(+bs: +List<U32>, n: Nat) -> Nat:
  match bs:
    case Nil{}:
      n
    case +_ <> t:
      bytes_len.go(t, (n + 1n : Nat))

def le_nat(a: Nat, b: Nat) -> Bool:
  match a:
    case 0n:
      True{}
    case 1n+p:
      match b:
        case 0n:
          False{}
        case 1n+q:
          le_nat(p, q)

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

def rev_bytes.go(+xs: +List<U32>, +acc: +List<U32>) -> +List<U32>:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      rev_bytes.go(t, Con{h, acc})

# --------------------------------------------------------------------------
# Claim context (the BRC-69 / BRC-43 invoice binding a disclosure belongs to)
# --------------------------------------------------------------------------

type LinkageMethod is Data:
  CounterpartyClaim{}
  SpecificClaim{}

type MethodOfClaim is Data:
  Method1{}
  Method2{}

# --------------------------------------------------------------------------
# BRC-72 encrypted transport records
# --------------------------------------------------------------------------

type LinkageRecord is Data:
  # BRC-72 §Counterparty Revelation Payload
  CounterpartyRec{prover: +List<U32>, verifier: +List<U32>, counterparty: +List<U32>, revelation_time: String, encrypted_linkage: +List<U32>}
  # BRC-72 §Specific Revelation Payload with the BRC-97 proof-type envelope.
  SpecificRec{prover: +List<U32>, verifier: +List<U32>, counterparty: +List<U32>, security_level: U32, protocol: String, key_id: String, encrypted_linkage: +List<U32>, proof_type: U32, proof: +List<U32>}

# --------------------------------------------------------------------------
# Record type strings (BRC-72)
# --------------------------------------------------------------------------

def counterparty_record_type_ok(+t: String) -> Bool:
  String.eq(t, "counterparty-revelation")

def specific_record_type_ok(+t: String) -> Bool:
  String.eq(t, "specific-revelation")

type ProofEnvelope is Data:
  ProofEnv{tag: U32, proof: +List<U32>}

def proof_type_supported(+t: U32) -> Bool:
  U32.is_eq(t, 0)

# --------------------------------------------------------------------------
# BRC-94 Schnorr proof envelope (counterparty proof binary format)
#   R (33B compressed) | S' (33B compressed) | z (big-endian, non-empty).
#   The executable verifier checks both transcript equations.
# --------------------------------------------------------------------------

type SchnorrProof is Data:
  SchnorrProof{r: +List<U32>, s_prime: +List<U32>, z: +List<U32>}

type LinkagePort is Data:
  LinkageUnavailable{}
  LinkageAvailable{}

type LinkageError is Data:
  BadRecordType{}
  BadProver{}
  BadVerifier{}
  BadCounterparty{}
  SelfLinkage{}
  BadRevelationTime{}
  BadProofWidth{}
  BadProofPayload{}
  UnsupportedProofType{}
  KindMismatch{}
  ProverContext{}
  VerifierContext{}
  CounterpartyContext{}
  SecurityLevelContext{}
  ProtocolContext{}
  KeyIdContext{}

type LinkageOk is Data:
  LinkageOk{}

# ==========================================================================
# Claim-context binding
# ==========================================================================

# ==========================================================================
# Counterparty-revelation record (BRC-72)
# ==========================================================================

def specific_level_gate(level_cmp: Cmp) -> Bool:
  match level_cmp:
    case EQ{}:
      True{}
    case _:
      False{}

def match_expected_cmp(+c: Cmp) -> Bool:
  match c:
    case EQ{}:
      True{}
    case _:
      False{}

def bytes_eq.go(+a: +List<U32>, +b: +List<U32>, +eq: Bool) -> Bool:
  match a:
    case Nil{}:
      match b:
        case Nil{}:
          eq
        case _:
          False{}
    case +x <> xa:
      match b:
        case Nil{}:
          False{}
        case +y <> xb:
          bytes_eq.go(xa, xb, andb(eq, U32.is_eq(x, y)))

def prefix_ok(+h: U32) -> Bool:
  or_bool(U32.is_eq(h, 2), U32.is_eq(h, 3))

def bytes_len(+bs: +List<U32>) -> Nat:
  bytes_len.go(bs, 0n)

def string_len_bytes(+s: String) -> Nat:
  string_len_bytes.go(s, 0n)

type ClaimContext is Data:
  # Method 1 (BRC-69): the counterparty-revelation of the root ECDH shared
  #   point for the (prover, counterparty) identity-key pair.
  # Method 2 (BRC-69): the specific-revelation of the offset for
  #   (security_level, protocol, key_id) under the same pair.
  ClaimCtx{method: LinkageMethod, prover: +List<U32>, verifier: +List<U32>, counterparty: +List<U32>, security_level: U32, protocol: String, key_id: String}

def privacy_method_gate(method: LinkageMethod) -> Bool:
  match method:
    case SpecificClaim{}:
      True{}
    case CounterpartyClaim{}:
      False{}

def method_gate(method: LinkageMethod) -> Bool:
  match method:
    case SpecificClaim{}:
      True{}
    case CounterpartyClaim{}:
      False{}

def cp_method_gate(method: LinkageMethod) -> Bool:
  match method:
    case CounterpartyClaim{}:
      True{}
    case SpecificClaim{}:
      False{}

def record_type_ok(+t: String) -> Bool:
  or_bool(counterparty_record_type_ok(t), specific_record_type_ok(t))

# --------------------------------------------------------------------------
# BRC-97 proof-type envelope
#   Proof-type 0 indicates no proof; the proof payload MUST be empty (the
#   verifier MUST trust the prover). Proof-types 1-255 are reserved; this
#   wallet returns typed unsupported-type answers until an assignment is
#   published (none is published as of the pinned 2026-11 tree).
# --------------------------------------------------------------------------

def schnorr_verify_availability() -> LinkagePort:
  LinkageAvailable{}

def brc2_decrypt_availability() -> LinkagePort:
  LinkageAvailable{}

# --------------------------------------------------------------------------
# Typed errors for the claim/record binding
# --------------------------------------------------------------------------

def error_str(e: LinkageError) -> String:
  match e:
    case BadRecordType{}:
      "BadRecordType"
    case BadProver{}:
      "BadProver"
    case BadVerifier{}:
      "BadVerifier"
    case BadCounterparty{}:
      "BadCounterparty"
    case SelfLinkage{}:
      "SelfLinkage"
    case BadRevelationTime{}:
      "BadRevelationTime"
    case BadProofWidth{}:
      "BadProofWidth"
    case BadProofPayload{}:
      "BadProofPayload"
    case UnsupportedProofType{}:
      "UnsupportedProofType"
    case KindMismatch{}:
      "KindMismatch"
    case ProverContext{}:
      "ProverContext"
    case VerifierContext{}:
      "VerifierContext"
    case CounterpartyContext{}:
      "CounterpartyContext"
    case SecurityLevelContext{}:
      "SecurityLevelContext"
    case ProtocolContext{}:
      "ProtocolContext"
    case KeyIdContext{}:
      "KeyIdContext"

def counterparty_gate_encrypted(encrypted_ok: Bool) -> Result<&2, &2, LinkageError, LinkageOk>:
  match encrypted_ok:
    case False{}:
      Fail{BadProofPayload{}}
    case True{}:
      Done{LinkageOk{}}

# ==========================================================================
# Specific-revelation record (BRC-72) + BRC-97 proof-type envelope
# ==========================================================================

def spec_gate_proof_payload(zero_payload_ok: Bool) -> Result<&2, &2, LinkageError, LinkageOk>:
  match zero_payload_ok:
    case False{}:
      Fail{BadProofPayload{}}
    case True{}:
      Done{LinkageOk{}}

def cp_gate_encrypted(encrypted_ok: Bool) -> Result<&2, &2, LinkageError, LinkageOk>:
  match encrypted_ok:
    case False{}:
      Fail{BadProofPayload{}}
    case True{}:
      Done{LinkageOk{}}

def bytes_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  bytes_eq.go(a, b, True{})

def at_most_n(+t: Nat, +bs: +List<U32>) -> Bool:
  le_nat(bytes_len(bs), t)

def exactly_n(+t: Nat, +bs: +List<U32>) -> Bool:
  andb(le_nat(t, bytes_len(bs)), le_nat(bytes_len(bs), t))

def string_nonempty(+s: String) -> Bool:
  Nat.is_le(1n, string_len_bytes(s))

def ctx_prover(+ctx: ClaimContext) -> +List<U32>:
  match ctx:
    case ClaimCtx{_, prover, _, _, _, _, _}:
      prover

def ctx_verifier(+ctx: ClaimContext) -> +List<U32>:
  match ctx:
    case ClaimCtx{_, _, verifier, _, _, _, _}:
      verifier

def ctx_counterparty(+ctx: ClaimContext) -> +List<U32>:
  match ctx:
    case ClaimCtx{_, _, _, counterparty, _, _, _}:
      counterparty

def ctx_security_level(+ctx: ClaimContext) -> U32:
  match ctx:
    case ClaimCtx{_, _, _, _, security_level, _, _}:
      security_level

def ctx_protocol(+ctx: ClaimContext) -> String:
  match ctx:
    case ClaimCtx{_, _, _, _, _, protocol, _}:
      protocol

def ctx_key_id(+ctx: ClaimContext) -> String:
  match ctx:
    case ClaimCtx{_, _, _, _, _, _, key_id}:
      key_id

def ctx_method(+ctx: ClaimContext) -> LinkageMethod:
  match ctx:
    case ClaimCtx{method, _, _, _, _, _, _}:
      method

def result_str(r: Result<&2, &2, LinkageError, LinkageOk>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      error_str(e)

def cp_gate_method(method_ok: Bool, +encrypted_linkage: +List<U32>) -> Result<&2, &2, LinkageError, LinkageOk>:
  match method_ok:
    case False{}:
      Fail{KindMismatch{}}
    case True{}:
      cp_gate_encrypted(list_nonempty(encrypted_linkage) && Common.bytes_ok(encrypted_linkage))

def spec_gate_proof_type(supported: Bool, proof: +List<U32>) -> Result<&2, &2, LinkageError, LinkageOk>:
  match supported:
    case False{}:
      Fail{UnsupportedProofType{}}
    case True{}:
      spec_gate_proof_payload(at_most_n(0n, proof))

def sec1_pubkey_ok(+bs: +List<U32>) -> Bool:
  match bs:
    case Nil{}:
      False{}
    case +h <> t:
      andb(prefix_ok(h), andb(exactly_n(32n, t), Common.bytes_ok(t)))

def cp_gate_time(time_ok: Bool, +encrypted_linkage: +List<U32>, +ctx: ClaimContext) -> Result<&2, &2, LinkageError, LinkageOk>:
  match time_ok:
    case False{}:
      Fail{BadRevelationTime{}}
    case True{}:
      cp_gate_method(cp_method_gate(ctx_method(ctx)), encrypted_linkage)

def spec_gate_encrypted(encrypted_ok: Bool, proof_type: U32, proof: +List<U32>, +ctx: ClaimContext) -> Result<&2, &2, LinkageError, LinkageOk>:
  match encrypted_ok:
    case False{}:
      Fail{BadProofPayload{}}
    case True{}:
      spec_gate_proof_type(proof_type_supported(proof_type), proof)

def schnorr_proof_ok(+p: SchnorrProof) -> Bool:
  match p:
    case SchnorrProof{r, s_prime, z}:
      sec1_pubkey_ok(r) && sec1_pubkey_ok(s_prime) && list_nonempty(z) && at_most_n(32n, z) && Common.bytes_ok(z)

def cp_check_counterparty_g(ok: Bool, +revelation_time: String, +encrypted_linkage: +List<U32>, +ctx: ClaimContext) -> Result<&2, &2, LinkageError, LinkageOk>:
  match ok:
    case False{}:
      Fail{BadCounterparty{}}
    case True{}:
      cp_gate_time(string_nonempty(revelation_time), encrypted_linkage, ctx)

def spec_gate_method(method_ok: Bool, +encrypted_linkage: +List<U32>, proof_type: U32, proof: +List<U32>, +ctx: ClaimContext) -> Result<&2, &2, LinkageError, LinkageOk>:
  match method_ok:
    case False{}:
      Fail{KindMismatch{}}
    case True{}:
      spec_gate_encrypted(list_nonempty(encrypted_linkage) && Common.bytes_ok(encrypted_linkage), proof_type, proof, ctx)

def cp_check_counterparty(+counterparty: +List<U32>, +revelation_time: String, +encrypted_linkage: +List<U32>, +ctx: ClaimContext) -> Result<&2, &2, LinkageError, LinkageOk>:
  cp_check_counterparty_g(sec1_pubkey_ok(counterparty), revelation_time, encrypted_linkage, ctx)

def spec_gate_key(key_bind: Bool, +key_id: String, +encrypted_linkage: +List<U32>, proof_type: U32, proof: +List<U32>, +ctx: ClaimContext) -> Result<&2, &2, LinkageError, LinkageOk>:
  match key_bind:
    case False{}:
      Fail{KeyIdContext{}}
    case True{}:
      spec_gate_method(method_gate(ctx_method(ctx)), encrypted_linkage, proof_type, proof, ctx)

def cp_check_verifier_g(ok: Bool, +counterparty: +List<U32>, +revelation_time: String, +encrypted_linkage: +List<U32>, +ctx: ClaimContext) -> Result<&2, &2, LinkageError, LinkageOk>:
  match ok:
    case False{}:
      Fail{BadVerifier{}}
    case True{}:
      cp_check_counterparty(counterparty, revelation_time, encrypted_linkage, ctx)

def spec_gate_protocol(protocol_bind: Bool, +protocol: String, +key_id: String, +encrypted_linkage: +List<U32>, proof_type: U32, proof: +List<U32>, +ctx: ClaimContext) -> Result<&2, &2, LinkageError, LinkageOk>:
  match protocol_bind:
    case False{}:
      Fail{ProtocolContext{}}
    case True{}:
      spec_gate_key(String.eq(key_id, ctx_key_id(ctx)), key_id, encrypted_linkage, proof_type, proof, ctx)

def cp_check_verifier(+verifier: +List<U32>, +counterparty: +List<U32>, +revelation_time: String, +encrypted_linkage: +List<U32>, +ctx: ClaimContext) -> Result<&2, &2, LinkageError, LinkageOk>:
  cp_check_verifier_g(sec1_pubkey_ok(verifier), counterparty, revelation_time, encrypted_linkage, ctx)

def spec_gate_level(level_ok: Bool, +protocol: String, +key_id: String, +encrypted_linkage: +List<U32>, proof_type: U32, proof: +List<U32>, +ctx: ClaimContext) -> Result<&2, &2, LinkageError, LinkageOk>:
  match level_ok:
    case False{}:
      Fail{SecurityLevelContext{}}
    case True{}:
      spec_gate_protocol(String.eq(protocol, ctx_protocol(ctx)), protocol, key_id, encrypted_linkage, proof_type, proof, ctx)

def cp_check_prover_g(ok: Bool, +verifier: +List<U32>, +counterparty: +List<U32>, +revelation_time: String, +encrypted_linkage: +List<U32>, +ctx: ClaimContext) -> Result<&2, &2, LinkageError, LinkageOk>:
  match ok:
    case False{}:
      Fail{BadProver{}}
    case True{}:
      cp_check_verifier(verifier, counterparty, revelation_time, encrypted_linkage, ctx)

def spec_check_counterparty_g(ok: Bool, +security_level: U32, +protocol: String, +key_id: String, +encrypted_linkage: +List<U32>, proof_type: U32, proof: +List<U32>, +ctx: ClaimContext) -> Result<&2, &2, LinkageError, LinkageOk>:
  match ok:
    case False{}:
      Fail{BadCounterparty{}}
    case True{}:
      spec_gate_level(match_expected_cmp(U32.cmp(security_level, ctx_security_level(ctx))), protocol, key_id, encrypted_linkage, proof_type, proof, ctx)

def cp_check_prover(+prover: +List<U32>, +verifier: +List<U32>, +counterparty: +List<U32>, +revelation_time: String, +encrypted_linkage: +List<U32>, +ctx: ClaimContext) -> Result<&2, &2, LinkageError, LinkageOk>:
  cp_check_prover_g(sec1_pubkey_ok(prover), verifier, counterparty, revelation_time, encrypted_linkage, ctx)

def spec_check_counterparty(+counterparty: +List<U32>, security_level: U32, +protocol: String, +key_id: String, +encrypted_linkage: +List<U32>, proof_type: U32, proof: +List<U32>, +ctx: ClaimContext) -> Result<&2, &2, LinkageError, LinkageOk>:
  spec_check_counterparty_g(sec1_pubkey_ok(counterparty), security_level, protocol, key_id, encrypted_linkage, proof_type, proof, ctx)

def cp_bind_counterparty(bind: Bool, +prover: +List<U32>, +verifier: +List<U32>, +counterparty: +List<U32>, +revelation_time: String, +encrypted_linkage: +List<U32>, +ctx: ClaimContext) -> Result<&2, &2, LinkageError, LinkageOk>:
  match bind:
    case False{}:
      Fail{CounterpartyContext{}}
    case True{}:
      cp_check_prover(prover, verifier, counterparty, revelation_time, encrypted_linkage, ctx)

def spec_check_verifier_g(ok: Bool, +counterparty: +List<U32>, security_level: U32, +protocol: String, +key_id: String, +encrypted_linkage: +List<U32>, proof_type: U32, proof: +List<U32>, +ctx: ClaimContext) -> Result<&2, &2, LinkageError, LinkageOk>:
  match ok:
    case False{}:
      Fail{BadVerifier{}}
    case True{}:
      spec_check_counterparty(counterparty, security_level, protocol, key_id, encrypted_linkage, proof_type, proof, ctx)

def cp_bind_verifier(bind: Bool, +prover: +List<U32>, +verifier: +List<U32>, +counterparty: +List<U32>, +revelation_time: String, +encrypted_linkage: +List<U32>, +ctx: ClaimContext) -> Result<&2, &2, LinkageError, LinkageOk>:
  match bind:
    case False{}:
      Fail{VerifierContext{}}
    case True{}:
      cp_bind_counterparty(bytes_eq(counterparty, ctx_counterparty(ctx)), prover, verifier, counterparty, revelation_time, encrypted_linkage, ctx)

def spec_check_verifier(+verifier: +List<U32>, +counterparty: +List<U32>, security_level: U32, +protocol: String, +key_id: String, +encrypted_linkage: +List<U32>, proof_type: U32, proof: +List<U32>, +ctx: ClaimContext) -> Result<&2, &2, LinkageError, LinkageOk>:
  spec_check_verifier_g(sec1_pubkey_ok(verifier), counterparty, security_level, protocol, key_id, encrypted_linkage, proof_type, proof, ctx)

def cp_bind_prover(bind: Bool, +prover: +List<U32>, +verifier: +List<U32>, +counterparty: +List<U32>, +revelation_time: String, +encrypted_linkage: +List<U32>, +ctx: ClaimContext) -> Result<&2, &2, LinkageError, LinkageOk>:
  match bind:
    case False{}:
      Fail{ProverContext{}}
    case True{}:
      cp_bind_verifier(bytes_eq(verifier, ctx_verifier(ctx)), prover, verifier, counterparty, revelation_time, encrypted_linkage, ctx)

def spec_check_prover_g(ok: Bool, +verifier: +List<U32>, +counterparty: +List<U32>, security_level: U32, +protocol: String, +key_id: String, +encrypted_linkage: +List<U32>, proof_type: U32, proof: +List<U32>, +ctx: ClaimContext) -> Result<&2, &2, LinkageError, LinkageOk>:
  match ok:
    case False{}:
      Fail{BadProver{}}
    case True{}:
      spec_check_verifier(verifier, counterparty, security_level, protocol, key_id, encrypted_linkage, proof_type, proof, ctx)

def counterparty_record_ok(+r: LinkageRecord, +ctx: ClaimContext) -> Result<&2, &2, LinkageError, LinkageOk>:
  match r:
    case CounterpartyRec{prover, verifier, counterparty, revelation_time, encrypted_linkage}:
      cp_bind_prover(bytes_eq(prover, ctx_prover(ctx)), prover, verifier, counterparty, revelation_time, encrypted_linkage, ctx)
    case SpecificRec{_, _, _, _, _, _, _, _, _}:
      Fail{KindMismatch{}}

def spec_check_prover(+prover: +List<U32>, +verifier: +List<U32>, +counterparty: +List<U32>, security_level: U32, +protocol: String, +key_id: String, +encrypted_linkage: +List<U32>, proof_type: U32, proof: +List<U32>, +ctx: ClaimContext) -> Result<&2, &2, LinkageError, LinkageOk>:
  spec_check_prover_g(sec1_pubkey_ok(prover), verifier, counterparty, security_level, protocol, key_id, encrypted_linkage, proof_type, proof, ctx)

def spec_bind_counterparty(bind: Bool, +prover: +List<U32>, +verifier: +List<U32>, +counterparty: +List<U32>, security_level: U32, +protocol: String, +key_id: String, +encrypted_linkage: +List<U32>, proof_type: U32, proof: +List<U32>, +ctx: ClaimContext) -> Result<&2, &2, LinkageError, LinkageOk>:
  match bind:
    case False{}:
      Fail{CounterpartyContext{}}
    case True{}:
      spec_check_prover(prover, verifier, counterparty, security_level, protocol, key_id, encrypted_linkage, proof_type, proof, ctx)

def spec_bind_verifier(bind: Bool, +prover: +List<U32>, +verifier: +List<U32>, +counterparty: +List<U32>, security_level: U32, +protocol: String, +key_id: String, +encrypted_linkage: +List<U32>, proof_type: U32, proof: +List<U32>, +ctx: ClaimContext) -> Result<&2, &2, LinkageError, LinkageOk>:
  match bind:
    case False{}:
      Fail{VerifierContext{}}
    case True{}:
      spec_bind_counterparty(bytes_eq(counterparty, ctx_counterparty(ctx)), prover, verifier, counterparty, security_level, protocol, key_id, encrypted_linkage, proof_type, proof, ctx)

def spec_bind_prover(bind: Bool, +prover: +List<U32>, +verifier: +List<U32>, +counterparty: +List<U32>, security_level: U32, +protocol: String, +key_id: String, +encrypted_linkage: +List<U32>, proof_type: U32, proof: +List<U32>, +ctx: ClaimContext) -> Result<&2, &2, LinkageError, LinkageOk>:
  match bind:
    case False{}:
      Fail{ProverContext{}}
    case True{}:
      spec_bind_verifier(bytes_eq(verifier, ctx_verifier(ctx)), prover, verifier, counterparty, security_level, protocol, key_id, encrypted_linkage, proof_type, proof, ctx)

def specific_record_ok(+r: LinkageRecord, +ctx: ClaimContext) -> Result<&2, &2, LinkageError, LinkageOk>:
  match r:
    case SpecificRec{prover, verifier, counterparty, security_level, protocol, key_id, encrypted_linkage, proof_type, proof}:
      spec_bind_prover(bytes_eq(prover, ctx_prover(ctx)), prover, verifier, counterparty, security_level, protocol, key_id, encrypted_linkage, proof_type, proof, ctx)
    case CounterpartyRec{_, _, _, _, _}:
      Fail{KindMismatch{}}

def record_dispatch(+r: LinkageRecord, +ctx: ClaimContext) -> Result<&2, &2, LinkageError, LinkageOk>:
  match r:
    case CounterpartyRec{_, _, _, _, _}:
      counterparty_record_ok(r, ctx)
    case SpecificRec{_, _, _, _, _, _, _, _, _}:
      specific_record_ok(r, ctx)

def record_self_linkage_gate(self_link: Bool, +r: LinkageRecord, +ctx: ClaimContext) -> Result<&2, &2, LinkageError, LinkageOk>:
  match self_link:
    case True{}:
      Fail{SelfLinkage{}}
    case False{}:
      record_dispatch(r, ctx)

def record_ok(+r: LinkageRecord, +ctx: ClaimContext) -> Result<&2, &2, LinkageError, LinkageOk>:
  record_self_linkage_gate(bytes_eq(ctx_prover(ctx), ctx_counterparty(ctx)), r, ctx)

def record_ok_str(+r: LinkageRecord, +ctx: ClaimContext) -> String:
  result_str(record_ok(r, ctx))

# Verification accepts one claim context and the exact payload being checked.
# Errors from the transport and the curve verifier retain their own types.
type VerificationError is Data:
  ClaimRejected{error: LinkageError}
  VerificationFailed{error: Crypto.KeyLinkError}

def verified_counterparty(result: Result<&2, &2, Crypto.KeyLinkError, Crypto.VerifiedCounterpartyLinkage>) -> Result<&2, &2, VerificationError, Crypto.VerifiedCounterpartyLinkage>:
  match result:
    case Fail{err}: Fail{VerificationFailed{err}}
    case Done{proof}: Done{proof}

# BRC-94 binds the prover, counterparty and shared point. The verifier identity
# belongs to the encrypted transport and is absent from this public transcript.
def verify_schnorr_claim.shape(ok: Bool, +ctx: ClaimContext, +shared: +List<U32>, proof: SchnorrProof) -> Result<&2, &2, VerificationError, Crypto.VerifiedCounterpartyLinkage>:
  match ok:
    case False{}: Fail{ClaimRejected{BadProofPayload{}}}
    case True{}:
      match proof:
        case SchnorrProof{r, s_prime, z}:
          verified_counterparty(Crypto.verify_counterparty_linkage(ctx_prover(ctx), ctx_counterparty(ctx), shared, Crypto.SchnorrProof{r, s_prime, z}))

def verify_schnorr_claim.kind(counterparty_claim: Bool, +ctx: ClaimContext, +shared: +List<U32>, +proof: SchnorrProof) -> Result<&2, &2, VerificationError, Crypto.VerifiedCounterpartyLinkage>:
  match counterparty_claim:
    case False{}: Fail{ClaimRejected{KindMismatch{}}}
    case True{}:
      +widths = sec1_pubkey_ok(ctx_prover(ctx)) && sec1_pubkey_ok(ctx_counterparty(ctx)) && sec1_pubkey_ok(shared)
      verify_schnorr_claim.shape(widths && schnorr_proof_ok(proof), ctx, shared, proof)

def verify_schnorr_claim(+ctx: ClaimContext, shared: +List<U32>, proof: SchnorrProof) -> Result<&2, &2, VerificationError, Crypto.VerifiedCounterpartyLinkage>:
  verify_schnorr_claim.kind(cp_method_gate(ctx_method(ctx)), ctx, shared, proof)

def verify_counterparty_revelation.bound(bound: Result<&2, &2, LinkageError, LinkageOk>, verifier_key: +List<U32>, rec: Crypto.CounterpartyRevelation) -> Result<&2, &2, VerificationError, Crypto.VerifiedCounterpartyLinkage>:
  match bound:
    case Fail{err}: Fail{ClaimRejected{err}}
    case Done{_}: verified_counterparty(Crypto.decrypt_and_verify_counterparty_revelation(verifier_key, rec))

def verify_counterparty_revelation(+ctx: ClaimContext, verifier_key: +List<U32>, +rec: Crypto.CounterpartyRevelation) -> Result<&2, &2, VerificationError, Crypto.VerifiedCounterpartyLinkage>:
  match rec:
    case Crypto.CounterpartyRevelation{prover, verifier, counterparty, timestamp, encrypted_linkage, _}:
      verify_counterparty_revelation.bound(record_ok(CounterpartyRec{prover, verifier, counterparty, timestamp, encrypted_linkage}, ctx), verifier_key, rec)

def crypto_level(level: Brc43.SecurityLevel) -> U32:
  match level:
    case Brc43.Level0{}: 0
    case Brc43.Level1{}: 1
    case Brc43.Level2{}: 2

def specific_context_matches(+ctx: ClaimContext, +rec: Crypto.SpecificRevelation) -> Bool:
  match ctx rec:
    case ClaimCtx{SpecificClaim{}, prover, verifier, counterparty, level, protocol, key_id} Crypto.SpecificRevelation{actual_prover, actual_verifier, actual_counterparty, actual_level, actual_protocol, actual_key_id, _, _}:
      bytes_eq(prover, actual_prover) && bytes_eq(verifier, actual_verifier) &&
      bytes_eq(counterparty, actual_counterparty) && U32.is_eq(level, crypto_level(actual_level)) &&
      String.eq(protocol, actual_protocol) && String.eq(key_id, actual_key_id)
    case _ _: False{}

def check_specific_revelation.checked(result: Result<&2, &2, Crypto.KeyLinkError, Crypto.UnverifiedSpecificLinkage>) -> Result<&2, &2, VerificationError, Crypto.UnverifiedSpecificLinkage>:
  match result:
    case Fail{err}: Fail{VerificationFailed{err}}
    case Done{offset}: Done{offset}

def check_specific_revelation.bound(bound: Bool, verifier_key: +List<U32>, rec: Crypto.SpecificRevelation) -> Result<&2, &2, VerificationError, Crypto.UnverifiedSpecificLinkage>:
  match bound:
    case False{}: Fail{VerificationFailed{Crypto.BadContext{}}}
    case True{}: check_specific_revelation.checked(Crypto.decrypt_and_check_specific_revelation(verifier_key, rec))

def check_specific_revelation(ctx: ClaimContext, verifier_key: +List<U32>, +rec: Crypto.SpecificRevelation) -> Result<&2, &2, VerificationError, Crypto.UnverifiedSpecificLinkage>:
  check_specific_revelation.bound(specific_context_matches(ctx, rec), verifier_key, rec)
