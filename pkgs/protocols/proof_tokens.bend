import Base
import ../primitives/bytes.bend as Bytes
import ../primitives/u64.bend as U64
import ../primitives/validated.bend as Validated
import ../primitives/hash.bend as Hash
import ../protocols/common.bend as Common
import ./certificates_real.bend as CertsReal

# ==============================================================================
# BRC-113 / BRC-115 / BRC-117 token proof records (bsv-plan-cat-proof-tokens)
# References: 0113.md, 0115.md, 0117.md
# Real proof verification and indexing attestations are explicit typed
# dependencies (unavailable by default). Commitments are opaque bytes where
# the BRC leaves encoding open.
# ==============================================================================

# helpers
def notb(+b: Bool) -> Bool:
  match b:
    case True{}: False{}
    case False{}: True{}

def list_nonempty(+xs: +List<U32>) -> Bool:
  match xs:
    case Nil{}: False{}
    case _: True{}

def list_len_nat(+xs: +List<U32>) -> Nat:
  List.length(&2, U32, xs)

def list_len_eq(+xs: +List<U32>, n: Nat) -> Bool:
  Nat.is_eq(list_len_nat(xs), n)

def hash32(+bs: +List<U32>) -> Bool:
  (list_len_eq(bs, 32n) && Validated.bytes_ok(bs))

def bytes_eq.go(+a: +List<U32>, +b: +List<U32>, eq: Bool) -> Bool:
  match a b:
    case Nil{} Nil{}: eq
    case Nil{} _: False{}
    case _ Nil{}: False{}
    case +x <> xt +y <> yt: bytes_eq.go(xt, yt, eq && U32.is_eq(x, y))

def bytes_eq(a: +List<U32>, b: +List<U32>) -> Bool:
  bytes_eq.go(a, b, True{})

def repeat_byte.go(n: Nat, +b: U32, acc: +List<U32>) -> +List<U32>:
  match n:
    case 0n: acc
    case 1n+p: repeat_byte.go(p, b, b <> acc)

def repeat_byte(n: Nat, b: U32) -> +List<U32>:
  repeat_byte.go(n, b, Nil{})

def sample32(b: U32) -> +List<U32>:
  repeat_byte(32n, b)

# u32 -> 4 bytes LE
def u32_le_bytes(+x: U32) -> +List<U32>:
  [U32.mod(x, 256), U32.mod(U32.shrn(x, 8n), 256), U32.mod(U32.shrn(x, 16n), 256), U32.mod(U32.shrn(x, 24n), 256)]

def list_append_bytes(+a: +List<U32>, +b: +List<U32>) -> +List<U32>:
  match a:
    case Nil{}: b
    case +h <> t: h <> list_append_bytes(t, b)

# ------------------------------------------------------------------
# BRC-113 Merkle Proof Token: Token ID derivation
# TokenID = SHA-256(genesisTxId || outputIndex LE (4 bytes) || immutableChunkBytes)
# ------------------------------------------------------------------

def token_id_derive(+genesis_txid: +List<U32>, +output_index: U32, +immutable_chunk: +List<U32>) -> +List<U32>:
  +prefix = list_append_bytes(genesis_txid, u32_le_bytes(output_index))
  +msg = list_append_bytes(prefix, immutable_chunk)
  Hash.sha256(msg)

type MerkleTokenClaim is Data:
  MerkleTokenClaim{
    genesis_txid: +List<U32>,
    output_index: U32,
    immutable_chunk: +List<U32>,
    claimed_token_id: +List<U32>
  }

def merkle_token_claim_valid(+c: MerkleTokenClaim) -> Bool:
  match c:
    case MerkleTokenClaim{genesis_txid, output_index, immutable_chunk, claimed_token_id}:
      +g = hash32(genesis_txid)
      +t = hash32(claimed_token_id)
      +idx_ok = U32.is_lt(0, output_index)  # output_index >= 1
      +chunk_ok = list_nonempty(immutable_chunk)
      +derived = token_id_derive(genesis_txid, output_index, immutable_chunk)
      +id_match = bytes_eq(derived, claimed_token_id)
      (g && t && idx_ok && chunk_ok && id_match)

# ------------------------------------------------------------------
# BRC-115 Identity-deterministic token verification context
# ------------------------------------------------------------------

type IdentityDetTokenClaim is Data:
  IdentityDetTokenClaim{
    commitment: +List<U32>,
    identity_binding: +List<U32>,
    sender_cert_hash: +List<U32>,
    recipient_cert_hash: +List<U32>,
    input_cert_hash: +List<U32>
  }

def identity_det_claim_valid(+c: IdentityDetTokenClaim) -> Bool:
  match c:
    case IdentityDetTokenClaim{commitment, identity_binding, sender_cert_hash, recipient_cert_hash, input_cert_hash}:
      +c_ok = hash32(commitment)
      +ib_ok = hash32(identity_binding)
      +s_ok = hash32(sender_cert_hash)
      +r_ok = hash32(recipient_cert_hash)
      +i_ok = hash32(input_cert_hash)
      +bind_ok = bytes_eq(sender_cert_hash, input_cert_hash)
      (c_ok && ib_ok && s_ok && r_ok && i_ok && bind_ok)

# ------------------------------------------------------------------
# BRC-117 Proof-of-indexing: work commitment / mint claim
# mint(dest, nonce, workCommitment): dest is exactly 20 bytes (the
# miner's P2PKH hash), workCommitment is exactly 32 bytes.
# ------------------------------------------------------------------

type IndexingMintClaim is Data:
  IndexingMintClaim{
    work_commitment: +List<U32>,
    dest_address: +List<U32>,
    nonce: +List<U32>,
    claimed_pow_ok: Bool
  }

def indexing_mint_claim_valid(+c: IndexingMintClaim) -> Bool:
  match c:
    case IndexingMintClaim{work_commitment, dest_address, nonce, claimed_pow_ok}:
      +w = hash32(work_commitment)
      +d = list_len_eq(dest_address, 20n) && Validated.bytes_ok(dest_address)
      +n = list_nonempty(nonce)
      (w && d && n && claimed_pow_ok)

# ------------------------------------------------------------------
# Real ECDSA & Certificate Proof Verification (bsv-plan-proto-identity-markets-real)
# ------------------------------------------------------------------

type ProofVerifyOutcome is Data:
  ProofVerifyUnavailable{why: String}
  ProofVerifyValid{}
  ProofVerifyInvalid{why: String}

type IndexingAttestOutcome is Data:
  IndexingAttestUnavailable{why: String}
  IndexingAttestValid{}
  IndexingAttestInvalid{why: String}

def verify_proof_token_signature.ecdsa(r: Result<&2, &2, Common.Diagnostic, Bool>) -> ProofVerifyOutcome:
  match r:
    case Done{True{}}:
      ProofVerifyValid{}
    case _:
      ProofVerifyInvalid{"proof token ECDSA signature verification failed"}

def verify_proof_token_signature.gate(ok: Bool, +token_id: +List<U32>, +signer_pub: +List<U32>, +sig_der: +List<U32>) -> ProofVerifyOutcome:
  match ok:
    case False{}:
      ProofVerifyInvalid{"invalid merkle token claim or signer public key"}
    case True{}:
      verify_proof_token_signature.ecdsa(Common.verify_der_ecdsa(token_id, sig_der, signer_pub, False{}))

def verify_proof_token_signature(+claim: MerkleTokenClaim, +signer_pub: +List<U32>, +sig_der: +List<U32>) -> ProofVerifyOutcome:
  match claim:
    case MerkleTokenClaim{g, idx, +chunk, +tid}:
      +ok = merkle_token_claim_valid(MerkleTokenClaim{g, idx, chunk, tid}) && Common.bytes_ok(chunk) && Common.bytes_ok(sig_der) && Common.sec_pubkey_ok(signer_pub)
      verify_proof_token_signature.gate(ok, tid, signer_pub, sig_der)

def verify_identity_det_claim_certs.eq(ok: Bool) -> ProofVerifyOutcome:
  match ok:
    case True{}:
      ProofVerifyValid{}
    case False{}:
      ProofVerifyInvalid{"certificate hash mismatch"}

def verify_identity_det_claim_certs.hashes(sp: Result<&2, &2, CertsReal.RevealError, +List<U32>>, rp: Result<&2, &2, CertsReal.RevealError, +List<U32>>, +sh: +List<U32>, +rh: +List<U32>) -> ProofVerifyOutcome:
  match sp rp:
    case Done{sw} Done{rw}:
      verify_identity_det_claim_certs.eq(Common.bytes_eq(Hash.sha256(sw), sh) && Common.bytes_eq(Hash.sha256(rw), rh))
    case _ _:
      ProofVerifyInvalid{"certificate preimage build failed"}

def verify_identity_det_claim_certs.sigs(sv: CertsReal.SigValidity, rv: CertsReal.SigValidity, +sender_cert: CertsReal.Certificate, +recipient_cert: CertsReal.Certificate, +sh: +List<U32>, +rh: +List<U32>) -> ProofVerifyOutcome:
  match sv rv:
    case CertsReal.SigValid{} CertsReal.SigValid{}:
      verify_identity_det_claim_certs.hashes(
        CertsReal.certificate_preimage.build(sender_cert),
        CertsReal.certificate_preimage.build(recipient_cert),
        sh, rh)
    case _ _:
      ProofVerifyInvalid{"identity-deterministic token certificate signature invalid"}

def verify_identity_det_claim_certs.gate(ok: Bool, +sender_cert: CertsReal.Certificate, +recipient_cert: CertsReal.Certificate, +sh: +List<U32>, +rh: +List<U32>) -> ProofVerifyOutcome:
  match ok:
    case False{}:
      ProofVerifyInvalid{"invalid identity-deterministic token claim"}
    case True{}:
      verify_identity_det_claim_certs.sigs(
        CertsReal.verify_certificate_signature(sender_cert),
        CertsReal.verify_certificate_signature(recipient_cert),
        sender_cert, recipient_cert, sh, rh)

def verify_identity_det_claim_certs(+claim: IdentityDetTokenClaim, +sender_cert: CertsReal.Certificate, +recipient_cert: CertsReal.Certificate) -> ProofVerifyOutcome:
  match claim:
    case IdentityDetTokenClaim{cm, ib, +sh, +rh, ih}:
      +ok = identity_det_claim_valid(IdentityDetTokenClaim{cm, ib, sh, rh, ih})
      verify_identity_det_claim_certs.gate(ok, sender_cert, recipient_cert, sh, rh)

def indexing_claim_digest(+work_commitment: +List<U32>, +dest_address: +List<U32>, +nonce: +List<U32>) -> +List<U32>:
  Hash.sha256(List.append(&2, U32, work_commitment, List.append(&2, U32, dest_address, nonce)))

def verify_indexing_attestation.ecdsa(r: Result<&2, &2, Common.Diagnostic, Bool>) -> IndexingAttestOutcome:
  match r:
    case Done{True{}}:
      IndexingAttestValid{}
    case _:
      IndexingAttestInvalid{"indexing attestation ECDSA signature invalid"}

def verify_indexing_attestation.gate(ok: Bool, +work: +List<U32>, +dest: +List<U32>, +nonce: +List<U32>, +attestor_pub: +List<U32>, +sig_der: +List<U32>) -> IndexingAttestOutcome:
  match ok:
    case False{}:
      IndexingAttestInvalid{"invalid indexing mint claim or attestor public key"}
    case True{}:
      verify_indexing_attestation.ecdsa(Common.verify_der_ecdsa(indexing_claim_digest(work, dest, nonce), sig_der, attestor_pub, False{}))

def verify_indexing_attestation(+claim: IndexingMintClaim, +attestor_pub: +List<U32>, +sig_der: +List<U32>) -> IndexingAttestOutcome:
  match claim:
    case IndexingMintClaim{+work, +dest, +nonce, _}:
      +ok = Common.hash32_ok(work) && list_len_eq(dest, 20n) && Common.bytes_ok(dest) && list_nonempty(nonce) && Common.bytes_ok(nonce) && Common.bytes_ok(sig_der) && Common.sec_pubkey_ok(attestor_pub)
      verify_indexing_attestation.gate(ok, work, dest, nonce, attestor_pub, sig_der)

# ------------------------------------------------------------------
# Sample records
# ------------------------------------------------------------------

def sample_merkle_claim_valid() -> MerkleTokenClaim:
  MerkleTokenClaim{sample32(1), 1, [65, 66], token_id_derive(sample32(1), 1, [65, 66])}

def sample_merkle_claim_bad_id() -> MerkleTokenClaim:
  MerkleTokenClaim{sample32(1), 1, [65, 66], sample32(9)}

def sample_identity_det_valid() -> IdentityDetTokenClaim:
  IdentityDetTokenClaim{sample32(2), sample32(3), sample32(4), sample32(4), sample32(4)}

def sample_identity_det_mismatch() -> IdentityDetTokenClaim:
  IdentityDetTokenClaim{sample32(2), sample32(3), sample32(4), sample32(5), sample32(9)}

def sample_indexing_valid() -> IndexingMintClaim:
  IndexingMintClaim{sample32(6), repeat_byte(20n, 1), [9, 9], True{}}

def sample_indexing_invalid() -> IndexingMintClaim:
  IndexingMintClaim{sample32(6), repeat_byte(20n, 1), [9, 9], False{}}

def proof_verify_name(o: ProofVerifyOutcome) -> String:
  match o:
    case ProofVerifyUnavailable{_}: "ProofVerifyUnavailable"
    case ProofVerifyValid{}: "ProofVerifyValid"
    case ProofVerifyInvalid{_}: "ProofVerifyInvalid"

def indexing_attest_name(o: IndexingAttestOutcome) -> String:
  match o:
    case IndexingAttestUnavailable{_}: "IndexingAttestUnavailable"
    case IndexingAttestValid{}: "IndexingAttestValid"
    case IndexingAttestInvalid{_}: "IndexingAttestInvalid"