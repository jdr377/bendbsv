import Base
import ../crypto/ecdsa_limb.bend as Ecdsa
import ../merkle/bump_validate.bend as BumpValidate
import ../merkle/bump_wire.bend as Bump
import ../merkle/spv.bend as Spv
import ../merkle/tsc_wire.bend as Tsc
import ../primitives/bytes.bend as Bytes
import ../primitives/hash.bend as Hash
import ../primitives/u64.bend as U64
import ../primitives/validated.bend as Validated
import ../protocols/common.bend as Common
import ../script/binary.bend as Script
import ../transactions/beef_validate.bend as Graph
import ../transactions/tx_bytes.bend as Tx
import ../transactions/validate.bend as TxValidate

# ==============================================================================
# BRC-220 / BRC-222 document notarization and consent envelope records
# (bsv-plan-cat-documents)
# ==============================================================================

def hash32(+bs: +List<U32>) -> Bool:
  (Validated.bytes_ok(bs) && Nat.is_eq(List.length(&2, U32, bs), 32n))

def list_nonempty(+xs: +List<U32>) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case _:
      True{}

def repeat_byte.go(n: Nat, +b: U32, acc: +List<U32>) -> +List<U32>:
  match n:
    case 0n:
      acc
    case 1n+p:
      repeat_byte.go(p, b, b <> acc)

def repeat_byte(n: Nat, b: U32) -> +List<U32>:
  repeat_byte.go(n, b, Nil{})

# --------------------------------------------------------------------------
# Records
# --------------------------------------------------------------------------

type PartyRole is Data:
  Sender{}
  Signer{}
  Authoriser{}
  Witness{}
  CopyRecipient{}

type PartyKey is Data:
  UnboundKey{}
  BoundKey{bytes: +List<U32>}

type Party is Data:
  Party{party_id: U32, role: PartyRole, key: PartyKey}

# Stages are stored in definition order. sequence records the parties whose
# SIGN, AUTHORISE or DELEGATED_SIGN actions counted towards the thresholds.
type SigningStage is Data:
  SigningStage{members: +List<U32>, threshold: U32}

type SigningOrder is Data:
  SigningOrder{parties: +List<Party>, stages: +List<SigningStage>, sequence: +List<U32>}

type DocumentHash is Data:
  DocumentHash{
    doc_id: +List<U32>,
    content_hash: +List<U32>,
    version: U32
  }

type ConsentEnvelope is Data:
  ConsentEnvelope{
    document: DocumentHash,
    parties: +List<Party>,
    signing_order: SigningOrder,
    spv_cert_payload: +List<U32>
  }

type SpvCertificatePayload is Data:
  SpvCertificatePayload{
    txid: +List<U32>,
    output_index: U32,
    merkle_proof: +List<U32>
  }

# --------------------------------------------------------------------------
# Explicit dependency outcomes
# --------------------------------------------------------------------------

# BRC-222 section 6.1. Outpoints below are display-order txid || u32be(vout).
type ConsentStep is Data:
  ConsentStep{
    envelope_id: +List<U32>, origin: +List<U32>, step_index: U32,
    step_type: U32, party_id: U32, definition_commit: +List<U32>,
    docs_root: +List<U32>, prev_outpoint: +List<U32>, prev_digest: +List<U32>,
    fields_hash: +List<U32>, evidence_hash: +List<U32>, signed_at: U64.U64
  }

def optional_hash(+xs: +List<U32>) -> Bool:
  match xs:
    case Nil{}: True{}
    case _: Common.hash32_ok(xs)

def length_prefix(+xs: +List<U32>) -> +List<U32>:
  List.append(&2, U32, Hash.put_u32_be(U32.from_nat(List.length(&2, U32, xs))), xs)

def step_fields_ok(step: ConsentStep) -> Bool:
  match step:
    case ConsentStep{+env_id, +origin, +idx, +kind, +party, +definition, +docs, +prev, +prior, +fields, +evidence, at}:
      +fixed = Common.hash32_ok(env_id) && Common.outpoint_bytes_ok(origin) && Common.hash32_ok(definition) && Common.hash32_ok(docs) && Common.outpoint_bytes_ok(prev) && Common.hash32_ok(prior)
      +indices = U32.is_gt(idx, 0) && U32.is_gt(kind, 0) && U32.is_le(kind, 10) && U32.is_le(party, 65535)
      fixed && indices && optional_hash(fields) && optional_hash(evidence)

def step_digest.valid(ok: Bool, step: ConsentStep) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match ok:
    case False{}: Fail{Common.Invalid{"invalid consent step fields"}}
    case True{}:
      match step:
        case ConsentStep{+env_id, +origin, +idx, +kind, +party, +definition, +docs, +prev, +prior, +fields, +evidence, at}:
          # ASCII "consent envelope v1 step"
          domain : +List<U32> = [99, 111, 110, 115, 101, 110, 116, 32, 101, 110, 118, 101, 108, 111, 112, 101, 32, 118, 49, 32, 115, 116, 101, 112]
          party_be : +List<U32> = [U32.shrn(party, 8n), U32.and(party, 255)]
          Done{Hash.sha256(List.concat(&2, U32, [length_prefix(domain), env_id, origin, Hash.put_u32_be(idx), [kind], party_be, definition, docs, prev, prior, length_prefix(fields), length_prefix(evidence), U64.to_be_bytes(at)]))}

def step_digest(+step: ConsentStep) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  step_digest.valid(step_fields_ok(step), step)

def signature_check.digest(result: Result<&2, &2, Common.Diagnostic, +List<U32>>, step_key: +List<U32>, signature: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Bool>:
  match result:
    case Fail{err}: Fail{err}
    case Done{digest}: Common.verify_der_ecdsa(digest, signature, step_key, True{})

def signature_check.key(ok: Bool, step: ConsentStep, step_key: +List<U32>, signature: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Bool>:
  match ok:
    case False{}: Fail{Common.Invalid{"invalid consent step key or signature bytes"}}
    case True{}: signature_check.digest(step_digest(step), step_key, signature)

# Caller supplies the expected step key from authenticated party evidence.
# Sections 4.1 and 6.3 require low-S DER over the recomputed step digest.
def signature_check(step: ConsentStep, +step_key: +List<U32>, +signature: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Bool>:
  signature_check.key(Common.bytes_ok(step_key) && Common.sec_compressed_ok(step_key) && Common.bytes_ok(signature), step, step_key, signature)

# BRC-220 decoded certificate and SPV envelope. Certificate txid and envelope
# block_hash are in display order. The adapter decodes transport values and
# converts TSC sibling hashes to internal order.
type NotaryMode is Data:
  NotaryFull{}
  NotaryHybrid{}

type NotaryAnchor is Data:
  NotaryDirect{network: String, txid: +List<U32>, vout: U32, height: Maybe<&2, U64.U64>, block_time: Maybe<&2, U32>}
  NotaryBatch{}

type NotaryCertificate is Data:
  NotaryCertificate{
    protocol: String, version: String, mode: NotaryMode, algorithm: String, hash_algorithm: String,
    payload_hash: +List<U32>, public_key: +List<U32>, signature: +List<U32>, proof_hash: +List<U32>,
    created_at: U64.U64, anchor: NotaryAnchor
  }

type NotaryProof is Data:
  NotaryTsc{index: U64.U64, nodes: +List<Tsc.TscNode>}
  NotaryBump{bytes: +List<U32>}
  UnsupportedNotaryProof{}

type NotarySpv is Data:
  NotarySpv{raw_tx: +List<U32>, block_hash: +List<U32>, height: U64.U64, proof: NotaryProof}

type NotaryBlockClaim is Data:
  NotaryBlockClaim{hash: +List<U32>, height: U64.U64, time: Maybe<&2, U32>}

def notary_protocol_bytes() -> +List<U32>:
  [78, 79, 84, 65, 82, 89, 72, 65, 83, 72] # NOTARYHASH

def notary_algorithm_bytes() -> +List<U32>:
  [69, 67, 68, 83, 65, 45, 115, 101, 99, 112, 50, 53, 54, 107, 49] # ECDSA-secp256k1

def notary_hash_algorithm_bytes() -> +List<U32>:
  [83, 72, 65, 45, 50, 53, 54] # SHA-256

def notary_proof_hash(payload: +List<U32>, key: +List<U32>, sig: +List<U32>, created: U64.U64) -> +List<U32>:
  domain : +List<U32> = [78, 111, 116, 97, 114, 121, 72, 97, 115, 104, 47, 49, 46, 48] # NotaryHash/1.0
  Hash.sha256(List.concat(&2, U32, [
    length_prefix(domain), [1], length_prefix(notary_algorithm_bytes()), length_prefix(notary_hash_algorithm_bytes()),
    length_prefix(payload), length_prefix(key), length_prefix(sig), U64.to_be_bytes(created)
  ]))

def notary_signature(raw: Bool, digest: +List<U32>, +sig: +List<U32>, key: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Bool>:
  match raw:
    case True{}:
      Common.verify_der_ecdsa.result(Ecdsa.ecdsa_verify(digest, List.take(&2, U32, sig, 32n), List.drop(&2, U32, sig, 32n), key, False{}))
    case False{}:
      Common.verify_der_ecdsa(digest, sig, key, False{})

def notary_pushes_match(actual: +List<Script.Instruction>, expected: +List<+List<U32>>) -> Bool:
  match actual expected:
    case Nil{} Nil{}: True{}
    case Script.Push{_, bytes, _, _} <> rest value <> tail:
      Common.bytes_eq(bytes, value) && notary_pushes_match(rest, tail)
    case _ _: False{}

def notary_script_match(parsed: Result<&2, &2, Script.ScriptError, Script.Script>, fields: +List<+List<U32>>) -> Bool:
  match parsed:
    case Done{Script.Script{Script.SmallInt{0, _} <> Script.ObjectCode{106, _, _} <> rest}}:
      notary_pushes_match(rest, fields)
    case _: False{}

def notary_record_common(mode: U32, payload: +List<U32>, proof_hash: +List<U32>, key_field: +List<U32>, sig_field: +List<U32>) -> +List<+List<U32>>:
  [notary_protocol_bytes(), [1], [mode], notary_algorithm_bytes(), notary_hash_algorithm_bytes(), payload, proof_hash, key_field, sig_field]

def notary_record(mode: NotaryMode, payload: +List<U32>, proof_hash: +List<U32>, key: +List<U32>, sig: +List<U32>) -> +List<+List<U32>>:
  match mode:
    case NotaryFull{}: notary_record_common(0, payload, proof_hash, key, sig)
    case NotaryHybrid{}:
      key_hash sig_hash = Hash.sha256(key) Hash.sha256(sig)
      notary_record_common(1, payload, proof_hash, key_hash, sig_hash)

def notary_time_matches(stated: Maybe<&2, U32>, actual: U32) -> Bool:
  match stated:
    case None{}: True{}
    case Some{seconds}: U32.is_eq(seconds, actual)

def notary_header.matches(ok: Bool, timestamp: U32) -> Result<&2, &2, Common.Diagnostic, U32>:
  match ok:
    case True{}: Done{timestamp}
    case False{}: Fail{Common.Invalid{"NotaryHash block hash or time mismatch"}}

def notary_header(bound: Result<&2, &2, Spv.SpvError, Spv.BlockHeader>, block_hash: +List<U32>, time: Maybe<&2, U32>) -> Result<&2, &2, Common.Diagnostic, U32>:
  match bound:
    case Fail{_}: Fail{Common.Invalid{"NotaryHash proof root or height does not match the chain view"}}
    case Done{+header}:
      match header:
        case Spv.BlockHeader{_, _, _, +timestamp, _, _}:
          notary_header.matches(Common.bytes_eq(Bytes.reverse(Spv.header_id(header)), block_hash) && notary_time_matches(time, timestamp), timestamp)

def notary_chain(checked: Result<&2, &2, Spv.SpvError, Spv.SpvStatus>, root: +List<U32>, block: NotaryBlockClaim, view: Spv.ChainView) -> Result<&2, &2, Common.Diagnostic, U32>:
  match checked block:
    case Fail{Spv.AnchorMismatch{}} _: Fail{Common.UntrustedAnchor{"NotaryHash chain does not match its trusted anchor"}}
    case Fail{_} _: Fail{Common.Invalid{"invalid NotaryHash header chain or proof of work"}}
    case Done{Spv.UntrustedAnchor{}} _: Fail{Common.UntrustedAnchor{"NotaryHash requires a trusted chain anchor"}}
    case Done{Spv.VerifiedHeaderChain{height}} NotaryBlockClaim{hash, _, time}:
      match view:
        case Spv.ChainView{_, base, headers}: notary_header(Spv.bind_root(headers, base, height, root), hash, time)
        case Spv.CanonicalChainView{_}: Fail{Common.Invalid{"NotaryHash expects a contiguous chain view"}}

def notary_root.bound(ok: Bool, height: U64.U64, +root: +List<U32>, block: NotaryBlockClaim, +view: Spv.ChainView) -> Result<&2, &2, Common.Diagnostic, U32>:
  match ok:
    case False{}: Fail{Common.Invalid{"NotaryHash Merkle path omits the transaction or has the wrong height"}}
    case True{}:
      match view:
        case Spv.ChainView{anchor, base, headers}:
          notary_chain(Spv.spv_verify.dispatch(anchor, base, headers, height, root, True{}), root, block, view)
        case Spv.CanonicalChainView{_}: Fail{Common.Invalid{"NotaryHash expects a contiguous chain view"}}

def notary_root(validated: Result<&2, &2, BumpValidate.BumpValidateError, BumpValidate.ValidateOk>, id: +List<U32>, bump: Bump.Bump, +block: NotaryBlockClaim, view: Spv.ChainView) -> Result<&2, &2, Common.Diagnostic, U32>:
  match validated block:
    case Fail{_} _: Fail{Common.Invalid{"invalid NotaryHash Merkle path"}}
    case Done{BumpValidate.ValidateOk{+path_height, _, +root}} NotaryBlockClaim{_, height, _}:
      notary_root.bound(Common.u64_eq(path_height, height) && Graph.bump_has_txid(bump, id), path_height, root, block, view)

def notary_bump(parsed: Result<&2, &2, Bump.BumpError, Bump.Bump>, id: +List<U32>, block: NotaryBlockClaim, view: Spv.ChainView) -> Result<&2, &2, Common.Diagnostic, U32>:
  match parsed:
    case Fail{_}: Fail{Common.Invalid{"invalid NotaryHash BUMP encoding"}}
    case Done{+path}: notary_root(BumpValidate.validate_bump(path), id, path, block, view)

def notary_tsc(parsed: Result<&2, &2, Tsc.TscWireError, Bump.Bump>, id: +List<U32>, block: NotaryBlockClaim, view: Spv.ChainView) -> Result<&2, &2, Common.Diagnostic, U32>:
  match parsed:
    case Fail{_}: Fail{Common.Invalid{"invalid NotaryHash TSC path"}}
    case Done{+path}: notary_root(BumpValidate.validate_bump(path), id, path, block, view)

def notary_path(proof: NotaryProof, +block: NotaryBlockClaim, +id: +List<U32>, view: Spv.ChainView) -> Result<&2, &2, Common.Diagnostic, U32>:
  match proof block:
    case NotaryBump{bytes} _:
      notary_bump(Bump.parse_bump(bytes), id, block, view)
    case NotaryTsc{index, nodes} NotaryBlockClaim{_, height, _}:
      # An empty TSC path is a singleton. The resulting root must still match
      # the authenticated header, just as it does for nonempty paths.
      notary_tsc(Tsc.to_bump(Tsc.TscProof{index, False{}, id, Tsc.TscMerkleRoot{id}, nodes}, height), id, block, view)
    case UnsupportedNotaryProof{} _:
      Fail{Common.Unsupported{"NotaryHash SPV proof format unsupported"}}

def notary_output(selected: Maybe<Tx.TxOutBytes>, fields: +List<+List<U32>>) -> Bool:
  match selected:
    case None{}: False{}
    case Some{Tx.TxOutBytes{_, script}}: notary_script_match(Script.parse_script(script), fields)

def notary_tx.bound(ok: Bool, id: +List<U32>, block: NotaryBlockClaim, proof: NotaryProof, view: Spv.ChainView) -> Result<&2, &2, Common.Diagnostic, U32>:
  match ok:
    case True{}: notary_path(proof, block, id, view)
    case False{}: Fail{Common.Invalid{"NotaryHash transaction ID or output mismatch"}}

def notary_tx(parsed: Result<&2, &2, Tx.TxWireError, Tx.TransactionBytes>, +id: +List<U32>, txid: +List<U32>, vout: U32, fields: +List<+List<U32>>, block: NotaryBlockClaim, proof: NotaryProof, view: Spv.ChainView) -> Result<&2, &2, Common.Diagnostic, U32>:
  match parsed:
    case Fail{_}: Fail{Common.Invalid{"invalid NotaryHash anchoring transaction"}}
    case Done{Tx.TransactionBytes{_, _, outputs, _}}:
      notary_tx.bound(Common.bytes_eq(Bytes.reverse(id), txid) && notary_output(TxValidate.find_output_at(outputs, vout, 0), fields), id, block, proof, view)

def notary_height_matches(claimed: Maybe<&2, U64.U64>, actual: U64.U64) -> Bool:
  match claimed:
    case None{}: True{}
    case Some{height}: Common.u64_eq(height, actual)

def notary_anchor.fields(ok: Bool, +raw_tx: +List<U32>, txid: +List<U32>, vout: U32, fields: +List<+List<U32>>, block: NotaryBlockClaim, proof: NotaryProof, view: Spv.ChainView) -> Result<&2, &2, Common.Diagnostic, U32>:
  match ok:
    case False{}: Fail{Common.Invalid{"invalid NotaryHash anchor fields"}}
    case True{}:
      notary_tx(Tx.deserialize_checked(raw_tx), Hash.hash256(raw_tx), txid, vout, fields, block, proof, view)

def notary_anchor(anchor: NotaryAnchor, evidence: NotarySpv, fields: +List<+List<U32>>, view: Spv.ChainView) -> Result<&2, &2, Common.Diagnostic, U32>:
  match anchor evidence:
    case NotaryBatch{} _: Fail{Common.Unsupported{"NotaryHash batch anchor unsupported"}}
    case NotaryDirect{+network, +txid, vout, claimed_height, time} NotarySpv{+raw_tx, +block_hash, +height, proof}:
      network_ok = String.eq(network, "bsv-mainnet") || String.eq(network, "bsv-testnet")
      ok = network_ok && notary_height_matches(claimed_height, height) && Common.hash32_ok(txid) && Common.hash32_ok(block_hash) && Common.bytes_ok(raw_tx)
      notary_anchor.fields(ok, raw_tx, txid, vout, fields, NotaryBlockClaim{block_hash, height, time}, proof, view)

def notary_verify_signed(verified: Result<&2, &2, Common.Diagnostic, Bool>, anchor: NotaryAnchor, evidence: NotarySpv, fields: +List<+List<U32>>, view: Spv.ChainView) -> Result<&2, &2, Common.Diagnostic, U32>:
  match verified:
    case Fail{err}: Fail{err}
    case Done{False{}}: Fail{Common.Invalid{"NotaryHash payload signature mismatch"}}
    case Done{True{}}: notary_anchor(anchor, evidence, fields, view)

def notary_fields.integrity(ok: Bool, mode: NotaryMode, +payload: +List<U32>, +key: +List<U32>, +sig: +List<U32>, proof_hash: +List<U32>, anchor: NotaryAnchor, evidence: NotarySpv, view: Spv.ChainView) -> Result<&2, &2, Common.Diagnostic, U32>:
  match ok:
    case False{}: Fail{Common.Invalid{"NotaryHash proof hash mismatch"}}
    case True{}:
      raw = Nat.is_eq(List.length(&2, U32, sig), 64n)
      notary_verify_signed(notary_signature(raw, payload, sig, key), anchor, evidence, notary_record(mode, payload, proof_hash, key, sig), view)

def notary_fields(ok: Bool, mode: NotaryMode, +payload: +List<U32>, +key: +List<U32>, +sig: +List<U32>, +proof_hash: +List<U32>, created: U64.U64, anchor: NotaryAnchor, evidence: NotarySpv, view: Spv.ChainView) -> Result<&2, &2, Common.Diagnostic, U32>:
  match ok:
    case False{}: Fail{Common.Invalid{"invalid NotaryHash certificate bytes"}}
    case True{}:
      notary_fields.integrity(Common.bytes_eq(notary_proof_hash(payload, key, sig, created), proof_hash), mode, payload, key, sig, proof_hash, anchor, evidence, view)

def spv_check.profile(protocol_ok: Bool, supported: Bool, mode: NotaryMode, +payload: +List<U32>, +key: +List<U32>, +sig: +List<U32>, +proof_hash: +List<U32>, created: U64.U64, anchor: NotaryAnchor, spv: NotarySpv, view: Spv.ChainView) -> Result<&2, &2, Common.Diagnostic, U32>:
  match protocol_ok supported:
    case False{} _: Fail{Common.Invalid{"invalid NotaryHash protocol or hash algorithm"}}
    case True{} False{}: Fail{Common.Unsupported{"NotaryHash version or signature algorithm unsupported"}}
    case True{} True{}:
      bytes_ok = Common.hash32_ok(payload) && Common.hash32_ok(proof_hash) && Common.bytes_ok(key) && Common.bytes_ok(sig)
      sizes_ok = (Nat.is_eq(List.length(&2, U32, key), 33n) || Nat.is_eq(List.length(&2, U32, key), 65n)) && Common.byte_length_in(8n, 72n, sig)
      notary_fields(bytes_ok && sizes_ok, mode, payload, key, sig, proof_hash, created, anchor, spv, view)

# Returns the authenticated header timestamp. The caller selects the chain
# view and its trusted anchor. Its adapter establishes network, difficulty and
# best-chain status independently of claims in the certificate.
def spv_check(evidence: Maybe<&2, NotarySpv>, cert: NotaryCertificate, view: Spv.ChainView) -> Result<&2, &2, Common.Diagnostic, U32>:
  match evidence cert:
    case None{} _: Fail{Common.MissingDependency{"NotaryHash SPV evidence missing"}}
    case Some{spv} NotaryCertificate{protocol, version, mode, algorithm, hash_algorithm, +payload, +key, +sig, +proof_hash, created, anchor}:
      protocol_ok = String.eq(protocol, "NotaryHash") && String.eq(hash_algorithm, "SHA-256")
      supported = String.eq(version, "1.0") && String.eq(algorithm, "ECDSA-secp256k1")
      spv_check.profile(protocol_ok, supported, mode, payload, key, sig, proof_hash, created, anchor, spv, view)

# --------------------------------------------------------------------------
# Validation
# --------------------------------------------------------------------------

def role_eq(a: PartyRole, b: PartyRole) -> Bool:
  match a b:
    case Sender{} Sender{}: True{}
    case Signer{} Signer{}: True{}
    case Authoriser{} Authoriser{}: True{}
    case Witness{} Witness{}: True{}
    case CopyRecipient{} CopyRecipient{}: True{}
    case _ _: False{}

def key_eq(a: PartyKey, b: PartyKey) -> Bool:
  match a b:
    case UnboundKey{} UnboundKey{}: True{}
    case BoundKey{x} BoundKey{y}: Common.bytes_eq(x, y)
    case _ _: False{}

def party_eq(a: Party, b: Party) -> Bool:
  match a b:
    case Party{i, r, k} Party{j, s, l}:
      U32.is_eq(i, j) && role_eq(r, s) && key_eq(k, l)

def parties_eq(a: +List<Party>, b: +List<Party>) -> Bool:
  match a b:
    case Nil{} Nil{}: True{}
    case x <> xs y <> ys: party_eq(x, y) && parties_eq(xs, ys)
    case _ _: False{}

# The private definition can precede key discovery (BRC-222 section 10.2).
# HASH160 is a local key reference. A supplied SEC key must be compressed and on-curve.
def key_valid(k: PartyKey) -> Bool:
  match k:
    case UnboundKey{}: True{}
    case BoundKey{+bs}: Common.bytes_ok(bs) && (Common.hash20_ok(bs) || Common.sec_compressed_ok(bs))

def party_valid(p: Party) -> Bool:
  match p:
    case Party{+id, role, key}:
      U32.is_lt(id, 64) && Bool.not(Bool.xor(U32.is_eq(id, 0), role_eq(role, Sender{}))) && key_valid(key)

def roster_valid(parties: +List<Party>, +index: U32) -> Bool:
  match parties:
    case Nil{}: U32.is_gt(index, 0)
    case +p <> rest:
      match p:
        case Party{id, _, _}:
          U32.is_eq(id, index) && party_valid(p) && roster_valid(rest, (index + 1 : U32))

def signing_member(+id: U32, parties: +List<Party>) -> Bool:
  match parties:
    case Nil{}: False{}
    case Party{i, +role, _} <> rest:
      (U32.is_eq(id, i) && (role_eq(role, Signer{}) || role_eq(role, Authoriser{}))) || signing_member(id, rest)

def includes_id(+id: U32, ids: +List<U32>) -> Bool:
  match ids:
    case Nil{}: False{}
    case x <> rest: U32.is_eq(x, id) || includes_id(id, rest)

def members_valid(members: +List<U32>, +parties: +List<Party>) -> Bool:
  match members:
    case Nil{}: True{}
    case +id <> +rest:
      signing_member(id, parties) && Bool.not(includes_id(id, rest)) && members_valid(rest, parties)

# Match one stage's threshold against the next actions. Carry seen IDs across
# stages because a party may contribute to progress only once.
def consume_stage(needed: Nat, ok: Bool, +members: +List<U32>, +actions: +List<U32>, +seen: +List<U32>) -> Maybe<(+List<U32> & +List<U32>)>:
  match needed ok:
    case _ False{}: None{}
    case 0n True{}: Some{(actions, seen)}
    case 1n+p True{}:
      match actions:
        case Nil{}: None{}
        case +id <> rest:
          consume_stage(p, includes_id(id, members) && Bool.not(includes_id(id, seen)), members, rest, id <> seen)

def apply_stage(valid: Bool, threshold: U32, members: +List<U32>, actions: +List<U32>, seen: +List<U32>) -> Maybe<(+List<U32> & +List<U32>)>:
  match valid:
    case False{}: None{}
    case True{}: consume_stage(U32.to_nat(threshold), True{}, members, actions, seen)

def stage_order(stages: +List<SigningStage>, progress: Maybe<(+List<U32> & +List<U32>)>, +parties: +List<Party>) -> Bool:
  match stages progress:
    case _ None{}: False{}
    case Nil{} Some{(actions, _)}: Bool.not(list_nonempty(actions))
    case SigningStage{+members, +threshold} <> rest Some{(actions, seen)}:
      ok = U32.is_gt(threshold, 0) && U32.is_le(threshold, 64) && members_valid(members, parties)
      stage_order(rest, apply_stage(ok, threshold, members, actions, seen), parties)

def document_hash_valid(+d: DocumentHash) -> Bool:
  match d:
    case DocumentHash{doc_id, content_hash, version}:
      +a = list_nonempty(doc_id) && Common.bytes_ok(doc_id)
      +b = hash32(content_hash)
      +c = U32.is_gt(version, 0)
      (a && b && c)

def signing_order_valid(+s: SigningOrder) -> Bool:
  match s:
    case SigningOrder{+parties, stages, sequence}:
      roster_valid(parties, 0) && stage_order(stages, Some{(sequence, Nil{})}, parties)

def signing_order_parties(s: SigningOrder) -> +List<Party>:
  match s:
    case SigningOrder{parties, _, _}: parties

def consent_envelope_valid(+e: ConsentEnvelope) -> Bool:
  match e:
    case ConsentEnvelope{document, parties, signing_order, spv_cert_payload}:
      +a = document_hash_valid(document)
      +b = U32.is_gt(U32.from_nat(List.length(&2, Party, parties)), 0)
      +c = signing_order_valid(signing_order)
      +d = list_nonempty(spv_cert_payload) && Common.bytes_ok(spv_cert_payload)
      +e = parties_eq(parties, signing_order_parties(signing_order))
      (a && b && c && d && e)

def spv_payload_valid(+p: SpvCertificatePayload) -> Bool:
  match p:
    case SpvCertificatePayload{txid, output_index, merkle_proof}:
      +a = hash32(txid)
      +b = list_nonempty(merkle_proof) && Common.bytes_ok(merkle_proof)
      (a && b)

# --------------------------------------------------------------------------
# Samples
# --------------------------------------------------------------------------

def sample_hash32() -> +List<U32>:
  repeat_byte(32n, 2)

def sample_party_valid() -> Party:
  Party{0, Sender{}, BoundKey{repeat_byte(20n, 2)}}

def sample_party_invalid() -> Party:
  Party{0, Sender{}, BoundKey{sample_hash32()}}

def sample_document_valid() -> DocumentHash:
  DocumentHash{sample_hash32(), sample_hash32(), 1}

def sample_document_invalid() -> DocumentHash:
  DocumentHash{sample_hash32(), sample_hash32(), 0}

def sample_parties() -> +List<Party>:
  [sample_party_valid(), Party{1, Signer{}, UnboundKey{}}]

def sample_signing_order_valid() -> SigningOrder:
  SigningOrder{sample_parties(), [SigningStage{[1], 1}], [1]}

def sample_signing_order_invalid() -> SigningOrder:
  SigningOrder{sample_parties(), [SigningStage{[1], 1}], Nil{}}

def sample_consent_valid() -> ConsentEnvelope:
  ConsentEnvelope{sample_document_valid(), sample_parties(), sample_signing_order_valid(), sample_hash32()}

def sample_consent_invalid() -> ConsentEnvelope:
  ConsentEnvelope{sample_document_invalid(), sample_parties(), sample_signing_order_valid(), sample_hash32()}

def sample_consent_party_mismatch() -> ConsentEnvelope:
  ConsentEnvelope{sample_document_valid(), [Party{0, Sender{}, UnboundKey{}}, Party{1, Signer{}, UnboundKey{}}], sample_signing_order_valid(), sample_hash32()}

def sample_spv_payload_valid() -> SpvCertificatePayload:
  SpvCertificatePayload{sample_hash32(), 0, sample_hash32()}

def sample_spv_payload_invalid() -> SpvCertificatePayload:
  SpvCertificatePayload{sample_hash32(), 0, Nil{}}
