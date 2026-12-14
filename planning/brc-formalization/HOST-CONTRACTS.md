# Host contracts (generated)

## BRC-0002-R001
- Requirement: The BRC-2 cryptographic construction (BRC-43 invoice, BRC-42 child keys, ECDH shared secret, AES-256-GCM) remains the basis for wallet encrypt/decrypt, exposed in current implementations through BRC-100 with protocolID, keyID, counterparty, privileged, privilegedReason, and seekPermission arguments.
- Host responsibilities: Enforce BRC-43/BRC-73 permission decisions before invoking the engine; supply identity key and IV per call.
- Assumptions: BRC-1 message framing in the pinned text is historical and superseded by BRC-100 typing (pinned lines 53-54).
- Verdict: PARTIALLY_SATISFIED

## BRC-0002-R002
- Requirement: Encryption MUST compute the BRC-43 invoice from security level, protocol ID, and key ID; derive the sender's child private key and the recipient's child public key via BRC-42; compute the ECDH shared point; and use its X coordinate as exactly 32 big-endian bytes (no hashing of X or Y) as the AES-256-GCM key.
- Host responsibilities: Supply the correct counterparty (explicit/self/anyone per R008) and matching protocolID/keyID on both sides.
- Assumptions: Counterparty SEC input (when explicit) is a valid curve point, enforced by decode_sec_pubkey in brc2_shared_ecdh.
- Verdict: SATISFIED

## BRC-0002-R003
- Requirement: Encryption MUST use a randomly generated 256-bit (32-byte) initialization vector with AES-256-GCM and return IV || ciphertext || authenticationTag with a 32-byte IV and 16-byte tag.
- Host responsibilities: Generate a fresh CSPRNG 32-byte IV for every encrypt call; never reuse an IV under the same derived key, never use a static context IV.
- Assumptions: Each (symmetric key) is bound to one protocolID/keyID/counterparty triple, so IV freshness must hold per encryption under that key.
- Verdict: PARTIALLY_SATISFIED

## BRC-0002-R004
- Requirement: Decryption MUST recompute the same invoice and child ECDH X-coordinate key (32-byte big-endian, no hashing), split the packet as first-32-byte IV, last-16-byte tag, and intervening ciphertext, and reject values shorter than 48 bytes as invalid.
- Host responsibilities: Identify legacy hashed-key ciphertexts before attempting migration; never silently drop tags or change keys.
- Assumptions: Sender and recipient use identical protocolID/keyID/counterparty so derived keys coincide.
- Verdict: SATISFIED

## BRC-0002-R005
- Requirement: Authentication failure MUST produce an error and unauthenticated plaintext MUST NOT be returned on decryption.
- Host responsibilities: Treat every decryption error as terminal; never surface partially decrypted bytes from any fallback path.
- Assumptions: Engine maps AesGcm Fail to ERR_DECRYPTION_FAILED with unchanged wallet state (exec_decrypt.gcm lines 3877-3882).
- Verdict: SATISFIED

## BRC-0002-R006
- Requirement: BRC-69 Method 1 disclosure of a counterparty pair's root ECDH shared point suffices, for known identity public keys and derivation labels, to compute this scheme's child ECDH point and encryption key for that pair across protocols and key IDs, including earlier ciphertext.
- Host responsibilities: Warn before any BRC-69 Method 1 root-linkage revelation that it retroactively exposes BRC-2 confidentiality for that identity pair.; Never represent permission/timestamp controls as restricting the disclosed-key capability.
- Assumptions: Attacker knows both identity public keys and the derivation label (protocolID/keyID) for the target ciphertext.
- Verdict: PARTIALLY_SATISFIED

## BRC-0002-R007
- Requirement: Encryption to 'anyone' (private key publicly 1) MUST NOT be represented as confidential from the public, and BRC-69 Method 2 / in-transit protection do not guarantee confidentiality when needed key material is known.
- Host responsibilities: Never market counterparty='anyone' encryption as confidential in UI, docs, or API descriptions.; Warn at revelation/encryption time whenever anyone-counterparty or disclosed linkage material is in scope.
- Assumptions: Anyone counterparty means the well-known scalar 1, per BRC-43.
- Verdict: PARTIALLY_SATISFIED

## BRC-0002-R008
- Requirement: An encryption request carries protocolID (security level + protocol), keyID, and counterparty (or 'self') in its header with plaintext as payload; the response is IV || ciphertext || authenticationTag (32-byte IV, 16-byte tag). Absent counterparty defaults to self in the BRC-100 engine.
- Host responsibilities: Supply correct keyID and counterparty; treat absent counterparty as self, never as anyone.
- Assumptions: BRC-100 argument names replace the historical BRC-1 message header fields.
- Verdict: SATISFIED

## BRC-0002-R009
- Requirement: A decryption request carries protocolID, keyID, and counterparty (or 'self') with IV || ciphertext || authenticationTag as payload, and the response payload is the decrypted plaintext; absent counterparty defaults to self.
- Host responsibilities: Convey the full header triple with every ciphertext; never assume recipient-side defaults beyond self.
- Assumptions: Conveyance of protocolID/keyID/counterparty to the recipient is out-of-band per the pin.
- Verdict: SATISFIED

## BRC-0002-R010
- Requirement: When a client cannot fulfil encryption/decryption it SHOULD respond with a JSON Cryptography Error whose status is always 'error', code is a machine-readable string, and description MUST be human-readable.
- Host responsibilities: Serialize engine errors to applications preserving status/code/description; never swallow the code into a generic failure.
- Assumptions: BRC-100 WalletError typing is the current error contract superseding the historical JSON object.
- Verdict: PARTIALLY_SATISFIED

## BRC-0002-R011
- Requirement: The published test vector MUST hold: identity key 6a2991...b8 with security level 2, protocol 'BRC2 Test', keyID 42, and the pinned counterparty public key decrypts the pinned ciphertext to 'BRC-2 Encryption Compliance Validated!' and validates the pinned HMAC for 'BRC-2 HMAC Compliance Validated!'.
- Host responsibilities: None; vector conformance is implementation-side.
- Assumptions: Fixture driver maps ReqDecrypt/ReqVerifyHmac engine calls faithfully (driver not re-inspected line-by-line here).
- Verdict: PARTIALLY_SATISFIED

## BRC-0002-R012
- Requirement: Current @bsv/sdk BRC-100 wallet interfaces and wallet permission enforcement incorporate this encryption capability, with KeyDeriver using the child ECDH X coordinate as key and SymmetricKey serializing 32-byte IV, ciphertext, and 16-byte tag.
- Host responsibilities: Expose encrypt/decrypt/createHmac/verifyHmac through the wallet permission layer with per-call IVs, or stop advertising them in page.js.
- Assumptions: BRC-78 encryptMessage in the wallet is a distinct scheme and does not satisfy BRC-2/BRC-100 encrypt.
- Verdict: PARTIALLY_SATISFIED

## BRC-0003-R001
- Requirement: BRC-3 enables private digital signatures that only the intended counterparty can verify: without the BRC-42 shared secret no third party can discover the signer's child public key, so a third party cannot validate the signature (abstract privacy property; anyone-counterparty signatures are the public exception).
- Host responsibilities: Convey signature, counterparty identity, security level, protocol ID and key ID to the verifier through an authenticated channel.; Keep master private keys inside the trusted signer boundary.
- Assumptions: Counterparty and protocol/key identifiers are conveyed to the verifier out of band (BRC-3 lines 37-38 place conveyance out of scope).; Master private keys are held only by their owners; anyone-counterparty signatures are intentionally publicly verifiable.
- Verdict: PARTIALLY_SATISFIED

## BRC-0003-R002
- Requirement: The operative modern surface is BRC-100 createSignature/verifySignature (protocolID, keyID, counterparty, optional privileged/seekPermission, byte payloads); the BRC-1 message framing and legacy SDK references in the body are historical.
- Host responsibilities: Wallet hosts must route application createSignature/verifySignature calls into the Bend engine (or Wire100 frames) and perform origin authentication, permission prompting and privileged-key separation before invocation.
- Assumptions: The status note in the pinned text governs: BRC-1 framing requirements are historical and assessed only as superseded scope.
- Verdict: PARTIALLY_SATISFIED

## BRC-0003-R003
- Requirement: Signature creation: compute the BRC-43 invoice number from security level, protocol ID and key ID; derive the signer's own child private key with BRC-42; compute the ECDSA signature with that child key. The specification is silent about ECDSA k-value utilization.
- Host responsibilities: Supply the master private key and keep it secret; authorise the signing origin and permission scope before invoking the engine.
- Assumptions: Digest is SHA-256(data) unless a direct hash is supplied (BRC-100 mode); BRC-3 text itself does not name the hash, so this is the SDK/BRC-100 convention.; RFC6979 deterministic nonces and low-S-on-sign are local policies compatible with the k-silence.
- Verdict: SATISFIED

## BRC-0003-R004
- Requirement: Verification: the verifier, having somehow learned the signature, counterparty (signer), security level, protocol ID and key ID, computes the BRC-43 invoice, derives the signer's child public key with BRC-42 using its own private key and the sender's public key, and verifies the ECDSA signature against the message with that child public key.
- Host responsibilities: Convey all verification inputs to the verifier wallet and supply the verifier's private key for non-anyone counterparties.; Authenticate the claimed signer identity key where the application requires it; Bend only derives from supplied keys.
- Assumptions: Conveyance of signature/counterparty/level/protocol/keyID to the verifier is out of scope per line 37 and is a host duty.; Digest mode (data hash vs direct hash) matches the signer's mode.
- Verdict: SATISFIED

## BRC-0003-R005
- Requirement: Signature creation request content: a header carrying protocolID (security level + protocol name array), keyID and counterparty (anyone or self), with the payload comprising the data to sign.
- Host responsibilities: Populate protocolID/keyID/counterparty faithfully from the application request and obtain user permission at the stated security level.
- Assumptions: Historical BRC-1 framing is superseded by the pinned status note; assessed here as the BRC-100 request shape.
- Verdict: PARTIALLY_SATISFIED

## BRC-0003-R007
- Requirement: Signature verification request content: a header carrying protocolID, keyID, counterparty (self or anyone) and the DER signature, with the payload comprising the data to verify.
- Host responsibilities: Supply the DER signature and all header fields exactly as received; Bend cannot distinguish a faithful copy from a substituted one.
- Assumptions: BRC-100 argument shape is the operative request surface per the status note.
- Verdict: PARTIALLY_SATISFIED

## BRC-0003-R008
- Requirement: The verification response is a JSON payload whose result field is true if the signature is valid and false otherwise.
- Host responsibilities: Wallet hosts that expose legacy BRC-3-shaped JSON to applications must translate the error outcome to {result:false} at their own boundary if they advertise that shape.
- Assumptions: The status note resolves the conflict: BRC-100 error-on-invalid is the intended current semantics.
- Verdict: PARTIALLY_SATISFIED

## BRC-0003-R009
- Requirement: On any failure to fulfil signature creation or verification, respond with a Signature Error object: status always the string "error", a machine-readable code string, and every error carrying a human-readable description.
- Host responsibilities: Hosts must render the typed error (status/code/description) faithfully to applications and must not swallow codes into opaque failures.
- Assumptions: Typed WalletError is the current BRC-100 error representation; literal JSON belongs to the historical framing.
- Verdict: PARTIALLY_SATISFIED

## BRC-0009-R001
- Requirement: Status scope: BRC-9 describes SPV for the older BRC-8 JSON envelope/mAPI model; current flows use BRC-62 BEEF, BRC-95 Atomic BEEF, BUMP proofs and chain trackers, and the BRC-8/mAPI-specific checks are historical unless a legacy protocol explicitly still exchanges BRC-8 envelopes.
- Host responsibilities: Choose the modern BEEF/Atomic payload model; supply headers/anchor/policy (see step requirements).
- Assumptions: Host integrations follow the Status Note (BEEF-family payloads), not legacy BRC-8/mAPI envelopes, unless explicitly maintaining a legacy exchange.
- Verdict: SATISFIED

## BRC-0009-R002
- Requirement: Step 1: Ensure the received BRC-8 Envelope is in the correct format.
- Host responsibilities: Legacy BRC-8 exchanges, if any, must validate/convert envelopes host-side before any modern SPV call.
- Assumptions: No legacy BRC-8 exchange is being maintained (Status Note condition, R001).
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0009-R003
- Requirement: Step 2: Add any previously-unknown headers provided in the envelope to the chain of headers.
- Host responsibilities: Fetch/persist headers, maintain tip + work + difficulty history, and feed validated snapshots to SPV calls.
- Assumptions: Host maintains the header store and tip state between calls; resumed mainnet state must come from its own prior successful verification.
- Verdict: PARTIALLY_SATISFIED

## BRC-0009-R004
- Requirement: Step 3: Ensure all SPV proofs link back to the genesis block and the chain with the most proof-of-work.
- Host responsibilities: Establish the trusted anchor (genesis or authenticated checkpoint), maintain most-work chain selection and difficulty history, and supply only canonical snapshots to Bend; Bend cannot fetch or elect chains.
- Assumptions: Host supplies an anchored view derived from authenticated canonical headers (contiguous view linked from a trusted anchor, or sparse canonical snapshot), optionally stabilized via HeaderChain/Mainnet ops.
- Verdict: PARTIALLY_SATISFIED

## BRC-0009-R005
- Requirement: Step 4: Ensure all signatures on provided mAPI responses are valid.
- Host responsibilities: Legacy mAPI hosts must validate response signatures themselves; Bend SPV lanes must never be fed mAPI-era proof substitutes.
- Assumptions: No mAPI responses are accepted as evidence (Status Note condition).
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0009-R006
- Requirement: Step 5: Ensure all specified minerID public keys have endorsed all mAPI responses.
- Host responsibilities: Legacy mAPI hosts only; modern hosts must not treat miner identity as a substitute for PoW/anchor checks.
- Assumptions: No mAPI responses are accepted as evidence (Status Note condition).
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0009-R007
- Requirement: Step 6: If only confirmed inputs are allowed, every specified input transaction is directly proven with an SPV proof rather than relying on a chain of mAPI responses.
- Host responsibilities: Decide confirmed-only policy; Bend guarantees any accepted mined input carries an anchored SPV proof and any unmined input carries full script/value replay.
- Assumptions: Host policy 'confirmed only' is expressed by requiring anchored records / receipt profiles; Bend enforces the proof mechanics.
- Verdict: SATISFIED

## BRC-0009-R008
- Requirement: Step 7: The transaction is valid according to Bitcoin rules (sum of input amounts >= sum of output amounts).
- Host responsibilities: None for unmined validity; for mined subjects hosts must understand inclusion (not re-execution) is the guarantee.
- Assumptions: Mined ancestry is trusted exactly to the anchored-inclusion contract (R004); unmined validity is fully rechecked.
- Verdict: PARTIALLY_SATISFIED

## BRC-0009-R009
- Requirement: Step 8: The locktime of the transaction is as requested in the invoice.
- Host responsibilities: Supply requested locktime (and sequences) via verifyReceipt/verifyPayment or CLI payment profiles; wallet internalize alone does not enforce merchant-specific locktime.
- Assumptions: Invoice terms are supplied by the caller/merchant host as PaymentTerms.
- Verdict: PARTIALLY_SATISFIED

## BRC-0009-R010
- Requirement: Step 9: If locktime is in the future, all sequence numbers are UINT_MAX, unless working with a continuously-updating payment-channel application expecting an updated transaction later.
- Host responsibilities: Supply authenticated height/MTP; payment-channel hosts must use ExactSequences terms explicitly instead of relying on default all-final terms.
- Assumptions: Host supplies trustworthy chain height/MTP when finality context is required.
- Verdict: PARTIALLY_SATISFIED

## BRC-0009-R011
- Requirement: Step 10: Evaluating the locking scripts from input transactions and then the unlocking scripts in each input is successful, ensuring all inputs were properly spent.
- Host responsibilities: Choose script policy flags and budget; Bend fails closed on exhaustion/unsupported instead of skipping inputs.
- Assumptions: Parent outputs (script+satoshis) come only from verified earlier records; policy budget is adequate for honest scripts.
- Verdict: SATISFIED

## BRC-0009-R012
- Requirement: Step 11: The transaction was properly signed.
- Host responsibilities: Supply complete transaction + source amounts and choose script policy flags honestly for the expected era.
- Assumptions: Full spending transaction available for preimage construction (host/wallet supplies it).
- Verdict: SATISFIED

## BRC-0009-R013
- Requirement: Step 12: The transaction contains the output scripts and amounts that were requested in the invoice.
- Host responsibilities: Payment acceptors must call verifyPayment/brc9-payment (or equivalent) with invoice outputs; internalizeAction alone does not enforce invoice amounts.
- Assumptions: Merchant/host supplies ExpectedOutputs from the invoice.
- Verdict: PARTIALLY_SATISFIED

## BRC-0009-R014
- Requirement: Step 13: The transaction pays a sufficient fee according to the rules of the fee model being used.
- Host responsibilities: Compute the sufficient-fee floor from the chosen fee model and pass it as minimum_tx_fee; Bend enforces only the comparison.
- Assumptions: Host fee model converts its rules into a per-transaction minimum before calling Bend.
- Verdict: PARTIALLY_SATISFIED

## BRC-0009-R015
- Requirement: Merchants MAY take additional measures (mAPI status/double-spend subscriptions, sender identity verification, waiting for confirmations, escrow).
- Host responsibilities: Implement chosen measures (confirmations policy, double-spend monitoring, sender verification, escrow) in host/wallet layers.
- Assumptions: Merchant risk policy decides which MAY measures apply.
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0010-R002
- Requirement: The specification of the format is the external TSC Merkle Proof Standardized Format reachable at the URL given in BRC-10 (incorporation by reference).
- Host responsibilities: Pin and archive the external TSC text (or an immutable snapshot) so conformance can be rechecked; supply trusted canonical headers for inclusion verification (see BRC-9/BRC-11 lanes).
- Assumptions: TSC standard snapshot TS 2020.010-31 v0.5 as recorded in tsc_wire.bend header is the intended external text.
- Verdict: INDETERMINATE

## BRC-0011-R002
- Requirement: In JSON form, the Height target uses targetType 'height' with an integer target value (existing types: 'hash' 64 hex chars, 'header' 160 hex chars, 'merkleRoot' 64 hex chars).
- Host responsibilities: Parse JSON targetType/target (integer height, hex hash/header/root) and reject malformed or oversized values before calling Bend.; Bind the parsed integer height to the U64 TscHeight without loss for values >= 2^32 that Bend JSON emission cannot reproduce.
- Assumptions: Host adapter parses JSON text and constructs TscProof values; Bend never parses JSON (documented module boundary).
- Verdict: PARTIALLY_SATISFIED

## BRC-0011-R003
- Requirement: A merkle proof is completed only by confirming from a trusted copy of block headers that a block exists whose merkle root equals the computed root; a merkle root, block hash, or block header supplied inside the proof is only an identifier for which header to check, and if no matching header is found the proof is invalid regardless of additional target values.
- Host responsibilities: Supply and authenticate the canonical header snapshot (best-chain membership remains host knowledge).; Treat TscUnknownChainContext and TscUntrustedChainView as failures, never as proof success.; Decide check_pow policy; Bend can enforce declared nBits PoW when asked.
- Assumptions: The CanonicalHeader entries supplied by the host are an authenticated trusted copy (height, header id, 80-byte header).; Strictly increasing heights are required; verify_tsc_canonical rejects unordered views as TscUntrustedChainView.
- Verdict: SATISFIED

## BRC-0011-R004
- Requirement: With a height target, no hash indices are needed: the target block header can be found directly by height in a trusted local copy of headers (each header is exactly 80 bytes).
- Host responsibilities: Provide the height-indexed trusted header store and translate the requested height into snapshot entries.; Establish that the snapshot is the trusted/best chain copy the BRC motivation assumes.
- Assumptions: Host maintains the trusted header copy indexed by height and materialises CanonicalHeader records for Bend.; Heights in the snapshot are unique and increasing.
- Verdict: PARTIALLY_SATISFIED

## BRC-0011-R005
- Requirement: Deprecate targetType values other than height (hash, header, merkleRoot): the existing target types and values are irrelevant to completing a merkle proof given the remaining values, so height is the preferred/only target in the deprecated-proof profile.
- Host responsibilities: Keep the height-only default in production profiles; treat explicit legacy opt-in as a deliberate compatibility decision.
- Assumptions: Callers that need legacy-target verification must explicitly opt in via allow_legacy_targets.
- Verdict: SATISFIED

## BRC-0012-R004
- Requirement: Each input's previous transaction hash is a 32-byte hash in little-endian (internal/wire) byte order.
- Host responsibilities: Reverse bytes only for display TXID hex; never mutate stored wire-order hashes.
- Assumptions: 'Little-endian' for a hash means internal byte order as used on the wire (see also frame TXID field, R026).
- Verdict: SATISFIED

## BRC-0012-R009
- Requirement: Each output value is an 8-byte little-endian integer amount, preserved byte-for-byte and interpretable as a U64 little-endian amount.
- Host responsibilities: Construct TxOutBytes amounts via U64.to_le_bytes (exactly 8 bytes); do not hand-build short/long amount lists for serialization.
- Assumptions: Well-formed records carry exactly 8 satoshi bytes (wf_tx precondition).
- Verdict: SATISFIED

## BRC-0012-R016
- Requirement: Script fields (unlocking and locking scripts) are interpreted as bytecode for Bitcoin Script (BRC-14).
- Host responsibilities: Callers needing script validity must additionally run BRC-14 parsing/execution; the raw codec alone does not confer it.
- Assumptions: Script-layer validation, where required, composes BRC-14 parsing over the preserved bytes.
- Verdict: PARTIALLY_SATISFIED

## BRC-0012-R017
- Requirement: The transaction hash (TXID) is the double-SHA256 hash of the entire serialized transaction, in internal byte order (display form is its byte reversal).
- Host responsibilities: Reverse bytes only for display; keep internal-order TXIDs for wire/outpoint use.
- Assumptions: Serialization is canonical (minimal CompactSize), so the hashed bytes are unique for a given transaction record.
- Verdict: SATISFIED

## BRC-0012-R018
- Requirement: A standalone raw transaction parse consumes the entire input: bytes remaining after the locktime (or any unconsumed suffix) are not a valid raw transaction encoding.
- Host responsibilities: Use deserialize_checked (not parse_prefix) for standalone transaction inputs; check TransactionPrefix.rest is empty if parse_prefix is used.
- Assumptions: Standalone raw transactions are parsed via deserialize_checked/deserialize_transaction/deserialize (all funnel to the exact-remainder checker).
- Verdict: PARTIALLY_SATISFIED

## BRC-0012-R019
- Requirement: Variable integers use the canonical (minimal) tier for their value, and declared counts/script lengths are bounded by the remaining input before narrowing (no nonminimal spellings, no overflow-then-truncate, no unbounded Nat magnitudes).
- Host responsibilities: Do not feed JS-wallet local parser output back as canonical transactions; Bend codec is the canonicality authority.
- Assumptions: Canonical minimal encoding is the intended reading (consensus/TS strict varint), recorded as local policy where the pinned text is silent.
- Verdict: PARTIALLY_SATISFIED

## BRC-0012-R020
- Requirement: Raw transactions are transported inside a frame envelope: a fixed-size 44-byte header followed by the raw transaction payload, with all multi-byte header integers big-endian.
- Host responsibilities: No Bend host contract exists for this frame; any host implementing it must do so outside the audited codec.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0012-R021
- Requirement: Frame network magic must be 0xE3E1F3E8 (bytes 0-3); receivers must reject frames with any other value.
- Host responsibilities: A future frame receiver must compare bytes 0-3 to E3 E1 F3 E8 and reject otherwise.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0012-R022
- Requirement: Frame protocol version (bytes 4-5) is 0x02BF (703) on emission and is informational: receivers do not validate it.
- Host responsibilities: Future emitters should write 02BF; future receivers must ignore the field.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0012-R023
- Requirement: Frame version byte (byte 6) must be 0x01; receivers must reject frames with unknown version bytes.
- Host responsibilities: Future receivers must reject frame-version != 0x01.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0012-R024
- Requirement: Frame reserved byte (byte 7) must be 0x00.
- Host responsibilities: Future emitters must zero the reserved byte; receivers should reject nonzero values per 'must be 0x00'.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0012-R025
- Requirement: Frame transaction ID field (bytes 8-39) is the raw 256-bit TXID in internal byte order (byte-reversed display form).
- Host responsibilities: Future frame code must copy internal-order TXID bytes and verify header-vs-payload binding if receivers rely on it.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0012-R026
- Requirement: Frame payload length (bytes 40-43) is a big-endian uint32 giving the byte count of the payload that follows the 44-byte header.
- Host responsibilities: Future receivers must require remaining bytes == declared BE length (and payload parse consuming exactly that span).
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0012-R027
- Requirement: The frame payload (byte 44 onward) is the raw serialized transaction defined by the Specification section.
- Host responsibilities: Frame hosts must slice exactly the declared payload span before handing bytes to the raw parser.
- Assumptions: Payload span is exactly the declared length.
- Verdict: PARTIALLY_SATISFIED

## BRC-0014-R002
- Requirement: Hexadecimal format: a string of hexadecimal digits representing the binary script, each byte represented by two hexadecimal digits (example 76a914...88ac).
- Host responsibilities: C/JS/wallet hosts must do their own byte<->hex conversion for script exchange; only the generic Bend Bytes codec and CLI-internal parseHex exist.
- Assumptions: Hex strings contain no 0x prefix, whitespace, or separators (none are shown in BRC-14).
- Verdict: PARTIALLY_SATISFIED

## BRC-0014-R004
- Requirement: SASM format: a shortening of ASM using lowercase opcode names without the OP_ prefix, with the same inline hex data token, e.g. 'dup hash160 57f5...cba equalverify checksig'.
- Host responsibilities: Hosts needing SASM must translate it to ASM themselves; no Bend/consumer entry point accepts or emits SASM.
- Assumptions: (none)
- Verdict: VIOLATED

## BRC-0014-R005
- Requirement: Conversions and use: scripts in any format can be included as locking or unlocking scripts in a transaction; binary can be created from hex opcodes and hex from binary; ASM can be written as a string in the appropriate format.
- Host responsibilities: Hosts must preserve original binary bytes for txid/sighash-intensive uses instead of roundtripping through ASM text, which normalizes push widths.
- Assumptions: Locking/unlocking scripts reach transactions as raw bytes; hex/ASM are interchange spellings converted before inclusion.
- Verdict: PARTIALLY_SATISFIED

## BRC-0016-R006
- Requirement: OP_CHECKSIG verifies that the signature provided by the spender is valid for the public key associated with the address.
- Host responsibilities: Supply the real spending transaction context (prevouts, outputs, source amount) and script policy; Bend refuses signature opcodes without an authenticated context.
- Assumptions: Caller supplies the complete spending transaction, source satoshis and locking script so a SigContext can be authenticated; script policy flags and per-script budget are explicit policy inputs.
- Verdict: SATISFIED

## BRC-0016-R007
- Requirement: Key/address creation flow: a public key is hashed with SHA256 then RIPEMD160 to obtain the 20-byte PubKeyHash used in the P2PKH output script (keypair generation itself is narrative).
- Host responsibilities: Generate and custody keypairs (entropy, storage); supply SEC public keys to Bend for HASH160/lock construction.
- Assumptions: Host wallet generates/stores private keys with adequate entropy; Bend receives only public material and signatures.
- Verdict: PARTIALLY_SATISFIED

## BRC-0016-R008
- Requirement: To spend, the recipient provides a valid signature corresponding to the public key (and the public key itself); the signature is verified using OP_CHECKSIG in the output script.
- Host responsibilities: Produce signatures with the private key corresponding to the revealed pubkey; supply the full spending transaction to Bend for verification.
- Assumptions: Unsigned spend transaction and parent outputs are available to build the sighash context; signature produced by the key holder (host/wallet signing).
- Verdict: SATISFIED

## BRC-0016-R009
- Requirement: Base58 serialization layout: [Version Byte][PubKeyHash][Checksum], version byte 0x00 mainnet / 0x6F testnet, PubKeyHash 20 bytes.
- Host responsibilities: C/CLI/native hosts must implement or import Base58Check address conversion themselves; Bend library offers only hash/lock primitives plus an unrelated BIP-32 codec.
- Assumptions: Address string is canonical Base58Check (standard leading-zero '1' handling in the wallet codec).
- Verdict: PARTIALLY_SATISFIED

## BRC-0016-R010
- Requirement: Checksum is a 4-byte value computed from the first four bytes of the double-SHA256 hash (text: 'of the serialized script').
- Host responsibilities: Hosts implementing addresses must use SHA256d(version||hash160)[0..4]; Bend provides hash256 but no checked address codec (see R009).
- Assumptions: Checksum input is version byte || PubKeyHash (Base58Check standard), as forced by the pinned examples.
- Verdict: PARTIALLY_SATISFIED

## BRC-0016-R011
- Requirement: Address examples: mainnet addresses (version 0x00) always start with '1' (1PyWzkfKrq1kakvLTeaCdAL8y8UJAcZAqU); testnet (0x6F) start with 'm' or 'n' (mineSVDRCrSg2gzBRsY4Swb5QHFgdnGkis).
- Host responsibilities: JS wallet host code performs example-consistent conversion; Bend/C/JS library consumers have no address entry point.
- Assumptions: Examples use standard Base58Check (see R010 ambiguity note).
- Verdict: PARTIALLY_SATISFIED

## BRC-0020-R006
- Requirement: Tokenization proposals should be judged/evaluated on their own merits, based on their own technical merits and practical considerations (lowercase 'should' in the pinned text; restated lines 19 and 21).
- Host responsibilities: Human reviewers and the BRC process (outside BendBSV) evaluate proposals on technical merit and practical considerations.; BendBSV host applications must not present BRC-20 association as evidence of merit, but no library function adjudicates merit.
- Assumptions: Strength is recorded as SHOULD because the text uses lowercase 'should' three times for this policy; it is not an RFC-2119 keyword clause with defined compliance conditions.
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0020-R013
- Requirement: As with any other BRC, tokenization proposals will be assigned sequential numbering (process statement closing the document).
- Host responsibilities: BRC repository maintainers assign numbers to accepted proposals (external process; BendBSV does not assign BRC numbers).; BendBSV catalogue maintainers merely record the assigned number, path, and SHA-256 in planning/brc-coverage.json.
- Assumptions: Numbering is assigned by BRC-repository maintainers when a proposal is accepted into the repository; BendBSV consumes assigned numbers via planning/brc-coverage.json and assigns none itself.
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0029-R001
- Requirement: The derivation prefix is a unique value generated by the sender to distinguish keys used within this payment from keys used in other payments.
- Host responsibilities: Sender host generates a fresh prefix per payment (entropy source is host-provided); Bend receives the prefix as remittance data and cannot audit uniqueness.
- Assumptions: Sender entropy is sound; 48-bit random prefixes make collision negligible but not impossible.
- Verdict: PARTIALLY_SATISFIED

## BRC-0029-R002
- Requirement: Each derivation suffix is a unique value generated by the sender so each UTXO in the same payment has a different key and the keys are not linkable by third parties.
- Host responsibilities: Sender host generates a distinct suffix per payment output; Bend validates only that the remitted suffix derives the actual output script.
- Assumptions: Sender entropy is sound and suffixes are generated per output by the sending host.
- Verdict: PARTIALLY_SATISFIED

## BRC-0029-R003
- Requirement: A receiver must not silently treat BRC-197 transparent-listing outputs (fixed derivationPrefix=brc197, derivationSuffix=authority, counterparty=anyone) as ordinary private payment outputs; such outputs require explicit fixed-child remittance opt-in and protected signing.
- Host responsibilities: Wallet hosts implementing BRC-197 must gate fixed-child remittance acceptance and protected signing explicitly; ordinary internalizeAction callers currently get no warning signal from Bend.
- Assumptions: BRC-197 payout outputs that arrive through internalizeAction with a wallet-payment remittance are indistinguishable from ordinary BRC-29 payments unless the wallet special-cases the fixed prefix/suffix/counterparty triple.
- Verdict: PARTIALLY_SATISFIED

## BRC-0029-R006
- Requirement: Private-key operations for the BRC-29 payment namespace are reserved to the wallet; applications must not obtain BRC-29 child private keys through ordinary derivation methods (payment construction, receipt and authorized signing remain wallet operations).
- Host responsibilities: Housing hosts must keep identity private keys inside the wallet/signer boundary; Bend enforces the namespace denial but cannot enforce host key custody.
- Assumptions: The wallet engine process is the trusted holder of the identity private key; application origins never receive it.
- Verdict: SATISFIED

## BRC-0029-R007
- Requirement: The anyone counterparty remains valid for BRC-29 remittance, using its compressed private-key-1 public key rather than the literal string anyone.
- Host responsibilities: Hosts remitting an anyone-counterparty payment must supply the compressed 1*G public key as senderIdentityKey, not the literal string.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0029-R008
- Requirement: Sender construction: obtain recipient identity key, generate prefix and per-output suffixes, derive the recipient public key with BRC-42 (protocol [2, 3241645161d8], key ID <prefix> <suffix>, counterparty = recipient identity key), build the P2PKH locking script, and call BRC-100 createAction with those outputs.
- Host responsibilities: Sender host obtains the recipient identity key, supplies entropy, and calls createAction (directly or via the JS wallet sender); Bend validates derivation parameters but does not orchestrate the workflow.
- Assumptions: Recipient identity key is obtained out of band (identity discovery is outside BRC-29 construction steps).; Entropy for prefix/suffix generation is host-provided.
- Verdict: PARTIALLY_SATISFIED

## BRC-0029-R009
- Requirement: For each BRC-100 output, customInstructions SHOULD carry enough remittance data for the recipient or service layer to identify the payment (derivationPrefix, derivationSuffix, payee).
- Host responsibilities: Sender/wallet hosts should embed or otherwise transport derivationPrefix, derivationSuffix and payee so the recipient service layer can identify the payment without chain scanning.
- Assumptions: The higher-level service layer (e.g. PeerPay inbox) defines where remittance metadata travels besides customInstructions.
- Verdict: INDETERMINATE

## BRC-0029-R010
- Requirement: When a protocol requires a known payment output index, the sender SHOULD set options.randomizeOutputs to false.
- Host responsibilities: Sender hosts must leave randomizeOutputs false (or explicitly set it false) whenever the recipient remittance depends on a predetermined output index.
- Assumptions: The sender knows whether its protocol requires a stable output index.
- Verdict: PARTIALLY_SATISFIED

## BRC-0029-R011
- Requirement: A completed BRC-100 createAction.tx is transaction bytes and internalizeAction.tx consumes transaction bytes; a base64 string is not itself a BRC-100 byte array.
- Host responsibilities: Hosts must decode any higher-level encoding (base64, JSON numeric array) to bytes before calling internalizeAction; the wallet boundary itself never accepts encoded strings.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0029-R012
- Requirement: For a JSON message using the deployed PeerPay byte-array format, transaction MUST be a non-empty JSON array of integers in 0-255 in original byte order, and senders MUST serialize typed byte arrays as numeric arrays rather than numeric-key objects.
- Host responsibilities: Host JSON layer must validate non-empty numeric arrays with integer elements in 0-255, reject numeric-key objects for new senders, and preserve byte order; Bend validates only the resulting byte domain.
- Assumptions: A host JSON layer (outside Bend) decodes the PeerPay numeric array to bytes in original order before calling the wallet.
- Verdict: PARTIALLY_SATISFIED

## BRC-0029-R013
- Requirement: A higher-level protocol MAY specify a different explicit byte encoding (e.g. BRC-105 base64 in its x-bsv-payment header); the receiver MUST decode that encoding to bytes before calling the wallet, and that base64 contract does not make a PeerPay recipient accept a base64 transaction string.
- Host responsibilities: HTTP/host layer must base64-decode the x-bsv-payment transaction field to bytes (strict alphabet/padding) before wallet submission, and must not forward the string into PeerPay-shaped receivers.
- Assumptions: BRC-105 transports used with BendBSV terminate at a host HTTP layer that performs the decode.
- Verdict: PARTIALLY_SATISFIED

## BRC-0029-R014
- Requirement: Encoding/decoding transaction bytes MUST preserve them exactly, and derivationPrefix/derivationSuffix exact text MUST be preserved during remittance (they are key-ID strings, not instructions to decode or re-encode), even when generation uses base64-encoded random data.
- Host responsibilities: Remitting hosts must transport prefix/suffix text byte-identically (UTF-8) to the wallet; wallets must not base64-decode/re-encode them before key-ID construction.
- Assumptions: A BRC-29 sender may use any UTF-8 derivation text (the pinned text restricts neither alphabet nor length); base64-shaped generation is an example, not a requirement.
- Verdict: PARTIALLY_SATISFIED

## BRC-0029-R015
- Requirement: The sender MUST ensure the index used by the recipient identifies the intended payment output; for multiple outputs/transactions the message MUST identify transaction, derivation suffix and output index for every intended output.
- Host responsibilities: Sender/message hosts must transmit the correct (tx, suffix, outputIndex) per intended output; receiver hosts must pass the same indices in internalize specs.
- Assumptions: The higher-level message identifies (transaction, suffix, index) triples; Bend sees one Atomic package plus spec list per call.
- Verdict: PARTIALLY_SATISFIED

## BRC-0029-R016
- Requirement: The legacy BRC-8 transactions-array JSON envelope SHOULD be treated as deprecated for new BRC-100 integrations unless explicitly maintaining compatibility with older systems.
- Host responsibilities: Hosts maintaining legacy compatibility must translate BRC-8 envelopes to Atomic BEEF + remittance specs themselves; BendBSV provides no legacy ingestion.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0029-R017
- Requirement: Encoding conformance: 00 01 7f 80 ff is [0,1,127,128,255] as a numeric array and AAF/gP8= as base64 only where explicitly specified; a string AAF/gP8= MUST NOT be treated as a byte array without an explicit decoder, and arrays with a non-integer, negative, >255 or string element are invalid byte arrays.
- Host responsibilities: JSON/host layers must reject non-integer, negative, >255 and string elements and must not pass AAF/gP8= strings into byte-array parameters without an explicit transport decoder.
- Assumptions: Hosts decode JSON/base64 representations to byte arrays before wallet submission.
- Verdict: PARTIALLY_SATISFIED

## BRC-0029-R018
- Requirement: Malformed byte representations MUST be rejected before submitting the payment to the wallet, and successful byte decoding alone does not establish valid BEEF, correct derivation, sufficient payment or wallet acceptance.
- Host responsibilities: Hosts must still reject malformed JSON/transport representations before submission; Bend re-validates bytes, BEEF, derivation and amounts regardless of host decoding success.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0029-R019
- Requirement: On receipt, the recipient checks that the public key hash in the claimed output script is properly derived (forSelf) from the sender identity, recipient identity, derivation prefix and derivation suffix, binding that exact subject output (index, satoshis, locking script) before crediting.
- Host responsibilities: Hosts must supply the correct sender identity key and output index in remittance; Bend rejects mismatches but cannot authenticate remittance provenance.
- Assumptions: The remitted senderIdentityKey is the claimed sender; Bend proves the output is derivable for (claimed sender, this wallet, prefix, suffix), not that the claim is socially authentic.
- Verdict: SATISFIED

## BRC-0029-R020
- Requirement: The recipient SHOULD also validate the supplied BEEF data according to its wallet policy.
- Host responsibilities: Host supplies canonical headers/anchor and policy; Bend performs the BEEF validation itself on this path.
- Assumptions: The host supplies a ChainView with a trusted anchor and a PackagePolicy.
- Verdict: SATISFIED

## BRC-0029-R021
- Requirement: A PeerPay sender MUST NOT assume base64 support solely because the recipient implements BRC-29; receivers MAY add an explicitly defined base64 decoding adapter, and migration to that representation requires established receiver support (the pinned implementation claims none).
- Host responsibilities: Senders must use the negotiated/established representation for the actual recipient; hosts adding base64 adapters must do so explicitly at their transport layer.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0029-R022
- Requirement: Transport body limits and delivery preflight remain higher-level concerns; the encoding clarification does not define a relay-size discovery protocol or resolve separate delivery concerns.
- Host responsibilities: Transport operators own body-size limits, relay preflight and delivery discovery; BendBSV wallet surfaces enforce only local reply/receipt caps.
- Assumptions: (none)
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0032-R001
- Requirement: BIP32 generates a hierarchy of public-private key pairs from a single master seed; each child is determined by its parent key plus an index, yielding a new private key and corresponding public key.
- Host responsibilities: Supply entropy via a trusted RNG; never log seeds, chain codes, or xprvs.
- Assumptions: Master seed bytes come from the caller/host with adequate entropy (cf. BRC-75 for mnemonic-derived seeds).
- Verdict: SATISFIED

## BRC-0032-R002
- Requirement: Derivation is deterministic: the same master seed and index always generate the same key in every conforming system.
- Host responsibilities: Hosts must present the same seed material on restore; Bend cannot detect a substituted seed.
- Assumptions: Caller supplies identical seed/index bytes on every call (no seed mutation between calls).
- Verdict: SATISFIED

## BRC-0032-R003
- Requirement: Hardened child keys can only be generated using the parent's private key; they cannot be derived from the parent public key alone.
- Host responsibilities: Hosts must not hand-build ExtendedKey records to bypass validation; use decode/parse/master outputs.
- Assumptions: Production callers use validated ExtendedKey records (extended_key/parse/decode) rather than hand-built records.
- Verdict: PARTIALLY_SATISFIED

## BRC-0032-R004
- Requirement: A derivation path always starts with 'm' (master) followed by '/' and a series of index numbers identifying each child (e.g. 'm/0/1/2').
- Host responsibilities: Hosts using C/JS child stepping must compose paths themselves (no string path API there).
- Assumptions: Path strings are ASCII decimal with optional apostrophes; other notations (h/H, negatives) are out of profile.
- Verdict: SATISFIED

## BRC-0032-R005
- Requirement: Hardened derivation is denoted by an apostrophe after the index number (e.g. "m/44'/0'/0'/0/0"); hardened steps require the parent private key (see R003).
- Host responsibilities: Hosts must use apostrophe notation when supplying path strings to parse_path.
- Assumptions: Only the apostrophe marker is supported (no h/H aliases), matching the pinned examples.
- Verdict: SATISFIED

## BRC-0032-R006
- Requirement: Path indices are bounded (component numeric values < 2^31, hardened bit applied by notation); parsing and derivation must not wrap U32 arithmetic or exceed depth 255.
- Host responsibilities: Hosts must not hand-build DerivationPath components with index >= 2^31; use parse_path output.
- Assumptions: Parsed-path and runtime derive_path inputs; hand-built PathComponent lists are outside the profile's checked domain (see counterexample).
- Verdict: PARTIALLY_SATISFIED

## BRC-0032-R007
- Requirement: BIP44 structure: paths start "m/44'/<coin_type>'/" (e.g. Bitcoin coin_type 0, Ethereum 60), followed by account, change, and address indices.
- Host responsibilities: Hosts needing BIP44 addressing must enforce purpose/coin/account/change semantics above parse_path/derive_path.
- Assumptions: BIP44 is described as a widely used convention, not imposed as a BRC-32 MUST; coin_type values are examples.
- Verdict: PARTIALLY_SATISFIED

## BRC-0032-R008
- Requirement: Extended-key versions/networks: the pinned BRC-32 text does not name xprv/xpub version bytes, testnet variants, or SLIP-132 schemes; scope of supported versions is undefined by the pin.
- Host responsibilities: Hosts needing testnet or SLIP-132 keys must translate versions outside Bend; Bend will reject such keys as BadVersion.
- Assumptions: Deployment scope is BSV mainnet; testnet/SLIP-132 interop is explicitly out of the local profile.
- Verdict: INDETERMINATE

## BRC-0032-R010
- Requirement: BIP32 is limited to a maximum of 2^31 possible child keys per parent.
- Host responsibilities: Hosts must not assume more than the 31-bit numeric space per class when allocating indices.
- Assumptions: Interpretation: 2^31 numeric indices per hardened class, as in BIP32 path notation.
- Verdict: PARTIALLY_SATISFIED

## BRC-0032-R011
- Requirement: Derived BIP32 extended-key material (imported BIP32 scheme referenced by BRC-32): 78-byte serialization with version/depth/parent-fingerprint/child-index/chain-code/key-data, Base58Check encoding, root metadata (depth 0 => index 0, zero fingerprint), scalar range [1,n-1], and on-curve public keys.
- Host responsibilities: Hosts must treat xprv/chain-code material as secret; xpub sharing leaks hierarchy linkability (R009).
- Assumptions: Imported BIP32 serialization profile (the pin describes derivation, not byte layout); mainnet scope per R008.
- Verdict: SATISFIED

## BRC-0032-R012
- Requirement: Derived BIP32 invalid-child handling (imported BIP32): if IL >= n, the child scalar is 0, or the child point is infinity, derivation retries with the next index and never wraps the index space.
- Host responsibilities: Hosts using single-step hdDeriveChild must decide their own retry/fail policy; Bend consumer surfaces fail closed on InvalidChild.
- Assumptions: Retry semantics follow imported BIP32; a real invalid child needs an HMAC preimage (~2^-127), so only synthetic tests can drive it.
- Verdict: PARTIALLY_SATISFIED

## BRC-0036-R001
- Requirement: Canonical JSON object: outpoint (required), satoshis (required), lockingScript (optional), tx (required) are the four fields of a BRC-36 outpoint object.
- Host responsibilities: CLI has no BRC-36 JSON operation; hosts use library/C/JS codec entry points.
- Assumptions: JSON numbers for satoshis/vout are bare unsigned decimals (parser rejects signs, fractions, exponents and leading zeros).
- Verdict: SATISFIED

## BRC-0036-R002
- Requirement: outpoint field is the canonical identifier encoded as <txid>.<vout>; txid/vout may be derived from it internally but are not separate canonical fields; txid is in display (hex) order in portable forms.
- Host responsibilities: C hosts are told the struct order ('Internal byte order', bendbsv.h:258,269,278); JS hosts receive no order documentation in consumer.d.ts:267-288 and must infer internal order from the C header/Bend docs (see R015).
- Assumptions: Internal Prevout.Outpoint.txid is 32-byte internal (wire) order; portable BRC-36 forms reverse it to display order exactly once at the boundary.
- Verdict: SATISFIED

## BRC-0036-R005
- Requirement: The tx field MUST encode an Atomic BEEF whose subject transaction is the transaction identified by the txid component of outpoint.
- Host responsibilities: Supply authenticated canonical headers/anchor and an adequate PackagePolicy (script flags/budget, finality context, minimum fee); treat decode-only records as unverified claims.
- Assumptions: Caller supplies a trusted ChainView (anchor or canonical header snapshot) and PackagePolicy; without an anchored view verification fails UntrustedAnchor rather than passing.
- Verdict: SATISFIED

## BRC-0036-R006
- Requirement: The Atomic BEEF payload MUST contain sufficient data to validate the subject transaction according to the BEEF family rules (ancestry, inclusion, value and script validity).
- Host responsibilities: Supply canonical headers from one authenticated snapshot (or anchored contiguous view), finality context when locktime finality is required, and a non-trivial script budget/fee policy.
- Assumptions: Trusted ChainView/policy as in R005; script budget in policy is sufficient for the ancestry scripts (exhaustion rejects, never passes).
- Verdict: SATISFIED

## BRC-0036-R010
- Requirement: The binary outpoint field MUST use the same byte-level representation as BRC-100 for output objects (32-byte TXID followed by the output index).
- Host responsibilities: Do not confuse the portable binary profile (display+varint) with bridge-internal 36-byte packing (internal txid + 4-byte LE vout) used by wallet/consumer operations; they are different layers with different contracts (see R015).
- Assumptions: BRC-100 outpoint wire representation is display-order TXID + canonical varint index (verified against local ts-stack).
- Verdict: SATISFIED

## BRC-0036-R013
- Requirement: The binary tx field MUST be present and MUST contain a valid Atomic BEEF byte sequence.
- Host responsibilities: Never treat brc36Decode* output as validated; call brc36Verify* (or verify_brc36_*) before trusting satoshis/script/outpoint binding.
- Assumptions: Hosts that need validity call verify entry points with a trusted ChainView/policy (R005).
- Verdict: PARTIALLY_SATISFIED

## BRC-0036-R015
- Requirement: Mapping to BRC-100: outpoint/satoshis/lockingScript/tx align directly with the BRC-100 output model (identifier, amount, optional script return, transaction-validity payload as Atomic BEEF).
- Host responsibilities: JS hosts must supply internal-order txid bytes to encode APIs and expect internal-order bytes from decode/verify APIs (documented only in C header); wallets must not feed bridge 36-byte internal+LE4 packing into portable codec APIs (R010).
- Assumptions: BRC-100 alignment is at the semantic field level (identifier/amount/script/payload), with wire details per R010.
- Verdict: PARTIALLY_SATISFIED

## BRC-0036-R016
- Requirement: Implementation guidelines: treat outpoint as canonical identifier; include lockingScript whenever the recipient is expected to inspect/evaluate it (SHOULD); ensure tx is a valid Atomic BEEF for the creating transaction; preserve the four base fields' semantics when extended.
- Host responsibilities: Senders should include lockingScript when recipients must inspect/evaluate it; all hosts should call verify entry points (R013) and preserve base-field semantics in any extension they define.
- Assumptions: Sender/host knows whether the recipient will inspect the script.
- Verdict: PARTIALLY_SATISFIED

## BRC-0038-R001
- Requirement: Scope: this specification defines only the canonical plaintext payload for one user's Wallet Toolbox export; it does not define encryption, compression, transport, multi-user containers, storage-global logs, or root-key/profile/encrypted-snapshot material outside the storage schema.
- Host responsibilities: Hosts must not present a bare BRC-38 JSON blob as authenticated or encrypted; wrap it (e.g. BRC-39) when confidentiality/integrity is required, and keep the inner payload canonical BRC-38.; Hosts must keep single-user scope: no multi-user container or storage-global tables in one BRC-38 document.
- Assumptions: Integrity/authenticity, password protection and transport security, if wanted, come from a separate extension (BRC-39 in this repo), not from BRC-38 plaintext.
- Verdict: PARTIALLY_SATISFIED

## BRC-0038-R002
- Requirement: Conformance: an implementation conforms only if it can (1) export one user's Wallet Toolbox data into the canonical format, (2) parse a BRC-38 blob and reconstruct the exported dataset semantics, and (3) preserve all included row values, relationships, tombstones and binary payloads without loss.
- Host responsibilities: Provide the storage snapshot/query layer, JCS serializer/parser, base64/hex framing and durable import commit; Bend typed checks alone do not constitute a conforming exporter/importer.
- Assumptions: Storage access to Wallet Toolbox tables and JSON/JCS framing are host adapter inputs (pure Bend validates typed records the host decoded).
- Verdict: PARTIALLY_SATISFIED

## BRC-0038-R003
- Requirement: Canonical file form: the canonical BRC-38 artifact is a UTF-8 JSON document serialized according to RFC 8785 JSON Canonicalization Scheme (JCS).
- Host responsibilities: Hosts must serialize/deserialize with a conforming RFC 8785 JCS implementation and valid UTF-8, rejecting duplicate keys and non-canonical numbers before Bend sees typed values.
- Assumptions: RFC 8785 (object key sorting by UTF-16 code units, number/string serialization rules) is incorporated by reference; no repo-local restatement.
- Verdict: PARTIALLY_SATISFIED

## BRC-0038-R004
- Requirement: The canonical unencrypted file extension SHOULD be .brc38.json; if a deployment wraps, compresses or encrypts the document, the canonical BRC-38 payload remains the inner JSON document defined here.
- Host responsibilities: Name bare exports *.brc38.json; when wrapping/encrypting/compressing, preserve the exact inner canonical JSON and validate it after unwrapping before import.
- Assumptions: Filenames/media types are host filesystem concerns; the SHOULD is a naming convention, not a parser rule.
- Verdict: INDETERMINATE

## BRC-0038-R005
- Requirement: Top-level header values: brc MUST equal 38, title MUST equal 'User Wallet Data Format', and formatVersion MUST equal 1 for this version of the format.
- Host responsibilities: Library callers reach the check only via the OutpointMetadata module alias (library.bend:78); there is no BRC-38 capability descriptor or wrapper advertising it, so hosts must know to call it.
- Assumptions: Host JSON decoder produces exact U64/string values; title comparison is exact codepoint equality.
- Verdict: SATISFIED

## BRC-0038-R006
- Requirement: Remaining top-level shape: exportedAt MUST be the UTC timestamp when the payload was finalized; sourceStorage MUST contain the exported storage's current settings row in portable form; user MUST contain exactly one exported user row; tables MUST contain every listed array, even if empty.
- Host responsibilities: Capture exportedAt at finalization (UTC), snapshot sourceStorage settings atomically with the tables, enforce exactly-one user and presence of all 13 tables arrays (even when empty) before calling Bend checks.
- Assumptions: The host knows finalization time and can supply the current settings row; Bend cannot establish 'current' or 'at finalization' from bytes alone.
- Verdict: PARTIALLY_SATISFIED

## BRC-0038-R007
- Requirement: Timestamps: all timestamp values MUST be UTC strings in the exact form YYYY-MM-DDTHH:MM:SS.sssZ; offsets other than Z MUST NOT be used.
- Host responsibilities: Supply UTC-finalized timestamps; if calendar validity is required by an importer, reject impossible dates at the host layer (Bend will not).
- Assumptions: Timestamps arrive as already-decoded strings; Bend checks codepoint shape, host owns clock/finalization semantics.
- Verdict: PARTIALLY_SATISFIED

## BRC-0038-R008
- Requirement: Binary data: Wallet Toolbox number[] fields MUST be exported as standard RFC 4648 base64 strings with padding and no whitespace; the listed binary fields are TableCommission.lockingScript, TableOutput.lockingScript, TableProvenTx.merklePath/rawTx, TableProvenTxReq.rawTx/inputBEEF, TableTransaction.inputBEEF/rawTx.
- Host responsibilities: Encode each listed field (and resolve the §7-only base64 fields) as padded, whitespace-free standard base64; reject url-safe/unpadded/whitespace forms on import.
- Assumptions: Hosts decode base64 text to bytes before Bend typed checks if they do not call Common directly.
- Verdict: PARTIALLY_SATISFIED

## BRC-0038-R009
- Requirement: Structured JSON-in-string fields MUST be exported as decoded JSON values, not embedded JSON strings: TableProvenTxReq.history/notify and TableSyncState.syncMap are objects, TableSyncState.errorLocal/errorOther are object-or-omitted.
- Host responsibilities: Parse history/notify/syncMap/error strings to JSON values on export; on import reject string-typed forms for these fields and re-serialize canonically.
- Assumptions: Source storage holds these as JSON strings that the exporter JSON-parses exactly once.
- Verdict: PARTIALLY_SATISFIED

## BRC-0038-R010
- Requirement: Optional fields: if a field is absent or undefined in the source dataset, it MUST be omitted from the exported JSON rather than emitted as null.
- Host responsibilities: Emitter must omit absent keys (never emit null); importer must reject null-valued keys anywhere rejectNulls applies (cf. ts-stack) rather than treating null as absent.
- Assumptions: Source 'undefined'/absent is distinguished from present-null by the storage layer the host queries.
- Verdict: PARTIALLY_SATISFIED

## BRC-0038-R011
- Requirement: Export closure singletons and user-owned tables: exactly one user row and one sourceStorage object MUST be included, and every row whose userId equals the exported user's userId MUST be included from output_baskets, transactions, commissions, outputs, output_tags, tx_labels, certificates, certificate_fields and sync_states.
- Host responsibilities: Snapshot exactly the target user's rows from all nine tables plus the singleton user/settings, atomically enough that closure is consistent; include tombstoned rows.
- Assumptions: Host storage can query by userId atomically; deleted/tombstoned rows are still rows for closure (see §10).
- Verdict: PARTIALLY_SATISFIED

## BRC-0038-R012
- Requirement: User-linked map tables: every tx_labels_map row referencing an exported tx_labels row and every output_tags_map row referencing an exported output_tags row MUST be included; the exporter SHOULD additionally verify each map's transactionId/outputId references an exported transaction/output.
- Host responsibilities: Select map rows by exported label/tag ids, verify transaction/output references (SHOULD) and fail or prune consistently, never invent map rows.
- Assumptions: Map rows are selected by their label/tag FK, then cross-checked against exported transactions/outputs.
- Verdict: PARTIALLY_SATISFIED

## BRC-0038-R013
- Requirement: User-linked proof tables: every proven_tx_reqs row whose txid matches an exported transaction MUST be included, and every proven_txs row referenced by an exported transaction or exported proven_tx_reqs row MUST be included.
- Host responsibilities: Compute the txid join and provenTxId reference closure over the exported set, including unreferenced-looking proof rows that are referenced transitively via proven_tx_reqs.
- Assumptions: proven_tx_reqs join to transactions by txid (not userId); proven_txs join by provenTxId references from either table.
- Verdict: PARTIALLY_SATISFIED

## BRC-0038-R014
- Requirement: Excluded storage-global tables: the export MUST NOT include storage-global tables not scoped to a single user; in Wallet Toolbox this means monitor_events MUST NOT be included.
- Host responsibilities: Exporter must never query/serialize monitor_events (or other global tables); importer should reject unknown tables keys rather than storing them.
- Assumptions: The canonical tables set is exactly the 13 listed arrays (§4); any extra top-level/tables key is outside the format.
- Verdict: PARTIALLY_SATISFIED

## BRC-0038-R015
- Requirement: Portable row forms §7.1-§7.3: User {created_at,updated_at,userId,identityKey,activeStorage}, ProvenTx {provenTxId,txid,height,index,merklePath,rawTx,blockHash,merkleRoot} and ProvenTxReq {provenTxReqId,provenTxId,status,attempts,notified,txid,batch,history{notes[{when,what}]},notify{transactionIds},rawTx,inputBEEF} with history/notify conforming to the stated shapes.
- Host responsibilities: Encode/validate these three row forms exactly, including history.notes[].when timestamps (§5.1) and notify.transactionIds integer array.
- Assumptions: Hex fields are lowercase hex text in the examples (spec does not state case rules — ambiguity for a future codec).
- Verdict: PARTIALLY_SATISFIED

## BRC-0038-R016
- Requirement: Portable row forms §7.4-§7.7: OutputBasket, Transaction, Commission and Output rows with the fields shown, notably Output.lockingScript/derivationPrefix/derivationSuffix as base64, senderIdentityKey/txid as hex, spentBy optional, scriptLength/scriptOffset and descriptive fields present as in source.
- Host responsibilities: Preserve every §7.4-§7.7 field (including base64 derivation material needed to spend) through export/import; do not drop fields Bend's subset row ignores.
- Assumptions: Missing §7.7 descriptive/derivation fields must be preserved by a real exporter even though Bend's subset row cannot represent them.
- Verdict: PARTIALLY_SATISFIED

## BRC-0038-R017
- Requirement: Portable row forms §7.8-§7.11: OutputTag, OutputTagMap, TransactionLabel and TransactionLabelMap rows with the fields shown, including isDeleted tombstones.
- Host responsibilities: Transfer tag/label rows and maps exactly, preserving isDeleted=true rows (tombstones) rather than filtering them out.
- Assumptions: Map rows have no surrogate id in §7 (identity is the FK pair); sorting uses §8 composite keys.
- Verdict: PARTIALLY_SATISFIED

## BRC-0038-R018
- Requirement: Portable row forms §7.12-§7.13: Certificate {certificateId,userId,type(base64),serialNumber(base64),certifier,subject,verifier,revocationOutpoint,signature,isDeleted} and CertificateField {userId,certificateId,fieldName,fieldValue,masterKey(base64)}.
- Host responsibilities: Preserve certificate and field rows exactly (encodings per §7), including masterKey material; never decrypt/re-encrypt silently during portability transfer.
- Assumptions: Certificate/field rows transfer as stored, including encrypted field material (fieldValue/masterKey) needed for later revelation.
- Verdict: PARTIALLY_SATISFIED

## BRC-0038-R019
- Requirement: Portable row form §7.14: SyncState rows with storageIdentityKey/storageName/status/init/refNum, syncMap object with the twelve entity entries {entityName,idMap,count}, when timestamp, satoshis, and errorLocal/errorOther objects conforming to {code,description,stack?} or omitted.
- Host responsibilities: Preserve syncState rows verbatim on export and parse-but-optionally-deactivate on import (R023); validate error object shape if claimed.
- Assumptions: syncMap entity keys and per-entity {entityName,idMap,count} shape follow the §7.14 example; idMap key/value typing is by storage convention (ambiguous in text).
- Verdict: PARTIALLY_SATISFIED

## BRC-0038-R020
- Requirement: Array ordering: for canonical serialization, every tables array MUST be sorted ascending by the specified key(s) (provenTxId, provenTxReqId, basketId, transactionId, commissionId, outputId, outputTagId, outputTagMaps by outputId then outputTagId, txLabelId, txLabelMaps by transactionId then txLabelId, certificateId, certificateFields by certificateId then fieldName, syncStateId).
- Host responsibilities: Sort every array by its §8 key(s) before JCS serialization; importer claiming canonicality must verify order (or document permissive import).
- Assumptions: Sort keys are the numeric/string ids shown; stable handling of duplicate keys is unspecified (ids should be unique per table).
- Verdict: PARTIALLY_SATISFIED

## BRC-0038-R021
- Requirement: Relationship integrity: the exporter MUST ensure every FK-like reference resolves within the document (at minimum transaction/output userId equals user.userId; output/commission transactionId, label/tag map ids, and certificateField.certificateId resolve), except intentionally optional unresolved references; user.activeStorage MUST be preserved exactly even if it differs from sourceStorage.storageIdentityKey.
- Host responsibilities: Validate the full §9 minimum list over the assembled document (exporter and, defensively, importer); preserve activeStorage verbatim regardless of sourceStorage match.
- Assumptions: Intentionally-optional unresolved references are schema-defined exceptions (e.g. nullable provenTxId/spentBy/basketId semantics per Wallet Toolbox) — the spec does not enumerate them.
- Verdict: PARTIALLY_SATISFIED

## BRC-0038-R022
- Requirement: Import semantics (core): importers MUST preserve row values and relationships semantically, MUST preserve tombstones (isDeleted) and status fields exactly; they MAY preserve numeric primary IDs exactly or remap them if every internal reference is updated consistently.
- Host responsibilities: Insert/remap all rows transactionally, preserve isDeleted/status byte-semantically, update every FK on remap, and commit durably before reporting success (restart must not lose or half-apply the import).
- Assumptions: Importer chooses preserve-ids vs consistent-remap; either is conforming if references stay consistent (BRC-40 idMap is the analogous mechanism, not identical).
- Verdict: PARTIALLY_SATISFIED

## BRC-0038-R023
- Requirement: Import semantics (sensitive fields): importers MAY treat user.activeStorage and syncStates as operationally sensitive and choose whether to activate them immediately, but MUST still parse and preserve those values in the imported dataset.
- Host responsibilities: Parse and store activeStorage/syncStates verbatim on import even when not activating them; document the activation choice and its effect on subsequent sync.
- Assumptions: Preserved-but-inactive means stored verbatim and available for later activation/audit, not dropped or rewritten to sourceStorage identity.
- Verdict: PARTIALLY_SATISFIED

## BRC-0038-R024
- Requirement: Privacy and security: implementations MUST treat BRC-38 blobs as highly sensitive user data (they may contain raw transactions, proofs, labels/descriptions, certificate contents, encrypted field material, derivation metadata and sync/storage topology hints).
- Host responsibilities: Store/transmit BRC-38 blobs only with confidentiality protections proportionate to complete wallet data (prefer BRC-39 encryption), never log contents, warn users, and secure-delete plaintext intermediates.
- Assumptions: Hosts control filesystem, browser download, logging and backup-media handling for exported blobs.
- Verdict: INDETERMINATE

## BRC-0038-R025
- Requirement: Implementation notes: the format is based on the Wallet Toolbox storage schema (users, proven_txs, proven_tx_reqs, output_baskets, transactions, commissions, outputs, output_tags, output_tags_map, tx_labels, tx_labels_map, certificates, certificate_fields, sync_states, storage settings as metadata), with monitor_events intentionally excluded as not single-user scoped.
- Host responsibilities: Map host storage schema to the §12 table list explicitly; treat schema additions as format extensions requiring spec/version action, not silent inclusion.
- Assumptions: Wallet Toolbox schema evolution is out of scope; BRC-38 pins the table/field set as written in §4/§7.
- Verdict: PARTIALLY_SATISFIED

## BRC-0039-R001
- Requirement: Scope: BRC-39 defines the canonical encrypted file format for a single-user BRC-38 export (password normalization, key derivation, authenticated encryption, parsing/validation/export/import); it does not define secret-sharing or recovery-key workflows, multi-file backup sets, multi-user containers, or wallet-runtime key snapshots unrelated to BRC-38.
- Host responsibilities: Hosts offering recovery-key or multi-user containers must do so outside BRC-39; the BRC-39 file itself carries exactly one password protector.
- Assumptions: Secret-sharing/recovery (e.g. BRC-140 shares) is a separate workflow that must not be conflated with BRC-39 password derivation.
- Verdict: SATISFIED

## BRC-0039-R002
- Requirement: Conformance (§2): an implementation conforms to BRC-39 if it can (1) serialize a valid BRC-38 payload, (2) encrypt that payload into a valid BRC-39 file, (3) decrypt and validate a valid BRC-39 file, and (4) recover the original BRC-38 payload without loss.
- Host responsibilities: Provide canonical BRC-38 JSON serialization, NFC password handling, Argon2id derivation, random salt/nonce, file emission, and post-decryption BRC-38 validation (none exists in audited repos).
- Assumptions: 'Recover without loss' is assessed at byte level for Bend; semantic BRC-38 recovery additionally needs R020 validation.
- Verdict: PARTIALLY_SATISFIED

## BRC-0039-R003
- Requirement: Canonical artifact (§3): the encrypted export artifact MUST be a binary file; it SHOULD be named wallet.brc39 and SHOULD use media type application/vnd.brc39.wallet.
- Host responsibilities: Write/read the artifact as raw bytes; name downloads wallet.brc39 and serve/accept application/vnd.brc39.wallet where the host offers export/import.
- Assumptions: Binary fidelity in transit (no text-mode newline/encoding munging) is a host transport duty.
- Verdict: PARTIALLY_SATISFIED

## BRC-0039-R004
- Requirement: Inner plaintext (§3/§4.1): the plaintext MUST be the exact UTF-8 byte sequence of a complete, valid BRC-38 document serialized as canonical UTF-8 JSON.
- Host responsibilities: Serialize the complete BRC-38 document as canonical UTF-8 JSON before encryption; on import, parse UTF-8 JSON and validate the full BRC-38 document before any storage writes.
- Assumptions: Canonical JSON (JCS) production/parsing is supplied by the wallet host; Bend sees decoded records or raw bytes.
- Verdict: PARTIALLY_SATISFIED

## BRC-0039-R005
- Requirement: Password encoding (§4.2): before key derivation the user password MUST be interpreted as a Unicode string, normalized to NFC, and encoded as UTF-8; no additional trimming, case folding, or whitespace normalization is permitted.
- Host responsibilities: Apply String.normalize('NFC') (or equivalent) then UTF-8 encode; do not trim, case-fold, or whitespace-collapse; preserve the NFD->NFC equivalence promised by §14.1.
- Assumptions: Hosts receive the password as a Unicode string (e.g. JS string / OS text-field value) before encoding.
- Verdict: VIOLATED

## BRC-0039-R006
- Requirement: Key derivation (§4.3): new BRC-39 exports MUST use Argon2id deriving a 32-byte key (canonical defaults iterations 7, memoryKiB 131072, parallelism 1, hashLength 32, saltLength 32); stronger parameters within §11.1 bounds MAY be used, and the exact parameters MUST be encoded in the file header.
- Host responsibilities: Run Argon2id with header/default parameters over NFC-UTF-8 password bytes and the header salt; encode exact parameters used in the header on export; never substitute PBKDF2 or another KDF (§9).
- Assumptions: Argon2id (RFC 9106) is supplied by a host library; Bend validates encoded parameters and consumes the 32-byte output key.
- Verdict: VIOLATED

## BRC-0039-R007
- Requirement: Authenticated encryption (§4.4): content encryption is AES-256-GCM with the 32-byte Argon2id-derived key and a 16-byte authentication tag; GCM authentication failure must reject (no plaintext release).
- Host responsibilities: Supply exactly the 32-byte Argon2id key for this file; treat Fail{AuthenticationFailed} as wrong-password/corrupt and never fall back to unauthenticated decryption.
- Assumptions: Caller supplies the correct 32-byte derived key; C/JS generic aes_gcm_* ops are enablers, not a BRC-39 envelope surface (no envelope opcode).
- Verdict: SATISFIED

## BRC-0039-R008
- Requirement: Export randomness (§4.4/§4.3/§7): each export MUST generate a fresh random 32-byte salt and a fresh random 32-byte nonce (nonce MUST be generated randomly for each export).
- Host responsibilities: Generate 32 random salt bytes and 32 random nonce bytes per export from a CSPRNG; never reuse a (derived-key, nonce) pair; persist both in the file header (format already does).
- Assumptions: Host CSPRNG (OS/WebCrypto) supplies salt/nonce bytes; uniqueness is probabilistic per export, not statefully enforced.
- Verdict: PARTIALLY_SATISFIED

## BRC-0039-R009
- Requirement: Pre-decryption header validation (§4.5): header fields are validated before decryption (and, with §11.1, before any key derivation).
- Host responsibilities: Parse/validate the header before any Argon2id work; never derive from an unvalidated header (resource-exhaustion guard, R023).
- Assumptions: Host importer calls parse_envelope (or open_envelope) and only derives after Done; Bend sequencing inside open_envelope is fixed.
- Verdict: SATISFIED

## BRC-0039-R010
- Requirement: File layout (§5): all integers are unsigned big-endian; layout is Magic(4) | Version(1) | Protector(1) | InnerFormat(1) | KDFType(1) | Flags(1) | SaltLength(1) | NonceLength(1) | IterationsBE(4) | MemoryKiBBE(4) | Parallelism(1) | HashLength(1) | Reserved(12) | Salt | Nonce | CiphertextAndTag.
- Host responsibilities: Emit integers big-endian and fields in §5 order when a host exporter is built; deliver file bytes to Bend unmodified.
- Assumptions: Input is the exact file byte sequence; Bend byte lists are the in-memory representation.
- Verdict: SATISFIED

## BRC-0039-R013
- Requirement: Protector type (§6.3/§11): this version standardizes only protector 0x01 (password-based); unsupported protector types MUST be rejected (0x02-0xff reserved).
- Host responsibilities: Do not reinterpret reserved protector bytes locally; future modes require a spec revision and a new gate.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0039-R014
- Requirement: Inner format (§6.4): Inner Format MUST be 38 (0x26), meaning the decrypted plaintext MUST be a valid BRC-38 document.
- Host responsibilities: After decryption, validate plaintext as BRC-38 (R020); do not trust the inner-format byte as proof of payload validity.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0039-R015
- Requirement: KDF type (§6.5/§9): only KDF type 0x01 (Argon2id) is defined; implementations MUST reject files whose KDF Type is not 0x01, and this version defines no alternate KDF import mode.
- Host responsibilities: Never fall back to an alternate KDF for KDF-type != 0x01 files (e.g. importing pre-standard PBKDF2 wallet internals as BRC-39).
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0039-R017
- Requirement: Reserved bytes (§6.7): the 12 reserved bytes MUST be zero on export and non-zero reserved bytes MUST cause rejection on import.
- Host responsibilities: Exporters (future) must emit zero reserved bytes; importers must not ignore non-zero values.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0039-R018
- Requirement: Export procedure (§7): to create a BRC-39 file an exporter MUST construct a valid BRC-38 document, serialize canonical UTF-8 JSON, NFC-normalize the password, generate random 32-byte salt and nonce, derive the Argon2id key, construct the header, AES-256-GCM-encrypt with derived key + header nonce, append ciphertext+tag, and emit wallet.brc39 bytes.
- Host responsibilities: Implement all §7 steps (serialize, NFC, random salt/nonce, Argon2id, header build, GCM seal, byte emission as wallet.brc39) in an adapter/wallet and expose it on a production surface.
- Assumptions: A conforming exporter may live in host code, but must be part of the audited surfaces to count toward conformance.
- Verdict: VIOLATED

## BRC-0039-R019
- Requirement: Import procedure steps 1-7 (§8): an importer MUST parse/validate the header (§§11/11.1), obtain the password, NFC-normalize/UTF-8-encode it, derive the key using the encoded KDF parameters from the file, decrypt with AES-256-GCM (derived key + header nonce), and reject the file if GCM authentication fails.
- Host responsibilities: Derive the key from the validated header's exact salt and Argon2id parameters for every file (never cache a key across files/headers); reject on GCM failure without fallback.
- Assumptions: Host sequences parse -> NFC -> Argon2id(encoded params, header salt) -> open_envelope; Bend supplies parse+open primitives.
- Verdict: PARTIALLY_SATISFIED

## BRC-0039-R020
- Requirement: Import procedure steps 8-9 (§8): the importer MUST parse the plaintext as UTF-8 JSON and validate it is a valid BRC-38 document; only after successful BRC-38 validation may it proceed to import wallet data into local storage.
- Host responsibilities: Reject non-UTF-8/non-JSON/non-BRC-38 plaintext after GCM success; commit nothing to storage until BRC-38 validation passes.
- Assumptions: Host parses JSON and validates the complete BRC-38 document (including §8/§9 closure rules outside this module) before storage writes.
- Verdict: PARTIALLY_SATISFIED

## BRC-0039-R021
- Requirement: Relationship (§10): BRC-39 uses the BRC-2 AES-256-GCM primitive family but stores the nonce explicitly in the binary header instead of prepending it to a message payload (not as AAD); recipient-encrypted modes are not standardized in this version (future protector types MAY define them).
- Host responsibilities: Do not add header bytes as AAD; do not prepend nonce to ciphertext when building conforming files.
- Assumptions: BRC-2 primitive profile (32-byte IV/key family, 16-byte tag) is shared; BRC-39 framing differs.
- Verdict: SATISFIED

## BRC-0039-R022
- Requirement: Validation rules (§11, header/parameter bullets): a file MUST be rejected for bad magic/version/protector/inner/KDF/flags, salt length < 8, nonce length 0, non-zero reserved bytes, zero iterations/memoryKiB/parallelism, hashLength != 32, memoryKiB < 8*parallelism, out-of-bounds Argon2id parameters, or truncation (header-implied length unmet).
- Host responsibilities: Reject on any Fail from parse_envelope before derivation (R009); do not add extra refusals for in-bounds files (R023).
- Assumptions: §11 reject list is exhaustive for importers: salt 8..255 and nonce 1..255 are accepted widths (canonical exports use 32/32, R008); §5 'currently 0x20' is read as canonical-export width, not an importer equality rule.
- Verdict: SATISFIED

## BRC-0039-R023
- Requirement: Resource limits (§11.1): interoperability bounds are iterations <= 14, memoryKiB <= 262144, parallelism <= 4; exporters MUST NOT write parameters outside them, importers MUST refuse out-of-bounds files before deriving any key, and importers MUST NOT refuse files within the bounds.
- Host responsibilities: Refuse out-of-bounds headers pre-derivation; never refuse in-bounds files for resource reasons; exporters must clamp parameters to bounds.
- Assumptions: Host derives only after parse_envelope Done, so bounds refusal precedes Argon2id work in time.
- Verdict: SATISFIED

## BRC-0039-R024
- Requirement: Privacy/operational (§12): wallet implementations MUST warn users that weak passwords materially weaken the file, SHOULD encourage long passwords/passphrases, SHOULD avoid embedding password hints in the file, and SHOULD default to Argon2id parameters at least as strong as the canonical defaults.
- Host responsibilities: Show weak-password warnings and passphrase encouragement in export UI; embed no hints; default Argon2id parameters at least canonical (7/131072/1).
- Assumptions: §12 binds wallet UI/hosts, not the pure Bend library; js_wallet PARTIAL reflects only the generic vault length floor, not any BRC-39 warning.
- Verdict: PARTIALLY_SATISFIED

## BRC-0039-R025
- Requirement: Canonical example semantics (§13): a canonical new-export header means wallet.brc39 file, BRC-38 payload, password protection, Argon2id KDF, 32 random salt bytes, 32 random nonce bytes, canonical UTF-8 BRC-38 JSON plaintext.
- Host responsibilities: Exporters should emit the §13 canonical example by default (32-byte salt/nonce, canonical params).
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0039-R026
- Requirement: Test Vector 1 (§14.1): with password 'Cafe wallet export' (NFC UTF-8 436166c3a920...; NFD form normalizes to the same bytes), salt 000102...1f, nonce 202122...3f, Argon2id 7/131072/1/32 deriving bf0d243b...bc55, header 57444154...0000, the exporter writes exactly the 987-byte file (SHA-256 90e7c4cb...30a0) and an importer given either password form opens it to the stated 874-byte BRC-38 document.
- Host responsibilities: Importer must accept both NFC and NFD password forms via normalization (R005); exporter must reproduce the file byte-exactly for fixed inputs (R018).
- Assumptions: Fixture derivedKey is taken as the Argon2id output for the stated password/salt/params (verified by spec authors/Toolbox; not recomputed this audit).
- Verdict: PARTIALLY_SATISFIED

## BRC-0039-R027
- Requirement: Test Vector 2 (§14.2): the 987-byte Wallet Toolbox 2.14.4 file (SHA-256 6343ecc8...6e6f, password 'Cafe synthetic pw') opens to the same 874-byte BRC-38 document as Vector 1.
- Host responsibilities: Derive Vector-2 key via NFC+Argon2id from header (salt/params in file) — host duty R019; Bend opening itself needs no Toolbox-specific code.
- Assumptions: Fixture derivedKey for Vector 2 is correct for the stated Toolbox password/salt/params.
- Verdict: SATISFIED

## BRC-0039-R028
- Requirement: Refusal vectors (§14.3): each single-edit variant of Vector 1 (magic, version, protector, inner, KDF, flags, saltLen 0/7, nonceLen 0, zero iterations/memory/parallelism, hashLength 31, reserved nonzero, memory<8*parallelism, iterations 15/U32MAX, memoryKiB 262145/U32MAX, parallelism 5) MUST refuse before key derivation; iterations-8, ciphertext-byte and tag-byte edits MUST fail GCM authentication after derivation.
- Host responsibilities: Refuse pre-derivation rows without Argon2id work; treat post-derivation auth failures as wrong-password/corrupt without retries that alter header interpretation.
- Assumptions: Post-derivation rows are tried with Vector 1's password (real importer re-derives from edited header, hence auth failure).
- Verdict: SATISFIED

## BRC-0042-R001
- Requirement: Two parties can derive many child keys for each other in an open-ended manner: a sender derives a child's public key for a recipient without the recipient's private key, and the recipient later derives the corresponding private key from the sender's public key and the same invoice number.
- Host responsibilities: Supply matching sender/recipient master keys and identical invoice bytes to both derivations.; Keep master private keys inside the trusted signer (see R014-R017).
- Assumptions: Both parties supply matching master key pairs and exactly the same invoice bytes.; Invoice length is within adapter limits on C/JS surfaces.
- Verdict: PARTIALLY_SATISFIED

## BRC-0042-R002
- Requirement: Each party has a master private key and corresponding master public key derived on the secp256k1 elliptic curve.
- Host responsibilities: Generate or restore master private scalars with adequate entropy and keep them secret.; Supply only 32-byte scalars in [1,n) and valid SEC points to derivation.
- Assumptions: Master key generation/entropy is a host responsibility; Bend receives master scalars/SEC points as inputs.
- Verdict: PARTIALLY_SATISFIED

## BRC-0042-R008
- Requirement: To derive the corresponding private key, the recipient computes the shared secret by multiplying the recipient's master private key with the sender's master public key using elliptic curve point multiplication.
- Host responsibilities: Supply the correct counterparty (sender) SEC public key on the recipient side.
- Assumptions: Recipient and sender are correctly matched valid key pairs for the same invoice.
- Verdict: SATISFIED

## BRC-0042-R011
- Requirement: The invoice number is treated as a string and converted into a buffer using UTF-8 encoding; both parties must HMAC over exactly those UTF-8 bytes. BKDS itself prescribes no nonce generation, freshness, or key-ID parsing (key IDs/counterparty selection are BRC-43 concepts layered on the invoice string).
- Host responsibilities: Encode invoice strings as exact UTF-8 bytes and ensure both parties use byte-identical invoices.; For BRC-43-built invoices, preserve key ID bytes exactly (case/spaces/composition) per BRC-43, not BKDS.
- Assumptions: Callers needing text-to-bytes conversion use UTF-8 without normalization (no NFC/NFD transcoding), matching BRC-43 key-ID preservation guidance in consumer README.
- Verdict: PARTIALLY_SATISFIED

## BRC-0042-R012
- Requirement: Bilateral agreement: for matching valid master key pairs and the same invoice, the sender's child public key (counterparty_pub + tweak*G) equals the public image of the recipient's child private key ((recipient_priv + tweak) mod n)*G, with the same tweak on both sides.
- Host responsibilities: Ensure both parties use the same invoice and correct counterparties (see R001/R008/R011).
- Assumptions: Valid matching pairs (A=a*G, B=b*G), identical invoice bytes, non-infinity/non-zero child result.
- Verdict: PARTIALLY_SATISFIED

## BRC-0042-R013
- Requirement: Only valid secp256k1 master scalars (32 bytes, 1<=d<n), valid SEC curve points, byte-valued invoices, and valid non-zero/non-infinity child results may produce keys; invalid scalars, off-curve/bad-prefix points, non-byte invoices, zero-sum child private keys and infinity child/shared points must fail closed rather than emit a key. (Implicit in the identity/derivation definitions; rejection mechanics are local fail-closed policy.)
- Host responsibilities: Treat derivation Fail/Invalid outcomes as hard errors; never fall back to a default or identity key.
- Assumptions: Local fail-closed rules (Internal on infinity/zero-sum) are acceptable refinements where pinned text is silent.
- Verdict: PARTIALLY_SATISFIED

## BRC-0042-R014
- Requirement: Master private keys must remain secret; private-counterparty derivation relies on the shared secret remaining confidential for its privacy properties; access to a shared secret permits computing derivation tweaks and child public keys but by itself does not reveal a child private key; derived private keys require the same protection as the master private key.
- Host responsibilities: Keep master/derived private keys and shared secrets inside the protected wallet/signer process and memory.; Authenticate applications and authorize protocol/counterparty before any derivation/signing.; Protect worker transports (e.g. private socket pair in host.c) and scrub/avoid logging secrets.
- Assumptions: Host OS/process isolation, worker transport protection and application authentication are provided by the wallet deployment.
- Verdict: PARTIALLY_SATISFIED

## BRC-0042-R015
- Requirement: BKDS is additive (childPrivate=(masterPrivate+tweak) mod N): anyone obtaining both a child private key and its tweak can recover masterPrivate=(childPrivate-tweak) mod N; for BRC-43 counterparty=anyone the tweak is public (counterparty scalar 1), so exposure of any one such child private key compromises the master identity private key, regardless of child reuse or uniqueness.
- Host responsibilities: Never expose anyone-counterparty child scalars; disclose the risk before funding (R018).
- Assumptions: Anyone tweak computability assumes attacker knows local identity public key and invoice, as BRC-43 anyone derivation intends.
- Verdict: PARTIALLY_SATISFIED

## BRC-0042-R016
- Requirement: Master and derived private keys MUST remain inside a protected wallet or signer; they MUST NOT be exported to consumers or published in transactions, Scripts or messages.
- Host responsibilities: Isolate raw derivation/signing packages and worker transports inside the protected signer; expose only public-key/signature results to applications.; Never place private scalars in transactions, Scripts, messages, logs, backups or analytics.; Authenticate/authorize applications before signer operations.
- Assumptions: 'Consumer' in the requirement means application consumers, not the trusted signer component that must internally compute child scalars.; Callers of raw derive-private already possess the master input, so return of the child is not a new disclosure to them.
- Verdict: PARTIALLY_SATISFIED

## BRC-0042-R017
- Requirement: The master identity private key MUST NOT directly sign payments, Bitcoin transactions or application messages; signing must use an authorized protocol-derived child key through a signer/consumer interface (such as BRC-100) that returns no private scalar.
- Host responsibilities: Route all payment/tx/message signing through authorized child derivation with identity-equality rejection.; Isolate raw ecdsaSign/derivePrivate consumer functions inside the signer; never expose them to applications.; Reject legacy identity-locked outputs rather than signing with the master (wallet behaviour inspected).
- Assumptions: Typed BRC-100 engine and shipped wallets are the intended signing interfaces; raw consumer crypto is signer-internal.
- Verdict: PARTIALLY_SATISFIED

## BRC-0042-R018
- Requirement: Public-counterparty (anyone) protocols MUST disclose the root-compromise consequence, identify the signing child key, and require signer separation before locking funds; transaction/witness construction never justifies exposing a private key, and signer separation cannot make a leaked child harmless.
- Host responsibilities: Disclose anyone root-compromise consequence and identify the specific child keyID/address before users lock funds to it.; Require signer separation (child-only signing interface, no scalar export) as a precondition.; Never expose a private key to construct a transaction/witness.
- Assumptions: Protocol hosts using anyone derivation present equivalent disclosure in their own UX/docs.
- Verdict: PARTIALLY_SATISFIED

## BRC-0043-R002
- Requirement: At security level 0, no permission is required and the key derivation operation is always allowed to succeed without user input.
- Host responsibilities: Authenticate the requesting application originator; BRC-43 level 0 removes protocol permission, not caller authentication.; Still enforce reserved namespaces (BRC-44) and argument validity for level-0 requests.
- Assumptions: The host supplies an authenticated originator and calls the policy decision before execution (interface100 policy_dispatch).
- Verdict: PARTIALLY_SATISFIED

## BRC-0043-R003
- Requirement: At security level 1, the user must grant the application permission to use the protocol; once granted, the application can use the protocol for any counterparty and any key ID without additional grants.
- Host responsibilities: Prompt the user on first level-1 use per application/protocol and record the grant.; Use canonical normalized protocol bytes in stored grants (see R015).
- Assumptions: Host stores grants/events keyed by authenticated originator + canonical protocol bytes and prompts when the decision is PermitPromptRequired.
- Verdict: PARTIALLY_SATISFIED

## BRC-0043-R004
- Requirement: At security level 2, the client requires a new permission grant for every new counterparty, and grants under level-2 protocols are counterparty-specific.
- Host responsibilities: Prompt for each new level-2 counterparty; do not reuse a grant across peers.; Canonicalize explicit peer keys to a single SEC encoding before grant issuance and request.
- Assumptions: Host prompts per new (protocol, counterparty) pair at level 2 and stores counterparty-specific grants.
- Verdict: PARTIALLY_SATISFIED

## BRC-0043-R005
- Requirement: The client prompts the user transparently to the application about permission requests, grants are per-application, and the client has a reliable manner of identifying applications.
- Host responsibilities: Authenticate originators reliably and present prompts transparently to applications.; Supply fresh grants/events/originator per call; never fabricate PermitAuthorized for unprompted level-1/2 requests.
- Assumptions: The embedding wallet authenticates application origin and implements the prompt UI.
- Verdict: PARTIALLY_SATISFIED

## BRC-0043-R006
- Requirement: The client may provide a mechanism for expiration of permission grants, after which the user must re-authorize the application's continued use of keys.
- Host responsibilities: Provide a reliable clock as the policy 'now' input and re-prompt after expiry.; Revoke grants through the revoked flag / grant removal rather than relying on expiry alone.
- Assumptions: Host supplies a trustworthy current time and chooses grant expiries.
- Verdict: PARTIALLY_SATISFIED

## BRC-0043-R007
- Requirement: The counterparty is the other party whose key is used for derivation; when there is only one party, that party's single key is used as both sender and recipient (self-derivation).
- Host responsibilities: Use Self{} only when sender and recipient are the same keyholder.
- Assumptions: Self-derivation callers hold the party's own master private key in the signer.
- Verdict: SATISFIED

## BRC-0043-R009
- Requirement: Protocol IDs are normalized before use by removing leading and trailing whitespace and converting to lower case.
- Host responsibilities: Supply raw protocol strings; normalization is applied inside make_protocol_name/protocol_utf8 on every structured path.
- Assumptions: Whitespace repertoire is the ECMAScript trim set implemented in protocol_space.
- Verdict: SATISFIED

## BRC-0043-R015
- Requirement: All strings that normalize to the same value identify the same protocol.
- Host responsibilities: Persist canonical normalized protocol bytes in grants; a host storing raw spellings would break congruence outside Bend.
- Assumptions: Stored grants and pact entries use canonical normalized bytes.
- Verdict: SATISFIED

## BRC-0043-R017
- Requirement: A key ID must be at least 1 byte and at most 800 bytes in UTF-8 encoding, and may contain any Unicode characters including hyphens.
- Host responsibilities: C callers must use the explicit-length bytes API for key IDs (bendbsv_brc43_derive_bytes); the NUL-terminated variant truncates at embedded NUL by C semantics.
- Assumptions: Byte length is measured on the UTF-8 encoding, as specified.
- Verdict: SATISFIED

## BRC-0043-R018
- Requirement: A key ID is used exactly as given: it is not trimmed, case-folded or Unicode-normalized, so byte-different renderings (e.g. U+00E9 vs e+U+0301) derive different keys.
- Host responsibilities: Preserve key-ID bytes exactly from application to wallet; use explicit-length byte APIs across C boundaries.
- Assumptions: Hosts do not trim/case-fold/normalize key IDs before submission.
- Verdict: SATISFIED

## BRC-0043-R019
- Requirement: The invoice number is converted to bytes using UTF-8, as specified in BRC-42.
- Host responsibilities: For raw-invoice callers, supply exact UTF-8 bytes identical on both derivation sides.
- Assumptions: UTF-8 encoding is strict WHATWG (surrogates/>U+10FFFF rejected).
- Verdict: SATISFIED

## BRC-0043-R020
- Requirement: BRC-100 wallets apply further restrictions to protocol IDs beyond BRC-43, such as reserving the 'p ' prefix (BRC-100 Restrictions on Protocol and Basket Namespaces).
- Host responsibilities: Wallet hosts must not offer application protocol IDs with the p prefix; internal modules use reserved names only for wallet-owned purposes.
- Assumptions: BRC-100 restriction set is the one enumerated in BRC-100/BRC-98 (p prefix) plus BRC-44 namespaces.
- Verdict: SATISFIED

## BRC-0043-R021
- Requirement: Some protocol IDs are used internally by clients and are never allowed within applications, as specified by other standards such as BRC-44.
- Host responsibilities: Never expose raw private-derivation primitives to untrusted application input (see BRC-44 assessment).
- Assumptions: Internal namespaces are those enumerated by BRC-44 (admin prefix; 3241645161d8 operations).
- Verdict: PARTIALLY_SATISFIED

## BRC-0043-R022
- Requirement: The worked examples combine the rules end-to-end: level-0 self-derivation encryption (0-hello world-1), level-1 anyone-derivation signing (1-document signing-1), and level-2 explicit-counterparty signing (2-private document signing-1337) with normalized invoice numbers and counterparty-appropriate sender/recipient keys.
- Host responsibilities: Prompt/accept steps in the examples are host wallet interactions.
- Assumptions: Examples are illustrative compositions of R001-R021 plus BRC-2/BRC-3 operations, not independent obligations.
- Verdict: PARTIALLY_SATISFIED

## BRC-0044-R001
- Requirement: Any protocol ID starting with 'admin' (after BRC-43 normalization) is reserved for administrative and internal use regardless of security level, and wallets must reject application requests involving these protocols.
- Host responsibilities: Do not feed application-controlled invoice strings to raw BRC-42 derivation primitives.; Wallet-internal admin namespaces must be constructed only by wallet code, never from application protocolID fields.
- Assumptions: 'Starts with admin' is tested on the BRC-43-normalized name (trim+lowercase), including names like 'admin', 'admin tools' and 'administer'.
- Verdict: SATISFIED

## BRC-0044-R002
- Requirement: For the exact normalized protocol name '3241645161d8', at every security level, wallets must reject application signing requests.
- Host responsibilities: Do not expose raw private derivation (brc42DerivePrivate/derive_child_bytes Private) to application-controlled protocol names.
- Assumptions: Signing requests enter via structured WalletProtocol/build_invoice43 or consumer op_brc43, which rebuild the normalized name.
- Verdict: SATISFIED

## BRC-0044-R003
- Requirement: For the exact normalized protocol name '3241645161d8', at every security level, wallets must reject application encryption, decryption and HMAC requests.
- Host responsibilities: Hosts implementing encrypt/decrypt/HMAC outside the pure engine must apply the same exact-name denial.
- Assumptions: BRC-2 operations enter through the interface100 engine or consumers of brc2_sym_key/derive_child.
- Verdict: SATISFIED

## BRC-0044-R004
- Requirement: For the exact normalized protocol name '3241645161d8', at every security level, wallets must reject protocol-specific linkage requests.
- Host responsibilities: Hosts supplying a linkage-revelation adapter must not be reachable for the payment namespace (engine denies before dispatch).
- Assumptions: Linkage revelation enters via ReqRevealSpecificKeyLinkage in the BRC-100 engine.
- Verdict: SATISFIED

## BRC-0044-R005
- Requirement: For the exact normalized protocol name '3241645161d8', public derivation remains available under ordinary permissions.
- Host responsibilities: Apply ordinary permission policy to public-derivation requests; do not treat the carve-out as permission-free at levels 1/2.
- Assumptions: Ordinary BRC-43 permission rules (levels/grants) still apply to public derivation requests in wallet engines.
- Verdict: SATISFIED

## BRC-0044-R007
- Requirement: Wallets must also reject root-linkage (counterparty root key linkage) disclosures that expose protected payment keys.
- Host responsibilities: Any host linkage implementation must deny counterparty root linkage outright (it exposes the payment namespace).
- Assumptions: Root linkage requests enter via ReqRevealCounterpartyKeyLinkage / ProtocolMethod.RootLinkage.
- Verdict: SATISFIED

## BRC-0044-R008
- Requirement: Generic grants, privileged access and auxiliary methods must not bypass the payment-namespace boundary (signing, encryption, decryption, HMAC, linkage, root linkage) or the admin reservation.
- Host responsibilities: Hosts must not map privileged/grant outcomes around the engine route; raw derivation primitives stay inside signer custody.
- Assumptions: Privileged/grant decisions are supplied by the host but execution still funnels through exec_crypto_route/derive_child.
- Verdict: SATISFIED

## BRC-0044-R009
- Requirement: BRC-29 payment derivation is unchanged, and wallet-internal transaction signing and receipt remain available through authorized BRC-100 flows.
- Host responsibilities: Bind internal payment signing to registered outputs/scripts (done via checkedInput/spend_key script equality) so the internal lane cannot be aimed at arbitrary digests.
- Assumptions: Authorized BRC-100 create/sign/internalize flows are the wallet-internal channel; registered BRC-29 outputs carry their derivation records.
- Verdict: PARTIALLY_SATISFIED

## BRC-0044-R010
- Requirement: Applications requiring non-payment data signatures must use a separate protocol domain instead of the BRC-29 payment namespace.
- Host responsibilities: Applications must select a non-payment protocol domain for data signatures.
- Assumptions: Applications use wallet-mediated signing (BRC-100 createSignature) rather than raw key access.
- Verdict: PARTIALLY_SATISFIED

## BRC-0044-R011
- Requirement: A policy or basket rename does not change existing on-chain keys (payment derivation depends on invoice/sender data, not on wallet policy or basket labels).
- Host responsibilities: Preserve derivation records (prefix/suffix/sender) across renames; keys follow deterministically.
- Assumptions: Wallet rename operations only relabel host records and do not re-derive keys.
- Verdict: PARTIALLY_SATISFIED

## BRC-0058-R001
- Requirement: A Merkle Path indicates the txid of the transaction in question, with the txid assumed to be the key/filename of the object rather than contained inside the object, together with an index number indicating the transaction's position within a block.
- Host responsibilities: Bind the external txid key to the record; Bend receives txid and record as separate arguments and cannot detect a mismatched key except via downstream root mismatch.
- Assumptions: Host stores the object under the 32-byte txid key (filename/key) and passes that exact txid to Bend fold/convert/verify calls.
- Verdict: PARTIALLY_SATISFIED

## BRC-0058-R002
- Requirement: The Merkle Path JSON object is {"index": <JSON number, technically with no maximum size>, "path": [<hex string of 32 bytes>, ...]} keyed by the 32-byte txid hex filename/key.
- Host responsibilities: Parse untrusted JSON (reject non-32-byte hex leaves, non-integer/negative/huge index) and construct LegacyPath via legacy_path validation.; Handle indices >= 2^32 at the adapter layer, where Bend emission refuses.
- Assumptions: Host parses JSON into LegacyPath values and renders/emits JSON text where needed.
- Verdict: PARTIALLY_SATISFIED

## BRC-0058-R003
- Requirement: To compute the root: convert hex strings (txid and leaves) to reversed bytes, then for each path leaf in order, if the current last bit of index is 1 hash sha256d(leaf || working) else sha256d(working || leaf), right-shifting index after each step.
- Host responsibilities: Convert display hex to wire bytes before calling the fold; Bend never reverses on the wire path.
- Assumptions: Callers supply wire-order bytes (host reverses display hex), matching the module's endianness contract.
- Verdict: PARTIALLY_SATISFIED

## BRC-0058-R004
- Requirement: After all leaves are accumulated, reversing the final hash back to hex gives the Merkle root, and this root can be used to look up a block header.
- Host responsibilities: Look up the block header by computed root in a trusted store and supply it; treat BadHeader/InsufficientWork/RootMismatch as rejection.; Enable PoW checking where the header is not otherwise authenticated.
- Assumptions: Host supplies the candidate 80-byte header (by root lookup in its own store).
- Verdict: PARTIALLY_SATISFIED

## BRC-0058-R005
- Requirement: If the looked-up block header is part of the longest chain of work, the transaction has a Merkle Proof of inclusion in that block.
- Host responsibilities: Establish longest-chain-of-work membership and anchor authenticity; run SPV on the converted BUMP for any inclusion claim.; Never present verify_brc58_path_against_header success as longest-chain proof.
- Assumptions: Host provides an authenticated anchor/canonical view; Bend SPV still cannot prove an ephemeral snapshot is on the most-work chain.
- Verdict: PARTIALLY_SATISFIED

## BRC-0058-R006
- Requirement: A Merkle Proof JSON presentation envelope combines txid, index, path, and block {header {version, prevBlockHash, merkleRoot, creationTimestamp, difficultyTarget, nonce}, hash, work, height} for evidence presentation (e.g. court dispute resolution), while day-to-day storage keeps only the Merkle Path with block header information separately.
- Host responsibilities: Assemble/validate the envelope for presentation; validate embedded header fields via SPV machinery, never from the envelope alone.
- Assumptions: Envelope is a presentation form assembled by host tooling from separately validated parts.
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0058-R007
- Requirement: Label and ordering conventions versus the TSC format: txOrId is dropped in favour of txid (in the proof envelope), nodes are renamed path, and JSON item order is not strict (index-then-path reads naturally but order carries no semantics).
- Host responsibilities: Accept {path,index} orderings and ignore insignificant whitespace/key order when ingesting BRC-58 JSON.
- Assumptions: Host JSON parser accepts any key order per the Discussion note.
- Verdict: PARTIALLY_SATISFIED

## BRC-0062-R001
- Requirement: BEEF is a binary format for sending transactions between peers for SPV, optimized for minimal bandwidth while maintaining data required to independently validate the transaction in full.
- Host responsibilities: Provide header source; fetch heights via required_header_heights before verification.
- Assumptions: Host supplies headers indexed by Merkle root (R002).
- Verdict: PARTIALLY_SATISFIED

## BRC-0062-R002
- Requirement: Assumption: every user has an independent source of block headers indexed by Merkle root.
- Host responsibilities: Supply an anchored ChainView or canonical header entries covering all required heights.; Establish best/longest-chain membership and network difficulty parameters.
- Assumptions: Header source is independent, authenticated and indexed so roots can be resolved.
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0062-R003
- Requirement: Simplest form: two transactions, one confirmed in a block with a Merkle path including an output spent by the second, newly-signed transaction constituting the actual payment.
- Host responsibilities: Supply the block-814435-class header for the parent BUMP.
- Assumptions: Parent is BUMP-anchored to a trusted header; child is unmined and script-replayed by the SPV package.
- Verdict: SATISFIED

## BRC-0062-R004
- Requirement: Where one or more inputs are not yet mined, each ancestral transaction is included, stepping back through the transaction DAG until every input has a corresponding parent transaction with a Merkle path.
- Host responsibilities: Include the full ancestor closure in the package; Bend cannot invent missing parents.
- Assumptions: Records are in dependency order; duplicates and conflicting spends reject (DuplicateTxid/ConflictingOutpoint).
- Verdict: SATISFIED

## BRC-0062-R007
- Requirement: Ordering supports streaming validation: validation can begin on the first bytes, roots are looked up as soon as paths arrive, invalid roots stop validation, then oldest ancestor and its children are validated in order.
- Host responsibilities: Fetch headers at required heights promptly; treat parse failure before any validation as a whole-package rejection.
- Assumptions: Host can fetch headers by height ahead of full verification.
- Verdict: PARTIALLY_SATISFIED

## BRC-0062-R010
- Requirement: Ordering: the stream must end with the transaction being evaluated, its inputs above it and their inputs above that (topological order; Khan's algorithm recommended for senders with unclear order).
- Host responsibilities: Senders must emit topological order ending with the evaluated transaction.
- Assumptions: Subject is the final record for bare BEEF; Atomic BEEF (BRC-95) binds subject txid explicitly.
- Verdict: PARTIALLY_SATISFIED

## BRC-0062-R011
- Requirement: The published BEEF example (hex and bytewise breakdown: 1 BUMP at block 814435/tree height 7, 2 transactions, first tx bumpIndex 0, second none) is a valid V1 encoding.
- Host responsibilities: Supply the 814435 header for the graph-PoW lane.
- Assumptions: Block 814435 header/root cross-checked independently (Python SHA-256d oracle recorded in beef_wire.bend header).
- Verdict: SATISFIED

## BRC-0062-R014
- Requirement: Validation step 3 (BUMP branch): look up the BUMP by index, find the txid among level-0 leaves to get its block index, calculate the Merkle root from index, txid and BUMP data, and collect the root for the header service.
- Host responsibilities: Supply headers at BUMP heights (see R015).
- Assumptions: BUMP leaves use BRC-74 offset/flag/hash encoding with flag 2 = txid.
- Verdict: SATISFIED

## BRC-0062-R015
- Requirement: Validation steps 2.3.4/3: collected roots go to the local header service/Pulse; if any root is not part of a header in the longest chain, the whole validation fails.
- Host responsibilities: Establish that anchored headers are on the longest/best chain and supply a consistent snapshot.; Fail the whole BEEF when any root is absent from the chain (Bend already fails the whole package on first such error).
- Assumptions: Host header service is the longest-chain oracle; Bend treats its anchored snapshot as trusted input.
- Verdict: PARTIALLY_SATISFIED

## BRC-0062-R016
- Requirement: Validation steps 2.4/4: without a Merkle path, run local validation stopping at soonest failure - txid exists in memory marked valid, all scripts TRUE, sum in > sum out + fee - mark valid, and await the final transaction being marked valid.
- Host responsibilities: Supply finality context/policy when a local tx is non-final; otherwise MissingFinalityContext.
- Assumptions: 'Marked valid' means earlier records passed graph anchoring plus, in the package, full local validation.
- Verdict: PARTIALLY_SATISFIED

## BRC-0067-R003
- Requirement: Step 1: script evaluation of each unlocking script on receipt of a transaction from a counterparty results in TRUE.
- Host responsibilities: Supply authenticated ChainView/anchor and headers at required heights.; Supply Script policy flags and work budget; unsupported/budget outcomes surface as typed errors, never success.
- Assumptions: Caller supplies Script policy flags, per-script budget, finality context and trusted ChainView through PackagePolicy.
- Verdict: PARTIALLY_SATISFIED

## BRC-0067-R005
- Requirement: Step 3: each input must be associated with a Merkle path to a block.
- Host responsibilities: Provide authenticated headers/anchor at all required heights and establish best-chain membership.; Treat UntrustedAnchor/UnknownHeight as failure, never success.
- Assumptions: Host supplies a trusted anchor and headers covering every BUMP height (required_header_heights).
- Verdict: PARTIALLY_SATISFIED

## BRC-0067-R006
- Requirement: Step 4: nLocktime and nSequence of each input are set to the expected values on receipt.
- Host responsibilities: Supply expected locktime/sequences for the payment being received.; Supply authenticated finality height/MTP when a non-final subject is expected, else MissingFinalityContext fails closed.
- Assumptions: Caller supplies the expected PaymentTerms; default is locktime 0 with all-final sequences (see R012).
- Verdict: PARTIALLY_SATISFIED

## BRC-0067-R007
- Requirement: Script evaluation concatenates each unlocking script with the previous locking script, runs the interpreter, and requires a truthy value left on the stack; otherwise the UTXO has not been unlocked.
- Host responsibilities: Choose Script policy flags (e.g. chronicle/low-s/null-dummy) and budget per script.
- Assumptions: Locking script and amount for each input come from the resolved source output in the verified prefix.
- Verdict: PARTIALLY_SATISFIED

## BRC-0067-R008
- Requirement: Fees are derived from previous-transaction amounts, compared with transaction size to give a sats/byte rate against the well-known acceptable rate; at publishing the check could simply be sumInputAmounts > sumOutputAmounts.
- Host responsibilities: Set minimum_tx_fee (or pre-check a sats/byte rate) appropriate to current network policy and transaction size.; Do not treat fee>0 alone as evidence of an acceptable rate.
- Assumptions: The acceptable rate is time-varying external knowledge (services publish it), so Bend treats it as a caller policy input, not a constant.
- Verdict: PARTIALLY_SATISFIED

## BRC-0067-R009
- Requirement: If all inputs come from transactions mined in a block, the associated Merkle path leads that txid to a Merkle root.
- Host responsibilities: Supply the header view; required_header_heights enumerates the needed heights.
- Assumptions: BUMP uses the BRC-74 compound-path model; header at the BUMP height is supplied by the host.
- Verdict: SATISFIED

## BRC-0067-R010
- Requirement: If some inputs are not in a block, previous transaction data must be included and history followed until all inputs come from mined transactions; the universal rule is to prove all inputs come from legitimate transactions.
- Host responsibilities: Provide the complete ancestry package; Bend fails closed (MissingParentOutput) when a parent output is absent or txid-only.
- Assumptions: Package is in dependency (prefix) order; forward/self references reject as MissingDependency.
- Verdict: SATISFIED

## BRC-0067-R011
- Requirement: In a long offline chain each new transaction appends to the SPV data so all prior ancestry propagates to counterparties until broadcast; large payloads are expected only with many offline transactions.
- Host responsibilities: Retain ancestry, append new transactions, and propagate the full package until broadcast.
- Assumptions: Peers/hosts retain and forward ancestry; Bend only validates/merges packages it is given.
- Verdict: INDETERMINATE

## BRC-0067-R012
- Requirement: The nLocktime default is 0x00000000 and the nSequence default is 0xFFFFFFFF; non-default values impose a nuanced condition on the transaction.
- Host responsibilities: Supply expected terms or accept the defaults explicitly; supply finality context for non-default locktimes.
- Assumptions: Expected terms are known to the receiving host (invoice/order terms).
- Verdict: SATISFIED

## BRC-0067-R013
- Requirement: Receipt acceptance must bind to the intended subject transaction and (for payment acceptance) its outputs/amounts, and must distinguish mined from unmined subjects without treating inclusion alone as spend verification.
- Host responsibilities: Compare returned ReceiptVerified/PaymentFulfilled txid with the expected subject txid.; Use verifyPayment (not verifyReceipt alone) before crediting a payment.; Treat ConfirmedInclusionVerified as inclusion only, never as receipt/spend verification.
- Assumptions: Payment-accepting callers use the payment profile with ExpectedOutputs, or independently check the returned subject txid and outputs.; Atomic BEEF (BRC-95) is used when explicit subject binding is required.
- Verdict: PARTIALLY_SATISFIED

## BRC-0071-R003
- Requirement: Reference parsing presentation: read the index and leaf count as VarInts, then read each 32-byte leaf reversing its bytes to display hex, assembling a {index, path} object.
- Host responsibilities: Reverse leaf bytes for display/JSON contexts; never feed display-order bytes into the fold.
- Assumptions: Display hex is a presentation concern; proof computation uses wire bytes.
- Verdict: PARTIALLY_SATISFIED

## BRC-0071-R004
- Requirement: The binary single-path format is a minimal storage encoding for one merkle path (e.g. in a key-value database): it carries neither txid nor block height/header, so inclusion against a trusted header requires externally supplied txid, height, and header context.
- Host responsibilities: Bind and supply the external txid key and block height; supply an authenticated header/anchor for inclusion claims.; Treat parse success as syntax only, never as inclusion.
- Assumptions: Host KV store keys records by txid (implied by the storage motivation) and supplies height/header context at verification time.
- Verdict: PARTIALLY_SATISFIED

## BRC-0073-R001
- Requirement: BRC-73 defines only the grouped-permission declaration shape; the runtime lifecycle (manifest fetching, prompt routing, persistence, renewal, revocation, PACT interaction) is authoritatively specified by BRC-116, so BRC-73 conformance is necessarily scoped to that declaration shape plus Bend-enforced acceptance rules over supplied state.
- Host responsibilities: Host supplies canonical grants, authenticated originator, approval events, extension registry, and the current-period spend ledger; host performs manifest fetch, grouped prompting, persistence, renewal, and revocation.
- Assumptions: BRC-116 is the normative lifecycle text incorporated by reference; this audit assesses BRC-73 acceptance rules in Bend, not BRC-116 whole-document conformance.
- Verdict: PARTIALLY_SATISFIED

## BRC-0073-R002
- Requirement: Applications SHOULD serve a W3C web-app manifest at https://{originator}/manifest.json (http://localhost/.../manifest.json MAY be used for local development).
- Host responsibilities: Fetch https://{originator}/manifest.json (localhost http only for development), bind the fetched document to the requesting originator, and fail closed on fetch/parse errors.
- Assumptions: Originator-to-host resolution (DNS/ESLD) is supplied by the host; Bend never parses it.
- Verdict: PARTIALLY_SATISFIED

## BRC-0073-R003
- Requirement: Wallets MAY fetch the grouped-permission manifest proactively, or lazily when the first protected operation is attempted.
- Host responsibilities: On PermitPromptRequired, fetch (or use a cached) manifest for the originator, present the grouped prompt, and only then supply ApprovalEvents/grants for a re-decision.
- Assumptions: Either timing satisfies the MAY; the audit assesses only that a lazy trigger exists in Bend's decision vocabulary.
- Verdict: PARTIALLY_SATISFIED

## BRC-0073-R004
- Requirement: The canonical grouped-permission namespace is metanet.groupPermissions; wallets SHOULD continue to recognize the deprecated babbage.groupPermissions for backwards compatibility, and applications SHOULD migrate to metanet.
- Host responsibilities: Parse manifest JSON, prefer metanet.groupPermissions, fall back to babbage.groupPermissions only when metanet is absent, and ignore unknown top-level keys for granting purposes.
- Assumptions: Precedence when both namespaces are present (metanet wins) is a host JSON-selection rule.
- Verdict: PARTIALLY_SATISFIED

## BRC-0073-R006
- Requirement: Grouped permissions do not cover privileged-key usage; privileged operations remain one-off permission decisions and must never be satisfied by a standing grouped grant.
- Host responsibilities: Tag privileged operations at the request layer and route them to one-off host decisions; never create TokenScope grants for privileged key usage.
- Assumptions: The host routes privileged-key operations to the outer/host-decision path and never constructs scoped grants for them.
- Verdict: PARTIALLY_SATISFIED

## BRC-0073-R007
- Requirement: Each protocolPermissions element is an object with protocolID (a BRC-43 [securityLevel, protocolName] tuple), counterparty (required for a specific Level 2 counterparty), and a human-readable description.
- Host responsibilities: Preserve each declaration's description through to the grouped prompt; reject/ignore malformed protocolID tuples (level outside 0..2 handled in Bend as unsupported).
- Assumptions: Descriptions are carried by the host prompt UI from manifest JSON, not by Bend records.
- Verdict: PARTIALLY_SATISFIED

## BRC-0073-R009
- Requirement: spendingAuthorization.amount is the authorized monthly spend limit in satoshis; the older duration field is deprecated and is no longer part of grouped-permission behaviour.
- Host responsibilities: Select the current-period ledger slice before calling Bend; persist the returned ledger atomically with wallet state (R016); never supply a truncated/stale ledger.
- Assumptions: Host supplies exactly the current calendar month's ledger entries for the originator; Bend totals them with checked addition.
- Verdict: PARTIALLY_SATISFIED

## BRC-0073-R012
- Requirement: Applications SHOULD provide a clear human-readable description for each grouped permission (and the group itself) so the user understands why each is requested.
- Host responsibilities: Render manifest descriptions verbatim in the grouped prompt; never derive scope from description text.
- Assumptions: Description text is display-only and must never influence authorization.
- Verdict: PARTIALLY_SATISFIED

## BRC-0073-R013
- Requirement: Wallets SHOULD interpret grouped declarations using the BRC-116 lifecycle and enforcement rules, presenting one coherent grouped prompt (with correct per-category inclusion rules) instead of fragmented one-off requests.
- Host responsibilities: Implement BRC-116 grouped-prompt conditions and inclusion rules, present one consolidated prompt, persist subset approvals as originator-bound tokens/events.
- Assumptions: Grouped prompting is a host UI/lifecycle duty; Bend supplies the prompt-required signal.
- Verdict: PARTIALLY_SATISFIED

## BRC-0073-R014
- Requirement: Standing grants and one-off approval events are bound to the requesting originator by exact byte equality (never prefix/substring): a valid grant or approval for one originator must never authorize another originator, and spending ledgers are isolated per originator.
- Host responsibilities: Authenticate originator identity (never string-prefix matching); store tokens/events keyed by exact originator; never mint a token whose originator field is copied from unvalidated request data.
- Assumptions: The host authenticates the requesting originator and the stored grants' originators before/while constructing WalletPermitInput/RequestPolicy; admin flags in the protocols lane are likewise trusted caller booleans.
- Verdict: SATISFIED

## BRC-0073-R015
- Requirement: The cumulative spend-cap transition over supplied state appends exactly the authorized SpendOp amount for the requesting originator on authorization, and leaves the ledger unchanged on denial, prompt-required, or unknown-extension outcomes.
- Host responsibilities: Persist the returned ledger in the same atomic commit as the wallet state transition; charge each completed spend exactly once.
- Assumptions: The host threads result_ledger into the next call and commits it atomically with wallet state.
- Verdict: SATISFIED

## BRC-0073-R016
- Requirement: Approval events must be fresh, single-use user decisions bound to one originator and exact operation, and the per-period spend ledger must be persisted atomically with wallet state (lifecycle duties BRC-73 defers to BRC-116).
- Host responsibilities: Consume each approval nonce exactly once; never replay a prior call's events; commit spend-ledger updates atomically with the authorized operation's wallet state; supply only the current period's ledger slice.
- Assumptions: Host supplies each ApprovalEvent at most once, for the call it was prompted for, and serializes ledger commits with wallet-state commits.
- Verdict: PARTIALLY_SATISFIED

## BRC-0073-R017
- Requirement: Unknown extensions confer no permission: the declaration may contain only the listed keys/scopes, and unregistered or malformed 'p <scheme>' extension names (protocol or basket) fail closed before any grant, approval event, or Level-0 openness can authorize the operation.
- Host responsibilities: Supply the correct namespace-separated extension registry; drop unknown manifest keys instead of mapping them onto typed scopes.
- Assumptions: The supplied registry is the pinned/qualified scheme registry for the deployment.
- Verdict: PARTIALLY_SATISFIED

## BRC-0073-R018
- Requirement: Expired or revoked grants never authorize (renewal/revocation are lifecycle duties deferred to BRC-116); expiry 0 means never-expires for ordinary tokens, while spending (DSAP) tokens are valid only with expiry 0.
- Host responsibilities: Reflect on-chain revocation/renewal in supplied grant state immediately; supply a monotonic trustworthy now.
- Assumptions: Host supplies current revocation state and a trustworthy clock value.
- Verdict: SATISFIED

## BRC-0074-R002
- Requirement: A BUMP encodes blockHeight first, then level 0 containing txids of interest and their siblings, then only tree branches required to calculate the Merkle root for those txids (for one txid: it, its sibling, and one leaf per level).
- Host responsibilities: Transaction processor/host supplies block height, ordered block txids, and target selection when constructing a fresh BUMP.
- Assumptions: Tree height and sibling placement follow Bitcoin odd-tail duplication (duplicated, not dropped).
- Verdict: PARTIALLY_SATISFIED

## BRC-0074-R013
- Requirement: JSON encoding is an object with blockHeight and a path array whose index is the Merkle-tree level (starting at level 0), each element an array of leaves.
- Host responsibilities: Host adapter must parse JSON text into a Bump record (or reject JSON input) since pkgs/ JSON parsing is out of scope by design.
- Assumptions: JSON numbers for height/offsets fit in JS number / U32 range for realistic blocks.
- Verdict: PARTIALLY_SATISFIED

## BRC-0074-R014
- Requirement: A JSON leaf has required offset and optional hash (hex of reversed hash bytes), txid (true only, marking a client txid), and duplicate (true meaning no data; duplicate the working hash, for the right-hand side).
- Host responsibilities: Host JSON parser must reject or normalize leaves with duplicate+txid both true, missing offset, non-32-byte hash hex, missing hash on a non-duplicate leaf, or hash present on a duplicate leaf.
- Assumptions: duplicate and txid are not simultaneously true on a well-formed JSON leaf.
- Verdict: PARTIALLY_SATISFIED

## BRC-0074-R015
- Requirement: Binary-to-JSON conversion reads height VarInt, treeHeight byte, then per-level VarInt count and leaves (sorting each level by offset, reversing hash bytes for display); JSON-to-binary writes VarInt height, treeHeight as path length byte, per-level counts, offset VarInts, flag bits (1=duplicate, 2=txid), and reversed hash bytes when not duplicate.
- Host responsibilities: Host adapter implements JSON text -> Bump conversion and must enforce flag/hash/offset validation before encoding.
- Assumptions: Host constructs Bump records for JSON input; levels count equals tree_height.
- Verdict: PARTIALLY_SATISFIED

## BRC-0074-R017
- Requirement: Merkle root calculation walks levels from the txid's level-0 index, at each height taking the sibling at (index>>height)^1, pairing SHA256d(left||right) in positional order (odd sibling on the right when working hash is left, and vice versa), yielding the claimed example root for each included txid.
- Host responsibilities: Consumer must bind the computed root+height to a trusted/PoW-verified header before treating inclusion as established; validate_bump alone returns a self-consistent root for any internally consistent leaf set.
- Assumptions: Hash pairing is double-SHA256 over raw wire-order 32-byte hashes; display hex is byte-reversed.
- Verdict: PARTIALLY_SATISFIED

## BRC-0074-R019
- Requirement: The root is calculable from any included level-0 txid hash in the BUMP (the snippet finds a leaf by hash regardless of its txid flag, and its examples include offset 3048, a flag-00 sibling).
- Host responsibilities: Caller must check the specific subject txid is among the marked level-0 leaves; validate_bump/SPV root equality alone proves the marked set folds to the header root.
- Assumptions: Interpreting 'txid of interest' as flag-02 marked (the JSON/binary flag definition) makes Bend's restriction a safe local policy.
- Verdict: PARTIALLY_SATISFIED

## BRC-0074-R025
- Requirement: A standalone binary BUMP is exactly the described fields with no trailing bytes after the last level.
- Host responsibilities: Hosts extracting a BUMP from a larger envelope must delimit the BUMP byte slice before standalone parse, or use the envelope cursor parser.
- Assumptions: Exact-consumption is the format definition even though the spec JS reader ignores leftover bytes.
- Verdict: SATISFIED

## BRC-0075-R001
- Requirement: A BIP39 mnemonic of words encodes entropy which is used to derive a master private key for use with derivation schemes (BRC-32/BRC-42 downstream).
- Host responsibilities: Hosts supply entropy/passphrase and custody the derived key as master material.
- Assumptions: English BIP39 profile (R007); passphrase handling per R008.
- Verdict: SATISFIED

## BRC-0075-R002
- Requirement: BIP39 entropy sizing: mnemonic word counts correspond to 128-256 bits of entropy in 32-bit steps (12/15/18/21/24 words; 16/20/24/28/32 bytes).
- Host responsibilities: Hosts must generate entropy only in stepped sizes (16..32 bytes, multiple of 4).
- Assumptions: BIP39 stepped set is the operative interpretation of the abstract's range.
- Verdict: PARTIALLY_SATISFIED

## BRC-0075-R003
- Requirement: The BIP39 seed is PBKDF2-HMAC-SHA512 over the mnemonic sentence with salt 'mnemonic' + passphrase (2048 iterations, 64-byte seed).
- Host responsibilities: Hosts supply the passphrase (or empty) and treat the 64-byte seed as secret.
- Assumptions: English wordlist sentence is already NFKD ASCII; passphrase normalization is a boundary duty (R008).
- Verdict: SATISFIED

## BRC-0075-R004
- Requirement: The BRC-75 master private key is SHA-256(seed bytes), normalized to a 256-bit secp256k1 scalar; this is distinct from BIP32's HMAC-SHA512('Bitcoin seed') master derivation.
- Host responsibilities: Hosts must treat a BRC-75 key failure as terminal (regenerate entropy/passphrase), never fall back to BIP32 master derivation.
- Assumptions: Scalar-invalid SHA-256 outputs (probability ~2^-128) reject rather than wrap/reduce, consistent with PrivKeyFromBytes in the examples.
- Verdict: SATISFIED

## BRC-0075-R005
- Requirement: Entropy is generated from good random data (example: 128-bit GenerateEntropy) and encoded as a 12-word mnemonic; the resulting bytes form a secp256k1 private key with its compressed public key.
- Host responsibilities: Hosts must use a CSPRNG, wipe entropy/key buffers, and never accept caller-typed 'random' bytes as generated entropy without labeling it restore/import.
- Assumptions: Pure Bend cannot generate entropy; generation surfaces are host adapters in consumer wallets.
- Verdict: PARTIALLY_SATISFIED

## BRC-0075-R006
- Requirement: Mnemonic checksum validation (standard BIP39, referenced at BRC-75 line 17): the final ENT/32 bits must equal the leading SHA-256 bits of the entropy, else the mnemonic is invalid.
- Host responsibilities: Hosts must surface BadChecksum as invalid mnemonic and never derive a key from a checksum-failing phrase.
- Assumptions: English wordlist indices are the checksum domain (R007).
- Verdict: SATISFIED

## BRC-0075-R007
- Requirement: Wordlist membership (standard BIP39): every mnemonic word must belong to the pinned 2048-word English list in canonical order.
- Host responsibilities: Hosts must split user phrases on whitespace and reject empty/unknown tokens rather than filtering them silently.
- Assumptions: Callers supply words as Bend strings already split; whitespace splitting is a consumer/wallet duty (bridge split_spaces, wallet trim/collapse).
- Verdict: SATISFIED

## BRC-0075-R008
- Requirement: NFKD normalization (standard BIP39 seed derivation): mnemonic and passphrase are NFKD-normalized before PBKDF2; equivalent composed/decomposed inputs derive the same seed.
- Host responsibilities: C/library callers must NFKD-normalize passphrases before calling; hosts must not mix composed bytes on one platform with normalized strings on another.
- Assumptions: JS string surface normalizes; Bend library and C byte surfaces contractually require pre-normalized NFKD UTF-8 passphrase bytes.
- Verdict: PARTIALLY_SATISFIED

## BRC-0075-R009
- Requirement: Cross-implementation example: the published mnemonic derives the same private key (1ad0895d...13250) and compressed public key (021c2361...932db) in the Go and JavaScript examples.
- Host responsibilities: Hosts must use the exact example sentence bytes (single spaces) or normalize whitespace equivalently before derivation.
- Assumptions: Empty passphrase in the pinned examples; non-empty passphrase path is R008.
- Verdict: SATISFIED

## BRC-0075-R010
- Requirement: Scheme separation: BRC-75 master keys are a distinct scheme from BIP32/BIP44 master derivation; downstream output derivations use BRC-42, and the two master-key constructions are never convertible.
- Host responsibilities: Hosts must label/version stored root keys by scheme (wallet does: brc75-v1/brc157-v1) and never reinterpret bytes across schemes.
- Assumptions: Downstream BRC-42 derivation is out of BRC-75 scope (assessed under BRC-42).
- Verdict: SATISFIED

## BRC-0077-R001
- Requirement: BRC-77 provides privately verifiable message signatures built on BRC-42 key derivation and BRC-43 invoice numbers, so a specific verifier can check a signature without revealing its validity to everyone (anyone-counterparty signatures excepted).
- Host responsibilities: Keep the designated verifier private key secret and convey envelope plus message to it over a private channel where privacy is required.
- Assumptions: The verifier holds its designated private key; anyone envelopes are intentionally public.
- Verdict: PARTIALLY_SATISFIED

## BRC-0077-R003
- Requirement: Because a fresh signing key is used per message, no Bitcoin-signed-message style prefix is needed and there is no danger of signing a Bitcoin transaction with a key capable of spending locked coins.
- Host responsibilities: Generate a fresh random 256-bit key ID per signature and never use BRC-77 child keys to spend or to sign transactions.
- Assumptions: Key IDs are fresh per signature (host generated); derived child keys are used only for message signing.
- Verdict: PARTIALLY_SATISFIED

## BRC-0077-R005
- Requirement: "message signing" is the BRC-43 protocol ID at security level 2, and the signer generates a random 256-bit value as the key ID when the signature is computed for a given counterparty.
- Host responsibilities: Generate a fresh CSPRNG 256-bit key ID per signature for the given counterparty; never reuse key IDs across counterparties.
- Assumptions: Callers use a CSPRNG for key IDs on surfaces where Bend takes the value as input.
- Verdict: PARTIALLY_SATISFIED

## BRC-0077-R007
- Requirement: The sender derives a child private key for the counterparty (or anyone) with the computed invoice number using BRC-42, then computes the ECDSA signature with the derived private key.
- Host responsibilities: Supply signer private key and, for designated signatures, the verifier public key.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0077-R009
- Requirement: A recipient deserializes the structure to learn the sender's public key and the correct key ID, then uses their own private key, the sender's public key and the computed invoice number to verify the signature over the message.
- Host responsibilities: Supply the original message and (for designated envelopes) the designated verifier private key.
- Assumptions: Recipient supplies the exact original message bytes.
- Verdict: SATISFIED

## BRC-0078-R001
- Requirement: BRC-78 defines a portable message encryption scheme following BRC-42/BRC-43 so message confidentiality does not require agreeing on a specific BRC-43 protocol for the parties.
- Host responsibilities: Transport the envelope and supply fresh key ID/IV material (see R003/R006).
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0078-R003
- Requirement: Encryption step 1: BRC-43 security level 2, protocol ID "message encryption", and a randomly generated 256-bit key ID base64-encoded into the invoice number.
- Host responsibilities: Generate a fresh CSPRNG 256-bit key ID per encrypted message.
- Assumptions: Callers use CSPRNG key IDs.
- Verdict: PARTIALLY_SATISFIED

## BRC-0078-R004
- Requirement: Encryption step 2: the sender derives their own child private key and the recipient's child public key using BRC-42 key derivation.
- Host responsibilities: Supply sender private key and recipient public key.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0078-R006
- Requirement: Encryption step 4: with a random initialization vector, encrypt the message and prepend the vector to the ciphertext.
- Host responsibilities: Generate a fresh CSPRNG IV per message and never reuse key+IV pairs.
- Assumptions: 32-byte IV per BRC-2/SDK.
- Verdict: PARTIALLY_SATISFIED

## BRC-0078-R007
- Requirement: Decryption: the recipient computes their own child private key and the sender's child public key via BRC-42, derives the same shared secret, and uses it with the received IV to decrypt the ciphertext.
- Host responsibilities: Supply the recipient private key; keep it secret.
- Assumptions: Envelope arrived via parse_encrypted on wire paths.
- Verdict: SATISFIED

## BRC-0095-R004
- Requirement: Every transaction in an Atomic BEEF MUST be either the subject transaction or an ancestor transaction required to validate the subject's inputs; transactions outside that dependency graph are not allowed.
- Host responsibilities: Callers must use a verifying path (verify_atomic / verify_atomic_spv / internalize), not the purely syntactic decodeAtomicBeef/encodeAtomicBeef codec, which succeeds on wrong-subject packages.
- Assumptions: Dependency reachability terminates at a BUMP-verified mined ancestor (BRC-95 line 55 cutoff), matching the reference Atomic closure algorithm.
- Verdict: SATISFIED

## BRC-0095-R007
- Requirement: An Atomic BEEF MUST contain all transactions necessary to validate the subject, recursively including ancestor transactions up to the point where each input can be confirmed with a Merkle proof; a missing necessary ancestor fails validation.
- Host responsibilities: Host supplies canonical headers/anchor for the ChainView and decides any known-set agreement txids; missing or untrusted context yields Structural/UntrustedAnchor outcomes rather than Verified.
- Assumptions: The caller supplies a ChainView (trusted anchor plus headers) and an explicit known set; Bend invents neither.; Reachability terminates at each BUMP-verified mined ancestor, per line 55's Merkle-proof cutoff.
- Verdict: SATISFIED

## BRC-0095-R008
- Requirement: Any included mined transaction MUST be accompanied by BUMP data proving inclusion in the longest chain, and the resulting Merkle roots MUST be verified against the local header service.
- Host responsibilities: Host maintains the local header service / canonical header store and supplies a ChainView anchored at a trusted header; Bend never fetches headers itself.; Host must not treat AtomicUntrustedAnchor or AtomicStructural outcomes as chain proof.
- Assumptions: The host header service supplies the canonical ChainView with a trusted anchor; Bend checks linkage, Merkle roots and PoW (strict mode) against exactly that view.
- Verdict: SATISFIED

## BRC-0095-R009
- Requirement: Final Atomic validation is complete only when all necessary transactions, including script evaluations, and proofs have been processed and the subject is confirmed valid based on its dependencies.
- Host responsibilities: Host/callers must select the SPV/sript-evaluating entrypoint (verifySpv, verifyReceipt, verifyPayment, internalizeAction) for final acceptance and must not treat verify_atomic AtomicVerified or CLI atomic-beef valid as script validation.
- Assumptions: Callers needing BRC-95 step-4 completeness use an SpvPackage verify entrypoint, not standalone verify_atomic or the CLI beef/atomic lane.
- Verdict: PARTIALLY_SATISFIED

## BRC-0096-R003
- Requirement: Tx Data Format 01 denotes a raw transaction with a BUMP index; the pinned text's field table orders the record as 01 || BUMP index || raw transaction, while its row-58 prose says raw transaction followed by BUMP index.
- Host responsibilities: Peer implementations must emit/recognise the table order; a prose-order peer is wire-incompatible and fails closed at parse rather than being misparsed.
- Assumptions: The field-table order (BUMP index before raw transaction) is the interoperable reading, corroborated by the reference TS writer; the row-58 prose is treated as an erratum.
- Verdict: PARTIALLY_SATISFIED

## BRC-0096-R005
- Requirement: A txid-only transaction is treated as implicitly valid: no raw transaction or BUMP index is included and no BUMP data is required for it.
- Host responsibilities: Hosts that have previously validated a transaction must supply it in the known set to graph-level APIs; consumer/SPV entrypoints currently offer no known-set parameter, so hosts must upgrade txid-only records via Beef merge with raw data before SPV acceptance.
- Assumptions: 'Agreed upon' (Abstract, lines 15-19) is a precondition the exchanging parties establish out of band; Bend models it only as an explicit caller-supplied known set at graph/wire-check layers.
- Verdict: PARTIALLY_SATISFIED

## BRC-0096-R006
- Requirement: Additional transactions consuming outputs from a txid-only transaction treat those inputs as fully validated.
- Host responsibilities: If hosts rely on prior agreement, they must supply parent output data (or upgraded raw records via merge) to script/value verification; Bend will not invent source outputs from a txid.
- Assumptions: Full validation of the child input would require the parent output script and amount from the parties' shared history; Bend has no host contract supplying them to SpvPackage today.
- Verdict: PARTIALLY_SATISFIED

## BRC-0098-R001
- Requirement: Wallets must reject operation requests using protocol IDs beginning with 'p ' (lowercase p followed by a space), regardless of security level (subject to the explicit-support exception assessed in R007).
- Host responsibilities: Supply the registry and grants; Bend decides over supplied bytes only and does not authenticate the originator.
- Assumptions: Caller supplies operation names as the exact bytes/codepoints the wallet will act on; engine normalization is applied before this check in the BRC-100 lane.
- Verdict: SATISFIED

## BRC-0098-R004
- Requirement: Example format: '2-p 222 xxxxx-kkkkk' decomposes as BRC-43 security level '2', scheme designator 'p ', scheme '222', remainder 'xxxxx', and key ID 'kkkkk'.
- Host responsibilities: A future scheme handler must define how level, scheme payload, and key ID compose before any composite string is accepted.
- Assumptions: The example is illustrative; no production caller currently constructs or parses composite 'level-p scheme rest-key' invoice strings.
- Verdict: PARTIALLY_SATISFIED

## BRC-0098-R005
- Requirement: Wallets must differentiate standard from alternative permission schemes by recognizing the 'p ' prefix followed by a distinct, space-free scheme ID.
- Host responsibilities: Hosts using the standalone permissions evaluator directly must apply the same protocol-name normalization the engine applies, or accept byte-exact semantics.
- Assumptions: Byte-lane callers pass names already normalized by the host/engine; raw standalone-evaluator callers bypass BRC-43 normalization.
- Verdict: PARTIALLY_SATISFIED

## BRC-0098-R006
- Requirement: Upon recognizing 'p <scheme ID> <rest>', wallets may apply the scheme's own rules (permitted protocols/key IDs, execution conditions, counterparty requirements, customizable permission attributes).
- Host responsibilities: Scheme implementers must supply the scheme's rules, prompt/policy integration, and execution conditions; Bend supplies parsing and the fail-closed gate only.
- Assumptions: MAY strength: scheme-rule execution is permitted, not required; no concrete future scheme is defined by BRC-98 itself.
- Verdict: PARTIALLY_SATISFIED

## BRC-0098-R007
- Requirement: Protocol IDs beginning with 'p ' must be reserved for future use; wallets must reject operations involving such IDs unless they explicitly support the scheme ID.
- Host responsibilities: Hosts must not assert support (registry entry or is_admin) for schemes they do not actually implement and police; Bend has no remote registry (ModuleUnavailable ports).
- Assumptions: 'Explicitly support' is realized as an exact Registered registry entry in the permissions lane; the engine lane treats all 'p ' schemes as unsupported.
- Verdict: PARTIALLY_SATISFIED

## BRC-0098-R009
- Requirement: Future permission schemes must define their ID formats with space-free scheme IDs (BRC-98 imposes no charset or length bound beyond space-freedom).
- Host responsibilities: Hosts defining a future scheme with non-[a-z0-9] or >30-char IDs cannot register it in this parser; scheme designers must conform to the local grammar or change it.
- Assumptions: Local profile choice aligns with BRC-100/BRC-123 lowercase scheme conventions; BRC-98 text itself is silent on charset/length.
- Verdict: PARTIALLY_SATISFIED

## BRC-0098-R010
- Requirement: This specification allows future permission schemes to extend beyond current BRC-43/BRC-73 paradigms (security levels, group permissions).
- Host responsibilities: Scheme designers and wallet hosts own any future paradigm; Bend cannot assess a claim about schemes that do not yet exist.
- Assumptions: (none)
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0099-R001
- Requirement: Wallets must reject operation requests made under basket IDs beginning with 'p ' (lowercase p followed by a space), subject to the explicit-support exception assessed in R007.
- Host responsibilities: Hosts must supply the registry; Bend decides over supplied names/registry only.
- Assumptions: Application basket lanes normalize names (trim/lowercase) before the prefix check; module-basket lanes use byte-exact names against the registry.
- Verdict: SATISFIED

## BRC-0099-R004
- Requirement: Example format: 'p dollarToken xxxxx' represents alternative scheme 'p ' + scheme 'dollarToken' + remainder 'xxxxx'.
- Host responsibilities: A scheme designer using mixed-case IDs would need the grammar widened before registration can work.
- Assumptions: The example is illustrative ('such as'); no production scheme named dollarToken exists.
- Verdict: PARTIALLY_SATISFIED

## BRC-0099-R005
- Requirement: Wallets must differentiate standard from alternative basket permission schemes by recognizing the 'p ' prefix followed by a distinct, space-free scheme ID.
- Host responsibilities: Hosts feeding the standalone permissions evaluator must normalize basket names exactly as the engine does.
- Assumptions: Normalized lanes (amounts/interface/wallets) trim+lowercase first; the permissions lane consumes supplied canonical bytes.
- Verdict: PARTIALLY_SATISFIED

## BRC-0099-R006
- Requirement: Upon recognizing 'p <scheme ID> <rest>', wallets may apply scheme rules: constraints from locking scripts/templates, execution conditions, limits on asset type/count, and counterparty requirements.
- Host responsibilities: Scheme implementers must supply script/asset constraints, prompts, and enforcement; Bend supplies recognition and the fail-closed gate.
- Assumptions: MAY strength; no concrete basket scheme beyond the BRC-123 registry rows is defined by BRC-99 itself.
- Verdict: PARTIALLY_SATISFIED

## BRC-0099-R007
- Requirement: Basket IDs beginning with 'p ' must be reserved for future use; wallets must reject operations involving such IDs unless they explicitly support the scheme ID.
- Host responsibilities: Hosts must register only schemes they actually implement; remote registry sync is a typed Unavailable port (modules.bend:585-589).
- Assumptions: 'Explicitly support' = exact Registered entry in the supplied BasketScheme registry (permissions lane); engine/wallet application lanes treat every 'p ' basket as unsupported.
- Verdict: PARTIALLY_SATISFIED

## BRC-0099-R009
- Requirement: Future basket permission schemes must define ID formats with space-free scheme IDs (BRC-99 imposes no charset, length, or minimum-length bound beyond space-freedom).
- Host responsibilities: Scheme designers outside [a-z0-9]{2,30} cannot register schemes in this parser without a grammar change.
- Assumptions: BRC-123 is a later, more specific registry spec; treating its grammar as normative for BRC-99 is a local interoperability choice.
- Verdict: PARTIALLY_SATISFIED

## BRC-0099-R010
- Requirement: Future basket schemes may extend beyond BRC-46/BRC-73 models (e.g. a wallet allowing at most 10 dollars of tokenized fiat per month per application).
- Host responsibilities: Hosts implementing monetary caps must supply valuation and accounting; Bend's ledger is denomination-blind supplied state.
- Assumptions: Valuation of tokenized assets and monthly allowance policy are host/scheme duties.
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0100-R001
- Requirement: Backwards Compatibility Contract: established application-to-wallet contracts MUST remain backwards compatible across every implementation and SDK release including major versions; revisions MUST preserve existing request/result types, default wire bytes, authorization semantics and supported behavior; new capabilities MUST be additive and explicitly selected or negotiated; unsupported extensions MUST fail explicitly; implementations MUST NOT guess response formats or automatically replay financial operations to discover compatibility.
- Host responsibilities: Host authenticates the originator (transport/web origin or desktop approval) and supplies the permission decision bound to that origin; Bend validates FQDN shape and enforces scope/origin binding given that decision, but cannot authenticate the caller itself.; Host persists WalletState bytes atomically (CAS/outbox) after a successful pure transition and replays outbox/broadcast work after restart; Bend returns next state only on success.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0100-R002
- Requirement: Foundational Â§1 (BRC-42/BKDS): all cryptographic operations and identity handling MUST adhere to BKDS on secp256k1; wallets implementing this interface must migrate to BKDS and cannot rely on legacy derivation such as BIP32; each wallet has an everyday master/identity key (plus a secondary privileged keyring treated with higher security), derives child keys via ECDH+HMAC tweak combined with the counterparty master public key, and must not expose derived private-key information before use.
- Host responsibilities: Host wallet supplies/persists the everyday master (identity) key and any privileged secondary key; Bend receives keys as explicit inputs and never generates or stores them implicitly.; Host supplies fresh entropy (IVs, key IDs, references) via its adapter; Bend requires exact 32-byte IV for encrypt and does not source randomness.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0100-R003
- Requirement: Foundational Â§2 (BRC-43): security levels MUST govern key use and permissions â€” Level 0 open access, Level 1 authorization across all counterparties for the same protocol, Level 2 specific-counterparty individual permission; protocol IDs define usage context, key IDs differentiate keys under a protocol, counterparties include 'self' and 'anyone' (private key 1) derivations, and permission grants (with expiry/notifications/granularity) MUST ensure applications receive only the delineated keys they need.
- Host responsibilities: Host authenticates the originator (transport/web origin or desktop approval) and supplies the permission decision bound to that origin; Bend validates FQDN shape and enforces scope/origin binding given that decision, but cannot authenticate the caller itself.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0100-R004
- Requirement: Foundational Â§3 (BRC-44): any protocol ID beginning with 'admin' is off-limits for external applications, and the reserved internal protocol space MUST never be exposed to or invoked by third-party applications.
- Host responsibilities: Host authenticates the originator (transport/web origin or desktop approval) and supplies the permission decision bound to that origin; Bend validates FQDN shape and enforces scope/origin binding given that decision, but cannot authenticate the caller itself.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0100-R006
- Requirement: Foundational Â§5 (BRC-46): the wallet MUST support basket management â€” returning outputs from a basket, customizing outputs with instructions, spending or relinquishing them â€” and MUST ensure user consent before listing a basket's outputs, creating transactions that insert outputs into a basket, or internalizing transactions that insert into baskets.
- Host responsibilities: Host authenticates the originator (transport/web origin or desktop approval) and supplies the permission decision bound to that origin; Bend validates FQDN shape and enforces scope/origin binding given that decision, but cannot authenticate the caller itself.; Host persists WalletState bytes atomically (CAS/outbox) after a successful pure transition and replays outbox/broadcast work after restart; Bend returns next state only on success.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0100-R007
- Requirement: Foundational Â§6 (BRC-67/BRC-62): wallets SHOULD utilize BEEF (BRC-62) when constructing, communicating and validating transactions, and transaction verification MUST follow BRC-67 SPV steps (script validation, fee checking, sequence/locktime examination).
- Host responsibilities: Host supplies trusted chain view/anchors and headers (Spv.ChainView/PackagePolicy); Bend verifies SPV/script/package rules against that view and fails closed on untrusted anchors, but anchor trustworthiness is a host responsibility.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0100-R008
- Requirement: Foundational Â§7 (BRC-2): encryption/decryption through the interface MUST use AES-256-GCM with a key derived from the ECDH shared secret between the sender's and recipient's BKDS child keys under the given protocolID/keyID/counterparty, ensuring confidentiality for the counterparty (32-byte IV prepended to ciphertext per the glossary convention).
- Host responsibilities: Host supplies fresh entropy (IVs, key IDs, references) via its adapter; Bend requires exact 32-byte IV for encrypt and does not source randomness.; Host wallet supplies/persists the everyday master (identity) key and any privileged secondary key; Bend receives keys as explicit inputs and never generates or stores them implicitly.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0100-R009
- Requirement: Foundational Â§8 (BRC-3): digital signatures MUST use ECDSA over secp256k1 with BKDS-derived child keys scoped by security level/protocolID/keyID/counterparty (BRC-43); private signatures name a counterparty receiver, public signatures name 'anyone', and verification derives the corresponding public key the same way.
- Host responsibilities: Host wallet supplies/persists the everyday master (identity) key and any privileged secondary key; Bend receives keys as explicit inputs and never generates or stores them implicitly.; Host authenticates the originator (transport/web origin or desktop approval) and supplies the permission decision bound to that origin; Bend validates FQDN shape and enforces scope/origin binding given that decision, but cannot authenticate the caller itself.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0100-R010
- Requirement: Foundational Â§9 (BRC-52): wallets MUST support identity certificates with selectively encryptable fields and selective revelation â€” the wallet keeps the master keyring and transmits only necessary revelation keys (encrypted) to authorized parties; revocation is via spending the UTXO at the revocation outpoint.
- Host responsibilities: Host wallet stores master keyring and certificate envelopes, obtains certifier issuance where used, monitors revocation outpoints, and supplies trusted-certifier policy; Bend validates shapes and selective-revelation responses but does not issue or trust certificates.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0100-R011
- Requirement: Foundational Â§10 (BRC-29): payment internalization MUST derive P2PKH keys via BKDS from derivationPrefix/Suffix + sender identity key, check scripts match and process UTXOs (including basket insertion with custom instructions for non-P2PKH outputs), and MUST always employ BRC-67 SPV whether the payment credits the wallet balance, inserts into baskets, or both.
- Host responsibilities: Host supplies trusted chain view/anchors and headers (Spv.ChainView/PackagePolicy); Bend verifies SPV/script/package rules against that view and fails closed on untrusted anchors, but anchor trustworthiness is a host responsibility.; Host wallet supplies/persists the everyday master (identity) key and any privileged secondary key; Bend receives keys as explicit inputs and never generates or stores them implicitly.; Host persists WalletState bytes atomically (CAS/outbox) after a successful pure transition and replays outbox/broadcast work after restart; Bend returns next state only on success.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0100-R012
- Requirement: Foundational Â§11 (BRC-69/BRC-72, with BRC-94/BRC-97): wallets MUST support both BKDS key-linkage revelation methods (counterparty root ECDH secret; specific child-key offset) and MUST protect linkage data in transit with BRC-2 AES-256-GCM encryption to the verifier, with BRC-97 proof-type extensibility for specific revelation.
- Host responsibilities: Host wallet must compute linkage secrets from its keys, encrypt linkage+proof to the named verifier (BRC-72), and supply proofType; Bend validates shapes and denies the payment namespace.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0100-R013
- Requirement: Interface Structure: the wallet interface MUST comprise the method groups defined here â€” transaction operations (createAction incl. batching/noSend/sendWith/change-remix shapes where implementers MUST NOT assume explicit inputs/outputs, signAction, abortAction, internalizeAction, listActions/listOutputs, relinquishOutput), public-key/linkage, cryptography, certificate, chain-data and authentication methods â€” with createAction inputDescription required for every explicit input, inputBEEF supplying SPV context, and outputs without a basket untracked by listOutputs.
- Host responsibilities: Host authenticates the originator (transport/web origin or desktop approval) and supplies the permission decision bound to that origin; Bend validates FQDN shape and enforces scope/origin binding given that decision, but cannot authenticate the caller itself.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0100-R015
- Requirement: Data types (numeric/boolean): BooleanDefaultFalse/True default correctly when omitted; Byte is 0..255; PositiveIntegerOrZero â‰¤2^32-1, PositiveInteger â‰¥1 â‰¤2^32-1, PositiveIntegerMax10 1..10, PositiveIntegerDefault10Max10000 defaults to 10 and â‰¤10000; SatoshiValue is 1..2.1Ã—10^15; PositiveInteger64OrZero is a finite nonnegative summary whose binary encoding must be <2^64; runtime validation is required where TypeScript cannot enforce ranges.
- Host responsibilities: Hosts must not pass JS Numbers that have already rounded beyond safe-integer range into amount fields; Bend U64 inputs avoid this by construction.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0100-R017
- Requirement: Error handling: errors MUST be communicated as a uniform structure {status:'error', code (short machine-readable string), description (human-readable), context? (optional)} and transports/APIs MUST preserve these elements when raising errors.
- Host responsibilities: Transport/host wrappers must map internal error taxonomies onto the uniform {status,code,description,context?} shape without dropping description.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0100-R018
- Requirement: Validation: wallets MUST apply all specified validation to every method (e.g. createAction description present; batching shapes without explicit inputs/outputs permitted; inputDescription required per input; inputBEEF must correspond to inputs; labels/tags/basket names trimmed+lowercased in interoperable SDK validation before length checks; conflicting parameters such as invalid noSendChange usage rejected) and SHOULD return structured errors (ERR_MISSING_PARAMETER / ERR_INVALID_PARAMETER_VALUE / ERR_CONFLICTING_PARAMETERS exemplars; implementations may use their own code names if description is clear).
- Host responsibilities: Hosts must run Bend validation (or an equivalent) before any key/state use; validation failure must be side-effect free.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0100-R019
- Requirement: Usage: privileged mode (secondary, more secure keys) SHOULD only be invoked when necessary and requires proper justification (privilegedReason); key/transaction/certificate operations MUST incorporate the request originator so the wallet can authenticate it and seek user permission where necessary.
- Host responsibilities: Host authenticates the originator (transport/web origin or desktop approval) and supplies the permission decision bound to that origin; Bend validates FQDN shape and enforces scope/origin binding given that decision, but cannot authenticate the caller itself.; Host wallet supplies/persists the everyday master (identity) key and any privileged secondary key; Bend receives keys as explicit inputs and never generates or stores them implicitly.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0100-R020
- Requirement: Namespace restrictions: protocol IDs MUST be â‰¥5 and generally â‰¤400 chars (â‰¤430 only for specific-linkage encapsulation), lowercase letters/digits/spaces only, no consecutive spaces, MUST NOT end with ' protocol' or start with 'p '; key IDs MUST be 1..800 bytes; basket names MUST be â‰¥5 chars, lowercase letters/digits/spaces only, no consecutive spaces, MUST NOT end with ' basket', start with 'admin', equal 'default', or start with 'p ' (prose max 400; the BasketStringUnder300Characters type caps at 300).
- Host responsibilities: Hosts must apply the same namespace predicates before storage/derivation; internal host baskets (e.g. 'default','change') must stay on host-only paths.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0100-R021
- Requirement: createAction (call 1): args MUST include description (5..2000) with optional inputBEEF, inputs[] {outpoint, unlockingScript?/unlockingScriptLength?(PositiveInteger), inputDescription (5..2000), sequenceNumber?}, outputs[] {lockingScript, satoshis (SatoshiValue), outputDescription, basket?, customInstructions?, tags?}, lockTime?, version?, labels?, options {signAndProcess?=true, acceptDelayedBroadcast?=true, trustSelf?='known' with knownTxids?, returnTXIDOnly?=false, noSend?=false, noSendChange? (only with noSend), sendWith?, randomizeOutputs?=true} and optional originator; result MUST be exactly one of completed {txid?, tx? (AtomicBEEF), noSendChange?, sendWithResults?} or deferred {signableTransaction:{tx, reference}} per signing mode, and a successful result MUST NOT omit both txid and signableTransaction or combine a completed TXID with a signable payload.
- Host responsibilities: Host supplies trusted chain view/anchors and headers (Spv.ChainView/PackagePolicy); Bend verifies SPV/script/package rules against that view and fails closed on untrusted anchors, but anchor trustworthiness is a host responsibility.; Host persists WalletState bytes atomically (CAS/outbox) after a successful pure transition and replays outbox/broadcast work after restart; Bend returns next state only on success.; Host supplies fresh entropy (IVs, key IDs, references) via its adapter; Bend requires exact 32-byte IV for encrypt and does not source randomness.; Host builds or binds the draft transaction to the exact requested inputs/outputs/labels/baskets and presents it for user review before signing/broadcast; low-level consumer ops trust the host-built draftTx.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0100-R022
- Requirement: signAction (call 2): args MUST supply spends (input-index â†’ {unlockingScript, sequenceNumber?}) and the Base64 reference returned by createAction, with options {acceptDelayedBroadcast?=true, returnTXIDOnly?=false, noSend?=false, sendWith?}; result is {txid?, tx? (AtomicBEEF), sendWithResults?} for the previously created draft only.
- Host responsibilities: Host supplies trusted chain view/anchors and headers (Spv.ChainView/PackagePolicy); Bend verifies SPV/script/package rules against that view and fails closed on untrusted anchors, but anchor trustworthiness is a host responsibility.; Host persists WalletState bytes atomically (CAS/outbox) after a successful pure transition and replays outbox/broadcast work after restart; Bend returns next state only on success.; Host supplies unlocking scripts for caller inputs and performs/networks broadcast (or delayed broadcast) after Bend returns the signed tx + outbox events.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0100-R023
- Requirement: abortAction (call 3): args MUST supply the Base64 reference of a pending, unfinalized action; result is {aborted:true}; aborting releases the draft's reservations and a later sign with the same reference MUST fail.
- Host responsibilities: Host persists WalletState bytes atomically (CAS/outbox) after a successful pure transition and replays outbox/broadcast work after restart; Bend returns next state only on success.; Host authenticates the originator (transport/web origin or desktop approval) and supplies the permission decision bound to that origin; Bend validates FQDN shape and enforces scope/origin binding given that decision, but cannot authenticate the caller itself.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0100-R024
- Requirement: listActions (call 4): args MUST supply labels (filter) with labelQueryMode 'any'|'all' (default any), include* flags (default false), limit (default 10, max 10000), offset (default 0) and seekPermission (default true); result MUST report totalActions and actions with txid, satoshis, status enum (completed/unprocessed/sending/unproven/unsigned/nosend/nonfinal/failed), isOutgoing, description, version, lockTime and only the requested optional labels/inputs/outputs (with nested source/output script inclusions).
- Host responsibilities: Host supplies faithful action-history rows joined from one consistent snapshot; Bend/JS must not disclose labels/inputs the caller is not permitted to see (seekPermission/approval re-checks).
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0100-R025
- Requirement: internalizeAction (call 5): args MUST supply tx (AtomicBEEF), outputs[] {outputIndex, protocol 'wallet payment'|'basket insertion', paymentRemittance {derivationPrefix, derivationSuffix, senderIdentityKey} for payments or insertionRemittance {basket, customInstructions?, tags?} for insertions}, description (5..2000), labels? and seekPermission? (default true); customInstructions over 1000 UTF-8 bytes MUST be rejected (absent a scoped module exception); result is {accepted:true}.
- Host responsibilities: Host supplies trusted chain view/anchors and headers (Spv.ChainView/PackagePolicy); Bend verifies SPV/script/package rules against that view and fails closed on untrusted anchors, but anchor trustworthiness is a host responsibility.; Host wallet supplies/persists the everyday master (identity) key and any privileged secondary key; Bend receives keys as explicit inputs and never generates or stores them implicitly.; Host persists WalletState bytes atomically (CAS/outbox) after a successful pure transition and replays outbox/broadcast work after restart; Bend returns next state only on success.; Host authenticates the originator (transport/web origin or desktop approval) and supplies the permission decision bound to that origin; Bend validates FQDN shape and enforces scope/origin binding given that decision, but cannot authenticate the caller itself.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0100-R026
- Requirement: listOutputs (call 6): args MUST supply basket with tags?/tagQueryMode ('any' default|'all'), include ('locking scripts'|'entire transactions'), includeCustomInstructions/includeTags/includeLabels (default false), limit (default 10, max 10000), offset (â‰¥0 oldest-first; negative newest-first with -1 = newest), seekPermission (default true); result MUST report totalOutputs (for BRC-112 'balance <target>' queries: the numeric balance with outputs empty and BEEF absent), spendable=true for ordinary listings, and only the requested locking scripts/customInstructions/tags/labels or aggregated entire-transaction BEEF.
- Host responsibilities: Host persists WalletState bytes atomically (CAS/outbox) after a successful pure transition and replays outbox/broadcast work after restart; Bend returns next state only on success.; Host authenticates the originator (transport/web origin or desktop approval) and supplies the permission decision bound to that origin; Bend validates FQDN shape and enforces scope/origin binding given that decision, but cannot authenticate the caller itself.; Host supplies consistent tracked-output rows + transaction evidence for page BEEF; Bend validates the join (outpoint+amount) and refuses missing evidence.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0100-R027
- Requirement: relinquishOutput (call 7): args MUST supply basket and output (OutpointString); result is {relinquished:true} and removal MUST only untrack that output from that basket without spending it.
- Host responsibilities: Host persists WalletState bytes atomically (CAS/outbox) after a successful pure transition and replays outbox/broadcast work after restart; Bend returns next state only on success.; Host authenticates the originator (transport/web origin or desktop approval) and supplies the permission decision bound to that origin; Bend validates FQDN shape and enforces scope/origin binding given that decision, but cannot authenticate the caller itself.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0100-R028
- Requirement: getPublicKey (call 8): with identityKey=true the wallet MUST return the user's identity key overriding protocol/key/counterparty; otherwise protocolID ([0|1|2, protocol]) and keyID are required, counterparty (PubKeyHex|'self'|'anyone') and forSelf select the derivation target, privileged requires privilegedReason (5..50), and seekPermission defaults true; result is {publicKey: PubKeyHex}.
- Host responsibilities: Host wallet supplies/persists the everyday master (identity) key and any privileged secondary key; Bend receives keys as explicit inputs and never generates or stores them implicitly.; Host authenticates the originator (transport/web origin or desktop approval) and supplies the permission decision bound to that origin; Bend validates FQDN shape and enforces scope/origin binding given that decision, but cannot authenticate the caller itself.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0100-R029
- Requirement: revealCounterpartyKeyLinkage (call 9): args MUST supply counterparty and verifier PubKeyHex (privileged/privilegedReason optional); result MUST contain prover, verifier, counterparty, revelationTime (ISO8601), encryptedLinkage and encryptedLinkageProof (BRC-69 root-secret method, BRC-72-protected).
- Host responsibilities: Host would need to compute the root ECDH linkage secret and BRC-72-encrypt linkage+proof to the verifier (never exposing the raw secret); no such provider was found in the sampled wallet repos.
- Assumptions: (none)
- Verdict: VIOLATED

## BRC-0100-R030
- Requirement: revealSpecificKeyLinkage (call 10): args MUST supply counterparty, verifier, protocolID and keyID (privileged/privilegedReason optional); result MUST contain prover, verifier, counterparty, protocolID, keyID, encryptedLinkage, encryptedLinkageProof and proofType (Byte, BRC-97).
- Host responsibilities: Host wallet must derive the specific key offset, encrypt linkage+proof to the verifier (BRC-72), choose proofType (0 = no proof), and never reveal material for the BRC-29 payment namespace via apps.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0100-R031
- Requirement: encrypt (call 11): args MUST supply plaintext (Byte[]), protocolID, keyID (counterparty/privileged/privilegedReason/seekPermission as in R028); result is {ciphertext} = 32-byte IV || AES-256-GCM ciphertext+tag under the BRC-2 derived key.
- Host responsibilities: Host wallet supplies/persists the everyday master (identity) key and any privileged secondary key; Bend receives keys as explicit inputs and never generates or stores them implicitly.; Host supplies fresh entropy (IVs, key IDs, references) via its adapter; Bend requires exact 32-byte IV for encrypt and does not source randomness.; Host authenticates the originator (transport/web origin or desktop approval) and supplies the permission decision bound to that origin; Bend validates FQDN shape and enforces scope/origin binding given that decision, but cannot authenticate the caller itself.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0100-R032
- Requirement: decrypt (call 12): args MUST supply ciphertext (Byte[] incl. IV), protocolID, keyID (counterparty/privileged/privilegedReason/seekPermission as in R028); result is {plaintext} only on successful AES-GCM authentication.
- Host responsibilities: Host wallet supplies/persists the everyday master (identity) key and any privileged secondary key; Bend receives keys as explicit inputs and never generates or stores them implicitly.; Host authenticates the originator (transport/web origin or desktop approval) and supplies the permission decision bound to that origin; Bend validates FQDN shape and enforces scope/origin binding given that decision, but cannot authenticate the caller itself.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0100-R033
- Requirement: createHmac (call 13): args MUST supply data (Byte[]), protocolID, keyID (counterparty/privileged/privilegedReason/seekPermission as in R028); result is {hmac} (32 bytes) = HMAC-SHA256 over data with the BRC-2-derived key encoded as the minimal-length big-endian X-coordinate (omit leading zero octets; zero as one zero octet), per Foundational Â§TL;DR/BRC-56 note.
- Host responsibilities: Host wallet supplies/persists the everyday master (identity) key and any privileged secondary key; Bend receives keys as explicit inputs and never generates or stores them implicitly.; Host authenticates the originator (transport/web origin or desktop approval) and supplies the permission decision bound to that origin; Bend validates FQDN shape and enforces scope/origin binding given that decision, but cannot authenticate the caller itself.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0100-R034
- Requirement: verifyHmac (call 14): args MUST supply data and hmac (Byte[]), protocolID, keyID (counterparty/privileged/privilegedReason/seekPermission as in R028); result is {valid:true} only when the recomputed HMAC matches.
- Host responsibilities: Host wallet supplies/persists the everyday master (identity) key and any privileged secondary key; Bend receives keys as explicit inputs and never generates or stores them implicitly.; Host authenticates the originator (transport/web origin or desktop approval) and supplies the permission decision bound to that origin; Bend validates FQDN shape and enforces scope/origin binding given that decision, but cannot authenticate the caller itself.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0100-R035
- Requirement: createSignature (call 15): args MUST supply protocolID, keyID, exactly one of data or hashToDirectlySign (32-byte hash), with counterparty (default 'anyone' semantics per BRC-3), privileged/privilegedReason/seekPermission as in R028; result is {signature} as DER-encoded ECDSA, and the wallet MUST NOT sign with the raw identity key.
- Host responsibilities: Host wallet supplies/persists the everyday master (identity) key and any privileged secondary key; Bend receives keys as explicit inputs and never generates or stores them implicitly.; Host authenticates the originator (transport/web origin or desktop approval) and supplies the permission decision bound to that origin; Bend validates FQDN shape and enforces scope/origin binding given that decision, but cannot authenticate the caller itself.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0100-R036
- Requirement: verifySignature (call 16): args MUST supply signature (DER), protocolID, keyID, exactly one of data or hashToDirectlyVerify (32-byte), with counterparty/forSelf (whether the signature was created by this user), privileged/privilegedReason/seekPermission as in R028; result is {valid:true} only on successful ECDSA verification under the derived public key.
- Host responsibilities: Host wallet supplies/persists the everyday master (identity) key and any privileged secondary key; Bend receives keys as explicit inputs and never generates or stores them implicitly.; Host authenticates the originator (transport/web origin or desktop approval) and supplies the permission decision bound to that origin; Bend validates FQDN shape and enforces scope/origin binding given that decision, but cannot authenticate the caller itself.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0100-R037
- Requirement: acquireCertificate (call 17): args MUST supply type, certifier, acquisitionProtocol ('direct'|'issuance') and fields; 'direct' additionally requires serialNumber, revocationOutpoint, signature, keyringRevealer and keyringForSubject, while 'issuance' requires certifierUrl; result MUST return the full certificate record {type, subject, serialNumber, certifier, revocationOutpoint, signature, fields}.
- Host responsibilities: Host wallet performs the issuance exchange or direct verification (certifier ECDSA over BRC-52 preimage, keyringForSubject decryption, revocation outpoint sanity), stores the certificate+keyring, and supplies the response Bend validates.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0100-R038
- Requirement: listCertificates (call 18): args MUST supply certifiers[] and types[] filters with limit (default 10, max 10000), offset, privileged/privilegedReason; result MUST report totalCertificates and the matching certificate records owned by the user.
- Host responsibilities: Host wallet stores owned certificates keyed by subject==identity and applies certifier/type filters + pagination faithfully.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0100-R039
- Requirement: proveCertificate (call 19): args MUST supply the full certificate, fieldsToReveal[] and verifier PubKeyHex (privileged/privilegedReason optional); result MUST be {keyringForVerifier} containing revelation keys ONLY for the listed fields (selective revelation per BRC-52).
- Host responsibilities: Host wallet decrypts only the listed fields' keys from the master keyring and encrypts them to the verifier; unlisted field keys MUST NOT be included.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0100-R040
- Requirement: relinquishCertificate (call 20): args MUST supply type, certifier and serialNumber; result is {relinquished:true} and the certificate MUST be removed from the wallet regardless of revocation-outpoint spend status.
- Host responsibilities: Host wallet deletes the certificate record (and its keyring material) atomically with its store commit.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0100-R041
- Requirement: discoverByIdentityKey (call 21): args MUST supply identityKey (PubKeyHex) with limit (default 10, max 10000), offset and seekPermission â€” noting the discovery exception: omitted seekPermission defaults to FALSE (return error rather than prompt unless explicitly true); result MUST report totalCertificates and discovered certificates with certifierInfo (name/iconUrl/description/trust 1..10), publiclyRevealedKeyring and decryptedFields.
- Host responsibilities: Host wallet must query trusted certifiers (directory/issuance endpoints), verify certifier trust levels, assemble certifierInfo + decryptedFields only after permission, and honour the false-default seekPermission.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0100-R042
- Requirement: discoverByAttributes (call 22): args MUST supply attributes (fieldâ†’value map) with limit (default 10, max 10000), offset and seekPermission (omitted defaults to FALSE, as in R041); result is the same discovered-certificate shape as discoverByIdentityKey.
- Host responsibilities: Host wallet must perform attribute discovery only with explicit permission handling per the false-default rule and must not disclose attributes to untrusted certifiers.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0100-R043
- Requirement: Authentication methods (calls 23-24): isAuthenticated MUST report whether the user is authenticated (wallet set up/unlocked) as {authenticated:boolean}; waitForAuthentication MUST wait until authentication completes and then return {authenticated:true} (ABI call 24 returns no body on success).
- Host responsibilities: Host wallet owns setup/unlock state, approval queues and timeouts; it must never report authenticated:true before unlock/approval completes.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0100-R044
- Requirement: Chain data (calls 25-26): getHeight MUST return the current blockchain height {height: PositiveInteger}; getHeaderForHeight MUST return the 80-byte serialized header {header: HexString} for the requested height, or error if unavailable.
- Host responsibilities: Host supplies a verified canonical header store (PoW-checked); wallets must error rather than invent a header for unknown heights.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0100-R045
- Requirement: Network/version (calls 27-28): getNetwork MUST return {network:'mainnet'|'testnet'}; getVersion MUST return {version} matching VersionString7To30Characters ([vendor]-[major].[minor].[patch], 7..30 chars).
- Host responsibilities: Host wallet declares its true network and a version string in the required format; exposing the wrong network label is a host configuration error.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0100-R046
- Requirement: ABI framing: every Wallet Wire request MUST be [call code (1 byte)][originator length (1 byte)][originator UTF-8 FQDN][method parameters]; every response MUST start with an error-code byte (0 = success followed by serialized return values; 1..255 = error followed by the serialized error).
- Host responsibilities: Transports must deliver exact frame bytes; hosts must not re-frame/truncate originator or parameters.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0100-R048
- Requirement: ABI originator handling: the originator FQDN MUST be included in each message (1-byte length + UTF-8) so the wallet can identify the requesting application, apply permissions/access controls, and record audit logs.
- Host responsibilities: Host authenticates the originator (transport/web origin or desktop approval) and supplies the permission decision bound to that origin; Bend validates FQDN shape and enforces scope/origin binding given that decision, but cannot authenticate the caller itself.; Host/transport must authenticate the originator out-of-band (window/extension sender, HTTP Origin + approval, or local IPC peer) and must log originator+method+decision for audit.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0100-R052
- Requirement: ABI method calls 4-7 (listActions/internalizeAction/listOutputs/relinquishOutput): encodings MUST follow the tables including status codes 1..8, label/tag include-zero-length rules, signed listOutputs offset (negative = newest-first), and the listOutputs encodingExtension rules â€” legacy responses carry no spendable byte (decoder supplies true) and a wallet MUST reject a legacy response containing a non-spendable record; extension=1 requires a signed -1 acknowledgement after the error byte, per-output Int8 spendable, explicit acknowledgement by the caller, and no other/trailing extension values; BRC-112 balance uses canonical unsigned CompactSize â‰¤uint64 and values â‰¥2^64 MUST fail serialization without wrapping; ordinary listings retain spendable=true and no synthetic record may be presented as an outpoint.
- Host responsibilities: Hosts must select legacy vs ext1 explicitly per request and honour the ack contract; module inventory views (BRC-99/207) must define non-spendable semantics out-of-band.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0100-R054
- Requirement: ABI method calls 17-22 (acquireCertificate, listCertificates, proveCertificate, relinquishCertificate, discoverByIdentityKey, discoverByAttributes): encodings MUST follow the tables â€” direct vs issuance field sets selected by UInt8 acquisitionProtocol (1|2), certificate struct in BRC-52 field order with signature as remaining bytes in standalone blobs (length-prefixed only inside proveCertificate so following fields stay unambiguous), keyringRevealer sentinel 11='certifier', discovery responses carrying certifierInfo/publiclyRevealedKeyring/decryptedFields.
- Host responsibilities: Host wallets implement calls 17-22 execution (R037-R042 host duties); transports must preserve exact certificate binary field order.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0100-R056
- Requirement: Signable-draft persistence (cross-cutting, createAction result): a signableTransaction reference MUST remain usable by signAction/abortAction until signed or aborted â€” i.e. the wallet MUST durably retain the draft (transaction, sources, reservations, metadata) binding that reference across calls and restarts, and MUST commit state transitions atomically (successor state + events/outbox together, never before the pure transition succeeds).
- Host responsibilities: Host persists WalletState bytes atomically (CAS/outbox) after a successful pure transition and replays outbox/broadcast work after restart; Bend returns next state only on success.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0116-R001
- Requirement: Permissions are always scoped to an originator; granting permission to one originator does not imply permission for another; the wallet resolves originator identity from request context (Origin/Originator headers typically) when evaluating permission scope.
- Host responsibilities: Host/transport authenticates and normalizes the originator (extension sender binding, native approval files, or runtime approval policy) and supplies it bound to the call; Bend validates FQDN shape and enforces exact-byte scope binding given that string, but cannot authenticate a caller itself.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0116-R002
- Requirement: The wallet, browser and computer system are expected to coordinate and confirm authenticity of originators so as to prevent request forgery, via IPC/kernel/substrate-specific authentication or other means (deployment-dependent).
- Host responsibilities: Host/transport authenticates and normalizes the originator (extension sender binding, native approval files, or runtime approval policy) and supplies it bound to the call; Bend validates FQDN shape and enforces exact-byte scope binding given that string, but cannot authenticate a caller itself.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0116-R003
- Requirement: Each application SHOULD serve a W3C Web App Manifest at https://{domain}/manifest.json; it carries display metadata plus metanet.groupPermissions and metanet.counterpartyPermissions declarations used for grouped and PACT prompting; all metanet fields are optional and absent declarations fall back to individual runtime prompts.
- Host responsibilities: Host fetches/validates the manifest (HTTPS, origin-bound path), parses metanet/babbage, and supplies canonical grants/pact_set to Bend; Bend has no manifest parser or fetcher (ports typed Unavailable) and trusts supplied canonical state.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0116-R004
- Requirement: metanet.groupPermissions declares spendingAuthorization {amount, description}, protocolPermissions (Level 2 entries MUST include a specific counterparty; Level 1 entries MAY omit counterparty), basketAccess, and certificateAccess {type, verifierPublicKey, fields} following the BRC-73 GroupedPermissions interface.
- Host responsibilities: Host fetches/validates the manifest (HTTPS, origin-bound path), parses metanet/babbage, and supplies canonical grants/pact_set to Bend; Bend has no manifest parser or fetcher (ports typed Unavailable) and trusts supplied canonical state.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0116-R005
- Requirement: When encountering a permission-requiring operation the wallet MUST: (1) allow if a token already exists; else (2) fetch the manifest; (3) if not covered by groupPermissions trigger a one-off prompt; (4) filter out already-granted permissions via on-chain tokens; (5) present remaining permissions as one grouped prompt; (6) allow the triggering operation only if its specific permission is now satisfied, else trigger an individual prompt.
- Host responsibilities: Host fetches/validates the manifest (HTTPS, origin-bound path), parses metanet/babbage, and supplies canonical grants/pact_set to Bend; Bend has no manifest parser or fetcher (ports typed Unavailable) and trusts supplied canonical state.; Host owns prompt UI, user decision capture, and serialization of concurrent decisions; Bend returns PromptRequired decisions and never prompts itself.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0116-R006
- Requirement: The wallet MUST interpret metanet.counterpartyPermissions entries as Level 2 only; an entry MAY identify the protocol by non-empty protocolName or protocolID [2, name]; entries not resolving to a Level 2 declaration MUST be ignored; effective permission scope remains per-originator + per-counterparty with the concrete counterparty supplied at request time.
- Host responsibilities: Host fetches/validates the manifest (HTTPS, origin-bound path), parses metanet/babbage, and supplies canonical grants/pact_set to Bend; Bend has no manifest parser or fetcher (ports typed Unavailable) and trusts supplied canonical state.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0116-R008
- Requirement: Wallets MUST decide from canonical permission state (valid unspent unexpired on-chain tokens, explicit one-time ephemeral grants for the current request, explicitly approved bounded session grants per 7.4.1); token-lookup caches MUST NOT be authoritative, on disagreement on-chain state wins, and revocation/renewal/spend events MUST invalidate affected cache entries immediately.
- Host responsibilities: Host owns token store/cache coherence: Bend decides over supplied grants/events/ledger only and cannot observe cache divergence, token spends, or commit ordering.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0116-R009
- Requirement: Protocol scope is protocolID [securityLevel 1|2, protocolName] plus counterparty ('self'|'anyone'|compressed key; empty string invalid): Level 2 requires counterparty and is per-originator+per-counterparty, Level 0 needs no check, Level 1 applies across counterparties once granted for the originator; empty counterparty is invalid, Level 2 prompts MUST display the counterparty compressed key, Level 1 SHOULD present app-only scope and Level 2 SHOULD present app+counterparty scope.
- Host responsibilities: Host owns prompt UI, user decision capture, and serialization of concurrent decisions; Bend returns PromptRequired decisions and never prompts itself.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0116-R010
- Requirement: Protocol permission scope is binary (grant/deny, no amount); wallets MAY offer one-request or bounded session authorization without an on-chain token; wallets SHOULD issue protocol grants as non-expiring (expiry=0), and finite expiry SHOULD require explicit user/administrator intent.
- Host responsibilities: Host owns prompt UI, user decision capture, and serialization of concurrent decisions; Bend returns PromptRequired decisions and never prompts itself.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0116-R011
- Requirement: Action-label (resource) permissions carried via DPACP MUST be distinguished in prompts/lists/revocation from ordinary protocol use, showing exact label and apply-vs-list-vs-both scope (reading by label may include other apps' transactions); legacy [1,'action label <label>'] grants cover both operations and MUST NOT be reinterpreted narrower; narrower internal grants use 'admin label apply/list <label>' Level 1 DPACP identities that are not app-callable protocols; enforcement must be in the permission manager (prompt retitling alone insufficient), UI grouping must retain all distinct grant outpoints, and registry metadata never changes stored scope or adds wildcards.
- Host responsibilities: Host owns prompt UI, user decision capture, and serialization of concurrent decisions; Bend returns PromptRequired decisions and never prompts itself.; Host token store/UI must retain distinct grant outpoints per label/operation/originator/counterparty and present apply/list scope; Bend decides over supplied grants only.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0116-R012
- Requirement: Spending scope is {satoshis, optional lineItems[{satoshis, description}]} with outcomes one-time grant (current request only, no standing authorization), standing monthly authorization, or denial; prompts SHOULD itemize with separate network fee and total; wallets MUST treat descriptions as untrusted and compute/display authoritative amounts from structured numeric fields, never free-form text.
- Host responsibilities: Host owns prompt UI, user decision capture, and serialization of concurrent decisions; Bend returns PromptRequired decisions and never prompts itself.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0116-R013
- Requirement: Spending tokens have no time expiry (always 0); spending is tracked per calendar month and the wallet must compare the originator's cumulative current-month spend plus the new request against the authorized monthly limit.
- Host responsibilities: Host supplies the current calendar month's ledger (RequestPolicy comment, permissions.bend:1043-1045) and commits ledger+wallet state atomically; OriginatorSpend carries no month field, so rollover and concurrency serialization are host duties.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0116-R014
- Requirement: Basket permission is scoped by basket name, granted per basket (one basket's grant does not imply another's), covers insertion/listing/removal operations (distinct prompt policy per operation MAY be applied), and is binary with optional one-request/bounded-session authorization without an on-chain token.
- Host responsibilities: Host owns prompt UI, user decision capture, and serialization of concurrent decisions; Bend returns PromptRequired decisions and never prompts itself.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0116-R015
- Requirement: Certificate scope is cert type + verifier public key + fields for selective disclosure (DCAP subset semantics: requested fields MUST be subset of granted fields; certType and verifier MUST match exactly, no fuzzy matching), while acquisition/listing/relinquishment use protocol-level (DPACP) checks; note grouped-manifest inclusion (6.3) instead uses exact field-set equality.
- Host responsibilities: Host owns certificate presentation/proof flows and any grouped-manifest exact-set inclusion check (6.3); Bend engine scopes proveCertificate from decoded type/verifier/fields (policy_scope 5142-5144) but certificate acquisition/listing execute via host adapters.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0116-R016
- Requirement: PACT is a separate trust layer from group permissions, established per originator+counterparty pair for Level 2 interactions through an application; a PACT for one counterparty through one app does not carry to another app; an operation MAY require both a group permission and an established PACT.
- Host responsibilities: Host owns prompt UI, user decision capture, and serialization of concurrent decisions; Bend returns PromptRequired decisions and never prompts itself.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0116-R017
- Requirement: Routing is deterministic by request type and manifest declarations: Level 2 with counterpartyPermissions coverage -> PACT check/prompt; groupPermissions coverage -> filtered grouped prompt; Level 2 group entries sharing a counterparty MAY use a peer-grouped prompt; otherwise (uncovered or manifest unavailable) -> individual prompt. Reference strategy order: PACT -> peer-grouped -> grouped -> individual.
- Host responsibilities: Host fetches/validates the manifest (HTTPS, origin-bound path), parses metanet/babbage, and supplies canonical grants/pact_set to Bend; Bend has no manifest parser or fetcher (ports typed Unavailable) and trusts supplied canonical state.; Host owns prompt UI, user decision capture, and serialization of concurrent decisions; Bend returns PromptRequired decisions and never prompts itself.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0116-R018
- Requirement: Establishing a PACT triggers only when all hold: grouped prompting enabled, counterparty-trust prompting enabled, request is protocol (not basket/certificate/spending), not privileged, Level 2, counterparty is a specific 66-char hex key (not self/anyone), and no PACT exists yet for originator+counterparty; then fetch counterpartyPermissions, compute relevant set, check valid tokens, present only missing protocols, and on grant create on-chain tokens per approved protocol with consistent subsequent state.
- Host responsibilities: Host fetches/validates the manifest (HTTPS, origin-bound path), parses metanet/babbage, and supplies canonical grants/pact_set to Bend; Bend has no manifest parser or fetcher (ports typed Unavailable) and trusts supplied canonical state.; Host owns prompt UI, user decision capture, and serialization of concurrent decisions; Bend returns PromptRequired decisions and never prompts itself.; Host creates on-chain DPACP tokens per approved protocol and commits them before subsequent checks; Bend only evaluates supplied token state.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0116-R019
- Requirement: PACT exists only when every protocol in the relevant Level 2 set (from counterpartyPermissions for this originator+counterparty) has a valid unexpired token; check order: self/anyone -> always true; no counterpartyPermissions -> true (no PACT needed); otherwise all-set-valid against canonical state -> true, else false.
- Host responsibilities: Host computes the relevant set from the manifest (Bend receives pact_set as input); 'no counterpartyPermissions -> true' is realized as empty-set pact_complete=true only if the host faithfully omits the set.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0116-R020
- Requirement: If multiple requests simultaneously require establishing a PACT for the same originator+counterparty pair, wallets MUST apply one consistent permission decision to all affected requests.
- Host responsibilities: Host must serialize/deduplicate concurrent permission flows (grouped §6.3 and PACT) so one decision is observed by all affected requests; Bend provides per-call atomicity only.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0116-R021
- Requirement: Whitelist bypass (where supported) MUST scope each entry to explicit counterparty key + protocol, MUST NOT treat 'self' or 'anyone' as whitelist targets, and SHOULD be limited to pre-vetted infrastructure counterparties (cf. 9.2: MUST NOT be user-extensible without explicit configuration).
- Host responsibilities: Host owns whitelist contents/policy (pre-vetted infrastructure only, explicit config for extensions); no whitelist found in sampled live wallets, so the mechanism is currently Bend-evaluator-only.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0116-R022
- Requirement: Wallets MAY expose user trust settings for registry/certifier selection (model defined by BRC-68, out of scope here); optional registry descriptions (BRC-184) never constitute a permission grant or certificate-issuer endorsement and do not change the permission lifecycle.
- Host responsibilities: Hosts implement trust settings/UI and certifier selection (BRC-68); registry descriptions must never be converted into grants by host code.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0116-R023
- Requirement: Wallets MUST enforce checks before executing protected operations at runtime: normalize originator, allow admin originator, deny non-admin access to admin/p-prefixed reserved namespaces, MAY allow via category policy/whitelist, otherwise decide from canonical state (valid token allows, expired triggers renewal, missing requires explicit user decision via PACT/grouped/individual flows), and denial MUST fail with ERR_PERMISSION_DENIED.
- Host responsibilities: Host/transport authenticates and normalizes the originator (extension sender binding, native approval files, or runtime approval policy) and supplies it bound to the call; Bend validates FQDN shape and enforces exact-byte scope binding given that string, but cannot authenticate a caller itself.; Host supplies authenticated+normalized origin and outer decision (incl. admin determination) in the engine path; Bend standalone evaluator implements admin bypass (decide_admin, protocols/permissions.bend:545-555) but wallet evaluator delegates admin to the host outer decision.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0116-R024
- Requirement: Grouped prompt fires only when grouped prompting is enabled, manifest with groupPermissions is available, the request is included (protocol exact protocolID + exact L2 counterparty / L1 by protocolID, empty counterparty invalid, privileged never included; basket exact name; certificate certType+verifier+fields exact-set equality, privileged never included; spending matches any declared spendingAuthorization regardless of amount), and at least one declared permission is ungranted; otherwise a non-grouped path MUST be used.
- Host responsibilities: Host fetches/validates the manifest (HTTPS, origin-bound path), parses metanet/babbage, and supplies canonical grants/pact_set to Bend; Bend has no manifest parser or fetcher (ports typed Unavailable) and trusts supplied canonical state.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0116-R025
- Requirement: A grouped request bundles protocol/basket/certificate permissions plus at most one spending authorization; users may selectively approve items; the triggering operation MUST be allowed only if its specific required permission was approved; grouped prompting MUST be deterministic under concurrency (a request arriving during an active grouped flow for the same originator observes that flow's final decision before any additional prompt).
- Host responsibilities: Host owns prompt UI, user decision capture, and serialization of concurrent decisions; Bend returns PromptRequired decisions and never prompts itself.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0116-R026
- Requirement: Peer-grouped flow fires only when grouped prompting is enabled, the request is a Level 2 protocol permission, the manifest has matching Level 2 entries for the same counterparty, and at least one is ungranted; the prompt contains only Level 2 protocols for that single counterparty (no basket/certificate/spending items), otherwise another applicable path is used.
- Host responsibilities: Host fetches/validates the manifest (HTTPS, origin-bound path), parses metanet/babbage, and supplies canonical grants/pact_set to Bend; Bend has no manifest parser or fetcher (ports typed Unavailable) and trusts supplied canonical state.; Host owns prompt UI, user decision capture, and serialization of concurrent decisions; Bend returns PromptRequired decisions and never prompts itself.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0116-R027
- Requirement: Wallet policy controls MAY enable/disable prompting per operation category but MUST NOT broaden permission scope, bypass explicit denial handling, or weaken user-driven consent guarantees.
- Host responsibilities: Hosts defining category policy must prove it cannot widen scope or override explicit denials; the standalone seeking_disabled grant should not be wired into a production path without reordering PactDeny/reserved precedence.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0116-R028
- Requirement: Where persistency is used, tokens are encrypted PushDrop outputs in dedicated admin baskets (admin protocol-permission/basket-access/certificate-access/spending-authorization) with all fields encrypted (observer cannot learn scope/expiry/originator); field schemas are DPACP 6 [originator, expiry, privileged, securityLevel, protocolName, counterparty], DBAP 3 [originator, expiry, basketName], DCAP 6 [originator, expiry, privileged, certType, fields(JSON), verifier], DSAP 2 [originator, authorizedAmount] with no expiry field; DPACP tokens MUST NOT be created for Level 0.
- Host responsibilities: Hosts implementing persistence must encrypt all token fields owner-only, use the named admin baskets, and honour field schemas (incl. privileged flag absent from Bend's in-memory model).
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0116-R029
- Requirement: expiry=0 never expires; expiry>0 is compared to current UNIX seconds (expired iff expiry < now) and triggers renewal rather than a new request; wallets SHOULD default expiry=0 with finite expiry only as explicit opt-in; DSAP tokens always have expiry 0 (calendar-month enforcement instead).
- Host responsibilities: Host supplies trusted 'now' and owns renewal prompting/token replacement; default-zero policy is host minting behaviour.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0116-R030
- Requirement: On approval the wallet applies the approved scope, creates/renews the on-chain token unless ephemeral, and subsequent checks MUST reflect new state; variants are individual, grouped-subset, and PACT (tokens per approved Level 2 protocol); ephemeral:true grants create no token and authorize only the current request with no persistent record.
- Host responsibilities: Host owns prompt UI, user decision capture, and serialization of concurrent decisions; Bend returns PromptRequired decisions and never prompts itself.; Host mints/renews tokens atomically with wallet state and supplies fresh ephemeral events per call; Bend cannot observe minting or enforce event single-use (no consumed-nonce state in RequestPolicy).
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0116-R031
- Requirement: If offered, Allow once / Allow for this wallet session / Remember MUST be distinct choices disclosing actual scope, expiry, revocation control and token fees; session grants MUST be explicitly approved, originator-scoped, separate from token caches, preserve level/counterparty/key-root/basket/certificate-field scopes, enforce finite disclosed lifetime + bounded storage, invalidate on lock/logout/profile-network replacement/revocation (session cannot outlive trusted wallet lifecycle), cap at reference 30 min/1,024 entries (non-spending non-privileged), never mint tokens or silently fall back to paid persistence, and disclose whether the triggering operation was already allowed if saving fails.
- Host responsibilities: Wallets offering session grants must implement the full lifecycle (lifetime/storage caps, lock/logout invalidation, disclosure) in host code; Bend currently offers no session state to audit.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0116-R032
- Requirement: Denial rejects the triggering operation with ERR_PERMISSION_DENIED, enforced deterministically with no silent fallback or degradation; applications SHOULD treat denial as an expected state.
- Host responsibilities: Host owns prompt UI, user decision capture, and serialization of concurrent decisions; Bend returns PromptRequired decisions and never prompts itself.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0116-R033
- Requirement: Permissions MUST be revocable at any time via wallet UI; revocation MUST spend the on-chain token with no replacement (leaving nothing in the admin basket), supporting individual, batch, and full-originator (optionally type-filtered) revocation; revoked permissions MUST be enforced immediately and the next triggering operation re-prompts.
- Host responsibilities: Host owns revocation UI, token-spend transaction (no replacement output), basket cleanup and immediate state propagation to Bend inputs; Bend models revocation as a boolean on supplied grants.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0116-R034
- Requirement: On finding an expired token the wallet MUST run renewal (not a fresh request): treat as renewal of previously granted scope; on grant invalidate the expired token and create a replacement with updated validity; on denial reject the operation.
- Host responsibilities: Host owns prompt UI, user decision capture, and serialization of concurrent decisions; Bend returns PromptRequired decisions and never prompts itself.; Host distinguishes renewal from fresh prompts, invalidates expired tokens and mints replacements atomically.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0116-R035
- Requirement: Caches MAY optimize but are never authoritative; every allow/deny MUST be equivalent to canonical-state evaluation (3.4); wallets SHOULD avoid duplicate prompts for concurrent same-scope requests with a strategy preserving scope correctness and decision consistency.
- Host responsibilities: Hosts own any caching/dedup layer and must prove equivalence to canonical evaluation plus single-decision concurrency (cf. R020/R025).
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0116-R036
- Requirement: Applications MUST NOT declare Level 1 protocols in counterpartyPermissions (silently dropped) nor include misleading/inconsistent numeric claims in permission descriptions; applications SHOULD serve valid W3C manifests with name/short_name/icons and declare group+counterparty permissions; wallets SHOULD display manifest name in prompts/dashboard with domain fallback.
- Host responsibilities: Host fetches/validates the manifest (HTTPS, origin-bound path), parses metanet/babbage, and supplies canonical grants/pact_set to Bend; Bend has no manifest parser or fetcher (ports typed Unavailable) and trusts supplied canonical state.; Host owns prompt UI, user decision capture, and serialization of concurrent decisions; Bend returns PromptRequired decisions and never prompts itself.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0116-R037
- Requirement: Wallets SHOULD scan manifest-sourced permission descriptions for malicious/deceptive/inconsistent wording, at minimum detecting satoshi amounts in text that conflict with structured requested/authorized numeric values, and SHOULD clearly warn users before approval when suspicious wording is detected.
- Host responsibilities: Host owns prompt UI, user decision capture, and serialization of concurrent decisions; Bend returns PromptRequired decisions and never prompts itself.; Host fetches/validates the manifest (HTTPS, origin-bound path), parses metanet/babbage, and supplies canonical grants/pact_set to Bend; Bend has no manifest parser or fetcher (ports typed Unavailable) and trusts supplied canonical state.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0116-R038
- Requirement: Permissions MUST never be implicitly granted and all decisions MUST be user-driven; revoked permissions enforced immediately; permission data isolated per originator; manifest fetches HTTPS-only (localhost excepted) and restricted to the origin's manifest.json; whitelists not user-extensible without explicit config; trusted-certifier keys match compressed-key regex; token fields encrypted owner-only; admin/p-prefixed protocol/basket/label names reserved from non-admin originators; 'default' basket reserved; PACT counterparties validated as 66-char hex compressed keys.
- Host responsibilities: WalletRuntime hosts must always pass an approval policy (recipes do via createApprovalPolicy); the constructor default should fail closed (deny) instead of authorize - recorded as the required fix, no code changed in this audit.
- Assumptions: (none)
- Verdict: VIOLATED

## BRC-0116-R039
- Requirement: Informative reference behaviour: WalletPermissionsManager wraps the BRC-100 interface intercepting every method call, manages tokens via createAction/signAction (optionally encrypting metadata), and supports P-modules (onRequest transforms/throws before the wallet, onResponse after; registration via permissionModules keyed by scheme, unregistered p-schemes throw; p <moduleId> <payload> routing for baskets/protocols/labels with forward onRequest and reverse onResponse chaining; P-paths do not acquire ordinary token authorization by dispatch alone).
- Host responsibilities: Hosts implementing P-modules must honour registration/chaining/bypass semantics; ordinary token authorization must not be conflated with module dispatch.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0116-R040
- Requirement: Wallets MUST support both metanet (preferred) and legacy babbage manifest namespaces during transition: check metanet first, fall back to babbage treated as metanet without schemaVersion, and log a deprecation warning; the namespace is deprecated, wallets SHOULD keep supporting it until a future removal, and applications SHOULD migrate (rename namespace, add schemaVersion 1, W3C fields, metanet.trust).
- Host responsibilities: Host fetches/validates the manifest (HTTPS, origin-bound path), parses metanet/babbage, and supplies canonical grants/pact_set to Bend; Bend has no manifest parser or fetcher (ports typed Unavailable) and trusts supplied canonical state.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0119-R003
- Requirement: Optional trailing block hash: after all levels, exactly 32 remaining bytes are the block hash (SHA256d of the containing block) and 0 remaining bytes mean no block hash; the self-delimiting encoding makes the level end position exact for a single STUMP.
- Host responsibilities: Slice concatenated streams before single-STUMP parses (R009); validate trailer value against trusted block hash when relied upon (R011).
- Assumptions: Input buffer contains exactly one STUMP for this classification.
- Verdict: SATISFIED

## BRC-0119-R004
- Requirement: Tree height calculation: pad n leaves to the next power of two; treeHeight = log2(nextPowerOfTwo(n)) (2 leaves -> 1, 3-4 -> 2, 5-8 -> 3, 10 -> 4); the root at level treeHeight is never encoded.
- Host responsibilities: Compute treeHeight from the subtree leaf count when building; handle the single-leaf subtree case outside this parser profile if it occurs.
- Assumptions: Subtrees encoded for Bend consumers have at least 2 leaves (height >= 1), matching all worked examples.
- Verdict: PARTIALLY_SATISFIED

## BRC-0119-R005
- Requirement: Duplicate handling: padding positions beyond the real transaction count in a non-power-of-two subtree are encoded flags 0x01 with no hash following; a verifier encountering 0x01 duplicates the current working hash instead of reading a sibling.
- Host responsibilities: Builders must emit 0x01 exactly for beyond-count siblings; verifiers must fold via the checked reducer.
- Assumptions: Padding follows the BRC-74 duplicate convention (right padding child duplicates left).
- Verdict: PARTIALLY_SATISFIED

## BRC-0119-R006
- Requirement: Building a STUMP: pad leaves to next power of two and build the SHA256d tree; per level include registered txids with flags 0x02 at level 0, each tracked index's sibling (index XOR 1) with flags 0x01 if beyond the real count else 0x00 (0x02 if also a registered txid at level 0), advance index = index/2, and sort leaves by offset.
- Host responsibilities: Implement the building algorithm (padding, sibling selection, flag assignment, offset sort) in the producing service; Bend can parse/serialize/compose the result.
- Assumptions: Producers are host/processor-side (e.g. subtree services) under this profile.
- Verdict: PARTIALLY_SATISFIED

## BRC-0119-R007
- Requirement: Verifying a STUMP: for each registered level-0 txid walk all levels, taking sibling at offset XOR 1 (duplicating working hash on flags 0x01), hashing sha256d in offset-parity order, shifting offset /= 2 per level, until the final workingHash equals the known subtree merkle root.
- Host responsibilities: Wrap STUMP levels into the reducer (or compose per R011) and compare against the known subtree root; source the root from a trusted subtree announcement.
- Assumptions: Caller knows the expected subtree root and registered txids.
- Verdict: PARTIALLY_SATISFIED

## BRC-0119-R008
- Requirement: Merging STUMPs from the same subtree: verify equal treeHeight (and blockHash when present), collect all leaves per level, deduplicate by offset preferring TxID=true leaves (flags 0x02), and sort merged leaves by offset.
- Host responsibilities: Check treeHeight/blockHash equality and 0x02-preference deduplication when merging for STUMP-specific flows, or avoid merging outside Bend.
- Assumptions: Merged STUMPs describe the same subtree (same treeHeight and, when present, same block hash).
- Verdict: PARTIALLY_SATISFIED

## BRC-0119-R009
- Requirement: STUMPs are self-delimiting: multiple encoded STUMPs can be concatenated into one byte stream and a receiver can parse them sequentially by reading each header and levels in order.
- Host responsibilities: Slice concatenated STUMP streams (each unit: 1B height + levels + optional 32B trailer) before calling the single parser.
- Assumptions: Receiver knows stream boundaries or implements its own sequential walk.
- Verdict: PARTIALLY_SATISFIED

## BRC-0119-R010
- Requirement: Callback delivery: STUMPs are delivered in a JSON payload ({txids, status, stumpData base64, blockHash}) where stumpData concatenates multiple STUMPs before base64, and the payload blockHash provides block context whether or not the STUMP carries a trailer (the trailer duplicates it when known at construction).
- Host responsibilities: Build/parse the JSON callback payload, base64-decode stumpData, slice concatenated STUMPs (R009), and cross-check payload blockHash against any STUMP trailer and the trusted header (R011).
- Assumptions: Callbacks originate from subtree processors (host services), not from Bend library code.
- Verdict: PARTIALLY_SATISFIED

## BRC-0119-R011
- Requirement: Composing a full BUMP: verify the STUMP against the known subtree root, obtain the subtree-root-to-block-root path, and concatenate levels adjusting offsets for the subtree's slot in the block, yielding a standard BRC-74 BUMP for full SPV verification; a carried block-hash trailer is the SHA256d hash of the containing block.
- Host responsibilities: Verify STUMP against subtree root and block path against block structure before trusting composition output (R007).; If the trailer is relied upon, explicitly compare BlockTrailer (and any callback payload blockHash) with the trusted block hash; Bend compose does not.; Reduce the composed BUMP via BumpValidate + anchored SPV; never treat compose success as inclusion.
- Assumptions: Caller supplies a correct block-level path for the subtree root and its slot index jj; final trust comes from reducing the composed BUMP against a trusted header.
- Verdict: PARTIALLY_SATISFIED

## BRC-0140-R001
- Requirement: A secp256k1 private key is split into m shares such that any n of them (2 <= n <= m) reconstruct the original key, while any fewer than n shares reveal nothing about it.
- Host responsibilities: Supply fresh CSPRNG material for every split; Bend cannot verify host randomness quality.; Treat share strings as spending authority equivalent to key fragments.
- Assumptions: Host supplies a valid scalar secret in [1,n-1] and fresh CSPRNG seed/blocks (see R004).
- Verdict: PARTIALLY_SATISFIED

## BRC-0140-R002
- Requirement: All share arithmetic is in Fp for the secp256k1 field prime p (not the group order n); the secret k is the big-endian private-key integer with f(0)=k, and every valid scalar in [1,n-1] is a valid Fp element.
- Host responsibilities: Supply the secret as exactly 32 big-endian bytes in [1,n-1].
- Assumptions: The shared secret is a 32-byte secp256k1 scalar, as in the TS PrivateKey subject of the pinned text.
- Verdict: SATISFIED

## BRC-0140-R003
- Requirement: For threshold n the dealer defines a degree-(n-1) polynomial over Fp from n points (0,k) plus n-1 fresh random points (xi,yi) with each coordinate a fresh 32-byte random value reduced mod p, evaluates shares by Lagrange interpolation through those points, and performs all operations mod p.
- Host responsibilities: Draw each defining-point coordinate block freshly from a CSPRNG; never reuse blocks across splits.
- Assumptions: Host tape supplies exactly 2*(n-1) defining blocks then one block per coordinate attempt, in order (recovery.bend lines 931-932 comment).
- Verdict: SATISFIED

## BRC-0140-R004
- Requirement: Share x-coordinates MUST be distinct and non-zero, generated from a single 64-byte CSPRNG master seed via x=HMAC-SHA512(seed,[i,attempt,r0..r31]) mod p with fresh per-attempt randomness, retrying on zero/duplicate and aborting if unresolved within 5 attempts.
- Host responsibilities: Draw the 64-byte seed and every per-attempt 32-byte block freshly from a CSPRNG for each split; never reuse a tape.
- Assumptions: Index i fits in one byte because m <= 256 is enforced (see R010); attempt stays below 5.
- Verdict: PARTIALLY_SATISFIED

## BRC-0140-R005
- Requirement: Each share carries the same 8-hex-character integrity tag equal to the first 4 bytes of HASH160 of the compressed public key; the tag is a non-secret checksum and MUST NOT be relied upon to prove key ownership.
- Host responsibilities: Never present the 4-byte tag as authentication or ownership proof in UI/API text.; Supply only scalar-valid keys so the public image defining the tag exists.
- Assumptions: Compressed SEC encoding is the reference encoding used by HASH160 in the pinned text.
- Verdict: PARTIALLY_SATISFIED

## BRC-0140-R006
- Requirement: A share serializes as <x>.<y>.<threshold>.<integrity> with x and y Base58 of the big-endian field-element byte array (no checksum), threshold a base-10 integer, and integrity the 8-character hex tag, matching the published (3,5) examples.
- Host responsibilities: Preserve share strings byte-exactly when storing/transcribing them; any edit is caught as non-canonical or WrongIntegrity, not silently repaired.
- Assumptions: Canonical minimal integer Base58 (reference behaviour) is the intended reading of the pinned encoding table.
- Verdict: SATISFIED

## BRC-0140-R007
- Requirement: A parser MUST reject any share that does not split into exactly four fields, and MUST reject a set of shares whose threshold fields or integrity fields are not all equal.
- Host responsibilities: Present shares from one split as one set; mixed sets must surface as errors to the user, never partial recovery.
- Assumptions: Threshold text has no leading zeros and is >= 2 (share_check/threshold_ok_text lines 200-209, 325-328).
- Verdict: SATISFIED

## BRC-0140-R008
- Requirement: Reconstruction MUST verify |S| >= n (fewer shares fail), verify no two used shares share an x-coordinate, interpolate the first n distinct points at x=0 mod p, and permit additional shares beyond n.
- Host responsibilities: Present at least n distinct shares from one split; do not pad a short set with duplicates or surplus garbage.
- Assumptions: Share order determines which n are 'first' after Bend reverses its cons-accumulated list back to input order.
- Verdict: PARTIALLY_SATISFIED

## BRC-0140-R009
- Requirement: After interpolation the implementation MUST derive the public key from the reconstructed k, compare its integrity tag with the shares' tag, abort with an integrity-mismatch error if they differ, and otherwise return k.
- Host responsibilities: Treat WrongIntegrity as a hard abort; never fall back to the interpolated candidate key.
- Assumptions: The reconstructed field element is serialized fixed-width 32-byte BE before scalar validation.
- Verdict: SATISFIED

## BRC-0140-R010
- Requirement: Threshold n and totalShares m MUST be integers with n >= 2, m >= 2, and n <= m; threshold 1 is disallowed because a single share would equal the key.
- Host responsibilities: Request only parameter pairs inside the local profile (2 <= n <= m <= 256) until a wider profile is specified.
- Assumptions: Parameters arrive as Bend Nat/U32 values or canonical decimal text, both integral by construction.
- Verdict: PARTIALLY_SATISFIED

## BRC-0140-R011
- Requirement: Fewer than n shares reveal no information about k because the remaining polynomial coefficients are uniformly random over Fp; the dealer sees the whole key, recovery reassembles it in one place, and shares SHOULD be stored with key-like care in independent locations.
- Host responsibilities: Store shares independently with key-fragment care; protect the dealer/recovery moment when the key is whole.; Use a CSPRNG tape; understand the scheme is storage/reconstruction only, not threshold signing.
- Assumptions: Host RNG is a real CSPRNG; dealer and recovery hosts are trusted with the reassembled key.
- Verdict: PARTIALLY_SATISFIED

## BRC-0140-R012
- Requirement: The scheme is implemented via PrivateKey.toKeyShares/toBackupShares/fromKeyShares/fromBackupShares plus KeyShares, Polynomial, and PointInFiniteField primitives in the BSV TypeScript SDK.
- Host responsibilities: Until consumer wiring exists, wallet developers must not assume share creation/recovery is callable from C/JS/wallet code.
- Assumptions: library.bend v2 is the public Bend surface; unimported pkgs modules count as Bend-available but not library-available.
- Verdict: PARTIALLY_SATISFIED

## BRC-0155-R001
- Requirement: Discovery state is {nextIndex, entries[]}; each Entry carries index, address, keyID, createdAt, status (active|pruned), advisory everFunded, seen outpoints, and optional amount, label and expiresAt.
- Host responsibilities: Wallet host persists the full entry records (including createdAt/amount/label/expiresAt) and keeps them keyed by index for the Bend projection.
- Assumptions: Address/keyID/metadata are host-kept keyed by the stable index in the Bend split.
- Verdict: PARTIALLY_SATISFIED

## BRC-0155-R002
- Requirement: index is the address's durable identity: derivation is deterministic in index, so every handed-out address re-derives from the identity key and its index on any device.
- Host responsibilities: Key provider must implement deterministic BRC-42 derivation from (identity key, index) identically on every device.
- Assumptions: All devices share the identity root key and the same indexed-derivation parameters.
- Verdict: PARTIALLY_SATISFIED

## BRC-0155-R003
- Requirement: The injected derive(index) capability MUST be a pure function of the identity key and index, returning {address, keyID}.
- Host responsibilities: Key-provider hosts must keep derive(index) pure and deterministic; wallet code must not cache per-device divergent addresses for an index.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0155-R004
- Requirement: The injected scan(address) capability is an untrusted hint source (typically an explorer) returning utxos and hasHistory; it MAY report unconfirmed outputs and never by itself proves receipt.
- Host responsibilities: Host supplies the scan/indexer implementation and its trust parameters; wallet code must treat every result as an unproven hint.
- Assumptions: The indexer is untrusted and may lie, withhold, or report 0-conf outputs.
- Verdict: PARTIALLY_SATISFIED

## BRC-0155-R005
- Requirement: The injected internalize capability MUST obtain the deposit in BEEF form, validate it per SPV rules against the wallet's own header chain (unconfirmed deposits MAY be accepted provisionally per engine policy, reversible via unsee), record it as spendable and durably converge; it MUST be idempotent per outpoint.
- Host responsibilities: Host supplies proof source and header store; the wallet engine (Bend) performs SPV verification and durable recording via commitCas.
- Assumptions: A proof source (raw tx + Merkle path or funding BEEF) and canonical header store are available to the host.
- Verdict: PARTIALLY_SATISFIED

## BRC-0155-R006
- Requirement: Durable load()/save(state) persistence is an injected capability; an implementation MAY be in-memory.
- Host responsibilities: Host supplies a store whose load/commitCas are atomic under its version counter (or accepts in-memory-only loss risk).
- Assumptions: The injected store's commitCas is atomic and version-checked.
- Verdict: PARTIALLY_SATISFIED

## BRC-0155-R007
- Requirement: nextAddress({amount?, label?, expiresAt?}) allocates index=nextIndex, derives, appends an active entry, increments the counter and returns {index, address, keyID}; fresh by default, reuse permitted but never forced.
- Host responsibilities: Host serializes allocation or relies on CAS retry; Bend embedders must implement nextAddress allocation themselves.
- Assumptions: A single CAS store (or serialized runtime) owns the counter.
- Verdict: PARTIALLY_SATISFIED

## BRC-0155-R008
- Requirement: discover(onError) scans each active entry, internalizes each returned outpoint not already in seen and only then records it in seen (failed internalize/persist leaves the outpoint eligible for retry and never credits unproven funds); per-address scan/internalize failures are isolated and reported without blocking the rest.
- Host responsibilities: Host scan/internalize/persist wiring must mark seen only on durable success and must isolate per-address failures; Bend supplies the transition laws only.
- Assumptions: Host reports InternalizedDurably only after SPV-verified internalize and durable commit in the same CAS transaction as the seen mark.
- Verdict: PARTIALLY_SATISFIED

## BRC-0155-R009
- Requirement: prune(onError) retires stale addresses (older than pruneAgeMs or past expiresAt) only after a fresh scan confirms no live UTXOs; an address with live UTXOs is internalized and kept active; drained addresses (history but no live UTXOs) retire like never-funded ones; retiring flips status only (entries never deleted) so re-payment remains recoverable via deepScan.
- Host responsibilities: Host supplies pruneAgeMs/clock and a scan source; prune decisions must always use a fresh scan, never a cached everFunded flag.
- Assumptions: The scan source is live at prune time; a throwing scan isolates the entry (error reported, not pruned).
- Verdict: PARTIALLY_SATISFIED

## BRC-0155-R010
- Requirement: deepScan({onProgress, onError}) is an explicit, warned, rate-limited scan over pruned addresses; a pruned address found funded is internalized and resurrected to active, with onProgress invoked before each address so the caller owns throttling and warnings.
- Host responsibilities: Callers own user warnings and any additional throttling via onProgress; hosts must not auto-run deepScan in hot polling loops.
- Assumptions: Caller supplies throttling/warning behaviour through onProgress; default interval is a wallet policy.
- Verdict: PARTIALLY_SATISFIED

## BRC-0155-R012
- Requirement: unsee(index, outpoint) reverses a seen mark after a 0-conf deposit is reorged away (learned from engine proof monitoring) so the next discover re-checks and, if it reappears, re-internalizes; the engine remains the source of truth for spendability.
- Host responsibilities: Engine proof monitoring must detect detached deposits and trigger unsee; wallet hosts must supply canonical txid.vout strings.
- Assumptions: The host/engine proof monitoring detects the reorg and calls unsee (or chain-evidence refresh performs the equivalent clearing).
- Verdict: PARTIALLY_SATISFIED

## BRC-0155-R013
- Requirement: recover({highestIndex, force, onProgress}) rebuilds on a fresh device: with a synced non-negative-integer counter it rescans the full 0..N-1 range and re-adds every address funded or not; without it, a gap-scan finds only funded addresses and stops after gapLimit consecutive empties; it rebuilds from scratch and SHOULD refuse/warn on non-empty state (reference refuses unless force).
- Host responsibilities: Hosts supply synced counters or accept gap-scan limits, decide force on non-empty wallets, and provide indexer/proof/header services during recovery.
- Assumptions: Indexer + proof source + header store are available during recovery; identity key matches the backup.
- Verdict: PARTIALLY_SATISFIED

## BRC-0155-R014
- Requirement: counter() returns the single integer (nextIndex) worth syncing so recover can go full-range; snapshot() returns a read-only copy of the state.
- Host responsibilities: Hosts sync/export the counter values alongside backups for full-range recovery.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0155-R015
- Requirement: Callbacks onError/onProgress are fire-and-forget telemetry: implementations MUST invoke them defensively so a throwing callback cannot break or abort a mutation, MAY await them (throttling), and callbacks MUST NOT invoke mutating operations on the same instance (serialized queue deadlock).
- Host responsibilities: Callers must not invoke mutating operations on the same instance from onError/onProgress callbacks.
- Assumptions: Callback authors keep callbacks observational, as the JS wallet README instructs.
- Verdict: PARTIALLY_SATISFIED

## BRC-0155-R016
- Requirement: Mutating operations MUST be serialized within a single instance (two overlapping allocations cannot read the same nextIndex); long scans hold the queue, so latency-sensitive implementations SHOULD scope transactions more finely.
- Host responsibilities: Hosts must serialize mutating discovery operations per instance (or provide an equivalent CAS discipline) and accept hand-out latency during long scans.
- Assumptions: One runtime instance per store in the deployment.
- Verdict: PARTIALLY_SATISFIED

## BRC-0155-R017
- Requirement: Every mutating operation MUST be atomic against durable state: apply to a private copy, persist, and adopt only after save succeeds; failure at any point leaves live state unchanged. With idempotent internalize, a failed-then-retried operation credits each deposit exactly once (no phantom, none skipped).
- Host responsibilities: Persistence hosts must provide single-transaction CAS commits covering wallet state and discovery registry together.
- Assumptions: Host store commitCas atomically commits (stateBytes, metadata) under one version.
- Verdict: PARTIALLY_SATISFIED

## BRC-0155-R018
- Requirement: External readers (snapshot, counter, deepScanRange) MUST observe only committed state, never in-flight mutation; state MUST be copy-isolated from the persistence adapter on both load and save.
- Host responsibilities: Persistence adapters must copy-isolate state on load and save; readers must go through fresh loads, never live mutable fields.
- Assumptions: Host store load() returns a detached committed snapshot.
- Verdict: INDETERMINATE

## BRC-0155-R019
- Requirement: Across instances, counter collision-freedom holds only under a single durable writer; multi-writer deployments sharing one identity MUST choose explicit single-writer, device-scoped index ranges, or compare-and-set/lease on the shared counter.
- Host responsibilities: Deployments must pick single-writer, device-scoped ranges, or CAS/lease before sharing one identity across writers; wallet code alone cannot enforce topology.
- Assumptions: Deployment topology (one store vs many devices) is chosen by the operator.
- Verdict: PARTIALLY_SATISFIED

## BRC-0155-R020
- Requirement: scan is only an untrusted hint: it never credits funds and is not SPV; all crediting occurs in internalize, which MUST obtain the deposit in BEEF form and validate per SPV rules (Merkle/BUMP for mined ancestors against the wallet's own header chain) before recording, with unconfirmed provisional acceptance reversible via unsee.
- Host responsibilities: Hosts supply proof sources and the canonical header store; no credit path may bypass Bend SPV internalization.
- Assumptions: Header store holds the canonical chain the wallet trusts.
- Verdict: PARTIALLY_SATISFIED

## BRC-0155-R021
- Requirement: Trust-model consequences: a lying explorer cannot fabricate a credit; a censoring/eclipsed explorer can withhold a hint indefinitely; a persistently lying-empty hint can prune an active address, leaving a real deposit recoverable only via manual deepScan.
- Host responsibilities: Hosts must expose deepScan operationally and treat indexer emptiness as advisory for pruning decisions.
- Assumptions: Users/hosts run deepScan manually after suspected wrongful prune.
- Verdict: PARTIALLY_SATISFIED

## BRC-0155-R022
- Requirement: Implementations SHOULD treat scan as replaceable and MAY use multiple independent sources, a self-hosted indexer, or an overlay lookup.
- Host responsibilities: Deployments concerned about censorship/privacy should wire a self-hosted indexer or multi-source scan behind the ChainIndexer interface.
- Assumptions: Host can supply more than one indexer implementation behind the same interface.
- Verdict: PARTIALLY_SATISFIED

## BRC-0155-R023
- Requirement: Querying handed-out addresses at a public explorer correlates them to the user at that provider; mitigations (self-hosted indexer, overlay lookup, query batching) are out of scope, while fresh-by-default addressing limits cross-payment linkage.
- Host responsibilities: Deployments must choose indexer trust/batching/self-hosting according to their privacy requirements; the wallet cannot hide queries from the configured indexer.
- Assumptions: The chosen indexer is either trusted with the address set or self-hosted.
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0157-R001
- Requirement: Entropy (32 bytes) is the sole backed-up object: it converts losslessly to a BRC-140 entropy key and to a BIP-39 mnemonic, and either a share quorum or the mnemonic recovers the identical entropy from which the root and profile keys derive.
- Host responsibilities: Wallet must generate entropy first and derive everything from it; importing a direct master key cannot later be re-expressed as entropy.
- Assumptions: English BIP-39 wordlist is the active wordlist (pinned default).
- Verdict: PARTIALLY_SATISFIED

## BRC-0157-R002
- Requirement: New wallets MUST generate entropy as a uniform secp256k1 scalar in [1,n-1], redraw on 0 or >=n, serialize it as exactly 32 big-endian zero-padded bytes, and MUST request fixed-width encoding rather than minimal-length encoding.
- Host responsibilities: Draw entropy from OS/WebCrypto CSPRNG and redraw on 0 or >=n.; Always use fixed-width 32-byte big-endian encoding (toArray('be',32) equivalent); never minimal-length.
- Assumptions: Host CSPRNG is uniform; the negligible [1,n-1] restriction bias is accepted per pinned lines 41-42.
- Verdict: PARTIALLY_SATISFIED

## BRC-0157-R003
- Requirement: Implementations MUST validate both artifacts at every entry point: mnemonic words in the active wordlist, word count in {12,15,18,21,24}, BIP-39 checksum verifying, and entropy in [1,n-1] with zero (reachable via valid sentences) and >=n rejected; failing sentences MUST throw rather than return unverified bytes.
- Host responsibilities: Call the BRC-157-gated entry (subop 6 / brc157SeedFromMnemonic), never the BRC-75 seed op, for BRC-157 wallets.; Present import failures as hard errors; never proceed with unverified entropy bytes.
- Assumptions: Active wordlist is English per pinned default; other wordlists are out of scope.
- Verdict: PARTIALLY_SATISFIED

## BRC-0157-R004
- Requirement: Entropy MUST be encoded to and decoded from a mnemonic exactly as BIP-39 specifies (English wordlist by default): append the first ENT/32 checksum bits of SHA-256(entropy), split into 11-bit groups mapped to words; decoding MUST reject invalid checksums and out-of-wordlist words.
- Host responsibilities: Use the consumer mnemonicFromEntropy for display/export only after scalar validation for BRC-157 wallets.
- Assumptions: English wordlist ordering is the pinned BIP-39 order embedded in Profile.wordlist().
- Verdict: SATISFIED

## BRC-0157-R005
- Requirement: The entropy key MUST be split with BRC-140 (shares = entropyKey.toBackupShares(threshold,total)), any threshold quorum reconstructs the 32-byte entropy, and the BRC-140 integrity tag binds all shares of one entropy value.
- Host responsibilities: Supply seed/tape for the split and, on recovery, pass reconstruct_shares output plus the common tag into recover_entropy; treat wrong-share quorums as tag-mismatch errors.
- Assumptions: Entropy is a valid scalar so it is a legal BRC-140 subject (R002).
- Verdict: PARTIALLY_SATISFIED

## BRC-0157-R006
- Requirement: The root key MUST be HD.fromSeed(mnemonic.toSeed()) derived at m/0'/0' where the seed is PBKDF2-HMAC-SHA512(sentence, 'mnemonic'+passphrase, 2048, 64) with empty passphrase by default; the entropy key itself MUST NOT be the root key, and a non-empty passphrase wallet MUST warn that it is a third secret.
- Host responsibilities: Default to empty passphrase; if offering a passphrase, prominently warn it is a third secret neither shares nor mnemonic can recover.; Never use the entropy key as root/signing key (see R012).
- Assumptions: BIP-32 hardened derivation primitives (Hd.master/derive_child) implement the pinned HD.fromSeed().derive(m/0'/0') path.
- Verdict: PARTIALLY_SATISFIED

## BRC-0157-R007
- Requirement: Additional profiles under the same backup are derived from the same BIP-32 master node at successive hardened indices m/0'/i', with profile 0 being the root key and each profile recoverable from the single backed-up entropy.
- Host responsibilities: Record which profile index a wallet instance uses; recovering profile 0 when profile 2 was funded yields an empty wallet.
- Assumptions: Profile index fits the BIP-32 hardened range.
- Verdict: PARTIALLY_SATISFIED

## BRC-0157-R008
- Requirement: Recovery MUST accept either artifact and arrive at the same entropy (from shares via fixed-width 32-byte serialization, or from mnemonic), after which the wallet MUST be able to re-emit both artifacts: fresh (non-deterministic) shares and the identical mnemonic sentence.
- Host responsibilities: After any recovery, persist the recovered wallet (mnemonic vault / rotated shares) so a restart does not lose the re-emitted artifacts.; Defaulting to the BRC-75 scheme in the extension must be an explicit product choice, not a silent fallback for BRC-157 backups.
- Assumptions: Fixed-width ('be',32) serialization is used on share recovery, per pinned lines 115-116.
- Verdict: PARTIALLY_SATISFIED

## BRC-0157-R009
- Requirement: Imported BIP-39 mnemonics of 12-21 words MUST be accepted: toEntropy yields 16-28 bytes, the entropy is left-zero-padded to 32 bytes to form the entropy key, and root derivation proceeds identically from the sentence actually held.
- Host responsibilities: Derive the seed from the imported sentence as held; never re-encode to 24 words before deriving.
- Assumptions: Seed derivation always uses the user's original sentence (not the re-encoded 24-word form).
- Verdict: SATISFIED

## BRC-0157-R010
- Requirement: Share recovery of imported short mnemonics SHOULD record entropy length (in wallet or BRC-154 share-vault metadata), MUST trim leading padding zero bytes to the recorded length before re-encoding, and MAY fall back to length=max(16,roundUpToMultipleOf4(32-L)) over the counted leading zero bytes L.
- Host responsibilities: Persist entropy length/word count with the wallet and any share vault; ask the user if unrecorded before using the fallback.
- Assumptions: Recorded width, when supplied, is one of {16,20,24,28,32} (entropy_length_accepted).
- Verdict: PARTIALLY_SATISFIED

## BRC-0157-R011
- Requirement: The worked example MUST hold: 'legal winner ... yellow' decodes to 7f7f... (16 bytes), zero-pads to the entropy key, round-trips through 2-of-3 shares to the identical sentence when trimmed, and derives root key 27e442c8...670e55 at m/0'/0'.
- Host responsibilities: None beyond using the standard pipeline; the example is a conformance vector.
- Assumptions: English wordlist pinned-example identity is the interoperability anchor.
- Verdict: PARTIALLY_SATISFIED

## BRC-0157-R012
- Requirement: Entropy is the master secret (mnemonic or share quorum controls every profile); wallets MAY offer only one backup method; the entropy key MUST never sign or derive operational keys; share recovery reassembles the secret in one place under BRC-140 caveats.
- Host responsibilities: Never sign with or publish the entropy key; derive operational keys only via root/profile + BRC-42.; Warn users that either artifact alone is total compromise and that offering both widens attack surface; allow single-method use.
- Assumptions: Host wallet code is the only caller of entropy_key bytes in practice.
- Verdict: PARTIALLY_SATISFIED
