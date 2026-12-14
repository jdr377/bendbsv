# Host contracts (generated)

## BRC-0001-R001
- Requirement: Status note: BRC-1 is historical; current wallet transaction creation is specified by BRC-100 createAction, signAction and abortAction, and the remainder of BRC-1 is retained only to explain the origin of the wallet action model and for compatibility with older deployments.
- Host responsibilities: New wallet integrations must target BRC-100 actions, not resurrect the BRC-1 /v1 JSON protocol as the primary surface.
- Assumptions: Status-note scope controls assessment: post-line-31 BRC-1 text is a historical/legacy profile, not a current conformance obligation for new implementations (R011).
- Verdict: SATISFIED

## BRC-0001-R002
- Requirement: For new implementations, use lockingScript rather than the legacy script output field.
- Host responsibilities: Transports must serialize lockingScript (hex), never script, for new integrations.
- Assumptions: Legacy actions.bend helper also names the field locking_script (127-128), so no audited code accepts the historical 'script' name on the create path.
- Verdict: SATISFIED

## BRC-0001-R003
- Requirement: For new implementations, use BEEF/Atomic BEEF rather than BRC-8 envelopes for transaction return data, and use BRC-100 inputBEEF, inputs, outputs, labels and options for the full action model.
- Host responsibilities: Build/sign the draft transaction (or supply ActionDraftContext), supply inputBEEF proofs, and surface unsupported BRC-100 options honestly instead of silently ignoring them.
- Assumptions: BRC-8 envelope return is legacy-only (R011); Atomic BEEF + txid is the current return shape in wallets.
- Verdict: PARTIALLY_SATISFIED

## BRC-0001-R004
- Requirement: For new implementations, use BRC-100 HTTP substrate routes such as /createAction without the historical /v1 prefix, and treat mAPI response fields as legacy.
- Host responsibilities: Serve POST /<method> without /v1 for HTTP deployments; keep mAPI fields out of current result types.
- Assumptions: mAPI endorsements, where still obtained, are host broadcast metadata and must not be required in createAction results.
- Verdict: PARTIALLY_SATISFIED

## BRC-0001-R005
- Requirement: Pre-requisite wallet capabilities: create Bitcoin transactions with any number of outputs using arbitrary scripts and amounts; prompt the user for acceptance of third-party requests; unlock sufficient UTXOs and capture leftover change; provide merkle proofs on all inputs for the BRC-8 response.
- Host responsibilities: Prompt before signing, select/fund UTXOs, capture change, and supply BEEF/SPV evidence for inputs; never present host-built drafts as Bend-built transactions.
- Assumptions: Pre-requisites are assessed against the BRC-100 successor capabilities, since the status note supersedes BRC-1 execution (R001).
- Verdict: PARTIALLY_SATISFIED

## BRC-0001-R006
- Requirement: Scope: standard JSON formats for request/response/error; transport and communication security/authenticity are out of scope; arbitrary input redemption is excluded to BRC-4 and output tracking to BRC-46.
- Host responsibilities: Transport security/authenticity remain substrate/host duties (assessed R007); BRC-4 redemption and BRC-46 tracking must not be folded into BRC-1 create.
- Assumptions: (none)
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0001-R007
- Requirement: There exists an abstract secure authenticated communications channel enabling the application to request and the wallet to respond.
- Host responsibilities: Establish authenticated origin/session binding before dispatch; Bend must never treat parsed payloads as proof of sender.
- Assumptions: Channel authenticity is established by the substrate (BRC-5/6/7 or extension messaging), never by Bend payload inspection (Scope, R006).
- Verdict: INDETERMINATE

## BRC-0001-R008
- Requirement: JSON is the message format; an out-of-band means indicates BRC-1 invocation (e.g. /v1/createAction route), so no in-band message-type JSON field is needed.
- Host responsibilities: Parse JSON strictly at the transport edge and dispatch by method/route only; reject ambiguous envelopes instead of guessing message type.
- Assumptions: For new implementations the out-of-band signal is the BRC-100 method/route (R004), not /v1 (status note supersedes the example).
- Verdict: PARTIALLY_SATISFIED

## BRC-0001-R009
- Requirement: The first message originates from the application as a JSON request object with required fields description (present-tense human-readable) and outputs.
- Host responsibilities: Supply description+outputs per BRC-100 at call sites; wallets must not accept empty descriptions on payment paths.
- Assumptions: Present-tense quality is a human/UX property, not a Bend-checkable predicate; length/scalar bounds are the formalizable residue.
- Verdict: PARTIALLY_SATISFIED

## BRC-0001-R010
- Requirement: Each output object has script (hex-formatted Bitcoin output script per BRC-14) and satoshis (positive integer).
- Host responsibilities: Reject empty locking scripts at the payment edge if historical positivity is claimed (legacy guard does; successor validator does not).
- Assumptions: Hex decoding happens at JS/host edge; Bend sees decoded bytes (legacy) or validated hex text (successor).
- Verdict: PARTIALLY_SATISFIED

## BRC-0001-R011
- Requirement: On success the wallet returns a BRC-8 Transaction Envelope (rawTx, inputs/mapiResponses or proof) plus an extra txid field; child envelopes need not contain txid.
- Host responsibilities: Legacy-compat hosts, if any, must construct/verify BRC-8 envelopes themselves; current surfaces must not require mapiResponses/proof alternatives.
- Assumptions: Older deployments retaining BRC-8 envelopes are outside the new-implementation scope (status note line 31).
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0001-R012
- Requirement: On failure the wallet responds with a JSON Transaction Creation Error: status always 'error', a machine-readable string code, and a human-readable description (MUST).
- Host responsibilities: Serialize {status:'error',code,description} faithfully; never drop description; map numeric extension codes if Annex string codes are promised.
- Assumptions: Error shape carries into BRC-100 successor unchanged in spirit (status/code/description); exact code vocabularies are successor-defined.
- Verdict: PARTIALLY_SATISFIED

## BRC-0001-R013
- Requirement: Worked examples: simple request (3301 satoshis P2PKH), full envelope response with proof/mAPI/txid, and permission-denied error exemplify the formats.
- Host responsibilities: Legacy-compat hosts would need JSON/envelope codecs to replay examples; current surfaces need not.
- Assumptions: Example bytes are historical transcripts; successor equivalents are BRC-100 fixtures under BRC-100's allocation.
- Verdict: UNASSESSED

## BRC-0001-R014
- Requirement: Implementations list (Babbage MetaNet Client via BRC-5, Babbage ToDo app, Ninja getTransactionWithOutputs) records historical deployments of this specification.
- Host responsibilities: None in audited codebases; external deployments remain their maintainers' responsibility.
- Assumptions: (none)
- Verdict: JUSTIFIED_DEFERRAL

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

## BRC-0005-R001
- Requirement: Implementers should use the current BRC-100 HTTP substrates for new work; the historical /v1/... routes, mixed GET/POST table and legacy method names (createCertificate, findCertificates) are deprecated except where a deployment explicitly maintains legacy compatibility.
- Host responsibilities: New integrations must target the current substrates; any legacy /v1 surface must be an explicit deployment choice, not a default.
- Assumptions: Deployments explicitly maintaining legacy /v1 compatibility are excepted by the pinned text and are not assessed.
- Verdict: PARTIALLY_SATISFIED

## BRC-0005-R002
- Requirement: Binary wallet wire substrate: default base URL http://localhost:3301, route POST /<BRC-100 methodName>, request body application/octet-stream, originator conveyed through the HTTP Origin header when available.
- Host responsibilities: Host owns socket/TLS termination, loopback binding, header parsing and Origin/Host validation; Bend validates only the collapsed request record.
- Assumptions: Loopback-only binding plus Host/Origin checks are stricter local policy than the spec's 'when available' Origin wording; they fail closed.
- Verdict: PARTIALLY_SATISFIED

## BRC-0005-R003
- Requirement: Binary request body framing is the BRC-100 wallet-wire parameter payload for the selected method, excluding the method call code and originator frame used by the client-side substrate to choose the route and Origin header.
- Host responsibilities: Client substrate must frame only the parameter payload in the body; server must take originator solely from the Origin header and method solely from the route.
- Assumptions: Clients are ts-sdk-style WalletWireTransceiver/HTTPWalletWire clients that strip call code and originator into route/Origin (test harnesses at wallet 992d7e1 do exactly this).
- Verdict: PARTIALLY_SATISFIED

## BRC-0005-R004
- Requirement: JSON wallet API substrate: default base URL http://localhost:3321 (secure development https://localhost:2121), route POST /<BRC-100 methodName>, JSON arguments/result bodies; Node clients may set Origin and Originator headers, browser clients rely on the browser-managed Origin header.
- Host responsibilities: A host choosing the JSON substrate must own the 3321/2121 listeners, TLS for the secure URL, JSON argument/result codecs and Origin/Originator handling.
- Assumptions: BRC-5 allows one or more substrates (R008), so binary-only deployments are not per se non-conformant; this requirement assesses the JSON substrate's own availability.
- Verdict: PARTIALLY_SATISFIED

## BRC-0005-R005
- Requirement: Every current BRC-100 wallet method (28 routes: createAction through getVersion) is addressed by its method name as POST /<methodName> on either substrate.
- Host responsibilities: Server hosts must route every pinned method name or return a clear method-unavailable error; clients must not assume unlisted routes exist.
- Assumptions: BRC-100 method semantics for handled routes are owned by the BRC-100 review; this requirement covers HTTP addressability only.
- Verdict: PARTIALLY_SATISFIED

## BRC-0005-R006
- Requirement: Method names, argument structures, result structures and binary call codes are specified normatively in BRC-100 (incorporated by reference).
- Host responsibilities: Substrate hosts must implement BRC-100 argument/result/call-code structures for every method they serve.
- Assumptions: BRC-100 pinned text (separately reviewed) is the normative source for method payloads and call codes.
- Verdict: PARTIALLY_SATISFIED

## BRC-0005-R008
- Requirement: Applications and wallets should implement the current BRC-100 method set and one or more of the current HTTP substrates; the current reference implementation is the ts-sdk wallet substrate implementation.
- Host responsibilities: Wallet hosts choose and document their substrate(s) and served method set; application hosts must tolerate method-unavailable errors for unserved methods.
- Assumptions: 'One or more substrates' permits binary-only deployment; unserved methods returning wire errors are a coverage gap, not a substrate-choice violation.
- Verdict: PARTIALLY_SATISFIED

## BRC-0008-R001
- Requirement: Status scope: BRC-8 is a historical JSON transaction-envelope format; current wallet/payment/overlay implementations generally use BRC-62 BEEF and BRC-95 Atomic BEEF instead, and specs that previously embedded or returned BRC-8 envelopes should be read as legacy unless they explicitly opt into this format for backwards compatibility.
- Host responsibilities: Treat BRC-8 as legacy unless a protocol inheriting it explicitly opts in; use BRC-62/95 BEEF payloads for current wallet/payment flows.
- Assumptions: No legacy protocol in audited trees explicitly opts into BRC-8 exchange; if one appears, its envelope handling is host-side until a production lane is wired.
- Verdict: SATISFIED

## BRC-0008-R002
- Requirement: An Everett-style Transaction Envelope is a JSON object consisting of the fields specified in this document (rawTx, inputs, proof, mapiResponses, headers, pruned).
- Host responsibilities: JSON parsing (including duplicate-key and field-order policy), hex decoding of rawTx/headers/hashes, and serialization back to JSON are host duties; Bend must not be cited as a JSON parser.
- Assumptions: A host adapter, if built, would decode JSON/hex to EverettEnvelope records and re-encode on output; Bend validates only the decoded records.
- Verdict: PARTIALLY_SATISFIED

## BRC-0008-R003
- Requirement: Root rawTx is required: the BRC-12 hex transaction contained in the envelope, in serialized hex string format.
- Host responsibilities: Hex decoding and rejection of non-hex/odd-length rawTx strings before record construction.
- Assumptions: Host adapter supplies raw transaction bytes already hex-decoded.
- Verdict: PARTIALLY_SATISFIED

## BRC-0008-R004
- Requirement: Root inputs is required unless proof is provided, and is an object whose keys are TXIDs of each outpoint spent by the transaction.
- Host responsibilities: JSON object key parsing, key-to-prevout binding and TXID orientation checks at the adapter boundary if a legacy lane is built.
- Assumptions: TXID key orientation (display hex vs internal byte order) is unspecified in BRC-8; Bend uses internal-order hash256 bytes elsewhere.
- Verdict: PARTIALLY_SATISFIED

## BRC-0008-R005
- Requirement: Each nested input's rawTx is required: the transaction that was spent, in serialized hex string format.
- Host responsibilities: Hex validation for nested rawTx strings.
- Assumptions: Host adapter hex-decodes nested rawTx identically to root (R003).
- Verdict: PARTIALLY_SATISFIED

## BRC-0008-R006
- Requirement: Each nested input's proof is required unless inputs is provided; if the transaction is confirmed in a block, the SPV proof of inclusion is given in BRC-10 format as a JSON object.
- Host responsibilities: Supply/validate full BRC-10 proof objects via adapter; select trusted anchor/headers and decide check_pow policy; never treat attachment presence as inclusion.
- Assumptions: Caller supplies any BRC-10 fields beyond root/txid/height and any headers/BUMPs used by the verified lane.
- Verdict: PARTIALLY_SATISFIED

## BRC-0008-R007
- Requirement: Each nested input's mapiResponses is optional: an array of signed mAPI response objects conforming to the mAPI specifications (successful broadcast acknowledgment or affirmative status response).
- Host responsibilities: Validate mAPI object conformance and signatures, bind responses to the transaction/miner, and decide acceptance; Bend checks only txid shape (and txid equality on the verified lane).
- Assumptions: mAPI response schema and signature scheme are defined by external mAPI specifications not reproduced in BRC-8.
- Verdict: PARTIALLY_SATISFIED

## BRC-0008-R008
- Requirement: Each nested input's inputs is optional: for an unconfirmed transaction it has the same form as the root inputs field referring to the previous transaction, nesting recursively through unconfirmed ancestors until each branch traces to a block proof.
- Host responsibilities: Bound recursion depth/size at the JSON adapter (resource policy) and preserve ancestor linkage when decoding.
- Assumptions: Finite tree values; a host adapter must materialize JSON recursion into nested records without depth/stack failures.
- Verdict: PARTIALLY_SATISFIED

## BRC-0008-R009
- Requirement: Root proof is optional: if the root transaction is already confirmed in a block, the SPV proof of inclusion is given in BRC-10 format as a JSON object.
- Host responsibilities: Validate full BRC-10 root proof and anchor policy host-side; do not infer confirmation from attachment presence.
- Assumptions: As R006: adapter owns remaining BRC-10 fields; caller owns anchor/header trust.
- Verdict: PARTIALLY_SATISFIED

## BRC-0008-R010
- Requirement: Root mapiResponses is optional: an array of signed mAPI response objects conforming to the mAPI specifications (successful broadcast acknowledgment or affirmative status response).
- Host responsibilities: mAPI signature/schema/status validation and fresh-response policy at the host boundary.
- Assumptions: As R007 for external mAPI schema/signatures.
- Verdict: PARTIALLY_SATISFIED

## BRC-0008-R011
- Requirement: Root headers is optional: an array of 80-byte block header strings in hex format, starting with the block after the recipient's latest known block (communicated out-of-band) and ending with the latest header known to the sender.
- Host responsibilities: Hex decoding, header-range negotiation against recipient tip, and chain-linkage/anchor policy (Bend checks length/parse and optional declared PoW only).
- Assumptions: Recipient latest-known block is communicated out-of-band; sender tip is host-known.
- Verdict: PARTIALLY_SATISFIED

## BRC-0008-R012
- Requirement: Root pruned:true is optional and indicates that references to the same TXID are omitted in the inputs object (deduplication).
- Host responsibilities: If legacy JSON is decoded, resolve omitted TXID references against earlier tree nodes before constructing records (or reject pruned-omission envelopes as unsupported).
- Assumptions: Two byte-distinct serializations with the same txid are not treated as duplicates by the structural lane.
- Verdict: PARTIALLY_SATISFIED

## BRC-0008-R013
- Requirement: The inputs object is required unless proof is provided for the transaction (at root and recursively); branches nest through unconfirmed ancestors until each can be traced to a block proof, and inputs is optional when the transaction is confirmed and proof is provided.
- Host responsibilities: Adapter must preserve termination (no cyclic JSON-to-record materialization) and depth bounds.
- Assumptions: Finite, acyclic typed trees (Bend values); JSON adapter must not manufacture cycles/shared nodes silently.
- Verdict: PARTIALLY_SATISFIED

## BRC-0008-R014
- Requirement: mapiResponses is optional in BRC-8 but may be required by higher-layer payment protocols such as BRC-29; if included, it should be omitted if proof is given.
- Host responsibilities: Decide proof+mapiResponses co-presence policy per inheriting protocol; enforce any BRC-29 mAPI requirement above the envelope boundary.
- Assumptions: Higher-layer (e.g. BRC-29) protocols supply their own mAPI-required policy outside this module.
- Verdict: PARTIALLY_SATISFIED

## BRC-0008-R015
- Requirement: The headers field is an optional array of 80-byte block headers in hex; it can be omitted if no new headers are necessary for verification, and the negotiation mechanism for which headers to provide is beyond the scope of this specification.
- Host responsibilities: Negotiate and supply needed headers (or BUMPs/anchor) per recipient tip; Bend accepts omission structurally and requires evidence elsewhere on verified lane.
- Assumptions: Recipient and sender negotiate header needs out-of-band.
- Verdict: PARTIALLY_SATISFIED

## BRC-0008-R016
- Requirement: Tree structure: the envelope uses a recursive tree (not a flat list) so each node is itself a fully-valid envelope, validatable by a simple recursive function without re-scanning which other transactions are required.
- Host responsibilities: Preserve subtree boundaries when decoding/encoding JSON so node-local validation remains meaningful.
- Assumptions: Sub-envelope extraction/reinsertion is a host operation over JSON; Bend sees only materialized records.
- Verdict: PARTIALLY_SATISFIED

## BRC-0008-R017
- Requirement: Deduplication: when nodes at different depths depend on a common transaction, first occurrence is included normally and subsequent references to the same TXID can be omitted; to indicate deduplication the root object MUST contain pruned:true.
- Host responsibilities: Resolve omitted TXID references against first occurrences during JSON decoding; set/require root pruned:true accordingly.
- Assumptions: Adapter, if built, must resolve omitted references before record construction or reject pruned-omission envelopes.
- Verdict: PARTIALLY_SATISFIED

## BRC-0008-R018
- Requirement: Use of mAPI is optional and can be disabled by implementers who do not wish to use it, allowing receiver-only broadcast implementations to work.
- Host responsibilities: Implement receiver-only broadcast workflow and mAPI enable/disable policy at the host/protocol layer.
- Assumptions: Broadcast/network submission is performed by the host, never by pure Bend.
- Verdict: PARTIALLY_SATISFIED

## BRC-0008-R019
- Requirement: Extensions: systems may append (or even remove) fields from envelope nodes for higher-layer protocols; this specification defines a baseline, and deviations need only be documented by inheriting standards such as BRC-29.
- Host responsibilities: Preserve or explicitly reject extension fields at the JSON adapter per the inheriting profile; document deviations in that profile.
- Assumptions: Deviations are documented by inheriting standards; Bend implements only the BRC-8 baseline records.
- Verdict: PARTIALLY_SATISFIED

## BRC-0008-R020
- Requirement: Non-normative tail: a web tool can produce a valid Everett envelope from a TXID, developers are encouraged to implement/share BRC-8 support, and future work may improve tree algorithms, header negotiation, tooling, and higher-layer protocols.
- Host responsibilities: Any envelope-construction tooling is external/host-side; Bend validates records it is given and constructs none from a bare TXID.
- Assumptions: (none)
- Verdict: JUSTIFIED_DEFERRAL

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

## BRC-0022-R001
- Requirement: Overlay data synchronization lets a client submit a BEEF transaction with topic names to an overlay service and receive per-topic admittance instructions for newly admitted outputs and retained historical inputs.
- Host responsibilities: Host the /submit service, choose topic rules, persist topical coin sets, and encode the JSON acknowledgement.
- Assumptions: A host overlay node supplies topic semantics, chain view and storage; Bend receives a TopicDecision.
- Verdict: PARTIALLY_SATISFIED

## BRC-0022-R002
- Requirement: A server tracks one or more topics; each server decides what its topic labels mean and which rules it applies when admitting new UTXOs.
- Host responsibilities: Define and document per-topic admission rules; supply a TopicDecision whose topic equals the hosted topic.
- Assumptions: The operator defines each tm_ topic's admission logic; Bend cannot infer it from bytes.
- Verdict: INDETERMINATE

## BRC-0022-R003
- Requirement: Implementers SHOULD treat the older JSON-and-BRC-8-envelope framing as deprecated; current interoperable framing is POST /submit with application/octet-stream BEEF body, X-Topics JSON header and structured JSON acknowledgement.
- Host responsibilities: Terminate HTTP, enforce Content-Type application/octet-stream, decode X-Topics JSON, and emit the JSON acknowledgement.
- Assumptions: Deployments needing legacy compatibility must document it outside Bend per the status note.
- Verdict: PARTIALLY_SATISFIED

## BRC-0022-R004
- Requirement: The overlay service hosts a POST /submit endpoint; the request body is BEEF, Content-Type is application/octet-stream, and X-Topics carries a JSON array of topic names.
- Host responsibilities: Serve POST /submit, require application/octet-stream, parse X-Topics JSON array, and pass decoded topics to Bend.
- Assumptions: The host HTTP layer supplies the body bytes, the off-chain flag and the decoded topic list.
- Verdict: PARTIALLY_SATISFIED

## BRC-0022-R005
- Requirement: With x-includes-off-chain-values: true the body is VarInt(beefByteLength) || beefBytes || offChainValueBytes; without that header the body is just the raw BEEF bytes.
- Host responsibilities: Set x-includes-off-chain-values exactly when appending off-chain values; pass the flag faithfully to submit_body.
- Assumptions: VarInt is the checked CompactSize encoding; the header flag arrives as a Bool.
- Verdict: PARTIALLY_SATISFIED

## BRC-0022-R006
- Requirement: Topic names used with current SDK tooling are expected to begin with tm_.
- Host responsibilities: Decode X-Topics JSON into strings before calling topics_ok; document any non-BRC-87 topic acceptance at deployment level.
- Assumptions: BRC-87 tm_ grammar is the intended strengthening of the 'expected' prefix in SDK tooling.
- Verdict: SATISFIED

## BRC-0022-R007
- Requirement: On receiving a transaction the node parses and validates the submitted BEEF (step 1) and verifies it under its policy/validation stack, commonly SPV/policy checks (step 3, implementation-defined).
- Host responsibilities: Supply trusted chain data and policy; run parse+SPV/policy validation before admission and fail closed on untrusted anchors.
- Assumptions: Caller supplies a trusted ChainView anchor and package policy; unanchored views must fail, never verify.
- Verdict: PARTIALLY_SATISFIED

## BRC-0022-R008
- Requirement: Step 2: if the node hosts none of the requested topics, it returns an early response indicating that no outputs were admitted.
- Host responsibilities: Check at least one requested topic is hosted before SPV/topic work; otherwise return no-outputs-admitted without mutating state.
- Assumptions: The node host owns the hosted-topic set and the early-response encoding.
- Verdict: INDETERMINATE

## BRC-0022-R009
- Requirement: Step 4: for each topic, check inputs already in the topical overlay, determine newly admitted outputs, retained historical coins and removed live coins, update tracking (admitted outputs associated with the topic, removed coins marked spent), and if implementing BRC-24 notify lookup services of incoming/outgoing entries.
- Host responsibilities: Compute the per-topic decision from topic rules, persist the returned TopicState atomically, and notify BRC-24 lookup services of admit/spend events.
- Assumptions: Host supplies snapshot TopicState (live/retained/spent sets satisfying coins_valid), raw tx, BEEF, event position and TopicDecision.
- Verdict: PARTIALLY_SATISFIED

## BRC-0022-R010
- Requirement: Step 5: return a JSON object with, for each topic, Admittance Instructions: outputsToAdmit (new output indices), coinsToRetain (input indices to keep queryable for history), and coinsRemoved (optional input indices removed from the live set).
- Host responsibilities: Encode per-topic outputsToAdmit/coinsToRetain/coinsRemoved JSON faithfully from the validated records, preserving index namespaces.
- Assumptions: Host encodes TopicAdmittance records as the topic-keyed JSON object, omitting or emptying coinsRemoved.
- Verdict: PARTIALLY_SATISFIED

## BRC-0022-R011
- Requirement: Step 6: pursuant to peering/synchronization arrangements, notify peer nodes about the transaction.
- Host responsibilities: Notify peers per operator arrangements after a successful transition; propagate only committed state.
- Assumptions: Peer arrangements (SHIP/SLAP/GASP or operator-specific) are deployment configuration.
- Verdict: INDETERMINATE

## BRC-0022-R012
- Requirement: Authentication, payment or additional transport requirements MAY be layered on top by deployment facilitators, but are not part of the minimum interoperable SHIP submission behaviour.
- Host responsibilities: If layered, enforce BRC-31/BRC-41 at the transport facilitator without changing the baseline body/topic semantics.
- Assumptions: Layered auth/payment, if any, is deployment policy around the endpoint.
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0022-R013
- Requirement: Developers should expose POST /submit accepting BEEF submissions, apply topic logic and return per-topic admittance instructions; services supporting history queries should preserve enough ancestry to satisfy BRC-64.
- Host responsibilities: Expose /submit, apply topic logic via the Bend transition, return admittance instructions, and preserve BRC-64 ancestry.
- Assumptions: History-capable services persist retained sets and BEEF ancestry outside Bend.
- Verdict: PARTIALLY_SATISFIED

## BRC-0024-R001
- Requirement: Lookup services let clients send a {service, query} object to /lookup and receive an output-list answer describing relevant outputs using BEEF-backed transaction data, defining how to query topical UTXOs.
- Host responsibilities: Expose /lookup, dispatch {service, query} to the service, and return output-list answers backed by reconstructive BEEF.
- Assumptions: A host node runs lookup services over its indexed topical state; Bend validates answers presented to it.
- Verdict: PARTIALLY_SATISFIED

## BRC-0024-R002
- Requirement: The older provider/BRC-36 framing SHOULD be treated as deprecated; current behaviour uses service (not provider), output-list responses, BEEF payloads and optional compact octet-stream responses.
- Host responsibilities: Emit current service/output-list/BEEF framing; gate any legacy provider/BRC-36 compatibility explicitly.
- Assumptions: Legacy provider/BRC-36 deployments, if kept, are explicitly gated by the host.
- Verdict: PARTIALLY_SATISFIED

## BRC-0024-R003
- Requirement: The overlay node hosts a POST /lookup endpoint accepting a JSON body {service: string, query: service-specific object}.
- Host responsibilities: Serve POST /lookup, parse the JSON body, validate service presence, and route query bytes to the service implementation.
- Assumptions: Host JSON-decodes {service, query} and hands Bend the service string plus opaque query bytes.
- Verdict: PARTIALLY_SATISFIED

## BRC-0024-R004
- Requirement: Service names used with current SDK tooling are expected to begin with ls_.
- Host responsibilities: Assign node-local ls_ identifiers conforming to BRC-87; decode service strings before lookup_request_ok.
- Assumptions: BRC-87 ls_ grammar is the intended strengthening for SDK tooling names.
- Verdict: SATISFIED

## BRC-0024-R005
- Requirement: Step 1: check that the requested service is supported on this node; if not, return an error.
- Host responsibilities: Maintain the supported-service set; reject unknown ls_ services with an error before query execution.
- Assumptions: The host node owns the set of installed lookup services.
- Verdict: INDETERMINATE

## BRC-0024-R006
- Requirement: Step 2: pass the query object to the selected lookup service implementation.
- Host responsibilities: Dispatch the decoded query to the selected service implementation and surface its errors.
- Assumptions: Each ls_ service defines and validates its own query object at the host layer.
- Verdict: INDETERMINATE

## BRC-0024-R007
- Requirement: Step 3: the service produces a responsive list of currently admitted outputs and any optional service-specific context bytes associated with each output.
- Host responsibilities: Maintain the service index from admit/spend events; produce exactly the responsive currently-admitted set with per-output context.
- Assumptions: The service's index reflects BRC-22 admissions/spends; Bend treats its answer as a claim to be verified output-by-output.
- Verdict: INDETERMINATE

## BRC-0024-R008
- Requirement: Step 4: return a Lookup Answer {type: output-list, outputs: [{beef, outputIndex, context?}]} in current interoperable behaviour.
- Host responsibilities: Emit {type:output-list, outputs:[{beef, outputIndex, context?}]} JSON (or compact form) with BEEF sufficient to reconstruct each output.
- Assumptions: Caller supplies trusted ChainView/PackagePolicy; JSON uses the SPV package subject txid.
- Verdict: PARTIALLY_SATISFIED

## BRC-0024-R009
- Requirement: Step 5: the node MAY instead return application/octet-stream encoding count of outpoints, per-output txid/index/context-length/context, followed by a shared BEEF sufficient to reconstruct the outputs.
- Host responsibilities: If offering the MAY form, emit count/entries/shared-BEEF in the agreed layout and sufficient BEEF to reconstruct every entry.
- Assumptions: Compact producers use the BRC-178 CompactSize layout with display-order txids, as in ts-sdk OverlayExpress.
- Verdict: PARTIALLY_SATISFIED

## BRC-0024-R010
- Requirement: Each lookup service is assigned a service identifier by the overlay network node so multiple services can be installed simultaneously.
- Host responsibilities: Assign unique ls_ identifiers, install multiple services simultaneously, and route by identifier.
- Assumptions: The node host assigns ls_ identifiers and installs services concurrently.
- Verdict: INDETERMINATE

## BRC-0024-R011
- Requirement: For each service, the overlay node sends events when outputs are admitted and when they later become spent.
- Host responsibilities: Send admit and spend events to each service after committed transitions, in order.
- Assumptions: Hosts fan out committed admit/spend transitions to installed services.
- Verdict: INDETERMINATE

## BRC-0024-R012
- Requirement: Each service maintains its own storage/retrieval independently; a service is under no obligation to process events for all topics and may ignore events irrelevant to its indexing model.
- Host responsibilities: Service hosts maintain independent storage and document which topics/events they process.
- Assumptions: Service authors choose storage and topic relevance per their indexing model.
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0024-R013
- Requirement: Authentication, payment and additional policy checks MAY be layered on /lookup; baseline SDK interoperability does not require BRC-31 authentication or BRC-41 monetization for every lookup.
- Host responsibilities: Layer BRC-31/BRC-41 only as deployment policy; do not present baseline lookup as authenticated/paid.
- Assumptions: Any auth/payment layering is deployment facilitator policy.
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0024-R014
- Requirement: Developers should expose POST /lookup accepting {service, query} and returning output-list answers in JSON or compact octet-stream form; history-supporting services should preserve enough ancestry to satisfy BRC-64.
- Host responsibilities: Expose /lookup in either form, and preserve ancestry for history queries where offered.
- Assumptions: History services retain BEEF ancestry sufficient for BRC-64 traversal outside Bend.
- Verdict: PARTIALLY_SATISFIED

## BRC-0026-R001
- Requirement: Status note: some details below are historical; current SDK UHRP URLs encode the SHA-256 hash with Base58Check prefix ce00 (bare or uhrp:/uhrp:// accepted), resolution queries BRC-24 ls_uhrp with {uhrpUrl} expecting output-list, PushDrop fields carry download URL in field 3 and expiry in field 4, storage uses authenticated HTTP routes, and new overlay implementations should use BRC-87 tm_uhrp/ls_uhrp names.
- Host responsibilities: Host/overlay operators must implement Base58Check ce00 URL handling, ls_uhrp lookup, PushDrop reading, and storage HTTP routes if they claim the current profile.
- Assumptions: Hosts choose either the legacy token profile in the specification body or the current SDK profile in the status note; the pinned text does not align their field numbering.
- Verdict: PARTIALLY_SATISFIED

## BRC-0026-R002
- Requirement: Abstract/motivation: UHRP enables content hosts to advertise file availability with UTXO tokens tracked by overlay nodes, providing resilience to single points of failure because multiple entities can be paid to keep content available even if one host is offline.
- Host responsibilities: Overlay/host operators, not Bend, must provide redundant hosts and paid availability.
- Assumptions: (none)
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0026-R003
- Requirement: An advertisement token comprises a Bitcoin UTXO whose locking script contains, in order, the host public key, OP_CHECKSIG, the protocol prefix, the host address, the 32-byte content hash, the HTTPS URL, expiryTime, contentLength, and the host signature.
- Host responsibilities: Host wallet/overlay code must construct the actual UTXO locking script (public key + OP_CHECKSIG + PushDrop fields) and submit it; Bend validates only the field record.
- Assumptions: The Bend record is a grammar boundary for advert fields, not a UTXO locking-script parser.
- Verdict: PARTIALLY_SATISFIED

## BRC-0026-R005
- Requirement: The address field is the base58 version of the address corresponding to the host public key in the token.
- Host responsibilities: Host must Base58Check-decode the address, verify version/checksum/network, and bind it to the host public key before treating an advert as authentic.
- Assumptions: BRC-26 pins no address grammar beyond 'base58 version of the address corresponding to <public key>'; correspondence therefore requires a host key the record does not carry.
- Verdict: PARTIALLY_SATISFIED

## BRC-0026-R006
- Requirement: The hash field is the next 32 bytes, the SHA-256 hash of the content being advertised.
- Host responsibilities: A resolver/fetch host must check SHA-256(fetched bytes) == hash and byte length == contentLength before serving content as the advertised file.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0026-R007
- Requirement: The url field is the HTTPS URL where the host advertises that the content is available for download.
- Host responsibilities: Host resolver must apply its own URL policy (allowlisted hosts, redirects, size limits) before fetching; Bend checks scheme shape only.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0026-R008
- Requirement: expiryTime and contentLength are UTF-8 encoded decimal integers representing the Unix timestamp of expiry and the byte length of the content respectively.
- Host responsibilities: Hosts must interpret expiry against a trusted clock at resolution time and bind contentLength to fetched bytes; Bend supplies only checked decimal parsing.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0026-R009
- Requirement: The locking script begins with the host public key followed by OP_CHECKSIG, ensuring that if the token becomes spent a signature was made using the host private key.
- Host responsibilities: Host wallet must build/parse the locking script with host key + OP_CHECKSIG and must not treat a field record as proof of spend authorisation.
- Assumptions: Token UTXOs exist on-chain; Bend sees only field records unless a host script parser is supplied.
- Verdict: INDETERMINATE

## BRC-0026-R010
- Requirement: The signature is a digital signature over the concatenated fields, made from the host public key.
- Host responsibilities: Host verifier must verify the signature with the host public key over the exact concatenated fields before trusting the advert; Bend acceptance must never be presented as authentication.
- Assumptions: Field concatenation order must be fixed by the host script layer; BRC-26 does not define byte-level concatenation separators.
- Verdict: PARTIALLY_SATISFIED

## BRC-0026-R011
- Requirement: Upon creation and submission of an advertisement to a BRC-22 overlay node (historical UHRP topic; current SDK lookup service ls_uhrp), the node tracks the UTXO and facilitates lookup via a BRC-24 lookup service.
- Host responsibilities: Overlay node operators must run the topic manager/lookup service; wallet/host clients must submit adverts and query ls_uhrp (current) or the legacy provider.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0026-R012
- Requirement: If the advertisement token ever becomes spent, the advertisement is canceled (any revocation justification in the spending transaction is beyond this document).
- Host responsibilities: Overlay nodes must watch token spends and cancel adverts; resolvers must not serve spent-token adverts as live.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0026-R013
- Requirement: The deprecated NanoSeek, NanoStore-Publisher, and uhrp-url tools have been superseded by StorageDownloader, StorageUploader, and StorageUtils in the maintained @bsv/sdk package.
- Host responsibilities: Hosts needing UHRP download/upload must integrate the external SDK helpers or an equivalent host implementation.
- Assumptions: (none)
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0028-R001
- Requirement: P2P Transactions capability discovery: the Paymail provider's .well-known/bsvalias document must declare capabilities.5f1323cddf31 as the receive-rawtx URL, and that field contains the URL where the sender must POST transaction data.
- Host responsibilities: Fetch SRV target/port, GET https://<target>:<port>/.well-known/bsvalias, extract capabilities.5f1323cddf31, and POST to it; Bend validates only supplied records.
- Assumptions: Provider hosts the .well-known document; sender hosts perform SRV+GET discovery before any Bend validation of the returned URL.
- Verdict: INDETERMINATE

## BRC-0028-R002
- Requirement: P2P Transactions client request: the sender must replace {alias} and {domain.tld} placeholders in the capabilities.5f1323cddf31 URI template with a valid Paymail handle, then POST {hex, metadata{sender,pubkey,signature,note?}, reference}.
- Host responsibilities: Substitute a validated handle into both placeholders, POST the exact JSON body shape, and surface non-2xx/signature failures without treating a constructed body as sent.
- Assumptions: Host performs template substitution and POST; JSON decoding to typed records happens before Bend.
- Verdict: PARTIALLY_SATISFIED

## BRC-0028-R003
- Requirement: Remittance metadata in the rawtx POST carries sender_paymail, sender_public_key, and signature_of_txid (note optional); the signature must be the sender's signature over the txid, bound to that sender/pubkey.
- Host responsibilities: Verify signature_of_txid under metadata.pubkey bound to metadata.sender before treating the POST as authenticated sender evidence; never accept nonempty-string as a signature.
- Assumptions: BRC-28 does not pin a signature encoding/preimage beyond 'signature_of_txid'; any verifier must document the exact digest/encoding it accepts.
- Verdict: PARTIALLY_SATISFIED

## BRC-0028-R004
- Requirement: P2P Transactions server response: the server must validate the transaction and respond with the accepted txid and an optional human-readable note.
- Host responsibilities: Validate the raw transaction fully, respond only with that transaction's txid, and let clients recompute txid from hex instead of trusting the response string.
- Assumptions: The host server performs full transaction validation/broadcast; Bend checks supplied response shape.
- Verdict: PARTIALLY_SATISFIED

## BRC-0028-R005
- Requirement: P2P Payment Destination capability discovery: the provider's .well-known/bsvalias must declare capabilities.2a40af698840 as the payment-destination URL where the sender must POST the required satoshis.
- Host responsibilities: Extract capabilities.2a40af698840 from the well-known document, substitute the handle, and POST satoshis; treat missing/non-HTTPS values as discovery failure.
- Assumptions: Host discovery (SRV + well-known GET) precedes any Bend destination-response validation.
- Verdict: INDETERMINATE

## BRC-0028-R006
- Requirement: P2P Payment Destination client request: the sender must replace {alias}/{domain.tld} placeholders in the capabilities.2a40af698840 template with a valid Paymail handle, then POST {satoshis: <number_of_satoshis>}.
- Host responsibilities: Substitute validated handle, POST exactly {satoshis}, and retain the requested amount as the expectation the response must sum to (R007).
- Assumptions: satoshis is a JSON number in the POST body; a Bend model would use checked U64 with an explicit zero/overflow policy.
- Verdict: INDETERMINATE

## BRC-0028-R007
- Requirement: P2P Payment Destination server response: the server must generate outputs for the payment and respond {outputs[{script,satoshis}], reference}; outputs must pay the requested satoshis total to valid locking scripts under the returned reference.
- Host responsibilities: Generate outputs summing to the requested satoshis with parseable locking scripts; clients must verify sum+script validity before constructing payment.
- Assumptions: Requested total is the R006 satoshis; a correct client must not pay a destination result whose outputs do not sum to it.
- Verdict: PARTIALLY_SATISFIED

## BRC-0028-R008
- Requirement: Paymail address format <alias>@<domain.tld> must contain only alphanumeric characters, periods and hyphens, with @ separating alias from domain.
- Host responsibilities: Validate alias and domain against the BRC-28 charset (exactly one @ as separator) before template substitution; do not silently apply BRC-235 stricter rules to BRC-28 handles without documenting it.
- Assumptions: BRC-28 text (alnum+period+hyphen, '@' separator) is the authority here; BRC-235 lowercase/32-char rules are a stricter neighbouring profile, not this clause.
- Verdict: PARTIALLY_SATISFIED

## BRC-0028-R009
- Requirement: Paymail host discovery uses SRV records: Service _bsvalias, Proto _tcp, Name <domain>.<tld>., TTL 3600 (recommended), Class IN, Priority 10, Weight 10, Port 443, Target <endpoint-discovery-host>; owners can delegate via such a record.
- Host responsibilities: Publish/query _bsvalias._tcp SRV for <domain>., honour priority/weight/port, and fail closed on missing/malformed records instead of falling back to the mail domain.
- Assumptions: Record values are provider-published facts; clients must select by the tabled service/proto and validate port/target form.
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0028-R010
- Requirement: Capability discovery location should be https://<host-discovery-target>:<host-discovery-port>/.well-known/bsvalias; the file carries capabilities with {alias}/{domain.tld} template strings which clients should replace with the Paymail address components.
- Host responsibilities: Construct the well-known URL from the SRV target/port (or a configured fixed host), GET it, and replace template strings only with a validated handle (R008).
- Assumptions: SHOULD-strength location: hosts may use a fixed host instead (pay_identifiers comment allows 'or a fixed host'), but template replacement remains required by R002/R006.
- Verdict: INDETERMINATE

## BRC-0028-R011
- Requirement: Capability discovery client flow: after retrieving a Target:Port pair from host discovery, the client constructs HTTP GET https://<target>:<port>/.well-known/bsvalias, whose successful response provides the configuration for the Paymail service/protocols.
- Host responsibilities: Perform the GET only to the SRV-derived target/port, require success status, and hand the parsed document to Bend validation before any POST.
- Assumptions: Successful-response handling (status, content type, JSON shape) is the host's; Bend should validate the parsed capabilities record.
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0028-R012
- Requirement: Listed implementations (Money Button Express Paymail, Money Button Paymail Client, deprecated AtFinder) are cited as existing Paymail server/client implementations.
- Host responsibilities: Integrators needing interop must qualify the external server/client separately; this repo must not imply they are covered by Bend fixtures.
- Assumptions: The list is informative provenance, not a conformance claim by this repository.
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

## BRC-0030-R002
- Requirement: The EF marker lets a supporting library recognize extended format; a non-supporting library reads the transaction as 0 inputs, 0 outputs and a future nLocktime, so EF can in no way be recognized as a valid (partial) transaction by legacy software.
- Host responsibilities: Integrators must explicitly dispatch on the EF marker (EfBytes or multicast sniffing); feeding EF bytes to raw-only parsers silently misparses by design.
- Assumptions: Legacy parsers behave as the spec describes (0-in/0-out/future locktime reading); Bend cannot verify third-party parsers.
- Verdict: PARTIALLY_SATISFIED

## BRC-0030-R004
- Requirement: Each EF input appends, after the sequence number: previous TX satoshi output (8 bytes), previous TX script length (VarInt), previous TX locking script.
- Host responsibilities: Callers constructing EfInputBytes for serialization must supply exactly-8-byte prev_satoshis.
- Assumptions: prev_satoshis is an opaque 8-byte little-endian payload end-to-end; no Nat conversion.
- Verdict: SATISFIED

## BRC-0030-R005
- Requirement: Counters are positive-integer VarInts of 1-9 bytes and locktime is 4 bytes (final only under the stated sequence condition), per the current-format and EF tables.
- Host responsibilities: Consumers needing positivity/money validity must call deserialize_transaction (or validate the raw projection); deserialize_checked alone is syntax-only by design.
- Assumptions: The tables are descriptive (no MUST language in BRC-30); syntax-vs-semantic separation is the module's stated boundary (line 52).
- Verdict: PARTIALLY_SATISFIED

## BRC-0030-R006
- Requirement: Purpose: carrying each input's previous satoshi amount and locking script in-band lets a broadcast service validate signatures and fees (almost) in full without contacting a node/indexer for the spent UTXOs.
- Host responsibilities: Consumers must cross-check carried prev amount/script against verified source transactions before trusting fee/signature validation; EF data is a claim, not evidence.
- Assumptions: Broadcast-service validation (fee quote, signature replay, UTXO authenticity) is a host service built on the codec plus SPV/script checks.
- Verdict: PARTIALLY_SATISFIED

## BRC-0031-R001
- Requirement: Status note: BRC-31 is the Authrite-era predecessor to the current mutual-authentication specifications; BRC-103 (HTTP transport BRC-104) specifies current @bsv/sdk peer authentication, new integrations should reference BRC-103/BRC-104, and Authrite package references and BRC-53/BRC-56 dependencies are retained only for historical context.
- Host responsibilities: New integrations must use BRC-103/BRC-104 (see BRC-0103/BRC-0104 reviews); any BRC-31 use is legacy interop only.
- Assumptions: Assessed on BRC-31's own pinned terms as instructed; supersession is taken only from the pinned Status Note (L15-19) and Implementations section (L408-411), which say new integrations should reference BRC-103/BRC-104 and Authrite packages have been superseded.
- Verdict: PARTIALLY_SATISFIED

## BRC-0031-R002
- Requirement: Nonce structure is a 256-bit number converted to a base64 string, generated randomly by each party (Alice, Bob, and per general message).
- Host responsibilities: Generate each nonce with a CSPRNG (256-bit), never reuse a nonce for a new handshake/message, and hand Bend the exact base64 string carried on the wire.
- Assumptions: Host supplies CSPRNG nonces; Bend validates only that a presented nonce string is canonical base64 of 32 bytes.
- Verdict: PARTIALLY_SATISFIED

## BRC-0031-R003
- Requirement: RequestedCertificateSet = {certifiers: RequestedCertificateCertifierList of trusted PublicKey structures, types: RequestedCertificateTypeIDAndFieldList mapping CertificateTypeID (32-byte base64) to requested field names}.
- Host responsibilities: Preserve requested field names per type (Bend never sees them), and do not treat the 100-entry work bound as a protocol limit when reporting rejections.
- Assumptions: Hosts parse the JSON object into certifier-key strings and typeId strings plus field-name lists; Bend receives only the first two.
- Verdict: PARTIALLY_SATISFIED

## BRC-0031-R004
- Requirement: CertificateList is an array of Certificate structures (BRC-52 data structures incorporated by reference) given in response to a RequestedCertificateSet, carrying encrypted fields and verifier keyring material as in the BRC-52 examples.
- Host responsibilities: Parse CertificateList JSON into BRC-52 core records without altering signed bytes; carry verifier keyring entries separately and never feed master keyrings into a legacy exchange.
- Assumptions: The pinned BRC-52 text (incorporated by reference at L29) defines the certificate core; legacy example-only members (validationKey/keyring) are carried/decrypted by host/BRC-52 paths outside legacy_auth.bend.
- Verdict: PARTIALLY_SATISFIED

## BRC-0031-R005
- Requirement: Alice's initialRequest carries authrite version (currently '0.1'), messageType 'initialRequest', her identityKey, a randomly generated nonce, and optionally requestedCertificates; it is unsigned because Alice does not yet know Bob's identity public key.
- Host responsibilities: Never treat an accepted initialRequest as proof of Alice key control (it is unsigned by design); apply on-curve key validation before acting on identityKey.
- Assumptions: Host JSON adapter supplies version/messageType/identityKey/nonce strings verbatim; requestedCertificates field names remain host-side (R003).
- Verdict: PARTIALLY_SATISFIED

## BRC-0031-R006
- Requirement: Bob's initialResponse carries authrite '0.1', messageType 'initialResponse', Bob's identityKey and nonce, every certificate he holds matching Alice's requested type IDs issued by her trusted certifiers (certificates optional if none requested/held/wished), optionally requestedCertificates for Alice's future messages, and a signature per the Message Signing section.
- Host responsibilities: Include every held certificate matching requested typeIDs from Alice-trusted certifiers (subject to the pinned text's does-not-wish-to-provide discretion), attaching verifier keyrings only for requested fields; never attach master keyrings.
- Assumptions: Host holds Bob's certificates/keyrings, applies Alice's requested set (types, certifiers, fields) itself, and calls sign_initial_response for the signature.
- Verdict: PARTIALLY_SATISFIED

## BRC-0031-R007
- Requirement: Bob's initial signing: BRC-3 signature via BRC-43 security level 2, protocol 'authrite message signature', keyID '<alice_nonce> <bob_nonce>', counterparty Alice's public key; signed data is Alice's nonce concatenated with Bob's nonce.
- Host responsibilities: Supply the correct local private key and counterparty identity key; Bend derivation binds identity by pairwise child-key derivation, not by including identityKey in the signed preimage.
- Assumptions: Local private key and peer public key are host-supplied wallet inputs; nonces are the exact wire strings (keyID) and decoded bytes (preimage).
- Verdict: PARTIALLY_SATISFIED

## BRC-0031-R008
- Requirement: Bob's initial verification: Alice verifies the BRC-3 signature with the corresponding BRC-43 values (Bob as counterparty), then checks every provided certificate's subject equals Bob's identity public key, then checks certificate validity per BRC-52.
- Host responsibilities: Pass the nonce actually sent in initialRequest (not a wire-supplied echo), require certificates when policy demands them (empty list passes Bend), and refresh revocation observations.
- Assumptions: Host supplies Alice's private key, her original nonce, presented BRC-52 core records, trusted-certifier list and a fresh revocation view.
- Verdict: PARTIALLY_SATISFIED

## BRC-0031-R009
- Requirement: General messages (after initial exchange) generally carry authrite '0.1', sender identityKey, sender's random nonce, yourNonce (recipient's original nonce), certificates matching the counterparty's requested set from their trusted certifiers (optional), arbitrary payload, and signature; BRC-31 general messages carry no messageType field.
- Host responsibilities: Encode payload bytes (hex for Bend), set yourNonce from the stored session (never copy from the incoming message), and apply the certificate inclusion rule sender-side (R006).
- Assumptions: Host JSON/transport framing supplies the fields; Bend receives typed strings/bytes. 'Should generally have' wording in the pinned text is preserved as DEFINITION strength.
- Verdict: PARTIALLY_SATISFIED

## BRC-0031-R010
- Requirement: General signing: BRC-3 signature via BRC-43 level 2, protocol 'authrite message signature', keyID '<counterparty_original_nonce> <sender_nonce>', counterparty recipient's public key; signed data is the message payload.
- Host responsibilities: Generate a fresh sender nonce per message and never reuse (nonce,keyID,payload) triples; Bend signing is deterministic given inputs and has no freshness state.
- Assumptions: Sender nonce is fresh per general message (host RNG, R002); yourNonce is copied from stored session state.
- Verdict: PARTIALLY_SATISFIED

## BRC-0031-R011
- Requirement: General verification: recipient verifies the BRC-3 signature with corresponding values (sender as counterparty), then checks every certificate subject equals sender identityKey and certificate validity per BRC-52.
- Host responsibilities: Always pass Some(stored_nonce) as expected_your_nonce and consume sender nonces in a session store; require certificates per policy (empty list passes Bend).
- Assumptions: Host supplies recipient private key, stored expected yourNonce, presented certificates and trust/revocation policy.
- Verdict: PARTIALLY_SATISFIED

## BRC-0031-R012
- Requirement: Recipient should ensure the general message yourNonce was originally generated by them if they rely on it during verification.
- Host responsibilities: Mint/store nonces per peer session, pass Some(expected) always, consume each sender nonce once (atomic publish of successor state), and expire sessions by host policy.
- Assumptions: Host session manager mints nonces, remembers (peer, yourNonce, sender nonces used), and passes Some(stored) as expected_your_nonce on every general verification.
- Verdict: PARTIALLY_SATISFIED

## BRC-0031-R013
- Requirement: JSON message example: when JSON is used, a payload can simply be added to the Authrite JSON object (authrite, identityKey, nonce, yourNonce, certificates, payload, signature).
- Host responsibilities: Provide JSON (de)serialisation mapping object members to Bend arguments without altering payload bytes or nonce strings; reject unknown/extra members by deployment policy.
- Assumptions: JSON is one possible general-message encoding; the pinned text gives it as an example ('when JSON is used'), not a mandated wire format.
- Verdict: PARTIALLY_SATISFIED

## BRC-0031-R014
- Requirement: HTTP example: over HTTP, X-Authrite-* headers (version, identity key, nonce, yourNonce, certificates, signature) can be added; the signature is created over the HTTP body, or the URL can be signed if there is no body.
- Host responsibilities: Map X-Authrite-* headers to Bend arguments, sign/verify the exact body bytes (or a documented canonical URL when no body), and enforce replay/session rules host-side (R012).
- Assumptions: HTTP is an example transport; the pinned text does not canonicalise the URL form, header encoding, or which headers (if any) enter the BRC-43 invoice beyond the general-message keyID rule.
- Verdict: PARTIALLY_SATISFIED

## BRC-0031-R015
- Requirement: Certificate inclusion re-scoping (Alice trigger): Alice sends a new initialRequest with her updated RequestedCertificateSet, and Bob should reflect the update for future communications (certificates/fields/trusted certifiers can be added or removed).
- Host responsibilities: On a new initialRequest, atomically replace the peer's stored requested set (and rotate/invalidate old nonces) before sending further certificates.
- Assumptions: Host session manager stores each peer's current RequestedCertificateSet and stamps future general messages accordingly.
- Verdict: PARTIALLY_SATISFIED

## BRC-0031-R016
- Requirement: Certificate inclusion re-scoping (Bob trigger): Bob must return an error asking Alice to send a new initialRequest, as a JSON object {authrite:'0.1', messageType:'rescopingTrigger', message:'Send a new initialRequest message to re-scope required certificates, fields and/or trusted certifiers.'}.
- Host responsibilities: Emit the trigger instead of a normal response when re-scoping is required; use the pinned message text for SDK interop.
- Assumptions: Host responder, upon needing re-scoping, emits the JSON object and waits for Alice's new initialRequest (R015).
- Verdict: PARTIALLY_SATISFIED

## BRC-0031-R017
- Requirement: After signature and BRC-52 validity checks, the verifier decrypts certificate fields with the provided keys (overview: 'validates his signature, checks that the certified key matches his identity public key, and decrypts certificate fields with provided keys'), trusting only disclosed fields.
- Host responsibilities: Decrypt only fields that were requested (R003), only after Bend subject/signature/trust acceptance, only with keyring entries wrapped for this verifier; reject presented certificates whose requested fields cannot be decrypted/were not requested.
- Assumptions: Host/BRC-52 wallet layer holds verifier keyring entries and decrypts requested fields after Bend accepts the certificates; requested field names are host-side (R003).
- Verdict: PARTIALLY_SATISFIED

## BRC-0031-R018
- Requirement: Mutual authentication property: the initial exchange establishes an authenticated channel only as each party's signed messages are verified — Alice's initialRequest is unsigned (she cannot yet sign for Bob), so Bob's identity is authenticated by initialResponse while Alice's claimed identity remains unproved until her first signed follow-up (general/certificate-bearing message).
- Host responsibilities: Track pending vs authenticated peer state host-side; never release certificates or trust identityKey claims from an unsigned initialRequest; complete mutual auth only after each side's signed message verifies.
- Assumptions: Responder host withholds certificate release (and any privileged handling) until the initiator's first validly signed follow-up; initiator host withholds privileged actions until initialResponse + certificate checks pass (R008).
- Verdict: PARTIALLY_SATISFIED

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

## BRC-0033-R001
- Requirement: PeerServ provides a message-box architecture and relay interface for exchange between two parties via a BRC-31 authenticated server, supporting offline recipients and federation without a single central server.
- Host responsibilities: Operate the authenticated relay server and message boxes; Bend validators only check record shapes handed over by the host.
- Assumptions: A host PeerServ server provides HTTPS transport, BRC-31 authentication and message-box storage.
- Verdict: PARTIALLY_SATISFIED

## BRC-0033-R002
- Requirement: The server enforces BRC-31 authentication and identifies senders and recipients by their identity keys.
- Host responsibilities: Enforce BRC-31 authentication on all requests and derive sender/recipient identity from the authenticated session, not from unauthenticated fields.
- Assumptions: The host server performs BRC-31 mutual authentication and binds requests to identity keys.
- Verdict: INDETERMINATE

## BRC-0033-R003
- Requirement: The server operates over HTTPS at an internet domain name, enforces BRC-31 authentication for all requests, and implements POST /sendMessage, POST /listMessages and POST /acknowledgeMessage.
- Host responsibilities: Serve the three endpoints over HTTPS with BRC-31 auth on every request; map JSON to/from Bend decisions.
- Assumptions: A host deployment terminates HTTPS, authenticates, routes the three POST endpoints and decodes JSON into Bend decision inputs.
- Verdict: INDETERMINATE

## BRC-0033-R004
- Requirement: POST /sendMessage takes message.recipient as the recipient's public key string.
- Host responsibilities: Decode the JSON string field faithfully; optionally run on-curve verification before storing.
- Assumptions: Recipient is a compressed secp256k1 identity public key in lowercase hex, as in the spec example.
- Verdict: PARTIALLY_SATISFIED

## BRC-0033-R005
- Requirement: POST /sendMessage takes message.messageBox as the name of the recipient's message box.
- Host responsibilities: Route by (recipient, messageBox) in host storage; reject or bound names per disclosed local policy.
- Assumptions: ts-stack MAX_MESSAGE_BOX_BYTES=128 is adopted as a local work/resource bound, disclosed as non-spec policy.
- Verdict: PARTIALLY_SATISFIED

## BRC-0033-R006
- Requirement: POST /sendMessage takes message.body as the content of the message.
- Host responsibilities: Store/forward body bytes opaquely; enforce disclosed local size policy at the server.
- Assumptions: ts-stack body bound adopted as local resource policy, disclosed in the relay ledger.
- Verdict: PARTIALLY_SATISFIED

## BRC-0033-R007
- Requirement: POST /sendMessage responds with a status string (example: success).
- Host responsibilities: Emit {status:"success"} only after the message is stored; map Bend rejections to suitable HTTP errors host-side.
- Assumptions: "success" is the only success status string in the JSON profile.
- Verdict: PARTIALLY_SATISFIED

## BRC-0033-R008
- Requirement: POST /listMessages takes messageBox, the name of the message box to retrieve messages from.
- Host responsibilities: Authenticate, then list only the caller's messages in the named box.
- Assumptions: Host scopes listing to the authenticated recipient's box; Bend sees only the box name string.
- Verdict: PARTIALLY_SATISFIED

## BRC-0033-R009
- Requirement: POST /listMessages responds with status, messages[].messageId (integer), messages[].body and messages[].sender (sender public key).
- Host responsibilities: List stored messages with server-assigned integer ids, authenticated sender keys and bodies; convert ids faithfully for Bend checks.
- Assumptions: Host adapter renders JSON integer ids as canonical decimal strings before calling Bend, and rejects non-JSON-safe magnitudes itself.
- Verdict: PARTIALLY_SATISFIED

## BRC-0033-R010
- Requirement: POST /acknowledgeMessage takes messageIds, an array of message IDs to acknowledge.
- Host responsibilities: Validate the array via brc33_ack_decision, then delete only the authenticated caller's matching messages.
- Assumptions: Ids arrive as canonical decimal strings via the disclosed handover (R009).
- Verdict: PARTIALLY_SATISFIED

## BRC-0033-R011
- Requirement: After acknowledgment, the server deletes a message.
- Host responsibilities: Delete acknowledged messages, ensure they no longer list, and only then return success status.
- Assumptions: The host server deletes acknowledged messages from the recipient's box before/while responding success.
- Verdict: INDETERMINATE

## BRC-0033-R012
- Requirement: POST /acknowledgeMessage responds with a status string (example: success).
- Host responsibilities: Return {status:"success"} only after deletion; otherwise a non-success outcome the client must not read as deleted.
- Assumptions: Success on ack means the listed messages were deleted for this recipient.
- Verdict: PARTIALLY_SATISFIED

## BRC-0033-R013
- Requirement: Message authenticity/digital signatures are left to higher-level protocols; all parties use BRC-31 authentication with the server, and exchanged messages could form a second-layer BRC-31 channel between the users.
- Host responsibilities: Authenticate parties to the server via BRC-31; do not claim message authenticity from transport alone.
- Assumptions: Higher-level protocols (BRC-43/77/78 etc.) provide any end-to-end authenticity; the relay server is trusted for transport association only.
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0033-R014
- Requirement: BRC-34 defines how multiple servers discover and route messages to one another via an overlay network, enabling exchange between parties not using the same server.
- Host responsibilities: Implement BRC-34 discovery/routing between PeerServ servers; BRC-33 endpoints alone do not federate.
- Assumptions: Federated deployments implement BRC-34 PHIP tokens/routing between servers.
- Verdict: INDETERMINATE

## BRC-0033-R015
- Requirement: Monetization MAY be introduced by future specifications via BRC-41 as a drop-in replacement for BRC-31 when servers relay/synchronize, with operators setting price and participants choosing servers.
- Host responsibilities: Operators choose pricing/facilitators; clients choose servers; Bend record shapes remain unchanged.
- Assumptions: Monetization, if deployed, replaces/augments BRC-31 at the transport facilitator layer.
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0033-R016
- Requirement: The messaging system is for transport, not long-term storage or a reliable message list; once a recipient receives a message they should store/act on it and then acknowledge it, removing it from the server.
- Host responsibilities: Clients: store/act then ack. Servers: do not present boxes as durable archives; disclose retention/eviction.
- Assumptions: Recipients persist messages locally before acknowledging; servers may evict unacked messages under local policy.
- Verdict: INDETERMINATE

## BRC-0033-R017
- Requirement: The message relay architecture has been implemented in the PeerServ API created by the Babbage Team (external deployment).
- Host responsibilities: Operators of any external PeerServ deployment own auth, storage, deletion and availability claims.
- Assumptions: The external Babbage PeerServ deployment, if used, must independently satisfy R002-R012.
- Verdict: INDETERMINATE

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

## BRC-0037-R001
- Requirement: A BRC-37 object is a BRC-36 object extended with basket (required: the basket with which the outpoint is associated) and customInstructions (optional: basket-defined custom instructions associated with the outpoint).
- Host responsibilities: Compose the BRC-36 base fields (including lockingScript when present) with the BasketAssociation record and frame the portable JSON object; Bend validates host-decoded typed records only.
- Assumptions: BRC-36 base-object validity (Atomic BEEF tx, script/satoshis binding) is owned by the BRC-36 review; this record checks only nonempty tx_payload.; BRC-46 basket-name normalization is accepted local policy for the basket field; BRC-37 text itself states no name rules.
- Verdict: PARTIALLY_SATISFIED

## BRC-0037-R002
- Requirement: The basket field identifies the basket context in which the output is to be interpreted.
- Host responsibilities: Interpret outputs according to the named basket's documented protocol; never infer basket semantics from the name string alone.
- Assumptions: Each named basket has host/protocol documentation giving the context meaning (see R007); Bend accepts any BRC-46-valid name.
- Verdict: PARTIALLY_SATISFIED

## BRC-0037-R003
- Requirement: The meaning of customInstructions is determined by the named basket; BRC-37 defines no universal schema for customInstructions and does not require every basket to use customInstructions.
- Host responsibilities: Hosts defining a basket document and parse only that basket's instruction format; unknown formats must not be rejected for shape reasons at the BRC-37 layer.
- Assumptions: Basket-specific instruction schemas live in the basket protocol/host layer (R007); Bend must not invent one.
- Verdict: SATISFIED

## BRC-0037-R004
- Requirement: Software that understands a basket's semantics may interpret the corresponding customInstructions; software that does not understand that basket may still transport or store the value unchanged.
- Host responsibilities: Transport/store unknown customInstructions byte-for-byte; interpret only baskets whose semantics the host implements.
- Assumptions: Hosts that do not understand a basket pass the opaque value through their own framing unchanged.
- Verdict: PARTIALLY_SATISFIED

## BRC-0037-R006
- Requirement: Implementations should preserve unknown customInstructions values unchanged when transporting or storing BRC-37 objects.
- Host responsibilities: Transport/store hosts must not parse, cap (beyond an explicitly applicable profile limit), or re-encode unknown customInstructions; wallet hosts must surface any cap as an error, never silent truncation.
- Assumptions: The BRC-100 1000-byte customInstructions cap is legitimate wallet policy on wallet surfaces; pure BRC-37 transport has no stated cap.
- Verdict: PARTIALLY_SATISFIED

## BRC-0037-R007
- Requirement: Basket-specific semantics should be defined in the protocol or implementation documentation for that basket.
- Host responsibilities: Basket protocol authors publish the customInstructions format and interpretation rules; wallets must not invent semantics for undocumented baskets.
- Assumptions: Each basket in use has protocol documentation (e.g. BRC-147/150 for 1sat, BRC-29-derived default-basket conventions) accessible to interpreting software.
- Verdict: INDETERMINATE

## BRC-0037-R008
- Requirement: Implementations should avoid treating BRC-37 as a general container for arbitrary wallet-internal state.
- Host responsibilities: Hosts must keep wallet state in wallet surfaces; customInstructions carries only basket-defined interpretation data.
- Assumptions: Wallet-internal state is carried by BRC-38/BRC-46/BRC-100 surfaces, not stuffed into customInstructions.
- Verdict: SATISFIED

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

## BRC-0045-R002
- Requirement: Scripts define the conditions under which UTXOs can be spent; these conditions form the essence of token transfer rules.
- Host responsibilities: Hosts supply source outputs/scripts and verification policy; Bend validates spends against supplied sources.
- Assumptions: 'Scripts define spend conditions' is discharged by general Bitcoin script validation, owned by other BRC reviews.
- Verdict: PARTIALLY_SATISFIED

## BRC-0045-R003
- Requirement: Transaction parties need only validate transactions pertinent to them, without comprehensive trusted indexing or chain-scanning systems.
- Host responsibilities: Hosts supply trusted chain view/anchors and complete packages; Bend verifies packages relative to that view and fails closed on untrusted anchors.
- Assumptions: A trusted canonical header view/anchor is supplied by the host; package completeness is the sender's duty.
- Verdict: PARTIALLY_SATISFIED

## BRC-0045-R004
- Requirement: The BRC-9 SPV process enables recipients to verify transfers quickly without requiring the entire blockchain's download.
- Host responsibilities: Hosts supply anchors/headers and packages; download/timeliness characteristics are deployment facts.
- Assumptions: BRC-9 pinned text (separately reviewed) defines the SPV process this sentence cites.
- Verdict: INDETERMINATE

## BRC-0045-R005
- Requirement: Each UTXO can only be spent once; miners prevent double-spending by verifying no UTXO is duplicated or spent twice.
- Host responsibilities: Chain/miners prevent network double-spends; hosts must not present package-local checks as chain-wide finality.
- Assumptions: Miner/consensus enforcement is external; Bend checks packages relative to a trusted view.
- Verdict: PARTIALLY_SATISFIED

## BRC-0046-R001
- Requirement: New implementations MUST use BRC-100 createAction, internalizeAction, listOutputs and relinquishOutput semantics for basket operations; the historical BRC-1/BRC-8 fields includeEnvelope, amount, txid, vout, outputScript and envelope are deprecated in this context.
- Host responsibilities: Supply WalletEngineContext (state, draft context, output/action rows, permission decision, SPV view) and commit returned state atomically; authorize the exact origin/basket/outpoint before consumer relinquish calls.
- Assumptions: BRC-1/BRC-8 legacy message shapes in the pinned text are superseded by BRC-100 (pinned lines 15-17).
- Verdict: PARTIALLY_SATISFIED

## BRC-0046-R002
- Requirement: Basket names in current BRC-100 implementations are normalized by trimming whitespace and lowercasing, and must be between 1 and 300 UTF-8 bytes.
- Host responsibilities: Wallet shells normalize or reject basket names before calling Bend (native-c basket_brc100_valid wallet_actions.c lines 50-67; extension checkApplicationBasket brc100.mjs lines 95-110 both enforce the same 5..300 ASCII intersection).
- Assumptions: BRC-100 prose (5..400) conflicts with BRC-46 (1..300 UTF-8); Bend documents choosing the intersection (interface100.bend lines 1211-1227).
- Verdict: PARTIALLY_SATISFIED

## BRC-0046-R003
- Requirement: Basket names beginning with 'p ' are reserved for future or installed permission modules (BRC-99); wallets may also reserve implementation-internal admin basket names and deny non-admin access to them.
- Host responsibilities: Hosts must not bypass Bend validation when storing basket associations and must enforce admin-basket restrictions for internal baskets.
- Assumptions: No BRC-99 permission module is installed in the audited wallet shells, so reservation-by-rejection is the operative behavior.
- Verdict: PARTIALLY_SATISFIED

## BRC-0046-R004
- Requirement: Applications insert new transaction outputs into baskets by providing 'basket' on a BRC-100 createAction output; optional customInstructions are retained as application metadata for later spending and optional tags support filtering/categorization within the basket.
- Host responsibilities: Build drafts whose basket/tags/customInstructions exactly match the authorized createAction request; persist TrackedOutput metadata atomically with the signed state transition.
- Assumptions: Wallet shells build the ActionDraftContext/DraftOutputSpec list from the same BRC-100 request (JS runtime create path; native native_spend).
- Verdict: PARTIALLY_SATISFIED

## BRC-0046-R005
- Requirement: Applications or services can import an existing Atomic BEEF transaction using BRC-100 internalizeAction, inserting a specific output into a basket via output metadata with protocol 'basket insertion' (the only current internalizeAction protocols are 'wallet payment' and 'basket insertion').
- Host responsibilities: Supply the identity key and chain view; enforce origin permission for basket insertion (interface resource_permissions insertion baskets, lines 5225-5232).
- Assumptions: Host supplies wallet identity private key, trusted ChainView and SPV policy; Atomic BEEF subject admission is verified in Bend before any basket insertion commits.
- Verdict: PARTIALLY_SATISFIED

## BRC-0046-R006
- Requirement: listOutputs accepts required basket plus optional tags, tagQueryMode (any/all, default any), include (locking scripts/entire transactions), includeCustomInstructions, includeTags, includeLabels, limit (current validation defaults to 10), offset (negative offsets count back from the end) and seekPermission (defaults to true).
- Host responsibilities: Materialize seekPermission/limit defaults at the wallet policy layer; supply rows in stable order.
- Assumptions: Host supplies OutputRows in stable oldest-first storage order; negative offset is represented as OffsetFromNewest in the typed Bend interface.
- Verdict: SATISFIED

## BRC-0046-R007
- Requirement: The BRC-100 listOutputs response contains totalOutputs and outputs with outpoint, satoshis, optional lockingScript, spendable, optional customInstructions and optional tags; when include is 'entire transactions' the response may also contain BEEF data needed to validate the returned outputs.
- Host responsibilities: Supply ListingEvidence and tracked metadata for entire-transaction pages; fail if a nonempty page lacks matching transactions (Bend returns ERR_OUTPUT_BEEF).
- Assumptions: Host supplies tracked outputs, action rows for labels, BEEF evidence and chain view; Bend validates the projection and page binding.
- Verdict: PARTIALLY_SATISFIED

## BRC-0046-R008
- Requirement: listOutputs filters by basket and optional tags with tagQueryMode any/all, and returns optional locking scripts, custom instructions, tags and containing-action labels only when the corresponding include options are set.
- Host responsibilities: Supply rows with correct basket/tags/spendable classification.
- Assumptions: Absent tags filter = no filtering; present empty tag list matches nothing at queries100 layer (tags_match_opt lines 788-797), while the interface layer maps an absent/empty option to None (opt_tags_filter lines 4549-4555).
- Verdict: SATISFIED

## BRC-0046-R009
- Requirement: Applications relinquish wallet tracking for a basketed output with BRC-100 relinquishOutput {basket, output}; relinquishment removes the wallet's basket tracking for the output and is not a Bitcoin spend by itself.
- Host responsibilities: Authorize the exact origin, basket and outpoint and commit the returned state atomically (wallet shells do this; raw consumer callers must).
- Assumptions: 'Removes basket tracking' is implemented as clearing the basket association while retaining the tracked output record unbasketted and unspent, consistent with the retained fixture oracle.
- Verdict: SATISFIED

## BRC-0046-R010
- Requirement: Wallets may require user authorization before allowing an originator to insert, list, or relinquish basket outputs, per BRC-116 grouped basket permissions, admin basket restrictions and P-basket module delegation.
- Host responsibilities: Authenticate origin, obtain/record user authorization per BRC-116, supply grants/events/ledger to Bend policy, and re-check after asynchronous evidence fetches.
- Assumptions: Wallet shells enforce origin approval (JS _requireApproval before/after consumer calls; native endpoint origin allow-list plus imported-output check for relinquish).
- Verdict: PARTIALLY_SATISFIED

## BRC-0046-R011
- Requirement: Spending an output stored in a basket removes it (abstract behavior carried into listOutputs/balance visibility).
- Host responsibilities: Mark spent outputs non-spendable atomically with broadcast/reconciliation and supply correct spendable flags to query rows.
- Assumptions: Spent outputs remain in WalletState with Spent status (not physically deleted); removal is visibility/selection removal via spendable=false.
- Verdict: PARTIALLY_SATISFIED

## BRC-0048-R004
- Requirement: The owner's public key is pushed after the drops and locked with OP_CHECKSIG
- Host responsibilities: Callers must construct SecPubKey via make_sec_key/sec_pubkey_ok; pushdrop_lock_bytes trusts the record shape
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0048-R005
- Requirement: The unlocking script comprises a digital signature from the owner's public key, enabling the owner to spend the token
- Host responsibilities: Spend authorization must be established by running generic Script CHECKSIG verification (SigOps/Interpreter) over the constructed unlocking script; the template alone confers none
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0048-R006
- Requirement: Each token output must contain at least one satoshi
- Host responsibilities: Wallet/tx builders must refuse zero-satoshi outputs carrying PushDrop locks
- Assumptions: The >=1 satoshi rule binds the transaction output carrying the PushDrop lock, which is outside the template type; the host/wallet assembling the transaction owns the amount.
- Verdict: PARTIALLY_SATISFIED

## BRC-0048-R008
- Requirement: This standard defines no specific token forms and no requirements for higher-order overlays' transfer/conveyance validation
- Host responsibilities: Overlay/token semantics must be defined and enforced by the overlay layer (BRC-22/24 etc.), never inferred from PushDrop recognition
- Assumptions: (none)
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0052-R003
- Requirement: Core certificate JSON: exactly the signed members type, serialNumber, subject, certifier, revocationOutpoint, fields (map name->encrypted value) and signature.
- Host responsibilities: Hosts parsing certificate JSON must accept exactly the core members (plus keyring extensions per context) and preserve field names/values verbatim into Bend records.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0052-R007
- Requirement: Historical field ordering: the TS reference orders Object.keys(fields) by host-locale localeCompare (stable, distinct-equal strings keep key order) - not UTF-8 byte order; reconstructing a preimage MUST reproduce the issuer's order and text and MUST NOT substitute another comparator; no single locale/comparator is designated canonical; JSON-only exchange SHOULD document the serialization environment, field-name schema and complete preimage vectors.
- Host responsibilities: Hosts exchanging JSON-only certificates must preserve issuer field order and text, document their collation environment/schema, and preferably retain original binary (R008).
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0052-R009
- Requirement: Enclosing formats: because the signature is the final unprefixed field, any enclosing binary protocol appending extension data MUST length-prefix the complete CertificateBinary first.
- Host responsibilities: Other enclosing protocols used by hosts must length-prefix CertificateBinary before appending data.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0052-R011
- Requirement: Signature verification: protocolID [2,'certificate signature'], keyID '<type> <serialNumber>', counterparty = certifier public key, data = same preimage, signature = DER bytes from the hex string; top-level JSON member order is not signed but field enumeration order can matter - JSON maps MUST NOT be assumed to preserve the preimage and stable JSON stringification MUST NOT be used as the preimage.
- Host responsibilities: Hosts must present canonical Base64 type/serial strings (or retained binary) so keyID reconstruction matches the issuer's.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0052-R012
- Requirement: Field encryption: each field independently uses a random 32-byte revelation key Kf, UTF-8 plaintext, AES-256-GCM, encoded Base64(IV||ciphertext||tag) with IV MUST be 32 bytes and tag MUST be 16 bytes, no AAD in the current reference; only the encrypted fields map is signed - plaintext, revelation keys, keyrings and decrypted caches MUST NOT be signed.
- Host responsibilities: Hosts must generate a fresh random 32-byte Kf and fresh 32-byte IV per field from a CSPRNG; Bend validates sizes only.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0052-R013
- Requirement: Keyring encryption: keyring values are BRC-2/BRC-100 encrypted 32-byte revelation keys, Base64(IV||ct||tag); protocolID [2,'certificate field encryption'] for both; master keyID = field name, verifier keyID = '<serialNumber> <fieldName>'; master counterparty is the party that must decrypt (normally certifier or subject by flow); verifier re-encryption is subject->verifier and verifier decryption uses counterparty=subject.
- Host responsibilities: Hosts must supply the correct master counterparty (certifier vs subject by flow) and the verifier/subject keys; Bend enforces the resulting cryptography.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0052-R015
- Requirement: Before storing/accepting a master certificate, a wallet SHOULD verify: core signature valid; master keyring covers every field; every master entry decrypts to a revelation key that decrypts its field.
- Host responsibilities: Hosts must not persist master certificates except through the validating admission path (or equivalent checks).
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0052-R016
- Requirement: Verifiable certificates: core plus verifier keyring for zero or more selected fields; 'keyring' MUST contain only fields present in fields, MAY be empty/omitted; verifier MUST verify the core signature before relying on any decrypted field and MUST decrypt only fields with keyring entries; proveCertificate returns keyringForVerifier while transmitted certificates use 'keyring'.
- Host responsibilities: Verifiers must check core signature and certifier trust (via Bend require paths) before relying on revealed plaintext; subjects must only wrap granted fields.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0052-R018
- Requirement: BRC-100 wallet-wire envelopes (proveCertificate submit/receive, listCertificates length-prefixing and optional keyring/verifier appends) do not change the BRC-52 core format.
- Host responsibilities: Hosts implementing BRC-100 wallet-wire certificate methods must wrap the unchanged BRC-52 core primitives in their method envelopes and must populate any optional proveCertificate result fields their BRC-100 surface promises.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0052-R019
- Requirement: Direct acquisition: the wallet MUST set/confirm subject as its own identity key before storage, MUST verify the signature, and MUST confirm the master keyring decrypts the fields before storing.
- Host responsibilities: Host must authenticate the keyring revealer for the exact signed bytes/origin and persist atomically after Bend validation succeeds.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0052-R020
- Requirement: Issuance acquisition: subject prepares encrypted fields + master keyring for the certifier, sends encrypted fields for signing, stores the returned core with its master keyring after verifying returned type, subject, certifier, fields, serial derivation, revocation outpoint and signature are acceptable for the issuance protocol in use.
- Host responsibilities: Issuance transports must authenticate the issuer for the exact response and supply the protocol's serial derivation, nonces and revocation evidence; Bend enforces the Toolbox profile checks.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0052-R021
- Requirement: Selective revelation procedure: verify requested names are a subset of certificate fields, decrypt master entries to Kf, re-encrypt each for the verifier under verifier parameters, and return keyringForVerifier or embedded 'keyring'.
- Host responsibilities: Hosts must construct disclosure grants from authenticated origin/verifier context; Bend re-validates the grant triple before revealing.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0052-R022
- Requirement: Revocation: if the revocation UTXO has been spent the certificate MUST be treated as revoked; the all-zero.0 sentinel disables UTXO revocation and verifiers MUST rely on the certificate type's policy.
- Host responsibilities: Hosts must supply current, authenticated observations for the exact signed outpoint and the certifier allowlist/type policy; Bend never infers trust from signature validity.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0052-R023
- Requirement: Certifiers SHOULD publish clear revocation monitoring, reissuance and key-compromise rules; on certifier key compromise SHOULD revoke affected certificates and reissue under a new certifier identity key.
- Host responsibilities: Certifiers should publish monitoring/reissuance/compromise handling; wallets must consume revocation evidence per R022.
- Assumptions: (none)
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0053-R001
- Requirement: BRC-53 is historical as an application-to-wallet method set: current certificate behaviour is BRC-100/BRC-52 (acquireCertificate, listCertificates, proveCertificate, relinquishCertificate) and legacy createCertificate/findCertificates naming is deprecated.
- Host responsibilities: W; a; l; l; e; t;  ; h; o; s; t; s;  ; m; u; s; t;  ; n; o; t;  ; e; x; p; o; s; e;  ; l; e; g; a; c; y;  ; c; r; e; a; t; e; C; e; r; t; i; f; i; c; a; t; e; /; f; i; n; d; C; e; r; t; i; f; i; c; a; t; e; s;  ; e; n; t; r; y; p; o; i; n; t; s; .
- Assumptions: C; u; r; r; e; n; t;  ; B; R; C; -; 1; 0; 0;  ; m; e; t; h; o; d;  ; n; a; m; e; s;  ; a; r; e;  ; t; h; e;  ; o; n; l; y;  ; i; n; t; e; r; o; p; e; r; a; b; l; e;  ; n; a; m; e; s; .
- Verdict: PARTIALLY_SATISFIED

## BRC-0053-R002
- Requirement: An application may request certificate creation by providing certificateType, fieldObject, certifierUrl and certifierPublicKey (current profile: acquireCertificate issuance args type/certifier/fields/certifierUrl).
- Host responsibilities: H; o; s; t;  ; s; u; p; p; l; i; e; s;  ; a; p; p; r; o; v; a; l;  ; p; o; l; i; c; y;  ; a; n; d;  ; (; f; o; r;  ; i; s; s; u; a; n; c; e; );  ; a; n;  ; a; u; t; h; e; n; t; i; c; a; t; e; d;  ; c; e; r; t; i; f; i; e; r;  ; t; r; a; n; s; p; o; r; t; .
- Assumptions: I; s; s; u; a; n; c; e;  ; a; c; q; u; i; s; i; t; i; o; n; P; r; o; t; o; c; o; l;  ; i; n;  ; t; h; e;  ; c; u; r; r; e; n; t;  ; p; r; o; f; i; l; e;  ; r; e; p; l; a; c; e; s;  ; t; h; e;  ; l; e; g; a; c; y;  ; p; a; r; a; m; e; t; e; r; -; o; n; l; y;  ; r; e; q; u; e; s; t; .
- Verdict: PARTIALLY_SATISFIED

## BRC-0053-R003
- Requirement: Legacy creation steps MUST be followed: initialise BRC-53 client with primary identity key, generate client nonce, POST /initialRequest, validate serialNumber/validationKey via nonces, BRC-2-encrypt fields and store concealed fields + revelation keyring, build CSR, POST /signCertificate, verify signed certificate, store it (current Toolbox profile: begin_issuance encrypts fields, complete_issuance verifies nonce tokens, serial, authenticated issuer, field equality and trust before storage).
- Host responsibilities: H; o; s; t;  ; m; u; s; t;  ; r; u; n;  ; t; h; e;  ; r; e; a; l;  ; c; e; r; t; i; f; i; e; r;  ; e; x; c; h; a; n; g; e;  ; o; v; e; r;  ; a; u; t; h; e; n; t; i; c; a; t; e; d;  ; H; T; T; P; S; ,;  ; r; e; t; u; r; n;  ; t; h; e;  ; a; u; t; h; e; n; t; i; c; a; t; e; d;  ; i; s; s; u; e; r;  ; i; d; e; n; t; i; t; y;  ; f; o; r;  ; t; h; a; t;  ; e; x; a; c; t;  ; r; e; s; p; o; n; s; e; ,;  ; a; n; d;  ; s; u; p; p; l; y;  ; f; r; e; s; h;  ; e; n; t; r; o; p; y;  ; a; n; d;  ; r; e; v; o; c; a; t; i; o; n;  ; e; v; i; d; e; n; c; e; .
- Assumptions: E; n; t; r; o; p; y;  ; (; s; a; l; t; ,;  ; f; i; e; l; d;  ; k; e; y; s; ,;  ; I; V; s; );  ; a; n; d;  ; t; h; e;  ; c; e; r; t; i; f; i; e; r;  ; H; T; T; P;  ; t; r; a; n; s; p; o; r; t;  ; a; r; e;  ; h; o; s; t;  ; i; n; p; u; t; s; ;;  ; B; e; n; d;  ; r; e; c; e; i; v; e; s;  ; a; u; t; h; e; n; t; i; c; a; t; e; d; I; s; s; u; e; r; /; s; e; r; v; e; r; N; o; n; c; e;  ; a; s;  ; t; r; u; s; t; e; d;  ; h; o; s; t;  ; a; s; s; e; r; t; i; o; n; s;  ; t; o;  ; b; e;  ; c; r; o; s; s; -; c; h; e; c; k; e; d; .
- Verdict: PARTIALLY_SATISFIED

## BRC-0053-R004
- Requirement: The certificate creation response constitutes a valid, fully-signed BRC-52 identity certificate with no keyring.
- Host responsibilities: H; o; s; t;  ; r; e; t; u; r; n; s;  ; o; n; l; y;  ; t; h; e;  ; s; i; g; n; e; d;  ; c; o; r; e;  ; t; o;  ; t; h; e;  ; a; p; p; l; i; c; a; t; i; o; n; ;;  ; m; a; s; t; e; r;  ; e; n; v; e; l; o; p; e;  ; r; e; t; e; n; t; i; o; n;  ; i; s;  ; w; a; l; l; e; t;  ; s; t; o; r; a; g; e; .
- Assumptions: C; u; r; r; e; n; t;  ; a; c; q; u; i; r; e; C; e; r; t; i; f; i; c; a; t; e;  ; r; e; s; u; l; t;  ; s; h; a; p; e;  ; r; e; p; l; a; c; e; s;  ; t; h; e;  ; l; e; g; a; c; y;  ; r; e; s; p; o; n; s; e; ;;  ; '; n; o;  ; k; e; y; r; i; n; g; ';  ; m; e; a; n; s;  ; n; o;  ; m; a; s; t; e; r; /; v; e; r; i; f; i; e; r;  ; k; e; y; r; i; n; g;  ; i; s;  ; r; e; t; u; r; n; e; d;  ; t; o;  ; t; h; e;  ; a; p; p; l; i; c; a; t; i; o; n; .
- Verdict: PARTIALLY_SATISFIED

## BRC-0053-R005
- Requirement: If certificate creation cannot be fulfilled, the wallet SHOULD respond with a JSON Certificate Creation Error {status:"error", code (machine-readable string), description (human-readable, required)}.
- Host responsibilities: W; a; l; l; e; t;  ; h; o; s; t; s;  ; m; u; s; t;  ; m; a; p;  ; c; u; s; t; o; d; y; /; t; r; a; n; s; p; o; r; t;  ; f; a; i; l; u; r; e; s;  ; i; n; t; o;  ; W; a; l; l; e; t; E; r; r; o; r;  ; w; i; t; h;  ; a;  ; h; u; m; a; n; -; r; e; a; d; a; b; l; e;  ; d; e; s; c; r; i; p; t; i; o; n;  ; a; n; d;  ; m; u; s; t;  ; n; o; t;  ; l; e; a; k;  ; k; e; y; r; i; n; g;  ; m; a; t; e; r; i; a; l;  ; i; n;  ; e; r; r; o; r; s; .
- Assumptions: E; r; r; o; r; -; c; o; d; e;  ; s; t; r; i; n; g; s;  ; a; r; e;  ; e; x; t; e; n; s; i; b; l; e; ;;  ; d; e; s; c; r; i; p; t; i; o; n;  ; i; s;  ; m; a; n; d; a; t; o; r; y;  ; i; n;  ; t; h; e;  ; B; e; n; d;  ; W; a; l; l; e; t; E; r; r; o; r;  ; r; e; c; o; r; d; .
- Verdict: PARTIALLY_SATISFIED

## BRC-0053-R006
- Requirement: Certificate proof steps: verify certificate authenticity; ensure application and verifier are granted access to requested fields; decrypt field revelation keys with the primary identity key; encrypt them for verifierPublicIdentityKey; attach verifier keyring; return certificate for presentation.
- Host responsibilities: H; o; s; t;  ; m; u; s; t;  ; o; b; t; a; i; n; /; e; n; c; o; d; e;  ; c; o; n; s; e; n; t;  ; f; o; r;  ; t; h; e;  ; e; x; a; c; t;  ; o; r; i; g; i; n; ,;  ; v; e; r; i; f; i; e; r;  ; a; n; d;  ; f; i; e; l; d; s; ;;  ; B; e; n; d;  ; l; i; f; e; c; y; c; l; e;  ; r; e; -; c; h; e; c; k; s;  ; t; h; e;  ; g; r; a; n; t;  ; a; g; a; i; n; s; t;  ; o; r; i; g; i; n; /; c; o; r; e; /; v; e; r; i; f; i; e; r; /; r; e; q; u; e; s; t;  ; s; u; b; s; e; t;  ; b; e; f; o; r; e;  ; a; n; y;  ; k; e; y;  ; i; s;  ; w; r; a; p; p; e; d; .
- Assumptions: U; s; e; r;  ; c; o; n; s; e; n; t;  ; i; s;  ; t; h; e;  ; h; o; s; t;  ; a; p; p; r; o; v; a; l;  ; c; a; l; l; b; a; c; k; ;;  ; B; e; n; d;  ; r; e; c; e; i; v; e; s;  ; a;  ; D; i; s; c; l; o; s; u; r; e; G; r; a; n; t;  ; t; o;  ; c; r; o; s; s; -; c; h; e; c; k; ,;  ; i; t;  ; d; o; e; s;  ; n; o; t;  ; p; r; o; m; p; t; .
- Verdict: PARTIALLY_SATISFIED

## BRC-0053-R007
- Requirement: The certificate proof response constitutes a valid, fully-signed BRC-52 certificate with the attached field revelation keyring for the verifier.
- Host responsibilities: H; o; s; t;  ; a; s; s; e; m; b; l; e; s;  ; w; h; i; c; h; e; v; e; r;  ; p; r; o; f; i; l; e;  ; t; h; e;  ; p; e; e; r;  ; r; e; q; u; i; r; e; s; ;;  ; B; e; n; d;  ; p; r; o; v; i; d; e; s;  ; b; o; t; h;  ; t; h; e;  ; k; e; y; r; i; n; g;  ; a; n; d;  ; t; h; e;  ; e; n; v; e; l; o; p; e;  ; e; n; c; o; d; e; r; .
- Assumptions: B; R; C; -; 1; 0; 0;  ; s; p; l; i; t; s;  ; p; r; o; o; f;  ; i; n; t; o;  ; c; o; r; e;  ; (; a; l; r; e; a; d; y;  ; k; n; o; w; n; );  ; +;  ; k; e; y; r; i; n; g; F; o; r; V; e; r; i; f; i; e; r; ;;  ; B; R; C; -; 5; 3; '; s;  ; c; o; m; b; i; n; e; d;  ; r; e; s; p; o; n; s; e;  ; s; u; r; v; i; v; e; s;  ; o; n; l; y;  ; i; n;  ; e; n; v; e; l; o; p; e; -; c; a; r; r; y; i; n; g;  ; p; e; e; r; s; .
- Verdict: PARTIALLY_SATISFIED

## BRC-0053-R008
- Requirement: If certificate proof cannot be fulfilled, the wallet SHOULD respond with a JSON Certificate Proof Error {status:"error", code, description} (e.g. ERR_PERMISSION_DENIED).
- Host responsibilities: H; o; s; t;  ; m; a; p; s;  ; c; o; n; s; e; n; t;  ; d; e; n; i; a; l;  ; t; o;  ; a;  ; W; a; l; l; e; t; E; r; r; o; r;  ; w; i; t; h;  ; d; e; s; c; r; i; p; t; i; o; n;  ; a; n; d;  ; n; o;  ; p; a; r; t; i; a; l;  ; k; e; y; r; i; n; g; .
- Assumptions: L; e; g; a; c; y;  ; e; x; a; m; p; l; e;  ; c; o; d; e;  ; E; R; R; _; P; E; R; M; I; S; S; I; O; N; _; D; E; N; I; E; D;  ; i; s;  ; i; l; l; u; s; t; r; a; t; i; v; e; ;;  ; B; R; C; -; 1; 0; 0;  ; c; o; d; e; s;  ; g; o; v; e; r; n; .
- Verdict: PARTIALLY_SATISFIED

## BRC-0053-R009
- Requirement: Wallet-to-certifier communication occurs over a BRC-31 protected HTTPS interface; the wallet MUST engage BRC-31 authentication with the certifier and MUST authenticate using the same key that is the subject of the certificate.
- Host responsibilities: H; o; s; t;  ; t; r; a; n; s; p; o; r; t;  ; m; u; s; t;  ; a; u; t; h; e; n; t; i; c; a; t; e;  ; t; h; e;  ; c; e; r; t; i; f; i; e; r;  ; e; n; d; p; o; i; n; t;  ; (; T; L; S; /; B; R; C; -; 3; 1; ); ,;  ; u; s; i; n; g;  ; t; h; e;  ; s; u; b; j; e; c; t;  ; i; d; e; n; t; i; t; y;  ; k; e; y; ,;  ; a; n; d;  ; t; r; u; t; h; f; u; l; l; y;  ; r; e; p; o; r; t;  ; a; u; t; h; e; n; t; i; c; a; t; e; d; I; s; s; u; e; r; .
- Assumptions: N; o;  ; d; e; f; a; u; l; t;  ; H; T; T; P; /; B; R; C; -; 3; 1;  ; c; e; r; t; i; f; i; e; r;  ; t; r; a; n; s; p; o; r; t;  ; e; x; i; s; t; s;  ; i; n;  ; B; e; n; d;  ; o; r;  ; t; h; e;  ; w; a; l; l; e; t;  ; r; e; p; o;  ; (; p; o; l; i; c; y; .; i; s; s; u; e;  ; i; s;  ; a;  ; h; o; s; t;  ; c; a; l; l; b; a; c; k; ;;  ; w; a; l; l; e; t;  ; t; e; s; t; s;  ; i; n; j; e; c; t;  ; a;  ; f; a; k; e; ); .
- Verdict: PARTIALLY_SATISFIED

## BRC-0053-R010
- Requirement: InitialRequest: clientNonce is a randomly generated 32-byte base64 string; certifier returns validationKey=SHA256(clientNonce||validationNonce) and serialNumber=SHA256(clientNonce||serialNonce) (base64) with both server nonces.
- Host responsibilities: C; e; r; t; i; f; i; e; r;  ; e; n; d; p; o; i; n; t; s;  ; i; m; p; l; e; m; e; n; t; i; n; g;  ; t; h; e;  ; c; u; r; r; e; n; t;  ; p; r; o; f; i; l; e;  ; m; u; s; t;  ; m; i; n; t; /; v; e; r; i; f; y;  ; t; h; e;  ; H; M; A; C;  ; n; o; n; c; e;  ; t; o; k; e; n; s; ;;  ; l; e; g; a; c; y; -; p; r; o; f; i; l; e;  ; c; e; r; t; i; f; i; e; r; s;  ; a; r; e;  ; o; u; t;  ; o; f;  ; s; c; o; p; e; /; i; n; t; e; r; o; p; -; u; n; p; r; o; v; e; n; .
- Assumptions: L; e; g; a; c; y;  ; d; e; r; i; v; a; t; i; o; n; s;  ; a; r; e;  ; s; u; p; e; r; s; e; d; e; d;  ; b; y;  ; B; R; C; -; 5; 2;  ; (; n; o;  ; v; a; l; i; d; a; t; i; o; n; K; e; y;  ; f; i; e; l; d; );  ; a; n; d;  ; t; h; e;  ; T; o; o; l; b; o; x;  ; H; M; A; C; -; t; o; k; e; n;  ; p; r; o; f; i; l; e; ;;  ; l; i; t; e; r; a; l;  ; S; H; A; -; 2; 5; 6;  ; e; q; u; a; t; i; o; n; s;  ; a; r; e;  ; i; n; t; e; n; t; i; o; n; a; l; l; y;  ; n; o; t;  ; i; m; p; l; e; m; e; n; t; e; d; .
- Verdict: PARTIALLY_SATISFIED

## BRC-0053-R011
- Requirement: Certificate Signing Request: wallet POSTs {messageType:"certificateSigningRequest", type, clientNonce, serverSerialNonce, serverValidationNonce, validationKey, serialNumber, fields (encrypted), keyring (encrypted)} to /signCertificate; certifier signs and returns {status:"success"|"error", description, code, certificate}.
- Host responsibilities: H; o; s; t;  ; t; r; a; n; s; p; o; r; t;  ; s; e; r; i; a; l; i; s; e; s;  ; t; h; e;  ; C; S; R;  ; t; o;  ; t; h; e;  ; c; e; r; t; i; f; i; e; r;  ; p; r; o; f; i; l; e;  ; i; t;  ; i; m; p; l; e; m; e; n; t; s;  ; a; n; d;  ; m; a; p; s;  ; i; t; s;  ; r; e; s; p; o; n; s; e; /; e; r; r; o; r;  ; s; h; a; p; e;  ; t; o;  ; {; c; e; r; t; i; f; i; c; a; t; e; ,;  ; a; u; t; h; e; n; t; i; c; a; t; e; d; I; s; s; u; e; r; ,;  ; s; e; r; v; e; r; N; o; n; c; e; }; .
- Assumptions: C; u; r; r; e; n; t;  ; p; r; o; f; i; l; e;  ; C; S; R;  ; c; o; n; t; a; i; n; s;  ; n; o;  ; v; a; l; i; d; a; t; i; o; n; K; e; y; /; s; e; r; v; e; r;  ; n; o; n; c; e; s;  ; f; i; e; l; d; s; ;;  ; s; e; r; i; a; l; /; n; o; n; c; e;  ; b; i; n; d; i; n; g;  ; i; s;  ; r; e; -; d; e; r; i; v; e; d;  ; i; n;  ; c; o; m; p; l; e; t; e; _; i; s; s; u; a; n; c; e;  ; i; n; s; t; e; a; d;  ; o; f;  ; e; c; h; o; e; d;  ; i; n;  ; t; h; e;  ; C; S; R; .
- Verdict: PARTIALLY_SATISFIED

## BRC-0053-R012
- Requirement: Disclosure MUST NOT over-reveal: only field revelation keys for fieldsToReveal are decrypted (after signature verification) and re-encrypted for the named verifier; requested names are valid and unique, and app/verifier access is checked before release.
- Host responsibilities: H; o; s; t;  ; g; r; a; n; t;  ; c; o; n; s; t; r; u; c; t; i; o; n;  ; (; R; 0; 0; 6; );  ; r; e; m; a; i; n; s;  ; t; h; e;  ; c; o; n; s; e; n; t;  ; r; o; o; t; ;;  ; B; e; n; d;  ; l; o; o; p; s;  ; a; n; d;  ; l; i; f; e; c; y; c; l; e;  ; s; u; b; s; e; t;  ; c; h; e; c; k; s;  ; a; r; e;  ; t; h; e;  ; o; v; e; r; -; r; e; v; e; a; l;  ; c; o; n; t; r; o; l; s; .
- Assumptions: Q; u; a; n; t; i; f; i; e; d;  ; p; r; e; f; i; x;  ; l; a; w; s;  ; (; b; s; v; _; p; l; a; n; _; p; r; o; o; f; _; c; e; r; t; i; f; i; c; a; t; e; _; p; r; e; f; i; x; _; *; );  ; b; i; n; d;  ; s; u; c; c; e; s; s; f; u; l;  ; r; e; v; e; a; l; s;  ; t; o;  ; a; u; t; h; o; r; i; s; e; d; ,;  ; s; i; g; n; a; t; u; r; e; -; v; a; l; i; d;  ; i; n; p; u; t; s; ;;  ; i; n; s; p; e; c; t; e; d; ,;  ; n; o; t;  ; r; e; -; r; u; n; .
- Verdict: PARTIALLY_SATISFIED

## BRC-0056-R001
- Requirement: BRC-56 is historical: new implementations should use BRC-100 method names, argument structures, return structures and call codes; the current differences (certificate method names, getNetwork returning mainnet/testnet, structured authentication results, unconstrained version strings, BEEF/Atomic BEEF transaction data) are the interoperable profile.
- Host responsibilities: Target BRC-100 method names/returns/call codes over a current substrate (binary wallet wire, JSON HTTP, window CWI, XDM or bridge); never default to historical BRC-56 names or literals.
- Assumptions: Deployments explicitly maintaining legacy BRC-56 messaging are excepted by the status note and are not assessed.
- Verdict: PARTIALLY_SATISFIED

## BRC-0056-R002
- Requirement: The messaging layer incorporates by reference BRC-1 transaction creation message types, facilitating micropayment-based application interactions.
- Host responsibilities: Expose create/sign/abort/internalize over a current substrate with user permission and funding/SPV inputs.
- Assumptions: BRC-1 semantics are inherited through their BRC-100 successors; the historical message layer itself is superseded.
- Verdict: PARTIALLY_SATISFIED

## BRC-0056-R003
- Requirement: The messaging layer incorporates by reference BRC-2 encryption message types for user-to-user privacy.
- Host responsibilities: Grant permission for encryption operations; supply IV handling per BRC-100/BRC-2 (caller-supplied 32-byte IV in Bend).
- Assumptions: Symmetric key derivation follows BRC-42/43 as implemented by brc2_sym_key (fixed-width 32-byte X for AES-GCM, which BRC-56 lines 78-82 confirm is correct for BRC-2).
- Verdict: PARTIALLY_SATISFIED

## BRC-0056-R004
- Requirement: The messaging layer incorporates by reference BRC-3 digital signature message types for sender attestation and endorsement.
- Host responsibilities: Permission-gate signing operations; supply data/hash inputs per BRC-100.
- Assumptions: Signature semantics are inherited through BRC-100 createSignature/verifySignature successors.
- Verdict: PARTIALLY_SATISFIED

## BRC-0056-R005
- Requirement: The messaging layer incorporates BRC-4 (arbitrary UTXO token consumption/transfer) and BRC-46 (UTXO basket tracking and management) extensions to BRC-1.
- Host responsibilities: Maintain basket/output state and surface it via listOutputs; enforce user consent for token spends.
- Assumptions: BRC-4/BRC-46 obligations are owned by their own BRC reviews; here only the BRC-56 incorporation seam is assessed.
- Verdict: PARTIALLY_SATISFIED

## BRC-0056-R006
- Requirement: The messaging layer incorporates BRC-50 incoming transaction submission and BRC-53 identity certificate creation/revelation message types.
- Host responsibilities: Internalize incoming payments with SPV/funding inputs; implement certificate acquisition, listing, proving and relinquishment behind the host reply port.
- Assumptions: BRC-50/BRC-53 semantics are owned by their own reviews and the BRC-100 successors (internalizeAction; acquire/list/prove/relinquishCertificate).
- Verdict: PARTIALLY_SATISFIED

## BRC-0056-R007
- Requirement: HMAC creation: the sender computes the BRC-43 invoice number from security level/protocol ID/key ID, derives the recipient child public key and their own child private key via BRC-42, computes the ECDH shared secret, and computes HMAC-SHA256 (32-byte result) over the message returned over the substrate.
- Host responsibilities: Permission-gate HMAC creation; supply the wallet private key via the engine host context; transport the result over a substrate.
- Assumptions: Counterparty/self handling follows BRC-43 Counterparty encoding in the BRC-100 args (opt_brc43_cp defaults to Self).
- Verdict: PARTIALLY_SATISFIED

## BRC-0056-R008
- Requirement: HMAC verification: the recipient, knowing the HMAC/message/counterparty/security level/protocol ID/key ID, recomputes the BRC-43 invoice, BRC-42 child keys and ECDH shared secret (same X encoding), recomputes the HMAC and checks it matches the provided value.
- Host responsibilities: Convey HMAC, message, counterparty, security level, protocol ID and key ID to the verifier by a mechanism outside this specification.
- Assumptions: Recipient-side derivation mirrors the sender because both sides call the same BRC-42/43 derivation in Bend.
- Verdict: PARTIALLY_SATISFIED

## BRC-0056-R011
- Requirement: HMAC messages: creation request carries protocolID/keyID/counterparty with data payload and response carries the HMAC; verification request additionally carries hmac with data payload and response carries a boolean indicating verification success.
- Host responsibilities: Map substrate messages to BRC-100 args/results; decide boolean-vs-error presentation for failed verification.
- Assumptions: BRC-100 permission fields (privileged/seekPermission) are additive successors and do not disturb the BRC-56 field meanings.
- Verdict: PARTIALLY_SATISFIED

## BRC-0056-R012
- Requirement: If the client cannot fulfil an HMAC creation/verification request for any reason except failed verification, it should respond with a JSON HMAC Error {status:"error", code:<string>, description:<human-readable>}; extensions may define codes/fields.
- Host responsibilities: Serialize the typed error record to the substrate's JSON/error form without dropping code/description.
- Assumptions: Length bounds in wallet_error_ok are stricter local policy, explicitly not BRC-56 requirements.
- Verdict: PARTIALLY_SATISFIED

## BRC-0056-R013
- Requirement: Public key request/process: fields protocolID/keyID/counterparty (incl. anyone), forSelf (default false), identityKey (default false, overrides the rest); after permission, identityKey returns the root identity public key directly, otherwise BRC-43 invoice + BRC-42 derivation returns the counterparty child public key (forSelf=false) or the caller's own child public key via child private key times G (forSelf=true).
- Host responsibilities: Obtain requisite user permission before derivation; supply counterparty/anyone encoding per BRC-43.
- Assumptions: derive_public_key_with_target implements BRC-42 public derivation for forSelf=false and private-times-G for forSelf=true (owned by BRC-42/100 reviews).
- Verdict: PARTIALLY_SATISFIED

## BRC-0056-R014
- Requirement: Public key response comprises a 33-byte, DER-encoded public key X coordinate value.
- Host responsibilities: Frame the key bytes/hex per substrate (text hex on JSON/CWI, raw bytes on binary wire).
- Assumptions: Read as 33-byte compressed SEC public key (02/03 prefix + X), the only 33-byte form consistent with the request process.
- Verdict: PARTIALLY_SATISFIED

## BRC-0056-R015
- Requirement: If the client cannot fulfil a public key request for any reason, it should respond with a JSON Public Key Error {status:"error", code:<string>, description:<human-readable>}.
- Host responsibilities: Serialize WalletError to the substrate error form preserving code/description.
- Assumptions: Same error-form assumptions as R012.
- Verdict: PARTIALLY_SATISFIED

## BRC-0056-R016
- Requirement: Certificate list request carries certifiers (filter by issuer public keys) and types (object of type -> requested fields; true in place of an array means all fields always returned), and the wallet composes responsive certificates by user preference, not being required to return all responsive certificates (possibly empty).
- Host responsibilities: Store certificates, apply certifiers/types filters and user preferences, honour true=all-fields, and return a (possibly empty) responsive list via the host reply port.
- Assumptions: User-preference filtering is a host wallet policy; BRC-56 expressly does not require returning all responsive certificates.
- Verdict: PARTIALLY_SATISFIED

## BRC-0056-R017
- Requirement: Certificate list response comprises an array of BRC-52 certificates which may be empty; if the client cannot fulfil the request for any reason except an empty list, it should respond with the JSON error form (status/code/description).
- Host responsibilities: Return empty success for no responsive certificates; reserve the error form for genuine inability to fulfil.
- Assumptions: Empty list is a successful response, not an error (explicit in the clause).
- Verdict: PARTIALLY_SATISFIED

## BRC-0056-R018
- Requirement: Network/version/authentication: Bitcoin network request (no content) returns "test" or "main"; client version request (no parameters) returns the client version string; authentication status request (no parameters) returns a boolean; asynchronous authentication request waits until authenticated and returns true.
- Host responsibilities: Own network identity, version string, authentication/approval state and the wait-until-authenticated park/resume behaviour.
- Assumptions: Historical literals ("main"/"test", bare boolean) are superseded by the status-note BRC-100 presentations (mainnet/testnet, {authenticated:true} objects); assessed as amended, not literal.
- Verdict: PARTIALLY_SATISFIED

## BRC-0056-R019
- Requirement: For historical compatibility the client version should be in the range 0.3.x (e.g. 0.3.80).
- Host responsibilities: Publish a truthful version string; do not fake 0.3.x compatibility unless legacy BRC-56 messaging is actually served.
- Assumptions: The status note supersedes this historical stipulation for current implementations; literal compliance would now be non-interoperable.
- Verdict: PARTIALLY_SATISFIED

## BRC-0056-R020
- Requirement: Implementations should treat BRC-56 as historical context and implement BRC-100 over a current substrate (binary wallet wire, JSON HTTP API, window CWI, XDM, React Native or bridge); example substrates are BRC-5 (HTTP local), BRC-6 (XDM parent/child pages) and BRC-7 (window object).
- Host responsibilities: Terminate HTTP/XDM/window transports, preserve origin binding separate from body, and dispatch BRC-100 payloads to the engine.
- Assumptions: Substrate transport is a host adapter duty; Bend owns envelope/name validation contracts only.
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

## BRC-0064-R001
- Requirement: Overlay transaction history tracking extends the BRC-22 submission result to identify which spent topical coins should be retained for history, and extends BRC-24 lookup to return BEEF preserving source-transaction ancestry so clients can traverse topical output lifecycles; the older BRC-36 JSON-envelope approach is historical and not the current interoperable mechanism.
- Host responsibilities: Run BRC-22 /submit and BRC-24 /lookup services, apply topic decisions through the Bend transition, persist retained history and ancestry, and return BEEF-backed answers.
- Assumptions: A host overlay node owns transport, topic managers, lookup services and persistence; Bend provides the typed boundaries and pure transition.
- Verdict: PARTIALLY_SATISFIED

## BRC-0064-R002
- Requirement: Topic managers, in addition to BRC-22 behaviour, verify the inputs of a transaction tagged with their topic labels to determine their relevance.
- Host responsibilities: Implement per-topic input-relevance rules; supply a TopicDecision for the SPV-verified subject on the hosted topic.
- Assumptions: Each topic's relevance rule is operator-defined; Bend enforces only binding/shape/coin-set invariants.
- Verdict: PARTIALLY_SATISFIED

## BRC-0064-R003
- Requirement: Topic managers return coinsToRetain input indices for any spent topical predecessors that should remain queryable for history.
- Host responsibilities: Return coinsToRetain input indices in the submission result and persist the retained set for later queries.
- Assumptions: The host topic manager chooses which spent predecessors to retain; Bend enforces that retained indices are spent topical inputs within range.
- Verdict: PARTIALLY_SATISFIED

## BRC-0064-R004
- Requirement: Topic managers may optionally return coinsRemoved input indices for spent topical predecessors that are removed from the live topical set.
- Host responsibilities: Optionally list removed spent predecessors; keep live-set removal consistent with retention choices.
- Assumptions: Optionality is preserved: empty coinsRemoved is valid (admittance-ok-empty lane). Overlap semantics unpinned by the BRC.
- Verdict: PARTIALLY_SATISFIED

## BRC-0064-R005
- Requirement: Preserve enough transaction ancestry to later reconstruct source transactions for retained historical coins.
- Host responsibilities: Persist enough ancestry (source transactions/BEEF) for every retained coin so later lookup can reconstruct it.
- Assumptions: Host storage keeps submitted BEEF/source transactions keyed by retained outpoints; Bend guarantees only the set invariant.
- Verdict: PARTIALLY_SATISFIED

## BRC-0064-R006
- Requirement: BRC-24 lookup services can accept queries for the previous renditions of specific UTXOs (query formats depend on the specific lookup service).
- Host responsibilities: Define and document per-service previous-rendition query formats; resolve them against retained history.
- Assumptions: Each lookup service defines its previous-rendition query format; Bend validates only the named-service envelope.
- Verdict: PARTIALLY_SATISFIED

## BRC-0064-R007
- Requirement: Lookup services assemble and return BEEF sufficient to reconstruct the responsive outputs and their ancestry.
- Host responsibilities: Assemble reconstructive BEEF (outputs plus ancestry) for every responsive output and serve it via /lookup.
- Assumptions: Caller supplies trusted ChainView/PackagePolicy; unanchored packages must fail, never verify.
- Verdict: PARTIALLY_SATISFIED

## BRC-0064-R008
- Requirement: Lookup services may optionally associate service-defined context bytes with each returned output when that helps identify the role of a historical rendition.
- Host responsibilities: Attach role-identifying context bytes for historical renditions where helpful; document their meaning per service.
- Assumptions: MAY: absence of context is conforming; presence must not be treated as proof.
- Verdict: PARTIALLY_SATISFIED

## BRC-0064-R009
- Requirement: Implementations wishing to support interoperable history traversal should ensure returned BEEF is rich enough for clients to rebuild the Transaction.inputs[].sourceTransaction ancestry chain (the current SDK-side reconstruction).
- Host responsibilities: Return BEEF containing the full ancestor chain clients need to rebuild inputs[].sourceTransaction links for responsive/retained outputs.
- Assumptions: SDK sourceTransaction traversal is the reconstruction consumers actually perform; BEEF must therefore carry ancestor transactions, not just proofs.
- Verdict: PARTIALLY_SATISFIED

## BRC-0064-R010
- Requirement: The older BRC-36-envelope approach should be considered deprecated for new interoperable implementations; developers should instead collect/preserve pertinent inputs on admission and return ancestry-rich BEEF from lookup.
- Host responsibilities: Build new integrations on BEEF ancestry (R005/R009), not BRC-36 envelopes; keep legacy envelope support, if any, explicitly non-default.
- Assumptions: SHOULD-level deprecation: legacy envelope use by existing deployments is not a violation per se.
- Verdict: PARTIALLY_SATISFIED

## BRC-0065-R001
- Requirement: New implementations MUST use BRC-100 createAction, internalizeAction and listActions behavior; the singular label request field, skip pagination field and BRC-8 envelope response model are deprecated for current wallets.
- Host responsibilities: Persist per-origin action history (labels, description, status, timestamps) and supply ActionRows to Bend/consumer selection.
- Assumptions: BRC-56/BRC-1 shapes are historical per pinned lines 17-19.
- Verdict: PARTIALLY_SATISFIED

## BRC-0065-R002
- Requirement: The labels field is an optional array on BRC-100 createAction and internalizeAction calls; labels are application-defined strings used to organize wallet actions.
- Host responsibilities: Store validated labels with each created/internalized action, scoped per origin, and supply them unchanged to listActions selection.
- Assumptions: Wallet shells are the system of record for action history; Bend listActions is a selector over host rows.
- Verdict: PARTIALLY_SATISFIED

## BRC-0065-R003
- Requirement: Current BRC-100 validation normalizes labels by trimming whitespace and lowercasing; a label must be between 1 and 300 UTF-8 bytes, and the older letters/numbers/underscore-only restriction no longer applies.
- Host responsibilities: Normalize labels (trim + lowercase) before Bend selection if cross-wallet label matching is expected, or store/query in one consistent canonical form.
- Assumptions: Pinned line 27 describes current BRC-100 validation behavior; Bend interface header explicitly records the no-silent-trim deviation.
- Verdict: PARTIALLY_SATISFIED

## BRC-0065-R004
- Requirement: Labels beginning with 'p ' are reserved for installed or future label permission modules (BRC-111); unsupported P-label schemes MUST be rejected rather than treated as normal labels.
- Host responsibilities: Do not bypass Bend validation when storing host history labels; reject p-prefixed labels at ingestion (wallet shells do).
- Assumptions: No P-label module is installed in audited surfaces, so every p-label scheme is unsupported.
- Verdict: SATISFIED

## BRC-0065-R005
- Requirement: BRC-100 listActions retrieves wallet actions based on labels with optional inclusion flags includeLabels, includeInputs, includeInputSourceLockingScripts, includeInputUnlockingScripts, includeOutputs and includeOutputLockingScripts.
- Host responsibilities: Supply complete ActionHistory per row and project only requested fields; re-authorize disclosed labels (see R012).
- Assumptions: Hosts retain full action details needed for requested projections.
- Verdict: PARTIALLY_SATISFIED

## BRC-0065-R008
- Requirement: listActions limit maximum defaults to 10 and the response reports totalActions across all matches before offset/limit slicing.
- Host responsibilities: For chunked consumer calls, preserve global offset/limit/total semantics across chunks (JS wallet selectActions does; direct consumer callers must).
- Assumptions: Nonnegative offset pagination (negative case in R006).
- Verdict: PARTIALLY_SATISFIED

## BRC-0065-R009
- Requirement: listActions seekPermission indicates whether the wallet may seek user permission if needed and defaults to true.
- Host responsibilities: Treat absent seekPermission as true (may prompt) and explicit false as never prompt; obtain user approval out-of-band.
- Assumptions: Hosts implement prompting; Bend only suppresses prompts on explicit false.
- Verdict: PARTIALLY_SATISFIED

## BRC-0065-R010
- Requirement: The listActions response is a BRC-100 ListActionsResult with totalActions and actions carrying txid, satoshis, status, isOutgoing, description and optional labels; current status values include completed, unprocessed, sending, unproven, unsigned, nosend, nonfinal and failed.
- Host responsibilities: Supply correct lifecycle status per action row and preserve it across restarts.
- Assumptions: BRC-100 defines the authoritative status vocabulary; pinned line 95 lists current values.
- Verdict: PARTIALLY_SATISFIED

## BRC-0065-R011
- Requirement: Wallets may require user authorization before an originator applies or queries labels, per BRC-116 grouped label checks and BRC-111 P-label delegation.
- Host responsibilities: Obtain per-origin label grants/prompts before applying or querying labels and before disclosing extra labels on matched actions.
- Assumptions: Grouped label grants follow BRC-116 protocol-token scoping implemented in permissions.bend.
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

## BRC-0068-R001
- Requirement: Trust anchor details MUST be published in a file named manifest.json (at the domain root, /manifest.json per the abstract).
- Host responsibilities: Fetch exactly /manifest.json from the claimed domain, parse JSON, extract metanet.trust, and fail closed on missing/malformed documents; Bind the fetched document to the requesting domain/origin.
- Assumptions: A host fetcher, if built, would request https://<domain>/manifest.json and supply the parsed trust fields to Bend as strings.
- Verdict: INDETERMINATE

## BRC-0068-R002
- Requirement: The manifest.json file MUST be hosted using HTTPS; plain HTTP is not supported.
- Host responsibilities: Fetch only over HTTPS with certificate validation; never fall back to plain HTTP; treat redirect downgrade as failure.
- Assumptions: HTTPS at the claimed domain is the sole integrity/authenticity channel for the trust anchor; BRC-68 defines no signature over the record.
- Verdict: INDETERMINATE

## BRC-0068-R003
- Requirement: Only Fully Qualified Domain Names (FQDNs) are supported for hosting the manifest.json file.
- Host responsibilities: Resolve the requesting origin to an FQDN, validate it (fqdn_ok or equivalent), and refuse IP/localhost hosting for trust anchors.
- Assumptions: The host supplies/derives the domain string separately; Bend's fqdn grammar is lowercase-only, stricter than case-insensitive DNS.
- Verdict: PARTIALLY_SATISFIED

## BRC-0068-R004
- Requirement: Trust details are stored under the metanet.trust key in manifest.json as a trust object with name, note, icon and publicKey properties.
- Host responsibilities: Parse manifest JSON, require metanet.trust object with the four string properties, and reject non-string/missing fields before calling the Bend decision.
- Assumptions: Host JSON parsing is type-faithful: non-string name/note/icon/publicKey values never reach Bend (Bend String args are scalar-checked by construction).
- Verdict: PARTIALLY_SATISFIED

## BRC-0068-R005
- Requirement: name MUST be a string containing between 5 and 30 characters, inclusive.
- Host responsibilities: Supply name as a JSON string unchanged (no trimming/coercion) so the 5..30 bound applies to the published value.
- Assumptions: String input reaching Bend is a valid Unicode scalar sequence; byte-length semantics are the documented local interpretation of 'characters'.
- Verdict: PARTIALLY_SATISFIED

## BRC-0068-R006
- Requirement: note MUST be a string containing between 5 and 50 characters, inclusive.
- Host responsibilities: Supply note as a JSON string unchanged so the 5..50 bound applies to the published value.
- Assumptions: As R005: 'characters' interpreted as UTF-8 bytes (module comment 751).
- Verdict: PARTIALLY_SATISFIED

## BRC-0068-R007
- Requirement: icon MUST be a valid image URL and SHOULD be accessed over HTTPS.
- Host responsibilities: Fetch/render the icon safely (HTTPS, size/content-type limits, no credential leakage); reject non-image resources if image validity is claimed.
- Assumptions: Icon URL is attacker-controlled published data; rendering/fetching safety is a host duty beyond structure.
- Verdict: PARTIALLY_SATISFIED

## BRC-0068-R008
- Requirement: publicKey MUST be a string in DER format, MUST be compressed, and MUST use the secp256k1 elliptic curve.
- Host responsibilities: Publishers must emit the 66-char compressed hex form exemplified by the spec; hosts must not expect DER SPKI parsing from Bend.
- Assumptions: The example at lines 60/71 (66-char 02... key called 'compressed DER-encoded') shows the spec means SEC compressed encoding mislabelled DER; Bend adopts that reading.
- Verdict: INDETERMINATE

## BRC-0068-R009
- Requirement: publicKey string should start with '02' or '03', MUST be hexadecimal and exactly 66 characters long including the prefix.
- Host responsibilities: Publish lowercase 66-char compressed hex; do not uppercase-normalize before Bend validation.
- Assumptions: Lowercase hex is the ecosystem convention (all BRC-100 66-char key regexes in-tree are lowercase-oriented); documented local strictness.
- Verdict: PARTIALLY_SATISFIED

## BRC-0068-R010
- Requirement: The worked example manifest (SigniCert name/note/icon/publicKey) is a valid trust anchor example satisfying all field rules.
- Host responsibilities: Hosts publishing the example must serve it at /manifest.json over HTTPS from an FQDN (R001-R003), which no audited surface does.
- Assumptions: Example key 0295bf...4549 is a valid curve point (not re-verified this audit; shape law only checks prefix/length/hex).
- Verdict: PARTIALLY_SATISFIED

## BRC-0068-R011
- Requirement: For migration compatibility implementations MAY continue reading legacy babbage.trust entries, but metanet.trust is the canonical key.
- Host responsibilities: Hosts choosing migration support must read metanet.trust first and babbage.trust only as fallback, applying identical field validation to both.
- Assumptions: MAY means absence is conforming; clients that never read babbage.trust interact only with metanet.trust publishers.
- Verdict: INDETERMINATE

## BRC-0069-R001
- Requirement: Method 1 returns the BRC-42 root ECDH shared point between the user identity key and a specified counterparty (compressed encoding, also the HMAC key for child derivation).
- Host responsibilities: P; r; o; d; u; c; t; i; o; n;  ; c; a; l; l; e; r; s;  ; m; u; s; t;  ; s; u; p; p; l; y;  ; e; n; t; r; o; p; y;  ; a; n; d;  ; a; u; t; h; o; r; i; s; a; t; i; o; n; ;;  ; n; o;  ; p; r; o; d; u; c; t; i; o; n;  ; c; a; l; l; e; r;  ; o; f;  ; s; c; h; n; o; r; r; _; p; r; o; v; e;  ; w; a; s;  ; f; o; u; n; d;  ; (; o; n; l; y;  ; c; o; n; f; o; r; m; a; n; c; e;  ; r; u; n; n; e; r; ); .
- Assumptions: C; a; l; l; e; r;  ; s; u; p; p; l; i; e; s;  ; p; r; o; v; e; r;  ; p; r; i; v; a; t; e;  ; k; e; y; ,;  ; c; o; u; n; t; e; r; p; a; r; t; y;  ; S; E; C;  ; k; e; y;  ; a; n; d;  ; S; c; h; n; o; r; r;  ; n; o; n; c; e;  ; r;  ; (; e; n; t; r; o; p; y; ); .
- Verdict: PARTIALLY_SATISFIED

## BRC-0069-R002
- Requirement: Method 1 scope consequence: a recipient with identity public keys, derivation labels and ciphertext can compute offsets and the child ECDH/BRC-2 keys for that pair across protocols/key IDs (past and future), without the private keys; it does not enumerate unknown labels, unrelated pairs, unavailable ciphertext, or independent content keys.
- Host responsibilities: H; o; s; t; s; /; U; I; s;  ; m; u; s; t;  ; n; o; t;  ; c; l; a; i; m;  ; S;  ; a; l; o; n; e;  ; e; n; u; m; e; r; a; t; e; s;  ; l; a; b; e; l; s;  ; o; r;  ; r; e; a; c; h; e; s;  ; u; n; r; e; l; a; t; e; d;  ; p; a; i; r; s; .
- Assumptions: L; a; b; e; l; s; /; c; i; p; h; e; r; t; e; x; t;  ; a; v; a; i; l; a; b; i; l; i; t; y;  ; i; s;  ; t; h; e;  ; r; e; c; i; p; i; e; n; t; '; s;  ; e; n; v; i; r; o; n; m; e; n; t; ,;  ; n; o; t;  ; B; e; n; d;  ; s; t; a; t; e; .
- Verdict: PARTIALLY_SATISFIED

## BRC-0069-R003
- Requirement: Implementations MUST NOT describe Method 1 as preserving BRC-2 confidentiality from the recipient or as a cryptographically limited single-protocol/time grant; wallets SHOULD explain pair-wide linkage and encryption consequences before authorising disclosure.
- Host responsibilities: W; a; l; l; e; t;  ; U; I; s;  ; m; u; s; t;  ; p; r; e; s; e; n; t;  ; p; a; i; r; -; w; i; d; e; ,;  ; p; a; s; t; +; f; u; t; u; r; e;  ; c; o; n; s; e; q; u; e; n; c; e; s;  ; b; e; f; o; r; e;  ; a; n; y;  ; f; u; t; u; r; e;  ; M; e; t; h; o; d; -; 1;  ; a; u; t; h; o; r; i; s; a; t; i; o; n; ;;  ; n; o;  ; s; u; c; h;  ; U; I;  ; e; x; i; s; t; s;  ; b; e; c; a; u; s; e;  ; n; o;  ; w; a; l; l; e; t;  ; o; f; f; e; r; s;  ; t; h; e;  ; m; e; t; h; o; d; .
- Assumptions: D; o; c; u; m; e; n; t; a; t; i; o; n; /; U; I;  ; w; o; r; d; i; n; g;  ; i; s;  ; a;  ; h; o; s; t; /; p; r; o; d; u; c; t;  ; s; u; r; f; a; c; e; .
- Verdict: PARTIALLY_SATISFIED

## BRC-0069-R004
- Requirement: Method 1 MUST NEVER be used where counterparty=self (would reveal internally used keys); it is also ineffective for counterparty=anyone whose private key is publicly known (1).
- Host responsibilities: C; a; l; l; e; r; s;  ; s; h; o; u; l; d;  ; r; e; f; u; s; e;  ; a; n; y; o; n; e;  ; a; s;  ; a;  ; m; e; a; n; i; n; g; l; e; s; s;  ; M; e; t; h; o; d; -; 1;  ; c; o; u; n; t; e; r; p; a; r; t; y; ;;  ; B; e; n; d;  ; d; o; e; s;  ; n; o; t;  ; e; x; p; l; i; c; i; t; l; y; .
- Assumptions: A; n; y; o; n; e; =; =; g; e; n; e; r; a; t; o; r;  ; p; o; i; n; t;  ; G;  ; i; s;  ; a;  ; w; e; l; l; -; k; n; o; w; n;  ; p; u; b; l; i; c;  ; k; e; y; ;;  ; e; q; u; a; l; i; t; y; -; o; n; l; y;  ; s; e; l; f;  ; c; h; e; c; k; s;  ; d; o;  ; n; o; t;  ; s; p; e; c; i; a; l; -; c; a; s; e;  ; i; t; .
- Verdict: PARTIALLY_SATISFIED

## BRC-0069-R005
- Requirement: Method 2 reveals only the invoice-specific offset (HMAC) for a specified BRC-43 protocol ID, key ID and counterparty without revealing the root shared secret; its narrower scope MUST NOT be read as an unconditional confidentiality guarantee (anyone/public-key caveat), and the offset is sensitive derivation material.
- Host responsibilities: H; o; s; t;  ; p; r; o; v; i; d; e; r;  ; m; u; s; t;  ; d; e; r; i; v; e;  ; t; h; e;  ; o; f; f; s; e; t;  ; f; r; o; m;  ; t; h; e;  ; i; d; e; n; t; i; t; y;  ; k; e; y; ,;  ; o; b; t; a; i; n;  ; s; c; o; p; e; d;  ; a; u; t; h; o; r; i; s; a; t; i; o; n; ,;  ; e; n; c; r; y; p; t;  ; i; t;  ; f; o; r;  ; t; h; e;  ; v; e; r; i; f; i; e; r;  ; (; B; R; C; -; 7; 2; ); ,;  ; a; n; d;  ; n; e; v; e; r;  ; p; r; e; s; e; n; t;  ; i; t;  ; a; s;  ; a; n; o; n; y; m; i; s; i; n; g; .
- Assumptions: C; o; u; n; t; e; r; p; a; r; t; y;  ; p; r; i; v; a; t; e;  ; k; e; y; s;  ; o; f;  ; t; w; o;  ; d; i; s; t; i; n; c; t;  ; p; a; r; t; i; e; s;  ; r; e; m; a; i; n;  ; s; e; c; r; e; t;  ; (; s; p; e; c;  ; p; r; e; c; o; n; d; i; t; i; o; n; ); ;;  ; a; n; y; o; n; e;  ; b; r; e; a; k; s;  ; i; t; .
- Verdict: PARTIALLY_SATISFIED

## BRC-0069-R006
- Requirement: Protection of payloads: BRC-72 encryption protects delivery to the designated verifier only; once decrypted the verifier can retain/redistribute the point or offset, and transport encryption, privileged flags, permissions or timestamps do not constrain subsequent use or revoke disclosure.
- Host responsibilities: H; o; s; t; s;  ; m; u; s; t;  ; n; o; t;  ; p; r; o; m; i; s; e;  ; r; e; v; o; c; a; t; i; o; n; /; e; x; p; i; r; y;  ; s; e; m; a; n; t; i; c; s;  ; f; o; r;  ; l; i; n; k; a; g; e;  ; d; i; s; c; l; o; s; u; r; e; s; ;;  ; c; o; n; s; e; n; t;  ; m; u; s; t;  ; p; r; e; c; e; d; e;  ; e; n; c; r; y; p; t; i; o; n;  ; (; R; 0; 0; 3; ); .
- Assumptions: A; E; S; -; 2; 5; 6; -; G; C; M; /; B; R; C; -; 2;  ; d; e; l; i; v; e; r; y;  ; a; s; s; u; m; p; t; i; o; n; s; ;;  ; v; e; r; i; f; i; e; r;  ; k; e; y;  ; c; u; s; t; o; d; y;  ; i; s;  ; t; h; e;  ; v; e; r; i; f; i; e; r; '; s; .
- Verdict: PARTIALLY_SATISFIED

## BRC-0069-R007
- Requirement: BRC-100 exposes the BRC-69 operations as wallet methods (revealCounterpartyKeyLinkage / revealSpecificKeyLinkage), so an authorised application can obtain a BRC-72-protected Method 1 or Method 2 disclosure through the wallet.
- Host responsibilities: I; f;  ; p; e; r; m; a; n; e; n; t;  ; r; e; f; u; s; a; l;  ; i; s;  ; p; r; o; d; u; c; t;  ; i; n; t; e; n; t; ,;  ; d; o; c; u; m; e; n; t;  ; c; a; l; l;  ; 9;  ; a; s;  ; a;  ; d; e; l; i; b; e; r; a; t; e;  ; B; R; C; -; 1; 0; 0;  ; n; o; n; -; c; o; n; f; o; r; m; a; n; c; e; ;;  ; o; t; h; e; r; w; i; s; e;  ; a; d; d;  ; a;  ; s; e; p; a; r; a; t; e; l; y;  ; a; u; t; h; o; r; i; s; e; d;  ; p; r; o; t; e; c; t; e; d;  ; o; p; e; r; a; t; i; o; n;  ; (; b; s; v; -; a; v; 1; e; .; 4; 3; ); .
- Assumptions: M; e; t; h; o; d;  ; 1;  ; d; e; n; i; a; l;  ; r; a; t; i; o; n; a; l; e;  ; i; s;  ; B; R; C; -; 4; 4;  ; p; a; y; m; e; n; t; -; n; a; m; e; s; p; a; c; e;  ; e; x; p; o; s; u; r; e;  ; (; r; o; o; t;  ; l; i; n; k; a; g; e;  ; s; p; a; n; s;  ; a; l; l;  ; n; a; m; e; s; p; a; c; e; s; ); ;;  ; B; R; C; -; 6; 9; /; B; R; C; -; 1; 0; 0;  ; t; e; x; t;  ; c; o; n; t; a; i; n; s;  ; n; o;  ; s; u; c; h;  ; e; x; c; e; p; t; i; o; n;  ; f; o; r;  ; n; o; n; -; p; a; y; m; e; n; t;  ; d; i; s; c; l; o; s; u; r; e; .
- Verdict: VIOLATED

## BRC-0069-R008
- Requirement: Implementations SHOULD use the linkage methods only in privacy-maintaining ways and not reveal linkage information - especially counterparty root shared secrets - to the public; implementations that represented Method 1 as protocol-limited SHOULD update permission explanations and security documentation.
- Host responsibilities: H; o; s; t; s;  ; m; u; s; t;  ; k; e; e; p;  ; p; e; r; m; i; s; s; i; o; n;  ; e; x; p; l; a; n; a; t; i; o; n; s;  ; c; o; n; s; i; s; t; e; n; t;  ; w; i; t; h;  ; t; h; e;  ; c; o; r; r; e; c; t; e; d;  ; c; o; n; f; i; d; e; n; t; i; a; l; i; t; y;  ; c; l; a; r; i; f; i; c; a; t; i; o; n; .
- Assumptions: S; e; c; u; r; i; t; y;  ; d; o; c; u; m; e; n; t; a; t; i; o; n; /; s; u; p; p; o; r; t; i; n; g;  ; p; o; l; i; c; y;  ; m; a; y;  ; b; e;  ; s; t; r; i; c; t; e; r;  ; t; h; a; n;  ; B; R; C; -; 6; 9;  ; (; B; R; C; -; 4; 4;  ; l; o; c; a; l;  ; p; o; l; i; c; y; ); .
- Verdict: PARTIALLY_SATISFIED

## BRC-0069-R009
- Requirement: Reference payloads: the reference KeyDeriver returns the compressed root shared point (Method 1) and the invoice-specific HMAC (Method 2); the ProtoWallet wrapper encrypts these disclosures for the designated verifier without changing derivation scope.
- Host responsibilities: A;  ; s; h; i; p; p; e; d;  ; s; e; n; d; e; r;  ; c; o; m; p; o; s; i; t; i; o; n;  ; (; p; r; o; v; e; r;  ; -; >;  ; B; R; C; -; 7; 2;  ; r; e; c; o; r; d; );  ; r; e; m; a; i; n; s;  ; t; o;  ; b; e;  ; b; u; i; l; t;  ; b; e; h; i; n; d;  ; a; u; t; h; o; r; i; s; a; t; i; o; n;  ; (; R; 0; 0; 7; ); .
- Assumptions: R; e; f; e; r; e; n; c; e;  ; S; D; K;  ; b; e; h; a; v; i; o; u; r;  ; i; s;  ; i; n; t; e; r; o; p; e; r; a; b; i; l; i; t; y;  ; e; v; i; d; e; n; c; e;  ; o; n; l; y; ,;  ; n; o; t;  ; n; o; r; m; a; t; i; v; e;  ; (; A; G; E; N; T; S; .; m; d; ); .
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

## BRC-0072-R001
- Requirement: Counterparty-revelation payload: {type:'counterparty-revelation', prover, verifier, counterparty (hex identity keys), revelationTime (ISO string, also the BRC-43 key ID at security level 2 with protocol 'counterparty linkage revelation'), encryptedLinkage (base64 root shared secret)}.
- Host responsibilities: H; o; s; t;  ; m; u; s; t;  ; s; u; p; p; l; y;  ; a;  ; c; u; r; r; e; n; t; ,;  ; w; e; l; l; -; f; o; r; m; e; d;  ; I; S; O;  ; r; e; v; e; l; a; t; i; o; n; T; i; m; e; ;;  ; B; e; n; d;  ; r; e; c; o; r; d;  ; g; a; t; e;  ; c; h; e; c; k; s;  ; o; n; l; y;  ; n; o; n; -; e; m; p; t; y;  ; (; c; p; _; g; a; t; e; _; t; i; m; e; ); ,;  ; i; n; v; o; i; c; e;  ; a; c; c; e; p; t; s;  ; a; n; y;  ; B; R; C; -; 4; 3;  ; k; e; y; -; I; D;  ; s; t; r; i; n; g; .
- Assumptions: C; l; o; c; k;  ; (; c; u; r; r; e; n; t;  ; I; S; O;  ; t; i; m; e; s; t; a; m; p; );  ; i; s;  ; a;  ; h; o; s; t;  ; i; n; p; u; t; ;;  ; B; e; n; d;  ; n; e; v; e; r;  ; g; e; n; e; r; a; t; e; s;  ; i; t; .
- Verdict: PARTIALLY_SATISFIED

## BRC-0072-R002
- Requirement: Counterparty encryption: compute the BRC-69 Method-1 root shared secret, then BRC-2-encrypt it to the verifier's public key under protocol [2,'counterparty linkage revelation'] with key ID = current ISO timestamp.
- Host responsibilities: A;  ; f; u; t; u; r; e;  ; s; e; n; d; e; r;  ; m; u; s; t;  ; c; o; m; p; o; s; e;  ; s; c; h; n; o; r; r; _; p; r; o; v; e;  ; +;  ; b; r; c; 2; _; e; n; c; r; y; p; t;  ; i; n; t; o;  ; a;  ; C; o; u; n; t; e; r; p; a; r; t; y; R; e; v; e; l; a; t; i; o; n;  ; r; e; c; o; r; d;  ; u; n; d; e; r;  ; e; x; p; l; i; c; i; t;  ; a; u; t; h; o; r; i; s; a; t; i; o; n; .
- Assumptions: E; n; t; r; o; p; y;  ; (; I; V; ,;  ; S; c; h; n; o; r; r;  ; n; o; n; c; e; );  ; a; n; d;  ; c; l; o; c; k;  ; a; r; e;  ; c; a; l; l; e; r;  ; i; n; p; u; t; s; .
- Verdict: PARTIALLY_SATISFIED

## BRC-0072-R003
- Requirement: Counterparty decryption: the verifier decrypts the payload with its private key against the prover's public key under the specified protocol ID and key ID (timestamp).
- Host responsibilities: V; e; r; i; f; i; e; r; s;  ; s; h; o; u; l; d;  ; b; i; n; d;  ; e; x; p; e; c; t; e; d;  ; p; r; o; v; e; r; /; v; e; r; i; f; i; e; r; /; c; o; u; n; t; e; r; p; a; r; t; y;  ; v; i; a;  ; l; i; n; k; a; g; e; .; v; e; r; i; f; y; _; c; o; u; n; t; e; r; p; a; r; t; y; _; r; e; v; e; l; a; t; i; o; n;  ; a; n; d;  ; d; e; c; i; d; e;  ; r; e; p; l; a; y;  ; t; o; l; e; r; a; n; c; e;  ; (; t; i; m; e; s; t; a; m; p;  ; i; s;  ; n; o; t;  ; f; r; e; s; h; n; e; s; s; ); .
- Assumptions: V; e; r; i; f; i; e; r;  ; p; r; i; v; a; t; e;  ; k; e; y;  ; a; n; d;  ; e; x; p; e; c; t; e; d;  ; c; l; a; i; m;  ; c; o; n; t; e; x; t;  ; a; r; e;  ; c; a; l; l; e; r;  ; i; n; p; u; t; s;  ; (; c; h; e; c; k; e; d;  ; l; a; y; e; r;  ; i; n;  ; l; i; n; k; a; g; e; .; b; e; n; d; ); .
- Verdict: PARTIALLY_SATISFIED

## BRC-0072-R004
- Requirement: Specific-revelation payload: {type:'specific-revelation', prover, verifier, counterparty, protocolID [level, protocol], keyID, encryptedLinkage} where encryption uses protocol 'specific linkage revelation <s> <p>' at level 2 with key ID equal to the disclosed specific key ID.
- Host responsibilities: H; o; s; t; s;  ; m; u; s; t;  ; s; e; r; i; a; l; i; s; e;  ; p; r; o; t; o; c; o; l; I; D;  ; a; s;  ; [; l; e; v; e; l; ,;  ; p; r; o; t; o; c; o; l; ];  ; f; a; i; t; h; f; u; l; l; y; ;;  ; B; R; C; -; 4; 3;  ; n; a; m; e;  ; l; e; n; g; t; h;  ; l; i; m; i; t; s;  ; a; p; p; l; y;  ; t; o;  ; t; h; e;  ; c; o; m; p; o; s; e; d;  ; o; u; t; e; r;  ; p; r; o; t; o; c; o; l;  ; s; t; r; i; n; g; .
- Assumptions: J; S; O; N;  ; a; r; r; a; y;  ; f; r; a; m; i; n; g;  ; o; f;  ; p; r; o; t; o; c; o; l; I; D;  ; a; n; d;  ; a; n; y;  ; p; r; o; o; f;  ; e; n; v; e; l; o; p; e;  ; a; r; e;  ; h; o; s; t; /; p; r; o; f; i; l; e;  ; c; h; o; i; c; e; s; ;;  ; B; e; n; d;  ; r; e; c; o; r; d;  ; s; p; l; i; t; s;  ; l; e; v; e; l; /; p; r; o; t; o; c; o; l; /; k; e; y; .
- Verdict: PARTIALLY_SATISFIED

## BRC-0072-R005
- Requirement: Specific encryption: compute the BRC-69 Method-2 child offset for the specific protocol/key/counterparty, then encrypt the offset to the verifier's public key under the specific-revelation protocol above.
- Host responsibilities: H; o; s; t;  ; p; r; o; v; i; d; e; r;  ; m; u; s; t;  ; d; e; r; i; v; e; +; e; n; c; r; y; p; t;  ; u; n; d; e; r;  ; s; c; o; p; e; d;  ; c; o; n; s; e; n; t;  ; a; n; d;  ; r; e; f; u; s; e;  ; p; a; y; m; e; n; t; -; n; a; m; e; s; p; a; c; e; /; s; e; l; f; /; a; n; y; o; n; e;  ; c; a; s; e; s;  ; p; e; r;  ; l; o; c; a; l;  ; p; o; l; i; c; y; .
- Assumptions: A; u; t; h; o; r; i; s; a; t; i; o; n; ,;  ; i; d; e; n; t; i; t; y;  ; k; e; y; ,;  ; e; n; t; r; o; p; y;  ; (; I; V; );  ; a; n; d;  ; v; e; r; i; f; i; e; r;  ; k; e; y;  ; a; u; t; h; e; n; t; i; c; a; t; i; o; n;  ; a; r; e;  ; h; o; s; t;  ; i; n; p; u; t; s; .
- Verdict: PARTIALLY_SATISFIED

## BRC-0072-R006
- Requirement: Specific decryption: the verifier decrypts with its private key against the prover's public key under the specified protocol ID and key ID; proof-type-0 payloads yield an explicitly unverified linkage result.
- Host responsibilities: V; e; r; i; f; i; e; r; s;  ; m; u; s; t;  ; t; r; e; a; t;  ; U; n; v; e; r; i; f; i; e; d; S; p; e; c; i; f; i; c; L; i; n; k; a; g; e;  ; a; s;  ; p; r; o; v; e; r; -; a; s; s; e; r; t; e; d; ,;  ; n; e; v; e; r;  ; a; s;  ; p; r; o; v; e; d;  ; (; B; R; C; -; 9; 3; /; 9; 7; ); .
- Assumptions: E; x; p; e; c; t; e; d;  ; c; l; a; i; m;  ; c; o; n; t; e; x; t;  ; b; i; n; d; i; n; g;  ; i; s;  ; i; n;  ; l; i; n; k; a; g; e; .; c; h; e; c; k; _; s; p; e; c; i; f; i; c; _; r; e; v; e; l; a; t; i; o; n;  ; (; b; e; f; o; r; e;  ; c; r; y; p; t; o; ); .
- Verdict: PARTIALLY_SATISFIED

## BRC-0072-R007
- Requirement: Implementation: use precise protocol/key IDs matching the linkage, accurate timestamps as counterparty-revelation key IDs, ensure secure decryption, verify received payloads are legitimate (accurate key linkages), and store linkage information encrypted away from less sensitive data.
- Host responsibilities: H; o; s; t; s;  ; m; u; s; t;  ; s; u; p; p; l; y;  ; t; h; e;  ; e; x; p; e; c; t; e; d;  ; C; l; a; i; m; C; o; n; t; e; x; t; ,;  ; e; n; f; o; r; c; e;  ; t; i; m; e; s; t; a; m; p;  ; p; o; l; i; c; y; ,;  ; a; n; d;  ; s; t; o; r; e;  ; a; n; y;  ; r; e; t; a; i; n; e; d;  ; l; i; n; k; a; g; e;  ; m; a; t; e; r; i; a; l;  ; e; n; c; r; y; p; t; e; d;  ; a; n; d;  ; a; c; c; e; s; s; -; c; o; n; t; r; o; l; l; e; d; .
- Assumptions: C; l; a; i; m; -; c; o; n; t; e; x; t;  ; e; x; p; e; c; t; a; t; i; o; n; s; ,;  ; c; l; o; c; k; /; f; r; e; s; h; n; e; s; s;  ; p; o; l; i; c; y;  ; a; n; d;  ; e; n; c; r; y; p; t; e; d;  ; s; t; o; r; a; g; e;  ; a; r; e;  ; h; o; s; t;  ; r; e; s; p; o; n; s; i; b; i; l; i; t; i; e; s; ;;  ; B; e; n; d;  ; p; r; o; v; i; d; e; s;  ; t; h; e;  ; c; h; e; c; k; e; d;  ; b; i; n; d; i; n; g;  ; l; a; y; e; r; .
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

## BRC-0076-R001
- Requirement: Status scope: GASP is an exploratory graph-synchronization proposal, not the current wallet-toolbox storage sync (BRC-40 chunked resumable protocol); current exchanges use BEEF/Atomic BEEF rather than this bloom-filter INV flow.
- Host responsibilities: Hosts must not present BRC-40 chunked sync or BEEF exchange as GASP bloom/INV sync; label the protocol actually used.
- Assumptions: Exploratory status means absence of a GASP transport is deferral, not nonconformance with current wallet sync (BRC-40).
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0076-R002
- Requirement: Initialization (Step 1): Alice initiates sync by sending a bloom filter containing all of her current spendable TXID+VOUTs as elements.
- Host responsibilities: Build the filter over exactly the current spendable outpoint set with a documented encoding/parameters, and transmit it as the sync initiation (or declare GASP unsupported).
- Assumptions: 'Spendable' set and filter parameters are host choices until the spec pins them; TXID+VOUT element encoding must still be unambiguous for interop.
- Verdict: INDETERMINATE

## BRC-0076-R003
- Requirement: Receiving and building list (Step 2): Bob receives Alice's filter and builds the list of his items that are not members of the filter set.
- Host responsibilities: Enumerate local items, test membership against the received filter, and drive Step 3 only for non-members.
- Assumptions: Bob's item universe is his local spendable/known set; false positives of the filter are handled by later steps.
- Verdict: INDETERMINATE

## BRC-0076-R004
- Requirement: Transaction verification / INV contents (Step 3): for each non-member item Bob sends an INV including the output transaction and merkle proof, associated metadata, and the list of VOUTs spent by its inputs with associated metadata hashes.
- Host responsibilities: Assemble INV from the actual transaction, its proof, metadata, and true spent-input list; only then invoke inv_ok/scan_inv.
- Assumptions: metadata field carries the metadata hash (32-byte check); raw metadata bytes/preimages are Step-3/R005 host payloads.
- Verdict: PARTIALLY_SATISFIED

## BRC-0076-R005
- Requirement: INV preimage disclosure (Step 3): each metadata hash in the INV must be accompanied by its preimage, including all metadata and the merkle proof or broadcast response.
- Host responsibilities: Pin the metadata hash/preimage encoding, reveal preimages with INVs, and reject hashes whose preimage does not recompute.
- Assumptions: Preimage includes all metadata (labels/descriptions/timestamps and spent-VOUT metadata per Step 3) plus proof/broadcast response as applicable.
- Verdict: INDETERMINATE

## BRC-0076-R006
- Requirement: Alice's response (Step 4): for each INV Alice lists input transactions she does not know; if she has the transaction but the metadata hash differs she requests updated metadata; if she lacks it she requests the entire transaction.
- Host responsibilities: Classify each INV item (absent / present-same-hash / present-different-hash), emit the corresponding request list, and never upgrade RequestMetadata to full-tx trust.
- Assumptions: Host computes knowledge per INV item from local storage + preimage-verified metadata (R005 gap applies).
- Verdict: PARTIALLY_SATISFIED

## BRC-0076-R007
- Requirement: Recursive transaction sync (Step 5): Bob answers requests with an INV containing the encompassing transaction, done recursively; a full transaction carries all metadata, while metadata-only replies carry the spent-VOUT list and metadata hashes.
- Host responsibilities: Drive request->INV recursion to closure, distinguishing full-tx replies (all metadata) from metadata-only replies (spent list+hashes), with cycle/depth bounds.
- Assumptions: Recursion terminates when every input is proven (Security Measures) or ignored under Step 6.
- Verdict: INDETERMINATE

## BRC-0076-R008
- Requirement: Error handling and recovery (Step 6): on errors the affected transactions are ignored and not synced; transactions that cannot be fully anchored to the blockchain are ignored; one party's failures are not communicated to the other (declaratory protocol).
- Host responsibilities: Skip (never store as synced) errored/unanchored transactions, continue other items, and keep failure details local per declaratory semantics.
- Assumptions: Rejected{} is the host's cue to skip storage of that transaction, not to abort the sync session.
- Verdict: PARTIALLY_SATISFIED

## BRC-0076-R009
- Requirement: Finalization (Step 7): sync continues until there are no more INVs for Bob to send; once complete, all of Bob's records are considered synced with Alice.
- Host responsibilities: Track outstanding requests/INVs, declare completion only at quiescence, and record which items were ignored vs synced.
- Assumptions: Ignored (Step 6) transactions do not block finalization; 'synced' means accepted-and-stored, not merely INV'd.
- Verdict: INDETERMINATE

## BRC-0076-R010
- Requirement: Role reversal (Step 8): roles reverse, Bob sends Alice a bloom filter, and the parties exchange data in the other direction following the same steps.
- Host responsibilities: After first-direction quiescence, initiate the mirrored filter/INV exchange and apply identical verification/error rules.
- Assumptions: Reversal reuses the same steps with parties swapped; no new wire rules.
- Verdict: INDETERMINATE

## BRC-0076-R011
- Requirement: Security measures: verify merkle proofs and the longest chain of block headers; recursively request until all inputs are fully proven; invalidate transactions that cannot be linked back to a valid proof.
- Host responsibilities: Supply a correctly selected longest-chain view, treat Rejected as invalidated/ignored, and drive recursion until inputs are proven or ignored.
- Assumptions: ChainView is the host's longest-chain anchor; AtomicAncestry packages carry their own ancestry proof.
- Verdict: PARTIALLY_SATISFIED

## BRC-0076-R012
- Requirement: Notes/conclusion: GASP is adaptable to various chains, recursive thoroughness ensures complete synchronization, and the protocol emphasizes security, efficiency and data integrity.
- Host responsibilities: None beyond R002-R011; do not quote completeness prose as a conformance guarantee.
- Assumptions: Notes/conclusion are non-normative prose; completeness is assessed via R007/R009 mechanics, not asserted here.
- Verdict: JUSTIFIED_DEFERRAL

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

## BRC-0087-R001
- Requirement: Network services dealing with the same transactions and protocols should negotiate and agree on a common name for their topic managers and lookup services
- Host responsibilities: Node/service operators must negotiate and publish one common tm_/ls_ name per service across nodes
- Assumptions: (none)
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0087-R002
- Requirement: Names should be consistent across implementations, clear and descriptive, and concise (while names embedding an on-chain identifier such as the BRC-207 per-asset names are necessarily longer)
- Host responsibilities: Service authors must choose descriptive names; reviewers/operators judge clarity and conciseness
- Assumptions: (none)
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0087-R009
- Requirement: The prefix must be followed by a descriptor of the topic / a brief descriptor of the lookup service functionality
- Host responsibilities: Service authors must supply a meaningful descriptor after tm_/ls_
- Assumptions: A descriptor character following the prefix is structural; whether it describes the service is author judgement.
- Verdict: PARTIALLY_SATISFIED

## BRC-0087-R011
- Requirement: Each overlay node/service provider must update existing names and ensure new implementations follow these conventions (rename existing topic managers and lookup services accordingly)
- Host responsibilities: Operators must rename deployed topic managers/lookup services to tm_/ls_ form and register only conforming names in adverts
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0088-R001
- Requirement: Components: each node running overlay services will implement topic managers and lookup services for both SHIP and SLAP, comprising SHIP topic managers, SLAP lookup services, an Advertiser (creation/revocation of SHIP/SLAP advertisements), and an Overlay Services Engine coordinating processing, advertisement alignment and synchronization.
- Host responsibilities: Host implements/runs SHIP topic managers, SLAP lookup services, Advertiser and Engine processes; Bend provides typed records and pure transition/admission checks only.; Host owns overlay storage, configuration of hosted topics/services, and the peer transport between nodes.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0088-R002
- Requirement: Status-note transport evolution: core SHIP/SLAP concepts remain current but transports evolved - SHIP submissions are commonly BEEF over POST /submit with topics provided separately, SLAP resolution is against service names such as ls_kvstore, topic names are expected to start with tm_, returned lookup data is output-list responses backed by BEEF rather than hydrated JSON UTXO objects, and host resolution includes caching, stale-while-revalidate and backoff/reputation; read together with updated BRC-22, BRC-24 and BRC-64.
- Host responsibilities: Host serves POST /submit (BEEF body, topics separate), serves SLAP lookups by service name, and returns output-list+BEEF answers; Bend validates only the typed/byte shapes.; Host implements tracker resolution caching, stale-while-revalidate and host backoff/reputation around Bend lookup verification.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0088-R003
- Requirement: Alignment: each node must ensure alignment between the SHIP and SLAP advertisements it has sent out and the current set of topic managers and lookup services it is configured with.
- Host responsibilities: Host must diff its configured SHIP topics / SLAP services against advertisements sent (including revocations) and re-advertise or revoke on any divergence; Bend cannot observe host configuration or sent advertisements.; Host must persist AdvertiserState generation/txid_ref atomically with advertisement submission so a restart cannot repeat a stale generation.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0088-R004
- Requirement: Hosting SHIP/SLAP overlay networks: nodes host copies of the SHIP and SLAP overlay networks, ensuring they are updated with new advertisements or revocations.
- Host responsibilities: Host stores the node's SHIP/SLAP advertisement copies, applies admitted advertisements/revocations through Bend admission, and synchronizes them with peers.; Host supplies authenticated chain views/policies for SPV verification inside apply_live_transition.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0088-R005
- Requirement: Advertisement submission: any node can submit SHIP/SLAP advertisements to another node if it knows its host base URL, updating the overlay network; nodes submit their own advertisement transactions to themselves to update hosted copies and propagate them to other nodes.
- Host responsibilities: Host submits advertisement transactions to known base URLs (including itself) via the BRC-22 submission path and propagates admitted advertisements onward.; Host decides peer selection/retry; Bend admission is stateless per output and cannot deduplicate resubmissions.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0088-R006
- Requirement: Transaction propagation by the Engine: on new submissions the Engine ensures propagation to relevant nodes based on SHIP advertisements, updates lookup services with new or spent outputs, delegates submission/verification/output admittance to the relevant topic managers, and returns per-topic admittance instructions indicating admitted outputs and retained historical coins.
- Host responsibilities: Host topic managers decide per-topic admittance; host Engine must route submissions to relevant peers per SHIP advertisements and maintain lookup indexes for new/spent outputs.; Host supplies SPV chain view/policy and persists the returned TopicState atomically before acknowledging the submission.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0088-R007
- Requirement: Current resolver behaviour: resolver implementations query multiple SLAP trackers in parallel, cache resolved competent hosts per service, reuse stale host sets while refreshing them in the background, and temporarily back off failing hosts rather than hammering them continuously.
- Host responsibilities: Host resolver must query trackers, cache competent hosts per service, serve stale sets during background refresh, and back off failing hosts; Bend provides only the lookup-answer verification such a resolver would consume.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0088-R008
- Requirement: Current broadcaster behaviour: reject topic names not starting with tm_, use ls_ship lookups shaped {topics:[tm_example]} to find interested hosts, use http://localhost:8080 for local-development presets, require HTTPS host URLs in production unless local HTTP is explicitly enabled, and by default consider a broadcast successful only when at least one responsive host acknowledges every requested topic (applications may tighten to all hosts).
- Host responsibilities: Host broadcaster must reject non-tm_ topics, query ls_ship with {topics:[...]}, apply localhost/HTTPS production rules, and count per-topic acknowledgments with the stated default or a tighter configured policy.; Host must not treat submission transport success as topic acknowledgement; acknowledgment semantics are host/network duties.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0088-R009
- Requirement: SHIP token format: Field 1 is the string SHIP, Field 2 is the BRC-31 identity key of the advertiser, Field 3 is the host base URL for submissions (HTTPS in production, plain HTTP only for local development in current interoperable implementations), Field 4 is the topic name hosted by the advertiser.
- Host responsibilities: Host/wallet encodes the four fields as a PushDrop token (R011); Bend admission parses and validates them.; Host must use the strong admission path (admit_discovery_output/verify_discovery_advert), not ship_token_ok alone, for trust decisions.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0088-R010
- Requirement: SLAP token format: Field 1 is the string SLAP, Field 2 is the BRC-31 identity key of the advertiser, Field 3 is the host base URL for lookups (HTTPS in production, plain HTTP only for local development), Field 4 is the service name represented by a BRC-24 service ID.
- Host responsibilities: Host/wallet encodes SLAP fields as a PushDrop token (R011); host must use strong admission for trust decisions.; Host supplies the local_http deployment assertion; Bend never infers it from the URL except the localhost/127.0.0.1 record-level allowance.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0088-R011
- Requirement: Token creation and submission: the advertiser creates a transaction output containing the token, encoding the advertisement fields as a PushDrop token, locking it using the advertiser's wallet identity under BRC-100 protocol [2, Service Host Interconnect] for SHIP or [2, Service Lookup Availability] for SLAP, key ID 1, counterparty self, then creates and submits the transaction output.
- Host responsibilities: Advertiser wallet (BRC-100 createAction) must encode fields as PushDrop data, derive the locking key under [2, Service Host Interconnect]/[2, Service Lookup Availability] key 1 counterparty self (pinned profile) or the SDK anyone profile, fund the output, and submit it - including to itself (R004/R005).; Host must keep the advertiser private key in the wallet boundary; Bend verification for the self profile (Brc88OwnedSelf) requires the owner private key and is unavailable to unrelated public verifiers.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0088-R012
- Requirement: Token validation steps 1-2: nodes validate the identity key's link to the signature-producing key before admitting the output, by extracting token fields and verifying the SHIP/SLAP identifier.
- Host responsibilities: Host selects kind (Ship/Slap), verification profile and local_http policy, and supplies the output script+satoshis from the submitted transaction; Bend extracts and checks fields.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0088-R013
- Requirement: Token validation step 3: nodes verify the locking key and signature, validating the identity key's link to the signature-producing key before admitting the output.
- Host responsibilities: Host supplies verification profile and, for Brc88OwnedSelf, the advertiser private key inside the trust boundary; host must not expose that key to untrusted verifiers.; Host treats any DiscoveryError as non-admission; Bend returns no partial VerifiedDiscovery on failure.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0088-R014
- Requirement: Admission if valid: nodes admit the SHIP/SLAP token output if valid (after field extraction, identifier verification, and locking-key/signature verification).
- Host responsibilities: Host records admitted advertisements in its hosted SHIP/SLAP copies, deduplicates resubmissions, and applies revocations/spends; Bend admission is per-output and stateless.; Host supplies TxOutBytes (satoshis+script) extracted from the submitted transaction; Bend does not fetch outputs itself.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0088-R015
- Requirement: Implementation guidance: developers should implement a server that hosts SHIP topic managers and SLAP lookup services; production interoperability assumes HTTPS host URLs and local development commonly uses http://localhost:8080; custom multi-scheme facilitator ideas from BRC-101 are not part of current minimum interoperable behaviour and are future extensions, not baseline requirements.
- Host responsibilities: Developer/host implements the SHIP/SLAP server (topic managers + lookup services) and chooses local-development presets; production deployments must use HTTPS base URLs.; Multi-scheme (BRC-101) facilitators must not be assumed by peers; Bend rejects composite schemes at admission.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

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

## BRC-0101-R002
- Requirement: Current resolver and broadcaster implementations expect concrete host base URLs in SHIP and SLAP advertisements and use https: in production.
- Host responsibilities: Host supplies the local_preset boolean and the advertised URL string; Bend never fetches the host, so reachability/DNS/TLS validity of the concrete host remain host duties.
- Assumptions: Descriptive lines about current ts-sdk resolver/broadcaster behavior are mirrored as BendBSV admission policy; ts-sdk itself is external and not assessed.
- Verdict: PARTIALLY_SATISFIED

## BRC-0101-R003
- Requirement: Current implementations allow plain http: only for the SDK's local preset.
- Host responsibilities: Host/deployment config asserts local_preset only for genuine local development; production hosts must not set it. Bend cannot audit the deployment environment.
- Assumptions: The caller-supplied local_preset Bool faithfully models the SDK local preset deployment choice.
- Verdict: PARTIALLY_SATISFIED

## BRC-0101-R004
- Requirement: Current implementations do not negotiate composite schemes such as https+bsvauth+smf: or non-HTTP transports directly from advertisement URLs.
- Host responsibilities: Hosts must not expect peers to negotiate facilitator features from advertisement URL schemes; any future negotiation needs a concrete facilitator specification (R013).
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0101-R005
- Requirement: Implementers SHOULD therefore treat the mechanisms described below as future extension ideas, not as present-day interoperability requirements.
- Host responsibilities: Implementers/hosts must not treat the example schemes as interoperability targets until a concrete facilitator specification exists.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0101-R006
- Requirement: Currently, there are only HTTPS URLs within SHIP and SLAP advertisements.
- Host responsibilities: Advertisers must publish https base URLs (or preset-gated local http); Bend admission rejects all other schemes.
- Assumptions: The descriptive present-tense claim is assessed as the admission policy BendBSV enforces, not as a verified census of live advertisements.
- Verdict: PARTIALLY_SATISFIED

## BRC-0101-R007
- Requirement: The https: scheme indicates that, according to pre-defined rules (such as headers and the /submit or /lookup paths), submission or lookups are facilitated over HTTPS.
- Host responsibilities: Host implements the HTTPS facilitator server (submission/lookup endpoints, headers, TLS) behind an admitted https base URL; Bend validates only the advertisement URL form and the signed announcement.
- Assumptions: Pre-defined facilitation rules are those of the BRC-22 topic-manager / BRC-24 lookup-service specifications, incorporated by reference.
- Verdict: PARTIALLY_SATISFIED

## BRC-0101-R008
- Requirement: Other URL schemes can be used in the protocol portion of URLs for scenarios such as pre-submission authentication, charging for submission/lookup, off-chain/private values, non-final trajectories, real-time lookups, IPv6 bridges, or non-HTTPS/non-internet transports such as radio/JS8 Call.
- Host responsibilities: Future facilitator operators would own authentication, charging, off-chain value handling, and transport bridging; none is specified concretely enough to assign to a host contract today.
- Assumptions: (none)
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0101-R009
- Requirement: Future SHIP advertisements might use composite schemes such as https+bsvauth+smf://, https+bsvauth+scrypt-offchain://, or https+rtt:// (examples given), rather than only https:// URLs contemplated currently.
- Host responsibilities: A future facilitator host would need to publish a concrete specification for bsvauth/smf/scrypt-offchain/rtt scheme semantics before any Bend or wallet support could be assigned.
- Assumptions: Example URLs are illustrative ('might be something like'), not a scheme registry or grammar.
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0101-R010
- Requirement: A future SLAP advertisement might use wss:// for real-time event-listening live WebSocket lookup streaming (example given).
- Host responsibilities: A future real-time lookup host would provide the wss endpoint and streaming protocol; clients would need subscription/replay semantics that BRC-101 does not define.
- Assumptions: (none)
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0101-R011
- Requirement: A future SLAP advertisement might use js8c+bsvauth+smf: with a GPS/frequency/radius query for JS8 Call lookup (example given; grammar unspecified).
- Host responsibilities: A future JS8 Call facilitator/bridge host would own radio transport, coordinate/frequency semantics, and bsvauth/smf negotiation; none is defined in the pinned text.
- Assumptions: (none)
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0101-R012
- Requirement: The example SHIP/SLAP schemes would allow advertising overlay services with advanced capabilities including real-time updates, non-final submission, mutual authentication, payment, off-chain/private values, and non-HTTP transports.
- Host responsibilities: Capability facilitation (auth, payment, streaming, off-chain data) would be host/service duties under future facilitator specifications.
- Assumptions: (none)
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0101-R013
- Requirement: Wallets and overlay clients SHOULD assume plain HTTPS base URLs (or local HTTP for development) when processing SHIP and SLAP advertisements, until a concrete facilitator specification and interoperable implementation exist.
- Host responsibilities: Wallet/host integrators must route SHIP/SLAP advertisement URLs through the Bend admission path (or replicate its https/preset-http-only policy) and must supply the local-development decision explicitly.
- Assumptions: 'Until a concrete facilitator specification and interoperable implementation exist' remains true at the pinned revision; no such specification is in tree.
- Verdict: PARTIALLY_SATISFIED

## BRC-0103-R001
- Requirement: BRC-103 messages MUST NOT define an alternate certificate binary layout or signature preimage; JSON carries the BRC-52 core plus unsigned extensions such as verifier keyring, binary carries BRC-52 CertificateBinary or the length-prefixed certificate-with-keyring envelope.
- Host responsibilities: H; o; s; t;  ; J; S; O; N;  ; a; d; a; p; t; e; r; s;  ; m; u; s; t;  ; e; m; i; t;  ; B; R; C; -; 5; 2;  ; c; o; r; e;  ; +;  ; k; e; y; r; i; n; g;  ; m; e; m; b; e; r; s;  ; v; e; r; b; a; t; i; m; ,;  ; n; e; v; e; r;  ; r; e; -; s; e; r; i; a; l; i; s; e;  ; t; h; e;  ; s; i; g; n; e; d;  ; p; r; e; i; m; a; g; e; .
- Assumptions: J; S; O; N;  ; f; r; a; m; i; n; g;  ; o; f;  ; m; e; s; s; a; g; e; s;  ; i; s;  ; h; o; s; t; -; s; i; d; e; ;;  ; B; e; n; d;  ; r; e; c; o; r; d; s;  ; a; r; e;  ; t; y; p; e; d;  ; v; a; l; u; e; s; .
- Verdict: PARTIALLY_SATISFIED

## BRC-0103-R002
- Requirement: Master Certificate = BRC-52 core + complete master keyring, normally wallet-stored and not sent to ordinary verifiers; Verifiable Certificate = core + verifier-specific keyring with all encrypted fields present but revelation keys only for disclosed fields.
- Host responsibilities: H; o; l; d; e; r; s;  ; m; u; s; t;  ; n; e; v; e; r;  ; a; t; t; a; c; h;  ; c; o; m; p; l; e; t; e;  ; m; a; s; t; e; r;  ; k; e; y; r; i; n; g; s;  ; t; o;  ; p; e; e; r;  ; m; e; s; s; a; g; e; s; ;;  ; r; e; c; e; i; v; e; _; i; n; i; t; i; a; l; _; r; e; q; u; e; s; t;  ; c; e; r; t; s; _; t; o; _; s; e; n; d;  ; i; s;  ; a;  ; h; o; s; t; -; s; u; p; p; l; i; e; d;  ; l; i; s; t;  ; B; e; n; d;  ; d; o; e; s;  ; n; o; t;  ; i; t; s; e; l; f;  ; m; i; n; i; m; i; s; e;  ; (; s; e; e;  ; R; 0; 1; 1; ); .
- Assumptions: W; h; e; t; h; e; r;  ; a;  ; p; r; e; s; e; n; t; e; d;  ; e; n; v; e; l; o; p; e;  ; i; s;  ; m; a; s; t; e; r;  ; o; r;  ; v; e; r; i; f; i; a; b; l; e;  ; i; s;  ; d; e; t; e; r; m; i; n; e; d;  ; b; y;  ; w; h; i; c; h;  ; k; e; y; r; i; n; g;  ; t; h; e;  ; h; o; l; d; e; r;  ; c; o; n; s; t; r; u; c; t; e; d; ;;  ; B; e; n; d;  ; e; n; c; o; d; e;  ; c; h; e; c; k; s;  ; n; a; m; e; s;  ; s; u; b; s; e; t;  ; +;  ; s; i; g; n; a; t; u; r; e;  ; p; r; e; s; e; n; c; e; ,;  ; n; o; t;  ; c; o; m; p; l; e; t; e; n; e; s; s;  ; f; o; r;  ; v; e; r; i; f; i; e; r;  ; e; n; v; e; l; o; p; e; s; .
- Verdict: PARTIALLY_SATISFIED

## BRC-0103-R003
- Requirement: Certificate creation, signature verification, field decryption and revocation checks MUST follow BRC-52; the verifier MUST verify the BRC-52 core signature before accepting any decrypted field and MUST treat a spent non-sentinel revocationOutpoint as revoked.
- Host responsibilities: H; o; s; t;  ; m; u; s; t;  ; i; n; s; t; a; l; l;  ; a;  ; f; r; e; s; h;  ; a; u; t; h; e; n; t; i; c; a; t; e; d;  ; R; e; v; o; c; a; t; i; o; n; V; i; e; w;  ; (; s; e; t; _; s; e; s; s; i; o; n; _; r; e; v; o; c; a; t; i; o; n; _; v; i; e; w;  ; c; l; e; a; r; s;  ; p; r; i; o; r;  ; v; a; l; i; d; a; t; i; o; n; );  ; b; e; f; o; r; e;  ; a; c; c; e; p; t; i; n; g;  ; e; x; c; h; a; n; g; e; s; .
- Assumptions: R; e; v; o; c; a; t; i; o; n;  ; o; b; s; e; r; v; a; t; i; o; n; s;  ; a; n; d;  ; t; r; u; s; t; e; d; -; c; e; r; t; i; f; i; e; r;  ; p; o; l; i; c; y;  ; a; r; e;  ; s; u; p; p; l; i; e; d;  ; v; i; e; w; s; ;;  ; U; n; k; n; o; w; n; R; e; v; o; c; a; t; i; o; n;  ; f; a; i; l; s;  ; c; l; o; s; e; d; .
- Verdict: PARTIALLY_SATISFIED

## BRC-0103-R004
- Requirement: Each peer message contains version, messageType (initialRequest|initialResponse|certificateRequest|certificateResponse|general), identityKey, nonce fields, signature, and optional certificates/requestedCertificates/payload.
- Host responsibilities: H; o; s; t; s;  ; m; u; s; t;  ; m; a; p;  ; w; i; r; e;  ; f; i; e; l; d; s;  ; e; x; a; c; t; l; y;  ; (; i; n; i; t; i; a; l; N; o; n; c; e; /; y; o; u; r; N; o; n; c; e; /; n; o; n; c; e;  ; s; e; m; a; n; t; i; c; s;  ; d; i; f; f; e; r;  ; p; e; r;  ; t; y; p; e; );  ; a; n; d;  ; r; e; j; e; c; t;  ; u; n; k; n; o; w; n;  ; m; e; s; s; a; g; e; T; y; p; e; s; .
- Assumptions: B; e; n; d;  ; m; e; s; s; a; g; e; s;  ; a; r; e;  ; t; y; p; e; d;  ; r; e; c; o; r; d; s; ;;  ; J; S; O; N; /; b; i; n; a; r; y;  ; w; i; r; e;  ; f; r; a; m; i; n; g;  ; a; n; d;  ; f; i; e; l; d; -; n; a; m; e;  ; m; a; p; p; i; n; g;  ; a; r; e;  ; h; o; s; t;  ; a; d; a; p; t; e; r; s;  ; (; B; R; C; -; 1; 0; 4;  ; c; o; v; e; r; s;  ; H; T; T; P;  ; f; r; a; m; i; n; g;  ; s; e; p; a; r; a; t; e; l; y; ); .
- Verdict: PARTIALLY_SATISFIED

## BRC-0103-R005
- Requirement: The protocol mandates no specific transport; any medium that delivers messages reliably/semi-reliably and allows receiving peer messages (HTTP, WebSockets, Bluetooth, NFC, local calls) can be used.
- Host responsibilities: H; o; s; t;  ; m; u; s; t;  ; d; e; l; i; v; e; r;  ; e; a; c; h;  ; m; e; s; s; a; g; e;  ; o; n; c; e;  ; t; o;  ; t; h; e;  ; s; t; a; t; e;  ; m; a; c; h; i; n; e;  ; a; n; d;  ; p; u; b; l; i; s; h;  ; o; n; l; y;  ; a; c; c; e; p; t; e; d;  ; s; u; c; c; e; s; s; o; r;  ; A; u; t; h; S; t; a; t; e;  ; v; a; l; u; e; s;  ; (; s; e; e;  ; R; 0; 1; 2; ); .
- Assumptions: T; r; a; n; s; p; o; r; t;  ; r; e; l; i; a; b; i; l; i; t; y; /; o; r; d; e; r; i; n; g; /; c; o; n; f; i; d; e; n; t; i; a; l; i; t; y;  ; a; r; e;  ; e; n; t; i; r; e; l; y;  ; h; o; s; t; -; p; r; o; v; i; d; e; d; .
- Verdict: PARTIALLY_SATISFIED

## BRC-0103-R006
- Requirement: A session record contains isAuthenticated, locally generated random 256-bit sessionNonce, peerNonce, and peerIdentityKey; it is created/updated when a handshake starts or completes, and nonces+signatures make replay fail.
- Host responsibilities: H; o; s; t;  ; s; u; p; p; l; i; e; s;  ; c; e; r; t; i; f; i; c; a; t; e;  ; t; r; u; s; t;  ; p; o; l; i; c; y; ,;  ; r; e; v; o; c; a; t; i; o; n;  ; v; i; e; w; s;  ; a; n; d;  ; e; x; p; e; c; t; e; d; -; p; e; e; r;  ; p; i; n; n; i; n; g; ;;  ; T; L; S; /; t; r; a; n; s; p; o; r; t;  ; c; o; n; f; i; d; e; n; t; i; a; l; i; t; y;  ; i; s;  ; h; o; s; t; -; s; i; d; e;  ; (; R; 0; 1; 7; ); .
- Assumptions: H; o; s; t;  ; s; u; p; p; l; i; e; s;  ; C; S; P; R; N; G;  ; n; o; n; c; e; s;  ; (; e; x; a; c; t; l; y;  ; 3; 2;  ; b; y; t; e; s;  ; e; n; f; o; r; c; e; d; ); ,;  ; w; a; l; l; -; c; l; o; c; k; /; T; i; m; e; P; o; l; i; c; y;  ; v; a; l; u; e; s; ,;  ; a; n; d;  ; p; e; r; s; i; s; t; s;  ; A; u; t; h; S; t; a; t; e;  ; s; e; r; i; a; l; l; y;  ; -;  ; p; u; b; l; i; s; h; i; n; g;  ; o; n; l; y;  ; a; c; c; e; p; t; e; d;  ; s; u; c; c; e; s; s; o; r;  ; s; t; a; t; e; s; .
- Verdict: PARTIALLY_SATISFIED

## BRC-0103-R007
- Requirement: Handshake: A sends initialRequest{messageType, identityKey=A, initialNonce=A_Nonce[, requestedCertificates]}; B replies initialResponse{identityKey=B, initialNonce=B_Nonce, yourNonce=A_Nonce[, certificates], signature over (A_Nonce+B_Nonce)}; A verifies via that signature and marks the session authenticated.
- Host responsibilities: H; o; s; t;  ; s; u; p; p; l; i; e; s;  ; c; e; r; t; i; f; i; c; a; t; e;  ; t; r; u; s; t;  ; p; o; l; i; c; y; ,;  ; r; e; v; o; c; a; t; i; o; n;  ; v; i; e; w; s;  ; a; n; d;  ; e; x; p; e; c; t; e; d; -; p; e; e; r;  ; p; i; n; n; i; n; g; ;;  ; T; L; S; /; t; r; a; n; s; p; o; r; t;  ; c; o; n; f; i; d; e; n; t; i; a; l; i; t; y;  ; i; s;  ; h; o; s; t; -; s; i; d; e;  ; (; R; 0; 1; 7; ); .
- Assumptions: H; o; s; t;  ; s; u; p; p; l; i; e; s;  ; C; S; P; R; N; G;  ; n; o; n; c; e; s;  ; (; e; x; a; c; t; l; y;  ; 3; 2;  ; b; y; t; e; s;  ; e; n; f; o; r; c; e; d; ); ,;  ; w; a; l; l; -; c; l; o; c; k; /; T; i; m; e; P; o; l; i; c; y;  ; v; a; l; u; e; s; ,;  ; a; n; d;  ; p; e; r; s; i; s; t; s;  ; A; u; t; h; S; t; a; t; e;  ; s; e; r; i; a; l; l; y;  ; -;  ; p; u; b; l; i; s; h; i; n; g;  ; o; n; l; y;  ; a; c; c; e; p; t; e; d;  ; s; u; c; c; e; s; s; o; r;  ; s; t; a; t; e; s; .
- Verdict: PARTIALLY_SATISFIED

## BRC-0103-R008
- Requirement: Each party uses a cryptographically secure random generator for nonces (e.g. 32 bytes); the verifying side must ensure the nonce is matched/echoed in subsequent messages (optional HMAC-based nonce tracking).
- Host responsibilities: H; o; s; t;  ; s; u; p; p; l; i; e; s;  ; c; e; r; t; i; f; i; c; a; t; e;  ; t; r; u; s; t;  ; p; o; l; i; c; y; ,;  ; r; e; v; o; c; a; t; i; o; n;  ; v; i; e; w; s;  ; a; n; d;  ; e; x; p; e; c; t; e; d; -; p; e; e; r;  ; p; i; n; n; i; n; g; ;;  ; T; L; S; /; t; r; a; n; s; p; o; r; t;  ; c; o; n; f; i; d; e; n; t; i; a; l; i; t; y;  ; i; s;  ; h; o; s; t; -; s; i; d; e;  ; (; R; 0; 1; 7; ); .
- Assumptions: H; o; s; t;  ; s; u; p; p; l; i; e; s;  ; C; S; P; R; N; G;  ; n; o; n; c; e; s;  ; (; e; x; a; c; t; l; y;  ; 3; 2;  ; b; y; t; e; s;  ; e; n; f; o; r; c; e; d; ); ,;  ; w; a; l; l; -; c; l; o; c; k; /; T; i; m; e; P; o; l; i; c; y;  ; v; a; l; u; e; s; ,;  ; a; n; d;  ; p; e; r; s; i; s; t; s;  ; A; u; t; h; S; t; a; t; e;  ; s; e; r; i; a; l; l; y;  ; -;  ; p; u; b; l; i; s; h; i; n; g;  ; o; n; l; y;  ; a; c; c; e; p; t; e; d;  ; s; u; c; c; e; s; s; o; r;  ; s; t; a; t; e; s; .
- Verdict: PARTIALLY_SATISFIED

## BRC-0103-R009
- Requirement: Message signing: collect relevant data (general messages sign payload plus ephemeral requestNonce+peerNonce binding), sign via BKDS BRC-100 mechanisms, place in signature field; verification recomputes the preimage and verifies with the alleged identityKey, rejecting invalid signatures.
- Host responsibilities: H; o; s; t;  ; s; u; p; p; l; i; e; s;  ; c; e; r; t; i; f; i; c; a; t; e;  ; t; r; u; s; t;  ; p; o; l; i; c; y; ,;  ; r; e; v; o; c; a; t; i; o; n;  ; v; i; e; w; s;  ; a; n; d;  ; e; x; p; e; c; t; e; d; -; p; e; e; r;  ; p; i; n; n; i; n; g; ;;  ; T; L; S; /; t; r; a; n; s; p; o; r; t;  ; c; o; n; f; i; d; e; n; t; i; a; l; i; t; y;  ; i; s;  ; h; o; s; t; -; s; i; d; e;  ; (; R; 0; 1; 7; ); .
- Assumptions: H; o; s; t;  ; s; u; p; p; l; i; e; s;  ; C; S; P; R; N; G;  ; n; o; n; c; e; s;  ; (; e; x; a; c; t; l; y;  ; 3; 2;  ; b; y; t; e; s;  ; e; n; f; o; r; c; e; d; ); ,;  ; w; a; l; l; -; c; l; o; c; k; /; T; i; m; e; P; o; l; i; c; y;  ; v; a; l; u; e; s; ,;  ; a; n; d;  ; p; e; r; s; i; s; t; s;  ; A; u; t; h; S; t; a; t; e;  ; s; e; r; i; a; l; l; y;  ; -;  ; p; u; b; l; i; s; h; i; n; g;  ; o; n; l; y;  ; a; c; c; e; p; t; e; d;  ; s; u; c; c; e; s; s; o; r;  ; s; t; a; t; e; s; .
- Verdict: PARTIALLY_SATISFIED

## BRC-0103-R010
- Requirement: Certificate exchange: certificateRequest carries RequestedCertificates{certifiers[], types: certTypeID->fields[]}; certificateResponse carries verifiable certificates matching requested type/certifier with encrypted fields, re-encrypted verifier keys and certifier signature.
- Host responsibilities: H; o; s; t;  ; s; u; p; p; l; i; e; s;  ; c; e; r; t; i; f; i; c; a; t; e;  ; t; r; u; s; t;  ; p; o; l; i; c; y; ,;  ; r; e; v; o; c; a; t; i; o; n;  ; v; i; e; w; s;  ; a; n; d;  ; e; x; p; e; c; t; e; d; -; p; e; e; r;  ; p; i; n; n; i; n; g; ;;  ; T; L; S; /; t; r; a; n; s; p; o; r; t;  ; c; o; n; f; i; d; e; n; t; i; a; l; i; t; y;  ; i; s;  ; h; o; s; t; -; s; i; d; e;  ; (; R; 0; 1; 7; ); .
- Assumptions: H; o; s; t;  ; s; u; p; p; l; i; e; s;  ; C; S; P; R; N; G;  ; n; o; n; c; e; s;  ; (; e; x; a; c; t; l; y;  ; 3; 2;  ; b; y; t; e; s;  ; e; n; f; o; r; c; e; d; ); ,;  ; w; a; l; l; -; c; l; o; c; k; /; T; i; m; e; P; o; l; i; c; y;  ; v; a; l; u; e; s; ,;  ; a; n; d;  ; p; e; r; s; i; s; t; s;  ; A; u; t; h; S; t; a; t; e;  ; s; e; r; i; a; l; l; y;  ; -;  ; p; u; b; l; i; s; h; i; n; g;  ; o; n; l; y;  ; a; c; c; e; p; t; e; d;  ; s; u; c; c; e; s; s; o; r;  ; s; t; a; t; e; s; .
- Verdict: PARTIALLY_SATISFIED

## BRC-0103-R011
- Requirement: General messages: after handshake completion (isAuthenticated=true both sides) peers exchange arbitrary payloads; the general message carries a fresh nonce, references the peer nonce, and its signature covers payload plus nonces.
- Host responsibilities: H; o; s; t;  ; s; u; p; p; l; i; e; s;  ; c; e; r; t; i; f; i; c; a; t; e;  ; t; r; u; s; t;  ; p; o; l; i; c; y; ,;  ; r; e; v; o; c; a; t; i; o; n;  ; v; i; e; w; s;  ; a; n; d;  ; e; x; p; e; c; t; e; d; -; p; e; e; r;  ; p; i; n; n; i; n; g; ;;  ; T; L; S; /; t; r; a; n; s; p; o; r; t;  ; c; o; n; f; i; d; e; n; t; i; a; l; i; t; y;  ; i; s;  ; h; o; s; t; -; s; i; d; e;  ; (; R; 0; 1; 7; ); .
- Assumptions: H; o; s; t;  ; s; u; p; p; l; i; e; s;  ; C; S; P; R; N; G;  ; n; o; n; c; e; s;  ; (; e; x; a; c; t; l; y;  ; 3; 2;  ; b; y; t; e; s;  ; e; n; f; o; r; c; e; d; ); ,;  ; w; a; l; l; -; c; l; o; c; k; /; T; i; m; e; P; o; l; i; c; y;  ; v; a; l; u; e; s; ,;  ; a; n; d;  ; p; e; r; s; i; s; t; s;  ; A; u; t; h; S; t; a; t; e;  ; s; e; r; i; a; l; l; y;  ; -;  ; p; u; b; l; i; s; h; i; n; g;  ; o; n; l; y;  ; a; c; c; e; p; t; e; d;  ; s; u; c; c; e; s; s; o; r;  ; s; t; a; t; e; s; .
- Verdict: PARTIALLY_SATISFIED

## BRC-0103-R012
- Requirement: Replay protection: nonces MUST be unique and used once; the receiver ensures the same nonce is not accepted more than once.
- Host responsibilities: H; o; s; t;  ; s; u; p; p; l; i; e; s;  ; c; e; r; t; i; f; i; c; a; t; e;  ; t; r; u; s; t;  ; p; o; l; i; c; y; ,;  ; r; e; v; o; c; a; t; i; o; n;  ; v; i; e; w; s;  ; a; n; d;  ; e; x; p; e; c; t; e; d; -; p; e; e; r;  ; p; i; n; n; i; n; g; ;;  ; T; L; S; /; t; r; a; n; s; p; o; r; t;  ; c; o; n; f; i; d; e; n; t; i; a; l; i; t; y;  ; i; s;  ; h; o; s; t; -; s; i; d; e;  ; (; R; 0; 1; 7; ); .
- Assumptions: H; o; s; t;  ; s; u; p; p; l; i; e; s;  ; C; S; P; R; N; G;  ; n; o; n; c; e; s;  ; (; e; x; a; c; t; l; y;  ; 3; 2;  ; b; y; t; e; s;  ; e; n; f; o; r; c; e; d; ); ,;  ; w; a; l; l; -; c; l; o; c; k; /; T; i; m; e; P; o; l; i; c; y;  ; v; a; l; u; e; s; ,;  ; a; n; d;  ; p; e; r; s; i; s; t; s;  ; A; u; t; h; S; t; a; t; e;  ; s; e; r; i; a; l; l; y;  ; -;  ; p; u; b; l; i; s; h; i; n; g;  ; o; n; l; y;  ; a; c; c; e; p; t; e; d;  ; s; u; c; c; e; s; s; o; r;  ; s; t; a; t; e; s; .
- Verdict: PARTIALLY_SATISFIED

## BRC-0103-R013
- Requirement: Man-in-the-middle protection: the handshake uses mutual signature verification; if a middle party modifies data, signature verification fails.
- Host responsibilities: H; o; s; t;  ; s; u; p; p; l; i; e; s;  ; c; e; r; t; i; f; i; c; a; t; e;  ; t; r; u; s; t;  ; p; o; l; i; c; y; ,;  ; r; e; v; o; c; a; t; i; o; n;  ; v; i; e; w; s;  ; a; n; d;  ; e; x; p; e; c; t; e; d; -; p; e; e; r;  ; p; i; n; n; i; n; g; ;;  ; T; L; S; /; t; r; a; n; s; p; o; r; t;  ; c; o; n; f; i; d; e; n; t; i; a; l; i; t; y;  ; i; s;  ; h; o; s; t; -; s; i; d; e;  ; (; R; 0; 1; 7; ); .
- Assumptions: H; o; s; t;  ; s; u; p; p; l; i; e; s;  ; C; S; P; R; N; G;  ; n; o; n; c; e; s;  ; (; e; x; a; c; t; l; y;  ; 3; 2;  ; b; y; t; e; s;  ; e; n; f; o; r; c; e; d; ); ,;  ; w; a; l; l; -; c; l; o; c; k; /; T; i; m; e; P; o; l; i; c; y;  ; v; a; l; u; e; s; ,;  ; a; n; d;  ; p; e; r; s; i; s; t; s;  ; A; u; t; h; S; t; a; t; e;  ; s; e; r; i; a; l; l; y;  ; -;  ; p; u; b; l; i; s; h; i; n; g;  ; o; n; l; y;  ; a; c; c; e; p; t; e; d;  ; s; u; c; c; e; s; s; o; r;  ; s; t; a; t; e; s; .
- Verdict: PARTIALLY_SATISFIED

## BRC-0103-R014
- Requirement: Certificate revocation: the revocationOutpoint can be polled/monitored on the ledger; a spent outpoint implies revocation and non-zero outpoints MUST be checked.
- Host responsibilities: H; o; s; t;  ; s; u; p; p; l; i; e; s;  ; c; e; r; t; i; f; i; c; a; t; e;  ; t; r; u; s; t;  ; p; o; l; i; c; y; ,;  ; r; e; v; o; c; a; t; i; o; n;  ; v; i; e; w; s;  ; a; n; d;  ; e; x; p; e; c; t; e; d; -; p; e; e; r;  ; p; i; n; n; i; n; g; ;;  ; T; L; S; /; t; r; a; n; s; p; o; r; t;  ; c; o; n; f; i; d; e; n; t; i; a; l; i; t; y;  ; i; s;  ; h; o; s; t; -; s; i; d; e;  ; (; R; 0; 1; 7; ); .
- Assumptions: H; o; s; t;  ; s; u; p; p; l; i; e; s;  ; C; S; P; R; N; G;  ; n; o; n; c; e; s;  ; (; e; x; a; c; t; l; y;  ; 3; 2;  ; b; y; t; e; s;  ; e; n; f; o; r; c; e; d; ); ,;  ; w; a; l; l; -; c; l; o; c; k; /; T; i; m; e; P; o; l; i; c; y;  ; v; a; l; u; e; s; ,;  ; a; n; d;  ; p; e; r; s; i; s; t; s;  ; A; u; t; h; S; t; a; t; e;  ; s; e; r; i; a; l; l; y;  ; -;  ; p; u; b; l; i; s; h; i; n; g;  ; o; n; l; y;  ; a; c; c; e; p; t; e; d;  ; s; u; c; c; e; s; s; o; r;  ; s; t; a; t; e; s; .
- Verdict: PARTIALLY_SATISFIED

## BRC-0103-R015
- Requirement: Selective disclosure security: fields are properly encrypted with randomly derived keys and revelation keys are re-encrypted only for intended verifiers.
- Host responsibilities: H; o; s; t;  ; s; u; p; p; l; i; e; s;  ; c; e; r; t; i; f; i; c; a; t; e;  ; t; r; u; s; t;  ; p; o; l; i; c; y; ,;  ; r; e; v; o; c; a; t; i; o; n;  ; v; i; e; w; s;  ; a; n; d;  ; e; x; p; e; c; t; e; d; -; p; e; e; r;  ; p; i; n; n; i; n; g; ;;  ; T; L; S; /; t; r; a; n; s; p; o; r; t;  ; c; o; n; f; i; d; e; n; t; i; a; l; i; t; y;  ; i; s;  ; h; o; s; t; -; s; i; d; e;  ; (; R; 0; 1; 7; ); .
- Assumptions: H; o; s; t;  ; s; u; p; p; l; i; e; s;  ; C; S; P; R; N; G;  ; n; o; n; c; e; s;  ; (; e; x; a; c; t; l; y;  ; 3; 2;  ; b; y; t; e; s;  ; e; n; f; o; r; c; e; d; ); ,;  ; w; a; l; l; -; c; l; o; c; k; /; T; i; m; e; P; o; l; i; c; y;  ; v; a; l; u; e; s; ,;  ; a; n; d;  ; p; e; r; s; i; s; t; s;  ; A; u; t; h; S; t; a; t; e;  ; s; e; r; i; a; l; l; y;  ; -;  ; p; u; b; l; i; s; h; i; n; g;  ; o; n; l; y;  ; a; c; c; e; p; t; e; d;  ; s; u; c; c; e; s; s; o; r;  ; s; t; a; t; e; s; .
- Verdict: PARTIALLY_SATISFIED

## BRC-0103-R016
- Requirement: Privilege escalation: session state must be carefully managed so a partially authenticated session does not gain privileges.
- Host responsibilities: H; o; s; t;  ; s; u; p; p; l; i; e; s;  ; c; e; r; t; i; f; i; c; a; t; e;  ; t; r; u; s; t;  ; p; o; l; i; c; y; ,;  ; r; e; v; o; c; a; t; i; o; n;  ; v; i; e; w; s;  ; a; n; d;  ; e; x; p; e; c; t; e; d; -; p; e; e; r;  ; p; i; n; n; i; n; g; ;;  ; T; L; S; /; t; r; a; n; s; p; o; r; t;  ; c; o; n; f; i; d; e; n; t; i; a; l; i; t; y;  ; i; s;  ; h; o; s; t; -; s; i; d; e;  ; (; R; 0; 1; 7; ); .
- Assumptions: H; o; s; t;  ; s; u; p; p; l; i; e; s;  ; C; S; P; R; N; G;  ; n; o; n; c; e; s;  ; (; e; x; a; c; t; l; y;  ; 3; 2;  ; b; y; t; e; s;  ; e; n; f; o; r; c; e; d; ); ,;  ; w; a; l; l; -; c; l; o; c; k; /; T; i; m; e; P; o; l; i; c; y;  ; v; a; l; u; e; s; ,;  ; a; n; d;  ; p; e; r; s; i; s; t; s;  ; A; u; t; h; S; t; a; t; e;  ; s; e; r; i; a; l; l; y;  ; -;  ; p; u; b; l; i; s; h; i; n; g;  ; o; n; l; y;  ; a; c; c; e; p; t; e; d;  ; s; u; c; c; e; s; s; o; r;  ; s; t; a; t; e; s; .
- Verdict: PARTIALLY_SATISFIED

## BRC-0103-R017
- Requirement: Transport security: although messages are authenticated, transport-level encryption (e.g. TLS) can still be beneficial to hide lengths/frequencies; this protocol does not encrypt any data by itself (payloads/certificates travel readable).
- Host responsibilities: D; e; p; l; o; y; m; e; n; t; s;  ; n; e; e; d; i; n; g;  ; m; e; t; a; d; a; t; a;  ; c; o; n; f; i; d; e; n; t; i; a; l; i; t; y;  ; m; u; s; t;  ; r; u; n;  ; B; R; C; -; 1; 0; 3;  ; o; v; e; r;  ; T; L; S; /; W; e; b; S; o; c; k; e; t; -; T; L; S;  ; o; r;  ; e; q; u; i; v; a; l; e; n; t; ;;  ; B; e; n; d;  ; c; a; n; n; o; t;  ; p; r; o; v; i; d; e;  ; i; t; .
- Assumptions: C; o; n; f; i; d; e; n; t; i; a; l; i; t; y; /; i; n; t; e; g; r; i; t; y;  ; o; f;  ; t; h; e;  ; c; h; a; n; n; e; l;  ; b; e; l; o; w;  ; m; e; s; s; a; g; e;  ; s; i; g; n; a; t; u; r; e; s;  ; i; s;  ; t; h; e;  ; t; r; a; n; s; p; o; r; t; '; s; .
- Verdict: PARTIALLY_SATISFIED

## BRC-0103-R018
- Requirement: Data types/storage: nonces are 32 bytes, public keys 33-byte compressed DER, certificate fields use varint length-prefixing; a session manager maps sessionNonce+peerIdentityKey to a single in-memory record.
- Host responsibilities: H; o; s; t;  ; s; u; p; p; l; i; e; s;  ; c; e; r; t; i; f; i; c; a; t; e;  ; t; r; u; s; t;  ; p; o; l; i; c; y; ,;  ; r; e; v; o; c; a; t; i; o; n;  ; v; i; e; w; s;  ; a; n; d;  ; e; x; p; e; c; t; e; d; -; p; e; e; r;  ; p; i; n; n; i; n; g; ;;  ; T; L; S; /; t; r; a; n; s; p; o; r; t;  ; c; o; n; f; i; d; e; n; t; i; a; l; i; t; y;  ; i; s;  ; h; o; s; t; -; s; i; d; e;  ; (; R; 0; 1; 7; ); .
- Assumptions: H; o; s; t;  ; s; u; p; p; l; i; e; s;  ; C; S; P; R; N; G;  ; n; o; n; c; e; s;  ; (; e; x; a; c; t; l; y;  ; 3; 2;  ; b; y; t; e; s;  ; e; n; f; o; r; c; e; d; ); ,;  ; w; a; l; l; -; c; l; o; c; k; /; T; i; m; e; P; o; l; i; c; y;  ; v; a; l; u; e; s; ,;  ; a; n; d;  ; p; e; r; s; i; s; t; s;  ; A; u; t; h; S; t; a; t; e;  ; s; e; r; i; a; l; l; y;  ; -;  ; p; u; b; l; i; s; h; i; n; g;  ; o; n; l; y;  ; a; c; c; e; p; t; e; d;  ; s; u; c; c; e; s; s; o; r;  ; s; t; a; t; e; s; .
- Verdict: PARTIALLY_SATISFIED

## BRC-0104-R001
- Requirement: Prerequisite and precedence: implementers MUST implement or rely on BRC-103 handshake, message types and signature logic; BRC-103 is authoritative over BRC-104 on conflicts in handshake semantics and certificate exchange, and BRC-104 only wraps BRC-103 messages in HTTP.
- Host responsibilities: Host implements HTTP binding for BRC-103 messages (JSON bodies, headers, status codes); Bend provides only typed BRC-103 transitions and preimage verification.; Host supplies session state, clocks, entropy and persistence for handshake nonces; Bend checks nonce length and replay against supplied state only.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0104-R002
- Requirement: Terminology: a BRC-103 message is initialRequest, initialResponse, certificateRequest, certificateResponse or general; non-general means the first four and general means the general message carrying a whole HTTP request/response under the authenticated session; x-bsv-auth- headers store BRC-103 parameters, x-bsv-payment optionally embeds payment data, and .well-known/auth is the canonical POST JSON path for non-general messages.
- Host responsibilities: Host maps wire message-type/JSON/header names to Bend typed values; Bend never parses x-bsv-auth-* header names, JSON messageType values, or the .well-known/auth path.; Host decides when x-bsv-payment is present and supplies its exact bytes as a signed x-bsv- header value.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0104-R003
- Requirement: Endpoint: implementations MUST define at least POST /.well-known/auth accepting a JSON BRC-103 AuthMessage of any non-general type, verify its BRC-103 signature, MAY respond with another non-general JSON message, and respond HTTP 4xx if the handshake is incomplete or invalid.
- Host responsibilities: Host serves POST /.well-known/auth, parses the JSON AuthMessage, rejects unknown/extra fields per local policy, calls the Bend typed transitions, serializes any non-general reply as JSON, and maps failures to HTTP 4xx.; Host persists AuthState returned by a successful transition atomically before treating the handshake step as consumed.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0104-R004
- Requirement: Other resource endpoints MAY handle general messages: the HTTP request body is the ordinary request body while signature, identityKey and other BRC-103 fields are placed in custom headers and an encoded payload.
- Host responsibilities: Host routes general messages on ordinary paths, extracts x-bsv-auth-* headers, builds HttpRequestAuth from the actual method/path/query/headers/body, and only dispatches to the application after verify_http_request succeeds.; Host ensures the wire body bytes it forwards to the application are byte-identical to the body bytes in the typed request that was verified.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0104-R005
- Requirement: Header conventions: x-bsv-auth-version (BRC-103 version string), x-bsv-auth-identity-key (33-byte compressed key, typically hex), x-bsv-auth-nonce and x-bsv-auth-your-nonce (32-byte ephemeral nonces), x-bsv-auth-signature (ECDSA hex), x-bsv-auth-request-id (client-generated 32-byte random ID, base64) correlating general request/response pairs, optional x-bsv-auth-message-type and optional x-bsv-auth-requested-certificates (JSON RequestedCertificateSet).
- Host responsibilities: Host encodes/decodes each header: hex for identity key and signature, the peer-agreed encoding for nonces, base64 for request-id (32 bytes after decoding), and JSON for requested-certificates when used.; Host generates request-id and ephemeral nonces from fresh randomness; Bend checks only exact 32-byte length.; Host must not invent x-bsv-auth-message-type header semantics; Bend has no typed handling for that header or for requested-certificates as a header.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0104-R006
- Requirement: x-bsv-auth- headers MUST be excluded from the set of user-signed headers, because they are ephemeral parameters or carry the BRC-103 signature itself.
- Host responsibilities: Host supplies the full presented header list to Bend; Bend alone decides the signed subset and excludes the auth family regardless of host-supplied values.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0104-R007
- Requirement: Signed whitelist: the general-message signature covers request method, request path and query string, whitelisted headers only (authorization on client and server, content-type client-only, any x-bsv- header except x-bsv-auth-...), and request body bytes; servers do not sign content-type because middleware may modify it.
- Host responsibilities: Host presents header names/values exactly as on the wire (frameworks must not fold duplicates or trim signed values before Bend sees them) and applies the client/server role matching the encode serving flag.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0104-R008
- Requirement: Excluded from the signature: non-whitelisted headers such as x-bsv-auth-*, accept, cookies and user-agent; implementers must not rely on excluded headers being authenticated.
- Host responsibilities: Host must treat every excluded header presented alongside a verified frame as unauthenticated attacker-controlled data (see R022).
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0104-R009
- Requirement: Included headers are ordered lexicographically by lowercase header name so client and server preimages match.
- Host responsibilities: Host may present headers in any order and case; Bend canonicalizes order and name case inside the preimage.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0104-R010
- Requirement: Client general flow: construct the request storing method, path, query, selected headers and body in the BRC-103 general payload, put identity key/version/nonce/signature in x-bsv-auth-* headers, send over standard HTTP, and decode the server general response (headers plus payload encoding status, headers and body).
- Host responsibilities: Client host generates fresh session/message nonces and a fresh 32-byte request-id per general request, maps GeneralMsg fields to x-bsv-auth-* headers (hex/base64 as agreed), sends the exact signed body bytes, and records the outstanding request-id.; Client host consumes the expected request-id and persists the AuthState returned by a successful response verification atomically; Bend does neither automatically.; Client host rejects responses whose status/headers/body differ from the verified AuthenticatedHttpResponse projection it acts on.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0104-R011
- Requirement: Server general flow: parse x-bsv-auth-* headers, construct the general message from the payload, verify the signature, handle the HTTP request in memory only if checks pass, then embed final status, headers and body in a new general message returned in x-bsv-auth-* headers plus binary payload in the same HTTP response.
- Host responsibilities: Server host parses headers, builds the typed request, calls verify_http_request, persists the returned AuthState (with consumed nonce) atomically, and only then dispatches to the application handler.; Server host supplies current time, TTL and skew as TimePolicy and a fresh revocation view where certificates are required; Bend enforces the policy it is given but cannot source time or chain state.; Server host packs its in-memory response status/headers/body into sign_http_response and emits the same bytes on the wire.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0104-R012
- Requirement: Non-general flow: initialRequest/initialResponse/certificateRequest/certificateResponse MUST be exchanged via POST /.well-known/auth with JSON bodies (version, messageType, identityKey, nonce(s), signature, ...), the server decodes and verifies and may reply with another JSON AuthMessage, and on success the client merges the result into BRC-103 session state.
- Host responsibilities: Host serializes/deserializes the JSON AuthMessage shapes in section 6.5, including messageType dispatch and nonce/identity/signature encodings, and merges returned Bend state into its persistent session store on success only.; Host rejects unknown messageType values and malformed JSON before calling Bend transitions.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0104-R013
- Requirement: Authentication failure handling: if handshake or signature fails the server MUST return 401 Unauthorized (or another suitable 4xx) with a JSON error body, and MAY return 400 Bad Request for invalid user data.
- Host responsibilities: Server host maps every Bend Fail (and JSON/field validation failure) to 401 or another 4xx with a JSON error body, and 400 for invalid user data, never dispatching the application handler on failure.; Host must not leak which gate failed beyond what local policy allows; Bend error tags are internal inputs to that policy.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0104-R014
- Requirement: Path encoding: if path has a value it must be serialized as UTF-8 bytes with a length prefix; if path is empty it must default to / serialized as UTF-8 bytes with a length prefix.
- Host responsibilities: Host supplies path as UTF-8 bytes (percent-encoding handling included) and respects Bend's 2048-byte path cap or pre-validates longer paths as a local policy rejection.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0104-R015
- Requirement: Query encoding and absent-field sentinel: if query parameters are present the entire query string including the leading ? must be serialized as UTF-8 bytes with a length prefix; if none are present a length of -1 must be specified in the payload.
- Host responsibilities: Host supplies the query including its leading ? as UTF-8 bytes, or absent/empty for the -1 sentinel, and respects the 2048-byte cap as local policy.; Host must not pass a bare query without ?; Bend rejects that case.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0104-R016
- Requirement: Body encoding: body bytes are included raw only after a length prefix; for application/json an empty body must be the stringified empty object {} as UTF-8, for binary data an empty body specifies length -1, and the same rules apply to general response bodies.
- Host responsibilities: Host applies the content-type branch: empty application/json body (request or response) becomes the two bytes {} before Bend encoding; empty binary body becomes absent/-1.; Host supplies the exact wire body bytes (no framework re-serialization) for both signing and verification.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0104-R017
- Requirement: Request preimage: sign the concatenation of (1) x-bsv-auth-request-id 32 bytes base64-decoded, (2) method length+UTF-8, (3) path length+UTF-8 with / if empty, (4) query incl ? length+UTF-8 or -1, (5) included-headers count in canonical lexicographic lowercase order with varint key/value lengths, (6) body length+bytes or -1; the server reconstructs the same preimage and verifies the signature in x-bsv-auth-signature.
- Host responsibilities: Host base64-decodes x-bsv-auth-request-id to the raw 32 bytes Bend prepends, hex-decodes the signature, and supplies method/path/query/headers/body as the exact wire bytes.; Host respects or explicitly policy-rejects Bend's local caps, which are stricter than the BRC text.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0104-R018
- Requirement: Response preimage: the server creates the general response preimage as (1) x-bsv-auth-request-id echoing the client requestId, (2) response status varInt, (3) included-headers count in canonical lexicographic lowercase order with varint key/value lengths, (4) body length+bytes or -1.
- Host responsibilities: Client host supplies the outstanding expected request-id and consumes it on the first verified matching response; server host echoes the verified request id into sign_http_response.; Host supplies status as an integer in 100..999 and the exact response header/body bytes that were signed.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0104-R019
- Requirement: Client-side example: for non-general messages POST /.well-known/auth with Content-Type application/json embedding the whole AuthMessage in JSON; for general messages serialize method/path/query/whitelisted headers/body into the BRC-103 payload while supplying version, identity-key, nonce, your-nonce, signature and request-id headers, then decode the same fields from the response headers into a general message with returned status/headers/body payload.
- Host responsibilities: Client host performs both example branches over real HTTP: JSON POST for non-general, header-plus-payload general requests, and response header decoding into verify_http_response with the outstanding request-id.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0104-R020
- Requirement: Server-side example: intercept POST /.well-known/auth JSON as non-general, detect general messages on other paths via x-bsv-auth-request-id, re-route normal (e.g. Express) handler logic so results are packed into a BRC-103 general response instead of being sent directly, letting middleware handle signature verification and re-encoding.
- Host responsibilities: Server host implements route interception (well-known JSON lane plus request-id detection for general), blocks handler dispatch until verification succeeds and state is committed, and packs handler output through sign_http_response.; Framework middleware must preserve signed header/body bytes (no charset appending to signed content-type on requests, no body re-serialization) or verification will fail closed.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0104-R021
- Requirement: Replay protection: nonce fields in BRC-103 ensure freshness and servers MUST reject repeated nonces.
- Host responsibilities: Host persists the AuthState returned on success atomically (single-writer/CAS) before dispatch or response emission, prunes used nonces only under a policy that cannot re-admit a live nonce, and supplies fresh random nonces when sending.; Clock/session host duties: host supplies a truthful now, session_ttl and max_clock_skew in TimePolicy; Bend check_time_policy (lines 445-459) then rejects expired or future-skewed sessions, but a lax supplied policy disables that protection.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0104-R022
- Requirement: Header injection: only a fixed set of headers is signed; if malicious headers are injected they fall outside signature scope, and implementers SHOULD sanitize or ignore unknown headers.
- Host responsibilities: Host must base every trust/authorization decision only on authenticated fields (peer key, signed method/path/query/whitelisted headers/body, verified status) and must sanitize or ignore all other presented headers, including x-bsv-auth-* lookalikes, cookies and user-agent.; Host should reject duplicate header names before Bend (Bend also rejects presentational duplicates fail-closed) and avoid framework folding that merges signed and unsigned values.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0104-R023
- Requirement: Transport encryption: BRC-104 does not replace TLS, and implementers SHOULD still use HTTPS to hide private or sensitive information from eavesdroppers.
- Host responsibilities: Deployments SHOULD serve BRC-104 over HTTPS (valid TLS configuration, HSTS where applicable); plain HTTP exposes bodies, excluded headers and metadata even though signed fields remain authentic.; Host operators must not present BRC-104 signatures as a substitute for transport confidentiality or server authentication beyond identity-key pinning.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0104-R024
- Requirement: Certificate revocation: if identity certificates are used, the logic for checking revocation outpoints remains as in BRC-103.
- Host responsibilities: Host supplies fresh, authenticated revocation-outpoint observations (via set_session_revocation_view or policy construction) before relying on certificates over HTTP and refreshes them when the view changes.; Host must not use the header-only certificate path (x-bsv-auth-message-type/requested-certificates) expecting Bend revocation checks; that header codec does not exist (R005).
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0105-R001
- Requirement: Prerequisite: the payer client is already mutually authenticated to the server via BRC-103/BRC-104 before payment, and BRC-105 sits on top of BRC-104 reusing the session identityKey and server-bound nonce generation as its payment layer.
- Host responsibilities: Host runs BRC-103/104 mutual authentication (or an equivalent session) and supplies the session payer identity key as payer_pub to BRC-105 verification.; Host ensures the server private key supplied to verify_brc105_payment corresponds to the x-bsv-auth-identity-key advertised in the challenge; Bend checks only its 32-byte shape.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0105-R002
- Requirement: Terminology: payer/client must pay if required and is BRC-103/104 mutually authenticated; payee/server may respond 402 Payment Required; derivation prefix is a random BRC-29 nonce string and derivation suffix an output/script-level field used in payee verification; x-bsv-payment is a custom header carrying JSON with transaction references and derivation prefixes/suffixes; internalizeAction() is the payee wallet/server function finalizing acceptance (correct script, valid prefix, non-duplicate).
- Host responsibilities: Host parses x-bsv-payment JSON and 402 headers into PaymentChallenge/ParsedPayment records and must not let parsed evidence masquerade as settlement evidence.; Host wallet internalizeAction (or equivalent) performs final acceptance beyond Bend's pure checks.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0105-R003
- Requirement: Pricing: the server calculates how many satoshis this request requires (static, dynamic, or zero); if no payment is needed (price returns 0) the server proceeds normally, and a 402 is due only when a non-zero price has no valid payment.
- Host responsibilities: Server host computes price (static/dynamic/zero) and decides proceed vs 402 vs service; Bend validates only the advertised amount's syntax/range.; Host must not issue a payable 402 challenge for a zero price (Bend's challenge_decision alone would accept satoshis_required '0').
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0105-R004
- Requirement: 402 response: when fee > 0 and no valid x-bsv-payment was provided, the server responds HTTP 402 Payment Required with headers x-bsv-payment-version (1.0), x-bsv-payment-satoshis-required, x-bsv-auth-identity-key, x-bsv-payment-derivation-prefix, and optionally x-bsv-payment-known-txids, with an optional JSON error body.
- Host responsibilities: Server host emits HTTP 402 with exactly these headers (fresh random derivation prefix per challenge) and maps the optional JSON body; Bend validates the typed record only.; Host must run known_txids_decision separately if it sends the optional header, since challenge_decision ignores that field.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0105-R005
- Requirement: Version rule: x-bsv-payment-version's current supported version is 1.0, and if a client does not explicitly support the server's indicated version the client MUST NOT submit a payment.
- Host responsibilities: Client host/agent must consult challenge_decision (or replicate the exact '1.0' gate) before constructing any payment.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0105-R006
- Requirement: Satoshis-required header: an integer number of satoshis needed for this request, sent from server to client in the 402 Payment Required response.
- Host responsibilities: Server host formats the integer header; client host must pass the unmodified string into PaymentChallenge (no float/JS-number round-trip, which would corrupt values >2^53).
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0105-R007
- Requirement: Derivation-prefix header: a payment-level nonce for deriving the payment output script, sent from server to client in the 402 Payment Required response (a random nonce per BRC-29, often base64 or hex).
- Host responsibilities: Server host generates a fresh unpredictable prefix per challenge (CSPRNG) and records it as single-use; Bend checks only nonemptiness and equality.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0105-R008
- Requirement: Identity-key header: x-bsv-auth-identity-key is the server/payee identity key used as the BRC-29 payment counterparty, sent in the 402 response; a client MUST NOT construct the payment if this value is absent or invalid.
- Host responsibilities: Client host must not construct a payment when challenge_decision rejects the identity key; server host must ensure its signing/derivation private key matches the advertised identity key.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0105-R009
- Requirement: Known-txids header definition: x-bsv-payment-known-txids (optional) is a comma-separated list of transaction IDs the payee already holds and has validated, which the payer MAY therefore omit from the payment's ancestry; it is sent server-to-client in the 402 response and is optional in both directions.
- Host responsibilities: Payee host decides whether to send the header; payer host decides whether to honour it - Bend models both options without forcing either.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0105-R010
- Requirement: Payee known-txids duties: a payee MAY include x-bsv-payment-known-txids on a 402, each entry a 64-character hex txid; the payee MUST declare only transactions it already holds and has itself validated, MUST scope the list to the payer identity authenticated for the current BRC-103 session, MUST NOT declare a transaction it will be unable to resolve when verifying, and SHOULD keep the list short.
- Host responsibilities: Payee host must declare only txids it holds, has validated, can resolve at verification time, and that belong to the current session's payer; it should declare the most recent payment to collapse the branch with a short list.; Host must treat the declaration as a binding obligation (see R026): declared set must not outlive the records that resolve it.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0105-R011
- Requirement: Payer known-txids handling: a payer not implementing §5.3 MUST ignore the header and construct the payment exactly as otherwise; an implementing payer MUST parse leniently - entries trimmed, matched case-insensitively, duplicates removed, malformed entries discarded rather than treated as errors, and an absent/empty/no-valid-entry header MUST leave payment construction unchanged.
- Host responsibilities: Payer host/wallet must treat any parse failure or absent header as 'construct exactly as otherwise' and must never fail a payment because of a bad hint.; Host passes only the normalized list onward (R013); Bend counting alone does not construct payments.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0105-R012
- Requirement: Payer bound: a payer SHOULD bound how many known-txids it accepts, so a hostile or faulty payee cannot inflate the wallet call (the @bsv/sdk implementation accepts 256).
- Host responsibilities: Payer host must enforce the bound before inflating the wallet call and fall back to unchanged construction on excess (R011), not propagate the rejection as a payment error.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0105-R013
- Requirement: Wallet hand-off: the payer passes the resulting known-txids list to its wallet as the BRC-100 createAction knownTxids option, and the wallet emits each matching ancestor as a BRC-96 txid-only entry.
- Host responsibilities: Payer agent must copy the normalized list into createAction knownTxids; the wallet must emit matched ancestors as BRC-96 txid-only entries and full entries otherwise.; Neither wallet in E:\bendbsv-wallet references knownTxids/x-bsv-payment (git grep, no hits), so wallet emission for this flow is currently host-external.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0105-R014
- Requirement: Payer MUST NOT infer the known-txids list (in particular not from its own record of previous payments to the payee, since what the payer sent and what the payee retained are different facts); an ancestor omitted on the payer's own initiative makes the payment unverifiable to the payee.
- Host responsibilities: Payer host/wallet must source knownTxids exclusively from the payee's current-session declaration, never from local send history.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0105-R015
- Requirement: Relationship to BRC-118: §5.3 (smaller payload) and BRC-118 multipart body transport (transmissible large payload) are complementary and independent, both negotiated via an optional 402 response header absent by default; an implementation MAY adopt either, both, or neither.
- Host responsibilities: Host chooses §5.3 and/or BRC-118 adoption and negotiates via the optional 402 header; peers must work when it is absent.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0105-R016
- Requirement: Server request flow: a mutually authenticated request with price 0 proceeds normally; a non-zero-price request without x-bsv-payment or with an invalid payment receives 402 Payment Required; the example implementation returns 401 when unauthenticated and 400 Bad Request when a supplied payment is invalid, 402 with the four headers when unpaid, and proceeds to business logic when paid.
- Host responsibilities: Server host implements the full flow: BRC-103/104 auth gate (401), price calculation, payment presence/validity branching to 400/402, and business-logic dispatch only on funded.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0105-R017
- Requirement: Client payment submission: the subsequent request carries x-bsv-payment JSON {derivationPrefix (must match the 402 prefix), derivationSuffix, transaction (fully signed BSV transaction, AtomicBEEF as base64 in §5.1)}; current ts-sdk AuthFetch constructs it with BRC-29 derivation protocol [2, 3241645161d8], key ID '<derivationPrefix> <derivationSuffix>', counterparty = x-bsv-auth-identity-key, and randomizeOutputs false so the payment output is deterministically identifiable by the verifier.
- Host responsibilities: Client wallet/agent constructs the payment with BRC-29 derivation (protocol above, counterparty = advertised identity key), randomizeOutputs false, and emits AtomicBEEF base64 in x-bsv-payment JSON.; Client must always include a derivationSuffix acceptable to verifiers, or the suffix-optional interop seam must be resolved (see rationale).
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0105-R018
- Requirement: Server verification and service obligation: on receiving x-bsv-payment the server ensures the prefix is the same as previously advertised and not used before, validates via wallet.internalizeAction() or similar (output script pays the correct prefix derivation, amount at least satoshisRequired, double-spend/replay prevented), and if validated MUST proceed to handle the request and provide the requested service.
- Host responsibilities: Server host must record consumed prefixes (single-use), internalize via its wallet, handle double-spends beyond SPV, and only then dispatch business logic; failure of any host step must fail closed.; Host supplies authenticated chain view, package policy, correct server key and session payer key (R001/R008), and discovers/validates the payment output index.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0105-R019
- Requirement: Funded response: if payment is successful the server responds with a normal (e.g. 200 OK) response plus business-logic body, and may add x-bsv-payment-satoshis-paid and possibly additional transaction/usage data.
- Host responsibilities: Server host returns the normal success response and may add x-bsv-payment-satoshis-paid with the verified amount returned by Bend.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0105-R020
- Requirement: Client fraud response advice: if a server fraudulently absconds with client funds, clients should request more robust BRC-103 identity certificates in future, not use the service again, report issuers for revocation, distrust complicit certifiers, contact police and file an IC3 complaint.
- Host responsibilities: Operators/users follow the advice out of band; wallet software may at most surface certifier identity for reporting.
- Assumptions: (none)
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0105-R021
- Requirement: Replay protection (§8.1): the server and its wallet must ensure each derivationPrefix can only be used once; once a valid transaction is processed, reusing the prefix or submitting the same transaction for multiple requests must fail.
- Host responsibilities: Server/wallet host must persist each advertised prefix and consumed transaction, reject second presentations atomically (check-and-consume before dispatch), and survive restarts without resurrecting consumed prefixes.; Host internalizeAction duplicate detection must cover same-transaction-for-multiple-requests, not only prefix reuse.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0105-R022
- Requirement: Man-in-the-middle resistance (§8.2): because all requests are already mutually authenticated via BRC-103, a MITM cannot hijack the payment flow; tampering with the transaction or prefix invalidates the request and leads to cryptographic failure.
- Host responsibilities: Host must run BRC-103/104 over the actual HTTP requests carrying x-bsv-payment and bind the verified session to verification (R001); TLS remains recommended by §8.5.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0105-R023
- Requirement: Underpayment (§8.3): the server should reject transactions that pay less than required; if partial payments are allowed the server must define handling, with clear refund/partial-coverage policies, and generally partial payment is prohibited.
- Host responsibilities: Server host must use the verifier's threshold result (not the parsed header) for dispatch and define any partial-payment/refund policy itself.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0105-R024
- Requirement: Double-spend handling (§8.4): the server's wallet.internalizeAction() logic must handle double-spend scenarios, ensuring the transaction is fully-signed, final and valid on the network.
- Host responsibilities: Server wallet must internalize the payment, detect conflicting spends (including its own inputs' reuse), and apply the deployment's confirmation/finality policy before irrevocable service delivery.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0105-R025
- Requirement: Data confidentiality (§8.5): BRC-105 does not itself encrypt data; transport-level encryption (e.g. TLS) is recommended to protect transaction details and requests from eavesdroppers.
- Host responsibilities: Host must serve BRC-105 over TLS (or equivalent confidential channel) in production; plaintext HTTP exposes payment transactions and request data to eavesdroppers as the BRC warns.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0105-R026
- Requirement: Declared-ancestor obligations (§8.6): a payee MUST declare only ancestors it can resolve from its own records at verification time and MUST NOT let its declared set outlive the records that resolve it; a payee verifying ancestry MUST NOT declare an ancestor it would then demand; a payee SHOULD be able to stop declaring globally and per payer without redeployment and SHOULD stop declaring to a payer whose payment is refused for a missing declared ancestor.
- Host responsibilities: Payee host must couple declaration lifetime to resolvable-record lifetime (including across restarts), avoid declaring ancestors its own verification demands, and provide redeploy-free global/per-payer declaration stop switches wired to missing-ancestor refusals.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0105-R027
- Requirement: Extensibility scope: BRC-105 does not define price calculation (static or dynamic implementation logic), refund handling is out of scope for this version, and multi-output payments must extend the basic 402 flow with more sophisticated transaction logic.
- Host responsibilities: Deployments needing pricing policies, refunds, or multi-output payments must design them as extensions beyond this BRC version.
- Assumptions: (none)
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0111-R001
- Requirement: Wallets must reject any operation request involving labels beginning with 'p ' (lowercase p followed by a space), unless the wallet explicitly supports the corresponding module ID.
- Host responsibilities: Hosts without an installed BRC-111 module must keep p-labels rejected and must not store p-labels as ordinary history labels.
- Assumptions: No label permission module is installed in audited Bend/consumer/wallet surfaces, so the exception branch is never legitimately taken.
- Verdict: PARTIALLY_SATISFIED

## BRC-0111-R004
- Requirement: There is no global registry; a wallet determines supported label modules from its installed or integrated modules and their declared module IDs.
- Host responsibilities: Declare installed label modules and their IDs to the wallet; supply any registry entries as authenticated local data (no remote fetch is implied).
- Assumptions: Installed-module determination is inherently a host/wallet packaging fact.
- Verdict: PARTIALLY_SATISFIED

## BRC-0111-R005
- Requirement: If the wallet does not support the module ID in a 'p <moduleId> <label>' label, it must reject the operation.
- Host responsibilities: Reject p-label operations at ingestion when no module is installed (all wallet shells do).
- Assumptions: Every module ID is unsupported in audited surfaces, so rejection is always the required outcome.
- Verdict: SATISFIED

## BRC-0111-R006
- Requirement: If the wallet supports the module ID in a 'p <moduleId> <label>' label, it must defer to the module for permission checks involving that label.
- Host responsibilities: If a module is ever installed, the host must route its labels' permission checks to that module instead of wallet defaults.
- Assumptions: Conditional obligation: it binds only a wallet that supports at least one label module ID.
- Verdict: PARTIALLY_SATISFIED

## BRC-0111-R007
- Requirement: Modules may implement custom permission rules for label usage that override or bypass the wallet's default label permission checks.
- Host responsibilities: If modules are installed, hosts must honor module override decisions over default label grants for that module's labels.
- Assumptions: No module is installed; MAY behavior cannot be exercised.
- Verdict: INDETERMINATE

## BRC-0111-R008
- Requirement: When a module-defined label is supplied to listActions or another label-based query, the module may apply additional permission checks on the query inputs.
- Host responsibilities: Route module-label queries through the module's additional checks when a module is installed.
- Assumptions: No module-defined label can be supplied successfully today (all rejected upstream).
- Verdict: INDETERMINATE

## BRC-0111-R009
- Requirement: When a module-defined label is supplied to listActions or another label-based query, the module may transform or filter the resulting action set before it is returned.
- Host responsibilities: Apply module transforms/filters after Bend selection if a module is installed, preserving totalActions semantics the module defines.
- Assumptions: Result transformation is optional per module (pinned line 68).
- Verdict: INDETERMINATE

## BRC-0111-R010
- Requirement: Module influence on queries is optional per module and does not change the rule that labels remain organizational metadata; it only affects permissioning and query handling (reserved structure: p-labels reserved, reject unless module supported, space after module ID).
- Host responsibilities: Keep labels out of transaction construction; use them only for categorization, filtering and (host) permissioning.
- Assumptions: 'Organizational metadata' means labels do not change transaction semantics; permission gating by label is the acknowledged exception in the abstract.
- Verdict: INDETERMINATE

## BRC-0112-R003
- Requirement: totalOutputs must contain the sum (in satoshis) of all outputs currently in the target basket that match any provided tag filters.
- Host responsibilities: Supply one consistent row per outpoint with correct basket/tags/spendable/satoshis; reject or resolve conflicting duplicates before querying.
- Assumptions: Host rows faithfully represent current basket outputs (one row per real outpoint); wallet shells derive rows from decoded WalletState (JS wallet_runtime.mjs lines 2231-2239; native wallet_actions.c lines 404-411).
- Verdict: PARTIALLY_SATISFIED

## BRC-0112-R004
- Requirement: The wallet must still enforce all normal permission checks for access to the target basket on a balance query.
- Host responsibilities: Authorize access to the target basket (not merely the literal 'balance <target>' string) before invoking Bend/consumer balance selection.
- Assumptions: Origin-level approval in wallet shells is the operative permission for listings; basket-scoped grants are a Bend policy-path feature.
- Verdict: PARTIALLY_SATISFIED

## BRC-0112-R005
- Requirement: The wallet must apply any basket resolution, ownership, internalization and tag-filtering rules as if the caller had requested outputs from the target basket directly.
- Host responsibilities: Resolve basket ownership and internalized-output eligibility before supplying rows; apply identical tag semantics.
- Assumptions: Host rows are already ownership- and internalization-resolved (tracked WalletState outputs).
- Verdict: PARTIALLY_SATISFIED

## BRC-0112-R007
- Requirement: totalOutputs is redefined as the satoshi sum only when the 'balance ' prefix is used; ordinary responses retain count semantics (backwards compatibility).
- Host responsibilities: Supply the correct balance/standard context at wire boundaries.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0112-R009
- Requirement: 'p <module> balance <basket>' may be implemented at the module's discretion; if a module does not implement balance semantics, the wallet must reject the request as unsupported.
- Host responsibilities: Reject p-module balance queries as unsupported until a module profile is installed and declared.
- Assumptions: No BRC-99 module implementing balance semantics is installed.
- Verdict: PARTIALLY_SATISFIED

## BRC-0112-R010
- Requirement: Every supported 'p <module> balance <basket>' query MUST use the module numeric profile: outputs [], no BEEF, nonnegative aggregate in totalOutputs as a number at API and JSON boundaries, finite nonnegative integer, exact through 2^53 and may round above on JavaScript, no uint64 ceiling in JSON summaries, individual-output limits remaining the module's concern.
- Host responsibilities: A supporting module must define units/eligible records/permissions/tag filters and emit the numeric profile; hosts must not present rounded values as exact accounting.
- Assumptions: Conditional MUST: binds only supported module balance queries, of which there are none in audited surfaces.
- Verdict: INDETERMINATE

## BRC-0112-R011
- Requirement: In the BRC-100 binary response totalOutputs is the numeric VarInt; a value of 2^64 or more (including a smaller exact aggregate rounding to 2^64) MUST be answered with an error, canonical CompactSize decoding is required, and a valid uint64 frame may round when converted to a JavaScript Number.
- Host responsibilities: JS callers must treat rounded summaries as inexact above 2^53 and enumerate outputs for exact accounting (pinned line 50-51).
- Assumptions: Wire balance responses in scope are ordinary balances; module-profile VarInt behavior is conditional (R010).
- Verdict: PARTIALLY_SATISFIED

## BRC-0112-R012
- Requirement: Sums must be computed exactly; unsupported module profiles, incapable adapters or exceeded resource limits MUST produce explicit errors, never wrapped, saturated or partial balances; receivers MUST reject noncanonical or wrong-type results and validate lengths before allocation; implementations MUST document resource limits.
- Host responsibilities: Surface Bend/consumer errors verbatim; never substitute a partial or saturated sum; document adapter resource limits.
- Assumptions: Explicit-error requirement applies to sums computed by Bend from host rows.
- Verdict: PARTIALLY_SATISFIED

## BRC-0112-R013
- Requirement: Established numeric clients retain their existing representation; older codecs may explicitly reject magnitudes beyond implemented bounds but must never truncate or claim compatibility outside tested bounds; exact-balance extensions must be additive and a numeric result must not become a string or number/string union.
- Host responsibilities: Keep numeric representations at API/JSON boundaries; reject (never truncate) values beyond implemented bounds.
- Assumptions: 'Established numeric clients' are BRC-100 JSON/wire consumers.
- Verdict: PARTIALLY_SATISFIED

## BRC-0112-R015
- Requirement: The target basket name after 'balance ' must conform to the basket naming rules in BRC-100 and BRC-99 where applicable.
- Host responsibilities: Validate target basket naming at the wallet/extension boundary before Bend selection.
- Assumptions: Basket naming profile is the documented 5..300 ASCII intersection (see BRC-46 R002), not the full 1..300 UTF-8 profile.
- Verdict: PARTIALLY_SATISFIED

## BRC-0112-R016
- Requirement: If the target basket does not exist or is not accessible, the wallet must return the appropriate error according to BRC-100.
- Host responsibilities: If existence errors are required, hosts must track known baskets and error before querying; Bend rows alone cannot.
- Assumptions: Empty and nonexistent baskets are intentionally conflated as zero balance (BasketsContract comment, baskets.bend lines 472-473).
- Verdict: PARTIALLY_SATISFIED

## BRC-0114-R002
- Requirement: Timestamp filter labels: '<unixMillis>' is an unsigned decimal integer (Unix ms); prefixes must be lowercase with a single space; at most one 'from' and one 'to' per request; invalid timestamp values, duplicates, and 'from >= to' must return an error.
- Host responsibilities: Host must supply bounds as canonical decimal u64 millisecond values; values >= 2^64 are rejected as query errors by design in Bend.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0114-R005
- Requirement: Bound semantics: 'action time from' is inclusive (timestamp >= from), 'action time to' is exclusive (timestamp < to); with no remaining ordinary labels a time-filtered request means all permitted actions within the range.
- Host responsibilities: Host supplies each row's canonical creation millis; Bend compares them as u64.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0114-R006
- Requirement: Permissions and response shape: timestamp filters must not bypass or weaken normal permission checks; the normal listActions response shape is returned with no new fields; totalActions, limit and offset are computed against the fully filtered result set.
- Host responsibilities: Host/policy layer must produce the WalletDecision and must not assert 'authorized' for a time-filtered query it has not approved; Bend never prompts itself.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0114-R007
- Requirement: Returned timestamp labels: when time-filter labels are used and includeLabels is true, each returned action includes exactly one 'action time <unixMillis>' label with the canonical filtering value; only then, deduplicated if already present, and never persisted as a normal label.
- Host responsibilities: Hosts must not persist synthetic labels (all audited wallets project only); hosts supply the canonical creation ms used for both filtering and the label.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0114-R008
- Requirement: Timestamp source: use the canonical wallet-tracked per-action timestamp (creation, preferred over update); exclude actions with no timestamp whenever filtering is requested; update timestamps must not affect bucket membership or the response label.
- Host responsibilities: Host must supply the immutable canonical creation millis per action (null/None when none exists) and must use the legacy ActionHistory shape only when a real timestamp exists.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0114-R010
- Requirement: Timezone guidance: locale day/week/month views are achieved by the application computing local window boundaries, converting to Unix milliseconds UTC, and supplying them via 'action time from/to' (no wallet timezone behaviour is defined).
- Host responsibilities: Applications must convert local windows to UTC unixMillis; wallets must not apply local timezone adjustments.
- Assumptions: (none)
- Verdict: JUSTIFIED_DEFERRAL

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

## BRC-0121-R001
- Requirement: BRC-121 is a deliberately small BSV-specific 402 profile and an alternative to, not a replacement for, BRC-105; implementers needing the BRC-103/104-authenticated framework should use BRC-105 (optionally BRC-118), and frozen external x402 conformance should use BRC-120.
- Host responsibilities: Choose BRC-105/BRC-120/BRC-121 deliberately per deployment needs; never present BRC-121 stateless headers as BRC-105/120 conformance.
- Assumptions: Profile selection guidance is documentation-level; the audit assesses only that the three 402 profiles are not conflated in Bend.
- Verdict: PARTIALLY_SATISFIED

## BRC-0121-R002
- Requirement: All protocol headers use the x-bsv- prefix: x-bsv-sats (required satoshis) and x-bsv-server (compressed hex server identity key) server-to-client; x-bsv-beef (base64 BRC-95 BEEF), x-bsv-sender (compressed hex client identity key), x-bsv-nonce (base64 BRC-29 derivation prefix), x-bsv-time (Unix ms decimal derivation-suffix source) and x-bsv-vout (zero-based decimal output index) client-to-server.
- Host responsibilities: Parse/emit the exact x-bsv-* headers with the specified encodings; bind header identity keys to the keys actually used (see R011).
- Assumptions: Header names are case-insensitive per HTTP; Bend records assume the host has extracted exact values.
- Verdict: PARTIALLY_SATISFIED

## BRC-0121-R003
- Requirement: Without payment headers the server MUST respond 402 Payment Required with x-bsv-sats price and x-bsv-server identity key, an empty body, and MUST NOT serve the protected content.
- Host responsibilities: Emit 402 with both headers, empty body, and no protected content when payment headers are absent.
- Assumptions: Host middleware owns status/body emission; Bend validates the advertised values.
- Verdict: PARTIALLY_SATISFIED

## BRC-0121-R004
- Requirement: The server SHOULD set CORS headers exposing x-bsv-sats and x-bsv-server to browser-based clients (Access-Control-Expose-Headers).
- Host responsibilities: Expose x-bsv-sats and x-bsv-server via Access-Control-Expose-Headers on 402 responses for browser clients.
- Assumptions: Non-browser clients do not need the exposure header; SHOULD-level only.
- Verdict: PARTIALLY_SATISFIED

## BRC-0121-R005
- Requirement: Client payment construction: read x-bsv-sats and x-bsv-server, generate the BRC-29 derivation prefix, set time to current Unix ms decimal, base64-encode the time as derivation suffix, and derive the recipient public key via BRC-42 with invoice 2-3241645161d8-<nonce> <base64(time)>.
- Host responsibilities: Generate a fresh BRC-29 prefix, take current ms time, base64-encode it as suffix, and derive the recipient key before constructing the payment.
- Assumptions: Clock and prefix generation are client/host duties; Bend owns the derivation primitive.
- Verdict: PARTIALLY_SATISFIED

## BRC-0121-R006
- Requirement: The client constructs a BSV transaction with a P2PKH output of the required satoshi amount locked to the derived public key, serializes it in BRC-95 BEEF format, and base64-encodes it.
- Host responsibilities: Fund, sign and serialize the payment transaction as BRC-95 BEEF, base64-encode it for x-bsv-beef, and select the payment output index.
- Assumptions: Wallet createAction (BRC-100) is the generic client constructor hosts would use; no 402-specific client wrapper exists.
- Verdict: PARTIALLY_SATISFIED

## BRC-0121-R007
- Requirement: The client retransmits the original request adding x-bsv-beef, x-bsv-sender, x-bsv-nonce, x-bsv-time and x-bsv-vout with the specified values.
- Host responsibilities: Retransmit with all five headers exactly as specified.
- Assumptions: Host HTTP client adds headers verbatim; Bend validates extracted values.
- Verdict: PARTIALLY_SATISFIED

## BRC-0121-R008
- Requirement: The paid request's method, URL, any other headers and body MUST be identical to the original request.
- Host responsibilities: Retransmit method/URL/headers/body byte-identically apart from the five added payment headers.
- Assumptions: The fetch/middleware layer preserves the original request bytes apart from added payment headers.
- Verdict: PARTIALLY_SATISFIED

## BRC-0121-R009
- Requirement: Server validation: verify all five client headers are present (else 402) and decode the BEEF transaction from base64.
- Host responsibilities: Require all five headers, base64-decode BEEF, and answer 402 on any absence/decode failure.
- Assumptions: Host extracts headers and maps Bend rejection to HTTP 402.
- Verdict: PARTIALLY_SATISFIED

## BRC-0121-R010
- Requirement: Server MUST parse x-bsv-time as Unix ms; if not a valid number or differing from server current time by more than 30 seconds, reject with 402 (delayed-replay prevention).
- Host responsibilities: Supply trusted current time, reject non-numeric or >30s-skewed x-bsv-time with 402 before internalization.
- Assumptions: Server clock is a host input; the 30s window itself is deterministic given (now, time).
- Verdict: PARTIALLY_SATISFIED

## BRC-0121-R011
- Requirement: Server MUST internalize via wallet internalizeAction with decoded tx, protocol 'wallet payment', remittance {derivationPrefix from x-bsv-nonce, derivationSuffix base64-encoded from raw x-bsv-time, senderIdentityKey from x-bsv-sender} and output index from x-bsv-vout.
- Host responsibilities: Internalize with remittance derivationSuffix = base64(raw x-bsv-time), derivationPrefix = x-bsv-nonce, senderIdentityKey = x-bsv-sender, at x-bsv-vout.
- Assumptions: Bend's verify_simple402_payment substitutes for internalizeAction verification (Atomic BEEF SPV + script/amount at vout, 796-799); the wallet-internalize/isMerge half is R012.
- Verdict: VIOLATED

## BRC-0121-R012
- Requirement: If internalizeAction returns isMerge true (already-known transaction, i.e. replayed payment) the server MUST reject with 402.
- Host responsibilities: Call wallet internalizeAction, surface isMerge, and reject with 402 when true.
- Assumptions: Wallet internalizeAction reports merge/duplicate status to the host; Bend's consumer internalize result carries no isMerge field (searched).
- Verdict: PARTIALLY_SATISFIED

## BRC-0121-R013
- Requirement: If internalization succeeds and isMerge is false the server MUST serve the resource with 200; if internalization fails (invalid tx, insufficient amount, invalid derivation, SPV failure) it MUST respond 402.
- Host responsibilities: Serve content only on granted+isMerge-false; answer 402 on every verification/internalization failure.
- Assumptions: Host maps granted->200+resource, unsettled/rejected->402 empty of content.
- Verdict: PARTIALLY_SATISFIED

## BRC-0121-R014
- Requirement: The server MUST NOT maintain per-client payment state; each request is independently authorized (stateless verification, replay protection only via timestamp freshness and isMerge).
- Host responsibilities: Authorize each request independently from its headers; keep no per-client paid-status sessions.
- Assumptions: Wallet-owned UTXO/merge state is infrastructure, not prohibited per-client session state.
- Verdict: PARTIALLY_SATISFIED

## BRC-0121-R015
- Requirement: A client MAY cache URLs for which payment was accepted and skip the 402 round-trip; the server makes no guarantees on payment validity duration.
- Host responsibilities: If caching, accept that cached payments may be rejected (freshness/isMerge) and re-pay only per R016.
- Assumptions: Caching is purely a client optimisation; servers owe no validity duration.
- Verdict: PARTIALLY_SATISFIED

## BRC-0121-R016
- Requirement: Error handling: server wallet-init failure SHOULD return 500; payment-validation exceptions SHOULD return 402 (client may retry); a client receiving 402 after submitting payment headers SHOULD NOT automatically retry without user confirmation (double-spend avoidance).
- Host responsibilities: Map wallet-init failure to 500, validation exceptions to 402; clients must not auto-retry a paid 402 without user confirmation.
- Assumptions: SHOULD-level mapping; the SHOULD_NOT retry rule binds clients, none of which exist in-tree.
- Verdict: PARTIALLY_SATISFIED

## BRC-0124-R001
- Requirement: A frame consists of a 92-byte header followed by a variable-length BRC-12 raw-transaction payload; all multi-byte integers are big-endian and fields from offset 8 onward are 8-byte aligned
- Host responsibilities: Senders must serialize the 92-byte header in the same field order; no Bend builder exists
- Assumptions: Offsets are structural (cursor sequence), not alignment-checked at runtime; the 8-byte alignment is a layout property of the format, satisfied by construction.
- Verdict: PARTIALLY_SATISFIED

## BRC-0124-R004
- Requirement: Frame Version must be 0x02 for BRC-124 frames; any other value causes rejection (legacy 0x01 handled by the compatibility/TCP rules assessed in R012)
- Host responsibilities: A receiver serving both profiles must dispatch on byte 6 (0x01 legacy / 0x02 BRC-124) before invoking this parser
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0124-R006
- Requirement: Transaction ID field is the 32-byte raw TXID in internal byte order (not reversed display order) at bytes 8-39
- Host responsibilities: Hosts must not reverse TXID bytes when comparing against SHA256d(payload)
- Assumptions: Internal byte order means the stored bytes are used verbatim for hash comparison; display reversal is a presentation concern outside the frame parser.
- Verdict: PARTIALLY_SATISFIED

## BRC-0124-R007
- Requirement: HashKey is a 64-bit BE per-flow XXH64(senderIPv6[16B] || groupIdx[4B BE] || subtreeID[32B]) identifier, constant per flow; senders set 0 (unset), the ingress proxy stamps it in place, and 0 skips gap tracking
- Host responsibilities: Ingress proxy must compute XXH64(senderIPv6||groupIdxBE||subtreeID), stamp in place, leave 0 when unstamped; generators must emit 0
- Assumptions: (a) World provides sender IPv6 + group index + subtree ID; (b) host ingress proxy is trusted to stamp XXH64 correctly; (c) Bend validates only width/BE decoding and treats 0 as unset; (d) malformed evidence (wrong length) fails closed as truncated; (e) a hostile/misconfigured proxy can stamp arbitrary HashKeys - Bend cannot detect this; (f) discoverability: module header states the boundary in code comments only.
- Verdict: PARTIALLY_SATISFIED

## BRC-0124-R008
- Requirement: SeqNum is a 64-bit BE monotonic counter per (sender,group,subtree) flow starting at 1, stamped by the ingress proxy (0=unset); receivers detect gaps when SeqNum advances by more than 1 for the same HashKey, and (HashKey,SeqNum) is the 16-byte NACK cache key
- Host responsibilities: Ingress proxy must assign monotonic SeqNum from 1 per flow; receivers must implement gap detection and the (HashKey,SeqNum) cache
- Assumptions: (a) World provides per-flow frame streams; (b) ingress proxy trusted to assign monotonic SeqNums from 1; (c) Bend validates width/BE only; (d) truncated/byte-domain-malformed headers fail closed; (e) adversarial proxy can forge sequence numbers causing false gaps/NACK storms downstream - undetectable here; (f) discoverability via module header comments only.
- Verdict: PARTIALLY_SATISFIED

## BRC-0124-R009
- Requirement: Subtree ID is a 32-byte opaque batch identifier at bytes 56-87; all-zero bytes indicate unset
- Host responsibilities: Subscribers filtering by subtree must treat all-zero as unset; Bend supplies the raw 32 bytes only
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0124-R010
- Requirement: Payload Length is a uint32 BE byte count of the payload immediately following the header; maximum allowed payload size is application-determined
- Host responsibilities: Hosts must set/announce their maximum payload size; frames above Bend's 16 MiB work limit need a different reader
- Assumptions: Application maximum payload is deployment policy; Bend's 16 MiB read cap is a resource limit that embedders must document.
- Verdict: PARTIALLY_SATISFIED

## BRC-0124-R011
- Requirement: Payload is the BRC-12 raw transaction (version LE + inputs + outputs + locktime LE) with no additional envelope
- Host responsibilities: Consumers needing consensus validity must run tx validation/SPV separately; frame acceptance proves only BRC-12 syntax
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0124-R012
- Requirement: Compatibility: legacy BRC-12 frames (Frame Version 0x01) use a 44-byte header (magic/proto/ver/reserved/TXID/PayLen@40-43), and the TCP reader reads 44 bytes, dispatches on byte 6, then reads exactly PayLen bytes per concatenated frame
- Host responsibilities: Any host needing legacy interop must implement the 44-byte reader and TCP stream framing outside Bend, or negotiate v2-only operation with peers
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0124-R013
- Requirement: The header TXID identifies the payload transaction (TXID field definition at bytes 8-39)
- Host responsibilities: Receivers that need TXID integrity must call verify_mc124_tx_frame, not mc124_frame_decision
- Assumptions: Whether receivers must verify TXID==SHA256d(payload) is ambiguous in the pinned text (ledger records it as optional at line rate); Bend offers both strengths.
- Verdict: PARTIALLY_SATISFIED

## BRC-0126-R001
- Requirement: Common preamble of every BRC-126 datagram is 7 bytes: Network Magic 0xE3E1F3E8 at offset 0, Protocol Version 0x02BF (703) at offset 4, and MsgType at offset 6 in the same position as BRC-124 FrameVersion; values 0x10-0x2F are reserved for BRC-126 control messages, distinct from data-frame versions 0x01-0x07
- Host responsibilities: Senders must emit magic 0xE3E1F3E8 and ver 0x02BF; no Bend serializer exists. Receivers needing ver enforcement must add it host-side until the spec intent is clarified.
- Assumptions: The magic check is in the shared preamble reused by the NACK, fixed16 and ADVERT parsers; exact-length consumption is assessed per-format in R004/R007/R013-R017, not here.
- Verdict: PARTIALLY_SATISFIED

## BRC-0126-R002
- Requirement: MsgType registry: 0x10 NACK (64B, listener to retry endpoint), 0x11 MISS (16B, endpoint to listener), 0x12 ACK (16B), 0x13 THROTTLED (16B), 0x20 ADVERT (56B, endpoint to beacon group)
- Host responsibilities: Hosts must dispatch on MsgType (or invoke the correct per-profile parser) and enforce direction by socket/group membership.
- Assumptions: Direction (listener vs endpoint vs beacon group) is a socket/routing property; Bend validates only the discriminant byte.
- Verdict: PARTIALLY_SATISFIED

## BRC-0126-R003
- Requirement: Gap detection: listeners identify a missing frame when a flow's SeqNum advances by more than 1 from the last-seen value for the same HashKey (BRC-124 stamped per-flow SeqNum), without a central sequence authority
- Host responsibilities: Listener host must keep per-HashKey last-seen SeqNum, register gaps on advance-by-more-than-1 (with reordering/duplication policy the spec leaves open), and expose Tracker.Fill() to the data-plane receive path.
- Assumptions: (a) World provides an ordered per-flow BRC-124 frame stream; (b) ingress proxy is trusted to stamp monotonic SeqNums; (c) Bend validates widths only; (d) malformed/truncated frames fail closed in the data parser; (e) a hostile proxy can forge SeqNums to manufacture gaps or hide them - undetectable in Bend; (f) discoverability is via module-header comments and this ledger line only.
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0126-R004
- Requirement: ADVERT wire format (56B): Scope@7 in {0x05,0x08,0x0E} (0xFF all-scopes per Beacon Scopes), NACKAddr 16B@8, NACKPort u16BE@24 (default 9300), Tier@26, Preference@27 (default 128), BeaconInterval u16BE@28, Flags u16BE@30, InstanceID u32BE@32 (CRC32c of hostname), Reserved@36 and @40 must be zero
- Host responsibilities: Retry endpoints must emit all fields with reserved zero; listeners must retain NACKAddr+InstanceID themselves (or wait for a richer Bend record) to build the endpoint registry.
- Assumptions: CRC32c(hostname) derivation and the 9300/128 defaults are sender/host duties; Bend accepts any port/interval/instance bytes. BeaconInterval=0 TTL semantics are unspecified in the text and unvalidated in Bend.
- Verdict: PARTIALLY_SATISFIED

## BRC-0126-R005
- Requirement: ADVERT Flags bitmask: bit 0x01 reserved must be zero/unused; 0x02 HasParent, 0x04 Draining (listeners should stop routing new NACKs), 0x08 UnicastRetransmit, 0x10 MulticastRetransmit are the only named bits
- Host responsibilities: Endpoints must zero bit 0x01 and unnamed bits; listeners must honour Draining (SHOULD-level) and capability bits host-side.
- Assumptions: Reserved/unnamed-bit rejection is the receiver-side reading of 'must be zero'; forward-compatible unnamed bits will reject until the spec assigns them.
- Verdict: PARTIALLY_SATISFIED

## BRC-0126-R006
- Requirement: Beacon group addresses derive from the shard scheme with reserved control index 0xFFFD: site FF05::B:FFFD, org FF08::B:FFFD, global FF0E::B:FFFD (bytes 0-1 scope prefix, bytes 2-11 zero, bytes 12-13 IANA group-id 0x000B, bytes 14-15 group index); operators MAY override the group-id via -mc-group-id
- Host responsibilities: Operators/hosts must select scope per instance, honour -mc-group-id if offered, join the beacon group, and never use 0xFFFD as a shard group (BRC-129).
- Assumptions: Group-id default 0x000B is a host configuration default; Bend takes gid as a parameter and imposes no default.
- Verdict: PARTIALLY_SATISFIED

## BRC-0126-R007
- Requirement: NACK wire format is exactly 64 bytes: preamble, Flags@7, HashKey BE u64@8, StartSeq BE u64@16, EndSeq BE u64@24, and SubtreeID 32 bytes@32 (from BRC-124 frame bytes 56-87; zeros = unset)
- Host responsibilities: Hosts must not trust nack_decision acceptance as 64B well-formedness until this is fixed; a host-side length check (==64) and SubtreeID capture are required workarounds.
- Assumptions: UDP datagram boundaries are known to the host socket layer, so exact-length enforcement is available to Bend; no stream-framing ambiguity (unlike BRC-124 TCP) excuses acceptance here.
- Verdict: VIOLATED

## BRC-0126-R008
- Requirement: NACK Flags byte: bit 0 (0x01) = Proxied, bits 1-7 reserved and must be 0
- Host responsibilities: Senders must zero bits 1-7; endpoints/hosts needing the Proxied distinction must read the raw byte themselves until Bend retains it (R012).
- Assumptions: Reserved-bit rejection is the receiver-side reading of 'must be 0'.
- Verdict: PARTIALLY_SATISFIED

## BRC-0126-R009
- Requirement: Sequence range semantics: for current single-frame retrieval StartSeq == EndSeq (inclusive); range requests StartSeq < EndSeq are reserved for future use; the retry endpoint looks up the frame by cache key HashKey||StartSeq
- Host responsibilities: Current senders must emit StartSeq==EndSeq; endpoint hosts must define range behaviour (reject or serve) explicitly rather than inheriting parser acceptance silently.
- Assumptions: Whether 'reserved for future use' obliges current receivers to reject Start<End, or merely forbids current senders from emitting ranges, is not stated; Bend's acceptance is consistent with the sender-only reading.
- Verdict: PARTIALLY_SATISFIED

## BRC-0126-R010
- Requirement: HashKey is the stable per-flow XXH64(senderIPv6||groupIdx||subtreeID) from BRC-124 frame bytes 40-47; the retry endpoint uses it as per-flow rate-limit (NACK-storm cap) key, and HashKey==0 bypasses the per-flow check (never an error)
- Host responsibilities: Ingress proxy must compute/stamp XXH64; retry endpoints must implement the per-flow storm cap with the zero-bypass exception and must not treat 0 as a framing error.
- Assumptions: (a) World provides sender IPv6, group index and subtree ID at the ingress; (b) host proxy trusted to stamp XXH64 correctly; (c) Bend validates BE width only; (d) truncated HashKey fails closed; (e) adversarial sender can put any HashKey (including 0 to bypass storm caps) - Bend cannot detect this; (f) discoverability via module header only.
- Verdict: PARTIALLY_SATISFIED

## BRC-0126-R011
- Requirement: NACK dispatch transport: the listener opens a per-request ephemeral UDP socket ([::]:0), sends the NACK, and waits up to 300 ms for a single response
- Host responsibilities: Listener host must open/close ephemeral sockets per request, enforce the 300ms wait, correlate the single response, and feed timeouts into the escalation machine (R021).
- Assumptions: (a) World provides IPv6 UDP; (b) host kernel allocates ephemeral ports and clocks; (c) Bend validates datagram bytes only; (d) malformed/late/duplicate responses are host drops; (e) adversarial endpoint can spam fake responses - host must match source/seq; (f) discoverability: no wallet/node host implements this today.
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0126-R012
- Requirement: Proxied one-hop bound: an endpoint receiving a NACK with the Proxied flag (0x01) MUST serve it from its own cache but MUST NOT re-proxy it, bounding any proxy chain to a single hop (legacy endpoints that never re-proxy are compatible)
- Host responsibilities: Upstream endpoints must check the Proxied bit before any re-proxy decision and must serve proxied NACKs from cache; until Bend retains the bit, hosts must parse offset 7 themselves.
- Assumptions: Endpoints are trusted to honour their own cache/re-proxy policy; the flag is a coordination signal, not a cryptographic bound.
- Verdict: PARTIALLY_SATISFIED

## BRC-0126-R013
- Requirement: NACK proxying flow: on downstream cache miss the downstream endpoint returns MISS immediately and asynchronously forwards the NACK to a statically configured upstream with Proxied set (no worker held); upstream always serves a proxied NACK by unicast regardless of advertised mode; downstream re-caches (HashKey||SeqNum, per-FrameVer TTL) and multicast-retransmits downstream; HasParent (0x02) signals an upstream parent; shared-cache deployments deduplicate via an in-flight claim
- Host responsibilities: Downstream endpoint: immediate MISS + async flagged forward + in-flight claim + re-cache/multicast. Upstream: unicast service for proxied NACKs. Operators: static upstream configuration (ADVERT discovery explicitly not used cross-domain).
- Assumptions: (a) World provides two multicast domains and a static upstream config; (b) endpoints trusted to cache/claim correctly; (c) Bend validates datagram shapes only; (d) upstream miss behaviour is unspecified beyond unicast-always for proxied; (e) adversarial downstream can forge proxied NACKs to force unicast service - host rate limits apply (R024); (f) discoverability via spec/module header only.
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0126-R014
- Requirement: MISS response (16B, MsgType 0x11): sent unicast when the frame is not in cache; Flags must be 0x00 and SeqNum is always 0; on receipt the listener advances immediately to the next endpoint with no backoff (advance behaviour assessed in R021)
- Host responsibilities: Endpoints emit MISS only on cache miss unicast to the NACK source (subject to -suppress-miss, R023); listeners advance immediately (R021).
- Assumptions: SeqNum==0 on MISS carries no echo correlation; hosts correlate by socket/flow context (R011).
- Verdict: PARTIALLY_SATISFIED

## BRC-0126-R015
- Requirement: ACK response (16B, MsgType 0x12): Flags 0x01 = multicast sent, 0x02 = unicast sent, SeqNum echoes the retransmitted frame's SeqNum (BRC-124 bytes 48-55); the listener uses the echo to confirm the gap entry matches before cancelling
- Host responsibilities: Endpoints must set flags truthfully per actual dispatch and echo the served SeqNum; listeners must match the echo against the pending gap before acting (R016).
- Assumptions: Whether multicast+unicast both-set (0x03) is legal is unspecified; Bend treats it as legal. SeqNum echo trust is host correlation, not Bend-verifiable.
- Verdict: PARTIALLY_SATISFIED

## BRC-0126-R016
- Requirement: ACK repair confirmation: on ACK with 0x02 (unicast sent) the listener MUST NOT cancel the gap entry, MUST wait for the retransmitted frame, and if it does not arrive MUST resume escalation as though the attempt timed out; on ACK without 0x02 the listener MAY cancel on the ACK alone; deployments requiring verifiable repair SHOULD enable unicast retransmit
- Host responsibilities: Listeners must implement the 0x02 await/resume rule and echo matching; operators requiring verifiable repair must deploy unicast retransmit (R023).
- Assumptions: (a) Host holds gap-entry + timers; (b) host data-plane delivers frames independently; (c) Bend supplies parsed flags/echo only; (d) lost unicast retransmit must look like timeout; (e) adversarial endpoint can ACK-unicast without sending - host resume logic is the only defence; (f) discoverability via spec text only.
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0126-R017
- Requirement: THROTTLED response format (16B, MsgType 0x13): Flags bits 0-3 = backoff bucket, bits 4-7 reserved; SeqNum echoes the throttled request's StartSeq
- Host responsibilities: Endpoints must echo StartSeq and set only the low nibble; listeners decode the bucket host-side (R018).
- Assumptions: Bucket nibble extraction is host arithmetic over the retained flags byte; reserved-high-nibble rejection is the receiver reading of 'reserved'.
- Verdict: PARTIALLY_SATISFIED

## BRC-0126-R018
- Requirement: THROTTLED listener behaviour: on receipt the listener MUST hold the gap for the hinted backoff (125ms << bucket; endpoints SHOULD use bucket 2 per-gap, 3 per-flow), retry the SAME endpoint, MUST NOT escalate and MUST NOT count it as a recovery failure; listeners SHOULD jitter (e.g. uniform [hold/2,hold]) and MAY clamp to a local maximum; absolute gap TTL remains the upper bound and a multicast repair cancels regardless
- Host responsibilities: Listeners: hold hinted duration with jitter/clamp, retry same endpoint, never escalate or debit failure budget on THROTTLED; respect gap TTL and multicast-fill cancellation.
- Assumptions: (a) Host holds gap state + timers + RNG; (b) endpoint hints are advisory (SHOULD/MAY parts); (c) Bend supplies bucket+echo; (d) malicious endpoint can hint huge holds - clamp/TTL bound host-side; (e) discoverability via spec only.
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0126-R019
- Requirement: THROTTLED emission rules: THROTTLED is OPTIONAL and SHOULD default to disabled; an endpoint MUST NOT send THROTTLED for a flood-tier (per-source) rejection (reflection avoidance); a non-implementing endpoint stays silent and the listener falls back to timeout+backoff
- Host responsibilities: Endpoints: default THROTTLED off, never answer flood-tier rejections, stay silent when unimplemented; operators enable only in high fan-out deployments.
- Assumptions: Hosts classify rejections into per-gap/per-flow/flood tiers by source state Bend cannot see (spoofing is a network-layer property).
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0126-R020
- Requirement: Tier/Preference model: tiers 0 (source-adjacent) upward by AS hops, 0xFF = static seed (no beacon, lowest priority); ADVERT-discovered endpoints carry Tier 0-254 and Preference 0-255; static seeds sit at Tier 0xFF with Preference by configured-list position (first seed highest, descending); listeners sort by (Tier ASC, Preference DESC), dispatch to the head, and advance on MISS/timeout
- Host responsibilities: Listeners maintain the registry (insert/evict/sort/select/advance) and operators assign Tier/Preference and static seed order; Bend supplies the comparator.
- Assumptions: Tie-breaking beyond (tier,preference) (e.g. equal seeds) is unspecified and left to host registry order; the spec's positional-seed rule exists precisely to avoid ties among seeds.
- Verdict: PARTIALLY_SATISFIED

## BRC-0126-R021
- Requirement: Escalation state machine: PENDING (hold-off jitter) -> NACKED(Tier-K); MISS advances within tier then up a tier immediately; timeout applies capped exponential backoff; THROTTLED holds and retries same endpoint without failure accounting; ACK without 0x02 cancels, ACK with 0x02 awaits frame then resumes on timeout (R016); any state -> FILLED on multicast repair via Tracker.Fill()
- Host responsibilities: Listener host implements the full diagram incl. jitter hold-off, capped exponential backoff (nack-backoff-max), sweeper ticks, MaxRetries/GapTTL accounting and Tracker.Fill() cancellation.
- Assumptions: (a) Host owns timers, sockets, RNG jitter and the endpoint registry cursor; (b) events (MISS/ACK/THROTTLED/timeout/fill) arrive from host IO; (c) Bend decisions are pure inputs; (d) malformed responses count as timeout-equivalent host-side; (e) adversarial endpoints can drive escalation by crafted MISS/THROTTLED - host policy bounds it (R024); (f) discoverability via spec diagram only.
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0126-R022
- Requirement: Beacon scopes lifecycle: scope bytes 0x05 site/0x08 org/0x0E global map to FF05/FF08/FF0E::B:FFFD (SSM substitutes FF3x per BRC-129; wire formats unchanged); scope 0xFF sender emits three ADVERTs and listeners parse each datagram's scope byte; TTL = 3 x BeaconInterval with eviction thereafter; static seeds are never evicted
- Host responsibilities: Endpoints: one scope per instance (or three sends for 0xFF), periodic emission. Listeners: join beacon groups, compute TTL=3xinterval from parsed BeaconInterval, evict stale endpoints, exempt static seeds.
- Assumptions: Scope support per deployment (site always, org/global via routing) is operator policy; SSM (S,G) source discovery is BRC-129 host behaviour.
- Verdict: PARTIALLY_SATISFIED

## BRC-0126-R023
- Requirement: Configurable retransmit modes: -beacon-flags-multicast (default true), -beacon-flags-unicast (default false), -suppress-miss (false), -suppress-ack (false) control endpoint retransmit/response behaviour; profiles: on-fabric multicast default, edge/unicast (verifiable repair), high-volume suppress-ack
- Host responsibilities: Endpoint operators/binaries implement the four flags with spec defaults, advertise capabilities truthfully in ADVERT, and honour suppress/proxied-unicast rules.
- Assumptions: Defaults matter for interop: a fresh endpoint must advertise multicast-only and always answer MISS/ACK unless configured otherwise; Bend cannot enforce sender defaults.
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0126-R024
- Requirement: Flood prevention: per-class cache TTL bounds the retransmit window at endpoints; Tracker.Fill() cancels pending NACKs on multicast repair; listener jitter hold-off suppresses correlated duplicates; exponential backoff reduces rate on repeated gaps; MaxRetries+GapTTL evict gap entries; THROTTLED hints hold honest congestion while the IP flood tier stays silent
- Host responsibilities: Endpoints: per-class cache TTLs + tiered rate limits (per-gap/per-flow with THROTTLED, per-source silent). Listeners: jitter, capped exponential backoff, MaxRetries/GapTTL eviction, Fill() cancellation.
- Assumptions: (a) Hosts provide clocks/RNG/storage; (b) Bend bounds input shapes only; (e) adversarial NACK floods/spoofed sources are mitigated only by host tiers (incl. HashKey==0 bypass noted in R010); (f) no defaults are pinned by the spec beyond behaviour names.
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0129-R001
- Requirement: IANA allocates on the 96-bit boundary: bytes [0:12] identify the group, bottom 32 bits split into group-id bytes [12:14] and shard index bytes [14:16]
- Host responsibilities: Hosts must use the IANA allocation as ground truth; Bend assembler is a layout helper, not a registry check
- Assumptions: The IANA allocation is a world fact (RFC/IETF registry); Bend can only lay out bytes consistently with it.
- Verdict: PARTIALLY_SATISFIED

## BRC-0129-R002
- Requirement: Conformant deployments must use group-id 0x000B; operators may override the group-id for testing/private deployments, and different group-ids are disjoint address spaces
- Host responsibilities: Host must default group-id to 0x000B and expose the override; Bend callers must pass 0x000B for conformant deployments
- Assumptions: (b) Host configuration supplies the group-id (default 0x000B); (c) Bend validates only that it fits 16 bits.
- Verdict: PARTIALLY_SATISFIED

## BRC-0129-R003
- Requirement: Source mode selects the prefix: ASM uses FF0x (flags=0, default), SSM uses FF3x (flags=3, RFC 4607 FF3x::/32); scope nibble (5 site, 8 organisation, E global) is unchanged, and global scope is SSM-only for inter-domain use
- Host responsibilities: Hosts must not use ASM global addresses inter-domain; SSM deployments must use FF3x prefixes
- Assumptions: (b) Host chooses ASM/SSM per deployment; (c) Bend encodes the prefix faithfully for either choice.
- Verdict: PARTIALLY_SATISFIED

## BRC-0129-R005
- Requirement: Shard group indices must occupy 0x0000-0x0FFF (shardBits <= 12, 4096 groups); indices >= 0x1000 must not be used as shard group indices
- Host responsibilities: Hosts/callers must gate shard joins/transmits with shard_index_ok (or group_index_checked) before assembling addresses
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0129-R006
- Requirement: groupIndex = BE32(txid[0:4]) >> (32 - shardBits); implementations must use only the low 16 bits of groupIndex in the address
- Host responsibilities: Callers must use group_index_checked for untrusted inputs; group_index (unchecked) is suitable only for already-validated local data
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0129-R007
- Requirement: Indices 0x1000-0xF7FF are free/specialty space: implementations must not join or transmit to addresses in this range unless a BRC explicitly assigns them (noting BRC-148 supersedes this section in part)
- Host responsibilities: Hosts must not join/transmit to 0x1000-0xF7FF except where a BRC (e.g. BRC-148 planes) assigns the range
- Assumptions: (a) World: host network stack performs joins/transmits; (b) host trusted to honour assignment registry incl. BRC-148; (c) Bend classifies ranges only; (d) malformed u16 indices are byte-domain checked by deciders; (e) adversarial host can join anything - undetectable in Bend; (f) boundary documented in module header.
- Verdict: PARTIALLY_SATISFIED

## BRC-0129-R008
- Requirement: Control-plane service groups occupy 0xF800-0xFFFF (2048 indices); implementations must not use unassigned indices in this range, and defined assignments must be supported at the indicated scopes (additional scopes permitted where necessary)
- Host responsibilities: Hosts must join/serve only assigned control indices at their configured scopes; Bend predicate is a helper, not a registry
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0129-R009
- Requirement: Pinned assignments: 0xFFFA block-header egress (BRC-135, scope/gid varies), 0xFFFB subtree announcements, 0xFFFC subtree group announcements, 0xFFFD beacon (each site/org/global), 0xFFFE block broadcast (global); 0xFFFF reserved - do not use
- Host responsibilities: Hosts must implement the assignment table at the indicated scopes and never use 0xFFFF
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0129-R010
- Requirement: Virtual HashKey ingredient indices 0xFFF8 (GroupCoinbaseFlow, BRC-133) and 0xFFF9 (GroupAnchorFlow, BRC-134) are never assembled into addresses and must not be joined/transmitted; they are XXH64 inputs only, egressing to 0xFFFE, while BRC-131 uses 0xFFFE itself
- Host responsibilities: Proxies/hosts must never join/transmit to FFF8/FFF9 addresses; use them solely as XXH64 groupIdx ingredients with FFFE egress
- Assumptions: (b) Ingress proxy trusted to use FFF8/FFF9/FFFE only as HashKey ingredients; (c) Bend validates frame widths in sibling modules only.
- Verdict: PARTIALLY_SATISFIED

## BRC-0129-R011
- Requirement: Group-ID override is configurable via -mc-group-id flag (MC_GROUP_ID env), default 0x000B; all shard and service addresses inherit the same group-id
- Host responsibilities: Node binary must implement -mc-group-id/MC_GROUP_ID with 0x000B default and pass one gid to all address assembly/joins
- Assumptions: (a) World: operator config/env/flags; (b) node binary trusted to parse config and pass one consistent gid; (c) Bend stamps supplied gid uniformly at bytes 12-13; (d) gid >=65536 fails closed BadGroupIndex; (e) inconsistent gid across services fragments addressing - host error undetectable here; (f) discoverability: flag name only in BRC text, not in Bend CLI.
- Verdict: PARTIALLY_SATISFIED

## BRC-0129-R012
- Requirement: SSM: receivers join (S,G) per publisher (RFC 3678) instead of ASM (*,G); each publisher must emit from a distinct stable unicast source (bindSource), anycast/shared-source emission is unsupported (VRRP active-standby SHOULD for single identity); receivers must learn sources via BRC-139 manifests (data plane) or out-of-band bootstrap lists (control plane) before joining
- Host responsibilities: Node/host must implement (S,G) joins, per-publisher stable bindSource, manifest union and bootstrap source lists
- Assumptions: (a) World: routed IPv6 multicast network, publisher unicast sources, manifests/bootstrap lists; (b) host receiver trusted to learn sources before joining; (c) Bend validates manifest/control datagram bytes only; (d) stale/malformed manifests fail CRC/shape checks in BRC-139 parser but source-set trust is host policy; (e) adversarial host can join wrong sources or impersonate publishers - PIM-SSM RPF is network-layer protection, invisible to Bend; (f) discoverability via BRC-139/BRC-126 ledgers, not library API.
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0129-R013
- Requirement: Beacon groups (0xFFFD): each service instance advertises to exactly one scope group selected via -beacon-scope; multi-scope deployments run separate instances per scope
- Host responsibilities: Node binary must provide -beacon-scope and run separate instances per scope
- Assumptions: Host node binary must implement -beacon-scope, one instance per scope, and ADVERT emission scheduling (BRC-126)
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0129-R014
- Requirement: Subtree announcement groups (0xFFFB) carry signed subtree announcements (subtree ID = Merkle root; frame format BRC-132) and subtree group announcements (0xFFFC, mapping per BRC-127), at multiple scopes
- Host responsibilities: Hosts must subscribe at configured scopes, verify announcement signatures/Merkle binding (BRC-132/127/119), and filter by subtree/group
- Assumptions: (b) subtree producers trusted to sign correctly and bind subtreeID to the Merkle root; (c) Bend parses carried frame shapes in sibling modules; (e) forged announcements poison downstream filters if hosts skip verification.
- Verdict: PARTIALLY_SATISFIED

## BRC-0129-R015
- Requirement: Block header egress channel 0xFFFA (FF05::<egress-gid>:FFFA): scope/group-id configured independently of ingress via listener egress flags; BRC-135 frames must not be re-injected onto FF0E::B:FFFE
- Host responsibilities: Listener hosts must configure egress independently and must not forward BRC-135 frames onto FF0E::B:FFFE
- Assumptions: (b) listener host trusted to configure egress scope/gid independently and suppress re-injection; (c) Bend assembles/parses only.
- Verdict: PARTIALLY_SATISFIED

## BRC-0129-R016
- Requirement: Block broadcast channel 0xFFFE (global): all conformant participants must join; ASM address FF0E::B:FFFE is intra-domain only, inter-domain distribution uses SSM FF3E::B:FFFE
- Host responsibilities: Every conformant participant host must join 0xFFFE (FF0E intra-domain ASM or FF3E SSM inter-domain)
- Assumptions: (a) World: multicast routing fabric; (b) each participant host trusted to join FFFE at its scope/mode; (c) Bend pins/assembles the index only; (e) non-joining or wrong-mode hosts partition the broadcast channel - undetectable in Bend.
- Verdict: JUSTIFIED_DEFERRAL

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

## BRC-0147-R001
- Requirement: Basket identifier is the UTF-8 string '1sat'; after BRC-46 normalization (trim whitespace, lowercase) conforming profile use MUST use exactly '1sat'; the identifier does not use the BRC-99 'p ' prefix and is a standard BRC-46 application basket.
- Host responsibilities: Hosts must decide/document the BRC-100 >=5 vs BRC-147 '1sat' conflict (exception, transport alias, or spec fix) instead of silently rejecting the canonical basket.
- Assumptions: Normalization is BRC-46 (trim + lowercase), so '1Sat'/' 1sat ' denote the profile basket at the storage layer.
- Verdict: PARTIALLY_SATISFIED

## BRC-0147-R002
- Requirement: Eligibility: an output SHOULD be placed in basket '1sat' only when all hold - satoshis===1; intended as a 1Sat Ordinals tip (1-sat UTXO in an inscription ownership chain); sender/importer reasonably believes the tip belongs to a 1Sat origin (first 1-sat outpoint carrying a valid first ord envelope on that sat).
- Host responsibilities: Check satoshis===1 plus tip/origin evidence (BRC-150/159/160 where claimed) before placing outputs in '1sat'; record belief basis for imports.
- Assumptions: 'Reasonably believes' is a sender/importer judgement duty; Bend can check satoshis==1 and envelope validity only against supplied evidence.
- Verdict: PARTIALLY_SATISFIED

## BRC-0147-R003
- Requirement: Wallets MUST NOT place ordinary payment change or multi-sat outputs into '1sat' merely to attach ordinal-looking tags; outputs failing eligibility MAY appear from buggy senders, receivers SHOULD treat them as malformed for this profile and MUST NOT present them as verified inscriptions solely from basket membership.
- Host responsibilities: Writers: apply R002 eligibility before using basket '1sat'; receivers/UI: re-check satoshis/inscription rules and never badge basket membership as verification.
- Assumptions: Buggy-sender outputs are anticipated by the spec (MAY appear); receiver duties are presentation duties in wallet UI, not storage duties.
- Verdict: PARTIALLY_SATISFIED

## BRC-0147-R004
- Requirement: Conforming implementations MUST treat dot form txid.vout (BRC-100 wire) and underscore form txid_vout (1Sat/OrdFS) as the same outpoint when txid is 64 hex chars and vout is a non-negative decimal integer.
- Host responsibilities: Parse both forms to the same record before comparison at every API edge; normalize hex case consistently.
- Assumptions: Equality is on parsed (txid-bytes, U32 vout), never raw string compare (module header 25-26).
- Verdict: PARTIALLY_SATISFIED

## BRC-0147-R005
- Requirement: Inside customInstructions, origin and content MUST use underscore form; tag values origin:, content: and collection: (when an outpoint) MUST use underscore form; readers MUST normalize before comparison.
- Host responsibilities: Emit underscore form in CI origin/content and origin:/content:/collection: tag values; normalize on read before comparing.
- Assumptions: Writers are wallet/host code constructing CI JSON and tags; Bend records arrive pre-parsed.
- Verdict: PARTIALLY_SATISFIED

## BRC-0147-R006
- Requirement: Tags are optional BRC-46/100 filtering/display hints, non-authoritative for asset identity: ordinal SHOULD on conforming transfers/imports; origin/origin:<outpoint> SHOULD when known; content:<outpoint> SHOULD for derivatives; type:<type>/<subtype> SHOULD when known; name:<string> MAY legacy (truncate <=80 UTF-8 code units if written); app:<string> MAY (truncate <=40); collection:/creator: MAY filters, app distinct from creator.
- Host responsibilities: Writers stamp the SHOULD tags and truncations; readers use tags only as hints, never identity (R014).
- Assumptions: Tag case-folding is wallet-storage dependent (spec table line 84); Bend query equality is byte-exact except id: tags.
- Verdict: PARTIALLY_SATISFIED

## BRC-0147-R007
- Requirement: Origin tag rules: bare 'origin' means this output is the origin; 'origin:<outpoint>' (underscore; writers MUST, readers accept+normalize either form) marks a later tip; on self-keep/re-file copy origin:<outpoint> after underscore normalization, or convert bare origin to origin:<spent outpoint>; the tag is a claim, not proof.
- Host responsibilities: Implement tag rewrite rules in the transfer builder; normalize to underscore on copy; keep claim-vs-proof labelling (R013).
- Assumptions: Self-keep transfers are wallet-internal rebuilds where source tags are available to copy.
- Verdict: INDETERMINATE

## BRC-0147-R008
- Requirement: type: tag describes the origin inscription's content type (parameters removed, substring before first ';'), SHOULD be copied forward on self-keep with the origin claim rather than re-derived from the tip; tag matching is exact with no prefix/wildcard form.
- Host responsibilities: Strip parameters at tag-write time; copy type: forward with origin claim on self-keep.
- Assumptions: Content type comes from the origin envelope (BRC-160), not the current tip locking script.
- Verdict: PARTIALLY_SATISFIED

## BRC-0147-R009
- Requirement: name: tags SHOULD truncate to <=80 UTF-8 code units and app: tags to <=40 if written; wallet-local id:<key> tags belong to BRC-164, not this profile: profile writers MAY stamp id: only when adopting BRC-164, MUST NOT treat id: as origin/media/collection/global identity, and receivers MUST ignore counterparty-supplied id: (stamping their own if adopted).
- Host responsibilities: Truncate name:/app: at write time per profile; ignore incoming id: for identity and stamp receiver-local keys only.
- Assumptions: BRC-164 adoption is optional per profile text; generic id:-queryability does not by itself adopt the stamping convention.
- Verdict: PARTIALLY_SATISFIED

## BRC-0147-R010
- Requirement: Unknown tags MUST be preserved when transporting the output; tag query via listOutputs uses existing tags/tagQueryMode fields.
- Host responsibilities: Copy tags byte-for-byte on import/list/transfer rebuilds; never drop unknown tags at vocabulary gates (none exist).
- Assumptions: Transport means wallet storage + remittance forwarding, not broadcast bytes (tags never enter the tx).
- Verdict: PARTIALLY_SATISFIED

## BRC-0147-R011
- Requirement: Tags vs customInstructions division: writers SHOULD put filterable facts in tags, display name in customInstructions.name (case-preserving), shared media in customInstructions.content (MAY mirror content: tag) for derivatives, and SHOULD NOT rely on name: tag as primary display; readers SHOULD prefer customInstructions.name over name: tag fallback.
- Host responsibilities: Profile writers/readers implement the division and name-preference order in wallet UI code.
- Assumptions: Case preservation matters because tag storage commonly lowercases (spec line 84); Bend byte-exact tag equality preserves case in queries100 except id:.
- Verdict: INDETERMINATE

## BRC-0147-R012
- Requirement: When present for basket '1sat', customInstructions MUST be a UTF-8 JSON object serialized as a string; conforming writers SHOULD emit origin (underscore), content (underscore, derivatives), name, app, provenance fields with the tabled types/strengths.
- Host responsibilities: Reject non-object/non-string-typed CI for this profile at write/import edges; emit underscore outpoints (R005).
- Assumptions: JSON parsing happens in JS/host before Bend typed records; Bend String/byte inputs are assumed scalar-valid by construction.
- Verdict: PARTIALLY_SATISFIED

## BRC-0147-R013
- Requirement: Additional CI JSON keys are permitted and MUST be ignored by readers that do not understand them; readers not understanding provenance/content MUST still store and forward the entire CI string unchanged; wallet-local spend-derivation fields MAY appear and MUST NOT be required of receivers. Claims vs proof: origin/content/name/app/type and all tags are claims; wallets MUST NOT treat claimed origin as proven from tags/CI alone; proven binding is BRC-150; absent/failed remittance means identity unproven and sender name/app SHOULD NOT be presented as authoritative.
- Host responsibilities: Forward unknown CI verbatim; label unproven tips as unproven; never derive spend fields for receivers from sender CI.
- Assumptions: Forward-unchanged is satisfied by opaque byte storage (TrackedOutput CI) on internalize/list paths.
- Verdict: PARTIALLY_SATISFIED

## BRC-0147-R014
- Requirement: Derivative/reference content: senders SHOULD set content (MAY mirror content: tag) when the shared media outpoint resolves from the origin envelope/prior remittance; on rebuild MUST preserve existing content unless freshly resolved; content is a display claim only; receivers SHOULD prefer /content/<content> (or OrdFS equivalent) when present and well-formed, else fall back to /content/<origin>.
- Host responsibilities: Resolve shared media outpoint from origin envelope (BRC-160 field 3 / reference body) or prior remittance; preserve on rebuild; fetch /content/<content> with origin fallback.
- Assumptions: Indexer fallback is explicitly insufficient at collection scale (motivation lines 22-23); content forwarding is the interop mechanism.
- Verdict: INDETERMINATE

## BRC-0147-R015
- Requirement: Labels MAY include '1sat' for activity filtering (non-normative for asset identity); transfer provenance: senders SHOULD attach BRC-150 remittance when they can build a valid package and MUST NOT present a transfer as verified when they cannot prove origin (MAY still move the UTXO; receivers treat identity unproven).
- Host responsibilities: Attach BRC-150 packages when buildable; label unproven transfers unproven in UI/API text.
- Assumptions: Labels never enter asset identity in any audited layer (activity filtering only).
- Verdict: PARTIALLY_SATISFIED

## BRC-0147-R016
- Requirement: Hold/list: applications list held tips with BRC-100 listOutputs {basket:'1sat', includeTags:true, includeCustomInstructions:true} (optional tags/tagQueryMode filters as BRC-46; wallets MAY require basket permission before returning outputs).
- Host responsibilities: Resolve R001 >=5 conflict so the canonical example request succeeds on public surfaces; keep permission gating per BRC-46/100.
- Assumptions: BRC-112 'balance <basket>' listings and module baskets are out of this example's scope.
- Verdict: PARTIALLY_SATISFIED

## BRC-0147-R017
- Requirement: Transfer: conforming transfer SHOULD use BRC-100 createAction spending the 1-sat tip, output satoshis:1 basket:'1sat' with profile tags/CI, preferring inputBEEF/AtomicBEEF for the spent tip so receivers can validate the spend graph.
- Host responsibilities: Build profile transfers (tip input, 1-sat basket output, tags/CI, BEEF, provenance) in a 1Sat-aware wallet layer; shipped generic wallets must at least not silently untrack recipient outputs.
- Assumptions: Transfer is SHOULD-shaped (example non-normative, line 158); HandCash Desktop is the reference deployment, outside audited repos.
- Verdict: PARTIALLY_SATISFIED

## BRC-0147-R018
- Requirement: Import/receive: place an existing tip into basket '1sat' via BRC-100 internalizeAction with protocol 'basket insertion' and insertionRemittance {basket:'1sat', tags, customInstructions} following the transfer CI schema; provenance MAY be omitted on import when origin is otherwise verified, and SHOULD be attached on onward transfer.
- Host responsibilities: Verify origin by other means before omitting provenance on import; attach provenance on onward send (R015/R017).
- Assumptions: AtomicBEEF validity is established by SpvPackage receipt verification against caller-trusted chain view (BRC-67/95), not by basket insertion.
- Verdict: PARTIALLY_SATISFIED

## BRC-0147-R019
- Requirement: Payment separation (wallet policy guidance): wallets SHOULD require distinct authorization (or dedicated grant) before createAction/relinquishOutput spending '1sat' outputs, MUST NOT treat a general pay/auto-pay grant as authorization for '1sat' spends, and SHOULD NOT fund ordinary payment outputs from '1sat' UTXOs (BRC-165 module view/spend out of scope).
- Host responsibilities: Exclude basket '1sat' from ordinary funding by policy; require item-level authorization for spends/relinquish; never inherit pay grants.
- Assumptions: Imported '1sat' tips usually lack derivation-registry entries, so generic candidate selection (derivation-or-funding-script, 762-767) tends to skip them - incidental, not a typed guarantee.
- Verdict: PARTIALLY_SATISFIED

## BRC-0147-R020
- Requirement: Compatibility: wallets that do not implement this profile MUST still store and forward unknown baskets' customInstructions and tags unchanged (BRC-37); the profile does not conflict with BRC-99 'p ' baskets (BRC-165 defines scheme routing without changing the storage name); marketplaces/BSV-20/21/mint APIs are out of scope.
- Host responsibilities: Non-profile wallets must keep opaque storage/forwarding; profile wallets must not rename storage basket for BRC-165 routing.
- Assumptions: BRC-165 'p 1sat ...' permission baskets and storage basket '1sat' coexist by design (asset_permissions header lines 13-16, 35).
- Verdict: PARTIALLY_SATISFIED

## BRC-0147-R021
- Requirement: Security considerations: tag/metadata spoofing without provenance (forged content mis-points display only); basket pollution (receivers should re-check satoshis/inscription rules); burn (packing a sat into multi-sat output ends the trail - do not continue origin claims); indexer trust (indexers not authoritative for tip-origin binding; content forwarding reduces dependence).
- Host responsibilities: Receivers: re-verify satoshis + inscription/provenance before badging; stop origin claims at burns; treat indexer metadata as hints.
- Assumptions: Burn semantics are BRC-159 transfer rules; BRC-147 only forbids continuing origin claims across them.
- Verdict: INDETERMINATE

## BRC-0147-R022
- Requirement: Reference implementation note: HandCash Desktop (basket '1sat' list/send/import, tags/CI as profiled, payment grants never covering item spends) is cited as the existing deployment recording this convention.
- Host responsibilities: None in audited codebases; HandCash behaviour claims remain that project's responsibility.
- Assumptions: Reference behaviour is interoperability evidence, never normative source (AGENTS 3.1).
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0150-R002
- Requirement: Transport: provenance is embedded as the provenance field of the basket profile's customInstructions JSON object (BRC-37); display fields (origin, name, app) remain BRC-147 fields and MUST NOT be treated as proven unless this remittance verifies.
- Host responsibilities: Wallet/host must present origin/name/app as unproven claims until the R012 receiver verification succeeds for the held tip; Bend's structural check must never be wired directly to display-as-proven logic.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0150-R003
- Requirement: Non-implementing wallets MUST still store and forward unknown customInstructions unchanged (BRC-37).
- Host responsibilities: Wallets must store/forward customInstructions byte-identical when no size policy intervenes; any size refusal must drop to 'unproven' handling (R023), never to truncated or rewritten instructions.; JS wallet (E:\bendbsv-wallet extension) stores and returns customInstructions strings with a 1000-byte insertion cap (extension/brc100.mjs); native wallet shares the JS runtime storage path - both observed by git grep at 992d7e1, neither interprets provenance.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0150-R004
- Requirement: Provenance v2 schema: v (number, MUST, this BRC defines 2), origin (MUST, underscore txid_vout), tip (MUST, underscore, MUST equal path[0]), path (MUST, ordered outpoints tip-to-origin inclusive, length >= 1), beefB64 (MUST, base64 BEEF covering every path transaction and every preceding input source needed for BRC-159 sat ordering; AtomicBEEF only when still covering that set), contentType (OPTIONAL hint).
- Host responsibilities: Sender host produces schema-exact JSON; Bend's typed record assumes host JSON mapping (field names/types v/origin/tip/path/beefB64/contentType) which no in-tree JSON remittance parser was found to enforce.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0150-R005
- Requirement: Outpoint normalization: dot and underscore outpoint forms are normalized equivalently (per BRC-147), with origin/tip/path outpoints in underscore txid_vout form as written.
- Host responsibilities: Writers emit underscore form; readers may accept either form only through the normalized parser (Bend or host mapping), never raw string equality.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0150-R006
- Requirement: Non-conforming versions: provenance objects with v !== 2, or path-only packages without beefB64, are not defined by this BRC and MUST NOT be considered conforming remittances; implementations MAY use private fallbacks for local UX but MUST NOT advertise those fallbacks as this BRC.
- Host responsibilities: Hosts must label any v!=2 or beef-less fallback as private/unproven UX, never as BRC-150 conforming remittance.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0150-R007
- Requirement: Sender steps 1-2: a conforming sender SHOULD determine the true origin of the tip (indexer-assisted discovery allowed for building the package) and SHOULD prefer extending a prior remittance when the tip or its immediate parent already carries a verified v2 package (prepend tip, merge its transaction plus preceding input sources), not re-walking full lineage when inductive extension verifies.
- Host responsibilities: Sender wallet/host discovers origin (indexer allowed for building only), remembers verified packages per held tip, and extends them inductively; Bend cannot fetch lineage or remember wallet state.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0150-R008
- Requirement: Sender step 3 (hop construction): each consecutive path pair with different txids must be a BRC-159 1-to-1 transfer hop - the parent 1-sat outpoint is the child input vin whose satoshis land on the child vout (sum of input sats before vin equals sum of output sats before vout, and that input is exactly 1 satoshi); merely spending the parent as some input is insufficient.
- Host responsibilities: Sender host extracts per-hop input/output satoshi amounts (including preceding funding sources, R009) from transactions and applies the forward predicate in reverse path order.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0150-R009
- Requirement: Sender step 4 (BEEF coverage): assemble beefB64 covering every path transaction and the source transaction of every input preceding (and including) the ordinal-mapping vin on each hop, so a verifier can calculate the ordinal; complex hops MUST include those preceding sources, missing sats mean the hop cannot be proven so omit provenance rather than guessing.
- Host responsibilities: Sender host must fetch/assemble full BEEF including non-ancestor preceding input sources per hop, or omit provenance entirely when any needed satoshi value is unavailable - never guess.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0150-R010
- Requirement: Sender step 5 (serialization preference): prefer full BEEF for remittance ancestry; AtomicBEEF (subject + recursive SPV dependencies only, dropping mined path parents and non-ancestor preceding sources) remains allowed only when it still covers the full path and every required preceding input source.
- Host responsibilities: Sender chooses full BEEF by default and justifies any AtomicBEEF by complete path+preceding-source coverage; receiver must fail closed when coverage is incomplete (R023).
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0150-R011
- Requirement: Sender steps 6-7: self-verify using the Receiver rules before broadcast; if a valid v2 package cannot be produced the sender MUST NOT claim a verified origin via tags alone, MAY omit provenance, and receivers MUST then treat identity as unverified.
- Host responsibilities: Sender host runs full receiver verification on its own package pre-broadcast; on any failure it omits provenance and makes no verified-origin claim via tags/name/app.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0150-R012
- Requirement: Receiver umbrella MUST: a conforming receiver given candidate tip T and customInstructions.provenance v===2 MUST verify steps 1-9 (parse, structural BEEF validity, Atomic subject, direct/parent tip binding, origin binding, ordinal continuity, one-sat, inscription); on any failure MUST treat origin identity as unproven and MUST NOT adopt sender name/app/origin tags as authoritative for that tip.
- Host responsibilities: Receiver host/wallet must compose BEEF parsing, structural validation, path extraction, sat ordering, one-sat and envelope checks into one fail-closed proven/unproven decision gating all display/tag trust (R002).; Until such composition is qualified, hosts must treat every 1sat tip's origin identity as unproven regardless of remittance presence.
- Assumptions: (none)
- Verdict: VIOLATED

## BRC-0150-R013
- Requirement: Receiver step 1 (Parse): decode beefB64 as BEEF (BRC-62) or AtomicBEEF (BRC-95); failure means unproven.
- Host responsibilities: Receiver host/composition must base64-decode then dispatch BEEF vs AtomicBEEF parsing, failing closed to unproven on any parse error.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0150-R014
- Requirement: Receiver step 2 (Structure): the BEEF MUST pass structural validation (e.g. Beef.verifyValid); txid-only entries (BRC-96) are allowed only when the receiver already trusts those transactions by other means.
- Host responsibilities: Receiver must run structural/SPV validation over the decoded BEEF and admit txid-only branches only for transactions already trusted through an independent host channel, failing closed otherwise (large remittances with txid-only path entries cannot prove hops - R023).
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0150-R015
- Requirement: Receiver step 3 (Atomic subject): if the bytes are AtomicBEEF, the subject txid MUST equal the tip transaction id (the tip named by provenance.tip after normalization).
- Host responsibilities: Receiver composition must, for AtomicBEEF remittances, require sub_txid == txid(provenance.tip normalized) before any hop logic.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0150-R016
- Requirement: Receiver step 4 (direct tip binding): if provenance.tip and path[0] equal the held tip outpoint T after normalization, continue with steps 5-9 for that package.
- Host responsibilities: Receiver composition must compare normalized provenance.tip/path[0] against the held tip T (binary outpoint record) before steps 5-9, or route to the parent-remittance rule (R017).
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0150-R017
- Requirement: Receiver step 5 (parent remittance / settle-style): receivers SHOULD accept a package naming parent P instead of held T when the package verifies for P, transaction T spends P as vin, output T is 1 satoshi, BRC-159 sat ordering maps that vin onto T's vout with preceding source sats known (fail closed if missing); receivers checking only 'T spends P' MUST NOT treat origin as proven for T.
- Host responsibilities: Receiver host may implement settle-inherit via the forward trace components with T and its preceding sources made available, failing closed on unknown sats; omitting step 5 remains conforming for direct packages per the BRC.; Any spend-only inherit shortcut is prohibited - sat ordering on T->P is mandatory if inherit is offered.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0150-R019
- Requirement: Receiver step 7 (ordinal continuity): for each consecutive (child,parent) path pair with different txids, the child transaction in the BEEF MUST spend parent as some input vin and that vin MUST be the BRC-159 ordinal input for the child vout (prefix input sats sum equals prefix output sats sum, input exactly 1 sat); unknown preceding input sats MUST fail verification (applied to transaction T for parent-remittance acceptance).
- Host responsibilities: Receiver composition (R012) must extract each hop's child transaction and all preceding input sources from beefB64 (or linked sources for settle T) and feed them as OrdinalLinks; unknown satoshi values must remain failures, never defaults.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0150-R020
- Requirement: Receiver step 8 (one-sat): for each outpoint in path present in the BEEF with a known satoshi value, that value MUST be 1.
- Host responsibilities: Receiver composition must enumerate path outpoints present in the decoded BEEF and require known values == 1 for each, failing closed on any multi-sat path output.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0150-R021
- Requirement: Receiver step 9 (inscription): the locking script of origin MUST contain a valid first ord envelope (BRC-160) on a 1-sat output; subsequent envelopes on the same sat MUST be ignored for origin identity.
- Host responsibilities: Receiver composition must resolve origin's transaction/output from the BEEF, require its amount == 1 sat, run first-envelope validation on its locking script, and ignore later envelopes for identity.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0150-R022
- Requirement: Receiver step 10 + success rule: receivers SHOULD confirm BEEF merkle roots against a header source/ChainTracker (BRC-67) when available; on success the receiver MAY treat provenance.origin as proven for tip T and MAY use indexer metadata keyed by that origin for display.
- Host responsibilities: Receiver host supplies/authenticates the header source (ChainTracker/BRC-67) and decides confirmation strictness; only a fully successful R012 verification may unlock proven-origin display/indexer metadata use.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0150-R023
- Requirement: Compatibility: partial BEEF (structurally valid but missing a path transaction or a preceding input source needed for sat ordering) MUST fail verification; implementations SHOULD prefer full BEEF when AtomicBEEF would drop needed coverage and MAY refuse packages above an implementation-defined size, falling back to unproven rather than truncated proofs.
- Host responsibilities: Receiver composition must fail verification on any missing path tx/preceding source; sender/host size budgets must degrade to omitted/unproven provenance, never truncated path or beef.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0150-R024
- Requirement: Outpoint BEEF (BRC-158) relation: BRC-158 is a binary wire alternative for the same tip-to-origin proof, not a beefB64 encoding option inside the JSON remittance; an Outpoint BEEF used for this remittance MUST still carry the preceding input sources required by BRC-159.
- Host responsibilities: Hosts choosing BRC-158 transport must still enforce identical sat-ordering/coverage rules; hosts must not nest BRC-158 bytes inside beefB64 expecting JSON-remittance semantics.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0150-R025
- Requirement: Scalability guidance (informative): prefer extending/remembering verified packages (O(1) per send), omit provenance over budget rather than truncating, pin local verdicts after cold verify; avoid re-walking lineage per send, preferring AtomicBEEF/nesting BRC-158 to save bytes when it drops needed sources, and blocking UI on unbounded genesis hydrate.
- Host responsibilities: Hosts should extend remembered verified packages, cap hydration work with cancellation, and omit over-budget provenance; these are product/performance policies, not protocol correctness conditions.
- Assumptions: (none)
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0150-R026
- Requirement: Burn / re-origin: if a sat is packed into a multi-sat output, 1Sat origin tracking ends; remittances MUST NOT invent a continuous path across a burn.
- Host responsibilities: Sender must terminate/omit provenance at a packed multi-sat output; receiver must refuse paths whose hop lands the tracked sat in a >1 output or as fee.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0150-R027
- Requirement: Reference implementation statement: HandCash Desktop >= 1.2.130 (external src/wallet/oneSatProvenance.ts / oneSatInscription.ts) builds and verifies provenance v2 enforcing BRC-159 sat ordering on every hop and settle inherit, preceding sources in full BEEF, fail-closed on missing sats, with extension hot path and size-budget omission.
- Host responsibilities: Interoperability with the external reference (package shape, hop rules) must be established by cross-implementation fixtures if BendBSV sender/receiver support is built; indexer/media metadata keyed by proven origin remains host display logic (R022).
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0153-R002
- Requirement: Reserved prefix: labels beginning 'reference ' are reserved for this response annotation and the synthetic label must not be persisted as ordinary action metadata (caller-supplied 'reference ' labels must not enter stored label sets).
- Host responsibilities: Hosts must keep synthetic labels out of stored metadata (audited wallets enforce at store boundaries).
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0153-R003
- Requirement: Synthetic emission: when listActions is called with includeLabels true, each returned action must include exactly one synthetic 'reference <hex>' label derived from its stable wallet reference, and only then.
- Host responsibilities: Hosts must supply ActionHistoryMeta.reference_bytes (decoded BRC-100 reference bytes) for every row they expect label recovery on; legacy rows cannot satisfy this clause.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0153-R005
- Requirement: Round-trip: '<hex>' is Base64-decode(reference) re-encoded as lowercase hex (decode reference Base64 to raw bytes, then hex), and the value must round-trip to the same reference accepted by signAction/abortAction (recovery: hex-decode, standard-base64-encode, present as reference).
- Host responsibilities: Hosts must derive reference_bytes from the same stored reference that signAction/abortAction accept (Base64-decoded), and keep history rows and draft state in one snapshot.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0153-R006
- Requirement: Stability: the underlying reference remains stable for the life of the action record across all statuses exposed by the wallet (including unsigned, nosend, sending, unproven, completed and failed).
- Host responsibilities: Hosts must keep one reference per action record across status transitions and restarts (single snapshot/CAS commit for state+metadata).
- Assumptions: (none)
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

## BRC-0159-R001
- Requirement: A 1Sat token is a chain of 1-satoshi outputs tracked through the chain; spending that sat into a new 1-satoshi output under sat ordering moves the token and its stable origin (outpoint where the chain started) does not change.
- Host responsibilities: Supply the transaction and its resolved source outputs from an authenticated/validated transaction view; Bend checks shapes, amounts and linkage it is given, not chain inclusion.; Establish that the supplied start is in fact the chain origin; the forward trace does not discover it.
- Assumptions: Caller supplies the start origin and the forward links (transactions plus resolved sources).
- Verdict: PARTIALLY_SATISFIED

## BRC-0159-R004
- Requirement: A 1Sat token is a chain of exactly-1-satoshi outputs linked by transfers; any locking script is acceptable, and optional script data (inscriptions/metadata) neither creates nor names the token.
- Host responsibilities: Supply the transaction and its resolved source outputs from an authenticated/validated transaction view; Bend checks shapes, amounts and linkage it is given, not chain inclusion.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0159-R005
- Requirement: While a token is held, exactly one output in its chain is unspent: the token's current location.
- Host responsibilities: Supply the transaction and its resolved source outputs from an authenticated/validated transaction view; Bend checks shapes, amounts and linkage it is given, not chain inclusion.; Maintain/check the UTXO set so exactly one chain output is unspent; Bend cannot observe spends outside the supplied links.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0159-R006
- Requirement: The origin is the outpoint of the first 1-satoshi output in the chain, used as the stable id for APIs/indexes/UIs; transfers never change it.
- Host responsibilities: Supply the transaction and its resolved source outputs from an authenticated/validated transaction view; Bend checks shapes, amounts and linkage it is given, not chain inclusion.; Supply the true first outpoint; Bend treats OriginClaim/Origin start as caller data.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0159-R007
- Requirement: Sat assignment follows Ordinal Theory ordering (inputs in order, sats within each input; outputs in order, sats within each output; the nth satoshi spent is the nth created), without global coinbase serial numbers; identity is the chain origin.
- Host responsibilities: Supply the transaction and its resolved source outputs from an authenticated/validated transaction view; Bend checks shapes, amounts and linkage it is given, not chain inclusion.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0159-R008
- Requirement: Forward transfer rule: for a 1-satoshi input with S_in = (sum of earlier input values)+1, find the output where the running output total first reaches S_in; if that output's value is 1 it is a transfer to a new location with origin unchanged.
- Host responsibilities: Supply the transaction and its resolved source outputs from an authenticated/validated transaction view; Bend checks shapes, amounts and linkage it is given, not chain inclusion.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0159-R009
- Requirement: If the tracked satoshi lands in an output of value greater than 1 there is no transfer and the chain ends; a fresh 1-satoshi output that did not receive a transferred sat is a new origin. If no output reaches the satoshi it is burned as fee.
- Host responsibilities: Supply the transaction and its resolved source outputs from an authenticated/validated transaction view; Bend checks shapes, amounts and linkage it is given, not chain inclusion.; Classify a fresh 1-sat output that received no transferred sat as a new origin (requires backward walk, R011).
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0159-R010
- Requirement: Satoshis flow input-to-output in order and counts matter, not input/output indexes: a 1-sat input at any index can land at any 1-sat output if the running totals align.
- Host responsibilities: Supply the transaction and its resolved source outputs from an authenticated/validated transaction view; Bend checks shapes, amounts and linkage it is given, not chain inclusion.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0159-R011
- Requirement: Finding origin from an outpoint: start at any 1-satoshi outpoint and walk backward; when the walk cannot continue as a 1-to-1 hop, the current outpoint is the origin.
- Host responsibilities: Supply the transaction and its resolved source outputs from an authenticated/validated transaction view; Bend checks shapes, amounts and linkage it is given, not chain inclusion.; Load predecessor transactions and walk backward from the tip; no Bend entrypoint performs this today.
- Assumptions: (none)
- Verdict: VIOLATED

## BRC-0159-R012
- Requirement: The proveOrigin algorithm: fail if the current transaction or any input source is missing or the current output is not 1 satoshi; skip inputs entirely before the tracked sat (inAcc+inSats <= outAcc); hop only when the covering input has inSats==1 and inAcc==outAcc, otherwise stop and return the current outpoint as origin.
- Host responsibilities: Supply the transaction and its resolved source outputs from an authenticated/validated transaction view; Bend checks shapes, amounts and linkage it is given, not chain inclusion.; Supply predecessor transactions/sources; missing-source failures currently surface as InvalidSpend/MissingSource from the forward trace, not as proveOrigin failures.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0159-R013
- Requirement: Worked examples: simple transfer (token input first, sat #1 lands in the 1-sat output, origin unchanged) and counts-not-indexes (funding 3000 sats before the token input, token sat #3001 lands in output o2 of value 1, origin unchanged; landing inside a larger output would end the chain).
- Host responsibilities: Supply the transaction and its resolved source outputs from an authenticated/validated transaction view; Bend checks shapes, amounts and linkage it is given, not chain inclusion.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0159-R014
- Requirement: Two tokens in one transaction: token A (sat #1) and token B (sat #2) spent together land respectively in 1-sat outputs o0 and o1 with origins A and B unchanged, funding change in o2.
- Host responsibilities: Supply the transaction and its resolved source outputs from an authenticated/validated transaction view; Bend checks shapes, amounts and linkage it is given, not chain inclusion.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0159-R015
- Requirement: Security considerations: do not spend 1Sat token outputs in ordinary payments unless a transfer is intended; builders must place each token satoshi in the intended 1-satoshi output; a claimed origin string is not proof.
- Host responsibilities: Hosts/wallets must exclude token outputs from ordinary payment selection unless transfer is intended, place token sats deliberately, and never accept origin strings as proof.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0159-R016
- Requirement: Offline tip-to-origin proof packages, bundle size and send hot paths are specified in BRC-150/BRC-158 (not this document); sat ordering itself is O(inputs+outputs) per hop and is not the scalability bottleneck.
- Host responsibilities: Supply the transaction and its resolved source outputs from an authenticated/validated transaction view; Bend checks shapes, amounts and linkage it is given, not chain inclusion.; Construct/transport proof packages under BRC-150/BRC-158 host contracts.
- Assumptions: (none)
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0160-R001
- Requirement: An inscription attaches content to a BRC-159 token as an ord envelope embedded in the locking script of a 1-satoshi output.
- Host responsibilities: Supply the transaction and its resolved source outputs from an authenticated/validated transaction view; Bend checks shapes, amounts and linkage it is given, not chain inclusion.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0160-R002
- Requirement: Inscriptions do not replace the token model: the token is still the 1-satoshi chain, transfer is still sat ordering into a new 1-satoshi output, and the envelope is content carried on outputs in that chain (typically at origin, sometimes re-inscribed later).
- Host responsibilities: Supply the transaction and its resolved source outputs from an authenticated/validated transaction view; Bend checks shapes, amounts and linkage it is given, not chain inclusion.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0160-R003
- Requirement: The usual envelope shape is OP_FALSE OP_IF <"ord"> OP_1 <content-type> OP_0 <content> OP_ENDIF.
- Host responsibilities: Supply the transaction and its resolved source outputs from an authenticated/validated transaction view; Bend checks shapes, amounts and linkage it is given, not chain inclusion.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0160-R004
- Requirement: After the ord tag the envelope is a sequence of field/value pairs; field 0 (content body) ends the field list and is followed by OP_ENDIF.
- Host responsibilities: Supply the transaction and its resolved source outputs from an authenticated/validated transaction view; Bend checks shapes, amounts and linkage it is given, not chain inclusion.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0160-R005
- Requirement: Parsers MUST accept both tag aliases: a single-byte push of 0x00 or 0x01 is equivalent to OP_0 or OP_1 (same field number) as well as the OP_* forms.
- Host responsibilities: Supply the transaction and its resolved source outputs from an authenticated/validated transaction view; Bend checks shapes, amounts and linkage it is given, not chain inclusion.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0160-R006
- Requirement: In advanced use a field MAY appear more than once before the body without invalidating the inscription; when resolving a field's value the last occurrence wins.
- Host responsibilities: Supply the transaction and its resolved source outputs from an authenticated/validated transaction view; Bend checks shapes, amounts and linkage it is given, not chain inclusion.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0160-R007
- Requirement: Content-type field 1 holds a UTF-8 MIME string and MUST be present when creating inscriptions.
- Host responsibilities: Supply the transaction and its resolved source outputs from an authenticated/validated transaction view; Bend checks shapes, amounts and linkage it is given, not chain inclusion.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0160-R008
- Requirement: Content body field 0 holds the body bytes, MAY be empty, and MUST terminate the field list.
- Host responsibilities: Supply the transaction and its resolved source outputs from an authenticated/validated transaction view; Bend checks shapes, amounts and linkage it is given, not chain inclusion.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0160-R009
- Requirement: Parent field 3 marks a parent/child relationship: the owner of a parent inscription creates children unfakeably by spending the parent when minting the child (collections/hierarchies; destroying the parent can stop further children).
- Host responsibilities: Supply the transaction and its resolved source outputs from an authenticated/validated transaction view; Bend checks shapes, amounts and linkage it is given, not chain inclusion.; Actually unlock/spend the parent input (Script validity is the script engine/host duty; Bend checks prevout presence only).
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0160-R010
- Requirement: On 1Sat the parent value is the parent's outpoint: 36 bytes (32-byte txid + 4-byte little-endian vout, preferred) or 32 bytes (txid only, treated as output 0); a BTC-style txid...iN inscription-id string is not the encoding.
- Host responsibilities: Supply the transaction and its resolved source outputs from an authenticated/validated transaction view; Bend checks shapes, amounts and linkage it is given, not chain inclusion.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0160-R011
- Requirement: Same-transaction spend proof: if field 3 is set, the parent outpoint MUST appear as an input of the transaction that creates the child inscription output.
- Host responsibilities: Supply the transaction and its resolved source outputs from an authenticated/validated transaction view; Bend checks shapes, amounts and linkage it is given, not chain inclusion.; Supply the mint transaction containing the parent input and validate its unlocking script/chain inclusion host-side.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0160-R012
- Requirement: Additional field/value pairs MAY appear before the body without invalidating the envelope; conforming 1Sat readers MAY ignore unknown fields.
- Host responsibilities: Supply the transaction and its resolved source outputs from an authenticated/validated transaction view; Bend checks shapes, amounts and linkage it is given, not chain inclusion.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0160-R013
- Requirement: The envelope sits in the output locking script (typical patterns: lock+envelope, envelope+lock, envelope OP_CODESEPARATOR lock), and the spend condition MAY be any locking script.
- Host responsibilities: Supply the transaction and its resolved source outputs from an authenticated/validated transaction view; Bend checks shapes, amounts and linkage it is given, not chain inclusion.; Pass the output locking script (not an unlocking script); Bend cannot tell which script role the caller intended.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0160-R014
- Requirement: A field value or content body MUST be a single push (BSV imposes no 520-byte push cap).
- Host responsibilities: Supply the transaction and its resolved source outputs from an authenticated/validated transaction view; Bend checks shapes, amounts and linkage it is given, not chain inclusion.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0160-R015
- Requirement: BSV does not impose the historical 520-byte push cap: large field values/content bodies beyond 520 bytes are carried as single pushes.
- Host responsibilities: Supply the transaction and its resolved source outputs from an authenticated/validated transaction view; Bend checks shapes, amounts and linkage it is given, not chain inclusion.
- Assumptions: Host relay/storage limits for very large pushes remain application policy (pinned security note, R022).
- Verdict: PARTIALLY_SATISFIED

## BRC-0160-R016
- Requirement: A valid 1Sat inscription requires both: satoshis === 1 and a locking script containing a well-formed ord envelope; multi-satoshi outputs with similar patterns are outside this BRC.
- Host responsibilities: Supply the transaction and its resolved source outputs from an authenticated/validated transaction view; Bend checks shapes, amounts and linkage it is given, not chain inclusion.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0160-R017
- Requirement: An envelope may appear on the origin output, on a later output in the same chain, or on both (re-inscription on transfer); chain identity (origin/transfers) is unchanged by envelopes. Which envelope is 'the' content is an application/profile selection, not fixed here.
- Host responsibilities: Supply the transaction and its resolved source outputs from an authenticated/validated transaction view; Bend checks shapes, amounts and linkage it is given, not chain inclusion.; Application profiles must select which envelope (origin vs latest vs other) is authoritative; BRC-160 expressly does not.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0160-R018
- Requirement: An inscription is identified by the outpoint of the output carrying it (envelopes live in outputs, not input witnesses); underscore and dot outpoint string forms both denote the same outpoint.
- Host responsibilities: Supply the transaction and its resolved source outputs from an authenticated/validated transaction view; Bend checks shapes, amounts and linkage it is given, not chain inclusion.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0160-R019
- Requirement: Mint (informative): a typical mint creates the origin and first envelope together on a 1-sat lock+envelope output, with change elsewhere; later transfers follow BRC-159 and need not repeat the envelope unless re-inscribing.
- Host responsibilities: Minters (host/wallet) must assemble 1-sat outputs with well-formed envelopes (R003-R008) and place the token sat deliberately (BRC-159 R015).
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0160-R020
- Requirement: Optional MAP metadata MAY follow the inscription on the same output after OP_RETURN, using protocol id 1PuQa7K62MiKCtssSLKy1kh56WWU7MtUR5 in the form <ord envelope> <lock> OP_RETURN <MAP id> SET ...; OP_FALSE OP_RETURN must not be used if the output must remain spendable in the usual patterns.
- Host responsibilities: Supply the transaction and its resolved source outputs from an authenticated/validated transaction view; Bend checks shapes, amounts and linkage it is given, not chain inclusion.; If MAP display metadata is needed, parse it host-side (full MAP/Bitcom encoding is expressly out of scope in the pinned text).
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0160-R021
- Requirement: MAP display keys: app MAY name the producing app, type SHOULD be 'ord', name SHOULD be present when a display name exists (case-preserving); unknown MAP keys MUST be ignored by readers that do not implement them; wallets surfacing a display name (e.g. BRC-100 customInstructions) SHOULD take it from MAP name when present.
- Host responsibilities: Wallets/apps own display-name surfacing (BRC-100 customInstructions is a host surface).
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0160-R022
- Requirement: Security considerations: an envelope proves data was in a script at an outpoint, not that the token's current outpoint descends from that origin; field 3 without the spend is not parentage proof; very large bodies affect relay/storage with application limits out of scope; showing the wrong envelope is an application concern.
- Host responsibilities: Supply the transaction and its resolved source outputs from an authenticated/validated transaction view; Bend checks shapes, amounts and linkage it is given, not chain inclusion.; Applications must not present envelope presence as current-token descent, parentage, or content selection without BRC-159 ancestry and the same-tx spend.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0161-R001
- Requirement: Legacy JSON encoding remains normative for existing BSV-21 tokens (two supply models: fixed deploy+mint and authority deploy+auth); new fungible tokens SHOULD be deployed as 1Color under BRC-162, which continues to accept 36-byte legacy ids.
- Host responsibilities: Indexers/wallets should prefer BRC-162 for new tokens and keep accepting legacy BSV-21 ids.
- Assumptions: BendBSV is a verifier/library, not an issuer or indexer; steering new issuance is outside its surface.
- Verdict: PARTIALLY_SATISFIED

## BRC-0161-R002
- Requirement: Token id MUST be the deploy outpoint in form <txid>_<vout>: 64 lowercase hex txid characters, underscore, non-negative decimal vout; the same underscore form is used everywhere (not the BRC-36 dot form) and the id is fixed for the life of the token (transfers never change it).
- Host responsibilities: H; o; s; t; s;  ; m; u; s; t;  ; n; o; t;  ; r; e; f; o; r; m; a; t;  ; i; d; s;  ; t; o;  ; d; o; t;  ; f; o; r; m;  ; o; r;  ; k; e; y;  ; b; y;  ; a; n; y; t; h; i; n; g;  ; b; u; t;  ; t; h; i; s;  ; o; u; t; p; o; i; n; t; .
- Assumptions: Canonical decimal spelling (no leading zeros except single 0) and u32 vout range are local policy recorded in planning/requirements/bsv21.md ambiguities A3/A4, not explicit BRC-161 text.
- Verdict: PARTIALLY_SATISFIED

## BRC-0161-R003
- Requirement: Any Bitcoin locking script MAY lock a token output; token fields are a prefix/carrier and do not replace the spend condition, so P2PKH, multisig, covenants and marketplace templates are all composable.
- Host responsibilities: Hosts must separately validate the locking/unlocking script when crediting spendability; a token proof alone does not prove the output is spendable by the recipient.
- Assumptions: Inscription envelope parsing itself is BRC-160's obligation (Inscriptions.envelope_check), imported here.
- Verdict: SATISFIED

## BRC-0161-R004
- Requirement: Inscription content type MUST be exactly application/bsv-20, the body MUST be a JSON object, and protocol field "p" MUST be the string bsv-20 (present on every operation).
- Host responsibilities: Supply transaction/inscription bytes faithfully; hosts must not substitute a claimed content type for the envelope bytes.
- Assumptions: BRC-160 envelope well-formedness is a dependency (signed/unsigned envelope scan in inscriptions.bend, assessed under BRC-160).
- Verdict: SATISFIED

## BRC-0161-R005
- Requirement: Unrecognized JSON keys MUST be ignored; only fields defined in BRC-161 affect validity.
- Host responsibilities: H; o; s; t; s; /; i; n; d; e; x; e; r; s;  ; u; s; i; n; g;  ; o; t; h; e; r;  ; J; S; O; N;  ; p; a; r; s; e; r; s;  ; m; u; s; t;  ; a; p; p; l; y;  ; t; h; e;  ; s; a; m; e;  ; i; g; n; o; r; e; -; u; n; k; n; o; w; n;  ; r; u; l; e;  ; t; o;  ; i; n; t; e; r; o; p; e; r; a; t; e; .
- Assumptions: JSON duplicate-key semantics are unspecified by BRC-161; Bend's last-wins is local policy.
- Verdict: SATISFIED

## BRC-0161-R006
- Requirement: The ord envelope is only the carrier: token identity, transfers, mints and burns follow UTXO balance/authority rules, NOT BRC-159 1Sat sat ordering or origin tracking; which output the 1 sat lands in is irrelevant to admission.
- Host responsibilities: Do not gate BSV-21 admission on 1Sat companion/sat-ordering checks in host indexers.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0161-R007
- Requirement: Fixed supply deploy+mint: p=bsv-20 and op=deploy+mint are required, amt is required as a decimal-string total supply with max 2^64-1, dec/sym/icon are optional, and the token id is this output's outpoint holding the entire initial supply.
- Host responsibilities: None beyond faithful inscription bytes.
- Assumptions: amt canonicality (no leading zeros) is stricter local policy (see R002).
- Verdict: SATISFIED

## BRC-0161-R009
- Requirement: mint: p/op required, id (deploy outpoint) and amt (string uint64) required; minting creates new supply (not drawn from input balances), requires at least one valid authority input of the same token, and any number of mint outputs MAY be created from one authority spend.
- Host responsibilities: Hosts must not cap mints at packet-verification time; supply policy beyond authority lineage is issuer/indexer policy.
- Assumptions: Authority holder can mint unbounded supply by design (see R023); packet proof is local lineage only.
- Verdict: SATISFIED

## BRC-0161-R010
- Requirement: auth: p/op and id required, amt MUST NOT be present; auth continues/splits/merges/transfers minting authority, carries no token value, requires a valid same-token authority input, and authority inputs contribute 0 to token balance.
- Host responsibilities: Indexers must track auth UTXO set globally; Bend proves only the supplied lineage.
- Assumptions: Global auth-end/supply facts are indexer/host duties (R020).
- Verdict: SATISFIED

## BRC-0161-R012
- Requirement: burn: p/op, id and amt (string uint64) required; burn outputs are recorded for supply accounting (mints - burns) but carry no spendable token value, and spending a burn output later has no effect on token validation.
- Host responsibilities: Indexers must record burn outputs and exclude them from spendable balances/supply.
- Assumptions: Circulating supply arithmetic is host/indexer duty.
- Verdict: PARTIALLY_SATISFIED

## BRC-0161-R013
- Requirement: Field validation matrix: amt required for deploy+mint/mint/transfer/burn and prohibited for deploy+auth/auth (decimal string uint64); id required for mint/auth/transfer/burn in txid_vout format and auto (= deploy outpoint) for deploy ops.
- Host responsibilities: Hosts must generate deploys without an id field; indexers following Bend strictness will reject id-carrying deploys.
- Assumptions: Canonical no-id-on-deploy policy is local (planning/requirements/bsv21.md record 2).
- Verdict: PARTIALLY_SATISFIED

## BRC-0161-R015
- Requirement: sym: optional deploy-only display string, NOT unique (many tokens MAY share it), empty string and omission both mean no symbol; applications MUST key tokens by deploy outpoint id, never by symbol alone.
- Host responsibilities: Wallets/indexers must key balances by token id outpoint, never by sym.
- Assumptions: Keying-by-id in applications is a host duty; Bend supplies the outpoint key.
- Verdict: SATISFIED

## BRC-0161-R016
- Requirement: icon: optional deploy-only outpoint pointer (<txid>_<vout>, or relative _N for same-transaction image outputs expanded to <deploy_txid>_N); SHOULD point to an inscription or B-protocol file; pointer only (not embedded data or URL), not required for validity, and unresolvable/non-image pointers fall back to placeholder while the token remains valid.
- Host responsibilities: Hosts must resolve icon pointers defensively and never gate token validity or balance credit on icon resolution.
- Assumptions: Resolution, _N expansion, image fetching (e.g. OrdFS) and placeholder UI are host duties.
- Verdict: PARTIALLY_SATISFIED

## BRC-0161-R017
- Requirement: Deploy output MAY be locked under a covenant/contract in the creating transaction (whole fixed supply, or minting capability in auth model, born under the contract's spend rules); sym/icon/dec are deploy-only, inherited by wallets/indexers on later operations, MUST NOT be required on later ops, and later ops need not repeat them.
- Host responsibilities: Indexers must attach deploy metadata when serving later balances; wallets must not require display fields on mint/auth/transfer/burn.
- Assumptions: Display-metadata inheritance and covenant spend-rule enforcement are host/indexer/script-layer duties.
- Verdict: PARTIALLY_SATISFIED

## BRC-0161-R018
- Requirement: Per-token-id per-transaction validation: transfer/burn admitted only when I >= O_t + O_b where I sums proven same-token VALUE inputs (prior deploy+mint/mint/transfer, not auth/burn); if O_t+O_b > I all such outputs are invalid and inputs are burned, if I > O_t+O_b the excess is implicitly burned, authority inputs never relax the check, and burn inputs contribute nothing to I.
- Host responsibilities: Indexers must admit/reject per-token outputs all-or-nothing per transaction.
- Assumptions: 'Inputs are burned' on over-transfer is the indexer accounting consequence of admitting no outputs; Bend enforces the admission half.
- Verdict: SATISFIED

## BRC-0161-R020
- Requirement: Validation is per token id within a transaction; indexers admit or reject outputs - consensus miners do not enforce BSV-21 rules - and wallets rely on overlays/indexers implementing these rules.
- Host responsibilities: Wallet/indexer hosts must implement admission or consume BRC-176 packet proofs; never credit bare indexer balances.
- Assumptions: Indexers/overlays must implement per-token admission; wallets must not assume miner enforcement.
- Verdict: PARTIALLY_SATISFIED

## BRC-0161-R021
- Requirement: Satoshi-value convention: token outputs often hold 1 satoshi by ecosystem practice, not consensus/protocol rule; validators MAY apply a 1-sat service policy but base token validity is unchanged, and conforming BRC-207 color services admit valid outputs regardless of carrier satoshi value.
- Host responsibilities: Hosts must not reject otherwise-valid token outputs solely for satoshi value != 1 at the validity layer.
- Assumptions: 1-sat policy, if a host applies one, is a service-layer choice.
- Verdict: SATISFIED

## BRC-0161-R023
- Requirement: Security considerations: indexer trust (validity not miner-enforced), symbol collision (key by outpoint), auth compromise (authority holder can mint unbounded supply until auth ended), over-transfer burn (careless tx building destroys balances), display spoofing (sym/icon unauthenticated; resolve independently).
- Host responsibilities: Authority holders must guard auth UTXOs; wallets must verify BRC-176 packets instead of trusting indexers; UIs must treat sym/icon as unauthenticated.
- Assumptions: Residual risks are allocated to issuers (protect authority UTXOs), wallets (verify packets, key by outpoint, resolve icons independently), and indexers (honest admission).
- Verdict: PARTIALLY_SATISFIED

## BRC-0162-R001
- Requirement: The name 1Color is reserved exclusively for this token standard; non-conforming tokens/encodings/implementations MUST NOT be presented as 1Color, and a conformance claim requires implementing the applicable rules (a product name or symbol is not evidence).
- Host responsibilities: Do not market incompatible tokens/encodings as 1Color; claim conformance only for the rules actually implemented and tested.
- Assumptions: Vendors may use their own product names without the 1Color name (L57-62).
- Verdict: PARTIALLY_SATISFIED

## BRC-0162-R002
- Requirement: Every token output begins <push token id|OP_0> <push amount|OP_0> OP_2DROP [<push payload> OP_DROP] <rest>; the id and amount pushes are always present and minimally encoded (empty values use OP_0), and OP_2DROP must follow the two slots.
- Host responsibilities: Hosts must run coin_check (or the packet decoder) on the full locking script; parse success alone is not token validity (see R026/R033).
- Assumptions: ScriptBin.parse_script classifies OP_2DROP (109) and small ints as documented in pkgs/script/binary.bend L14-L20.
- Verdict: SATISFIED

## BRC-0162-R003
- Requirement: On the wire the token id is canonical: OP_0 on deploys, a direct push (0x20/0x24) of exactly 32 bytes (index 0 implied) or 36 bytes (internal txid || uint32 LE vout, non-zero only), any other id push invalid, and a 36-byte id with vout 0 invalid; every later output carries the canonical id.
- Host responsibilities: Indexers/wallets claiming legacy support must accept the 36-byte form; BRC-207 color services must not use the MAY-ignore allowance.
- Assumptions: 36-byte ids occur only for BRC-161 deploys at non-zero output; indexers not supporting legacy MAY ignore them (L110), except BRC-207 color services.
- Verdict: SATISFIED

## BRC-0162-R004
- Requirement: Binary deploys MUST be output 0 of their transaction (token id <deploy txid>_0, wire 32-byte txid); a deploy prefix at any other output is not a valid deploy and creates no valid token lineage.
- Host responsibilities: Until fixed, hosts/indexers must independently reject binary deploy prefixes at output != 0 and must not credit lineages rooted there.
- Assumptions: BRC-161 JSON deploys at non-zero output remain valid legacy genesis; the gate must be encoding-aware (BinaryOneColor deploy + vout!=0), not a blanket deploy ban.
- Verdict: VIOLATED

## BRC-0162-R005
- Requirement: Indexers SHOULD treat every token id as a full outpoint (expanding a 32-byte id to vout 0); the display/API string form is <64-hex display-order txid>_<vout> with underscore separator (converting reverses the 32 txid bytes and appends _0 for a 32-byte id).
- Host responsibilities: Indexers must expand 32-byte ids to <txid>_0 when keying UTXO sets and APIs.
- Assumptions: CLI valid detail formats token id via txid_hex/dec_u32 in cli/verify_core.bend (inspected L813-822); its byte-order was not separately re-verified here.
- Verdict: PARTIALLY_SATISFIED

## BRC-0162-R006
- Requirement: The token id is fixed for the life of the token: a BRC-161 token deployed at output 0 is <txid>_0 in JSON and the 32-byte txid in binary outputs (the same token), and every later binary output carries that canonical id.
- Host responsibilities: Cross-encoding spend chains must be checked with the unified outpoint id, never by symbol or encoding-specific string.
- Assumptions: JSON and binary outputs of one token are proved through the same DecodedToken/TokenId representation in the packet path.
- Verdict: PARTIALLY_SATISFIED

## BRC-0162-R007
- Requirement: Balances live on UTXO outputs; any Bitcoin locking script may lock a token output after the prefix (P2PKH, multisig, covenants, marketplace locks), and the protocol does not constrain spend conditions beyond the prefix fields and validation rules.
- Host responsibilities: Hosts must validate the remainder spend path with the script interpreter/SPV stack; token proof alone never proves a spend is authorized.
- Assumptions: Spend-condition validity (signatures, covenant execution) is established by the script/SPV layers and host, separate from token-prefix validity.
- Verdict: PARTIALLY_SATISFIED

## BRC-0162-R008
- Requirement: Each output's role is determined only by id presence and amount: empty/>0 deploy fixed-supply, empty/0 deploy authority, present/0 authority, present/>0 value.
- Host responsibilities: None beyond using the decoded role; hosts must not re-derive roles from payload or symbol metadata.
- Assumptions: Amount zero is only reachable via OP_0 (zero-length push rejected, R009), so role-by-zero is unambiguous.
- Verdict: SATISFIED

## BRC-0162-R009
- Requirement: Amounts are minimally encoded non-negative little-endian script numbers in domain 0..2^64-1 (maximum in nine bytes: eight value bytes plus high zero sign byte); amounts above the maximum, negative values, and non-minimal encodings are invalid, and zero marks authority.
- Host responsibilities: Encoders must emit minimal script numbers (use OP_1..16 for 1..16 to avoid the ambiguity above).
- Assumptions: Minimal encoding is judged on script-number bytes plus non-minimal PUSHDATA push forms, per ScriptBin nonminimal flag.
- Verdict: SATISFIED

## BRC-0162-R010
- Requirement: The payload is optional on every output, may be any bytes, is not validated, and its presence/absence/contents never make an output invalid or affect balance/authority admission; after OP_2DROP a single push followed by OP_DROP is the payload, otherwise there is no payload.
- Host responsibilities: Base indexers must not reject outputs for payload reasons; wallet support decisions are separate (R014-R018).
- Assumptions: ScriptBin classifies OP_0/OP_1NEGATE/OP_1..16 as SmallInt (binary.bend L14-L20), matching the pinned push definition.
- Verdict: SATISFIED

## BRC-0162-R011
- Requirement: Defined payload attributes are read only from a strictly decoded DAG-CBOR map (single canonical encoding; payloads that are not valid DAG-CBOR maps carry no defined attributes, readers MUST decode strictly, and tag 42 SHOULD NOT be used unless a defined attribute requires it).
- Host responsibilities: Hosts/indexers that display or act on payload attributes must strict-decode DAG-CBOR maps themselves and treat non-maps as attribute-free.
- Assumptions: DAG-CBOR canonicality rules are as pinned by reference to the IPLD DAG-CBOR specification (L144, References L408).
- Verdict: PARTIALLY_SATISFIED

## BRC-0162-R012
- Requirement: Encoders SHOULD omit the payload when there is nothing to carry, except that when the remainder script itself begins with <push> OP_DROP an explicit empty payload OP_0 OP_DROP MUST be written so the remainder's first push is not read as the payload.
- Host responsibilities: Contract/output builders must insert OP_0 OP_DROP when the intended remainder starts with <push> OP_DROP and no payload is intended.
- Assumptions: Decoders implement the pinned payload-detection rule (R010), so the encoder rule is the only defence for push-first remainders.
- Verdict: PARTIALLY_SATISFIED

## BRC-0162-R013
- Requirement: Binary wins: when a script carries a valid binary prefix it is a 1Color output even if the remainder also parses as a BRC-161 JSON inscription; such JSON is locking-script content ignored for token purposes.
- Host responsibilities: Hosts must not credit JSON amounts/ops in the remainder of a valid binary output.
- Assumptions: JSON fallback is the BRC-176 packet decode rule, imported here only for precedence.
- Verdict: SATISFIED

## BRC-0162-R014
- Requirement: Reserved payload keys req/ext: a profile identifier is a case-sensitive ASCII URI of 1..200 bytes (scheme [a-z][a-z0-9+.-]*, colon, non-empty visible-ASCII remainder without spaces), a descriptor is exactly {version: positiveUint32, params: any DAG-CBOR value}, identifiers/versions/params MUST NOT be normalized or silently substituted, and new-profile implementers publish validation/authorization semantics.
- Host responsibilities: Wallets must parse/validate req identifiers+descriptors exactly, never fetch/execute profile identifiers as instructions, and publish semantics for profiles they define.
- Assumptions: Fail-closed unsupported is a safe subset of MUST NOT normalize/substitute, but it is not profile enforcement for known profiles.
- Verdict: PARTIALLY_SATISFIED

## BRC-0162-R015
- Requirement: The authoritative req map is the deploy payload's and is immutable: later outputs inherit it via the asset id, a repeated req MUST canonically equal the deploy map (absent = empty), later outputs cannot add/remove/change requirements, and only a required profile may give its ext entry mandatory semantics (other ext/keys are advisory).
- Host responsibilities: Wallets must fetch the deploy req map by asset id, compare any repeated req canonically, and ignore advisory ext from non-required profiles.
- Assumptions: Base indexers MAY ignore req/ext (L154-155); immutability binds wallets treating the asset as supported.
- Verdict: PARTIALLY_SATISFIED

## BRC-0162-R016
- Requirement: Profile requirements apply to value and authority outputs, all subsequent encodings, and both incoming and outgoing operations; changing script, basket, display data, or encoding does not remove them.
- Host responsibilities: Wallets must resolve requirements from the deploy asset id for every operation/encoding, not from the current output alone.
- Assumptions: BRC-207 remains the layer that must apply required-profile rules before treating an asset as supported (L155-157).
- Verdict: PARTIALLY_SATISFIED

## BRC-0162-R017
- Requirement: Extensions require a BRC-162 binary deploy: BRC-161 JSON has no req/ext carrier (legacy deploy req is empty and later binary outputs cannot add requirements), applications needing profiles must use a new BRC-162 deployment, and a binary-deployed asset retains requirements across encoding changes.
- Host responsibilities: Profile-needing issuers must deploy via BRC-162 binary; wallets must treat JSON-deployed (legacy) req as empty and reject later additions.
- Assumptions: The single recognized profile (BRC-209 resource descriptor) is representative of the carrier rule, not of general req handling.
- Verdict: PARTIALLY_SATISFIED

## BRC-0162-R018
- Requirement: Malformed extension data does not alter base indexer admission; BRC-207 enforces the deploy's requirements even when a later output's payload is opaque/invalid, rejects malformed reserved fields in a valid payload map, and understanding a profile name without enforcing version/params is not support.
- Host responsibilities: BRC-207 wallets must load deploy req even for opaque later payloads and reject malformed reserved fields in valid maps before custody/signing.
- Assumptions: Base admission and wallet support are separate results (L157); packet valid does not imply wallet may custody/sign.
- Verdict: PARTIALLY_SATISFIED

## BRC-0162-R019
- Requirement: Deploy display field sym is an optional DAG-CBOR text string on the deploy output only (later outputs inherit display data; missing/malformed fields do not invalidate the deploy), uniqueness is NOT enforced, and applications MUST key tokens by deploy outpoint id.
- Host responsibilities: UIs/indexers must key by outpoint id, may display sym as unauthenticated text, and must not reject deploys for missing/malformed sym.
- Assumptions: Display inheritance from deploy is indexer/host presentation behaviour.
- Verdict: PARTIALLY_SATISFIED

## BRC-0162-R020
- Requirement: Deploy display field icon is an optional DAG-CBOR [mediaType text, bytes] pair on the deploy output only (any other shape treated as absent; the deploy carries its own image so display needs only the deploy transaction), and an invalid icon does not affect balance/authority admission.
- Host responsibilities: Hosts displaying icons must shape-check [text,bytes], treat other shapes as absent, and never use icon as provenance.
- Assumptions: Icon bytes are display-only and unauthenticated (L400 display spoofing).
- Verdict: PARTIALLY_SATISFIED

## BRC-0162-R021
- Requirement: Deploy display field dec is an optional DAG-CBOR unsigned integer in range 0-18 (default 0) on the deploy output only; missing/malformed display fields do not invalidate the deploy.
- Host responsibilities: UIs must default dec to 0 and ignore/clamp out-of-range values for display without affecting validity.
- Assumptions: dec is display-only; token amounts are always raw integer units.
- Verdict: PARTIALLY_SATISFIED

## BRC-0162-R022
- Requirement: Fixed-supply model: deploy with empty id and amount>0 creates the entire initial supply in that one deploy output, and no authority is created (a token has one deploy outpoint).
- Host responsibilities: Indexers must reject additional deploy prefixes claiming the same token and must not infer authority from a fixed deploy.
- Assumptions: A separate authority deploy for the same token is impossible because the token id is the single deploy outpoint.
- Verdict: PARTIALLY_SATISFIED

## BRC-0162-R023
- Requirement: Authority-supply model: deploy with empty id and amount 0 is the first authority, and later spends of authority may create value outputs (mint) and/or further authority outputs.
- Host responsibilities: Authority holders must be treated as unbounded mint capability until ended (see R025 host UTXO duty).
- Assumptions: Minting/continuation economics are those of R027-R028.
- Verdict: PARTIALLY_SATISFIED

## BRC-0162-R024
- Requirement: The deploy output may be locked under a covenant or other contract in its creating transaction: in fixed supply the whole initial supply is born under the contract's spend rules, and in authority supply minting capability is born the same way.
- Host responsibilities: Contract hosts must enforce the deploy/authority spend rules in script; wallets must not assume P2PKH spendability for contract-locked deploys.
- Assumptions: Contract enforcement is Bitcoin script execution in the spending transaction, verified by script/SPV layers and hosts.
- Verdict: PARTIALLY_SATISFIED

## BRC-0162-R025
- Requirement: Authority outputs may be split, combined, transferred (re-locked), or ended (spent with no replacement authority, destroying it); minting ends only when no authority outputs for the token remain.
- Host responsibilities: Indexers must maintain the live authority UTXO set per token and only declare minting ended when it is empty.
- Assumptions: Split/combine/transfer are ordinary multi-input/multi-output transactions checked per-transaction in R027.
- Verdict: PARTIALLY_SATISFIED

## BRC-0162-R026
- Requirement: Validation is per token id within a transaction: indexers admit or reject outputs per token (all-or-nothing within the token), while consensus miners do not enforce these token rules.
- Host responsibilities: Indexers must apply per-token all-or-nothing admission per transaction and must not expect miner enforcement.
- Assumptions: A ProofReport claims only its listed subjects; other tokens/outputs in the same transactions need their own subjects/evaluation.
- Verdict: PARTIALLY_SATISFIED

## BRC-0162-R027
- Requirement: Authority outputs (id present, amount 0) are valid only when the transaction spends a valid authority of the same token; the amount-0 deploy is the first authority, and authority inputs contribute 0 to token balance.
- Host responsibilities: Hosts using balance_check must supply only proven same-token authority refs; packet/CLI callers get the DAG gate.
- Assumptions: In the DAG prover, 'valid authority' means recursively proven in the supplied anchored graph, not merely present as an input script.
- Verdict: PARTIALLY_SATISFIED

## BRC-0162-R028
- Requirement: Value outputs (id present, amount>0) are valid without input balance coverage when the transaction spends a valid authority for the same token (mint).
- Host responsibilities: Authority custody must be treated as mint capability (unbounded until ended).
- Assumptions: Authority validity is recursive DAG proof (R027), not script presence.
- Verdict: SATISFIED

## BRC-0162-R029
- Requirement: Without a valid authority spend, value outputs are admitted only when total value inputs I >= total value outputs O for the token (all-or-nothing); if O > I the value outputs are invalid and inputs are burned, and if I > O the difference is implicitly burned.
- Host responsibilities: Indexers must burn inputs of O>I transactions and the I-O remainder of implicit-burn transactions in the UTXO set.
- Assumptions: Inputs from other tokens and authority inputs contribute 0 to I (L294, L299).
- Verdict: SATISFIED

## BRC-0162-R030
- Requirement: Validators MUST sum amounts exactly in a sufficiently wide integer domain, while the uint64 limit applies per output (not to total supply or aggregates); no resulting output may exceed the per-output limit by splitting/combining.
- Host responsibilities: None beyond using Sum128 paths; hosts must not sum amounts in floating point or unary Nat.
- Assumptions: Transaction input/output counts are bounded by Bitcoin transaction size limits.
- Verdict: SATISFIED

## BRC-0162-R031
- Requirement: Circulating supply is the sum of admitted unspent value UTXOs for the token.
- Host responsibilities: Indexers must maintain per-token admitted UTXO sets, sum unspent value amounts in a wide domain, and exclude spent/burned outputs.
- Assumptions: The host indexer maintains admitted/unspent state correctly, including burns (R029) and double-spend/chain rules.
- Verdict: INDETERMINATE

## BRC-0162-R032
- Requirement: Token outputs holding 1 satoshi is ecosystem convention, not a protocol rule: validators MAY apply a 1-sat service policy without changing base validity, and conforming BRC-207 color services admit valid outputs regardless of carrier satoshi value.
- Host responsibilities: Services may filter by carrier satoshis as policy but must not report such filtering as base token invalidity.
- Assumptions: BRC-163 basket 1-sat eligibility is a separate application profile, not BRC-162 base validity.
- Verdict: SATISFIED

## BRC-0162-R033
- Requirement: Packet-profile proof envelopes (BRC-176 relationship): Subject BEEF (0x5709beef + 32-byte txid), Outpoint BEEF (0x16a7beef + 32-byte txid + 4-byte LE vout), and Bare BEEF V1/V2 are accepted for 1Color validity proofs, while Atomic BEEF (0x01010101) is rejected for this packet profile.
- Host responsibilities: Callers must set require_trusted_spv and supply a trusted ChainView for proof-grade acceptance; disclose ProofReport graph status to users.
- Assumptions: Atomic BEEF remains fully supported by other profiles (generic BEEF paths); rejection here is packet-profile-specific.
- Verdict: PARTIALLY_SATISFIED

## BRC-0162-R034
- Requirement: Indexer/display/basket metadata alone is never token provenance: bare indexer validity/balance claims must not be accepted as proof (validity is indexer-enforced, not miner-enforced), sym/icon are unauthenticated claims, and BRC-163 basket metadata is a separate layer on top of an already-proven subject.
- Host responsibilities: Never credit balances/validity from indexer claims, symbols, icons, or basket metadata without a checked packet proof; keep BRC-163 checks layered above proven subjects.
- Assumptions: Hosts may display indexer metadata, but must label it unproven unless a packet proof (R033) backs it.
- Verdict: SATISFIED

## BRC-0164-R001
- Requirement: Tag form: 'id:<key>' with prefix exactly 'id:' (lowercase ASCII) and a non-empty <key> string chosen by the writer that stamps the tag; tags beginning 'id:' are used for this output list-key role.
- Host responsibilities: Writers adopting the profile must stamp exact lowercase 'id:' with a non-empty key.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0164-R002
- Requirement: Writer alphabet: because reference clients commonly trim and lowercase tags before store and match, writers SHOULD use a case-insensitive alphabet for <key> (e.g. lowercase hex or decimal digits).
- Host responsibilities: Adopting writers should stamp lowercase-hex/decimal keys and must not put case-sensitive secrets in <key>.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0164-R005
- Requirement: Key encoding is defined by the writer (e.g. decimal storage primary key, UUID); only that writer must round-trip it.
- Host responsibilities: The stamping writer alone must round-trip its key encoding; generic Bend/wallet layers must not normalize stored tags (they do not).
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0164-R006
- Requirement: Uniqueness: <key> SHOULD be unique among the wallet's held outputs (or a documented narrower scope such as per basket).
- Host responsibilities: Adopting writers must ensure per-wallet (or documented per-basket) key uniqueness; generic storage is not required to enforce it.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0164-R007
- Requirement: Stability: for a given held row, 'id:' SHOULD remain stable for the life of that row (including unproven/unmined outputs if they are listable).
- Host responsibilities: Storage/writers must keep a row's id tag unchanged for the row's life, including while unproven/unmined.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0164-R009
- Requirement: Adopters SHOULD: stamp 'id:<key>' when the row is created/first taken into custody; query with the full 'id:<key>' tag via ordinary tags/tagQueryMode; treat 'id:' as their own list-key vocabulary (not token/origin/on-chain identity).
- Host responsibilities: Adopting tools/wallets must stamp id:<key> at row creation/first custody and use CI-safe keys (R002/R006).
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0164-R011
- Requirement: Related BRC-165 spend labels: BRC-165 uses the bare <key> in createAction labels 'p 1sat input id <key>'; the holding wallet resolves that key by querying tag 'id:<key>' under basket '1sat'; this BRC defines only the list-key vocabulary those labels reference.
- Host responsibilities: BRC-165/profile wallets must parse their spend labels and resolve bare keys via basket-scoped id-tag queries.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0164-R013
- Requirement: Security considerations: knowing 'id:<key>' is not authentication; the tag is only as trustworthy as the storage that stamped it (counterparty remittance is no substitute for the holder's own stamp); assume tags are lowercased in storage (no case-sensitive secrets in keys); the short prefix is not reserved exclusively beyond the list-key meaning for adopters.
- Host responsibilities: Holding wallets/tools must stamp their own id tags (not trust counterparty stamps) and must keep listOutputs permission-gated.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0165-R001
- Requirement: Scheme identification: scheme id is '1sat' (no spaces, Category 1 Asset Permission Scheme per BRC-99/BRC-123); wallet probe protocol is [0, 'p 1sat probe'], view basket form is 'p 1sat <scope>', spend label form is 'p 1sat input id <key>'.
- Host responsibilities: Register scheme '1sat' in the basket namespace (and, for probing, the protocol namespace) or reject per R004.
- Assumptions: Category/registry facts come from BRC-99/BRC-123; this BRC fixes only the '1sat' id and its three forms.
- Verdict: PARTIALLY_SATISFIED

## BRC-0165-R002
- Requirement: View basket name format is 'p 1sat <scope>' with a required fixed axis token (no values in the name), using only [a-z0-9 ] characters per BRC-100.
- Host responsibilities: Normalize (trim/lowercase) before prefix routing; validate charset/scope at the name level before any grant check.
- Assumptions: BRC-46 trim/lowercase precedes the 'p 1sat ' prefix test (line 78), so ' P 1SAT ALL ' should route after normalization.
- Verdict: PARTIALLY_SATISFIED

## BRC-0165-R003
- Requirement: Storage vs permissions: conforming wallets MUST file collectables in storage basket '1sat' (BRC-147); 'p 1sat <scope>' permission baskets are routing names only - held tips remain in '1sat', never in the p-basket.
- Host responsibilities: File tips only under '1sat'; treat p-baskets purely as routing names and rewrite storage queries to '1sat' (R013).
- Assumptions: '1sat' storage naming follows BRC-147 including its unresolved BRC-100 length conflict.
- Verdict: PARTIALLY_SATISFIED

## BRC-0165-R004
- Requirement: Wallets that do not implement scheme '1sat' MUST reject operations under its identifiers (probe protocol, p-baskets, input labels) per BRC-99/BRC-98.
- Host responsibilities: Reject unregistered '1sat' identifiers with the BRC-99/98 unsupported-scheme signal, and accept+route when registered (not merely reject-all).
- Assumptions: Registry supplied to permissions/decide_perm is the wallet's installed-module list.
- Verdict: PARTIALLY_SATISFIED

## BRC-0165-R005
- Requirement: Module detection (application side): applications MAY probe availability via BRC-100 getPublicKey {protocolID:[0,'p 1sat probe'], keyID:'1sat-module-probe', counterparty:'self', seekPermission:false}.
- Host responsibilities: App hosts may probe exactly as shown; wallet hosts must answer per R006 without treating the probe as a key-use grant.
- Assumptions: Probing is optional app behaviour; wallets must not require it before ordinary operations.
- Verdict: INDETERMINATE

## BRC-0165-R006
- Requirement: Conforming module SHOULD pass the routed probe getPublicKey through (return a public key, no user prompt); keyID '1sat-module-probe' and seekPermission:false are RECOMMENDED for probers; apps SHOULD enable module labels/baskets only when P-module routing is expected.
- Host responsibilities: Route [0,'p 1sat probe'] to the 1sat module and return a public key silently when supported; reject as unsupported-scheme when not.
- Assumptions: Probe success means 'scheme registered', nothing more (R007).
- Verdict: INDETERMINATE

## BRC-0165-R007
- Requirement: The probe does not grant view or spend rights and does not change BRC-111 label rules; spend labels under the scheme still follow the p <scheme> <payload> form.
- Host responsibilities: Never translate probe success into view/spend grants; keep BRC-111 label routing independent of detection.
- Assumptions: getPublicKey success for the probe keyID is detection evidence only, per line 70.
- Verdict: PARTIALLY_SATISFIED

## BRC-0165-R008
- Requirement: Closed scope vocabulary after 'p 1sat': all (entire 1sat), collection (collection: tags), app (app: tags), creator (creator: tags), id (id: tags, BRC-164); the scope names the permission axis only.
- Host responsibilities: Map basket names to exactly these five scopes; fail closed on any sixth token.
- Assumptions: Future axes require revising this table (line 104), not silent acceptance.
- Verdict: PARTIALLY_SATISFIED

## BRC-0165-R009
- Requirement: Bare 'p 1sat' MUST be rejected (full inventory is 'p 1sat all' only); scope is exactly one token - extra basket-name tokens MUST be rejected; unknown scope tokens MUST be rejected with a clear error (fail closed).
- Host responsibilities: Reject bare/extra/unknown scope names before grant checks or storage access, with a distinct unsupported-scope error.
- Assumptions: Fail-closed means no storage query runs for rejected names.
- Verdict: PARTIALLY_SATISFIED

## BRC-0165-R010
- Requirement: For collection/app/creator/id scopes the request MUST include at least one tag with the matching prefix (collection:/app:/creator:/id: carrying the filter value); for scope all no axis tag is required and caller tags are optional filters only.
- Host responsibilities: Require the matching-prefix tag(s), derive grant values from the tag suffixes, and treat all-scope tags as optional narrowing filters.
- Assumptions: Tag values ride in tags only; the request's axis values for grant-checking must be derived from those tags.
- Verdict: PARTIALLY_SATISFIED

## BRC-0165-R011
- Requirement: Matching tags follow BRC-147/BRC-164: exact tag equality after normal wallet tag normalization (id: handling per BRC-164).
- Host responsibilities: Normalize tags consistently at write/query time so exact equality is well-defined across wallets.
- Assumptions: Exactness includes no prefix/wildcard matching for collection:/app:/creator: values (cf. BRC-147 type: rule).
- Verdict: PARTIALLY_SATISFIED

## BRC-0165-R012
- Requirement: Scope id is a targeted lookup, not full-inventory access: it MUST NOT require grant all; wallets MUST allow 'p 1sat id' + id:<key> without a prior collection/app/creator/all grant (auto-allow or equivalent one-shot/id-scoped grant), limited to the requested id value(s).
- Host responsibilities: Serve id lookups without demanding broader grants; either auto-allow narrowly or mint an id-scoped one-shot approval.
- Assumptions: Knowing id:<key> is the lookup capability (line 164); results must still be limited to requested id values.
- Verdict: PARTIALLY_SATISFIED

## BRC-0165-R013
- Requirement: listOutputs normalization for 'p 1sat <scope>': parse scope (reject bare/unknown/value-embedding names), require matching axis tag for non-all, require a view grant/prompt covering scope+values, rewrite storage basket to '1sat', enforce granted axis values as a mandatory filter (tagQueryMode any MUST NOT drop them), narrow further with extra tags, and return only satisfying outputs.
- Host responsibilities: Implement the routed listOutputs pipeline: normalize name, check grant, query '1sat' with mandatory axis filter, return only grant-satisfying rows.
- Assumptions: Steps 4-6 may be implemented by rewrite, post-filter, or equivalent (line 142).
- Verdict: PARTIALLY_SATISFIED

## BRC-0165-R014
- Requirement: View denial SHOULD use a distinct error so apps can distinguish 'user denied item view' from generic basket denial.
- Host responsibilities: Map scheme denials (especially user-denied view) to a distinct, documented error code/message.
- Assumptions: Distinctness is needed at the BRC-100 error surface apps observe.
- Verdict: PARTIALLY_SATISFIED

## BRC-0165-R015
- Requirement: Item view is not covered by ordinary payment/auto-pay grants: payment separation MUST hold for view under 'p 1sat ...' (and spends, R019).
- Host responsibilities: Never accept payment/auto-pay grants as view approval for p 1sat scopes; keep item approvals in the scheme's own store.
- Assumptions: Payment/auto-pay grants are the BRC-116 wallet grant kinds distinct from ApprovalEvent.
- Verdict: PARTIALLY_SATISFIED

## BRC-0165-R016
- Requirement: View grant coverage and persistence: 'p 1sat all' needs a standing full-inventory grant (or prompt creating one); collection/app/creator need a grant covering the requested values (grant all covers these); approved requests SHOULD persist scope+value grants; later covered requests MAY skip re-prompting.
- Host responsibilities: Persist scope+value grants (or upgrade-to-all), implement all-covers-narrower coverage, and prompt only on uncovered requests.
- Assumptions: A supplied matching event can represent a stored grant if the host minted it from one.
- Verdict: INDETERMINATE

## BRC-0165-R017
- Requirement: Scope ceiling: the scope's required axis tags are mandatory on the result set, extra tags only narrow further, and tagQueryMode 'any' MUST NOT drop the required tags; extra caller tags MUST NOT widen past granted axis values.
- Host responsibilities: Conjoin granted axis tags outside the caller's tagQueryMode; only narrow further with extra tags.
- Assumptions: Effective query = granted axis values AND caller tags under the caller's mode.
- Verdict: PARTIALLY_SATISFIED

## BRC-0165-R018
- Requirement: Spend label form: held row carries a wallet-stamped id:<key> tag (BRC-164); label is 'p 1sat input id <key>' where <key> is the bare list key (nonempty, no spaces, no 'id:' prefix); storage basket '1sat' is implied; multiple labels MAY appear; rows without an id: tag cannot use this form.
- Host responsibilities: Validate key form (nonempty, space-free, no id: prefix), resolve to the stamped held row in '1sat', and reject id-less rows for this form.
- Assumptions: <key> equality with the held row's id: list key is exact after BRC-164 normalization.
- Verdict: PARTIALLY_SATISFIED

## BRC-0165-R019
- Requirement: Spend module behavior: on 'p 1sat input id <key>' labels the wallet MUST route to the 1sat module, resolve each key to a held '1sat' output via id:<key>, obtain per-action user approval before spending (payment/auto-pay MUST NOT satisfy; no standing send grant), authorize only the approved spend set, and never expand it at later signing without new approval.
- Host responsibilities: Route labeled spends to the module, resolve keys in '1sat', prompt per action, freeze the approved set, and re-approve any expansion at signing.
- Assumptions: Approved spend set = the resolved held rows named by the labels in that one createAction.
- Verdict: PARTIALLY_SATISFIED

## BRC-0165-R020
- Requirement: Outpoint spend without labels: apps MAY spend by outpoint without a 'p 1sat input' label (outside this scheme via labels), but wallets SHOULD still refuse to spend storage '1sat' outputs under ordinary payment grants (BRC-147 payment separation).
- Host responsibilities: Exclude storage-'1sat' outputs from payment-grant funding; require the labeled per-action path (R019) for item spends.
- Assumptions: 'Under ordinary payment grants' means the generic BRC-116 payment approval path.
- Verdict: INDETERMINATE

## BRC-0165-R021
- Requirement: Plain-basket and out-of-scope boundaries: apps MAY list plain '1sat' as ordinary BRC-46/116 access (not this scheme unless routed by local policy); receive/internalize into '1sat' stays ordinary BRC-147 insertion; other 'p 1sat input <outpoint>' payloads, origin/consensus rules, envelopes, BSV-21, marketplace locks and fine-grained receive grants are out of scope.
- Host responsibilities: Keep plain-'1sat' access under ordinary basket permissions unless deliberately routing it through the module with full scheme duties.
- Assumptions: Local-policy routing of plain '1sat' through the module (line 128) would inherit R013/R015 duties.
- Verdict: PARTIALLY_SATISFIED

## BRC-0169-R001
- Requirement: Terminology (§1) and §2.5: ecosystem is a domain-controlled environment; handle unique only within its ecosystem; subhandle, alias, messagebox, envelope, principal/delegate and value-moving action have the defined meanings; organisations, machines and agents use the identical grammar with no resolution distinction.
- Host responsibilities: Ecosystem host registers handles and attests bindings within its domain (§1, §4, §5.1).
- Assumptions: Terms are used as in §1 throughout the remaining requirements.
- Verdict: PARTIALLY_SATISFIED

## BRC-0169-R002
- Requirement: §2.1 ABNF grammar over normalized input: recipient='@' handle ['+' tag] ['@' ecosystem]; handle 1-64 and tag 1-32 with alnum edges and only internal . _ - punctuation; alias 1-32 of alnum/hyphen with alnum edges; ecosystem containing a dot MUST be a lowercase RFC 1123 FQDN and dotless MUST be an alias (never a hostname); fully-qualified form always valid.
- Host responsibilities: Host/client must normalize case and tokenize input before calling the validator (R003, R020).
- Assumptions: Caller supplies an already-lowercased token (§5.7 rule 1); see R003 for normalization duties.
- Verdict: PARTIALLY_SATISFIED

## BRC-0169-R003
- Requirement: §2.1 rules 2-3 and 7-9 input handling: handles/tags/aliases/domains are case-insensitive and clients MUST normalize to lowercase before resolution/comparison/display; handles are ASCII-only; paymail-style 'handle@domain.tld' SHOULD be accepted wherever a recipient is expected and MUST be normalized internally to '@handle@domain.tld'; a two-@ recipient MUST be found by scanning back to whitespace/start (not nearest @); a leading-@ token MUST be parsed by this grammar before any paymail reading.
- Host responsibilities: Tokenizer must implement whitespace scan-back and leading-@ precedence; client must lowercase and convert paymail input before resolution.
- Assumptions: Normalization happens exactly once, before brc169_handle_decision.
- Verdict: PARTIALLY_SATISFIED

## BRC-0169-R004
- Requirement: §2.1 rule 4, §2.2 and §5 authority: handles are unique within their ecosystem and the ecosystem host MUST NOT assign the same handle to two identities simultaneously; a bare '@handle' MUST be interpreted as local to the sender's own ecosystem (suffix required only cross-ecosystem); the domain named in the handle is the sole resolution authority for it.
- Host responsibilities: Host must enforce one-identity-per-handle-at-a-time; client must default bare handles to its own ecosystem.
- Assumptions: Ecosystem host is trusted within its namespace (Security Considerations, R031).
- Verdict: INDETERMINATE

## BRC-0169-R005
- Requirement: §2.3 rule 1 confusability skeleton: clients MUST compute the skeleton by lowercasing, removing all '.'/'_'/'-' punctuation, and folding {0,o}, {1,l,i}, {5,s}, {2,z}, {8,b}, {rn,m} and {vv,w} to a single representative; the fold sets are normative.
- Host responsibilities: Clients must use the skeleton for the R006 warnings; cross-implementation representative choice must be agreed if skeletons are exchanged.
- Assumptions: Representative spelling o/l/s/z/b/m/w is shared by any two Bend clients comparing skeletons.
- Verdict: PARTIALLY_SATISFIED

## BRC-0169-R006
- Requirement: §2.3 rules 2-3 and §2.4 display rules: before a value-moving action to a handle not in the address book clients SHOULD warn on skeleton collision and MUST make the difference visible and MUST NOT silently substitute a similar handle; clients MUST show the ecosystem segment in mixed lists and in any trust-decision surface (identity card, payment confirmation, delegation certificate), MUST display the FQDN for unverified aliases, MUST NOT show a handle as verified unless its certificate was checked per §4, MUST NOT rewrite the user's form in rendering, MUST show both numeric and chosen-name forms where both exist, and MUST label host-supplied display/contact attributes unattested (avatar SHOULD be shown; registration age SHOULD be displayed where published).
- Host responsibilities: Client UI must implement collision warnings, verified/labelling rules and non-rewriting render paths.
- Assumptions: A future client/UI layer owns rendering; Bend supplies skeleton (R005) and verification results (R009).
- Verdict: INDETERMINATE

## BRC-0169-R007
- Requirement: §3-3.1 subhandles: any owner MAY issue '@handle+tag@ecosystem' without registration; resolvers and messageboxes MUST strip '+tag' before handle lookup so a subhandle resolves to exactly the same identity key, certificate and messagebox as the base handle; clients MUST NOT treat two subhandles of one handle as distinct identities; the tag MUST be preserved verbatim end-to-end in envelope metadata of every message/payment to a subhandle.
- Host responsibilities: Resolver must strip tag pre-lookup; sender/messagebox/recipient must preserve tag verbatim in envelope recipient.tag.
- Assumptions: Caller/resolver strips the tag before query (§5.2 handle parameter) and reattaches it verbatim to envelope metadata.
- Verdict: PARTIALLY_SATISFIED

## BRC-0169-R008
- Requirement: §3.2-3.3 recipient tag behaviour and limits: recipient clients SHOULD offer per-tag labelling, filtering/routing, separate activity views, separate accounting (tag as label/basket) and MAY configure §8 policies per tag (leak detection via unique tags); users relying on tags for reachability MUST configure the bare handle at least as restrictively as the most restrictive tag (stripping), and recipients MUST NOT treat a tag as evidence of how the sender obtained the address nor SHOULD grant it more privilege than the sender identity key alone earns (forgery).
- Host responsibilities: Recipient client must offer/report tag features and enforce bare-handle >= most-restrictive-tag policy; messagebox must not privilege tags beyond sender key verification.
- Assumptions: Recipient wallet/messagebox implement tag features; Bend would only supply tag parsing (R007) and policy inputs (R026).
- Verdict: INDETERMINATE

## BRC-0169-R009
- Requirement: §4.1 handle certificate and verification: the host attests handle->identityKey with a BRC-52 certificate (type §4.5, subject=user key, certifier MUST equal manifest metanet.trust.publicKey, fields.handle/domain normalized without tag/domain, revocationOutpoint controlled by certifier); a verifier MUST check (1) signature valid, (2) certifier equals manifest key at fields.domain, (3) fields handle/domain match the resolved handle after normalization, (4) subject equals the endpoint identityKey, (5) revocationOutpoint unspent per §4.2, treating any failure as resolution failure.
- Host responsibilities: Host must fetch manifest/resolution over HTTPS, supply certifier key from fields.domain manifest, and obtain revocation status (R010); wallet must not expose root-key signing.
- Assumptions: Caller retrieves manifest and certificate bytes honestly; field decryption (BRC-52 keyring) is supplied decoded.
- Verdict: PARTIALLY_SATISFIED

## BRC-0169-R010
- Requirement: §4.2 revocation-status verification: verifier MUST obtain status from an overlay/UTXO index/self-maintained index (SPV cannot prove non-spend), MUST make the source configurable and SHOULD consult more than one for value-moving actions, MUST record check time with any cached result, MUST recheck before value-moving actions with a result at most 60s old by default (configurable, never older than the cached resolution ttl), MAY rely on ttl-cached results otherwise, and MUST NOT treat a certificate as valid for value-moving actions if no source is reachable.
- Host responsibilities: Client must query configurable index source(s), record check time, enforce 60s/ttl freshness before value-moving actions, and refuse/fail-closed when unreachable.
- Assumptions: A spend-index source exists and is trusted per §4.2's stated limitation; Bend cannot prove non-spend itself.
- Verdict: INDETERMINATE

## BRC-0169-R011
- Requirement: §4.3 release/reassignment/forwarding: host MUST spend the old revocationOutpoint before/atomically with issuing a new binding; a departing user MAY publish a forwarding record signed by the departing subject's BRC-42/43-derived key ('forward', anyone) over SHA-256 of LF-terminated from/toIdentityKey/toHandle/created (never by the host); host SHOULD include it with 410+revoked; client MUST verify against the previous binding's derived key and MUST ignore unverifiable records, MUST NOT auto-follow for value-moving actions (explicit confirmation required), and MUST NOT follow more than once per resolution (chains need repeated confirmed steps).
- Host responsibilities: Host must spend revocation outpoint atomically with reissue and SHOULD relay valid forwarding records; client must verify, ignore unverifiable, confirm before value-moving follow, one hop per resolution.
- Assumptions: Client holds or can obtain the prior certificate to derive the verification key (spec §4.3 rule 2).
- Verdict: INDETERMINATE

## BRC-0169-R012
- Requirement: §4.4 key-change detection: on each fresh resolution the client MUST compare the returned identityKey with the stored one for that handle; on difference it MUST NOT silently update the entry, MUST mark the contact changed and MUST warn before any value-moving action to that handle, distinguishing key change from first-time resolution. Skipping this makes an implementation non-conforming (Security Considerations).
- Host responsibilities: Client must persist last-verified identityKey per handle, compare on fresh resolution, and gate value-moving actions on user warning.
- Assumptions: Client maintains an address book with last-verified keys (§10, R030).
- Verdict: INDETERMINATE

## BRC-0169-R013
- Requirement: §4.5 certificate type identifiers: type = base64(SHA-256(ASCII derivation string)) with normative values handle=XgCFdUfxEcI+3xtDjsIuSAjMl5EwzCUjsQc45ds1lC8= ('metanet-handles handle certificate v1'), delegation=30kchAJIGfLxzCNloCJNLI3AtkgA8UbkxlXU2Cj4PpA=, primary=myjPvkwiyYPEpN5LrLLePQFYA7R6ES8TqTFGOAYg/V0=; implementations MUST use them and MUST NOT substitute local constants; a future field-semantics change MUST mint a new type via a changed derivation string.
- Host responsibilities: Wallet/verifier implementations must embed the three derived constants and reject substituted types.
- Assumptions: A composed verifier (R009) would pin type before signature verification.
- Verdict: INDETERMINATE

## BRC-0169-R014
- Requirement: §4.6 certificate custody: a client that claims/receives a handle certificate MUST store it via BRC-100 acquireCertificate (listCertificates returns it, proveCertificate reveals fields); MUST NOT store a derived unsigned summary in place of the certificate; holder MUST relinquishCertificate on release/reassignment; wallet MUST NOT expose handle info via a vendor-specific method instead of the certificate surface nor restrict that surface by origin allowlist (dev restrictions SHOULD be user-visible/changeable).
- Host responsibilities: Wallet must store the signed certificate itself, expose it without vendor/origin gating beyond BRC-116, and relinquish on release/reassignment.
- Assumptions: BRC-100 certificate surface and BRC-116 permissions are implemented by the wallet (separate BRC audits).
- Verdict: INDETERMINATE

## BRC-0169-R015
- Requirement: §5.1 trust anchor and manifest: ecosystem host MUST publish metanet.trust per BRC-68 at /manifest.json (its publicKey is the §4.1 certifier key) and MUST publish a metanet.handles object (version MUST be '1.0' for this document; resolve/messagebox SHOULD be absolute HTTPS URLs with well-known fallbacks only as specified; search/reverse/aliases/commands MAY); a domain with trust but no handles object MUST be treated as unresolvable with no well-known probing; clients MUST reject unsupported major versions and MUST ignore unknown fields without failing on implemented minors.
- Host responsibilities: Ecosystem host must publish trust+handles objects at its domain; client must fetch manifest, reject unsupported majors, ignore unknown fields, and never probe well-known paths for absent handles objects.
- Assumptions: Host adapter fetches /manifest.json over HTTPS and supplies trust fields as strings; BRC-68 rules apply to the trust object.
- Verdict: PARTIALLY_SATISFIED

## BRC-0169-R016
- Requirement: §5.2 resolution endpoint (200): GET resolve?handle=<normalized, tag-stripped> MUST return metanetHandles='1.0', normalized handle/domain echo, 66-char compressed identityKey hex, the BRC-52 certificate whose subject MUST equal identityKey, HTTPS messagebox URL, ttl seconds, revoked=false (forwarding MAY only with 410); responses SHOULD be served over BRC-104 and endpoints MUST also accept unauthenticated requests.
- Host responsibilities: Ecosystem host must serve the endpoint (authenticated SHOULD, unauthenticated MUST) and echo normalized values; client must strip tag and normalize before querying.
- Assumptions: Host adapter parses JSON into the seven string fields; certificate equality is checked via R009 by the caller.
- Verdict: PARTIALLY_SATISFIED

## BRC-0169-R017
- Requirement: §5.3 errors and §5.4 caching: endpoints MUST signal failure by HTTP status (400 malformed-handle, 404 handle-not-found, 410 handle-revoked, 429 rate-limited, 503 unavailable) with the specified error body, never 200-with-error/stale/partial; message MUST NOT be machine-relied-upon; unknown codes MUST be treated as unavailable; on 404/410 clients MUST treat as unresolvable and invalidate cache, on 429/503 MAY render cache but MUST NOT value-move on expired revocation; ttl is binding upward (MUST NOT cache longer; 0 = MUST NOT cache; hosts SHOULD set <=86400).
- Host responsibilities: Endpoint must emit status+body correctly; client must implement cache invalidation/freshness and 429/Retry-After handling.
- Assumptions: HTTP status/code arrive as (status: U32, code: String) from the host adapter.
- Verdict: PARTIALLY_SATISFIED

## BRC-0169-R018
- Requirement: §5.5 alias advertisement: ecosystem MAY publish a BRC-48 PushDrop token (fields in order: 'ecosystem-alias','1',alias,domain,certifier 33 bytes, DER sig by certifier over SHA-256 of concatenated raw fields 1-5) to tm_ecosystemalias/ls_ecosystemalias; valid iff signature verifies, certifier equals current manifest key at the domain, and token unspent (spending withdraws); client MUST NOT accept an alias unless the domain also lists it in metanet.handles.aliases; conflicts MUST be surfaced, SHOULD prefer earliest confirmed (block, tx index, output index), MUST allow user pin to override, and ambiguous unpinned aliases MUST fall back to displaying/using the FQDN; clients SHOULD pin on first use.
- Host responsibilities: Overlay hosts serve advertisements; client must verify signature+manifest+unspent, surface conflicts, honour pins, and fall back to FQDN when ambiguous.
- Assumptions: Overlay services tm_ecosystemalias/ls_ecosystemalias exist and are reachable via host configuration.
- Verdict: INDETERMINATE

## BRC-0169-R019
- Requirement: §5.6 search endpoint: OPTIONAL — a host offering search MUST advertise it in metanet.handles.search and clients MUST NOT probe otherwise; limit is a hint the host MUST cap at 100; search results are hints not attestations — clients MUST resolve+verify any selected result per §5.7 before verified display, address-book addition or value-moving action, MUST NOT present displayName/avatarURL as verified (SHOULD apply §2.3), hosts MAY require BRC-104/rate-limit/monetize (clients MUST handle 429/503 per §5.3); cross-ecosystem search is client-side merging with no federated protocol; clients MUST NOT broadcast keystrokes to foreign domains and SHOULD debounce/require explicit action and disclose queried domains.
- Host responsibilities: Host must advertise search, cap limit<=100, and serve results without implying attestation; client must verify selections, protect query privacy, and handle 429/503.
- Assumptions: Host adapter performs HTTP search queries; Bend validators R002/R005/R009 would gate selected results.
- Verdict: INDETERMINATE

## BRC-0169-R020
- Requirement: §5.7 client resolution algorithm: a conforming client MUST (1) normalize (lowercase, paymail conversion, strip+retain tag, same-ecosystem default) and reject §2.1 failures, (2) resolve ecosystem to a domain (dot rule, §5.5 aliases), (3) fetch /manifest.json for metanet.trust.publicKey + metanet.handles rejecting unsupported majors, (4) query the resolution endpoint handling §5.3 errors, (5) verify the certificate per §4.1 including §4.2 revocation at the pending action's freshness, (6) apply §4.4 key-change check, and only then (7) treat identityKey/messagebox as the handle's.
- Host responsibilities: Client must execute the seven steps in order and must not use identityKey/messagebox before step 7.
- Assumptions: Host adapter performs network/JSON/clock/index duties between Bend validator calls.
- Verdict: PARTIALLY_SATISFIED

## BRC-0169-R021
- Requirement: §5.8 connected user's own handle: given a proven identity key (challenge verified per BRC-103 or equivalent), a client MUST attempt in order (1) wallet listCertificates for the §4.5 handle type verified per §4.1 with subject==proven key, (2) identity-overlay discoverByIdentityKey verified per §4.1, (3) user-supplied handle forward-resolved per §5.7 accepted only on exact identityKey match; MUST NOT fall back while an earlier path yielded a verified binding (MAY continue for further bindings), MUST NOT accept a user handle without the path-3 comparison, MUST NOT present unverified handles as verified, MUST repeat §4.4 key-change every session, and SHOULD reuse cached manifest/revocation within §5.4/§4.2 bounds.
- Host responsibilities: App/wallet must implement ordered paths, exact-match comparison, verified-only presentation, and per-session key-change rechecks; network fetches for manifest/revocation are host duties.
- Assumptions: Wallet retains handle certificates (§4.6/R014) and the session challenge is proven before any path runs.
- Verdict: INDETERMINATE

## BRC-0169-R022
- Requirement: §5.9 primary designation: a self-issued BRC-52 certificate (type §4.5, subject==certifier==holder key, fields handle/domain with tag stripped) expresses display preference only — it MUST NOT contribute to any verified indication; clients MUST ignore designations naming bindings not verified via §5.8; where a valid designation names a verified binding clients MAY present it alone; where none exists clients MUST NOT silently select one (SHOULD present the set for user choice); apps MUST NOT write designations and wallets MUST NOT derive them from app behaviour.
- Host responsibilities: Wallet lets the user set designation; client must intersect designation with §5.8-verified bindings and never treat preference as attestation or silently pick.
- Assumptions: Holder's wallet stores handle + designation certificates (§4.6 substrate).
- Verdict: INDETERMINATE

## BRC-0169-R023
- Requirement: §5.10 reverse resolution and discoverability: OPTIONAL endpoint MUST be advertised in metanet.handles.reverse (no probing otherwise); every result MUST carry its certificate and clients MUST verify each per §4.1 before relying; hosts MUST return only self-issued bindings, MAY authenticate/rate-limit/monetize (clients MUST handle 429/503), MUST NOT use reverse for the connected user's own handle when §5.8 paths 1-2 can answer, identityKey MUST be normalized 66-char (hosts MUST error malformed keys in §5.3 shape); hosts MUST treat bindings as discoverable unless the holder's signed directive (BRC-42/43 'discover' key over LF-joined handle/domain/discoverable/created) says otherwise, MUST honour the most recent valid directive and MUST omit discoverable:false bindings without indicating withholding; wallets SHOULD expose the setting and sign directives — hosts MUST NOT set discoverability for holders or condition registration on it.
- Host responsibilities: Host must verify result certs are its own, honour signed discoverability directives silently, and reject malformed keys; wallet must expose/sign the setting; client must verify certs and prefer §5.8 paths 1-2 for own handle.
- Assumptions: Host advertises reverse endpoint in its manifest (R015); holder wallet can sign directives.
- Verdict: INDETERMINATE

## BRC-0169-R024
- Requirement: §6 payments: a payment to a handle MUST resolve per §5.7, construct a BRC-29 payment deriving the recipient locking key per BRC-42/43 with fresh derivationPrefix/Suffix, serialize Atomic BEEF (BRC-95), deliver inside a §7 envelope to the resolved messagebox for recipient internalizeAction, and the sender MUST NOT broadcast; amounts MUST support integer satoshis and fiat conversion at send time via a configurable oracle (MUST NOT depend on one provider; rate >600s old MUST NOT be used, SHOULD prefer <60s, refresh-or-error; signed rates SHOULD have signature+oracle key recorded); the envelope metadata MUST record fiat-as-typed/currency/rate/rate-time/oracle-id/satoshis (unsigned rates MUST be labelled sender assertion, never presented as third-party-verifiable evidence) and clients MUST display satoshis alongside fiat before confirmation.
- Host responsibilities: Client must resolve+verify, derive fresh, keep payment unbroadcast inside the envelope, obtain/configure a fresh oracle rate, record and label the audit trail, and show satoshis pre-confirmation.
- Assumptions: BRC-29/42/43/95/100 primitives behave per their own audits; a messagebox (§7) exists.
- Verdict: INDETERMINATE

## BRC-0169-R025
- Requirement: §7 messaging/messagebox and envelope: messageboxes implement BRC-33 store-and-forward (submit/list/collect/ack) enforcing §8; envelope content MUST be encrypted to the recipient (operator MUST NOT read it; decrypted content is a MIME entity, headerless = text/plain); contentHash when present MUST be lowercase hex SHA-256 of the exact plaintext (inside the signature; recipient MUST reject mismatch); signature MUST be DER ECDSA by the BRC-42/43 key from sender.identityKey ([2,'metanet handles envelope'],'send',anyone) over SHA-256 of RFC 8785 canonicalization without content/signature (messagebox MUST reject invalid); sender handle/domain are claims the recipient MUST resolve+verify before verified display; recipient.tag is verbatim; payment is null when absent; DAG-CBOR carriage MAY (§7.3 types) with signature over the DAG-CBOR map sans content/signature and relays MUST NOT transcode.
- Host responsibilities: Messagebox must reject bad signatures and enforce §8 without reading content; sender must encrypt+sign correctly; recipient must verify contentHash and sender claims before verified display.
- Assumptions: Recipient/sender keys derive per BRC-42/43; messagebox operator is honest-but-curious for metadata, excluded from content.
- Verdict: INDETERMINATE

## BRC-0169-R026
- Requirement: §8-8.2 reachability policy and tolls: scope (everyone/contacts/ecosystem/toll) is the recipient's property enforced at the recipient's messagebox (never the ecosystem host's), MAY be per-tag with bare-handle fallback; messagebox MUST reject out-of-scope envelopes naming the policy but not evaluation internals, and for contacts/ecosystem MUST verify the sender (rejecting rather than admitting when it cannot); a toll is due per envelope to the recipient, non-refundable, persistent until lifted, MAY be general/per-sender/per-tag, with general and per-sender tolls independent — clients MUST treat them independently and MUST state the other's status when lifting one; the messagebox, not the sender client, is the enforcement point.
- Host responsibilities: Recipient client configures scope/tolls; recipient messagebox must enforce fail-closed, name rejecting policy without internals, and keep general/per-sender tolls independent with explicit lift reporting.
- Assumptions: Recipient messagebox holds policy + contact/ecosystem verification capability (§8.1 rule 3).
- Verdict: INDETERMINATE

## BRC-0169-R027
- Requirement: §8.3 toll quotes and delivery invariant: quotes MUST have validUntil >=60s ahead, messagebox MUST honour a matching quoteId with envelope created before validUntil even if the toll was raised, quotes MUST be single-use, toll changes apply only to later quotes (SHOULD warn on difference), envelopes MAY omit quoteId (messagebox MUST NOT require quotation); delivery invariant — messagebox MUST evaluate scope/toll before offering payment for internalization, internalized payment MUST mean delivered envelope (recipient MUST NOT retain rejected-envelope payment; post-delivery discard is permitted, silent capture is a violation), rejections MUST carry required amount + fresh quote, and senders SHOULD reclaim undelivered inputs and MUST NOT treat undelivered outputs as spent.
- Host responsibilities: Messagebox must issue binding single-use quotes, evaluate before internalization offer, and never retain rejected payments; sender client should reclaim and must not mark undelivered outputs spent.
- Assumptions: Payments travel unbroadcast in envelopes (§6.1/R024) so acceptance and settlement can be ordered atomically enough.
- Verdict: INDETERMINATE

## BRC-0169-R028
- Requirement: §9-9.3 delegation certificate, scope and spend caps: delegation is a BRC-52 certificate (type §4.5; subject=delegate, certifier=principal, fields delegator='@handle@domain', scope, perActionCap, optional totalCap/expiry/expiryHeight/delegable/maxDepth, revocationOutpoint); scope ABNF ('*' or comma tokens verb[:qualifier]); '*' MUST be presented as unrestricted (SHOULD confirm issuance) and unknown scope tokens MUST fail closed; counterparties MUST verify perActionCap against the action, totalCap is NOT counterparty-verifiable (enforceable only via principal-funded arrangements, otherwise advisory with exposure = perActionCap x actions), clients MUST NOT describe totalCap as hard/guaranteed unless principal-funded and MUST state which situation applies at approval, and absent perActionCap defaults to totalCap.
- Host responsibilities: Wallet must issue with correct fields/type; verifier must fail closed on unknown scopes, check perActionCap per action, and disclose totalCap enforceability honestly at approval.
- Assumptions: Principal wallet issues BRC-52 certificates; counterparty can resolve delegator per §5.7 (R020, uncomposed).
- Verdict: INDETERMINATE

## BRC-0169-R029
- Requirement: §9.4-9.8 chaining, acting, expiry, thread agency and revocation: delegate MUST NOT issue further delegations unless delegable=true and chain length MUST NOT exceed maxDepth (principal's cert = depth 1); verifiers MUST validate every certificate and apply the most restrictive scope/perActionCap/expiry in the chain, and revoking any link invalidates all beneath it; acting counterparties MUST verify each signature, root certifier == delegator's resolved identity key, no expiry, all revocationOutpoints unspent, and action within effective scope+cap; clients MUST display delegated actions as delegated (never principal-direct); expiry MUST reject when past (skew <=300s), expiryHeight SHOULD also be set (earlier of the two lapses), verifiers MUST NOT extend expiry from counterparty timestamps; thread:<id> scopes confine agency to one conversation; spending the revocationOutpoint revokes (subject to §4.2 lag).
- Host responsibilities: Counterparty verifier must validate the whole chain and clock; delegate/client must display agency honestly and never relay expired/revoked authority.
- Assumptions: Certificates presented over BRC-103; verifier clock and revocation index per R010; delegator resolvable per R020.
- Verdict: INDETERMINATE

## BRC-0169-R030
- Requirement: §10 address book and web-of-trust: clients SHOULD maintain certificate-verified contacts (people+organisations); entries MUST record identityKey, handle+domain, certificate and last-verification time (subject to §4.4); users MAY publish peer attestations (lightweight BRC-52, user as certifier) which clients SHOULD surface and MAY weight, but MUST NOT present as equivalent to host attestation; reputation signals MUST identify their signer (resolvable to a handle) and counts of different claim kinds MUST NOT be summed; attestation (binding) and reputation (regard) MUST be labelled/grouped separately and reputation MUST NOT contribute to verified indications (negative/renounce statements likewise, with claim shown even when unattributed-by-default and attributed/unattributed visually distinguishable); ecosystems SHOULD make attestations discoverable via the resolution endpoint (attestation outpoints + certifiers).
- Host responsibilities: Client must store full entry records, keep attestation/reputation/negative signals separate and attributed, and never let regard imply verification; ecosystem SHOULD publish attestation outpoints at resolution.
- Assumptions: Contacts are added only after §5.7 verification (R020); peer attestations are BRC-52 certs verifiable generically.
- Verdict: INDETERMINATE

## BRC-0169-R031
- Requirement: Security Considerations trust model (informative synthesis): ecosystem host is fully trusted within its namespace (revocation+§4.4 only detect reassignment); handle recycling, trusted-index revocation, contacts-scope address-book disclosure to the messagebox, social-graph metadata exposure, resolution/search intent disclosure, alias squatting, reverse-resolution deanonymisation, summary-kept wallets, origin allowlists, toll griefing (closed by §8.3), sender-controlled tags, ASCII confusables, per-action-only delegation bounds, verifier-clock expiry dependence, unauthenticated-resolution DoS (clients MUST respect 429/Retry-After), and unsigned-rate evidential limits are documented residual risks rather than new wire rules.
- Host responsibilities: Operators/users must choose ecosystems/messageboxes/indexes matching their threat model (self-hosted host/messagebox, multiple revocation sources, distinct keys per context).
- Assumptions: Readers accept the spec's stated trust model; adversarial-host effects are analysed per-requirement in R004-R030.
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0169-R032
- Requirement: Appendix A worked example: published keys are compromised-by-construction conformance material and MUST NOT be used for anything else; the vectors (A.3 handle-certificate signature/preimage/derived key, A.5 alias signature, A.6 BRC-29 derivation locking key/address, A.7 envelope JSON + DAG-CBOR signatures and contentHash, A.8 forwarding signature against the OLD subject-derived key, A.9 primary designation with subject==certifier) are real and reproducible (RFC 6979 DER low-S; media/0169/vectors.mjs), and reproducing them is the stated cryptographic-core conformance test.
- Host responsibilities: Implementers must treat Appendix keys as burned test material and reproduce vectors in their own harness before production use.
- Assumptions: media/0169/vectors.mjs in the BRC repo generates the vectors as stated (not executed this audit; node harness out of scope).
- Verdict: INDETERMINATE

## BRC-0176-R001
- Requirement: A validity packet is one BRC-62 BEEF (V1 or V2) plus a scope of subject outpoints proving BSV-21 (161) or 1Color (162) outputs offline: Subject BEEF for one transaction's outputs, Outpoint BEEF for a single outpoint, bare BEEF with caller-supplied scope otherwise; completeness/validation are this profile, not Atomic BEEF's SPV-minimal set.
- Host responsibilities: Hosts must assemble complete packets; Bend must not be treated as a packet builder.
- Assumptions: Packet assembly/completeness gathering is a host duty; Bend verifies supplied packets.
- Verdict: SATISFIED

## BRC-0176-R002
- Requirement: Successful verify means each subject output is a valid BSV-21/1Color output of the id and amount on its script, funded by a valid deploy (and valid authority for mints) present in the packet; it proves local lineage only - not that the issuer minted nothing else, and not UTXO-set membership.
- Host responsibilities: Hosts must run separate UTXO-set/unspent checks and must not present a packet proof as global supply proof.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0176-R003
- Requirement: A declared BRC-207 attested-admission profile MAY stop a separate token-validity walk at accepted authority attestations, but that evidence is not a BRC-176 packet and MUST NOT be reported as one; completeness requirements are unchanged and neither attestation nor lineage replaces ordinary Bitcoin/SPV evidence.
- Host responsibilities: Hosts must never label attestation-stopped walks as BRC-176 packet proofs; keep SPV evidence separate.
- Assumptions: BRC-207 profile declaration and attestation verification are host/external duties.
- Verdict: PARTIALLY_SATISFIED

## BRC-0176-R004
- Requirement: Packet = BEEF plus scope; Subject BEEF (0x5709beef+txid) embeds outputs of that one transaction, Outpoint BEEF (0x16a7beef+txid+vout) embeds that one outpoint, bare BEEF takes caller-named subjects; the verify result is always bound to its scope and a caller MUST prove exactly the outpoints it intends to accept - a proof for one scope says nothing about any other outpoint.
- Host responsibilities: Callers must compare ProofReport.subjects against intended outpoints; CLI callers must check the returned detail/subject, not merely outcome=valid.
- Assumptions: Embedded-vs-caller scope precedence for Subject/Outpoint envelopes is ambiguous in the spec; Bend's subset/ignore choices are local policy.
- Verdict: PARTIALLY_SATISFIED

## BRC-0176-R005
- Requirement: A BRC-176 packet is never BRC-95 Atomic BEEF and MUST NOT be validated, stripped or round-tripped as ordinary Atomic BEEF (body omission would remove required token parents; ancestor rejection would reject complete packets).
- Host responsibilities: Hosts must use Subject/Outpoint/Bare framing for BSV-21 packets, never Atomic BEEF.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0176-R007
- Requirement: Completeness: the BEEF MUST contain full bodies for every subject transaction and recursively for the source of every BSV-21 input of a token id named by the subjects, until each lineage reaches its deploy; source bodies of non-token (funding/fee/other-protocol) inputs need not be present.
- Host responsibilities: Hosts must include full bodies for subject txs and recursive same-token parents to deploy; funding parents may be omitted.
- Assumptions: Packet assemblers (hosts) bear the MUST-contain duty; Bend enforces its consequences.
- Verdict: SATISFIED

## BRC-0176-R010
- Requirement: Each output is decoded as BSV-21 JSON (161) or 1Color binary (162), either encoding being the same token model; unrecognized scripts are ignored, an output parsing under both resolves to binary, normalized records map deploy+mint/deploy+auth/mint/transfer/burn/auth and binary deploy-value/deploy-auth/value/auth to ids/kinds/amounts as tabled, and token ids compare in underscore txid_vout form.
- Host responsibilities: None beyond faithful script bytes.
- Assumptions: 1Color prefix grammar is BRC-162/onecolor.bend's obligation.
- Verdict: SATISFIED

## BRC-0176-R011
- Requirement: Before any token rule, the BEEF itself MUST be valid under BRC-62/233/158: every txid matches its raw body, every merkle path verifies against its trusted header (unmined txs against the caller's trust anchor), unmined descendants chain to proven ancestors, and token admission is evaluated only over that verified set - a self-consistent synthetic DAG is not a proof; structural failure means unproven.
- Host responsibilities: Callers MUST set require_trusted_spv=true and supply a trusted ChainView for proof-grade acceptance, and must surface graph_status; CLI operators must not set require_spv=false for acceptance decisions.
- Assumptions: ChainView/trusted anchor/known-txids are caller-supplied host inputs; Bend validates BUMPs against them with PoW (graph_verify strict).
- Verdict: PARTIALLY_SATISFIED

## BRC-0176-R012
- Requirement: Implementations MAY impose resource limits (transaction count, packet size, recursion depth); a tripped limit MUST be reported as unproven, failing closed for the affected subjects.
- Host responsibilities: Hosts must size budgets to their DoS posture; tripped limits must be shown to users as unproven, not invalid-token assertions.
- Assumptions: Budgets are host policy (CLI policy.budget).
- Verdict: SATISFIED

## BRC-0176-R018
- Requirement: Out of scope for this document: unspent status/UTXO-set membership, global circulating supply, basket remittance/tags/display fields (BRC-163), and 1Sat sat ordering (BRC-159).
- Host responsibilities: Hosts must perform UTXO-set checks separately and must not infer them from packet proofs.
- Assumptions: Unspent/supply/basket/display verification are host duties (176 explicitly defers them).
- Verdict: SATISFIED

## BRC-0176-R020
- Requirement: Security: sender id/amt/sym strings are not a packet; authority mints are valid once auth lineage reaches deploy+auth and do not cap global supply; unspent status is out of scope with the same UTXO checks as any payment.
- Host responsibilities: Hosts must demand packets (not strings/claims) and run ordinary UTXO checks as for any payment.
- Assumptions: UTXO/unspent checks and issuer-policy judgements are host duties.
- Verdict: SATISFIED

## BRC-0184-R001
- Requirement: Registry metadata is optional: a wallet adopting this specification MUST NOT make registry inclusion, omission, opinion or availability a condition of using an otherwise supported protocol.
- Host responsibilities: Keep any future registry lookup outside protocol-availability decisions; test the 3.4 scenarios (R016) before claiming adoption.
- Assumptions: 'Adopting' wallets are those claiming BRC-184 consumption; non-adopting wallets that never consult registries satisfy the MUST NOT vacuously (see R002 scope).
- Verdict: PARTIALLY_SATISFIED

## BRC-0184-R002
- Requirement: Status/scope: uppercase terms bind only implementations claiming to follow this specification; it does not change BRC-100, key derivation, transaction validation or overlay wire protocols, and creates no allocator, permission scheme, accreditation, app store or reputation feed.
- Host responsibilities: Wallets must not present BRC-184 adoption as BRC-100/wire change or as accreditation.
- Assumptions: Terms bind claimants per RFC2119/8174 as stated; ecosystem consensus is explicitly not claimed.
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0184-R003
- Requirement: Participants/boundaries: authors, BRC maintainers, registry publisher/steward, overlay host, wallet implementer and user have distinct roles; no participant acquires metadata-based authority over wallet operations, protocol revocation or certificate trust (hosting != authorship; publisher identity != universal authority).
- Host responsibilities: Operators/hosts remain accountable under their own processes (R017-R019); wallets must not upgrade host availability into publisher trust.
- Assumptions: Metanet Trust Services defaults in some wallets are deployment choices, not BRC-100 requirements (line 36).
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0184-R004
- Requirement: Registry identity: ProtoMap=(BRC-43 security level + protocol string, tm_protomap/ls_protomap), BasketMap=basket id (tm/ls_basketmap), CertMap=certificate type bytes (base64 conventionally, tm/ls_certmap); consumer identity also includes network + publisher public key; identical identifiers from two publishers are two statements (no overwrite), security levels must not collapse, a BRC number is not a protocol tuple, and identity must not be derived from friendly names/search.
- Host responsibilities: Supply (network, publisher key, kind, exact identifier) tuples; never key records by friendly name; keep level-0/1/2 ProtoMap records distinct.
- Assumptions: Identity bytes are supplied pre-normalized by a host parser (BRC-43 tuple encoding, basket normalization, cert-type bytes) - Bend checks shape only.
- Verdict: PARTIALLY_SATISFIED

## BRC-0184-R005
- Requirement: A certificate type is not a certifier identity (describing a type/fields does not trust its issuers); field spelling/case identifies signed certificate data and display labels must not rename fields; a basket description grants no access to outputs; there is no extra spending-registry type; parameterized identifiers need family documentation and a literal record is not a wildcard; avoid publishing user-specific/linkage/dynamic identifiers publicly.
- Host responsibilities: Render cert-type/basket descriptions without granting trust/access; never publish user-specific identifiers to public registries.
- Assumptions: Field spelling/case preservation is already BRC-52's signed-data contract; registry display must be a view, never a rename.
- Verdict: INDETERMINATE

## BRC-0184-R006
- Requirement: Existing publication lifecycle (informative): one-satoshi signed PushDrop outputs; create mints a token, update spends+replaces, removal spends without replacement; basket protomap/basketmap/certmap, protocol [1,registryName], keyID 1, anyone counterparty; overlay topic indexes and lookup returns matching outputs.
- Host responsibilities: Publishers using TS RegistryClient must sign correctly and control the token output; Bend consumers must verify signatures (R021) before trusting lifecycle state.
- Assumptions: Embedded deterministics (1-sat PushDrop, [1,name] anyone keyID 1, basket names) are extractable facts about the TS deployment, not new Bend obligations.
- Verdict: INDETERMINATE

## BRC-0184-R007
- Requirement: Removal withdraws only that publisher's current description (not history, certificates, assets, grants or the identifier); a cached/old row is not proof of a current unspent record; consumers MUST distinguish authenticated content from freshness, availability and completeness.
- Host responsibilities: Check token unspentness/recency through a verified chain view; label cached data with age; never equate signature validity with currency.
- Assumptions: Freshness requires chain/UTXO evidence (token outpoint unspent) beyond a valid publisher signature.
- Verdict: INDETERMINATE

## BRC-0184-R008
- Requirement: A conforming wallet MUST keep registry results outside availability decisions for otherwise valid supported operations, MUST NOT block/hide/disable/add confirmation solely due to missing/withdrawn/disputed/unselected/unfetchable records, and MUST NOT require a BRC number, registry approval, payment or operator relationship before protocol use.
- Host responsibilities: Registry lookups, if added, must be advisory-only and off the authorization path; denial reasons must cite actual rules (R010).
- Assumptions: 'Solely because' is the operative qualifier: independent protocol/permission denials (R010) remain legitimate.
- Verdict: PARTIALLY_SATISFIED

## BRC-0184-R009
- Requirement: A record's presence, wording, icon or publisher trust score MUST NOT grant/enlarge/renew permissions, approve spending, select a counterparty or establish certificate-issuer trust; registry strings MUST NOT be executed as policy or converted into allowlists/denylists.
- Host responsibilities: Never feed registry fields into grant creation, spend approval, counterparty selection or certifier trust (certifier trust is BRC-68/52 policy, R015).
- Assumptions: Nearest-named mechanisms are distinct by design: BRC-98/99/111 module support and BRC-123 scheme registry gate 'p ' schemes, not descriptive ProtoMap records (spec line 68).
- Verdict: PARTIALLY_SATISFIED

## BRC-0184-R010
- Requirement: Normal wallet checks still apply (user denial, protocol validity, reserved admin identifiers, unsupported modules, transaction validity, fee limits, originator isolation, authorized policies); any refusal's reason must be the actual rule, not registry listing status.
- Host responsibilities: Denial errors must name the real failing check; never launder a registry absence into a permission/validity error.
- Assumptions: BRC-98/99/111 module gates and BRC-123 scheme registry are the legitimate 'actual rules' neighbours and are assessed under their own BRCs.
- Verdict: INDETERMINATE

## BRC-0184-R011
- Requirement: Fallback: wallets MUST retain a usable normal authorization path showing the exact identifier/request when metadata fails; start from fallback and enrich on bounded lookup success; never indefinitely delay, require retry, or reset pending choice on registry unavailability; neutral 'description unavailable' is appropriate, 'unregistered' as danger/barrier is not.
- Host responsibilities: Render exact-identifier prompt first; enrich asynchronously within a bound; never block/reset consent on registry failure.
- Assumptions: Bounded lookup needs explicit time/size budgets (R021); an unbounded fetch on the consent path is the failure mode this MUST forbids.
- Verdict: INDETERMINATE

## BRC-0184-R012
- Requirement: Presentation: show the exact protocol tuple/basket/certificate type alongside or inspectable from friendly descriptions; preserve originator, counterparty, operation, amount and certificate fields; distinguish application explanations from publisher descriptions; metadata changes during a prompt must not silently change the request or consent scope.
- Host responsibilities: Freeze consent scope at prompt creation; render publisher text in a visually distinct, attributed region; keep exact tuple inspectable.
- Assumptions: Exact identifiers are available at prompt time from the request itself (BRC-43 tuple, basket string, cert type), independent of registries.
- Verdict: INDETERMINATE

## BRC-0184-R013
- Requirement: Conflicts: apply a disclosed local source-selection policy or show separately attributed alternatives; never blend fields from different publishers into a unified endorsement; raw-identifier fallback remains; a wallet MAY reject malformed/unauthenticated metadata without rejecting the protocol request.
- Host responsibilities: Implement disclosed selection or attributed alternatives; discard bad metadata locally without failing the underlying request.
- Assumptions: Two-publisher same-identifier records (R004) are the conflict input; blending is forbidden even when fields are complementary.
- Verdict: INDETERMINATE

## BRC-0184-R014
- Requirement: Source choice: wallets MAY ship default publishers/hosts (implementation choices, not appointments); adopting implementations SHOULD provide a documented way to replace/disable metadata sources without disabling underlying protocols or forcing fund migration.
- Host responsibilities: Provide documented source replacement/disable that cannot affect protocol availability, grants, assets or fund migration.
- Assumptions: Different wallets/communities may choose different publishers; defaults confer no ecosystem appointment.
- Verdict: INDETERMINATE

## BRC-0184-R015
- Requirement: Registry-publisher trust and certificate-issuer trust differ in meaning; implementations sharing a settings structure for them SHOULD disclose coupling/effects; consumers MUST NOT infer a publisher is an acceptable certificate issuer merely because its registry metadata is selected.
- Host responsibilities: Keep publisher selection and certifier trust as separately-labelled settings; disclose any shared structure and its effects.
- Assumptions: Certifier trust is established via BRC-68 domain anchors / BRC-52 verification policy, never via descriptive registries.
- Verdict: INDETERMINATE

## BRC-0184-R016
- Requirement: Acceptance scenarios checklist: no-record, offline/slow/error hosts, withdrawn/disputed records, 'automatically approved' claims, invalid signatures/unsafe icons, two-publisher disagreement, publisher change, and unsupported/reserved identifiers each produce the tabled expected results; scenarios are a review checklist, not completed conformance testing.
- Host responsibilities: Adopting wallets should turn each row into a named test before claiming BRC-184 conformance.
- Assumptions: Rows decompose onto R008-R015/R021 duties; this record tracks the checklist as a whole.
- Verdict: UNASSESSED

## BRC-0184-R017
- Requirement: Builder inclusion workflow: document via BRC process, contact chosen operators with exact identifiers/revisions, collaborate on accuracy (merged BRC != entry; entry != adoption), keep records maintained; operators SHOULD publish monitored contact route, criteria, queue/status and process version; no editorial step prerequisites protocol use.
- Host responsibilities: Operators: publish contact/criteria/status/process version; builders: supply exact identifiers and maintain records.
- Assumptions: Initial Metanet Trust Services contact arrangements (line 106) are that operator's, not universal mandates.
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0184-R018
- Requirement: Impartial stewardship: listing decisions on technical merit/evidence/attribution only; MUST NOT be conditioned on commercial services, endorsement, abandoning competitors or granting authority; fees/constraints SHOULD be disclosed; operators SHOULD publish dated reasons with sources/outpoints, avoid silent repurposing, and treat chronology as non-exclusive.
- Host responsibilities: Operators: apply published criteria impartially, disclose fees/constraints, publish dated reasons, avoid silent repurposing.
- Assumptions: Operators 'adopting this framework' (112) are the duty-bearers; Bend/wallet code neither lists nor delists anything.
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0184-R019
- Requirement: Dispute handling (initial minimum): accept disputes via published route with exact identity/evidence/remedy; acknowledge and hear affected parties; disclose conflicts, seek uninvolved review or state its absence; allow reconsideration with visible history; publish process changes prospectively without inventing appeals bodies; narrow urgent display-material removal may precede review but cannot become a protocol ban; no legal/universal adjudication is created.
- Host responsibilities: Operators: run the five minimum steps, publish outcomes/reasons and process changes, keep sensitive reports private.
- Assumptions: No formal appeals institution exists yet (spec lines 13, 124); operators must not imply one.
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0184-R020
- Requirement: Replication/continuity: published transactions are public; independent replication preserves publisher signature/attribution without key possession or modification rights; new publishers may issue their own attributed descriptions; hosts need not retain/serve everything, indexes need not be complete/fresh, external resources need own preservation; operators SHOULD document export/recovery and avoid proprietary-only access to essential metadata; a vanished/compromised publisher's defaults are replaceable without impersonation or a master recovery key.
- Host responsibilities: Replicators: preserve signatures verbatim, reconstruct current state with staleness policy; operators: document export/recovery.
- Assumptions: Blockchain history availability != host retention/completeness/freshness (line 134) - consumers need their own sync/staleness policy (R007).
- Verdict: INDETERMINATE

## BRC-0184-R021
- Requirement: Consumer security/privacy SHOULD: authenticate records; scope caches by network/publisher/type/identifier; bound lookup/parsing; treat text/URLs as untrusted (no markup execution, constrained images/redirects, no local-resource/credential exposure via fetches); privacy-preserving caching without sending certificates/secrets/histories/unnecessary counterparties; validate independently of familiar hosts. Operators should secure publication keys separately from hosting credentials, retain history, limit on-chain PII, and disclose compromise scope; signatures prove neither truth, safety, currency nor author endorsement; registry content must not auto-install software, grant permissions or act as a remote kill switch.
- Host responsibilities: Consumers: authenticate, scope caches (network/publisher/type/id), bound work, inert-render text/URLs, minimize lookup leakage; operators: key separation, disclosure on compromise.
- Assumptions: Registry lookups by identifier leak wallet interest to hosts (line 140) - privacy is a design constraint, not an afterthought.
- Verdict: INDETERMINATE

## BRC-0184-R022
- Requirement: Implementations/adoption note: TS RegistryClient, overlay topics and Registrant provide existing tooling; wallet settings/presentation determine consulted publishers; hosting, publisher selection and permission enforcement must be reviewed separately; documentation of the boundary alone is not evidence every wallet implements it.
- Host responsibilities: Wallet settings/presentation owners must separately evidence hosting, selection and enforcement behaviour before claiming adoption.
- Assumptions: Boundary documentation != wallet conformance (line 150) - this audit's R008-R016 verdicts enforce that distinction.
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0189-R001
- Requirement: An implementation claiming a BRC-189 role (certifier, wallet, application, publisher, overlay host, contacts client) MUST identify its supported roles and compatibility profiles, and an incompatible replacement format MUST use an explicitly distinguishable format with documented migration rather than silently changing tm_identity acceptance.
- Host responsibilities: Hosts/releases must publish supported roles and profiles; Bend must not be cited as claiming a role it does not implement.
- Assumptions: Role identification is documentation/UI/host release practice, not a pure predicate.
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0189-R002
- Requirement: An identity key is a valid compressed secp256k1 public key (33 bytes, conventionally 66 lowercase hex); applications MUST preserve the actual key and its provenance rather than joining identities by display name, photograph, email string or device, and key rotation requires explicit continuity rather than an equal name.
- Host responsibilities: Applications must retain key provenance (how the key was obtained) alongside the key; a bare KeySelection is not provenance.
- Assumptions: On-curve validity is enforced on the certificate path (valid_sec), not by identity_app shape records.
- Verdict: PARTIALLY_SATISFIED

## BRC-0189-R003
- Requirement: The five questions — key control, issuer assertion, trust basis, current suitability, permission to act — MUST remain distinct: success on one MUST NOT be presented as success on all five (e.g. a public identity key alone does not authorize spending or prove the intended human controls the destination).
- Host responsibilities: Hosts must surface which of the five questions was answered when presenting results; never render signature-valid as trusted/current/authorized.
- Assumptions: Type separation is structural; presentation conflation is a host/UI duty.
- Verdict: PARTIALLY_SATISFIED

## BRC-0189-R004
- Requirement: A certificate binds one subject key to a map of encrypted values under one certifier signature over: type (canonical Base64 of exactly 32 bytes), serialNumber (exactly 32 bytes), subject and certifier (compressed SEC hex), revocationOutpoint (txid '.' zero-based index), fields (case-sensitive names to Base64 ciphertexts) and DER signature hex; at least issuer+type+serial must be retained to select a certificate and reusing an identical issuer/type/serial for incompatible certificates MUST NOT become a last-response-wins update.
- Host responsibilities: Hosts persisting certificates must key rows by at least issuer+type+serial and reject incompatible replacements.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0189-R005
- Requirement: The signature preimage is the BRC-52 binary core without signature (type32||serial32||subject33||certifier33||txid32 in displayed order||VarInt vout||VarInt count||fields as VarInt nameLen/name/VarInt valueLen/Base64-text value bytes), signed via [2,'certificate signature'] with keyID 'type serial' and anyone-counterparty semantics, SHA-256 hashed once by BRC-100; implementations MUST preserve the signed field order/interpretation and MUST NOT normalize spelling or retry a different meaning after verification fails.
- Host responsibilities: Hosts/schemas must pin one unambiguous field order for new certificate types; Bend preserves and verifies the presented signed order.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0189-R006
- Requirement: Each field is independently encrypted AES-256-GCM with a random 32-byte revelation key, fresh random 32-byte IV, 16-byte tag, no AAD: Base64(IV32||ciphertext||tag16); authentication failure MUST reject the field with no partial plaintext; master keyring (protocol [2,'certificate field encryption'], keyID=field name) MUST contain exactly the nonempty entries for all signed fields, verifier keyring (keyID 'serial field') MUST be a subset, and binary extensions prefix the signed core with its VarInt length then append decoded keyring bytes.
- Host responsibilities: Hosts must draw fresh 32-byte keys/IVs per encryption from a CSPRNG (JS wallet uses entropy.randomBytes(32) at certificate_runtime.mjs:175-176,225).
- Assumptions: Entropy (revelation keys, IVs) is host-supplied; fixed IVs are test-only.
- Verdict: SATISFIED

## BRC-0189-R007
- Requirement: Selective disclosure: the verifier receives the complete signed encrypted field map plus revelation keys only for the authorized subset; other values stay encrypted (names/lengths/metadata remain visible and linkable); disclosure is not a zero-knowledge predicate proof, and prior recipients cannot be made to forget revealed plaintext by revocation or permission removal.
- Host responsibilities: Applications must not present selective disclosure as predicate ZK; certifiers should issue scoped predicate fields (e.g. over18) where needed.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0189-R008
- Requirement: A certificate-type definition MUST specify its exact 32-byte ID, case-sensitive fields, plaintext encodings, assertion meaning, issuers and validity/revocation policy; a certifier MUST authenticate the subject/bind the intended key, validate every signed assertion, protect signing/revocation authority and records, SHOULD publish schema/methods/renewal/revocation limits, MUST NOT let a rotated issuer key silently inherit trust, and SHOULD minimize retained evidence.
- Host responsibilities: Certifiers must authenticate subjects and validate claims before signing, protect keys, and publish schema/revocation policy; relying parties must treat issuer truthfulness as trust policy, not cryptography.
- Assumptions: Real-world evidence checking is inherently off-chain and issuer-side; Bend verifies signatures over assertions, never the assertions' truth.
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0189-R009
- Requirement: Direct acquisition: the wallet determines its own subject key (caller cannot substitute an unrelated subject), and before storage MUST verify core signature and subject binding, require a complete master keyring, and authenticate/decrypt every supplied field through the correct revealer; a failed acquisition MUST NOT be reported as stored, and acquisition neither publishes attributes nor grants future disclosure permission.
- Host responsibilities: Hosts must authenticate the revealer for the exact signed core and commit stored rows atomically only after Bend custody succeeds (JS wallet does CAS add(), certificate_runtime.mjs:93-100).
- Assumptions: Revealer authentication and persistence/CAS are host duties.
- Verdict: PARTIALLY_SATISFIED

## BRC-0189-R010
- Requirement: Interactive issuance: wallet encrypts fields and a complete master keyring before sending to the certifier endpoint; the client MUST authenticate the server as the requested certifier (not merely trust the URL), and MUST check server challenge, serial derivation, exact type/subject/issuer, exact submitted encrypted fields, acceptable revocation reference, signature and master-keyring decryptability before storage; HTTP success alone is not acquisition.
- Host responsibilities: Hosts must authenticate the certifier endpoint for this exact response, never trust URL/hostname alone, and must not report HTTP 200 as acquisition.
- Assumptions: Endpoint authentication (TLS identity, BRC-31) and POST transport are host duties.
- Verdict: PARTIALLY_SATISFIED

## BRC-0189-R011
- Requirement: Issuance challenges are canonical Base64 of 48 bytes random16||HMAC-SHA256(derivedKey,random16) with protocol [2,'server hmac'] and keyID = WHATWG UTF-8 decoding of the 16 bytes (U+FFFD replacement, BOM stripped); the interactive serial uses protocol [2,'certificate issuance'], keyID S+C (no separator), counterparty subject/issuer, HMAC data = Base64-decode(C+S) (client-then-server order), serial = Base64 of the 32-byte HMAC; verifiers MUST require canonical Base64, exact 48-byte length and successful HMAC.
- Host responsibilities: Hosts must transport nonces as exact Base64 strings without re-encoding.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0189-R012
- Requirement: listCertificates lists only the calling user's stored certificates filtered by issuer/type under permissions (not a public search; encrypted fields are not plaintext disclosure); proveCertificate MUST find an unambiguous stored certificate, enforce the selected field subset, bind the keyring to the requested verifier, MUST NOT reveal extra fields/substitute verifier/disclose on serial knowledge alone, and the recipient MUST verify signature before relying on decrypted values (decryptedFields cache is not evidence).
- Host responsibilities: Wallets must not disclose on serial knowledge; authorization must cover exact core+verifier+fields before Bend disclosure is invoked.
- Assumptions: User authorization/permission prompts and stored-row lookup are host duties; Bend enforces grant consistency and cryptography.
- Verdict: PARTIALLY_SATISFIED

## BRC-0189-R013
- Requirement: In BRC-103 exchange the certificate subject MUST match the authenticated peer (absent explicit delegation), the verifier MUST check returned certificates/fields satisfy the request and its policy before relying, discovery does not replace the handshake, and authentication proves key control only — applications needing confidentiality MUST add encryption.
- Host responsibilities: Applications must bind consequential requests to the authenticated conversation and add wallet encryption where confidentiality is needed.
- Assumptions: Handshake message transport/timing and payload encryption beyond authentication are host/BRC-104 duties.
- Verdict: SATISFIED

## BRC-0189-R014
- Requirement: Revocation/current reliance: spending a non-sentinel revocation UTXO revokes under BRC-52; a verifier MUST reject as current with authenticated spent evidence, MUST distinguish revoked / not-observed-revoked / revocation-disabled (all-zero txid.0, never 'check succeeded') / status-unavailable, MUST NOT describe an unperformed check as independent verification, and a consequential decision with unavailable status evidence MUST NOT be turned into a claim of current certification.
- Host responsibilities: Verifiers must obtain authenticated spent/unspent evidence under a stated freshness policy and must label unknown/disabled distinctly; never present signature validity as current status.
- Assumptions: Maintained spend index/service, freshness and availability policy are host duties.
- Verdict: PARTIALLY_SATISFIED

## BRC-0189-R015
- Requirement: Revoke-certifier-action, withdraw-public-revelation (subject spend), relinquishCertificate (local wallet removal) and remove-contact/trust-anchor (local policy) are four different operations and wallets/applications MUST label/track each by its actual effect; a transaction submission failure MUST remain distinguishable from successful withdrawal.
- Host responsibilities: Hosts must track each operation's result separately and never report a failed spend as successful withdrawal/removal.
- Assumptions: Transaction creation/broadcast and UI labelling are host duties.
- Verdict: PARTIALLY_SATISFIED

## BRC-0189-R016
- Requirement: Public revelation construction: the subject selects >=1 field, obtains an anyone-verifier keyring (public key of scalar 1, publicly readable — subject MUST be told), publishes JSON with exactly the eight members type/serialNumber/subject/certifier/revocationOutpoint/fields/signature/keyring (complete encrypted fields, nonempty revealed subset, no master keyring/trust/plaintext), and signs the exact JSON bytes J with the [1,'identity'] keyID '1' anyone-derived subject child into PUSH33(key) OP_CHECKSIG PUSH(J) PUSH(DER) OP_2DROP with canonical pushes; verifying readers MUST check locking-key equality and subject signature over original bytes (never reserialize) plus issuer signature and public decryptions.
- Host responsibilities: Hosts implementing publication must verify the certificate and exact subset before constructing output, tell the subject attributes become public/linkable, and preserve original JSON bytes for signature checks.
- Assumptions: Publication transaction creation/broadcast (BRC-22/SHIP) and overlay hosting are host duties.
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0189-R017
- Requirement: Publication/spend lifecycle (client side): the publisher SHOULD preserve transaction/outpoint/fields/outcome for reconciliation; withdrawal spends the exact source outpoint signed at its actual input position via the identity derivation, and a client MUST verify intended source, destination outputs and returned transaction before treating a wallet action as authorized withdrawal; serial-only matching MUST NOT authorize a spend (multiple subsets may need separate withdrawal).
- Host responsibilities: Client helpers must authenticate the source output and verify the exact spend transaction before withdrawal; never spend on serial match alone.
- Assumptions: Transaction creation/signing/broadcast and overlay submission are host duties.
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0189-R018
- Requirement: tm_identity admission: a conforming validator MUST parse the exact §7.2 script (two data fields, valid compressed locking key), bound JSON to 1-262144 bytes and signature encoding to 8-80 bytes with valid DER, require strict UTF-8 JSON object with exactly eight members (fields/keyring maps 1-100 entries, keyring names subset of fields, BRC-52 widths/names/signatures), derive+check the subject locking key and signature over original bytes, verify the issuer certificate signature, and decrypt every public keyring entry authenticating each field (reject candidate on any authentication failure; >=1 disclosed attribute); one malformed output MUST NOT block other valid outputs; admission MUST NOT consult trusted-issuer lists and MUST NOT claim revocation/current-reliance status.
- Host responsibilities: Overlay hosts must implement the six-step predicate per output independently and must not present admission as trust or current-status validation.
- Assumptions: Overlay engine transaction/consensus/spend validation (BRC-22) precedes topic admission and is host/network duty.
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0189-R019
- Requirement: Withdrawal index lifecycle: a revelation is identified by (type, serialNumber, subject, certifier, revocationOutpoint, certificate signature, public keyring entries) derived from the authenticated certificate (NOT caller-asserted); on authenticated spend the lookup MUST persist withdrawal and suppress that revelation (including stored copies and later re-admissions, across restarts/races/crashes between record and delete), re-admission is idempotent, eviction-for-other-reasons is not withdrawal/revocation, and hosts claiming the profile MUST preserve/propagate authenticated spend evidence (absence on one host proves nothing globally).
- Host responsibilities: Hosts must derive revelation identity from authenticated certificates, persist withdrawals before/without depending on row deletion, and disclose collection/freshness policy.
- Assumptions: Persistent storage, GASP/sync transport, reorg reconciliation and availability policy are host duties.
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0189-R020
- Requirement: ls_identity query schema: BRC-24 service 'ls_identity' with identityKey (66-hex compressed key), attributes (1-32 named strings, names 1-50 UTF-8 bytes, values <=500 bytes), certifiers (1-32 distinct valid keys), certificateTypes (1-32 distinct canonical Base64 32-byte), serialNumber (canonical Base64 32 bytes), limit 1-100 default 10, offset 0-100000 default 0; unknown/malformed members and unsafe selectors (dots, $-syntax, NUL, unsafe properties) MUST be rejected, empty certifiers/certificateTypes arrays rejected (distinct from omitted), and results are overlay output-lists of evidence — never pre-decrypted identity or trust scores.
- Host responsibilities: Hosts must validate the full ls schema incl. unsafe selectors and distinctness; wallets must not send empty-trust as an empty certifiers array (decide locally instead).
- Assumptions: Overlay host query execution, defaults application and output-list assembly are host duties.
- Verdict: PARTIALLY_SATISFIED

## BRC-0189-R021
- Requirement: Selector precedence: after validating all members, dispatch applies serialNumber > attributes (optionally +certifiers) > identityKey+certificateTypes > identityKey > certifiers, else error; certificateTypes alone is unsupported, combined selectors are NOT an intersection (serial dispatch ignores certifier filter), clients SHOULD send only the intended branch's members and MUST validate returned subject/issuer/type/serial at their boundary.
- Host responsibilities: Clients must validate returned subject, issuer, type and serial against intent, especially on serial queries where certifier filters are ignored by design.
- Assumptions: Host dispatcher and client query construction are external duties.
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0189-R022
- Requirement: Attribute matching: named searches trim/collapse whitespace, ignore empty normalized values, AND multiple attributes within the SAME certificate (no cross-certificate join); ordinary fields use ordered literal substring tokens (case-insensitive); 'any' excludes profilePhoto/icon values, <2 UTF-16 units (normalized) matches nothing, and takes precedence inside attributes; the two deployed profiles differ on userName (exact case-sensitive TS vs anchored case-insensitive corrected) and on 'any' length>2 (Mongo $text full-text vs substring) — producers/consumers MUST declare their profile and MUST NOT present fuzzy/full-text matches as exact identity binding; exact decisions require certificate-type normalization, never a universal lowercase/strip rule.
- Host responsibilities: Hosts/consumers must declare userName/'any' profile, must not present fuzzy hits as exact matches, and applications must compare exact attributes under type-specific normalization.
- Assumptions: Search indexing/matching (incl. Mongo profile) and profile declaration are host duties.
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0189-R023
- Requirement: Pagination/freshness: withdrawn revelations are excluded BEFORE offset/limit, no stable sort/first-claim authority exists (first row has no special authority; pages can shift), limit bounds outputs not people, clients SHOULD deduplicate authenticated outpoints, a host may be stale/incomplete (absence proves nothing), and timeouts/invalid/resource-limit/empty-success MUST remain distinguishable in caller operational state.
- Host responsibilities: Hosts must exclude withdrawn before paging and surface timeout/invalid/limit/empty distinctly; clients must dedup outpoints and never treat first row or empty answer as global truth.
- Assumptions: Host pagination, freshness and error taxonomy are service duties.
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0189-R024
- Requirement: BRC-100 discovery arguments/results/wire: discoverByIdentityKey{identityKey,limit?,offset?,seekPermission?} and discoverByAttributes{attributes,limit?,offset?,seekPermission?} with wallet default page 10, max limit 10000, nonnegative offset, >32 selected issuers partitioned into valid host requests (never silently discard anchors), caller limit/offset honored for the declared collection; results carry core+publiclyRevealedKeyring+decryptedFields+certifierInfo{name,iconUrl,description,trust 1-10} inside {certificates,totalCertificates} (collection-scoped count, not global); binary codes 21 (33-byte key) and 22 (length-prefixed attribute map) MUST use the defined encodings; forceRefresh/useContacts/overrideWithContacts/parallel are NOT standard arguments.
- Host responsibilities: Wallets must honor caller pagination for their declared collection, partition >32 issuers, and must not invent discovery response fields for UI convenience.
- Assumptions: Overlay acquisition, issuer partitioning, dedup/trust/pagination composition and defaults are host/wallet execution duties.
- Verdict: PARTIALLY_SATISFIED

## BRC-0189-R025
- Requirement: Discovery validation pipeline: before returning overlay identity as accepted a conforming wallet MUST apply current issuer policy+permission, acquire bounded evidence preserving received-vs-verified distinction, validate transaction evidence and authenticate output/subject-script/publication+issuer signatures and public decryptions, rebind results to the query (subject or declared matching profile), dedup before trust with source attribution, honor pagination, and perform current-reliance checks for any current claim — MUST NOT label unperformed checks complete; caches MUST respect network/profile/query/trust/source context and late responses MUST NOT overwrite newer selections.
- Host responsibilities: Wallets must compose the six steps before acceptance, keep received-vs-verified distinct, and must not cache trust decisions across policy changes.
- Assumptions: Provider acquisition, chain-tracker evidence validation, cache coherence and UI selection state are host duties.
- Verdict: PARTIALLY_SATISFIED

## BRC-0189-R026
- Requirement: Wallet serves user trust choices: a wallet implementing this profile MUST let users add/remove/change valid anchors and local associations without vendor partnership/issuer registration/registry inclusion, MUST carry out authorized supported operations per those choices without substituting vendor-preferred issuers or suppressing accepted contacts or making metadata services prerequisites, and adapters MUST honor explicit seekPermission false (permission error, no prompt-grant fabrication) vs true (normal user-choice path).
- Host responsibilities: Wallets must not require vendor/registry prerequisites for user-selected anchors and must surface honest errors instead of silently overriding user policy.
- Assumptions: Settings persistence, anchor management UI and permission prompting are host duties.
- Verdict: PARTIALLY_SATISFIED

## BRC-0189-R027
- Requirement: Trust anchors are certifier keys deliberately selected by the user (trust never established by search rank, key age, registry listing or self-claim); BRC-68 metanet.trust manifests (legacy babbage.trust) supply domain-attributed proposals whose selection is the user's decision and MUST NOT silently install replacement keys; direct entry/contacts remain available; conflated settings (certifier trust = provider selection = app permission) MUST be disclosed and authority kinds MUST NOT be inferred from one another.
- Host responsibilities: Hosts must treat manifests as proposals, never auto-install rotations, and disclose any settings coupling between certifier trust, providers and permissions.
- Assumptions: HTTPS manifest fetch, domain authentication and user selection UI are host duties.
- Verdict: PARTIALLY_SATISFIED

## BRC-0189-R028
- Requirement: Deployed weighted trust policy: with threshold trustLevel (1-2560) and <=256 distinct anchors (weights 1-10), for verified query-matching evidence: ignore unselected issuers, group by subject, dedup by (type,serialNumber,certifier), sum distinct selected issuer weights once per issuer per subject, qualify iff sum>=trustLevel, attach user metadata and order retained certificates by issuer weight descending; repetitions from one issuer add nothing, one issuer's certificate never attests another's fields (per-certificate attribution MUST be retained), and cached evidence must be recomputed after policy removal.
- Host responsibilities: Hosts must supply only signature-verified, query-bound evidence and must recompute decisions when policy changes (no cached Qualifies across anchor removal).
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0189-R029
- Requirement: Ambiguity and personal authority: an unknown identity (no accepted public description) is not proof of no legitimate holder; a user's direct saved association needs no third-party issuer permission and may take precedence in that user's context; when two accepted subjects share an attribute the wallet/application MUST preserve ambiguity rather than pick first/highest-ranked as unique owner.
- Host responsibilities: Applications must present multiple qualifying subjects for user disambiguation (contact, checked key, fresh authenticated conversation).
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0189-R030
- Requirement: Contacts: a contact associates a key with the user's own name/image/notes as a personal trust action the wallet MUST allow without demanding a third-party certificate first; a contact saved by Bob about Alice is Bob's local assertion (not Alice-signed), automatic network imports MUST NOT become authoritative contacts without deliberate user/application acceptance, and local attribution MUST be preserved on export/display rather than upgraded to third-party certification.
- Host responsibilities: Wallets must allow personal associations without certifier approval and must never auto-authoritative-import network results.
- Assumptions: Contact creation/consent UX and basket storage are host wallet duties.
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0189-R031
- Requirement: Encrypted contact record: one-satoshi signed PushDrop in basket 'contacts' with plaintext JSON {name nonempty<=500B, avatarURL<=2048B, abbreviatedKey<=256B, identityKey canonical lowercase SEC, optional badgeIconURL<=2048B, badgeLabel<=1000B, badgeClickURL<=2048B credential-free HTTPS (local HTTP exception), metadata bounded JSON (depth<=10, nodes<=2000, keys/object<=200, array<=1000, <=32KiB; whole plaintext <=64KiB; unknown top-level members rejected)}; random 32-byte Base64 keyID, BRC-100 [2,'contact'] self-counterparty encryption and signing child, exact script PUSH33(key) OP_CHECKSIG PUSH(ciphertext) PUSH(DER) OP_2DROP, reader MUST verify locking key+signature before decrypting; customInstructions exactly {keyID}; private lookup tag = 'identityKey '+hex(HMAC[2,'contact',keyID=subject hex,self](subject hex UTF-8)) and readers MUST still authenticate and check full identityKey.
- Host responsibilities: Hosts must preserve keyID+basket+key context in backup; readers must authenticate before decrypting and treat URLs/images as untrusted.
- Assumptions: Basket storage (BRC-46), entropy for keyID/IV, backup/migration of customInstructions are host duties.
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0189-R032
- Requirement: Contact CRUD and resolution: creation stores output+tag+basket+customInstructions together; reads verify signed envelope+key, authenticate, parse bounded JSON; update spends the authenticated old outpoint for a replacement (fresh IV, reused keyID in pinned profile), refuses ambiguous multi-output, MUST bind actual input to intended old outpoint; removal spends without replacement (pinned helper stops after one match; failed spends MUST NOT report success); reader loads <=1000 outputs with cache invalidation on save/remove; resolution: contacts opt-in (useContacts/overrideWithContacts, legacy wins), key hits may short-circuit/win in parallel, attribute sequential matches only name/identityKey case-insensitive equality (not metadata/'any'), parallel substitutes display for overlay subjects without unioning all contacts; injected ContactSource results are NOT BRC-52 certificates and MUST NOT be serialized into codes 21/22 or fabricated with signatures/serials.
- Host responsibilities: Hosts must bind update/removal spends to authenticated outpoints, refuse ambiguity, and keep local assertions typographically distinct from certificates across transports.
- Assumptions: Basket spend/create transactions, cache and resolution UI are host duties.
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0189-R033
- Requirement: Application journeys (embedded MUSTs): before presenting a search hit as an exact match the application MUST compare the attribute under the type's documented rules and MUST NOT select a payment recipient solely as first result; payment approval MUST bind displayed recipient, selected key, derivation and transaction; display SHOULD allow inspecting key and source (contact vs certificate); the wallet MUST permit personal-authority identification without vendor-issuer validation while still allowing separate certified-qualification requests.
- Host responsibilities: Applications must exact-compare before presenting matches, require explicit recipient selection under ambiguity, and bind payment derivation to the selected key.
- Assumptions: Journey composition (search->select->authenticate->pay) is application/wallet host logic.
- Verdict: PARTIALLY_SATISFIED

## BRC-0189-R034
- Requirement: Paymail/BRC-169 relationship: applications MAY retain Paymail/ecosystem handles as inputs but MUST disclose the additional namespace authority and MUST NOT treat success in one namespace as blanket acceptance of unrelated claims; discovery SHOULD prefer existing identity capabilities over requiring another naming system.
- Host responsibilities: Applications must disclose Paymail/BRC-169 domain authority and must not generalize one namespace's success to unrelated claims.
- Assumptions: Namespace authority disclosure is application policy/documentation.
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0189-R035
- Requirement: BRC-184 registration requests: before publishing the operator MUST inspect existing records for exact identifiers and correct/update rather than imply new allocation; author/operator overlap MUST be disclosed; tm_identity/ls_identity MUST NOT be published as invented ProtoMap tuples; historical 'username' field spelling MUST be preserved as distinct (inspect existing records, do not silently rename signed fields); registrations remain descriptive metadata — never wallet permission, issuer trust, exclusivity or signed-schema changes; the ten exact ProtoMap tuples, contacts BasketMap and four CertMap types/fields are requested descriptions, not on-chain claims until published.
- Host responsibilities: Operators must inspect-before-publish, disclose overlap, and keep metadata descriptive; wallets must never treat registry presence as trust.
- Assumptions: Registry submission/publication and review-thread disclosure are operator process duties.
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0189-R036
- Requirement: Test vectors and acceptance cases: §16.1 synthetic fixture (fixed keys/IVs test-only, MUST NOT be used for real accounts) with certificate binary lengths/hashes, derived signing key, master/verifier/anyone wrapper ciphertexts, publicRevelation payload/script/revelationID hashes, contact ciphertext/script/tag and issuance serial — expected: issuer signature verifies, master keys decrypt for intended parties, scalar-4 reveals only name, anyone reveals only email, subject+contact field signatures verify, both parties derive the same serial, public payload does not reveal name; §16.2 identity/lookup cases and §16.3 trust/contact-resolution rows are deterministic conformance cases.
- Host responsibilities: Hosts must never use §16.1 scalars/IVs for real accounts (test-only material).
- Assumptions: Live-service submission is explicitly unnecessary per L946; vectors are offline conformance material.
- Verdict: PARTIALLY_SATISFIED

## BRC-0189-R037
- Requirement: Compatibility boundaries (§17.2) implementers MUST retain: documented field ordering/preserved signed bytes (no silent normalization), verify before assuming non-issuer revealer support, honor documented discovery permission behaviour, actual pagination semantics (not cache-key-only, >32 issuers partitioned), declared search profiles, separation of signature/BEEF/withdrawal/revocation current-state checks, no synthetic-contact-as-certificate serialization, presentation heuristics != signed assertions, and honest SocialCert scope (disabled-revocation sentinel is not a revocation service); conformance claims MUST identify release, profile, role and remaining differences.
- Host responsibilities: Hosts making conformance claims must name release/profile/role/differences.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0189-R038
- Requirement: Security/privacy/continuity: wallets/applications MUST maintain boundaries between cryptographic evidence, attributed claims, user trust and permission (valid issuer signature != claim true; subject field signature != informed consent); metadata/display/URLs/images MUST be treated as untrusted without code execution; backups need key continuity + certificates/master keyrings + contact evidence/derivation metadata + publication history; failing providers MUST NOT become universal identity failure and continuity to a new key requires explicit trust re-establishment.
- Host responsibilities: Hosts must implement scoped permissions, understandable publication/disclosure consent, untrusted-content rendering, and backups preserving certificates/keyrings/contact derivation data.
- Assumptions: (none)
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0190-R002
- Requirement: Every condition that is on must pass (conjunction, no OR across types); a condition that is on but not yet configured admits; where a manifest states at least one condition admission is self-service without approval, while stating none entitles nobody to join.
- Host responsibilities: Room client must parse the manifest, map absent/off/on-but-unconfigured correctly, and join self-service when a condition is stated.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0190-R003
- Requirement: The manifest MUST be readable by anyone who can see the room exists, including failing readers; it MUST NOT enumerate the identities it admits; and a change to it is reported in the room.
- Host responsibilities: Host/room client must serve the signed manifest to any reader who can see the room, never embed admittee lists in it, and post/report every manifest change in the room.
- Assumptions: (none)
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0190-R004
- Requirement: A manifest carries the required fields version=1, counter, signedAt (block height), room (room:<domain>/<local>) and holder, plus optional effectiveFrom, replaces, burn, successor, dormantAfter and condition objects, with ungateBurn (decimal string) required while any condition is on.
- Host responsibilities: Host parser must validate required/conditional fields before calling Bend admission; Bend must not be cited as validating the full section 2.1 shape.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0190-R005
- Requirement: Condition shapes are token/vouch/renounce/quorum/timelock/fee/roles with mode any/all where a field holds more than one entry (defaults per gate type), minimums/shares/fees keyed by canonical <protocol>:<id>, timelock minimum in satoshis and blocks as a count, roles weights in satoshi-blocks, and source as a non-authoritative hint; thresholds are decimal strings compared as decimals always, and the manifest is RFC 8785 canonicalised before signing.
- Host responsibilities: Host must RFC 8785-canonicalise before signing/verifying, apply per-gate mode defaults, canonical asset keying, and treat source strictly as a hint.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0190-R007
- Requirement: A room identifier is room:<domain>/<local> with uniqueness from the holder-controlled domain; an asset is named by a (protocol,id) pair (registered: 1sat origin outpoint, bsv21 token id), an unregistered protocol yields indeterminate rather than failing the reader, and an asset MUST NOT be identified by display name (names are shown resolved from the reference).
- Host responsibilities: Host parser/resolver must enforce room:<domain>/<local> and (protocol,id) references, return indeterminate for unregistered protocols, and resolve display names from references only.
- Assumptions: (none)
- Verdict: UNASSESSED

## BRC-0190-R008
- Requirement: A manifest is signed over its canonical form by the holder named in the manifest it replaces (or, for the first manifest, the holder in the room creation record) and by nobody else; a derived admin and an acting admin under section 7.4 cannot change a manifest.
- Host responsibilities: Host must resolve the predecessor/creation holder, verify only under that key, and refuse manifest signing by derived/acting admins.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0190-R009
- Requirement: A client MUST verify the signature before evaluating and MUST treat a manifest failing verification as indeterminate rather than absent; the counter must exceed the highest already accepted for that room.
- Host responsibilities: Host must verify before evaluating, pass the true verification result, and persist the highest accepted counter per room.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0190-R010
- Requirement: A room creation record states whether the room carries a manifest (served none for such a room is indeterminate), and a client that has accepted a manifest never afterwards treats the room as ungated without a later signed manifest turning the conditions off.
- Host responsibilities: Room client must persist accepted-manifest state and creation-record manifest assertion, and return indeterminate (never ungated) on unjustified absence.
- Assumptions: (none)
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0190-R011
- Requirement: A change excluding a current participant (or demoting one via raised role thresholds) takes effect only with effectiveFrom at least 1008 blocks beyond signedAt, is reported when signed, shows affected participants they are affected, and until then the replaced manifest continues to decide; heights, not wall-clock times, are the reference.
- Host responsibilities: Host must classify changes per section 2.5, select predecessor until effectiveFrom, report at signing, and warn affected participants.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0190-R014
- Requirement: A pending manifest carries replaces (digest of its predecessor); a client holding no predecessor fetches it or returns indeterminate; at most one change may be pending, and signing a new manifest replaces any pending one and restarts its notice.
- Host responsibilities: Host must fetch missing predecessors or return indeterminate, enforce single-pending semantics, and restart notice on replacement.
- Assumptions: (none)
- Verdict: UNASSESSED

## BRC-0190-R015
- Requirement: A manifest with any condition on declares ungateBurn; turning conditions off references a provably unspendable output worth at least the declared amount, verified before acceptance and indeterminate where unverifiable; the amount may be raised immediately, lowering follows the notice rule.
- Host responsibilities: Host must require declared ungateBurn while any condition is on, verify the burn before accepting ungating, and return indeterminate when unverifiable.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0190-R016
- Requirement: Two conforming clients evaluating the same manifest against the same reader from the same facts MUST reach the same verdict; conditions evaluate in order ban, renounce, vouch, quorum, holding, timelock, fee with the first failure reported, and an unobtainable fact yields indeterminate as its own state.
- Host responsibilities: Hosts must supply facts evaluated at the same height/state for the determinism clause to bite cross-client.
- Assumptions: (none)
- Verdict: SATISFIED

## BRC-0190-R017
- Requirement: Gates evaluate current standing, not standing at joining; a cached verdict does not outlive the shortest ttl of its resolutions and does not exceed five minutes without a ttl; a cache is discarded on a BRC-169 section 4.4 key change.
- Host responsibilities: Room client must bound verdict caching by shortest resolution ttl (max five minutes without ttl) and discard on reader key change.
- Assumptions: (none)
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0190-R019
- Requirement: Quantities are only ever the reader's own: evaluating for another person (roster, picker, preview, export) MUST NOT display, log or export any quantity or derived bar/shortfall, though a qualitative reason may be shown; and a client MUST NOT report a verdict, or that one was computed, to the room or any ecosystem host.
- Host responsibilities: Hosts must evaluate third parties with for_self=False, never log/export quantities, and never report verdicts or their computation to rooms/hosts.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0190-R020
- Requirement: Where a reader acts through a BRC-169 delegate, the gate is evaluated against the principal; a delegate's holdings/vouches/statements never substitute in either direction, a delegate exercises no capability beyond its principal's roles and certificate scope, and its actions are attributable to both.
- Host responsibilities: Room client must resolve delegation to the principal, evaluate only principal facts, and cap delegate capabilities by roles intersect certificate scope.
- Assumptions: (none)
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0190-R021
- Requirement: A holding gate names a contract (not an item), sets a minimum only for fungible assets, renders minimum zero as any holding, defaults several assets to any, and may show which item/register entry satisfies the gate.
- Host responsibilities: Indexer/client must supply per-contract holdings (confirmed outputs at declared holding keys) and any/all/minimum semantics; Bend should gain the pure predicate.
- Assumptions: (none)
- Verdict: UNASSESSED

## BRC-0190-R022
- Requirement: Holding keys are published by the holder alongside the handle (BRC-169 section 5.1); the declaration MUST be signed in both directions (identity key naming the holding key, holding key naming the handle); clients should offer a dedicated holding key and warn that declaration publicly attributes outputs at that key.
- Host responsibilities: Holder/client must publish holdingKeys at resolution, construct both directional statements naming the counterpart, and offer dedicated keys with the permanence warning.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0190-R023
- Requirement: An indexer is a witness, not an authority: a client MUST NOT treat a named indexer authoritative (source is a hint; prefer one's own), returns indeterminate when no trusted indexer is reachable, bounds lag by section 3.2, and does not count unconfirmed transfers as holdings.
- Host responsibilities: Client must prefer its own indexer, treat manifest source only as a hint, require confirmed outputs, and return indeterminate when no trusted indexer is reachable.
- Assumptions: (none)
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0190-R024
- Requirement: A vouch gate counts only attributed BRC-52 attestations with a peer certifier resolvable to a handle (binding attestations do not count), named handles resolve shown (confusability rules apply), several handles default to any; attestation discovery SHOULD be served at the resolution endpoint, manifest source is a fallback, and reaching neither endpoint nor source yields indeterminate, not 'nobody vouched'.
- Host responsibilities: Ecosystem should serve attestation outpoints+certifiers at resolution; client must fall back to manifest source and return indeterminate when neither is reachable.
- Assumptions: (none)
- Verdict: UNASSESSED

## BRC-0190-R025
- Requirement: A renounce gate admits by default and closes on a statement against the reader by any named handle (default any); only attributed statements gate and the reader is told which handle blocked them; an unreachable source does NOT make it indeterminate (it admits, while saying the check did not complete).
- Host responsibilities: Client must search attributed statements only, name the blocking handle, and on unreachable source admit while disclosing the incomplete check.
- Assumptions: (none)
- Verdict: UNASSESSED

## BRC-0190-R026
- Requirement: A quorum gate requires at least N distinct handles' attestations about the reader, counted once per signing key (never per attestation), optionally requiring distinct ecosystems computed from handle domains, with discovery subject to section 4.2.
- Host responsibilities: Client/indexer must supply discoverable attestations; Bend should gain once-per-signing-key (and optional distinct-ecosystem) counting.
- Assumptions: (none)
- Verdict: UNASSESSED

## BRC-0190-R027
- Requirement: A timelock gate requires both minimum locked satoshis and minimum remaining blocks, measured forward from current tip to unlock height (decaying), compared as decimals; expired locks contribute nothing and MUST NOT be counted; multiple locks sum amounts and sum per-lock amount-by-duration weights (never the product of extremes).
- Host responsibilities: Indexer must report genuine encumbrance and unlock heights for confirmed locks at declared keys; client must not count expired locks.
- Assumptions: (none)
- Verdict: UNASSESSED

## BRC-0190-R028
- Requirement: Clients should tell timelock readers locks cannot be shortened or moved by room/client, recommend terms beyond the minimum and multiple staggered locks, and show each unlock height (blocks and day estimate) and the height at which weight falls below each held rung.
- Host responsibilities: Lock-creating client must warn term cannot be shortened, recommend staggered locks beyond the minimum, and show unlock/fall-below heights.
- Assumptions: (none)
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0190-R029
- Requirement: A ban (no manifest entry, applying to every room) is an attributed room-scoped statement in the room's own record; only statements scoped to this room count; indeterminate where ban status cannot be determined from a partial/unreachable record; a later signed lift by a role that could impose it supersedes the ban and nothing is deleted.
- Host responsibilities: Room client must read its own record, scope-filter statements, return indeterminate on partial records, and apply later-signed lifts without deleting history.
- Assumptions: (none)
- Verdict: UNASSESSED

## BRC-0190-R030
- Requirement: A fee requires a holding minimum (discarded without one), is denominated in the minimum's asset, carries a BRC-218 period, names its recipient handle resolved/displayed as a payee, discloses amount+period+recipient together before commitment, is never offered on a timelock condition, and is not a BRC-169 toll.
- Host responsibilities: Configuration client must enforce minimum coupling and same asset, resolve/display recipient, disclose amount+period+recipient together, and refuse fee on timelock.
- Assumptions: (none)
- Verdict: UNASSESSED

## BRC-0190-R031
- Requirement: A room cannot pull a fee (non-payment only stops rendering; a settled period is unaffected by later raises); a fee payment MUST be identifiable as this room's fee for this period via BRC-65 labelling; where payments to the recipient cannot be enumerated the condition is indeterminate rather than failing; the first period is settled as part of joining.
- Host responsibilities: Wallet/payment labelling must bind room+period (BRC-65); client must settle first period at joining and use indeterminate when payments cannot be enumerated.
- Assumptions: (none)
- Verdict: UNASSESSED

## BRC-0190-R032
- Requirement: A failing reader still sees the room exists with its name and participant number (not list, messages or derivatives), is told which requirement they miss with their own arithmetic (indeterminate presented as such), sees the whole rule and any roles ladder with per-condition status, and sees their own rung/next rung inside the room; any satisfying action offered passes BRC-218 section 4 confirmation.
- Host responsibilities: Room client must show existence/name/count to failing readers, whole-rule and ladder status, own rung position, and route satisfying actions through BRC-218 confirmation.
- Assumptions: (none)
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0190-R033
- Requirement: Roles are only member/mod/admin, never assigned by naming an individual, derived from an existing gate condition via rarity band (cumulative threshold, contract ordering), amount/share, explicitly-configured named entities, quorum attestation count (same distinctness), or lock weight (summed satoshi-blocks); strongest role wins, roles re-evaluate with the gate, and demotion is told directly while only the qualitative role may be shown.
- Host responsibilities: Contract/indexer must publish band ordering and supply; client must derive roles per configured mapping and tell demoted participants directly.
- Assumptions: (none)
- Verdict: UNASSESSED

## BRC-0190-R034
- Requirement: Member reads/posts, mod also deletes/bans members, admin also bans mods/closes the room (manifest custody excluded); banning is strictly downward never sideways, custody is not a rank (holder may act on any participant and cannot be acted on); deletion leaves a removal record; a ban is an attributed room-scoped statement (subject told by whom, not portable to renounce elsewhere, liftable by any imposing role); closing is a signed statement rendering the room closed with history readable.
- Host responsibilities: Room host/client must execute only downward bans, record attributed scoped ban statements with author/time, leave deletion tombstones, and honour signed closures without deleting history.
- Assumptions: (none)
- Verdict: UNASSESSED

## BRC-0190-R035
- Requirement: Absolute thresholds are uncapped; share-of-supply thresholds cap the privileged population using the contract's published total supply (never participant holdings; not for unbounded/unknowable supply) with exact integer comparison held*100 >= threshold*supply and indeterminate (no absolute fallback) when supply/bands are unreadable; rarity bands cap cumulatively (band-and-above) and ceilings are shown at configuration; lock weight caps nothing and rooms must be told so at configuration.
- Host responsibilities: Indexer must publish total supply and cumulative band populations; configuration UI must show ceilings and warn lock weight is uncapped.
- Assumptions: (none)
- Verdict: UNASSESSED

## BRC-0190-R036
- Requirement: The holder is an admin regardless of derivation and is exempt from the room's gates (shown as custody, not qualification); a client warns before applying a manifest under which no current participant qualifies; where the holder is not a participant and nobody derives admin, the acting admin is highest derived role, then earliest attributable message, then lowest identity key as unsigned integer, and acting admins still cannot change the manifest.
- Host responsibilities: Client must show holder as custody, exempt holder from gates, warn on no-qualifier manifests, and apply the specified acting-admin order.
- Assumptions: (none)
- Verdict: UNASSESSED

## BRC-0190-R038
- Requirement: Rotating an identity key does not move holdings at unchanged holding keys or zero a reader's holdings (the signed declaration goes stale, not void); genuine rotation (old-key handover signed, ecosystem reissue, or prior attestors' quorum attesting the new binding) may carry standing forward, preferring attestor quorum for valuable gates, while a reassigned handle must not inherit standing.
- Host responsibilities: Resolver/client must detect key changes, gather handover/reissue/attestor evidence per room policy, and re-verify declarations under the new key before carrying standing.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0190-R039
- Requirement: A manifest may name one successor with dormantAfter blocks; after that much holder silence the successor may sign a custody-transfer manifest under the ordinary notice/reporting rules, and any holder signature resets the clock; voting and host reassignment are rejected alternatives; clients should prompt for a successor when a room is gated.
- Host responsibilities: Room client must track holder signing heights, enforce dormantAfter+notice on succession, and prompt for a successor at gating time.
- Assumptions: (none)
- Verdict: UNASSESSED

## BRC-0190-R040
- Requirement: A gate decides only what a conforming client renders: it does not encrypt, authenticate, or constrain non-conforming clients; send enforcement belongs to the identity's messagebox (BRC-169 section 8), and confidentiality requires keyed contents, which is out of scope and not a substitute gate.
- Host responsibilities: Clients must word gates as conforming-client rendering rules only; rooms needing confidentiality must key contents separately (out of scope here).
- Assumptions: (none)
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0190-R041
- Requirement: Gate choice guidance (leave reach/small/family/one-person/confidential/openable-archive/liquidity-poor rooms ungated; gate on a fact never a feeling; suitability table by room type) is advisory for whoever configures a room.
- Host responsibilities: Configuration UI should surface section 10 unsuitable-room warnings and the timelock-exit/wealth-drift consequences before gating.
- Assumptions: (none)
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0190-R042
- Requirement: Stake (custodial half), tenure, proof-instead-of-lookup admission, and recency are explicitly not specified here; any future proof-based candidate MUST have transparent setup, render-time-cheap verification, a carried chain height, and a specified lapse behaviour.
- Host responsibilities: Future proof-gate hosts must meet transparent-setup, cheap-verification, height-carrying and lapse requirements before claiming conformance.
- Assumptions: (none)
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0190-R043
- Requirement: A minimal implementation supports section 4.3 (renounce) with sections 2, 3, 4.6 and 6; section 4.6 (ban) is not optional in any implementation.
- Host responsibilities: A minimal room client must add renounce evaluation, ban enforcement, and section 6 disclosure on top of Bend primitives before claiming the floor.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0192-R001
- Requirement: Shared scalar definitions: Hex32 is exactly 64 lowercase hex chars; Identity is a valid compressed secp256k1 key as 66 lowercase hex; Bytes is canonical RFC 4648 base64 with required padding and no whitespace; U64 is a decimal string 0|[1-9][0-9]* up to 18446744073709551615 with exact checked arithmetic; U32 is a JSON integer 0..4294967295; times are U64 whole Unix seconds; expiry is exclusive (expired when now >= expiresAt).
- Host responsibilities: Hosts must enforce Hex32/Identity text shape, canonical base64, and U64 decimal spelling at the JSON boundary; Bend enforces byte length/domain and checked arithmetic.
- Assumptions: Host JSON/base64 layer preserves the §1 text grammars before constructing Bend records; Bend validates the binary carriers.
- Verdict: PARTIALLY_SATISFIED

## BRC-0192-R002
- Requirement: JSON MUST be UTF-8 without duplicate property names, non-finite numbers or unpaired surrogates; new-protocol numbers MUST be safe integers; protocol objects are recursively closed (only defined fields, including nested union members); extensions use an extensions object keyed by absolute IRIs with duplicate-free critical present in it; unknown non-critical extensions are retained on relay of signed objects but not interpreted, unknown critical fail unsupported; missing and null are distinct, null only where specified.
- Host responsibilities: Host JSON layer must enforce UTF-8, duplicate-key, surrogate, safe-integer, and closed-object rules and map JSON to typed records with extensions/critical preserved; Bend packet parser covers only part of this and is not connected to 192 types.
- Assumptions: The overlay_sessions packet parser is the intended shared §1/§9 parser for the packet family (LAWS comments at 8351-8406 cite BRC-192 §1/§9).
- Verdict: PARTIALLY_SATISFIED

## BRC-0192-R003
- Requirement: For packet type T and body B: preimage(T,B) = UTF8("BRC-OUTPUT/1/" + T) || 0x00 || UTF8(JCS(B)) and digest is lowercase hex SHA-256 of the preimage, excluding only the enclosing signature; signed packets {body, signature: Bytes} carry a complete BRC-77 signature over the preimage with the anyone verifier, and both cryptography and signer role must be verified (identity authentication alone confers no application authority); extension IRIs must never be resolved as executable code or trusted schemas.
- Host responsibilities: Hosts must produce/verify JCS with RFC 8785 (UTF-16 key order, ECMAScript serialization) before calling packet_preimage; generic sorted JSON is not a substitute (§9).
- Assumptions: Host supplies RFC 8785 JCS bytes for the body; Bend supplies preimage construction and signature/role verification.
- Verdict: PARTIALLY_SATISFIED

## BRC-0192-R004
- Requirement: Chain/Outpoint/Partition/Scope/Evidence record shapes as specified; unconstrained strings MUST be nonempty UTF-8 of at most 1024 encoded bytes; network is an application-configured namespace (not sender-selected) with genesis hash separating like-named chains; outpoint equality compares chain/network/genesis/txid/outputIndex; epochs and access ids are opaque (access never a credential); the local partition comes from trusted configuration and MUST NOT be accepted from a remote payload.
- Host responsibilities: Trusted adapter/host must enforce string bounds, configure network/partition locally, and compare entire scopes against the established session (§8, R026).
- Assumptions: Partition provenance is trusted-adapter supplied (Provenance record, lines 233-234); Observation carries no partition field, so by construction a payload cannot set it.
- Verdict: PARTIALLY_SATISFIED

## BRC-0192-R005
- Requirement: A source delivers Observation {id, scope, kind, payload}; id is unique within its scope epoch and stable on replay; the runtime adds local receipt time, partition, adapter identity and authenticated peer evidence, and a payload cannot set those trusted fields.
- Host responsibilities: Adapter must stamp receipt time/partition/adapter/peer evidence itself and must never copy them from payloads.
- Assumptions: Trusted adapter binds Provenance at receipt; sources honour id uniqueness/stability.
- Verdict: PARTIALLY_SATISFIED

## BRC-0192-R006
- Requirement: Supported kind/payload pairs are exactly: output{evidence, context?}, spend{previous, spendingTxid, beef}, withdraw{outpoint, reason}, assessment-invalidated{contextId, reason}, proposal{SignedProposal} (BRC-194), proposal-state{service, policy, channel, proposalId, state}, proposal-remove{service, policy, channel, proposalId, reason}; context is opaque provider data (standard legacy-lookup-context-json-v1 schema carries raw UTF-8 JSON bytes, never reinterpreted); a source output asserts only its own collection membership and withdraw removes only that source's assertion (neither implies a spend); the same output from two hosts has two receipts and one output identity, while application objects have a third domain identity.
- Host responsibilities: Adapters must preserve opaque context bytes and the standard schema's JSON semantics without reinterpretation; domain projectors own the third (application-object) identity.
- Assumptions: BRC-194 proposal kinds belong to the overlay_sessions/proposal boundary; §2's table nevertheless makes them 192 observation kinds.
- Verdict: PARTIALLY_SATISFIED

## BRC-0192-R007
- Requirement: Deduplication keys are (partition, scope, id): identical replay is a no-op; reusing the key with different normalized observation bytes is equivocation — preserve the conflicting claim in bounded quarantine, invalidate that source's continuity and require recovery; a forged remote receipt must not overwrite trusted provenance; evidence variants are separately keyed by digest of exact BEEF bytes and one rejected variant MUST NOT poison the outpoint or block a later valid variant.
- Host responsibilities: Runtime/store must quarantine equivocations boundedly, invalidate source continuity, require recovery, and key evidence variants by BEEF digest without poisoning outpoints.
- Assumptions: Host compares normalized observation bytes for the equality decision; Bend typed equality stands in.
- Verdict: PARTIALLY_SATISFIED

## BRC-0192-R008
- Requirement: Evidence.txid selects the asserted target: the assembler MUST locate that transaction, derive its txid from raw bytes, verify the output index, and supply a target-specific BEEF candidate; an Atomic BEEF target MUST equal the assertion and MUST NOT silently use the last transaction of an aggregate wallet bundle; txid-only references stay unresolved until bytes arrive; retrieval follows configured bounded adapters, never arbitrary URLs from a receipt.
- Host responsibilities: Assembler/adapter must locate the asserted transaction (never default to last-in-bundle), keep txid-only references unresolved, and fetch dependencies only via configured bounded adapters.
- Assumptions: Caller ChainView/PackagePolicy are the trusted verification context; BEEF parsing/SPV soundness is inherited from BRC-9/62/95 modules.
- Verdict: PARTIALLY_SATISFIED

## BRC-0192-R009
- Requirement: The verifier accepts an evidence candidate with an immutable VerificationContext (caller chain-view id, verification policy digest, cancellation signal) and returns verified/invalid/unresolved/limited/cancelled/context-changed; only verified introduces transaction-derived facts, and a verified creation transaction does not establish that its output is unspent or domain-relevant.
- Host responsibilities: Runtime must thread an immutable VerificationContext (view/policy/cancellation) through jobs and map results to the six statuses; cancelled/context-changed work must not publish facts.
- Assumptions: Caller supplies a ChainView and PackagePolicy as the de-facto context; immutability is caller's discipline.
- Verdict: PARTIALLY_SATISFIED

## BRC-0192-R010
- Requirement: Currentness is a separate assessment (unknown/reported-unspent/spent/conflicted/stale): spent requires a verified spending transaction plus the application's acceptance policy; reported-unspent retains provider and scope; two conflicting unconfirmed spends remain representable; confirmation placement records block hash/height and can be invalidated by a changed chain view; no fixed confirmation count is imposed.
- Host responsibilities: Runtime must produce spent only from verified consuming evidence meeting policy, retain placement/conflicts, and invalidate placement on view change.
- Assumptions: Verifier results (R009) and policy are supplied by the runtime; Currentness gates assume honest evidenceIds.
- Verdict: PARTIALLY_SATISFIED

## BRC-0192-R011
- Requirement: An assessment is usable only in its partition, policy and chain view; late results from an older view MUST NOT overwrite current-view assessments; changing view invalidates affected assessments before publishing new projections; immutable raw transaction facts may be reused but placement/currentness cannot be reused without reassessment; wall-clock freshness is not blockchain finality.
- Host responsibilities: Runtime must compare partition/policy/view/generation before publishing or overwriting assessments, invalidate on context change atomically, and never treat wall-clock age as finality.
- Assumptions: VerificationContext (R009) would carry the view identity assessments must bind to.
- Verdict: INDETERMINATE

## BRC-0192-R012
- Requirement: A domain projector interprets scripts/controllers/lineage/application rules over a coherent accepted revision, producing records plus explicit conflicts/unresolved dependencies; it MUST be deterministic for the same accepted inputs, domain policy and context; domain rejection is not Bitcoin-transaction invalidity; successor selection, membership epochs, post permissions and vote uniqueness belong to the domain/protocol layer.
- Host responsibilities: Application projector must be deterministic over (accepted inputs, policy, context), emit explicit conflicts/unresolved, and keep domain rejection distinct from tx invalidity.
- Assumptions: Each application supplies its own projector; BRC-192 standardizes only its input coherence and determinism contract.
- Verdict: INDETERMINATE

## BRC-0192-R013
- Requirement: Ports must preserve behaviour/outcomes across language bindings (methods may be renamed). Source.open returns a bounded async iterator of SourceBatch retaining indivisible groups ingress->projection; coverage records scope, phase (snapshot/live/finite), status (partial/complete/reset-required/unavailable/limited) and checkpoint; a complete finite response describes only that invocation (not network completeness or finality); durable checkpoints additionally follow BRC-193.
- Host responsibilities: Source adapters must deliver bounded batches preserving group indivisibility and honest coverage status; durable sources must additionally satisfy BRC-193.
- Assumptions: Async/iterator behaviour is host runtime scope; Bend pins the batch/group/coverage algebra.
- Verdict: PARTIALLY_SATISFIED

## BRC-0192-R014
- Requirement: KnowledgeStore.commit(expectedRevision, mutation) atomically persists receipts, evidence refs, membership changes, invalidations, pending verification work and checkpoint advancement; revisions are strictly increasing local U64; mismatched revision is conflict with no partial write and success returns the revision; ambiguous storage results resolve via the mutation's stable idempotency key, never by assuming failure; read(revision) gives a coherent snapshot or revision-unavailable; watch(afterRevision) gives ordered coherent changes or explicit reset; a memory adapter declares volatile durability and MUST NOT advertise restart recovery.
- Host responsibilities: Store implementers must persist atomically, serve coherent read/watch or explicit reset, resolve lost results via getMutation, and declare durability honestly.
- Assumptions: StoreState record list models the durable journal; host storage must provide real atomicity/durability.
- Verdict: PARTIALLY_SATISFIED

## BRC-0192-R015
- Requirement: Projector.apply commits projection and checkpoint together (or replayable idempotent work); a failed projection cannot be marked current; consumers see both knowledge and projection revisions so lag cannot masquerade as latest; rebuild uses retained evidence/domain history or explicitly requests a fresh snapshot; retention MUST preserve unresolved work, source fences and paid obligations, otherwise reset/unsupported.
- Host responsibilities: Host projector/store must commit projection+checkpoint atomically (or idempotently), expose lag, and preserve retention obligations or reset explicitly.
- Assumptions: Projection is application/host composition over AcceptedInput (R029).
- Verdict: INDETERMINATE

## BRC-0192-R016
- Requirement: ActionPort.request is invoked only by an authorized application workflow; observing, verifying, projecting or replaying MUST NOT automatically sign, internalize, pay, broadcast or change wallet permissions; automatic domain actions need separately granted authority and durable idempotency records; the runtime does not create a second wallet.
- Host responsibilities: Runtime hosts must gate every wallet action behind authorized workflow invocation and durable idempotency, never side-effects of ingestion.
- Assumptions: Wallet authority remains with the BRC-100 wallet; the runtime is an observer/projector only.
- Verdict: PARTIALLY_SATISFIED

## BRC-0192-R017
- Requirement: Overlay adapter: retain per-host receipts before union/deduplication; finite BRC-24 and progressive multi-host results MUST declare weaker continuity (BRC-193 required for replayable live claims); callback APIs without awaited backpressure need a bounded ingress queue where overflow reports limited and triggers reconciliation, never silently dropping data while advancing a checkpoint.
- Host responsibilities: Overlay adapter must keep per-host receipts pre-union, declare finite/progressive weakness, bound ingress with limited+reconciliation on overflow, and never advance checkpoints over dropped data.
- Assumptions: Overlay/BRC-24 transport is host scope; Bend pins receipt/group algebra only.
- Verdict: INDETERMINATE

## BRC-0192-R018
- Requirement: Wallet adapter uses BRC-100 listOutputs with baskets/tags/permissions and aggregate BEEF; offset pagination is not an atomic snapshot (concurrent mutations need repeated reconciliation or a wallet change capability); an absent row alone is not a spend; switching accounts closes sources, cancels work and partitions cached/private data before exposing the new account.
- Host responsibilities: Wallet adapter must reconcile paginated results, never infer spends from absence, and fence/cancel/partition on account switch before exposing the new account.
- Assumptions: Wallet basket/tag/permission semantics are as assessed under BRC-046/BRC-100.
- Verdict: INDETERMINATE

## BRC-0192-R019
- Requirement: Direct-delivery adapter (MessageBox/NFC/peer exchange): receipt identity, sender authentication and delivery acknowledgement are distinct from evidence validity; acknowledgement issues only after durable receipt (or an explicitly declared volatile policy); delivery supplies no exhaustive-collection claim.
- Host responsibilities: Delivery adapter must ack only after durable receipt (or declared volatile policy) and must not conflate delivery/authentication with evidence validity or completeness.
- Assumptions: Transport authentication (BRC-103 or configured) is established by the host channel, never by payload inspection.
- Verdict: INDETERMINATE

## BRC-0192-R020
- Requirement: Private-state adapter decrypts only within an authorized partition after validating the output/controller binding; client-encrypted participant state and a private overlay holding a seller key are distinct trust models; membership epochs, late-write reconciliation and ephemeral presence/typing do not become Bitcoin consensus by entering the runtime.
- Host responsibilities: Private-state adapter must validate partition authorization and output/controller binding before decrypting, and must keep off-chain state semantics out of Bitcoin currentness (R010/R039).
- Assumptions: Partition authorization and controller binding are established by the trusted adapter/wallet, never by the private payload itself.
- Verdict: INDETERMINATE

## BRC-0192-R021
- Requirement: Every adapter declares maximum batch bytes, observations, pending bytes, verification concurrency, dependency work, retained history and deadline; configuration MUST be finite and validated before opening a source; ingress bytes are charged before parsing nested content; verification failures are isolated per candidate unless batch integrity is invalidated; cancellation releases resources and prevents further publication from the cancelled context while committed durable facts remain.
- Host responsibilities: Adapters must declare and validate finite limits before opening, charge ingress before nested parsing, isolate candidate failures, and implement cancellation that stops publication.
- Assumptions: Adapter limits are negotiated/host configuration; Bend can only check declared finite values once a config type exists.
- Verdict: PARTIALLY_SATISFIED

## BRC-0192-R022
- Requirement: Common errors are invalid, unsupported, unauthorized, conflict, equivocation, limited, unavailable, expired, reset-required, cancelled and context-changed; retryability is explicit; budget exhaustion is never reported as invalid cryptographic evidence; scheduling across sources MUST prevent one slow/busy host from indefinitely starving others.
- Host responsibilities: Hosts must map outcomes to the common-error set faithfully, mark retryability, keep budget exhaustion distinct from invalid evidence, and schedule sources fairly.
- Assumptions: Module taxonomy is a local refusal vocabulary mapped onto the common-error set by hosts.
- Verdict: PARTIALLY_SATISFIED

## BRC-0192-R023
- Requirement: Compatibility: existing SDK exports, BEEF formats, lookup defaults, wallet calls and domain token formats remain unchanged; new runtime interfaces SHOULD live above the SDK with optional storage/UI/transport adapters; replacing a database or UI framework MUST NOT change receipt identity, replay, authorization or projection semantics; GASP (BRC-183) synchronizes providers but is not a substitute for the application contract.
- Host responsibilities: Runtime implementers must keep storage/UI replaceable without semantic drift and must not substitute GASP sync for the §2-§10 contract.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0192-R024
- Requirement: Conformance: a conforming runtime MUST exercise two independent source adapters and a restart-capable store over duplicate receipts, two-hosts-one-output, bad-then-valid evidence, alternate BEEF proofs, aggregate target selection, unrelated withdrawal, verified spend+successor in one revision, conflicting spends, context changes during verification, projection failure/rebuild, queue overflow, cancellation, restart, account switching, missing dependencies, and cursor advancement only after durable work; volatile implementations may claim only narrower port conformance, never durable conformance.
- Host responsibilities: Runtime implementers must run the full §7 trace suite on a real two-adapter restart-capable deployment before claiming conformance.
- Assumptions: The qualification guide at overlays/media/0192-0199/README.md distinguishes representation/behavioral/qualification tiers; only the first is evidenced for Bend.
- Verdict: PARTIALLY_SATISFIED

## BRC-0192-R025
- Requirement: Structural port contract (§8): ChainView, VerificationContext, Provenance, EvidenceCandidate, TransactionFact, VerificationResult, Currentness, SourceGroup, Coverage, SourceBatch, Mutation, StoreRevision, CommitResult, AcceptedInput and Projection types as specified, with variant ID = SHA256(decoded BEEF), fact ID = digest("transaction-fact",{chain,txid}), assessment ID = digest("assessment", bodyWithoutId) in distinct namespaces; same txid with different raw bytes is an integrity failure; source-reported unspent requires source origin + exact scope + expiry; spent requires evidence consuming the named outpoint; absence/unspent assertions never establish a spend; context-changing assessments use new IDs without mutating history.
- Host responsibilities: Runtime must supply the missing §8 types and ID derivations; callers cannot install arbitrary facts (cf. R039 reconcile verification).
- Assumptions: Spv.ChainView (BRC-9) is the de-facto chain view for verification calls.
- Verdict: PARTIALLY_SATISFIED

## BRC-0192-R026
- Requirement: The trusted adapter checks the entire scope of every observation against its established source session (chain, provider, service, query/rules digests, access, epoch), compares coverage and batch scope, and rejects the whole batch before any receipt/cursor commit on mismatch; remote assessment-invalidated only invalidates source-origin assessments with matching complete scope and contextId from the same authenticated source (never a local ChainView or another source's assessment); a locally authorized context change emits one atomic invalidation; proposal-state/proposal-remove are provider assertions and never fabricate a SignedProposal.
- Host responsibilities: Adapter must establish the session scope from configuration/authentication, never from the batch, and enforce assessment-invalidation scoping at runtime.
- Assumptions: Session scope is established by the trusted adapter before any batch arrives.
- Verdict: PARTIALLY_SATISFIED

## BRC-0192-R027
- Requirement: Finite sources map the whole response to one group (declared rules aside) with sequence zero; receive commits group boundaries, bytes, provenance, verification jobs and checkpoint atomically (received++, accepted unchanged); an accept mutation carries exactly one complete group with a result per evidence candidate and no member publishes independently; unresolved/limited/cancelled/context-changed members keep the group pending with old projections visibly stale; an invalid member quarantines the whole group, invalidates source continuity and requires reconciliation without publishing valid siblings (later valid proof uses new observation/group/generation, never rewriting equivocation); jobs recheck partition/generation/context on restart; accepted increments only for whole groups or local reconciliation/invalidation/context/expiry events; reconcile cannot introduce unverified facts or bypass group barriers; projection failure leaves checkpoint unchanged; an expiry scheduler MUST publish local invalidation at the boundary even with no incoming data and reads must evaluate the clock.
- Host responsibilities: Runtime must implement group-barrier accept/reconcile semantics, pending/quarantine states, restart job rechecks, and the expiry scheduler/read-time clock evaluation.
- Assumptions: MutationKind enum (receive/accept/reconcile/invalidate/context, lines 256-261) names the body classes the host supplies.
- Verdict: PARTIALLY_SATISFIED

## BRC-0192-R028
- Requirement: Mutation key is digest("knowledge-mutation", body) with trusted provenance frozen at first receipt and reused on retry; commit compares the expected received revision; every successful new mutation increments received and accepted increments only as in §8, with checked U64; replay lookup precedes revision comparison (same key/body returns saved revisions, different bytes for an existing key are equivocation); a lost result resolves via getMutation(key) = committed/absent/unavailable with only absent permitting repetition; overflow is limited before any mutation and requires an explicit new generation/reset, never wraparound.
- Host responsibilities: Store must derive keys as specified, freeze provenance on first receipt, and report unavailable distinctly from absent so callers never guess rollback.
- Assumptions: Caller computes mutation keys and freezes provenance; store failures surfacing as unavailable are host-reported.
- Verdict: PARTIALLY_SATISFIED

## BRC-0192-R029
- Requirement: read(acceptedRevision) returns AcceptedInput or revision-unavailable; projector inputs are sorted by UTF-8 bytes of JCS(scope), then observation ID, facts by chain/txid, assessments by ID, with identical facts collapsing by fact ID, source claims never collapsing across scopes, and conflicting claims passed together never resolved by arrival order; verified spend selection follows §10 and domain policy cannot override actual input-consumption edges; apply atomically records Projection with revision/generation/context (or idempotent replay keyed by those plus policy digest) behind a publication gate checking active partition/generation/context/cancellation immediately before commit (cancellation linearizes at the gate); account switching closes the gate before exposing the new partition.
- Host responsibilities: Runtime/projector must build AcceptedInput in specified order with collapse rules, gate publication on live context, and close the gate on account switch/cancel.
- Assumptions: JCS(scope) bytes are host-computed (R003 JCS gap applies).
- Verdict: PARTIALLY_SATISFIED

## BRC-0192-R030
- Requirement: watch retains contiguous accepted changes or returns reset-required with the earliest available revision (never silently substituting an unrelated latest revision); receipt keys, group mappings, mutation results and source generations are retained for the entire resumable source lifetime; unresolved groups remain until resolution or an explicit guarantee-terminating reset; retired generations keep a permanent closed-generation fence so late jobs cannot revive them; paid obligations are retained through their completion/recovery terms; explicit generation reset may compact historical receipt bodies only once nothing depends on them, and cannot delete the fence.
- Host responsibilities: Store must retain keys/mappings/results/generations for the resumable lifetime, serve contiguous watch or honest reset-required, and preserve fences/obligations across compaction.
- Assumptions: SourceState/SourceStore lifetimes are host-persisted.
- Verdict: PARTIALLY_SATISFIED

## BRC-0192-R031
- Requirement: Exact representation boundary (§9 parsing): reject duplicate decoded keys (including escaped aliases), malformed UTF-8, BOM, non-finite numbers and lone surrogates before JCS; numeric spelling is not canonical-input ("-0", "1.0", "1e0" parse as safe integers canonicalizing to 0, 1, 1) while unsafe integers/fractions in new protocol objects are invalid; signed preimages use RFC 8785 UTF-16 key ordering and ECMAScript number/string serialization (generic sorted JSON is no substitute); U64 fields reject leading zeros, signs, exponents and overflow; base64 decoders reject nonzero pad bits and noncanonical padding by round-trip re-encoding; identity validation includes point-on-curve checking.
- Host responsibilities: Host JSON layer must apply §9 before JCS/record construction, including BOM/base64/U64-spelling rules Bend does not check on 192 records.
- Assumptions: The packet parser is the intended shared representation layer for the packet family.
- Verdict: PARTIALLY_SATISFIED

## BRC-0192-R032
- Requirement: Default hard limits unless a field is stricter: nesting depth 32 (root counts one), 4096 array elements, 256 keys per map, 32 extension/critical entries, 4 MiB decoded message bytes; §1 string bounds apply with stated exceptions (opaque base64, expressly bounded URLs, application data inside bounded query/extension containers up to the message bound without relaxing nesting/map/array/numeric limits); signatures/raw transactions/BEEF must parse completely with limits including decoded allocations and verification work; unknown nested protocol keys fail invalid; duplicate critical keys fail invalid, unsupported critical mechanisms fail unsupported; extension values retained under canonicalization/bounds and never dereferenced automatically.
- Host responsibilities: JSON/parser hosts must enforce the §9 hard limits and complete-parse rules at ingress, charging decoded allocations, before any Bend record exists.
- Assumptions: Limits are representation-layer policy enforced at parse time before record construction.
- Verdict: PARTIALLY_SATISFIED

## BRC-0192-R033
- Requirement: Normalized equality is equality of RFC 8785 bytes of the complete object including extensions; different BEEF bytes under one observation ID are equivocation even if both proofs are valid, while different observations may introduce those variants for one fact; only specifically documented publication/finalization evidence-variant rules exclude proof bytes from semantic request equality, and those exclusions never apply to opaque LCH signed-request bytes.
- Host responsibilities: Hosts must compute normalized equality over complete-object JCS bytes (extensions included) so BEEF-variant equivocation and replay decisions match §9 exactly.
- Assumptions: Hosts compare decoded RFC 8785 bytes at the boundary; Bend equality is the typed stand-in.
- Verdict: PARTIALLY_SATISFIED

## BRC-0192-R034
- Requirement: Section 10 registers https://bsv.brc.dev/apps/0192#bitcoin-spend-reconciliation-v1 as the required spend-selection contract for the stateful runtime (a representation-only implementation need not implement it); its {nonFinal} policy parameter (false: retain non-final evidence without selecting provisional replacements; true: additionally track fully signed, structurally/Script-valid non-final candidates) never authorizes signing, broadcasting, topical admission or private release — including the BRC-197 route rules (non-final candidates retained as pending; once Bitcoin-final, eligible under either setting subject to Script/domain checks).
- Host responsibilities: Stateful runtimes must implement the registered profile including nonFinal semantics and must never let reconciliation authorize wallet/network actions.
- Assumptions: Stateful-runtime claimants must implement §10; representation-only users may omit it but then may not claim stateful conformance.
- Verdict: PARTIALLY_SATISFIED

## BRC-0192-R035
- Requirement: Transaction history vs application state: within one partition/chain any source may contribute evidence; validate exact target bytes, every consumed input, dependencies, value conservation and applicable Script/covenant rules before adding a usable spend edge; derive edges from actual inputs (never claimed successors/object IDs/order); missing dependencies stay unresolved and a later verified parent completes the graph without resurrecting the consumed output; transaction validity, chain inclusion, selected history, domain acceptance and source membership are separate fields (a domain-invalid successor does not undo a Bitcoin spend); all verified alternatives stay visible as conflicts; a selected unconfirmed final spend provisionally consumes its inputs together, a non-final candidate records only pending intent, a selected final tx cannot depend on unselected/non-final parents, and a creation proof never defeats a verified forward spend.
- Host responsibilities: Reconciler (absent) must build the graph from verified edges, keep alternatives visible, and keep Bitcoin spend facts independent of domain admission.
- Assumptions: Package/SPV/Script soundness inherited from BRC-9/14/62/95 modules; chain/partition scoping supplied by caller.
- Verdict: PARTIALLY_SATISFIED

## BRC-0192-R036
- Requirement: First-seen means this store's first complete selectable observation: before verification the store atomically assigns strictly increasing ingress positions (with active chain/finality context; context changes are journal positions; wall-clock/worker completion never advance finality); within a batch new raw txs index by ascending txid; readyAt is the earliest ingress position where one sufficient valid support set had been received (minimum over support sets of the maximum receipt position, evaluated historically, never backdated from txid-only references; verification time is never support); total order is (readyAt, depth, firstRaw.position, firstRaw.index, txid) with depth from same-readyAt parents; an earlier unfinished-but-complete support set bars competing publication in its component while incomplete candidates reserve no priority; the store must determine earliest qualifying support (not first worker to finish), with limited/unsupported as explicit retained outcomes and no silent GC changes to first-seen decisions.
- Host responsibilities: Store/reconciler must assign journal positions atomically, compute readyAt/depth/order historically, bar publication behind earlier complete-unfinished support, and retain outcomes explicitly.
- Assumptions: Ingress positions are durable local journal facts assigned by the trusted store before verification starts.
- Verdict: PARTIALLY_SATISFIED

## BRC-0192-R037
- Requirement: Exact finality and non-final replacement: replacement follows the pinned Genesis nLockTime/nSequence relation with the BSV node's strict-inequality boundary preserved over Genesis prose >=; for unconfirmed candidates with H=tipHeight+1 and M=median of tip+10 predecessors from the configured verifier (never provider clock/now), a tx is final iff locktime=0 and all sequences 0xffffffff, or locktime < H (locktime<500000000) / < M (otherwise) strict; included txs use their block context; a later candidate replaces a selected non-final one only with identical complete ordered input vectors, every new sequence >= old and at least one strictly greater (component-wise unsigned), prior still non-final at the new candidate's first selectable frontier, and full recheck of finality/rules; conflicting different input sets keep the earlier selection and non-final never replaces final.
- Host responsibilities: Reconciler must implement the pinned finality boundary and component-wise replacement predicate with frontier contexts retained for replay.
- Assumptions: Configured chain verifier supplies tip/MTP; post-Genesis rules only unless another era is explicitly selected.
- Verdict: PARTIALLY_SATISFIED

## BRC-0192-R038
- Requirement: Selection and accepted-chain overrides: reserve the selected chain's verified included choices and ancestor closure first (Merkle paths must resolve to the locally selected verified header chain; contradictory histories in one view are context-changed integrity failures, never txid tie-breaks); replay remaining candidates over journal frontiers in total order with the mandated two-pass rule (historical replacements preserved before today's graph; a candidate needs selected-final parents in that frontier's context; eligible candidates take free inputs or replace exactly one non-final selection with identical ordered inputs; losing alternatives stay conflicts, never retried as new arrivals; replacement chains collapse with priority inherited from the original candidate); rebuild both passes on support/policy/chain changes retaining ingress/contexts; publish only dependency-closed graphs; reorgs reverify affected components coherently without assuming confirmation/unspentness; BRC-197 alias txids with equal commitments stay separate Bitcoin facts (never collapsed, double-counted, or treated as the signed release txid).
- Host responsibilities: Reconciler must implement reservation, frontier replay, replacement inheritance, reorg rebuilds, and alias-txid separation exactly as specified, committing component changes atomically.
- Assumptions: Locally selected verified header chain is host-established (BRC-9 anchor duties).
- Verdict: PARTIALLY_SATISFIED

## BRC-0192-R039
- Requirement: Membership durability (§10.5 + structures): off-chain output/withdraw/re-entry order is per-source generation/sequence (completed snapshot seeds at W, only strictly-later live groups change it, whole groups applied atomically in ascending sequence, stale replay cannot undo later withdraw/re-entry, verification order cannot change it); source reset stages a new generation and swaps membership only on publication, fencing old-generation late work while leaving other sources/history intact; finite adapters serialize refresh generations and never infer spends from absence; membership and currentness stay separate (re-entry does not unspend, withdrawal removes only that source's assertion, projections must consult the reconciled graph before labelling outputs current); the lossless journal + deterministic reconciler must reproduce every ReconciledState field (IngressPosition, CandidateOrder, ReconciledTransaction, SourceMembership, replacements, pendingComponents), reconcile mutations must equal the deterministic result (callers cannot install arbitrary choices), with specified sort orders (txid; scope/generation/outpoint; sorted duplicate-free conflicts/evidence; dependencies keep actual ordered input vector) and atomic component commits preserving group barriers.
- Host responsibilities: Runtime/reconciler must preserve per-source order through snapshot/live/finite phases, keep membership separate from currentness, and reproduce all ReconciledState fields deterministically.
- Assumptions: BRC-193 owns durable snapshot seeding/cursors for live sources.
- Verdict: PARTIALLY_SATISFIED

## BRC-0207-R001
- Requirement: A wallet without the color module MUST reject its reserved identifiers; module support does not reduce the mandatory core wallet interface or authorize an operation by itself.
- Host responsibilities: Host must not forward color requests to generic paths when module support is absent.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0207-R003
- Requirement: Before signature, selection/credit, available-balance computation or counting foreign consideration, the wallet MUST authenticate the original deploy, read its BRC-162 req map and the binary payload of every involved source/destination, with binary-prefix precedence; cached descriptors only when bound to verified outpoint+identical bytes; caller metadata/overlay base-admission/omitted payload cannot substitute; legacy JSON deploys have no required profiles but inherit authenticated deploy requirements.
- Host responsibilities: Host/trusted code must supply authenticated deploy bytes and chain evidence; Bend color207 does not fetch or authenticate req itself.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0207-R005
- Requirement: The wallet MUST enforce every required profile's exact version/parameters through trusted code, validate antecedent state/transition invariants via the profile's history/checkpoint/attestation rules, and MUST fail before signing or credit mutation on unsupported versions, unavailable evidence, incompatible requirements or unestablishable facts; it MUST NOT partially apply, fall back to baseline, or use a generic grant to bypass; requirements persist across transfers/encodings and removal of ext state cannot remove them; unsupported assets may be shown unverified but MUST NOT be presented as validated holdings/balance/consideration.
- Host responsibilities: Hosts must fail closed before signing/credit when a required profile cannot be enforced; trusted implementation code, not app metadata, interprets profiles.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0207-R006
- Requirement: A required profile MUST deterministically define rules for its exact version/params (operations, recognition, evidence/trust, protected roles, transitions, authorization facts, failure behavior) and distinguish validated facts from assertions; a profile may replace only baseline custody recognition or overlay evidence/submission, must identify the replaced procedure and establish the corresponding facts (freshness/conflicts/unavailability/settlement), all other BRC-207 rules continue; profiles MUST NOT waive BRC-161/162 identity/amount/supply/authority, consensus script validation, key isolation, signature commitment, user authorization, reservations, or processor coordination; conflicting replacements MUST fail.
- Host responsibilities: Wallet must obtain each profile's guarantees/assumptions for policy+display; profile authors must supply the deterministic contract.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0207-R007
- Requirement: Optional profileData (action plans, signature envelopes, receipt instructions only) is a JSON object keyed by required profile identifier, then by canonical asset ID (or ISSUE), with profile-schema-defined leaf data; extra profile/asset IDs, duplicate members or schema violations MUST fail; evidence MUST be bound to asset/outpoints/state/operation/tx context (caller data is not proof; wallet-fetched evidence same checks); it does not alter tx meaning or relax BRC-176 tokenProofs transport.
- Host responsibilities: Wallet must validate fetched evidence identically to caller-supplied evidence.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0207-R008
- Requirement: The optional required profile https://brc.dev/207/attested version 1 applies only when an authenticated BRC-162 deploy selects it (undeclared/legacy assets keep baseline; ordinary BRC-207 support does not imply it; MUST NOT combine with BRC-209 in one req; tx may mix per-asset modes). Its params are exactly optional trustMode (any|same|all|identity, default any), identityKey (required exactly in identity mode), evidenceProfile (absent=default); unknown members/null fail; it defines no ext state (own ext entry MUST be absent).
- Host responsibilities: Deploy authentication (trusted code) must read params; hosts must not let apps supply trustMode/identityKey.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0207-R009
- Requirement: For list modes the wallet MUST snapshot the user's BRC-189 Trusted Entities List, disclose the coupling and obtain consent (app lists/certificates do not modify it; weights/trustLevel inapplicable); coverage per anchor: any=each anchor ≥1 snapshot signer, same=one snapshot identity signs every anchor, all=every snapshot identity signs every anchor, identity=exact deploy identityKey signs every anchor regardless of list; empty snapshot fails all list modes; dedupe by identity+outpoint (no child-key inflation); mixed assets evaluated per-asset; snapshot version captured and rechecked before commit/release; trust loss restricts future use without undoing spends.
- Host responsibilities: Host wallet must snapshot user-selected BRC-189 list, disclose coupling, obtain consent, recheck version at commit.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0207-R010
- Requirement: Default message is exactly 1color-admit:v1:<tm_color_assetId>:<txid>:<csv outputs> with unique ascending uint32 outputs, no spaces/newline, each output existing+carrying the asset; attestation JSON is exactly {txid,outputs,signer,signature} lowercase strict-DER without sighash byte, both low-S and high-S MUST be accepted, duplicates add no coverage; signing protocol is exactly [2,'color admission attestation'], keyID '1', counterparty 'anyone' (invoice 2-color admission attestation-1), SHA-256 once via BRC-3 semantics, signer SHOULD use RFC6979; verifier MUST derive the anyone child (scalar 1) or use BRC-3 verify with counterparty:signer/forSelf:false and MUST NOT use own child, bare identity key, or caller-supplied child; unknown/duplicate/noncanonical/invalid-point/signature cases fail.
- Host responsibilities: Attestation signers must validate quantity/lineage/authority facts before signing (see R011).
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0207-R011
- Requirement: The attesting authority MUST validate BRC-161/162 quantity/lineage/authority admission facts before signing; asset ID commits to deploy+immutable req and TXID to outputs (verify both); statement checkpoints token validity only (not inclusion/current unspentness/future acceptance/recipient/companion state unless accepted); omitted output is not attested; no timestamp/expiry in default message — wallet MUST NOT present first-seen time as signed issuance time; age/network-domain/revocation need a declared replacement; Bitcoin evidence must match actual chain; invalid/contradictory evidence cannot be ignored to manufacture coverage; BRC-175 bundles may carry signatures, signer need not be contacted host, no endpoint imports trust/code.
- Host responsibilities: Attester (host service) must validate admission facts before signing; wallet must keep Bitcoin evidence chain-matched.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0207-R012
- Requirement: Default evidence per asset is exactly {declarationTx,transactions,attestations}+optional submissions/lifecycles under profileData[attested][assetId]: declarationTx must match asset+deploy at output 0, transactions topologically ordered distinct complete raw txs (no URLs/code/txid-only), attestations deduped by identity+outpoint; wallet MUST possess+persist submission data for tip/unattested ancestors; complete-graph validation per asset: reconstruct from source bytes, anchor only at qualifying attestation, otherwise recursively validate ALL same-asset inputs with full transition rules, every path MUST reach an anchor (mined parent alone insufficient), no branch omitted for quantity, memoize diamonds but reject two txs consuming one outpoint, enforce companion profiles, independently validate Bitcoin sources/SPV for all inputs, reject cycles/inconsistent duplicates/bounds; ISSUE leaf is exactly {transactions:[],attestations:[]} and cannot be credited/anchored until completed-deploy coverage; constraints count 16MiB UTF-8, bound before allocation, explicit errors, no partial balances.
- Host responsibilities: Wallet must persist graph/submission/lifecycle data durably; caller may supply complete evidence only via the carrier.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0207-R013
- Requirement: After final script validation, authenticated control, graph validation and user-authorized offline policy the wallet MAY internalize/credit before broadcast/overlay admission and MAY spend descendants online/offline (createAction may chain staged parents); incomplete/non-final subjects stay pending; accepted unreserved outputs use spendable:true + color_state_available + color_offline tag until actual admission verified, count toward available balance as declared policy, wallet MUST distinguish deferred vs settled (scalar = local spending capacity, not settlement), reserved parent+child never both count, caller tags cannot create/erase color_offline; acceptance needs consent for dependency+settlement risk; internalization does not broadcast; settlement must reconcile ancestors topologically, remove color_offline only after actual admission, retain per-txid/asset pending state and idempotent retries; normal BRC-177/DSAP/signature/non-final rules still apply; graph/reservation/exposure state MUST be durable before signed handoff.
- Host responsibilities: Host wallet must authorize offline risk, persist graph/reservations durably before handoff, and reconcile/print deferred vs settled state.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0207-R014
- Requirement: If params.evidenceProfile is present, the same deploy req MUST also contain that exact different identifier+descriptor; that profile supplies evidence schema, signature/authority selection, anchoring/graph, freshness, admission, balance and settlement semantics in place of the default (naming each replaced procedure; unspecified keeps defaults); trustMode/identity params MUST be absent with evidenceProfile; use replacement's own carrier (default leaf absent); unsupported replacement/cycles/incompatible/ambiguous precedence fail closed; no code installation or weakening of common guarantees.
- Host responsibilities: Wallet must select supported replacements by exact descriptor only; never fetch/execute code from a URI.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0207-R016
- Requirement: A supported profile may recognize a module-derived key in arbitrary locking scripts and identify resource+signing role; wallet MUST verify role against authenticated script bytes+actual execution context (pubkey/caller role name insufficient), describe competing/joint/conditional/time-limited control, and a signing role alone does not establish ownership/free spend/full amount. Every protected-role use MUST obtain authorization for validated resource effects (exercise/state/delegation/encumbrance/loss) even if quantities/satoshis unchanged, over exact asset/outpoint/input/output state/scripts/role/conditions. Continuing grants MAY exist but narrower grants MUST be checked against wallet-establishable facts; grant to change resource state does not silently authorize token debits/burns/authority/satoshi spend outside scope; generic keys keep ordinary semantics; profile support/disclosure is not consent.
- Host responsibilities: Profile trusted code must establish role/control facts; wallet UI/policy must obtain effect-specific consent.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0207-R017
- Requirement: Contract resources live in the per-asset value/authority basket with verified control/state recorded separately; admitted unreserved resources not eligible for automatic selection MUST use spendable:false + color_state_restricted (reserved/pending precedence), contribute no available balance, and MUST NOT be selected/merged/split/converted to change unless profile eligibility+authorization allow; explicit selection needs profile checks and stays non-foreign; full unconditional control+fungibility (if profile-established) may then use normal rules — mere key participation cannot. Wallet-generated successors MUST preserve required profile state or apply validated authorized transitions (position/covenant/signature constraints binding; missing unlock material may stay pending only when context+effects already validatable); no access to other modules' keys.
- Host responsibilities: Wallet must record verified control/state separately and enforce restricted selection policy.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0207-R019
- Requirement: Derivation follows BRC-42 same sender/recipient relationship as BRC-29 template (sender derives recipient child pubkey with recipient identity; recipient derives child privkey with sender identity); getPublicKey.forSelf MUST select intended owner's child; self/anyone/compressed-pubkey counterparties keep BRC-100 meanings; receipt metadata represents anyone by compressed pubkey of private key 1; ordinary vs privileged root selection retain meanings (ordinary public derivation cannot reproduce privileged key). Deploy uses ISSUE (own txid doesn't exist yet) and that remains its spend key — finalizing ID MUST NOT rederive; subsequent outputs use known asset ID; wallet MUST store exact original tuple for every managed output incl. legacy inputs and authority outputs.
- Host responsibilities: Host wallet must store exact original tuple per managed output and select roots; Bend receives them as Owner fields.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0207-R020
- Requirement: One value basket 'p color <assetId>' and one authority basket 'p color <assetId>-AUTHORITY' per asset (wire: 'p color <assetTag>' / '... authority'), never a global balance basket; 'issue' is not a stored basket; after deploy txid fixed wallet MUST assign derived value/authority basket (zero amount), provisional records pending until final, authority counts MUST NOT be presented as fungible value. Wallet MUST dispatch color identifiers (BRC-98/99/111 namespaces; labels carry plan, don't change derivation) to trusted module code before generic permission defaults; app cannot install handler/bypass by renaming/deleting metadata/choosing originator/generic grant; relinquishing tracking does not release protected keys. getPublicKey/verifySignature keep public semantics; createSignature only via the tx request; encryption/decryption/HMAC/linkage in this protocol MUST be rejected and protected keys/linkages MUST NOT be exposed via auxiliary methods; BRC-29 satoshi keys separate.
- Host responsibilities: Hosts must route color identifiers to trusted module code and keep roots/tuples wallet-controlled.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0207-R021
- Requirement: Module MUST support read-only listOutputs views 'p color assets' (inventory across per-asset value+authority baskets and pending records), 'p color balance <assetTag>' (available units) and 'p color balance <assetTag> authority' (available authority count). Selectors are queries not storage baskets and MUST NOT be accepted as destinations/internalization/relinquishment targets; coins stay in per-asset baskets; assets view needs no shared basket or app-maintained asset list.
- Host responsibilities: Wallet must maintain per-asset baskets; selectors are computed views.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0207-R022
- Requirement: p color assets returns ordinary BRC-100 records for actual outpoints (no fabricated summary UTXOs; totalOutputs=visible records); authority-only assets MUST appear; identity/quantities from validated records/scripts (no 1-sat filter, no symbol/tag reliance). Include admitted unspent managed outputs (incl. reserved) + wallet-created fully-signed controlled outputs pending credit (prospective, not spendable) + restricted contract resources; MUST NOT expose unsigned provisional IDs/unverified/spent/unmanaged/legacy-burn as held. Reserved source + prospective change never both count. spendable boolean per accepted state policy; includeTags:true MUST give exactly one wallet-authored state tag (available/reserved/pending/restricted), apps cannot overwrite; spendable:false is discovery only. MUST honor tag filters/include/limit/offset+bounds, canonical ordering (txid,vout; direction by offset sign), one coherent snapshot per call, and MUST error explicitly instead of silently truncating at private scan limits. Reads need module-aware authorization scoped to page+count (no leaking other holdings); seekPermission ordinary; discovery grants no signing permission and isn't exposed via getVersion.
- Host responsibilities: Host wallet owns authoritative inventory state, reservations and read authorization; Bend subset receives one pre-validated holding.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0207-R023
- Requirement: Balance selectors adopt BRC-112 numeric module balances with exact internal aggregation: value=sum units (never carrier sats), authority=count capabilities (never zero fields); only admitted unspent unreserved available outputs contribute (pending/reserved excluded); same ownership/read/tag rules as the basket; accessible empty basket returns zero, missing/inaccessible uses normal BRC-100 error. Response: outputs:[], no BEEF, aggregate in totalOutputs as finite nonnegative integer number (0 for zero); exact sums before one Number conversion; JSON may exceed uint64, numeric binary fails explicitly at ≥2^64; limit/offset don't affect sum; each output remains uint64. Unsupported codec/validator, resource exhaustion or unestablishable balance MUST error explicitly (no wrap/saturate/partial); 'balance p color ...' prohibited and assets MUST NOT be combined.
- Host responsibilities: Wallet must establish balances under accepted state policy or error explicitly.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0207-R024
- Requirement: Topic/lookup are deterministic tm_color_<assetId> / ls_color_<assetId> (canonical underscore ID, both encodings, value+authority). For EVERY input (caller or wallet-selected) wallet MUST authenticate source, apply binary-prefix precedence, determine asset/role or bare-satoshi status, derive topic/service itself; caller supplies no topic hint; labels/baskets/descriptions cannot conceal token, designate topic, or select service URL; unresolvable source fails (MUST NOT assume bare satoshis).
- Host responsibilities: Wallet must derive topics from authenticated sources; hosts supply provider configuration.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0207-R025
- Requirement: Baseline: wallet MUST have user-accepted provider/evidence configuration per asset (providers trusted, sufficiency/currentness, freshness/availability/disagreement rules; SLAP discovery via BRC-88 trackers allowed but discovery alone trusts nobody); MUST authenticate required providers+provenance and apply config before releasing authorization/accepting custody; insufficient answer MUST fail closed; historical proof/cached permission cannot replace current check; caller endpoint/unauthenticated declaration is not a trust anchor (attested fixed-identity exception aside). Spec fixes no provider set/quorum/timeout/tip tolerance; wallets may disagree in good faith; wallet MUST account for issuer/counterparty acceptance risk in its own policy.
- Host responsibilities: Wallet operator/user must configure trusted providers/evidence policy; host must authenticate providers+provenance and enforce freshness.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0207-R026
- Requirement: Conforming service MUST support BRC-24 color-spendability query (ls_color_<assetId>, version1, canonical dot outpoints) returning output-list of exactly currently-admitted-unspent queried outputs with outputIndex+BEEF authenticating each source (empty=valid negative; missing token outpoint fails check; unrelated/duplicate/conflicting returns invalid); wallet MUST reconstruct+match outpoint/bytes/asset/role/amount/script. MUST also support color-admission (historical, incl. spent) for receipt lineage (missing fails unless complete BRC-176 lineage independently established+current membership verified). Services MUST apply BRC-161/162 admission/authority, both encodings incl. 36-byte legacy IDs, any carrier satoshi value (no 1-sat filter as alternative validity for conforming services); nonconforming providers MUST NOT advertise/answer as conforming and wallet MUST reject known nonconforming answers; prefix presence alone proves nothing; answers are provider-state claims under wallet trust policy, pending actions need fresh validation at completion.
- Host responsibilities: Overlay operators must run conforming services; wallets must reconstruct+match every returned outpoint.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0207-R027
- Requirement: Shared topic tm_color MUST exist before any issuance (deployment discovery only); its providers MUST authenticate complete deploy tx+chain evidence and validate position/encoding/role without 1-sat filter, recognize legacy nonzero deploys, MUST NOT accept arbitrary IDs/caller metadata, and admission there does not admit transfers/other assets. Wallet-created deploy MUST be submitted to tm_color after signing; providers seed per-asset topic/service from validated deploy. Wallet MUST then discover an accepted per-asset provider and obtain actual admission before crediting deploy output (discovery ack alone insufficient); on failure retain signed tx+prospective basket pending, report, retry idempotently, never invent new issuance/rederive ISSUE key. Incoming internalizeAction still needs existing per-asset admission and MUST NOT silently submit. Partial/non-final deploys stay pending.
- Host responsibilities: Wallet + overlay providers must operate tm_color and seed/discover per-asset services; wallet must not credit before per-asset admission.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0207-R028
- Requirement: Caller MUST provide complete tx context + authenticated sources + required BEEF/SPV (bare preimage/digest/amount/hash list insufficient); txid-only entries may resolve from authoritative wallet knowledge, unresolved fail. BRC-176 packets MAY supply lineage but MUST be validated as such (not stripped as Atomic BEEF) and do not replace baseline current spendability (only declared attested/other evidence profile replaces); neither trustSelf nor knownTxids waives token admission/currentness.
- Host responsibilities: Callers must supply complete context/evidence; wallet resolves txid-only only from authoritative knowledge.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0207-R029
- Requirement: Wallet MUST validate all source identities/scripts/satoshi amounts/proofs/token roles, reject duplicate inputs/conflicting representations, and before releasing a spend signature check every token input against current overlay spendability (completed receipts instead need historical admission/valid BRC-176 lineage, not current-unspent checks on consumed inputs); foreign inputs count only after authentication+topical membership. Per-asset BRC-161/162 evaluation: deploy only at encoding position/rules; encoding-specific balance/authority aggregated by issuance ID across encodings; without authority non-mint+burn outputs need value coverage; BRC-161 mint needs authority while transfer/burn totals need coverage even with authority; legacy burn outputs have no spendable value (MUST NOT enter custody/incoming accounting; explicit+implicit burns need consent); with authority BRC-162 mint/split/combine/transfer/end per its rules (authority=0 value); per-encoding groups judged separately but action rejected unless intended outputs all admitted (over-output destruction is not a successful transfer); metadata/decimals never create supply/confer authority/waive checks.
- Host responsibilities: Hosts supply authenticated sources/SPV/overlay facts; wallet must apply encoding rules before signing/crediting.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0207-R032
- Requirement: Wallet MUST do independent satoshi conservation+fee validation; no module-wide 1-sat rule (conforming services don't filter by carrier value) while script consensus + ordinary satoshi/fee policy apply and all satoshi legs accounted. Every completed tx MUST pass consensus-valid script execution for ALL inputs incl. foreign; incomplete subjects may omit unlocks only as explicit pending actions with context/source/evidence/overlay/token checks still done; invalid provided scripts MUST fail; pending MUST NOT be represented as fully validated/admitted/mined/immediately spendable.
- Host responsibilities: Hosts must supply source scripts/evidence; wallet validates execution before completion claims.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0207-R033
- Requirement: Authorization MUST use trusted validated facts for the whole action (origin/network/root; per-asset IDs/encodings/inputs/outputs/scripts/outpoints/topic+current results; per-asset wallet in/out/incoming/outgoing/net/burn/mint/authority; satoshi legs+fees; recipients as verified identities or script destinations with stated limits; selected inputs/change/positions/sequences/locktime/version/sighash modes+commitment coverage; completeness/pending/conditional terms; profile versions/protected roles/transitions). Netting per asset from authenticated inputs+wallet-controlled outputs (foreign funding offsets only same-asset wallet-owned outputs; ownership needs remittance tuple+P2PKH/profile control proof, annotation insufficient; joint/conditional role cannot offset as unrestricted receipt; satoshis separate incl. DSAP, carrier sats not double-counted as bare payments). Multi-asset value exchange MUST present all legs as swap (satoshis count as asset); assets MUST NOT cancel/disappear; burns/authority changes need clear consent even at zero net; metadata untrusted. User MUST consent to actual consequences (wallet-specific policies allowed, no mandated quota/UI); generic protocol grant != asset consent; concurrent/retries MUST NOT exceed grants or double-charge allowances.
- Host responsibilities: Wallet must construct/present validated facts and obtain consequence-specific consent; Bend subset trusts host approval.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0207-R034
- Requirement: Every envelope/plan/remittance/operation/constraint object has exactly the named members; duplicate+unknown members MUST fail at every level (profileData leaf schema per profile, duplicates still mandatory). profileData only in signature envelopes/action plans/receipt instructions; tokenProofs only in signature envelopes/action plans (omission=empty; receipts MUST reject even empty); tokenProofs items exactly {assetId,subjects,beef} (canonical ID, nonempty unique canonical subjects, nonempty numeric bytes = one BRC-176 packet validated for exactly those subjects+asset; contradictory/duplicate scopes fail; presence != current admission; bytes count to request bound; wallet-fetched same validation). tx uses BRC-95 subject framing; incomplete execution deferred, MUST NOT be called fully validated Atomic BEEF.
- Host responsibilities: Hosts must supply strict JSON projections; wallet rejects malformed metadata without signing/mutation.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0207-R035
- Requirement: Arrays must have specified types (null only where stated); strings strict UTF-8; numeric indices/versions integers (not fractions/booleans/strings), version exactly 1; index 0..2^32-1 selecting actual/satisfiable position; sighashType 0..255 subject to consensus; tx nonempty numeric byte array 0..255 (not base64/object). Outpoints canonical lowercase BRC-36 dot form uint32 no leading zeroes; assetId/ISSUE exact (ISSUE banned for existing inputs); topics exact derived strings; senderIdentityKey valid compressed secp256k1; prefix/suffix+derivation satisfy namespace rules; ≤1 remittance per output index in ownedOutputs; classification/topic derivation is wallet's job; inputTopics/hints MUST fail as unknown v1 members; every remittance MUST match authenticated tx bytes.
- Host responsibilities: Wallet validates all metadata scalars against authenticated tx bytes.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0207-R036
- Requirement: Plan assets MUST be unique strings exactly enumerating token assets in planned sources/outputs (+ISSUE only for deploy); operations unique {assetId,operation} pairs from the enumerated set (resource only for authenticated BRC-209 ID); constraint objects exact shape; duplicate outpoints/asset-change/target positions in an array MUST fail; cross-array conflicts and order-incompatible positions MUST fail; overrides MUST name managed inputs actually consumed (selected input without override = default sighash); any malformed metadata MUST fail without signing/balance mutation/receipt acceptance.
- Host responsibilities: Wallet must validate plan exactness against authenticated sources/outputs before mutation.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0207-R037
- Requirement: createSignature color request: existing BRC-100 fields with data=UTF8 JSON exactly {version:1,tx,inputIndex,sighashType,ownedOutputs} (+optional tokenProofs/profileData), keyID 'color'; remittance {outputIndex,assetId,derivationPrefix/Suffix,senderIdentityKey} (ISSUE only for deploy output); active-root selection is action's root (mixed-root custody MUST NOT be inferred); extra/duplicate members, invalid UTF-8/byte-arrays/indices MUST fail; hashToDirectlySign MUST be absent; envelope ≤16MiB pre-allocation (lower host limit explicit error, no truncation); all remittances checked not trusted. Wallet MUST verify protocol asset selector matches selected source (ISSUE only preserved deploy tuple), derive key, match managed P2PKH (or recognized module-key role), build exact consensus preimage from authenticated source data+authorize coverage; foreign source needing another module/BRC-29 key is not this signer; executed OP_CODESEPARATOR uses actual executed path/scriptCode (caller offset/slot not evidence); missing material to determine preimage fails. Result {signature:Byte[]} DER low-S over wallet-computed digest without sighash byte; verify via hashToDirectlyVerify+same tuple (not JSON as data). Wallet MUST reserve inputs+record consent before releasing signature; MUST NOT silently sign default-basket funding inputs.
- Host responsibilities: Trusted host supplies envelope/tx/authenticated sources; wallet reserves+records consent before release (host must persist).
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0207-R039
- Requirement: Wallet MUST select actual consensus digest algorithm before coverage: FORKID-without-CHRONICLE = BIP143-style (hashPrevouts commits all outpoints iff ANYONECANPAY absent, else zeroed); CHRONICLE selects original tx digest even with FORKID bit (no hashPrevouts field); apply scriptCode/sequence/input/output serialization incl. executed OP_CODESEPARATOR before signing/describing commitments; ALL commits all outputs, valid SINGLE its output, NONE none — MUST NOT be described as interchangeable; named unspent counterparty input committed by a signature prevents completed tx consuming it after conflicting spend but alone does not commit requested outputs/guarantee delivery.
- Host responsibilities: Wallet must compute digests itself from authenticated data, never caller-supplied digest.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0207-R040
- Requirement: Wallet MAY release partial offer before counterparty unlocks; for guaranteed swaps named incoming inputs+promised outputs MUST be committed by released signature/validated covenant/other verified binding commitments in every valid completion; wallet MUST identify uncommitted terms+all possible consequences (incl. burn/missing consideration/authority delegation); disclosure/broad consent MUST NOT make unsafe conditional exchange 'guaranteed'. Weaker mode MAY be used only if user's disposition is unconditional at release (no later actor can worsen agreed position) or verified system-specific safeguard/remedy exists (script/law/ecosystem, outside BRC); otherwise MUST decline and MUST NOT present conditional terms as guaranteed or authorize only favorable completion. Revalidation at completion cannot restrict external use of released signature; abort/expiry does not retract capability; composability with arbitrary scripts/independent signatures preserved.
- Host responsibilities: Wallet policy must analyze commitments/consequences and obtain disposition-specific consent; remedies are ecosystem-supplied and wallet-verified.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0207-R041
- Requirement: Before signature release/broadcast wallet MUST apply configured asset+counterparty acceptance policy: determinable token/profile checks, available admission preflight under configured provider+known participant policies, applicable settlement safeguards; caller cannot suppress checks by omission. If checks establish wallet-counted token payment/change/consideration cannot be admitted by its topic under required policy, wallet MUST NOT release ANY controlled signature (token or satoshi funding; direct/managed/partial/revision/noSend; alternate leg settling/remedy/consent cannot override known failure; BRC-161 burn outputs aren't admitted receipts). Inconclusive preflight uses fail-closed/conditional rules, never claimed as guaranteed admission; conditional-exchange designers must bind consideration or specify remedy; one participant's signature grants no power over others' keys; recovery/disagreement MUST NOT treat unrelated assets as spendable/invalid.
- Host responsibilities: Wallet must run configured preflight before any release; caller omissions cannot suppress checks.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0207-R042
- Requirement: Plan is strict UTF-8 JSON hex-encoded in labels 'p color plan <partIndex> <partCount> <hexChunk>': chunks even nonzero lowercase hex, indices zero-based decimal no leading zeroes uint32-bounded, nonfinal exactly 200 hex chars, final ≤200; concatenate by index, decode once, strict UTF-8 JSON with duplicate rejection; reject missing/inconsistent/invalid/bounds before large allocation; exactly one complete plan each part once consistent positive count (parts may sit among ordinary labels); ≤16MiB decoded (lower host limit explicit error); plan labels are metadata not consent nor BRC-177 expiry labels; listActions exact-label queries keep ordinary matching with module-aware read permissions.
- Host responsibilities: Application supplies labels; wallet (host) must reassemble/validate before allocation under its limits.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0207-R043
- Requirement: Plan members exactly version=1, assets, ownedOutputs, operations, inputPositions, changePositions, sighashTypes (+optional tokenProofs/profileData, no others) with table semantics; operations enumerated transfer/burn/deploy-fixed/deploy-authority/mint/authority-split/combine/transfer/end (resource only BRC-209 IDs), every applicable op declared and validated against actual scripts; authority/burn explicit (inferred transfer never authorizes); ISSUE identifies only its deploy; prefix+sources determine quantities/ops (plan cannot override); deploy plan exactly one deploy, indexed under final ID afterwards without changing signed plan/derivation.
- Host responsibilities: Wallet derives quantities/ops from authenticated tx, never from plan declarations alone.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0207-R044
- Requirement: createAction MUST recognize plan labels, token-encoded outputs, module baskets, already-managed explicit inputs (missing plan/evidence fails); MUST authenticate foreign inputs, select sufficient unreserved per-asset value separately, make fresh per-asset change under custody profile, apply profile/resource checks to caller inputs+successors, exclude restricted resources from funding/change, net valid foreign amounts before wallet selection; authority selects actual authority inputs not numeric balance; supplied inputs/positions allowed; randomizeOutputs:false preserves order, explicit positions+change satisfied without inserting/shuffling/replacing covenant outputs; impossible layout/insufficient balances/absent overlay MUST fail before signing; wallet owns generated keys/ownership facts. Declared burns only may suppress change; satoshi legs via ordinary machinery; MUST authorize final funded layout. MAY auto-sign managed P2PKH (or profile-supported contract inputs with complete verifiable unlock) when final action valid+authorized; MUST NOT invent contract material; missing foreign unlocks/signAndProcess:false return signable reference.
- Host responsibilities: Host wallet selects/reserves inputs, generates change nonces, authorizes final layout; Bend plan() trusts host fields within its checks.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0207-R045
- Requirement: signAction MUST preserve pending plan/reservations/constraints/committed fields, validate supplied unlocks, refresh overlay spendability+permissions, validate final tx before complete/processing; changed context needs revalidation+consent for change + new signatures where required; module signature and action reference for same inputs share one authoritative reservation/authorization (no conflict/double charge). Reservations atomic across assets+satoshis; pre-release failures roll back provisional reservations; post-release abort may cancel processing but MUST retain exposure (inputs not re-offered conflictingly until capability proven dead or linked revision/conflicting spend explicitly authorized retaining exposure); authorization alone doesn't invalidate prior offer; distinguish pending exposure from settled spending; released capabilities cannot be hidden by resetting pending action; noSend/sendWith/two-phase supported (noSend return != overlay admission).
- Host responsibilities: Wallet must keep authoritative reservation/exposure records atomically with consent+signatures.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0207-R046
- Requirement: Wallets MUST support time/height-constrained actions via existing BRC-100 lockTime/sequence/signable/signAction/noSend (auctions, token-for-sats bids, foreign contracts; no new method/consensus rule). Track separately: unlock validity/presence, consensus-finality in evaluated chain context, processing requested/eligible, overlay admission; fully-signed non-final has txid but incomplete ID provisional; neither pending type is spendable received value. Finality per Bitcoin rules on complete input set: lockTime<500000000 is height else timestamp; zero/below-comparison lockTime or ALL sequences 4294967295 => final; lower sequence alone delays nothing; all-final bypasses future lockTime; MUST use chain rules not wall clock/relative-locktime assumptions. Before signature release present effective constraint+all consequences/positions/commitments/still-executable earlier revisions; MAY authorize pending non-final once checks pass; MUST NOT claim immediate settlement/ordinary completed processing while non-final (noSend:true may return bytes retaining pending; processing request too early MUST explicit-error preserving exposure; noSend:false+acceptDelayedBroadcast MAY succeed as processor-accepted pending only after coordination checks; delayed disallowed MUST error while non-final; processor acceptance != settlement/admission).
- Host responsibilities: Wallet must evaluate finality against chain context (not wall clock) and present pending status accurately.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0207-R047
- Requirement: Each revision is exact tx context: signAction.spends[i].sequenceNumber may update only that input per BRC-100 saved-action contract (cannot silently alter others/outputs/lockTime); changed price/recipient/lockTime/layout needs new createAction (or complete signature envelope) linked to shared exposure; every revision MUST recheck assets/sources/conservation/permissions/positions/current overlay and recompute affected preimages; retain signature only if it verifies for revised context (foreign signatures: wallet cannot replace another party's); preserve covenant ordering/change constraints or fail.
- Host responsibilities: Wallet must revalidate+reconsent changed contexts and obtain regenerated signatures.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0207-R048
- Requirement: Wallet MUST establish/maintain processor coordination ensuring every valid higher-sequence replacement is accepted while family remains replaceable (selection/authentication/submission/propagation/ack/recovery/coverage are wallet duties; app need not implement; MUST NOT shift to app, substitute disclosure, or silently downgrade to best-effort). Before first releasing non-final signature (createSignature/partial/noSend incl.) MUST establish authenticated arrangement covering family+lifetime identifying processors, replacement/retention obligations, acceptance evidence, capacity/fee/availability conditions; arrange sufficient coverage (arbitrary reachable node insufficient); check before authorizing revision; without sufficient coordination MUST fail before releasing new signature. BRC standardizes obligation/facts, not vendor/count/transport.
- Host responsibilities: Wallet operator must contract/authenticate processors and evidence coverage for the non-final lifetime.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0207-R049
- Requirement: Family = network + exact ordered input outpoints in shared reservation record. Valid replacement vs latest accepted: preserve list, decrease no sequence, increase ≥1; identical bytes = idempotent resubmission; same-vector/decreasing/incomparable MUST NOT supersede; serialize against latest accepted (not stale base). Input set/order change = new family needing validated handoff (bind both families, latest txids, shared outpoints; all processors ack successor + prevent old resuming preference before success; failure frees nothing silently). Valid replacement also needs valid unlocks, current availability/token evidence, exact accounting, authorized terms, preserved constraints; partial bytes preparable but not 'accepted complete'; sequence ≠ price/term change; regenerate/obtain signatures. Eligibility closes only on established conflicting consumption, latest revision consensus-final, or atomic acceptance of authorized finalizing revision (timeout/refusal ≠ finalization); arrangement covers non-final lifetime (processor cannot unilaterally shorten); valid finalizing revision accepted before closing; sequence cannot undo settlement; wallet must not promise acceptance windows it cannot satisfy.
- Host responsibilities: Wallet+processors must maintain latest-accepted state across restarts and serialize updates.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0207-R050
- Requirement: On processing request wallet MUST obtain authenticated evidence exact tx is latest accepted (binding network, ordered outpoints, prev+replacement txids, sequence vector, processor identities, validity scope); processors MUST agree, retain/recover across restarts, prevent stale/equal conflicts regaining preference; HTTP success/mempool sighting/overlay answer/app assertion insufficient; wallet MUST monitor until finalization. noSend:true MUST honor no-submit (arrangement may exist; returns prepared not accepted; same for signableTransaction; later signAction/sendWith performs acceptance; MUST NOT claim replacement from signature/txid/reference return). Refusal/timeout/conflicting acks/lost coverage MUST explicit-fail the operation (not latest-revision success), preserve exposure, reconcile uncertain outcomes, idempotent retry; valid update refusal != settle older silently; surface failure, MUST NOT finalize stale/credit speculative while unresolved; provider changes preserve latest state/obligations. Released capabilities retained as historical exposure until verified conflict/script bar; lockTime is earliest inclusion not expiry; abort/noSend expiry cancels neither processor duties nor capabilities; cancellation MUST reconcile+preserve+report unestablishable cancellations (local deletion != revocation). On finalization recheck chain/scripts/permissions/assets+agreed latest, then normal processing/admission; MUST NOT silently max sequences/lower lockTime/drop outputs/reuse stale auth to force finality; unspentness conflicts reported without crediting competitors. Fully-signed non-final receipt internalization MUST fail; overlay ack cannot waive finality.
- Host responsibilities: Processors must retain/agree latest revision; wallet must monitor, reconcile uncertain outcomes, and never claim acceptance from weak signals.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0207-R051
- Requirement: internalizeAction uses basket insertion with per-asset basket and insertionRemittance.customInstructions = strict JSON {version:1,assetId,derivationPrefix,derivationSuffix,senderIdentityKey}+optional profileData (no extra members; deploy receipt assetId ISSUE for derivation, actual ID/basket from completed tx; wallet-selected root; unknown/duplicate/missing MUST fail; wrong basket MUST fail not reclassify — own issuance uses automatic final-ID assignment; paymentRemittance ordinary sats remains BRC-29). customInstructions MUST fit BRC-100 1000 UTF-8 bytes except supported BRC-209/attested larger limit applied BEFORE ordinary length rejection (naming basket alone insufficient); initially bound all p color receipt strings 16MiB each+aggregate per call, then authenticate profile+enforce applicable limit before accepting any output (lower host limit explicit); other basket/binary limits unchanged. tokenProofs/proof URLs/references are NOT receipt members (MUST reject not ignore); receipts get historical admission via lookup or independently verified BRC-176 lineage (fetched/cached same exact asset/subject/completeness/chain checks; cache != validation; insufficient evidence fails); baseline current membership required unless declared attested replacement; profiles may use profileData carrier without changing tx (BRC-176 packet MUST NOT be smuggled via tx/stripped as Atomic BEEF).
- Host responsibilities: Wallet must strictly decode/bind receipt instructions and apply profile-scoped limit after authenticating profile.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0207-R052
- Requirement: Subject to declared evidence replacement, before accepting receipt wallet MUST validate complete scripts, source evidence, foreign-input authentication, historical topical admission of consumed inputs, per-asset amount/authority rules, control of each custody output; MUST NOT demand current unspentness of already-consumed receipt inputs. Same checks for foreign inputs in createAction + prospective owned outputs in signing accounting. Candidate output not yet admitted vis-à-vis completion+overlay: MUST NOT add to spendable balance before receipt admission; received outpoint itself MUST already appear admitted+unspent in spendability lookup (baseline); internalization MUST NOT silently submit absent tx to pass; missing admission MUST reject (sender/flow submits first). Wallet-created completed consensus-final actions MUST submit to every involved topic + record actual per-topic results (noSend/partial defer; coordinated non-final may submit to processors deferring final credit; deployments follow tm_color bootstrap; one topic's admission != another's; credit only after ALL required admission); Bitcoin-complete-but-overlay-failed records actual pending/error without claiming reversal; retries idempotent; partial/non-final cannot internalize as completed receipts.
- Host responsibilities: Sender/flow submits before receipt request; receiving wallet validates history+current membership and submits own creations per topic.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0207-R053
- Requirement: Optional BRC-205 attribute brc207-color=4 means wallet implements this revision's required-profile contract, scoped receipt limits and color protocol/basket/plan rules (earlier values don't establish support; BRC-209/attested remain optional profiles; default-attested implementers incl. all trust modes MAY add brc207-color-attested=1); JSON/plan version stays 1 (capability revision != serialization version). Encoding/single-occurrence/bounds per BRC-205; unknown values ignored as unsupported; MAY omit for privacy/locked/bounds (omission != non-support); presence is snapshot not authorization/proof/negotiation; MUST contain no balances/grants/inventory/history; doesn't enumerate profiles (exact support checked per operation, unsupported fails); consumers SHOULD refresh per connection and MUST discard cached on provider/account change/disconnect; every call rechecks support+permissions; BRC-205 extended-string config required before emission (legacy base-only); BRC-185 independent; MUST independently adopt BRC-205 before using attribute (spec asserts no adoption).
- Host responsibilities: Wallet must only emit =4 when full revision implemented; consumers must refresh/discard cached capability on change.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0207-R054
- Requirement: Module supports BRC-161/162 only (no assumption of p mandala drafts/BTMS/generic keys/other basket profiles; migration/recovery out of scope). Application MUST NOT strip reserved prefix or fall back to generic signing when module unavailable; no software/deployment/live conformance asserted by spec. Overlay trust is explicit+independent of SPV/consensus (current answer != future availability; commitments/scripts establish completion constraints; metadata/permissions/partial refs cannot change them); trusted module code retains keys+validates facts for policy/presentation; foreign scripts keep composability without internal signing access.
- Host responsibilities: Applications/hosts must not strip prefixes or route color ops generically.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0207-R055
- Requirement: Unless a case selects a required evidence profile, cases+Appendices A-B exercise baseline overlay admission (Appendix C = attested replacement; exceptions never for undeclared assets). Table requires: matching sender/recipient derivation; finalized deploy basket+ISSUE key; mixed-encoding one-account with BRC-162 generated outputs; unresolved/substituted/missing-overlay fail without signing/credit; opaque non-map payload handling; 2-sat-carrier/36-byte legacy service parity; known topic rejection refuses every controlled signature; foreign provenance reconstruction; split/merge/burn/mint/authority exactness; multi-leg swaps; selection/change+fixed positions; partial-offer pending/commitment accuracy; all sighash families preimage correctness + SINGLE-absent rejection; mixed allocation arithmetic+consent; foreign-script validation; required-profile enforcement across encodings; contract-resource authorization; internalize-absent-overlay rejection; retry/concurrency/abort/noSend shared reservations; inventory/balance exactness; coordinated replacement-or-explicit-failure; receipt bounds; omitted/stale capability handling without generic fallback.
- Host responsibilities: Fixture harnesses must supply trusted anchors/providers per Appendix A.0.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0207-R056
- Requirement: Examples use BRC-100 CWI JSON substrate (transport fields not method params; authenticated browser source/origin supply caller identity — caller originator cannot impersonate; other substrates carry same args/results with own framing). Error codes illustrative (1 general,2 unsupported,6 invalid,7 insufficient); conformance = stated failure+no unauthorized side effects, not wording/new registry; UI/fee/nonce/reference wallet choices; shown bytes one valid outcome, user-visible facts+validation outcomes required; amounts integer units unless stated. Fresh fixture state per case; synthetic txs never submit live; initial sources prevalidated with coinbase anchors from height 100000 matured at tip 100200 in controlled tracker+authoritative store — harness MUST supply trusted anchor state (raw txs alone are not SPV proofs; production must verify real chain evidence); txid-only BEEF resolves only via authoritative fixture store (removal cases fail); BRC-176 packets retain source bodies. Test roots 11/22/33 public, anyone=1; ISSUE tuple/suffix conventions; explicit-input cases include fixture unlocks (receiving wallet still checks permissions+final action; no app access to protected keys shown); successful createAction defaults version1/locktime0/final sequences/shown order/10-sat fee unless stated; normal processing succeeds on Bitcoin+overlays unless stated; success never asserts mining finality.
- Host responsibilities: Harness/host must supply trusted anchors, authoritative txid store, fixture identities; never submit fixtures live.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0207-R057
- Requirement: A.01 capability discovery; A.02 omitted capability; A.03 unrecognized metadata; A.04 original deploy (ISSUE) key; A.05 counterparty ownership; A.06 privileged root selection; A.07 reject alternate identifier spellings; A.08 wallet without module; A.09 per-asset inventory; A.10 authority inventory; A.11 relinquishing tracking preserves key protection; A.12 auxiliary cryptography unavailable; A.13 digest is not spend authorization — each as complete CWI request/response with required validation outcomes (grouped; see R018-R023/R053 for obligations).
- Host responsibilities: Fixture wallet must implement module dispatch for full A-series; subset adapter covers projected rows only.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0207-R058
- Requirement: A.14 automatic selection/change/signing; A.15 explicit managed input+remittance; A.16 current overlay answer+provider trust; A.17 absent current overlay membership; A.18 conflicting trusted providers; A.19 unavailable overlay; A.20 explicit input needs no topic hint; A.21 plan cannot select lookup service URL; A.22 known transactions cannot hide tokens; A.23 unresolved txid-only source; A.24 insufficient eligible token balance; A.25 insufficient satoshi funding; A.26 user declines final action; A.27 no silent permission escalation (grouped; obligations in R024/R025/R028/R041/R044).
- Host responsibilities: Wallet must authenticate providers, fail closed, and honor declines without escalation.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0207-R059
- Requirement: A.28 fixed-supply issuance; A.29 authority issuance; A.30 mint+retain authority; A.31 split authority; A.32 combine authority; A.33 transfer authority; A.34 end authority; A.35 explicit value burn; A.36 transfer declaration cannot authorize burn; A.37 over-output value transition; A.38 exact uint64+display decimals; A.39 deploy at invalid output position; A.40 receive legacy supply+spend in binary form (grouped; obligations in R002/R029-R031/R043).
- Host responsibilities: Wallet must obtain operation-specific consent and validate deploy position/authority before signing.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0207-R060
- Requirement: A.41 two-asset swap; A.42 three-asset composable swap; A.43 sell tokens for satoshis; A.44 buy tokens with satoshis; A.45 foreign script input valid execution; A.46 invalid provided foreign unlocking script; A.47 create offer before other party signs; A.48 complete pending swap; A.49 counterparty input spent before completion; A.50 reject invalid completion script; A.51 previously committed fields cannot change silently (grouped; R032/R040/R041/R044/R045).
- Host responsibilities: Each party's wallet independently authorizes its inputs; completion revalidates before processing.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0207-R061
- Requirement: A.52 ALL; A.53 NONE; A.54 SINGLE; A.55 ALL|ANYONECANPAY; A.56 NONE|ANYONECANPAY; A.57 SINGLE|ANYONECANPAY; A.58 verify against tx digest; A.59 invalid consensus signature context; A.60 derivation selector must match source; A.61 preserve exact composable positions (grouped; R037-R039).
- Host responsibilities: Wallet computes digests from authenticated data; verification uses hashToDirectlyVerify tuple.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0207-R062
- Requirement: A.62 unsatisfiable output positions; A.63 plan chunks interleaved/out-of-order; A.64 duplicate plan chunk; A.65 missing plan chunk; A.66 duplicate JSON members; A.67 caller-supplied service URL not envelope field; A.68 invalid byte-array elements; A.69 malformed UTF-8; A.70 count overflow before allocation; A.71 metadata integers not booleans; A.72 complete locally without sending (grouped; R034-R036/R042).
- Host responsibilities: Wallet must bound allocation before decoding plans/envelopes.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0207-R063
- Requirement: A.73 send previously prepared action; A.74 abort after releasing signature; A.75 concurrent action cannot reuse reserved input; A.76 retry completed pending reference; A.77 internalize admitted swap receipt; A.78 historical admission differs from current spendability; A.79 internalization never silently submits; A.80 wrong receipt basket; A.81 wrong receipt derivation; A.82 internalize completed deploy authority; A.83 idempotent receipt retry; A.84 receipt instructions reject embedded proofs; A.85 wallet-held lineage with current receipt admission; A.86 foreign destination not wallet credit; A.87 duplicate explicit input does not duplicate value; A.88 declared asset set must equal transaction; A.89 signature override must name consumed managed input; A.90 action-label queries retain matching; A.91 send to arbitrary foreign locking script; A.92 executed OP_CODESEPARATOR determines scriptCode; A.93 missing branch material prevents preimage decision; A.94 direct signature for committed partial swap (grouped; R032/R045/R051/R052).
- Host responsibilities: Wallet must maintain reservations/exposure, validate receipts historically+currently, never silently submit on internalize.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0207-R064
- Requirement: A.95 decline unguaranteed swap; A.96 conditional consideration with verified remedy; A.97 legacy mint authorized by authority; A.98 authority does not fund legacy transfers; A.99 legacy burn output cannot enter value custody; A.100 lookup results must match requested outpoints; A.101 documented lower host resource limit; A.102 Bitcoin processing succeeds but overlay fails (grouped; R029/R030/R040/R041).
- Host responsibilities: Wallet must record per-topic outcomes without claiming reversal; remedies must be wallet-verified.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0207-R065
- Requirement: A.103 managed-only two-phase action; A.104 process managed-only pending action; A.105 discover multiple assets without knowing IDs; A.106 discover authority-only asset on next page; A.107 BRC-112 token-unit balance; A.108 authority balance is capability count; A.109 reserved value excluded from available; A.110 numeric summary of uint64 max over JSON; A.111 numeric balance at JS exact boundary; A.112 aggregate >uint64 succeeds; A.113 binary transport cannot carry numeric balance; A.114 reject reversed balance prefix (grouped; R021-R023/R045).
- Host responsibilities: Wallet must paginate inventory coherently and aggregate exactly or error.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0207-R066
- Requirement: A.115 discovery permission required; A.116 receipt UTF-8 bound enforced before module use; A.117 pending admission visible without spendable credit; A.118 cached proof with wrong scope cannot justify receipt (grouped; R007/R022/R051/R052).
- Host responsibilities: Wallet must enforce discovery permission and revalidate cached packets by exact scope.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0207-R067
- Requirement: A.119 height-constrained auction offer; A.120 revise sequence+regenerate signatures; A.121 reject stale signature on sequence update; A.122 do not process signed non-final bid as settled; A.123 higher bid is new authorized context; A.124 all-final sequences bypass future lockTime; A.125 settle after lock height+admit token leg; A.126 earlier bid consumes named token input; A.127 reject internalization of fully-signed non-final receipt; A.128 abort does not expire auction signature; A.129 bootstrap issuance via shared discovery topic; A.130 discovery succeeds but no per-asset provider; A.131 discovery admission insufficient for incoming receipt; A.132 non-P balance wire compatibility; A.133 P-basket balance resource exhaustion fails explicitly; A.134 processor coordination required before partial offer; A.135 accept higher sequence via coordinated processors; A.136 valid revision refused by processor is explicit failure; A.137 timeout leaves acceptance uncertain; A.138 older revision cannot revive after restart; A.139 identical accepted bytes idempotent resubmission; A.140 cancellation requires processor reconciliation (grouped; R046-R050/R027).
- Host responsibilities: Wallet+processors must arrange coverage before release and reconcile uncertainty explicitly.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0207-R068
- Requirement: A.141 overlay answer cannot stand in for processor acceptance; A.141a fixtures for required-profile cases; A.142 unknown required profile; A.143 known ID unsupported version; A.144 advisory data does not acquire authority; A.145 omitting requirements from successor cannot remove them; A.146 successor cannot replace required map; A.147 malformed critical metadata fails wallet processing; A.148 every required profile must be supported; A.149 authorize contract update with unchanged token quantity; A.150 protocol grant does not authorize resource update; A.151 required state cannot be silently dropped; A.152 restricted resources remain discoverable; A.153 restricted resources excluded from available balances; A.154 caller profile data cannot introduce requirement/grant; A.155 no-overlay declaration is not validation bypass; A.156 legacy JSON cannot declare profiles; A.157 declared profile data checked rather than trusted; A.158 required profile data in receipt instructions; A.159 required profile data in action plan (grouped; R003-R007/R016/R017). Note spec numbers two distinct headings A.141 (9308 closing processor series in A.119-A.140 range textually, and 9352 opening this series).
- Host responsibilities: Wallet must authenticate deploy req immutably and check profileData by exact schema/scope.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0207-R071
- Requirement: B.3: direct+managed signing MUST agree accept/reject; rejection releases no signature/capability. B30-B35 SINGLE matched/absent (BIP143+Chronicle, ±ANYONECANPAY: absent rejects even with zero hashOutputs; Chronicle absent = constant-1 digest, never permissible vector; signed message always from selected algorithm never caller digest). B36 NONE may sign only under unilateral-disposition/verified-safeguard authorization. B37-B38 ALL|ANYONECANPAY conditional swap rejects without verified remedy, may sign with wallet-verified remedy (remedy outside BRC). B39 no-hint derivation; B40 inputTopics rejects as unknown v1; B41 differing wallet policies each fail/proceed per own config; B42 issuer-convention mismatch: no counterparty-acceptance promise, apply own policy pre-release; B43 stale/disagreeing evidence rejects pre-signing (old proof no substitute); B44 delayed actor bounded by authorized disposition/remedy else reject initial release; B45 one party's signature cannot spend/invalidate another's input/asset. Provider/facilitator/negotiation/participation/conventions/remedies remain ecosystem choices.
- Host responsibilities: Wallet policy must verify remedies/evidence under own configuration before release.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0207-R072
- Requirement: C.0 scope: authenticated binary deploy with attested v1+stated params; unstated Bitcoin/script/custody/consent/companion checks succeed; signature-only vector provides no deploy/tx/SPV evidence and alone cannot justify acceptance. Exact vector: signer identity, invoice 2-color admission attestation-1, HMAC tweak, derived child pubkey, SHA-256 digest; message 1color-admit:v1:tm_color_<asset>:<txid>:0,2; JSON attestation {txid,outputs:[0,2],signer,signature DER}; high-S twin equally valid; both verify with derived child, neither against raw identity; reordering/removing output/changing topic/keyID 2/newline fails; unsorted outputs reject even if separately signed; BRC-175 retained raw-key negative must fail this construction.
- Host responsibilities: Verifier must derive anyone child from signer identity+invoice; never raw identity/caller child.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0207-R073
- Requirement: C.1 cases C01-C39 (users' BRC-189 identities P/Q, outsider R; P(X)=valid attestation): default may accept offline; undeclared asset keeps baseline (C02); inherited deploy policy applies (C03), downstream substitution rejects (C04); bad schema rejects pre-signing (C05); any/same/all/identity coverage incl. distributed/missing/empty/same-fail/succeed/all-fail/succeed/fixed/wrong-key/no-inflation (C06-C15); concurrent trust change reevaluates (C16), later loss restricts future only (C17), fixed identity membership-irrelevant (C18); diamond memoize-valid (C19), competing branches reject (C20), omitted branch rejects despite quantity (C21), mined-only fails token coverage (C22), attested-only without Bitcoin evidence rejects (C23), partial output list never covers other outputs (C24), no quantity bypass (C25), authority branch validated (C26), anchor consumed in-graph is normal (C27), known conflict defeats (C28), ISSUE empty-leaf construct/sign but no credit/anchor pre-attestation (C29), deploy receipt ISSUE-derivation+resolved evidence (C30), multi-asset/mixed-policy independence (C31), attested+209 composition per-asset, both-on-one fails (C32), incomplete signatures pending-only (C33), non-final auction processor rules not waived (C34), companion needs reject (C35), duplicate/malformed reject pre-signing/persistence/submission (C36), 16MiB explicit bounds (C37), alternate evidenceProfile uses companion carrier no default fallback (C38), invalid delegation rejects, URI != code authority (C39).
- Host responsibilities: Wallet must snapshot trust, validate complete frontier+companions, and fail closed on schema/delegation errors.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0207-R074
- Requirement: C.2 cases C40-C56: accepted offline persists once with color_offline+deferred presentation, no implicit broadcast (C40); reserve+extend without double-count, forward ancestor/submission/lifecycle data (C41); missing companion settlement data rejects (C42); protected never-lifecycle verified+policy-applied, shown as sender disposition not finality (C43); missing lifecycle fails protected delivery, bundle/display cannot assert never (C44); forged/changed lifecycle (incl. edited deadline) rejects, children cannot reset timers/rewrite ancestors (C45); finite mixed roots evaluated in own units, either expiry blocks descendants (C46); restart recovers durable bytes/reservations/exposure, lease expiry never frees signed inputs (C47); explicit batch send validates ancestor closure first (C48); known bad closure fails pre-publish (C49); partial settlement keeps per-txid outcomes, no rollback of published members (C50); uncertain submission retains exposure, reconcile+idempotent retry, no replacement payment (C51); negative ack on never keeps permanently sent (C52); delayed finite send past deadline handled by reclaim rules (C53); settled graph removes color_offline only for eligible outputs (C54); final refusal removes credit, retains evidence/exposure, no goods recovery (C55); untimed attestation age cannot be claimed (C56).
- Host responsibilities: Wallets must persist/forward lifecycles+submissions, honor finite-root expiry, and retain exposure under uncertainty.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0207-R075
- Requirement: C.3: with BRC-205 metadata enabled + default attested profile + BRC-175 bundles + BRC-177 batches, getVersion may return 'example-1.2.3; brc207-color=4; brc207-color-attested=1; brc175-offline=2; brc177-nosend=2;' disclosing no holdings/granting no permission (omission != non-support; calls still enforce declarations+authorization). Balance fixture: 40 settled + 60 offline unreserved (=100) with 25 reserved excluded; listOutputs p color balance <tag> returns totalOutputs '100' (BRC-112 string encoding in example), outputs []; presentation distinguishes 40 settled vs 60 deferred (scalar = spending capacity); trust reevaluation dropping offline → '40' + restricted state; unestablishable balance → explicit error not guessed sum.
- Host responsibilities: Wallet must not advertise profiles it cannot enforce on every call.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0209-R001
- Requirement: Profile is optional; unsupported wallets MUST fail rather than use ordinary token handling.
- Host responsibilities: Host must keep 209 payloads out of generic signing/indexer fallbacks and surface an explicit unsupported error.
- Assumptions: Profile support is never advertised by any traced surface (color207 discover is brc207-color=4 only).
- Verdict: PARTIALLY_SATISFIED

## BRC-0209-R002
- Requirement: Profile identifier is exactly https://brc.dev/209 and its descriptor is exactly {"version":1,"params":null} in the original deploy's req map.
- Host responsibilities: Host must extract the req descriptor from the actual deploy payload; a caller-supplied URL string alone is not evidence.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0209-R003
- Requirement: This is one mode, not a collection of independent flags; other versions or parameters fail.
- Host responsibilities: Host must not map unknown version/params values onto this mode or a neighbouring profile.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0209-R004
- Requirement: The declaration MUST be in a BRC-162 binary deploy; BRC-161 JSON cannot select this mode.
- Host responsibilities: Host/wallet layer must run the binary-deploy check; do not infer mode from JSON display fields.
- Assumptions: BRC-161 legacy scripts classify differently in coin_check and carry no binary payload.
- Verdict: PARTIALLY_SATISFIED

## BRC-0209-R005
- Requirement: BRC-162 immutability, strict payload parsing and binary-prefix precedence apply; later outputs cannot introduce the mode for an identifier whose original declaration lacks it, or remove it by omitting payload data.
- Host responsibilities: Host must compare every involved output's payload against the original declaration and reject conflicts.
- Assumptions: Assumes the supplied declarationTx is the original deploy; uniqueness/lineage are out of scope by design.
- Verdict: PARTIALLY_SATISFIED

## BRC-0209-R007
- Requirement: Other required profiles remain enforceable including their history/identity/transition requirements; this profile removes only its listed baseline obligations, never another profile's; incompatible requirements fail.
- Host responsibilities: Host must enforce every other required profile from the same payload before accepting; never drop unknown req entries.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0209-R008
- Requirement: For each resolved asset ID in a signature request, action plan or receipt, the caller MUST supply the asset-scoped profileData leaf as exactly {"declarationTx": "<lowercase raw transaction hex>"}.
- Host responsibilities: Host must strictly decode profileData, reject duplicate/extra members, and bind the leaf to the exact request/receipt strings.
- Assumptions: Resolved asset IDs only; ISSUE handled separately (absent here).
- Verdict: PARTIALLY_SATISFIED

## BRC-0209-R011
- Requirement: The wallet MUST select the asset ID's actual output and require a BRC-162 binary deploy at index 0, validating its prefix and syntactic quantity/role rules.
- Host responsibilities: Host must not accept a deploy-shaped script at a non-zero index as the declaration anchor.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0209-R012
- Requirement: The wallet MUST strictly decode the applicable payload and verify this exact descriptor and every other required profile; a display label or caller-supplied parsed map is not declaration evidence.
- Host responsibilities: Host must verify each additional required profile from the same payload bytes; never trust parsed req maps.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0209-R013
- Requirement: The wallet MUST match every involved source and destination's declared asset ID, and reject conflicting repeated req maps under BRC-162.
- Host responsibilities: Host must enumerate involved IDs from the plan/receipt itself and demand a leaf per ID; an empty row list must not validate a 209 operation.
- Assumptions: Typed rows are assumed bound to the original instructions (stated in validate_receipt_evidence comment).
- Verdict: PARTIALLY_SATISFIED

## BRC-0209-R015
- Requirement: The wallet MUST NOT describe this check as confirmed issuance, issuer identity, supply validation, or proof that a current output descended from the declaration; anyone can create another output naming the same identifier.
- Host responsibilities: Wallet UI/API must label 209 records as declared-bytes only, never as confirmed issuance or supply.
- Assumptions: Anyone-can-name-the-id property is inherent to the hash-binding design.
- Verdict: PARTIALLY_SATISFIED

## BRC-0209-R016
- Requirement: A new ISSUE deploy uses ISSUE and an empty leaf {}; its declaration is read from the proposed transaction itself; after finalization the actual ID and full transaction bytes replace the provisional record retaining the original key tuple; subsequent requests supply declarationTx normally.
- Host responsibilities: Host must read the declaration from the proposed deploy, keep the provisional ISSUE key tuple, and swap in the final id/bytes atomically.
- Assumptions: Baseline doc statement relied on after independent code reading.
- Verdict: INDETERMINATE

## BRC-0209-R017
- Requirement: An internalization ISSUE remittance reads the declaration from its completed subject transaction; ISSUE never identifies an existing input in plan/evidence metadata; the preserved original ISSUE key-derivation tuple remains usable to sign that deploy output and its resolved asset ID selects the declaration evidence.
- Host responsibilities: Host must keep ISSUE-as-new-deploy and resolved-ID evidence strictly separate and never accept ISSUE as an existing-input identifier.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0209-R018
- Requirement: Evidence is required for every involved ID using this profile, including foreign resources and requested destinations; repeated declaration evidence MUST agree.
- Host responsibilities: Host must derive the involved-ID set from the operation and require exactly-agreeing evidence per ID.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0209-R019
- Requirement: A wallet MAY cache verified bytes by exact ID to avoid repeated verification, but cache presence does not permit an omitted leaf in these requests.
- Host responsibilities: If caching is added, key it by exact asset ID plus exact bytes and still require the leaf in each listed request type.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0209-R020
- Requirement: signAction and continuation/processing of an existing action use its retained, validated plan and evidence; read queries use the record's authenticated requirements and do not infer support from a basket name.
- Host responsibilities: Host must persist validated plan+evidence with the action and key read support off authenticated requirements, never basket strings.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0209-R021
- Requirement: Evidence travels only in profileData["https://brc.dev/209"][assetId], or its ISSUE entry; it is not a BRC-176 packet or an extra transaction in ordinary Atomic BEEF; URLs, proof references and automatic network retrieval are not part of this profile.
- Host responsibilities: Host must reject declarations arriving via BEEF, URLs or proof references and must not fetch them from the network.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0209-R022
- Requirement: Duplicate or extra members, mismatched IDs, invalid hex or missing declarations fail before signing or receipt acceptance.
- Host responsibilities: Host must run all leaf checks before any signing, reservation or crediting step.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0209-R023
- Requirement: For internalizeAction basket insertions into this profile's p color baskets, the complete customInstructions string MAY exceed the ordinary 1000-byte limit but MUST NOT exceed 16 MiB (16,777,216 UTF-8 bytes).
- Host responsibilities: Production internalize paths must apply the 209 exception only after declaration validation (see following requirements); until then they remain fail-closed non-support.
- Assumptions: bsv-h1wa.5 pinned constants were treated as a lead and re-derived from the pinned 209/207 texts and the charger code this audit.
- Verdict: PARTIALLY_SATISFIED

## BRC-0209-R024
- Requirement: The sum of all p color receipt instruction strings in one internalizeAction call MUST also fit the 16 MiB limit.
- Host responsibilities: Host must present every p color receipt row of the call to the budget walk, including other-profile color rows.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0209-R025
- Requirement: This exception requires a valid, supported declaration and valid module receipt instructions; a basket label alone cannot establish eligibility.
- Host responsibilities: Host must classify MinimalResource rows only from an authenticated, supported declaration plus validated module instructions - never from the basket string.
- Assumptions: Typed-row binding assumption stated at validate_receipt_evidence (L612-613) and in capability-evidence assumptions.
- Verdict: PARTIALLY_SATISFIED

## BRC-0209-R026
- Requirement: Count the actual encoded strings, including repeated evidence and JSON/hex overhead.
- Host responsibilities: Integrating hosts must measure the serialized customInstructions bytes, not parsed-field lengths.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0209-R027
- Requirement: Enforce bounds before large allocation or hex decoding.
- Host responsibilities: Hosts must route all receipt evidence through the budgeted entry point and pre-size-check declaration hex on signing paths (envelope bound).
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0209-R028
- Requirement: A smaller documented host or transport limit MUST produce an explicit error, never truncation or partial acceptance; other receipts retain their ordinary limit.
- Host responsibilities: Hosts with lower limits must document them and fail the whole call explicitly; integrators must not retry with truncated evidence (A.9).
- Assumptions: Ordinary limit is BRC-100's 1000 UTF-8 bytes via BRC-207 L1439-1440, verified in pinned 207 text.
- Verdict: PARTIALLY_SATISFIED

## BRC-0209-R029
- Requirement: Signature envelopes and reconstructed action plans retain BRC-207's existing 16 MiB limits; binary string framing is unchanged and codecs enforcing the earlier limit may explicitly reject the call.
- Host responsibilities: Host must enforce 16 MiB (or a smaller documented limit) on envelopes/plans before allocation/JSON decode, with explicit errors and no silent evidence omission.
- Assumptions: Binary framing unchanged: wire100/C blob framing was not assessed as a 209-specific change.
- Verdict: INDETERMINATE

## BRC-0209-R030
- Requirement: For an authenticated 209 identifier, token ancestry/back-to-deploy validation, historical admission, overlays/SLAP/bootstrap/topical membership/spendability lookups/preflight/submission/admission, and token quantity conservation/provenance/supply/minting-authority/mint-burn-transfer accounting (incl. authority continuity) do not apply.
- Host responsibilities: Host implementing 209 must skip exactly these checks for 209 IDs only and keep them for all other assets.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0209-R031
- Requirement: A wallet MUST NOT require the removed baseline checks as prerequisites for this profile alone.
- Host responsibilities: Do not gate 209 resources on overlay admission, BRC-176 packets or conservation checks.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0209-R032
- Requirement: Ordinary BRC-161/162 indexers and BRC-176 validators remain unchanged: they may reject these outputs, and their base validity results are not assertions made by this profile.
- Host responsibilities: Do not present indexer/validator rejection of 209 outputs as a wallet-profile failure, or vice versa.
- Assumptions: Scope limited to traced surfaces; overlay/indexer beads own those paths.
- Verdict: INDETERMINATE

## BRC-0209-R033
- Requirement: Asset ID, script encoding, exact uint64 field, deploy-position rules and the zero-versus-positive role discriminator remain syntactically meaningful; the field is a declared quantity, not a verified conserved balance; zero is not proof of an authorized minting capability; a resource may be created/changed/disappear without same-ID input or token authority, without waiving consent for protected keys/resources.
- Host responsibilities: Host must keep syntactic parsing strict while never deriving balance/authority facts from the declared field.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0209-R034
- Requirement: Every encountered identifier is evaluated independently; this mode cannot propagate through a transaction to ordinary assets.
- Host responsibilities: Evaluate each asset ID's profile independently; never let a 209 declaration relax checks for ordinary assets in the same transaction.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0209-R035
- Requirement: BRC-207 ordinary Bitcoin source authentication, BEEF/SPV requirements, exact source scripts and satoshi values, DSAP, signature coverage, key isolation, script validation, reservations and exposure tracking remain mandatory; the declaration exemption applies only to the configuration anchor (a declaration tx used as input/subject must independently meet ordinary requirements; an arbitrary raw transaction is not proof of an available UTXO).
- Host responsibilities: Host must authenticate every subject input under ordinary Bitcoin rules independent of declaration evidence; never treat declarationTx as UTXO availability.
- Assumptions: Chain/SPV trust is host-provided by design; assessed here only for 209-path wiring.
- Verdict: INDETERMINATE

## BRC-0209-R036
- Requirement: There is no additional token-level assertion of current unspentness; wallets use ordinary Bitcoin conflict/processing policy, reject known spent or conflicting resources, and describe pending or uncertain state accurately; successful processing requires normal Bitcoin acceptance.
- Host responsibilities: Host must apply ordinary conflict policy to resources and label pending/uncertain resources accurately; local possession is not availability.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0209-R037
- Requirement: Wallets MUST support module-derived P2PKH resources; arbitrary contract scripts use BRC-207 verified signing-role/executed-script-path rules (public key in script or supplied code-offset alone is insufficient); no asset-specific business validation may be required when ordinary execution establishes the signing context; an undeterminable signing context fails that signature until material is supplied, missing other unlocking scripts may stay pending, and a completed transaction must pass all required script checks.
- Host responsibilities: Host must establish signing roles from validated execution paths only and fail closed when material is missing.
- Assumptions: color207 baseline evidence is for unprofiled fixed deploys, explicitly not 209 resources.
- Verdict: INDETERMINATE

## BRC-0209-R038
- Requirement: The wallet MUST authorize each exercise of a protected role and its actual commitment even when the declared quantity is unchanged; continuing authority may be granted, narrower permissions require establishable facts, unknown application semantics cannot be presented as verified conditions, and ownership/entitlement/authenticity/contract-success claims require additional validation.
- Host responsibilities: Host must authorize each resource role exercise/commitment separately from quantity changes and generic grants.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0209-R039
- Requirement: All BRC-207 signature modes and input/output position constraints remain available (partial, noSend, sendWith, two-phase), and non-final processor coordination plus higher-sequence replacement responsibility remain mandatory before non-final signature release.
- Host responsibilities: Host must retain processor coordination and replacement duties for non-final 209 signatures exactly as for ordinary tokens.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0209-R040
- Requirement: Each action plan MUST contain exactly one {assetId, operation:"resource"} entry for each 209 identifier (including ISSUE for a new deploy); ordinary token operation names MUST NOT be used for those IDs; the entry authorizes nothing by itself and exact scripts/declared fields must be preserved without manufacturing change or repairing apparent non-conservation.
- Host responsibilities: Host plan builder must emit exactly one resource entry per 209 ID (ISSUE for new deploys) and preserve requested scripts/fields verbatim.
- Assumptions: Absence sampled by targeted rg over pkgs/adapters/cli/library and both wallet trees (dist bundle excluded as generated).
- Verdict: INDETERMINATE

## BRC-0209-R041
- Requirement: Resources MUST be selected explicitly; wallets MUST NOT automatically select, merge, split or generate change for them as fungible funding; ordinary satoshi selection/change remain available; createAction may auto-sign a selected resource only with constructible/validatable unlock plus required resource and satoshi authorization; arbitrary foreign scripts and mixed transactions remain supported without automatic custody assumptions.
- Host responsibilities: Host must require explicit resource selection and separate resource+satoshi authorization before any auto-sign.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0209-R042
- Requirement: Managed resources use BRC-207's per-asset baskets and authenticated remittance derivation; the zero/positive discriminator chooses the authority or value basket for storage compatibility without asserting base-token rights.
- Host responsibilities: Host must store 209 resources in the discriminator-selected baskets as a storage convention only.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0209-R043
- Requirement: Receipts require completed consensus-final transactions, normal Bitcoin source/script validation, no known conflicting spend, verified wallet control and all applicable profile checks; no token overlay or lineage is required; internalization does not itself broadcast.
- Host responsibilities: Host receipt path must run ordinary Bitcoin checks plus profile checks, credit restricted state only, and never broadcast as a side effect.
- Assumptions: Generic internalize evidence sampled at actions100/runtime/native entry points only.
- Verdict: INDETERMINATE

## BRC-0209-R044
- Requirement: A locally accepted unreserved resource is spendable:false with color_state_restricted (reserved/pending takes precedence); value and authority balance selectors return "0" for accessible existing baskets; inventory exposes actual outpoints/scripts/declared fields under ordinary read permissions; the wallet MUST distinguish these from validated fungible holdings and MUST NOT claim issuer-authorized supply or provenance; spent records leave inventory normally.
- Host responsibilities: Host must tag accepted unreserved resources restricted, zero both balances, and keep actual outpoints/scripts/fields readable without supply/provenance claims.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0209-R045
- Requirement: These resources MUST NOT enter automatic amount-based netting or satisfy an ordinary token balance/payment requirement; exchanges require independent authorization of the other legs, incoming resource quantities cannot reduce a normal debit or satisfy a quantitative spending allowance, and incoming satoshis follow ordinary DSAP.
- Host responsibilities: Host must authorize exchange legs independently and never net resource quantities or spend them via allowances.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0209-R046
- Requirement: Conditional exchanges retain BRC-207 commitment requirements: the promised resource must be bound by transaction/script conditions or another validated safeguard; a matching asset ID and declared quantity alone cannot guarantee authenticity or a unique resource; additional required profiles may strengthen conditions and this profile never suppresses them.
- Host responsibilities: Host must bind promised resources via ALL|FORKID-style commitments or validated safeguards, never ID+quantity alone.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0209-R047
- Requirement: This profile requires BRC-207 capability revision 3 or a subsequently specified compatible revision; revision 3 does not advertise profile support, so the wallet MUST check the exact descriptor on each operation; older or unsupported implementations fail explicitly and applications MUST NOT retry by stripping the profile or using ordinary token/generic signing fallbacks.
- Host responsibilities: Host must check the exact descriptor per operation and fail explicitly; never strip profiles or fall back to generic signing on 209 failure.
- Assumptions: BRC-207 rev3+ requirement taken from pinned 209 text; 207 revision mechanics owned by BRC-207 review.
- Verdict: PARTIALLY_SATISFIED

## BRC-0209-R048
- Requirement: Failures use BRC-207's BRC-100 error channel; missing/conflicting evidence, unsupported requirements, resource limits, unavailable signing context, denied consent and ordinary Bitcoin failures MUST be reported without signature release, receipt acceptance or partial balance changes; after a signature has escaped, exposure rules still apply.
- Host responsibilities: Host must surface all listed failures on the BRC-100 channel with no signature release, receipt acceptance or balance mutation.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0209-R049
- Requirement: Appendix A.3: a 1665-byte p color receipt instruction string (authenticated 209 declaration) is accepted for internalization, recorded restricted with no fungible credit, without adding the declaration to Atomic BEEF.
- Host responsibilities: Production internalize must route p color receipts through declaration authentication before applying the 16 MiB exception (207 L1441-1445 ordering).
- Assumptions: Appendix A fixtures are offline examples; Bitcoin acceptance facts in A.3 remain host-established.
- Verdict: PARTIALLY_SATISFIED

## BRC-0209-R050
- Requirement: Appendix A.1/A.2: signing an explicitly authorized 209 resource update (quantity 7 -> 99, no overlay/lineage) succeeds, and createAction may auto-sign an explicitly selected P2PKH resource preserving the requested quantity with no token change.
- Host responsibilities: Host must implement resource signing/auto-sign with explicit selection, consent, reservations and exact-field preservation.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0209-R051
- Requirement: Appendix A.4/A.5: inventory lists the actual resource outpoint/script with spendable:false + color_state_restricted, while the exact balance and authority selectors for the same basket return "0" despite declared quantity 7.
- Host responsibilities: Host must implement restricted inventory plus zero-valued exact selectors for 209 baskets.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0209-R052
- Requirement: Appendix A.6/A.7: a one-byte declaration mutation fails TXID binding with no signature release, and omitting the profileData leaf fails even for a previously seen resource (cache/remembered state does not waive request evidence).
- Host responsibilities: Host must re-verify the leaf on each new request; remembered resources/caches never substitute.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0209-R053
- Requirement: Appendix A.8: a generic protocol grant plus fee approval does NOT authorize the resource operation; denial releases no signature even though hash binding and script validity pass.
- Host responsibilities: Host must gate resource role exercises on resource-specific authorization independent of protocol/fee grants.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0209-R054
- Requirement: Appendix A.9: an older/unsupported module explicitly rejects the extended (>1000-byte) 209 receipt with no truncation and no retry through a non-module basket.
- Host responsibilities: Unsupported builds must keep explicit rejection; never truncate evidence or re-basket to evade the bound.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0209-R055
- Requirement: Appendix A.10/A.11: non-final processor coordination remains mandatory (no non-final signature released without it), and the A.11 boundary table holds (v2/non-null params fail; partial multi-profile support fails; other-profile/ordinary limits retained; >16 MiB or aggregate-overflow receipts reject before allocation/partial acceptance; undeterminable signing context fails; consumed/racing resources follow ordinary Bitcoin policy; invalid unlocking script rejects completion).
- Host responsibilities: Host must implement A.10 coordination gating and ordinary Bitcoin completion/consumption rules for resources.
- Assumptions: A.11 rows pointing at BRC-207 message shapes inherit BRC-207's own audit status.
- Verdict: INDETERMINATE

## BRC-0228-R001
- Requirement: Sender-side profile of BRC-29: P2PKH payments a recipient can internalize with existing BRC-100 wallets, where beneficiary outputs are derived as if a fresh ephemeral key were the sender identity key, the ephemeral public key occupies senderIdentityKey, inputs/change stay under the real identity key, and the result is pseudonymous (not anonymous) remittance unlinkability toward the beneficiary.
- Host responsibilities: Sender host must implement the ephemeral lifecycle and compose beneficiary outputs with a real-identity createAction; Bend supplies derivation/record primitives only.
- Assumptions: Recipient internalization is the unmodified BRC-29 path; only sender key choice differs.
- Verdict: PARTIALLY_SATISFIED

## BRC-0228-R003
- Requirement: For each payment the sender MUST generate a fresh ephemeral secp256k1 private key e (public key E) sampled independently with a CSPRNG; e MUST NOT be a deterministic function of the sender identity key or any reusable wallet secret.
- Host responsibilities: Sender host must sample e from a CSPRNG per payment, never derive it from the identity key or other reusable secrets, and must keep e inside the wallet boundary until outputs are derived.
- Assumptions: Sender host entropy is sound; Bend receives only E (public) and cannot observe how e was sampled.
- Verdict: INDETERMINATE

## BRC-0228-R004
- Requirement: E MUST be the 33-byte compressed secp256k1 public key for e, encoded as 66 lowercase hexadecimal characters with prefix byte 02 or 03.
- Host responsibilities: Hosts remitting E as text must supply the canonical 66-char lowercase compressed encoding; Bend derivation lanes accept SEC bytes and enforce on-curve validity there.
- Assumptions: (none)
- Verdict: PARTIALLY_SATISFIED

## BRC-0228-R005
- Requirement: E is used only as the BRC-42 counterparty ("sender identity") public key when deriving beneficiary output keys under this profile, for that transaction only.
- Host responsibilities: Sender host must use e solely as the BRC-42 sender key for beneficiary outputs of that one payment.
- Assumptions: The caller supplies e as the private key for beneficiary derivation and the beneficiary identity key as counterparty.
- Verdict: PARTIALLY_SATISFIED

## BRC-0228-R006
- Requirement: The sender MUST discard e after payment outputs are derived (or retain it only under a payment-local privacy policy); reuse of (e, E) across distinct payments is FORBIDDEN.
- Host responsibilities: Sender wallet must discard e after derivation (or payment-local retention only) and must never reuse (e, E) for a distinct payment.
- Assumptions: Sender wallet keeps any ephemeral-key history needed to enforce non-reuse within its own boundary.
- Verdict: INDETERMINATE

## BRC-0228-R007
- Requirement: The sender's long-term identity key MUST NOT be placed in the payment remittance for beneficiary outputs under this profile.
- Host responsibilities: Sender hosts must not remit the long-term key under this profile; verifiers invoking separation checks must supply the authentic long-term key, not a host-asserted substitute.
- Assumptions: The verifier/caller supplies the sender's genuine long-term public key; Bend cannot know it from the remittance alone.
- Verdict: PARTIALLY_SATISFIED

## BRC-0228-R009
- Requirement: keyID is "<derivationPrefix> <derivationSuffix>" with a single ASCII space separator (and counterparty is the beneficiary identity key on the send side).
- Host responsibilities: Sender host must supply the genuine beneficiary identity key as counterparty; Bend validates only its SEC shape.
- Assumptions: Prefix/suffix alphabets are unconstrained by BRC-228 (as in BRC-29); only the single-space structure is pinned.
- Verdict: PARTIALLY_SATISFIED

## BRC-0228-R010
- Requirement: The BRC-42 shared secret is ECDH(e, beneficiaryIdentityKey) on the send side and ECDH(beneficiaryPrivateKey, E) on the receive side; the HMAC-over-invoice and child-key steps are exactly BRC-42.
- Host responsibilities: Sender host passes e as the derivation private key; recipient derives with its identity private key and remitted E.
- Assumptions: BRC-42/43 derivation primitives are as assessed under BRC-0042/BRC-0043.
- Verdict: PARTIALLY_SATISFIED

## BRC-0228-R011
- Requirement: Beneficiary output construction: obtain the beneficiary identity key (discovery out of scope), generate ephemeral (e, E) and a payment-wide derivationPrefix, generate a unique derivationSuffix per output, derive each output public key with BRC-42 using e and the beneficiary as counterparty, and convert it to a BRC-16 P2PKH locking script.
- Host responsibilities: Sender host must obtain the beneficiary key, generate (e, E) and prefix/suffixes, and compose derivation + P2PKH per output.
- Assumptions: Beneficiary identity key discovery (Paymail/BRC-125/out-of-band) is explicitly out of scope.
- Verdict: PARTIALLY_SATISFIED

## BRC-0228-R012
- Requirement: Inputs MUST be selected and signed by the sender's normal BRC-100 wallet under the real identity keyring, and change outputs MUST be derived/locked under normal wallet policy and MUST NOT use the ephemeral key as sender identity.
- Host responsibilities: Sender wallet must fund/sign with the real identity keyring, derive change under normal policy, and never use e for change or inputs.
- Assumptions: Ordinary BRC-100 createAction/change behaviour is as assessed under BRC-0100.
- Verdict: INDETERMINATE

## BRC-0228-R013
- Requirement: When output indices must be stable for remittance, the sender SHOULD set options.randomizeOutputs to false, as in BRC-29.
- Host responsibilities: Sender hosts must leave/randomizeOutputs false whenever remittance depends on a fixed index.
- Assumptions: The sender knows whether its remittance protocol requires a predetermined output index.
- Verdict: PARTIALLY_SATISFIED

## BRC-0228-R014
- Requirement: For each beneficiary output, remittance MUST use the BRC-29 paymentRemittance shape {derivationPrefix, derivationSuffix, senderIdentityKey} with the ephemeral public key E in senderIdentityKey (field name unchanged), inside the BRC-29 payment message (Atomic BEEF tx, outputIndex, protocol "wallet payment", description, optional labels).
- Host responsibilities: Sender/message hosts must serialize the record with E in senderIdentityKey and transport Atomic BEEF bytes plus indices exactly as in BRC-29.
- Assumptions: JSON framing (including tx byte-array encoding) is host/BRC-29 scope as assessed under BRC-0029.
- Verdict: PARTIALLY_SATISFIED

## BRC-0228-R015
- Requirement: customInstructions on the sender's createAction outputs MAY mirror the remittance fields (including payee = beneficiary identity key) for sender records; this metadata is not required for the beneficiary to unlock.
- Host responsibilities: Sender hosts MAY mirror remittance fields in customInstructions for their own records.
- Assumptions: (none)
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0228-R016
- Requirement: The recipient MUST validate exactly as in BRC-29 (recompute child public key from senderIdentityKey=E, own identity key and invoice number; match P2PKH hash; validate BEEF/SPV per wallet policy; then internalizeAction); no registered-identity check is required for unlocking, and unlock success does not authenticate the originator.
- Host responsibilities: Recipient wallet must run the ordinary BRC-29 checks and internalizeAction; fulfillment policy (identity resolution) is separate (R020/R022).
- Assumptions: Wallet SPV/BEEF policy (anchors, budgets) is supplied by the housing wallet as in BRC-29.
- Verdict: PARTIALLY_SATISFIED

## BRC-0228-R017
- Requirement: Implementations and UX copy MUST NOT call this profile or its payments "anonymous" (it is pseudonymous per payment; real-world/legal attribution remains possible), and linkable BRC-29 MUST NOT be described as "non-private" or "public" — both modes are private between the parties, differing only in counterparty attribution to the beneficiary.
- Host responsibilities: Wallet/app UX and documentation must use pseudonym/unlinkable-toward-recipient language and must never label linkable payments public or non-private.
- Assumptions: The formalizable residue is negative: no audited Bend surface emits an anonymity/non-private claim.
- Verdict: INDETERMINATE

## BRC-0228-R018
- Requirement: Toward the beneficiary and anyone seeing only remittance plus chain data: the long-term identity key does not appear in remittance (E instead), distinct payments MUST use distinct ephemeral keys so pseudonyms do not link payments as the same long-term identity, and no graph unlinkability against full-transaction analysis (shared inputs, change, timing, amounts) is claimed.
- Host responsibilities: Sender wallet must keep E values distinct per payment and must not market graph unlinkability; input/change hygiene remains ordinary wallet behaviour.
- Assumptions: Threat model is exactly as scoped: beneficiary or remittance+chain observer, not full graph/legal/family analysis.
- Verdict: INDETERMINATE

## BRC-0228-R019
- Requirement: Explicit non-goals: not anonymity/mix-net/legal-attribution resistance, not KYC/travel-rule/issuer-traceable compliance, not third-party chain-graph resistance, not a change to BRC-42 mathematics or BRC-100 signatures, and not a requirement that every BRC-29 payment become unlinkable.
- Host responsibilities: Hosts must not present this profile as a compliance token or graph-privacy tool.
- Assumptions: (none)
- Verdict: JUSTIFIED_DEFERRAL

## BRC-0228-R020
- Requirement: When the beneficiary should know who pays (policy or sender wish, e.g. high-value/contract flows), use ordinary linkable BRC-29, and the beneficiary's app SHOULD resolve the remitted senderIdentityKey through the Identity client/identity overlay (certificates/attributes) so acceptance requires unlockability plus a resolved identity meeting policy.
- Host responsibilities: Beneficiary apps must resolve remitted keys and gate fulfillment on resolved-identity policy for high-value flows.
- Assumptions: Identity overlay availability and certificate policy are deployment-specific.
- Verdict: PARTIALLY_SATISFIED

## BRC-0228-R021
- Requirement: Amount-gated mode switch: with jurisdiction threshold T, while paymentValue < T the app MAY default to unlinkable but MUST still offer explicit linkable "Pay as me" at any amount; at/above T in the same transaction it MUST automatically switch to authenticated BRC-29 before signing (regenerating keys/remittance) and MUST NOT offer unlinkable mode or manual override back above T.
- Host responsibilities: Wallet/checkout apps must implement threshold comparison on the transaction total, pre-signing regeneration on crossing, and removal of the unlinkable option at/above T.
- Assumptions: T itself is deployment/jurisdiction policy, explicitly not a consensus rule (spec line 182).
- Verdict: INDETERMINATE

## BRC-0228-R022
- Requirement: Recipient UX SHOULD always run BRC-29 unlock/internalize checks, optionally resolve identity, classify the payer (resolved identity vs bare key vs explicit ephemeral label, never "anonymous"), and apply acceptance policy before fulfillment (high-value MUST require resolved identity; casual MAY accept bare/ephemeral after unlock); failed certificate resolution MUST NOT be conflated with a failed payment.
- Host responsibilities: Recipient apps must classify payers, gate fulfillment by value/category policy, and keep payment-validity and counterparty-assurance outcomes distinct.
- Assumptions: The formalizable core is separation of outcomes: unlock result and identity-resolution result must not overwrite each other.
- Verdict: INDETERMINATE

## BRC-0228-R023
- Requirement: Sender UX SHOULD always show a clear mode choice when unlinkable is permitted ("Pay unlinkably" vs "Pay as me"), MUST keep "Pay as me" selectable below T even if unlinkable is default, MUST NOT imply "Pay as me" is non-private/public, and SHOULD refuse unlinkable mode entirely for merchants that always demand identity.
- Host responsibilities: Wallet/checkout apps must present the explicit mode choice with compliant copy whenever ephemeral sending is offered.
- Assumptions: (none)
- Verdict: INDETERMINATE

## BRC-0228-R024
- Requirement: Mode signaling is optional: apps MAY signal senderMode "ephemeral"|"identity" in a higher-level envelope so recipients can skip pointless overlay lookup and label UX accurately; absence of a signal MUST be treated as "unknown" (unlock first, then resolve if policy requires).
- Host responsibilities: Apps MAY add senderMode in a higher-level envelope; recipients must treat its absence as unknown, never as ephemeral or identity.
- Assumptions: (none)
- Verdict: JUSTIFIED_DEFERRAL
