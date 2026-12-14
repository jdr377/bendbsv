# Host contracts (generated)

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
