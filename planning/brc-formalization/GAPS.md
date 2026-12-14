# Gaps (generated)

Requirements not SATISFIED, grouped by verdict/status. Hypothetical counterexamples are not confirmed bugs.

## BRC-0002-R001 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 2 Data Encryption and Decryption
- Requirement: The BRC-2 cryptographic construction (BRC-43 invoice, BRC-42 child keys, ECDH shared secret, AES-256-GCM) remains the basis for wallet encrypt/decrypt, exposed in current implementations through BRC-100 with protocolID, keyID, counterparty, privileged, privilegedReason, and seekPermission arguments.
- Rationale: The typed Bend engine and library registration implement the operative BRC-100 surface, but no shipped wallet exposes encrypt/decrypt to applications and C/JS consumer ops expose only raw AES-GCM/HMAC primitives, so the construction is reachable only below the wallet-app layer.
- Counterexample (hypothetical): Hypothetical distinguishing case: a web app calling window.CWI.encrypt through the shipped extension receives the unsupported error from brc100.mjs lines 408-412 although page.js lists 'encrypt' among methods (line 15) - inspected, not executed against a running extension.
- Recommended: Wire extension handleBrc100 encrypt/decrypt cases to the engine with per-call CSPRNG IVs and permission prompts.; Retain interface100 fixture execution for engine-brc2-* rows at HEAD.
- Beads: bsv-j64p, bsv-j64p.3

## BRC-0002-R003 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 2 Data Encryption and Decryption
- Requirement: Encryption MUST use a randomly generated 256-bit (32-byte) initialization vector with AES-256-GCM and return IV || ciphertext || authenticationTag with a 32-byte IV and 16-byte tag.
- Rationale: Framing and the exact-32-byte IV gate are implemented in the engine, but random generation and per-key uniqueness - the security-critical half of the requirement - are purely host obligations with no Bend enforcement and no shipped wallet caller to audit.
- Counterexample (hypothetical): Hypothetical distinguishing case: a host that caches one WalletEngineContext IV across encrypt calls (or uses all-zero IVs) satisfies every Bend check (exact_32_bytes only) while catastrophically reusing GCM nonces under the same key - confidentiality and authenticity collapse. Deployment-dependent, hence hypothetical, but Bend has no uniqueness state to prevent it.
- Recommended: When wiring wallet encrypt, draw the IV inside the trusted wallet per call and add a two-message same-key fixture with distinct IVs.; Document the fresh-IV contract at every consumer aesGcmEncrypt call site; consider enforcing 32-byte IV for BRC-2-profiled ops.
- Beads: bsv-j64p, bsv-j64p.3

## BRC-0002-R006 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 2 Data Encryption and Decryption
- Requirement: BRC-69 Method 1 disclosure of a counterparty pair's root ECDH shared point suffices, for known identity public keys and derivation labels, to compute this scheme's child ECDH point and encryption key for that pair across protocols and key IDs, including earlier ciphertext.
- Rationale: The disclosure consequence follows directly from the inspected deterministic key derivation and is accurately stated in the pin, but mitigation is entirely host/wallet UX (revelation warnings and consent), which is not implemented in the Bend engine and was not found in inspected wallet UI for encrypt flows.
- Counterexample (hypothetical): Hypothetical distinguishing case: a verifier given the root shared point for identities (A,B) recomputes child keys for an arbitrary protocol/keyID label and decrypts a years-old ciphertext (A,B) - mathematically implied by the inspected deterministic derivation; no disclosure fixture was executed.
- Recommended: Add a wallet-side revelation warning naming BRC-2 retroactive exposure before Method 1 disclosure.; Retain a fixture demonstrating child-key recomputation from a disclosed root point for one pair (test-only keys).
- Beads: bsv-j64p, bsv-j64p.3

## BRC-0002-R007 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 2 Data Encryption and Decryption
- Requirement: Encryption to 'anyone' (private key publicly 1) MUST NOT be represented as confidential from the public, and BRC-69 Method 2 / in-transit protection do not guarantee confidentiality when needed key material is known.
- Rationale: Anyone agreement is correctly implemented, and the pin's non-confidentiality consequence holds mathematically, but the MUST NOT is a representation duty discharged (if at all) by host UI/docs, none of which was found for BRC-2 flows in inspected wallet code.
- Counterexample (hypothetical): Hypothetical distinguishing case: an application encrypts a 'private' note with counterparty Anyone through the engine (accepted, lines 3872/3901 opt_brc43_cp) and presents the ciphertext as recipient-only; any third party derives the same shared secret from public keys and the known label. No inspected code emits the required warning.
- Recommended: Add explicit anyone-confidentiality warnings to wallet/API docs for encrypt surfaces.; Consider an engine-level advisory flag in encrypt results when counterparty is Anyone (host contract, not Bend enforcement).
- Beads: bsv-j64p, bsv-j64p.3

## BRC-0002-R010 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 2 Data Encryption and Decryption
- Requirement: When a client cannot fulfil encryption/decryption it SHOULD respond with a JSON Cryptography Error whose status is always 'error', code is a machine-readable string, and description MUST be human-readable.
- Rationale: Engine errors carry the required status/code/description triple with state unchanged, but the pinned JSON object shape is transport-level and the wallet surface that would emit it for encrypt/decrypt does not route those methods at all.
- Counterexample (hypothetical): Hypothetical distinguishing case: calling CWI.encrypt on the shipped extension yields the generic unsupported failure from brc100.mjs rather than an ERR_* cryptography error with description, because the method is rejected before reaching the engine - inspected, not executed.
- Recommended: When wiring wallet encrypt,assert error shape (status='error', string code, non-empty description) in extension tests.; Keep BRC-44 denial as ERR_NOT_PERMITTED distinct from authentication failure.
- Beads: bsv-j64p, bsv-j64p.3

## BRC-0002-R011 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 2 Data Encryption and Decryption
- Requirement: The published test vector MUST hold: identity key 6a2991...b8 with security level 2, protocol 'BRC2 Test', keyID 42, and the pinned counterparty public key decrypts the pinned ciphertext to 'BRC-2 Encryption Compliance Validated!' and validates the pinned HMAC for 'BRC-2 HMAC Compliance Validated!'.
- Rationale: The official decrypt and HMAC vectors are retained byte-identically with tamper/denied controls, and the inspected code path is the one that must satisfy them, but the suite was not run at HEAD in this audit so the vector is test-present, not confirmed.
- Counterexample (hypothetical): Hypothetical distinguishing case: hashing the ECDH X||Y (pre-clarification prose) instead of raw X would fail the pinned vector's GCM tag - inspected code uses X only (R002), and the retained fixture would catch regression when executed; it was not executed in this audit.
- Recommended: Execute interface100 engine-brc2-* fixture rows at HEAD and retain the report.; Keep the permission-denied variants (rows 177-178) in the same run.
- Beads: bsv-j64p, bsv-j64p.3

## BRC-0002-R012 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 2 Data Encryption and Decryption
- Requirement: Current @bsv/sdk BRC-100 wallet interfaces and wallet permission enforcement incorporate this encryption capability, with KeyDeriver using the child ECDH X coordinate as key and SymmetricKey serializing 32-byte IV, ciphertext, and 16-byte tag.
- Rationale: Bend engine, library, and raw C/JS primitives implement the construction, but the shipped JS wallet advertises yet refuses BRC-100 encrypt/decrypt and the native wallet has no BRC-2 surface, so the pinned 'incorporated into wallet interfaces' claim is not reachable by applications.
- Counterexample (static_contradiction): Static inspection: page.js line 15 lists 'encrypt'/'decrypt' as CWI methods while brc100.mjs lines 408-412 throw unsupported for any method outside its implemented sets and no encrypt case exists in the switch - an application-visible contradiction between advertised and actual wallet capability at HEAD 992d7e1.
- Recommended: Either implement extension encrypt/decrypt/createHmac/verifyHmac via the engine (fresh IV per call, permission prompt) or remove them from page.js methods until shipped.; Add an extension contract test asserting advertised methods are handled or absent.
- Beads: bsv-j64p, bsv-j64p.3

## BRC-0003-R001 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 3 Digital Signature Creation and Verification
- Requirement: BRC-3 enables private digital signatures that only the intended counterparty can verify: without the BRC-42 shared secret no third party can discover the signer's child public key, so a third party cannot validate the signature (abstract privacy property; anyone-counterparty signatures are the public exception).
- Rationale: The two-sided BRC-42 construction is present in the production engine path and wrong-side verification fails closed in retained fixtures, but the privacy property itself has no general quantified proof and third-party unobservability also depends on out-of-band conveyance outside Bend.
- Counterexample (hypothetical): Hypothetical distinguishing case: a verifier holding the wrong private key (or inverting forSelf) derives a different child public key and must fail verification; governed by derivation plus ECDSA, but no concrete wrong-key transcript was executed this audit.
- Recommended: Retain official-vector and wrong-side fixtures; add a cross-counterparty matrix (self/anyone/explicit, forSelf both ways) in the compiled interface100 suite.; Proof strategy: reduction to BRC-42 bilateral agreement plus ECDSA verify soundness lemmas; full-width agreement stays vector-tier.
- Beads: bsv-j64p, bsv-j64p.4

## BRC-0003-R002 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 3 Digital Signature Creation and Verification
- Requirement: The operative modern surface is BRC-100 createSignature/verifySignature (protocolID, keyID, counterparty, optional privileged/seekPermission, byte payloads); the BRC-1 message framing and legacy SDK references in the body are historical.
- Rationale: The BRC-100 engine surface exists and is the reachable Bend library path, matching the status note, but wallet-app exposure in both reference wallets is missing, so the scoped judgment is partial rather than satisfied.
- Counterexample (hypothetical): Hypothetical: an application calling createSignature on the JS wallet CWI surface (advertised in extension/page.js) reaches no runtime handler in wallet_runtime.mjs and must fail or fall through; absence confirmed by inspection, live dispatch not exercised.
- Recommended: Add wallet-level createSignature/verifySignature routing (or document the deliberate omission) with a compiled negative control for unauthorized origins.
- Beads: bsv-j64p, bsv-j64p.4

## BRC-0003-R005 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 3 Digital Signature Creation and Verification
- Requirement: Signature creation request content: a header carrying protocolID (security level + protocol name array), keyID and counterparty (anyone or self), with the payload comprising the data to sign.
- Rationale: All header fields and the payload are represented in the operative BRC-100 argument record with validated invoice construction, but the literal BRC-1 wire framing in this section is historical and unimplemented by design.
- Counterexample (hypothetical): Hypothetical: a peer sending the literal BRC-1 framed creation request to a Bend wallet receives no such parser; only BRC-100-shaped requests are accepted, consistent with the status note but not with the historical framing text.
- Recommended: Keep request-shape validation laws for createSignature args; document BRC-100 as the only accepted framing in wallet developer docs.
- Beads: bsv-j64p, bsv-j64p.4

## BRC-0003-R007 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 3 Digital Signature Creation and Verification
- Requirement: Signature verification request content: a header carrying protocolID, keyID, counterparty (self or anyone) and the DER signature, with the payload comprising the data to verify.
- Rationale: All stipulated fields are carried and validated in the operative BRC-100 request record; the literal historical framing is intentionally not implemented.
- Counterexample (hypothetical): Hypothetical: a literal BRC-1 framed verification request has no parser in Bend; only BRC-100-shaped requests reach exec_verify_signature, consistent with the status note's historical framing declaration.
- Recommended: Retain request-shape validation; keep bad-DER negative fixture (bad_der_signature lane in wallet_crypto_contract_runner).
- Beads: bsv-j64p, bsv-j64p.4

## BRC-0003-R008 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 3 Digital Signature Creation and Verification
- Requirement: The verification response is a JSON payload whose result field is true if the signature is valid and false otherwise.
- Rationale: Success semantics match (valid results explicitly), failure semantics intentionally follow BRC-100 error outcomes rather than the historical false payload; the pinned status note makes BRC-100 operative, so the requirement is only partially satisfied as literally written.
- Counterexample (hypothetical): Distinguishing case by static inspection: a well-formed but invalid signature yields Done{False{}} at the ECDSA layer and is mapped to ERR_INVALID_SIGNATURE, never RespVerifySignature{False{}}; this contradicts the literal historical text but matches BRC-100, hence partial not violated.
- Recommended: Document error-on-invalid at every consumer boundary; keep the quantified false branch law in the proof gate.
- Beads: bsv-j64p, bsv-j64p.4

## BRC-0003-R009 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 3 Digital Signature Creation and Verification
- Requirement: On any failure to fulfil signature creation or verification, respond with a Signature Error object: status always the string "error", a machine-readable code string, and every error carrying a human-readable description.
- Rationale: Status/code/description are always present in the typed error with fail-closed state preservation; only the literal JSON encoding and extension-field carriage remain host duties under the historical framing.
- Counterexample (hypothetical): Hypothetical: a host that serializes WalletError into a native exception without code/description would break the stipulated error shape for applications; Bend itself preserves all three fields, so no Bend-internal counterexample was found.
- Recommended: Retain state-unchanged error laws; add a Wire100/JSON rendering fixture asserting status/code/description survive to consumers.
- Beads: bsv-j64p, bsv-j64p.4

## BRC-0009-R002 — JUSTIFIED_DEFERRAL / NOT_APPLICABLE
- BRC: 9 Simplified Payment Verification
- Requirement: Step 1: Ensure the received BRC-8 Envelope is in the correct format.
- Rationale: BRC-9 lines 17-19 expressly demote the BRC-8 envelope and mAPI-specific checks to historical status unless a legacy protocol still exchanges them. Bend provides a separate structural envelope boundary (BRC-8 allocation) but no SPV acceptance over JSON envelopes. Deferral is justified by the spec's own Status Note; the rationale exceeds the NON_FORMAL minimum because the deferral is textual scoping, not unformalizability of envelope formats (which are assessed under BRC-8).
- Counterexample (not_applicable): Not a counterexample to current behaviour: a BRC-8 JSON envelope fed to verifySpv/CLI spv lanes is rejected as malformed BEEF rather than parsed as an envelope. That is the intended consequence of the Status Note deferral, recorded here instead of claimed as support.
- Recommended: If a legacy BRC-8 payment flow is ever required, add an explicit envelope->BEEF conversion host contract with negative controls; otherwise keep deferred.
- Beads: bsv-j64p, bsv-j64p.10

## BRC-0009-R003 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 9 Simplified Payment Verification
- Requirement: Step 2: Add any previously-unknown headers provided in the envelope to the chain of headers.
- Rationale: The validation half of step 2 (strict parse, linkage, PoW, cumulative work, mainnet difficulty) is fully implemented and exposed; the storage/acquisition half is necessarily host-side (network/storage are adapter inputs per AGENTS.md). PARTIAL reflects that split, not a missing check.
- Counterexample (hypothetical): Adversarial batch by inspection: a header whose prev_block does not equal the tip id, or whose hash exceeds its declared nBits target, rejects the whole extend batch (BrokenLink/InsufficientWork) with no partial tip emitted by the bridge op; a header with easy declared bits extending a caller-invented tip passes extend_tip_raw (declared-work only) but not Mainnet.extend_batch (expected difficulty) — see R004.
- Recommended: Host contract tests: unknown-header batch -> extend -> stabilized snapshot -> verifySpvAtHeights, including a broken-link batch negative.
- Beads: bsv-j64p, bsv-j64p.10

## BRC-0009-R004 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 9 Simplified Payment Verification
- Requirement: Step 3: Ensure all SPV proofs link back to the genesis block and the chain with the most proof-of-work.
- Rationale: Linkage-to-anchor, declared PoW, height/root binding and fail-closed unanchored behaviour are implemented and used by every production lane; genesis linkage, expected-difficulty and most-work election exist as composable Bend modules (HeaderChain/Mainnet) but are host-orchestrated, not enforced inside package verification. Step 3 is therefore satisfied only under the documented host contract, and the legacy non-PoW spv_verify remains a footgun for direct library callers.
- Counterexample (hypothetical): Adversarial construction by inspection: fabricate a short chain with trivial declared nBits, mine its headers cheaply, set the resulting header as the caller-supplied anchor, and attach a BUMP for a fabricated tx paying the victim. spv_verify_pow accepts (declared PoW + linkage + anchor all self-consistent) because expected difficulty/genesis are outside the call. This is exactly the documented host trust boundary (spv.bend:33-45): with no anchor it fails UntrustedAnchor, and Mainnet.extend_batch from genesis would reject the trivial bits — but nothing forces the host to use either. Hypothetical at the system level, static at the function contract level; hence PARTIAL, not VIOLATED.
- Recommended: Host-contract qualification: verifySpvAtHeights only over snapshots produced by headerChainVerifyMainnetBatch/genesis extension; add a trivial-bits anchored-chain negative control at the wallet layer.; Consider deprecating or renaming the non-PoW Spv.spv_verify entry point so 'Verified' cannot be obtained without declared PoW by accident.
- Beads: bsv-j64p, bsv-j64p.10

## BRC-0009-R005 — JUSTIFIED_DEFERRAL / NOT_APPLICABLE
- BRC: 9 Simplified Payment Verification
- Requirement: Step 4: Ensure all signatures on provided mAPI responses are valid.
- Rationale: Step 4 is one of the mAPI-specific checks BRC-9's own Status Note (lines 17-19) demotes to historical. Deferral rationale is textual and complete: modern BEEF/BUMP processing replaces mAPI responses wholesale, so there is no mAPI signature left to verify in conforming flows. NON_FORMAL is not claimed for signature verification itself (which is formalizable); the deferral is a spec-scoping decision.
- Counterexample (not_applicable): Not applicable: there is no mAPI acceptance path to bypass. The failure mode would be a host trusting mAPI data outside Bend, which this audit cannot confirm or refute in downstream wallets (none found using mAPI SPV).
- Recommended: None unless a legacy mAPI flow is reintroduced (then host-contract signature validation + fixtures).
- Beads: bsv-j64p, bsv-j64p.10

## BRC-0009-R006 — JUSTIFIED_DEFERRAL / NOT_APPLICABLE
- BRC: 9 Simplified Payment Verification
- Requirement: Step 5: Ensure all specified minerID public keys have endorsed all mAPI responses.
- Rationale: MinerID endorsement of mAPI responses is explicitly historical under BRC-9 lines 17-19. The modern replacement (header PoW bound to a trusted anchor/snapshot) is assessed in R004. Deferral is justified by the spec's own scoping; endorsement checking as cryptography would be formalizable, hence no blanket NON_FORMAL claim beyond the historical step itself.
- Counterexample (not_applicable): Not applicable for the same reason as R005: no mAPI acceptance path exists to endorse or bypass.
- Recommended: None unless legacy mAPI support is reintroduced.
- Beads: bsv-j64p, bsv-j64p.10

## BRC-0009-R008 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 9 Simplified Payment Verification
- Requirement: Step 7: The transaction is valid according to Bitcoin rules (sum of input amounts >= sum of output amounts).
- Rationale: Conservation is enforced with checked arithmetic on every transaction Bend replays, which covers the received-payment threat model for unmined subjects; mined records substitute anchored PoW inclusion for re-execution. That is sound SPV design but a literal step-7 reading ('ensure') is only partially direct, hence PARTIAL.
- Counterexample (hypothetical): Distinguishing case: an unmined subject with outputs > inputs rejects InsufficientInputValue via validate_spend, while a mined subject with the same (impossible-in-consensus) shape would be accepted on inclusion alone in the generic lane. The asymmetry is principled SPV (miners enforce consensus) but means step 7 as literally worded ('ensure sums') is only directly checked for unmined transactions.
- Recommended: Keep insufficient-value and overflow negatives in compiled fixtures; document mined=replay-exempt in consumer docs.
- Beads: bsv-j64p, bsv-j64p.10

## BRC-0009-R009 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 9 Simplified Payment Verification
- Requirement: Step 8: The locktime of the transaction is as requested in the invoice.
- Rationale: Exact invoice-locktime enforcement exists and is exposed on Bend/C/JS/CLI payment lanes, but the default/generic SPV lanes and wallet internalize (default terms) do not know the merchant's requested locktime. Step 8 is satisfied only when the host uses a terms-aware entry point with the invoice value.
- Counterexample (hypothetical): Bypass-by-lane-selection by inspection: the same Atomic BEEF with locktime 12345 passes verify_atomic_spv (generic, finality permitting) but fails verify_atomic_payment with terms locktime 0 (PaymentTermsLocktimeMismatch). Enforcement is real but opt-in per entry point, hence PARTIAL.
- Recommended: Compiled negatives: locktime-mismatch in receipt/payment lanes (present family); document lane choice in wallet integration guides.
- Beads: bsv-j64p, bsv-j64p.10

## BRC-0009-R010 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 9 Simplified Payment Verification
- Requirement: Step 9: If locktime is in the future, all sequence numbers are UINT_MAX, unless working with a continuously-updating payment-channel application expecting an updated transaction later.
- Rationale: The security intent (do not accept a future-locktime, non-final transaction as final payment) is enforced fail-closed, with stricter default receipt terms and an explicit exact-sequences escape hatch for channel-like flows. Literal step-9 wording (future locktime => all UINT_MAX unless channel) is approximated by consensus finality semantics rather than enforced verbatim, hence PARTIAL.
- Counterexample (hypothetical): Distinguishing cases by inspection: (a) future locktime + all-UINT_MAX sequences passes finality (correct consensus semantics, stricter-reading deviation from step text); (b) future locktime + one non-final sequence with no finality context supplied rejects MissingFinalityContext (fail-closed); (c) a channel-style tx with non-final sequences and future locktime fails default receipt terms and needs ExactSequences. Behaviour is safe but not a literal transcription of step 9.
- Recommended: Keep locktime/sequence mismatch and missing-context negatives in compiled fixtures; document finality vs invoice-terms distinction at wallet boundaries.
- Beads: bsv-j64p, bsv-j64p.10

## BRC-0009-R013 — PARTIALLY_SATISFIED / IMPLEMENTED
- BRC: 9 Simplified Payment Verification
- Requirement: Step 12: The transaction contains the output scripts and amounts that were requested in the invoice.
- Rationale: Exact-script/amount invoice matching with distinct-consumption and empty-expectation rejection is proven at Bend level and exposed on C/JS/CLI payment lanes. The wallet internalize lane (the path most integrators actually use for received payments) does not take invoice expectations, so step 12 depends on host lane selection.
- Counterexample (hypothetical): Lane-distinguishing case: subject paying 4999 sats to the correct script against a 5000-sat invoice fails verify_atomic_payment (PaymentAmountShort) but passes receipt/internalize lanes (valid script, positive fee) and credits 4999. Step 12 is thus enforced only on payment lanes — a real, inspected split, hence PARTIAL overall despite library-level SATISFIED mechanics.
- Recommended: Wallet-boundary guidance + fixture: short payment through internalize must be paired with verifyPayment expectation in merchant flows; consider an internalize variant taking ExpectedOutputs.
- Beads: bsv-j64p, bsv-j64p.10

## BRC-0009-R014 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 9 Simplified Payment Verification
- Requirement: Step 13: The transaction pays a sufficient fee according to the rules of the fee model being used.
- Rationale: The enforceable residue (checked fee computation, overflow safety, floor comparison, receipt positivity) is implemented; sufficiency itself is defined by the host's fee model, which BRC-9 explicitly leaves to 'the rules of the fee model you are using'. Verdict is PARTIAL/HOST_CONTRACT, not SATISFIED, because Bend cannot validate the model's adequacy.
- Counterexample (hypothetical): Policy-empty case by inspection: minimum_tx_fee=0 in the generic lane accepts a zero-fee unmined transaction with valid scripts (fee_allowed(0>=0)=True at spv_package.bend:305-319). No Bend rule can distinguish 'model says 0 is sufficient' from 'host forgot the model', hence HOST_CONTRACT rather than a Bend violation.
- Recommended: Host-contract tests with rate-derived minima per transaction size; document that minimum is absolute, not per-KB.
- Beads: bsv-j64p, bsv-j64p.10

## BRC-0009-R015 — JUSTIFIED_DEFERRAL / HOST_CONTRACT
- BRC: 9 Simplified Payment Verification
- Requirement: Merchants MAY take additional measures (mAPI status/double-spend subscriptions, sender identity verification, waiting for confirmations, escrow).
- Rationale: The closing sentence lists optional merchant measures, several of which are inherently host/network policy (subscriptions, escrow, confirmation waiting) rather than pure predicates. Deferral is justified: Bend implements the deterministic core (steps 2-13 as assessed) and wallets partially implement observation/reconciliation host-side. NON_FORMAL applies to the policy residue only; formalizable parts (confirmation height checks) belong to wallet requirements, not BRC-9 core.
- Counterexample (not_applicable): Not applicable as a violation: MAY measures are optional by definition. A Bend-only consumer accepting a 0-conf unmined payment without host measures is exercising documented SPV risk, not breaking a MUST.
- Recommended: Document confirmation/double-spend policy expectations for merchant integrators; no Bend proof obligation.
- Beads: bsv-j64p, bsv-j64p.10

## BRC-0010-R002 — INDETERMINATE / UNKNOWN
- BRC: 10 Merkle proof standardised format
- Requirement: The specification of the format is the external TSC Merkle Proof Standardized Format reachable at the URL given in BRC-10 (incorporation by reference).
- Rationale: BRC-10 incorporates an unpinned external document by URL. A substantial TSC implementation exists (binary codec, JSON emission, target-bound verification) with recorded snapshot provenance and published-example fixtures, but conformance to the external standard cannot be decided from the pinned 17-line text, so the honest verdict is indeterminate rather than satisfied. Non-formality rationale: the normative content lives outside the hashed document, so no requirement can be extracted with pinned lines/hashes from BRC-10 itself.
- Counterexample (hypothetical): Hypothetical distinguishing case: if the live TSC page changed after the recorded snapshot, BRC-10 fidelity would drift undetectably because the URL carries no version or hash; no drift was confirmed this audit (page not fetched).
- Recommended: Archive a hashed TSC snapshot in-repo (or pin by version+hash in coverage metadata) and re-derive tsc_wire fixtures from it; assess wire clauses in the BRC-11 review (bsv-j64p.12) where target types are in-repo.
- Beads: bsv-j64p, bsv-j64p.11

## BRC-0011-R002 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 11 TSC Proof Format with Heights
- Requirement: In JSON form, the Height target uses targetType 'height' with an integer target value (existing types: 'hash' 64 hex chars, 'header' 160 hex chars, 'merkleRoot' 64 hex chars).
- Rationale: JSON emission shape matches the table for heights fitting U32, but there is no JSON ingestion path in Bend and large heights are emission-unsupported. Format-model (emission) is satisfied in the small range; interop ingestion is host-contract.
- Counterexample (hypothetical): Hypothetical: a JSON proof with height >= 2^32 parses at the host but cannot be re-emitted by to_json (Unsupported); no Bend path was found that silently truncates it.
- Recommended: Document the <2^32 JSON emission limit at the host-adapter boundary.; Add a host-side JSON parse fixture with targetType height at a realistic height (e.g. 800000).
- Beads: bsv-j64p, bsv-j64p.12

## BRC-0011-R004 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 11 TSC Proof Format with Heights
- Requirement: With a height target, no hash indices are needed: the target block header can be found directly by height in a trusted local copy of headers (each header is exactly 80 bytes).
- Rationale: The index-free height lookup is realised as direct height-keyed lookup over the host snapshot, and missing context fails closed distinctly. The 80-byte direct-offset store itself is host territory Bend cannot verify, so this remains a host contract rather than a self-contained Bend guarantee.
- Counterexample (hypothetical): Hypothetical host failure: a stale snapshot missing the target height yields TscUnknownChainContext (distinct failure), not a false acceptance; no Bend-side storage proof exists to distinguish stale from adversarial snapshots.
- Recommended: Document the snapshot contract (ordered, unique heights, authenticated) at the TscVerifyPolicy/CanonicalHeader boundary.; Keep unordered-view and unknown-height negative cases in consumer fixtures.
- Beads: bsv-j64p, bsv-j64p.12

## BRC-0012-R016 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 12 Raw Transaction Format
- Requirement: Script fields (unlocking and locking scripts) are interpreted as bytecode for Bitcoin Script (BRC-14).
- Rationale: Byte preservation - the BRC-12 obligation - is exact, while interpretation as Script bytecode is delegated to BRC-14 packages downstream; the requirement is satisfied only as a composition, not by the raw codec alone.
- Counterexample (hypothetical): Hypothetical distinguishing case: a transaction whose locking script is invalid Script bytecode parses successfully via deserialize_checked; consumers that equate parse success with script validity would over-accept. Module documentation states syntax-only scope, so this is a boundary-documentation matter, not a codec defect.
- Recommended: Ensure consumer docs state syntax-only acceptance; retain BRC-14 suite coverage separately.
- Beads: bsv-j64p, bsv-j64p.13

## BRC-0012-R018 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 12 Raw Transaction Format
- Requirement: A standalone raw transaction parse consumes the entire input: bytes remaining after the locktime (or any unconsumed suffix) are not a valid raw transaction encoding.
- Rationale: The canonical standalone parser enforces exact consumption with a quantified trailing-rejection law and all CLI/C/JS raw lanes use it; auxiliary prefix predicates in sibling protocol modules tolerate trailing bytes by documented design, and JS wallet presentation parsers do not check the remainder (but are Bend-gated where funds move).
- Counterexample (hypothetical): Distinguishing case by inspection (not executed): serialize(validTx) ++ [0xFF] returns True{} from dpp/http402/private_remittance tx_parses predicates because they match Some{_} and ignore rest, while deserialize_checked correctly returns Trailing{}. Pinned text does not explicitly mandate trailing rejection, so this is recorded as partial satisfaction with a hypothetical-status counterexample rather than a proven VIOLATED.
- Recommended: Audit tx_parses callers: switch standalone-field checks to deserialize_checked or assert rest empty.; Execute raw-trailing fixture and add a trailing case per prefix-predicate consumer.
- Beads: bsv-j64p, bsv-j64p.13

## BRC-0012-R019 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 12 Raw Transaction Format
- Requirement: Variable integers use the canonical (minimal) tier for their value, and declared counts/script lengths are bounded by the remaining input before narrowing (no nonminimal spellings, no overflow-then-truncate, no unbounded Nat magnitudes).
- Rationale: Canonicality and bounded narrowing are fully implemented in the Bend codec with laws/fixtures at every tier, but the pinned text does not explicitly mandate minimality (so strictness is a documented local-policy strengthening), BEEF's count reader lacks the fits pre-check, and JS wallet presentation parsers accept nonminimal spellings off the gated path.
- Counterexample (hypothetical): Distinguishing hypotheticals: (1) FD FC 00 (252 nonminimal) - Bend rejects NonMinimal while a literal four-form reader accepts; pinned text ambiguity prevents calling either a proven violation. (2) Count 0xFFFFFFFF (FE FF FF FF FF) - Bend tx_bytes rejects TooLong via fits check before narrowing; BEEF lane converts lo to Nat fuel then truncates on parse. Neither was executed this audit.
- Recommended: Execute nonminimal/hi-count fixtures on Bend and JS wallet parsers; align BEEF read_count_nat with fits check.; Record minimality as explicit local policy in capability evidence (already labelled in fixtures).
- Beads: bsv-j64p, bsv-j64p.13

## BRC-0012-R020 — PARTIALLY_SATISFIED / UNIMPLEMENTED
- BRC: 12 Raw Transaction Format
- Requirement: Raw transactions are transported inside a frame envelope: a fixed-size 44-byte header followed by the raw transaction payload, with all multi-byte header integers big-endian.
- Rationale: The payload half of the envelope is fully implemented, but the 44-byte BRC-12 frame itself (header parse/build, BE fields, receiver validation) has no Bend/library/CLI/C/JS implementation found; the document is therefore only partially satisfied.
- Counterexample (hypothetical): Hypothetical distinguishing case: feeding a well-formed 44-byte frame (magic+02BF+01+00+txid+BE length+payload) to inspectRawTx/deserialize_checked returns an error (too-long/truncated-class) because the payload parser misreads the header as a version/count - the frame is simply unsupported, not misvalidated. Not executed this audit; prior review recorded the same observation.
- Recommended: Implement the 44-byte frame codec (or record a permanent host-only boundary) with magic/version/reserved/length/TXID-binding tests.
- Beads: bsv-j64p, bsv-j64p.13

## BRC-0012-R021 — PARTIALLY_SATISFIED / UNIMPLEMENTED
- BRC: 12 Raw Transaction Format
- Requirement: Frame network magic must be 0xE3E1F3E8 (bytes 0-3); receivers must reject frames with any other value.
- Rationale: Unimplemented: no frame receiver performs (or needs) the magic check today; assessed partially only because the enclosing document's payload is implemented.
- Counterexample (hypothetical): Hypothetical: a frame with corrupted magic fed to any BendBSV raw parser fails for unrelated length/version reasons, not a magic-specific rejection; no acceptance of bad magic was found because no frame parser exists.
- Recommended: Implement with bad-magic negative fixtures (cf. multicast mc*-bad-magic lanes for other BRCs).
- Beads: bsv-j64p, bsv-j64p.13

## BRC-0012-R022 — PARTIALLY_SATISFIED / UNIMPLEMENTED
- BRC: 12 Raw Transaction Format
- Requirement: Frame protocol version (bytes 4-5) is 0x02BF (703) on emission and is informational: receivers do not validate it.
- Rationale: Unimplemented with the rest of the frame; neither emission nor receiver non-validation exists in audited code.
- Counterexample (hypothetical): Hypothetical: a future receiver validating protocol version would reject otherwise-valid frames from newer peers; no such receiver exists today.
- Recommended: When implementing the frame, add a changed-protocol-version acceptance test.
- Beads: bsv-j64p, bsv-j64p.13

## BRC-0012-R023 — PARTIALLY_SATISFIED / UNIMPLEMENTED
- BRC: 12 Raw Transaction Format
- Requirement: Frame version byte (byte 6) must be 0x01; receivers must reject frames with unknown version bytes.
- Rationale: Unimplemented: the version-byte receiver rule has no implementing code.
- Counterexample (hypothetical): Hypothetical: a version-0x02 frame would fail raw parsing for incidental reasons today; no version-specific rejection exists.
- Recommended: Implement with unknown-version negative fixtures.
- Beads: bsv-j64p, bsv-j64p.13

## BRC-0012-R024 — PARTIALLY_SATISFIED / UNIMPLEMENTED
- BRC: 12 Raw Transaction Format
- Requirement: Frame reserved byte (byte 7) must be 0x00.
- Rationale: Unimplemented with the frame; no code emits or enforces the reserved zero byte.
- Counterexample (hypothetical): Hypothetical: nonzero reserved byte in a future frame would be silently tolerated if a receiver ignored it; no receiver exists today.
- Recommended: Implement with nonzero-reserved negative fixture (clarify emit-only vs receiver-reject in implementation notes).
- Beads: bsv-j64p, bsv-j64p.13

## BRC-0012-R025 — PARTIALLY_SATISFIED / UNIMPLEMENTED
- BRC: 12 Raw Transaction Format
- Requirement: Frame transaction ID field (bytes 8-39) is the raw 256-bit TXID in internal byte order (byte-reversed display form).
- Rationale: TXID computation in internal order is implemented for payloads, but the frame field, its placement and any header/payload binding are unimplemented.
- Counterexample (hypothetical): Hypothetical: a frame whose header TXID disagrees with double-SHA256(payload) has no receiver to detect the mismatch today.
- Recommended: Implement header TXID binding test: mismatched header TXID must reject (or be explicitly ignored by documented design).
- Beads: bsv-j64p, bsv-j64p.13

## BRC-0012-R026 — PARTIALLY_SATISFIED / UNIMPLEMENTED
- BRC: 12 Raw Transaction Format
- Requirement: Frame payload length (bytes 40-43) is a big-endian uint32 giving the byte count of the payload that follows the 44-byte header.
- Rationale: Unimplemented: no BE payload-length handling exists for the BRC-12 frame.
- Counterexample (hypothetical): Hypothetical: a frame declaring length 200 with 199 payload bytes (or trailing bytes beyond the span) has no receiver to reject on length grounds today.
- Recommended: Implement with short/long declared-length negative fixtures.
- Beads: bsv-j64p, bsv-j64p.13

## BRC-0012-R027 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 12 Raw Transaction Format
- Requirement: The frame payload (byte 44 onward) is the raw serialized transaction defined by the Specification section.
- Rationale: Payload definition satisfied by the raw codec; envelope carriage unimplemented, so the frame-level requirement is only partially met.
- Counterexample (hypothetical): Hypothetical: handing the whole frame (header+payload) to deserialize_checked misparses the header as version/counts; correct use requires the missing envelope slice.
- Recommended: Add frame integration fixture: header + known raw payload round-trips through one entrypoint.
- Beads: bsv-j64p, bsv-j64p.13

## BRC-0014-R002 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 14 Bitcoin Script Binary and Hex Formats
- Requirement: Hexadecimal format: a string of hexadecimal digits representing the binary script, each byte represented by two hexadecimal digits (example 76a914...88ac).
- Rationale: The two-digits-per-byte mapping, lowercase canonical emission and odd/invalid rejection are implemented in Bend (Bytes) and reused by Common.hex_decode and the CLI. But there is no dedicated script-hex conversion on the C/JS consumer ABI or in either wallet: hosts exchange raw script bytes or ASM text and must hex-encode themselves. The definition is met where a codec exists; the surfaces a BRC-14 consumer would expect are missing.
- Counterexample (hypothetical): Static inspection: to_hex([256]) would emit '00' because byte_hex masks both nibbles (bytes.bend:48-54), silently aliasing a non-byte word to a valid byte. Reachable only by a caller that skips bytes_ok; production script paths pass checked bytes, so this is a latent codec hazard, not a demonstrated production failure.
- Recommended: Expose checked script bytes<->hex on library/C/JS surfaces (reject non-byte words instead of masking; emit lowercase; decode odd/invalid as typed errors).; Differential test: Bend from_hex/to_hex vs CLI parseHex vs host hex libraries on the pinned example plus uppercase, odd-length and non-hex negatives.
- Beads: bsv-j64p, bsv-j64p.15

## BRC-0014-R004 — VIOLATED / UNIMPLEMENTED
- BRC: 14 Bitcoin Script Binary and Hex Formats
- Requirement: SASM format: a shortening of ASM using lowercase opcode names without the OP_ prefix, with the same inline hex data token, e.g. 'dup hash160 57f5...cba equalverify checksig'.
- Rationale: BRC-14 defines four representations (announcing three) and gives a concrete SASM example, but the ASM module explicitly excludes SASM and the token dispatch statically rejects it. No other surface implements it. This is a definition-level absence, proven by inspection, hence VIOLATED with UNIMPLEMENTED status rather than a hypothetical gap. SASM has no MUST in the text, so severity is interoperability incompleteness, not a consensus hazard.
- Counterexample (static_contradiction): Static contradiction: feed the pinned SASM string 'dup hash160 57f5...cba equalverify checksig' to asm_decode; asm_decode_token (asm.bend:668-669) routes non-OP_ tokens to hex_decode, and 'dup' is not hex, so decoding fails BadHex. The format defined in BRC-14 lines 43-49 therefore cannot be produced or consumed anywhere in the stack.
- Recommended: Either implement SASM as an explicit decode mode (lowercase unprefixed names -> same opcode table, same data tokens) with the pinned example as a fixture, or record a permanent out-of-scope decision in the BRC-14 capability claim so hosts are not misled.
- Beads: bsv-j64p, bsv-j64p.15

## BRC-0014-R005 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 14 Bitcoin Script Binary and Hex Formats
- Requirement: Conversions and use: scripts in any format can be included as locking or unlocking scripts in a transaction; binary can be created from hex opcodes and hex from binary; ASM can be written as a string in the appropriate format.
- Rationale: Binary<->hex conversion is exact and locking/unlocking inclusion works through checked transaction serialization and the interpreter. ASM conversion is exact only on the minimal-push subset and refuses unnamed opcodes, so 'any format' conversion holds for the pinned example and canonical scripts but not for the full binary domain. BRC-14 states no roundtrip-preservation MUST, which keeps this at PARTIAL rather than VIOLATED.
- Counterexample (static_contradiction): Static inspection proves lossy text conversion: bytes 4c 02 11 22 (nonminimal PUSHDATA1 push) encode to ASM as a bare hex run '1122' and decode back as direct push 02 11 22, because asm_decode_token re-encodes with push_bytes (minimal PUSHDATA, asm.bend:647-650,694-697). Binary<->hex conversion has no such loss. The pinned example uses a direct push, so the example itself is unaffected.
- Recommended: Document minimal-push-only byte-exactness at every ASM entry point (library capability text already gestures at this; verify C/JS docs match).; Add compiled fixtures: minimal P2PKH roundtrip (present), nonminimal PUSHDATA1/2/4 ASM normalization as an explicit expected-loss control, unnamed-opcode encode refusal.
- Beads: bsv-j64p, bsv-j64p.15

## BRC-0016-R007 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 16 Pay to Public Key Hash
- Requirement: Key/address creation flow: a public key is hashed with SHA256 then RIPEMD160 to obtain the 20-byte PubKeyHash used in the P2PKH output script (keypair generation itself is narrative).
- Rationale: BRC-16 lines 51-53 mix a deterministic, fully implemented hashing recipe with a narrative about creating addresses/keys. The recipe is SATISFIED (R004); generation/custody is a host contract with no Bend-side acceptance rule beyond SEC shape/curve checks on supplied keys. NON_FORMAL applies only to the narrative residue; the deterministic clause is assessed in R004.
- Counterexample (not_applicable): No Bend counterexample is constructible for key generation quality; the formalizable residue (HASH160 of a supplied pubkey) is covered in R004. A weak-entropy host key is indistinguishable to Bend from a strong one.
- Recommended: Host contract: wallet key generation via BRC-42/75 paths with SEC validation at the templates boundary (already present); no further Bend proof is meaningful for entropy.
- Beads: bsv-j64p, bsv-j64p.17

## BRC-0016-R009 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 16 Pay to Public Key Hash
- Requirement: Base58 serialization layout: [Version Byte][PubKeyHash][Checksum], version byte 0x00 mainnet / 0x6F testnet, PubKeyHash 20 bytes.
- Rationale: The layout, version bytes and 20-byte payload rule are correctly implemented where addresses are handled (JS wallet, both directions, network-checked), but the core Bend library and its C/JS/CLI surfaces lack the P2PKH address contract entirely, so BRC-16 serialization is host-dependent rather than library-guaranteed. Native wallet has no canonical address codec found (send flow falls back to script-hex checks, native-c/ui/src/bw_profile_send.c:77-79 region).
- Counterexample (static_contradiction): Static absence: grep for p2pkh address/Base58Check P2PKH conversion across pkgs/, library.bend, cli/ and adapters/consumer finds no P2PKH address entry point (only wallet src/runtime/address.mjs outside the Bend repo). A Bend-only consumer cannot turn a BRC-16 address into a locking script without host JS.
- Recommended: Add a shared Bend P2PKH address codec (version+hash160+checksum, both networks) exposed on library/C/JS, with the two pinned examples plus checksum/network negatives as compiled fixtures; wallet JS then delegates hash/checksum to it.
- Beads: bsv-j64p, bsv-j64p.17

## BRC-0016-R010 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 16 Pay to Public Key Hash
- Requirement: Checksum is a 4-byte value computed from the first four bytes of the double-SHA256 hash (text: 'of the serialized script').
- Rationale: Checksum computation and verification are correct (standard Base58Check, 4-byte compare) in the JS wallet using Bend's hash256, and the pinned examples pin the input interpretation. It remains PARTIAL because the codec lives outside Bend/C/JS/CLI surfaces (R009) and the BRC sentence itself is ambiguous.
- Counterexample (hypothetical): Wording counterexample: hashing the 25-byte serialized locking script per the literal sentence yields a checksum that does not reproduce either pinned example address; only version||hash input does. The wallet implementation follows the example-consistent reading, so the ambiguity is spec-textual, not an implementation defect.
- Recommended: Errata recommendation for BRC-16 text (checksum over version||hash); pin both examples as compiled fixtures in any future Bend address codec.
- Beads: bsv-j64p, bsv-j64p.17

## BRC-0016-R011 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 16 Pay to Public Key Hash
- Requirement: Address examples: mainnet addresses (version 0x00) always start with '1' (1PyWzkfKrq1kakvLTeaCdAL8y8UJAcZAqU); testnet (0x6F) start with 'm' or 'n' (mineSVDRCrSg2gzBRsY4Swb5QHFgdnGkis).
- Rationale: Both examples are consistent with the implemented JS-wallet codec (versions, leading-'1' rule, checksum), but they are pinned by no Bend law or compiled core fixture because the address codec does not exist in the core. Example conformance therefore rests on host JS plus a prior-revision executed check.
- Counterexample (static_contradiction): No counterexample in the JS wallet implementation inspected; the gap is surface absence in Bend/C/JS/CLI (static grep, R009), not example incorrectness.
- Recommended: Pin both example addresses (decode to version/hash, re-encode identically, tampered-checksum and wrong-network negatives) in compiled fixtures under any future Bend address codec.
- Beads: bsv-j64p, bsv-j64p.17

## BRC-0020-R001 — JUSTIFIED_DEFERRAL / NOT_APPLICABLE
- BRC: 20 There is no BRC-20 on Bitcoin SV
- Requirement: There is no BRC-20 standard for tokenization on Bitcoin SV; BRC-20 does not exist on Bitcoin SV.
- Rationale: The document's operative content is a denial that any BRC-20 tokenization protocol exists. It defines no wire format, field, function, bound, state transition, or error behaviour that Bend code could implement or violate, so there is nothing executable to defer implementing in the usual sense: the deferral correctly records absence of subject matter. The catalogue disposition matches the text, and no production Bend, library, conformance, or capability-evidence claim of a BRC-20 implementation was found that would contradict it.
- Counterexample (not_applicable): No counterexample applies: there is no production path, input, or conformance predicate in BendBSV against which a distinguishing failing case could be constructed for a statement that a protocol does not exist.
- Recommended: Retain deferred disposition; re-audit only if the pinned BRC-20 text is replaced by a document containing normative protocol clauses.; No Bend law, fixture, or kernel run is recommended: the statement has no computable input or output to formalize.
- Beads: bsv-j64p, bsv-j64p.1

## BRC-0020-R002 — JUSTIFIED_DEFERRAL / NOT_APPLICABLE
- BRC: 20 There is no BRC-20 on Bitcoin SV
- Requirement: Ethereum has the ERC-20 standard for account-based tokens (stated as an external premise).
- Rationale: The claim exists solely to contrast account-based Ethereum tokens with BSV tokenization. It imposes no obligation on BendBSV, defines no BSV-facing format or algorithm, and must not be read as importing ERC-20 semantics into BSV. Deferral is justified because there is no BSV-side requirement to implement, partially implement, or test.
- Counterexample (not_applicable): Not applicable: a background premise about Ethereum names no BendBSV behaviour, input, or output that could be attacked with a counterexample.
- Recommended: No verification recommended beyond retaining this record; do not create ERC-20 fixtures or laws under BRC-20.
- Beads: bsv-j64p, bsv-j64p.1

## BRC-0020-R003 — JUSTIFIED_DEFERRAL / NOT_APPLICABLE
- BRC: 20 There is no BRC-20 on Bitcoin SV
- Requirement: There is no equivalent to ERC-20 for UTXO-based systems such as Bitcoin SV; there is no direct equivalent for account-based ERC-20 tokens on a UTXO system.
- Rationale: This is an undefined negative equivalence assertion used to motivate R001. Because no criterion for equivalence, interface, or mapping is stated, there is no deterministic clause (format, bound, or algorithm) to extract into BendBSV. It neither requires nor forbids any particular UTXO token design; proposals are instead governed by R006 and R011.
- Counterexample (not_applicable): Not applicable as a BendBSV counterexample: without a defined equivalence predicate there is no input case that could confirm or refute the claim within this repository, and no code path depends on it.
- Recommended: No formalization recommended; if a future revision defines equivalence, re-audit that revision as a new pinned text.
- Beads: bsv-j64p, bsv-j64p.1

## BRC-0020-R004 — JUSTIFIED_DEFERRAL / NOT_APPLICABLE
- BRC: 20 There is no BRC-20 on Bitcoin SV
- Requirement: Ethereum is an account-based system and Bitcoin/Bitcoin SV is a UTXO-based system; the two architectures are fundamentally different.
- Rationale: The premise explains why an ERC-20 analogue is not expected, but it is not itself an implementable requirement: it names no data representation, validation rule, or transition in BSV. UTXO handling in BendBSV is specified by other BRCs; BRC-20 adds no clause to them.
- Counterexample (not_applicable): Not applicable: no BendBSV predicate encodes 'fundamentally different architectures', so no distinguishing execution can be produced against this statement.
- Recommended: No separate verification; architectural premises belong to the documents that specify the UTXO transaction model.
- Beads: bsv-j64p, bsv-j64p.1

## BRC-0020-R005 — JUSTIFIED_DEFERRAL / NOT_APPLICABLE
- BRC: 20 There is no BRC-20 on Bitcoin SV
- Requirement: The purpose of the document is to avoid confusion and prevent people from conflating ERC-20 with a (nonexistent) BRC-20; the goal is to prevent unnecessary confusion.
- Rationale: A stated anti-confusion purpose is satisfied by the document's own existence and wording; it creates no library, CLI, wallet, or wire obligation. In particular it does not require BendBSV to reject names, strings, or protocols merely resembling ERC-20 or BSV-20 (see R011 and the BSV-21 distinction in 0020.md).
- Counterexample (not_applicable): Not applicable: confusion is a human-factor outcome with no operational definition in the text, so no reproducible BendBSV test can distinguish compliance from violation.
- Recommended: Keep the clarification discoverable in planning/brc-coverage.json (already present); no executable verification.
- Beads: bsv-j64p, bsv-j64p.1

## BRC-0020-R006 — JUSTIFIED_DEFERRAL / NOT_APPLICABLE
- BRC: 20 There is no BRC-20 on Bitcoin SV
- Requirement: Tokenization proposals should be judged/evaluated on their own merits, based on their own technical merits and practical considerations (lowercase 'should' in the pinned text; restated lines 19 and 21).
- Rationale: This is a governance/evaluation norm addressed to people, not to software. It contains no deterministic clause (no format, bound, or algorithm) that could be implemented in pkgs/ or checked by a law: any two honest evaluators can weight 'technical merits and practical considerations' differently. Deferral from the BendBSV implementation programme is therefore justified, while the norm remains recorded here for process readers.
- Counterexample (not_applicable): Not applicable: no BendBSV execution path accepts or rejects a proposal 'on its merits', and the text defines no decision procedure a counterexample could target.
- Recommended: No Bend verification possible or recommended; BRC process reviewers own this SHOULD.; Revisit only if a future pinned revision enumerates concrete evaluation criteria with decidable predicates.
- Beads: bsv-j64p, bsv-j64p.1

## BRC-0020-R007 — JUSTIFIED_DEFERRAL / NOT_APPLICABLE
- BRC: 20 There is no BRC-20 on Bitcoin SV
- Requirement: Being associated with ERC-20 will not make a specific tokenization proposal better, and a proposal called BRC-20 will not be better on account of its name.
- Rationale: The sentence denies that naming/association confers merit. It specifies no behaviour for software to implement and no property to prove; formalizing it would require inventing a merit metric the text deliberately withholds. It is therefore correctly deferred from the implementation programme while remaining part of the recorded rationale.
- Counterexample (not_applicable): Not applicable: 'better' has no operational definition in the document, so no BendBSV run or fixture could exhibit a proposal made better by association.
- Recommended: No executable verification; ensure BendBSV documentation does not market any token protocol as an 'ERC-20/BRC-20 equivalent'.
- Beads: bsv-j64p, bsv-j64p.1

## BRC-0020-R008 — JUSTIFIED_DEFERRAL / NOT_APPLICABLE
- BRC: 20 There is no BRC-20 on Bitcoin SV
- Requirement: There is not a desire to confer greater legitimacy to one tokenization proposal or another (by association with ERC-20/BRC-20).
- Rationale: A reported absence of desire is neither a format, bound, nor algorithm, and cannot be implemented or refuted by code. It is recorded because it is material to the document's intent (equal treatment of proposals, supporting R006), but it warrants no Bend law, fixture, or surface.
- Counterexample (not_applicable): Not applicable: desires are unobservable in BendBSV executions, and the text names no actor or observable act that a hypothetical counterexample could target.
- Recommended: No verification recommended; treat as intent context for R006 in BRC process reading.
- Beads: bsv-j64p, bsv-j64p.1

## BRC-0020-R009 — JUSTIFIED_DEFERRAL / NOT_APPLICABLE
- BRC: 20 There is no BRC-20 on Bitcoin SV
- Requirement: Tokenization (on Bitcoin SV) will necessarily require a different approach from ERC-20's account-based approach and should not be conflated with it; instead of trying to emulate ERC-20, proposals should be evaluated on their own merits.
- Rationale: Decomposed: a definitional necessity claim plus lowercase-should guidance against conflation/emulation. Neither half embeds a deterministic clause---no approach, interface, or anti-emulation test is defined---so there is nothing separable to implement despite the deferral. Concrete token approaches are assessed under their own BRCs (e.g. BRC-161 BSV-21), per R011.
- Counterexample (not_applicable): Not applicable within BendBSV: refuting 'necessarily different' would require a defined equivalence/emulation predicate (absent, cf. R003) and a candidate design, neither of which this document supplies.
- Recommended: No Bend verification; assess any concrete token proposal under its own pinned BRC, not under BRC-20.
- Beads: bsv-j64p, bsv-j64p.1

## BRC-0020-R010 — JUSTIFIED_DEFERRAL / NOT_APPLICABLE
- BRC: 20 There is no BRC-20 on Bitcoin SV
- Requirement: Avoiding confusion is essential because, counterfactually, if there were a BRC-20 standard for Bitcoin SV it would likely be confused with Ethereum's ERC-20, potentially causing lack of clarity and harming growth/adoption of tokenization on both Bitcoin and Ethereum.
- Rationale: This bullet supplies the harm rationale for R005. It contains modal predictions ('likely', 'could ultimately harm') with no measurable predicate, actor, or behaviour for BendBSV. No deterministic sub-clause (format/bound/algorithm) is embedded in it, so separate implementation assessment correctly yields nothing to implement.
- Counterexample (not_applicable): Not applicable: the claim is explicitly counterfactual ('If there were a BRC-20...') over human confusion and ecosystem adoption; no BendBSV execution can instantiate or refute it.
- Recommended: No verification recommended; retain as rationale context for R001/R005.
- Beads: bsv-j64p, bsv-j64p.1

## BRC-0020-R011 — JUSTIFIED_DEFERRAL / NOT_APPLICABLE
- BRC: 20 There is no BRC-20 on Bitcoin SV
- Requirement: The absence of a BRC-20 standard on Bitcoin SV does not mean that tokenization is not possible; tokenization remains possible via proposals on their own merits.
- Rationale: This is the load-bearing boundary for the deferral: BRC-20's non-existence must not be propagated as 'tokens are out of scope'. BendBSV may (and does) implement token protocols under their own BRC numbers; BRC-20 itself still contributes no executable clause. The deferral is justified precisely because R011 keeps the door open elsewhere.
- Counterexample (not_applicable): Not applicable: the statement blocks a misreading rather than asserting program behaviour; BSV-21's presence in pkgs/ is consistent with it, not a counterexample to any BRC-20 clause.
- Recommended: Cross-check that no BendBSV surface labels any protocol 'BRC-20' (exact search performed this audit: zero hits); keep assessing tokens under their own BRC numbers.
- Beads: bsv-j64p, bsv-j64p.1

## BRC-0020-R012 — JUSTIFIED_DEFERRAL / NOT_APPLICABLE
- BRC: 20 There is no BRC-20 on Bitcoin SV
- Requirement: Evaluating tokenization proposals on their own technical merits and practical considerations (rather than emulating ERC-20) will ultimately lead to a more mature and professional tokenization ecosystem.
- Rationale: The prediction motivates R006 but asserts no present-tense, measurable obligation. It embeds no deterministic clause and cannot be turned into a law or fixture without inventing metrics the author did not supply, so deferral from the implementation programme is justified.
- Counterexample (not_applicable): Not applicable: an unbounded future-tense ecosystem forecast has no finite distinguishing execution; no BendBSV path produces or measures ecosystem maturity.
- Recommended: No verification recommended; do not cite this prediction as conformance evidence for any protocol.
- Beads: bsv-j64p, bsv-j64p.1

## BRC-0020-R013 — JUSTIFIED_DEFERRAL / HOST_CONTRACT
- BRC: 20 There is no BRC-20 on Bitcoin SV
- Requirement: As with any other BRC, tokenization proposals will be assigned sequential numbering (process statement closing the document).
- Rationale: This is the document's only quasi-deterministic candidate clause and it fails every implementability test on inspection: no inputs, outputs, bounds, or procedure are defined, and the actor is the external BRC process. It therefore warrants no BendBSV implementation despite superficially resembling a rule. Flagged uncertainty: the working-tree ReferenceRepos/BRCs AGENTS.md instructs lowest-available numbering for new proposals, which may or may not be consistent with 'sequential numbering' here; that upstream governance question does not create a BendBSV obligation either way.
- Counterexample (not_applicable): Not applicable to BendBSV: no Bend, library, CLI, or wallet surface assigns BRC numbers, so there is no execution that could violate or satisfy a numbering rule. Upstream governance consistency (e.g. sequential vs lowest-available readings) is outside this repository's code.
- Recommended: No Bend verification; if upstream numbering policy is revised, update catalogue-process notes only.; Re-audit if a future pinned BRC-20 replacement defines a numbering algorithm with decidable steps.
- Beads: bsv-j64p, bsv-j64p.1

## BRC-0029-R001 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 29 Simple Authenticated BSV P2PKH Payment Protocol
- Requirement: The derivation prefix is a unique value generated by the sender to distinguish keys used within this payment from keys used in other payments.
- Rationale: The JS wallet sender honours fresh-prefix generation and the Bend receiver binds exactly the supplied prefix, but uniqueness itself is an unverifiable sender/host property with no Bend-side enforcement or test.
- Counterexample (hypothetical): Hypothetical: two payments reusing one prefix derive linked child keys across payments, defeating the stated distinguishability; no Bend receiver check can detect this, and no fixture exercises prefix reuse.
- Recommended: Sender-side fixture: two consecutive sendBrc29Payment calls must return distinct prefixes (entropy stubbed deterministically in tests).
- Beads: bsv-j64p, bsv-j64p.29

## BRC-0029-R002 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 29 Simple Authenticated BSV P2PKH Payment Protocol
- Requirement: Each derivation suffix is a unique value generated by the sender so each UTXO in the same payment has a different key and the keys are not linkable by third parties.
- Rationale: Fresh-suffix generation exists in the JS wallet sender and duplicate-index rejection exists receiver-side, but per-output suffix uniqueness for multi-output payments is host composition with no Bend enforcement or fixture.
- Counterexample (hypothetical): Hypothetical: a sender reusing one suffix for two outputs of the same payment makes both outputs share one key (linkable, and a later spend reveals the sibling); Bend internalize would accept each output independently because derivation matches each time.
- Recommended: Multi-output BRC-29 sender fixture asserting pairwise-distinct suffixes and distinct P2PKH scripts for one payment.
- Beads: bsv-j64p, bsv-j64p.29

## BRC-0029-R003 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 29 Simple Authenticated BSV P2PKH Payment Protocol
- Requirement: A receiver must not silently treat BRC-197 transparent-listing outputs (fixed derivationPrefix=brc197, derivationSuffix=authority, counterparty=anyone) as ordinary private payment outputs; such outputs require explicit fixed-child remittance opt-in and protected signing.
- Rationale: Ordinary BRC-29 verification is correct for ordinary payments, and no evidence shows a BRC-197 flow being actively misrouted, but the pinned MUST_NOT has no implementing gate on any audited surface; confidence is limited because the harm depends on host remittance choices not yet exercised by fixtures.
- Counterexample (hypothetical): Hypothetical distinguishing case: a BRC-197 payout remitted as {derivationPrefix: brc197, derivationSuffix: authority, senderIdentityKey: anyone-pub} is accepted by the ordinary brc29_check_output path with no opt-in recorded, silently creating an ordinary tracked output for a transparent fixed child.
- Recommended: Fixture: internalize a brc197/authority remittance and pin the required behaviour (reject without opt-in, or accept only via the fixed-child path) once the host contract is defined.
- Beads: bsv-j64p, bsv-j64p.29

## BRC-0029-R008 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 29 Simple Authenticated BSV P2PKH Payment Protocol
- Requirement: Sender construction: obtain recipient identity key, generate prefix and per-output suffixes, derive the recipient public key with BRC-42 (protocol [2, 3241645161d8], key ID <prefix> <suffix>, counterparty = recipient identity key), build the P2PKH locking script, and call BRC-100 createAction with those outputs.
- Rationale: Every construction step is implemented somewhere reachable (JS wallet end-to-end, executed this audit; Bend derivation/script/create primitives), but they are not assembled into a Bend library sender operation.
- Counterexample (not_applicable): No soundness counterexample found (a wrong counterparty or invoice derives a different script and receiver internalize rejects it); the gap is compositional: Bend-library callers have no single send-payment entrypoint, only the JS wallet does.
- Recommended: Bend-level sender fixture composing derive_brc29_payment_pubkey(forSelf=false) output into a createAction draft and proving receiver internalize accepts the resulting Atomic package.
- Beads: bsv-j64p, bsv-j64p.29

## BRC-0029-R009 — INDETERMINATE / PARTIAL
- BRC: 29 Simple Authenticated BSV P2PKH Payment Protocol
- Requirement: For each BRC-100 output, customInstructions SHOULD carry enough remittance data for the recipient or service layer to identify the payment (derivationPrefix, derivationSuffix, payee).
- Rationale: The Bend interface permits the SHOULD to be honoured and the JS wallet transports the same triple out-of-band, but no audited flow populates customInstructions with remittance data and no fixture demonstrates the service-layer reading path, so satisfaction cannot be confirmed.
- Counterexample (hypothetical): Hypothetical: a recipient service layer that only reads customInstructions would fail to identify a BendBSV JS-wallet payment, because sendBrc29Payment returns the triple out-of-band and sets no customInstructions on the payment output.
- Recommended: Fixture: JS wallet sendBrc29Payment either sets customInstructions remittance JSON on the payment output or documents the out-of-band contract; pin one behaviour.
- Beads: bsv-j64p, bsv-j64p.29

## BRC-0029-R010 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 29 Simple Authenticated BSV P2PKH Payment Protocol
- Requirement: When a protocol requires a known payment output index, the sender SHOULD set options.randomizeOutputs to false.
- Rationale: The safe behaviour is the JS wallet default and single-output BRC-29 sending never randomizes, but Bend itself cannot enforce the conditional SHOULD; it is a documented sender-host duty.
- Counterexample (hypothetical): Hypothetical: a host enabling randomizeOutputs for a protocol that remits a fixed outputIndex would make the recipient bind the wrong output; Bend would then reject on derivation mismatch (fail-closed), so the risk is lost payments, not miscredit.
- Recommended: Fixture: multi-recipient createPayment with randomizeOutputs=true must either be refused by BRC-29 sender wrapper or return remapped indices in remittance metadata.
- Beads: bsv-j64p, bsv-j64p.29

## BRC-0029-R012 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 29 Simple Authenticated BSV P2PKH Payment Protocol
- Requirement: For a JSON message using the deployed PeerPay byte-array format, transaction MUST be a non-empty JSON array of integers in 0-255 in original byte order, and senders MUST serialize typed byte arrays as numeric arrays rather than numeric-key objects.
- Rationale: The byte-domain half of the rule is enforced in Bend, but the JSON-format half (array shape, sender serialization form, recovery normalizer) has no BendBSV implementation; it remains an explicit host contract as the pinned text's envelope discussion anticipates.
- Counterexample (hypothetical): Hypothetical: a host that JSON.parse-decodes transaction as a numeric-key object (historical typed-array serialization) and forwards Object.values order-dependent bytes would violate the MUST at the JSON layer; Bend cannot detect the original JSON shape once bytes exist, and the pinned reference normalizer's recovery mode is not implemented in BendBSV.
- Recommended: Host-contract fixture at the JS wallet boundary: numeric-array body decodes byte-exact; numeric-key object, string element, 256 and -1 elements reject before _callInternalize.
- Beads: bsv-j64p, bsv-j64p.29

## BRC-0029-R013 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 29 Simple Authenticated BSV P2PKH Payment Protocol
- Requirement: A higher-level protocol MAY specify a different explicit byte encoding (e.g. BRC-105 base64 in its x-bsv-payment header); the receiver MUST decode that encoding to bytes before calling the wallet, and that base64 contract does not make a PeerPay recipient accept a base64 transaction string.
- Rationale: The negative half (PeerPay/total wallet boundaries never accept bare base64 strings) is enforced, and header-shape decisions exist in Bend, but the positive receiver decode duty for BRC-105-style transports is delegated to hosts with no BendBSV adapter or fixture.
- Counterexample (hypothetical): Hypothetical: a BRC-105 client payment delivered straight to the BendBSV consumer internalizeAction as a base64 string fails isBytes and is rejected, whereas the pinned receiver duty says the receiver must decode it first; no in-repo adapter performs that decode.
- Recommended: End-to-end fixture: x-bsv-payment base64 Atomic BEEF -> host decode -> internalizeAction accepts; same string without decode rejects bad-argument.
- Beads: bsv-j64p, bsv-j64p.29

## BRC-0029-R014 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 29 Simple Authenticated BSV P2PKH Payment Protocol
- Requirement: Encoding/decoding transaction bytes MUST preserve them exactly, and derivationPrefix/derivationSuffix exact text MUST be preserved during remittance (they are key-ID strings, not instructions to decode or re-encode), even when generation uses base64-encoded random data.
- Rationale: Text preservation itself is exact wherever remittance is admitted (no decode/re-encode of prefix/suffix occurs in derivation), but admission is surface-dependent: the interface100 engine narrows the admitted text language to canonical base64, which BRC-29 does not require. This is a characterised parity defect, tracked as bsv-av1e.35 in the prior programme.
- Counterexample (static_contradiction): Static contradiction between surfaces: a conforming payment with derivationPrefix inv-1 (or any non-ASCII UTF-8 prefix, or a base64-alphabet string whose length is not a multiple of 4) is accepted by actions100/consumer op40 derivation but rejected by interface100 execute_engine at wallet_payment_ok base64_in, before derivation; the same wallet thus accepts and refuses identical remittance text depending on entrypoint.
- Recommended: Decide the inter-spec contract (BRC-100 Base64String typing vs BRC-29 free text) and pin it: either widen wallet_payment_ok to UTF-8 text bounds (1..512 UTF-8 bytes, no controls) with cross-surface fixtures including non-ASCII prefixes, or document+test the base64-only admission on every surface including op40.
- Beads: bsv-j64p, bsv-j64p.29, bsv-av1e.35

## BRC-0029-R015 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 29 Simple Authenticated BSV P2PKH Payment Protocol
- Requirement: The sender MUST ensure the index used by the recipient identifies the intended payment output; for multiple outputs/transactions the message MUST identify transaction, derivation suffix and output index for every intended output.
- Rationale: Receiver-side index binding is exact and fail-closed, but the sender/message identification duty for multi-output and multi-transaction payments is only partially reachable (single-Atomic calls, single-output JS sender) with no retained multi-output lane.
- Counterexample (not_applicable): No miscredit counterexample found: naming a non-payment output index makes its script fail BRC-29 derivation (Brc29Mismatch) and staging aborts atomically; the uncovered area is multi-transaction message identification, which is host formatting with no Bend fixture.
- Recommended: Retained fixture: one Atomic subject with two BRC-29 outputs (distinct suffixes) internalized in one call, plus a wrong-index negative control.
- Beads: bsv-j64p, bsv-j64p.29

## BRC-0029-R017 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 29 Simple Authenticated BSV P2PKH Payment Protocol
- Requirement: Encoding conformance: 00 01 7f 80 ff is [0,1,127,128,255] as a numeric array and AAF/gP8= as base64 only where explicitly specified; a string AAF/gP8= MUST NOT be treated as a byte array without an explicit decoder, and arrays with a non-integer, negative, >255 or string element are invalid byte arrays.
- Rationale: Every representation that reaches Bend/JS wallet boundaries is classified correctly (bytes accepted only as bytes in range), but the pinned JSON-level conformance examples have no in-repo normalizer or fixture, leaving that layer to hosts.
- Counterexample (hypothetical): Hypothetical: the synthetic vector 00 01 7f 80 ff submitted as a JSON string to the BendBSV wallet boundary rejects (isBytes), satisfying the MUST NOT at that layer, but no retained fixture pins the five-element examples themselves; the JSON normalizer behaviour is unimplemented in-repo.
- Recommended: Add the five pinned encoding examples as host-boundary fixtures (numeric array accepted-as-bytes after decode; AAF/gP8= string, [0,1,127,128,256], [-1], [0.5], ["0"] rejected pre-wallet).
- Beads: bsv-j64p, bsv-j64p.29

## BRC-0029-R022 — JUSTIFIED_DEFERRAL / HOST_CONTRACT
- BRC: 29 Simple Authenticated BSV P2PKH Payment Protocol
- Requirement: Transport body limits and delivery preflight remain higher-level concerns; the encoding clarification does not define a relay-size discovery protocol or resolve separate delivery concerns.
- Rationale: The clause is an explicit non-goal statement. It defines no format, bound or algorithm assignable to Bend; deferring delivery-discovery semantics to higher-level transports is exactly what the text prescribes, while local consumer size caps remain host configuration.
- Counterexample (not_applicable): Not applicable: the sentence scopes delivery concerns out of BRC-29; there is no Bend predicate a counterexample could target beyond the local size caps noted in the evidence.
- Recommended: No formalization recommended; document consumer size caps in host integration notes.
- Beads: bsv-j64p, bsv-j64p.29

## BRC-0032-R003 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 32 BIP32 Key Derivation Scheme
- Requirement: Hardened child keys can only be generated using the parent's private key; they cannot be derived from the parent public key alone.
- Rationale: Every reachable derivation path refuses hardened-from-public, backed by a quantified law for genuine xpub records; the gap is confined to the profile request helper's trust in hand-built records, which no production caller was traced to exploit.
- Counterexample (hypothetical): Hypothetical distinguishing case: the profile-only derivation_request trusts the record's version field, so a hand-built record with version neither xprv nor xpub plus a hardened component is not rejected there (hardened && is_xpub is False); runtime derive_path is immune because validate_key rejects the version first, and no production path was traced that calls derivation_request on unvalidated records.
- Recommended: Harden derivation_request to validate version/record shape (or document it as requiring extended_key-validated inputs) and add a negative fixture with a malformed-version record.
- Beads: bsv-j64p, bsv-j64p.32

## BRC-0032-R006 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 32 BIP32 Key Derivation Scheme
- Requirement: Path indices are bounded (component numeric values < 2^31, hardened bit applied by notation); parsing and derivation must not wrap U32 arithmetic or exceed depth 255.
- Rationale: All reachable parsing/derivation paths are wrap-safe (pre-checked decimal fold, depth<255 gate, retry exhaustion at both bounds), with quantified overflow law for the fold; only the profile request helper on out-of-domain hand-built components can wrap, unreachable in traced production paths.
- Counterexample (hypothetical): Hypothetical distinguishing case: profile derivation_request on a hand-built PathComponent{4294967295, True} computes raw index via U32.add(idx, 2^31), wrapping modulo 2^32, instead of rejecting; the runtime derive_path rejects earlier via path_components_ok (index < 2^31, hd.bend:302-309), and no production caller of derivation_request on hand-built components was traced.
- Recommended: Add a range check inside derivation_request (reject index >= 2^31) mirroring path_components_ok, plus a quantified law for hand-built components.
- Beads: bsv-j64p, bsv-j64p.32

## BRC-0032-R007 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 32 BIP32 Key Derivation Scheme
- Requirement: BIP44 structure: paths start "m/44'/<coin_type>'/" (e.g. Bitcoin coin_type 0, Ethereum 60), followed by account, change, and address indices.
- Rationale: Path syntax for the BIP44 examples is fully supported, but BIP44 addressing semantics are neither enforced nor generated in BRC-32 scope; that is consistent with the descriptive pinned text.
- Counterexample (not_applicable): No counterexample to syntax: both pinned coin examples parse; the gap is semantic (any coin index, including 44 non-hardened, parses), which the pinned text does not forbid.
- Recommended: If BIP44 interop is ever required, add a typed BIP44 path validator with coin-type fixtures rather than overloading parse_path.
- Beads: bsv-j64p, bsv-j64p.32

## BRC-0032-R008 — INDETERMINATE / PARTIAL
- BRC: 32 BIP32 Key Derivation Scheme
- Requirement: Extended-key versions/networks: the pinned BRC-32 text does not name xprv/xpub version bytes, testnet variants, or SLIP-132 schemes; scope of supported versions is undefined by the pin.
- Rationale: Mainnet xprv/xpub handling is complete, but the pinned text is silent on versions/networks, so testnet/SLIP-132 support can neither be credited nor charged against BRC-32 as written; the implementation's mainnet-only scope is explicit and fail-closed.
- Counterexample (hypothetical): Hypothetical distinguishing case: a valid testnet tpub (0x043587cf...) imported through decode_base58check/parse is rejected BadVersion; the pinned BRC-32 text neither requires nor forbids testnet support, so this is a scope limitation, not a pinned-text contradiction.
- Recommended: Record mainnet-only scope in capability evidence for BRC-32; if testnet support is wanted, add version parameterization with tprv/tpub fixtures as a distinct profile decision.
- Beads: bsv-j64p, bsv-j64p.32

## BRC-0032-R009 — JUSTIFIED_DEFERRAL / NOT_APPLICABLE
- BRC: 32 BIP32 Key Derivation Scheme
- Requirement: BIP32 lacks privacy guarantees: knowledge of a root/parent public key links derived public keys across the hierarchy.
- Rationale: The privacy/linkability paragraph is a non-formal drawback discussion motivating BRC-42; it states no obligation BRC-32 implementations could satisfy or violate, so deferral with this rationale is justified.
- Counterexample (not_applicable): Not applicable: no input distinguishes compliance with a descriptive drawback statement; CKDpub linkability is inherent to the scheme BRC-32 describes.
- Recommended: Keep the drawback visible in wallet guidance (prefer BRC-42 derivations for privacy-sensitive payments); no verification action for BRC-32 itself.
- Beads: bsv-j64p, bsv-j64p.32

## BRC-0032-R010 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 32 BIP32 Key Derivation Scheme
- Requirement: BIP32 is limited to a maximum of 2^31 possible child keys per parent.
- Rationale: The implementation honors the 31-bit numeric bound per class in all path/derive entry points; the pinned sentence is ambiguous between per-class and total readings, so full satisfaction cannot be credited under the literal total reading.
- Counterexample (hypothetical): Hypothetical ambiguity case: counting raw U32 indices, one parent admits 2^32 children (2^31 normal + 2^31 hardened), contradicting a literal 'maximum of 2^31 per parent' reading; per-class reading matches implementation and BIP32 notation.
- Recommended: Annotate capability evidence with the per-class interpretation; no code action needed unless a total-2^31 policy is ever intended.
- Beads: bsv-j64p, bsv-j64p.32

## BRC-0032-R012 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 32 BIP32 Key Derivation Scheme
- Requirement: Derived BIP32 invalid-child handling (imported BIP32): if IL >= n, the child scalar is 0, or the child point is infinity, derivation retries with the next index and never wraps the index space.
- Rationale: The retry algorithm and its no-wrap boundaries are implemented and fixture-pinned (with honestly synthetic invalidity), but no production library/consumer/wallet surface exposes it, so BIP32 retry behavior is not reachable end-to-end.
- Counterexample (hypothetical): Hypothetical distinguishing case: a (cryptographically infeasible) invalid child at a public parent's last normal index returns InvalidChild from the consumer API instead of the BIP32 retry to a nonexistent next class — fail-closed and correct, but the retry helper that would handle ordinary cases is unreachable from library/C/JS/wallet surfaces.
- Recommended: Either export derive_child_retry through library/bridge with an attempts bound and consumer tests, or record single-step fail-closed as the supported consumer policy in capability evidence.
- Beads: bsv-j64p, bsv-j64p.32

## BRC-0036-R013 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 36 Format for Bitcoin Outpoints
- Requirement: The binary tx field MUST be present and MUST contain a valid Atomic BEEF byte sequence.
- Rationale: Presence is fully enforced and validity is fully enforced in the verify path (R005/R006), but the codec decode path accepts arbitrary tx bytes as a BRC-36 record. The requirement is met only when hosts use the verify entry points, hence PARTIAL with a static counterexample at the decode boundary.
- Counterexample (static_contradiction): Static construction: take a valid binary record and replace tx with three arbitrary bytes (length-adjusted). brc36_decode_binary returns Done with those bytes as tx (only length/EOF are checked, outpoint_metadata.bend:560-576), so the decoded object violates 'MUST contain a valid Atomic BEEF' until verify_brc36_binary rejects it. Validity is thus entry-point-dependent, not field-intrinsic.
- Recommended: Document decode=unverified-claim at every consumer entry point; consider naming (decode vs verify already distinct) plus a non-atomic-payload decode control in fixtures.
- Beads: bsv-j64p, bsv-j64p.36

## BRC-0036-R015 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 36 Format for Bitcoin Outpoints
- Requirement: Mapping to BRC-100: outpoint/satoshis/lockingScript/tx align directly with the BRC-100 output model (identifier, amount, optional script return, transaction-validity payload as Atomic BEEF).
- Rationale: Semantically the four fields align with BRC-100 outputs and the wire choices match ts BRC-100 (R010), but the consumer contract is unevenly documented (C clear, JS silent) and the downstream wallets do not use the portable profile at all, so alignment is proven at codec level, not wallet level.
- Counterexample (hypothetical): Undocumented-order hazard by inspection: consumer.d.ts Brc36Record.txid (267-273) states no byte order while bendbsv.h:258 states internal order; a JS host following display-order intuition double-reverses (see R002). Additionally neither wallet calls any brc36 consumer API, so the claimed BRC-100-facing portable exchange is unexercised end-to-end in the BendBSV wallet stack.
- Recommended: Document internal txid order in consumer.d.ts and wallet-facing docs; add one end-to-end JS fixture: display JSON string -> decode (internal) -> encode binary -> verify.; Decide whether wallets should adopt brc36Verify* for portable output receipt or document Atomic-internalize as the supported path.
- Beads: bsv-j64p, bsv-j64p.36

## BRC-0036-R016 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 36 Format for Bitcoin Outpoints
- Requirement: Implementation guidelines: treat outpoint as canonical identifier; include lockingScript whenever the recipient is expected to inspect/evaluate it (SHOULD); ensure tx is a valid Atomic BEEF for the creating transaction; preserve the four base fields' semantics when extended.
- Rationale: Canonical-identifier treatment, valid-Atomic ensuring (verify paths) and base-semantics preservation (strict rejection of unknown fields) are implemented; the include-the-script SHOULD is host policy that Bend structurally supports (absent allowed, actual script returned on verify) but cannot enforce.
- Counterexample (hypothetical): No codec counterexample: an absent-script claim verifies and returns the actual locking script (outpoint_evidence_amount), so the SHOULD's purpose (recipient can inspect) is achievable even when the sender omits it. The residual gap is purely sender-policy, outside Bend enforcement.
- Recommended: Document sender SHOULD in consumer READMEs (include lockingScript for inspectable portable outputs).
- Beads: bsv-j64p, bsv-j64p.36

## BRC-0038-R001 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 38 User Wallet Data Format
- Requirement: Scope: this specification defines only the canonical plaintext payload for one user's Wallet Toolbox export; it does not define encryption, compression, transport, multi-user containers, storage-global logs, or root-key/profile/encrypted-snapshot material outside the storage schema.
- Rationale: Bend code respects the plaintext-only scope by keeping BRC-38 checks at typed-row/header level and leaving encryption/compression/transport to adapters and the separate BRC-39 envelope family. No BRC-38 document producer exists to demonstrate wrapped-payload behaviour, so the scope boundary is only partially evidenced.
- Counterexample (hypothetical): Field substitution in plaintext: changing outputs[].satoshis, lockingScript (base64) or user.identityKey in a bare .brc38.json yields a syntactically plausible but wrong wallet with nothing in BRC-38 to detect it, because integrity is explicitly out of scope; a wrong-password/wrong-share recovery analogue does not arise in BRC-38 itself (it has no password/share), only in a BRC-39-style wrapper. Recorded as a spec-scope residual risk, hypothetical for any BendBSV importer (none exists).
- Recommended: Specify/qualify the composition rule BRC-38-in-BRC-39 (inner canonical payload unchanged) with a fixture: tampered plaintext inside a valid wrapper must fail GCM, tampered bare plaintext must be documented as undetectable.; Differential test vs ts-stack portable codec (interop only) for wrapped vs bare forms.
- Beads: bsv-j64p, bsv-j64p.38

## BRC-0038-R002 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 38 User Wallet Data Format
- Requirement: Conformance: an implementation conforms only if it can (1) export one user's Wallet Toolbox data into the canonical format, (2) parse a BRC-38 blob and reconstruct the exported dataset semantics, and (3) preserve all included row values, relationships, tombstones and binary payloads without loss.
- Rationale: The three-part conformance capability is not delivered by any BendBSV surface: Bend has header/timestamp/one-row-subset validators, library exposes the module alias without a BRC-38 capability entry, and CLI/C/JS/wallets have no BRC-38 document operation. Partial credit only for the named typed slices.
- Counterexample (hypothetical): Truncated-record hypothetical: a host that only calls export_header(38,title,1) (Done) and then trusts a blob missing tables.outputs or half its rows would accept a truncated export as conformant, because export_header takes no tables/user/exportedAt input at all (outpoint_metadata.bend:1121-1126). No BendBSV parser exists to actually accept it today, so this is entry-point misuse, hypothetical, not an observed acceptance.
- Recommended: Build a compiled fixture corpus: full 13-table export -> JCS bytes -> parse -> semantic reconstruction equality (including tombstones and binary fields), plus truncated/missing-table negatives.; Add a library capability descriptor for BRC-38 once a document entry point exists; until then do not claim conformance.
- Beads: bsv-j64p, bsv-j64p.38

## BRC-0038-R003 — PARTIALLY_SATISFIED / UNIMPLEMENTED
- BRC: 38 User Wallet Data Format
- Requirement: Canonical file form: the canonical BRC-38 artifact is a UTF-8 JSON document serialized according to RFC 8785 JSON Canonicalization Scheme (JCS).
- Rationale: No RFC 8785 JCS serializer or parser for BRC-38 documents exists in Bend, library, CLI, C/JS or either wallet at the audited revisions; the capability is explicitly delegated to hosts. Recorded PARTIALLY (not VIOLATED) because absence of a codec is not a static acceptance of non-canonical bytes.
- Counterexample (hypothetical): Version/canonicality confusion hypothetical: the same dataset serialized with different key order, whitespace, or 1.0 vs 1 numbers denotes the same JSON value but different bytes; without a JCS check an importer that hashes/compares raw bytes (e.g. inside a BRC-39 wrapper) would treat them as different documents, and a signer/checksum over non-JCS bytes would not interoperate. No BendBSV code accepts or rejects either form today.
- Recommended: Add RFC 8785 test vectors (including unicode key ordering and number forms) for the chosen host JCS library, and a Bend-side canonicality predicate (re-serialize parsed document == input bytes) in fixtures.; Roundtrip: ts-stack portable export bytes -> BendBSV parser must reject non-JCS re-orderings if canonicality is claimed.
- Beads: bsv-j64p, bsv-j64p.38

## BRC-0038-R004 — INDETERMINATE / UNIMPLEMENTED
- BRC: 38 User Wallet Data Format
- Requirement: The canonical unencrypted file extension SHOULD be .brc38.json; if a deployment wraps, compresses or encrypts the document, the canonical BRC-38 payload remains the inner JSON document defined here.
- Rationale: A SHOULD naming convention plus a host wrapping rule with no in-repo exporter/importer to observe: indeterminate rather than a failure claim. The BRC-39 opener's delegation comment confirms the inner-document check is not done in Bend.
- Counterexample (hypothetical): Filename confusion hypothetical: a bare BRC-38 JSON saved as wallet-backup.json (as the JS wallet demo does for its own backup format) invites importers to dispatch by extension/content sniffing to the wrong parser; no in-repo dispatcher exists to rule this in or out.
- Recommended: Host fixture: bare export named .brc38.json parses; same bytes named otherwise still parse by content (documenting that extension is advisory), and BRC-39-opened plaintext is fully BRC-38-validated before import.
- Beads: bsv-j64p, bsv-j64p.38

## BRC-0038-R006 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 38 User Wallet Data Format
- Requirement: Remaining top-level shape: exportedAt MUST be the UTC timestamp when the payload was finalized; sourceStorage MUST contain the exported storage's current settings row in portable form; user MUST contain exactly one exported user row; tables MUST contain every listed array, even if empty.
- Rationale: Only the timestamp-form predicate exists as a reusable check; the four structural MUSTs (finalized-time semantics, settings row, exactly-one user, all-tables-even-if-empty) have no Bend type or validator. Partial for the reusable form check and explicit GAP recording.
- Counterexample (hypothetical): Truncated/missing-field hypothetical: a document {brc,title,formatVersion} with no exportedAt/sourceStorage/user/tables passes export_header (Done) because those fields are not inputs; a host mistaking header-ok for document-ok would accept a truncated record. No BendBSV document validator exists to reject it, so hypothetical misuse, not observed acceptance.
- Recommended: Document-level negatives: missing exportedAt, missing tables key, tables.outputs absent (vs []), user array/extra user, stale sourceStorage — must all reject in the future parser fixtures.
- Beads: bsv-j64p, bsv-j64p.38

## BRC-0038-R007 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 38 User Wallet Data Format
- Requirement: Timestamps: all timestamp values MUST be UTC strings in the exact form YYYY-MM-DDTHH:MM:SS.sssZ; offsets other than Z MUST NOT be used.
- Rationale: Shape, separators, field ranges and Z-only are enforced exactly; calendar-date validity is not. The MUST_NOT on non-Z offsets is satisfied by construction (no alternative form can match).
- Counterexample (static_contradiction): Static contradiction (calendar): valid_timestamp('2026-02-30T00:00:00.000Z')==True by inspection — ts_windows checks day 01..31 (line 325) irrespective of month, with no days-per-month/leap logic anywhere in valid_timestamp (336-337). A Feb-30 exportedAt/created_at therefore passes the only Bend timestamp gate while denoting no real UTC instant. Marked static for the acceptance, but verdict PARTIALLY (not VIOLATED) because §5.1's 'exact form' may be read purely syntactically.
- Recommended: Decide form-vs-calendar semantics for §5.1 with ts-stack (assertIsoDate) as interop evidence; add Feb29 leap/non-leap, Feb30, Apr31, year-0000 negatives to the runner if calendar validity is claimed.
- Beads: bsv-j64p, bsv-j64p.38

## BRC-0038-R008 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 38 User Wallet Data Format
- Requirement: Binary data: Wallet Toolbox number[] fields MUST be exported as standard RFC 4648 base64 strings with padding and no whitespace; the listed binary fields are TableCommission.lockingScript, TableOutput.lockingScript, TableProvenTx.merklePath/rawTx, TableProvenTxReq.rawTx/inputBEEF, TableTransaction.inputBEEF/rawTx.
- Rationale: The strict base64 primitive satisfying padding/whitespace/canonical-bits rules exists and is law-backed in Common, but it is unreachable from any BRC-38 row/document path. Hence PARTIAL, not SATISFIED.
- Counterexample (hypothetical): Hypothetical field-substitution/encoding confusion: because lockingScript/merklePath/rawTx/inputBEEF have no Bend BRC-38 representation, a host exporter/importer must invent the framing; substituting a different valid base64 lockingScript (or accepting unpadded base64 that Common.b64_decode would reject if called) produces a plausible wrong wallet. No production path today performs or checks this encoding for BRC-38.
- Recommended: Wire Common.b64_encode/b64_decode into each §5.2 (and clarified §7) field with fixtures: padded ok, unpadded/whitespace/url-safe/non-canonical-bits reject, empty-vs-absent distinguished.; Resolve §5.2-list vs §7-examples base64 field set in a written clause decision.
- Beads: bsv-j64p, bsv-j64p.38

## BRC-0038-R009 — PARTIALLY_SATISFIED / UNIMPLEMENTED
- BRC: 38 User Wallet Data Format
- Requirement: Structured JSON-in-string fields MUST be exported as decoded JSON values, not embedded JSON strings: TableProvenTxReq.history/notify and TableSyncState.syncMap are objects, TableSyncState.errorLocal/errorOther are object-or-omitted.
- Rationale: No representation, decoder or validator for the five fields exists in any BendBSV surface; the requirement is explicitly delegated to hosts (GAP G8). PARTIALLY rather than VIOLATED because nothing actively accepts the embedded-string form in production code.
- Counterexample (hypothetical): Double-encoding hypothetical: exporting history as the string '{"notes":[]}' instead of the object {notes:[]} (or double-stringifying syncMap) is semantically different bytes but plausible JSON; with no BendBSV validator, a lenient host importer accepting both forms would diverge from a strict one. No importer exists today to observe the acceptance.
- Recommended: Fixtures: object forms accepted; string forms, arrays/null for history/notify/syncMap rejected; errorLocal/errorOther absent-vs-object distinguished.
- Beads: bsv-j64p, bsv-j64p.38

## BRC-0038-R010 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 38 User Wallet Data Format
- Requirement: Optional fields: if a field is absent or undefined in the source dataset, it MUST be omitted from the exported JSON rather than emitted as null.
- Rationale: Typed-layer absence (Maybe) aligns with omit-not-null, but the actual JSON emission/import rejection half is unimplemented everywhere. Partial by construction only.
- Counterexample (hypothetical): Hypothetical: a naive host emitter writing '"spentBy":null' for a None spent_by, or an importer accepting null as absent, changes canonical bytes and can resurrect a spent-link semantic; no BendBSV emitter/parser exists to confirm either behaviour.
- Recommended: Fixtures: absent key roundtrips absent; explicit null in any row field rejects; present-empty string remains present (distinct from absent).
- Beads: bsv-j64p, bsv-j64p.38

## BRC-0038-R011 — PARTIALLY_SATISFIED / UNIMPLEMENTED
- BRC: 38 User Wallet Data Format
- Requirement: Export closure singletons and user-owned tables: exactly one user row and one sourceStorage object MUST be included, and every row whose userId equals the exported user's userId MUST be included from output_baskets, transactions, commissions, outputs, output_tags, tx_labels, certificates, certificate_fields and sync_states.
- Rationale: Closure is explicitly GAP G4 in the ledger and disclaimed in the module header; only per-row txid shape is checked. No surface exports the closure, so PARTIALLY (absence) rather than VIOLATED (no accepting parser).
- Counterexample (hypothetical): Omission/substitution hypothetical: an exporter filtered by basket, spendable-only, or a wrong userId would silently drop rows (or include another user's) while every included row still passes wallet_output_row (only txid length checked); a two-user document likewise passes all existing Bend checks because no singleton type exists. No BendBSV exporter performs the query today.
- Recommended: Storage-backed fixture: seed two users, export one, assert exact row sets per table (including tombstones) and exactly-one user/sourceStorage; wrong-userId rows reject.
- Beads: bsv-j64p, bsv-j64p.38

## BRC-0038-R012 — PARTIALLY_SATISFIED / UNIMPLEMENTED
- BRC: 38 User Wallet Data Format
- Requirement: User-linked map tables: every tx_labels_map row referencing an exported tx_labels row and every output_tags_map row referencing an exported output_tags row MUST be included; the exporter SHOULD additionally verify each map's transactionId/outputId references an exported transaction/output.
- Rationale: Neither the MUST inclusion rule nor the SHOULD verification has any implementation; both are document/storage-level duties explicitly recorded as GAP. Partial only in the sense that nothing in Bend contradicts them.
- Counterexample (hypothetical): Dangling-map hypothetical: exporting txLabelMaps whose transactionId was not exported (filtered transactions) passes every existing Bend check (no map type/validator) and would import as a dangling label link or be silently dropped by a lenient importer, losing labeling history.
- Recommended: Fixtures: maps for exported labels/tags included even when transaction filtered (SHOULD-verify outcome documented); dangling transactionId/outputId disposition pinned (reject vs drop) consistently with ts-stack.
- Beads: bsv-j64p, bsv-j64p.38

## BRC-0038-R013 — PARTIALLY_SATISFIED / UNIMPLEMENTED
- BRC: 38 User Wallet Data Format
- Requirement: User-linked proof tables: every proven_tx_reqs row whose txid matches an exported transaction MUST be included, and every proven_txs row referenced by an exported transaction or exported proven_tx_reqs row MUST be included.
- Rationale: No proof-table closure, join or row model exists in BendBSV; recorded GAP G4/G1. Absence, not an accepting bug, hence PARTIALLY.
- Counterexample (hypothetical): Missing-proof hypothetical: export transactions+outputs but omit a proven_txs row referenced only by proven_tx_reqs.provenTxId; all existing Bend row checks still pass, and the recovered wallet loses Merkle/rawTx proof needed to prove those transactions to counterparties or auditors.
- Recommended: Fixture: transaction referencing provenTx A, provenTxReq (same txid) referencing provenTx B — both A and B must be exported; unreferenced provenTx must not be required.
- Beads: bsv-j64p, bsv-j64p.38

## BRC-0038-R014 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 38 User Wallet Data Format
- Requirement: Excluded storage-global tables: the export MUST NOT include storage-global tables not scoped to a single user; in Wallet Toolbox this means monitor_events MUST NOT be included.
- Rationale: Nothing in BendBSV emits monitor_events, but nothing enforces its exclusion either — the rule lives entirely with the (absent) exporter. Partial by absence only.
- Counterexample (hypothetical): Hypothetical: a host exporter that dumps all storage tables would include monitor_events (operational log for all users) in a single-user blob, leaking cross-user data; no in-repo exporter or document validator exists to prevent or detect this.
- Recommended: Negative fixture: document containing tables.monitorEvents (or any unknown tables key) must reject on import; exporter fixture asserts exactly the 13 keys.
- Beads: bsv-j64p, bsv-j64p.38

## BRC-0038-R015 — PARTIALLY_SATISFIED / UNIMPLEMENTED
- BRC: 38 User Wallet Data Format
- Requirement: Portable row forms §7.1-§7.3: User {created_at,updated_at,userId,identityKey,activeStorage}, ProvenTx {provenTxId,txid,height,index,merklePath,rawTx,blockHash,merkleRoot} and ProvenTxReq {provenTxReqId,provenTxId,status,attempts,notified,txid,batch,history{notes[{when,what}]},notify{transactionIds},rawTx,inputBEEF} with history/notify conforming to the stated shapes.
- Rationale: None of the three row forms is modeled or validated in BendBSV (explicit GAP G1); underlying Merkle/BEEF primitives do not constitute these portable forms. PARTIALLY for absence-with-disclaimer, not VIOLATED.
- Counterexample (hypothetical): Identity-substitution hypothetical: swapping user.identityKey (hex) for another compressed key in a blob changes the recovered wallet identity while passing every existing BendBSV check (no User type/validator); likewise a history string instead of object (R009) or non-hex txid is undetectable here. No parser exists to observe acceptance.
- Recommended: Row fixtures per form: exact key sets, hex lengths (txid/blockHash/merkleRoot 64 hex, identityKey 66 hex), base64 fields via Common, history/notify shape negatives.
- Beads: bsv-j64p, bsv-j64p.38

## BRC-0038-R016 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 38 User Wallet Data Format
- Requirement: Portable row forms §7.4-§7.7: OutputBasket, Transaction, Commission and Output rows with the fields shown, notably Output.lockingScript/derivationPrefix/derivationSuffix as base64, senderIdentityKey/txid as hex, spentBy optional, scriptLength/scriptOffset and descriptive fields present as in source.
- Rationale: A load-bearing subset of §7.7 (ids, spendable/change, vout, satoshis, 32-byte txid, spentBy) is modeled with outpoint-bound updates, but §7.4-§7.6 are absent and most §7.7 fields/encodings are GAP G1. Partial subset, not the portable forms.
- Counterexample (hypothetical): Field-loss/substitution hypothetical: a host that roundtrips outputs through WalletOutputRow alone drops lockingScript, derivationPrefix/Suffix and senderIdentityKey, making recovered outputs unspendable or misattributed while om-row-ok still passes; substituting satoshis/userId/transactionId in the subset row is accepted (only txid length gated, 1080-1081), producing a plausible wrong wallet if trusted as the portable form.
- Recommended: Full §7.7 row fixture (all 20+ fields, base64/hex forms) roundtrip; basket/transaction/commission exact-key fixtures; subset-row loss must be an explicit adapter warning, never silent.
- Beads: bsv-j64p, bsv-j64p.38

## BRC-0038-R017 — PARTIALLY_SATISFIED / UNIMPLEMENTED
- BRC: 38 User Wallet Data Format
- Requirement: Portable row forms §7.8-§7.11: OutputTag, OutputTagMap, TransactionLabel and TransactionLabelMap rows with the fields shown, including isDeleted tombstones.
- Rationale: None of the four row forms is modeled in any surface (GAP G1). PARTIALLY by explicit-gap absence; no accepting code path was found.
- Counterexample (hypothetical): Tombstone-loss hypothetical: an exporter/importer filtering isDeleted rows (a natural 'active only' shortcut) resurrects deleted tags/labels on the target wallet or loses the deletion record for sync; no BendBSV type or fixture can detect this today.
- Recommended: Exact-key fixtures for all four forms including isDeleted=true rows; roundtrip must preserve tombstones byte-semantically.
- Beads: bsv-j64p, bsv-j64p.38

## BRC-0038-R018 — PARTIALLY_SATISFIED / UNIMPLEMENTED
- BRC: 38 User Wallet Data Format
- Requirement: Portable row forms §7.12-§7.13: Certificate {certificateId,userId,type(base64),serialNumber(base64),certifier,subject,verifier,revocationOutpoint,signature,isDeleted} and CertificateField {userId,certificateId,fieldName,fieldValue,masterKey(base64)}.
- Rationale: The portable certificate/field forms are unimplemented in BendBSV; related BRC-52/53 machinery is a different format and does not satisfy §7.12/7.13. Partial by absence only.
- Counterexample (hypothetical): Field-substitution hypothetical: swapping certificateFields[].masterKey or fieldValue base64/text between certificates yields a plausible wallet whose later certificate revelation decrypts to wrong values or fails; no BRC-38 row validator exists to bind field rows to their certificate.
- Recommended: Exact-key/encoding fixtures for both forms (base64 type/serial/masterKey, hex keys/signature, revocationOutpoint grammar); FK certificateField.certificateId covered under R021.
- Beads: bsv-j64p, bsv-j64p.38

## BRC-0038-R019 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 38 User Wallet Data Format
- Requirement: Portable row form §7.14: SyncState rows with storageIdentityKey/storageName/status/init/refNum, syncMap object with the twelve entity entries {entityName,idMap,count}, when timestamp, satoshis, and errorLocal/errorOther objects conforming to {code,description,stack?} or omitted.
- Rationale: Only adjacent BRC-40 cursor/offset machinery exists; the §7.14 portable row, its syncMap object and error-object MUST-shape are unimplemented. Partial for the neighboring cursor form check.
- Counterexample (hypothetical): Sync-corruption hypothetical: transferring syncMap with wrong per-entity counts/idMaps (or errorLocal as string) passes all existing Bend checks (cursor checks only alternative since/counts) and can cause the restored wallet to skip or duplicate sync entities — a plausible wrong wallet state with funds intact but history diverged.
- Recommended: §7.14 exact-shape fixtures: twelve syncMap entries, error absent/object/string negatives, when-timestamp form; counts/idMap semantic preservation roundtrip.
- Beads: bsv-j64p, bsv-j64p.38

## BRC-0038-R020 — PARTIALLY_SATISFIED / UNIMPLEMENTED
- BRC: 38 User Wallet Data Format
- Requirement: Array ordering: for canonical serialization, every tables array MUST be sorted ascending by the specified key(s) (provenTxId, provenTxReqId, basketId, transactionId, commissionId, outputId, outputTagId, outputTagMaps by outputId then outputTagId, txLabelId, txLabelMaps by transactionId then txLabelId, certificateId, certificateFields by certificateId then fieldName, syncStateId).
- Rationale: §8 ordering is unimplemented everywhere and explicitly GAP G9; nothing actively accepts unsorted BRC-38 documents because no parser exists. Partial (absence) verdict.
- Counterexample (hypothetical): Unsorted hypothetical: the same dataset with outputs descending by outputId denotes the same semantics but different canonical bytes; byte-comparing importers/hash checks (and BRC-39-wrapped comparisons) diverge, and no BendBSV check exists to flag the non-canonical order.
- Recommended: Fixtures: each array sorted ok; one swapped adjacent pair per array rejects (if canonical import claimed) or is canonicalized on re-export with documented permissiveness.
- Beads: bsv-j64p, bsv-j64p.38

## BRC-0038-R021 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 38 User Wallet Data Format
- Requirement: Relationship integrity: the exporter MUST ensure every FK-like reference resolves within the document (at minimum transaction/output userId equals user.userId; output/commission transactionId, label/tag map ids, and certificateField.certificateId resolve), except intentionally optional unresolved references; user.activeStorage MUST be preserved exactly even if it differs from sourceStorage.storageIdentityKey.
- Rationale: No document-level FK validation exists; the one row constructor actively accepts arbitrary FK values (only txid shape checked). Verdict PARTIALLY (not VIOLATED) because the constructor does not claim to be the §9 exporter check — the module explicitly disclaims it — but any host trusting it as integrity validation would accept dangling references.
- Counterexample (static_contradiction): Static contradiction at the row boundary: wallet_output_row(output 999,user 999,transaction 999,basket 999, any spendable/change/vout/satoshis, 32-byte txid) returns Done by inspection (only txid_ok gates, 1073-1081), violating §9 user/transaction/basket resolution if the constructor is trusted as validation. Verdict stays PARTIALLY because the module explicitly disclaims document-level §9 enforcement (81-84) rather than claiming it.
- Recommended: Document fixtures violating each §9 bullet individually (wrong userId, dangling transaction/certificate/label/tag refs) must reject; activeStorage mismatch must roundtrip verbatim.
- Beads: bsv-j64p, bsv-j64p.38

## BRC-0038-R022 — PARTIALLY_SATISFIED / UNIMPLEMENTED
- BRC: 38 User Wallet Data Format
- Requirement: Import semantics (core): importers MUST preserve row values and relationships semantically, MUST preserve tombstones (isDeleted) and status fields exactly; they MAY preserve numeric primary IDs exactly or remap them if every internal reference is updated consistently.
- Rationale: No BRC-38 importer exists on any surface to preserve/remap rows or tombstones/status; the JS wallet backup restore is a different format with its own persistence. PARTIALLY by absence of an accepting-but-wrong importer.
- Counterexample (hypothetical): Remap/tombstone hypothetical: a remapping importer that renumbers transactions.outputs but misses commissions.transactionId, or filters isDeleted outputs, produces a plausible wallet with wrong relationships/resurrected rows; no BRC-38 importer or fixture in BendBSV exercises either path.
- Recommended: Import fixtures in both modes (preserve-ids and remap) asserting FK consistency, tombstone/status equality, and restart-after-restart persistence of the imported dataset.
- Beads: bsv-j64p, bsv-j64p.38

## BRC-0038-R023 — PARTIALLY_SATISFIED / UNIMPLEMENTED
- BRC: 38 User Wallet Data Format
- Requirement: Import semantics (sensitive fields): importers MAY treat user.activeStorage and syncStates as operationally sensitive and choose whether to activate them immediately, but MUST still parse and preserve those values in the imported dataset.
- Rationale: Neither parse-and-preserve nor defer-activation exists for BRC-38 data in BendBSV. PARTIALLY by absence; the MAY half is host choice with no host implementation to assess.
- Counterexample (hypothetical): Drop/rewrite hypothetical: an importer that drops syncStates or rewrites activeStorage to sourceStorage.storageIdentityKey (contrary to §9 preservation) imports 'successfully' but loses sync resume state and storage topology; undetectable by any current BendBSV check.
- Recommended: Fixture: import with activeStorage != sourceStorage key and non-empty syncStates; assert verbatim storage, inactive-by-default behaviour documented, and later activation possible.
- Beads: bsv-j64p, bsv-j64p.38

## BRC-0038-R024 — INDETERMINATE / HOST_CONTRACT
- BRC: 38 User Wallet Data Format
- Requirement: Privacy and security: implementations MUST treat BRC-38 blobs as highly sensitive user data (they may contain raw transactions, proofs, labels/descriptions, certificate contents, encrypted field material, derivation metadata and sync/storage topology hints).
- Rationale: Sensitive handling is a host operational contract with no BRC-38 handling code in any BendBSV surface to assess. INSUFFICIENT_EVIDENCE / INDETERMINATE is the conservative verdict; the NON_FORMAL rationale is that the duty is behavioural (storage/logging/UX discipline), while the sensitive-field inventory itself is specified text assessed via R001/R015-R019.
- Counterexample (hypothetical): Hypothetical operational leak: an exporter writing a bare .brc38.json to a predictable/downloadable path, temp file or log would expose the complete wallet dataset; no BendBSV exporter exists to observe this, and pure-Bend's no-IO design neither causes nor prevents host leaks.
- Recommended: Host-contract checklist + integration test when an exporter exists: encrypted-at-rest default, no-blob logging (grep logs), secure temp handling, user warning UX.
- Beads: bsv-j64p, bsv-j64p.38

## BRC-0038-R025 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 38 User Wallet Data Format
- Requirement: Implementation notes: the format is based on the Wallet Toolbox storage schema (users, proven_txs, proven_tx_reqs, output_baskets, transactions, commissions, outputs, output_tags, output_tags_map, tx_labels, tx_labels_map, certificates, certificate_fields, sync_states, storage settings as metadata), with monitor_events intentionally excluded as not single-user scoped.
- Rationale: Provenance/exclusion intent is reflected in module comments and the ledger, but no closed schema enumeration enforces the §12 table set. NON_FORMAL rationale: lineage notes are informative; their normative consequences are recorded under R006/R011/R014.
- Counterexample (hypothetical): Schema-drift hypothetical: a host storage adding a new user-scoped table (or renaming a column) has no closed-schema check to flag that the BRC-38 export silently omits the new data or misnames a field; no schema registry exists in BendBSV to observe.
- Recommended: Closed tables-schema fixture (exactly §4 keys, §7 row keys) so schema drift fails loudly in exporter/importer tests.
- Beads: bsv-j64p, bsv-j64p.38

## BRC-0039-R002 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 39 User Wallet Data Format Encryption Extension
- Requirement: Conformance (§2): an implementation conforms to BRC-39 if it can (1) serialize a valid BRC-38 payload, (2) encrypt that payload into a valid BRC-39 file, (3) decrypt and validate a valid BRC-39 file, and (4) recover the original BRC-38 payload without loss.
- Rationale: Two of four conformance capabilities hold in Bend (decrypt a valid file under a supplied key; recover exact plaintext bytes, verified on both §14 files at fixture level). Serialize-as-canonical-JSON and encrypt-into-a-file do not exist on any surface, and validate-as-BRC-38 is delegated, so whole-BRC-39 conformance cannot be claimed for this stack.
- Counterexample (hypothetical): Hypothetical conformance overclaim: a host treating open_envelope Done as full §2 conformance would skip BRC-38 validation and key-binding (R019/R020), importing authenticated-but-semantically-invalid or header-mismatched bytes; no production importer exists in either repo to confirm such a host.
- Recommended: Add an end-to-end password->export->import roundtrip lane (host Argon2id+NFC) before claiming §2 conformance.; Quote capability-evidence assumptions ('adapter runs NFC and derives the key') wherever cl-39-* status is cited.
- Beads: bsv-j64p, bsv-j64p.39

## BRC-0039-R003 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 39 User Wallet Data Format Encryption Extension
- Requirement: Canonical artifact (§3): the encrypted export artifact MUST be a binary file; it SHOULD be named wallet.brc39 and SHOULD use media type application/vnd.brc39.wallet.
- Rationale: The binary byte-list model is exact in Bend (octet-domain check, no text coercion), satisfying the MUST at the library boundary. File emission, the SHOULD filename and SHOULD media type have no surface in Bend, CLI, C/JS or either wallet, so the artifact-level half of §3 is unimplemented host work (folded into R018).
- Counterexample (hypothetical): Hypothetical: a host download path that text-encodes or line-terminates the binary artifact would corrupt offsets and fail parse_envelope (BadEnvelopeByte/TruncatedEnvelope); no such host path exists in the audited repos to confirm.
- Recommended: When a host exporter lands, test byte-exact .brc39 download/upload roundtrip and the suggested name/media type.
- Beads: bsv-j64p, bsv-j64p.39

## BRC-0039-R004 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 39 User Wallet Data Format Encryption Extension
- Requirement: Inner plaintext (§3/§4.1): the plaintext MUST be the exact UTF-8 byte sequence of a complete, valid BRC-38 document serialized as canonical UTF-8 JSON.
- Rationale: Bend enforces the typed BRC-38 header triple for host-decoded records, but the obligation's core — exact canonical UTF-8 JSON bytes of a complete valid BRC-38 document, on both export and import — is entirely host contract with no host implementation in either audited repo. Verdict is PARTIALLY (not VIOLATED) because the Bend boundary never claims to parse/serialize JSON and documents the delegation.
- Counterexample (static_contradiction): Static boundary behaviour: a correctly-keyed file encrypting empty plaintext opens Done{[]} through open_envelope (retained lane brc39-authenticated-empty-bytes, authenticated_backup.mjs:69) although empty bytes are not valid UTF-8 JSON / BRC-38; only the caller's §8 steps 8-9 would reject it, and no production caller exists.
- Recommended: Add host-side canonical-JSON + full BRC-38 validation lane: valid Vector-1 plaintext accepts; empty, non-JSON, truncated-table and non-canonical variants reject before storage.
- Beads: bsv-j64p, bsv-j64p.39

## BRC-0039-R005 — VIOLATED / UNIMPLEMENTED
- BRC: 39 User Wallet Data Format Encryption Extension
- Requirement: Password encoding (§4.2): before key derivation the user password MUST be interpreted as a Unicode string, normalized to NFC, and encoded as UTF-8; no additional trimming, case folding, or whitespace normalization is permitted.
- Rationale: NFC normalization is a MUST on the conforming implementation, Bend explicitly excludes it, and no host adapter in either audited repo implements it — a definition-level absence proven by inspection (module disclaimer + zero grep hits + wrong-scheme wallet vault), hence VIOLATED with UNIMPLEMENTED status. Fail-closed consequence: a future non-normalizing host derives a different key and GCM rejects, so this breaks interoperability/availability rather than leaking data.
- Counterexample (static_contradiction): Static contradiction: §14.1 promises a file opens under either NFC (436166c3a9...) or NFD (43616665cc81...) password, but no reachable surface accepts a password at all — Bend takes derived-key bytes (open_envelope L1395), its header assigns NFC to nonexistent wallet dependencies (L65), and the wallet vault encodes with TextEncoder and no normalize (vault.mjs:7). The equivalence therefore cannot be honoured by any production path.
- Recommended: Implement hostNFC+UTF-8 and test both §14.1 password forms (NFC and NFD bytes) opening Vector 1 end-to-end.; Add a negative lane: trailing-space password must NOT be trimmed into equivalence (fail-closed auth failure is correct).
- Beads: bsv-j64p, bsv-j64p.39

## BRC-0039-R006 — VIOLATED / UNIMPLEMENTED
- BRC: 39 User Wallet Data Format Encryption Extension
- Requirement: Key derivation (§4.3): new BRC-39 exports MUST use Argon2id deriving a 32-byte key (canonical defaults iterations 7, memoryKiB 131072, parallelism 1, hashLength 32, saltLength 32); stronger parameters within §11.1 bounds MAY be used, and the exact parameters MUST be encoded in the file header.
- Rationale: Argon2id derivation for new exports is mandatory, Bend affirmatively reports it Unavailable, and no adapter/CLI/C/JS/wallet surface implements it (the wallet PBKDF2 vault is a different scheme). Proven absence on every surface, hence VIOLATED/UNIMPLEMENTED rather than a hypothetical host gap; parameter-bound validation (the part Bend does do) is credited in R023.
- Counterexample (static_contradiction): Static contradiction: given §14.1 inputs (password, salt 0001..1f, iter7/mem131072/par1), no reachable surface can derive bf0d243b...55 — Bend reports Unavailable{} (outpoint_metadata.bend:1553-1554, lane brc39-argon2-external), CLI/C/JS expose no Argon2id op, and the wallet's only KDF is PBKDF2-SHA256 (vault.mjs:15-18). The §4.3 MUST is therefore unperformable in-stack.
- Recommended: Host Argon2id adapter pinned to §14.1 derived-key vector, then full password->key->open lane for Vectors 1-2.; Keep argon2id_port_availability()/Unavailable semantics until an adapter is wired; never fake availability.
- Beads: bsv-j64p, bsv-j64p.39

## BRC-0039-R008 — PARTIALLY_SATISFIED / UNIMPLEMENTED
- BRC: 39 User Wallet Data Format Encryption Extension
- Requirement: Export randomness (§4.4/§4.3/§7): each export MUST generate a fresh random 32-byte salt and a fresh random 32-byte nonce (nonce MUST be generated randomly for each export).
- Rationale: The import half is fully realized: nonce (and salt) are persisted in the file header, sliced by the parser and used by the opener, so IV-across-restart loss cannot occur for existing files. The generation half (fresh random 32-byte salt/nonce per export) has no implementation because there is no exporter; rated PARTIALLY rather than VIOLATED since no produced file can exhibit reuse and the procedure-level absence is charged in R018.
- Counterexample (hypothetical): Hypothetical nonce reuse: an exporter reusing the same salt-derived key with the same nonce for two plaintexts would leak plaintext XOR and enable GCM forgery attacks; no exporter exists in audited repos to confirm reuse, and Bend treats nonce/key as pure data with no uniqueness tracking, so the guarantee rests entirely on future host RNG discipline.
- Recommended: Exporter tests: two exports of same payload/password differ in salt+nonce+ciphertext; nonce/salt lengths exactly 32 in header bytes 9-10.
- Beads: bsv-j64p, bsv-j64p.39

## BRC-0039-R018 — VIOLATED / UNIMPLEMENTED
- BRC: 39 User Wallet Data Format Encryption Extension
- Requirement: Export procedure (§7): to create a BRC-39 file an exporter MUST construct a valid BRC-38 document, serialize canonical UTF-8 JSON, NFC-normalize the password, generate random 32-byte salt and nonce, derive the Argon2id key, construct the header, AES-256-GCM-encrypt with derived key + header nonce, append ciphertext+tag, and emit wallet.brc39 bytes.
- Rationale: The §7 MUST procedure has no implementation on any production surface in either audited repo; Bend explicitly disclaims export construction and the only encryption-to-file code is a Node test harness. This is a proven, definition-level absence (cf. explicit-exclusion precedent), hence VIOLATED/UNIMPLEMENTED. Import-side correctness (R007/R009-R017) does not cure a missing exporter for §2 conformance (R002 PARTIALLY).
- Counterexample (static_contradiction): Static contradiction: perform §7 steps 3-10 on any reachable surface — no NFC (R005), Argon2id Unavailable (R006), no envelope salt/nonce RNG, no header serializer (envelope.assemble is record-only), no file emission in Bend/CLI/C/JS/wallets (greps zero), and the conformance harness itself must use Node crypto to fabricate Vector 1 (authenticated_backup.mjs:9-14). No .brc39 file can be produced by this stack.
- Recommended: Build host exporter; pin §14.1 byte-exact output for fixed salt/nonce/password and Toolbox-interop open in Bend.; Add seal_envelope (or host equivalent) with negative lanes: reused nonce rejected by construction/test, non-32 salt/nonce never emitted.
- Beads: bsv-j64p, bsv-j64p.39

## BRC-0039-R019 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 39 User Wallet Data Format Encryption Extension
- Requirement: Import procedure steps 1-7 (§8): an importer MUST parse/validate the header (§§11/11.1), obtain the password, NFC-normalize/UTF-8-encode it, derive the key using the encoded KDF parameters from the file, decrypt with AES-256-GCM (derived key + header nonce), and reject the file if GCM authentication fails.
- Rationale: Steps 1-2 and 6-7 are genuinely implemented in Bend (parse gates R009-R017/R022/R023; GCM R007). Steps 3-5 are unimplemented host duties with no host in either repo, and the Bend opener cannot bind key-to-header — a within-bounds header downgrade/tamper paired with a stale key opens successfully at this boundary. Hence PARTIALLY_SATISFIED/HOST_CONTRACT, not SATISFIED.
- Counterexample (static_contradiction): Static boundary contradiction for the binding half: edit a salt content byte (lengths unchanged) or the iterations byte 7->8 (in bounds) in Vector 1, then call open_envelope(edited, originalKey) — parser still Done (gates check lengths/bounds, not derivation) and opener discards salt/params (L1390), so Done{plaintext} is returned for a header/key mismatch that §8 step 5 (derive from encoded params) would have caught as auth failure. Rated PARTIALLY/HOST_CONTRACT because no production importer exists to exploit this; the Bend API boundary itself does not enforce step 5.
- Recommended: Host importer must derive per-file from parsed header; add lanes: salt-byte edit + original key -> AuthenticationFailed (via re-derivation); iterations 7->8 + re-derived key -> AuthenticationFailed (retained lane brc39-iterations-8-auth-fail assumes re-derivation).; Consider a Bend API that takes (parsedHeader, derivedKey) plus a host-attested derivation record, or document the binding obligation at every call site.
- Beads: bsv-j64p, bsv-j64p.39

## BRC-0039-R020 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 39 User Wallet Data Format Encryption Extension
- Requirement: Import procedure steps 8-9 (§8): the importer MUST parse the plaintext as UTF-8 JSON and validate it is a valid BRC-38 document; only after successful BRC-38 validation may it proceed to import wallet data into local storage.
- Rationale: Bend deliberately stops at authenticated bytes and documents caller validation; decoded-record helpers exist but no UTF-8/JSON/BRC-38 validation or commit-after-success gate is wired on any production surface. The §8 steps 8-9 obligation is therefore unimplemented host work.
- Counterexample (static_contradiction): Static boundary behaviour: correctly-keyed empty plaintext returns Done{[]} (lane above) and correctly-keyed garbage/BRC-39-shaped JSON would likewise Done at Bend level, although §11 requires rejection ('decrypted payload is not valid UTF-8 JSON / not a valid BRC-38 document') and §8 forbids storage import before validation. No Bend commit gate exists; exploitation requires a careless future host, hence PARTIALLY not VIOLATED.
- Recommended: Host lane: empty / non-JSON / brc!=38 / incomplete-table plaintexts reject pre-storage even with correct key+tag.; Document at open_envelope call sites: Done means authenticated bytes only, never import-ready.
- Beads: bsv-j64p, bsv-j64p.39

## BRC-0039-R024 — PARTIALLY_SATISFIED / UNIMPLEMENTED
- BRC: 39 User Wallet Data Format Encryption Extension
- Requirement: Privacy/operational (§12): wallet implementations MUST warn users that weak passwords materially weaken the file, SHOULD encourage long passwords/passphrases, SHOULD avoid embedding password hints in the file, and SHOULD default to Argon2id parameters at least as strong as the canonical defaults.
- Rationale: No BRC-39 wallet surface exists to warn, encourage, avoid hints, or choose defaults; the only adjacent guard is the extension vault's generic 12-byte floor (different scheme). §12 is therefore essentially unimplemented host/UI work, rated PARTIALLY because the SHOULD defaults are satisfiable by the parser's in-bounds acceptance and no user-facing export path exists to mislead users today.
- Counterexample (hypothetical): Hypothetical: a user exporting (via a future host) with password 'wallet123' receives no §12 warning from any audited surface, and no default-parameter choice exists to weaken; UI text presence is not statically decidable for nonexistent surfaces, hence hypothetical/PARTIALLY rather than VIOLATED.
- Recommended: Export UI tests: weak-password warning shown, passphrase encouraged, no hint field in file/header, defaults >= canonical encoded in header.
- Beads: bsv-j64p, bsv-j64p.39

## BRC-0039-R026 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 39 User Wallet Data Format Encryption Extension
- Requirement: Test Vector 1 (§14.1): with password 'Cafe wallet export' (NFC UTF-8 436166c3a920...; NFD form normalizes to the same bytes), salt 000102...1f, nonce 202122...3f, Argon2id 7/131072/1/32 deriving bf0d243b...bc55, header 57444154...0000, the exporter writes exactly the 987-byte file (SHA-256 90e7c4cb...30a0) and an importer given either password form opens it to the stated 874-byte BRC-38 document.
- Rationale: Vector data integrity is independently verified this audit (file hash, plaintext hash, NFC/NFD bytes), and Bend opening is retained-lane evidenced. The vector's two product promises — byte-exact Bend export and either-password-form import — cannot be kept by any reachable surface today (R005/R006/R018), so the vector req as a whole is only PARTIALLY_SATISFIED.
- Counterexample (hypothetical): Hypothetical interop break: a host skipping NFC normalization fed the NFD password form derives a different key and fails GCM (fail-closed) although §14.1 promises either form opens the file; no host exists to confirm, and no retained lane supplies passwords, so the promise is currently untestable in-stack.
- Recommended: Run brc39-vector1-authenticated lane in gate (retained) and add password-form lanes (NFC + NFD) once host NFC+Argon2id exists; recompute Argon2id derived key in fixture generation.
- Beads: bsv-j64p, bsv-j64p.39

## BRC-0042-R001 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 42 BSV Key Derivation Scheme (BKDS)
- Requirement: Two parties can derive many child keys for each other in an open-ended manner: a sender derives a child's public key for a recipient without the recipient's private key, and the recipient later derives the corresponding private key from the sender's public key and the same invoice number.
- Rationale: The two-sided construction is present in brc42_limb and BRC-43 routing, and bilateral fixtures exist, but there is no quantified Bend law equating the remote sender public path with the recipient private path for arbitrary valid pairs, and adapter length limits bound the abstract open-ended claim.
- Counterexample (hypothetical): Hypothetical distinguishing case: valid matching pairs whose implemented ScalarMulBits/HMAC path yields aB != bA, or sender/recipient given different invoice bytes, producing different child keys. No concrete failing pair was confirmed by inspection.
- Recommended: Add a quantified cross-party agreement law or a compiled bilateral fixture suite over multiple generated valid pairs/invoices, including changed-invoice and changed-counterparty mutations.; Retain executed conformance records naming revision and runner for the agree lane.
- Beads: bsv-j64p, bsv-j64p.42

## BRC-0042-R002 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 42 BSV Key Derivation Scheme (BKDS)
- Requirement: Each party has a master private key and corresponding master public key derived on the secp256k1 elliptic curve.
- Rationale: Checked scalar acceptance and public-image computation are implemented in Bend and used by C/JS/wallet paths, but master-key generation itself is a host/wallet obligation, not a Bend library function, so the requirement is only partially discharged in-repo.
- Counterexample (hypothetical): Hypothetical: a host supplies a zero or >=n master scalar; secret_from_bytes returns None and derivation fails closed rather than producing an identity pair. No executed counterexample was obtained in this audit.
- Recommended: Retain wallet tests showing generated master scalars pass secret_from_bytes and that public images match consumer publicKeyFromPrivate.; State the host generation contract in consumer docs (already partly in adapters/consumer/README.md signer boundary).
- Beads: bsv-j64p, bsv-j64p.42

## BRC-0042-R004 — PARTIALLY_SATISFIED / IMPLEMENTED
- BRC: 42 BSV Key Derivation Scheme (BKDS)
- Requirement: The sender uses the shared secret as the HMAC key to generate an HMAC over the invoice number.
- Rationale: Code implements HMAC-SHA256 with SEC-compressed shared point exactly as vectors require, but the pinned text does not name the hash or shared-point encoding; satisfaction depends on treating the test vectors/TS behaviour as the disambiguation, which the prose alone does not state.
- Counterexample (hypothetical): Distinguishing hypothetical: an implementation using HMAC-SHA512, raw x-coordinate, or uncompressed shared point would still satisfy the prose literally but fail every published vector. Bend code inspection shows the vector-compatible choice, so this is a specification-ambiguity risk, not a confirmed code failure.
- Recommended: Record the SHA-256/SEC-compressed disambiguation explicitly in capability evidence for BRC-42 clause bkds-derive.; Retain executed vector runs at HEAD for both public and private published sets.
- Beads: bsv-j64p, bsv-j64p.42

## BRC-0042-R005 — PARTIALLY_SATISFIED / IMPLEMENTED
- BRC: 42 BSV Key Derivation Scheme (BKDS)
- Requirement: The HMAC output is converted into a scalar using big-endian encoding.
- Rationale: Inspected fold is big-endian and fixture/oracle evidence covers leading-zero digests, but the mod-n reduction step inserted by the implementation is not spelled out for the sender scalar in the pinned prose and no quantified digest_to_scalar law was found.
- Counterexample (hypothetical): Hypothetical distinguishing case: a leading-zero HMAC (fixture case-179) would distinguish big-endian with fixed-width handling from trimmed/little-endian conversions. Oracle controls for case-179 match the retained Bend fixtures, but Bend execution was not re-run in this audit.
- Recommended: Add/retain a law or fixture set for digest_to_scalar covering leading-zero, >=n and n-1 digests at the Bend level.; Keep scripts/check_brc42_vectors.py in the gate to pin fixture-vs-pinned arithmetic.
- Beads: bsv-j64p, bsv-j64p.42

## BRC-0042-R009 — PARTIALLY_SATISFIED / IMPLEMENTED
- BRC: 42 BSV Key Derivation Scheme (BKDS)
- Requirement: The recipient generates the HMAC over the invoice number using the shared secret and computes the scalar in the same way as the sender (HMAC-SHA256 over invoice with SEC shared point, big-endian scalar).
- Rationale: Implementation literally reuses one tweak function for both roles, which is the strongest same-code evidence available, but the pinned prose ambiguity (R004/R005) and unproved ECDH commutativity mean recipient-equals-sender tweak is inspected, not generally proved.
- Counterexample (hypothetical): Hypothetical: any divergence in shared-point normalization between the two sides (e.g. z=0/infinity handling) would make recipient tweak differ. Inspection shows both sides share brc42_tweak.shared including infinity rejection; no failing input was confirmed.
- Recommended: Cross-party agreement law/fixture suite (R012).; Explicitly document HMAC-SHA256/SEC disambiguation in capability evidence.
- Beads: bsv-j64p, bsv-j64p.42

## BRC-0042-R011 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 42 BSV Key Derivation Scheme (BKDS)
- Requirement: The invoice number is treated as a string and converted into a buffer using UTF-8 encoding; both parties must HMAC over exactly those UTF-8 bytes. BKDS itself prescribes no nonce generation, freshness, or key-ID parsing (key IDs/counterparty selection are BRC-43 concepts layered on the invoice string).
- Rationale: Consumer C/JS and bridge enforce UTF-8 at the adapter boundary and BRC-43 builds exact invoice bytes, but the core Bend primitive is deliberately byte-opaque, so UTF-8 conformance is a caller/host contract rather than a library guarantee; BKDS prescribes no nonce/key-ID handling to assess beyond exact invoice matching.
- Counterexample (hypothetical): Distinguishing hypothetical: raw Bend caller passes Latin-1 byte 0xE9 alone (valid byte <=255, invalid UTF-8) to brc42_tweak; primitive accepts it as opaque data while bridge op_brc42 would reject. Same invoice text encoded differently (e.g. normalization) by two parties yields unmatched tweaks. No Bend-level UTF-8 rejection exists in the primitive by design.
- Recommended: Retain consumer UTF-8/NUL/astral fixture runs (wave1/wave2 artifacts cited in prior review) at HEAD.; Document that derive_child_bytes/Brc42 raw callers own UTF-8 validity.
- Beads: bsv-j64p, bsv-j64p.42

## BRC-0042-R012 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 42 BSV Key Derivation Scheme (BKDS)
- Requirement: Bilateral agreement: for matching valid master key pairs and the same invoice, the sender's child public key (counterparty_pub + tweak*G) equals the public image of the recipient's child private key ((recipient_priv + tweak) mod n)*G, with the same tweak on both sides.
- Rationale: Same-side projection and routing are quantified in LAWS.bend, and cross-party agreement is fixture-tested by design (agree lane + pair controls + oracle), but no quantified Bend law was found equating the two complete cross-party paths for arbitrary valid inputs, and this audit did not execute the Bend suites.
- Counterexample (hypothetical): Distinguishing hypothetical: valid a,b,invoice where limb ECDH commutativity or tweak*G distributivity fails, i.e. a*(b*G) != b*(a*G) or B+t*G != (b+t)*G in the implemented arithmetic. No such concrete pair was found by inspection; shipped agree/pair fixtures cover only fixed cases and were not Bend-executed here.
- Recommended: Prove or fixture-test cross-party agreement over many generated valid pairs, including leading-zero digests, uncompressed inputs, Self/Anyone/Explicit counterparties.; Retain executed driver + crypto suite reports naming HEAD revisions for BendBSV.
- Beads: bsv-j64p, bsv-j64p.42

## BRC-0042-R013 — PARTIALLY_SATISFIED / IMPLEMENTED
- BRC: 42 BSV Key Derivation Scheme (BKDS)
- Requirement: Only valid secp256k1 master scalars (32 bytes, 1<=d<n), valid SEC curve points, byte-valued invoices, and valid non-zero/non-infinity child results may produce keys; invalid scalars, off-curve/bad-prefix points, non-byte invoices, zero-sum child private keys and infinity child/shared points must fail closed rather than emit a key. (Implicit in the identity/derivation definitions; rejection mechanics are local fail-closed policy.)
- Rationale: Inspected validation is comprehensive and fail-closed for scalar/SEC/invoice/infinity/zero-sum classes with closed laws and fixtures, but proof coverage is per-class/closed rather than one quantified decoder+derivation soundness theorem, and the raw primitive does not reject a zero tweak (child==identity).
- Counterexample (hypothetical): Residual hypothetical: tweak == 0 mod n (injected digest n in fixture brc42-public-tweak-zero-mod-n returns recipient G; private analogue returns master scalar) passes the primitive because only derived-zero is checked, not tweak-zero. Realizing tweak==0 via a real HMAC invoice is a ~2^-256 preimage event, so this is a defence-in-depth gap handled at signing layers (R017), not a confirmed exploitable input.
- Recommended: Quantified rejection laws for each malformed class (scalar length/range/non-byte, SEC prefix/length/coordinate>=p/off-curve/hybrid/infinity, invoice non-byte at any position).; Consider explicit tweak-zero rejection in brc42_child_private/public or document signing-layer guard as the normative control.
- Beads: bsv-j64p, bsv-j64p.42

## BRC-0042-R014 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 42 BSV Key Derivation Scheme (BKDS)
- Requirement: Master private keys must remain secret; private-counterparty derivation relies on the shared secret remaining confidential for its privacy properties; access to a shared secret permits computing derivation tweaks and child public keys but by itself does not reveal a child private key; derived private keys require the same protection as the master private key.
- Rationale: Bend APIs structurally avoid returning shared secret/tweak and typed wallet paths keep scalars signer-internal, but secrecy is fundamentally a host/deployment property (process, transport, memory, side channels) that pure Bend cannot establish; hence host-contract partial satisfaction.
- Counterexample (hypothetical): Hypothetical distinguishing case: an application given the raw consumer worker channel or JS/C raw derivation functions plus a leaked child scalar for a private counterparty can compute that child's siblings only if it also knows shared secret; for anyone-counterparty see R015. No application-reachable leak was statically confirmed in the typed wallet paths inspected.
- Recommended: Wallet operator tests showing applications have no route to raw derivation/signing (prior review cites native/JS tests; not re-executed here).; Threat-model documentation for production deployments; consider constant-time backend for signing outside conformance code.
- Beads: bsv-j64p, bsv-j64p.42

## BRC-0042-R015 — PARTIALLY_SATISFIED / IMPLEMENTED
- BRC: 42 BSV Key Derivation Scheme (BKDS)
- Requirement: BKDS is additive (childPrivate=(masterPrivate+tweak) mod N): anyone obtaining both a child private key and its tweak can recover masterPrivate=(childPrivate-tweak) mod N; for BRC-43 counterparty=anyone the tweak is public (counterparty scalar 1), so exposure of any one such child private key compromises the master identity private key, regardless of child reuse or uniqueness.
- Rationale: The additive construction and anyone=G resolution are implemented exactly, embodying the stated risk, but the recovery identity and public-tweak computability are not quantified laws in Bend; satisfaction is therefore inspected-algebraic rather than proved.
- Counterexample (hypothetical): Distinguishing hypothetical for a future/incomplete implementation: a child scalar exposed through logs/backups for an anyone invoice immediately yields master=(child-tweak) mod n. In inspected code the additive relation holds by construction (add256s), and no recovery API is exposed; the risk is inherent to the scheme, not a code bug.
- Recommended: Quantified scalar law: for canonical m,t, sub256s(add256s(m,t),t)==m.; Fixture demonstrating anyone tweak recomputation from identity pub + invoice (public information only).
- Beads: bsv-j64p, bsv-j64p.42

## BRC-0042-R016 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 42 BSV Key Derivation Scheme (BKDS)
- Requirement: Master and derived private keys MUST remain inside a protected wallet or signer; they MUST NOT be exported to consumers or published in transactions, Scripts or messages.
- Rationale: Typed BRC-100 and wallet custody paths return no private scalar and companion export throws, satisfying the requirement at the application boundary; however raw C/JS/Bridge derivation APIs return child private bytes to their caller and rely entirely on signer-isolation documentation/enforcement, so end-to-end non-export is a host contract, not a Bend guarantee.
- Counterexample (hypothetical): Hypothetical distinguishing case: a host that imports @bendbsv/core/consumer or libbendbsv directly in application code and calls brc42DerivePrivate/ecdsaSign with a master scalar exports child private material to that application context, violating the separation the text requires. Static inspection confirms the API exists and returns scalars; whether a given deployment exposes it to applications is a host fact not established here, so this is not claimed as a proven application leak.
- Recommended: Retain/execute application-boundary tests (wallet test_brc100_outputs.mjs private-method refusal, native operator smoke) at HEAD revisions.; Consider labelling/splitting raw private APIs as signer-only in package exports and docs.; Add a noninterference-style review of all consumer exports returning secrets (HD mnemonic paths are separate BRCs).
- Beads: bsv-j64p, bsv-j64p.42

## BRC-0042-R017 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 42 BSV Key Derivation Scheme (BKDS)
- Requirement: The master identity private key MUST NOT directly sign payments, Bitcoin transactions or application messages; signing must use an authorized protocol-derived child key through a signer/consumer interface (such as BRC-100) that returns no private scalar.
- Rationale: All inspected typed/wallet signing paths derive a child and reject identity equality before signing (interface100, BRC-77 messages, JS/native wallet payment signers), but the guard is equality-only plus deployment isolation of raw primitives; Bend primitive derivation itself can return master-equal child for zero tweak, so the MUST NOT is enforced at signer layers, not universally in the library.
- Counterexample (hypothetical): Hypothetical distinguishing case (two parts): (1) tweak==0 mod n makes child==master; typed guards reject, but raw bridge op_brc42 mode 0 / JS brc42DerivePrivate returns the master scalar itself and raw ecdsaSign would sign with it - realizing tweak==0 needs an infeasible HMAC preimage, so unconfirmed. (2) A host calling raw consumer ecdsaSign(digest, master) directly bypasses every guard - statically possible API use, deployment-dependent, not a confirmed shipped-wallet path.
- Recommended: Execute interface100 identity-guard synthetic tests and wallet application-boundary tests at HEAD.; Add tweak-zero rejection at derivation primitive or prove signing-layer guards cover every production signer (grep audit for ecdsa_sign call sites).
- Beads: bsv-j64p, bsv-j64p.42

## BRC-0042-R018 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 42 BSV Key Derivation Scheme (BKDS)
- Requirement: Public-counterparty (anyone) protocols MUST disclose the root-compromise consequence, identify the signing child key, and require signer separation before locking funds; transaction/witness construction never justifies exposing a private key, and signer separation cannot make a leaked child harmless.
- Rationale: In-repo hosts (consumer README, wallet extension receive UI, wallet README signer boundary) disclose and identify the child, but the obligation binds every public-counterparty protocol host and cannot be discharged by Bend code alone; native wallet UI disclosure was not separately inspected beyond README/code paths noted.
- Counterexample (hypothetical): Hypothetical: a third-party protocol using BendBSV library anyone derivation without UI disclosure would violate this MUST while the library itself still functions. No such shipped protocol was inspected; BendBSV adapters README and wallet extension both disclose, so no static contradiction in-repo was confirmed.
- Recommended: UI test asserting receive-risk text and keyID are shown before address use in JS wallet; equivalent native check.; Protocol-author guidance in consumer docs already present - keep linked from capability 10/11 notes.
- Beads: bsv-j64p, bsv-j64p.42

## BRC-0043-R002 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 43 Security Levels, Protocol IDs, Key IDs and Counterparties
- Requirement: At security level 0, no permission is required and the key derivation operation is always allowed to succeed without user input.
- Rationale: Level-0 permission-free authorization is implemented in the pure policy decision and tokeless scope matching, but end-to-end 'always allowed without user input' also depends on host authentication, prompt suppression and reserved-name handling outside the pure decision function.
- Counterexample (hypothetical): Hypothetical distinguishing case: a host that prompts anyway at level 0 would violate the letter but not endanger keys; no such Bend path was found. Conversely a level-0 request for a reserved admin name is denied earlier by name validation, which is correct per BRC-44.
- Recommended: Retain interface100 engine fixtures covering level-0 open scope with origin mismatch controls.; Document that level 0 waives protocol grants only, not origin authentication.
- Beads: bsv-j64p, bsv-j64p.43

## BRC-0043-R003 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 43 Security Levels, Protocol IDs, Key IDs and Counterparties
- Requirement: At security level 1, the user must grant the application permission to use the protocol; once granted, the application can use the protocol for any counterparty and any key ID without additional grants.
- Rationale: Peer-independent level-1 token matching is implemented and quantified, and the pure decision prompts (PermitPromptRequired) when no grant/event matches; the actual user prompt, grant store and origin authentication are host duties, so the requirement is only partially discharged in Bend.
- Counterexample (hypothetical): Hypothetical: a host that auto-grants level-1 on first sight without prompting would defeat the level semantics; Bend returns PermitPromptRequired in that state, so the failure would be host-side and was not observed in inspected wallet code.
- Recommended: Retain engine fixtures: level-1 first-use prompt, granted reuse across counterparties, revoked-grant denial.; Audit JS/native wallet prompt handling for PermitPromptRequired (not done exhaustively here).
- Beads: bsv-j64p, bsv-j64p.43

## BRC-0043-R004 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 43 Security Levels, Protocol IDs, Key IDs and Counterparties
- Requirement: At security level 2, the client requires a new permission grant for every new counterparty, and grants under level-2 protocols are counterparty-specific.
- Rationale: Counterparty-specific level-2 matching is implemented and quantified at the token layer; whether a new grant is demanded in practice depends on the host prompt/store, which Bend only signals via PermitPromptRequired.
- Counterexample (hypothetical): Hypothetical distinguishing case: the same peer presented once as compressed SEC and once as uncompressed SEC bytes would fail equality and re-prompt (fail-closed direction); the dangerous direction, one grant matching two distinct peers, was not found by inspection.
- Recommended: Retain engine fixtures for level-2 same-peer reuse vs new-peer prompt, including self/anyone/explicit distinctions.; Check JS/native wallet peer canonicalization before matching (spot-checked only).
- Beads: bsv-j64p, bsv-j64p.43

## BRC-0043-R005 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 43 Security Levels, Protocol IDs, Key IDs and Counterparties
- Requirement: The client prompts the user transparently to the application about permission requests, grants are per-application, and the client has a reliable manner of identifying applications.
- Rationale: Bend formalizes the acceptance rules (per-application token binding, prompt-required signaling, no execution on refusal) and leaves prompt presentation and reliable application identification to the host, exactly the split the pinned text describes; the host half cannot be verified from Bend sources alone.
- Counterexample (hypothetical): Hypothetical adversarial-host case: a host that supplies PermitAuthorized{reason} directly (execute_engine.authorized accepts a pre-authorized context) skips prompting entirely. That entrypoint is for trusted Bend callers who already performed the decision; an application cannot reach it without host mediation, which is itself the trusted boundary.
- Recommended: Qualify each embedding wallet's origin authentication and prompt path (JS wallet and native wallet not exhaustively audited here).; Retain engine fixtures showing state unchanged on prompt-required and denied outcomes.
- Beads: bsv-j64p, bsv-j64p.43

## BRC-0043-R006 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 43 Security Levels, Protocol IDs, Key IDs and Counterparties
- Requirement: The client may provide a mechanism for expiration of permission grants, after which the user must re-authorize the application's continued use of keys.
- Rationale: The MAY expiration mechanism exists in the token model (expiry checked against supplied now, plus revocation), but clock trustworthiness and grant lifetime choices are host responsibilities, and never-expiring grants are permitted by the model.
- Counterexample (hypothetical): Hypothetical: a host passing a frozen now=0 makes every expiry-0 and future-expiry grant live forever; Bend cannot detect stale time input.
- Recommended: Exercise expiry boundaries in engine fixtures (now == expiry, now > expiry) and retain results.; Document host clock requirements in wallet consumer docs.
- Beads: bsv-j64p, bsv-j64p.43

## BRC-0043-R021 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 43 Security Levels, Protocol IDs, Key IDs and Counterparties
- Requirement: Some protocol IDs are used internally by clients and are never allowed within applications, as specified by other standards such as BRC-44.
- Rationale: Name-level internal reservations are enforced for structured application paths, and the operation-level reservation is enforced in the wallet engine (BRC-44 record); completeness depends on embeddings not exposing raw derivation primitives to applications, which Bend cannot enforce.
- Counterexample (hypothetical): Hypothetical: an embedding that feeds application invoices straight into consumer brc42DerivePrivate would bypass name-level internal reservations; inspected wallet embeddings use it only with fixed/internal invoices, so no production application path was confirmed.
- Recommended: See BRC-44 recommended verification; keep admin fixture and quantified alias laws.
- Beads: bsv-j64p, bsv-j64p.43

## BRC-0043-R022 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 43 Security Levels, Protocol IDs, Key IDs and Counterparties
- Requirement: The worked examples combine the rules end-to-end: level-0 self-derivation encryption (0-hello world-1), level-1 anyone-derivation signing (1-document signing-1), and level-2 explicit-counterparty signing (2-private document signing-1337) with normalized invoice numbers and counterparty-appropriate sender/recipient keys.
- Rationale: All derivation shapes in the examples exist as structured paths with fixtures and engine implementations, but the full example transcripts (prompt acceptance, BRC-2 encryption shared-secret step, BRC-3 signing/verifier reconstruction) span host and sibling-BRC surfaces not executed or fully traced in this audit.
- Counterexample (hypothetical): Hypothetical: a host implementing GetPublicKey/VerifySignature with forSelf inverted would break example 3 verification symmetry; inspected exec_verify_signature passes forSelf through to derive_public_key_with_target and no inversion was found.
- Recommended: Execute brc43-derive agree lanes plus interface100 BRC-2/BRC-3 example-shaped fixtures and retain results.; Document engine counterparty defaults for embedders.
- Beads: bsv-j64p, bsv-j64p.43

## BRC-0044-R009 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 44 Admin-reserved and Prohibited Key Derivation Protocols
- Requirement: BRC-29 payment derivation is unchanged, and wallet-internal transaction signing and receipt remain available through authorized BRC-100 flows.
- Rationale: Wallet-internal BRC-29 receipt (public) and transaction signing (private, Bend-gated lanes in both wallets) remain available exactly as carved out, with script-binding instead of application protocolID control; evidence is source inspection of three lanes without executed wallet flows.
- Counterexample (hypothetical): Hypothetical abuse: an application able to register a crafted derivation record pointing at 3241645161d8 could steer the internal signer; inspected flows bind signing to the source locking script and only registered remittance records reach spend_key/resolveSigningKey payment lane, so no unbound signing path was confirmed.
- Recommended: Retain JS/native wallet BRC-29 receive-and-spend integration tests naming revisions.; Audit derivation-record registration paths for application controllability.
- Beads: bsv-j64p, bsv-j64p.44

## BRC-0044-R010 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 44 Admin-reserved and Prohibited Key Derivation Protocols
- Requirement: Applications requiring non-payment data signatures must use a separate protocol domain instead of the BRC-29 payment namespace.
- Rationale: The wallet boundary enforces domain separation by denying payment-namespace signing while allowing signing under ordinary domains; the application-side choice of domain is necessarily a host/application contract.
- Counterexample (hypothetical): Hypothetical: an application holding raw key material could sign under 3241645161d8-derived keys outside any wallet; that is outside wallet enforcement scope and not a Bend defect.
- Recommended: Document separate-domain guidance in consumer wallet docs; retain denial fixtures.
- Beads: bsv-j64p, bsv-j64p.44

## BRC-0044-R011 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 44 Admin-reserved and Prohibited Key Derivation Protocols
- Requirement: A policy or basket rename does not change existing on-chain keys (payment derivation depends on invoice/sender data, not on wallet policy or basket labels).
- Rationale: Derivation inputs inspected contain no basket/policy component, so renames cannot affect keys in Bend paths; the on-chain half of the claim is a determinism consequence assessed under BRC-42 and host record-keeping, hence partial here.
- Counterexample (hypothetical): Hypothetical: a host that re-derives payment keys from a renamed basket label would change addresses; no inspected derivation path takes basket/policy input, so this would be host-side misuse.
- Recommended: Retain wallet rename/recovery tests showing unchanged BRC-29 addresses (host-level, not audited here).
- Beads: bsv-j64p, bsv-j64p.44

## BRC-0058-R001 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 58 Merkle Path Data Model
- Requirement: A Merkle Path indicates the txid of the transaction in question, with the txid assumed to be the key/filename of the object rather than contained inside the object, together with an index number indicating the transaction's position within a block.
- Rationale: Format model matches the spec (txid external, index inside), but the module is not in the public library/CLI/consumer graphs — reachable only by direct Bend import and the compiled legacy-merkle conformance runner. Key binding is entirely host-side.
- Counterexample (hypothetical): Hypothetical: host binds the wrong txid key to a valid {index,path} record. compute_legacy_merkle_root folds the wrong txid and (except for a collision) mismatches any real header root, so acceptance does not follow — but nothing in LegacyPath itself detects the wrong key.
- Recommended: Add a wrong-txid-key negative at the verify_brc58_path_against_header level in the legacy conformance runner.; Document the external-key contract on LegacyPath (already in module header) at any future public surface.
- Beads: bsv-j64p, bsv-j64p.55

## BRC-0058-R002 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 58 Merkle Path Data Model
- Requirement: The Merkle Path JSON object is {"index": <JSON number, technically with no maximum size>, "path": [<hex string of 32 bytes>, ...]} keyed by the 32-byte txid hex filename/key.
- Rationale: The object shape and leaf width are modelled and emission is byte-pinned to the published example, but ingestion is absent and the index range is narrower than the spec's unbounded JSON number. Format-model satisfied for realistic block indices; full JSON interop is host-contract.
- Counterexample (hypothetical): Hypothetical: a spec-conforming JSON object with index >= 2^32 (allowed by 'no MAX size') cannot be emitted by legacy_path_to_json; no evidence Bend silently truncates — it returns Unsupported.
- Recommended: Keep lm-legacy-to-json-ok / lm-legacy-path-bad-hash in the compiled gate.; Host-adapter JSON parse fixtures (bad hex length, oversized index) if a public surface is added.
- Beads: bsv-j64p, bsv-j64p.55

## BRC-0058-R003 — PARTIALLY_SATISFIED / IMPLEMENTED
- BRC: 58 Merkle Path Data Model
- Requirement: To compute the root: convert hex strings (txid and leaves) to reversed bytes, then for each path leaf in order, if the current last bit of index is 1 hash sha256d(leaf || working) else sha256d(working || leaf), right-shifting index after each step.
- Rationale: The core LSB fold matches §Use exactly on wire-order inputs. It is PARTIALLY rather than SATISFIED because (a) no law or compiled positive/negative fixture pins compute_legacy_merkle_root itself, and (b) the undocumented Nil-sibling duplicate extension widens the accepted domain beyond the BRC-58 JSON model.
- Counterexample (hypothetical): Hypothetical extension risk: a Nil path element folds as a self-duplicate (current||current) although BRC-58 defines no duplicate marker; a caller hand-building raw lists could get a root for a path the JSON format cannot express. Reachable only by bypassing legacy_path validation.
- Recommended: Add a compiled fold fixture (known txid/index/path -> published-computed root, plus odd/even first-step cases) and a closed law.; Decide and document whether Nil-sibling duplication is intended legacy behaviour or remove it from the BRC-58 fold.
- Beads: bsv-j64p, bsv-j64p.55

## BRC-0058-R004 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 58 Merkle Path Data Model
- Requirement: After all leaves are accumulated, reversing the final hash back to hex gives the Merkle root, and this root can be used to look up a block header.
- Rationale: Root computation and single-header comparison are implemented and separated from trust, but §Use steps 4-5 describe lookup against a header store — Bend performs no lookup and establishes no trust in the supplied header. Proof-verification obligation is therefore only partially discharged in-module.
- Counterexample (hypothetical): Hypothetical: adversary supplies a fabricated 80-byte header whose merkle_root field equals the computed root; with check_pow=false verify_brc58_path_against_header accepts and returns its header id. This is a caller-policy gap, not a fold error.
- Recommended: Add a wrong-root and fabricated-header (PoW on/off) fixture pair for verify_brc58_path_against_header.; Steer production callers to legacy_to_bump + Spv.spv_verify_pow for inclusion claims.
- Beads: bsv-j64p, bsv-j64p.55

## BRC-0058-R005 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 58 Merkle Path Data Model
- Requirement: If the looked-up block header is part of the longest chain of work, the transaction has a Merkle Proof of inclusion in that block.
- Rationale: The acceptance rule (root bound to a header at the exact height under trusted anchoring with PoW) is formalizable and exists via the BUMP/SPV route, but BRC-58's own step 6 is not discharged inside legacy_merkle and no production surface wires the conversion+SPV composition for BRC-58 inputs.
- Counterexample (hypothetical): Hypothetical: a valid path to a header on a weak side fork passes legacy_merkle single-header verification while failing §Use step 6; only the downstream anchored SPV path (with host-authenticated anchor) distinguishes the cases.
- Recommended: Add an end-to-end fixture: BRC-58 record + txid + height -> legacy_to_bump -> spv_verify_pow acceptance and wrong-height rejection.; Label verify_brc58_path_against_header as single-header root check in any future public API.
- Beads: bsv-j64p, bsv-j64p.55

## BRC-0058-R006 — JUSTIFIED_DEFERRAL / UNIMPLEMENTED
- BRC: 58 Merkle Path Data Model
- Requirement: A Merkle Proof JSON presentation envelope combines txid, index, path, and block {header {version, prevBlockHash, merkleRoot, creationTimestamp, difficultyTarget, nonce}, hash, work, height} for evidence presentation (e.g. court dispute resolution), while day-to-day storage keeps only the Merkle Path with block header information separately.
- Rationale: NON_FORMAL deferral: the envelope is introduced as a likely court-presentation form using explicitly fake example data (which this audit found does not fold to its stated root), and the text itself says day-to-day use needs only the path object with headers kept separately. Deferring envelope modelling to host presentation tooling is justified; no MUST in the section is left unassessed in Bend.
- Counterexample (hypothetical): Spec defect found by independent oracle this audit: folding the example txid/index/path per section Use yields root display 3637b52f...618753, not the example's stated merkleRoot d66e56fb...595949b1 (the embedded header's own hash does match its stated hash). The example is labelled 'fake data' in the text; Bend correctly does not pin it as a verification vector.
- Recommended: Flag the example inconsistency upstream or in local errata notes; do not add it as a positive fixture.; If an envelope is ever modelled, first validate header hash/work via Spv and fold-compare the root.
- Beads: bsv-j64p, bsv-j64p.55

## BRC-0058-R007 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 58 Merkle Path Data Model
- Requirement: Label and ordering conventions versus the TSC format: txOrId is dropped in favour of txid (in the proof envelope), nodes are renamed path, and JSON item order is not strict (index-then-path reads naturally but order carries no semantics).
- Rationale: Naming (path, external txid) is faithfully modelled and emission order matches the preferred reading. Full satisfaction would require a JSON ingestion path honouring non-strict order, which is host-contract territory for this legacy format.
- Counterexample (not_applicable): No Bend counterexample: emission order is deterministic and semantics ride on the typed record, not text order; a permuted-key input can only be mishandled by a host parser, which Bend does not provide.
- Recommended: Host-adapter fixture with reversed key order if/when a JSON surface is exposed.
- Beads: bsv-j64p, bsv-j64p.55

## BRC-0062-R001 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 62 Background Evaluation Extended Format (BEEF) Transactions
- Requirement: BEEF is a binary format for sending transactions between peers for SPV, optimized for minimal bandwidth while maintaining data required to independently validate the transaction in full.
- Rationale: The bandwidth-oriented binary container and shared-BUMP indexing are implemented, but 'independently validate in full' is only achievable with the host header obligation discharged, which Bend correctly treats as an explicit input.
- Counterexample (hypothetical): A syntactically valid BEEF with no faithful header source cannot be independently validated in full; implementation fails closed (UntrustedAnchor) rather than verifying, so gap is host-dependence not false acceptance.
- Recommended: Document the header-source precondition wherever BEEF verification is exposed; keep no-anchor fixture as a control.
- Beads: bsv-j64p, bsv-j64p.58

## BRC-0062-R002 — JUSTIFIED_DEFERRAL / HOST_CONTRACT
- BRC: 62 Background Evaluation Extended Format (BEEF) Transactions
- Requirement: Assumption: every user has an independent source of block headers indexed by Merkle root.
- Rationale: The spec states this as an assumption, not a Bend obligation; deferring header acquisition/authentication to the host contract is justified provided verification fails closed without a trusted anchor, which it does.
- Counterexample (hypothetical): A host supplying headers from an attacker-controlled fork would make Bend verify proofs against the wrong chain; this is the adversarial-host residual Bend explicitly cannot eliminate (anchor is caller-trusted).
- Recommended: Host-contract tests with wrong-anchor, stale-anchor-id and reorged-root header sets.
- Beads: bsv-j64p, bsv-j64p.58

## BRC-0062-R005 — JUSTIFIED_DEFERRAL / NOT_APPLICABLE
- BRC: 62 Background Evaluation Extended Format (BEEF) Transactions
- Requirement: Anti-fraud is economic/legal: faking costs a real UTXO and signed evidence, while no-double-spend control is economics and law, not the format (risk discussion).
- Rationale: This is an explicit non-formal risk allocation in the spec itself: BEEF provides evidence and skin-in-the-game, while double-spend prevention is declared economic/legal, so deferring any stronger guarantee is justified and accurately scoped.
- Counterexample (not_applicable): The same UTXO spent in a different, never-presented transaction is undetectable from one BEEF package; spec assigns this to economics/law, so it is a stated limitation, not a code violation.
- Recommended: State the no-network-double-spend-detection limit at every BEEF acceptance API.
- Beads: bsv-j64p, bsv-j64p.58

## BRC-0062-R006 — JUSTIFIED_DEFERRAL / NOT_APPLICABLE
- BRC: 62 Background Evaluation Extended Format (BEEF) Transactions
- Requirement: Licensed under the Open BSV license (copyright notice).
- Rationale: The copyright/licence block is substantive non-formal legal text with no deterministic protocol clause; deferring it while assessing all embedded format/validation clauses separately is justified.
- Counterexample (not_applicable): No executable counterexample exists for a licence notice.
- Recommended: None for protocol conformance; legal review remains separate.
- Beads: bsv-j64p, bsv-j64p.58

## BRC-0062-R007 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 62 Background Evaluation Extended Format (BEEF) Transactions
- Requirement: Ordering supports streaming validation: validation can begin on the first bytes, roots are looked up as soon as paths arrive, invalid roots stop validation, then oldest ancestor and its children are validated in order.
- Rationale: Sequential oldest-first validation with first-failure stop and early header-height discovery preserve the security semantics of streaming, but the literal streaming-processing property is not implemented because full-buffer parsing precedes validation.
- Counterexample (hypothetical): A package whose first BUMP root is invalid but whose tail is truncated still rejects (parse Truncated before graph fold); outcome is safe but not the literal stream-and-stop timing, hence hypothetical timing gap only.
- Recommended: If true streaming is required, add a cursor-incremental verifier with prefix-acceptance tests; otherwise document parse-then-validate.
- Beads: bsv-j64p, bsv-j64p.58

## BRC-0062-R009 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 62 Background Evaluation Extended Format (BEEF) Transactions
- Requirement: Wire sequence: 4-byte version, VarInt nBUMPs, BUMP data (BRC-74), VarInt nTransactions, then per transaction raw BRC-12 bytes, a 01/00 has-BUMP byte and a VarInt BUMP index when present.
- Rationale: Field order, presence semantics and canonical VarInts match the table on the checked parser/serializer; partial credit because index range-checking and serializer input guards live outside the syntax entry point and the CLI graph lane lacks V1 dispatch (R010).
- Counterexample (hypothetical): A parsed-but-unchecked BeefV1 with BumpAt{1} and zero BUMPs returns Done from deserialize_checked alone (check_bump_indices is a separate pass; fixture brc62_bad_bump_index proves the check rejects it). Reachable verification paths reject it, so this is an API-layering gap, recorded hypothetical rather than VIOLATED.
- Recommended: Fold check_bump_indices into a single checked entry point or rename the syntax-only entry; add serializer range guards with fixtures.
- Beads: bsv-j64p, bsv-j64p.58

## BRC-0062-R010 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 62 Background Evaluation Extended Format (BEEF) Transactions
- Requirement: Ordering: the stream must end with the transaction being evaluated, its inputs above it and their inputs above that (topological order; Khan's algorithm recommended for senders with unclear order).
- Rationale: Sender-side topological production (merge) and receiver-side prefix enforcement together realize the ordering rule; gaps are the CLI graph lane's missing V1 dispatch and bare BEEF's purely positional subject identification.
- Counterexample (hypothetical): Child-before-parent stream is rejected MissingDependency by the prefix rule (forward-reference fixture), and an appended unrelated record changes the positional bare-BEEF subject; Atomic binding or returned-txid comparison is the mitigation, hence PARTIAL not VIOLATED.
- Recommended: Add V1 projection to CLI beef-graph lane; prefer Atomic BEEF where subject identity matters.
- Beads: bsv-j64p, bsv-j64p.58

## BRC-0062-R015 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 62 Background Evaluation Extended Format (BEEF) Transactions
- Requirement: Validation steps 2.3.4/3: collected roots go to the local header service/Pulse; if any root is not part of a header in the longest chain, the whole validation fails.
- Rationale: Whole-package failure on any unanchored/forged root and strict anchor/height/linkage/PoW binding implement the rejection rule; the longest-chain predicate itself is necessarily host-supplied and only partially constrained (canonical view uniqueness) in Bend.
- Counterexample (hypothetical): Two competing anchored snapshots with different roots at one height could each verify locally; Bend cannot choose between them, which is precisely the host longest-chain obligation - hypothetical residual, not a static contradiction.
- Recommended: Consumer/wallet integration tests with reorged-header sets at each surface; document anchor-vetting as a host MUST.
- Beads: bsv-j64p, bsv-j64p.58

## BRC-0062-R016 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 62 Background Evaluation Extended Format (BEEF) Transactions
- Requirement: Validation steps 2.4/4: without a Merkle path, run local validation stopping at soonest failure - txid exists in memory marked valid, all scripts TRUE, sum in > sum out + fee - mark valid, and await the final transaction being marked valid.
- Rationale: Local validation order (exists-and-valid parent, scripts, in>out+fee with fee>=caller floor, stop-at-first-failure, final-record await) matches the process for unmined records; mined records follow the spec's separate marking branch, so read literally over all transactions the clause is only partially realized.
- Counterexample (hypothetical): A NoBump child whose parent record failed anchoring cannot become valid because the fold aborts at the parent; a BUMP-marked parent with locally-invalid script is the scoped exception already noted, hence PARTIAL.
- Recommended: Keep script-invalid, fee-underflow and missing-parent fixtures; document the two marking branches at api level.
- Beads: bsv-j64p, bsv-j64p.58

## BRC-0062-R017 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 62 Background Evaluation Extended Format (BEEF) Transactions
- Requirement: Exact-stream format: a well-formed BEEF consumes exactly its declared BUMPs and transactions; truncated records/counts and trailing extra bytes are malformed and must not be accepted.
- Rationale: Truncated and trailing-byte rejection is complete and fail-closed at the checked parser on Bend/library/consumer paths; partial only because the CLI graph lane rejects all V1 (R010) and bump-index range sits outside the syntax entry (R009).
- Counterexample (not_applicable): Appending one zero byte to the spec example rejects Trailing (brc62_trailing fixture); claiming more transactions than bytes rejects Truncated; claiming fewer leaves Trailing. No static contradiction found.
- Recommended: Add V1 graph-lane dispatch; fold index-range check into the checked entry point.
- Beads: bsv-j64p, bsv-j64p.58

## BRC-0062-R018 — JUSTIFIED_DEFERRAL / UNKNOWN
- BRC: 62 Background Evaluation Extended Format (BEEF) Transactions
- Requirement: Implementation intent: the format will be built into BUX first, thereafter common libraries such as bsv and go-bt for easy incorporation.
- Rationale: The closing paragraph is a non-formal rollout intention naming external projects; deferring ecosystem-adoption claims is justified, while this repo's own Bend/consumer implementation is assessed under R001-R017.
- Counterexample (unknown): Non-adoption by the named external libraries would not violate any format clause; recorded as unknown external intent, not a failure.
- Recommended: Separate interop matrix (ts-stack vectors) from normative conformance claims.
- Beads: bsv-j64p, bsv-j64p.58

## BRC-0067-R001 — JUSTIFIED_DEFERRAL / NOT_APPLICABLE
- BRC: 67 Simplified Payment Verification
- Requirement: Simplified Payment Verification is defined without external reference so any client can ascertain validity of data from peers and identify tampered data (abstract/motivation).
- Rationale: Abstract and motivation are explanatory non-formal text with no independently assessable MUST; deferring them is justified and the deterministic steps are assessed separately below.
- Counterexample (not_applicable): Purpose prose has no executable predicate; tamper-identification is assessed via Steps 1-4, not here.
- Recommended: Assess Steps 1-4 and the section-level elaborations as the operative requirements.
- Beads: bsv-j64p, bsv-j64p.63

## BRC-0067-R002 — JUSTIFIED_DEFERRAL / NOT_APPLICABLE
- BRC: 67 Simplified Payment Verification
- Requirement: Implementation-specific checks such as encoding errors or malformed transactions are essential but are not covered by BRC-67's definitive list.
- Rationale: The clause is a substantive scope exclusion: BRC-67 neither requires nor forbids malformed-input checks, so no BRC-67 obligation attaches to Bend's stricter parsers.
- Counterexample (not_applicable): A transaction rejected only for malformed encoding does not violate BRC-67 because this clause scopes such checks out.
- Recommended: Keep malformed-input evidence labelled local policy / BRC-12/BRC-62, never as BRC-67 proof.
- Beads: bsv-j64p, bsv-j64p.63

## BRC-0067-R003 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 67 Simplified Payment Verification
- Requirement: Step 1: script evaluation of each unlocking script on receipt of a transaction from a counterparty results in TRUE.
- Rationale: Unmined subject and ancestors are script-replayed input-by-input with sig context; coverage stops at mined records and strict receipt rejects mined subjects instead of replaying them, so Step 1 is not literally met for every input of an already-mined subject.
- Counterexample (hypothetical): Distinguishing case: a mined ancestor whose own unlocking script would fail local replay is accepted as a funding source by inclusion alone (its outputs fund the child whose spend is replayed); plausible but not proven harmful because mined inclusion is the BRC-62 marking rule.
- Recommended: Full-width fixture with a mined ancestor carrying a deliberately invalid unlocking script, expecting inclusion-only acceptance to be documented as the scoped semantics.; Keep strict-receipt mined-subject rejection fail-closed in CLI/consumer mappings.
- Beads: bsv-j64p, bsv-j64p.63

## BRC-0067-R005 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 67 Simplified Payment Verification
- Requirement: Step 3: each input must be associated with a Merkle path to a block.
- Rationale: For an unmined subject every input chain terminates at a BUMP-anchored mined ancestor checked against trusted headers at the exact height; the mined-subject path is scoped out of strict receipt, hence PARTIAL rather than SATISFIED for Step 3 read literally over all receipts.
- Counterexample (hypothetical): Distinguishing cases present as fixtures: correct root at wrong height rejects UnknownHeight/RootMismatch (spv-payment-wrong-height-*), wrong anchor rejects AnchorMismatch, no anchor rejects UntrustedAnchor; not executed in this audit.
- Recommended: Retain wrong-height/other-block-root, wrong-anchor and no-anchor fixtures as negative controls on all surfaces.
- Beads: bsv-j64p, bsv-j64p.63

## BRC-0067-R006 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 67 Simplified Payment Verification
- Requirement: Step 4: nLocktime and nSequence of each input are set to the expected values on receipt.
- Rationale: Subject terms are enforced exactly (including ordered sequence count and later-input mismatches in fixtures), but 'each input' is read as subject inputs in the receipt profile; ancestors receive only consensus finality checks.
- Counterexample (hypothetical): An ancestor with non-default locktime/sequence that is final at the supplied context is accepted without the subject's payment terms; this is the documented subject-scope gap, not a demonstrated false payment.
- Recommended: Document subject-only terms scope at every receipt API; add fixture pinning ancestor non-default-but-final acceptance if that scope is intended.
- Beads: bsv-j64p, bsv-j64p.63

## BRC-0067-R007 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 67 Simplified Payment Verification
- Requirement: Script evaluation concatenates each unlocking script with the previous locking script, runs the interpreter, and requires a truthy value left on the stack; otherwise the UTXO has not been unlocked.
- Rationale: The mechanism matches the clause for every replayed (unmined) input including truthy-terminal enforcement; mined records bypass replay by the BRC-62 inclusion rule, so the literal 'each unlocking script' reading is only partially met.
- Counterexample (hypothetical): Valid signature for the wrong input index or substituted locking script fails because SigContext binds index, amount and locking script; fixtures spv-signed-output-mismatch/spv-parent-locking-mismatch cover variants (unexecuted here).
- Recommended: Differential Script fixtures across policy flags; keep budget-exceeded as a distinct non-success outcome.
- Beads: bsv-j64p, bsv-j64p.63

## BRC-0067-R008 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 67 Simplified Payment Verification
- Requirement: Fees are derived from previous-transaction amounts, compared with transaction size to give a sats/byte rate against the well-known acceptable rate; at publishing the check could simply be sumInputAmounts > sumOutputAmounts.
- Rationale: The simplified check stated in the text (strict >) is implemented and strengthened by an absolute caller floor, but the sats/byte rate comparison is not computed in Bend; it is delegated to host policy, matching the library's declared fee-rate host obligation.
- Counterexample (hypothetical): With minimum_tx_fee=0 a very large transaction paying a 1-sat subject fee passes positivity and the absolute floor; no size term exists to reject it, contradicting the rate sentence read strictly (the '> simply' sentence makes this ambiguous, hence hypothetical not VIOLATED).
- Recommended: Add a size-aware rate helper or host-contract fixture: large tx with 1-sat fee must be labelled FeeBelowPolicy when the host rate requires more.; Document that minimum_tx_fee is absolute, not per-byte, in consumer APIs.
- Beads: bsv-j64p, bsv-j64p.63

## BRC-0067-R011 — INDETERMINATE / PARTIAL
- BRC: 67 Simplified Payment Verification
- Requirement: In a long offline chain each new transaction appends to the SPV data so all prior ancestry propagates to counterparties until broadcast; large payloads are expected only with many offline transactions.
- Rationale: The sentence is a descriptive expectation about offline usage, not a checkable MUST; Bend's merge/ancestry machinery supports it, but no evidence inspected shows end-to-end offline propagation, so the outcome is indeterminate rather than satisfied.
- Counterexample (hypothetical): An offline chain whose intermediate transaction is dropped by a host would reject MissingParentOutput; whether hosts retain ancestry is untested host behaviour, hence hypothetical.
- Recommended: Host-level offline-chain test: build N-deep unmined chain via merge, verify receipt at the end, drop one ancestor and expect rejection.
- Beads: bsv-j64p, bsv-j64p.63

## BRC-0067-R013 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 67 Simplified Payment Verification
- Requirement: Receipt acceptance must bind to the intended subject transaction and (for payment acceptance) its outputs/amounts, and must distinguish mined from unmined subjects without treating inclusion alone as spend verification.
- Rationale: Atomic subject binding, distinct-output payment matching and the mined/unmined return-type separation are implemented and fixture-pinned; residual gaps are bare-BEEF positional subject identification and the receipt/payment API split that a careless caller can misuse.
- Counterexample (hypothetical): Validly-signed subject paying the wrong recipient or 1 sat short passes the receipt-only profile (no expected outputs exist there) but rejects PaymentScriptMismatch/PaymentAmountShort in the payment profile (fixtures lines 53-54); correct root at wrong height rejects in both. Receipt-only acceptance of wrong-recipient payment is a static code fact, but not a BRC-67 violation because the text omits output matching - hence hypothetical/PARTIAL, not VIOLATED.
- Recommended: Rename/warn at receipt-only APIs that outputs are unchecked; add expected-txid parameter to bare-BEEF payment verification.; Retain wrong-recipient, short-amount, wrong-height-other-block and mined-subject fixtures on CLI+C+JS.
- Beads: bsv-j64p, bsv-j64p.63

## BRC-0071-R003 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 71 Merkle Path Binary Format
- Requirement: Reference parsing presentation: read the index and leaf count as VarInts, then read each 32-byte leaf reversing its bytes to display hex, assembling a {index, path} object.
- Rationale: The byte-level parse matches the sketch; the display-reversal presentation step is deliberately not part of the wire model and has no BRC-71-shaped Bend emitter, so the end-to-end sketched flow is only partially realised in Bend.
- Counterexample (hypothetical): Hypothetical interop trap: a host that stores display-order leaves into BinaryPath (following the JS sketch literally) would fold to a wrong root downstream; Bend's wire-order contract prevents this only for callers who read the module boundary.
- Recommended: Add a display-emission fixture for BinaryPath matching the sketch's object for the published example.
- Beads: bsv-j64p, bsv-j64p.67

## BRC-0071-R004 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 71 Merkle Path Binary Format
- Requirement: The binary single-path format is a minimal storage encoding for one merkle path (e.g. in a key-value database): it carries neither txid nor block height/header, so inclusion against a trusted header requires externally supplied txid, height, and header context.
- Rationale: The absence of txid/height in the format is faithfully preserved (distinct BinaryPath record, cross-format inputs rejected), and conversion/verification entry points exist with proper gates. But the inclusion obligation is discharged only as a host contract plus an unpinned single-header helper, and no production surface reaches the module.
- Counterexample (hypothetical): Hypothetical: valid BRC-71 bytes for txid A verified with txid B supplied fold to a different root and mismatch any honest header; a fabricated header with check_pow=false is the same single-header gap as BRC-58 R004.
- Recommended: Pin verify_brc71_binary_against_header with positive/wrong-root/wrong-txid fixtures.; End-to-end BRC-71 bytes -> binary_to_bump -> anchored SPV fixture.
- Beads: bsv-j64p, bsv-j64p.67

## BRC-0073-R001 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 73 Group Permissions for App Access
- Requirement: BRC-73 defines only the grouped-permission declaration shape; the runtime lifecycle (manifest fetching, prompt routing, persistence, renewal, revocation, PACT interaction) is authoritatively specified by BRC-116, so BRC-73 conformance is necessarily scoped to that declaration shape plus Bend-enforced acceptance rules over supplied state.
- Rationale: Bend implements exactly the scoped half BRC-73 defines (typed declaration scopes and decisions over supplied state) and explicitly declines the BRC-116 lifecycle; the split is documented in both module headers and in capability-evidence. The gap is real but correctly located at the host boundary.
- Counterexample (hypothetical): Hypothetical: a host that treats a fetched manifest declaration itself as a grant (without a user prompt) would satisfy BRC-73's shape text while violating the BRC-116 lifecycle; Bend records cannot distinguish the two because tokens are supplied, not created in Bend.
- Recommended: Audit BRC-116 separately for the lifecycle half; add a qualified host-composition contract test showing manifest -> prompt -> token creation -> Bend decision.
- Beads: bsv-j64p, bsv-plan-cat-permissions, bsv-j64p.69

## BRC-0073-R002 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 73 Group Permissions for App Access
- Requirement: Applications SHOULD serve a W3C web-app manifest at https://{originator}/manifest.json (http://localhost/.../manifest.json MAY be used for local development).
- Rationale: The SHOULD binds applications, and the wallet fetch timing is permissive (R003); no production surface in either repo fetches or validates a manifest, so the requirement rests entirely on an unimplemented host duty with a typed Unavailable port as its only Bend artefact.
- Counterexample (hypothetical): Hypothetical: a wallet host that fetches the manifest from a host-supplied URL unrelated to the requesting originator could import another app's declarations; Bend has no fetch path and no origin-to-manifest binding check to reject this.
- Recommended: Qualified host adapter contract: fetch URL derived from the authenticated originator, TLS/localhost rules, parse-failure denial; differential fixture against wallet-toolbox behaviour.
- Beads: bsv-j64p, bsv-plan-cat-permissions, bsv-j64p.69

## BRC-0073-R003 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 73 Group Permissions for App Access
- Requirement: Wallets MAY fetch the grouped-permission manifest proactively, or lazily when the first protected operation is attempted.
- Rationale: MAY-strength timing: Bend's prompt-required outcome is the correct lazy hook and interface100 documents 'A prompt is a request to the host', but no in-repo host performs the fetch/prompt/re-decision loop for grouped permissions.
- Counterexample (hypothetical): Hypothetical: a host that answers PermitPromptRequired by querying Bend again with attacker-supplied ApprovalEvents (no real prompt) converts the lazy trigger into an authorization oracle; Bend cannot detect the missing UI step.
- Recommended: End-to-end host test: first protected op -> prompt-required -> manifest fetch -> user approval event -> authorized, with the fetch bound to the requesting originator.
- Beads: bsv-j64p, bsv-plan-cat-permissions, bsv-j64p.69

## BRC-0073-R004 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 73 Group Permissions for App Access
- Requirement: The canonical grouped-permission namespace is metanet.groupPermissions; wallets SHOULD continue to recognize the deprecated babbage.groupPermissions for backwards compatibility, and applications SHOULD migrate to metanet.
- Rationale: Namespace selection is entirely a host JSON duty; Bend's closed typed records (R005) prevent unknown keys from becoming grants downstream, but no in-repo host implements selection, precedence, or the deprecated fallback.
- Counterexample (hypothetical): Hypothetical: a manifest carrying both namespaces with divergent scopes, parsed by a host that merges them, widens the declared permissions beyond either namespace; Bend receives only resulting typed tokens and cannot detect the merge.
- Recommended: Host-adapter fixture: dual-namespace manifest must yield metanet scopes only; babbage-only manifest must still parse; unknown keys must not widen tokens.
- Beads: bsv-j64p, bsv-plan-cat-permissions, bsv-j64p.69

## BRC-0073-R006 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 73 Group Permissions for App Access
- Requirement: Grouped permissions do not cover privileged-key usage; privileged operations remain one-off permission decisions and must never be satisfied by a standing grouped grant.
- Rationale: The one-off outer-decision path genuinely bypasses grouped grants in interface100, satisfying the exclusion for correctly routed requests; but the exclusion is unrepresentable in the Bend decision input, so enforcement depends entirely on host routing discipline.
- Counterexample (hypothetical): Hypothetical: if a host presents a privileged key operation as CryptoOp with a matching standing ProtocolToken, decide_request authorizes it from the grant; no privileged marker exists in the Bend input to refuse it. No in-repo caller does this, so the failure is a host-routing hypothetical, not a reproduced violation.
- Recommended: Add a privileged marker to the request/decision input that forces the one-off path in Bend, with a fixture showing a matching grant cannot authorize a privileged op.
- Beads: bsv-j64p, bsv-plan-cat-permissions, bsv-j64p.69

## BRC-0073-R007 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 73 Group Permissions for App Access
- Requirement: Each protocolPermissions element is an object with protocolID (a BRC-43 [securityLevel, protocolName] tuple), counterparty (required for a specific Level 2 counterparty), and a human-readable description.
- Rationale: The protocolID tuple and typed counterparty are implemented exactly; the description third of the declaration shape is absent from Bend by design and must be carried by the (unimplemented in-repo) host prompt.
- Counterexample (hypothetical): Hypothetical: a manifest entry with a missing or misleading description cannot be detected by any Bend check because no description field reaches the decision boundary; the user-facing comprehension goal of BRC-73 lines 13/194 rests on the host UI alone.
- Recommended: Host fixture: prompt text rendered from manifest descriptions for the spec's example entries before any token is minted.
- Beads: bsv-j64p, bsv-plan-cat-permissions, bsv-j64p.69

## BRC-0073-R009 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 73 Group Permissions for App Access
- Requirement: spendingAuthorization.amount is the authorized monthly spend limit in satoshis; the older duration field is deprecated and is no longer part of grouped-permission behaviour.
- Rationale: Amount semantics (cumulative monthly cap in checked U64, never-expiring DSAP token, deprecated duration absent from all records) are implemented in the wallet lane; the calendar-month boundary and ledger freshness are explicitly host-supplied, and an explicit approval event for an exact SpendOp legitimately bypasses the standing cap via the prompt path.
- Counterexample (hypothetical): Hypothetical (two forms): (a) cap wrap -- prior_spent = 2^64-1 plus requested 1 against a max-U64 grant: Bend checked addition fails closed (retained lane wp-dsap-cumulative-overflow-reject), so no wrap violation was found; (b) stale-state replay -- a host that re-supplies an old/empty ledger after a successful spend re-opens the full allowance, because Bend is stateless over supplied state. Form (b) is unconfirmed against any in-repo caller since none drives apply_wallet_perm in production.
- Recommended: Host contract test chaining apply_wallet_perm responses (run_dsap_sequence shape) with atomic persistence; add period-tagged ledger entries or a documented host slicing contract.
- Beads: bsv-j64p, bsv-plan-cat-permissions, bsv-j64p.69

## BRC-0073-R012 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 73 Group Permissions for App Access
- Requirement: Applications SHOULD provide a clear human-readable description for each grouped permission (and the group itself) so the user understands why each is requested.
- Rationale: The SHOULD is addressed to applications and wallet UI; Bend correctly keeps display text out of authorization records, but no in-repo surface renders grouped prompts, so comprehension depends on an unimplemented host duty.
- Counterexample (hypothetical): Hypothetical: a manifest whose description understates the requested scope ('for analytics' over a spending authorization) cannot be caught by Bend because descriptions are not represented; mitigation is purely presentational host discipline.
- Recommended: UI contract fixture: spec example manifest renders all four descriptions; authorization decisions unchanged when descriptions are mutated.
- Beads: bsv-j64p, bsv-plan-cat-permissions, bsv-j64p.69

## BRC-0073-R013 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 73 Group Permissions for App Access
- Requirement: Wallets SHOULD interpret grouped declarations using the BRC-116 lifecycle and enforcement rules, presenting one coherent grouped prompt (with correct per-category inclusion rules) instead of fragmented one-off requests.
- Rationale: Bend provides the prompt signal and exact per-category grant matching that a grouped prompt needs, but grouping itself (inclusion, bundling, subset approval) is unimplemented in every in-repo surface; the protocols lane's unconditional 'grouped' label is cosmetic and must not be read as conformance.
- Counterexample (static_contradiction): Static: the protocols-lane reason string 'grouped' fires with no manifest, grouping, or enablement condition in the inputs (decide_pact fallthrough), so the label does not establish that a grouped prompt was or should be shown; the wallet lane likewise cannot distinguish grouped from individual prompts. Production impact is limited because the wallet lane is the reachable engine and emits no misleading label.
- Recommended: Host grouped-prompt contract tests per BRC-116 inclusion rules; rename or condition the protocols-lane 'grouped' reason so it cannot be mistaken for a manifest-backed decision.
- Beads: bsv-j64p, bsv-plan-cat-permissions, bsv-j64p.69

## BRC-0073-R016 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 73 Group Permissions for App Access
- Requirement: Approval events must be fresh, single-use user decisions bound to one originator and exact operation, and the per-period spend ledger must be persisted atomically with wallet state (lifecycle duties BRC-73 defers to BRC-116).
- Rationale: Bend enforces everything checkable over supplied records (exact originator+op binding, first-match determinism, ledger transition) and states the freshness/atomicity contract precisely, but single-use and atomic persistence are unenforceable in a pure supplied-state function and are unimplemented by any in-repo host; BRC-73's own text defers these lifecycle duties to BRC-116, hence AMBIGUOUS strength and a conservative partial verdict rather than VIOLATED.
- Counterexample (hypothetical): Hypothetical replay: because find_event is presence-based, first-match-wins, and the nonce is never read or consumed, re-supplying the same ApprovalEvent list on a later call re-authorizes the identical SpendOp without any new user decision; likewise re-supplying a pre-spend ledger re-opens the allowance. No in-repo production caller drives apply_wallet_perm/decide_request with replayed inputs, so this is a host-contract hypothetical, not a reproduced production failure.
- Recommended: Add consumed-nonce state to the transition result (or a quantified host-contract test) proving a replayed event cannot authorize twice; qualify one host adapter's atomic commit.
- Beads: bsv-j64p, bsv-plan-cat-permissions, bsv-j64p.69

## BRC-0073-R017 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 73 Group Permissions for App Access
- Requirement: Unknown extensions confer no permission: the declaration may contain only the listed keys/scopes, and unregistered or malformed 'p <scheme>' extension names (protocol or basket) fail closed before any grant, approval event, or Level-0 openness can authorize the operation.
- Rationale: The reachable wallet engine fails closed on unknown/unregistered/malformed/reserved/cross-namespace extension schemes before every authorization path (quantified law LAWS.bend:7414-7422 plus closed scheme laws 7458-7477 and retained lanes), and closed Bend sums make unknown manifest keys unrepresentable as grants; the verdict is partial only because the unreachable protocols lane lacks the gate and registry supply is host-trusted.
- Counterexample (hypothetical): Hypothetical: in the protocols lane, decide() has no extension-registry gate, so a token exactly matching an unregistered 'p ...' protocol name would be granted there; impact is hypothetical because decide() has no production caller (wallet engine owns the gate) and exact-name token matching still prevents widening beyond the granted name.
- Recommended: Retain scheme lanes (missing payload, reserved app, prefix collision, cross-namespace, Level-0 unregistered); add the registry gate to the protocols lane or mark it non-production explicitly.
- Beads: bsv-j64p, bsv-plan-cat-permissions, bsv-j64p.69

## BRC-0074-R002 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 74 BSV Unified Merkle Path (BUMP) Format
- Requirement: A BUMP encodes blockHeight first, then level 0 containing txids of interest and their siblings, then only tree branches required to calculate the Merkle root for those txids (for one txid: it, its sibling, and one leaf per level).
- Rationale: Parsing/validation and trim/extract minimization exist, but there is no checked generator from block txids to a minimal Bump and acceptance does not require minimality.
- Counterexample (hypothetical): Hypothetical: a BUMP carrying extra consistent but unrequired leaves still passes validate_bump, so 'only required branches' minimality is a generation property Bend does not enforce on acceptance.
- Recommended: Add a checked from-txids builder (or document host construction contract) plus a minimality fixture comparing builder output to TS MerklePath.fromTxids vectors.
- Beads: bsv-j64p, bsv-plan-bump-codec, bsv-j64p.70

## BRC-0074-R009 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 74 BSV Unified Merkle Path (BUMP) Format
- Requirement: Flag 01 means nothing follows: duplicate the working hash at this position (no 32-byte hash), used for the right-hand/odd-tail side of the tree.
- Rationale: Odd-tail/right duplicate semantics are implemented and fixture-backed; left/even duplicates are rejected by an explicit Bend restriction and a pinned internal law, leaving a literal-snippet interop gap.
- Counterexample (hypothetical): Hypothetical: a hand-built BUMP whose sibling slot is a left (even-offset) duplicate marker would be accepted by the spec snippet calculator (H(working||working) is side-symmetric) but Bend validate_bump rejects it BadLeaf; spec JSON prose ('right hand side') makes the intended domain ambiguous, so this is not claimed as VIOLATED.
- Recommended: Decide/document the duplicate-side domain; add a left-duplicate fixture either accepting H(x||x) symmetrically or pinning rejection as local policy.
- Beads: bsv-j64p, bsv-plan-bump-codec, bsv-j64p.70

## BRC-0074-R013 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 74 BSV Unified Merkle Path (BUMP) Format
- Requirement: JSON encoding is an object with blockHeight and a path array whose index is the Merkle-tree level (starting at level 0), each element an array of leaves.
- Rationale: JSON emission shape matches, but JSON input parsing and out-of-U32-range emission are missing across all production surfaces.
- Counterexample (hypothetical): Hypothetical: feeding the spec JSON example text to any Bend/library/CLI/consumer entry point has no parser to accept it; only binary bytes or a host-constructed Bump record can proceed.
- Recommended: Add host-side JSON->Bump adapter contract test with the spec example, or a Bend JSON parser for blockHeight/path/leaves.
- Beads: bsv-j64p, bsv-plan-bump-codec, bsv-j64p.70

## BRC-0074-R014 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 74 BSV Unified Merkle Path (BUMP) Format
- Requirement: A JSON leaf has required offset and optional hash (hex of reversed hash bytes), txid (true only, marking a client txid), and duplicate (true meaning no data; duplicate the working hash, for the right-hand side).
- Rationale: Emitted JSON leaf semantics (including reversed display hashes) match the example, but there is no JSON parser and the emitter shares the unchecked-hash-length blind spot with encode_bump.
- Counterexample (hypothetical): Hypothetical: a JSON leaf {offset:1,duplicate:true,txid:true,hash:...} is encodable by the spec snippet writer as flag 03 but has no Bend Bump representation and no Bend parser to reject it explicitly.
- Recommended: Fixture: parse spec JSON example -> Bump -> validate root b483... (wire) and re-emit byte-identical JSON keys; add length/flag-combination negatives.
- Beads: bsv-j64p, bsv-plan-bump-codec, bsv-j64p.70

## BRC-0074-R015 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 74 BSV Unified Merkle Path (BUMP) Format
- Requirement: Binary-to-JSON conversion reads height VarInt, treeHeight byte, then per-level VarInt count and leaves (sorting each level by offset, reversing hash bytes for display); JSON-to-binary writes VarInt height, treeHeight as path length byte, per-level counts, offset VarInts, flag bits (1=duplicate, 2=txid), and reversed hash bytes when not duplicate.
- Rationale: Binary->JSON-object emission and level sorting are implemented; JSON->binary exists only as host-side construction plus the unchecked Bend encoder.
- Counterexample (hypothetical): Hypothetical: JSON with duplicate:true and txid:true serializes to flag 03 under the snippet writer; Bend has no conversion path that accepts or explicitly rejects that combination.
- Recommended: Add a checked json_to_bump (Bend or qualified host adapter) with flag-03 and hash-length negatives.
- Beads: bsv-j64p, bsv-plan-bump-codec, bsv-j64p.70

## BRC-0074-R016 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 74 BSV Unified Merkle Path (BUMP) Format
- Requirement: Serializing a BUMP object produces the canonical binary encoding (minimal VarInts, one-byte tree height, flag byte, 32-byte hash iff not duplicate) such that parsing the output reproduces the object.
- Rationale: Canonical bytes are produced for every validated/parsed Bump and pinned by independent-oracle fixtures, but the public encoder itself performs no validation, sorting, or range checks.
- Counterexample (hypothetical): Hypothetical: Bump{height,2,[[Leaf{0,2,[170]}]]} (1-byte hash, the shape used in merge_leaves toy laws) encodes without error to bytes parse_bump cannot read back as the same leaf; likewise flags>2 or tree_height>255 are emitted unchecked. Production parse/combine paths avoid this by construction.
- Recommended: Add checked encode (validate-then-encode Result API) or document+test the validate-before-encode contract; add malformed-record encode negatives.
- Beads: bsv-j64p, bsv-plan-bump-codec, bsv-j64p.70

## BRC-0074-R017 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 74 BSV Unified Merkle Path (BUMP) Format
- Requirement: Merkle root calculation walks levels from the txid's level-0 index, at each height taking the sibling at (index>>height)^1, pairing SHA256d(left||right) in positional order (odd sibling on the right when working hash is left, and vice versa), yielding the claimed example root for each included txid.
- Rationale: Bend implements correct positional left||right pairing matching the spec's claimed example outputs and independent-oracle fixtures, but contradicts the literal operand order in the spec snippet and lacks both a per-txid entry point and a general root-equivalence proof.
- Counterexample (reproducible_failure): Reproduced this audit: a literal Python transcription of the spec snippet branches at lines 338-342 (odd sibling -> H(leaf||working)) yields wire roots 8e95b14e... for offsets 3048/3049 and dd95d2a1... for 3050, i.e. swapped operands, txid-dependent results, and neither equals the claimed root. Bend's positional pairing matches the claimed root; the failure is in the pinned snippet, not in Bend.
- Recommended: Record the snippet erratum in repo docs; add quantified law validate_bump root == tree fold for valid BUMPs built from txid lists (full-width fixture plus structural induction).
- Beads: bsv-j64p, bsv-plan-bump-codec, bsv-j64p.70

## BRC-0074-R019 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 74 BSV Unified Merkle Path (BUMP) Format
- Requirement: The root is calculable from any included level-0 txid hash in the BUMP (the snippet finds a leaf by hash regardless of its txid flag, and its examples include offset 3048, a flag-00 sibling).
- Rationale: Compound marked-leaf root reduction is stronger than single-txid calculation and handles offset 0, but unmarked-only proofs and a direct per-txid API diverge from the snippet semantics.
- Counterexample (hypothetical): Hypothetical: flipping the published example's 02 flags to 00 leaves a chain-complete proof from which the snippet (correctly paired) calculates the root from offset 3048, while Bend validate_bump rejects NoMarkedTxid (cf. retained bump5-unmarked fixture expecting that error).
- Recommended: Add a per-txid root API (or explicitly document marked-only contract) with offset-0 and unmarked-sibling fixtures.
- Beads: bsv-j64p, bsv-plan-bump-codec, bsv-j64p.70

## BRC-0074-R024 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 74 BSV Unified Merkle Path (BUMP) Format
- Requirement: Leaf offsets lie within their level of the tree (level h offsets bounded by tree width at that height) and are unique within a level.
- Rationale: Validation enforces per-level offset widths and uniqueness fail-closed, but the public parser alone accepts out-of-range offsets; the spec states the bound only implicitly via tree position.
- Counterexample (static_contradiction): Static contradiction for parse-only use: parse_bump performs no offset-width check (header notes offsets are not checked in bump_wire), so a treeHeight=1 BUMP with offset 2 parses Done and only validate_bump rejects BadOffset. Production SPV/CLI/BEEF paths call validate_bump, so the gap is confined to parse-only library consumers.
- Recommended: Document parse-vs-validate contract at the library surface or fold width checks into parse; add offset-bound fixtures at several heights.
- Beads: bsv-j64p, bsv-plan-bump-codec, bsv-j64p.70

## BRC-0075-R002 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 75 Mnemonic For Master Private Key
- Requirement: BIP39 entropy sizing: mnemonic word counts correspond to 128-256 bits of entropy in 32-bit steps (12/15/18/21/24 words; 16/20/24/28/32 bytes).
- Rationale: Behavior matches BIP39 exactly; only the pin's loose range wording is ambiguous against the stepped set, hence partial credit rather than full.
- Counterexample (hypothetical): Hypothetical literal-range case: a 13-word mnemonic (inside '12 to 24' read literally) is rejected WrongWordCount; under the referenced BIP39 standard that rejection is correct, so the gap is documentary ambiguity in the pin, not behavior.
- Recommended: Annotate capability evidence: word counts are the BIP39 stepped set, not every integer 12..24.
- Beads: bsv-j64p, bsv-j64p.71

## BRC-0075-R005 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 75 Mnemonic For Master Private Key
- Requirement: Entropy is generated from good random data (example: 128-bit GenerateEntropy) and encoded as a 12-word mnemonic; the resulting bytes form a secp256k1 private key with its compressed public key.
- Rationale: Encoding and keypair formation are complete, but the randomness half of the example is necessarily host-provided; Bend-side generation is correctly absent, so satisfaction is partial by architecture.
- Counterexample (hypothetical): Hypothetical: a host generating 12-word mnemonics from a weak RNG (e.g. timestamp-seeded) produces valid-format but predictable keys; Bend validates format/scalar range only and cannot detect weak entropy, hence host-contract residual risk rather than a Bend defect.
- Recommended: Keep wallet generation tests asserting CSPRNG source and buffer wiping; document that mnemonic_from_entropy is an encoding function, not a generator.
- Beads: bsv-j64p, bsv-j64p.71

## BRC-0075-R008 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 75 Mnemonic For Master Private Key
- Requirement: NFKD normalization (standard BIP39 seed derivation): mnemonic and passphrase are NFKD-normalized before PBKDF2; equivalent composed/decomposed inputs derive the same seed.
- Rationale: NFKD is correctly discharged where a Unicode adapter exists (JS consumer; ASCII sentence in Bend) and explicitly contracted at the Bend/C byte boundaries, but the C declaration does not state the duty, leaving a cross-surface divergence hazard for non-ASCII passphrases.
- Counterexample (hypothetical): Hypothetical distinguishing case: passphrase 'e+COMBINING ACUTE' supplied as raw composed UTF-8 bytes through the C API vs the same logical string through JS (normalized to decomposed) derive different seeds and thus different BRC-75 keys; not observed in shipped wallets (empty passphrases), hence hypothetical.
- Recommended: Document 'passphrase must be NFKD UTF-8' at the C declarations and in CAPABILITIES.md; add a C==JS composed-passphrase parity fixture.
- Beads: bsv-j64p, bsv-j64p.71

## BRC-0077-R001 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 77 Message Signature Creation and Verification
- Requirement: BRC-77 provides privately verifiable message signatures built on BRC-42 key derivation and BRC-43 invoice numbers, so a specific verifier can check a signature without revealing its validity to everyone (anyone-counterparty signatures excepted).
- Rationale: The designated-verifier construction and fail-closed gates are implemented across Bend, CLI, C/JS and both wallets, but the privacy guarantee itself is a crypto-system property evidenced by vectors, not a general proof.
- Counterexample (hypothetical): Hypothetical: a non-designated party able to evaluate the BRC-42 tweak (e.g. leaked verifier key) could verify; Bend correctly fails closed for wrong recipient keys, and no bypass was found by inspection.
- Recommended: Retain wrong-recipient/wrong-message fixtures; keep the false-verdict gate law. Add anyone-vs-designated cross-verification negatives.
- Beads: bsv-j64p, bsv-j64p.73

## BRC-0077-R003 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 77 Message Signature Creation and Verification
- Requirement: Because a fresh signing key is used per message, no Bitcoin-signed-message style prefix is needed and there is no danger of signing a Bitcoin transaction with a key capable of spending locked coins.
- Rationale: Bend enforces the load-bearing guard (never sign with the identity scalar) and per-signature derivation, while freshness and non-spending use remain host obligations stated in the same paragraph's rationale.
- Counterexample (hypothetical): Hypothetical: a host that reuses one key ID and treats the derived child private key as a spending key would void the stated safety argument; Bend refuses identity-key signing but cannot police host key reuse.
- Recommended: Keep the identity-signing guard (cf. BRC-42 zero-tweak laws); wallet documentation must state child keys are signing-only.
- Beads: bsv-j64p, bsv-j64p.73

## BRC-0077-R005 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 77 Message Signature Creation and Verification
- Requirement: "message signing" is the BRC-43 protocol ID at security level 2, and the signer generates a random 256-bit value as the key ID when the signature is computed for a given counterparty.
- Rationale: Protocol ID, level and 32-byte length are hard-coded/enforced in Bend and the JS wallet runtime generates fresh randomness, but Bend library entrypoints necessarily accept caller-supplied key IDs, so the random-generation clause is a host contract.
- Counterexample (hypothetical): Hypothetical: a library caller passing a constant or sequential 32-byte key ID satisfies Bend's length gate while voiding per-message key freshness and privacy unlinkability; randomness is unobservable to Bend.
- Recommended: Consumer docs must mandate CSPRNG key IDs; keep exactly_32 gate; add wallet-level test asserting successive signMessage key IDs and child keys differ (retained-record tier).
- Beads: bsv-j64p, bsv-j64p.73

## BRC-0077-R008 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 77 Message Signature Creation and Verification
- Requirement: The message sender serializes their own public key, the recipient public key, the selected key ID and the ECDSA signature according to the serialization format.
- Rationale: The reachable sign-then-serialize path always emits the stipulated layout, but the public raw serializer is an unchecked concatenation whose correctness is premise-gated in the laws.
- Counterexample (hypothetical): Distinguishing case by static inspection: SignedEnvelope with a 65-byte or off-curve verifier passed directly to serialize_signed emits non-conforming bytes that parse_signed then rejects; reachable only by bypassing the production sign entrypoints, hence partial not violated.
- Recommended: Document serialize_signed as premise-gated; consider a checked serializer wrapper in library docs. Keep designated/anyone roundtrip laws.
- Beads: bsv-j64p, bsv-j64p.73

## BRC-0077-R011 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 77 Message Signature Creation and Verification
- Requirement: Field layout: signer identity key 33 bytes compressed SEC; verifier identity key 33 bytes compressed SEC or a single 0x00 byte for anyone; key ID 32 bytes; signature variable-length ECDSA in DER format.
- Rationale: Parser and production sign paths enforce every field width and encoding; partial only because the raw serializer is premise-gated (R008), reusing the same root cause rather than a second defect.
- Counterexample (hypothetical): Distinguishing case by static inspection: a 65-byte uncompressed verifier is rejected by sign_message_designated and mis-sliced/rejected by parse_signed (first byte 04 fails valid_compressed); canonical DER with trailing byte fails der_parse. No conforming-input counterexample found.
- Recommended: Retain off-curve signer/verifier and trailing-bytes fixtures; codec soundness/roundtrip laws.
- Beads: bsv-j64p, bsv-j64p.73

## BRC-0077-R013 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 77 Message Signature Creation and Verification
- Requirement: The two hex examples (designated-verifier and anyone) show the exact field layout: version 42423301, signer, verifier or 00, 32-byte key ID, DER signature.
- Rationale: Field layout of both published examples is fixture-pinned and structurally rechecked; signature validity cannot be assessed from the examples alone, capping the verdict at partial.
- Counterexample (not_applicable): No layout counterexample found: both examples parse to the stipulated field boundaries and their DER tails are canonical; cryptographic validity of examples is underdetermined by the text, not contradicted.
- Recommended: Keep published-example parse/serialize fixtures; do not claim example-signature verification without message/keys.
- Beads: bsv-j64p, bsv-j64p.73

## BRC-0078-R001 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 78 Serialization Format for Portable Encrypted Messages
- Requirement: BRC-78 defines a portable message encryption scheme following BRC-42/BRC-43 so message confidentiality does not require agreeing on a specific BRC-43 protocol for the parties.
- Rationale: The fixed-protocol design is implemented end-to-end, but cross-implementation portability leans on the incorporated BRC-2/SDK conventions for shared-secret encoding and IV length that BRC-78 does not itself pin down.
- Counterexample (hypothetical): Hypothetical: two implementations choosing different ECDH shared-secret encodings (compressed point vs hashed) would not interoperate despite following BRC-78 prose alone; Bend follows the BRC-2/SDK X-coordinate convention.
- Recommended: Retain SDK encrypt/decrypt interop fixtures both directions as the portability anchor.
- Beads: bsv-j64p, bsv-j64p.74

## BRC-0078-R003 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 78 Serialization Format for Portable Encrypted Messages
- Requirement: Encryption step 1: BRC-43 security level 2, protocol ID "message encryption", and a randomly generated 256-bit key ID base64-encoded into the invoice number.
- Rationale: Level, protocol ID, base64 embedding and length are exact in Bend; the random-generation clause is discharged by the JS wallet runtime and remains a host contract elsewhere.
- Counterexample (hypothetical): Hypothetical: reusing one key ID for many recipients/messages links derivations and, with IV reuse under the same key, breaks GCM; Bend enforces length only.
- Recommended: Consumer docs mandate CSPRNG key ID + IV per message; keep exactly_32 gates.
- Beads: bsv-j64p, bsv-j64p.74

## BRC-0078-R006 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 78 Serialization Format for Portable Encrypted Messages
- Requirement: Encryption step 4: with a random initialization vector, encrypt the message and prepend the vector to the ciphertext.
- Rationale: Prepending and length enforcement are exact, SDK interop pins the 32-byte convention, but randomness and uniqueness are host contracts discharged only by wallet runtimes that generate them.
- Counterexample (hypothetical): Hypothetical: IV reuse under the same derived key catastrophically weakens GCM; Bend accepts any exact-32 IV and cannot detect reuse across calls.
- Recommended: Docs mandate fresh CSPRNG IV per message; keep exactly_32 IV gate and minimum-frame laws.
- Beads: bsv-j64p, bsv-j64p.74

## BRC-0078-R010 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 78 Serialization Format for Portable Encrypted Messages
- Requirement: Field layout: sender identity key 33 bytes, recipient identity key 33 bytes, key ID 32 bytes, ciphertext variable length (AES-256-GCM with IV prepended, tag appended by the GCM construction).
- Rationale: Parser and production encrypt/decrypt paths enforce the layout exactly; residual partiality is the premise-gated raw serializer/record decrypt shared with the BRC-77 pattern.
- Counterexample (hypothetical): Distinguishing case by static inspection: a hand-built EncryptedEnvelope with arbitrary version/fields serializes verbatim and record-level decrypt ignores version; wire paths through parse_encrypted are gated, hence partial not violated.
- Recommended: Retain minimum-frame and short-body/ciphertext laws; document serializer premises.
- Beads: bsv-j64p, bsv-j64p.74

## BRC-0078-R011 — PARTIALLY_SATISFIED / IMPLEMENTED
- BRC: 78 Serialization Format for Portable Encrypted Messages
- Requirement: Serialization prose lists version, sender identity key, recipient identity key and ciphertext, while the table additionally lists the 32-byte key ID field; the serialized form must include the key ID per the table (prose/table discrepancy).
- Rationale: Implementation matches the table/example/SDK reading; the verdict is capped at partial because the pinned text itself is inconsistent and a prose-only peer remains theoretically divergent.
- Counterexample (not_applicable): No implementation counterexample: following the prose literally (no key ID) would contradict the table, the example layout and SDK interop fixtures simultaneously.
- Recommended: Flag the prose omission upstream; keep table-layout fixtures authoritative.
- Beads: bsv-j64p, bsv-j64p.74

## BRC-0078-R012 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 78 Serialization Format for Portable Encrypted Messages
- Requirement: The hex example shows the exact serialized form beginning 10334242, with sender, recipient, 32-byte key ID and a 256-byte ciphertext field.
- Rationale: Example layout is fixture-pinned and structurally consistent; full cryptographic verification of the example is impossible from the text alone.
- Counterexample (not_applicable): No layout counterexample found: example splits at the stipulated boundaries under both version-word readings; cryptographic validity is underdetermined, not contradicted.
- Recommended: Keep published-example codec fixtures for both version words.
- Beads: bsv-j64p, bsv-j64p.74

## BRC-0095-R009 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 95 Atomic BEEF Transactions
- Requirement: Final Atomic validation is complete only when all necessary transactions, including script evaluations, and proofs have been processed and the subject is confirmed valid based on its dependencies.
- Rationale: Final-validation completeness holds on the production SPV paths, which layer Atomic closure, graph anchoring, value conservation and script evaluation, but the standalone Atomic verifier and CLI atomic lane report Verified/valid without scripts; the distinction is documented in code yet easy to misuse.
- Counterexample (static_contradiction): Static contradiction on the standalone lane: verify_atomic and CLI op=beef mode=atomic return valid/AtomicVerified for a closure-valid package without any script evaluation (atomic_beef.bend imports no interpreter), so a bad-signature subject inside an anchored closure is accepted by that lane while SpvPackage paths reject it.
- Recommended: Add a CLI/consumer negative lane: anchored closure-valid Atomic package with a tampered subject signature must be valid-only-at-closure and invalid under spv-spend/verifySpv, pinning the lane distinction in retained fixtures.
- Beads: bsv-j64p, bsv-j64p.86

## BRC-0096-R003 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 96 BEEF V2, Txid Only Extension
- Requirement: Tx Data Format 01 denotes a raw transaction with a BUMP index; the pinned text's field table orders the record as 01 || BUMP index || raw transaction, while its row-58 prose says raw transaction followed by BUMP index.
- Rationale: Bend implements one of the two contradictory readings (the table/ecosystem order) consistently across parser, serializer, graph and consumer surfaces; full satisfaction is impossible until BRC-96 corrects row 58, but the failure mode for the other reading is rejection, never acceptance of wrong bytes.
- Counterexample (hypothetical): Distinguishing case: the same signed chain encoded in prose order (01 || rawTx || bumpIndex) rejects at the V2 wire parser (pkg-brc96-prose-fmt01-reject), so the two readings of BRC-96 cannot both be satisfied; recorded as spec ambiguity with a fail-closed implementation choice, not as a silent misparse.
- Recommended: Upstream BRC-96 erratum fixing row 58 to table order; keep pkg-brc96-prose-fmt01-reject as the pinned behaviour record until then (bsv-j64p.87 follow-up).
- Beads: bsv-j64p, bsv-j64p.87

## BRC-0096-R005 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 96 BEEF V2, Txid Only Extension
- Requirement: A txid-only transaction is treated as implicitly valid: no raw transaction or BUMP index is included and no BUMP data is required for it.
- Rationale: Wire and graph layers implement the no-BUMP/no-raw framing and an explicit-agreement acceptance, but the reachable production SPV/Atomic/internalize entrypoints cannot express prior agreement at all, so the 'implicitly valid' semantics are unreachable end-to-end today (merge-upgrade is the documented workaround).
- Counterexample (static_contradiction): Static contradiction on production SPV paths: verify_beef_spv/verify_atomic_spv pass known=Nil{} and verify_record rejects TxidOnlyV2 with MissingParentOutput{}, so a BEEF whose parent was genuinely agreed in a prior exchange is still rejected by consumer verifySpv and wallet internalize paths; only lower graph/check APIs with an explicit known set accept it (as agreement, never Verified).
- Recommended: Expose a caller-known-set parameter through SpvPackage/consumer verify entrypoints, or record a durable host known-txids contract (BRC-100 knownTxids) wired into graph_verify, with a fixture where an agreed txid-only parent verifies as agreement without claiming FullSpvVerified.
- Beads: bsv-j64p, bsv-j64p.87

## BRC-0096-R006 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 96 BEEF V2, Txid Only Extension
- Requirement: Additional transactions consuming outputs from a txid-only transaction treat those inputs as fully validated.
- Rationale: Ancestry resolution honours the txid-only agreement (child resolves, spends are tracked, status honestly downgraded), but the stronger BRC-96 sentence cannot be discharged by any production entrypoint because the data needed for script/value validation is absent by design; Bend's fail-closed MissingParentOutput is the safe but partial reading.
- Counterexample (static_contradiction): Static contradiction at the production layer: even where graph_verify accepts the child via SeenAgreement, SpvPackage rejects GraphKnownAssumed and TxidOnlyV2 records with MissingParentOutput{}, so child inputs are never 'fully validated' end-to-end through verifySpv/internalize; the graph-layer agreement resolution is the partial substitute.
- Recommended: Host-contract design: known-parent output cache keyed by txid supplied by the wallet host to SpvPackage, with fixtures proving script evaluation uses cached parent outputs and never defaults amounts/scripts.
- Beads: bsv-j64p, bsv-j64p.87

## BRC-0098-R004 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 98 P Protocols: Allowing Future Wallet Protocol Permission Schemes
- Requirement: Example format: '2-p 222 xxxxx-kkkkk' decomposes as BRC-43 security level '2', scheme designator 'p ', scheme '222', remainder 'xxxxx', and key ID 'kkkkk'.
- Rationale: The decomposition is representable in typed form (level, parsed scheme/rest, separate key ID) and scheme '222' parses, but there is no reachable composite-string parser and the engine cannot build such an invoice; the pinned example is explicitly illustrative, so this is partial substrate rather than a violation.
- Counterexample (hypothetical): Distinguishing hypothetical: a host that string-builds invoice '2-p 222 xxxxx-kkkkk' and passes it to the standard BRC-43 invoice builder is rejected at make_protocol_name; the typed lanes (level field + parsed name + separate key ID) represent the same decomposition without the composite string.
- Recommended: If a future scheme defines composite invoice strings, add a parser plus fixtures for level/scheme/rest/key-ID boundaries including hyphen-in-payload ambiguity.
- Beads: bsv-j64p, bsv-j64p.89

## BRC-0098-R005 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 98 P Protocols: Allowing Future Wallet Protocol Permission Schemes
- Requirement: Wallets must differentiate standard from alternative permission schemes by recognizing the 'p ' prefix followed by a distinct, space-free scheme ID.
- Rationale: Differentiation works in both lanes (registry-gated recognition in the permissions lane, blanket rejection in the engine lane), but they use different normalization, so recognition is not uniform across surfaces for unnormalized inputs.
- Counterexample (hypothetical): Hypothetical distinguishing case: standalone decide_wallet_perm with ProtocolId{0, 'P 222 x'} (uppercase P) sees no 'p ' prefix, skips unknown_extension, and can authorize via level-0; the engine lane rejects the same request after lowercasing. Not confirmed reachable end-to-end because the engine validates first.
- Recommended: Add cross-lane fixtures: uppercase-P, leading-space, and tab variants through both engine validation and standalone decide_wallet_perm; document which lane is normative for unnormalized bytes.
- Beads: bsv-j64p, bsv-j64p.89

## BRC-0098-R006 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 98 P Protocols: Allowing Future Wallet Protocol Permission Schemes
- Requirement: Upon recognizing 'p <scheme ID> <rest>', wallets may apply the scheme's own rules (permitted protocols/key IDs, execution conditions, counterparty requirements, customizable permission attributes).
- Rationale: The MAY substrate (recognize, gate on exact registration, route in dedicated adapters) exists, but generic scheme-rule application does not: registry entries cannot express permitted protocols/key IDs or counterparty conditions, and the BRC-100 engine never reaches scheme routing (R007).
- Counterexample (hypothetical): Hypothetical: a registered scheme whose rules forbid a key ID would still be authorized by an ordinary matching grant in the permissions lane, because the registry carries no per-scheme conditions; no such scheme is registered in production, hence hypothetical.
- Recommended: Define a typed scheme-rule record (or explicitly keep registration as gate-only) and add fixtures where a registered scheme's own denial overrides an ordinary grant.
- Beads: bsv-j64p, bsv-j64p.89

## BRC-0098-R007 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 98 P Protocols: Allowing Future Wallet Protocol Permission Schemes
- Requirement: Protocol IDs beginning with 'p ' must be reserved for future use; wallets must reject operations involving such IDs unless they explicitly support the scheme ID.
- Rationale: The reject-unless-supported rule holds in the permissions lane (exact registration gate before all authorization shortcuts) and is stricter in the engine lane (blanket reject). It is only partially satisfied because the production engine cannot honor explicit support at all, and the standalone evaluator has an unreachable admin-originator bypass.
- Counterexample (static_contradiction): Static distinguishing case: at the BRC-100 engine surface a host that explicitly registers ProtocolScheme 'demo' still cannot execute 'p demo bar' (fixture line 244; validate_request precedes policy_decision), while the permissions lane would pass it to grant checks. Fail-closed, but the lanes disagree on what support means.
- Recommended: Decide one normative support semantics: either route registered 'p ' protocols past validation into policy/scheme handling in interface100, or document the engine as permanently fail-closed and remove the dead registry path from its surface; add an engine fixture either way.
- Beads: bsv-j64p, bsv-j64p.89

## BRC-0098-R009 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 98 P Protocols: Allowing Future Wallet Protocol Permission Schemes
- Requirement: Future permission schemes must define their ID formats with space-free scheme IDs (BRC-98 imposes no charset or length bound beyond space-freedom).
- Rationale: Space-freedom is enforced, but the reachable grammar is narrower than the pinned definition; the excess restriction is fail-closed (safe) yet blocks legitimate future schemes the BRC text would allow.
- Counterexample (hypothetical): Hypothetical distinguishing case: a future scheme 'p MyScheme x' registered by a host still fails SchemeBadChar in parse_protocol_id before registry_lookup, so explicit support (R007) is impossible for such a scheme. No production scheme uses uppercase, hence hypothetical.
- Recommended: Either widen the protocol scheme grammar to any space-free token or record the [a-z0-9]{1,30} bound as a normative local profile in capability evidence with a registered-uppercase-scheme negative fixture.
- Beads: bsv-j64p, bsv-j64p.89

## BRC-0098-R010 — JUSTIFIED_DEFERRAL / NOT_APPLICABLE
- BRC: 98 P Protocols: Allowing Future Wallet Protocol Permission Schemes
- Requirement: This specification allows future permission schemes to extend beyond current BRC-43/BRC-73 paradigms (security levels, group permissions).
- Rationale: The clause is a non-formal statement of design intent with no independently assessable obligation; deferring it is justified because every concrete duty in the document (recognition, rejection, separation, support gating) is assessed in R001-R009.
- Counterexample (not_applicable): Not applicable: no distinguishing input exists for a purely forward-looking extensibility statement; the concrete duties it gestures at are R005-R009.
- Recommended: Revisit only when a concrete future scheme is standardized; then decompose that scheme document in its own review.
- Beads: bsv-j64p, bsv-j64p.89

## BRC-0099-R004 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 99 P Baskets: Allowing Future Wallet Basket and Digital Asset Permission Schemes
- Requirement: Example format: 'p dollarToken xxxxx' represents alternative scheme 'p ' + scheme 'dollarToken' + remainder 'xxxxx'.
- Rationale: The example's structure (prefix/scheme/rest) is representable, but its concrete scheme ID is rejected by the reachable grammar; because rejection-while-unsupported is the safe direction and the example is illustrative, this is partial rather than violated.
- Counterexample (static_contradiction): Static distinguishing case: parse_basket_id('p dollarToken xxxxx') yields SchemeBadChar from scheme_chars_ok ([a-z0-9] only), so the pinned example cannot be recognized, let alone supported, by the reachable lane; only the unreachable interface helper accepts its shape.
- Recommended: Add a fixture pinning 'p dollarToken xxxxx' disposition (parse vs registry) so the example's status is explicit, and align grammar with the example or record the deviation.
- Beads: bsv-j64p, bsv-j64p.90

## BRC-0099-R005 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 99 P Baskets: Allowing Future Wallet Basket and Digital Asset Permission Schemes
- Requirement: Wallets must differentiate standard from alternative basket permission schemes by recognizing the 'p ' prefix followed by a distinct, space-free scheme ID.
- Rationale: Differentiation exists in every lane, but normalization differs (byte-exact vs trim/lowercase), so scheme recognition is not uniform for unnormalized basket names.
- Counterexample (hypothetical): Hypothetical distinguishing case: BasketOp{'P color asset'} in standalone decide_wallet_perm skips unknown_extension and can be authorized by a matching ordinary grant, while interface100/amounts/wallet validators reject it after lowercasing. Engine-first production paths reject it, hence hypothetical.
- Recommended: Cross-lane fixtures for 'P color x', ' p color x', and tab variants through engine, amounts, and standalone evaluator; state the normative normalization point.
- Beads: bsv-j64p, bsv-j64p.90

## BRC-0099-R006 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 99 P Baskets: Allowing Future Wallet Basket and Digital Asset Permission Schemes
- Requirement: Upon recognizing 'p <scheme ID> <rest>', wallets may apply scheme rules: constraints from locking scripts/templates, execution conditions, limits on asset type/count, and counterparty requirements.
- Rationale: Recognition plus one narrow scheme evaluator (1sat scopes) exist, but generic scheme-rule execution (script constraints, asset-type/count limits, counterparty conditions) is not implemented in the wallet engine.
- Counterexample (hypothetical): Hypothetical: a registered 'p color ...' basket whose UTXOs have the wrong locking script would still pass the permissions lane on an ordinary grant, because no script-template constraint exists in the registry record; no production scheme defines such a constraint, hence hypothetical.
- Recommended: Either type scheme constraints into the registry record or document registration as gate-only; add a fixture where a scheme-level denial (wrong script/scope) overrides an ordinary basket grant.
- Beads: bsv-j64p, bsv-j64p.90

## BRC-0099-R007 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 99 P Baskets: Allowing Future Wallet Basket and Digital Asset Permission Schemes
- Requirement: Basket IDs beginning with 'p ' must be reserved for future use; wallets must reject operations involving such IDs unless they explicitly support the scheme ID.
- Rationale: Reject-unless-supported holds in the permissions lane and is stricter (blanket reject) in the engine and both shipped wallets' application lanes; those lanes cannot honor explicit support, so the requirement is only partially satisfied across surfaces.
- Counterexample (static_contradiction): Static distinguishing case: fixture line 245 — a host granting 'p color asset' and registering BasketScheme{color} is still denied by execute_with_policy because validate_request/basket_in rejects the name before the registry is consulted, while decide_request alone would reach the registry check.
- Recommended: Unify support semantics between interface100 validation and WP.decide_request (route registered module baskets past basket_in into policy), or document the engine/wallets as permanently fail-closed and align fixtures/docs.
- Beads: bsv-j64p, bsv-j64p.90

## BRC-0099-R009 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 99 P Baskets: Allowing Future Wallet Basket and Digital Asset Permission Schemes
- Requirement: Future basket permission schemes must define ID formats with space-free scheme IDs (BRC-99 imposes no charset, length, or minimum-length bound beyond space-freedom).
- Rationale: Space-freedom is enforced, but the reachable grammar is materially narrower than BRC-99's definition (charset, length cap, and an imported minimum); the narrowing is fail-closed yet forecloses BRC-99-conformant future schemes.
- Counterexample (hypothetical): Hypothetical distinguishing case: a future scheme 'p x token' (single letter, allowed by BRC-99 text) registered by a host still fails SchemeTooShort in parse_basket_id, so explicit support is impossible; no production scheme is single-letter, hence hypothetical.
- Recommended: Record the BRC-123 grammar import explicitly against BRC-99 in capability evidence, or widen parse_basket_id to space-free tokens and move length/charset policy into scheme registration.
- Beads: bsv-j64p, bsv-j64p.90

## BRC-0099-R010 — JUSTIFIED_DEFERRAL / PARTIAL
- BRC: 99 P Baskets: Allowing Future Wallet Basket and Digital Asset Permission Schemes
- Requirement: Future basket schemes may extend beyond BRC-46/BRC-73 models (e.g. a wallet allowing at most 10 dollars of tokenized fiat per month per application).
- Rationale: The clause is an illustrative, non-formal extensibility example with no assessable limit semantics in the pinned text (no valuation source, window, or asset definition); deferral is justified, with all concrete BRC-99 duties assessed in R001-R009.
- Counterexample (hypothetical): Hypothetical: a host relying on Bend to enforce a monthly tokenized-dollar cap would find only the generic satoshi spend ledger; no asset-pricing or per-scheme cap is evaluated, so the example limit would not be enforced.
- Recommended: When a concrete capped basket scheme is standardized, decompose it separately; do not stretch this review to cover invented limit semantics.
- Beads: bsv-j64p, bsv-j64p.90

## BRC-0100-R001 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: Backwards Compatibility Contract: established application-to-wallet contracts MUST remain backwards compatible across every implementation and SDK release including major versions; revisions MUST preserve existing request/result types, default wire bytes, authorization semantics and supported behavior; new capabilities MUST be additive and explicitly selected or negotiated; unsupported extensions MUST fail explicitly; implementations MUST NOT guess response formats or automatically replay financial operations to discover compatibility.
- Rationale: Wire layer follows the additive pattern (unknown codes rejected; listOutputs spendable extension requires explicit opt-in/ack, lines 1987-1999 in R052). But this is a cross-release process obligation: no evidence in-tree proves every historical default byte/authorization semantic was preserved across SDK releases, and the JS wallet/extension surfaces are subsets, so an app pinned to a full Wallet client cannot assume compatibility with every BendBSV surface. Hence PARTIAL, not a static contradiction.
- Counterexample (hypothetical): Hypothetical: a future SDK flips a BooleanDefaultTrue/False or the listOutputs legacy layout without opt-in, breaking an old WalletClient; no such flip was found at this revision, and the ext1 ack rules in wire100_actions are the control to re-check.
- Recommended: Maintain a golden-bytes regression corpus for all 28 request/response defaults across releases; treat any default/layout change as breaking.; Differential-test Bend wire bytes against ts-stack WalletWireTransceiver (noting pinned-spec divergences recorded in planning/brc-reviews/0100.md) before claiming interop.
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R002 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: Foundational Â§1 (BRC-42/BKDS): all cryptographic operations and identity handling MUST adhere to BKDS on secp256k1; wallets implementing this interface must migrate to BKDS and cannot rely on legacy derivation such as BIP32; each wallet has an everyday master/identity key (plus a secondary privileged keyring treated with higher security), derives child keys via ECDH+HMAC tweak combined with the counterparty master public key, and must not expose derived private-key information before use.
- Rationale: Bend crypto paths (getPublicKey/encrypt/sign) all route through BRC-42/43 derivation helpers and library.bend exposes Interface100; the JS wallet delegates derivation/signing to a host KeyProvider (signing_keys/custody adapters) rather than implementing generic BKDS BRC-100 methods. Master/privileged key generation, storage and migration away from BIP32 are entirely host-wallet responsibilities, only sampled here. No BIP32 reliance was found in the traced wallet paths, but absence across the whole wallet repo was not exhaustively proven.
- Counterexample (hypothetical): Hypothetical: a caller-funded input signed with a BIP32-derived key or with the raw identity key would still verify at script level; Bend createSignature has an identity-equality guard (R035), but generic tx signing in the JS wallet depends on the KeyProvider honouring derivation.
- Recommended: Trace one derived-key vector end-to-end per surface (Bend engine, JS KeyProvider, native signer) and retain the vector record.; Host contract test: prove no BIP32/xprv path is reachable from the BRC-100 entrypoints in bendbsv-wallet.
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R003 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: Foundational Â§2 (BRC-43): security levels MUST govern key use and permissions â€” Level 0 open access, Level 1 authorization across all counterparties for the same protocol, Level 2 specific-counterparty individual permission; protocol IDs define usage context, key IDs differentiate keys under a protocol, counterparties include 'self' and 'anyone' (private key 1) derivations, and permission grants (with expiry/notifications/granularity) MUST ensure applications receive only the delineated keys they need.
- Rationale: Bend permissions.bend + interface100 policy_scope implement level-aware scoping (level-0 open scope law, level-1 protocol scope, level-2 peer equality are BRC-43 laws cited in capability evidence). The pure engine nevertheless takes the outer WalletDecision from the host context; execute_engine.dispatch only respects seekPermission on that decision, while execute_with_policy/policy_decision recomputes scoped decisions. Which entrypoint a given host calls determines enforcement, and JS/native wallets enforce approvals with their own authorization callbacks (not the Bend grant model). Origin authenticity is host-supplied (R048).
- Counterexample (hypothetical): Hypothetical permission bypass: a host that passes an unverified originator string or a blanket PermitAuthorized{*} into execute_engine (rather than execute_with_policy) would let any Level-2 protocol scope through; Bend cannot detect origin spoofing from the string alone. Reachable extension/native paths bind origin via sender/approval checks, so this is unconfirmed, not a static contradiction.
- Recommended: Require hosts to call execute_with_policy (not bare execute_engine with a pre-made PermitAuthorized) for protected methods; add a conformance driver case proving a mismatched outer decision cannot authorize a Level-2 counterparty scope.; Mutation test: swap counterparty/originator on a granted request and require denial with no state change (law bsv_plan_wallet_brc100_engine_denied_no_effect is the template).
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R004 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: Foundational Â§3 (BRC-44): any protocol ID beginning with 'admin' is off-limits for external applications, and the reserved internal protocol space MUST never be exposed to or invoked by third-party applications.
- Rationale: Validation rejects app-facing admin protocols and the engine denies payment-namespace private operations; host-internal uses (host_basket_in/default, internal labels) are kept on separate predicates. Enforcement for non-Bend surfaces depends on each host checking the prefix (extension does for baskets; generic protocol-ID entrypoints in the JS wallet are largely absent, which limits exposure but also completeness). No traced path exposes an admin protocol to a page/app caller.
- Counterexample (hypothetical): Hypothetical: a future JS-wallet generic encrypt({protocolID:[2,'admin ...']}) endpoint that forwards to the KeyProvider without the Bend validator would expose the reserved space; no such endpoint was found at this revision.
- Recommended: Add driver cases: admin-prefixed protocolID on encrypt/createSignature/getPublicKey must fail validation before any key derivation, on every surface.
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R005 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: Foundational Â§4 (BRC-45): UTXOs are tokens â€” discrete, independently verifiable units managed in wallet baskets; the interface relies on the UTXO model rather than account balances as the base unit.
- Rationale: The Bend state model is UTXO-centric (tracked outputs, reservations, outpoint conflicts) and the JS wallet derives balances from tracked rows. This section is largely definitional; the assessable content is that no surface maintains a custodial scalar balance disconnected from tracked UTXOs in the traced paths. Token-specific semantics beyond BSV amounts (e.g. BSV-21) are out of scope for BRC-100 itself.
- Counterexample (not_applicable): Not applicable as a standalone adversarial case: violating UTXO-token accounting would manifest as a specific create/internalize/listOutputs failure assessed under R021/R025/R026.
- Recommended: Confirm no 'balance-only' credit path exists in the JS/native wallets that creates spendable value without a tracked UTXO (grep-level host contract check).
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R006 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: Foundational Â§5 (BRC-46): the wallet MUST support basket management â€” returning outputs from a basket, customizing outputs with instructions, spending or relinquishing them â€” and MUST ensure user consent before listing a basket's outputs, creating transactions that insert outputs into a basket, or internalizing transactions that insert into baskets.
- Rationale: Bend engine enforces basket-scoped permissions for create/internalize/list paths and the JS wallet implements list/relinquish with origin-bound approval. Consent UX itself (what the user is shown) is host-defined; Bend only sees WalletDecision values. The extension additionally rejects tracked baskets on createAction outputs entirely (R021), which is fail-closed but not full Â§5 support on that surface.
- Counterexample (hypothetical): Hypothetical: createAction with a basket output added after the user approved a different basket would insert into an unapproved basket if the host builds the draft itself (low-level op_create takes draftTx from the host); the typed Bend engine's draft_matches gate plus create_output_baskets permission are the controls, exercised only when the host uses the typed engine.
- Recommended: Driver case per basket operation with seekPermission=false and without a basket grant: require ERR_PERMISSION_DENIED/PROMPT and unchanged state.
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R007 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: Foundational Â§6 (BRC-67/BRC-62): wallets SHOULD utilize BEEF (BRC-62) when constructing, communicating and validating transactions, and transaction verification MUST follow BRC-67 SPV steps (script validation, fee checking, sequence/locktime examination).
- Rationale: BEEF is the transaction representation throughout Bend (AtomicBEEF internalize, BEEF sources for create/sign, page BEEF for listOutputs). SPV enforcement is real but anchored in a host-supplied ChainView/policy: with no trusted anchor the receipt paths fail closed (UntrustedAnchor-class errors in the consumer), which is the correct BRC-67 posture for a pure library. Streaming BEEF validation ('as soon as it starts receiving') is not implemented as a streaming property in the traced code â€” whole-value verification is used.
- Counterexample (hypothetical): Hypothetical: a host supplying a sparse/forged ChainView that omits a conflicting spend could make verify_beef_spv accept ancestry the real chain rejects; Bend correctly treats the view as trusted input, so end-to-end SPV soundness is only as strong as the host header source (JS wallet refreshChainEvidence/header stores are the sampled control).
- Recommended: Retain a negative-control record: tampered BEEF / untrusted anchor must reject create-with-inputBEEF, sign and internalize with no state change.; State explicitly in host docs that anchor/header trust is the host's BRC-67 responsibility.
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R008 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: Foundational Â§7 (BRC-2): encryption/decryption through the interface MUST use AES-256-GCM with a key derived from the ECDH shared secret between the sender's and recipient's BKDS child keys under the given protocolID/keyID/counterparty, ensuring confidentiality for the counterparty (32-byte IV prepended to ciphertext per the glossary convention).
- Rationale: The pure Bend path implements BRC-2 as specified (also R031/R032). The JS wallet exposes only an internal encryptMessage/decryptMessage API (random keyID/IV from host entropy, BRC-78-style envelope via KeyProvider), and the browser extension refuses BRC-100 encrypt/decrypt for pages (handleBrc100 unsupported path). So confidentiality is achievable via Bend/library, but a BRC-100 app talking to the JS wallet cannot encrypt â€” a surface gap, not a Bend cryptographic error. IV freshness is entirely host entropy: Bend will encrypt with a reused IV if the host supplies one.
- Counterexample (hypothetical): Hypothetical: host entropy failure/reuse of the 32-byte IV with the same derived key would catastrophically weaken AES-GCM; Bend accepts any exact-32 IV from ctx (exec_encrypt.iv_ok) and cannot detect reuse across calls. No reuse was observed in sampled JS code (randomBytes per message), hence hypothetical.
- Recommended: Retain official BRC-2 vectors through the typed engine (capability evidence cites engine-brc2-official-decrypt-vector) and re-run at this revision.; Host contract: IV must be fresh/random per encryption from host entropy; Bend should be documented as not checking IV reuse.
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R009 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: Foundational Â§8 (BRC-3): digital signatures MUST use ECDSA over secp256k1 with BKDS-derived child keys scoped by security level/protocolID/keyID/counterparty (BRC-43); private signatures name a counterparty receiver, public signatures name 'anyone', and verification derives the corresponding public key the same way.
- Rationale: Bend implements BRC-3 signing/verification with forSelf semantics (details in R035/R036). The JS wallet's signMessage/verifyMessage are BRC-77 envelope APIs, not BRC-100 createSignature/verifySignature, and the extension does not expose the BRC-100 signature methods to pages. Identity-key misuse is guarded in Bend (R035) but the JS KeyProvider path was only sampled via its keyId-randomized message signing.
- Counterexample (hypothetical): Hypothetical: verifying with forSelf=true against a counterparty-created signature (or vice versa) must fail; Bend routes both through derive_public_key_with_target with the forSelf flag, but no negative cross-case was executed this audit.
- Recommended: Cross-check Bend DER signatures against ts-stack BRC-3 vectors for self/anyone/explicit counterparties and retain records.
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R010 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: Foundational Â§9 (BRC-52): wallets MUST support identity certificates with selectively encryptable fields and selective revelation â€” the wallet keeps the master keyring and transmits only necessary revelation keys (encrypted) to authorized parties; revocation is via spending the UTXO at the revocation outpoint.
- Rationale: Bend validates certificate request/response shapes and the low-level certificate bridge (op56/wallet_certificates.mjs) implements BRC-52/53 field encryption/revelation for C/JS consumers. Actual certificate acquisition (especially 'issuance' over the network), certifier trust, revocation-outpoint spend monitoring and keyring custody are host responsibilities. proveCertificate in the JS wallet was sampled at its approval/scope layer, not traced field-by-field this audit.
- Counterexample (hypothetical): Hypothetical: proveCertificate revealing a field not in fieldsToReveal would leak certificate data; Bend validates the host ProveCertificate response shape but selective-revelation correctness rests on the host/certificate bridge, which was sampled, not exhaustively traced.
- Recommended: End-to-end selective-revelation test: prove only listed fields, assert unrevealed field keys are absent from the verifier keyring.; Revocation test: spending the revocation outpoint must make subsequent prove/discover fail closed in the host wallet.
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R011 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: Foundational Â§10 (BRC-29): payment internalization MUST derive P2PKH keys via BKDS from derivationPrefix/Suffix + sender identity key, check scripts match and process UTXOs (including basket insertion with custom instructions for non-P2PKH outputs), and MUST always employ BRC-67 SPV whether the payment credits the wallet balance, inserts into baskets, or both.
- Rationale: This is one of the strongest traced paths: Bend checks SPV first (ReceiptVerified/ConfirmedInclusionVerified), then per-output BRC-29 script derivation or BRC-46 basket rules, rejects duplicate tracked outpoints and duplicate spec indexes, and only then commits (actions100 internalize_action.commit). The JS wallet wraps Bend verifyâ†’reviewâ†’re-verifyâ†’commitCas and registers BRC-29 derivation records. Residual trust: the ChainView/anchor and the wallet identity private key are host inputs; a wrong anchor is a host-chain failure, not a Bend logic bypass found here. Verdict is PARTIAL only because no execution was run this audit and native-c internalize was sampled at dispatch level.
- Counterexample (hypothetical): Replayed internalizeAction for an already-tracked outpoint is rejected in Bend via internalize_one_dup/has_tracked_outpoint (actions100.bend:1166-1176) before staging; the remaining hypothetical is a two-wallet/two-state fork where each state commits the same payment â€” prevented only if the host uses a single CAS state (Â§R056), which the sampled JS wallet does.
- Recommended: Retain negative controls: bad derivation suffix, wrong script, untrusted anchor, replayed internalize (all cited in capability evidence) â€” re-run and keep records at this revision.
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R012 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: Foundational Â§11 (BRC-69/BRC-72, with BRC-94/BRC-97): wallets MUST support both BKDS key-linkage revelation methods (counterparty root ECDH secret; specific child-key offset) and MUST protect linkage data in transit with BRC-2 AES-256-GCM encryption to the verifier, with BRC-97 proof-type extensibility for specific revelation.
- Rationale: Specific linkage exists as validate+forward in Bend and has a full wire codec, but no host wallet execution was found in the sampled JS/native surfaces, so BRC-72 in-transit encryption to the verifier is a host obligation not demonstrated end-to-end. Counterparty root linkage is blocked outright in Bend (assessed as VIOLATED in R029); that single-method failure caps this foundational requirement at PARTIAL. BRC-94/BRC-97 proof generation was not traced in any host wallet.
- Counterexample (hypothetical): Static gap (see R029): a valid revealCounterpartyKeyLinkage request can never succeed through the Bend engine because execute_engine_with_host.authorized hard-denies that request variant before any host reply is consulted. For specific linkage the failure mode is absence of a host provider, assessed as hypothetical above in R030.
- Recommended: Implement/qualify a host linkage provider for both methods with a verifier-side decrypt+check test, or explicitly document counterparty-root refusal as a product policy deviation from BRC-100.
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R013 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: Interface Structure: the wallet interface MUST comprise the method groups defined here â€” transaction operations (createAction incl. batching/noSend/sendWith/change-remix shapes where implementers MUST NOT assume explicit inputs/outputs, signAction, abortAction, internalizeAction, listActions/listOutputs, relinquishOutput), public-key/linkage, cryptography, certificate, chain-data and authentication methods â€” with createAction inputDescription required for every explicit input, inputBEEF supplying SPV context, and outputs without a basket untracked by listOutputs.
- Rationale: The Bend typed surface covers all 28 methods (validation + wire), and capability evidence binds the validation clause. Reachable wallet surfaces are intentionally narrower: the extension exposes create/sign/abort-paid flows, queries, identity key, chain info and certificates, and returns explicit 'unsupported' for the rest; the native endpoint serves identity/chain plus its wallet-action methods and returns 'This wallet method is unavailable' otherwise. That is PARTIAL coverage of the method set, not full Wallet-client equivalence.
- Counterexample (hypothetical): Hypothetical: an app calling encrypt/createSignature/discoverByIdentityKey on the browser-extension connection receives an explicit unsupported error (handleBrc100:408-412) rather than a result â€” fail-closed, but a BRC-100 WalletClient expecting the full interface would break.
- Recommended: Publish a per-surface method matrix (extension/native/JS runtime/Bend library) so apps can discover support instead of assuming all 28.
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R014 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: Labels, tags and baskets semantics: transaction labels (listActions) and output tags (listOutputs) are purely organizational metadata for searching/filtering/organizing; they MUST NOT be used as triggers or conditional hooks for other wallet operations.
- Rationale: In Bend and the JS wallet, labels/tags are filtering/projection metadata. Two qualifications: (1) Bend applies separate 'admin label apply/list' permission resources for labels (label_permissions), which is authorization, not a trigger hook; (2) external BRC-114 time-filter labels and BRC-153 reference labels are synthesized in projections â€” still query/projection logic, sampled in interface100 history mapping. Proving 'no trigger anywhere' across both repos exhaustively was not done; sampled paths show none.
- Counterexample (hypothetical): Hypothetical: a JS-wallet automation that auto-signs when a tag appears would violate this clause; no such hook was found in the sampled runtime (listActions/listOutputs are read-only projections), hence hypothetical.
- Recommended: Grep-level host contract check in both wallet repos for label/tag-equality dispatch into spend/sign/broadcast paths; keep as a regression lint.
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R015 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: Data types (numeric/boolean): BooleanDefaultFalse/True default correctly when omitted; Byte is 0..255; PositiveIntegerOrZero â‰¤2^32-1, PositiveInteger â‰¥1 â‰¤2^32-1, PositiveIntegerMax10 1..10, PositiveIntegerDefault10Max10000 defaults to 10 and â‰¤10000; SatoshiValue is 1..2.1Ã—10^15; PositiveInteger64OrZero is a finite nonnegative summary whose binary encoding must be <2^64; runtime validation is required where TypeScript cannot enforce ranges.
- Rationale: Bend validates ranges on U64 limbs (no Nat satoshis in the wallet path) with boundary laws for 0 and max+1. JS surfaces use Number.isSafeInteger/isInteger checks, which reject NaN/Infinity/fractions for amounts and page parameters; the one place >2^53 rounding is spec-permitted (balance summaries) is handled explicitly in the extension. Full per-type boundary coverage (every PositiveInteger* at both ends on every method) was sampled via validation helpers/capability fixtures, not exhaustively re-derived per field.
- Counterexample (hypothetical): NaN/overflow amounts: Bend satoshis_in rejects 0 and max+1 (closed laws) and extension paymentRequest requires Number.isSafeInteger(satoshis) in 1..2.1e15, so NaN and float overflow are rejected on traced paths. Remaining hypothetical: a JS caller passing a BigInt >2^53 satoshis through an internal (non-extension) API that converts via Number() before Bend â€” sampled runtime paths use BigInt satoshis, hence hypothetical.
- Recommended: Boundary matrix: 0, -1, 2^32-1, 2^32, 2^53Â±1, 2^64-1, 2^64, NaN, Infinity for satoshis/limit/offset/balance on Bend + extension; retain results.
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R016 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: Data types (strings/identifiers): ISOTimestampString is ISO 8601, HexString is hex, Base64String is standard base64, TXIDHexString is exactly 64 hex chars, OutpointString is '<TXID>.<index>', PubKeyHex is exactly 66 hex chars (33-byte compressed key), OriginatorDomainNameString is an FQDN â€” each requiring runtime validation; '*Characters' length limits are measured in UTF-8 bytes, not JS characters.
- Rationale: Bend validators implement hex/base64/FQDN/key shapes and byte-length limits (capability fixtures include malformed outpoint/key cases). The detailed per-type declarations live at lines 471-527 (same section); I sampled originator/version/outpoint handling rather than every string predicate. ISO timestamp validation depth (strict calendar semantics vs shape) was not fully traced â€” revelationTime in linkage results is host-produced.
- Counterexample (hypothetical): Hypothetical: a 5-character minimum description made of multibyte characters (e.g. 4 CJK chars = 12 UTF-8 bytes) must fail the character/scalar minimum while passing a naive byte count; Bend has a closed law for a 4-multibyte-char description (bsv_av1e_brc100_description_short), so the traced Bend path is safe â€” the hypothetical is for JS-only validators counting .length.
- Recommended: Per-type malformed-input driver cases (odd hex, uppercase/lowercase, wrong TXID length, non-FQDN origins, multibyte length edges) with retained records.
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R017 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: Error handling: errors MUST be communicated as a uniform structure {status:'error', code (short machine-readable string), description (human-readable), context? (optional)} and transports/APIs MUST preserve these elements when raising errors.
- Rationale: The Bend typed engine uniformly emits RespError WalletError values (normalized code/description lengths proved). The binary wire uses a different, spec-defined error frame (R049) â€” both layers preserve structure. The JS wallet runtime internally uses status-string errors ('permission-denied', 'bad-argument', â€¦) which the extension maps to BRC-100-shaped failures for pages; a direct JS-runtime caller therefore does not see the uniform BRC-100 structure. Context field usage was not traced end-to-end.
- Counterexample (hypothetical): Hypothetical: a JS-runtime (non-extension) caller receiving {status:'permission-denied'} without code/description/context would violate the uniform structure; the extension mapping mitigates for pages, but the runtime API itself does not emit BRC-100 errors.
- Recommended: Error-shape conformance: for one failure per method per surface, assert status/code/description presence and length bounds; retain samples.
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R018 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: Validation: wallets MUST apply all specified validation to every method (e.g. createAction description present; batching shapes without explicit inputs/outputs permitted; inputDescription required per input; inputBEEF must correspond to inputs; labels/tags/basket names trimmed+lowercased in interoperable SDK validation before length checks; conflicting parameters such as invalid noSendChange usage rejected) and SHOULD return structured errors (ERR_MISSING_PARAMETER / ERR_INVALID_PARAMETER_VALUE / ERR_CONFLICTING_PARAMETERS exemplars; implementations may use their own code names if description is clear).
- Rationale: Bend validation is the strongest layer (validate_request gates every engine call; capability evidence binds 132 validation fixtures/laws). Two scoped gaps: (1) trim+lowercase-before-length for identifiers is an SDK-interop note â€” Bend predicates instead require already-normalized lowercase ASCII (basket_in/protocol predicates), so a mixed-case ' Savings ' that a TS SDK would accept after normalization is rejected by Bend; fail-closed, but an interop difference. (2) JS/native validators are per-method hand-written and were sampled (extension paymentRequest/importRequest/signRequest, native wallet_spend/wallet_actions), not proven equivalent field-by-field.
- Counterexample (hypothetical): Hypothetical interop divergence (not a safety bypass): basket '  Savings  ' is trimmed/lowercased to 'savings' by interoperable SDK validation (spec line 320) but rejected by Bend basket_in's lowercase-ASCII predicate â€” fail-closed. The dangerous direction (accepting an invalid/conflicting shape) was not found: invalid requests return errors with no state change per the cited laws.
- Recommended: Cross-surface validation differential: same malformed corpus through Bend engine, extension handleBrc100 and native endpoint; publish divergences (esp. trim/lowercase normalization).
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R019 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: Usage: privileged mode (secondary, more secure keys) SHOULD only be invoked when necessary and requires proper justification (privilegedReason); key/transaction/certificate operations MUST incorporate the request originator so the wallet can authenticate it and seek user permission where necessary.
- Rationale: Bend enforces privileged/primary key separation and requires privilegedReason via crypto_head validation; 'only when necessary' is a host UX/policy judgement Bend cannot assess. Originator authentication is necessarily host-side (extension callerOrigin; native approval directory; JS runtime approval callback). Bend's contribution is binding decisions/grants/ledger to the supplied origin (R003/R048).
- Counterexample (hypothetical): Hypothetical: a host that auto-approves privileged requests with a boilerplate reason from any origin would defeat the justification requirement; Bend only sees the boolean/reason/decision, so this is a host-policy risk, unconfirmed in sampled extension/native approval flows.
- Recommended: Host contract test: privileged=true + missing/short privilegedReason must fail before derivation on every surface; privileged with wrong origin must deny (capability fixtures cite engine-host-privileged-wrong-origin-denied).
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R020 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: Namespace restrictions: protocol IDs MUST be â‰¥5 and generally â‰¤400 chars (â‰¤430 only for specific-linkage encapsulation), lowercase letters/digits/spaces only, no consecutive spaces, MUST NOT end with ' protocol' or start with 'p '; key IDs MUST be 1..800 bytes; basket names MUST be â‰¥5 chars, lowercase letters/digits/spaces only, no consecutive spaces, MUST NOT end with ' basket', start with 'admin', equal 'default', or start with 'p ' (prose max 400; the BasketStringUnder300Characters type caps at 300).
- Rationale: Spec-internal ambiguity: prose Rules for Basket Names say â‰¤400 (line 367) while the normative TS type BasketStringUnder300Characters (line 546) and BRC-46/99 interop cap at 300; Bend basket_in enforces 300 and also keeps a 400 prose variant (brc100_prose_basket_in) for host/internal checks. A 301..400-char basket valid under prose is rejected for apps â€” fail-closed interop tightening, recorded here as ambiguity, not a security violation. Protocol rules (incl. 430 specific-linkage allowance) are validated via BRC-43 predicates; key-ID byte bounds via crypto_head/key predicates (sampled). Labels/tags use the 300 type bound in Bend predicates.
- Counterexample (hypothetical): Spec-ambiguity counterexample (fail-closed, not a bypass): a 350-character lowercase basket satisfies prose line 367 (â‰¤400) but is rejected by Bend basket_in (â‰¤300, matching the TS type at line 546). Conversely no traced path accepts a reserved/uppercase/double-space basket for app callers. Classified hypothetical for verdict purposes because the spec itself is inconsistent; the distinguishing input is statically decidable from basket_in:1353-1354 vs line 367.
- Recommended: Resolve/record the 300 vs 400 basket-max ambiguity with the other BRC-100 implementations (ts-stack) and pin one machine-checked bound per surface.; Boundary cases: 4/5/300/301/400/401/430 chars, 'p ' prefix, trailing ' protocol'/' basket', double spaces, uppercase.
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R021 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: createAction (call 1): args MUST include description (5..2000) with optional inputBEEF, inputs[] {outpoint, unlockingScript?/unlockingScriptLength?(PositiveInteger), inputDescription (5..2000), sequenceNumber?}, outputs[] {lockingScript, satoshis (SatoshiValue), outputDescription, basket?, customInstructions?, tags?}, lockTime?, version?, labels?, options {signAndProcess?=true, acceptDelayedBroadcast?=true, trustSelf?='known' with knownTxids?, returnTXIDOnly?=false, noSend?=false, noSendChange? (only with noSend), sendWith?, randomizeOutputs?=true} and optional originator; result MUST be exactly one of completed {txid?, tx? (AtomicBEEF), noSendChange?, sendWithResults?} or deferred {signableTransaction:{tx, reference}} per signing mode, and a successful result MUST NOT omit both txid and signableTransaction or combine a completed TXID with a signable payload.
- Rationale: Bend typed engine implements the full arg/result contract including deferred signable results, exclusive result shapes (bsv_av1e_brc100_exclusive), noSendChange-only-with-noSend and held-batch rules (bsv_av1e_brc100_change_default/false, _held_batch). The critical trust split: Bend does not build the transaction from args â€” a host-prepared ActionDraftContext (draft_tx/sources/reserved/new_outputs) is matched against args (draft_matches) at the typed layer, while the consumer low-level op_create (wallet_bridge op_create.run) accepts a host-built draftTx directly. Wrong-recipient/amount protection therefore depends on (a) typed-engine hosts using draft_matches and (b) JS/native hosts building the draft from the reviewed request (extension paymentRequest + runtime _executeSpend do, with reviewPayment previews). Batching (noSend/sendWith/remix) is implemented in Bend nosend* modules and the JS protected-payment flows, sampled at dispatch level only.
- Counterexample (hypothetical): Hypothetical commit-before-review: a malicious/compromised host JS layer could pass a draftTx paying an attacker to low-level op_create, bypassing draft_matches (which only exists at the typed-engine layer). Sampled JS wallet builds drafts from reviewed payment requests (paymentRequestâ†’createPaymentâ†’_executeSpend with reviewPayment) and signs only with expectedRecipientScript/Satoshis binding, so no reachable bypass was confirmed â€” hence hypothetical, with the typed-vs-low-level trust split as the residual risk.
- Recommended: End-to-end wrong-recipient control: mutate one output satoshis/script after review; typed engine must ERR_DRAFT_MISMATCH, JS wallet must not sign (expectedRecipient binding in _completeSpend).; Retain noSend/sendWith batch records (capability evidence engine-create-hold-* matrix) by re-running the interface100 driver.
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R022 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: signAction (call 2): args MUST supply spends (input-index â†’ {unlockingScript, sequenceNumber?}) and the Base64 reference returned by createAction, with options {acceptDelayedBroadcast?=true, returnTXIDOnly?=false, noSend?=false, sendWith?}; result is {txid?, tx? (AtomicBEEF), sendWithResults?} for the previously created draft only.
- Rationale: Bend sign applies caller spends to the stored draft transaction (not a caller-supplied tx), verifies the signed result with SpvPackage.verify_unmined including script checks, and only then commits spent/new outputs and delivery events (sign_action.commit). Released (aborted) and already-signed references are rejected (laws bsv_plan_wallet_brc100_actions_sign_released_rejected, abort_signed). Extension signAction is narrower: only BendBSV prepared-payment references (24-char Base64 regex) and options returnTXIDOnly / acceptDelayedBroadcast=true / noSend=false are accepted; noSend=true/sendWith are unsupported there. Broadcast itself is a host event/outbox action (R056).
- Counterexample (hypothetical): Hypothetical wrong-recipient signing: spends contain only unlocking scripts/sequence numbers, so a sign caller cannot redirect outputs unless the stored draft itself was wrong (R021 host-draft risk) or sequence-number changes invalidate the approved fee â€” JS wallet checks signed fee == approvedFee after Bend sign. A tampered unlocking script fails verify_unmined before commit in Bend; no bypass found statically.
- Recommended: Tampered-unlocking-script and wrong-reference negative controls (capability fixtures engine-actions-sign-tampered-rejected et al.) re-run with retained records.; Verify sendWith/noSend sign modes through the JS wallet protected-payment path with a restart in between.
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R023 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: abortAction (call 3): args MUST supply the Base64 reference of a pending, unfinalized action; result is {aborted:true}; aborting releases the draft's reservations and a later sign with the same reference MUST fail.
- Rationale: Bend abort/sign state machine is fully traced: pendingâ†’aborted releases reserved outpoints (laws abort_sole_pending_clears_op, aborted_draft_reserves_nothing), signed drafts cannot abort, aborted drafts cannot sign. JS wallet abortPendingAction and abortPreparedSend both require approval and commit after Bend success. Extension abort accepts only its 24-char prepared-payment references, so generic Base64 references from other wallets are not abortable through that surface â€” a completeness gap, fail-closed.
- Counterexample (hypothetical): Hypothetical: aborting a reference belonging to another originator releases someone else's reservations (griefing). Bend actions100.abort_action is origin-agnostic (reference is the capability); sampled JS wallet checks _preparedSend origin binding before abort, but a direct Bend-library caller with a leaked reference could abort. No leaked-reference path found in sampled surfaces.
- Recommended: Restart-persistence control: create (deferred) â†’ restart host wallet â†’ abort by reference â†’ sign must fail; abort of unknown/signed reference must fail.
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R024 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: listActions (call 4): args MUST supply labels (filter) with labelQueryMode 'any'|'all' (default any), include* flags (default false), limit (default 10, max 10000), offset (default 0) and seekPermission (default true); result MUST report totalActions and actions with txid, satoshis, status enum (completed/unprocessed/sending/unproven/unsigned/nosend/nonfinal/failed), isOutgoing, description, version, lockTime and only the requested optional labels/inputs/outputs (with nested source/output script inclusions).
- Rationale: Bend listActions is projection-over-host-rows: queries100 selects IDs by label mode/page, interface100 maps only requested fields and validates the result shape (list_actions_result_ok). History rows themselves (descriptions, statuses, sources) are host-supplied metadata â€” Bend cannot verify a host row's satoshis/description against the chain beyond shape checks, except via the tracked-output join for outputs. The JS wallet builds rows from its action-history metadata + pending drafts with origin filtering and store-version re-checks (sampled). Native listActions was verified only at endpoint dispatch level this audit.
- Counterexample (hypothetical): Hypothetical information leak: includeLabels=false but labels embedded in another returned field (or disclosed-label approval skipped when the page is empty) â€” sampled JS code re-approves disclosed labels separately (wallet_runtime:2176-2180) and Bend projects scripts only when requested (hidden_script law); no leak confirmed statically.
- Recommended: Cross-surface listActions differential: same seeded store through Bend engine, JS runtime and native endpoint; compare totals, ordering, and hidden-field absence.
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R025 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: internalizeAction (call 5): args MUST supply tx (AtomicBEEF), outputs[] {outputIndex, protocol 'wallet payment'|'basket insertion', paymentRemittance {derivationPrefix, derivationSuffix, senderIdentityKey} for payments or insertionRemittance {basket, customInstructions?, tags?} for insertions}, description (5..2000), labels? and seekPermission? (default true); customInstructions over 1000 UTF-8 bytes MUST be rejected (absent a scoped module exception); result is {accepted:true}.
- Rationale: Full path traced end-to-end at source level: extension importRequest validation â†’ JS runtime approval â†’ Bend verify_atomic_internalize_default (SPV+script+fee/locktime/sequence receipt rules; capability fixtures reject zero-fee/wrong-locktime/nonfinal cases) â†’ per-output BRC-29 derivation-script check or BRC-46 basket check â†’ duplicate/replay rejection â†’ staged commit returning StoreInternalized event â†’ JS CAS commit. Insertion permission per basket is additionally required at the typed layer (insertion_permissions). Residual host trust is anchor/chain-view and identity key (R011).
- Counterexample (hypothetical): Replayed internalizeAction: second import of the same outpoint is rejected by Bend (has_tracked_outpoint â†’ DuplicateReservedInput) and by JS CAS versioning; a wrong-recipient payment fails the BRC-29 script check (brc29_check_output) before staging. The unconfirmed hypothetical is a host supplying a forged-but-trusted ChainView (R007), not a replay bypass in traced code.
- Recommended: Re-run retained internalize negatives (bad suffix, untrusted anchor, replay, >1000-byte instructions) and keep records at this revision.; Test basket-insertion of a non-P2PKH custom-script output with tags/instructions round-trip.
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R026 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: listOutputs (call 6): args MUST supply basket with tags?/tagQueryMode ('any' default|'all'), include ('locking scripts'|'entire transactions'), includeCustomInstructions/includeTags/includeLabels (default false), limit (default 10, max 10000), offset (â‰¥0 oldest-first; negative newest-first with -1 = newest), seekPermission (default true); result MUST report totalOutputs (for BRC-112 'balance <target>' queries: the numeric balance with outputs empty and BEEF absent), spendable=true for ordinary listings, and only the requested locking scripts/customInstructions/tags/labels or aggregated entire-transaction BEEF.
- Rationale: Bend queries100 implements basket/tag filtering, signed-offset pagination, spendable-only selection and checked U64 balance aggregation (overflow flagged, non-spendable excluded); the typed engine additionally requires matching tracked-output metadata when scripts/instructions are requested and requires page BEEF evidence for entire-transaction listings (listing_required). The JS wallet mirrors this with approval + store-version re-checks and pageBeef verification. Gap: entire-transactions BEEF assembly depends on host evidence supply (ListingEvidence) â€” sampled, not exercised end-to-end here; native listOutputs sampled at dispatch/balance level.
- Counterexample (hypothetical): Hypothetical: a host row with a spoofed lockingScript for a tracked outpoint would be joined by outpoint+amount in Bend (tracked_for checks amount equality) â€” script authenticity ultimately rests on the tracked output stored at create/internalize time, so the hypothetical requires an already-corrupted host store. Spendable=false leakage into ordinary listings is excluded by the quantified spendable-only laws.
- Recommended: Pagination differential across surfaces (default 10, explicit limits, negative offsets, page>total) with seeded stores.; Balance-query controls: â‰¥2^64 serialization must fail without wrapping (extension balanceSummaryNumber is the sampled control).
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R028 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: getPublicKey (call 8): with identityKey=true the wallet MUST return the user's identity key overriding protocol/key/counterparty; otherwise protocolID ([0|1|2, protocol]) and keyID are required, counterparty (PubKeyHex|'self'|'anyone') and forSelf select the derivation target, privileged requires privilegedReason (5..50), and seekPermission defaults true; result is {publicKey: PubKeyHex}.
- Rationale: Bend implements both identity and derived branches including privileged-key routing via host secondary key (R019). The browser extension deliberately exposes only identityKey=true (derived keys unsupported) and the native endpoint likewise restricts getPublicKey to identity queries (wallet_endpoint serve_call identity-shape check, sampled). So a BRC-100 app needing derived public keys works against Bend/library but not through the shipped wallet front-ends â€” PARTIAL.
- Counterexample (hypothetical): Hypothetical: returning a derived key for the wrong counterparty would break payment/encryption interop silently; Bend derives via Brc43.derive_public_key_with_target(priv, invoice, cp, for_self) from validated args, and policy_crypto scopes the same triple for permission â€” no mismatch path found statically.
- Recommended: Derived-key vectors per counterparty mode (explicit/self/anyone, forSelf true/false) through the typed engine; assert extension/native identity-only behaviour is documented as unsupported, not silently wrong.
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R029 — VIOLATED / CONTRADICTION
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: revealCounterpartyKeyLinkage (call 9): args MUST supply counterparty and verifier PubKeyHex (privileged/privilegedReason optional); result MUST contain prover, verifier, counterparty, revelationTime (ISO8601), encryptedLinkage and encryptedLinkageProof (BRC-69 root-secret method, BRC-72-protected).
- Rationale: Confirmed static contradiction: in the Bend engine (execute_engine and execute_engine_with_host alike, since the denial is in the shared authorized dispatcher) no input â€” valid args, authorized decision, or host reply â€” can produce RespRevealCounterpartyKeyLinkage; the match arm at interface100.bend:4953-4954 always errors. The stated rationale (BRC-44 payment-namespace exposure) is a deliberate fail-closed policy, but BRC-100 defines the method without such an exception, and no alternative host path was found in the sampled JS wallet/native surfaces (page.js merely lists the method name). Per methodology this is static_contradiction, hence VIOLATED; if the product intent is permanent refusal, the deviation should be documented as a BRC-100 non-conformance rather than implied support.
- Counterexample (static_contradiction): Static contradiction: for every RevealCounterpartyKeyLinkageArgs (including fully valid, authorized ones), execute_engine_with_host.authorized matches ReqRevealCounterpartyKeyLinkage at interface100.bend:4953 and returns engine_err ERR_NOT_PERMITTED ('BRC-44 forbids counterparty root key linkage revelation') without consulting the HostAdapter reply. Code inspection alone proves the method can never succeed on the Bend path; the extension likewise returns unsupported. No execution needed.
- Recommended: Decide explicitly: implement a guarded host linkage provider (with verifier-side check) or record a standing BRC-100 deviation for call 9.; Add a driver case pinning current behaviour (valid request â†’ ERR_NOT_PERMITTED, no state change) so any future enablement is a deliberate change.
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R030 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: revealSpecificKeyLinkage (call 10): args MUST supply counterparty, verifier, protocolID and keyID (privileged/privilegedReason optional); result MUST contain prover, verifier, counterparty, protocolID, keyID, encryptedLinkage, encryptedLinkageProof and proofType (Byte, BRC-97).
- Rationale: Unlike call 9, call 10 has a real (if host-dependent) Bend path: validation â†’ BRC-44 payment-namespace check â†’ host reply validation (response_matches_request + validate_response). But no host wallet implementation of specific-linkage revelation was found in the sampled JS/native repos, and BRC-97 proofType generation/verification was not traced. Bend-only deployments therefore return Unsupported (host_fallback law) â€” correct fail-closed behaviour, incomplete method.
- Counterexample (hypothetical): Hypothetical: a valid specific-linkage request with no host adapter returns RespUnsupported (fail-closed, law bsv_av1e_brc100_host_fallback_unsupported_no_effects) rather than a wrong linkage â€” availability gap, not a soundness bypass. A hostile host returning a fabricated linkage for a victim counterparty is undetectable by Bend beyond shape checks; BRC-72 verifier-side checks are the control (untested here).
- Recommended: Qualify a host provider with a verifier-side BRC-69/BRC-72 test vector; pin the payment-namespace denial with a driver case.
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R031 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: encrypt (call 11): args MUST supply plaintext (Byte[]), protocolID, keyID (counterparty/privileged/privilegedReason/seekPermission as in R028); result is {ciphertext} = 32-byte IV || AES-256-GCM ciphertext+tag under the BRC-2 derived key.
- Rationale: Typed Bend/library path is complete modulo host IV/keys/permission decision. Consumer C/JS low-level BRC-78 encrypt ops exist in wallet_bridge/wallet.mjs but are not the BRC-100 encrypt method (different envelope/params); the JS wallet extension refuses BRC-100 encrypt for pages. Interop note: Bend returns raw IV||ct||tag bytes per BRC-2 convention; SDK envelope expectations must be checked by the host app.
- Counterexample (hypothetical): Hypothetical: counterparty omitted defaults to Self in Bend exec_encrypt (opt_brc43_cp(...,Self)) â€” if an app intended 'anyone' encryption but omitted counterparty, ciphertext would be self-only and undecryptable by the intended party (availability/interop failure, not plaintext leak). Validation permits omission per the TS type (counterparty optional), so host/app agreement on defaults is required.
- Recommended: Official BRC-2 encrypt/decrypt round-trip vectors via typed engine + wire call 11; IV-reuse host-contract note.
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R032 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: decrypt (call 12): args MUST supply ciphertext (Byte[] incl. IV), protocolID, keyID (counterparty/privileged/privilegedReason/seekPermission as in R028); result is {plaintext} only on successful AES-GCM authentication.
- Rationale: Bend decrypt authenticates before releasing plaintext (GCM error â†’ error outcome, no partial plaintext in the result type). Short-packet handling: the typed engine's Nat subtraction for ct_len was noted during inspection; the library wallet_crypto gate (at_least_48) is the traced control on that entrypoint, while direct execute_engine callers rely on validation+GCM failure. JS wallet decryptMessage is a different (BRC-78 envelope) API; extension refuses BRC-100 decrypt.
- Counterexample (hypothetical): Hypothetical: a <48-byte ciphertext reaching exec_decrypt directly computes ct_len via Nat subtraction (saturating at 0 in Bend Nat semantics as inspected) and then fails GCM authentication â€” error, not plaintext release. The wallet_crypto â‰¥48 gate covers library callers; direct engine callers were not fuzzed this audit.
- Recommended: Negative vectors: truncated (<48B), tampered tag/ciphertext, wrong counterparty/protocol/keyID â€” all must error without plaintext.
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R033 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: createHmac (call 13): args MUST supply data (Byte[]), protocolID, keyID (counterparty/privileged/privilegedReason/seekPermission as in R028); result is {hmac} (32 bytes) = HMAC-SHA256 over data with the BRC-2-derived key encoded as the minimal-length big-endian X-coordinate (omit leading zero octets; zero as one zero octet), per Foundational Â§TL;DR/BRC-56 note.
- Rationale: Bend createHmac uses the same brc2_sym_key derivation as AES-GCM but with the minimal-length X encoding (distinct from AES's fixed 32-byte key) â€” the subtle interop point in spec line 41. No JS-wallet BRC-100 createHmac surface was found (extension unsupported). Encoding correctness rests on brc2_sym_key in interface100 (sampled via its callers; coordinate-encoding internals not re-derived line-by-line this audit).
- Counterexample (hypothetical): Hypothetical interop failure (not key leak): using fixed-width 32-byte X padding (AES style) for HMAC would produce different MACs vs ts-stack for keys whose X has leading zeros â€” Bend claims the minimal encoding via brc2_sym_key, but no leading-zero vector was executed this audit.
- Recommended: Vector with a shared point whose X has leading zero octet(s) and the zero-X edge: Bend HMAC must match ts-stack BRC-56 encoding; retain record.
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R034 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: verifyHmac (call 14): args MUST supply data and hmac (Byte[]), protocolID, keyID (counterparty/privileged/privilegedReason/seekPermission as in R028); result is {valid:true} only when the recomputed HMAC matches.
- Rationale: Bend verifyHmac fails closed on mismatch (error outcome, not {valid:false} â€” consistent with the TS {valid:true} result type; wire call 14 signals validity via success code). Comparison uses Actions100.bytes_eq (exact length+content as inspected at the call site). No JS-wallet surface found. Timing side-channel of byte equality in the pure layer is out of scope for this audit (host-visible timing only).
- Counterexample (hypothetical): Hypothetical: prefix-only MAC acceptance (comparing min lengths) would accept truncated HMACs; Bend compares full hmac_sha256 output via bytes_eq at exec_verify_hmac.key, and capability evidence cites a tampered-HMAC reject fixture â€” no prefix path found statically.
- Recommended: Negative vectors: wrong data, truncated/extended MAC, wrong counterparty â€” all must error.
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R035 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: createSignature (call 15): args MUST supply protocolID, keyID, exactly one of data or hashToDirectlySign (32-byte hash), with counterparty (default 'anyone' semantics per BRC-3), privileged/privilegedReason/seekPermission as in R028; result is {signature} as DER-encoded ECDSA, and the wallet MUST NOT sign with the raw identity key.
- Rationale: This is a security-critical control traced statically: derive_child â†’ guard(bytes_eq(master, child)) â†’ ECDSA â†’ DER. The guard closes the degenerate zero-tweak identity-signing hole at the Bend layer. Residual surface gaps: JS wallet has no BRC-100 createSignature (signMessage is BRC-77), extension refuses it; ECDSA nonce determinism (RFC6979) lives in the limb ECDSA implementation beneath exec (not re-audited here).
- Counterexample (hypothetical): Identity-key direct signing is statically blocked in Bend (guard + quantified law above). Remaining hypothetical: a JS KeyProvider signInput path that signs the identity key directly for tx inputs would bypass this BRC-100 guard â€” sampled wallet_runtime._completeSpend only passes derivation + expected outputs to the signer and rejects identity-derived funding keys at address derivation (wallet_runtime:405-407), so no bypass was confirmed.
- Recommended: Vector: force a zero-tweak derivation (invoice/counterparty chosen so child==master) and require ERR_IDENTITY_SIGNING; retain record.; DER cross-check vs ts-stack for data vs hashToDirectlySign modes.
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R036 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: verifySignature (call 16): args MUST supply signature (DER), protocolID, keyID, exactly one of data or hashToDirectlyVerify (32-byte), with counterparty/forSelf (whether the signature was created by this user), privileged/privilegedReason/seekPermission as in R028; result is {valid:true} only on successful ECDSA verification under the derived public key.
- Rationale: Bend verify mirrors create with forSelf-aware public-key derivation. As with verifyHmac, invalid signatures are errors (not {valid:false}) matching the TS/wire contract. No JS-wallet BRC-100 verifySignature surface found. DER strictness (non-canonical encodings, high-s) is delegated to the DER parser beneath exec (sampled at call site only).
- Counterexample (hypothetical): Hypothetical: verifying a counterparty signature with forSelf=true derives the self public key and must fail; Bend passes for_self through derive_public_key_with_target, so the control exists statically â€” cross-mode negative vectors were not executed this audit.
- Recommended: Negative vectors: tampered DER, high-s/malleated forms per SDK policy, wrong forSelf/counterparty, data-vs-hash confusion â€” retain records.
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R037 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: acquireCertificate (call 17): args MUST supply type, certifier, acquisitionProtocol ('direct'|'issuance') and fields; 'direct' additionally requires serialNumber, revocationOutpoint, signature, keyringRevealer and keyringForSubject, while 'issuance' requires certifierUrl; result MUST return the full certificate record {type, subject, serialNumber, certifier, revocationOutpoint, signature, fields}.
- Rationale: Validation is in Bend; acquisition semantics (especially issuance HTTP exchange with certifierUrl, signature verification over the certificate preimage, keyring decryption for subject) live in the host wallet / certificate bridge. The JS certificate_runtime implements the direct path with approval scoping (sampled first ~50 lines + proveCertificate downstream). Issuance-over-network and certifier trust policy were not traced end-to-end. Capability evidence cites a missing-revocation direct-acquire reject fixture.
- Counterexample (hypothetical): Hypothetical: acquiring a certificate whose subject is another identity (or with a forged certifier signature) and storing it as 'mine' would poison later proveCertificate calls; Bend shape validation cannot detect this â€” the JS runtime's revealer/authentication steps (certificate_runtime acquire flow) are the sampled control, not exhaustively traced.
- Recommended: Direct-acquire negatives: missing revocation/signature/keyring fields; bad certifier signature; subject != wallet identity â€” retain records per surface.; Issuance flow test against a fake certifier (mock URL) in the JS wallet.
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R038 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: listCertificates (call 18): args MUST supply certifiers[] and types[] filters with limit (default 10, max 10000), offset, privileged/privilegedReason; result MUST report totalCertificates and the matching certificate records owned by the user.
- Rationale: Bend validates and forwards; the owned-certificate store and filtering live in the host (JS certificate runtime / native store â€” native listCertificates not traced). Extension exposes listCertificates via the JS runtime (brc100.mjs directMethods). Pagination defaults come from the shared PositiveIntegerDefault10Max10000 validation. No Bend-side store exists, so correctness of 'owned by the user' filtering is a host property.
- Counterexample (hypothetical): Hypothetical: a host store bug returning another subject's certificates would leak identity data; Bend validates only the response shape. Sampled JS runtime delegation gives no contrary evidence, hence hypothetical.
- Recommended: Seed two subjects' certificates; listCertificates must return only the wallet's own, with correct total vs page size.
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R039 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: proveCertificate (call 19): args MUST supply the full certificate, fieldsToReveal[] and verifier PubKeyHex (privileged/privilegedReason optional); result MUST be {keyringForVerifier} containing revelation keys ONLY for the listed fields (selective revelation per BRC-52).
- Rationale: Bend policy_scope correctly binds permission to type+verifier+fields (a wrong-field grant must not authorize other fields â€” capability fixture engine-policy-cert-wrong-field). Actual keyring-for-verifier construction (BRC-2 encryption of per-field keys to the verifier) is in the certificate bridge/JS runtime; sampled at approval layer and via consumer certificate ops, not field-by-field encrypted-output inspection. Bend response validation ensures shape, not that unrevealed keys are absent.
- Counterexample (hypothetical): Hypothetical over-revelation: host returns the full subject keyring when only one field was requested â€” Bend's CertificateOp permission scope (type/verifier/fields) plus response shape validation would not detect extra keys. Sampled JS proveCertificate approval scope includes fields, but the returned keyring construction was not inspected line-by-line this audit.
- Recommended: Selective-revelation negative: request fields [a], assert keyring contains only a and that b's ciphertext cannot be decrypted with the returned keyring (verifier-side check).
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R040 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: relinquishCertificate (call 20): args MUST supply type, certifier and serialNumber; result is {relinquished:true} and the certificate MUST be removed from the wallet regardless of revocation-outpoint spend status.
- Rationale: Bend validates/forwards; deletion semantics live in the host store (JS certificate runtime sampled only at delegation). Whether deletion also scrubs keyring material and metadata in the host store was not traced. Extension exposes relinquishCertificate via the runtime.
- Counterexample (hypothetical): Hypothetical: relinquish removes the list entry but leaves decryptable keyring material in the store, allowing later proveCertificate from retained bytes; no such retention was evidenced in sampled code (delegation only), hence hypothetical.
- Recommended: Acquireâ†’proveâ†’relinquishâ†’list/prove-again must fail after relinquishment, across a wallet restart.
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R041 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: discoverByIdentityKey (call 21): args MUST supply identityKey (PubKeyHex) with limit (default 10, max 10000), offset and seekPermission â€” noting the discovery exception: omitted seekPermission defaults to FALSE (return error rather than prompt unless explicitly true); result MUST report totalCertificates and discovered certificates with certifierInfo (name/iconUrl/description/trust 1..10), publiclyRevealedKeyring and decryptedFields.
- Rationale: The seekPermission-default subtlety (spec lines 1398/1441/2402: discovery defaults false unlike other methods) is correctly and provably implemented in Bend (discovery_seek + request_seek + laws). Execution, however, is host-forwarded in Bend and no discoverByIdentityKey implementation was found in the sampled JS wallet runtime or extension (extension returns unsupported for undislisted methods) or native endpoint (method unavailable path). Trusted-certifier discovery over the network is entirely host-side. Hence PARTIAL: contract/wire/permission semantics present, no end-to-end wallet discovery traced.
- Counterexample (hypothetical): Hypothetical availability gap: a page calling discoverByIdentityKey on the extension connection gets an explicit unsupported error (handleBrc100 gate) and on the JS runtime there is no method at all â€” fail-closed. The dangerous hypothetical (prompting despite omitted seekPermission, leaking a prompt oracle for a victim identity key) is statically excluded in Bend by discovery_seek normalization.
- Recommended: Implement/qualify host discovery with a fake trusted-certifier fixture; assert omitted seekPermission errors without prompting and explicit true still requires a grant.
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R042 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: discoverByAttributes (call 22): args MUST supply attributes (fieldâ†’value map) with limit (default 10, max 10000), offset and seekPermission (omitted defaults to FALSE, as in R041); result is the same discovered-certificate shape as discoverByIdentityKey.
- Rationale: Same posture as R041: Bend permission semantics and wire codec are implemented and law-backed; host execution (attribute search across trusted certifiers, decryptedFields assembly) was not found in sampled JS/native wallet surfaces. Attribute-based discovery is more privacy-sensitive (queries leak searched attributes to certifiers), making the host implementation a significant qualification item.
- Counterexample (hypothetical): Hypothetical: attribute search executed without permission would leak the searched attributes to certifiers/network; Bend discovery_seek statically prevents prompting-as-grant, but a host that ignores seekPermission entirely would violate the spec â€” no such host path was found (method absent), hence hypothetical.
- Recommended: Fake-certifier attribute-discovery test incl. omitted/false/true seekPermission matrix; assert no prompt/network call when seek is omitted.
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R043 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: Authentication methods (calls 23-24): isAuthenticated MUST report whether the user is authenticated (wallet set up/unlocked) as {authenticated:boolean}; waitForAuthentication MUST wait until authentication completes and then return {authenticated:true} (ABI call 24 returns no body on success).
- Rationale: Authentication state is inherently host wallet state (setup/unlock/approval). Bend correctly refuses to fabricate it (host-forward + validate_response requiring authenticated=true shapes). Extension and native implementations were sampled: extension returns {authenticated:true} only after getAuthorizedWallet succeeds; native waitForAuthentication drives desktop approval. The JS runtime itself has no isAuthenticated/waitForAuthentication methods (extension layer provides them).
- Counterexample (hypothetical): Hypothetical: returning {authenticated:true} for a locked wallet (e.g. extension returning true without getAuthorizedWallet) would break every downstream permission assumption; sampled extension code gates on getAuthorizedWallet and native on approval state, so no static contradiction was found.
- Recommended: Lifecycle test per surface: locked wallet â†’ isAuthenticated false/error, wait blocks; unlock/approve â†’ both succeed; timeout behaviour documented.
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R046 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: ABI framing: every Wallet Wire request MUST be [call code (1 byte)][originator length (1 byte)][originator UTF-8 FQDN][method parameters]; every response MUST start with an error-code byte (0 = success followed by serialized return values; 1..255 = error followed by the serialized error).
- Rationale: Bend wire100_base implements the framing exactly (including the â‰¤250-byte originator bound, stricter than the 1-byte length field's 255 max â€” pinned by originator_over_250 law). Consumer C/JS op54 only canonicalizes (decodeâ†’re-encode) frames; it does not execute methods from wire frames, and the JS wallet extension speaks a JSON-ish page protocol (handleBrc100) rather than binary Wallet Wire. So the framing is implemented and law-backed in Bend, but end-to-end binary-wire execution by the shipped wallets was not found.
- Counterexample (hypothetical): Hypothetical: a 251..255-byte originator passes the 1-byte length field but must be rejected per Bend originator_ok (â‰¤250) â€” interop risk if ts-stack/native accept 255. Truncated frames (originator length exceeding body) fail decode in wire100_base; no guessing/retry path was found.
- Recommended: Hand-encoded oracle frames (e.g. getNetwork from app.example) through Bend + C/JS canonicalizers; assert byteidentity and truncation rejection.
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R048 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: ABI originator handling: the originator FQDN MUST be included in each message (1-byte length + UTF-8) so the wallet can identify the requesting application, apply permissions/access controls, and record audit logs.
- Rationale: Serialization/validation of the originator is fully in Bend. Authentication of the originator is entirely outside Bend: the wire originator is a self-asserted string, and Bend permission binding (R003) is only as strong as the host's origin (extension sender binding, native approval directory, JS approval callback). Audit logging of originators was not traced in any surface. This split is inherent to the spec design and is recorded as host responsibility, not a Bend defect.
- Counterexample (hypothetical): Origin-spoof hypothetical (the canonical bypass for this clause): a raw Wallet Wire client asserting a victim originator string would pass Bend originator_ok (shape only) and inherit that origin's grants if the host trusts the wire field. Sampled shipped transports do not: extension callerOrigin derives origin from sender and cross-checks (brc100.mjs:43-51,395-398); native uses its approval directory. A future bare-wire host that skips transport authentication would be exploitable â€” hence hypothetical, with the control explicitly located in the transports.
- Recommended: Origin-spoof controls per transport: payload originator â‰  authenticated origin must reject (extension case cited in capability evidence: engine-policy-wrong-origin).
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R049 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: ABI error handling: on error (code 1..255) the response MUST contain error-message length (VarInt) + UTF-8 message, then stack-trace length (VarInt, -1 if absent) + optional UTF-8 stack trace; code 0 alone signals success.
- Rationale: Bend wire implements the error frame including the -1/0/non-empty stack distinction (prior review notes ts-stack/native use 0 for absent in places â€” an interop divergence to pin down, not a Bend logic error). Consumer canonicalizers preserve error frames. The JS wallet page protocol maps errors to its own failure() shape (R017) rather than binary error frames. No execution this audit.
- Counterexample (hypothetical): Hypothetical interop divergence: a peer encoding absent stack as 0 where Bend expects -1 (or vice versa) would desync strict decoders; Bend preserves both encodings distinctly per the cited laws, so the risk is peer-side guessing, which the spec's explicit-failure rule (R001) forbids.
- Recommended: Cross-implementation error-frame vectors: absent vs empty stack, non-UTF8 message rejection, code 0 with error body must fail.
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R051 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: ABI method calls 1-3 (createAction/signAction/abortAction): parameter and return encodings MUST follow the per-method tables â€” optional fields use VarInt -1 absence (distinct from 0/empty), Int8 tri-state booleans (1/0/-1), outpoints as 32-byte TXID+VarInt index, options structs in fixed field order, createAction result flags for txid/tx/signableTransaction with sendWithResults status codes 1..3, signable reference as VarInt-length Base64 bytes.
- Rationale: All three codecs exist with strict sentinel/flag handling and trailing-byte rejection (capability clause wallet-wire-abi). Known pinned-vs-ts-stack divergences recorded by the prior review (abort reference raw-vs-prefixed) mean byte-interop with ts-stack WalletWireTransceiver is not automatic â€” Bend follows the pinned text audited here. Execution of wire frames into the engine is not wired in consumer ops (canonicalize-only, R046), so this is codec-level satisfaction.
- Counterexample (hypothetical): Hypothetical interop break: ts-stack sends abort reference as raw bytes while pinned spec/Bend use VarInt-length+bytes â€” a mixed pair would misparse. Trailing bytes and invalid Int8 flags are rejected, so failure is explicit rather than silent mis-signing; no automatic retry with alternate encoding exists in Bend wire (correct per R001).
- Recommended: Byte-exact fixtures per field-boundary (absent vs empty, -1 lockTime/version/sequence) against an independent implementation; document ts-stack divergences as interop notes, not silent guesses.
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R052 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: ABI method calls 4-7 (listActions/internalizeAction/listOutputs/relinquishOutput): encodings MUST follow the tables including status codes 1..8, label/tag include-zero-length rules, signed listOutputs offset (negative = newest-first), and the listOutputs encodingExtension rules â€” legacy responses carry no spendable byte (decoder supplies true) and a wallet MUST reject a legacy response containing a non-spendable record; extension=1 requires a signed -1 acknowledgement after the error byte, per-output Int8 spendable, explicit acknowledgement by the caller, and no other/trailing extension values; BRC-112 balance uses canonical unsigned CompactSize â‰¤uint64 and values â‰¥2^64 MUST fail serialization without wrapping; ordinary listings retain spendable=true and no synthetic record may be presented as an outpoint.
- Rationale: The encodingExtension machinery â€” the subtlest ABI addition in the pinned text â€” is implemented and law-backed in Bend, including explicit-failure rules (no byte guessing, no auto-retry, default requests never select ext1). Native wallet_actions.c and the extension implement the balance-summary side (prior review + sampled balanceSummaryNumber). Remaining gap is again execution wiring (canonicalize-only consumers) and host row fidelity (R024/R026).
- Counterexample (hypothetical): Hypothetical: a peer wallet sending ext1 bytes to a legacy-expecting decoder would desync parsing (spendable byte misread as customInstructions length). Bend's explicit-reject laws (legacy non-spendable, ext1 ack) make the failure loud rather than silent; no auto-fallback exists by design. â‰¥2^64 balance wrapping is excluded by the extension/native sampled checks.
- Recommended: Ext1 ack/missing-ack/trailing-byte negatives and â‰¥2^64 balance serialization failure through Bend + native + extension; retain records.
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R053 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: ABI method calls 8-16 (getPublicKey, revealCounterpartyKeyLinkage, revealSpecificKeyLinkage, encrypt, decrypt, createHmac, verifyHmac, createSignature, verifySignature): encodings MUST follow the tables â€” counterparty as 33-byte key or UInt8 sentinels 11='self'/12='anyone' (0=absent where defined), protocolID struct (UInt8 level + UTF-8 name), Int8 tri-state privileged/seekPermission/forSelf, privilegedReason as Int8-length UTF-8, hash fields as fixed 32-byte arrays selected by dataTypeFlag 1|2, success responses carrying only the documented fields (verify* succeed by error-code 0 alone).
- Rationale: Codecs for calls 8-16 exist in wire100_crypto.bend (plus linkage in wire100_certs/base dispatch) with strict sentinel/flag rules. Execution availability differs per method (R028-R036): Bend engine implements 8 and 11-16, denies 9, forwards 10. Wire-level satisfaction is therefore codec-complete but execution-partial â€” reflected in the verdict cap. Prior review records the uniform Int8-length privilegedReason resolution (reject 128..254) adopted across calls.
- Counterexample (hypothetical): Hypothetical: misreading counterparty sentinel 11/12 as a 1-byte key prefix would derive wrong keys and produce undecryptable/unverifiable results (loud failure downstream, not silent acceptance of wrong-party crypto). Bend codecs branch on the sentinels at read_protocol/counterparty sites (sampled); no confusion path found.
- Recommended: Sentinel matrix per call (11/12/0 counterparty, -1/0/1 Int8 fields, dataTypeFlag both branches) byte-compared with an independent implementation.
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R054 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: ABI method calls 17-22 (acquireCertificate, listCertificates, proveCertificate, relinquishCertificate, discoverByIdentityKey, discoverByAttributes): encodings MUST follow the tables â€” direct vs issuance field sets selected by UInt8 acquisitionProtocol (1|2), certificate struct in BRC-52 field order with signature as remaining bytes in standalone blobs (length-prefixed only inside proveCertificate so following fields stay unambiguous), keyringRevealer sentinel 11='certifier', discovery responses carrying certifierInfo/publiclyRevealedKeyring/decryptedFields.
- Rationale: Certificate/discovery wire codecs are complete in Bend (wire100_certs.bend) including the proveCertificate signature-prefixing resolution noted by the prior review. Execution is host-forwarded in Bend and split in wallets: certificates implemented in JS runtime/consumer bridge (R037-R040), discovery not found (R041/R042). The ABI therefore caps at PARTIAL overall despite codec completeness.
- Counterexample (hypothetical): Hypothetical: misplacing the certificate signature (remaining-bytes vs length-prefixed) between standalone and proveCertificate contexts would corrupt field parsing â€” explicit decode failures rather than silent wrong-field revelation are expected since decoders require EOF/structure; the resolution is documented in wire100_certs handling (sampled at codec entrypoints, not every field offset).
- Recommended: Certificate binary round-trip vectors (standalone vs prove-nested signature placement) across Bend/C/JS; discovery response fixtures once a host provider exists.
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R055 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: ABI method calls 23-28 and General Notes: isAuthenticated returns UInt8 0|1; waitForAuthentication returns no body on success; getHeight returns VarInt; getHeaderForHeight returns exactly 80 header bytes; getNetwork returns UInt8 0=mainnet/1=testnet; getVersion returns a VarInt-prefixed UTF-8 string; optional-field absence (-1) MUST remain distinct from empty (0), nested arrays/maps are VarInt-count-prefixed, and only error codes 0/1 are defined here (implementations MAY use additional codes for classification).
- Rationale: Calls 23-28 codecs and the general sentinel/nesting rules are implemented in Bend wire (wire100_certs for 26-28, base for auth/height frames). Execution of height/header/network/version is host/wallet-side (R044/R045, satisfied there); auth execution is host state (R043). The MAY for extra error codes is an explicit extensibility allowance, handled by preserving the code byte verbatim in canonicalization. Pinned-vs-ts-stack getVersion raw-string divergence (prior review) is an interop note: Bend follows the pinned VarInt-prefixed form audited here.
- Counterexample (hypothetical): Hypothetical: treating -1 (absent) as empty string would change semantics (e.g. absent basket vs empty basket name); Bend readers keep the distinction (opt-bytes laws) and reject trailing bytes on no-body successes, so the failure mode is explicit decode error in traced code.
- Recommended: Empty-body trailing-byte and -1-vs-0 sentinel vectors per call 23-28 (no-body calls especially) across implementations.
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0100-R056 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 100 Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface
- Requirement: Signable-draft persistence (cross-cutting, createAction result): a signableTransaction reference MUST remain usable by signAction/abortAction until signed or aborted â€” i.e. the wallet MUST durably retain the draft (transaction, sources, reservations, metadata) binding that reference across calls and restarts, and MUST commit state transitions atomically (successor state + events/outbox together, never before the pure transition succeeds).
- Rationale: The spec itself only defines the reference mechanism (glossary lines 2687-2689); durability/atomicity are implied host-wallet duties. Bend's pure transitions are all-or-nothing (old state returned on every error path traced; denied/invalid laws quantified). Persistence is host CAS/outbox in sampled wallets: JS commitCas(snap.version, nextState, outbox, metadata) after Bend success, with CasConflict handling that aborts drafts on conflict in the spend path. Restart recovery of pending drafts was evidenced in the prior review's client tests (spot-checked claim, not re-run) and in code structure (drafts serialized in WalletState via wallet_bridge encode/decode_wallet_state). Native persistence was sampled only at dispatch level. Hence PARTIAL: Bend atomicity strong, host durability sampled.
- Counterexample (hypothetical): State-committed-before-success hypothetical: if a host persisted the successor state before Bend verification (or broadcast before CAS), a crash/failure could spend reservations twice or lose the signed tx. Sampled JS order is the safe one (Bend verify â†’ CAS state+outbox â†’ drainOutbox, wallet_runtime:1133-1186) and Bend itself never mutates on error; the residual hypothetical is a different/unverified host integration skipping CAS version checks.
- Recommended: Crash-cycle qualification per wallet: create-deferred â†’ kill/restart â†’ sign and abort both work; crash between CAS commit and broadcast â†’ outbox drains exactly once (no double-spend of reservations).; Fuzz WalletState decode (wallet_bridge decode_wallet_state) with truncated/corrupted blobs â€” must error, never partially apply.
- Beads: bsv-j64p, bsv-plan-wallet-methods, bsv-j64p.91

## BRC-0116-R001 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 116 Wallet Permissions and Counterparty Trust
- Requirement: Permissions are always scoped to an originator; granting permission to one originator does not imply permission for another; the wallet resolves originator identity from request context (Origin/Originator headers typically) when evaluating permission scope.
- Rationale: Bend enforces per-originator binding exactly (scope_matches requires bytes_eq(token_originator, requesting_originator); ApprovalEvent and OriginatorSpend are likewise origin-filtered, with quantified ignore-other-originator laws inspected for the wallet evaluator). Authenticity/normalization is entirely host/transport duty (interface100 comment: host supplies authenticated, normalized origin), and the live JS runtime default-approval flaw is recorded under R038, so overall partial.
- Counterexample (hypothetical): Spoofed origin: a host that forwards an unverified Originator string gets exact-byte scope binding to that string in Bend; extension callerOrigin binds sender origin, native/runtime rely on approval files/policy. No Bend-level authentication exists or can exist for a bare string.
- Recommended: Per-transport origin-authentication qualification tests (extension sender, native approval files, runtime approval policy) with spoofed-Origin negatives.
- Beads: bsv-j64p, bsv-j64p.106

## BRC-0116-R002 — INDETERMINATE / HOST_CONTRACT
- BRC: 116 Wallet Permissions and Counterparty Trust
- Requirement: The wallet, browser and computer system are expected to coordinate and confirm authenticity of originators so as to prevent request forgery, via IPC/kernel/substrate-specific authentication or other means (deployment-dependent).
- Rationale: The spec deliberately leaves the mechanism deployment-dependent ('expected to coordinate', 'varies by deployment', 'assumes wallets will prevent'). Bend validates FQDN shape (wire100_base originator_ok) and binds decisions to the supplied origin, but authenticity is unformalizable in pure Bend; sampled transports (extension sender binding, native approved-origin files, runtime allowlist policy) implement parts of it. Conservative INDETERMINATE.
- Counterexample (hypothetical): Hypothetical forged-origin request replayed through a host that trusts caller-supplied originator fields; Bend cannot distinguish it from a genuine origin by construction.
- Recommended: Document per-deployment origin-authentication contract; add forgery negatives per transport (extension/native/runtime/bare wire).
- Beads: bsv-j64p, bsv-j64p.106

## BRC-0116-R003 — INDETERMINATE / HOST_CONTRACT
- BRC: 116 Wallet Permissions and Counterparty Trust
- Requirement: Each application SHOULD serve a W3C Web App Manifest at https://{domain}/manifest.json; it carries display metadata plus metanet.groupPermissions and metanet.counterpartyPermissions declarations used for grouped and PACT prompting; all metanet fields are optional and absent declarations fall back to individual runtime prompts.
- Rationale: This is primarily an application-side SHOULD plus wallet consumption duties assessed in R005/R006/R024/R040. In Bend the fetch port is explicitly Unavailable (law-inspected), and sampled JS/native wallets contain no manifest fetch (only extension build file lists). Absence claim rests on targeted zero-hit searches, hence INDETERMINATE rather than a stronger verdict.
- Counterexample (hypothetical): An app served over plain HTTP or at a non-origin path with inflated declarations: no Bend/wallet code fetches or validates it (targeted search found no manifest.json fetch in wallet src), so conformance is untestable in-tree.
- Recommended: Implement/record a host manifest fetcher contract (HTTPS except localhost, origin-bound path) and qualify with hostile-manifest fixtures.
- Beads: bsv-j64p, bsv-j64p.106

## BRC-0116-R004 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 116 Wallet Permissions and Counterparty Trust
- Requirement: metanet.groupPermissions declares spendingAuthorization {amount, description}, protocolPermissions (Level 2 entries MUST include a specific counterparty; Level 1 entries MAY omit counterparty), basketAccess, and certificateAccess {type, verifierPublicKey, fields} following the BRC-73 GroupedPermissions interface.
- Rationale: Bend models the four resulting grant scopes exactly (ProtocolToken level/name/counterparty, BasketToken, CertificateFieldsToken, SpendingToken in pkgs/protocols/permissions.bend:177-182) and the engine builds matching operation scopes, but declaration parsing/validation (including the Level-2-counterparty MUST) lives in a host manifest layer that does not exist in-tree.
- Counterexample (hypothetical): Widened scope: a manifest Level 2 protocol entry omitting counterparty, or a Level 1 entry smuggling a counterparty restriction, is never parsed by Bend/wallet code sampled, so rejection depends entirely on an absent host parser.
- Recommended: Manifest schema validator + fixtures: L2 without counterparty rejected, L1 with counterparty handled per spec, unknown fields tolerated.
- Beads: bsv-j64p, bsv-j64p.106

## BRC-0116-R005 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 116 Wallet Permissions and Counterparty Trust
- Requirement: When encountering a permission-requiring operation the wallet MUST: (1) allow if a token already exists; else (2) fetch the manifest; (3) if not covered by groupPermissions trigger a one-off prompt; (4) filter out already-granted permissions via on-chain tokens; (5) present remaining permissions as one grouped prompt; (6) allow the triggering operation only if its specific permission is now satisfied, else trigger an individual prompt.
- Rationale: Bend implements step 1's decision core (valid token/event match authorizes, otherwise PromptRequired) and per-resource rechecks in the engine, but manifest fetch, coverage filtering and grouped presentation are host duties with no in-tree implementation sampled in Bend or the JS/native wallets. Partial by construction.
- Counterexample (hypothetical): Step-skipping bypass: a host that prompts for the group but allows the triggering operation without rechecking its specific item (step 6) would widen scope; Bend enforces the recheck only for its own operation scopes, not for host prompt orchestration.
- Recommended: Reference host flow tests: token-exists short-circuit, uncovered-operation one-off, already-granted filtering, triggering-item recheck.
- Beads: bsv-j64p, bsv-j64p.106

## BRC-0116-R006 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 116 Wallet Permissions and Counterparty Trust
- Requirement: The wallet MUST interpret metanet.counterpartyPermissions entries as Level 2 only; an entry MAY identify the protocol by non-empty protocolName or protocolID [2, name]; entries not resolving to a Level 2 declaration MUST be ignored; effective permission scope remains per-originator + per-counterparty with the concrete counterparty supplied at request time.
- Rationale: Decision-side semantics are implemented (Level-2-only name matching, per-origin+per-counterparty token checks in pact_complete), but declaration parsing/ignoring is host duty and the live JS/native wallets have no counterpartyPermissions handling at all (zero-hit targeted search).
- Counterexample (hypothetical): Declaration widening: a manifest entry with protocolID [1, name] or empty protocolName must be ignored; Bend's pact_name_of already never matches Level 1, but the host parser that builds pact_set from arbitrary JSON is absent/unverified.
- Recommended: Parser fixtures: [1,name] ignored, empty protocolName ignored, [2,name] accepted, concrete counterparty bound at request time.
- Beads: bsv-j64p, bsv-j64p.106

## BRC-0116-R007 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 116 Wallet Permissions and Counterparty Trust
- Requirement: Four permission types exist - DPACP protocol (scope protocolID, counterparty-aware at Level 2), DSAP spending (scope satoshi amount), DBAP basket (scope basket name), DCAP certificate (scope cert type+verifier+fields) - each supporting a renewal flag when re-requested after expiry/revocation.
- Rationale: Category/scope taxonomy is faithfully modelled in both Bend permission modules and enforced per operation. The renewal flag clause has no representation in Bend types (expiry/revocation are evaluated from token state instead), which is functionally close but not the specified flag; UI/host retention of renewal context is unimplemented in sampled wallets.
- Counterexample (hypothetical): Renewal-flag confusion: Bend grant/token types carry no renewal flag (Token{originator,expiry,scope}), so 'renewal after expiry/revocation' is indistinguishable from a fresh request in canonical state; only prompt-reason strings differ in the standalone evaluator.
- Recommended: Decide whether renewal is prompt-context only; if so, record host-contract wording and test expired-vs-revoked prompt labelling.
- Beads: bsv-j64p, bsv-j64p.106

## BRC-0116-R008 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 116 Wallet Permissions and Counterparty Trust
- Requirement: Wallets MUST decide from canonical permission state (valid unspent unexpired on-chain tokens, explicit one-time ephemeral grants for the current request, explicitly approved bounded session grants per 7.4.1); token-lookup caches MUST NOT be authoritative, on disagreement on-chain state wins, and revocation/renewal/spend events MUST invalidate affected cache entries immediately.
- Rationale: Bend's pure decision is deterministic over canonical supplied state and contains no cache, satisfying the equivalence requirement by construction for the Bend path. Session grants (7.4.1) are not implemented (see R031) and cache invalidation/commit serialization are host contracts, hence partial.
- Counterexample (hypothetical): Stale-cache replay: a host cache that keeps returning a revoked grant after revocation would authorize until Bend is given refreshed state; Bend has no cache layer to invalidate (correct-by-absence) but also no defence against a stale host-supplied grant list.
- Recommended: Host contract tests: revoke-then-reuse from cache, spend-then-reuse, renew-during-prompt races.
- Beads: bsv-j64p, bsv-j64p.106

## BRC-0116-R009 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 116 Wallet Permissions and Counterparty Trust
- Requirement: Protocol scope is protocolID [securityLevel 1|2, protocolName] plus counterparty ('self'|'anyone'|compressed key; empty string invalid): Level 2 requires counterparty and is per-originator+per-counterparty, Level 0 needs no check, Level 1 applies across counterparties once granted for the originator; empty counterparty is invalid, Level 2 prompts MUST display the counterparty compressed key, Level 1 SHOULD present app-only scope and Level 2 SHOULD present app+counterparty scope.
- Rationale: Level semantics and exact Level-2 counterparty binding are implemented in the production wallet evaluator (levels 0/1/2 only, Level 0 open, Level 1 counterparty-insensitive, Level 2 exact). Presentation duties (display key, app-only vs app+counterparty wording) are host UI with no in-tree prompt implementation sampled, and empty-string counterparty invalidity is enforced via typed CpSelf/CpAnyone/CpKey plus upstream validation rather than evaluator checks.
- Counterexample (hypothetical): Counterparty widening at Level 2 is statically prevented in the wallet evaluator (exact cp_eq), but the standalone protocols evaluator accepts any CpKey bytes (counterparty_bytes_ok checks bytes only, line 525-530); the 66-hex/on-curve gate exists only in the interface100 validation path that populates CpKey.
- Recommended: Negative fixtures: L2 wrong key, L2 'anyone' token misuse, empty counterparty, L1 token reused across counterparties (allowed) vs L2 (denied).
- Beads: bsv-j64p, bsv-j64p.106

## BRC-0116-R010 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 116 Wallet Permissions and Counterparty Trust
- Requirement: Protocol permission scope is binary (grant/deny, no amount); wallets MAY offer one-request or bounded session authorization without an on-chain token; wallets SHOULD issue protocol grants as non-expiring (expiry=0), and finite expiry SHOULD require explicit user/administrator intent.
- Rationale: Binary grant semantics and ephemeral one-request approvals (ApprovalEvent path) are implemented; bounded session authorization is absent (R031). Non-expiring default is host grant-minting policy - Bend honours whatever expiry the supplied token carries and its boundary (==now still valid) matches section 7.3 text.
- Counterexample (hypothetical): Expiry surprise: a host that mints finite-expiry grants by default re-prompts users repeatedly (spec's UX concern) or, worse, a host treating expiry==now as expired diverges from Bend's gt_nat semantics (expired iff expiry < now).
- Recommended: Grant-minting policy tests: default expiry=0, finite expiry only on explicit intent, session one-request path.
- Beads: bsv-j64p, bsv-j64p.106

## BRC-0116-R011 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 116 Wallet Permissions and Counterparty Trust
- Requirement: Action-label (resource) permissions carried via DPACP MUST be distinguished in prompts/lists/revocation from ordinary protocol use, showing exact label and apply-vs-list-vs-both scope (reading by label may include other apps' transactions); legacy [1,'action label <label>'] grants cover both operations and MUST NOT be reinterpreted narrower; narrower internal grants use 'admin label apply/list <label>' Level 1 DPACP identities that are not app-callable protocols; enforcement must be in the permission manager (prompt retitling alone insufficient), UI grouping must retain all distinct grant outpoints, and registry metadata never changes stored scope or adds wildcards.
- Rationale: Enforcement (not just prompt titles) exists in the Bend engine: distinct apply/list internal identifiers, broad-legacy compatibility, reserved-label denial, and denial-dominant composition are implemented and law-backed. Presentation, outpoint retention and revocation UI remain host duties with no sampled wallet implementation.
- Counterexample (hypothetical): Label-scope widening: interpreting a legacy broad grant as apply-only (or a narrow list grant as apply) would mis-scope; Bend's label_granted accepts broad for both and narrow per operation, matching the text, but an app request directly naming 'admin label apply x' as a protocol is blocked only via reserved-prefix rules in the crypto path, sampled at validation level.
- Recommended: Fixtures: broad grant permits list+apply, narrow list grant denies apply, admin-prefixed label as protocol denied, multiple labels retained for revocation.
- Beads: bsv-j64p, bsv-j64p.106

## BRC-0116-R012 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 116 Wallet Permissions and Counterparty Trust
- Requirement: Spending scope is {satoshis, optional lineItems[{satoshis, description}]} with outcomes one-time grant (current request only, no standing authorization), standing monthly authorization, or denial; prompts SHOULD itemize with separate network fee and total; wallets MUST treat descriptions as untrusted and compute/display authoritative amounts from structured numeric fields, never free-form text.
- Rationale: Authoritative-amount computation is a strength of the Bend path (amount from the actual draft being signed/created, checked U64). One-time vs standing outcomes map to ApprovalEvent vs SpendingToken grant paths. Line-item presentation, fee separation and description distrust in UI are host duties; live JS wallet reviewPayment shows fee/change/callerSatoshis sampled, without lineItems.
- Counterexample (hypothetical): Description spoofing (text claiming 10 sats while structured amount is 1,000,000) is neutralized in Bend because SpendOp derives from draft inputs, but lineItems themselves are not modelled anywhere in Bend (OperationScope.SpendOp{satoshis} only), so itemized/fee-separate presentation is entirely host-side and unverified.
- Recommended: Fixtures: description/amount mismatch rejected or displayed from structured fields; lineItems sum != total cases; fee itemization.
- Beads: bsv-j64p, bsv-j64p.106

## BRC-0116-R013 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 116 Wallet Permissions and Counterparty Trust
- Requirement: Spending tokens have no time expiry (always 0); spending is tracked per calendar month and the wallet must compare the originator's cumulative current-month spend plus the new request against the authorized monthly limit.
- Rationale: Cumulative checked arithmetic, debit-on-success-only, and originator filtering are implemented and law/fixture-backed (fixtures located, not executed). Calendar-month semantics cannot be verified in Bend because the ledger type has no timestamp/month - the host contract ('supply current month's ledger') carries the whole month boundary, and split-action safety depends on host atomic commit/serialization.
- Counterexample (hypothetical): Cap bypass via split actions: two concurrent signings evaluated against the same ledger snapshot could both pass under the cap (pure function, no lock); sequential split actions are correctly accumulated only if the host commits each returned ledger before the next call. Also stale-month ledger reuse by a forgetful host permanently blocks (fail-closed) rather than bypasses.
- Recommended: Concurrency/serialization qualification: N parallel signs against one snapshot capped in aggregate; month-rollover host tests; failed-sign no-debit fixture (present at line 174, unexecuted).
- Beads: bsv-j64p, bsv-j64p.106

## BRC-0116-R014 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 116 Wallet Permissions and Counterparty Trust
- Requirement: Basket permission is scoped by basket name, granted per basket (one basket's grant does not imply another's), covers insertion/listing/removal operations (distinct prompt policy per operation MAY be applied), and is binary with optional one-request/bounded-session authorization without an on-chain token.
- Rationale: Exact per-basket binding and all-resources composition (spend+labels+baskets require_both) are implemented in the engine, with fixtures present for the repaired create-output path. Per-operation prompt policy differentiation and session variants are host options not present in sampled wallets.
- Counterexample (hypothetical): Basket widening via unlisted paths: createAction outputs were historically unchecked (prior review repair, now enforced at 5243-5246); relinquish/listOutputs scopes are derived in policy_scope (5138-5141) but sampled only at scope-construction level, not end-to-end per operation in this audit.
- Recommended: End-to-end negatives per operation: listOutputs, relinquishOutput, internalize insertion, createAction output - ungranted and cross-basket cases.
- Beads: bsv-j64p, bsv-j64p.106

## BRC-0116-R015 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 116 Wallet Permissions and Counterparty Trust
- Requirement: Certificate scope is cert type + verifier public key + fields for selective disclosure (DCAP subset semantics: requested fields MUST be subset of granted fields; certType and verifier MUST match exactly, no fuzzy matching), while acquisition/listing/relinquishment use protocol-level (DPACP) checks; note grouped-manifest inclusion (6.3) instead uses exact field-set equality.
- Rationale: Subset-vs-exact distinction is correctly split: token lookup subset (both modules), grouped inclusion exact-set is a manifest-layer rule absent in-tree. Closed-vector laws cover subset/kextra/wrong-verifier; quantified laws for fields_covered composition were not located in sampled search, so evidence stays at inspected level.
- Counterexample (hypothetical): Field widening: requesting [name,email] against a [name] grant is rejected by subset semantics in both Bend evaluators (law-backed closed vectors); residual risk is the engine's double-decode of cert type (b64 then hex-or-empty, interface100:5143) silently producing empty type for malformed input, which then matches only empty-type grants - fail-closed in practice but sampled, not proven.
- Recommended: Quantified fields_covered laws (subset soundness/completeness, duplicates/order), malformed cert-type decode negatives, acquisition DPACP scope fixtures.
- Beads: bsv-j64p, bsv-j64p.106

## BRC-0116-R016 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 116 Wallet Permissions and Counterparty Trust
- Requirement: PACT is a separate trust layer from group permissions, established per originator+counterparty pair for Level 2 interactions through an application; a PACT for one counterparty through one app does not carry to another app; an operation MAY require both a group permission and an established PACT.
- Rationale: Separation and conjunctive enforcement (group grant AND complete PACT) are implemented in the engine decision path. Presentation wording (5.3/5.4 table duties) is host UI; live wallets implement neither layer beyond approval policy.
- Counterexample (hypothetical): Cross-app PACT carry-over: prevented in Bend because pact_complete requires token originator == requesting originator per protocol (protocols/permissions.bend:391-395); a host supplying another app's tokens under this origin would defeat it - host canonical-state duty (R008).
- Recommended: Cross-origin PACT reuse negatives; group-granted-but-no-PACT prompt fixture (present lines 164-165/196-197, unexecuted).
- Beads: bsv-j64p, bsv-j64p.106

## BRC-0116-R017 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 116 Wallet Permissions and Counterparty Trust
- Requirement: Routing is deterministic by request type and manifest declarations: Level 2 with counterpartyPermissions coverage -> PACT check/prompt; groupPermissions coverage -> filtered grouped prompt; Level 2 group entries sharing a counterparty MAY use a peer-grouped prompt; otherwise (uncovered or manifest unavailable) -> individual prompt. Reference strategy order: PACT -> peer-grouped -> grouped -> individual.
- Rationale: Bend emits the routing-relevant prompt kinds (pact_needed/individual/grouped in the standalone evaluator; PromptRequired in the engine) but the manifest-driven router itself - including strategy order and manifest-unavailable fallback - is host code that sampled wallets do not implement.
- Counterexample (hypothetical): Routing confusion: treating a Level 2 request as grouped (skipping PACT) when counterpartyPermissions covers it would grant peer access on app trust alone; Bend returns pact_needed only when the host-supplied pact_set/policy marks it (RequirePact) - routing inputs are host-controlled.
- Recommended: Routing matrix tests per request class x manifest state (covered/uncovered/absent), asserting prompt kind and order.
- Beads: bsv-j64p, bsv-j64p.106

## BRC-0116-R018 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 116 Wallet Permissions and Counterparty Trust
- Requirement: Establishing a PACT triggers only when all hold: grouped prompting enabled, counterparty-trust prompting enabled, request is protocol (not basket/certificate/spending), not privileged, Level 2, counterparty is a specific 66-char hex key (not self/anyone), and no PACT exists yet for originator+counterparty; then fetch counterpartyPermissions, compute relevant set, check valid tokens, present only missing protocols, and on grant create on-chain tokens per approved protocol with consistent subsequent state.
- Rationale: Conditions 3/5/6/7 and missing-protocol computation are implemented in pact_missing/pact_complete; conditions 1-2 (feature/policy flags), 4 (privileged exclusion) and token creation are host duties. Enabled-flag semantics therefore cannot be verified in Bend alone.
- Counterexample (hypothetical): Condition bypass: privileged Level 2 requests must never enter PACT/grouped flows, but Bend's pact_missing has no privileged flag - privilege is enforced upstream (validation/engine privilegedReason + host key routing sampled in interface100), so a host supplying a privileged op as ordinary CryptoOp could route it into PACT prompting instead of the privileged path.
- Recommended: Condition-matrix fixtures toggling each of the seven triggers, privileged L2 exclusion, token-creation-on-grant host tests.
- Beads: bsv-j64p, bsv-j64p.106

## BRC-0116-R019 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 116 Wallet Permissions and Counterparty Trust
- Requirement: PACT exists only when every protocol in the relevant Level 2 set (from counterpartyPermissions for this originator+counterparty) has a valid unexpired token; check order: self/anyone -> always true; no counterpartyPermissions -> true (no PACT needed); otherwise all-set-valid against canonical state -> true, else false.
- Rationale: Existence semantics (all-set-valid, self/anyone/no-declaration pass-through) are implemented decision-side and fixture-backed (unexecuted). The relevant-set computation from manifest declarations is host-side and absent in sampled wallets.
- Counterexample (hypothetical): Partial-set substitution: one valid Level 2 token must not satisfy a multi-protocol PACT; pact_complete quantifies over the whole supplied set, but a host supplying a truncated pact_set (e.g. only the requested protocol) collapses the check to that one protocol - canonical-set fidelity is host duty.
- Recommended: Host relevant-set fidelity tests (manifest change mid-relationship), expiry of one member revoking whole PACT, self/anyone pass-through fixtures.
- Beads: bsv-j64p, bsv-j64p.106

## BRC-0116-R020 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 116 Wallet Permissions and Counterparty Trust
- Requirement: If multiple requests simultaneously require establishing a PACT for the same originator+counterparty pair, wallets MUST apply one consistent permission decision to all affected requests.
- Rationale: Closely related to R025 serialization and §7.9 dedup. Bend guarantees each pure transition is atomic and deterministic given identical supplied state, but the MUST is inherently a host concurrency property with no in-tree lock/queue implementation sampled.
- Counterexample (hypothetical): Concurrent divergence: two simultaneous first-time Level 2 requests could each prompt (or worse, one grant + one denial from double prompts) if the host does not serialize; Bend's pure per-call evaluation cannot enforce cross-call consistency.
- Recommended: Host concurrency qualification: parallel same-pair PACT requests observe a single prompt/decision.
- Beads: bsv-j64p, bsv-j64p.106

## BRC-0116-R021 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 116 Wallet Permissions and Counterparty Trust
- Requirement: Whitelist bypass (where supported) MUST scope each entry to explicit counterparty key + protocol, MUST NOT treat 'self' or 'anyone' as whitelist targets, and SHOULD be limited to pre-vetted infrastructure counterparties (cf. 9.2: MUST NOT be user-extensible without explicit configuration).
- Rationale: The safety constraints are implemented and quantified-law-backed in the standalone evaluator - the strongest-evidenced clause in this audit at inspection level. It remains partial because the evaluator has no production caller in sampled paths (engine decision uses grants/events/PACT, not whitelist) and live wallets expose no whitelist.
- Counterexample (hypothetical): Scope widening via a whitelist entry stored as (CpAnyone, name) or Level 1 protocol: statically excluded by is_explicit_key && level==2 gate in decide_whitelist_protocol (475-477); residual risk is host-side whitelist provisioning, not the evaluator.
- Recommended: Whitelist provisioning audits + negatives: self/anyone/L1 entries, wrong-key/wrong-protocol entries, user-extensibility requiring explicit config.
- Beads: bsv-j64p, bsv-j64p.106

## BRC-0116-R022 — INDETERMINATE / HOST_CONTRACT
- BRC: 116 Wallet Permissions and Counterparty Trust
- Requirement: Wallets MAY expose user trust settings for registry/certifier selection (model defined by BRC-68, out of scope here); optional registry descriptions (BRC-184) never constitute a permission grant or certificate-issuer endorsement and do not change the permission lifecycle.
- Rationale: Explicitly out-of-policy-scope for BRC-116 beyond the negative rule (registry != grant/endorsement). Bend's extension registry (BRC-98/99/123 schemes) is a different mechanism and correctly gates only p-scheme recognition. No trust-settings UI exists in sampled wallets to assess; conservative INDETERMINATE with NON_FORMAL rationale: the clause defines product/policy surface, not a decidable predicate.
- Counterexample (hypothetical): Registry-to-grant confusion: treating a BRC-184 description or trusted-certifier listing as a DCAP/DPACP grant would mint authority from metadata; no such conversion was found in Bend sampled code (registry checks are extension-scheme recognition, permissions.bend:736+), but host UI behaviour is untested.
- Recommended: Host UI audit: trust/registry screens cannot create grants; BRC-68 certifier-selection fixtures (separate allocation).
- Beads: bsv-j64p, bsv-j64p.106

## BRC-0116-R023 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 116 Wallet Permissions and Counterparty Trust
- Requirement: Wallets MUST enforce checks before executing protected operations at runtime: normalize originator, allow admin originator, deny non-admin access to admin/p-prefixed reserved namespaces, MAY allow via category policy/whitelist, otherwise decide from canonical state (valid token allows, expired triggers renewal, missing requires explicit user decision via PACT/grouped/individual flows), and denial MUST fail with ERR_PERMISSION_DENIED.
- Rationale: This is the best-implemented clause in Bend: validation precedes policy, scopes derive from actual arguments/drafts, reserved/empty-origin guard, canonical grants/events/ledger decision, PACT conjunction, denial-dominant resource composition, ERR_PERMISSION_DENIED gating, zero state mutation on error (prior-review driver record at older revision; fixtures present here, unexecuted). Normalization/admin-authenticity and category policy remain host inputs, and the JS runtime default-approval contradiction is recorded separately under R038.
- Counterexample (hypothetical): Reserved-namespace bypass via seekPermission=false or category policy: engine orders reserved checks inside decide_request (request_guard before decide) and respect_seek only converts prompts to denials in the wallet path; the standalone evaluator's seeking_disabled grant (508-513) is unreachable from execute_with_policy (see R027), so no production bypass was traced - labelled hypothetical for host policy paths.
- Recommended: End-to-end dispatch negatives per method family (crypto/actions/queries/certs) asserting no state/ledger mutation on deny/prompt at current revision (driver exists; re-run retained record needed).
- Beads: bsv-j64p, bsv-j64p.106

## BRC-0116-R024 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 116 Wallet Permissions and Counterparty Trust
- Requirement: Grouped prompt fires only when grouped prompting is enabled, manifest with groupPermissions is available, the request is included (protocol exact protocolID + exact L2 counterparty / L1 by protocolID, empty counterparty invalid, privileged never included; basket exact name; certificate certType+verifier+fields exact-set equality, privileged never included; spending matches any declared spendingAuthorization regardless of amount), and at least one declared permission is ungranted; otherwise a non-grouped path MUST be used.
- Rationale: Bend enforces the token-layer halves (exact protocol/basket, subset certificate fields for DCAP lookup, cumulative spending) but grouped-trigger conditions, manifest availability, privileged exclusion and exact-set inclusion are manifest/host logic with no implementation sampled in Bend or live wallets.
- Counterexample (hypothetical): Inclusion widening: subset field matching at grouped-inclusion time (instead of required exact-set) would pull a narrower manifest entry into a broader request; Bend token matching is subset (correct layer) but no inclusion checker exists in-tree to verify the stricter layer.
- Recommended: Inclusion-rule fixture matrix per type incl. privileged exclusion and spending-regardless-of-amount, at host manifest layer.
- Beads: bsv-j64p, bsv-j64p.106

## BRC-0116-R025 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 116 Wallet Permissions and Counterparty Trust
- Requirement: A grouped request bundles protocol/basket/certificate permissions plus at most one spending authorization; users may selectively approve items; the triggering operation MUST be allowed only if its specific required permission was approved; grouped prompting MUST be deterministic under concurrency (a request arriving during an active grouped flow for the same originator observes that flow's final decision before any additional prompt).
- Rationale: The allow-only-if-triggering-approved invariant is enforced decision-side (require_both composition over spend/labels/baskets; policy_scope per method). Prompt bundling, selective approval capture and cross-request serialization are host duties (cf. R020).
- Counterexample (hypothetical): Selective-approval bypass: approving one grouped item while the triggering item is unchecked/unapproved must fail the operation; Bend enforces this per-resource, but grouped prompt state machines (which items exist, concurrency queueing) are host code with no sampled implementation.
- Recommended: Grouped-flow host tests: partial approval matrix (trigger denied/approved x others), concurrent same-origin requests single-decision.
- Beads: bsv-j64p, bsv-j64p.106

## BRC-0116-R026 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 116 Wallet Permissions and Counterparty Trust
- Requirement: Peer-grouped flow fires only when grouped prompting is enabled, the request is a Level 2 protocol permission, the manifest has matching Level 2 entries for the same counterparty, and at least one is ungranted; the prompt contains only Level 2 protocols for that single counterparty (no basket/certificate/spending items), otherwise another applicable path is used.
- Rationale: Decision substrate exists (single-counterparty PACT prompts, prompt-kind reasons), but peer-grouped trigger/content rules are manifest/host prompt logic absent from sampled Bend and wallet surfaces.
- Counterexample (hypothetical): Prompt-content widening: smuggling basket/spending items into a peer-grouped (peer-trust) prompt would obtain peer consent for unrelated resources; no prompt builder exists in-tree to audit.
- Recommended: Peer-grouped content fixtures: L2-only single-counterparty payloads, multi-counterparty splitting, fallback to grouped/individual.
- Beads: bsv-j64p, bsv-j64p.106

## BRC-0116-R027 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 116 Wallet Permissions and Counterparty Trust
- Requirement: Wallet policy controls MAY enable/disable prompting per operation category but MUST NOT broaden permission scope, bypass explicit denial handling, or weaken user-driven consent guarantees.
- Rationale: Production engine behaviour satisfies the MUST_NOT (seek=false denies; explicit ApprovalEvent denial and PactDeny-style decisions cannot be overridden by prompt suppression). The standalone evaluator's ordering is a documented latent risk if reused as a production decider (Capability 23 exposes the module graph), hence partial rather than satisfied.
- Counterexample (hypothetical): Policy broadening (hypothetical, unreachable helper): Perms.decide with seeking_disabled=true grants even a PactDeny Level 2 peer request (decide_seeking precedes decide_pact_deny); execute_with_policy cannot reach this (wallet evaluator has no such grant), and section 6.2 expressly MAYs category-policy allowance, so this is recorded as a latent helper flaw, not a production contradiction.
- Recommended: Either reorder decide_seeking after PactDeny in protocols/permissions.bend or mark the evaluator non-production; add law: seeking_disabled never overrides PactDeny/reserved.
- Beads: bsv-j64p, bsv-j64p.106

## BRC-0116-R028 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 116 Wallet Permissions and Counterparty Trust
- Requirement: Where persistency is used, tokens are encrypted PushDrop outputs in dedicated admin baskets (admin protocol-permission/basket-access/certificate-access/spending-authorization) with all fields encrypted (observer cannot learn scope/expiry/originator); field schemas are DPACP 6 [originator, expiry, privileged, securityLevel, protocolName, counterparty], DBAP 3 [originator, expiry, basketName], DCAP 6 [originator, expiry, privileged, certType, fields(JSON), verifier], DSAP 2 [originator, authorizedAmount] with no expiry field; DPACP tokens MUST NOT be created for Level 0.
- Rationale: Section 7 persistence is MAY-based ('Wallets MAY persist'), so absence is not itself a violation; the in-memory Bend model matches scope/expiry/originator semantics but omits privileged and all wire/encryption/basket machinery (targeted search: zero hits for the admin basket names in pkgs/adapters/cli). Live wallets likewise have no token persistence (approval-policy state only, sampled).
- Counterexample (hypothetical): Plaintext/privileged-flag loss: Bend's token model drops the privileged field and never serializes tokens, so a host mapping Bend grants 1:1 to PushDrop fields must re-derive privileged from elsewhere; Level 0 tokens are harmless in Bend (level0_open authorizes regardless) but MUST NOT be minted per spec - minting is host-side.
- Recommended: Host token-store qualification: encryption owner-only, basket names, field round-trips incl. privileged, no L0 minting, observer-privacy review.
- Beads: bsv-j64p, bsv-j64p.106

## BRC-0116-R029 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 116 Wallet Permissions and Counterparty Trust
- Requirement: expiry=0 never expires; expiry>0 is compared to current UNIX seconds (expired iff expiry < now) and triggers renewal rather than a new request; wallets SHOULD default expiry=0 with finite expiry only as explicit opt-in; DSAP tokens always have expiry 0 (calendar-month enforcement instead).
- Rationale: Comparison semantics and DSAP-zero rule are exactly implemented in the standalone evaluator and reused via Perms.token_valid in the wallet evaluator. Renewal triggering is prompt-kind deep only (expired tokens simply do not match, yielding PromptRequired); renewal-vs-new distinction and replacement minting are host duties (R034).
- Counterexample (hypothetical): Boundary/clock skew: a host clock ahead of real time expires grants early (fail-closed prompts); a host clock behind extends finite grants - Bend compares against supplied Nat now with no monotonicity/clock-trust checks possible in pure code.
- Recommended: Expiry boundary fixtures (expiry == now-1/now/now+1, 0), DSAP non-zero expiry token rejected, host clock source contract.
- Beads: bsv-j64p, bsv-j64p.106

## BRC-0116-R030 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 116 Wallet Permissions and Counterparty Trust
- Requirement: On approval the wallet applies the approved scope, creates/renews the on-chain token unless ephemeral, and subsequent checks MUST reflect new state; variants are individual, grouped-subset, and PACT (tokens per approved Level 2 protocol); ephemeral:true grants create no token and authorize only the current request with no persistent record.
- Rationale: Decision-side grant application (event one-time authorization, token match thereafter, PACT token-set semantics) is implemented; token creation/renewal and ephemeral freshness are host duties. The unused nonce field is a concrete design gap worth recording, short of a production contradiction because events are host-attested fresh inputs by contract.
- Counterexample (hypothetical): Stale ephemeral replay: the same ApprovalEvent (same origin/op, possibly reused nonce) supplied twice authorizes two spends and bypasses the DSAP token path (event decision precedes grant check in decide_wallet_step3); Bend relies on the host contract to supply only fresh per-call events (permissions.bend:1043-1045) and records spend in the ledger, but contains no replay defence of its own.
- Recommended: Consumed-nonce/event-freshness state in host (and ideally Bend) tests: replayed identical event second spend denied; concurrent ephemeral reuse.
- Beads: bsv-j64p, bsv-j64p.106

## BRC-0116-R031 — INDETERMINATE / HOST_CONTRACT
- BRC: 116 Wallet Permissions and Counterparty Trust
- Requirement: If offered, Allow once / Allow for this wallet session / Remember MUST be distinct choices disclosing actual scope, expiry, revocation control and token fees; session grants MUST be explicitly approved, originator-scoped, separate from token caches, preserve level/counterparty/key-root/basket/certificate-field scopes, enforce finite disclosed lifetime + bounded storage, invalidate on lock/logout/profile-network replacement/revocation (session cannot outlive trusted wallet lifecycle), cap at reference 30 min/1,024 entries (non-spending non-privileged), never mint tokens or silently fall back to paid persistence, and disclose whether the triggering operation was already allowed if saving fails.
- Rationale: Session grants are MAY-offer; conditional MUSTs cannot be assessed against a feature that sampled searches did not find in Bend, consumer adapters, or the JS/native wallets. Recorded INDETERMINATE (not VIOLATED/UNIMPLEMENTED-as-failure) with the exact gap: no session state type, caps, or invalidation hooks exist to trace. Rationale substantive per methodology for host-dependent deferral of this clause.
- Counterexample (hypothetical): Session overreach (conditional): a future host session cache keyed only by originator (dropping counterparty/level/field scope) or outliving lock/logout would widen grants silently; no such implementation was found in Bend or sampled wallets, so this is a forward-looking hypothetical, not a finding.
- Recommended: If/when session grants land: qualification suite for caps (30min/1024), lock/logout/profile invalidation, scope preservation, no-mint/no-paid-fallback, save-failure disclosure.
- Beads: bsv-j64p, bsv-j64p.106

## BRC-0116-R032 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 116 Wallet Permissions and Counterparty Trust
- Requirement: Denial rejects the triggering operation with ERR_PERMISSION_DENIED, enforced deterministically with no silent fallback or degradation; applications SHOULD treat denial as an expected state.
- Rationale: Bend denial semantics are deterministic and fail-closed (denial-dominant composition, seek=false turns prompt into denial, errors preserve state). The verdict stays PARTIAL rather than VIOLATED here because the contradicted surface is isolated and fully recorded under R038's never-implicitly-granted clause; cross-surface consistency is still incomplete.
- Counterexample (hypothetical): Denial bypass on the JS wallet surface: WalletRuntime's default approval (wallet_runtime.mjs:360) converts what should be prompt/deny into authorized without any user decision - see R038 VIOLATED record for the never-implicit-grant clause; Bend path itself has no fallback (prompt/deny both leave state unchanged, engine gate).
- Recommended: Denial-determinism tests per surface (Bend dispatch, JS runtime with/without approval policy, native approval timeout).
- Beads: bsv-j64p, bsv-j64p.106

## BRC-0116-R033 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 116 Wallet Permissions and Counterparty Trust
- Requirement: Permissions MUST be revocable at any time via wallet UI; revocation MUST spend the on-chain token with no replacement (leaving nothing in the admin basket), supporting individual, batch, and full-originator (optionally type-filtered) revocation; revoked permissions MUST be enforced immediately and the next triggering operation re-prompts.
- Rationale: Enforcement immediacy is exact in Bend's model (revoked flag short-circuits matching in both grant and PACT paths). The normative spend-the-UTXO mechanics, UI, and batch/full-originator operations have no in-tree implementation sampled (no token store exists), hence partial.
- Counterexample (hypothetical): Revocation lag: a host that spends the token on-chain but delays refreshing supplied grant state (or a cache, R008) leaves a window where the revoked grant still authorizes in Bend; the spend-no-replacement property itself is entirely host transaction code.
- Recommended: Host revocation qualification: spend-no-replacement observable on-chain, immediate deny on next call, batch/full-originator coverage, cache invalidation.
- Beads: bsv-j64p, bsv-j64p.106

## BRC-0116-R034 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 116 Wallet Permissions and Counterparty Trust
- Requirement: On finding an expired token the wallet MUST run renewal (not a fresh request): treat as renewal of previously granted scope; on grant invalidate the expired token and create a replacement with updated validity; on denial reject the operation.
- Rationale: Expired-token non-matching and denial-on-refusal are enforced decision-side. The renewal flow semantics (scope continuity, invalidation+replacement atomicity) are host token-lifecycle duties with no implementation sampled; Bend types carry no renewal flag (R007).
- Counterexample (hypothetical): Renewal-as-fresh widening: a host that re-prompts scope from the current request instead of the expired token's scope could widen scope at renewal; Bend cannot detect this because expired tokens simply stop matching and the prompt content is host-built.
- Recommended: Renewal qualification: expired-scope continuity, replacement atomicity (no double-valid window), denial rejection, revoked-vs-expired distinction.
- Beads: bsv-j64p, bsv-j64p.106

## BRC-0116-R035 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 116 Wallet Permissions and Counterparty Trust
- Requirement: Caches MAY optimize but are never authoritative; every allow/deny MUST be equivalent to canonical-state evaluation (3.4); wallets SHOULD avoid duplicate prompts for concurrent same-scope requests with a strategy preserving scope correctness and decision consistency.
- Rationale: Bend contains no cache, so equivalence holds by construction on the Bend path and dedup is correctly out-of-scope for pure code. Host caching/dedup implementations were not found in sampled wallets beyond approval-policy callbacks; the SHOULD-level dedup is therefore unassessed in live surfaces.
- Counterexample (hypothetical): Cache/dedup divergence: a dedup keyed too coarsely (origin only) could apply one operation's approval to a different scope/counterparty; Bend's exact op_eq event matching prevents this decision-side, but host dedup keys are unaudited (no implementation sampled).
- Recommended: Host cache-equivalence differential tests (cache on/off outcomes identical incl. revocation/expiry/spend races).
- Beads: bsv-j64p, bsv-j64p.106

## BRC-0116-R036 — INDETERMINATE / HOST_CONTRACT
- BRC: 116 Wallet Permissions and Counterparty Trust
- Requirement: Applications MUST NOT declare Level 1 protocols in counterpartyPermissions (silently dropped) nor include misleading/inconsistent numeric claims in permission descriptions; applications SHOULD serve valid W3C manifests with name/short_name/icons and declare group+counterparty permissions; wallets SHOULD display manifest name in prompts/dashboard with domain fallback.
- Rationale: Mostly application-side guidance (SHOULD serve/declare) plus a MUST_NOT on misleading claims whose enforcement is the wallet scan in R037. Bend's decision layer is immune (structured amounts only); sampled wallets have no manifest display to assess. Conservative INDETERMINATE.
- Counterexample (hypothetical): Misleading numeric description (claims 500 sats, requests 500,000): Bend ignores descriptions entirely in decisions (amounts from structured fields/drafts), but no wallet prompt was found that displays/scans them, so the MUST_NOT is app-conduct guidance rather than enforceable wallet behaviour in-tree.
- Recommended: App-side conformance lint fixtures (misleading numerals, L1 in counterpartyPermissions) at host manifest layer.
- Beads: bsv-j64p, bsv-j64p.106

## BRC-0116-R037 — INDETERMINATE / UNIMPLEMENTED
- BRC: 116 Wallet Permissions and Counterparty Trust
- Requirement: Wallets SHOULD scan manifest-sourced permission descriptions for malicious/deceptive/inconsistent wording, at minimum detecting satoshi amounts in text that conflict with structured requested/authorized numeric values, and SHOULD clearly warn users before approval when suspicious wording is detected.
- Rationale: SHOULD-level defence-in-depth with no implementation found in any sampled surface (Bend has no manifest text; JS/native wallets have no manifest fetch). Because it is SHOULD and absence rests on targeted searches, verdict is INDETERMINATE with UNIMPLEMENTED status rather than a failure claim. Bend's structured-amount decisions bound the blast radius to consent integrity.
- Counterexample (hypothetical): Deceptive-description approval: a manifest stating a low amount in prose while structured fields request more reaches a hypothetical host prompt unscanned; Bend decisions use structured amounts (R012) so funds follow the true structured scope, but user consent is obtained under false prose.
- Recommended: Host manifest scanner: numeral-vs-structured conflict detection with warning UX; fuzz deceptive-description corpus.
- Beads: bsv-j64p, bsv-j64p.106

## BRC-0116-R038 — VIOLATED / CONTRADICTION
- BRC: 116 Wallet Permissions and Counterparty Trust
- Requirement: Permissions MUST never be implicitly granted and all decisions MUST be user-driven; revoked permissions enforced immediately; permission data isolated per originator; manifest fetches HTTPS-only (localhost excepted) and restricted to the origin's manifest.json; whitelists not user-extensible without explicit config; trusted-certifier keys match compressed-key regex; token fields encrypted owner-only; admin/p-prefixed protocol/basket/label names reserved from non-admin originators; 'default' basket reserved; PACT counterparties validated as 66-char hex compressed keys.
- Rationale: Grouped clause: most invariants are Bend-enforced (reserved admin/p/default namespaces, per-origin isolation, revoked-immediate, 66-hex counterparties via interface100 validation, certifier-key shape via certificate validation sampled under R015/R022), manifest/token-encryption items are host duties (R003/R028/R037). One clause is statically contradicted on a reachable JS-wallet production entrypoint: implicit authorization by default. Static inspection of the constructor + gate + export proves the bypass without execution; shipped recipes mitigate but do not remove the fail-open default from the public class.
- Counterexample (static_contradiction): Static contradiction (JS wallet surface): new WalletRuntime({store, keys, chain}) with approval omitted sets this.approval = {authorize: () => 'authorized'} (wallet_runtime.mjs:360), so _requireApproval (464-470) authorizes payment creation/signing, internalize, list and message paths with no user decision and no origin check - a direct violation of 'Permissions MUST never be implicitly granted / all decisions MUST be user-driven' for any host using the publicly exported class directly (index.mjs:1). Shipped recipes (browser_extension/companion_signer/node_desktop) pass createApprovalPolicy and are not affected; Bend engine path is not affected.
- Recommended: Fix constructor default to deny/fail-closed and add regression test: WalletRuntime without approval rejects _requireApproval-gated ops; re-audit recipes (unaffected).
- Beads: bsv-j64p, bsv-j64p.106

## BRC-0116-R039 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 116 Wallet Permissions and Counterparty Trust
- Requirement: Informative reference behaviour: WalletPermissionsManager wraps the BRC-100 interface intercepting every method call, manages tokens via createAction/signAction (optionally encrypting metadata), and supports P-modules (onRequest transforms/throws before the wallet, onResponse after; registration via permissionModules keyed by scheme, unregistered p-schemes throw; p <moduleId> <payload> routing for baskets/protocols/labels with forward onRequest and reverse onResponse chaining; P-paths do not acquire ordinary token authorization by dispatch alone).
- Rationale: Section is explicitly informative ('not normative'), so MUSTs inside it (module interface) are assessed as reference-behaviour definitions only. Bend implements the fail-closed registry substrate and the engine intercepts before dispatch (validation -> policy -> execution, R023); the JS approval_policy is a narrower manager analogue (origin allowlist, basket denylist, spend threshold, prompt callback) without P-module chaining, token lifecycle, or metadata encryption sampled anywhere.
- Counterexample (hypothetical): P-module auth conflation: dispatching a p-scheme operation must not by itself grant ordinary DPACP/DBAP authorization; Bend fails closed on unknown extensions, but a registered module's semantic validation is host code (companion/BTMS-style modules not in sampled wallets), so bypass semantics are untestable in-tree.
- Recommended: Host P-module qualification (per BRC-98/99/111 allocations): registration failure, chaining order, bypass/non-bypass authorization cases.
- Beads: bsv-j64p, bsv-j64p.106

## BRC-0116-R040 — INDETERMINATE / UNIMPLEMENTED
- BRC: 116 Wallet Permissions and Counterparty Trust
- Requirement: Wallets MUST support both metanet (preferred) and legacy babbage manifest namespaces during transition: check metanet first, fall back to babbage treated as metanet without schemaVersion, and log a deprecation warning; the namespace is deprecated, wallets SHOULD keep supporting it until a future removal, and applications SHOULD migrate (rename namespace, add schemaVersion 1, W3C fields, metanet.trust).
- Rationale: Compatibility MUST is unimplemented in every sampled surface because no manifest consumer exists at all (R003). This is an interop/availability gap rather than a security contradiction: without grouped declarations wallets prompt individually, which section 3.2 expressly permits. Verdict INDETERMINATE (absence by targeted zero-hit search, SHOULD-continue tail) rather than VIOLATED.
- Counterexample (hypothetical): Legacy-only app (babbage.groupPermissions) receives no grouped prompts anywhere sampled - falls back to individual prompts (availability loss, not a security bypass); if a future host checks babbage before metanet an attacker-controlled legacy block could shadow current declarations.
- Recommended: Manifest-layer fixtures: metanet present, babbage-only fallback with deprecation log, both-present precedence, trust rename.
- Beads: bsv-j64p, bsv-j64p.106

## BRC-0119-R004 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 119 SubTree Unified Merkle Path (STUMP) Format
- Requirement: Tree height calculation: pad n leaves to the next power of two; treeHeight = log2(nextPowerOfTwo(n)) (2 leaves -> 1, 3-4 -> 2, 5-8 -> 3, 10 -> 4); the root at level treeHeight is never encoded.
- Rationale: The 2..2^64 leaf range maps to Bend's 1..64 acceptance and the root-never-encoded rule holds structurally. The n=1/formula edge and the absence of a height-from-count function keep this partial; conservative scoring treats the edge as unresolved ambiguity, not contradiction.
- Counterexample (hypothetical): Hypothetical spec-edge: a one-transaction subtree gives treeHeight 0 by the stated formula (root = the txid, no levels), but check_height rejects 0 as BadHeight. Whether height 0 is legal is AMBIGUOUS in the text (table says max 64 only; examples start at 2 leaves), so this is not scored VIOLATED.
- Recommended: Upstream clarification or local documented profile for n=1 (height 0 vs minimum-1 encoding).; Height-calculation fixture table (n=2,3,4,5,8,9,16) at builder level if a builder is added.
- Beads: bsv-j64p, bsv-j64p.109

## BRC-0119-R005 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 119 SubTree Unified Merkle Path (STUMP) Format
- Requirement: Duplicate handling: padding positions beyond the real transaction count in a non-power-of-two subtree are encoded flags 0x01 with no hash following; a verifier encountering 0x01 duplicates the current working hash instead of reading a sibling.
- Rationale: Verifier-side duplicate semantics are inherited intact from the BRC-74 codec/reducer, but the STUMP-specific obligation to *produce* 0x01 padding marks lives in the missing builder (R006), so the end-to-end clause is only partially discharged in this module.
- Counterexample (hypothetical): Hypothetical builder-side failure: a producer emitting a fabricated 32-byte hash for a padding sibling (flags 00) folds to a wrong subtree root and fails downstream root comparison — Bend parsing cannot distinguish it from a real sibling, by design of the shared encoding.
- Recommended: Builder fixture with non-power-of-two subtree (e.g. 3 and 5 leaves) showing 0x01 marks and correct root.
- Beads: bsv-j64p, bsv-j64p.109

## BRC-0119-R006 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 119 SubTree Unified Merkle Path (STUMP) Format
- Requirement: Building a STUMP: pad leaves to next power of two and build the SHA256d tree; per level include registered txids with flags 0x02 at level 0, each tracked index's sibling (index XOR 1) with flags 0x01 if beyond the real count else 0x00 (0x02 if also a registered txid at level 0), advance index = index/2, and sort leaves by offset.
- Rationale: Building blocks (generic tree/path extraction, level serializer) exist, but the specified STUMP construction algorithm — the producer half of the format — is unimplemented in Bend. Conservative PARTIAL: producible by hosts, not discharged in-repo.
- Counterexample (hypothetical): No producer counterexample can be constructed in Bend because no builder exists; the gap is absence, assessed as PARTIAL via generic tree building blocks rather than a demonstrated mis-encoding.
- Recommended: Add a checked builder from txid list + registered indices with fixtures for 2/3/5-leaf subtrees (byte-exact vs independent oracle).; Cross-check builder output against the Go merkle-service stump encoder cited by the BRC.
- Beads: bsv-j64p, bsv-j64p.109

## BRC-0119-R007 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 119 SubTree Unified Merkle Path (STUMP) Format
- Requirement: Verifying a STUMP: for each registered level-0 txid walk all levels, taking sibling at offset XOR 1 (duplicating working hash on flags 0x01), hashing sha256d in offset-parity order, shifting offset /= 2 per level, until the final workingHash equals the known subtree merkle root.
- Rationale: The prescribed walk exists as the shared BRC-74 reducer and composition+reduction evidences it end-to-end for block roots, but there is no dedicated STUMP-to-subtree-root verification entry point, so §Verifying is discharged only by host composition.
- Counterexample (hypothetical): Hypothetical misuse: verifying only parse success (deserialize_checked Done) and treating the STUMP as proven — source inspection shows parse performs no folding, so a syntactically valid STUMP with wrong siblings passes parse and fails only at root comparison.
- Recommended: Add verify_against_subtree_root (Stump, txids, expected root) or a fixture demonstrating the Bump-wrap composition.; Negative fixture: valid-shape STUMP with one sibling byte flipped must fail root equality.
- Beads: bsv-j64p, bsv-j64p.109

## BRC-0119-R008 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 119 SubTree Unified Merkle Path (STUMP) Format
- Requirement: Merging STUMPs from the same subtree: verify equal treeHeight (and blockHash when present), collect all leaves per level, deduplicate by offset preferring TxID=true leaves (flags 0x02), and sort merged leaves by offset.
- Rationale: The algorithmic core (level-wise merge + revalidation) exists for BUMP, but the STUMP-specific merge contract (height/trailer equality, TxID preference, sorted output as a Stump) is absent from stump_wire.
- Counterexample (hypothetical): Hypothetical: merging STUMPs from different subtrees via the generic Bump wrap with an arbitrary common height could produce a combined record whose only guard is downstream root equality; no Bend STUMP merge rejects mismatched trailers or heights as the section prescribes.
- Recommended: Add merge_stumps with height/trailer gates and 0x02-preference fixtures (conflicting flags at same offset).
- Beads: bsv-j64p, bsv-j64p.109

## BRC-0119-R009 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 119 SubTree Unified Merkle Path (STUMP) Format
- Requirement: STUMPs are self-delimiting: multiple encoded STUMPs can be concatenated into one byte stream and a receiver can parse them sequentially by reading each header and levels in order.
- Rationale: The encoding is indeed self-delimiting and single parses are exact, but the sequential receiver the section describes is not implemented or exposed in Bend; hosts must slice externally.
- Counterexample (hypothetical): Hypothetical-by-design: two no-trailer STUMPs concatenated parse as one STUMP plus >32 trailing bytes (Trailing) under deserialize_checked; self-delimitation is true of the encoding but no Bend receiver is provided.
- Recommended: Expose a parse_prefix/consumed-length or parse_stream function with a two-STUMP concatenation fixture (including trailer ambiguity case).
- Beads: bsv-j64p, bsv-j64p.109

## BRC-0119-R010 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 119 SubTree Unified Merkle Path (STUMP) Format
- Requirement: Callback delivery: STUMPs are delivered in a JSON payload ({txids, status, stumpData base64, blockHash}) where stumpData concatenates multiple STUMPs before base64, and the payload blockHash provides block context whether or not the STUMP carries a trailer (the trailer duplicates it when known at construction).
- Rationale: The section describes a typical deployment pattern (MAY-strength delivery), not a binary-format MUST. Bend intentionally stops at the binary codec; the JSON/base64/callback layer is a host contract with one concrete trap (payload-vs-trailer block hash disagreement) left to the host.
- Counterexample (hypothetical): Hypothetical delivery confusion: a callback whose payload blockHash disagrees with a STUMP trailer (or with the eventual block) cannot be detected by any Bend code today; consumers must compare explicitly.
- Recommended: Host-side callback fixture: payload blockHash != trailer must be rejected by the receiving service; document the check wherever STUMP delivery is consumed.
- Beads: bsv-j64p, bsv-j64p.109

## BRC-0119-R011 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 119 SubTree Unified Merkle Path (STUMP) Format
- Requirement: Composing a full BUMP: verify the STUMP against the known subtree root, obtain the subtree-root-to-block-root path, and concatenate levels adjusting offsets for the subtree's slot in the block, yielding a standard BRC-74 BUMP for full SPV verification; a carried block-hash trailer is the SHA256d hash of the containing block.
- Rationale: Slot/offset/height binding in composition is implemented and closed-vector pinned (including the subtree-slot boundary that rejects out-of-slot offsets), and the output correctly feeds BRC-74 SPV. It remains PARTIALLY because (a) block-hash trailer binding is statically absent in compose, (b) output is unvalidated by design, and (c) only closed vectors evidence the shift arithmetic. Not VIOLATED: the core composition the section prescribes works, and trailer checking is host-side metadata validation rather than a stated compose-time MUST in the text.
- Counterexample (static_contradiction): Static gap by inspection: compose destructures Stump{tree_height, levels, trailer} but trailer plays no role in compose.height/finish — two STUMPs differing only in BlockTrailer (one correct, one arbitrary) compose to the identical BUMP. The section defines the trailer as the containing block's hash, so a consumer trusting trailer-without-check can be misled about block association even though final SPV root binding remains sound.
- Recommended: Add optional expected-block-hash parameter to compose (reject mismatched BlockTrailer) or a dedicated bind_trailer check with fixture.; Quantified law for compose offset shifting over jj/S/B domains, or property fixtures across slot boundaries.; Document 'compose does not validate trailer or roots' at the library capability note.
- Beads: bsv-j64p, bsv-j64p.109

## BRC-0140-R001 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 140 Threshold Key Sharing and Backup via Shamir's Secret Sharing Scheme
- Requirement: A secp256k1 private key is split into m shares such that any n of them (2 <= n <= m) reconstruct the original key, while any fewer than n shares reveal nothing about it.
- Rationale: The threshold construction and the fewer-than-n refusal are implemented in pure Bend and fixture-designed, but secrecy below threshold and reconstruction for arbitrary valid inputs are not proved, and the capability is not exposed on library, CLI, C/JS, or wallet surfaces.
- Counterexample (hypothetical): Hypothetical distinguishing case: fewer-than-n shares plus the known reduction bias in random_word/reduce_digest (single subtraction mod p, values below 2^32+977 doubly weighted) leak a negligible but non-zero amount, breaking a literal information-theoretic reading. No concrete distinguishing share set was constructed.
- Recommended: Execute conformance/fixtures/recovery/threshold.mjs at HEAD and retain the report naming the revision.; Add quantified split/reconstruct roundtrip and below-threshold rejection laws over the stated domain, or record the fixture strategy as the accepted evidence tier.
- Beads: bsv-j64p, bsv-j64p.129

## BRC-0140-R004 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 140 Threshold Key Sharing and Backup via Shamir's Secret Sharing Scheme
- Requirement: Share x-coordinates MUST be distinct and non-zero, generated from a single 64-byte CSPRNG master seed via x=HMAC-SHA512(seed,[i,attempt,r0..r31]) mod p with fresh per-attempt randomness, retrying on zero/duplicate and aborting if unresolved within 5 attempts.
- Rationale: The HMAC-SHA512 coordinate construction, mod-p reduction, zero/duplicate rejection, and 5-attempt abort are implemented exactly as pinned in Bend, but seed/block freshness is necessarily a host contract and the path is unreachable from library/consumer surfaces.
- Counterexample (hypothetical): Hypothetical distinguishing case: a host that reuses one fixed 32-byte block for every attempt/share still passes Bend checks (index/attempt bytes differ, so HMAC outputs differ), violating the pinned fresh-randomness MUST in a way Bend cannot detect. No such tape was executed.
- Recommended: When consumer wiring lands, require the host API to draw seed+blocks per split in one call and retain a fixture with a colliding first draw forcing attempt 1.; Execute threshold.mjs (which exercises q.v. HMAC coordinates against Node createHmac) at HEAD.
- Beads: bsv-j64p, bsv-j64p.129

## BRC-0140-R005 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 140 Threshold Key Sharing and Backup via Shamir's Secret Sharing Scheme
- Requirement: Each share carries the same 8-hex-character integrity tag equal to the first 4 bytes of HASH160 of the compressed public key; the tag is a non-secret checksum and MUST NOT be relied upon to prove key ownership.
- Rationale: Tag computation and uniformity across shares are implemented exactly as pinned, and both split and reconstruct paths derive the tag from the compressed public key; the MUST NOT (no ownership reliance) is a host-presentation duty with no consumer surface yet to audit.
- Counterexample (hypothetical): Hypothetical distinguishing case: an attacker who substitutes a different key's shares together with that key's (publicly computable) tag passes the tag-equality check by construction; Bend correctly treats the tag only as a mismatch checksum, so the residual risk is host/API misrepresentation, not a Bend code path.
- Recommended: Retain the wrong-tag and tampered-y fixtures (threshold.mjs lines 79-85) in the executed gate.; When exposing shares via consumer APIs, document tag-as-checksum at the call site.
- Beads: bsv-j64p, bsv-j64p.129

## BRC-0140-R008 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 140 Threshold Key Sharing and Backup via Shamir's Secret Sharing Scheme
- Requirement: Reconstruction MUST verify |S| >= n (fewer shares fail), verify no two used shares share an x-coordinate, interpolate the first n distinct points at x=0 mod p, and permit additional shares beyond n.
- Rationale: The core quorum rules (at least n, distinct non-zero x, Lagrange at 0, TooFewShares below n) are implemented fail-closed, but surplus-share handling validates the whole presented set instead of using only the first n, and no general reconstruction law was inspected.
- Counterexample (static_contradiction): Static inspection: reconstruct.go (recovery.bend 1052-1053) runs include_backup on every share and reconstruct.enough only afterwards takes the first n, so [valid n shares..., one duplicate-x surplus share] fails with RepeatedCoordinate although the pinned step 1 says additional shares are permitted and the first n are used. This is a stricter fail-closed deviation, labelled static_contradiction for the surplus sub-clause only.
- Recommended: Decide and document surplus semantics (validate-all vs first-n) against the TS assertKeyShareCollection behaviour, then pin with a fixture either way.; Execute threshold-short/threshold-duplicate/threshold-extra rows at HEAD.
- Beads: bsv-j64p, bsv-j64p.129

## BRC-0140-R010 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 140 Threshold Key Sharing and Backup via Shamir's Secret Sharing Scheme
- Requirement: Threshold n and totalShares m MUST be integers with n >= 2, m >= 2, and n <= m; threshold 1 is disallowed because a single share would equal the key.
- Rationale: All pinned lower-bound/order constraints and the threshold-1 exclusion are enforced on both split and decode paths, but the unstated upper bound (256 vs reference 255 vs pin none) makes parameter acceptance diverge at the boundary.
- Counterexample (static_contradiction): Static inspection: Bend accepts n=m=256 (le_nat(m,256n) at split_shares line 935) whereas the TS reference caps both at MAX_SHAMIR_SHARES=255 (Polynomial.ts line 7, PrivateKey.ts lines 513-514), and Bend rejects m=257 although the pinned constraints state no maximum. Bound differs from both pin (none) and reference (255); labelled static_contradiction for the bound sub-clause.
- Recommended: Align the cap with the reference (255) or document 256 as a local profile in capability evidence, with a boundary fixture at 255/256/257.; Execute threshold-bad-count rows (1-of-2, 4-of-3, 2-of-257) at HEAD.
- Beads: bsv-j64p, bsv-j64p.129

## BRC-0140-R011 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 140 Threshold Key Sharing and Backup via Shamir's Secret Sharing Scheme
- Requirement: Fewer than n shares reveal no information about k because the remaining polynomial coefficients are uniformly random over Fp; the dealer sees the whole key, recovery reassembles it in one place, and shares SHOULD be stored with key-like care in independent locations.
- Rationale: The below-threshold refusal and dealer-trust boundaries match the pinned security model, but perfect uniformity/secrecy is neither exactly achieved by the modular reduction nor proved; storage guidance is entirely host-side.
- Counterexample (hypothetical): Hypothetical distinguishing case: with perfectly uniform coefficients <n shares are independent of k, but Bend's reduce-by-subtraction dealer makes the two smallest coefficient ranges twice as likely, a negligible statistical deviation from the pinned uniformity claim. No exploitable distinguishing test was constructed.
- Recommended: Record the reduction-bias caveat in capability evidence rather than claiming literal information-theoretic secrecy.; Keep below-threshold fixture (threshold-short) in executed runs; a formal secrecy proof is out of scope for the fixture tier.
- Beads: bsv-j64p, bsv-j64p.129

## BRC-0140-R012 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 140 Threshold Key Sharing and Backup via Shamir's Secret Sharing Scheme
- Requirement: The scheme is implemented via PrivateKey.toKeyShares/toBackupShares/fromKeyShares/fromBackupShares plus KeyShares, Polynomial, and PointInFiniteField primitives in the BSV TypeScript SDK.
- Rationale: The cryptographic equivalents are delivered in pure Bend (pkgs/protocols/recovery.bend) and fixture-tested by design, but the named SDK-shaped API is unreachable from library.bend, CLI, C/JS consumer, and both wallets at HEAD.
- Counterexample (hypothetical): Hypothetical distinguishing case: a wallet developer following the pinned Implementations section looks for toBackupShares in @bendbsv/core consumer exports and finds none (grep-verified absence at HEAD), so the pinned API shape is unreachable on every consumer surface.
- Recommended: Wire split_shares/reconstruct_shares through library.bend and a consumer bridge op (host supplies seed/tape), then add C==JS parity fixtures.; Align names or document the Bend naming mapping in consumer docs.
- Beads: bsv-j64p, bsv-j64p.129

## BRC-0155-R001 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 155 Pull-Based Receive Discovery
- Requirement: Discovery state is {nextIndex, entries[]}; each Entry carries index, address, keyID, createdAt, status (active|pruned), advisory everFunded, seen outpoints, and optional amount, label and expiresAt.
- Rationale: The complete data model is implemented in the JS wallet registry and exercised by the executed recoverable-flow test, while Bend carries only the transition-relevant projection and no library/consumer surface exposes the full state.
- Counterexample (not_applicable): No counterexample to the JS-wallet model was found; the gap is representational in Bend (no address/keyID/timestamp fields), recorded here rather than as a behaviour failure.
- Recommended: Cross-check Bend projection <-> JS registry field mapping in a host-contract fixture (index/active/seen/next_index evolve identically).
- Beads: bsv-j64p, bsv-j64p.141

## BRC-0155-R002 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 155 Pull-Based Receive Discovery
- Requirement: index is the address's durable identity: derivation is deterministic in index, so every handed-out address re-derives from the identity key and its index on any device.
- Rationale: Durable index identity holds in the JS wallet (including cross-restart recovery exercised this audit); in Bend it is an assumption about the host derivation backend, not a checked property.
- Counterexample (not_applicable): No counterexample found: recovery and restore paths in the executed wallet test re-derive identical addresses/keys for indices 0..2 from the identity key alone.
- Recommended: Cross-implementation vector: identity key + index 0/1/2 must yield identical address/keyID in Bend consumer derivation and JS wallet _deriveIndexedAddress.
- Beads: bsv-j64p, bsv-j64p.141

## BRC-0155-R003 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 155 Pull-Based Receive Discovery
- Requirement: The injected derive(index) capability MUST be a pure function of the identity key and index, returning {address, keyID}.
- Rationale: The MUST is discharged by the JS wallet's injected derivation discipline; Bend models derivation as an unavailable host port, so the property is hosted, not proven, at the Bend boundary.
- Counterexample (not_applicable): No counterexample found on audited paths; concurrent createReceiveAddress calls in the executed wallet test returned distinct indices 0,1,2 with stable re-derivation after restore.
- Recommended: Determinism fixture: derive same index twice across two runtime instances with the same keys and assert byte-identical address/keyID/pubkey.
- Beads: bsv-j64p, bsv-j64p.141

## BRC-0155-R004 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 155 Pull-Based Receive Discovery
- Requirement: The injected scan(address) capability is an untrusted hint source (typically an explorer) returning utxos and hasHistory; it MAY report unconfirmed outputs and never by itself proves receipt.
- Rationale: The hint-only discipline is implemented in the JS wallet and typed honestly in Bend; the exact {utxos, hasHistory} shape is approximated by indexer+spend-check calls rather than reproduced verbatim.
- Counterexample (not_applicable): No fabrication counterexample found: malformed indexer rows throw before internalize is attempted, and well-formed lies still fail SPV internalize (see R021); withholding is possible by design (R022).
- Recommended: Fixture: indexer returns a fabricated outpoint with no chain transaction; discover must report an internalize error and credit nothing.
- Beads: bsv-j64p, bsv-j64p.141

## BRC-0155-R005 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 155 Pull-Based Receive Discovery
- Requirement: The injected internalize capability MUST obtain the deposit in BEEF form, validate it per SPV rules against the wallet's own header chain (unconfirmed deposits MAY be accepted provisionally per engine policy, reversible via unsee), record it as spendable and durably converge; it MUST be idempotent per outpoint.
- Rationale: The full internalize contract is discharged in the JS wallet over Bend SPV primitives and executed this audit; at the Bend library boundary it remains an unavailable port because no discovery lifecycle is exposed there.
- Counterexample (not_applicable): No fabrication counterexample found: a hint whose raw bytes hash to a different txid throws invalid-receipt before internalize; replay of an already-internalized outpoint is skipped or Duplicate-rejected, never double-credited (executed test asserts single credit).
- Recommended: Keep executed brc155_discovery scenario; add fabricated-hint and missing-proof negative controls at the reconciler level.
- Beads: bsv-j64p, bsv-j64p.141

## BRC-0155-R006 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 155 Pull-Based Receive Discovery
- Requirement: Durable load()/save(state) persistence is an injected capability; an implementation MAY be in-memory.
- Rationale: The MAY is exercised (in-memory test store) and the durable CAS path is the production default in the JS wallet; Bend correctly refuses to fake persistence behind a Boolean.
- Counterexample (not_applicable): Not applicable as a Bend counterexample: persistence is explicitly host-injected; the executed test shows the wallet behaves correctly over both in-memory and CAS-failure-injected stores.
- Recommended: Host-contract test: commitCas failure mid-internalize leaves prior snapshot intact (already exercised for discovery save failure in the wallet test).
- Beads: bsv-j64p, bsv-j64p.141

## BRC-0155-R007 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 155 Pull-Based Receive Discovery
- Requirement: nextAddress({amount?, label?, expiresAt?}) allocates index=nextIndex, derives, appends an active entry, increments the counter and returns {index, address, keyID}; fresh by default, reuse permitted but never forced.
- Rationale: Allocation semantics (monotonic index, active entry, atomic counter increment, fresh-by-default) are fully implemented and executed in the JS wallet; the Bend library/consumer surfaces expose no allocation operation at all.
- Counterexample (not_applicable): No counterexample found in the JS wallet: parallel createReceiveAddress calls returned sorted distinct indices [0,1,2] in the executed test; two independent stores sharing one identity would collide, which R020 addresses as a deployment choice.
- Recommended: Concurrent-allocation stress: 50 parallel createReceiveAddress calls must yield 50 distinct indices with counter == 50.
- Beads: bsv-j64p, bsv-j64p.141

## BRC-0155-R008 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 155 Pull-Based Receive Discovery
- Requirement: discover(onError) scans each active entry, internalizes each returned outpoint not already in seen and only then records it in seen (failed internalize/persist leaves the outpoint eligible for retry and never credits unproven funds); per-address scan/internalize failures are isolated and reported without blocking the rest.
- Rationale: This allocation-core clause is satisfied end-to-end in the JS wallet (executed, including the persist-failure retry path) and in the Bend transition model (quantified laws); it is partial only because the Bend library/consumer expose no discover operation and the native wallet delegates discovery to an external program.
- Counterexample (not_applicable): Distinguishing cases executed this audit: injected commitCas failure during deepScan left the entry pruned+unseen and the wallet uncredited, then the retry credited 800 sats exactly once; an indexer throwing for one address produced only that address's error while others proceeded. No phantom-credit or lost-eligibility case was found.
- Recommended: Keep the executed save-failure retry scenario; add the same injected-failure case through the Bend byte-boundary fixture runner (discovery-failed-persistence lane already exists).
- Beads: bsv-j64p, bsv-j64p.141

## BRC-0155-R009 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 155 Pull-Based Receive Discovery
- Requirement: prune(onError) retires stale addresses (older than pruneAgeMs or past expiresAt) only after a fresh scan confirms no live UTXOs; an address with live UTXOs is internalized and kept active; drained addresses (history but no live UTXOs) retire like never-funded ones; retiring flips status only (entries never deleted) so re-payment remains recoverable via deepScan.
- Rationale: Prune semantics are implemented and executed in the JS wallet including fresh-scan confirmation, drained-address retirement and status-only flips; Bend has no prune surface.
- Counterexample (not_applicable): No stranding counterexample found in executed flows: the live-UTXO expired address was absorbed during prune and stayed active, and a later payment to a pruned address was recovered by deepScan; wrongful prune requires a lying-empty indexer, which the spec's trust model explicitly bounds to deepScan recovery.
- Recommended: Fixture: indexer flips from funded to lying-empty between discover and prune; pin that prune uses the fresh (empty) result and deepScan later resurrects on honest scan.
- Beads: bsv-j64p, bsv-j64p.141

## BRC-0155-R010 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 155 Pull-Based Receive Discovery
- Requirement: deepScan({onProgress, onError}) is an explicit, warned, rate-limited scan over pruned addresses; a pruned address found funded is internalized and resurrected to active, with onProgress invoked before each address so the caller owns throttling and warnings.
- Rationale: Explicit, progress-gated, rate-limited deep scan with resurrection is implemented and executed in the JS wallet; absent from all Bend/consumer surfaces.
- Counterexample (not_applicable): No counterexample found: deepScan over pruned entries with a transient save failure kept the entry pruned/unseen and the retry resurrected it exactly once (executed); progress callbacks fired for every pruned index before scanning it.
- Recommended: Assert scan-start spacing >= intervalMs in a timing fixture with a fake clock.
- Beads: bsv-j64p, bsv-j64p.141

## BRC-0155-R011 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 155 Pull-Based Receive Discovery
- Requirement: deepScanRange() lists the pruned addresses for a caller driving its own deep scan or showing the list.
- Rationale: Listing semantics are trivially but correctly implemented in the JS wallet; the Bend boundary has no equivalent read operation.
- Counterexample (not_applicable): No counterexample found: active entries never appear in deepScanRange output in executed flows, and pruned entries appear until resurrected.
- Recommended: Retain executed assertions on deepScanRange contents across prune/deepScan transitions.
- Beads: bsv-j64p, bsv-j64p.141

## BRC-0155-R012 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 155 Pull-Based Receive Discovery
- Requirement: unsee(index, outpoint) reverses a seen mark after a 0-conf deposit is reorged away (learned from engine proof monitoring) so the next discover re-checks and, if it reappears, re-internalizes; the engine remains the source of truth for spendability.
- Rationale: unsee transition is proved in Bend and implemented with reorg automation in the JS wallet; it is partial only because no Bend library/consumer operation exposes it and reorg detection is hosted.
- Counterexample (not_applicable): No counterexample found: Bend byte-boundary lanes discovery-unsee-pruned-resurrects / -absent-stays-pruned and the JS reorg-clearing path both preserve the invariant that unsee never creates spendable state by itself.
- Recommended: End-to-end reorg fixture: 0-conf credit -> reorg -> unsee -> discover finds nothing -> re-mine -> discover credits once.
- Beads: bsv-j64p, bsv-j64p.141

## BRC-0155-R013 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 155 Pull-Based Receive Discovery
- Requirement: recover({highestIndex, force, onProgress}) rebuilds on a fresh device: with a synced non-negative-integer counter it rescans the full 0..N-1 range and re-adds every address funded or not; without it, a gap-scan finds only funded addresses and stops after gapLimit consecutive empties; it rebuilds from scratch and SHOULD refuse/warn on non-empty state (reference refuses unless force).
- Rationale: Both recovery modes, the non-negative guard, the non-empty refusal and full-range re-add are implemented and executed in the JS wallet; Bend has no recover surface and gap-scan foundAny semantics differ subtly from 'already-funded' phrasing.
- Counterexample (hypothetical): No funds-loss counterexample found in executed flows (full-range restore re-added empty addresses and a later discover worked); residual gap-scan risk is spec-inherent (payments beyond gapLimit to never-funded addresses are missed until a counter exists), recorded here as a limitation, not a violation.
- Recommended: Fixture: funded index beyond gapLimit with no counter is missed (documented), then recovered once counter is supplied; pin foundAny semantics for spent-only addresses.
- Beads: bsv-j64p, bsv-j64p.141

## BRC-0155-R014 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 155 Pull-Based Receive Discovery
- Requirement: counter() returns the single integer (nextIndex) worth syncing so recover can go full-range; snapshot() returns a read-only copy of the state.
- Rationale: The two read operations exist in substance (cloned listing + exported counters) in the JS wallet; naming/shape differ from the spec's minimal API and Bend exposes neither as library operations.
- Counterexample (not_applicable): No counterexample found: mutating a listReceiveAddresses result cannot alias stored registry state (structuredClone), and backup counters round-trip into recovery in executed flows.
- Recommended: Aliasing fixture: mutate returned snapshot/list and assert store state unchanged on reload.
- Beads: bsv-j64p, bsv-j64p.141

## BRC-0155-R015 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 155 Pull-Based Receive Discovery
- Requirement: Callbacks onError/onProgress are fire-and-forget telemetry: implementations MUST invoke them defensively so a throwing callback cannot break or abort a mutation, MAY await them (throttling), and callbacks MUST NOT invoke mutating operations on the same instance (serialized queue deadlock).
- Rationale: Defensive invocation and await-for-throttling are implemented and executed in the JS wallet; the no-reentrancy rule is necessarily a caller contract, and Bend exposes no callback surface at all.
- Counterexample (not_applicable): No counterexample found for throwing callbacks (executed: both throw, mutations complete); the re-entrancy deadlock is spec-documented caller misuse, not reproduced as an implementation defect.
- Recommended: Keep throwing-callback assertions in the wallet discovery test.
- Beads: bsv-j64p, bsv-j64p.141

## BRC-0155-R016 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 155 Pull-Based Receive Discovery
- Requirement: Mutating operations MUST be serialized within a single instance (two overlapping allocations cannot read the same nextIndex); long scans hold the queue, so latency-sensitive implementations SHOULD scope transactions more finely.
- Rationale: The MUST serialization holds via lock-chain + CAS retry in the JS wallet; the SHOULD for finer scoping is unimplemented and Bend (pure transitions) leaves serialization to hosts.
- Counterexample (not_applicable): No collision counterexample found: executed parallel allocations returned distinct indices; the known weakness is latency (queue held for full scans), which the spec explicitly acknowledges.
- Recommended: Concurrency fixture: overlapping discover+createReceiveAddress calls never yield duplicate indices or lost seen marks.
- Beads: bsv-j64p, bsv-j64p.141

## BRC-0155-R017 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 155 Pull-Based Receive Discovery
- Requirement: Every mutating operation MUST be atomic against durable state: apply to a private copy, persist, and adopt only after save succeeds; failure at any point leaves live state unchanged. With idempotent internalize, a failed-then-retried operation credits each deposit exactly once (no phantom, none skipped).
- Rationale: Exactly-once retry semantics are executed in the JS wallet and modelled by quantified Bend laws; partial only because Bend itself has no persistence layer and the guarantee is conditional on host CAS atomicity.
- Counterexample (not_applicable): No phantom/skip counterexample found: executed save-failure injection targeted precisely the commit carrying the seen mark, and the deposit remained fully retryable with exactly-once eventual credit.
- Recommended: Reuse the injected-commit-failure pattern for discover/prune/unsee mutations, asserting live snapshot equality after each failure.
- Beads: bsv-j64p, bsv-j64p.141

## BRC-0155-R018 — INDETERMINATE / PARTIAL
- BRC: 155 Pull-Based Receive Discovery
- Requirement: External readers (snapshot, counter, deepScanRange) MUST observe only committed state, never in-flight mutation; state MUST be copy-isolated from the persistence adapter on both load and save.
- Rationale: Save-side cloning and committed-snapshot reads are inspected in the JS wallet, but load-side isolation is a host-store property with no executed dirty-read fixture located; Bend pure values are trivially isolated. Evidence is insufficient to confirm the MUST end-to-end.
- Counterexample (hypothetical): Hypothetical: a by-reference host store whose load() returns its internal object would let a concurrent mutation leak into a reader's snapshot mid-save; no audited in-repo store does this, and the spec's own test list (read isolation against mid-save dirty read) has no executed counterpart found this audit.
- Recommended: Dirty-read fixture: reader during a paused commitCas must observe the old committed snapshot; mutate a loaded snapshot and assert store unchanged.
- Beads: bsv-j64p, bsv-j64p.141

## BRC-0155-R019 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 155 Pull-Based Receive Discovery
- Requirement: Across instances, counter collision-freedom holds only under a single durable writer; multi-writer deployments sharing one identity MUST choose explicit single-writer, device-scoped index ranges, or compare-and-set/lease on the shared counter.
- Rationale: The CAS/single-store reading of the MUST is implemented in the JS wallet; the other two sanctioned topologies are absent, and Bend leaves the deployment choice entirely to hosts (correctly, but unverified).
- Counterexample (hypothetical): Hypothetical: two devices each with a private CAS store under one identity both allocate index 0 to different parties (same address actually, since derivation is deterministic — linkage/merge defect, still no fund loss); no in-repo device-range support was found.
- Recommended: Document the supported topology (single CAS store) in wallet host contracts; fixture with two runtime instances sharing one store allocating concurrently.
- Beads: bsv-j64p, bsv-j64p.141

## BRC-0155-R020 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 155 Pull-Based Receive Discovery
- Requirement: scan is only an untrusted hint: it never credits funds and is not SPV; all crediting occurs in internalize, which MUST obtain the deposit in BEEF form and validate per SPV rules (Merkle/BUMP for mined ancestors against the wallet's own header chain) before recording, with unconfirmed provisional acceptance reversible via unsee.
- Rationale: The trust-model core (hint never credits, BEEF+SPV against own headers credits) is enforced in the executed JS wallet path over Bend; partial because Bend exposes no discovery internalize port and native discovery is delegated externally.
- Counterexample (not_applicable): No fabrication counterexample found: an explorer inventing an outpoint fails at raw-tx hash check or SPV internalize; withholding hints is the remaining (spec-acknowledged) attack, covered in R021.
- Recommended: Fabricated-hint fixture (see R004) plus wrong-anchor fixture asserting no credit.
- Beads: bsv-j64p, bsv-j64p.141

## BRC-0155-R021 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 155 Pull-Based Receive Discovery
- Requirement: Trust-model consequences: a lying explorer cannot fabricate a credit; a censoring/eclipsed explorer can withhold a hint indefinitely; a persistently lying-empty hint can prune an active address, leaving a real deposit recoverable only via manual deepScan.
- Rationale: The implementation's actual behaviour matches each stated consequence (no fabrication path exists; prune-downgrade is possible only through the same untrusted scan and is recoverable), with the recovery half executed and the downgrade half inspected.
- Counterexample (not_applicable): No counterexample beyond the spec's own stated consequences: fabrication fails at internalize, withholding/prune-downgrade are inherent and bounded by deepScan recovery, all demonstrated or directly inspected.
- Recommended: Executed lying-empty-prune scenario: prune under false-empty indexer, payment arrives, honest deepScan resurrects and credits once.
- Beads: bsv-j64p, bsv-j64p.141

## BRC-0155-R022 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 155 Pull-Based Receive Discovery
- Requirement: Implementations SHOULD treat scan as replaceable and MAY use multiple independent sources, a self-hosted indexer, or an overlay lookup.
- Rationale: Replaceability (the SHOULD's core) is satisfied by dependency injection; multi-source/self-hosted deployment remains host work with no shipped implementation or fixture.
- Counterexample (hypothetical): Hypothetical: a deployment on one public explorer inherits its withholding/prune-downgrade powers (R021); the wallet provides no built-in second source to outvote it.
- Recommended: Fixture with two stub indexers (one lying-empty, one honest) behind a host-composed scan to document the intended composition point.
- Beads: bsv-j64p, bsv-j64p.141

## BRC-0155-R023 — JUSTIFIED_DEFERRAL / HOST_CONTRACT
- BRC: 155 Pull-Based Receive Discovery
- Requirement: Querying handed-out addresses at a public explorer correlates them to the user at that provider; mitigations (self-hosted indexer, overlay lookup, query batching) are out of scope, while fresh-by-default addressing limits cross-payment linkage.
- Rationale: The paragraph is a privacy warning plus explicit out-of-scope mitigations. Deferring mitigations to deployment/indexer choice matches the text; the implementable residue (fresh-by-default, replaceable indexer) is covered by R007/R022.
- Counterexample (not_applicable): Not applicable as a Bend counterexample: provider-side correlation happens outside the wallet boundary by construction (the query itself reveals the address); fresh addressing bounds cross-payment linkage only.
- Recommended: No Bend formalization recommended; document indexer-trust choice in deployment guidance.
- Beads: bsv-j64p, bsv-j64p.141

## BRC-0157-R001 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 157 Entropy-Rooted Backup and Recovery with Mnemonics and Backup Shares
- Requirement: Entropy (32 bytes) is the sole backed-up object: it converts losslessly to a BRC-140 entropy key and to a BIP-39 mnemonic, and either a share quorum or the mnemonic recovers the identical entropy from which the root and profile keys derive.
- Rationale: Entropy-rooted reversibility is implemented in Bend (import/recover entropy+mnemonic) and the mnemonic-to-root direction is reachable in JS wallet and C/JS consumer seed ops, but share-to-entropy recovery stops at pkgs level with no consumer or wallet caller.
- Counterexample (hypothetical): Hypothetical distinguishing case: a wallet restored from shares in the JS wallet - no such code path exists at HEAD (grep-verified), so the interchangeable-artifact abstract claim is only half reachable in wallets; the Bend composition is inspected, not wallet-executed.
- Recommended: Add a consumer/wallet share-recovery entrypoint composing reconstruct_shares+recover_entropy+seed derivation, with a wipe-and-restore-from-shares test.; Execute threshold-brc157-12word-roundtrip fixture at HEAD.
- Beads: bsv-j64p, bsv-j64p.142

## BRC-0157-R002 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 157 Entropy-Rooted Backup and Recovery with Mnemonics and Backup Shares
- Requirement: New wallets MUST generate entropy as a uniform secp256k1 scalar in [1,n-1], redraw on 0 or >=n, serialize it as exactly 32 big-endian zero-padded bytes, and MUST request fixed-width encoding rather than minimal-length encoding.
- Rationale: Validation/redraw semantics are implemented in Bend and correctly composed in the JS wallet generator, but generation itself is irreducibly host-side and the native wallet generates BRC-75 16-byte entropy instead of BRC-157 entropy.
- Counterexample (hypothetical): Hypothetical distinguishing case: a host that draws a uniform 32-byte value accepting >=n with probability ~2^-128, or serializes minimal-length dropping a leading zero byte, produces an entropy/mnemonic pair that fails entropy_decision or round-trips to a different sentence. No such host path was executed; wallet code inspected redraws correctly.
- Recommended: Retain wallet tests for zero/>=n redraw and leading-zero fixed-width roundtrip at HEAD.; Expose an explicit scalar-range predicate to consumer/wallet code instead of relying on public-key-oracle status.
- Beads: bsv-j64p, bsv-j64p.142

## BRC-0157-R003 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 157 Entropy-Rooted Backup and Recovery with Mnemonics and Backup Shares
- Requirement: Implementations MUST validate both artifacts at every entry point: mnemonic words in the active wordlist, word count in {12,15,18,21,24}, BIP-39 checksum verifying, and entropy in [1,n-1] with zero (reachable via valid sentences) and >=n rejected; failing sentences MUST throw rather than return unverified bytes.
- Rationale: All four validation rules are enforced on the BRC-157 paths in Bend and gated consumer ops, including the pinned zero-entropy trap, but enforcement depends on callers using the gated entry rather than generic BIP-39 ops, and library.bend exposes the ungated seed wrapper.
- Counterexample (hypothetical): Hypothetical distinguishing case: the 12-word all-zero valid-checksum sentence (abandon x11 + about) passed to the generic mnemonicFromEntropy/seedFromMnemonic consumer ops succeeds as BIP-39, but the BRC-157-gated op rejects it (EntropyZero) - inspected bridge lines 645-648. Residual risk is a caller choosing the wrong op, labelled hypothetical.
- Recommended: Execute verified_recovery.mjs mnemonic rows (zero-after-checksum, bad-checksum, unknown-word, excess-words) at HEAD.; Label consumer seed ops by scheme in docs so integrators cannot confuse subop 4/5 with subop 6.
- Beads: bsv-j64p, bsv-j64p.142

## BRC-0157-R005 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 157 Entropy-Rooted Backup and Recovery with Mnemonics and Backup Shares
- Requirement: The entropy key MUST be split with BRC-140 (shares = entropyKey.toBackupShares(threshold,total)), any threshold quorum reconstructs the 32-byte entropy, and the BRC-140 integrity tag binds all shares of one entropy value.
- Rationale: The Bend halves (BRC-140 split/reconstruct and entropy/tag validation on the candidate) are implemented and fixture-composed, but the pinned one-call share composition is not a reachable production entrypoint on any consumer or wallet surface.
- Counterexample (hypothetical): Hypothetical distinguishing case: shares from a different entropy (mixed tag) fed through reconstruct_shares fail MixedShares, and a same-tag tampered quorum fails WrongIntegrity before recover_entropy - but a wallet user holding only shares has no shipped entrypoint to run either step (grep-verified absence in wallet/consumer).
- Recommended: Add a composed recover-from-shares entrypoint (shares -> entropy -> mnemonic/root) in Bend and consumer ops, reusing reconstruct_shares+recover_entropy unchanged.; Execute threshold-brc157-12word-roundtrip at HEAD and retain.
- Beads: bsv-j64p, bsv-j64p.142

## BRC-0157-R006 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 157 Entropy-Rooted Backup and Recovery with Mnemonics and Backup Shares
- Requirement: The root key MUST be HD.fromSeed(mnemonic.toSeed()) derived at m/0'/0' where the seed is PBKDF2-HMAC-SHA512(sentence, 'mnemonic'+passphrase, 2048, 64) with empty passphrase by default; the entropy key itself MUST NOT be the root key, and a non-empty passphrase wallet MUST warn that it is a third secret.
- Rationale: The PBKDF2/BIP-32 m/0'/0' composition and empty-passphrase default are correctly implemented and wallet-reachable for the JS wallet, but there is no unified Bend/library root-derivation entrypoint, the native wallet implements BRC-75 instead, and the passphrase warning duty is unimplemented in inspected code.
- Counterexample (hypothetical): Hypothetical distinguishing case: a wallet created via the API with passphrase='x' derives a valid root, but shares/mnemonic recovery with the default empty passphrase in a fresh wallet converges on a different root with no warning emitted by inspected wallet code. Deployment-dependent; labelled hypothetical.
- Recommended: Execute the worked-example root-key vector (27e442...e55) through consumer C/JS at HEAD and retain.; Add a named Bend/consumer BRC-157 root derivation composing seed+master+m/0'/i', and surface the passphrase warning in wallet UI/docs.
- Beads: bsv-j64p, bsv-j64p.142

## BRC-0157-R007 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 157 Entropy-Rooted Backup and Recovery with Mnemonics and Backup Shares
- Requirement: Additional profiles under the same backup are derived from the same BIP-32 master node at successive hardened indices m/0'/i', with profile 0 being the root key and each profile recoverable from the single backed-up entropy.
- Rationale: The m/0'/i' derivation is correctly composed in the JS wallet on top of consumer HD ops, but it is not a Bend/library entrypoint, is absent from the native wallet, and profile selection remains an unrecoverable host-side fact.
- Counterexample (hypothetical): Hypothetical distinguishing case: restoring a wallet whose funds sit under profile 2 with the default profileIndex 0 derives a distinct valid identity with zero balance and no error - inspected wallet code emits no profile-mismatch signal because none is computable from the backup alone.
- Recommended: Retain wallet tests asserting profile 0/1/2 derive distinct keys from one mnemonic (test_recoverable_flow.mjs lines 356-358 by inspection).; Document profile index as required recovery metadata alongside entropy length.
- Beads: bsv-j64p, bsv-j64p.142

## BRC-0157-R008 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 157 Entropy-Rooted Backup and Recovery with Mnemonics and Backup Shares
- Requirement: Recovery MUST accept either artifact and arrive at the same entropy (from shares via fixed-width 32-byte serialization, or from mnemonic), after which the wallet MUST be able to re-emit both artifacts: fresh (non-deterministic) shares and the identical mnemonic sentence.
- Rationale: Bend implements both recovery directions and mnemonic re-emission, and the JS wallet persists/restores mnemonic wallets across restart (test-present), but share recovery and fresh-share re-emission are unreachable in wallets, the native wallet is BRC-75-only, and the extension default scheme silently diverges from BRC-157.
- Counterexample (hypothetical): Hypothetical distinguishing case: a user restores the extension wallet from a BRC-157 24-word mnemonic through the default restore path (background.mjs line 170, no keyScheme argument) and silently derives the BRC-75 identity instead of m/0'/0', recovering an empty/different wallet across restart. Code-inspected default; no executed wallet run in this audit.
- Recommended: Execute test_recoverable_flow.mjs at wallet HEAD and a new restore-from-shares scenario.; Make the extension create/restore scheme explicit (brc157-v1 for new wallets) or record the chosen scheme in vault metadata.
- Beads: bsv-j64p, bsv-j64p.142

## BRC-0157-R010 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 157 Entropy-Rooted Backup and Recovery with Mnemonics and Backup Shares
- Requirement: Share recovery of imported short mnemonics SHOULD record entropy length (in wallet or BRC-154 share-vault metadata), MUST trim leading padding zero bytes to the recorded length before re-encoding, and MAY fall back to length=max(16,roundUpToMultipleOf4(32-L)) over the counted leading zero bytes L.
- Rationale: Trim and fallback mathematics are implemented exactly in Bend with boundary fixtures designed, but the SHOULD-level persistence of entropy length in wallet/vault metadata is not implemented in any inspected wallet or consumer code.
- Counterexample (hypothetical): Hypothetical distinguishing case (pinned rule 3 failure mode): genuine entropy beginning with >=4 zero bytes makes the fallback over-trim by one width class, re-encoding a different sentence/root; probability ~2^-32 per wallet per the pin. Bend correctly refuses trimming non-zero bytes, so the failure is silent-wrong-sentence only in the fallback path.
- Recommended: Persist entropy length in wallet backup metadata and pass Some{width} on share recovery; test the 4-leading-zero fallback boundary wallet-side.; Execute verified_recovery.mjs shares-* rows at HEAD.
- Beads: bsv-j64p, bsv-j64p.142

## BRC-0157-R011 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 157 Entropy-Rooted Backup and Recovery with Mnemonics and Backup Shares
- Requirement: The worked example MUST hold: 'legal winner ... yellow' decodes to 7f7f... (16 bytes), zero-pads to the entropy key, round-trips through 2-of-3 shares to the identical sentence when trimmed, and derives root key 27e442c8...670e55 at m/0'/0'.
- Rationale: The worked example is faithfully encoded in retained fixtures for the share/mnemonic halves, but neither half was executed at HEAD in this audit and the root-key hex assertion is only indirectly covered, so the vector is test-present rather than confirmed.
- Counterexample (hypothetical): Hypothetical distinguishing case: an implementation re-encoding all 32 padded bytes produces the pinned 24-word 'abandon...' sentence (lines 167-170) and a different root; inspected Bend recover_mnemonic trims by width, so the failure requires bypassing recover_entropy width logic.
- Recommended: Execute threshold.mjs + verified_recovery.mjs + consumer wave1 at HEAD and retain outputs including the root-key derivation.; Add an explicit assertion of root key 27e442...e55 in a retained fixture.
- Beads: bsv-j64p, bsv-j64p.142

## BRC-0157-R012 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 157 Entropy-Rooted Backup and Recovery with Mnemonics and Backup Shares
- Requirement: Entropy is the master secret (mnemonic or share quorum controls every profile); wallets MAY offer only one backup method; the entropy key MUST never sign or derive operational keys; share recovery reassembles the secret in one place under BRC-140 caveats.
- Rationale: Inspected production paths never sign with the entropy key and correctly route derivation through the hardened HD root, but the invariant is conventional (plain bytes, no type-level sign prohibition) and user-facing warnings about dual artifacts are host duties outside Bend.
- Counterexample (hypothetical): Hypothetical distinguishing case: a host that signs a message with entropy_key bytes (valid scalar by construction) succeeds cryptographically and links the backup subject to on-chain data, violating the pinned separation; inspected production call sites do not do this, so the risk is host misuse only.
- Recommended: Keep a grep/law guard that entropy_key has no signing call sites as consumer wiring is added.; Document single-method option and dual-artifact warning in wallet UX copy.
- Beads: bsv-j64p, bsv-j64p.142
