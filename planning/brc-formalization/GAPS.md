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

## BRC-0022-R001 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 22 Overlay Network Data Synchronization
- Requirement: Overlay data synchronization lets a client submit a BEEF transaction with topic names to an overlay service and receive per-topic admittance instructions for newly admitted outputs and retained historical inputs.
- Rationale: The deterministic data shape (submitted BEEF topics in, per-topic admit/retain/remove indices out) is modelled and the single-topic transition is SPV-bound, but no overlay node assembles framing, routing, decision, storage and response in this repo.
- Counterexample (hypothetical): Hypothetical: a host that returns a TopicAdmittance record without applying apply_live_transition could admit an output twice; no Bend node enforces the abstract flow end-to-end.
- Recommended: Host-node integration test: POST /submit through framing, SPV verify, topic decision, transition and JSON ack, checking admit/retain/remove and lookup notification.
- Beads: bsv-j64p, bsv-j64p.22

## BRC-0022-R002 — INDETERMINATE / HOST_CONTRACT
- BRC: 22 Overlay Network Data Synchronization
- Requirement: A server tracks one or more topics; each server decides what its topic labels mean and which rules it applies when admitting new UTXOs.
- Rationale: Bend correctly treats topic semantics as a host contract and binds the decision to the hosted topic and subject, but no overlay server or topic rule implementation exists in-tree to assess.
- Counterexample (hypothetical): Hypothetical: a host topic manager admitting every output would still pass Bend's shape/transition checks, because eligibility is host policy by design.
- Recommended: For any shipped node: publish its topic rules and test admit/decline decisions against Bend transition negatives (wrong topic/subject/index, revival).
- Beads: bsv-j64p, bsv-j64p.22

## BRC-0022-R003 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 22 Overlay Network Data Synchronization
- Requirement: Implementers SHOULD treat the older JSON-and-BRC-8-envelope framing as deprecated; current interoperable framing is POST /submit with application/octet-stream BEEF body, X-Topics JSON header and structured JSON acknowledgement.
- Rationale: Bend models the current framing and contains no legacy envelope path, satisfying the SHOULD within the pure boundary; wire-level deprecation behaviour is a host/deployment property.
- Counterexample (hypothetical): Hypothetical: a host accepting the deprecated JSON envelope alongside /submit would not be detected by Bend, which models only the current framing.
- Recommended: Host conformance: reject or explicitly legacy-gate JSON-envelope submissions and confirm octet-stream/X-Topics handling.
- Beads: bsv-j64p, bsv-j64p.22

## BRC-0022-R004 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 22 Overlay Network Data Synchronization
- Requirement: The overlay service hosts a POST /submit endpoint; the request body is BEEF, Content-Type is application/octet-stream, and X-Topics carries a JSON array of topic names.
- Rationale: Body framing is implemented in Bend; the endpoint, media-type and JSON header obligations are host duties with no in-tree server to assess, so the requirement is only partially satisfied.
- Counterexample (hypothetical): Hypothetical: a host passing an unparsed X-Topics string or wrong Content-Type would bypass Bend entirely, since neither is represented in the pure boundary.
- Recommended: Host endpoint tests for method/content-type/X-Topics parsing, feeding decoded topics into topics_ok.
- Beads: bsv-j64p, bsv-j64p.22

## BRC-0022-R005 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 22 Overlay Network Data Synchronization
- Requirement: With x-includes-off-chain-values: true the body is VarInt(beefByteLength) || beefBytes || offChainValueBytes; without that header the body is just the raw BEEF bytes.
- Rationale: Both body forms and the checked length split are implemented and fixture-covered; the byte-domain gap on the length-prefixed interior and the host-supplied header flag keep this partial.
- Counterexample (hypothetical): Hypothetical (static): a length-prefixed body whose beef interior contains a 256 word passes submit_body framing because only magic is probed; downstream SPV parse would reject it, but framing alone does not. Not VIOLATED: step 1/3 validation is a separate entry point.
- Recommended: Add byte-domain checks/law for the length-prefixed path; cite verified_lookup submit-* lanes in BRC-22 evidence.
- Beads: bsv-j64p, bsv-j64p.22

## BRC-0022-R007 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 22 Overlay Network Data Synchronization
- Requirement: On receiving a transaction the node parses and validates the submitted BEEF (step 1) and verifies it under its policy/validation stack, commonly SPV/policy checks (step 3, implementation-defined).
- Rationale: A real SPV-bound validation path exists and gates the transition, but parsing/validation is not composed into a /submit handler in Bend and the policy stack choice is host-supplied.
- Counterexample (hypothetical): Hypothetical: a host calling only submit_body (magic/bytes) and then admitting would skip BEEF/SPV validation; Bend provides the stronger entry point but cannot force its use.
- Recommended: Integration fixture chaining submit_body -> verify_submission -> apply_live_transition with forged/untrusted negatives.
- Beads: bsv-j64p, bsv-j64p.22

## BRC-0022-R008 — INDETERMINATE / HOST_CONTRACT
- BRC: 22 Overlay Network Data Synchronization
- Requirement: Step 2: if the node hosts none of the requested topics, it returns an early response indicating that no outputs were admitted.
- Rationale: Bend enforces hosted==decision for the one topic it transitions, but the none-hosted early response and hosted-set check are unimplemented host duties with no assessable server.
- Counterexample (hypothetical): Hypothetical: a host that still ran topic logic for unhosted topics could mutate state Bend would only reject at the single-topic binding; undetectable in-tree because no node exists.
- Recommended: Host test: submit with only unhosted tm_ topics, expect early no-admit response and unchanged topical state.
- Beads: bsv-j64p, bsv-j64p.22

## BRC-0022-R009 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 22 Overlay Network Data Synchronization
- Requirement: Step 4: for each topic, check inputs already in the topical overlay, determine newly admitted outputs, retained historical coins and removed live coins, update tracking (admitted outputs associated with the topic, removed coins marked spent), and if implementing BRC-24 notify lookup services of incoming/outgoing entries.
- Rationale: The deterministic transition core (index fits, subject/topic binding, coin-set invariants, spent marking, position advance) is implemented and compiled-fixture covered; topic eligibility, multi-topic iteration, persistence and lookup notification remain host duties.
- Counterexample (hypothetical): Hypothetical: overlapping retain+remove indices for the same input are accepted (retain wins into history) because the BRC does not pin overlap; Bend records the ambiguity rather than inventing a rule.
- Recommended: Cite topic_state/live_positions suites for BRC-22; add quantified transition-invariant law for apply_live_transition.
- Beads: bsv-j64p, bsv-j64p.22

## BRC-0022-R010 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 22 Overlay Network Data Synchronization
- Requirement: Step 5: return a JSON object with, for each topic, Admittance Instructions: outputsToAdmit (new output indices), coinsToRetain (input indices to keep queryable for history), and coinsRemoved (optional input indices removed from the live set).
- Rationale: The admittance-instruction shape and per-array duplicate rejection are implemented with distinct namespaces; the JSON wire object itself is host-encoded and coinsRemoved optionality is represented as empty-list.
- Counterexample (hypothetical): Hypothetical: a host encoder swapping retain (input) indices into outputsToAdmit would corrupt history/admission; Bend's distinct fields prevent it inside Bend but JSON emission is unverified.
- Recommended: Host JSON snapshot tests for the example response (tm_example_1/2) against TopicAdmittance encoding.
- Beads: bsv-j64p, bsv-j64p.22

## BRC-0022-R011 — INDETERMINATE / HOST_CONTRACT
- BRC: 22 Overlay Network Data Synchronization
- Requirement: Step 6: pursuant to peering/synchronization arrangements, notify peer nodes about the transaction.
- Rationale: Peer notification is explicitly a typed unavailable host port; there is no in-repo node whose ordering or propagation can be assessed.
- Counterexample (hypothetical): Hypothetical: notifying peers before the transition commits would propagate unadmitted state; Bend's pure transition cannot observe host ordering.
- Recommended: Node integration test asserting peers are notified only after Done{TopicState} is persisted.
- Beads: bsv-j64p, bsv-j64p.22

## BRC-0022-R012 — JUSTIFIED_DEFERRAL / NOT_APPLICABLE
- BRC: 22 Overlay Network Data Synchronization
- Requirement: Authentication, payment or additional transport requirements MAY be layered on top by deployment facilitators, but are not part of the minimum interoperable SHIP submission behaviour.
- Rationale: The text expressly makes auth/payment optional layering outside the minimum behaviour; Bend correctly omits them and no deferral rationale beyond the spec's own MAY is needed.
- Counterexample (not_applicable): Not applicable: MAY-layered requirements impose no Bend obligation; absence of auth/payment in the pure boundary matches the baseline.
- Recommended: Deployment docs must state whether facilitators layer auth/payment; no Bend change required.
- Beads: bsv-j64p, bsv-j64p.22

## BRC-0022-R013 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 22 Overlay Network Data Synchronization
- Requirement: Developers should expose POST /submit accepting BEEF submissions, apply topic logic and return per-topic admittance instructions; services supporting history queries should preserve enough ancestry to satisfy BRC-64.
- Rationale: The SHOULD's deterministic core (endpoint semantics minus HTTP, topic transition, retained-history separation) is modelled; exposing the endpoint and preserving ancestry remain host duties.
- Counterexample (hypothetical): Hypothetical: a service discarding retained coins breaks later history traversal; Bend's retained set is a snapshot input, so loss in host storage is undetectable here.
- Recommended: BRC-64 cross-check: retained predecessor remains lookup-addressable after spend; cite topic_state retained lanes.
- Beads: bsv-j64p, bsv-j64p.22

## BRC-0024-R001 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 24 Overlay Network Lookup Services
- Requirement: Lookup services let clients send a {service, query} object to /lookup and receive an output-list answer describing relevant outputs using BEEF-backed transaction data, defining how to query topical UTXOs.
- Rationale: Request/answer shapes and a stronger-than-spec SPV answer verifier exist in Bend; the lookup service, endpoint and query execution that produce answers are host duties absent in-tree.
- Counterexample (hypothetical): Hypothetical: a service returning an incomplete output-list with valid BEEF per entry passes Bend verification; completeness is unprovable at the answer-validation boundary.
- Recommended: Service-level tests for query semantics and completeness claims, kept distinct from Bend answer verification.
- Beads: bsv-j64p, bsv-j64p.24

## BRC-0024-R002 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 24 Overlay Network Lookup Services
- Requirement: The older provider/BRC-36 framing SHOULD be treated as deprecated; current behaviour uses service (not provider), output-list responses, BEEF payloads and optional compact octet-stream responses.
- Rationale: Bend models only the current framing, satisfying the SHOULD inside the pure boundary; wire-level legacy handling remains a host deployment choice.
- Counterexample (hypothetical): Hypothetical: a host answering with provider/BRC-36 JSON would not be caught by Bend types, since JSON decoding is outside the module.
- Recommended: Host tests asserting current output-list JSON (including type discriminator) and explicit legacy gating.
- Beads: bsv-j64p, bsv-j64p.24

## BRC-0024-R003 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 24 Overlay Network Lookup Services
- Requirement: The overlay node hosts a POST /lookup endpoint accepting a JSON body {service: string, query: service-specific object}.
- Rationale: The typed request boundary and service-name acceptance rule are implemented; the endpoint and JSON/query semantics are host-side with no assessable server.
- Counterexample (hypothetical): Hypothetical: malformed JSON or a missing service field is invisible to Bend because only the decoded service string reaches lookup_request_ok.
- Recommended: Host endpoint tests: malformed JSON, missing service/query, and service-specific query validation per ls_ service.
- Beads: bsv-j64p, bsv-j64p.24

## BRC-0024-R005 — INDETERMINATE / HOST_CONTRACT
- BRC: 24 Overlay Network Lookup Services
- Requirement: Step 1: check that the requested service is supported on this node; if not, return an error.
- Rationale: Bend provides the name-shape acceptance rule but the supported-service check and error are unimplemented host duties with no node to assess.
- Counterexample (hypothetical): Hypothetical: a well-formed ls_unknown name passes lookup_request_ok in Bend; only a host registry check can return the required error.
- Recommended: Host test: supported ls_ service succeeds; unknown ls_ service returns error without executing any query.
- Beads: bsv-j64p, bsv-j64p.24

## BRC-0024-R006 — INDETERMINATE / HOST_CONTRACT
- BRC: 24 Overlay Network Lookup Services
- Requirement: Step 2: pass the query object to the selected lookup service implementation.
- Rationale: Dispatch to a service implementation is a pure host duty; Bend only names the opaque query carrier, so there is nothing assessable in-tree.
- Counterexample (hypothetical): Hypothetical: a host dropping or mistranslating query fields is undetectable in Bend, which treats query as opaque bytes.
- Recommended: Per-service host conformance tests defining query schemas and error behaviour.
- Beads: bsv-j64p, bsv-j64p.24

## BRC-0024-R007 — INDETERMINATE / HOST_CONTRACT
- BRC: 24 Overlay Network Lookup Services
- Requirement: Step 3: the service produces a responsive list of currently admitted outputs and any optional service-specific context bytes associated with each output.
- Rationale: Bend assesses the acceptance rules for produced outputs (exact index, SPV package, context bytes) but production of the currently-admitted responsive set is a host service absent in-tree.
- Counterexample (hypothetical): Hypothetical: a stale index returning a spent output with valid BEEF passes Bend verification; current-admission is not checkable from the answer alone.
- Recommended: Service tests against BRC-22 transition events (admit then spend) checking the responsive set changes; keep completeness claims at service level.
- Beads: bsv-j64p, bsv-j64p.24

## BRC-0024-R008 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 24 Overlay Network Lookup Services
- Requirement: Step 4: return a Lookup Answer {type: output-list, outputs: [{beef, outputIndex, context?}]} in current interoperable behaviour.
- Rationale: The output-list answer shape and a full SPV-bound acceptance verifier are implemented; JSON wire emission is host-side and verification is opt-in for consumers.
- Counterexample (hypothetical): Hypothetical: a host emitting outputIndex for the wrong output is caught only if the consumer runs verify_lookup_answer; Bend cannot force consumers to verify.
- Recommended: Cite verified_lookup lanes in BRC-24 evidence; host JSON snapshot tests including the type discriminator.
- Beads: bsv-j64p, bsv-j64p.24

## BRC-0024-R009 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 24 Overlay Network Lookup Services
- Requirement: Step 5: the node MAY instead return application/octet-stream encoding count of outpoints, per-output txid/index/context-length/context, followed by a shared BEEF sufficient to reconstruct the outputs.
- Rationale: The MAY compact alternative has a complete Bend decode+verify acceptance path with a quantified count-integrity law and compiled lanes; its exact byte layout is imported from BRC-178 rather than pinned by BRC-24, and production is host-side.
- Counterexample (hypothetical): Hypothetical: a literal-BRC-24 compact producer using different integer widths would fail Bend's BRC-178-pinned decoder; the assumption is interop-derived, not text-pinned.
- Recommended: Differential test against a ts-sdk compact producer; consider a quantified decode/verify composition law.
- Beads: bsv-j64p, bsv-j64p.24

## BRC-0024-R010 — INDETERMINATE / HOST_CONTRACT
- BRC: 24 Overlay Network Lookup Services
- Requirement: Each lookup service is assigned a service identifier by the overlay network node so multiple services can be installed simultaneously.
- Rationale: Identifier assignment and multi-service installation are node-host machinery; Bend only checks the identifier shape at request time.
- Counterexample (hypothetical): Hypothetical: two services registered under one ls_ name would be indistinguishable to Bend's per-request name check.
- Recommended: Host registry test: duplicate ls_ registration rejected; simultaneous services answer independently.
- Beads: bsv-j64p, bsv-j64p.24

## BRC-0024-R011 — INDETERMINATE / HOST_CONTRACT
- BRC: 24 Overlay Network Lookup Services
- Requirement: For each service, the overlay node sends events when outputs are admitted and when they later become spent.
- Rationale: Event fan-out is a host duty adjacent to the implemented transition; no service/event infrastructure exists in-tree to assess.
- Counterexample (hypothetical): Hypothetical: a host omitting spend events leaves stale outputs in a service index; Bend answer verification cannot detect staleness.
- Recommended: Host integration: admit then spend through BRC-22 transition and assert service index/event order.
- Beads: bsv-j64p, bsv-j64p.24

## BRC-0024-R012 — JUSTIFIED_DEFERRAL / HOST_CONTRACT
- BRC: 24 Overlay Network Lookup Services
- Requirement: Each service maintains its own storage/retrieval independently; a service is under no obligation to process events for all topics and may ignore events irrelevant to its indexing model.
- Rationale: The text grants services independent storage and freedom to ignore events; deferring that machinery to host service implementations is the spec's own design, and Bend's port correctly refuses to claim it.
- Counterexample (not_applicable): Not applicable as a violation: ignoring irrelevant events is expressly permitted (MAY), so no Bend counterexample is required.
- Recommended: Service documentation/tests should state topic coverage; no Bend verification is possible or required.
- Beads: bsv-j64p, bsv-j64p.24

## BRC-0024-R013 — JUSTIFIED_DEFERRAL / NOT_APPLICABLE
- BRC: 24 Overlay Network Lookup Services
- Requirement: Authentication, payment and additional policy checks MAY be layered on /lookup; baseline SDK interoperability does not require BRC-31 authentication or BRC-41 monetization for every lookup.
- Rationale: The spec makes auth/payment optional layering outside baseline interoperability; Bend's omission is conformant and facilitator duties belong to their own BRC boundaries.
- Counterexample (not_applicable): Not applicable: MAY-layered requirements impose no Bend obligation and the baseline correctly requires neither.
- Recommended: Deployment documentation of any facilitator layers; assess BRC-31/41/195 separately where used.
- Beads: bsv-j64p, bsv-j64p.24

## BRC-0024-R014 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 24 Overlay Network Lookup Services
- Requirement: Developers should expose POST /lookup accepting {service, query} and returning output-list answers in JSON or compact octet-stream form; history-supporting services should preserve enough ancestry to satisfy BRC-64.
- Rationale: Both SHOULD forms are consumable/verifiable in Bend with ancestry-carrying BEEF; endpoint exposure and history retention remain host duties.
- Counterexample (hypothetical): Hypothetical: a service pruning BEEF ancestry breaks history traversal while current answers still verify; storage retention is host-side.
- Recommended: Host history test: retained (spent) predecessor remains answerable after spend, per BRC-64.
- Beads: bsv-j64p, bsv-j64p.24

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

## BRC-0033-R001 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 33 PeerServ Message Relay Interface
- Requirement: PeerServ provides a message-box architecture and relay interface for exchange between two parties via a BRC-31 authenticated server, supporting offline recipients and federation without a single central server.
- Rationale: The deterministic record-shape core of the relay interface is modelled in Bend; the authenticated server system that defines BRC-33 is entirely host-side and absent in-tree.
- Counterexample (hypothetical): Hypothetical: shape-valid records delivered to a wrong/absent box would still be 'accepted' by Bend decisions; delivery is not and cannot be proven by validators.
- Recommended: Host PeerServ integration tests (auth, store, list, ack-delete) kept separate from Bend shape fixtures.
- Beads: bsv-j64p, bsv-j64p.33

## BRC-0033-R002 — INDETERMINATE / HOST_CONTRACT
- BRC: 33 PeerServ Message Relay Interface
- Requirement: The server enforces BRC-31 authentication and identifies senders and recipients by their identity keys.
- Rationale: Bend checks identity-key shapes only; BRC-31 authentication and identity binding are host duties with no assessable implementation, and the available on-curve check is not wired into BRC-33 decisions.
- Counterexample (hypothetical): Hypothetical: a syntactically valid but off-curve 02-prefixed recipient key passes relay_hex_key_ok/brc33_send_decision; the on-curve verifier is present in the module but unwired there. Not VIOLATED: BRC-33 does not explicitly state the server must reject off-curve recipient strings, and authentication is a host duty.
- Recommended: Wire verify_identity_key_hex into BRC-33 decisions (or document shape-only scope) and test BRC-31 auth at the host server.
- Beads: bsv-j64p, bsv-j64p.33

## BRC-0033-R003 — INDETERMINATE / HOST_CONTRACT
- BRC: 33 PeerServ Message Relay Interface
- Requirement: The server operates over HTTPS at an internet domain name, enforces BRC-31 authentication for all requests, and implements POST /sendMessage, POST /listMessages and POST /acknowledgeMessage.
- Rationale: Endpoint record validators are present, but the HTTPS/BRC-31 server obligation is wholly host-side and no PeerServ client or server was found in either repo.
- Counterexample (hypothetical): Hypothetical: an unauthenticated or plaintext-HTTP deployment is undetectable by Bend decisions, which never see transport or credentials.
- Recommended: Host conformance: all three endpoints reject unauthenticated/plaintext requests and route only after BRC-31 auth.
- Beads: bsv-j64p, bsv-j64p.33

## BRC-0033-R004 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 33 PeerServ Message Relay Interface
- Requirement: POST /sendMessage takes message.recipient as the recipient's public key string.
- Rationale: The recipient field shape is enforced exactly (example key passes, malformed forms reject); on-curve validity and JSON handling remain outside the BRC-33 decision.
- Counterexample (hypothetical): Hypothetical: an off-curve 66-hex recipient with 0x02 prefix is accepted by brc33_send_decision (shape probe only); static inspection confirms the unwired verifier, but the spec does not expressly mandate server-side on-curve rejection, so this is not marked VIOLATED.
- Recommended: Wire verify_identity_key_hex into brc33_send_decision or explicitly document shape-only acceptance in its contract.
- Beads: bsv-j64p, bsv-j64p.33

## BRC-0033-R005 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 33 PeerServ Message Relay Interface
- Requirement: POST /sendMessage takes message.messageBox as the name of the recipient's message box.
- Rationale: The messageBox field is validated and fixture-covered, but the numeric/control rules are imported ts-stack bounds rather than BRC-33 requirements, and box storage is host-side.
- Counterexample (hypothetical): Hypothetical interop divergence: a 200-char box name valid under BRC-33 text is rejected:message-box by the ts-stack bound; recorded as policy, not spec violation of the field definition.
- Recommended: Keep the bound explicitly labelled local policy in host docs; consider quantifying message_box_ok.
- Beads: bsv-j64p, bsv-j64p.33

## BRC-0033-R006 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 33 PeerServ Message Relay Interface
- Requirement: POST /sendMessage takes message.body as the content of the message.
- Rationale: Body presence/bounds are checked deterministically, but the rules are imported policy beyond the spec's silence and content handling is host/higher-layer.
- Counterexample (hypothetical): Hypothetical interop divergence: an empty body, allowed by BRC-33 text silence, is rejected:body here; a >4MiB body is rejected:resource-limit. Policy divergence, not a field-definition failure.
- Recommended: Label bounds as local policy in host documentation; add a boundary lane near 4 MiB host-side if feasible.
- Beads: bsv-j64p, bsv-j64p.33

## BRC-0033-R007 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 33 PeerServ Message Relay Interface
- Requirement: POST /sendMessage responds with a status string (example: success).
- Rationale: Success-status checking is exact and fail-closed in Bend; response production and all error-body shapes are host-side inventions beyond the spec example.
- Counterexample (hypothetical): Hypothetical: a host emitting a different success-like status (e.g. "ok") would be rejected:status by Bend; the spec enumerates no alternatives, so strictness is the disclosed resolution.
- Recommended: Host tests asserting success is emitted only post-store; document error mapping as local policy.
- Beads: bsv-j64p, bsv-j64p.33

## BRC-0033-R008 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 33 PeerServ Message Relay Interface
- Requirement: POST /listMessages takes messageBox, the name of the message box to retrieve messages from.
- Rationale: The list-request field is validated deterministically; authorised retrieval semantics are host duties absent in-tree.
- Counterexample (hypothetical): Hypothetical: a host listing another recipient's box would pass Bend's name-only check; ownership scoping is entirely host/auth-side.
- Recommended: Host authz tests: listing another identity's box is refused even with a valid box name.
- Beads: bsv-j64p, bsv-j64p.33

## BRC-0033-R009 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 33 PeerServ Message Relay Interface
- Requirement: POST /listMessages responds with status, messages[].messageId (integer), messages[].body and messages[].sender (sender public key).
- Rationale: Entry fields are deterministically gated with per-field rejection tags; the integer-to-decimal-string handover and sender validity limits are disclosed adapter policy, and listing is host storage.
- Counterexample (hypothetical): Hypothetical: a JSON id of 9007199254740993 (>2^53) cannot survive the string handover faithfully in JS hosts; Bend's 15-digit cap rejects it, diverging from unbounded spec integers.
- Recommended: Host round-trip test: JSON integer ids (including >2^53) map to ack decisions without alteration or are explicitly refused.
- Beads: bsv-j64p, bsv-j64p.33

## BRC-0033-R010 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 33 PeerServ Message Relay Interface
- Requirement: POST /acknowledgeMessage takes messageIds, an array of message IDs to acknowledge.
- Rationale: The acknowledge request shape is deterministically validated; count/id rules are imported policy and authorised deletion is host-side.
- Counterexample (hypothetical): Hypothetical: acking another recipient's messageId passes Bend shape checks; only host ownership scoping prevents cross-recipient deletion.
- Recommended: Host test: acking foreign ids deletes nothing; valid ack deletes exactly the caller's listed messages.
- Beads: bsv-j64p, bsv-j64p.33

## BRC-0033-R011 — INDETERMINATE / HOST_CONTRACT
- BRC: 33 PeerServ Message Relay Interface
- Requirement: After acknowledgment, the server deletes a message.
- Rationale: Delete-on-ack is the spec's clearest server MUST, but it is implemented nowhere in this repo (typed unavailable port); absence of a server is not scored as a Bend violation.
- Counterexample (hypothetical): Hypothetical: a host returning success without deleting would redeliver acked messages forever; Bend decisions cannot observe storage, so this remains hypothetical, not a static VIOLATED against a nonexistent server.
- Recommended: Host integration: send -> list -> ack -> list must show the message gone, only for the owner.
- Beads: bsv-j64p, bsv-j64p.33

## BRC-0033-R012 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 33 PeerServ Message Relay Interface
- Requirement: POST /acknowledgeMessage responds with a status string (example: success).
- Rationale: Status acceptance is exact and fail-closed in Bend; the ack response's semantic precondition (deletion happened) is a host obligation.
- Counterexample (hypothetical): Hypothetical: success-before-delete ordering is invisible to Bend's status string check; assessed only by host integration tests.
- Recommended: Host test ordering: ack success implies subsequent list excludes the ids.
- Beads: bsv-j64p, bsv-j64p.33

## BRC-0033-R013 — JUSTIFIED_DEFERRAL / HOST_CONTRACT
- BRC: 33 PeerServ Message Relay Interface
- Requirement: Message authenticity/digital signatures are left to higher-level protocols; all parties use BRC-31 authentication with the server, and exchanged messages could form a second-layer BRC-31 channel between the users.
- Rationale: The spec itself assigns authenticity upward and describes the second-layer channel architecturally; deferring it is justified, provided hosts/consumers never read Bend's shape acceptance as authenticity. Bend's lack of body-signature checks matches this boundary.
- Counterexample (hypothetical): Hypothetical: a relay/host injecting a forged body with a valid sender field passes Bend entry checks; end-to-end authenticity must come from higher layers, as the spec states.
- Recommended: Higher-layer protocol tests (signed/encrypted envelopes) over BRC-33 transport; document non-authenticity of bare relay bodies.
- Beads: bsv-j64p, bsv-j64p.33

## BRC-0033-R014 — INDETERMINATE / HOST_CONTRACT
- BRC: 33 PeerServ Message Relay Interface
- Requirement: BRC-34 defines how multiple servers discover and route messages to one another via an overlay network, enabling exchange between parties not using the same server.
- Rationale: BRC-33 defers federation to BRC-34 by reference; within BRC-33 there is no assessable federation behaviour, only the host dependency.
- Counterexample (hypothetical): Hypothetical: two non-federated servers cannot exchange messages under BRC-33 alone; Bend's single-server validators cannot detect the missing federation layer.
- Recommended: Assess under BRC-34 review; host test two-server routing end-to-end before claiming federation.
- Beads: bsv-j64p, bsv-j64p.33

## BRC-0033-R015 — JUSTIFIED_DEFERRAL / NOT_APPLICABLE
- BRC: 33 PeerServ Message Relay Interface
- Requirement: Monetization MAY be introduced by future specifications via BRC-41 as a drop-in replacement for BRC-31 when servers relay/synchronize, with operators setting price and participants choosing servers.
- Rationale: The text expressly leaves monetization to future BRC-41 specifications; omitting payment from the BRC-33 Bend boundary is conformant deferral.
- Counterexample (not_applicable): Not applicable: a MAY for future specifications imposes no current Bend obligation.
- Recommended: Assess BRC-41 separately where deployed; no BRC-33 Bend change required.
- Beads: bsv-j64p, bsv-j64p.33

## BRC-0033-R016 — INDETERMINATE / HOST_CONTRACT
- BRC: 33 PeerServ Message Relay Interface
- Requirement: The messaging system is for transport, not long-term storage or a reliable message list; once a recipient receives a message they should store/act on it and then acknowledge it, removing it from the server.
- Rationale: The SHOULD describes client/server lifecycle discipline outside Bend's validators; with no PeerServ client or server in either repo there is no behaviour to assess.
- Counterexample (hypothetical): Hypothetical: a client acking before local persistence loses the message on disconnect; Bend ack-shape checks cannot observe client storage order.
- Recommended: Client integration test: persist locally, then ack, then verify server removal and local retention.
- Beads: bsv-j64p, bsv-j64p.33

## BRC-0033-R017 — INDETERMINATE / UNKNOWN
- BRC: 33 PeerServ Message Relay Interface
- Requirement: The message relay architecture has been implemented in the PeerServ API created by the Babbage Team (external deployment).
- Rationale: The implementation note points outside the audited repos; repository evidence can neither confirm nor refute the external deployment's behaviour, hence INDETERMINATE rather than any compliance claim.
- Counterexample (unknown): Unknown: no evidence was gathered about the external service, so neither conformance nor failure can be asserted.
- Recommended: If reliance is intended, run black-box PeerServ conformance probes (auth, send/list/ack-delete) against the deployment as a separate host qualification.
- Beads: bsv-j64p, bsv-j64p.33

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

## BRC-0046-R001 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 46 Wallet Transaction Output Tracking (Output Baskets)
- Requirement: New implementations MUST use BRC-100 createAction, internalizeAction, listOutputs and relinquishOutput semantics for basket operations; the historical BRC-1/BRC-8 fields includeEnvelope, amount, txid, vout, outputScript and envelope are deprecated in this context.
- Rationale: Bend engine, library, C/JS consumers and both reference wallets implement the BRC-100 basket methods; the CLI verifier exposes none of them, and execution is host-context driven rather than standalone.
- Counterexample (hypothetical): No distinguishing failure found for the deprecated-field clause: WalletOutput/ListOutputsResult types (interface100.bend lines 283-287) contain no includeEnvelope/envelope fields. cli/verify has no basket method, so the CLI surface cannot satisfy this clause at all.
- Recommended: Add CLI wallet-method dispatch or explicitly document CLI as out of scope for BRC-46 in CONSUMER-MATRIX terms of this audit.
- Beads: bsv-j64p, bsv-j64p.46

## BRC-0046-R002 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 46 Wallet Transaction Output Tracking (Output Baskets)
- Requirement: Basket names in current BRC-100 implementations are normalized by trimming whitespace and lowercasing, and must be between 1 and 300 UTF-8 bytes.
- Rationale: The 1..300 UTF-8 normalized-name rule is implemented in the Amounts helper but the reachable BRC-100/consumer/wallet boundary enforces the stricter documented 5..300 ASCII intersection, so some spec-valid names are rejected everywhere in production paths.
- Counterexample (static_contradiction): Static distinguishing case: basket 'abc' (3 UTF-8 bytes, valid under pinned line 23) is rejected by basket_in (minimum 5) at interface100.bend line 1353-1354, and 'my tokens!' with punctuation is rejected by basket_chars_ok, although neither violates the BRC-46 1..300 UTF-8 rule. Inspection-proven divergence, not executed.
- Recommended: Differential test: exercise basket_in vs valid_brc46_name over boundary names (1,4,5,300,301 bytes; uppercase; hyphen; multibyte) through execute_engine and record the intended profile in BRC-100 terms.
- Beads: bsv-j64p, bsv-j64p.46

## BRC-0046-R003 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 46 Wallet Transaction Output Tracking (Output Baskets)
- Requirement: Basket names beginning with 'p ' are reserved for future or installed permission modules (BRC-99); wallets may also reserve implementation-internal admin basket names and deny non-admin access to them.
- Rationale: Reservation and admin denial are enforced on every production path, but the installed-module exception is unreachable: p-prefixed baskets are rejected by validation regardless of registry support.
- Counterexample (hypothetical): Hypothetical distinguishing case: an installed BRC-99 module basket 'p color asset' passes permissions.bend registry lookup (registered scheme) but is rejected by basket_in in validate_request before policy_scope runs, so module delegation is unreachable in the pure engine. Inspected call order at interface100.bend lines 5030-5031 and 5274-5286; not executed.
- Recommended: Trace a registered p-basket through execute_with_policy and confirm whether validation or policy decides; add a fixture if delegation is intended to be reachable.
- Beads: bsv-j64p, bsv-j64p.46

## BRC-0046-R004 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 46 Wallet Transaction Output Tracking (Output Baskets)
- Requirement: Applications insert new transaction outputs into baskets by providing 'basket' on a BRC-100 createAction output; optional customInstructions are retained as application metadata for later spending and optional tags support filtering/categorization within the basket.
- Rationale: Insertion works end-to-end in consumers and both wallets, and validation bounds the fields, but the pure Bend engine does not bind the requested basket/tags/customInstructions to the host-prepared draft, so the guarantee is host-constructed rather than Bend-proved.
- Counterexample (static_contradiction): Static distinguishing case: requested createAction output with basket 'savings' matched against a host draft output with basket 'other' still satisfies draft_matches (interface100.bend lines 4204-4207 and 4254-4257) because basket is ignored in requested_output, so the pure engine alone does not prove the inserted basket is the requested one. Code-inspection proven; wallet shells mitigate by construction.
- Recommended: Extend draft_matches/requested_output to compare basket/tags/customInstructions and add a negative conformance fixture with a mismatched host draft.
- Beads: bsv-j64p, bsv-j64p.46

## BRC-0046-R005 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 46 Wallet Transaction Output Tracking (Output Baskets)
- Requirement: Applications or services can import an existing Atomic BEEF transaction using BRC-100 internalizeAction, inserting a specific output into a basket via output metadata with protocol 'basket insertion' (the only current internalizeAction protocols are 'wallet payment' and 'basket insertion').
- Rationale: Basket insertion via internalizeAction is implemented with SPV-gated admission and duplicate rejection in Bend, consumers and both wallets; partial only because basket-name strictness and key/chain inputs are host/profile dependent and CLI is missing.
- Counterexample (hypothetical): No static contradiction found for admission: internalize_action.spv_checked gates on a verified SPV result before internalize_action.subject commits staged outputs (actions100.bend lines 1237-1247). Residual risk is host key/view trust, recorded as hypothetical.
- Recommended: Add a retained negative fixture: internalizeAction basket insertion with a p-prefixed or double-space basket through the consumer op, expecting rejection.
- Beads: bsv-j64p, bsv-j64p.46

## BRC-0046-R007 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 46 Wallet Transaction Output Tracking (Output Baskets)
- Requirement: The BRC-100 listOutputs response contains totalOutputs and outputs with outpoint, satoshis, optional lockingScript, spendable, optional customInstructions and optional tags; when include is 'entire transactions' the response may also contain BEEF data needed to validate the returned outputs.
- Rationale: Response shape, optional-field projection and BEEF page binding are implemented and fail closed, but they depend on host-supplied tracked/BEEF evidence and the CLI has no surface, so the guarantee is host-conditional rather than self-contained.
- Counterexample (hypothetical): Hypothetical distinguishing case: a host row whose satoshis disagree with its TrackedOutput is dropped by tracked_for amount matching, making the whole page ERR_MISSING_OUTPUT (interface100.bend lines 4640-4643) rather than returning the row without details. Inspected, not executed; behavior is fail-closed.
- Recommended: Keep retained fixtures for entire-transactions page without evidence (ERR_OUTPUT_BEEF) and with amount-mismatched tracked rows.
- Beads: bsv-j64p, bsv-j64p.46

## BRC-0046-R010 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 46 Wallet Transaction Output Tracking (Output Baskets)
- Requirement: Wallets may require user authorization before allowing an originator to insert, list, or relinquish basket outputs, per BRC-116 grouped basket permissions, admin basket restrictions and P-basket module delegation.
- Rationale: Bend policy layer and both wallet shells implement basket-scoped authorization, but raw consumer surfaces deliberately delegate authorization to the host and P-basket delegation is unreachable, so the MAY is satisfied only under the host contract.
- Counterexample (hypothetical): Hypothetical bypass: a direct consumer caller invoking op 55 relinquishOutput without host authorization succeeds if the state contains the output, because the consumer op has no permission parameter (wallet.mjs lines 640-652; wallet_bridge lines 3408-3422). Documented host contract, not exercised against a running wallet in this audit.
- Recommended: Add a consumer-level negative control showing relinquish denial propagates as bad-argument/permission error through C and JS when the host refuses.
- Beads: bsv-j64p, bsv-j64p.46

## BRC-0046-R011 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 46 Wallet Transaction Output Tracking (Output Baskets)
- Requirement: Spending an output stored in a basket removes it (abstract behavior carried into listOutputs/balance visibility).
- Rationale: Spend transitions mark basket outputs Spent and queries hide non-spendable rows, but physical removal and spendable classification depend on host status derivation across surfaces.
- Counterexample (hypothetical): Hypothetical distinguishing case: a host that supplies a spent output row with spendable=True would list and sum it, because queries100 trusts the row flag (lines 304-328). No wallet shell was found doing this; native derives available from status/held (wallet_actions.c line 410).
- Recommended: Differential fixture: sign a spend of a basketed output, then listOutputs/balance the basket and assert exclusion across Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.46

## BRC-0048-R004 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 48 Pay to Push Drop
- Requirement: The owner's public key is pushed after the drops and locked with OP_CHECKSIG
- Rationale: Recognition enforces the pubkey-push + CHECKSIG tail strictly (33/65-byte SEC-validated key), but the builder does not validate the key it pushes, so generated locks can fail recognition; ownership itself is necessarily a caller/signing property.
- Counterexample (hypothetical): Hypothetical distinguishing case: PushDropLock with a 2-byte sec serializes successfully but recognize_pushdrop_bytes rejects it - builder/recognizer asymmetry inspected in code, not executed. Static shape of the type (bare list wrapper) shows no length invariant.
- Recommended: Validate sec in pushdrop_build (sec_pubkey_ok) or document the trust boundary at the API; add a builder-reject lane.
- Beads: bsv-j64p, bsv-j64p.48

## BRC-0048-R005 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 48 Pay to Push Drop
- Requirement: The unlocking script comprises a digital signature from the owner's public key, enabling the owner to spend the token
- Rationale: The unlocking-script construction (single DER++sighash push) is exact, and generic execution can spend such locks (indirect SPV fixtures), but no bound PushDrop spend lane or template-level authorization check exists, so satisfaction is partial.
- Counterexample (hypothetical): Hypothetical: an unlocking script with a valid DER blob for the wrong key builds successfully via pushdrop_unlock_bytes; only downstream CHECKSIG execution rejects it. No PushDrop-specific execution gate was found.
- Recommended: Promote a 1-field PushDrop spend into a bound BRC-48 fixture lane (valid + wrong-key/tampered-signature negatives).
- Beads: bsv-j64p, bsv-j64p.48

## BRC-0048-R006 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 48 Pay to Push Drop
- Requirement: Each token output must contain at least one satoshi
- Rationale: The clause has no representation in the template layer and no enforcing builder was found; it is recorded as a host responsibility. This is partial satisfaction, not a proven violation, because no executed zero-satoshi PushDrop issuance path was demonstrated.
- Counterexample (hypothetical): Hypothetical distinguishing case: a transaction whose PushDrop-locked output has value 0 serializes normally through the generic tx codec (amount is an opaque LE8 field there); no inspected path rejects it as a token output. Not executed, hence not marked VIOLATED.
- Recommended: Add a >=1-satoshi admission check where PushDrop outputs are constructed/accepted (wallet or overlay layer) with a zero-value negative lane.
- Beads: bsv-j64p, bsv-j64p.48

## BRC-0048-R008 — JUSTIFIED_DEFERRAL / NOT_APPLICABLE
- BRC: 48 Pay to Push Drop
- Requirement: This standard defines no specific token forms and no requirements for higher-order overlays' transfer/conveyance validation
- Rationale: The clause deliberately leaves token forms and overlay validation undefined. Bend's template layer respects that boundary (recognition never implies validity), so deferral is justified and complete at this layer; overlay rules are assessed under their own BRCs.
- Counterexample (not_applicable): Not applicable: no counterexample exists against a scope exclusion; the risk would be inventing overlay rules inside the template, which inspected code does not do.
- Recommended: None for BRC-48; ensure overlay admission checks stay in overlay modules.
- Beads: bsv-j64p, bsv-j64p.48

## BRC-0052-R001 — JUSTIFIED_DEFERRAL / NOT_APPLICABLE
- BRC: 52 Identity Certificates
- Requirement: Terminology: Subject/Certifier/Verifier, core vs master vs verifiable certificates, field revelation key (random 32-byte) and keyring map are defined; MUST/SHOULD/MAY keywords are normative.
- Rationale: Terminology is documentary and is realized by the typed records assessed in R002-R021; no independent predicate exists to falsify. Records exist for every defined concept (core, master keyring, verifier keyring, 32-byte revelation keys enforced at encrypt/wrap boundaries), so deferral of the glossary itself is justified while its consequences are assessed downstream. Non-formality rationale: definitions alone impose no runtime behaviour beyond the clauses that use them.
- Counterexample (not_applicable): No counterexample applicable: glossary definitions impose no runtime predicate of their own.
- Recommended: Re-run the cited conformance fixtures at the audited revision and retain the records.
- Beads: bsv-j64p, bsv-j64p.50

## BRC-0052-R003 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 52 Identity Certificates
- Requirement: Core certificate JSON: exactly the signed members type, serialNumber, subject, certifier, revocationOutpoint, fields (map name->encrypted value) and signature.
- Rationale: The signed member set is exact in the Bend model and in consumer inspect output. JSON-level exactness (no extra/missing members, JSON parse preserving field text/order) is a host/consumer duty: Bend has no JSON parser for certificates, and the JS wallet's object reconstruction can reorder integer-like field names (R007). Hence PARTIAL at the JSON boundary, SATISFIED at the binary/record boundary.
- Counterexample (hypothetical): Hypothetical: a JSON certificate object carrying an extra member is accepted by hosts that only read known fields; Bend binary/record layers cannot see JSON extras at all, so exact-member enforcement is necessarily host-side.
- Recommended: Re-run the cited conformance fixtures at the audited revision and retain the records.
- Beads: bsv-j64p, bsv-j64p.50

## BRC-0052-R007 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 52 Identity Certificates
- Requirement: Historical field ordering: the TS reference orders Object.keys(fields) by host-locale localeCompare (stable, distinct-equal strings keep key order) - not UTF-8 byte order; reconstructing a preimage MUST reproduce the issuer's order and text and MUST NOT substitute another comparator; no single locale/comparator is designated canonical; JSON-only exchange SHOULD document the serialization environment, field-name schema and complete preimage vectors.
- Rationale: Bend satisfies the MUST NOT half perfectly: it never substitutes a comparator, never reorders, and a wrongly ordered reconstruction simply fails verification (fail-closed, see R025). It cannot satisfy the MUST-reproduce half for JSON-only inputs whose issuer order was lost, because the spec designates no replacement comparator and JSON objects in JS hosts may not even retain enumeration order for integer-like names. Environment documentation exists in fixture provenance (cert-mixed-frame fixtures record node/icu/locale en-AU and signed order). Hence PARTIAL: availability gap for order-lost JSON, no false-acceptance.
- Counterexample (hypothetical): Hypothetical distinguishing case: a TS-signed certificate whose fields object is rebuilt in alphabetical (Go sort.Strings-like) order and presented as JSON fails Bend verification with SigInvalid - correct fail-closed behaviour, but the certificate is unverifiable from that JSON. No executed reproduction this audit; ordering behaviour read from code + retained swapped fixture expectation.
- Recommended: Add a fixture/verifier case: TS-signed JSON with mixed-case/punctuation/non-ASCII names presented in issuer order (accept) vs sorted order (SigInvalid), recording the collation environment.; Document in consumer READMEs that JS Object.entries order (incl. integer-key reordering) is the reconstruction order.
- Beads: bsv-j64p, bsv-j64p.50

## BRC-0052-R011 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 52 Identity Certificates
- Requirement: Signature verification: protocolID [2,'certificate signature'], keyID '<type> <serialNumber>', counterparty = certifier public key, data = same preimage, signature = DER bytes from the hex string; top-level JSON member order is not signed but field enumeration order can matter - JSON maps MUST NOT be assumed to preserve the preimage and stable JSON stringification MUST NOT be used as the preimage.
- Rationale: Derivation, counterparty handling and strict DER are correct and SDK-fixture-pinned; Bend never uses JSON stringification as a preimage. The one divergence: keyID uses canonically re-encoded Base64 of the decoded type/serial bytes. For canonical issuer strings (all SDK fixtures) this is identical; for a hypothetical non-canonical-but-decodable issuer Base64 string, Bend would compute a different keyID and reject a valid certificate (fail-closed availability loss, never false acceptance). The JS consumer additionally rejects non-canonical Base64 at its boundary.
- Counterexample (hypothetical): Hypothetical distinguishing case: issuer signs with keyID built from an unpadded/non-canonical Base64 type string that decodes to the same 32 bytes; Bend re-encodes canonically, derives a different child key, and reports SigInvalid for a genuinely valid signature. Unconfirmed (no such fixture; SDK emits canonical strings), hence hypothetical.
- Recommended: Re-run the cited conformance fixtures at the audited revision and retain the records.
- Beads: bsv-j64p, bsv-j64p.50

## BRC-0052-R012 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 52 Identity Certificates
- Requirement: Field encryption: each field independently uses a random 32-byte revelation key Kf, UTF-8 plaintext, AES-256-GCM, encoded Base64(IV||ciphertext||tag) with IV MUST be 32 bytes and tag MUST be 16 bytes, no AAD in the current reference; only the encrypted fields map is signed - plaintext, revelation keys, keyrings and decrypted caches MUST NOT be signed.
- Rationale: All structural requirements (key/IV/tag sizes, no AAD, Base64 text form, encrypted-only signing) are enforced by Bend. Randomness/freshness of Kf and IVs is necessarily host-supplied entropy (pure Bend takes them as inputs); the audited JS wallet draws fresh 32-byte values per field. PARTIAL only for the entropy obligation.
- Counterexample (hypothetical): Hypothetical: a host reusing an IV/Kf pair across fields would leak GCM keystream XORs; Bend cannot detect reuse across separate calls. No audited caller reuses (JS draws fresh per field); labelled hypothetical.
- Recommended: Add a consumer-level fixture asserting distinct IVs/keys across fields of one prepared certificate (host-side check).
- Beads: bsv-j64p, bsv-j64p.50

## BRC-0052-R018 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 52 Identity Certificates
- Requirement: BRC-100 wallet-wire envelopes (proveCertificate submit/receive, listCertificates length-prefixing and optional keyring/verifier appends) do not change the BRC-52 core format.
- Rationale: Core-format invariance holds (wire envelopes wrap the same primitives; Bend engine never alters signed bytes). The PARTIAL mark is for BRC-100 result-shape completeness on the JS wallet surface (optional result fields unpopulated), which belongs primarily to the BRC-100 assessment; no BRC-52 core deviation was found.
- Counterexample (hypothetical): Hypothetical interop friction: a BRC-100 client expecting proveCertificate's optional certificate/verifier echo fields gets their absence from the JS wallet; core/keyring bytes are unaffected.
- Recommended: Re-run the cited conformance fixtures at the audited revision and retain the records.
- Beads: bsv-j64p, bsv-j64p.50

## BRC-0052-R020 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 52 Identity Certificates
- Requirement: Issuance acquisition: subject prepares encrypted fields + master keyring for the certifier, sends encrypted fields for signing, stores the returned core with its master keyring after verifying returned type, subject, certifier, fields, serial derivation, revocation outpoint and signature are acceptable for the issuance protocol in use.
- Rationale: Every enumerated check is performed, with serial derivation instantiated as the current Toolbox HMAC profile (the spec deliberately leaves derivation protocol-defined). Two qualifications: field equality is set-based (issuer could reorder fields if it re-signs - but the returned signature is then verified in admission, so integrity still binds to the certifier), and 'acceptable' revocation/type policy is delegated to the host trust policy. Hence PARTIAL rather than a clean SATISFIED for the generic (non-Toolbox) issuance space.
- Counterexample (hypothetical): Hypothetical: a non-Toolbox issuer using a different serial derivation would be rejected by complete_issuance's profile check despite presenting a validly signed certificate; spec allows protocol-specific derivation, so this is a profile-coverage gap, fail-closed.
- Recommended: Record which issuance profiles are supported (Toolbox today) in consumer docs; add a generic-profile admission path only if a second profile is required.
- Beads: bsv-j64p, bsv-j64p.50

## BRC-0052-R023 — JUSTIFIED_DEFERRAL / HOST_CONTRACT
- BRC: 52 Identity Certificates
- Requirement: Certifiers SHOULD publish clear revocation monitoring, reissuance and key-compromise rules; on certifier key compromise SHOULD revoke affected certificates and reissue under a new certifier identity key.
- Rationale: This SHOULD binds certifier operations (publication, monitoring, reissuance under a new key), not wallet/library code. Bend provides the technical prerequisites (revocation statuses, serial policies, new-issuer admission) and defers the operating practice to certifiers/hosts, which is the correct layering; hence JUSTIFIED_DEFERRAL rather than a code verdict. Non-formality rationale: no deterministic predicate in wallet code can verify that a certifier published rules.
- Counterexample (not_applicable): No counterexample applicable: an operating-practice SHOULD for external certifiers imposes no wallet-code predicate.
- Recommended: Re-run the cited conformance fixtures at the audited revision and retain the records.
- Beads: bsv-j64p, bsv-j64p.50

## BRC-0052-R024 — JUSTIFIED_DEFERRAL / NOT_APPLICABLE
- BRC: 52 Identity Certificates
- Requirement: Implementation basis (informative): this revision is grounded in ts-sdk Certificate/MasterCertificate/VerifiableCertificate and wallet-toolbox lifecycle behaviour.
- Rationale: Pure provenance text: it neither adds obligations nor changes bytes. Recorded so the audit trail shows the reference basis was treated as interop evidence only, per AGENTS.md section 3.1 (pinned BRC text is normative).
- Counterexample (not_applicable): No counterexample applicable: provenance statements impose no runtime predicate.
- Recommended: Re-run the cited conformance fixtures at the audited revision and retain the records.
- Beads: bsv-j64p, bsv-j64p.50

## BRC-0052-R026 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 52 Identity Certificates
- Requirement: Conformance checks SHOULD include: composed vs decomposed name lengths (2 vs 3 bytes, distinct signed names); the composed field-entry bytes 02 c3 a9 04 41 51 3d 3d with value length 4; recording the reference collation environment and verifying complete mixed-case/punctuation/non-ASCII signed preimage vectors by actual bytes; retained-prefix verification with exact parsed-value binding where reordering MUST fail.
- Rationale: All four SHOULD checks have concrete artifacts: published-check laws/fixtures with recorded collation environment, a complete mixed preimage vector, swapped-order and retained-prefix fixtures, and quantified prefix-binding laws. Residual gap: fixtures/laws were not re-executed under this audit's allocation (no verify/proof runs), and no machine-readable ordering-profile identifier exists (the spec itself notes JSON carries none).
- Counterexample (hypothetical): Hypothetical residual: a future runtime/collation change in fixture generation could silently alter expected orders; retained provenance (node/icu/locale + signed_order) makes such drift detectable by byte comparison.
- Recommended: Re-run certificates-interop fixtures (SDK verify/tamper, mixed, frame) at HEAD in the normal gate and retain records.; Keep collation-environment provenance in any new preimage fixture.
- Beads: bsv-j64p, bsv-j64p.50

## BRC-0052-R027 — JUSTIFIED_DEFERRAL / NOT_APPLICABLE
- BRC: 52 Identity Certificates
- Requirement: Revision notes and references (2026-09-30 clarification history; TS Certificate/utils/UTF8, Go serializer and ECMA-402 references) are informative provenance for this revision.
- Rationale: Revision history and bibliography impose no additional predicate; recorded for completeness of the document-order decomposition. The substantive clarification content (UTF-8 byte lengths, locale ordering, preserved signed representation) is assessed in R006-R008/R025.
- Counterexample (not_applicable): No counterexample applicable: revision notes/references impose no runtime predicate.
- Recommended: Re-run the cited conformance fixtures at the audited revision and retain the records.
- Beads: bsv-j64p, bsv-j64p.50

## BRC-0053-R001 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 53 Certificate Creation and Revelation
- Requirement: BRC-53 is historical as an application-to-wallet method set: current certificate behaviour is BRC-100/BRC-52 (acquireCertificate, listCertificates, proveCertificate, relinquishCertificate) and legacy createCertificate/findCertificates naming is deprecated.
- Rationale: Deprecation is enforced in the name table and pinned by a closed law, and the current methods are validated in interface100 and implemented in the JS wallet, but Bend forwards certificate execution to a host reply, so end-to-end currency is host-dependent.
- Counterexample (hypothetical): Hypothetical: a host exposing a legacy createCertificate alias would be rejected by substrates validation but could still be wired around it in host code; no such alias was found in Bend/wallet surfaces.
- Recommended: Add a wallet-surface driver case proving createCertificate/findCertificates are rejected at the extension boundary.
- Beads: bsv-j64p, bsv-j64p.51

## BRC-0053-R002 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 53 Certificate Creation and Revelation
- Requirement: An application may request certificate creation by providing certificateType, fieldObject, certifierUrl and certifierPublicKey (current profile: acquireCertificate issuance args type/certifier/fields/certifierUrl).
- Rationale: The four legacy parameters map cleanly onto current issuance validation in Bend and the JS wallet; execution (HTTP exchange) is host-supplied, so only the contract half is Bend-satisfied.
- Counterexample (hypothetical): Hypothetical: an application supplies a certifierUrl whose TLS endpoint is not controlled by certifierPublicKey; Bend validates URL shape (https_url_ok) but endpoint-to-key binding is the host transport's duty.
- Recommended: Qualify a default wallet issuance transport that binds certifierUrl to the certifier identity key and returns authenticatedIssuer.
- Beads: bsv-j64p, bsv-j64p.51

## BRC-0053-R003 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 53 Certificate Creation and Revelation
- Requirement: Legacy creation steps MUST be followed: initialise BRC-53 client with primary identity key, generate client nonce, POST /initialRequest, validate serialNumber/validationKey via nonces, BRC-2-encrypt fields and store concealed fields + revelation keyring, build CSR, POST /signCertificate, verify signed certificate, store it (current Toolbox profile: begin_issuance encrypts fields, complete_issuance verifies nonce tokens, serial, authenticated issuer, field equality and trust before storage).
- Rationale: The security-relevant halves of the legacy steps (subject-authenticated client, nonce-bound serial, encrypted fields+keyring, signature/trust verification before store) are implemented in the current HMAC profile; the literal /initialRequest+/signCertificate HTTP sequence and SHA-256 derivations are superseded and absent, and transport is host-only. Agrees with planning/brc-reviews/0053.md (historical only).
- Counterexample (hypothetical): Hypothetical: a compromised or lazy policy.issue callback returns a certificate for a different issuer/fields; Bend complete_issuance rejects issuer/subject/type/field/serial mismatches, but cannot itself establish that authenticatedIssuer was really authenticated by the transport.
- Recommended: End-to-end issuance fixture with a real (test) certifier HTTP server: wrong-issuer, substituted-fields and replayed-serverNonce negatives through prepare->issue->complete.
- Beads: bsv-j64p, bsv-j64p.51

## BRC-0053-R004 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 53 Certificate Creation and Revelation
- Requirement: The certificate creation response constitutes a valid, fully-signed BRC-52 identity certificate with no keyring.
- Rationale: Signature validity is checked before storage in Bend custody paths and the JS wallet returns only the signed public core; the exact legacy response framing is superseded by BRC-100 result shapes validated in interface100.
- Counterexample (hypothetical): Hypothetical: a host returns the master envelope alongside the certificate; sampled JS wallet present() returns only the inspected core, and Bend lifecycle keeps envelope in StoredCertificate (internal), so no such leak was found.
- Recommended: Pin a driver assertion that acquireCertificate results contain no keyring/envelope fields.
- Beads: bsv-j64p, bsv-j64p.51

## BRC-0053-R005 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 53 Certificate Creation and Revelation
- Requirement: If certificate creation cannot be fulfilled, the wallet SHOULD respond with a JSON Certificate Creation Error {status:"error", code (machine-readable string), description (human-readable, required)}.
- Rationale: Bend's WalletError exactly carries the legacy triple and engine errors normalise status="error"; the JS wallet/extension error mapping was sampled, not exhaustively traced, and legacy-specific codes (e.g. ERR_CERTIFIER_REJECTED_CSR) are not produced by Bend custody (transport is host-side).
- Counterexample (hypothetical): Hypothetical: JS wallet WalletError kinds (permission-denied/auth-failed/...) are internal; the extension mapping to BRC-100 error objects was sampled only at acquire/prove dispatch, so a malformed mapping would be a host-layer deviation.
- Recommended: Driver cases: denied approval, certifier rejection and bad-signature issuance each yield status/code/description with no keyring bytes.
- Beads: bsv-j64p, bsv-j64p.51

## BRC-0053-R006 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 53 Certificate Creation and Revelation
- Requirement: Certificate proof steps: verify certificate authenticity; ensure application and verifier are granted access to requested fields; decrypt field revelation keys with the primary identity key; encrypt them for verifierPublicIdentityKey; attach verifier keyring; return certificate for presentation.
- Rationale: All cryptographic steps (verify signature first, subset decrypt from master, rewrap only for the verifier) are implemented in Bend lifecycle/certificates_real and driven by the JS wallet; the legacy 'return cert+keyring' framing is superseded (BRC-100 returns keyringForVerifier only) and consent itself is host-side.
- Counterexample (hypothetical): Hypothetical: a host constructs DisclosureGrant broader than the user approved; lifecycle check_grant would pass (it trusts the grant record), so consent fidelity is a host contract - sampled JS wallet builds grant from the approved scope names only.
- Recommended: Negative driver: grant with extra field, wrong origin, wrong verifier and replaced core each fail disclose() with state unchanged.
- Beads: bsv-j64p, bsv-j64p.51

## BRC-0053-R007 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 53 Certificate Creation and Revelation
- Requirement: The certificate proof response constitutes a valid, fully-signed BRC-52 certificate with the attached field revelation keyring for the verifier.
- Rationale: Functionally satisfied in the current profile (verifier keyring created by Bend custody; envelope encoding available), but the literal combined response object is a superseded framing, hence PARTIAL rather than SATISFIED.
- Counterexample (hypothetical): Hypothetical: attaching the master keyring instead of the verifier keyring - encode_certificate_with_keyring accepts any subset names (keyring_names), so caller discipline (create_keyring_for_verifier output) is the control; sampled lifecycle disclose feeds only verifier wraps.
- Recommended: Fixture: prove -> encode envelope -> verifier decrypts exactly the revealed fields and no others.
- Beads: bsv-j64p, bsv-j64p.51

## BRC-0053-R008 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 53 Certificate Creation and Revelation
- Requirement: If certificate proof cannot be fulfilled, the wallet SHOULD respond with a JSON Certificate Proof Error {status:"error", code, description} (e.g. ERR_PERMISSION_DENIED).
- Rationale: Bend error plumbing and all-or-nothing disclosure are in place; exact legacy code strings are host-mapped in the current profile.
- Counterexample (hypothetical): Hypothetical: returning a partial keyring alongside an error would leak revealed keys for fields the user partially denied; sampled lifecycle disclose is all-or-nothing (Result), and JS proveCertificate throws before returning.
- Recommended: Driver case: denied proveCertificate yields error triple and zero keyring entries.
- Beads: bsv-j64p, bsv-j64p.51

## BRC-0053-R009 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 53 Certificate Creation and Revelation
- Requirement: Wallet-to-certifier communication occurs over a BRC-31 protected HTTPS interface; the wallet MUST engage BRC-31 authentication with the certifier and MUST authenticate using the same key that is the subject of the certificate.
- Rationale: The subject-key authentication requirement is encoded as cross-checks (subject derived from priv; issuer identity triple-equality; anyone-pub rejected), but the BRC-31/HTTPS engagement itself is entirely host-side with no shipped transport to audit.
- Counterexample (hypothetical): Hypothetical (adversarial): certifierUrl points to an attacker server that returns a self-signed cert with certifier=attacker; Bend trust_status (allowlisted certifier) and authenticatedIssuer equality reject it inside custody - but a host transport that fabricates authenticatedIssuer=expectedCertifier for an unauthenticated endpoint defeats the check. This is the residual host trust assumption.
- Recommended: Ship/qualify a default issuance transport (TLS + BRC-31/AuthReal or Toolbox profile) in the wallet with endpoint-substitution negatives.
- Beads: bsv-j64p, bsv-j64p.51

## BRC-0053-R010 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 53 Certificate Creation and Revelation
- Requirement: InitialRequest: clientNonce is a randomly generated 32-byte base64 string; certifier returns validationKey=SHA256(clientNonce||validationNonce) and serialNumber=SHA256(clientNonce||serialNonce) (base64) with both server nonces.
- Rationale: Literal legacy equations are absent everywhere (searched: no validationKey/serialNonce handling in Bend or wallet); the current profile provides equivalent nonce/serial binding with HMAC tokens, which is why this is PARTIAL (superseded) rather than satisfied verbatim. Agrees with planning/brc-reviews/0053.md.
- Counterexample (hypothetical): Hypothetical: a legacy-profile certifier expecting SHA256 validationKey/serial derivation cannot interoperate with begin_issuance/complete_issuance (different nonce lengths and MAC), so issuance against such a certifier fails closed at nonce/serial checks rather than silently issuing.
- Recommended: Document the profile break in wallet UX for certifierUrl issuance (which certifier profiles are supported) and add a legacy-profile rejection fixture.
- Beads: bsv-j64p, bsv-j64p.51

## BRC-0053-R011 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 53 Certificate Creation and Revelation
- Requirement: Certificate Signing Request: wallet POSTs {messageType:"certificateSigningRequest", type, clientNonce, serverSerialNonce, serverValidationNonce, validationKey, serialNumber, fields (encrypted), keyring (encrypted)} to /signCertificate; certifier signs and returns {status:"success"|"error", description, code, certificate}.
- Rationale: Field/keyring encryption into a CSR and signed-certificate return are implemented in the current profile across Bend custody + consumer bridge + JS wallet; the literal CSR field set and /signCertificate endpoint semantics are superseded and host-transported.
- Counterexample (hypothetical): Hypothetical: certifier returns status success with a certificate over different fields - complete_issuance issued_fields_match + serial HMAC reject it (see R003); a certifier returning an error object has no Bend-side parser (host transport must normalise to failure).
- Recommended: Qualify one concrete certifier profile end-to-end in the shipped wallet (default policy.issue) with CSR-substitution negatives.
- Beads: bsv-j64p, bsv-j64p.51

## BRC-0053-R012 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 53 Certificate Creation and Revelation
- Requirement: Disclosure MUST NOT over-reveal: only field revelation keys for fieldsToReveal are decrypted (after signature verification) and re-encrypted for the named verifier; requested names are valid and unique, and app/verifier access is checked before release.
- Rationale: Core selective-disclosure cryptography is fail-closed and subset-only in certificates_real + lifecycle, with a wallet test pinning exact-key output; the gap is the BRC-100 shape-validation layer, which is why this stays PARTIAL. This is the allocation's central BRC-53 risk and is controlled in the sampled production paths.
- Counterexample (hypothetical): Hypothetical: through the BRC-100 engine alone, prove_certificate_result_ok (interface100.bend:3313-3316) validates keyring entry shapes but does NOT subset-check returned keys against fieldsToReveal, so a faulty host reply could over-reveal at that layer; sampled JS/lifecycle paths subset-check, hence hypothetical not static.
- Recommended: Quantified law or driver fixture: host reply with extra keyring names vs fieldsToReveal must be rejected by the BRC-100 layer (or documented as trusted-host).; Execute wallet test_certificates.mjs prove/disclose lanes at HEAD and retain the record.
- Beads: bsv-j64p, bsv-j64p.51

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

## BRC-0065-R001 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 65 Transaction Labels and List Actions
- Requirement: New implementations MUST use BRC-100 createAction, internalizeAction and listActions behavior; the singular label request field, skip pagination field and BRC-8 envelope response model are deprecated for current wallets.
- Rationale: BRC-100 label/listActions semantics are implemented in Bend, consumers and both wallets; Bend itself does not persist labels (see R002) and CLI has no surface.
- Counterexample (hypothetical): No deprecated-field execution path found in typed records; the gap is persistence location (host metadata, not Bend WalletState) and missing CLI surface, recorded here as hypothetical rather than a static contradiction.
- Recommended: Document in the consumer matrix that label persistence is a wallet-host duty, with Bend as selector/projector.
- Beads: bsv-j64p, bsv-j64p.61

## BRC-0065-R002 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 65 Transaction Labels and List Actions
- Requirement: The labels field is an optional array on BRC-100 createAction and internalizeAction calls; labels are application-defined strings used to organize wallet actions.
- Rationale: Labels are accepted and validated on create/internalize and work end-to-end in both reference wallets, but the Bend engine/consumer create path discards them; persistence is entirely a host duty, contrary to a self-contained Bend reading of the clause.
- Counterexample (static_contradiction): Static distinguishing case: in the pure Bend engine, createAction with labels=['payment'] followed by listActions(labels=['payment']) over engine-produced state returns nothing, because exec_create_action ignores labels (interface100.bend lines 4347-4350) and WalletState/Draft have no label field. Wallet shells avoid this by persisting labels themselves.
- Recommended: Either persist labels in WalletState/Draft in Bend or add a retained fixture documenting that engine create+list requires host history rows; add a label-retention conformance case.
- Beads: bsv-j64p, bsv-j64p.61

## BRC-0065-R003 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 65 Transaction Labels and List Actions
- Requirement: Current BRC-100 validation normalizes labels by trimming whitespace and lowercasing; a label must be between 1 and 300 UTF-8 bytes, and the older letters/numbers/underscore-only restriction no longer applies.
- Rationale: The 1..300 UTF-8 bound and removal of the old charset restriction hold, and native wallet implements trim+lowercase, but Bend and the JS wallet reject-or-mismatch instead of normalizing, so normalization is only partially satisfied across surfaces.
- Counterexample (static_contradiction): Static distinguishing cases: (1) query label 'PAYMENT' vs stored 'payment' does not match in Bend queries100 bytewise labels_match (lines 736-745) nor JS wallet (no lowercasing, wallet_runtime.mjs lines 101-118); (2) label ' payment ' is rejected by Bend ident_in is_trimmed and JS checkActionLabels trim check, while native wallet_history.c lines 79-88 trims and accepts it. Inspection-proven surface divergence.
- Recommended: Add cross-surface normalization fixtures (trim, uppercase, tab) for create/query/list in Bend engine, JS runtime and native history; decide and document one canonical form.
- Beads: bsv-j64p, bsv-j64p.61

## BRC-0065-R005 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 65 Transaction Labels and List Actions
- Requirement: BRC-100 listActions retrieves wallet actions based on labels with optional inclusion flags includeLabels, includeInputs, includeInputSourceLockingScripts, includeInputUnlockingScripts, includeOutputs and includeOutputLockingScripts.
- Rationale: All six inclusion flags are typed, validated and projected in Bend and both wallets, but detail completeness depends entirely on host-supplied history rows.
- Counterexample (hypothetical): Hypothetical distinguishing case: includeInputs=true with host rows lacking input details returns actions with host-supplied (possibly empty) inputs rather than an error, because Bend validates shape not completeness (wallet_action_checked lines 2437-2438). Inspected, not executed.
- Recommended: Retain projection fixtures toggling each include flag across Bend engine and both wallets.
- Beads: bsv-j64p, bsv-j64p.61

## BRC-0065-R006 — VIOLATED / CONTRADICTION
- BRC: 65 Transaction Labels and List Actions
- Requirement: listActions offset pagination counts negative offsets back from the end of the result set.
- Rationale: Every audited surface treats listActions offset as unsigned nonnegative (or absent), so the pinned negative-offset count-back behavior is statically contradicted, unlike listOutputs where OffsetFromNewest implements it.
- Counterexample (static_contradiction): Static distinguishing case: listActions(offset=-1) cannot be represented in Bend ListActionsArgs (offset: U32, interface100.bend line 241), is rejected by JS WalletRuntime (offset < 0 check, wallet_runtime.mjs lines 2144-2147), and is read as absent/0 by native CompactSize handling (wallet_history.c lines 458-471). Code-inspection proven across all surfaces; no count-back path exists.
- Recommended: Either implement signed listActions offset (reuse ListOffset) end-to-end with fixtures for -1/-2, or record a spec-interpretation note if BRC-100 in fact restricts listActions offset to nonnegative.
- Beads: bsv-j64p, bsv-j64p.61

## BRC-0065-R008 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 65 Transaction Labels and List Actions
- Requirement: listActions limit maximum defaults to 10 and the response reports totalActions across all matches before offset/limit slicing.
- Rationale: Default limit 10 and pre-slice totals are implemented in Bend, consumers and wallets for nonnegative offsets; partial because negative offsets are violated (R006) and chunked-consumer totals are a caller duty.
- Counterexample (hypothetical): Hypothetical distinguishing case: a direct consumer caller splitting a large snapshot into chunks without offset carry-over would misreport totals; documented as caller duty in adapters/consumer/README.md line 265. Inspected, not executed.
- Recommended: Retain an 11+ row default-limit/total fixture through the engine and one chunked consumer paging fixture.
- Beads: bsv-j64p, bsv-j64p.61

## BRC-0065-R009 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 65 Transaction Labels and List Actions
- Requirement: listActions seekPermission indicates whether the wallet may seek user permission if needed and defaults to true.
- Rationale: Explicit false suppression is formalized in Bend and the JS wallet defaults correctly, but the absent-means-true default is a host contract rather than a Bend-enforced normalization.
- Counterexample (hypothetical): Hypothetical distinguishing case: an embedder wiring execute_engine (non-policy) with a ctx decision of PermitPromptRequired and absent seekPermission receives ERR_PERMISSION_REQUIRED without Bend applying the default-true seeking behavior (interface100.bend lines 5002-5009). Inspected, not executed.
- Recommended: Add a policy fixture: absent seekPermission + prompt-required grant event yields authorized execution after host approval.
- Beads: bsv-j64p, bsv-j64p.61

## BRC-0065-R010 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 65 Transaction Labels and List Actions
- Requirement: The listActions response is a BRC-100 ListActionsResult with totalActions and actions carrying txid, satoshis, status, isOutgoing, description and optional labels; current status values include completed, unprocessed, sending, unproven, unsigned, nosend, nonfinal and failed.
- Rationale: Response shape and typed status enum are implemented and revalidated, but status derivation is host-supplied and two Bend string labels differ from the pinned spellings.
- Counterexample (hypothetical): Hypothetical distinguishing case: a client string-matching status 'nosend' against Bend status_name output 'no-send' (queries100.bend line 248) would mismatch if a surface ever emits the Bend string form; typed wire codes (method_types ActionStatus) are the interoperable form. Inspected, not executed.
- Recommended: Verify each surface's emitted status strings against pinned line 95 values with a fixture.
- Beads: bsv-j64p, bsv-j64p.61

## BRC-0065-R011 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 65 Transaction Labels and List Actions
- Requirement: Wallets may require user authorization before an originator applies or queries labels, per BRC-116 grouped label checks and BRC-111 P-label delegation.
- Rationale: Label authorization is formalized in the Bend policy layer and enforced in both wallet shells including disclosed-label rechecks, but raw consumer surfaces trust the host permission input and P-label delegation does not exist (BRC-111).
- Counterexample (hypothetical): Hypothetical bypass: a direct consumer listActions caller passing permission='authorized' with rows containing labels it never authorized receives selected IDs, because the consumer op trusts the host permission enum (wallet.mjs lines 776-800). Documented host contract; wallet shells re-authorize disclosed labels.
- Recommended: Add a disclosed-label denial fixture (query label authorized, extra label on a matched action denied) across engine and JS wallet.
- Beads: bsv-j64p, bsv-j64p.61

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

## BRC-0069-R001 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 69 Revealing Key Linkages
- Requirement: Method 1 returns the BRC-42 root ECDH shared point between the user identity key and a specified counterparty (compressed encoding, also the HMAC key for child derivation).
- Rationale: Cryptographic definition is implemented at module level with compiled fixtures present, but unreachable in production graphs (library/consumer/wallet), hence PARTIAL not SATISFIED.
- Counterexample (hypothetical): Hypothetical reachability gap: schnorr_prove is reachable by direct Bend module import and the compiled conformance runner, but library.bend does not import key_linkage/linkage and no consumer/wallet op calls it - so Method 1 is not producible through any shipped surface (execution denial is R007).
- Recommended: Expose a qualified prover/verifier composition in library/consumer surfaces behind explicit authorisation, or keep module-only status explicit in capability evidence.
- Beads: bsv-j64p, bsv-j64p.65

## BRC-0069-R002 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 69 Revealing Key Linkages
- Requirement: Method 1 scope consequence: a recipient with identity public keys, derivation labels and ciphertext can compute offsets and the child ECDH/BRC-2 keys for that pair across protocols/key IDs (past and future), without the private keys; it does not enumerate unknown labels, unrelated pairs, unavailable ciphertext, or independent content keys.
- Rationale: Consequence follows from inspected derivation algebra in key_linkage.bend; there is no quantified law for the S+t(A+B)+t^2G identity (keylink laws cover envelope/scalar/proof-width), so evidence stays at inspected level. Agrees with planning/brc-reviews/0069.md.
- Counterexample (not_applicable): Not a failure mode: the algebra (child shared point S + t(A+B) + t^2 G for offset t) shows exactly the stated pair-wide consequence and its limits; no code counterexample was found, and no quantified law states the both-child identity - hence inspection-level PARTIAL.
- Recommended: Add a quantified/closed fixture: disclosed S + known invoice decrypts both parties' BRC-2 ciphertext for a second protocol never named in the grant.
- Beads: bsv-j64p, bsv-j64p.65

## BRC-0069-R003 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 69 Revealing Key Linkages
- Requirement: Implementations MUST NOT describe Method 1 as preserving BRC-2 confidentiality from the recipient or as a cryptographically limited single-protocol/time grant; wallets SHOULD explain pair-wide linkage and encryption consequences before authorising disclosure.
- Rationale: Code documentation carries the correct MUST NOT framing; the SHOULD (pre-authorisation explanation) is vacuous today because authorisation is impossible in shipped wallets. NON_FORMAL here means the wording obligation itself, while the underlying algebra is R002.
- Counterexample (hypothetical): Hypothetical: a future host exposing schnorr_prove directly to applications could misdescribe scope; current shipped surfaces refuse the method (R007), so no misleading live surface was found.
- Recommended: Pin the framing text in any future linkage UX copy review; keep header text in sync with BRC-69 revision history.
- Beads: bsv-j64p, bsv-j64p.65

## BRC-0069-R004 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 69 Revealing Key Linkages
- Requirement: Method 1 MUST NEVER be used where counterparty=self (would reveal internally used keys); it is also ineffective for counterparty=anyone whose private key is publicly known (1).
- Rationale: Self-exclusion is enforced in prover, verifier and record layers with a fixture; anyone is not explicitly rejected (spec labels it ineffective rather than MUST NOT, and the revealed point is public), hence PARTIAL.
- Counterexample (hypothetical): Hypothetical: counterparty=anyone (G) is not rejected by schnorr_prove or the BRC-72 check paths (only prover==counterparty equality); S then equals the prover's own public key (already public), so secrecy impact is nil but the method is accepted where the spec calls it ineffective.
- Recommended: Add anyone==G rejection (or explicit warning type) to schnorr_prove/decrypt_and_check paths with a fixture.
- Beads: bsv-j64p, bsv-j64p.65

## BRC-0069-R005 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 69 Revealing Key Linkages
- Requirement: Method 2 reveals only the invoice-specific offset (HMAC) for a specified BRC-43 protocol ID, key ID and counterparty without revealing the root shared secret; its narrower scope MUST NOT be read as an unconditional confidentiality guarantee (anyone/public-key caveat), and the offset is sensitive derivation material.
- Rationale: Derivation and verifier-side checked decryption exist at module level and the wallet forwards (non-payment) requests, but no shipped host provider produces Method-2 disclosures and the anyone caveat is unenforced - PARTIAL/HOST_CONTRACT in substance.
- Counterexample (hypothetical): Hypothetical: for counterparty=anyone the shared point is the prover's public key, so the offset is publicly recomputable from the invoice; no anyone rejection exists in the specific check path (only self), so a host could issue a worthless-but-accepted 'specific' revelation. Shipped wallets offer no provider, hence hypothetical.
- Recommended: Qualify a host specific-linkage provider with anyone/self/payment negatives and a verifier-side BRC-69 test.
- Beads: bsv-j64p, bsv-j64p.65

## BRC-0069-R006 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 69 Revealing Key Linkages
- Requirement: Protection of payloads: BRC-72 encryption protects delivery to the designated verifier only; once decrypted the verifier can retain/redistribute the point or offset, and transport encryption, privileged flags, permissions or timestamps do not constrain subsequent use or revoke disclosure.
- Rationale: Delivery-only protection is correctly modelled (verifier-bound decrypt-and-verify, explicit unverified type for Method 2, header documentation); enforcement beyond delivery is impossible by construction and correctly not claimed.
- Counterexample (hypothetical): Hypothetical: a host UI presenting revelationTime or a privileged flag as an expiry/revocation control would contradict the spec; no linkage UI exists in shipped wallets to inspect.
- Recommended: Keep 'no revocation after decryption' wording pinned in any future disclosure UX (see R003).
- Beads: bsv-j64p, bsv-j64p.65

## BRC-0069-R007 — VIOLATED / CONTRADICTION
- BRC: 69 Revealing Key Linkages
- Requirement: BRC-100 exposes the BRC-69 operations as wallet methods (revealCounterpartyKeyLinkage / revealSpecificKeyLinkage), so an authorised application can obtain a BRC-72-protected Method 1 or Method 2 disclosure through the wallet.
- Rationale: Consistent with BRC-100 R029 (same dispatcher line, same static proof): Method-1 wallet availability is contradicted, while module-level crypto (R001) exists unreachable. Method 2 forwards but has no provider (R005), so the exposure sentence fails for both methods, statically for Method 1. Agrees with planning/brc-reviews/0069.md 'application cannot invoke generic root disclosure'.
- Counterexample (static_contradiction): Static contradiction: for every RevealCounterpartyKeyLinkageArgs (valid, authorised, host-replied or not), the shared dispatcher matches ReqRevealCounterpartyKeyLinkage at interface100.bend:4953 and errors ERR_NOT_PERMITTED without consulting the host reply; code inspection alone proves the wallet method can never succeed. Identical finding to BRC-100 R029.
- Recommended: Decide and document: privileged separate operation with informed pair-wide consent (R003) or explicit BRC-100 deviation note; add a driver case pinning whichever behaviour is intended.
- Beads: bsv-j64p, bsv-j64p.65

## BRC-0069-R008 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 69 Revealing Key Linkages
- Requirement: Implementations SHOULD use the linkage methods only in privacy-maintaining ways and not reveal linkage information - especially counterparty root shared secrets - to the public; implementations that represented Method 1 as protocol-limited SHOULD update permission explanations and security documentation.
- Rationale: Behaviour exceeds the SHOULD (refusal rather than careful use) in the wallet, and in-repo documentation is corrected; no user-facing permission explanation exists to audit, hence PARTIAL. NON_FORMAL marks the documentation obligation only.
- Counterexample (hypothetical): Hypothetical: external documentation or a future host UI could still describe Method 1 as protocol-limited; in-repo docs (key_linkage/linkage headers) already carry the corrected framing and no live linkage UI was found.
- Recommended: Keep header/UX copy pinned to the 2026-09-30 clarification.
- Beads: bsv-j64p, bsv-j64p.65

## BRC-0069-R009 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 69 Revealing Key Linkages
- Requirement: Reference payloads: the reference KeyDeriver returns the compressed root shared point (Method 1) and the invoice-specific HMAC (Method 2); the ProtoWallet wrapper encrypts these disclosures for the designated verifier without changing derivation scope.
- Rationale: Payload derivations match the reference descriptions at module level; the encrypt-for-verifier wrapper exists only as verifier-side decryptors plus generic brc2_encrypt, with no production sender composition.
- Counterexample (hypothetical): Hypothetical interop: byte-level equality with ts-stack KeyDeriver/ProtoWallet outputs was not re-verified this audit (fixtures pin Bend-internal vectors, incl. brc94-schnorr-prove-fixed); a composition bug would only surface with a real sender.
- Recommended: Add a sender composition (schnorr_prove+brc2_encrypt -> CounterpartyRevelation) fixture byte-compared with the pinned SDK vector, behind the R007 decision.
- Beads: bsv-j64p, bsv-j64p.65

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

## BRC-0072-R001 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 72 Protecting BRC-69 Key Linkage Information in Transit
- Requirement: Counterparty-revelation payload: {type:'counterparty-revelation', prover, verifier, counterparty (hex identity keys), revelationTime (ISO string, also the BRC-43 key ID at security level 2 with protocol 'counterparty linkage revelation'), encryptedLinkage (base64 root shared secret)}.
- Rationale: Field set, protocol ID and key-ID construction match at module level (with the documented encrypted_proof profile addition); ISO/freshness semantics are host-side, hence PARTIAL.
- Counterexample (hypothetical): Hypothetical: a non-ISO or stale revelationTime string still forms an invoice and decrypts successfully in the crypto layer - freshness/ISO syntax are not established by counterparty_revelation_invoice (interface100 iso_timestamp_bool validates wallet results, but that path is denied/hostless).
- Recommended: Add ISO-8601 validation at the record/crypto boundary (or document host duty) plus a stale-timestamp fixture if freshness is required.
- Beads: bsv-j64p, bsv-j64p.68

## BRC-0072-R002 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 72 Protecting BRC-69 Key Linkage Information in Transit
- Requirement: Counterparty encryption: compute the BRC-69 Method-1 root shared secret, then BRC-2-encrypt it to the verifier's public key under protocol [2,'counterparty linkage revelation'] with key ID = current ISO timestamp.
- Rationale: Consistency with BRC-100 R029: R029 VIOLATED assesses the callable BRC-100 method; BRC-72 defines a payload procedure whose primitives/decryptor exist at module level, so PARTIAL (unreachable composition) rather than VIOLATED is the consistent verdict for this row. Agrees with planning/brc-reviews/0072.md.
- Counterexample (hypothetical): Missing composition (hypothetical reachability): no function builds a CounterpartyRevelation record from prover keys (searched constructors - only verifier-side destructuring in decrypt paths and the conformance runner), and the wallet method is hard-denied; the procedure is therefore implementable from primitives but not producible end-to-end today.
- Recommended: Add the composed sender (or explicitly de-scope it) once the BRC-69 R007 product decision is made; fixture byte-compare with pinned SDK ProtoWallet output.
- Beads: bsv-j64p, bsv-j64p.68

## BRC-0072-R003 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 72 Protecting BRC-69 Key Linkage Information in Transit
- Requirement: Counterparty decryption: the verifier decrypts the payload with its private key against the prover's public key under the specified protocol ID and key ID (timestamp).
- Rationale: Verifier-side procedure is complete at module level (including BRC-94 proof check binding prover/counterparty/S) but has no production caller outside the conformance runner; replay/freshness is host-side.
- Counterexample (hypothetical): Hypothetical replay: an old counterparty-revelation payload re-decrypts and re-verifies indefinitely (timestamp only selects the invoice key); Bend has no replay cache at this layer - hosts requiring freshness must enforce it.
- Recommended: Document replay semantics at the verifier API; add a stale-timestamp host-policy fixture if any surface claims freshness.
- Beads: bsv-j64p, bsv-j64p.68

## BRC-0072-R004 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 72 Protecting BRC-69 Key Linkage Information in Transit
- Requirement: Specific-revelation payload: {type:'specific-revelation', prover, verifier, counterparty, protocolID [level, protocol], keyID, encryptedLinkage} where encryption uses protocol 'specific linkage revelation <s> <p>' at level 2 with key ID equal to the disclosed specific key ID.
- Rationale: Payload/invoice construction matches the spec at module level, modulo the BRC-97 proof-envelope profile addition and host JSON framing.
- Counterexample (hypothetical): Hypothetical: a specific protocol name near the BRC-43 length limit makes the composed 'specific linkage revelation <s> <p>' name exceed limits and the invoice builder fails (BadContext) - fail-closed, but long names are simply unusable (see BRC-44 review).
- Recommended: Fixture: maximal-length protocol name through specific_revelation_invoice + decrypt roundtrip.
- Beads: bsv-j64p, bsv-j64p.68

## BRC-0072-R005 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 72 Protecting BRC-69 Key Linkage Information in Transit
- Requirement: Specific encryption: compute the BRC-69 Method-2 child offset for the specific protocol/key/counterparty, then encrypt the offset to the verifier's public key under the specific-revelation protocol above.
- Rationale: Primitives and wallet forwarding exist; the producing composition/provider does not ship, hence PARTIAL/HOST_CONTRACT in substance.
- Counterexample (hypothetical): Hypothetical absence-of-provider: an authorised application calling revealSpecificKeyLinkage through either shipped wallet receives unsupported/no-reply (extension rejects; runtime has no provider), so Method-2 BRC-72 payloads cannot be produced today - fail-closed, not a secrecy leak.
- Recommended: Qualify one host provider (JS wallet policy) producing specific payloads accepted by decrypt_and_check_specific_revelation.
- Beads: bsv-j64p, bsv-j64p.68

## BRC-0072-R006 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 72 Protecting BRC-69 Key Linkage Information in Transit
- Requirement: Specific decryption: the verifier decrypts with its private key against the prover's public key under the specified protocol ID and key ID; proof-type-0 payloads yield an explicitly unverified linkage result.
- Rationale: Decryption procedure is implemented and type-separated from verified results; production reachability is conformance-only and correctness of the link remains prover-asserted for proof-type 0.
- Counterexample (hypothetical): Hypothetical forged offset: a malicious prover encrypts an arbitrary 32-byte offset with a valid proof-type-0 envelope; decryption succeeds and returns UnverifiedSpecificLinkage - correct by design only if callers honour the unverified type.
- Recommended: Keep UnverifiedSpecificLinkage distinct in any future consumer API; add a forged-offset fixture asserting the unverified type.
- Beads: bsv-j64p, bsv-j64p.68

## BRC-0072-R007 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 72 Protecting BRC-69 Key Linkage Information in Transit
- Requirement: Implementation: use precise protocol/key IDs matching the linkage, accurate timestamps as counterparty-revelation key IDs, ensure secure decryption, verify received payloads are legitimate (accurate key linkages), and store linkage information encrypted away from less sensitive data.
- Rationale: Checked-layer binding implements 'verify legitimacy' for both payloads and counterparty proof verification is cryptographic; gaps are timestamp ISO/freshness (presence only), low-level specific counterparty non-binding (mitigated upstream), and encrypted storage (host, no Bend store). Agrees with planning/brc-reviews/0072.md.
- Counterexample (static_contradiction): Static finding (mitigated): in the low-level Crypto.decrypt_and_check_specific_revelation the specific record's counterparty field enters only the self-check - the BRC-2 invoice/decrypt uses prover public key + outer invoice (level/protocol/keyID), so editing the claimed counterparty preserves low-level decryption; linkage.check_specific_revelation mitigates by context equality before crypto, and no production caller uses the low-level path unchecked.
- Recommended: Document 'never call Crypto.decrypt_and_check_specific_revelation without linkage context' at the API, or bind counterparty into the specific transcript; add ISO timestamp validation fixture.
- Beads: bsv-j64p, bsv-j64p.68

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

## BRC-0087-R001 — JUSTIFIED_DEFERRAL / HOST_CONTRACT
- BRC: 87 Standardized Naming Conventions for BRC-22 Topic Managers and BRC-24 Lookup Services
- Requirement: Network services dealing with the same transactions and protocols should negotiate and agree on a common name for their topic managers and lookup services
- Rationale: The SHOULD is a deployment/negotiation convention between independent node operators. Bend supplies the shared grammar validator (assessed separately) but rightly contains no negotiation protocol; deferring the negotiation itself to operators is justified and documented here rather than claimed as implemented.
- Counterexample (hypothetical): Hypothetical: two overlays advertise the same service under different names (e.g. tm_files vs tm_uhrp_files); each validator passes locally, yet clients cannot discover the service across nodes. Not executed and not attributable to a Bend code path.
- Recommended: Host contract: operators publish the agreed name in CHIP/CLAP adverts (BRC-23) rather than negotiating inside Bend.
- Beads: bsv-j64p, bsv-j64p.82

## BRC-0087-R002 — JUSTIFIED_DEFERRAL / HOST_CONTRACT
- BRC: 87 Standardized Naming Conventions for BRC-22 Topic Managers and BRC-24 Lookup Services
- Requirement: Names should be consistent across implementations, clear and descriptive, and concise (while names embedding an on-chain identifier such as the BRC-207 per-asset names are necessarily longer)
- Rationale: Consistency has a formalizable core (the Master Rules and prefixes, assessed in R003-R010), but clarity/descriptiveness/conciseness are judgement guidelines. Deferring those qualities to authors and reviewers is justified; only the deterministic length bound embedded in the guideline is treated as assessable, under R006.
- Counterexample (hypothetical): Hypothetical: tm_x passes every grammar rule yet is undescriptive; no Bend check can reject it without inventing a descriptiveness oracle the BRC does not define.
- Recommended: Keep length/grammar in the validator; leave descriptiveness to code/operator review guidelines.
- Beads: bsv-j64p, bsv-j64p.82

## BRC-0087-R003 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 87 Standardized Naming Conventions for BRC-22 Topic Managers and BRC-24 Lookup Services
- Requirement: Master Rule 1: a name may contain only lower-case letters, digits (0-9) and underscores
- Rationale: The charset rule is implemented exactly (including rejecting '$' and upper-case) and is called from pkgs overlay admission/lookup paths, but the overlay modules are outside the library.bend v2 public graph and no CLI/C/JS/wallet surface exposes the validator, so satisfaction is partial by surface.
- Counterexample (hypothetical): Hypothetical distinguishing case: tm_uhrp$files or Tm_foo must fail; inspected digit/lower/underscore ranges reject both classes, and the dollar lane exists in the runner. No such acceptance was found on inspection.
- Recommended: Execute overlay-adverts contract lanes (brc87-*) at this revision and record retained results.; Consider exposing overlay_adverts in library.bend if overlay naming is a supported public feature.
- Beads: bsv-j64p, bsv-j64p.82

## BRC-0087-R004 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 87 Standardized Naming Conventions for BRC-22 Topic Managers and BRC-24 Lookup Services
- Requirement: Master Rule 2: a name must not start or end with an underscore
- Rationale: Both edge conditions are implemented and lane-covered in the pkgs validator/runner, but the validator is not exposed via library.bend, CLI, C/JS or either wallet, so the requirement is only partially satisfied across surfaces.
- Counterexample (hypothetical): Hypothetical: _tm_x and tm_x_ must both fail while tm_x passes; inspected edge predicates and runner lanes match, with no accepting path found.
- Recommended: Execute brc87-rej-leading/trailing-underscore lanes and retain results.
- Beads: bsv-j64p, bsv-j64p.82

## BRC-0087-R005 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 87 Standardized Naming Conventions for BRC-22 Topic Managers and BRC-24 Lookup Services
- Requirement: Master Rule 3: a name must not contain consecutive underscores
- Rationale: Rule implemented exactly in the pkgs validator with a closed law and runner lane, but reachable only through pkgs overlay modules/conformance runner, not the public library or consumer surfaces.
- Counterexample (hypothetical): Hypothetical: tm__x and a__b must fail; the stateful scan rejects the second consecutive underscore wherever it occurs.
- Recommended: Execute the double-underscore lane at this revision.
- Beads: bsv-j64p, bsv-j64p.82

## BRC-0087-R006 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 87 Standardized Naming Conventions for BRC-22 Topic Managers and BRC-24 Lookup Services
- Requirement: Master Rule 4: a name must be no longer than 256 bytes
- Rationale: The 256-byte bound is implemented with the correct off-by-one (257+ rejected) and boundary fixtures exist, but only in the pkgs validator/runner surface, not the public library or consumers.
- Counterexample (hypothetical): Hypothetical boundary: a 256-byte tm_ name must pass and a 257-byte name must fail; inspected >=257 threshold and the tm256/tm257 runner fixtures pin exactly that boundary. Not executed.
- Recommended: Execute brc87-ok-256/brc87-rej-too-long lanes; optionally add a 256-byte ls_ boundary lane.
- Beads: bsv-j64p, bsv-j64p.82

## BRC-0087-R007 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 87 Standardized Naming Conventions for BRC-22 Topic Managers and BRC-24 Lookup Services
- Requirement: Topic manager names must use the tm_ prefix (BRC-22 namespace)
- Rationale: The tm_ prefix rule is correctly implemented and reached from overlay_core topic admission in pkgs, but is not exposed through library.bend, CLI, the C/JS bridge or either wallet found by search.
- Counterexample (hypothetical): Hypothetical distinguishing case: ls_slap presented as a topic manager or ws_uhrp must fail with WrongPrefix; inspected prefix gate does so, while tm_ alone additionally fails the trailing-underscore master rule.
- Recommended: Execute tm-ok/tm-rej-wrong-prefix/tm-rej-ls-namespace runner lanes.
- Beads: bsv-j64p, bsv-j64p.82

## BRC-0087-R008 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 87 Standardized Naming Conventions for BRC-22 Topic Managers and BRC-24 Lookup Services
- Requirement: Lookup service names must use the ls_ prefix (BRC-24 namespace)
- Rationale: The ls_ rule mirrors tm_ exactly and is reached from the BRC-24 lookup boundary in pkgs, but remains outside the public library and all consumer surfaces searched.
- Counterexample (hypothetical): Hypothetical: tm_slap presented as a lookup service must fail; inspected ls_ gate rejects it (runner lane ls-rej-wrong-prefix exists).
- Recommended: Execute ls-ok/ls-rej-wrong-prefix lanes; expose overlay modules publicly or document pkgs-only status.
- Beads: bsv-j64p, bsv-j64p.82

## BRC-0087-R009 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 87 Standardized Naming Conventions for BRC-22 Topic Managers and BRC-24 Lookup Services
- Requirement: The prefix must be followed by a descriptor of the topic / a brief descriptor of the lookup service functionality
- Rationale: The structural half (something must follow the prefix) is enforced indirectly by Master Rule 2, but the descriptive half is a NON_FORMAL guideline with no predicate; satisfaction is therefore partial by construction.
- Counterexample (hypothetical): Hypothetical: tm_a is grammatically accepted though undescriptive, and tm_ is rejected only via the trailing-underscore rule. No code path was found that measures descriptiveness, and none is defined by the BRC.
- Recommended: No code change recommended; keep descriptor quality in operator review checklists.
- Beads: bsv-j64p, bsv-j64p.82

## BRC-0087-R010 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 87 Standardized Naming Conventions for BRC-22 Topic Managers and BRC-24 Lookup Services
- Requirement: Examples conform: tm_uhrp_files, tm_tempo_songs, tm_color_<txid>_<vout> and ls_uhrp_files, ls_tempo_songs_search, ls_color_<txid>_<vout>
- Rationale: Spec examples tm_uhrp_files/ls_ forms are law-pinned and the per-asset shape is lane-present in shortened form; full-length BRC-207 color names follow from the generic grammar but lack a dedicated executed lane.
- Counterexample (hypothetical): Hypothetical: tm_color_<64 lowercase hex>_<vout> must pass; generic grammar accepts it (charset/length/prefix), but no full-length fixture was found, only the deadbeef_3 stand-in.
- Recommended: Add tm_color_/ls_color_ full 64-hex lanes to the overlay-adverts runner.
- Beads: bsv-j64p, bsv-j64p.82

## BRC-0087-R011 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 87 Standardized Naming Conventions for BRC-22 Topic Managers and BRC-24 Lookup Services
- Requirement: Each overlay node/service provider must update existing names and ensure new implementations follow these conventions (rename existing topic managers and lookup services accordingly)
- Rationale: The validation half of the MUST is implemented on pkgs admission/lookup paths, but the renaming/migration half is necessarily an operator action with no Bend tooling; the requirement is therefore only partially satisfied inside the codebase.
- Counterexample (hypothetical): Hypothetical: a deployed service still named 'files' passes no Bend check because no Bend component renames it; admission through topic_admission_valid rejects it, but discovery by external peers remains the operator's duty. Not executed.
- Recommended: Document the operator rename duty in overlay deployment guidance; no Bend renaming tool is proposed.
- Beads: bsv-j64p, bsv-j64p.82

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

## BRC-0103-R001 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 103 Peer-to-Peer Mutual Authentication and Certificate Exchange Protocol
- Requirement: BRC-103 messages MUST NOT define an alternate certificate binary layout or signature preimage; JSON carries the BRC-52 core plus unsigned extensions such as verifier keyring, binary carries BRC-52 CertificateBinary or the length-prefixed certificate-with-keyring envelope.
- Rationale: Binary path (the security-relevant one) reuses BRC-52 exactly; JSON carry is host-defined and unimplemented in Bend, hence PARTIAL.
- Counterexample (hypothetical): Hypothetical: a host JSON layer that reorders certificate fields or regenerates the binary could break BRC-52 signature validity - Bend verifies signatures over its parsed core, so such tampering fails verification rather than passing with a Bend-defined alternate layout.
- Recommended: Fixture: JSON-carried certificate parsed by a reference host adapter must verify identically (byte-exact core).
- Beads: bsv-j64p, bsv-j64p.94

## BRC-0103-R002 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 103 Peer-to-Peer Mutual Authentication and Certificate Exchange Protocol
- Requirement: Master Certificate = BRC-52 core + complete master keyring, normally wallet-stored and not sent to ordinary verifiers; Verifiable Certificate = core + verifier-specific keyring with all encrypted fields present but revelation keys only for disclosed fields.
- Rationale: Types and constructors model both forms correctly; the not-sent-to-verifiers half is holder/host discipline with no Bend enforcement at the envelope encoder.
- Counterexample (hypothetical): Hypothetical: a host passes master-keyring certificates as certs_to_send to receive_initial_request; Bend encodes them into initialResponse without a completeness/verifier-binding check (encode_one_cert only checks encodability) - holder-side discipline is the control, sampled SDK-style flows use create_keyring_for_verifier outputs.
- Recommended: Optional Bend guard: encode_certificate_bundle variant requiring verifier-wrapped entries for peer exchange.
- Beads: bsv-j64p, bsv-j64p.94

## BRC-0103-R003 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 103 Peer-to-Peer Mutual Authentication and Certificate Exchange Protocol
- Requirement: Certificate creation, signature verification, field decryption and revocation checks MUST follow BRC-52; the verifier MUST verify the BRC-52 core signature before accepting any decrypted field and MUST treat a spent non-sentinel revocationOutpoint as revoked.
- Rationale: Signature-before-decrypt ordering and spent-outpoint revocation are implemented in the reachable library path with fixtures present; freshness of the revocation view is a host contract, hence PARTIAL.
- Counterexample (hypothetical): Hypothetical stale-view attack: host accepts certificates against an old unspent observation after the outpoint is spent elsewhere; Bend cannot detect staleness - session TTL/time policy and host view refresh are the controls (fixtures include revocation-refresh-blocks-use).
- Recommended: Execute auth-real revocation lanes at HEAD and retain record; add a stale-view expiry fixture.
- Beads: bsv-j64p, bsv-j64p.94

## BRC-0103-R004 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 103 Peer-to-Peer Mutual Authentication and Certificate Exchange Protocol
- Requirement: Each peer message contains version, messageType (initialRequest|initialResponse|certificateRequest|certificateResponse|general), identityKey, nonce fields, signature, and optional certificates/requestedCertificates/payload.
- Rationale: Record-level message model is complete in the library; wire/JSON encoding is not implemented in Bend (legacy auth.bend record parsing is BRC-31-scoped and distinct), hence PARTIAL.
- Counterexample (hypothetical): Hypothetical: a host adapter accepting unknown messageType strings or mis-mapping yourNonce would bypass session lookup binding; Bend constructors only produce the five typed forms and receive_* dispatch on records.
- Recommended: Publish a reference JSON mapping fixture (one message of each type) against auth_real records.
- Beads: bsv-j64p, bsv-j64p.94

## BRC-0103-R005 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 103 Peer-to-Peer Mutual Authentication and Certificate Exchange Protocol
- Requirement: The protocol mandates no specific transport; any medium that delivers messages reliably/semi-reliably and allows receiving peer messages (HTTP, WebSockets, Bluetooth, NFC, local calls) can be used.
- Rationale: Transport independence is genuinely achieved (pure transitions, HTTP helpers belong to BRC-104); no transport implementation ships, which the MAY permits - PARTIAL reflects host delivery duties, not a Bend defect.
- Counterexample (hypothetical): Hypothetical: a duplicating/reordering transport is safe only if the host serialises transitions per session; Bend functions are pure over caller-supplied AuthState snapshots, so concurrent application of two successors would fork replay state (host contract).
- Recommended: Document the serialise-and-publish-successor contract at any future transport binding.
- Beads: bsv-j64p, bsv-j64p.94

## BRC-0103-R006 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 103 Peer-to-Peer Mutual Authentication and Certificate Exchange Protocol
- Requirement: A session record contains isAuthenticated, locally generated random 256-bit sessionNonce, peerNonce, and peerIdentityKey; it is created/updated when a handshake starts or completes, and nonces+signatures make replay fail.
- Rationale: Session model matches the spec field-for-field in the library; creation/update points are the transition functions (R007/R011), persistence is host-side.
- Counterexample (hypothetical): Hypothetical: host persists AuthState non-atomically (crash between certificate release and successor-state commit) - replay window is a host persistence property; Bend transitions return state+result atomically for the host to commit together.
- Recommended: Retain a host-integration fixture: crash-restart between transitions replays fail.
- Beads: bsv-j64p, bsv-j64p.94

## BRC-0103-R007 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 103 Peer-to-Peer Mutual Authentication and Certificate Exchange Protocol
- Requirement: Handshake: A sends initialRequest{messageType, identityKey=A, initialNonce=A_Nonce[, requestedCertificates]}; B replies initialResponse{identityKey=B, initialNonce=B_Nonce, yourNonce=A_Nonce[, certificates], signature over (A_Nonce+B_Nonce)}; A verifies via that signature and marks the session authenticated.
- Rationale: Handshake transcripts, echo and responder authentication match §6.1 in the pure state machine (capability cl-103-handshake-replay); mutual authentication completes on the first signed follow-up, and nonce-size profile differs from the SDK's 48-byte nonces (R018).
- Counterexample (hypothetical): Adversarial note (by-design asymmetry): §6.1 authenticates only B; A's claimed identity in the unsigned initialRequest is unproved until A's first signed follow-up (certificateRequest/Response or general), which Bend treats as A's proof (receive_* set is_authenticated only after signature+identity checks). Hosts must not release A's certificates to an unproved claimant (R002/R011).
- Recommended: Fixture: responder must not release certificates in initialResponse before initiator proof in deployments requiring mutual auth pre-release.
- Beads: bsv-j64p, bsv-j64p.94

## BRC-0103-R008 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 103 Peer-to-Peer Mutual Authentication and Certificate Exchange Protocol
- Requirement: Each party uses a cryptographically secure random generator for nonces (e.g. 32 bytes); the verifying side must ensure the nonce is matched/echoed in subsequent messages (optional HMAC-based nonce tracking).
- Rationale: Echo-matching is structural (session lookup by your_nonce + consumed-challenge rejection); CSPRNG quality is unprovable in Bend and correctly a host input.
- Counterexample (hypothetical): Hypothetical: weak/reused host RNG nonces (predictable session_nonce) would let an attacker precompute or collide sessions; Bend enforces width/uniqueness-in-state only, not entropy quality.
- Recommended: Host qualification: CSPRNG-backed nonce generation + uniqueness across restarts (persisted counter/state).
- Beads: bsv-j64p, bsv-j64p.94

## BRC-0103-R009 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 103 Peer-to-Peer Mutual Authentication and Certificate Exchange Protocol
- Requirement: Message signing: collect relevant data (general messages sign payload plus ephemeral requestNonce+peerNonce binding), sign via BKDS BRC-100 mechanisms, place in signature field; verification recomputes the preimage and verifies with the alleged identityKey, rejecting invalid signatures.
- Rationale: Signing/verification is real secp256k1/BRC-43 (no caller-supplied sig_ok booleans) and general/cert follow-ups sign payload/policy/bundle data with nonce-bound invoice keyIDs; the §6.1 preimage is exactly the spec's (A_Nonce+B_Nonce), so gaps above are spec-inherent rather than Bend deviations - but they bound the MITM claim, hence PARTIAL.
- Counterexample (hypothetical): Hypothetical transcript gaps: the initialResponse signature covers only the nonce pair - version, identityKey fields and attached certificates are not in the preimage (identity is bound via the pairwise child-key derivation; certificates are separately BRC-52-verified; version is only shape-checked). A MITM downgrading the version string to another valid value is not detected by the signature; certificate substitution fails BRC-52/subject checks.
- Recommended: Consider documenting (not silently changing) the unsigned transcript fields; interop fixtures vs SDK JSON signing profile (bsv-av1e.44).
- Beads: bsv-j64p, bsv-j64p.94

## BRC-0103-R010 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 103 Peer-to-Peer Mutual Authentication and Certificate Exchange Protocol
- Requirement: Certificate exchange: certificateRequest carries RequestedCertificates{certifiers[], types: certTypeID->fields[]}; certificateResponse carries verifiable certificates matching requested type/certifier with encrypted fields, re-encrypted verifier keys and certifier signature.
- Rationale: Request signing, response matching (type/certifier/fields), verifier-key decryption and signature checks are implemented; exact-set completeness of requested disclosures is a host policy above Bend's nonempty gate.
- Counterexample (hypothetical): Hypothetical: a peer returns a valid certificate of an unrequested type - rejected (find_requested_fields None -> CertificatePolicyMismatch L792-793) or an extra unrequested field key - rejected by allowed-fields decrypt gate (L777). A minimum-set policy (all requested types must be present) is host-side: Bend requires a nonempty accepted subset when certificates are required, not exact-set completeness.
- Recommended: Host-level exact-set check fixture: response missing one requested type/field must be treated as policy failure by the host.
- Beads: bsv-j64p, bsv-j64p.94

## BRC-0103-R011 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 103 Peer-to-Peer Mutual Authentication and Certificate Exchange Protocol
- Requirement: General messages: after handshake completion (isAuthenticated=true both sides) peers exchange arbitrary payloads; the general message carries a fresh nonce, references the peer nonce, and its signature covers payload plus nonces.
- Rationale: General exchange is fully transactional in Bend (auth+cert gates, replay consumption, payload signature with nonce-bound keyID); the both-sides-authenticated invariant is reached asymmetrically across the first signed follow-ups, as §6.1's single signature implies.
- Counterexample (hypothetical): Adversarial semantics: receive_general_message sets is_authenticated=True on the first validly signed general message (L1332) - on the responder side this is the initiator's first key proof (see R007), so 'both sides authenticated after handshake' holds only once each side has signed; hosts must not treat the pending responder session as authenticated before that proof.
- Recommended: Document first-signed-follow-up authentication semantics for embedders; fixture both directions.
- Beads: bsv-j64p, bsv-j64p.94

## BRC-0103-R012 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 103 Peer-to-Peer Mutual Authentication and Certificate Exchange Protocol
- Requirement: Replay protection: nonces MUST be unique and used once; the receiver ensures the same nonce is not accepted more than once.
- Rationale: Single-use enforcement is complete inside the state machine (branch-quantified laws + consumed-challenge law + fixtures); cross-restart/fork durability is host-side by design.
- Counterexample (hypothetical): Hypothetical state-fork replay: if a host applies two different messages to the same AuthState snapshot and keeps both successors, the same nonce can be accepted once per branch - Bend functions are pure, so serialisation/atomic publish is the host's replay guarantee (capability-evidence states this assumption).
- Recommended: Host integration test: concurrent/forked successor publishing must be rejected by the embedder's store CAS.
- Beads: bsv-j64p, bsv-j64p.94

## BRC-0103-R013 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 103 Peer-to-Peer Mutual Authentication and Certificate Exchange Protocol
- Requirement: Man-in-the-middle protection: the handshake uses mutual signature verification; if a middle party modifies data, signature verification fails.
- Rationale: Modification of signed data fails closed throughout; the claim is PARTIAL only via the spec-inherent unsigned transcript fields of §6.1 and host transport duties.
- Counterexample (hypothetical): Hypothetical residual MITM surface: fields outside signed preimages (initialResponse version; identityKey is derivation-bound but not preimage-bound; certificates separately verified) - see R009. Payload/policy/bundle tampering in follow-ups fails signature verification.
- Recommended: Mutation fixtures per message type at HEAD (altered identity/version/cert-list) with retained records.
- Beads: bsv-j64p, bsv-j64p.94

## BRC-0103-R014 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 103 Peer-to-Peer Mutual Authentication and Certificate Exchange Protocol
- Requirement: Certificate revocation: the revocationOutpoint can be polled/monitored on the ledger; a spent outpoint implies revocation and non-zero outpoints MUST be checked.
- Rationale: Revocation semantics (spent/unknown/sentinel/wrong-txid/vout) are implemented with fail-closed unknowns; ledger polling/freshness is host-side.
- Counterexample (hypothetical): Hypothetical: host never refreshes the view after session establishment - a certificate revoked mid-session remains accepted until TTL/expiry; Bend provides the refresh hook and invalidation, polling itself is host/ledger work.
- Recommended: Host fixture: spend revocation outpoint mid-session -> refresh view -> general/cert use blocked.
- Beads: bsv-j64p, bsv-j64p.94

## BRC-0103-R015 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 103 Peer-to-Peer Mutual Authentication and Certificate Exchange Protocol
- Requirement: Selective disclosure security: fields are properly encrypted with randomly derived keys and revelation keys are re-encrypted only for intended verifiers.
- Rationale: Receiver allowlist + holder subset wrapping implement the rule in Bend; key-generation entropy is host-side.
- Counterexample (hypothetical): Hypothetical: holder-side random key derivation quality is caller entropy (field keys/IVs are inputs); Bend enforces shapes/subsets, not RNG quality - see BRC-53 R003/R012.
- Recommended: Execute cert-exchange fixtures (unrequested-field, tampered-keyring negatives) at HEAD.
- Beads: bsv-j64p, bsv-j64p.94

## BRC-0103-R016 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 103 Peer-to-Peer Mutual Authentication and Certificate Exchange Protocol
- Requirement: Privilege escalation: session state must be carefully managed so a partially authenticated session does not gain privileges.
- Rationale: Bend state machine separates transport authentication from certificate validation and gates every privileged send/receive; residual risk is embedder misreading of the two flags.
- Counterexample (hypothetical): Hypothetical host-side escalation: treating InitialRequestOut (responder pending session, is_authenticated=False) or an initialResponse with pending certificates as fully privileged - Bend returns the flags explicitly, butembedders must honour certificates_validated, not is_authenticated alone.
- Recommended: Embedder guidance + fixture: general before cert-validated and cert-response before auth each fail closed.
- Beads: bsv-j64p, bsv-j64p.94

## BRC-0103-R017 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 103 Peer-to-Peer Mutual Authentication and Certificate Exchange Protocol
- Requirement: Transport security: although messages are authenticated, transport-level encryption (e.g. TLS) can still be beneficial to hide lengths/frequencies; this protocol does not encrypt any data by itself (payloads/certificates travel readable).
- Rationale: Host-contract by the spec's own text ('does not encrypt any data by itself'); Bend correctly implements authentication without pretending confidentiality. NON_FORMAL marks the deployment advice; the absence is documented, not hidden.
- Counterexample (hypothetical): Hypothetical metadata leak: over plaintext HTTP/localhost-style transports, payloads, certificate fields-present and message timing are observable despite valid signatures - spec-acknowledged, host-mitigated only.
- Recommended: Deployment checklist in any future transport binding: TLS required for sensitive payloads.
- Beads: bsv-j64p, bsv-j64p.94

## BRC-0103-R018 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 103 Peer-to-Peer Mutual Authentication and Certificate Exchange Protocol
- Requirement: Data types/storage: nonces are 32 bytes, public keys 33-byte compressed DER, certificate fields use varint length-prefixing; a session manager maps sessionNonce+peerIdentityKey to a single in-memory record.
- Rationale: Width/encoding rules match §8 within Bend's profile; the SDK 48-byte profile divergence and host session-manager persistence keep this PARTIAL.
- Counterexample (hypothetical): Hypothetical interop break: the pinned SDK profile uses 48-byte HMAC nonces (prior reviews, bsv-av1e.44); Bend's exactly-32 nonce_ok rejects SDK-profile sessions outright (fail-closed, but cross-profile sessions are unestablished today).
- Recommended: Decide nonce-profile interop (accept 48B SDK nonces in a compat lane or document Bend-only profile) - bsv-av1e.44.
- Beads: bsv-j64p, bsv-j64p.94

## BRC-0104-R001 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 104 HTTP Transport for BRC-103 Mutual Authentication
- Requirement: Prerequisite and precedence: implementers MUST implement or rely on BRC-103 handshake, message types and signature logic; BRC-103 is authoritative over BRC-104 on conflicts in handshake semantics and certificate exchange, and BRC-104 only wraps BRC-103 messages in HTTP.
- Rationale: AuthReal implements the BRC-103 typed state machine (initiate/receive initial, certificate request/response, send/receive general) with real ECDSA and treats pinned BRC text as normative. The HTTP wrapping required by BRC-104 does not exist in any shipped surface (see R003/R012), and version acceptance is any printable 1..32 bytes rather than a pinned string; BRC-104 examples show 1.0 while BRC-103 line 70 shows 0.1, a spec-internal conflict resolved by BRC-103 precedence in Bend's favour.
- Counterexample (hypothetical): Hypothetical: a peer presenting version string 9.9 (or 1.0) with a valid signature is accepted by version_ok, so version negotiation is not enforced to the BRC-103 example 0.1; signature still gates acceptance, so this is an interop ambiguity, not a static contradiction.
- Recommended: Record the chosen version acceptance set (0.1 only vs any printable) as a host contract and test a 1.0-version SDK peer end to end through a real HTTP adapter.; If an HTTP adapter is added, retain a handshake transcript fixture driven through POST /.well-known/auth, not only typed transitions.
- Beads: bsv-j64p, bsv-j64p.95

## BRC-0104-R002 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 104 HTTP Transport for BRC-103 Mutual Authentication
- Requirement: Terminology: a BRC-103 message is initialRequest, initialResponse, certificateRequest, certificateResponse or general; non-general means the first four and general means the general message carrying a whole HTTP request/response under the authenticated session; x-bsv-auth- headers store BRC-103 parameters, x-bsv-payment optionally embeds payment data, and .well-known/auth is the canonical POST JSON path for non-general messages.
- Rationale: The five BRC-103 message kinds and the general/non-general split are represented as distinct Bend typed transitions, and x-bsv-payment survives signing as an ordinary x-bsv- header. But the wire names themselves (x-bsv-auth-* family, .well-known/auth, JSON messageType) appear only in comments, never as parsed/produced HTTP artefacts in Bend, adapters, or either wallet.
- Counterexample (hypothetical): Hypothetical: a host that maps any x-bsv-auth-message-type header value to a Bend transition without checking membership in the five BRC-103 types could dispatch a general payload as a certificate message; no such host mapping exists in-tree to confirm this, hence hypothetical.
- Recommended: When an HTTP adapter exists, add a mapping table test: each JSON messageType and each x-bsv-auth-* header name to exactly one Bend field, with unknown values rejected.
- Beads: bsv-j64p, bsv-j64p.95

## BRC-0104-R003 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 104 HTTP Transport for BRC-103 Mutual Authentication
- Requirement: Endpoint: implementations MUST define at least POST /.well-known/auth accepting a JSON BRC-103 AuthMessage of any non-general type, verify its BRC-103 signature, MAY respond with another non-general JSON message, and respond HTTP 4xx if the handshake is incomplete or invalid.
- Rationale: The cryptographic half (typed non-general transitions with signature, identity, nonce and certificate gates) is implemented in AuthReal. The HTTP endpoint itself - route, JSON body, 4xx on incomplete/invalid handshake - exists nowhere in Bend, the consumer adapters, the offline CLI, or either wallet (targeted searches for well-known/auth, x-bsv-auth and verify_http found no transport wiring outside Bend core and the CLI transcript lane).
- Counterexample (hypothetical): Hypothetical host gap, by absence: no reachable surface in this repo serves /.well-known/auth, so a BRC-103 peer POSTing there receives nothing from BendBSV today; Bend typed transitions are fail-closed but unwired, hence PARTIAL/HOST_CONTRACT rather than a static contradiction in Bend logic.
- Recommended: Implement or qualify a host adapter serving POST /.well-known/auth with JSON round-trip and 4xx lane tests (invalid signature, replayed nonce, incomplete handshake).; Document in host contracts that Bend alone does not define the endpoint.
- Beads: bsv-j64p, bsv-j64p.95

## BRC-0104-R004 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 104 HTTP Transport for BRC-103 Mutual Authentication
- Requirement: Other resource endpoints MAY handle general messages: the HTTP request body is the ordinary request body while signature, identityKey and other BRC-103 fields are placed in custom headers and an encoded payload.
- Rationale: MAY-level capability is present at the typed layer (sign/verify general HTTP frames) and the offline CLI lane verifies a general request transcript from caller-supplied fields. No shipped HTTP server/client routes general messages on ordinary paths, so end-to-end MAY support is host-dependent and currently unwired.
- Counterexample (hypothetical): Hypothetical: a host that verifies one typed body but dispatches a re-serialized JSON body to the application would break the signed-bytes binding; Bend cannot detect this substitution, and no host dispatcher exists in-tree to exclude it.
- Recommended: Host contract test: verify with body B, dispatch must receive exactly B (byte equality), including for JSON bodies parsed and re-emitted by a framework.
- Beads: bsv-j64p, bsv-j64p.95

## BRC-0104-R005 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 104 HTTP Transport for BRC-103 Mutual Authentication
- Requirement: Header conventions: x-bsv-auth-version (BRC-103 version string), x-bsv-auth-identity-key (33-byte compressed key, typically hex), x-bsv-auth-nonce and x-bsv-auth-your-nonce (32-byte ephemeral nonces), x-bsv-auth-signature (ECDSA hex), x-bsv-auth-request-id (client-generated 32-byte random ID, base64) correlating general request/response pairs, optional x-bsv-auth-message-type and optional x-bsv-auth-requested-certificates (JSON RequestedCertificateSet).
- Rationale: All six core parameters exist as typed Bend inputs with correct shapes (version printable, identity key 33-byte compressed, nonces/request-id exactly 32 bytes, DER signature verified cryptographically). The header wire forms themselves - names, hex/base64/JSON encodings, optional message-type and requested-certificates headers - have no Bend or adapter implementation; they are entirely host mapping, and the version example conflicts (0.1 in BRC-103 vs 1.0 examples here).
- Counterexample (hypothetical): Hypothetical: a host that base64-decodes request-id leniently (accepting non-canonical padding or truncated values that still decode to 32 bytes the caller did not generate) weakens correlation; Bend sees only the decoded 32 bytes and cannot detect encoding laxity. No such host exists in-tree, hence hypothetical.
- Recommended: Publish a header mapping table (name, encoding, Bend parameter, length check) and test encode/decode round-trips against a ts-stack AuthFetch peer.; Decide and document nonce header encoding explicitly, since BRC-104 text does not pin it.
- Beads: bsv-j64p, bsv-j64p.95

## BRC-0104-R010 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 104 HTTP Transport for BRC-103 Mutual Authentication
- Requirement: Client general flow: construct the request storing method, path, query, selected headers and body in the BRC-103 general payload, put identity key/version/nonce/signature in x-bsv-auth-* headers, send over standard HTTP, and decode the server general response (headers plus payload encoding status, headers and body).
- Rationale: The cryptographic client steps are implemented (sign request, verify response with request-id correlation), but there is no HTTP client, header emission, outstanding-request tracking, or response-body handling in Bend, adapters, CLI, or either wallet. The wallet PeerTransport interface is a payment-envelope abstraction, not this flow.
- Counterexample (hypothetical): Hypothetical: a client host that reuses one request-id for two outstanding general requests could accept a response to the wrong request if it also supplies that id as expected; Bend sign_http_request records no outstanding-id set, and no client host exists in-tree to confirm or exclude this.
- Recommended: Host client contract: one outstanding request-id per in-flight general request, consumed on first matching verified response, with a wrong-id negative test through real HTTP.
- Beads: bsv-j64p, bsv-j64p.95

## BRC-0104-R011 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 104 HTTP Transport for BRC-103 Mutual Authentication
- Requirement: Server general flow: parse x-bsv-auth-* headers, construct the general message from the payload, verify the signature, handle the HTTP request in memory only if checks pass, then embed final status, headers and body in a new general message returned in x-bsv-auth-* headers plus binary payload in the same HTTP response.
- Rationale: Server verification/signing exists as typed Bend transitions with session, time, identity, replay, signature and certificate gates in that order, and an overlay caller adds session binding on top. The actual HTTP server (header parsing, in-memory dispatch gating, response packing onto the wire) is absent from every shipped surface, and atomic state commit/dispatch ordering is a host duty Bend cannot enforce.
- Counterexample (hypothetical): Hypothetical replay window: a server host that dispatches the application request before persisting the returned AuthState, or crashes before persisting, lets the same signed request be replayed after restart; Bend returns the consumed-nonce state but cannot commit it. Receive also does not require the session is_authenticated flag (identity pin, signature and certificate gate still apply; send requires it, lines 1299-1306), so first-general-as-authentication relies on those gates.
- Recommended: Crash-replay test at the host layer: verify, kill before/after commit, replay same request, require rejection or exactly-once dispatch.; Assert in host tests that no application handler runs on any Fail result from verify_http_request.
- Beads: bsv-j64p, bsv-j64p.95

## BRC-0104-R012 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 104 HTTP Transport for BRC-103 Mutual Authentication
- Requirement: Non-general flow: initialRequest/initialResponse/certificateRequest/certificateResponse MUST be exchanged via POST /.well-known/auth with JSON bodies (version, messageType, identityKey, nonce(s), signature, ...), the server decodes and verifies and may reply with another JSON AuthMessage, and on success the client merges the result into BRC-103 session state.
- Rationale: Typed non-general transitions (initiate, receive initial request/response, certificate request/response) implement the BRC-103 semantics that section 6.5 transports, including state merge on success. The JSON wire format, endpoint, and messageType dispatch are entirely absent from production code in all surfaces searched.
- Counterexample (hypothetical): Hypothetical host gap, by absence: no shipped surface performs the JSON POST exchange, so non-general HTTP handshake cannot be completed against BendBSV today despite typed transitions existing; fail-closed but unwired, hence not a static contradiction.
- Recommended: JSON round-trip fixtures for all four non-general shapes through a host adapter, cross-checked with a ts-stack peer.
- Beads: bsv-j64p, bsv-j64p.95

## BRC-0104-R013 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 104 HTTP Transport for BRC-103 Mutual Authentication
- Requirement: Authentication failure handling: if handshake or signature fails the server MUST return 401 Unauthorized (or another suitable 4xx) with a JSON error body, and MAY return 400 Bad Request for invalid user data.
- Rationale: Bend fail-closed typed errors provide everything a host needs to emit correct 4xx responses, and the offline CLI demonstrates an analogous outcome mapping. No HTTP status emission exists anywhere searched, so section 6.6 is currently a host contract with no implementing host.
- Counterexample (hypothetical): Hypothetical: an unwired host that returns 200 with an error string, or a 500 stack page, on InvalidSignature would violate section 6.6; no host exists in-tree to confirm, and Bend itself only returns typed Fail values, hence hypothetical rather than VIOLATED.
- Recommended: Adapter tests: each auth failure class yields the chosen 4xx JSON body and no application side effect.
- Beads: bsv-j64p, bsv-j64p.95

## BRC-0104-R014 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 104 HTTP Transport for BRC-103 Mutual Authentication
- Requirement: Path encoding: if path has a value it must be serialized as UTF-8 bytes with a length prefix; if path is empty it must default to / serialized as UTF-8 bytes with a length prefix.
- Rationale: Length-prefixing and the empty-to-/ default are implemented exactly and pinned by the GET empty-path fixture. UTF-8 validity is not checked in Bend (only byte range and length), and a stricter-than-spec 2048-byte cap applies, so full section 6.7.1 conformance is partly a host duty.
- Counterexample (hypothetical): Hypothetical interop gap: a host supplying non-UTF-8 path bytes (e.g. raw 0xFF) passes Bend byte checks and signs a preimage no UTF-8 peer would produce; verification then fails closed at the peer, so this is a partial-conformance gap, not an acceptance bypass.
- Recommended: Add non-UTF-8 path rejection at the host boundary and a longer-than-2048 path policy test.
- Beads: bsv-j64p, bsv-j64p.95

## BRC-0104-R015 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 104 HTTP Transport for BRC-103 Mutual Authentication
- Requirement: Query encoding and absent-field sentinel: if query parameters are present the entire query string including the leading ? must be serialized as UTF-8 bytes with a length prefix; if none are present a length of -1 must be specified in the payload.
- Rationale: Query framing matches the rule: leading ? enforced, present values length-prefixed, absent/empty encoded as the -1 CompactSize sentinel (0xFF followed by eight 0xFF bytes), and the parser recognises that sentinel as None. Gaps are UTF-8 non-validation, a 2048 cap, and the unauthenticated parser accepting non-canonical length-0 forms that do not round-trip.
- Counterexample (hypothetical): Hypothetical parser canonicality gap: the unauthenticated parser accepts a length-0 present query (varint 0) as Some-empty, which re-encodes as -1 rather than round-tripping byte-exact; verification re-encodes from typed values so a peer signature over varint-0 would fail closed, not bypass. Parser is unauthenticated-only (lines 243-260).
- Recommended: Strict-parser fixture: varint-0 query/body in a wire preimage must be rejected or normalized explicitly, with the decision recorded.
- Beads: bsv-j64p, bsv-j64p.95

## BRC-0104-R016 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 104 HTTP Transport for BRC-103 Mutual Authentication
- Requirement: Body encoding: body bytes are included raw only after a length prefix; for application/json an empty body must be the stringified empty object {} as UTF-8, for binary data an empty body specifies length -1, and the same rules apply to general response bodies.
- Rationale: Length-prefixing and the binary-empty -1 sentinel (shared with R015) are implemented for both directions. The JSON-empty-to-{} substitution is not implemented in Bend at all - encode_optional_bytes is content-type blind - so section 6.7.3 conformance depends entirely on host pre-processing that no shipped host performs.
- Counterexample (hypothetical): Hypothetical interop failure: a host that passes an empty JSON body as None/Some-empty gets a -1-signed preimage, which an SDK peer expecting {} will reject; conversely verifying an SDK {}-signed request requires the host to supply {} bytes. Fail-closed mismatch, not a forgery path, hence hypothetical/PARTIAL.
- Recommended: Add a host-side or Bend-side content-type-aware body preparation helper with {} and binary-empty fixtures executed against the oracle.
- Beads: bsv-j64p, bsv-j64p.95

## BRC-0104-R019 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 104 HTTP Transport for BRC-103 Mutual Authentication
- Requirement: Client-side example: for non-general messages POST /.well-known/auth with Content-Type application/json embedding the whole AuthMessage in JSON; for general messages serialize method/path/query/whitelisted headers/body into the BRC-103 payload while supplying version, identity-key, nonce, your-nonce, signature and request-id headers, then decode the same fields from the response headers into a general message with returned status/headers/body payload.
- Rationale: Section 7.1 is an example profile of R004/R010/R012 rather than new normative content; its cryptographic steps map to implemented Bend functions, but the actual client behaviour (JSON POST, header supply, response decoding over HTTP) is absent from all shipped surfaces including both wallets.
- Counterexample (hypothetical): Hypothetical: a client host that JSON-round-trips the general body (changing whitespace/key order) between signing and sending would produce a request its own server rejects; Bend signs/verifies only the bytes it is given and no client host exists in-tree to exclude this.
- Recommended: Qualify a reference client host against a ts-stack server using exactly the section 7.1 steps, retaining wire captures.
- Beads: bsv-j64p, bsv-j64p.95

## BRC-0104-R020 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 104 HTTP Transport for BRC-103 Mutual Authentication
- Requirement: Server-side example: intercept POST /.well-known/auth JSON as non-general, detect general messages on other paths via x-bsv-auth-request-id, re-route normal (e.g. Express) handler logic so results are packed into a BRC-103 general response instead of being sent directly, letting middleware handle signature verification and re-encoding.
- Rationale: Section 7.2 profiles R003/R011; the verification and re-encoding primitives exist in Bend and are wrapped by the overlay session caller, but the server example itself (interception, request-id detection, framework re-routing) is absent from every shipped surface.
- Counterexample (hypothetical): Hypothetical: Express-style middleware that appends charset to a signed request content-type, or compresses/folds headers before Bend verification, breaks signature reconstruction (fail-closed DoS) unless the host verifies on raw wire bytes; no middleware exists in-tree to test either way.
- Recommended: Qualify one reference middleware host (verify on raw bytes, dispatch gate, response packing) with tampered-middleware negative controls.
- Beads: bsv-j64p, bsv-j64p.95

## BRC-0104-R021 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 104 HTTP Transport for BRC-103 Mutual Authentication
- Requirement: Replay protection: nonce fields in BRC-103 ensure freshness and servers MUST reject repeated nonces.
- Rationale: Receive-side replay rejection is implemented in the correct order (used-list check before signature, nonce consumed in returned state only after signature and certificate gates) and backed by a quantified helper law plus located fixtures. Sender-side nonce uniqueness/freshness and atomic persistence - half of the MUST in any real deployment - are host duties Bend does not enforce, and the CLI lane merely trusts caller-supplied used_nonces.
- Counterexample (hypothetical): Hypothetical distinguishing cases: (a) verifying the same signed request twice against the same pre-verification state (concurrent hosts or crash before commit) accepts both copies in Bend's pure semantics; (b) sign_http_request/send_general_message with a reused msg_nonce succeeds sender-side because outbound nonces are neither checked nor recorded, relying on the peer to reject. Both are host-generation/persistence duties, fail-closed at an honest peer, hence hypothetical not VIOLATED.
- Recommended: Host-level concurrent/restart replay tests (same request twice, kill between verify and commit) with exactly-once dispatch assertion.; Consider recording outbound msg_nonce in send_general_message state so Bend itself rejects sender-side reuse; test reused-nonce signing.
- Beads: bsv-j64p, bsv-j64p.95

## BRC-0104-R022 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 104 HTTP Transport for BRC-103 Mutual Authentication
- Requirement: Header injection: only a fixed set of headers is signed; if malicious headers are injected they fall outside signature scope, and implementers SHOULD sanitize or ignore unknown headers.
- Rationale: Bend correctly confines authentication to the signed projection and the located fixture proves excluded-header injection does not break (or forge) the signature. But the authenticated record still carries the full presented headers with no signed-only view type, so the SHOULD sanitize/ignore duty is entirely a host obligation with no implementing host in-tree.
- Counterexample (hypothetical): Hypothetical: a host that reads an application-trusted value (e.g. a routing or privilege header) from the full header list on AuthenticatedHttpRequest lets an injector smuggle unauthenticated authority past a valid signature; Bend's type carries the full list, and no in-tree host consumer was found to confirm safe projection use (the overlay caller independently re-checks selected headers, lines 3472-3475).
- Recommended: API/host guidance: expose or document the signed projection (http_included_headers) as the only trusted header set; add a host test injecting excluded headers asserting no trust change.
- Beads: bsv-j64p, bsv-j64p.95

## BRC-0104-R023 — INDETERMINATE / HOST_CONTRACT
- BRC: 104 HTTP Transport for BRC-103 Mutual Authentication
- Requirement: Transport encryption: BRC-104 does not replace TLS, and implementers SHOULD still use HTTPS to hide private or sensitive information from eavesdroppers.
- Rationale: This SHOULD is a deployment property, not a Bend-checkable predicate: the pure library correctly assumes transport is an adapter concern, and no HTTP server/client deployment exists in BendBSV or bendbsv-wallet to assess. NON_FORMAL for Bend purposes, with the substantive host duty recorded in host_responsibilities; INDETERMINATE is the conservative verdict.
- Counterexample (hypothetical): Hypothetical deployment risk: a host serving general messages over plaintext HTTP leaks request/response bodies and unsigned headers to network observers while signatures still verify; no deployment exists in this repo to confirm or refute current practice, hence INDETERMINATE rather than VIOLATED.
- Recommended: When a host adapter is qualified, record its TLS configuration (protocol versions, certificates, redirect/HSTS behaviour) as deployment evidence; do not claim SHOULD satisfaction from Bend tests.
- Beads: bsv-j64p, bsv-j64p.95

## BRC-0104-R024 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 104 HTTP Transport for BRC-103 Mutual Authentication
- Requirement: Certificate revocation: if identity certificates are used, the logic for checking revocation outpoints remains as in BRC-103.
- Rationale: Within BRC-104's pointer to BRC-103, Bend preserves the certificate gate on general-message acceptance (including HTTP) and provides an explicit fresh-view installation that reopens validation. Revocation truth, view freshness, and the missing header-based certificate exchange remain host duties with no implementing HTTP host in-tree.
- Counterexample (hypothetical): Hypothetical: a host that installs a stale revocation view (revocation outpoint already spent) could keep accepting a revoked peer's general requests until refresh; Bend correctly enforces the supplied view and cannot observe the chain itself. The CLI lane additionally constructs sessions with certificates not required and validated=true (verify_core lines 930-940), so CLI acceptance must never be read as revocation evidence.
- Recommended: Revocation-through-HTTP test: revoke outpoint, refresh view, require next general request to fail CertificateRequired/revoked before dispatch.
- Beads: bsv-j64p, bsv-j64p.95

## BRC-0111-R001 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 111 P Labels: Allowing Future Wallet Action Label Permission Schemes
- Requirement: Wallets must reject any operation request involving labels beginning with 'p ' (lowercase p followed by a space), unless the wallet explicitly supports the corresponding module ID.
- Rationale: Fail-closed rejection of unsupported p-labels is implemented and quantified-proved in Bend and enforced in consumers/wallets, but the explicitly-supported-module exception has no reachable implementation, so the conditional requirement is only half satisfied.
- Counterexample (static_contradiction): Static distinguishing case for the exception branch: a well-formed supported-module label 'p invoicing invoice 2026-02-02' is rejected by query_label_ok (interface100.bend lines 1366-1367) with no module-support consultation anywhere in pkgs/wallet (grep for parse_label finds only its definition in modules.bend). The rejection branch itself is correct for unsupported modules.
- Recommended: Wire a label-module registry check into query_label_ok/create_label_ok (or document no-module-support as the shipped profile) with supported/unsupported fixtures.
- Beads: bsv-j64p, bsv-j64p.101

## BRC-0111-R002 — PARTIALLY_SATISFIED / UNREACHABLE
- BRC: 111 P Labels: Allowing Future Wallet Action Label Permission Schemes
- Requirement: Module-defined label schemes follow the format 'p <moduleId> <label>': module IDs cannot contain spaces, labels start with 'p ', then the module ID, a space, and the rest of the label.
- Rationale: The format is correctly formalized in an unreachable contract module, while production wallet paths implement only prefix rejection; the definition is therefore satisfied as a parser but not as reachable behavior.
- Counterexample (static_contradiction): Static observation: the full module-ID grammar exists only in pkgs/protocols/modules.bend parse_label (lines 442-443) with zero production callers in pkgs/wallet, adapters/ or cli/ (grep-verified); production differentiation is prefix-only. Not executed.
- Recommended: Call parse_label from the wallet label paths (or retire it to contract-only status explicitly) and add malformed-form fixtures (no module ID, no payload).
- Beads: bsv-j64p, bsv-j64p.101

## BRC-0111-R003 — PARTIALLY_SATISFIED / UNREACHABLE
- BRC: 111 P Labels: Allowing Future Wallet Action Label Permission Schemes
- Requirement: Wallets must differentiate standard from module-defined labels by recognizing exactly 'p ', a module ID of at least 1 character containing no spaces, a single space immediately after the module ID, a payload of at least 1 character, and all general BRC-100 label length limits.
- Rationale: Structural parsing rules are formalized in modules.bend and general length limits are enforced in production, but production wallet paths do not perform the pinned differentiation; they reject by prefix only.
- Counterexample (static_contradiction): Static distinguishing case: label 'p  x' (empty module ID, double space) and 'p mod' (no payload/space) are rejected by production prefix checks without the pinned structural differentiation, which exists only in unreachable modules.bend split_p (lines 275-300). Outcome-equivalent today, structurally unimplemented.
- Recommended: Add malformed p-label fixtures (empty module, empty payload, double space) asserting rejection reasons through the engine, not only the contract parser.
- Beads: bsv-j64p, bsv-j64p.101

## BRC-0111-R004 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 111 P Labels: Allowing Future Wallet Action Label Permission Schemes
- Requirement: There is no global registry; a wallet determines supported label modules from its installed or integrated modules and their declared module IDs.
- Rationale: The no-global-registry/supplied-data model is respected (nothing fetches a registry), but installed-module determination for labels has no representation in any audited surface.
- Counterexample (hypothetical): Hypothetical distinguishing case: a host installing a label module has no Bend/wallet API to declare it, because permissions.bend unknown_extension (lines 864-871) ignores label namespaces entirely. Inspected, not executed.
- Recommended: If module support is added, define the host declaration surface for label module IDs and test namespace isolation.
- Beads: bsv-j64p, bsv-j64p.101

## BRC-0111-R006 — PARTIALLY_SATISFIED / UNIMPLEMENTED
- BRC: 111 P Labels: Allowing Future Wallet Action Label Permission Schemes
- Requirement: If the wallet supports the module ID in a 'p <moduleId> <label>' label, it must defer to the module for permission checks involving that label.
- Rationale: The deferral obligation is unimplemented on every surface, but it is conditional on supporting a module and no audited wallet supports one; grading is therefore partial (missing branch) rather than violated (wrong branch taken).
- Counterexample (hypothetical): Hypothetical distinguishing case: a wallet claiming support for module 'invoicing' would still deny 'p invoicing invoice 2026-02-02' at label_granted (interface100.bend line 5200) and checkActionLabels (wallet_runtime.mjs line 112), never deferring. No supported module exists to execute against, so this is hypothetical, not VIOLATED.
- Recommended: When module support is designed, add a deferral hook with a test module fixture proving permission delegation overrides wallet defaults.
- Beads: bsv-j64p, bsv-j64p.101

## BRC-0111-R007 — INDETERMINATE / UNIMPLEMENTED
- BRC: 111 P Labels: Allowing Future Wallet Action Label Permission Schemes
- Requirement: Modules may implement custom permission rules for label usage that override or bypass the wallet's default label permission checks.
- Rationale: The MAY override capability is absent everywhere, but with no installed label module there is no conforming instance to assess; indeterminate rather than violated.
- Counterexample (hypothetical): Hypothetical: a module rule permitting a label the wallet default would prompt for cannot be expressed today (label_access lines 5207-5212 has no override input). Unconfirmed because no module exists.
- Recommended: Design the module permission hook first (R006), then assess override semantics with a fixture module.
- Beads: bsv-j64p, bsv-j64p.101

## BRC-0111-R008 — INDETERMINATE / UNIMPLEMENTED
- BRC: 111 P Labels: Allowing Future Wallet Action Label Permission Schemes
- Requirement: When a module-defined label is supplied to listActions or another label-based query, the module may apply additional permission checks on the query inputs.
- Rationale: Optional module query checks are unimplemented, but the MAY is unreachable without an installed module, so no violation can be established.
- Counterexample (hypothetical): Hypothetical: a module requiring query-input checks beyond wallet grants cannot be invoked because p-label queries are rejected at parse time (queries100.bend lines 1072-1073). No module instance exists to confirm.
- Recommended: Assess together with R006 deferral design; add a fixture module performing an extra query check.
- Beads: bsv-j64p, bsv-j64p.101

## BRC-0111-R009 — INDETERMINATE / UNIMPLEMENTED
- BRC: 111 P Labels: Allowing Future Wallet Action Label Permission Schemes
- Requirement: When a module-defined label is supplied to listActions or another label-based query, the module may transform or filter the resulting action set before it is returned.
- Rationale: Optional result transformation is absent, but it is explicitly per-module optional and no module is installed, so the clause is indeterminate rather than violated.
- Counterexample (hypothetical): Hypothetical: a module needing to hide non-owned actions from results cannot be expressed; Bend returns the untransformed selection for ordinary labels and rejects module labels outright. No module instance exists.
- Recommended: If deferral is implemented, specify transform interaction with pagination/totals and add fixtures.
- Beads: bsv-j64p, bsv-j64p.101

## BRC-0111-R010 — INDETERMINATE / PARTIAL
- BRC: 111 P Labels: Allowing Future Wallet Action Label Permission Schemes
- Requirement: Module influence on queries is optional per module and does not change the rule that labels remain organizational metadata; it only affects permissioning and query handling (reserved structure: p-labels reserved, reject unless module supported, space after module ID).
- Rationale: Ordinary labels are filter-only metadata in selection, satisfying the definitional core, but the module-influence half of the clause has no implementation to assess, so the combined requirement is indeterminate.
- Counterexample (hypothetical): Hypothetical tension: Bend policy denial by label (label_granted) makes ordinary labels behavior-affecting for authorization, but pinned abstract lines 7-15 expressly acknowledges label-based permission checks; no module transform exists to contradict the metadata rule.
- Recommended: Reassess after any module-deferral implementation; until then keep fail-closed profile documented.
- Beads: bsv-j64p, bsv-j64p.101

## BRC-0112-R003 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 112 Balance Baskets: Backwards-Compatible Basket Balance Queries
- Requirement: totalOutputs must contain the sum (in satoshis) of all outputs currently in the target basket that match any provided tag filters.
- Rationale: For well-formed host rows the tag-filtered spendable U64 sum is exact, but conflicting duplicate outpoints are silently first-wins truncated on the reachable balance path while the conflict-rejecting implementation exists only in an unreached helper — exactness therefore depends on host row consistency.
- Counterexample (static_contradiction): Static distinguishing case: two spendable rows in basket 'savings' with the same outpoint but satoshis 100 and 999 yield BalanceOk{100} via first-wins dedup (fold_row_outputs_dup, queries100.bend lines 930-935), silently dropping the conflicting second row instead of an explicit error — a partial/wrong sum by construction. Inspection-proven; amounts.bend wide_balance would reject this input (lines 374-399) but is not on the reachable path.
- Recommended: Make queries100 select_outputs reject conflicting duplicates (reuse amounts.bend conflict semantics: same outpoint, different satoshis/basket/tags/spendable) or document first-wins as local policy and add a retained conflicting-duplicate fixture; reconcile library capability 1004 wording.
- Beads: bsv-j64p, bsv-j64p.102

## BRC-0112-R004 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 112 Balance Baskets: Backwards-Compatible Basket Balance Queries
- Requirement: The wallet must still enforce all normal permission checks for access to the target basket on a balance query.
- Rationale: The Bend policy engine correctly scopes balance queries to the target basket, but shipped wallet shells authorize at origin/literal-string level and consumers trust a host permission enum, so target-basket enforcement is host-conditional outside the pure policy path.
- Counterexample (hypothetical): Hypothetical distinguishing case: a basket-grant policy keyed on 'savings' presented with basket 'balance savings' at the JS runtime approval layer (wallet_runtime.mjs line 2226) has no strip-to-target step in approval_policy.mjs, so enforcement depends on unspecified host policy behavior. Inspected, not executed against a running wallet.
- Recommended: Strip the balance prefix before wallet-shell approval requests (or document origin-level approval as the listing profile) and add a denied-target-balance fixture in both wallets.
- Beads: bsv-j64p, bsv-j64p.102

## BRC-0112-R005 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 112 Balance Baskets: Backwards-Compatible Basket Balance Queries
- Requirement: The wallet must apply any basket resolution, ownership, internalization and tag-filtering rules as if the caller had requested outputs from the target basket directly.
- Rationale: Tag/basket/spendable filtering is genuinely shared with direct listing in Bend, but resolution, ownership and internalization eligibility are host-row facts that Bend cannot establish.
- Counterexample (hypothetical): Hypothetical distinguishing case: rows from another origin/another wallet state supplied to query_balance are summed without any ownership check in Bend (filter is basket/tags only). Wallet shells scope rows per origin/state; direct consumer callers must do the same.
- Recommended: Retain a direct-vs-balance equivalence fixture (same tags, ordinary total satoshis == balance) in engine and consumer suites.
- Beads: bsv-j64p, bsv-j64p.102

## BRC-0112-R006 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 112 Balance Baskets: Backwards-Compatible Basket Balance Queries
- Requirement: No regard is given to the limit or offset parameters on a balance query, since it is a sum of total value.
- Rationale: In-range limit/offset never affect the balance sum on any surface, but out-of-range pagination still rejects the query at validation layers instead of being disregarded.
- Counterexample (static_contradiction): Static distinguishing case: listOutputs{basket:'balance savings', limit:0} fails interface validation (opt_u32_bool limit 1..10000, interface100.bend line 2582) and consumer header validation (wallet_bridge.bend line 2146) before reaching query_balance, although pinned line 31 says limit is disregarded. Within-range limit/offset values are genuinely ignored.
- Recommended: Decide literal vs range-validated reading; if literal, skip limit/offset validation on the balance branch with a fixture.
- Beads: bsv-j64p, bsv-j64p.102

## BRC-0112-R009 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 112 Balance Baskets: Backwards-Compatible Basket Balance Queries
- Requirement: 'p <module> balance <basket>' may be implemented at the module's discretion; if a module does not implement balance semantics, the wallet must reject the request as unsupported.
- Rationale: The mandatory unsupported-rejection branch is satisfied everywhere; the discretionary module-implementation branch is modeled only in an unreached contract classifier.
- Counterexample (hypothetical): Hypothetical distinguishing case: 'p color balance asset' on a wallet with an installed color module still fails basket_in validation (interface100.bend line 1351) before any ModuleBalance handling, because query_kind/module_profile_supported are unreachable from the engine. Inspected call graph; not executed.
- Recommended: Either wire ModuleBalance dispatch into listOutputs behind a declared module profile, or document fail-closed as the shipped profile with a retained rejection fixture.
- Beads: bsv-j64p, bsv-j64p.102

## BRC-0112-R010 — INDETERMINATE / UNIMPLEMENTED
- BRC: 112 Balance Baskets: Backwards-Compatible Basket Balance Queries
- Requirement: Every supported 'p <module> balance <basket>' query MUST use the module numeric profile: outputs [], no BEEF, nonnegative aggregate in totalOutputs as a number at API and JSON boundaries, finite nonnegative integer, exact through 2^53 and may round above on JavaScript, no uint64 ceiling in JSON summaries, individual-output limits remaining the module's concern.
- Rationale: The numeric profile machinery exists for ordinary balances (JS number conversion, wire empty/no-BEEF enforcement) but the conditional module profile it would govern is unreachable, making conformance indeterminate rather than satisfied or violated.
- Counterexample (hypothetical): Hypothetical distinguishing case: a supported-module balance above 2^53 cannot be produced at all today (rejected unsupported), so neither exactness-through-2^53 nor permitted rounding for modules can be confirmed or refuted by execution. Inspected reachability only.
- Recommended: If module balances are implemented, add >2^53 and >=2^64 module fixtures at API, JSON and wire boundaries.
- Beads: bsv-j64p, bsv-j64p.102

## BRC-0112-R011 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 112 Balance Baskets: Backwards-Compatible Basket Balance Queries
- Requirement: In the BRC-100 binary response totalOutputs is the numeric VarInt; a value of 2^64 or more (including a smaller exact aggregate rounding to 2^64) MUST be answered with an error, canonical CompactSize decoding is required, and a valid uint64 frame may round when converted to a JavaScript Number.
- Rationale: Canonical U64 VarInt encoding, overflow-before-encoding, and the JS rounding-to-2^64 rejection are implemented for ordinary balances; module-profile applicability remains indeterminate (R010).
- Counterexample (hypothetical): Hypothetical distinguishing case: an exact aggregate of 2^64-1 correctly sums in Bend U64 but must error at the JS number boundary; extension balanceSummaryNumber implements exactly that rejection (lines 71-74). For module balances the path is unreachable (R010), hence partial rather than satisfied.
- Recommended: Retain wire fixtures at 2^53 boundary, 2^64-1 (JS reject), and overflow-sum (Bend error) values.
- Beads: bsv-j64p, bsv-j64p.102

## BRC-0112-R012 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 112 Balance Baskets: Backwards-Compatible Basket Balance Queries
- Requirement: Sums must be computed exactly; unsupported module profiles, incapable adapters or exceeded resource limits MUST produce explicit errors, never wrapped, saturated or partial balances; receivers MUST reject noncanonical or wrong-type results and validate lengths before allocation; implementations MUST document resource limits.
- Rationale: Checked-U64 overflow and unsupported-module errors are explicit and never wrapped/saturated, but the conflicting-duplicate path silently returns a partial sum, so exactness/no-partial is only partially satisfied.
- Counterexample (static_contradiction): Static distinguishing case (shared with R003): conflicting duplicate outpoints are silently deduped first-wins (queries100.bend lines 930-935), producing a partial balance with no error, contrary to 'never partial balances' for that input class. Overflow and unsupported-module inputs do error explicitly.
- Recommended: Fix or formally document conflicting-duplicate handling (R003) and add an explicit-error fixture for it; document balance resource limits alongside consumer caps.
- Beads: bsv-j64p, bsv-j64p.102

## BRC-0112-R013 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 112 Balance Baskets: Backwards-Compatible Basket Balance Queries
- Requirement: Established numeric clients retain their existing representation; older codecs may explicitly reject magnitudes beyond implemented bounds but must never truncate or claim compatibility outside tested bounds; exact-balance extensions must be additive and a numeric result must not become a string or number/string union.
- Rationale: Numeric (never string/union) representations and explicit bounds rejection are observed at every boundary for ordinary balances; module-profile exact extensions remain conditional/unimplemented (R010).
- Counterexample (hypothetical): Hypothetical distinguishing case: a JS client reading consumer satoshis BigInt must convert explicitly; the extension conversion rejects >=2^64-rounding values (brc100.mjs lines 71-74) rather than truncating. No string/union emission was found.
- Recommended: Retain type assertions (typeof totalOutputs === 'number') in extension/wire balance fixtures.
- Beads: bsv-j64p, bsv-j64p.102

## BRC-0112-R015 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 112 Balance Baskets: Backwards-Compatible Basket Balance Queries
- Requirement: The target basket name after 'balance ' must conform to the basket naming rules in BRC-100 and BRC-99 where applicable.
- Rationale: Target naming conformance is enforced in the Bend interface, extension and native wallet, but not in the raw consumer/queries100 balance path alone, and it uses the stricter intersection profile.
- Counterexample (hypothetical): Hypothetical distinguishing case: a direct consumer listOutputs call with basket 'balance x' (1-char target) bypasses naming validation in wallet_bridge op_list_outputs and queries100 accepts the target, summing rows in basket 'x' if supplied. Wallet shells reject earlier; consumer-alone path was inspected, not executed.
- Recommended: Add basket-name validation to the consumer balance entry (or document shell validation as required) with a short-target fixture.
- Beads: bsv-j64p, bsv-j64p.102

## BRC-0112-R016 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 112 Balance Baskets: Backwards-Compatible Basket Balance Queries
- Requirement: If the target basket does not exist or is not accessible, the wallet must return the appropriate error according to BRC-100.
- Rationale: Inaccessible targets error correctly through permission gates, but nonexistent targets uniformly return zero (empty-basket conflation); whether that violates pinned line 77 depends on unresolved BRC-100 unknown-basket semantics.
- Counterexample (hypothetical): Hypothetical distinguishing case: 'balance nosuchbasket' returns BalanceOk{0}/zero totalOutputs on every audited surface instead of the BRC-100-appropriate error pinned line 77 may require. Whether BRC-100 mandates an error for unknown baskets is ambiguous in the pinned texts, so this is recorded as hypothetical, not VIOLATED.
- Recommended: Resolve unknown-basket semantics against pinned BRC-100 listOutputs text and either add an existence error path or document zero-balance conflation.
- Beads: bsv-j64p, bsv-j64p.102

## BRC-0114-R002 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 114 Time Labels: Backwards-Compatible Action Timestamp Filters for List Actions
- Requirement: Timestamp filter labels: '<unixMillis>' is an unsigned decimal integer (Unix ms); prefixes must be lowercase with a single space; at most one 'from' and one 'to' per request; invalid timestamp values, duplicates, and 'from >= to' must return an error.
- Rationale: All stated validation rules are enforced on the production path except that the spec states no upper bound for the unsigned decimal value while Bend bounds it to u64 (and the unreachable labels.bend classifier additionally caps at 20 digits including leading zeros, lines 262-283). Realistic Unix-ms values are far below 2^64, so this is a boundary divergence, not a reachable realistic failure; hence PARTIAL rather than SATISFIED.
- Counterexample (hypothetical): Hypothetical distinguishing case read from code: 'action time from 18446744073709551616' (2^64) is a valid unsigned decimal integer under the spec text (no bound stated) but parse_u64_dec overflows to None and the query errors. Labelled hypothetical because the spec's intent for out-of-u64 millisecond values is ambiguous and no executed failure was produced.
- Recommended: Decide and record the intended bound (spec amendment or documented u64 local policy) and add a >2^64 boundary fixture clarifying the chosen behaviour.; Re-run engine-brc114-from-ge-to-reject / duplicate-from-reject fixtures at HEAD.
- Beads: bsv-j64p, bsv-j64p.104

## BRC-0114-R007 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 114 Time Labels: Backwards-Compatible Action Timestamp Filters for List Actions
- Requirement: Returned timestamp labels: when time-filter labels are used and includeLabels is true, each returned action includes exactly one 'action time <unixMillis>' label with the canonical filtering value; only then, deduplicated if already present, and never persisted as a normal label.
- Rationale: Emission gating (time-filtered AND includeLabels), dedupe of the identical label, canonical-value use and non-persistence are implemented in the Bend engine, JS wallet and native wallet. Two qualifications keep this PARTIAL: (1) a stored ordinary label 'action time <other>' with different digits coexists with the synthetic label, so 'exactly one timestamp label' holds only for the synthetic one (spec lines 79 vs 88/105 are in tension here); (2) the C/JS consumer selection ops return only IDs/totals and never project labels, so that surface is PARTIAL by design.
- Counterexample (hypothetical): Hypothetical distinguishing case: an action stored with ordinary label 'action time 999' (valid ordinary label per line 105) returned in a time-filtered includeLabels query yields two 'action time ...' labels (stored 999 plus synthetic canonical value) on Bend/JS/native projections. Spec-ambiguous (line 88 only dedupes the identical label); labelled hypothetical, not VIOLATED.
- Recommended: Re-run the cited conformance fixtures at the audited revision and retain the records.
- Beads: bsv-j64p, bsv-j64p.104

## BRC-0114-R008 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 114 Time Labels: Backwards-Compatible Action Timestamp Filters for List Actions
- Requirement: Timestamp source: use the canonical wallet-tracked per-action timestamp (creation, preferred over update); exclude actions with no timestamp whenever filtering is requested; update timestamps must not affect bucket membership or the response label.
- Rationale: Exclusion of untimed actions is proved for Meta-shaped rows and enforced in both wallets, which also preserve the first-stamped creation time across merges/updates. The residual gap is host-shaped: the Bend library cannot verify that a caller-supplied row ms is the creation (not update) time, and the legacy ActionHistory row shape always carries Some{t} (t=0 sentinel cannot express 'no timestamp'), so library-level satisfaction depends on host row discipline.
- Counterexample (hypothetical): Hypothetical distinguishing case: a host supplying an action's updated_at as the row timestamp would bucket and label by update time contrary to line 95; Bend cannot detect this from the row. No in-repo wallet path does this (both preserve first-stamped creation time), hence hypothetical.
- Recommended: Re-run the cited conformance fixtures at the audited revision and retain the records.
- Beads: bsv-j64p, bsv-j64p.104

## BRC-0114-R009 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 114 Time Labels: Backwards-Compatible Action Timestamp Filters for List Actions
- Requirement: General label compliance: request/response prefixes are exact (lowercase, single space) and all labels must still comply with BRC-100 general label constraints and BRC-111 module label rules.
- Rationale: Prefix exactness and the BRC-111 p-label ban are enforced on production paths, and BRC-100 label bounds are enforced by interface100 validation. Full BRC-100/BRC-111 label compliance is incorporated by reference and assessed in those BRCs' reviews (BRC-100 R024-family, BRC-111), so this requirement is only PARTIALLY discharged here; the unreachable classifier lane also does not enforce the 300-byte bound in its fold.
- Counterexample (hypothetical): Hypothetical: a host wiring labels.bend build_filter directly would accept >300-byte ordinary labels the engine rejects; no production path does this (classifier imported only by LAWS/PROOF/runner).
- Recommended: Re-run the cited conformance fixtures at the audited revision and retain the records.
- Beads: bsv-j64p, bsv-j64p.104

## BRC-0114-R010 — JUSTIFIED_DEFERRAL / HOST_CONTRACT
- BRC: 114 Time Labels: Backwards-Compatible Action Timestamp Filters for List Actions
- Requirement: Timezone guidance: locale day/week/month views are achieved by the application computing local window boundaries, converting to Unix milliseconds UTC, and supplying them via 'action time from/to' (no wallet timezone behaviour is defined).
- Rationale: The guidance places timezone computation explicitly on the application, with wallets consuming UTC millis; there is no wallet predicate to implement or falsify. Deferral is justified by the text while the deterministic parts (value grammar, bounds, source) are assessed in R002/R005/R008. Non-formality rationale: an explanatory 'are achieved by' sentence with no MUST/SHOULD/MAY keyword imposing wallet behaviour.
- Counterexample (not_applicable): No counterexample applicable: guidance text imposes no wallet predicate; an application computing boundaries wrongly is outside wallet scope.
- Recommended: Re-run the cited conformance fixtures at the audited revision and retain the records.
- Beads: bsv-j64p, bsv-j64p.104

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

## BRC-0124-R001 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 124 Multicast Transaction Frame Format
- Requirement: A frame consists of a 92-byte header followed by a variable-length BRC-12 raw-transaction payload; all multi-byte integers are big-endian and fields from offset 8 onward are 8-byte aligned
- Rationale: The 92-byte BE header layout and payload boundary are implemented field-for-field in pkgs with spec-hexdump fixtures, but there is no serializer, no exact-length enforcement, and the module is outside the library.bend public graph, so satisfaction is partial.
- Counterexample (hypothetical): Hypothetical distinguishing case: a datagram with 5 trailing garbage bytes after the payload is accepted by mc124_frame_decision (rest ignored) whereas a strict datagram reader might drop it - on a TCP stream the same bytes are the next frame, so permissiveness is only wrong for datagram framing. Not executed.
- Recommended: Enforce or document datagram-exact consumption in parse_data_frame consumers; execute mc124-* lanes.
- Beads: bsv-j64p, bsv-j64p.114

## BRC-0124-R002 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 124 Multicast Transaction Frame Format
- Requirement: Network Magic must be 0xE3E1F3E8 (bytes 0-3); frames with incorrect magic are rejected
- Rationale: Magic rejection is correctly implemented in the pkgs parser with a dedicated fixture lane, but the parser is not in the public library graph and no CLI/bridge/wallet receiver exists, so cross-surface satisfaction is partial.
- Counterexample (hypothetical): Hypothetical: flipping the last magic byte must reject rejected:magic; inspected comparison and the bad-magic lane match. No accepting path for wrong magic was found on inspection.
- Recommended: Execute mc124-bad-magic lane; route any future receiver through parse_data_frame.
- Beads: bsv-j64p, bsv-j64p.114

## BRC-0124-R003 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 124 Multicast Transaction Frame Format
- Requirement: Protocol Version is 0x02BF (703) and is informational; receivers do not validate it
- Rationale: Non-validation is implemented exactly as specified and lane-pinned, but only on the pkgs parser surface (no library/CLI/bridge/wallet receiver).
- Counterexample (hypothetical): Hypothetical distinguishing case: a frame with protover 0x0000 must still accept (informational); inspected code ignores the value, while a validating receiver would wrongly reject - none exists in the module.
- Recommended: Retain mc124-protover-informational lane execution.
- Beads: bsv-j64p, bsv-j64p.114

## BRC-0124-R004 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 124 Multicast Transaction Frame Format
- Requirement: Frame Version must be 0x02 for BRC-124 frames; any other value causes rejection (legacy 0x01 handled by the compatibility/TCP rules assessed in R012)
- Rationale: Version-2 enforcement is exact in the pkgs parser with a fixture lane; overall satisfaction is partial because the legacy-01 branch of the same spec section is absent (R012) and no public receiver surfaces the parser.
- Counterexample (hypothetical): Hypothetical: FrameVer 0x03 must reject; inspected equality check does so. FrameVer 0x01 also rejects here, which is a legacy-coverage gap (R012), not a v2 correctness defect.
- Recommended: Execute mc124-wrong-tag; implement or explicitly disclaim the legacy branch (R012).
- Beads: bsv-j64p, bsv-j64p.114

## BRC-0124-R005 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 124 Multicast Transaction Frame Format
- Requirement: Reserved byte (offset 7) must be 0x00
- Rationale: Reserved-zero enforcement is correct and lane-pinned in the pkgs parser; partial only by surface (no library/CLI/bridge/wallet exposure).
- Counterexample (hypothetical): Hypothetical: reserved=0xFF must reject rejected:reserved; inspected check does so.
- Recommended: Execute mc124-bad-reserved lane.
- Beads: bsv-j64p, bsv-j64p.114

## BRC-0124-R006 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 124 Multicast Transaction Frame Format
- Requirement: Transaction ID field is the 32-byte raw TXID in internal byte order (not reversed display order) at bytes 8-39
- Rationale: Width, position and internal-order preservation are correct in the pkgs parser, but the default decision path does not enforce TXID-payload binding (R013) and no public receiver surface exists.
- Counterexample (hypothetical): Hypothetical distinguishing case: reversing the 32 TXID bytes at parse time would break the verify_mc124_tx_frame comparison for every real transaction; inspected verbatim storage matches internal-order semantics.
- Recommended: Document internal-order storage at the DataFrame API; execute verify-path lanes (verified_data.mjs).
- Beads: bsv-j64p, bsv-j64p.114

## BRC-0124-R007 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 124 Multicast Transaction Frame Format
- Requirement: HashKey is a 64-bit BE per-flow XXH64(senderIPv6[16B] || groupIdx[4B BE] || subtreeID[32B]) identifier, constant per flow; senders set 0 (unset), the ingress proxy stamps it in place, and 0 skips gap tracking
- Rationale: Width/BE decoding and the 0=unset convention are correctly handled, but the defining XXH64 derivation, sender zeroing and proxy stamping are entirely host-side with no Bend implementation or typed port; satisfied only as a codec slice.
- Counterexample (hypothetical): Hypothetical distinguishing case: two flows sharing (sender,group,subtree) must share HashKey while different subtrees must not collide intentionally; Bend accepts any 8 bytes, so a mis-stamping proxy is undetectable at this layer - host-duty gap, not a codec contradiction. XXH64 absence verified by search, derivation not executed.
- Recommended: Host contract: implement XXH64 stamping in the ingress proxy outside Bend; if Bend-side stamping is ever required, add a typed XXH64 port with test vectors.
- Beads: bsv-j64p, bsv-j64p.114

## BRC-0124-R008 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 124 Multicast Transaction Frame Format
- Requirement: SeqNum is a 64-bit BE monotonic counter per (sender,group,subtree) flow starting at 1, stamped by the ingress proxy (0=unset); receivers detect gaps when SeqNum advances by more than 1 for the same HashKey, and (HashKey,SeqNum) is the 16-byte NACK cache key
- Rationale: BE width decoding and unset-zero handling are correct, but every behavioural clause (monotonic assignment, gap detection, cache key) is host/proxy state outside Bend; partial satisfaction as a codec slice only.
- Counterexample (hypothetical): Hypothetical: frames SeqNum 5 then 9 for one HashKey indicate a gap of 3; Bend's parser accepts both independently with no state, so gap handling cannot be evidenced in this module. Not executed.
- Recommended: Keep gap tracking in the BRC-126 receiver layer; do not claim SeqNum semantics from parse success.
- Beads: bsv-j64p, bsv-j64p.114

## BRC-0124-R009 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 124 Multicast Transaction Frame Format
- Requirement: Subtree ID is a 32-byte opaque batch identifier at bytes 56-87; all-zero bytes indicate unset
- Rationale: Field width/position/opaque storage are exact in the pkgs parser; filtering/unset semantics are application duties with no Bend enforcement, and no public surface exposes the parser.
- Counterexample (hypothetical): Hypothetical: an all-zero subtree must parse as unset rather than error; inspected parser stores it verbatim with no rejection path.
- Recommended: Execute mc124-valid lane (non-zero subtree); no zero-subtree lane was found - consider adding one.
- Beads: bsv-j64p, bsv-j64p.114

## BRC-0124-R010 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 124 Multicast Transaction Frame Format
- Requirement: Payload Length is a uint32 BE byte count of the payload immediately following the header; maximum allowed payload size is application-determined
- Rationale: BE length decoding and short-datagram rejection are correct and lane-pinned; satisfaction is partial due to the undocumented-in-spec 16 MiB local ceiling diverging from sibling modules and the pkgs-only surface.
- Counterexample (hypothetical): Hypothetical distinguishing case: PayLen=200 with only 50 bytes present must reject payload-length (lane exists); conversely a valid 20 MiB transaction frame would reject as resource-limit under Bend policy though the BRC imposes no maximum. Neither executed.
- Recommended: Harmonize/label payload ceilings across multicast modules as local policy; execute truncation lanes.
- Beads: bsv-j64p, bsv-j64p.114

## BRC-0124-R011 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 124 Multicast Transaction Frame Format
- Requirement: Payload is the BRC-12 raw transaction (version LE + inputs + outputs + locktime LE) with no additional envelope
- Rationale: The payload boundary correctly composes the audited BRC-12 checked parser over exactly PayLen bytes, but only in the pkgs module/runner surface - no library, CLI, bridge or wallet receiver can consume BRC-124 frames.
- Counterexample (hypothetical): Hypothetical: a payload with an extra envelope byte would desynchronize deserialize_checked and reject rejected:payload; inspected composition (exact PayLen slice fed to checked parser) matches the no-envelope rule.
- Recommended: Execute mc124-valid/bad-payload lanes; expose a receiver entry point if multicast ingest is a supported feature.
- Beads: bsv-j64p, bsv-j64p.114

## BRC-0124-R012 — PARTIALLY_SATISFIED / UNIMPLEMENTED
- BRC: 124 Multicast Transaction Frame Format
- Requirement: Compatibility: legacy BRC-12 frames (Frame Version 0x01) use a 44-byte header (magic/proto/ver/reserved/TXID/PayLen@40-43), and the TCP reader reads 44 bytes, dispatches on byte 6, then reads exactly PayLen bytes per concatenated frame
- Rationale: The v2 (0x02) codec is implemented, but the legacy 0x01 compatibility path and the TCP concatenated reader described in the same specification have no Bend implementation; the document is satisfied only for greenfield v2 datagrams.
- Counterexample (hypothetical): Hypothetical distinguishing case: a well-formed legacy frame (spec hex dump lines 160-171) fed to mc124_frame_decision rejects rejected:frame-version, and concatenated TCP frames have no Bend stream reader at all. Not executed; absence is by inspection, hence PARTIALLY_SATISFIED rather than VIOLATED (no incorrect acceptance).
- Recommended: Implement legacy-44B dispatch + stream reader or record a permanent v2-only host boundary with conformance lanes for both hex dumps.
- Beads: bsv-j64p, bsv-j64p.114

## BRC-0124-R013 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 124 Multicast Transaction Frame Format
- Requirement: The header TXID identifies the payload transaction (TXID field definition at bytes 8-39)
- Rationale: Bend provides a TXID-binding verifier, but the primary fixture/decision path accepts unbound TXIDs and the spec text does not resolve which strength receivers must use; embedders can silently choose the weaker path.
- Counterexample (hypothetical): Distinguishing case by inspection: the retained mc124-valid fixture (TXID all-0x11) is accepted by mc124_frame_decision but would fail verify_mc124_tx_frame HashMismatch. Because the pinned text never states the binding MUST, this is recorded as partial/ambiguous, not VIOLATED.
- Recommended: Route the fixture decision through verify_mc124_tx_frame or document the two strengths at the API; clarify TXID-binding expectation with spec authors.
- Beads: bsv-j64p, bsv-j64p.114

## BRC-0129-R001 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 129 IPv6 Multicast Group Address Assignments
- Requirement: IANA allocates on the 96-bit boundary: bytes [0:12] identify the group, bottom 32 bits split into group-id bytes [12:14] and shard index bytes [14:16]
- Rationale: The byte split is implemented exactly in the assembler on the pkgs surface, but no registry validation is possible or present and the assembler is not in the public library graph.
- Counterexample (hypothetical): Hypothetical: assembling bytes with gid at [14:16] and idx at [12:14] (swapped) must not happen; inspected byte order places gid first. Not executed.
- Recommended: Execute verified_control IPv6 assembly lanes (R004).
- Beads: bsv-j64p, bsv-j64p.119

## BRC-0129-R002 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 129 IPv6 Multicast Group Address Assignments
- Requirement: Conformant deployments must use group-id 0x000B; operators may override the group-id for testing/private deployments, and different group-ids are disjoint address spaces
- Rationale: Representation of both default and override group-ids is correct, but the MUST-default and override mechanism are host configuration with no Bend enforcement or wiring.
- Counterexample (hypothetical): Hypothetical: a host passing gid 0xCAFE gets a correctly isolated lab address (allowed for private use), while a conformant deployment passing anything else silently leaves the IANA space - Bend cannot distinguish intent. Not executed.
- Recommended: Host contract: wire -mc-group-id/MC_GROUP_ID with 0x000B default in the node binary, not in pure Bend.
- Beads: bsv-j64p, bsv-j64p.119

## BRC-0129-R003 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 129 IPv6 Multicast Group Address Assignments
- Requirement: Source mode selects the prefix: ASM uses FF0x (flags=0, default), SSM uses FF3x (flags=3, RFC 4607 FF3x::/32); scope nibble (5 site, 8 organisation, E global) is unchanged, and global scope is SSM-only for inter-domain use
- Rationale: Prefix encoding (FF0x vs FF3x, scope preservation) is exact, but mode admissibility (global => SSM inter-domain) is unenforced at assembly and purely a host/routing duty; pkgs-only surface.
- Counterexample (hypothetical): Hypothetical distinguishing case by inspection: brc129_ipv6_multicast_addr(14, False{}, 0x000B, 0xFFFE) returns Done FF0E::B:FFFE (the retained verified_control lane even expects this ASM block address). Using that address inter-domain would violate RFC 8815 policy, but assembly alone does not join or transmit - hence partial, not violated.
- Recommended: Consider an admissibility predicate (global+ASM flagged intra-domain-only) in the assembler API; keep routing enforcement host-side.
- Beads: bsv-j64p, bsv-j64p.119

## BRC-0129-R004 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 129 IPv6 Multicast Group Address Assignments
- Requirement: Address derivation: [MCPrefix 2B][0x00 x10][MCGroupID 2B][IDX 2B] (e.g. FF05 scope, gid 0x000B, idx 0x0003 -> FF05::B:3; SSM site FF35::B:3, SSM global FF3E::B:3)
- Rationale: Assembly layout is correct and now lane-covered in verified_control fixtures, but the function is pkgs-only (outside library.bend) with no closed law, so satisfaction is partial by surface/evidence.
- Counterexample (hypothetical): Hypothetical: idx 0x0003/scope5/ASM/gid 0x000B must yield ff05 0000...000b 0003 per inspected byte layout; scope 4 must fail BadScope (brc129_scope_ok). Not executed.
- Recommended: Execute verified_control IPv6 lanes; optionally add a closed assembly law (FF05::B:3 example).
- Beads: bsv-j64p, bsv-j64p.119

## BRC-0129-R005 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 129 IPv6 Multicast Group Address Assignments
- Requirement: Shard group indices must occupy 0x0000-0x0FFF (shardBits <= 12, 4096 groups); indices >= 0x1000 must not be used as shard group indices
- Rationale: The bound predicate and its boundary laws/lanes are exact, but admissibility is caller-enforced rather than integrated into address assembly, and the surface is pkgs-only.
- Counterexample (hypothetical): Hypothetical distinguishing case: idx 0x1000 as a shard group must be rejected; shard_index_ok/mc129_shard_decision reject it, but brc129_ipv6_multicast_addr(5,False,0xB,0x1000) still returns Done bytes - enforcement depends on callers using the predicate. Inspected, not executed.
- Recommended: Integrate shard/control admissibility into a checked assembly entry point, or document predicate-first usage at the API.
- Beads: bsv-j64p, bsv-j64p.119

## BRC-0129-R006 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 129 IPv6 Multicast Group Address Assignments
- Requirement: groupIndex = BE32(txid[0:4]) >> (32 - shardBits); implementations must use only the low 16 bits of groupIndex in the address
- Rationale: Formula, mask (which also guarantees <2^12, hence low-16 usage), laws and lanes are correct on the checked path, but the unchecked deriver used by the runner collapses errors to a valid shard index and neither path is in the public library.
- Counterexample (hypothetical): Hypothetical distinguishing cases: txid prefix 0x12345678 @12 bits must give 0x123 (lane/law agree); shardBits=13 must fail checked but silently yields 0 via unchecked group_index - a misroute-to-shard-0 hazard by inspection, not executed (hence not VIOLATED).
- Recommended: Route runner/host callers through group_index_checked; deprecate or loudly document group_index; add a universal shift/mask law if feasible.
- Beads: bsv-j64p, bsv-j64p.119

## BRC-0129-R007 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 129 IPv6 Multicast Group Address Assignments
- Requirement: Indices 0x1000-0xF7FF are free/specialty space: implementations must not join or transmit to addresses in this range unless a BRC explicitly assigns them (noting BRC-148 supersedes this section in part)
- Rationale: Range classification is correct, but the normative join/transmit prohibition has no Bend enforcement point (no network code) and the BRC-148 supersession is not reflected in this module; partial by host-boundary design.
- Counterexample (hypothetical): Hypothetical: joining FF05::B:1000 violates the MUST NOT, but Bend contains no join operation to violate it with; assembler can still construct the bytes. Host-duty gap by inspection, not a Bend VIOLATED.
- Recommended: Host contract: gate joins on the assignment registry (129 + 148); consider a checked 'joinable' predicate in Bend for defense in depth.
- Beads: bsv-j64p, bsv-j64p.119

## BRC-0129-R008 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 129 IPv6 Multicast Group Address Assignments
- Requirement: Control-plane service groups occupy 0xF800-0xFFFF (2048 indices); implementations must not use unassigned indices in this range, and defined assignments must be supported at the indicated scopes (additional scopes permitted where necessary)
- Rationale: Range bound is exact and law/lane pinned, but usage prohibitions and scope-support duties are unenforced host obligations and the predicate is pkgs-only.
- Counterexample (hypothetical): Hypothetical: using 0xF800 (unassigned control range) as a service group violates the MUST NOT; Bend predicate flags the range but assembler/host could still use it. Host-duty gap, not executed.
- Recommended: Add a host-side assignment registry check; optionally a Bend 'control_index_assigned' predicate used by join paths.
- Beads: bsv-j64p, bsv-j64p.119

## BRC-0129-R009 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 129 IPv6 Multicast Group Address Assignments
- Requirement: Pinned assignments: 0xFFFA block-header egress (BRC-135, scope/gid varies), 0xFFFB subtree announcements, 0xFFFC subtree group announcements, 0xFFFD beacon (each site/org/global), 0xFFFE block broadcast (global); 0xFFFF reserved - do not use
- Rationale: The pinned set {FFFA..FFFE} is exactly represented as a predicate, but the table's addresses/scopes and the 0xFFFF prohibition are not enforced anywhere in Bend; pkgs-only surface.
- Counterexample (hypothetical): Hypothetical distinguishing case: assembler with idx=0xFFFF returns Done bytes for a do-not-use index by inspection (only <65536 is checked, 1930). This is missing admissibility, not a join/transmit act, so PARTIALLY_SATISFIED rather than VIOLATED.
- Recommended: Add assigned-index + scope admissibility to a checked assembly entry point with lanes per table row.
- Beads: bsv-j64p, bsv-j64p.119

## BRC-0129-R010 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 129 IPv6 Multicast Group Address Assignments
- Requirement: Virtual HashKey ingredient indices 0xFFF8 (GroupCoinbaseFlow, BRC-133) and 0xFFF9 (GroupAnchorFlow, BRC-134) are never assembled into addresses and must not be joined/transmitted; they are XXH64 inputs only, egressing to 0xFFFE, while BRC-131 uses 0xFFFE itself
- Rationale: Virtual indices are at least inside the reserved control range, but Bend has no virtual-index predicate, no XXH64 ingredient path, and no join enforcement; the MUST NOT is entirely host-side.
- Counterexample (hypothetical): Hypothetical: a host assembling/joining FF0E::B:FFF8 would violate the MUST NOT; Bend has no join code and the assembler does not special-case virtual indices. Host-duty gap by inspection.
- Recommended: Name the virtual constants/predicate in Bend (GroupCoinbaseFlow/GroupAnchorFlow) for host consumption; keep joins host-gated.
- Beads: bsv-j64p, bsv-j64p.119

## BRC-0129-R011 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 129 IPv6 Multicast Group Address Assignments
- Requirement: Group-ID override is configurable via -mc-group-id flag (MC_GROUP_ID env), default 0x000B; all shard and service addresses inherit the same group-id
- Rationale: The uniform-gid assembly core is implemented, but the specified configuration mechanism (flag/env/default) is absent from Bend and all searched host surfaces; partial as a host contract.
- Counterexample (hypothetical): Hypothetical: setting MC_GROUP_ID=0xCAFE in a Bend-only deployment has no effect because no Bend entry point reads environment; the pure function would need the host to supply 0xCAFE. Host-wiring gap by inspection.
- Recommended: Wire -mc-group-id/MC_GROUP_ID in the node host binary with 0x000B default; keep Bend assembler pure.
- Beads: bsv-j64p, bsv-j64p.119

## BRC-0129-R012 — JUSTIFIED_DEFERRAL / HOST_CONTRACT
- BRC: 129 IPv6 Multicast Group Address Assignments
- Requirement: SSM: receivers join (S,G) per publisher (RFC 3678) instead of ASM (*,G); each publisher must emit from a distinct stable unicast source (bindSource), anycast/shared-source emission is unsupported (VRRP active-standby SHOULD for single identity); receivers must learn sources via BRC-139 manifests (data plane) or out-of-band bootstrap lists (control plane) before joining
- Rationale: Every operative clause is network/host behaviour (joins, bindSource, discovery) that pure Bend neither performs nor can verify; the module header documents the boundary explicitly and BRC-139 parsing (the one formalizable input) is assessed under BRC-139. Deferral is justified.
- Counterexample (not_applicable): Hypothetical: an SSM receiver that joins before source discovery, or publishers sharing one anycast source, violate MUSTs; Bend contains no code that could commit or prevent either act. No counterexample against Bend code exists - the obligation is wholly external.
- Recommended: Host contract only: implement joins/bindSource/discovery in the node; reuse BRC-139 manifest parser for discovery inputs.
- Beads: bsv-j64p, bsv-j64p.119

## BRC-0129-R013 — JUSTIFIED_DEFERRAL / HOST_CONTRACT
- BRC: 129 IPv6 Multicast Group Address Assignments
- Requirement: Beacon groups (0xFFFD): each service instance advertises to exactly one scope group selected via -beacon-scope; multi-scope deployments run separate instances per scope
- Rationale: Scope validation of addresses/ADVERTs is implemented, but instance topology and emission are pure host behaviour; deferring them is justified and documented.
- Counterexample (not_applicable): Hypothetical: one instance advertising to both FF05::B:FFFD and FF08::B:FFFD violates exactly-one-scope; Bend has no emitter that could violate it and no checker that prevents a host from doing so.
- Recommended: Host contract: implement -beacon-scope in node binary; no Bend change proposed.
- Beads: bsv-j64p, bsv-j64p.119

## BRC-0129-R014 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 129 IPv6 Multicast Group Address Assignments
- Requirement: Subtree announcement groups (0xFFFB) carry signed subtree announcements (subtree ID = Merkle root; frame format BRC-132) and subtree group announcements (0xFFFC, mapping per BRC-127), at multiple scopes
- Rationale: Index pinning and carried-format parsers exist in Bend modules, but subscription, signature/Merkle verification and filtering - the operative duties - are host-side with no bound Bend verification path at this layer.
- Counterexample (hypothetical): Hypothetical: an unsigned or Merkle-mismatched subtree announcement accepted by a host listener would violate the signed-announcement model; Bend's parsers check shapes only and cannot detect it. Delegated, not executed.
- Recommended: Bind announcement signature + Merkle-root checks into the consumer path with negative lanes (BRC-132/127 reviews).
- Beads: bsv-j64p, bsv-j64p.119

## BRC-0129-R015 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 129 IPv6 Multicast Group Address Assignments
- Requirement: Block header egress channel 0xFFFA (FF05::<egress-gid>:FFFA): scope/group-id configured independently of ingress via listener egress flags; BRC-135 frames must not be re-injected onto FF0E::B:FFFE
- Rationale: Index pinning, independent-parameter assembly and BRC-135 parsing support the channel, but egress operation and the no-reinjection MUST NOT are unenforced host policy.
- Counterexample (hypothetical): Hypothetical: a listener re-emitting a BRC-135 frame to the block broadcast group creates the forbidden feedback loop; Bend contains no forwarding code to commit or prevent it. Host-duty gap.
- Recommended: Host contract: egress wiring + reinjection guard in listener binary; keep Bend to assembly/parsing.
- Beads: bsv-j64p, bsv-j64p.119

## BRC-0129-R016 — JUSTIFIED_DEFERRAL / HOST_CONTRACT
- BRC: 129 IPv6 Multicast Group Address Assignments
- Requirement: Block broadcast channel 0xFFFE (global): all conformant participants must join; ASM address FF0E::B:FFFE is intra-domain only, inter-domain distribution uses SSM FF3E::B:FFFE
- Rationale: The clause is a pure network-membership obligation with no Bend-executable content beyond index pinning (assessed in R009); deferral to participant hosts is justified and documented in the module header.
- Counterexample (not_applicable): Hypothetical: a participant never joining FFFE violates the MUST JOIN, but Bend neither joins nor tracks membership; no Bend code path contradicts or satisfies the clause. External obligation.
- Recommended: Host contract: node binaries must join FFFE by default; no Bend mechanism proposed.
- Beads: bsv-j64p, bsv-j64p.119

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

## BRC-0153-R003 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 153 Action Reference Labels for BRC-100 Wallets
- Requirement: Synthetic emission: when listActions is called with includeLabels true, each returned action must include exactly one synthetic 'reference <hex>' label derived from its stable wallet reference, and only then.
- Rationale: Exactly-one emission holds whenever the host supplies reference bytes (Meta rows in Bend, referenceHex in JS, stored reference key in native). It fails on the Bend legacy ActionHistory row shape, which carries no reference (map_action_row passes None at interface100 line 4540), so such rows emit no synthetic label and do not even strip forged ones. Hence PARTIAL, host-row dependent.
- Counterexample (hypothetical): Hypothetical distinguishing case: a legacy-shaped ActionRow (or Meta row with ref None/empty) returned with includeLabels true carries zero 'reference ' labels, breaching 'exactly one' if that row represents a real action. Reachable only through host-supplied legacy rows; audited wallets always supply references, hence hypothetical rather than VIOLATED.
- Recommended: Re-run the cited conformance fixtures at the audited revision and retain the records.
- Beads: bsv-j64p, bsv-j64p.139

## BRC-0153-R004 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 153 Action Reference Labels for BRC-100 Wallets
- Requirement: Forged/stale replacement: if returned labels already contain any entry beginning 'reference ', those entries must be replaced by the single wallet-authored synthetic label, leaving no forged or stale values alongside it.
- Rationale: Replacement is unconditional within with_brc153_label/projectAction when a reference exists, and forged entries stored by a hostile/buggy host are dropped. The same legacy-row gap as R003 applies: with no reference bytes supplied, Bend returns labels unchanged including any forged 'reference ' entries.
- Counterexample (hypothetical): Hypothetical: legacy row with stored label 'reference deadbeef' and no ref_bytes passes the forged label through unchanged in the Bend engine. Host-supplied rows only; audited wallets strip unconditionally (native) or whenever referenceHex exists (JS).
- Recommended: Re-run the cited conformance fixtures at the audited revision and retain the records.
- Beads: bsv-j64p, bsv-j64p.139

## BRC-0153-R005 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 153 Action Reference Labels for BRC-100 Wallets
- Requirement: Round-trip: '<hex>' is Base64-decode(reference) re-encoded as lowercase hex (decode reference Base64 to raw bytes, then hex), and the value must round-trip to the same reference accepted by signAction/abortAction (recovery: hex-decode, standard-base64-encode, present as reference).
- Rationale: Encoding direction (raw reference bytes -> lowercase hex) is exact everywhere, and native/JS-internal flows round-trip by construction. The Bend library path trusts host-supplied ref bytes: nothing in the engine ties ActionHistoryMeta.reference_bytes to the draft store, so a host supplying wrong bytes would emit a label that does not round-trip (fail-closed at sign time, but the label would be wrong). JS strict-Base64 detection also means a plain-text reference that happens to be canonical Base64 would be decoded rather than UTF-8-encoded; internal refs contain '-' separators, avoiding this in practice.
- Counterexample (hypothetical): Hypothetical: a Bend-library host supplies Meta ref_bytes differing from the draft reference (corrupt import); the emitted label then fails signAction recovery. No audited wallet path produces mismatched pairs; labelled hypothetical.
- Recommended: Re-run the cited conformance fixtures at the audited revision and retain the records.
- Beads: bsv-j64p, bsv-j64p.139

## BRC-0153-R006 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 153 Action Reference Labels for BRC-100 Wallets
- Requirement: Stability: the underlying reference remains stable for the life of the action record across all statuses exposed by the wallet (including unsigned, nosend, sending, unproven, completed and failed).
- Rationale: In-wallet flows (JS pending->settled, native draft-keyed history) keep one reference per action across the statuses those wallets expose, and Bend's projection does not depend on status. Residual gaps: Bend cannot enforce stability for host rows, and the JS projection exposes unsigned/nosend/unproven/completed (no sending/failed statuses were observed in projectAction), so the full pinned status list is only partly exercised in audited wallets.
- Counterexample (hypothetical): Hypothetical: a host that re-keys history rows on status transitions would break recovery; no audited wallet re-keys (JS merges by origin+txid keeping prior referenceHex, native keys by reference).
- Recommended: Re-run the cited conformance fixtures at the audited revision and retain the records.
- Beads: bsv-j64p, bsv-j64p.139

## BRC-0153-R007 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 153 Action Reference Labels for BRC-100 Wallets
- Requirement: The synthetic label must satisfy the general BRC-100 label constraints.
- Rationale: Synthetic labels constructed by Bend/JS/native satisfy BRC-100 label shape for any reference up to ~145 bytes (the audited wallets use <=32-byte references). A hypothetical >145-byte reference would exceed the 300-byte label bound on emission; no length guard exists on the emission path (host references in-repo are short). Full BRC-100 label compliance is incorporated by reference and assessed under BRC-100.
- Counterexample (hypothetical): Hypothetical: a 200-byte draft reference would emit a 410-char synthetic label exceeding BRC-100 limits; unreachable with in-repo reference sizes (18-32 bytes).
- Recommended: Re-run the cited conformance fixtures at the audited revision and retain the records.
- Beads: bsv-j64p, bsv-j64p.139

## BRC-0153-R008 — JUSTIFIED_DEFERRAL / NOT_APPLICABLE
- BRC: 153 Action Reference Labels for BRC-100 Wallets
- Requirement: Scope: no listActions behaviour beyond BRC-100 is required; how a wallet obtains the reference internally (local/remote storage) is an implementation concern outside the specification.
- Rationale: This is an explicit scope boundary, not an implementable predicate: the spec itself places reference acquisition outside the specification. Bend/wallets consequently treat supply as a host duty (documented in R003/R005 host responsibilities); deferring the acquisition mechanism is justified by the text, while every deterministic consequence (form, emission, replacement, round-trip) is assessed in R001-R007. Non-formality rationale: no deterministic clause in these lines can be checked beyond that declared boundary.
- Counterexample (not_applicable): No counterexample applicable: a scope declaration imposes no runtime predicate that an input could falsify.
- Recommended: Re-run the cited conformance fixtures at the audited revision and retain the records.
- Beads: bsv-j64p, bsv-j64p.139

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

## BRC-0159-R001 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 159 1Sat Ordinals — Single-Satoshi Tokens and Origin Tracking
- Requirement: A 1Sat token is a chain of 1-satoshi outputs tracked through the chain; spending that sat into a new 1-satoshi output under sat ordering moves the token and its stable origin (outpoint where the chain started) does not change.
- Rationale: The forward chain mechanics (per-link previous-outpoint binding, 1-sat input check, sat placement, AtOutpoint result) are implemented, but origin stability is only preserved by construction from a caller-supplied start; no backward discovery establishes that start (see R011).
- Counterexample (hypothetical): Hypothetical distinguishing case: trace_ordinal(start, Nil) returns AtOutpoint{start} for any 32-byte txid with offset 0 (ordinal_validate.bend:561-573,570-573) without checking any predecessor, so a caller-supplied fake origin with an empty path is reported at-outpoint; the module comment scopes this as the supplied forward path, not origin discovery, hence hypothetical misuse rather than a reproduced wrong acceptance.
- Recommended: Add a backward proveOrigin entrypoint (R011) and a fixture where a tip with no supplied origin resolves end-to-end.; Document at the library capability that trace_ordinal validates a supplied forward path only.
- Beads: bsv-j64p, bsv-j64p.144

## BRC-0159-R002 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 159 1Sat Ordinals — Single-Satoshi Tokens and Origin Tracking
- Requirement: An outpoint is transaction id plus output index; underscore (txid_vout) and dot (txid.vout) string forms both denote the same outpoint when txid is 64 hex characters and vout is a non-negative decimal integer.
- Rationale: Both string forms parse to the same binary Outpoint record in Bend (ordinal_provenance.bend), but that module is not imported by library.bend (only LAWS.bend and the contract runner import it) and is absent from the consumer build-manifest domains, so the text form is not reachable from the public library/JS/C surfaces.
- Counterexample (hypothetical): Hypothetical: a host passing display-order hex while another passes internal-order hex yields different txid bytes for the same text outpoint; the parser normalizes separator and hex case but cannot resolve byte-order convention, which is a host boundary.
- Recommended: Add ordinal_provenance to library.bend imports and the build-manifest entrypoints, or re-export outpoint_from_string/outpoint_text_eq through an already-listed module.; Execute op-outpoint-text-* contract rows at HEAD.
- Beads: bsv-j64p, bsv-j64p.144

## BRC-0159-R003 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 159 1Sat Ordinals — Single-Satoshi Tokens and Origin Tracking
- Requirement: Implementations that accept external outpoint references MUST treat the underscore and dot forms as equal after normalization.
- Rationale: Separator normalization is correctly implemented in Bend and pinned by a closed law and contract fixtures, but the module is outside the library.bend public graph and consumer domains, and the canonical-decimal (no-leading-zero) rule is stricter than the pinned 'non-negative decimal integer' wording.
- Counterexample (hypothetical): Hypothetical over-strictness: vout text '01' denotes the non-negative integer 1 under a plain reading, but vout.parse.test (ordinal_provenance.bend:274-275) rejects leading zeros except a single '0'; the repo records this as ambiguity A3 (canonical decimal), so it is labelled hypothetical, not a proven violation of the pinned text.
- Recommended: Expose outpoint_text_eq in library.bend; add a quantified law over separator choice for all parsed outpoints.; Decide and document leading-zero acceptance against the pinned text.
- Beads: bsv-j64p, bsv-j64p.144

## BRC-0159-R005 — PARTIALLY_SATISFIED / HOST_CONTRACT
- BRC: 159 1Sat Ordinals — Single-Satoshi Tokens and Origin Tracking
- Requirement: While a token is held, exactly one output in its chain is unspent: the token's current location.
- Rationale: Current-location is represented as the trace result outpoint, but the exactly-one-unspent invariant depends entirely on host-supplied transactions/sources and chain state; Bend validates the supplied path, not the live UTXO set.
- Counterexample (hypothetical): Hypothetical: after a token output is spent on-chain, a stale supplied source view still traces AtOutpoint for that output because trace_ordinal never queries unspentness; only the host's chain view can detect the spend.
- Recommended: Qualify the host UTXO/spend contract in the consumer/wallet docs with a spent-tip negative test.; Add a fixture where the tip's spend is present in the source view and the trace must not report it current.
- Beads: bsv-j64p, bsv-j64p.144

## BRC-0159-R006 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 159 1Sat Ordinals — Single-Satoshi Tokens and Origin Tracking
- Requirement: The origin is the outpoint of the first 1-satoshi output in the chain, used as the stable id for APIs/indexes/UIs; transfers never change it.
- Rationale: Origin as a typed outpoint record that forward hops preserve is implemented, but establishing that a record is the first 1-sat output (rather than a mid-chain link) requires the missing backward walk.
- Counterexample (hypothetical): Hypothetical: two different caller-supplied starts both trace valid forward paths from their own starts, producing two different 'origins' for outputs that may be one chain viewed from different points; only backward discovery (absent, R011) can adjudicate.
- Recommended: Implement proveOrigin (R011) and bind origin_claim success to it in wallet/indexer guidance.; Add a mid-chain-start negative fixture expecting a different origin than the start.
- Beads: bsv-j64p, bsv-j64p.144

## BRC-0159-R009 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 159 1Sat Ordinals — Single-Satoshi Tokens and Origin Tracking
- Requirement: If the tracked satoshi lands in an output of value greater than 1 there is no transfer and the chain ends; a fresh 1-satoshi output that did not receive a transferred sat is a new origin. If no output reaches the satoshi it is burned as fee.
- Rationale: Chain-end and burn outcomes are correctly produced by the checked hop/trace, but the 'fresh output = new origin' half needs backward discovery that does not exist; the result types distinguish the three tracked-sat outcomes only.
- Counterexample (hypothetical): Hypothetical: a funding sat (not a token sat) lands in a fresh 1-sat output; the checked hop returns Transferred{amount1} for that sat in isolation, and only the trace's previous-outpoint+1-sat-input binding distinguishes a token transfer from a new origin, so hop-only callers can misclassify.
- Recommended: Add a fixture: funding sat into fresh 1-sat output classified as new origin via backward walk once implemented.; Execute path-chain-end/path-burn rows at HEAD.
- Beads: bsv-j64p, bsv-j64p.144

## BRC-0159-R011 — VIOLATED / UNIMPLEMENTED
- BRC: 159 1Sat Ordinals — Single-Satoshi Tokens and Origin Tracking
- Requirement: Finding origin from an outpoint: start at any 1-satoshi outpoint and walk backward; when the walk cannot continue as a 1-to-1 hop, the current outpoint is the origin.
- Rationale: The defining backward discovery procedure of BRC-159 has no implementation on any surface; forward validation of a supplied path (R008) does not discharge it, and the result type that would carry the outcome has no production constructor.
- Counterexample (static_contradiction): Static contradiction: ancestry_check() always returns AncestryUnavailable (ordinal_validate.bend:84-85), graph_validator_port_availability() returns Unavailable{} (ordinal_provenance.bend:553-557), and the only origin-producing entrypoint trace_ordinal requires the caller to supply the start origin and forward links (570-573) - so on every surface a bare tip outpoint cannot be resolved to its origin by the audited code.
- Recommended: Implement proveOrigin over a host-supplied tx loader with the pinned hop predicate, missing-tx/source failures, and termination fuel; construct OriginProven only from that walk.; Add fixtures: mid-chain tip -> origin, chain-end predecessor -> origin, missing predecessor -> typed failure.; Wire the consumer/library surface explicitly or record a permanent host-only boundary with the same fixtures in the wallet.
- Beads: bsv-j64p, bsv-j64p.144

## BRC-0159-R012 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 159 1Sat Ordinals — Single-Satoshi Tokens and Origin Tracking
- Requirement: The proveOrigin algorithm: fail if the current transaction or any input source is missing or the current output is not 1 satoshi; skip inputs entirely before the tracked sat (inAcc+inSats <= outAcc); hop only when the covering input has inSats==1 and inAcc==outAcc, otherwise stop and return the current outpoint as origin.
- Rationale: The arithmetic hop predicate is equivalent in forward form and missing/invalid sources fail closed in the trace, but the backward loop, its skip/break structure, and its fail-on-missing-loader semantics are not implemented as specified (see R011).
- Counterexample (hypothetical): Hypothetical: a backward walk step where the covering input is a 3-sat input whose last sat is the tracked sat (inAcc<outAcc<inAcc+inSats) must stop and name the current outpoint origin; the forward trace expresses this only when the caller already supplies the path, so the stopping rule itself is untested in backward form.
- Recommended: Implement the pseudocode literally (outAcc/inAcc walk) as proveOrigin and differentially test it against forward trace_ordinal on random small chains.; Fixture the covering-multi-sat-input stop case from the spec examples.
- Beads: bsv-j64p, bsv-j64p.144

## BRC-0159-R014 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 159 1Sat Ordinals — Single-Satoshi Tokens and Origin Tracking
- Requirement: Two tokens in one transaction: token A (sat #1) and token B (sat #2) spent together land respectively in 1-sat outputs o0 and o1 with origins A and B unchanged, funding change in o2.
- Rationale: Compositionally satisfied by two independent checked hops, but no multi-token trace API or fixture exercises simultaneous token A/B placement or cross-assignment rejection.
- Counterexample (hypothetical): Hypothetical: a host invoking the hop for token B with token A's offset (or reusing one placement for both) would misplace B; no joint two-token entrypoint or fixture prevents the misuse, though the per-token math itself is disjoint.
- Recommended: Add a two-token fixture (inputs [1,1,10000] -> outputs [1,1,9998]) for both hops in ordinal_runtime_runner.; Consider a batch trace entrypoint asserting disjoint placements.
- Beads: bsv-j64p, bsv-j64p.144

## BRC-0159-R015 — INDETERMINATE / HOST_CONTRACT
- BRC: 159 1Sat Ordinals — Single-Satoshi Tokens and Origin Tracking
- Requirement: Security considerations: do not spend 1Sat token outputs in ordinary payments unless a transfer is intended; builders must place each token satoshi in the intended 1-satoshi output; a claimed origin string is not proof.
- Rationale: These are builder/wallet security duties with no MUST keyword in the pinned text and no Bend enforcement point found; the pure validator correctly refuses to infer proof from claims, but payment-selection guardrails live (if anywhere) in host wallet code outside the traced surfaces.
- Counterexample (hypothetical): Hypothetical distinguishing case: a generic wallet payment that selects a 1-sat token output as funding and puts the tracked sat into a multi-sat payment output burns/merges the token (chain-end, R009) with no warning in Bend; likewise an origin string parsed by outpoint_from_string succeeds as a claim (R006) without any ancestry check.
- Recommended: Add a wallet/host contract test: token outputs excluded from funding selection (or explicit transfer intent required).; Document 'origin claim != proof' at every library/consumer origin entrypoint.
- Beads: bsv-j64p, bsv-j64p.144

## BRC-0159-R016 — JUSTIFIED_DEFERRAL / NOT_APPLICABLE
- BRC: 159 1Sat Ordinals — Single-Satoshi Tokens and Origin Tracking
- Requirement: Offline tip-to-origin proof packages, bundle size and send hot paths are specified in BRC-150/BRC-158 (not this document); sat ordering itself is O(inputs+outputs) per hop and is not the scalability bottleneck.
- Rationale: Proof-package construction is correctly out of scope for this BRC and for the pure validator; the linear per-hop scan matches the pinned complexity remark. Ancestry/package verification belongs to BRC-150/158 audits.
- Counterexample (not_applicable): Not applicable as a BRC-159 obligation: the pinned text expressly delegates proof packages elsewhere; only the per-hop linearity remark is assessable here and it holds by inspection.
- Recommended: Track tip-to-origin package fixtures under BRC-150/158 beads, not here.; No BRC-159 action beyond retaining the linear hop.
- Beads: bsv-j64p, bsv-j64p.144

## BRC-0159-R017 — JUSTIFIED_DEFERRAL / NOT_APPLICABLE
- BRC: 159 1Sat Ordinals — Single-Satoshi Tokens and Origin Tracking
- Requirement: Out of scope for BRC-159: inscription envelopes (BRC-160), metadata/wallets/baskets/tags, offline or wire proof packages, and content-delivery/application rules.
- Rationale: The exclusions are explicit in the pinned document and mirrored by typed Unavailable ports; nothing in BRC-159's own obligations is deferred by this row (backward discovery is separately VIOLATED in R011, not excused by scope).
- Counterexample (not_applicable): Scope statement only; no assessable obligation. The deferrals themselves are justified by the pinned text, while the underlying ancestry work is assessed as R011/R012 rather than hidden here.
- Recommended: Keep ancestry/proof-package work tracked under R011 and BRC-150/158, not under this scope row.
- Beads: bsv-j64p, bsv-j64p.144

## BRC-0160-R001 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 160 1Sat Ordinals — Inscription Envelopes
- Requirement: An inscription attaches content to a BRC-159 token as an ord envelope embedded in the locking script of a 1-satoshi output.
- Rationale: The two halves (ord envelope in a script, exactly-1-sat output) are implemented and composable, but the single joined validator verify_inscribed_output additionally demands BRC-217 author authentication that BRC-160 does not require.
- Counterexample (hypothetical): Hypothetical: a plain lock+envelope 1-sat output without a BRC-217 OP_RETURN author transcript passes envelope_check but fails verify_inscribed_output at verify_author (ordinal_validate.bend:604-609 -> inscriptions.bend:1627-1628), so the joined 'valid inscription' entrypoint rejects a document-valid inscription; labelled hypothetical because envelope_check+amount composition by the caller remains available.
- Recommended: Split verify_inscribed_output into a pure BRC-160 check (amount+envelope+parent) and the optional BRC-217 author binding.; Add a plain lock+envelope (no OP_RETURN transcript) positive fixture.
- Beads: bsv-j64p, bsv-j64p.145

## BRC-0160-R006 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 160 1Sat Ordinals — Inscription Envelopes
- Requirement: In advanced use a field MAY appear more than once before the body without invalidating the inscription; when resolving a field's value the last occurrence wins.
- Rationale: Last-wins resolution is implemented in resolve.go for content-type, body and parent, but no fixture exercises repeated fields, leaving the MAY-level behaviour uncorroborated by executed evidence.
- Counterexample (hypothetical): Hypothetical distinguishing case: duplicate content-type fields (first valid, last empty) resolve last-wins to the empty value and then fail utf8_ok_nonempty - correct per last-wins, but no retained fixture pins duplicate-field resolution, so behaviour rests on inspection only.
- Recommended: Add fixtures: duplicated content-type (last wins, valid and invalid-last variants) and duplicated parent.
- Beads: bsv-j64p, bsv-j64p.145

## BRC-0160-R009 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 160 1Sat Ordinals — Inscription Envelopes
- Requirement: Parent field 3 marks a parent/child relationship: the owner of a parent inscription creates children unfakeably by spending the parent when minting the child (collections/hierarchies; destroying the parent can stop further children).
- Rationale: The parent/child proof pattern is reduced to same-transaction prevout presence, which is implemented, but spend validity (unlocking the parent script) is explicitly not checked by this boundary and the joined entrypoint is gated by BRC-217 author checks (R011).
- Counterexample (hypothetical): Hypothetical: a mint transaction listing the parent prevout as an input but with an invalid unlocking script for it passes inscription_parent_spent (presence only, ordinal_validate.bend:637-638 comment) - on-chain such a tx is invalid, but a host feeding unvalidated tx bytes to Bend would see a parent link Bend cannot actually confirm.
- Recommended: Pair verify_inscribed_output with script-interpreter validation of the parent input in host guidance/fixtures.; Add a pure-BRC160 parent-present positive fixture (R011).
- Beads: bsv-j64p, bsv-j64p.145

## BRC-0160-R011 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 160 1Sat Ordinals — Inscription Envelopes
- Requirement: Same-transaction spend proof: if field 3 is set, the parent outpoint MUST appear as an input of the transaction that creates the child inscription output.
- Rationale: The MUST's rejection side (parent not spent -> ParentNotSpent) is implemented and fixture-pinned, but acceptance of a genuine BRC-160 parent spend requires the extra BRC-217 transcript gate in the only joined entrypoint.
- Counterexample (hypothetical): Hypothetical reachability gap (static inspection of the call chain): a pure BRC-160 child (lock+envelope, parent spent, no BRC-217 OP_RETURN author transcript) reaches checked_inscription.parent successfully, then fails at verify_author (604-609 -> inscriptions.bend:1627-1628) with an author/transcript error - so the MUST's positive path is unreachable without also satisfying BRC-217; the negative path (ParentNotSpent) is correctly ordered before author checks.
- Recommended: Add a pure-160 parent-spent positive fixture and split the author gate (see R001).; Execute parent-outpoint-missing at HEAD.
- Beads: bsv-j64p, bsv-j64p.145

## BRC-0160-R013 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 160 1Sat Ordinals — Inscription Envelopes
- Requirement: The envelope sits in the output locking script (typical patterns: lock+envelope, envelope+lock, envelope OP_CODESEPARATOR lock), and the spend condition MAY be any locking script.
- Rationale: All three typical placements and arbitrary locking scripts are accepted (no lock-type constraint), but placement discipline is entirely caller-supplied: envelope_check accepts the triple anywhere in the passed script bytes.
- Counterexample (hypothetical): Hypothetical over-acceptance: find_ord also finds an ord triple nested in a conditional branch or after other opcodes that none of the three typical patterns sanction; the pinned patterns are labelled 'typical', not exhaustive, so over-acceptance is a reader-policy risk, not a proven violation.
- Recommended: Fixture all three typical placements.; Document that callers must pass output locking scripts.
- Beads: bsv-j64p, bsv-j64p.145

## BRC-0160-R015 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 160 1Sat Ordinals — Inscription Envelopes
- Requirement: BSV does not impose the historical 520-byte push cap: large field values/content bodies beyond 520 bytes are carried as single pushes.
- Rationale: No 520-byte cap is imposed by the parser or walk and PUSHDATA4 is supported at script level, but large-body (>520) envelope behaviour is unpinned by any traced fixture.
- Counterexample (hypothetical): Hypothetical: a >65535-byte body via PUSHDATA4 parses syntactically (binary.bend:276-283) but no fixture exercises it through envelope_check, and runner line budgets (65536-char fixture lines in ordinal_runtime_runner.bend:263) may bind before the parser does.
- Recommended: Add a >520-byte (and ideally PUSHDATA4) single-push envelope fixture.; Confirm fixture-line and script-size budgets admit such cases in verify.ps1 stage 22.
- Beads: bsv-j64p, bsv-j64p.145

## BRC-0160-R016 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 160 1Sat Ordinals — Inscription Envelopes
- Requirement: A valid 1Sat inscription requires both: satoshis === 1 and a locking script containing a well-formed ord envelope; multi-satoshi outputs with similar patterns are outside this BRC.
- Rationale: Both conditions are enforced in the joined path (exact 1-sat amount plus well-formed envelope), but the joined path adds a non-BRC-160 BRC-217 author requirement, and the amount condition is absent from envelope_check alone.
- Counterexample (hypothetical): Hypothetical over-strictness (same call chain as R001/R011): a 1-sat output with a well-formed envelope but no BRC-217 transcript is valid under this pinned definition yet verify_inscribed_output fails it at verify_author; conversely envelope_check alone would accept the same script on a multi-satoshi output if a caller skipped the amount check.
- Recommended: Expose a pure valid-inscription check (amount + envelope + optional parent) separate from author authentication.; Add multi-sat-with-envelope negative and 1-sat-without-transcript positive fixtures.
- Beads: bsv-j64p, bsv-j64p.145

## BRC-0160-R017 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 160 1Sat Ordinals — Inscription Envelopes
- Requirement: An envelope may appear on the origin output, on a later output in the same chain, or on both (re-inscription on transfer); chain identity (origin/transfers) is unchanged by envelopes. Which envelope is 'the' content is an application/profile selection, not fixed here.
- Rationale: Per-output envelope parsing is position-agnostic and chain identity is untouched by parsing, satisfying the assessable half; content selection is correctly deferred by the pinned text and absent by design.
- Counterexample (hypothetical): Hypothetical: a display app showing the origin envelope after a re-inscription transfer (or vice versa) shows stale content; Bend provides no selection signal because the pinned text defers selection to applications - recorded as an application risk, not a Bend defect.
- Recommended: Document origin-vs-latest selection as an application duty in consumer/wallet guidance.; No Bend selection logic should be added without a profile spec.
- Beads: bsv-j64p, bsv-j64p.145

## BRC-0160-R018 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 160 1Sat Ordinals — Inscription Envelopes
- Requirement: An inscription is identified by the outpoint of the output carrying it (envelopes live in outputs, not input witnesses); underscore and dot outpoint string forms both denote the same outpoint.
- Rationale: Inscription identity is correctly the carrying output's binary outpoint, but no library/consumer formatter or text parser is exposed to produce/compare the pinned string forms.
- Counterexample (hypothetical): Hypothetical: a host formatting the binary inscription outpoint with '.' while an indexer keys by '_' (or vice versa) splits one inscription id into two unless it uses outpoint_text_eq - which library/consumer callers cannot reach today.
- Recommended: Expose outpoint text formatting/parsing for inscription ids in library/consumer surfaces (shared with BRC-159 R003 fix).; Fixture: same inscription outpoint in both spellings compares equal through the public entrypoint.
- Beads: bsv-j64p, bsv-j64p.145

## BRC-0160-R019 — INDETERMINATE / HOST_CONTRACT
- BRC: 160 1Sat Ordinals — Inscription Envelopes
- Requirement: Mint (informative): a typical mint creates the origin and first envelope together on a 1-sat lock+envelope output, with change elsewhere; later transfers follow BRC-159 and need not repeat the envelope unless re-inscribing.
- Rationale: The pinned section is informative and defines no builder obligation; validation of host-built mints is covered by R003-R016, but no Bend mint-construction path exists to assess.
- Counterexample (hypothetical): Hypothetical: a host minter emitting OP_PUSHDATA1 'ord' tag or a content-type as OP_0-empty value produces an inscription this parser rejects; no in-repo minter exists to confirm interop either way, and the section is explicitly informative.
- Recommended: If minting support is desired, add a builder with roundtrip fixtures (build -> envelope_check -> verify amount/parent).; Otherwise record minting as a documented host contract.
- Beads: bsv-j64p, bsv-j64p.145

## BRC-0160-R020 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 160 1Sat Ordinals — Inscription Envelopes
- Requirement: Optional MAP metadata MAY follow the inscription on the same output after OP_RETURN, using protocol id 1PuQa7K62MiKCtssSLKy1kh56WWU7MtUR5 in the form <ord envelope> <lock> OP_RETURN <MAP id> SET ...; OP_FALSE OP_RETURN must not be used if the output must remain spendable in the usual patterns.
- Rationale: MAP-after-OP_RETURN shape is recognized only inside the BRC-217 author-layout validator; there is no BRC-160 MAP parser/extractor, so the optional accompaniment is tolerated (ignored) rather than understood.
- Counterexample (hypothetical): Hypothetical: a pure BRC-160 output <lock><envelope> OP_RETURN <MAP id> SET name 'X' (no BRC-217 pipe/author section) parses its envelope fine but the MAP name is invisible to every Bend entrypoint; verify_author's MAP shape check additionally requires has_pipe, so non-217 MAP outputs cannot even be shape-checked as MAP.
- Recommended: Add a MAP tail parser returning key/value pairs (ignoring unknown keys) for envelope+OP_RETURN scripts.; Fixture the pinned <envelope><lock> OP_RETURN MAP shape.
- Beads: bsv-j64p, bsv-j64p.145

## BRC-0160-R021 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 160 1Sat Ordinals — Inscription Envelopes
- Requirement: MAP display keys: app MAY name the producing app, type SHOULD be 'ord', name SHOULD be present when a display name exists (case-preserving); unknown MAP keys MUST be ignored by readers that do not implement them; wallets surfacing a display name (e.g. BRC-100 customInstructions) SHOULD take it from MAP name when present.
- Rationale: Unknown-key tolerance holds trivially because nothing is interpreted, and the MAP tail shape is validated in the 217 layout, but the key-level rules (app/type/name, unknown MUST-ignore semantics, wallet name SHOULD) have no Bend implementation to satisfy them.
- Counterexample (hypothetical): Hypothetical: two MAP name pairs (first 'Old', last 'New') or an unknown key between pairs - map_pairs_ok accepts the shape but no entrypoint resolves last-wins or ignores unknowns semantically, so a wallet cannot implement the SHOULD from Bend data today.
- Recommended: Implement MAP pair extraction with unknown-key preservation/ignoring and duplicate resolution, plus wallet name surfacing tests.; Fixture: MAP with app/type/name plus an unknown key, name extracted case-preserved.
- Beads: bsv-j64p, bsv-j64p.145

## BRC-0160-R022 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 160 1Sat Ordinals — Inscription Envelopes
- Requirement: Security considerations: an envelope proves data was in a script at an outpoint, not that the token's current outpoint descends from that origin; field 3 without the spend is not parentage proof; very large bodies affect relay/storage with application limits out of scope; showing the wrong envelope is an application concern.
- Rationale: The code honours the security boundaries (envelope != authenticity, parent field != proof, no size policy invented), but these are negative guarantees; positive parentage/authenticity requires the BRC-217-gated joined path (R011/R016) and host script validation.
- Counterexample (hypothetical): Hypothetical: an attacker copies a victim's envelope bytes (including a forged field-3 parent outpoint) into their own 1-sat output where the forged parent is not an input - correctly rejected ParentNotSpent by the joined path; but a pure envelope_check-only consumer that displays parent fields without the spend check would show fake parentage, which is why the joined check must be the documented gate.
- Recommended: Document envelope_check vs verify_inscribed_output vs verify_author trust levels at each public entrypoint.; Add forged-parent (field3 present, not spent, no transcript) negative fixture through the pure-160 path once split.
- Beads: bsv-j64p, bsv-j64p.145

## BRC-0161-R001 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 161 BSV-21 Fungible Tokens (JSON / Legacy)
- Requirement: Legacy JSON encoding remains normative for existing BSV-21 tokens (two supply models: fixed deploy+mint and authority deploy+auth); new fungible tokens SHOULD be deployed as 1Color under BRC-162, which continues to accept 36-byte legacy ids.
- Rationale: Both encodings are implemented and legacy JSON remains fully normative in code, which is the substantive half of the clause. The SHOULD to deploy new tokens as 1Color is not implemented as any warning, gate or wallet guidance in the audited surfaces, so satisfaction depends on hosts. The internally consistent reading is that acceptance must continue (this document remains normative), while the preference is advisory.
- Counterexample (hypothetical): Hypothetical distinguishing case: a new JSON deploy+mint at vout 1 is fully proven by the packet path with no warning - correct for legacy validity, but the SHOULD-level migration guidance is not surfaced anywhere in Bend, library, CLI or wallet code.
- Recommended: A; d; d;  ; a;  ; c; o; m; p; i; l; e; d;  ; f; i; x; t; u; r; e;  ; p; r; o; v; i; n; g;  ; J; S; O; N;  ; d; e; p; l; o; y;  ; a; t;  ; a;  ; n; o; n; -; z; e; r; o;  ; v; o; u; t;  ; (; s; e; e;  ; R; 0; 1; 9; );  ; a; n; d; ,;  ; s; e; p; a; r; a; t; e; l; y; ,;  ; w; a; l; l; e; t; /; i; n; d; e; x; e; r;  ; g; u; i; d; a; n; c; e;  ; p; r; e; f; e; r; r; i; n; g;  ; 1; C; o; l; o; r;  ; f; o; r;  ; n; e; w;  ; i; s; s; u; a; n; c; e; .
- Beads: bsv-j64p, bsv-j64p.146

## BRC-0161-R002 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 161 BSV-21 Fungible Tokens (JSON / Legacy)
- Requirement: Token id MUST be the deploy outpoint in form <txid>_<vout>: 64 lowercase hex txid characters, underscore, non-negative decimal vout; the same underscore form is used everywhere (not the BRC-36 dot form) and the id is fixed for the life of the token (transfers never change it).
- Rationale: Core format (64 lowercase hex, underscore, fixed identity via internal outpoint equality) is exactly implemented on the production path. The residual gap is canonicality/range strictness beyond the pinned wording and the layer disagreement above 2^32-1. This is a fail-closed deviation, not a soundness hole, hence partial rather than violated.
- Counterexample (hypothetical): Hypothetical distinguishing case: id '<64hex>_01' or '<64hex>_4294967296' - the packet parser rejects both (leading zero / u32 overflow) while the bsv21.bend typed record accepts the latter; a lenient indexer reading the pinned text literally could accept '_01' as the same outpoint. No false positive is possible in Bend, only cross-layer false negatives.
- Recommended: D; e; c; i; d; e;  ; a; n; d;  ; d; o; c; u; m; e; n; t;  ; o; n; e;  ; c; a; n; o; n; i; c; a; l;  ; v; o; u; t;  ; p; o; l; i; c; y;  ; a; c; r; o; s; s;  ; b; o; t; h;  ; B; e; n; d;  ; l; a; y; e; r; s; ;;  ; a; d; d;  ; f; i; x; t; u; r; e; s;  ; f; o; r;  ; _; 4; 2; 9; 4; 9; 6; 7; 2; 9; 6;  ; r; e; j; e; c; t; i; o; n;  ; c; o; n; s; i; s; t; e; n; c; y; .
- Beads: bsv-j64p, bsv-j64p.146

## BRC-0161-R012 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 161 BSV-21 Fungible Tokens (JSON / Legacy)
- Requirement: burn: p/op, id and amt (string uint64) required; burn outputs are recorded for supply accounting (mints - burns) but carry no spendable token value, and spending a burn output later has no effect on token validation.
- Rationale: Admission-side burn semantics (conservation-gated creation, zero contribution and no authority when spent) are exactly implemented and quantified-law-backed. The recording/supply-accounting half of the clause has no Bend implementation and is necessarily an indexer duty, hence partial.
- Counterexample (hypothetical): Hypothetical distinguishing case: transfer funded solely by a previously-proven burn output of the same token - inspected accumulation adds 0, so I=0 < O and the transfer is unproven (retained fixture), while the burn output itself was provable in its own hop only under conservation there.
- Recommended: A; d; d;  ; a; n;  ; i; n; d; e; x; e; r; -; s; i; d; e;  ; s; u; p; p; l; y; -; a; c; c; o; u; n; t; i; n; g;  ; s; u; r; f; a; c; e;  ; o; r;  ; e; x; p; l; i; c; i; t; l; y;  ; d; o; c; u; m; e; n; t;  ; i; t;  ; a; s;  ; h; o; s; t;  ; c; o; n; t; r; a; c; t;  ; i; n;  ; w; a; l; l; e; t;  ; d; o; c; s;  ; (; o; u; t; s; i; d; e;  ; t; h; i; s;  ; a; u; d; i; t; '; s;  ; e; d; i; t;  ; s; c; o; p; e; ); .
- Beads: bsv-j64p, bsv-j64p.146

## BRC-0161-R013 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 161 BSV-21 Fungible Tokens (JSON / Legacy)
- Requirement: Field validation matrix: amt required for deploy+mint/mint/transfer/burn and prohibited for deploy+auth/auth (decimal string uint64); id required for mint/auth/transfer/burn in txid_vout format and auto (= deploy outpoint) for deploy ops.
- Rationale: The required/prohibited amt matrix and id-requirement for non-deploys are exact in both layers with retained fixtures. The sole deviation is rejecting an explicit deploy id, which the pinned text does not forbid - a fail-closed over-strictness, hence partial not violated.
- Counterexample (hypothetical): Hypothetical distinguishing case: deploy+mint JSON including "id":"<its own txid>_1" - inspected packet decode returns InvalidOperation and the typed layer returns IdPresence, although BRC-161's text only defines id as auto for deploys and does not forbid the field; labelled hypothetical because SDK/indexer practice may match Bend's strictness.
- Recommended: C; o; n; f; i; r; m;  ; a; g; a; i; n; s; t;  ; 1; s; a; t; -; s; t; a; c; k;  ; b; e; h; a; v; i; o; u; r;  ; (; i; n; t; e; r; o; p;  ; e; v; i; d; e; n; c; e;  ; o; n; l; y; );  ; a; n; d;  ; e; i; t; h; e; r;  ; d; o; c; u; m; e; n; t;  ; B; e; n; d; '; s;  ; c; a; n; o; n; i; c; a; l;  ; p; o; l; i; c; y;  ; a; s;  ; l; o; c; a; l;  ; o; r;  ; r; e; l; a; x;  ; d; e; p; l; o; y;  ; i; d;  ; t; o;  ; i; g; n; o; r; e; -; i; f; -; e; q; u; a; l; ;;  ; a; d; d;  ; a;  ; p; a; c; k; e; t; -; l; e; v; e; l;  ; f; i; x; t; u; r; e;  ; e; i; t; h; e; r;  ; w; a; y; .
- Beads: bsv-j64p, bsv-j64p.146

## BRC-0161-R014 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 161 BSV-21 Fungible Tokens (JSON / Legacy)
- Requirement: dec: optional on deploy only, string integer 0-18 (default 0), numeric JSON numbers are not valid; missing or malformed display fields do not invalidate the deploy or token id.
- Rationale: Neither Bend layer implements the conjunction of the two conflicting clauses: the production packet path satisfies non-invalidation but ignores range/type entirely, while the unreachable-from-JSON typed layer enforces range for pre-typed strings. Recorded as ambiguous-spec partial, not a contradiction, because L131 explicitly protects the deploy either way.
- Counterexample (hypothetical): Hypothetical distinguishing case: deploy JSON with "dec":19 (number) or "dec":"19" - packet path still proves the deploy (dec skipped), typed layer rejects '19' but cannot even represent numeric dec; a strict-reading indexer could reject the deploy both ways disagree with one Bend layer or the other.
- Recommended: R; e; c; o; r; d;  ; t; h; e;  ; c; h; o; s; e; n;  ; p; r; e; c; e; d; e; n; c; e;  ; (; L; 1; 3; 1;  ; o; v; e; r;  ; L; 2; 3; 7; );  ; i; n;  ; h; o; s; t;  ; c; o; n; t; r; a; c; t; s; ;;  ; a; d; d;  ; p; a; c; k; e; t;  ; f; i; x; t; u; r; e;  ; w; i; t; h;  ; m; a; l; f; o; r; m; e; d;  ; d; e; c;  ; p; r; o; v; i; n; g;  ; d; e; p; l; o; y;  ; s; t; i; l; l;  ; g; e; n; e; s; i; s; -; v; a; l; i; d; .
- Beads: bsv-j64p, bsv-j64p.146

## BRC-0161-R016 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 161 BSV-21 Fungible Tokens (JSON / Legacy)
- Requirement: icon: optional deploy-only outpoint pointer (<txid>_<vout>, or relative _N for same-transaction image outputs expanded to <deploy_txid>_N); SHOULD point to an inscription or B-protocol file; pointer only (not embedded data or URL), not required for validity, and unresolvable/non-image pointers fall back to placeholder while the token remains valid.
- Rationale: Format validation exists only in the host-fed typed layer, non-invalidation only in the packet path, and resolution/fallback nowhere in Bend. The clause is therefore split across layers plus hosts, hence partial.
- Counterexample (hypothetical): Hypothetical distinguishing case: deploy with icon='not-an-outpoint' or icon pointing at a spent/non-image output - packet path still proves the deploy (correct), typed layer rejects BadIcon, and no Bend surface can display the placeholder behaviour the spec describes.
- Recommended: H; o; s; t; -; s; i; d; e; :;  ; i; m; p; l; e; m; e; n; t;  ; _; N;  ; e; x; p; a; n; s; i; o; n;  ; +;  ; r; e; s; o; l; u; t; i; o; n;  ; w; i; t; h;  ; p; l; a; c; e; h; o; l; d; e; r;  ; f; a; l; l; b; a; c; k; ;;  ; i; n;  ; B; e; n; d; ,;  ; a; d; d;  ; p; a; c; k; e; t;  ; f; i; x; t; u; r; e;  ; w; i; t; h;  ; m; a; l; f; o; r; m; e; d;  ; i; c; o; n;  ; p; r; o; v; i; n; g;  ; v; a; l; i; d; i; t; y; .
- Beads: bsv-j64p, bsv-j64p.146

## BRC-0161-R017 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 161 BSV-21 Fungible Tokens (JSON / Legacy)
- Requirement: Deploy output MAY be locked under a covenant/contract in the creating transaction (whole fixed supply, or minting capability in auth model, born under the contract's spend rules); sym/icon/dec are deploy-only, inherited by wallets/indexers on later operations, MUST NOT be required on later ops, and later ops need not repeat them.
- Rationale: The MAY (covenant-locked deploy admitted) is satisfied by script-agnostic admission. The inheritance half is entirely unimplemented in Bend/wallet surfaces and remains a host contract, hence partial.
- Counterexample (hypothetical): Hypothetical distinguishing case: deploy+mint locked by a covenant script, followed by a transfer with no sym/dec/icon - inspected packet path proves both hops (fields absent on transfer are fine), but no audited surface can show the inherited GOLD/8 display on the transfer.
- Recommended: H; o; s; t; /; i; n; d; e; x; e; r;  ; w; o; r; k; :;  ; p; e; r; s; i; s; t;  ; d; e; p; l; o; y;  ; d; i; s; p; l; a; y;  ; m; e; t; a; d; a; t; a;  ; k; e; y; e; d;  ; b; y;  ; t; o; k; e; n;  ; i; d;  ; a; n; d;  ; s; e; r; v; e;  ; o; n;  ; a; l; l;  ; o; p; s;  ; (; o; u; t; s; i; d; e;  ; B; e; n; d;  ; l; i; b; r; a; r; y;  ; s; c; o; p; e; ); .
- Beads: bsv-j64p, bsv-j64p.146

## BRC-0161-R020 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 161 BSV-21 Fungible Tokens (JSON / Legacy)
- Requirement: Validation is per token id within a transaction; indexers admit or reject outputs - consensus miners do not enforce BSV-21 rules - and wallets rely on overlays/indexers implementing these rules.
- Rationale: Bend correctly implements everything formalizable on its side (pure per-tx admission over supplied evidence, refusal of bare indexer claims) and claims no miner/kernel enforcement. The indexer ecosystem the clause presupposes is absent from both audited repos, so end-to-end satisfaction is a host contract.
- Counterexample (hypothetical): Hypothetical distinguishing case: a miner-valid transaction whose transfer outputs exceed inputs mines fine (consensus does not run BSV-21 rules) - inspected Bend packet verification of that tx fails ConservationViolation, which is the only protection available and depends entirely on the receiving wallet bothering to verify.
- Recommended: W; a; l; l; e; t; /; i; n; d; e; x; e; r;  ; h; o; s; t; s; :;  ; i; m; p; l; e; m; e; n; t;  ; a; d; m; i; s; s; i; o; n;  ; o; r;  ; m; a; n; d; a; t; e;  ; p; a; c; k; e; t;  ; p; r; o; o; f; s;  ; f; o; r;  ; c; r; e; d; i; t; e; d;  ; B; S; V; -; 2; 1;  ; i; n; p; u; t; s;  ; (; o; u; t; s; i; d; e;  ; t; h; i; s;  ; a; u; d; i; t; ); .
- Beads: bsv-j64p, bsv-j64p.146

## BRC-0161-R023 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 161 BSV-21 Fungible Tokens (JSON / Legacy)
- Requirement: Security considerations: indexer trust (validity not miner-enforced), symbol collision (key by outpoint), auth compromise (authority holder can mint unbounded supply until auth ended), over-transfer burn (careless tx building destroys balances), display spoofing (sym/icon unauthenticated; resolve independently).
- Rationale: Every Bend-mitigable sub-risk is in fact mitigated in the packet path (indexer-claim rejection, symbol/icon ignorance, over-transfer rejection), and the unmitigable auth-compromise residue is faithfully reproduced rather than papered over. Partial because the clause's protections ultimately depend on host behaviour Bend cannot compel.
- Counterexample (hypothetical): Hypothetical distinguishing case: attacker steals an authority UTXO and mints 2^64-1 - inspected Bend proves the mint (valid authority lineage), which is spec-correct local validity; the damage is inherent to the auth model and only indexers/wallets tracking the auth set (and noticing the theft) can react.
- Recommended: W; a; l; l; e; t;  ; U; X;  ; m; u; s; t;  ; l; a; b; e; l;  ; l; o; c; a; l; -; l; i; n; e; a; g; e;  ; p; r; o; o; f; s;  ; a; n; d;  ; u; n; a; u; t; h; e; n; t; i; c; a; t; e; d;  ; d; i; s; p; l; a; y;  ; d; a; t; a;  ; (; h; o; s; t; ); ;;  ; c; o; n; s; i; d; e; r;  ; d; o; c; u; m; e; n; t; i; n; g;  ; a; u; t; h; -; c; o; m; p; r; o; m; i; s; e;  ; i; r; r; e; v; e; r; s; i; b; i; l; i; t; y;  ; i; n;  ; S; D; K;  ; d; o; c; s; .
- Beads: bsv-j64p, bsv-j64p.146

## BRC-0162-R001 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 162 1Color
- Requirement: The name 1Color is reserved exclusively for this token standard; non-conforming tokens/encodings/implementations MUST NOT be presented as 1Color, and a conformance claim requires implementing the applicable rules (a product name or symbol is not evidence).
- Rationale: This is a naming/presentation policy rather than a formalizable wire rule: Bend code uses the 1Color name for the module implementing most core rules, but presentation compliance is host/product behaviour with no code enforcement, and the R004 deploy gap limits any blanket conformance claim.
- Counterexample (hypothetical): Hypothetical distinguishing case: a product presenting a binary deploy at output 5 as a conforming 1Color token - the packet path accepts that lineage (R004), so the name claim can be made for a non-conforming genesis; labelling/branding enforcement is host-side and unimplemented.
- Recommended: Fix R004, then restrict conformance language in docs/capabilities to the verified packet/prefix scope.
- Beads: bsv-j64p, bsv-j64p.147

## BRC-0162-R004 — VIOLATED / CONTRADICTION
- BRC: 162 1Color
- Requirement: Binary deploys MUST be output 0 of their transaction (token id <deploy txid>_0, wire 32-byte txid); a deploy prefix at any other output is not a valid deploy and creates no valid token lineage.
- Rationale: The DAG packet prover treats every binary deploy-kind token as genesis at any output index. Direct subjects at vout>0 are proven, and 36-byte-id descendants of a vout>0 binary deploy are proven as a lineage, contradicting L107/L287-288. Contrast pkgs/wallet/nosend_tokens177.bend supported_deploy which does check vout==0 - the packet path lacks the equivalent gate.
- Counterexample (static_contradiction): Static contradiction: an Outpoint/Bare packet whose subject is txid_5 with prefix OP_0 <amt> OP_2DROP at output 5 decodes to DeployMint{token_id txid_5} and prove_single.is_dep returns MemoProven with no vout check; likewise a descendant spending that output with a 36-byte id (txid,5) satisfies same-id accumulation and conservation, yielding a proven lineage rooted at an invalid binary deploy.
- Recommended: Add an encoding-aware gate: BinaryOneColor DeployMint/DeployAuth requires subject/spent vout==0 in prove_single and prove_step.deploy_or_push; JSON deploys unchanged.; Add retained negative fixtures: binary deploy subject at vout 1 and 36-byte-id descendant of a vout 1 binary deploy, expecting rejection, plus positive output-0 controls.
- Beads: bsv-j64p, bsv-j64p.147

## BRC-0162-R005 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 162 1Color
- Requirement: Indexers SHOULD treat every token id as a full outpoint (expanding a 32-byte id to vout 0); the display/API string form is <64-hex display-order txid>_<vout> with underscore separator (converting reverses the 32 txid bytes and appends _0 for a 32-byte id).
- Rationale: Bend conversion and explicit-vout representation match the pinned string form (closed fixtures pin _0 and _7), but the SHOULD-level indexer behaviour is a host duty with no indexer in-repo to verify.
- Counterexample (hypothetical): Hypothetical distinguishing case: an indexer keying a 32-byte id without the implied _0 would fail to match the JSON <txid>_0 form of the same token; Bend coin_id_text/TokenId representation always carries vout explicitly, so the failure requires a non-conforming host.
- Recommended: Execute onecolor-id-text-0/7 fixtures at HEAD and retain.; Keep underscore form in any indexer adapter contract tests.
- Beads: bsv-j64p, bsv-j64p.147

## BRC-0162-R006 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 162 1Color
- Requirement: The token id is fixed for the life of the token: a BRC-161 token deployed at output 0 is <txid>_0 in JSON and the 32-byte txid in binary outputs (the same token), and every later binary output carries that canonical id.
- Rationale: Cross-encoding token identity is correctly unified on the deploy outpoint in the packet prover, but the R004 binary-deploy vout bug can manufacture a wrong fixed id for lineages rooted at non-zero binary deploys.
- Counterexample (hypothetical): Hypothetical distinguishing case: spending a JSON deploy+mint (_0) into a binary 32-byte-id value output - inspected token_id_eq compares internal txid plus vout 0 in both encodings, so the lineage accumulates correctly; the residual risk is the R004 mis-assigned binary-deploy id.
- Recommended: Add a retained cross-encoding fixture (JSON deploy _0 -> binary 32-byte value, and binary deploy _0 -> JSON transfer) at HEAD.
- Beads: bsv-j64p, bsv-j64p.147

## BRC-0162-R007 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 162 1Color
- Requirement: Balances live on UTXO outputs; any Bitcoin locking script may lock a token output after the prefix (P2PKH, multisig, covenants, marketplace locks), and the protocol does not constrain spend conditions beyond the prefix fields and validation rules.
- Rationale: Base token admission correctly ignores the remainder (composability), and packet paths are locking-script agnostic, but there is no general remainder-returning decoder API and shipped wallet subsets accept only P2PKH rests.
- Counterexample (hypothetical): Hypothetical distinguishing case: a value output locked by OP_RETURN-only or an invalid remainder script still decodes as BinaryValue in the packet path - token admission is correct per L313, but a host crediting spendability from the token proof alone would err; labelled hypothetical host misuse.
- Recommended: Expose/retain the post-prefix remainder (or its exact offset) from the decoder for contract hosts.; Add fixtures with multisig/covenant rests proving base admission without wallet recognition claims.
- Beads: bsv-j64p, bsv-j64p.147

## BRC-0162-R011 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 162 1Color
- Requirement: Defined payload attributes are read only from a strictly decoded DAG-CBOR map (single canonical encoding; payloads that are not valid DAG-CBOR maps carry no defined attributes, readers MUST decode strictly, and tag 42 SHOULD NOT be used unless a defined attribute requires it).
- Rationale: The safety half (non-map payloads carry no attributes and never affect base admission) holds by construction because payloads are ignored, but the positive half (strict DAG-CBOR attribute reading) is unimplemented in production Bend/consumer/wallet code.
- Counterexample (hypothetical): Hypothetical distinguishing case: a deploy payload that is a valid DAG-CBOR map {sym:GOLD,dec:8} - no inspected Bend/consumer/wallet code extracts sym/dec, so display metadata is unavailable despite being well-formed; base token validity is unaffected.
- Recommended: Implement a strict DAG-CBOR map reader for payloads (definite lengths, canonical key order, no undefined/NaN/tags except 42) with fixture maps/non-maps, or explicitly scope attribute reading to hosts in docs.
- Beads: bsv-j64p, bsv-j64p.147

## BRC-0162-R012 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 162 1Color
- Requirement: Encoders SHOULD omit the payload when there is nothing to carry, except that when the remainder script itself begins with <push> OP_DROP an explicit empty payload OP_0 OP_DROP MUST be written so the remainder's first push is not read as the payload.
- Rationale: The one shipped encoder (BRC-207 fixed-transfer change) is correct for its P2PKH remainder, but the general encoder obligation for push-first remainders has no production implementation to satisfy it.
- Counterexample (hypothetical): Hypothetical distinguishing case: remainder '<push X> OP_DROP <rest>' with no intended payload encoded without the empty payload - every conforming decoder (including coin_check.payload) reads X as the payload and shifts the remainder boundary; no shipped general encoder prevents this host error.
- Recommended: Add a general onecolor output builder in Bend applying the OP_0 OP_DROP disambiguation, with a push-first-remainder fixture round-tripping through coin_check.
- Beads: bsv-j64p, bsv-j64p.147

## BRC-0162-R014 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 162 1Color
- Requirement: Reserved payload keys req/ext: a profile identifier is a case-sensitive ASCII URI of 1..200 bytes (scheme [a-z][a-z0-9+.-]*, colon, non-empty visible-ASCII remainder without spaces), a descriptor is exactly {version: positiveUint32, params: any DAG-CBOR value}, identifiers/versions/params MUST NOT be normalized or silently substituted, and new-profile implementers publish validation/authorization semantics.
- Rationale: Shipped wallet paths cannot silently substitute profiles because they refuse payloaded assets entirely, but the pinned identifier/descriptor grammar and no-normalization rules have no general validator in production code.
- Counterexample (hypothetical): Hypothetical distinguishing case: a deploy req with an uppercase scheme or version 0 - no inspected code distinguishes malformed from well-formed profiles because payloads are unread/rejected wholesale; a future profile-aware wallet could silently accept them if it reuses only the payload-presence check.
- Recommended: Implement strict req-map validation (URI grammar, exact descriptor shape, version>=1 uint32) in the DAG-CBOR reader planned in R011, with malformed-profile fixtures.
- Beads: bsv-j64p, bsv-j64p.147

## BRC-0162-R015 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 162 1Color
- Requirement: The authoritative req map is the deploy payload's and is immutable: later outputs inherit it via the asset id, a repeated req MUST canonically equal the deploy map (absent = empty), later outputs cannot add/remove/change requirements, and only a required profile may give its ext entry mandatory semantics (other ext/keys are advisory).
- Rationale: Base-layer ignoring is correct and shipped wallet subsets fail closed on payloads, but deploy-req inheritance and canonical-equality enforcement are unimplemented wallet duties, not Bend guarantees.
- Counterexample (hypothetical): Hypothetical distinguishing case: a later output repeating req with an added profile - inspected packet proof still proves the output base-valid (correct for base admission), and no wallet code rejects it as unsupported for req mismatch; safety depends on wallets refusing or checking profiles host-side.
- Recommended: When the DAG-CBOR reader lands, add cross-output req-equality fixtures (added/removed/changed/reordered-canonical req) at the wallet layer.
- Beads: bsv-j64p, bsv-j64p.147

## BRC-0162-R016 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 162 1Color
- Requirement: Profile requirements apply to value and authority outputs, all subsequent encodings, and both incoming and outgoing operations; changing script, basket, display data, or encoding does not remove them.
- Rationale: Requirements cannot be shed through any shipped wallet path because profiled assets are refused wholesale, but affirmative profile application across encodings/directions is a host/BRC-207 duty with no implementation.
- Counterexample (hypothetical): Hypothetical distinguishing case: re-encoding a profiled asset's outputs as BRC-161 JSON to shed requirements - packet proof accepts the JSON lineage at base layer (by design), and only a wallet that independently loads the deploy req and refuses unsupported JSON handling stays safe.
- Recommended: Add wallet-layer tests: profiled deploy -> JSON-encoded later output must remain unsupported/checked, for both receive and send.
- Beads: bsv-j64p, bsv-j64p.147

## BRC-0162-R017 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 162 1Color
- Requirement: Extensions require a BRC-162 binary deploy: BRC-161 JSON has no req/ext carrier (legacy deploy req is empty and later binary outputs cannot add requirements), applications needing profiles must use a new BRC-162 deployment, and a binary-deployed asset retains requirements across encoding changes.
- Rationale: The binary-only carrier rule holds in the one profile-aware path inspected and JSON extras are naturally inert, but general req declaration/retention enforcement remains unimplemented wallet logic.
- Counterexample (hypothetical): Hypothetical distinguishing case: a JSON deploy with extra members claiming req profiles, followed by binary outputs - inspected binary-only resource recognition ignores JSON extras, so no profile is declared; a general wallet must likewise not invent requirements from JSON members.
- Recommended: Fixtures: JSON deploy claiming req -> binary later output must not gain requirements; binary profile deploy -> JSON later output must retain them (wallet layer).
- Beads: bsv-j64p, bsv-j64p.147

## BRC-0162-R018 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 162 1Color
- Requirement: Malformed extension data does not alter base indexer admission; BRC-207 enforces the deploy's requirements even when a later output's payload is opaque/invalid, rejects malformed reserved fields in a valid payload map, and understanding a profile name without enforcing version/params is not support.
- Rationale: The base-admission half is fully satisfied (payload ignored), and shipped wallet subsets fail closed rather than pseudo-supporting profiles, but affirmative BRC-207 profile enforcement as pinned is unimplemented.
- Counterexample (hypothetical): Hypothetical distinguishing case: valid base transfer whose later output payload is an opaque non-map - packet proof accepts (correct), while color207-style wallets refuse the asset entirely rather than enforcing the deploy profile; a wallet that instead name-matches the profile without version checks would violate L212-213.
- Recommended: Wallet fixtures for: malformed reserved req in valid map (reject support, base still valid), opaque later payload (deploy req still enforced), wrong profile version (unsupported).
- Beads: bsv-j64p, bsv-j64p.147

## BRC-0162-R019 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 162 1Color
- Requirement: Deploy display field sym is an optional DAG-CBOR text string on the deploy output only (later outputs inherit display data; missing/malformed fields do not invalidate the deploy), uniqueness is NOT enforced, and applications MUST key tokens by deploy outpoint id.
- Rationale: The safety-critical half (outpoint keying, no uniqueness, malformed sym harmless) holds everywhere inspected, but sym extraction/display is unimplemented for lack of a payload reader.
- Counterexample (hypothetical): Hypothetical distinguishing case: two deploys both claiming sym GOLD - inspected Bend token identity is the distinct deploy outpoints, so balances never merge; display of either symbol is unavailable in shipped wallets.
- Recommended: With the R011 reader, add sym collision + malformed-sym fixtures at indexer/UI layer.
- Beads: bsv-j64p, bsv-j64p.147

## BRC-0162-R020 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 162 1Color
- Requirement: Deploy display field icon is an optional DAG-CBOR [mediaType text, bytes] pair on the deploy output only (any other shape treated as absent; the deploy carries its own image so display needs only the deploy transaction), and an invalid icon does not affect balance/authority admission.
- Rationale: Invalid-icon harmlessness holds by payload opacity, but the positive icon definition (shape, embedded display) has no reader/renderer in Bend, consumer, or wallet code.
- Counterexample (hypothetical): Hypothetical distinguishing case: icon given as a bare string - base admission is unaffected in inspected code, but no shipped UI can show a well-formed icon either, since payloads are unread.
- Recommended: With R011 reader, add icon shape fixtures (valid pair, wrong shapes) for UI layers.
- Beads: bsv-j64p, bsv-j64p.147

## BRC-0162-R021 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 162 1Color
- Requirement: Deploy display field dec is an optional DAG-CBOR unsigned integer in range 0-18 (default 0) on the deploy output only; missing/malformed display fields do not invalidate the deploy.
- Rationale: Malformed-dec harmlessness is satisfied by construction, but the dec definition (type, range, default) is unimplemented display logic awaiting a payload reader.
- Counterexample (hypothetical): Hypothetical distinguishing case: dec=99 in a deploy payload - inspected code neither rejects the deploy (correct) nor reformats amounts (missing feature); an external UI applying 99 decimals would misstate magnitudes.
- Recommended: Add dec fixtures (0, 18, 19, negative, non-integer) to the future payload-reader suite.
- Beads: bsv-j64p, bsv-j64p.147

## BRC-0162-R022 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 162 1Color
- Requirement: Fixed-supply model: deploy with empty id and amount>0 creates the entire initial supply in that one deploy output, and no authority is created (a token has one deploy outpoint).
- Rationale: Fixed-supply genesis economics are implemented for output-0 deploys (closed fixture + DAG conservation thereafter), but the missing deploy-position gate (R004) means the model is not fully enforced by the packet path.
- Counterexample (hypothetical): Hypothetical distinguishing case: fixed deploy at output 0 plus a second OP_0 amount>0 prefix at output 1 of the same transaction claiming a new token - inspected packet proof accepts the output-1 subject as DeployMint (R004), so the entire-supply property is not enforced there.
- Recommended: After the R004 fix, add a two-deploy-prefix transaction fixture expecting the output-1 subject to be unproven.
- Beads: bsv-j64p, bsv-j64p.147

## BRC-0162-R023 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 162 1Color
- Requirement: Authority-supply model: deploy with empty id and amount 0 is the first authority, and later spends of authority may create value outputs (mint) and/or further authority outputs.
- Rationale: The authority lifecycle is implemented in the DAG prover with a retained binary mint fixture, qualified by the R004 genesis gate and the pure gate's host-filtered authority references.
- Counterexample (hypothetical): Hypothetical distinguishing case: authority deploy spent to value+authority outputs - inspected DAG accumulation marks has_auth only from the proven same-id authority input, then proves the mint; a different-token authority input does not unlock minting (same_id gate L1957-1962).
- Recommended: Execute bsv21-onecolor-binary-auth-mint-ok at HEAD; add the R004 negative variant (authority deploy at vout>0).
- Beads: bsv-j64p, bsv-j64p.147

## BRC-0162-R024 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 162 1Color
- Requirement: The deploy output may be locked under a covenant or other contract in its creating transaction: in fixed supply the whole initial supply is born under the contract's spend rules, and in authority supply minting capability is born the same way.
- Rationale: Deploy-under-contract is permitted by the prefix design and base admission is remainder-agnostic, but covenant enforcement and wallet operability for such deploys are outside every shipped token path.
- Counterexample (hypothetical): Hypothetical distinguishing case: fixed deploy locked by a covenant restricting spends - packet proof validates token lineage without executing the covenant, so a host crediting covenant compliance from the token proof alone would err.
- Recommended: Document that packet validity does not evaluate covenant remainders; add a covenant-rest fixture only if a script-executing harness is in scope.
- Beads: bsv-j64p, bsv-j64p.147

## BRC-0162-R025 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 162 1Color
- Requirement: Authority outputs may be split, combined, transferred (re-locked), or ended (spent with no replacement authority, destroying it); minting ends only when no authority outputs for the token remain.
- Rationale: Per-transaction authority split/combine/transfer lineage is proved in the DAG prover, while the global end-of-minting condition is an indexer/UTXO-set duty outside Bend's per-packet scope.
- Counterexample (hypothetical): Hypothetical distinguishing case: one of two split authority outputs is ended while the other remains unspent off-packet - a packet proving a later mint from the remaining authority is valid, but no packet evidence alone proves global minting termination.
- Recommended: Indexer-level fixtures: split authority, end one copy (minting continues), end last copy (minting ends globally).
- Beads: bsv-j64p, bsv-j64p.147

## BRC-0162-R026 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 162 1Color
- Requirement: Validation is per token id within a transaction: indexers admit or reject outputs per token (all-or-nothing within the token), while consensus miners do not enforce these token rules.
- Rationale: Per-token-id accounting is implemented in the packet prover, but indexer admission as a standing service and the consensus boundary are host/ecosystem properties outside Bend.
- Counterexample (hypothetical): Hypothetical distinguishing case: a transaction with a valid token-A transfer and an over-output token-B - inspected frame sums are filtered by target id, so A can prove while B fails independently; a whole-transaction-sum implementation would wrongly couple them.
- Recommended: Add a retained multi-token transaction fixture (A valid, B over-output) proving per-id independence.
- Beads: bsv-j64p, bsv-j64p.147

## BRC-0162-R027 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 162 1Color
- Requirement: Authority outputs (id present, amount 0) are valid only when the transaction spends a valid authority of the same token; the amount-0 deploy is the first authority, and authority inputs contribute 0 to token balance.
- Rationale: The DAG prover implements same-token proven-authority gating with zero balance contribution exactly, but the standalone pure gate delegates same-token/validity filtering to its caller and DeployAuth genesis carries the R004 gap.
- Counterexample (hypothetical): Hypothetical distinguishing case: spending token-B authority to create token-A authority - inspected same-id gate refuses accumulation for the A frame, so the A Auth subject is unproven (MissingAuthority) rather than admitted.
- Recommended: Add a law/fixture pinning balance_check ref filtering responsibility, or thread the target CoinId into balance_check and compare refs.
- Beads: bsv-j64p, bsv-j64p.147

## BRC-0162-R031 — INDETERMINATE / HOST_CONTRACT
- BRC: 162 1Color
- Requirement: Circulating supply is the sum of admitted unspent value UTXOs for the token.
- Rationale: Circulating supply is defined over global admitted UTXO state that Bend deliberately does not maintain; per-transaction machinery exists, but the supply guarantee itself is an unverified host/indexer contract.
- Counterexample (hypothetical): Hypothetical distinguishing case: summing all outputs ever created without removing spends or implicit burns overstates supply; no inspected Bend code computes supply, so correctness rests entirely on the host indexer.
- Recommended: Indexer integration tests recomputing supply from admitted UTXOs (split/merge/mint/burn cases) against Bend per-transaction sums.
- Beads: bsv-j64p, bsv-j64p.147

## BRC-0162-R033 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 162 1Color
- Requirement: Packet-profile proof envelopes (BRC-176 relationship): Subject BEEF (0x5709beef + 32-byte txid), Outpoint BEEF (0x16a7beef + 32-byte txid + 4-byte LE vout), and Bare BEEF V1/V2 are accepted for 1Color validity proofs, while Atomic BEEF (0x01010101) is rejected for this packet profile.
- Rationale: Envelope dispatch and Atomic rejection are exact and quantified-law-backed, and the release-notes claim verifies against code; the profile is only partial because anchor trust is caller-opt-in in the Bend API and full BRC-176 subject/script semantics are other beads' scope.
- Counterexample (hypothetical): Hypothetical distinguishing case: an Atomic-wrapped otherwise-valid packet - inspected dispatch fails AtomicBeefForbidden before any token rule (quantified law for all tails), while the same transactions in Subject/Outpoint/Bare form proceed to graph/token checks.
- Recommended: Execute atomic-reject, subject-scope-mismatch, and spv-required fixtures at HEAD; consider making trusted SPV mandatory in the packet entrypoint.
- Beads: bsv-j64p, bsv-j64p.147

## BRC-0164-R001 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 164 Output Identity Tags for BRC-100 Wallets
- Requirement: Tag form: 'id:<key>' with prefix exactly 'id:' (lowercase ASCII) and a non-empty <key> string chosen by the writer that stamps the tag; tags beginning 'id:' are used for this output list-key role.
- Rationale: Reader-side recognition (prefix + non-empty key) is exactly implemented in queries100. Writer-side form (exact lowercase prefix, non-empty key chosen by the stamper) is not enforced anywhere in Bend or the audited wallets because neither stamps id tags (see R009); production validation accepts 'id:' as an ordinary tag (ident_in bounds only). Hence PARTIAL: definition recognized, writer discipline is an adopter/host duty.
- Counterexample (hypothetical): Hypothetical: a writer stamping 'ID:' or 'id:' (empty key) produces tags Bend treats as ordinary exact tags rather than identity tags; no audited writer stamps id tags at all, and spec defines no reader rejection duty for empty keys.
- Recommended: Re-run the cited conformance fixtures at the audited revision and retain the records.
- Beads: bsv-j64p, bsv-j64p.149

## BRC-0164-R002 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 164 Output Identity Tags for BRC-100 Wallets
- Requirement: Writer alphabet: because reference clients commonly trim and lowercase tags before store and match, writers SHOULD use a case-insensitive alphabet for <key> (e.g. lowercase hex or decimal digits).
- Rationale: No audited component is a writer of id tags, so the SHOULD is discharged only indirectly: Bend's CI reader equality (R003) makes case-sensitive writer alphabets still match, at the cost of possible key collisions after folding (the spec's own warning, lines 64-66). Recorded PARTIAL with the writer duty on adopters.
- Counterexample (hypothetical): Hypothetical: a writer using case-sensitive keys 'AbC'/'aBc' for two rows would see them collide under CI matching; this is the documented folding hazard, mitigated by the SHOULD itself, not a Bend code path.
- Recommended: Re-run the cited conformance fixtures at the audited revision and retain the records.
- Beads: bsv-j64p, bsv-j64p.149

## BRC-0164-R006 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 164 Output Identity Tags for BRC-100 Wallets
- Requirement: Uniqueness: <key> SHOULD be unique among the wallet's held outputs (or a documented narrower scope such as per basket).
- Rationale: Uniqueness is a writer SHOULD with no stamper in the audited components; generic wallets neither mint keys nor check duplicates. Query behaviour with duplicates (both rows returned) is the ordinary-tag consequence the spec's SHOULD exists to avoid at write time. PARTIAL with host duty recorded.
- Counterexample (hypothetical): Hypothetical: two held rows stamped 'id:7' in one basket cause an id query to return both, defeating stable targeting; requires a non-conforming writer, none in audited wallets (they never stamp).
- Recommended: Re-run the cited conformance fixtures at the audited revision and retain the records.
- Beads: bsv-j64p, bsv-j64p.149

## BRC-0164-R007 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 164 Output Identity Tags for BRC-100 Wallets
- Requirement: Stability: for a given held row, 'id:' SHOULD remain stable for the life of that row (including unproven/unmined outputs if they are listable).
- Rationale: Nothing in Bend or the wallets rewrites tags after stamping, and unproven/unmined rows are listable with tags intact. The SHOULD itself binds the (external) stamper/storage, which audited generic wallets do not perform, so satisfaction is by non-interference plus host duty.
- Counterexample (hypothetical): Hypothetical: a storage layer that re-stamps tags on reindex/restart would break stability; no audited path rewrites tags (state tags are carried through CAS commits unchanged in sampled code).
- Recommended: Re-run the cited conformance fixtures at the audited revision and retain the records.
- Beads: bsv-j64p, bsv-j64p.149

## BRC-0164-R009 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 164 Output Identity Tags for BRC-100 Wallets
- Requirement: Adopters SHOULD: stamp 'id:<key>' when the row is created/first taken into custody; query with the full 'id:<key>' tag via ordinary tags/tagQueryMode; treat 'id:' as their own list-key vocabulary (not token/origin/on-chain identity).
- Rationale: The query half of the adopter profile is completely supported by generic infrastructure; the stamp-on-custody half is performed by no audited component (Bend library, JS wallet and native wallet are generic and id-agnostic beyond CI matching). Since the pinned text addresses tools/wallets 'that adopt this profile', generic non-adopters are not in breach, but the profile itself is not exercised end-to-end in-repo. PARTIAL accordingly.
- Counterexample (hypothetical): Hypothetical gap: an application expecting the audited wallets to mint 'id:' keys on custody receives none; it must stamp via ordinary output tags at creation (supported) using its own key scheme.
- Recommended: Re-run the cited conformance fixtures at the audited revision and retain the records.
- Beads: bsv-j64p, bsv-j64p.149

## BRC-0164-R011 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 164 Output Identity Tags for BRC-100 Wallets
- Requirement: Related BRC-165 spend labels: BRC-165 uses the bare <key> in createAction labels 'p 1sat input id <key>'; the holding wallet resolves that key by querying tag 'id:<key>' under basket '1sat'; this BRC defines only the list-key vocabulary those labels reference.
- Rationale: The vocabulary half (id:<key> tags queryable per basket) is satisfied generically. The spend-label half ('p 1sat input id <key>' parsing/resolution) belongs to BRC-165/profile wallets and is explicitly not defined here; Bend's listActions rejects p-labels outright (BRC-111) and no audited component implements the 1sat spend-label resolution. PARTIAL by the spec's own scoping.
- Counterexample (hypothetical): Hypothetical: a 1Sat profile wallet built only on audited generic surfaces still needs its own p-label parsing and basket-scoped resolution; BRC-164 alone does not provide it (by design).
- Recommended: Re-run the cited conformance fixtures at the audited revision and retain the records.
- Beads: bsv-j64p, bsv-j64p.149

## BRC-0164-R012 — JUSTIFIED_DEFERRAL / NOT_APPLICABLE
- BRC: 164 Output Identity Tags for BRC-100 Wallets
- Requirement: Out of scope: changing BRC-100 schemas/WalletWire, basket names/token economics/provenance proofs, requiring a particular key-generation algorithm, and mandating peel/inject storage paths.
- Rationale: Explicit scope exclusions impose no checkable predicate; assessed here only to record that Bend/wallets correctly require none of them. Non-formality rationale: exclusion lists define non-goals, which cannot be falsified by an input and need no Bend mechanism.
- Counterexample (not_applicable): No counterexample applicable: a scope exclusion imposes no runtime predicate.
- Recommended: Re-run the cited conformance fixtures at the audited revision and retain the records.
- Beads: bsv-j64p, bsv-j64p.149

## BRC-0164-R013 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 164 Output Identity Tags for BRC-100 Wallets
- Requirement: Security considerations: knowing 'id:<key>' is not authentication; the tag is only as trustworthy as the storage that stamped it (counterparty remittance is no substitute for the holder's own stamp); assume tags are lowercased in storage (no case-sensitive secrets in keys); the short prefix is not reserved exclusively beyond the list-key meaning for adopters.
- Rationale: The enforceable consequence (id knowledge does not bypass authorization) holds: Bend and JS gate listOutputs by permission/approval independent of tags. Stamp authority and case-folding discipline are storage/writer duties (R002/R006/R007); Bend accepts host-row tags as authoritative, which is precisely the trust boundary the text describes, hence PARTIAL with host duties recorded rather than a code violation.
- Counterexample (hypothetical): Hypothetical adversarial-host case: a counterparty remitting an output pre-tagged 'id:<key>' could cause a naive adopter to trust addressing from the stamp; spec assigns stamp authority to the holding wallet/tool, and audited wallets neither stamp nor verify provenance of tags (Bend cannot distinguish stamp origin in host rows).
- Recommended: Re-run the cited conformance fixtures at the audited revision and retain the records.
- Beads: bsv-j64p, bsv-j64p.149

## BRC-0169-R001 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 169 Universal Handle Addressing and Resolution for the Metanet
- Requirement: Terminology (§1) and §2.5: ecosystem is a domain-controlled environment; handle unique only within its ecosystem; subhandle, alias, messagebox, envelope, principal/delegate and value-moving action have the defined meanings; organisations, machines and agents use the identical grammar with no resolution distinction.
- Rationale: The defined vocabulary is faithfully reflected in the one Bend boundary that exists (identity_discovery grammar/resolution validators), and nothing in Bend distinguishes human from organisation/machine/agent addressing, matching §2.5. But the definitions chiefly bind hosts/clients (registration authority, messagebox, delegation roles) for which no Bend production path exists, and identity_discovery is not exported by library.bend, so this is PARTIAL rather than SATISFIED.
- Counterexample (hypothetical): Hypothetical: a client treating a handle as globally unique (ignoring the ecosystem segment) would conflate two ecosystems' same-named handles; no Bend code makes that distinction because no resolver/client is implemented.
- Recommended: Keep §1 terms aligned with the types introduced by any future resolver/client implementation; no separate proof is recommended for pure terminology.
- Beads: bsv-j64p, bsv-j64p.154

## BRC-0169-R002 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 169 Universal Handle Addressing and Resolution for the Metanet
- Requirement: §2.1 ABNF grammar over normalized input: recipient='@' handle ['+' tag] ['@' ecosystem]; handle 1-64 and tag 1-32 with alnum edges and only internal . _ - punctuation; alias 1-32 of alnum/hyphen with alnum edges; ecosystem containing a dot MUST be a lowercase RFC 1123 FQDN and dotless MUST be an alias (never a hostname); fully-qualified form always valid.
- Rationale: The deterministic grammar core is implemented exactly as inspected (segment probes, FQDN probe, dot disambiguation) and exercised by 16 retained fixture lanes plus closed laws. It is only PARTIAL end-to-end because the module's contract requires pre-normalized input, there is no quantified grammar law, and the validator is unreachable from library.bend/CLI/C/JS/wallets (runner and names.bend skeleton reuse only).
- Counterexample (hypothetical): Hypothetical: a valid 253-char domain with a trailing dot ('lkup.net.') is rejected by fqdn_ok (empty final label); RFC 1123 trailing-dot reading is ambiguous in the BRC text, so this is a stricter-boundary risk, not a proven violation.
- Recommended: Export brc169_handle_decision through library.bend (or document it as runner-only); add a quantified parser-soundness/completeness law over the ABNF classes and boundary lengths (1/64/32/253).
- Beads: bsv-j64p, bsv-j64p.154

## BRC-0169-R003 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 169 Universal Handle Addressing and Resolution for the Metanet
- Requirement: §2.1 rules 2-3 and 7-9 input handling: handles/tags/aliases/domains are case-insensitive and clients MUST normalize to lowercase before resolution/comparison/display; handles are ASCII-only; paymail-style 'handle@domain.tld' SHOULD be accepted wherever a recipient is expected and MUST be normalized internally to '@handle@domain.tld'; a two-@ recipient MUST be found by scanning back to whitespace/start (not nearest @); a leading-@ token MUST be parsed by this grammar before any paymail reading.
- Rationale: ASCII restriction and the normalized-input boundary are exactly implemented and pinned by fixtures/laws; lowercasing exists in the neighbouring BRC-218 parser. Paymail acceptance/conversion, two-@ scan-back and parse-order are not implemented in any audited production path, so the MUST normalization chain is only partially discharged.
- Counterexample (hypothetical): Hypothetical: feeding '@Deggen@lkup.net' directly to brc169_handle_decision yields rejected:handle (law LAWS.bend:9520) instead of normalized acceptance; conforming only if a caller normalizes first, which no production caller is shown to do.
- Recommended: Implement one normalization function (lowercase + paymail conversion + tag retention) feeding R002, with boundary fixtures for two-@ tokens and mixed case in every segment.
- Beads: bsv-j64p, bsv-j64p.154

## BRC-0169-R004 — INDETERMINATE / HOST_CONTRACT
- BRC: 169 Universal Handle Addressing and Resolution for the Metanet
- Requirement: §2.1 rule 4, §2.2 and §5 authority: handles are unique within their ecosystem and the ecosystem host MUST NOT assign the same handle to two identities simultaneously; a bare '@handle' MUST be interpreted as local to the sender's own ecosystem (suffix required only cross-ecosystem); the domain named in the handle is the sole resolution authority for it.
- Rationale: Only the grammar accepts bare handles; uniqueness and same-ecosystem defaulting are host/client duties with no audited implementation. Bend-assessable acceptance (shape) is covered in R002, so this authority requirement cannot be confirmed or refuted from the Bend tree.
- Counterexample (hypothetical): Hypothetical: a host double-assigns one handle to two keys; every Bend validator still accepts both shapes, and only §4 certificate/key-change checks (R009/R012, also uncomposed) could expose it.
- Recommended: Host-contract test: double-assignment and bare-handle resolution fixtures against a reference host+client; Bend-side, pass the local ecosystem explicitly into the resolution algorithm (R020).
- Beads: bsv-j64p, bsv-j64p.154

## BRC-0169-R005 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 169 Universal Handle Addressing and Resolution for the Metanet
- Requirement: §2.3 rule 1 confusability skeleton: clients MUST compute the skeleton by lowercasing, removing all '.'/'_'/'-' punctuation, and folding {0,o}, {1,l,i}, {5,s}, {2,z}, {8,b}, {rn,m} and {vv,w} to a single representative; the fold sets are normative.
- Rationale: The pure skeleton computation matches the normative fold sets on all retained lanes and is reused by names.bend for BRC-174 (§2.3 reuse point, names.bend:843-846). It remains PARTIAL because representative spelling and digraph-overlap order are Bend choices not pinned by the BRC, evidence is closed-vector only, and the function is not exported by library.bend or used by any address-book warning path (R006).
- Counterexample (hypothetical): Hypothetical: 'vvv' folds to 'wv' under Bend's left-to-right digraph pass while a right-to-left folder yields 'vw'; the spec's set definition does not resolve overlaps, so two conforming readers could disagree on this edge.
- Recommended: Quantified law: skeleton idempotent and constant exactly on the fold equivalence (for small alphabet); pin overlap semantics in a fixture (vvv, rnr, punct-split digraphs).
- Beads: bsv-j64p, bsv-j64p.154

## BRC-0169-R006 — INDETERMINATE / UNKNOWN
- BRC: 169 Universal Handle Addressing and Resolution for the Metanet
- Requirement: §2.3 rules 2-3 and §2.4 display rules: before a value-moving action to a handle not in the address book clients SHOULD warn on skeleton collision and MUST make the difference visible and MUST NOT silently substitute a similar handle; clients MUST show the ecosystem segment in mixed lists and in any trust-decision surface (identity card, payment confirmation, delegation certificate), MUST display the FQDN for unverified aliases, MUST NOT show a handle as verified unless its certificate was checked per §4, MUST NOT rewrite the user's form in rendering, MUST show both numeric and chosen-name forms where both exist, and MUST label host-supplied display/contact attributes unattested (avatar SHOULD be shown; registration age SHOULD be displayed where published).
- Rationale: The skeleton primitive (R005) is the only Bend-assessable piece and it exists; every display/warning duty is client UI behaviour for which no implementation was found in any audited surface. Conservative INDETERMINATE (not VIOLATED) because an external client could implement it.
- Counterexample (hypothetical): Hypothetical: a client auto-completing '@brand0n' to the address-book '@brandon' before payment, or badging a search result verified without §4 checks, would violate rules 3/4; no audited UI exists to confirm or refute this.
- Recommended: Host-contract/UI tests per rule: skeleton-collision warning, mixed-list FQDN, unverified-alias FQDN, no verified badge pre-§4, non-rewriting render, unattested attribute labels.
- Beads: bsv-j64p, bsv-j64p.154

## BRC-0169-R007 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 169 Universal Handle Addressing and Resolution for the Metanet
- Requirement: §3-3.1 subhandles: any owner MAY issue '@handle+tag@ecosystem' without registration; resolvers and messageboxes MUST strip '+tag' before handle lookup so a subhandle resolves to exactly the same identity key, certificate and messagebox as the base handle; clients MUST NOT treat two subhandles of one handle as distinct identities; the tag MUST be preserved verbatim end-to-end in envelope metadata of every message/payment to a subhandle.
- Rationale: Bend-assessable grammar acceptance of subhandles is implemented and fixture-pinned. The operative MUSTs (strip before lookup, same identity, verbatim envelope preservation) are resolver/messagebox duties with no audited implementation, hence PARTIAL overall.
- Counterexample (hypothetical): Hypothetical: a resolver querying '?handle=deggen+conf2036' verbatim gets 404/400 or a distinct record, breaking same-identity resolution; Bend has no resolver to confirm this does or does not happen.
- Recommended: Resolver contract fixture: '@deggen+conf2036@lkup.net' and '@deggen@lkup.net' yield identical identityKey/certificate/messagebox, with tag present only in envelope metadata.
- Beads: bsv-j64p, bsv-j64p.154

## BRC-0169-R008 — INDETERMINATE / HOST_CONTRACT
- BRC: 169 Universal Handle Addressing and Resolution for the Metanet
- Requirement: §3.2-3.3 recipient tag behaviour and limits: recipient clients SHOULD offer per-tag labelling, filtering/routing, separate activity views, separate accounting (tag as label/basket) and MAY configure §8 policies per tag (leak detection via unique tags); users relying on tags for reachability MUST configure the bare handle at least as restrictively as the most restrictive tag (stripping), and recipients MUST NOT treat a tag as evidence of how the sender obtained the address nor SHOULD grant it more privilege than the sender identity key alone earns (forgery).
- Rationale: Mostly SHOULD-level recipient UX plus two MUST safety limits; none is implemented in Bend or the audited wallets. The Bend-assessable parsing slice is in R007, leaving this requirement indeterminate.
- Counterexample (hypothetical): Hypothetical: a recipient grants a '+trusted' tag sender contacts-scope access; any sender can forge that tag (§3.3.2), so the filter becomes an access-control bypass. No audited recipient code exists to test.
- Recommended: Recipient-client host-contract tests: forged-tag privilege denial, bare-handle restrictive-default check, per-tag label/filter/accounting fixtures.
- Beads: bsv-j64p, bsv-j64p.154

## BRC-0169-R009 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 169 Universal Handle Addressing and Resolution for the Metanet
- Requirement: §4.1 handle certificate and verification: the host attests handle->identityKey with a BRC-52 certificate (type §4.5, subject=user key, certifier MUST equal manifest metanet.trust.publicKey, fields.handle/domain normalized without tag/domain, revocationOutpoint controlled by certifier); a verifier MUST check (1) signature valid, (2) certifier equals manifest key at fields.domain, (3) fields handle/domain match the resolved handle after normalization, (4) subject equals the endpoint identityKey, (5) revocationOutpoint unspent per §4.2, treating any failure as resolution failure.
- Rationale: Rules 2-4 are implemented as pure equalities with retained fixture/law coverage, and rule 1 has a real generic BRC-52 verifier wired in the same module. The composite §4.1 verifier (all five rules, type pinned, revocation checked, failure=failure) does not exist as a production path, rule 5 is an Unavailable port, and library export reaches only the generic signature half. Hence PARTIAL, not SATISFIED.
- Counterexample (hypothetical): Hypothetical: a certificate with the §4.5-wrong type but valid signature and matching fields passes both audited functions (neither pins type), yet §4.1/§4.5 require the normative handle type; no composed verifier exists to refute this.
- Recommended: Compose one brc169 verifier: type==§4.5 constant AND verify_discovery_certificate AND binding_decision AND revocation port, fail-closed; add Appendix A.3 vector (R032) as a full-width fixture.
- Beads: bsv-j64p, bsv-j64p.154

## BRC-0169-R010 — INDETERMINATE / HOST_CONTRACT
- BRC: 169 Universal Handle Addressing and Resolution for the Metanet
- Requirement: §4.2 revocation-status verification: verifier MUST obtain status from an overlay/UTXO index/self-maintained index (SPV cannot prove non-spend), MUST make the source configurable and SHOULD consult more than one for value-moving actions, MUST record check time with any cached result, MUST recheck before value-moving actions with a result at most 60s old by default (configurable, never older than the cached resolution ttl), MAY rely on ttl-cached results otherwise, and MUST NOT treat a certificate as valid for value-moving actions if no source is reachable.
- Rationale: Revocation is correctly modelled as an unavailable external port — the honest Bend boundary — but the normative freshness/source/recording duties are client/host behaviour with no implementation to assess. INDETERMINATE rather than PARTIAL because no Bend-assessable acceptance logic (even a pure freshness predicate) exists.
- Counterexample (hypothetical): Hypothetical: a revoked certificate (revocationOutpoint spent) is accepted for payment because the client reused a ttl-cached verification; Bend has no freshness logic to prevent this and no composed verifier (R009) to consult the port.
- Recommended: Pure Bend freshness predicate (check_time, now, ttl, action_class) with boundary laws at 60s/ttl; host-contract tests for unreachable/multi-source revocation before payment.
- Beads: bsv-j64p, bsv-j64p.154

## BRC-0169-R011 — INDETERMINATE / HOST_CONTRACT
- BRC: 169 Universal Handle Addressing and Resolution for the Metanet
- Requirement: §4.3 release/reassignment/forwarding: host MUST spend the old revocationOutpoint before/atomically with issuing a new binding; a departing user MAY publish a forwarding record signed by the departing subject's BRC-42/43-derived key ('forward', anyone) over SHA-256 of LF-terminated from/toIdentityKey/toHandle/created (never by the host); host SHOULD include it with 410+revoked; client MUST verify against the previous binding's derived key and MUST ignore unverifiable records, MUST NOT auto-follow for value-moving actions (explicit confirmation required), and MUST NOT follow more than once per resolution (chains need repeated confirmed steps).
- Rationale: The forwarding signature scheme is deterministic and Bend-assessable (derived-key ECDSA over a fixed preimage, cf. Appendix A.8), but no Bend code implements record parsing, verification, 410 handling or confirmation flow. Host atomic-spend duties are likewise external. INDETERMINATE.
- Counterexample (hypothetical): Hypothetical: a host fabricates a forwarding record to its own key; if a client followed it without deriving the key from the previous subject, funds redirect to the host. Bend implements no follower, so neither compliance nor violation is observable.
- Recommended: Pure Bend forwarding-record verifier (preimage + BRC-42 'forward' derivation) with Appendix A.8 full-width fixture and forged-host negative; host-contract test for atomic revoke+reissue.
- Beads: bsv-j64p, bsv-j64p.154

## BRC-0169-R012 — INDETERMINATE / HOST_CONTRACT
- BRC: 169 Universal Handle Addressing and Resolution for the Metanet
- Requirement: §4.4 key-change detection: on each fresh resolution the client MUST compare the returned identityKey with the stored one for that handle; on difference it MUST NOT silently update the entry, MUST mark the contact changed and MUST warn before any value-moving action to that handle, distinguishing key change from first-time resolution. Skipping this makes an implementation non-conforming (Security Considerations).
- Rationale: Explicitly 'the single most important client-side control' (§Security), yet entirely absent from Bend/wallet surfaces: no address book, no comparison predicate, no warning gate. INDETERMINATE because the duty is client-side and no client was found to violate it in-tree.
- Counterexample (hypothetical): Hypothetical: handle released and reassigned to a stranger; a client silently overwriting its address-book key then pays the stranger under a familiar name — the spec's flagged worst recycling vector. No audited client implements the check.
- Recommended: Pure key-change decision (stored vs fresh -> first-time/unchanged/changed) with laws/fixtures; client host-contract test that value-moving UI blocks until acknowledged.
- Beads: bsv-j64p, bsv-j64p.154

## BRC-0169-R013 — INDETERMINATE / UNIMPLEMENTED
- BRC: 169 Universal Handle Addressing and Resolution for the Metanet
- Requirement: §4.5 certificate type identifiers: type = base64(SHA-256(ASCII derivation string)) with normative values handle=XgCFdUfxEcI+3xtDjsIuSAjMl5EwzCUjsQc45ds1lC8= ('metanet-handles handle certificate v1'), delegation=30kchAJIGfLxzCNloCJNLI3AtkgA8UbkxlXU2Cj4PpA=, primary=myjPvkwiyYPEpN5LrLLePQFYA7R6ES8TqTFGOAYg/V0=; implementations MUST use them and MUST NOT substitute local constants; a future field-semantics change MUST mint a new type via a changed derivation string.
- Rationale: The constants are derivable and this audit verified the derivation, but no Bend (or wallet) code contains or checks them — the ledger explicitly records them as belonging to a verification layer that never pins them. Deterministic and Bend-assessable, currently absent; INDETERMINATE because an external verifier could pin types outside the audited tree.
- Counterexample (hypothetical): Hypothetical: a verifier accepting any BRC-52 type with matching fields conflates handle, delegation and primary certificates; Bend's binding+generic-signature path as written would accept all three types interchangeably.
- Recommended: Add the three constants + derivation test (SHA-256/base64 vectors above) and require type equality inside the composed R009 verifier; negative fixture with swapped types.
- Beads: bsv-j64p, bsv-j64p.154

## BRC-0169-R014 — INDETERMINATE / HOST_CONTRACT
- BRC: 169 Universal Handle Addressing and Resolution for the Metanet
- Requirement: §4.6 certificate custody: a client that claims/receives a handle certificate MUST store it via BRC-100 acquireCertificate (listCertificates returns it, proveCertificate reveals fields); MUST NOT store a derived unsigned summary in place of the certificate; holder MUST relinquishCertificate on release/reassignment; wallet MUST NOT expose handle info via a vendor-specific method instead of the certificate surface nor restrict that surface by origin allowlist (dev restrictions SHOULD be user-visible/changeable).
- Rationale: The generic BRC-100 certificate custody machinery exists in both Bend wire types and the JS wallet runtime, satisfying the substrate §4.6 presupposes. Handle-specific claiming, summary-prohibition and relinquish-on-release behaviour have no implementation or test in audited trees, and the spec concedes known wallets fail this section — but that concession is about external wallets, so INDETERMINATE is the honest verdict.
- Counterexample (hypothetical): Hypothetical: a wallet storing only {handle, identityKey} (the failure §4.6.2 describes, and which line 797 reports in a surveyed production wallet) makes §5.8 path 1 dead and revocation undetectable; audited JS wallet stores full certificate cores for generic certs, but no handle-claim flow was found.
- Recommended: Wallet host-contract test: claim handle cert -> listCertificates(type=§4.5) returns it -> release -> relinquished; negative test that a summary-only record is never accepted as a certificate.
- Beads: bsv-j64p, bsv-j64p.154

## BRC-0169-R015 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 169 Universal Handle Addressing and Resolution for the Metanet
- Requirement: §5.1 trust anchor and manifest: ecosystem host MUST publish metanet.trust per BRC-68 at /manifest.json (its publicKey is the §4.1 certifier key) and MUST publish a metanet.handles object (version MUST be '1.0' for this document; resolve/messagebox SHOULD be absolute HTTPS URLs with well-known fallbacks only as specified; search/reverse/aliases/commands MAY); a domain with trust but no handles object MUST be treated as unresolvable with no well-known probing; clients MUST reject unsupported major versions and MUST ignore unknown fields without failing on implemented minors.
- Rationale: The trust-anchor half (§5.1 via BRC-68) is validated in Bend with retained lanes; the handles-object half — versioning, endpoint URLs, aliases, absence and unknown-field rules — is entirely host/JSON-adapter duty with no Bend validator. The spec's own example manifest also conflicts with BRC-68 name length, recorded as a spec inconsistency, not a Bend violation.
- Counterexample (hypothetical): Hypothetical: a client probing /.well-known/metanet-handles/resolve at a trust-only domain, or failing on an unknown minor field, violates §5.1 absence/versioning rules; Bend neither probes nor parses the handles object, so the behaviour is unimplemented rather than observed.
- Recommended: Bend handles-object decision (version major gate, HTTPS URL shapes, alias list grammar) fed by a JSON adapter; fixtures for absence, major 2.0, and unknown-field tolerance.
- Beads: bsv-j64p, bsv-j64p.154

## BRC-0169-R016 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 169 Universal Handle Addressing and Resolution for the Metanet
- Requirement: §5.2 resolution endpoint (200): GET resolve?handle=<normalized, tag-stripped> MUST return metanetHandles='1.0', normalized handle/domain echo, 66-char compressed identityKey hex, the BRC-52 certificate whose subject MUST equal identityKey, HTTPS messagebox URL, ttl seconds, revoked=false (forwarding MAY only with 410); responses SHOULD be served over BRC-104 and endpoints MUST also accept unauthenticated requests.
- Rationale: The scalar field-shape subset of §5.2 is implemented exactly and fixture/law pinned. Certificate carriage/equality, echo-vs-request binding, real point validity and transport duties are outside this validator and no composed client exists, so PARTIAL.
- Counterexample (hypothetical): Hypothetical: a 200 response echoing a different handle than requested, or carrying a certificate for another subject, passes brc169_resolution_decision alone (no request/certificate inputs); only the uncomposed R009 binding check would catch the latter.
- Recommended: Compose resolution+binding+signature+revocation into one accept decision (R009/R020) with echo-binding fixtures and Appendix A.4 vector.
- Beads: bsv-j64p, bsv-j64p.154

## BRC-0169-R017 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 169 Universal Handle Addressing and Resolution for the Metanet
- Requirement: §5.3 errors and §5.4 caching: endpoints MUST signal failure by HTTP status (400 malformed-handle, 404 handle-not-found, 410 handle-revoked, 429 rate-limited, 503 unavailable) with the specified error body, never 200-with-error/stale/partial; message MUST NOT be machine-relied-upon; unknown codes MUST be treated as unavailable; on 404/410 clients MUST treat as unresolvable and invalidate cache, on 429/503 MAY render cache but MUST NOT value-move on expired revocation; ttl is binding upward (MUST NOT cache longer; 0 = MUST NOT cache; hosts SHOULD set <=86400).
- Rationale: Status/code/version/effective-code acceptance is implemented and lane-pinned, including the unknown=>unavailable rule. All caching/invalidation/freshness behaviour (§5.4, §5.3 rule 3) is absent, and the unknown-code/status pairing reading is contestable, hence PARTIAL with an AMBIGUOUS edge noted in rationale rather than a violation.
- Counterexample (hypothetical): Hypothetical: an unknown error code delivered with 404 is accepted by brc169_error_decision (effective unavailable) although the §5.3 table pairs 404 only with handle-not-found; whether this is client-tolerant or endpoint-nonconforming is ambiguous in the BRC text.
- Recommended: Pure cache-decision helper (error class + ttl + revocation age -> render/value-move/refuse) with boundary laws; clarify unknown-code/status pairing with fixtures both ways.
- Beads: bsv-j64p, bsv-j64p.154

## BRC-0169-R018 — INDETERMINATE / HOST_CONTRACT
- BRC: 169 Universal Handle Addressing and Resolution for the Metanet
- Requirement: §5.5 alias advertisement: ecosystem MAY publish a BRC-48 PushDrop token (fields in order: 'ecosystem-alias','1',alias,domain,certifier 33 bytes, DER sig by certifier over SHA-256 of concatenated raw fields 1-5) to tm_ecosystemalias/ls_ecosystemalias; valid iff signature verifies, certifier equals current manifest key at the domain, and token unspent (spending withdraws); client MUST NOT accept an alias unless the domain also lists it in metanet.handles.aliases; conflicts MUST be surfaced, SHOULD prefer earliest confirmed (block, tx index, output index), MUST allow user pin to override, and ambiguous unpinned aliases MUST fall back to displaying/using the FQDN; clients SHOULD pin on first use.
- Rationale: Alias syntax is covered by R002; every operative §5.5 duty (signed PushDrop validity, bidirectional consent, conflict/pin/fallback) is overlay/host/client behaviour absent from Bend. The signature check itself is Bend-assessable (generic ECDSA exists) but the record type and rules are unimplemented, so INDETERMINATE.
- Counterexample (hypothetical): Hypothetical: an attacker advertises a popular alias for its domain first; without the bidirectional manifest check a client resolves victims' handles to the attacker's ecosystem. Bend implements no alias resolver to confirm or refute.
- Recommended: Bend alias-advertisement verifier (field order + sig + certifier==manifest) with Appendix A.5 vector; host-contract tests for bidirectional failure, conflict ordering and pin override.
- Beads: bsv-j64p, bsv-j64p.154

## BRC-0169-R019 — INDETERMINATE / HOST_CONTRACT
- BRC: 169 Universal Handle Addressing and Resolution for the Metanet
- Requirement: §5.6 search endpoint: OPTIONAL — a host offering search MUST advertise it in metanet.handles.search and clients MUST NOT probe otherwise; limit is a hint the host MUST cap at 100; search results are hints not attestations — clients MUST resolve+verify any selected result per §5.7 before verified display, address-book addition or value-moving action, MUST NOT present displayName/avatarURL as verified (SHOULD apply §2.3), hosts MAY require BRC-104/rate-limit/monetize (clients MUST handle 429/503 per §5.3); cross-ecosystem search is client-side merging with no federated protocol; clients MUST NOT broadcast keystrokes to foreign domains and SHOULD debounce/require explicit action and disclose queried domains.
- Rationale: Search is an optional host/client feature; the audited trees contain no implementation at all, so neither its MUST gates (verify-before-trust, no-probe, privacy) nor its MAYs can be assessed. INDETERMINATE, with the verify-before-trust core already assigned to R020.
- Counterexample (hypothetical): Hypothetical: a client badging a search-result displayName as verified, or streaming keystrokes to every known domain, violates §5.6 rules 2/5; no audited client implements search to test.
- Recommended: Host-contract tests only if/when a search client lands: no-probe when unadvertised, verify-selected-result gate, keystroke-privacy/debounce checks.
- Beads: bsv-j64p, bsv-j64p.154

## BRC-0169-R020 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 169 Universal Handle Addressing and Resolution for the Metanet
- Requirement: §5.7 client resolution algorithm: a conforming client MUST (1) normalize (lowercase, paymail conversion, strip+retain tag, same-ecosystem default) and reject §2.1 failures, (2) resolve ecosystem to a domain (dot rule, §5.5 aliases), (3) fetch /manifest.json for metanet.trust.publicKey + metanet.handles rejecting unsupported majors, (4) query the resolution endpoint handling §5.3 errors, (5) verify the certificate per §4.1 including §4.2 revocation at the pending action's freshness, (6) apply §4.4 key-change check, and only then (7) treat identityKey/messagebox as the handle's.
- Rationale: Every purely deterministic validator the algorithm needs (except key-change and revocation freshness) exists in Bend with retained fixture coverage, which is substantial partial progress. The MUST sequence itself — normalization, fetch, verify-in-order, only-then-trust — is unimplemented orchestration in a host adapter that does not exist in-tree, and library.bend exports none of it.
- Counterexample (hypothetical): Hypothetical: a caller that treats the endpoint identityKey as authoritative after only brc169_resolution_decision (steps 4 without 5-6) accepts revoked/reassigned bindings; Bend provides the pieces but no composed algorithm to prevent this ordering failure.
- Recommended: One composed resolve_accept decision in Bend (inputs: normalized token parts + manifest/resolution/cert fields + revocation verdict + stored key) returning accept only when all steps pass; differential host-contract tests per step failure.
- Beads: bsv-j64p, bsv-j64p.154

## BRC-0169-R021 — INDETERMINATE / HOST_CONTRACT
- BRC: 169 Universal Handle Addressing and Resolution for the Metanet
- Requirement: §5.8 connected user's own handle: given a proven identity key (challenge verified per BRC-103 or equivalent), a client MUST attempt in order (1) wallet listCertificates for the §4.5 handle type verified per §4.1 with subject==proven key, (2) identity-overlay discoverByIdentityKey verified per §4.1, (3) user-supplied handle forward-resolved per §5.7 accepted only on exact identityKey match; MUST NOT fall back while an earlier path yielded a verified binding (MAY continue for further bindings), MUST NOT accept a user handle without the path-3 comparison, MUST NOT present unverified handles as verified, MUST repeat §4.4 key-change every session, and SHOULD reuse cached manifest/revocation within §5.4/§4.2 bounds.
- Rationale: Substrate exists (generic wallet certificate listing, Bend binding/signature validators, but no type pin), yet the ordered three-path discovery algorithm with its exact-match and no-fallback MUSTs is implemented nowhere audited. INDETERMINATE.
- Counterexample (hypothetical): Hypothetical: an app displays a user-typed handle unchecked (path 3 without forward resolution) — impersonation the spec explicitly calls out. No audited app implements §5.8 at all, so the failure is unobservable in-tree.
- Recommended: Host-contract tests for each path and ordering violation (fallback after verified path-1, unchecked user handle, stale-session binding reuse) once an app lands §5.8.
- Beads: bsv-j64p, bsv-j64p.154

## BRC-0169-R022 — INDETERMINATE / HOST_CONTRACT
- BRC: 169 Universal Handle Addressing and Resolution for the Metanet
- Requirement: §5.9 primary designation: a self-issued BRC-52 certificate (type §4.5, subject==certifier==holder key, fields handle/domain with tag stripped) expresses display preference only — it MUST NOT contribute to any verified indication; clients MUST ignore designations naming bindings not verified via §5.8; where a valid designation names a verified binding clients MAY present it alone; where none exists clients MUST NOT silently select one (SHOULD present the set for user choice); apps MUST NOT write designations and wallets MUST NOT derive them from app behaviour.
- Rationale: The certificate mechanics are generic-BRC-52 (available), but the designation type, membership intersection and no-silent-selection behaviour — the entire normative content — are unimplemented. INDETERMINATE.
- Counterexample (hypothetical): Hypothetical: a holder self-signs a designation for a handle they do not hold and a client honours it, displaying that handle as theirs; §5.9 rule 2 exists precisely to forbid this. No audited client implements designation selection.
- Recommended: Pure selection decision (verified set + designations -> present-alone/present-set/refuse) with Appendix A.9 fixture and forged-preference negative.
- Beads: bsv-j64p, bsv-j64p.154

## BRC-0169-R023 — INDETERMINATE / HOST_CONTRACT
- BRC: 169 Universal Handle Addressing and Resolution for the Metanet
- Requirement: §5.10 reverse resolution and discoverability: OPTIONAL endpoint MUST be advertised in metanet.handles.reverse (no probing otherwise); every result MUST carry its certificate and clients MUST verify each per §4.1 before relying; hosts MUST return only self-issued bindings, MAY authenticate/rate-limit/monetize (clients MUST handle 429/503), MUST NOT use reverse for the connected user's own handle when §5.8 paths 1-2 can answer, identityKey MUST be normalized 66-char (hosts MUST error malformed keys in §5.3 shape); hosts MUST treat bindings as discoverable unless the holder's signed directive (BRC-42/43 'discover' key over LF-joined handle/domain/discoverable/created) says otherwise, MUST honour the most recent valid directive and MUST omit discoverable:false bindings without indicating withholding; wallets SHOULD expose the setting and sign directives — hosts MUST NOT set discoverability for holders or condition registration on it.
- Rationale: Reverse resolution is optional and entirely unimplemented in audited trees — endpoint, directive signing/verification, silent-omission and client preference rules alike. The deterministic directive-signature slice is Bend-assessable but absent. INDETERMINATE.
- Counterexample (hypothetical): Hypothetical: a host answers 'no such key' differently for hidden vs absent bindings, leaking discoverability:false status; or a client uses reverse for the connected user despite wallet custody, disclosing the query. No audited implementation exists to test.
- Recommended: Bend directive verifier (preimage + 'discover' derivation, most-recent-valid) with fixtures; host-contract tests for silent omission and malformed-key errors.
- Beads: bsv-j64p, bsv-j64p.154

## BRC-0169-R024 — INDETERMINATE / HOST_CONTRACT
- BRC: 169 Universal Handle Addressing and Resolution for the Metanet
- Requirement: §6 payments: a payment to a handle MUST resolve per §5.7, construct a BRC-29 payment deriving the recipient locking key per BRC-42/43 with fresh derivationPrefix/Suffix, serialize Atomic BEEF (BRC-95), deliver inside a §7 envelope to the resolved messagebox for recipient internalizeAction, and the sender MUST NOT broadcast; amounts MUST support integer satoshis and fiat conversion at send time via a configurable oracle (MUST NOT depend on one provider; rate >600s old MUST NOT be used, SHOULD prefer <60s, refresh-or-error; signed rates SHOULD have signature+oracle key recorded); the envelope metadata MUST record fiat-as-typed/currency/rate/rate-time/oracle-id/satoshis (unsigned rates MUST be labelled sender assertion, never presented as third-party-verifiable evidence) and clients MUST display satoshis alongside fiat before confirmation.
- Rationale: All §6 duties are composition/host duties (resolution, derivation freshness, envelope transport, oracle freshness/audit) over primitives Bend does implement generically. No handle-payment path, oracle interface or audit metadata exists in audited trees, so the composed requirement is indeterminate — not a primitive failure.
- Counterexample (hypothetical): Hypothetical: a client broadcasts the payment before envelope acceptance (breaking the §8.3 delivery invariant) or converts fiat from a stale unsigned rate presented as verified; no audited §6 flow exists to confirm or refute either.
- Recommended: End-to-end host-contract fixture: verified resolve -> BRC-29 derivation (Appendix A.6 vector) -> envelope -> internalize, with broadcast-prohibition and oracle-staleness (>600s) negatives.
- Beads: bsv-j64p, bsv-j64p.154

## BRC-0169-R025 — INDETERMINATE / HOST_CONTRACT
- BRC: 169 Universal Handle Addressing and Resolution for the Metanet
- Requirement: §7 messaging/messagebox and envelope: messageboxes implement BRC-33 store-and-forward (submit/list/collect/ack) enforcing §8; envelope content MUST be encrypted to the recipient (operator MUST NOT read it; decrypted content is a MIME entity, headerless = text/plain); contentHash when present MUST be lowercase hex SHA-256 of the exact plaintext (inside the signature; recipient MUST reject mismatch); signature MUST be DER ECDSA by the BRC-42/43 key from sender.identityKey ([2,'metanet handles envelope'],'send',anyone) over SHA-256 of RFC 8785 canonicalization without content/signature (messagebox MUST reject invalid); sender handle/domain are claims the recipient MUST resolve+verify before verified display; recipient.tag is verbatim; payment is null when absent; DAG-CBOR carriage MAY (§7.3 types) with signature over the DAG-CBOR map sans content/signature and relays MUST NOT transcode.
- Rationale: §7 is a host protocol (messagebox service + envelope crypto) with deterministic Bend-assessable slices (canonicalization preimage, contentHash equality, derived-key verification) that are entirely absent. Generic primitives elsewhere do not discharge the envelope MUSTs. INDETERMINATE.
- Counterexample (hypothetical): Hypothetical: a messagebox accepts an envelope with a forged signature or a contentHash/plaintext mismatch, causing the recipient to trust unattributed content; Bend has no envelope verifier to confirm or refute this.
- Recommended: Bend envelope verifier (JCS + DAG-CBOR preimages, contentHash) with Appendix A.7 vectors (JSON and binary signatures) as full-width fixtures; messagebox host-contract tests for MUST-reject points.
- Beads: bsv-j64p, bsv-j64p.154

## BRC-0169-R026 — INDETERMINATE / PARTIAL
- BRC: 169 Universal Handle Addressing and Resolution for the Metanet
- Requirement: §8-8.2 reachability policy and tolls: scope (everyone/contacts/ecosystem/toll) is the recipient's property enforced at the recipient's messagebox (never the ecosystem host's), MAY be per-tag with bare-handle fallback; messagebox MUST reject out-of-scope envelopes naming the policy but not evaluation internals, and for contacts/ecosystem MUST verify the sender (rejecting rather than admitting when it cannot); a toll is due per envelope to the recipient, non-refundable, persistent until lifted, MAY be general/per-sender/per-tag, with general and per-sender tolls independent — clients MUST treat them independently and MUST state the other's status when lifting one; the messagebox, not the sender client, is the enforcement point.
- Rationale: Bend contains only BRC-218 scope/toll token parsing; §8 enforcement is messagebox/host behaviour (including privacy-sensitive contact verification) that does not exist in audited trees. Syntax recognition is real but does not assess any MUST enforcement clause, hence INDETERMINATE with PARTIAL implementation status.
- Counterexample (hypothetical): Hypothetical: lifting a general toll silently leaves a per-sender toll charging the user, or a messagebox admits a sender it cannot verify under contacts scope; both are the exact failure modes §8.2/§8.1.3 warn against, with no audited enforcement to test.
- Recommended: Messagebox host-contract suite: each scope admits/rejects correctly, unverifiable contacts/ecosystem rejects, per-tag fallback, independent toll lift reporting.
- Beads: bsv-j64p, bsv-j64p.154

## BRC-0169-R027 — INDETERMINATE / HOST_CONTRACT
- BRC: 169 Universal Handle Addressing and Resolution for the Metanet
- Requirement: §8.3 toll quotes and delivery invariant: quotes MUST have validUntil >=60s ahead, messagebox MUST honour a matching quoteId with envelope created before validUntil even if the toll was raised, quotes MUST be single-use, toll changes apply only to later quotes (SHOULD warn on difference), envelopes MAY omit quoteId (messagebox MUST NOT require quotation); delivery invariant — messagebox MUST evaluate scope/toll before offering payment for internalization, internalized payment MUST mean delivered envelope (recipient MUST NOT retain rejected-envelope payment; post-delivery discard is permitted, silent capture is a violation), rejections MUST carry required amount + fresh quote, and senders SHOULD reclaim undelivered inputs and MUST NOT treat undelivered outputs as spent.
- Rationale: The invariant is a distributed host/wallet ordering property; audited trees contain no messagebox, quote state or internalization-ordering code. Bend-assessable slices (validUntil>=60s, single-use, created<validUntil) are unimplemented predicates, so INDETERMINATE rather than PARTIAL.
- Counterexample (hypothetical): Hypothetical: a messagebox internalizes a toll payment then rejects the envelope (or reuses one quote for two envelopes, or raises the toll mid-quote) — toll griefing §8.3 exists to prevent. No audited messagebox implements quotes to test.
- Recommended: State-machine model/fixture for quote lifecycle + delivery invariant (honour-window, single-use, evaluate-before-internalize, reclaim); messagebox host-contract adversarial tests.
- Beads: bsv-j64p, bsv-j64p.154

## BRC-0169-R028 — INDETERMINATE / PARTIAL
- BRC: 169 Universal Handle Addressing and Resolution for the Metanet
- Requirement: §9-9.3 delegation certificate, scope and spend caps: delegation is a BRC-52 certificate (type §4.5; subject=delegate, certifier=principal, fields delegator='@handle@domain', scope, perActionCap, optional totalCap/expiry/expiryHeight/delegable/maxDepth, revocationOutpoint); scope ABNF ('*' or comma tokens verb[:qualifier]); '*' MUST be presented as unrestricted (SHOULD confirm issuance) and unknown scope tokens MUST fail closed; counterparties MUST verify perActionCap against the action, totalCap is NOT counterparty-verifiable (enforceable only via principal-funded arrangements, otherwise advisory with exposure = perActionCap x actions), clients MUST NOT describe totalCap as hard/guaranteed unless principal-funded and MUST state which situation applies at approval, and absent perActionCap defaults to totalCap.
- Rationale: Scope-token syntax neighbours exist in BRC-218 parsing and generic BRC-52 issue/verify exists, but the §9 record, caps semantics and mandatory totalCap disclosure are unimplemented everywhere audited. INDETERMINATE with PARTIAL substrate status.
- Counterexample (hypothetical): Hypothetical: a user grants totalCap believing it bounds total spend while the delegate spends independently-controlled funds repeatedly at perActionCap — unbounded exposure §9.3.3/§Security warn is the most likely delegation fund-loss mode. No audited delegation UI/verifier exists to test the disclosure.
- Recommended: Bend delegation-certificate verifier (type/fields/scope-ABNF/fail-closed/cap-defaults) with fixtures; approval-UI host-contract test for the §9.3.3 disclosure in both funding situations.
- Beads: bsv-j64p, bsv-j64p.154

## BRC-0169-R029 — INDETERMINATE / UNKNOWN
- BRC: 169 Universal Handle Addressing and Resolution for the Metanet
- Requirement: §9.4-9.8 chaining, acting, expiry, thread agency and revocation: delegate MUST NOT issue further delegations unless delegable=true and chain length MUST NOT exceed maxDepth (principal's cert = depth 1); verifiers MUST validate every certificate and apply the most restrictive scope/perActionCap/expiry in the chain, and revoking any link invalidates all beneath it; acting counterparties MUST verify each signature, root certifier == delegator's resolved identity key, no expiry, all revocationOutpoints unspent, and action within effective scope+cap; clients MUST display delegated actions as delegated (never principal-direct); expiry MUST reject when past (skew <=300s), expiryHeight SHOULD also be set (earlier of the two lapses), verifiers MUST NOT extend expiry from counterparty timestamps; thread:<id> scopes confine agency to one conversation; spending the revocationOutpoint revokes (subject to §4.2 lag).
- Rationale: No delegation-chain verification, restrictive-combination, expiry or display logic exists in any audited surface — unlike R009 there is not even a partial record validator. The duties are deterministic in part (chain fold, clock compare) but wholly unimplemented, so INDETERMINATE.
- Counterexample (hypothetical): Hypothetical: a chain whose middle link narrows scope is bypassed by verifying only the leaf, or an expired cert is accepted via a counterparty-supplied timestamp; §9.4-9.6 forbid both. No audited chain verifier exists to test.
- Recommended: Bend chain-fold verifier (most-restrictive scope/cap/expiry, depth, delegable) + clock predicate (skew<=300s, height-earlier) with boundary fixtures per rule; BRC-103 presentation host-contract test.
- Beads: bsv-j64p, bsv-j64p.154

## BRC-0169-R030 — INDETERMINATE / HOST_CONTRACT
- BRC: 169 Universal Handle Addressing and Resolution for the Metanet
- Requirement: §10 address book and web-of-trust: clients SHOULD maintain certificate-verified contacts (people+organisations); entries MUST record identityKey, handle+domain, certificate and last-verification time (subject to §4.4); users MAY publish peer attestations (lightweight BRC-52, user as certifier) which clients SHOULD surface and MAY weight, but MUST NOT present as equivalent to host attestation; reputation signals MUST identify their signer (resolvable to a handle) and counts of different claim kinds MUST NOT be summed; attestation (binding) and reputation (regard) MUST be labelled/grouped separately and reputation MUST NOT contribute to verified indications (negative/renounce statements likewise, with claim shown even when unattributed-by-default and attributed/unattributed visually distinguishable); ecosystems SHOULD make attestations discoverable via the resolution endpoint (attestation outpoints + certifiers).
- Rationale: §10 is a client/host data-model and presentation requirement with no implementation in audited trees — not even an entry validator. Its SHOULD/MUST mix and dependence on R012/R020 make Bend-only assessment impossible beyond noting the absent record shape. INDETERMINATE.
- Counterexample (hypothetical): Hypothetical: 'eight people vouch' summed with binding attestations and badged as verified, or an anonymous negative count suppressing a verified identity; §10 rules 5-7 forbid both. No audited address book implements any of it.
- Recommended: Bend address-book entry + peer-attestation record validators (required fields, subject binding) with fixtures; client host-contract tests for separation/labelling/discoverability.
- Beads: bsv-j64p, bsv-j64p.154

## BRC-0169-R031 — JUSTIFIED_DEFERRAL / NOT_APPLICABLE
- BRC: 169 Universal Handle Addressing and Resolution for the Metanet
- Requirement: Security Considerations trust model (informative synthesis): ecosystem host is fully trusted within its namespace (revocation+§4.4 only detect reassignment); handle recycling, trusted-index revocation, contacts-scope address-book disclosure to the messagebox, social-graph metadata exposure, resolution/search intent disclosure, alias squatting, reverse-resolution deanonymisation, summary-kept wallets, origin allowlists, toll griefing (closed by §8.3), sender-controlled tags, ASCII confusables, per-action-only delegation bounds, verifier-clock expiry dependence, unauthenticated-resolution DoS (clients MUST respect 429/Retry-After), and unsigned-rate evidential limits are documented residual risks rather than new wire rules.
- Rationale: NON_FORMAL deferral is justified only for this synthesis record itself: Security Considerations is prose threat modelling whose every machine-assessable MUST was extracted above (R004,R006,R008,R010,R012,R014,R017-R019,R023-R030) after a full-document sweep for deterministic clauses. The residual trust assumptions (host omnipotence in-namespace, index honesty, metadata exposure) are explicitly unprovable in Bend and are carried as host responsibilities/assumptions there, so no deterministic clause is hidden by this deferral.
- Counterexample (not_applicable): Not applicable as a deferral record: concrete attacks (host impersonation, stale-index acceptance, toll griefing) are recorded as hypotheticals under R004/R010/R027; this synthesis row asserts no separate machine-checkable claim.
- Recommended: No proof recommended; revisit if a host/messagebox implementation lands and its threat model can be tested (adversarial-host host-contract tests).
- Beads: bsv-j64p, bsv-j64p.154

## BRC-0169-R032 — INDETERMINATE / UNKNOWN
- BRC: 169 Universal Handle Addressing and Resolution for the Metanet
- Requirement: Appendix A worked example: published keys are compromised-by-construction conformance material and MUST NOT be used for anything else; the vectors (A.3 handle-certificate signature/preimage/derived key, A.5 alias signature, A.6 BRC-29 derivation locking key/address, A.7 envelope JSON + DAG-CBOR signatures and contentHash, A.8 forwarding signature against the OLD subject-derived key, A.9 primary designation with subject==certifier) are real and reproducible (RFC 6979 DER low-S; media/0169/vectors.mjs), and reproducing them is the stated cryptographic-core conformance test.
- Rationale: Spec-internal derivations checked this audit (types, contentHash) match, supporting the vectors' determinism. Bend has generic primitives but no Appendix A fixture, so the stated 'reproduces A.3/A.5/A.6/A.7/A.8 signatures' conformance test is unrun against Bend; full ECDSA/BRC-42 reproduction was out of this audit's bounded scope. INDETERMINATE (not VIOLATED: no failing run observed).
- Counterexample (hypothetical): Hypothetical: a Bend verifier that accepts the synthetic idisc-cert fixture but mishandles A.3's lexicographic field order, anyone-counterparty derivation, or A.8 old-key forwarding derivation would pass in-tree tests while failing the BRC's own conformance vectors.
- Recommended: Compile Appendix A.3/A.5/A.6/A.7/A.8/A.9 as full-width conformance fixtures (positive + mutated negatives) through the generic Bend verifiers; run media/0169/vectors.mjs as the independent oracle.
- Beads: bsv-j64p, bsv-j64p.154

## BRC-0176-R003 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 176 BSV-21 — Validity Proofs
- Requirement: A declared BRC-207 attested-admission profile MAY stop a separate token-validity walk at accepted authority attestations, but that evidence is not a BRC-176 packet and MUST NOT be reported as one; completeness requirements are unchanged and neither attestation nor lineage replaces ordinary Bitcoin/SPV evidence.
- Rationale: Bend never conflates attestation/basket evidence with a packet proof and structurally cannot stop the walk early, satisfying the MUST NOT. Partial because the MAY half (a real BRC-207 attested-admission mode) is unimplemented, leaving the boundary documented but the feature absent.
- Counterexample (hypothetical): Hypothetical distinguishing case: host presents an accepted authority attestation with no lineage bag and calls it a BRC-176 proof - no Bend entrypoint can produce such a report (verify requires packet+graph+walk; evaluate_indexer_claim always fails), so the mislabelling would have to be entirely host-fabricated.
- Recommended: I; f;  ; B; R; C; -; 2; 0; 7;  ; a; t; t; e; s; t; a; t; i; o; n;  ; l; a; n; d; s; ,;  ; k; e; e; p;  ; i; t;  ; a;  ; d; i; s; t; i; n; c; t;  ; r; e; s; u; l; t;  ; t; y; p; e;  ; t; h; a; t;  ; c; a; n; n; o; t;  ; b; e;  ; r; e; n; d; e; r; e; d;  ; a; s;  ; P; r; o; o; f; R; e; p; o; r; t; .
- Beads: bsv-j64p, bsv-j64p.161

## BRC-0176-R004 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 176 BSV-21 — Validity Proofs
- Requirement: Packet = BEEF plus scope; Subject BEEF (0x5709beef+txid) embeds outputs of that one transaction, Outpoint BEEF (0x16a7beef+txid+vout) embeds that one outpoint, bare BEEF takes caller-named subjects; the verify result is always bound to its scope and a caller MUST prove exactly the outpoints it intends to accept - a proof for one scope says nothing about any other outpoint.
- Rationale: Scope is genuinely bound in the Bend result type (ProofReport.subjects is exactly what was proven, and Subject txid-mismatch is rejected), so no proof can overclaim within the library API. Partial because (a) Outpoint caller subjects are silently discarded rather than mismatch-rejected, (b) Subject subsetting is a sound-but-nonliteral deviation, and (c) the CLI projects the multi-subject report down to outcome+first-subject detail, weakening binding at that surface.
- Counterexample (hypothetical): Hypothetical distinguishing case: Outpoint BEEF for outpoint A submitted with CLI subject_txid/vout naming B - inspected Bend ignores the caller's B, proves A, and CLI returns valid with A's token detail; a caller checking only outcome would accept the wrong scope. Conversely Subject BEEF with caller subset {one of three token outputs} proves only that one (sound, since O sums all same-id siblings) - the subset behaviour is safe but not literal-text scope.
- Recommended: R; e; j; e; c; t;  ; O; u; t; p; o; i; n; t; -; e; n; v; e; l; o; p; e; /; c; a; l; l; e; r; -; s; u; b; j; e; c; t;  ; m; i; s; m; a; t; c; h;  ; i; n;  ; r; e; s; o; l; v; e; _; e; n; v; e; l; o; p; e; _; s; u; b; j; e; c; t; s;  ; (; s; y; m; m; e; t; r; i; c;  ; w; i; t; h;  ; S; u; b; j; e; c; t;  ; t; x; i; d;  ; c; h; e; c; k; ); ;;  ; m; a; k; e;  ; C; L; I;  ; r; e; t; u; r; n;  ; a; l; l;  ; p; r; o; v; e; n;  ; s; u; b; j; e; c; t; s;  ; o; r;  ; e; n; f; o; r; c; e;  ; s; u; p; p; l; i; e; d; -; s; u; b; j; e; c; t;  ; e; q; u; a; l; i; t; y; .
- Beads: bsv-j64p, bsv-j64p.161

## BRC-0176-R011 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 176 BSV-21 — Validity Proofs
- Requirement: Before any token rule, the BEEF itself MUST be valid under BRC-62/233/158: every txid matches its raw body, every merkle path verifies against its trusted header (unmined txs against the caller's trust anchor), unmined descendants chain to proven ancestors, and token admission is evaluated only over that verified set - a self-consistent synthetic DAG is not a proof; structural failure means unproven.
- Rationale: Ordering (graph/SPV strictly before token rules, txid/BUMP binding, fail-closed structural errors) is exactly implemented and fixture-pinned. The trusted-anchor MUST is weakened by an explicit caller boolean that the CLI accepts and then erases in its valid mapping; proof-grade acceptance therefore depends on caller discipline rather than being enforced. This matches the prior spot-check caveat and BRC-0162-R033's partial disposition; escalating to VIOLATED would require treating the disclosed opt-in as a claim of proof, which the Bend API does not make. Coordinator QC: counterexample upgraded to static_contradiction after source verification (cli/verify.mjs:595-597, cli/verify_core.bend:813-822); verdict grading retained for disclosed-opt-in reasons above.
- Counterexample (static_contradiction): Static contradiction at CLI surface (coordinator-QC verified): synthetic DAG + policy.require_spv=false (verify.mjs:595-597) -> check_spv_policy(False,..)=Done -> prove -> bsv21_report_outcome (verify_core.bend:813-822) maps Done(ProofReport) to outcome=valid discarding graph_status fields. Default require_spv=true fails closed (untrusted-anchor). Verdict stays PARTIALLY_SATISFIED: Bend ProofReport discloses untrusted status and opt-in is explicit caller policy; CLI erasure is the defect. Escalation to VIOLATED considered and rejected on consistency with BRC-67 generic-lane grading.
- Recommended: M; a; k; e;  ; C; L; I;  ; e; m; i; t;  ; a;  ; d; i; s; t; i; n; c; t;  ; s; t; r; u; c; t; u; r; a; l; /; u; n; t; r; u; s; t; e; d;  ; o; u; t; c; o; m; e;  ; (; n; e; v; e; r;  ; '; v; a; l; i; d; '; );  ; u; n; l; e; s; s;  ; s; t; a; t; u; s; =; G; r; a; p; h; V; e; r; i; f; i; e; d; ;;  ; c; o; n; s; i; d; e; r;  ; r; e; m; o; v; i; n; g;  ; o; r;  ; r; e; n; a; m; i; n; g;  ; t; h; e;  ; f; a; l; s; e;  ; m; o; d; e;  ; a; t;  ; p; u; b; l; i; c;  ; e; n; t; r; y; p; o; i; n; t; s; ;;  ; a; d; d;  ; f; i; x; t; u; r; e; :;  ; s; t; r; u; c; t; u; r; a; l;  ; p; a; c; k; e; t;  ; +;  ; r; e; q; u; i; r; e; =; f; a; l; s; e;  ; m; u; s; t;  ; n; o; t;  ; y; i; e; l; d;  ; C; L; I;  ; v; a; l; i; d; .
- Beads: bsv-j64p, bsv-j64p.161

## BRC-0176-R013 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 176 BSV-21 — Validity Proofs
- Requirement: prove(outpoint) means the output is a valid token of the id/amt on its script: conservation (or mint from proven authority) at this hop with every value/auth input itself proven, walking backward to a deploy - a deploy merely present in the bag is not enough. Deploy is genesis.
- Rationale: Backward-to-deploy prove semantics, proven-parents-only accumulation and 'deploy in bag is not enough' (parent must be the spent deploy output itself) are exactly implemented for JSON and for output-0 binary deploys. The requirement fails in full only through the already-adjudicated BRC-162 binary-deploy-position defect in the shared decoder/shortcut, hence partial here with explicit cross-reference.
- Counterexample (static_contradiction): Static contradiction (binary half, cross-ref BRC-0162-R004): Outpoint packet for txid_5 whose output 5 carries a binary empty-id amount>0 prefix decodes DeployMint{txid_5} and prove_single.is_dep returns proven with no vout check, so 176 'proof' succeeds for a lineage BRC-162 declares invalid; the JSON half of the same shortcut is correct (161 allows any deploy vout).
- Recommended: F; i; x;  ; i; n;  ; t; h; e;  ; 1; 6; 2;  ; b; e; a; d; :;  ; g; a; t; e;  ; D; e; p; l; o; y; M; i; n; t; /; D; e; p; l; o; y; A; u; t; h;  ; g; e; n; e; s; i; s;  ; o; n;  ; v; o; u; t; =; =; 0;  ; f; o; r;  ; B; i; n; a; r; y; O; n; e; C; o; l; o; r;  ; o; n; l; y;  ; (; n; o; t;  ; J; s; o; n; B; s; v; 2; 1; ); ;;  ; a; d; d;  ; 1; 7; 6; -; l; e; v; e; l;  ; f; i; x; t; u; r; e;  ; t; x; i; d; _; 5;  ; b; i; n; a; r; y;  ; d; e; p; l; o; y;  ; r; e; j; e; c; t; e; d; .
- Beads: bsv-j64p, bsv-j64p.161

## BRC-0207-R001 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: A wallet without the color module MUST reject its reserved identifiers; module support does not reduce the mandatory core wallet interface or authorize an operation by itself.
- Rationale: Reserved identifiers fail closed on traced surfaces, but absence-of-module behavior in the generic Bend BRC-100 engine (no color dispatch at all) and in the native wallet is by omission rather than an explicit module check; authorization correctly stays with the host approval byte/core engine.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: A; d; d;  ; e; x; p; l; i; c; i; t;  ; r; e; s; e; r; v; e; d; -; i; d; e; n; t; i; f; i; e; r;  ; r; e; j; e; c; t; i; o; n;  ; t; e; s; t; s;  ; (; c; o; l; o; r;  ; p; r; o; t; o; c; o; l; /; b; a; s; k; e; t; /; l; a; b; e; l; /; t; o; p; i; c; );  ; o; n;  ; g; e; n; e; r; i; c;  ; e; n; g; i; n; e; ,;  ; e; x; t; e; n; s; i; o; n;  ; a; n; d;  ; n; a; t; i; v; e;  ; s; u; r; f; a; c; e; s; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R002 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: Assets MUST be identified by canonical BRC-162 issuance outpoint (never symbol/decimals/label); amounts MUST be exact integers (value 1..2^64-1, zero=authority), JSON quantities decimal strings without leading zeroes, sums overflow-safe; BRC-161 and BRC-162 encodings of one ID are one asset with binary precedence; wallet MUST recognize/validate both encodings, new generated outputs MUST use BRC-162, baseline custody is BRC-162 prefix + module-derived P2PKH remainder.
- Rationale: The codec/validator layer implements identity, exact U64 amounts and both encodings, but the reachable wallet module (color207) statically rejects every non-fixed-deploy holding: a received Value output (the normal subsequent holding) fails fixed() before ownership is even checked. The protected-batch path (nosend_tokens177) does recognize Value coins, so overall coverage is partial, not absent.
- Counterexample (static_contradiction): Static: color207 owned() calls fixed() which pattern-matches only CoinParse{DeployFixed,None}; a CoinParse{Value} received transfer output always returns Unsupported in the op48 path, contrary to same-basket recognition/spending of subsequent outputs.
- Recommended: T; r; a; c; e;  ; a;  ; V; a; l; u; e; -; o; u; t; p; u; t;  ; s; p; e; n; d;  ; t; h; r; o; u; g; h;  ; a;  ; p; r; o; d; u; c; t; i; o; n;  ; B; R; C; -; 2; 0; 7;  ; d; i; s; p; a; t; c; h;  ; (; n; o; t;  ; o; n; l; y;  ; p; r; o; t; e; c; t; e; d;  ; b; a; t; c; h; e; s; ); ;;  ; a; d; d;  ; _; 7;  ; l; e; g; a; c; y; -; i; n; d; e; x;  ; a; n; d;  ; J; S; O; N; -; e; n; c; o; d; i; n; g;  ; i; n; v; e; n; t; o; r; y; /; s; p; e; n; d;  ; f; i; x; t; u; r; e; s;  ; a; t;  ; t; h; e;  ; w; a; l; l; e; t;  ; s; u; r; f; a; c; e; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R003 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: Before signature, selection/credit, available-balance computation or counting foreign consideration, the wallet MUST authenticate the original deploy, read its BRC-162 req map and the binary payload of every involved source/destination, with binary-prefix precedence; cached descriptors only when bound to verified outpoint+identical bytes; caller metadata/overlay base-admission/omitted payload cannot substitute; legacy JSON deploys have no required profiles but inherit authenticated deploy requirements.
- Rationale: No production path was found that authenticates a deploy and reads an arbitrary req map: color207 rejects any payload (fail-closed subset), wallet_assets recognizes only the BRC-209 descriptor, and onecolor deliberately treats payloads as opaque. Fail-closed rejection is safe but is not authenticate-and-read enforcement; absence was established by targeted search of pkgs/wallet + protocols symbols for req/profile handling, hence PARTIAL not a completeness claim.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: I; m; p; l; e; m; e; n; t; /; t; e; s; t;  ; d; e; p; l; o; y;  ; a; u; t; h; e; n; t; i; c; a; t; i; o; n;  ; +;  ; r; e; q;  ; e; x; t; r; a; c; t; i; o; n;  ; (; s; t; r; i; c; t;  ; D; A; G; -; C; B; O; R; );  ; b; o; u; n; d;  ; t; o;  ; o; u; t; p; o; i; n; t; +; b; y; t; e; s; ,;  ; i; n; c; l; .;  ; l; e; g; a; c; y;  ; J; S; O; N;  ; a; n; d;  ; o; p; a; q; u; e; -; p; a; y; l; o; a; d;  ; c; a; s; e; s; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R004 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: Absent/zero payload has no attributes; a nonzero non-strict-DAG-CBOR payload likewise has no defined attributes and the wallet MUST NOT recover partial req/ext; opaque deploy declares empty req but later opaque outputs inherit deploy requirements (ext treated absent); malformed req/ext or non-deploy req differing from deploy MUST fail the operation; advisory keys outside req/ext are ignorable; ext MUST be a map with valid profile identifiers.
- Rationale: Fail-closed payload rejection prevents partial recovery on the traced path, yet none of the opaque-inheritance, malformed-req-fails-operation, or advisory-key rules are implemented as deploy-relative semantics in reachable wallet code (sampled).
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: D; e; p; l; o; y; -; p; a; y; l; o; a; d;  ; p; a; r; s; e; r;  ; t; e; s; t; s; :;  ; i; n; v; a; l; i; d; /; n; o; n; c; a; n; o; n; i; c; a; l; /; d; u; p; l; i; c; a; t; e;  ; C; B; O; R; ,;  ; o; p; a; q; u; e;  ; d; e; p; l; o; y; +; l; a; t; e; r;  ; o; u; t; p; u; t; ,;  ; m; a; l; f; o; r; m; e; d;  ; e; x; t; ,;  ; d; i; f; f; e; r; i; n; g;  ; n; o; n; -; d; e; p; l; o; y;  ; r; e; q; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R005 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: The wallet MUST enforce every required profile's exact version/parameters through trusted code, validate antecedent state/transition invariants via the profile's history/checkpoint/attestation rules, and MUST fail before signing or credit mutation on unsupported versions, unavailable evidence, incompatible requirements or unestablishable facts; it MUST NOT partially apply, fall back to baseline, or use a generic grant to bypass; requirements persist across transfers/encodings and removal of ext state cannot remove them; unsupported assets may be shown unverified but MUST NOT be presented as validated holdings/balance/consideration.
- Rationale: The traced path fails closed on profiled payloads (color-required-profile fixture) which satisfies the no-bypass/no-fallback direction for the subset, but no profile's exact version/params/state rules are positively enforced for BRC-207 profiles in reachable wallet code; generic grant separation is by host approval byte only.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: P; r; o; f; i; l; e; -; e; n; f; o; r; c; e; m; e; n; t;  ; q; u; a; l; i; f; i; c; a; t; i; o; n; :;  ; p; r; o; f; i; l; e; d;  ; d; e; p; l; o; y;  ; m; u; s; t;  ; f; a; i; l;  ; b; e; f; o; r; e;  ; s; i; g; n; i; n; g; /; c; r; e; d; i; t;  ; o; n;  ; e; v; e; r; y;  ; s; u; r; f; a; c; e; ,;  ; a; n; d;  ; a;  ; s; u; p; p; o; r; t; e; d; -; p; r; o; f; i; l; e;  ; p; o; s; i; t; i; v; e;  ; p; a; t; h;  ; m; u; s; t;  ; b; e;  ; d; e; m; o; n; s; t; r; a; t; e; d;  ; b; e; f; o; r; e;  ; a; n; y;  ; =; 4;  ; c; l; a; i; m; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R006 — INDETERMINATE / UNKNOWN
- BRC: 207 1Color Wallet Module
- Requirement: A required profile MUST deterministically define rules for its exact version/params (operations, recognition, evidence/trust, protected roles, transitions, authorization facts, failure behavior) and distinguish validated facts from assertions; a profile may replace only baseline custody recognition or overlay evidence/submission, must identify the replaced procedure and establish the corresponding facts (freshness/conflicts/unavailability/settlement), all other BRC-207 rules continue; profiles MUST NOT waive BRC-161/162 identity/amount/supply/authority, consensus script validation, key isolation, signature commitment, user authorization, reservations, or processor coordination; conflicting replacements MUST fail.
- Rationale: This is a contract on (future) profile specifications plus wallet handling of replacements. No BRC-207 profile registry/replacement-dispatch was found in reachable wallet code (targeted search; wallet_assets ports report Unavailable), and the only concrete replacement in-tree is BRC-209 descriptor recognition (separately assessed under BRC-209). Cannot confirm agreement/fail logic for competing replacements.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: W; h; e; n;  ; a;  ; p; r; o; f; i; l; e;  ; i; m; p; l; e; m; e; n; t; a; t; i; o; n;  ; l; a; n; d; s; ,;  ; t; e; s; t; :;  ; u; n; d; e; c; l; a; r; e; d;  ; r; e; p; l; a; c; e; m; e; n; t;  ; f; l; a; g; s;  ; h; a; v; e;  ; n; o;  ; e; f; f; e; c; t; ;;  ; t; w; o;  ; r; e; p; l; a; c; e; m; e; n; t; s;  ; o; f;  ; s; a; m; e;  ; p; r; o; c; e; d; u; r; e;  ; w; i; t; h;  ; d; i; s; a; g; r; e; e; i; n; g;  ; f; a; c; t; s;  ; f; a; i; l; ;;  ; n; o; n; -; w; a; i; v; a; b; l; e;  ; r; u; l; e; s;  ; s; t; i; l; l;  ; e; n; f; o; r; c; e; d; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R007 — INDETERMINATE / UNIMPLEMENTED
- BRC: 207 1Color Wallet Module
- Requirement: Optional profileData (action plans, signature envelopes, receipt instructions only) is a JSON object keyed by required profile identifier, then by canonical asset ID (or ISSUE), with profile-schema-defined leaf data; extra profile/asset IDs, duplicate members or schema violations MUST fail; evidence MUST be bound to asset/outpoints/state/operation/tx context (caller data is not proof; wallet-fetched evidence same checks); it does not alter tx meaning or relax BRC-176 tokenProofs transport.
- Rationale: No profileData parsing/binding was found in pkgs/wallet reachable code (targeted grep for profileData/tokenProofs returned no wallet-engine hits; assessed as sampled absence). The BRC-209 receipt rows in wallet_assets are a narrower typed projection, not this carrier.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: I; m; p; l; e; m; e; n; t;  ; c; a; r; r; i; e; r;  ; v; a; l; i; d; a; t; i; o; n;  ; w; i; t; h;  ; d; u; p; l; i; c; a; t; e; /; e; x; t; r; a; -; m; e; m; b; e; r; ,;  ; a; s; s; e; t; -; s; c; o; p; e;  ; a; n; d;  ; c; o; n; t; e; x; t; -; b; i; n; d; i; n; g;  ; n; e; g; a; t; i; v; e; s;  ; o; n;  ; p; l; a; n; /; e; n; v; e; l; o; p; e; /; r; e; c; e; i; p; t;  ; s; u; r; f; a; c; e; s; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R008 — INDETERMINATE / UNKNOWN
- BRC: 207 1Color Wallet Module
- Requirement: The optional required profile https://brc.dev/207/attested version 1 applies only when an authenticated BRC-162 deploy selects it (undeclared/legacy assets keep baseline; ordinary BRC-207 support does not imply it; MUST NOT combine with BRC-209 in one req; tx may mix per-asset modes). Its params are exactly optional trustMode (any|same|all|identity, default any), identityKey (required exactly in identity mode), evidenceProfile (absent=default); unknown members/null fail; it defines no ext state (own ext entry MUST be absent).
- Rationale: Selection/params/ext-absence semantics for the attested profile are not implemented in a reachable BRC-207 path found by targeted search (offline_swaps implements BRC-175 attestation shapes for its own bead, not deploy req selection). INDETERMINATE rather than UNIMPLEMENTED because profile dispatch could exist in unsampled host code.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: T; e; s; t; s; :;  ; u; n; d; e; c; l; a; r; e; d;  ; a; s; s; e; t;  ; i; g; n; o; r; e; s;  ; a; t; t; e; s; t; a; t; i; o; n; ;;  ; a; t; t; e; s; t; e; d; +; 2; 0; 9;  ; s; a; m; e;  ; r; e; q;  ; f; a; i; l; s; ;;  ; p; a; r; a; m; s;  ; u; n; k; n; o; w; n; /; n; u; l; l; /; m; i; s; s; i; n; g; -; i; d; e; n; t; i; t; y; K; e; y;  ; f; a; i; l;  ; b; e; f; o; r; e;  ; s; i; g; n; i; n; g; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R009 — INDETERMINATE / UNKNOWN
- BRC: 207 1Color Wallet Module
- Requirement: For list modes the wallet MUST snapshot the user's BRC-189 Trusted Entities List, disclose the coupling and obtain consent (app lists/certificates do not modify it; weights/trustLevel inapplicable); coverage per anchor: any=each anchor ≥1 snapshot signer, same=one snapshot identity signs every anchor, all=every snapshot identity signs every anchor, identity=exact deploy identityKey signs every anchor regardless of list; empty snapshot fails all list modes; dedupe by identity+outpoint (no child-key inflation); mixed assets evaluated per-asset; snapshot version captured and rechecked before commit/release; trust loss restricts future use without undoing spends.
- Rationale: No any/same/all/identity coverage implementation traced in reachable wallet code (sampled search for attested-profile handling). The BRC-189 snapshot/consent/recapture lifecycle is entirely host-side and unlocated in-tree, so evidence is insufficient.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: U; n; i; t; /; p; r; o; p; e; r; t; y;  ; t; e; s; t; s;  ; f; o; r;  ; a; l; l;  ; f; o; u; r;  ; m; o; d; e; s;  ; i; n; c; l; .;  ; e; m; p; t; y;  ; s; n; a; p; s; h; o; t; ,;  ; d; u; p; l; i; c; a; t; e;  ; s; i; g; n; a; t; u; r; e; s; ,;  ; m; i; x; e; d; -; a; s; s; e; t;  ; g; r; a; p; h; s; ,;  ; c; o; n; c; u; r; r; e; n; t;  ; t; r; u; s; t;  ; c; h; a; n; g; e; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R010 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: Default message is exactly 1color-admit:v1:<tm_color_assetId>:<txid>:<csv outputs> with unique ascending uint32 outputs, no spaces/newline, each output existing+carrying the asset; attestation JSON is exactly {txid,outputs,signer,signature} lowercase strict-DER without sighash byte, both low-S and high-S MUST be accepted, duplicates add no coverage; signing protocol is exactly [2,'color admission attestation'], keyID '1', counterparty 'anyone' (invoice 2-color admission attestation-1), SHA-256 once via BRC-3 semantics, signer SHOULD use RFC6979; verifier MUST derive the anyone child (scalar 1) or use BRC-3 verify with counterparty:signer/forSelf:false and MUST NOT use own child, bare identity key, or caller-supplied child; unknown/duplicate/noncanonical/invalid-point/signature cases fail.
- Rationale: Message shape and ECDSA-over-SHA256 verification exist in offline_swaps and accept caller-supplied signer_pub without binding it to the anyone-derived child for protocol [2,'color admission attestation']/keyID '1' inside this function; that derivation binding (and low/high-S acceptance at the BRC-207 layer) was not traced in a reachable BRC-207 verifier, hence PARTIAL. RFC6979 is a SHOULD on signers, not assessed.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: B; i; n; d;  ; v; e; r; i; f; i; e; r;  ; t; o;  ; B; R; C; -; 4; 2; /; 4; 3;  ; a; n; y; o; n; e; -; c; h; i; l; d;  ; d; e; r; i; v; a; t; i; o; n;  ; f; r; o; m;  ; s; i; g; n; e; r;  ; i; d; e; n; t; i; t; y; +; i; n; v; o; i; c; e; ;;  ; r; u; n;  ; A; p; p; e; n; d; i; x;  ; C; .; 0;  ; v; e; c; t; o; r; s;  ; (; l; o; w; +; h; i; g; h;  ; S; ,;  ; r; e; o; r; d; e; r; e; d;  ; o; u; t; p; u; t; s; ,;  ; k; e; y; I; D;  ; 2; ,;  ; n; e; w; l; i; n; e; );  ; a; s;  ; e; x; e; c; u; t; e; d;  ; f; i; x; t; u; r; e; s; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R011 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: The attesting authority MUST validate BRC-161/162 quantity/lineage/authority admission facts before signing; asset ID commits to deploy+immutable req and TXID to outputs (verify both); statement checkpoints token validity only (not inclusion/current unspentness/future acceptance/recipient/companion state unless accepted); omitted output is not attested; no timestamp/expiry in default message — wallet MUST NOT present first-seen time as signed issuance time; age/network-domain/revocation need a declared replacement; Bitcoin evidence must match actual chain; invalid/contradictory evidence cannot be ignored to manufacture coverage; BRC-175 bundles may carry signatures, signer need not be contacted host, no endpoint imports trust/code.
- Rationale: Parts exist as BRC-175 primitives (bundle/SPV separation), but signer-side fact validation and the no-timestamp-presentation rule are host behaviors with no traced BRC-207 enforcement/display path. PARTIAL reflects primitive availability only.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: S; i; g; n; e; r;  ; q; u; a; l; i; f; i; c; a; t; i; o; n;  ; t; e; s; t; s;  ; +;  ; U; I; /; d; i; s; p; l; a; y;  ; c; h; e; c; k; s;  ; t; h; a; t;  ; u; n; t; i; m; e; d;  ; a; t; t; e; s; t; a; t; i; o; n; s;  ; c; a; r; r; y;  ; n; o;  ; s; i; g; n; e; d; -; a; g; e;  ; c; l; a; i; m; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R012 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: Default evidence per asset is exactly {declarationTx,transactions,attestations}+optional submissions/lifecycles under profileData[attested][assetId]: declarationTx must match asset+deploy at output 0, transactions topologically ordered distinct complete raw txs (no URLs/code/txid-only), attestations deduped by identity+outpoint; wallet MUST possess+persist submission data for tip/unattested ancestors; complete-graph validation per asset: reconstruct from source bytes, anchor only at qualifying attestation, otherwise recursively validate ALL same-asset inputs with full transition rules, every path MUST reach an anchor (mined parent alone insufficient), no branch omitted for quantity, memoize diamonds but reject two txs consuming one outpoint, enforce companion profiles, independently validate Bitcoin sources/SPV for all inputs, reject cycles/inconsistent duplicates/bounds; ISSUE leaf is exactly {transactions:[],attestations:[]} and cannot be credited/anchored until completed-deploy coverage; constraints count 16MiB UTF-8, bound before allocation, explicit errors, no partial balances.
- Rationale: Ideal guarantee = every same-asset path anchored + full transitions + independent Bitcoin validation. Current = strong BRC-176 lineage prover exists, but the attested carrier/frontier (declarationTx binding, submissions/lifecycles, anchor coverage modes, ISSUE leaf) has no traced wallet implementation. Why hard: whole-graph recursion with per-asset coverage aggregation and companion-profile boundaries. Strategy: reuse prover core behind an attested-profile adapter with Appendix C.1 executed fixtures.
- Counterexample (hypothetical): Hypothetical: supplied graph omits one authority branch whose quantity is not needed; no attested-frontier verifier traced that would reject it (bsv21 prover is BRC-176-scoped, not this carrier).
- Recommended: A; p; p; e; n; d; i; x;  ; C; .; 1;  ; f; i; x; t; u; r; e;  ; s; u; i; t; e;  ; (; C; 1; 9; -; C; 3; 9; );  ; e; x; e; c; u; t; e; d;  ; t; h; r; o; u; g; h;  ; a;  ; w; a; l; l; e; t;  ; s; u; r; f; a; c; e; ;;  ; d; i; f; f; e; r; e; n; t; i; a; l;  ; v; s;  ; b; s; v; 2; 1; _; v; a; l; i; d; a; t; e;  ; p; r; o; v; e; r;  ; o; n;  ; d; i; a; m; o; n; d; /; c; o; n; f; l; i; c; t;  ; g; r; a; p; h; s; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R013 — INDETERMINATE / UNKNOWN
- BRC: 207 1Color Wallet Module
- Requirement: After final script validation, authenticated control, graph validation and user-authorized offline policy the wallet MAY internalize/credit before broadcast/overlay admission and MAY spend descendants online/offline (createAction may chain staged parents); incomplete/non-final subjects stay pending; accepted unreserved outputs use spendable:true + color_state_available + color_offline tag until actual admission verified, count toward available balance as declared policy, wallet MUST distinguish deferred vs settled (scalar = local spending capacity, not settlement), reserved parent+child never both count, caller tags cannot create/erase color_offline; acceptance needs consent for dependency+settlement risk; internalization does not broadcast; settlement must reconcile ancestors topologically, remove color_offline only after actual admission, retain per-txid/asset pending state and idempotent retries; normal BRC-177/DSAP/signature/non-final rules still apply; graph/reservation/exposure state MUST be durable before signed handoff.
- Rationale: No color_offline tag, deferred/settled split, or attested offline-credit path was found in reachable wallet code (targeted search). BRC-177 protected lifecycles in the JS wallet are a different (sender-batch) mechanism and were not traced as an implementation of this profile's acceptance/settlement rules.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: A; t; t; e; s; t; e; d; -; a; c; c; e; p; t; a; n; c; e;  ; i; n; t; e; g; r; a; t; i; o; n;  ; t; e; s; t; s; :;  ; o; f; f; l; i; n; e;  ; c; r; e; d; i; t;  ; t; a; g; g; i; n; g; ,;  ; p; a; r; e; n; t; -; r; e; s; e; r; v; e; /; c; h; i; l; d;  ; e; x; c; l; u; s; i; o; n; ,;  ; s; e; t; t; l; e; m; e; n; t;  ; r; e; c; o; n; c; i; l; i; a; t; i; o; n;  ; a; n; d;  ; r; e; s; t; a; r; t;  ; d; u; r; a; b; i; l; i; t; y; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R014 — INDETERMINATE / UNKNOWN
- BRC: 207 1Color Wallet Module
- Requirement: If params.evidenceProfile is present, the same deploy req MUST also contain that exact different identifier+descriptor; that profile supplies evidence schema, signature/authority selection, anchoring/graph, freshness, admission, balance and settlement semantics in place of the default (naming each replaced procedure; unspecified keeps defaults); trustMode/identity params MUST be absent with evidenceProfile; use replacement's own carrier (default leaf absent); unsupported replacement/cycles/incompatible/ambiguous precedence fail closed; no code installation or weakening of common guarantees.
- Rationale: No evidenceProfile delegation handling traced in reachable wallet code (sampled). This is a forward-compatibility contract; assessed INDETERMINATE pending any implementation.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: D; e; l; e; g; a; t; i; o; n;  ; t; e; s; t; s; :;  ; m; i; s; s; i; n; g; /; c; y; c; l; i; c; /; u; n; s; u; p; p; o; r; t; e; d;  ; c; o; m; p; a; n; i; o; n;  ; f; a; i; l; s; ;;  ; t; r; u; s; t; M; o; d; e; +; e; v; i; d; e; n; c; e; P; r; o; f; i; l; e;  ; t; o; g; e; t; h; e; r;  ; f; a; i; l; s; ;;  ; d; e; f; a; u; l; t;  ; l; e; a; f;  ; a; b; s; e; n; t;  ; w; h; e; n;  ; r; e; p; l; a; c; e; m; e; n; t;  ; s; e; l; e; c; t; e; d; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R015 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: BRC-209 is the only exception: for IDs whose authenticated original declaration selects its single minimal resource mode it replaces baseline lineage/overlay/amount/supply/authority validation+accounting with declaration authentication and resource-scoped handling (resource plan op, restricted custody, larger receipt limit); all other profiles and common Bitcoin/script/satoshi/key/signature/reservation/processor rules remain; supporting BRC-207 does not require BRC-209 and unsupported required profile fails; ordinary profiles cannot claim this exception without the authenticated BRC-209 declaration.
- Rationale: The 209 exception boundary itself is implemented as a typed descriptor/receipt-budget layer in wallet_assets (see BRC-209 audit for its depth), but BRC-207 wallet operations for 209 assets (resource op, restricted custody in module dispatch) are outside the color207 path which rejects payloads outright. PARTIAL scoped to the exception-recognition layer.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: C; r; o; s; s; -; c; h; e; c; k;  ; B; R; C; -; 2; 0; 9;  ; a; u; d; i; t;  ; f; i; n; d; i; n; g; s; ;;  ; t; e; s; t;  ; t; h; a; t;  ; n; o; n; -; 2; 0; 9;  ; p; r; o; f; i; l; e; d;  ; a; s; s; e; t; s;  ; c; a; n; n; o; t;  ; e; n; t; e; r;  ; r; e; s; o; u; r; c; e;  ; h; a; n; d; l; i; n; g;  ; v; i; a;  ; c; o; l; o; r; 2; 0; 7;  ; o; r;  ; w; a; l; l; e; t; _; a; s; s; e; t; s; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R016 — INDETERMINATE / UNKNOWN
- BRC: 207 1Color Wallet Module
- Requirement: A supported profile may recognize a module-derived key in arbitrary locking scripts and identify resource+signing role; wallet MUST verify role against authenticated script bytes+actual execution context (pubkey/caller role name insufficient), describe competing/joint/conditional/time-limited control, and a signing role alone does not establish ownership/free spend/full amount. Every protected-role use MUST obtain authorization for validated resource effects (exercise/state/delegation/encumbrance/loss) even if quantities/satoshis unchanged, over exact asset/outpoint/input/output state/scripts/role/conditions. Continuing grants MAY exist but narrower grants MUST be checked against wallet-establishable facts; grant to change resource state does not silently authorize token debits/burns/authority/satoshi spend outside scope; generic keys keep ordinary semantics; profile support/disclosure is not consent.
- Rationale: No contract-resource profile recognition/authorization implementation traced in reachable wallet code (sampled). The wallet_assets ports explicitly report unavailable, supporting INDETERMINATE for any positive claim.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: P; e; r; -; p; r; o; f; i; l; e;  ; r; e; s; o; u; r; c; e;  ; t; e; s; t; s; :;  ; r; o; l; e;  ; v; e; r; i; f; i; e; d;  ; f; r; o; m;  ; s; c; r; i; p; t; +; c; o; n; t; e; x; t; ,;  ; j; o; i; n; t; -; c; o; n; t; r; o; l;  ; d; i; s; c; l; o; s; u; r; e; ,;  ; g; r; a; n; t; -; s; c; o; p; e;  ; n; e; g; a; t; i; v; e; s;  ; (; r; e; s; o; u; r; c; e;  ; g; r; a; n; t;  ; !; =;  ; d; e; b; i; t; /; b; u; r; n;  ; a; u; t; h; o; r; i; t; y; ); .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R017 — INDETERMINATE / UNKNOWN
- BRC: 207 1Color Wallet Module
- Requirement: Contract resources live in the per-asset value/authority basket with verified control/state recorded separately; admitted unreserved resources not eligible for automatic selection MUST use spendable:false + color_state_restricted (reserved/pending precedence), contribute no available balance, and MUST NOT be selected/merged/split/converted to change unless profile eligibility+authorization allow; explicit selection needs profile checks and stays non-foreign; full unconditional control+fungibility (if profile-established) may then use normal rules — mere key participation cannot. Wallet-generated successors MUST preserve required profile state or apply validated authorized transitions (position/covenant/signature constraints binding; missing unlock material may stay pending only when context+effects already validatable); no access to other modules' keys.
- Rationale: No color_state_restricted inventory/selection gating traced in reachable wallet code (targeted search for color_state returned no wallet hits). INDETERMINATE.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: I; n; v; e; n; t; o; r; y; /; s; e; l; e; c; t; i; o; n;  ; t; e; s; t; s;  ; f; o; r;  ; r; e; s; t; r; i; c; t; e; d;  ; r; e; s; o; u; r; c; e; s; :;  ; e; x; c; l; u; d; e; d;  ; f; r; o; m;  ; b; a; l; a; n; c; e; /; s; e; l; e; c; t; i; o; n; ,;  ; e; x; p; l; i; c; i; t; -; s; e; l; e; c; t;  ; p; a; t; h; ,;  ; s; u; c; c; e; s; s; o; r;  ; s; t; a; t; e;  ; p; r; e; s; e; r; v; a; t; i; o; n; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R018 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: Logical identifier 'p color <assetId|ISSUE> <prefix> <suffix>' with BRC-29-style remittance semantics: exact strings preserved (even base64-looking), nonempty strict UTF-8, no whitespace, SHOULD be fresh; origin/tx/amount/basket/grant MUST NOT silently alter keys. Wire: assetTag=<64 hex txid>v<index> or 'issue', prefix/suffix tags are lowercase hex of UTF-8 bytes of exact strings (not decoded base64), protocolID=[2,'p color '+assetTag+' '+prefixTag+' '+suffixTag], keyID='color', invoice='2-<name>-color'; complete name MUST satisfy BRC-43 280-char bound; invalid/oversized MUST fail before derivation; truncation/case-folding/aliases prohibited; logical form is not a second wire spelling.
- Rationale: ISSUE-vector encoding matches the spec example (color-A04/A07 fixtures), but tag() hardcodes v0 (no nonzero-index assetTag expressible) and nonce() imposes an extra ≤140-byte per-remittance cap not in BRC-207 (a valid long remittance within the 280 name bound would be rejected). 280 bound and whitespace/UTF-8 checks are present.
- Counterexample (hypothetical): Hypothetical static pattern: nonce() requires ≤140 bytes per remittance (color207.bend:63) while BRC-207 bounds only the concatenated 280-char protocol name; a 200-byte prefix + short suffix within bound is valid by spec but rejected here. Not executed this audit.
- Recommended: V; e; c; t; o; r;  ; t; e; s; t; s; :;  ; n; o; n; z; e; r; o; -; i; n; d; e; x;  ; a; s; s; e; t; T; a; g; ,;  ; >; 1; 4; 0; -; b; y; t; e;  ; p; r; e; f; i; x;  ; w; i; t; h; i; n;  ; 2; 8; 0;  ; b; o; u; n; d; ,;  ; b; a; s; e; 6; 4; -; l; o; o; k; i; n; g;  ; r; e; m; i; t; t; a; n; c; e;  ; p; r; e; s; e; r; v; e; d;  ; b; y; t; e; -; e; x; a; c; t; l; y; ,;  ; o; v; e; r; s; i; z; e;  ; f; a; i; l; s;  ; p; r; e; -; d; e; r; i; v; a; t; i; o; n; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R019 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: Derivation follows BRC-42 same sender/recipient relationship as BRC-29 template (sender derives recipient child pubkey with recipient identity; recipient derives child privkey with sender identity); getPublicKey.forSelf MUST select intended owner's child; self/anyone/compressed-pubkey counterparties keep BRC-100 meanings; receipt metadata represents anyone by compressed pubkey of private key 1; ordinary vs privileged root selection retain meanings (ordinary public derivation cannot reproduce privileged key). Deploy uses ISSUE (own txid doesn't exist yet) and that remains its spend key — finalizing ID MUST NOT rederive; subsequent outputs use known asset ID; wallet MUST store exact original tuple for every managed output incl. legacy inputs and authority outputs.
- Rationale: ISSUE preservation and resolved-id change derivation exist in the subset, matching A.04/A.14 fixtures. However getPublicKey has no resolved-asset form (always ISSUE invoice; Owner carries no asset id), privileged-root selection is host-supplied root choice outside Bend, and exact-tuple storage is a host field (Owner prefix/suffix), not wallet persistence in Bend. PARTIAL.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: T; e; s; t; s; :;  ; d; e; p; l; o; y;  ; s; p; e; n; d;  ; a; f; t; e; r;  ; f; i; n; a; l;  ; I; D;  ; u; s; e; s;  ; I; S; S; U; E;  ; t; u; p; l; e; ;;  ; l; a; t; e; r; -; o; u; t; p; u; t;  ; g; e; t; P; u; b; l; i; c; K; e; y; .; f; o; r; S; e; l; f;  ; d; e; r; i; v; e; s;  ; r; e; s; o; l; v; e; d; -; a; s; s; e; t;  ; c; h; i; l; d; ;;  ; p; r; i; v; i; l; e; g; e; d;  ; r; o; o; t;  ; c; a; n; n; o; t;  ; b; e;  ; d; e; r; i; v; e; d;  ; f; r; o; m;  ; o; r; d; i; n; a; r; y; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R020 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: One value basket 'p color <assetId>' and one authority basket 'p color <assetId>-AUTHORITY' per asset (wire: 'p color <assetTag>' / '... authority'), never a global balance basket; 'issue' is not a stored basket; after deploy txid fixed wallet MUST assign derived value/authority basket (zero amount), provisional records pending until final, authority counts MUST NOT be presented as fungible value. Wallet MUST dispatch color identifiers (BRC-98/99/111 namespaces; labels carry plan, don't change derivation) to trusted module code before generic permission defaults; app cannot install handler/bypass by renaming/deleting metadata/choosing originator/generic grant; relinquishing tracking does not release protected keys. getPublicKey/verifySignature keep public semantics; createSignature only via the tx request; encryption/decryption/HMAC/linkage in this protocol MUST be rejected and protected keys/linkages MUST NOT be exposed via auxiliary methods; BRC-29 satoshi keys separate.
- Rationale: Consumer op48 is a module-aware trusted path for the subset, and auxiliary crypto is simply not exposed there. But generic Bend wallet engine and both shipped wallets have no color dispatch before generic defaults (extension/statically rejects p-baskets; native has no color handling found), authority basket and label-plan dispatch are absent, and basket tag is v0-only. Overall PARTIAL; the extension rejection is a surface-level absence of dispatch, not scored VIOLATED because a separate trusted consumer path exists and honestly scopes itself.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: D; i; s; p; a; t; c; h;  ; t; e; s; t; s;  ; p; e; r;  ; s; u; r; f; a; c; e; :;  ; c; o; l; o; r;  ; b; a; s; k; e; t; /; p; r; o; t; o; c; o; l; /; l; a; b; e; l; /; t; o; p; i; c;  ; r; o; u; t; e; s;  ; t; o;  ; m; o; d; u; l; e;  ; b; e; f; o; r; e;  ; g; e; n; e; r; i; c;  ; g; r; a; n; t; s; ;;  ; a; u; x;  ; m; e; t; h; o; d; s;  ; i; n;  ; c; o; l; o; r;  ; n; a; m; e; s; p; a; c; e;  ; r; e; j; e; c; t; e; d; ;;  ; a; u; t; h; o; r; i; t; y;  ; b; a; s; k; e; t;  ; a; s; s; i; g; n; m; e; n; t;  ; o; n;  ; z; e; r; o; -; a; m; o; u; n; t;  ; d; e; p; l; o; y; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R021 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: Module MUST support read-only listOutputs views 'p color assets' (inventory across per-asset value+authority baskets and pending records), 'p color balance <assetTag>' (available units) and 'p color balance <assetTag> authority' (available authority count). Selectors are queries not storage baskets and MUST NOT be accepted as destinations/internalization/relinquishment targets; coins stay in per-asset baskets; assets view needs no shared basket or app-maintained asset list.
- Rationale: Only a single-holding inventory projection exists on the traced path; the three named selectors, selector-as-destination rejection, and cross-asset inventory aggregation are not implemented in reachable wallet code (generic BRC-112 balance exists for ordinary baskets, not these selectors). PARTIAL.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: S; e; l; e; c; t; o; r;  ; t; e; s; t; s; :;  ; a; s; s; e; t; s;  ; i; n; v; e; n; t; o; r; y;  ; a; c; r; o; s; s;  ; a; s; s; e; t; s;  ; i; n; c; l; .;  ; a; u; t; h; o; r; i; t; y; -; o; n; l; y; ;;  ; b; a; l; a; n; c; e;  ; s; e; l; e; c; t; o; r; s;  ; r; e; a; d; -; o; n; l; y;  ; (; d; e; s; t; i; n; a; t; i; o; n; /; i; n; t; e; r; n; a; l; i; z; e; /; r; e; l; i; n; q; u; i; s; h;  ; r; e; j; e; c; t; ); .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R022 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: p color assets returns ordinary BRC-100 records for actual outpoints (no fabricated summary UTXOs; totalOutputs=visible records); authority-only assets MUST appear; identity/quantities from validated records/scripts (no 1-sat filter, no symbol/tag reliance). Include admitted unspent managed outputs (incl. reserved) + wallet-created fully-signed controlled outputs pending credit (prospective, not spendable) + restricted contract resources; MUST NOT expose unsigned provisional IDs/unverified/spent/unmanaged/legacy-burn as held. Reserved source + prospective change never both count. spendable boolean per accepted state policy; includeTags:true MUST give exactly one wallet-authored state tag (available/reserved/pending/restricted), apps cannot overwrite; spendable:false is discovery only. MUST honor tag filters/include/limit/offset+bounds, canonical ordering (txid,vout; direction by offset sign), one coherent snapshot per call, and MUST error explicitly instead of silently truncating at private scan limits. Reads need module-aware authorization scoped to page+count (no leaking other holdings); seekPermission ordinary; discovery grants no signing permission and isn't exposed via getVersion.
- Rationale: The subset inventory projection validates basket/deploy/ownership/admission for one deploy (A.09), but module inventory semantics (state tags, pending/reserved/restricted inclusion, snapshot ordering, scoped counts, no-truncation errors) are not implemented in the color path; generic BRC-100 listing exists for ordinary baskets. PARTIAL.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: I; n; v; e; n; t; o; r; y;  ; f; i; x; t; u; r; e;  ; m; a; t; r; i; x; :;  ; a; u; t; h; o; r; i; t; y; -; o; n; l; y;  ; a; s; s; e; t; ,;  ; p; e; n; d; i; n; g;  ; s; i; g; n; e; d;  ; o; u; t; p; u; t; ,;  ; r; e; s; e; r; v; e; d;  ; s; o; u; r; c; e; +; c; h; a; n; g; e; ,;  ; r; e; s; t; r; i; c; t; e; d;  ; r; e; s; o; u; r; c; e; ,;  ; t; a; g; /; f; i; l; t; e; r; /; p; a; g; i; n; a; t; i; o; n; /; s; n; a; p; s; h; o; t;  ; a; n; d;  ; u; n; a; u; t; h; o; r; i; z; e; d; -; s; c; o; p; e;  ; c; o; u; n; t;  ; t; e; s; t; s; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R023 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: Balance selectors adopt BRC-112 numeric module balances with exact internal aggregation: value=sum units (never carrier sats), authority=count capabilities (never zero fields); only admitted unspent unreserved available outputs contribute (pending/reserved excluded); same ownership/read/tag rules as the basket; accessible empty basket returns zero, missing/inaccessible uses normal BRC-100 error. Response: outputs:[], no BEEF, aggregate in totalOutputs as finite nonnegative integer number (0 for zero); exact sums before one Number conversion; JSON may exceed uint64, numeric binary fails explicitly at ≥2^64; limit/offset don't affect sum; each output remains uint64. Unsupported codec/validator, resource exhaustion or unestablishable balance MUST error explicitly (no wrap/saturate/partial); 'balance p color ...' prohibited and assets MUST NOT be combined.
- Rationale: Generic BRC-112 machinery exists, but the color balance selectors (value/authority, >uint64 JSON aggregate, binary ≥2^64 explicit failure, cross-asset prohibition) are not wired in the traced color wallet path. Extension tests even reject 'p color balance asset' style baskets as bad application baskets (sampled wallet tests). PARTIAL.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: B; a; l; a; n; c; e;  ; b; o; u; n; d; a; r; y;  ; f; i; x; t; u; r; e; s; :;  ; u; i; n; t; 6; 4;  ; m; a; x; ,;  ; m; a; x; +; 1;  ; J; S; O; N;  ; o; k;  ; /;  ; b; i; n; a; r; y;  ; e; x; p; l; i; c; i; t;  ; f; a; i; l; ,;  ; a; u; t; h; o; r; i; t; y;  ; c; o; u; n; t; ,;  ; r; e; s; e; r; v; e; d; /; p; e; n; d; i; n; g;  ; e; x; c; l; u; s; i; o; n; ,;  ; m; i; s; s; i; n; g;  ; b; a; s; k; e; t;  ; e; r; r; o; r;  ; (; A; .; 1; 0; 7; -; A; .; 1; 1; 4; ); .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R024 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: Topic/lookup are deterministic tm_color_<assetId> / ls_color_<assetId> (canonical underscore ID, both encodings, value+authority). For EVERY input (caller or wallet-selected) wallet MUST authenticate source, apply binary-prefix precedence, determine asset/role or bare-satoshi status, derive topic/service itself; caller supplies no topic hint; labels/baskets/descriptions cannot conceal token, designate topic, or select service URL; unresolvable source fails (MUST NOT assume bare satoshis).
- Rationale: Script-derived asset/topic resolution exists in protected-token and attestation primitives, and the JS wallet binds declared token inputs to actual spends. But no BRC-207 wallet path derives ls_color_ service/topic for every input generically (color207 takes a host admission equality byte; hint-rejection is by absence of any hint field). PARTIAL.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: T; e; s; t; s; :;  ; t; o; k; e; n;  ; i; n; p; u; t;  ; w; i; t; h; o; u; t;  ; h; i; n; t;  ; r; e; s; o; l; v; e; d; +; c; h; e; c; k; e; d; ;;  ; i; n; p; u; t; T; o; p; i; c; s;  ; m; e; m; b; e; r;  ; r; e; j; e; c; t; e; d;  ; (; B; 4; 0; ); ;;  ; u; n; r; e; s; o; l; v; e; d;  ; s; o; u; r; c; e;  ; f; a; i; l; s;  ; r; a; t; h; e; r;  ; t; h; a; n;  ; t; r; e; a; t; e; d;  ; a; s;  ; s; a; t; s; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R025 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: Baseline: wallet MUST have user-accepted provider/evidence configuration per asset (providers trusted, sufficiency/currentness, freshness/availability/disagreement rules; SLAP discovery via BRC-88 trackers allowed but discovery alone trusts nobody); MUST authenticate required providers+provenance and apply config before releasing authorization/accepting custody; insufficient answer MUST fail closed; historical proof/cached permission cannot replace current check; caller endpoint/unauthenticated declaration is not a trust anchor (attested fixed-identity exception aside). Spec fixes no provider set/quorum/timeout/tip tolerance; wallets may disagree in good faith; wallet MUST account for issuer/counterparty acceptance risk in its own policy.
- Rationale: Fail-closed posture is present (host admission required; protected path requires configured overlay callback), but provider authentication/freshness/disagreement policy is entirely host-configured and unimplemented in Bend (by design); color207's equality byte is explicitly a trusted statement, not provenance verification. PARTIAL via host contract split.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: H; o; s; t;  ; q; u; a; l; i; f; i; c; a; t; i; o; n; :;  ; p; r; o; v; i; d; e; r;  ; a; u; t; h;  ; f; r; e; s; h; n; e; s; s; /; d; i; s; a; g; r; e; e; m; e; n; t;  ; m; a; t; r; i; x;  ; p; e; r;  ; w; a; l; l; e; t;  ; c; o; n; f; i; g; ;;  ; s; t; a; l; e; /; c; a; c; h; e; d;  ; a; n; s; w; e; r;  ; m; u; s; t;  ; f; a; i; l;  ; c; l; o; s; e; d;  ; (; B; 4; 3; ); .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R026 — INDETERMINATE / UNKNOWN
- BRC: 207 1Color Wallet Module
- Requirement: Conforming service MUST support BRC-24 color-spendability query (ls_color_<assetId>, version1, canonical dot outpoints) returning output-list of exactly currently-admitted-unspent queried outputs with outputIndex+BEEF authenticating each source (empty=valid negative; missing token outpoint fails check; unrelated/duplicate/conflicting returns invalid); wallet MUST reconstruct+match outpoint/bytes/asset/role/amount/script. MUST also support color-admission (historical, incl. spent) for receipt lineage (missing fails unless complete BRC-176 lineage independently established+current membership verified). Services MUST apply BRC-161/162 admission/authority, both encodings incl. 36-byte legacy IDs, any carrier satoshi value (no 1-sat filter as alternative validity for conforming services); nonconforming providers MUST NOT advertise/answer as conforming and wallet MUST reject known nonconforming answers; prefix presence alone proves nothing; answers are provider-state claims under wallet trust policy, pending actions need fresh validation at completion.
- Rationale: No conforming color overlay *service* (ls_color_*) was found in-tree (BendBSV is the wallet side; sampled search found topic strings only in attestation helpers). Wallet-side exact-match fragments exist, but service query shape/response rules and nonconforming-answer rejection cannot be assessed as implemented. INDETERMINATE, not a completeness claim.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: S; e; r; v; i; c; e;  ; c; o; n; f; o; r; m; a; n; c; e;  ; t; e; s; t; s;  ; (; i; f;  ; a;  ; s; e; r; v; i; c; e;  ; s; h; i; p; s; ); :;  ; e; x; a; c; t; -; s; e; t;  ; a; n; s; w; e; r; s; ,;  ; d; u; p; l; i; c; a; t; e; /; u; n; r; e; l; a; t; e; d;  ; r; e; j; e; c; t; i; o; n; ,;  ; h; i; s; t; o; r; i; c; a; l;  ; v; s;  ; c; u; r; r; e; n; t;  ; d; i; s; t; i; n; c; t; i; o; n; ,;  ; 3; 6; -; b; y; t; e;  ; l; e; g; a; c; y;  ; I; D;  ; a; d; m; i; s; s; i; o; n; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R027 — INDETERMINATE / UNIMPLEMENTED
- BRC: 207 1Color Wallet Module
- Requirement: Shared topic tm_color MUST exist before any issuance (deployment discovery only); its providers MUST authenticate complete deploy tx+chain evidence and validate position/encoding/role without 1-sat filter, recognize legacy nonzero deploys, MUST NOT accept arbitrary IDs/caller metadata, and admission there does not admit transfers/other assets. Wallet-created deploy MUST be submitted to tm_color after signing; providers seed per-asset topic/service from validated deploy. Wallet MUST then discover an accepted per-asset provider and obtain actual admission before crediting deploy output (discovery ack alone insufficient); on failure retain signed tx+prospective basket pending, report, retry idempotently, never invent new issuance/rederive ISSUE key. Incoming internalizeAction still needs existing per-asset admission and MUST NOT silently submit. Partial/non-final deploys stay pending.
- Rationale: No deployment creation, tm_color submission, provider discovery or bootstrap crediting path traced in reachable code (color207 only spends an existing fixed deploy; sampled search found no tm_color service logic outside attestation topic strings). Absence is sampled, hence INDETERMINATE.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: B; o; o; t; s; t; r; a; p;  ; i; n; t; e; g; r; a; t; i; o; n;  ; t; e; s; t; :;  ; d; e; p; l; o; y; →; t; m; _; c; o; l; o; r; →; p; e; r; -; a; s; s; e; t;  ; p; r; o; v; i; d; e; r;  ; d; i; s; c; o; v; e; r; y; →; a; d; m; i; s; s; i; o; n;  ; b; e; f; o; r; e;  ; c; r; e; d; i; t; ;;  ; f; a; i; l; u; r; e;  ; k; e; e; p; s;  ; p; e; n; d; i; n; g; +; i; d; e; m; p; o; t; e; n; t;  ; r; e; t; r; y;  ; (; A; .; 1; 2; 9; -; A; .; 1; 3; 2; ); .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R028 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: Caller MUST provide complete tx context + authenticated sources + required BEEF/SPV (bare preimage/digest/amount/hash list insufficient); txid-only entries may resolve from authoritative wallet knowledge, unresolved fail. BRC-176 packets MAY supply lineage but MUST be validated as such (not stripped as Atomic BEEF) and do not replace baseline current spendability (only declared attested/other evidence profile replaces); neither trustSelf nor knownTxids waives token admission/currentness.
- Rationale: Evidence completeness/fail-closed resolution is strong in bsv21_validate. But BRC-207 wallet admission (trustSelf/knownTxids non-waiver, current-spendability non-replacement by packets) has no traced wallet-envelope enforcement; color207 takes raw deploy + admission byte from host. PARTIAL.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: E; n; v; e; l; o; p; e;  ; t; e; s; t; s; :;  ; t; x; i; d; -; o; n; l; y;  ; u; n; r; e; s; o; l; v; e; d;  ; f; a; i; l; s; ;;  ; p; a; c; k; e; t;  ; p; r; e; s; e; n; t;  ; b; u; t;  ; c; u; r; r; e; n; t;  ; c; h; e; c; k;  ; s; t; i; l; l;  ; r; e; q; u; i; r; e; d;  ; (; b; a; s; e; l; i; n; e; ); ;;  ; t; r; u; s; t; S; e; l; f; /; k; n; o; w; n; T; x; i; d; s;  ; d; o;  ; n; o; t;  ; w; a; i; v; e; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R029 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: Wallet MUST validate all source identities/scripts/satoshi amounts/proofs/token roles, reject duplicate inputs/conflicting representations, and before releasing a spend signature check every token input against current overlay spendability (completed receipts instead need historical admission/valid BRC-176 lineage, not current-unspent checks on consumed inputs); foreign inputs count only after authentication+topical membership. Per-asset BRC-161/162 evaluation: deploy only at encoding position/rules; encoding-specific balance/authority aggregated by issuance ID across encodings; without authority non-mint+burn outputs need value coverage; BRC-161 mint needs authority while transfer/burn totals need coverage even with authority; legacy burn outputs have no spendable value (MUST NOT enter custody/incoming accounting; explicit+implicit burns need consent); with authority BRC-162 mint/split/combine/transfer/end per its rules (authority=0 value); per-encoding groups judged separately but action rejected unless intended outputs all admitted (over-output destruction is not a successful transfer); metadata/decimals never create supply/confer authority/waive checks.
- Rationale: BSV-21 validator implements much per-encoding admission over supplied packets, and protected path enforces exact conservation. But current-spendability vs historical-receipt distinction, legacy-burn custody exclusion, and all-or-nothing intended-output admission are wallet-envelope behaviors not traced in color207 (single fixed transfer). PARTIAL.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: T; r; a; n; s; i; t; i; o; n;  ; m; a; t; r; i; x;  ; B; 0; 1; -; B; 2; 0;  ; +;  ; r; e; c; e; i; p; t; -; v; s; -; s; p; e; n; d;  ; a; d; m; i; s; s; i; o; n;  ; t; e; s; t; s;  ; e; x; e; c; u; t; e; d;  ; a; t;  ; w; a; l; l; e; t;  ; s; u; r; f; a; c; e;  ; (; s; e; e;  ; R; 0; 6; 9; ); .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R030 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: Existing-asset authorization quantities MUST follow: V=sum admitted value inputs (never authority/burn), T/E/M = BRC-161 transfer/explicit-burn/mint sums, B=sum BRC-162 value outputs, wide-enough integer domain; legacy mint needs authority input, T+E≤V even with authority, R=V−T−E (negative fails); without authority M/new-authority invalid and B≤R; with authority B may exceed R. fundedBinary=min(B,R), minted=M+(B−fundedBinary), burned=E+(R−fundedBinary), transferred=T+fundedBinary (canonical allocation preserving minted−burned=M+T+B−V; simultaneous offsetting mint+burn each need consent+op; positive quantities require respective ops, zero requires none; deploys excluded).
- Rationale: Exact wide sums exist (Sum128) and bsv21_validate applies stricter per-encoding conservation, but the specific BRC-207 allocation formula (fundedBinary/minted/burned/transferred, T+E≤V with authority, simultaneous mint+burn consent) is not implemented as such in a traced wallet path; onecolor.balance_check even ignores which asset the authority refs name (sole in-tree caller passes []). Hence PARTIAL with a hypothetical primitive-level counterexample, not VIOLATED (primitive documents host-supplied same-token refs).
- Counterexample (hypothetical): Hypothetical at primitive level: balance_check(inputs=[],outputs=[>0],authority_refs=[wrong-asset CoinId]) returns Done because balance.authority matches any nonempty refs (onecolor.bend:810-815). Sole traced caller (color207:258) passes [], so production reachability of the flaw is unconfirmed.
- Recommended: I; m; p; l; e; m; e; n; t;  ; f; o; r; m; u; l; a;  ; a; s;  ; p; u; r; e;  ; f; u; n; c; t; i; o; n;  ; +;  ; B; 0; 1; -; B; 2; 0;  ; e; x; e; c; u; t; e; d;  ; v; e; c; t; o; r; s;  ; i; n; c; l; .;  ; B; 2; 0;  ; w; i; d; e;  ; a; g; g; r; e; g; a; t; e;  ; a; n; d;  ; B; 1; 5;  ; o; f; f; s; e; t; t; i; n; g;  ; m; i; n; t; /; b; u; r; n;  ; c; o; n; s; e; n; t; ;;  ; b; i; n; d;  ; a; u; t; h; o; r; i; t; y;  ; r; e; f; s;  ; t; o;  ; a; s; s; e; t;  ; I; D; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R031 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: With A_in>0 admitted authority inputs, count same-asset authority outputs A_out: exactly one operation required — end (0), combine (0<A_out<A_in), transfer (A_out=A_in), split (A_out>A_in) — classifying transaction-wide capability count (not implying single owner/harmless same-count); consent MUST separately cover every resulting authority's script/controller/capability incl. delegation/loss; without authority input any new authority output invalid; operations per asset MUST be exactly the implied set (no missing/extra), including foreign legs.
- Rationale: Role/op primitives exist, but the count-based exactly-one-operation classifier and per-resulting-authority consent facts are not traced in reachable wallet code (color207 has no authority path at all). PARTIAL/INDETERMINATE boundary resolved to PARTIAL because codec primitives are AVAILABLE.
- Counterexample (hypothetical): Hypothetical: a same-count authority replacement to a new controller treated as no-op would evade delegation consent; no classifier traced to confirm/refute in wallet path.
- Recommended: A; p; p; e; n; d; i; x;  ; B; .; 2;  ; v; e; c; t; o; r; s;  ; B; 2; 1; -; B; 2; 9;  ; e; x; e; c; u; t; e; d;  ; i; n; c; l; .;  ; c; o; n; t; r; o; l; l; e; r; -; c; h; a; n; g; e;  ; t; r; a; n; s; f; e; r;  ; a; n; d;  ; e; x; t; r; a; -; o; p;  ; r; e; j; e; c; t; i; o; n; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R032 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: Wallet MUST do independent satoshi conservation+fee validation; no module-wide 1-sat rule (conforming services don't filter by carrier value) while script consensus + ordinary satoshi/fee policy apply and all satoshi legs accounted. Every completed tx MUST pass consensus-valid script execution for ALL inputs incl. foreign; incomplete subjects may omit unlocks only as explicit pending actions with context/source/evidence/overlay/token checks still done; invalid provided scripts MUST fail; pending MUST NOT be represented as fully validated/admitted/mined/immediately spendable.
- Rationale: Carrier conservation is enforced in protected/color subset paths, and generic script validation exists elsewhere in the stack (sampled via BRC-100 review lineage), but BRC-207's completed-vs-pending script honesty across arbitrary foreign inputs in a color module path was not traced. PARTIAL.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: F; o; r; e; i; g; n; -; s; c; r; i; p; t;  ; c; o; m; p; l; e; t; e; d; /; p; e; n; d; i; n; g;  ; v; e; c; t; o; r; s;  ; (; A; .; 4; 5; /; A; .; 4; 6; /; A; .; 9; 2; -; A; .; 9; 3; );  ; t; h; r; o; u; g; h;  ; w; a; l; l; e; t;  ; d; i; s; p; a; t; c; h; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R033 — INDETERMINATE / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: Authorization MUST use trusted validated facts for the whole action (origin/network/root; per-asset IDs/encodings/inputs/outputs/scripts/outpoints/topic+current results; per-asset wallet in/out/incoming/outgoing/net/burn/mint/authority; satoshi legs+fees; recipients as verified identities or script destinations with stated limits; selected inputs/change/positions/sequences/locktime/version/sighash modes+commitment coverage; completeness/pending/conditional terms; profile versions/protected roles/transitions). Netting per asset from authenticated inputs+wallet-controlled outputs (foreign funding offsets only same-asset wallet-owned outputs; ownership needs remittance tuple+P2PKH/profile control proof, annotation insufficient; joint/conditional role cannot offset as unrestricted receipt; satoshis separate incl. DSAP, carrier sats not double-counted as bare payments). Multi-asset value exchange MUST present all legs as swap (satoshis count as asset); assets MUST NOT cancel/disappear; burns/authority changes need clear consent even at zero net; metadata untrusted. User MUST consent to actual consequences (wallet-specific policies allowed, no mandated quota/UI); generic protocol grant != asset consent; concurrent/retries MUST NOT exceed grants or double-charge allowances.
- Rationale: Structured-facts construction/presentation is a wallet-host duty; traced Bend paths receive a bare approval decision and the JS protected path discloses token approval facts for its own flow. Whether any host presents complete BRC-207 facts (per-asset netting, swap legs, commitments, profile roles) could not be established from sampled code, hence INDETERMINATE for the full requirement.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: C; o; n; s; e; n; t; -; p; r; e; s; e; n; t; a; t; i; o; n;  ; q; u; a; l; i; f; i; c; a; t; i; o; n;  ; p; e; r;  ; w; a; l; l; e; t; :;  ; f; a; c; t;  ; c; o; m; p; l; e; t; e; n; e; s; s;  ; c; h; e; c; k; l; i; s; t;  ; m; a; p; p; e; d;  ; t; o;  ; U; I; /; a; p; p; r; o; v; a; l;  ; p; a; y; l; o; a; d; s; ;;  ; n; e; t; t; i; n; g;  ; n; e; g; a; t; i; v; e; s;  ; (; c; r; o; s; s; -; a; s; s; e; t;  ; c; a; n; c; e; l; ,;  ; a; n; n; o; t; a; t; i; o; n;  ; o; w; n; e; r; s; h; i; p; ); .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R034 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: Every envelope/plan/remittance/operation/constraint object has exactly the named members; duplicate+unknown members MUST fail at every level (profileData leaf schema per profile, duplicates still mandatory). profileData only in signature envelopes/action plans/receipt instructions; tokenProofs only in signature envelopes/action plans (omission=empty; receipts MUST reject even empty); tokenProofs items exactly {assetId,subjects,beef} (canonical ID, nonempty unique canonical subjects, nonempty numeric bytes = one BRC-176 packet validated for exactly those subjects+asset; contradictory/duplicate scopes fail; presence != current admission; bytes count to request bound; wallet-fetched same validation). tx uses BRC-95 subject framing; incomplete execution deferred, MUST NOT be called fully validated Atomic BEEF.
- Rationale: Packet-level validation exists, but BRC-207 envelope/plan/receipt member-placement enforcement (tokenProofs forbidden in receipts, profileData placement, exact-member JSON at every level) is not in a traced color wallet path — generic BRC-100 strictness does not include these members. PARTIAL.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: M; e; t; a; d; a; t; a;  ; n; e; g; a; t; i; v; e; s; :;  ; d; u; p; l; i; c; a; t; e; /; u; n; k; n; o; w; n;  ; a; t;  ; n; e; s; t; i; n; g;  ; l; e; v; e; l; s; ,;  ; t; o; k; e; n; P; r; o; o; f; s;  ; e; m; p; t; y; -; i; n; -; r; e; c; e; i; p; t; ,;  ; w; r; o; n; g; -; s; u; b; j; e; c; t;  ; p; a; c; k; e; t; ,;  ; f; e; t; c; h; e; d; -; p; a; c; k; e; t;  ; s; a; m; e;  ; c; h; e; c; k; s;  ; (; A; .; 6; 6; -; A; .; 7; 1; ,;  ; A; .; 8; 4; ); .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R035 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: Arrays must have specified types (null only where stated); strings strict UTF-8; numeric indices/versions integers (not fractions/booleans/strings), version exactly 1; index 0..2^32-1 selecting actual/satisfiable position; sighashType 0..255 subject to consensus; tx nonempty numeric byte array 0..255 (not base64/object). Outpoints canonical lowercase BRC-36 dot form uint32 no leading zeroes; assetId/ISSUE exact (ISSUE banned for existing inputs); topics exact derived strings; senderIdentityKey valid compressed secp256k1; prefix/suffix+derivation satisfy namespace rules; ≤1 remittance per output index in ownedOutputs; classification/topic derivation is wallet's job; inputTopics/hints MUST fail as unknown v1 members; every remittance MUST match authenticated tx bytes.
- Rationale: Scalar strictness primitives exist in token layers, but envelope-level application (version=1, index bounds vs actual tx, sighash range, inputTopics rejection, remittance-vs-tx matching) is not traced in a color wallet path. PARTIAL.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: S; c; a; l; a; r;  ; n; e; g; a; t; i; v; e; s;  ; A; .; 6; 8; -; A; .; 7; 1;  ; p; l; u; s;  ; v; e; r; s; i; o; n; /; i; n; p; u; t; T; o; p; i; c; s; /; r; e; m; i; t; t; a; n; c; e; -; m; i; s; m; a; t; c; h;  ; c; a; s; e; s;  ; a; t;  ; e; n; v; e; l; o; p; e;  ; p; a; r; s; e; r; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R036 — INDETERMINATE / UNKNOWN
- BRC: 207 1Color Wallet Module
- Requirement: Plan assets MUST be unique strings exactly enumerating token assets in planned sources/outputs (+ISSUE only for deploy); operations unique {assetId,operation} pairs from the enumerated set (resource only for authenticated BRC-209 ID); constraint objects exact shape; duplicate outpoints/asset-change/target positions in an array MUST fail; cross-array conflicts and order-incompatible positions MUST fail; overrides MUST name managed inputs actually consumed (selected input without override = default sighash); any malformed metadata MUST fail without signing/balance mutation/receipt acceptance.
- Rationale: No BRC-207 plan parser/validator traced in reachable wallet code (targeted searches for plan labels/color_state/tokenProofs in pkgs/wallet found none). Sampled absence -> INDETERMINATE.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: P; l; a; n;  ; c; o; n; s; t; r; a; i; n; t;  ; n; e; g; a; t; i; v; e; s;  ; (; d; u; p; l; i; c; a; t; e; /; c; o; n; f; l; i; c; t; i; n; g; /; o; v; e; r; r; i; d; e; -; n; o; t; -; c; o; n; s; u; m; e; d; );  ; o; n; c; e;  ; a;  ; p; l; a; n;  ; p; a; r; s; e; r;  ; e; x; i; s; t; s; ;;  ; f; a; i; l; -; b; e; f; o; r; e; -; s; i; g; n; i; n; g;  ; m; u; s; t;  ; b; e;  ; o; b; s; e; r; v; a; b; l; e; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R037 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: createSignature color request: existing BRC-100 fields with data=UTF8 JSON exactly {version:1,tx,inputIndex,sighashType,ownedOutputs} (+optional tokenProofs/profileData), keyID 'color'; remittance {outputIndex,assetId,derivationPrefix/Suffix,senderIdentityKey} (ISSUE only for deploy output); active-root selection is action's root (mixed-root custody MUST NOT be inferred); extra/duplicate members, invalid UTF-8/byte-arrays/indices MUST fail; hashToDirectlySign MUST be absent; envelope ≤16MiB pre-allocation (lower host limit explicit error, no truncation); all remittances checked not trusted. Wallet MUST verify protocol asset selector matches selected source (ISSUE only preserved deploy tuple), derive key, match managed P2PKH (or recognized module-key role), build exact consensus preimage from authenticated source data+authorize coverage; foreign source needing another module/BRC-29 key is not this signer; executed OP_CODESEPARATOR uses actual executed path/scriptCode (caller offset/slot not evidence); missing material to determine preimage fails. Result {signature:Byte[]} DER low-S over wallet-computed digest without sighash byte; verify via hashToDirectlyVerify+same tuple (not JSON as data). Wallet MUST reserve inputs+record consent before releasing signature; MUST NOT silently sign default-basket funding inputs.
- Rationale: The subset demonstrates wallet-computed digest + low-S DER + conservation re-verification for one fixed deploy transfer, but the BRC-207 signature envelope (JSON parsing, bounds, selector/source/remittance matching, CODESEPARATOR path, reservation/consent recording, hashToDirectly* discipline) is not implemented in the traced path; generic BRC-100 createSignature is host-forwarded in the engine (per BRC-100 audit), not a color module implementation. PARTIAL.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: E; n; v; e; l; o; p; e;  ; c; o; n; f; o; r; m; a; n; c; e;  ; s; u; i; t; e;  ; (; A; .; 5; 2; -; A; .; 6; 1;  ; s; h; a; p; e; s;  ; +;  ; n; e; g; a; t; i; v; e; s; ); :;  ; s; e; l; e; c; t; o; r;  ; m; i; s; m; a; t; c; h; ,;  ; m; i; x; e; d;  ; r; o; o; t; s; ,;  ; o; v; e; r; s; i; z; e; ,;  ; C; O; D; E; S; E; P; A; R; A; T; O; R;  ; A; .; 9; 2; ,;  ; m; i; s; s; i; n; g;  ; m; a; t; e; r; i; a; l;  ; A; .; 9; 3; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R038 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: Module MUST support all consensus-valid sighash families (ALL/NONE/SINGLE/ANYONECANPAY combos + post-Chronicle variants), MUST NOT impose the old four-mode restriction, but MUST refuse SINGLE unless inputIndex<outputs.length (both digest variants, across createSignature/createAction/signAction incl. pending-prepared) because original-algorithm missing-output SINGLE signs constant digest 1 (reusable, no commitment); other invalid modes fail via consensus validation not token whitelist; wallet-generated managed signatures SHOULD be ALL|FORKID without ANYONECANPAY unless agreement needs otherwise.
- Rationale: Generic sighash can compute the families, but no color-path guard refusing SINGLE-without-output was traced, and color207 signing supports only ALL|FORKID. The BRC-207 MUST couples family support with the SINGLE safety refusal at every signing entry; neither half is demonstrated in module dispatch. PARTIAL (generic primitive available, module wiring/guards absent).
- Counterexample (hypothetical): Hypothetical: generic sighash_digest computes a SINGLE-absent digest (hash_outputs.single with missing nth output) with no traced color-level refusal guard; color207 avoids it only by never offering SINGLE.
- Recommended: B; o; u; n; d; a; r; y;  ; v; e; c; t; o; r; s;  ; B; 3; 0; -; B; 3; 5;  ; t; h; r; o; u; g; h;  ; c; r; e; a; t; e; S; i; g; n; a; t; u; r; e;  ; A; N; D;  ; m; a; n; a; g; e; d;  ; a; c; t; i; o; n;  ; s; i; g; n; i; n; g; ;;  ; a; s; s; e; r; t;  ; i; d; e; n; t; i; c; a; l;  ; a; c; c; e; p; t; /; r; e; j; e; c; t;  ; a; n; d;  ; n; o;  ; s; i; g; n; a; t; u; r; e;  ; r; e; l; e; a; s; e; d;  ; o; n;  ; r; e; j; e; c; t; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R039 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: Wallet MUST select actual consensus digest algorithm before coverage: FORKID-without-CHRONICLE = BIP143-style (hashPrevouts commits all outpoints iff ANYONECANPAY absent, else zeroed); CHRONICLE selects original tx digest even with FORKID bit (no hashPrevouts field); apply scriptCode/sequence/input/output serialization incl. executed OP_CODESEPARATOR before signing/describing commitments; ALL commits all outputs, valid SINGLE its output, NONE none — MUST NOT be described as interchangeable; named unspent counterparty input committed by a signature prevents completed tx consuming it after conflicting spend but alone does not commit requested outputs/guarantee delivery.
- Rationale: Generic sighash module implements algorithm selection primitives, but BRC-207 commitment *description/authorization* (not misdescribing NONE/SINGLE coverage, counterparty-input commitment semantics) is wallet-policy behavior not traced in color dispatch. PARTIAL for primitives.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: D; i; f; f; e; r; e; n; t; i; a; l;  ; d; i; g; e; s; t;  ; t; e; s; t; s;  ; B; I; P; 1; 4; 3;  ; v; s;  ; C; h; r; o; n; i; c; l; e;  ; i; n; c; l; .;  ; A; N; Y; O; N; E; C; A; N; P; A; Y; /; C; O; D; E; S; E; P; A; R; A; T; O; R;  ; (; A; .; 5; 2; -; A; .; 5; 9; ,;  ; B; 3; 0; -; B; 3; 8; ); .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R040 — INDETERMINATE / UNKNOWN
- BRC: 207 1Color Wallet Module
- Requirement: Wallet MAY release partial offer before counterparty unlocks; for guaranteed swaps named incoming inputs+promised outputs MUST be committed by released signature/validated covenant/other verified binding commitments in every valid completion; wallet MUST identify uncommitted terms+all possible consequences (incl. burn/missing consideration/authority delegation); disclosure/broad consent MUST NOT make unsafe conditional exchange 'guaranteed'. Weaker mode MAY be used only if user's disposition is unconditional at release (no later actor can worsen agreed position) or verified system-specific safeguard/remedy exists (script/law/ecosystem, outside BRC); otherwise MUST decline and MUST NOT present conditional terms as guaranteed or authorize only favorable completion. Revalidation at completion cannot restrict external use of released signature; abort/expiry does not retract capability; composability with arbitrary scripts/independent signatures preserved.
- Rationale: No conditional-exchange commitment analysis traced in color wallet paths (sampled). Generic BRC-100 engine has no color swap-guarantee logic; protected-batch lifecycles are related but not this analysis. INDETERMINATE.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: S; w; a; p;  ; g; u; a; r; a; n; t; e; e;  ; t; e; s; t; s;  ; A; .; 4; 1; -; A; .; 5; 1; /; A; .; 9; 4; -; A; .; 9; 6; /; B; 3; 7; -; B; 3; 8; /; B; 4; 4; :;  ; d; e; c; l; i; n; e;  ; u; n; c; o; m; m; i; t; t; e; d;  ; c; o; n; d; i; t; i; o; n; a; l;  ; s; w; a; p; s;  ; a; b; s; e; n; t;  ; v; e; r; i; f; i; e; d;  ; r; e; m; e; d; y; ;;  ; n; e; v; e; r;  ; l; a; b; e; l;  ; c; o; n; d; i; t; i; o; n; a; l;  ; a; s;  ; g; u; a; r; a; n; t; e; e; d; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R041 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: Before signature release/broadcast wallet MUST apply configured asset+counterparty acceptance policy: determinable token/profile checks, available admission preflight under configured provider+known participant policies, applicable settlement safeguards; caller cannot suppress checks by omission. If checks establish wallet-counted token payment/change/consideration cannot be admitted by its topic under required policy, wallet MUST NOT release ANY controlled signature (token or satoshi funding; direct/managed/partial/revision/noSend; alternate leg settling/remedy/consent cannot override known failure; BRC-161 burn outputs aren't admitted receipts). Inconclusive preflight uses fail-closed/conditional rules, never claimed as guaranteed admission; conditional-exchange designers must bind consideration or specify remedy; one participant's signature grants no power over others' keys; recovery/disagreement MUST NOT treat unrelated assets as spendable/invalid.
- Rationale: Pre-release admission gating exists in subset/protected paths for the inputs they handle. The full rule (known *output* rejection blocks every signature incl. satoshi funding, across partial/revision/noSend, with remedy non-override) is not traced in a BRC-207 wallet dispatch. PARTIAL.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: K; n; o; w; n; -; r; e; j; e; c; t; i; o; n;  ; m; a; t; r; i; x; :;  ; t; o; k; e; n; +; s; a; t; o; s; h; i;  ; s; i; g; n; a; t; u; r; e; s;  ; b; o; t; h;  ; r; e; f; u; s; e; d;  ; i; n;  ; d; i; r; e; c; t; /; m; a; n; a; g; e; d; /; n; o; S; e; n; d; /; r; e; v; i; s; i; o; n;  ; f; l; o; w; s;  ; (; c; o; n; f; o; r; m; a; n; c; e;  ; c; a; s; e;  ; r; o; w;  ; 8; ); .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R042 — INDETERMINATE / UNKNOWN
- BRC: 207 1Color Wallet Module
- Requirement: Plan is strict UTF-8 JSON hex-encoded in labels 'p color plan <partIndex> <partCount> <hexChunk>': chunks even nonzero lowercase hex, indices zero-based decimal no leading zeroes uint32-bounded, nonfinal exactly 200 hex chars, final ≤200; concatenate by index, decode once, strict UTF-8 JSON with duplicate rejection; reject missing/inconsistent/invalid/bounds before large allocation; exactly one complete plan each part once consistent positive count (parts may sit among ordinary labels); ≤16MiB decoded (lower host limit explicit error); plan labels are metadata not consent nor BRC-177 expiry labels; listActions exact-label queries keep ordinary matching with module-aware read permissions.
- Rationale: No plan-label chunk reassembly traced in reachable wallet code (targeted search; consumer adapter takes decoded fields, host does label handling per CAPABILITIES). INDETERMINATE (absence sampled).
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: C; h; u; n; k;  ; n; e; g; a; t; i; v; e; s;  ; A; .; 6; 2; -; A; .; 6; 5;  ; e; x; e; c; u; t; e; d;  ; a; t;  ; w; a; l; l; e; t;  ; l; a; b; e; l;  ; b; o; u; n; d; a; r; y;  ; a; f; t; e; r;  ; i; m; p; l; e; m; e; n; t; a; t; i; o; n; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R043 — INDETERMINATE / UNKNOWN
- BRC: 207 1Color Wallet Module
- Requirement: Plan members exactly version=1, assets, ownedOutputs, operations, inputPositions, changePositions, sighashTypes (+optional tokenProofs/profileData, no others) with table semantics; operations enumerated transfer/burn/deploy-fixed/deploy-authority/mint/authority-split/combine/transfer/end (resource only BRC-209 IDs), every applicable op declared and validated against actual scripts; authority/burn explicit (inferred transfer never authorizes); ISSUE identifies only its deploy; prefix+sources determine quantities/ops (plan cannot override); deploy plan exactly one deploy, indexed under final ID afterwards without changing signed plan/derivation.
- Rationale: No plan member validation traced (see R042). The subset consumer projection (host-decoded fields) is documented in CAPABILITIES.md:118-141 but is not a plan parser. INDETERMINATE.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: P; l; a; n; -; v; s; -; s; c; r; i; p; t;  ; o; p; e; r; a; t; i; o; n;  ; e; q; u; a; l; i; t; y;  ; t; e; s; t; s;  ; i; n; c; l; .;  ; o; f; f; s; e; t; t; i; n; g;  ; m; i; n; t; +; b; u; r; n; ,;  ; a; u; t; h; o; r; i; t; y;  ; o; p; s; ,;  ; d; e; p; l; o; y;  ; e; x; a; c; t; l; y; -; o; n; e;  ; (; A; .; 2; 8; -; A; .; 4; 0; ,;  ; B; .; 1; /; B; .; 2; ); .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R044 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: createAction MUST recognize plan labels, token-encoded outputs, module baskets, already-managed explicit inputs (missing plan/evidence fails); MUST authenticate foreign inputs, select sufficient unreserved per-asset value separately, make fresh per-asset change under custody profile, apply profile/resource checks to caller inputs+successors, exclude restricted resources from funding/change, net valid foreign amounts before wallet selection; authority selects actual authority inputs not numeric balance; supplied inputs/positions allowed; randomizeOutputs:false preserves order, explicit positions+change satisfied without inserting/shuffling/replacing covenant outputs; impossible layout/insufficient balances/absent overlay MUST fail before signing; wallet owns generated keys/ownership facts. Declared burns only may suppress change; satoshi legs via ordinary machinery; MUST authorize final funded layout. MAY auto-sign managed P2PKH (or profile-supported contract inputs with complete verifiable unlock) when final action valid+authorized; MUST NOT invent contract material; missing foreign unlocks/signAndProcess:false return signable reference.
- Rationale: A.14-shaped fixed-deploy transfer works as a trusted projection (single input pre-selected by host, fixed positions, fresh change nonces host-supplied). General createAction duties (plan recognition, multi-asset selection, foreign netting, positions/randomize, authority selection, restricted exclusion, final-layout authorization) are not in the traced path. PARTIAL.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: c; r; e; a; t; e; A; c; t; i; o; n;  ; m; a; t; r; i; x;  ; A; .; 1; 4; -; A; .; 2; 7; /; A; .; 4; 1; -; A; .; 4; 4; :;  ; m; u; l; t; i; -; a; s; s; e; t;  ; s; e; l; e; c; t; i; o; n; ,;  ; e; x; p; l; i; c; i; t;  ; i; n; p; u; t; s; /; p; o; s; i; t; i; o; n; s; ,;  ; i; n; s; u; f; f; i; c; i; e; n; t;  ; a; s; s; e; t; /; s; a; t; o; s; h; i; ,;  ; a; b; s; e; n; t;  ; o; v; e; r; l; a; y;  ; —;  ; a; l; l;  ; f; a; i; l; -; b; e; f; o; r; e; -; s; i; g; n; i; n; g; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R045 — INDETERMINATE / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: signAction MUST preserve pending plan/reservations/constraints/committed fields, validate supplied unlocks, refresh overlay spendability+permissions, validate final tx before complete/processing; changed context needs revalidation+consent for change + new signatures where required; module signature and action reference for same inputs share one authoritative reservation/authorization (no conflict/double charge). Reservations atomic across assets+satoshis; pre-release failures roll back provisional reservations; post-release abort may cancel processing but MUST retain exposure (inputs not re-offered conflictingly until capability proven dead or linked revision/conflicting spend explicitly authorized retaining exposure); authorization alone doesn't invalidate prior offer; distinguish pending exposure from settled spending; released capabilities cannot be hidden by resetting pending action; noSend/sendWith/two-phase supported (noSend return != overlay admission).
- Rationale: Reservation/exposure semantics for BRC-207 color plans (shared record between createSignature and action references, post-release abort retention) were not traced in a color dispatch; generic/protected lifecycles exist for other flows. INDETERMINATE for the module-specific obligation.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: C; o; n; c; u; r; r; e; n; c; y; /; a; b; o; r; t; /; r; e; t; r; y;  ; t; e; s; t; s;  ; A; .; 7; 3; -; A; .; 7; 6; /; A; .; 1; 0; 3; -; A; .; 1; 0; 4;  ; w; i; t; h;  ; s; h; a; r; e; d; -; r; e; s; e; r; v; a; t; i; o; n;  ; a; s; s; e; r; t; i; o; n; s;  ; a; n; d;  ; e; x; p; o; s; u; r; e;  ; r; e; t; e; n; t; i; o; n;  ; a; f; t; e; r;  ; a; b; o; r; t; -; a; f; t; e; r; -; r; e; l; e; a; s; e;  ; (; A; .; 7; 4; ); .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R046 — INDETERMINATE / UNKNOWN
- BRC: 207 1Color Wallet Module
- Requirement: Wallets MUST support time/height-constrained actions via existing BRC-100 lockTime/sequence/signable/signAction/noSend (auctions, token-for-sats bids, foreign contracts; no new method/consensus rule). Track separately: unlock validity/presence, consensus-finality in evaluated chain context, processing requested/eligible, overlay admission; fully-signed non-final has txid but incomplete ID provisional; neither pending type is spendable received value. Finality per Bitcoin rules on complete input set: lockTime<500000000 is height else timestamp; zero/below-comparison lockTime or ALL sequences 4294967295 => final; lower sequence alone delays nothing; all-final bypasses future lockTime; MUST use chain rules not wall clock/relative-locktime assumptions. Before signature release present effective constraint+all consequences/positions/commitments/still-executable earlier revisions; MAY authorize pending non-final once checks pass; MUST NOT claim immediate settlement/ordinary completed processing while non-final (noSend:true may return bytes retaining pending; processing request too early MUST explicit-error preserving exposure; noSend:false+acceptDelayedBroadcast MAY succeed as processor-accepted pending only after coordination checks; delayed disallowed MUST error while non-final; processor acceptance != settlement/admission).
- Rationale: No BRC-207 finality evaluation (lockTime/sequence chain-context) traced in color paths (sampled). Generic BRC-100 lockTime handling exists but finality classification/pending honesty for token actions was not established. INDETERMINATE.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: F; i; n; a; l; i; t; y;  ; v; e; c; t; o; r; s;  ; A; .; 1; 1; 9; -; A; .; 1; 2; 8; :;  ; a; l; l; -; f; i; n; a; l;  ; b; y; p; a; s; s; ,;  ; f; u; t; u; r; e;  ; l; o; c; k; T; i; m; e;  ; p; e; n; d; i; n; g; ,;  ; e; a; r; l; i; e; r; -; b; i; d;  ; c; o; n; s; u; m; p; t; i; o; n; ,;  ; n; o; n; -; f; i; n; a; l;  ; r; e; c; e; i; p; t;  ; r; e; j; e; c; t; i; o; n; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R047 — INDETERMINATE / UNKNOWN
- BRC: 207 1Color Wallet Module
- Requirement: Each revision is exact tx context: signAction.spends[i].sequenceNumber may update only that input per BRC-100 saved-action contract (cannot silently alter others/outputs/lockTime); changed price/recipient/lockTime/layout needs new createAction (or complete signature envelope) linked to shared exposure; every revision MUST recheck assets/sources/conservation/permissions/positions/current overlay and recompute affected preimages; retain signature only if it verifies for revised context (foreign signatures: wallet cannot replace another party's); preserve covenant ordering/change constraints or fail.
- Rationale: No color revision handling traced (sampled; no sequence-update path in color207). INDETERMINATE.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: R; e; v; i; s; i; o; n;  ; t; e; s; t; s;  ; A; .; 1; 2; 0; -; A; .; 1; 2; 4; :;  ; s; e; q; u; e; n; c; e; -; o; n; l; y;  ; u; p; d; a; t; e;  ; r; e; g; e; n; e; r; a; t; e; s;  ; a; f; f; e; c; t; e; d;  ; s; i; g; s; ;;  ; s; t; a; l; e;  ; f; o; r; e; i; g; n;  ; s; i; g;  ; r; e; j; e; c; t; e; d; ;;  ; l; a; y; o; u; t;  ; c; h; a; n; g; e;  ; r; e; q; u; i; r; e; s;  ; n; e; w;  ; c; o; n; t; e; x; t; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R048 — INDETERMINATE / UNKNOWN
- BRC: 207 1Color Wallet Module
- Requirement: Wallet MUST establish/maintain processor coordination ensuring every valid higher-sequence replacement is accepted while family remains replaceable (selection/authentication/submission/propagation/ack/recovery/coverage are wallet duties; app need not implement; MUST NOT shift to app, substitute disclosure, or silently downgrade to best-effort). Before first releasing non-final signature (createSignature/partial/noSend incl.) MUST establish authenticated arrangement covering family+lifetime identifying processors, replacement/retention obligations, acceptance evidence, capacity/fee/availability conditions; arrange sufficient coverage (arbitrary reachable node insufficient); check before authorizing revision; without sufficient coordination MUST fail before releasing new signature. BRC standardizes obligation/facts, not vendor/count/transport.
- Rationale: Processor arrangements are host infrastructure; none traced in Bend/wallet code (sampled searches for processor/replacement handling in color paths found none; protected-batch overlay submit is a different mechanism). INDETERMINATE — cannot confirm or refute a host deployment not in-tree.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: A; r; r; a; n; g; e; m; e; n; t;  ; q; u; a; l; i; f; i; c; a; t; i; o; n; :;  ; a; u; t; h; e; n; t; i; c; a; t; e; d;  ; p; r; o; c; e; s; s; o; r;  ; a; g; r; e; e; m; e; n; t; s;  ; +;  ; c; o; v; e; r; a; g; e;  ; c; h; e; c; k; s;  ; e; v; i; d; e; n; c; e; d;  ; b; e; f; o; r; e;  ; f; i; r; s; t;  ; n; o; n; -; f; i; n; a; l;  ; r; e; l; e; a; s; e;  ; (; A; .; 1; 1; 9; /; A; .; 1; 3; 4; ); .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R049 — INDETERMINATE / UNKNOWN
- BRC: 207 1Color Wallet Module
- Requirement: Family = network + exact ordered input outpoints in shared reservation record. Valid replacement vs latest accepted: preserve list, decrease no sequence, increase ≥1; identical bytes = idempotent resubmission; same-vector/decreasing/incomparable MUST NOT supersede; serialize against latest accepted (not stale base). Input set/order change = new family needing validated handoff (bind both families, latest txids, shared outpoints; all processors ack successor + prevent old resuming preference before success; failure frees nothing silently). Valid replacement also needs valid unlocks, current availability/token evidence, exact accounting, authorized terms, preserved constraints; partial bytes preparable but not 'accepted complete'; sequence ≠ price/term change; regenerate/obtain signatures. Eligibility closes only on established conflicting consumption, latest revision consensus-final, or atomic acceptance of authorized finalizing revision (timeout/refusal ≠ finalization); arrangement covers non-final lifetime (processor cannot unilaterally shorten); valid finalizing revision accepted before closing; sequence cannot undo settlement; wallet must not promise acceptance windows it cannot satisfy.
- Rationale: No transaction-family/replacement state machine traced in color paths (sampled). INDETERMINATE.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: F; a; m; i; l; y;  ; t; e; s; t; s;  ; A; .; 1; 3; 5; -; A; .; 1; 4; 0; :;  ; h; i; g; h; e; r;  ; a; c; c; e; p; t; e; d; ,;  ; e; q; u; a; l; /; i; n; c; o; m; p; a; r; a; b; l; e;  ; r; e; f; u; s; e; d; ,;  ; h; a; n; d; o; f; f;  ; a; c; k; ,;  ; r; e; s; t; a; r; t;  ; n; o; n; -; r; e; v; i; v; a; l; ,;  ; i; d; e; n; t; i; c; a; l; -; b; y; t; e; s;  ; i; d; e; m; p; o; t; e; n; c; e; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R050 — INDETERMINATE / UNKNOWN
- BRC: 207 1Color Wallet Module
- Requirement: On processing request wallet MUST obtain authenticated evidence exact tx is latest accepted (binding network, ordered outpoints, prev+replacement txids, sequence vector, processor identities, validity scope); processors MUST agree, retain/recover across restarts, prevent stale/equal conflicts regaining preference; HTTP success/mempool sighting/overlay answer/app assertion insufficient; wallet MUST monitor until finalization. noSend:true MUST honor no-submit (arrangement may exist; returns prepared not accepted; same for signableTransaction; later signAction/sendWith performs acceptance; MUST NOT claim replacement from signature/txid/reference return). Refusal/timeout/conflicting acks/lost coverage MUST explicit-fail the operation (not latest-revision success), preserve exposure, reconcile uncertain outcomes, idempotent retry; valid update refusal != settle older silently; surface failure, MUST NOT finalize stale/credit speculative while unresolved; provider changes preserve latest state/obligations. Released capabilities retained as historical exposure until verified conflict/script bar; lockTime is earliest inclusion not expiry; abort/noSend expiry cancels neither processor duties nor capabilities; cancellation MUST reconcile+preserve+report unestablishable cancellations (local deletion != revocation). On finalization recheck chain/scripts/permissions/assets+agreed latest, then normal processing/admission; MUST NOT silently max sequences/lower lockTime/drop outputs/reuse stale auth to force finality; unspentness conflicts reported without crediting competitors. Fully-signed non-final receipt internalization MUST fail; overlay ack cannot waive finality.
- Rationale: No processor acceptance evidence/monitoring/cancellation reconciliation traced in-tree (sampled). INDETERMINATE.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: A; c; c; e; p; t; a; n; c; e; -; e; v; i; d; e; n; c; e;  ; q; u; a; l; i; f; i; c; a; t; i; o; n; :;  ; s; i; g; n; e; d;  ; p; r; o; c; e; s; s; o; r;  ; a; c; k; s;  ; b; o; u; n; d;  ; t; o;  ; f; a; m; i; l; y; /; s; e; q; u; e; n; c; e; s; ;;  ; t; i; m; e; o; u; t; /; r; e; f; u; s; a; l;  ; e; x; p; l; i; c; i; t; -; f; a; i; l; u; r; e;  ; a; n; d;  ; u; n; c; e; r; t; a; i; n; t; y;  ; r; e; c; o; n; c; i; l; i; a; t; i; o; n;  ; t; e; s; t; s;  ; A; .; 1; 3; 6; -; A; .; 1; 4; 1; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R051 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: internalizeAction uses basket insertion with per-asset basket and insertionRemittance.customInstructions = strict JSON {version:1,assetId,derivationPrefix,derivationSuffix,senderIdentityKey}+optional profileData (no extra members; deploy receipt assetId ISSUE for derivation, actual ID/basket from completed tx; wallet-selected root; unknown/duplicate/missing MUST fail; wrong basket MUST fail not reclassify — own issuance uses automatic final-ID assignment; paymentRemittance ordinary sats remains BRC-29). customInstructions MUST fit BRC-100 1000 UTF-8 bytes except supported BRC-209/attested larger limit applied BEFORE ordinary length rejection (naming basket alone insufficient); initially bound all p color receipt strings 16MiB each+aggregate per call, then authenticate profile+enforce applicable limit before accepting any output (lower host limit explicit); other basket/binary limits unchanged. tokenProofs/proof URLs/references are NOT receipt members (MUST reject not ignore); receipts get historical admission via lookup or independently verified BRC-176 lineage (fetched/cached same exact asset/subject/completeness/chain checks; cache != validation; insufficient evidence fails); baseline current membership required unless declared attested replacement; profiles may use profileData carrier without changing tx (BRC-176 packet MUST NOT be smuggled via tx/stripped as Atomic BEEF).
- Rationale: Receipt *budget* layer exists for BRC-209/ordinary rows, but internalizeAction color routing (customInstructions JSON, ISSUE deploy receipts, wrong-basket failure, tokenProofs-in-receipt rejection, scoped 16MiB attested exception before 1000-byte rejection) is not in a traced module path; attested receipts would fall in OtherColor's 1000-byte cap (stricter than spec). PARTIAL.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: R; e; c; e; i; p; t;  ; i; n; s; t; r; u; c; t; i; o; n;  ; t; e; s; t; s;  ; A; .; 7; 7; -; A; .; 8; 6; /; A; .; 1; 1; 5; -; A; .; 1; 1; 8; :;  ; w; r; o; n; g;  ; b; a; s; k; e; t; /; d; e; r; i; v; a; t; i; o; n; ,;  ; e; m; b; e; d; d; e; d;  ; p; r; o; o; f; s;  ; r; e; j; e; c; t; e; d; ,;  ; 1; 0; 0; 0;  ; v; s;  ; a; t; t; e; s; t; e; d; /; 2; 0; 9;  ; s; c; o; p; e; d;  ; l; i; m; i; t; s; ,;  ; U; T; F; -; 8;  ; a; g; g; r; e; g; a; t; e;  ; b; o; u; n; d;  ; p; r; e; -; m; o; d; u; l; e; -; u; s; e; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R052 — INDETERMINATE / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: Subject to declared evidence replacement, before accepting receipt wallet MUST validate complete scripts, source evidence, foreign-input authentication, historical topical admission of consumed inputs, per-asset amount/authority rules, control of each custody output; MUST NOT demand current unspentness of already-consumed receipt inputs. Same checks for foreign inputs in createAction + prospective owned outputs in signing accounting. Candidate output not yet admitted vis-à-vis completion+overlay: MUST NOT add to spendable balance before receipt admission; received outpoint itself MUST already appear admitted+unspent in spendability lookup (baseline); internalization MUST NOT silently submit absent tx to pass; missing admission MUST reject (sender/flow submits first). Wallet-created completed consensus-final actions MUST submit to every involved topic + record actual per-topic results (noSend/partial defer; coordinated non-final may submit to processors deferring final credit; deployments follow tm_color bootstrap; one topic's admission != another's; credit only after ALL required admission); Bitcoin-complete-but-overlay-failed records actual pending/error without claiming reversal; retries idempotent; partial/non-final cannot internalize as completed receipts.
- Rationale: Historical-vs-current admission distinction and submit-per-topic credit gating were not traced in a BRC-207 internalizeAction path (color207 has no internalize method; wallet_assets validates budgets/declarations only). INDETERMINATE for the full obligation; budget layer partial under R051.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: I; n; t; e; r; n; a; l; i; z; e;  ; m; a; t; r; i; x;  ; A; .; 7; 7; -; A; .; 8; 6; /; A; .; 1; 1; 7; -; A; .; 1; 1; 8; /; A; .; 1; 2; 7; :;  ; a; b; s; e; n; t;  ; o; v; e; r; l; a; y;  ; r; e; j; e; c; t; s;  ; w; i; t; h; o; u; t;  ; s; i; l; e; n; t;  ; s; u; b; m; i; t; ;;  ; w; r; o; n; g;  ; b; a; s; k; e; t; /; d; e; r; i; v; a; t; i; o; n; ;;  ; n; o; n; -; f; i; n; a; l;  ; r; e; c; e; i; p; t;  ; f; a; i; l; s; ;;  ; i; d; e; m; p; o; t; e; n; t;  ; r; e; t; r; y; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R053 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: Optional BRC-205 attribute brc207-color=4 means wallet implements this revision's required-profile contract, scoped receipt limits and color protocol/basket/plan rules (earlier values don't establish support; BRC-209/attested remain optional profiles; default-attested implementers incl. all trust modes MAY add brc207-color-attested=1); JSON/plan version stays 1 (capability revision != serialization version). Encoding/single-occurrence/bounds per BRC-205; unknown values ignored as unsupported; MAY omit for privacy/locked/bounds (omission != non-support); presence is snapshot not authorization/proof/negotiation; MUST contain no balances/grants/inventory/history; doesn't enumerate profiles (exact support checked per operation, unsupported fails); consumers SHOULD refresh per connection and MUST discard cached on provider/account change/disconnect; every call rechecks support+permissions; BRC-205 extended-string config required before emission (legacy base-only); BRC-185 independent; MUST independently adopt BRC-205 before using attribute (spec asserts no adoption).
- Rationale: Attribute parsing/gating is genuinely implemented and fixture-backed for discovery negatives, matching A.01-A.03 projections. Tension: op48 method 0 returns revision byte 4 whenever the supplied version validates with =4, while the implementation is a documented subset that 'does not entitle a wallet to advertise revision 4' and capability-evidence claims only delivered-bounded scope with 'No ... revision 4 compliance claim'. A host must therefore not present =4 for this adapter; the Bend gate itself cannot know. Refresh/discard-on-change and emission configuration are host behaviors not traced. PARTIAL.
- Counterexample (hypothetical): Hypothetical: a host presenting brc207-color=4 to op48 method 0 receives revision byte 4 (wallet_bridge color_guard:3300) although required-profile/plan/receipt-limit rules are unimplemented in the subset — spec defines 4 as implementing them (1495-1497). Reachability depends on host misuse; consumers docs warn against it, so not scored VIOLATED.
- Recommended: C; a; p; a; b; i; l; i; t; y;  ; t; e; s; t; s; :;  ; =; 4;  ; o; n; l; y;  ; a; d; v; e; r; t; i; s; e; d;  ; b; y;  ; f; u; l; l; -; m; o; d; u; l; e;  ; w; a; l; l; e; t; s; ;;  ; o; m; i; s; s; i; o; n; /; u; n; k; n; o; w; n; /; d; u; p; l; i; c; a; t; e;  ; h; a; n; d; l; i; n; g;  ; p; e; r;  ; s; u; r; f; a; c; e; ;;  ; c; a; c; h; e;  ; i; n; v; a; l; i; d; a; t; i; o; n;  ; o; n;  ; a; c; c; o; u; n; t; /; p; r; o; v; i; d; e; r;  ; c; h; a; n; g; e; ;;  ; a; t; t; e; s; t; e; d; =; 1;  ; o; n; l; y;  ; w; i; t; h;  ; a; l; l;  ; t; r; u; s; t;  ; m; o; d; e; s; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R054 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: Module supports BRC-161/162 only (no assumption of p mandala drafts/BTMS/generic keys/other basket profiles; migration/recovery out of scope). Application MUST NOT strip reserved prefix or fall back to generic signing when module unavailable; no software/deployment/live conformance asserted by spec. Overlay trust is explicit+independent of SPV/consensus (current answer != future availability; commitments/scripts establish completion constraints; metadata/permissions/partial refs cannot change them); trusted module code retains keys+validates facts for policy/presentation; foreign scripts keep composability without internal signing access.
- Rationale: No generic-signing fallback for color identifiers was found on traced paths (fail-closed/unsupported instead). Full boundary enforcement (prefix-stripping attempts reaching generic engine, foreign-script key isolation in module dispatch) depends on the missing general dispatch assessed in R020/R037. PARTIAL.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: F; a; l; l; b; a; c; k;  ; n; e; g; a; t; i; v; e; s; :;  ; s; t; r; i; p; p; e; d; -; p; r; e; f; i; x;  ; a; n; d;  ; a; p; p; -; i; n; s; t; a; l; l; e; d; -; h; a; n; d; l; e; r;  ; a; t; t; e; m; p; t; s;  ; m; u; s; t;  ; f; a; i; l;  ; o; n;  ; e; v; e; r; y;  ; s; u; r; f; a; c; e;  ; (; A; .; 0; 8; ); .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R055 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: Unless a case selects a required evidence profile, cases+Appendices A-B exercise baseline overlay admission (Appendix C = attested replacement; exceptions never for undeclared assets). Table requires: matching sender/recipient derivation; finalized deploy basket+ISSUE key; mixed-encoding one-account with BRC-162 generated outputs; unresolved/substituted/missing-overlay fail without signing/credit; opaque non-map payload handling; 2-sat-carrier/36-byte legacy service parity; known topic rejection refuses every controlled signature; foreign provenance reconstruction; split/merge/burn/mint/authority exactness; multi-leg swaps; selection/change+fixed positions; partial-offer pending/commitment accuracy; all sighash families preimage correctness + SINGLE-absent rejection; mixed allocation arithmetic+consent; foreign-script validation; required-profile enforcement across encodings; contract-resource authorization; internalize-absent-overlay rejection; retry/concurrency/abort/noSend shared reservations; inventory/balance exactness; coordinated replacement-or-explicit-failure; receipt bounds; omitted/stale capability handling without generic fallback.
- Rationale: Only the A.01/A.02/A.04/A.05/A.09/A.14 projections (+negatives) are retained as executed-shape fixtures in capability-evidence; the conformance table as a whole (most rows) has no executed wallet-surface evidence in-tree. PARTIAL.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: E; x; e; c; u; t; e;  ; c; o; n; f; o; r; m; a; n; c; e; -; t; a; b; l; e;  ; r; o; w; s;  ; a; s;  ; w; a; l; l; e; t; -; s; u; r; f; a; c; e;  ; f; i; x; t; u; r; e; s; ;;  ; r; e; t; a; i; n;  ; p; e; r; -; r; o; w;  ; e; x; e; c; u; t; i; o; n;  ; r; e; c; o; r; d; s;  ; b; e; f; o; r; e;  ; u; p; g; r; a; d; i; n; g;  ; a; n; y;  ; v; e; r; d; i; c; t; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R056 — INDETERMINATE / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: Examples use BRC-100 CWI JSON substrate (transport fields not method params; authenticated browser source/origin supply caller identity — caller originator cannot impersonate; other substrates carry same args/results with own framing). Error codes illustrative (1 general,2 unsupported,6 invalid,7 insufficient); conformance = stated failure+no unauthorized side effects, not wording/new registry; UI/fee/nonce/reference wallet choices; shown bytes one valid outcome, user-visible facts+validation outcomes required; amounts integer units unless stated. Fresh fixture state per case; synthetic txs never submit live; initial sources prevalidated with coinbase anchors from height 100000 matured at tip 100200 in controlled tracker+authoritative store — harness MUST supply trusted anchor state (raw txs alone are not SPV proofs; production must verify real chain evidence); txid-only BEEF resolves only via authoritative fixture store (removal cases fail); BRC-176 packets retain source bodies. Test roots 11/22/33 public, anyone=1; ISSUE tuple/suffix conventions; explicit-input cases include fixture unlocks (receiving wallet still checks permissions+final action; no app access to protected keys shown); successful createAction defaults version1/locktime0/final sequences/shown order/10-sat fee unless stated; normal processing succeeds on Bitcoin+overlays unless stated; success never asserts mining finality.
- Rationale: Appendix A is a CWI-JSON fixture contract. BendBSV's reachable color207 surface is a trusted byte-field adapter (host-decoded), and no CWI wallet implementing color plans was found; A.0's harness/trust-anchor duties therefore cannot be confirmed as satisfied by a production path. INDETERMINATE for A.0-as-implemented; the fixture *specification* itself is clear.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: B; u; i; l; d; /; r; u; n;  ; A; .; 0;  ; h; a; r; n; e; s; s;  ; w; i; t; h;  ; a; u; t; h; o; r; i; t; a; t; i; v; e;  ; f; i; x; t; u; r; e;  ; s; t; o; r; e;  ; +;  ; t; r; a; c; k; e; r;  ; a; t; t; e; s; t; a; t; i; o; n; s; ;;  ; k; e; e; p;  ; s; y; n; t; h; e; t; i; c;  ; m; a; t; e; r; i; a; l;  ; t; e; s; t; -; o; n; l; y; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R057 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: A.01 capability discovery; A.02 omitted capability; A.03 unrecognized metadata; A.04 original deploy (ISSUE) key; A.05 counterparty ownership; A.06 privileged root selection; A.07 reject alternate identifier spellings; A.08 wallet without module; A.09 per-asset inventory; A.10 authority inventory; A.11 relinquishing tracking preserves key protection; A.12 auxiliary cryptography unavailable; A.13 digest is not spend authorization — each as complete CWI request/response with required validation outcomes (grouped; see R018-R023/R053 for obligations).
- Rationale: Coverage sampled: headings/premises for A.01-A.13 read via full heading scan plus fixtures for the six projected cases; A.03/A.06/A.08/A.10-A.13 outcomes rely on generic/extension behaviors (privileged selection, authority inventory, relinquish, aux rejection, digest-not-auth) not demonstrated as color-module CWI paths. PARTIAL.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: E; x; e; c; u; t; e;  ; A; .; 0; 1; -; A; .; 1; 3;  ; a; s;  ; C; W; I;  ; w; a; l; l; e; t;  ; f; i; x; t; u; r; e; s;  ; i; n; c; l; .;  ; p; r; i; v; i; l; e; g; e; d;  ; r; o; o; t; ,;  ; a; u; t; h; o; r; i; t; y; -; o; n; l; y;  ; i; n; v; e; n; t; o; r; y; ,;  ; r; e; l; i; n; q; u; i; s; h; -; p; r; e; s; e; r; v; e; s; -; k; e; y; s; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R058 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: A.14 automatic selection/change/signing; A.15 explicit managed input+remittance; A.16 current overlay answer+provider trust; A.17 absent current overlay membership; A.18 conflicting trusted providers; A.19 unavailable overlay; A.20 explicit input needs no topic hint; A.21 plan cannot select lookup service URL; A.22 known transactions cannot hide tokens; A.23 unresolved txid-only source; A.24 insufficient eligible token balance; A.25 insufficient satoshi funding; A.26 user declines final action; A.27 no silent permission escalation (grouped; obligations in R024/R025/R028/R041/R044).
- Rationale: Sampled coverage: A.14 is the one projected case with a Bend implementation (fixed layout); A.15-A.27 (explicit inputs, provider disagreement/unavailability, no-hint/no-URL, unresolved/insufficient/decline/escalation) depend on general wallet dispatch + host provider policy not traced as color CWI paths. PARTIAL.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: W; a; l; l; e; t; -; s; u; r; f; a; c; e;  ; e; x; e; c; u; t; i; o; n;  ; o; f;  ; A; .; 1; 5; -; A; .; 2; 7;  ; i; n; c; l; .;  ; c; o; n; f; l; i; c; t; i; n; g; -; p; r; o; v; i; d; e; r;  ; a; n; d;  ; d; e; c; l; i; n; e; /; n; o; -; e; s; c; a; l; a; t; i; o; n;  ; c; o; n; s; e; n; t;  ; c; h; e; c; k; s; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R059 — INDETERMINATE / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: A.28 fixed-supply issuance; A.29 authority issuance; A.30 mint+retain authority; A.31 split authority; A.32 combine authority; A.33 transfer authority; A.34 end authority; A.35 explicit value burn; A.36 transfer declaration cannot authorize burn; A.37 over-output value transition; A.38 exact uint64+display decimals; A.39 deploy at invalid output position; A.40 receive legacy supply+spend in binary form (grouped; obligations in R002/R029-R031/R043).
- Rationale: Sampled coverage: headings/premises scanned; token-op semantics exist in validator/codec layers, but issuance/authority/burn wallet operations (plan declarations, consent per operation, deploy position, legacy receive+ binary spend A.40) have no traced BRC-207 dispatch (color207 rejects authority/payload cases). INDETERMINATE — sampled, not byte-verified per example.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: E; x; e; c; u; t; e;  ; A; .; 2; 8; -; A; .; 4; 0;  ; t; h; r; o; u; g; h;  ; w; a; l; l; e; t;  ; c; r; e; a; t; e; A; c; t; i; o; n; /; i; n; t; e; r; n; a; l; i; z; e;  ; i; n; c; l; .;  ; i; n; v; a; l; i; d;  ; d; e; p; l; o; y;  ; p; o; s; i; t; i; o; n;  ; a; n; d;  ; l; e; g; a; c; y; -; t; o; -; b; i; n; a; r; y;  ; s; p; e; n; d; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R060 — INDETERMINATE / UNKNOWN
- BRC: 207 1Color Wallet Module
- Requirement: A.41 two-asset swap; A.42 three-asset composable swap; A.43 sell tokens for satoshis; A.44 buy tokens with satoshis; A.45 foreign script input valid execution; A.46 invalid provided foreign unlocking script; A.47 create offer before other party signs; A.48 complete pending swap; A.49 counterparty input spent before completion; A.50 reject invalid completion script; A.51 previously committed fields cannot change silently (grouped; R032/R040/R041/R044/R045).
- Rationale: Sampled coverage (headings/premises). No multi-asset swap/foreign-script offer flow traced in color wallet paths; generic BRC-100 actions + protected batches are adjacent but not this module behavior. INDETERMINATE.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: S; w; a; p; /; o; f; f; e; r;  ; s; u; i; t; e;  ; A; .; 4; 1; -; A; .; 5; 1;  ; e; x; e; c; u; t; e; d;  ; w; i; t; h;  ; c; o; m; m; i; t; m; e; n; t;  ; +;  ; c; o; m; p; l; e; t; i; o; n; -; r; e; v; a; l; i; d; a; t; i; o; n;  ; a; s; s; e; r; t; i; o; n; s; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R061 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: A.52 ALL; A.53 NONE; A.54 SINGLE; A.55 ALL|ANYONECANPAY; A.56 NONE|ANYONECANPAY; A.57 SINGLE|ANYONECANPAY; A.58 verify against tx digest; A.59 invalid consensus signature context; A.60 derivation selector must match source; A.61 preserve exact composable positions (grouped; R037-R039).
- Rationale: Sampled coverage: A.52 premise/envelope read; remaining examples grouped by heading. Generic digest primitives plausibly cover the computations, but color envelope signing per mode (incl. SINGLE-absent refusal A.54/A.57-adjacent, selector matching A.60, position preservation A.61) is not implemented in traced dispatch. PARTIAL.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: M; o; d; e; -; b; y; -; m; o; d; e;  ; e; x; e; c; u; t; e; d;  ; v; e; c; t; o; r; s;  ; t; h; r; o; u; g; h;  ; c; r; e; a; t; e; S; i; g; n; a; t; u; r; e;  ; +;  ; m; a; n; a; g; e; d;  ; s; i; g; n; i; n; g;  ; w; i; t; h;  ; i; d; e; n; t; i; c; a; l;  ; d; e; c; i; s; i; o; n; s;  ; (; c; f; .;  ; B; 3; 0; -; B; 3; 8; ); .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R062 — INDETERMINATE / UNKNOWN
- BRC: 207 1Color Wallet Module
- Requirement: A.62 unsatisfiable output positions; A.63 plan chunks interleaved/out-of-order; A.64 duplicate plan chunk; A.65 missing plan chunk; A.66 duplicate JSON members; A.67 caller-supplied service URL not envelope field; A.68 invalid byte-array elements; A.69 malformed UTF-8; A.70 count overflow before allocation; A.71 metadata integers not booleans; A.72 complete locally without sending (grouped; R034-R036/R042).
- Rationale: Sampled coverage. No plan/metadata parser traced to execute these negatives (see R034-R036/R042). INDETERMINATE.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: P; a; r; s; e; r;  ; n; e; g; a; t; i; v; e; s;  ; A; .; 6; 2; -; A; .; 7; 2;  ; a; t;  ; w; a; l; l; e; t;  ; b; o; u; n; d; a; r; y;  ; w; i; t; h;  ; f; a; i; l; -; b; e; f; o; r; e; -; a; l; l; o; c; a; t; i; o; n; /; s; i; g; n; i; n; g;  ; a; s; s; e; r; t; i; o; n; s; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R063 — INDETERMINATE / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: A.73 send previously prepared action; A.74 abort after releasing signature; A.75 concurrent action cannot reuse reserved input; A.76 retry completed pending reference; A.77 internalize admitted swap receipt; A.78 historical admission differs from current spendability; A.79 internalization never silently submits; A.80 wrong receipt basket; A.81 wrong receipt derivation; A.82 internalize completed deploy authority; A.83 idempotent receipt retry; A.84 receipt instructions reject embedded proofs; A.85 wallet-held lineage with current receipt admission; A.86 foreign destination not wallet credit; A.87 duplicate explicit input does not duplicate value; A.88 declared asset set must equal transaction; A.89 signature override must name consumed managed input; A.90 action-label queries retain matching; A.91 send to arbitrary foreign locking script; A.92 executed OP_CODESEPARATOR determines scriptCode; A.93 missing branch material prevents preimage decision; A.94 direct signature for committed partial swap (grouped; R032/R045/R051/R052).
- Rationale: Sampled coverage (headings/premises). Generic action lifecycle (prepare/sign/abort/internalize in BRC-100 engine + JS wallet) is adjacent and was audited under BRC-100, but color-specific reservation sharing, receipt admission distinctions, CODESEPARATOR/foreign-destination rules in module dispatch were not traced. INDETERMINATE.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: L; i; f; e; c; y; c; l; e;  ; s; u; i; t; e;  ; A; .; 7; 3; -; A; .; 9; 4;  ; t; h; r; o; u; g; h;  ; c; o; l; o; r;  ; d; i; s; p; a; t; c; h; :;  ; r; e; s; e; r; v; a; t; i; o; n;  ; r; e; u; s; e; ,;  ; s; i; l; e; n; t; -; s; u; b; m; i; t; ,;  ; w; r; o; n; g;  ; b; a; s; k; e; t; /; d; e; r; i; v; a; t; i; o; n; ,;  ; e; m; b; e; d; d; e; d; -; p; r; o; o; f;  ; r; e; j; e; c; t; i; o; n; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R064 — INDETERMINATE / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: A.95 decline unguaranteed swap; A.96 conditional consideration with verified remedy; A.97 legacy mint authorized by authority; A.98 authority does not fund legacy transfers; A.99 legacy burn output cannot enter value custody; A.100 lookup results must match requested outpoints; A.101 documented lower host resource limit; A.102 Bitcoin processing succeeds but overlay fails (grouped; R029/R030/R040/R041).
- Rationale: Sampled coverage. Legacy mint/burn custody rules are validator-adjacent, but swap-guarantee declines, lookup exact-matching in wallet dispatch, lower-host-limit explicit errors, and Bitcoin-ok/overlay-fail recording were not traced end-to-end. INDETERMINATE.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: A; .; 9; 5; -; A; .; 1; 0; 2;  ; e; x; e; c; u; t; e; d; :;  ; r; e; m; e; d; y; -; v; e; r; i; f; i; e; d;  ; c; o; n; d; i; t; i; o; n; a; l;  ; s; i; g; n;  ; v; s;  ; d; e; c; l; i; n; e; ;;  ; a; u; t; h; o; r; i; t; y; -; n; o; t; -; f; u; n; d; i; n; g; -; l; e; g; a; c; y; ;;  ; b; u; r; n; -; n; o; t; -; c; u; s; t; o; d; i; e; d; ;;  ; o; v; e; r; l; a; y; -; f; a; i; l;  ; p; e; n; d; i; n; g;  ; s; t; a; t; e; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R065 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: A.103 managed-only two-phase action; A.104 process managed-only pending action; A.105 discover multiple assets without knowing IDs; A.106 discover authority-only asset on next page; A.107 BRC-112 token-unit balance; A.108 authority balance is capability count; A.109 reserved value excluded from available; A.110 numeric summary of uint64 max over JSON; A.111 numeric balance at JS exact boundary; A.112 aggregate >uint64 succeeds; A.113 binary transport cannot carry numeric balance; A.114 reject reversed balance prefix (grouped; R021-R023/R045).
- Rationale: Sampled coverage. Generic balance machinery and BRC-100 two-phase lifecycle are adjacent, but color discovery pagination (authority-only next page), managed-only resume, and numeric-boundary placement in color views were not traced. PARTIAL via generic primitives.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: D; i; s; c; o; v; e; r; y; /; b; a; l; a; n; c; e;  ; s; u; i; t; e;  ; A; .; 1; 0; 3; -; A; .; 1; 1; 4; :;  ; p; a; g; i; n; a; t; i; o; n;  ; a; u; t; h; o; r; i; t; y; -; o; n; l; y; ,;  ; r; e; s; e; r; v; e; d;  ; e; x; c; l; u; s; i; o; n; ,;  ; J; S; O; N; /; b; i; n; a; r; y;  ; u; i; n; t; 6; 4;  ; b; o; u; n; d; a; r; i; e; s; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R066 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: A.115 discovery permission required; A.116 receipt UTF-8 bound enforced before module use; A.117 pending admission visible without spendable credit; A.118 cached proof with wrong scope cannot justify receipt (grouped; R007/R022/R051/R052).
- Rationale: Sampled coverage. Budget charging exists in wallet_assets (209/ordinary rows); discovery-permission gating, pending-visible-not-spendable presentation, and cached-proof scope checks in module dispatch were not traced. PARTIAL.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: A; .; 1; 1; 5; -; A; .; 1; 1; 8;  ; e; x; e; c; u; t; e; d; :;  ; p; e; r; m; i; s; s; i; o; n; l; e; s; s;  ; d; i; s; c; o; v; e; r; y;  ; d; e; n; i; e; d; ,;  ; b; o; u; n; d; -; b; e; f; o; r; e; -; u; s; e; ,;  ; p; e; n; d; i; n; g;  ; v; i; s; i; b; i; l; i; t; y; ,;  ; w; r; o; n; g; -; s; c; o; p; e;  ; c; a; c; h; e; d;  ; p; r; o; o; f;  ; r; e; j; e; c; t; e; d; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R067 — INDETERMINATE / UNKNOWN
- BRC: 207 1Color Wallet Module
- Requirement: A.119 height-constrained auction offer; A.120 revise sequence+regenerate signatures; A.121 reject stale signature on sequence update; A.122 do not process signed non-final bid as settled; A.123 higher bid is new authorized context; A.124 all-final sequences bypass future lockTime; A.125 settle after lock height+admit token leg; A.126 earlier bid consumes named token input; A.127 reject internalization of fully-signed non-final receipt; A.128 abort does not expire auction signature; A.129 bootstrap issuance via shared discovery topic; A.130 discovery succeeds but no per-asset provider; A.131 discovery admission insufficient for incoming receipt; A.132 non-P balance wire compatibility; A.133 P-basket balance resource exhaustion fails explicitly; A.134 processor coordination required before partial offer; A.135 accept higher sequence via coordinated processors; A.136 valid revision refused by processor is explicit failure; A.137 timeout leaves acceptance uncertain; A.138 older revision cannot revive after restart; A.139 identical accepted bytes idempotent resubmission; A.140 cancellation requires processor reconciliation (grouped; R046-R050/R027).
- Rationale: Sampled coverage (A.119 premise read; headings for remainder). No auction/processor/bootstrap implementation traced in-tree (see R027/R046-R050). INDETERMINATE.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: H; o; s; t; -; q; u; a; l; i; f; i; e; d;  ; a; u; c; t; i; o; n;  ; s; u; i; t; e;  ; w; i; t; h;  ; r; e; a; l;  ; p; r; o; c; e; s; s; o; r;  ; a; r; r; a; n; g; e; m; e; n; t;  ; +;  ; r; e; s; t; a; r; t; /; c; a; n; c; e; l; l; a; t; i; o; n;  ; r; e; c; o; n; c; i; l; i; a; t; i; o; n; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R068 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: A.141 overlay answer cannot stand in for processor acceptance; A.141a fixtures for required-profile cases; A.142 unknown required profile; A.143 known ID unsupported version; A.144 advisory data does not acquire authority; A.145 omitting requirements from successor cannot remove them; A.146 successor cannot replace required map; A.147 malformed critical metadata fails wallet processing; A.148 every required profile must be supported; A.149 authorize contract update with unchanged token quantity; A.150 protocol grant does not authorize resource update; A.151 required state cannot be silently dropped; A.152 restricted resources remain discoverable; A.153 restricted resources excluded from available balances; A.154 caller profile data cannot introduce requirement/grant; A.155 no-overlay declaration is not validation bypass; A.156 legacy JSON cannot declare profiles; A.157 declared profile data checked rather than trusted; A.158 required profile data in receipt instructions; A.159 required profile data in action plan (grouped; R003-R007/R016/R017). Note spec numbers two distinct headings A.141 (9308 closing processor series in A.119-A.140 range textually, and 9352 opening this series).
- Rationale: Sampled coverage (headings). Fail-closed fragments exist (209 descriptor in wallet_assets; color-required-profile fixture rejection), but successor-map immutability, advisory-data, contract-update authorization, restricted-resource discovery/balance, and profileData-in-receipt/plan behaviors have no traced module implementation. PARTIAL reflects fail-closed fragments only.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: P; r; o; f; i; l; e;  ; s; e; r; i; e; s;  ; A; .; 1; 4; 1; -; A; .; 1; 5; 9;  ; e; x; e; c; u; t; e; d;  ; p; e; r;  ; s; u; r; f; a; c; e;  ; o; n; c; e;  ; p; r; o; f; i; l; e;  ; d; i; s; p; a; t; c; h;  ; e; x; i; s; t; s; ;;  ; s; u; c; c; e; s; s; o; r;  ; s; u; b; s; t; i; t; u; t; i; o; n;  ; a; n; d;  ; c; a; l; l; e; r; -; i; n; t; r; o; d; u; c; e; d;  ; r; e; q; u; i; r; e; m; e; n; t; s;  ; m; u; s; t;  ; f; a; i; l; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R069 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: B.1 vectors B01-B20: successful rows require exactly listed operation set+consent per positive quantity (omitted/extra fails pre-signing; invalid rows fail regardless of declarations; empty ops don't authorize token action without exact assets entry). Covers exact/implicit-burn transfers, no-authority excess rejection, legacy+binary mixes, explicit+implicit burns, authority binary mint/burn/excess, simultaneous mint+burn, legacy mint combos, equal mint/burn net-zero consent, authority-cannot-fund-legacy-transfer, legacy-mint-only, shared-value double-funding prohibition, authority-free legacy mint rejection, B20 wide aggregate (two uint64-max inputs/outputs exact >uint64 sums; single >uint64 output invalid; independently admissible legacy mint doesn't rescue invalid legacy transfer).
- Rationale: B01/B04-style exact transfers are covered by subset/protected paths; B02 implicit burn, B08-B15 authority allocation, B16 legacy-with-authority rejection, and B20 wide sums under the BRC-207 formula are not demonstrated in a wallet path (onecolor shortcut + protected exactness diverge). PARTIAL.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: E; x; e; c; u; t; e;  ; B; 0; 1; -; B; 2; 0;  ; a; s;  ; p; u; r; e; -; f; u; n; c; t; i; o; n;  ; l; a; w; /; f; i; x; t; u; r; e;  ; v; e; c; t; o; r; s;  ; a; g; a; i; n; s; t;  ; t; h; e;  ; R; 0; 3; 0;  ; f; o; r; m; u; l; a;  ; i; n; c; l; .;  ; o; p; e; r; a; t; i; o; n; -; s; e; t;  ; e; x; a; c; t; n; e; s; s; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R070 — INDETERMINATE / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: B.2 vectors B21-B29: end-one/end-several→authority-end; transfer-one/same-count (incl. controller swaps)→authority-transfer; split-one/net-split→authority-split; combine→authority-combine; unauthorized creation (0→1) rejects; absent capability (0→0) takes no op (asserted op extra fails). Fixed/authority deploy is sole deploy op (BRC-162 deploy at output 0, genesis not charged as existing-asset transfer/mint; BRC-161 deploy per its position; binary precedence over embedded legacy text — no second amount/op); assets independent (A surplus cannot cover B deficit); authority op in addition to positive value ops; counts never become numeric value.
- Rationale: Sampled assessment: authority roles parse, but B.2 count classification/operation-exactness has no traced wallet implementation. INDETERMINATE (primitives only).
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: B; 2; 1; -; B; 2; 9;  ; e; x; e; c; u; t; e; d;  ; a; g; a; i; n; s; t;  ; a; n;  ; a; u; t; h; o; r; i; t; y;  ; c; l; a; s; s; i; f; i; e; r;  ; +;  ; d; e; p; l; o; y; -; p; o; s; i; t; i; o; n;  ; p; r; e; c; e; d; e; n; c; e;  ; t; e; s; t; s; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R071 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: B.3: direct+managed signing MUST agree accept/reject; rejection releases no signature/capability. B30-B35 SINGLE matched/absent (BIP143+Chronicle, ±ANYONECANPAY: absent rejects even with zero hashOutputs; Chronicle absent = constant-1 digest, never permissible vector; signed message always from selected algorithm never caller digest). B36 NONE may sign only under unilateral-disposition/verified-safeguard authorization. B37-B38 ALL|ANYONECANPAY conditional swap rejects without verified remedy, may sign with wallet-verified remedy (remedy outside BRC). B39 no-hint derivation; B40 inputTopics rejects as unknown v1; B41 differing wallet policies each fail/proceed per own config; B42 issuer-convention mismatch: no counterparty-acceptance promise, apply own policy pre-release; B43 stale/disagreeing evidence rejects pre-signing (old proof no substitute); B44 delayed actor bounded by authorized disposition/remedy else reject initial release; B45 one party's signature cannot spend/invalidate another's input/asset. Provider/facilitator/negotiation/participation/conventions/remedies remain ecosystem choices.
- Rationale: Digest primitives exist; B.3's accept/reject agreement between direct and managed color signing, SINGLE-absent refusals, hint rejection, and policy/evidence boundaries are not demonstrated in module dispatch (see R038-R041). PARTIAL.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: E; x; e; c; u; t; e;  ; B; 3; 0; -; B; 4; 5;  ; t; h; r; o; u; g; h;  ; b; o; t; h;  ; d; i; r; e; c; t;  ; e; n; v; e; l; o; p; e;  ; a; n; d;  ; m; a; n; a; g; e; d;  ; a; c; t; i; o; n;  ; s; i; g; n; i; n; g; ;;  ; a; s; s; e; r; t;  ; n; o;  ; c; a; p; a; b; i; l; i; t; y;  ; r; e; l; e; a; s; e; d;  ; o; n;  ; r; e; j; e; c; t; s; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R072 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: C.0 scope: authenticated binary deploy with attested v1+stated params; unstated Bitcoin/script/custody/consent/companion checks succeed; signature-only vector provides no deploy/tx/SPV evidence and alone cannot justify acceptance. Exact vector: signer identity, invoice 2-color admission attestation-1, HMAC tweak, derived child pubkey, SHA-256 digest; message 1color-admit:v1:tm_color_<asset>:<txid>:0,2; JSON attestation {txid,outputs:[0,2],signer,signature DER}; high-S twin equally valid; both verify with derived child, neither against raw identity; reordering/removing output/changing topic/keyID 2/newline fails; unsorted outputs reject even if separately signed; BRC-175 retained raw-key negative must fail this construction.
- Rationale: C.0 read in full. The exact C.0 vector (test key 5555) was NOT executed/verifiable this audit (no executions allowed/performed); offline_swaps verifies against a supplied pubkey, so derived-child binding to the C.0 child remains caller responsibility in traced code. PARTIAL, sampled-vector honestly not claimed executed.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: E; x; e; c; u; t; e;  ; C; .; 0;  ; l; o; w; /; h; i; g; h; -; S;  ; +;  ; t; a; m; p; e; r;  ; n; e; g; a; t; i; v; e; s;  ; t; h; r; o; u; g; h;  ; t; h; e;  ; B; R; C; -; 2; 0; 7;  ; a; t; t; e; s; t; e; d;  ; v; e; r; i; f; i; e; r;  ; w; i; t; h;  ; d; e; r; i; v; e; d; -; c; h; i; l; d;  ; b; i; n; d; i; n; g; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R073 — INDETERMINATE / UNKNOWN
- BRC: 207 1Color Wallet Module
- Requirement: C.1 cases C01-C39 (users' BRC-189 identities P/Q, outsider R; P(X)=valid attestation): default may accept offline; undeclared asset keeps baseline (C02); inherited deploy policy applies (C03), downstream substitution rejects (C04); bad schema rejects pre-signing (C05); any/same/all/identity coverage incl. distributed/missing/empty/same-fail/succeed/all-fail/succeed/fixed/wrong-key/no-inflation (C06-C15); concurrent trust change reevaluates (C16), later loss restricts future only (C17), fixed identity membership-irrelevant (C18); diamond memoize-valid (C19), competing branches reject (C20), omitted branch rejects despite quantity (C21), mined-only fails token coverage (C22), attested-only without Bitcoin evidence rejects (C23), partial output list never covers other outputs (C24), no quantity bypass (C25), authority branch validated (C26), anchor consumed in-graph is normal (C27), known conflict defeats (C28), ISSUE empty-leaf construct/sign but no credit/anchor pre-attestation (C29), deploy receipt ISSUE-derivation+resolved evidence (C30), multi-asset/mixed-policy independence (C31), attested+209 composition per-asset, both-on-one fails (C32), incomplete signatures pending-only (C33), non-final auction processor rules not waived (C34), companion needs reject (C35), duplicate/malformed reject pre-signing/persistence/submission (C36), 16MiB explicit bounds (C37), alternate evidenceProfile uses companion carrier no default fallback (C38), invalid delegation rejects, URI != code authority (C39).
- Rationale: C.1 read in full; no attested-profile implementation traced to execute any C-case (see R008-R014). INDETERMINATE — fixture specification is precise, implementation evidence absent in sampled wallet paths.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: I; m; p; l; e; m; e; n; t;  ; a; t; t; e; s; t; e; d;  ; v; e; r; i; f; i; e; r; +; f; r; o; n; t; i; e; r;  ; a; n; d;  ; e; x; e; c; u; t; e;  ; C; 0; 1; -; C; 3; 9;  ; a; s;  ; r; e; t; a; i; n; e; d;  ; f; i; x; t; u; r; e; s; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R074 — INDETERMINATE / UNKNOWN
- BRC: 207 1Color Wallet Module
- Requirement: C.2 cases C40-C56: accepted offline persists once with color_offline+deferred presentation, no implicit broadcast (C40); reserve+extend without double-count, forward ancestor/submission/lifecycle data (C41); missing companion settlement data rejects (C42); protected never-lifecycle verified+policy-applied, shown as sender disposition not finality (C43); missing lifecycle fails protected delivery, bundle/display cannot assert never (C44); forged/changed lifecycle (incl. edited deadline) rejects, children cannot reset timers/rewrite ancestors (C45); finite mixed roots evaluated in own units, either expiry blocks descendants (C46); restart recovers durable bytes/reservations/exposure, lease expiry never frees signed inputs (C47); explicit batch send validates ancestor closure first (C48); known bad closure fails pre-publish (C49); partial settlement keeps per-txid outcomes, no rollback of published members (C50); uncertain submission retains exposure, reconcile+idempotent retry, no replacement payment (C51); negative ack on never keeps permanently sent (C52); delayed finite send past deadline handled by reclaim rules (C53); settled graph removes color_offline only for eligible outputs (C54); final refusal removes credit, retains evidence/exposure, no goods recovery (C55); untimed attestation age cannot be claimed (C56).
- Rationale: C.2 read in full; BRC-177 protected lifecycles exist in JS wallet for sender batches (adjacent, sampled under R013) but attested-graph lifecycle/settlement decisions C40-C56 have no traced implementation. INDETERMINATE.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: P; r; o; t; e; c; t; e; d; -; l; i; f; e; c; y; c; l; e;  ; i; n; t; e; g; r; a; t; i; o; n;  ; t; e; s; t; s;  ; m; a; p; p; e; d;  ; c; a; s; e; -; b; y; -; c; a; s; e;  ; t; o;  ; C; 4; 0; -; C; 5; 6;  ; i; n; c; l; .;  ; r; e; s; t; a; r; t;  ; a; n; d;  ; u; n; c; e; r; t; a; i; n; -; s; u; b; m; i; s; s; i; o; n;  ; r; e; c; o; n; c; i; l; i; a; t; i; o; n; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0207-R075 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 207 1Color Wallet Module
- Requirement: C.3: with BRC-205 metadata enabled + default attested profile + BRC-175 bundles + BRC-177 batches, getVersion may return 'example-1.2.3; brc207-color=4; brc207-color-attested=1; brc175-offline=2; brc177-nosend=2;' disclosing no holdings/granting no permission (omission != non-support; calls still enforce declarations+authorization). Balance fixture: 40 settled + 60 offline unreserved (=100) with 25 reserved excluded; listOutputs p color balance <tag> returns totalOutputs '100' (BRC-112 string encoding in example), outputs []; presentation distinguishes 40 settled vs 60 deferred (scalar = spending capacity); trust reevaluation dropping offline → '40' + restricted state; unestablishable balance → explicit error not guessed sum.
- Rationale: C.3 read in full. Flag naming/discovery gating primitives exist, but emitting =4/=attested=1 requires the full revision/profile (subset explicitly must not advertise 4 — see R053), and the settled/deferred balance presentation has no traced implementation. PARTIAL.
- Counterexample (unknown): No distinguishing counterexample established at the traced production path this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: W; i; r; e;  ; e; x; a; m; p; l; e; s;  ; e; x; e; c; u; t; e; d;  ; o; n; l; y;  ; b; y;  ; a;  ; f; u; l; l; -; m; o; d; u; l; e;  ; w; a; l; l; e; t; ;;  ; b; a; l; a; n; c; e;  ; s; p; l; i; t;  ; p; r; e; s; e; n; t; a; t; i; o; n;  ; +;  ; r; e; e; v; a; l; u; a; t; i; o; n;  ; t; o;  ; '; 4; 0; '; /; r; e; s; t; r; i; c; t; e; d; .
- Beads: bsv-j64p, bsv-j64p.189

## BRC-0209-R001 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 209 1Color Minimal Resource Profile
- Requirement: Profile is optional; unsupported wallets MUST fail rather than use ordinary token handling.
- Rationale: Fail-closed behaviour is sampled on every traced production path (color207 rejects payload-bearing deploys, generic Bend rejects p baskets and >1000-byte insertions, extension and native wallet likewise), so ordinary fallback was not found; but rejection is by omission/hard caps, not by an explicit BRC-209 unsupported-profile check, and no positive 209 path exists.
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R002 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 209 1Color Minimal Resource Profile
- Requirement: Profile identifier is exactly https://brc.dev/209 and its descriptor is exactly {"version":1,"params":null} in the original deploy's req map.
- Rationale: Helper pins the URL bytes and the byte-exact singleton descriptor including null params (repaired from the pre-h1wa.5 no-params model); scope is the closed law plus helper inspection, unreachable from production, and the host must supply the URL/leaf projection.
- Counterexample (historical_repaired): Historical (2026-12-09 spot check): descriptor modelled without null params and bound pinned at the 1665-byte example; both repaired by bsv-h1wa.5 and re-verified independently this audit (descriptor209 bytes, limit 16777216).
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R003 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 209 1Color Minimal Resource Profile
- Requirement: This is one mode, not a collection of independent flags; other versions or parameters fail.
- Rationale: Byte-exact descriptor comparison rejects version 2 / non-null params in the helper (fixture mutations '696f6e01'->'696f6e02' and params mutation expect ResourceUnsupported); no production caller reaches it, and flag-like extra payload members fail via the strict remainder check.
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R004 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 209 1Color Minimal Resource Profile
- Requirement: The declaration MUST be in a BRC-162 binary deploy; BRC-161 JSON cannot select this mode.
- Rationale: Helper requires coin_check to classify output 0 as DeployFixed/DeployAuthority with a payload (binary prefix) before descriptor checks, so a JSON deploy script cannot pass; the 1Color codec itself is payload-opaque, so this depends entirely on the wallet-layer helper being called.
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R005 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 209 1Color Minimal Resource Profile
- Requirement: BRC-162 immutability, strict payload parsing and binary-prefix precedence apply; later outputs cannot introduce the mode for an identifier whose original declaration lacks it, or remove it by omitting payload data.
- Rationale: Hash binding to the original deploy tx and output-0 selection give the helper the original-declaration anchor; immutability across later outputs, conflicting repeated req maps and prefix precedence beyond the first output are not modelled (helper sees one leaf, one deploy tx).
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R006 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 209 1Color Minimal Resource Profile
- Requirement: This profile defines no ext state; its own ext entry MUST be absent.
- Rationale: Payload remainder after the singleton descriptor must be empty or exactly one canonical 'note' text field, so any ext entry (or any other second member) makes resource_payload false and the verdict Unsupported; this is stricter than the text (note is an Appendix-A allowance) and fail-closed.
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R007 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 209 1Color Minimal Resource Profile
- Requirement: Other required profiles remain enforceable including their history/identity/transition requirements; this profile removes only its listed baseline obligations, never another profile's; incompatible requirements fail.
- Rationale: Helper fails closed on any payload beyond singleton (+note), so it never suppresses another profile; but it also cannot *enforce* a second profile alongside 209 on a valid multi-profile payload - it rejects instead. Partial support therefore fails closed (A.11) rather than partially applying.
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R008 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 209 1Color Minimal Resource Profile
- Requirement: For each resolved asset ID in a signature request, action plan or receipt, the caller MUST supply the asset-scoped profileData leaf as exactly {"declarationTx": "<lowercase raw transaction hex>"}.
- Rationale: Typed ResourceDeclaration{profile_url, asset_id, declaration_tx} models exactly one leaf and decide_resource binds url+id+hex, but strict JSON projection (exact single member, no duplicates/extras) is a stated host obligation and no production path builds these records.
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R009 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 209 1Color Minimal Resource Profile
- Requirement: Declaration hex MUST be nonempty, even-length and decode to exactly one complete serialized Bitcoin transaction without trailing bytes.
- Rationale: lower_hex rejects uppercase/non-hex, from_hex rejects odd length (None), and deserialize_checked requires zero remaining bytes; empty hex passes lower_hex alone but cannot reach ResourceOk (txid of empty bytes will not match a real deploy id, and empty bytes fail tx deserialize) - verified by reading all three helpers; fixture expects Malformed for uppercase, odd-truncated, empty and 'zz'.
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Add an explicit nonempty/even-length predicate in declaration_shape and a fixture with asset_id set to the empty-tx hash to pin the indirect rejection.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R010 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 209 1Color Minimal Resource Profile
- Requirement: The wallet MUST compute the transaction ID from the exact supplied serialized bytes, without normalization, and match the asset ID's TXID component.
- Rationale: declaration_bytes computes reverse(double-SHA256(exact decoded bytes))+'_0' by string equality; this audit independently recomputed the Appendix A declaration txid (c7d0..._0) and matched both spec text and fixture; one-byte mutation fixture expects Malformed.
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R011 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 209 1Color Minimal Resource Profile
- Requirement: The wallet MUST select the asset ID's actual output and require a BRC-162 binary deploy at index 0, validating its prefix and syntactic quantity/role rules.
- Rationale: deployment() takes the first output only (index 0 by construction) and resource_coin requires DeployFixed or DeployAuthority with payload via coin_check prefix/quantity/role parsing; the binding 'this output is the asset ID's deploy output' is enforced only through the txid match plus _0 suffix, not an independent output selection.
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R012 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 209 1Color Minimal Resource Profile
- Requirement: The wallet MUST strictly decode the applicable payload and verify this exact descriptor and every other required profile; a display label or caller-supplied parsed map is not declaration evidence.
- Rationale: resource_payload byte-compares the singleton descriptor (plus optional canonical note) directly on coin_check payload bytes, so labels/maps cannot substitute; but 'every other required profile' is handled only by blanket rejection of non-singleton payloads, and strict payload decoding beyond descriptor/note is not general DAG-CBOR validation.
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R013 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 209 1Color Minimal Resource Profile
- Requirement: The wallet MUST match every involved source and destination's declared asset ID, and reject conflicting repeated req maps under BRC-162.
- Rationale: Each MinimalResource row's leaf id is hash-bound independently, and hash binding makes two different declaration bytes for the same id unable to both pass; but completeness (a row exists for every involved source/destination) and repeated-req-map conflict detection across outputs are host duties with no production implementation traced.
- Counterexample (hypothetical): Distinguishing input: a receipt/plan involving a second 209 asset whose leaf is omitted - validate_receipt_evidence over the remaining rows returns ResourceOk because row completeness is not checked in Bend; no production caller exists to confirm exploitation, hence hypothetical, not VIOLATED.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R014 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 209 1Color Minimal Resource Profile
- Requirement: The declaration transaction need not be mined, broadcast or connected to the current resource; no historical token path from it to that resource is required.
- Rationale: decide_resource performs only byte/hash/payload checks with no chain, broadcast or lineage lookup, matching the exemption; the same absence in production means the exemption is currently unexercised rather than affirmatively implemented.
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R015 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 209 1Color Minimal Resource Profile
- Requirement: The wallet MUST NOT describe this check as confirmed issuance, issuer identity, supply validation, or proof that a current output descended from the declaration; anyone can create another output naming the same identifier.
- Rationale: Capability/baseline docs scope the check to byte identity only and the helper verdicts carry no issuance/supply fields; no traced UI/API text describes the check as issuance or provenance. Coverage is sampled documentation/code inspection, not an exhaustive UI audit.
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R016 — INDETERMINATE / UNIMPLEMENTED
- BRC: 209 1Color Minimal Resource Profile
- Requirement: A new ISSUE deploy uses ISSUE and an empty leaf {}; its declaration is read from the proposed transaction itself; after finalization the actual ID and full transaction bytes replace the provisional record retaining the original key tuple; subsequent requests supply declarationTx normally.
- Rationale: No ISSUE leaf variant exists in ResourceDeclaration/Receipt209 (decide_resource forces a txid_0 id), and the baseline doc explicitly places ISSUE outside this boundary; color207's ISSUE invoice is for unprofiled fixed deploys only. Positive ISSUE-for-209 behaviour is absent on traced paths.
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R017 — INDETERMINATE / UNIMPLEMENTED
- BRC: 209 1Color Minimal Resource Profile
- Requirement: An internalization ISSUE remittance reads the declaration from its completed subject transaction; ISSUE never identifies an existing input in plan/evidence metadata; the preserved original ISSUE key-derivation tuple remains usable to sign that deploy output and its resolved asset ID selects the declaration evidence.
- Rationale: No ISSUE-remittance handling, subject-tx declaration extraction or ISSUE-tuple signing path for 209 was traced in Bend, adapters or either wallet; color207 preserves an ISSUE tuple only for its fixed unprofiled deploy. Absence is sampled by targeted search, hence INDETERMINATE rather than a stronger verdict.
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R018 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 209 1Color Minimal Resource Profile
- Requirement: Evidence is required for every involved ID using this profile, including foreign resources and requested destinations; repeated declaration evidence MUST agree.
- Rationale: Agreement is enforced indirectly in helper scope (hash binding admits at most one declaration byte string per id), but per-ID completeness including foreign/destination assets is not checked by the helper (zero rows validate Ok) and is a host obligation with no production implementation traced.
- Counterexample (hypothetical): Same distinguishing input as the source/destination matching requirement: omitted foreign-asset leaf validates Ok over the supplied rows in the helper; hypothetical because no production caller was found.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R019 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 209 1Color Minimal Resource Profile
- Requirement: A wallet MAY cache verified bytes by exact ID to avoid repeated verification, but cache presence does not permit an omitted leaf in these requests.
- Rationale: No cache exists in the helper or traced production paths, so there is no cache-omission bypass to observe; the MAY is simply unimplemented and the MUST-not-omit-leaf side is subsumed by the missing-leaf gap in the completeness requirement.
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R020 — INDETERMINATE / UNIMPLEMENTED
- BRC: 209 1Color Minimal Resource Profile
- Requirement: signAction and continuation/processing of an existing action use its retained, validated plan and evidence; read queries use the record's authenticated requirements and do not infer support from a basket name.
- Rationale: No retained 209 plan/evidence store, signAction continuation or authenticated-requirement read path was traced; generic Bend rejects p baskets/labels outright (basket_in/query_label_ok) and color207 reads only its fixed deploy, so support is never inferred - but the positive retained-plan behaviour is absent.
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R021 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 209 1Color Minimal Resource Profile
- Requirement: Evidence travels only in profileData["https://brc.dev/209"][assetId], or its ISSUE entry; it is not a BRC-176 packet or an extra transaction in ordinary Atomic BEEF; URLs, proof references and automatic network retrieval are not part of this profile.
- Rationale: The typed leaf is the only carrier modelled and decide_resource performs no retrieval; but JSON-level placement (only under that key, not smuggled in BEEF/other fields) is a host projection duty, and no production producer/consumer of profileData was traced in either wallet.
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R022 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 209 1Color Minimal Resource Profile
- Requirement: Duplicate or extra members, mismatched IDs, invalid hex or missing declarations fail before signing or receipt acceptance.
- Rationale: Helper scope: id mismatch, bad/odd/uppercase hex, bad descriptor and trailing bytes all produce non-Ok verdicts, and check_declarations short-circuits on the first failure; JSON duplicate/extra-member rejection and 'before signing' ordering are host duties, and production paths reject 209 payloads wholesale rather than at this leaf granularity.
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R023 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 209 1Color Minimal Resource Profile
- Requirement: For internalizeAction basket insertions into this profile's p color baskets, the complete customInstructions string MAY exceed the ordinary 1000-byte limit but MUST NOT exceed 16 MiB (16,777,216 UTF-8 bytes).
- Rationale: Independently verified against pinned text (209 L93-94; 207 L1443-1444): profile_209_instruction_limit()==16777216, charge_width accepts exactly 16777216 and rejects 16777217 (two closed bsv-h1wa.5 laws), and receipt_bytes charges true UTF-8 widths so the 16 MiB bound is on encoded bytes, not scalars. Production receipt paths instead hard-cap at 1000 (interface100/actions100/extension/native), so spec-valid 1001..16MiB instructions are explicitly rejected there - fail-closed non-support of the exception, not an over-limit acceptance.
- Counterexample (historical_repaired): Historical (2026-12-12 spot check, pre-h1wa.5): limit was 1665 (the Appendix A example misread as a ceiling), rejecting spec-valid 1666B-16MiB instructions; corrected in place to 16777216 with at-limit/over-limit laws - re-verified this audit, hence historical_repaired rather than a current contradiction.
- Recommended: Add executable production-path fixtures: 1000 ok, 1001 with valid 209 declaration ok, 1001 ordinary reject, exactly 16777216 ok, 16777217 reject - on Bend engine, extension and native import.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R024 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 209 1Color Minimal Resource Profile
- Requirement: The sum of all p color receipt instruction strings in one internalizeAction call MUST also fit the 16 MiB limit.
- Rationale: receipt_budget threads one shared room through MinimalResource and OtherColor rows (Ordinary rows correctly draw only their own 1000), matching 209 L93-94 and 207 L1443-1445's initial aggregate bound; fixture 'wallet-assets-aggregate' (full 16 MiB + 'x') and 'other-color' (full minimal + 'x' other-color) both expect ResourceLimit. No production caller aggregates anything (per-string 1000 caps make aggregate moot there).
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R025 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 209 1Color Minimal Resource Profile
- Requirement: This exception requires a valid, supported declaration and valid module receipt instructions; a basket label alone cannot establish eligibility.
- Rationale: Helper scope is sound only under its stated host contract: classification into MinimalResource is caller-supplied, so eligibility ultimately rests on the host binding rows to authenticated declarations and valid module instructions (basket name is never consulted by wallet_assets). Production paths go further and reject p baskets entirely, so a label alone grants nothing there either.
- Counterexample (hypothetical): Distinguishing input: host classifies an ordinary 2000-byte receipt (no 209 declaration) as MinimalResource with a valid-but-unrelated declaration leaf; validate_receipt_evidence then applies the 16 MiB room instead of the 1000 ordinary bound. The Bend helper cannot detect this (classification is its input), and no production caller performs the classification, so this is hypothetical, not a demonstrated production bypass.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R026 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 209 1Color Minimal Resource Profile
- Requirement: Count the actual encoded strings, including repeated evidence and JSON/hex overhead.
- Rationale: receipt_bytes charges the full instruction String scalar-by-scalar at UTF-8 widths, so JSON syntax, repeated declaration hex and multibyte characters all count; independently verified: the Appendix A.3 string is exactly 1665 UTF-8 bytes including its 1302-char declaration hex, and the ceiling fixture uses max-4 ASCII + one 4-byte emoji to land exactly on 16777216.
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R027 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 209 1Color Minimal Resource Profile
- Requirement: Enforce bounds before large allocation or hex decoding.
- Rationale: validate_receipt_evidence computes receipt_budget over all rows before bounded_receipts runs check_declarations/decide_resource (and thus hex_decode/hash), and fixture 'wallet-assets-before-decode' (invalid-hex declaration behind an over-limit second row) expects ResourceLimit, pinning budget-first ordering. Caveat: decide_resource called directly has no size pre-check and hashes/decodes unbounded hex first; the bound exists only on the validate_receipt_evidence path.
- Counterexample (hypothetical): Distinguishing input: decide_resource with a multi-megabyte hex string of valid lowercase hex but wrong txid - hex_decode and double-SHA256 run to completion before the id mismatch is reported. Reachability requires a direct helper caller bypassing validate_receipt_evidence; none traced in production, hence hypothetical.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R028 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 209 1Color Minimal Resource Profile
- Requirement: A smaller documented host or transport limit MUST produce an explicit error, never truncation or partial acceptance; other receipts retain their ordinary limit.
- Rationale: Ordinary-limit retention is exact in the helper (1000 for OtherColor/Ordinary rows, fixture 501xU+00E9=1002 bytes -> ResourceLimit) and on every production path (Bend ci_ok, extension TextEncoder cap, native field(1000) with bad-flag abort, C BENDBSV_TOO_LONG caps documented in the public header). No truncation-into-acceptance was found: native field() failure propagates to an explicit import error rather than a shortened instruction string reaching the Bend engine.
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R029 — INDETERMINATE / UNIMPLEMENTED
- BRC: 209 1Color Minimal Resource Profile
- Requirement: Signature envelopes and reconstructed action plans retain BRC-207's existing 16 MiB limits; binary string framing is unchanged and codecs enforcing the earlier limit may explicitly reject the call.
- Rationale: Pinned 207 limits verified independently (envelope 16 MiB before allocation L1045-1047; plan 16 MiB decoded JSON L1180-1181; 200-hex-char plan chunks L1175-1177). No Bend envelope/plan parser or 16 MiB gate was traced: interface validators instead allow some string/hex fields up to 1 GiB / 1e9 chars, C framing caps at 128 KiB, and color207 has no envelope/plan surface. Whether an oversize envelope is accepted anywhere is therefore indeterminate - absence of a parser is not proof of a bound.
- Counterexample (hypothetical): Distinguishing input: a >16 MiB signature envelope or reconstructed plan carrying 209 profileData presented to a future/generic parser - traced validators permit individual fields far beyond 16 MiB and no aggregate envelope gate exists, but no reachable 209 envelope parser was found to confirm acceptance, hence hypothetical.
- Recommended: Locate or add the BRC-207 envelope/plan reconstruction entry point and fixture it at exactly 16777216 vs 16777217 decoded bytes before allocation.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R030 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 209 1Color Minimal Resource Profile
- Requirement: For an authenticated 209 identifier, token ancestry/back-to-deploy validation, historical admission, overlays/SLAP/bootstrap/topical membership/spendability lookups/preflight/submission/admission, and token quantity conservation/provenance/supply/minting-authority/mint-burn-transfer accounting (incl. authority continuity) do not apply.
- Rationale: The exemption is consistent with the helper (decide_resource does no ancestry/overlay/conservation work) and with wallet_assets' explicit non-scope header, but no production path *applies* the exemption: color207 rejects 209 payloads before any of these checks could be skipped. The baseline doc likewise scopes it as a boundary statement, not wallet behaviour.
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R031 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 209 1Color Minimal Resource Profile
- Requirement: A wallet MUST NOT require the removed baseline checks as prerequisites for this profile alone.
- Rationale: Traced production code never imposes ancestry/overlay/conservation prerequisites on a 209 resource because it never processes one (color207 payload rejection; generic p-basket rejection). That satisfies the MUST NOT vacuously/fail-closed, without demonstrating the positive 'process without them' behaviour of A.1.
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R032 — INDETERMINATE / UNKNOWN
- BRC: 209 1Color Minimal Resource Profile
- Requirement: Ordinary BRC-161/162 indexers and BRC-176 validators remain unchanged: they may reject these outputs, and their base validity results are not assertions made by this profile.
- Rationale: No indexer or BRC-176 validator surface was traced in pkgs/adapters/either wallet for this audit (codec explicitly excludes profile enforcement and proof admission is a separate bead), so 'unchanged' could neither be confirmed nor contradicted; 209 code correctly makes no validity assertion beyond byte identity.
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R033 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 209 1Color Minimal Resource Profile
- Requirement: Asset ID, script encoding, exact uint64 field, deploy-position rules and the zero-versus-positive role discriminator remain syntactically meaningful; the field is a declared quantity, not a verified conserved balance; zero is not proof of an authorized minting capability; a resource may be created/changed/disappear without same-ID input or token authority, without waiving consent for protected keys/resources.
- Rationale: Syntactic meaningfulness is inherited from coin_check (exact prefix, uint64 amount, zero=authority/positive=value, deploy at output 0 in the declaration check); nothing in the helper treats the field as a conserved balance. Consent non-waiver is a host duty (see authorization requirements) and is unimplemented for 209 resources on production paths.
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R034 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 209 1Color Minimal Resource Profile
- Requirement: Every encountered identifier is evaluated independently; this mode cannot propagate through a transaction to ordinary assets.
- Rationale: Helper evaluation is per-leaf/per-asset-id with no transaction-level mode propagation, and A.11's normal-asset-with-profileData case fails its own checks by construction; but mixed-asset transaction handling (209 + ordinary in one tx) has no production implementation to sample, hence low confidence.
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R035 — INDETERMINATE / PARTIAL
- BRC: 209 1Color Minimal Resource Profile
- Requirement: BRC-207 ordinary Bitcoin source authentication, BEEF/SPV requirements, exact source scripts and satoshi values, DSAP, signature coverage, key isolation, script validation, reservations and exposure tracking remain mandatory; the declaration exemption applies only to the configuration anchor (a declaration tx used as input/subject must independently meet ordinary requirements; an arbitrary raw transaction is not proof of an available UTXO).
- Rationale: Generic Bend/wallet Bitcoin authentication (BEEF/SPV, DSAP, reservations) exists for ordinary and fixed-deploy color207 paths, but no 209-specific path was traced that keeps those checks while dropping only token lineage; color207's host-supplied admission bytes and fixed shape are a baseline, not evidence for arbitrary 209 resources. The anchor-vs-input distinction is correctly modelled only in that decide_resource never treats the declaration as a UTXO proof.
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R036 — INDETERMINATE / UNKNOWN
- BRC: 209 1Color Minimal Resource Profile
- Requirement: There is no additional token-level assertion of current unspentness; wallets use ordinary Bitcoin conflict/processing policy, reject known spent or conflicting resources, and describe pending or uncertain state accurately; successful processing requires normal Bitcoin acceptance.
- Rationale: No 209 resource processing/state surface exists on traced paths to assess conflict policy or pending-state description; generic wallet conflict handling for ordinary outputs is out of this profile's traced scope and was not sampled for resources.
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R037 — INDETERMINATE / PARTIAL
- BRC: 209 1Color Minimal Resource Profile
- Requirement: Wallets MUST support module-derived P2PKH resources; arbitrary contract scripts use BRC-207 verified signing-role/executed-script-path rules (public key in script or supplied code-offset alone is insufficient); no asset-specific business validation may be required when ordinary execution establishes the signing context; an undeterminable signing context fails that signature until material is supplied, missing other unlocking scripts may stay pending, and a completed transaction must pass all required script checks.
- Rationale: color207 supports exactly one module-derived P2PKH fixed-deploy transfer shape and rejects payload-bearing/foreign-resource scripts; no verified-signing-role/executed-path engine for arbitrary 209 contract scripts, pending-foreign-unlock flow or completed-tx script gate was traced for this profile. The fail-closed half (undeterminable context => no signature) is satisfied vacuously by wholesale rejection.
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R038 — INDETERMINATE / UNKNOWN
- BRC: 209 1Color Minimal Resource Profile
- Requirement: The wallet MUST authorize each exercise of a protected role and its actual commitment even when the declared quantity is unchanged; continuing authority may be granted, narrower permissions require establishable facts, unknown application semantics cannot be presented as verified conditions, and ownership/entitlement/authenticity/contract-success claims require additional validation.
- Rationale: Generic host approval bytes (bridge color_guard approved==1, extension/native approval gates) show the wallet architecture can deny unsigned operations, but no 209 resource-operation consent surface (per-role/per-commitment authorization, continuing-authority grants, verified-condition presentation) was traced; A.8's denial case is therefore unexercised for resources.
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R039 — INDETERMINATE / UNKNOWN
- BRC: 209 1Color Minimal Resource Profile
- Requirement: All BRC-207 signature modes and input/output position constraints remain available (partial, noSend, sendWith, two-phase), and non-final processor coordination plus higher-sequence replacement responsibility remain mandatory before non-final signature release.
- Rationale: color207 implements one fixed ALL|FORKID shape with no mode/position generality and no non-final coordination hook for 209; generic wallet noSend/partial machinery exists for ordinary actions but was not traced carrying 209 resources, and A.10's below-height-100500 coordination failure is unexercised.
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R040 — INDETERMINATE / UNIMPLEMENTED
- BRC: 209 1Color Minimal Resource Profile
- Requirement: Each action plan MUST contain exactly one {assetId, operation:"resource"} entry for each 209 identifier (including ISSUE for a new deploy); ordinary token operation names MUST NOT be used for those IDs; the entry authorizes nothing by itself and exact scripts/declared fields must be preserved without manufacturing change or repairing apparent non-conservation.
- Rationale: No 'resource' operation, 209 action-plan builder/parser or plan-label reconstruction was traced in Bend, adapters or either wallet (targeted search); color207 constructs its fixed transfer directly and rejects profile payloads. The MUST NOT-use-ordinary-names half holds vacuously; the exactly-one-entry positive half is absent, hence INDETERMINATE with UNIMPLEMENTED status (optional profile, fail-closed).
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R041 — INDETERMINATE / UNIMPLEMENTED
- BRC: 209 1Color Minimal Resource Profile
- Requirement: Resources MUST be selected explicitly; wallets MUST NOT automatically select, merge, split or generate change for them as fungible funding; ordinary satoshi selection/change remain available; createAction may auto-sign a selected resource only with constructible/validatable unlock plus required resource and satoshi authorization; arbitrary foreign scripts and mixed transactions remain supported without automatic custody assumptions.
- Rationale: No explicit-selection, anti-auto-funding or auto-sign gate for 209 resources exists on traced paths (color207 auto-signs only its fixed baseline shape after host admission bytes). Generic coin selection for satoshis does not evidence resource selection rules.
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R042 — INDETERMINATE / UNIMPLEMENTED
- BRC: 209 1Color Minimal Resource Profile
- Requirement: Managed resources use BRC-207's per-asset baskets and authenticated remittance derivation; the zero/positive discriminator chooses the authority or value basket for storage compatibility without asserting base-token rights.
- Rationale: color207 uses a fixed value basket for its unprofiled deploy and rejects payloads; no 209 per-asset authority/value basket split or authenticated remittance derivation was traced, and extension/native generic paths reject p baskets outright.
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R043 — INDETERMINATE / UNIMPLEMENTED
- BRC: 209 1Color Minimal Resource Profile
- Requirement: Receipts require completed consensus-final transactions, normal Bitcoin source/script validation, no known conflicting spend, verified wallet control and all applicable profile checks; no token overlay or lineage is required; internalization does not itself broadcast.
- Rationale: Production internalize paths (Bend actions100 via JS runtime; native import_action) implement generic completed-tx/source checks and never broadcast, but no 209 receipt acceptance (profile checks + restricted recording, A.3) exists: valid 209 instructions over 1000 bytes are rejected before any profile check, and <=1000-byte 209 instructions to a p color basket are rejected as reserved baskets. The overlay/lineage exemption is thus unexercised.
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R044 — INDETERMINATE / UNIMPLEMENTED
- BRC: 209 1Color Minimal Resource Profile
- Requirement: A locally accepted unreserved resource is spendable:false with color_state_restricted (reserved/pending takes precedence); value and authority balance selectors return "0" for accessible existing baskets; inventory exposes actual outpoints/scripts/declared fields under ordinary read permissions; the wallet MUST distinguish these from validated fungible holdings and MUST NOT claim issuer-authorized supply or provenance; spent records leave inventory normally.
- Rationale: No color_state_restricted tag, restricted spendable:false presentation, zero balance/authority selectors or 209 inventory treatment was traced anywhere (targeted search over Bend, adapters and both wallets); generic listOutputs rejects p and 'balance p ...' baskets, and color207 ListOutputs returns its fixed holding shape. A.4/A.5 behaviours are absent, not contradicted by a wrong implementation.
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R045 — INDETERMINATE / UNKNOWN
- BRC: 209 1Color Minimal Resource Profile
- Requirement: These resources MUST NOT enter automatic amount-based netting or satisfy an ordinary token balance/payment requirement; exchanges require independent authorization of the other legs, incoming resource quantities cannot reduce a normal debit or satisfy a quantitative spending allowance, and incoming satoshis follow ordinary DSAP.
- Rationale: No exchange/netting surface involving 209 resources was traced (color207 has no exchange path for profiled assets), so the MUST NOT holds only vacuously; generic payment/allowance machinery was not sampled for resource-leg confusion.
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R046 — INDETERMINATE / UNKNOWN
- BRC: 209 1Color Minimal Resource Profile
- Requirement: Conditional exchanges retain BRC-207 commitment requirements: the promised resource must be bound by transaction/script conditions or another validated safeguard; a matching asset ID and declared quantity alone cannot guarantee authenticity or a unique resource; additional required profiles may strengthen conditions and this profile never suppresses them.
- Rationale: Hash binding proves declaration bytes for an ID but, as the clause states, cannot guarantee a unique/authentic promised resource; no conditional-exchange commitment machinery for 209 resources was traced in either wallet or Bend adapters.
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R047 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 209 1Color Minimal Resource Profile
- Requirement: This profile requires BRC-207 capability revision 3 or a subsequently specified compatible revision; revision 3 does not advertise profile support, so the wallet MUST check the exact descriptor on each operation; older or unsupported implementations fail explicitly and applications MUST NOT retry by stripping the profile or using ordinary token/generic signing fallbacks.
- Rationale: Descriptor checking exists only in the unreachable helper; production discovery advertises only the color207 baseline (brc207-color=4) and every traced 209-shaped input fails explicitly (unsupported payload, reserved p basket, >1000 instructions) with no stripping/fallback path found. Revision-3 gating itself lives in BRC-207's surface, not traced as a 209-specific check.
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R048 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 209 1Color Minimal Resource Profile
- Requirement: Failures use BRC-207's BRC-100 error channel; missing/conflicting evidence, unsupported requirements, resource limits, unavailable signing context, denied consent and ordinary Bitcoin failures MUST be reported without signature release, receipt acceptance or partial balance changes; after a signature has escaped, exposure rules still apply.
- Rationale: Fail-closed reporting/no-partial-effect is consistent across traced paths: helper verdicts are pure (no state), Bend internalize failures return InvalidRemittance before tracked-output creation, bridge errors map to explicit codes without executing unauthorized ops, and wallet paths abort on oversize/bad input before Bend calls. BRC-100-channel fidelity and post-escape exposure for 209 operations specifically are unexercised (no 209 operation exists to fail).
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R049 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 209 1Color Minimal Resource Profile
- Requirement: Appendix A.3: a 1665-byte p color receipt instruction string (authenticated 209 declaration) is accepted for internalization, recorded restricted with no fungible credit, without adding the declaration to Atomic BEEF.
- Rationale: Helper/fixture scope matches the example exactly (1665 bytes recomputed this audit; fixture expects ResourceOk; 'larger bound selected by authenticated declaration' is the validate_receipt_evidence design). Every production receipt path instead rejects this string (1000-byte caps / reserved basket), so A.3 acceptance is demonstrated only at helper+fixture level, not end-to-end.
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Run A.3 end-to-end through Bend engine + extension + native import once the exception is wired in; expect restricted acceptance with no BEEF smuggling.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R050 — INDETERMINATE / UNIMPLEMENTED
- BRC: 209 1Color Minimal Resource Profile
- Requirement: Appendix A.1/A.2: signing an explicitly authorized 209 resource update (quantity 7 -> 99, no overlay/lineage) succeeds, and createAction may auto-sign an explicitly selected P2PKH resource preserving the requested quantity with no token change.
- Rationale: color207 signs only its fixed unprofiled shape (conservation-checked, positive-change-required) and rejects payload-bearing deploys/destinations, so neither the createSignature resource flow nor the A.2 auto-sign flow exists on production paths; helper declaration checks are necessary but far from sufficient for these examples (source auth, consent, preimage, signing all host duties).
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R051 — INDETERMINATE / UNIMPLEMENTED
- BRC: 209 1Color Minimal Resource Profile
- Requirement: Appendix A.4/A.5: inventory lists the actual resource outpoint/script with spendable:false + color_state_restricted, while the exact balance and authority selectors for the same basket return "0" despite declared quantity 7.
- Rationale: No restricted-resource inventory or zero balance/authority selector behaviour was traced; generic listOutputs rejects p color and balance-p baskets, and color207 listOutputs returns units for its fixed holding. The A.4/A.5 distinction (actual output visible, units not balances) is unimplemented rather than misimplemented.
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R052 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 209 1Color Minimal Resource Profile
- Requirement: Appendix A.6/A.7: a one-byte declaration mutation fails TXID binding with no signature release, and omitting the profileData leaf fails even for a previously seen resource (cache/remembered state does not waive request evidence).
- Rationale: Helper scope reproduces both rejections (hash-mismatch and missing/bad hex fixtures expect Malformed; decide_resource has no cache to consult). Production paths reject these inputs even earlier by wholesale payload/basket rejection, so no signature-release bypass was found; leaf-omission completeness remains a host duty (see source/destination matching).
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R053 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 209 1Color Minimal Resource Profile
- Requirement: Appendix A.8: a generic protocol grant plus fee approval does NOT authorize the resource operation; denial releases no signature even though hash binding and script validity pass.
- Rationale: The approval-byte architecture (bridge color_guard requires a fresh host approval; generic engine permission-denied preserves state per its laws) is consistent with grant!=resource-authorization, but no 209 resource-consent surface exists to exercise A.8's exact discrimination (resource denied while fee/protocol granted). Sampled architectural evidence only.
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R054 — PARTIALLY_SATISFIED / PARTIAL
- BRC: 209 1Color Minimal Resource Profile
- Requirement: Appendix A.9: an older/unsupported module explicitly rejects the extended (>1000-byte) 209 receipt with no truncation and no retry through a non-module basket.
- Rationale: This is exactly current production behaviour on every traced surface: >1000-byte instructions and p color baskets fail explicitly (InvalidRemittance / invalid remittance / native code 6) before any Bend crediting call, with field() bad-flag propagation showing no truncation-into-acceptance. The requirement is thus met in the fail-safe direction today; wiring the 209 exception must preserve explicit rejection for unsupported builds.
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Wire validate_receipt_evidence/decide_resource into a production internalize/sign path with a host-owned strict JSON projection, then run Appendix A.1-A.11 as compiled fixtures on Bend, C/JS and both wallets.
- Beads: bsv-j64p, bsv-j64p.191

## BRC-0209-R055 — INDETERMINATE / PARTIAL
- BRC: 209 1Color Minimal Resource Profile
- Requirement: Appendix A.10/A.11: non-final processor coordination remains mandatory (no non-final signature released without it), and the A.11 boundary table holds (v2/non-null params fail; partial multi-profile support fails; other-profile/ordinary limits retained; >16 MiB or aggregate-overflow receipts reject before allocation/partial acceptance; undeterminable signing context fails; consumed/racing resources follow ordinary Bitcoin policy; invalid unlocking script rejects completion).
- Rationale: Rows split by layer: descriptor-version, ordinary-1000 retention and >16 MiB/aggregate budget-before-decode rows are helper/fixture-supported (PARTIAL); non-final coordination, pending foreign-unlock, consumption/race and completed-tx script rows have no 209 production surface to assess (A.10 explicitly unexercised). Mixed table therefore INDETERMINATE overall with the budget rows carried by the dedicated Transport-and-bounds requirements.
- Counterexample (unknown): No distinguishing counterexample established at the traced production paths this audit; absence claims are sampled (targeted search + dispatch tracing), not exhaustive.
- Recommended: Fixture each A.11 row separately once a production 209 path exists; do not bulk-claim the table from helper fixtures.
- Beads: bsv-j64p, bsv-j64p.191
