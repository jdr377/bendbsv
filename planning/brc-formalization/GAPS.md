# Gaps (generated)

Requirements not SATISFIED, grouped by verdict/status. Hypothetical counterexamples are not confirmed bugs.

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
