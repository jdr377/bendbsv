# Proposed law texts (integrator-owned; NOT applied by track B)

For `LAWS.bend` (proofs in `PROOF.bend` by the integrator). Aliases in
LAWS.bend at base: `PayIdent`, `Idisc`, `Insc`, `Resolution`, `Rly`/`Relay`
(check the integrator's current alias), `ProofTokens`, `Interface100`.
Closed laws per AGENTS §3.2/§3.5; full-width vectors stay in the compiled
`conformance/core-wave-6/B/fixtures.jsonl` (AGENTS §3.3). Suggested ledger
rows for `planning/LEGACY-LAW-SCOPE.md` are classed per package below.

## B01a BRC-0125-R007 (strengthened: prefix-only -> prefix + curve membership)

```bend
# BRC-0125-R007 MUST reject: x >= p is not a compressed point.
law bsv_w6b_brc125_peerpay_x_ge_p_rejected:
  {PayIdent.peerpay_uri_decision("peerpay:02ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff") == "rejected:identity-key-not-on-curve" : String}

# BRC-0125-R007 MUST reject: x=5 is a non-residue (x^3+7 has no square root).
law bsv_w6b_brc125_peerpay_nonresidue_rejected:
  {PayIdent.peerpay_uri_decision("peerpay:0200000000000000000000000000000000000000000000000000000000000005") == "rejected:identity-key-not-on-curve" : String}

# BRC-0125-R007: odd-parity valid point (generator x with 03) is accepted.
law bsv_w6b_brc125_peerpay_valid_odd:
  {PayIdent.peerpay_uri_decision("peerpay:0379be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798") == "ok:unspecified" : String}
```

Ledger class: first two CORRECTED (previously accepted), third ADDED.
The existing closed laws for the BRC-125 example key must keep passing
(that key is on-curve; verified by the python oracle).

## B01b BRC-0202-R007 (corrected: alphabet screen -> real decoder)

```bend
law bsv_w6b_brc202_did_valid_odd:
  {Idisc.brc202_did_key_decision("did:key:zQ3shnqLrExQtzgLn2VueKGURGuredYhAtFuEDKM5FkA1fBuR") == "accepted" : String}

law bsv_w6b_brc202_did_wrong_multicodec_rejected:
  {Idisc.brc202_did_key_decision("did:key:zQ3u1YP7Mp76sSiNjUXbAF1k1cCPeMUnarKuLYJazje3jM5fm") == "rejected:did-key" : String}

law bsv_w6b_brc202_did_x_ge_p_rejected:
  {Idisc.brc202_did_key_decision("did:key:zQ3shee78LWjGhnSBxM2g4cQwQFn1QF7wXBFpP5cmt6xRmLbY") == "rejected:did-key" : String}

law bsv_w6b_brc202_did_all_ones_rejected:
  {Idisc.brc202_did_key_decision("did:key:z111111111111111111111111111111111111111111111111") == "rejected:did-key" : String}

law bsv_w6b_brc202_did_noncanonical_rejected:
  {Idisc.brc202_did_key_decision("did:key:z1Q3shVc2UkAfJCdc1TR8E66J85h48P43r93q8jGPkPpjF9Ef9") == "rejected:did-key" : String}
```

Ledger class: CORRECTED (screen accepted all-ones/Q->R/wrong-multicodec
would-be DIDs) + ADDED valid-odd. Existing laws (generator accepted,
did:web/`0` rejected) keep passing.

## B02 BRC-0370-R014 (corrected: prefix-only -> on-curve in grant_check)

```bend
law bsv_w6b_brc370_grant_owner_x_ge_p_rejected:
  {Insc.grant_owner_ok("02ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff") == False{} : Bool}

law bsv_w6b_brc370_grant_recipient_nonresidue_rejected:
  {Insc.grant_recipient_ok("0300000000000000000000000000000000000000000000000000000000000005") == False{} : Bool}

law bsv_w6b_brc370_grant_owner_odd_ok:
  {Insc.grant_owner_ok("0388b121a146a47c669a068f4393c5f31db931649b6781678775c2a88295dfcf5f") == True{} : Bool}
```

Plus a compositional grant_check law (integrator to instantiate the
published Case B Grant record with the x>=p owner substituted, expecting
`Fail{Insc.BadOwnerKey{}}`) — the compiled fixture already exercises
`grant_check` end-to-end; a closed law alone would not. Ledger class:
CORRECTED (helper) + ADDED (odd-parity neighbour).

## B03 BRC-0167-R003 (corrected: alphabet-only -> Base58Check ce00+32)

```bend
law bsv_w6b_brc167_chirp_uri_bad_checksum:
  {Resolution.chirp_uri_ok("chirp://XUT4zhwjYd9NLrcGUudTnMiQ7WpA3SeEa4T7ZwrcNn85qmW1Xuc1") == Fail{Resolution.BadChirpUri{}} : Result<&2, &2, Resolution.ResolutionError, Resolution.ResolutionOk>}

law bsv_w6b_brc167_chirp_uri_wrong_prefix:
  {Resolution.chirp_uri_ok("chirp://XUV1jtBBaUa3ZzRrBpD5nK2ztRvmm6M5Sr6BgC1JGmn6EGDo9vjD") == Fail{Resolution.BadChirpUri{}} : Result<&2, &2, Resolution.ResolutionError, Resolution.ResolutionOk>}

law bsv_w6b_brc167_chirp_uri_leading_one:
  {Resolution.chirp_uri_ok("chirp://1XUT4zhwjYd9NLrcGUudTnMiQ7WpA3SeEa4T7ZwrcNn85qmW1XucC") == Fail{Resolution.BadChirpUri{}} : Result<&2, &2, Resolution.ResolutionError, Resolution.ResolutionOk>}
```

Ledger class: CORRECTED. Existing golden-id laws keep passing.
Quantified form (optional, harder): for all strings s, chirp_uri_ok
accepts only if Base58Check-decodes to ce00+32 with valid checksum —
the proof would need the decode/encode round-trip lemmas; closed
vectors + compiled fixtures are the proportionate first step.

## B04a BRC-0117-R004 (corrected: nonempty -> exactly 20 bytes)

Requires the sample correction in `proof_tokens.bend`
(`sample_indexing_valid`/`_invalid` dests become 20 bytes); the two
existing closed laws at LAWS.bend:10690-10694 then keep their exact
statements and truth values. Proposed additions:

```bend
law bsv_w6b_brc117_dest_19_rejected:
  {ProofTokens.indexing_mint_claim_valid(ProofTokens.IndexingMintClaim{ProofTokens.sample32(6), [7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7], [9,9], True{}}) == False{} : Bool}

law bsv_w6b_brc117_dest_21_rejected:
  {ProofTokens.indexing_mint_claim_valid(ProofTokens.IndexingMintClaim{ProofTokens.sample32(6), [7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7], [9,9], True{}}) == False{} : Bool}
```

(Verify `sample32` is the alias/exposure integrator expects; otherwise
inline 32 bytes.) Ledger class: CORRECTED sample + ADDED boundaries.
The consuming-path (`verify_indexing_attestation`) behaviour stays a
compiled fixture (needs a real signature), per AGENTS §3.3.

## B04b BRC-0232-R007 (corrected: hlen accounting)

Closed laws would need 8 KiB literal inputs — NOT recommended for
LAWS.bend (AGENTS §3.3: bulk vectors belong in fixtures). Proposed
quantified structural law for the integrator to consider instead:

```bend
# LOCAL POLICY (structural): header bytes consumed before the entity
# phase are counted in MimeProbe.hlen; a probe that has entered the
# entity phase never increases hlen on entity bytes.
# (Exact statement/proof obligation for the integrator's proof_group
# namespace; the boundary evidence is the compiled fixture set.)
```

Ledger class: CORRECTED (counter now incremented). The 8191/8192/8193
and multi-component boundaries live in fixtures, not laws.

## B05 BRC-0056-R009 (corrected: fixed-32 HMAC key -> minimal encoding)

Full HMAC vectors belong in fixtures (AGENTS §3.3) — the six published
rows are already compiled fixtures. A cheap structural law pins the
normalization helper itself:

```bend
# BRC-0056-R009: minimal-length encoding strips leading zero octets but
# never empties the key (zero is one zero octet).
law bsv_w6b_brc56_minimal_strips:
  {Interface100.brc56_minimal([0, 0, 0, 9, 9]) == [9, 9] : +List<U32>}

law bsv_w6b_brc56_minimal_zero:
  {Interface100.brc56_minimal([0, 0]) == [0] : +List<U32>}
```

(Adjust to the final helper name/signature in the applied hunk.)
Ledger class: CORRECTED (HMAC paths only); BRC-2 encrypt/decrypt add
no law change (published-vector fixtures are the regression control).

## Exposure note for the integrator (B06)

Library.bend v2 does not import `pay_identifiers`, `identity_discovery`,
`resolution`, `relay`, or `proof_tokens`. If the integrator wants these
parsers public, add imports + capability descriptors there (shared-file
work). The repaired symbols' behaviour is proven by the compiled track
runner regardless of library exposure.
