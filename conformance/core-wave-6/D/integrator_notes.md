# Track D integrator hunk (bsv-av1e.30)

Worker-owned (this track): `pkgs/script/address.bend`,
`pkgs/script/address_proofs.bend`, the delimited OP_SCRIPT subop 4–7 hunk
in `adapters/consumer/bridge.bend`, matching wrappers in
`consumer.mjs`/`consumer.d.ts`/`bendbsv.h`/`host.c`/`protocol.h`
(OP_SCRIPT domain-status whitelist extended identically) and
`worker.c` (OP_SCRIPT field-count/subop gate extended to subops 4–7),
and the frozen conformance lanes in this directory.

Integrator-owned follow-ups:

1. `library.bend`: add
   `import ./pkgs/script/address.bend as P2pkhAddress` (place after the
   `Hd` import, mirroring the fe256/der emitterstack note), add signature
   examples (`example_p2pkh_address_encode/decode/script`), and extend the
   BRC-16 capability descriptor (code 5) note to name Base58Check address
   conversion beside Templates. Re-run `scripts/audit_library_graph.py`.
2. `LAWS.bend`/`PROOF.bend`: fold in `proposed_laws.bend` (six laws) with
   one `Address` alias; add the ledger rows to
   `planning/LEGACY-LAW-SCOPE.md` (ADDED ×6, nothing weakened/retired) and
   run `python scripts/check_capability_evidence.py`.
3. `adapters/consumer/capabilities.json` + `CAPABILITIES.md` + `README.md`:
   add `p2pkhAddressEncode`, `p2pkhAddressDecode`,
   `p2pkhLockingScriptToAddress` and the `bendbsv_p2pkh_address_*` /
   `bendbsv_p2pkh_locking_script_to_address` C names (one-shot + session)
   to the P2PKH row; record statuses 43/44/45.
4. Retained gate: register `conformance/core-wave-6/D/check.py` lanes
   (bend, altered, js, c) in the wave-6 runner with cards D01–D06 citing
   this directory's fixtures and the sibling commit.
5. Sibling: rebuild `@bendbsv/core` from the integrated revision and
   reinstall into the wallet before running its suite — the wallet now
   requires the Bend address exports and fails closed (`unsupported`)
   against older core builds. Native C shell still takes locking-script
   hex (no address UI); the new C API is available for a future UI lane.
