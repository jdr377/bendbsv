# Lane A report - single-save receive publication

Probe (WSL): node v22.23.5 via wrapper, `cc` present, `bend guide`/`bend base`
ran. Bend rule applied: AGENTS.md section 7 - `pkgs/` is pure, IO only in
`cli/`/`adapters/`; 0006 touches only the wallet host JS and its tests.

## Trace (durable writes)

Pre-0006 (W14 series, preserved historical test): `v2 -> v3` credit+seen
durable with status `pruned` -> `v4` status `active` -> `v4` duplicate no-op.
So an intermediate version **does publish discovery state** (seen/everFunded)
before receipt adoption; the external internalize credit is idempotent and
correct at v3, the discovery adoption lags. This is not a MUST about a
transaction count - BRC-155 lines 91-95 require atomicity and read isolation.

0006: the deep decision runs on the private candidate (`adoptReceipt`) and
one `commitCas` publishes credit+adoption: `v2 -> v3`, active, seen, 800 sats.
A refusal commits the credit alone. A concurrent allocator at the barrier
wins the CAS; nothing is published and the retry preserves both at the next
version.

## Cases (10 in `test_receive_single_save.mjs`, plus suite and historical controls)

`w15-a-trace`, `w15-a-gated-reader`, `w15-a-exit-before-publication`,
`w15-a-redelivery-original-hint`, `w15-a-rejected-final-save` (+retry),
`w15-a-second-address-failure`, `w15-a-concurrent-allocation` (+retry),
`w15-a-restart-no-hint`, `w15-a-duplicate-delivery`,
`w15-a-premature-publication-mutant` - all PASS. Nine W14 suites pass; the W12
historical trace is reproduced from `historical/`.

## Limits

Power loss NOT RUN. Alias isolation against a by-reference adapter is not
exercised here. Cross-device/network filesystems unsupported; Node without
`node:sqlite` fails closed. Mixed generation is simulated with the unchanged
commit path; the real pre-0006 writer is exercised by the preserved
historical test.

First unmet criterion: power-loss durability of the single write.
