# BRC-218 command grammar boundary

Bead `bsv-plan-cat-commands`. The pinned proposal text is
[BRC-218](../../ReferenceRepos/BRCs/apps/0218.md) at
`99ee33ea5980313a5c2b01a02a1e42569d981fd6`, SHA-256
`5e15609d0edd4dd33503f249bf034b79e0a480f03a7a87e412aeb02a027d39dc`.
[BRC-169](../../ReferenceRepos/BRCs/peer-to-peer/0169.md) is pinned at the same
commit, SHA-256 `4c9bc55566e9b9de1323ea5f59c2cbec7430fca830efae26c5d2d5cb42c251ef`.
There is no distinct version field or new wire format. The pinned BRC revision
determines the global grammar. A search of the pinned TypeScript application
packages (`52d36a5ab1ae7cb9e3243ff4147558bcccde3c07`) found no BRC-218 parser
oracle. Fixtures derive their expected results from the pinned prose and ABNF.

## Common clauses

| Clause | Bend contract | Adapter duty, assumption or gap |
|---|---|---|
| §2 ABNF, rules 1–2 | The local first byte `/` selects commands. Local `//` drops exactly one slash. Verb permits one to 32 ASCII alphanumerics with internal hyphens, normalized to lowercase. Arguments preserve case except where a referenced grammar requires a normalization. Only ASCII space separates command arguments. | Composer supplies a line, preserving its text. Trailing SP without an argument is rejected by the command production. |
| §2 ABNF, rule 3 | Rest-of-line text keeps interior and trailing spaces and accepts characters outside the ASCII `word` production. `word` for serials and asset references is printable ASCII, at most 64 characters. `parse_quoted` checks printable ASCII and escapes only backslash followed by a quote. The currently defined global forms take raw text for their free-text positions. | Quoted arguments in custom command descriptors are deferred with custom command parsing. The tokenizer consumes the whole separating SP run before free text. |
| §2 rules 4–6 | Input origin is explicit. `LiteralInput` returns exactly the incoming chat/display text, even for `//` or a valid payment command. Unknown and reserved verbs return `Unsupported`. The parser produces a request as data. `unavailable_dispatch` returns `MissingDependency`. | A trusted UI is responsible for origin assignment, literal rendering and honoring confirmation. Received output or generated transcript text must enter as literal input. An agent must use the separate certified delegation path. |
| §2 rules 7–8, BRC-169 §2.1–2.2 | A recipient stays one token across both `@` characters. Strict ASCII handle, tag, alias and DNS label syntax checks run using lowercase spelling. Raw text is kept separately. Leading `@` always chooses handle grammar. Bare paymail-style input is accepted with a dotted domain and prefixed with `@` internally. | Resolve local shorthand against supplied sender ecosystem and aliases using BRC-169 §5.5. DNS labels have the canonical interior-dot form without a terminal root dot, matching the repository's identity discovery boundary. The command parser uses a local structural scanner to stay within the fixture compilation budget. |
| §3.1–6 | `sat`/`sats` takes an unsigned decimal integer and reuses checked U64 accumulation. The three ABNF fiat forms preserve the exact decimal digits, with USD inferred for a standalone `$`; finer than two places is invalid. | Fiat codes have the three-uppercase-letter ABNF shape; supplied oracle establishes the actual ISO 4217 currency, freshness, rate, conversion and audit trail. Show both amounts and decline unavailable conversion. U64 overflow is a typed local `ResourceLimit` separate from BRC syntax. |
| §3.1 token extension | Symbol must be one to 12 ASCII letters or digits and exactly match a supplied known symbol. Digits are preserved without floating-point conversion. An unrecognized symbol cannot fill an amount slot. Free text positions preserve it as text. | Token lookup/supplied list, issuer and spend policy are external. Confirm token versus BSV and mark any quoted fiat value indicative. |
| §4.1–6 | Parsed recipient and amount fields remain separate. | Confirm value movement, certificate issuance/revocation and reachability changes with verb, resolved fully qualified recipient, typed and converted amount, and the effect. Omit confirmation where §4.2 applies. Offer explicit autocomplete acceptance and editing without navigation substitution. Surface resolution errors, key changes, revocation and confusability under BRC-169. |
| §4.7–8 | `DispatchPort` is an effectful integration boundary over a typed input; pure validation issues no authorization. | Require and verify delegation scope, caps and expiry for non-interactive execution. Offer participant disclosure of delegation scope and expiry. |
| §4.9–11 | An opaque message binding is explicit in the AST, and a missing binding is invalid for tip, refund and cancel. | Establish verified binding via accessible UI, check target kind/sender, and route value-moving result actions through confirmation. Record authorized actions in the conversation. |
| §6 and §7 | All section 5 names have a fixed parse and unclaimed names, including bounty, poll, gate and contract, report unsupported. | A custom registry must prevent shadowing, resolve collisions in favor of the global meaning and never allow rebind. Expansion aliases, if offered, are an adapter. |
| §8.1–6 | Ecosystem-custom verbs currently return `Unsupported`. | A later descriptor adapter must check name, description, ordered args/type, enum values, fallback and optional docs. Check the recipient ecosystem advertises it, treat descriptors as unattested, label their source, separately confirm a fallback, and explicitly confirm any visibility flag. |
| §9.1–5, §10.1–3, §11 | `LiteralInput` gives the client a route for local response text. Recipient preserves original spelling for display. No gate verb is assigned. | Render labelled local-only, dismissible, non-transcript, non-parseable responses; mark recipients and amounts and preserve what was typed. BRC-190 supplies read-gate semantics. |

## Global forms and fixtures

Each fixture name below identifies an executed compiled ESM case in
`conformance/fixtures/commands/run.bend` calling the matching function in
`conformance/fixtures/commands/vectors.bend` (moved from `LAWS.bend` in
`bsv-plan-law-apply-protocols-a`). A positive asserts the parsed fields and
argument order. A negative asserts an invalid or unsupported outcome.

| BRC-218 clause and form | Fixture | Adapter duty or gap after parsing |
|---|---|---|
| §5.1 pay recipient/amount/optional memo | `pay` | BRC-169 §6.1 payment, encrypted memo and separately quoted/confirmed §8.3 toll. |
| §5.2 message recipient/required text | `message` | BRC-169 §7.2 encrypted envelope delivery. |
| §5.3 request recipient/amount/optional memo | `request` | Render actionable request, re-derive fiat with original/current values, and verify approval or payment-scoped delegation before transfer. |
| §5.4 tip bound to message/optional amount | `tip`, `required_binding` | Resolve the verified message sender, offer configured default, record the binding in the envelope and confirm. |
| §5.5 split at least two ordered recipients/amount | `split` | Divide in satoshis, allocate remainder in order, resolve all for confirmation, and execute/report independent legs without rollback or success on partial failure. Warn for configured high fan-out. |
| §5.6 subscribe recipient/amount/period or recipient/off | `subscribe_start`, `subscribe_off` | Standing outflow cancellation before next execution, refresh recipient keys, fiat conversion and variable-amount disclosure, optional ceiling, upcoming execution listing. |
| §5.7 whois recipient | `whois` | Fresh lookup, base identity plus original tag, age of revocation check, unverified host labels and private query. |
| §5.8 attest recipient | `attest` | Fresh verified lookup, confirm public signed assertion and publish under BRC-169 §10.3. |
| §5.9 scope enum/optional tagged recipient | `scope` | Check tagged recipient belongs to the user, set policy on the actual messagebox, confirm acceptance and identify enforcement point. |
| §5.10 trolltoll optional recipient/amount or off | `trolltoll_set`, `trolltoll_off` | Apply general versus sender-specific policy, honor live quotes, report unchanged per-sender tolls when lifting general toll. |
| §5.11 delegate recipient/optional scope, cap, duration | `delegate` | Supply certificate scope semantics and verify known qualifiers. Require distinct wildcard confirmation and disclose cap, expiry, onward delegation and cumulative enforcement. Scope shape follows BRC-169 §9.2 ABNF. Positive amount or duration recognition takes precedence over reading the token as optional scope where they overlap. |
| §5.12 revoke recipient/optional serial | `revoke` | Select among multiple issued certificates when serial omitted, spend outpoint, show indexing lag and confirmation status. |
| §5.13 handoff recipient/optional cap and duration | `handoff` | Thread-qualified delegation, approved cap and expiry, and truthful per-action versus cumulative limit. |
| §5.14 sign optional text and binding | `sign` | Bind display content for a countersignature or unsent content plus every attachment for a composed signature. Show exact coverage, sign and verify against resolved identity using BRC-3 and BRC-169 §5.7. |
| §5.15 receipt without arguments, optional binding | `receipt` | Choose explicit message or user's most recent message, request voluntary timestamped signature, avoid drawing evidence from absence. |
| §5.16 help optional command name with or without `/` | `help` | Render locally with supported capabilities, ordered ecosystem/global/unsupported entries, provenance and fuller descriptions. |
| §5.17 refund bound to payment/optional amount | `refund` | Require a completed received payment, full or smaller amount, machine-readable reference and partial-amount confirmation. |
| §5.18 cancel bound to own sent request | `cancel` | Verify ownership and type, update recipient request status without presenting payment/refund. |
| §5.19 standing without arguments | `standing` | Locally list standing delegation, subscriptions, tolls and scope with bounds and expired/revoked labels. |
| §5.20 send recipient/non-empty #asset reference | `send` | Resolve holding and refuse unresolved references, confirm artwork and serial, record both parties and transaction link where applicable. |
| §5.21 named escrow agent/one side/duration | `escrow_asset`, `escrow_amount` | Match earliest complementary open commitment with the same agent and amount, expire by earlier deadline, confirm acceptance, publish state and custody/guarantee disclosures. Agent reputation, custody and release are external; arbitration and script release are unspecified. |

Other closed vectors exercise `token`, `satoshi_range`, `verb_boundary`,
`reserved`, `quoted`, `input_origin` and `adapter`. BRC example provenance
includes the pay form from the abstract, the toll literal from the abstract,
`CHF 5` from §3, and slash-prefixed help from §5.16. Other cases are minimal
syntax instances or deliberately malformed mutations derived from the sections
above. The decimal overflow expectation is a local representation policy.

## Reproduction and evidence

From a WSL login shell in the checkout, run
`python3 conformance/fixtures/commands/check.py`. It compiles
`conformance/fixtures/commands/run.bend` to an ESM with Bend 2.0.40 and
evaluates the emitted ESM with Bun or Node under `scripts/run_bounded.py`
defaults. It requires all 33 named cases (`negative-control` plus the 32 command
fixture functions) to pass in order and a second run with one deliberately wrong
payment expectation to exit 1 with exactly `negative-control` failing. The
fixture strings are test output comparisons, not a command wire format.

The 2026-12-01 run (`bsv-plan-law-apply-protocols-a`) passed ESM emission in
2.45 s at 695,144 KiB peak group RSS, positive evaluation (33/33 PASS) in 0.37 s
at 41,656 KiB peak group RSS, and negative-control rejection (exit 1) in 0.05 s
at 3,216 KiB peak group RSS, all with 0 KiB swap. All 32 cases are compiled
conformance fixtures (`conformance/fixtures/commands/run.bend`). No quantified
parser, whole-client, authorization, or separate kernel assurance is claimed.


## Verified checks & byte-domain hardening (`bsv-plan-protocol-p2p-wire`)

- Added checked raw-byte UTF-8 boundary `parse_utf8` enforcing `Validated.bytes_ok` and strict `Common.utf8_decode` before BRC-218 command grammar parsing.
- Compiled verification suite: `conformance/fixtures/commands/verified_commands.mjs` (8 cases, 2 altered controls) registered in `conformance/check_receipts_and_positions.mjs`.
- Quantified law added: `bsv_plan_cat_commands_parse_utf8_rejects_nonbyte`.
- Genuine host/adapter port unchanged (`DispatchError{Common.MissingDependency{"BRC-218 dispatch adapter"}}`): `unavailable_dispatch`.
