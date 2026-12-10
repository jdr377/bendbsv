# BRC-137 / 151 / 152: Deferred Guidance — No-Claim Classification

Combined spot-check note for three `deferred` texts. Reviewed 2026-12-09
by inspection. **Verdict for all three: no Bend conformance claim exists
or is supportable; correctly recorded `deferred` with no capability
evidence entry, no `library.bend` descriptor, and no implementation.**
137 and 152 additionally need explicit fencing (MUST-clothing / delivered
"compliance" code adjacency); 151 registry note suffices alone but is
bundled here for a single durable record.

Common facts (verified three ways per text): `capabilities.json` gives
each `delivered_by: []`, all bindings empty/all flags false,
`fully_conformant: false`; `capability-evidence.json` has no entry;
`library.bend`/`pkgs/` greps find no implementation. Pinned SHA-256
(`planning/brc-coverage.json`):
137 `bf5df40c8aa7879c4fdc29ad6d9a71194589b472d094f6270f6d78e1f5ec2ea2`,
151 `320252030d5812c6e1372eccce25ae4b1e9bfa0319cfbcb78f6e9c83aeac3ff7`,
152 `4f17cd8beb94739399e965631114b966bdbd84b746ebd51cd99c7f46082307bc`.

## BRC-137 — Device-Aware Wallet Onboarding and Fallback Login (`opinions/0137.md`)

Normative in form (RFC 2119 declared, line 11; real MUSTs) but every
bound subject is a host actor: "A conforming application MUST present
sign-in…" (29), catalog endpoint MUST (54), server nonce/verify
(146–147), HandCash `httpOnly` token (157), component contract
(162–223). No wire format beyond abstract catalog JSON shape (56–70)
and a TypeScript host-component interface. **Fence:** `onboarding.bend`
implements BRC-210/227/300, BRC-250 device-authority and BRC-100 substrate
are adjacent delivered suites — none implements 137's four-bucket
sign-in surface, catalog, or fallback login. Precedent BRC-110 fence.

## BRC-151 — BRC-100 Risk Assessment and Best Integration Practices (`opinions/0151.md`)

Research report ("intentionally risk-focused", 7; signed BitcoinSV.Guide
Research Report, 549); practices half disclaims endorsement (88–96);
advisory checklists ("developers should be able to answer yes", 114);
**zero uppercase MUST** (grep-verified). First half is risk essay with
no testable clause. **Fence:** delivered BRC-100 wallet suite implements
the executable interfaces 151 merely assesses — credit stays with 100.
Registry deferral already fences thrice (`brc-coverage.json` reason,
capabilities gap, BREADTH-REVIEW:89); bundled here for completeness.

## BRC-152 — Best Practices for Regulated Tokens in a BRC-100 Ecosystem (`opinions/0152.md`)

Guidance paper (question/answer framing 6–12; MNEE scenario disclaimed
14–18; **zero uppercase MUST**; signed research report, 124). All
operative text is "should": separate wallet boundary (46–56), identity
non-reuse (64–67), linkage disabled (68–75), storage separation
(76–78), yes-checklist (98–112). **Fence:** delivered "compliance"
code — BRC-107/108 `ComplianceRules`/`verify_compliance_attestation`
(`identity_tokens.bend:13-24,170,250,325`) and public BRC-162 surface —
must never be credited to 152's firewall/separation architecture,
which is unimplemented. BREADTH-REVIEW fences 162/253 but omits the
107/108 collision; this note closes it.

## Disposition

No code, evidence rows, or descriptors should be created for these three
numbers' sake. If any text is promoted from guidance to protocol
status, it re-enters the queue as a fresh spot-check. Until then:
deferred, correctly unclaimed — with 137 and 152 fenced by this note
against adjacency mis-credit.
