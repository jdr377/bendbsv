# Bend wallet baselines for BRC-140, 207, 209 and 225

The pinned texts in `ReferenceRepos/BRCs` define these checks. Each result
below has a bounded scope. The [retained expected results](../../conformance/fixtures/brc-fortification.jsonl)
are checked by the compiled fixture drivers. These checks do not establish
general cryptographic correctness or a Lean kernel verdict.

## BRC-207

The [consumer contract](../../adapters/consumer/CAPABILITIES.md#brc-207-fixed-deploy-adapter)
describes the trusted method projections. Both packages call the same
[Bend module](../../pkgs/wallet/color207.bend). The [fixture inputs](../../conformance/consumer-artifacts/color207.json)
use only public test material. Run the consumer artifact verifier against
fresh builds. It compares identical calls in C and JS and independently
verifies the full ForkID preimage and signature with OpenSSL.

| Pinned area | Exercised boundary | Remaining work |
|---|---|---|
| Discovery and enforcement, A.01–03 | Validate all BRC-205 attributes and recognize revision 4. Reject omissions, other revisions and malformed metadata | Host refreshes on connection changes. Do not advertise the full module |
| Namespace and counterparty, A.04–05 and A.07 | Original ISSUE child, explicit peer, exact protocol spelling, level 2 and fixed key ID | Host selects the authorized root. General resolved-asset public queries and privileged routing are separate |
| Baskets, inventory and admission, A.09 | Authenticate the fixed deploy bytes, verify the value basket, index 0, P2PKH ownership and current admission binding | Trusted host supplies the mature unspent source and verified topic decision. No provider quorum, authority, attested graph, session or persistence claim |
| Action planning, A.14 and refusal | Project the decoded transfer plan to one input, three fixed positions, 300 paid and 700 returned. Recheck token conservation and sign with the original ISSUE key | No general label decoder, arbitrary plans, fees by policy, submission or internalization. The wallet chooses change nonces. The example txid is not a mandatory result |
| Required profiles and resources | Reject payload-bearing deploys and destinations on this baseline. A BRC-209 declaration fails even with a matching txid and grant | Attested admission, replacement evidence, minimal-resource spending and contract-resource authorization remain separate clauses |

The protected BRC-177 batch path also checks carrier coverage. Ordinary A.14
returns excess satoshis as change. It uses the shared transaction builder
and token arithmetic without altering the stricter protected-batch policy.
The new consumer entry is an explicit operation. Generic requests and
wallet UIs do not automatically dispatch to it.

## BRC-209

[Wallet assets](../../pkgs/protocols/wallet_assets.bend) checks the exact raw
lowercase transaction hex, complete parse, reversed double-SHA256 identifier,
output-zero binary deploy and canonical singleton requirement. The supported
DAG-CBOR shape permits an optional text note up to 65535 bytes. Other shapes
fail closed. The host must strictly project the complete JSON, reject duplicate
or extra members, and bind each supplied leaf to the corresponding original
string, basket, subject and destinations. Receipt validation checks budgets
before declaration decoding. It never establishes token ancestry or credits
a wallet. ISSUE and repeated requirement matching across a live plan remain
outside this boundary.

## BRC-225

[TKQR1 cases](../../conformance/fixtures/airgap/tkqr1.mjs) compare frames A–C
and recover the exact original bytes. The pinned vector D omits the five
complete chunks. Only the documented first-frame prefix and header are
checked. A separate 1000-byte input uses the same five 200-byte boundaries.
Other cases check decimal overflow, 100 and 102 frames, overwrite, missing
indices, mixed sets, invalid tags and corrupted payload bytes. The local
4096-frame budget applies to encoding and parsing.

## BRC-140

[Threshold cases](../../conformance/fixtures/recovery/threshold.mjs) use a
separate BigInt dealer and OpenSSL. They check the exact shares, all ten
three-of-five subsets and the pinned published quorum, plus invalid fields,
insufficient shares, duplicate coordinates, wrong tags and missing entropy.
The host supplies a fresh 64-byte seed, random 32-byte defining point pairs
and fresh 32-byte blocks for the indexed HMAC attempts. The local one-byte
counter profile caps a split at 256 shares. The four-byte tag detects
accidental mismatch. It cannot authenticate a dealer. No production key,
storage security, side-channel resistance or UI integration was tested.

The cross-module fixture passes three serialized shares of a second test key
through the compiled BRC-225 encoder and collector, including repeated and
out-of-order frames. All three pairs reconstruct the original padded scalar.
Mixed and incomplete sets produce no share. This is a codec test using public
data. The transport gives no confidentiality to a private backup.
