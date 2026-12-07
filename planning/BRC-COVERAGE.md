# Complete local BRC coverage

Pinned source revisions are in `backlog.json`; per-file hashes are in `brc-coverage.json`.

A contract bead owns a bounded specification/codec slice. It does not certify the entire BRC.

| BRC | Category | Title | Planned owner / disposition |
|---|---|---|---|
| [1](../ReferenceRepos/BRCs/wallet/0001.md) | wallet | Transaction Creation | `bsv-plan-cat-actions` |
| [2](../ReferenceRepos/BRCs/wallet/0002.md) | wallet | Data Encryption and Decryption | `bsv-plan-cat-wallet-crypto` |
| [3](../ReferenceRepos/BRCs/wallet/0003.md) | wallet | Digital Signature Creation and Verification | `bsv-plan-cat-wallet-crypto` |
| [4](../ReferenceRepos/BRCs/wallet/0004.md) | wallet | Input Redemption | `bsv-plan-cat-actions` |
| [5](../ReferenceRepos/BRCs/wallet/0005.md) | wallet | HTTP Wallet Communications Substrate | `bsv-plan-cat-substrates` |
| [6](../ReferenceRepos/BRCs/wallet/0006.md) | wallet | XDM Wallet Communications Substrate | `bsv-plan-cat-substrates` |
| [7](../ReferenceRepos/BRCs/wallet/0007.md) | wallet | Window Wallet Communication Substrate | `bsv-plan-cat-substrates` |
| [8](../ReferenceRepos/BRCs/transactions/0008.md) | transactions | Everett-style Transaction Envelopes | `bsv-plan-cat-tx-envelopes` |
| [9](../ReferenceRepos/BRCs/transactions/0009.md) | transactions | Simplified Payment Verification | `bsv-plan-spv` |
| [10](../ReferenceRepos/BRCs/transactions/0010.md) | transactions | Merkle proof standardised format | `bsv-plan-tsc-wire` |
| [11](../ReferenceRepos/BRCs/transactions/0011.md) | transactions | TSC Proof Format with Heights | `bsv-plan-tsc-wire` |
| [12](../ReferenceRepos/BRCs/transactions/0012.md) | transactions | Raw Transaction Format | `bsv-plan-raw-wire` |
| [13](../ReferenceRepos/BRCs/transactions/0013.md) | transactions | TXO: Transaction Object Format | `bsv-plan-cat-tx-envelopes` |
| [14](../ReferenceRepos/BRCs/scripts/0014.md) | scripts | Bitcoin Script Binary and Hex Formats | `bsv-plan-script-codec` |
| [15](../ReferenceRepos/BRCs/scripts/0015.md) | scripts | Bitcoin Script Assembly Language | `bsv-plan-cat-asm` |
| [16](../ReferenceRepos/BRCs/scripts/0016.md) | scripts | Pay to Public Key Hash | `bsv-plan-p2pkh` |
| [17](../ReferenceRepos/BRCs/scripts/0017.md) | scripts | Pay to R Puzzle Hash | `bsv-plan-script-templates` |
| [18](../ReferenceRepos/BRCs/scripts/0018.md) | scripts | False Return | `bsv-plan-script-templates` |
| [19](../ReferenceRepos/BRCs/scripts/0019.md) | scripts | Pay to True Return | `bsv-plan-script-templates` |
| [20](../ReferenceRepos/BRCs/tokens/0020.md) | tokens | There is no BRC-20 on Bitcoin SV | Deferred: Explicitly denies a BRC-20 protocol; no executable protocol to implement. |
| [21](../ReferenceRepos/BRCs/scripts/0021.md) | scripts | Push TX | `bsv-plan-covenants` |
| [22](../ReferenceRepos/BRCs/overlays/0022.md) | overlays | Overlay Network Data Synchronization | `bsv-plan-cat-overlay-core` |
| [23](../ReferenceRepos/BRCs/overlays/0023.md) | overlays | Confederacy Host Interconnect Protocol (CHIP) | `bsv-plan-cat-overlay-adverts` |
| [24](../ReferenceRepos/BRCs/overlays/0024.md) | overlays | Overlay Network Lookup Services | `bsv-plan-cat-overlay-core` |
| [25](../ReferenceRepos/BRCs/overlays/0025.md) | overlays | Confederacy Lookup Availability Protocol (CLAP) | `bsv-plan-cat-overlay-adverts` |
| [26](../ReferenceRepos/BRCs/overlays/0026.md) | overlays | Universal Hash Resolution Protocol | `bsv-plan-cat-resolution` |
| [27](../ReferenceRepos/BRCs/payments/0027.md) | payments | Direct Payment Protocol (DPP) | `bsv-plan-cat-dpp` |
| [28](../ReferenceRepos/BRCs/payments/0028.md) | payments | Paymail Payment Destinations | `bsv-plan-cat-dpp` |
| [29](../ReferenceRepos/BRCs/payments/0029.md) | payments | Simple Authenticated BSV P2PKH Payment Protocol | `bsv-plan-p2pkh` |
| [30](../ReferenceRepos/BRCs/transactions/0030.md) | transactions | Transaction Extended Format (EF) | `bsv-plan-ef-wire` |
| [31](../ReferenceRepos/BRCs/peer-to-peer/0031.md) | peer-to-peer | Authrite Mutual Authentication | `bsv-plan-cat-legacy-auth` |
| [32](../ReferenceRepos/BRCs/key-derivation/0032.md) | key-derivation | BIP32 Key Derivation Scheme | `bsv-plan-cat-hd` |
| [33](../ReferenceRepos/BRCs/peer-to-peer/0033.md) | peer-to-peer | PeerServ Message Relay Interface | `bsv-plan-cat-relay` |
| [34](../ReferenceRepos/BRCs/peer-to-peer/0034.md) | peer-to-peer | PeerServ Host Interconnect Protocol (PHIP) | `bsv-plan-cat-relay` |
| [35](../ReferenceRepos/BRCs/overlays/0035.md) | overlays | Layered Key-Value Store for Wallets and Overlay Services | `bsv-plan-cat-resolution` |
| [36](../ReferenceRepos/BRCs/outpoints/0036.md) | outpoints | Format for Bitcoin Outpoints | `bsv-plan-tx-values` |
| [37](../ReferenceRepos/BRCs/outpoints/0037.md) | outpoints | Basket and Custom Instructions Extension for Bitcoin Outpoints | `bsv-plan-cat-outpoint-metadata` |
| [38](../ReferenceRepos/BRCs/outpoints/0038.md) | outpoints | User Wallet Data Format | `bsv-plan-cat-outpoint-metadata` |
| [39](../ReferenceRepos/BRCs/outpoints/0039.md) | outpoints | User Wallet Data Format Encryption Extension | `bsv-plan-cat-outpoint-metadata` |
| [40](../ReferenceRepos/BRCs/outpoints/0040.md) | outpoints | User Wallet Data Synchronization | `bsv-plan-cat-outpoint-metadata` |
| [41](../ReferenceRepos/BRCs/payments/0041.md) | payments | PacketPay HTTP Payment Mechanism | `bsv-plan-cat-http-payments` |
| [42](../ReferenceRepos/BRCs/key-derivation/0042.md) | key-derivation | BSV Key Derivation Scheme (BKDS) | `bsv-plan-brc42-real` |
| [43](../ReferenceRepos/BRCs/key-derivation/0043.md) | key-derivation | Security Levels, Protocol IDs, Key IDs and Counterparties | `bsv-plan-brc43-real` |
| [44](../ReferenceRepos/BRCs/key-derivation/0044.md) | key-derivation | Admin-reserved and Prohibited Key Derivation Protocols | `bsv-plan-cat-key-protocols` |
| [45](../ReferenceRepos/BRCs/tokens/0045.md) | tokens | Definition of UTXOs as Bitcoin Tokens | `bsv-plan-cat-ordinal-provenance` |
| [46](../ReferenceRepos/BRCs/wallet/0046.md) | wallet | Wallet Transaction Output Tracking (Output Baskets) | `bsv-plan-cat-baskets` |
| [47](../ReferenceRepos/BRCs/scripts/0047.md) | scripts | Bare Multi-Signature | `bsv-plan-script-templates` |
| [48](../ReferenceRepos/BRCs/scripts/0048.md) | scripts | Pay to Push Drop | `bsv-plan-script-templates` |
| [49](../ReferenceRepos/BRCs/opinions/0049.md) | opinions | Users should never see an address | Deferred: Non-executable opinion/operating guidance; retain as design context. |
| [50](../ReferenceRepos/BRCs/wallet/0050.md) | wallet | Submitting Received Payments to a Wallet | `bsv-plan-cat-actions` |
| [51](../ReferenceRepos/BRCs/opinions/0051.md) | opinions | The list of relevant user experiences | Deferred: Non-executable opinion/operating guidance; retain as design context. |
| [52](../ReferenceRepos/BRCs/peer-to-peer/0052.md) | peer-to-peer | Identity Certificates | `bsv-plan-cat-certificates` |
| [53](../ReferenceRepos/BRCs/wallet/0053.md) | wallet | Certificate Creation and Revelation | `bsv-plan-cat-certificates` |
| [54](../ReferenceRepos/BRCs/payments/0054.md) | payments | Hybrid Payment Mode for DPP | `bsv-plan-cat-dpp` |
| [55](../ReferenceRepos/BRCs/payments/0055.md) | payments | HTTPS Transport Mechanism for DPP | `bsv-plan-cat-dpp` |
| [56](../ReferenceRepos/BRCs/wallet/0056.md) | wallet | Unified Abstract Wallet-to-Application Messaging Layer | `bsv-plan-cat-substrates` |
| [57](../ReferenceRepos/BRCs/opinions/0057.md) | opinions | Legitimate Uses for mAPI | Deferred: Non-executable opinion/operating guidance; retain as design context. |
| [58](../ReferenceRepos/BRCs/transactions/0058.md) | transactions | Merkle Path Data Model | `bsv-plan-cat-legacy-merkle` |
| [59](../ReferenceRepos/BRCs/opinions/0059.md) | opinions | Security and Scalability Benefits of UTXO-based Overlay Networks | Deferred: Non-executable opinion/operating guidance; retain as design context. |
| [60](../ReferenceRepos/BRCs/state-machines/0060.md) | state-machines | Simplifying State Machine Event Chains in Bitcoin: An Emphasis on Hash Chains over Dependent Transactions | `bsv-plan-cat-state-machines` |
| [61](../ReferenceRepos/BRCs/transactions/0061.md) | transactions | Compound Merkle Path (CMP) Format | `bsv-plan-cat-legacy-merkle` |
| [62](../ReferenceRepos/BRCs/transactions/0062.md) | transactions | Background Evaluation Extended Format (BEEF) Transactions | `bsv-plan-beef-v1` |
| [63](../ReferenceRepos/BRCs/peer-to-peer/0063.md) | peer-to-peer | Genealogical Identity Protocol | `bsv-plan-cat-certificates` |
| [64](../ReferenceRepos/BRCs/overlays/0064.md) | overlays | Overlay Network Transaction History Tracking | `bsv-plan-cat-overlay-core` |
| [65](../ReferenceRepos/BRCs/wallet/0065.md) | wallet | Transaction Labels and List Actions | `bsv-plan-cat-labels` |
| [66](../ReferenceRepos/BRCs/wallet/0066.md) | wallet | Output Basket Removal and Certificate Deletion | `bsv-plan-cat-baskets` |
| [67](../ReferenceRepos/BRCs/transactions/0067.md) | transactions | Simplified Payment Verification | `bsv-plan-spv` |
| [68](../ReferenceRepos/BRCs/peer-to-peer/0068.md) | peer-to-peer | Publishing Trust Anchor Details at an Internet Domain | `bsv-plan-cat-identity-discovery` |
| [69](../ReferenceRepos/BRCs/key-derivation/0069.md) | key-derivation | Revealing Key Linkages | `bsv-plan-cat-linkage` |
| [70](../ReferenceRepos/BRCs/payments/0070.md) | payments | Paymail Receive BEEF | `bsv-plan-cat-dpp` |
| [71](../ReferenceRepos/BRCs/transactions/0071.md) | transactions | Merkle Path Binary Format | `bsv-plan-cat-legacy-merkle` |
| [72](../ReferenceRepos/BRCs/key-derivation/0072.md) | key-derivation | Protecting BRC-69 Key Linkage Information in Transit | `bsv-plan-cat-linkage` |
| [73](../ReferenceRepos/BRCs/wallet/0073.md) | wallet | Group Permissions for App Access | `bsv-plan-cat-permissions` |
| [74](../ReferenceRepos/BRCs/transactions/0074.md) | transactions | BSV Unified Merkle Path (BUMP) Format | `bsv-plan-bump-codec` |
| [75](../ReferenceRepos/BRCs/key-derivation/0075.md) | key-derivation | Mnemonic For Master Private Key | `bsv-plan-cat-hd` |
| [76](../ReferenceRepos/BRCs/transactions/0076.md) | transactions | Graph Aware Sync Protocol | `bsv-plan-cat-graph-sync` |
| [77](../ReferenceRepos/BRCs/peer-to-peer/0077.md) | peer-to-peer | Message Signature Creation and Verification | `bsv-plan-cat-messages` |
| [78](../ReferenceRepos/BRCs/peer-to-peer/0078.md) | peer-to-peer | Serialization Format for Portable Encrypted Messages | `bsv-plan-cat-messages` |
| [79](../ReferenceRepos/BRCs/tokens/0079.md) | tokens | Token Exchange Protocol for UTXO-based Overlay Networks | `bsv-plan-cat-token-markets` |
| [80](../ReferenceRepos/BRCs/opinions/0080.md) | opinions | Improving on MLD for BSV Multicast Services | Deferred: Non-executable opinion/operating guidance; retain as design context. |
| [81](../ReferenceRepos/BRCs/overlays/0081.md) | overlays | Private Overlays with P2PKH Transactions | `bsv-plan-cat-private-overlays` |
| [82](../ReferenceRepos/BRCs/peer-to-peer/0082.md) | peer-to-peer | Defining a Scalable IPv6 Multicast Protocol for Blockchain Transaction Broadcast and Update Delivery | `bsv-plan-cat-multicast-control` |
| [83](../ReferenceRepos/BRCs/transactions/0083.md) | transactions | Scalable Transaction Processing in the BSV Network | `bsv-plan-cat-graph-sync` |
| [84](../ReferenceRepos/BRCs/key-derivation/0084.md) | key-derivation | Linked Key Derivation Scheme | `bsv-plan-cat-key-protocols` |
| [85](../ReferenceRepos/BRCs/peer-to-peer/0085.md) | peer-to-peer | Proven Identity Key Exchange (PIKE) | `bsv-plan-cat-messages` |
| [86](../ReferenceRepos/BRCs/key-derivation/0086.md) | key-derivation | Bidirectionally Authenticated Derivation of Privacy Restricted Type 42 Keys | `bsv-plan-cat-key-protocols` |
| [87](../ReferenceRepos/BRCs/overlays/0087.md) | overlays | Standardized Naming Conventions for BRC-22 Topic Managers and BRC-24 Lookup Services | `bsv-plan-cat-overlay-adverts` |
| [88](../ReferenceRepos/BRCs/overlays/0088.md) | overlays | Overlay Services Synchronization Architecture | `bsv-plan-cat-overlay-sync` |
| [89](../ReferenceRepos/BRCs/opinions/0089.md) | opinions | Web 3.0 Standard (at a high level) | Deferred: Non-executable opinion/operating guidance; retain as design context. |
| [90](../ReferenceRepos/BRCs/opinions/0090.md) | opinions | Thoughts on the Mandala Network | Deferred: Non-executable opinion/operating guidance; retain as design context. |
| [91](../ReferenceRepos/BRCs/opinions/0091.md) | opinions | Outputs, Overlays, and Scripts in the Mandala Network | Deferred: Non-executable opinion/operating guidance; retain as design context. |
| [92](../ReferenceRepos/BRCs/tokens/0092.md) | tokens | Mandala Token Protocol (Withdrawn) | Deferred: Withdrawn proposal; retain provenance, implement the active successor profile separately. |
| [93](../ReferenceRepos/BRCs/key-derivation/0093.md) | key-derivation | Limitations of BRC-69 Key Linkage Revelation | `bsv-plan-cat-linkage` |
| [94](../ReferenceRepos/BRCs/key-derivation/0094.md) | key-derivation | Verifiable Revelation of Shared Secrets Using Schnorr Protocol | `bsv-plan-cat-linkage` |
| [95](../ReferenceRepos/BRCs/transactions/0095.md) | transactions | Atomic BEEF Transactions | `bsv-plan-beef-atomic` |
| [96](../ReferenceRepos/BRCs/transactions/0096.md) | transactions | BEEF V2, Txid Only Extension | `bsv-plan-beef-v2` |
| [97](../ReferenceRepos/BRCs/wallet/0097.md) | wallet | Extensible Proof-Type Format for Specific Key Linkage Claims | `bsv-plan-cat-linkage` |
| [98](../ReferenceRepos/BRCs/wallet/0098.md) | wallet | P Protocols: Allowing Future Wallet Protocol Permission Schemes | `bsv-plan-cat-modules` |
| [99](../ReferenceRepos/BRCs/wallet/0099.md) | wallet | P Baskets: Allowing Future Wallet Basket and Digital Asset Permission Schemes | `bsv-plan-cat-modules` |
| [100](../ReferenceRepos/BRCs/wallet/0100.md) | wallet | Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface | `bsv-plan-wallet-methods` |
| [101](../ReferenceRepos/BRCs/overlays/0101.md) | overlays | Diverse Facilitators and URL Protocols for SHIP and SLAP Overlay Advertisements | `bsv-plan-cat-overlay-adverts` |
| [102](../ReferenceRepos/BRCs/apps/0102.md) | apps | The deployment-info.json Specification | `bsv-plan-cat-app-provenance` |
| [103](../ReferenceRepos/BRCs/peer-to-peer/0103.md) | peer-to-peer | Peer-to-Peer Mutual Authentication and Certificate Exchange Protocol | `bsv-plan-cat-auth` |
| [104](../ReferenceRepos/BRCs/peer-to-peer/0104.md) | peer-to-peer | HTTP Transport for BRC-103 Mutual Authentication | `bsv-plan-cat-auth` |
| [105](../ReferenceRepos/BRCs/payments/0105.md) | payments | HTTP Service Monetization Framework | `bsv-plan-cat-http-payments` |
| [106](../ReferenceRepos/BRCs/scripts/0106.md) | scripts | Bitcoin Script ASM Format | `bsv-plan-cat-asm` |
| [107](../ReferenceRepos/BRCs/tokens/0107.md) | tokens | Enhanced Mandala Token Protocol with Cryptographic Commitments | `bsv-plan-cat-identity-tokens` |
| [108](../ReferenceRepos/BRCs/tokens/0108.md) | tokens | Identity-Linked Token Protocol | `bsv-plan-cat-identity-tokens` |
| [109](../ReferenceRepos/BRCs/wallet/0109.md) | wallet | (PCW-1) Peer Cash Wallet Protocol | `bsv-plan-cat-pcw` |
| [110](../ReferenceRepos/BRCs/opinions/0110.md) | opinions | Zero-Friction, Mobile-First Onboarding for MetaNet-Enabled Apps | Deferred: Non-executable opinion/operating guidance; retain as design context. |
| [111](../ReferenceRepos/BRCs/wallet/0111.md) | wallet | P Labels: Allowing Future Wallet Action Label Permission Schemes | `bsv-plan-cat-modules` |
| [112](../ReferenceRepos/BRCs/wallet/0112.md) | wallet | Balance Baskets: Backwards-Compatible Basket Balance Queries | `bsv-plan-cat-baskets` |
| [113](../ReferenceRepos/BRCs/tokens/0113.md) | tokens | 0113 | `bsv-plan-cat-proof-tokens` |
| [114](../ReferenceRepos/BRCs/wallet/0114.md) | wallet | Time Labels: Backwards-Compatible Action Timestamp Filters for List Actions | `bsv-plan-cat-labels` |
| [115](../ReferenceRepos/BRCs/tokens/0115.md) | tokens | Identity-Linked Deterministic Token Verification Framework | `bsv-plan-cat-proof-tokens` |
| [116](../ReferenceRepos/BRCs/wallet/0116.md) | wallet | Wallet Permissions and Counterparty Trust | `bsv-plan-cat-permissions` |
| [117](../ReferenceRepos/BRCs/tokens/0117.md) | tokens | Proof-of-Indexing Hash-to-Mint Tokens | `bsv-plan-cat-proof-tokens` |
| [118](../ReferenceRepos/BRCs/payments/0118.md) | payments | Multipart Body Transport for BRC-105 Payments | `bsv-plan-cat-http-payments` |
| [119](../ReferenceRepos/BRCs/transactions/0119.md) | transactions | SubTree Unified Merkle Path (STUMP) Format | `bsv-plan-stump-wire` |
| [120](../ReferenceRepos/BRCs/payments/0120.md) | payments | x402 Stateless Settlement-Gated HTTP Protocol | `bsv-plan-cat-http402` |
| [121](../ReferenceRepos/BRCs/payments/0121.md) | payments | Simple 402 Payments | `bsv-plan-cat-http402` |
| [122](../ReferenceRepos/BRCs/apps/0122.md) | apps | Auditable Real-time Inference Architecture (ARIA) | `bsv-plan-cat-app-compute` |
| [123](../ReferenceRepos/BRCs/wallet/0123.md) | wallet | Basket Permission Scheme Registry and Governance | `bsv-plan-cat-modules` |
| [124](../ReferenceRepos/BRCs/transactions/0124.md) | transactions | Multicast Transaction Frame Format | `bsv-plan-cat-multicast-data` |
| [125](../ReferenceRepos/BRCs/payments/0125.md) | payments | PeerPay URI Scheme for BRC-29 Payments | `bsv-plan-cat-pay-identifiers` |
| [126](../ReferenceRepos/BRCs/transactions/0126.md) | transactions | BSV Multicast NACK Retransmission Protocol | `bsv-plan-cat-multicast-control` |
| [127](../ReferenceRepos/BRCs/transactions/0127.md) | transactions | Multicast Subtree Group Announcement Frame Format | `bsv-plan-cat-multicast-control` |
| [128](../ReferenceRepos/BRCs/transactions/0128.md) | transactions | Multicast Extended Transaction Frame Format | `bsv-plan-cat-multicast-data` |
| [129](../ReferenceRepos/BRCs/transactions/0129.md) | transactions | IPv6 Multicast Group Address Assignments | `bsv-plan-cat-multicast-control` |
| [130](../ReferenceRepos/BRCs/transactions/0130.md) | transactions | Multicast Transaction Frame Fragmentation | `bsv-plan-cat-multicast-fragments` |
| [131](../ReferenceRepos/BRCs/transactions/0131.md) | transactions | Multicast Block Announcement Frame Format | `bsv-plan-cat-multicast-fragments` |
| [132](../ReferenceRepos/BRCs/transactions/0132.md) | transactions | Multicast Subtree Data Frame Format | `bsv-plan-cat-multicast-fragments` |
| [133](../ReferenceRepos/BRCs/transactions/0133.md) | transactions | Multicast Coinbase Transaction Frame Format | `bsv-plan-cat-multicast-anchors` |
| [134](../ReferenceRepos/BRCs/transactions/0134.md) | transactions | Multicast Anchor Transaction Frame Format | `bsv-plan-cat-multicast-anchors` |
| [135](../ReferenceRepos/BRCs/transactions/0135.md) | transactions | Multicast Block Header Frame Format | `bsv-plan-cat-multicast-anchors` |
| [136](../ReferenceRepos/BRCs/overlays/0136.md) | overlays | Block-Anchored Overlay Synchronization via Block-Aligned Sparse Merkle Trees (BASM) | `bsv-plan-cat-overlay-sync` |
| [137](../ReferenceRepos/BRCs/opinions/0137.md) | opinions | Device-Aware Wallet Onboarding and Fallback Login for BRC-100 Applications | Deferred: Non-executable opinion/operating guidance; retain as design context. |
| [138](../ReferenceRepos/BRCs/peer-to-peer/0138.md) | peer-to-peer | Single-Use Signed Proofs for Request Authentication | `bsv-plan-cat-auth` |
| [139](../ReferenceRepos/BRCs/transactions/0139.md) | transactions | Multicast Shard Manifest Announcement Protocol | `bsv-plan-cat-multicast-control` |
| [140](../ReferenceRepos/BRCs/key-derivation/0140.md) | key-derivation | Threshold Key Sharing and Backup via Shamir's Secret Sharing Scheme | `bsv-plan-cat-recovery` |
| [141](../ReferenceRepos/BRCs/peer-to-peer/0141.md) | peer-to-peer | Fountain-Coded Air-Gap Transport for Arbitrary Payloads | `bsv-plan-cat-airgap` |
| [142](../ReferenceRepos/BRCs/transactions/0142.md) | transactions | Multicast Transaction Bundle Frame Format | `bsv-plan-cat-multicast-data` |
| [143](../ReferenceRepos/BRCs/transactions/0143.md) | transactions | Subtree Data Frame Format | `bsv-plan-cat-block-frames` |
| [144](../ReferenceRepos/BRCs/transactions/0144.md) | transactions | Block Frame Format | `bsv-plan-cat-block-frames` |
| [145](../ReferenceRepos/BRCs/apps/0145.md) | apps | Registry-Free Typed Content Anchor with On-Chain Code Provenance | `bsv-plan-cat-app-provenance` |
| [147](../ReferenceRepos/BRCs/tokens/0147.md) | tokens | 1Sat Ordinals Basket Profile for BRC-46 / BRC-100 | `bsv-plan-cat-ordinal-provenance` |
| [148](../ReferenceRepos/BRCs/transactions/0148.md) | transactions | Multicast Shard Domain Partitioning and the BEEF Object Plane | `bsv-plan-cat-block-frames` |
| [149](../ReferenceRepos/BRCs/transactions/0149.md) | transactions | Multicast BEEF Object Frame Format | `bsv-plan-cat-multicast-data` |
| [150](../ReferenceRepos/BRCs/tokens/0150.md) | tokens | 1Sat Provenance Remittance for Basket `1sat` | `bsv-plan-cat-ordinal-provenance` |
| [151](../ReferenceRepos/BRCs/opinions/0151.md) | opinions | BRC-100 Risk Assessment and Best Integration Practices | Deferred: Non-executable opinion/operating guidance; retain as design context. |
| [152](../ReferenceRepos/BRCs/opinions/0152.md) | opinions | Best Practices for Regulated Tokens in a BRC-100 Ecosystem | Deferred: Non-executable opinion/operating guidance; retain as design context. |
| [153](../ReferenceRepos/BRCs/wallet/0153.md) | wallet | Action Reference Labels for BRC-100 Wallets | `bsv-plan-cat-labels` |
| [154](../ReferenceRepos/BRCs/wallet/0154.md) | wallet | Pluggable Backup Services for BRC-140 Share Vaults | `bsv-plan-cat-vaults` |
| [155](../ReferenceRepos/BRCs/wallet/0155.md) | wallet | Pull-Based Receive Discovery | `bsv-plan-cat-receive-discovery` |
| [156](../ReferenceRepos/BRCs/tokens/0156.md) | tokens | Latched 1Sat Provenance for Basket `1sat` (Withdrawn) | Deferred: Withdrawn proposal; retain provenance, implement the active successor profile separately. |
| [157](../ReferenceRepos/BRCs/key-derivation/0157.md) | key-derivation | Entropy-Rooted Backup and Recovery with Mnemonics and Backup Shares | `bsv-plan-cat-recovery` |
| [158](../ReferenceRepos/BRCs/transactions/0158.md) | transactions | Outpoint BEEF | `bsv-plan-cat-subject-evidence` |
| [159](../ReferenceRepos/BRCs/tokens/0159.md) | tokens | 1Sat Ordinals — Single-Satoshi Tokens and Origin Tracking | `bsv-plan-cat-ordinal-provenance` |
| [160](../ReferenceRepos/BRCs/tokens/0160.md) | tokens | 1Sat Ordinals — Inscription Envelopes | `bsv-plan-cat-inscriptions` |
| [161](../ReferenceRepos/BRCs/tokens/0161.md) | tokens | BSV-21 Fungible Tokens (JSON / Legacy) | `bsv-plan-cat-bsv21` |
| [162](../ReferenceRepos/BRCs/tokens/0162.md) | tokens | 1Color | `bsv-plan-cat-onecolor` |
| [163](../ReferenceRepos/BRCs/tokens/0163.md) | tokens | BSV-21 Basket Profile for BRC-46 / BRC-100 | `bsv-plan-cat-bsv21` |
| [164](../ReferenceRepos/BRCs/wallet/0164.md) | wallet | Output Identity Tags for BRC-100 Wallets | `bsv-plan-cat-labels` |
| [165](../ReferenceRepos/BRCs/tokens/0165.md) | tokens | P1Sat Permission Scheme for Basket `1sat` | `bsv-plan-cat-asset-permissions` |
| [166](../ReferenceRepos/BRCs/payments/0166.md) | payments | P2PKH Payments for HTTP 402 | `bsv-plan-cat-http402` |
| [167](../ReferenceRepos/BRCs/overlays/0167.md) | overlays | Chunked, Hashed, Interleaved Resolution Protocol (CHIRP) | `bsv-plan-cat-resolution` |
| [168](../ReferenceRepos/BRCs/apps/0168.md) | apps | Verifiable Time Allocation | `bsv-plan-cat-app-compute` |
| [169](../ReferenceRepos/BRCs/peer-to-peer/0169.md) | peer-to-peer | Universal Handle Addressing and Resolution for the Metanet | `bsv-plan-cat-identity-discovery` |
| [170](../ReferenceRepos/BRCs/apps/0170.md) | apps | Locked Content Header (LCH) — Licensed, Micropayment-Enabled Content | `bsv-plan-cat-licensed-content` |
| [171](../ReferenceRepos/BRCs/state-machines/0171.md) | state-machines | Fixed-Width State in a Covenant's Own Locking Script | `bsv-plan-cat-state-machines` |
| [172](../ReferenceRepos/BRCs/state-machines/0172.md) | state-machines | Giving an AI Agent Control of a Delivery Vehicle Without Giving It a Wallet | `bsv-plan-cat-state-machines` |
| [173](../ReferenceRepos/BRCs/scripts/0173.md) | scripts | Bitcoin Script to and from Bitcoin BASIC — a compiler and a decompiler | `bsv-plan-cat-basic` |
| [174](../ReferenceRepos/BRCs/tokens/0174.md) | tokens | Consensus-Unique Name Tokens — Identity Binding and Verified Resolution | `bsv-plan-cat-names` |
| [175](../ReferenceRepos/BRCs/payments/0175.md) | payments | 1Color Offline Peer-to-Peer Payments | `bsv-plan-cat-offline-swaps` |
| [176](../ReferenceRepos/BRCs/tokens/0176.md) | tokens | BSV-21 — Validity Proofs | `bsv-plan-cat-bsv21` |
| [177](../ReferenceRepos/BRCs/wallet/0177.md) | wallet | Wallet-Enforced Expiry for `noSend` Actions | `bsv-plan-cat-spend-policy` |
| [178](../ReferenceRepos/BRCs/overlays/0178.md) | overlays | Race-Settled Collection Markets for Overlay Lookups and Message Boxes | `bsv-plan-cat-overlay-sessions` |
| [179](../ReferenceRepos/BRCs/wallet/0179.md) | wallet | Signed Capability Manifest for Wallet and Tool-Server Method Exposure | `bsv-plan-cat-features` |
| [180](../ReferenceRepos/BRCs/overlays/0180.md) | overlays | Overlay Service Discovery at an Internet Domain | `bsv-plan-cat-overlay-adverts` |
| [181](../ReferenceRepos/BRCs/wallet/0181.md) | wallet | Wallet-Enforced Autonomous-Agent Spend Policy | `bsv-plan-cat-spend-policy` |
| [182](../ReferenceRepos/BRCs/peer-to-peer/0182.md) | peer-to-peer | Pairwise Authentication | `bsv-plan-cat-auth` |
| [183](../ReferenceRepos/BRCs/overlays/0183.md) | overlays | A Framework for Strict and Federated Overlays | `bsv-plan-cat-private-overlays` |
| [184](../ReferenceRepos/BRCs/wallet/0184.md) | wallet | Optional Metadata Registries and Their Stewardship | `bsv-plan-cat-features` |
| [185](../ReferenceRepos/BRCs/wallet/0185.md) | wallet | Wallet Substrate Discovery, Selection, and Encrypted Mobile Connections | `bsv-plan-cat-wallet-discovery` |
| [186](../ReferenceRepos/BRCs/opinions/0186.md) | opinions | Thoughts on UTXO-Driven Applications and Private Overlays | Deferred: Non-executable opinion/operating guidance; retain as design context. |
| [187](../ReferenceRepos/BRCs/opinions/0187.md) | opinions | Thoughts on Declarative Stewardship | Deferred: Non-executable opinion/operating guidance; retain as design context. |
| [188](../ReferenceRepos/BRCs/wallet/0188.md) | wallet | User Management Protocol (UMP) | `bsv-plan-cat-vaults` |
| [189](../ReferenceRepos/BRCs/wallet/0189.md) | wallet | Identity, Certificates, Discovery, and Personal Trust in Applications | `bsv-plan-cat-identity-app` |
| [190](../ReferenceRepos/BRCs/apps/0190.md) | apps | Access Gates for Metanet Rooms | `bsv-plan-cat-licensed-content` |
| [191](../ReferenceRepos/BRCs/opinions/0191.md) | opinions | Thoughts on Identity, Privacy and Recovery on the Metanet | Deferred: Non-executable opinion/operating guidance; retain as design context. |
| [192](../ReferenceRepos/BRCs/apps/0192.md) | apps | Application Output Knowledge and Source Adapters | `bsv-plan-cat-output-knowledge` |
| [193](../ReferenceRepos/BRCs/overlays/0193.md) | overlays | Incremental Lookup and Resumable Live Results | `bsv-plan-cat-live-services` |
| [194](../ReferenceRepos/BRCs/overlays/0194.md) | overlays | Overlay Capabilities and Non-Final Proposal Sessions | `bsv-plan-cat-overlay-sessions` |
| [195](../ReferenceRepos/BRCs/overlays/0195.md) | overlays | Private Overlay Data and Recoverable Paid Lookup | `bsv-plan-cat-private-overlays` |
| [196](../ReferenceRepos/BRCs/overlays/0196.md) | overlays | STEAK with POTATOES | `bsv-plan-cat-overlay-sessions` |
| [197](../ReferenceRepos/BRCs/tokens/0197.md) | tokens | Accumulating Right-of-Sale Listings and Purchase Orders | `bsv-plan-cat-token-markets` |
| [198](../ReferenceRepos/BRCs/apps/0198.md) | apps | LCH Acquisition through Private Overlays and Listing Covenants | `bsv-plan-cat-licensed-content` |
| [199](../ReferenceRepos/BRCs/overlays/0199.md) | overlays | SHIP and SLAP Root-Host Output Eviction Coordination | `bsv-plan-cat-live-services` |
| [200](../ReferenceRepos/BRCs/peer-to-peer/0200.md) | peer-to-peer | Operating Practices for Identity Certifiers | `bsv-plan-cat-certificates` |
| [201](../ReferenceRepos/BRCs/peer-to-peer/0201.md) | peer-to-peer | Social Account Certificate Types and Issuance Profile | `bsv-plan-cat-certificates` |
| [202](../ReferenceRepos/BRCs/peer-to-peer/0202.md) | peer-to-peer | Identity-Key Decentralized Identifiers | `bsv-plan-cat-identity-discovery` |
| [203](../ReferenceRepos/BRCs/peer-to-peer/0203.md) | peer-to-peer | BRC-52 Encrypted Certificate Profile for Verifiable Credential Interoperability | `bsv-plan-cat-certificates` |
| [204](../ReferenceRepos/BRCs/wallet/0204.md) | wallet | Agent Allowances | `bsv-plan-cat-spend-policy` |
| [205](../ReferenceRepos/BRCs/wallet/0205.md) | wallet | Extensible Wallet Version Strings and Account Labels | `bsv-plan-cat-features` |
| [206](../ReferenceRepos/BRCs/wallet/0206.md) | wallet | Wallet-Native Rabin Signatures as a BRC-98 Module | `bsv-plan-cat-wallet-math` |
| [207](../ReferenceRepos/BRCs/wallet/0207.md) | wallet | 1Color Wallet Module | `bsv-plan-cat-wallet-assets` |
| [208](../ReferenceRepos/BRCs/wallet/0208.md) | wallet | Vault Sub-Accounts | `bsv-plan-cat-vaults` |
| [209](../ReferenceRepos/BRCs/wallet/0209.md) | wallet | 1Color Minimal Resource Profile | `bsv-plan-cat-wallet-assets` |
| [210](../ReferenceRepos/BRCs/apps/0210.md) | apps | Derived Collectibles | `bsv-plan-cat-onboarding` |
| [211](../ReferenceRepos/BRCs/overlays/0211.md) | overlays | Signed On-Chain Reachability Manifest | `bsv-plan-cat-live-services` |
| [212](../ReferenceRepos/BRCs/wallet/0212.md) | wallet | Compact Wallet Feature Flags in `getVersion` | `bsv-plan-cat-features` |
| [213](../ReferenceRepos/BRCs/wallet/0213.md) | wallet | Native UTXO-Chain Coins in a BRC-100 Wallet | `bsv-plan-cat-wallet-assets` |
| [214](../ReferenceRepos/BRCs/wallet/0214.md) | wallet | Wallet Asset Profiles | `bsv-plan-cat-wallet-assets` |
| [215](../ReferenceRepos/BRCs/scripts/0215.md) | scripts | Block-Height Deadline Covenant Templates (OP_PUSH_TX) | `bsv-plan-covenants` |
| [216](../ReferenceRepos/BRCs/apps/0216.md) | apps | Dead-Man Timed Reveal of a Sealed Secret | `bsv-plan-cat-timed-reveal` |
| [217](../ReferenceRepos/BRCs/tokens/0217.md) | tokens | Authenticated 1Sat Inscription | `bsv-plan-cat-inscriptions` |
| [218](../ReferenceRepos/BRCs/apps/0218.md) | apps | Chat-Native Command Grammar for the Metanet | `bsv-plan-cat-commands` |
| [219](../ReferenceRepos/BRCs/wallet/0219.md) | wallet | Wallet Permission Prompt Liveness Contract | `bsv-plan-cat-prompt-errors` |
| [220](../ReferenceRepos/BRCs/apps/0220.md) | apps | NotaryHash — Privacy-Preserving Signed-Hash Notarization with SPV-Verifiable Certificates | `bsv-plan-cat-documents` |
| [221](../ReferenceRepos/BRCs/wallet/0221.md) | wallet | Deterministic, Order-Independent Coin Selection for Privacy Wallets | `bsv-plan-coin-canonical` |
| [222](../ReferenceRepos/BRCs/apps/0222.md) | apps | Consent Envelope: Verifiable Multi-Party Document Signing with On-Chain Signing Order | `bsv-plan-cat-documents` |
| [224](../ReferenceRepos/BRCs/apps/0224.md) | apps | Block Media Format (BMF) — Composable On-Chain Audio/Video | `bsv-plan-cat-media` |
| [225](../ReferenceRepos/BRCs/peer-to-peer/0225.md) | peer-to-peer | Animated-QR Air-Gap Transport for Arbitrary Payloads (TKQR1) | `bsv-plan-cat-airgap` |
| [226](../ReferenceRepos/BRCs/tokens/0226.md) | tokens | Miner-Enforced Resale-Royalty Covenant Tokens (OP_PUSH_TX) | `bsv-plan-cat-token-markets` |
| [227](../ReferenceRepos/BRCs/apps/0227.md) | apps | Frictionless On-Chain Onboarding via Pre-Funded Claimable Tokens | `bsv-plan-cat-onboarding` |
| [228](../ReferenceRepos/BRCs/payments/0228.md) | payments | Unlinkable Payments under the Identity Paradigm | `bsv-plan-cat-private-remittance` |
| [229](../ReferenceRepos/BRCs/wallet/0229.md) | wallet | Wallet-Native Elliptic Curve Point Multiplication as a BRC-98 Module | `bsv-plan-cat-wallet-math` |
| [231](../ReferenceRepos/BRCs/peer-to-peer/0231.md) | peer-to-peer | Binary Encoding for the Message Relay Interface | `bsv-plan-cat-relay` |
| [232](../ReferenceRepos/BRCs/peer-to-peer/0232.md) | peer-to-peer | Unsolicited Transaction Delivery to a BRC-169 Mailbox | `bsv-plan-cat-relay` |
| [233](../ReferenceRepos/BRCs/transactions/0233.md) | transactions | Subject BEEF | `bsv-plan-cat-subject-evidence` |
| [234](../ReferenceRepos/BRCs/opinions/0234.md) | opinions | A Shared Schedule for Reducing Free Blockchain Index Coverage | Deferred: Non-executable opinion/operating guidance; retain as design context. |
| [235](../ReferenceRepos/BRCs/payments/0235.md) | payments | Paymail Public Profile Lookup | `bsv-plan-cat-pay-identifiers` |
| [237](../ReferenceRepos/BRCs/transactions/0237.md) | transactions | Payment Evidence Statements for BREAD and BEEF | `bsv-plan-cat-subject-evidence` |
| [246](../ReferenceRepos/BRCs/peer-to-peer/0246.md) | peer-to-peer | Session Upgrade: BRC-33 Messages over WebRTPay | `bsv-plan-cat-relay` |
| [247](../ReferenceRepos/BRCs/peer-to-peer/0247.md) | peer-to-peer | Identity-Key Issuer Attestation | `bsv-plan-cat-identity-discovery` |
| [248](../ReferenceRepos/BRCs/peer-to-peer/0248.md) | peer-to-peer | Offline Issuer Identity Packages | `bsv-plan-cat-identity-discovery` |
| [249](../ReferenceRepos/BRCs/wallet/0249.md) | wallet | Vault Account Holding Across Devices | `bsv-plan-cat-vaults` |
| [250](../ReferenceRepos/BRCs/wallet/0250.md) | wallet | Device Login and Recovery | `bsv-plan-cat-vaults` |
| [251](../ReferenceRepos/BRCs/tokens/0251.md) | tokens | Bitcoin Native Tokens (BNT): Definition and Wallet Duties | `bsv-plan-cat-native-assets` |
| [252](../ReferenceRepos/BRCs/tokens/0252.md) | tokens | Short Proofs for Bitcoin Native Tokens | `bsv-plan-cat-native-assets` |
| [253](../ReferenceRepos/BRCs/tokens/0253.md) | tokens | Issuer-Permissioned Tokens (IPT): Countersigned Tokens and Items | `bsv-plan-cat-native-assets` |
| [254](../ReferenceRepos/BRCs/tokens/0254.md) | tokens | Market Offers and Direct Swaps for Wallet Assets | `bsv-plan-cat-token-markets` |
| [255](../ReferenceRepos/BRCs/tokens/0255.md) | tokens | Bitcoin Native Tokens (BNT): Compact Format | `bsv-plan-cat-native-assets` |
| [256](../ReferenceRepos/BRCs/payments/0256.md) | payments | Cross-Chain Atomic Swaps Between Wallets | `bsv-plan-cat-offline-swaps` |
| [257](../ReferenceRepos/BRCs/overlays/0257.md) | overlays | Proving Service for Bitcoin Native Tokens and 1Sat Ordinals | `bsv-plan-cat-live-services` |
| [300](../ReferenceRepos/BRCs/apps/0300.md) | apps | Sponsored Onboarding and Wallet Choice | `bsv-plan-cat-onboarding` |
| [325](../ReferenceRepos/BRCs/wallet/0325.md) | wallet | User-Initiated Browser Permission Requests for Wallet Discovery | `bsv-plan-cat-wallet-discovery` |
| [326](../ReferenceRepos/BRCs/wallet/0326.md) | wallet | Wallet Failure Presentation | `bsv-plan-cat-prompt-errors` |
| [369](../ReferenceRepos/BRCs/peer-to-peer/0369.md) | peer-to-peer | Keyed Content and Conditional Key Release | `bsv-plan-cat-messages` |
| [370](../ReferenceRepos/BRCs/tokens/0370.md) | tokens | Sealed 1Sat Ordinal Reveal | `bsv-plan-cat-inscriptions` |
