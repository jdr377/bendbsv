import Base
import ./pkgs/primitives/bytes.bend as Bytes
import ./pkgs/primitives/cursor.bend as Cursor
import ./pkgs/primitives/u64.bend as U64
import ./pkgs/primitives/compactsize.bend as CompactSize
import ./pkgs/primitives/validated.bend as Validated
import ./pkgs/primitives/hash.bend as Hash
import ./pkgs/primitives/hash_extra.bend as HashExtra
import ./pkgs/crypto/aes_gcm.bend as AesGcm
import ./pkgs/crypto/hmac.bend as Hmac
import ./pkgs/crypto/kdf.bend as Kdf
import ./pkgs/crypto/der.bend as Der
# Keep fe256.bend after der.bend: Bend 2.0.40 overflows its compiler stack on
# `-o .mjs`/`.c` if fe256.bend is imported before der.bend (bsv-w2sb).
import ./pkgs/primitives/fe256.bend as Fe256
import ./pkgs/crypto/rfc6979.bend as Rfc6979
import ./pkgs/crypto/public_key.bend as PublicKey
import ./pkgs/crypto/scalar256.bend as Scalar256
import ./pkgs/crypto/inverse256.bend as Inverse256
import ./pkgs/crypto/secp256k1_limb.bend as Secp256k1
import ./pkgs/crypto/ecdsa_limb.bend as Ecdsa
import ./pkgs/crypto/brc42_limb.bend as Brc42
import ./pkgs/crypto/brc42_contract.bend as Bkds
import ./pkgs/crypto/brc43_contract.bend as Brc43
import ./pkgs/crypto/key_linkage.bend as KeyLink
import ./pkgs/script/opcodes.bend as Op
import ./pkgs/script/stack.bend as Stack
import ./pkgs/script/stack_ops.bend as StackOps
import ./pkgs/script/number.bend as ScriptNum
import ./pkgs/script/arithmetic.bend as Arithmetic
import ./pkgs/script/byte_ops.bend as ByteOps
import ./pkgs/script/binary.bend as ScriptBin
import ./pkgs/script/control.bend as Control
import ./pkgs/script/templates.bend as Templates
import ./pkgs/script/templates_extra.bend as TemplatesExtra
import ./pkgs/script/interpreter.bend as Interpreter
import ./pkgs/script/signature_ops.bend as SigOps
import ./pkgs/script/sighash.bend as Sighash
import ./pkgs/script/sighash_legacy.bend as SighashLegacy
import ./pkgs/merkle/bump_wire.bend as BumpWire
import ./pkgs/merkle/bump_validate.bend as BumpValidate
import ./pkgs/merkle/bump_ops.bend as BumpOps
import ./pkgs/merkle/spv.bend as Spv
import ./pkgs/merkle/spv_package.bend as SpvPackage
import ./pkgs/merkle/header_chain.bend as HeaderChain
import ./pkgs/merkle/mainnet_difficulty.bend as MainnetDifficulty
import ./pkgs/merkle/stump_wire.bend as StumpWire
import ./pkgs/merkle/tsc_wire.bend as TscWire
import ./pkgs/merkle/tree.bend as MerkleTree
import ./pkgs/transactions/outpoint.bend as Outpoint
import ./pkgs/transactions/tx_bytes.bend as TxBytes
import ./pkgs/transactions/ef_bytes.bend as EfBytes
import ./pkgs/transactions/validate.bend as TxValidate
import ./pkgs/transactions/beef_wire.bend as BeefWire
import ./pkgs/transactions/beef_validate.bend as BeefValidate
import ./pkgs/transactions/beef_ops.bend as BeefOps
import ./pkgs/transactions/atomic_beef.bend as AtomicBeef
import ./pkgs/wallet/amounts.bend as Amounts
import ./pkgs/wallet/coin_select_v1.bend as CoinSelectV1
import ./pkgs/wallet/coin_random.bend as CoinRandom
import ./pkgs/wallet/tx_builder.bend as TxBuilder
import ./pkgs/wallet/actions100.bend as Actions
import ./pkgs/wallet/method_types.bend as MethodTypes
import ./pkgs/wallet/interface100.bend as Interface100
import ./pkgs/wallet/permissions.bend as Permissions
import ./pkgs/wallet/queries100.bend as Queries100
import ./pkgs/wallet/wire100.bend as Wire100
import ./pkgs/protocols/messages_real.bend as Messages
import ./pkgs/protocols/certificates_real.bend as Certificates
import ./pkgs/protocols/inscriptions.bend as Inscriptions
import ./pkgs/protocols/ordinal_validate.bend as OrdinalValidate
import ./pkgs/protocols/auth.bend as Auth
import ./pkgs/protocols/auth_real.bend as AuthReal
import ./pkgs/protocols/onecolor.bend as OneColor
import ./pkgs/protocols/bsv21.bend as Bsv21
import ./pkgs/protocols/bsv21_validate.bend as Bsv21Validate
import ./pkgs/protocols/hd.bend as HdProfile
import ./pkgs/crypto/hd.bend as Hd
import ./pkgs/protocols/asm.bend as Asm
import ./pkgs/protocols/outpoint_metadata.bend as OutpointMetadata
import ./pkgs/protocols/brc38_document.bend as Brc38Document
import ./pkgs/protocols/spend_policy.bend as SpendPolicy
# Wave 7 exposure (EMBER-SWEEP-7 P05/P06/P13/P14): modules whose pure layers
# were already implemented and fixture-covered in Wave 6 tracks B/C/D/G and
# the recovery/airgap lanes, now reachable from the v2 public surface.
import ./pkgs/transactions/tx_frame.bend as TxFrame
import ./pkgs/script/address.bend as Address
import ./pkgs/protocols/recovery.bend as Recovery
import ./pkgs/protocols/vaults.bend as Vaults
import ./pkgs/protocols/graph_sync.bend as GraphSync
import ./pkgs/protocols/airgap.bend as Airgap
import ./pkgs/protocols/receive_discovery.bend as ReceiveDiscovery
import ./pkgs/protocols/pay_identifiers.bend as PayIdentifiers
import ./pkgs/protocols/brc29_encoding.bend as Brc29Encoding
import ./pkgs/protocols/resolution.bend as Resolution
import ./pkgs/protocols/proof_tokens.bend as ProofTokens


# ==============================================================================
# bsv-plan-public-api-v2-cli: the unified checked public surface (library v2)
#
# ONE explicit module: the complete checked real-world BSV stack in pure Bend.
# Every module reachable from this entrypoint uses checked byte/U64/limb
# arithmetic; no legacy Nat-curve, Nat-Tx, Nat-basket, or toy-sighash module
# is reachable from this module's import graph (enforced by
# scripts/audit_library_graph.py).
#
# Exposure model: Bend has no selective re-export keyword; callers import
# this module and reach supported items through the exposed module aliases
# (e.g. `Library.U64.to_le_bytes`, `Library.SigOps.verify_script`,
# `Library.SpvPackage.verify_atomic_spv`, `Library.Interface100.execute_engine`).
# There is nothing here that LAWS.bend/PROOF.bend must supply: this is a
# surface, not a theorem statement.
#
# Codec/validation/proof/kernel are each scoped per feature by
# `capabilities()`:
#   codec:      0 none, 1 full-width bytes codec
#   validation: 0 none, 1 checked, rejects malformed input
#   proof:      0 none, 1 quantified laws in the tree, 2 executed fixtures only
#   kernel:     0 none, 1 scoped --verdict-checked release profile on this path
# Only BRC-12 (code 1001, raw-transaction-payload-decoder) currently carries
# `kernel = 1`, reflecting its quantified soundness proof and Lean --verdict
# release profile. `fully_conformant` is not claimed anywhere. Every feature
# not listed is UNSUPPORTED; `unsupported(why)` is the single public entry to
# say so. Descriptors are versioned by `library_version()`.
#
# External trust boundaries remain explicit caller inputs:
#   - Chain headers and trusted anchors (`Spv.ChainView`) are required for SPV
#     and BEEF verification; missing anchors yield UntrustedAnchor, never Verified.
#   - Entropy (IVs/key IDs), keys, storage, permissions, and certifier trust
#     policies are supplied inputs, never implicit IO.
# ==============================================================================

type LibraryDiagnostic is Data:
  Unsupported{why: String}

type Scope is Data:
  Scope{codec: U32, validation: U32, proof: U32, kernel: U32}

type Capability is Data:
  Capability{code: U32, brc: U32, name: String, scope: Scope, delivered: Bool, note: String}

def library_version() -> U32:
  2

def capabilities() -> +List<Capability>:
  [
    Capability{1, 9, "SPV wire, PoW header-chain, and bounded package spend verification (BRC-9, HeaderChain, SpvPackage)", Scope{1, 1, 1, 0}, True{}, "Spv, HeaderChain, SpvPackage, BumpValidate; exact 256-bit GetBlockProof cumulative work, incremental PoW header extension, most-work fork/reorg resolution, and bounded BEEF+PoW+Merkle+Script package checks with caller-trusted anchor (network header acquisition, authenticated storage, fee-rate models, and BRC-8/mAPI remain host-adapter obligations)"},
    Capability{2, 10, "TSC wire codec with heights (BRC-10/11, wired)", Scope{1, 1, 2, 0}, True{}, "TscWire; height-tagged path rides BumpWire checked bytes"},
    Capability{3, 11, "TSC wire codec alias of the same delivered path", Scope{1, 1, 2, 0}, True{}, "same code paths as code 2; kept as a distinct descriptor for the conformance report"},
    Capability{4, 14, "Script binary, hex, and ASM formats (BRC-14)", Scope{1, 1, 2, 0}, True{}, "ScriptBin checked binary assembly/disassembly, Bytes hex conversion, and Asm BRC-106 text encode/decode (canonical OP_FALSE/OP_TRUE emission, alias acceptance); byte-exact"},
    Capability{5, 16, "P2PKH locking/unlocking templates (BRC-16/29 path)", Scope{1, 1, 2, 0}, True{}, "Templates; signature verification rides SigOps BIP-143/OTDA"},
    Capability{6, 29, "Simple Authenticated BSV P2PKH payment protocol (BRC-29)", Scope{1, 1, 2, 0}, True{}, "Templates, Brc43, Actions; forSelf child derivation and internalization"},
    Capability{7, 17, "Pay to R puzzle hash templates (BRC-17)", Scope{1, 1, 2, 0}, True{}, "Templates/TemplatesExtra; R-puzzle path is fixture-covered"},
    Capability{8, 18, "False{} Return templates (BRC-18)", Scope{1, 1, 2, 0}, True{}, "Templates"},
    Capability{9, 19, "True{} Return templates (BRC-19)", Scope{1, 1, 2, 0}, True{}, "Templates"},
    Capability{10, 42, "BKDS: BRC-42 key derivation, real limb path (bsv-plan-brc42-real)", Scope{1, 1, 1, 0}, True{}, "Brc42; the Nat-curve stand-in is out of the public graph"},
    Capability{11, 43, "Security levels, protocol/key IDs, real BRC-43 path with forSelf", Scope{1, 1, 1, 0}, True{}, "Brc43; invoices and forSelf derivation pinned to accepted validation profile"},
    Capability{12, 47, "Bare multisig templates (BRC-47)", Scope{1, 1, 2, 0}, True{}, "Templates"},
    Capability{13, 48, "Push Drop templates (BRC-48)", Scope{1, 1, 2, 0}, True{}, "TemplatesExtra"},
    Capability{14, 67, "Bounded SPV receipt verification (BRC-67, SpvPackage)", Scope{1, 1, 1, 0}, True{}, "Spv, SpvPackage; verify_beef_receipt/verify_atomic_receipt enforce strictly positive subject fee, caller/default locktime and ordered sequence terms, absolute finality, and Script spend replay on unmined subjects (mined inclusion-only subjects return MinedSubjectMissingSpendEvidence; chain selection and clocks remain host-adapter obligations)"},
    Capability{15, 74, "BSV Unified Merkle Path codec (BRC-74)", Scope{1, 1, 2, 0}, True{}, "BumpWire, BumpValidate, BumpOps; structure and root recomputation checked"},
    Capability{16, 100, "BRC-100 action lifecycle, pure state model (bsv-plan-wallet-brc100-actions)", Scope{1, 1, 1, 0}, True{}, "Actions; reservation conflicts, abort release, Script/SPV sign verification, and Atomic BEEF internalization (default BRC-67 unmined receipt checks enforced before state updates; confirmed mined inclusion path scoped separately)"},
    Capability{17, 106, "Script ASM and interpreter (BRC-106)", Scope{1, 1, 2, 0}, True{}, "Asm (asm_encode/asm_decode BRC-106 text codec with canonical OP_FALSE/OP_TRUE emission and alias acceptance), Interpreter, SigOps, Templates, TemplatesExtra"},
    Capability{18, 119, "STUMP wire codec and composition (BRC-119)", Scope{1, 1, 2, 0}, True{}, "StumpWire; composes BumpWire accepted segments"},
    Capability{19, 2, "Data Encryption and HMAC (BRC-2)", Scope{1, 1, 2, 0}, True{}, "AesGcm, Hmac, Interface100; child ECDH big-endian X-coord AES-256-GCM and HMAC-SHA256"},
    Capability{20, 3, "Digital Signature Creation and Verification (BRC-3)", Scope{1, 1, 2, 0}, True{}, "Ecdsa, Der, Brc43, Interface100; secp256k1 ECDSA with forSelf and Anyone default semantics"},
    Capability{21, 52, "Identity Certificates (BRC-52)", Scope{1, 1, 1, 0}, True{}, "Certificates; real binary codec, preimage SHA-256, BRC-42/ECDSA signature verification, and explicit trust/revocation policy"},
    Capability{22, 53, "Certificate Selective Revelation (BRC-53)", Scope{1, 1, 1, 0}, True{}, "Certificates; real BRC-2 field/keyring AES-256-GCM encryption, verifier keyring creation, and fail-closed reveal"},
    Capability{23, 73, "Wallet Permissions and Group Policies (BRC-73/98/99/116)", Scope{1, 1, 1, 0}, True{}, "Permissions; originator-bound approval events, cumulative DSAP U64 spend ledger, and extension registry"},
    Capability{24, 77, "Signed Messages (BRC-77)", Scope{1, 1, 1, 0}, True{}, "Messages; anyone and designated-verifier wire codec, BRC-42 derivation, and real ECDSA/DER authentication"},
    Capability{25, 78, "Encrypted Messages (BRC-78)", Scope{1, 1, 1, 0}, True{}, "Messages; SDK/BRC version words, BRC-42 ECDH key agreement, and AES-256-GCM authenticated encryption"},
    Capability{26, 112, "Balance Baskets and Spendable Queries (BRC-112)", Scope{1, 1, 1, 0}, True{}, "Queries100, Interface100; spendable-only listOutputs and checked U64 balance aggregation"},
    Capability{27, 159, "Ordinal Origin and Provenance Validation (BRC-159)", Scope{1, 1, 2, 0}, True{}, "OrdinalValidate; checked U64 satoshi-offset origin tracking and real inscription/auth binding"},
    Capability{28, 160, "Inscription Envelopes (BRC-160)", Scope{1, 1, 2, 0}, True{}, "Inscriptions, OrdinalValidate; ord envelope grammar and parent outpoint validation"},
    Capability{29, 217, "Authenticated 1Sat Inscriptions (BRC-217)", Scope{1, 1, 2, 0}, True{}, "Inscriptions, OrdinalValidate; bare OP_RETURN transcript, recoverable compact ECDSA/BSM verification, and address binding"},
    Capability{30, 221, "Coin Selection and Canonical Random Stream (BRC-221)", Scope{1, 1, 1, 0}, True{}, "CoinSelectV1, CoinRandom, TxBuilder; checked U64 coin selection and deterministic canonical stream"},
    Capability{31, 103, "Peer-to-Peer Mutual Authentication (BRC-103)", Scope{1, 1, 1, 0}, True{}, "Auth, AuthReal; real secp256k1/RFC-6979/DER/BRC-43 handshake, explicit replay cache, time policy, and BRC-52/53 certificate exchange"},
    Capability{32, 104, "HTTP Transport for BRC-103 Mutual Authentication (BRC-104)", Scope{1, 1, 1, 0}, True{}, "Auth, AuthReal; exact BRC-104 HTTP request/response preimage framing, absent-field sentinel (-1), and signature-gated AuthenticatedHttpRequest/Response"},
    Capability{33, 161, "BSV-21 Fungible Token Semantics (BRC-161/162/163)", Scope{1, 1, 1, 0}, True{}, "Bsv21, OneColor, Bsv21Validate; checked U64 token conservation, deploy+mint/deploy+auth/mint/transfer/burn, and 1Color binary encoding"},
    Capability{34, 176, "BSV-21 Supplied Validity Proofs (BRC-176)", Scope{1, 1, 1, 0}, True{}, "Bsv21Validate; Subject/Outpoint/Bare BEEF V1/V2 proof evaluation, Atomic BEEF rejection, DAG memoization, and anti-indexer-trust boundary"},
    Capability{35, 32, "Hierarchical Deterministic Key Derivation (BRC-32 / BIP-32)", Scope{1, 1, 1, 0}, True{}, "HdProfile, Hd; mainnet xprv/xpub master, normal/hardened CKD, Base58Check codec, and hardened-from-public rejection"},
    Capability{36, 75, "Mnemonic For Master Private Key (BRC-75 / BIP-39)", Scope{1, 1, 1, 0}, True{}, "HdProfile, Hd; chunked 2048-word English wordlist, checksum validation, NFKD PBKDF2-HMAC-SHA512 seed derivation, and BRC-75 SHA-256 key"},
    Capability{1001, 12, "Raw transaction format (BRC-12)", Scope{1, 1, 1, 1}, True{}, "TxBytes: checked two-word U64 limb codec; quantified soundness proof and Lean --verdict release profile (raw-transaction-payload-decoder)"},
    Capability{1002, 30, "Extended Format transactions (BRC-30)", Scope{1, 1, 2, 0}, True{}, "EfBytes rides TxBytes checked bytes; exact roundtrip and projection bytes"},
    Capability{1003, 36, "Portable outpoints and output evidence (BRC-36)", Scope{1, 1, 2, 0}, True{}, "OutpointMetadata: BRC-36 portable binary/JSON codecs, display/wire TXID orientation, -1 absent-script sentinel, and verified Atomic BEEF output binding (distinct from BRC-12 Outpoint input pairs)"},
    Capability{1004, 46, "Output baskets (BRC-46)", Scope{1, 1, 2, 0}, True{}, "Amounts: checked two-word U64 wide balances, dedup, conflicting-outpoint rejection, and BRC-46 name normalization"},
    Capability{1005, 62, "BEEF (BRC-62/95/96)", Scope{1, 1, 2, 0}, True{}, "BeefWire, BeefValidate, BeefOps, SpvPackage: checked V1/V2 envelopes, graph validation, and SPV/Script spend verification"},
    Capability{1006, 95, "Atomic BEEF (BRC-95)", Scope{1, 1, 2, 0}, True{}, "AtomicBeef and SpvPackage.verify_atomic_spv; anchored view yields Verified only through caller-trusted anchor"},
    Capability{1007, 96, "BEEF V2 txid-only extension (BRC-96)", Scope{1, 1, 2, 0}, True{}, "BeefWire and BeefValidate V2 txid-only records ride BEEF V2"},
    Capability{1008, 100, "BRC-100 wallet interface, validation, and pure engine", Scope{1, 1, 1, 0}, True{}, "Interface100, MethodTypes, Actions, Queries100, Permissions; real BRC-2/3/29/43/46/73/98/99/100/112 execution with explicit adapter boundaries"},
    Capability{37, 16, "P2PKH Base58Check address conversion (BRC-16)", Scope{1, 1, 2, 0}, True{}, "Address; mainnet/testnet version bytes, checked 4-byte checksum, leading-zero handling, network-requested decode, and script-to-address extraction; proof is executed fixtures (conformance/core-wave-6/D), address validity is not key ownership or Script execution"},
    Capability{38, 140, "Threshold shares and mnemonic recovery (BRC-140/157)", Scope{1, 1, 2, 0}, True{}, "Recovery; Fp Shamir split/reconstruct with HMAC coordinates and integrity tag, plus BRC-157 entropy/mnemonic recovery over the pinned profile; proof is executed fixtures, tamper detection only as far as the format authenticates"},
    Capability{39, 225, "TKQR1 animated-QR air-gap transport (BRC-225)", Scope{1, 1, 2, 0}, True{}, "Airgap; canonical decimal sequence/total fields (10/100/101/110), lowercase tkqr1 tag, checked chunks, and partial-to-complete collector reassembly; camera and QR rendering remain host boundaries, a frame tag is not authentication"},
    Capability{1009, 12, "BRC-12 transaction frame codec (44-byte header)", Scope{1, 1, 2, 0}, True{}, "TxFrame over TxBytes; magic/protocol-version/frame-version/reserved checks, big-endian declared-length binding with local 16 MiB resource cap, internal-order TXID recomputation, exact and stream consumption modes; distinct from raw payload decoding (capability 1001) and multicast frames"},
    Capability{1010, 155, "Pull-based receive discovery state transitions (BRC-155)", Scope{1, 1, 2, 0}, True{}, "ReceiveDiscovery; pure adopt/unsee/allocate/prune/deep-scan/recover transitions with save-then-adopt gating; durable persistence and atomicity remain host-storage obligations"},
    Capability{1011, 125, "Identifier parsers: PeerPay, CHIRP, indexing destination (BRC-125/167/117)", Scope{1, 1, 1, 0}, True{}, "PayIdentifiers, Resolution, ProofTokens, Interface100; compressed-key curve checks, CHIRP Base58Check/prefix rejection, exact 20-byte destination, and BRC-56 minimal shared-key encoding (bsv_w6b laws)"}
  ]

def capability_code(h: Capability) -> U32:
  match h:
    case Capability{code, brc, name, scope, delivered, note}:
      code

def capability_decide(eq: Bool, h: Capability, next: Maybe<Capability>) -> Maybe<Capability>:
  match eq:
    case True{}:
      Some{h}
    case False{}:
      next

def capability_find(caps: +List<Capability>, +code: U32) -> Maybe<Capability>:
  match caps:
    case Nil{}:
      None{}
    case +h <> +t:
      capability_decide(U32.is_eq(capability_code(h), code), h, capability_find(t, code))

def capability(code: U32) -> Maybe<Capability>:
  capability_find(capabilities(), code)

def unsupported(why: String) -> LibraryDiagnostic:
  Unsupported{why}

# Positive API examples (type-checked on module check; no fixture run):
# signature shapes the unified v2 public surface exposes.
def example_hmac() -> +List<U32>:
  Hmac.hmac_sha256([104, 101, 108, 108, 111], [11, 22, 33])

def example_sighash_flag() -> U32:
  Sighash.sighash_forkid()

def example_sighash_legacy() -> Result<&2, &2, SighashLegacy.LegacySighashError, +List<U32>>:
  SighashLegacy.sighash_legacy_digest(1, 0, [], [], 0, [], Sighash.sighash_all())

def example_unsupported_beef() -> LibraryDiagnostic:
  unsupported("this path is not exposed: legacy Nat-curve/Nat-Tx stand-ins are out of the public import graph; use TxBytes/BeefWire/AtomicBeef/SpvPackage instead")

def example_tx_txid() -> Result<&2, &2, TxBytes.TxWireError, TxBytes.TransactionBytes>:
  # the checked entry: truncated bytes take the structured-error lane, never the success lane
  TxBytes.deserialize_checked([0, 0, 0, 0])

def example_tx_frame_decode() -> Result<&2, &2, TxFrame.TxFrameError, TxFrame.TxFrame>:
  TxFrame.decode_frame_exact([])

def example_p2pkh_address_decode() -> Result<&2, &2, Address.AddressError, Address.DecodedAddress>:
  Address.decode_p2pkh_address("")

def example_recovery_reconstruct() -> Result<&2, &2, Recovery.ShareError, +List<U32>>:
  Recovery.reconstruct_shares([])

def example_baskets_normalize() -> String:
  Amounts.normalize_brc46_name("  Savings  ")

def example_interface_method_count() -> Nat:
  Interface100.method_count()

def example_spv_unanchored() -> Result<&2, &2, SpvPackage.PackageError, SpvPackage.PackageResult>:
  SpvPackage.verify_beef_spv([], Spv.ChainView{Spv.NoAnchor{}, U64.U64{0, 0}, []}, SpvPackage.PackagePolicy{Interpreter.Policy{False{}, True{}, True{}, True{}}, 100n, SpvPackage.UnspecifiedFinality{}, U64.U64{0, 0}, True{}, False{}})

def example_messages_parse() -> Result<&2, &2, Messages.MsgError, Messages.SignedEnvelope>:
  Messages.parse_signed([])

def example_certificates_parse() -> Result<&2, &2, Certificates.RevealError, Certificates.Certificate>:
  Certificates.parse_certificate_binary([])

def example_auth_real_state() -> AuthReal.AuthState:
  AuthReal.empty_state()

def example_bsv21_indexer_rejected() -> Result<&2, &2, Bsv21Validate.Bsv21ValidError, Bsv21Validate.ProofReport>:
  Bsv21Validate.evaluate_indexer_claim(Bsv21Validate.IndexerClaim{"indexer", Bsv21Validate.OutpointKey{[], 0}, Bsv21Validate.TokenId{[], 0}, U64.U64{1000, 0}, True{}})

def example_hd_parse_path() -> Result<&2, &2, HdProfile.HdError, HdProfile.DerivationPath>:
  HdProfile.parse_path("m/0'")

def example_asm_encode() -> Result<&2, &2, Asm.AsmError, String>:
  Asm.asm_encode([0, 81])

def example_asm_decode() -> Result<&2, &2, Asm.AsmError, +List<U32>>:
  Asm.asm_decode("OP_0 OP_1")

def example_header_chain_genesis() -> HeaderChain.ChainTip:
  HeaderChain.genesis_tip()

# BRC-181 autonomous spend policy (waves 4-5): the pure supersession compare
# and the reserve/commit/rollback lifecycle are reachable from the v2 surface.
# These examples only pin signatures. The single production entry is
# reserve_draft_spend: it derives payout/destinations/origin from the typed
# outputs and the verified envelope, gates on the durable revision, and
# yields the only debiting, signable reservation; signing is gated by
# signing_authorization(_draft) on the unsigned-draft SHA-256 commitment
# (never the signed txid). reserve_autonomous_spend is the bound core it
# shares (envelope-record binding + 32-byte commitment + input-overlap
# refusals all apply there too). A frozen ledger yields SignFrozen before
# any lookup. Lock, durability, clock, storage and broadcast remain host
# obligations; no production caller exists in-tree and library reachability
# is not deployment. envelope_with_policy is fixture construction only —
# production envelopes must come from verify_policy_envelope.
def example_spend_policy_supersession() -> SpendPolicy.SupersessionDecision:
  SpendPolicy.policy_revision_supersession(None{}, SpendPolicy.PolicyRevision{[1], [2], U64.U64{100, 0}, [97, 49], [9]}, True{})

def example_spend_policy_policy() -> SpendPolicy.PolicyRecord:
  SpendPolicy.PolicyRecord{U64.U64{0, 0}, U64.U64{1000, 0}, U64.U64{100000, 0}, U64.U64{3600, 0}, U64.U64{100000, 0}, U64.U64{10, 0}, U64.U64{0, 0}, False{}, False{}, False{}, U64.U64{0, 0}, U64.U64{0, 0}}

def example_spend_policy_reserve() -> SpendPolicy.ReserveOutcome:
  SpendPolicy.reserve_autonomous_spend(SpendPolicy.envelope_with_policy(example_spend_policy_policy(), U64.U64{100, 0}, [97], [], []), example_spend_policy_policy(), SpendPolicy.SpendRequest{U64.U64{100, 0}, U64.U64{2000, 0}, [97], [97], U64.U64{0, 0}, U64.U64{0, 0}}, SpendPolicy.NoFeeTracking{}, [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1], [], [[100]], SpendPolicy.lifecycle_ledger_of(SpendPolicy.LedgerState{False{}, "manual freeze", U64.U64{0, 0}, U64.U64{0, 0}, U64.U64{0, 0}, U64.U64{0, 0}, U64.U64{0, 0}, U64.U64{0, 0}}))

def example_spend_policy_reserve_draft() -> SpendPolicy.ReserveOutcome:
  SpendPolicy.reserve_draft_spend(SpendPolicy.envelope_with_policy(example_spend_policy_policy(), U64.U64{100, 0}, [97], [], []), example_spend_policy_policy(), [SpendPolicy.PolicyOutput{SpendPolicy.PolicyRawScript{[1, 2, 3]}, U64.U64{100, 0}}], [1, 2, 3], [], [97], U64.U64{2000, 0}, SpendPolicy.NoFeeTracking{}, SpendPolicy.DurableRevisionEmpty{}, SpendPolicy.lifecycle_ledger_of(SpendPolicy.LedgerState{False{}, "manual freeze", U64.U64{0, 0}, U64.U64{0, 0}, U64.U64{0, 0}, U64.U64{0, 0}, U64.U64{0, 0}, U64.U64{0, 0}}))

def example_spend_policy_signing_gate() -> SpendPolicy.SigningEffect:
  SpendPolicy.signing_authorization(SpendPolicy.lifecycle_ledger_of(SpendPolicy.LedgerState{False{}, "manual freeze", U64.U64{0, 0}, U64.U64{0, 0}, U64.U64{0, 0}, U64.U64{0, 0}, U64.U64{0, 0}, U64.U64{0, 0}}), U64.U64{0, 0}, [1, 2, 3, 4], U64.U64{2000, 0}, U64.U64{0, 0}, Some{SpendPolicy.PolicyRevision{[7, 0, 0, 0, 0, 0, 0], [97, 103, 101, 110, 116, 45, 97, 49], U64.U64{200, 0}, [97, 49], [9]}}, SpendPolicy.DurableRevisionEmpty{})

def mainnet_header_chain_genesis() -> MainnetDifficulty.State:
  MainnetDifficulty.genesis()

def mainnet_header_chain_extend(state: MainnetDifficulty.State, headers: +List<+List<U32>>) -> Result<&2, &2, MainnetDifficulty.DifficultyError, MainnetDifficulty.State>:
  MainnetDifficulty.extend_batch(state, headers)

def tx_deserialize_checked(+bs: +List<U32>) -> Result<&2, &2, TxBytes.TxWireError, TxBytes.TransactionBytes>:
  TxBytes.deserialize_checked(bs)

def tx_txid(tx: TxBytes.TransactionBytes) -> +List<U32>:
  TxBytes.txid(tx)

def hd_seed_from_mnemonic_nfkd(+words: +List<String>, passphrase_nfkd_utf8: +List<U32>) -> Result<&2, &2, Hd.HdError, +List<U32>>:
  Hd.seed_from_mnemonic_nfkd(words, passphrase_nfkd_utf8)

def hd_master(+seed: +List<U32>) -> Result<&2, &2, Hd.HdError, HdProfile.ExtendedKey>:
  Hd.master(seed)

def hd_derive_path(parent: HdProfile.ExtendedKey, +path: HdProfile.DerivationPath) -> Result<&2, &2, Hd.HdError, HdProfile.ExtendedKey>:
  Hd.derive_path(parent, path)

def hd_encode_base58check(key: HdProfile.ExtendedKey) -> Result<&2, &2, Hd.HdError, String>:
  Hd.encode_base58check(key)

def hd_neuter(parent: HdProfile.ExtendedKey) -> Result<&2, &2, Hd.HdError, HdProfile.ExtendedKey>:
  Hd.neuter(parent)

# BRC-42 text entrypoints. Only a trusted signer may supply a secret.
def brc42_public_child(role: Bkds.Role, secret: +List<U32>, peer: +List<U32>, invoice: +List<U32>) -> Result<&2, &2, Brc42.Brc42Error, +List<U32>>:
  Bkds.public_child(role, secret, peer, invoice)

def brc42_sign(master: +List<U32>, sender: +List<U32>, invoice: +List<U32>, digest: +List<U32>) -> Result<&2, &2, Bkds.SignError, Ecdsa.EcdsaSignature>:
  Bkds.sign(master, sender, invoice, digest)

def hd_derive_child(parent: HdProfile.ExtendedKey, index: U32) -> Result<&2, &2, Hd.HdError, HdProfile.ExtendedKey>:
  Hd.derive_child(parent, index)

# BRC-155 receive discovery (capability 1010): flat wrappers over the pure
# ReceiveDiscovery transitions. Persistence, scanning, internalize and
# clocks remain host-adapter obligations (see the capability note).
def receive_discovery_counter(state: ReceiveDiscovery.ReceiptState) -> U64.U64:
  ReceiveDiscovery.counter(state)

def receive_discovery_allocate(state: ReceiveDiscovery.ReceiptState) -> ReceiveDiscovery.AllocateOutcome:
  ReceiveDiscovery.allocate_next(state)

def receive_discovery_can_discover(state: ReceiveDiscovery.ReceiptState, +index: U64.U64, +op: +List<U32>) -> Bool:
  ReceiveDiscovery.can_discover(state, index, op)

def receive_discovery_discover(+state: ReceiveDiscovery.ReceiptState, +index: U64.U64, +op: +List<U32>, result: ReceiveDiscovery.Ingestion) -> ReceiveDiscovery.ReceiptState:
  ReceiveDiscovery.discover(state, index, op, result)

def receive_discovery_unsee(state: ReceiveDiscovery.ReceiptState, index: U64.U64, +op: +List<U32>) -> ReceiveDiscovery.ReceiptState:
  ReceiveDiscovery.unsee(state, index, op)

def receive_discovery_adopt_receipt(saved: Bool, +candidate: ReceiveDiscovery.ReceiptState, +live: ReceiveDiscovery.ReceiptState) -> ReceiveDiscovery.ReceiptState:
  ReceiveDiscovery.adopt_receipt(saved, candidate, live)

def receive_discovery_adopt_delivery(saved: Bool, +candidate: ReceiveDiscovery.DiscoverySourceState, +live: ReceiveDiscovery.DiscoverySourceState) -> ReceiveDiscovery.DiscoverySourceState:
  ReceiveDiscovery.adopt_delivery(saved, candidate, live)

def receive_discovery_decide_str(+event: ReceiveDiscovery.DeliveredEvent, +state: ReceiveDiscovery.DiscoverySourceState) -> String:
  ReceiveDiscovery.decide_delivery_str(ReceiveDiscovery.decide_delivery(event, state))

def receive_discovery_finish(+event: ReceiveDiscovery.DeliveredEvent, +state: ReceiveDiscovery.DiscoverySourceState, result: ReceiveDiscovery.Ingestion) -> ReceiveDiscovery.DiscoverySourceState:
  ReceiveDiscovery.finish_delivery(event, state, result)

def receive_discovery_commit(decision: ReceiveDiscovery.DeliveryDecision, +state: ReceiveDiscovery.DiscoverySourceState) -> ReceiveDiscovery.DiscoverySourceState:
  ReceiveDiscovery.commit_delivery(decision, state)

def example_receive_discovery_counter() -> U64.U64:
  ReceiveDiscovery.counter(ReceiveDiscovery.ReceiptState{U64.U64{3, 0}, Nil{}})

def example_receive_discovery_allocate() -> ReceiveDiscovery.AllocateOutcome:
  ReceiveDiscovery.allocate_next(ReceiveDiscovery.ReceiptState{U64.U64{3, 0}, Nil{}})

def example_receive_discovery_discover() -> ReceiveDiscovery.ReceiptState:
  ReceiveDiscovery.discover(ReceiveDiscovery.ReceiptState{U64.U64{3, 0}, Con{ReceiveDiscovery.ReceiptEntry{U64.U64{0, 0}, True{}, Nil{}}, Nil{}}}, U64.U64{0, 0}, [97, 46, 48], ReceiveDiscovery.InternalizedDurably{})

def example_receive_discovery_adopt() -> ReceiveDiscovery.ReceiptState:
  ReceiveDiscovery.adopt_receipt(True{}, ReceiveDiscovery.ReceiptState{U64.U64{3, 0}, Nil{}}, ReceiveDiscovery.ReceiptState{U64.U64{3, 0}, Nil{}})

def example_receive_discovery_recover() -> Maybe<&2, ReceiveDiscovery.ReceiptState>:
  ReceiveDiscovery.recover_full(ReceiveDiscovery.ReceiptState{U64.U64{0, 0}, Nil{}}, False{}, U64.U64{2, 0}, 2n)

# BRC-155 prune / deep-scan / recovery decisions at the flat library boundary
# (Sweep 9 N22). The host supplies staleness/funding facts and durable ingestion.
def receive_discovery_prune(+state: ReceiveDiscovery.ReceiptState, +stale_flags: +List<Bool>, +funded_flags: +List<Bool>, result: ReceiveDiscovery.Ingestion) -> ReceiveDiscovery.ReceiptState:
  ReceiveDiscovery.prune_state(state, stale_flags, funded_flags, result)

def receive_discovery_deep_scan_range(+state: ReceiveDiscovery.ReceiptState) -> +List<ReceiveDiscovery.ReceiptEntry>:
  ReceiveDiscovery.deep_scan_range(state)

def receive_discovery_deep_resurrect(+state: ReceiveDiscovery.ReceiptState, +index: U64.U64, funded: Bool, result: ReceiveDiscovery.Ingestion) -> ReceiveDiscovery.ReceiptState:
  ReceiveDiscovery.deep_resurrect(state, index, funded, result)

def receive_discovery_recover_full(+state: ReceiveDiscovery.ReceiptState, force: Bool, +counter: U64.U64, +n: Nat) -> Maybe<&2, ReceiveDiscovery.ReceiptState>:
  ReceiveDiscovery.recover_full(state, force, counter, n)

# Sweep 10 T16: prune staleness + gap-scan stop rule over host clock/scan facts.
def receive_discovery_is_stale(+created_at: U64.U64, +expires_at: Maybe<&2, U64.U64>, +now: U64.U64, +prune_age_ms: U64.U64) -> Bool:
  ReceiveDiscovery.is_stale(created_at, expires_at, now, prune_age_ms)

def receive_discovery_gap_scan(+funded: +List<Bool>, gap_limit: Nat) -> +List<U64.U64>:
  ReceiveDiscovery.gap_scan(funded, gap_limit)

# Sweep 17: gap-scan recovery decision. Funded identities are preserved
# (never renumbered); the frontier is an explicit host policy input.
def receive_discovery_recover_gap(+state: ReceiveDiscovery.ReceiptState, force: Bool, +indexes: +List<U64.U64>, +frontier: U64.U64) -> Maybe<&2, ReceiveDiscovery.ReceiptState>:
  ReceiveDiscovery.recover_gap(state, force, indexes, frontier)

def receive_discovery_recover_gap_scan(+state: ReceiveDiscovery.ReceiptState, force: Bool, +funded: +List<Bool>, gap_limit: Nat, +frontier: U64.U64) -> Maybe<&2, ReceiveDiscovery.ReceiptState>:
  ReceiveDiscovery.recover_gap_scan(state, force, funded, gap_limit, frontier)

# Sweep 18: explicit completion for the counter-less gap scan. gap_step
# consumes one observation (empty / activity / unavailable) and gap_decide
# publishes only a stopped collection; incomplete progress stays resumable and
# can never finalize. A supplied counter (even zero) belongs to recover_full.
def receive_discovery_gap_begin(gap_limit: Nat) -> ReceiveDiscovery.GapProgress:
  ReceiveDiscovery.gap_begin(gap_limit)

def receive_discovery_gap_step(+progress: ReceiveDiscovery.GapProgress, observation: ReceiveDiscovery.GapObservation) -> ReceiveDiscovery.GapProgress:
  ReceiveDiscovery.gap_step(progress, observation)

def receive_discovery_gap_fold(+progress: ReceiveDiscovery.GapProgress, +observations: +List<ReceiveDiscovery.GapObservation>) -> ReceiveDiscovery.GapProgress:
  ReceiveDiscovery.gap_fold(progress, observations)

def receive_discovery_gap_next(+progress: ReceiveDiscovery.GapProgress) -> Maybe<&2, U64.U64>:
  ReceiveDiscovery.gap_next(progress)

def receive_discovery_gap_hits(+progress: ReceiveDiscovery.GapProgress) -> +List<U64.U64>:
  ReceiveDiscovery.gap_hits(progress)

def receive_discovery_gap_done(+progress: ReceiveDiscovery.GapProgress) -> Bool:
  ReceiveDiscovery.gap_done(progress)

def receive_discovery_gap_decide(+state: ReceiveDiscovery.ReceiptState, force: Bool, +progress: ReceiveDiscovery.GapProgress, +frontier: U64.U64) -> ReceiveDiscovery.GapDecision:
  ReceiveDiscovery.gap_decide(state, force, progress, frontier)

def example_receive_discovery_recover_gap() -> Maybe<&2, ReceiveDiscovery.ReceiptState>:
  ReceiveDiscovery.recover_gap(ReceiveDiscovery.ReceiptState{U64.U64{0, 0}, Nil{}}, False{}, [U64.U64{0, 0}, U64.U64{2, 0}, U64.U64{5, 0}], U64.U64{6, 0})


# BRC-38/39 portable wallet document exposure (Sweep 9 N29, library half).
# The C/JS consumer operations remain a separate tracked gap: the generated
# bridge does not dispatch BRC-38 document validation yet.
def brc38_validate_document(+bytes: +List<U32>) -> Result<&2, &2, Brc38Document.Br38Error, Unit>:
  Brc38Document.validate_document(bytes)

def brc38_canonical_document(+bytes: +List<U32>) -> Result<&2, &2, Brc38Document.Br38Error, String>:
  Brc38Document.canonical_document(bytes)

def brc38_validated_canonical_document(+bytes: +List<U32>) -> Result<&2, &2, Brc38Document.Br38Error, String>:
  Brc38Document.validated_canonical_document(bytes)

def brc38_open_and_validate(+bytes: +List<U32>, +key: +List<U32>) -> Result<&2, &2, Brc38Document.Br38ImportError, Unit>:
  Brc38Document.open_brc38_and_validate(bytes, key)

# BRC-96 BEEF V2 / Atomic BEEF SPV verification with explicit agreed-parent outputs (bsv-av1e.67).
def spv_verify_beef_with_known(+bytes: +List<U32>, view: Spv.ChainView, policy: SpvPackage.PackagePolicy, +known_sources: +List<TxValidate.SourceOutput>) -> Result<&2, &2, SpvPackage.PackageError, SpvPackage.KnownPackageResult>:
  SpvPackage.verify_beef_spv_with_known(bytes, view, policy, known_sources)

def spv_verify_atomic_with_known(bytes: +List<U32>, view: Spv.ChainView, policy: SpvPackage.PackagePolicy, +known_sources: +List<TxValidate.SourceOutput>) -> Result<&2, &2, SpvPackage.PackageError, SpvPackage.KnownPackageResult>:
  SpvPackage.verify_atomic_spv_with_known(bytes, view, policy, known_sources)

# BRC-69 & BRC-72 Key Linkage Revelation and Protected Transit (bsv-79e9.1, bsv-79e9.2).
def brc69_is_anyone_pubkey(+sec: +List<U32>) -> Bool:
  KeyLink.is_anyone_pubkey(sec)

def brc69_reveal_root_shared_secret(+prover_priv: +List<U32>, +counterparty_sec: +List<U32>) -> Result<&2, &2, KeyLink.KeyLinkError, +List<U32>>:
  KeyLink.reveal_root_shared_secret(prover_priv, counterparty_sec)

def brc69_reveal_specific_offset(+prover_priv: +List<U32>, +counterparty_sec: +List<U32>, +level: Brc43.SecurityLevel, +protocol: String, +key_id: String) -> Result<&2, &2, KeyLink.KeyLinkError, +List<U32>>:
  KeyLink.reveal_specific_offset(prover_priv, counterparty_sec, level, protocol, key_id)

def brc69_derive_offset_from_shared_secret(+shared_secret_sec: +List<U32>, +invoice_bytes: +List<U32>) -> Result<&2, &2, KeyLink.KeyLinkError, +List<U32>>:
  KeyLink.derive_offset_from_shared_secret(shared_secret_sec, invoice_bytes)

def brc69_derive_child_public_from_offset(+offset_bytes: +List<U32>, +target_pub_sec: +List<U32>) -> Result<&2, &2, KeyLink.KeyLinkError, +List<U32>>:
  KeyLink.derive_child_public_from_offset(offset_bytes, target_pub_sec)

def brc69_derive_brc2_key_from_root_secret(+shared_secret_sec: +List<U32>, +prover_sec: +List<U32>, +counterparty_sec: +List<U32>, +invoice_bytes: +List<U32>) -> Result<&2, &2, KeyLink.KeyLinkError, +List<U32>>:
  KeyLink.derive_brc2_key_from_root_secret(shared_secret_sec, prover_sec, counterparty_sec, invoice_bytes)

def brc72_iso8601_utc_ok(+s: String) -> Bool:
  KeyLink.iso8601_utc_ok(s)

def brc72_counterparty_invoice(+revelation_time: String) -> Result<&2, &2, KeyLink.KeyLinkError, +List<U32>>:
  KeyLink.counterparty_revelation_invoice(revelation_time)

def brc72_specific_invoice(+level: Brc43.SecurityLevel, +protocol: String, +key_id: String) -> Result<&2, &2, KeyLink.KeyLinkError, +List<U32>>:
  KeyLink.specific_revelation_invoice(level, protocol, key_id)

def brc72_encrypt_counterparty_payload(+prover_priv: +List<U32>, +counterparty_sec: +List<U32>, +verifier_sec: +List<U32>, +revelation_time: String, +iv_linkage: +List<U32>) -> Result<&2, &2, KeyLink.KeyLinkError, KeyLink.CounterpartyPayload72>:
  KeyLink.encrypt_counterparty_payload72(prover_priv, counterparty_sec, verifier_sec, revelation_time, iv_linkage)

def brc72_decrypt_counterparty_payload(+verifier_priv: +List<U32>, +rec: KeyLink.CounterpartyPayload72) -> Result<&2, &2, KeyLink.KeyLinkError, KeyLink.DecryptedCounterpartyLinkage72>:
  KeyLink.decrypt_counterparty_payload72(verifier_priv, rec)

def brc72_encrypt_specific_payload(+prover_priv: +List<U32>, +counterparty_sec: +List<U32>, +verifier_sec: +List<U32>, +level: Brc43.SecurityLevel, +protocol: String, +key_id: String, +iv_linkage: +List<U32>) -> Result<&2, &2, KeyLink.KeyLinkError, KeyLink.SpecificPayload72>:
  KeyLink.encrypt_specific_payload72(prover_priv, counterparty_sec, verifier_sec, level, protocol, key_id, iv_linkage)

def brc72_decrypt_specific_payload(+verifier_priv: +List<U32>, +rec: KeyLink.SpecificPayload72) -> Result<&2, &2, KeyLink.KeyLinkError, KeyLink.UnverifiedSpecificLinkage>:
  KeyLink.decrypt_specific_payload72(verifier_priv, rec)

def brc72_reveal_counterparty(+prover_priv: +List<U32>, +counterparty_sec: +List<U32>, +verifier_sec: +List<U32>, +revelation_time: String, +nonce_r: +List<U32>, +iv_linkage: +List<U32>, +iv_proof: +List<U32>) -> Result<&2, &2, KeyLink.KeyLinkError, KeyLink.CounterpartyRevelation>:
  KeyLink.reveal_counterparty_key_linkage(prover_priv, counterparty_sec, verifier_sec, revelation_time, nonce_r, iv_linkage, iv_proof)

def brc72_decrypt_and_verify_counterparty(+verifier_priv: +List<U32>, +rec: KeyLink.CounterpartyRevelation) -> Result<&2, &2, KeyLink.KeyLinkError, KeyLink.VerifiedCounterpartyLinkage>:
  KeyLink.decrypt_and_verify_counterparty_revelation(verifier_priv, rec)

def brc72_reveal_specific(+prover_priv: +List<U32>, +counterparty_sec: +List<U32>, +verifier_sec: +List<U32>, +level: Brc43.SecurityLevel, +protocol: String, +key_id: String, +iv_linkage: +List<U32>, +iv_proof: +List<U32>) -> Result<&2, &2, KeyLink.KeyLinkError, KeyLink.SpecificRevelation>:
  KeyLink.reveal_specific_key_linkage(prover_priv, counterparty_sec, verifier_sec, level, protocol, key_id, iv_linkage, iv_proof)

def brc72_decrypt_and_check_specific(+verifier_priv: +List<U32>, +rec: KeyLink.SpecificRevelation) -> Result<&2, &2, KeyLink.KeyLinkError, KeyLink.UnverifiedSpecificLinkage>:
  KeyLink.decrypt_and_check_specific_revelation(verifier_priv, rec)

def brc100_exec_reveal_counterparty_key_linkage_privileged(+args: Interface100.RevealCounterpartyKeyLinkageArgs, reply: Maybe<&2, Interface100.Response>, +st: Actions.WalletState) -> Interface100.EngineOutcome:
  Interface100.exec_reveal_counterparty_key_linkage_privileged(args, reply, st)

# BRC-94 Schnorr Shared-Secret Proofs & BRC-97 Extensible Proof-Type Format (bsv-79e9.3, bsv-79e9.4).
def brc94_schnorr_transcript(+a_comp: +List<U32>, +b_comp: +List<U32>, +s_comp: +List<U32>, +s_prime_comp: +List<U32>, +r_comp: +List<U32>) -> +List<U32>:
  KeyLink.schnorr_transcript(a_comp, b_comp, s_comp, s_prime_comp, r_comp)

def brc94_schnorr_challenge_bytes(+a_comp: +List<U32>, +b_comp: +List<U32>, +s_comp: +List<U32>, +s_prime_comp: +List<U32>, +r_comp: +List<U32>) -> +List<U32>:
  KeyLink.schnorr_challenge_bytes(a_comp, b_comp, s_comp, s_prime_comp, r_comp)

def brc94_schnorr_prove(+prover_priv: +List<U32>, +counterparty_sec: +List<U32>, +nonce_r: +List<U32>) -> Result<&2, &2, KeyLink.KeyLinkError, KeyLink.RevealedProofBundle>:
  KeyLink.schnorr_prove(prover_priv, counterparty_sec, nonce_r)

def brc94_schnorr_verify_bytes(+a_sec: +List<U32>, +b_sec: +List<U32>, +s_sec: +List<U32>, +proof_bytes: +List<U32>) -> Result<&2, &2, KeyLink.KeyLinkError, KeyLink.VerifiedCounterpartyLinkage>:
  KeyLink.verify_counterparty_linkage_bytes(a_sec, b_sec, s_sec, proof_bytes)

def brc97_parse_proof_envelope(+bs: +List<U32>) -> Result<&2, &2, KeyLink.KeyLinkError, KeyLink.SpecificProofEnvelope>:
  KeyLink.parse_proof_envelope(bs)

def brc97_serialize_proof_envelope(tag: U32, payload: +List<U32>) -> +List<U32>:
  KeyLink.serialize_proof_envelope(tag, payload)

def brc97_parse_counterparty_proof(+bs: +List<U32>) -> Result<&2, &2, KeyLink.KeyLinkError, KeyLink.SchnorrProof>:
  KeyLink.parse_schnorr_proof_bytes(bs)

def brc97_serialize_counterparty_proof(p: KeyLink.SchnorrProof) -> +List<U32>:
  KeyLink.serialize_schnorr_proof(p)

def brc97_parse_response_scalar_bytes(+z: +List<U32>) -> Result<&2, &2, KeyLink.KeyLinkError, +List<U32>>:
  KeyLink.parse_response_scalar_bytes(z)

# BRC-140 Threshold Key Sharing (Shamir over Fp) & BRC-157 Entropy-Rooted Backup and Recovery (bsv-79e9.7, bsv-79e9.8).
def brc140_threshold_pair_ok(+n: Nat, +m: Nat) -> Bool:
  Recovery.threshold_pair_ok(n, m)

def brc140_share_check(+r: Recovery.ShareRecord) -> Recovery.ShareDecision:
  Recovery.share_check(r)

def brc140_decode_backup(s: String) -> Result<&2, &2, Recovery.ShareError, Recovery.Backup140>:
  Recovery.decode_backup(s)

def brc140_split_shares(+key: +List<U32>, +n: Nat, +m: Nat, +seed: +List<U32>, blocks: +List<+List<U32>>) -> Result<&2, &2, Recovery.ShareError, +List<String>>:
  Recovery.split_shares(key, n, m, seed, blocks)

def brc140_reconstruct_shares(shares: +List<String>) -> Result<&2, &2, Recovery.ShareError, +List<U32>>:
  Recovery.reconstruct_shares(shares)

def brc157_entropy_decision(+bs: +List<U32>) -> Recovery.EntropyDecision:
  Recovery.entropy_decision(bs)

def brc157_import_mnemonic(+words: +List<String>) -> Result<&2, &2, Recovery.RecoveryError, Recovery.RecoveryEntropy>:
  Recovery.import_mnemonic(words)

def brc157_recover_entropy(+tag: String, +key: +List<U32>, +original_width: Maybe<&2, Nat>) -> Result<&2, &2, Recovery.RecoveryError, Recovery.RecoveryEntropy>:
  Recovery.recover_entropy(tag, key, original_width)

def brc157_recover_mnemonic(+tag: String, +key: +List<U32>, +original_width: Maybe<&2, Nat>) -> Result<&2, &2, Recovery.RecoveryError, +List<String>>:
  Recovery.recover_mnemonic(tag, key, original_width)

# BRC-154 Pluggable Share Vaults (bsv-79e9.9).
def brc154_info_check(+name: String, +auth_methods: +List<String>) -> Result<&2, &2, Vaults.Vault154Error, Unit>:
  Vaults.brc154_info_check(name, auth_methods)

def brc154_lifecycle_allows_enroll(+s: Vaults.BackupLifecycleStatus) -> Bool:
  Vaults.lifecycle_allows_enroll(s)

def brc154_lifecycle_allows_retrieve_at(+s: Vaults.BackupLifecycleStatus, +retire_at: Maybe<&2, U64.U64>, +now: U64.U64) -> Bool:
  Vaults.brc154_lifecycle_allows_retrieve_at(s, retire_at, now)

def brc154_enroll_check(+s: Vaults.BackupLifecycleStatus, +share: String) -> Result<&2, &2, Vaults.Vault154Error, Unit>:
  Vaults.brc154_enroll_check(s, share)

def brc154_deposit_plan_ok(+origins: +List<String>, +shares: +List<String>) -> Result<&2, &2, Vaults.Vault154Error, Unit>:
  Vaults.brc154_deposit_plan_ok(origins, shares)

# BRC-38 / BRC-39 / BRC-40 Wallet Data Format, Encryption & Sync (bsv-79e9.10, bsv-79e9.11, bsv-79e9.12).
def brc38_select_export_from_source_bytes(+bytes: +List<U32>, +uid_neg: Bool, +uid_mag: U64.U64) -> Result<&2, &2, Brc38Document.Br38Error, String>:
  Brc38Document.select_export_from_source_bytes(bytes, uid_neg, uid_mag)

def brc38_import_plan_document(+bytes: +List<U32>) -> Result<&2, &2, Brc38Document.Br38Error, +List<Brc38Document.Br38ImportOp>>:
  Brc38Document.import_plan_document(bytes)

def brc39_parse_envelope(+bytes: +List<U32>) -> Result<&2, &2, OutpointMetadata.OutpointMetaError, OutpointMetadata.EnvelopeHeader>:
  OutpointMetadata.parse_envelope(bytes)

def brc39_seal_envelope(+plaintext: +List<U32>, +key: +List<U32>, +salt: +List<U32>, +nonce: +List<U32>, +iterations: U32, +memory_kib: U32, +parallelism: U32) -> Result<&2, &2, OutpointMetadata.EnvelopeOpenError, +List<U32>>:
  OutpointMetadata.seal_envelope(plaintext, key, salt, nonce, iterations, memory_kib, parallelism)

def brc39_open_envelope(+bytes: +List<U32>, +key: +List<U32>) -> Result<&2, &2, OutpointMetadata.EnvelopeOpenError, +List<U32>>:
  OutpointMetadata.open_envelope(bytes, key)

def brc39_seal_document(+plaintext: +List<U32>, +key: +List<U32>, +salt: +List<U32>, +nonce: +List<U32>, +iterations: U32, +memory_kib: U32, +parallelism: U32) -> Result<&2, &2, Brc38Document.Br38ImportError, +List<U32>>:
  Brc38Document.seal_brc38_document(plaintext, key, salt, nonce, iterations, memory_kib, parallelism)

def brc39_open_document(+bytes: +List<U32>, +key: +List<U32>) -> Result<&2, &2, Brc38Document.Br38ImportError, +List<U32>>:
  Brc38Document.open_brc38_document(bytes, key)

def brc40_sync_entity_names() -> +List<String>:
  OutpointMetadata.sync_entity_names()

def brc40_validate_offsets(+offsets: +List<OutpointMetadata.SyncOffset>) -> Result<&2, &2, OutpointMetadata.OutpointMetaError, Unit>:
  OutpointMetadata.validate_offsets(offsets)

def brc40_sync_cursor(+since: Maybe<&2, String>, +counts: +List<U32>) -> Result<&2, &2, OutpointMetadata.OutpointMetaError, OutpointMetadata.SyncCursor>:
  OutpointMetadata.sync_cursor(since, counts)

def brc40_sync_cycle_complete(+entity_states: +List<Bool>) -> Result<&2, &2, OutpointMetadata.OutpointMetaError, Bool>:
  OutpointMetadata.sync_cycle_complete(entity_states)

def brc40_sync_cursor_advance(+cursor: OutpointMetadata.SyncCursor, +complete: Bool, +cycle_max_updated: Maybe<&2, String>) -> Result<&2, &2, OutpointMetadata.OutpointMetaError, OutpointMetadata.SyncCursor>:
  OutpointMetadata.sync_cursor_advance(cursor, complete, cycle_max_updated)

def brc40_id_map_advance(+existing: Maybe<&2, OutpointMetadata.IdMapEntry>, +producer_id: U64.U64, +local_id: U64.U64) -> Result<&2, &2, OutpointMetadata.OutpointMetaError, OutpointMetadata.IdMapEntry>:
  OutpointMetadata.id_map_advance(existing, producer_id, local_id)

def brc40_merge_output_delta(+row: OutpointMetadata.WalletOutputRow, +delta: OutpointMetadata.OutputDelta) -> Result<&2, &2, OutpointMetadata.OutpointMetaError, OutpointMetadata.WalletOutputRow>:
  OutpointMetadata.merge_output_delta(row, delta)

# BRC-76 GASP Graph-Aware Sync Protocol (bsv-79e9.13).
def brc76_inv_ok(+record: GraphSync.InvRecord) -> Result<&2, &2, GraphSync.InvError, GraphSync.InvOk>:
  GraphSync.inv_ok(record)

def brc76_inv_inputs_bound(+raw: +List<U32>, +spent: +List<GraphSync.InvSpentInput>) -> Bool:
  GraphSync.inv_inputs_bound(raw, spent)

def brc76_gasp_decide(+knowledge: GraphSync.ItemKnowledge) -> GraphSync.SyncDecision:
  GraphSync.gasp_decide(knowledge)

def brc76_gasp_next_step(has_tx: Bool, metadata_matches: Bool) -> GraphSync.SyncDecision:
  GraphSync.gasp_next_step(has_tx, metadata_matches)

def brc76_scan_inv(point: GraphSync.InvOutpoint, raw: Maybe<&2, +List<U32>>, proof: Maybe<&2, GraphSync.InvProof>, view: Spv.ChainView, policy: SpvPackage.PackagePolicy) -> GraphSync.ScanOutcome:
  GraphSync.scan_inv(point, raw, proof, view, policy)

