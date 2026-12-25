import Base
import ./listing100.bend as Listing100
import ../protocols/common.bend as Common
import ../primitives/validated.bend as Validated
import ../primitives/hash.bend as Hash
import ../crypto/der.bend as Der
import ../crypto/public_key.bend as SecKey
import ../crypto/scalar256.bend as Scalar
import ../crypto/secp256k1_limb.bend as SecpLimb
import ../crypto/inverse256.bend as Inverse
import ../crypto/hmac.bend as Hmac
import ../crypto/aes_gcm.bend as AesGcm
import ../crypto/ecdsa_limb.bend as EcdsaLimb
import ../crypto/brc43_contract.bend as Brc43
import ../primitives/u64.bend as U64
import ../primitives/fe256.bend as Fe256
import ../transactions/outpoint.bend as Prevout
import ../transactions/tx_bytes.bend as TxBytes
import ../transactions/beef_wire.bend as BeefWire
import ../transactions/atomic_beef.bend as AtomicBeef
import ../transactions/validate.bend as TxValidate
import ../merkle/spv.bend as Spv
import ../merkle/spv_package.bend as SpvPackage
import ./method_types.bend as Methods
import ./permissions.bend as WP
import ../protocols/permissions.bend as Perms
import ./queries100.bend as WQ
import ./action_package100.bend as ActionPackage100
import ./actions100.bend as Actions100
import ../protocols/wallet_assets.bend as Assets

# ==============================================================================
# BRC-100: Unified, Vendor-Neutral, Unchanging and Open BSV Wallet-to-Application
# Interface (bsv-plan-wallet-methods)
#
# Reference (local text wins): ReferenceRepos/BRCs/wallet/0100.md
#   - "The Wallet Interface" section (the pinned TypeScript interface),
#   - "ABI Specification" / "Method Calls Specification" (binary wire format),
#   - "Data Types and Constraints" / "Error Handling and Validation" /
#     "Restrictions on Protocol and Basket Namespaces".
#   ReferenceRepos/ts-stack/packages/sdk/src/wallet/Wallet.interfaces.ts
#   ReferenceRepos/ts-stack/packages/sdk/src/wallet/WalletArgumentValidation.ts
#   ReferenceRepos/ts-stack/packages/sdk/src/wallet/WalletResultValidation.ts
#   ReferenceRepos/ts-stack/packages/sdk/src/wallet/validationHelpers.ts
#
# WHAT THIS MODULE IS
#   The pinned 28-method interface as pure algebraic types:
#     * MethodGroup - Actions | Outputs | Crypto | Certificates | Status.
#     * Method      - exactly the 28 pinned methods (ABI call codes 1-28).
#                     NO broadcastAction: the pinned interface has none; the
#                     historical toy module (pkgs/wallet/brc100.bend) and its
#                     broadcast_action are NOT referenced here and are NOT an
#                     interface member.
#     * Request / Response - closed request/response sum types, one constructor
#                     per method plus RespError (uniform BRC-100 error object)
#                     and RespUnsupported.
#     * Argument/result records for every method, with the required/optional
#                     distinction preserved as Maybe<...>: an absent optional is
#                     None; a PRESENT-BUT-MALFORMED optional rejects. The
#                     default is NEVER applied inside validation.
#     * validate_request / validate_response - checked boundaries returning
#                     Done{...} or Fail{Common.Diagnostic}. Present optional
#                     fields are checked; absent ones pass through.
#     * capability_state - every pinned method reports ValidationReady{}
#                     (schema + validation implemented here) while EXECUTION is
#                     explicitly unsupported for all 28: host_call always
#                     returns RespUnsupported{...}; a pure library has no
#                     wallet host, keys or network and must not fabricate one.
#
# BOUNDS PARITY NOTES (local text wins; deviations are deliberate and recorded)
#   * String limits are enforced as UTF-8 BYTE lengths (the current
#     interoperable SDK validation measures bytes, not JS characters).
#   * Basket/label/tag identifiers: 1..300 UTF-8 bytes after normalization.
#     This module rejects CONTROL CODEPOINTS and applies no silent trim; the
#     reserved "p " basket prefix check applies to the normalized view.
#     BRC-100 "Rules for Basket Names" (5..400) is the namespace/permission
#     restriction; the operative basket rule is BRC-46 ("between 1 and 300
#     UTF-8 bytes"). The discrepancy is recorded, not resolved by silently
#     picking one.
#   * SatoshiValue: bounded to [0, 2.1e15] matching the installed validator's
#     effective behavior (its only call site passes no minimum). The BRC-100
#     typedef says @minimum 1; that discrepancy is recorded, not hidden.
#     Values are the repo's checked U64 (pkgs/primitives/u64.bend); no Nat
#     magnitude anywhere.
#   * protocolID level: 0|1|2 (BRC-100 SecurityLevels Silent/App/Counterparty).
#     The protocol NAME reuses the full BRC-43 rule set from
#     pkgs/crypto/brc43_contract.bend (charset, spacing, 5..400 vs 430 for
#     "specific linkage revelation ", no " protocol" suffix, no "p " prefix,
#     no "admin" prefix).
#   * counterparty: 'self' | 'anyone' | 66-hex compressed public key, curve
#     checked through pkgs/crypto/public_key.bend (x in field, point on
#     secp256k1), matching the installed validator.
#   * HexString: even length, hex digits (case-insensitive decode, lower
#     emissions handled by callers; stored strings are returned as given).
#     TXIDHexString = exactly 64; PubKeyHex = exactly 66; header = exactly
#     160 (80 bytes); DER signatures = canonical DER, <= 72 bytes.
#   * OutpointString: <64-hex txid>.<canonical decimal vout <= 2^32-1>.
#   * ActionStatus wire codes (1-8) are documented, not wired: the binary ABI
#     codec itself is NOT implemented here (see coverage doc).
#
# WHAT THIS MODULE IS NOT
#   * Not a wallet. No key storage, no signing, no network, no BEEF emit.
#     host_call() has exactly one correct behavior here and takes it.
#   * Not a full transaction-evidence binder (WalletResultValidation.ts binds a
#     signed createAction result to the request that authorized it; that is the
#     wallet-lifecycle scope).
#   * Not the binary ABI codec (call codes are pinned via call_code(), wire
#     serialization is not implemented here).
#   * No default values are applied: defaults (signAndProcess=true, ...) are
#     the caller's/host's concern; validation only checks.
# ==============================================================================

# --------------------------------------------------------------------------
# Groups
# --------------------------------------------------------------------------

type MethodGroup is Data:
  Actions{}
  Outputs{}
  Crypto{}
  Certificates{}
  Status{}

# Method and ActionStatus live in pkgs/wallet/method_types.bend (imported as Methods)
# so interface100.bend can route to permissions.bend and queries100.bend cycle-free.

type Capability is Data:
  ValidationReady{}
  Unsupported{why: String}

type WalletNetwork is Data:
  Mainnet{}
  Testnet{}

type AcquisitionProtocol is Data:
  Issuance{}
  Direct{}

type TrustSelf is Data:
  Known{}

type LabelQuery is Data:
  LabelAny{}
  LabelAll{}

type TagQuery is Data:
  TagAny{}
  TagAll{}

type IncludeMode is Data:
  LockingScripts{}
  EntireTransactions{}

type InternalizeProtocol is Data:
  WalletPaymentTag{}
  BasketInsertionTag{}

type SendWithResultStatus is Data:
  SendUnproven{}
  SendSending{}
  SendFailed{}

type ListOffset is Data:
  OffsetFromOldest{n: U32}
  OffsetFromNewest{n: U32}

# Trusted-explicit protocol tuple: [securityLevel 0|1|2, protocolName]; the
# name bytes are the normalized UTF-8 encoding (lowercase, trimmed).

type ReviewActionResultStatus is Data:
  ReviewSuccess{}
  ReviewDoubleSpend{}
  ReviewServiceError{}
  ReviewInvalidTx{}

# Negative listOutputs offsets: -1 (newest first) <-> OffsetFromNewest{0};
# -(n+1) <-> OffsetFromNewest{n}. Positive or zero <-> OffsetFromOldest{n}.

type WalletProtocol is Data:
  WalletProtocol{security: U32, name: +List<U32>}

# counterparty: 'self' | 'anyone' | 33-byte compressed SEC public key

type Counterparty is Data:
  Self{}
  Anyone{}
  Explicit{sec: +List<U32>}

type CertificateField is Data:
  CertificateField{name: String, value: String}

type KeyringEntry is Data:
  KeyringEntry{name: String, key: String}

# --------------------------------------------------------------------------
# Transaction group records
# --------------------------------------------------------------------------

type CreateActionInput is Data:
  CreateActionInput{outpoint: String, inputDescription: String, +unlockingScript: Maybe<&2, String>, +unlockingScriptLength: Maybe<&2, U32>, +sequenceNumber: Maybe<&2, U32>}

type CreateActionOutput is Data:
  CreateActionOutput{lockingScript: String, satoshis: U64.U64, outputDescription: String, +basket: Maybe<&2, String>, +customInstructions: Maybe<&2, String>, +tags: Maybe<&2, +List<String>>}

type CreateActionOptions is Data:
  CreateActionOptions{+signAndProcess: Maybe<&2, Bool>, +acceptDelayedBroadcast: Maybe<&2, Bool>, +trustSelf: Maybe<&2, TrustSelf>, +knownTxids: Maybe<&2, +List<String>>, +returnTXIDOnly: Maybe<&2, Bool>, +noSend: Maybe<&2, Bool>, +noSendChange: Maybe<&2, +List<String>>, +sendWith: Maybe<&2, +List<String>>, +randomizeOutputs: Maybe<&2, Bool>}

type CreateActionArgs is Data:
  CreateActionArgs{description: String, +inputBEEF: Maybe<&2, +List<U32>>, +inputs: Maybe<&2, +List<CreateActionInput>>, +outputs: Maybe<&2, +List<CreateActionOutput>>, +lockTime: Maybe<&2, U32>, +version: Maybe<&2, U32>, +labels: Maybe<&2, +List<String>>, +options: Maybe<&2, CreateActionOptions>}

type SignableTransaction is Data:
  SignableTransaction{+tx: +List<U32>, reference: String}

type SendWithResult is Data:
  SendWithResult{txid: String, status: SendWithResultStatus}

type CreateActionResult is Data:
  CreateActionResult{+txid: Maybe<&2, String>, +tx: Maybe<&2, +List<U32>>, +noSendChange: Maybe<&2, +List<String>>, +sendWithResults: Maybe<&2, +List<SendWithResult>>, +signableTransaction: Maybe<&2, SignableTransaction>}

type SignActionSpend is Data:
  SignActionSpend{unlockingScript: String, +sequenceNumber: Maybe<&2, U32>}

type SpendsEntry is Data:
  SpendsEntry{index: U32, spend: SignActionSpend}

type SignActionOptions is Data:
  SignActionOptions{+acceptDelayedBroadcast: Maybe<&2, Bool>, +returnTXIDOnly: Maybe<&2, Bool>, +noSend: Maybe<&2, Bool>, +sendWith: Maybe<&2, +List<String>>}

type SignActionArgs is Data:
  SignActionArgs{+spends: +List<SpendsEntry>, reference: String, +options: Maybe<&2, SignActionOptions>}

type SignActionResult is Data:
  SignActionResult{+txid: Maybe<&2, String>, +tx: Maybe<&2, +List<U32>>, +sendWithResults: Maybe<&2, +List<SendWithResult>>}

type AbortActionArgs is Data:
  AbortActionArgs{reference: String}

type AbortActionResult is Data:
  AbortActionResult{aborted: Bool}

type ListActionsArgs is Data:
  ListActionsArgs{+labels: +List<String>, +labelQueryMode: Maybe<&2, LabelQuery>, +includeLabels: Maybe<&2, Bool>, +includeInputs: Maybe<&2, Bool>, +includeInputSourceLockingScripts: Maybe<&2, Bool>, +includeInputUnlockingScripts: Maybe<&2, Bool>, +includeOutputs: Maybe<&2, Bool>, +includeOutputLockingScripts: Maybe<&2, Bool>, +limit: Maybe<&2, U32>, +offset: Maybe<&2, U32>, +seekPermission: Maybe<&2, Bool>}

type WalletActionInput is Data:
  WalletActionInput{sourceOutpoint: String, sourceSatoshis: U64.U64, +sourceLockingScript: Maybe<&2, String>, +unlockingScript: Maybe<&2, String>, inputDescription: String, sequenceNumber: U32}

type WalletActionOutput is Data:
  WalletActionOutput{satoshis: U64.U64, +lockingScript: Maybe<&2, String>, spendable: Bool, +customInstructions: Maybe<&2, String>, +tags: +List<String>, outputIndex: U32, outputDescription: String, basket: String}

type WalletAction is Data:
  WalletAction{txid: String, satoshis: U64.U64, status: Methods.ActionStatus, isOutgoing: Bool, description: String, +labels: Maybe<&2, +List<String>>, version: U32, lockTime: U32, +inputs: Maybe<&2, +List<WalletActionInput>>, +outputs: Maybe<&2, +List<WalletActionOutput>>}

type ListActionsResult is Data:
  ListActionsResult{totalActions: U32, +actions: +List<WalletAction>}

type WalletPayment is Data:
  WalletPayment{derivationPrefix: String, derivationSuffix: String, senderIdentityKey: String}

type BasketInsertion is Data:
  BasketInsertion{basket: String, +customInstructions: Maybe<&2, String>, +tags: Maybe<&2, +List<String>>}

type InternalizeOutput is Data:
  InternalizeOutput{outputIndex: U32, protocol: InternalizeProtocol, +paymentRemittance: Maybe<&2, WalletPayment>, +insertionRemittance: Maybe<&2, BasketInsertion>}

type InternalizeActionArgs is Data:
  InternalizeActionArgs{+tx: +List<U32>, +outputs: +List<InternalizeOutput>, description: String, +labels: Maybe<&2, +List<String>>, +seekPermission: Maybe<&2, Bool>}

type InternalizeActionResult is Data:
  InternalizeActionResult{accepted: Bool}

# Review-action shape carried by the pinned interface (createAction with
# acceptDelayedBroadcast=false). Shared result vocabulary.

type ReviewActionResult is Data:
  ReviewActionResult{txid: String, status: ReviewActionResultStatus, +competingTxs: Maybe<&2, +List<String>>, +competingBeef: Maybe<&2, +List<U32>>}

# --------------------------------------------------------------------------
# Outputs group records
# --------------------------------------------------------------------------

type ListOutputsArgs is Data:
  ListOutputsArgs{basket: String, +tags: Maybe<&2, +List<String>>, +tagQueryMode: Maybe<&2, TagQuery>, +include: Maybe<&2, IncludeMode>, +includeEntireTransactions: Maybe<&2, Bool>, +includeCustomInstructions: Maybe<&2, Bool>, +includeTags: Maybe<&2, Bool>, +includeLabels: Maybe<&2, Bool>, +limit: Maybe<&2, U32>, +offset: Maybe<&2, ListOffset>, +seekPermission: Maybe<&2, Bool>}

type WalletOutput is Data:
  WalletOutput{satoshis: U64.U64, +lockingScript: Maybe<&2, String>, spendable: Bool, +customInstructions: Maybe<&2, String>, +tags: Maybe<&2, +List<String>>, outpoint: String, +labels: Maybe<&2, +List<String>>}

type ListOutputsResult is Data:
  ListOutputsResult{totalOutputs: U64.U64, +beef: Maybe<&2, +List<U32>>, +outputs: +List<WalletOutput>}

type RelinquishOutputArgs is Data:
  RelinquishOutputArgs{basket: String, output: String}

type RelinquishOutputResult is Data:
  RelinquishOutputResult{relinquished: Bool}

# --------------------------------------------------------------------------
# Crypto group records
# --------------------------------------------------------------------------

# Shared WalletEncryptionArgs head (protocolID, keyID, counterparty,
# privileged, privilegedReason, seekPermission); Bend has no record embedding,
# so the fields repeat.

type GetPublicKeyArgs is Data:
  GetPublicKeyArgs{+protocolID: Maybe<&2, WalletProtocol>, +keyID: Maybe<&2, String>, +counterparty: Maybe<&2, Counterparty>, +privileged: Maybe<&2, Bool>, +privilegedReason: Maybe<&2, String>, +seekPermission: Maybe<&2, Bool>, +identityKey: Maybe<&2, Bool>, +forSelf: Maybe<&2, Bool>}

type GetPublicKeyResult is Data:
  GetPublicKeyResult{publicKey: String}

type RevealCounterpartyKeyLinkageArgs is Data:
  RevealCounterpartyKeyLinkageArgs{counterparty: String, verifier: String, +privileged: Maybe<&2, Bool>, +privilegedReason: Maybe<&2, String>}

type RevealSpecificKeyLinkageArgs is Data:
  RevealSpecificKeyLinkageArgs{counterparty: Counterparty, verifier: String, protocolID: WalletProtocol, keyID: String, +privileged: Maybe<&2, Bool>, +privilegedReason: Maybe<&2, String>}

type KeyLinkageResult is Data:
  KeyLinkageResult{+encryptedLinkage: +List<U32>, +encryptedLinkageProof: +List<U32>, prover: String, verifier: String, counterparty: String}

type RevealCounterpartyKeyLinkageResult is Data:
  RevealCounterpartyKeyLinkageResult{+encryptedLinkage: +List<U32>, +encryptedLinkageProof: +List<U32>, prover: String, verifier: String, counterparty: String, revelationTime: String}

type RevealSpecificKeyLinkageResult is Data:
  RevealSpecificKeyLinkageResult{+encryptedLinkage: +List<U32>, +encryptedLinkageProof: +List<U32>, prover: String, verifier: String, counterparty: String, protocolID: WalletProtocol, keyID: String, proofType: U32}

type WalletEncryptArgs is Data:
  WalletEncryptArgs{protocolID: WalletProtocol, keyID: String, +counterparty: Maybe<&2, Counterparty>, +privileged: Maybe<&2, Bool>, +privilegedReason: Maybe<&2, String>, +seekPermission: Maybe<&2, Bool>, +plaintext: +List<U32>}

type WalletEncryptResult is Data:
  WalletEncryptResult{+ciphertext: +List<U32>}

type WalletDecryptArgs is Data:
  WalletDecryptArgs{protocolID: WalletProtocol, keyID: String, +counterparty: Maybe<&2, Counterparty>, +privileged: Maybe<&2, Bool>, +privilegedReason: Maybe<&2, String>, +seekPermission: Maybe<&2, Bool>, +ciphertext: +List<U32>}

type WalletDecryptResult is Data:
  WalletDecryptResult{+plaintext: +List<U32>}

type CreateHmacArgs is Data:
  CreateHmacArgs{protocolID: WalletProtocol, keyID: String, +counterparty: Maybe<&2, Counterparty>, +privileged: Maybe<&2, Bool>, +privilegedReason: Maybe<&2, String>, +seekPermission: Maybe<&2, Bool>, +data: +List<U32>}

type CreateHmacResult is Data:
  CreateHmacResult{+hmac: +List<U32>}

type VerifyHmacArgs is Data:
  VerifyHmacArgs{protocolID: WalletProtocol, keyID: String, +counterparty: Maybe<&2, Counterparty>, +privileged: Maybe<&2, Bool>, +privilegedReason: Maybe<&2, String>, +seekPermission: Maybe<&2, Bool>, +data: +List<U32>, +hmac: +List<U32>}

type VerifyHmacResult is Data:
  VerifyHmacResult{valid: Bool}

type CreateSignatureArgs is Data:
  CreateSignatureArgs{protocolID: WalletProtocol, keyID: String, +counterparty: Maybe<&2, Counterparty>, +privileged: Maybe<&2, Bool>, +privilegedReason: Maybe<&2, String>, +seekPermission: Maybe<&2, Bool>, +data: Maybe<&2, +List<U32>>, +hashToDirectlySign: Maybe<&2, +List<U32>>}

type CreateSignatureResult is Data:
  CreateSignatureResult{+signature: +List<U32>}

type VerifySignatureArgs is Data:
  VerifySignatureArgs{protocolID: WalletProtocol, keyID: String, +counterparty: Maybe<&2, Counterparty>, +privileged: Maybe<&2, Bool>, +privilegedReason: Maybe<&2, String>, +seekPermission: Maybe<&2, Bool>, +data: Maybe<&2, +List<U32>>, +hashToDirectlyVerify: Maybe<&2, +List<U32>>, +signature: +List<U32>, +forSelf: Maybe<&2, Bool>}

type VerifySignatureResult is Data:
  VerifySignatureResult{valid: Bool}

# --------------------------------------------------------------------------
# Certificates group records
# --------------------------------------------------------------------------

type PartialWalletCertificate is Data:
  PartialWalletCertificate{+certType: Maybe<&2, String>, +subject: Maybe<&2, String>, +serialNumber: Maybe<&2, String>, +certifier: Maybe<&2, String>, +revocationOutpoint: Maybe<&2, String>, +signature: Maybe<&2, String>, +fields: Maybe<&2, +List<CertificateField>>}

type WalletCertificate is Data:
  WalletCertificate{certType: String, subject: String, serialNumber: String, certifier: String, revocationOutpoint: String, signature: String, +fields: +List<CertificateField>}

type IdentityCertifier is Data:
  IdentityCertifier{name: String, iconUrl: String, description: String, trust: U32}

type IdentityCertificate is Data:
  IdentityCertificate{certType: String, subject: String, serialNumber: String, certifier: String, revocationOutpoint: String, signature: String, +fields: +List<CertificateField>, certifierInfo: IdentityCertifier, +publiclyRevealedKeyring: +List<KeyringEntry>, +decryptedFields: +List<CertificateField>}

type AcquireCertificateArgs is Data:
  AcquireCertificateArgs{certType: String, certifier: String, acquisitionProtocol: AcquisitionProtocol, +fields: +List<CertificateField>, +serialNumber: Maybe<&2, String>, +revocationOutpoint: Maybe<&2, String>, +signature: Maybe<&2, String>, +certifierUrl: Maybe<&2, String>, +keyringRevealer: Maybe<&2, String>, +keyringForSubject: Maybe<&2, +List<KeyringEntry>>, +privileged: Maybe<&2, Bool>, +privilegedReason: Maybe<&2, String>}

type CertificateResult is Data:
  CertificateResult{certType: String, subject: String, serialNumber: String, certifier: String, revocationOutpoint: String, signature: String, +fields: +List<CertificateField>, +keyring: Maybe<&2, +List<KeyringEntry>>, +verifier: Maybe<&2, String>}

type ListCertificatesArgs is Data:
  ListCertificatesArgs{+certifiers: +List<String>, +types: +List<String>, +limit: Maybe<&2, U32>, +offset: Maybe<&2, U32>, +privileged: Maybe<&2, Bool>, +privilegedReason: Maybe<&2, String>}

type ListCertificatesResult is Data:
  ListCertificatesResult{totalCertificates: U32, +certificates: +List<CertificateResult>}

type ProveCertificateArgs is Data:
  ProveCertificateArgs{certificate: PartialWalletCertificate, +fieldsToReveal: +List<String>, verifier: String, +privileged: Maybe<&2, Bool>, +privilegedReason: Maybe<&2, String>}

type ProveCertificateResult is Data:
  ProveCertificateResult{+keyringForVerifier: +List<KeyringEntry>, +certificate: Maybe<&2, WalletCertificate>, +verifier: Maybe<&2, String>}

type RelinquishCertificateArgs is Data:
  RelinquishCertificateArgs{certType: String, serialNumber: String, certifier: String}

type RelinquishCertificateResult is Data:
  RelinquishCertificateResult{relinquished: Bool}

type DiscoverByIdentityKeyArgs is Data:
  DiscoverByIdentityKeyArgs{identityKey: String, +limit: Maybe<&2, U32>, +offset: Maybe<&2, U32>, +seekPermission: Maybe<&2, Bool>}

type DiscoverByAttributesArgs is Data:
  DiscoverByAttributesArgs{+attributes: +List<CertificateField>, +limit: Maybe<&2, U32>, +offset: Maybe<&2, U32>, +seekPermission: Maybe<&2, Bool>}

type DiscoverCertificatesResult is Data:
  DiscoverCertificatesResult{totalCertificates: U32, +certificates: +List<IdentityCertificate>}

# --------------------------------------------------------------------------
# Status group records
# --------------------------------------------------------------------------

type AuthenticatedResult is Data:
  AuthenticatedResult{authenticated: Bool}

type GetHeightResult is Data:
  GetHeightResult{height: U32}

type GetHeaderArgs is Data:
  GetHeaderArgs{height: U32}

type GetHeaderResult is Data:
  GetHeaderResult{header: String}

type GetNetworkResult is Data:
  GetNetworkResult{network: WalletNetwork}

type GetVersionResult is Data:
  GetVersionResult{version: String}

# --------------------------------------------------------------------------
# Uniform BRC-100 error object (status is always "error")
# --------------------------------------------------------------------------

type WalletError is Data:
  WalletError{status: String, code: String, description: String, +context: Maybe<&2, String>}

# --------------------------------------------------------------------------
# Outpoint walker (poison-state; strictly self-contained defs)
# --------------------------------------------------------------------------

type OutState is Data:
  OutTxid{count: Nat}
  OutVout{txid_n: Nat, value: U32, digits: Nat, zero_first: Bool}
  OutPoison{}

type PrefixSt is Data:
  PrefixFirst{}
  PrefixGotP{}
  PrefixReserved{}
  PrefixNot{}

type FracSt is Data:
  FracDigit{count: Nat}
  FracZone{term: U32}
  FracOffset{body: String}
  FracPoison{}

type VerSt is Data:
  VerStart{}
  VerVendor{}
  VerMain{}
  VerMinor{}
  VerPatch{}
  VerBad{}
  VerOk{}

type BasketCharSt is Data:
  BcsStart{}
  BcsWord{}
  BcsSpace{}
  BcsBad{}

type Brc99St is Data:
  B99Start{}
  B99GotP{}
  B99Scheme0{}
  B99Scheme1{}
  B99Rest0{}
  B99Ok{}
  B99Bad{}

type Request is Data:
  ReqCreateAction{args: CreateActionArgs}
  ReqSignAction{args: SignActionArgs}
  ReqAbortAction{args: AbortActionArgs}
  ReqListActions{args: ListActionsArgs}
  ReqInternalizeAction{args: InternalizeActionArgs}
  ReqListOutputs{args: ListOutputsArgs}
  ReqRelinquishOutput{args: RelinquishOutputArgs}
  ReqGetPublicKey{args: GetPublicKeyArgs}
  ReqRevealCounterpartyKeyLinkage{args: RevealCounterpartyKeyLinkageArgs}
  ReqRevealSpecificKeyLinkage{args: RevealSpecificKeyLinkageArgs}
  ReqEncrypt{args: WalletEncryptArgs}
  ReqDecrypt{args: WalletDecryptArgs}
  ReqCreateHmac{args: CreateHmacArgs}
  ReqVerifyHmac{args: VerifyHmacArgs}
  ReqCreateSignature{args: CreateSignatureArgs}
  ReqVerifySignature{args: VerifySignatureArgs}
  ReqAcquireCertificate{args: AcquireCertificateArgs}
  ReqListCertificates{args: ListCertificatesArgs}
  ReqProveCertificate{args: ProveCertificateArgs}
  ReqRelinquishCertificate{args: RelinquishCertificateArgs}
  ReqDiscoverByIdentityKey{args: DiscoverByIdentityKeyArgs}
  ReqDiscoverByAttributes{args: DiscoverByAttributesArgs}
  ReqIsAuthenticated{}
  ReqWaitForAuthentication{}
  ReqGetHeight{}
  ReqGetHeaderForHeight{args: GetHeaderArgs}
  ReqGetNetwork{}
  ReqGetVersion{}

type Response is Data:
  RespCreateAction{result: CreateActionResult}
  RespSignAction{result: SignActionResult}
  RespAbortAction{result: AbortActionResult}
  RespListActions{result: ListActionsResult}
  RespInternalizeAction{result: InternalizeActionResult}
  RespListOutputs{result: ListOutputsResult}
  RespRelinquishOutput{result: RelinquishOutputResult}
  RespGetPublicKey{result: GetPublicKeyResult}
  RespRevealCounterpartyKeyLinkage{result: RevealCounterpartyKeyLinkageResult}
  RespRevealSpecificKeyLinkage{result: RevealSpecificKeyLinkageResult}
  RespEncrypt{result: WalletEncryptResult}
  RespDecrypt{result: WalletDecryptResult}
  RespCreateHmac{result: CreateHmacResult}
  RespVerifyHmac{result: VerifyHmacResult}
  RespCreateSignature{result: CreateSignatureResult}
  RespVerifySignature{result: VerifySignatureResult}
  RespAcquireCertificate{result: WalletCertificate}
  RespListCertificates{result: ListCertificatesResult}
  RespProveCertificate{result: ProveCertificateResult}
  RespRelinquishCertificate{result: RelinquishCertificateResult}
  RespDiscoverByIdentityKey{result: DiscoverCertificatesResult}
  RespDiscoverByAttributes{result: DiscoverCertificatesResult}
  RespIsAuthenticated{result: AuthenticatedResult}
  RespWaitForAuthentication{result: AuthenticatedResult}
  RespGetHeight{result: GetHeightResult}
  RespGetHeaderForHeight{result: GetHeaderResult}
  RespGetNetwork{result: GetNetworkResult}
  RespGetVersion{result: GetVersionResult}
  RespError{error: WalletError}
  RespUnsupported{why: String}

# Constructor-family tag for the laws: 1 = method result, 2 = error, 3 =
# unsupported.

def group_tag(g: MethodGroup) -> U32:
  match g:
    case Actions{}:
      1
    case Outputs{}:
      2
    case Crypto{}:
      3
    case Certificates{}:
      4
    case Status{}:
      5

def group_name(+g: MethodGroup) -> String:
  match g:
    case Actions{}:
      "actions"
    case Outputs{}:
      "outputs"
    case Crypto{}:
      "crypto"
    case Certificates{}:
      "certificates"
    case Status{}:
      "status"

# --------------------------------------------------------------------------
# The 28 pinned methods (ABI call codes 1-28; BRC-100 "Method Calls
# Specification" section). Declaration order matches the ABI table.
# --------------------------------------------------------------------------

def call_code(+m: Methods.Method) -> U32:
  match m:
    case Methods.CreateAction{}:
      1
    case Methods.SignAction{}:
      2
    case Methods.AbortAction{}:
      3
    case Methods.ListActions{}:
      4
    case Methods.InternalizeAction{}:
      5
    case Methods.ListOutputs{}:
      6
    case Methods.RelinquishOutput{}:
      7
    case Methods.GetPublicKey{}:
      8
    case Methods.RevealCounterpartyKeyLinkage{}:
      9
    case Methods.RevealSpecificKeyLinkage{}:
      10
    case Methods.Encrypt{}:
      11
    case Methods.Decrypt{}:
      12
    case Methods.CreateHmac{}:
      13
    case Methods.VerifyHmac{}:
      14
    case Methods.CreateSignature{}:
      15
    case Methods.VerifySignature{}:
      16
    case Methods.AcquireCertificate{}:
      17
    case Methods.ListCertificates{}:
      18
    case Methods.ProveCertificate{}:
      19
    case Methods.RelinquishCertificate{}:
      20
    case Methods.DiscoverByIdentityKey{}:
      21
    case Methods.DiscoverByAttributes{}:
      22
    case Methods.IsAuthenticated{}:
      23
    case Methods.WaitForAuthentication{}:
      24
    case Methods.GetHeight{}:
      25
    case Methods.GetHeaderForHeight{}:
      26
    case Methods.GetNetwork{}:
      27
    case Methods.GetVersion{}:
      28

def method_group(+m: Methods.Method) -> MethodGroup:
  match m:
    case Methods.CreateAction{}:
      Actions{}
    case Methods.SignAction{}:
      Actions{}
    case Methods.AbortAction{}:
      Actions{}
    case Methods.ListActions{}:
      Actions{}
    case Methods.InternalizeAction{}:
      Actions{}
    case Methods.ListOutputs{}:
      Outputs{}
    case Methods.RelinquishOutput{}:
      Outputs{}
    case Methods.GetPublicKey{}:
      Crypto{}
    case Methods.RevealCounterpartyKeyLinkage{}:
      Crypto{}
    case Methods.RevealSpecificKeyLinkage{}:
      Crypto{}
    case Methods.Encrypt{}:
      Crypto{}
    case Methods.Decrypt{}:
      Crypto{}
    case Methods.CreateHmac{}:
      Crypto{}
    case Methods.VerifyHmac{}:
      Crypto{}
    case Methods.CreateSignature{}:
      Crypto{}
    case Methods.VerifySignature{}:
      Crypto{}
    case Methods.AcquireCertificate{}:
      Certificates{}
    case Methods.ListCertificates{}:
      Certificates{}
    case Methods.ProveCertificate{}:
      Certificates{}
    case Methods.RelinquishCertificate{}:
      Certificates{}
    case Methods.DiscoverByIdentityKey{}:
      Certificates{}
    case Methods.DiscoverByAttributes{}:
      Certificates{}
    case Methods.IsAuthenticated{}:
      Status{}
    case Methods.WaitForAuthentication{}:
      Status{}
    case Methods.GetHeight{}:
      Status{}
    case Methods.GetHeaderForHeight{}:
      Status{}
    case Methods.GetNetwork{}:
      Status{}
    case Methods.GetVersion{}:
      Status{}

def all_methods() -> +List<Methods.Method>:
  [
    Methods.CreateAction{}, Methods.SignAction{}, Methods.AbortAction{}, Methods.ListActions{}, Methods.InternalizeAction{},
    Methods.ListOutputs{}, Methods.RelinquishOutput{},
    Methods.GetPublicKey{}, Methods.RevealCounterpartyKeyLinkage{}, Methods.RevealSpecificKeyLinkage{},
    Methods.Encrypt{}, Methods.Decrypt{}, Methods.CreateHmac{}, Methods.VerifyHmac{}, Methods.CreateSignature{}, Methods.VerifySignature{},
    Methods.AcquireCertificate{}, Methods.ListCertificates{}, Methods.ProveCertificate{}, Methods.RelinquishCertificate{},
    Methods.DiscoverByIdentityKey{}, Methods.DiscoverByAttributes{},
    Methods.IsAuthenticated{}, Methods.WaitForAuthentication{}, Methods.GetHeight{}, Methods.GetHeaderForHeight{},
    Methods.GetNetwork{}, Methods.GetVersion{},
  ]

def method_count() -> Nat:
  28n

# --------------------------------------------------------------------------
# Capability state. ValidationReady{} = schema + validators implemented here
# (all 28 pinned methods). EXECUTION is unsupported for all 28: there is no
# wallet host in this library. Unsupported{why} is reserved for methods whose
# schema is not implemented (none of the 28 has that state).
# --------------------------------------------------------------------------

def capability_tag(+c: Capability) -> U32:
  match c:
    case ValidationReady{}:
      1
    case Unsupported{why}:
      2

def notb(+b: Bool) -> Bool:
  match b:
    case True{}:
      False{}
    case False{}:
      True{}

def u32_le(+a: U32, +b: U32) -> Bool:
  (U32.is_lt(a, b) || U32.is_eq(a, b))

def u32_in(+v: U32, +lo: U32, +hi: U32, +why: String) -> Bool:
  (U32.is_ge(v, lo) && u32_le(v, hi))

def height_in(+v: U32, +why: String) -> Bool:
  U32.is_ge(v, 1)

def limit_in(+v: U32, +why: String) -> Bool:
  u32_in(v, 1, 10000, why)

def trust_level_in(+v: U32, +why: String) -> Bool:
  u32_in(v, 1, 10, why)

def hex_digit(+c: U32) -> Bool:
  ((U32.is_ge(c, 48) && U32.is_le(c, 57)) || (U32.is_ge(c, 97) && U32.is_le(c, 102)) || (U32.is_ge(c, 65) && U32.is_le(c, 70)))

def is_digit(+c: U32) -> Bool:
  (U32.is_ge(c, 48) && U32.is_le(c, 57))

def digit_value(+c: U32) -> U32:
  U32.sub(c, 48)

def is_control_cp(+c: U32) -> Bool:
  (U32.is_lt(c, 32) || U32.is_eq(c, 127) || (U32.is_ge(c, 128) && U32.is_le(c, 159)))

def is_surrogate_cp(+c: U32) -> Bool:
  (U32.is_ge(c, 55296) && U32.is_le(c, 57343))

# Valid non-control Unicode scalar value (accepts printable ASCII and multibyte UTF-8;
# rejects C0 0x00..0x1F, DEL 0x7F, C1 0x80..0x9F, UTF-16 surrogates, and > U+10FFFF).
def printable(+c: U32) -> Bool:
  (notb(is_control_cp(c)) && notb(is_surrogate_cp(c)) && U32.is_le(c, 1114111))

def ascii_url_char(+c: U32) -> Bool:
  (U32.is_ge(c, 33) && U32.is_le(c, 126))

def ascii_url_chars_go(+xs: String, +ok: Bool) -> Bool:
  match xs:
    case SNil{}:
      ok
    case SCon{Chr{c}, t}:
      ascii_url_chars_go(t, (ok && ascii_url_char(c)))

def ascii_url_chars(+s: String) -> Bool:
  ascii_url_chars_go(s, True{})

def str_ends_space_go(+s: String, +last_sp: Bool) -> Bool:
  match s:
    case SNil{}:
      last_sp
    case SCon{Chr{c}, t}:
      str_ends_space_go(t, U32.is_eq(c, 32))

def is_trimmed(+s: String) -> Bool:
  match s:
    case SNil{}:
      False{}
    case SCon{Chr{c}, t}:
      (notb(U32.is_eq(c, 32)) && notb(str_ends_space_go(t, False{})))

def hex_digit_value(+c: U32) -> U32:
  U32.sub(c, 48)

def no_controls_go(+xs: String, +ok: Bool) -> Bool:
  match xs:
    case SNil{}:
      ok
    case SCon{Chr{c}, t}:
      no_controls_go(t, (ok && printable(c)))

def no_controls(+s: String) -> Bool:
  no_controls_go(s, True{})

def list_len_go(+xs: +List<U32>, +acc: Nat) -> Nat:
  match xs:
    case Nil{}:
      acc
    case _ <> t:
      list_len_go(t, (1n + acc : Nat))

def list_len_u32(+xs: +List<U32>) -> Nat:
  list_len_go(xs, 0n)

def codepoints(+s: String) -> +List<U32>:
  match s:
    case SNil{}:
      Nil{}
    case SCon{Chr{x}, t}:
      x <> codepoints(t)

# UTF-8 byte length of s; None when a code point cannot encode.

def utf8_byte_len_enc(+enc: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Maybe<&2, Nat>:
  match enc:
    case Done{bs}:
      Some{list_len_u32(bs)}
    case Fail{_}:
      None{}

def utf8_byte_len(+s: String) -> Maybe<&2, Nat>:
  utf8_byte_len_enc(Common.utf8_encode(codepoints(s)))

def nat_between_m(+n: Nat, +min_b: Nat, +max_b: Nat) -> Bool:
  (Nat.is_ge(n, min_b) && Nat.is_le(n, max_b))

def utf8_byte_len_m(+m: Maybe<&2, Nat>, +min_b: Nat, +max_b: Nat) -> Bool:
  match m:
    case None{}:
      False{}
    case Some{n}:
      nat_between_m(n, min_b, max_b)

def utf8_byte_len_ok(+s: String, +min_b: Nat, +max_b: Nat) -> Bool:
  utf8_byte_len_m(utf8_byte_len(s), min_b, max_b)

# BRC-100 ActionDescriptionString5to2000Characters counts Unicode scalars.
def action_description_ok(+s: String) -> Bool:
  nat_between_m(list_len_u32(codepoints(s)), 5n, 2000n) && utf8_byte_len_ok(s, 5n, 8000n)

def page_limit(n: Maybe<&2, U32>) -> U32:
  match n:
    case None{}: 10
    case Some{v}: v

def str_len_in(+s: String, +min_b: Nat, +max_b: Nat) -> Bool:
  utf8_byte_len_ok(s, min_b, max_b)

def opt_str_len_in(+v: Maybe<&2, String>, +min_b: Nat, +max_b: Nat) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{s}:
      str_len_in(s, min_b, max_b)

# Hex gate: even length, hex digits only, [min_c, max_c] characters.

def hex_go(+s: String, +parity: Bool, +ok: Bool, +n: Nat) -> (Nat & Bool):
  match s:
    case SNil{}:
      (n, (ok && notb(parity)))
    case SCon{Chr{c}, t}:
      hex_go(t, notb(parity), (ok && hex_digit(c)), (1n + n : Nat))

def hex_arrived(r: (Nat & Bool), +min_c: Nat, +max_c: Nat) -> Bool:
  match r:
    case (n, ok):
      (ok && nat_between_m(n, min_c, max_c))

def hex_str_in(+s: String, +min_c: Nat, +max_c: Nat) -> Bool:
  hex_arrived(hex_go(s, False{}, True{}, 0n), min_c, max_c)

def opt_hex_in(+v: Maybe<&2, String>, +min_c: Nat, +max_c: Nat) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{s}:
      hex_str_in(s, min_c, max_c)

def txid_hex_in(+s: String) -> Bool:
  hex_str_in(s, 64n, 64n)

def hex_decode_into(+d: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match d:
    case Done{bs}:
      Done{bs}
    case Fail{_}:
      Fail{Common.Invalid{"invalid hexadecimal byte string"}}

def hex_decode_eq(+s: String) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  hex_decode_into(Common.hex_decode(s))

# Full curve check through the pinned public-key codec.

def pubkey_curve(+pk: Result<&2, &2, SecKey.SecError, SecKey.SecPubKey>) -> Bool:
  match pk:
    case Done{_}:
      True{}
    case Fail{_}:
      False{}

def pubkey_decoded(+d: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Bool:
  match d:
    case Fail{_}:
      False{}
    case Done{bs}:
      pubkey_curve(SecKey.decode_sec_pubkey(bs))

def pubkey_shape(+ok: Bool, +s: String) -> Bool:
  match ok:
    case False{}:
      False{}
    case True{}:
      pubkey_decoded(hex_decode_eq(s))

def pubkey_in(+s: String) -> Bool:
  pubkey_shape(hex_str_in(s, 66n, 66n), s)

def der_sig_bytes_into(+p: Result<&2, &2, Der.DerError, Der.DerSignature>, +n: Nat) -> Bool:
  match p:
    case Done{_}:
      Nat.is_le(n, 72n)
    case Fail{_}:
      False{}

def der_sig_bytes_in(+bs: +List<U32>) -> Bool:
  (Validated.bytes_ok(bs) && der_sig_bytes_into(Der.der_parse(bs), list_len_u32(bs)))

def der_hex_decoded(+d: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Bool:
  match d:
    case Fail{_}:
      False{}
    case Done{bs}:
      der_sig_bytes_in(bs)

def der_hex_shape(+ok: Bool, +s: String) -> Bool:
  match ok:
    case False{}:
      False{}
    case True{}:
      der_hex_decoded(hex_decode_eq(s))

def der_sig_hex_in(+s: String) -> Bool:
  der_hex_shape(hex_str_in(s, 16n, 144n), s)

def b64_bounds(+n: Nat, +min_b: Nat, +max_b: Nat) -> Bool:
  (Nat.is_ge(n, min_b) && Nat.is_le(n, max_b))

def b64_into_bool(+d: Result<&2, &2, Common.Diagnostic, +List<U32>>, +min_b: Nat, +max_b: Nat) -> Bool:
  match d:
    case Done{bs}:
      b64_bounds(list_len_u32(bs), min_b, max_b)
    case Fail{_}:
      False{}

def base64_in(+s: String, +min_b: Nat, +max_b: Nat) -> Bool:
  b64_into_bool(Common.b64_decode(s), min_b, max_b)

def opt_base64_in(+v: Maybe<&2, String>, +min_b: Nat, +max_b: Nat) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{s}:
      base64_in(s, min_b, max_b)

# --------------------------------------------------------------------------
# Literal-alphabet fields (closed sums)
# --------------------------------------------------------------------------

def out_end_vout(+full: Bool, +digits: Nat) -> Bool:
  match full:
    case False{}:
      False{}
    case True{}:
      match digits:
        case 0n:
          False{}
        case 1n+p:
          True{}

def out_end(+st: OutState) -> Bool:
  match st:
    case OutTxid{n}:
      False{}
    case OutPoison{}:
      False{}
    case OutVout{txid_n, _, digits, _}:
      out_end_vout(Nat.is_eq(txid_n, 64n), digits)

def txid_dot(+full: Bool, +txid_n: Nat) -> OutState:
  match full:
    case True{}:
      OutVout{txid_n, 0, 0n, False{}}
    case False{}:
      OutPoison{}

def txid_hex(+ok: Bool, +count: Nat) -> OutState:
  match ok:
    case True{}:
      OutTxid{(1n + count : Nat)}
    case False{}:
      OutPoison{}

def txid_step(+txid_n: Nat, +dot: Bool, +hex_ok: Bool, +full: Bool) -> OutState:
  match dot:
    case True{}:
      txid_dot(full, txid_n)
    case False{}:
      txid_hex(hex_ok, txid_n)

def vout_first(+d0: Bool, +d: U32, +txid_n: Nat, +digits: Nat) -> OutState:
  match d0:
    case True{}:
      OutVout{txid_n, 0, (1n + digits : Nat), True{}}
    case False{}:
      OutVout{txid_n, d, (1n + digits : Nat), False{}}

def vout_rest_edge(+edge: Bool, +d: U32, +value: U32, +digits: Nat, +txid_n: Nat) -> OutState:
  match edge:
    case True{}:
      OutPoison{}
    case False{}:
      OutVout{txid_n, ((value * 10) + d : U32), (1n + digits : Nat), False{}}

def vout_rest_checked(+ovr1: Bool, +edge: Bool, +d: U32, +value: U32, +digits: Nat, +txid_n: Nat) -> OutState:
  match ovr1:
    case True{}:
      OutPoison{}
    case False{}:
      vout_rest_edge(edge, d, value, digits, txid_n)

def vout_rest(+zero_first: Bool, +ovr1: Bool, +edge: Bool, +d: U32, +value: U32, +digits: Nat, +txid_n: Nat) -> OutState:
  match zero_first:
    case True{}:
      OutPoison{}
    case False{}:
      vout_rest_checked(ovr1, edge, d, value, digits, txid_n)

def vout_decide(+digit: Bool, +d: U32, +first: Bool, +d0: Bool, +zero_first: Bool, +ovr1: Bool, +edge: Bool, +value: U32, +digits: Nat, +txid_n: Nat) -> OutState:
  match digit:
    case False{}:
      OutPoison{}
    case True{}:
      match first:
        case True{}:
          vout_first(d0, d, txid_n, digits)
        case False{}:
          vout_rest(zero_first, ovr1, edge, d, value, digits, txid_n)

def vout_collect(+c: U32, +value: U32, +digits: Nat, +txid_n: Nat, +zero_first: Bool) -> OutState:
  vout_decide(is_digit(c), digit_value(c), Nat.is_eq(digits, 0n), U32.is_eq(digit_value(c), 0), zero_first, U32.is_ge(value, 429496730), (U32.is_eq(value, 429496729) && U32.is_lt(5, digit_value(c))), value, digits, txid_n)

def outpoint_go(+s: String, +st: OutState) -> Bool:
  match s:
    case SNil{}:
      out_end(st)
    case SCon{Chr{c}, t}:
      match st:
        case OutTxid{count}:
          outpoint_go(t, txid_step(count, U32.is_eq(c, 46), (hex_digit(c) && Nat.is_lt(count, 64n)), Nat.is_eq(count, 64n)))
        case OutVout{txid_n, value, digits, zero_first}:
          outpoint_go(t, vout_collect(c, value, digits, txid_n, zero_first))
        case OutPoison{}:
          outpoint_go(t, OutPoison{})

def outpoint_in(+s: String) -> Bool:
  outpoint_go(s, OutTxid{0n})

def opt_outpoint_in(+v: Maybe<&2, String>) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{s}:
      outpoint_in(s)

# String list helpers (exact byte equality)

def str_eq(+a: String, +b: String, +eq: Bool) -> Bool:
  match a:
    case SNil{}:
      match b:
        case SNil{}:
          eq
        case SCon{h, t}:
          False{}
    case SCon{Chr{x}, ta}:
      match b:
        case SNil{}:
          False{}
        case SCon{Chr{y}, tb}:
          str_eq(ta, tb, (eq && U32.is_eq(x, y)))

def str_list_contains(+xs: +List<String>, +y: String) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case x <> t:
      (str_eq(x, y, True{}) || str_list_contains(t, y))

def str_list_dup_go(+xs: +List<String>, +y: String, +found: Bool) -> Bool:
  match xs:
    case Nil{}:
      found
    case x <> t:
      match found:
        case True{}:
          True{}
        case False{}:
          str_list_dup_go(t, y, str_eq(x, y, True{}))

def str_list_has_dup(+xs: +List<String>) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case x <> t:
      (str_list_dup_go(t, x, False{}) || str_list_has_dup(t))

# Basket/label/tag identifier: 1..300 UTF-8 bytes, trimmed, no control codepoints,
# accepts valid multibyte UTF-8.

def ident_in(+s: String) -> Bool:
  (utf8_byte_len_ok(s, 1n, 300n) && no_controls(s) && is_trimmed(s))

def str_list_in(+xs: +List<String>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case x <> t:
      (ident_in(x) && str_list_in(t))

def opt_str_list_in(+v: Maybe<&2, +List<String>>) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{xs}:
      str_list_in(xs)

# Reserved BRC-99 "p " prefix (normalized view: leading spaces skipped,
# case-insensitive 'p', single space). State-machine walker; classifiers
# return states, the walker recurses into itself.

def prefix_first_p(+is_p: Bool) -> PrefixSt:
  match is_p:
    case True{}:
      PrefixGotP{}
    case False{}:
      PrefixNot{}

def prefix_first_pick(+is_space: Bool, +is_p: Bool) -> PrefixSt:
  match is_space:
    case True{}:
      PrefixFirst{}
    case False{}:
      prefix_first_p(is_p)

def prefix_first(+c: U32) -> PrefixSt:
  prefix_first_pick(U32.is_eq(c, 32), (U32.is_eq(c, 112) || U32.is_eq(c, 80)))

def prefix_after_pick(+is_space: Bool) -> PrefixSt:
  match is_space:
    case True{}:
      PrefixReserved{}
    case False{}:
      PrefixNot{}

def prefix_after_p(+c: U32) -> PrefixSt:
  prefix_after_pick(U32.is_eq(c, 32))

def prefix_final(+st: PrefixSt) -> Bool:
  match st:
    case PrefixReserved{}:
      True{}
    case PrefixFirst{}:
      False{}
    case PrefixGotP{}:
      False{}
    case PrefixNot{}:
      False{}

def basket_p_go(+s: String, +st: PrefixSt) -> Bool:
  match s:
    case SNil{}:
      prefix_final(st)
    case SCon{Chr{c}, t}:
      match st:
        case PrefixFirst{}:
          basket_p_go(t, prefix_first(c))
        case PrefixGotP{}:
          basket_p_go(t, prefix_after_p(c))
        case PrefixReserved{}:
          basket_p_go(t, PrefixReserved{})
        case PrefixNot{}:
          basket_p_go(t, PrefixNot{})

def basket_p_prefixed(+s: String) -> Bool:
  basket_p_go(s, PrefixFirst{})

# Application basket identifiers vs BRC-46/BRC-99/host-internal scopes:
# - BRC-100 lines 362-375 (prose): 5..400 chars, lowercase ASCII letters/digits/
#   single spaces only, no consecutive spaces, no trailing " basket", not
#   "default", no "admin" prefix, no "p " prefix (BRC-99).
# - BRC-100 line 546 (BasketStringUnder300Characters) & BRC-46 line 23:
#   max 300 UTF-8 bytes.
# Explicit conflict resolution:
# - `basket_in` (application request boundary) enforces the safe interoperable
#   intersection: 5..300 ASCII chars with all BRC-100 prose charset and
#   exclusion rules.
# - `brc100_prose_basket_in` exposes the 5..400 prose ceiling (301..400 vs 401+).
# - `brc46_basket_in` preserves BRC-46's 1..300 UTF-8 byte scope while still
#   excluding "default", "admin*", and "p *".
# - `brc99_scheme_basket_in` preserves BRC-99's `p <schemeId> <rest>` structure
#   for permission-module dispatch.
# - `host_basket_in` / `basket_or_empty` preserves host-internal stored/response
#   baskets ("default", "change", "admin...", "", or 1..300 UTF-8 bytes).

def is_lower_ascii(+c: U32) -> Bool:
  (U32.is_ge(c, 97) && U32.is_le(c, 122))

def to_lower_ascii_pick(is_upper: Bool, +c: U32) -> U32:
  match is_upper:
    case True{}:
      (c + 32 : U32)
    case False{}:
      c

def to_lower_ascii(+c: U32) -> U32:
  to_lower_ascii_pick((U32.is_ge(c, 65) && U32.is_le(c, 90)), c)

def str_eq_fast(+a: String, +b: String) -> Bool:
  match a b:
    case SNil{} SNil{}:
      True{}
    case SCon{Chr{x}, ta} SCon{Chr{y}, tb}:
      (U32.is_eq(x, y) && str_eq_fast(ta, tb))
    case _ _:
      False{}

def str_eq_ci(+a: String, +b: String) -> Bool:
  match a b:
    case SNil{} SNil{}:
      True{}
    case SCon{Chr{x}, ta} SCon{Chr{y}, tb}:
      (U32.is_eq(to_lower_ascii(x), to_lower_ascii(y)) && str_eq_ci(ta, tb))
    case _ _:
      False{}

def str_starts_with(+s: String, +pfx: String) -> Bool:
  match s pfx:
    case _ SNil{}:
      True{}
    case SNil{} SCon{_, _}:
      False{}
    case SCon{Chr{c}, st} SCon{Chr{p}, pt}:
      (U32.is_eq(c, p) && str_starts_with(st, pt))

def str_drop(+n: Nat, +s: String) -> String:
  match n:
    case 0n:
      s
    case 1n+p:
      match s:
        case SNil{}:
          SNil{}
        case SCon{_, t}:
          str_drop(p, t)

def str_starts_with_ci(+s: String, +pfx: String) -> Bool:
  match s pfx:
    case _ SNil{}:
      True{}
    case SNil{} SCon{_, _}:
      False{}
    case SCon{Chr{c}, st} SCon{Chr{p}, pt}:
      (U32.is_eq(to_lower_ascii(c), to_lower_ascii(p)) && str_starts_with_ci(st, pt))

def str_ends_with(+s: String, +sfx: String) -> Bool:
  match s:
    case SNil{}:
      str_eq_fast(SNil{}, sfx)
    case SCon{h, t}:
      (str_eq_fast(SCon{h, t}, sfx) || str_ends_with(t, sfx))

def is_basket_ascii_char(+c: U32) -> Bool:
  (is_lower_ascii(c) || is_digit(c))

def bcs_word_or_bad(ok: Bool) -> BasketCharSt:
  match ok:
    case True{}:
      BcsWord{}
    case False{}:
      BcsBad{}

def bcs_word_next(is_sp: Bool, ok: Bool) -> BasketCharSt:
  match is_sp:
    case True{}:
      BcsSpace{}
    case False{}:
      bcs_word_or_bad(ok)

def bcs_step(st: BasketCharSt, +c: U32) -> BasketCharSt:
  match st:
    case BcsStart{}:
      bcs_word_or_bad(is_basket_ascii_char(c))
    case BcsWord{}:
      bcs_word_next(U32.is_eq(c, 32), is_basket_ascii_char(c))
    case BcsSpace{}:
      bcs_word_or_bad(is_basket_ascii_char(c))
    case BcsBad{}:
      BcsBad{}

def bcs_final(st: BasketCharSt) -> Bool:
  match st:
    case BcsWord{}:
      True{}
    case _:
      False{}

def basket_chars_go(+s: String, +st: BasketCharSt) -> Bool:
  match s:
    case SNil{}:
      bcs_final(st)
    case SCon{Chr{c}, t}:
      basket_chars_go(t, bcs_step(st, c))

def basket_chars_ok(+s: String) -> Bool:
  basket_chars_go(s, BcsStart{})

def basket_is_default(+s: String) -> Bool:
  str_eq_ci(s, "default")

def basket_is_admin(+s: String) -> Bool:
  str_starts_with_ci(s, "admin")

def basket_ends_with_basket(+s: String) -> Bool:
  str_ends_with(s, " basket")

def basket_brc100_rules(+s: String, min_n: Nat, max_n: Nat) -> Bool:
  (utf8_byte_len_ok(s, min_n, max_n) && basket_chars_ok(s) && notb(basket_ends_with_basket(s)) && notb(basket_is_admin(s)) && notb(basket_is_default(s)) && notb(basket_p_prefixed(s)))

def basket_in(+s: String) -> Bool:
  basket_brc100_rules(s, 5n, 300n)

def list_outputs_basket_in.pick(is_bal: Bool, +s: String) -> Bool:
  match is_bal:
    case True{}:
      (utf8_byte_len_ok(s, 5n, 300n) && basket_in(str_drop(8n, s)))
    case False{}:
      basket_in(s)

def list_outputs_basket_in(+s: String) -> Bool:
  list_outputs_basket_in.pick(str_starts_with(s, "balance "), s)

def query_label_ok(+s: String) -> Bool:
  (ident_in(s) && notb(str_starts_with_ci(s, "p ")))

def create_label_ok(+s: String) -> Bool:
  (query_label_ok(s) && notb(str_starts_with(s, "reference ")))

def query_labels_ok(+xs: +List<String>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case x <> t:
      (query_label_ok(x) && query_labels_ok(t))

def create_labels_ok(+xs: +List<String>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case x <> t:
      (create_label_ok(x) && create_labels_ok(t))

def opt_create_labels_ok(+v: Maybe<&2, +List<String>>) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{xs}:
      create_labels_ok(xs)

def brc100_prose_basket_in(+s: String) -> Bool:
  basket_brc100_rules(s, 5n, 400n)

def brc46_basket_in(+s: String) -> Bool:
  (ident_in(s) && notb(basket_is_default(s)) && notb(basket_is_admin(s)) && notb(basket_p_prefixed(s)))

def b99_pick(ok: Bool, yes: Brc99St, no: Brc99St) -> Brc99St:
  match ok:
    case True{}:
      yes
    case False{}:
      no

def b99_step(st: Brc99St, +c: U32) -> Brc99St:
  match st:
    case B99Start{}:
      b99_pick(U32.is_eq(c, 112), B99GotP{}, B99Bad{})
    case B99GotP{}:
      b99_pick(U32.is_eq(c, 32), B99Scheme0{}, B99Bad{})
    case B99Scheme0{}:
      b99_pick(U32.is_eq(c, 32), B99Bad{}, B99Scheme1{})
    case B99Scheme1{}:
      b99_pick(U32.is_eq(c, 32), B99Rest0{}, B99Scheme1{})
    case B99Rest0{}:
      B99Ok{}
    case B99Ok{}:
      B99Ok{}
    case B99Bad{}:
      B99Bad{}

def b99_final(st: Brc99St) -> Bool:
  match st:
    case B99Ok{}:
      True{}
    case _:
      False{}

def brc99_go(+s: String, +st: Brc99St) -> Bool:
  match s:
    case SNil{}:
      b99_final(st)
    case SCon{Chr{c}, t}:
      brc99_go(t, b99_step(st, c))

def brc99_scheme_basket_in(+s: String) -> Bool:
  (ident_in(s) && brc99_go(s, B99Start{}))

def host_basket_in(+s: String) -> Bool:
  ident_in(s)

def opt_basket_in(+v: Maybe<&2, String>) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{s}:
      basket_in(s)

def txid_list_in(+xs: +List<String>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case x <> t:
      (txid_hex_in(x) && txid_list_in(t))

def opt_txid_list_in(+v: Maybe<&2, +List<String>>) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{xs}:
      txid_list_in(xs)

# The SDK caps sendWith at MAXIMUM_SEND_WITH_TRANSACTIONS (1000). The 999
# sub-case for new transactions is context-dependent (isNewTx) and not
# modelled here; recorded in the coverage doc.

def outpoint_list_in(+xs: +List<String>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case x <> t:
      (outpoint_in(x) && outpoint_list_in(t))

def opt_outpoint_list_in(+v: Maybe<&2, +List<String>>) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{xs}:
      outpoint_list_in(xs)

# Satoshi value bounds:
# - BRC-100 lines 290, 461-469 (`SatoshiValue`): strictly 1..2100000000000000.
# - Raw Bitcoin consensus transaction outputs (`tx_output_satoshis_in`):
#   permissive 0..2100000000000000 (e.g., 0-sat OP_RETURN data outputs outside
#   the BRC-100 application SatoshiValue domain).

def u64_min_satoshis() -> U64.U64:
  U64.U64{1, 0}

def u64_max_satoshis() -> U64.U64:
  U64.U64{1510424576, 488944}

def satoshis_ge_min(+c: Cmp) -> Bool:
  match c:
    case LT{}:
      False{}
    case EQ{}:
      True{}
    case GT{}:
      True{}

def satoshis_cmp(+c: Cmp) -> Bool:
  match c:
    case GT{}:
      False{}
    case EQ{}:
      True{}
    case LT{}:
      True{}

def tx_output_satoshis_in(+v: U64.U64) -> Bool:
  satoshis_cmp(U64.cmp_u64(v, u64_max_satoshis()))

def satoshis_in(+v: U64.U64) -> Bool:
  (satoshis_ge_min(U64.cmp_u64(v, u64_min_satoshis())) && satoshis_cmp(U64.cmp_u64(v, u64_max_satoshis())))

def literal_true_in(+v: Bool) -> Bool:
  v

def opt_bool_ok(+v: Maybe<&2, Bool>) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{_}:
      True{}

# Level is a wire number 0|1|2 (BRC-100 SecurityLevels).

def level_num_ok(+security: U32) -> Bool:
  (U32.is_eq(security, 0) || U32.is_eq(security, 1) || U32.is_eq(security, 2))

# --------------------------------------------------------------------------
# Checked constructors (return values for the host boundary)
# --------------------------------------------------------------------------

# Wire-level protocol tuple check: the installed ts-sdk validates protocolID
# as [0..2, protocolName] where the name is 5..400 UTF-8 bytes (strict SDK
# rule). The full BRC-43 protocol-name rules (normalized casing, spacing,
# charset, " protocol" suffix, "p " prefix, "admin" prefix, the 430-byte
# specific-linkage-revelation exception) are enforced where they belong:
# pkgs/crypto/brc43_contract.bend at Invoice43 construction. This module does
# NOT re-normalize the name; the stored bytes are the UTF-8 encoding of the
# string as given.

def byte_length_check_n(+n: Nat, +min_b: Nat, +max_b: Nat) -> Bool:
  nat_between_m(n, min_b, max_b)

def byte_length_check(+xs: +List<U32>, min_b: Nat, max_b: Nat) -> Bool:
  byte_length_check_n(list_len_u32(xs), min_b, max_b)

def codepoints_to_string(+cps: +List<U32>) -> String:
  match cps:
    case Nil{}:
      SNil{}
    case +cp <> rest:
      SCon{Chr{cp}, codepoints_to_string(rest)}

def brc43_protocol_bytes_of(r: Result<&2, &2, Common.Diagnostic, Brc43.ProtocolName>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match r:
    case Fail{d}:
      Fail{d}
    case Done{pn}:
      Done{Brc43.protocol_name_bytes(pn)}

def protocol_name_wire(+name_raw: String) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  brc43_protocol_bytes_of(Brc43.make_protocol_name(name_raw))

def brc43_protocol_result_ok(r: Result<&2, &2, Common.Diagnostic, Brc43.ProtocolName>) -> Bool:
  match r:
    case Done{_}:
      True{}
    case Fail{_}:
      False{}

def brc43_protocol_from_decoded(dec: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Bool:
  match dec:
    case Fail{_}:
      False{}
    case Done{cps}:
      brc43_protocol_result_ok(Brc43.make_protocol_name(codepoints_to_string(cps)))

def brc43_protocol_bytes_ok(+bs: +List<U32>) -> Bool:
  (Validated.bytes_ok(bs) && brc43_protocol_from_decoded(Common.utf8_decode(bs)))

def brc43_key_id_result_ok(r: Result<&2, &2, Common.Diagnostic, Common.KeyId>) -> Bool:
  match r:
    case Done{_}:
      True{}
    case Fail{_}:
      False{}

def key_id_valid(+s: String) -> Bool:
  brc43_key_id_result_ok(Brc43.make_key_id(s))

def opt_key_id_valid(+v: Maybe<&2, String>) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{s}:
      key_id_valid(s)

def wallet_protocol_built(n: Result<&2, &2, Common.Diagnostic, +List<U32>>, +security: U32) -> Result<&2, &2, Common.Diagnostic, WalletProtocol>:
  match n:
    case Fail{d}:
      Fail{d}
    case Done{bytes}:
      Done{WalletProtocol{security, bytes}}

def wallet_protocol_named(n: Result<&2, &2, Common.Diagnostic, +List<U32>>, +security: U32, level_ok: Bool) -> Result<&2, &2, Common.Diagnostic, WalletProtocol>:
  match level_ok:
    case False{}:
      Fail{Common.Invalid{"security level must be one of 0, 1 or 2"}}
    case True{}:
      wallet_protocol_built(n, security)

def wallet_protocol_in(+security: U32, +name_raw: String) -> Result<&2, &2, Common.Diagnostic, WalletProtocol>:
  wallet_protocol_named(protocol_name_wire(name_raw), security, level_num_ok(security))

def counterparty_key_bytes(d: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Result<&2, &2, Common.Diagnostic, Counterparty>:
  match d:
    case Fail{d2}:
      Fail{d2}
    case Done{bs}:
      Done{Explicit{bs}}

def counterparty_key_shape(h: Result<&2, &2, Common.Diagnostic, Bool>, +raw: String) -> Result<&2, &2, Common.Diagnostic, Counterparty>:
  match h:
    case Fail{d}:
      Fail{d}
    case Done{_}:
      counterparty_key_bytes(hex_decode_eq(raw))

def pubkey_in_curve_checked(pk: Result<&2, &2, SecKey.SecError, SecKey.SecPubKey>) -> Result<&2, &2, Common.Diagnostic, Bool>:
  match pk:
    case Done{_}:
      Done{True{}}
    case Fail{_}:
      Fail{Common.Invalid{"compressed public key must be 66 hex characters with a 02/03 prefix and an on-curve point"}}

# counterparty wire strings: 'self' | 'anyone' | 66-hex compressed SEC key

def pubkey_in_curve(d: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Result<&2, &2, Common.Diagnostic, Bool>:
  match d:
    case Fail{d2}:
      Fail{d2}
    case Done{bs}:
      pubkey_in_curve_checked(SecKey.decode_sec_pubkey(bs))

def pubkey_in_result(ok: Bool, +raw: String) -> Result<&2, &2, Common.Diagnostic, Bool>:
  match ok:
    case False{}:
      Fail{Common.Invalid{"compressed public key must be 66 hex characters with a 02/03 prefix and an on-curve point"}}
    case True{}:
      pubkey_in_curve(hex_decode_eq(raw))

def counterparty_key(+raw: String) -> Result<&2, &2, Common.Diagnostic, Counterparty>:
  counterparty_key_shape(pubkey_in_result(hex_str_in(raw, 66n, 66n), raw), raw)

def counterparty_in(+raw: String) -> Result<&2, &2, Common.Diagnostic, Counterparty>:
  match raw:
    case SCon{Chr{115}, SCon{Chr{101}, SCon{Chr{108}, SCon{Chr{102}, SNil{}}}}}:
      Done{Self{}}
    case SCon{Chr{97}, SCon{Chr{110}, SCon{Chr{121}, SCon{Chr{111}, SCon{Chr{110}, SCon{Chr{101}, SNil{}}}}}}}:
      Done{Anyone{}}
    case _:
      counterparty_key(raw)

# --------------------------------------------------------------------------
# Presence helpers for cross-field rules (Maybe<&2, ...> contents are loans)
# --------------------------------------------------------------------------

def has_some_s(+v: Maybe<&2, String>) -> Bool:
  match v:
    case None{}:
      False{}
    case Some{_}:
      True{}

def has_some_u32(+v: Maybe<&2, U32>) -> Bool:
  match v:
    case None{}:
      False{}
    case Some{_}:
      True{}

def has_some_bool(+v: Maybe<&2, Bool>) -> Bool:
  match v:
    case None{}:
      False{}
    case Some{_}:
      True{}

def has_some_info(+v: Maybe<&2, IncludeMode>) -> Bool:
  match v:
    case None{}:
      False{}
    case Some{_}:
      True{}

def has_some_xs(+v: Maybe<&2, +List<String>>) -> Bool:
  match v:
    case None{}:
      False{}
    case Some{_}:
      True{}

def has_some_bytes(+v: Maybe<&2, +List<U32>>) -> Bool:
  match v:
    case None{}:
      False{}
    case Some{_}:
      True{}

def has_some_cp(+v: Maybe<&2, Counterparty>) -> Bool:
  match v:
    case None{}:
      False{}
    case Some{_}:
      True{}

def has_some_wp(+v: Maybe<&2, WalletProtocol>) -> Bool:
  match v:
    case None{}:
      False{}
    case Some{_}:
      True{}

def has_some_st(+v: Maybe<&2, SignableTransaction>) -> Bool:
  match v:
    case None{}:
      False{}
    case Some{_}:
      True{}

def has_some_cert(+v: Maybe<&2, WalletCertificate>) -> Bool:
  match v:
    case None{}:
      False{}
    case Some{_}:
      True{}

def bool_is_true(+v: Maybe<&2, Bool>) -> Bool:
  match v:
    case None{}:
      False{}
    case Some{b}:
      b

# privileged=true requires a privilegedReason (5..50 bytes), per the pinned
# SDK validatePrivilege. Absent or false privileged is fine either way.

def priv_reason_len(+v: Maybe<&2, String>) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{s}:
      str_len_in(s, 5n, 50n)

def priv_ok(+v: Maybe<&2, Bool>, +r: Maybe<&2, String>) -> Bool:
  ((notb(bool_is_true(v)) && priv_reason_len(r)) || (bool_is_true(v) && has_some_s(r)))

# opt_priv for crypto-style args: reason present only if privileged or not;
# length enforced at 5..50 whenever present.

def priv_parts(+v: Maybe<&2, Bool>, +r: Maybe<&2, String>) -> Bool:
  (priv_reason_len(r) && ((notb(bool_is_true(v))) || (has_some_s(r))))

def opt_reason_only(+r: Maybe<&2, String>) -> Bool:
  priv_reason_len(r)

# (the full WalletEncryptionArgs-shaped head check is defined with the crypto
# argument validators: keyID 1..800 bytes plus privileged/reason/seekPermission
# handling)

# --------------------------------------------------------------------------
# ISO 8601 timestamp, version string, HTTPS certifier URL
# --------------------------------------------------------------------------


# --------------------------------------------------------------------------
# Code-list helpers (shared by ISO/version/URL walkers)
# --------------------------------------------------------------------------

def list_len_codes_go(+xs: +List<U32>, acc: Nat) -> Nat:
  match xs:
    case Nil{}:
      acc
    case _ <> t:
      list_len_codes_go(t, (1n + acc : Nat))

def list_len_codes(+xs: +List<U32>) -> Nat:
  list_len_codes_go(xs, 0n)

def code_at(+codes: +List<U32>, idx: Nat, fallback: U32) -> U32:
  match codes:
    case Nil{}:
      fallback
    case c <> t:
      match idx:
        case 0n:
          c
        case 1n+p:
          code_at(t, p, fallback)

def digit_at(+codes: +List<U32>, idx: Nat) -> Bool:
  is_digit(code_at(codes, idx, 32))

def eq_at(+codes: +List<U32>, idx: Nat, expect: U32) -> Bool:
  U32.is_eq(code_at(codes, idx, 32), expect)

def pair_at_range(+value: U32, +lo: U32, +hi: U32) -> Bool:
  (U32.is_ge(value, lo) && u32_le(value, hi))

# --------------------------------------------------------------------------
# ISO 8601 timestamp: YYYY-MM-DDTHH:MM:SS[.frac][Z|+HH:MM|-HH:MM]
# Shape-checked; ranges for month/day/hour/minute/second enforced; calendar
# semantics (Feb 30 etc.) NOT checked.
# --------------------------------------------------------------------------

def pair_at_value(hi10: U32, lo1: U32, lo: U32, hi: U32) -> Bool:
  pair_at_range((hi10 + lo1 : U32), lo, hi)

def pair_at(+codes: +List<U32>, +i: Nat, +lo: U32, +hi: U32) -> Bool:
  pair_at_value((digit_value(code_at(codes, i, 48)) * 10 : U32), digit_value(code_at(codes, (1n + i : Nat), 48)), lo, hi)

def iso_fixed_positions(+codes: +List<U32>) -> Bool:
  (digit_at(codes, 0n) && digit_at(codes, 1n) && digit_at(codes, 2n) && digit_at(codes, 3n) && eq_at(codes, 4n, 45) && digit_at(codes, 5n) && digit_at(codes, 6n) && eq_at(codes, 7n, 45) && digit_at(codes, 8n) && digit_at(codes, 9n) && eq_at(codes, 10n, 84) && digit_at(codes, 11n) && digit_at(codes, 12n) && eq_at(codes, 13n, 58) && digit_at(codes, 14n) && digit_at(codes, 15n) && eq_at(codes, 16n, 58) && digit_at(codes, 17n) && digit_at(codes, 18n))

def iso_ranges(+codes: +List<U32>) -> Bool:
  (pair_at(codes, 5n, 1, 12) && pair_at(codes, 8n, 1, 31) && pair_at(codes, 11n, 0, 23) && pair_at(codes, 14n, 0, 59) && pair_at(codes, 17n, 0, 59))

# --------------------------------------------------------------------------
# ISO 8601 tail: bounded grammar, cycle-free state machine.
# --------------------------------------------------------------------------

def skip_str(+s: String, n: Nat) -> String:
  match s:
    case SNil{}:
      SNil{}
    case SCon{c, t}:
      match n:
        case 0n:
          SCon{c, t}
        case 1n+p:
          skip_str(t, p)

def is_sign(+c: U32) -> Bool:
  (U32.is_eq(c, 43) || U32.is_eq(c, 45))

def tail_zone_end(+t: String, why: String) -> Result<&2, &2, Common.Diagnostic, Bool>:
  match t:
    case SNil{}:
      Done{True{}}
    case SCon{h, t2}:
      Fail{Common.Invalid{"timestamp has trailing bytes after Z"}}

def offset_digits_range_checked(ok: Bool, why: String) -> Result<&2, &2, Common.Diagnostic, Bool>:
  match ok:
    case True{}:
      Done{True{}}
    case False{}:
      Fail{Common.Invalid{"timestamp offset out of range"}}

def offset_digits_range(+hh: U32, +mm: U32, why: String) -> Result<&2, &2, Common.Diagnostic, Bool>:
  offset_digits_range_checked((u32_le(hh, 23) && u32_le(mm, 59)), why)

def offset_digits_checked(all_digits: Bool, +h1: U32, +h2: U32, +m1: U32, +m2: U32, why: String) -> Result<&2, &2, Common.Diagnostic, Bool>:
  match all_digits:
    case False{}:
      Fail{Common.Invalid{"timestamp offset must be +/-HH:MM with digits"}}
    case True{}:
      offset_digits_range(((digit_value(h1) * 10 : U32) + digit_value(h2) : U32), ((digit_value(m1) * 10 : U32) + digit_value(m2) : U32), why)

def offset_digits(+h1: U32, +h2: U32, +m1: U32, +m2: U32, why: String) -> Result<&2, &2, Common.Diagnostic, Bool>:
  offset_digits_checked((is_digit(h1) && is_digit(h2) && is_digit(m1) && is_digit(m2)), h1, h2, m1, m2, why)

def offset_bounded(+body: String, why: String) -> Result<&2, &2, Common.Diagnostic, Bool>:
  match body:
    case SCon{Chr{h1}, SCon{Chr{h2}, SCon{Chr{58}, SCon{Chr{m1}, SCon{Chr{m2}, SNil{}}}}}}:
      offset_digits(h1, h2, m1, m2, why)
    case _:
      Fail{Common.Invalid{"timestamp offset must be +/-HH:MM"}}

def frac_final_zone(is_z: Bool, why: String) -> Result<&2, &2, Common.Diagnostic, Bool>:
  match is_z:
    case True{}:
      Done{True{}}
    case False{}:
      Fail{Common.Invalid{why}}

def frac_final(st: FracSt, why: String) -> Result<&2, &2, Common.Diagnostic, Bool>:
  match st:
    case FracZone{term}:
      frac_final_zone(U32.is_eq(term, 90), why)
    case FracOffset{body}:
      offset_bounded(body, why)
    case FracDigit{count}:
      Fail{Common.Invalid{why}}
    case FracPoison{}:
      Fail{Common.Invalid{why}}

def frac_advance_ok(under9: Bool, +count: Nat) -> FracSt:
  match under9:
    case True{}:
      FracDigit{(1n + count : Nat)}
    case False{}:
      FracPoison{}

def frac_advance_or_offset_sign(is_sign: Bool, +t: String) -> FracSt:
  match is_sign:
    case True{}:
      FracOffset{t}
    case False{}:
      FracPoison{}

def frac_advance_or_offset_term(is_z: Bool, is_sign: Bool, +c: U32, +t: String) -> FracSt:
  match is_z:
    case True{}:
      FracZone{90}
    case False{}:
      frac_advance_or_offset_sign(is_sign, t)

def frac_advance_or_offset_zone(at_least1: Bool, is_z: Bool, is_sign: Bool, +c: U32, +t: String) -> FracSt:
  match at_least1:
    case False{}:
      FracPoison{}
    case True{}:
      frac_advance_or_offset_term(is_z, is_sign, c, t)

def frac_advance_or_offset_pick(dig: Bool, under9: Bool, is_z: Bool, is_sign: Bool, at_least1: Bool, +c: U32, +t: String, +count: Nat) -> FracSt:
  match dig:
    case True{}:
      frac_advance_ok(under9, count)
    case False{}:
      frac_advance_or_offset_zone(at_least1, is_z, is_sign, c, t)

def frac_advance_or_offset(+c: U32, +t: String, +count: Nat) -> FracSt:
  frac_advance_or_offset_pick(is_digit(c), Nat.is_le(count, 8n), U32.is_eq(c, 90), is_sign(c), Nat.is_ge(count, 1n), c, t, count)

def frac_step(st: FracSt, +c: U32, +t: String) -> FracSt:
  match st:
    case FracDigit{count}:
      frac_advance_or_offset(c, t, count)
    case FracZone{term}:
      FracPoison{}
    case FracOffset{body}:
      FracPoison{}
    case FracPoison{}:
      FracPoison{}

def iso_frac_go(+s: String, st: FracSt, why: String) -> Result<&2, &2, Common.Diagnostic, Bool>:
  match s:
    case SNil{}:
      frac_final(st, why)
    case SCon{Chr{c}, t}:
      iso_frac_go(t, frac_step(st, c, t), why)

def frac_go_bool(+s: String, count: Nat, why: String) -> Result<&2, &2, Common.Diagnostic, Bool>:
  iso_frac_go(s, FracDigit{count}, why)

def offset_go(+s: String, why: String) -> Result<&2, &2, Common.Diagnostic, Bool>:
  offset_bounded(s, why)

def iso_tail(+s: String, why: String) -> Result<&2, &2, Common.Diagnostic, Bool>:
  match s:
    case SNil{}:
      Fail{Common.Invalid{why}}
    case SCon{Chr{90}, t}:
      tail_zone_end(t, why)
    case SCon{Chr{43}, t}:
      offset_go(t, why)
    case SCon{Chr{45}, t}:
      offset_go(t, why)
    case SCon{Chr{46}, t}:
      frac_go_bool(t, 0n, why)
    case _:
      Fail{Common.Invalid{why}}

def code_list_ok(+s: String) -> Bool:
  (no_controls(s) && nat_between_m(list_len_codes(codepoints(s)), 20n, 36n))

def iso_timestamp_ranges(ranges: Bool, +s: String, why: String) -> Result<&2, &2, Common.Diagnostic, Bool>:
  match ranges:
    case False{}:
      Fail{Common.Invalid{why}}
    case True{}:
      iso_tail(skip_str(s, 19n), why)

def iso_timestamp_fixed(fixed: Bool, +s: String, why: String) -> Result<&2, &2, Common.Diagnostic, Bool>:
  match fixed:
    case False{}:
      Fail{Common.Invalid{why}}
    case True{}:
      iso_timestamp_ranges(iso_ranges(codepoints(s)), s, why)

def iso_timestamp_checked(ok: Bool, +s: String, why: String) -> Result<&2, &2, Common.Diagnostic, Bool>:
  match ok:
    case False{}:
      Fail{Common.Invalid{why}}
    case True{}:
      iso_timestamp_fixed(iso_fixed_positions(codepoints(s)), s, why)

def finish_method(ok: Bool, m: Methods.Method) -> Result<&2, &2, Common.Diagnostic, Methods.Method>:
  match ok:
    case True{}:
      Done{m}
    case False{}:
      Fail{Common.Invalid{"invalid method arguments"}}

def capability_state(+m: Methods.Method) -> Capability:
  match m:
    case _:
      ValidationReady{}

# ==============================================================================
# Validation architecture (Bend 2.0.40: defs are checked in file order and
# only self-recursive; matches scrutinize def parameters or pattern binders
# only). Every leaf check returns Bool; record validators combine the leaf
# results in && expressions and hand the compound Bool to finish_method,
# which matches it. Failures are reported as Common.Invalid with a generic
# per-method message; the conformance fixtures assert the pass/fail class.
# ==============================================================================

# --------------------------------------------------------------------------
# Small helpers (callees first, strictly ordered)
# --------------------------------------------------------------------------

def iso_timestamp_in(+s: String, why: String) -> Result<&2, &2, Common.Diagnostic, Bool>:
  iso_timestamp_checked(code_list_ok(s), s, why)

# --------------------------------------------------------------------------
# Element/record validators (Bool). Records are matched via binders; leaf
# checks are Bool helpers. finish_method converts the compound Bool into the
# terminal Result.
# --------------------------------------------------------------------------

def opt_u32_bool(+v: Maybe<&2, U32>, +lo: U32, +hi: U32) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{x}:
      u32_in(x, lo, hi, "u32 range out of bounds")

def u32_all_ok(+v: U32) -> Bool:
  True{}

# Local interoperability policy, not a JSON MUST in the pinned BRC-100 text:
# unlockingScript (script now) and unlockingScriptLength (script later) are
# alternatives. Supplying both is ambiguous about signing intent, so reject
# it even when the declared length matches the script byte length.
def unlocking_form_exclusive(+us: Maybe<&2, String>, +usl: Maybe<&2, U32>) -> Bool:
  match us usl:
    case Some{_} None{}:
      True{}
    case None{} Some{_}:
      True{}
    case _ _:
      False{}

def at_most_one_set(+a: Bool, +b: Bool) -> Bool:
  (notb(a && b))

def exactly_one_of(+a: Bool, +b: Bool) -> Bool:
  ((a && notb(b)) || (notb(a) && b))

def action_input_checked(+outpoint: String, +inputDescription: String, +us: Maybe<&2, String>, +usl: Maybe<&2, U32>, +seq: Maybe<&2, U32>) -> Bool:
  (outpoint_in(outpoint) && action_description_ok(inputDescription) && unlocking_form_exclusive(us, usl) && opt_hex_in(us, 0n, 1000000000n) && opt_u32_bool(usl, 1, 4294967295) && opt_u32_bool(seq, 0, 4294967295))

def action_input_ok(+i: CreateActionInput) -> Bool:
  match i:
    case CreateActionInput{outpoint, inputDescription, +unlockingScript, +unlockingScriptLength, +sequenceNumber}:
      action_input_checked(outpoint, inputDescription, unlockingScript, unlockingScriptLength, sequenceNumber)

def action_output_checked(+lockingScript: String, +satoshis: U64.U64, +outputDescription: String, +basket: Maybe<&2, String>, +custom: Maybe<&2, String>, +tags: Maybe<&2, +List<String>>) -> Bool:
  (hex_str_in(lockingScript, 0n, 1000000000n) && satoshis_in(satoshis) && action_description_ok(outputDescription) && opt_basket_in(basket) && opt_str_len_in(custom, 0n, 1073741824n) && opt_str_list_in(tags))

def action_output_ok(+o: CreateActionOutput) -> Bool:
  match o:
    case CreateActionOutput{lockingScript, satoshis, outputDescription, +basket, +customInstructions, +tags}:
      action_output_checked(lockingScript, satoshis, outputDescription, basket, customInstructions, tags)

def create_action_input_list_ok(+xs: +List<CreateActionInput>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case h <> t:
      (action_input_ok(h) && create_action_input_list_ok(t))

def create_action_output_list_ok(+xs: +List<CreateActionOutput>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case h <> t:
      (action_output_ok(h) && create_action_output_list_ok(t))

def send_with_result_ok(+r: SendWithResult) -> Bool:
  match r:
    case SendWithResult{txid, status}:
      txid_hex_in(txid)

def send_with_result_list_ok(+xs: +List<SendWithResult>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case h <> t:
      (send_with_result_ok(h) && send_with_result_list_ok(t))

def opt_send_with_results_ok(+v: Maybe<&2, +List<SendWithResult>>) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{xs}:
      send_with_result_list_ok(xs)

def opt_txid_ok(+v: Maybe<&2, String>) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{s}:
      txid_hex_in(s)

def atomic_ok_r(r: Result<&2, &2, AtomicBeef.AtomicError, AtomicBeef.AtomicParts>) -> Bool:
  match r:
    case Done{_}:
      True{}
    case Fail{_}:
      False{}

def atomic_bool(+bs: +List<U32>) -> Bool:
  atomic_ok_r(AtomicBeef.atomic_parse(bs))

def opt_atomic_beef_ok(+v: Maybe<&2, +List<U32>>) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{bs}:
      atomic_bool(bs)

def beef_ok_r(r: Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV2>) -> Bool:
  match r:
    case Done{_}:
      True{}
    case Fail{_}:
      False{}

def beef_bool(+bs: +List<U32>) -> Bool:
  beef_ok_r(BeefWire.deserialize_v2_checked(bs))

def opt_beef_v2_ok(+v: Maybe<&2, +List<U32>>) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{bs}:
      beef_bool(bs)

def signable_transaction_ok(+t: SignableTransaction) -> Bool:
  match t:
    case SignableTransaction{tx, reference}:
      (atomic_bool(tx) && base64_in(reference, 4n, 1024n))

# --------------------------------------------------------------------------
# Version string: [vendor]-[major].[minor].[patch]; 7..30 characters.
# Vendor must start with a-z0-9, may contain non-consecutive internal hyphens
# (e.g. "bendbsv-native-0.1.0"), and cannot be empty (rejects "-10.2.3").
# --------------------------------------------------------------------------

def is_lower_or_digit(+c: U32) -> Bool:
  ((U32.is_ge(c, 97) && U32.is_le(c, 122)) || (U32.is_ge(c, 48) && U32.is_le(c, 57)))

def ver_start_next(+lod: Bool) -> VerSt:
  match lod:
    case True{}:
      VerVendor{}
    case False{}:
      VerBad{}

def ver_vendor_lod(+lod: Bool) -> VerSt:
  match lod:
    case True{}:
      VerVendor{}
    case False{}:
      VerBad{}

def ver_vendor_next(+is_dash: Bool, +lod: Bool) -> VerSt:
  match is_dash:
    case True{}:
      VerMain{}
    case False{}:
      ver_vendor_lod(lod)

def ver_main_dot(has_dig: Bool) -> VerSt:
  match has_dig:
    case True{}:
      VerMinor{}
    case False{}:
      VerBad{}

def ver_main_dash(has_dig: Bool) -> VerSt:
  match has_dig:
    case True{}:
      VerMain{}
    case False{}:
      VerBad{}

def ver_main_other(is_dot: Bool, is_dash: Bool, is_low: Bool, has_dig: Bool) -> VerSt:
  match is_dot is_dash is_low:
    case True{} _ _:
      ver_main_dot(has_dig)
    case False{} True{} _:
      ver_main_dash(has_dig)
    case False{} False{} True{}:
      VerVendor{}
    case False{} False{} False{}:
      VerBad{}

def ver_main_next(+c: U32, +is_dig: Bool, +nmajor: Nat) -> VerSt:
  match is_dig:
    case True{}:
      VerMain{}
    case False{}:
      ver_main_other(U32.is_eq(c, 46), U32.is_eq(c, 45), is_lower_ascii(c), Nat.is_ge(nmajor, 1n))

def ver_minor_dot(is_dot: Bool, has_dig: Bool) -> VerSt:
  match is_dot has_dig:
    case True{} True{}:
      VerPatch{}
    case _ _:
      VerBad{}

def ver_minor_next(+c: U32, +is_dig: Bool, +nminor: Nat) -> VerSt:
  match is_dig:
    case True{}:
      VerMinor{}
    case False{}:
      ver_minor_dot(U32.is_eq(c, 46), Nat.is_ge(nminor, 1n))

def ver_patch_next(+is_dig: Bool) -> VerSt:
  match is_dig:
    case True{}:
      VerPatch{}
    case False{}:
      VerBad{}

def ver_st_next(st: VerSt, +c: U32, +is_dig: Bool, +lod: Bool, +nmajor: Nat, +nminor: Nat) -> VerSt:
  match st:
    case VerStart{}:
      ver_start_next(lod)
    case VerVendor{}:
      ver_vendor_next(U32.is_eq(c, 45), lod)
    case VerMain{}:
      ver_main_next(c, is_dig, nmajor)
    case VerMinor{}:
      ver_minor_next(c, is_dig, nminor)
    case VerPatch{}:
      ver_patch_next(is_dig)
    case VerBad{}:
      VerBad{}
    case VerOk{}:
      VerBad{}

def ver_count_dig(+is_dig: Bool, +n: Nat) -> Nat:
  match is_dig:
    case True{}:
      (1n + n : Nat)
    case False{}:
      n

def ver_count_major_main(+is_dig: Bool, +is_dot: Bool, +nmajor: Nat) -> Nat:
  match is_dig is_dot:
    case True{} _:
      (1n + nmajor : Nat)
    case False{} True{}:
      nmajor
    case False{} False{}:
      0n

def ver_count_major(st: VerSt, +c: U32, +is_dig: Bool, nmajor: Nat) -> Nat:
  match st:
    case VerMain{}:
      ver_count_major_main(is_dig, U32.is_eq(c, 46), nmajor)
    case _:
      nmajor

def ver_count_minor(st: VerSt, +is_dig: Bool, nminor: Nat) -> Nat:
  match st:
    case VerMinor{}:
      ver_count_dig(is_dig, nminor)
    case _:
      nminor

def ver_count_patch(st: VerSt, +is_dig: Bool, npatch: Nat) -> Nat:
  match st:
    case VerPatch{}:
      ver_count_dig(is_dig, npatch)
    case _:
      npatch

def ver_final_ok_check(ok: Bool) -> VerSt:
  match ok:
    case True{}:
      VerOk{}
    case False{}:
      VerBad{}

def ver_final_ok(+nmajor: Nat, +nminor: Nat, +npatch: Nat) -> VerSt:
  ver_final_ok_check(Nat.is_ge(nmajor, 1n) && Nat.is_ge(nminor, 1n) && Nat.is_ge(npatch, 1n))

def ver_final(st: VerSt, +nmajor: Nat, +nminor: Nat, +npatch: Nat) -> VerSt:
  match st:
    case VerPatch{}:
      ver_final_ok(nmajor, nminor, npatch)
    case _:
      VerBad{}

def ver_go(+s: String, +st: VerSt, +nmajor: Nat, +nminor: Nat, npatch: Nat) -> VerSt:
  match s:
    case SNil{}:
      ver_final(st, nmajor, nminor, npatch)
    case SCon{Chr{c}, t}:
      ver_go(t, ver_st_next(st, c, is_digit(c), is_lower_or_digit(c), nmajor, nminor), ver_count_major(st, c, is_digit(c), nmajor), ver_count_minor(st, is_digit(c), nminor), ver_count_patch(st, is_digit(c), npatch))

def ver_final_ok_of(st: VerSt) -> Bool:
  match st:
    case VerOk{}:
      True{}
    case VerBad{}:
      False{}
    case _:
      False{}

def version_shape(+s: String) -> Bool:
  (nat_between_m(list_len_codes(codepoints(s)), 7n, 30n) && no_controls(s))

def version_string_final(ok: Bool, why: String) -> Result<&2, &2, Common.Diagnostic, Bool>:
  match ok:
    case True{}:
      Done{True{}}
    case False{}:
      Fail{Common.Invalid{why}}

def version_string_checked(ok: Bool, +s: String, why: String) -> Result<&2, &2, Common.Diagnostic, Bool>:
  match ok:
    case False{}:
      Fail{Common.Invalid{why}}
    case True{}:
      version_string_final(ver_final_ok_of(ver_go(s, VerStart{}, 0n, 0n, 0n)), why)

def version_string_in(+s: String, why: String) -> Result<&2, &2, Common.Diagnostic, Bool>:
  version_string_checked(version_shape(s), s, why)

# --------------------------------------------------------------------------
# Optional-unwrapping list folds shared by the method validators
# --------------------------------------------------------------------------

def opt_action_inputs_ok(+v: Maybe<&2, +List<CreateActionInput>>) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{xs}:
      create_action_input_list_ok(xs)

def opt_action_outputs_ok(+v: Maybe<&2, +List<CreateActionOutput>>) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{xs}:
      create_action_output_list_ok(xs)

def basket_or_empty(+basket: String) -> Bool:
  (str_eq(basket, SNil{}, True{}) || host_basket_in(basket))

def wallet_action_input_checked(+sourceOutpoint: String, +sourceSatoshis: U64.U64, +sourceLockingScript: Maybe<&2, String>, +unlockingScript: Maybe<&2, String>, +inputDescription: String, sequenceNumber: U32) -> Bool:
  (outpoint_in(sourceOutpoint) && satoshis_in(sourceSatoshis) && opt_hex_in(sourceLockingScript, 0n, 1000000000n) && opt_hex_in(unlockingScript, 0n, 1000000000n) && action_description_ok(inputDescription))

def wallet_action_input_ok(+i: WalletActionInput) -> Bool:
  match i:
    case WalletActionInput{sourceOutpoint, sourceSatoshis, +sourceLockingScript, +unlockingScript, inputDescription, sequenceNumber}:
      wallet_action_input_checked(sourceOutpoint, sourceSatoshis, sourceLockingScript, unlockingScript, inputDescription, sequenceNumber)

def wallet_action_output_checked(+satoshis: U64.U64, +lockingScript: Maybe<&2, String>, spendable: Bool, +customInstructions: Maybe<&2, String>, +tags: +List<String>, outputIndex: U32, +outputDescription: String, +basket: String) -> Bool:
  (satoshis_in(satoshis) && opt_hex_in(lockingScript, 0n, 1000000000n) && opt_str_len_in(customInstructions, 0n, 1073741824n) && str_list_in(tags) && action_description_ok(outputDescription) && basket_or_empty(basket))

def wallet_action_output_ok(+o: WalletActionOutput) -> Bool:
  match o:
    case WalletActionOutput{satoshis, lockingScript, spendable, customInstructions, +tags, outputIndex, outputDescription, basket}:
      wallet_action_output_checked(satoshis, lockingScript, spendable, customInstructions, tags, outputIndex, outputDescription, basket)

def wallet_action_input_list_ok(+xs: +List<WalletActionInput>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case h <> t:
      (wallet_action_input_ok(h) && wallet_action_input_list_ok(t))

def opt_wallet_action_input_list_ok(+v: Maybe<&2, +List<WalletActionInput>>) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{xs}:
      wallet_action_input_list_ok(xs)

def wallet_action_output_list_ok(+xs: +List<WalletActionOutput>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case h <> t:
      (wallet_action_output_ok(h) && wallet_action_output_list_ok(t))

# --------------------------------------------------------------------------
# Args validators, transactions/actions group
# --------------------------------------------------------------------------

def opt_wallet_action_output_list_ok(+v: Maybe<&2, +List<WalletActionOutput>>) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{xs}:
      wallet_action_output_list_ok(xs)

def wallet_action_checked(+txid: String, +satoshis: U64.U64, status: Methods.ActionStatus, isOutgoing: Bool, +description: String, +labels: Maybe<&2, +List<String>>, version: U32, lockTime: U32, +inputs: Maybe<&2, +List<WalletActionInput>>, +outputs: Maybe<&2, +List<WalletActionOutput>>) -> Bool:
  (txid_hex_in(txid) && satoshis_in(satoshis) && action_description_ok(description) && opt_str_list_in(labels) && opt_wallet_action_input_list_ok(inputs) && opt_wallet_action_output_list_ok(outputs))

def wallet_action_ok(+a: WalletAction) -> Bool:
  match a:
    case WalletAction{txid, satoshis, status, isOutgoing, description, labels, version, lockTime, inputs, outputs}:
      wallet_action_checked(txid, satoshis, status, isOutgoing, description, labels, version, lockTime, inputs, outputs)

def sign_action_spend_ok(+s: SignActionSpend) -> Bool:
  match s:
    case SignActionSpend{unlockingScript, sequenceNumber}:
      (hex_str_in(unlockingScript, 0n, 1000000000n) && opt_u32_bool(sequenceNumber, 0, 4294967295))

def spends_entry_ok(+e: SpendsEntry) -> Bool:
  match e:
    case SpendsEntry{index, spend}:
      (u32_all_ok(index) && sign_action_spend_ok(spend))

def spends_entry_list_ok(+xs: +List<SpendsEntry>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case h <> t:
      (spends_entry_ok(h) && spends_entry_list_ok(t))

def validate_abort_action_args(+args: AbortActionArgs) -> Result<&2, &2, Common.Diagnostic, Methods.Method>:
  match args:
    case AbortActionArgs{reference}:
      finish_method(base64_in(reference, 1n, 1024n), Methods.AbortAction{})

def list_actions_ok(+labels: +List<String>, +labelQueryMode: Maybe<&2, LabelQuery>, +includeLabels: Maybe<&2, Bool>, +includeInputs: Maybe<&2, Bool>, +includeInputSourceLockingScripts: Maybe<&2, Bool>, +includeInputUnlockingScripts: Maybe<&2, Bool>, +includeOutputs: Maybe<&2, Bool>, +includeOutputLockingScripts: Maybe<&2, Bool>, +limit: Maybe<&2, U32>, +offset: Maybe<&2, U32>, +seekPermission: Maybe<&2, Bool>) -> Bool:
  (query_labels_ok(labels) && opt_bool_ok(includeLabels) && opt_bool_ok(includeInputs) && opt_bool_ok(includeInputSourceLockingScripts) && opt_bool_ok(includeInputUnlockingScripts) && opt_bool_ok(includeOutputs) && opt_bool_ok(includeOutputLockingScripts) && opt_u32_bool(limit, 1, 10000) && opt_u32_bool(offset, 0, 4294967295) && opt_bool_ok(seekPermission))

def validate_list_actions_args(+args: ListActionsArgs) -> Result<&2, &2, Common.Diagnostic, Methods.Method>:
  match args:
    case ListActionsArgs{+labels, labelQueryMode, includeLabels, includeInputs, includeInputSourceLockingScripts, includeInputUnlockingScripts, includeOutputs, includeOutputLockingScripts, limit, offset, seekPermission}:
      finish_method(list_actions_ok(labels, labelQueryMode, includeLabels, includeInputs, includeInputSourceLockingScripts, includeInputUnlockingScripts, includeOutputs, includeOutputLockingScripts, limit, offset, seekPermission), Methods.ListActions{})

def opt_labels_ok(+v: Maybe<&2, +List<String>>) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{xs}:
      str_list_in(xs)

def opt_seek_permission_ok(+v: Maybe<&2, Bool>) -> Bool:
  opt_bool_ok(v)

def opt_limit_ok(+v: Maybe<&2, U32>) -> Bool:
  opt_u32_bool(v, 1, 10000)

def opt_offset_ok(+v: Maybe<&2, U32>) -> Bool:
  opt_u32_bool(v, 0, 4294967295)

def at_least_one(+xs: +List<InternalizeOutput>) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case _:
      True{}

def is_none_payment(+v: Maybe<&2, WalletPayment>) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{_}:
      False{}

def is_none_insertion(+v: Maybe<&2, BasketInsertion>) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{_}:
      False{}

def has_some_payment(+v: Maybe<&2, WalletPayment>) -> Bool:
  match v:
    case None{}:
      False{}
    case Some{_}:
      True{}

def has_some_insertion(+v: Maybe<&2, BasketInsertion>) -> Bool:
  match v:
    case None{}:
      False{}
    case Some{_}:
      True{}

# BRC-29 derivation text: the exact strings used in the key ID, preserved
# byte-for-byte and never base64-decoded or re-encoded (0029.md:121), even
# when sender generation used base64 random data. The BRC-100 Base64String
# naming describes that generation only; validation here is UTF-8 text:
# each component at least 1 byte, combined "<prefix> <suffix>" keyID at
# most 800 UTF-8 bytes (the downstream Brc43.make_key_id bound), and both
# components must UTF-8-encode (utf8_byte_len is None for surrogates and
# code points above U+10FFFF). This matches actions100 and the C/JS
# internalizeAction spec bytes, which derive from the literal text.
def derivation_text_parts_ok(+pre_len: Maybe<&2, Nat>, +suf_len: Maybe<&2, Nat>) -> Bool:
  match pre_len suf_len:
    case Some{pn} Some{sn}:
      (Nat.is_ge(pn, 1n) && Nat.is_ge(sn, 1n) && Nat.is_le((pn + 1n + sn : Nat), 800n))
    case _ _:
      False{}

def wallet_payment_ok(+p: WalletPayment) -> Bool:
  match p:
    case WalletPayment{derivationPrefix, derivationSuffix, senderIdentityKey}:
      (derivation_text_parts_ok(utf8_byte_len(derivationPrefix), utf8_byte_len(derivationSuffix)) && pubkey_in(senderIdentityKey))

def wallet_payment_valid(+v: Maybe<&2, WalletPayment>) -> Bool:
  match v:
    case None{}:
      False{}
    case Some{p}:
      wallet_payment_ok(p)

def basket_insertion_ok(+b: BasketInsertion) -> Bool:
  match b:
    case BasketInsertion{basket, +customInstructions, +tags}:
      (basket_in(basket) && opt_str_len_in(customInstructions, 0n, 1000n) && opt_str_list_in(tags))

# --------------------------------------------------------------------------
# Args validators, outputs group
# --------------------------------------------------------------------------

def basket_insertion_valid(+v: Maybe<&2, BasketInsertion>) -> Bool:
  match v:
    case None{}:
      False{}
    case Some{b}:
      basket_insertion_ok(b)

def internalize_output_checked(+outputIndex: U32, protocol: InternalizeProtocol, +paymentRemittance: Maybe<&2, WalletPayment>, +insertionRemittance: Maybe<&2, BasketInsertion>) -> Bool:
  match protocol:
    case WalletPaymentTag{}:
      (u32_all_ok(outputIndex) && has_some_payment(paymentRemittance) && is_none_insertion(insertionRemittance) && wallet_payment_valid(paymentRemittance))
    case BasketInsertionTag{}:
      (u32_all_ok(outputIndex) && has_some_insertion(insertionRemittance) && is_none_payment(paymentRemittance) && basket_insertion_valid(insertionRemittance))

def internalize_output_ok(+o: InternalizeOutput) -> Bool:
  match o:
    case InternalizeOutput{outputIndex, protocol, +paymentRemittance, +insertionRemittance}:
      internalize_output_checked(outputIndex, protocol, paymentRemittance, insertionRemittance)

def internalize_output_list_ok(+xs: +List<InternalizeOutput>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case h <> t:
      (internalize_output_ok(h) && internalize_output_list_ok(t))

def internalize_action_ok(+tx: +List<U32>, +outputs: +List<InternalizeOutput>, +description: String, +labels: Maybe<&2, +List<String>>, +seekPermission: Maybe<&2, Bool>) -> Bool:
  (atomic_bool(tx) && at_least_one(outputs) && internalize_output_list_ok(outputs) && action_description_ok(description) && opt_create_labels_ok(labels) && opt_bool_ok(seekPermission))

def validate_internalize_action_args(+args: InternalizeActionArgs) -> Result<&2, &2, Common.Diagnostic, Methods.Method>:
  match args:
    case InternalizeActionArgs{+tx, +outputs, description, +labels, seekPermission}:
      finish_method(internalize_action_ok(tx, outputs, description, labels, seekPermission), Methods.InternalizeAction{})

def list_outputs_ok(+basket: String, +tags: Maybe<&2, +List<String>>, +tagQueryMode: Maybe<&2, TagQuery>, +include: Maybe<&2, IncludeMode>, +includeEntireTransactions: Maybe<&2, Bool>, +includeCustomInstructions: Maybe<&2, Bool>, +includeTags: Maybe<&2, Bool>, +includeLabels: Maybe<&2, Bool>, +limit: Maybe<&2, U32>, +offset: Maybe<&2, ListOffset>, +seekPermission: Maybe<&2, Bool>) -> Bool:
  (list_outputs_basket_in(basket) && opt_str_list_in(tags) && opt_bool_ok(includeEntireTransactions) && opt_bool_ok(includeCustomInstructions) && opt_bool_ok(includeTags) && opt_bool_ok(includeLabels) && opt_u32_bool(limit, 1, 10000) && opt_bool_ok(seekPermission))

def validate_list_outputs_args(+args: ListOutputsArgs) -> Result<&2, &2, Common.Diagnostic, Methods.Method>:
  match args:
    case ListOutputsArgs{basket, +tags, tagQueryMode, include, includeEntireTransactions, includeCustomInstructions, includeTags, includeLabels, limit, offset, seekPermission}:
      finish_method(list_outputs_ok(basket, tags, tagQueryMode, include, includeEntireTransactions, includeCustomInstructions, includeTags, includeLabels, limit, offset, seekPermission), Methods.ListOutputs{})

def opt_include_mode_ok(+v: Maybe<&2, IncludeMode>) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{_}:
      True{}

def validate_relinquish_output_args(+args: RelinquishOutputArgs) -> Result<&2, &2, Common.Diagnostic, Methods.Method>:
  match args:
    case RelinquishOutputArgs{basket, output}:
      finish_method((basket_in(basket) && outpoint_in(output)), Methods.RelinquishOutput{})

# --------------------------------------------------------------------------
# Args validators, crypto group
# --------------------------------------------------------------------------

# Domain values are constructible only through the checked constructors, but
# a host can bypass them (as the fixture driver does with raw $-tagged JSON);
# the record validators re-check the cheap invariants regardless so the
# acceptance "malformed present optional fields reject" holds even then.

def counterparty_curve_ok(pk: Result<&2, &2, SecKey.SecError, SecKey.SecPubKey>) -> Bool:
  match pk:
    case Done{_}:
      True{}
    case Fail{_}:
      False{}

def counterparty_ok(+cp: Counterparty) -> Bool:
  match cp:
    case Self{}:
      True{}
    case Anyone{}:
      True{}
    case Explicit{sec}:
      counterparty_curve_ok(SecKey.decode_sec_pubkey(sec))

def opt_cp_ok(v: Maybe<&2, Counterparty>) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{p}:
      counterparty_ok(p)

def wp_ok(+p: WalletProtocol) -> Bool:
  match p:
    case WalletProtocol{security, name}:
      (level_num_ok(security) && brc43_protocol_bytes_ok(name))

def opt_wp_ok(v: Maybe<&2, WalletProtocol>) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{p}:
      wp_ok(p)

def opt_bytes_ok(+v: Maybe<&2, +List<U32>>) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{bs}:
      Validated.bytes_ok(bs)

def brc2_ciphertext_ok(+bs: +List<U32>) -> Bool:
  (Validated.bytes_ok(bs) && Nat.is_ge(list_len_u32(bs), 48n))

def crypto_head_ok(+privileged: Maybe<&2, Bool>, +reason: Maybe<&2, String>, +seekPermission: Maybe<&2, Bool>, +keyID: String, counterparty: Maybe<&2, Counterparty>, protocolID: WalletProtocol) -> Bool:
  (key_id_valid(keyID) && priv_parts(privileged, reason) && opt_bool_ok(seekPermission) && opt_cp_ok(counterparty) && wp_ok(protocolID))

def opt_seek_ok(+v: Maybe<&2, Bool>) -> Bool:
  opt_bool_ok(v)

def has_some_s2(+v: Maybe<&2, String>) -> Bool:
  has_some_s(v)

def get_public_key_identity(ik: Bool, +protocolID: Maybe<&2, WalletProtocol>, +keyID: Maybe<&2, String>, +counterparty: Maybe<&2, Counterparty>, +privileged: Maybe<&2, Bool>, +privilegedReason: Maybe<&2, String>, +seekPermission: Maybe<&2, Bool>, +forSelf: Maybe<&2, Bool>) -> Bool:
  match ik:
    case True{}:
      (opt_key_id_valid(keyID) && opt_wp_ok(protocolID) && opt_cp_ok(counterparty) && priv_parts(privileged, privilegedReason) && opt_bool_ok(seekPermission) && opt_bool_ok(forSelf))
    case False{}:
      False{}

def key_id_present(+v: Maybe<&2, String>) -> Bool:
  has_some_s(v)

def key_id_len_ok(+v: Maybe<&2, String>) -> Bool:
  opt_key_id_valid(v)

def get_public_key_full(+protocolID: Maybe<&2, WalletProtocol>, +keyID: Maybe<&2, String>, +counterparty: Maybe<&2, Counterparty>, +privileged: Maybe<&2, Bool>, +privilegedReason: Maybe<&2, String>, +seekPermission: Maybe<&2, Bool>, +forSelf: Maybe<&2, Bool>) -> Bool:
  (has_some_wp(protocolID) && opt_wp_ok(protocolID) && opt_cp_ok(counterparty) && key_id_present(keyID) && key_id_len_ok(keyID) && priv_parts(privileged, privilegedReason) && opt_bool_ok(seekPermission) && opt_bool_ok(forSelf))

def get_public_key_ok(+protocolID: Maybe<&2, WalletProtocol>, +keyID: Maybe<&2, String>, +counterparty: Maybe<&2, Counterparty>, +privileged: Maybe<&2, Bool>, +privilegedReason: Maybe<&2, String>, +seekPermission: Maybe<&2, Bool>, +identityKey: Maybe<&2, Bool>, +forSelf: Maybe<&2, Bool>) -> Bool:
  match identityKey:
    case Some{ik}:
      get_public_key_identity(ik, protocolID, keyID, counterparty, privileged, privilegedReason, seekPermission, forSelf)
    case None{}:
      get_public_key_full(protocolID, keyID, counterparty, privileged, privilegedReason, seekPermission, forSelf)

def validate_get_public_key_args(+args: GetPublicKeyArgs) -> Result<&2, &2, Common.Diagnostic, Methods.Method>:
  match args:
    case GetPublicKeyArgs{+protocolID, +keyID, +counterparty, +privileged, +privilegedReason, +seekPermission, +identityKey, +forSelf}:
      finish_method(get_public_key_ok(protocolID, keyID, counterparty, privileged, privilegedReason, seekPermission, identityKey, forSelf), Methods.GetPublicKey{})

def validate_reveal_counterparty_key_linkage_args(+args: RevealCounterpartyKeyLinkageArgs) -> Result<&2, &2, Common.Diagnostic, Methods.Method>:
  match args:
    case RevealCounterpartyKeyLinkageArgs{counterparty, verifier, +privileged, +privilegedReason}:
      finish_method((pubkey_in(counterparty) && pubkey_in(verifier) && priv_parts(privileged, privilegedReason)), Methods.RevealCounterpartyKeyLinkage{})

def validate_reveal_specific_key_linkage_args(+args: RevealSpecificKeyLinkageArgs) -> Result<&2, &2, Common.Diagnostic, Methods.Method>:
  match args:
    case RevealSpecificKeyLinkageArgs{counterparty, verifier, protocolID, keyID, +privileged, +privilegedReason}:
      finish_method((counterparty_ok(counterparty) && pubkey_in(verifier) && wp_ok(protocolID) && key_id_valid(keyID) && priv_parts(privileged, privilegedReason)), Methods.RevealSpecificKeyLinkage{})

def validate_encrypt_args(+args: WalletEncryptArgs) -> Result<&2, &2, Common.Diagnostic, Methods.Method>:
  match args:
    case WalletEncryptArgs{+protocolID, keyID, counterparty, +privileged, +privilegedReason, seekPermission, +plaintext}:
      finish_method((crypto_head_ok(privileged, privilegedReason, seekPermission, keyID, counterparty, protocolID) && Validated.bytes_ok(plaintext)), Methods.Encrypt{})

def validate_decrypt_args(+args: WalletDecryptArgs) -> Result<&2, &2, Common.Diagnostic, Methods.Method>:
  match args:
    case WalletDecryptArgs{+protocolID, keyID, counterparty, +privileged, +privilegedReason, seekPermission, +ciphertext}:
      finish_method((crypto_head_ok(privileged, privilegedReason, seekPermission, keyID, counterparty, protocolID) && brc2_ciphertext_ok(ciphertext)), Methods.Decrypt{})

def validate_create_hmac_args(+args: CreateHmacArgs) -> Result<&2, &2, Common.Diagnostic, Methods.Method>:
  match args:
    case CreateHmacArgs{+protocolID, keyID, counterparty, +privileged, +privilegedReason, seekPermission, +data}:
      finish_method((crypto_head_ok(privileged, privilegedReason, seekPermission, keyID, counterparty, protocolID) && Validated.bytes_ok(data)), Methods.CreateHmac{})

def exact_32_bytes(+bs: +List<U32>) -> Bool:
  (Validated.bytes_ok(bs) && Nat.is_eq(list_len_u32(bs), 32n))

def validate_verify_hmac_args(+args: VerifyHmacArgs) -> Result<&2, &2, Common.Diagnostic, Methods.Method>:
  match args:
    case VerifyHmacArgs{+protocolID, keyID, counterparty, +privileged, +privilegedReason, seekPermission, +data, +hmac}:
      finish_method((crypto_head_ok(privileged, privilegedReason, seekPermission, keyID, counterparty, protocolID) && Validated.bytes_ok(data) && exact_32_bytes(hmac)), Methods.VerifyHmac{})

def opt_exact_32_bytes(+v: Maybe<&2, +List<U32>>) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{bs}:
      exact_32_bytes(bs)

def validate_create_signature_args(+args: CreateSignatureArgs) -> Result<&2, &2, Common.Diagnostic, Methods.Method>:
  match args:
    case CreateSignatureArgs{+protocolID, keyID, counterparty, +privileged, +privilegedReason, seekPermission, +data, +hashToDirectlySign}:
      finish_method((crypto_head_ok(privileged, privilegedReason, seekPermission, keyID, counterparty, protocolID) && exactly_one_of(has_some_bytes(data), has_some_bytes(hashToDirectlySign)) && opt_bytes_ok(data) && opt_exact_32_bytes(hashToDirectlySign)), Methods.CreateSignature{})

def validate_verify_signature_args(+args: VerifySignatureArgs) -> Result<&2, &2, Common.Diagnostic, Methods.Method>:
  match args:
    case VerifySignatureArgs{+protocolID, keyID, counterparty, +privileged, +privilegedReason, seekPermission, +data, +hashToDirectlyVerify, +signature, +forSelf}:
      finish_method((crypto_head_ok(privileged, privilegedReason, seekPermission, keyID, counterparty, protocolID) && exactly_one_of(has_some_bytes(data), has_some_bytes(hashToDirectlyVerify)) && opt_bytes_ok(data) && opt_exact_32_bytes(hashToDirectlyVerify) && der_sig_bytes_in(signature) && opt_bool_ok(forSelf)), Methods.VerifySignature{})

# --------------------------------------------------------------------------
# Certificates helpers
# --------------------------------------------------------------------------

def certificate_field_checked(+name: String, +value: String) -> Bool:
  (utf8_byte_len_ok(name, 1n, 50n) && no_controls(name) && utf8_byte_len_ok(value, 0n, 1073741824n))

def certificate_field_ok(+f: CertificateField) -> Bool:
  match f:
    case CertificateField{name, value}:
      certificate_field_checked(name, value)

def certificate_fields_ok(+xs: +List<CertificateField>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case h <> t:
      (certificate_field_ok(h) && certificate_fields_ok(t))

def opt_certificate_fields_ok(+v: Maybe<&2, +List<CertificateField>>) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{xs}:
      certificate_fields_ok(xs)

def keyring_entry_ok(+e: KeyringEntry) -> Bool:
  match e:
    case KeyringEntry{name, key}:
      (utf8_byte_len_ok(name, 1n, 50n) && no_controls(name) && base64_in(key, 1n, 1048576n))

def keyring_entries_ok(+xs: +List<KeyringEntry>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case h <> t:
      (keyring_entry_ok(h) && keyring_entries_ok(t))

def opt_keyring_entries_ok(+v: Maybe<&2, +List<KeyringEntry>>) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{xs}:
      keyring_entries_ok(xs)

def is_none_keyrings(+v: Maybe<&2, +List<KeyringEntry>>) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{_}:
      False{}

def is_none_s(+v: Maybe<&2, String>) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{_}:
      False{}

def pubkey_list_in(+xs: +List<String>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case h <> t:
      (pubkey_in(h) && pubkey_list_in(t))

def base64_existing_list_in(+xs: +List<String>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case h <> t:
      (base64_in(h, 1n, 128n) && base64_existing_list_in(t))

def list_len_str_go(+xs: +List<String>, acc: Nat) -> Nat:
  match xs:
    case Nil{}:
      acc
    case _ <> t:
      list_len_str_go(t, (1n + acc : Nat))

def list_len_str(+xs: +List<String>) -> Nat:
  list_len_str_go(xs, 0n)

def unique_txid_list_in(+xs: +List<String>) -> Bool:
  (txid_list_in(xs) && notb(str_list_has_dup(xs)) && Nat.is_le(list_len_str(xs), 1000n))

def opt_unique_txid_list_in(+v: Maybe<&2, +List<String>>) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{xs}:
      unique_txid_list_in(xs)

# BRC-100 line 687. The field itself is conditional, even when empty.
def change_option_ok(held: Maybe<&2, Bool>, change: Maybe<&2, +List<String>>) -> Bool:
  match held change:
    case _ None{}: True{}
    case Some{True{}} _: True{}
    case _ _: False{}

# Match Actions100.send_with_valid at the request boundary. Holding a
# transaction and requesting publication of a nonempty batch conflict.
def publication_options_ok(held: Maybe<&2, Bool>, batch: Maybe<&2, +List<String>>) -> Bool:
  match held batch:
    case Some{True{}} Some{_ <> _}: False{}
    case _ _: True{}

def action_options_checked(+signAndProcess: Maybe<&2, Bool>, +acceptDelayedBroadcast: Maybe<&2, Bool>, +trustSelf: Maybe<&2, TrustSelf>, +knownTxids: Maybe<&2, +List<String>>, +returnTXIDOnly: Maybe<&2, Bool>, +noSend: Maybe<&2, Bool>, +noSendChange: Maybe<&2, +List<String>>, +sendWith: Maybe<&2, +List<String>>, +randomizeOutputs: Maybe<&2, Bool>) -> Bool:
  (opt_bool_ok(signAndProcess) && opt_bool_ok(acceptDelayedBroadcast) && opt_bool_ok(returnTXIDOnly) && opt_bool_ok(noSend) && opt_bool_ok(randomizeOutputs) && publication_options_ok(noSend, sendWith) && change_option_ok(noSend, noSendChange) && opt_unique_txid_list_in(sendWith) && opt_txid_list_in(knownTxids) && opt_outpoint_list_in(noSendChange))

# Options records re-boxed by-value for the checked chain

def action_options_ok(+o: CreateActionOptions) -> Bool:
  match o:
    case CreateActionOptions{signAndProcess, acceptDelayedBroadcast, trustSelf, knownTxids, returnTXIDOnly, noSend, noSendChange, sendWith, randomizeOutputs}:
      action_options_checked(signAndProcess, acceptDelayedBroadcast, trustSelf, knownTxids, returnTXIDOnly, noSend, noSendChange, sendWith, randomizeOutputs)

def opt_action_options_ok(+v: Maybe<&2, CreateActionOptions>) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{o}:
      action_options_ok(o)

def create_action_ok(+description: String, +inputBEEF: Maybe<&2, +List<U32>>, +inputs: Maybe<&2, +List<CreateActionInput>>, +outputs: Maybe<&2, +List<CreateActionOutput>>, +lockTime: Maybe<&2, U32>, +version: Maybe<&2, U32>, +labels: Maybe<&2, +List<String>>, +options: Maybe<&2, CreateActionOptions>) -> Bool:
  (action_description_ok(description) && opt_beef_v2_ok(inputBEEF) && opt_action_inputs_ok(inputs) && opt_action_outputs_ok(outputs) && opt_u32_bool(lockTime, 0, 4294967295) && opt_u32_bool(version, 0, 4294967295) && opt_create_labels_ok(labels) && opt_action_options_ok(options))

def validate_create_action_args(+args: CreateActionArgs) -> Result<&2, &2, Common.Diagnostic, Methods.Method>:
  match args:
    case CreateActionArgs{description, +inputBEEF, +inputs, +outputs, +lockTime, +version, +labels, +options}:
      finish_method(create_action_ok(description, inputBEEF, inputs, outputs, lockTime, version, labels, options), Methods.CreateAction{})

def sign_action_options_ok(+o: SignActionOptions) -> Bool:
  match o:
    case SignActionOptions{acceptDelayedBroadcast, returnTXIDOnly, noSend, sendWith}:
      (opt_bool_ok(acceptDelayedBroadcast) && opt_bool_ok(returnTXIDOnly) && opt_bool_ok(noSend) && publication_options_ok(noSend, sendWith) && opt_unique_txid_list_in(sendWith))

def opt_sign_action_options_ok(+v: Maybe<&2, SignActionOptions>) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{o}:
      sign_action_options_ok(o)

def sign_action_ok(+spends: +List<SpendsEntry>, +reference: String, +options: Maybe<&2, SignActionOptions>) -> Bool:
  (spends_entry_list_ok(spends) && base64_in(reference, 1n, 1024n) && opt_sign_action_options_ok(options))

def validate_sign_action_args(+args: SignActionArgs) -> Result<&2, &2, Common.Diagnostic, Methods.Method>:
  match args:
    case SignActionArgs{+spends, reference, +options}:
      finish_method(sign_action_ok(spends, reference, options), Methods.SignAction{})

def fields_to_reveal_ok(+xs: +List<String>) -> Bool:
  (str_list_in(xs) && nat_between_m(list_len_str(xs), 0n, 100n) && notb(str_list_has_dup(xs)))

def keyring_revealer_checked(+kr: String) -> Bool:
  (str_eq(kr, "certifier", True{}) || pubkey_in(kr))

def keyring_revealer_ok(+kr: String) -> Bool:
  match kr:
    case _:
      keyring_revealer_checked(kr)

def opt_identifier_ok(+v: Maybe<&2, String>) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{s}:
      utf8_byte_len_ok(s, 1n, 1073741824n)

def opt_existing_cert_type_ok(+v: Maybe<&2, String>) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{s}:
      base64_in(s, 1n, 128n)

def opt_cert_serial_ok(+v: Maybe<&2, String>) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{s}:
      base64_in(s, 32n, 32n)

def opt_pubkey_field_ok(+v: Maybe<&2, String>) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{s}:
      pubkey_in(s)

def opt_der_hex_ok(+v: Maybe<&2, String>) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{s}:
      der_sig_hex_in(s)

def opt_outpoint_field_ok(+v: Maybe<&2, String>) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{s}:
      outpoint_in(s)

# --------------------------------------------------------------------------
# HTTPS certifier URL (issuance acquisition): absolute https:// URL, no
# credentials/query/fragment/port/IPv6, host of at least two DNS labels.
# Structural shape check; WHATWG URL canonicalization and network reachability
# are host concerns.
# --------------------------------------------------------------------------

def has_code32(+s: String) -> Bool:
  match s:
    case SNil{}:
      False{}
    case SCon{Chr{c}, t}:
      (U32.is_eq(c, 32) || has_code32(t))

def starts_https(+s: String) -> Bool:
  match s:
    case SCon{Chr{104}, SCon{Chr{116}, SCon{Chr{116}, SCon{Chr{112}, SCon{Chr{115}, SCon{Chr{58}, SCon{Chr{47}, SCon{Chr{47}, t}}}}}}}}:
      True{}
    case _:
      False{}

def reverse_codes_go(+xs: +List<U32>, acc: +List<U32>) -> +List<U32>:
  match xs:
    case Nil{}:
      acc
    case x <> t:
      reverse_codes_go(t, x <> acc)

def reverse_codes(+codes: +List<U32>) -> +List<U32>:
  reverse_codes_go(codes, Nil{})

def has_query_or_frag(+s: String) -> Bool:
  match s:
    case SNil{}:
      False{}
    case SCon{Chr{c}, t}:
      ((U32.is_eq(c, 63) || U32.is_eq(c, 35)) || has_query_or_frag(t))

def authority_codes_pick(is_slash: Bool, +c: U32, +acc: +List<U32>, +rest_result: +List<U32>) -> +List<U32>:
  match is_slash:
    case True{}:
      reverse_codes(acc)
    case False{}:
      rest_result

def authority_codes_go(+s: String, +acc: +List<U32>) -> +List<U32>:
  match s:
    case SNil{}:
      reverse_codes(acc)
    case SCon{Chr{c}, t}:
      authority_codes_pick(U32.is_eq(c, 47), c, acc, authority_codes_go(t, c <> acc))

def authority_of(+s: String, skip: Nat) -> +List<U32>:
  authority_codes_go(skip_str(s, skip), Nil{})

def is_bad_authority_code(+c: U32) -> Bool:
  (U32.is_eq(c, 64) || U32.is_eq(c, 58) || U32.is_eq(c, 91) || U32.is_eq(c, 93) || U32.is_eq(c, 63) || U32.is_eq(c, 35) || U32.is_eq(c, 37) || (U32.is_ge(c, 65) && U32.is_le(c, 90)))

def authority_chars_ok_go(+xs: +List<U32>, ok: Bool) -> Bool:
  match xs:
    case Nil{}:
      ok
    case c <> t:
      authority_chars_ok_go(t, (ok && notb(is_bad_authority_code(c))))

def authority_chars_ok(+auth: +List<U32>) -> Bool:
  authority_chars_ok_go(auth, True{})

def has_dot(+xs: +List<U32>) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case c <> t:
      (U32.is_eq(c, 46) || has_dot(t))

def is_label_char(+c: U32) -> Bool:
  (is_lower_or_digit(c) || U32.is_eq(c, 45))

def labels_end_check(a: Bool, b: Bool, ok: Bool) -> Bool:
  match a:
    case False{}:
      False{}
    case True{}:
      match b:
        case False{}:
          False{}
        case True{}:
          ok

def labels_step_dot(is_dot: Bool, +on_dot: Bool, +on_char: Bool) -> Bool:
  match is_dot:
    case True{}:
      on_dot
    case False{}:
      on_char

def labels_go(+auth: +List<U32>, +labels: Nat, +cur: Nat, +prev: U32, +ok: Bool) -> Bool:
  match auth:
    case Nil{}:
      labels_end_check(Nat.is_ge(labels, 2n), (Nat.is_ge(cur, 1n) && Nat.is_le(cur, 63n) && notb(U32.is_eq(prev, 45))), ok)
    case +c <> +t:
      labels_step_dot(
        U32.is_eq(c, 46),
        labels_go(t, (1n + labels : Nat), 0n, 0, (ok && Nat.is_ge(cur, 1n) && Nat.is_le(cur, 63n) && notb(U32.is_eq(prev, 45)))),
        labels_go(t, labels, (1n + cur : Nat), c, (ok && is_label_char(c) && (notb(U32.is_eq(c, 45)) || Nat.is_ge(cur, 1n)))))

def labels_ok(+auth: +List<U32>) -> Bool:
  labels_go(auth, 1n, 0n, 0, True{})

# --------------------------------------------------------------------------
# Args validators, certificates group
# --------------------------------------------------------------------------

def auth_all_ok(+auth: +List<U32>) -> Bool:
  (authority_chars_ok(auth) && (Nat.is_ge(list_len_codes(auth), 1n) && Nat.is_le(list_len_codes(auth), 253n)) && has_dot(auth) && labels_ok(auth))

def https_url_ok(+s: String) -> Bool:
  (nat_between_m(list_len_codes(codepoints(s)), 1n, 2048n) && ascii_url_chars(s) && notb(has_query_or_frag(s)) && starts_https(s) && auth_all_ok(authority_of(s, 8n)))

def certifier_url_len_ok(+v: Maybe<&2, String>) -> Bool:
  match v:
    case None{}:
      False{}
    case Some{s}:
      https_url_ok(s)

def acquire_issuance_ok(+serialNumber: Maybe<&2, String>, +revocationOutpoint: Maybe<&2, String>, +signature: Maybe<&2, String>, +certifierUrl: Maybe<&2, String>, +keyringRevealer: Maybe<&2, String>, +keyringForSubject: Maybe<&2, +List<KeyringEntry>>) -> Bool:
  (has_some_s(certifierUrl) && certifier_url_len_ok(certifierUrl) && is_none_s(serialNumber) && is_none_s(revocationOutpoint) && is_none_s(signature) && is_none_s(keyringRevealer) && is_none_keyrings(keyringForSubject))

def cert_serial_ok(+v: Maybe<&2, String>) -> Bool:
  match v:
    case None{}:
      False{}
    case Some{s}:
      base64_in(s, 32n, 32n)

def revocation_outpoint_ok(+v: Maybe<&2, String>) -> Bool:
  match v:
    case None{}:
      False{}
    case Some{s}:
      outpoint_in(s)

def der_signature_ok(+v: Maybe<&2, String>) -> Bool:
  match v:
    case None{}:
      False{}
    case Some{s}:
      der_sig_hex_in(s)

def has_some_keyrings(+v: Maybe<&2, +List<KeyringEntry>>) -> Bool:
  match v:
    case None{}:
      False{}
    case Some{_}:
      True{}

def keyring_subject_ok(+v: Maybe<&2, +List<KeyringEntry>>) -> Bool:
  match v:
    case None{}:
      False{}
    case Some{xs}:
      keyring_entries_ok(xs)

def keyring_revealer_valid(+v: Maybe<&2, String>) -> Bool:
  match v:
    case None{}:
      False{}
    case Some{s}:
      keyring_revealer_checked(s)

def acquire_direct_ok(+serialNumber: Maybe<&2, String>, +revocationOutpoint: Maybe<&2, String>, +signature: Maybe<&2, String>, +certifierUrl: Maybe<&2, String>, +keyringRevealer: Maybe<&2, String>, +keyringForSubject: Maybe<&2, +List<KeyringEntry>>) -> Bool:
  (cert_serial_ok(serialNumber) && revocation_outpoint_ok(revocationOutpoint) && der_signature_ok(signature) && has_some_s(keyringRevealer) && keyring_revealer_valid(keyringRevealer) && is_none_s(certifierUrl) && has_some_keyrings(keyringForSubject) && keyring_subject_ok(keyringForSubject))

def acquire_by_protocol(acquisitionProtocol: AcquisitionProtocol, +serialNumber: Maybe<&2, String>, +revocationOutpoint: Maybe<&2, String>, +signature: Maybe<&2, String>, +certifierUrl: Maybe<&2, String>, +keyringRevealer: Maybe<&2, String>, +keyringForSubject: Maybe<&2, +List<KeyringEntry>>) -> Bool:
  match acquisitionProtocol:
    case Issuance{}:
      acquire_issuance_ok(serialNumber, revocationOutpoint, signature, certifierUrl, keyringRevealer, keyringForSubject)
    case Direct{}:
      acquire_direct_ok(serialNumber, revocationOutpoint, signature, certifierUrl, keyringRevealer, keyringForSubject)

def acquire_certificate_ok(+certType: String, +certifier: String, acquisitionProtocol: AcquisitionProtocol, +fields: +List<CertificateField>, +serialNumber: Maybe<&2, String>, +revocationOutpoint: Maybe<&2, String>, +signature: Maybe<&2, String>, +certifierUrl: Maybe<&2, String>, +keyringRevealer: Maybe<&2, String>, +keyringForSubject: Maybe<&2, +List<KeyringEntry>>, +privileged: Maybe<&2, Bool>, +privilegedReason: Maybe<&2, String>) -> Bool:
  (base64_in(certType, 32n, 32n) && pubkey_in(certifier) && certificate_fields_ok(fields) && acquire_by_protocol(acquisitionProtocol, serialNumber, revocationOutpoint, signature, certifierUrl, keyringRevealer, keyringForSubject) && priv_parts(privileged, privilegedReason))

def validate_acquire_certificate_args(+args: AcquireCertificateArgs) -> Result<&2, &2, Common.Diagnostic, Methods.Method>:
  match args:
    case AcquireCertificateArgs{certType, certifier, acquisitionProtocol, +fields, serialNumber, revocationOutpoint, signature, certifierUrl, keyringRevealer, keyringForSubject, privileged, privilegedReason}:
      finish_method(acquire_certificate_ok(certType, certifier, acquisitionProtocol, fields, serialNumber, revocationOutpoint, signature, certifierUrl, keyringRevealer, keyringForSubject, privileged, privilegedReason), Methods.AcquireCertificate{})

def list_certificates_ok(+certifiers: +List<String>, +types: +List<String>, +limit: Maybe<&2, U32>, +offset: Maybe<&2, U32>, +privileged: Maybe<&2, Bool>, +privilegedReason: Maybe<&2, String>) -> Bool:
  (pubkey_list_in(certifiers) && base64_existing_list_in(types) && opt_u32_bool(limit, 1, 10000) && opt_u32_bool(offset, 0, 4294967295) && priv_parts(privileged, privilegedReason))

def validate_list_certificates_args(+args: ListCertificatesArgs) -> Result<&2, &2, Common.Diagnostic, Methods.Method>:
  match args:
    case ListCertificatesArgs{+certifiers, +types, limit, offset, privileged, privilegedReason}:
      finish_method(list_certificates_ok(certifiers, types, limit, offset, privileged, privilegedReason), Methods.ListCertificates{})

def prove_certificate_ok(certificate: PartialWalletCertificate, +fieldsToReveal: +List<String>, +verifier: String, +privileged: Maybe<&2, Bool>, +privilegedReason: Maybe<&2, String>) -> Bool:
  match certificate:
    case PartialWalletCertificate{certType, subject, serialNumber, certifier, revocationOutpoint, signature, fields}:
      (opt_existing_cert_type_ok(certType) && opt_pubkey_field_ok(subject) && opt_cert_serial_ok(serialNumber) && opt_pubkey_field_ok(certifier) && opt_outpoint_field_ok(revocationOutpoint) && opt_der_hex_ok(signature) && opt_certificate_fields_ok(fields) && fields_to_reveal_ok(fieldsToReveal) && pubkey_in(verifier) && priv_parts(privileged, privilegedReason))

def validate_prove_certificate_args(+args: ProveCertificateArgs) -> Result<&2, &2, Common.Diagnostic, Methods.Method>:
  match args:
    case ProveCertificateArgs{certificate, +fieldsToReveal, verifier, privileged, privilegedReason}:
      finish_method(prove_certificate_ok(certificate, fieldsToReveal, verifier, privileged, privilegedReason), Methods.ProveCertificate{})

def validate_relinquish_certificate_args(+args: RelinquishCertificateArgs) -> Result<&2, &2, Common.Diagnostic, Methods.Method>:
  match args:
    case RelinquishCertificateArgs{certType, serialNumber, certifier}:
      finish_method((base64_in(certType, 1n, 128n) && base64_in(serialNumber, 32n, 32n) && pubkey_in(certifier)), Methods.RelinquishCertificate{})

def validate_discover_by_identity_key_args(+args: DiscoverByIdentityKeyArgs) -> Result<&2, &2, Common.Diagnostic, Methods.Method>:
  match args:
    case DiscoverByIdentityKeyArgs{identityKey, limit, offset, seekPermission}:
      finish_method((pubkey_in(identityKey) && opt_u32_bool(limit, 1, 10000) && opt_u32_bool(offset, 0, 4294967295) && opt_bool_ok(seekPermission)), Methods.DiscoverByIdentityKey{})

def validate_discover_by_attributes_args(+args: DiscoverByAttributesArgs) -> Result<&2, &2, Common.Diagnostic, Methods.Method>:
  match args:
    case DiscoverByAttributesArgs{+attributes, limit, offset, seekPermission}:
      finish_method((certificate_fields_ok(attributes) && opt_u32_bool(limit, 1, 10000) && opt_u32_bool(offset, 0, 4294967295) && opt_bool_ok(seekPermission)), Methods.DiscoverByAttributes{})

# --------------------------------------------------------------------------
# Args validators, status group
# --------------------------------------------------------------------------

def validate_get_header_args(+args: GetHeaderArgs) -> Result<&2, &2, Common.Diagnostic, Methods.Method>:
  match args:
    case GetHeaderArgs{height}:
      finish_method((U32.is_ge(height, 1)), Methods.GetHeaderForHeight{})

# --------------------------------------------------------------------------
# Result validators (Bool). Results carry domain values and wire encodings;
# construction-time checks are out of scope here, present/absent optionals are
# enforced.
# --------------------------------------------------------------------------

def check_ok(ok: Bool) -> Result<&2, &2, Common.Diagnostic, Bool>:
  match ok:
    case True{}:
      Done{True{}}
    case False{}:
      Fail{Common.Invalid{"invalid method result"}}

def wallet_certificate_ok(+c: WalletCertificate) -> Bool:
  match c:
    case WalletCertificate{certType, subject, serialNumber, certifier, revocationOutpoint, signature, +fields}:
      (base64_in(certType, 32n, 32n) && pubkey_in(subject) && base64_in(serialNumber, 32n, 32n) && pubkey_in(certifier) && outpoint_in(revocationOutpoint) && der_sig_hex_in(signature) && certificate_fields_ok(fields))

def identity_certifier_ok(+c: IdentityCertifier) -> Bool:
  match c:
    case IdentityCertifier{name, iconUrl, description, trust}:
      (utf8_byte_len_ok(name, 0n, 100n) && utf8_byte_len_ok(iconUrl, 0n, 500n) && utf8_byte_len_ok(description, 5n, 50n) && trust_level_in(trust, "trust must be between 1 and 10"))

def opt_identity_certifier_ok(+v: Maybe<&2, IdentityCertifier>) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{c}:
      identity_certifier_ok(c)

def identity_certificate_ok(+c: IdentityCertificate) -> Bool:
  match c:
    case IdentityCertificate{certType, subject, serialNumber, certifier, revocationOutpoint, signature, +fields, certifierInfo, +publiclyRevealedKeyring, +decryptedFields}:
      (base64_in(certType, 1n, 128n) && pubkey_in(subject) && base64_in(serialNumber, 32n, 32n) && pubkey_in(certifier) && outpoint_in(revocationOutpoint) && der_sig_hex_in(signature) && certificate_fields_ok(fields) && identity_certifier_ok(certifierInfo) && keyring_entries_ok(publiclyRevealedKeyring) && certificate_fields_ok(decryptedFields))

def certificate_result_ok(+c: CertificateResult) -> Bool:
  match c:
    case CertificateResult{certType, subject, serialNumber, certifier, revocationOutpoint, signature, +fields, keyring, verifier}:
      (base64_in(certType, 1n, 128n) && pubkey_in(subject) && base64_in(serialNumber, 32n, 32n) && pubkey_in(certifier) && outpoint_in(revocationOutpoint) && der_sig_hex_in(signature) && certificate_fields_ok(fields) && opt_keyring_entries_ok(keyring) && opt_identifier_ok(verifier))

def opt_signable_transaction_ok(+v: Maybe<&2, SignableTransaction>) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{s}:
      signable_transaction_ok(s)

# BRC-100 681-738. Successful creation is either deferred or completed.
def create_result_shape(id: Maybe<&2, String>, tx: Maybe<&2, +List<U32>>, pending: Maybe<&2, SignableTransaction>) -> Bool:
  match id tx pending:
    case None{} None{} Some{_}: True{}
    case Some{_} _ None{}: True{}
    case _ _ _: False{}

def create_action_result_ok(+r: CreateActionResult) -> Bool:
  match r:
    case CreateActionResult{+txid, +tx, +noSendChange, +sendWithResults, +signableTransaction}:
      (create_result_shape(txid, tx, signableTransaction) && opt_txid_ok(txid) && opt_atomic_beef_ok(tx) && opt_outpoint_list_in(noSendChange) && opt_send_with_results_ok(sendWithResults) && opt_signable_transaction_ok(signableTransaction))

def sign_action_result_ok(+r: SignActionResult) -> Bool:
  match r:
    case SignActionResult{+txid, +tx, +sendWithResults}:
      (opt_txid_ok(txid) && opt_atomic_beef_ok(tx) && opt_send_with_results_ok(sendWithResults))

def wallet_action_list_ok(+xs: +List<WalletAction>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case h <> t:
      (wallet_action_ok(h) && wallet_action_list_ok(t))

def list_actions_result_ok(+r: ListActionsResult) -> Bool:
  match r:
    case ListActionsResult{totalActions, +actions}:
      wallet_action_list_ok(actions)

def wallet_output_checked(+satoshis: U64.U64, +lockingScript: Maybe<&2, String>, spendable: Bool, +customInstructions: Maybe<&2, String>, +tags: Maybe<&2, +List<String>>, +outpoint: String, +labels: Maybe<&2, +List<String>>) -> Bool:
  (satoshis_in(satoshis) && opt_hex_in(lockingScript, 0n, 1000000000n) && opt_str_len_in(customInstructions, 0n, 1073741824n) && opt_str_list_in(tags) && outpoint_in(outpoint) && opt_str_list_in(labels))

def wallet_output_ok(+o: WalletOutput) -> Bool:
  match o:
    case WalletOutput{satoshis, lockingScript, spendable, customInstructions, +tags, outpoint, labels}:
      wallet_output_checked(satoshis, lockingScript, spendable, customInstructions, tags, outpoint, labels)

def wallet_output_list_ok(+xs: +List<WalletOutput>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case h <> t:
      (wallet_output_ok(h) && wallet_output_list_ok(t))

def list_outputs_result_ok(+r: ListOutputsResult) -> Bool:
  match r:
    case ListOutputsResult{totalOutputs, beef, +outputs}:
      (opt_beef_v2_ok(beef) && wallet_output_list_ok(outputs))

def key_linkage_result_ok(+encryptedLinkage: +List<U32>, +encryptedLinkageProof: +List<U32>, +prover: String, +verifier: String, +counterparty: String) -> Bool:
  (Validated.bytes_ok(encryptedLinkage) && Validated.bytes_ok(encryptedLinkageProof) && pubkey_in(prover) && pubkey_in(verifier) && pubkey_in(counterparty))

def reveal_specific_key_linkage_result_ok(+r: RevealSpecificKeyLinkageResult) -> Bool:
  match r:
    case RevealSpecificKeyLinkageResult{+encryptedLinkage, +encryptedLinkageProof, prover, verifier, counterparty, protocolID, keyID, proofType}:
      (U32.is_le(proofType, 255) && key_linkage_result_ok(encryptedLinkage, encryptedLinkageProof, prover, verifier, counterparty) && wp_ok(protocolID) && key_id_valid(keyID))

def certificate_result_list_ok(+xs: +List<CertificateResult>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case h <> t:
      (certificate_result_ok(h) && certificate_result_list_ok(t))

def list_certificates_result_ok(+r: ListCertificatesResult) -> Bool:
  match r:
    case ListCertificatesResult{totalCertificates, +certificates}:
      certificate_result_list_ok(certificates)

def identity_certificate_list_ok(+xs: +List<IdentityCertificate>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case h <> t:
      (identity_certificate_ok(h) && identity_certificate_list_ok(t))

def discover_certificates_result_ok(+r: DiscoverCertificatesResult) -> Bool:
  match r:
    case DiscoverCertificatesResult{totalCertificates, +certificates}:
      identity_certificate_list_ok(certificates)

def identity_certificate_opt_ok(+v: Maybe<&2, WalletCertificate>) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{c}:
      wallet_certificate_ok(c)

def prove_certificate_result_ok(+r: ProveCertificateResult) -> Bool:
  match r:
    case ProveCertificateResult{+keyringForVerifier, certificate, verifier}:
      (keyring_entries_ok(keyringForVerifier) && identity_certificate_opt_ok(certificate) && opt_pubkey_field_ok(verifier))

def header_hex_ok(+s: String) -> Bool:
  hex_str_in(s, 160n, 160n)

def iso_timestamp_bool_wrap(r: Result<&2, &2, Common.Diagnostic, Bool>) -> Bool:
  match r:
    case Done{_}:
      True{}
    case Fail{_}:
      False{}

# --------------------------------------------------------------------------
# Closed request/response sums
# --------------------------------------------------------------------------

def iso_timestamp_bool(+s: String) -> Bool:
  iso_timestamp_bool_wrap(iso_timestamp_in(s, "invalid revelation time"))

def reveal_counterparty_key_linkage_result_ok(+r: RevealCounterpartyKeyLinkageResult) -> Bool:
  match r:
    case RevealCounterpartyKeyLinkageResult{+encryptedLinkage, +encryptedLinkageProof, prover, verifier, counterparty, revelationTime}:
      (key_linkage_result_ok(encryptedLinkage, encryptedLinkageProof, prover, verifier, counterparty) && iso_timestamp_bool(revelationTime))

def response_tag(resp: Response) -> U32:
  match resp:
    case RespError{error}:
      2
    case RespUnsupported{why}:
      3
    case _:
      1

# --------------------------------------------------------------------------
# Request validation dispatch
# --------------------------------------------------------------------------

def validate_request(+req: Request) -> Result<&2, &2, Common.Diagnostic, Methods.Method>:
  match req:
    case ReqCreateAction{args}:
      validate_create_action_args(args)
    case ReqSignAction{args}:
      validate_sign_action_args(args)
    case ReqAbortAction{args}:
      validate_abort_action_args(args)
    case ReqListActions{args}:
      validate_list_actions_args(args)
    case ReqInternalizeAction{args}:
      validate_internalize_action_args(args)
    case ReqListOutputs{args}:
      validate_list_outputs_args(args)
    case ReqRelinquishOutput{args}:
      validate_relinquish_output_args(args)
    case ReqGetPublicKey{args}:
      validate_get_public_key_args(args)
    case ReqRevealCounterpartyKeyLinkage{args}:
      validate_reveal_counterparty_key_linkage_args(args)
    case ReqRevealSpecificKeyLinkage{args}:
      validate_reveal_specific_key_linkage_args(args)
    case ReqEncrypt{args}:
      validate_encrypt_args(args)
    case ReqDecrypt{args}:
      validate_decrypt_args(args)
    case ReqCreateHmac{args}:
      validate_create_hmac_args(args)
    case ReqVerifyHmac{args}:
      validate_verify_hmac_args(args)
    case ReqCreateSignature{args}:
      validate_create_signature_args(args)
    case ReqVerifySignature{args}:
      validate_verify_signature_args(args)
    case ReqAcquireCertificate{args}:
      validate_acquire_certificate_args(args)
    case ReqListCertificates{args}:
      validate_list_certificates_args(args)
    case ReqProveCertificate{args}:
      validate_prove_certificate_args(args)
    case ReqRelinquishCertificate{args}:
      validate_relinquish_certificate_args(args)
    case ReqDiscoverByIdentityKey{args}:
      validate_discover_by_identity_key_args(args)
    case ReqDiscoverByAttributes{args}:
      validate_discover_by_attributes_args(args)
    case ReqIsAuthenticated{}:
      Done{Methods.IsAuthenticated{}}
    case ReqWaitForAuthentication{}:
      Done{Methods.WaitForAuthentication{}}
    case ReqGetHeight{}:
      Done{Methods.GetHeight{}}
    case ReqGetHeaderForHeight{args}:
      validate_get_header_args(args)
    case ReqGetNetwork{}:
      Done{Methods.GetNetwork{}}
    case ReqGetVersion{}:
      Done{Methods.GetVersion{}}

# --------------------------------------------------------------------------
# Response validation dispatch
# --------------------------------------------------------------------------

def wallet_error_ok(+e: WalletError) -> Bool:
  match e:
    case WalletError{status, code, description, context}:
      (str_eq(status, "error", True{}) && str_len_in(code, 10n, 40n) && str_len_in(description, 20n, 200n) && opt_str_len_in(context, 0n, 1073741824n))

def support_why_ok(+why: String) -> Bool:
  (utf8_byte_len_ok(why, 1n, 1073741824n) && no_controls(why))

def host_call(+req: Request) -> Response:
  match req:
    case _:
      RespUnsupported{"execution of BRC-100 methods requires a wallet host; this library implements the pinned schemas and validators only"}

# Match-based result field checkers (Bend has no record field access)

def internalize_action_result_ok(+r: InternalizeActionResult) -> Bool:
  match r:
    case InternalizeActionResult{accepted}:
      literal_true_in(accepted)

def relinquish_output_result_ok(+r: RelinquishOutputResult) -> Bool:
  match r:
    case RelinquishOutputResult{relinquished}:
      literal_true_in(relinquished)

def get_public_key_result_ok(+r: GetPublicKeyResult) -> Bool:
  match r:
    case GetPublicKeyResult{publicKey}:
      pubkey_in(publicKey)

def create_hmac_result_ok(+r: CreateHmacResult) -> Bool:
  match r:
    case CreateHmacResult{+hmac}:
      exact_32_bytes(hmac)

def verify_hmac_result_ok(+r: VerifyHmacResult) -> Bool:
  match r:
    case VerifyHmacResult{valid}:
      literal_true_in(valid)

def create_signature_result_ok(+r: CreateSignatureResult) -> Bool:
  match r:
    case CreateSignatureResult{+signature}:
      der_sig_bytes_in(signature)

def verify_signature_result_ok(+r: VerifySignatureResult) -> Bool:
  match r:
    case VerifySignatureResult{valid}:
      literal_true_in(valid)

def relinquish_certificate_result_ok(+r: RelinquishCertificateResult) -> Bool:
  match r:
    case RelinquishCertificateResult{relinquished}:
      literal_true_in(relinquished)

def authenticated_result_ok(+r: AuthenticatedResult) -> Bool:
  match r:
    case AuthenticatedResult{authenticated}:
      literal_true_in(authenticated)

def get_height_result_ok(+r: GetHeightResult) -> Bool:
  match r:
    case GetHeightResult{height}:
      U32.is_ge(height, 1)

def get_header_result_ok(+r: GetHeaderResult) -> Bool:
  match r:
    case GetHeaderResult{header}:
      header_hex_ok(header)

def version_string_bool_wrap(r: Result<&2, &2, Common.Diagnostic, Bool>) -> Bool:
  match r:
    case Done{_}:
      True{}
    case Fail{_}:
      False{}

def version_string_bool(+s: String) -> Bool:
  version_string_bool_wrap(version_string_in(s, "invalid wallet version string"))

def get_version_result_ok(+r: GetVersionResult) -> Bool:
  match r:
    case GetVersionResult{version}:
      version_string_bool(version)

def abort_action_result_ok(+r: AbortActionResult) -> Bool:
  match r:
    case AbortActionResult{aborted}:
      literal_true_in(aborted)

def encrypt_result_ok(+r: WalletEncryptResult) -> Bool:
  match r:
    case WalletEncryptResult{+ciphertext}:
      brc2_ciphertext_ok(ciphertext)

def decrypt_result_ok(+r: WalletDecryptResult) -> Bool:
  match r:
    case WalletDecryptResult{+plaintext}:
      Validated.bytes_ok(plaintext)

def validate_response(+resp: Response) -> Result<&2, &2, Common.Diagnostic, Bool>:
  match resp:
    case RespCreateAction{result}:
      check_ok(create_action_result_ok(result))
    case RespSignAction{result}:
      check_ok(sign_action_result_ok(result))
    case RespAbortAction{result}:
      check_ok(abort_action_result_ok(result))
    case RespListActions{result}:
      check_ok(list_actions_result_ok(result))
    case RespInternalizeAction{result}:
      check_ok(internalize_action_result_ok(result))
    case RespListOutputs{result}:
      check_ok(list_outputs_result_ok(result))
    case RespRelinquishOutput{result}:
      check_ok(relinquish_output_result_ok(result))
    case RespGetPublicKey{result}:
      check_ok(get_public_key_result_ok(result))
    case RespRevealCounterpartyKeyLinkage{result}:
      check_ok(reveal_counterparty_key_linkage_result_ok(result))
    case RespRevealSpecificKeyLinkage{result}:
      check_ok(reveal_specific_key_linkage_result_ok(result))
    case RespEncrypt{result}:
      check_ok(encrypt_result_ok(result))
    case RespDecrypt{result}:
      check_ok(decrypt_result_ok(result))
    case RespCreateHmac{result}:
      check_ok(create_hmac_result_ok(result))
    case RespVerifyHmac{result}:
      check_ok(verify_hmac_result_ok(result))
    case RespCreateSignature{result}:
      check_ok(create_signature_result_ok(result))
    case RespVerifySignature{result}:
      check_ok(verify_signature_result_ok(result))
    case RespAcquireCertificate{result}:
      check_ok(wallet_certificate_ok(result))
    case RespListCertificates{result}:
      check_ok(list_certificates_result_ok(result))
    case RespProveCertificate{result}:
      check_ok(prove_certificate_result_ok(result))
    case RespRelinquishCertificate{result}:
      check_ok(relinquish_certificate_result_ok(result))
    case RespDiscoverByIdentityKey{result}:
      check_ok(discover_certificates_result_ok(result))
    case RespDiscoverByAttributes{result}:
      check_ok(discover_certificates_result_ok(result))
    case RespIsAuthenticated{result}:
      check_ok(authenticated_result_ok(result))
    case RespWaitForAuthentication{result}:
      check_ok(authenticated_result_ok(result))
    case RespGetHeight{result}:
      check_ok(get_height_result_ok(result))
    case RespGetHeaderForHeight{result}:
      check_ok(get_header_result_ok(result))
    case RespGetNetwork{result}:
      check_ok(True{})
    case RespGetVersion{result}:
      check_ok(get_version_result_ok(result))
    case RespError{error}:
      check_ok(wallet_error_ok(error))
    case RespUnsupported{why}:
      check_ok(support_why_ok(why))

# ==============================================================================
# Pure BRC-2 / BRC-3 / BRC-100 Wallet Engine Routing
# (bsv-plan-wallet-brc100-engine)
#
# Routes validated requests directly to the real backends without reimplementing
# action lifecycle, permissions, or query policy:
#   * Crypto: Brc43 (BRC-42/43/44), AesGcm (BRC-2), Hmac (BRC-2), EcdsaLimb +
#     Der + Hash (BRC-3), preserving forSelf semantics on getPublicKey and
#     verifySignature.
#   * Actions: Actions100 (create_action, sign_action, abort_action,
#     internalize_action) with real SPV and Script verification.
#   * Queries: WQ (query_100_outputs including BRC-112 balance, query_100_actions)
#     gated by WP.WalletDecision.
#   * Host-only methods (chain height/header, certificates, network, storage)
#     return RespUnsupported; network/storage side effects remain AdapterEvents.
# ==============================================================================

type ActionDraftContext is Data:
  ActionDraftContext{
    reference: +List<U32>,
    draft_tx: TxBytes.TransactionBytes,
    sources: +List<TxValidate.SourceOutput>,
    reserved: +List<Prevout.Outpoint>,
    new_outputs: +List<Actions100.DraftOutputSpec>
  }

  SigningEvidence{input_beef: +List<U32>}
  ListingEvidence{transactions: +List<U32>}

type WalletEngineContext is Data:
  WalletEngineContext{
    identity_priv: +List<U32>,
    encrypt_iv: +List<U32>,
    action_state: Actions100.WalletState,
    chain_view: Spv.ChainView,
    spv_policy: SpvPackage.PackagePolicy,
    pending_draft: Maybe<&2, ActionDraftContext>,
    output_rows: +List<WQ.OutputRow>,
    action_rows: +List<WQ.ActionRow>,
    perm_decision: WP.WalletDecision
  }

type EngineOutcome is Data:
  EngineOutcome{
    action_state: Actions100.WalletState,
    response: Response,
    events: +List<Actions100.AdapterEvent>
  }

def normalize_error_code_pick(ok: Bool, code: String) -> String:
  match ok:
    case True{}: code
    case False{}: "ERR_WALLET_FAILURE"

def normalize_error_code(+code: String) -> String:
  normalize_error_code_pick(str_len_in(code, 10n, 40n), code)

def normalize_error_desc_pick(ok: Bool, desc: String, fallback: String) -> String:
  match ok:
    case True{}: desc
    case False{}: fallback

def normalize_error_desc(+desc: String) -> String:
  normalize_error_desc_pick(str_len_in(desc, 20n, 200n), desc, "wallet operation failed validation or policy check")

def normalize_prompt_desc(+desc: String) -> String:
  normalize_error_desc_pick(str_len_in(desc, 20n, 200n), desc, "wallet user permission prompt is required")

def engine_err(+st: Actions100.WalletState, +code: String, +desc: String) -> EngineOutcome:
  EngineOutcome{st, RespError{WalletError{"error", normalize_error_code(code), normalize_error_desc(desc), None{}}}, Nil{}}

def engine_ok(+st: Actions100.WalletState, +resp: Response, +evs: +List<Actions100.AdapterEvent>) -> EngineOutcome:
  EngineOutcome{st, resp, evs}

def to_brc43_level_pick(is0: Bool, is1: Bool) -> Brc43.SecurityLevel:
  match is0:
    case True{}:
      Brc43.Level0{}
    case False{}:
      match is1:
        case True{}:
          Brc43.Level1{}
        case False{}:
          Brc43.Level2{}

def to_brc43_level(+sec: U32) -> Brc43.SecurityLevel:
  to_brc43_level_pick(U32.is_eq(sec, 0), U32.is_eq(sec, 1))

def to_brc43_cp(+cp: Counterparty) -> Brc43.Counterparty:
  match cp:
    case Self{}:
      Brc43.Self{}
    case Anyone{}:
      Brc43.Anyone{}
    case Explicit{sec}:
      Brc43.Explicit{sec}

def opt_brc43_cp(+opt: Maybe<&2, Counterparty>, +def_cp: Brc43.Counterparty) -> Brc43.Counterparty:
  match opt:
    case None{}:
      def_cp
    case Some{cp}:
      to_brc43_cp(cp)

def build_invoice43.finish(pn: Result<&2, &2, Common.Diagnostic, Brc43.ProtocolName>, ki: Result<&2, &2, Common.Diagnostic, Common.KeyId>, +sec: U32) -> Result<&2, &2, Common.Diagnostic, Brc43.Invoice43>:
  match pn:
    case Fail{d}:
      Fail{d}
    case Done{proto}:
      match ki:
        case Fail{d}:
          Fail{d}
        case Done{key_id}:
          Done{Brc43.Invoice43{to_brc43_level(sec), proto, key_id}}

def build_invoice43.decoded(dec: Result<&2, &2, Common.Diagnostic, +List<U32>>, +sec: U32, +key_id: String) -> Result<&2, &2, Common.Diagnostic, Brc43.Invoice43>:
  match dec:
    case Fail{d}:
      Fail{d}
    case Done{cps}:
      build_invoice43.finish(Brc43.make_protocol_name(codepoints_to_string(cps)), Brc43.make_key_id(key_id), sec)

def build_invoice43(+wp: WalletProtocol, +key_id: String) -> Result<&2, &2, Common.Diagnostic, Brc43.Invoice43>:
  match wp:
    case WalletProtocol{sec, name_bytes}:
      build_invoice43.decoded(Common.utf8_decode(name_bytes), sec, key_id)

# --- BRC-2 shared child ECDH symmetric key (32-byte big-endian X coordinate) ---

def brc2_shared_norm(r: Result<&2, &2, Inverse.InverseError, SecpLimb.Point>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match r:
    case Fail{_}:
      Fail{Common.Invalid{"BRC-2 shared point normalization failed"}}
    case Done{pt}:
      match pt:
        case SecpLimb.Infinity{}:
          Fail{Common.Invalid{"BRC-2 shared point at infinity"}}
        case SecpLimb.Jacobian{x, _, _}:
          Done{SecKey.fe256_to_be_bytes_reversed(x)}

# BRC-56 R009 established HMAC encoding: the HMAC key is the shared
# point's X coordinate as a minimal-length unsigned big-endian byte
# array (leading zero octets omitted; zero is one zero octet). This is
# applied only on the HMAC paths below; the BRC-2 AES-GCM key above
# stays fixed 32-byte big-endian. The HMAC result remains 32 bytes.
def brc56_minimal_pick(+ys: +List<U32>) -> +List<U32>:
  match ys:
    case Nil{}:
      [0]
    case _:
      ys

def brc56_minimal(+xs: +List<U32>) -> +List<U32>:
  brc56_minimal_pick(Der.strip_leading_zeros(xs))

def brc2_shared_ecdh(pub_res: Result<&2, &2, SecKey.SecError, SecKey.SecPubKey>, +child_priv: +List<U32>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match pub_res:
    case Fail{_}:
      Fail{Common.Invalid{"invalid derived counterparty public key"}}
    case Done{SecKey.SecPubKey{x, y}}:
      brc2_shared_norm(SecpLimb.affine_normalize(SecpLimb.ScalarMulBits(SecKey.bytes_to_fe256(child_priv), SecpLimb.Jacobian{x, y, Fe256.one256()})))

type SymKeyOutcome is Data:
  SymKeyOk{key: +List<U32>}
  SymKeyNotPermitted{}
  SymKeyFailed{}

def brc2_sym_ecdh_out(r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> SymKeyOutcome:
  match r:
    case Done{k}:
      SymKeyOk{k}
    case Fail{_}:
      SymKeyFailed{}

def brc2_sym_pair(priv_res: Result<&2, &2, Common.Diagnostic, Brc43.DerivationResult>, pub_res: Result<&2, &2, Common.Diagnostic, Brc43.DerivationResult>) -> SymKeyOutcome:
  match priv_res:
    case Fail{_}:
      SymKeyFailed{}
    case Done{Brc43.NotPermitted{_}}:
      SymKeyNotPermitted{}
    case Done{Brc43.ChildPublic{_}}:
      SymKeyFailed{}
    case Done{Brc43.ChildPrivate{cpriv}}:
      match pub_res:
        case Fail{_}:
          SymKeyFailed{}
        case Done{Brc43.NotPermitted{_}}:
          SymKeyNotPermitted{}
        case Done{Brc43.ChildPrivate{_}}:
          SymKeyFailed{}
        case Done{Brc43.ChildPublic{cpub}}:
          brc2_sym_ecdh_out(brc2_shared_ecdh(SecKey.decode_sec_pubkey(cpub), cpriv))

def brc2_sym_from_inv(inv_res: Result<&2, &2, Common.Diagnostic, Brc43.Invoice43>, +priv: +List<U32>, +cp: Brc43.Counterparty) -> SymKeyOutcome:
  match inv_res:
    case Fail{_}:
      SymKeyFailed{}
    case Done{+inv}:
      brc2_sym_pair(Brc43.derive_child(priv, inv, cp, Brc43.Private{}), Brc43.derive_child(priv, inv, cp, Brc43.Public{}))

def brc2_sym_key(+priv: +List<U32>, +wp: WalletProtocol, +key_id: String, +cp: Brc43.Counterparty) -> SymKeyOutcome:
  brc2_sym_from_inv(build_invoice43(wp, key_id), priv, cp)

def hex_nib_char_pick(lt10: Bool, +n: U32) -> Char:
  match lt10:
    case True{}:
      Chr{U32.add(48, n)}
    case False{}:
      Chr{U32.add(87, n)}

def hex_nib_char(+n: U32) -> Char:
  hex_nib_char_pick(U32.is_lt(n, 10), n)

def bytes_to_hex(+bs: +List<U32>) -> String:
  match bs:
    case Nil{}:
      SNil{}
    case +b <> rest:
      SCon{hex_nib_char(U32.shrn(b, 4n)), SCon{hex_nib_char(U32.and(b, 15)), bytes_to_hex(rest)}}

# --- GetPublicKey ---

def exec_get_public_key.finish(r: Result<&2, &2, Common.Diagnostic, +List<U32>>, +st: Actions100.WalletState) -> EngineOutcome:
  match r:
    case Fail{_}:
      engine_err(st, "ERR_KEY_DERIVATION", "failed to derive BRC-43 public key")
    case Done{sec}:
      engine_ok(st, RespGetPublicKey{GetPublicKeyResult{bytes_to_hex(sec)}}, Nil{})

def exec_get_public_key.inv(inv_res: Result<&2, &2, Common.Diagnostic, Brc43.Invoice43>, +priv: +List<U32>, +cp: Brc43.Counterparty, +for_self: Bool, +st: Actions100.WalletState) -> EngineOutcome:
  match inv_res:
    case Fail{_}:
      engine_err(st, "ERR_INVALID_PROTOCOL", "invalid BRC-43 protocolID or keyID")
    case Done{inv}:
      exec_get_public_key.finish(Brc43.derive_public_key_with_target(priv, inv, cp, for_self), st)

def exec_get_public_key.derived(+wp_opt: Maybe<&2, WalletProtocol>, +ki_opt: Maybe<&2, String>, +cp: Brc43.Counterparty, +for_self: Bool, +priv: +List<U32>, +st: Actions100.WalletState) -> EngineOutcome:
  match wp_opt:
    case None{}:
      engine_err(st, "ERR_MISSING_PROTOCOL", "protocolID is required when identityKey is not true")
    case Some{wp}:
      match ki_opt:
        case None{}:
          engine_err(st, "ERR_MISSING_KEY_ID", "keyID is required when identityKey is not true")
        case Some{ki}:
          exec_get_public_key.inv(build_invoice43(wp, ki), priv, cp, for_self, st)

def exec_get_public_key.dispatch(is_id: Bool, +args: GetPublicKeyArgs, +priv: +List<U32>, +st: Actions100.WalletState) -> EngineOutcome:
  match is_id:
    case True{}:
      exec_get_public_key.finish(Brc43.counterparty_sec_bytes(priv, Brc43.Self{}), st)
    case False{}:
      match args:
        case GetPublicKeyArgs{+wp_opt, +ki_opt, +cp_opt, _, _, _, _, +fs_opt}:
          exec_get_public_key.derived(wp_opt, ki_opt, opt_brc43_cp(cp_opt, Brc43.Self{}), bool_is_true(fs_opt), priv, st)

def exec_get_public_key(+args: GetPublicKeyArgs, +priv: +List<U32>, +st: Actions100.WalletState) -> EngineOutcome:
  match args:
    case GetPublicKeyArgs{_, _, _, _, _, _, +ik_opt, _}:
      exec_get_public_key.dispatch(bool_is_true(ik_opt), args, priv, st)

# --- BRC-2 Encrypt / Decrypt ---

def take_n_bytes(n: Nat, +xs: +List<U32>) -> +List<U32>:
  match n:
    case 0n:
      Nil{}
    case 1n+p:
      match xs:
        case Nil{}:
          Nil{}
        case h <> t:
          Con{h, take_n_bytes(p, t)}

def drop_n_bytes(n: Nat, +xs: +List<U32>) -> +List<U32>:
  match n:
    case 0n:
      xs
    case 1n+p:
      match xs:
        case Nil{}:
          Nil{}
        case _ <> t:
          drop_n_bytes(p, t)

def exec_encrypt.gcm(r: Result<&2, &2, AesGcm.GcmError, AesGcm.GcmBundle>, +iv: +List<U32>, +st: Actions100.WalletState) -> EngineOutcome:
  match r:
    case Fail{_}:
      engine_err(st, "ERR_ENCRYPTION_FAILED", "AES-256-GCM encryption failed in BRC-2 engine")
    case Done{AesGcm.GcmBundle{ct, tag}}:
      engine_ok(st, RespEncrypt{WalletEncryptResult{List.append(&2, U32, iv, List.append(&2, U32, ct, tag))}}, Nil{})

def exec_encrypt.key(r: SymKeyOutcome, +pt: +List<U32>, +iv: +List<U32>, +st: Actions100.WalletState) -> EngineOutcome:
  match r:
    case SymKeyNotPermitted{}:
      engine_err(st, "ERR_NOT_PERMITTED", "BRC-44 forbids application encryption in this namespace")
    case SymKeyFailed{}:
      engine_err(st, "ERR_KEY_DERIVATION", "failed to derive BRC-2 symmetric encryption key")
    case SymKeyOk{sym_key}:
      exec_encrypt.gcm(AesGcm.aes_gcm_encrypt(pt, iv, sym_key, Nil{}), iv, st)

def exec_encrypt.iv_ok(ok: Bool, +args: WalletEncryptArgs, +priv: +List<U32>, +iv: +List<U32>, +st: Actions100.WalletState) -> EngineOutcome:
  match ok:
    case False{}:
      engine_err(st, "ERR_INVALID_IV", "BRC-2 encrypt requires a caller-supplied 32-byte IV")
    case True{}:
      match args:
        case WalletEncryptArgs{+wp, +ki, +cp_opt, _, _, _, +pt}:
          exec_encrypt.key(brc2_sym_key(priv, wp, ki, opt_brc43_cp(cp_opt, Brc43.Self{})), pt, iv, st)

def exec_encrypt(+args: WalletEncryptArgs, +priv: +List<U32>, +iv: +List<U32>, +st: Actions100.WalletState) -> EngineOutcome:
  exec_encrypt.iv_ok(exact_32_bytes(iv), args, priv, iv, st)

def exec_decrypt.gcm(r: Result<&2, &2, AesGcm.GcmError, +List<U32>>, +st: Actions100.WalletState) -> EngineOutcome:
  match r:
    case Fail{_}:
      engine_err(st, "ERR_DECRYPTION_FAILED", "AES-256-GCM authentication or decryption failed")
    case Done{pt}:
      engine_ok(st, RespDecrypt{WalletDecryptResult{pt}}, Nil{})

def exec_decrypt.key(r: SymKeyOutcome, +packet: +List<U32>, +st: Actions100.WalletState) -> EngineOutcome:
  match r:
    case SymKeyNotPermitted{}:
      engine_err(st, "ERR_NOT_PERMITTED", "BRC-44 forbids application decryption in this namespace")
    case SymKeyFailed{}:
      engine_err(st, "ERR_KEY_DERIVATION", "failed to derive BRC-2 symmetric decryption key")
    case SymKeyOk{sym_key}:
      +iv = take_n_bytes(32n, packet)
      +rest = drop_n_bytes(32n, packet)
      +ct_len = Nat.sub(list_len_u32(rest), 16n)
      +ct = take_n_bytes(ct_len, rest)
      +tag = drop_n_bytes(ct_len, rest)
      exec_decrypt.gcm(AesGcm.aes_gcm_decrypt(ct, tag, iv, sym_key, Nil{}), st)

def exec_decrypt(+args: WalletDecryptArgs, +priv: +List<U32>, +st: Actions100.WalletState) -> EngineOutcome:
  match args:
    case WalletDecryptArgs{+wp, +ki, +cp_opt, _, _, _, +packet}:
      exec_decrypt.key(brc2_sym_key(priv, wp, ki, opt_brc43_cp(cp_opt, Brc43.Self{})), packet, st)

# --- BRC-2 CreateHmac / VerifyHmac ---

def exec_create_hmac.key(r: SymKeyOutcome, +msg: +List<U32>, +st: Actions100.WalletState) -> EngineOutcome:
  match r:
    case SymKeyNotPermitted{}:
      engine_err(st, "ERR_NOT_PERMITTED", "BRC-44 forbids application HMAC creation in this namespace")
    case SymKeyFailed{}:
      engine_err(st, "ERR_KEY_DERIVATION", "failed to derive BRC-2 symmetric HMAC key")
    case SymKeyOk{sym_key}:
      engine_ok(st, RespCreateHmac{CreateHmacResult{Hmac.hmac_sha256(brc56_minimal(sym_key), msg)}}, Nil{})

def exec_create_hmac(+args: CreateHmacArgs, +priv: +List<U32>, +st: Actions100.WalletState) -> EngineOutcome:
  match args:
    case CreateHmacArgs{+wp, +ki, +cp_opt, _, _, _, +msg}:
      exec_create_hmac.key(brc2_sym_key(priv, wp, ki, opt_brc43_cp(cp_opt, Brc43.Self{})), msg, st)

def exec_verify_hmac.eq(ok: Bool, +st: Actions100.WalletState) -> EngineOutcome:
  match ok:
    case True{}:
      engine_ok(st, RespVerifyHmac{VerifyHmacResult{True{}}}, Nil{})
    case False{}:
      engine_err(st, "ERR_INVALID_HMAC", "HMAC verification failed against BRC-2 symmetric key")

def exec_verify_hmac.key(r: SymKeyOutcome, +msg: +List<U32>, +mac: +List<U32>, +st: Actions100.WalletState) -> EngineOutcome:
  match r:
    case SymKeyNotPermitted{}:
      engine_err(st, "ERR_NOT_PERMITTED", "BRC-44 forbids application HMAC verification in this namespace")
    case SymKeyFailed{}:
      engine_err(st, "ERR_KEY_DERIVATION", "failed to derive BRC-2 symmetric HMAC key")
    case SymKeyOk{sym_key}:
      exec_verify_hmac.eq(Actions100.bytes_eq(Hmac.hmac_sha256(brc56_minimal(sym_key), msg), mac), st)

def exec_verify_hmac(+args: VerifyHmacArgs, +priv: +List<U32>, +st: Actions100.WalletState) -> EngineOutcome:
  match args:
    case VerifyHmacArgs{+wp, +ki, +cp_opt, _, _, _, +msg, +mac}:
      exec_verify_hmac.key(brc2_sym_key(priv, wp, ki, opt_brc43_cp(cp_opt, Brc43.Self{})), msg, mac, st)

# --- BRC-3 CreateSignature / VerifySignature (honoring forSelf) ---

def sig_digest_of(+data_opt: Maybe<&2, +List<U32>>, +hash_opt: Maybe<&2, +List<U32>>) -> +List<U32>:
  match data_opt:
    case Some{d}:
      Hash.sha256(d)
    case None{}:
      match hash_opt:
        case Some{h}:
          h
        case None{}:
          Nil{}

def exec_create_sig.der(r: Result<&2, &2, Der.DerError, +List<U32>>, +st: Actions100.WalletState) -> EngineOutcome:
  match r:
    case Fail{_}:
      engine_err(st, "ERR_DER_ENCODE", "DER encoding of ECDSA signature failed")
    case Done{der_bs}:
      engine_ok(st, RespCreateSignature{CreateSignatureResult{der_bs}}, Nil{})

def exec_create_sig.scalars(mr: Maybe<Scalar.Scalar256>, ms: Maybe<Scalar.Scalar256>, +st: Actions100.WalletState) -> EngineOutcome:
  match mr:
    case None{}:
      engine_err(st, "ERR_SIGN_SCALAR", "ECDSA signature r scalar out of range")
    case Some{rs}:
      match ms:
        case None{}:
          engine_err(st, "ERR_SIGN_SCALAR", "ECDSA signature s scalar out of range")
        case Some{ss}:
          exec_create_sig.der(Der.der_encode(Der.DerSig{rs, ss}), st)

def exec_create_sig.signed(r: Result<&2, &2, EcdsaLimb.EcdsaSignError, EcdsaLimb.EcdsaSignature>, +st: Actions100.WalletState) -> EngineOutcome:
  match r:
    case Fail{_}:
      engine_err(st, "ERR_SIGNATURE_FAILED", "ECDSA signature generation failed")
    case Done{EcdsaLimb.EcdsaSignature{r_bs, s_bs}}:
      exec_create_sig.scalars(Scalar.secret_from_bytes(r_bs), Scalar.secret_from_bytes(s_bs), st)

# BRC-42 containment. Even a degenerate zero tweak must never turn a
# protocol signature request into direct use of the wallet identity.
def exec_create_sig.guard(identity: Bool, child: +List<U32>, digest: +List<U32>, st: Actions100.WalletState) -> EngineOutcome:
  match identity:
    case True{}: engine_err(st, "ERR_IDENTITY_SIGNING", "direct identity signing forbidden")
    case False{}: exec_create_sig.signed(EcdsaLimb.ecdsa_sign(digest, child, True{}), st)

def exec_create_sig.key(master: +List<U32>, r: Result<&2, &2, Common.Diagnostic, Brc43.DerivationResult>, +digest: +List<U32>, +st: Actions100.WalletState) -> EngineOutcome:
  match r:
    case Fail{_}:
      engine_err(st, "ERR_KEY_DERIVATION", "failed to derive BRC-3 signing private key")
    case Done{Brc43.NotPermitted{_}}:
      engine_err(st, "ERR_NOT_PERMITTED", "BRC-44 forbids application signing in this namespace")
    case Done{Brc43.ChildPublic{_}}:
      engine_err(st, "ERR_KEY_DERIVATION", "unexpected public key derivation result")
    case Done{Brc43.ChildPrivate{+cpriv}}:
      exec_create_sig.guard(Actions100.bytes_eq(master, cpriv), cpriv, digest, st)

def exec_create_sig.inv(inv_res: Result<&2, &2, Common.Diagnostic, Brc43.Invoice43>, +priv: +List<U32>, +cp: Brc43.Counterparty, +digest: +List<U32>, +st: Actions100.WalletState) -> EngineOutcome:
  match inv_res:
    case Fail{_}:
      engine_err(st, "ERR_INVALID_PROTOCOL", "invalid BRC-43 protocolID or keyID")
    case Done{inv}:
      exec_create_sig.key(priv, Brc43.derive_child(priv, inv, cp, Brc43.Private{}), digest, st)

def exec_create_signature(+args: CreateSignatureArgs, +priv: +List<U32>, +st: Actions100.WalletState) -> EngineOutcome:
  match args:
    case CreateSignatureArgs{+wp, +ki, +cp_opt, _, _, _, +data_opt, +hash_opt}:
      exec_create_sig.inv(build_invoice43(wp, ki), priv, opt_brc43_cp(cp_opt, Brc43.Anyone{}), sig_digest_of(data_opt, hash_opt), st)

def exec_verify_sig.checked(r: Result<&2, &2, EcdsaLimb.EcdsaLimbError, Bool>, +st: Actions100.WalletState) -> EngineOutcome:
  match r:
    case Done{True{}}:
      engine_ok(st, RespVerifySignature{VerifySignatureResult{True{}}}, Nil{})
    case _:
      engine_err(st, "ERR_INVALID_SIGNATURE", "ECDSA signature verification failed")

def exec_verify_sig.parsed(dr: Result<&2, &2, Der.DerError, Der.DerSignature>, +digest: +List<U32>, +pub_sec: +List<U32>, +st: Actions100.WalletState) -> EngineOutcome:
  match dr:
    case Fail{_}:
      engine_err(st, "ERR_INVALID_SIGNATURE", "malformed DER signature bytes")
    case Done{Der.DerSig{rs, ss}}:
      exec_verify_sig.checked(EcdsaLimb.ecdsa_verify(digest, Scalar.scalar_to_be_bytes(rs), Scalar.scalar_to_be_bytes(ss), pub_sec, False{}), st)

def exec_verify_sig.pub(r: Result<&2, &2, Common.Diagnostic, +List<U32>>, +digest: +List<U32>, +sig_bs: +List<U32>, +st: Actions100.WalletState) -> EngineOutcome:
  match r:
    case Fail{_}:
      engine_err(st, "ERR_KEY_DERIVATION", "failed to derive BRC-3 verification public key")
    case Done{pub_sec}:
      exec_verify_sig.parsed(Der.der_parse(sig_bs), digest, pub_sec, st)

def exec_verify_sig.inv(inv_res: Result<&2, &2, Common.Diagnostic, Brc43.Invoice43>, +priv: +List<U32>, +cp: Brc43.Counterparty, +for_self: Bool, +digest: +List<U32>, +sig_bs: +List<U32>, +st: Actions100.WalletState) -> EngineOutcome:
  match inv_res:
    case Fail{_}:
      engine_err(st, "ERR_INVALID_PROTOCOL", "invalid BRC-43 protocolID or keyID")
    case Done{inv}:
      exec_verify_sig.pub(Brc43.derive_public_key_with_target(priv, inv, cp, for_self), digest, sig_bs, st)

def exec_verify_signature(+args: VerifySignatureArgs, +priv: +List<U32>, +st: Actions100.WalletState) -> EngineOutcome:
  match args:
    case VerifySignatureArgs{+wp, +ki, +cp_opt, _, _, _, +data_opt, +hash_opt, +sig_bs, +fs_opt}:
      exec_verify_sig.inv(build_invoice43(wp, ki), priv, opt_brc43_cp(cp_opt, Brc43.Self{}), bool_is_true(fs_opt), sig_digest_of(data_opt, hash_opt), sig_bs, st)

# --- Action Lifecycle Routing (delegating to Actions100) ---

def decode_hex_or_empty(r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> +List<U32>:
  match r:
    case Done{bs}:
      bs
    case Fail{_}:
      Nil{}

def decode_hex_list(+xs: +List<String>) -> +List<+List<U32>>:
  match xs:
    case Nil{}:
      Nil{}
    case h <> t:
      Con{decode_hex_or_empty(Common.hex_decode(h)), decode_hex_list(t)}

def opt_hex_list(+opt: Maybe<&2, +List<String>>) -> +List<+List<U32>>:
  match opt:
    case None{}:
      Nil{}
    case Some{xs}:
      decode_hex_list(xs)

# TXIDHexString values (sendWith) are in display order; held txids are in
# wire order. Reverse only at the sendWith matching site, never in the
# generic hex decoding above (scripts and other hex stay as written).
def decode_txid_list(+xs: +List<String>) -> +List<+List<U32>>:
  match xs:
    case Nil{}:
      Nil{}
    case h <> t:
      Con{List.reverse(&2, U32, decode_hex_or_empty(Common.hex_decode(h))), decode_txid_list(t)}

def opt_txid_list(+opt: Maybe<&2, +List<String>>) -> +List<+List<U32>>:
  match opt:
    case None{}:
      Nil{}
    case Some{xs}:
      decode_txid_list(xs)

def map_spends(+xs: +List<SpendsEntry>) -> +List<Actions100.InputSpend>:
  match xs:
    case Nil{}:
      Nil{}
    case SpendsEntry{idx, SignActionSpend{uhex, seq}} <> t:
      Con{Actions100.InputSpend{idx, decode_hex_or_empty(Common.hex_decode(uhex)), seq}, map_spends(t)}

def utf8_or_empty(r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> +List<U32>:
  match r:
    case Done{bs}:
      bs
    case Fail{_}:
      Nil{}

def str_to_utf8(+s: String) -> +List<U32>:
  utf8_or_empty(Common.utf8_encode(codepoints(s)))

def opt_str_to_utf8(+opt: Maybe<&2, String>) -> Maybe<&2, +List<U32>>:
  match opt:
    case None{}:
      None{}
    case Some{s}:
      Some{str_to_utf8(s)}

def str_list_to_utf8(+xs: +List<String>) -> +List<+List<U32>>:
  match xs:
    case Nil{}:
      Nil{}
    case h <> t:
      Con{str_to_utf8(h), str_list_to_utf8(t)}

def opt_str_list_to_utf8(+opt: Maybe<&2, +List<String>>) -> +List<+List<U32>>:
  match opt:
    case None{}:
      Nil{}
    case Some{xs}:
      str_list_to_utf8(xs)

def map_internalize_one(+o: InternalizeOutput) -> Actions100.InternalizeOutputSpec:
  match o:
    case InternalizeOutput{idx, protocol, pay_opt, ins_opt}:
      match protocol:
        case WalletPaymentTag{}:
          match pay_opt:
            case Some{WalletPayment{pref, suff, skey}}:
              Actions100.InternalizeOutputSpec{idx, Actions100.WalletPayment{pref, suff, decode_hex_or_empty(Common.hex_decode(skey))}}
            case None{}:
              Actions100.InternalizeOutputSpec{idx, Actions100.WalletPayment{SNil{}, SNil{}, Nil{}}}
        case BasketInsertionTag{}:
          match ins_opt:
            case Some{BasketInsertion{bsk, ci_opt, tags_opt}}:
              Actions100.InternalizeOutputSpec{idx, Actions100.BasketInsertion{str_to_utf8(bsk), opt_str_to_utf8(ci_opt), opt_str_list_to_utf8(tags_opt)}}
            case None{}:
              Actions100.InternalizeOutputSpec{idx, Actions100.BasketInsertion{Nil{}, None{}, Nil{}}}

def map_internalize_outputs(+xs: +List<InternalizeOutput>) -> +List<Actions100.InternalizeOutputSpec>:
  match xs:
    case Nil{}:
      Nil{}
    case h <> t:
      Con{map_internalize_one(h), map_internalize_outputs(t)}

def create_opts_nosend(+opt: Maybe<&2, CreateActionOptions>) -> Bool:
  match opt:
    case None{}:
      False{}
    case Some{CreateActionOptions{_, _, _, _, _, ns, _, _, _}}:
      bool_is_true(ns)

def create_opts_sendwith(+opt: Maybe<&2, CreateActionOptions>) -> +List<+List<U32>>:
  match opt:
    case None{}:
      Nil{}
    case Some{CreateActionOptions{_, _, _, _, _, _, _, sw, _}}:
      opt_txid_list(sw)

def sign_opts_nosend(+opt: Maybe<&2, SignActionOptions>) -> Bool:
  match opt:
    case None{}:
      False{}
    case Some{SignActionOptions{_, _, ns, _}}:
      bool_is_true(ns)

def sign_opts_sendwith(+opt: Maybe<&2, SignActionOptions>) -> +List<+List<U32>>:
  match opt:
    case None{}:
      Nil{}
    case Some{SignActionOptions{_, _, _, sw}}:
      opt_txid_list(sw)

def u32_dec_digit(+d: U32) -> Char:
  Chr{U32.add(48, d)}

def u32_to_dec.step(is_zero: Bool, +acc: String, +next_res: String) -> String:
  match is_zero:
    case True{}:
      acc
    case False{}:
      next_res

def u32_to_dec.go(fuel: Nat, +n: U32, +acc: String) -> String:
  match fuel:
    case 0n:
      acc
    case 1n+p:
      u32_to_dec.step(U32.is_eq(n, 0), acc, u32_to_dec.go(p, U32.div(n, 10), SCon{u32_dec_digit(U32.mod(n, 10)), acc}))

def u32_to_dec.check(is_zero: Bool, +n: U32) -> String:
  match is_zero:
    case True{}:
      "0"
    case False{}:
      u32_to_dec.go(12n, n, SNil{})

def u32_to_dec(+n: U32) -> String:
  u32_to_dec.check(U32.is_eq(n, 0), n)

def fmt_outpoint(+txid: +List<U32>, +idx: U32) -> String:
  String.append(bytes_to_hex(txid), String.append(".", u32_to_dec(idx)))

# BRC-100 createAction. Check supplied requirements before reserving any
# inputs. The wallet still owns additional funding inputs and change.
def requested_word(expected: Maybe<&2, U32>, actual: U32) -> Bool:
  match expected:
    case None{}: True{}
    case Some{n}: U32.is_eq(n, actual)

def requested_script(hex: String, actual: +List<U32>) -> Bool:
  Actions100.bytes_eq(decode_hex_or_empty(Common.hex_decode(hex)), actual)

def requested_unlock(hex: Maybe<&2, String>, actual: +List<U32>) -> Bool:
  match hex:
    case None{}: True{}
    case Some{h}: requested_script(h, actual)

def requested_input(req: CreateActionInput, row: TxBytes.TxInBytes) -> Bool:
  match req row:
    case CreateActionInput{op, _, unlock, _, seq} TxBytes.TxInBytes{Prevout.Outpoint{id, idx}, script, actual}:
      str_eq(String.to_lower(op), fmt_outpoint(List.reverse(&2, U32, id), idx), True{}) && requested_word(seq, actual) && requested_unlock(unlock, script)

type IndexedTxOut is Data:
  IndexedTxOut{idx: U32, out: TxBytes.TxOutBytes}

def index_tx_outputs.go(rows: +List<TxBytes.TxOutBytes>, +i: U32) -> +List<IndexedTxOut>:
  match rows:
    case Nil{}: Nil{}
    case h <> t: IndexedTxOut{i, h} <> index_tx_outputs.go(t, U32.add(i, 1))

def index_tx_outputs(rows: +List<TxBytes.TxOutBytes>) -> +List<IndexedTxOut>:
  index_tx_outputs.go(rows, 0)

def opt_bytes_eq(a: Maybe<&2, +List<U32>>, b: Maybe<&2, +List<U32>>) -> Bool:
  match a b:
    case None{} None{}: True{}
    case Some{x} Some{y}: Actions100.bytes_eq(x, y)
    case _ _: False{}

def bytes_list_eq(xs: +List<+List<U32>>, ys: +List<+List<U32>>) -> Bool:
  match xs ys:
    case Nil{} Nil{}: True{}
    case a <> ta b <> tb: Actions100.bytes_eq(a, b) && bytes_list_eq(ta, tb)
    case _ _: False{}

def find_draft_spec.pick(hit: Bool, +sp: Actions100.DraftOutputSpec, +rest: Maybe<&2, Actions100.DraftOutputSpec>) -> Maybe<&2, Actions100.DraftOutputSpec>:
  match hit:
    case True{}: Some{sp}
    case False{}: rest

def find_draft_spec(+specs: +List<Actions100.DraftOutputSpec>, +idx: U32) -> Maybe<&2, Actions100.DraftOutputSpec>:
  match specs:
    case Nil{}: None{}
    case +sp <> rest:
      match sp:
        case Actions100.DraftOutputSpec{sidx, _, _, _}:
          find_draft_spec.pick(U32.is_eq(sidx, idx), sp, find_draft_spec(rest, idx))

def draft_spec_matches_opt(found: Maybe<&2, Actions100.DraftOutputSpec>, eb: Maybe<&2, +List<U32>>, et: +List<+List<U32>>, ec: Maybe<&2, +List<U32>>) -> Bool:
  match found eb et ec:
    case _ None{} Nil{} None{}: True{}
    case None{} _ _ _: False{}
    case Some{Actions100.DraftOutputSpec{_, db, dt, dc}} _ _ _:
      opt_bytes_eq(eb, db) && bytes_list_eq(et, dt) && opt_bytes_eq(ec, dc)

def requested_output.check(tx_ok: Bool, spec_ok: Bool) -> Bool:
  match tx_ok spec_ok:
    case True{} True{}: True{}
    case _ _: False{}

def requested_output(req: CreateActionOutput, row: IndexedTxOut, specs: +List<Actions100.DraftOutputSpec>) -> Bool:
  match req row:
    case CreateActionOutput{hex, amount, _, rb, rci, rtags} IndexedTxOut{idx, TxBytes.TxOutBytes{sats, script}}:
      requested_output.check(
        Actions100.bytes_eq(U64.to_le_bytes(amount), sats) && requested_script(hex, script),
        draft_spec_matches_opt(find_draft_spec(specs, idx), opt_str_to_utf8(rb), opt_str_list_to_utf8(rtags), opt_str_to_utf8(rci)))

# A match consumes one occurrence. An ordered search skips wallet change.
def take_input(+req: CreateActionInput, rows: +List<TxBytes.TxInBytes>, ordered: Bool, prev: +List<TxBytes.TxInBytes>, hit: Bool) -> Maybe<&2, +List<TxBytes.TxInBytes>>:
  match rows ordered prev hit:
    case _ True{} _ True{}: Some{rows}
    case _ False{} _ <> p True{}: Some{List.reverse.go(&2, TxBytes.TxInBytes, p, rows)}
    case +x <> t _ _ False{}: take_input(req, t, ordered, x <> prev, requested_input(req, x))
    case _ _ _ _: None{}

def match_inputs(reqs: +List<CreateActionInput>, rows: Maybe<&2, +List<TxBytes.TxInBytes>>, +ordered: Bool) -> Bool:
  match reqs rows:
    case _ None{}: False{}
    case Nil{} Some{_}: True{}
    case _ <> _ Some{Nil{}}: False{}
    case h <> t Some{xs}: match_inputs(t, take_input(h, xs, ordered, [], False{}), ordered)

# A match consumes one occurrence. An ordered search skips wallet change.
def take_output(+req: CreateActionOutput, rows: +List<IndexedTxOut>, +specs: +List<Actions100.DraftOutputSpec>, ordered: Bool, prev: +List<IndexedTxOut>, hit: Bool) -> Maybe<&2, +List<IndexedTxOut>>:
  match rows ordered prev hit:
    case _ True{} _ True{}: Some{rows}
    case _ False{} _ <> p True{}: Some{List.reverse.go(&2, IndexedTxOut, p, rows)}
    case +x <> t _ _ False{}: take_output(req, t, specs, ordered, x <> prev, requested_output(req, x, specs))
    case _ _ _ _: None{}

def match_outputs(reqs: +List<CreateActionOutput>, rows: Maybe<&2, +List<IndexedTxOut>>, +specs: +List<Actions100.DraftOutputSpec>, +ordered: Bool) -> Bool:
  match reqs rows:
    case _ None{}: False{}
    case Nil{} Some{_}: True{}
    case _ <> _ Some{Nil{}}: False{}
    case h <> t Some{xs}: match_outputs(t, take_output(h, xs, specs, ordered, [], False{}), specs, ordered)

def keep_order(opts: Maybe<&2, CreateActionOptions>) -> Bool:
  match opts:
    case Some{CreateActionOptions{_, _, _, _, _, _, _, _, Some{False{}}}}: True{}
    case _: False{}

def input_requirements(reqs: Maybe<&2, +List<CreateActionInput>>, rows: +List<TxBytes.TxInBytes>) -> Bool:
  match reqs:
    case None{}: True{}
    case Some{xs}: match_inputs(xs, Some{rows}, False{})

def output_requirements(reqs: Maybe<&2, +List<CreateActionOutput>>, rows: +List<TxBytes.TxOutBytes>, specs: +List<Actions100.DraftOutputSpec>, ordered: Bool) -> Bool:
  match reqs:
    case None{}: True{}
    case Some{xs}: match_outputs(xs, Some{index_tx_outputs(rows)}, specs, ordered)

def draft_matches(args: CreateActionArgs, tx: TxBytes.TransactionBytes, specs: +List<Actions100.DraftOutputSpec>) -> Bool:
  match args tx:
    case CreateActionArgs{_, _, ins, outs, lock, version, _, opts} TxBytes.TransactionBytes{v, inputs, outputs, lt}:
      requested_word(version, v) && requested_word(lock, lt) && input_requirements(ins, inputs) && output_requirements(outs, outputs, specs, keep_order(opts))

# For signAction the host reloads the verified parent package retained with
# the draft. Rebuild the subject from the actual signed bytes and recheck SPV
# before releasing a result, state or publication events.
def funding(ctx: Maybe<&2, ActionDraftContext>) -> Maybe<&2, +List<U32>>:
  match ctx:
    case Some{SigningEvidence{bytes}}: Some{bytes}
    case _: None{}

def signed_response(create: Bool, id: String, tx: Maybe<&2, +List<U32>>) -> Response:
  match create:
    case True{}: RespCreateAction{CreateActionResult{Some{id}, tx, None{}, None{}, None{}}}
    case False{}: RespSignAction{SignActionResult{Some{id}, tx, None{}}}

def signed_verified(st: Actions100.WalletState, next: EngineOutcome, r: Result<&2, &2, SpvPackage.PackageError, SpvPackage.PackageResult>) -> EngineOutcome:
  match r:
    case Fail{_}: engine_err(st, "ERR_INVALID_FUNDING", "signed transaction failed atomic verification")
    case Done{_}: next

def signed_package(st: Actions100.WalletState, st2: Actions100.WalletState, events: +List<Actions100.AdapterEvent>, id: String, create: Bool, view: Spv.ChainView, policy: SpvPackage.PackagePolicy, packet: Maybe<&2, +List<U32>>) -> EngineOutcome:
  match packet:
    case None{}: engine_err(st, "ERR_MISSING_FUNDING", "cannot construct the signed Atomic BEEF")
    case Some{+bytes}:
      signed_verified(st, engine_ok(st2, signed_response(create, id, Some{bytes}), events), SpvPackage.verify_atomic_spv(bytes, view, policy))

def signed_result(st: Actions100.WalletState, +view: Spv.ChainView, policy: SpvPackage.PackagePolicy, parents: Maybe<&2, +List<U32>>, create: Bool, only: Bool, r: Result<&2, &2, Actions100.ActionError, Actions100.SignOutcome>) -> EngineOutcome:
  match only r:
    case _ Fail{_}: engine_err(st, "ERR_SIGN_ACTION", "actions100 sign_action rejected signature or draft")
    case True{} Done{Actions100.SignOutcome{st2, Actions100.SignResult{_, id, _, _, evs}}}:
      engine_ok(st2, signed_response(create, bytes_to_hex(List.reverse(&2, U32, id)), None{}), evs)
    case False{} Done{Actions100.SignOutcome{st2, Actions100.SignResult{_, +id, tx, _, evs}}}:
      signed_package(st, st2, evs, bytes_to_hex(List.reverse(&2, U32, id)), create, view, policy, ActionPackage100.action_package(id, tx, view, parents))

def create_only(opt: Maybe<&2, CreateActionOptions>) -> Bool:
  match opt:
    case Some{CreateActionOptions{_, _, _, _, Some{True{}}, _, _, _, _}}: True{}
    case _: False{}

def sign_only(opt: Maybe<&2, SignActionOptions>) -> Bool:
  match opt:
    case Some{SignActionOptions{_, Some{True{}}, _, _}}: True{}
    case _: False{}

def draft_ready(inputs: +List<TxBytes.TxInBytes>) -> Bool:
  match inputs:
    case Nil{}: True{}
    case TxBytes.TxInBytes{_, Nil{}, _} <> _: False{}
    case _ <> tail: draft_ready(tail)

def length_requested(ins: +List<CreateActionInput>) -> Bool:
  match ins:
    case Nil{}: False{}
    case CreateActionInput{_, _, _, Some{_}, _} <> _: True{}
    case _ <> rest: length_requested(rest)

def defer_inputs(ins: Maybe<&2, +List<CreateActionInput>>) -> Bool:
  match ins:
    case None{}: False{}
    case Some{xs}: length_requested(xs)

def defer_create(tx: TxBytes.TransactionBytes, opts: Maybe<&2, CreateActionOptions>) -> Bool:
  match tx opts:
    case _ Some{CreateActionOptions{Some{False{}}, _, _, _, _, _, _, _, _}}: True{}
    case TxBytes.TransactionBytes{_, inputs, _, _} _: Bool.not(draft_ready(inputs))

# --------------------------------------------------------------------------
# T09 (bsv-j64p.265, W9 N06) BRC-214 profile gate for createAction/signAction.
#
# Pinned rules wired here (ReferenceRepos/BRCs/wallet/0214.md; profile table
# and parse in pkgs/protocols/wallet_assets.bend):
#   * rule 2 (line 100): a grant in one profile gives nothing in another --
#     an asset-profile spend is therefore never scored as an ordinary
#     payment SpendOp (see policy_scope below: per-action profile inputs map
#     to Privileged{SpendOp}, whose standing grants are emptied and only a
#     fresh one-off approval can authorize; rule 4, line 102).
#   * rule 6 (line 104): a request naming/moving more than one asset profile
#     is refused, not partly executed (ProfileCrossing).
#   * rule 7 (line 105) boundary, honestly scoped: profile evidence available
#     to this pure engine is the tracked-output basket of each reserved
#     input (Actions100.TrackedOutput.basket, the wallet's own record per
#     rule 1). Inputs with no tracked row, or a non-profile basket, are
#     ProfileOrdinary here and keep today's behaviour; inventing a profile
#     for source-only inputs would need a new host-supplied per-input profile
#     fact (shared-context change, coordinator-owned; see NOTES.md).
#   * Move support in THIS engine (SS2 table, lines 89-93): 1sat moves via
#     createAction labelled `p 1sat input id <key>` (per-action, supported);
#     bntft/bntnft/iptft/iptnft move via wallet methods only (BRC-255/253,
#     not implemented here), so createAction over their inputs is
#     ProfileUnsupported -- distinguished from the BRC-213 reserved coin
#     protocols (reserved_coin_request, crypto methods only, unchanged) and
#     from valid ordinary bsv payments, which proceed exactly as before.
#   * Views: listOutputs over a profile basket keeps the exact-basket
#     BasketOp grant (rule 5 separate views); no blanket denial is added.
# --------------------------------------------------------------------------

type ProfileGate is Data:
  ProfileOrdinary{}
  ProfilePerAction{profile: Assets.AssetProfile}
  ProfileUnsupported{profile: Assets.AssetProfile}
  ProfileCrossing{}

def profile_gate_name(+g: ProfileGate) -> String:
  match g:
    case ProfileOrdinary{}:
      "ordinary"
    case ProfilePerAction{p}:
      Assets.profile_id_str(p)
    case ProfileUnsupported{p}:
      Assets.profile_id_str(p)
    case ProfileCrossing{}:
      "crossing"

def profile_gate_tag(+g: ProfileGate) -> U32:
  match g:
    case ProfileOrdinary{}:
      0
    case ProfilePerAction{_}:
      1
    case ProfileUnsupported{_}:
      2
    case ProfileCrossing{}:
      3

def profile_is_ordinary(+g: ProfileGate) -> Bool:
  match g:
    case ProfileOrdinary{}:
      True{}
    case _:
      False{}

def profile_is_crossing(+g: ProfileGate) -> Bool:
  match g:
    case ProfileCrossing{}:
      True{}
    case _:
      False{}

def profile_gate_eq(+a: ProfileGate, +b: ProfileGate) -> Bool:
  U32.is_eq(profile_gate_tag(a), profile_gate_tag(b)) && str_eq_fast(profile_gate_name(a), profile_gate_name(b))

def profile_gate_of(+p: Assets.AssetProfile) -> ProfileGate:
  match p:
    case Assets.Profile1Sat{}:
      ProfilePerAction{Assets.Profile1Sat{}}
    case Assets.ProfileBntft{}:
      ProfileUnsupported{Assets.ProfileBntft{}}
    case Assets.ProfileBntnft{}:
      ProfileUnsupported{Assets.ProfileBntnft{}}
    case Assets.ProfileIptft{}:
      ProfileUnsupported{Assets.ProfileIptft{}}
    case Assets.ProfileIptnft{}:
      ProfileUnsupported{Assets.ProfileIptnft{}}
    case _:
      ProfileOrdinary{}

def basket_is_1sat(+s: String) -> Bool:
  (str_starts_with(s, "p 1sat ") || str_eq_fast(s, "p 1sat"))

def basket_is_bntft(+s: String) -> Bool:
  (str_starts_with(s, "p bntft ") || str_eq_fast(s, "p bntft"))

def basket_is_bntnft(+s: String) -> Bool:
  (str_starts_with(s, "p bntnft ") || str_eq_fast(s, "p bntnft"))

def basket_is_iptft(+s: String) -> Bool:
  (str_starts_with(s, "p iptft ") || str_eq_fast(s, "p iptft"))

def basket_is_iptnft(+s: String) -> Bool:
  (str_starts_with(s, "p iptnft ") || str_eq_fast(s, "p iptnft"))

def basket_profile.pick(is_1sat: Bool, is_bntft: Bool, is_bntnft: Bool, is_iptft: Bool, is_iptnft: Bool) -> Assets.AssetProfile:
  match is_1sat is_bntft is_bntnft is_iptft is_iptnft:
    case True{} _ _ _ _:
      Assets.parse_profile(Assets.profile_one_sat())
    case _ True{} _ _ _:
      Assets.parse_profile(Assets.profile_bntft())
    case _ _ True{} _ _:
      Assets.parse_profile(Assets.profile_bntnft())
    case _ _ _ True{} _:
      Assets.parse_profile(Assets.profile_iptft())
    case _ _ _ _ True{}:
      Assets.parse_profile(Assets.profile_iptnft())
    case _ _ _ _ _:
      Assets.ProfileUnknown{}

def basket_profile(+s: String) -> Assets.AssetProfile:
  basket_profile.pick(basket_is_1sat(s), basket_is_bntft(s), basket_is_bntnft(s), basket_is_iptft(s), basket_is_iptnft(s))

def basket_profile_bytes.dec(r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Assets.AssetProfile:
  match r:
    case Fail{_}:
      Assets.ProfileUnknown{}
    case Done{cps}:
      basket_profile(codepoints_to_string(cps))

def basket_profile_bytes(+bs: +List<U32>) -> Assets.AssetProfile:
  basket_profile_bytes.dec(Common.utf8_decode(bs))

def tracked_one_gate.pick(eq: Bool, basket: Maybe<&2, +List<U32>>) -> Maybe<&2, ProfileGate>:
  match eq basket:
    case True{} Some{+bs}:
      Some{profile_gate_of(basket_profile_bytes(bs))}
    case _ _:
      None{}

def tracked_one_gate(+o: Actions100.TrackedOutput, +op: Prevout.Outpoint) -> Maybe<&2, ProfileGate>:
  match o:
    case Actions100.TrackedOutput{oop, _, _, basket, _, _, _}:
      tracked_one_gate.pick(Actions100.outpoint_eq(oop, op), basket)

def tracked_profile_gate.join(r: Maybe<&2, ProfileGate>, next: Maybe<&2, ProfileGate>) -> Maybe<&2, ProfileGate>:
  match r:
    case None{}:
      next
    case Some{g}:
      Some{g}

def tracked_profile_gate.go(+outputs: +List<Actions100.TrackedOutput>, +op: Prevout.Outpoint) -> Maybe<&2, ProfileGate>:
  match outputs:
    case Nil{}:
      None{}
    case +o <> rest:
      tracked_profile_gate.join(tracked_one_gate(o, op), tracked_profile_gate.go(rest, op))

def tracked_profile_gate(+outputs: +List<Actions100.TrackedOutput>, +op: Prevout.Outpoint) -> Maybe<&2, ProfileGate>:
  tracked_profile_gate.go(outputs, op)

def inputs_profile_gate.eq_pick(eq: Bool, +acc: ProfileGate, +g: ProfileGate) -> ProfileGate:
  match eq:
    case True{}:
      acc
    case False{}:
      ProfileCrossing{}

def inputs_profile_gate.combine2.pick(ca: Bool, cg: Bool, oa: Bool, og: Bool, +acc: ProfileGate, +g: ProfileGate) -> ProfileGate:
  match ca cg oa og:
    case True{} _ _ _:
      ProfileCrossing{}
    case _ True{} _ _:
      ProfileCrossing{}
    case _ _ True{} True{}:
      ProfileOrdinary{}
    case _ _ True{} False{}:
      g
    case _ _ False{} True{}:
      acc
    case _ _ False{} False{}:
      inputs_profile_gate.eq_pick(profile_gate_eq(acc, g), acc, g)

def inputs_profile_gate.combine2(+acc: ProfileGate, +g: ProfileGate) -> ProfileGate:
  inputs_profile_gate.combine2.pick(profile_is_crossing(acc), profile_is_crossing(g), profile_is_ordinary(acc), profile_is_ordinary(g), acc, g)

def inputs_profile_gate.combine(+acc: ProfileGate, one: Maybe<&2, ProfileGate>) -> ProfileGate:
  match one:
    case None{}:
      acc
    case Some{g}:
      inputs_profile_gate.combine2(acc, g)

def inputs_profile_gate.go(+outputs: +List<Actions100.TrackedOutput>, +ops: +List<Prevout.Outpoint>, +acc: ProfileGate) -> ProfileGate:
  match ops:
    case Nil{}:
      acc
    case +op <> rest:
      inputs_profile_gate.go(outputs, rest, inputs_profile_gate.combine(acc, tracked_profile_gate(outputs, op)))

def inputs_profile_gate(+outputs: +List<Actions100.TrackedOutput>, +ops: +List<Prevout.Outpoint>) -> ProfileGate:
  inputs_profile_gate.go(outputs, ops, ProfileOrdinary{})

def inputs_profile_gate_of_state(+st: Actions100.WalletState, +ops: +List<Prevout.Outpoint>) -> ProfileGate:
  match st:
    case Actions100.WalletState{_, _, outputs, _}:
      inputs_profile_gate(outputs, ops)

def signable_result(st: Actions100.WalletState, st2: Actions100.WalletState, events: +List<Actions100.AdapterEvent>, reference: String, valid: Bool, packet: Maybe<&2, +List<U32>>) -> EngineOutcome:
  match valid packet:
    case True{} Some{bytes}:
      engine_ok(st2, RespCreateAction{CreateActionResult{None{}, None{}, None{}, None{}, Some{SignableTransaction{bytes, reference}}}}, events)
    case _ _: engine_err(st, "ERR_INVALID_DRAFT", "cannot construct a signable transaction")

def exec_create_action.res(st: Actions100.WalletState, +tx: TxBytes.TransactionBytes, view: Spv.ChainView, +policy: SpvPackage.PackagePolicy, parents: Maybe<&2, +List<U32>>, +opts: Maybe<&2, CreateActionOptions>, defer: Bool, r: Result<&2, &2, Actions100.ActionError, Actions100.CreateOutcome>) -> EngineOutcome:
  match defer r:
    case _ Fail{_}: engine_err(st, "ERR_CREATE_ACTION", "actions100 create_action rejected the draft")
    case True{} Done{Actions100.CreateOutcome{st2, Actions100.CreateResult{ref, evs}}}:
      +encoded = Common.b64_encode(ref)
      signable_result(st, st2, evs, encoded, base64_in(encoded, 4n, 1024n), ActionPackage100.action_package(TxBytes.txid(tx), tx, view, parents))
    case False{} Done{Actions100.CreateOutcome{+st2, Actions100.CreateResult{ref, _}}}:
      signed_result(st, view, policy, parents, True{}, create_only(opts), Actions100.sign_action(st2, ref, [], policy, create_opts_nosend(opts), create_opts_sendwith(opts)))

def exec_create_action.profiled(+st: Actions100.WalletState, +gate: ProfileGate, +ref: +List<U32>, +draft_tx: TxBytes.TransactionBytes, +sources: +List<TxValidate.SourceOutput>, +reserved: +List<Prevout.Outpoint>, +new_outs: +List<Actions100.DraftOutputSpec>, +view: Spv.ChainView, +policy: SpvPackage.PackagePolicy, +input_beef: Maybe<&2, +List<U32>>, +opts: Maybe<&2, CreateActionOptions>, defer: Bool) -> EngineOutcome:
  match gate:
    case ProfileUnsupported{_}:
      engine_err(st, "ERR_ASSET_PROFILE", "asset profile move is not a createAction in this engine")
    case ProfileCrossing{}:
      engine_err(st, "ERR_ASSET_PROFILE", "inputs span multiple asset profiles")
    case _:
      exec_create_action.res(st, draft_tx, view, policy, input_beef, opts, defer, Actions100.create_action(st, ref, draft_tx, sources, reserved, new_outs, input_beef, view, policy, create_opts_nosend(opts), create_opts_sendwith(opts)))

def exec_create_action.matched(+ctx: WalletEngineContext, +args: CreateActionArgs) -> EngineOutcome:
  match ctx:
    case WalletEngineContext{_, _, +st, +view, +policy, +draft_opt, _, _, _}:
      match draft_opt:
        case None{}:
          engine_err(st, "ERR_MISSING_DRAFT", "createAction execution requires an ActionDraftContext")
        case Some{ListingEvidence{_}}: engine_err(st, "ERR_MISSING_DRAFT", "createAction requires a prepared draft")
        case Some{SigningEvidence{_}}: engine_err(st, "ERR_MISSING_DRAFT", "createAction requires a prepared draft")
        case Some{ActionDraftContext{ref, +draft_tx, sources, reserved, new_outs}}:
          match args:
            case CreateActionArgs{_, +input_beef, ins, _, _, _, _, +opts}:
              exec_create_action.profiled(st, inputs_profile_gate_of_state(st, reserved), ref, draft_tx, sources, reserved, new_outs, view, policy, input_beef, opts, defer_inputs(ins) || defer_create(draft_tx, opts))

def exec_create_action.gate(ok: Bool, +ctx: WalletEngineContext, args: CreateActionArgs) -> EngineOutcome:
  match ok ctx:
    case False{} WalletEngineContext{_, _, st, _, _, _, _, _, _}:
      engine_err(st, "ERR_DRAFT_MISMATCH", "prepared transaction differs from requested action")
    case True{} _:
      exec_create_action.matched(ctx, args)

def exec_create_action(+ctx: WalletEngineContext, +args: CreateActionArgs) -> EngineOutcome:
  match ctx:
    case WalletEngineContext{_, _, _, _, _, Some{ActionDraftContext{_, tx, _, _, new_outs}}, _, _, _}:
      exec_create_action.gate(draft_matches(args, tx, new_outs), ctx, args)
    case _: exec_create_action.matched(ctx, args)

def sign_profile_gate.draft(draft: Maybe<&2, Actions100.Draft>, +outputs: +List<Actions100.TrackedOutput>) -> ProfileGate:
  match draft:
    case Some{Actions100.Draft{_, _, _, reserved, _, _}}:
      inputs_profile_gate(outputs, reserved)
    case _:
      ProfileOrdinary{}

def sign_profile_gate(+st: Actions100.WalletState, +ref: +List<U32>) -> ProfileGate:
  match st:
    case Actions100.WalletState{drafts, _, outputs, _}:
      sign_profile_gate.draft(Actions100.find_draft(drafts, ref), outputs)

def exec_sign_action.profiled(+gate: ProfileGate, +args: SignActionArgs, +st: Actions100.WalletState, +policy: SpvPackage.PackagePolicy, view: Spv.ChainView, parents: Maybe<&2, +List<U32>>, +ref_bs: +List<U32>) -> EngineOutcome:
  match gate:
    case ProfileUnsupported{_}:
      engine_err(st, "ERR_ASSET_PROFILE", "asset profile move is not a createAction in this engine")
    case ProfileCrossing{}:
      engine_err(st, "ERR_ASSET_PROFILE", "inputs span multiple asset profiles")
    case _:
      match args:
        case SignActionArgs{+spends, _, +opts}:
          signed_result(st, view, policy, parents, False{}, sign_only(opts),
            Actions100.sign_action(st, ref_bs, map_spends(spends), policy, sign_opts_nosend(opts), sign_opts_sendwith(opts)))

def exec_sign_action.ref(r: Result<&2, &2, Common.Diagnostic, +List<U32>>, +args: SignActionArgs, +st: Actions100.WalletState, +policy: SpvPackage.PackagePolicy, view: Spv.ChainView, parents: Maybe<&2, +List<U32>>) -> EngineOutcome:
  match r:
    case Fail{_}:
      engine_err(st, "ERR_INVALID_REF", "signAction reference failed base64 decoding")
    case Done{+ref_bs}:
      exec_sign_action.profiled(sign_profile_gate(st, ref_bs), args, st, policy, view, parents, ref_bs)

def exec_sign_action(+args: SignActionArgs, +st: Actions100.WalletState, +policy: SpvPackage.PackagePolicy, view: Spv.ChainView, parents: Maybe<&2, +List<U32>>) -> EngineOutcome:
  match args:
    case SignActionArgs{_, +ref_b64, _}:
      exec_sign_action.ref(Common.b64_decode(ref_b64), args, st, policy, view, parents)

def exec_abort_action.res(r: Result<&2, &2, Actions100.ActionError, Actions100.WalletState>, +st: Actions100.WalletState) -> EngineOutcome:
  match r:
    case Fail{_}:
      engine_err(st, "ERR_ABORT_ACTION", "actions100 abort_action rejected the reference")
    case Done{st2}:
      engine_ok(st2, RespAbortAction{AbortActionResult{True{}}}, Nil{})

def exec_abort_action.ref(r: Result<&2, &2, Common.Diagnostic, +List<U32>>, +st: Actions100.WalletState) -> EngineOutcome:
  match r:
    case Fail{_}:
      engine_err(st, "ERR_INVALID_REF", "abortAction reference failed base64 decoding")
    case Done{ref_bs}:
      exec_abort_action.res(Actions100.abort_action(st, ref_bs), st)

def exec_abort_action(+args: AbortActionArgs, +st: Actions100.WalletState) -> EngineOutcome:
  match args:
    case AbortActionArgs{+ref_b64}:
      exec_abort_action.ref(Common.b64_decode(ref_b64), st)

def exec_internalize_action.res(r: Result<&2, &2, Actions100.ActionError, Actions100.InternalizeOutcome>, +st: Actions100.WalletState) -> EngineOutcome:
  match r:
    case Fail{_}:
      engine_err(st, "ERR_INTERNALIZE", "actions100 internalize_action rejected SPV or remittance")
    case Done{Actions100.InternalizeOutcome{st2, _, evs}}:
      engine_ok(st2, RespInternalizeAction{InternalizeActionResult{True{}}}, evs)

def exec_internalize_action(+args: InternalizeActionArgs, +st: Actions100.WalletState, +view: Spv.ChainView, +policy: SpvPackage.PackagePolicy, +priv: +List<U32>) -> EngineOutcome:
  match args:
    case InternalizeActionArgs{+tx, +outs, _, _, _}:
      exec_internalize_action.res(
        Actions100.internalize_action(st, tx, view, policy, priv, map_internalize_outputs(outs)),
        st)

# --- Query Routing (delegating to WQ / queries100.bend + WP / permissions.bend) ---

def map_tag_mode(+opt: Maybe<&2, TagQuery>) -> WQ.TagMode:
  match opt:
    case Some{TagAll{}}:
      WQ.TagAll{}
    case _:
      WQ.TagAny{}

def map_label_mode(+opt: Maybe<&2, LabelQuery>) -> WQ.TagMode:
  match opt:
    case Some{LabelAll{}}:
      WQ.TagAll{}
    case _:
      WQ.TagAny{}

def opt_u32_or(+opt: Maybe<&2, U32>, +fallback: U32) -> U32:
  match opt:
    case None{}:
      fallback
    case Some{v}:
      v

def list_offset_u32(+opt: Maybe<&2, ListOffset>) -> U32:
  match opt:
    case Some{OffsetFromOldest{n}}:
      n
    case Some{OffsetFromNewest{n}}:
      n
    case None{}:
      0

def newest_first(offset: Maybe<&2, ListOffset>) -> Bool:
  match offset:
    case Some{OffsetFromNewest{_}}: True{}
    case _: False{}

# History comes from the host. Only project requested fields, and reject
# malformed projected rows before returning a successful response.
type HistoryFields is Data:
  HistoryFields{labels: Bool, inputs: Bool, source: Bool, unlock: Bool, outputs: Bool, lock: Bool, time_filtered: Bool}

def history_script(show: Bool, script: Maybe<&2, String>) -> Maybe<&2, String>:
  match show:
    case True{}: script
    case False{}: None{}

def history_inputs(rows: +List<WQ.HistoryInput>, +source: Bool, +unlock: Bool) -> +List<WalletActionInput>:
  match rows:
    case Nil{}: Nil{}
    case WQ.HistoryInput{pt, sats, lock, sig, desc, seq} <> t:
      Con{WalletActionInput{pt, sats, history_script(source, lock), history_script(unlock, sig), desc, seq}, history_inputs(t, source, unlock)}

def selected_inputs(show: Bool, rows: +List<WQ.HistoryInput>, source: Bool, unlock: Bool) -> Maybe<&2, +List<WalletActionInput>>:
  match show:
    case False{}: None{}
    case True{}: Some{history_inputs(rows, source, unlock)}

def history_outputs(rows: +List<WQ.HistoryOutput>, +lock: Bool) -> +List<WalletActionOutput>:
  match rows:
    case Nil{}: Nil{}
    case WQ.HistoryOutput{sats, script, spend, custom, tags, idx, desc, basket} <> t:
      Con{WalletActionOutput{sats, history_script(lock, script), spend, custom, tags, idx, desc, basket}, history_outputs(t, lock)}

def selected_outputs(show: Bool, rows: +List<WQ.HistoryOutput>, lock: Bool) -> Maybe<&2, +List<WalletActionOutput>>:
  match show:
    case False{}: None{}
    case True{}: Some{history_outputs(rows, lock)}

def history_labels(xs: +List<+List<U32>>) -> +List<String>:
  match xs:
    case Nil{}: Nil{}
    case h <> t:
      Con{codepoints_to_string(decode_hex_or_empty(Common.utf8_decode(h))), history_labels(t)}

def selected_labels(show: Bool, xs: +List<+List<U32>>) -> Maybe<&2, +List<String>>:
  match show:
    case False{}: None{}
    case True{}: Some{history_labels(xs)}

def strip_ref_labels.step(is_ref: Bool, h: String, rest: +List<String>) -> +List<String>:
  match is_ref:
    case True{}: rest
    case False{}: Con{h, rest}

def strip_ref_labels(+xs: +List<String>) -> +List<String>:
  match xs:
    case Nil{}: Nil{}
    case +h <> t:
      strip_ref_labels.step(str_starts_with(h, "reference "), h, strip_ref_labels(t))

def label_list_contains(+xs: +List<String>, +target: String) -> Bool:
  match xs:
    case Nil{}: False{}
    case +h <> t:
      (String.eq(h, target) || label_list_contains(t, target))

def append_unique_label.pick(present: Bool, +xs: +List<String>, +label: String) -> +List<String>:
  match present:
    case True{}: xs
    case False{}: List.append(&2, String, xs, [label])

def append_unique_label(+xs: +List<String>, +label: String) -> +List<String>:
  append_unique_label.pick(label_list_contains(xs, label), xs, label)

def with_brc153_label(+xs: +List<String>, ref_bytes: Maybe<&2, +List<U32>>) -> +List<String>:
  match ref_bytes:
    case None{}: xs
    case Some{Nil{}}: xs
    case Some{bs}:
      List.append(&2, String, strip_ref_labels(xs), ["reference " ++ bytes_to_hex(bs)])

def with_brc114_label(time_filtered: Bool, +xs: +List<String>, created_ms: Maybe<&2, U64.U64>) -> +List<String>:
  match time_filtered created_ms:
    case True{} Some{ms}:
      append_unique_label(xs, "action time " ++ WQ.u64_to_dec(ms))
    case _ _:
      xs

def selected_action_labels(show: Bool, time_filtered: Bool, xs: +List<+List<U32>>, created_ms: Maybe<&2, U64.U64>, ref_bytes: Maybe<&2, +List<U32>>) -> Maybe<&2, +List<String>>:
  match show:
    case False{}: None{}
    case True{}: Some{with_brc114_label(time_filtered, with_brc153_label(history_labels(xs), ref_bytes), created_ms)}

# BRC-153 complete-history gate: a supplied stable reference is non-empty
# host-supplied bytes (ActionHistoryMeta.reference_bytes). Legacy
# ActionHistory rows and Meta rows with None/empty reference_bytes carry no
# supplied reference; never invent one from txid, labels or entropy.
def ref_bytes_supplied(ref_bs: Maybe<&2, +List<U32>>) -> Bool:
  match ref_bs:
    case None{}:
      False{}
    case Some{Nil{}}:
      False{}
    case Some{bs}:
      True{}

def action_row_reference_supplied(r: WQ.ActionRow) -> Bool:
  ref_bytes_supplied(WQ.action_reference_bytes(r))

def action_rows_references_supplied(+rows: +List<WQ.ActionRow>) -> Bool:
  match rows:
    case Nil{}:
      True{}
    case h <> t:
      (action_row_reference_supplied(h) && action_rows_references_supplied(t))

def map_action_row(r: WQ.ActionRow, fields: HistoryFields) -> WalletAction:
  match r fields:
    case WQ.ActionRow{id_bs, labels, sats, t, status, WQ.ActionHistory{outgoing, desc, version, lt, ins, outs}} HistoryFields{l, i, src, sig, o, lock, tf}:
      WalletAction{bytes_to_hex(List.reverse(&2, U32, id_bs)), sats, status, outgoing, desc, selected_action_labels(l, tf, labels, Some{t}, None{}), version, lt, selected_inputs(i, ins, src, sig), selected_outputs(o, outs, lock)}
    case WQ.ActionRow{id_bs, labels, sats, _, status, WQ.ActionHistoryMeta{outgoing, desc, version, lt, ins, outs, ms, ref_bs}} HistoryFields{l, i, src, sig, o, lock, tf}:
      WalletAction{bytes_to_hex(List.reverse(&2, U32, id_bs)), sats, status, outgoing, desc, selected_action_labels(l, tf, labels, ms, ref_bs), version, lt, selected_inputs(i, ins, src, sig), selected_outputs(o, outs, lock)}

def map_action_rows(rows: +List<WQ.ActionRow>, +fields: HistoryFields) -> +List<WalletAction>:
  match rows:
    case Nil{}: Nil{}
    case h <> t: Con{map_action_row(h, fields), map_action_rows(t, fields)}

def opt_tags_filter(+opt: Maybe<&2, +List<String>>) -> Maybe<&2, +List<+List<U32>>>:
  match opt:
    case Some{Nil{}}: None{}
    case None{}:
      None{}
    case Some{xs}:
      Some{str_list_to_utf8(xs)}

# BRC-100. Join only the selected page to host metadata by wire-order
# outpoint or transaction ID. The typed response uses display-order IDs.
type OutputFields is Data:
  OutputFields{script: Bool, custom: Bool, tags: Bool, labels: Bool}

def want_script(mode: Maybe<&2, IncludeMode>) -> Bool:
  match mode:
    case Some{LockingScripts{}}: True{}
    case _: False{}

def want_transactions(mode: Maybe<&2, IncludeMode>) -> Bool:
  match mode:
    case Some{EntireTransactions{}}: True{}
    case _: False{}

def tracked_pick(hit: Bool, h: Actions100.TrackedOutput, rest: Maybe<&2, Actions100.TrackedOutput>) -> Maybe<&2, Actions100.TrackedOutput>:
  match hit:
    case True{}: Some{h}
    case False{}: rest

def tracked_for(+id: +List<U32>, +idx: U32, +sats: U64.U64, rows: +List<Actions100.TrackedOutput>) -> Maybe<&2, Actions100.TrackedOutput>:
  match rows:
    case Nil{}: None{}
    case +h <> t:
      match h:
        case Actions100.TrackedOutput{op, amount, _, _, _, _, _}:
          tracked_pick(Actions100.outpoint_eq(op, Prevout.Outpoint{id, idx}) && Actions100.bytes_eq(U64.to_le_bytes(amount), U64.to_le_bytes(sats)), h, tracked_for(id, idx, sats, t))

def transaction_pick(hit: Bool, labels: +List<+List<U32>>, rest: Maybe<&2, +List<String>>) -> Maybe<&2, +List<String>>:
  match hit:
    case True{}: Some{history_labels(labels)}
    case False{}: rest

def transaction_labels(+id: +List<U32>, rows: +List<WQ.ActionRow>) -> Maybe<&2, +List<String>>:
  match rows:
    case Nil{}: None{}
    case WQ.ActionRow{key, labels, _, _, _, _} <> t:
      transaction_pick(Actions100.bytes_eq(id, key), labels, transaction_labels(id, t))

def listing_labels(show: Bool, id: +List<U32>, rows: +List<WQ.ActionRow>) -> Maybe<&2, +List<String>>:
  match show:
    case True{}: transaction_labels(id, rows)
    case False{}: None{}

def include_custom(show: Bool, bs: Maybe<&2, +List<U32>>) -> Maybe<&2, String>:
  match show bs:
    case True{} Some{data}: Some{codepoints_to_string(decode_hex_or_empty(Common.utf8_decode(data)))}
    case _ _: None{}

def map_output_details(script: Bool, custom: Bool, detail: Maybe<&2, Actions100.TrackedOutput>, sats: U64.U64, spend: Bool, tags: Maybe<&2, +List<String>>, pt: String, labels: Maybe<&2, +List<String>>) -> Maybe<&2, WalletOutput>:
  match detail:
    case None{}: None{}
    case Some{Actions100.TrackedOutput{_, _, lock, _, _, ci, _}}:
      Some{WalletOutput{sats, history_script(script, Some{bytes_to_hex(lock)}), spend, include_custom(custom, ci), tags, pt, labels}}

def output_details(+script: Bool, +custom: Bool, +id: +List<U32>, +idx: U32, +sats: U64.U64, spend: Bool, tags: Maybe<&2, +List<String>>, labels: Maybe<&2, +List<String>>, tracked: +List<Actions100.TrackedOutput>) -> Maybe<&2, WalletOutput>:
  match script custom:
    case False{} False{}: Some{WalletOutput{sats, None{}, spend, None{}, tags, fmt_outpoint(List.reverse(&2, U32, id), idx), labels}}
    case _ _: map_output_details(script, custom, tracked_for(id, idx, sats, tracked), sats, spend, tags, fmt_outpoint(List.reverse(&2, U32, id), idx), labels)

def map_output_row(fields: OutputFields, r: WQ.OutputRow, tracked: +List<Actions100.TrackedOutput>, actions: +List<WQ.ActionRow>) -> Maybe<&2, WalletOutput>:
  match fields r:
    case OutputFields{script, custom, tags, labels} WQ.OutputRow{+id, idx, _, ts, sats, spend, _}:
      output_details(script, custom, id, idx, sats, spend, selected_labels(tags, ts), listing_labels(labels, id, actions), tracked)

def prepend_output(h: Maybe<&2, WalletOutput>, t: Maybe<&2, +List<WalletOutput>>) -> Maybe<&2, +List<WalletOutput>>:
  match h t:
    case Some{row} Some{tail}: Some{Con{row, tail}}
    case _ _: None{}

def map_output_rows(+fields: OutputFields, rows: +List<WQ.OutputRow>, +tracked: +List<Actions100.TrackedOutput>, +actions: +List<WQ.ActionRow>) -> Maybe<&2, +List<WalletOutput>>:
  match rows:
    case Nil{}: Some{Nil{}}
    case h <> t: prepend_output(map_output_row(fields, h, tracked, actions), map_output_rows(fields, t, tracked, actions))

def listing_verified(valid: Bool, result: ListOutputsResult, st: Actions100.WalletState) -> EngineOutcome:
  match valid:
    case False{}: engine_err(st, "ERR_INVALID_OUTPUTS", "invalid output metadata")
    case True{}: engine_ok(st, RespListOutputs{result}, Nil{})

def listing_finish(+result: ListOutputsResult, st: Actions100.WalletState) -> EngineOutcome:
  listing_verified(list_outputs_result_ok(result), result, st)

def listing_result(rows: Maybe<&2, +List<WalletOutput>>, total: Nat, packet: Maybe<&2, +List<U32>>, st: Actions100.WalletState) -> EngineOutcome:
  match rows:
    case None{}: engine_err(st, "ERR_MISSING_OUTPUT", "missing matching output metadata")
    case Some{xs}: listing_finish(ListOutputsResult{U64.U64{U32.from_nat(total), 0}, packet, xs}, st)

def listing_aggregate(rows: +List<WQ.OutputRow>, view: Spv.ChainView, evidence: Maybe<&2, ActionDraftContext>) -> Maybe<&2, +List<U32>>:
  match evidence:
    case Some{ListingEvidence{bytes}}: Listing100.page_beef(rows, view, bytes)
    case _: None{}

def listing_required(rows: Maybe<&2, +List<WalletOutput>>, total: Nat, packet: Maybe<&2, +List<U32>>, st: Actions100.WalletState) -> EngineOutcome:
  match packet:
    case None{}: engine_err(st, "ERR_OUTPUT_BEEF", "missing or inconsistent output transactions")
    case Some{bytes}: listing_result(rows, total, Some{bytes}, st)

def listing_page(entire: Bool, +rows: +List<WQ.OutputRow>, total: Nat, mapped: Maybe<&2, +List<WalletOutput>>, view: Spv.ChainView, evidence: Maybe<&2, ActionDraftContext>, st: Actions100.WalletState) -> EngineOutcome:
  match entire rows:
    case True{} _ <> _: listing_required(mapped, total, listing_aggregate(rows, view, evidence), st)
    case _ _: listing_result(mapped, total, None{}, st)

def exec_list_outputs.res(view: Spv.ChainView, evidence: Maybe<&2, ActionDraftContext>, fields: OutputFields, entire: Bool, actions: +List<WQ.ActionRow>, out: WQ.QueryOutcome, +st: Actions100.WalletState) -> EngineOutcome:
  match out:
    case WQ.OutcomeOk{+rows, total, _}:
      match st:
        case Actions100.WalletState{_, _, tracked, _}:
          listing_page(entire, rows, total, map_output_rows(fields, rows, tracked, actions), view, evidence, st)
    case WQ.BalanceOk{sats}:
      engine_ok(st, RespListOutputs{ListOutputsResult{sats, None{}, Nil{}}}, Nil{})
    case WQ.QueryDenied{_}:
      engine_err(st, "ERR_PERMISSION_DENIED", "listOutputs denied by wallet permission decision")
    case WQ.QueryError{_}:
      engine_err(st, "ERR_QUERY_FAILED", "listOutputs rejected by queries100 policy")

def exec_list_outputs(+args: ListOutputsArgs, view: Spv.ChainView, evidence: Maybe<&2, ActionDraftContext>, actions: +List<WQ.ActionRow>, +rows: +List<WQ.OutputRow>, +perm: WP.WalletDecision, +st: Actions100.WalletState) -> EngineOutcome:
  match args:
    case ListOutputsArgs{basket, +tags, +tag_mode, +mode, entire, custom, show_tags, labels, +limit, +offset, _}:
      exec_list_outputs.res(view, evidence,
        OutputFields{want_script(mode), bool_is_true(custom), bool_is_true(show_tags), bool_is_true(labels)},
        want_transactions(mode) || bool_is_true(entire), actions,
        WQ.query_100_outputs(
          WQ.output_query(newest_first(offset),
            WQ.OutFilter{Some{str_to_utf8(basket)}, opt_tags_filter(tags), map_tag_mode(tag_mode), None{}, None{}},
            page_limit(limit),
            list_offset_u32(offset),
            perm
          ),
          rows),
        st)

def labels_to_opt_filter(+xs: +List<String>) -> Maybe<&2, +List<+List<U32>>>:
  match xs:
    case Nil{}:
      None{}
    case _ <> _:
      Some{str_list_to_utf8(xs)}

def history_result(st: Actions100.WalletState, r: ListActionsResult, valid: Bool) -> EngineOutcome:
  match valid:
    case False{}: engine_err(st, "ERR_INVALID_HISTORY", "invalid stored action details")
    case True{}: engine_ok(st, RespListActions{r}, Nil{})

def checked_history(st: Actions100.WalletState, +r: ListActionsResult) -> EngineOutcome:
  history_result(st, r, list_actions_result_ok(r))

def exec_list_actions.complete(show_labels: Bool, supplied: Bool, +fields: HistoryFields, +rows: +List<WQ.ActionRow>, total: Nat, +st: Actions100.WalletState) -> EngineOutcome:
  match show_labels supplied:
    case True{} False{}:
      engine_err(st, "ERR_MISSING_REFERENCE", "listActions with includeLabels requires a supplied stable action reference for every returned action")
    case _ _:
      checked_history(st, ListActionsResult{U32.from_nat(total), map_action_rows(rows, fields)})

def exec_list_actions.res(fields: HistoryFields, show_labels: Bool, out: WQ.ActionOutcome, +st: Actions100.WalletState) -> EngineOutcome:
  match out:
    case WQ.OutcomeOkA{+rows, total, _}:
      exec_list_actions.complete(show_labels, action_rows_references_supplied(rows), fields, rows, total, st)
    case WQ.QueryDeniedA{_}:
      engine_err(st, "ERR_PERMISSION_DENIED", "listActions denied by wallet permission decision")
    case WQ.QueryErrorA{_}:
      engine_err(st, "ERR_QUERY_FAILED", "listActions rejected by queries100 policy")

def exec_list_actions(+args: ListActionsArgs, +rows: +List<WQ.ActionRow>, +perm: WP.WalletDecision, +st: Actions100.WalletState) -> EngineOutcome:
  match args:
    case ListActionsArgs{+labels, +lmode, l, i, src, sig, o, lock, +limit, +offset, _}:
      +label_bytes = str_list_to_utf8(labels)
      +show_labels = bool_is_true(l)
      exec_list_actions.res(
        HistoryFields{show_labels, bool_is_true(i), bool_is_true(src), bool_is_true(sig), bool_is_true(o), bool_is_true(lock), WQ.query_uses_time_filter(label_bytes)},
        show_labels,
        WQ.query_100_actions(
          WQ.QueryA100{
            WQ.ActFilter{labels_to_opt_filter(labels), map_label_mode(lmode), None{}, None{}, None{}},
            page_limit(limit),
            opt_u32_or(offset, 0),
            perm
          },
          rows),
        st)

# --- BRC-46 relinquishOutput execution ---

def str_take(+n: Nat, +s: String) -> String:
  match n:
    case 0n: SNil{}
    case 1n+p:
      match s:
        case SNil{}: SNil{}
        case SCon{h, t}: SCon{h, str_take(p, t)}

def parse_u32_dec.digit(ok: Bool, +acc: U32, d: U32) -> Maybe<&2, U32>:
  match ok:
    case False{}: None{}
    case True{}: Some{U32.add(U32.mul(acc, 10), d)}

def parse_u32_dec.step(state: Maybe<&2, U32>, +c: U32) -> Maybe<&2, U32>:
  match state:
    case None{}: None{}
    case Some{+acc}:
      +d = digit_value(c)
      +ok = (is_digit(c) && notb(U32.is_ge(acc, 429496730)) && notb(U32.is_eq(acc, 429496729) && U32.is_lt(5, d)))
      parse_u32_dec.digit(ok, acc, d)

def parse_u32_dec.go(+s: String, state: Maybe<&2, U32>) -> Maybe<&2, U32>:
  match s:
    case SNil{}: state
    case SCon{Chr{c}, t}:
      parse_u32_dec.go(t, parse_u32_dec.step(state, c))

def parse_display_outpoint.finish(r_txid: Result<&2, &2, Common.Diagnostic, +List<U32>>, r_idx: Maybe<&2, U32>) -> Maybe<&2, Prevout.Outpoint>:
  match r_txid r_idx:
    case Done{display_bs} Some{idx}:
      Some{Prevout.Outpoint{List.reverse(&2, U32, display_bs), idx}}
    case _ _:
      None{}

def parse_display_outpoint.tail(+txid_str: String, rest: String) -> Maybe<&2, Prevout.Outpoint>:
  match rest:
    case SCon{Chr{46}, vout_str}:
      parse_display_outpoint.finish(Common.hex_decode(txid_str), parse_u32_dec.go(vout_str, Some{0}))
    case _:
      None{}

def parse_display_outpoint(+s: String) -> Maybe<&2, Prevout.Outpoint>:
  parse_display_outpoint.tail(str_take(64n, s), str_drop(64n, s))

def exec_relinquish_output.res(r: Result<&2, &2, Actions100.ActionError, Actions100.WalletState>, +st: Actions100.WalletState) -> EngineOutcome:
  match r:
    case Done{st2}:
      engine_ok(st2, RespRelinquishOutput{RelinquishOutputResult{True{}}}, Nil{})
    case Fail{_}:
      engine_err(st, "ERR_OUTPUT_NOT_FOUND", "tracked output not found in target basket")

def exec_relinquish_output.go(op: Maybe<&2, Prevout.Outpoint>, +basket: String, +st: Actions100.WalletState) -> EngineOutcome:
  match op:
    case None{}:
      engine_err(st, "ERR_INVALID_ARGS", "malformed outpoint in relinquishOutput")
    case Some{outpoint}:
      exec_relinquish_output.res(Actions100.relinquish_output(st, str_to_utf8(basket), outpoint), st)

def exec_relinquish_output(+args: RelinquishOutputArgs, +st: Actions100.WalletState) -> EngineOutcome:
  match args:
    case RelinquishOutputArgs{basket, output}:
      exec_relinquish_output.go(parse_display_outpoint(output), basket, st)

# --- Top-level Pure Engine Dispatcher ---

# --- Host adapter & privileged-key routing (bsv-av1e.25) ---

type HostAdapter is Data:
  HostAdapter{
    privileged_priv: Maybe<&2, +List<U32>>,
    host_reply: Maybe<&2, Response>
  }

def no_host_adapter() -> HostAdapter:
  HostAdapter{None{}, None{}}

def request_privileged(req: Request) -> Bool:
  match req:
    case ReqGetPublicKey{GetPublicKeyArgs{_, _, _, p, _, _, _, _}}: bool_is_true(p)
    case ReqEncrypt{WalletEncryptArgs{_, _, _, p, _, _, _}}: bool_is_true(p)
    case ReqDecrypt{WalletDecryptArgs{_, _, _, p, _, _, _}}: bool_is_true(p)
    case ReqCreateHmac{CreateHmacArgs{_, _, _, p, _, _, _}}: bool_is_true(p)
    case ReqVerifyHmac{VerifyHmacArgs{_, _, _, p, _, _, _, _}}: bool_is_true(p)
    case ReqCreateSignature{CreateSignatureArgs{_, _, _, p, _, _, _, _}}: bool_is_true(p)
    case ReqVerifySignature{VerifySignatureArgs{_, _, _, p, _, _, _, _, _, _}}: bool_is_true(p)
    case _: False{}

def request_is_brc29_payment_wp.res(r: Result<&2, &2, Common.Diagnostic, Brc43.ProtocolName>) -> Bool:
  match r:
    case Done{pn}: Brc43.is_brc29_payment_protocol_name(pn)
    case Fail{_}: False{}

def request_is_brc29_payment_wp(wp: WalletProtocol) -> Bool:
  match wp:
    case WalletProtocol{_, name}:
      request_is_brc29_payment_wp.res(Brc43.protocol_utf8(name))

def request_brc44_private_forbidden(req: Request) -> Bool:
  match req:
    case ReqEncrypt{WalletEncryptArgs{wp, _, _, _, _, _, _}}: request_is_brc29_payment_wp(wp)
    case ReqDecrypt{WalletDecryptArgs{wp, _, _, _, _, _, _}}: request_is_brc29_payment_wp(wp)
    case ReqCreateHmac{CreateHmacArgs{wp, _, _, _, _, _, _}}: request_is_brc29_payment_wp(wp)
    case ReqVerifyHmac{VerifyHmacArgs{wp, _, _, _, _, _, _, _}}: request_is_brc29_payment_wp(wp)
    case ReqCreateSignature{CreateSignatureArgs{wp, _, _, _, _, _, _, _}}: request_is_brc29_payment_wp(wp)
    case _: False{}

def response_matches_request(req: Request, resp: Response) -> Bool:
  match req resp:
    case ReqRevealSpecificKeyLinkage{_} RespRevealSpecificKeyLinkage{_}: True{}
    case ReqAcquireCertificate{_} RespAcquireCertificate{_}: True{}
    case ReqListCertificates{_} RespListCertificates{_}: True{}
    case ReqProveCertificate{_} RespProveCertificate{_}: True{}
    case ReqRelinquishCertificate{_} RespRelinquishCertificate{_}: True{}
    case ReqDiscoverByIdentityKey{_} RespDiscoverByIdentityKey{_}: True{}
    case ReqDiscoverByAttributes{_} RespDiscoverByAttributes{_}: True{}
    case ReqIsAuthenticated{} RespIsAuthenticated{_}: True{}
    case ReqWaitForAuthentication{} RespWaitForAuthentication{_}: True{}
    case ReqGetHeight{} RespGetHeight{_}: True{}
    case ReqGetHeaderForHeight{_} RespGetHeaderForHeight{_}: True{}
    case ReqGetNetwork{} RespGetNetwork{_}: True{}
    case ReqGetVersion{} RespGetVersion{_}: True{}
    case _ _: False{}

def host_reply_checked(valid: Result<&2, &2, Common.Diagnostic, Bool>, matched: Bool, +resp: Response, +st: Actions100.WalletState) -> EngineOutcome:
  match valid matched:
    case Done{True{}} True{}:
      engine_ok(st, resp, Nil{})
    case _ _:
      engine_err(st, "ERR_HOST_RESPONSE", "wallet host returned invalid or mismatched response")

def host_reply_err_checked(ok: Bool, +resp: Response, +st: Actions100.WalletState) -> EngineOutcome:
  match ok:
    case True{}:
      engine_ok(st, resp, Nil{})
    case False{}:
      engine_err(st, "ERR_HOST_RESPONSE", "wallet host returned invalid error response object")

def dispatch_host_reply(req: Request, reply: Maybe<&2, Response>, +st: Actions100.WalletState) -> EngineOutcome:
  match reply:
    case None{}:
      engine_ok(st, RespUnsupported{"method requires a wallet host adapter outside pure interface100 engine"}, Nil{})
    case Some{+resp}:
      match resp:
        case RespUnsupported{_}:
          engine_ok(st, resp, Nil{})
        case RespError{err}:
          host_reply_err_checked(wallet_error_ok(err), resp, st)
        case _:
          host_reply_checked(validate_response(resp), response_matches_request(req, resp), resp, st)

def exec_reveal_specific_key_linkage.check(is_brc29: Bool, req: Request, reply: Maybe<&2, Response>, +st: Actions100.WalletState) -> EngineOutcome:
  match is_brc29:
    case True{}:
      engine_err(st, "ERR_NOT_PERMITTED", "BRC-44 forbids specific key linkage revelation in the payment namespace")
    case False{}:
      dispatch_host_reply(req, reply, st)

def exec_reveal_specific_key_linkage.name(r: Result<&2, &2, Common.Diagnostic, Brc43.ProtocolName>, req: Request, reply: Maybe<&2, Response>, +st: Actions100.WalletState) -> EngineOutcome:
  match r:
    case Fail{_}:
      engine_err(st, "ERR_INVALID_PROTOCOL", "invalid BRC-43 protocolID")
    case Done{pn}:
      exec_reveal_specific_key_linkage.check(Brc43.is_brc29_payment_protocol_name(pn), req, reply, st)

def exec_reveal_specific_key_linkage(+args: RevealSpecificKeyLinkageArgs, +st: Actions100.WalletState) -> EngineOutcome:
  match args:
    case RevealSpecificKeyLinkageArgs{_, _, WalletProtocol{_, name}, _, _, _}:
      exec_reveal_specific_key_linkage.name(Brc43.protocol_utf8(name), ReqRevealSpecificKeyLinkage{args}, None{}, st)

def exec_reveal_specific_key_linkage_with_host(+args: RevealSpecificKeyLinkageArgs, reply: Maybe<&2, Response>, +st: Actions100.WalletState) -> EngineOutcome:
  match args:
    case RevealSpecificKeyLinkageArgs{_, _, WalletProtocol{_, name}, _, _, _}:
      exec_reveal_specific_key_linkage.name(Brc43.protocol_utf8(name), ReqRevealSpecificKeyLinkage{args}, reply, st)

# BRC-69 / BRC-100 Call 9 privileged counterparty root linkage execution gate.
# Preserves BRC-44 fail-closed refusal on the default application engine
# (execute_engine_with_host.admit), while permitting separately authorized
# privileged-key-manager revelations (privileged=Some{True{}} + valid reason +
# valid BRC-72/94 host reply matching request counterparty/verifier & ISO time).
def exec_reveal_counterparty_key_linkage_privileged.check(valid: Result<&2, &2, Common.Diagnostic, Methods.Method>,
    args: RevealCounterpartyKeyLinkageArgs, reply: Maybe<&2, Response>, +st: Actions100.WalletState) -> EngineOutcome:
  match valid:
    case Fail{_}:
      engine_err(st, "ERR_INVALID_ARGS", "invalid revealCounterpartyKeyLinkage args")
    case Done{_}:
      dispatch_host_reply(ReqRevealCounterpartyKeyLinkage{args}, reply, st)

def exec_reveal_counterparty_key_linkage_privileged(+args: RevealCounterpartyKeyLinkageArgs, reply: Maybe<&2, Response>, +st: Actions100.WalletState) -> EngineOutcome:
  match args:
    case RevealCounterpartyKeyLinkageArgs{_, _, Some{True{}}, Some{_}}:
      exec_reveal_counterparty_key_linkage_privileged.check(validate_reveal_counterparty_key_linkage_args(args), args, reply, st)
    case _:
      engine_err(st, "ERR_NOT_PERMITTED", "BRC-44 forbids unprivileged counterparty root key linkage revelation because it exposes the payment namespace")

def exec_crypto_with_key(+req: Request, +active_priv: +List<U32>, +iv: +List<U32>, +st: Actions100.WalletState) -> EngineOutcome:
  match req:
    case ReqGetPublicKey{args}:
      exec_get_public_key(args, active_priv, st)
    case ReqEncrypt{args}:
      exec_encrypt(args, active_priv, iv, st)
    case ReqDecrypt{args}:
      exec_decrypt(args, active_priv, st)
    case ReqCreateHmac{args}:
      exec_create_hmac(args, active_priv, st)
    case ReqVerifyHmac{args}:
      exec_verify_hmac(args, active_priv, st)
    case ReqCreateSignature{args}:
      exec_create_signature(args, active_priv, st)
    case ReqVerifySignature{args}:
      exec_verify_signature(args, active_priv, st)
    case _:
      engine_ok(st, RespUnsupported{"method requires a wallet host adapter outside pure interface100 engine"}, Nil{})

def exec_crypto_route(brc44_denied: Bool, is_priv: Bool, ppriv: Maybe<&2, +List<U32>>, +req: Request, +primary_priv: +List<U32>, +iv: +List<U32>, +st: Actions100.WalletState) -> EngineOutcome:
  match brc44_denied is_priv ppriv:
    case True{} _ _:
      engine_err(st, "ERR_NOT_PERMITTED", "BRC-44 forbids private-key operations in the payment namespace")
    case False{} True{} None{}:
      engine_ok(st, RespUnsupported{"privileged key operation requires a wallet host privileged key manager"}, Nil{})
    case False{} True{} Some{sec_priv}:
      exec_crypto_with_key(req, sec_priv, iv, st)
    case False{} False{} _:
      exec_crypto_with_key(req, primary_priv, iv, st)

# BRC-213 table and §2 rule 2, extended to §7.1 payment protocols.
# Application requests only. Verification also derives a key. Root linkage
# has no protocol field and is already unconditionally refused under BRC-44.
def reserved_coin_name(r: Result<&2, &2, Common.Diagnostic, Brc43.ProtocolName>) -> Bool:
  match r:
    case Fail{_}: False{}
    case Done{Brc43.ProtocolName{name, _}}:
      (String.eq(name, "wltc reserve") || String.eq(name, "bch coin") ||
       String.eq(name, "btc coin") || String.eq(name, "doge coin") ||
       String.eq(name, "ltc coin payment") || String.eq(name, "bch coin payment") ||
       String.eq(name, "btc coin payment") || String.eq(name, "doge coin payment"))

def reserved_coin_protocol(p: WalletProtocol) -> Bool:
  match p:
    case WalletProtocol{level, name}:
      (U32.is_eq(level, 2) && reserved_coin_name(Brc43.protocol_utf8(name)))

def reserved_coin_request(req: Request) -> Bool:
  match req:
    case ReqGetPublicKey{GetPublicKeyArgs{Some{p}, _, _, _, _, _, _, _}}: reserved_coin_protocol(p)
    case ReqRevealSpecificKeyLinkage{RevealSpecificKeyLinkageArgs{_, _, p, _, _, _}}: reserved_coin_protocol(p)
    case ReqEncrypt{WalletEncryptArgs{p, _, _, _, _, _, _}}: reserved_coin_protocol(p)
    case ReqDecrypt{WalletDecryptArgs{p, _, _, _, _, _, _}}: reserved_coin_protocol(p)
    case ReqCreateHmac{CreateHmacArgs{p, _, _, _, _, _, _}}: reserved_coin_protocol(p)
    case ReqVerifyHmac{VerifyHmacArgs{p, _, _, _, _, _, _, _}}: reserved_coin_protocol(p)
    case ReqCreateSignature{CreateSignatureArgs{p, _, _, _, _, _, _, _}}: reserved_coin_protocol(p)
    case ReqVerifySignature{VerifySignatureArgs{p, _, _, _, _, _, _, _, _, _}}: reserved_coin_protocol(p)
    case _: False{}

def execute_engine_with_host.admit(blocked: Bool, +ctx: WalletEngineContext, +host: HostAdapter, +req: Request) -> EngineOutcome:
  match blocked ctx host:
    case True{} WalletEngineContext{_, _, st, _, _, _, _, _, _} _:
      engine_err(st, "ERR_NOT_PERMITTED", "BRC-213 reserves coin keys for the wallet")
    case False{} WalletEngineContext{+priv, +iv, +st, +view, +policy, +fund, +out_rows, +act_rows, +perm} HostAdapter{+ppriv, +reply}:
      match req:
        case ReqGetPublicKey{_}:
          exec_crypto_route(False{}, request_privileged(req), ppriv, req, priv, iv, st)
        case ReqEncrypt{_}:
          exec_crypto_route(request_brc44_private_forbidden(req), request_privileged(req), ppriv, req, priv, iv, st)
        case ReqDecrypt{_}:
          exec_crypto_route(request_brc44_private_forbidden(req), request_privileged(req), ppriv, req, priv, iv, st)
        case ReqCreateHmac{_}:
          exec_crypto_route(request_brc44_private_forbidden(req), request_privileged(req), ppriv, req, priv, iv, st)
        case ReqVerifyHmac{_}:
          exec_crypto_route(request_brc44_private_forbidden(req), request_privileged(req), ppriv, req, priv, iv, st)
        case ReqCreateSignature{_}:
          exec_crypto_route(request_brc44_private_forbidden(req), request_privileged(req), ppriv, req, priv, iv, st)
        case ReqVerifySignature{_}:
          exec_crypto_route(False{}, request_privileged(req), ppriv, req, priv, iv, st)
        case ReqRevealCounterpartyKeyLinkage{_}:
          engine_err(st, "ERR_NOT_PERMITTED", "BRC-44 forbids counterparty root key linkage revelation because it exposes the payment namespace")
        case ReqRevealSpecificKeyLinkage{args}:
          exec_reveal_specific_key_linkage_with_host(args, reply, st)
        case ReqCreateAction{args}:
          exec_create_action(ctx, args)
        case ReqSignAction{args}:
          exec_sign_action(args, st, policy, view, funding(fund))
        case ReqAbortAction{args}:
          exec_abort_action(args, st)
        case ReqInternalizeAction{args}:
          exec_internalize_action(args, st, view, policy, priv)
        case ReqListOutputs{args}:
          exec_list_outputs(args, view, fund, act_rows, out_rows, perm, st)
        case ReqRelinquishOutput{args}:
          exec_relinquish_output(args, st)
        case ReqListActions{args}:
          exec_list_actions(args, act_rows, perm, st)
        case _:
          dispatch_host_reply(req, reply, st)

def execute_engine_with_host.authorized(+ctx: WalletEngineContext, +host: HostAdapter, +req: Request) -> EngineOutcome:
  execute_engine_with_host.admit(reserved_coin_request(req), ctx, host, req)

def execute_engine.authorized(+ctx: WalletEngineContext, +req: Request) -> EngineOutcome:
  execute_engine_with_host.authorized(ctx, no_host_adapter(), req)

# BRC-100 lines 1398, 1407, 1441, 1450, 2402, 2443:
# Discovery methods default seekPermission to false when omitted, unlike other
# methods which default to true. Explicit true permits prompting without
# granting access; omitted or false suppresses prompting into denial.
def discovery_seek(seek: Maybe<&2, Bool>) -> Maybe<&2, Bool>:
  match seek:
    case Some{True{}}: Some{True{}}
    case _: Some{False{}}

def request_seek(req: Request) -> Maybe<&2, Bool>:
  match req:
    case ReqListActions{ListActionsArgs{_, _, _, _, _, _, _, _, _, _, seek}}: seek
    case ReqListOutputs{ListOutputsArgs{_, _, _, _, _, _, _, _, _, _, seek}}: seek
    case ReqInternalizeAction{InternalizeActionArgs{_, _, _, _, seek}}: seek
    case ReqGetPublicKey{GetPublicKeyArgs{_, _, _, _, _, seek, _, _}}: seek
    case ReqEncrypt{WalletEncryptArgs{_, _, _, _, _, seek, _}}: seek
    case ReqDecrypt{WalletDecryptArgs{_, _, _, _, _, seek, _}}: seek
    case ReqCreateHmac{CreateHmacArgs{_, _, _, _, _, seek, _}}: seek
    case ReqVerifyHmac{VerifyHmacArgs{_, _, _, _, _, seek, _, _}}: seek
    case ReqCreateSignature{CreateSignatureArgs{_, _, _, _, _, seek, _, _}}: seek
    case ReqVerifySignature{VerifySignatureArgs{_, _, _, _, _, seek, _, _, _, _}}: seek
    case ReqDiscoverByIdentityKey{DiscoverByIdentityKeyArgs{_, _, _, seek}}: discovery_seek(seek)
    case ReqDiscoverByAttributes{DiscoverByAttributesArgs{_, _, _, seek}}: discovery_seek(seek)
    case _: None{}

def execute_engine_with_host.gate(decision: WP.WalletDecision, +ctx: WalletEngineContext, req: Request, host: HostAdapter) -> EngineOutcome:
  match decision ctx:
    case WP.PermitAuthorized{_} _:
      execute_engine_with_host.authorized(ctx, host, req)
    case WP.PermitPromptRequired{reason} WalletEngineContext{_, _, st, _, _, _, _, _, _}:
      engine_err(st, "ERR_PERMISSION_REQUIRED", normalize_prompt_desc(reason))
    case _ WalletEngineContext{_, _, st, _, _, _, _, _, _}:
      engine_err(st, "ERR_PERMISSION_DENIED", "wallet permission denied by policy")

def execute_engine.gate(decision: WP.WalletDecision, +ctx: WalletEngineContext, req: Request) -> EngineOutcome:
  execute_engine_with_host.gate(decision, ctx, req, no_host_adapter())

# Compatibility entrypoint: the host must supply the decision for this
# exact origin and validated request. No protected operation runs on refusal.
def execute_engine.dispatch(+ctx: WalletEngineContext, +req: Request) -> EngineOutcome:
  match ctx:
    case WalletEngineContext{_, _, _, _, _, _, _, _, decision}:
      execute_engine.gate(WP.respect_seek(decision, request_seek(req)), ctx, req)

def execute_engine.validated(v: Result<&2, &2, Common.Diagnostic, Methods.Method>, +ctx: WalletEngineContext, +req: Request) -> EngineOutcome:
  match v:
    case Fail{_}:
      match ctx:
        case WalletEngineContext{_, _, +st, _, _, _, _, _, _}:
          engine_err(st, "ERR_INVALID_ARGS", "request failed BRC-100 interface validation")
    case Done{_}:
      execute_engine.dispatch(ctx, req)

def execute_engine(+ctx: WalletEngineContext, +req: Request) -> EngineOutcome:
  execute_engine.validated(validate_request(req), ctx, req)

def execute_engine_with_host.dispatch(+ctx: WalletEngineContext, +req: Request, host: HostAdapter) -> EngineOutcome:
  match ctx:
    case WalletEngineContext{_, _, _, _, _, _, _, _, decision}:
      execute_engine_with_host.gate(WP.respect_seek(decision, request_seek(req)), ctx, req, host)

def execute_engine_with_host.validated(v: Result<&2, &2, Common.Diagnostic, Methods.Method>, +ctx: WalletEngineContext, +req: Request, host: HostAdapter) -> EngineOutcome:
  match v:
    case Fail{_}:
      match ctx:
        case WalletEngineContext{_, _, +st, _, _, _, _, _, _}:
          engine_err(st, "ERR_INVALID_ARGS", "request failed BRC-100 interface validation")
    case Done{_}:
      execute_engine_with_host.dispatch(ctx, req, host)

def execute_engine_with_host(+ctx: WalletEngineContext, +req: Request, host: HostAdapter) -> EngineOutcome:
  execute_engine_with_host.validated(validate_request(req), ctx, req, host)

# A method-specific decision must use the actual validated arguments.
# The host supplies an authenticated, normalized origin, per-origin drafts
# and an outer per-call decision (including privileged/identity access).
# Privileged crypto/certificate requests use the Privileged scope: grouped
# (standing) grants never cover privileged usage (BRC-0073 line 57;
# BRC-0116 lines 689, 782, 784), so their decision is taken with the grant
# list emptied and only a fresh one-off approval event (or level-0/status
# path in decide_request) can authorize; otherwise it prompts, and
# seekPermission=false suppresses that prompt into a denial.
type RequestScope is Data:
  Scoped{op: WP.OperationScope}
  Privileged{op: WP.OperationScope}
  HostDecision{}
  InvalidScope{}
  ProfileRefused{}

def policy_peer(cp: Maybe<&2, Counterparty>, fallback: Perms.Counterparty) -> Perms.Counterparty:
  match cp:
    case Some{Self{}}: Perms.CpSelf{}
    case Some{Anyone{}}: Perms.CpAnyone{}
    case Some{Explicit{key}}: Perms.CpKey{key}
    case None{}: fallback

def policy_protocol(level: U32, peer: Perms.Counterparty, r: Result<&2, &2, Common.Diagnostic, Brc43.ProtocolName>) -> RequestScope:
  match r:
    case Fail{_}: InvalidScope{}
    case Done{pn}: Scoped{WP.CryptoOp{Perms.ProtocolId{level, Brc43.protocol_name_bytes(pn)}, peer}}

def policy_crypto(protocol: WalletProtocol, peer: Maybe<&2, Counterparty>, fallback: Perms.Counterparty) -> RequestScope:
  match protocol:
    case WalletProtocol{level, name}:
      policy_protocol(level, policy_peer(peer, fallback), Brc43.protocol_utf8(name))

# Local conservative debit bound: sum the inputs resolved for the actual
# draft, including fees and change. Do not trust a caller-provided amount.
def policy_total(total: Result<&2, &2, TxValidate.TxValueError, U64.U64>) -> RequestScope:
  match total:
    case Done{amount}: Scoped{WP.SpendOp{amount}}
    case Fail{_}: InvalidScope{}

def policy_sources(inputs: Result<&2, &2, TxValidate.TxValueError, +List<TxBytes.TxOutBytes>>) -> RequestScope:
  match inputs:
    case Done{rows}: policy_total(TxValidate.sum_amounts(rows))
    case Fail{_}: InvalidScope{}

def policy_draft(tx: TxBytes.TransactionBytes, sources: +List<TxValidate.SourceOutput>) -> RequestScope:
  match tx:
    case TxBytes.TransactionBytes{_, inputs, _, _}:
      policy_sources(TxValidate.resolve_inputs(inputs, sources))

# T09/BRC-214 scope mapping for spend actions: ordinary (bsv/payment) inputs
# keep Scoped{SpendOp} (a SpendingToken may authorize within budget);
# per-action asset-profile inputs (1sat) become Privileged{SpendOp} (standing
# payment grants emptied, fresh one-off approval only -- rules 2/3/4);
# unsupported-move or cross-profile inputs/ProfileRefused (rules 6, SS2 Move).
def policy_create.scope(+gate: ProfileGate, +op: WP.OperationScope) -> RequestScope:
  match gate:
    case ProfileOrdinary{}:
      Scoped{op}
    case ProfilePerAction{_}:
      Privileged{op}
    case _:
      ProfileRefused{}

def policy_create.picked(r: RequestScope, +outputs: +List<Actions100.TrackedOutput>, +reserved: +List<Prevout.Outpoint>) -> RequestScope:
  match r:
    case Scoped{+op}:
      policy_create.scope(inputs_profile_gate(outputs, reserved), op)
    case other:
      other

def policy_create.draft(+outputs: +List<Actions100.TrackedOutput>, tx: TxBytes.TransactionBytes, sources: +List<TxValidate.SourceOutput>, +reserved: +List<Prevout.Outpoint>) -> RequestScope:
  policy_create.picked(policy_draft(tx, sources), outputs, reserved)

def policy_sign(+outputs: +List<Actions100.TrackedOutput>, draft: Maybe<&2, Actions100.Draft>) -> RequestScope:
  match draft:
    case Some{Actions100.Draft{_, tx, sources, reserved, _, Actions100.Pending{}}}:
      policy_create.draft(outputs, tx, sources, reserved)
    case _: InvalidScope{}

def policy_reference(state: Actions100.WalletState, ref: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> RequestScope:
  match state ref:
    case Actions100.WalletState{drafts, _, outputs, _} Done{bytes}:
      policy_sign(outputs, Actions100.find_draft(drafts, bytes))
    case _ _: InvalidScope{}

def policy_create(+outputs: +List<Actions100.TrackedOutput>, pending: Maybe<&2, ActionDraftContext>) -> RequestScope:
  match pending:
    case Some{ActionDraftContext{_, tx, sources, reserved, _}}:
      policy_create.draft(outputs, tx, sources, reserved)
    case _: InvalidScope{}

def policy_create.outputs(+st: Actions100.WalletState, pending: Maybe<&2, ActionDraftContext>) -> RequestScope:
  match st:
    case Actions100.WalletState{_, _, outputs, _}:
      policy_create(outputs, pending)

def list_outputs_scope_basket.pick(is_bal: Bool, +basket: String) -> +List<U32>:
  match is_bal:
    case True{}: str_to_utf8(str_drop(8n, basket))
    case False{}: str_to_utf8(basket)

def list_outputs_scope_basket(+basket: String) -> +List<U32>:
  list_outputs_scope_basket.pick(str_starts_with(basket, "balance "), basket)

def policy_scope.scoped(ctx: WalletEngineContext, req: Request) -> RequestScope:
  match ctx:
    case WalletEngineContext{_, _, st, _, _, pending, _, _, _}:
      match req:
        case ReqGetPublicKey{GetPublicKeyArgs{Some{p}, _, peer, _, _, _, _, _}}:
          policy_crypto(p, peer, Perms.CpSelf{})
        case ReqRevealSpecificKeyLinkage{RevealSpecificKeyLinkageArgs{peer, _, p, _, _, _}}:
          policy_crypto(p, Some{peer}, Perms.CpSelf{})
        case ReqEncrypt{WalletEncryptArgs{p, _, peer, _, _, _, _}}:
          policy_crypto(p, peer, Perms.CpSelf{})
        case ReqDecrypt{WalletDecryptArgs{p, _, peer, _, _, _, _}}:
          policy_crypto(p, peer, Perms.CpSelf{})
        case ReqCreateHmac{CreateHmacArgs{p, _, peer, _, _, _, _}}:
          policy_crypto(p, peer, Perms.CpSelf{})
        case ReqVerifyHmac{VerifyHmacArgs{p, _, peer, _, _, _, _, _}}:
          policy_crypto(p, peer, Perms.CpSelf{})
        case ReqCreateSignature{CreateSignatureArgs{p, _, peer, _, _, _, _, _}}:
          policy_crypto(p, peer, Perms.CpAnyone{})
        case ReqVerifySignature{VerifySignatureArgs{p, _, peer, _, _, _, _, _, _, _}}:
          policy_crypto(p, peer, Perms.CpSelf{})
        case ReqListOutputs{ListOutputsArgs{basket, _, _, _, _, _, _, _, _, _, _}}:
          Scoped{WP.BasketOp{list_outputs_scope_basket(basket)}}
        case ReqRelinquishOutput{RelinquishOutputArgs{basket, _}}:
          Scoped{WP.BasketOp{str_to_utf8(basket)}}
        case ReqProveCertificate{ProveCertificateArgs{PartialWalletCertificate{Some{ct}, _, _, _, _, _, _}, fields, verifier, _, _}}:
          Scoped{WP.CertificateOp{decode_hex_or_empty(Common.b64_decode(ct)), decode_hex_or_empty(Common.hex_decode(verifier)), str_list_to_utf8(fields)}}
        case ReqProveCertificate{_}: InvalidScope{}
        case ReqCreateAction{_}:
          policy_create.outputs(st, pending)
        case ReqSignAction{SignActionArgs{_, ref, _}}:
          policy_reference(st, Common.b64_decode(ref))
        case _:
          HostDecision{}

# Privileged-key routing requests (request_privileged) plus the two other
# scoped crypto/certificate requests carrying a privileged flag.
def request_policy_privileged(req: Request) -> Bool:
  match req:
    case ReqRevealSpecificKeyLinkage{RevealSpecificKeyLinkageArgs{_, _, _, _, p, _}}: bool_is_true(p)
    case ReqProveCertificate{ProveCertificateArgs{_, _, _, p, _}}: bool_is_true(p)
    case _: request_privileged(req)

def policy_scope.privileged_scoped(scope: RequestScope) -> RequestScope:
  match scope:
    case Scoped{op}: Privileged{op}
    case Privileged{op}: Privileged{op}
    case HostDecision{}: HostDecision{}
    case InvalidScope{}: InvalidScope{}
    case ProfileRefused{}: ProfileRefused{}

def policy_scope.privileged(is_priv: Bool, scope: RequestScope) -> RequestScope:
  match is_priv:
    case True{}: policy_scope.privileged_scoped(scope)
    case False{}: scope

def policy_scope(ctx: WalletEngineContext, +req: Request) -> RequestScope:
  policy_scope.privileged(request_policy_privileged(req), policy_scope.scoped(ctx, req))

type PolicyOutcome is Data:
  PolicyOutcome{decision: WP.WalletDecision, outcome: EngineOutcome, spent_ledger: +List<WP.OriginatorSpend>}

# Charge a completed create or deferred sign once, never a pending draft.
def policy_finish(origin: +List<U32>, ledger: +List<WP.OriginatorSpend>, scope: RequestScope, decision: WP.WalletDecision, +result: EngineOutcome) -> PolicyOutcome:
  match scope result:
    case Scoped{WP.SpendOp{amount}} EngineOutcome{_, RespCreateAction{CreateActionResult{Some{_}, _, _, _, _}}, _}:
      PolicyOutcome{decision, result, Con{WP.OriginatorSpend{origin, amount}, ledger}}
    case Scoped{WP.SpendOp{amount}} EngineOutcome{_, RespSignAction{_}, _}:
      PolicyOutcome{decision, result, Con{WP.OriginatorSpend{origin, amount}, ledger}}
    case _ _:
      PolicyOutcome{decision, result, ledger}

def policy_dispatch_with_host(ctx: WalletEngineContext, req: Request, policy: WP.RequestPolicy, scope: RequestScope, +decision: WP.WalletDecision, host: HostAdapter) -> PolicyOutcome:
  match policy:
    case WP.RequestPolicy{origin, _, _, _, _, ledger, _}:
      policy_finish(origin, ledger, scope, decision, execute_engine_with_host.gate(decision, ctx, req, host))

def policy_dispatch(ctx: WalletEngineContext, req: Request, policy: WP.RequestPolicy, scope: RequestScope, +decision: WP.WalletDecision) -> PolicyOutcome:
  policy_dispatch_with_host(ctx, req, policy, scope, decision, no_host_adapter())

def policy_without_grants(policy: WP.RequestPolicy) -> WP.RequestPolicy:
  match policy:
    case WP.RequestPolicy{origin, _, events, now, registry, ledger, ids}:
      WP.RequestPolicy{origin, Nil{}, events, now, registry, ledger, ids}

def policy_decision(outer: WP.WalletDecision, policy: WP.RequestPolicy, method: Methods.Method, scope: RequestScope) -> WP.WalletDecision:
  match outer scope:
    case WP.PermitAuthorized{_} Scoped{op}:
      WP.decide_request(policy, method, op)
    case WP.PermitAuthorized{_} Privileged{op}:
      WP.decide_request(policy_without_grants(policy), method, op)
    case WP.PermitAuthorized{_} ProfileRefused{}:
      WP.PermitDenied{"asset profile refused"}
    case WP.PermitAuthorized{reason} HostDecision{}:
      WP.PermitAuthorized{reason}
    case WP.PermitAuthorized{_} InvalidScope{}:
      WP.PermitDenied{"cannot determine permission scope"}
    case WP.PermitPromptRequired{reason} _:
      WP.PermitPromptRequired{reason}
    case _ _:
      WP.PermitDenied{"host refused"}

# BRC-116 §§4.1.1, 6.1. An action can touch multiple resources. Require
# all of them, preserving denials even if another resource needs a prompt.
def require_both(+a: WP.WalletDecision, +b: WP.WalletDecision) -> WP.WalletDecision:
  match a b:
    case WP.PermitAuthorized{_} _: b
    case WP.PermitPromptRequired{_} WP.PermitDenied{_}: b
    case WP.PermitPromptRequired{_} WP.PermitUnknownExtension{_}: b
    case _ _: a

def reserved_name(+label: String) -> Bool:
  (str_starts_with_ci(label, "admin") || str_starts_with_ci(label, "p "))

def label_granted(reserved: Bool, broad: Bool, narrow: Bool) -> WP.WalletDecision:
  match reserved broad narrow:
    case True{} _ _: WP.PermitDenied{"reserved action label"}
    case False{} False{} False{}: WP.PermitPromptRequired{"action label permission required"}
    case _ _ _: WP.PermitAuthorized{"action label grant"}

def label_resource(prefix: String, label: String) -> WP.OperationScope:
  WP.CryptoOp{Perms.ProtocolId{1, str_to_utf8(prefix ++ label)}, Perms.CpSelf{}}

def label_access(policy: WP.RequestPolicy, +label: String, prefix: String) -> WP.WalletDecision:
  match policy:
    case WP.RequestPolicy{+origin, +grants, _, +now, _, _, _}:
      label_granted(reserved_name(label),
        WP.any_grant_matches(grants, label_resource("action label ", label), now, origin, Done{U64.U64{0, 0}}),
        WP.any_grant_matches(grants, label_resource(prefix, label), now, origin, Done{U64.U64{0, 0}}))

def label_permissions(+policy: WP.RequestPolicy, labels: +List<String>, +prefix: String, decision: WP.WalletDecision) -> WP.WalletDecision:
  match labels:
    case Nil{}: decision
    case h <> t:
      label_permissions(policy, t, prefix, require_both(decision, label_access(policy, h, prefix)))

def apply_labels(policy: WP.RequestPolicy, labels: Maybe<&2, +List<String>>, decision: WP.WalletDecision) -> WP.WalletDecision:
  match labels:
    case None{}: decision
    case Some{xs}: label_permissions(policy, xs, "admin label apply ", decision)

def insertion_permissions(+policy: WP.RequestPolicy, outputs: +List<InternalizeOutput>, decision: WP.WalletDecision) -> WP.WalletDecision:
  match outputs:
    case Nil{}: decision
    case InternalizeOutput{_, _, _, Some{BasketInsertion{basket, _, _}}} <> tail:
      grant = WP.decide_request(policy, Methods.InternalizeAction{}, WP.BasketOp{str_to_utf8(basket)})
      insertion_permissions(policy, tail, require_both(decision, grant))
    case _ <> tail:
      insertion_permissions(policy, tail, decision)

def create_output_basket_list(+policy: WP.RequestPolicy, outputs: +List<CreateActionOutput>, decision: WP.WalletDecision) -> WP.WalletDecision:
  match outputs:
    case Nil{}: decision
    case CreateActionOutput{_, _, _, Some{basket}, _, _} <> tail:
      grant = WP.decide_request(policy, Methods.InternalizeAction{}, WP.BasketOp{str_to_utf8(basket)})
      create_output_basket_list(policy, tail, require_both(decision, grant))
    case _ <> tail:
      create_output_basket_list(policy, tail, decision)

def create_output_baskets(+policy: WP.RequestPolicy, outputs: Maybe<&2, +List<CreateActionOutput>>, decision: WP.WalletDecision) -> WP.WalletDecision:
  match outputs:
    case None{}: decision
    case Some{xs}: create_output_basket_list(policy, xs, decision)

def filter_out_time_controls.step(is_ctl: Bool, h: String, rest: +List<String>) -> +List<String>:
  match is_ctl:
    case True{}: rest
    case False{}: Con{h, rest}

def filter_out_time_controls(+xs: +List<String>) -> +List<String>:
  match xs:
    case Nil{}: Nil{}
    case +h <> t:
      filter_out_time_controls.step(str_starts_with(h, "action time from ") || str_starts_with(h, "action time to "), h, filter_out_time_controls(t))

def resource_permissions(+policy: WP.RequestPolicy, req: Request, decision: WP.WalletDecision) -> WP.WalletDecision:
  match req:
    case ReqListActions{ListActionsArgs{labels, _, _, _, _, _, _, _, _, _, _}}:
      label_permissions(policy, filter_out_time_controls(labels), "admin label list ", decision)
    case ReqCreateAction{CreateActionArgs{_, _, _, outputs, _, _, labels, _}}:
      create_output_baskets(policy, outputs, apply_labels(policy, labels, decision))
    case ReqInternalizeAction{InternalizeActionArgs{_, outputs, _, labels, _}}:
      insertion_permissions(policy, outputs, apply_labels(policy, labels, decision))
    case _: decision

def policy_scoped_with_host(+ctx: WalletEngineContext, +req: Request, +policy: WP.RequestPolicy, method: Methods.Method, +scope: RequestScope, host: HostAdapter) -> PolicyOutcome:
  match ctx:
    case WalletEngineContext{_, _, _, _, _, _, _, _, outer}:
      policy_dispatch_with_host(ctx, req, policy, scope, WP.respect_seek(resource_permissions(policy, req, policy_decision(outer, policy, method, scope)), request_seek(req)), host)

def policy_validated_with_host(valid: Result<&2, &2, Common.Diagnostic, Methods.Method>, +ctx: WalletEngineContext, +req: Request, policy: WP.RequestPolicy, host: HostAdapter) -> PolicyOutcome:
  match valid:
    case Fail{diagnostic}:
      match policy:
        case WP.RequestPolicy{_, _, _, _, _, ledger, _}:
          PolicyOutcome{WP.PermitDenied{"invalid request"}, execute_engine.validated(Fail{diagnostic}, ctx, req), ledger}
    case Done{method}:
      policy_scoped_with_host(ctx, req, policy, method, policy_scope(ctx, req), host)

# Stateful public entrypoint with explicit host adapters (privileged key +
# host-only method responses). Absent host adapters fail closed to Unsupported.
def execute_with_host(ctx: WalletEngineContext, +req: Request, policy: WP.RequestPolicy, host: HostAdapter) -> PolicyOutcome:
  policy_validated_with_host(validate_request(req), ctx, req, policy, host)

def policy_scoped(+ctx: WalletEngineContext, +req: Request, +policy: WP.RequestPolicy, method: Methods.Method, +scope: RequestScope) -> PolicyOutcome:
  policy_scoped_with_host(ctx, req, policy, method, scope, no_host_adapter())

def policy_validated(valid: Result<&2, &2, Common.Diagnostic, Methods.Method>, +ctx: WalletEngineContext, +req: Request, policy: WP.RequestPolicy) -> PolicyOutcome:
  policy_validated_with_host(valid, ctx, req, policy, no_host_adapter())

# Stateful public entrypoint. Commit returned wallet state and ledger
# atomically, before publishing events. A prompt is a request to the host.
def execute_with_policy(ctx: WalletEngineContext, +req: Request, policy: WP.RequestPolicy) -> PolicyOutcome:
  execute_with_host(ctx, req, policy, no_host_adapter())

def parse_header_bytes(+bs: +List<U32>) -> Result<&2, &2, Spv.SpvError, Spv.BlockHeader>:
  Spv.parse_header(bs)

def parse_tx_bytes(+bs: +List<U32>) -> Result<&2, &2, TxBytes.TxWireError, TxBytes.TransactionBytes>:
  TxBytes.deserialize_checked(bs)
