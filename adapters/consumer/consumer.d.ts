export declare const ABI_VERSION: 1;

export declare const limits: Readonly<{
  rawBytes: number;
  receiptBytes: number;
  dataBytes: number;
  replyBytes: number;
  headers: number;
  mainnetStateBytes: number;
  sequences: number;
  scriptWork: number;
  buildSources: number;
  buildRecipients: number;
}>;

export declare const scriptFlags: Readonly<{
  forkId: 1;
  chronicle: 2;
  nullfail: 4;
  lowS: 8;
  nullDummy: 16;
  ignoreChronicle: 32;
}>;

export declare const sighashFlags: Readonly<{
  all: 0x01;
  none: 0x02;
  single: 0x03;
  chronicle: 0x20;
  forkId: 0x40;
  anyoneCanPay: 0x80;
}>;

export declare const hashAlgorithms: Readonly<{
  sha256: 0;
  hash256: 1;
  hash160: 2;
  ripemd160: 3;
}>;

export type ConsumerErrorStatus =
  | 'bad-argument'
  | 'bad-byte'
  | 'truncated'
  | 'trailing'
  | 'non-minimal'
  | 'too-long'
  | 'unsupported'
  | 'no-output'
  | 'invalid-receipt'
  | 'untrusted-anchor'
  | 'missing-finality-context'
  | 'missing-spend-evidence'
  | 'subject-fee-not-positive'
  | 'payment-terms-mismatch'
  | 'script-invalid'
  | 'missing-dependency'
  | 'resource-limit'
  | 'fee-below-policy'
  | 'worker-start-failed'
  | 'worker-failed'
  | 'worker-protocol'
  | 'worker-deadline'
  | 'runtime-failed'
  | 'crypto-invalid'
  | 'auth-failed'
  | 'low-s-required'
  | 'buffer-too-small'
  | 'insufficient-funds'
  | 'invalid-format'
  | 'invalid-difficulty'
  | 'payment-script-mismatch'
  | 'payment-amount-short';

export type ConsumerFailure = { status: ConsumerErrorStatus };

export type ConsumerResult<T extends Record<string, unknown>> =
  | ({ status: 'ok' } & T)
  | ConsumerFailure;

export interface ChainAnchor {
  height: bigint;
  id: Uint8Array;
}

export interface ChainTip {
  height: bigint;
  headerId: Uint8Array;
  cumulativeWork: Uint8Array;
}

export type ForkDecisionResult =
  | {
      status: 'ok';
      decision: 'keep-current';
      currentTip: ChainTip;
      candidateTip: ChainTip;
    }
  | {
      status: 'ok';
      decision: 'reorg';
      commonAncestorHeight: bigint;
      detachedCount: bigint;
      newTip: ChainTip;
    }
  | ConsumerFailure;

export interface FinalityContext {
  height: bigint;
  medianTimePast: bigint;
}

export interface PaymentTerms {
  locktime?: number;
  sequences?: number[] | null;
}

export interface SpvOptions {
  mode: 'beef' | 'atomic';
  baseHeight: bigint;
  anchor?: ChainAnchor | null;
  headers: Uint8Array[];
  flags: number;
  scriptWork: number;
  minimumFee: bigint;
  finality?: FinalityContext | null;
}

export interface KnownSourceOutput {
  txid: Uint8Array;
  outputs: Recipient[];
}

export interface KnownSpvOptions extends SpvOptions {
  knownTransactions?: Uint8Array[];
  knownSources?: KnownSourceOutput[];
}

export interface CanonicalHeader extends ChainAnchor {
  header: Uint8Array;
}

/** Headers from one authenticated canonical snapshot in strictly increasing height order. */
export interface SparseSpvOptions extends Omit<SpvOptions, 'baseHeight' | 'anchor' | 'headers'> {
  headers: CanonicalHeader[];
}

export interface ReceiptOptions extends SpvOptions {
  terms?: PaymentTerms | null;
}

export interface PaymentOptions extends ReceiptOptions {
  expectedOutputs: Recipient[];
}

export type HashAlgorithm = 'sha256' | 'hash256' | 'hash160' | 'ripemd160' | 0 | 1 | 2 | 3;

export interface EcdsaOptions {
  lowS?: boolean;
}

export interface SighashOptions {
  inputIndex: number;
  sourceSatoshis: bigint;
  subscript: Uint8Array;
  sighashScope?: number;
}

export interface FundingInput {
  txid: Uint8Array;
  vout: number;
  satoshis: bigint;
  unlockingSize: number;
  sequence?: number;
  lockingScript: Uint8Array;
  groupKey?: Uint8Array;
}

export interface Recipient {
  satoshis: bigint;
  lockingScript: Uint8Array;
}

export interface BuildTxRequest {
  version?: number;
  locktime?: number;
  satPerKb: number;
  dustFloor: bigint;
  maxAttempts?: number;
  changeScript?: Uint8Array | null;
  secret: Uint8Array;
  sources: FundingInput[];
  recipients: Recipient[];
}

export declare function inspectRawTx(raw: Uint8Array): ConsumerResult<{ txid: Uint8Array; amountLE: Uint8Array }>;
export declare function verifyReceipt(bytes: Uint8Array, options: ReceiptOptions): ConsumerResult<{ txid: Uint8Array; subjectFeeLE: Uint8Array }>;
export declare function verifyPayment(bytes: Uint8Array, options: PaymentOptions): ConsumerResult<{ txid: Uint8Array; subjectFeeLE: Uint8Array }>;
export declare function verifySpv(bytes: Uint8Array, options: SpvOptions): ConsumerResult<{ txid: Uint8Array; totalFeeLE: Uint8Array }>;
export declare function verifySpvWithKnown(bytes: Uint8Array, options: KnownSpvOptions): ConsumerResult<{ trustTier: 'full-spv' | 'known-assumed'; txid: Uint8Array; totalFeeLE: Uint8Array }>;
export declare function verifySpvAtHeights(bytes: Uint8Array, options: SparseSpvOptions): ConsumerResult<{ txid: Uint8Array; totalFeeLE: Uint8Array }>;
export declare function beefRequiredHeights(bytes: Uint8Array): ConsumerResult<{ heights: bigint[] }>;
export declare function mergeBeef(left: Uint8Array, right: Uint8Array): ConsumerResult<{ beef: Uint8Array }>;
export declare function decodeAtomicBeef(bytes: Uint8Array): ConsumerResult<{ subjectTxid: Uint8Array; beef: Uint8Array }>;
export declare function encodeAtomicBeef(subjectTxid: Uint8Array, beef: Uint8Array): ConsumerResult<{ atomicBeef: Uint8Array }>;
/** Use empty state to start at genesis. Resume only with authenticated state
 * produced by this verifier for the parent branch. */
export declare function headerChainVerifyMainnetBatch(state: Uint8Array, headers: Uint8Array[]): ConsumerResult<{
  tip: ChainTip;
  state: Uint8Array;
}>;

export declare function headerChainVerifyBatch(tip: ChainTip, headers: Uint8Array[]): ConsumerResult<{
  tip: ChainTip;
  addedCount: bigint;
  batchWork: Uint8Array;
}>;
export declare function headerChainCompareFork(
  ancestor: ChainTip,
  currentHeaders: Uint8Array[],
  candidateHeaders: Uint8Array[],
): ForkDecisionResult;

export declare function hash(algorithm: HashAlgorithm, data: Uint8Array): ConsumerResult<{ digest: Uint8Array }>;
export declare function sha256(data: Uint8Array): ConsumerResult<{ digest: Uint8Array }>;
export declare function hash256(data: Uint8Array): ConsumerResult<{ digest: Uint8Array }>;
export declare function hash160(data: Uint8Array): ConsumerResult<{ digest: Uint8Array }>;
export declare function ripemd160(data: Uint8Array): ConsumerResult<{ digest: Uint8Array }>;

export declare function publicKeyFromPrivate(priv: Uint8Array): ConsumerResult<{ publicKey: Uint8Array }>;
export declare function ecdsaSign(digest: Uint8Array, priv: Uint8Array, options?: EcdsaOptions): ConsumerResult<{ signature: Uint8Array }>;
export declare function ecdsaVerify(digest: Uint8Array, derSig: Uint8Array, pubSec: Uint8Array, options?: EcdsaOptions): ConsumerResult<{ valid: true }>;
/** Trusted signer only. Never expose the scalar to an application. */
export declare function brc42DerivePrivate(priv: Uint8Array, counterpartyPubSec: Uint8Array, invoice: Uint8Array | string): ConsumerResult<{ privateKey: Uint8Array }>;
/** Project the recipient child inside Bend, returning only compressed SEC. */
export declare function brc42RecipientPublic(recipientPriv: Uint8Array, senderPubSec: Uint8Array, invoice: Uint8Array | string): ConsumerResult<{ publicKey: Uint8Array }>;
/** Trusted signer after authorization. Low-S DER over one 32-byte digest. */
export declare function brc42SignDigest(recipientPriv: Uint8Array, senderPubSec: Uint8Array, invoice: Uint8Array | string, digest: Uint8Array): ConsumerResult<{ signature: Uint8Array }>;
export declare function brc42DerivePublic(priv: Uint8Array, counterpartyPubSec: Uint8Array, invoice: Uint8Array | string): ConsumerResult<{ publicKey: Uint8Array }>;

export declare function hmacSha256(key: Uint8Array, data: Uint8Array): ConsumerResult<{ mac: Uint8Array }>;
export declare function aesGcmEncrypt(key: Uint8Array, iv: Uint8Array, aad: Uint8Array, plaintext: Uint8Array): ConsumerResult<{ tag: Uint8Array; ciphertext: Uint8Array }>;
export declare function aesGcmDecrypt(key: Uint8Array, iv: Uint8Array, aad: Uint8Array, tag: Uint8Array, ciphertext: Uint8Array): ConsumerResult<{ plaintext: Uint8Array }>;

export declare function hdMaster(seed: Uint8Array): ConsumerResult<{ xprv: string }>;
export declare function hdDeriveChild(keyB58: string, index: number): ConsumerResult<{ key: string }>;
export declare function hdNeuter(xprvB58: string): ConsumerResult<{ xpub: string }>;
export declare function mnemonicFromEntropy(entropy: Uint8Array): ConsumerResult<{ mnemonic: string }>;
export declare function seedFromMnemonic(mnemonic: string, passphrase?: Uint8Array | string): ConsumerResult<{ seed: Uint8Array }>;
export declare function brc157SeedFromMnemonic(mnemonic: string, passphrase?: Uint8Array | string): ConsumerResult<{ seed: Uint8Array }>;
export declare function brc75KeyFromMnemonic(mnemonic: string, passphrase?: Uint8Array | string): ConsumerResult<{ privateKey: Uint8Array }>;

/** BRC-140 threshold shares (OP_HD subop 7): splits a 32-byte secret key
 * into m share strings with threshold n (2 <= n <= m <= 256), mirroring
 * the Bend `split_shares(key, n, m, seed, blocks)` parameter order.
 * `tape` is host entropy: a non-empty concatenation of 32-byte blocks
 * consumed in order. */
export declare function splitRecoveryShares(request: {
  key: Uint8Array; n: number; m: number; seed: Uint8Array; tape: Uint8Array;
}): ConsumerResult<{ shares: string[] }>;
/** BRC-140 reconstruct (OP_HD subop 8): m distinct shares recover the key. */
export declare function reconstructRecoveryShares(shares: Array<string | Uint8Array>): ConsumerResult<{ key: Uint8Array }>;
/** BRC-157 entropy recovery (OP_HD subop 9): width null = recorded/fallback heuristic. */
export declare function recoverEntropy(tag: string, key: Uint8Array, width?: number | null): ConsumerResult<{ entropy: Uint8Array }>;
/** BRC-157 mnemonic recovery (OP_HD subop 10). */
export declare function recoverMnemonic(tag: string, key: Uint8Array, width?: number | null): ConsumerResult<{ mnemonic: string }>;
/** BRC-140+157 composition (OP_HD subop 11): shares -> key -> tag-checked
 * entropy -> mnemonic -> 64-byte seed. Only the seed is returned. */
export declare function seedFromRecoveryShares(request: {
  shares: Array<string | Uint8Array>; width?: number | null; passphrase?: Uint8Array | string;
}): ConsumerResult<{ seed: Uint8Array }>;

export declare function p2pkhLockScript(pubKeyHash: Uint8Array): ConsumerResult<{ script: Uint8Array }>;
export declare function p2pkhAddressEncode(pubKeyHash: Uint8Array, network?: 'mainnet' | 'testnet'): ConsumerResult<{ address: string }>;
export declare function p2pkhAddressDecode(address: string, network?: 'mainnet' | 'testnet' | null): ConsumerResult<{ network: 'mainnet' | 'testnet'; pubKeyHash: Uint8Array; lockingScript: Uint8Array }>;
export declare function p2pkhLockingScriptToAddress(script: Uint8Array, network?: 'mainnet' | 'testnet'): ConsumerResult<{ address: string }>;
export declare function p2pkhUnlockScript(derSig: Uint8Array, sighashType: number, pubSec: Uint8Array): ConsumerResult<{ script: Uint8Array }>;
export declare function txFrameDecodeExact(frame: Uint8Array): ConsumerResult<{ txid: Uint8Array; payload: Uint8Array; leftover: Uint8Array }>;
export declare function txFrameDecodeStream(frame: Uint8Array): ConsumerResult<{ txid: Uint8Array; payload: Uint8Array; leftover: Uint8Array }>;
export declare function txFrameEncodeRaw(rawTx: Uint8Array): ConsumerResult<{ frame: Uint8Array }>;
export declare function bumpValidate(bump: Uint8Array): ConsumerResult<{ blockHeight: bigint; treeHeight: number; root: Uint8Array }>;
export declare function bumpCombine(left: Uint8Array, right: Uint8Array): ConsumerResult<{ bump: Uint8Array }>;
export declare function bumpToJson(bump: Uint8Array): ConsumerResult<{ json: string }>;
export declare function bumpFromJson(json: string | Uint8Array): ConsumerResult<{ bump: Uint8Array }>;
export declare function bumpTrim(bump: Uint8Array): ConsumerResult<{ bump: Uint8Array }>;
export declare function asmEncode(script: Uint8Array): ConsumerResult<{ asm: string }>;
export declare function asmDecode(asmText: string): ConsumerResult<{ script: Uint8Array }>;

export declare function sighashDigest(rawTx: Uint8Array, options: SighashOptions): ConsumerResult<{ digest: Uint8Array }>;
export declare function txInputOutpoints(raw: Uint8Array): ConsumerResult<{ outpoints: Array<{ txid: Uint8Array; vout: number }> }>;

export declare function buildTx(request: BuildTxRequest): ConsumerResult<{
  fee: bigint;
  change: bigint;
  inputTotal: bigint;
  outputTotal: bigint;
  signedSize: number;
  rawTx: Uint8Array;
}>;

/** The first requiredInputCount sources are included in their supplied order. */
export declare function buildTxWithRequired(request: BuildTxRequest & { requiredInputCount: number }): ReturnType<typeof buildTx>;
/** Decode named outputs from bare BEEF. Verify SPV separately before trusting these values. */
export declare function beefSourceOutputs(beef: Uint8Array, outpoints: Array<{ txid: Uint8Array; vout: number }>):
  ConsumerResult<{ outputs: Recipient[] }>;

export interface BuildDistributionRequest extends Omit<BuildTxRequest, 'recipients' | 'secret' | 'changeScript' | 'maxAttempts'> {
  mode: 'sweep' | 'split' | 'consolidate';
  outputScripts: Uint8Array[];
}

export declare function buildDistribution(request: BuildDistributionRequest): ReturnType<typeof buildTx>;

export interface Brc36Record {
  txid: Uint8Array;
  vout: number;
  satoshis: bigint;
  lockingScript?: Uint8Array | null;
  tx: Uint8Array;
}

export interface Brc36DecodedRecord {
  txid: Uint8Array;
  vout: number;
  satoshis: bigint;
  lockingScript: Uint8Array | null;
  tx: Uint8Array;
}

export interface Brc36VerifiedOutpoint {
  txid: Uint8Array;
  vout: number;
  satoshis: bigint;
  lockingScript: Uint8Array;
}

export declare function brc36EncodeBinary(record: Brc36Record): ConsumerResult<{ bytes: Uint8Array }>;
export declare function brc36EncodeJson(record: Brc36Record): ConsumerResult<{ json: string }>;
export declare function brc36DecodeBinary(bytes: Uint8Array): ConsumerResult<{ record: Brc36DecodedRecord }>;
export declare function brc36DecodeJson(json: string | Uint8Array): ConsumerResult<{ record: Brc36DecodedRecord }>;
export declare function brc36VerifyBinary(bytes: Uint8Array, options: SpvOptions): ConsumerResult<{ outpoint: Brc36VerifiedOutpoint }>;
export declare function brc36VerifyJson(json: string | Uint8Array, options: SpvOptions): ConsumerResult<{ outpoint: Brc36VerifiedOutpoint }>;

export interface TscVerifyOptions {
  headers: CanonicalHeader[];
  allowLegacyTargets?: boolean;
  checkPow?: boolean;
  claimedHeight?: bigint | null;
  expectedTxid?: Uint8Array | null;
}

export interface TscVerifiedResult {
  height: bigint;
  blockHash: Uint8Array;
  txid: Uint8Array;
  merkleRoot: Uint8Array;
}

export declare function verifyTscProof(proof: Uint8Array, options: TscVerifyOptions): ConsumerResult<{ verified: TscVerifiedResult }>;

export type Vault154LifecycleStatus = 'active' | 'sunset' | 'retired';
export declare function vault154CheckInfo(name: string, authMethods: string[]): ConsumerResult;
export declare function vault154CheckEnroll(lifecycleStatus: Vault154LifecycleStatus, share: string): ConsumerResult;
export declare function vault154CheckRetrieve(lifecycleStatus: Vault154LifecycleStatus, options?: { retireAtEpoch?: bigint | null; nowEpoch?: bigint }): ConsumerResult<{ allowed: true }>;
export declare function vault154CheckDepositPlan(origins: string[], shares: string[]): ConsumerResult;

export declare function brc38Validate(document: string | Uint8Array): ConsumerResult;
export declare function brc38Canonical(document: string | Uint8Array): ConsumerResult<{ canonical: string; bytes: Uint8Array }>;
export declare function brc38ValidatedCanonical(document: string | Uint8Array): ConsumerResult<{ canonical: string; bytes: Uint8Array }>;
export declare function brc38SelectExport(sourceSnapshot: string | Uint8Array, userId: number | bigint): ConsumerResult<{ canonical: string; bytes: Uint8Array }>;

export interface Brc39Header {
  version: number;
  innerFormat: number;
  kdfType: number;
  saltLength: number;
  nonceLength: number;
  parallelism: number;
  hashLength: number;
  iterations: number;
  memoryKiB: number;
  salt: Uint8Array;
  nonce: Uint8Array;
}

export declare function brc39ParseHeader(envelopeBytes: Uint8Array): ConsumerResult<{ header: Brc39Header }>;
export declare function brc39SealEnvelope(options: {
  plaintext: string | Uint8Array;
  key: Uint8Array;
  salt: Uint8Array;
  nonce: Uint8Array;
  iterations?: number;
  memoryKiB?: number;
  parallelism?: number;
  validateBrc38?: boolean;
}): ConsumerResult<{ envelope: Uint8Array }>;
export declare function brc39OpenEnvelope(envelopeBytes: Uint8Array, key: Uint8Array, options?: { validateBrc38?: boolean }): ConsumerResult<{ plaintext: Uint8Array }>;

export declare function brc40ValidateOffsets(names: string[]): ConsumerResult;
export declare function brc40AdvanceCycle(options: {
  since?: string | null;
  counts: number[];
  entityEmptyStates: boolean[];
  cycleMaxUpdated?: string | null;
}): ConsumerResult<{ complete: boolean; counts: number[]; since: string | null }>;
export declare function brc40IdMapAdvance(options: {
  existingLocalId?: number | bigint | null;
  producerId: number | bigint;
  localId: number | bigint;
}): ConsumerResult<{ producerId: bigint; localId: bigint }>;

export declare function gaspValidateInv(options: {
  txid: Uint8Array;
  vout: number;
  rawTx?: Uint8Array | null;
  proofKind?: number;
  proofBytes?: Uint8Array | null;
  metadataHash?: Uint8Array | null;
  spent?: Array<{ txid: Uint8Array; vout: number; metadataHash: Uint8Array }>;
}): ConsumerResult;
export declare function gaspNextStep(hasTx: boolean, metadataMatches: boolean): ConsumerResult<{ decision: 'NoAction' | 'RequestTransaction' | 'RequestMetadata' }>;
export declare function gaspScanInv(options: {
  txid: Uint8Array;
  vout: number;
  rawTx: Uint8Array;
  proofKind: 1 | 2;
  proofBytes: Uint8Array;
  baseHeight?: bigint;
  anchor?: { height: bigint; id: Uint8Array } | null;
  headers?: Uint8Array[];
  flags?: number;
  scriptWork?: number;
  minimumFee?: bigint;
  finality?: { height: bigint; medianTimePast: bigint } | null;
}): ConsumerResult<{ outcome: 'Accepted' }>;
