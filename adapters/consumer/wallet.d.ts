import type { CanonicalHeader, ConsumerErrorStatus, ConsumerResult, SpvOptions } from './consumer.js';

export type WalletSpvOptions = SpvOptions | (
  Omit<SpvOptions, 'anchor' | 'baseHeight' | 'headers'> & { canonicalHeaders: CanonicalHeader[] }
);

export declare const ABI_VERSION: 1;
export declare const STATE_VERSION: 1;

export type WalletErrorStatus =
  | ConsumerErrorStatus
  | 'duplicate-reference'
  | 'unknown-reference'
  | 'released-reference'
  | 'outpoint-reserved'
  | 'outpoint-not-spendable'
  | 'invalid-transition'
  | 'brc29-mismatch'
  | 'permission-denied'
  | 'wrong-recipient'
  | 'missing-reference';

export type WalletResult<T extends Record<string, unknown>> =
  | ({ status: 'ok' } & T)
  | { status: WalletErrorStatus };

export interface PublicCertificate {
  type: string;
  serialNumber: string;
  subject: string;
  certifier: string;
  revocationOutpoint: string;
  signature: string;
  fields: Record<string, string>;
}

export interface CertificateRevocation {
  issuer: Uint8Array;
  observation?: { txid: Uint8Array; vout: number; status: 'unspent' | 'spent' | 'unknown' };
  allowDisabledType?: Uint8Array;
}

export declare const certificates: {
  inspect(binary: Uint8Array): WalletResult<{ certificate: PublicCertificate }>;
  serialize(certificate: PublicCertificate): WalletResult<{ binary: Uint8Array }>;
  direct(args: { binary: Uint8Array; masterKeyring: Record<string, string>; revealer: Uint8Array;
    authenticatedRevealer: Uint8Array; privateKey: Uint8Array;
    revocation: CertificateRevocation }): WalletResult<{ envelope: Uint8Array }>;
  prepare(args: { type: Uint8Array; issuer: Uint8Array; salt: Uint8Array; privateKey: Uint8Array;
    fields: { name: string; plaintext: string; key: Uint8Array; iv: Uint8Array; wrapIv: Uint8Array }[] }):
    WalletResult<{ pending: Uint8Array; request: { type: string; subject: string; certifier: string;
      clientNonce: string; fields: Record<string, string>; masterKeyring: Record<string, string> } }>;
  complete(args: { binary: Uint8Array; pending: Uint8Array; authenticatedIssuer: Uint8Array;
    serverNonce: string; privateKey: Uint8Array; revocation: CertificateRevocation }):
    WalletResult<{ envelope: Uint8Array }>;
  disclose(args: { binary: Uint8Array; envelope: Uint8Array; revealer: Uint8Array;
    verifier: Uint8Array; origin: string; fields: { name: string; iv: Uint8Array }[];
    grant: { origin: string; binary: Uint8Array; verifier: Uint8Array; fields: string[] };
    privateKey: Uint8Array; revocation: CertificateRevocation }):
    WalletResult<{ keyringForVerifier: Record<string, string> }>;
};

export interface Outpoint {
  txid: Uint8Array;
  vout: number;
}

export interface SourceOutput {
  txid: Uint8Array;
  outputs: Array<{ satoshis: bigint; lockingScript: Uint8Array }>;
}

export interface DraftOutputSpec {
  outputIndex: number;
  basket?: Uint8Array | string | null;
  tags?: Array<Uint8Array | string>;
  customInstructions?: Uint8Array | string | null;
}

export interface ChainInclusion {
  height: bigint;
  /** Internal byte order, as used by the canonical header context. */
  blockId: Uint8Array;
}

export interface TrackedOutput {
  confirmation?: ChainInclusion;
  chainSpend?: ChainInclusion & { txid: Uint8Array };
  txid: Uint8Array;
  vout: number;
  satoshis: bigint;
  lockingScript: Uint8Array;
  basket: Uint8Array | null;
  tags: Uint8Array[];
  customInstructions: Uint8Array | null;
  status: 'unspent' | 'reserved' | 'spent';
  reservedBy: Uint8Array | null;
}

export interface WalletDraft {
  reference: Uint8Array;
  state: 'pending' | 'signed' | 'aborted';
  rawTx: Uint8Array;
  sources: SourceOutput[];
  reserved: Outpoint[];
  newOutputs: DraftOutputSpec[];
}

export interface WalletWorkingSet {
  version: 1 | 2;
  drafts: WalletDraft[];
  released: Uint8Array[];
  outputs: TrackedOutput[];
  noSendTxids: Uint8Array[];
}

export type AdapterEvent =
  | { kind: 'broadcast'; txid: Uint8Array }
  | { kind: 'store-internalized'; txid: Uint8Array }
  | { kind: 'no-send'; txid: Uint8Array }
  | { kind: 'send-with'; txids: Uint8Array[] };

export declare function emptyWalletState(): WalletWorkingSet;
export declare function encodeWalletState(state: Partial<WalletWorkingSet>): Uint8Array;
export declare function decodeWalletState(bytes: Uint8Array): WalletWorkingSet;
export declare function decodeAdapterEvents(bytes: Uint8Array): AdapterEvent[];

export declare function brc43Derive(options: {
  securityLevel: 0 | 1 | 2;
  protocolName: string;
  keyId: string;
  counterparty?: 'self' | 'anyone' | Uint8Array;
  forSelf?: boolean;
  wantPrivate?: boolean;
  privateKey: Uint8Array;
}): WalletResult<{ publicKey?: Uint8Array; privateKey?: Uint8Array }>;

export declare function brc3CreateSignature(options: {
  securityLevel: 0 | 1 | 2;
  protocolName: string;
  keyId: string;
  counterparty?: 'self' | 'anyone' | Uint8Array;
  data?: Uint8Array | string;
  hashToDirectlySign?: Uint8Array;
  privateKey: Uint8Array;
}): WalletResult<{ signature: Uint8Array }>;

export declare function brc3VerifySignature(options: {
  securityLevel: 0 | 1 | 2;
  protocolName: string;
  keyId: string;
  counterparty?: 'self' | 'anyone' | Uint8Array;
  forSelf?: boolean;
  data?: Uint8Array | string;
  hashToDirectlyVerify?: Uint8Array;
  signature: Uint8Array;
  privateKey: Uint8Array;
}): WalletResult<{ valid: true }>;

/** Caller MUST supply a fresh CSPRNG 32-byte iv per call. counterparty='anyone' is NOT confidential. */
export declare function brc2Encrypt(options: {
  securityLevel: 0 | 1 | 2;
  protocolName: string;
  keyId: string;
  counterparty?: 'self' | 'anyone' | Uint8Array;
  iv: Uint8Array;
  plaintext: Uint8Array | string;
  privateKey: Uint8Array;
}): WalletResult<{ ciphertext: Uint8Array }>;

export declare function brc2Decrypt(options: {
  securityLevel: 0 | 1 | 2;
  protocolName: string;
  keyId: string;
  counterparty?: 'self' | 'anyone' | Uint8Array;
  ciphertext: Uint8Array;
  privateKey: Uint8Array;
}): WalletResult<{ plaintext: Uint8Array }>;

export declare function brc2CreateHmac(options: {
  securityLevel: 0 | 1 | 2;
  protocolName: string;
  keyId: string;
  counterparty?: 'self' | 'anyone' | Uint8Array;
  data: Uint8Array | string;
  privateKey: Uint8Array;
}): WalletResult<{ hmac: Uint8Array }>;

export declare function brc2VerifyHmac(options: {
  securityLevel: 0 | 1 | 2;
  protocolName: string;
  keyId: string;
  counterparty?: 'self' | 'anyone' | Uint8Array;
  data: Uint8Array | string;
  hmac: Uint8Array;
  privateKey: Uint8Array;
}): WalletResult<{ valid: true }>;

export declare function brc77Sign(options: {
  signerPriv: Uint8Array;
  verifierPub?: Uint8Array | null;
  keyId: Uint8Array;
  message: Uint8Array | string;
}): WalletResult<{ envelope: Uint8Array }>;

export declare function brc77Verify(
  envelope: Uint8Array,
  message: Uint8Array | string,
  recipientPriv?: Uint8Array | null,
): WalletResult<{ signerPub: Uint8Array }>;

export declare function brc78Encrypt(options: {
  senderPriv: Uint8Array;
  recipientPub: Uint8Array;
  keyId: Uint8Array;
  iv: Uint8Array;
  plaintext: Uint8Array | string;
}): WalletResult<{ envelope: Uint8Array }>;

export declare function brc78Decrypt(
  envelope: Uint8Array,
  recipientPriv: Uint8Array,
): WalletResult<{ senderPub: Uint8Array; plaintext: Uint8Array }>;

export interface InputSpend {
  inputIndex: number;
  unlockingScript: Uint8Array;
  sequenceNumber?: number | null;
}

export type InternalizeSpec =
  | {
      outputIndex: number;
      protocol: 'wallet payment' | 'wallet-payment';
      derivationPrefix: string;
      derivationSuffix: string;
      senderIdentityKey: Uint8Array;
    }
  | {
      outputIndex: number;
      protocol: 'basket insertion' | 'basket-insertion';
      basket: Uint8Array | string;
      customInstructions?: Uint8Array | string | null;
      tags?: Array<Uint8Array | string>;
    };

export interface OutputQueryRow {
  txid: Uint8Array;
  vout: number;
  basket: Uint8Array | string;
  tags?: Array<Uint8Array | string>;
  satoshis: bigint;
  spendable?: boolean;
  createdAt?: bigint;
}

export declare function encodeCreatePayload(args: {
  noSend?: boolean;
  sources?: SourceOutput[];
  reserved?: Outpoint[];
  newOutputs?: DraftOutputSpec[];
  /** Applied to the draft in Bend before it is stored. Final signing verifies all inputs. */
  initialSpends?: InputSpend[];
  sendWith?: Uint8Array[];
}): Uint8Array;

export declare function encodeSignPayload(args: {
  noSend?: boolean;
  spends?: InputSpend[];
  sendWith?: Uint8Array[];
}): Uint8Array;

export declare function encodeInternalizeSpecs(specs: InternalizeSpec[]): Uint8Array;

export declare function encodeListOutputsQuery(args: {
  permission?: 'authorized' | 'prompt-required' | 'denied';
  tagMode?: 'any' | 'all';
  limit?: number;
  /** -1 starts newest-first, -2 skips the newest. Defaults to 0 (oldest first). */
  offset?: number;
  basket?: Uint8Array | string | null;
  tags?: Array<Uint8Array | string>;
  rows?: OutputQueryRow[];
}): Uint8Array;

export declare function createAction(request: {
  state: Uint8Array | Partial<WalletWorkingSet>;
  reference: Uint8Array | string;
  draftTx: Uint8Array;
  sources?: SourceOutput[];
  reserved?: Outpoint[];
  newOutputs?: DraftOutputSpec[];
  /** Applied to the draft in Bend before it is stored. Final signing verifies all inputs. */
  initialSpends?: InputSpend[];
  inputBeef?: Uint8Array | null;
  /** For canonicalHeaders, Bend derives reservations from proven draft inputs. Omit sources and reserved. */
  spv?: Partial<SpvOptions> & { canonicalHeaders?: CanonicalHeader[] };
  noSend?: boolean;
  sendWith?: Uint8Array[];
}): WalletResult<{
  nextStateBytes: Uint8Array;
  nextState: WalletWorkingSet;
  events: AdapterEvent[];
}>;

export declare function signAction(request: {
  state: Uint8Array | Partial<WalletWorkingSet>;
  reference: Uint8Array | string;
  spends: InputSpend[];
  spv?: Partial<SpvOptions>;
  noSend?: boolean;
  sendWith?: Uint8Array[];
}): WalletResult<{
  txid: Uint8Array;
  fee: bigint;
  signedTx: Uint8Array;
  nextStateBytes: Uint8Array;
  nextState: WalletWorkingSet;
  events: AdapterEvent[];
}>;

export declare function abortAction(
  state: Uint8Array | Partial<WalletWorkingSet>,
  reference: Uint8Array | string,
): WalletResult<{
  nextStateBytes: Uint8Array;
  nextState: WalletWorkingSet;
}>;

/** Apply a host-authorized basket removal. TXID bytes use internal order. */
export declare function relinquishOutput(request: {
  state: Uint8Array | Partial<WalletWorkingSet>;
  basket: string | Uint8Array;
  txid: Uint8Array;
  vout: number;
}): WalletResult<{
  nextStateBytes: Uint8Array;
  nextState: WalletWorkingSet;
}>;

export declare function internalizeAction(request: {
  state: Uint8Array | Partial<WalletWorkingSet>;
  atomicBeef: Uint8Array;
  walletPriv: Uint8Array;
  outputs: InternalizeSpec[];
  spv: WalletSpvOptions;
}): WalletResult<{
  txid: Uint8Array;
  nextStateBytes: Uint8Array;
  nextState: WalletWorkingSet;
  events: AdapterEvent[];
}>;

export declare function pageBeef(request: {
  rows: Array<Pick<OutputQueryRow, 'txid' | 'vout' | 'satoshis'>>;
  beef: Uint8Array;
  spv: WalletSpvOptions;
}): WalletResult<{ beef: Uint8Array }>;

/** Use createAction.nextStateBytes immediately. Encode the binary reference as base64 at the application boundary. */
export declare function signableTransaction(request: {
  state: Uint8Array;
  inputBeef: Uint8Array;
  spv: WalletSpvOptions;
}): WalletResult<{ signableTransaction: { reference: Uint8Array; tx: Uint8Array } }>;

/** Construct Atomic BEEF. Verify separately before accepting a signed payment. */
export declare function actionBeef(request: {
  rawTx: Uint8Array;
  inputBeef: Uint8Array;
  spv: WalletSpvOptions;
}): WalletResult<{ tx: Uint8Array }>;

export declare function atomicSubject(atomicBeef: Uint8Array): WalletResult<{ rawTx: Uint8Array }>;

/** BRC-155 ingestion evidence supplied by the host after internalize:
 * 0 = verification failed, 1 = persistence failed, 2 = internalized durably. */
export type ReceiveIngestion = 0 | 1 | 2;
export declare function receiveDiscover(request: {
  state: Uint8Array;
  index: bigint;
  outpoint: Uint8Array;
  ingestion: ReceiveIngestion;
}): WalletResult<{ state: Uint8Array }>;
export declare function receiveAdopt(request: {
  candidate: Uint8Array;
  live: Uint8Array;
  saved: boolean;
}): WalletResult<{ state: Uint8Array }>;
export declare function receiveAllocate(state: Uint8Array): WalletResult<
  { exhausted: true } | { exhausted: false; index: bigint; state: Uint8Array }
>;
export declare function receiveUnsee(request: {
  state: Uint8Array;
  index: bigint;
  outpoint: Uint8Array;
}): WalletResult<{ state: Uint8Array }>;

/** DSV1/EVT1 wire marshalling for the BRC-155 delivery lane (ops 61-62).
 * Returns null on invalid structured input. Decisions stay in Bend. */
export declare function discoverySourceBytes(request: {
  sourceId: Uint8Array;
  generation: bigint;
  nextCursor: bigint;
  seenOutpoints?: Uint8Array[];
}): Uint8Array | null;
export declare function deliveredEventBytes(request: {
  sourceId: Uint8Array;
  generation: bigint;
  cursor: bigint;
  outpoint: Uint8Array;
  satoshis: bigint;
}): Uint8Array | null;
export type ReceiveDecision =
  | { status: 'ok'; decision: 'accept' }
  | { status: 'ok'; decision: 'skip-duplicate' }
  | { status: 'ok'; decision: 'reject'; reason: 'malformed-event' | 'source-mismatch' | 'old-generation' | 'unknown-generation' | 'behind-cursor' };
export declare function receiveDecide(request: {
  state: Uint8Array;
  event: Uint8Array;
}): ReceiveDecision | { status: string };
export declare function receiveFinish(request: {
  state: Uint8Array;
  event: Uint8Array;
  ingestion: ReceiveIngestion;
}): WalletResult<{ state: Uint8Array }>;
export declare function receivePrune(request: {
  state: Uint8Array;
  staleFlags: Uint8Array;
  fundedFlags: Uint8Array;
  ingestion: ReceiveIngestion;
}): WalletResult<{ state: Uint8Array }>;
export declare function receiveDeepResurrect(request: {
  state: Uint8Array;
  index: bigint;
  funded: boolean;
  ingestion: ReceiveIngestion;
}): WalletResult<{ state: Uint8Array }>;
export declare function receiveRecover(request: {
  state: Uint8Array;
  force: boolean;
  counter: bigint;
  count: number;
}): WalletResult<{ recovered: true; state: Uint8Array } | { recovered: false }>;

/** GAP1 wire helpers and the incremental BRC-155 gap-completion decision
 * (op 69). `gapProgressBytes` returns null on invalid structured input;
 * `decodeGapProgress` throws on malformed/truncated/trailing bytes and on
 * non-canonical fields (unknown tag, stopped with misses/gapLimit set, or
 * scanning with misses >= gapLimit). `receiveGap` folds the supplied
 * observations and returns either resumable progress (a partial scan is
 * never published) or the final decision; the compiled bridge rejects the
 * same non-canonical frames. */
export declare function gapProgressBytes(request: {
  done?: boolean;
  cursor: bigint;
  misses?: number;
  gapLimit?: number;
  hits?: bigint[];
}): Uint8Array | null;
export declare function decodeGapProgress(bytes: Uint8Array): {
  done: boolean;
  cursor: bigint;
  misses: number;
  gapLimit: number;
  hits: bigint[];
};
export declare function gapObservationBytes(
  observations: Array<'empty' | 'activity' | 'unavailable' | 0 | 1 | 2>
): Uint8Array | null;
export declare function receiveGap(request: {
  state: Uint8Array;
  force: boolean;
  progress: Uint8Array;
  gapLimit?: number;
  observations: Uint8Array;
  frontier: bigint;
}): WalletResult<
  | { decision: 'incomplete'; progress: Uint8Array }
  | { decision: 'recovered'; state: Uint8Array }
  | { decision: 'refused' }
>;

/** RCV1 receipt-state marshalling (pure wire codec; decisions stay in Bend).
 * `receiptStateBytes` returns null on invalid structured input;
 * `decodeReceiptState` throws on malformed/truncated/trailing bytes. */
export interface ReceiptEntry {
  index: bigint;
  active: boolean;
  seen: Uint8Array[];
}
export declare function receiptStateBytes(request: {
  nextIndex: bigint;
  entries: ReceiptEntry[];
}): Uint8Array | null;
export declare function decodeReceiptState(bytes: Uint8Array): {
  nextIndex: bigint;
  entries: ReceiptEntry[];
};
export declare function listActions(request: {
  permission: 'authorized' | 'prompt-required' | 'denied';
  labels?: string[];
  labelQueryMode?: 'any' | 'all';
  limit?: number;
  offset?: number;
  includeLabels?: false;
  rows: Array<{ txid: Uint8Array; satoshis: bigint; labels: string[]; createdAtMs?: bigint | null; reference?: Uint8Array }>;
}): WalletResult<{ total: number; rows: Array<{ txid: Uint8Array }> }>;
/**
 * BRC-153 labels listing (op-50 mode bit 2): each row may carry its stable
 * `reference` bytes. Selected rows return exactly one wallet-authored
 * `reference <lowercase hex>` label; a selected row without supplied
 * reference bytes fails the whole call with status 'missing-reference'
 * (bridge code 42). Unselected incomplete rows are unaffected.
 */
export declare function listActions(request: {
  permission: 'authorized' | 'prompt-required' | 'denied';
  labels?: string[];
  labelQueryMode?: 'any' | 'all';
  limit?: number;
  offset?: number;
  includeLabels: true;
  rows: Array<{ txid: Uint8Array; satoshis: bigint; labels: string[]; createdAtMs?: bigint | null; reference?: Uint8Array }>;
}): WalletResult<{ total: number; rows: Array<{ txid: Uint8Array; labels: string[] }> }>};

export declare function listOutputs(request: {
  permission?: 'authorized' | 'prompt-required' | 'denied';
  tagMode?: 'any' | 'all';
  limit?: number;
  /** -1 starts newest-first, -2 skips the newest. Defaults to 0 (oldest first). */
  offset?: number;
  basket?: Uint8Array | string | null;
  tags?: Array<Uint8Array | string>;
  rows: OutputQueryRow[];
}): WalletResult<{
  total: number;
  satoshis: bigint;
  rows: Array<{
    txid: Uint8Array;
    vout: number;
    basket: Uint8Array;
    tags: Uint8Array[];
    satoshis: bigint;
    spendable: boolean;
    createdAt: bigint;
  }>;
}>;

/** Release an explicitly named batch of ordinary BRC-100 noSend transactions. */
export declare function releaseHeldActions(request: {
  state: Uint8Array | Partial<WalletWorkingSet>;
  txids: Uint8Array[];
}): WalletResult<{ nextStateBytes: Uint8Array; nextState: WalletWorkingSet }>;

export declare function observeMined(request: {
  state: WalletWorkingSet | Uint8Array;
  atomicBeef: Uint8Array;
  spv: Omit<SpvOptions, 'anchor' | 'baseHeight' | 'headers'> & {
    canonicalHeaders: CanonicalHeader[];
  };
}): WalletChainStateResult;

export declare function reconcileChain(request: {
  state: WalletWorkingSet | Uint8Array;
  tipHeight: bigint;
  canonicalHeaders: CanonicalHeader[];
}): WalletChainStateResult;

export type WalletChainStateResult =
  | { status: 'ok'; nextStateBytes: Uint8Array; nextState: WalletWorkingSet }
  | { status: Exclude<WalletErrorStatus, 'ok'> };

export declare function balanceBreakdown(state: WalletWorkingSet | Uint8Array, basket?: Uint8Array | string | null):
  | { status: 'ok'; confirmed: bigint; pending: bigint }
  | { status: Exclude<WalletErrorStatus, 'ok'> };

export interface ProtectedPaymentTerms {
  label: string;
  now: bigint;
  height: bigint;
  amount: bigint;
  satPerKb: number;
  dustFloor: bigint;
  recipientScript: Uint8Array;
  reclaimScript: Uint8Array;
}
export type ProtectedPaymentDirective = 'hold' | 'submit-reclaim' | 'root-won' | 'reclaim-won' | 'other-won' | 'anchor-released';
export type ProtectedPaymentTransition = WalletResult<{
  directive: ProtectedPaymentDirective;
  nextStateBytes: Uint8Array;
  recordBytes: Uint8Array;
}>;
export interface ProtectedCallerInput extends Outpoint {
  unlockingSize: number;
}

export declare function quoteProtectedPayment(request: ProtectedPaymentTerms & {
  callerInputs: ProtectedCallerInput[];
  state: WalletWorkingSet | Uint8Array;
  beef: Uint8Array;
  spv: Extract<WalletSpvOptions, { canonicalHeaders: unknown }>;
}): WalletResult<{ anchorSatoshis: bigint; reclaimSatoshis: bigint; callerSatoshis: bigint }>;
export declare function quoteProtectedPayment(request: ProtectedPaymentTerms):
  WalletResult<{ anchorSatoshis: bigint; reclaimSatoshis: bigint }>;
export declare function sealProtectedPayment(request: ProtectedPaymentTerms & {
  state: WalletWorkingSet | Uint8Array;
  accepted: boolean;
  anchor: Outpoint;
  anchorScript: Uint8Array;
  rootTx: Uint8Array;
  reclaimTx: Uint8Array;
  beef: Uint8Array;
  spv: Extract<WalletSpvOptions, { canonicalHeaders: unknown }>;
}): ProtectedPaymentTransition;
export declare function advanceProtectedPayment(request: {
  state: WalletWorkingSet | Uint8Array;
  recordBytes: Uint8Array;
  now: bigint;
  height: bigint;
  observation?: 'unknown' | 'anchor-unspent' | 'root-accepted' | 'publication-rejected';
  revoke?: boolean;
}): ProtectedPaymentTransition;
export declare function decodeProtectedPayment(recordBytes: Uint8Array): {
  phase: 'active' | 'revoking' | 'root-observed' | 'signable' | 'cancelling' | 'cancelled' | 'publishing';
  mode: 'timestamp' | 'blockheight';
  deadline: bigint;
  anchor: Outpoint;
  rootTx: Uint8Array;
  reclaimTx: Uint8Array;
  signedSizeBudget?: number;
};

export declare function prepareProtectedPayment(
  request: Parameters<typeof sealProtectedPayment>[0] | (
    Omit<Parameters<typeof sealProtectedPayment>[0], 'rootTx'> & { callerInputs: ProtectedCallerInput[] }
  ),
): ProtectedPaymentTransition;
export interface ProtectedSigningContext {
  state: WalletWorkingSet | Uint8Array;
  recordBytes: Uint8Array;
  now: bigint;
  height: bigint;
}
export declare function canSignProtectedPayment(request: ProtectedSigningContext): WalletResult<Record<never, never>>;
export declare function beginProtectedPublication(request: ProtectedSigningContext & {
  txid: Uint8Array;
  consent: boolean;
}): ProtectedPaymentTransition;
export interface ProtectedTokenAdmission { point: Outpoint; asset: Outpoint }
export declare function describeProtectedTokens(request: { beef: Uint8Array; points: Outpoint[] }):
  WalletResult<{ tokens: Array<ProtectedTokenAdmission & { units: bigint }> }>;
export declare function planProtectedBatch(request: Omit<ProtectedSigningContext, 'recordBytes'> & {
  rootRecords: Uint8Array[];
  children: Uint8Array[];
  requested: Uint8Array[];
  beef: Uint8Array;
  tokenAdmissions?: ProtectedTokenAdmission[];
  spv: Extract<WalletSpvOptions, { canonicalHeaders: unknown }>;
}): WalletResult<{ members: Array<{ txid: Uint8Array; roots: Uint8Array[] }> }>;
export interface ForeignProtectedRoot {
  rootTx: Uint8Array;
  txid: Uint8Array;
  anchor: Outpoint;
  network: 'mainnet' | 'testnet';
  mode: 'timestamp' | 'blockheight' | 'never';
  deadline: bigint;
  statementBytes: Uint8Array;
  signer: Uint8Array;
  trustedSigner: Uint8Array;
  signature: Uint8Array;
  accepted: boolean;
}
export interface ProtectedDeliveryGraph {
  network: 'mainnet' | 'testnet';
  roots: ForeignProtectedRoot[];
  ancestors: Uint8Array[];
}
export declare function planProtectedDelivery(request: ProtectedDeliveryGraph & {
  local?: { state: WalletWorkingSet | Uint8Array; rootRecords: Uint8Array[] };
  children: Uint8Array[];
  requested: Uint8Array[];
  beef: Uint8Array;
  tokenAdmissions?: ProtectedTokenAdmission[];
  now: bigint;
  height: bigint;
  spv: Extract<WalletSpvOptions, { canonicalHeaders: unknown }>;
}): WalletResult<{ members: Array<{ txid: Uint8Array; roots: Uint8Array[] }> }>;
export declare function planProtectedChildSigning(request: {
  state: WalletWorkingSet | Uint8Array;
  rootRecords: Uint8Array[];
  children: Uint8Array[];
  draftTx: Uint8Array;
  heldScript: Uint8Array;
  delivery?: ProtectedDeliveryGraph;
  beef: Uint8Array;
  tokenAdmissions?: ProtectedTokenAdmission[];
  now: bigint;
  height: bigint;
  spv: Extract<WalletSpvOptions, { canonicalHeaders: unknown }>;
  noSend?: true;
  sendWith?: [];
} & ({ commitment?: never; spends?: never } | { commitment: Uint8Array; spends: InputSpend[] })): WalletResult<{
  commitment: Uint8Array;
  signedTx: Uint8Array;
  sources: Array<{ satoshis: bigint; lockingScript: Uint8Array }>;
  rootIds: Uint8Array[];
}>;
export declare function protectedLifecycleMessage(request: {
  state: WalletWorkingSet | Uint8Array;
  recordBytes: Uint8Array;
  network: 'mainnet' | 'testnet';
} & ({ signer?: never; signature?: never } | { signer: Uint8Array; signature: Uint8Array })): WalletResult<{ message: Uint8Array }>;
export declare function mergeProtectedPayment(request: {
  state: WalletWorkingSet | Uint8Array;
  recordBytes?: Uint8Array;
  peerState: WalletWorkingSet | Uint8Array;
  peerRecordBytes: Uint8Array;
  revokePending?: boolean;
}): WalletResult<{ nextStateBytes: Uint8Array; recordBytes: Uint8Array; revokePending: boolean }>;
export type ProtectedSubmissionState = 'queued' | 'uncertain' | 'accepted' | 'rejected' | 'expired';
export type ProtectedPublisherKind = 'root' | 'reclaim' | 'child';
export declare function protectedPublisherFence(request: {
  state?: Uint8Array;
  txid: Uint8Array;
  ticket: Uint8Array;
  action: 'claim' | 'accept' | 'reject' | 'mined' | 'retry';
  kind: ProtectedPublisherKind;
  chain?: { height: bigint; blockId: Uint8Array; detachedId?: Uint8Array };
}): WalletResult<{
  granted: boolean;
  state: Uint8Array;
  attempt?: { kind: ProtectedPublisherKind; txid: Uint8Array; ticket: Uint8Array };
  mined?: { txid: Uint8Array; height: bigint; blockId: Uint8Array };
}>;
export declare function mergeProtectedIntent(request: {
  localId: Uint8Array;
  local?: ProtectedSubmissionState[];
  peerId: Uint8Array;
  peer: ProtectedSubmissionState[];
}): WalletResult<{ results: ProtectedSubmissionState[] }>;
export declare function completeProtectedPayment(request: ProtectedSigningContext & {
  beef: Uint8Array;
  spv: Extract<WalletSpvOptions, { canonicalHeaders: unknown }>;
} & ({ unlockingScript: Uint8Array } | { spends: InputSpend[]; noSend?: true; sendWith?: [] })): ProtectedPaymentTransition;

/** Trusted fixed-deploy BRC-207 operations. See CAPABILITIES.md. */
export function color207(fields: readonly Uint8Array[]): WalletResult<{ bytes: Uint8Array }>;

/** Decode and canonically re-encode a BRC-100 Wallet Wire request frame (all 28 call codes). */
export declare function walletWire100Request(frame: Uint8Array): WalletResult<{
  callCode: number;
  originator: string;
  canonical: Uint8Array;
}>;

/** Decode and canonically re-encode a BRC-100 Wallet Wire response frame (success or error). */
export declare function walletWire100Response(request: {
  callCode: number;
  frame: Uint8Array;
  extSpendable?: boolean;
  isBalance?: boolean;
}): WalletResult<{
  errorCode: number;
  canonical: Uint8Array;
}>;

/** BRC-116 / BRC-73 pure-Bend permission evaluator, manifest parser & security scan (OP 75). */
export declare const brc116: {
  evaluate(request: Record<string, unknown>): WalletResult<{
    decision: 'authorized' | 'denied' | 'prompt-required' | 'unknown-extension';
    route: 'none' | 'renewal' | 'pact' | 'peer-grouped' | 'grouped' | 'individual';
    reason: string;
    missingProtocols: string[];
    spentLedger: Array<{ originator: string; satoshis: bigint }>;
    rawReply: Uint8Array;
  }>;
  parseManifest(input: string | Record<string, unknown>): {
    namespace: 'metanet' | 'babbage' | null;
    deprecatedNamespace: boolean;
    warnings: string[];
    manifest: Record<string, unknown> | null;
  };
  scanManifestDescriptions(rawManifest: Record<string, unknown>): string[];
  validateManifestUrl(originator: string, urlString: string): { ok: boolean; reason?: string; normalizedOriginator?: string };
  encodeEvaluateFields(request: Record<string, unknown>): Uint8Array[];
  decodeEvaluateReply(bytes: Uint8Array): {
    decision: string;
    route: string;
    reason: string;
    missingProtocols: string[];
    spentLedger: Array<{ originator: string; satoshis: bigint }>;
  };
};

/** BRC-69 / BRC-72 / BRC-94 / BRC-97 pure-Bend key linkage provers & verifiers (OP 76). */
export declare const linkage: {
  revealSpecific(options: {
    proverPriv: Uint8Array | string;
    counterparty: Uint8Array | string;
    verifier: Uint8Array | string;
    securityLevel: 0 | 1 | 2;
    protocolName: string;
    keyId: string;
    ivLinkage: Uint8Array | string;
    ivProof: Uint8Array | string;
  }): WalletResult<{
    prover: string;
    verifier: string;
    counterparty: string;
    protocolID: [0 | 1 | 2, string];
    keyID: string;
    encryptedLinkage: Uint8Array;
    encryptedLinkageProof: Uint8Array;
    proofType: number;
  }>;
  decryptSpecific(options: {
    verifierPriv: Uint8Array | string;
    prover: Uint8Array | string;
    counterparty: Uint8Array | string;
    verifier: Uint8Array | string;
    securityLevel: 0 | 1 | 2;
    protocolName: string;
    keyId: string;
    encryptedLinkage: Uint8Array | number[];
    encryptedLinkageProof: Uint8Array | number[];
  }): WalletResult<{
    prover: string;
    counterparty: string;
    offset: Uint8Array;
    proofType: number;
    invoice: string;
  }>;
  revealCounterparty(options: {
    proverPriv: Uint8Array | string;
    counterparty: Uint8Array | string;
    verifier: Uint8Array | string;
    revelationTime: string;
    nonceR: Uint8Array | string;
    ivLinkage: Uint8Array | string;
    ivProof: Uint8Array | string;
  }): WalletResult<{
    prover: string;
    verifier: string;
    counterparty: string;
    revelationTime: string;
    encryptedLinkage: Uint8Array;
    encryptedLinkageProof: Uint8Array;
  }>;
  decryptCounterparty(options: {
    verifierPriv: Uint8Array | string;
    prover: Uint8Array | string;
    counterparty: Uint8Array | string;
    verifier: Uint8Array | string;
    revelationTime: string;
    encryptedLinkage: Uint8Array | number[];
    encryptedLinkageProof: Uint8Array | number[];
  }): WalletResult<{
    prover: string;
    counterparty: string;
    sharedSecret: string;
    challenge: string;
  }>;
  deriveChildPublicFromOffset(options: {
    offset: Uint8Array | string;
    targetPub: Uint8Array | string;
  }): WalletResult<{
    publicKey: string;
    publicKeyBytes: Uint8Array;
  }>;
  encryptCounterpartyPayload72(options: {
    proverPriv: Uint8Array | string;
    counterparty: Uint8Array | string;
    verifier: Uint8Array | string;
    revelationTime: string;
    ivLinkage: Uint8Array | string;
  }): WalletResult<{
    type: 'counterparty-revelation';
    prover: string;
    verifier: string;
    counterparty: string;
    revelationTime: string;
    encryptedLinkage: Uint8Array;
  }>;
  decryptCounterpartyPayload72(options: {
    verifierPriv: Uint8Array | string;
    prover: Uint8Array | string;
    counterparty: Uint8Array | string;
    verifier: Uint8Array | string;
    revelationTime: string;
    encryptedLinkage: Uint8Array | number[];
  }): WalletResult<{
    prover: string;
    counterparty: string;
    sharedSecret: string;
    sharedSecretBytes: Uint8Array;
    verifiedProof: false;
  }>;
  encryptSpecificPayload72(options: {
    proverPriv: Uint8Array | string;
    counterparty: Uint8Array | string;
    verifier: Uint8Array | string;
    securityLevel: 0 | 1 | 2;
    protocolName: string;
    keyId: string;
    ivLinkage: Uint8Array | string;
  }): WalletResult<{
    type: 'specific-revelation';
    prover: string;
    verifier: string;
    counterparty: string;
    protocolID: [0 | 1 | 2, string];
    keyID: string;
    encryptedLinkage: Uint8Array;
  }>;
  decryptSpecificPayload72(options: {
    verifierPriv: Uint8Array | string;
    prover: Uint8Array | string;
    counterparty: Uint8Array | string;
    verifier: Uint8Array | string;
    securityLevel: 0 | 1 | 2;
    protocolName: string;
    keyId: string;
    encryptedLinkage: Uint8Array | number[];
  }): WalletResult<{
    prover: string;
    counterparty: string;
    offset: Uint8Array;
    invoice: string;
    verifiedProof: false;
  }>;
  deriveBrc2KeyFromRootSecret(options: {
    sharedSecret: Uint8Array | string;
    prover: Uint8Array | string;
    counterparty: Uint8Array | string;
    invoice: Uint8Array | string;
  }): WalletResult<{
    symmetricKey: string;
    symmetricKeyBytes: Uint8Array;
  }>;
  deriveOffsetFromSharedSecret(options: {
    sharedSecret: Uint8Array | string;
    invoice: Uint8Array | string;
  }): WalletResult<{
    offset: Uint8Array;
    offsetHex: string;
  }>;
  schnorrProve(options: {
    proverPriv: Uint8Array | string;
    counterparty: Uint8Array | string;
    nonceR: Uint8Array | string;
  }): WalletResult<{
    prover: string;
    sharedSecret: string;
    sharedSecretBytes: Uint8Array;
    r: string;
    sPrime: string;
    z: string;
    proofBytes: Uint8Array;
  }>;
  schnorrVerify(options: {
    prover: Uint8Array | string;
    counterparty: Uint8Array | string;
    sharedSecret: Uint8Array | string;
    proof: Uint8Array | number[] | string;
  }): WalletResult<{
    prover: string;
    counterparty: string;
    sharedSecret: string;
    challenge: string;
    verifiedProof: true;
  }>;
  parseSpecificProofEnvelope(envelope: Uint8Array | number[] | string): WalletResult<{
    proofType: 0;
    verifiedProof: false;
  }>;
  parseCounterpartyProof(proof: Uint8Array | number[] | string): WalletResult<{
    r: string;
    sPrime: string;
    z: string;
    zRaw: Uint8Array;
  }>;
};

/** Full 28-method BRC-100 Wallet Wire binary transceiver backed by Bend OP 54. */
export declare const brc100Wire: {
  METHODS: readonly (string | null)[];
  encodeRequest(methodOrCode: string | number, args?: Record<string, unknown>, originator?: string): WalletResult<{
    callCode: number;
    originator: string;
    frame: Uint8Array;
  }>;
  decodeRequest(frame: Uint8Array): WalletResult<{
    callCode: number;
    method: string;
    originator: string;
    args: Record<string, unknown>;
    extSpendable: boolean;
    isBalance: boolean;
  }>;
  encodeResponse(methodOrCode: string | number, result?: Record<string, unknown>, opts?: {
    extSpendable?: boolean;
    isBalance?: boolean;
    error?: { code?: number; message?: string; description?: string; stack?: string };
  }): WalletResult<{
    errorCode: number;
    frame: Uint8Array;
  }>;
  decodeResponse(methodOrCode: string | number, frame: Uint8Array, opts?: {
    extSpendable?: boolean;
    isBalance?: boolean;
  }): WalletResult<{
    errorCode: number;
    result?: Record<string, unknown>;
    error?: { isError: true; status: 'error'; code: number; message: string; description: string; stack?: string };
  }>;
  encodeErrorResponse(callCode: number, code: number, message: string, stack?: string): WalletResult<{
    errorCode: number;
    frame: Uint8Array;
  }>;
  dispatchWireFrame(frame: Uint8Array, walletImpl: Record<string, (...args: unknown[]) => unknown>): Promise<Uint8Array>;
  createWireClient(transmit: (frame: Uint8Array) => Promise<Uint8Array> | Uint8Array, defaultOriginator?: string): Record<string, (args?: Record<string, unknown>, originator?: string) => Promise<Record<string, unknown>>>;
};
