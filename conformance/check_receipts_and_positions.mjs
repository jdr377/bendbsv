import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { join, relative, resolve } from 'node:path'
import { tkqrCases } from './fixtures/airgap/tkqr1.mjs'
import { execFileSync, spawnSync } from 'node:child_process'
import { isDeepStrictEqual } from 'node:util'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { releaseEvidenceCases, purchaseDeliveryCases } from './fixtures/overlay-sessions/release_evidence.mjs'
import { capabilityDiscoveryCases } from './fixtures/overlay-sessions/capability_discovery.mjs'
import { authorDocumentCases } from './fixtures/overlay-sessions/author_document.mjs'
import { authenticatedSessionCases } from './fixtures/overlay-sessions/authenticated_sessions.mjs'
import { collectionCases } from './fixtures/overlay-sessions/verified_collection.mjs'
import { lookupCases } from './fixtures/overlay-core/verified_lookup.mjs'
import { discoveryCases } from './fixtures/overlay-adverts/verified_discovery.mjs'
import { basmCases } from './fixtures/overlay-sync/verified_basm.mjs'
import { fundingCases } from './fixtures/private-overlays/verified_funding.mjs'
import { keyValueCases } from './fixtures/resolution/verified_kv.mjs'
import { stepLookupCases } from './fixtures/live-services/verified_step_lookup.mjs'
import { evictionAdvertisementCases } from './fixtures/live-services/verified_eviction_advertisement.mjs'
import { authenticatedEvictionCases, evictionResultCases } from './fixtures/live-services/authenticated_eviction_request.mjs'
import { manifestCases } from './fixtures/live-services/verified_manifest.mjs'
import { evictionSpendCases } from './fixtures/live-services/verified_eviction_spend.mjs'
import { linkageCases } from './fixtures/linkage/verified_claims.mjs'
import { badPrivacyCases } from './fixtures/key-protocols/bad_privacy.mjs'
import { linkedDerivationCases } from './fixtures/key-protocols/linked_derivation.mjs'
import { walletCryptoCases } from './fixtures/wallet-crypto/real_crypto.mjs'
import { cases as receipts } from './fixtures/app-compute/signed_receipt.mjs'
import { subjectCases } from './fixtures/subject-evidence/verified_attachments.mjs'
import { openingCases } from './fixtures/timed-reveal/pointer_opening.mjs'
import { releaseCases } from './fixtures/timed-reveal/holder_release.mjs'
import { topicStateCases } from './fixtures/overlay-transitions/topic_state.mjs'
import { cases as positions } from './fixtures/overlay-transitions/live_positions.mjs'
import { cases as consentSteps } from './fixtures/documents/consent_steps.mjs'
import { signingOrderCases } from './fixtures/documents/signing_order.mjs'
import { notaryCases } from './fixtures/documents/notary_spv.mjs'
import { ancestryCases } from './fixtures/graph-sync/ancestry.mjs'
import { cases as minedOutputs } from './fixtures/graph-sync/mined_output.mjs'
import { layoutCases } from './fixtures/state-machines/layout.mjs'
import { operatorCases } from './fixtures/state-machines/operator.mjs'
import { cases as history } from './fixtures/state-machines/event_chain.mjs'
import { largeBase64Cases, largeHashCases, largeRawCases, largeScriptHashCases } from './fixtures/large_protocol_evidence.mjs'
import { largeTransactionCases } from './fixtures/large_transaction_serialization.mjs'
import { vaultHoldingCases } from './fixtures/vaults/verified_holding.mjs'
import { descriptorCases } from './fixtures/vaults/authenticated_descriptor.mjs'
import { deviceLoginCases } from './fixtures/vaults/authenticated_device_login.mjs'
import { shareTransport, thresholdCases } from './fixtures/recovery/threshold.mjs'
import { recoveryByteCases } from './fixtures/recovery/verified_recovery.mjs'
import { lifecycleCases } from './fixtures/spend-policy/verified_lifecycle.mjs'
import { prefundingCases } from './fixtures/spend-policy/verified_prefunding.mjs'
import { outputFactCases } from './fixtures/spend-policy/output_facts.mjs'
import { signedPolicyCases } from './fixtures/spend-policy/signed_policy.mjs'
import { allowanceFundingCases } from './fixtures/spend-policy/allowance_funding.mjs'
import { brc39Cases } from './fixtures/outpoint-metadata/authenticated_backup.mjs'
import { brc36Cases } from './fixtures/outpoint-metadata/verified_outpoint.mjs'
import { voucherCases } from './fixtures/onboarding/verified_voucher.mjs'
import { choiceAndCollectibleCases } from './fixtures/onboarding/verified_choice_and_collectible.mjs'
import { appProvenanceCases } from './fixtures/app-provenance/signed_canary.mjs'
import { lchCases } from './fixtures/licensed-content/verified_lch.mjs'
import { gateCases } from './fixtures/licensed-content/verified_gates.mjs'
import { outputKnowledgeCases } from './fixtures/output-knowledge/verified_knowledge.mjs'
import { legacyAuthCases } from './fixtures/legacy-auth/verified_legacy_auth.mjs'
import { messagesCases } from './fixtures/messages/verified_messages.mjs'
import { certificatesCases } from './fixtures/certificates/verified_certificates.mjs'
import { authCases } from './fixtures/auth/verified_auth.mjs'
import { multicastControlCases } from './fixtures/multicast-control/verified_control.mjs'
import { multicastAnchorsCases } from './fixtures/multicast-anchors/verified_anchors.mjs'
import { multicastDataCases } from './fixtures/multicast-data/verified_data.mjs'
import { multicastFragmentsCases } from './fixtures/multicast-fragments/verified_fragments.mjs'
import { relayCases } from './fixtures/relay/verified_relay.mjs'
import { blockFramesCases } from './fixtures/block-frames/verified_block_frames.mjs'
import { txEnvelopesCases } from './fixtures/tx-envelopes/verified_tx_envelopes.mjs'
import { legacyMerkleCases } from './fixtures/legacy-merkle/verified_legacy_merkle.mjs'
import { asmCases } from './fixtures/asm/verified_asm.mjs'
import { basicCases } from './fixtures/basic/verified_basic.mjs'
import { commandsCases } from './fixtures/commands/verified_commands.mjs'
import { mediaCases } from './fixtures/media/verified_media.mjs'

import { actionBoundaryCases } from './fixtures/actions/byte_boundaries.mjs'
import { basketBoundaryCases } from './fixtures/baskets/byte_boundaries.mjs'
import { featureBoundaryCases } from './fixtures/features/byte_boundaries.mjs'
import { labelBoundaryCases } from './fixtures/labels/byte_boundaries.mjs'
import { moduleBoundaryCases } from './fixtures/modules/byte_boundaries.mjs'
import { permissionBoundaryCases } from './fixtures/permissions/byte_boundaries.mjs'
import { promptBoundaryCases } from './fixtures/prompt-errors/byte_boundaries.mjs'
import { receiveDiscoveryBoundaryCases } from './fixtures/receive-discovery/byte_boundaries.mjs'
import { substrateBoundaryCases } from './fixtures/substrates/byte_boundaries.mjs'
import { walletAssetBoundaryCases } from './fixtures/wallet-assets/byte_boundaries.mjs'
import { walletDiscoveryBoundaryCases } from './fixtures/wallet-discovery/byte_boundaries.mjs'

function list(values) {
  return Array.from(values).reduceRight((tail, head) => ({ $: 'Con', head, tail }), { $: 'Nil' })
}

function items(xs) {
  const values = []
  while (xs.$ === 'Con') {
    values.push(xs.head)
    xs = xs.tail
  }
  if (xs.$ !== 'Nil') throw Error('malformed Bend list')
  return values
}

function u64(n) {
  return { $: 'U64', lo: n >>> 0, hi: Math.floor(n / 2 ** 32) }
}

const suites = {
  airgap: { cases: tkqrCases, controls: ['tkqr-integrity', 'tkqr-collect-102'], count: 23 },
  spend_policy: {
    cases: (bend, api) => [...lifecycleCases(bend, api), ...prefundingCases(bend, api), ...outputFactCases(bend, api), ...signedPolicyCases(bend, api), ...allowanceFundingCases(bend, api)],
    controls: ['lifecycle-published-framing-never', 'lifecycle-high-s', 'lifecycle-noncanonical-even-signed', 'lifecycle-signed-wrong-anchor-index', 'prefunding-atomic-v2', 'prefunding-mined-singleton', 'prefunding-untrusted-chain', 'outputs-vector-c-multisig', 'outputs-nonzero-bare-return', 'outputs-count-precedes-decode', 'envelope-published-a', 'envelope-unicode-and-dest-normalization', 'envelope-tampered-nonce', 'allowance-funding-atomic-v2', 'allowance-funding-agent-cannot-revoke'],
    count: 107,
  },
  recovery: { cases: (b, api) => [...recoveryByteCases(b, api), ...thresholdCases(b, api)], controls: ['threshold-dealer', 'threshold-wrong-tag', 'threshold-tampered-y', 'threshold-brc157-12word-roundtrip', 'entropy-rejects-order', 'mnemonic-pinned-import', 'shares-rejects-tampered-reconstruction', 'mnemonic-pinned-replay-fallback'], count: 52 },
  vaults: { cases: (bend, api) => [...vaultHoldingCases(bend, api), ...descriptorCases(bend, api), ...deviceLoginCases(bend, api)],
    controls: ['holder-signed-record', 'release-signed-request', 'release-signed-accept', 'release-accept-tampered-bound-nonce', 'descriptor-published-v3Profiles', 'descriptor-mutated-field', 'device-login-identifier', 'device-login-cross-operation'], count: 61 },
  actions: { cases: actionBoundaryCases, controls: ['actions-internalize-note-nonbyte'], count: 13 },
  baskets: { cases: basketBoundaryCases, controls: ['baskets-deletion-type-nonbyte'], count: 6 },
  features: { cases: featureBoundaryCases, controls: ['features-registry-publisher-nonbyte', 'features-full-version', 'features-version-encoding'], count: 9 },
  labels: { cases: labelBoundaryCases, controls: ['labels-brc114-exact-endpoints', 'labels-id-nonbyte'], count: 9 },
  modules: { cases: moduleBoundaryCases, controls: ['modules-extension-nonbyte'], count: 2 },
  permissions: { cases: permissionBoundaryCases, controls: ['permissions-admin-field-nonbyte', 'permissions-incomplete-pact', 'permissions-monthly-over', 'permissions-denied-peer-level-one', 'permissions-p-protocol-level0-denied', 'permissions-admin-basket-denied', 'permissions-default-basket-denied', 'permissions-whitelist-rejects-self'], count: 20 },
  prompt_errors: { cases: promptBoundaryCases, controls: ['prompt-errors-extension-nonbyte'], count: 3 },
  receive_discovery: { cases: receiveDiscoveryBoundaryCases, controls: ['receive-discovery-nonbyte-outpoint', 'delivery-storage-failure', 'discovery-retry-credit-once', 'discovery-replay', 'discovery-rediscover', 'discovery-unsee-pruned-resurrects', 'discovery-unsee-pruned-absent-stays-pruned'], count: 23 },
  substrates: { cases: substrateBoundaryCases, controls: ['substrates-surrogate-echo'], count: 3 },
  wallet_assets: { cases: walletAssetBoundaryCases, controls: ['wallet-assets-profile-nonbyte', 'wallet-assets-aggregate', 'wallet-assets-descriptor'], count: 14 },
  wallet_discovery: { cases: walletDiscoveryBoundaryCases, controls: ['wallet-discovery-browser-origin-nonbyte'], count: 6 },
  live_services: { cases: (bend, api) => [...stepLookupCases(bend, api), ...evictionSpendCases(bend, api), ...evictionAdvertisementCases(bend, api), ...authenticatedEvictionCases(bend, api), ...evictionResultCases(bend, api), ...manifestCases(bend, api)], controls: ['step-lookup-shared-compact-beef', 'step-lookup-reject-duplicate-result', 'eviction-spend-v2', 'eviction-advertisement-owner-alternate-proof', 'eviction-request-signed', 'eviction-request-duplicate-key', 'eviction-request-larger-proof', 'manifest-vector-a', 'eviction-result-signed'], count: 176 },
  large_hash: { entry: 'pkgs/primitives/hash.bend', cases: largeHashCases, controls: ['large-hash-sha256'], count: 7 },
  large_script_hash: { entry: 'pkgs/primitives/hash_extra.bend', cases: largeScriptHashCases, controls: ['large-script-sha1'], count: 2 },
  onboarding: {
    cases: (bend, api) => [...voucherCases(bend, api), ...choiceAndCollectibleCases(bend, api)],
    controls: ['voucher-derive-endian-index', 'voucher-funding-exact-cost', 'voucher-funding-wrong-subject', 'brc300-commitment-0', 'brc300-offer-sig-valid', 'brc300-receipt-sig-valid', 'brc300-retention-sig-flipped-bit', 'brc210-score-digest-valid'],
    count: 101,
  },
  app_provenance: { cases: appProvenanceCases, controls: ['canary-tv7-script', 'canary-tv7-high-s', 'canary-unicode-exact', 'canary-trusted-time-expired', 'canary-version-beyond-u64'], count: 50 },
  licensed_content: {
    cases: (bend, api) => [...lchCases(bend, api), ...gateCases(bend, api)],
    controls: ['lch-frame-inline-valid', 'lch-signed-offer-anyone-valid', 'lch-segment-2-final-open', 'lch-segment-reordered-rejected', 'lch-brc78-grant-valid', 'brc198-covenant-settlement-valid', 'brc190-manifest-published-sha256', 'brc190-decimal-029999999999999998-fails-03', 'brc190-holding-bidirectional-valid', 'brc190-burn-op-false-return-valid'],
    count: 92,
  },
  output_knowledge: {
    cases: outputKnowledgeCases,
    controls: ['brc192-packet-anyone-valid', 'brc192-variant-id-v2', 'brc192-output-evidence-v2-valid', 'brc192-spend-evidence-valid', 'brc192-is32-rejects-nonbyte'],
    count: 33,
  },
  outpoint_metadata: {
    cases: (bend, api) => [...brc39Cases(bend, api), ...brc36Cases(bend, api)],
    controls: ['brc39-vector1-authenticated', 'brc39-tag-tampered', 'brc39-reject-aes128-key', 'brc39-reject-aes192-key', 'brc39-header-before-decrypt', 'brc39-iterations-u32max', 'brc39-memory-below-8x-par', 'brc39-iterations-8-auth-fail', 'outpoint-mined-genesis', 'outpoint-subject-mismatch-parent-present', 'outpoint-ancestry-rejects-failed-script', 'brc36-binary-exact-layout-present-script', 'brc36-json-exact-layout-present-script', 'brc36-verify-binary-mutations-rejected', 'brc36-verify-json-mutations-rejected'],
    count: 71,
  },
  large_base64: { entry: 'pkgs/protocols/common.bend', cases: largeBase64Cases, controls: ['large-base64-decode'], count: 7 },
  large_raw: { entry: 'adapters/consumer/bridge.bend', cases: largeRawCases, controls: ['large-raw-txid-and-amount'], count: 4 },
  large_tx: { entry: 'pkgs/transactions/tx_bytes.bend', cases: largeTransactionCases, controls: ['large-tx-script-16000-txid', 'large-tx-many-record-serialize', 'large-tx-tampered-record-txid', 'large-tx-nonbyte'], count: 13 },
  resolution: { cases: keyValueCases, controls: ['kv-global-signed-tagged', 'kv-local-decrypt-one-field', 'kv-lookup-exact-anchored-tuple'], count: 41 },
  private_overlays: { cases: fundingCases, controls: ['funding-exact-output', 'funding-duplicate-mixed-values', 'funding-operation-id-mutated'], count: 29 },
  overlay_sync: { cases: (bend, api) => [...discoveryCases(bend, api), ...basmCases(bend, api)], controls: ['ship-sdk-signed', 'slap-brc88-owner-signed', 'basm-verify-two-leaves', 'basm-json-anchor-verified'], count: 61 },
  overlay_core: { cases: lookupCases, controls: ['lookup-output-beef-v2', 'lookup-compact-wire', 'submit-length-prefixed-v1'], count: 32 },
  overlay_sessions: { cases: (bend, api) => [...authenticatedSessionCases(bend, api), ...collectionCases(bend, api), ...authorDocumentCases(bend, api), ...capabilityDiscoveryCases(bend, api), ...releaseEvidenceCases(bend, api), ...purchaseDeliveryCases(bend, api)], controls: ['authenticated-overlay-request', 'market-delivery-published', 'collect-ranked-output', 'market-lookup-signed-and-spv-verified', 'document-finalization-published-spv', 'capability-pinned-signature', 'capability-number-positive-exponent', 'capability-ipv6-published-base', 'document-proposal-signed-extension', 'processor-acceptance-exact', 'mined-release-exact', 'purchase-delivery-local-signed', 'purchase-delivery-mined-display-ids'], count: 271 },
  linkage: { cases: linkageCases, controls: ['linkage-encrypted-valid', 'linkage-dleq-equation-2'], count: 17 },
  key_protocols: {
    cases: (bend, api) => [...linkedDerivationCases(bend, api), ...badPrivacyCases(bend, api)],
    controls: ['brc84-linked-public', 'brc86-valid'], count: 18,
  },
  wallet_crypto: { cases: walletCryptoCases, controls: ['brc2-published-encrypt', 'brc3-published-verify', 'brc3-no-seek'], count: 16 },
  legacy_auth: {
    cases: legacyAuthCases,
    controls: [
      'brc31-identity-off-curve-rejected',
      'brc31-initresp-node-signed-valid',
      'brc31-general-node-signed-valid',
      'brc31-initresp-with-valid-cert',
      'brc31-sig-present-rejects-nonbyte',
    ],
    count: 32,
  },
  messages: {
    cases: messagesCases,
    controls: [
      'msg-brc77-anyone-valid',
      'brc369-split-shares-2of2-valid',
      'brc369-ordered-decrypt-valid',
      'brc369-release-open-sdk-word-valid',
      'brc369-payee-divide-21m-bsv-no-overflow',
    ],
    count: 30,
  },
  certificates: {
    cases: certificatesCases,
    controls: [
      'cert-signature-node-signed-valid',
      'cert-signature-reordered-fields-rejected',
      'cert-reveal-verifier-decrypt-valid',
      'cert-binary-roundtrip-valid',
      'cert-policy-wrong-vout',
    ],
    count: 20,
  },
  auth: {
    cases: authCases,
    controls: [
      'brc182-v10-pairwise-site1',
      'brc182-v10-user-to-user-twostep-priv',
      'brc138-node-bodyless-valid',
      'brc138-payload-bound-valid',
      'brc103-initresp-sig-valid',
    ],
    count: 24,
  },
  multicast_control: {
    cases: multicastControlCases,
    controls: ['mc-ctrl-group-idx-12bit', 'mc-ctrl-ipv6-asm-block', 'mc-ctrl-manifest-crc-valid'],
    count: 14,
  },
  multicast_anchors: {
    cases: multicastAnchorsCases,
    controls: ['mc-anch-134-valid', 'mc-anch-135-genesis-pow-valid', 'mc-anch-135-stream-chain-2-ok'],
    count: 14,
  },
  multicast_data: {
    cases: multicastDataCases,
    controls: ['mc-data-124-valid', 'mc-data-128-ef-valid', 'mc-data-142-bundle-txids-valid', 'mc-data-149-record-beefv1-valid'],
    count: 14,
  },
  multicast_fragments: {
    cases: multicastFragmentsCases,
    controls: ['mc-frag-130-reassemble-out-of-order', 'mc-frag-131-block-bump-valid', 'mc-frag-132-hashes-3-odd-merkle-valid', 'mc-frag-132-fullnodes-valid'],
    count: 15,
  },
  relay: {
    cases: relayCases,
    controls: ['relay-phip-rec-sig-all-valid', 'relay-phip-token-full-valid', 'relay-phip-propagate-brc69-valid', 'relay-brc232-delivery-valid'],
    count: 15,
  },
  block_frames: {
    cases: blockFramesCases,
    controls: ['bf-143-subtree-3-placeholder-valid', 'bf-144-block-bump-valid', 'bf-144-genesis-pow-valid'],
    count: 12,
  },
  tx_envelopes: {
    cases: txEnvelopesCases,
    controls: ['txe-brc8-proof-header-valid', 'txe-brc8-proof-bump-valid', 'txe-brc8-nested-ancestry-valid', 'txe-brc13-txo-valid'],
    count: 15,
  },
  legacy_merkle: {
    cases: legacyMerkleCases,
    controls: ['lm-58-verify-hdr4-valid', 'lm-58-verify-genesis-pow-valid', 'lm-71-verify-mpb-valid', 'lm-61-verify-cmp-valid'],
    count: 13,
  },
  asm: {
    cases: asmCases,
    controls: ['asm-encode-p2pkh-valid', 'asm-basm-template-nonbyte-rejected'],
    count: 8,
  },
  basic: {
    cases: basicCases,
    controls: ['basic-decompile-sec6-roundtrip', 'basic-decompile-nonbyte-rejected'],
    count: 6,
  },
  commands: {
    cases: commandsCases,
    controls: ['cmd-utf8-receipt-valid', 'cmd-utf8-nonbyte-rejected'],
    count: 8,
  },
  media: {
    cases: mediaCases,
    controls: ['media-range-bytes-valid', 'media-range-nonbyte-rejected'],
    count: 8,
  },
  subject_evidence: { cases: subjectCases, controls: ['verify-subject', 'verify-s1-signature'], count: 17 },
  timed_reveal: {
    cases: (bend, api) => [...releaseCases(bend, api), ...openingCases(bend, api)],
    controls: ['holder-release', 'open-sealed-pointer'], count: 40,
  },
  graph_sync: {
    cases: (bend, api) => [...minedOutputs(bend, api), ...ancestryCases(bend, api)],
    controls: ['inv-scan-accepted', 'ancestry-two-hops', 'shape-nonbyte-atomic-attachment'], count: 38,
  },
  state_machines: {
    cases: (bend, api) => [...history(bend, api), ...operatorCases(bend, api), ...layoutCases(bend, api)],
    controls: ['two-events', 'driver-advance', 'rewrite-counter'], count: 47,
  },
  app_compute: { cases: receipts, controls: ['signed-receipt'], count: 13 },
  overlay_validate: {
    cases: (bend, api) => [...positions(bend, api), ...topicStateCases(bend, api)],
    controls: ['interleaved-gaps', 'admit-evict-retain'], count: 33,
  },
  documents: {
    cases: (bend, api) => [...consentSteps(bend, api), ...signingOrderCases(bend, api), ...notaryCases(bend, api)],
    controls: ['signed-step', 'same-party-twice', 'notary-full-bump'], count: 73,
  },
}

const CONFORMANCE_DIR = fileURLToPath(new URL('.', import.meta.url))
const REPO_ROOT = resolve(CONFORMANCE_DIR, '..')
const RECEIPTS_CACHE_DIR = join(REPO_ROOT, '.scratch', 'receipts-exec-cache')
const RECEIPTS_CACHE_SCHEMA = 1

function sha256Hex(buf) {
  return createHash('sha256').update(buf).digest('hex')
}

function hashReceiptsInputs() {
  const h = createHash('sha256')
  const selfPath = fileURLToPath(import.meta.url)
  h.update('self\0')
  h.update(readFileSync(selfPath))
  h.update('\0')
  const fixturesRoot = join(CONFORMANCE_DIR, 'fixtures')
  const stack = [fixturesRoot]
  const files = []
  while (stack.length > 0) {
    const dir = stack.pop()
    for (const ent of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, ent.name)
      if (ent.isDirectory()) stack.push(full)
      else if (ent.isFile()) files.push(full)
    }
  }
  files.sort((a, b) => relative(REPO_ROOT, a).replace(/\\/g, '/').localeCompare(relative(REPO_ROOT, b).replace(/\\/g, '/')))
  for (const file of files) {
    h.update(relative(REPO_ROOT, file).replace(/\\/g, '/'))
    h.update('\0')
    h.update(readFileSync(file))
    h.update('\0')
  }
  return h.digest('hex')
}

function receiptsCacheKey(manifest) {
  const keys = Object.keys(manifest).sort()
  const canonical = {}
  for (const k of keys) canonical[k] = manifest[k]
  return sha256Hex(Buffer.from(JSON.stringify(canonical), 'utf8'))
}

function loadReceiptsCache(key, expectedCheck) {
  const file = join(RECEIPTS_CACHE_DIR, `${key}.json`)
  if (!existsSync(file)) return false
  try {
    const data = JSON.parse(readFileSync(file, 'utf8'))
    if (!data || data.schema !== RECEIPTS_CACHE_SCHEMA || data.key !== key || data.pass !== true) {
      return false
    }
    return expectedCheck(data)
  } catch {
    return false
  }
}

function storeReceiptsCache(key, record) {
  mkdirSync(RECEIPTS_CACHE_DIR, { recursive: true })
  const file = join(RECEIPTS_CACHE_DIR, `${key}.json`)
  const tmp = join(RECEIPTS_CACHE_DIR, `.${key}.${process.pid}.tmp`)
  try {
    writeFileSync(tmp, JSON.stringify({ schema: RECEIPTS_CACHE_SCHEMA, key, pass: true, ...record }, null, 2) + '\n', 'utf8')
    renameSync(tmp, file)
  } finally {
    if (existsSync(tmp)) {
      try { unlinkSync(tmp) } catch {}
    }
  }
}

const rawArgs = process.argv.slice(2)
const freshRun = process.env.BSV_FRESH_FIXTURES === '1' || rawArgs.includes('--fresh')
let onlySuite = null
const posArgs = []
for (let i = 0; i < rawArgs.length; i++) {
  if (rawArgs[i] === '--fresh') continue
  if (rawArgs[i] === '--only-suite' && i + 1 < rawArgs.length) {
    onlySuite = rawArgs[++i]
    continue
  }
  posArgs.push(rawArgs[i])
}
const [name, artifact, altered] = posArgs
if (name === 'share-transport') {
  const recovery = (await import(pathToFileURL(artifact))).default
  const qr = (await import(pathToFileURL(altered))).default
  shareTransport(recovery, qr, { list, items })
  console.log('BRC-140 shares passed BRC-225 transport and reconstruction')
} else if (artifact) {
  const bend = (await import(pathToFileURL(artifact))).default
  const rows = suites[name].cases(bend, { list, items, u64 })
  if (['airgap', 'recovery', 'wallet_assets', 'features'].includes(name)) {
    const file = new URL('./fixtures/brc-fortification.jsonl', import.meta.url)
    const pinned = readFileSync(file, 'utf8').trim().split(/\r?\n/).map(JSON.parse)
    const outcomes = new Map(rows.map(([id, , expected]) => [id, expected]))
    for (const row of pinned.filter(row => row.module === name)) {
      if (!isDeepStrictEqual(row.expected, outcomes.get(row.id))) throw Error('stale fixture ' + row.id)
    }
  }
  const ids = new Set(rows.map(([id]) => id))
  if (rows.length !== suites[name].count || ids.size !== rows.length || suites[name].controls.some(id => !ids.has(id))) {
    throw Error('unexpected fixture inventory for ' + name)
  }
  for (const [id, actual, expected] of rows) {
    if (!isDeepStrictEqual(actual, id === altered ? 'altered expectation' : expected)) {
      console.log('FAIL ' + id + ' got ' + JSON.stringify(actual))
      process.exitCode = 1
    }
  }
} else {
  const allSuiteEntries = Object.entries(suites).map(([module, cfg]) => ({
    module,
    count: cfg.count,
    controls: cfg.controls,
    entry: cfg.entry ?? ('pkgs/protocols/' + module + '.bend'),
  }))
  const suiteEntries = onlySuite
    ? allSuiteEntries.filter(s => s.module === onlySuite)
    : allSuiteEntries
  if (onlySuite && suiteEntries.length !== 1) {
    throw Error('unknown suite for --only-suite: ' + onlySuite)
  }
  const uniqueEntries = [...new Set(suiteEntries.map(s => s.entry))]
  const python = process.platform === 'win32' ? 'python' : 'python3'
  const preparedMap = JSON.parse(
    execFileSync(python, ['scripts/conformance.py', '--prepare-artifacts', ...uniqueEntries], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      maxBuffer: 16 * 1024 * 1024,
    })
  )
  const fixturesTreeSha = hashReceiptsInputs()
  const platformTag = `${process.platform}/${process.arch}`
  const compiled = new Map()
  let freshCount = 0
  let cachedCount = 0
  for (const { module, count, controls, entry } of suiteEntries) {
    const plan = preparedMap[entry]
    if (!plan || !plan.artifact || !plan.artifact_sha256 || !plan.source_sha256) {
      throw Error('missing prepared ESM artifact metadata for ' + module + ' (' + entry + ')')
    }
    compiled.set(module, plan)
    const canCache = Boolean(plan.toolchain && plan.toolchain !== 'unknown' && process.version)
    const key = canCache
      ? receiptsCacheKey({
          schema: RECEIPTS_CACHE_SCHEMA,
          kind: 'suite',
          module,
          entry,
          count,
          controls,
          source_sha256: plan.source_sha256,
          artifact_sha256: plan.artifact_sha256,
          toolchain: plan.toolchain,
          node_version: process.version,
          platform: platformTag,
          fixtures_tree_sha256: fixturesTreeSha,
        })
      : null
    if (!freshRun && key && loadReceiptsCache(key, d => d.kind === 'suite' && d.module === module && d.count === count && isDeepStrictEqual(d.controls, controls))) {
      cachedCount++
      console.log(module + ' passed ' + count + ' fixtures and rejected altered expectations for ' + controls.join(', ') + ' [cached]')
      continue
    }
    const command = [fileURLToPath(import.meta.url), module, plan.artifact]
    execFileSync(process.execPath, command, { stdio: 'inherit' })
    for (const control of controls) {
      const negative = spawnSync(process.execPath, [...command, control], { encoding: 'utf8' })
      const lines = negative.stdout.trim().split(/\r?\n/)
      if (negative.status !== 1 || lines.length !== 1 || !lines[0].startsWith('FAIL ' + control + ' got ')) {
        throw Error(module + ' negative control failed outside its expected case\n' + negative.stdout + negative.stderr)
      }
    }
    freshCount++
    if (key) {
      storeReceiptsCache(key, { kind: 'suite', module, entry, count, controls })
    }
    console.log(module + ' passed ' + count + ' fixtures and rejected altered expectations for ' + controls.join(', '))
  }
  if (onlySuite) {
    console.log(`receipts suites: fresh=${freshCount} cached=${cachedCount}`)
    console.log('SINGLE SUITE CHECK PASS')
    process.exit(0)
  }
  const recPlan = compiled.get('recovery')
  const airPlan = compiled.get('airgap')
  const stCanCache = Boolean(recPlan?.toolchain && recPlan.toolchain !== 'unknown' && airPlan?.toolchain === recPlan.toolchain && process.version)
  const stKey = stCanCache
    ? receiptsCacheKey({
        schema: RECEIPTS_CACHE_SCHEMA,
        kind: 'share-transport',
        recovery_source_sha256: recPlan.source_sha256,
        recovery_artifact_sha256: recPlan.artifact_sha256,
        airgap_source_sha256: airPlan.source_sha256,
        airgap_artifact_sha256: airPlan.artifact_sha256,
        toolchain: recPlan.toolchain,
        node_version: process.version,
        platform: platformTag,
        fixtures_tree_sha256: fixturesTreeSha,
      })
    : null
  if (!freshRun && stKey && loadReceiptsCache(stKey, d => d.kind === 'share-transport')) {
    cachedCount++
    console.log('BRC-140 shares passed BRC-225 transport and reconstruction [cached]')
  } else {
    execFileSync(process.execPath, [fileURLToPath(import.meta.url), 'share-transport',
      recPlan.artifact, airPlan.artifact], { stdio: 'inherit' })
    freshCount++
    if (stKey) {
      storeReceiptsCache(stKey, { kind: 'share-transport' })
    }
  }
  console.log(`receipts suites: fresh=${freshCount} cached=${cachedCount}`)
  console.log('PROTOCOL EVIDENCE FIXTURES PASS')
}
