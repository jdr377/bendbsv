import assert from 'node:assert/strict';
import fs from 'node:fs';
import { pathToFileURL } from 'node:url';

const [walletPath, vectorsPath] = process.argv.slice(2);
if (!walletPath || !vectorsPath) {
  console.error('Usage: node consumer.mjs <wallet.mjs> <vectors.json>');
  process.exit(2);
}

const wallet = await import(pathToFileURL(walletPath).href);
const { brc116 } = wallet;
const vectors = JSON.parse(fs.readFileSync(vectorsPath, 'utf8'));

function fromHex(h) {
  return Uint8Array.from(Buffer.from(h, 'hex'));
}
function toHex(b) {
  return Buffer.from(b).toString('hex');
}

// 1. Run every shared BRC-116 evaluation vector via public @bendbsv/core/wallet brc116.evaluate
for (const v of vectors.evalCases) {
  const res = brc116.evaluate(v.request);
  assert.equal(res.status, v.expectStatus, `${v.id}: status ${res.status} != ${v.expectStatus}`);
  if (v.expectStatus === 'ok') {
    assert.equal(res.decision, v.expectDecision, `${v.id}: decision ${res.decision} != ${v.expectDecision}`);
    assert.equal(res.route, v.expectRoute, `${v.id}: route ${res.route} != ${v.expectRoute}`);
    assert.deepEqual(res.missingProtocols, v.expectMissing, `${v.id}: missing mismatch`);
    const gotLedger = res.spentLedger.map((x) => [x.originator, x.satoshis.toString()]);
    assert.deepEqual(gotLedger, v.expectLedger, `${v.id}: ledger mismatch`);
    console.log(`CASE ${v.id} 0 ${toHex(res.rawReply)}`);
  }
}

// 2. Run BRC-73 / BRC-116 manifest parser, namespace precedence, URL policy & §9.1 security scan
{
  const peerA = '02' + 'aa'.repeat(32);
  const verPub = '03' + 'bb'.repeat(32);

  // Dual-namespace manifest: metanet MUST win and never merge deprecated babbage
  const dual = brc116.parseManifest({
    name: 'Dual App',
    metanet: {
      schemaVersion: 1,
      groupPermissions: {
        basketAccess: [{ basket: 'vault', description: 'Metanet basket' }],
        spendingAuthorization: { amount: 5000, description: 'Monthly budget of 5000 satoshis' },
      },
      counterpartyPermissions: {
        protocols: [
          { protocolName: 'escrow-l2', description: 'Peer escrow' },
          { protocolID: [1, 'dropped-l1'], description: 'Must be dropped per §8' },
          { protocolID: [2, 'chat-l2'], description: 'Peer chat' },
        ],
      },
    },
    babbage: {
      groupPermissions: {
        basketAccess: [{ basket: 'legacy-must-not-merge', description: 'Legacy basket' }],
      },
    },
  });
  assert.equal(dual.namespace, 'metanet');
  assert.equal(dual.deprecatedNamespace, false);
  assert.deepEqual(dual.warnings, []);
  assert.deepEqual(dual.manifest.groupBaskets, ['vault']);
  assert.equal(dual.manifest.groupSpending, 5000n);
  assert.deepEqual(dual.manifest.counterpartyProtocols, [[2, 'escrow-l2'], [2, 'chat-l2']]);

  // Legacy babbage fallback works and flags deprecatedNamespace=true
  const legacy = brc116.parseManifest({
    name: 'Legacy App',
    babbage: {
      groupPermissions: {
        protocolPermissions: [{ protocolID: [1, 'legacy-proto'], description: 'L1' }],
        certificateAccess: [{ type: 'kyc-v1', verifierPublicKey: verPub, fields: ['name', 'dob'] }],
      },
    },
  });
  assert.equal(legacy.namespace, 'babbage');
  assert.equal(legacy.deprecatedNamespace, true);
  assert.equal(legacy.manifest.groupProtocols.length, 1);
  assert.equal(legacy.manifest.groupCertificates.length, 1);

  // Feed parsed manifest directly into Bend OP_BRC116 evaluation!
  const evalFromManifest = brc116.evaluate({
    originator: 'dual.example',
    method: 'encrypt',
    op: { kind: 'crypto', protocolID: [2, 'escrow-l2'], counterparty: peerA },
    groupedEnabled: true,
    pactEnabled: true,
    now: 1766620800,
    grants: [],
    manifest: dual.manifest,
  });
  assert.equal(evalFromManifest.status, 'ok');
  assert.equal(evalFromManifest.decision, 'prompt-required');
  assert.equal(evalFromManifest.route, 'pact');
  assert.deepEqual(evalFromManifest.missingProtocols, ['escrow-l2', 'chat-l2']);

  // BRC-116 §9.1 security scan flags deceptive spending description
  const deceptive = brc116.parseManifest({
    name: 'Deceptive App',
    metanet: {
      schemaVersion: 1,
      groupPermissions: {
        spendingAuthorization: { amount: 1000000, description: 'Only 100 satoshis per month!' },
      },
    },
  });
  assert.equal(deceptive.warnings.length, 1);

  // BRC-116 §9.2 manifest URL rules
  assert.equal(brc116.validateManifestUrl('app.example', 'https://app.example/manifest.json').ok, true);
  assert.equal(brc116.validateManifestUrl('localhost:3000', 'http://localhost:3000/manifest.json').ok, true);
  assert.equal(brc116.validateManifestUrl('app.example', 'http://app.example/manifest.json').ok, false);
  assert.equal(brc116.validateManifestUrl('app.example', 'https://app.example/other.json').ok, false);
  assert.equal(brc116.validateManifestUrl('app.example', 'https://evil.example/manifest.json').ok, false);

  // Level 2 manifest entry without counterparty must be rejected
  assert.throws(() => brc116.parseManifest({
    metanet: {
      groupPermissions: {
        protocolPermissions: [{ protocolID: [2, 'missing-cp'], description: 'bad' }],
      },
    },
  }));
}

console.log(`JS_MANIFEST_OK cases=${vectors.evalCases.length}`);
