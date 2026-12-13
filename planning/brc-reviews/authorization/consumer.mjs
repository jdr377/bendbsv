import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';
import { join } from 'node:path';

const [esmDir] = process.argv.slice(2);
const wallet = await import(pathToFileURL(join(esmDir, 'wallet.mjs')).href);

const txid = new Uint8Array(32).fill(0xaa);
const outRows = [{
  txid, vout: 0, basket: 'savings', tags: ['t1'], satoshis: 1200n, spendable: true, createdAt: 1n,
}];
const actRows = [{
  txid, satoshis: 4500n, labels: ['pay'],
}];

const loAuth = wallet.listOutputs({ permission: 'authorized', basket: 'savings', rows: outRows });
assert.equal(loAuth.status, 'ok');
assert.equal(loAuth.total, 1);
assert.equal(loAuth.satoshis, 1200n);

const loPrompt = wallet.listOutputs({ permission: 'prompt-required', basket: 'savings', rows: outRows });
assert.equal(loPrompt.status, 'permission-denied');

const loDenied = wallet.listOutputs({ permission: 'denied', basket: 'savings', rows: outRows });
assert.equal(loDenied.status, 'permission-denied');

const laAuth = wallet.listActions({ permission: 'authorized', labels: ['pay'], rows: actRows });
assert.equal(laAuth.status, 'ok');
assert.equal(laAuth.total, 1);

const laPrompt = wallet.listActions({ permission: 'prompt-required', labels: ['pay'], rows: actRows });
assert.equal(laPrompt.status, 'permission-denied');

const laDenied = wallet.listActions({ permission: 'denied', labels: ['pay'], rows: actRows });
assert.equal(laDenied.status, 'permission-denied');

const priv = new Uint8Array(32).fill(0x22);
const brc29Pub = wallet.brc43Derive({
  securityLevel: 2, protocolName: '3241645161d8', keyId: 'p1 s1',
  counterparty: 'self', forSelf: false, wantPrivate: false, privateKey: priv,
});
assert.equal(brc29Pub.status, 'ok');
assert.equal(brc29Pub.publicKey.length, 33);

const brc29Priv = wallet.brc43Derive({
  securityLevel: 2, protocolName: '3241645161d8', keyId: 'p1 s1',
  counterparty: 'self', forSelf: true, wantPrivate: true, privateKey: priv,
});
assert.equal(brc29Priv.status, 'permission-denied');

const appPriv = wallet.brc43Derive({
  securityLevel: 2, protocolName: 'convo', keyId: 'k1',
  counterparty: 'self', forSelf: true, wantPrivate: true, privateKey: priv,
});
assert.equal(appPriv.status, 'ok');
assert.equal(appPriv.privateKey.length, 32);

console.log([
  `list_outputs_authorized=${loAuth.status}:${loAuth.total}:${loAuth.satoshis}`,
  `list_outputs_prompt_required=${loPrompt.status}`,
  `list_outputs_denied=${loDenied.status}`,
  `list_actions_authorized=${laAuth.status}:${laAuth.total}`,
  `list_actions_prompt_required=${laPrompt.status}`,
  `list_actions_denied=${laDenied.status}`,
  `brc44_brc29_public=${brc29Pub.status}`,
  `brc44_brc29_private=${brc29Priv.status}`,
  `brc43_non_brc29_private=${appPriv.status}`,
].join('\n'));
