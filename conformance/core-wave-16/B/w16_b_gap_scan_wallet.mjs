#!/usr/bin/env node
// Sweep 16 lane B (Prompt B completion): the ACTUAL wallet gap-scan loop, not
// only the pure stop rule. Runs recoverFromChain with a synthetic indexer:
//   * funded indices separated by misses are all visited,
//   * a funded index resets the consecutive-empty count,
//   * the loop stops exactly after gapLimit consecutive misses,
//   * the fallback persists the full scanned range (empties included) and
//     credits nothing without proof,
//   * onProgress is awaited before each index and a throwing callback does not
//     abort the mutation,
//   * an explicit counter scans exactly 0..N-1, and a non-empty wallet is
//     refused without force / rebuilt with force,
//   * the next allocation uses the recovered counter.
//
// Run from the staged wallet root: node test/w16_b_gap_scan_wallet.mjs
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  WalletRuntime, FileCasStore, createLocalKeyProvider,
} from '../index.mjs';

const IDENTITY_PRIV = Uint8Array.from(Buffer.from('00'.repeat(31) + '65', 'hex'));
const failures = [];
function check(id, fn, detail = '') {
  try {
    fn();
    console.log(`PASS ${id}${detail ? ' ' + detail : ''}`);
  } catch (error) {
    failures.push(id);
    console.log(`FAIL ${id} ${error.message}`);
  }
}
const makeRuntime = (store) => new WalletRuntime({
  approval: { authorize: async () => 'authorized' },
  store,
  keys: createLocalKeyProvider({ identityPriv: IDENTITY_PRIV }),
  chain: {
    requiresFundingEvidence: true,
    async getSpvOptions() { throw new Error('no deposit in this lane'); },
    async getInputBeef() { return null; },
    rememberAtomicBeef() {},
  },
});

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'w16-b-gap-wallet-'));
try {
  // --- absent counter: the wallet drives the gap scan -------------------
  {
    const store = new FileCasStore(path.join(dir, 'gap.cas.json'));
    const runtime = makeRuntime(store);
    const funded = new Set([0, 2, 5]);
    const progress = [];
    let threw = false;
    const indexer = {
      async getUtxosByScriptHash(address) {
        // Synthesize a row only for funded receive indices; the address text
        // is the only identity the wallet passes to the scan port.
        const index = progress.at(-1);
        if (index === undefined) return [];
        return funded.has(index.index) && index.role === 'receive'
          ? [{ txidHex: 'aa'.repeat(32), vout: 0 }] : [];
      },
    };
    const result = await runtime.recoverFromChain({
      chainIndexer: indexer,
      proofSource: { async getRawTx() { return null; }, async getMerklePath() { return null; } },
      headerStore: {},
      gapLimit: 3,
      onProgress: async ({ role, index }) => {
        progress.push({ role, index });
        if (!threw) { threw = true; throw new Error('throwing progress callback'); }
      },
    });
    const receiveIndices = progress.filter((row) => row.role === 'receive').map((row) => row.index);
    check('gap-wallet-scans-through-misses', () => {
      assert.deepEqual(receiveIndices, [0, 1, 2, 3, 4, 5, 6, 7, 8],
        'funded 0,2,5 reset the run; stop after three consecutive misses');
    });
    check('gap-wallet-throwing-progress-does-not-abort', () => assert.equal(threw, true));
    check('gap-wallet-credits-nothing-without-proof', () => {
      assert.deepEqual(result.recoveredOutputs, []);
      assert.equal(result.balanceSatoshis, 0n);
    });
    const registry = (await runtime.getDerivationRegistry());
    check('gap-wallet-persists-full-scanned-range', () => {
      assert.equal(registry.nextReceiveIndex, 6, 'last funded index + 1');
      assert.deepEqual(registry.receiveEntries.map((e) => e.index), [0, 1, 2, 3, 4, 5]);
      assert.ok(registry.receiveEntries.every((e) => e.status === 'active' && e.seen.length === 0));
    });
    const allocated = await runtime.createReceiveAddress({});
    check('gap-wallet-next-allocation', () => assert.equal(allocated.index, 6));
  }

  // --- explicit counter: exact 0..N-1, empties retained ------------------
  {
    const store = new FileCasStore(path.join(dir, 'full.cas.json'));
    const runtime = makeRuntime(store);
    const progress = [];
    await runtime.recoverFromChain({
      chainIndexer: { async getUtxosByScriptHash() { return []; } },
      proofSource: {},
      headerStore: {},
      highestReceiveIndex: 4,
      highestChangeIndex: 0,
      onProgress: ({ role, index }) => { if (role === 'receive') progress.push(index); },
    });
    check('full-wallet-scans-exactly-counter', () => assert.deepEqual(progress, [0, 1, 2, 3]));
    const registry = await runtime.getDerivationRegistry();
    check('full-wallet-retains-empty-entries', () => {
      assert.equal(registry.nextReceiveIndex, 4);
      assert.deepEqual(registry.receiveEntries.map((e) => e.index), [0, 1, 2, 3]);
    });

    // --- non-empty refusal and force -----------------------------------
    let refused = null;
    try {
      await runtime.recoverFromChain({
        chainIndexer: { async getUtxosByScriptHash() { return []; } },
        proofSource: {}, headerStore: {}, highestReceiveIndex: 1,
      });
    } catch (error) { refused = error; }
    check('wallet-recover-refuses-nonempty', () => {
      assert.ok(refused);
      assert.match(String(refused.code ?? refused.message), /invalid-transition/);
    });
    const forced = await runtime.recoverFromChain({
      chainIndexer: { async getUtxosByScriptHash() { return []; } },
      proofSource: {}, headerStore: {}, highestReceiveIndex: 1, force: true,
    });
    check('wallet-recover-force-rebuilds', () => {
      assert.deepEqual(forced.recoveredOutputs, []);
    });
    const afterForce = await runtime.getDerivationRegistry();
    check('wallet-recover-force-range', () => {
      assert.equal(afterForce.nextReceiveIndex, 1);
      assert.deepEqual(afterForce.receiveEntries.map((e) => e.index), [0]);
    });
  }
} finally {
  fs.rmSync(dir, { recursive: true, force: true });
}

if (failures.length) {
  console.log(`W16_B_WALLET_FAIL ${failures.join(',')}`);
  process.exit(1);
}
console.log('W16_B_GAP_WALLET_OK funded-separated reset exact-stop progress-defensive '
  + 'no-credit full-range force next-allocation');
