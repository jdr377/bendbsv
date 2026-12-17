#!/usr/bin/env node
// Audit-only counterexample for the Sweep 13 lock adoption window. This does
// not modify the implementation: it schedules the real _acquire/_recoverStale
// code so that a recoverer that read a stale owner before P acquired renames
// P's fresh lock, and Q acquires before P records its held inode.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { fileURLToPath } from 'node:url';
import { FileCasStore } from '../index.mjs';

const SELF = fileURLToPath(import.meta.url);
const sleep = () => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5);
const waitFor = (file, label) => {
  const limit = Date.now() + 30000;
  while (!fs.existsSync(file)) {
    if (Date.now() > limit) throw new Error('timeout waiting for ' + (label || file));
    sleep();
  }
};
const realStat = fs.statSync.bind(fs);
const realRename = fs.renameSync.bind(fs);


async function child(dir, file) {
  const store = new FileCasStore(file);
  const lockPath = file + '.lock';
  let intercept = true;
  fs.statSync = (target, ...rest) => {
    if (intercept && String(target) === lockPath) {
      intercept = false;
      fs.writeFileSync(path.join(dir, 'p-linked'), '1');
      waitFor(path.join(dir, 'q-held'));
    }
    return realStat(target, ...rest);
  };
  const originalWrite = store._atomicWrite.bind(store);
  let paused = false;
  store._atomicWrite = (record) => {
    if (!paused) {
      paused = true;
      fs.writeFileSync(path.join(dir, 'p-write'), '1');
      waitFor(path.join(dir, 'parent-written'));
    }
    return originalWrite(record);
  };
  const before = store.load();
  const version = store.commitCas(before.version, before.stateBytes, [], { writer: 'P' });
  console.log(`P committed ${version}`);
}

async function parent(dir, file) {
  const seed = new FileCasStore(file);
  const lockPath = file + '.lock';
  // A prior owner that is provably dead: the recoverer's stale decision is
  // made from this record before P recovers and acquires.
  const dead = spawn(process.execPath, ['-e', 'process.exit(0)']);
  await once(dead, 'exit');
  fs.writeFileSync(lockPath, JSON.stringify({
    schema: 1, pid: dead.pid, hostname: os.hostname(), bootId: null,
    startTime: '0', nonce: 'stale-owner', createdAt: new Date().toISOString(),
  }));

  const p = spawn(process.execPath, [SELF, 'child', dir, file], { stdio: ['ignore', 'pipe', 'pipe'] });
  let pOut = '';
  p.stdout.on('data', (chunk) => { pOut += chunk; });
  p.stderr.on('data', (chunk) => { pOut += chunk; });
  const pDone = once(p, 'exit');

  const recoverer = new FileCasStore(file);
  const q = new FileCasStore(file);
  let hooked = false;
  fs.renameSync = (from, to, ...rest) => {
    if (!hooked && String(from) === lockPath) {
      hooked = true;
      // P recovers the stale record and links its own complete lock.
      waitFor(path.join(dir, 'p-linked'));
      const result = realRename(from, to, ...rest);
      // Q acquires while P is paused between link and stat.
      q._acquire();
      fs.writeFileSync(path.join(dir, 'q-held'), '1');
      return result;
    }
    return realRename(from, to, ...rest);
  };
  let recovererError = null;
  try {
    recoverer._acquire();
  } catch (error) {
    recovererError = error?.code || error?.name;
  } finally {
    fs.renameSync = realRename;
  }
  waitFor(path.join(dir, 'p-write'));
  // Q commits version 1 while P already holds the version-0 document it read.
  const qVersion = q.commitCas(0, q.load().stateBytes, [], { writer: 'Q' });
  fs.writeFileSync(path.join(dir, 'parent-written'), '1');
  const [pCode] = await pDone;
  q._release();
  const final = seed.load();
  console.log(`Q committed ${qVersion}`);
  console.log(`recoverer refused ${recovererError}`);
  console.log(`child exit ${pCode} output ${JSON.stringify(pOut.trim())}`);
  console.log(`durable version ${final.version} writer ${final.metadata?.writer}`);
  if (pCode === 0 && /P committed 1/.test(pOut) && qVersion === 1 && final.version === 1 &&
      final.metadata?.writer === 'P') {
    process.exitCode = 1;
    console.log('COUNTEREXAMPLE both writers acknowledged version 1, Q update lost');
  } else {
    throw new Error('Historical schedule inconclusive');
  }
}

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bendbsv-inode-audit-'));
const file = path.join(dir, 'wallet.json');
try {
  if (process.argv[2] === 'child') {
    await child(process.argv[3], process.argv[4]);
  } else {
    await parent(dir, file);
  }
} finally {
  fs.rmSync(dir, { recursive: true, force: true });
}
