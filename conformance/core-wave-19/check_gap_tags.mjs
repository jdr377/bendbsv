import assert from 'node:assert/strict';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const wallet = await import(pathToFileURL(resolve(process.argv[2], 'js/esm/wallet.mjs')));
const state = wallet.receiptStateBytes({ nextIndex: 0n, entries: [] });
const step = (progress, observations) => wallet.receiveGap({
  state, force: false, progress, gapLimit: 3, observations: Uint8Array.from(observations), frontier: 0n,
});
const first = step(new Uint8Array(), [0]);
assert.equal(first.decision, 'incomplete');
assert.equal(first.progress[4], 0);
assert.equal(step(first.progress, []).decision, 'incomplete');
assert.equal(step(first.progress, [0, 0]).decision, 'recovered');

for (const tag of [2, 255, 1]) {
  const progress = first.progress.slice();
  progress[4] = tag;
  // Tag 1 is defined, but this scanning frame retains misses=1 and limit=3.
  if (tag !== 1) assert.throws(() => wallet.decodeGapProgress(progress), /invalid GAP1 tag/);
  const reply = step(progress, []);
  const ok = reply.status === 'bad-argument' && !('decision' in reply) &&
             !('state' in reply) && !('progress' in reply);
  console.log(ok ? 'PASS' : 'FAIL', 'gap-noncanonical-tag-' + tag, reply.status, reply.decision ?? '-');
  if (!ok) process.exitCode = 1;
}
