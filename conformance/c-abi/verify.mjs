import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../..', import.meta.url));
const { default: lib } = await import('../../.scratch/c-abi/library.mjs');
const decode = lib.tx_deserialize_checked || lib['pkgs/transactions/tx_bytes:deserialize_checked'];
const txid = lib.tx_txid || lib['pkgs/transactions/tx_bytes:txid'];
assert.equal(lib.library_version(), 2);

function toList(bytes) {
  let tail = { $: 'Nil' };
  for (let i = bytes.length - 1; i >= 0; i--) {
    tail = { $: 'Con', head: bytes[i], tail };
  }
  return tail;
}

function fromList(list) {
  const bytes = [];
  while (list.$ === 'Con') {
    bytes.push(list.head);
    list = list.tail;
  }
  assert.equal(list.$, 'Nil');
  return Buffer.from(bytes);
}

function rawTx(satoshis) {
  const prefix = '0100000001' + '00'.repeat(32) + 'ffffffff020101ffffffff01';
  const amount = Buffer.alloc(8);
  amount.writeBigUInt64LE(satoshis);
  return prefix + amount.toString('hex') + '015100000000';
}

function hash(bytes) {
  return createHash('sha256').update(bytes).digest();
}

const normal = rawTx(256n);
const wide = rawTx(9007199254740993n);
const cases = [
  { raw: normal, amount: 256n },
  { raw: wide, amount: 9007199254740993n },
  { raw: normal.slice(0, -2), error: 'Truncated', code: 3 },
  { raw: normal + '00', error: 'Trailing', code: 4 },
  { raw: normal.slice(0, 8) + 'fd0100' + normal.slice(10), error: 'NonMinimal', code: 5 },
  { raw: '01000000ff0000000001000000', error: 'TooLong', code: 6 },
];

const args = cases.map(({ raw }) => raw);
const wslDistro = (process.env.BSV_WSL_DISTRO || process.env.BEND_WSL_DISTRO || '').trim();
const wslArgs = wslDistro
  ? ['-d', wslDistro, '--', '.scratch/c-abi/consumer', ...args]
  : ['--', '.scratch/c-abi/consumer', ...args];
const run = process.platform === 'win32'
  ? spawnSync('wsl.exe', wslArgs, { cwd: root, encoding: 'utf8' })
  : spawnSync('.scratch/c-abi/consumer', args, { cwd: root, encoding: 'utf8' });
if (run.error) throw run.error;
assert.equal(run.status, 0, run.stderr);
const observed = run.stdout.trimEnd().split(/\r?\n/u);
assert.equal(observed.length, cases.length);

for (const [index, fixture] of cases.entries()) {
  const raw = Buffer.from(fixture.raw, 'hex');
  const result = decode(toList(raw));
  if (fixture.error) {
    assert.equal(result.$, 'Fail');
    assert.equal(result.error.$.split('.').at(-1), fixture.error);
    assert.equal(observed[index], String(fixture.code));
  } else {
    assert.equal(result.$, 'Done');
    const tx = result.value;
    const amount = fromList(tx.outputs.head.satoshis);
    const digest = fromList(txid(tx));
    assert.deepEqual(digest, hash(hash(raw)));
    assert.equal(amount.readBigUInt64LE(), fixture.amount);
    assert.equal(observed[index], ['0', digest.toString('hex'), amount.toString('hex')].join(':'));
  }
}
console.log('C archive / library.mjs parity: 6/6, 32 repeated C calls per case');
