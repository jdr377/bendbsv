// Track-local JS caller for Wave-6 Track C (C06), following the conventions
// of adapters/consumer/consumer.mjs: the Bend core is imported as ESM, byte
// fields cross as Bend lists, the reply is a status byte plus payload, and
// status codes map to named error classes.
// Usage: node consumer.mjs <esm-artifact> <cases.json>
// cases.json: [{id, mode, hex} | {id, mode, bytes:[<ints 0..256>]}]
// Prints "<id>|<lowercase hex of the full Bend reply>" per case.
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const FRAME_STATUSES = [
  'ok', 'bad-argument', 'bad-byte', 'truncated-header', 'trailing',
  'bad-magic', 'bad-frame-version', 'bad-reserved', 'truncated-payload',
  'resource-limit', 'txid-mismatch', 'bad-payload',
];

function list(items, map) {
  let tail = { $: 'Nil' };
  for (let i = items.length - 1; i >= 0; --i) {
    tail = { $: 'Con', head: map ? map(items[i]) : items[i], tail };
  }
  return tail;
}

function drainBytes(node) {
  const out = [];
  let cur = node;
  while (cur.$ === 'Con') {
    if (!Number.isInteger(cur.head) || cur.head < 0 || cur.head > 255) {
      throw new Error('non-byte in Bend reply');
    }
    out.push(cur.head);
    cur = cur.tail;
  }
  if (cur.$ !== 'Nil') throw new Error('malformed Bend reply list');
  return Uint8Array.from(out);
}

// The checked operation, wrapped in consumer conventions: a decoded frame is
// {status:'ok', txid, declaredLen, leftover, payload}; encode answers the
// framed bytes; failures are {status:<named error class>} with no payload.
export function inspectTxFrame(core, frame, { stream = false } = {}) {
  const reply = drainBytes(core.frame_eval(list([[stream ? 1 : 0], Array.from(frame)],
    (field) => list(field))));
  if (reply[0] !== 0) return { status: FRAME_STATUSES[reply[0]] ?? 'runtime-failed' };
  const view = new DataView(reply.buffer, reply.byteOffset, reply.byteLength);
  const declaredLen = view.getUint32(33, false);
  const leftoverLen = view.getUint32(37, false);
  const leftover = reply.slice(41, 41 + leftoverLen);
  const payload = reply.slice(41 + leftoverLen);
  if (payload.length !== declaredLen) throw new Error('envelope payload length mismatch');
  return { status: 'ok', txid: reply.slice(1, 33), declaredLen, leftover, payload };
}

export function encodeTxFrameRaw(core, payload) {
  const reply = drainBytes(core.frame_eval(list([[2], Array.from(payload)],
    (field) => list(field))));
  if (reply[0] !== 0) return { status: FRAME_STATUSES[reply[0]] ?? 'runtime-failed' };
  return { status: 'ok', frame: reply.slice(1) };
}

const [artifactPath, casesPath] = process.argv.slice(2);
if (!artifactPath || !casesPath) {
  console.error('usage: node consumer.mjs <esm-artifact> <cases.json>');
  process.exit(2);
}
const core = (await import(pathToFileURL(artifactPath).href)).default;
if (!core || typeof core.frame_eval !== 'function') {
  console.error('artifact does not export frame_eval');
  process.exit(2);
}
const cases = JSON.parse(readFileSync(casesPath, 'utf8'));
for (const c of cases) {
  const bytes = c.bytes ?? Array.from(Buffer.from(c.hex ?? '', 'hex'));
  const reply = drainBytes(core.frame_eval(list([[c.mode], bytes], (f) => list(f))));
  console.log(`${c.id}|${Buffer.from(reply).toString('hex')}`);
}
