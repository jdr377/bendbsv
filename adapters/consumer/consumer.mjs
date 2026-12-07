import core from './consumer_core.mjs';

export const ABI_VERSION = 1;
export const limits = Object.freeze({
  rawBytes: 8192, receiptBytes: 8192, headers: 128, sequences: 1024, scriptWork: 4096,
});
export const scriptFlags = Object.freeze({
  forkId: 1, chronicle: 2, nullfail: 4, lowS: 8, nullDummy: 16, ignoreChronicle: 32,
});

const statuses = [
  'ok', 'bad-argument', 'bad-byte', 'truncated', 'trailing', 'non-minimal', 'too-long',
  'unsupported', 'no-output', 'invalid-receipt', 'untrusted-anchor', 'missing-finality-context',
  'missing-spend-evidence', 'subject-fee-not-positive', 'payment-terms-mismatch',
  'script-invalid', 'missing-dependency', 'resource-limit', 'fee-below-policy',
];
const failed = (code) => ({ status: statuses[code] });
const runtimeFailed = () => ({ status: 'runtime-failed' });
const isBytes = (value, width) => value instanceof Uint8Array
  && !(value.buffer instanceof SharedArrayBuffer)
  && (width === undefined || value.length === width);
const isU32 = (value) => Number.isInteger(value) && value >= 0 && value <= 0xffffffff;
const isU64 = (value) => typeof value === 'bigint' && value >= 0n && value <= 0xffffffffffffffffn;

function list(items, map) {
  let tail = { $: 'Nil' };
  for (let i = items.length - 1; i >= 0; --i) {
    tail = { $: 'Con', head: map ? map(items[i]) : items[i], tail };
  }
  return tail;
}

function run(fields, amountField) {
  try {
    let value = core.consumer_eval(list(fields, (field) => list(field)));
    if (value.$ !== 'Con') return runtimeFailed();
    const code = value.head;
    value = value.tail;
    if (code !== 0) {
      const receipt = amountField === 'subjectFeeLE';
      const allowed = code === 1 || code === 7 || code === 17
        || (receipt ? code >= 9 && code <= 18 : code >= 2 && code <= 8);
      return allowed && value.$ === 'Nil' ? failed(code) : runtimeFailed();
    }
    const bytes = new Uint8Array(40);
    for (let i = 0; i < bytes.length; ++i) {
      if (value.$ !== 'Con' || !isU32(value.head) || value.head > 255) return runtimeFailed();
      bytes[i] = value.head;
      value = value.tail;
    }
    if (value.$ !== 'Nil') return runtimeFailed();
    return { status: 'ok', txid: bytes.slice(0, 32), [amountField]: bytes.slice(32) };
  } catch {
    return runtimeFailed();
  }
}

export function inspectRawTx(raw) {
  if (!isBytes(raw)) return failed(1);
  if (raw.length > limits.rawBytes) return failed(17);
  return run([raw], 'amountLE');
}

function u64Bytes(word) {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, word, true);
  return out;
}

export function verifyReceipt(bytes, options) {
  if (!isBytes(bytes) || !options || typeof options !== 'object') return failed(1);
  const { mode, baseHeight, anchor = null, headers, flags, scriptWork, minimumFee,
    finality = null, terms = null } = options;
  const locktime = terms?.locktime ?? 0;
  const sequences = terms?.sequences ?? null;
  if ((mode !== 'beef' && mode !== 'atomic') || !isU64(baseHeight)
      || (anchor !== null && (!isU64(anchor.height) || !isBytes(anchor.id, 32)))
      || !Array.isArray(headers) || !isU32(flags) || flags > 63
      || !isU32(scriptWork) || !isU64(minimumFee)
      || (finality !== null && (!isU64(finality.height) || !isU64(finality.medianTimePast)))
      || (terms !== null && typeof terms !== 'object') || !isU32(locktime)
      || (sequences !== null && !Array.isArray(sequences))) return failed(1);
  if (bytes.length > limits.receiptBytes || headers.length > limits.headers
      || (sequences !== null && sequences.length > limits.sequences)
      || scriptWork > limits.scriptWork) return failed(17);

  // Iteration also checks sparse arrays. Bend lists copy all wire inputs.
  for (const header of headers) if (!isBytes(header, 80)) return failed(1);
  if (sequences !== null) {
    for (const sequence of sequences) if (!isU32(sequence)) return failed(1);
  }
  const meta = new Uint8Array(11);
  meta.set([Number(mode === 'atomic'), Number(anchor !== null), Number(finality !== null),
    Number(sequences !== null), flags]);
  const metaView = new DataView(meta.buffer);
  metaView.setUint16(5, scriptWork, true);
  metaView.setUint32(7, locktime, true);
  const sequenceBytes = new Uint8Array((sequences?.length ?? 0) * 4);
  const sequenceView = new DataView(sequenceBytes.buffer);
  sequences?.forEach((sequence, i) => sequenceView.setUint32(i * 4, sequence, true));
  return run([
    bytes, meta, u64Bytes(baseHeight), u64Bytes(anchor?.height ?? 0n),
    anchor?.id ?? new Uint8Array(32), u64Bytes(minimumFee), u64Bytes(finality?.height ?? 0n),
    u64Bytes(finality?.medianTimePast ?? 0n), sequenceBytes, ...headers,
  ], 'subjectFeeLE');
}
