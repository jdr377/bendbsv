const enc = new TextEncoder();
const dec = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const limit = 64512;
const OP_BRC116 = 75;
const bad = () => ({ status: 'bad-argument' });

const METHOD_INDEX = {
  createAction: 0,
  signAction: 1,
  abortAction: 2,
  listActions: 3,
  internalizeAction: 4,
  listOutputs: 5,
  relinquishOutput: 6,
  getPublicKey: 7,
  revealCounterpartyKeyLinkage: 8,
  revealSpecificKeyLinkage: 9,
  encrypt: 10,
  decrypt: 11,
  createHmac: 12,
  verifyHmac: 13,
  createSignature: 14,
  verifySignature: 15,
  acquireCertificate: 16,
  listCertificates: 17,
  proveCertificate: 18,
  relinquishCertificate: 19,
  discoverByIdentityKey: 20,
  discoverByAttributes: 21,
  isAuthenticated: 22,
  waitForAuthentication: 23,
  getHeight: 24,
  getHeaderForHeight: 25,
  getNetwork: 26,
  getVersion: 27,
};

const DECISIONS = ['authorized', 'denied', 'prompt-required', 'unknown-extension'];
const ROUTES = ['none', 'renewal', 'pact', 'peer-grouped', 'grouped', 'individual'];
const COMPRESSED_HEX_RE = /^(02|03)[0-9a-fA-F]{64}$/;

const isBytes = (b, size) => b instanceof Uint8Array
  && !(typeof SharedArrayBuffer === 'function' && b.buffer instanceof SharedArrayBuffer)
  && b.length <= limit && (size === undefined || b.length === size);

function join(parts) {
  const len = parts.reduce((n, p) => n + p.length, 0);
  if (len > limit) throw new RangeError('brc116 frame too large');
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function compactSize(n) {
  if (!Number.isInteger(n) || n < 0) throw new TypeError('invalid compactSize');
  if (n < 253) return Uint8Array.of(n);
  if (n <= 65535) return Uint8Array.of(253, n & 255, n >>> 8);
  throw new RangeError('compactSize overflow');
}

function u64le(v) {
  const bi = typeof v === 'bigint' ? v : BigInt(v);
  if (bi < 0n || bi > 0xffffffffffffffffn) throw new RangeError('invalid u64');
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, bi, true);
  return b;
}

function toUtf8(s) {
  if (typeof s === 'string') return enc.encode(s);
  if (isBytes(s)) return s;
  throw new TypeError('expected string or Uint8Array');
}

function hexToBytes(h) {
  if (isBytes(h)) return h;
  if (typeof h !== 'string' || h.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(h)) {
    throw new TypeError('invalid hex');
  }
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i += 1) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function framed(b) {
  if (!isBytes(b)) throw new TypeError('expected bytes');
  return join([compactSize(b.length), b]);
}

function framedList(xs) {
  const arr = xs ?? [];
  if (!Array.isArray(arr)) throw new TypeError('expected array');
  return join([compactSize(arr.length), ...arr.map((x) => framed(toUtf8(x)))]);
}

function resolveMethod(m) {
  if (typeof m === 'number' && Number.isInteger(m) && m >= 0 && m <= 27) return m;
  if (typeof m === 'string' && Object.prototype.hasOwnProperty.call(METHOD_INDEX, m)) return METHOD_INDEX[m];
  throw new TypeError('invalid BRC-100 method');
}

function encodeCounterparty(cp) {
  if (cp === 'self' || (cp && cp.kind === 'self')) return Uint8Array.of(0);
  if (cp === 'anyone' || (cp && cp.kind === 'anyone')) return Uint8Array.of(1);
  if (typeof cp === 'string') return join([Uint8Array.of(2), framed(hexToBytes(cp))]);
  if (isBytes(cp)) return join([Uint8Array.of(2), framed(cp)]);
  if (cp && cp.kind === 'key') return join([Uint8Array.of(2), framed(hexToBytes(cp.key))]);
  throw new TypeError('invalid counterparty');
}

function encodeOp(op) {
  if (!op || typeof op !== 'object') throw new TypeError('invalid operation scope');
  if (op.kind === 'crypto') {
    const level = op.protocolID ? op.protocolID[0] : op.level;
    const name = op.protocolID ? op.protocolID[1] : op.protocolName;
    if (!Number.isInteger(level) || level < 0 || level > 255) throw new TypeError('invalid level');
    return join([Uint8Array.of(0, level), framed(toUtf8(name)), encodeCounterparty(op.counterparty)]);
  }
  if (op.kind === 'basket') return join([Uint8Array.of(1), framed(toUtf8(op.basket))]);
  if (op.kind === 'certificate') {
    const verifier = isBytes(op.verifier) ? op.verifier : hexToBytes(op.verifier);
    return join([Uint8Array.of(2), framed(toUtf8(op.certType)), framed(verifier), framedList(op.fields)]);
  }
  if (op.kind === 'spend') return join([Uint8Array.of(3), u64le(op.satoshis)]);
  if (op.kind === 'status') return Uint8Array.of(4);
  throw new TypeError('unknown operation kind');
}

function encodeScope(sc) {
  if (!sc || typeof sc !== 'object') throw new TypeError('invalid token scope');
  if (sc.kind === 'protocol') {
    const level = sc.protocolID ? sc.protocolID[0] : sc.level;
    const name = sc.protocolID ? sc.protocolID[1] : sc.protocolName;
    return join([Uint8Array.of(0, level), framed(toUtf8(name)), encodeCounterparty(sc.counterparty ?? 'anyone')]);
  }
  if (sc.kind === 'basket') return join([Uint8Array.of(1), framed(toUtf8(sc.basket))]);
  if (sc.kind === 'certificate-legacy') {
    const verifier = isBytes(sc.verifier) ? sc.verifier : hexToBytes(sc.verifier);
    return join([Uint8Array.of(2), framed(toUtf8(sc.certType)), framed(verifier)]);
  }
  if (sc.kind === 'certificate') {
    const verifier = isBytes(sc.verifier) ? sc.verifier : hexToBytes(sc.verifier);
    return join([Uint8Array.of(3), framed(toUtf8(sc.certType)), framed(verifier), framedList(sc.fields)]);
  }
  if (sc.kind === 'spending') return join([Uint8Array.of(4), u64le(sc.authorizedSatoshis ?? sc.amount)]);
  throw new TypeError('unknown token scope kind');
}

function encodeGrants(grants) {
  const arr = grants ?? [];
  const parts = [compactSize(arr.length)];
  for (const g of arr) {
    parts.push(
      Uint8Array.of(g.revoked ? 1 : 0),
      u64le(g.expiry ?? 0),
      framed(toUtf8(g.originator)),
      encodeScope(g.scope),
    );
  }
  return join(parts);
}

function encodeEvents(events) {
  const arr = events ?? [];
  const parts = [compactSize(arr.length)];
  for (const e of arr) {
    parts.push(
      Uint8Array.of(e.approved ? 1 : 0, resolveMethod(e.method)),
      framed(toUtf8(e.originator)),
      framed(toUtf8(e.nonce ?? '')),
      encodeOp(e.op),
    );
  }
  return join(parts);
}

function encodeRegistry(registry) {
  const arr = registry ?? [];
  const NS = { protocol: 0, basket: 1, label: 2 };
  const CAT = { asset: 0, infrastructure: 1, reserved: 2 };
  const parts = [compactSize(arr.length)];
  for (const r of arr) {
    const ns = typeof r.namespace === 'number' ? r.namespace : NS[r.namespace];
    const cat = typeof r.category === 'number' ? r.category : CAT[r.category ?? 'asset'];
    if (ns === undefined || cat === undefined) throw new TypeError('invalid registry entry');
    parts.push(Uint8Array.of(ns, cat), framed(toUtf8(r.schemeId)));
  }
  return join(parts);
}

function encodeLedger(ledger) {
  const arr = ledger ?? [];
  const parts = [compactSize(arr.length)];
  for (const s of arr) parts.push(framed(toUtf8(s.originator)), u64le(s.satoshis));
  return join(parts);
}

function encodePolicyExtra(whitelist, manifest) {
  const wl = whitelist ?? [];
  const parts = [compactSize(wl.length)];
  for (const w of wl) parts.push(encodeCounterparty(w.counterparty), framed(toUtf8(w.protocolName)));
  if (!manifest) {
    parts.push(Uint8Array.of(0));
    return join(parts);
  }
  parts.push(Uint8Array.of(1));
  const gp = manifest.groupProtocols ?? [];
  parts.push(compactSize(gp.length));
  for (const p of gp) {
    const level = p.protocolID ? p.protocolID[0] : p.level;
    const name = p.protocolID ? p.protocolID[1] : p.protocolName;
    parts.push(Uint8Array.of(level), framed(toUtf8(name)));
    if (p.counterparty === undefined || p.counterparty === null) {
      parts.push(Uint8Array.of(0));
    } else {
      parts.push(Uint8Array.of(1), encodeCounterparty(p.counterparty));
    }
  }
  const gb = manifest.groupBaskets ?? [];
  parts.push(compactSize(gb.length));
  for (const b of gb) parts.push(framed(toUtf8(b)));
  const gc = manifest.groupCertificates ?? [];
  parts.push(compactSize(gc.length));
  for (const c of gc) {
    const ver = isBytes(c.verifier) ? c.verifier : hexToBytes(c.verifier ?? c.verifierPublicKey);
    parts.push(framed(toUtf8(c.certType ?? c.type)), framed(ver), framedList(c.fields));
  }
  if (manifest.groupSpending === undefined || manifest.groupSpending === null) {
    parts.push(Uint8Array.of(0));
  } else {
    parts.push(Uint8Array.of(1), u64le(manifest.groupSpending));
  }
  const cp = manifest.counterpartyProtocols ?? [];
  parts.push(compactSize(cp.length));
  for (const p of cp) {
    const level = Array.isArray(p) ? p[0] : (p.level ?? 2);
    const name = Array.isArray(p) ? p[1] : (p.protocolName ?? p.name ?? p);
    parts.push(Uint8Array.of(level), framed(toUtf8(name)));
  }
  return join(parts);
}

function readCompact(buf, off) {
  if (off >= buf.length) throw new RangeError('truncated compactSize');
  const b0 = buf[off];
  if (b0 < 253) return [b0, off + 1];
  if (b0 === 253) {
    if (off + 3 > buf.length) throw new RangeError('truncated compactSize u16');
    return [buf[off + 1] | (buf[off + 2] << 8), off + 3];
  }
  throw new RangeError('unsupported compactSize');
}

function readBlob(buf, off) {
  const [n, p] = readCompact(buf, off);
  if (p + n > buf.length) throw new RangeError('truncated blob');
  return [buf.slice(p, p + n), p + n];
}

export function decodeEvaluateReply(bytes) {
  if (!isBytes(bytes) || bytes.length < 2) throw new RangeError('truncated brc116 reply');
  const decision = DECISIONS[bytes[0]];
  const route = ROUTES[bytes[1]];
  if (!decision || !route) throw new RangeError('invalid decision/route code');
  let off = 2;
  const [reasonBytes, o1] = readBlob(bytes, off);
  off = o1;
  const reason = dec.decode(reasonBytes);
  const [nMissing, o2] = readCompact(bytes, off);
  off = o2;
  const missingProtocols = [];
  for (let i = 0; i < nMissing; i += 1) {
    const [pb, o3] = readBlob(bytes, off);
    off = o3;
    missingProtocols.push(dec.decode(pb));
  }
  const [nLedger, o4] = readCompact(bytes, off);
  off = o4;
  const spentLedger = [];
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  for (let i = 0; i < nLedger; i += 1) {
    const [origBytes, o5] = readBlob(bytes, off);
    off = o5;
    if (off + 8 > bytes.length) throw new RangeError('truncated ledger entry');
    const satoshis = dv.getBigUint64(off, true);
    off += 8;
    spentLedger.push({ originator: dec.decode(origBytes), satoshis });
  }
  if (off !== bytes.length) throw new RangeError('trailing bytes in brc116 reply');
  return { decision, route, reason, missingProtocols, spentLedger };
}

export function encodeEvaluateFields(req) {
  const method = resolveMethod(req.method);
  const seekBits = req.seekPermission === undefined || req.seekPermission === null
    ? 0 : (req.seekPermission ? 1 : 2);
  const flags = (req.privileged ? 1 : 0)
    | (req.isAdmin ? 2 : 0)
    | (req.seekingDisabled ? 4 : 0)
    | (req.groupedEnabled ? 8 : 0)
    | (req.pactEnabled ? 16 : 0)
    | (seekBits << 5);
  const meta = join([Uint8Array.of(method, flags), u64le(req.now ?? 0), framed(toUtf8(req.originator ?? ''))]);
  return [
    Uint8Array.of(0),
    meta,
    encodeOp(req.op),
    encodeGrants(req.grants),
    encodeEvents(req.events),
    encodeRegistry(req.registry),
    encodeLedger(req.spentLedger),
    encodePolicyExtra(req.whitelist, req.manifest),
  ];
}

// BRC-116 §9.2: manifest fetch URL must be HTTPS (except localhost dev) and
// constrained strictly to /manifest.json on the requesting originator.
export function validateManifestUrl(originator, urlString) {
  if (typeof originator !== 'string' || !originator.trim() || typeof urlString !== 'string') {
    return { ok: false, reason: 'missing originator or url' };
  }
  let parsed;
  try {
    parsed = new URL(urlString);
  } catch {
    return { ok: false, reason: 'invalid url' };
  }
  const normOrig = originator.trim().toLowerCase();
  const isLocal = parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1';
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLocal)) {
    return { ok: false, reason: 'manifest fetch requires https (except localhost)' };
  }
  if (parsed.pathname !== '/manifest.json' || parsed.search || parsed.hash) {
    return { ok: false, reason: 'manifest path must be /manifest.json' };
  }
  if (parsed.host.toLowerCase() !== normOrig && parsed.hostname.toLowerCase() !== normOrig) {
    return { ok: false, reason: 'manifest host does not match originator' };
  }
  return { ok: true, normalizedOriginator: normOrig };
}

// BRC-116 §9.1: flag description text whose satoshi numbers contradict structured
// numeric spendingAuthorization.amount or lineItems[].satoshis.
export function scanManifestDescriptions(rawManifest) {
  const warnings = [];
  if (!rawManifest || typeof rawManifest !== 'object') return warnings;
  const ns = rawManifest.metanet && typeof rawManifest.metanet === 'object'
    ? rawManifest.metanet
    : (rawManifest.babbage && typeof rawManifest.babbage === 'object' ? rawManifest.babbage : null);
  const gp = ns && ns.groupPermissions && typeof ns.groupPermissions === 'object' ? ns.groupPermissions : null;
  if (gp && gp.spendingAuthorization && typeof gp.spendingAuthorization === 'object') {
    const amt = gp.spendingAuthorization.amount;
    const desc = gp.spendingAuthorization.description;
    if (typeof amt === 'number' && typeof desc === 'string') {
      const nums = desc.match(/\b\d[\d,]*\s*(?:sats?|satoshis?)\b/gi) ?? [];
      for (const m of nums) {
        const parsed = Number(m.replace(/[^0-9]/g, ''));
        if (Number.isFinite(parsed) && parsed !== amt) {
          warnings.push(`spendingAuthorization description claims ${parsed} satoshis but structured amount is ${amt}`);
        }
      }
    }
  }
  return warnings;
}

// BRC-73 / BRC-116 manifest parser: prefers `metanet`, falls back to deprecated
// `babbage` only when `metanet` is absent (never merges both); drops Level 1
// entries from `counterpartyPermissions` per BRC-116 §8.
export function parseManifest(input) {
  const raw = typeof input === 'string' ? JSON.parse(input) : input;
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new TypeError('manifest must be a JSON object');
  }
  let ns = null;
  let namespace = null;
  let deprecatedNamespace = false;
  if (raw.metanet !== undefined) {
    if (!raw.metanet || typeof raw.metanet !== 'object' || Array.isArray(raw.metanet)) {
      throw new TypeError('metanet must be an object');
    }
    ns = raw.metanet;
    namespace = 'metanet';
  } else if (raw.babbage !== undefined) {
    if (!raw.babbage || typeof raw.babbage !== 'object' || Array.isArray(raw.babbage)) {
      throw new TypeError('babbage must be an object');
    }
    ns = raw.babbage;
    namespace = 'babbage';
    deprecatedNamespace = true;
  }
  const gp = ns && ns.groupPermissions && typeof ns.groupPermissions === 'object' ? ns.groupPermissions : null;
  const cp = ns && ns.counterpartyPermissions && typeof ns.counterpartyPermissions === 'object'
    ? ns.counterpartyPermissions : null;
  const groupProtocols = [];
  const groupBaskets = [];
  const groupCertificates = [];
  let groupSpending = null;
  const counterpartyProtocols = [];

  if (gp) {
    if (Array.isArray(gp.protocolPermissions)) {
      for (const p of gp.protocolPermissions) {
        if (!p || !Array.isArray(p.protocolID) || p.protocolID.length !== 2) {
          throw new TypeError('invalid protocolPermissions entry');
        }
        const [lvl, name] = p.protocolID;
        if (!Number.isInteger(lvl) || lvl < 0 || lvl > 2 || typeof name !== 'string' || !name) {
          throw new TypeError('invalid protocolID');
        }
        if (p.counterparty === '') throw new TypeError('empty counterparty is invalid');
        if (lvl === 2) {
          if (typeof p.counterparty !== 'string') throw new TypeError('Level 2 protocolPermission requires counterparty');
          if (p.counterparty !== 'self' && p.counterparty !== 'anyone' && !COMPRESSED_HEX_RE.test(p.counterparty)) {
            throw new TypeError('invalid Level 2 counterparty public key');
          }
        }
        groupProtocols.push({
          protocolID: [lvl, name],
          counterparty: p.counterparty ?? null,
        });
      }
    }
    if (Array.isArray(gp.basketAccess)) {
      for (const b of gp.basketAccess) {
        if (!b || typeof b.basket !== 'string' || !b.basket) throw new TypeError('invalid basketAccess entry');
        groupBaskets.push(b.basket);
      }
    }
    if (Array.isArray(gp.certificateAccess)) {
      for (const c of gp.certificateAccess) {
        if (!c || typeof c.type !== 'string' || !c.type || typeof c.verifierPublicKey !== 'string'
          || !COMPRESSED_HEX_RE.test(c.verifierPublicKey) || !Array.isArray(c.fields)) {
          throw new TypeError('invalid certificateAccess entry');
        }
        groupCertificates.push({
          certType: c.type,
          verifierPublicKey: c.verifierPublicKey,
          fields: c.fields.map((f) => {
            if (typeof f !== 'string' || !f) throw new TypeError('invalid certificate field');
            return f;
          }),
        });
      }
    }
    if (gp.spendingAuthorization !== undefined) {
      const sa = gp.spendingAuthorization;
      if (!sa || typeof sa !== 'object' || !Number.isInteger(sa.amount) || sa.amount < 0) {
        throw new TypeError('invalid spendingAuthorization');
      }
      groupSpending = BigInt(sa.amount);
    }
  }
  if (cp && Array.isArray(cp.protocols)) {
    for (const p of cp.protocols) {
      if (!p || typeof p !== 'object') continue;
      if (typeof p.protocolName === 'string' && p.protocolName) {
        counterpartyProtocols.push([2, p.protocolName]);
      } else if (Array.isArray(p.protocolID) && p.protocolID.length === 2) {
        const [lvl, name] = p.protocolID;
        // BRC-116 §8: Level 1 protocols in counterpartyPermissions are silently dropped.
        if (lvl === 2 && typeof name === 'string' && name) {
          counterpartyProtocols.push([2, name]);
        }
      }
    }
  }
  return {
    namespace,
    deprecatedNamespace,
    warnings: scanManifestDescriptions(raw),
    manifest: ns ? { groupProtocols, groupBaskets, groupCertificates, groupSpending, counterpartyProtocols } : null,
  };
}

export function brc116Api(callWallet) {
  function evaluate(req) {
    let fields;
    try {
      fields = encodeEvaluateFields(req);
    } catch {
      return bad();
    }
    const r = callWallet(OP_BRC116, fields);
    if (!r.ok) return r.res;
    try {
      return { status: 'ok', ...decodeEvaluateReply(r.payload), rawReply: r.payload };
    } catch {
      return { status: 'worker-protocol' };
    }
  }
  return {
    evaluate,
    parseManifest,
    scanManifestDescriptions,
    validateManifestUrl,
    encodeEvaluateFields,
    decodeEvaluateReply,
  };
}
