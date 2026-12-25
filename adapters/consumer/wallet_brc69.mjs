const enc = new TextEncoder();
const dec = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const LIMIT = 64512;
const OP_BRC69_LINKAGE = 76;
const bad = () => ({ status: 'bad-argument' });

const isBytes = (b, size) => b instanceof Uint8Array
  && !(typeof SharedArrayBuffer === 'function' && b.buffer instanceof SharedArrayBuffer)
  && b.length <= LIMIT && (size === undefined || b.length === size);

function toHex(bs) {
  let out = '';
  for (let i = 0; i < bs.length; i += 1) out += bs[i].toString(16).padStart(2, '0');
  return out;
}

function hexOrBytes(v, size) {
  if (isBytes(v, size)) return v;
  if (typeof v !== 'string' || v.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(v)) return null;
  if (size !== undefined && v.length !== size * 2) return null;
  const out = new Uint8Array(v.length / 2);
  for (let i = 0; i < out.length; i += 1) out[i] = parseInt(v.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function toUtf8(v) {
  if (typeof v === 'string') {
    if (/[\uD800-\uDFFF]/u.test(v)) return null;
    const bs = enc.encode(v);
    return bs.length <= LIMIT ? bs : null;
  }
  return isBytes(v) ? v : null;
}

class Reader {
  constructor(buf) {
    this.buf = buf;
    this.pos = 0;
  }
  u8() {
    if (this.pos >= this.buf.length) throw new RangeError('eof');
    return this.buf[this.pos++];
  }
  exact(n) {
    if (this.pos + n > this.buf.length) throw new RangeError('eof');
    const s = this.buf.slice(this.pos, this.pos + n);
    this.pos += n;
    return s;
  }
  varint() {
    const b = this.u8();
    if (b < 253) return b;
    if (b === 253) {
      const lo = this.u8();
      const hi = this.u8();
      return lo | (hi << 8);
    }
    throw new RangeError('unsupported varint');
  }
  blob() {
    return this.exact(this.varint());
  }
  done() {
    if (this.pos !== this.buf.length) throw new RangeError('trailing');
  }
}

export function brc69Api(callWallet) {
  return {
    revealSpecific({
      proverPriv, counterparty, verifier, securityLevel, protocolName, keyId, ivLinkage, ivProof,
    } = {}) {
      const priv = hexOrBytes(proverPriv, 32);
      const cp = hexOrBytes(counterparty, 33);
      const ver = hexOrBytes(verifier, 33);
      const ivL = hexOrBytes(ivLinkage, 32);
      const ivP = hexOrBytes(ivProof, 32);
      const proto = toUtf8(protocolName);
      const kid = toUtf8(keyId);
      if (!priv || !cp || !ver || !ivL || !ivP || !proto || !kid
          || !Number.isInteger(securityLevel) || securityLevel < 0 || securityLevel > 2) {
        return bad();
      }
      const r = callWallet(OP_BRC69_LINKAGE, [
        Uint8Array.of(0, securityLevel), priv, cp, ver, proto, kid, ivL, ivP,
      ]);
      if (!r.ok) return r.res;
      try {
        const rd = new Reader(r.payload);
        const prover = rd.exact(33);
        const verifierOut = rd.exact(33);
        const counterpartyOut = rd.exact(33);
        const level = rd.u8();
        const normProto = dec.decode(rd.blob());
        const keyIdOut = dec.decode(rd.blob());
        const encryptedLinkage = rd.blob();
        const encryptedLinkageProof = rd.blob();
        const proofType = rd.u8();
        rd.done();
        return {
          status: 'ok',
          prover: toHex(prover),
          verifier: toHex(verifierOut),
          counterparty: toHex(counterpartyOut),
          protocolID: [level, normProto],
          keyID: keyIdOut,
          encryptedLinkage,
          encryptedLinkageProof,
          proofType,
        };
      } catch {
        return { status: 'runtime-failed' };
      }
    },

    decryptSpecific({
      verifierPriv, prover, counterparty, verifier, securityLevel, protocolName, keyId,
      encryptedLinkage, encryptedLinkageProof,
    } = {}) {
      const vpriv = hexOrBytes(verifierPriv, 32);
      const pr = hexOrBytes(prover, 33);
      const cp = hexOrBytes(counterparty, 33);
      const ver = hexOrBytes(verifier, 33);
      const proto = toUtf8(protocolName);
      const kid = toUtf8(keyId);
      const encL = encryptedLinkage instanceof Uint8Array ? encryptedLinkage
        : (Array.isArray(encryptedLinkage) ? Uint8Array.from(encryptedLinkage) : null);
      const encP = encryptedLinkageProof instanceof Uint8Array ? encryptedLinkageProof
        : (Array.isArray(encryptedLinkageProof) ? Uint8Array.from(encryptedLinkageProof) : null);
      if (!vpriv || !pr || !cp || !ver || !proto || !kid || !isBytes(encL) || !isBytes(encP)
          || !Number.isInteger(securityLevel) || securityLevel < 0 || securityLevel > 2) {
        return bad();
      }
      const r = callWallet(OP_BRC69_LINKAGE, [
        Uint8Array.of(1, securityLevel), vpriv, pr, cp, ver, proto, kid, encL, encP,
      ]);
      if (!r.ok) return r.res;
      try {
        const rd = new Reader(r.payload);
        const proverOut = rd.exact(33);
        const counterpartyOut = rd.exact(33);
        const offset = rd.exact(32);
        const proofType = rd.u8();
        const invoice = dec.decode(rd.blob());
        rd.done();
        return {
          status: 'ok',
          prover: toHex(proverOut),
          counterparty: toHex(counterpartyOut),
          offset,
          proofType,
          invoice,
        };
      } catch {
        return { status: 'runtime-failed' };
      }
    },

    revealCounterparty({
      proverPriv, counterparty, verifier, revelationTime, nonceR, ivLinkage, ivProof,
    } = {}) {
      const priv = hexOrBytes(proverPriv, 32);
      const cp = hexOrBytes(counterparty, 33);
      const ver = hexOrBytes(verifier, 33);
      const rtime = toUtf8(revelationTime);
      const nonce = hexOrBytes(nonceR, 32);
      const ivL = hexOrBytes(ivLinkage, 32);
      const ivP = hexOrBytes(ivProof, 32);
      if (!priv || !cp || !ver || !rtime || !nonce || !ivL || !ivP) return bad();
      const r = callWallet(OP_BRC69_LINKAGE, [
        Uint8Array.of(2), priv, cp, ver, rtime, nonce, ivL, ivP,
      ]);
      if (!r.ok) return r.res;
      try {
        const rd = new Reader(r.payload);
        const prover = rd.exact(33);
        const verifierOut = rd.exact(33);
        const counterpartyOut = rd.exact(33);
        const timeOut = dec.decode(rd.blob());
        const encryptedLinkage = rd.blob();
        const encryptedLinkageProof = rd.blob();
        rd.done();
        return {
          status: 'ok',
          prover: toHex(prover),
          verifier: toHex(verifierOut),
          counterparty: toHex(counterpartyOut),
          revelationTime: timeOut,
          encryptedLinkage,
          encryptedLinkageProof,
        };
      } catch {
        return { status: 'runtime-failed' };
      }
    },

    decryptCounterparty({
      verifierPriv, prover, counterparty, verifier, revelationTime,
      encryptedLinkage, encryptedLinkageProof,
    } = {}) {
      const vpriv = hexOrBytes(verifierPriv, 32);
      const pr = hexOrBytes(prover, 33);
      const cp = hexOrBytes(counterparty, 33);
      const ver = hexOrBytes(verifier, 33);
      const rtime = toUtf8(revelationTime);
      const encL = encryptedLinkage instanceof Uint8Array ? encryptedLinkage
        : (Array.isArray(encryptedLinkage) ? Uint8Array.from(encryptedLinkage) : null);
      const encP = encryptedLinkageProof instanceof Uint8Array ? encryptedLinkageProof
        : (Array.isArray(encryptedLinkageProof) ? Uint8Array.from(encryptedLinkageProof) : null);
      if (!vpriv || !pr || !cp || !ver || !rtime || !isBytes(encL) || !isBytes(encP)) return bad();
      const r = callWallet(OP_BRC69_LINKAGE, [
        Uint8Array.of(3), vpriv, pr, cp, ver, rtime, encL, encP,
      ]);
      if (!r.ok) return r.res;
      try {
        const rd = new Reader(r.payload);
        const proverOut = rd.exact(33);
        const counterpartyOut = rd.exact(33);
        const sharedSecret = rd.exact(33);
        const challenge = rd.exact(32);
        rd.done();
        return {
          status: 'ok',
          prover: toHex(proverOut),
          counterparty: toHex(counterpartyOut),
          sharedSecret: toHex(sharedSecret),
          challenge: toHex(challenge),
        };
      } catch {
        return { status: 'runtime-failed' };
      }
    },

    deriveChildPublicFromOffset({ offset, targetPub } = {}) {
      const off = hexOrBytes(offset, 32);
      const pub = hexOrBytes(targetPub, 33);
      if (!off || !pub) return bad();
      const r = callWallet(OP_BRC69_LINKAGE, [Uint8Array.of(4), off, pub]);
      if (!r.ok) return r.res;
      if (r.payload.length !== 33) return { status: 'runtime-failed' };
      return { status: 'ok', publicKey: toHex(r.payload), publicKeyBytes: r.payload };
    },

    encryptCounterpartyPayload72({
      proverPriv, counterparty, verifier, revelationTime, ivLinkage,
    } = {}) {
      const priv = hexOrBytes(proverPriv, 32);
      const cp = hexOrBytes(counterparty, 33);
      const ver = hexOrBytes(verifier, 33);
      const rtime = toUtf8(revelationTime);
      const ivL = hexOrBytes(ivLinkage, 32);
      if (!priv || !cp || !ver || !rtime || !ivL) return bad();
      const r = callWallet(OP_BRC69_LINKAGE, [
        Uint8Array.of(5), priv, cp, ver, rtime, ivL,
      ]);
      if (!r.ok) return r.res;
      try {
        const rd = new Reader(r.payload);
        const prover = rd.exact(33);
        const verifierOut = rd.exact(33);
        const counterpartyOut = rd.exact(33);
        const timeOut = dec.decode(rd.blob());
        const encryptedLinkage = rd.blob();
        rd.done();
        return {
          status: 'ok',
          type: 'counterparty-revelation',
          prover: toHex(prover),
          verifier: toHex(verifierOut),
          counterparty: toHex(counterpartyOut),
          revelationTime: timeOut,
          encryptedLinkage,
        };
      } catch {
        return { status: 'runtime-failed' };
      }
    },

    decryptCounterpartyPayload72({
      verifierPriv, prover, counterparty, verifier, revelationTime, encryptedLinkage,
    } = {}) {
      const vpriv = hexOrBytes(verifierPriv, 32);
      const pr = hexOrBytes(prover, 33);
      const cp = hexOrBytes(counterparty, 33);
      const ver = hexOrBytes(verifier, 33);
      const rtime = toUtf8(revelationTime);
      const encL = encryptedLinkage instanceof Uint8Array ? encryptedLinkage
        : (Array.isArray(encryptedLinkage) ? Uint8Array.from(encryptedLinkage) : null);
      if (!vpriv || !pr || !cp || !ver || !rtime || !isBytes(encL)) return bad();
      const r = callWallet(OP_BRC69_LINKAGE, [
        Uint8Array.of(6), vpriv, pr, cp, ver, rtime, encL,
      ]);
      if (!r.ok) return r.res;
      try {
        const rd = new Reader(r.payload);
        const proverOut = rd.exact(33);
        const counterpartyOut = rd.exact(33);
        const sharedSecret = rd.exact(33);
        rd.done();
        return {
          status: 'ok',
          prover: toHex(proverOut),
          counterparty: toHex(counterpartyOut),
          sharedSecret: toHex(sharedSecret),
          sharedSecretBytes: sharedSecret,
          verifiedProof: false,
        };
      } catch {
        return { status: 'runtime-failed' };
      }
    },

    encryptSpecificPayload72({
      proverPriv, counterparty, verifier, securityLevel, protocolName, keyId, ivLinkage,
    } = {}) {
      const priv = hexOrBytes(proverPriv, 32);
      const cp = hexOrBytes(counterparty, 33);
      const ver = hexOrBytes(verifier, 33);
      const proto = toUtf8(protocolName);
      const kid = toUtf8(keyId);
      const ivL = hexOrBytes(ivLinkage, 32);
      if (!priv || !cp || !ver || !proto || !kid || !ivL
          || !Number.isInteger(securityLevel) || securityLevel < 0 || securityLevel > 2) {
        return bad();
      }
      const r = callWallet(OP_BRC69_LINKAGE, [
        Uint8Array.of(7, securityLevel), priv, cp, ver, proto, kid, ivL,
      ]);
      if (!r.ok) return r.res;
      try {
        const rd = new Reader(r.payload);
        const prover = rd.exact(33);
        const verifierOut = rd.exact(33);
        const counterpartyOut = rd.exact(33);
        const level = rd.u8();
        const normProto = dec.decode(rd.blob());
        const keyIdOut = dec.decode(rd.blob());
        const encryptedLinkage = rd.blob();
        rd.done();
        return {
          status: 'ok',
          type: 'specific-revelation',
          prover: toHex(prover),
          verifier: toHex(verifierOut),
          counterparty: toHex(counterpartyOut),
          protocolID: [level, normProto],
          keyID: keyIdOut,
          encryptedLinkage,
        };
      } catch {
        return { status: 'runtime-failed' };
      }
    },

    decryptSpecificPayload72({
      verifierPriv, prover, counterparty, verifier, securityLevel, protocolName, keyId,
      encryptedLinkage,
    } = {}) {
      const vpriv = hexOrBytes(verifierPriv, 32);
      const pr = hexOrBytes(prover, 33);
      const cp = hexOrBytes(counterparty, 33);
      const ver = hexOrBytes(verifier, 33);
      const proto = toUtf8(protocolName);
      const kid = toUtf8(keyId);
      const encL = encryptedLinkage instanceof Uint8Array ? encryptedLinkage
        : (Array.isArray(encryptedLinkage) ? Uint8Array.from(encryptedLinkage) : null);
      if (!vpriv || !pr || !cp || !ver || !proto || !kid || !isBytes(encL)
          || !Number.isInteger(securityLevel) || securityLevel < 0 || securityLevel > 2) {
        return bad();
      }
      const r = callWallet(OP_BRC69_LINKAGE, [
        Uint8Array.of(8, securityLevel), vpriv, pr, cp, ver, proto, kid, encL,
      ]);
      if (!r.ok) return r.res;
      try {
        const rd = new Reader(r.payload);
        const proverOut = rd.exact(33);
        const counterpartyOut = rd.exact(33);
        const offset = rd.exact(32);
        const invoice = dec.decode(rd.blob());
        rd.done();
        return {
          status: 'ok',
          prover: toHex(proverOut),
          counterparty: toHex(counterpartyOut),
          offset,
          invoice,
          verifiedProof: false,
        };
      } catch {
        return { status: 'runtime-failed' };
      }
    },

    deriveBrc2KeyFromRootSecret({ sharedSecret, prover, counterparty, invoice } = {}) {
      const ss = hexOrBytes(sharedSecret, 33);
      const pr = hexOrBytes(prover, 33);
      const cp = hexOrBytes(counterparty, 33);
      const inv = toUtf8(invoice);
      if (!ss || !pr || !cp || !inv) return bad();
      const r = callWallet(OP_BRC69_LINKAGE, [Uint8Array.of(9), ss, pr, cp, inv]);
      if (!r.ok) return r.res;
      if (r.payload.length !== 32) return { status: 'runtime-failed' };
      return { status: 'ok', symmetricKey: toHex(r.payload), symmetricKeyBytes: r.payload };
    },

    deriveOffsetFromSharedSecret({ sharedSecret, invoice } = {}) {
      const ss = hexOrBytes(sharedSecret, 33);
      const inv = toUtf8(invoice);
      if (!ss || !inv) return bad();
      const r = callWallet(OP_BRC69_LINKAGE, [Uint8Array.of(10), ss, inv]);
      if (!r.ok) return r.res;
      if (r.payload.length !== 32) return { status: 'runtime-failed' };
      return { status: 'ok', offset: r.payload, offsetHex: toHex(r.payload) };
    },

    schnorrProve({ proverPriv, counterparty, nonceR } = {}) {
      const priv = hexOrBytes(proverPriv, 32);
      const cp = hexOrBytes(counterparty, 33);
      const nonce = hexOrBytes(nonceR, 32);
      if (!priv || !cp || !nonce) return bad();
      const r = callWallet(OP_BRC69_LINKAGE, [Uint8Array.of(11), priv, cp, nonce]);
      if (!r.ok) return r.res;
      if (r.payload.length !== 164) return { status: 'runtime-failed' };
      const prover = r.payload.slice(0, 33);
      const sharedSecret = r.payload.slice(33, 66);
      const rPoint = r.payload.slice(66, 99);
      const sPrime = r.payload.slice(99, 132);
      const z = r.payload.slice(132, 164);
      const proofBytes = r.payload.slice(66, 164);
      return {
        status: 'ok',
        prover: toHex(prover),
        sharedSecret: toHex(sharedSecret),
        sharedSecretBytes: sharedSecret,
        r: toHex(rPoint),
        sPrime: toHex(sPrime),
        z: toHex(z),
        proofBytes,
      };
    },

    schnorrVerify({ prover, counterparty, sharedSecret, proof } = {}) {
      const pr = hexOrBytes(prover, 33);
      const cp = hexOrBytes(counterparty, 33);
      const ss = hexOrBytes(sharedSecret, 33);
      const pb = proof instanceof Uint8Array ? proof
        : (Array.isArray(proof) ? Uint8Array.from(proof) : hexOrBytes(proof));
      if (!pr || !cp || !ss || !isBytes(pb)) return bad();
      const r = callWallet(OP_BRC69_LINKAGE, [Uint8Array.of(12), pr, cp, ss, pb]);
      if (!r.ok) return r.res;
      if (r.payload.length !== 131) return { status: 'runtime-failed' };
      return {
        status: 'ok',
        prover: toHex(r.payload.slice(0, 33)),
        counterparty: toHex(r.payload.slice(33, 66)),
        sharedSecret: toHex(r.payload.slice(66, 99)),
        challenge: toHex(r.payload.slice(99, 131)),
        verifiedProof: true,
      };
    },

    parseSpecificProofEnvelope(envelope) {
      const env = envelope instanceof Uint8Array ? envelope
        : (Array.isArray(envelope) ? Uint8Array.from(envelope) : hexOrBytes(envelope));
      if (!isBytes(env)) return bad();
      const r = callWallet(OP_BRC69_LINKAGE, [Uint8Array.of(13), env]);
      if (!r.ok) return r.res;
      if (r.payload.length !== 1 || r.payload[0] !== 0) return { status: 'runtime-failed' };
      return {
        status: 'ok',
        proofType: 0,
        verifiedProof: false,
      };
    },

    parseCounterpartyProof(proof) {
      const pb = proof instanceof Uint8Array ? proof
        : (Array.isArray(proof) ? Uint8Array.from(proof) : hexOrBytes(proof));
      if (!isBytes(pb)) return bad();
      const r = callWallet(OP_BRC69_LINKAGE, [Uint8Array.of(14), pb]);
      if (!r.ok) return r.res;
      try {
        const rd = new Reader(r.payload);
        const rPoint = rd.exact(33);
        const sPrime = rd.exact(33);
        const zPadded = rd.exact(32);
        const zRaw = rd.blob();
        rd.done();
        return {
          status: 'ok',
          r: toHex(rPoint),
          sPrime: toHex(sPrime),
          z: toHex(zPadded),
          zRaw,
        };
      } catch {
        return { status: 'runtime-failed' };
      }
    },
  };
}
