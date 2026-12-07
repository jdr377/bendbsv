import { createHash } from 'node:crypto'

const MAGIC = Buffer.from([0xe3, 0xe1, 0xf3, 0xe8])
const PROTO = Buffer.from([0x02, 0xbf])

function crc32c(buf) {
  let crc = 0xffffffff
  for (const b of buf) {
    crc ^= b
    for (let i = 0; i < 8; i++) {
      crc = (crc & 1) ? ((crc >>> 1) ^ 0x82f63b78) : (crc >>> 1)
    }
  }
  return (~crc) >>> 0
}

function buildAdvert({ scope = 0x0e, port = 9300, tier = 1, pref = 100, interval = 30, flags = 0x18 } = {}) {
  const b = Buffer.alloc(56, 0)
  MAGIC.copy(b, 0)
  PROTO.copy(b, 4)
  b[6] = 0x20 // ADVERT
  b[7] = scope
  b[8] = 0x20; b[9] = 0x01 // IPv6 addr prefix
  b.writeUInt16BE(port, 24)
  b[26] = tier
  b[27] = pref
  b.writeUInt16BE(interval, 28)
  b[30] = flags
  // offset 31..35 instance/reserved, offset 36..43 reserved zero per BRC-126
  return b
}

function buildMinimalManifest({ shardBits = 4, groups = [0, 3, 15], tamperCrc = false } = {}) {
  // BRC-139 64-byte header: Magic(4) | Proto(2) | MsgType 0x40(1) | Flags(1) | SrcID(16) |
  // InstanceID(4) | Epoch(4) | TTL(2) | Interval(2) | ShardBits(1) | RoleHint(1) |
  // GroupCount(2) | BitmapBytes(2) | SourceCount(2) | ManifestCRC(4 at 44..47) | GenID(16)
  const header = Buffer.alloc(64, 0)
  MAGIC.copy(header, 0)
  PROTO.copy(header, 4)
  header[6] = 0x40
  header[7] = 0x03 // GroupsValid | Authoritative
  header.writeUInt32BE(0xa1b2c3d4, 24)
  header.writeUInt32BE(1700000000, 28)
  header.writeUInt16BE(900, 32)
  header.writeUInt16BE(300, 34)
  header[36] = shardBits
  header[37] = 0 // RoleHint
  header.writeUInt16BE(groups.length, 38) // GroupCount
  header.writeUInt16BE(0, 40) // BitmapBytes
  header.writeUInt16BE(0, 42) // SourceCount
  // 44..47 = ManifestCRC (zeroed during calculation), 48..63 = GenerationID
  const payload = Buffer.alloc(groups.length * 2)
  groups.forEach((g, i) => payload.writeUInt16BE(g, i * 2))
  const full = Buffer.concat([header, payload])
  const c = crc32c(full)
  full.writeUInt32BE(tamperCrc ? (c ^ 1) >>> 0 : c, 44)
  return full
}

export function multicastControlCases(bend, { list, items }) {
  function unwrap(r, fn) {
    if (r.$ === 'Done') return fn(r.value)
    return r.error.$
  }

  const txid = createHash('sha256').update('brc129-txid-sample').digest()
  const first4 = txid.subarray(0, 4)
  const v32 = first4.readUInt32BE(0)
  const exp4 = (v32 >>> 28) & 0xf
  const exp12 = (v32 >>> 20) & 0xfff

  const advA = buildAdvert({ tier: 1, pref: 50 })
  const advB = buildAdvert({ tier: 2, pref: 200 })
  const advC = buildAdvert({ tier: 1, pref: 120 })
  const parsedA = bend.parse_advert(list(advA))
  const parsedB = bend.parse_advert(list(advB))
  const parsedC = bend.parse_advert(list(advC))

  const manifestOk = buildMinimalManifest()
  const manifestBadCrc = buildMinimalManifest({ tamperCrc: true })
  const nonByteManifest = [256, ...manifestOk.subarray(1)]

  return [
    ['mc-ctrl-group-idx-4bit', unwrap(bend.group_index_checked(list(first4), 4), v => v), exp4],
    ['mc-ctrl-group-idx-12bit', unwrap(bend.group_index_checked(list(first4), 12), v => v), exp12],
    ['mc-ctrl-group-idx-nonbyte', unwrap(bend.group_index_checked(list([256, 0, 0, 0]), 4), v => v), 'InvalidByteDomain'],
    ['mc-ctrl-group-idx-bits-zero', unwrap(bend.group_index_checked(list(first4), 0), v => v), 'BadShardBits'],
    ['mc-ctrl-group-idx-bits-13', unwrap(bend.group_index_checked(list(first4), 13), v => v), 'BadShardBits'],
    ['mc-ctrl-group-idx-short', unwrap(bend.group_index_checked(list([1, 2, 3]), 4), v => v), 'TruncatedHeader'],
    ['mc-ctrl-ipv6-asm-block', unwrap(bend.brc129_ipv6_multicast_addr(0x0e, false, 0x000b, 0xfffe), xs => Buffer.from(items(xs)).toString('hex')), 'ff0e00000000000000000000000bfffe'],
    ['mc-ctrl-ipv6-ssm-shard', unwrap(bend.brc129_ipv6_multicast_addr(0x05, true, 0x000b, 0x000a), xs => Buffer.from(items(xs)).toString('hex')), 'ff3500000000000000000000000b000a'],
    ['mc-ctrl-ipv6-bad-scope', unwrap(bend.brc129_ipv6_multicast_addr(0x04, false, 0x000b, 0x000a), xs => items(xs)), 'BadScope'],
    ['mc-ctrl-advert-tier-asc', bend.advert_better_priority(parsedA.value, parsedB.value), true],
    ['mc-ctrl-advert-pref-desc', bend.advert_better_priority(parsedC.value, parsedA.value), true],
    ['mc-ctrl-manifest-crc-valid', bend.manifest_decision(list(manifestOk)), 'accepted'],
    ['mc-ctrl-manifest-crc-tampered', bend.manifest_decision(list(manifestBadCrc)), 'rejected:crc'],
    ['mc-ctrl-manifest-nonbyte', bend.manifest_decision(list(nonByteManifest)), 'rejected:byte-domain'],
  ]
}
