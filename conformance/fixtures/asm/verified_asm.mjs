export function asmCases(bend, { list, items }) {
  function unwrap(r, fn) {
    if (r.$ === 'Done') return fn(r.value)
    return r.error.$
  }

  const hash20 = Array.from({ length: 20 }, (_, i) => i + 1)
  const p2pkh = [0x76, 0xa9, 0x14, ...hash20, 0x88, 0xac]
  const hashHex = Buffer.from(hash20).toString('hex')
  const p2pkhAsm = `OP_DUP OP_HASH160 ${hashHex} OP_EQUALVERIFY OP_CHECKSIG`

  const validBinding = { $: 'TemplateBinding', name: 'pkh', bytes: list(hash20) }
  const badByteBinding = { $: 'TemplateBinding', name: 'pkh', bytes: list([256, ...hash20.slice(1)]) }
  const basmSrc = 'DUP HASH160 <pkh> EQUALVERIFY CHECKSIG'

  return [
    ['asm-encode-p2pkh-valid', unwrap(bend.asm_encode(list(p2pkh)), s => s), p2pkhAsm],
    ['asm-encode-nonbyte-rejected', unwrap(bend.asm_encode(list([256, 0x76])), () => 'ok'), 'BadByte'],
    ['asm-decode-p2pkh-roundtrip', unwrap(bend.asm_decode(p2pkhAsm), xs => items(xs)), p2pkh],
    ['asm-basm-assemble-valid', unwrap(bend.basm_assemble_text(basmSrc, list([validBinding])), xs => items(xs)), p2pkh],
    ['asm-basm-template-nonbyte-rejected', unwrap(bend.basm_assemble_text(basmSrc, list([badByteBinding])), () => 'ok'), 'BadByte'],
    ['asm-basm-hex-nonbyte-rejected', unwrap(bend.basm_instruction_bytes({ $: 'BasmHex', bytes: list([256]) }, list([])), () => 'ok'), 'BadByte'],
    ['asm-storage-port-unavailable', bend.storage_port_availability().$, 'Unavailable'],
    ['asm-verification-port-unavailable', bend.verification_port_availability().$, 'Unavailable'],
  ]
}
